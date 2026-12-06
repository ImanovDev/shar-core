use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use base64::Engine;
use blake2::{Blake2b, Digest, digest::consts::U32};
use sc_types::config::{MaskEntry, StreamSettings};
use sc_types::{AsyncStream, BoxStream, DetachedRawTcp, ScError, Result};
use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rand::{Rng, RngCore};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

type Blake2b256 = Blake2b<U32>;

// ============================================================================
// Shared Range & Random Helpers (Xray `Int32Range` & `crypto.RandBetween`)
// ============================================================================

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Int32Range {
    pub from: i32,
    pub to: i32,
}

impl Int32Range {
    pub fn new(a: i32, b: i32) -> Self {
        if a <= b {
            Self { from: a, to: b }
        } else {
            Self { from: b, to: a }
        }
    }

    pub fn from_json(v: Option<&Value>) -> Result<Self> {
        let Some(v) = v else {
            return Ok(Self::default());
        };
        match v {
            Value::Null => Ok(Self::default()),
            Value::Number(n) => {
                let val = n
                    .as_i64()
                    .ok_or_else(|| ScError::Config(format!("invalid range integer: {v}")))?
                    as i32;
                Ok(Self::new(val, val))
            }
            Value::String(s) => {
                let (a, b) = parse_range_string(s)?;
                Ok(Self::new(a, b))
            }
            Value::Object(obj) => {
                let from = obj.get("from").and_then(|x| x.as_i64()).unwrap_or(0) as i32;
                let to = obj
                    .get("to")
                    .and_then(|x| x.as_i64())
                    .unwrap_or(from as i64) as i32;
                Ok(Self::new(from, to))
            }
            other => Err(ScError::Config(format!(
                "invalid Int32Range value: {other}"
            ))),
        }
    }

    /// Matches Xray `RangeConfig.rand()` -> `crypto.RandBetween(From, To)`.
    pub fn sample(self) -> i32 {
        rand_between(self.from, self.to)
    }

    /// Inclusive sample in `[self.from, self.to]`.
    pub fn sample_inclusive(self) -> i32 {
        rand_between(self.from, self.to.saturating_add(1))
    }
}

/// Parses `""`, `"N"`, `"-N"`, `"A-B"`, `"-A-B"`, `"-A--B"` without swapping order.
pub fn parse_range_string(s: &str) -> Result<(i32, i32)> {
    let s = s.trim();
    let Some(first) = s.chars().next() else {
        return Ok((0, 0));
    };
    let first_len = first.len_utf8();
    // Check if single signed integer first if there is no range separator after the first char
    let rest = &s[first_len..];
    if let Some(rel_dash) = rest.find('-') {
        let split_idx = first_len + rel_dash;
        let left = s[..split_idx]
            .trim()
            .parse::<i32>()
            .map_err(|_| ScError::Config(format!("invalid range start in '{s}'")))?;
        let right = s[split_idx + 1..]
            .trim()
            .parse::<i32>()
            .map_err(|_| ScError::Config(format!("invalid range end in '{s}'")))?;
        Ok((left, right))
    } else {
        let single = s
            .parse::<i32>()
            .map_err(|_| ScError::Config(format!("invalid range number '{s}'")))?;
        Ok((single, single))
    }
}

/// Matches Xray `crypto.RandBetween(from, to)`:
/// Samples uniformly on `[from, to)` when `to - from >= 2`, else returns `from`.
pub fn rand_between(mut from: i32, mut to: i32) -> i32 {
    if from > to {
        std::mem::swap(&mut from, &mut to);
    }
    let span = (to as i64) - (from as i64);
    if span <= 1 {
        return from;
    }
    let mut rng = rand::thread_rng();
    let offset = rng.gen_range(0..span as u64) as i64;
    (from as i64 + offset) as i32
}

/// Matches Xray `crypto.RandBytesBetween(b, from, to)` (closed interval `[from, to]`).
pub fn rand_bytes_between(buf: &mut [u8], mut from: u8, mut to: u8) {
    if from > to {
        std::mem::swap(&mut from, &mut to);
    }
    rand::thread_rng().fill_bytes(buf);
    if to.wrapping_sub(from) == 255 {
        return;
    }
    let span = (to - from) as u16 + 1;
    for b in buf.iter_mut() {
        *b = from + ((*b as u16 % span) as u8);
    }
}

// ============================================================================
// TCP FinalMask Composition
// ============================================================================

/// Wrap a raw TCP `BoxStream` with `finalmask.tcp` masks.
/// Per Xray spec §4.2, index `0` is innermost and index `len - 1` is outermost (closest to OS TCP).
pub fn wrap_tcp_finalmask(
    mut stream: BoxStream,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    masks: &[MaskEntry],
) -> Result<BoxStream> {
    for entry in masks.iter().rev() {
        stream = match entry.mask_type.trim().to_ascii_lowercase().as_str() {
            "fragment" => {
                let cfg = FragmentConfig::from_settings(&entry.settings)?;
                Box::new(FragmentStream::new(stream, cfg))
            }
            "header-custom" => {
                let cfg = HeaderCustomTcpConfig::from_settings(&entry.settings)?;
                Box::new(HeaderCustomStream::new(
                    stream,
                    cfg,
                    local_addr,
                    remote_addr,
                ))
            }
            other => {
                return Err(ScError::Config(format!(
                    "unsupported tcp finalmask type: {other}"
                )));
            }
        };
    }
    Ok(stream)
}

// ============================================================================
// TCP `fragment` Mask (`03-transports-finalmask.md` §4.5)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FragmentPacketsMode {
    /// `"tlshello"` -> fragments first write if it starts with a TLS Handshake record (`0x16`).
    TlsHello,
    /// `""` -> fragments every `Write()`.
    All,
    /// `"N"` or `"A-B"` -> fragments writes where `from <= write_count <= to` (1-based).
    Range { from: u64, to: u64 },
}

#[derive(Clone, Debug)]
pub struct FragmentConfig {
    mode: FragmentPacketsMode,
    lengths: Vec<Int32Range>,
    delays: Vec<Int32Range>,
    max_split: Int32Range,
}

impl FragmentConfig {
    pub fn from_settings(settings: &Value) -> Result<Self> {
        let packets_str = settings
            .get("packets")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();

        let mode = if packets_str.is_empty() {
            FragmentPacketsMode::All
        } else if packets_str.eq_ignore_ascii_case("tlshello") {
            FragmentPacketsMode::TlsHello
        } else {
            let (from, to) = parse_range_string(packets_str)?;
            if from <= 0 || to < from {
                return Err(ScError::Config(format!(
                    "invalid fragment packets range: '{packets_str}'"
                )));
            }
            FragmentPacketsMode::Range {
                from: from as u64,
                to: to as u64,
            }
        };

        let lengths = if let Some(arr) = settings.get("lengths").and_then(|v| v.as_array()) {
            if arr.is_empty() {
                vec![Int32Range::new(10, 20)]
            } else {
                let mut v = Vec::with_capacity(arr.len());
                for item in arr {
                    v.push(Int32Range::from_json(Some(item))?);
                }
                v
            }
        } else if settings.get("length").is_some() {
            vec![Int32Range::from_json(settings.get("length"))?]
        } else {
            vec![Int32Range::new(10, 20)]
        };

        if lengths.last().is_none_or(|r| r.from <= 0) {
            return Err(ScError::Config(
                "fragment length must have positive minimum".into(),
            ));
        }

        // Support both Xray `"delays"`/`"delay"` and `"intervals"`/`"interval"` aliases.
        let delays_arr = settings
            .get("delays")
            .or_else(|| settings.get("intervals"))
            .and_then(|v| v.as_array());
        let delay_single = settings.get("delay").or_else(|| settings.get("interval"));

        let delays = if let Some(arr) = delays_arr {
            if arr.is_empty() {
                vec![Int32Range::new(0, 0)]
            } else {
                let mut v = Vec::with_capacity(arr.len());
                for item in arr {
                    v.push(Int32Range::from_json(Some(item))?);
                }
                v
            }
        } else if delay_single.is_some() {
            vec![Int32Range::from_json(delay_single)?]
        } else {
            vec![Int32Range::new(0, 0)]
        };

        for d in &delays {
            if d.from < 0 {
                return Err(ScError::Config("fragment delay cannot be negative".into()));
            }
        }

        let max_split = Int32Range::from_json(settings.get("maxSplit"))?;

        Ok(Self {
            mode,
            lengths,
            delays,
            max_split,
        })
    }

    fn merge_tls_hello_segments(&self) -> bool {
        self.delays.len() == 1 && self.delays[0].to == 0
    }

    fn sample_length(&self, seg_idx: usize) -> usize {
        let r = self.lengths[seg_idx.min(self.lengths.len() - 1)];
        // Note: if r.from == r.to, sample() returns r.from; if r.to > r.from, inclusive/half-open:
        // In Xray `RandBetween(r.From, r.To)` returns `[r.From, r.To)` (or `r.From` if `To <= From + 1`),
        // which is always >= 1 because `r.from >= 1`.
        r.sample().max(1) as usize
    }

    fn sample_delay_ms(&self, seg_idx: usize) -> u64 {
        let r = self.delays[seg_idx.min(self.delays.len() - 1)];
        if r.to <= 0 {
            0
        } else {
            r.sample().max(0) as u64
        }
    }
}

struct PendingFragmentWrite {
    orig_len: usize,
    segments: VecDeque<(Vec<u8>, u64)>,
    cur_buf: Vec<u8>,
    cur_pos: usize,
    cur_delay_ms: u64,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

pub struct FragmentStream {
    inner: BoxStream,
    cfg: FragmentConfig,
    write_count: u64,
    pending: Option<PendingFragmentWrite>,
}

impl FragmentStream {
    pub fn new(inner: BoxStream, cfg: FragmentConfig) -> Self {
        Self {
            inner,
            cfg,
            write_count: 0,
            pending: None,
        }
    }

    fn build_segments(&self, buf: &[u8]) -> Option<VecDeque<(Vec<u8>, u64)>> {
        if buf.is_empty() {
            return None;
        }
        let max_split = if self.cfg.max_split.to > 0 {
            self.cfg.max_split.sample().max(0) as usize
        } else {
            0
        };

        match self.cfg.mode {
            FragmentPacketsMode::TlsHello => {
                if self.write_count != 1 || buf.len() <= 5 || buf[0] != 0x16 {
                    return None;
                }
                let rec_body_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                let record_len = 5 + rec_body_len;
                if buf.len() < record_len || rec_body_len == 0 {
                    return None;
                }

                let data = &buf[5..record_len];
                let mut segments = VecDeque::new();
                let merge = self.cfg.merge_tls_hello_segments();
                let mut merged_hello = if merge {
                    Vec::with_capacity(record_len + 64)
                } else {
                    Vec::new()
                };

                let mut from = 0usize;
                let mut split_num = 0usize;
                while from < data.len() {
                    let step = self.cfg.sample_length(split_num);
                    let mut to = from.saturating_add(step);
                    if to > data.len() || (max_split > 0 && split_num + 1 >= max_split) {
                        to = data.len();
                    }
                    let chunk = &data[from..to];
                    let l = chunk.len() as u16;
                    if merge {
                        merged_hello.extend_from_slice(&[
                            buf[0],
                            buf[1],
                            buf[2],
                            (l >> 8) as u8,
                            (l & 0xff) as u8,
                        ]);
                        merged_hello.extend_from_slice(chunk);
                    } else {
                        let mut rec = Vec::with_capacity(5 + chunk.len());
                        rec.extend_from_slice(&[
                            buf[0],
                            buf[1],
                            buf[2],
                            (l >> 8) as u8,
                            (l & 0xff) as u8,
                        ]);
                        rec.extend_from_slice(chunk);
                        let delay_ms = self.cfg.sample_delay_ms(split_num);
                        segments.push_back((rec, delay_ms));
                    }
                    from = to;
                    split_num += 1;
                }

                if merge {
                    segments.push_back((merged_hello, 0));
                }
                if buf.len() > record_len {
                    segments.push_back((buf[record_len..].to_vec(), 0));
                }
                Some(segments)
            }
            FragmentPacketsMode::All => Some(self.split_raw_bytes(buf, max_split)),
            FragmentPacketsMode::Range { from, to } => {
                if self.write_count < from || self.write_count > to {
                    None
                } else {
                    Some(self.split_raw_bytes(buf, max_split))
                }
            }
        }
    }

    fn split_raw_bytes(&self, buf: &[u8], max_split: usize) -> VecDeque<(Vec<u8>, u64)> {
        let mut segments = VecDeque::new();
        let mut from = 0usize;
        let mut split_num = 0usize;
        while from < buf.len() {
            let step = self.cfg.sample_length(split_num);
            let mut to = from.saturating_add(step);
            if to > buf.len() || (max_split > 0 && split_num + 1 >= max_split) {
                to = buf.len();
            }
            let delay_ms = self.cfg.sample_delay_ms(split_num);
            segments.push_back((buf[from..to].to_vec(), delay_ms));
            from = to;
            split_num += 1;
        }
        segments
    }

    fn drive_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        loop {
            let Some(pending) = self.pending.as_mut() else {
                return Poll::Ready(Ok(0));
            };

            if pending.cur_pos < pending.cur_buf.len() {
                match Pin::new(&mut self.inner).poll_write(cx, &pending.cur_buf[pending.cur_pos..])
                {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        self.pending = None;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(0)) => {
                        self.pending = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "fragment write returned 0 bytes",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        pending.cur_pos += n;
                        if pending.cur_pos == pending.cur_buf.len() && pending.cur_delay_ms > 0 {
                            let delay = Duration::from_millis(pending.cur_delay_ms);
                            pending.cur_delay_ms = 0;
                            pending.sleep = Some(Box::pin(tokio::time::sleep(delay)));
                        }
                        continue;
                    }
                }
            }

            if let Some(sleep) = pending.sleep.as_mut() {
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {
                        pending.sleep = None;
                    }
                }
            }

            if let Some((next_buf, delay_ms)) = pending.segments.pop_front() {
                pending.cur_buf = next_buf;
                pending.cur_pos = 0;
                pending.cur_delay_ms = delay_ms;
                continue;
            }

            let orig_len = pending.orig_len;
            self.pending = None;
            return Poll::Ready(Ok(orig_len));
        }
    }
}

impl AsyncRead for FragmentStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FragmentStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.pending.is_none() {
            self.write_count = self.write_count.saturating_add(1);
            if let Some(segments) = self.build_segments(buf) {
                self.pending = Some(PendingFragmentWrite {
                    orig_len: buf.len(),
                    segments,
                    cur_buf: Vec::new(),
                    cur_pos: 0,
                    cur_delay_ms: 0,
                    sleep: None,
                });
            } else {
                return Pin::new(&mut self.inner).poll_write(cx, buf);
            }
        }
        self.drive_pending(cx)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending.is_some() {
            match self.drive_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending.is_some() {
            match self.drive_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for FragmentStream {
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.inner.negotiated_alpn()
    }

    fn supports_vision_splice(&self) -> bool {
        self.inner.supports_vision_splice()
    }

    fn try_detach_for_vision(&mut self) -> Option<DetachedRawTcp> {
        self.inner.try_detach_for_vision()
    }
}

// ============================================================================
// TCP `header-custom` Mask (`03-transports-finalmask.md` §4.6)
// ============================================================================

const HEADER_STATE_TTL: Duration = Duration::from_secs(5);
const MAX_HEADER_STATE_ENTRIES: usize = 128;
const MAX_HEADER_STATE_BYTES: usize = 16 * 1024;

type HeaderVarMap = HashMap<String, Vec<u8>>;
type HeaderStateEntry = (Instant, HeaderVarMap);

static HEADER_CUSTOM_STATE_STORE: LazyLock<Mutex<HashMap<String, HeaderStateEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn load_saved_vars(key: &str) -> HeaderVarMap {
    let mut store = HEADER_CUSTOM_STATE_STORE.lock();
    let now = Instant::now();
    store.retain(|_, (ts, _)| now.duration_since(*ts) < HEADER_STATE_TTL);
    store
        .get(key)
        .map(|(_, vars)| vars.clone())
        .unwrap_or_default()
}

fn save_vars(key: String, vars: HeaderVarMap) {
    if vars.is_empty() {
        return;
    }
    let total_bytes: usize = vars.iter().map(|(k, v)| k.len() + v.len()).sum();
    if total_bytes > MAX_HEADER_STATE_BYTES {
        return;
    }
    let mut store = HEADER_CUSTOM_STATE_STORE.lock();
    let now = Instant::now();
    store.retain(|_, (ts, _)| now.duration_since(*ts) < HEADER_STATE_TTL);
    if !store.contains_key(&key) && store.len() >= MAX_HEADER_STATE_ENTRIES
        && let Some(oldest_key) = store
            .iter()
            .min_by_key(|(_, (ts, _))| *ts)
            .map(|(k, _)| k.clone())
    {
        store.remove(&oldest_key);
    }
    store.insert(key, (now, vars));
}

pub fn parse_byte_slice(data: &Value, typ: &str) -> Result<Vec<u8>> {
    match typ.trim().to_ascii_lowercase().as_str() {
        "" | "array" => match data {
            Value::Null => Ok(Vec::new()),
            Value::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for v in arr {
                    let b = v.as_u64().ok_or_else(|| {
                        ScError::Config(format!("invalid byte value in array: {v}"))
                    })?;
                    if b > 255 {
                        return Err(ScError::Config(format!("byte out of u8 range: {b}")));
                    }
                    out.push(b as u8);
                }
                Ok(out)
            }
            Value::String(s) => base64::engine::general_purpose::STANDARD
                .decode(s)
                .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
                .map_err(|e| ScError::Config(format!("invalid base64 in byte slice: {e}"))),
            other => Err(ScError::Config(format!(
                "invalid packet value for array type: {other}"
            ))),
        },
        "str" | "string" => {
            let s = data
                .as_str()
                .ok_or_else(|| ScError::Config("expected string for type=str".into()))?;
            Ok(s.as_bytes().to_vec())
        }
        "hex" => {
            let s = data
                .as_str()
                .ok_or_else(|| ScError::Config("expected string for type=hex".into()))?;
            hex::decode(s.trim())
                .map_err(|e| ScError::Config(format!("invalid hex packet literal: {e}")))
        }
        "base64" => {
            let s = data
                .as_str()
                .ok_or_else(|| ScError::Config("expected string for type=base64".into()))?;
            base64::engine::general_purpose::STANDARD
                .decode(s.trim())
                .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s.trim()))
                .map_err(|e| ScError::Config(format!("invalid base64 packet literal: {e}")))
        }
        other => Err(ScError::Config(format!(
            "unknown header-custom byte encoding type: {other}"
        ))),
    }
}

fn is_valid_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[derive(Clone, Debug)]
enum TransformArg {
    Bytes(Vec<u8>),
    U64(u64),
    Reuse(String),
    Metadata(String),
    Transform(Box<CustomTransform>),
}

impl TransformArg {
    fn from_json(v: &Value) -> Result<Self> {
        let obj = v
            .as_object()
            .ok_or_else(|| ScError::Config("transform arg must be an object".into()))?;
        let mut count = 0usize;
        if obj.get("bytes").is_some_and(|x| !x.is_null()) {
            count += 1;
        }
        if obj.get("u64").is_some_and(|x| !x.is_null()) {
            count += 1;
        }
        if obj.get("reuse").is_some_and(|x| !x.is_null()) {
            count += 1;
        }
        if obj.get("metadata").is_some_and(|x| !x.is_null()) {
            count += 1;
        }
        if obj.get("transform").is_some_and(|x| !x.is_null()) {
            count += 1;
        }
        if count != 1 {
            return Err(ScError::Config(
                "transform arg must set exactly one of bytes/u64/reuse/metadata/transform".into(),
            ));
        }

        if let Some(b_val) = obj.get("bytes").filter(|x| !x.is_null()) {
            let typ = obj.get("type").and_then(|t| t.as_str()).unwrap_or("array");
            return Ok(Self::Bytes(parse_byte_slice(b_val, typ)?));
        }
        if let Some(u_val) = obj.get("u64").filter(|x| !x.is_null()) {
            let n = u_val
                .as_u64()
                .ok_or_else(|| ScError::Config(format!("invalid u64 in transform arg: {u_val}")))?;
            return Ok(Self::U64(n));
        }
        if let Some(r_val) = obj.get("reuse").filter(|x| !x.is_null()) {
            let name = r_val
                .as_str()
                .ok_or_else(|| ScError::Config("reuse must be a string".into()))?;
            if !is_valid_var_name(name) {
                return Err(ScError::Config(format!("invalid reuse var name: {name}")));
            }
            return Ok(Self::Reuse(name.to_string()));
        }
        if let Some(m_val) = obj.get("metadata").filter(|x| !x.is_null()) {
            let name = m_val
                .as_str()
                .ok_or_else(|| ScError::Config("metadata must be a string".into()))?;
            return Ok(Self::Metadata(name.to_string()));
        }
        if let Some(t_val) = obj.get("transform").filter(|x| !x.is_null()) {
            return Ok(Self::Transform(Box::new(CustomTransform::from_json(
                t_val,
            )?)));
        }
        unreachable!()
    }
}

#[derive(Clone, Debug)]
struct CustomTransform {
    op: String,
    args: Vec<TransformArg>,
}

impl CustomTransform {
    fn from_json(v: &Value) -> Result<Self> {
        let obj = v
            .as_object()
            .ok_or_else(|| ScError::Config("transform must be an object".into()))?;
        let op = obj
            .get("op")
            .and_then(|x| x.as_str())
            .ok_or_else(|| ScError::Config("transform missing op".into()))?
            .trim()
            .to_ascii_lowercase();
        let args_json = obj
            .get("args")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default();
        let mut args = Vec::with_capacity(args_json.len());
        for a in &args_json {
            args.push(TransformArg::from_json(a)?);
        }
        Ok(Self { op, args })
    }

    fn eval_bytes(&self, ctx: &EvalContext) -> io::Result<Vec<u8>> {
        match self.op.as_str() {
            "concat" => {
                let mut out = Vec::new();
                for a in &self.args {
                    out.extend_from_slice(&eval_arg_bytes(a, ctx)?);
                }
                Ok(out)
            }
            "slice" => {
                if self.args.len() != 3 {
                    return Err(auth_err("slice requires 3 args"));
                }
                let src = eval_arg_bytes(&self.args[0], ctx)?;
                let offset = eval_arg_u64(&self.args[1], ctx)? as usize;
                let len = eval_arg_u64(&self.args[2], ctx)? as usize;
                let end = offset
                    .checked_add(len)
                    .filter(|&e| e <= src.len())
                    .ok_or_else(|| auth_err("slice out of bounds"))?;
                Ok(src[offset..end].to_vec())
            }
            "be16" => {
                let v = self.single_u64(ctx)?;
                let v16 = u16::try_from(v).map_err(|_| auth_err("be16 overflow"))?;
                Ok(v16.to_be_bytes().to_vec())
            }
            "be32" => {
                let v = self.single_u64(ctx)?;
                let v32 = u32::try_from(v).map_err(|_| auth_err("be32 overflow"))?;
                Ok(v32.to_be_bytes().to_vec())
            }
            "le16" => {
                let v = self.single_u64(ctx)?;
                let v16 = u16::try_from(v).map_err(|_| auth_err("le16 overflow"))?;
                Ok(v16.to_le_bytes().to_vec())
            }
            "le32" => {
                let v = self.single_u64(ctx)?;
                let v32 = u32::try_from(v).map_err(|_| auth_err("le32 overflow"))?;
                Ok(v32.to_le_bytes().to_vec())
            }
            "le64" => {
                let v = self.single_u64(ctx)?;
                Ok(v.to_le_bytes().to_vec())
            }
            "pad" => {
                if self.args.len() != 3 {
                    return Err(auth_err("pad requires 3 args"));
                }
                let mut src = eval_arg_bytes(&self.args[0], ctx)?;
                let target = eval_arg_u64(&self.args[1], ctx)? as usize;
                let fill = eval_arg_bytes(&self.args[2], ctx)?;
                if src.len() < target {
                    if fill.is_empty() {
                        return Err(auth_err("pad fill bytes cannot be empty"));
                    }
                    let mut idx = 0usize;
                    while src.len() < target {
                        src.push(fill[idx % fill.len()]);
                        idx += 1;
                    }
                }
                Ok(src)
            }
            "truncate" => {
                if self.args.len() != 2 {
                    return Err(auth_err("truncate requires 2 args"));
                }
                let mut src = eval_arg_bytes(&self.args[0], ctx)?;
                let len = eval_arg_u64(&self.args[1], ctx)? as usize;
                if src.len() < len {
                    return Err(auth_err("truncate length exceeds input"));
                }
                src.truncate(len);
                Ok(src)
            }
            other => Err(auth_err(&format!("unsupported byte transform op: {other}"))),
        }
    }

    fn eval_u64(&self, ctx: &EvalContext) -> io::Result<u64> {
        if self.args.len() != 2 {
            return Err(auth_err("numeric transform op requires 2 args"));
        }
        let a = eval_arg_u64(&self.args[0], ctx)?;
        let b = eval_arg_u64(&self.args[1], ctx)?;
        match self.op.as_str() {
            "add" => Ok(a.wrapping_add(b)),
            "sub" => Ok(a.wrapping_sub(b)),
            "and" => Ok(a & b),
            "or" => Ok(a | b),
            "shl" => Ok(if b >= 64 { 0 } else { a << b }),
            "shr" => Ok(if b >= 64 { 0 } else { a >> b }),
            "xor16" => Ok((a ^ b) & 0xFFFF),
            "xor32" => Ok((a ^ b) & 0xFFFF_FFFF),
            other => Err(auth_err(&format!("unsupported u64 transform op: {other}"))),
        }
    }

    fn single_u64(&self, ctx: &EvalContext) -> io::Result<u64> {
        if self.args.len() != 1 {
            return Err(auth_err("transform op requires 1 arg"));
        }
        eval_arg_u64(&self.args[0], ctx)
    }

    fn measure_len(&self, ctx: &EvalContext) -> io::Result<usize> {
        match self.op.as_str() {
            "concat" => {
                let mut sum = 0usize;
                for a in &self.args {
                    sum = sum
                        .checked_add(measure_arg_len(a, ctx)?)
                        .ok_or_else(|| auth_err("concat length overflow"))?;
                }
                Ok(sum)
            }
            "slice" => match self.args.get(2) {
                Some(TransformArg::U64(n)) => Ok(*n as usize),
                _ => Err(auth_err("slice length must be literal u64 on read")),
            },
            "be16" | "le16" => Ok(2),
            "be32" | "le32" => Ok(4),
            "le64" => Ok(8),
            "pad" => match self.args.get(1) {
                Some(TransformArg::U64(n)) => Ok(*n as usize),
                _ => Err(auth_err("pad target must be literal u64 on read")),
            },
            "truncate" => match self.args.get(1) {
                Some(TransformArg::U64(n)) => Ok(*n as usize),
                _ => Err(auth_err("truncate length must be literal u64 on read")),
            },
            other => Err(auth_err(&format!(
                "cannot measure transform op on read: {other}"
            ))),
        }
    }
}

fn eval_arg_bytes(arg: &TransformArg, ctx: &EvalContext) -> io::Result<Vec<u8>> {
    match arg {
        TransformArg::Bytes(b) => Ok(b.clone()),
        TransformArg::Reuse(name) => ctx
            .vars
            .get(name)
            .cloned()
            .ok_or_else(|| auth_err(&format!("undefined reuse variable: {name}"))),
        TransformArg::Transform(t) => t.eval_bytes(ctx),
        _ => Err(auth_err("expected byte-producing transform arg")),
    }
}

fn eval_arg_u64(arg: &TransformArg, ctx: &EvalContext) -> io::Result<u64> {
    match arg {
        TransformArg::U64(v) => Ok(*v),
        TransformArg::Metadata(name) => ctx
            .metadata
            .get(name.as_str())
            .copied()
            .ok_or_else(|| auth_err(&format!("unavailable metadata field: {name}"))),
        TransformArg::Transform(t) => t.eval_u64(ctx),
        TransformArg::Reuse(name) => {
            let bytes = ctx
                .vars
                .get(name)
                .ok_or_else(|| auth_err(&format!("undefined reuse variable: {name}")))?;
            match bytes.len() {
                1 => Ok(bytes[0] as u64),
                2 => Ok(u16::from_be_bytes([bytes[0], bytes[1]]) as u64),
                4 => Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64),
                8 => Ok(u64::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ])),
                _ => Err(auth_err("reuse variable has unsupported integer width")),
            }
        }
        TransformArg::Bytes(_) => Err(auth_err("expected u64 transform arg")),
    }
}

fn measure_arg_len(arg: &TransformArg, ctx: &EvalContext) -> io::Result<usize> {
    match arg {
        TransformArg::Bytes(b) => Ok(b.len()),
        TransformArg::Reuse(name) => ctx
            .vars
            .get(name)
            .map(Vec::len)
            .ok_or_else(|| auth_err(&format!("undefined reuse variable: {name}"))),
        TransformArg::Transform(t) => t.measure_len(ctx),
        _ => Err(auth_err("cannot measure non-byte transform arg")),
    }
}

fn auth_err(detail: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("header auth failed: {detail}"),
    )
}

#[derive(Clone, Debug)]
enum TcpItemBody {
    Empty,
    Packet(Vec<u8>),
    Rand { len: usize, range: (u8, u8) },
    Reuse(String),
    Transform(CustomTransform),
}

#[derive(Clone, Debug)]
struct TcpItem {
    delay: Int32Range,
    body: TcpItemBody,
    capture: Option<String>,
}

impl TcpItem {
    fn from_json(v: &Value) -> Result<Self> {
        let obj = v
            .as_object()
            .ok_or_else(|| ScError::Config("header-custom TCPItem must be an object".into()))?;
        let delay = Int32Range::from_json(obj.get("delay"))?;
        if delay.from < 0 {
            return Err(ScError::Config(
                "header-custom delay cannot be negative".into(),
            ));
        }

        let typ = obj.get("type").and_then(|x| x.as_str()).unwrap_or("array");
        let packet_bytes = if let Some(pkt_val) = obj.get("packet").filter(|x| !x.is_null()) {
            let b = parse_byte_slice(pkt_val, typ)?;
            if b.is_empty() { None } else { Some(b) }
        } else {
            None
        };

        let rand_len = obj.get("rand").and_then(|x| x.as_i64()).unwrap_or(0);
        if rand_len < 0 {
            return Err(ScError::Config(
                "header-custom rand cannot be negative".into(),
            ));
        }
        let rand_len = rand_len as usize;

        let rand_range_cfg = if let Some(rr) = obj.get("randRange").filter(|x| !x.is_null()) {
            let r = Int32Range::from_json(Some(rr))?;
            if r.from < 0 || r.to > 255 {
                return Err(ScError::Config(
                    "header-custom randRange must be within 0..=255".into(),
                ));
            }
            (r.from as u8, r.to as u8)
        } else {
            (0u8, 255u8)
        };

        let reuse = obj
            .get("reuse")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(ref name) = reuse
            && !is_valid_var_name(name)
        {
            return Err(ScError::Config(format!(
                "invalid header-custom reuse var: {name}"
            )));
        }

        let transform = if let Some(t_val) = obj.get("transform").filter(|x| !x.is_null()) {
            Some(CustomTransform::from_json(t_val)?)
        } else {
            None
        };

        let capture = obj
            .get("capture")
            .or_else(|| obj.get("save"))
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(ref name) = capture
            && !is_valid_var_name(name)
        {
            return Err(ScError::Config(format!(
                "invalid header-custom capture var: {name}"
            )));
        }

        let mut body_count = 0usize;
        if packet_bytes.is_some() {
            body_count += 1;
        }
        if rand_len > 0 {
            body_count += 1;
        }
        if reuse.is_some() {
            body_count += 1;
        }
        if transform.is_some() {
            body_count += 1;
        }
        if body_count > 1 {
            return Err(ScError::Config(
                "header-custom item may set at most one of packet/rand/reuse/transform".into(),
            ));
        }
        if capture.is_some() && body_count == 0 {
            return Err(ScError::Config(
                "header-custom item with capture must produce or match bytes".into(),
            ));
        }

        let body = if let Some(pkt) = packet_bytes {
            TcpItemBody::Packet(pkt)
        } else if rand_len > 0 {
            TcpItemBody::Rand {
                len: rand_len,
                range: rand_range_cfg,
            }
        } else if let Some(name) = reuse {
            TcpItemBody::Reuse(name)
        } else if let Some(t) = transform {
            TcpItemBody::Transform(t)
        } else {
            TcpItemBody::Empty
        };

        Ok(Self {
            delay,
            body,
            capture,
        })
    }
}

#[derive(Clone, Debug)]
pub struct HeaderCustomTcpConfig {
    clients: Vec<Vec<TcpItem>>,
    servers: Vec<Vec<TcpItem>>,
}

impl HeaderCustomTcpConfig {
    pub fn from_settings(settings: &Value) -> Result<Self> {
        let clients = parse_sequences(settings.get("clients"), settings.get("client"))?;
        let servers = parse_sequences(settings.get("servers"), settings.get("server"))?;
        Ok(Self { clients, servers })
    }
}

fn parse_sequences(plural: Option<&Value>, singular: Option<&Value>) -> Result<Vec<Vec<TcpItem>>> {
    if let Some(arr) = plural.and_then(|v| v.as_array()) {
        let mut seqs = Vec::with_capacity(arr.len());
        for seq_val in arr {
            let items_arr = seq_val.as_array().ok_or_else(|| {
                ScError::Config("header-custom sequence must be an array of items".into())
            })?;
            let mut items = Vec::with_capacity(items_arr.len());
            for item_val in items_arr {
                items.push(TcpItem::from_json(item_val)?);
            }
            seqs.push(items);
        }
        Ok(seqs)
    } else if let Some(arr) = singular.and_then(|v| v.as_array()) {
        let mut items = Vec::with_capacity(arr.len());
        for item_val in arr {
            items.push(TcpItem::from_json(item_val)?);
        }
        if items.is_empty() {
            Ok(Vec::new())
        } else {
            Ok(vec![items])
        }
    } else {
        Ok(Vec::new())
    }
}

struct EvalContext {
    state_key: String,
    metadata: HashMap<&'static str, u64>,
    vars: HashMap<String, Vec<u8>>,
}

impl EvalContext {
    fn new(local_addr: SocketAddr, remote_addr: SocketAddr) -> Self {
        let state_key = format!("{local_addr}|{remote_addr}");
        let vars = load_saved_vars(&state_key);
        let mut metadata = HashMap::new();
        let lp = local_addr.port() as u64;
        let rp = remote_addr.port() as u64;
        metadata.insert("local_port", lp);
        metadata.insert("dst_port_u16", lp);
        metadata.insert("remote_port", rp);
        metadata.insert("src_port_u16", rp);
        if let IpAddr::V4(ip4) = local_addr.ip() {
            let v = u32::from_be_bytes(ip4.octets()) as u64;
            metadata.insert("local_ip4_u32", v);
            metadata.insert("dst_ip4_u32", v);
        }
        if let IpAddr::V4(ip4) = remote_addr.ip() {
            let v = u32::from_be_bytes(ip4.octets()) as u64;
            metadata.insert("remote_ip4_u32", v);
            metadata.insert("src_ip4_u32", v);
        }
        Self {
            state_key,
            metadata,
            vars,
        }
    }
}

enum HandshakeAction {
    ClientSeq(Vec<TcpItem>),
    ServerSeq(Vec<TcpItem>),
}

type PendingServerItem = (TcpItem, Vec<u8>, usize, Option<Vec<u8>>);

enum ActiveAction {
    None,
    WritingClient {
        chunks: VecDeque<(u64, Vec<u8>)>, // (delay_before_ms, bytes)
        cur_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
        cur_bytes: Vec<u8>,
        cur_pos: usize,
        flushing: bool,
    },
    ReadingServer {
        items: VecDeque<TcpItem>,
        cur_item: Option<PendingServerItem>,
    },
}

struct RunningHandshake {
    ctx: EvalContext,
    actions: VecDeque<HandshakeAction>,
    active: ActiveAction,
}

enum HeaderHandshakeState {
    NotStarted {
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
    },
    Running(Box<RunningHandshake>),
    Authenticated,
    Failed,
}

pub struct HeaderCustomStream {
    inner: BoxStream,
    cfg: HeaderCustomTcpConfig,
    state: HeaderHandshakeState,
    read_waker: Option<Waker>,
}

impl HeaderCustomStream {
    pub fn new(
        inner: BoxStream,
        cfg: HeaderCustomTcpConfig,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
    ) -> Self {
        let state = if cfg.clients.is_empty() && cfg.servers.is_empty() {
            HeaderHandshakeState::Authenticated
        } else {
            HeaderHandshakeState::NotStarted {
                local_addr,
                remote_addr,
            }
        };
        Self {
            inner,
            cfg,
            state,
            read_waker: None,
        }
    }

    fn wake_reader(&mut self) {
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
    }

    fn start_handshake(&mut self, local_addr: SocketAddr, remote_addr: SocketAddr) {
        let ctx = EvalContext::new(local_addr, remote_addr);
        let mut actions = VecDeque::new();
        let mut j = 0usize;
        for c_seq in &self.cfg.clients {
            actions.push_back(HandshakeAction::ClientSeq(c_seq.clone()));
            if j < self.cfg.servers.len() {
                actions.push_back(HandshakeAction::ServerSeq(self.cfg.servers[j].clone()));
                j += 1;
            }
        }
        while j < self.cfg.servers.len() {
            actions.push_back(HandshakeAction::ServerSeq(self.cfg.servers[j].clone()));
            j += 1;
        }
        self.state = HeaderHandshakeState::Running(Box::new(RunningHandshake {
            ctx,
            actions,
            active: ActiveAction::None,
        }));
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let HeaderHandshakeState::NotStarted {
            local_addr,
            remote_addr,
        } = self.state
        {
            self.start_handshake(local_addr, remote_addr);
        }

        loop {
            match &mut self.state {
                HeaderHandshakeState::Authenticated => return Poll::Ready(Ok(())),
                HeaderHandshakeState::Failed => {
                    return Poll::Ready(Err(auth_err("handshake previously failed")));
                }
                HeaderHandshakeState::NotStarted { .. } => unreachable!(),
                HeaderHandshakeState::Running(hs) => match &mut hs.active {
                    ActiveAction::None => {
                        let Some(next_action) = hs.actions.pop_front() else {
                            let state_key = hs.ctx.state_key.clone();
                            let vars = std::mem::take(&mut hs.ctx.vars);
                            save_vars(state_key, vars);
                            self.state = HeaderHandshakeState::Authenticated;
                            self.wake_reader();
                            return Poll::Ready(Ok(()));
                        };
                        match next_action {
                            HandshakeAction::ClientSeq(items) => {
                                match prepare_client_chunks(&items, &mut hs.ctx) {
                                    Ok(chunks) => {
                                        hs.active = ActiveAction::WritingClient {
                                            chunks,
                                            cur_sleep: None,
                                            cur_bytes: Vec::new(),
                                            cur_pos: 0,
                                            flushing: false,
                                        };
                                    }
                                    Err(e) => {
                                        self.state = HeaderHandshakeState::Failed;
                                        self.wake_reader();
                                        return Poll::Ready(Err(e));
                                    }
                                }
                            }
                            HandshakeAction::ServerSeq(items) => {
                                hs.active = ActiveAction::ReadingServer {
                                    items: items.into(),
                                    cur_item: None,
                                };
                            }
                        }
                    }
                    ActiveAction::WritingClient {
                        chunks,
                        cur_sleep,
                        cur_bytes,
                        cur_pos,
                        flushing,
                    } => {
                        if let Some(sleep) = cur_sleep.as_mut() {
                            match sleep.as_mut().poll(cx) {
                                Poll::Pending => return Poll::Pending,
                                Poll::Ready(()) => {
                                    *cur_sleep = None;
                                }
                            }
                        }
                        if *cur_pos < cur_bytes.len() {
                            match Pin::new(&mut self.inner).poll_write(cx, &cur_bytes[*cur_pos..]) {
                                Poll::Pending => return Poll::Pending,
                                Poll::Ready(Err(e)) => {
                                    self.state = HeaderHandshakeState::Failed;
                                    self.wake_reader();
                                    return Poll::Ready(Err(e));
                                }
                                Poll::Ready(Ok(0)) => {
                                    self.state = HeaderHandshakeState::Failed;
                                    self.wake_reader();
                                    return Poll::Ready(Err(auth_err("write zero")));
                                }
                                Poll::Ready(Ok(n)) => {
                                    *cur_pos += n;
                                    continue;
                                }
                            }
                        }
                        if *flushing {
                            match Pin::new(&mut self.inner).poll_flush(cx) {
                                Poll::Pending => return Poll::Pending,
                                Poll::Ready(Err(e)) => {
                                    self.state = HeaderHandshakeState::Failed;
                                    self.wake_reader();
                                    return Poll::Ready(Err(e));
                                }
                                Poll::Ready(Ok(())) => {
                                    *flushing = false;
                                    hs.active = ActiveAction::None;
                                    continue;
                                }
                            }
                        }
                        if let Some((delay_ms, bytes)) = chunks.pop_front() {
                            if delay_ms > 0 {
                                *cur_sleep = Some(Box::pin(tokio::time::sleep(
                                    Duration::from_millis(delay_ms),
                                )));
                            }
                            *cur_bytes = bytes;
                            *cur_pos = 0;
                            continue;
                        } else {
                            *flushing = true;
                            continue;
                        }
                    }
                    ActiveAction::ReadingServer { items, cur_item } => {
                        if cur_item.is_none() {
                            let Some(item) = items.pop_front() else {
                                hs.active = ActiveAction::None;
                                continue;
                            };
                            match prepare_server_item(&item, &hs.ctx) {
                                Ok((len, expected)) => {
                                    if len == 0 {
                                        continue;
                                    }
                                    *cur_item = Some((item, vec![0u8; len], 0, expected));
                                }
                                Err(e) => {
                                    self.state = HeaderHandshakeState::Failed;
                                    self.wake_reader();
                                    return Poll::Ready(Err(e));
                                }
                            }
                        }

                        let Some((item, buf, filled, expected)) = cur_item.as_mut() else {
                            continue;
                        };
                        while *filled < buf.len() {
                            let mut rbuf = ReadBuf::new(&mut buf[*filled..]);
                            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                                Poll::Pending => return Poll::Pending,
                                Poll::Ready(Err(e)) => {
                                    self.state = HeaderHandshakeState::Failed;
                                    self.wake_reader();
                                    return Poll::Ready(Err(e));
                                }
                                Poll::Ready(Ok(())) => {
                                    let n = rbuf.filled().len();
                                    if n == 0 {
                                        self.state = HeaderHandshakeState::Failed;
                                        self.wake_reader();
                                        return Poll::Ready(Err(auth_err(
                                            "unexpected EOF reading server header",
                                        )));
                                    }
                                    *filled += n;
                                }
                            }
                        }

                        if let Some(exp) = expected
                            && buf.as_slice() != exp.as_slice()
                        {
                            self.state = HeaderHandshakeState::Failed;
                            self.wake_reader();
                            return Poll::Ready(Err(auth_err(
                                "server header bytes did not match expected sequence",
                            )));
                        }

                        if let Some(ref save_name) = item.capture {
                            hs.ctx.vars.insert(save_name.clone(), buf.clone());
                        }
                        *cur_item = None;
                    }
                },
            }
        }
    }
}

fn prepare_client_chunks(
    items: &[TcpItem],
    ctx: &mut EvalContext,
) -> io::Result<VecDeque<(u64, Vec<u8>)>> {
    let mut chunks = VecDeque::new();
    let mut merged = Vec::new();
    let mut pending_delay_ms = 0u64;

    for item in items {
        if item.delay.to > 0 {
            let d = item.delay.sample().max(0) as u64;
            if d > 0 {
                if !merged.is_empty() || pending_delay_ms > 0 {
                    chunks.push_back((pending_delay_ms, std::mem::take(&mut merged)));
                }
                pending_delay_ms = d;
            }
        }

        let produced = match &item.body {
            TcpItemBody::Empty => Vec::new(),
            TcpItemBody::Packet(b) => b.clone(),
            TcpItemBody::Rand { len, range } => {
                let mut b = vec![0u8; *len];
                rand_bytes_between(&mut b, range.0, range.1);
                b
            }
            TcpItemBody::Reuse(name) => ctx
                .vars
                .get(name)
                .cloned()
                .ok_or_else(|| auth_err(&format!("undefined reuse variable: {name}")))?,
            TcpItemBody::Transform(t) => t.eval_bytes(ctx)?,
        };

        if let Some(ref save_name) = item.capture {
            ctx.vars.insert(save_name.clone(), produced.clone());
        }
        merged.extend_from_slice(&produced);
    }

    if !merged.is_empty() || pending_delay_ms > 0 {
        chunks.push_back((pending_delay_ms, merged));
    }
    Ok(chunks)
}

fn prepare_server_item(item: &TcpItem, ctx: &EvalContext) -> io::Result<(usize, Option<Vec<u8>>)> {
    match &item.body {
        TcpItemBody::Empty => Ok((0, None)),
        TcpItemBody::Packet(b) => Ok((b.len(), Some(b.clone()))),
        TcpItemBody::Rand { len, .. } => Ok((*len, None)),
        TcpItemBody::Reuse(name) => {
            let b = ctx
                .vars
                .get(name)
                .cloned()
                .ok_or_else(|| auth_err(&format!("undefined reuse variable: {name}")))?;
            Ok((b.len(), Some(b)))
        }
        TcpItemBody::Transform(t) => {
            let len = t.measure_len(ctx)?;
            let exp = t.eval_bytes(ctx)?;
            if exp.len() != len {
                return Err(auth_err("measured transform length mismatch"));
            }
            Ok((len, Some(exp)))
        }
    }
}

impl AsyncRead for HeaderCustomStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &self.state {
            HeaderHandshakeState::Authenticated => Pin::new(&mut self.inner).poll_read(cx, buf),
            HeaderHandshakeState::Failed => Poll::Ready(Err(auth_err("header auth failed"))),
            HeaderHandshakeState::NotStarted { .. } | HeaderHandshakeState::Running(_) => {
                // Per Xray `header/custom/tcp.go`: `Read` waits for the handshake initiated by `Write`!
                self.read_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for HeaderCustomStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.poll_handshake(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.state, HeaderHandshakeState::Running(_)) {
            match self.poll_handshake(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for HeaderCustomStream {
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.inner.negotiated_alpn()
    }

    fn supports_vision_splice(&self) -> bool {
        matches!(self.state, HeaderHandshakeState::Authenticated)
            && self.inner.supports_vision_splice()
    }

    fn try_detach_for_vision(&mut self) -> Option<DetachedRawTcp> {
        if matches!(self.state, HeaderHandshakeState::Authenticated) {
            self.inner.try_detach_for_vision()
        } else {
            None
        }
    }
}

// ============================================================================
// UDP FinalMask (`udphop` outer + `salamander` inner) over `quinn::AsyncUdpSocket`
// ============================================================================

/// Returns total per-datagram byte overhead introduced by `finalmask.udp` (8 bytes per `salamander` layer, else 0).
pub fn udp_finalmask_overhead_bytes(stream_settings: Option<&StreamSettings>) -> usize {
    stream_settings
        .and_then(|ss| ss.finalmask.as_ref())
        .map(|fm| {
            fm.udp
                .iter()
                .filter(|e| e.mask_type.trim().eq_ignore_ascii_case("salamander"))
                .count()
                * SALAMANDER_SALT_LEN
        })
        .unwrap_or(0)
}

/// Wrap a raw `Arc<dyn quinn::AsyncUdpSocket>` with `udphop` (outermost, closest to OS socket)
/// and `salamander` (innermost, closest to `quinn`), inspecting both `finalmask.udp` and
/// `hysteria_settings.udphop`.
pub fn wrap_udp_finalmask_socket(
    sock: Arc<dyn AsyncUdpSocket>,
    canonical_remote: SocketAddr,
    stream_settings: Option<&StreamSettings>,
) -> Result<Arc<dyn AsyncUdpSocket>> {
    wrap_udp_finalmask_socket_with_mode(sock, canonical_remote, stream_settings, false)
}

pub fn wrap_udp_finalmask_socket_with_mode(
    mut sock: Arc<dyn AsyncUdpSocket>,
    canonical_remote: SocketAddr,
    stream_settings: Option<&StreamSettings>,
    disallow_local_os_rebind: bool,
) -> Result<Arc<dyn AsyncUdpSocket>> {
    let Some(ss) = stream_settings else {
        return Ok(sock);
    };

    let udp_masks = ss
        .finalmask
        .as_ref()
        .map(|fm| fm.udp.as_slice())
        .unwrap_or(&[]);

    // Extract udphop configs and salamander configs while enforcing composition order:
    // `udphop` OUTER (closest to OS socket) -> wrapped around `sock` FIRST,
    // `salamander` INNER (closest to quinn) -> wrapped around `sock` SECOND.
    let mut udphop_cfgs: Vec<UdpHopConfig> = Vec::new();
    let mut salamander_cfgs: Vec<SalamanderConfig> = Vec::new();

    for entry in udp_masks {
        match entry.mask_type.trim().to_ascii_lowercase().as_str() {
            "udphop" => {
                udphop_cfgs.push(UdpHopConfig::from_settings(&entry.settings)?);
            }
            "salamander" => {
                salamander_cfgs.push(SalamanderConfig::from_settings(&entry.settings)?);
            }
            other => {
                return Err(ScError::Config(format!(
                    "unsupported udp finalmask type: {other}"
                )));
            }
        }
    }

    // Fallback to `hysteria_settings.udphop` when `finalmask.udp` has no `udphop`.
    if udphop_cfgs.is_empty()
        && let Some(udphop_val) = ss
            .hysteria_settings
            .as_ref()
            .and_then(|h| h.udphop.as_ref())
            .filter(|v| !v.is_null())
    {
        udphop_cfgs.push(UdpHopConfig::from_settings(udphop_val)?);
    }

    let iface = ss
        .sockopt
        .as_ref()
        .and_then(|so| so.interface.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // 1. Outermost: `udphop`
    for hop_cfg in udphop_cfgs.into_iter().rev() {
        let mut hop = UdpHopSocket::new_with_interface(
            sock,
            canonical_remote,
            hop_cfg,
            iface.clone(),
        );
        if disallow_local_os_rebind {
            hop = hop.with_local_socket_binder(Arc::new(|| {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "local OS socket hop disabled under dialerProxy",
                ))
            }));
        }
        sock = Arc::new(hop);
    }

    // 2. Innermost: `salamander` (in reverse JSON order so index 0 is closest to quinn)
    for sal_cfg in salamander_cfgs.into_iter().rev() {
        sock = Arc::new(SalamanderSocket::new(sock, sal_cfg));
    }

    Ok(sock)
}

// ============================================================================
// UDP `salamander` (`03-transports-finalmask.md` §4.3)
// ============================================================================

const SALAMANDER_SALT_LEN: usize = 8;
const SALAMANDER_STACK_MAX_PLAIN: usize = 2048;
const SALAMANDER_STACK_BUF_LEN: usize = SALAMANDER_SALT_LEN + SALAMANDER_STACK_MAX_PLAIN;

#[derive(Clone)]
pub struct SalamanderConfig {
    password: Arc<[u8]>,
}

impl fmt::Debug for SalamanderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderConfig")
            .field("password_len", &self.password.len())
            .finish()
    }
}

impl SalamanderConfig {
    pub fn new(password: &str) -> Result<Self> {
        if password.len() < 4 {
            return Err(ScError::Config(
                "salamander password must be at least 4 bytes".into(),
            ));
        }
        Ok(Self {
            password: Arc::from(password.as_bytes()),
        })
    }

    pub fn from_settings(settings: &Value) -> Result<Self> {
        let pwd = settings
            .get("password")
            .or_else(|| settings.get("psk"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        Self::new(pwd)
    }

    #[inline]
    pub fn derive_key(&self, salt: &[u8; SALAMANDER_SALT_LEN]) -> [u8; 32] {
        let mut hasher = Blake2b256::new();
        hasher.update(&self.password);
        hasher.update(salt);
        hasher.finalize().into()
    }

    pub fn obfuscate(&self, plaintext: &[u8]) -> Vec<u8> {
        let mut salt = [0u8; SALAMANDER_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        self.obfuscate_with_salt(plaintext, &salt)
    }

    pub fn obfuscate_with_salt(
        &self,
        plaintext: &[u8],
        salt: &[u8; SALAMANDER_SALT_LEN],
    ) -> Vec<u8> {
        let mut out = vec![0u8; SALAMANDER_SALT_LEN + plaintext.len()];
        self.obfuscate_with_salt_into(plaintext, salt, &mut out);
        out
    }

    #[inline]
    pub fn obfuscate_into<'a>(&self, plaintext: &[u8], out: &'a mut [u8]) -> &'a [u8] {
        let mut salt = [0u8; SALAMANDER_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        self.obfuscate_with_salt_into(plaintext, &salt, out)
    }

    #[inline]
    pub fn obfuscate_with_salt_into<'a>(
        &self,
        plaintext: &[u8],
        salt: &[u8; SALAMANDER_SALT_LEN],
        out: &'a mut [u8],
    ) -> &'a [u8] {
        let total = SALAMANDER_SALT_LEN + plaintext.len();
        let key = self.derive_key(salt);
        out[..SALAMANDER_SALT_LEN].copy_from_slice(salt);
        for (i, &b) in plaintext.iter().enumerate() {
            out[SALAMANDER_SALT_LEN + i] = b ^ key[i & 31];
        }
        &out[..total]
    }

    pub fn deobfuscate_in_place(&self, packet: &mut [u8]) -> Option<usize> {
        if packet.len() < SALAMANDER_SALT_LEN {
            return None;
        }
        let mut salt = [0u8; SALAMANDER_SALT_LEN];
        salt.copy_from_slice(&packet[..SALAMANDER_SALT_LEN]);
        let key = self.derive_key(&salt);
        let out_len = packet.len() - SALAMANDER_SALT_LEN;
        for i in 0..out_len {
            packet[i] = packet[SALAMANDER_SALT_LEN + i] ^ key[i & 31];
        }
        Some(out_len)
    }
}

#[derive(Debug)]
pub struct SalamanderSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    cfg: SalamanderConfig,
}

impl SalamanderSocket {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, cfg: SalamanderConfig) -> Self {
        Self { inner, cfg }
    }

    #[inline]
    fn send_single_chunk(&self, transmit: &Transmit, chunk: &[u8]) -> io::Result<()> {
        if chunk.len() <= SALAMANDER_STACK_MAX_PLAIN {
            let mut stack_buf = [0u8; SALAMANDER_STACK_BUF_LEN];
            let obfs = self.cfg.obfuscate_into(chunk, &mut stack_buf);
            let sub = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: obfs,
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&sub)
        } else {
            let obfs = self.cfg.obfuscate(chunk);
            let sub = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &obfs,
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&sub)
        }
    }
}

impl AsyncUdpSocket for SalamanderSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if let Some(seg_size) = transmit.segment_size
            && seg_size > 0
            && transmit.contents.len() > seg_size
        {
            for chunk in transmit.contents.chunks(seg_size) {
                self.send_single_chunk(transmit, chunk)?;
            }
            return Ok(());
        }

        self.send_single_chunk(transmit, transmit.contents)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let count = match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(n)) => n,
            };

            let mut out_idx = 0usize;
            for idx in 0..count {
                let pkt_len = meta[idx].len;
                if pkt_len > bufs[idx].len() {
                    continue;
                }
                if let Some(plain_len) = self.cfg.deobfuscate_in_place(&mut bufs[idx][..pkt_len]) {
                    if out_idx != idx {
                        let (left, right) = bufs.split_at_mut(idx);
                        left[out_idx][..plain_len].copy_from_slice(&right[0][..plain_len]);
                        meta[out_idx] = meta[idx];
                    }
                    meta[out_idx].len = plain_len;
                    meta[out_idx].stride = plain_len;
                    out_idx += 1;
                }
                // Packets shorter than 8 bytes are silently dropped per spec!
            }

            if out_idx > 0 {
                return Poll::Ready(Ok(out_idx));
            }
            // All packets in this batch were dropped (< 8 bytes); poll again to register waker.
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

// ============================================================================
// UDP `udphop` (`03-transports-finalmask.md` §4.4 + Hysteria `udphop`)
// ============================================================================

#[derive(Clone, Debug)]
struct CidrPrefix {
    ip: IpAddr,
    prefix_len: u8,
}

impl CidrPrefix {
    fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        if let Some((ip_part, len_part)) = s.split_once('/') {
            let ip: IpAddr = ip_part
                .parse()
                .map_err(|_| ScError::Config(format!("invalid udphop IP: {s}")))?;
            let max_bits = if ip.is_ipv4() { 32 } else { 128 };
            let prefix_len: u8 = len_part
                .parse()
                .map_err(|_| ScError::Config(format!("invalid udphop CIDR prefix: {s}")))?;
            if prefix_len > max_bits {
                return Err(ScError::Config(format!(
                    "udphop CIDR prefix out of bounds: {s}"
                )));
            }
            Ok(Self { ip, prefix_len })
        } else {
            let ip: IpAddr = s
                .parse()
                .map_err(|_| ScError::Config(format!("invalid udphop IP: {s}")))?;
            let prefix_len = if ip.is_ipv4() { 32 } else { 128 };
            Ok(Self { ip, prefix_len })
        }
    }

    fn sample_ip(&self) -> IpAddr {
        match self.ip {
            IpAddr::V4(v4) => {
                if self.prefix_len >= 32 {
                    return IpAddr::V4(v4);
                }
                let orig = u32::from_be_bytes(v4.octets());
                let rand_bits: u32 = rand::thread_rng().r#gen();
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    !0u32 << (32 - self.prefix_len)
                };
                IpAddr::V4(Ipv4Addr::from((orig & mask) | (rand_bits & !mask)))
            }
            IpAddr::V6(v6) => {
                if self.prefix_len >= 128 {
                    return IpAddr::V6(v6);
                }
                let orig = u128::from_be_bytes(v6.octets());
                let rand_bits: u128 = rand::thread_rng().r#gen();
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    !0u128 << (128 - self.prefix_len)
                };
                IpAddr::V6(Ipv6Addr::from((orig & mask) | (rand_bits & !mask)))
            }
        }
    }

    fn contains(&self, candidate: IpAddr) -> bool {
        match (self.ip, candidate) {
            (IpAddr::V4(net), IpAddr::V4(cand)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = !0u32 << (32 - self.prefix_len.min(32));
                (u32::from_be_bytes(net.octets()) & mask)
                    == (u32::from_be_bytes(cand.octets()) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(cand)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = !0u128 << (128 - self.prefix_len.min(128));
                (u128::from_be_bytes(net.octets()) & mask)
                    == (u128::from_be_bytes(cand.octets()) & mask)
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct UdpHopConfig {
    port_ranges: Vec<(u16, u16)>,
    total_ports: u64,
    remote_ips: Vec<CidrPrefix>,
    interval_secs: Int32Range,
    hop_remote_periodically: bool,
    hop_local_periodically: bool,
    hop_periodically: bool,
}

impl UdpHopConfig {
    pub fn from_settings(settings: &Value) -> Result<Self> {
        let ports_val = settings
            .get("ports")
            .or_else(|| settings.get("remotePorts"));

        let port_ranges = match ports_val {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Number(n)) => {
                let p = n
                    .as_u64()
                    .and_then(|v| u16::try_from(v).ok())
                    .filter(|&p| p > 0)
                    .ok_or_else(|| ScError::Config(format!("invalid udphop port: {n}")))?;
                vec![(p, p)]
            }
            Some(Value::String(s)) => parse_port_list(s)?,
            Some(Value::Array(arr)) => {
                let mut v = Vec::new();
                for item in arr {
                    if let Some(n) = item.as_u64() {
                        let p = u16::try_from(n)
                            .ok()
                            .filter(|&p| p > 0)
                            .ok_or_else(|| ScError::Config(format!("invalid udphop port: {n}")))?;
                        v.push((p, p));
                    } else if let Some(s) = item.as_str() {
                        v.extend(parse_port_list(s)?);
                    }
                }
                v
            }
            Some(other) => {
                return Err(ScError::Config(format!(
                    "invalid udphop ports field: {other}"
                )));
            }
        };

        let total_ports: u64 = port_ranges
            .iter()
            .map(|&(a, b)| (b as u64 - a as u64) + 1)
            .sum();

        let mut remote_ips = Vec::new();
        if let Some(ips_arr) = settings.get("remoteIPs").and_then(|v| v.as_array()) {
            for ip_val in ips_arr {
                if let Some(s) = ip_val.as_str()
                    && !s.trim().is_empty()
                {
                    remote_ips.push(CidrPrefix::parse(s)?);
                }
            }
        }

        let mut interval_secs = Int32Range::from_json(settings.get("interval"))?;
        if interval_secs.from == 0 && interval_secs.to == 0 {
            interval_secs = Int32Range::new(30, 30);
        }
        if interval_secs.from < 1 {
            return Err(ScError::Config(
                "udphop interval must be at least 1 second".into(),
            ));
        }

        let mut hop_remote_periodically = true;
        let mut hop_local_periodically = false;
        if let Some(mode_val) = settings.get("mode").filter(|v| !v.is_null()) {
            let mode_str = mode_val
                .as_str()
                .ok_or_else(|| ScError::Config(format!("invalid udphop mode value: {mode_val}")))?;
            let trimmed = mode_str.trim();
            if trimmed.is_empty() {
                return Err(ScError::Config("udphop mode cannot be empty".into()));
            }
            let mut remote_periodic = false;
            let mut remote_once = false;
            let mut local_periodic = false;
            for tok in trimmed.split(',') {
                match tok.trim().to_ascii_lowercase().as_str() {
                    "intervalremote" => remote_periodic = true,
                    "intervallocal" => local_periodic = true,
                    "perconnremote" => remote_once = true,
                    other => {
                        return Err(ScError::Config(format!(
                            "invalid udphop mode token: '{other}'"
                        )));
                    }
                }
            }
            let _ = remote_once;
            hop_remote_periodically = remote_periodic;
            hop_local_periodically = local_periodic;
        }
        let hop_periodically = hop_remote_periodically || hop_local_periodically;

        Ok(Self {
            port_ranges,
            total_ports,
            remote_ips,
            interval_secs,
            hop_remote_periodically,
            hop_local_periodically,
            hop_periodically,
        })
    }

    pub fn parse_ports_and_interval(ports: &str, interval_secs: u32) -> Result<Self> {
        let port_ranges = parse_port_list(ports)?;
        if port_ranges.is_empty() {
            return Err(ScError::Config("udphop ports cannot be empty".into()));
        }
        let total_ports: u64 = port_ranges
            .iter()
            .map(|&(a, b)| (b as u64 - a as u64) + 1)
            .sum();
        let iv = if interval_secs == 0 {
            30
        } else {
            interval_secs as i32
        };
        Ok(Self {
            port_ranges,
            total_ports,
            remote_ips: Vec::new(),
            interval_secs: Int32Range::new(iv, iv),
            hop_remote_periodically: true,
            hop_local_periodically: false,
            hop_periodically: true,
        })
    }

    pub fn hops_periodically(&self) -> bool {
        self.hop_periodically
    }

    pub fn hops_remote_periodically(&self) -> bool {
        self.hop_remote_periodically
    }

    pub fn hops_local_periodically(&self) -> bool {
        self.hop_local_periodically
    }

    fn sample_port(&self, avoid: Option<u16>) -> Option<u16> {
        if self.total_ports == 0 {
            return None;
        }
        if self.total_ports == 1 {
            return Some(self.port_ranges[0].0);
        }
        let mut rng = rand::thread_rng();
        let avoid_in_ranges = avoid.is_some_and(|ap| {
            self.port_ranges
                .iter()
                .any(|&(start, end)| ap >= start && ap <= end)
        });
        let pool = if avoid_in_ranges {
            self.total_ports - 1
        } else {
            self.total_ports
        };
        let mut idx = rng.gen_range(0..pool);
        for &(start, end) in &self.port_ranges {
            let contains_avoid = avoid.is_some_and(|ap| ap >= start && ap <= end);
            let span = (end as u64 - start as u64) + 1 - u64::from(contains_avoid);
            if idx < span {
                let mut chosen = start + idx as u16;
                if let Some(ap) = avoid
                    && contains_avoid
                    && chosen >= ap
                {
                    chosen += 1;
                }
                return Some(chosen);
            }
            idx -= span;
        }
        Some(self.port_ranges[0].0)
    }

    fn sample_ip(&self, default_ip: IpAddr) -> IpAddr {
        if self.remote_ips.is_empty() {
            return default_ip;
        }
        let idx = rand::thread_rng().gen_range(0..self.remote_ips.len());
        self.remote_ips[idx].sample_ip()
    }

    fn sample_interval(&self) -> Duration {
        let secs = self.interval_secs.sample_inclusive().max(1) as u64;
        Duration::from_secs(secs)
    }

    fn matches_remote_ip(&self, addr_ip: IpAddr, canonical_ip: IpAddr) -> bool {
        if normalize_ip(addr_ip) == normalize_ip(canonical_ip) {
            return true;
        }
        self.remote_ips
            .iter()
            .any(|cidr| cidr.contains(normalize_ip(addr_ip)))
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

pub fn parse_port_list(spec: &str) -> Result<Vec<(u16, u16)>> {
    let mut ranges = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a_str, b_str)) = part.split_once('-') {
            let mut a: u16 = a_str
                .trim()
                .parse()
                .map_err(|_| ScError::Config(format!("invalid port start in '{part}'")))?;
            let mut b: u16 = b_str
                .trim()
                .parse()
                .map_err(|_| ScError::Config(format!("invalid port end in '{part}'")))?;
            if a == 0 || b == 0 {
                return Err(ScError::Config("udphop port 0 is invalid".into()));
            }
            if a > b {
                std::mem::swap(&mut a, &mut b);
            }
            ranges.push((a, b));
        } else {
            let p: u16 = part
                .parse()
                .map_err(|_| ScError::Config(format!("invalid port '{part}'")))?;
            if p == 0 {
                return Err(ScError::Config("udphop port 0 is invalid".into()));
            }
            ranges.push((p, p));
        }
    }
    if ranges.is_empty() {
        return Err(ScError::Config("udphop port list is empty".into()));
    }
    Ok(ranges)
}

pub type LocalUdpSocketBinder =
    Arc<dyn Fn() -> io::Result<Arc<dyn AsyncUdpSocket>> + Send + Sync + 'static>;

struct UdpHopState {
    current_socket: Arc<dyn AsyncUdpSocket>,
    prev_socket: Option<Arc<dyn AsyncUdpSocket>>,
    current_target: SocketAddr,
    next_hop_at: Instant,
    recv_waker: Option<Waker>,
}

pub struct UdpHopSocket {
    canonical_remote: SocketAddr,
    cfg: UdpHopConfig,
    interface: Option<String>,
    custom_binder: Option<LocalUdpSocketBinder>,
    state: Mutex<UdpHopState>,
}

impl fmt::Debug for UdpHopSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let st = self.state.lock();
        f.debug_struct("UdpHopSocket")
            .field("canonical_remote", &self.canonical_remote)
            .field("current_target", &st.current_target)
            .field("has_prev_socket", &st.prev_socket.is_some())
            .field("cfg", &self.cfg)
            .finish()
    }
}

struct UdpHopPoller {
    hop: Arc<UdpHopSocket>,
    cached_sock_id: usize,
    inner_poller: Option<Pin<Box<dyn UdpPoller>>>,
}

impl fmt::Debug for UdpHopPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpHopPoller")
            .field("cached_sock_id", &self.cached_sock_id)
            .finish()
    }
}

impl UdpPoller for UdpHopPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let cur_sock = self.hop.current_socket();
        let sock_id = Arc::as_ptr(&cur_sock) as *const () as usize;
        if self.inner_poller.is_none() || self.cached_sock_id != sock_id {
            self.cached_sock_id = sock_id;
            self.inner_poller = Some(cur_sock.create_io_poller());
        }
        let Some(poller) = self.inner_poller.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        poller.as_mut().poll_writable(cx)
    }
}

impl UdpHopSocket {
    pub fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        canonical_remote: SocketAddr,
        cfg: UdpHopConfig,
    ) -> Self {
        Self::new_with_interface(inner, canonical_remote, cfg, None)
    }

    pub fn new_with_interface(
        inner: Arc<dyn AsyncUdpSocket>,
        canonical_remote: SocketAddr,
        cfg: UdpHopConfig,
        interface: Option<String>,
    ) -> Self {
        let init_ip = cfg.sample_ip(canonical_remote.ip());
        let init_port = cfg
            .sample_port(None)
            .unwrap_or_else(|| canonical_remote.port());
        let current_target = SocketAddr::new(init_ip, init_port);
        let next_hop_at = Instant::now() + cfg.sample_interval();
        Self {
            canonical_remote,
            cfg,
            interface,
            custom_binder: None,
            state: Mutex::new(UdpHopState {
                current_socket: inner,
                prev_socket: None,
                current_target,
                next_hop_at,
                recv_waker: None,
            }),
        }
    }

    pub fn with_local_socket_binder(mut self, binder: LocalUdpSocketBinder) -> Self {
        self.custom_binder = Some(binder);
        self
    }

    pub fn current_target(&self) -> SocketAddr {
        let (target, waker) = {
            let mut state = self.state.lock();
            let waker = self.maybe_hop_locked(&mut state, Instant::now());
            (state.current_target, waker)
        };
        if let Some(w) = waker {
            w.wake();
        }
        target
    }

    fn current_socket(&self) -> Arc<dyn AsyncUdpSocket> {
        self.state.lock().current_socket.clone()
    }

    fn bind_fresh_local_socket(&self) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        if let Some(ref binder) = self.custom_binder {
            return binder();
        }
        let is_v6 = self.canonical_remote.is_ipv6();
        let bind_addr = if is_v6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let std_sock = std::net::UdpSocket::bind(bind_addr)?;
        std_sock.set_nonblocking(true)?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            sc_types::protect_socket_for_target(
                std_sock.as_raw_fd(),
                Some(self.canonical_remote.ip()),
            )?;
        }
        if let Some(iface) = self.interface.as_deref().filter(|s| !s.is_empty()) {
            crate::bind_udp_to_interface(&std_sock, is_v6, iface)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        let runtime = quinn::default_runtime()
            .ok_or_else(|| io::Error::other("no tokio runtime available for quinn"))?;
        runtime.wrap_udp_socket(std_sock)
    }

    fn maybe_hop_locked(&self, state: &mut UdpHopState, now: Instant) -> Option<Waker> {
        if !self.cfg.hop_periodically || now < state.next_hop_at {
            return None;
        }
        if self.cfg.hop_remote_periodically {
            let new_ip = self.cfg.sample_ip(self.canonical_remote.ip());
            let new_port = self
                .cfg
                .sample_port(Some(state.current_target.port()))
                .unwrap_or_else(|| state.current_target.port());
            state.current_target = SocketAddr::new(new_ip, new_port);
        }
        let mut wake_reader = None;
        if self.cfg.hop_local_periodically
            && let Ok(new_sock) = self.bind_fresh_local_socket()
        {
            let prev = std::mem::replace(&mut state.current_socket, new_sock);
            // Keep previous socket alive for exactly 1 hop interval (like `c.pre` in Xray);
            // any older `prev_socket` from 2 intervals ago is dropped here.
            state.prev_socket = Some(prev);
            wake_reader = state.recv_waker.take();
        }
        state.next_hop_at = now + self.cfg.sample_interval();
        wake_reader
    }

    fn rewrite_recv_meta(&self, meta: &mut [RecvMeta]) {
        for m in meta {
            if self
                .cfg
                .matches_remote_ip(m.addr.ip(), self.canonical_remote.ip())
            {
                m.addr = self.canonical_remote;
            }
        }
    }
}

impl AsyncUdpSocket for UdpHopSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(UdpHopPoller {
            hop: self,
            cached_sock_id: 0,
            inner_poller: None,
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let is_canonical_dst =
            normalize_ip(transmit.destination.ip()) == normalize_ip(self.canonical_remote.ip())
                && transmit.destination.port() == self.canonical_remote.port();

        let (sock, target, wake_reader) = {
            let mut state = self.state.lock();
            let waker = if is_canonical_dst {
                self.maybe_hop_locked(&mut state, Instant::now())
            } else {
                None
            };
            let dst = if is_canonical_dst {
                state.current_target
            } else {
                transmit.destination
            };
            (state.current_socket.clone(), dst, waker)
        };

        if let Some(w) = wake_reader {
            w.wake();
        }

        let hopped_tx = Transmit {
            destination: target,
            ecn: transmit.ecn,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        };
        sock.try_send(&hopped_tx)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (cur_sock, prev_sock) = {
            let mut state = self.state.lock();
            let _ = self.maybe_hop_locked(&mut state, Instant::now());
            let replace_waker = state
                .recv_waker
                .as_ref()
                .is_none_or(|w| !w.will_wake(cx.waker()));
            if replace_waker {
                state.recv_waker = Some(cx.waker().clone());
            }
            (state.current_socket.clone(), state.prev_socket.clone())
        };

        match cur_sock.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(count)) => {
                self.rewrite_recv_meta(&mut meta[..count]);
                return Poll::Ready(Ok(count));
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {}
        }

        if let Some(prev) = prev_sock {
            match prev.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(count)) => {
                    self.rewrite_recv_meta(&mut meta[..count]);
                    return Poll::Ready(Ok(count));
                }
                Poll::Ready(Err(_)) => {
                    // Ignore transient error on retiring socket while current_socket remains active.
                    let mut state = self.state.lock();
                    if state
                        .prev_socket
                        .as_ref()
                        .is_some_and(|p| Arc::ptr_eq(p, &prev))
                    {
                        state.prev_socket = None;
                    }
                }
                Poll::Pending => {}
            }
        }

        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        let sock = self.current_socket();
        sock.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.current_socket().max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.current_socket().max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.current_socket().may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::future::poll_fn;
    use sc_types::config::FinalMaskConfig;
    use serde_json::json;
    use std::sync::atomic::{AtomicU16, Ordering};

    #[derive(Debug)]
    struct MockUdpPoller;

    impl UdpPoller for MockUdpPoller {
        fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct MockPortQueue {
        packets: VecDeque<(SocketAddr, Vec<u8>)>,
        waker: Option<Waker>,
    }

    #[derive(Default)]
    struct MockUdpHub {
        ports: Mutex<HashMap<SocketAddr, Arc<Mutex<MockPortQueue>>>>,
    }

    impl MockUdpHub {
        fn bind(self: &Arc<Self>, addr: SocketAddr) -> Arc<MockUdpSocket> {
            let q = Arc::new(Mutex::new(MockPortQueue {
                packets: VecDeque::new(),
                waker: None,
            }));
            self.ports.lock().insert(addr, q.clone());
            Arc::new(MockUdpSocket {
                hub: self.clone(),
                local_addr: addr,
                queue: q,
            })
        }

        fn send(&self, from: SocketAddr, to: SocketAddr, data: Vec<u8>) {
            if let Some(q_arc) = self.ports.lock().get(&to).cloned() {
                let mut q = q_arc.lock();
                q.packets.push_back((from, data));
                if let Some(w) = q.waker.take() {
                    w.wake();
                }
            }
        }
    }

    struct MockUdpSocket {
        hub: Arc<MockUdpHub>,
        local_addr: SocketAddr,
        queue: Arc<Mutex<MockPortQueue>>,
    }

    impl fmt::Debug for MockUdpSocket {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MockUdpSocket")
                .field("local_addr", &self.local_addr)
                .finish()
        }
    }

    impl Drop for MockUdpSocket {
        fn drop(&mut self) {
            self.hub.ports.lock().remove(&self.local_addr);
        }
    }

    impl AsyncUdpSocket for MockUdpSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(MockUdpPoller)
        }

        fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
            self.hub
                .send(self.local_addr, transmit.destination, transmit.contents.to_vec());
            Ok(())
        }

        fn poll_recv(
            &self,
            cx: &mut Context,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let mut q = self.queue.lock();
            if let Some((src, pkt)) = q.packets.pop_front() {
                let n = pkt.len().min(bufs[0].len());
                bufs[0][..n].copy_from_slice(&pkt[..n]);
                meta[0] = RecvMeta {
                    addr: src,
                    len: n,
                    stride: n,
                    ecn: None,
                    dst_ip: Some(self.local_addr.ip()),
                };
                Poll::Ready(Ok(1))
            } else {
                q.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local_addr)
        }
    }

    #[test]
    fn test_parse_range_string_utf8_no_panic_and_valid_ranges() {
        // Multi-byte UTF-8 inputs at index 0 MUST return clean `Err(ScError::Config)` and NEVER panic!
        for bad_utf8 in [
            "–10-20", // U+2013 EN DASH (3 bytes in UTF-8)
            "—5",     // U+2014 EM DASH
            "а-б",    // Cyrillic
            "🚀",
            "🚀-42",
            "10-🚀",
            "١٠-٢٠",
        ] {
            assert!(
                parse_range_string(bad_utf8).is_err(),
                "expected error without panic for '{bad_utf8}'"
            );
        }

        assert_eq!(parse_range_string("").unwrap(), (0, 0));
        assert_eq!(parse_range_string("   ").unwrap(), (0, 0));
        assert_eq!(parse_range_string("42").unwrap(), (42, 42));
        assert_eq!(parse_range_string("-15").unwrap(), (-15, -15));
        assert_eq!(parse_range_string("10-25").unwrap(), (10, 25));
        assert_eq!(parse_range_string("-20--5").unwrap(), (-20, -5));
        assert_eq!(parse_range_string("-5-10").unwrap(), (-5, 10));
    }

    #[test]
    fn test_udphop_mode_parsing_and_overhead_bytes() {
        // Empty `"mode": ""` MUST be rejected!
        assert!(
            UdpHopConfig::from_settings(&json!({ "ports": "1000-2000", "mode": "" })).is_err()
        );
        assert!(
            UdpHopConfig::from_settings(&json!({ "ports": "1000-2000", "mode": "   " })).is_err()
        );

        // `"perConnRemote,intervalLocal"` MUST keep `hops_periodically() == true` and `hops_local_periodically() == true`!
        let cfg = UdpHopConfig::from_settings(&json!({
            "ports": "20000-20010",
            "interval": 5,
            "mode": "perConnRemote,intervalLocal"
        }))
        .expect("valid perConnRemote,intervalLocal mode");
        assert!(cfg.hops_periodically());
        assert!(cfg.hops_local_periodically());
        assert!(!cfg.hops_remote_periodically());

        let per_conn_only = UdpHopConfig::from_settings(&json!({
            "ports": "20000-20010",
            "mode": "perConnRemote"
        }))
        .unwrap();
        assert!(!per_conn_only.hops_periodically());
        assert!(!per_conn_only.hops_local_periodically());

        // `udp_finalmask_overhead_bytes`: 0 without salamander, 8 with salamander
        assert_eq!(udp_finalmask_overhead_bytes(None), 0);
        let hop_only_ss = StreamSettings {
            finalmask: Some(FinalMaskConfig {
                tcp: vec![],
                udp: vec![MaskEntry {
                    mask_type: "udphop".into(),
                    settings: json!({ "ports": "40000" }),
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(udp_finalmask_overhead_bytes(Some(&hop_only_ss)), 0);

        let sal_ss = StreamSettings {
            finalmask: Some(FinalMaskConfig {
                tcp: vec![],
                udp: vec![MaskEntry {
                    mask_type: "salamander".into(),
                    settings: json!({ "password": "secret-key" }),
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(udp_finalmask_overhead_bytes(Some(&sal_ss)), 8);
    }

    #[tokio::test]
    async fn test_udphop_interval_local_retains_prev_socket_one_interval() {
        let hub = Arc::new(MockUdpHub::default());
        let canonical_remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let hopped_remote: SocketAddr = "127.0.0.1:45000".parse().unwrap();
        let srv_sock = hub.bind(hopped_remote);

        let local_0: SocketAddr = "127.0.0.1:51000".parse().unwrap();
        let sock_0 = hub.bind(local_0);
        let next_port = Arc::new(AtomicU16::new(51001));
        let hub_for_binder = hub.clone();
        let port_for_binder = next_port.clone();

        let cfg = UdpHopConfig::from_settings(&json!({
            "ports": "45000",
            "interval": 1,
            "mode": "perConnRemote,intervalLocal"
        }))
        .unwrap();

        let hop_sock = Arc::new(
            UdpHopSocket::new(sock_0, canonical_remote, cfg).with_local_socket_binder(Arc::new(
                move || {
                    let p = port_for_binder.fetch_add(1, Ordering::SeqCst);
                    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p);
                    Ok(hub_for_binder.bind(addr))
                },
            )),
        );

        assert_eq!(hop_sock.local_addr().unwrap(), local_0);

        // 1. After 1.05s, sending triggers `intervalLocal` hop -> new local port `51001`, while `51000` stays in `prev_socket`!
        tokio::time::sleep(Duration::from_millis(1050)).await;
        hop_sock
            .try_send(&Transmit {
                destination: canonical_remote,
                ecn: None,
                contents: b"after-local-hop-1",
                segment_size: None,
                src_ip: None,
            })
            .unwrap();

        let local_1: SocketAddr = "127.0.0.1:51001".parse().unwrap();
        assert_eq!(hop_sock.local_addr().unwrap(), local_1);
        assert!(hub.ports.lock().contains_key(&local_0), "prev_socket (51000) must stay alive for 1 hop interval");

        // Verify server saw source `local_1` (51001)!
        let mut srv_buf = [0u8; 64];
        let recv_src = poll_fn(|cx| {
            let mut bufs = [IoSliceMut::new(&mut srv_buf)];
            let mut meta = [RecvMeta::default()];
            match srv_sock.poll_recv(cx, &mut bufs, &mut meta) {
                Poll::Ready(Ok(_)) => Poll::Ready(meta[0].addr),
                _ => Poll::Pending,
            }
        })
        .await;
        assert_eq!(recv_src, local_1);

        // In-flight packet arriving late on `prev_socket` (`local_0` = 51000) MUST still be received!
        hub.send(hopped_remote, local_0, b"in-flight-on-prev".to_vec());
        let mut c_buf = [0u8; 64];
        let (len_prev, src_prev) = poll_fn(|cx| {
            let mut bufs = [IoSliceMut::new(&mut c_buf)];
            let mut meta = [RecvMeta::default()];
            match hop_sock.poll_recv(cx, &mut bufs, &mut meta) {
                Poll::Ready(Ok(_)) => Poll::Ready((meta[0].len, meta[0].addr)),
                _ => Poll::Pending,
            }
        })
        .await;
        assert_eq!(&c_buf[..len_prev], b"in-flight-on-prev");
        assert_eq!(src_prev, canonical_remote);

        // 2. After another 1.05s, the 2nd local hop switches to `51002`, retiring `51001` into `prev_socket` and dropping `51000`!
        tokio::time::sleep(Duration::from_millis(1050)).await;
        hop_sock
            .try_send(&Transmit {
                destination: canonical_remote,
                ecn: None,
                contents: b"after-local-hop-2",
                segment_size: None,
                src_ip: None,
            })
            .unwrap();

        let local_2: SocketAddr = "127.0.0.1:51002".parse().unwrap();
        assert_eq!(hop_sock.local_addr().unwrap(), local_2);
        assert!(
            !hub.ports.lock().contains_key(&local_0),
            "socket from 2 intervals ago (51000) must be dropped"
        );
        assert!(
            hub.ports.lock().contains_key(&local_1),
            "previous interval socket (51001) must remain in prev_socket"
        );
    }

    #[tokio::test]
    async fn test_salamander_stack_buffer_boundary_and_jumbo_packets() {
        let hub = Arc::new(MockUdpHub::default());
        let a: SocketAddr = "127.0.0.1:52001".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:52002".parse().unwrap();
        let sa = Arc::new(SalamanderSocket::new(
            hub.bind(a),
            SalamanderConfig::new("stack-fast-path").unwrap(),
        ));
        let sb = Arc::new(SalamanderSocket::new(
            hub.bind(b),
            SalamanderConfig::new("stack-fast-path").unwrap(),
        ));

        for size in [1200usize, 2048, 3200] {
            let payload: Vec<u8> = (0..size).map(|i| (i & 0xff) as u8).collect();
            sa.try_send(&Transmit {
                destination: b,
                ecn: None,
                contents: &payload,
                segment_size: None,
                src_ip: None,
            })
            .unwrap();

            let mut rbuf = vec![0u8; size + 64];
            let rlen = poll_fn(|cx| {
                let mut bufs = [IoSliceMut::new(&mut rbuf)];
                let mut meta = [RecvMeta::default()];
                match sb.poll_recv(cx, &mut bufs, &mut meta) {
                    Poll::Ready(Ok(_)) => Poll::Ready(meta[0].len),
                    _ => Poll::Pending,
                }
            })
            .await;
            assert_eq!(&rbuf[..rlen], payload.as_slice());
        }
    }

    #[test]
    fn test_header_custom_state_store_bounded_under_ephemeral_flood() {
        for i in 0..320u16 {
            let mut vars = HashMap::new();
            vars.insert("nonce".to_string(), vec![(i & 0xff) as u8; 64]);
            save_vars(format!("127.0.0.1:{}|198.51.100.1:443", 30_000 + i), vars);
        }
        let guard = HEADER_CUSTOM_STATE_STORE.lock();
        assert!(
            guard.len() <= MAX_HEADER_STATE_ENTRIES,
            "HEADER_CUSTOM_STATE_STORE entries={} exceeded cap {}",
            guard.len(),
            MAX_HEADER_STATE_ENTRIES
        );
    }
}

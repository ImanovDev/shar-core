//! Hysteria2 outbound handler: pooled QUIC (`quinn` + `bind_masked_quinn_socket_for_remote`),
//! BBR / Hysteria Brutal congestion control, iOS-bounded QUIC receive/datagram windows,
//! HTTP/3 `/auth` (`233`), `0x401` bidirectional TCP streams, and session-multiplexed QUIC
//! `DATAGRAM` UDP with RFC 9221 fragmentation, `salamander` MTU overhead accounting, and
//! automatic session reconnect on `ConnectionError` / network changes.

use std::any::Any;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine;
use bytes::{BufMut, Bytes};
use sc_transport::finalmask::udp_finalmask_overhead_bytes;
use sc_transport::tls::ScRustlsServerVerifier;
use sc_types::config::{
    OutboundConfig, QuicParamsConfig, StreamSettings, deserialize_opt_string_or_number,
};
use sc_types::stats::OutboundTelemetry;
use sc_types::{
    AsyncStream, BoxDatagram, BoxStream, DnsResolver, ScError, OutboundDatagram, OutboundHandler,
    ProxyDialer, Result, TargetAddr,
};
use parking_lot::Mutex as SyncMutex;
use quinn::congestion::{BbrConfig, Controller, ControllerFactory, ControllerMetrics};
use rand::Rng;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc};
use tokio::task::JoinHandle;

use crate::addr::{
    decode_quic_varint_slice, encode_quic_varint, format_host_port, parse_host_port,
    quic_varint_len, read_quic_varint,
};

const HY2_STATUS_AUTH_OK: u16 = 233;
const HY2_CLOSE_OK: u32 = 0x100;
const HY2_CLOSE_PROTOCOL_ERR: u32 = 0x101;
const HY2_FRAME_TCP_REQUEST: u64 = 0x401;
const HY2_MAX_ADDR_LEN: usize = 2048;
const HY2_MAX_MSG_LEN: usize = 2048;
const HY2_MAX_PAD_LEN: usize = 4096;

// iOS 49 MB PacketTunnel memory budget caps:
const HY2_CONN_RECEIVE_WINDOW: u32 = 1536 * 1024;
const HY2_STREAM_RECEIVE_WINDOW: u32 = 512 * 1024;
const HY2_DGRAM_RECEIVE_BUF: usize = 256 * 1024;
const HY2_DGRAM_SEND_BUF: usize = 256 * 1024;
const HY2_ACTIVE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const HY2_DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

fn hy2_monotonic_ms() -> u64 {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64
}

// Hysteria Brutal constants (matches `apernet/hysteria` `brutal.go`):
const BRUTAL_SLOT_COUNT: usize = 5;
const BRUTAL_MIN_SAMPLE_PKTS: u64 = 50;
const BRUTAL_MIN_ACK_RATE: f64 = 0.8;
const BRUTAL_CWND_MULTIPLIER: f64 = 1.5;
const BRUTAL_MIN_RTT: Duration = Duration::from_millis(10);
const BRUTAL_DEFAULT_RTT: Duration = Duration::from_millis(100);
const BRUTAL_MAX_CWND: u64 = 16 * 1024 * 1024;

const PADDING_ALPHABET: &[u8; 62] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

fn random_ascii_padding(min_len: usize, max_exclusive: usize) -> String {
    let mut rng = rand::thread_rng();
    let len = rng.gen_range(min_len..max_exclusive);
    let mut bytes = Vec::with_capacity(len);
    for _ in 0..len {
        bytes.push(PADDING_ALPHABET[rng.gen_range(0..PADDING_ALPHABET.len())]);
    }
    String::from_utf8(bytes).unwrap_or_default()
}

/// Parse bandwidth string (e.g. `"100 mbps"`, `"50mbps"`, `"12500000"`) into bytes/sec (`u64`).
pub fn parse_bandwidth_bytes_per_sec(raw: &str) -> u64 {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return 0;
    }
    if let Ok(n) = s.parse::<u64>() {
        return n;
    }
    // Every character before `split_idx` is ASCII `'0'..='9'` or `'.'`, so `split_idx` is guaranteed UTF-8 safe.
    let split_idx = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let num_part = s[..split_idx].trim();
    let unit_part = s[split_idx..].trim();
    let Ok(val) = num_part.parse::<f64>() else {
        return 0;
    };
    if !val.is_finite() || val <= 0.0 {
        return 0;
    }
    let mult: f64 = match unit_part {
        "b" | "bytes" => 1.0,
        "bps" => 1.0 / 8.0,
        "kb" | "kbyte" | "kbytes" => 1_000.0,
        "kib" => 1_024.0,
        "kbps" | "k" => 1_000.0 / 8.0,
        "mb" | "mbyte" | "mbytes" => 1_000_000.0,
        "mib" => 1_048_576.0,
        "mbps" | "m" => 1_000_000.0 / 8.0,
        "gb" | "gbyte" | "gbytes" => 1_000_000_000.0,
        "gib" => 1_073_741_824.0,
        "gbps" | "g" => 1_000_000_000.0 / 8.0,
        _ => return 0,
    };
    (val * mult) as u64
}

/// Parse server `/auth` `Hysteria-CC-RX` response header (`"0"`, decimal bytes/sec, or `"auto"`).
pub fn parse_server_cc_rx_header(header_val: Option<&str>, client_up_bps: u64) -> u64 {
    let Some(raw) = header_val.map(str::trim).filter(|s| !s.is_empty()) else {
        return 0;
    };
    if raw.eq_ignore_ascii_case("auto") {
        return client_up_bps;
    }
    raw.parse::<u64>()
        .unwrap_or_else(|_| parse_bandwidth_bytes_per_sec(raw))
}

/// Compute maximum UDP payload chunk size per fragment accounting for `UDPMessage` header and
/// `finalmask.udp` wire overhead (`8` bytes for `salamander`, `0` otherwise).
pub fn max_hy2_udp_chunk_payload(
    quic_max_datagram: usize,
    udp_mask_overhead: usize,
    addr_bytes_len: usize,
) -> Result<usize> {
    let effective_dgram = quic_max_datagram.saturating_sub(udp_mask_overhead);
    let hdr_len = 8 + quic_varint_len(addr_bytes_len as u64) + addr_bytes_len;
    if effective_dgram <= hdr_len {
        return Err(ScError::Protocol(
            "Hysteria2 max_datagram_size too small for UDP header".into(),
        ));
    }
    Ok(effective_dgram - hdr_len)
}

fn parse_sha256_pins(spec: &str) -> Result<Vec<[u8; 32]>> {
    let mut pins = Vec::new();
    for part in spec.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let hex_candidate = trimmed.replace(':', "");
        let decoded = if hex_candidate.len() == 64
            && hex_candidate.bytes().all(|b| b.is_ascii_hexdigit())
        {
            hex::decode(&hex_candidate)
                .map_err(|e| ScError::Config(format!("invalid pinnedPeerCertSha256 hex: {e}")))?
        } else {
            base64::engine::general_purpose::STANDARD
                .decode(trimmed)
                .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
                .map_err(|_| {
                    ScError::Config(format!("invalid pinnedPeerCertSha256 encoding: {trimmed}"))
                })?
        };
        if decoded.len() != 32 {
            return Err(ScError::Config(format!(
                "incorrect pinnedPeerCertSha256 length: {} (expected 32 bytes)",
                decoded.len()
            )));
        }
        let mut pin = [0u8; 32];
        pin.copy_from_slice(&decoded);
        pins.push(pin);
    }
    if pins.is_empty() {
        return Err(ScError::Config("empty pinnedPeerCertSha256 list".into()));
    }
    Ok(pins)
}

// ============================================================================
// Hysteria Brutal + BBR Congestion Control (`quinn::congestion::Controller`)
// ============================================================================

#[derive(Clone, Copy, Debug, Default)]
struct BrutalSlot {
    sec: u64,
    valid: bool,
    ack_bytes: u64,
    loss_bytes: u64,
    sample_pkts: u64,
}

/// Hysteria Brutal rate-based congestion controller (`cwnd = rate * rtt * 1.5 / ack_rate`),
/// resilient against artificial TSPU packet drops without halving `cwnd` on loss.
#[derive(Clone, Debug)]
pub struct BrutalController {
    rate_bps: u64,
    current_mtu: u16,
    rtt: Duration,
    origin: Instant,
    slots: [BrutalSlot; BRUTAL_SLOT_COUNT],
    cached_ack_rate: f64,
}

impl BrutalController {
    pub fn new(rate_bps: u64, now: Instant, current_mtu: u16) -> Self {
        Self {
            rate_bps,
            current_mtu: current_mtu.max(1200),
            rtt: BRUTAL_DEFAULT_RTT,
            origin: now,
            slots: [BrutalSlot::default(); BRUTAL_SLOT_COUNT],
            cached_ack_rate: 1.0,
        }
    }

    pub fn set_rate_bps(&mut self, rate_bps: u64) {
        self.rate_bps = rate_bps;
    }

    pub fn rate_bps(&self) -> u64 {
        self.rate_bps
    }

    pub fn ack_rate(&self) -> f64 {
        self.cached_ack_rate
    }

    pub fn rtt(&self) -> Duration {
        self.rtt
    }

    pub fn update_rtt_value(&mut self, sample_rtt: Duration) {
        self.rtt = sample_rtt.max(BRUTAL_MIN_RTT);
    }

    fn slot_mut(&mut self, sec: u64) -> &mut BrutalSlot {
        let idx = (sec as usize) % BRUTAL_SLOT_COUNT;
        if !self.slots[idx].valid || self.slots[idx].sec != sec {
            self.slots[idx] = BrutalSlot {
                sec,
                valid: true,
                ack_bytes: 0,
                loss_bytes: 0,
                sample_pkts: 0,
            };
        }
        &mut self.slots[idx]
    }

    fn recompute_ack_rate(&mut self, current_sec: u64) {
        let mut ack_total = 0u64;
        let mut loss_total = 0u64;
        let mut pkt_total = 0u64;

        for slot in &self.slots {
            if slot.valid
                && slot.sec <= current_sec
                && current_sec - slot.sec < BRUTAL_SLOT_COUNT as u64
            {
                ack_total = ack_total.saturating_add(slot.ack_bytes);
                loss_total = loss_total.saturating_add(slot.loss_bytes);
                pkt_total = pkt_total.saturating_add(slot.sample_pkts);
            }
        }

        let total_bytes = ack_total.saturating_add(loss_total);
        if pkt_total < BRUTAL_MIN_SAMPLE_PKTS || total_bytes == 0 {
            self.cached_ack_rate = 1.0;
        } else {
            let ratio = (ack_total as f64) / (total_bytes as f64);
            self.cached_ack_rate = ratio.clamp(BRUTAL_MIN_ACK_RATE, 1.0);
        }
    }

    pub fn record_ack_bytes(&mut self, now: Instant, bytes: u64, rtt_sample: Duration) {
        self.update_rtt_value(rtt_sample);
        if bytes == 0 {
            return;
        }
        let sec = now.saturating_duration_since(self.origin).as_secs();
        let pkts = bytes
            .div_ceil(u64::from(self.current_mtu.max(1)))
            .max(1);
        let slot = self.slot_mut(sec);
        slot.ack_bytes = slot.ack_bytes.saturating_add(bytes);
        slot.sample_pkts = slot.sample_pkts.saturating_add(pkts);
        self.recompute_ack_rate(sec);
    }

    pub fn record_loss_bytes(&mut self, now: Instant, lost_bytes: u64) {
        if lost_bytes == 0 {
            return;
        }
        let sec = now.saturating_duration_since(self.origin).as_secs();
        let pkts = lost_bytes
            .div_ceil(u64::from(self.current_mtu.max(1)))
            .max(1);
        let slot = self.slot_mut(sec);
        slot.loss_bytes = slot.loss_bytes.saturating_add(lost_bytes);
        slot.sample_pkts = slot.sample_pkts.saturating_add(pkts);
        self.recompute_ack_rate(sec);
    }

    fn min_window(&self) -> u64 {
        (u64::from(self.current_mtu) * 4).max(4800)
    }

    pub fn compute_cwnd(&self) -> u64 {
        let min_w = self.min_window();
        if self.rate_bps == 0 {
            return (u64::from(self.current_mtu) * 10).max(min_w);
        }
        let raw = (self.rate_bps as f64) * self.rtt.as_secs_f64() * BRUTAL_CWND_MULTIPLIER
            / self.cached_ack_rate;
        (raw as u64).clamp(min_w, BRUTAL_MAX_CWND)
    }

    pub fn pacing_bits_per_sec(&self) -> u64 {
        if self.rate_bps == 0 {
            return 0;
        }
        (((self.rate_bps as f64) / self.cached_ack_rate) * 8.0) as u64
    }
}

impl Controller for BrutalController {
    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.record_ack_bytes(now, bytes, rtt.get());
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.record_loss_bytes(now, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = new_mtu.max(1200);
    }

    fn window(&self) -> u64 {
        self.compute_cwnd()
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.window();
        m.ssthresh = None;
        let pace = self.pacing_bits_per_sec();
        m.pacing_rate = if pace > 0 { Some(pace) } else { None };
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.compute_cwnd()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

struct AdaptiveHy2Controller {
    brutal_rate_bps: Arc<AtomicU64>,
    bbr: Box<dyn Controller>,
    brutal: BrutalController,
}

impl AdaptiveHy2Controller {
    #[inline]
    fn sync_brutal_rate(&mut self) -> Option<u64> {
        let r = self.brutal_rate_bps.load(Ordering::Relaxed);
        if r > 0 {
            self.brutal.set_rate_bps(r);
            Some(r)
        } else {
            None
        }
    }
}

impl Controller for AdaptiveHy2Controller {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        if self.sync_brutal_rate().is_none() {
            self.bbr.on_sent(now, bytes, last_packet_number);
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        if self.sync_brutal_rate().is_some() {
            self.brutal.on_ack(now, sent, bytes, app_limited, rtt);
        } else {
            self.brutal.update_rtt_value(rtt.get());
            self.bbr.on_ack(now, sent, bytes, app_limited, rtt);
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        if self.sync_brutal_rate().is_none() {
            self.bbr
                .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if self.sync_brutal_rate().is_some() {
            self.brutal
                .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        } else {
            self.bbr
                .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.brutal.on_mtu_update(new_mtu);
        self.bbr.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        let r = self.brutal_rate_bps.load(Ordering::Relaxed);
        if r > 0 {
            let mut copy = self.brutal.clone();
            copy.set_rate_bps(r);
            copy.compute_cwnd()
        } else {
            self.bbr.window()
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        let r = self.brutal_rate_bps.load(Ordering::Relaxed);
        if r > 0 {
            let mut copy = self.brutal.clone();
            copy.set_rate_bps(r);
            copy.metrics()
        } else {
            self.bbr.metrics()
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            brutal_rate_bps: Arc::clone(&self.brutal_rate_bps),
            bbr: self.bbr.clone_box(),
            brutal: self.brutal.clone(),
        })
    }

    fn initial_window(&self) -> u64 {
        let r = self.brutal_rate_bps.load(Ordering::Relaxed);
        if r > 0 {
            let mut copy = self.brutal.clone();
            copy.set_rate_bps(r);
            copy.initial_window()
        } else {
            self.bbr.initial_window()
        }
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

struct AdaptiveHy2ControllerFactory {
    brutal_rate_bps: Arc<AtomicU64>,
    bbr_cfg: Arc<BbrConfig>,
}

impl ControllerFactory for AdaptiveHy2ControllerFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let bbr = Arc::clone(&self.bbr_cfg).build(now, current_mtu);
        let rate = self.brutal_rate_bps.load(Ordering::Relaxed);
        let brutal = BrutalController::new(rate, now, current_mtu);
        Box::new(AdaptiveHy2Controller {
            brutal_rate_bps: Arc::clone(&self.brutal_rate_bps),
            bbr,
            brutal,
        })
    }
}

/// Parsed Hysteria2 `UDPMessage`.
#[derive(Clone, Debug)]
pub struct Hy2UdpMessage {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: String,
    pub data: Vec<u8>,
}

impl Hy2UdpMessage {
    pub fn serialize(&self) -> Result<Bytes> {
        let addr_bytes = self.addr.as_bytes();
        if addr_bytes.is_empty() || addr_bytes.len() > HY2_MAX_ADDR_LEN {
            return Err(ScError::Protocol(
                "invalid Hysteria2 UDP address length".into(),
            ));
        }
        let mut out = Vec::with_capacity(
            8 + quic_varint_len(addr_bytes.len() as u64) + addr_bytes.len() + self.data.len(),
        );
        out.put_u32(self.session_id);
        out.put_u16(self.packet_id);
        out.put_u8(self.frag_id);
        out.put_u8(self.frag_count);
        encode_quic_varint(&mut out, addr_bytes.len() as u64)?;
        out.put_slice(addr_bytes);
        out.put_slice(&self.data);
        Ok(Bytes::from(out))
    }

    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() < 9 {
            return Err(ScError::Protocol("truncated Hysteria2 UDP message".into()));
        }
        let session_id = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let packet_id = u16::from_be_bytes([raw[4], raw[5]]);
        let frag_id = raw[6];
        let frag_count = raw[7];
        let (addr_len_u64, vlen) = decode_quic_varint_slice(&raw[8..])?;
        let addr_len = addr_len_u64 as usize;
        if addr_len == 0 || addr_len > HY2_MAX_ADDR_LEN {
            return Err(ScError::Protocol("invalid Hysteria2 UDP addr_len".into()));
        }
        let data_off = 8 + vlen + addr_len;
        if raw.len() <= data_off {
            return Err(ScError::Protocol("empty Hysteria2 UDP payload".into()));
        }
        let addr = std::str::from_utf8(&raw[8 + vlen..data_off])
            .map_err(|_| ScError::Protocol("invalid UTF-8 in Hysteria2 UDP address".into()))?
            .to_owned();
        let data = raw[data_off..].to_vec();
        Ok(Self {
            session_id,
            packet_id,
            frag_id,
            frag_count,
            addr,
            data,
        })
    }
}

/// Single-packet-ID defragmenter matching Xray `proxy/hysteria/protocol.go:Defragger`.
#[derive(Default)]
pub struct Hy2Defragger {
    pkt_id: u16,
    frags: Vec<Option<Vec<u8>>>,
    received_count: usize,
    addr: String,
}

impl Hy2Defragger {
    pub fn feed(&mut self, msg: Hy2UdpMessage) -> Option<(String, Vec<u8>)> {
        if msg.frag_count <= 1 {
            return Some((msg.addr, msg.data));
        }
        if msg.frag_id >= msg.frag_count {
            return None;
        }
        let fcount = msg.frag_count as usize;
        let fid = msg.frag_id as usize;

        if msg.packet_id != self.pkt_id || self.frags.len() != fcount {
            self.pkt_id = msg.packet_id;
            self.frags.clear();
            self.frags.resize(fcount, None);
            self.received_count = 0;
            self.addr = msg.addr;
        } else if self.frags[fid].is_some() {
            return None;
        }

        self.frags[fid] = Some(msg.data);
        self.received_count += 1;

        if self.received_count == fcount {
            let total_len: usize = self
                .frags
                .iter()
                .filter_map(|f| f.as_ref().map(Vec::len))
                .sum();
            let mut combined = Vec::with_capacity(total_len);
            for slot in &mut self.frags {
                if let Some(part) = slot.take() {
                    combined.extend_from_slice(&part);
                }
            }
            self.frags.clear();
            self.received_count = 0;
            return Some((self.addr.clone(), combined));
        }
        None
    }
}

struct Hy2StreamActivityGuard {
    active_bidi_streams: Arc<AtomicUsize>,
    last_active_at_ms: Arc<AtomicU64>,
}

impl Hy2StreamActivityGuard {
    fn acquire(sess: &Hy2Session) -> Self {
        sess.active_bidi_streams.fetch_add(1, Ordering::AcqRel);
        sess.last_active_at_ms
            .store(hy2_monotonic_ms(), Ordering::Release);
        Self {
            active_bidi_streams: Arc::clone(&sess.active_bidi_streams),
            last_active_at_ms: Arc::clone(&sess.last_active_at_ms),
        }
    }
}

impl Drop for Hy2StreamActivityGuard {
    fn drop(&mut self) {
        self.last_active_at_ms
            .store(hy2_monotonic_ms(), Ordering::Release);
        self.active_bidi_streams.fetch_sub(1, Ordering::AcqRel);
    }
}

struct Hy2BidiStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _activity: Hy2StreamActivityGuard,
}

impl AsyncRead for Hy2BidiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hy2BidiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        <quinn::SendStream as AsyncWrite>::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        <quinn::SendStream as AsyncWrite>::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        <quinn::SendStream as AsyncWrite>::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

impl AsyncStream for Hy2BidiStream {
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        Some(b"h3")
    }
}

struct Hy2Session {
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    // Keep H3 SendRequest alive so critical HTTP/3 control streams remain open for session lifetime.
    _h3_send_request: AsyncMutex<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>,
    h3_driver_task: JoinHandle<()>,
    udp_demux_task: JoinHandle<()>,
    idle_reaper_task: SyncMutex<Option<JoinHandle<()>>>,
    active_bidi_streams: Arc<AtomicUsize>,
    last_active_at_ms: Arc<AtomicU64>,
    next_udp_session_id: AtomicU32,
    udp_sessions: Arc<SyncMutex<HashMap<u32, mpsc::Sender<Bytes>>>>,
    closed: AtomicBool,
}

impl Hy2Session {
    fn is_alive(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && self.conn.close_reason().is_none()
    }

    fn close(&self, code: u32) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            if let Some(jh) = self.idle_reaper_task.lock().take() {
                jh.abort();
            }
            self.h3_driver_task.abort();
            self.udp_demux_task.abort();
            self.conn.close(code.into(), b"");
            self.endpoint.close(code.into(), b"");
            self.udp_sessions.lock().clear();
        }
    }
}

impl Drop for Hy2Session {
    fn drop(&mut self) {
        if let Some(jh) = self.idle_reaper_task.lock().take() {
            jh.abort();
        }
        self.h3_driver_task.abort();
        self.udp_demux_task.abort();
        self.conn.close(HY2_CLOSE_OK.into(), b"");
        self.endpoint.close(HY2_CLOSE_OK.into(), b"");
        self.udp_sessions.lock().clear();
    }
}

struct Hy2Datagram {
    outbound: Arc<Hy2OutboundInner>,
    binding: SyncMutex<(Arc<Hy2Session>, u32)>,
    tx: mpsc::Sender<Bytes>,
    rx: AsyncMutex<(mpsc::Receiver<Bytes>, Hy2Defragger)>,
}

impl Drop for Hy2Datagram {
    fn drop(&mut self) {
        let (sess, sid) = self.binding.lock().clone();
        sess.last_active_at_ms
            .store(hy2_monotonic_ms(), Ordering::Release);
        sess.udp_sessions.lock().remove(&sid);
    }
}

enum DatagramSendAttempt {
    Sent,
    ConnectionDead(quinn::SendDatagramError),
    Fatal(ScError),
}

impl Hy2Datagram {
    fn try_send_over_session(
        &self,
        sess: &Hy2Session,
        session_id: u32,
        addr_str: &str,
        addr_bytes: &[u8],
        payload: &[u8],
    ) -> DatagramSendAttempt {
        if !sess.is_alive() {
            return DatagramSendAttempt::ConnectionDead(quinn::SendDatagramError::Disabled);
        }

        let unfrag = Hy2UdpMessage {
            session_id,
            packet_id: 0,
            frag_id: 0,
            frag_count: 1,
            addr: addr_str.to_owned(),
            data: payload.to_vec(),
        };
        let raw_unfrag = match unfrag.serialize() {
            Ok(b) => b,
            Err(e) => return DatagramSendAttempt::Fatal(e),
        };

        let overhead = self.outbound.udp_mask_overhead;
        let effective_max_dgram = sess
            .conn
            .max_datagram_size()
            .map(|m| m.saturating_sub(overhead));
        let needs_pre_frag = effective_max_dgram.is_some_and(|m| raw_unfrag.len() > m);

        if !needs_pre_frag {
            match sess.conn.send_datagram(raw_unfrag) {
                Ok(()) => return DatagramSendAttempt::Sent,
                Err(quinn::SendDatagramError::TooLarge) => {
                    // Fall through to fragmentation below
                }
                Err(
                    e @ (quinn::SendDatagramError::ConnectionLost(_)
                    | quinn::SendDatagramError::Disabled),
                ) => {
                    return DatagramSendAttempt::ConnectionDead(e);
                }
                Err(e) => {
                    return DatagramSendAttempt::Fatal(ScError::Protocol(format!(
                        "Hysteria2 send_datagram failed: {e}"
                    )));
                }
            }
        }

        let quic_max = sess.conn.max_datagram_size().unwrap_or(1200);
        let chunk_max = match max_hy2_udp_chunk_payload(quic_max, overhead, addr_bytes.len()) {
            Ok(c) => c,
            Err(e) => return DatagramSendAttempt::Fatal(e),
        };

        let frag_count = payload.len().div_ceil(chunk_max);
        if frag_count > 255 {
            return DatagramSendAttempt::Fatal(ScError::Protocol(
                "Hysteria2 UDP packet exceeds 255 fragments".into(),
            ));
        }

        let pkt_id: u16 = rand::thread_rng().gen_range(1..=u16::MAX);
        for (idx, chunk) in payload.chunks(chunk_max).enumerate() {
            let frag = Hy2UdpMessage {
                session_id,
                packet_id: pkt_id,
                frag_id: idx as u8,
                frag_count: frag_count as u8,
                addr: addr_str.to_owned(),
                data: chunk.to_vec(),
            };
            let bytes = match frag.serialize() {
                Ok(b) => b,
                Err(e) => return DatagramSendAttempt::Fatal(e),
            };
            match sess.conn.send_datagram(bytes) {
                Ok(()) => {}
                Err(
                    e @ (quinn::SendDatagramError::ConnectionLost(_)
                    | quinn::SendDatagramError::Disabled),
                ) => {
                    return DatagramSendAttempt::ConnectionDead(e);
                }
                Err(e) => {
                    return DatagramSendAttempt::Fatal(ScError::Protocol(format!(
                        "Hysteria2 fragmented send_datagram failed: {e}"
                    )));
                }
            }
        }

        DatagramSendAttempt::Sent
    }

    async fn reconnect_session(&self, dead_sess: &Arc<Hy2Session>, dead_sid: u32) -> Result<(Arc<Hy2Session>, u32)> {
        dead_sess.udp_sessions.lock().remove(&dead_sid);
        self.outbound.invalidate_session(dead_sess);

        let fresh = self.outbound.get_or_connect_session().await?;
        let new_sid = fresh.next_udp_session_id.fetch_add(1, Ordering::Relaxed);
        fresh.udp_sessions.lock().insert(new_sid, self.tx.clone());

        let prev = {
            let mut g = self.binding.lock();
            std::mem::replace(&mut *g, (Arc::clone(&fresh), new_sid))
        };
        if !Arc::ptr_eq(&prev.0, &fresh) {
            prev.0.udp_sessions.lock().remove(&prev.1);
        }

        Ok((fresh, new_sid))
    }
}

#[async_trait]
impl OutboundDatagram for Hy2Datagram {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        if payload.is_empty() {
            return Ok(());
        }
        let addr_str = format_host_port(target);
        let addr_bytes = addr_str.as_bytes();
        if addr_bytes.is_empty() || addr_bytes.len() > HY2_MAX_ADDR_LEN {
            return Err(ScError::Protocol(
                "Hysteria2 UDP target address invalid".into(),
            ));
        }

        let (cur_sess, cur_sid) = self.binding.lock().clone();
        match self.try_send_over_session(&cur_sess, cur_sid, &addr_str, addr_bytes, payload) {
            DatagramSendAttempt::Sent => {
                self.outbound.telemetry.record_write(payload.len());
                return Ok(());
            }
            DatagramSendAttempt::Fatal(e) => return Err(e),
            DatagramSendAttempt::ConnectionDead(_) => {}
        }

        // Session died (e.g. idle timeout or network handoff): reconnect once and re-register our channel.
        let (fresh_sess, fresh_sid) = self.reconnect_session(&cur_sess, cur_sid).await?;
        match self.try_send_over_session(&fresh_sess, fresh_sid, &addr_str, addr_bytes, payload) {
            DatagramSendAttempt::Sent => {
                self.outbound.telemetry.record_write(payload.len());
                Ok(())
            }
            DatagramSendAttempt::Fatal(e) => Err(e),
            DatagramSendAttempt::ConnectionDead(e) => Err(ScError::Protocol(format!(
                "Hysteria2 send_datagram failed after reconnect: {e}"
            ))),
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut guard = self.rx.lock().await;
        loop {
            if self.outbound.shutting_down.load(Ordering::Acquire) {
                return Err(ScError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Hysteria2 outbound shut down",
                )));
            }

            let shutdown_notified = self.outbound.shutdown_notify.notified();
            tokio::pin!(shutdown_notified);
            if self.outbound.shutting_down.load(Ordering::Acquire) {
                return Err(ScError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Hysteria2 outbound shut down",
                )));
            }

            let raw_opt = tokio::select! {
                biased;
                () = &mut shutdown_notified => None,
                item = guard.0.recv() => item,
            };

            let raw = raw_opt.ok_or_else(|| {
                ScError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Hysteria2 QUIC datagram session closed",
                ))
            })?;
            let Ok(parsed) = Hy2UdpMessage::parse(&raw) else {
                continue;
            };
            let Some((addr_str, data)) = guard.1.feed(parsed) else {
                continue;
            };
            let Ok(source) = parse_host_port(&addr_str) else {
                continue;
            };
            if buf.len() < data.len() {
                continue;
            }
            let n = data.len();
            buf[..n].copy_from_slice(&data);
            self.outbound.telemetry.record_read(n);
            return Ok((n, source));
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Hy2ServerItemJson {
    #[serde(default)]
    address: String,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    auth: Option<String>,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Hy2SettingsJson {
    #[serde(default)]
    version: Option<u8>,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    auth: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    up: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    down: Option<String>,
    #[serde(default)]
    servers: Vec<Hy2ServerItemJson>,
}

struct Hy2OutboundInner {
    tag: String,
    protocol_label: String,
    server: TargetAddr,
    sni: String,
    auth: String,
    up_bps: u64,
    cc_rx_bytes_per_sec: u64,
    force_brutal: bool,
    bbr_aggressive: bool,
    stream_receive_window: u32,
    conn_receive_window: u32,
    keep_alive_interval: Duration,
    disable_pmtud: bool,
    udp_mask_overhead: usize,
    quic_crypto: Arc<dyn quinn::crypto::ClientConfig>,
    bbr_cfg: Arc<BbrConfig>,
    stream_settings: Option<StreamSettings>,
    proxy_dialer: SyncMutex<Option<Arc<dyn ProxyDialer>>>,
    resolver: Arc<dyn DnsResolver>,
    telemetry: Arc<OutboundTelemetry>,
    session_slot: SyncMutex<Option<Arc<Hy2Session>>>,
    dial_mutex: AsyncMutex<()>,
    session_epoch: AtomicU64,
    idle_timeout_ms: AtomicU64,
    cancel_notify: Notify,
    shutdown_notify: Notify,
    shutting_down: AtomicBool,
}

impl Hy2OutboundInner {
    fn build_client_config_for_session(&self, brutal_rate_bps: Arc<AtomicU64>) -> quinn::ClientConfig {
        let mut transport_cfg = quinn::TransportConfig::default();
        transport_cfg.receive_window(self.conn_receive_window.into());
        transport_cfg.stream_receive_window(self.stream_receive_window.into());
        transport_cfg.datagram_receive_buffer_size(Some(HY2_DGRAM_RECEIVE_BUF));
        transport_cfg.datagram_send_buffer_size(HY2_DGRAM_SEND_BUF);
        // Never send unconditional QUIC PINGs in idle; active-only keepalive & idle eviction
        // are driven by `spawn_session_idle_reaper` so Observatory probes don't pin N sessions forever.
        transport_cfg.keep_alive_interval(None);
        let idle_dur =
            Duration::from_millis(self.idle_timeout_ms.load(Ordering::Acquire).max(100));
        if let Ok(idle) = idle_dur.try_into() {
            transport_cfg.max_idle_timeout(Some(idle));
        }
        if self.disable_pmtud {
            transport_cfg.mtu_discovery_config(None);
        } else if self.udp_mask_overhead > 0 {
            let mut mtu_cfg = quinn::MtuDiscoveryConfig::default();
            let capped = 1452usize.saturating_sub(self.udp_mask_overhead).max(1200) as u16;
            mtu_cfg.upper_bound(capped);
            transport_cfg.mtu_discovery_config(Some(mtu_cfg));
        }
        let cc_factory = Arc::new(AdaptiveHy2ControllerFactory {
            brutal_rate_bps,
            bbr_cfg: Arc::clone(&self.bbr_cfg),
        });
        transport_cfg.congestion_controller_factory(cc_factory);

        let mut quic_client_config = quinn::ClientConfig::new(Arc::clone(&self.quic_crypto));
        quic_client_config.transport_config(Arc::new(transport_cfg));
        quic_client_config
    }

    fn invalidate_session(&self, target_sess: &Arc<Hy2Session>) {
        let evicted = {
            let mut g = self.session_slot.lock();
            if g.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, target_sess)) {
                g.take()
            } else {
                None
            }
        };
        if let Some(s) = evicted {
            s.close(HY2_CLOSE_OK);
        } else {
            target_sess.close(HY2_CLOSE_OK);
        }
    }

    async fn dial_single_candidate(
        self: &Arc<Self>,
        remote_addr: SocketAddr,
        handshake_timeout: Duration,
    ) -> std::result::Result<Arc<Hy2Session>, (ScError, bool)> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err((
                ScError::Protocol("Hysteria2 outbound is shut down".into()),
                true,
            ));
        }

        // `bind_masked_quinn_socket_for_remote` (and `UdpHopSocket` rebind) calls
        // `sc_transport::disable_dualstack_ipv4_pktinfo` prior to `quinn` wrapping.
        let udp_sock = sc_transport::bind_masked_quinn_socket_for_remote(
            remote_addr,
            self.stream_settings.as_ref(),
        )
        .map_err(|e| (e, false))?;

        self.dial_with_quinn_socket(udp_sock, remote_addr, handshake_timeout)
            .await
    }

    async fn dial_with_quinn_socket(
        self: &Arc<Self>,
        udp_sock: Arc<dyn quinn::AsyncUdpSocket>,
        remote_addr: SocketAddr,
        handshake_timeout: Duration,
    ) -> std::result::Result<Arc<Hy2Session>, (ScError, bool)> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err((
                ScError::Protocol("Hysteria2 outbound is shut down".into()),
                true,
            ));
        }

        let runtime = quinn::default_runtime()
            .ok_or_else(|| (ScError::Other("no tokio runtime available for quinn".into()), true))?;

        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            udp_sock,
            runtime,
        )
        .map_err(|e| (ScError::Io(e), false))?;

        let initial_brutal = if self.force_brutal { self.up_bps } else { 0 };
        let brutal_rate_bps = Arc::new(AtomicU64::new(initial_brutal));
        let client_cfg = self.build_client_config_for_session(Arc::clone(&brutal_rate_bps));

        let connecting = match endpoint.connect_with(client_cfg, remote_addr, &self.sni) {
            Ok(c) => c,
            Err(e) => {
                endpoint.close(HY2_CLOSE_PROTOCOL_ERR.into(), b"");
                return Err((
                    ScError::Tls(format!("Hysteria2 QUIC connect setup error: {e}")),
                    false,
                ));
            }
        };

        let conn = match tokio::time::timeout(handshake_timeout, connecting).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                endpoint.close(HY2_CLOSE_PROTOCOL_ERR.into(), b"");
                return Err((
                    ScError::Tls(format!("Hysteria2 QUIC handshake failed: {e}")),
                    false,
                ));
            }
            Err(_) => {
                endpoint.close(HY2_CLOSE_PROTOCOL_ERR.into(), b"");
                return Err((ScError::Timeout, false));
            }
        };

        if self.shutting_down.load(Ordering::Acquire) {
            conn.close(HY2_CLOSE_OK.into(), b"");
            endpoint.close(HY2_CLOSE_OK.into(), b"");
            return Err((
                ScError::Protocol("Hysteria2 outbound is shut down".into()),
                true,
            ));
        }

        // Perform HTTP/3 POST https://hysteria/auth -> must return 233.
        let h3_quinn_conn = h3_quinn::Connection::new(conn.clone());
        let (mut driver, mut send_request) = match h3::client::new(h3_quinn_conn).await {
            Ok(v) => v,
            Err(e) => {
                conn.close(HY2_CLOSE_PROTOCOL_ERR.into(), b"");
                endpoint.close(HY2_CLOSE_PROTOCOL_ERR.into(), b"");
                return Err((
                    ScError::Protocol(format!("Hysteria2 H3 init failed: {e}")),
                    false,
                ));
            }
        };

        let driver_task = tokio::spawn(async move {
            let _ = futures::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let padding = random_ascii_padding(256, 2048);
        let req = match http::Request::builder()
            .method(http::Method::POST)
            .uri("https://hysteria/auth")
            .header("Hysteria-Auth", &self.auth)
            .header("Hysteria-CC-RX", self.cc_rx_bytes_per_sec.to_string())
            .header("Hysteria-Padding", padding)
            .body(())
        {
            Ok(r) => r,
            Err(e) => {
                driver_task.abort();
                conn.close(HY2_CLOSE_PROTOCOL_ERR.into(), b"");
                endpoint.close(HY2_CLOSE_PROTOCOL_ERR.into(), b"");
                return Err((
                    ScError::Protocol(format!("invalid Hysteria2 auth request: {e}")),
                    true,
                ));
            }
        };

        let auth_res = tokio::time::timeout(Duration::from_secs(10), async {
            let mut req_stream = send_request
                .send_request(req)
                .await
                .map_err(|e| ScError::Protocol(format!("Hysteria2 auth send failed: {e}")))?;
            req_stream
                .finish()
                .await
                .map_err(|e| ScError::Protocol(format!("Hysteria2 auth finish failed: {e}")))?;
            req_stream
                .recv_response()
                .await
                .map_err(|e| ScError::Protocol(format!("Hysteria2 auth response failed: {e}")))
        })
        .await;

        let resp = match auth_res {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                driver_task.abort();
                conn.close(HY2_CLOSE_PROTOCOL_ERR.into(), b"");
                endpoint.close(HY2_CLOSE_PROTOCOL_ERR.into(), b"");
                return Err((e, false));
            }
            Err(_) => {
                driver_task.abort();
                conn.close(HY2_CLOSE_PROTOCOL_ERR.into(), b"");
                endpoint.close(HY2_CLOSE_PROTOCOL_ERR.into(), b"");
                return Err((ScError::Timeout, false));
            }
        };

        let status = resp.status().as_u16();
        if status != HY2_STATUS_AUTH_OK {
            driver_task.abort();
            conn.close(HY2_CLOSE_PROTOCOL_ERR.into(), b"");
            endpoint.close(HY2_CLOSE_PROTOCOL_ERR.into(), b"");
            return Err((
                ScError::Protocol(format!(
                    "Hysteria2 authentication rejected with HTTP status {status} (expected 233)"
                )),
                true, // Definitive server auth rejection; do not retry alternate IPs
            ));
        }

        // Switch QUIC congestion controller from BBR to Hysteria Brutal when both client `up`
        // and server `/auth` `Hysteria-CC-RX` advertise positive bandwidth.
        if self.up_bps > 0 {
            let hdr_rx = resp
                .headers()
                .get("hysteria-cc-rx")
                .and_then(|v| v.to_str().ok());
            let srv_rx_bps = parse_server_cc_rx_header(hdr_rx, self.up_bps);
            if srv_rx_bps > 0 {
                let effective_bps = self.up_bps.min(srv_rx_bps);
                brutal_rate_bps.store(effective_bps, Ordering::Release);
            }
        }

        let udp_sessions: Arc<SyncMutex<HashMap<u32, mpsc::Sender<Bytes>>>> =
            Arc::new(SyncMutex::new(HashMap::new()));
        let demux_sessions = Arc::clone(&udp_sessions);
        let demux_conn = conn.clone();

        let active_bidi_streams = Arc::new(AtomicUsize::new(0));
        let last_active_at_ms = Arc::new(AtomicU64::new(hy2_monotonic_ms()));
        let last_active_demux = Arc::clone(&last_active_at_ms);

        let udp_demux_task = tokio::spawn(async move {
            while let Ok(dgram) = demux_conn.read_datagram().await {
                if dgram.len() < 9 {
                    continue;
                }
                last_active_demux.store(hy2_monotonic_ms(), Ordering::Release);
                let sid = u32::from_be_bytes([dgram[0], dgram[1], dgram[2], dgram[3]]);
                let tx_opt = demux_sessions.lock().get(&sid).cloned();
                if let Some(tx) = tx_opt {
                    let _ = tx.try_send(dgram);
                }
            }
        });

        let sess = Arc::new(Hy2Session {
            endpoint,
            conn,
            _h3_send_request: AsyncMutex::new(send_request),
            h3_driver_task: driver_task,
            udp_demux_task,
            idle_reaper_task: SyncMutex::new(None),
            active_bidi_streams,
            last_active_at_ms,
            next_udp_session_id: AtomicU32::new(1),
            udp_sessions,
            closed: AtomicBool::new(false),
        });
        Self::spawn_session_idle_reaper(Arc::downgrade(self), &sess);
        Ok(sess)
    }

    fn spawn_session_idle_reaper(outbound_weak: std::sync::Weak<Self>, sess: &Arc<Hy2Session>) {
        let sess_weak = Arc::downgrade(sess);
        let idle_ms_init = outbound_weak
            .upgrade()
            .map(|o| o.idle_timeout_ms.load(Ordering::Acquire))
            .unwrap_or(HY2_DEFAULT_IDLE_TIMEOUT.as_millis() as u64)
            .max(100);
        let keepalive_dur = outbound_weak
            .upgrade()
            .map(|o| o.keep_alive_interval)
            .unwrap_or(HY2_ACTIVE_KEEPALIVE_INTERVAL);
        let tick_dur = Duration::from_millis((idle_ms_init / 3).clamp(25, 5_000));
        let jh = tokio::spawn(async move {
            let mut interval = tokio::time::interval(tick_dur);
            interval.tick().await;
            let mut last_ping_at = Instant::now();
            loop {
                interval.tick().await;
                let Some(s) = sess_weak.upgrade() else {
                    return;
                };
                if !s.is_alive() {
                    return;
                }
                let has_active = s.active_bidi_streams.load(Ordering::Acquire) > 0
                    || !s.udp_sessions.lock().is_empty();
                if has_active {
                    s.last_active_at_ms
                        .store(hy2_monotonic_ms(), Ordering::Release);
                    if last_ping_at.elapsed() >= keepalive_dur {
                        // Send a 0-byte RFC 9221 QUIC DATAGRAM to refresh the idle timer ONLY
                        // while active TCP streams or UDP sessions exist (`< 9` B is a no-op on Hysteria2).
                        let _ = s.conn.send_datagram(Bytes::new());
                        last_ping_at = Instant::now();
                    }
                    continue;
                }
                let idle_limit_ms = outbound_weak
                    .upgrade()
                    .map(|o| o.idle_timeout_ms.load(Ordering::Acquire))
                    .unwrap_or(idle_ms_init)
                    .max(100);
                let idle_elapsed =
                    hy2_monotonic_ms().saturating_sub(s.last_active_at_ms.load(Ordering::Acquire));
                if idle_elapsed >= idle_limit_ms {
                    if let Some(ob) = outbound_weak.upgrade() {
                        ob.invalidate_session(&s);
                    } else {
                        s.close(HY2_CLOSE_OK);
                    }
                    return;
                }
            }
        });
        *sess.idle_reaper_task.lock() = Some(jh);
    }

    async fn dial_fresh_session(self: &Arc<Self>) -> Result<Arc<Hy2Session>> {
        if sc_transport::configured_dialer_proxy_tag(self.stream_settings.as_ref()).is_some() {
            let dialer = self.proxy_dialer.lock().clone();
            let (udp_sock, remote_addr) = sc_transport::bind_proxied_quinn_socket(
                &self.server,
                self.stream_settings.as_ref(),
                dialer.as_ref(),
                sc_types::current_proxy_dial_depth(),
            )
            .await?;
            return self
                .dial_with_quinn_socket(udp_sock, remote_addr, Duration::from_secs(12))
                .await
                .map_err(|(err, _)| err);
        }

        let candidates =
            sc_transport::resolve_quinn_candidates(&self.server, &self.resolver).await?;
        let total = candidates.len();
        let mut last_err: Option<ScError> = None;

        for (idx, remote_addr) in candidates.into_iter().enumerate() {
            if self.shutting_down.load(Ordering::Acquire) {
                return Err(ScError::Protocol("Hysteria2 outbound is shut down".into()));
            }
            let per_attempt_timeout = if idx + 1 < total {
                Duration::from_secs(6)
            } else {
                Duration::from_secs(12)
            };

            match self
                .dial_single_candidate(remote_addr, per_attempt_timeout)
                .await
            {
                Ok(sess) => return Ok(sess),
                Err((err, stop_immediately)) => {
                    if stop_immediately {
                        return Err(err);
                    }
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| ScError::Dns("no reachable Hysteria2 QUIC endpoint".into())))
    }

    async fn get_or_connect_session(self: &Arc<Self>) -> Result<Arc<Hy2Session>> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(ScError::Protocol("Hysteria2 outbound is shut down".into()));
        }

        // Fast lock-free path when a healthy session is already cached.
        {
            let mut g = self.session_slot.lock();
            if let Some(existing) = g.as_ref() {
                if existing.is_alive() {
                    return Ok(Arc::clone(existing));
                }
                if let Some(dead) = g.take() {
                    dead.close(HY2_CLOSE_OK);
                }
            }
        }

        let _dial_serial = self.dial_mutex.lock().await;

        for attempt in 0..2 {
            if self.shutting_down.load(Ordering::Acquire) {
                return Err(ScError::Protocol("Hysteria2 outbound is shut down".into()));
            }

            {
                let mut g = self.session_slot.lock();
                if let Some(existing) = g.as_ref() {
                    if existing.is_alive() {
                        return Ok(Arc::clone(existing));
                    }
                    if let Some(dead) = g.take() {
                        dead.close(HY2_CLOSE_OK);
                    }
                }
            }

            let epoch_before = self.session_epoch.load(Ordering::Acquire);
            let cancel_fut = self.cancel_notify.notified();
            tokio::pin!(cancel_fut);

            if self.shutting_down.load(Ordering::Acquire) {
                return Err(ScError::Protocol("Hysteria2 outbound is shut down".into()));
            }

            let dial_res = tokio::select! {
                biased;
                () = &mut cancel_fut => Err(ScError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Hysteria2 dial interrupted by network change or shutdown",
                ))),
                res = self.dial_fresh_session() => res,
            };

            match dial_res {
                Ok(fresh) => {
                    let mut g = self.session_slot.lock();
                    if self.shutting_down.load(Ordering::Acquire) {
                        drop(g);
                        fresh.close(HY2_CLOSE_OK);
                        return Err(ScError::Protocol("Hysteria2 outbound is shut down".into()));
                    }
                    if self.session_epoch.load(Ordering::Acquire) != epoch_before && attempt == 0 {
                        // Network changed mid-handshake: close stale socket and redial on new path!
                        drop(g);
                        fresh.close(HY2_CLOSE_OK);
                        continue;
                    }
                    if let Some(old) = g.replace(Arc::clone(&fresh)) {
                        old.close(HY2_CLOSE_OK);
                    }
                    return Ok(fresh);
                }
                Err(e) => {
                    if self.shutting_down.load(Ordering::Acquire) {
                        return Err(ScError::Protocol("Hysteria2 outbound is shut down".into()));
                    }
                    if self.session_epoch.load(Ordering::Acquire) != epoch_before && attempt == 0 {
                        // Interrupted by `on_network_change`: retry immediately on the new interface!
                        continue;
                    }
                    return Err(e);
                }
            }
        }

        Err(ScError::Protocol(
            "Hysteria2 session dial aborted across network transitions".into(),
        ))
    }

    async fn open_tcp_bidi(
        self: &Arc<Self>,
    ) -> Result<(Hy2StreamActivityGuard, quinn::SendStream, quinn::RecvStream)> {
        let sess = self.get_or_connect_session().await?;
        let guard = Hy2StreamActivityGuard::acquire(&sess);
        match sess.conn.open_bi().await {
            Ok((send, recv)) => Ok((guard, send, recv)),
            Err(_) => {
                drop(guard);
                // Pooled connection may have silently expired; invalidate and reconnect once.
                self.invalidate_session(&sess);
                let fresh = self.get_or_connect_session().await?;
                let fresh_guard = Hy2StreamActivityGuard::acquire(&fresh);
                let (send, recv) = fresh
                    .conn
                    .open_bi()
                    .await
                    .map_err(|e| ScError::Protocol(format!("Hysteria2 open_bi failed: {e}")))?;
                Ok((fresh_guard, send, recv))
            }
        }
    }
}

#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hy2TransportSnapshot {
    pub up_bps: u64,
    pub cc_rx_bytes_per_sec: u64,
    pub force_brutal: bool,
    pub bbr_aggressive: bool,
    pub stream_receive_window: u32,
    pub conn_receive_window: u32,
    pub keep_alive_interval: Duration,
    pub idle_timeout: Duration,
    pub disable_pmtud: bool,
}

pub struct Hysteria2Outbound {
    inner: Arc<Hy2OutboundInner>,
}

impl Hysteria2Outbound {
    #[doc(hidden)]
    pub fn transport_snapshot(&self) -> Hy2TransportSnapshot {
        Hy2TransportSnapshot {
            up_bps: self.inner.up_bps,
            cc_rx_bytes_per_sec: self.inner.cc_rx_bytes_per_sec,
            force_brutal: self.inner.force_brutal,
            bbr_aggressive: self.inner.bbr_aggressive,
            stream_receive_window: self.inner.stream_receive_window,
            conn_receive_window: self.inner.conn_receive_window,
            keep_alive_interval: self.inner.keep_alive_interval,
            idle_timeout: Duration::from_millis(self.inner.idle_timeout_ms.load(Ordering::Acquire)),
            disable_pmtud: self.inner.disable_pmtud,
        }
    }

    #[doc(hidden)]
    pub fn set_idle_timeout(&self, idle: Duration) {
        self.inner
            .idle_timeout_ms
            .store(idle.as_millis().max(100) as u64, Ordering::Release);
    }

    #[doc(hidden)]
    pub fn has_alive_session(&self) -> bool {
        self.inner
            .session_slot
            .lock()
            .as_ref()
            .is_some_and(|s| s.is_alive())
    }
    pub fn from_config(cfg: &OutboundConfig, resolver: Arc<dyn DnsResolver>) -> Result<Self> {
        let settings: Hy2SettingsJson = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| ScError::Config(format!("invalid Hysteria2 settings: {e}")))?;

        if let Some(ver) = settings.version
            && ver != 2
        {
            return Err(ScError::Config(format!(
                "unsupported Hysteria version {ver} (only v2 is supported)"
            )));
        }
        if let Some(ver) = cfg
            .stream_settings
            .as_ref()
            .and_then(|s| s.hysteria_settings.as_ref())
            .and_then(|h| h.version)
            && ver != 2
        {
            return Err(ScError::Config(format!(
                "unsupported Hysteria stream version {ver} (only v2 is supported)"
            )));
        }

        let (raw_addr, port, srv_auth) =
            if let Some(addr) = settings.address.filter(|a| !a.trim().is_empty()) {
                (
                    addr,
                    settings.port.unwrap_or(443),
                    settings.auth.or(settings.password),
                )
            } else if let Some(srv) = settings.servers.first() {
                (
                    srv.address.clone(),
                    if srv.port == 0 { 443 } else { srv.port },
                    srv.auth.clone().or_else(|| srv.password.clone()),
                )
            } else {
                return Err(ScError::Config(
                    "Hysteria2 server address is missing".into(),
                ));
            };

        let clean_host = raw_addr
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if clean_host.is_empty() || port == 0 {
            return Err(ScError::Config(
                "Hysteria2 server address and port must be non-empty".into(),
            ));
        }
        let server = if let Ok(ip) = clean_host.parse::<IpAddr>() {
            TargetAddr::Ip(SocketAddr::new(ip, port))
        } else {
            TargetAddr::Domain(clean_host.to_owned(), port)
        };

        let hy_stream = cfg
            .stream_settings
            .as_ref()
            .and_then(|s| s.hysteria_settings.as_ref());
        let quic_params = cfg
            .stream_settings
            .as_ref()
            .and_then(StreamSettings::effective_quic_params);

        let auth = hy_stream
            .and_then(|h| h.auth.clone())
            .or(srv_auth)
            .unwrap_or_default();

        let raw_up = quic_params
            .and_then(|qp| qp.brutal_up.as_deref())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                hy_stream
                    .and_then(|h| h.up.as_deref())
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| settings.up.as_deref().filter(|s| !s.trim().is_empty()))
            .unwrap_or("");
        let raw_down = quic_params
            .and_then(|qp| qp.brutal_down.as_deref())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                hy_stream
                    .and_then(|h| h.down.as_deref())
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| settings.down.as_deref().filter(|s| !s.trim().is_empty()))
            .unwrap_or("");

        let parsed_up_bps = parse_bandwidth_bytes_per_sec(raw_up);
        let parsed_down_bps = parse_bandwidth_bytes_per_sec(raw_down);

        let congestion_lc = quic_params
            .and_then(|qp| qp.congestion.as_deref())
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();

        let (up_bps, cc_rx_bytes_per_sec, force_brutal) = match congestion_lc.as_str() {
            // Explicit `"bbr"` forces BBR on both directions (`Hysteria-CC-RX: 0` + no `BrutalController`),
            // even when `up`/`down` or `brutalUp`/`brutalDown` are present in the subscription!
            "bbr" => (0, 0, false),
            "force-brutal" => (parsed_up_bps, parsed_down_bps, parsed_up_bps > 0),
            // `"brutal"` or unset: allow Hysteria Brutal when `up_bps > 0`.
            _ => (parsed_up_bps, parsed_down_bps, false),
        };

        let bbr_aggressive = quic_params
            .and_then(|qp| qp.bbr_profile.as_deref())
            .is_some_and(|p| p.trim().eq_ignore_ascii_case("aggressive"));
        let mut bbr_cfg = BbrConfig::default();
        if bbr_aggressive {
            bbr_cfg.initial_window(32 * 1200);
        }

        let keep_alive_interval = quic_params
            .and_then(QuicParamsConfig::clamped_keep_alive_secs)
            .map(Duration::from_secs)
            .unwrap_or(HY2_ACTIVE_KEEPALIVE_INTERVAL);
        let initial_idle_timeout = quic_params
            .and_then(QuicParamsConfig::clamped_max_idle_timeout_secs)
            .map(Duration::from_secs)
            .unwrap_or(HY2_DEFAULT_IDLE_TIMEOUT);

        let (stream_receive_window, conn_receive_window) =
            QuicParamsConfig::effective_receive_windows(
                quic_params,
                HY2_STREAM_RECEIVE_WINDOW,
                HY2_CONN_RECEIVE_WINDOW,
            );
        let disable_pmtud = quic_params
            .and_then(|qp| qp.disable_path_mtu_discovery)
            .unwrap_or(false);

        let tls_cfg = cfg
            .stream_settings
            .as_ref()
            .and_then(|s| s.tls_settings.as_ref());

        let sni = tls_cfg
            .and_then(|t| t.server_name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| server.host_str());

        let pins = if let Some(pin_spec) = tls_cfg
            .and_then(|t| t.pinned_peer_cert_sha256.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parse_sha256_pins(pin_spec)?
        } else {
            Vec::new()
        };

        let verify_by_name = tls_cfg
            .and_then(|t| t.verify_peer_cert_by_name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(ScRustlsServerVerifier::with_verify_names(
            sni.clone(),
            verify_by_name,
            pins,
        ));
        let mut rustls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| ScError::Tls(format!("rustls TLS 1.3 config error: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        rustls_cfg.alpn_protocols = vec![b"h3".to_vec()];

        let quic_crypto: Arc<dyn quinn::crypto::ClientConfig> = Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)
                .map_err(|e| ScError::Tls(format!("quinn rustls config error: {e}")))?,
        );

        let udp_mask_overhead = udp_finalmask_overhead_bytes(cfg.stream_settings.as_ref());

        let tag = cfg.tag.clone().unwrap_or_else(|| "proxy".to_owned());
        let protocol_label = cfg.protocol.to_ascii_lowercase();
        let telemetry = Arc::new(OutboundTelemetry::new(
            tag.clone(),
            protocol_label.clone(),
            false,
            true,
        ));

        Ok(Self {
            inner: Arc::new(Hy2OutboundInner {
                tag,
                protocol_label,
                server,
                sni,
                auth,
                up_bps,
                cc_rx_bytes_per_sec,
                force_brutal,
                bbr_aggressive,
                stream_receive_window,
                conn_receive_window,
                keep_alive_interval,
                disable_pmtud,
                udp_mask_overhead,
                quic_crypto,
                bbr_cfg: Arc::new(bbr_cfg),
                stream_settings: cfg.stream_settings.clone(),
                proxy_dialer: SyncMutex::new(None),
                resolver,
                telemetry,
                session_slot: SyncMutex::new(None),
                dial_mutex: AsyncMutex::new(()),
                session_epoch: AtomicU64::new(0),
                idle_timeout_ms: AtomicU64::new(initial_idle_timeout.as_millis() as u64),
                cancel_notify: Notify::new(),
                shutdown_notify: Notify::new(),
                shutting_down: AtomicBool::new(false),
            }),
        })
    }
}

#[async_trait]
impl OutboundHandler for Hysteria2Outbound {
    fn tag(&self) -> &str {
        &self.inner.tag
    }

    fn protocol_name(&self) -> &str {
        &self.inner.protocol_label
    }

    fn telemetry(&self) -> &Arc<OutboundTelemetry> {
        &self.inner.telemetry
    }

    async fn connect_stream(&self, target: &TargetAddr) -> Result<BoxStream> {
        let _dial_guard = self.inner.telemetry.begin_dial();
        let started = _dial_guard.started_at();

        let (activity, mut send, mut recv) = match self.inner.open_tcp_bidi().await {
            Ok(triple) => triple,
            Err(e) => {
                self.inner
                    .telemetry
                    .record_dial_failed(matches!(e, ScError::Timeout));
                return Err(e);
            }
        };

        let addr_str = format_host_port(target);
        let addr_bytes = addr_str.as_bytes();
        if addr_bytes.is_empty() || addr_bytes.len() > HY2_MAX_ADDR_LEN {
            self.inner.telemetry.record_dial_failed(false);
            return Err(ScError::Protocol(
                "Hysteria2 TCP target address length invalid".into(),
            ));
        }

        let pad = random_ascii_padding(64, 512);
        let pad_bytes = pad.as_bytes();
        let mut req_buf = Vec::with_capacity(16 + addr_bytes.len() + pad_bytes.len());
        encode_quic_varint(&mut req_buf, HY2_FRAME_TCP_REQUEST)?;
        encode_quic_varint(&mut req_buf, addr_bytes.len() as u64)?;
        req_buf.put_slice(addr_bytes);
        encode_quic_varint(&mut req_buf, pad_bytes.len() as u64)?;
        req_buf.put_slice(pad_bytes);

        let handshake_res: Result<()> = tokio::time::timeout(Duration::from_secs(10), async {
            <quinn::SendStream as AsyncWriteExt>::write_all(&mut send, &req_buf)
                .await
                .map_err(ScError::Io)?;
            <quinn::SendStream as AsyncWriteExt>::flush(&mut send)
                .await
                .map_err(ScError::Io)?;

            let status = recv.read_u8().await.map_err(ScError::Io)?;
            let msg_len = read_quic_varint(&mut recv).await.map_err(ScError::Io)? as usize;
            if msg_len > HY2_MAX_MSG_LEN {
                return Err(ScError::Protocol(format!(
                    "Hysteria2 TCPResponse msg_len {msg_len} exceeds limit"
                )));
            }
            let mut msg_bytes = vec![0u8; msg_len];
            if msg_len > 0 {
                <quinn::RecvStream as AsyncReadExt>::read_exact(&mut recv, &mut msg_bytes)
                    .await
                    .map_err(ScError::Io)?;
            }
            let pad_len = read_quic_varint(&mut recv).await.map_err(ScError::Io)? as usize;
            if pad_len > HY2_MAX_PAD_LEN {
                return Err(ScError::Protocol(format!(
                    "Hysteria2 TCPResponse pad_len {pad_len} exceeds limit"
                )));
            }
            if pad_len > 0 {
                let mut skip = vec![0u8; pad_len];
                <quinn::RecvStream as AsyncReadExt>::read_exact(&mut recv, &mut skip)
                    .await
                    .map_err(ScError::Io)?;
            }

            if status != 0x00 {
                let msg = String::from_utf8_lossy(&msg_bytes);
                return Err(ScError::Protocol(format!(
                    "Hysteria2 server rejected TCP stream (status=0x{status:02x}): {msg}"
                )));
            }
            Ok(())
        })
        .await
        .map_err(|_| ScError::Timeout)
        .and_then(|r| r);

        if let Err(e) = handshake_res {
            self.inner
                .telemetry
                .record_dial_failed(matches!(e, ScError::Timeout));
            let _ = send.reset(0u32.into());
            return Err(e);
        }

        self.inner.telemetry.record_dial_ok(started);
        let stream: BoxStream = Box::new(Hy2BidiStream {
            send,
            recv,
            _activity: activity,
        });
        Ok(self.inner.telemetry.wrap_stream(stream))
    }

    async fn connect_datagram(&self, _target: &TargetAddr) -> Result<BoxDatagram> {
        let _dial_guard = self.inner.telemetry.begin_dial();
        let started = _dial_guard.started_at();
        let sess = match self.inner.get_or_connect_session().await {
            Ok(s) => s,
            Err(e) => {
                self.inner
                    .telemetry
                    .record_dial_failed(matches!(e, ScError::Timeout));
                return Err(e);
            }
        };

        let session_id = sess.next_udp_session_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(256);
        sess.udp_sessions.lock().insert(session_id, tx.clone());

        self.inner.telemetry.record_dial_ok(started);
        Ok(Box::new(Hy2Datagram {
            outbound: Arc::clone(&self.inner),
            binding: SyncMutex::new((sess, session_id)),
            tx,
            rx: AsyncMutex::new((rx, Hy2Defragger::default())),
        }))
    }

    fn set_proxy_dialer(&self, dialer: Arc<dyn ProxyDialer>) {
        *self.inner.proxy_dialer.lock() = Some(dialer);
    }

    fn shed_pooled(&self, orphans: bool) -> usize {
        let evicted = {
            let mut g = self.inner.session_slot.lock();
            let Some(cur) = g.as_ref() else {
                return 0;
            };
            let dead = !cur.is_alive();
            let no_tcp = self.inner.telemetry.active_flow_count() == 0;
            let no_udp = cur.udp_sessions.lock().is_empty();
            if dead || (no_tcp && (orphans || no_udp)) {
                g.take()
            } else {
                None
            }
        };
        if let Some(sess) = evicted {
            self.inner.session_epoch.fetch_add(1, Ordering::AcqRel);
            sess.close(HY2_CLOSE_OK);
            1
        } else {
            0
        }
    }

    fn on_network_change(&self) {
        self.inner.session_epoch.fetch_add(1, Ordering::AcqRel);
        self.inner.cancel_notify.notify_waiters();
        if let Some(sess) = self.inner.session_slot.lock().take() {
            sess.close(HY2_CLOSE_OK);
        }
    }

    fn shutdown(&self) {
        self.inner.shutting_down.store(true, Ordering::Release);
        self.inner.session_epoch.fetch_add(1, Ordering::AcqRel);
        self.inner.cancel_notify.notify_waiters();
        self.inner.shutdown_notify.notify_waiters();
        if let Some(sess) = self.inner.session_slot.lock().take() {
            sess.close(HY2_CLOSE_OK);
        }
        let _ = self.inner.telemetry.close_all_flows();
    }
}

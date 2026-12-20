//! XTLS Vision (`xtls-rprx-vision`) state machine: inner TLS 1.3 filter, padding/unpadding,
//! VLESS header camouflage coalescing, and outer TLS/REALITY raw-TCP splice cutover (`0x02`).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use sc_types::{AsyncStream, BoxStream, DetachedRawTcp};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const VISION_BUF_SIZE: usize = 8192;
pub const VISION_MAX_PAYLOAD_CHUNK: usize = VISION_BUF_SIZE - 21; // 8171
pub const VISION_MAX_WRITE_ACCEPT: usize = VISION_BUF_SIZE * 4; // 32768 (> 16406 max TLS 1.3 record)

pub const CMD_PADDING_CONTINUE: u8 = 0x00;
pub const CMD_PADDING_END: u8 = 0x01;
pub const CMD_PADDING_DIRECT: u8 = 0x02;

pub const DEFAULT_TESTSEED: [u32; 4] = [900, 500, 900, 256];

const TLS_CLIENT_HANDSHAKE_START: [u8; 2] = [0x16, 0x03];
const TLS_SERVER_HANDSHAKE_START: [u8; 3] = [0x16, 0x03, 0x03];
const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_HANDSHAKE_SERVER_HELLO: u8 = 0x02;
const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
const MAX_TLS_RECORD_BODY_LEN: usize = 18_432;
const MAX_SERVER_HELLO_ACCUM_LEN: usize = 16_389;

/// Shared XTLS Vision traffic inspection state (`proxy.TrafficState` in `xray-core`).
#[derive(Clone, Debug)]
pub struct TrafficState {
    pub user_uuid: [u8; 16],
    pub number_of_packet_to_filter: i32,
    pub enable_xtls: bool,
    pub is_tls12_or_above: bool,
    pub is_tls: bool,
    pub cipher: u16,
    pub remaining_server_hello: i32,
    server_hello_buf: Vec<u8>,
}

impl TrafficState {
    pub fn new(user_uuid: [u8; 16]) -> Self {
        Self {
            user_uuid,
            number_of_packet_to_filter: 8,
            enable_xtls: false,
            is_tls12_or_above: false,
            is_tls: false,
            cipher: 0,
            remaining_server_hello: -1,
            server_hello_buf: Vec::new(),
        }
    }
}

/// Per-direction reader unpadding state (`ReaderLinkState` in `xray-core`).
#[derive(Clone, Debug)]
pub struct VisionReaderState {
    pub within_padding_buffers: bool,
    pub reader_direct_copy: bool,
    pub remaining_command: i32,
    pub remaining_content: i32,
    pub remaining_padding: i32,
    pub current_command: u8,
}

impl Default for VisionReaderState {
    fn default() -> Self {
        Self {
            within_padding_buffers: true,
            reader_direct_copy: false,
            remaining_command: -1,
            remaining_content: -1,
            remaining_padding: -1,
            current_command: 0,
        }
    }
}

impl VisionReaderState {
    pub fn is_initial(&self) -> bool {
        self.remaining_command == -1 && self.remaining_content == -1 && self.remaining_padding == -1
    }
}

/// Inspect inner buffers for TLS ClientHello / ServerHello and TLS 1.3 cipher suite (`XtlsFilterTls`),
/// reassembling fragmented `ServerHello` records across small TCP segments (~1440 B).
pub fn xtls_filter_tls<B: AsRef<[u8]>>(chunks: &[B], state: &mut TrafficState) {
    xtls_filter_tls_internal(chunks, state, true);
}

fn xtls_filter_tls_internal<B: AsRef<[u8]>>(
    chunks: &[B],
    state: &mut TrafficState,
    decrement_packet_budget: bool,
) {
    for chunk in chunks {
        let b = chunk.as_ref();
        if b.is_empty() {
            continue;
        }
        if decrement_packet_budget {
            state.number_of_packet_to_filter -= 1;
        }

        let starts_sh_prefix = if b.len() >= 6 {
            b[..3] == TLS_SERVER_HANDSHAKE_START && b[5] == TLS_HANDSHAKE_SERVER_HELLO
        } else {
            let p = b.len().min(TLS_SERVER_HANDSHAKE_START.len());
            b[..p] == TLS_SERVER_HANDSHAKE_START[..p]
        };

        if !state.server_hello_buf.is_empty() || state.remaining_server_hello > 0 || starts_sh_prefix
        {
            if state.server_hello_buf.is_empty() && !starts_sh_prefix {
                // Legacy fallback if caller manually mutated `remaining_server_hello`.
                let end = (state.remaining_server_hello as usize).min(b.len());
                state.remaining_server_hello -= b.len() as i32;
                if b[..end]
                    .windows(TLS13_SUPPORTED_VERSIONS.len())
                    .any(|w| w == TLS13_SUPPORTED_VERSIONS)
                {
                    if matches!(state.cipher, 0x1301..=0x1304) {
                        state.enable_xtls = true;
                    }
                    state.number_of_packet_to_filter = 0;
                    state.server_hello_buf = Vec::new();
                    return;
                } else if state.remaining_server_hello <= 0 {
                    state.number_of_packet_to_filter = 0;
                    state.server_hello_buf = Vec::new();
                    return;
                }
                continue;
            }

            let room = MAX_SERVER_HELLO_ACCUM_LEN.saturating_sub(state.server_hello_buf.len());
            let copy_len = b.len().min(room);
            state.server_hello_buf.extend_from_slice(&b[..copy_len]);

            if state.server_hello_buf.len() >= 6 {
                if state.server_hello_buf[..3] != TLS_SERVER_HANDSHAKE_START
                    || state.server_hello_buf[5] != TLS_HANDSHAKE_SERVER_HELLO
                {
                    // Not a ServerHello after all; check if it's a ClientHello.
                    if state.server_hello_buf[..2] == TLS_CLIENT_HANDSHAKE_START
                        && state.server_hello_buf[5] == TLS_HANDSHAKE_CLIENT_HELLO
                    {
                        state.is_tls = true;
                    }
                    state.server_hello_buf = Vec::new();
                    state.remaining_server_hello = -1;
                    continue;
                }

                let sh_total = (u16::from_be_bytes([
                    state.server_hello_buf[3],
                    state.server_hello_buf[4],
                ]) as usize)
                    + 5;
                state.is_tls12_or_above = true;
                state.is_tls = true;
                let have = state.server_hello_buf.len().min(sh_total);
                state.remaining_server_hello =
                    (sh_total as i32) - (state.server_hello_buf.len() as i32);

                if have >= 79 && sh_total >= 79 {
                    let session_id_len = state.server_hello_buf[43] as usize;
                    if 46 + session_id_len <= have {
                        state.cipher = u16::from_be_bytes([
                            state.server_hello_buf[44 + session_id_len],
                            state.server_hello_buf[45 + session_id_len],
                        ]);
                    }
                }

                let has_tls13_ext = state.server_hello_buf[..have]
                    .windows(TLS13_SUPPORTED_VERSIONS.len())
                    .any(|w| w == TLS13_SUPPORTED_VERSIONS);

                if has_tls13_ext && state.cipher != 0 {
                    // 0x1301..=0x1304 enable XTLS; 0x1305 (TLS_AES_128_CCM_8_SHA256) is explicitly excluded.
                    if matches!(state.cipher, 0x1301..=0x1304) {
                        state.enable_xtls = true;
                    }
                    state.number_of_packet_to_filter = 0;
                    state.remaining_server_hello = 0;
                    state.server_hello_buf = Vec::new();
                    return;
                } else if state.remaining_server_hello <= 0
                    || state.server_hello_buf.len() >= MAX_SERVER_HELLO_ACCUM_LEN
                {
                    state.number_of_packet_to_filter = 0;
                    state.remaining_server_hello = 0;
                    state.server_hello_buf = Vec::new();
                    return;
                }
            }
            continue;
        }

        if b.len() >= 6
            && b[..2] == TLS_CLIENT_HANDSHAKE_START
            && b[5] == TLS_HANDSHAKE_CLIENT_HELLO
        {
            state.is_tls = true;
        }
    }
}

/// Verify that the concatenated slices form one or more complete TLS ApplicationData (`0x17 0x03 0x03`) records.
pub fn is_complete_record<B: AsRef<[u8]>>(chunks: &[B]) -> bool {
    let total_len: usize = chunks.iter().map(|c| c.as_ref().len()).sum();
    if total_len == 0 {
        return false;
    }

    let mut header_len: usize = 5;
    let mut record_len: usize = 0;

    for c in chunks {
        let mut slice = c.as_ref();
        while !slice.is_empty() {
            if header_len > 0 {
                let data = slice[0];
                slice = &slice[1..];
                match header_len {
                    5 => {
                        if data != 0x17 {
                            return false;
                        }
                    }
                    4 | 3 => {
                        if data != 0x03 {
                            return false;
                        }
                    }
                    2 => {
                        record_len = (data as usize) << 8;
                    }
                    1 => {
                        record_len |= data as usize;
                        if record_len == 0 {
                            return false;
                        }
                    }
                    _ => unreachable!(),
                }
                header_len -= 1;
            } else {
                let take = slice.len().min(record_len);
                slice = &slice[take..];
                record_len -= take;
                if record_len == 0 {
                    header_len = 5;
                }
            }
        }
    }

    header_len == 5 && record_len == 0
}

fn rfind_tls_app_data(haystack: &[u8]) -> Option<usize> {
    haystack
        .windows(TLS_APPLICATION_DATA_START.len())
        .rposition(|w| w == TLS_APPLICATION_DATA_START)
}

/// Split buffers of length `>= 8171` (`8192 - 21`) so Vision header + UUID fit inside 8192-byte frames.
pub fn reshape_multi_buffer(chunks: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let need_reshape = chunks
        .iter()
        .filter(|b| b.len() >= VISION_MAX_PAYLOAD_CHUNK)
        .count();
    if need_reshape == 0 {
        return chunks;
    }
    let mut out = Vec::with_capacity(chunks.len() + need_reshape);
    for b in chunks {
        if b.len() >= VISION_MAX_PAYLOAD_CHUNK {
            let mut split_at = rfind_tls_app_data(&b).unwrap_or(0);
            if !(21..=VISION_MAX_PAYLOAD_CHUNK).contains(&split_at) {
                split_at = VISION_BUF_SIZE / 2;
            }
            out.push(b[..split_at].to_vec());
            out.push(b[split_at..].to_vec());
        } else {
            out.push(b);
        }
    }
    out
}

/// Encode one Vision-padded block (`[optional 16B UUID][cmd: u8][content_len: u16 BE][pad_len: u16 BE][content][padding]`).
pub fn xtls_padding(
    content: Option<&[u8]>,
    command: u8,
    write_once_uuid: &mut Option<[u8; 16]>,
    long_padding: bool,
    testseed: [u32; 4],
) -> Vec<u8> {
    let content_bytes = content.unwrap_or(&[]);
    let content_len = content_bytes.len() as i32;
    let mut rng = rand::thread_rng();

    let mut padding_len: i32 = if content_len < (testseed[0] as i32) && long_padding {
        let r = if testseed[1] > 0 {
            rng.gen_range(0..testseed[1]) as i32
        } else {
            0
        };
        r + (testseed[2] as i32) - content_len
    } else if testseed[3] > 0 {
        rng.gen_range(0..testseed[3]) as i32
    } else {
        0
    };

    if padding_len < 0 {
        padding_len = 0;
    }
    let max_pad = (VISION_BUF_SIZE as i32) - 21 - content_len;
    if padding_len > max_pad {
        padding_len = max_pad.max(0);
    }

    let content_len_u16 = content_len as u16;
    let padding_len_u16 = padding_len as u16;
    let uuid_len = if write_once_uuid.is_some() { 16 } else { 0 };
    let mut out =
        Vec::with_capacity(uuid_len + 5 + (content_len_u16 as usize) + (padding_len_u16 as usize));

    if let Some(uuid) = write_once_uuid.take() {
        out.extend_from_slice(&uuid);
    }
    out.push(command);
    out.extend_from_slice(&content_len_u16.to_be_bytes());
    out.extend_from_slice(&padding_len_u16.to_be_bytes());
    out.extend_from_slice(content_bytes);
    if padding_len_u16 > 0 {
        out.resize(out.len() + (padding_len_u16 as usize), 0u8);
    }
    out
}

/// Unpad a received byte slice using `VisionReaderState` (`XtlsUnpadding`).
pub fn xtls_unpadding(
    mut b: &[u8],
    user_uuid: &[u8; 16],
    reader: &mut VisionReaderState,
) -> Vec<u8> {
    if reader.is_initial() {
        if b.len() >= 21 && &b[..16] == user_uuid {
            b = &b[16..];
            reader.remaining_command = 5;
        } else {
            return b.to_vec();
        }
    }

    let mut out = Vec::with_capacity(b.len());
    while !b.is_empty() {
        if reader.remaining_command > 0 {
            let d = b[0];
            b = &b[1..];
            match reader.remaining_command {
                5 => reader.current_command = d,
                4 => reader.remaining_content = (d as i32) << 8,
                3 => reader.remaining_content |= d as i32,
                2 => reader.remaining_padding = (d as i32) << 8,
                1 => reader.remaining_padding |= d as i32,
                _ => unreachable!(),
            }
            reader.remaining_command -= 1;
        } else if reader.remaining_content > 0 {
            let n = b.len().min(reader.remaining_content as usize);
            out.extend_from_slice(&b[..n]);
            b = &b[n..];
            reader.remaining_content -= n as i32;
        } else if reader.remaining_padding > 0 {
            let n = b.len().min(reader.remaining_padding as usize);
            b = &b[n..];
            reader.remaining_padding -= n as i32;
        }

        if reader.remaining_command <= 0
            && reader.remaining_content <= 0
            && reader.remaining_padding <= 0
        {
            if reader.current_command == CMD_PADDING_CONTINUE {
                reader.remaining_command = 5;
            } else {
                reader.remaining_command = -1;
                reader.remaining_content = -1;
                reader.remaining_padding = -1;
                if !b.is_empty() {
                    out.extend_from_slice(b);
                }
                break;
            }
        }
    }

    if reader.remaining_command > 0
        || reader.remaining_content > 0
        || reader.remaining_padding > 0
        || reader.current_command == CMD_PADDING_CONTINUE
    {
        reader.within_padding_buffers = true;
    } else if reader.current_command == CMD_PADDING_END {
        reader.within_padding_buffers = false;
    } else if reader.current_command == CMD_PADDING_DIRECT {
        reader.within_padding_buffers = false;
        reader.reader_direct_copy = true;
    } else {
        reader.within_padding_buffers = false;
    }

    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponseHeaderState {
    Version,
    AddonsLen,
    AddonsBytes(usize),
    Done,
}

/// Tracks inner TLS record boundaries across arbitrary TCP segments (e.g. ~1440 B `smoltcp` MSS)
/// so uplink Vision reliably detects the exact end of a TLS 1.3 `ApplicationData (0x17)` record
/// and transitions cleanly to `CMD_PADDING_DIRECT (0x02)` splice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UplinkRecordTracker {
    Header { hdr: [u8; 5], hdr_len: u8 },
    Body { content_type: u8, remaining: usize },
    NotTls,
}

impl Default for UplinkRecordTracker {
    fn default() -> Self {
        Self::Header {
            hdr: [0u8; 5],
            hdr_len: 0,
        }
    }
}

struct UplinkScanOutcome {
    next_tracker: UplinkRecordTracker,
    saw_tls_handshake: bool,
    new_records_started: usize,
    last_complete_appdata_end: Option<usize>,
}

impl UplinkRecordTracker {
    fn scan(self, slice: &[u8]) -> UplinkScanOutcome {
        let mut st = self;
        let mut pos = 0usize;
        let mut saw_tls_handshake = false;
        let mut new_records_started = 0usize;
        let mut last_complete_appdata_end = None;

        while pos < slice.len() {
            match st {
                Self::NotTls => break,
                Self::Header {
                    mut hdr,
                    mut hdr_len,
                } => {
                    let need = (5 - hdr_len as usize).min(slice.len() - pos);
                    let h_off = hdr_len as usize;
                    hdr[h_off..h_off + need].copy_from_slice(&slice[pos..pos + need]);
                    pos += need;
                    hdr_len += need as u8;
                    if hdr_len < 5 {
                        st = Self::Header { hdr, hdr_len };
                        break;
                    }
                    let ct = hdr[0];
                    let ver_maj = hdr[1];
                    let ver_min = hdr[2];
                    let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                    let valid_tls = matches!(ct, 0x14..=0x17)
                        && ver_maj == 0x03
                        && ver_min <= 0x04
                        && rec_len <= MAX_TLS_RECORD_BODY_LEN;
                    if !valid_tls {
                        st = Self::NotTls;
                        break;
                    }
                    new_records_started += 1;
                    if ct == 0x16 {
                        saw_tls_handshake = true;
                    }
                    if rec_len == 0 {
                        if ct == 0x17 {
                            last_complete_appdata_end = Some(pos);
                        }
                        st = Self::Header {
                            hdr: [0u8; 5],
                            hdr_len: 0,
                        };
                    } else {
                        st = Self::Body {
                            content_type: ct,
                            remaining: rec_len,
                        };
                    }
                }
                Self::Body {
                    content_type,
                    remaining,
                } => {
                    let avail = slice.len() - pos;
                    if avail < remaining {
                        st = Self::Body {
                            content_type,
                            remaining: remaining - avail,
                        };
                        break;
                    }
                    pos += remaining;
                    if content_type == 0x17 {
                        last_complete_appdata_end = Some(pos);
                    }
                    st = Self::Header {
                        hdr: [0u8; 5],
                        hdr_len: 0,
                    };
                }
            }
        }

        UplinkScanOutcome {
            next_tracker: st,
            saw_tls_handshake,
            new_records_started,
            last_complete_appdata_end,
        }
    }
}

/// Bidirectional XTLS Vision stream wrapping an outer TLS 1.3 / REALITY `BoxStream`.
pub struct VisionStream {
    inner: BoxStream,
    detached: bool,
    state: TrafficState,
    testseed: [u32; 4],

    // Uplink state
    pending_vless_header: Option<Vec<u8>>,
    camouflage_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    header_read_waker: Option<std::task::Waker>,
    write_once_uuid: Option<[u8; 16]>,
    is_padding: bool,
    uplink_tracker: UplinkRecordTracker,
    writer_arm_direct_copy: bool,
    writer_direct_copy_ready: bool,
    write_buf: BytesMut,

    // Downlink state
    resp_hdr_state: ResponseHeaderState,
    initial_probe_buf: Vec<u8>,
    initial_probe_done: bool,
    reader: VisionReaderState,
    read_out: BytesMut,

    // Half-duplex independent splice cutover flags
    read_bypassed: bool,
    write_bypassed: bool,
}

impl VisionStream {
    pub fn new(
        inner: BoxStream,
        user_uuid: [u8; 16],
        vless_request_header: Vec<u8>,
        testseed: Option<[u32; 4]>,
    ) -> Self {
        Self {
            inner,
            detached: false,
            state: TrafficState::new(user_uuid),
            testseed: testseed.unwrap_or(DEFAULT_TESTSEED),
            pending_vless_header: if vless_request_header.is_empty() {
                None
            } else {
                Some(vless_request_header)
            },
            camouflage_timer: None,
            header_read_waker: None,
            write_once_uuid: Some(user_uuid),
            is_padding: true,
            uplink_tracker: UplinkRecordTracker::default(),
            writer_arm_direct_copy: false,
            writer_direct_copy_ready: false,
            write_buf: BytesMut::new(),
            resp_hdr_state: ResponseHeaderState::Version,
            initial_probe_buf: Vec::with_capacity(21),
            initial_probe_done: false,
            reader: VisionReaderState::default(),
            read_out: BytesMut::new(),
            read_bypassed: false,
            write_bypassed: false,
        }
    }

    /// Construct a `VisionStream` when VLESS response header is omitted (e.g., direct Vision unit tests).
    pub fn new_without_vless_headers(
        inner: BoxStream,
        user_uuid: [u8; 16],
        testseed: Option<[u32; 4]>,
    ) -> Self {
        let mut s = Self::new(inner, user_uuid, Vec::new(), testseed);
        s.resp_hdr_state = ResponseHeaderState::Done;
        s
    }

    pub fn is_detached(&self) -> bool {
        self.detached
    }

    pub fn traffic_state(&self) -> &TrafficState {
        &self.state
    }

    pub fn write_buf_capacity(&self) -> usize {
        self.write_buf.capacity()
    }

    pub fn read_buf_capacity(&self) -> usize {
        self.read_out.capacity()
    }

    /// Choose how many bytes from `buf` (`<= 32768`) to accept in this `poll_write` so that
    /// if a complete TLS 1.3 `ApplicationData` record finishes inside `buf`, the accepted slice
    /// ends cleanly on that record boundary for immediate `CMD_PADDING_DIRECT (0x02)` cutover.
    fn select_uplink_accept_len(&self, buf: &[u8]) -> usize {
        let max_accept = buf.len().min(VISION_MAX_WRITE_ACCEPT);
        if !self.is_padding || max_accept == 0 {
            return max_accept;
        }
        let scan = self.uplink_tracker.scan(&buf[..max_accept]);
        let will_be_tls = self.state.is_tls || scan.saw_tls_handshake;
        if will_be_tls && let Some(cutover_end) = scan.last_complete_appdata_end {
            return cutover_end;
        }
        max_accept
    }

    fn encode_uplink_payload(&mut self, payload: &[u8]) {
        if let Some(hdr) = self.pending_vless_header.take() {
            self.camouflage_timer = None;
            if let Some(w) = self.header_read_waker.take() {
                w.wake();
            }
            self.write_buf.extend_from_slice(&hdr);
        }

        if !self.is_padding {
            self.write_buf.extend_from_slice(payload);
            return;
        }

        let scan = self.uplink_tracker.scan(payload);
        self.uplink_tracker = scan.next_tracker;
        if scan.saw_tls_handshake {
            self.state.is_tls = true;
        }

        // Split into <= 8192-byte buffers matching xray-core's `buf.MultiBuffer` invariant.
        let mut mb: Vec<Vec<u8>> = payload
            .chunks(VISION_BUF_SIZE)
            .map(|s| s.to_vec())
            .collect();

        if self.state.number_of_packet_to_filter > 0 {
            if matches!(self.uplink_tracker, UplinkRecordTracker::NotTls) {
                xtls_filter_tls_internal(&mb, &mut self.state, true);
            } else {
                // Only decrement packet filter budget once per distinct TLS record, preventing
                // multi-segment post-quantum ClientHello writes from exhausting the filter early.
                xtls_filter_tls_internal(&mb, &mut self.state, false);
                if scan.new_records_started > 0 {
                    self.state.number_of_packet_to_filter = (self.state.number_of_packet_to_filter
                        - scan.new_records_started as i32)
                        .max(0);
                }
            }
        }

        let ends_complete_appdata =
            self.state.is_tls && scan.last_complete_appdata_end == Some(payload.len());
        let is_complete = ends_complete_appdata || (self.state.is_tls && is_complete_record(&mb));

        mb = reshape_multi_buffer(mb);
        let mut long_padding = self.state.is_tls;
        let len = mb.len();

        if is_complete {
            if self.state.enable_xtls {
                self.writer_arm_direct_copy = true;
            }
            self.is_padding = false;
            for (i, b) in mb.iter().enumerate() {
                let command = if i + 1 < len {
                    CMD_PADDING_CONTINUE
                } else if self.state.enable_xtls {
                    CMD_PADDING_DIRECT
                } else {
                    CMD_PADDING_END
                };
                let framed = xtls_padding(
                    Some(b),
                    command,
                    &mut self.write_once_uuid,
                    true,
                    self.testseed,
                );
                self.write_buf.extend_from_slice(&framed);
            }
            return;
        }

        for i in 0..len {
            let b = &mb[i];
            if self.state.is_tls
                && b.len() >= 6
                && b[..3] == TLS_APPLICATION_DATA_START
                && is_complete
            {
                if self.state.enable_xtls {
                    self.writer_arm_direct_copy = true;
                }
                let command = if i + 1 < len {
                    CMD_PADDING_CONTINUE
                } else if self.state.enable_xtls {
                    CMD_PADDING_DIRECT
                } else {
                    CMD_PADDING_END
                };
                let framed = xtls_padding(
                    Some(b),
                    command,
                    &mut self.write_once_uuid,
                    true,
                    self.testseed,
                );
                self.write_buf.extend_from_slice(&framed);
                self.is_padding = false;
                long_padding = false;
                continue;
            } else if !self.state.is_tls
                && !self.state.is_tls12_or_above
                && self.state.number_of_packet_to_filter <= 1
            {
                self.is_padding = false;
                let framed = xtls_padding(
                    Some(b),
                    CMD_PADDING_END,
                    &mut self.write_once_uuid,
                    long_padding,
                    self.testseed,
                );
                self.write_buf.extend_from_slice(&framed);
                // Remaining chunks after early non-TLS termination are sent unpadded.
                for rem in &mb[i + 1..] {
                    self.write_buf.extend_from_slice(rem);
                }
                return;
            }

            let command = if i + 1 == len && !self.is_padding {
                if self.state.enable_xtls {
                    CMD_PADDING_DIRECT
                } else {
                    CMD_PADDING_END
                }
            } else {
                CMD_PADDING_CONTINUE
            };
            let framed = xtls_padding(
                Some(b),
                command,
                &mut self.write_once_uuid,
                long_padding,
                self.testseed,
            );
            self.write_buf.extend_from_slice(&framed);
        }
    }

    fn encode_empty_camouflage(&mut self) {
        if let Some(hdr) = self.pending_vless_header.take() {
            self.camouflage_timer = None;
            if let Some(w) = self.header_read_waker.take() {
                w.wake();
            }
            self.write_buf.extend_from_slice(&hdr);
            if self.is_padding {
                let framed = xtls_padding(
                    None,
                    CMD_PADDING_CONTINUE,
                    &mut self.write_once_uuid,
                    true,
                    self.testseed,
                );
                self.write_buf.extend_from_slice(&framed);
            }
        }
    }

    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            let n = match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vision outer stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            self.write_buf.advance(n);
        }

        if !self.is_padding && self.write_buf.is_empty() {
            self.write_buf = BytesMut::new();
        }

        if self.writer_arm_direct_copy && !self.writer_direct_copy_ready {
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.writer_direct_copy_ready = true;
                    self.activate_write_bypass();
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        Poll::Ready(Ok(()))
    }

    fn activate_read_bypass(&mut self) {
        if self.detached || self.read_bypassed {
            return;
        }
        if self.inner.supports_vision_splice() {
            if let Some((pending_plaintext, pending_raw_ciphertext)) =
                self.inner.enable_vision_read_bypass()
            {
                if !pending_plaintext.is_empty() {
                    self.read_out.extend_from_slice(&pending_plaintext);
                }
                if !pending_raw_ciphertext.is_empty() {
                    self.read_out.extend_from_slice(&pending_raw_ciphertext);
                }
                self.read_bypassed = true;
            }
            self.try_finalize_full_detach();
        } else {
            self.read_bypassed = true;
            self.try_finalize_full_detach();
        }
        if self.read_bypassed && self.read_out.is_empty() {
            self.read_out = BytesMut::new();
        }
    }

    fn activate_write_bypass(&mut self) {
        if self.detached || self.write_bypassed {
            return;
        }
        if self.inner.supports_vision_splice() {
            if self.inner.enable_vision_write_bypass() {
                self.write_bypassed = true;
            }
            self.try_finalize_full_detach();
        } else {
            self.write_bypassed = true;
            self.try_finalize_full_detach();
        }
        if self.write_buf.is_empty() {
            self.write_buf = BytesMut::new();
        }
    }

    fn try_finalize_full_detach(&mut self) {
        let read_ready = self.read_bypassed || self.reader.reader_direct_copy;
        let write_ready = self.write_bypassed || self.writer_direct_copy_ready;
        if self.detached || !read_ready || !write_ready {
            return;
        }
        if self.inner.supports_vision_splice()
            && let Some(DetachedRawTcp {
                pending_plaintext,
                pending_raw_ciphertext,
                raw_stream,
            }) = self.inner.try_detach_for_vision()
        {
            if !pending_plaintext.is_empty() {
                self.read_out.extend_from_slice(&pending_plaintext);
            }
            if !pending_raw_ciphertext.is_empty() {
                self.read_out.extend_from_slice(&pending_raw_ciphertext);
            }
            self.inner = raw_stream;
            self.read_bypassed = true;
            self.write_bypassed = true;
        }
        self.detached = true;
        if self.write_buf.is_empty() {
            self.write_buf = BytesMut::new();
        }
        if self.read_out.is_empty() {
            self.read_out = BytesMut::new();
        }
    }

    fn process_downlink_vision_bytes(&mut self, incoming: &[u8], is_eof: bool) {
        if incoming.is_empty() && !is_eof {
            return;
        }
        if self.reader.reader_direct_copy {
            self.read_out.extend_from_slice(incoming);
            return;
        }

        // Guard initial 21-byte UUID+header check against tiny partial reads.
        let slice_to_process: Vec<u8>;
        let bytes = if !self.initial_probe_done && self.reader.is_initial() {
            self.initial_probe_buf.extend_from_slice(incoming);
            let prefix_len = self.initial_probe_buf.len().min(16);
            let matches_uuid_prefix =
                self.initial_probe_buf[..prefix_len] == self.state.user_uuid[..prefix_len];
            if matches_uuid_prefix && self.initial_probe_buf.len() < 21 && !is_eof {
                return;
            }
            self.initial_probe_done = true;
            slice_to_process = std::mem::take(&mut self.initial_probe_buf);
            slice_to_process.as_slice()
        } else {
            incoming
        };

        if bytes.is_empty() {
            return;
        }

        let out = if self.reader.within_padding_buffers || self.state.number_of_packet_to_filter > 0
        {
            xtls_unpadding(bytes, &self.state.user_uuid, &mut self.reader)
        } else {
            bytes.to_vec()
        };

        if !out.is_empty() {
            if self.state.number_of_packet_to_filter > 0 {
                xtls_filter_tls(&[out.as_slice()], &mut self.state);
            }
            self.read_out.extend_from_slice(&out);
        }

        if self.reader.reader_direct_copy {
            self.activate_read_bypass();
        }
    }

    fn consume_response_header(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            match self.resp_hdr_state {
                ResponseHeaderState::Version => {
                    let ver = data[0];
                    if ver != 0x00 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected VLESS response version: 0x{ver:02x}"),
                        ));
                    }
                    data = &data[1..];
                    self.resp_hdr_state = ResponseHeaderState::AddonsLen;
                }
                ResponseHeaderState::AddonsLen => {
                    let alen = data[0] as usize;
                    data = &data[1..];
                    if alen == 0 {
                        self.resp_hdr_state = ResponseHeaderState::Done;
                    } else {
                        self.resp_hdr_state = ResponseHeaderState::AddonsBytes(alen);
                    }
                }
                ResponseHeaderState::AddonsBytes(rem) => {
                    let take = rem.min(data.len());
                    data = &data[take..];
                    if take == rem {
                        self.resp_hdr_state = ResponseHeaderState::Done;
                    } else {
                        self.resp_hdr_state = ResponseHeaderState::AddonsBytes(rem - take);
                    }
                }
                ResponseHeaderState::Done => {
                    self.process_downlink_vision_bytes(data, false);
                    break;
                }
            }
        }
        Ok(())
    }
}

impl AsyncRead for VisionStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !self.read_out.is_empty() {
                let n = buf.remaining().min(self.read_out.len());
                buf.put_slice(&self.read_out.split_to(n));
                if self.read_out.is_empty()
                    && (self.detached || self.read_bypassed || !self.reader.within_padding_buffers)
                {
                    self.read_out = BytesMut::new();
                }
                return Poll::Ready(Ok(()));
            }

            // If VLESS header hasn't been sent yet (server-speaks-first), wait up to 500ms
            // for an uplink write before emitting an empty camouflage frame + VLESS header.
            if self.pending_vless_header.is_some() {
                let timer = self.camouflage_timer.get_or_insert_with(|| {
                    Box::pin(tokio::time::sleep(Duration::from_millis(500)))
                });
                if timer.as_mut().poll(cx).is_ready() {
                    self.encode_empty_camouflage();
                } else {
                    self.header_read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }

            // Drive any queued write/flush needed to complete cutover even if caller only polls read.
            if !self.write_buf.is_empty()
                || (self.writer_arm_direct_copy && !self.writer_direct_copy_ready)
            {
                let _ = self.poll_drain_write_buf(cx)?;
                if !self.read_out.is_empty() {
                    continue;
                }
            }

            // Fast zero-copy path once VLESS response header is done and downlink Vision reached 0x02.
            if self.resp_hdr_state == ResponseHeaderState::Done
                && self.reader.reader_direct_copy
                && self.read_bypassed
            {
                return Pin::new(&mut self.inner).poll_read(cx, buf);
            }

            let mut scratch = [0u8; VISION_BUF_SIZE];
            let mut rbuf = ReadBuf::new(&mut scratch);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        // EOF
                        if !self.initial_probe_done && !self.initial_probe_buf.is_empty() {
                            self.process_downlink_vision_bytes(&[], true);
                            if !self.read_out.is_empty() {
                                continue;
                            }
                        }
                        return Poll::Ready(Ok(()));
                    }
                    if self.resp_hdr_state != ResponseHeaderState::Done {
                        self.consume_response_header(filled)?;
                    } else {
                        self.process_downlink_vision_bytes(filled, false);
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for VisionStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // First flush any previously buffered frame bytes.
        match self.poll_drain_write_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }

        // Fast path once uplink Vision reached 0x02 and write-bypass is active.
        if self.detached
            || self.write_bypassed
            || (self.writer_direct_copy_ready && !self.inner.supports_vision_splice())
        {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }

        let accept_len = self.select_uplink_accept_len(buf);
        self.encode_uplink_payload(&buf[..accept_len]);

        // Best-effort immediate drain; since bytes are safely buffered in `self.write_buf`,
        // we report `accept_len` accepted even if flushing the tail needs `poll_flush`.
        if let Poll::Ready(Err(e)) = self.poll_drain_write_buf(cx) {
            return Poll::Ready(Err(e));
        }

        Poll::Ready(Ok(accept_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending_vless_header.is_some() {
            self.encode_empty_camouflage();
        }
        match self.poll_drain_write_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_drain_write_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncStream for VisionStream {
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.inner.negotiated_alpn()
    }
}

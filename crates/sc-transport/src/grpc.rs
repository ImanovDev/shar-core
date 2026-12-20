use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use sc_types::config::StreamSettings;
use sc_types::{AsyncStream, BoxStream, DnsResolver, ScError, ProxyDialer, Result, TargetAddr};
use http::{Request, Version};
use parking_lot::Mutex;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;

/// Go `url.PathEscape` percent-encodes controls, space, and `/?#$&+,:;=@[]%"<>\\^\`{|}`.
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

const CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36";
const FIREFOX_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:148.0) Gecko/20100101 Firefox/148.0";
const EDGE_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36 Edg/145.0.0.0";

const SAFARI_UA: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Mobile/15E148 Safari/604.1";

const MAX_GRPC_FRAME_LEN: usize = 4 * 1024 * 1024; // 4 MiB standard gRPC safety cap
const MAX_WRITE_CHUNK: usize = 65536;
const GRPC_INITIAL_BUF_CAP: usize = 16384;
const GRPC_SHRINK_THRESHOLD_CAP: usize = 65536;
const GRPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);

pub async fn connect_grpc(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
) -> Result<BoxStream> {
    connect_grpc_with_opts(server, stream_settings, resolver, None, 0).await
}

pub async fn connect_grpc_with_opts(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
    proxy_dialer: Option<&Arc<dyn ProxyDialer>>,
    proxy_depth: u8,
) -> Result<BoxStream> {
    tokio::time::timeout(
        GRPC_CONNECT_TIMEOUT,
        connect_grpc_inner(server, stream_settings, resolver, proxy_dialer, proxy_depth),
    )
    .await
    .map_err(|_| ScError::Timeout)?
}

async fn connect_grpc_inner(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
    proxy_dialer: Option<&Arc<dyn ProxyDialer>>,
    proxy_depth: u8,
) -> Result<BoxStream> {
    let grpc_cfg = stream_settings.and_then(|s| s.grpc_settings.as_ref());
    let security = stream_settings
        .and_then(|s| s.security.as_deref())
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase();

    // Browser-authentic default ALPN `["h2", "http/1.1"]` for both TLS and REALITY unless overridden by `tls_settings.alpn`.
    let default_alpn: Option<&[&str]> = Some(&["h2", "http/1.1"]);

    let transport = crate::connect_secured_tcp_with_opts(
        server,
        stream_settings,
        resolver,
        proxy_dialer,
        proxy_depth,
        default_alpn,
        false,
    )
    .await?;

    let mut h2_builder = h2::client::Builder::new();
    crate::configure_low_ram_h2_client(&mut h2_builder);

    let (send_req, h2_conn) = h2_builder
        .handshake(transport)
        .await
        .map_err(|e| ScError::Protocol(format!("gRPC HTTP/2 handshake failed: {e}")))?;

    let h2_conn_task = tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let mut send_req = match send_req.ready().await {
        Ok(r) => r,
        Err(e) => {
            h2_conn_task.abort();
            return Err(ScError::Protocol(format!(
                "gRPC HTTP/2 stream ready failed: {e}"
            )));
        }
    };

    let service_name = grpc_cfg
        .and_then(|g| g.service_name.as_deref())
        .unwrap_or("");
    let multi_mode = grpc_cfg.is_some_and(|g| g.multi_mode);
    let path = build_grpc_path(service_name, multi_mode);

    let scheme = if security == "tls" || security == "reality" {
        "https"
    } else {
        "http"
    };

    let authority = resolve_grpc_authority(server, stream_settings, &security);
    let uri = format!("{scheme}://{authority}{path}");

    let mut req_builder = Request::builder()
        .method("POST")
        .version(Version::HTTP_2)
        .uri(&uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers");

    if let Some(ua) = resolve_grpc_user_agent(grpc_cfg.and_then(|g| g.user_agent.as_deref())) {
        req_builder = req_builder.header("user-agent", ua);
    }

    let request = match req_builder.body(()) {
        Ok(r) => r,
        Err(e) => {
            h2_conn_task.abort();
            return Err(ScError::Config(format!(
                "invalid gRPC HTTP/2 request '{uri}': {e}"
            )));
        }
    };

    let (response_fut, send_stream) = match send_req.send_request(request, false) {
        Ok(pair) => pair,
        Err(e) => {
            h2_conn_task.abort();
            return Err(ScError::Protocol(format!("gRPC send_request failed: {e}")));
        }
    };

    Ok(Box::new(GrpcStream::new(
        send_stream,
        response_fut,
        h2_conn_task,
    )))
}

/// Implements Xray `transport/internet/grpc/config.go` path escaping (`Tun` / `TunMulti` & custom `/...` paths).
pub fn build_grpc_path(service_name: &str, multi_mode: bool) -> String {
    if let Some(without_leading) = service_name.strip_prefix('/') {
        // Custom path mode (`strings.HasPrefix(serviceName, "/")`)
        if let Some(rel_last_slash) = without_leading.rfind('/') {
            let raw_service = &without_leading[..rel_last_slash];
            let ending_path = &without_leading[rel_last_slash + 1..];
            let escaped_service = raw_service
                .split('/')
                .map(path_escape)
                .collect::<Vec<_>>()
                .join("/");
            let stream_name = select_custom_stream_name(ending_path, multi_mode);
            format!("/{escaped_service}/{stream_name}")
        } else {
            // Only one leading slash (`lastIdx < 1` -> `rawService = ""`, `endingPath = without_leading`)
            let stream_name = select_custom_stream_name(without_leading, multi_mode);
            format!("//{stream_name}")
        }
    } else {
        let escaped_service = path_escape(service_name);
        let stream_name = if multi_mode { "TunMulti" } else { "Tun" };
        format!("/{escaped_service}/{stream_name}")
    }
}

fn select_custom_stream_name(ending_path: &str, multi_mode: bool) -> String {
    let parts: Vec<&str> = ending_path.split('|').collect();
    if !multi_mode || parts.len() == 1 {
        path_escape(parts[0])
    } else {
        path_escape(parts[1])
    }
}

fn path_escape(s: &str) -> String {
    utf8_percent_encode(s, PATH_SEGMENT_ENCODE_SET).to_string()
}

fn resolve_grpc_authority(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    security: &str,
) -> String {
    if let Some(auth) = stream_settings
        .and_then(|s| s.grpc_settings.as_ref())
        .and_then(|g| g.authority.as_deref())
        .filter(|a| !a.trim().is_empty())
    {
        return auth.trim().to_string();
    }
    if security == "tls"
        && let Some(sn) = stream_settings
            .and_then(|s| s.tls_settings.as_ref())
            .and_then(|t| t.server_name.as_deref())
            .filter(|s| !s.trim().is_empty())
    {
        return sn.trim().to_string();
    }
    if security == "reality"
        && let Some(sn) = stream_settings
            .and_then(|s| s.reality_settings.as_ref())
            .and_then(|r| r.server_name.as_deref())
            .filter(|s| !s.trim().is_empty())
    {
        return sn.trim().to_string();
    }
    match server.ip() {
        Some(std::net::IpAddr::V6(v6)) => format!("[{v6}]:{}", server.port()),
        _ => server.host_str(),
    }
}

fn resolve_grpc_user_agent(ua: Option<&str>) -> Option<String> {
    match ua.unwrap_or("").trim() {
        "" | "chrome" => Some(CHROME_UA.to_string()),
        "firefox" => Some(FIREFOX_UA.to_string()),
        "edge" => Some(EDGE_UA.to_string()),
        "safari" | "ios" => Some(SAFARI_UA.to_string()),
        "golang" => None,
        custom => Some(custom.to_string()),
    }
}

// ============================================================================
// gRPC + Protobuf `Hunk` / `MultiHunk` Wire Codec
// ============================================================================

pub fn encode_grpc_hunk_frame(payload: &[u8]) -> Bytes {
    if payload.is_empty() {
        return Bytes::from_static(&[0x00, 0x00, 0x00, 0x00, 0x00]);
    }
    let mut varint_buf = [0u8; 10];
    let varint_len = encode_varint(payload.len() as u64, &mut varint_buf);
    let proto_len = 1 + varint_len + payload.len();
    let proto_u32 = proto_len as u32;

    let mut out = Vec::with_capacity(5 + proto_len);
    out.push(0x00); // uncompressed flag
    out.extend_from_slice(&proto_u32.to_be_bytes());
    out.push(0x0a); // field 1, wire type 2 (bytes)
    out.extend_from_slice(&varint_buf[..varint_len]);
    out.extend_from_slice(payload);
    Bytes::from(out)
}

pub fn decode_grpc_hunk_message(proto_bytes: &[u8], out: &mut VecDeque<u8>) -> io::Result<()> {
    let mut pos = 0usize;
    while pos < proto_bytes.len() {
        let (key, next_pos) = decode_varint(proto_bytes, pos)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid protobuf tag"))?;
        pos = next_pos;
        let field_num = key >> 3;
        let wire_type = key & 0x07;

        match wire_type {
            0 => {
                // Varint
                let (_, after) = decode_varint(proto_bytes, pos).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "truncated protobuf varint")
                })?;
                pos = after;
            }
            1 => {
                // 64-bit
                pos = pos
                    .checked_add(8)
                    .filter(|&p| p <= proto_bytes.len())
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated protobuf 64-bit field",
                        )
                    })?;
            }
            2 => {
                // Length-delimited (`bytes data = 1` in both `Hunk` and `MultiHunk`)
                let (len_u64, after_len) = decode_varint(proto_bytes, pos).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid protobuf bytes length")
                })?;
                let len = usize::try_from(len_u64).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "protobuf length overflow")
                })?;
                let end = after_len
                    .checked_add(len)
                    .filter(|&e| e <= proto_bytes.len())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "truncated protobuf bytes body")
                    })?;
                if field_num == 1 && len > 0 {
                    out.extend(&proto_bytes[after_len..end]);
                }
                pos = end;
            }
            5 => {
                // 32-bit
                pos = pos
                    .checked_add(4)
                    .filter(|&p| p <= proto_bytes.len())
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated protobuf 32-bit field",
                        )
                    })?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported protobuf wire type {wire_type}"),
                ));
            }
        }
    }
    Ok(())
}

fn encode_varint(mut v: u64, buf: &mut [u8; 10]) -> usize {
    let mut i = 0;
    while v >= 0x80 {
        buf[i] = ((v as u8) & 0x7f) | 0x80;
        v >>= 7;
        i += 1;
    }
    buf[i] = v as u8;
    i + 1
}

fn decode_varint(data: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while pos < data.len() && shift < 64 {
        let b = data[pos];
        pos += 1;
        result |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some((result, pos));
        }
        shift += 7;
    }
    None
}

// ============================================================================
// `GrpcStream` (`AsyncRead + AsyncWrite + AsyncStream`)
// ============================================================================

enum RecvState {
    AwaitingHeaders(h2::client::ResponseFuture),
    Streaming(h2::RecvStream),
    Eof,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GrpcDecodeState {
    FrameHeader,
    ProtoField {
        frame_rem: usize,
    },
    PayloadStream {
        field_rem: usize,
        frame_rem_after: usize,
    },
    SkipBytes {
        skip_rem: usize,
        frame_rem_after: usize,
    },
}

struct GrpcInner {
    send_stream: h2::SendStream<Bytes>,
    recv_state: RecvState,
    h2_conn_task: JoinHandle<()>,
    raw_grpc_buf: VecDeque<u8>,
    plain_read_buf: VecDeque<u8>,
    decode_state: GrpcDecodeState,
    pending_write_frame: Bytes,
    pending_plain_len: Option<usize>,
    shutdown_sent: bool,
}

impl Drop for GrpcInner {
    fn drop(&mut self) {
        self.h2_conn_task.abort();
    }
}

pub struct GrpcStream {
    inner: Mutex<GrpcInner>,
}

impl GrpcStream {
    fn new(
        send_stream: h2::SendStream<Bytes>,
        response_fut: h2::client::ResponseFuture,
        h2_conn_task: JoinHandle<()>,
    ) -> Self {
        Self {
            inner: Mutex::new(GrpcInner {
                send_stream,
                recv_state: RecvState::AwaitingHeaders(response_fut),
                h2_conn_task,
                raw_grpc_buf: VecDeque::with_capacity(GRPC_INITIAL_BUF_CAP),
                plain_read_buf: VecDeque::with_capacity(GRPC_INITIAL_BUF_CAP),
                decode_state: GrpcDecodeState::FrameHeader,
                pending_write_frame: Bytes::new(),
                pending_plain_len: None,
                shutdown_sent: false,
            }),
        }
    }
}

fn drive_h2_send(st: &mut GrpcInner, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    while !st.pending_write_frame.is_empty() {
        let want = st.pending_write_frame.len();
        st.send_stream.reserve_capacity(want);
        match st.send_stream.poll_capacity(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => {
                st.pending_write_frame = Bytes::new();
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "gRPC HTTP/2 send stream closed",
                )));
            }
            Poll::Ready(Some(Err(e))) => {
                st.pending_write_frame = Bytes::new();
                return Poll::Ready(Err(io::Error::other(format!(
                    "gRPC HTTP/2 poll_capacity error: {e}"
                ))));
            }
            Poll::Ready(Some(Ok(cap))) => {
                if cap == 0 {
                    continue;
                }
                let n = cap.min(st.pending_write_frame.len());
                let chunk = st.pending_write_frame.split_to(n);
                st.send_stream
                    .send_data(chunk, false)
                    .map_err(|e| io::Error::other(format!("gRPC HTTP/2 send_data error: {e}")))?;
            }
        }
    }
    Poll::Ready(Ok(()))
}

fn release_h2_recv_capacity(recv_state: &mut RecvState, bytes: usize) {
    if bytes == 0 {
        return;
    }
    if let RecvState::Streaming(recv_stream) = recv_state {
        let _ = recv_stream.flow_control().release_capacity(bytes);
    }
}

fn maybe_shrink_vecdeque(buf: &mut VecDeque<u8>) {
    if buf.is_empty() && buf.capacity() > GRPC_SHRINK_THRESHOLD_CAP {
        buf.shrink_to(GRPC_INITIAL_BUF_CAP);
    }
}

/// Decode buffered gRPC + Protobuf `Hunk`/`MultiHunk` bytes incrementally without allocating
/// whole multi-megabyte frames, returning the number of non-payload framing/skipped bytes
/// consumed from `raw_grpc_buf` (which can be released to H2 flow control immediately; payload
/// bytes moved into `plain_read_buf` are released ONLY when drained by downstream `poll_read`!).
fn step_decode_grpc_stream(st: &mut GrpcInner) -> io::Result<usize> {
    let mut overhead_released = 0usize;

    loop {
        match st.decode_state {
            GrpcDecodeState::FrameHeader => {
                if st.raw_grpc_buf.len() < 5 {
                    break;
                }
                let compressed = st.raw_grpc_buf[0];
                if compressed != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unsupported compressed gRPC frame flag: {compressed}"),
                    ));
                }
                let msg_len = u32::from_be_bytes([
                    st.raw_grpc_buf[1],
                    st.raw_grpc_buf[2],
                    st.raw_grpc_buf[3],
                    st.raw_grpc_buf[4],
                ]) as usize;
                if msg_len > MAX_GRPC_FRAME_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("gRPC frame length {msg_len} exceeds 4 MiB"),
                    ));
                }
                st.raw_grpc_buf.drain(..5);
                overhead_released += 5;
                if msg_len > 0 {
                    st.decode_state = GrpcDecodeState::ProtoField { frame_rem: msg_len };
                }
            }
            GrpcDecodeState::ProtoField { frame_rem } => {
                if frame_rem == 0 {
                    st.decode_state = GrpcDecodeState::FrameHeader;
                    continue;
                }
                let avail = st.raw_grpc_buf.len().min(frame_rem);
                if avail == 0 {
                    break;
                }
                let peek_len = avail.min(22);
                let mut hdr_bytes = [0u8; 22];
                for (i, slot) in hdr_bytes.iter_mut().take(peek_len).enumerate() {
                    *slot = st.raw_grpc_buf[i];
                }
                let Some((key, after_tag)) = decode_varint(&hdr_bytes[..peek_len], 0) else {
                    if avail < frame_rem && peek_len < 10 {
                        break;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid protobuf tag in gRPC frame",
                    ));
                };
                let field_num = key >> 3;
                let wire_type = key & 0x07;

                match wire_type {
                    0 => {
                        let Some((_, after_val)) =
                            decode_varint(&hdr_bytes[..peek_len], after_tag)
                        else {
                            if avail < frame_rem && peek_len < 20 {
                                break;
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "truncated protobuf varint in gRPC frame",
                            ));
                        };
                        st.raw_grpc_buf.drain(..after_val);
                        overhead_released += after_val;
                        st.decode_state = GrpcDecodeState::ProtoField {
                            frame_rem: frame_rem - after_val,
                        };
                    }
                    1 => {
                        if frame_rem < after_tag + 8 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "truncated protobuf 64-bit field in gRPC frame",
                            ));
                        }
                        st.raw_grpc_buf.drain(..after_tag);
                        overhead_released += after_tag;
                        st.decode_state = GrpcDecodeState::SkipBytes {
                            skip_rem: 8,
                            frame_rem_after: frame_rem - after_tag - 8,
                        };
                    }
                    2 => {
                        let Some((len_u64, after_len)) =
                            decode_varint(&hdr_bytes[..peek_len], after_tag)
                        else {
                            if avail < frame_rem && peek_len < 20 {
                                break;
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid protobuf bytes length in gRPC frame",
                            ));
                        };
                        let len = usize::try_from(len_u64).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "protobuf length overflow")
                        })?;
                        if after_len.checked_add(len).is_none_or(|end| end > frame_rem) {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "truncated protobuf bytes body in gRPC frame",
                            ));
                        }
                        st.raw_grpc_buf.drain(..after_len);
                        overhead_released += after_len;
                        let frame_rem_after = frame_rem - after_len - len;
                        if len == 0 {
                            st.decode_state = GrpcDecodeState::ProtoField {
                                frame_rem: frame_rem_after,
                            };
                        } else if field_num == 1 {
                            st.decode_state = GrpcDecodeState::PayloadStream {
                                field_rem: len,
                                frame_rem_after,
                            };
                        } else {
                            st.decode_state = GrpcDecodeState::SkipBytes {
                                skip_rem: len,
                                frame_rem_after,
                            };
                        }
                    }
                    5 => {
                        if frame_rem < after_tag + 4 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "truncated protobuf 32-bit field in gRPC frame",
                            ));
                        }
                        st.raw_grpc_buf.drain(..after_tag);
                        overhead_released += after_tag;
                        st.decode_state = GrpcDecodeState::SkipBytes {
                            skip_rem: 4,
                            frame_rem_after: frame_rem - after_tag - 4,
                        };
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unsupported protobuf wire type {wire_type}"),
                        ));
                    }
                }
            }
            GrpcDecodeState::PayloadStream {
                field_rem,
                frame_rem_after,
            } => {
                if st.raw_grpc_buf.is_empty() {
                    break;
                }
                let move_n = st.raw_grpc_buf.len().min(field_rem);
                let (front, back) = st.raw_grpc_buf.as_slices();
                if move_n <= front.len() {
                    st.plain_read_buf.extend(&front[..move_n]);
                } else {
                    st.plain_read_buf.extend(front);
                    st.plain_read_buf.extend(&back[..move_n - front.len()]);
                }
                st.raw_grpc_buf.drain(..move_n);
                let rem = field_rem - move_n;
                if rem == 0 {
                    st.decode_state = if frame_rem_after == 0 {
                        GrpcDecodeState::FrameHeader
                    } else {
                        GrpcDecodeState::ProtoField {
                            frame_rem: frame_rem_after,
                        }
                    };
                } else {
                    st.decode_state = GrpcDecodeState::PayloadStream {
                        field_rem: rem,
                        frame_rem_after,
                    };
                    break;
                }
            }
            GrpcDecodeState::SkipBytes {
                skip_rem,
                frame_rem_after,
            } => {
                if st.raw_grpc_buf.is_empty() {
                    break;
                }
                let skip_n = st.raw_grpc_buf.len().min(skip_rem);
                st.raw_grpc_buf.drain(..skip_n);
                overhead_released += skip_n;
                let rem = skip_rem - skip_n;
                if rem == 0 {
                    st.decode_state = if frame_rem_after == 0 {
                        GrpcDecodeState::FrameHeader
                    } else {
                        GrpcDecodeState::ProtoField {
                            frame_rem: frame_rem_after,
                        }
                    };
                } else {
                    st.decode_state = GrpcDecodeState::SkipBytes {
                        skip_rem: rem,
                        frame_rem_after,
                    };
                    break;
                }
            }
        }
    }

    maybe_shrink_vecdeque(&mut st.raw_grpc_buf);
    Ok(overhead_released)
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let mut st = self.inner.lock();
        loop {
            let overhead = step_decode_grpc_stream(&mut st)?;
            release_h2_recv_capacity(&mut st.recv_state, overhead);

            if !st.plain_read_buf.is_empty() {
                let take = buf.remaining().min(st.plain_read_buf.len());
                let (front, back) = st.plain_read_buf.as_slices();
                if take <= front.len() {
                    buf.put_slice(&front[..take]);
                } else {
                    buf.put_slice(front);
                    buf.put_slice(&back[..take - front.len()]);
                }
                st.plain_read_buf.drain(..take);
                maybe_shrink_vecdeque(&mut st.plain_read_buf);
                // Release HTTP/2 window capacity ONLY as downstream consumes `plain_read_buf`!
                release_h2_recv_capacity(&mut st.recv_state, take);
                return Poll::Ready(Ok(()));
            }

            match &mut st.recv_state {
                RecvState::Eof => return Poll::Ready(Ok(())),
                RecvState::AwaitingHeaders(fut) => match Pin::new(fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        return Poll::Ready(Err(io::Error::other(format!(
                            "gRPC response headers failed: {e}"
                        ))));
                    }
                    Poll::Ready(Ok(resp)) => {
                        if resp.status() != http::StatusCode::OK {
                            return Poll::Ready(Err(io::Error::other(format!(
                                "gRPC server returned unexpected HTTP status {}",
                                resp.status()
                            ))));
                        }
                        st.recv_state = RecvState::Streaming(resp.into_body());
                    }
                },
                RecvState::Streaming(recv_stream) => match recv_stream.poll_data(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Some(Err(e))) => {
                        if e.reason() == Some(h2::Reason::NO_ERROR) {
                            st.recv_state = RecvState::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::other(format!(
                            "gRPC HTTP/2 recv_data error: {e}"
                        ))));
                    }
                    Poll::Ready(Some(Ok(chunk))) => {
                        st.raw_grpc_buf.extend(&chunk);
                    }
                    Poll::Ready(None) => {
                        let _ = recv_stream.poll_trailers(cx);
                        st.recv_state = RecvState::Eof;
                        if !st.raw_grpc_buf.is_empty()
                            || st.decode_state != GrpcDecodeState::FrameHeader
                        {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated gRPC frame at HTTP/2 EOF",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                },
            }
        }
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut st = self.inner.lock();
        if !st.pending_write_frame.is_empty() {
            match drive_h2_send(&mut st, cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    st.pending_plain_len = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    if let Some(n) = st.pending_plain_len.take() {
                        return Poll::Ready(Ok(n));
                    }
                }
            }
        } else if let Some(n) = st.pending_plain_len.take() {
            return Poll::Ready(Ok(n));
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf.len().min(MAX_WRITE_CHUNK);
        st.pending_write_frame = encode_grpc_hunk_frame(&buf[..chunk_len]);

        match drive_h2_send(&mut st, cx) {
            Poll::Pending => {
                st.pending_plain_len = Some(chunk_len);
                Poll::Pending
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(chunk_len)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.inner.lock();
        match drive_h2_send(&mut st, cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                st.pending_plain_len = None;
                Poll::Ready(Err(e))
            }
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.inner.lock();
        if !st.pending_write_frame.is_empty() {
            match drive_h2_send(&mut st, cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    st.pending_plain_len = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    st.pending_plain_len = None;
                }
            }
        }
        if !st.shutdown_sent {
            let _ = st.send_stream.send_data(Bytes::new(), true);
            st.shutdown_sent = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for GrpcStream {}

#[cfg(test)]
mod tests {
    use super::*;
    use sc_types::SystemDnsResolver;
    use sc_types::config::GrpcSettings;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_grpc_h2_flow_control_backpressure_streaming_and_shrink() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_sent_bytes = Arc::new(AtomicUsize::new(0));
        let sent_ref = Arc::clone(&server_sent_bytes);

        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut h2_srv = h2::server::Builder::new()
                .initial_window_size(512 * 1024)
                .initial_connection_window_size(1024 * 1024)
                .handshake::<_, Bytes>(tcp)
                .await
                .unwrap();

            let (_req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
            let resp = http::Response::builder().status(200).body(()).unwrap();
            let mut send_stream = respond.send_response(resp, false).unwrap();

            let h2_drive = tokio::spawn(async move {
                while h2_srv.accept().await.is_some() {}
            });

            // Stream one 1.2 MiB gRPC frame (exceeds 512 KiB H2 window -> proves incremental decode + flow control!)
            let total_payload: Vec<u8> = (0..(1200 * 1024)).map(|i| (i % 251) as u8).collect();
            let mut wire = encode_grpc_hunk_frame(&total_payload);
            while !wire.is_empty() {
                let want = wire.len().min(32 * 1024);
                send_stream.reserve_capacity(want);
                let cap = std::future::poll_fn(|cx| send_stream.poll_capacity(cx))
                    .await
                    .unwrap()
                    .unwrap();
                let n = cap.min(wire.len()).min(32 * 1024);
                let chunk = wire.split_to(n);
                send_stream.send_data(chunk, wire.is_empty()).unwrap();
                sent_ref.fetch_add(n, Ordering::Release);
            }
            let _ = h2_drive.await;
        });

        let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);
        let server = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        let ss = StreamSettings {
            network: Some("grpc".into()),
            security: Some("none".into()),
            grpc_settings: Some(GrpcSettings {
                service_name: Some("GunService".into()),
                ..Default::default()
            }),
            ..Default::default()
        };

        let mut stream = connect_grpc(&server, Some(&ss), &resolver).await.unwrap();
        // Trigger a tiny 64-byte read so response headers arrive, then pause downstream reading!
        let mut first = [0u8; 64];
        stream.read_exact(&mut first).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;

        let stalled_at = server_sent_bytes.load(Ordering::Acquire);
        assert!(
            stalled_at <= 600 * 1024,
            "H2 flow control must stall server around 512 KiB window under backpressure, but server sent {stalled_at} bytes"
        );

        // Now drain the remaining bytes and confirm full 1.2 MiB integrity + buffer shrink!
        let mut rest = Vec::with_capacity(1200 * 1024);
        rest.extend_from_slice(&first);
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest.len(), 1200 * 1024);
        for (i, &b) in rest.iter().enumerate() {
            if b != (i % 251) as u8 {
                panic!("payload mismatch at byte {i}");
            }
        }
        srv_task.abort();
    }

    #[tokio::test]
    async fn test_h2_multiplexed_stalled_streams_do_not_stall_sibling_and_align_16k_frames() {
        use tokio::io::AsyncWriteExt;

        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let max_client_data_frame = Arc::new(AtomicUsize::new(0));
        let max_frame_srv = Arc::clone(&max_client_data_frame);
        let stalled_server_sent = Arc::new(AtomicUsize::new(0));
        let stalled_sent_srv = Arc::clone(&stalled_server_sent);

        let srv_task = tokio::spawn(async move {
            let mut h2_srv = h2::server::Builder::new()
                .initial_window_size(512 * 1024)
                .initial_connection_window_size(2 * 1024 * 1024)
                .max_frame_size(65536) // Peer advertises 64 KiB, but client MUST keep 16 KiB TLS-record-aligned DATA frames!
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();

            while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                let path = req.uri().path().to_string();
                let max_frame_ref = Arc::clone(&max_frame_srv);
                let stalled_sent_ref = Arc::clone(&stalled_sent_srv);

                tokio::spawn(async move {
                    let mut req_body = req.into_body();
                    while let Some(Ok(chunk)) = req_body.data().await {
                        let clen = chunk.len();
                        max_frame_ref.fetch_max(clen, Ordering::AcqRel);
                        let _ = req_body.flow_control().release_capacity(clen);
                    }

                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let mut send_stream = respond.send_response(resp, false).unwrap();

                    // Push 2.5 MiB (`> 2x H2_LOW_RAM_CONN_WINDOW`) on every stream.
                    let total_bytes = 2560 * 1024;
                    let mut offset = 0usize;
                    while offset < total_bytes {
                        let want = (total_bytes - offset).min(32 * 1024);
                        send_stream.reserve_capacity(want);
                        let Some(Ok(cap)) =
                            std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await
                        else {
                            break;
                        };
                        if cap == 0 {
                            continue;
                        }
                        let take = cap.min(want);
                        let chunk: Vec<u8> = (offset..offset + take)
                            .map(|i| ((i ^ 0x5a) % 251) as u8)
                            .collect();
                        offset += take;
                        if path.starts_with("/stall") {
                            stalled_sent_ref.fetch_add(take, Ordering::AcqRel);
                        }
                        if send_stream
                            .send_data(Bytes::from(chunk), offset >= total_bytes)
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });

        let mut h2_builder = h2::client::Builder::new();
        crate::configure_low_ram_h2_client(&mut h2_builder);
        let (send_req, h2_conn) = h2_builder.handshake::<_, Bytes>(client_io).await.unwrap();
        let conn_driver = tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        // 1. Open 4 multiplexed streams (`4 * 256 KiB = 1024 KiB == H2_LOW_RAM_CONN_WINDOW`)
        //    that receive response headers, read 0 body bytes, and NEVER release capacity!
        //    Without `connection_window_on_receive_up_to`, 4 * 256 KiB exhausts 100% of the
        //    1 MiB connection window and deadlocks all sibling streams on this H2 connection!
        let mut stalled_bodies: Vec<h2::RecvStream> = Vec::with_capacity(4);
        for idx in 0..4 {
            let mut ready = send_req.clone().ready().await.unwrap();
            let req = Request::builder()
                .method("POST")
                .version(Version::HTTP_2)
                .uri(format!("https://example.org/stall/{idx}"))
                .body(())
                .unwrap();
            let (resp_fut, _send_s) = ready.send_request(req, true).unwrap();
            let resp = resp_fut.await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::OK);
            stalled_bodies.push(resp.into_body());
        }

        // Wait until all 4 stalled streams have saturated their 256 KiB per-stream windows (1 MiB total unread).
        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while stalled_server_sent.load(Ordering::Acquire) < 4 * (crate::H2_LOW_RAM_STREAM_WINDOW as usize)
            && tokio::time::Instant::now() < wait_deadline
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let held_unread = stalled_server_sent.load(Ordering::Acquire);
        assert_eq!(
            held_unread,
            4 * (crate::H2_LOW_RAM_STREAM_WINDOW as usize),
            "each stalled stream must saturate at its 256 KiB stream window without unbounded buffering"
        );

        // 2. While those 4 sibling streams remain completely stalled holding 1 MiB unread,
        //    open a 5th sibling `GrpcStream`-style stream on the SAME H2 connection, send a
        //    96 KiB uplink chunk (verifying 16 KiB DATA frame alignment), and drain all 2.5 MiB!
        let mut ready = send_req.clone().ready().await.unwrap();
        let active_req = Request::builder()
            .method("POST")
            .version(Version::HTTP_2)
            .uri("https://example.org/active")
            .body(())
            .unwrap();
        let (active_resp_fut, mut active_send) = ready.send_request(active_req, false).unwrap();

        let mut uplink_payload = Bytes::from(vec![0x42u8; 96 * 1024]);
        while !uplink_payload.is_empty() {
            let want = uplink_payload.len();
            active_send.reserve_capacity(want);
            let cap = std::future::poll_fn(|cx| active_send.poll_capacity(cx))
                .await
                .unwrap()
                .unwrap();
            let take = cap.min(uplink_payload.len());
            let part = uplink_payload.split_to(take);
            active_send
                .send_data(part, uplink_payload.is_empty())
                .unwrap();
        }

        let active_transfer = tokio::time::timeout(Duration::from_secs(5), async {
            let resp = active_resp_fut.await.unwrap();
            let mut body = resp.into_body();
            let mut received = Vec::with_capacity(2560 * 1024);
            while let Some(chunk_res) = body.data().await {
                let chunk = chunk_res.unwrap();
                assert!(
                    chunk.len() <= crate::H2_TLS_RECORD_FRAME_SIZE as usize,
                    "inbound DATA frame {} exceeded 16 KiB max_frame_size",
                    chunk.len()
                );
                received.extend_from_slice(&chunk);
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            received
        })
        .await
        .expect("active sibling H2 stream must NOT stall when sibling streams stop reading");

        assert_eq!(active_transfer.len(), 2560 * 1024);
        for (i, &b) in active_transfer.iter().enumerate() {
            if b != ((i ^ 0x5a) % 251) as u8 {
                panic!("sibling stream payload mismatch at offset {i}");
            }
        }

        let observed_max_client_frame = max_client_data_frame.load(Ordering::Acquire);
        assert!(
            observed_max_client_frame > 0
                && observed_max_client_frame <= crate::H2_TLS_RECORD_FRAME_SIZE as usize,
            "outbound client DATA frames must be <= 16 KiB TLS-record-aligned, got {observed_max_client_frame}"
        );

        // Keep `stalled_bodies` alive until after active sibling finishes so no RST_STREAM freed their credit early!
        assert_eq!(stalled_bodies.len(), 4);
        drop(stalled_bodies);
        let mut sink = tokio::io::sink();
        let _ = sink.flush().await;
        conn_driver.abort();
        srv_task.abort();
    }
}

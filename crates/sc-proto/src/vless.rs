//! VLESS outbound handler (`v0` TCP `0x01`, XTLS Vision `xtls-rprx-vision`, and XUDP `0x03`).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Buf, BufMut, BytesMut};
use sc_transport::xhttp::XmuxPool;
use sc_types::config::{OutboundConfig, StreamSettings};
use sc_types::stats::OutboundTelemetry;
use sc_types::{
    AsyncStream, BoxDatagram, BoxStream, DnsResolver, ScError, OutboundHandler, ProxyDialer,
    Result, TargetAddr,
};
use parking_lot::Mutex;
use prost::Message;
use serde::Deserialize;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::addr::encode_vless_port_addr;
use crate::vision::VisionStream;
use crate::xudp::{XudpDatagram, next_session_global_id};

pub const VLESS_CMD_TCP: u8 = 0x01;
pub const VLESS_CMD_UDP: u8 = 0x02;
pub const VLESS_CMD_MUX: u8 = 0x03;

const MAX_INITIAL_COALESCE_FRAME: usize = 2048;

/// Proto3 `xray.proxy.vless.encoding.Addons`.
#[derive(Clone, PartialEq, Message)]
pub struct VlessAddons {
    #[prost(string, tag = "1")]
    pub flow: String,
    #[prost(bytes = "vec", tag = "2")]
    pub seed: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VlessFlow {
    None,
    Vision { allow_udp443: bool },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VlessUserJson {
    #[serde(default)]
    id: String,
    #[serde(default)]
    flow: String,
    #[serde(default)]
    encryption: String,
    #[serde(default)]
    testseed: Vec<u32>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VlessVnextJson {
    #[serde(default)]
    address: String,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    users: Vec<VlessUserJson>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VlessSettingsJson {
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    flow: Option<String>,
    #[serde(default)]
    encryption: Option<String>,
    #[serde(default)]
    testseed: Vec<u32>,
    #[serde(default)]
    vnext: Vec<VlessVnextJson>,
}

/// Extract `(server_address, encryption)` from VLESS settings JSON for pre-build security checks.
pub(crate) fn extract_vless_security_info(cfg: &OutboundConfig) -> Result<(String, String)> {
    let parsed: VlessSettingsJson = serde_json::from_value(cfg.settings.clone())
        .map_err(|e| ScError::Config(format!("invalid VLESS settings JSON: {e}")))?;
    if let Some(addr) = parsed.address.filter(|s| !s.trim().is_empty()) {
        let enc = parsed.encryption.unwrap_or_default();
        return Ok((addr, enc));
    }
    let rec = parsed
        .vnext
        .first()
        .ok_or_else(|| ScError::Config("VLESS settings missing vnext[0]".into()))?;
    let enc = rec
        .users
        .first()
        .map(|u| u.encryption.clone())
        .unwrap_or_default();
    Ok((rec.address.clone(), enc))
}

/// Parse UUID matching Xray `common/uuid/uuid.go:ParseString`:
/// - Standard 32..=36 char hex/hyphenated UUID -> raw 16 bytes
/// - Non-UUID string of 1..=30 bytes -> UUIDv5 (`SHA-1([0u8; 16] || text)` with RFC 4122 v5/variant bits)
pub fn parse_xray_uuid(input: &str) -> Result<[u8; 16]> {
    let bytes = input.as_bytes();
    if bytes.len() < 32 || bytes.len() > 36 {
        if bytes.is_empty() || bytes.len() > 30 {
            return Err(ScError::Config("invalid VLESS user id length".into()));
        }
        let mut hasher = Sha1::new();
        hasher.update([0u8; 16]);
        hasher.update(bytes);
        let digest = hasher.finalize();
        let mut u = [0u8; 16];
        u.copy_from_slice(&digest[..16]);
        u[6] = (u[6] & 0x0f) | (5 << 4);
        u[8] = (u[8] & 0x3f) | (0x02 << 6);
        return Ok(u);
    }

    if let Ok(parsed) = uuid::Uuid::try_parse(input) {
        return Ok(*parsed.as_bytes());
    }

    // Exact Xray 5-group fallback (`byteGroups = [8, 4, 4, 4, 12]`)
    const BYTE_GROUPS: [usize; 5] = [8, 4, 4, 4, 12];
    let mut rem = bytes;
    let mut out = [0u8; 16];
    let mut out_off = 0usize;

    for group in BYTE_GROUPS {
        if !rem.is_empty() && rem[0] == b'-' {
            rem = &rem[1..];
        }
        if rem.len() < group {
            return Err(ScError::Config("invalid VLESS UUID format".into()));
        }
        hex::decode_to_slice(&rem[..group], &mut out[out_off..out_off + group / 2])
            .map_err(|_| ScError::Config("invalid hex in VLESS UUID".into()))?;
        rem = &rem[group..];
        out_off += group / 2;
    }
    if !rem.is_empty() {
        return Err(ScError::Config("trailing characters in VLESS UUID".into()));
    }
    Ok(out)
}

/// Encode VLESS `v0` request header (`version=0`, `uuid`, `addons`, `command`, and target for `0x01`/`0x02`).
pub fn encode_vless_request_header(
    uuid: &[u8; 16],
    flow: VlessFlow,
    command: u8,
    target: Option<&TargetAddr>,
) -> Result<Vec<u8>> {
    let addons_bytes = match flow {
        VlessFlow::Vision { .. } => {
            let msg = VlessAddons {
                flow: "xtls-rprx-vision".to_owned(),
                seed: Vec::new(),
            };
            msg.encode_to_vec()
        }
        VlessFlow::None => Vec::new(),
    };
    if addons_bytes.len() > 255 {
        return Err(ScError::Protocol("VLESS addons overflow".into()));
    }

    let mut out = Vec::with_capacity(64);
    out.put_u8(0x00); // VLESS v0
    out.put_slice(uuid);
    out.put_u8(addons_bytes.len() as u8);
    if !addons_bytes.is_empty() {
        out.put_slice(&addons_bytes);
    }
    out.put_u8(command);

    if command != VLESS_CMD_MUX && command != 0x04 {
        let dest = target
            .ok_or_else(|| ScError::Protocol("VLESS TCP/UDP command requires target".into()))?;
        encode_vless_port_addr(&mut out, dest)?;
    }

    Ok(out)
}

fn parse_server_addr(host: &str, port: u16) -> Result<TargetAddr> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.is_empty() || port == 0 {
        return Err(ScError::Config(
            "VLESS server address and non-zero port are required".into(),
        ));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        Ok(TargetAddr::Ip(SocketAddr::new(ip, port)))
    } else {
        Ok(TargetAddr::Domain(trimmed.to_owned(), port))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlainRespState {
    Version,
    AddonsLen,
    AddonsBytes(usize),
    Done,
}

/// Non-Vision VLESS stream wrapper: atomically coalesces VLESS request header with first write
/// (safe with `DelayedWsStream` `?ed=2048` and concurrent `poll_read` 100ms server-speaks-first
/// fallback) and strips `[0x00, addons_len, ...]` on first read.
pub struct VlessPlainStream {
    inner: BoxStream,
    write_hdr_buf: BytesMut,
    send_buf: BytesMut,
    pending_payload_ack: usize,
    header_flush_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    header_read_waker: Option<std::task::Waker>,
    resp_state: PlainRespState,
    read_buf: BytesMut,
}

impl VlessPlainStream {
    pub fn new(inner: BoxStream, request_header: Vec<u8>) -> Self {
        Self {
            inner,
            write_hdr_buf: BytesMut::from(request_header.as_slice()),
            send_buf: BytesMut::new(),
            pending_payload_ack: 0,
            header_flush_timer: None,
            header_read_waker: None,
            resp_state: PlainRespState::Version,
            read_buf: BytesMut::new(),
        }
    }

    fn commit_hdr_only_if_uncommitted(&mut self) {
        if !self.write_hdr_buf.is_empty() {
            self.send_buf = std::mem::take(&mut self.write_hdr_buf);
            self.header_flush_timer = None;
            if let Some(w) = self.header_read_waker.take() {
                w.wake();
            }
        }
    }

    fn poll_drain_send_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.send_buf.is_empty() {
            let n = match Pin::new(&mut self.inner).poll_write(cx, &self.send_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS stream header write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            let advance_n = n.min(self.send_buf.len());
            self.send_buf.advance(advance_n);
            if self.send_buf.is_empty() {
                self.send_buf = BytesMut::new();
            }
        }
        Poll::Ready(Ok(()))
    }

    fn consume_resp_bytes(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            match self.resp_state {
                PlainRespState::Version => {
                    let v = data[0];
                    if v != 0x00 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected VLESS response version: 0x{v:02x}"),
                        ));
                    }
                    data = &data[1..];
                    self.resp_state = PlainRespState::AddonsLen;
                }
                PlainRespState::AddonsLen => {
                    let alen = data[0] as usize;
                    data = &data[1..];
                    self.resp_state = if alen == 0 {
                        PlainRespState::Done
                    } else {
                        PlainRespState::AddonsBytes(alen)
                    };
                }
                PlainRespState::AddonsBytes(rem) => {
                    let take = rem.min(data.len());
                    data = &data[take..];
                    self.resp_state = if take == rem {
                        PlainRespState::Done
                    } else {
                        PlainRespState::AddonsBytes(rem - take)
                    };
                }
                PlainRespState::Done => {
                    self.read_buf.extend_from_slice(data);
                    break;
                }
            }
        }
        Ok(())
    }
}

impl AsyncRead for VlessPlainStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !self.read_buf.is_empty() {
                let n = buf.remaining().min(self.read_buf.len());
                buf.put_slice(&self.read_buf.split_to(n));
                if self.read_buf.is_empty() && self.resp_state == PlainRespState::Done {
                    self.read_buf = BytesMut::new();
                }
                return Poll::Ready(Ok(()));
            }

            // If caller hasn't started any write yet (server-speaks-first protocol), wait 100ms
            // before committing the standalone VLESS header. Once `poll_write` runs, `write_hdr_buf`
            // is atomically cleared and this timer is cancelled so `poll_read` never races with it.
            if !self.write_hdr_buf.is_empty() {
                let timer = self.header_flush_timer.get_or_insert_with(|| {
                    Box::pin(tokio::time::sleep(Duration::from_millis(100)))
                });
                if timer.as_mut().poll(cx).is_ready() {
                    self.commit_hdr_only_if_uncommitted();
                } else {
                    self.header_read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }

            // Only drain `send_buf` from `poll_read` when it was initiated by the 100ms
            // server-speaks-first timer (`pending_payload_ack == 0`), never stealing write wakers
            // or racing with an in-flight coalesced `poll_write`.
            if self.pending_payload_ack == 0 && !self.send_buf.is_empty() {
                match self.poll_drain_send_buf(cx) {
                    Poll::Ready(Ok(())) => {
                        let _ = Pin::new(&mut self.inner).poll_flush(cx)?;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            if self.resp_state == PlainRespState::Done {
                return Pin::new(&mut self.inner).poll_read(cx, buf);
            }

            let mut scratch = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut scratch);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.consume_resp_bytes(filled)?;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for VlessPlainStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() && self.pending_payload_ack == 0 {
            return Poll::Ready(Ok(0));
        }

        if !self.write_hdr_buf.is_empty() {
            // Atomically move `write_hdr_buf` + first chunk of `buf` into `send_buf`, clear
            // `write_hdr_buf`, and disable `header_flush_timer` before polling the inner stream.
            let hdr_len = self.write_hdr_buf.len();
            let max_first = MAX_INITIAL_COALESCE_FRAME.saturating_sub(hdr_len).max(1);
            let coalesce_n = buf.len().min(max_first);
            let mut combined = BytesMut::with_capacity(hdr_len + coalesce_n);
            combined.extend_from_slice(&self.write_hdr_buf);
            combined.extend_from_slice(&buf[..coalesce_n]);
            self.write_hdr_buf = BytesMut::new();
            self.header_flush_timer = None;
            if let Some(w) = self.header_read_waker.take() {
                w.wake();
            }
            self.send_buf = combined;
            self.pending_payload_ack = coalesce_n;
        }

        if !self.send_buf.is_empty() {
            match self.poll_drain_send_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    self.pending_payload_ack = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        if self.pending_payload_ack > 0 {
            let ack = self.pending_payload_ack;
            self.pending_payload_ack = 0;
            return Poll::Ready(Ok(ack));
        }

        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.commit_hdr_only_if_uncommitted();
        match self.poll_drain_send_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.commit_hdr_only_if_uncommitted();
        match self.poll_drain_send_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncStream for VlessPlainStream {
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.inner.negotiated_alpn()
    }
}

pub struct VlessOutbound {
    tag: String,
    server: TargetAddr,
    uuid: [u8; 16],
    flow: VlessFlow,
    testseed: Option<[u32; 4]>,
    stream_settings: Option<StreamSettings>,
    xmux_pool: Option<XmuxPool>,
    proxy_dialer: Mutex<Option<Arc<dyn ProxyDialer>>>,
    resolver: Arc<dyn DnsResolver>,
    telemetry: Arc<OutboundTelemetry>,
}

impl VlessOutbound {
    pub fn from_config(cfg: &OutboundConfig, resolver: Arc<dyn DnsResolver>) -> Result<Self> {
        let parsed: VlessSettingsJson = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| ScError::Config(format!("invalid VLESS settings: {e}")))?;

        let (address, port, id_str, flow_str, enc_str, testseed_vec) =
            if let Some(addr) = parsed.address.filter(|a| !a.trim().is_empty()) {
                (
                    addr,
                    parsed.port.unwrap_or(0),
                    parsed.id.unwrap_or_default(),
                    parsed.flow.unwrap_or_default(),
                    parsed.encryption.unwrap_or_default(),
                    parsed.testseed,
                )
            } else {
                let rec = parsed
                    .vnext
                    .first()
                    .ok_or_else(|| ScError::Config("VLESS settings missing vnext[0]".into()))?;
                let user = rec.users.first().ok_or_else(|| {
                    ScError::Config("VLESS settings missing vnext[0].users[0]".into())
                })?;
                let ts = if user.testseed.len() >= 4 {
                    user.testseed.clone()
                } else {
                    parsed.testseed
                };
                (
                    rec.address.clone(),
                    rec.port,
                    user.id.clone(),
                    user.flow.clone(),
                    user.encryption.clone(),
                    ts,
                )
            };

        if !enc_str.is_empty() && enc_str != "none" {
            return Err(ScError::Config(format!(
                "unsupported VLESS encryption: {enc_str}"
            )));
        }

        let flow = match flow_str.as_str() {
            "" => VlessFlow::None,
            "xtls-rprx-vision" => VlessFlow::Vision {
                allow_udp443: false,
            },
            "xtls-rprx-vision-udp443" => VlessFlow::Vision { allow_udp443: true },
            other => {
                return Err(ScError::Config(format!("unsupported VLESS flow: {other}")));
            }
        };

        let net_lc = cfg
            .stream_settings
            .as_ref()
            .and_then(|s| s.network.as_deref())
            .unwrap_or("tcp")
            .trim()
            .to_ascii_lowercase();

        // Vision requires raw TCP + TLS/REALITY outer transport (matching xray-core outbound.go:275).
        if matches!(flow, VlessFlow::Vision { .. }) && !matches!(net_lc.as_str(), "" | "tcp" | "raw")
        {
            return Err(ScError::Config(format!(
                "XTLS Vision is not supported over transport network '{net_lc}'"
            )));
        }

        let xmux_pool = if matches!(net_lc.as_str(), "xhttp" | "splithttp") {
            Some(XmuxPool::from_stream_settings(cfg.stream_settings.as_ref())?)
        } else {
            None
        };

        let server = parse_server_addr(&address, port)?;
        let uuid = parse_xray_uuid(&id_str)?;
        let testseed = if testseed_vec.len() >= 4 {
            Some([
                testseed_vec[0],
                testseed_vec[1],
                testseed_vec[2],
                testseed_vec[3],
            ])
        } else {
            None
        };

        let tag = cfg.tag.clone().unwrap_or_else(|| "proxy".to_owned());
        let mux = cfg.mux.as_ref().map(|m| m.enabled).unwrap_or(false) || xmux_pool.is_some();
        let telemetry = Arc::new(OutboundTelemetry::new(tag.clone(), "vless", false, mux));

        Ok(Self {
            tag,
            server,
            uuid,
            flow,
            testseed,
            stream_settings: cfg.stream_settings.clone(),
            xmux_pool,
            proxy_dialer: Mutex::new(None),
            resolver,
            telemetry,
        })
    }

    async fn dial_vless_stream(
        &self,
        command: u8,
        target: Option<&TargetAddr>,
    ) -> Result<BoxStream> {
        let _dial_guard = self.telemetry.begin_dial();
        let started = _dial_guard.started_at();
        let dialer = self.proxy_dialer.lock().clone();

        let transport_stream = match sc_transport::connect_transport_stream_with_opts(
            &self.server,
            self.stream_settings.as_ref(),
            &self.resolver,
            dialer.as_ref(),
            self.xmux_pool.as_ref(),
            0,
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                self.telemetry
                    .record_dial_failed(matches!(e, ScError::Timeout));
                return Err(e);
            }
        };

        if matches!(self.flow, VlessFlow::Vision { .. })
            && !transport_stream.supports_vision_splice()
        {
            self.telemetry.record_dial_failed(false);
            return Err(ScError::Tls(
                "XTLS Vision requires outer TLS 1.3 or REALITY".into(),
            ));
        }

        let req_header = encode_vless_request_header(&self.uuid, self.flow, command, target)?;
        let proto_stream: BoxStream = match self.flow {
            VlessFlow::Vision { .. } => Box::new(VisionStream::new(
                transport_stream,
                self.uuid,
                req_header,
                self.testseed,
            )),
            VlessFlow::None => Box::new(VlessPlainStream::new(transport_stream, req_header)),
        };

        self.telemetry.record_dial_ok(started);
        Ok(self.telemetry.wrap_stream(proto_stream))
    }
}

#[async_trait]
impl OutboundHandler for VlessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol_name(&self) -> &str {
        "vless"
    }

    fn telemetry(&self) -> &Arc<OutboundTelemetry> {
        &self.telemetry
    }

    async fn connect_stream(&self, target: &TargetAddr) -> Result<BoxStream> {
        self.dial_vless_stream(VLESS_CMD_TCP, Some(target)).await
    }

    async fn connect_datagram(&self, target: &TargetAddr) -> Result<BoxDatagram> {
        let disallow_udp443 = matches!(
            self.flow,
            VlessFlow::Vision {
                allow_udp443: false
            }
        );
        if disallow_udp443 && target.port() == 443 {
            return Err(ScError::Protocol("XTLS rejected UDP/443 traffic".into()));
        }

        let stream = self.dial_vless_stream(VLESS_CMD_MUX, None).await?;
        let global_id = next_session_global_id();
        Ok(Box::new(XudpDatagram::new(
            stream,
            target.clone(),
            global_id,
            disallow_udp443,
        )))
    }

    fn set_proxy_dialer(&self, dialer: Arc<dyn ProxyDialer>) {
        *self.proxy_dialer.lock() = Some(dialer);
    }

    fn shed_pooled(&self, orphans: bool) -> usize {
        let Some(pool) = &self.xmux_pool else {
            return 0;
        };
        if orphans && self.telemetry.active_flow_count() == 0 {
            pool.reset_all()
        } else {
            pool.shed_idle()
        }
    }

    fn on_network_change(&self) {
        if let Some(pool) = &self.xmux_pool {
            let _ = pool.reset_all();
        }
    }

    fn shutdown(&self) {
        if let Some(pool) = &self.xmux_pool {
            let _ = pool.reset_all();
        }
    }
}

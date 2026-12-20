//! Trojan outbound handler (`SHA-224` hex auth, TCP `0x01` & UDP `0x03` packet framing).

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
    AsyncStream, BoxDatagram, BoxStream, DnsResolver, ScError, OutboundDatagram, OutboundHandler,
    ProxyDialer, Result, TargetAddr,
};
use parking_lot::Mutex as SyncMutex;
use serde::Deserialize;
use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::addr::{encode_socks5_addr_port, read_socks5_addr_port};

const TROJAN_CMD_TCP: u8 = 0x01;
const TROJAN_CMD_UDP: u8 = 0x03;
const TROJAN_MAX_UDP_PAYLOAD: usize = 8192;
const MAX_INITIAL_COALESCE_FRAME: usize = 2048;
const CRLF: [u8; 2] = [0x0d, 0x0a];

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrojanServerJson {
    #[serde(default)]
    address: String,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    password: String,
    #[serde(default)]
    flow: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrojanSettingsJson {
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    flow: Option<String>,
    #[serde(default)]
    servers: Vec<TrojanServerJson>,
}

/// Extract Trojan server address from `OutboundConfig` for transport security validation.
pub(crate) fn extract_trojan_server_address(cfg: &OutboundConfig) -> Result<String> {
    let parsed: TrojanSettingsJson = serde_json::from_value(cfg.settings.clone())
        .map_err(|e| ScError::Config(format!("invalid Trojan settings JSON: {e}")))?;
    if let Some(addr) = parsed.address.filter(|a| !a.trim().is_empty()) {
        return Ok(addr);
    }
    let srv = parsed
        .servers
        .first()
        .ok_or_else(|| ScError::Config("Trojan settings missing servers[0]".into()))?;
    Ok(srv.address.clone())
}

/// Compute 56-byte lowercase ASCII hex of `SHA-224(password)`.
pub fn trojan_password_hash(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
    let mut hex_out = [0u8; 56];
    let _ = hex::encode_to_slice(digest, &mut hex_out);
    hex_out
}

pub fn encode_trojan_header(
    password_hex: &[u8; 56],
    command: u8,
    target: &TargetAddr,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(96);
    out.put_slice(password_hex);
    out.put_slice(&CRLF);
    out.put_u8(command);
    encode_socks5_addr_port(&mut out, target)?;
    out.put_slice(&CRLF);
    Ok(out)
}

/// Stream wrapper atomically coalescing the Trojan TCP header with the first payload write
/// (safe with `DelayedWsStream` `?ed=2048` and concurrent `poll_read` 100ms `CopyOnceTimeout`
/// fallback for server-speaks-first protocols).
pub struct TrojanTcpStream {
    inner: BoxStream,
    pending_header: BytesMut,
    send_buf: BytesMut,
    pending_payload_ack: usize,
    flush_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    header_read_waker: Option<std::task::Waker>,
}

impl TrojanTcpStream {
    pub fn new(inner: BoxStream, header: Vec<u8>) -> Self {
        Self {
            inner,
            pending_header: BytesMut::from(header.as_slice()),
            send_buf: BytesMut::new(),
            pending_payload_ack: 0,
            flush_timer: None,
            header_read_waker: None,
        }
    }

    fn commit_hdr_only_if_uncommitted(&mut self) {
        if !self.pending_header.is_empty() {
            self.send_buf = std::mem::take(&mut self.pending_header);
            self.flush_timer = None;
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
                        "Trojan header write zero",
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
}

impl AsyncRead for TrojanTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.pending_header.is_empty() {
            let timer = self
                .flush_timer
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(100))));
            if timer.as_mut().poll(cx).is_ready() {
                self.commit_hdr_only_if_uncommitted();
            } else {
                self.header_read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
        }

        if self.pending_payload_ack == 0 && !self.send_buf.is_empty() {
            match self.poll_drain_send_buf(cx) {
                Poll::Ready(Ok(())) => {
                    let _ = Pin::new(&mut self.inner).poll_flush(cx)?;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TrojanTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() && self.pending_payload_ack == 0 {
            return Poll::Ready(Ok(0));
        }

        if !self.pending_header.is_empty() {
            let hdr_len = self.pending_header.len();
            let max_first = MAX_INITIAL_COALESCE_FRAME.saturating_sub(hdr_len).max(1);
            let coalesce_n = buf.len().min(max_first);
            let mut combined = BytesMut::with_capacity(hdr_len + coalesce_n);
            combined.extend_from_slice(&self.pending_header);
            combined.extend_from_slice(&buf[..coalesce_n]);
            self.pending_header = BytesMut::new();
            self.flush_timer = None;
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

impl AsyncStream for TrojanTcpStream {
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.inner.negotiated_alpn()
    }
}

struct TrojanUdpDatagram {
    writer: Mutex<(WriteHalf<BoxStream>, Option<Vec<u8>>)>,
    reader: Mutex<ReadHalf<BoxStream>>,
}

impl TrojanUdpDatagram {
    fn new(stream: BoxStream, initial_header: Vec<u8>) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            writer: Mutex::new((w, Some(initial_header))),
            reader: Mutex::new(r),
        }
    }
}

#[async_trait]
impl OutboundDatagram for TrojanUdpDatagram {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        if payload.len() > TROJAN_MAX_UDP_PAYLOAD {
            return Err(ScError::Protocol(format!(
                "Trojan UDP payload length {} exceeds max {TROJAN_MAX_UDP_PAYLOAD}",
                payload.len()
            )));
        }

        let mut guard = self.writer.lock().await;
        let hdr_len = guard.1.as_ref().map_or(0, Vec::len);
        let mut frame = Vec::with_capacity(hdr_len + 32 + payload.len());
        if let Some(hdr) = guard.1.take() {
            frame.put_slice(&hdr);
        }
        encode_socks5_addr_port(&mut frame, target)?;
        frame.put_u16(payload.len() as u16);
        frame.put_slice(&CRLF);
        frame.put_slice(payload);

        guard.0.write_all(&frame).await.map_err(ScError::Io)?;
        guard.0.flush().await.map_err(ScError::Io)?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut reader = self.reader.lock().await;
        let source = read_socks5_addr_port(&mut *reader)
            .await
            .map_err(ScError::Io)?;

        let mut len_buf = [0u8; 2];
        reader.read_exact(&mut len_buf).await.map_err(ScError::Io)?;
        let plen = u16::from_be_bytes(len_buf) as usize;
        if plen > TROJAN_MAX_UDP_PAYLOAD {
            return Err(ScError::Protocol("Trojan UDP oversize payload".into()));
        }

        let mut crlf_buf = [0u8; 2];
        reader
            .read_exact(&mut crlf_buf)
            .await
            .map_err(ScError::Io)?;
        if crlf_buf != CRLF {
            return Err(ScError::Protocol(
                "invalid CRLF in Trojan UDP packet".into(),
            ));
        }

        if plen == 0 {
            return Ok((0, source));
        }
        if plen <= buf.len() {
            reader
                .read_exact(&mut buf[..plen])
                .await
                .map_err(ScError::Io)?;
            return Ok((plen, source));
        }

        let mut payload = vec![0u8; plen];
        reader.read_exact(&mut payload).await.map_err(ScError::Io)?;
        let n = buf.len();
        buf.copy_from_slice(&payload[..n]);
        Ok((n, source))
    }
}

pub struct TrojanOutbound {
    tag: String,
    server: TargetAddr,
    password_hex: [u8; 56],
    stream_settings: Option<StreamSettings>,
    xmux_pool: Option<XmuxPool>,
    proxy_dialer: SyncMutex<Option<Arc<dyn ProxyDialer>>>,
    resolver: Arc<dyn DnsResolver>,
    telemetry: Arc<OutboundTelemetry>,
}

impl TrojanOutbound {
    pub fn from_config(cfg: &OutboundConfig, resolver: Arc<dyn DnsResolver>) -> Result<Self> {
        let parsed: TrojanSettingsJson = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| ScError::Config(format!("invalid Trojan settings: {e}")))?;

        let (address, port, password, flow) =
            if let Some(addr) = parsed.address.filter(|a| !a.trim().is_empty()) {
                (
                    addr,
                    parsed.port.unwrap_or(0),
                    parsed.password.unwrap_or_default(),
                    parsed.flow.unwrap_or_default(),
                )
            } else {
                let srv = parsed
                    .servers
                    .first()
                    .ok_or_else(|| ScError::Config("Trojan settings missing servers[0]".into()))?;
                (
                    srv.address.clone(),
                    srv.port,
                    srv.password.clone(),
                    srv.flow.clone(),
                )
            };

        if !flow.is_empty() {
            return Err(ScError::Config(
                "Flow for Trojan has been removed in Xray v26+".into(),
            ));
        }
        let clean_host = address.trim().trim_start_matches('[').trim_end_matches(']');
        if clean_host.is_empty() || port == 0 {
            return Err(ScError::Config(
                "Trojan server address and non-zero port are required".into(),
            ));
        }
        if password.is_empty() {
            return Err(ScError::Config("Trojan password is not specified".into()));
        }

        let server = if let Ok(ip) = clean_host.parse::<IpAddr>() {
            TargetAddr::Ip(SocketAddr::new(ip, port))
        } else {
            TargetAddr::Domain(clean_host.to_owned(), port)
        };

        let net_lc = cfg
            .stream_settings
            .as_ref()
            .and_then(|s| s.network.as_deref())
            .unwrap_or("tcp")
            .trim()
            .to_ascii_lowercase();
        let xmux_pool = if matches!(net_lc.as_str(), "xhttp" | "splithttp") {
            Some(XmuxPool::from_stream_settings(cfg.stream_settings.as_ref())?)
        } else {
            None
        };

        let password_hex = trojan_password_hash(&password);
        let tag = cfg.tag.clone().unwrap_or_else(|| "proxy".to_owned());
        let mux = cfg.mux.as_ref().map(|m| m.enabled).unwrap_or(false) || xmux_pool.is_some();
        let telemetry = Arc::new(OutboundTelemetry::new(tag.clone(), "trojan", false, mux));

        Ok(Self {
            tag,
            server,
            password_hex,
            stream_settings: cfg.stream_settings.clone(),
            xmux_pool,
            proxy_dialer: SyncMutex::new(None),
            resolver,
            telemetry,
        })
    }
}

#[async_trait]
impl OutboundHandler for TrojanOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol_name(&self) -> &str {
        "trojan"
    }

    fn telemetry(&self) -> &Arc<OutboundTelemetry> {
        &self.telemetry
    }

    async fn connect_stream(&self, target: &TargetAddr) -> Result<BoxStream> {
        let _dial_guard = self.telemetry.begin_dial();
        let started = _dial_guard.started_at();
        let dialer = self.proxy_dialer.lock().clone();

        let inner = match sc_transport::connect_transport_stream_with_opts(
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

        let header = encode_trojan_header(&self.password_hex, TROJAN_CMD_TCP, target)?;
        self.telemetry.record_dial_ok(started);
        let stream: BoxStream = Box::new(TrojanTcpStream::new(inner, header));
        Ok(self.telemetry.wrap_stream(stream))
    }

    async fn connect_datagram(&self, target: &TargetAddr) -> Result<BoxDatagram> {
        let _dial_guard = self.telemetry.begin_dial();
        let started = _dial_guard.started_at();
        let dialer = self.proxy_dialer.lock().clone();

        let inner = match sc_transport::connect_transport_stream_with_opts(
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

        let header = encode_trojan_header(&self.password_hex, TROJAN_CMD_UDP, target)?;
        self.telemetry.record_dial_ok(started);
        let metered = self.telemetry.wrap_stream(inner);
        Ok(Box::new(TrojanUdpDatagram::new(metered, header)))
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

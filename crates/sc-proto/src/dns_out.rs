//! DNS outbound handler (`protocol == "dns"`, `is_ignored_for_health() == true`):
//! intercepts UDP/TCP DNS queries, answers A/AAAA via `DnsResolver`, and handles `nonIPQuery`
//! (`"drop"`, `"reject"`, and `"skip"` upstream forwarding with 4s TCP timeout and full
//! `sockopt.dialerProxy` support via `ProxyDialer` so DNS never leaks outside the tunnel).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures::task::AtomicWaker;
use async_trait::async_trait;
use bytes::{Buf, BufMut, BytesMut};
use sc_types::config::{OutboundConfig, SockoptConfig};
use sc_types::stats::OutboundTelemetry;
use sc_types::{
    AsyncStream, BoxDatagram, BoxStream, DnsResolver, ScError, HostOverride, OutboundDatagram,
    OutboundHandler, ProxyDialer, Result, TargetAddr,
};
use parking_lot::Mutex as SyncMutex;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinHandle;

const DNS_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_DNS_TCP_INFLIGHT: usize = 16;
const MAX_DNS_TCP_IN_BUF: usize = 65_538;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DnsOutboundSettingsJson {
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    rewrite_network: Option<String>,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    rewrite_address: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    rewrite_port: Option<u16>,
    #[serde(default, rename = "nonIPQuery")]
    non_ip_query: Option<String>,
}

/// Parse single question `(qname, qtype, qclass, question_end_offset)` from an RFC 1035 DNS packet.
fn parse_dns_question(pkt: &[u8]) -> Option<(String, u16, u16, usize)> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xc0) != 0 || pos + len > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos..pos + len]).ok()?;
        labels.push(label);
        pos += len;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    pos += 4;
    Some((labels.join("."), qtype, qclass, pos))
}

fn build_dns_response(query: &[u8], qend: usize, rcode: u8, answers: &[IpAddr]) -> Vec<u8> {
    let mut out = Vec::with_capacity(qend + answers.len() * 28);
    // Transaction ID
    out.extend_from_slice(&query[0..2]);
    // Flags: QR=1, Opcode=copy, AA=0, TC=0, RD=copy, RA=1, Z=0, RCODE=rcode
    let rd = query[2] & 0x01;
    let opcode = query[2] & 0x78;
    out.put_u8(0x80 | opcode | rd);
    out.put_u8(0x80 | (rcode & 0x0f));
    // QDCOUNT = 1, ANCOUNT = answers.len(), NSCOUNT = 0, ARCOUNT = 0
    out.put_u16(1);
    out.put_u16(answers.len() as u16);
    out.put_u16(0);
    out.put_u16(0);
    // Echo original question section
    out.extend_from_slice(&query[12..qend]);

    for ip in answers {
        // Pointer to QNAME at offset 12 (`0xc00c`)
        out.put_u16(0xc00c);
        match ip {
            IpAddr::V4(v4) => {
                out.put_u16(1); // TYPE A
                out.put_u16(1); // CLASS IN
                out.put_u32(60); // TTL = 60s
                out.put_u16(4); // RDLENGTH
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.put_u16(28); // TYPE AAAA
                out.put_u16(1); // CLASS IN
                out.put_u32(60); // TTL = 60s
                out.put_u16(16); // RDLENGTH
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    out
}

async fn resolve_ip_question(
    resolver: &Arc<dyn DnsResolver>,
    mut qname: String,
    qtype: u16,
    qend: usize,
    query: &[u8],
) -> Vec<u8> {
    let mut override_ips: Option<Vec<IpAddr>> = None;
    for _ in 0..5 {
        match resolver.lookup_host_override(&qname) {
            Some(HostOverride::Ips(ips)) => {
                override_ips = Some(ips);
                break;
            }
            Some(HostOverride::Domain(next)) => {
                qname = next;
            }
            None => break,
        }
    }

    let resolved = match override_ips {
        Some(ips) => Ok(ips),
        None => resolver.resolve(&qname).await,
    };

    match resolved {
        Ok(mut ips) => {
            if qtype == 1 {
                ips.retain(IpAddr::is_ipv4);
            } else {
                ips.retain(IpAddr::is_ipv6);
            }
            build_dns_response(query, qend, 0, &ips)
        }
        Err(_) => build_dns_response(query, qend, 3, &[]), // NXDOMAIN
    }
}

async fn exchange_dns_over_tcp_stream(stream: &mut BoxStream, query: &[u8]) -> Result<Vec<u8>> {
    let qlen = u16::try_from(query.len())
        .map_err(|_| ScError::Protocol("DNS TCP query exceeds 65535 bytes".into()))?;
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.put_u16(qlen);
    framed.extend_from_slice(query);

    stream.write_all(&framed).await.map_err(ScError::Io)?;
    stream.flush().await.map_err(ScError::Io)?;

    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await.map_err(ScError::Io)?;
    let rlen = u16::from_be_bytes(len_buf) as usize;
    if rlen == 0 {
        return Err(ScError::Protocol("empty DNS TCP upstream response".into()));
    }
    let mut resp = vec![0u8; rlen];
    stream.read_exact(&mut resp).await.map_err(ScError::Io)?;
    let _ = stream.shutdown().await;
    Ok(resp)
}

struct DnsOutboundInner {
    tag: String,
    rewrite_host: Option<String>,
    rewrite_port: Option<u16>,
    rewrite_network: Option<String>,
    non_ip_mode: String,
    sockopt: Option<SockoptConfig>,
    dialer_proxy_tag: Option<String>,
    proxy_dialer: SyncMutex<Option<Arc<dyn ProxyDialer>>>,
    resolver: Arc<dyn DnsResolver>,
    telemetry: Arc<OutboundTelemetry>,
}

impl DnsOutboundInner {
    fn compute_upstream_target(&self, fallback: &TargetAddr) -> TargetAddr {
        let port = self.rewrite_port.unwrap_or_else(|| {
            let p = fallback.port();
            if p == 0 { 53 } else { p }
        });
        if let Some(host) = &self.rewrite_host {
            let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = clean.parse::<IpAddr>() {
                TargetAddr::Ip(SocketAddr::new(ip, port))
            } else {
                TargetAddr::Domain(clean.to_owned(), port)
            }
        } else {
            fallback.with_port(port)
        }
    }

    async fn forward_upstream(
        &self,
        query: &[u8],
        fallback_target: &TargetAddr,
        prefer_tcp: bool,
    ) -> Result<Vec<u8>> {
        let upstream_target = self.compute_upstream_target(fallback_target);

        if let Some(proxy_tag) = &self.dialer_proxy_tag {
            let dialer = self.proxy_dialer.lock().clone().ok_or_else(|| {
                ScError::Config(format!(
                    "dns outbound sockopt.dialerProxy '{proxy_tag}' requested, but no ProxyDialer is configured"
                ))
            })?;

            return tokio::time::timeout(DNS_UPSTREAM_TIMEOUT, async {
                let mut stream = dialer.dial_proxy_stream(proxy_tag, &upstream_target, 1).await?;
                exchange_dns_over_tcp_stream(&mut stream, query).await
            })
            .await
            .map_err(|_| ScError::Timeout)?;
        }

        // When no rewrite override is set and the router's DNS resolver has explicit upstreams
        // (e.g. DoH), forward non-IP queries through that encrypted/routed DNS client directly.
        if self.rewrite_host.is_none()
            && self.rewrite_port.is_none()
            && self.rewrite_network.is_none()
            && self.resolver.has_explicit_upstreams()
            && let Some(res) = tokio::time::timeout(
                DNS_UPSTREAM_TIMEOUT,
                self.resolver.exchange_dns_query(query),
            )
            .await
            .map_err(|_| ScError::Timeout)?
        {
            return res;
        }

        let use_tcp = match self.rewrite_network.as_deref() {
            Some("tcp") => true,
            Some("udp") => false,
            _ => prefer_tcp,
        };

        // When attached to a `ProxyDialer` (`RouterEngine`), ALWAYS route upstream DNS over the
        // VPN router rather than opening raw OS TCP/UDP sockets that bypass the tunnel!
        let maybe_dialer = self.proxy_dialer.lock().clone();
        if let Some(dialer) = maybe_dialer {
            return tokio::time::timeout(DNS_UPSTREAM_TIMEOUT, async {
                if !use_tcp {
                    match dialer.dial_routed_datagram(&upstream_target).await {
                        Some(Ok((dgram, send_target))) => {
                            let txid = if query.len() >= 2 {
                                Some(u16::from_be_bytes([query[0], query[1]]))
                            } else {
                                None
                            };
                            dgram.send_to(query, &send_target).await?;
                            let mut buf = vec![0u8; 4096];
                            loop {
                                let (n, _) = dgram.recv_from(&mut buf).await?;
                                if let Some(expected_id) = txid {
                                    if n < 12 {
                                        continue;
                                    }
                                    let got_id = u16::from_be_bytes([buf[0], buf[1]]);
                                    if got_id != expected_id {
                                        continue;
                                    }
                                }
                                buf.truncate(n);
                                return Ok(buf);
                            }
                        }
                        Some(Err(
                            ScError::Config(_) | ScError::Protocol(_) | ScError::Other(_),
                        )) => {
                            // Outbound does not support UDP datagrams; fall through to routed TCP.
                        }
                        Some(Err(e)) => return Err(e),
                        None => {
                            return Err(ScError::Config(
                                "refusing unrouted UDP DNS forward without router datagram dialer"
                                    .into(),
                            ));
                        }
                    }
                }

                match dialer.dial_routed_stream(&upstream_target).await {
                    Some(Ok(mut stream)) => exchange_dns_over_tcp_stream(&mut stream, query).await,
                    Some(Err(e)) => Err(e),
                    None => Err(ScError::Config(
                        "refusing unrouted TCP DNS forward without router stream dialer".into(),
                    )),
                }
            })
            .await
            .map_err(|_| ScError::Timeout)?;
        }

        // Standalone unit-test fallback (no `ProxyDialer` attached): permit ONLY loopback/private targets.
        if !crate::is_private_or_loopback_host(&upstream_target.host_str()) {
            return Err(ScError::Config(format!(
                "refusing unrouted upstream DNS forward to public address {upstream_target} without ProxyDialer"
            )));
        }

        if use_tcp {
            return tokio::time::timeout(DNS_UPSTREAM_TIMEOUT, async {
                let mut stream = sc_transport::tcp::connect_tcp(
                    &upstream_target,
                    self.sockopt.as_ref(),
                    &self.resolver,
                )
                .await?;
                exchange_dns_over_tcp_stream(&mut stream, query).await
            })
            .await
            .map_err(|_| ScError::Timeout)?;
        }

        tokio::time::timeout(DNS_UPSTREAM_TIMEOUT, async {
            let ips = self.resolver.resolve(&upstream_target.host_str()).await?;
            let remote = SocketAddr::new(ips[0], upstream_target.port());
            let bind_addr = if remote.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            let sock = UdpSocket::bind(bind_addr).await.map_err(ScError::Io)?;
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                sc_types::protect_socket_for_target(sock.as_raw_fd(), Some(remote.ip()))
                    .map_err(ScError::Io)?;
            }
            sock.send_to(query, remote).await.map_err(ScError::Io)?;
            let mut buf = vec![0u8; 4096];
            let (n, _) = sock.recv_from(&mut buf).await.map_err(ScError::Io)?;
            buf.truncate(n);
            Ok(buf)
        })
        .await
        .map_err(|_| ScError::Timeout)?
    }

    async fn handle_dns_query(
        &self,
        query: &[u8],
        target: &TargetAddr,
        prefer_tcp: bool,
    ) -> Result<Option<Vec<u8>>> {
        let Some((qname, qtype, qclass, qend)) = parse_dns_question(query) else {
            return if self.non_ip_mode == "skip" {
                self.forward_upstream(query, target, prefer_tcp)
                    .await
                    .map(Some)
            } else {
                Ok(None)
            };
        };

        if qclass == 1 && (qtype == 1 || qtype == 28) {
            if let Some(wire_res) = self.resolver.exchange_dns_query(query).await {
                return match wire_res {
                    Ok(resp) => Ok(Some(resp)),
                    Err(_) => Ok(Some(build_dns_response(query, qend, 3, &[]))),
                };
            }
            let resp = resolve_ip_question(&self.resolver, qname, qtype, qend, query).await;
            return Ok(Some(resp));
        }

        // Enforce `dns.hosts` & SafeSearch overrides on non-A/AAAA queries (e.g. iOS HTTPS/SVCB TYPE 65)
        // BEFORE `nonIPQuery: "skip"`, returning NODATA (or CNAME/RCODE) so clients never bypass SafeSearch!
        if qclass == 1
            && let Some(ov) = self.resolver.lookup_host_override(&qname)
        {
            if let Some(Ok(resp)) = self.resolver.exchange_dns_query(query).await {
                return Ok(Some(resp));
            }
            let rcode = match ov {
                HostOverride::Ips(ips) if ips.is_empty() || ips.iter().all(IpAddr::is_unspecified) => 3,
                _ => 0, // NODATA (forces client to use SafeSearch A/AAAA)
            };
            return Ok(Some(build_dns_response(query, qend, rcode, &[])));
        }

        match self.non_ip_mode.as_str() {
            "drop" => Ok(None),
            "skip" => self
                .forward_upstream(query, target, prefer_tcp)
                .await
                .map(Some),
            _ => Ok(Some(build_dns_response(query, qend, 5, &[]))), // REFUSED
        }
    }
}

struct DnsOutboundDatagram {
    inner: Arc<DnsOutboundInner>,
    tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
    rx: AsyncMutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
}

#[async_trait]
impl OutboundDatagram for DnsOutboundDatagram {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        self.inner.telemetry.record_write(payload.len());
        if let Some(resp) = self.inner.handle_dns_query(payload, target, false).await? {
            let _ = self.tx.send((resp, target.clone())).await;
        }
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut guard = self.rx.lock().await;
        let (pkt, src) = guard.recv().await.ok_or_else(|| {
            ScError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "DNS datagram channel closed",
            ))
        })?;
        let n = buf.len().min(pkt.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        self.inner.telemetry.record_read(n);
        Ok((n, src))
    }
}

/// RFC 1035 TCP DNS stream (2-byte BE length-prefixed queries & responses) with bounded
/// channel/input buffers and capped pipelined query concurrency (`MAX_DNS_TCP_INFLIGHT`).
struct DnsTcpStream {
    inner: Arc<DnsOutboundInner>,
    target: TargetAddr,
    in_buf: BytesMut,
    out_buf: BytesMut,
    pending_rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    pending_tx: mpsc::Sender<io::Result<Vec<u8>>>,
    tasks: Vec<JoinHandle<()>>,
    io_waker: Arc<AtomicWaker>,
    closed: bool,
}

impl DnsTcpStream {
    fn new(inner: Arc<DnsOutboundInner>, target: TargetAddr) -> Self {
        let (pending_tx, pending_rx) = mpsc::channel(MAX_DNS_TCP_INFLIGHT);
        Self {
            inner,
            target,
            in_buf: BytesMut::new(),
            out_buf: BytesMut::new(),
            pending_rx,
            pending_tx,
            tasks: Vec::new(),
            io_waker: Arc::new(AtomicWaker::new()),
            closed: false,
        }
    }

    fn drain_complete_queries(&mut self) {
        self.tasks.retain(|h| !h.is_finished());
        while self.tasks.len() < MAX_DNS_TCP_INFLIGHT && self.in_buf.len() >= 2 {
            let qlen = u16::from_be_bytes([self.in_buf[0], self.in_buf[1]]) as usize;
            if self.in_buf.len() < 2 + qlen {
                break;
            }
            self.in_buf.advance(2);
            let query = self.in_buf.split_to(qlen).to_vec();
            let inner = Arc::clone(&self.inner);
            let target = self.target.clone();
            let tx = self.pending_tx.clone();
            let waker = Arc::clone(&self.io_waker);
            let handle = tokio::spawn(async move {
                match inner.handle_dns_query(&query, &target, true).await {
                    Ok(Some(resp)) => {
                        if let Ok(rlen) = u16::try_from(resp.len()) {
                            let mut framed = Vec::with_capacity(2 + resp.len());
                            framed.put_u16(rlen);
                            framed.extend_from_slice(&resp);
                            let _ = tx.send(Ok(framed)).await;
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        let io_err = match e {
                            ScError::Timeout => {
                                io::Error::new(io::ErrorKind::TimedOut, "DNS TCP upstream timed out")
                            }
                            ScError::Io(ie) => ie,
                            other => io::Error::other(other.to_string()),
                        };
                        let _ = tx.send(Err(io_err)).await;
                    }
                }
                waker.wake();
            });
            self.tasks.push(handle);
        }
        if self.in_buf.is_empty() && self.in_buf.capacity() > 16_384 {
            self.in_buf = BytesMut::new();
        }
    }
}

impl Drop for DnsTcpStream {
    fn drop(&mut self) {
        for h in &self.tasks {
            h.abort();
        }
    }
}

impl AsyncRead for DnsTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.io_waker.register(cx.waker());
        loop {
            self.drain_complete_queries();
            if !self.out_buf.is_empty() {
                let n = buf.remaining().min(self.out_buf.len());
                buf.put_slice(&self.out_buf.split_to(n));
                if self.out_buf.is_empty() && self.out_buf.capacity() > 16_384 {
                    self.out_buf = BytesMut::new();
                }
                return Poll::Ready(Ok(()));
            }
            match self.pending_rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(framed))) => {
                    self.out_buf.extend_from_slice(&framed);
                    self.io_waker.wake();
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => {
                    self.tasks.retain(|h| !h.is_finished());
                    if !self.in_buf.is_empty() && self.tasks.len() < MAX_DNS_TCP_INFLIGHT {
                        let qlen_ready = self.in_buf.len() >= 2
                            && self.in_buf.len()
                                >= 2 + u16::from_be_bytes([self.in_buf[0], self.in_buf[1]]) as usize;
                        if qlen_ready {
                            continue;
                        }
                    }
                    if self.closed && self.tasks.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl AsyncWrite for DnsTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.io_waker.register(cx.waker());
        self.drain_complete_queries();

        if self.in_buf.len() >= MAX_DNS_TCP_IN_BUF
            || (self.tasks.len() >= MAX_DNS_TCP_INFLIGHT && self.in_buf.len() >= 4096)
        {
            return Poll::Pending;
        }

        let avail = MAX_DNS_TCP_IN_BUF - self.in_buf.len();
        let take = buf.len().min(avail);
        self.in_buf.extend_from_slice(&buf[..take]);
        self.drain_complete_queries();
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io_waker.register(cx.waker());
        self.drain_complete_queries();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io_waker.register(cx.waker());
        self.closed = true;
        self.drain_complete_queries();
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for DnsTcpStream {}

pub struct DnsOutbound {
    inner: Arc<DnsOutboundInner>,
}

impl DnsOutbound {
    pub fn from_config(cfg: &OutboundConfig, resolver: Arc<dyn DnsResolver>) -> Result<Self> {
        let parsed: DnsOutboundSettingsJson = if cfg.settings.is_null() {
            DnsOutboundSettingsJson::default()
        } else {
            serde_json::from_value(cfg.settings.clone())
                .map_err(|e| ScError::Config(format!("invalid dns outbound settings: {e}")))?
        };

        let rewrite_host = parsed
            .address
            .or(parsed.rewrite_address)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let rewrite_port = parsed.port.or(parsed.rewrite_port).filter(|p| *p != 0);
        let rewrite_network = parsed
            .network
            .or(parsed.rewrite_network)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let non_ip_mode = parsed
            .non_ip_query
            .unwrap_or_else(|| "reject".to_owned())
            .trim()
            .to_ascii_lowercase();

        let sockopt = cfg
            .stream_settings
            .as_ref()
            .and_then(|s| s.sockopt.clone());
        let dialer_proxy_tag = sockopt
            .as_ref()
            .and_then(|so| so.dialer_proxy.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let tag = cfg.tag.clone().unwrap_or_else(|| "dns-out".to_owned());
        let telemetry = Arc::new(OutboundTelemetry::new(tag.clone(), "dns", true, false));

        Ok(Self {
            inner: Arc::new(DnsOutboundInner {
                tag,
                rewrite_host,
                rewrite_port,
                rewrite_network,
                non_ip_mode,
                sockopt,
                dialer_proxy_tag,
                proxy_dialer: SyncMutex::new(None),
                resolver,
                telemetry,
            }),
        })
    }
}

#[async_trait]
impl OutboundHandler for DnsOutbound {
    fn tag(&self) -> &str {
        &self.inner.tag
    }

    fn protocol_name(&self) -> &str {
        "dns"
    }

    fn is_ignored_for_health(&self) -> bool {
        true
    }

    fn telemetry(&self) -> &Arc<OutboundTelemetry> {
        &self.inner.telemetry
    }

    async fn connect_stream(&self, target: &TargetAddr) -> Result<BoxStream> {
        let stream: BoxStream = Box::new(DnsTcpStream::new(
            Arc::clone(&self.inner),
            target.clone(),
        ));
        Ok(self.inner.telemetry.wrap_stream(stream))
    }

    async fn connect_datagram(&self, _target: &TargetAddr) -> Result<BoxDatagram> {
        let (tx, rx) = mpsc::channel(64);
        Ok(Box::new(DnsOutboundDatagram {
            inner: Arc::clone(&self.inner),
            tx,
            rx: AsyncMutex::new(rx),
        }))
    }

    fn set_proxy_dialer(&self, dialer: Arc<dyn ProxyDialer>) {
        *self.inner.proxy_dialer.lock() = Some(dialer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sc_types::HostOverride;
    use serde_json::json;
    use std::net::Ipv4Addr;
    use tokio::io::AsyncWriteExt;

    struct SafeSearchMockResolver;

    #[async_trait]
    impl DnsResolver for SafeSearchMockResolver {
        async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
            if host.eq_ignore_ascii_case("slow.pipelined.example") {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            if host == "forcesafesearch.google.com" {
                Ok(vec![IpAddr::V4(Ipv4Addr::new(216, 239, 38, 120))])
            } else {
                Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
            }
        }

        fn lookup_host_override(&self, domain: &str) -> Option<HostOverride> {
            if domain.eq_ignore_ascii_case("www.google.com") {
                Some(HostOverride::Domain("forcesafesearch.google.com".into()))
            } else {
                None
            }
        }
    }

    fn make_query(id: u16, label: &str, qtype: u16) -> Vec<u8> {
        let mut out = Vec::new();
        out.put_u16(id);
        out.put_u16(0x0100);
        out.put_u16(1);
        out.put_u16(0);
        out.put_u16(0);
        out.put_u16(0);
        for part in label.split('.') {
            out.push(part.len() as u8);
            out.extend_from_slice(part.as_bytes());
        }
        out.push(0);
        out.put_u16(qtype);
        out.put_u16(1);
        out
    }

    #[tokio::test]
    async fn test_dns_outbound_safesearch_type65_nodata_and_tcp_inbuf_backpressure() {
        let cfg: OutboundConfig = serde_json::from_value(json!({
            "tag": "dns-out",
            "protocol": "dns",
            "settings": { "nonIPQuery": "skip" },
            "streamSettings": { "sockopt": { "dialerProxy": "proxy" } }
        }))
        .unwrap();
        let dns_ob = DnsOutbound::from_config(&cfg, Arc::new(SafeSearchMockResolver)).unwrap();
        let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53));

        // 1. TYPE 65 (HTTPS/SVCB) on SafeSearch-overridden `www.google.com` MUST return NODATA
        //    (`rcode == 0`, `ANCOUNT == 0`) instead of forwarding via `nonIPQuery: "skip"`!
        let dgram = dns_ob.connect_datagram(&target).await.unwrap();
        let q65 = make_query(0x4242, "www.google.com", 65);
        dgram.send_to(&q65, &target).await.unwrap();
        let mut rbuf = [0u8; 256];
        let (n, _) = dgram.recv_from(&mut rbuf).await.unwrap();
        assert!(n >= 12);
        assert_eq!(&rbuf[0..2], &[0x42, 0x42]);
        assert_eq!(rbuf[3] & 0x0f, 0, "expected NOERROR rcode=0");
        assert_eq!(u16::from_be_bytes([rbuf[6], rbuf[7]]), 0, "expected ANCOUNT=0 NODATA");

        // 2. `DnsTcpStream::poll_write` caps concurrent spawned tasks at `MAX_DNS_TCP_INFLIGHT` (16)
        //    and applies `Poll::Pending` backpressure once `in_buf` reaches 4 KiB!
        let mut tcp_dns = dns_ob.connect_stream(&target).await.unwrap();
        let slow_q = make_query(0x5555, "slow.pipelined.example", 1);
        let mut burst = Vec::new();
        for _ in 0..MAX_DNS_TCP_INFLIGHT {
            burst.extend_from_slice(&(slow_q.len() as u16).to_be_bytes());
            burst.extend_from_slice(&slow_q);
        }
        // Append 4096 bytes of an incomplete 5000-byte frame while all 16 tasks are in-flight:
        burst.extend_from_slice(&5000u16.to_be_bytes());
        burst.resize(burst.len() + 4096, 0x41);
        tcp_dns.write_all(&burst).await.unwrap();

        let blocked = std::future::poll_fn(|cx| {
            Poll::Ready(matches!(
                Pin::new(&mut tcp_dns).poll_write(cx, &[0x42; 64]),
                Poll::Pending
            ))
        })
        .await;
        assert!(
            blocked,
            "DnsTcpStream must return Poll::Pending when 16 tasks are in-flight and in_buf >= 4096 B"
        );
    }
}

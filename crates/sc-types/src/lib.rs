pub mod config;
pub mod stats;

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

tokio::task_local! {
    static TASK_PROXY_DIAL_DEPTH: u8;
}

/// Returns the active `sockopt.dialerProxy` recursion depth on the current Tokio task (`0` outside proxy chains).
#[inline]
pub fn current_proxy_dial_depth() -> u8 {
    TASK_PROXY_DIAL_DEPTH.try_with(|&d| d).unwrap_or(0)
}

/// Scopes `current_proxy_dial_depth()` to `depth` for the duration of `fut`.
pub async fn with_proxy_dial_depth<F: std::future::Future>(depth: u8, fut: F) -> F::Output {
    TASK_PROXY_DIAL_DEPTH.scope(depth, fut).await
}

#[derive(Debug, thiserror::Error)]
pub enum ScError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("config error: {0}")]
    Config(String),
    #[error("plain transport prohibited: {0}")]
    PlainTransportProhibited(String),
    #[error("tls handshake error: {0}")]
    Tls(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("dns error: {0}")]
    Dns(String),
    #[error("routing blocked")]
    Blocked,
    #[error("timeout")]
    Timeout,
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, ScError>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn host_str(&self) -> String {
        match self {
            Self::Ip(sa) => sa.ip().to_string(),
            Self::Domain(d, _) => d.clone(),
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(sa) => Some(sa.ip()),
            Self::Domain(d, _) => d.parse::<IpAddr>().ok(),
        }
    }

    pub fn domain(&self) -> Option<&str> {
        match self {
            Self::Ip(_) => None,
            Self::Domain(d, _) => Some(d.as_str()),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(sa) => sa.port(),
            Self::Domain(_, p) => *p,
        }
    }

    pub fn with_port(&self, port: u16) -> Self {
        match self {
            Self::Ip(sa) => Self::Ip(SocketAddr::new(sa.ip(), port)),
            Self::Domain(d, _) => Self::Domain(d.clone(), port),
        }
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(sa) => write!(f, "{sa}"),
            Self::Domain(d, p) => write!(f, "{d}:{p}"),
        }
    }
}

/// Returned when XTLS Vision transitions to `CommandPaddingDirect (0x02)` and detaches outer TLS/REALITY.
pub struct DetachedRawTcp {
    pub pending_plaintext: Vec<u8>,
    pub pending_raw_ciphertext: Vec<u8>,
    pub raw_stream: BoxStream,
}

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static {
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        None
    }

    fn supports_vision_splice(&self) -> bool {
        false
    }

    fn enable_vision_read_bypass(&mut self) -> Option<(Vec<u8>, Vec<u8>)> {
        None
    }

    fn enable_vision_write_bypass(&mut self) -> bool {
        false
    }

    fn try_detach_for_vision(&mut self) -> Option<DetachedRawTcp> {
        None
    }

    fn cancellation_handle(&self) -> Option<Arc<stats::FlowControl>> {
        None
    }
}

pub type BoxStream = Box<dyn AsyncStream>;

/// Adapter wrapping any standard `AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static` into `AsyncStream`.
pub struct IoStream<S>(pub S);

impl<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static> AsyncRead for IoStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static> AsyncWrite for IoStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static> AsyncStream for IoStream<S> {}

pub fn box_io_stream<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static>(s: S) -> BoxStream {
    Box::new(IoStream(s))
}

#[async_trait]
pub trait OutboundDatagram: Send + Sync + 'static {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()>;
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)>;
}

pub type BoxDatagram = Box<dyn OutboundDatagram>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostOverride {
    Ips(Vec<IpAddr>),
    Domain(String),
}

#[async_trait]
pub trait DnsResolver: Send + Sync + 'static {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>>;
    fn lookup_host_override(&self, domain: &str) -> Option<HostOverride>;

    /// Optional raw RFC 1035 wire query handler (implemented by `RouterDnsResolver` for full
    /// `dns.hosts` / SafeSearch CNAME synthesis, RCODE blocks, `queryStrategy`, and DoH/routed DNS).
    async fn exchange_dns_query(&self, _wire_query: &[u8]) -> Option<Result<Vec<u8>>> {
        None
    }

    /// Returns `true` when explicit upstream DNS servers (`dns.servers`) are configured.
    fn has_explicit_upstreams(&self) -> bool {
        false
    }
}

/// Default system DNS resolver used when no custom `dns` block is active or for bootstrap.
pub struct SystemDnsResolver;

#[async_trait]
impl DnsResolver for SystemDnsResolver {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let addrs: Vec<IpAddr> = tokio::net::lookup_host((host, 0))
            .await
            .map_err(ScError::Io)?
            .map(|sa| sa.ip())
            .collect();
        if addrs.is_empty() {
            return Err(ScError::Dns(format!("no addresses resolved for {host}")));
        }
        Ok(addrs)
    }

    fn lookup_host_override(&self, _domain: &str) -> Option<HostOverride> {
        None
    }
}

#[derive(Clone, Debug)]
pub struct RouteContext {
    pub inbound_tag: Option<String>,
    pub network: &'static str, // "tcp" or "udp"
    pub target: TargetAddr,
    pub sniffed_domain: Option<String>,
    pub sniffed_protocol: Option<&'static str>, // "http", "tls", "quic"
    pub source_addr: Option<SocketAddr>,
}

/// Dialer chain interface for `sockopt.dialerProxy` and router-mediated upstream dials.
#[async_trait]
pub trait ProxyDialer: Send + Sync + 'static {
    async fn dial_proxy_stream(&self, tag: &str, target: &TargetAddr, depth: u8) -> Result<BoxStream>;

    async fn dial_proxy_datagram(
        &self,
        tag: &str,
        _target: &TargetAddr,
        _depth: u8,
    ) -> Result<BoxDatagram> {
        Err(ScError::Config(format!(
            "sockopt.dialerProxy '{tag}' does not support UDP/QUIC datagram dialing"
        )))
    }

    async fn dial_routed_stream(&self, _target: &TargetAddr) -> Option<Result<BoxStream>> {
        None
    }

    async fn dial_routed_datagram(
        &self,
        _target: &TargetAddr,
    ) -> Option<Result<(BoxDatagram, TargetAddr)>> {
        None
    }
}

/// Dispatcher interface implemented by `sc-router` and consumed by `sc-tun` (utun & SOCKS5 inbounds).
#[async_trait]
pub trait TrafficDispatcher: Send + Sync + 'static {
    async fn dispatch_stream(
        &self,
        ctx: RouteContext,
        initial_bytes: &[u8],
    ) -> Result<(BoxStream, TargetAddr)>;
    async fn dispatch_datagram(&self, ctx: RouteContext) -> Result<(BoxDatagram, TargetAddr)>;
    fn sniff_enabled(&self) -> bool {
        true
    }
    fn should_intercept_dns_udp(&self, _domain_hint: Option<&str>) -> bool {
        true
    }
}

#[async_trait]
pub trait OutboundHandler: Send + Sync + 'static {
    fn tag(&self) -> &str;
    fn protocol_name(&self) -> &str;

    fn is_ignored_for_health(&self) -> bool {
        matches!(
            self.protocol_name(),
            "freedom" | "direct" | "blackhole" | "dns" | "loopback"
        )
    }

    fn telemetry(&self) -> &Arc<stats::OutboundTelemetry>;

    async fn connect_stream(&self, target: &TargetAddr) -> Result<BoxStream>;

    async fn connect_datagram(&self, target: &TargetAddr) -> Result<BoxDatagram>;

    fn set_proxy_dialer(&self, _dialer: Arc<dyn ProxyDialer>) {}

    fn shed_idle(&self, idle_ms: u64, keep: usize) -> usize {
        self.telemetry().shed_idle_flows(idle_ms, keep).0
    }

    fn shed_pooled(&self, _orphans: bool) -> usize {
        0
    }

    fn on_network_change(&self) {}

    fn shutdown(&self) {}
}

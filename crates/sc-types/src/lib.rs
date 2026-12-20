pub mod config;
pub mod stats;

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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

/// Iteratively drop a `serde_json::Value` tree using an explicit heap stack so deeply nested
/// arrays or objects cannot overflow small mobile thread stacks (e.g. 128 KiB).
pub fn drop_value_iterative(val: serde_json::Value) {
    let mut stack = vec![val];
    while let Some(cur) = stack.pop() {
        match cur {
            serde_json::Value::Array(arr) => {
                stack.extend(arr);
            }
            serde_json::Value::Object(map) => {
                for (_, v) in map {
                    stack.push(v);
                }
            }
            _ => {}
        }
    }
}

thread_local! {
    static HOST_CALLBACK_DEPTH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// RAII guard marking that the current thread is executing inside a host-provided callback
/// (such as `VpnService.protect(fd)`). Automatically decrements depth on drop, including unwinds.
pub struct HostCallbackGuard {
    _not_send: std::marker::PhantomData<*mut ()>,
}

impl Drop for HostCallbackGuard {
    fn drop(&mut self) {
        HOST_CALLBACK_DEPTH.with(|c| {
            let cur = c.get();
            c.set(cur.saturating_sub(1));
        });
    }
}

/// Enter a host callback scope on the current thread. Reentrant entries nest safely.
#[inline]
pub fn enter_host_callback() -> HostCallbackGuard {
    HOST_CALLBACK_DEPTH.with(|c| c.set(c.get().saturating_add(1)));
    HostCallbackGuard {
        _not_send: std::marker::PhantomData,
    }
}

/// Returns `true` when the current thread is currently executing inside a host callback.
#[inline]
pub fn is_in_host_callback() -> bool {
    HOST_CALLBACK_DEPTH.with(|c| c.get() > 0)
}

/// Callback registered by mobile host sandboxes (such as Android `VpnService.protect(int fd)`)
/// to exempt outbound physical sockets from routing back into the active TUN interface.
pub type SocketProtector = Arc<dyn Fn(i32) -> bool + Send + Sync>;

static SOCKET_PROTECTOR: parking_lot::RwLock<Option<SocketProtector>> =
    parking_lot::RwLock::new(None);
static BOOTSTRAP_DNS_SERVERS: parking_lot::RwLock<Vec<SocketAddr>> =
    parking_lot::RwLock::new(Vec::new());
static BOOTSTRAP_DNS_INVALID: AtomicBool = AtomicBool::new(false);

/// Install or clear the global outbound socket protector callback.
pub fn set_socket_protector(protector: Option<SocketProtector>) {
    if is_in_host_callback() {
        return;
    }
    *SOCKET_PROTECTOR.write() = protector;
}

/// Returns `true` when an active `SocketProtector` is registered (e.g. Android `VpnService`).
#[inline]
pub fn has_socket_protector() -> bool {
    SOCKET_PROTECTOR.read().is_some()
}

/// Exempt `fd` via the registered `SocketProtector`, returning `PermissionDenied` if rejected.
pub fn protect_socket_fd(fd: i32) -> io::Result<()> {
    let maybe_prot = SOCKET_PROTECTOR.read().clone();
    if let Some(prot) = maybe_prot {
        let _guard = enter_host_callback();
        if !prot(fd) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("socket protector rejected fd {fd}"),
            ));
        }
    }
    Ok(())
}

/// Exempt `fd` unless `target_ip` is a loopback address (`127.0.0.0/8` or `::1`).
pub fn protect_socket_for_target(fd: i32, target_ip: Option<IpAddr>) -> io::Result<()> {
    if target_ip.is_some_and(|ip| ip.is_loopback()) {
        return Ok(());
    }
    protect_socket_fd(fd)
}

fn parse_single_dns_endpoint(raw: &str) -> Option<SocketAddr> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    for prefix in ["udp://", "tcp://", "dns://"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim_end_matches('/');
            break;
        }
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some(sa);
    }
    let clean = s.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    None
}

/// Configure one or more comma/whitespace-separated physical bootstrap DNS endpoints
/// (e.g. `"192.168.1.1:53"` or `"8.8.8.8"`) used by `SystemDnsResolver` over protected sockets.
pub fn set_bootstrap_dns(endpoint: Option<&str>) {
    if is_in_host_callback() {
        return;
    }
    let Some(raw) = endpoint.map(str::trim).filter(|s| !s.is_empty()) else {
        reset_bootstrap_dns();
        return;
    };
    let mut parsed = Vec::new();
    for part in raw.split([',', ';', ' ']) {
        if let Some(sa) = parse_single_dns_endpoint(part)
            && !parsed.contains(&sa)
        {
            parsed.push(sa);
        }
    }
    let mut guard = BOOTSTRAP_DNS_SERVERS.write();
    if parsed.is_empty() {
        // Non-empty unparseable input: preserve any previously configured valid servers;
        // if none were configured yet, fail closed rather than silently falling back to OS/public DNS.
        if guard.is_empty() {
            BOOTSTRAP_DNS_INVALID.store(true, Ordering::Release);
        }
    } else {
        BOOTSTRAP_DNS_INVALID.store(false, Ordering::Release);
        *guard = parsed;
    }
}

/// Clear any custom bootstrap DNS endpoints configured via [`set_bootstrap_dns`].
pub fn reset_bootstrap_dns() {
    if is_in_host_callback() {
        return;
    }
    let mut guard = BOOTSTRAP_DNS_SERVERS.write();
    guard.clear();
    BOOTSTRAP_DNS_INVALID.store(false, Ordering::Release);
}

/// Snapshot currently configured custom bootstrap DNS servers.
pub fn bootstrap_dns_servers() -> Vec<SocketAddr> {
    BOOTSTRAP_DNS_SERVERS.read().clone()
}

fn encode_simple_dns_query(txid: u16, host: &str, qtype: u16) -> Result<Vec<u8>> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(ScError::Dns("empty hostname".into()));
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ScError::Dns(format!("invalid DNS label in '{host}'")));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(pkt)
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0usize;
    loop {
        let b = *pkt.get(pos)?;
        if b == 0 {
            return Some(pos + 1);
        }
        if (b & 0xc0) == 0xc0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if (b & 0xc0) != 0 {
            return None;
        }
        let len = b as usize;
        pos = pos.checked_add(1 + len)?;
        if pos > pkt.len() {
            return None;
        }
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
}

fn decode_dns_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut pos = start;
    let mut next_pos: Option<usize> = None;
    let mut jumps = 0usize;
    loop {
        let b = *pkt.get(pos)?;
        if b == 0 {
            let end = next_pos.unwrap_or(pos + 1);
            return Some((out, end));
        }
        if (b & 0xc0) == 0xc0 {
            let b2 = *pkt.get(pos + 1)?;
            if next_pos.is_none() {
                next_pos = Some(pos + 2);
            }
            let ptr = (((b & 0x3f) as usize) << 8) | (b2 as usize);
            if ptr >= pkt.len() {
                return None;
            }
            pos = ptr;
            jumps += 1;
            if jumps > 128 {
                return None;
            }
            continue;
        }
        if (b & 0xc0) != 0 {
            return None;
        }
        let len = b as usize;
        let label_start = pos + 1;
        let label_end = label_start.checked_add(len)?;
        let label_bytes = pkt.get(label_start..label_end)?;
        let label = std::str::from_utf8(label_bytes).ok()?;
        if !out.is_empty() {
            out.push('.');
        }
        if out.len() + label.len() > 255 {
            return None;
        }
        out.push_str(label);
        pos = label_end;
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
}

fn parse_simple_dns_ips(
    pkt: &[u8],
    expected_txid: u16,
    expected_host: &str,
    expected_qtype: u16,
) -> Option<(bool, u16, Vec<IpAddr>)> {
    if pkt.len() < 12 {
        return None;
    }
    if u16::from_be_bytes([pkt[0], pkt[1]]) != expected_txid {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return None;
    }
    let truncated = (flags & 0x0200) != 0;
    let rcode = flags & 0x000f;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if qdcount == 0 {
        return None;
    }

    let expected_norm = expected_host.trim().trim_end_matches('.');
    let mut pos = 12usize;
    for idx in 0..qdcount {
        if idx == 0 {
            let (qname, after_name) = decode_dns_name(pkt, pos)?;
            if !qname.eq_ignore_ascii_case(expected_norm) {
                return None;
            }
            if after_name + 4 > pkt.len() {
                return None;
            }
            let resp_qtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
            let resp_qclass = u16::from_be_bytes([pkt[after_name + 2], pkt[after_name + 3]]);
            if resp_qtype != expected_qtype || resp_qclass != 1 {
                return None;
            }
            pos = after_name + 4;
        } else {
            pos = skip_dns_name(pkt, pos)?;
            pos = pos.checked_add(4)?;
            if pos > pkt.len() {
                return None;
            }
        }
    }
    if rcode != 0 {
        return Some((truncated, rcode, Vec::new()));
    }
    let mut ips = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            ips.push(IpAddr::V4(std::net::Ipv4Addr::new(
                pkt[pos],
                pkt[pos + 1],
                pkt[pos + 2],
                pkt[pos + 3],
            )));
        } else if rtype == 28 && rdlen == 16 {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&pkt[pos..pos + 16]);
            ips.push(IpAddr::V6(std::net::Ipv6Addr::from(oct)));
        }
        pos += rdlen;
    }
    Some((truncated, 0, ips))
}

#[cfg(unix)]
async fn query_protected_bootstrap_single(
    server: SocketAddr,
    host: &str,
    qtype: u16,
    deadline: tokio::time::Instant,
) -> Result<Vec<IpAddr>> {
    use std::os::fd::AsRawFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let txid: u16 = rand::random();
    let query = encode_simple_dns_query(txid, host, qtype)?;

    let bind_addr = if server.is_ipv6() {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
    };
    let udp_budget = deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .min(std::time::Duration::from_millis(2_000));
    if udp_budget.is_zero() {
        return Err(ScError::Timeout);
    }

    let udp_attempt: Option<Result<(bool, u16, Vec<IpAddr>)>> =
        match std::net::UdpSocket::bind(bind_addr) {
            Ok(std_udp) => {
                std_udp.set_nonblocking(true).map_err(ScError::Io)?;
                // Fail closed immediately if SocketProtector rejects the fd!
                protect_socket_for_target(std_udp.as_raw_fd(), Some(server.ip()))
                    .map_err(ScError::Io)?;
                let udp = tokio::net::UdpSocket::from_std(std_udp).map_err(ScError::Io)?;
                let res = tokio::time::timeout(udp_budget, async {
                    udp.send_to(&query, server).await.map_err(ScError::Io)?;
                    let mut buf = [0u8; 2048];
                    loop {
                        let (n, from_addr) = udp.recv_from(&mut buf).await.map_err(ScError::Io)?;
                        if from_addr != server {
                            continue;
                        }
                        if let Some(parsed) = parse_simple_dns_ips(&buf[..n], txid, host, qtype) {
                            return Ok::<(bool, u16, Vec<IpAddr>), ScError>(parsed);
                        }
                    }
                })
                .await;
                match res {
                    Ok(inner) => Some(inner),
                    Err(_) => Some(Err(ScError::Timeout)),
                }
            }
            Err(_) => None,
        };

    if let Some(Ok((false, rcode, ips))) = udp_attempt {
        if rcode != 0 && rcode != 3 {
            return Err(ScError::Dns(format!(
                "bootstrap dns {server} returned rcode {rcode}"
            )));
        }
        return Ok(ips);
    }
    // Otherwise (UDP unavailable, UDP blocked/timed out, or TC=1 truncated): retry over protected TCP.

    let tcp_budget = deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .min(std::time::Duration::from_millis(3_000));
    if tcp_budget.is_zero() {
        return Err(ScError::Timeout);
    }

    let tcp_sock = if server.is_ipv6() {
        tokio::net::TcpSocket::new_v6().map_err(ScError::Io)?
    } else {
        tokio::net::TcpSocket::new_v4().map_err(ScError::Io)?
    };
    protect_socket_for_target(tcp_sock.as_raw_fd(), Some(server.ip())).map_err(ScError::Io)?;
    tokio::time::timeout(tcp_budget, async {
        let mut stream = tcp_sock.connect(server).await.map_err(ScError::Io)?;
        let qlen = (query.len() as u16).to_be_bytes();
        stream.write_all(&qlen).await.map_err(ScError::Io)?;
        stream.write_all(&query).await.map_err(ScError::Io)?;
        stream.flush().await.map_err(ScError::Io)?;
        let mut rlen_buf = [0u8; 2];
        stream
            .read_exact(&mut rlen_buf)
            .await
            .map_err(ScError::Io)?;
        let rlen = u16::from_be_bytes(rlen_buf) as usize;
        let mut rbuf = vec![0u8; rlen];
        stream.read_exact(&mut rbuf).await.map_err(ScError::Io)?;
        match parse_simple_dns_ips(&rbuf, txid, host, qtype) {
            Some((_, rcode, ips)) if rcode == 0 || rcode == 3 => Ok(ips),
            Some((_, rcode, _)) => Err(ScError::Dns(format!(
                "bootstrap dns {server} tcp returned rcode {rcode}"
            ))),
            None => Err(ScError::Dns(format!(
                "invalid bootstrap dns tcp response from {server}"
            ))),
        }
    })
    .await
    .map_err(|_| ScError::Timeout)?
}

#[cfg(unix)]
async fn resolve_via_protected_bootstrap(host: &str) -> Result<Vec<IpAddr>> {
    let configured = bootstrap_dns_servers();
    let (servers, max_attempts_per_server) = if configured.is_empty() {
        (
            vec![
                SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)), 53),
                SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)), 53),
            ],
            1usize,
        )
    } else {
        let attempts = if configured.len() == 1 { 2 } else { 1 };
        (configured, attempts)
    };

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(16);
    let mut last_err = None;
    for srv in servers {
        for _attempt in 0..max_attempts_per_server {
            if tokio::time::Instant::now() >= deadline {
                return Err(last_err.unwrap_or(ScError::Timeout));
            }
            let (a_res, aaaa_res) = tokio::join!(
                query_protected_bootstrap_single(srv, host, 1, deadline),
                query_protected_bootstrap_single(srv, host, 28, deadline),
            );
            let mut combined = Vec::new();
            let mut any_authoritative_ok = false;
            let mut retryable = false;
            if let Ok(v4s) = a_res {
                any_authoritative_ok = true;
                for ip in v4s {
                    if !combined.contains(&ip) {
                        combined.push(ip);
                    }
                }
            } else if let Err(e) = a_res {
                if matches!(e, ScError::Timeout)
                    || matches!(e, ScError::Io(ref io_e) if io_e.kind() != io::ErrorKind::PermissionDenied)
                {
                    retryable = true;
                }
                last_err = Some(e);
            }
            if let Ok(v6s) = aaaa_res {
                any_authoritative_ok = true;
                for ip in v6s {
                    if !combined.contains(&ip) {
                        combined.push(ip);
                    }
                }
            } else if let Err(e) = aaaa_res {
                if matches!(e, ScError::Timeout)
                    || matches!(e, ScError::Io(ref io_e) if io_e.kind() != io::ErrorKind::PermissionDenied)
                {
                    retryable = true;
                }
                if last_err.is_none() {
                    last_err = Some(e);
                }
            }
            if !combined.is_empty() {
                return Ok(combined);
            }
            if any_authoritative_ok {
                return Err(ScError::Dns(format!("no addresses resolved for {host}")));
            }
            if !retryable {
                break;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| ScError::Dns(format!("no addresses resolved for {host}"))))
}

/// Default system DNS resolver used when no custom `dns` block is active or for bootstrap.
pub struct SystemDnsResolver;

#[async_trait]
impl DnsResolver for SystemDnsResolver {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = clean.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let domain_norm = clean.trim_end_matches('.');
        if domain_norm.eq_ignore_ascii_case("onion")
            || domain_norm.to_ascii_lowercase().ends_with(".onion")
        {
            return Err(ScError::Dns(
                "refusing to resolve .onion domain via DNS".into(),
            ));
        }
        if domain_norm.eq_ignore_ascii_case("localhost") {
            return Ok(vec![
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            ]);
        }
        if BOOTSTRAP_DNS_INVALID.load(Ordering::Acquire) {
            return Err(ScError::Dns(
                "invalid custom bootstrap DNS endpoint configured".into(),
            ));
        }
        #[cfg(unix)]
        if has_socket_protector() || !BOOTSTRAP_DNS_SERVERS.read().is_empty() {
            return resolve_via_protected_bootstrap(clean).await;
        }
        let addrs: Vec<IpAddr> = tokio::net::lookup_host((clean, 0))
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

#[cfg(test)]
mod protector_dns_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_socket_protector_and_bootstrap_dns_udp_and_tcp_fallback() {
        reset_bootstrap_dns();
        set_socket_protector(None);

        // 1. Endpoint parsing & deduplication
        set_bootstrap_dns(Some(
            "udp://8.8.8.8:53, 8.8.8.8, tcp://1.1.1.1:5353; [2606:4700:4700::1111]",
        ));
        let parsed = bootstrap_dns_servers();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0], "8.8.8.8:53".parse().unwrap());
        assert_eq!(parsed[1], "1.1.1.1:5353".parse().unwrap());
        assert_eq!(parsed[2], "[2606:4700:4700::1111]:53".parse().unwrap());
        reset_bootstrap_dns();
        assert!(bootstrap_dns_servers().is_empty());

        // 2. Protector accept / reject & loopback exemption
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = calls.clone();
        set_socket_protector(Some(Arc::new(move |fd| {
            assert!(fd >= 0);
            calls_ref.fetch_add(1, Ordering::Relaxed);
            true
        })));
        protect_socket_for_target(42, Some("127.0.0.1".parse().unwrap())).unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 0, "loopback must bypass protector");
        protect_socket_for_target(42, Some("198.51.100.7".parse().unwrap())).unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 1, "non-loopback must invoke protector");

        set_socket_protector(Some(Arc::new(|_| false)));
        let err = protect_socket_for_target(42, Some("198.51.100.7".parse().unwrap())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        set_socket_protector(None);

        // 3. Mock UDP (if permitted by host sandbox, with TC=1 for AAAA!) + TCP bootstrap DNS server
        let tcp_srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = tcp_srv.local_addr().unwrap();

        let udp_task = tokio::net::UdpSocket::bind(srv_addr).await.ok().map(|udp_srv| {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
                    if n < 16 {
                        continue;
                    }
                    let qtype = u16::from_be_bytes([buf[n - 4], buf[n - 3]]);
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&buf[0..2]); // txid
                    if qtype == 28 {
                        // Return TC=1 truncated on UDP so client upgrades to TCP!
                        resp.extend_from_slice(&0x8380u16.to_be_bytes());
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&0u16.to_be_bytes());
                        resp.extend_from_slice(&0u16.to_be_bytes());
                        resp.extend_from_slice(&0u16.to_be_bytes());
                        resp.extend_from_slice(&buf[12..n]);
                    } else {
                        resp.extend_from_slice(&0x8180u16.to_be_bytes());
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&0u16.to_be_bytes());
                        resp.extend_from_slice(&0u16.to_be_bytes());
                        resp.extend_from_slice(&buf[12..n]);
                        resp.extend_from_slice(&[0xc0, 0x0c]);
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&60u32.to_be_bytes());
                        resp.extend_from_slice(&4u16.to_be_bytes());
                        resp.extend_from_slice(&[203, 0, 113, 42]);
                    }
                    let _ = udp_srv.send_to(&resp, peer).await;
                }
            })
        });

        let tcp_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_srv.accept().await {
                tokio::spawn(async move {
                    let mut lb = [0u8; 2];
                    if s.read_exact(&mut lb).await.is_err() {
                        return;
                    }
                    let qlen = u16::from_be_bytes(lb) as usize;
                    let mut q = vec![0u8; qlen];
                    if s.read_exact(&mut q).await.is_err() || q.len() < 16 {
                        return;
                    }
                    let qtype = u16::from_be_bytes([q[q.len() - 4], q[q.len() - 3]]);
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&q[0..2]);
                    resp.extend_from_slice(&0x8180u16.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&0u16.to_be_bytes());
                    resp.extend_from_slice(&0u16.to_be_bytes());
                    resp.extend_from_slice(&q[12..]);
                    resp.extend_from_slice(&[0xc0, 0x0c]);
                    if qtype == 28 {
                        resp.extend_from_slice(&28u16.to_be_bytes());
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&60u32.to_be_bytes());
                        resp.extend_from_slice(&16u16.to_be_bytes());
                        let v6: std::net::Ipv6Addr = "2001:db8::42".parse().unwrap();
                        resp.extend_from_slice(&v6.octets());
                    } else {
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&60u32.to_be_bytes());
                        resp.extend_from_slice(&4u16.to_be_bytes());
                        resp.extend_from_slice(&[203, 0, 113, 42]);
                    }
                    let _ = s.write_all(&(resp.len() as u16).to_be_bytes()).await;
                    let _ = s.write_all(&resp).await;
                });
            }
        });

        set_bootstrap_dns(Some(&srv_addr.to_string()));
        let ips = SystemDnsResolver.resolve("edge.sharcore.test").await.unwrap();
        assert!(ips.contains(&"203.0.113.42".parse().unwrap()));
        assert!(ips.contains(&"2001:db8::42".parse().unwrap()));

        reset_bootstrap_dns();
        if let Some(h) = udp_task {
            h.abort();
        }
        tcp_task.abort();
    }
}

//! Async SOCKS5 (`CONNECT` + `UDP ASSOCIATE`, `noauth` & `password`), HTTP proxy, and `mixed` inbound.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::task::Poll;
use std::time::{Duration, Instant};

use bytes::Bytes;
use sc_router::dns::RouterDnsResolver;
use sc_router::sniffer::{self, QuicInitialAssembler, QuicSniffStatus};
use sc_types::config::{InboundConfig, SniffingConfig};
use sc_types::stats::monotonic_ms;
use sc_types::{BoxStream, ScError, Result, RouteContext, TargetAddr, TrafficDispatcher};
use parking_lot::Mutex;
use serde_json::Value;
use socket2::{Domain as SockDomain, Protocol as SockProtocol, Socket, Type as SockType};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SNIFF_WINDOW: Duration = Duration::from_millis(100);
const QUIC_SNIFF_WINDOW: Duration = Duration::from_millis(60);
const UDP_ASSOC_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_INITIAL_SNIFF_BYTES: usize = 16 * 1024;
const MAX_UDP_SESSIONS_PER_ASSOC: usize = 64;
pub const MAX_SOCKS_TCP_CONNS: usize = 96;
const SOCKS_RELAY_BUF_BYTES: usize = 8 * 1024;
const SOCKS_IDLE_BUF_RELEASE: Duration = Duration::from_secs(2);
const SOCKS_HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_RECV_BUF_BYTES: usize = 8 * 1024;
const UDP_UPLINK_CHAN_BOUND: usize = 32;
const UDP_REJECTED_TTL_MS: u64 = 4_000;
const MAX_REJECTED_TARGETS: usize = 256;

static NEXT_SOCKS_UDP_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_LRU_SEQ: AtomicU64 = AtomicU64::new(1);

#[inline]
fn next_lru_seq() -> u64 {
    NEXT_LRU_SEQ.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyMode {
    Socks,
    Http,
    Mixed,
}

#[derive(Clone, Debug)]
struct AuthConfig {
    require_password: bool,
    accounts: HashMap<String, String>,
    udp_enabled: bool,
}

impl AuthConfig {
    fn from_settings(settings: &Value) -> Self {
        let auth_str = settings
            .get("auth")
            .and_then(Value::as_str)
            .unwrap_or("noauth");
        let require_password = auth_str.eq_ignore_ascii_case("password");

        let mut accounts = HashMap::new();
        if let Some(arr) = settings.get("accounts").and_then(Value::as_array) {
            for item in arr {
                if let (Some(u), Some(p)) = (
                    item.get("user").and_then(Value::as_str),
                    item.get("pass").and_then(Value::as_str),
                ) {
                    accounts.insert(u.to_string(), p.to_string());
                }
            }
        }

        let udp_enabled = settings.get("udp").and_then(Value::as_bool).unwrap_or(true);

        Self {
            require_password,
            accounts,
            udp_enabled,
        }
    }

    fn verify(&self, user: &str, pass: &str) -> bool {
        if !self.require_password {
            return true;
        }
        self.accounts
            .get(user)
            .is_some_and(|expected| expected == pass)
    }
}

struct SocksUdpSessionEntry {
    session_id: u64,
    uplink_tx: mpsc::Sender<Bytes>,
    last_active_ms: Arc<AtomicU64>,
    lru_seq: Arc<AtomicU64>,
    has_ever_received: Arc<AtomicBool>,
    task_handle: JoinHandle<()>,
}

struct SocksAssocState {
    sessions: Mutex<HashMap<TargetAddr, SocksUdpSessionEntry>>,
    rejected: Mutex<HashMap<TargetAddr, u64>>,
}

impl SocksAssocState {
    fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            rejected: Mutex::new(HashMap::new()),
        }
    }

    fn record_rejected(&self, dst: TargetAddr) {
        let now_ms = monotonic_ms();
        let exp = now_ms.saturating_add(UDP_REJECTED_TTL_MS);
        let mut rej = self.rejected.lock();
        if rej.len() >= MAX_REJECTED_TARGETS {
            rej.retain(|_, &mut e| now_ms < e);
            if rej.len() >= MAX_REJECTED_TARGETS
                && let Some(oldest) = rej.iter().min_by_key(|(_, e)| **e).map(|(k, _)| k.clone())
            {
                rej.remove(&oldest);
            }
        }
        rej.insert(dst, exp);
    }

    fn is_rejected(&self, dst: &TargetAddr, now_ms: u64) -> bool {
        let mut rej = self.rejected.lock();
        if let Some(&exp) = rej.get(dst) {
            if now_ms < exp {
                return true;
            }
            rej.remove(dst);
        }
        false
    }

    fn remove_if_id(&self, dst: &TargetAddr, session_id: u64) {
        let mut g = self.sessions.lock();
        if g.get(dst).is_some_and(|s| s.session_id == session_id) {
            g.remove(dst);
        }
    }

    fn shed_flows(&self, idle_ms: u64, orphans: bool) -> usize {
        let now_ms = monotonic_ms();
        let enforce_idle = idle_ms > 0 && idle_ms < u64::MAX;
        if !enforce_idle && !orphans {
            let mut g = self.sessions.lock();
            g.retain(|_, s| {
                if s.task_handle.is_finished() {
                    s.task_handle.abort();
                    false
                } else {
                    true
                }
            });
            return 0;
        }

        let mut closed = 0usize;
        let mut g = self.sessions.lock();
        g.retain(|_, s| {
            if s.task_handle.is_finished() {
                s.task_handle.abort();
                return false;
            }
            let idle = now_ms.saturating_sub(s.last_active_ms.load(Ordering::Relaxed));
            let close_by_idle = enforce_idle && idle >= idle_ms;
            let close_orphan =
                orphans && !s.has_ever_received.load(Ordering::Relaxed) && idle >= 1_000;
            if close_by_idle || close_orphan {
                s.task_handle.abort();
                closed += 1;
                false
            } else {
                true
            }
        });
        if orphans {
            self.rejected.lock().retain(|_, &mut exp| now_ms < exp);
        }
        closed
    }

    fn active_count(&self) -> usize {
        let mut g = self.sessions.lock();
        g.retain(|_, s| {
            if s.task_handle.is_finished() {
                s.task_handle.abort();
                false
            } else {
                true
            }
        });
        g.len()
    }

    fn abort_all(&self) {
        let mut g = self.sessions.lock();
        for (_, s) in g.drain() {
            s.task_handle.abort();
        }
        self.rejected.lock().clear();
    }
}

#[derive(Default)]
struct SocksUdpRegistry {
    assocs: Mutex<Vec<Weak<SocksAssocState>>>,
}

impl SocksUdpRegistry {
    fn register(&self, state: &Arc<SocksAssocState>) {
        let mut g = self.assocs.lock();
        g.retain(|w| w.strong_count() > 0);
        g.push(Arc::downgrade(state));
    }

    fn shed_flows(&self, idle_ms: u64, orphans: bool) -> usize {
        let mut total = 0usize;
        let mut g = self.assocs.lock();
        g.retain(|w| match w.upgrade() {
            Some(st) => {
                total += st.shed_flows(idle_ms, orphans);
                true
            }
            None => false,
        });
        total
    }

    fn active_count(&self) -> usize {
        let mut total = 0usize;
        let mut g = self.assocs.lock();
        g.retain(|w| match w.upgrade() {
            Some(st) => {
                total += st.active_count();
                true
            }
            None => false,
        });
        total
    }
}

pub(crate) struct SocksServerInner {
    pub local_addr: SocketAddr,
    pub shutdown_tx: watch::Sender<bool>,
    pub shed_udp: crate::ShedUdpFn,
    pub count_udp: crate::CountUdpFn,
    pub accept_task: JoinHandle<()>,
}

pub(crate) async fn start_proxy_inbound(
    cfg: &InboundConfig,
    mode: ProxyMode,
    dispatcher: Arc<dyn TrafficDispatcher>,
    dns_resolver: Option<Arc<RouterDnsResolver>>,
) -> Result<SocksServerInner> {
    let listen_str = cfg.listen.as_deref().unwrap_or("127.0.0.1");
    let port = cfg.port.unwrap_or(10808);
    let listen_ip: IpAddr = listen_str
        .parse()
        .map_err(|_| ScError::Config(format!("invalid inbound listen IP '{listen_str}'")))?;
    let bind_sa = SocketAddr::new(listen_ip, port);

    let sock_domain = if bind_sa.is_ipv6() {
        SockDomain::IPV6
    } else {
        SockDomain::IPV4
    };
    let sock =
        Socket::new(sock_domain, SockType::STREAM, Some(SockProtocol::TCP)).map_err(ScError::Io)?;
    let _ = sock.set_reuse_address(true);
    sock.set_nonblocking(true).map_err(ScError::Io)?;
    sock.bind(&bind_sa.into()).map_err(ScError::Io)?;
    sock.listen(256).map_err(ScError::Io)?;

    let std_listener: std::net::TcpListener = sock.into();
    let listener = TcpListener::from_std(std_listener).map_err(ScError::Io)?;
    let local_addr = listener.local_addr().map_err(ScError::Io)?;

    let auth = Arc::new(AuthConfig::from_settings(&cfg.settings));
    let inbound_tag = cfg.tag.clone();
    let sniffing = cfg.sniffing.clone();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let udp_registry = Arc::new(SocksUdpRegistry::default());
    let reg_for_shed = Arc::clone(&udp_registry);
    let reg_for_count = Arc::clone(&udp_registry);
    let shed_udp: crate::ShedUdpFn =
        Arc::new(move |idle_ms, orphans| reg_for_shed.shed_flows(idle_ms, orphans));
    let count_udp: crate::CountUdpFn = Arc::new(move || reg_for_count.active_count());

    let accept_task = tokio::spawn(async move {
        let mut client_tasks: JoinSet<()> = JoinSet::new();

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                Some(_) = client_tasks.join_next(), if !client_tasks.is_empty() => {
                    // Reap completed client tasks immediately so handles never accumulate.
                }
                accepted = listener.accept(), if client_tasks.len() < MAX_SOCKS_TCP_CONNS => {
                    let (stream, peer_addr) = match accepted {
                        Ok(pair) => pair,
                        Err(_) => continue,
                    };
                    let _ = stream.set_nodelay(true);
                    let auth_ref = Arc::clone(&auth);
                    let disp_ref = Arc::clone(&dispatcher);
                    let dns_ref = dns_resolver.clone();
                    let tag_clone = inbound_tag.clone();
                    let sniff_clone = sniffing.clone();
                    let conn_shutdown = shutdown_rx.clone();
                    let reg_ref = Arc::clone(&udp_registry);

                    client_tasks.spawn(async move {
                        let _ = handle_client_conn(
                            stream,
                            peer_addr,
                            mode,
                            auth_ref,
                            tag_clone,
                            sniff_clone,
                            disp_ref,
                            dns_ref,
                            reg_ref,
                            conn_shutdown,
                        )
                        .await;
                    });
                }
            }
        }

        client_tasks.abort_all();
        while client_tasks.join_next().await.is_some() {}
    });

    Ok(SocksServerInner {
        local_addr,
        shutdown_tx,
        shed_udp,
        count_udp,
        accept_task,
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_client_conn(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    mode: ProxyMode,
    auth: Arc<AuthConfig>,
    inbound_tag: Option<String>,
    sniffing: Option<SniffingConfig>,
    dispatcher: Arc<dyn TrafficDispatcher>,
    dns_resolver: Option<Arc<RouterDnsResolver>>,
    udp_registry: Arc<SocksUdpRegistry>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let mut first = [0u8; 1];
    let n = tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read(&mut first))
        .await
        .map_err(|_| ScError::Timeout)?
        .map_err(ScError::Io)?;
    if n == 0 {
        return Ok(());
    }

    let is_socks5 = match mode {
        ProxyMode::Socks => {
            if first[0] != 0x05 {
                return Err(ScError::Protocol(format!(
                    "expected SOCKS5 version 0x05, got 0x{:02x}",
                    first[0]
                )));
            }
            true
        }
        ProxyMode::Http => false,
        ProxyMode::Mixed => first[0] == 0x05,
    };

    if is_socks5 {
        handle_socks5(
            stream,
            peer_addr,
            &auth,
            inbound_tag,
            sniffing.as_ref(),
            dispatcher,
            dns_resolver,
            udp_registry,
            shutdown_rx,
        )
        .await
    } else {
        handle_http_proxy(
            stream,
            first[0],
            peer_addr,
            &auth,
            inbound_tag,
            sniffing.as_ref(),
            dispatcher,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_socks5(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    auth: &AuthConfig,
    inbound_tag: Option<String>,
    sniffing: Option<&SniffingConfig>,
    dispatcher: Arc<dyn TrafficDispatcher>,
    dns_resolver: Option<Arc<RouterDnsResolver>>,
    udp_registry: Arc<SocksUdpRegistry>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let (cmd, target) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        // Greeting: [nmethods, methods...] (version byte 0x05 was already read)
        let mut nm_buf = [0u8; 1];
        stream.read_exact(&mut nm_buf).await.map_err(ScError::Io)?;
        let nmethods = nm_buf[0] as usize;
        if nmethods == 0 {
            return Err(ScError::Protocol("SOCKS5 zero auth methods".into()));
        }
        let mut methods = vec![0u8; nmethods];
        stream.read_exact(&mut methods).await.map_err(ScError::Io)?;

        if auth.require_password {
            if !methods.contains(&0x02) {
                let _ = stream.write_all(&[0x05, 0xff]).await;
                return Err(ScError::Protocol(
                    "client did not offer SOCKS5 password auth".into(),
                ));
            }
            stream.write_all(&[0x05, 0x02]).await.map_err(ScError::Io)?;
            stream.flush().await.map_err(ScError::Io)?;

            // RFC 1929 subnegotiation: [0x01, ulen, user..., plen, pass...]
            let mut hdr = [0u8; 2];
            stream.read_exact(&mut hdr).await.map_err(ScError::Io)?;
            if hdr[0] != 0x01 {
                let _ = stream.write_all(&[0x01, 0x01]).await;
                return Err(ScError::Protocol("invalid RFC 1929 auth version".into()));
            }
            let ulen = hdr[1] as usize;
            let mut user_bytes = vec![0u8; ulen];
            stream
                .read_exact(&mut user_bytes)
                .await
                .map_err(ScError::Io)?;
            let mut plen_buf = [0u8; 1];
            stream
                .read_exact(&mut plen_buf)
                .await
                .map_err(ScError::Io)?;
            let plen = plen_buf[0] as usize;
            let mut pass_bytes = vec![0u8; plen];
            stream
                .read_exact(&mut pass_bytes)
                .await
                .map_err(ScError::Io)?;

            let user = std::str::from_utf8(&user_bytes).unwrap_or("");
            let pass = std::str::from_utf8(&pass_bytes).unwrap_or("");
            if !auth.verify(user, pass) {
                let _ = stream.write_all(&[0x01, 0x01]).await;
                let _ = stream.flush().await;
                return Err(ScError::Protocol("SOCKS5 authentication failed".into()));
            }
            stream.write_all(&[0x01, 0x00]).await.map_err(ScError::Io)?;
            stream.flush().await.map_err(ScError::Io)?;
        } else {
            if !methods.contains(&0x00) {
                let _ = stream.write_all(&[0x05, 0xff]).await;
                return Err(ScError::Protocol(
                    "client did not offer SOCKS5 noauth".into(),
                ));
            }
            stream.write_all(&[0x05, 0x00]).await.map_err(ScError::Io)?;
            stream.flush().await.map_err(ScError::Io)?;
        }

        // Request header: [ver=0x05, cmd, rsv=0x00, atyp, addr..., port]
        let mut req_hdr = [0u8; 4];
        stream.read_exact(&mut req_hdr).await.map_err(ScError::Io)?;
        if req_hdr[0] != 0x05 {
            return Err(ScError::Protocol("invalid SOCKS5 request version".into()));
        }
        let cmd = req_hdr[1];
        let atyp = req_hdr[3];
        let target = read_socks5_addr(&mut stream, atyp).await?;
        Ok::<(u8, TargetAddr), ScError>((cmd, target))
    })
    .await
    .map_err(|_| ScError::Timeout)??;

    match cmd {
        0x01 => {
            // CONNECT
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .map_err(ScError::Io)?;
            stream.flush().await.map_err(ScError::Io)?;

            let want_sniff = sniffing.map_or_else(|| dispatcher.sniff_enabled(), |s| s.enabled);
            let initial_bytes = if want_sniff {
                read_initial_sniff_bytes_with_prefix(&mut stream, Vec::new()).await?
            } else {
                Vec::new()
            };

            let ctx = RouteContext {
                inbound_tag,
                network: "tcp",
                target,
                sniffed_domain: None,
                sniffed_protocol: None,
                source_addr: Some(peer_addr),
            };

            let (out_stream, _) = match dispatcher.dispatch_stream(ctx, &initial_bytes).await {
                Ok(pair) => {
                    drop(initial_bytes);
                    pair
                }
                Err(e) => {
                    drop(initial_bytes);
                    return Err(e);
                }
            };
            let _ = relay_bidirectional_low_mem(stream, out_stream).await;
            Ok(())
        }
        0x03 => {
            // UDP ASSOCIATE
            if !auth.udp_enabled {
                let _ = stream
                    .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Err(ScError::Protocol("SOCKS5 UDP disabled".into()));
            }
            handle_socks5_udp_associate(
                stream,
                peer_addr,
                target,
                inbound_tag,
                sniffing,
                dispatcher,
                dns_resolver,
                Some(&udp_registry),
                shutdown_rx,
            )
            .await
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err(ScError::Protocol(format!(
                "unsupported SOCKS5 command 0x{cmd:02x}"
            )))
        }
    }
}

#[async_trait::async_trait]
pub trait SocksUdpSocketIo: Send + Sync + 'static {
    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)>;
    async fn send_packet(&self, payload: &[u8], peer: Option<SocketAddr>) -> io::Result<usize>;
}

#[async_trait::async_trait]
impl SocksUdpSocketIo for UdpSocket {
    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
        let (n, sa) = self.recv_from(buf).await?;
        Ok((n, Some(sa)))
    }

    async fn send_packet(&self, payload: &[u8], peer: Option<SocketAddr>) -> io::Result<usize> {
        match peer {
            Some(sa) => self.send_to(payload, sa).await,
            None => Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "missing client UDP address",
            )),
        }
    }
}

#[cfg(unix)]
#[async_trait::async_trait]
impl SocksUdpSocketIo for tokio::net::UnixDatagram {
    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
        let n = self.recv(buf).await?;
        Ok((n, None))
    }

    async fn send_packet(&self, payload: &[u8], _peer: Option<SocketAddr>) -> io::Result<usize> {
        self.send(payload).await
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_socks5_udp_associate(
    tcp_control: TcpStream,
    peer_tcp_addr: SocketAddr,
    requested_client_addr: TargetAddr,
    inbound_tag: Option<String>,
    sniffing: Option<&SniffingConfig>,
    dispatcher: Arc<dyn TrafficDispatcher>,
    dns_resolver: Option<Arc<RouterDnsResolver>>,
    udp_registry: Option<&SocksUdpRegistry>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let mut tcp_control = tcp_control;
    let tcp_local_ip = tcp_control.local_addr().map_err(ScError::Io)?.ip();
    let udp_sock = Arc::new(
        UdpSocket::bind(SocketAddr::new(tcp_local_ip, 0))
            .await
            .map_err(ScError::Io)?,
    );
    let relay_addr = udp_sock.local_addr().map_err(ScError::Io)?;

    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[0x05, 0x00, 0x00]);
    encode_socks5_socket_addr(relay_addr, &mut reply);
    tcp_control.write_all(&reply).await.map_err(ScError::Io)?;
    tcp_control.flush().await.map_err(ScError::Io)?;

    let expected_client_udp: Option<SocketAddr> = match requested_client_addr {
        TargetAddr::Ip(sa) if !sa.ip().is_unspecified() && sa.port() != 0 => Some(sa),
        _ => None,
    };

    run_socks5_udp_relay_loop_tracked(
        tcp_control,
        udp_sock,
        Some(peer_tcp_addr),
        expected_client_udp,
        inbound_tag,
        sniffing,
        dispatcher,
        dns_resolver,
        udp_registry,
        shutdown_rx,
    )
    .await
}

/// Core SOCKS5 `UDP ASSOCIATE` relay loop shared between `UdpSocket` and `UnixDatagram` test pairs.
#[allow(clippy::too_many_arguments)]
pub async fn run_socks5_udp_relay_loop<U: SocksUdpSocketIo>(
    tcp_control: TcpStream,
    udp_sock: Arc<U>,
    peer_tcp_addr: Option<SocketAddr>,
    expected_client_udp: Option<SocketAddr>,
    inbound_tag: Option<String>,
    sniffing: Option<&SniffingConfig>,
    dispatcher: Arc<dyn TrafficDispatcher>,
    dns_resolver: Option<Arc<RouterDnsResolver>>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    run_socks5_udp_relay_loop_tracked(
        tcp_control,
        udp_sock,
        peer_tcp_addr,
        expected_client_udp,
        inbound_tag,
        sniffing,
        dispatcher,
        dns_resolver,
        None,
        shutdown_rx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_socks5_udp_relay_loop_tracked<U: SocksUdpSocketIo>(
    mut tcp_control: TcpStream,
    udp_sock: Arc<U>,
    peer_tcp_addr: Option<SocketAddr>,
    expected_client_udp: Option<SocketAddr>,
    inbound_tag: Option<String>,
    sniffing: Option<&SniffingConfig>,
    dispatcher: Arc<dyn TrafficDispatcher>,
    dns_resolver: Option<Arc<RouterDnsResolver>>,
    udp_registry: Option<&SocksUdpRegistry>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let want_sniff = sniffing.map_or_else(|| dispatcher.sniff_enabled(), |s| s.enabled);
    let (downlink_tx, mut downlink_rx) = mpsc::channel::<(Vec<u8>, TargetAddr)>(128);
    let assoc_state = Arc::new(SocksAssocState::new());
    if let Some(reg) = udp_registry {
        reg.register(&assoc_state);
    }

    let mut client_udp_addr: Option<SocketAddr> = expected_client_udp;
    let mut rx_buf = vec![0u8; UDP_RECV_BUF_BYTES];
    let mut tcp_eof_buf = [0u8; 1];
    let mut last_active = Instant::now();
    let mut received_any = false;

    let res = loop {
        let idle_rem = UDP_ASSOC_IDLE_TIMEOUT.saturating_sub(last_active.elapsed());
        if idle_rem.is_zero() {
            break Ok(());
        }

        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break Ok(());
                }
            }
            _ = tokio::time::sleep(idle_rem) => {
                break Ok(());
            }
            tcp_res = tcp_control.read(&mut tcp_eof_buf) => {
                match tcp_res {
                    Ok(0) | Err(_) => break Ok(()),
                    Ok(_) => {}
                }
            }
            Some((payload, from_target)) = downlink_rx.recv() => {
                last_active = Instant::now();
                if received_any || client_udp_addr.is_some() {
                    let framed = encode_socks5_udp_packet(&from_target, &payload);
                    let _ = udp_sock.send_packet(&framed, client_udp_addr).await;
                }
            }
            udp_res = udp_sock.recv_packet(&mut rx_buf) => {
                let (n, maybe_src_sa) = match udp_res {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if let Some(src_sa) = maybe_src_sa {
                    if let Some(exp) = expected_client_udp {
                        if src_sa != exp {
                            continue;
                        }
                    } else if let Some(peer_tcp) = peer_tcp_addr
                        && src_sa.ip() != peer_tcp.ip()
                        && !src_sa.ip().is_loopback()
                    {
                        continue;
                    }
                    client_udp_addr = Some(src_sa);
                }
                received_any = true;
                last_active = Instant::now();

                let Some((frag, dst_target, payload)) = parse_socks5_udp_packet(&rx_buf[..n]) else {
                    continue;
                };
                if frag != 0 {
                    // RFC 1928 §7: standalone implementation drops fragmented UDP frames.
                    continue;
                }

                // Intercept DNS port-53 ONLY if `should_intercept_dns_udp` allows it (prevents DNS leaks!).
                if dst_target.port() == 53
                    && let Some(ref resolver) = dns_resolver
                {
                    let qname = crate::utun::extract_dns_query_domain(payload);
                    if dispatcher.should_intercept_dns_udp(qname.as_deref()) {
                        let resolver_clone = Arc::clone(resolver);
                        let udp_clone = Arc::clone(&udp_sock);
                        let q_bytes = payload.to_vec();
                        let dst_clone = dst_target.clone();
                        let fallback_sa = dst_clone.ip().map(|ip| SocketAddr::new(ip, dst_clone.port()));
                        if let Ok(dns_resp) = resolver_clone
                            .exchange_raw_dns_query_with_fallback(&q_bytes, fallback_sa)
                            .await
                        {
                            let framed = encode_socks5_udp_packet(&dst_clone, &dns_resp);
                            let _ = udp_clone.send_packet(&framed, maybe_src_sa).await;
                            continue;
                        }
                    }
                }

                let now_ms = monotonic_ms();
                if assoc_state.is_rejected(&dst_target, now_ms) {
                    continue;
                }

                let pkt_bytes = Bytes::copy_from_slice(payload);
                let mut g = assoc_state.sessions.lock();

                if let Some(existing) = g.get(&dst_target) {
                    if !existing.task_handle.is_finished() {
                        existing.last_active_ms.store(now_ms, Ordering::Relaxed);
                        existing.lru_seq.store(next_lru_seq(), Ordering::Relaxed);
                        match existing.uplink_tx.try_send(pkt_bytes.clone()) {
                            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                            Err(mpsc::error::TrySendError::Closed(_)) => {}
                        }
                    }
                    if let Some(dead) = g.remove(&dst_target) {
                        dead.task_handle.abort();
                    }
                    drop(g);
                    if assoc_state.is_rejected(&dst_target, now_ms) {
                        continue;
                    }
                    g = assoc_state.sessions.lock();
                }

                // Enforce max 64 UDP sessions via true deterministic LRU eviction (`lru_seq`):
                if g.len() >= MAX_UDP_SESSIONS_PER_ASSOC {
                    g.retain(|_, s| {
                        if s.task_handle.is_finished() {
                            s.task_handle.abort();
                            false
                        } else {
                            true
                        }
                    });
                    if g.len() >= MAX_UDP_SESSIONS_PER_ASSOC
                        && let Some(lru_key) = g
                            .iter()
                            .min_by_key(|(_, s)| s.lru_seq.load(Ordering::Relaxed))
                            .map(|(k, _)| k.clone())
                        && let Some(victim) = g.remove(&lru_key)
                    {
                        victim.task_handle.abort();
                    }
                }

                let session_id = NEXT_SOCKS_UDP_ID.fetch_add(1, Ordering::Relaxed);
                let (uplink_tx, uplink_rx) = mpsc::channel::<Bytes>(UDP_UPLINK_CHAN_BOUND);
                let _ = uplink_tx.try_send(pkt_bytes);

                let last_active_ms = Arc::new(AtomicU64::new(now_ms));
                let lru_seq = Arc::new(AtomicU64::new(next_lru_seq()));
                let has_ever_received = Arc::new(AtomicBool::new(false));

                let task_handle = spawn_socks_udp_session_task(
                    session_id,
                    dst_target.clone(),
                    maybe_src_sa,
                    inbound_tag.clone(),
                    want_sniff,
                    Arc::clone(&dispatcher),
                    Arc::clone(&assoc_state),
                    Arc::clone(&last_active_ms),
                    Arc::clone(&lru_seq),
                    Arc::clone(&has_ever_received),
                    uplink_rx,
                    downlink_tx.clone(),
                );

                g.insert(
                    dst_target,
                    SocksUdpSessionEntry {
                        session_id,
                        uplink_tx,
                        last_active_ms,
                        lru_seq,
                        has_ever_received,
                        task_handle,
                    },
                );
            }
        }
    };

    assoc_state.abort_all();
    res
}

#[allow(clippy::too_many_arguments)]
fn spawn_socks_udp_session_task(
    session_id: u64,
    orig_dst: TargetAddr,
    source_addr: Option<SocketAddr>,
    inbound_tag: Option<String>,
    want_sniff: bool,
    dispatcher: Arc<dyn TrafficDispatcher>,
    assoc_state: Arc<SocksAssocState>,
    last_active_ms: Arc<AtomicU64>,
    lru_seq: Arc<AtomicU64>,
    has_ever_received: Arc<AtomicBool>,
    mut uplink_rx: mpsc::Receiver<Bytes>,
    downlink_tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Some(first_pkt) = uplink_rx.recv().await else {
            assoc_state.remove_if_id(&orig_dst, session_id);
            return;
        };

        let mut pending_pkts: Vec<Bytes> = Vec::with_capacity(4);
        let (sniffed_protocol, sniffed_domain) = if want_sniff {
            let mut assembler = QuicInitialAssembler::new();
            let mut status = assembler.feed(&first_pkt);
            pending_pkts.push(first_pkt);

            if matches!(status, QuicSniffStatus::Incomplete) {
                let deadline = tokio::time::Instant::now() + QUIC_SNIFF_WINDOW;
                while matches!(status, QuicSniffStatus::Incomplete)
                    && pending_pkts.len() < sniffer::MAX_QUIC_INITIAL_DATAGRAMS
                {
                    match tokio::time::timeout_at(deadline, uplink_rx.recv()).await {
                        Ok(Some(pkt)) => {
                            status = assembler.feed(&pkt);
                            pending_pkts.push(pkt);
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
            }

            let extracted = match status {
                QuicSniffStatus::Matched(res) => {
                    let (p, d) = res.into_pair();
                    (Some(p), Some(d))
                }
                QuicSniffStatus::Incomplete | QuicSniffStatus::NotQuic => (None, None),
            };
            drop(assembler);
            extracted
        } else {
            pending_pkts.push(first_pkt);
            (None, None)
        };

        let ctx = RouteContext {
            inbound_tag,
            network: "udp",
            target: orig_dst.clone(),
            sniffed_domain,
            sniffed_protocol,
            source_addr,
        };

        let (dgram, eff_target) = match dispatcher.dispatch_datagram(ctx).await {
            Ok(pair) => pair,
            Err(_) => {
                assoc_state.record_rejected(orig_dst.clone());
                assoc_state.remove_if_id(&orig_dst, session_id);
                return;
            }
        };

        let uplink_loop = async {
            for pkt in pending_pkts.drain(..) {
                dgram.send_to(&pkt, &eff_target).await?;
            }
            drop(pending_pkts);
            while let Some(pkt) = uplink_rx.recv().await {
                dgram.send_to(&pkt, &eff_target).await?;
            }
            Ok::<(), ScError>(())
        };

        let downlink_loop = async {
            let mut buf = vec![0u8; UDP_RECV_BUF_BYTES];
            loop {
                let (len, recv_src) = dgram.recv_from(&mut buf).await?;
                has_ever_received.store(true, Ordering::Relaxed);
                last_active_ms.store(monotonic_ms(), Ordering::Relaxed);
                lru_seq.store(next_lru_seq(), Ordering::Relaxed);

                let reply_src = match (&orig_dst, &recv_src) {
                    (TargetAddr::Ip(_), TargetAddr::Domain(_, _)) => orig_dst.clone(),
                    _ => recv_src,
                };
                if downlink_tx
                    .send((buf[..len].to_vec(), reply_src))
                    .await
                    .is_err()
                {
                    return Ok::<(), ScError>(());
                }
            }
        };

        let blocked = tokio::select! {
            up_res = uplink_loop => matches!(up_res, Err(ScError::Blocked)),
            down_res = downlink_loop => matches!(down_res, Err(ScError::Blocked)),
        };

        if blocked {
            assoc_state.record_rejected(orig_dst.clone());
        }
        assoc_state.remove_if_id(&orig_dst, session_id);
    })
}

async fn handle_http_proxy(
    mut stream: TcpStream,
    first_byte: u8,
    peer_addr: SocketAddr,
    auth: &AuthConfig,
    inbound_tag: Option<String>,
    sniffing: Option<&SniffingConfig>,
    dispatcher: Arc<dyn TrafficDispatcher>,
) -> Result<()> {
    let mut hdr_buf = Vec::with_capacity(2048);
    hdr_buf.push(first_byte);

    let header_end = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut tmp = [0u8; 2048];
        loop {
            if let Some(idx) = find_header_end(&hdr_buf) {
                return Ok::<usize, ScError>(idx);
            }
            if hdr_buf.len() >= 16384 {
                return Err(ScError::Protocol("HTTP proxy header too large".into()));
            }
            let n = stream.read(&mut tmp).await.map_err(ScError::Io)?;
            if n == 0 {
                return Err(ScError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF reading HTTP proxy headers",
                )));
            }
            hdr_buf.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .map_err(|_| ScError::Timeout)??;

    let leftover = hdr_buf[header_end..].to_vec();
    let hdr_str = std::str::from_utf8(&hdr_buf[..header_end])
        .map_err(|_| ScError::Protocol("invalid UTF-8 in HTTP proxy request".into()))?;

    let mut lines = hdr_str.lines();
    let req_line = lines
        .next()
        .ok_or_else(|| ScError::Protocol("empty HTTP request".into()))?;
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts
        .next()
        .ok_or_else(|| ScError::Protocol("missing HTTP method".into()))?;
    let uri_raw = req_parts
        .next()
        .ok_or_else(|| ScError::Protocol("missing HTTP target".into()))?;
    let version = req_parts.next().unwrap_or("HTTP/1.1");

    // Verify Proxy-Authorization: Basic <base64(user:pass)> when password auth is configured.
    if auth.require_password {
        let mut authed = false;
        for line in lines.clone() {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("proxy-authorization")
                && let Some(b64) = v
                    .trim()
                    .strip_prefix("Basic ")
                    .or_else(|| v.trim().strip_prefix("basic "))
                && let Some(decoded) = decode_base64_simple(b64.trim())
                && let Ok(cred_str) = std::str::from_utf8(&decoded)
                && let Some((u, p)) = cred_str.split_once(':')
                && auth.verify(u, p)
            {
                authed = true;
                break;
            }
        }
        if !authed {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
            return Err(ScError::Protocol("HTTP proxy authentication failed".into()));
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = parse_host_port_target(uri_raw, 443)?;
        drop(hdr_buf);

        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(ScError::Io)?;
        stream.flush().await.map_err(ScError::Io)?;

        let want_sniff = sniffing.map_or_else(|| dispatcher.sniff_enabled(), |s| s.enabled);
        // Continue reading when pipelined `leftover` holds a fragmented TLS ClientHello (`tls_record_incomplete`)!
        let initial_bytes = if want_sniff {
            read_initial_sniff_bytes_with_prefix(&mut stream, leftover).await?
        } else {
            leftover
        };

        let ctx = RouteContext {
            inbound_tag,
            network: "tcp",
            target,
            sniffed_domain: None,
            sniffed_protocol: None,
            source_addr: Some(peer_addr),
        };
        let (out_stream, _) = match dispatcher.dispatch_stream(ctx, &initial_bytes).await {
            Ok(pair) => {
                drop(initial_bytes);
                pair
            }
            Err(e) => {
                drop(initial_bytes);
                return Err(e);
            }
        };
        let _ = relay_bidirectional_low_mem(stream, out_stream).await;
        Ok(())
    } else {
        // Plain HTTP proxy request (e.g. `GET http://example.com/foo HTTP/1.1`).
        let (target, origin_path) =
            parse_http_proxy_uri(uri_raw, &lines.clone().collect::<Vec<_>>())?;
        let mut rewritten = format!("{method} {origin_path} {version}\r\n").into_bytes();
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, _)) = line.split_once(':') {
                let kt = k.trim();
                if kt.eq_ignore_ascii_case("proxy-authorization")
                    || kt.eq_ignore_ascii_case("proxy-connection")
                {
                    continue;
                }
            }
            rewritten.extend_from_slice(line.as_bytes());
            rewritten.extend_from_slice(b"\r\n");
        }
        drop(hdr_buf);
        rewritten.extend_from_slice(b"\r\n");
        rewritten.extend_from_slice(&leftover);
        drop(leftover);

        let ctx = RouteContext {
            inbound_tag,
            network: "tcp",
            target,
            sniffed_domain: None,
            sniffed_protocol: None,
            source_addr: Some(peer_addr),
        };
        let (out_stream, _) = match dispatcher.dispatch_stream(ctx, &rewritten).await {
            Ok(pair) => {
                drop(rewritten);
                pair
            }
            Err(e) => {
                drop(rewritten);
                return Err(e);
            }
        };
        let _ = relay_bidirectional_low_mem(stream, out_stream).await;
        Ok(())
    }
}

async fn poll_socks_read_ready<R: AsyncRead + Unpin>(
    rd: &mut R,
    dst: &mut [u8],
) -> io::Result<usize> {
    if dst.is_empty() {
        return Ok(0);
    }
    std::future::poll_fn(|cx| {
        let mut rbuf = ReadBuf::new(dst);
        match Pin::new(&mut *rd).poll_read(cx, &mut rbuf) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(rbuf.filled().len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Ready(Ok(0)),
        }
    })
    .await
}

async fn pump_half_idle_aware<R, W>(mut rd: R, mut wr: W) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf: Vec<u8> = Vec::new();
    let mut idle_probe = [0u8; 64];

    loop {
        let n = if buf.is_empty() {
            let first_n = rd.read(&mut idle_probe).await?;
            if first_n == 0 {
                0
            } else {
                buf.resize(SOCKS_RELAY_BUF_BYTES, 0);
                buf[..first_n].copy_from_slice(&idle_probe[..first_n]);
                let extra = poll_socks_read_ready(&mut rd, &mut buf[first_n..]).await?;
                first_n + extra
            }
        } else {
            match tokio::time::timeout(SOCKS_IDLE_BUF_RELEASE, rd.read(&mut buf)).await {
                Ok(res) => res?,
                Err(_) => {
                    // Release 8 KiB heap buffer back to 0 B after >2s read inactivity!
                    buf = Vec::new();
                    continue;
                }
            }
        };

        if n == 0 {
            wr.flush().await?;
            let _ = wr.shutdown().await;
            return Ok(());
        }

        wr.write_all(&buf[..n]).await?;
        wr.flush().await?;
    }
}

/// Bidirectional TCP relay with 0-byte idle heap footprint (64 B stack probe -> 8 KiB active heap
/// buffer -> freed after 2s idle) and immediate wakeup on `shedConns` / `close_all_flows`.
async fn relay_bidirectional_low_mem(client: TcpStream, out_stream: BoxStream) -> io::Result<()> {
    let cancel_ctrl = out_stream.cancellation_handle();
    let (c_rd, c_wr) = client.into_split();
    let (s_rd, s_wr) = tokio::io::split(out_stream);

    let c_to_s = pump_half_idle_aware(c_rd, s_wr);
    let s_to_c = pump_half_idle_aware(s_rd, c_wr);
    let cancelled = async {
        match &cancel_ctrl {
            Some(fc) => fc.wait_cancelled().await,
            None => std::future::pending::<()>().await,
        }
    };

    tokio::pin!(c_to_s);
    tokio::pin!(s_to_c);
    tokio::pin!(cancelled);

    tokio::select! {
        biased;
        () = &mut cancelled => Ok(()),
        res = &mut c_to_s => {
            res?;
            tokio::select! {
                biased;
                () = &mut cancelled => Ok(()),
                r2 = tokio::time::timeout(SOCKS_HALF_CLOSE_TIMEOUT, &mut s_to_c) => {
                    match r2 {
                        Ok(inner) => inner,
                        Err(_) => Ok(()),
                    }
                }
            }
        }
        res = &mut s_to_c => {
            res?;
            tokio::select! {
                biased;
                () = &mut cancelled => Ok(()),
                r2 = tokio::time::timeout(SOCKS_HALF_CLOSE_TIMEOUT, &mut c_to_s) => {
                    match r2 {
                        Ok(inner) => inner,
                        Err(_) => Ok(()),
                    }
                }
            }
        }
    }
}

async fn read_initial_sniff_bytes_with_prefix(
    stream: &mut TcpStream,
    mut buf: Vec<u8>,
) -> Result<Vec<u8>> {
    if !buf.is_empty() && !sniffer::tls_record_incomplete(&buf) {
        return Ok(buf);
    }
    if buf.capacity() == 0 {
        buf.reserve(2048);
    }

    let deadline = Instant::now() + SNIFF_WINDOW;
    let mut tmp = [0u8; 4096];

    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() || buf.len() >= MAX_INITIAL_SNIFF_BYTES {
            break;
        }
        match tokio::time::timeout(rem, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                if !sniffer::tls_record_incomplete(&buf) {
                    break;
                }
            }
            Ok(Err(e)) => return Err(ScError::Io(e)),
            Err(_) => break,
        }
    }

    Ok(buf)
}

async fn read_socks5_addr(stream: &mut TcpStream, atyp: u8) -> Result<TargetAddr> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 6];
            stream.read_exact(&mut b).await.map_err(ScError::Io)?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await.map_err(ScError::Io)?;
            let dlen = l[0] as usize;
            let mut dbuf = vec![0u8; dlen + 2];
            stream.read_exact(&mut dbuf).await.map_err(ScError::Io)?;
            let domain = std::str::from_utf8(&dbuf[..dlen])
                .map_err(|_| ScError::Protocol("invalid UTF-8 domain in SOCKS5".into()))?;
            let port = u16::from_be_bytes([dbuf[dlen], dbuf[dlen + 1]]);
            if let Ok(ip) = domain.parse::<IpAddr>() {
                Ok(TargetAddr::Ip(SocketAddr::new(ip, port)))
            } else {
                Ok(TargetAddr::Domain(domain.to_string(), port))
            }
        }
        0x04 => {
            let mut b = [0u8; 18];
            stream.read_exact(&mut b).await.map_err(ScError::Io)?;
            let mut ip_arr = [0u8; 16];
            ip_arr.copy_from_slice(&b[..16]);
            let ip = Ipv6Addr::from(ip_arr);
            let port = u16::from_be_bytes([b[16], b[17]]);
            Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)))
        }
        other => Err(ScError::Protocol(format!(
            "unsupported SOCKS5 ATYP 0x{other:02x}"
        ))),
    }
}

pub fn parse_socks5_udp_packet(pkt: &[u8]) -> Option<(u8, TargetAddr, &[u8])> {
    if pkt.len() < 4 || pkt[0] != 0 || pkt[1] != 0 {
        return None;
    }
    let frag = pkt[2];
    let atyp = pkt[3];
    match atyp {
        0x01 => {
            if pkt.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Some((
                frag,
                TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)),
                &pkt[10..],
            ))
        }
        0x03 => {
            if pkt.len() < 5 {
                return None;
            }
            let dlen = pkt[4] as usize;
            let hdr_end = 5 + dlen + 2;
            if pkt.len() < hdr_end {
                return None;
            }
            let dom = std::str::from_utf8(&pkt[5..5 + dlen]).ok()?;
            let port = u16::from_be_bytes([pkt[5 + dlen], pkt[5 + dlen + 1]]);
            let target = if let Ok(ip) = dom.parse::<IpAddr>() {
                TargetAddr::Ip(SocketAddr::new(ip, port))
            } else {
                TargetAddr::Domain(dom.to_string(), port)
            };
            Some((frag, target, &pkt[hdr_end..]))
        }
        0x04 => {
            if pkt.len() < 22 {
                return None;
            }
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&pkt[4..20]);
            let ip = Ipv6Addr::from(arr);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Some((
                frag,
                TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)),
                &pkt[22..],
            ))
        }
        _ => None,
    }
}

pub fn encode_socks5_udp_packet(addr: &TargetAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV=0, FRAG=0
    match addr {
        TargetAddr::Ip(sa) => encode_socks5_socket_addr(*sa, &mut out),
        TargetAddr::Domain(dom, port) => {
            let bytes = dom.as_bytes();
            let dlen = bytes.len().min(255);
            out.push(0x03);
            out.push(dlen as u8);
            out.extend_from_slice(&bytes[..dlen]);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

fn encode_socks5_socket_addr(sa: SocketAddr, out: &mut Vec<u8>) {
    match sa.ip() {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
            out.extend_from_slice(&sa.port().to_be_bytes());
        }
        IpAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
            out.extend_from_slice(&sa.port().to_be_bytes());
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn parse_host_port_target(raw: &str, default_port: u16) -> Result<TargetAddr> {
    if let Ok(sa) = raw.parse::<SocketAddr>() {
        return Ok(TargetAddr::Ip(sa));
    }
    if let Some(after_open) = raw.strip_prefix('[')
        && let Some((host, rest)) = after_open.split_once(']')
    {
        let port = if let Some(p_str) = rest.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| ScError::Protocol(format!("invalid port in '{raw}'")))?
        } else {
            default_port
        };
        let ip: IpAddr = host
            .parse()
            .map_err(|_| ScError::Protocol(format!("invalid IPv6 in '{raw}'")))?;
        return Ok(TargetAddr::Ip(SocketAddr::new(ip, port)));
    }
    if let Some((h, p_str)) = raw.rsplit_once(':')
        && !h.contains(':')
    {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| ScError::Protocol(format!("invalid port in '{raw}'")))?;
        if let Ok(ip) = h.parse::<IpAddr>() {
            return Ok(TargetAddr::Ip(SocketAddr::new(ip, port)));
        }
        return Ok(TargetAddr::Domain(h.to_string(), port));
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(TargetAddr::Ip(SocketAddr::new(ip, default_port)));
    }
    Ok(TargetAddr::Domain(raw.to_string(), default_port))
}

fn parse_http_proxy_uri(uri_raw: &str, headers: &[&str]) -> Result<(TargetAddr, String)> {
    if let Some(after_scheme) = uri_raw
        .strip_prefix("http://")
        .or_else(|| uri_raw.strip_prefix("HTTP://"))
    {
        let (authority, path) = match after_scheme.split_once('/') {
            Some((auth, rest)) => (auth, format!("/{rest}")),
            None => (after_scheme, "/".to_string()),
        };
        let target = parse_host_port_target(authority, 80)?;
        return Ok((target, path));
    }

    // Fallback to Host header if client sent origin-form URI.
    for line in headers {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("host")
        {
            let target = parse_host_port_target(v.trim(), 80)?;
            return Ok((target, uri_raw.to_string()));
        }
    }
    Err(ScError::Protocol(
        "HTTP proxy request missing target host".into(),
    ))
}

#[allow(clippy::chunks_exact_to_as_chunks)]
fn decode_base64_simple(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input
        .bytes()
        .filter(|&b| !b.is_ascii_whitespace() && b != b'=')
        .collect();
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut chunks = clean.chunks_exact(4);
    for c in &mut chunks {
        let a = val(c[0])?;
        let b = val(c[1])?;
        let c2 = val(c[2])?;
        let d = val(c[3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c2 >> 2));
        out.push((c2 << 6) | d);
    }
    let rem = chunks.remainder();
    match rem.len() {
        0 => {}
        2 => {
            let a = val(rem[0])?;
            let b = val(rem[1])?;
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = val(rem[0])?;
            let b = val(rem[1])?;
            let c2 = val(rem[2])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c2 >> 2));
        }
        _ => return None,
    }
    Some(out)
}

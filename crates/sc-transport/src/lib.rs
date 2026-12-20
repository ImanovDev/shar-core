//! Transport layer: TCP dialer, BoringSSL uTLS, REALITY, WS, gRPC (gun), XHTTP (H2/H3), FinalMask.

pub mod finalmask;
pub mod grpc;
pub mod reality;
pub mod tcp;
pub mod tls;
pub mod ws;
pub mod xhttp;

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use sc_types::config::StreamSettings;
use sc_types::{
    BoxDatagram, BoxStream, DnsResolver, ScError, ProxyDialer, Result, TargetAddr, box_io_stream,
};
use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub use finalmask::udp_finalmask_overhead_bytes;

const MAX_DIALER_PROXY_DEPTH: u8 = 4;

/// Dial a stream to `server` configured with `stream_settings` (TCP + optional TCP finalmask +
/// TLS/REALITY + optional WS/gRPC/XHTTP over H2 or H3 QUIC).
pub async fn connect_transport_stream(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
) -> Result<BoxStream> {
    connect_transport_stream_with_opts(server, stream_settings, resolver, None, None, 0).await
}

/// Dial a stream to `server` with optional `sockopt.dialerProxy` chain (`proxy_depth < 4`)
/// and optional shared XHTTP `XmuxPool` connection multiplexer.
pub async fn connect_transport_stream_with_opts(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
    proxy_dialer: Option<&Arc<dyn ProxyDialer>>,
    xmux_pool: Option<&xhttp::XmuxPool>,
    proxy_depth: u8,
) -> Result<BoxStream> {
    let network = stream_settings
        .and_then(|s| s.network.as_deref())
        .unwrap_or("tcp")
        .trim()
        .to_ascii_lowercase();

    match network.as_str() {
        "" | "tcp" | "raw" => {
            connect_secured_tcp_with_opts(
                server,
                stream_settings,
                resolver,
                proxy_dialer,
                proxy_depth,
                None,
                true,
            )
            .await
        }
        "ws" | "websocket" => {
            ws::connect_ws_with_opts(server, stream_settings, resolver, proxy_dialer, proxy_depth)
                .await
        }
        "grpc" | "gun" => {
            grpc::connect_grpc_with_opts(
                server,
                stream_settings,
                resolver,
                proxy_dialer,
                proxy_depth,
            )
            .await
        }
        "xhttp" | "splithttp" => {
            xhttp::connect_xhttp_with_opts(
                server,
                stream_settings,
                resolver,
                proxy_dialer,
                xmux_pool,
                proxy_depth,
            )
            .await
        }
        other => Err(ScError::Config(format!(
            "unsupported transport network: '{other}'"
        ))),
    }
}

/// Resolve all candidate `SocketAddr`s for a QUIC endpoint, interleaved per RFC 8305 (IPv6 / IPv4).
pub async fn resolve_quinn_candidates(
    server: &TargetAddr,
    resolver: &Arc<dyn DnsResolver>,
) -> Result<Vec<SocketAddr>> {
    let host = server.host_str();
    let ips = resolver.resolve(&host).await?;
    let interleaved = tcp::interleave_happy_eyeballs(&ips);
    if interleaved.is_empty() {
        return Err(ScError::Dns(format!("no addresses resolved for {host}")));
    }
    let port = server.port();
    Ok(interleaved
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

/// Clear `IPPROTO_IP` / `IP_PKTINFO` on dual-stack IPv6 UDP sockets on Linux and Android
/// before handing the socket to `quinn` (`quinn-udp`).
///
/// On Linux/Android dual-stack (`AF_INET6` with `IPV6_V6ONLY = 0`) sockets, if `IP_PKTINFO`
/// is enabled alongside `IPV6_RECVPKTINFO` + `IPV6_RECVTCLASS` + `IP_RECVTOS`, an incoming
/// IPv4-mapped packet causes the kernel to emit both `in_pktinfo` and `in6_pktinfo` control
/// messages simultaneously, overflowing `quinn-udp`'s fixed `cmsg` buffer (`MSG_CTRUNC` /
/// `ENETUNREACH` on reply). `IPV6_RECVPKTINFO` alone already delivers `::ffff:a.b.c.d` for
/// IPv4-mapped traffic on dual-stack sockets.
pub fn disable_dualstack_ipv4_pktinfo(sock: &std::net::UdpSocket) -> io::Result<()> {
    let is_ipv6 = sock.local_addr()?.is_ipv6();
    if !is_ipv6 {
        return Ok(());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        clear_ipv4_pktinfo_fd(sock.as_raw_fd())?;
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn clear_ipv4_pktinfo_fd(fd: std::os::fd::RawFd) -> io::Result<()> {
    let off: libc::c_int = 0;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_PKTINFO,
            (&raw const off).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        // Pure `IPV6_V6ONLY = 1` sockets on Linux return `ENOPROTOOPT` for `SOL_IP` options
        // and cannot emit IPv4 `IP_PKTINFO` control messages anyway.
        if err.raw_os_error() != Some(libc::ENOPROTOOPT) {
            return Err(err);
        }
    }
    Ok(())
}

/// Harden a `std::net::UdpSocket` with [`disable_dualstack_ipv4_pktinfo`] and wrap it into
/// a `quinn::AsyncUdpSocket` on the active Tokio runtime.
pub fn wrap_quinn_std_udp_socket(
    std_sock: std::net::UdpSocket,
) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let v6_fd = {
        use std::os::fd::AsRawFd;
        std_sock.local_addr()?.is_ipv6().then(|| std_sock.as_raw_fd())
    };
    disable_dualstack_ipv4_pktinfo(&std_sock)?;
    let runtime = quinn::default_runtime()
        .ok_or_else(|| io::Error::other("no tokio runtime available for quinn"))?;
    let wrapped = runtime.wrap_udp_socket(std_sock)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(fd) = v6_fd {
        // Re-assert `IP_PKTINFO = 0` while `wrapped` keeps `fd` alive, in case runtime
        // socket initialization toggled `SOL_IP` options.
        clear_ipv4_pktinfo_fd(fd)?;
    }
    Ok(wrapped)
}

pub const H2_LOW_RAM_STREAM_WINDOW: u32 = 256 * 1024;
pub const H2_LOW_RAM_CONN_WINDOW: u32 = 1024 * 1024;
pub const H2_LOW_RAM_CONN_CREDIT_ON_RECV_LIMIT: u32 = 1024 * 1024;
pub const H2_TLS_RECORD_FRAME_SIZE: u32 = 16_384;
pub const H2_LOW_RAM_MAX_SEND_BUF: usize = 64 * 1024;
pub const H2_RECV_ARENA_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Configure low-RAM, 16 KiB TLS-record-aligned, anti-head-of-line-stall defaults on an
/// `h2::client::Builder` for mobile PacketTunnel memory budgets.
pub fn configure_low_ram_h2_client(
    builder: &mut h2::client::Builder,
) -> &mut h2::client::Builder {
    builder
        .initial_window_size(H2_LOW_RAM_STREAM_WINDOW)
        .initial_connection_window_size(H2_LOW_RAM_CONN_WINDOW)
        .connection_window_on_receive_up_to(H2_LOW_RAM_CONN_CREDIT_ON_RECV_LIMIT)
        .max_frame_size(H2_TLS_RECORD_FRAME_SIZE)
        .max_send_buffer_size(H2_LOW_RAM_MAX_SEND_BUF)
        .receive_buffer_idle_timeout(Some(H2_RECV_ARENA_IDLE_TIMEOUT))
        .enable_push(false)
}

/// Bind an abstract `quinn::AsyncUdpSocket` for a specific resolved `remote` `SocketAddr`,
/// applying `sockopt.interface`, `disable_dualstack_ipv4_pktinfo`, and `finalmask.udp`
/// (`udphop` outer + `salamander` inner).
pub fn bind_masked_quinn_socket_for_remote(
    remote: SocketAddr,
    stream_settings: Option<&StreamSettings>,
) -> Result<Arc<dyn quinn::AsyncUdpSocket>> {
    let bind_addr = if remote.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };

    let std_sock = std::net::UdpSocket::bind(bind_addr).map_err(ScError::Io)?;
    std_sock.set_nonblocking(true).map_err(ScError::Io)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        sc_types::protect_socket_for_target(std_sock.as_raw_fd(), Some(remote.ip()))
            .map_err(ScError::Io)?;
    }

    if let Some(iface) = stream_settings
        .and_then(|s| s.sockopt.as_ref())
        .and_then(|so| so.interface.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        bind_udp_to_interface(&std_sock, remote.is_ipv6(), iface)?;
    }

    let sock = wrap_quinn_std_udp_socket(std_sock).map_err(ScError::Io)?;
    finalmask::wrap_udp_finalmask_socket(sock, remote, stream_settings)
}

/// Returns any non-empty `sockopt.dialerProxy` tag configured on `stream_settings`.
pub fn configured_dialer_proxy_tag(stream_settings: Option<&StreamSettings>) -> Option<&str> {
    stream_settings
        .and_then(|s| s.sockopt.as_ref())
        .and_then(|so| so.dialer_proxy.as_deref())
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

struct ProxiedUdpRxQueue {
    packets: VecDeque<Vec<u8>>,
    closed: bool,
    recv_waker: Option<Waker>,
}

struct ProxiedQuinnUdpSocket {
    local_addr: SocketAddr,
    canonical_remote: SocketAddr,
    original_target: TargetAddr,
    tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
    rx_queue: Arc<Mutex<ProxiedUdpRxQueue>>,
    pump_task: JoinHandle<()>,
}

impl fmt::Debug for ProxiedQuinnUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxiedQuinnUdpSocket")
            .field("local_addr", &self.local_addr)
            .field("canonical_remote", &self.canonical_remote)
            .finish()
    }
}

impl Drop for ProxiedQuinnUdpSocket {
    fn drop(&mut self) {
        self.pump_task.abort();
    }
}

#[derive(Debug)]
struct ProxiedUdpPoller;

impl UdpPoller for ProxiedUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl ProxiedQuinnUdpSocket {
    fn new(
        dgram: BoxDatagram,
        original_target: TargetAddr,
        canonical_remote: SocketAddr,
    ) -> Arc<Self> {
        let local_addr = if canonical_remote.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        };
        let (tx, mut tx_rx) = mpsc::channel::<(Vec<u8>, TargetAddr)>(128);
        let rx_queue = Arc::new(Mutex::new(ProxiedUdpRxQueue {
            packets: VecDeque::with_capacity(32),
            closed: false,
            recv_waker: None,
        }));
        let rx_queue_bg = Arc::clone(&rx_queue);

        let pump_task = tokio::spawn(async move {
            let dgram = Arc::new(dgram);
            let dgram_tx = Arc::clone(&dgram);
            let send_fut = async move {
                while let Some((pkt, dst)) = tx_rx.recv().await {
                    if dgram_tx.send_to(&pkt, &dst).await.is_err() {
                        break;
                    }
                }
            };
            let recv_fut = async move {
                let mut buf = vec![0u8; 8192];
                loop {
                    match dgram.recv_from(&mut buf).await {
                        Ok((n, _)) if n > 0 => {
                            let waker = {
                                let mut g = rx_queue_bg.lock();
                                if g.packets.len() < 128 {
                                    g.packets.push_back(buf[..n].to_vec());
                                }
                                g.recv_waker.take()
                            };
                            if let Some(w) = waker {
                                w.wake();
                            }
                        }
                        Ok(_) => continue,
                        Err(_) => {
                            let waker = {
                                let mut g = rx_queue_bg.lock();
                                g.closed = true;
                                g.recv_waker.take()
                            };
                            if let Some(w) = waker {
                                w.wake();
                            }
                            break;
                        }
                    }
                }
            };
            tokio::select! {
                () = send_fut => {}
                () = recv_fut => {}
            }
        });

        Arc::new(Self {
            local_addr,
            canonical_remote,
            original_target,
            tx,
            rx_queue,
            pump_task,
        })
    }

    fn map_destination(&self, dest: SocketAddr) -> TargetAddr {
        if dest == self.canonical_remote {
            self.original_target.clone()
        } else if let TargetAddr::Domain(ref host, _) = self.original_target
            && dest.ip() == self.canonical_remote.ip()
        {
            TargetAddr::Domain(host.clone(), dest.port())
        } else {
            TargetAddr::Ip(dest)
        }
    }
}

impl AsyncUdpSocket for ProxiedQuinnUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ProxiedUdpPoller)
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let dst = self.map_destination(transmit.destination);
        if let Some(seg) = transmit.segment_size
            && seg > 0
            && transmit.contents.len() > seg
        {
            for chunk in transmit.contents.chunks(seg) {
                let _ = self.tx.try_send((chunk.to_vec(), dst.clone()));
            }
        } else {
            let _ = self.tx.try_send((transmit.contents.to_vec(), dst));
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut g = self.rx_queue.lock();
        let mut count = 0usize;
        while count < bufs.len() && count < meta.len() {
            let Some(pkt) = g.packets.pop_front() else {
                break;
            };
            let copy_len = pkt.len().min(bufs[count].len());
            bufs[count][..copy_len].copy_from_slice(&pkt[..copy_len]);
            meta[count] = RecvMeta {
                addr: self.canonical_remote,
                len: copy_len,
                stride: copy_len,
                ecn: None,
                dst_ip: Some(self.local_addr.ip()),
            };
            count += 1;
        }
        if count > 0 {
            Poll::Ready(Ok(count))
        } else if g.closed {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "proxied QUIC datagram tunnel closed",
            )))
        } else {
            g.recv_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }
}

/// Bind a proxied `quinn::AsyncUdpSocket` over `sockopt.dialerProxy` without ever opening a direct OS UDP socket.
pub async fn bind_proxied_quinn_socket(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    proxy_dialer: Option<&Arc<dyn ProxyDialer>>,
    proxy_depth: u8,
) -> Result<(Arc<dyn quinn::AsyncUdpSocket>, SocketAddr)> {
    let tag = configured_dialer_proxy_tag(stream_settings).ok_or_else(|| {
        ScError::Config("bind_proxied_quinn_socket called without sockopt.dialerProxy".into())
    })?;
    if proxy_depth >= MAX_DIALER_PROXY_DEPTH {
        return Err(ScError::Config(format!(
            "sockopt.dialerProxy depth limit ({MAX_DIALER_PROXY_DEPTH}) exceeded at tag '{tag}'"
        )));
    }
    let dialer = proxy_dialer.ok_or_else(|| {
        ScError::Config(format!(
            "sockopt.dialerProxy '{tag}' requested for QUIC/UDP, but no ProxyDialer is configured"
        ))
    })?;
    let dgram = dialer
        .dial_proxy_datagram(tag, server, proxy_depth + 1)
        .await?;
    let canonical_remote = match server.ip() {
        Some(ip) => SocketAddr::new(ip, server.port()),
        None => SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), server.port()),
    };
    let base: Arc<dyn AsyncUdpSocket> =
        ProxiedQuinnUdpSocket::new(dgram, server.clone(), canonical_remote);
    let masked =
        finalmask::wrap_udp_finalmask_socket_with_mode(base, canonical_remote, stream_settings, true)?;
    Ok((masked, canonical_remote))
}

/// Bind an abstract `quinn::AsyncUdpSocket` to a remote server applying `finalmask.udp`
/// (`udphop` outer + `salamander` inner, plus `hysteria_settings.udphop` fallback) if configured,
/// or tunneling via `sockopt.dialerProxy` (fail-closed) when `dialerProxy` is present.
pub async fn bind_masked_quinn_socket_with_opts(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
    proxy_dialer: Option<&Arc<dyn ProxyDialer>>,
    proxy_depth: u8,
) -> Result<(Arc<dyn quinn::AsyncUdpSocket>, SocketAddr)> {
    if configured_dialer_proxy_tag(stream_settings).is_some() {
        return bind_proxied_quinn_socket(server, stream_settings, proxy_dialer, proxy_depth).await;
    }
    let candidates = resolve_quinn_candidates(server, resolver).await?;
    let remote = candidates[0];
    let masked = bind_masked_quinn_socket_for_remote(remote, stream_settings)?;
    Ok((masked, remote))
}

/// Bind an abstract `quinn::AsyncUdpSocket` to a remote server applying `finalmask.udp`
/// (`udphop` outer + `salamander` inner, plus `hysteria_settings.udphop` fallback) if configured.
/// Also returns resolved initial remote `SocketAddr`.
pub async fn bind_masked_quinn_socket(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
) -> Result<(Arc<dyn quinn::AsyncUdpSocket>, SocketAddr)> {
    bind_masked_quinn_socket_with_opts(server, stream_settings, resolver, None, 0).await
}

/// Internal helper dialing TCP + `finalmask.tcp` + optional TLS / REALITY security layer.
#[allow(dead_code)]
pub(crate) async fn connect_secured_tcp(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
    default_alpn: Option<&[&str]>,
    allow_vision_splice: bool,
) -> Result<BoxStream> {
    connect_secured_tcp_with_opts(
        server,
        stream_settings,
        resolver,
        None,
        0,
        default_alpn,
        allow_vision_splice,
    )
    .await
}

pub(crate) async fn connect_secured_tcp_with_opts(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
    proxy_dialer: Option<&Arc<dyn ProxyDialer>>,
    proxy_depth: u8,
    default_alpn: Option<&[&str]>,
    allow_vision_splice: bool,
) -> Result<BoxStream> {
    let dialer_tag = stream_settings
        .and_then(|s| s.sockopt.as_ref())
        .and_then(|so| so.dialer_proxy.as_deref())
        .map(str::trim)
        .filter(|t| !t.is_empty());

    let (mut stream, local_addr, remote_addr) = if let Some(tag) = dialer_tag {
        if proxy_depth >= MAX_DIALER_PROXY_DEPTH {
            return Err(ScError::Config(format!(
                "sockopt.dialerProxy depth limit ({MAX_DIALER_PROXY_DEPTH}) exceeded at tag '{tag}'"
            )));
        }
        let dialer = proxy_dialer.ok_or_else(|| {
            ScError::Config(format!(
                "sockopt.dialerProxy '{tag}' requested, but no ProxyDialer is configured"
            ))
        })?;
        let proxied = dialer
            .dial_proxy_stream(tag, server, proxy_depth + 1)
            .await?;
        let remote_ip = server.ip().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let local_unspec = match remote_ip {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        (
            proxied,
            SocketAddr::new(local_unspec, 0),
            SocketAddr::new(remote_ip, server.port()),
        )
    } else {
        let (tcp_stream, local_addr, remote_addr) =
            tcp::connect_tcp_for_stream(server, stream_settings, resolver).await?;
        (box_io_stream(tcp_stream), local_addr, remote_addr)
    };

    if let Some(tcp_masks) = stream_settings
        .and_then(|s| s.finalmask.as_ref())
        .map(|fm| fm.tcp.as_slice())
        .filter(|m| !m.is_empty())
    {
        stream = finalmask::wrap_tcp_finalmask(stream, local_addr, remote_addr, tcp_masks)?;
    }

    let security = stream_settings
        .and_then(|s| s.security.as_deref())
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase();

    match security.as_str() {
        "" | "none" => Ok(stream),
        "tls" => {
            tls::connect_tls(
                stream,
                server,
                stream_settings.and_then(|s| s.tls_settings.as_ref()),
                default_alpn,
                allow_vision_splice,
            )
            .await
        }
        "reality" => {
            reality::connect_reality(
                stream,
                server,
                stream_settings.and_then(|s| s.reality_settings.as_ref()),
                default_alpn,
                allow_vision_splice,
            )
            .await
        }
        other => Err(ScError::Config(format!(
            "unsupported stream security: '{other}'"
        ))),
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(crate) fn bind_udp_to_interface(
    sock: &std::net::UdpSocket,
    is_v6: bool,
    iface_name: &str,
) -> Result<()> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;

    let c_name = CString::new(iface_name)
        .map_err(|_| ScError::Config(format!("invalid interface name: {iface_name}")))?;
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if idx == 0 {
        return Err(ScError::Io(std::io::Error::last_os_error()));
    }
    let rc = unsafe {
        if is_v6 {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_BOUND_IF,
                (&raw const idx).cast(),
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            )
        } else {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_BOUND_IF,
                (&raw const idx).cast(),
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            )
        }
    };
    if rc != 0 {
        return Err(ScError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
pub(crate) fn bind_udp_to_interface(
    _sock: &std::net::UdpSocket,
    _is_v6: bool,
    _iface_name: &str,
) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn try_bind_dualstack_ipv6_udp() -> io::Result<std::net::UdpSocket> {
        #[cfg(unix)]
        {
            use std::os::fd::{FromRawFd, RawFd};

            let fd: RawFd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let v6only_off: libc::c_int = 0;
            let _ = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_V6ONLY,
                    (&raw const v6only_off).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            let mut sin6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            #[cfg(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            ))]
            {
                sin6.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
            }
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = 0;
            let rc = unsafe {
                libc::bind(
                    fd,
                    (&raw const sin6).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                unsafe {
                    libc::close(fd);
                }
                return Err(err);
            }
            Ok(unsafe { std::net::UdpSocket::from_raw_fd(fd) })
        }
        #[cfg(not(unix))]
        {
            std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
        }
    }

    #[tokio::test]
    async fn test_disable_dualstack_ipv4_pktinfo_on_ipv6_dualstack_and_ipv4_sockets() {
        if let Ok(v4_sock) =
            std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        {
            disable_dualstack_ipv4_pktinfo(&v4_sock)
                .expect("disable_dualstack_ipv4_pktinfo must succeed as no-op on IPv4 socket");
        }

        if let Ok(v6_dual) = try_bind_dualstack_ipv6_udp() {
            assert!(v6_dual.local_addr().unwrap().is_ipv6());

            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                use std::os::fd::AsRawFd;
                let on: libc::c_int = 1;
                let _ = unsafe {
                    libc::setsockopt(
                        v6_dual.as_raw_fd(),
                        libc::IPPROTO_IP,
                        libc::IP_PKTINFO,
                        (&raw const on).cast::<libc::c_void>(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
            }

            disable_dualstack_ipv4_pktinfo(&v6_dual)
                .expect("disable_dualstack_ipv4_pktinfo must run cleanly on IPv6 dual-stack UDP socket");

            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                use std::os::fd::AsRawFd;
                let mut val: libc::c_int = -1;
                let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                let rc = unsafe {
                    libc::getsockopt(
                        v6_dual.as_raw_fd(),
                        libc::IPPROTO_IP,
                        libc::IP_PKTINFO,
                        (&raw mut val).cast::<libc::c_void>(),
                        &raw mut len,
                    )
                };
                if rc == 0 {
                    assert_eq!(val, 0, "IP_PKTINFO must be cleared on dual-stack IPv6 socket");
                }
            }

            v6_dual.set_nonblocking(true).unwrap();
            let quinn_sock = wrap_quinn_std_udp_socket(v6_dual)
                .expect("wrap_quinn_std_udp_socket must succeed on dual-stack IPv6 socket");
            assert!(quinn_sock.local_addr().unwrap().is_ipv6());

            let remote_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);
            let masked = bind_masked_quinn_socket_for_remote(remote_v6, None)
                .expect("bind_masked_quinn_socket_for_remote must succeed for IPv6 remote");
            assert!(masked.local_addr().unwrap().is_ipv6());
        }
    }
}

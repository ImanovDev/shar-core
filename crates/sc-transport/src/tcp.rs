use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use futures::stream::FuturesUnordered;
use sc_types::config::{SockoptConfig, StreamSettings};
use sc_types::{BoxStream, DnsResolver, ScError, Result, TargetAddr, box_io_stream};
use tokio::net::{TcpSocket, TcpStream};

const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
const TOTAL_TCP_DIAL_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_HAPPY_EYEBALLS_CANDIDATES: usize = 8;

/// Interleave IPv6 and IPv4 addresses per RFC 8305 §4, starting with the address family of `ips[0]`
/// (so DNS `queryStrategy` preference is respected while guaranteeing the 2nd candidate uses the
/// alternate address family when both IPv6 and IPv4 are present).
pub fn interleave_happy_eyeballs(ips: &[IpAddr]) -> Vec<IpAddr> {
    if ips.is_empty() {
        return Vec::new();
    }
    let mut v6 = VecDeque::new();
    let mut v4 = VecDeque::new();
    let mut seen: Vec<IpAddr> = Vec::with_capacity(ips.len());

    for &ip in ips {
        if seen.contains(&ip) {
            continue;
        }
        seen.push(ip);
        match ip {
            IpAddr::V6(_) => v6.push_back(ip),
            IpAddr::V4(_) => v4.push_back(ip),
        }
    }

    if v6.is_empty() {
        return v4.into_iter().take(MAX_HAPPY_EYEBALLS_CANDIDATES).collect();
    }
    if v4.is_empty() {
        return v6.into_iter().take(MAX_HAPPY_EYEBALLS_CANDIDATES).collect();
    }

    let mut next_v6 = ips[0].is_ipv6();
    let mut out = Vec::with_capacity(seen.len().min(MAX_HAPPY_EYEBALLS_CANDIDATES));
    while out.len() < MAX_HAPPY_EYEBALLS_CANDIDATES && (!v6.is_empty() || !v4.is_empty()) {
        if next_v6 {
            if let Some(ip) = v6.pop_front() {
                out.push(ip);
            } else if let Some(ip) = v4.pop_front() {
                out.push(ip);
            }
        } else if let Some(ip) = v4.pop_front() {
            out.push(ip);
        } else if let Some(ip) = v6.pop_front() {
            out.push(ip);
        }
        next_v6 = !next_v6;
    }
    out
}

/// Returns `true` if `stream_settings.finalmask.tcp` contains a `fragment` mask.
pub fn has_tcp_fragment_mask(stream_settings: Option<&StreamSettings>) -> bool {
    stream_settings
        .and_then(|s| s.finalmask.as_ref())
        .is_some_and(|fm| {
            fm.tcp
                .iter()
                .any(|m| m.mask_type.trim().eq_ignore_ascii_case("fragment"))
        })
}

/// Computes effective `TCP_NODELAY`: forced `true` whenever TCP `fragment` finalmask is active
/// (so Nagle's algorithm can never coalesce ClientHello fragments), otherwise `sockopt.tcp_no_delay` (default `true`).
pub fn effective_tcp_nodelay(sockopt: Option<&SockoptConfig>, has_tcp_fragment: bool) -> bool {
    if has_tcp_fragment {
        true
    } else {
        sockopt.and_then(|s| s.tcp_no_delay).unwrap_or(true)
    }
}

/// Resolve `server` via `resolver` and dial using RFC 8305 Happy Eyeballs, forcing `TCP_NODELAY`
/// if `stream_settings` enables TCP `fragment` finalmask.
pub async fn connect_tcp_for_stream(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
) -> Result<(TcpStream, SocketAddr, SocketAddr)> {
    let sockopt = stream_settings.and_then(|s| s.sockopt.as_ref());
    let force_nodelay = has_tcp_fragment_mask(stream_settings);
    connect_tcp_internal(server, sockopt, force_nodelay, resolver).await
}

/// Resolve `server` via `resolver`, race IPv6/IPv4 candidates via RFC 8305 Happy Eyeballs
/// (250ms connection attempt delay, 8s per-attempt timeout, 12s overall cap), configure `TCP_NODELAY`,
/// and return `(TcpStream, local_addr, remote_addr)`.
pub async fn connect_tcp_with_addrs(
    server: &TargetAddr,
    sockopt: Option<&SockoptConfig>,
    resolver: &Arc<dyn DnsResolver>,
) -> Result<(TcpStream, SocketAddr, SocketAddr)> {
    connect_tcp_internal(server, sockopt, false, resolver).await
}

async fn connect_tcp_internal(
    server: &TargetAddr,
    sockopt: Option<&SockoptConfig>,
    force_nodelay: bool,
    resolver: &Arc<dyn DnsResolver>,
) -> Result<(TcpStream, SocketAddr, SocketAddr)> {
    let host = server.host_str();
    let ips = resolver.resolve(&host).await?;
    let candidates = interleave_happy_eyeballs(&ips);
    if candidates.is_empty() {
        return Err(ScError::Dns(format!("no addresses resolved for {host}")));
    }

    let nodelay = effective_tcp_nodelay(sockopt, force_nodelay);
    let iface = sockopt
        .and_then(|s| s.interface.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let port = server.port();

    if candidates.len() == 1 {
        let remote_addr = SocketAddr::new(candidates[0], port);
        let stream = connect_single_addr(remote_addr, nodelay, iface.as_deref()).await?;
        let local_addr = extract_local_addr(&stream, remote_addr.ip());
        return Ok((stream, local_addr, remote_addr));
    }

    tokio::time::timeout(
        TOTAL_TCP_DIAL_TIMEOUT,
        race_happy_eyeballs(&candidates, port, nodelay, iface.as_deref()),
    )
    .await
    .map_err(|_| ScError::Timeout)?
}

async fn dial_candidate(
    remote: SocketAddr,
    nodelay: bool,
    iface: Option<&str>,
) -> Result<(TcpStream, SocketAddr)> {
    let s = connect_single_addr(remote, nodelay, iface).await?;
    Ok((s, remote))
}

async fn race_happy_eyeballs(
    candidates: &[IpAddr],
    port: u16,
    nodelay: bool,
    iface: Option<&str>,
) -> Result<(TcpStream, SocketAddr, SocketAddr)> {
    let mut in_flight = FuturesUnordered::new();
    let mut next_idx = 0usize;

    let first_remote = SocketAddr::new(candidates[0], port);
    in_flight.push(dial_candidate(first_remote, nodelay, iface));
    next_idx += 1;

    let stagger = tokio::time::sleep(HAPPY_EYEBALLS_DELAY);
    tokio::pin!(stagger);

    loop {
        tokio::select! {
            biased;
            Some(res) = in_flight.next(), if !in_flight.is_empty() => {
                match res {
                    Ok((stream, remote_addr)) => {
                        let local_addr = extract_local_addr(&stream, remote_addr.ip());
                        return Ok((stream, local_addr, remote_addr));
                    }
                    Err(e) => {
                        if next_idx < candidates.len() {
                            let remote = SocketAddr::new(candidates[next_idx], port);
                            next_idx += 1;
                            in_flight.push(dial_candidate(remote, nodelay, iface));
                            stagger
                                .as_mut()
                                .reset(tokio::time::Instant::now() + HAPPY_EYEBALLS_DELAY);
                        } else if in_flight.is_empty() {
                            return Err(e);
                        }
                    }
                }
            }
            () = &mut stagger, if next_idx < candidates.len() => {
                let remote = SocketAddr::new(candidates[next_idx], port);
                next_idx += 1;
                in_flight.push(dial_candidate(remote, nodelay, iface));
                if next_idx < candidates.len() {
                    stagger
                        .as_mut()
                        .reset(tokio::time::Instant::now() + HAPPY_EYEBALLS_DELAY);
                }
            }
        }
    }
}

fn extract_local_addr(stream: &TcpStream, remote_ip: IpAddr) -> SocketAddr {
    stream.local_addr().unwrap_or_else(|_| {
        let unspec = match remote_ip {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        SocketAddr::new(unspec, 0)
    })
}

/// Connect raw TCP and wrap into `BoxStream`.
pub async fn connect_tcp(
    server: &TargetAddr,
    sockopt: Option<&SockoptConfig>,
    resolver: &Arc<dyn DnsResolver>,
) -> Result<BoxStream> {
    let (stream, _, _) = connect_tcp_with_addrs(server, sockopt, resolver).await?;
    Ok(box_io_stream(stream))
}

async fn connect_single_addr(
    remote: SocketAddr,
    nodelay: bool,
    iface: Option<&str>,
) -> Result<TcpStream> {
    let socket = match remote {
        SocketAddr::V4(_) => TcpSocket::new_v4().map_err(ScError::Io)?,
        SocketAddr::V6(_) => TcpSocket::new_v6().map_err(ScError::Io)?,
    };

    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        sc_types::protect_socket_for_target(socket.as_raw_fd(), Some(remote.ip()))
            .map_err(ScError::Io)?;
    }

    if let Some(iface_name) = iface {
        bind_socket_to_interface(&socket, remote.is_ipv6(), iface_name)?;
    }

    let stream = tokio::time::timeout(TCP_CONNECT_TIMEOUT, socket.connect(remote))
        .await
        .map_err(|_| ScError::Timeout)?
        .map_err(ScError::Io)?;

    let _ = stream.set_nodelay(nodelay);
    Ok(stream)
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn bind_socket_to_interface(socket: &TcpSocket, is_v6: bool, iface_name: &str) -> Result<()> {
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
                socket.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_BOUND_IF,
                (&raw const idx).cast(),
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            )
        } else {
            libc::setsockopt(
                socket.as_raw_fd(),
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
fn bind_socket_to_interface(_socket: &TcpSocket, _is_v6: bool, _iface_name: &str) -> Result<()> {
    Ok(())
}

/// Bind a nonblocking `tokio::net::UdpSocket` on `bind_addr`, applying `IP_BOUND_IF` / `IPV6_BOUND_IF`
/// when `sockopt.interface` is configured on Apple platforms.
pub fn bind_udp_socket_with_sockopt(
    bind_addr: SocketAddr,
    sockopt: Option<&SockoptConfig>,
) -> Result<tokio::net::UdpSocket> {
    let std_sock = std::net::UdpSocket::bind(bind_addr).map_err(ScError::Io)?;
    std_sock.set_nonblocking(true).map_err(ScError::Io)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        sc_types::protect_socket_fd(std_sock.as_raw_fd()).map_err(ScError::Io)?;
    }
    if let Some(iface) = sockopt
        .and_then(|so| so.interface.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            use std::ffi::CString;
            use std::os::fd::AsRawFd;
            let c_name = CString::new(iface)
                .map_err(|_| ScError::Config(format!("invalid interface name: {iface}")))?;
            let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
            if idx == 0 {
                return Err(ScError::Io(std::io::Error::last_os_error()));
            }
            let rc = unsafe {
                if bind_addr.is_ipv6() {
                    libc::setsockopt(
                        std_sock.as_raw_fd(),
                        libc::IPPROTO_IPV6,
                        libc::IPV6_BOUND_IF,
                        (&raw const idx).cast(),
                        std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                    )
                } else {
                    libc::setsockopt(
                        std_sock.as_raw_fd(),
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
        }
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        let _ = iface;
    }
    tokio::net::UdpSocket::from_std(std_sock).map_err(ScError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sc_types::HostOverride;
    use sc_types::config::{FinalMaskConfig, MaskEntry};
    use serde_json::json;
    use tokio::net::TcpListener;

    struct StaticResolver(Vec<IpAddr>);

    #[async_trait::async_trait]
    impl DnsResolver for StaticResolver {
        async fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>> {
            Ok(self.0.clone())
        }

        fn lookup_host_override(&self, _domain: &str) -> Option<HostOverride> {
            None
        }
    }

    #[test]
    fn test_interleave_happy_eyeballs_rfc8305() {
        let v6_a: IpAddr = "2001:db8::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8::2".parse().unwrap();
        let v4_a: IpAddr = "198.51.100.1".parse().unwrap();
        let v4_b: IpAddr = "198.51.100.2".parse().unwrap();

        // Starts with IPv6 -> alternates v6, v4, v6, v4 and deduplicates
        let mixed_v6_first = interleave_happy_eyeballs(&[v6_a, v6_a, v6_b, v4_a, v4_b]);
        assert_eq!(mixed_v6_first, vec![v6_a, v4_a, v6_b, v4_b]);

        // Starts with IPv4 (e.g. PreferIPv4) -> alternates v4, v6, v4
        let mixed_v4_first = interleave_happy_eyeballs(&[v4_a, v4_b, v6_a]);
        assert_eq!(mixed_v4_first, vec![v4_a, v6_a, v4_b]);
    }

    #[tokio::test]
    async fn test_fragment_finalmask_forces_tcp_nodelay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            for _ in 0..2 {
                let _ = listener.accept().await;
            }
        });

        let resolver: Arc<dyn DnsResolver> =
            Arc::new(StaticResolver(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
        let server = TargetAddr::Domain("nodelay.test".into(), port);

        // 1) Without `fragment`, explicit `tcp_no_delay = Some(false)` disables `TCP_NODELAY`.
        let ss_no_frag = StreamSettings {
            sockopt: Some(SockoptConfig {
                tcp_no_delay: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (s1, _, _) = connect_tcp_for_stream(&server, Some(&ss_no_frag), &resolver)
            .await
            .unwrap();
        assert!(!s1.nodelay().unwrap());

        // 2) With `finalmask.tcp` containing `fragment`, `TCP_NODELAY` MUST be forced `true`!
        let ss_with_frag = StreamSettings {
            sockopt: Some(SockoptConfig {
                tcp_no_delay: Some(false),
                ..Default::default()
            }),
            finalmask: Some(FinalMaskConfig {
                tcp: vec![MaskEntry {
                    mask_type: "fragment".into(),
                    settings: json!({ "packets": "tlshello", "length": "10-20" }),
                }],
                udp: vec![],
                ..Default::default()
            }),
            ..Default::default()
        };
        let (s2, _, _) = connect_tcp_for_stream(&server, Some(&ss_with_frag), &resolver)
            .await
            .unwrap();
        assert!(s2.nodelay().unwrap());

        accept_task.abort();
    }
}

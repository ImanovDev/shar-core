use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sc_router::dns::{QTYPE_A, RouterDnsResolver, build_dns_query};
use sc_router::router::RouterEngine;
use sc_tun::socks::{encode_socks5_udp_packet, parse_socks5_udp_packet, run_socks5_udp_relay_loop};
use sc_tun::start_inbound;
use sc_tun::utun::{
    DARWIN_UTUN_AF_INET, DARWIN_UTUN_AF_INET6, MAX_TCP_SESSIONS, build_udp_ip_packet,
    internet_checksum, parse_udp_ip_packet, prepend_darwin_utun_header, verify_ipv4_udp_checksums,
};
use sc_types::config::{
    DnsConfig, EngineConfig, InboundConfig, OutboundConfig, RoutingConfig, RoutingRule,
    SniffingConfig,
};
use sc_types::stats::OutboundTelemetry;
use sc_types::{
    BoxDatagram, BoxStream, ScError, OutboundDatagram, OutboundHandler, Result, TargetAddr,
    box_io_stream,
};
use serde_json::json;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn spawn_tcp_http_pong_server(body_reply: &'static [u8]) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n > 0 {
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                        body_reply.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(body_reply).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    addr
}

/// Outbound handler connecting real loopback TCP streams and echoing UDP datagrams cleanly
/// (works both outside and inside macOS Seatbelt sandboxes!).
struct LoopbackAndEchoOutbound {
    telemetry: Arc<OutboundTelemetry>,
}

struct InMemoryEchoDatagram {
    rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
    tx: tokio::sync::mpsc::Sender<(Vec<u8>, TargetAddr)>,
}

#[async_trait]
impl OutboundDatagram for InMemoryEchoDatagram {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        self.tx
            .send((payload.to_vec(), target.clone()))
            .await
            .map_err(|_| ScError::Other("echo closed".into()))
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut guard = self.rx.lock().await;
        let (pkt, target) = guard
            .recv()
            .await
            .ok_or_else(|| ScError::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "closed")))?;
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        Ok((n, target))
    }
}

#[async_trait]
impl OutboundHandler for LoopbackAndEchoOutbound {
    fn tag(&self) -> &str {
        "direct"
    }

    fn protocol_name(&self) -> &str {
        "freedom"
    }

    fn telemetry(&self) -> &Arc<OutboundTelemetry> {
        &self.telemetry
    }

    async fn connect_stream(&self, target: &TargetAddr) -> Result<BoxStream> {
        let sa = match target {
            TargetAddr::Ip(sa) => *sa,
            TargetAddr::Domain(d, p) => tokio::net::lookup_host((d.as_str(), *p))
                .await
                .map_err(ScError::Io)?
                .next()
                .ok_or_else(|| ScError::Dns("no addr".into()))?,
        };
        let tcp = tokio::net::TcpStream::connect(sa)
            .await
            .map_err(ScError::Io)?;
        let _ = tcp.set_nodelay(true);
        Ok(self.telemetry.wrap_stream(box_io_stream(tcp)))
    }

    async fn connect_datagram(&self, _target: &TargetAddr) -> Result<BoxDatagram> {
        let (tx, rx) = tokio::sync::mpsc::channel(32);
        Ok(Box::new(InMemoryEchoDatagram {
            rx: tokio::sync::Mutex::new(rx),
            tx,
        }))
    }
}

fn build_test_router() -> (Arc<RouterEngine>, Arc<RouterDnsResolver>) {
    let dns_cfg = DnsConfig {
        hosts: HashMap::from([
            (
                "www.google.com".to_string(),
                json!("forcesafesearch.google.com"),
            ),
            (
                "forcesafesearch.google.com".to_string(),
                json!("216.239.38.120"),
            ),
        ]),
        servers: vec![],
        query_strategy: Some("UseIPv4".to_string()),
        tag: Some("dns-internal".to_string()),
    };
    let resolver = Arc::new(RouterDnsResolver::new(Some(&dns_cfg), None).unwrap());

    let engine_cfg = EngineConfig {
        inbounds: vec![
            InboundConfig {
                tag: Some("proxy-in".to_string()),
                protocol: "mixed".to_string(),
                sniffing: Some(SniffingConfig {
                    enabled: true,
                    dest_override: vec!["http".into(), "tls".into(), "quic".into()],
                    route_only: true,
                    ..Default::default()
                }),
                ..Default::default()
            },
            InboundConfig {
                tag: Some("tun-in".to_string()),
                protocol: "tun".to_string(),
                sniffing: Some(SniffingConfig {
                    enabled: true,
                    dest_override: vec!["http".into(), "tls".into(), "quic".into()],
                    route_only: true,
                    ..Default::default()
                }),
                ..Default::default()
            },
        ],
        outbounds: vec![
            OutboundConfig {
                tag: Some("direct".to_string()),
                protocol: "freedom".to_string(),
                ..Default::default()
            },
            OutboundConfig {
                tag: Some("filter-block".to_string()),
                protocol: "blackhole".to_string(),
                settings: json!({ "response": { "type": "http" } }),
                ..Default::default()
            },
        ],
        routing: Some(RoutingConfig {
            domain_strategy: Some("AsIs".to_string()),
            balancers: vec![],
            rules: vec![RoutingRule {
                rule_type: Some("field".to_string()),
                domain: vec!["domain:blocked-adult.test".to_string()],
                outbound_tag: Some("filter-block".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        }),
        ..Default::default()
    };

    let mut outbounds: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
    outbounds.insert(
        "direct".to_string(),
        Arc::new(LoopbackAndEchoOutbound {
            telemetry: Arc::new(OutboundTelemetry::new("direct", "freedom", true, false)),
        }),
    );

    let router = RouterEngine::new(&engine_cfg, outbounds, Arc::clone(&resolver), None)
        .expect("build test RouterEngine");
    (router, resolver)
}

// ============================================================================
// 1. SOCKS5 (`CONNECT` + Password Auth + `UDP ASSOCIATE`) & Mixed HTTP Proxy
// ============================================================================

#[tokio::test]
async fn test_socks5_tcp_password_auth_http_mixed_and_udp_associate() {
    let tcp_server_addr = spawn_tcp_http_pong_server(b"SOCKS-OK").await;
    let (router, resolver) = build_test_router();

    let inbound_cfg = InboundConfig {
        tag: Some("proxy-in".to_string()),
        protocol: "mixed".to_string(),
        listen: Some("127.0.0.1".to_string()),
        port: Some(0),
        settings: json!({
            "auth": "password",
            "accounts": [{ "user": "alice", "pass": "s3cr3t!" }],
            "udp": true
        }),
        sniffing: Some(SniffingConfig {
            enabled: true,
            dest_override: vec!["http".into(), "tls".into(), "quic".into()],
            route_only: true,
            ..Default::default()
        }),
    };

    let handle = start_inbound(&inbound_cfg, None, router.clone(), Some(resolver.clone()))
        .await
        .expect("start mixed inbound");
    let proxy_addr = handle.local_addr().expect("mixed inbound has local_addr");

    // A) Bad password must fail RFC 1929 auth (`[0x01, 0x01]`):
    {
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x02]);

        s.write_all(b"\x01\x05alice\x05wrong").await.unwrap();
        let mut auth_resp = [0u8; 2];
        s.read_exact(&mut auth_resp).await.unwrap();
        assert_eq!(auth_resp, [0x01, 0x01]);
    }

    // B) Valid password + SOCKS5 `CONNECT` (`0x01`) to TCP HTTP server:
    {
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x02]);

        s.write_all(b"\x01\x05alice\x07s3cr3t!").await.unwrap();
        let mut auth_resp = [0u8; 2];
        s.read_exact(&mut auth_resp).await.unwrap();
        assert_eq!(auth_resp, [0x01, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&tcp_server_addr.port().to_be_bytes());
        s.write_all(&req).await.unwrap();

        let mut conn_resp = [0u8; 10];
        s.read_exact(&mut conn_resp).await.unwrap();
        assert_eq!(&conn_resp[..2], &[0x05, 0x00]);

        s.write_all(b"GET /test HTTP/1.1\r\nHost: allowed.example.test\r\n\r\n")
            .await
            .unwrap();
        let mut http_resp = Vec::new();
        s.read_to_end(&mut http_resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&http_resp);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK"));
        assert!(resp_str.ends_with("SOCKS-OK"));
    }

    // C) Sniffed blocked domain over SOCKS5 IP literal -> `filter-block` returns HTTP 403!
    {
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).await.unwrap();
        s.write_all(b"\x01\x05alice\x07s3cr3t!").await.unwrap();
        let mut auth_resp = [0u8; 2];
        s.read_exact(&mut auth_resp).await.unwrap();

        let mut req = vec![0x05, 0x01, 0x00, 0x01, 203, 0, 113, 77];
        req.extend_from_slice(&80u16.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut conn_resp = [0u8; 10];
        s.read_exact(&mut conn_resp).await.unwrap();

        s.write_all(b"GET / HTTP/1.1\r\nHost: sub.blocked-adult.test\r\n\r\n")
            .await
            .unwrap();
        let mut http_resp = Vec::new();
        s.read_to_end(&mut http_resp).await.unwrap();
        assert!(http_resp.starts_with(b"HTTP/1.1 403 Forbidden"));
    }

    // D) SOCKS5 `UDP ASSOCIATE` (`0x03`) end-to-end:
    //    If AF_INET UDP bind is permitted outside sandbox, exercise full TCP+UDP socket path;
    //    also always exercise the exact `run_socks5_udp_relay_loop` over `UnixDatagram::pair()`!
    if let Ok(test_udp) = tokio::net::UdpSocket::bind("127.0.0.1:0").await {
        let mut ctrl = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut m = [0u8; 2];
        ctrl.read_exact(&mut m).await.unwrap();
        ctrl.write_all(b"\x01\x05alice\x07s3cr3t!").await.unwrap();
        let mut auth_resp = [0u8; 2];
        ctrl.read_exact(&mut auth_resp).await.unwrap();

        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut assoc_resp = [0u8; 10];
        ctrl.read_exact(&mut assoc_resp).await.unwrap();
        assert_eq!(&assoc_resp[..4], &[0x05, 0x00, 0x00, 0x01]);
        let relay_ip = Ipv4Addr::new(assoc_resp[4], assoc_resp[5], assoc_resp[6], assoc_resp[7]);
        let relay_port = u16::from_be_bytes([assoc_resp[8], assoc_resp[9]]);
        let relay_sa = SocketAddr::new(IpAddr::V4(relay_ip), relay_port);

        let echo_target: SocketAddr = "198.51.100.10:9999".parse().unwrap();
        let echo_pkt =
            encode_socks5_udp_packet(&TargetAddr::Ip(echo_target), b"socks5-udp-payload-test");
        test_udp.send_to(&echo_pkt, relay_sa).await.unwrap();
        let mut rx_buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), test_udp.recv_from(&mut rx_buf))
            .await
            .unwrap()
            .unwrap();
        let (_, from_target, echoed_payload) = parse_socks5_udp_packet(&rx_buf[..n]).unwrap();
        assert_eq!(from_target, TargetAddr::Ip(echo_target));
        assert_eq!(echoed_payload, b"socks5-udp-payload-test");
    }

    // Exercise full `run_socks5_udp_relay_loop` (echo datagram + port-53 DNS + TCP control EOF teardown):
    {
        let tcp_pair_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_pair_addr = tcp_pair_listener.local_addr().unwrap();
        let client_ctrl = tokio::net::TcpStream::connect(tcp_pair_addr).await.unwrap();
        let (server_ctrl, _) = tcp_pair_listener.accept().await.unwrap();

        let (client_dgram, server_dgram) = tokio::net::UnixDatagram::pair().unwrap();
        let (_sh_tx, sh_rx) = tokio::sync::watch::channel(false);
        let disp = router.clone();
        let dns_res = Some(resolver.clone());

        let relay_task = tokio::spawn(async move {
            run_socks5_udp_relay_loop(
                server_ctrl,
                Arc::new(server_dgram),
                None,
                None,
                Some("proxy-in".to_string()),
                None,
                disp,
                dns_res,
                sh_rx,
            )
            .await
        });

        let echo_target: SocketAddr = "198.51.100.20:4433".parse().unwrap();
        let echo_pkt =
            encode_socks5_udp_packet(&TargetAddr::Ip(echo_target), b"socks5-udp-echo-via-loop");
        client_dgram.send(&echo_pkt).await.unwrap();
        let mut rx_buf = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), client_dgram.recv(&mut rx_buf))
            .await
            .unwrap()
            .unwrap();
        let (_, from_target, echoed_payload) = parse_socks5_udp_packet(&rx_buf[..n]).unwrap();
        assert_eq!(from_target, TargetAddr::Ip(echo_target));
        assert_eq!(echoed_payload, b"socks5-udp-echo-via-loop");

        // Port-53 DNS wire query over SOCKS5 UDP relay -> SafeSearch 216.239.38.120!
        let dns_q = build_dns_query("www.google.com", QTYPE_A);
        let dns_pkt =
            encode_socks5_udp_packet(&TargetAddr::Ip("1.1.1.3:53".parse().unwrap()), &dns_q);
        client_dgram.send(&dns_pkt).await.unwrap();
        let dn = tokio::time::timeout(Duration::from_secs(2), client_dgram.recv(&mut rx_buf))
            .await
            .unwrap()
            .unwrap();
        let (_, _, dns_wire_resp) = parse_socks5_udp_packet(&rx_buf[..dn]).unwrap();
        assert_eq!(&dns_wire_resp[0..2], &dns_q[0..2]);
        assert!(dns_wire_resp.windows(4).any(|w| w == [216, 239, 38, 120]));

        // Dropping TCP control socket cleanly terminates the UDP relay loop!
        drop(client_ctrl);
        tokio::time::timeout(Duration::from_secs(2), relay_task)
            .await
            .expect("UDP relay exits when control TCP closes")
            .unwrap()
            .unwrap();
    }

    // E) HTTP Proxy `CONNECT` on the same `mixed` port (`Basic YWxpY2U6czNjcjN0IQ==` = "alice:s3cr3t!")
    {
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Basic YWxpY2U6czNjcjN0IQ==\r\n\r\n",
            tcp_server_addr.port(),
            tcp_server_addr.port()
        );
        s.write_all(connect_req.as_bytes()).await.unwrap();
        let mut established = [0u8; 64];
        let n = s.read(&mut established).await.unwrap();
        assert!(established[..n].starts_with(b"HTTP/1.1 200"));

        s.write_all(b"GET /http-connect HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).ends_with("SOCKS-OK"));
    }

    handle.shutdown().await;
    router.shutdown();
}

// ============================================================================
// 2. Darwin `utun` End-to-End Test via `libc::socketpair(AF_UNIX, SOCK_DGRAM)`
// ============================================================================

#[allow(clippy::chunks_exact_to_as_chunks)]
fn tcp_v4_checksum(src: Ipv4Addr, dst: Ipv4Addr, tcp_segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in src.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    for chunk in dst.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    sum += 6u32; // IPPROTO_TCP
    sum += tcp_segment.len() as u32;

    let mut chunks = tcp_segment.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let &[rem] = chunks.remainder() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[allow(clippy::too_many_arguments)]
fn build_darwin_utun_ipv4_tcp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_len = 20 + payload.len();
    let total_len = (20 + tcp_len) as u16;

    let mut ip_pkt = Vec::with_capacity(total_len as usize);
    // IPv4 Header (20B)
    ip_pkt.push(0x45);
    ip_pkt.push(0x00);
    ip_pkt.extend_from_slice(&total_len.to_be_bytes());
    ip_pkt.extend_from_slice(&0x1234u16.to_be_bytes());
    ip_pkt.extend_from_slice(&[0x40, 0x00]); // DF
    ip_pkt.push(64); // TTL
    ip_pkt.push(6); // Protocol = TCP
    ip_pkt.extend_from_slice(&[0x00, 0x00]);
    ip_pkt.extend_from_slice(&src_ip.octets());
    ip_pkt.extend_from_slice(&dst_ip.octets());
    let ip_csum = internet_checksum(&ip_pkt[..20]);
    ip_pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // TCP Header (20B)
    ip_pkt.extend_from_slice(&src_port.to_be_bytes());
    ip_pkt.extend_from_slice(&dst_port.to_be_bytes());
    ip_pkt.extend_from_slice(&seq.to_be_bytes());
    ip_pkt.extend_from_slice(&ack.to_be_bytes());
    ip_pkt.push(0x50); // Data offset = 5 (20 bytes)
    ip_pkt.push(flags);
    ip_pkt.extend_from_slice(&65535u16.to_be_bytes()); // Window
    ip_pkt.extend_from_slice(&[0x00, 0x00]); // Checksum placeholder
    ip_pkt.extend_from_slice(&[0x00, 0x00]); // Urgent pointer
    ip_pkt.extend_from_slice(payload);

    let tcp_csum = tcp_v4_checksum(src_ip, dst_ip, &ip_pkt[20..]);
    ip_pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());

    prepend_darwin_utun_header(&ip_pkt).unwrap()
}

fn verify_ipv4_tcp_checksums(ip_pkt: &[u8]) -> bool {
    if ip_pkt.len() < 40 || (ip_pkt[0] >> 4) != 4 || ip_pkt[9] != 6 {
        return false;
    }
    let ihl = ((ip_pkt[0] & 0x0f) as usize) * 4;
    let total_len = u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]) as usize;
    if ihl < 20 || total_len < ihl + 20 || ip_pkt.len() < total_len {
        return false;
    }
    if internet_checksum(&ip_pkt[..ihl]) != 0 {
        return false;
    }
    let src = Ipv4Addr::new(ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15]);
    let dst = Ipv4Addr::new(ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]);
    tcp_v4_checksum(src, dst, &ip_pkt[ihl..total_len]) == 0
}

async fn utun_peer_write(peer: &AsyncFd<OwnedFd>, frame: &[u8]) {
    loop {
        let mut guard = peer.writable().await.unwrap();
        match guard.try_io(|inner| {
            let fd = std::os::fd::AsRawFd::as_raw_fd(inner.get_ref());
            let rc = unsafe { libc::write(fd, frame.as_ptr().cast(), frame.len()) };
            if rc < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(rc as usize)
            }
        }) {
            Ok(Ok(_)) => return,
            Ok(Err(e)) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            Ok(Err(e)) => panic!("utun_peer_write failed: {e}"),
            Err(_would_block) => continue,
        }
    }
}

async fn utun_peer_read(peer: &AsyncFd<OwnedFd>) -> Vec<u8> {
    let mut buf = vec![0u8; 65540];
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let mut guard = peer.readable().await.unwrap();
            match guard.try_io(|inner| {
                let fd = std::os::fd::AsRawFd::as_raw_fd(inner.get_ref());
                let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(rc as usize)
                }
            }) {
                Ok(Ok(n)) => {
                    buf.truncate(n);
                    return buf;
                }
                Ok(Err(e)) => panic!("utun_peer_read failed: {e}"),
                Err(_would_block) => continue,
            }
        }
    })
    .await
    .expect("timed out waiting for packet from utun")
}

#[tokio::test]
async fn test_darwin_utun_socketpair_tcp_and_udp_end_to_end() {
    let tcp_echo_addr = spawn_tcp_http_pong_server(b"UTUN-PONG").await;
    let udp_echo_addr: SocketAddr = "203.0.113.55:9000".parse().unwrap();
    let (router, resolver) = build_test_router();

    // Create `AF_UNIX, SOCK_DGRAM` socketpair simulating Darwin `utun` packet interface:
    let mut fds: [RawFd; 2] = [-1, -1];
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "socketpair failed");

    let buf_sz: libc::c_int = 262_144;
    for &fd in &fds {
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&raw const buf_sz).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw const buf_sz).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    let tun_side_fd = fds[0];
    let peer_side_fd = fds[1];
    unsafe {
        let fl = libc::fcntl(peer_side_fd, libc::F_GETFL);
        assert_eq!(
            libc::fcntl(peer_side_fd, libc::F_SETFL, fl | libc::O_NONBLOCK),
            0
        );
    }
    let peer_async = unsafe { AsyncFd::register(OwnedFd::from_raw_fd(peer_side_fd)) }.unwrap();

    let tun_cfg = InboundConfig {
        tag: Some("tun-in".to_string()),
        protocol: "tun".to_string(),
        settings: json!({ "name": "utun-test", "mtu": 1500 }),
        sniffing: Some(SniffingConfig {
            enabled: true,
            dest_override: vec!["http".into(), "tls".into(), "quic".into()],
            route_only: true,
            ..Default::default()
        }),
        ..Default::default()
    };

    let tun_handle = start_inbound(&tun_cfg, Some(tun_side_fd), router.clone(), Some(resolver))
        .await
        .expect("start utun inbound");

    let client_ip = Ipv4Addr::new(198, 18, 0, 1);

    // ------------------------------------------------------------------------
    // A) Direct IPv4 UDP datagram through `[0,0,0,2]` + `utun.rs` -> echo outbound
    // ------------------------------------------------------------------------
    let client_udp_sa = SocketAddr::new(IpAddr::V4(client_ip), 51000);
    let udp_payload = b"hello-over-darwin-utun-udp";
    let raw_udp_ip =
        build_udp_ip_packet(client_udp_sa, udp_echo_addr, udp_payload, 0x2201).unwrap();
    let framed_udp = prepend_darwin_utun_header(&raw_udp_ip).unwrap();
    assert_eq!(&framed_udp[..4], &DARWIN_UTUN_AF_INET);

    utun_peer_write(&peer_async, &framed_udp).await;
    let udp_reply_frame = utun_peer_read(&peer_async).await;
    assert_eq!(&udp_reply_frame[..4], &DARWIN_UTUN_AF_INET);
    let udp_reply_ip = &udp_reply_frame[4..];
    assert!(
        verify_ipv4_udp_checksums(udp_reply_ip),
        "returned IPv4 + UDP checksums must be valid"
    );
    let (r_src, r_dst, r_payload) = parse_udp_ip_packet(udp_reply_ip).unwrap();
    assert_eq!(r_src, udp_echo_addr);
    assert_eq!(r_dst, client_udp_sa);
    assert_eq!(r_payload, udp_payload);

    // ------------------------------------------------------------------------
    // B) Port-53 DNS query over `[0,0,0,2]` + `utun.rs` -> SafeSearch answer!
    // ------------------------------------------------------------------------
    let client_dns_sa = SocketAddr::new(IpAddr::V4(client_ip), 51001);
    let dns_dst_sa: SocketAddr = "1.1.1.3:53".parse().unwrap();
    let dns_q = build_dns_query("www.google.com", QTYPE_A);
    let dns_ip = build_udp_ip_packet(client_dns_sa, dns_dst_sa, &dns_q, 0x2202).unwrap();
    let framed_dns = prepend_darwin_utun_header(&dns_ip).unwrap();

    utun_peer_write(&peer_async, &framed_dns).await;
    let dns_reply_frame = utun_peer_read(&peer_async).await;
    assert_eq!(&dns_reply_frame[..4], &DARWIN_UTUN_AF_INET);
    assert!(verify_ipv4_udp_checksums(&dns_reply_frame[4..]));
    let (d_src, d_dst, d_payload) = parse_udp_ip_packet(&dns_reply_frame[4..]).unwrap();
    assert_eq!(d_src, dns_dst_sa);
    assert_eq!(d_dst, client_dns_sa);
    assert_eq!(&d_payload[0..2], &dns_q[0..2]);
    assert!(d_payload.windows(4).any(|w| w == [216, 239, 38, 120]));

    // ------------------------------------------------------------------------
    // C) Real IPv4 TCP 3-way handshake + HTTP payload over `smoltcp` `utun.rs`!
    // ------------------------------------------------------------------------
    let client_port = 52400u16;
    let server_ip = Ipv4Addr::LOCALHOST;
    let server_port = tcp_echo_addr.port();
    let client_isn = 10_000u32;

    // 1. Send SYN (`0x02`)
    let syn_frame = build_darwin_utun_ipv4_tcp_packet(
        client_ip,
        client_port,
        server_ip,
        server_port,
        client_isn,
        0,
        0x02,
        &[],
    );
    utun_peer_write(&peer_async, &syn_frame).await;

    // 2. Receive SYN+ACK (`0x12`), verify Darwin 4B header + IPv4 & TCP checksums!
    let syn_ack_frame = utun_peer_read(&peer_async).await;
    assert_eq!(&syn_ack_frame[..4], &DARWIN_UTUN_AF_INET);
    let syn_ack_ip = &syn_ack_frame[4..];
    assert!(
        verify_ipv4_tcp_checksums(syn_ack_ip),
        "SYN-ACK IPv4 & TCP checksums must be valid"
    );
    let ihl = ((syn_ack_ip[0] & 0x0f) as usize) * 4;
    let tcp_hdr = &syn_ack_ip[ihl..];
    let server_isn = u32::from_be_bytes([tcp_hdr[4], tcp_hdr[5], tcp_hdr[6], tcp_hdr[7]]);
    let ack_num = u32::from_be_bytes([tcp_hdr[8], tcp_hdr[9], tcp_hdr[10], tcp_hdr[11]]);
    let flags = tcp_hdr[13];
    assert_eq!(flags & 0x12, 0x12, "expected SYN|ACK flags");
    assert_eq!(ack_num, client_isn + 1);

    // 3. Send ACK (`0x10`) completing 3-way handshake, then PSH|ACK (`0x18`) with HTTP request!
    let mut client_seq = client_isn + 1;
    let mut server_next_seq = server_isn.wrapping_add(1);

    let ack_frame = build_darwin_utun_ipv4_tcp_packet(
        client_ip,
        client_port,
        server_ip,
        server_port,
        client_seq,
        server_next_seq,
        0x10,
        &[],
    );
    utun_peer_write(&peer_async, &ack_frame).await;

    let http_req = b"GET /utun HTTP/1.1\r\nHost: echo.utun.test\r\n\r\n";
    let psh_frame = build_darwin_utun_ipv4_tcp_packet(
        client_ip,
        client_port,
        server_ip,
        server_port,
        client_seq,
        server_next_seq,
        0x18,
        http_req,
    );
    client_seq = client_seq.wrapping_add(http_req.len() as u32);
    utun_peer_write(&peer_async, &psh_frame).await;

    // 4. Read TCP segments until we receive full HTTP response (`UTUN-PONG`), verifying every checksum!
    let mut received_http = Vec::new();
    for _ in 0..16 {
        let pkt_frame = utun_peer_read(&peer_async).await;
        assert_eq!(&pkt_frame[..4], &DARWIN_UTUN_AF_INET);
        let ip = &pkt_frame[4..];
        assert!(
            verify_ipv4_tcp_checksums(ip),
            "every TCP segment from utun must have valid IPv4 & TCP checksums"
        );
        let ip_ihl = ((ip[0] & 0x0f) as usize) * 4;
        let ip_total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        let tcp = &ip[ip_ihl..ip_total];
        let data_off = ((tcp[12] >> 4) as usize) * 4;
        let seg_seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let seg_flags = tcp[13];
        let seg_payload = &tcp[data_off..];

        if !seg_payload.is_empty() && seg_seq == server_next_seq {
            received_http.extend_from_slice(seg_payload);
            server_next_seq = server_next_seq.wrapping_add(seg_payload.len() as u32);
        }
        if (seg_flags & 0x01) != 0 {
            // FIN bit consumes 1 sequence number
            server_next_seq = server_next_seq.wrapping_add(1);
        }
        if !seg_payload.is_empty() || (seg_flags & 0x01) != 0 {
            let reply_ack = build_darwin_utun_ipv4_tcp_packet(
                client_ip,
                client_port,
                server_ip,
                server_port,
                client_seq,
                server_next_seq,
                0x10,
                &[],
            );
            utun_peer_write(&peer_async, &reply_ack).await;
        }
        if received_http.windows(9).any(|w| w == b"UTUN-PONG") {
            break;
        }
    }

    let resp_text = String::from_utf8_lossy(&received_http);
    assert!(
        resp_text.starts_with("HTTP/1.1 200 OK") && resp_text.ends_with("UTUN-PONG"),
        "unexpected TCP HTTP response over utun: {resp_text:?}"
    );

    // ------------------------------------------------------------------------
    // D) IPv6 `[0,0,0,30]` (`AF_INET6`) UDP roundtrip over `utun.rs`!
    // ------------------------------------------------------------------------
    let client_v6_sa: SocketAddr = "[fd00::1]:53000".parse().unwrap();
    let server_v6_sa: SocketAddr = "[2001:db8::99]:9443".parse().unwrap();
    let v6_payload = b"hello-over-darwin-utun-ipv6-udp";
    let v6_ip = build_udp_ip_packet(client_v6_sa, server_v6_sa, v6_payload, 0).unwrap();
    let framed_v6 = prepend_darwin_utun_header(&v6_ip).unwrap();
    assert_eq!(&framed_v6[..4], &DARWIN_UTUN_AF_INET6);

    utun_peer_write(&peer_async, &framed_v6).await;
    let v6_reply_frame = loop {
        let frame = utun_peer_read(&peer_async).await;
        if frame.len() >= 4 && frame[..4] == DARWIN_UTUN_AF_INET6 {
            break frame;
        }
    };
    assert_eq!(&v6_reply_frame[..4], &DARWIN_UTUN_AF_INET6);
    let (v6_src, v6_dst, v6_echo) = parse_udp_ip_packet(&v6_reply_frame[4..]).unwrap();
    assert_eq!(v6_src, server_v6_sa);
    assert_eq!(v6_dst, client_v6_sa);
    assert_eq!(v6_echo, v6_payload);

    // ------------------------------------------------------------------------
    // E) Verify 96-session TCP cap evicts oldest half-open sessions gracefully
    //    and continues serving new TCP handshakes!
    // ------------------------------------------------------------------------
    for i in 0..(MAX_TCP_SESSIONS as u16 + 8) {
        let flood_syn = build_darwin_utun_ipv4_tcp_packet(
            client_ip,
            40_000 + i,
            Ipv4Addr::new(198, 51, 100, 1),
            8443,
            50_000 + u32::from(i),
            0,
            0x02,
            &[],
        );
        utun_peer_write(&peer_async, &flood_syn).await;
    }
    // Drain queued SYN-ACKs/RSTs from flood and verify a fresh SYN still gets a valid SYN-ACK!
    let fresh_port = 59_999u16;
    let fresh_syn = build_darwin_utun_ipv4_tcp_packet(
        client_ip,
        fresh_port,
        server_ip,
        server_port,
        90_000,
        0,
        0x02,
        &[],
    );
    utun_peer_write(&peer_async, &fresh_syn).await;
    let mut got_fresh_syn_ack = false;
    for _ in 0..140 {
        let pkt = utun_peer_read(&peer_async).await;
        if pkt.len() >= 44 && pkt[..4] == DARWIN_UTUN_AF_INET && pkt[4 + 9] == 6 {
            let ip = &pkt[4..];
            let dst_p = u16::from_be_bytes([ip[22], ip[23]]);
            let fl = ip[33];
            if dst_p == fresh_port && (fl & 0x12) == 0x12 {
                assert!(verify_ipv4_tcp_checksums(ip));
                got_fresh_syn_ack = true;
                break;
            }
        }
    }
    assert!(
        got_fresh_syn_ack,
        "utun must continue accepting TCP sessions after enforcing 96-session cap"
    );

    // ------------------------------------------------------------------------
    // F) Shutdown `utun` inbound & verify caller's original `tun_side_fd` is STILL open!
    // ------------------------------------------------------------------------
    tun_handle.shutdown().await;
    let orig_fd_flags = unsafe { libc::fcntl(tun_side_fd, libc::F_GETFD) };
    assert!(
        orig_fd_flags >= 0,
        "utun.rs MUST NOT close caller's original tun_fd on shutdown!"
    );
    unsafe {
        libc::close(tun_side_fd);
    }
    router.shutdown();
}

// ============================================================================
// 3. Parallel TCP SYN Burst (12 Simultaneous SYNs to Same `ip:443` -> Zero RST)
//    + `shedConns` AtomicWaker Immediate Abort Over `tokio::select!`
// ============================================================================

fn make_utun_socketpair() -> (RawFd, AsyncFd<OwnedFd>) {
    let mut fds: [RawFd; 2] = [-1, -1];
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "socketpair failed");

    let buf_sz: libc::c_int = 262_144;
    for &fd in &fds {
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&raw const buf_sz).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw const buf_sz).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    let tun_side_fd = fds[0];
    let peer_side_fd = fds[1];
    unsafe {
        let fl = libc::fcntl(peer_side_fd, libc::F_GETFL);
        assert_eq!(
            libc::fcntl(peer_side_fd, libc::F_SETFL, fl | libc::O_NONBLOCK),
            0
        );
    }
    let peer_async = unsafe { AsyncFd::register(OwnedFd::from_raw_fd(peer_side_fd)) }.unwrap();
    (tun_side_fd, peer_async)
}

/// Outbound mapping virtual CDN `203.0.113.44:443` to a local loopback TCP server.
struct MappedCdnTcpOutbound {
    local_backend: SocketAddr,
    idle_hold_port: u16,
    telemetry: Arc<OutboundTelemetry>,
}

#[async_trait]
impl OutboundHandler for MappedCdnTcpOutbound {
    fn tag(&self) -> &str {
        "cdn-direct"
    }

    fn protocol_name(&self) -> &str {
        "vless"
    }

    fn telemetry(&self) -> &Arc<OutboundTelemetry> {
        &self.telemetry
    }

    async fn connect_stream(&self, target: &TargetAddr) -> Result<BoxStream> {
        let connect_sa = if target.port() == self.idle_hold_port {
            let listener_sa = self.local_backend;
            SocketAddr::new(listener_sa.ip(), self.idle_hold_port)
        } else {
            self.local_backend
        };
        let tcp = tokio::net::TcpStream::connect(connect_sa)
            .await
            .map_err(ScError::Io)?;
        let _ = tcp.set_nodelay(true);
        Ok(self.telemetry.wrap_stream(box_io_stream(tcp)))
    }

    async fn connect_datagram(&self, _target: &TargetAddr) -> Result<BoxDatagram> {
        Err(ScError::Other("tcp only".into()))
    }
}

#[tokio::test]
async fn test_utun_parallel_tcp_syn_burst_zero_rst_and_shed_conns() {
    let backend_addr = spawn_tcp_http_pong_server(b"PARALLEL-443-OK").await;

    // Silent server that holds accepted sockets open so we can verify `shed_idle_flows` aborts both halves!
    let hold_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hold_port = hold_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = hold_listener.accept().await {
            held.push(s);
        }
    });

    let telemetry = Arc::new(OutboundTelemetry::new("cdn-direct", "vless", false, true));
    let mut outbounds: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
    outbounds.insert(
        "cdn-direct".to_string(),
        Arc::new(MappedCdnTcpOutbound {
            local_backend: backend_addr,
            idle_hold_port: hold_port,
            telemetry: Arc::clone(&telemetry),
        }),
    );

    let resolver = Arc::new(RouterDnsResolver::new(None, None).unwrap());
    let engine_cfg = EngineConfig {
        inbounds: vec![InboundConfig {
            tag: Some("tun-in".to_string()),
            protocol: "tun".to_string(),
            sniffing: Some(SniffingConfig {
                enabled: true,
                dest_override: vec!["http".into(), "tls".into()],
                route_only: true,
                ..Default::default()
            }),
            ..Default::default()
        }],
        outbounds: vec![OutboundConfig {
            tag: Some("cdn-direct".to_string()),
            protocol: "vless".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let router = RouterEngine::new(&engine_cfg, outbounds, Arc::clone(&resolver), None).unwrap();

    let (tun_side_fd, peer_async) = make_utun_socketpair();
    let tun_cfg = InboundConfig {
        tag: Some("tun-in".to_string()),
        protocol: "tun".to_string(),
        settings: json!({ "mtu": 1500 }),
        sniffing: Some(SniffingConfig {
            enabled: true,
            dest_override: vec!["http".into(), "tls".into()],
            route_only: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    let tun_handle = start_inbound(&tun_cfg, Some(tun_side_fd), router.clone(), Some(resolver))
        .await
        .expect("start utun");

    let client_ip = Ipv4Addr::new(198, 18, 0, 10);
    let cdn_ip = Ipv4Addr::new(203, 0, 113, 44);
    let cdn_port = 443u16;
    const PARALLEL_SYNS: usize = 12; // Exercises fast tier (1..=8) AND compact tier (9..=12)!

    // 1. Blast all 12 TCP SYNs to the SAME `203.0.113.44:443` back-to-back BEFORE reading a single reply!
    for i in 0..PARALLEL_SYNS {
        let sport = 54_000 + (i as u16);
        let isn = 100_000 + (i as u32) * 1000;
        let syn = build_darwin_utun_ipv4_tcp_packet(
            client_ip,
            sport,
            cdn_ip,
            cdn_port,
            isn,
            0,
            0x02,
            &[],
        );
        utun_peer_write(&peer_async, &syn).await;
    }

    // 2. Collect all 12 SYN-ACKs; assert ZERO `TCP RST` (`0x04`) packets!
    let mut server_isns: HashMap<u16, u32> = HashMap::new();
    while server_isns.len() < PARALLEL_SYNS {
        let frame = utun_peer_read(&peer_async).await;
        assert_eq!(&frame[..4], &DARWIN_UTUN_AF_INET);
        let ip = &frame[4..];
        assert!(verify_ipv4_tcp_checksums(ip));
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        let tcp = &ip[ihl..];
        let src_p = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dst_p = u16::from_be_bytes([tcp[2], tcp[3]]);
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let flags = tcp[13];

        assert_eq!(
            flags & 0x04,
            0,
            "received unexpected TCP RST on port {dst_p} during parallel SYN burst!"
        );
        if src_p == cdn_port && (flags & 0x12) == 0x12 {
            server_isns.insert(dst_p, seq);
        }
    }
    assert_eq!(server_isns.len(), PARALLEL_SYNS);

    // 3. Complete handshakes and exchange HTTP data on all 12 concurrent flows to `203.0.113.44:443`:
    let req = b"GET /parallel HTTP/1.1\r\nHost: cdn.example.test\r\n\r\n";
    let mut next_srv_seq: HashMap<u16, u32> = HashMap::new();
    let mut next_cli_seq: HashMap<u16, u32> = HashMap::new();
    let mut bodies: HashMap<u16, Vec<u8>> = HashMap::new();

    for i in 0..PARALLEL_SYNS {
        let sport = 54_000 + (i as u16);
        let cli_seq = 100_000 + (i as u32) * 1000 + 1;
        let srv_seq = server_isns[&sport].wrapping_add(1);
        next_srv_seq.insert(sport, srv_seq);

        let ack = build_darwin_utun_ipv4_tcp_packet(
            client_ip,
            sport,
            cdn_ip,
            cdn_port,
            cli_seq,
            srv_seq,
            0x10,
            &[],
        );
        utun_peer_write(&peer_async, &ack).await;

        let psh = build_darwin_utun_ipv4_tcp_packet(
            client_ip, sport, cdn_ip, cdn_port, cli_seq, srv_seq, 0x18, req,
        );
        next_cli_seq.insert(sport, cli_seq.wrapping_add(req.len() as u32));
        utun_peer_write(&peer_async, &psh).await;
    }

    let mut completed = 0usize;
    for _ in 0..160 {
        if completed >= PARALLEL_SYNS {
            break;
        }
        let frame = utun_peer_read(&peer_async).await;
        let ip = &frame[4..];
        assert!(verify_ipv4_tcp_checksums(ip));
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        let tcp = &ip[ihl..total];
        let dst_p = u16::from_be_bytes([tcp[2], tcp[3]]);
        let data_off = ((tcp[12] >> 4) as usize) * 4;
        let seg_seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let seg_flags = tcp[13];
        let payload = &tcp[data_off..];

        if let Some(srv_seq) = next_srv_seq.get_mut(&dst_p) {
            if !payload.is_empty() && seg_seq == *srv_seq {
                let entry = bodies.entry(dst_p).or_default();
                let was_done = entry.windows(15).any(|w| w == b"PARALLEL-443-OK");
                entry.extend_from_slice(payload);
                *srv_seq = srv_seq.wrapping_add(payload.len() as u32);
                if !was_done && entry.windows(15).any(|w| w == b"PARALLEL-443-OK") {
                    completed += 1;
                }
            }
            if (seg_flags & 0x01) != 0 {
                *srv_seq = srv_seq.wrapping_add(1);
            }
            if !payload.is_empty() || (seg_flags & 0x01) != 0 {
                let ack = build_darwin_utun_ipv4_tcp_packet(
                    client_ip,
                    dst_p,
                    cdn_ip,
                    cdn_port,
                    next_cli_seq[&dst_p],
                    *srv_seq,
                    0x10,
                    &[],
                );
                utun_peer_write(&peer_async, &ack).await;
            }
        }
    }
    assert_eq!(
        completed, PARALLEL_SYNS,
        "all 12 parallel TCP connections to the same ip:443 must complete HTTP transfer"
    );

    // 4. Verify `tokio::select!` in `spawn_tcp_bridge_task` immediately aborts on `shed_idle_flows`:
    let idle_sport = 55_500u16;
    let idle_isn = 400_000u32;
    let syn = build_darwin_utun_ipv4_tcp_packet(
        client_ip,
        idle_sport,
        cdn_ip,
        hold_port,
        idle_isn,
        0,
        0x02,
        &[],
    );
    utun_peer_write(&peer_async, &syn).await;

    let mut hold_srv_isn = None;
    for _ in 0..32 {
        let frame = utun_peer_read(&peer_async).await;
        let ip = &frame[4..];
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        let tcp = &ip[ihl..];
        let dst_p = u16::from_be_bytes([tcp[2], tcp[3]]);
        let flags = tcp[13];
        if dst_p == idle_sport && (flags & 0x12) == 0x12 {
            hold_srv_isn = Some(u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]));
            break;
        }
    }
    let srv_isn = hold_srv_isn.expect("SYN-ACK for idle connection");
    let ack = build_darwin_utun_ipv4_tcp_packet(
        client_ip,
        idle_sport,
        cdn_ip,
        hold_port,
        idle_isn + 1,
        srv_isn.wrapping_add(1),
        0x10,
        &[],
    );
    utun_peer_write(&peer_async, &ack).await;
    let psh = build_darwin_utun_ipv4_tcp_packet(
        client_ip,
        idle_sport,
        cdn_ip,
        hold_port,
        idle_isn + 1,
        srv_isn.wrapping_add(1),
        0x18,
        b"GET /longpoll HTTP/1.1\r\nHost: idle.example.test\r\n\r\n",
    );
    utun_peer_write(&peer_async, &psh).await;

    // Wait until outbound stream is registered in telemetry, let it idle 25ms, then shed!
    for _ in 0..40 {
        if telemetry.active_flow_count() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(telemetry.active_flow_count() >= 1);
    tokio::time::sleep(Duration::from_millis(25)).await;
    let (shed_closed, _) = telemetry.shed_idle_flows(15, usize::MAX);
    assert!(shed_closed >= 1);

    // `tokio::select!` must abort the smoltcp socket and emit a `TCP RST` (`0x04`) promptly!
    let mut got_rst = false;
    for _ in 0..32 {
        let frame = utun_peer_read(&peer_async).await;
        let ip = &frame[4..];
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        let tcp = &ip[ihl..];
        let dst_p = u16::from_be_bytes([tcp[2], tcp[3]]);
        let flags = tcp[13];
        if dst_p == idle_sport && (flags & 0x04) != 0 {
            got_rst = true;
            break;
        }
    }
    assert!(
        got_rst,
        "shedConns cancellation must immediately abort bridge task and send TCP RST"
    );

    tun_handle.shutdown().await;
    unsafe {
        libc::close(tun_side_fd);
    }
    router.shutdown();
}

// ============================================================================
// 4. Multi-Packet PQ QUIC Initial Over `utun` + Full-Cone NAT + 4s `Rejected`
//    + Port-53 DNS Leak Guard + `InboundServerHandle::shed_udp_flows`
// ============================================================================

// RFC 9001 encrypted QUIC v1 Initial split across 3 UDP datagrams for SNI `"pq.quic-multi.test"`
// (with a large post-quantum key_share preceding `server_name` so packets 1 & 2 are `Incomplete`).
const PQ_QUIC_ALLOWED_1: &[u8] = &[
    0xc2, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x00, 0x00,
    0x40, 0x8f, 0x36, 0x3b, 0x46, 0xf4, 0x11, 0x9a, 0xe2, 0x7d, 0xa3, 0x26, 0x82, 0xa5, 0x4c, 0x3f,
    0x6c, 0x22, 0xdd, 0x69, 0x88, 0xba, 0xba, 0x54, 0x01, 0xfa, 0xbd, 0xb1, 0x1b, 0xdc, 0x15, 0xc4,
    0x30, 0x8c, 0xaa, 0x1e, 0xa6, 0xdf, 0x4e, 0xc4, 0xee, 0xa1, 0xdd, 0xf3, 0xd6, 0xbd, 0x8d, 0xfb,
    0x11, 0xf4, 0xf7, 0x74, 0xe8, 0x02, 0x69, 0xc1, 0x31, 0xd0, 0xba, 0x86, 0xfe, 0x87, 0x8a, 0xd1,
    0x6b, 0x33, 0x4e, 0x69, 0xf0, 0x0a, 0x01, 0xa2, 0xa3, 0x59, 0xd4, 0xe7, 0x34, 0x1b, 0xd7, 0x26,
    0x80, 0x66, 0xe4, 0x1b, 0xf6, 0xee, 0x68, 0xb4, 0xc7, 0xa6, 0xd2, 0x0a, 0x3f, 0x4d, 0x85, 0x1e,
    0x7b, 0xfa, 0x5e, 0x58, 0xd8, 0xb8, 0x7f, 0xa0, 0x36, 0x42, 0x0b, 0x78, 0x66, 0xc6, 0xa7, 0x4a,
    0x04, 0x79, 0x0e, 0xaa, 0xcf, 0xb6, 0x7f, 0x9b, 0x9c, 0xc5, 0x11, 0x99, 0xd1, 0x10, 0x9d, 0x52,
    0xdc, 0x95, 0x22, 0x10, 0x2d, 0x8c, 0x17, 0x63, 0x43, 0x70, 0xdd, 0x68, 0xd1, 0xd1, 0x7a, 0x88,
    0x7d,
];
const PQ_QUIC_ALLOWED_2: &[u8] = &[
    0xcf, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x00, 0x00,
    0x40, 0x8f, 0x22, 0xc4, 0x6c, 0x7a, 0xd3, 0xfc, 0x7f, 0xdd, 0x98, 0x94, 0xbb, 0x87, 0xc6, 0xfe,
    0x68, 0x26, 0xbc, 0x7f, 0x39, 0x3d, 0xd0, 0xd1, 0xf9, 0xad, 0x3a, 0x52, 0xde, 0xba, 0x7e, 0x0f,
    0xbf, 0x04, 0x5e, 0xa8, 0x63, 0x81, 0x9e, 0xa1, 0x15, 0x0e, 0xed, 0xdd, 0xdb, 0x67, 0x7e, 0x6e,
    0x0b, 0xd5, 0xa2, 0x1d, 0x43, 0x53, 0x9c, 0x93, 0xc8, 0x86, 0x4c, 0x1e, 0x28, 0x42, 0xec, 0x57,
    0xe3, 0x9c, 0x40, 0x55, 0x92, 0xe5, 0xe0, 0x77, 0x15, 0xd3, 0xdd, 0x40, 0xdb, 0x73, 0x7d, 0xdd,
    0x0d, 0x09, 0x10, 0x11, 0x27, 0xc2, 0xe6, 0x20, 0x63, 0xbc, 0x33, 0x9e, 0xd8, 0x64, 0xcd, 0xb9,
    0xf7, 0x3a, 0x43, 0x37, 0x76, 0x68, 0xad, 0xb8, 0xf7, 0xb3, 0xf5, 0x6a, 0x02, 0x11, 0xe5, 0x8e,
    0x83, 0xbc, 0x77, 0x64, 0x73, 0x29, 0x32, 0x3a, 0x6c, 0xb8, 0x1f, 0x54, 0xee, 0xb7, 0xb3, 0xe5,
    0xfc, 0x1d, 0x36, 0xe0, 0x06, 0x1a, 0x8d, 0xec, 0x50, 0x31, 0x6a, 0x15, 0xf3, 0x5d, 0x4d, 0xeb,
    0xf9,
];
const PQ_QUIC_ALLOWED_3: &[u8] = &[
    0xc9, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x00, 0x00,
    0x40, 0x6c, 0xca, 0x05, 0xd1, 0xf1, 0x79, 0x3c, 0x83, 0x32, 0xc5, 0x0f, 0xb5, 0x48, 0x63, 0xe0,
    0x11, 0x2f, 0x77, 0xe8, 0xbb, 0x59, 0xbb, 0x26, 0xd6, 0xb1, 0x8f, 0x98, 0xab, 0x3d, 0xe9, 0x92,
    0xe8, 0x7c, 0x25, 0x5f, 0x79, 0x69, 0x24, 0x82, 0xc9, 0x00, 0x71, 0xaa, 0xe1, 0x8f, 0x46, 0x7c,
    0x50, 0x8d, 0x9d, 0x44, 0x4f, 0xe8, 0x45, 0xde, 0xb3, 0x4f, 0x21, 0xe9, 0x4a, 0x12, 0x8c, 0xb1,
    0x43, 0xb6, 0xb7, 0x5e, 0x5f, 0xb0, 0x66, 0x12, 0x18, 0xf6, 0xb2, 0xeb, 0x77, 0x1e, 0xfa, 0xdb,
    0x26, 0xf7, 0xea, 0xaa, 0xf5, 0x24, 0x99, 0x1d, 0xc5, 0x02, 0xcb, 0xbf, 0xf8, 0xbd, 0x13, 0xa6,
    0xd8, 0x7a, 0x21, 0x44, 0xff, 0x85, 0xc5, 0xf8, 0xc4, 0xb1, 0x72, 0x1c, 0x5e, 0x28,
];

// RFC 9001 encrypted QUIC v1 Initial split across 2 UDP datagrams for SNI `"sub.blocked-adult.test"`.
const PQ_QUIC_BLOCKED_1: &[u8] = &[
    0xc9, 0x00, 0x00, 0x00, 0x01, 0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00, 0x00,
    0x40, 0xa3, 0x37, 0x84, 0xde, 0xe2, 0xf1, 0xee, 0x91, 0xde, 0xa7, 0xde, 0x07, 0x01, 0x53, 0xa9,
    0xfc, 0xf6, 0xfc, 0x8e, 0xee, 0xd8, 0x31, 0x58, 0x09, 0xc8, 0x6a, 0x28, 0x68, 0x45, 0x90, 0x47,
    0x88, 0xd9, 0x83, 0xb9, 0x0a, 0x47, 0x78, 0x37, 0x12, 0x00, 0x0b, 0xc9, 0x14, 0x40, 0xc8, 0xd8,
    0xf8, 0x17, 0x64, 0x91, 0x8d, 0x64, 0x9d, 0xda, 0xe4, 0x73, 0xef, 0x8f, 0x62, 0x78, 0x32, 0xa8,
    0x37, 0x8f, 0x07, 0xaa, 0x44, 0xf3, 0x42, 0x70, 0xc0, 0x8b, 0x84, 0x56, 0x7e, 0xdf, 0xe3, 0x27,
    0x44, 0x66, 0x04, 0xec, 0xd0, 0x2a, 0x02, 0x7c, 0x4f, 0x54, 0xde, 0x56, 0x85, 0x23, 0xd5, 0x6a,
    0x92, 0x71, 0x8f, 0x5b, 0x21, 0x67, 0x5d, 0x06, 0x5c, 0x73, 0x51, 0x2f, 0x79, 0xb3, 0x5b, 0x63,
    0xae, 0x42, 0x86, 0x78, 0xd7, 0x28, 0x35, 0x01, 0xfb, 0x24, 0x95, 0xd1, 0x9e, 0x6b, 0xdf, 0x03,
    0x4f, 0xb2, 0x71, 0x07, 0x0c, 0x54, 0xcf, 0x1c, 0x13, 0x7d, 0x3c, 0xa3, 0xe8, 0xcb, 0xdc, 0x03,
    0x84, 0x50, 0x39, 0xf1, 0x50, 0x47, 0x3e, 0x36, 0xee, 0x0a, 0x26, 0x7e, 0xc0, 0x1e, 0xb8, 0xef,
    0xd6, 0x69, 0x2f, 0xd2, 0xb9,
];
const PQ_QUIC_BLOCKED_2: &[u8] = &[
    0xc1, 0x00, 0x00, 0x00, 0x01, 0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00, 0x00,
    0x40, 0x84, 0x5c, 0x89, 0xe6, 0x82, 0x9a, 0xff, 0x8a, 0xb2, 0x8b, 0x79, 0xb1, 0x17, 0x1e, 0x8a,
    0x93, 0x62, 0xe2, 0xdd, 0x03, 0xc0, 0xed, 0xad, 0xd9, 0x66, 0x72, 0x6a, 0xe9, 0x3f, 0x1f, 0xe7,
    0xc0, 0xed, 0xd3, 0xb9, 0xac, 0x51, 0xd2, 0x80, 0x75, 0x25, 0xf7, 0xda, 0x39, 0x9c, 0xa3, 0x43,
    0x51, 0x12, 0xbf, 0x60, 0x00, 0x91, 0x1b, 0x21, 0x57, 0x26, 0x83, 0x6b, 0x04, 0xb6, 0x25, 0x5d,
    0xa2, 0xc7, 0xfe, 0x47, 0xda, 0xdf, 0x6f, 0x2a, 0x5f, 0xa8, 0xb3, 0x9f, 0x30, 0x87, 0xdf, 0xcf,
    0xbb, 0x9b, 0xef, 0xd6, 0xc5, 0xcf, 0x9f, 0x22, 0x01, 0x08, 0x80, 0x19, 0x7b, 0xaa, 0x72, 0x96,
    0xae, 0x0e, 0x60, 0x32, 0x83, 0x0c, 0x82, 0xcf, 0x02, 0xac, 0x85, 0x6f, 0x9a, 0x0c, 0xed, 0xf6,
    0x8c, 0xb7, 0x88, 0x09, 0x92, 0x8a, 0xcf, 0x64, 0xa6, 0x7f, 0x9a, 0x77, 0xc2, 0x79, 0xff, 0x7e,
    0x8d, 0xc7, 0x3f, 0x68, 0x43, 0xab,
];

type SentLog = Arc<parking_lot::Mutex<Vec<(Vec<u8>, TargetAddr)>>>;
type OptionalInjectTx =
    parking_lot::Mutex<Option<tokio::sync::mpsc::Sender<(Vec<u8>, TargetAddr)>>>;

struct RecordingFullConeOutbound {
    tag: &'static str,
    telemetry: Arc<OutboundTelemetry>,
    connect_targets: Arc<parking_lot::Mutex<Vec<TargetAddr>>>,
    sent_log: SentLog,
    inject_tx: OptionalInjectTx,
}

struct RecordingFullConeDatagram {
    sent_log: SentLog,
    echo_tx: tokio::sync::mpsc::Sender<(Vec<u8>, TargetAddr)>,
    echo_rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
}

#[async_trait]
impl OutboundDatagram for RecordingFullConeDatagram {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        self.sent_log
            .lock()
            .push((payload.to_vec(), target.clone()));
        let _ = self.echo_tx.send((payload.to_vec(), target.clone())).await;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut g = self.echo_rx.lock().await;
        let (pkt, from) = g
            .recv()
            .await
            .ok_or_else(|| ScError::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "closed")))?;
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        Ok((n, from))
    }
}

#[async_trait]
impl OutboundHandler for RecordingFullConeOutbound {
    fn tag(&self) -> &str {
        self.tag
    }

    fn protocol_name(&self) -> &str {
        "vless"
    }

    fn telemetry(&self) -> &Arc<OutboundTelemetry> {
        &self.telemetry
    }

    async fn connect_stream(&self, _target: &TargetAddr) -> Result<BoxStream> {
        Err(ScError::Other("udp test outbound".into()))
    }

    async fn connect_datagram(&self, target: &TargetAddr) -> Result<BoxDatagram> {
        self.connect_targets.lock().push(target.clone());
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        *self.inject_tx.lock() = Some(tx.clone());
        Ok(Box::new(RecordingFullConeDatagram {
            sent_log: Arc::clone(&self.sent_log),
            echo_tx: tx,
            echo_rx: tokio::sync::Mutex::new(rx),
        }))
    }
}

#[tokio::test]
async fn test_utun_multi_packet_quic_initial_full_cone_rejected_and_dns_leak_guard() {
    use sc_router::sniffer::{QuicInitialAssembler, QuicSniffStatus};

    // Sanity-check test vectors with `QuicInitialAssembler`:
    {
        let mut a = QuicInitialAssembler::new();
        assert_eq!(a.feed(PQ_QUIC_ALLOWED_1), QuicSniffStatus::Incomplete);
        assert_eq!(a.feed(PQ_QUIC_ALLOWED_2), QuicSniffStatus::Incomplete);
        match a.feed(PQ_QUIC_ALLOWED_3) {
            QuicSniffStatus::Matched(r) => {
                assert_eq!(r.protocol, "quic");
                assert_eq!(r.domain, "pq.quic-multi.test");
            }
            other => panic!("expected Matched for 3-packet PQ QUIC, got {other:?}"),
        }

        let mut b = QuicInitialAssembler::new();
        assert_eq!(b.feed(PQ_QUIC_BLOCKED_1), QuicSniffStatus::Incomplete);
        match b.feed(PQ_QUIC_BLOCKED_2) {
            QuicSniffStatus::Matched(r) => {
                assert_eq!(r.protocol, "quic");
                assert_eq!(r.domain, "sub.blocked-adult.test");
            }
            other => panic!("expected Matched for 2-packet blocked PQ QUIC, got {other:?}"),
        }
    }

    // DNS config has NO explicit `servers` (`servers: []`), only SafeSearch `hosts`:
    let dns_cfg = DnsConfig {
        hosts: HashMap::from([
            (
                "www.google.com".to_string(),
                json!("forcesafesearch.google.com"),
            ),
            (
                "forcesafesearch.google.com".to_string(),
                json!("216.239.38.120"),
            ),
        ]),
        servers: vec![],
        query_strategy: Some("UseIPv4".to_string()),
        tag: Some("dns-internal".to_string()),
    };
    let resolver = Arc::new(RouterDnsResolver::new(Some(&dns_cfg), None).unwrap());

    let quic_connects = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let quic_sent = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let quic_outbound = Arc::new(RecordingFullConeOutbound {
        tag: "quic-out",
        telemetry: Arc::new(OutboundTelemetry::new("quic-out", "vless", false, true)),
        connect_targets: Arc::clone(&quic_connects),
        sent_log: Arc::clone(&quic_sent),
        inject_tx: parking_lot::Mutex::new(None),
    });

    let default_connects = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let default_sent = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let default_outbound = Arc::new(RecordingFullConeOutbound {
        tag: "vpn-default",
        telemetry: Arc::new(OutboundTelemetry::new("vpn-default", "vless", false, true)),
        connect_targets: Arc::clone(&default_connects),
        sent_log: Arc::clone(&default_sent),
        inject_tx: parking_lot::Mutex::new(None),
    });

    let block_outbound = sc_proto::build_outbound(
        &OutboundConfig {
            tag: Some("filter-block".to_string()),
            protocol: "blackhole".to_string(),
            ..Default::default()
        },
        Arc::new(sc_types::SystemDnsResolver),
    )
    .unwrap();

    let mut outbounds: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
    outbounds.insert("vpn-default".to_string(), default_outbound.clone());
    outbounds.insert("quic-out".to_string(), quic_outbound.clone());
    outbounds.insert("filter-block".to_string(), Arc::clone(&block_outbound));

    let engine_cfg = EngineConfig {
        inbounds: vec![InboundConfig {
            tag: Some("tun-in".to_string()),
            protocol: "tun".to_string(),
            sniffing: Some(SniffingConfig {
                enabled: true,
                dest_override: vec!["http".into(), "tls".into(), "quic".into()],
                route_only: false, // Override IP target -> sniffed Domain target!
                ..Default::default()
            }),
            ..Default::default()
        }],
        outbounds: vec![
            OutboundConfig {
                tag: Some("vpn-default".to_string()),
                protocol: "vless".to_string(),
                ..Default::default()
            },
            OutboundConfig {
                tag: Some("quic-out".to_string()),
                protocol: "vless".to_string(),
                ..Default::default()
            },
            OutboundConfig {
                tag: Some("filter-block".to_string()),
                protocol: "blackhole".to_string(),
                ..Default::default()
            },
        ],
        routing: Some(RoutingConfig {
            domain_strategy: Some("AsIs".to_string()),
            balancers: vec![],
            rules: vec![
                RoutingRule {
                    rule_type: Some("field".to_string()),
                    domain: vec!["domain:blocked-adult.test".to_string()],
                    outbound_tag: Some("filter-block".to_string()),
                    ..Default::default()
                },
                RoutingRule {
                    rule_type: Some("field".to_string()),
                    domain: vec!["domain:quic-multi.test".to_string()],
                    outbound_tag: Some("quic-out".to_string()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }),
        ..Default::default()
    };

    let router = RouterEngine::new(&engine_cfg, outbounds, Arc::clone(&resolver), None).unwrap();
    let (tun_side_fd, peer_async) = make_utun_socketpair();
    let tun_cfg = engine_cfg.inbounds[0].clone();
    let tun_handle = start_inbound(&tun_cfg, Some(tun_side_fd), router.clone(), Some(resolver))
        .await
        .unwrap();

    // ------------------------------------------------------------------------
    // A) 3-Packet Post-Quantum QUIC Initial over `utun`: buffered in order,
    //    routed to `quic-out` with `effective_target = Domain("pq.quic-multi.test", 443)`!
    // ------------------------------------------------------------------------
    let client_quic_sa: SocketAddr = "198.18.0.10:56001".parse().unwrap();
    let cdn_quic_sa: SocketAddr = "198.51.100.77:443".parse().unwrap();

    for (idx, dgram_payload) in [PQ_QUIC_ALLOWED_1, PQ_QUIC_ALLOWED_2, PQ_QUIC_ALLOWED_3]
        .into_iter()
        .enumerate()
    {
        let ip = build_udp_ip_packet(
            client_quic_sa,
            cdn_quic_sa,
            dgram_payload,
            0x3100 + idx as u16,
        )
        .unwrap();
        utun_peer_write(&peer_async, &prepend_darwin_utun_header(&ip).unwrap()).await;
    }

    // Read all 3 echoed responses back from `utun`:
    for expected_payload in [PQ_QUIC_ALLOWED_1, PQ_QUIC_ALLOWED_2, PQ_QUIC_ALLOWED_3] {
        let frame = utun_peer_read(&peer_async).await;
        let (r_src, r_dst, r_payload) = parse_udp_ip_packet(&frame[4..]).unwrap();
        assert_eq!(r_src, cdn_quic_sa);
        assert_eq!(r_dst, client_quic_sa);
        assert_eq!(r_payload, expected_payload);
    }

    {
        let connects = quic_connects.lock();
        assert_eq!(
            connects.as_slice(),
            &[TargetAddr::Domain("pq.quic-multi.test".to_string(), 443)],
            "multi-packet PQ QUIC Initial must extract SNI before dispatching datagram"
        );
        let sent = quic_sent.lock();
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[0].0, PQ_QUIC_ALLOWED_1);
        assert_eq!(sent[1].0, PQ_QUIC_ALLOWED_2);
        assert_eq!(sent[2].0, PQ_QUIC_ALLOWED_3);
        for (_, dst) in sent.iter() {
            assert_eq!(
                dst,
                &TargetAddr::Domain("pq.quic-multi.test".to_string(), 443)
            );
        }
    }

    // ------------------------------------------------------------------------
    // B) Full-Cone NAT by `src_sa`:
    //    1) Sending from same `client_quic_sa` to a SECOND destination `198.51.100.88:3478`
    //       reuses the SAME `BoxDatagram` (`quic_connects.len() == 1`) with the new target!
    //    2) Unsolicited packet from a THIRD peer `198.51.100.99:55555` arrives at `utun`
    //       preserving `src == 198.51.100.99:55555`!
    // ------------------------------------------------------------------------
    let stun_peer_sa: SocketAddr = "198.51.100.88:3478".parse().unwrap();
    let stun_ip =
        build_udp_ip_packet(client_quic_sa, stun_peer_sa, b"stun-binding-req", 0x3110).unwrap();
    utun_peer_write(&peer_async, &prepend_darwin_utun_header(&stun_ip).unwrap()).await;

    let stun_reply = utun_peer_read(&peer_async).await;
    let (s_src, s_dst, s_payload) = parse_udp_ip_packet(&stun_reply[4..]).unwrap();
    assert_eq!(s_src, stun_peer_sa);
    assert_eq!(s_dst, client_quic_sa);
    assert_eq!(s_payload, b"stun-binding-req");
    assert_eq!(
        quic_connects.lock().len(),
        1,
        "Full-Cone NAT must reuse the existing socket for the same client src_sa"
    );

    let third_peer_sa: SocketAddr = "198.51.100.99:55555".parse().unwrap();
    let inject_sender = quic_outbound.inject_tx.lock().clone().unwrap();
    inject_sender
        .send((
            b"webrtc-media-from-peer3".to_vec(),
            TargetAddr::Ip(third_peer_sa),
        ))
        .await
        .unwrap();
    let peer3_frame = utun_peer_read(&peer_async).await;
    assert!(verify_ipv4_udp_checksums(&peer3_frame[4..]));
    let (p3_src, p3_dst, p3_payload) = parse_udp_ip_packet(&peer3_frame[4..]).unwrap();
    assert_eq!(
        p3_src, third_peer_sa,
        "Full-Cone NAT must preserve real sender SocketAddr from recv_from"
    );
    assert_eq!(p3_dst, client_quic_sa);
    assert_eq!(p3_payload, b"webrtc-media-from-peer3");

    // ------------------------------------------------------------------------
    // C) 4-Second `Rejected` Slot for Blocked Multi-Packet QUIC (`filter-block`):
    //    First 2-packet Initial increments `blocked_count` to 1; retry storm is dropped in 0B!
    // ------------------------------------------------------------------------
    let blocked_cli_sa: SocketAddr = "198.18.0.10:56002".parse().unwrap();
    let blocked_dst_sa: SocketAddr = "203.0.113.66:443".parse().unwrap();
    for (idx, p) in [PQ_QUIC_BLOCKED_1, PQ_QUIC_BLOCKED_2]
        .into_iter()
        .enumerate()
    {
        let ip =
            build_udp_ip_packet(blocked_cli_sa, blocked_dst_sa, p, 0x3200 + idx as u16).unwrap();
        utun_peer_write(&peer_async, &prepend_darwin_utun_header(&ip).unwrap()).await;
    }

    for _ in 0..40 {
        if block_outbound
            .telemetry()
            .blocked_count
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert_eq!(
        block_outbound
            .telemetry()
            .blocked_count
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    let icmp_reject_frame = utun_peer_read(&peer_async).await;
    assert_eq!(&icmp_reject_frame[..4], &DARWIN_UTUN_AF_INET);
    assert!(
        sc_tun::icmp_reject::verify_ipv4_icmp_checksums(&icmp_reject_frame[4..]),
        "blocked QUIC UDP flow must receive valid ICMPv4 Administratively Prohibited"
    );
    assert_eq!(icmp_reject_frame[24], 3);
    assert_eq!(icmp_reject_frame[25], 13);

    // Send 8 retry waves on the same `(blocked_cli_sa, blocked_dst_sa)` within the 4s window:
    for wave in 0..8u16 {
        let ip1 = build_udp_ip_packet(
            blocked_cli_sa,
            blocked_dst_sa,
            PQ_QUIC_BLOCKED_1,
            0x3300 + wave,
        )
        .unwrap();
        let ip2 = build_udp_ip_packet(
            blocked_cli_sa,
            blocked_dst_sa,
            PQ_QUIC_BLOCKED_2,
            0x3400 + wave,
        )
        .unwrap();
        utun_peer_write(&peer_async, &prepend_darwin_utun_header(&ip1).unwrap()).await;
        utun_peer_write(&peer_async, &prepend_darwin_utun_header(&ip2).unwrap()).await;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        block_outbound
            .telemetry()
            .blocked_count
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "4-second Rejected slot must suppress QUIC Initial retry storm without re-dispatching"
    );

    // ------------------------------------------------------------------------
    // D) Port-53 DNS Leak Guard:
    //    With `dns.servers = []`, a non-hosts domain (`private-corp.example`) MUST NOT leak
    //    to `RouterDnsResolver` system DNS; it must route through `vpn-default` `dispatch_datagram`!
    // ------------------------------------------------------------------------
    let dns_cli_sa: SocketAddr = "198.18.0.10:56003".parse().unwrap();
    let dns_srv_sa: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let non_hosts_q = build_dns_query("private-corp.example", QTYPE_A);
    let dns_ip = build_udp_ip_packet(dns_cli_sa, dns_srv_sa, &non_hosts_q, 0x3501).unwrap();
    utun_peer_write(&peer_async, &prepend_darwin_utun_header(&dns_ip).unwrap()).await;

    let dns_tunneled_reply = utun_peer_read(&peer_async).await;
    let (dt_src, dt_dst, dt_payload) = parse_udp_ip_packet(&dns_tunneled_reply[4..]).unwrap();
    assert_eq!(dt_src, dns_srv_sa);
    assert_eq!(dt_dst, dns_cli_sa);
    assert_eq!(
        dt_payload, non_hosts_q,
        "non-hosts UDP:53 query must traverse VPN outbound datagram instead of local system DNS"
    );
    assert!(
        default_connects
            .lock()
            .contains(&TargetAddr::Ip(dns_srv_sa)),
        "UDP:53 query when dns.servers is empty must be dispatched through router outbound"
    );

    // ------------------------------------------------------------------------
    // E) `InboundServerHandle::shed_udp_flows` closes idle UDP flows & returns honest `udpClosed`:
    // ------------------------------------------------------------------------
    assert_eq!(tun_handle.active_udp_flows(), 2); // `client_quic_sa` + `dns_cli_sa`
    assert_eq!(tun_handle.shed_udp_flows(0, false), 0);
    tokio::time::sleep(Duration::from_millis(30)).await;
    let udp_closed = tun_handle.shed_udp_flows(20, false);
    assert_eq!(
        udp_closed, 2,
        "shed_udp_flows must close both idle UDP flows"
    );
    assert_eq!(tun_handle.active_udp_flows(), 0);

    tun_handle.shutdown().await;
    unsafe {
        libc::close(tun_side_fd);
    }
    router.shutdown();
}

// ============================================================================
// 5. HTTP `CONNECT` Fragmented TLS `leftover`, SOCKS5 UDP LRU, & `JoinSet` Shutdown
// ============================================================================

fn build_test_tls_client_hello_record(sni: &str) -> Vec<u8> {
    let sni_b = sni.as_bytes();
    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&((3 + sni_b.len()) as u16).to_be_bytes());
    sni_ext.push(0x00);
    sni_ext.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni_b);

    let mut exts = Vec::new();
    // Pad before server_name so the first 24 bytes do NOT contain SNI yet!
    exts.extend_from_slice(&0x0015u16.to_be_bytes()); // padding extension
    exts.extend_from_slice(&64u16.to_be_bytes());
    exts.extend_from_slice(&[0u8; 64]);
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0xbb; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut rec = Vec::new();
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
    rec.push(0x01);
    let blen = body.len() as u32;
    rec.push(((blen >> 16) & 0xff) as u8);
    rec.push(((blen >> 8) & 0xff) as u8);
    rec.push((blen & 0xff) as u8);
    rec.extend_from_slice(&body);
    rec
}

#[tokio::test]
async fn test_socks_http_connect_fragmented_tls_leftover_lru_and_joinset_shutdown() {
    let (router, resolver) = build_test_router();

    let inbound_cfg = InboundConfig {
        tag: Some("proxy-in".to_string()),
        protocol: "mixed".to_string(),
        listen: Some("127.0.0.1".to_string()),
        port: Some(0),
        settings: json!({ "auth": "noauth", "udp": true }),
        sniffing: Some(SniffingConfig {
            enabled: true,
            dest_override: vec!["http".into(), "tls".into(), "quic".into()],
            route_only: true,
            ..Default::default()
        }),
    };

    let handle = start_inbound(&inbound_cfg, None, router.clone(), Some(resolver.clone()))
        .await
        .unwrap();
    let proxy_addr = handle.local_addr().unwrap();

    // A) Pipelined HTTP `CONNECT` + fragmented TLS ClientHello (`leftover` incomplete):
    //    `socks.rs` must keep reading until `tls_record_incomplete` is false and catch `sub.blocked-adult.test`!
    {
        let tls_ch = build_test_tls_client_hello_record("sub.blocked-adult.test");
        let split_at = 24;
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let mut first_flight =
            b"CONNECT 203.0.113.77:443 HTTP/1.1\r\nHost: 203.0.113.77:443\r\n\r\n".to_vec();
        first_flight.extend_from_slice(&tls_ch[..split_at]);
        s.write_all(&first_flight).await.unwrap();

        let mut est = [0u8; 64];
        let n = s.read(&mut est).await.unwrap();
        assert!(est[..n].starts_with(b"HTTP/1.1 200"));

        tokio::time::sleep(Duration::from_millis(15)).await;
        s.write_all(&tls_ch[split_at..]).await.unwrap();

        let mut reply = Vec::new();
        s.read_to_end(&mut reply).await.unwrap();
        assert!(
            reply.starts_with(b"HTTP/1.1 403 Forbidden"),
            "fragmented TLS leftover after HTTP CONNECT must be reassembled and blocked by filter-block"
        );
    }

    // B) Deterministic LRU eviction in `run_socks5_udp_relay_loop` (evicts #1 when #0 was touched):
    {
        let lru_connects = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let lru_outbound = Arc::new(RecordingFullConeOutbound {
            tag: "direct",
            telemetry: Arc::new(OutboundTelemetry::new("direct", "freedom", true, false)),
            connect_targets: Arc::clone(&lru_connects),
            sent_log: Arc::new(parking_lot::Mutex::new(Vec::new())),
            inject_tx: parking_lot::Mutex::new(None),
        });
        let mut obs: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
        obs.insert("direct".to_string(), lru_outbound);
        let simple_cfg = EngineConfig {
            outbounds: vec![OutboundConfig {
                tag: Some("direct".to_string()),
                protocol: "freedom".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let lru_router = RouterEngine::new(&simple_cfg, obs, Arc::clone(&resolver), None).unwrap();

        let tcp_pair_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_pair_addr = tcp_pair_listener.local_addr().unwrap();
        let client_ctrl = tokio::net::TcpStream::connect(tcp_pair_addr).await.unwrap();
        let (server_ctrl, _) = tcp_pair_listener.accept().await.unwrap();
        let (client_dgram, server_dgram) = tokio::net::UnixDatagram::pair().unwrap();
        let (_sh_tx, sh_rx) = tokio::sync::watch::channel(false);

        let relay_task = tokio::spawn(async move {
            run_socks5_udp_relay_loop(
                server_ctrl,
                Arc::new(server_dgram),
                None,
                None,
                None,
                None,
                lru_router,
                None,
                sh_rx,
            )
            .await
        });

        let mut rbuf = [0u8; 512];
        // Open 64 distinct targets (`198.51.100.1:10000..10064`):
        for i in 0..64u16 {
            let t = TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                10_000 + i,
            ));
            client_dgram
                .send(&encode_socks5_udp_packet(&t, b"ping"))
                .await
                .unwrap();
            let _ = tokio::time::timeout(Duration::from_secs(2), client_dgram.recv(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
        }
        assert_eq!(lru_connects.lock().len(), 64);

        // Touch target #0 (`10000`) so target #1 (`10001`) becomes the Least Recently Used!
        let t0 = TargetAddr::Ip("198.51.100.1:10000".parse().unwrap());
        let t1 = TargetAddr::Ip("198.51.100.1:10001".parse().unwrap());
        client_dgram
            .send(&encode_socks5_udp_packet(&t0, b"refresh-t0"))
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), client_dgram.recv(&mut rbuf))
            .await
            .unwrap()
            .unwrap();

        // Insert 65th target (`10064`) -> must evict `t1`, NOT `t0`!
        let t64 = TargetAddr::Ip("198.51.100.1:10064".parse().unwrap());
        client_dgram
            .send(&encode_socks5_udp_packet(&t64, b"new-65"))
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), client_dgram.recv(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lru_connects.lock().len(), 65);

        // Sending to `t0` must reuse its surviving session (no new `connect_datagram`),
        // whereas sending to `t1` must trigger a fresh `connect_datagram`!
        client_dgram
            .send(&encode_socks5_udp_packet(&t0, b"still-alive"))
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), client_dgram.recv(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            lru_connects.lock().len(),
            65,
            "recently refreshed t0 must NOT be evicted by LRU"
        );

        client_dgram
            .send(&encode_socks5_udp_packet(&t1, b"reopen-t1"))
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), client_dgram.recv(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            lru_connects.lock().len(),
            66,
            "least-recently-used t1 MUST have been evicted at 64-session cap"
        );

        drop(client_ctrl);
        let _ = tokio::time::timeout(Duration::from_secs(2), relay_task)
            .await
            .unwrap();
    }

    // C) Open stalled client connection must be cleanly aborted via `JoinSet` on `shutdown()`:
    let mut stalled_client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    stalled_client.write_all(&[0x05]).await.unwrap(); // Half-written greeting
    tokio::time::sleep(Duration::from_millis(15)).await;

    let shutdown_started = std::time::Instant::now();
    handle.shutdown().await;
    assert!(
        shutdown_started.elapsed() < Duration::from_millis(500),
        "JoinSet shutdown must abort active client tasks immediately without hitting 2s timeout"
    );
    let mut eof_check = [0u8; 4];
    let n = tokio::time::timeout(Duration::from_secs(1), stalled_client.read(&mut eof_check))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "aborted client task must close client TCP socket");

    router.shutdown();
}

// ============================================================================
// 6. Live `Established` Session Survives 96-Slot `SynReceived` Flood +
//    >2s Idle Downlink Buffer Release (`Vec::new()`) and Seamless Resumption
// ============================================================================

#[tokio::test]
async fn test_utun_established_survives_syn_flood_and_downlink_idle_buffer_release() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut req_buf = [0u8; 512];
            let _ = s.read(&mut req_buf).await;
            let _ = s.write_all(b"PHASE1-BEFORE-IDLE\n").await;
            let _ = s.flush().await;

            // Sleep > 2.0s so `spawn_tcp_bridge_task` downlink hits `TCP_DOWNLINK_IDLE_RELEASE`
            // (`buf = Vec::new()`) and enters zero-heap idle wait!
            tokio::time::sleep(Duration::from_millis(2150)).await;

            // Send > 4 KiB payload on wakeup so `idle_probe` + `poll_read_ready` + 16 KiB realloc run!
            let mut phase2 = vec![b'Z'; 4096];
            phase2.extend_from_slice(b"\nPHASE2-AFTER-IDLE-DONE");
            let _ = s.write_all(&phase2).await;
            let _ = s.shutdown().await;
        }
    });

    let telemetry = Arc::new(OutboundTelemetry::new("direct", "freedom", true, false));
    let mut outbounds: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
    outbounds.insert(
        "direct".to_string(),
        Arc::new(LoopbackAndEchoOutbound { telemetry }),
    );
    let resolver = Arc::new(RouterDnsResolver::new(None, None).unwrap());
    let engine_cfg = EngineConfig {
        outbounds: vec![OutboundConfig {
            tag: Some("direct".to_string()),
            protocol: "freedom".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let router = RouterEngine::new(&engine_cfg, outbounds, Arc::clone(&resolver), None).unwrap();

    let (tun_side_fd, peer_async) = make_utun_socketpair();
    let tun_cfg = InboundConfig {
        tag: Some("tun-in".to_string()),
        protocol: "tun".to_string(),
        settings: json!({ "mtu": 1500 }),
        sniffing: Some(SniffingConfig {
            enabled: false,
            ..Default::default()
        }),
        ..Default::default()
    };
    let tun_handle = start_inbound(&tun_cfg, Some(tun_side_fd), router.clone(), Some(resolver))
        .await
        .unwrap();

    let client_ip = Ipv4Addr::new(198, 18, 0, 77);
    let client_port = 57_000u16;
    let srv_ip = Ipv4Addr::LOCALHOST;
    let srv_port = backend_addr.port();
    let cli_isn = 700_000u32;

    // 1. Establish TCP session #1:
    utun_peer_write(
        &peer_async,
        &build_darwin_utun_ipv4_tcp_packet(
            client_ip,
            client_port,
            srv_ip,
            srv_port,
            cli_isn,
            0,
            0x02,
            &[],
        ),
    )
    .await;
    let syn_ack = utun_peer_read(&peer_async).await;
    let syn_ack_ip = &syn_ack[4..];
    let srv_isn = u32::from_be_bytes([
        syn_ack_ip[24],
        syn_ack_ip[25],
        syn_ack_ip[26],
        syn_ack_ip[27],
    ]);
    let mut cli_seq = cli_isn + 1;
    let mut srv_seq = srv_isn.wrapping_add(1);

    utun_peer_write(
        &peer_async,
        &build_darwin_utun_ipv4_tcp_packet(
            client_ip,
            client_port,
            srv_ip,
            srv_port,
            cli_seq,
            srv_seq,
            0x18,
            b"START\n",
        ),
    )
    .await;
    cli_seq += 6;

    // Receive `PHASE1-BEFORE-IDLE\n`:
    let mut received = Vec::new();
    for _ in 0..16 {
        let frame = utun_peer_read(&peer_async).await;
        let ip = &frame[4..];
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        let tcp = &ip[ihl..total];
        let data_off = ((tcp[12] >> 4) as usize) * 4;
        let seg_seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let payload = &tcp[data_off..];
        if !payload.is_empty() && seg_seq == srv_seq {
            received.extend_from_slice(payload);
            srv_seq = srv_seq.wrapping_add(payload.len() as u32);
            utun_peer_write(
                &peer_async,
                &build_darwin_utun_ipv4_tcp_packet(
                    client_ip,
                    client_port,
                    srv_ip,
                    srv_port,
                    cli_seq,
                    srv_seq,
                    0x10,
                    &[],
                ),
            )
            .await;
        }
        if received.windows(19).any(|w| w == b"PHASE1-BEFORE-IDLE\n") {
            break;
        }
    }
    assert!(received.starts_with(b"PHASE1-BEFORE-IDLE\n"));

    // 2. While session #1 is idle, flood >96 half-open SYNs: `ensure_tcp_listener` MUST evict
    //    `SynReceived` slots (rank 2) and NEVER evict our live `Established` session #1 (rank 3)!
    for i in 0..(MAX_TCP_SESSIONS as u16 + 12) {
        let flood = build_darwin_utun_ipv4_tcp_packet(
            client_ip,
            42_000 + i,
            Ipv4Addr::new(198, 51, 100, 200),
            9443,
            800_000 + u32::from(i),
            0,
            0x02,
            &[],
        );
        utun_peer_write(&peer_async, &flood).await;
    }

    // 3. Read frames until `PHASE2-AFTER-IDLE-DONE` arrives intact on session #1 after the >2s pause!
    let phase2_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < phase2_deadline {
        let frame = utun_peer_read(&peer_async).await;
        let ip = &frame[4..];
        if ip.len() < 40 || ip[9] != 6 {
            continue;
        }
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        let tcp = &ip[ihl..total];
        let dst_p = u16::from_be_bytes([tcp[2], tcp[3]]);
        if dst_p != client_port {
            continue;
        }
        let data_off = ((tcp[12] >> 4) as usize) * 4;
        let seg_seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let seg_flags = tcp[13];
        assert_eq!(
            seg_flags & 0x04,
            0,
            "live Established session must NEVER be RST-evicted by SynReceived flood"
        );
        let payload = &tcp[data_off..];
        if !payload.is_empty() && seg_seq == srv_seq {
            received.extend_from_slice(payload);
            srv_seq = srv_seq.wrapping_add(payload.len() as u32);
        }
        if (seg_flags & 0x01) != 0 {
            srv_seq = srv_seq.wrapping_add(1);
        }
        if !payload.is_empty() || (seg_flags & 0x01) != 0 {
            utun_peer_write(
                &peer_async,
                &build_darwin_utun_ipv4_tcp_packet(
                    client_ip,
                    client_port,
                    srv_ip,
                    srv_port,
                    cli_seq,
                    srv_seq,
                    0x10,
                    &[],
                ),
            )
            .await;
        }
        if received.ends_with(b"PHASE2-AFTER-IDLE-DONE") {
            break;
        }
    }

    assert!(
        received.ends_with(b"PHASE2-AFTER-IDLE-DONE"),
        "downlink must reallocate 16 KiB buffer seamlessly after >2s idle release (got {} bytes)",
        received.len()
    );
    assert_eq!(received.len(), 19 + 4096 + 23);

    tun_handle.shutdown().await;
    unsafe {
        libc::close(tun_side_fd);
    }
    router.shutdown();
}

#[tokio::test]
async fn test_utun_backpressure_half_close_shed_wakes_immediately_without_120s_abort_deadlock() {
    let (tun_side_fd, peer_async) = make_utun_socketpair();

    // Upstream server streams 1 MiB nonstop as soon as the TCP bridge connects (filling smoltcp TX window +
    // `outbound_tx` channel + permits while the utun peer deliberately stops ACKing!):
    let bulk_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bulk_addr = bulk_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut srv, _)) = bulk_listener.accept().await {
            let chunk = vec![0x5au8; 32 * 1024];
            for _ in 0..48 {
                if srv.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });

    let cfg: EngineConfig = serde_json::from_value(json!({
        "outbounds": [{ "tag": "proxy", "protocol": "freedom", "settings": {} }]
    }))
    .unwrap();
    let resolver = Arc::new(RouterDnsResolver::new(None, None).unwrap());
    let freedom_cfg = &cfg.outbounds[0];
    let freedom_ob = sc_proto::build_outbound(freedom_cfg, Arc::new(sc_types::SystemDnsResolver)).unwrap();
    let telemetry = Arc::clone(freedom_ob.telemetry());
    let mut outbounds: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
    outbounds.insert("proxy".into(), freedom_ob);
    let router = RouterEngine::new(&cfg, outbounds, Arc::clone(&resolver), None).unwrap();

    let tun_inb = InboundConfig {
        tag: Some("tun-in".into()),
        protocol: "tun".into(),
        listen: None,
        port: None,
        settings: json!({ "mtu": 1500 }),
        sniffing: Some(SniffingConfig {
            enabled: false,
            ..Default::default()
        }),
    };
    let tun_handle = start_inbound(
        &tun_inb,
        Some(tun_side_fd),
        Arc::clone(&router) as Arc<dyn sc_types::TrafficDispatcher>,
        Some(resolver),
    )
    .await
    .unwrap();

    let client_ip = Ipv4Addr::new(198, 18, 0, 55);
    let client_port = 51_111u16;
    let srv_ip = Ipv4Addr::LOCALHOST;
    let srv_port = bulk_addr.port();
    let mut cli_seq = 50_000u32;

    // 3-way handshake:
    utun_peer_write(
        &peer_async,
        &build_darwin_utun_ipv4_tcp_packet(
            client_ip,
            client_port,
            srv_ip,
            srv_port,
            cli_seq,
            0,
            0x02,
            &[],
        ),
    )
    .await;
    cli_seq += 1;

    let syn_ack = utun_peer_read(&peer_async).await;
    let ip_sa = &syn_ack[4..];
    let ihl_sa = ((ip_sa[0] & 0x0f) as usize) * 4;
    let tcp_sa = &ip_sa[ihl_sa..];
    let srv_seq = u32::from_be_bytes([tcp_sa[4], tcp_sa[5], tcp_sa[6], tcp_sa[7]]).wrapping_add(1);

    // Send ACK + client FIN (`0x11` = FIN|ACK) so uplink half-closes (`MeteredStream::poll_shutdown`),
    // then STOP reading/ACKing `peer_async` so smoltcp `!sock.can_send()` and `outbound_tx` fills completely!
    utun_peer_write(
        &peer_async,
        &build_darwin_utun_ipv4_tcp_packet(
            client_ip,
            client_port,
            srv_ip,
            srv_port,
            cli_seq,
            srv_seq,
            0x11,
            &[],
        ),
    )
    .await;

    // Wait until the active flow is registered and downlink backpressure builds up:
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        telemetry.active_flow_count(),
        1,
        "half-closed MeteredStream must stay registered in telemetry while downlink is open"
    );

    // Trigger `close_all_flows()` (same cancellation path as `shedConns`): bridge MUST wake up
    // despite backpressure and exit cleanly without deadlocking on `outbound_tx.send(Abort)`!
    let t0 = tokio::time::Instant::now();
    let closed = telemetry.close_all_flows();
    assert_eq!(closed, 1);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while telemetry.active_flow_count() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        telemetry.active_flow_count(),
        0,
        "TCP bridge under backpressure must abort & drop MeteredStream in <1s (elapsed={:?})",
        t0.elapsed()
    );

    tun_handle.shutdown().await;
    unsafe {
        libc::close(tun_side_fd);
    }
    router.shutdown();
}

#[tokio::test]
async fn test_socks_relay_idle_buffer_release_and_connection_cap() {
    use sc_tun::socks::MAX_SOCKS_TCP_CONNS;

    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut srv, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = srv.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if srv.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let cfg: EngineConfig = serde_json::from_value(json!({
        "outbounds": [{ "tag": "proxy", "protocol": "freedom", "settings": {} }]
    }))
    .unwrap();
    let resolver = Arc::new(RouterDnsResolver::new(None, None).unwrap());
    let freedom_ob =
        sc_proto::build_outbound(&cfg.outbounds[0], Arc::new(sc_types::SystemDnsResolver)).unwrap();
    let telemetry = Arc::clone(freedom_ob.telemetry());
    let mut outbounds: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
    outbounds.insert("proxy".into(), freedom_ob);
    let router = RouterEngine::new(&cfg, outbounds, Arc::clone(&resolver), None).unwrap();

    let socks_inb = InboundConfig {
        tag: Some("socks-in".into()),
        protocol: "socks".into(),
        listen: Some("127.0.0.1".into()),
        port: Some(0),
        settings: json!({ "auth": "noauth" }),
        sniffing: None,
    };
    let socks_handle = start_inbound(
        &socks_inb,
        None,
        Arc::clone(&router) as Arc<dyn sc_types::TrafficDispatcher>,
        Some(resolver),
    )
    .await
    .unwrap();
    let socks_addr = socks_handle.local_addr().unwrap();

    // 1. Verify low-memory SOCKS relay transfers data before AND after >2.1s idle buffer release!
    let mut c = tokio::net::TcpStream::connect(socks_addr).await.unwrap();
    c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut g = [0u8; 2];
    c.read_exact(&mut g).await.unwrap();
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    c.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    c.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00);

    c.write_all(b"before-idle").await.unwrap();
    let mut b1 = [0u8; 11];
    c.read_exact(&mut b1).await.unwrap();
    assert_eq!(&b1, b"before-idle");

    // Sleep >2s (`SOCKS_IDLE_BUF_RELEASE`) so both directions release their 8 KiB heap buffers to 0 B:
    tokio::time::sleep(Duration::from_millis(2150)).await;

    c.write_all(b"after-idle-ok").await.unwrap();
    let mut b2 = [0u8; 13];
    c.read_exact(&mut b2).await.unwrap();
    assert_eq!(&b2, b"after-idle-ok");
    drop(c);

    // 2. Verify `MAX_SOCKS_TCP_CONNS` (96) bounds active client tasks even when 110 TCP clients connect simultaneously!
    let mut held = Vec::with_capacity(MAX_SOCKS_TCP_CONNS + 14);
    for _ in 0..(MAX_SOCKS_TCP_CONNS + 14) {
        if let Ok(mut sc) = tokio::net::TcpStream::connect(socks_addr).await {
            let _ = sc.write_all(&[0x05, 0x01, 0x00]).await;
            held.push(sc);
        }
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        telemetry.active_flow_count() <= MAX_SOCKS_TCP_CONNS,
        "SOCKS inbound must never exceed {MAX_SOCKS_TCP_CONNS} active flows"
    );
    drop(held);

    socks_handle.shutdown().await;
    router.shutdown();
}

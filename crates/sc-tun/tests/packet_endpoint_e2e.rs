//! End-to-end tests for raw Layer-3 `PacketEndpoint` (IPv4/IPv6 TCP + UDP round-trips without
//! OS `utun` or root, queue bounds, non-destructive `BufferTooSmall` peek, `output_dropped`,
//! Tokio worker anti-blocking guard, and live ICMPv4/ICMPv6 Administratively Prohibited synthesis).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sc_proto::build_outbound;
use sc_router::dns::RouterDnsResolver;
use sc_router::router::RouterEngine;
use sc_tun::icmp_reject::{
    ICMPV4_CODE_ADMIN_PROHIBITED, ICMPV4_TYPE_DEST_UNREACHABLE, ICMPV6_CODE_ADMIN_PROHIBITED,
    ICMPV6_TYPE_DEST_UNREACHABLE, verify_ipv4_icmp_checksums, verify_ipv6_icmp_checksum,
};
use sc_tun::utun::{
    build_udp_ip_packet, internet_checksum, parse_udp_ip_packet, verify_ipv4_udp_checksums,
};
use sc_tun::{PacketEndpoint, PacketStatus, start_inbound_with_packets};
use sc_types::SystemDnsResolver;
use sc_types::config::{
    EngineConfig, InboundConfig, OutboundConfig, RoutingConfig, RoutingRule, SniffingConfig,
};

fn tcp_v4_checksum(src: Ipv4Addr, dst: Ipv4Addr, tcp_seg: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + tcp_seg.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp_seg.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(tcp_seg);
    internet_checksum(&pseudo)
}

fn tcp_v6_checksum(src: Ipv6Addr, dst: Ipv6Addr, tcp_seg: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(40 + tcp_seg.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&(tcp_seg.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 6]);
    pseudo.extend_from_slice(tcp_seg);
    internet_checksum(&pseudo)
}

fn build_ipv4_tcp_segment(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
    ip_id: u16,
) -> Vec<u8> {
    let tcp_len = 20 + payload.len();
    let total_len = 20 + tcp_len;
    let mut pkt = Vec::with_capacity(total_len);
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
    pkt.extend_from_slice(&ip_id.to_be_bytes());
    pkt.extend_from_slice(&[0x40, 0x00]);
    pkt.push(64);
    pkt.push(6);
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&src.ip().octets());
    pkt.extend_from_slice(&dst.ip().octets());

    let ip_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt.extend_from_slice(&src.port().to_be_bytes());
    pkt.extend_from_slice(&dst.port().to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&ack.to_be_bytes());
    pkt.push(0x50); // 20B TCP header
    pkt.push(flags);
    pkt.extend_from_slice(&65535u16.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
    pkt.extend_from_slice(&[0x00, 0x00]); // urgent ptr
    pkt.extend_from_slice(payload);

    let tcp_csum = tcp_v4_checksum(*src.ip(), *dst.ip(), &pkt[20..]);
    pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
    pkt
}

fn build_ipv6_tcp_segment(
    src: SocketAddrV6,
    dst: SocketAddrV6,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_len = 20 + payload.len();
    let mut pkt = Vec::with_capacity(40 + tcp_len);
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pkt.push(6);
    pkt.push(64);
    pkt.extend_from_slice(&src.ip().octets());
    pkt.extend_from_slice(&dst.ip().octets());

    pkt.extend_from_slice(&src.port().to_be_bytes());
    pkt.extend_from_slice(&dst.port().to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&ack.to_be_bytes());
    pkt.push(0x50);
    pkt.push(flags);
    pkt.extend_from_slice(&65535u16.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(payload);

    let tcp_csum = tcp_v6_checksum(*src.ip(), *dst.ip(), &pkt[40..]);
    pkt[56..58].copy_from_slice(&tcp_csum.to_be_bytes());
    pkt
}

struct ParsedTcpSegment {
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: Vec<u8>,
}

fn parse_and_verify_tcp_packet(pkt: &[u8]) -> Option<ParsedTcpSegment> {
    let first = *pkt.first()?;
    match first >> 4 {
        4 => {
            if pkt.len() < 40 || pkt[9] != 6 {
                return None;
            }
            let ihl = ((first & 0x0f) as usize) * 4;
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if ihl < 20 || total_len != pkt.len() || total_len < ihl + 20 {
                return None;
            }
            assert_eq!(internet_checksum(&pkt[..ihl]), 0, "invalid IPv4 checksum");
            let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            let tcp = &pkt[ihl..total_len];
            assert_eq!(
                tcp_v4_checksum(src_ip, dst_ip, tcp),
                0,
                "invalid TCPv4 checksum"
            );
            let data_off = ((tcp[12] >> 4) as usize) * 4;
            if data_off < 20 || tcp.len() < data_off {
                return None;
            }
            Some(ParsedTcpSegment {
                src: SocketAddr::new(IpAddr::V4(src_ip), u16::from_be_bytes([tcp[0], tcp[1]])),
                dst: SocketAddr::new(IpAddr::V4(dst_ip), u16::from_be_bytes([tcp[2], tcp[3]])),
                seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
                ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
                flags: tcp[13],
                payload: tcp[data_off..].to_vec(),
            })
        }
        6 => {
            if pkt.len() < 60 || pkt[6] != 6 {
                return None;
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            if 40 + payload_len != pkt.len() {
                return None;
            }
            let mut s_oct = [0u8; 16];
            let mut d_oct = [0u8; 16];
            s_oct.copy_from_slice(&pkt[8..24]);
            d_oct.copy_from_slice(&pkt[24..40]);
            let src_ip = Ipv6Addr::from(s_oct);
            let dst_ip = Ipv6Addr::from(d_oct);
            let tcp = &pkt[40..];
            assert_eq!(
                tcp_v6_checksum(src_ip, dst_ip, tcp),
                0,
                "invalid TCPv6 checksum"
            );
            let data_off = ((tcp[12] >> 4) as usize) * 4;
            if data_off < 20 || tcp.len() < data_off {
                return None;
            }
            Some(ParsedTcpSegment {
                src: SocketAddr::new(IpAddr::V6(src_ip), u16::from_be_bytes([tcp[0], tcp[1]])),
                dst: SocketAddr::new(IpAddr::V6(dst_ip), u16::from_be_bytes([tcp[2], tcp[3]])),
                seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
                ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
                flags: tcp[13],
                payload: tcp[data_off..].to_vec(),
            })
        }
        _ => None,
    }
}

fn spawn_local_tcp_echo_server(bind_addr: &str) -> SocketAddr {
    let std_listener = std::net::TcpListener::bind(bind_addr).expect("bind tcp echo");
    std_listener
        .set_nonblocking(true)
        .expect("set_nonblocking tcp");
    let local_addr = std_listener.local_addr().expect("tcp local_addr");
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("echo rt");
        rt.block_on(async move {
            let listener =
                tokio::net::TcpListener::from_std(std_listener).expect("tokio tcp listener");
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
    });
    local_addr
}

fn spawn_local_udp_echo_server(bind_addr: &str) -> SocketAddr {
    let sock = std::net::UdpSocket::bind(bind_addr).expect("bind udp echo");
    let local_addr = sock.local_addr().expect("udp local_addr");
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            let _ = sock.send_to(&buf[..n], peer);
        }
    });
    local_addr
}

fn recv_next_packet_blocking(ep: &PacketEndpoint, timeout: Duration) -> Vec<u8> {
    let mut buf = vec![0u8; 65_535];
    let (st, n) = ep.recv_packet(&mut buf, Some(timeout));
    assert_eq!(st, PacketStatus::Ok, "expected PacketStatus::Ok, got {st:?}");
    buf.truncate(n);
    buf
}

fn run_raw_tcp_echo_roundtrip(
    ep: &PacketEndpoint,
    client_addr: SocketAddr,
    server_addr: SocketAddr,
    payload: &[u8],
) {
    let mut cli_seq: u32 = 0x2100_0000;
    let mut ip_id: u16 = 0x100;

    let make_seg = |seq: u32, ack: u32, flags: u8, data: &[u8], id: u16| -> Vec<u8> {
        match (client_addr, server_addr) {
            (SocketAddr::V4(c), SocketAddr::V4(s)) => {
                build_ipv4_tcp_segment(c, s, seq, ack, flags, data, id)
            }
            (SocketAddr::V6(c), SocketAddr::V6(s)) => {
                build_ipv6_tcp_segment(c, s, seq, ack, flags, data)
            }
            _ => panic!("mismatched IP families"),
        }
    };

    // 1. Send TCP SYN
    let syn = make_seg(cli_seq, 0, 0x02, &[], ip_id);
    ip_id = ip_id.wrapping_add(1);
    assert_eq!(ep.send_packet(&syn), PacketStatus::Ok);

    // 2. Receive SYN+ACK (raw L3, NO 4-byte Darwin header even on macOS!)
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut srv_next_seq = 0u32;
    let mut syn_acked = false;
    while Instant::now() < deadline {
        let pkt = recv_next_packet_blocking(ep, Duration::from_secs(2));
        if let Some(seg) = parse_and_verify_tcp_packet(&pkt)
            && seg.src == server_addr
            && seg.dst == client_addr
            && (seg.flags & 0x12) == 0x12
        {
            assert_eq!(seg.ack, cli_seq.wrapping_add(1));
            cli_seq = cli_seq.wrapping_add(1);
            srv_next_seq = seg.seq.wrapping_add(1);
            syn_acked = true;
            break;
        }
    }
    assert!(syn_acked, "did not receive TCP SYN+ACK from PacketEndpoint");

    // 3. Complete handshake with ACK, then send payload in 2 chunks
    let ack_pkt = make_seg(cli_seq, srv_next_seq, 0x10, &[], ip_id);
    ip_id = ip_id.wrapping_add(1);
    assert_eq!(ep.send_packet(&ack_pkt), PacketStatus::Ok);

    for chunk in payload.chunks(700) {
        let psh = make_seg(cli_seq, srv_next_seq, 0x18, chunk, ip_id);
        ip_id = ip_id.wrapping_add(1);
        cli_seq = cli_seq.wrapping_add(chunk.len() as u32);
        assert_eq!(ep.send_packet(&psh), PacketStatus::Ok);
    }

    // 4. Collect 100% echoed payload bytes
    let mut collected = Vec::with_capacity(payload.len());
    while collected.len() < payload.len() && Instant::now() < deadline {
        let pkt = recv_next_packet_blocking(ep, Duration::from_secs(2));
        if let Some(seg) = parse_and_verify_tcp_packet(&pkt)
            && seg.src == server_addr
            && seg.dst == client_addr
            && !seg.payload.is_empty()
        {
            if seg.seq == srv_next_seq {
                srv_next_seq = srv_next_seq.wrapping_add(seg.payload.len() as u32);
                collected.extend_from_slice(&seg.payload);
            }
            let ack = make_seg(cli_seq, srv_next_seq, 0x10, &[], ip_id);
            ip_id = ip_id.wrapping_add(1);
            assert_eq!(ep.send_packet(&ack), PacketStatus::Ok);
        }
    }
    assert_eq!(collected, payload, "TCP payload round-trip mismatch");

    // 5. Clean FIN+ACK close handshake so no trailing TCP ACK/FIN remains queued
    let fin = make_seg(cli_seq, srv_next_seq, 0x11, &[], ip_id);
    ip_id = ip_id.wrapping_add(1);
    cli_seq = cli_seq.wrapping_add(1);
    let _ = ep.send_packet(&fin);
    while Instant::now() < deadline {
        let mut buf = vec![0u8; 2048];
        let (st, n) = ep.recv_packet(&mut buf, Some(Duration::from_millis(40)));
        if st != PacketStatus::Ok {
            break;
        }
        if let Some(seg) = parse_and_verify_tcp_packet(&buf[..n])
            && seg.src == server_addr
            && seg.dst == client_addr
            && (seg.flags & 0x01) != 0
        {
            let final_ack = make_seg(cli_seq, seg.seq.wrapping_add(1), 0x10, &[], ip_id);
            let _ = ep.send_packet(&final_ack);
            break;
        }
    }
}

#[test]
fn test_packet_endpoint_raw_l3_ipv4_ipv6_tcp_udp_and_icmp_admin_prohibited_e2e() {
    let tcp_v4_echo = spawn_local_tcp_echo_server("127.0.0.1:0");
    let tcp_v6_echo = spawn_local_tcp_echo_server("[::1]:0");
    let udp_v4_echo = spawn_local_udp_echo_server("127.0.0.1:0");
    let udp_v6_echo = spawn_local_udp_echo_server("[::1]:0");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");

    let ep = PacketEndpoint::new(128, 512 * 1024, 65_535).expect("create PacketEndpoint");

    // Verify blocking recv_packet inside an active Tokio runtime fails fast with Invalid!
    let tokio_guard_status = rt.block_on(async {
        let mut buf = [0u8; 64];
        ep.recv_packet(&mut buf, Some(Duration::from_millis(25)))
    });
    assert_eq!(tokio_guard_status, (PacketStatus::Invalid, 0));

    let tun_handle = rt.block_on(async {
        let resolver = Arc::new(RouterDnsResolver::new(None, None).expect("dns"));
        let sys_dns: Arc<dyn sc_types::DnsResolver> = Arc::new(SystemDnsResolver);

        let direct_cfg = OutboundConfig {
            tag: Some("direct".into()),
            protocol: "freedom".into(),
            ..Default::default()
        };
        let block_cfg = OutboundConfig {
            tag: Some("block".into()),
            protocol: "blackhole".into(),
            ..Default::default()
        };

        let mut outbounds = HashMap::new();
        outbounds.insert(
            "direct".to_string(),
            build_outbound(&direct_cfg, Arc::clone(&sys_dns)).expect("freedom"),
        );
        outbounds.insert(
            "block".to_string(),
            build_outbound(&block_cfg, Arc::clone(&sys_dns)).expect("blackhole"),
        );

        let inbound_cfg = InboundConfig {
            tag: Some("tun-raw".into()),
            protocol: "tun".into(),
            sniffing: Some(SniffingConfig {
                enabled: false,
                ..Default::default()
            }),
            ..Default::default()
        };

        let engine_cfg = EngineConfig {
            inbounds: vec![inbound_cfg.clone()],
            outbounds: vec![direct_cfg, block_cfg],
            routing: Some(RoutingConfig {
                domain_strategy: Some("AsIs".into()),
                rules: vec![RoutingRule {
                    rule_type: Some("field".into()),
                    ip: vec!["203.0.113.250/32".into(), "2001:db8::dead/128".into()],
                    outbound_tag: Some("block".into()),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };

        let router = RouterEngine::new(&engine_cfg, outbounds, Arc::clone(&resolver), None)
            .expect("build router");
        start_inbound_with_packets(&inbound_cfg, Arc::clone(&ep), router, Some(resolver))
            .await
            .expect("start_inbound_with_packets")
    });

    // 1) IPv4 TCP 2 KiB round-trip over raw L3 PacketEndpoint
    let v4_payload: Vec<u8> = (0..2048).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
    run_raw_tcp_echo_roundtrip(
        &ep,
        "198.18.0.2:41001".parse().expect("cli4"),
        tcp_v4_echo,
        &v4_payload,
    );

    // 2) IPv6 TCP 2 KiB round-trip over raw L3 PacketEndpoint
    let v6_payload: Vec<u8> = (0..2048).map(|i| ((i * 73 + 5) & 0xff) as u8).collect();
    run_raw_tcp_echo_roundtrip(
        &ep,
        "[fd00::2]:41002".parse().expect("cli6"),
        tcp_v6_echo,
        &v6_payload,
    );

    // 3) IPv4 UDP & IPv6 UDP round-trip + BufferTooSmall non-destructive peek
    let cli_udp4: SocketAddr = "198.18.0.2:51001".parse().expect("u4");
    let udp4_pkt =
        build_udp_ip_packet(cli_udp4, udp_v4_echo, b"raw-l3-udp4-echo-payload", 0x4401)
            .expect("build u4");
    assert_eq!(ep.send_packet(&udp4_pkt), PacketStatus::Ok);

    // Wait briefly then peek with an intentionally small buffer (12 bytes)
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut peeked_len = 0usize;
    while Instant::now() < deadline {
        let mut tiny = [0u8; 12];
        let (st, needed) = ep.recv_packet(&mut tiny, Some(Duration::from_millis(50)));
        if st == PacketStatus::BufferTooSmall {
            peeked_len = needed;
            break;
        }
    }
    assert_eq!(peeked_len, 28 + b"raw-l3-udp4-echo-payload".len());

    let udp4_reply = recv_next_packet_blocking(&ep, Duration::from_secs(1));
    assert_eq!(udp4_reply.len(), peeked_len);
    assert!(verify_ipv4_udp_checksums(&udp4_reply));
    let (r4_src, r4_dst, r4_pay) = parse_udp_ip_packet(&udp4_reply).expect("parse u4");
    assert_eq!(r4_src, udp_v4_echo);
    assert_eq!(r4_dst, cli_udp4);
    assert_eq!(r4_pay, b"raw-l3-udp4-echo-payload");

    let cli_udp6: SocketAddr = "[fd00::2]:51002".parse().expect("u6");
    let udp6_pkt =
        build_udp_ip_packet(cli_udp6, udp_v6_echo, b"raw-l3-udp6-echo-payload", 0).expect("u6");
    assert_eq!(ep.send_packet(&udp6_pkt), PacketStatus::Ok);
    let udp6_reply = loop {
        let p = recv_next_packet_blocking(&ep, Duration::from_secs(2));
        if let Some((s, d, pay)) = parse_udp_ip_packet(&p)
            && s == udp_v6_echo
            && d == cli_udp6
        {
            assert_eq!(pay, b"raw-l3-udp6-echo-payload");
            break p;
        }
    };
    assert_eq!(udp6_reply[0] >> 4, 6);

    // 4) Blackhole-routed IPv4 UDP & IPv6 UDP synthesize raw L3 ICMPv4/ICMPv6 Admin Prohibited!
    let blk_cli4: SocketAddr = "198.18.0.2:52001".parse().expect("bc4");
    let blk_dst4: SocketAddr = "203.0.113.250:443".parse().expect("bd4");
    let blk_udp4 = build_udp_ip_packet(blk_cli4, blk_dst4, b"blocked-quic-v4", 0x5501).expect("b4");
    assert_eq!(ep.send_packet(&blk_udp4), PacketStatus::Ok);

    let icmp4 = loop {
        let p = recv_next_packet_blocking(&ep, Duration::from_secs(2));
        if (p[0] >> 4) == 4 && p.len() >= 28 && p[9] == 1 {
            break p;
        }
    };
    assert!(verify_ipv4_icmp_checksums(&icmp4));
    assert_eq!(icmp4[20], ICMPV4_TYPE_DEST_UNREACHABLE);
    assert_eq!(icmp4[21], ICMPV4_CODE_ADMIN_PROHIBITED);
    assert_eq!(&icmp4[12..16], &[203, 0, 113, 250]);
    assert_eq!(&icmp4[16..20], &[198, 18, 0, 2]);
    assert_eq!(&icmp4[28..], &blk_udp4[..]);

    let blk_cli6: SocketAddr = "[fd00::2]:52002".parse().expect("bc6");
    let blk_dst6: SocketAddr = "[2001:db8::dead]:443".parse().expect("bd6");
    let blk_udp6 = build_udp_ip_packet(blk_cli6, blk_dst6, b"blocked-quic-v6", 0).expect("b6");
    assert_eq!(ep.send_packet(&blk_udp6), PacketStatus::Ok);

    let icmp6 = loop {
        let p = recv_next_packet_blocking(&ep, Duration::from_secs(2));
        if (p[0] >> 4) == 6 && p.len() >= 48 && p[6] == 58 {
            break p;
        }
    };
    assert!(verify_ipv6_icmp_checksum(&icmp6));
    assert_eq!(icmp6[40], ICMPV6_TYPE_DEST_UNREACHABLE);
    assert_eq!(icmp6[41], ICMPV6_CODE_ADMIN_PROHIBITED);
    assert_eq!(
        &icmp6[8..24],
        &"2001:db8::dead".parse::<Ipv6Addr>().expect("ip6").octets()
    );
    assert_eq!(
        &icmp6[24..40],
        &"fd00::2".parse::<Ipv6Addr>().expect("ip6").octets()
    );
    assert_eq!(&icmp6[48..], &blk_udp6[..]);

    // 5) Shutdown closes PacketEndpoint automatically and wakes blocked receivers
    let ep_waiter = Arc::clone(&ep);
    let waiter_jh = std::thread::spawn(move || {
        let mut buf = [0u8; 128];
        ep_waiter.recv_packet(&mut buf, Some(Duration::from_secs(5)))
    });
    std::thread::sleep(Duration::from_millis(25));
    rt.block_on(tun_handle.shutdown());
    assert!(ep.is_closed());
    assert_eq!(waiter_jh.join().expect("waiter join"), (PacketStatus::Closed, 0));
}

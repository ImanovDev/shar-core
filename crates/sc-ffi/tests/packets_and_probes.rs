//! C FFI raw packet bridge (`sc_engine_start_with_packets`, `sc_engine_stop`, `sc_packet_*`)
//! and Apple `<dns_sd.h>` physical interface DNS & probe hardening tests.

use std::ffi::{CStr, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::raw::c_char;
use std::time::{Duration, Instant};

use sharcore::{
    SC_PACKET_BUFFER_TOO_SMALL, SC_PACKET_CLOSED, SC_PACKET_EMPTY, SC_PACKET_FULL,
    SC_PACKET_INVALID, SC_PACKET_OK, SC_PACKET_TOO_LARGE, ScPacketEndpoint,
    sc_engine_free_str, sc_engine_invoke, sc_engine_start_with_packets, sc_engine_stop,
    sc_packet_close, sc_packet_free, sc_packet_output_dropped, sc_packet_recv, sc_packet_send,
};
use sc_tun::icmp_reject::{
    ICMPV4_CODE_ADMIN_PROHIBITED, ICMPV4_TYPE_DEST_UNREACHABLE, ICMPV6_CODE_ADMIN_PROHIBITED,
    ICMPV6_TYPE_DEST_UNREACHABLE, verify_ipv4_icmp_checksums, verify_ipv6_icmp_checksum,
};
use sc_tun::utun::{
    build_udp_ip_packet, internet_checksum, parse_udp_ip_packet, verify_ipv4_udp_checksums,
};
use serde_json::{Value, json};

fn invoke_api(method: &str, payload: Option<Value>) -> Value {
    let req = json!({
        "apiVersion": 3,
        "method": method,
        "payload": payload.unwrap_or(Value::Null),
    });
    let c_req = CString::new(req.to_string()).expect("c_req");
    let raw = unsafe { sc_engine_invoke(c_req.as_ptr()) };
    assert!(!raw.is_null());
    let text = unsafe { CStr::from_ptr(raw) }
        .to_str()
        .expect("utf8")
        .to_owned();
    unsafe {
        sc_engine_free_str(raw);
    }
    serde_json::from_str(&text).expect("json envelope")
}

fn take_c_error(err_ptr: *mut c_char) -> String {
    if err_ptr.is_null() {
        return String::new();
    }
    let s = unsafe { CStr::from_ptr(err_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe {
        sc_engine_free_str(err_ptr);
    }
    s
}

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
    pkt.push(0x50);
    pkt.push(flags);
    pkt.extend_from_slice(&65535u16.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&[0x00, 0x00]);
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

fn parse_tcp_packet(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr, u32, u32, u8, Vec<u8>)> {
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
            let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            let tcp = &pkt[ihl..];
            let data_off = ((tcp[12] >> 4) as usize) * 4;
            if data_off < 20 || tcp.len() < data_off {
                return None;
            }
            Some((
                SocketAddr::new(IpAddr::V4(src_ip), u16::from_be_bytes([tcp[0], tcp[1]])),
                SocketAddr::new(IpAddr::V4(dst_ip), u16::from_be_bytes([tcp[2], tcp[3]])),
                u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
                u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
                tcp[13],
                tcp[data_off..].to_vec(),
            ))
        }
        6 => {
            if pkt.len() < 60 || pkt[6] != 6 {
                return None;
            }
            let mut s_oct = [0u8; 16];
            let mut d_oct = [0u8; 16];
            s_oct.copy_from_slice(&pkt[8..24]);
            d_oct.copy_from_slice(&pkt[24..40]);
            let tcp = &pkt[40..];
            let data_off = ((tcp[12] >> 4) as usize) * 4;
            if data_off < 20 || tcp.len() < data_off {
                return None;
            }
            Some((
                SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(s_oct)),
                    u16::from_be_bytes([tcp[0], tcp[1]]),
                ),
                SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(d_oct)),
                    u16::from_be_bytes([tcp[2], tcp[3]]),
                ),
                u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
                u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
                tcp[13],
                tcp[data_off..].to_vec(),
            ))
        }
        _ => None,
    }
}

fn spawn_tcp_echo(bind_addr: &str) -> SocketAddr {
    let listener = std::net::TcpListener::bind(bind_addr).expect("bind tcp echo");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("local_addr");
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = s.shutdown().await;
                });
            }
        });
    });
    addr
}

fn spawn_udp_echo(bind_addr: &str) -> SocketAddr {
    let sock = std::net::UdpSocket::bind(bind_addr).expect("bind udp echo");
    let addr = sock.local_addr().expect("local_addr");
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            let _ = sock.send_to(&buf[..n], peer);
        }
    });
    addr
}

fn spawn_http_204_server() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind http 204");
    let addr = listener.local_addr().expect("local_addr");
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        while let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
            let _ = stream.flush();
        }
    });
    addr
}

fn ffi_recv_blocking(ep: *const ScPacketEndpoint, timeout_ms: u32) -> Vec<u8> {
    let mut buf = vec![0u8; 65_535];
    let mut out_len = 0usize;
    let rc = unsafe {
        sc_packet_recv(
            ep,
            buf.as_mut_ptr(),
            buf.len(),
            &raw mut out_len,
            timeout_ms,
        )
    };
    assert_eq!(rc, SC_PACKET_OK, "expected SC_PACKET_OK, got {rc}");
    buf.truncate(out_len);
    buf
}

fn ffi_tcp_echo_roundtrip(
    ep: *const ScPacketEndpoint,
    client_sa: SocketAddr,
    server_sa: SocketAddr,
    payload: &[u8],
) {
    let mut cli_seq: u32 = 0x5500_0000;
    let mut ip_id: u16 = 0x900;

    let craft = |seq: u32, ack: u32, flags: u8, body: &[u8], id: u16| -> Vec<u8> {
        match (client_sa, server_sa) {
            (SocketAddr::V4(c), SocketAddr::V4(s)) => {
                build_ipv4_tcp_segment(c, s, seq, ack, flags, body, id)
            }
            (SocketAddr::V6(c), SocketAddr::V6(s)) => {
                build_ipv6_tcp_segment(c, s, seq, ack, flags, body)
            }
            _ => panic!("family mismatch"),
        }
    };

    let syn = craft(cli_seq, 0, 0x02, &[], ip_id);
    ip_id = ip_id.wrapping_add(1);
    assert_eq!(
        unsafe { sc_packet_send(ep, syn.as_ptr(), syn.len()) },
        SC_PACKET_OK
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut srv_seq = 0u32;
    let mut got_syn_ack = false;
    while Instant::now() < deadline {
        let pkt = ffi_recv_blocking(ep, 2000);
        if let Some((s, d, seq, ack, flags, _)) = parse_tcp_packet(&pkt)
            && s == server_sa
            && d == client_sa
            && (flags & 0x12) == 0x12
        {
            assert_eq!(ack, cli_seq.wrapping_add(1));
            cli_seq = cli_seq.wrapping_add(1);
            srv_seq = seq.wrapping_add(1);
            got_syn_ack = true;
            break;
        }
    }
    assert!(got_syn_ack, "missing TCP SYN+ACK over sc_packet_recv");

    let ack = craft(cli_seq, srv_seq, 0x10, &[], ip_id);
    ip_id = ip_id.wrapping_add(1);
    assert_eq!(
        unsafe { sc_packet_send(ep, ack.as_ptr(), ack.len()) },
        SC_PACKET_OK
    );

    for chunk in payload.chunks(600) {
        let psh = craft(cli_seq, srv_seq, 0x18, chunk, ip_id);
        ip_id = ip_id.wrapping_add(1);
        cli_seq = cli_seq.wrapping_add(chunk.len() as u32);
        assert_eq!(
            unsafe { sc_packet_send(ep, psh.as_ptr(), psh.len()) },
            SC_PACKET_OK
        );
    }

    let mut received = Vec::with_capacity(payload.len());
    while received.len() < payload.len() && Instant::now() < deadline {
        let pkt = ffi_recv_blocking(ep, 2000);
        if let Some((s, d, seq, _, _, seg_data)) = parse_tcp_packet(&pkt)
            && s == server_sa
            && d == client_sa
            && !seg_data.is_empty()
        {
            if seq == srv_seq {
                srv_seq = srv_seq.wrapping_add(seg_data.len() as u32);
                received.extend_from_slice(&seg_data);
            }
            let ack_seg = craft(cli_seq, srv_seq, 0x10, &[], ip_id);
            ip_id = ip_id.wrapping_add(1);
            assert_eq!(
                unsafe { sc_packet_send(ep, ack_seg.as_ptr(), ack_seg.len()) },
                SC_PACKET_OK
            );
        }
    }
    assert_eq!(received, payload);

    let fin = craft(cli_seq, srv_seq, 0x11, &[], ip_id);
    ip_id = ip_id.wrapping_add(1);
    cli_seq = cli_seq.wrapping_add(1);
    let _ = unsafe { sc_packet_send(ep, fin.as_ptr(), fin.len()) };
    while Instant::now() < deadline {
        let mut buf = vec![0u8; 2048];
        let mut out_len = 0usize;
        let rc = unsafe {
            sc_packet_recv(ep, buf.as_mut_ptr(), buf.len(), &raw mut out_len, 40)
        };
        if rc != SC_PACKET_OK {
            break;
        }
        if let Some((s, d, seq, _, flags, _)) = parse_tcp_packet(&buf[..out_len])
            && s == server_sa
            && d == client_sa
            && (flags & 0x01) != 0
        {
            let final_ack = craft(cli_seq, seq.wrapping_add(1), 0x10, &[], ip_id);
            let _ = unsafe { sc_packet_send(ep, final_ack.as_ptr(), final_ack.len()) };
            break;
        }
    }
}

#[test]
fn test_c_ffi_packets_e2e_bounds_icmp_and_physical_dns_probes() {
    // Ensure clean initial state
    sc_engine_stop();

    let tcp4_echo = spawn_tcp_echo("127.0.0.1:0");
    let tcp6_echo = spawn_tcp_echo("[::1]:0");
    let udp4_echo = spawn_udp_echo("127.0.0.1:0");
    let udp6_echo = spawn_udp_echo("[::1]:0");

    let cfg = json!({
        "inbounds": [
            {
                "tag": "packet-tun",
                "protocol": "tun",
                "sniffing": { "enabled": false }
            }
        ],
        "outbounds": [
            { "tag": "proxy", "protocol": "freedom", "settings": {} },
            { "tag": "filter-block", "protocol": "blackhole", "settings": {} }
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {
                    "type": "field",
                    "ip": ["203.0.113.250/32", "2001:db8::dead/128"],
                    "outboundTag": "filter-block"
                }
            ]
        }
    });
    let cfg_str = cfg.to_string();

    // A) Unknown tun_tag must fail cleanly and populate out_error
    {
        let bad_tag = CString::new("missing-tun").expect("cstr");
        let mut ep_out: *mut ScPacketEndpoint = std::ptr::null_mut();
        let mut err_out: *mut c_char = std::ptr::null_mut();
        let ok = unsafe {
            sc_engine_start_with_packets(
                cfg_str.as_ptr().cast(),
                cfg_str.len(),
                bad_tag.as_ptr(),
                64,
                256 * 1024,
                &raw mut ep_out,
                &raw mut err_out,
            )
        };
        assert!(!ok);
        assert!(ep_out.is_null());
        let err_msg = take_c_error(err_out);
        assert!(
            err_msg.contains("not found"),
            "expected tun_tag not found error, got: {err_msg}"
        );
    }

    // B) Calling sc_engine_start_with_packets from inside a Tokio runtime must fail cleanly
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async {
            let mut ep_out: *mut ScPacketEndpoint = std::ptr::null_mut();
            let mut err_out: *mut c_char = std::ptr::null_mut();
            let ok = unsafe {
                sc_engine_start_with_packets(
                    cfg_str.as_ptr().cast(),
                    cfg_str.len(),
                    std::ptr::null(),
                    64,
                    256 * 1024,
                    &raw mut ep_out,
                    &raw mut err_out,
                )
            };
            assert!(!ok);
            assert!(ep_out.is_null());
            let err_msg = take_c_error(err_out);
            assert!(
                err_msg.contains("Tokio runtime"),
                "expected Tokio runtime guard error, got: {err_msg}"
            );
        });
    }

    // C) Start singleton instance with empty/NULL tun_tag (auto-binds sole `tun` inbound)
    let mut ep: *mut ScPacketEndpoint = std::ptr::null_mut();
    let mut err_out: *mut c_char = std::ptr::null_mut();
    let started = unsafe {
        sc_engine_start_with_packets(
            cfg_str.as_ptr().cast(),
            cfg_str.len(),
            std::ptr::null(),
            128,
            512 * 1024,
            &raw mut ep,
            &raw mut err_out,
        )
    };
    assert!(started, "start failed: {}", take_c_error(err_out));
    assert!(!ep.is_null());
    assert_eq!(invoke_api("getXrayState", None)["data"]["running"], true);

    // Null & malformed header & Tokio blocking recv checks
    assert_eq!(
        unsafe { sc_packet_send(std::ptr::null(), [0x45u8; 20].as_ptr(), 20) },
        SC_PACKET_INVALID
    );
    assert_eq!(
        unsafe { sc_packet_send(ep, std::ptr::null(), 20) },
        SC_PACKET_INVALID
    );
    assert_eq!(
        unsafe { sc_packet_send(ep, [0x45u8; 10].as_ptr(), 10) },
        SC_PACKET_INVALID
    );
    // IPv4 IHL == 4 (< 5) and mismatched total_len
    let mut bad_ihl = [0u8; 20];
    bad_ihl[0] = 0x44;
    bad_ihl[3] = 20;
    assert_eq!(
        unsafe { sc_packet_send(ep, bad_ihl.as_ptr(), bad_ihl.len()) },
        SC_PACKET_INVALID
    );
    let mut bad_v6_len = [0u8; 40];
    bad_v6_len[0] = 0x60;
    bad_v6_len[5] = 12; // claims 40 + 12 = 52 != 40
    assert_eq!(
        unsafe { sc_packet_send(ep, bad_v6_len.as_ptr(), bad_v6_len.len()) },
        SC_PACKET_INVALID
    );
    let oversized = vec![0x45u8; 70_000];
    assert_eq!(
        unsafe { sc_packet_send(ep, oversized.as_ptr(), oversized.len()) },
        SC_PACKET_TOO_LARGE
    );

    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        let ep_addr = ep as usize;
        rt.block_on(async move {
            let mut buf = [0u8; 64];
            let mut out_len = 99usize;
            let rc = unsafe {
                sc_packet_recv(
                    ep_addr as *const ScPacketEndpoint,
                    buf.as_mut_ptr(),
                    buf.len(),
                    &raw mut out_len,
                    50,
                )
            };
            assert_eq!(rc, SC_PACKET_INVALID);
            assert_eq!(out_len, 0);
        });
    }

    // D) Full raw-packet E2E: IPv4 TCP, IPv6 TCP, IPv4 UDP, IPv6 UDP -> freedom -> loopback echo!
    let tcp4_payload: Vec<u8> = (0..1800).map(|i| ((i * 19 + 3) & 0xff) as u8).collect();
    ffi_tcp_echo_roundtrip(
        ep,
        "10.200.0.2:43001".parse().expect("c4"),
        tcp4_echo,
        &tcp4_payload,
    );

    let tcp6_payload: Vec<u8> = (0..1800).map(|i| ((i * 29 + 7) & 0xff) as u8).collect();
    ffi_tcp_echo_roundtrip(
        ep,
        "[fd00::10]:43002".parse().expect("c6"),
        tcp6_echo,
        &tcp6_payload,
    );

    let cli_u4: SocketAddr = "10.200.0.2:53001".parse().expect("u4");
    let u4_pkt =
        build_udp_ip_packet(cli_u4, udp4_echo, b"ffi-udp-v4-roundtrip", 0x6101).expect("u4");
    assert_eq!(
        unsafe { sc_packet_send(ep, u4_pkt.as_ptr(), u4_pkt.len()) },
        SC_PACKET_OK
    );

    // Non-destructive SC_PACKET_BUFFER_TOO_SMALL peek before full dequeue
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut needed_len = 0usize;
    while Instant::now() < deadline {
        let mut small = [0u8; 10];
        let mut out_n = 0usize;
        let rc = unsafe {
            sc_packet_recv(
                ep,
                small.as_mut_ptr(),
                small.len(),
                &raw mut out_n,
                50,
            )
        };
        if rc == SC_PACKET_BUFFER_TOO_SMALL {
            needed_len = out_n;
            break;
        }
    }
    assert_eq!(needed_len, 28 + b"ffi-udp-v4-roundtrip".len());

    let u4_reply = ffi_recv_blocking(ep, 1000);
    assert_eq!(u4_reply.len(), needed_len);
    assert!(verify_ipv4_udp_checksums(&u4_reply));
    let (s4, d4, p4) = parse_udp_ip_packet(&u4_reply).expect("parse u4");
    assert_eq!(s4, udp4_echo);
    assert_eq!(d4, cli_u4);
    assert_eq!(p4, b"ffi-udp-v4-roundtrip");

    let cli_u6: SocketAddr = "[fd00::10]:53002".parse().expect("u6");
    let u6_pkt = build_udp_ip_packet(cli_u6, udp6_echo, b"ffi-udp-v6-roundtrip", 0).expect("u6");
    assert_eq!(
        unsafe { sc_packet_send(ep, u6_pkt.as_ptr(), u6_pkt.len()) },
        SC_PACKET_OK
    );
    loop {
        let pkt = ffi_recv_blocking(ep, 2000);
        if let Some((s6, d6, p6)) = parse_udp_ip_packet(&pkt)
            && s6 == udp6_echo
            && d6 == cli_u6
        {
            assert_eq!(p6, b"ffi-udp-v6-roundtrip");
            break;
        }
    }

    // E) Blocked IPv4 & IPv6 UDP -> ICMPv4 (3, 13) & ICMPv6 (1, 1) + queryBlocked count == 2!
    let blk4 = build_udp_ip_packet(
        "10.200.0.2:54001".parse().expect("bc4"),
        "203.0.113.250:443".parse().expect("bd4"),
        b"blocked-v4-udp",
        0x7101,
    )
    .expect("blk4");
    assert_eq!(
        unsafe { sc_packet_send(ep, blk4.as_ptr(), blk4.len()) },
        SC_PACKET_OK
    );
    let rx_icmp4 = loop {
        let pkt = ffi_recv_blocking(ep, 2000);
        if (pkt[0] >> 4) == 4 && pkt.len() >= 28 && pkt[9] == 1 {
            break pkt;
        }
    };
    assert!(verify_ipv4_icmp_checksums(&rx_icmp4));
    assert_eq!(rx_icmp4[20], ICMPV4_TYPE_DEST_UNREACHABLE);
    assert_eq!(rx_icmp4[21], ICMPV4_CODE_ADMIN_PROHIBITED);

    let blk6 = build_udp_ip_packet(
        "[fd00::10]:54002".parse().expect("bc6"),
        "[2001:db8::dead]:443".parse().expect("bd6"),
        b"blocked-v6-udp",
        0,
    )
    .expect("blk6");
    assert_eq!(
        unsafe { sc_packet_send(ep, blk6.as_ptr(), blk6.len()) },
        SC_PACKET_OK
    );
    let rx_icmp6 = loop {
        let pkt = ffi_recv_blocking(ep, 2000);
        if (pkt[0] >> 4) == 6 && pkt.len() >= 48 && pkt[6] == 58 {
            break pkt;
        }
    };
    assert!(verify_ipv6_icmp_checksum(&rx_icmp6));
    assert_eq!(rx_icmp6[40], ICMPV6_TYPE_DEST_UNREACHABLE);
    assert_eq!(rx_icmp6[41], ICMPV6_CODE_ADMIN_PROHIBITED);

    let stats_resp = invoke_api("queryStats", None);
    assert_eq!(stats_resp["success"], true);
    let proxy_stat = stats_resp["data"]["outbounds"]
        .as_array()
        .expect("stats outbounds")
        .iter()
        .find(|o| o["tag"] == "proxy")
        .expect("proxy entry");
    assert!(proxy_stat["uplink"].as_u64().unwrap_or(0) >= 3600);
    assert!(proxy_stat["downlink"].as_u64().unwrap_or(0) >= 3600);

    let blocked_resp = invoke_api("queryBlocked", None);
    assert_eq!(blocked_resp["success"], true);
    let fb_count = blocked_resp["data"]["outbounds"]
        .as_array()
        .expect("outbounds array")
        .iter()
        .find(|o| o["tag"] == "filter-block")
        .and_then(|o| o["count"].as_u64())
        .unwrap_or(0);
    assert_eq!(fb_count, 2);

    // F) Stop via `stopXray` invoke -> closes queues (`SC_PACKET_CLOSED`) while handle stays valid until `sc_packet_free`!
    let stop_resp = invoke_api("stopXray", None);
    assert_eq!(stop_resp["success"], true);

    let mut post_stop_buf = [0u8; 128];
    let mut post_stop_len = 0usize;
    assert_eq!(
        unsafe {
            sc_packet_recv(
                ep,
                post_stop_buf.as_mut_ptr(),
                post_stop_buf.len(),
                &raw mut post_stop_len,
                0,
            )
        },
        SC_PACKET_CLOSED
    );
    assert_eq!(
        unsafe { sc_packet_send(ep, u4_pkt.as_ptr(), u4_pkt.len()) },
        SC_PACKET_CLOSED
    );
    unsafe {
        sc_packet_close(ep);
        sc_packet_free(ep);
    }

    // G) Tiny queue bounds (`max_packets = 2, max_bytes = 96`): test `SC_PACKET_FULL`,
    //    `sc_packet_output_dropped`, and `sc_engine_stop()`!
    let c_tag = CString::new("packet-tun").expect("c_tag");
    let mut small_ep: *mut ScPacketEndpoint = std::ptr::null_mut();
    let mut small_err: *mut c_char = std::ptr::null_mut();
    let ok2 = unsafe {
        sc_engine_start_with_packets(
            cfg_str.as_ptr().cast(),
            cfg_str.len(),
            c_tag.as_ptr(),
            2,
            96,
            &raw mut small_ep,
            &raw mut small_err,
        )
    };
    assert!(ok2, "start small_ep failed: {}", take_c_error(small_err));

    // Send two 40-byte UDP echo packets -> wait for echo replies -> send two more without draining egress
    // so egress tail-drops and increments `sc_packet_output_dropped`!
    let small_u4 = build_udp_ip_packet(
        "10.200.0.2:55001".parse().expect("su4"),
        udp4_echo,
        &[0x5a; 12], // 28 + 12 = 40B
        0x8001,
    )
    .expect("small_u4");
    for _ in 0..2 {
        assert_eq!(
            unsafe { sc_packet_send(small_ep, small_u4.as_ptr(), small_u4.len()) },
            SC_PACKET_OK
        );
    }
    std::thread::sleep(Duration::from_millis(80));
    for _ in 0..3 {
        let _ = unsafe { sc_packet_send(small_ep, small_u4.as_ptr(), small_u4.len()) };
    }
    let drop_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < drop_deadline && unsafe { sc_packet_output_dropped(small_ep) } == 0 {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        unsafe { sc_packet_output_dropped(small_ep) } > 0,
        "expected sc_packet_output_dropped > 0 when egress queue is full"
    );

    // Drain both queued egress packets, confirm SC_PACKET_EMPTY on 0ms poll, then test ingress SC_PACKET_FULL
    let _ = ffi_recv_blocking(small_ep, 500);
    let _ = ffi_recv_blocking(small_ep, 500);
    let mut empty_buf = [0u8; 128];
    let mut empty_n = 0usize;
    assert_eq!(
        unsafe {
            sc_packet_recv(
                small_ep,
                empty_buf.as_mut_ptr(),
                empty_buf.len(),
                &raw mut empty_n,
                0,
            )
        },
        SC_PACKET_EMPTY
    );

    // Test `sc_engine_stop()` immediately waking a blocked `sc_packet_recv(..., 5000)` thread
    // and closing queues while handle remains valid until `sc_packet_free`!
    let waiter_ep_addr = small_ep as usize;
    let waiter_started = Instant::now();
    let waiter_jh = std::thread::spawn(move || {
        let mut wbuf = [0u8; 128];
        let mut wn = 0usize;
        unsafe {
            sc_packet_recv(
                waiter_ep_addr as *const ScPacketEndpoint,
                wbuf.as_mut_ptr(),
                wbuf.len(),
                &raw mut wn,
                5_000,
            )
        }
    });
    std::thread::sleep(Duration::from_millis(25));
    sc_engine_stop();
    assert_eq!(waiter_jh.join().expect("waiter thread"), SC_PACKET_CLOSED);
    assert!(
        waiter_started.elapsed() < Duration::from_secs(2),
        "sc_engine_stop must wake blocked sc_packet_recv immediately"
    );
    assert_eq!(invoke_api("getXrayState", None)["data"]["running"], false);
    assert_eq!(
        unsafe {
            sc_packet_recv(
                small_ep,
                empty_buf.as_mut_ptr(),
                empty_buf.len(),
                &raw mut empty_n,
                0,
            )
        },
        SC_PACKET_CLOSED
    );
    unsafe {
        sc_packet_free(small_ep);
    }
    // Safe idempotent no-op when already stopped
    sc_engine_stop();

    // H) Direct `PacketEndpoint` ingress `SC_PACKET_FULL` on `max_packets` & `max_bytes`
    //    (tested deterministically without racing background drain) + Probe Hardening & Apple Physical DNS!
    {
        let direct_ep = sc_tun::PacketEndpoint::new(2, 90, 1500).expect("direct_ep");
        assert_eq!(
            direct_ep.send_packet(&small_u4) as i32,
            SC_PACKET_OK
        );
        assert_eq!(
            direct_ep.send_packet(&small_u4) as i32,
            SC_PACKET_OK
        );
        assert_eq!(
            direct_ep.send_packet(&small_u4) as i32,
            SC_PACKET_FULL
        );
        let _ = direct_ep.stack_try_recv();
        let pkt_60b = build_udp_ip_packet(
            "10.200.0.2:55001".parse().expect("su4"),
            udp4_echo,
            &[0x7b; 32], // 28 + 32 = 60B; 40 + 60 = 100 > 90 -> SC_PACKET_FULL by max_bytes!
            0x8002,
        )
        .expect("pkt_60b");
        assert_eq!(
            direct_ep.send_packet(&pkt_60b) as i32,
            SC_PACKET_FULL
        );
    }

    // I) Probe Hardening: "more than 128 configs" error text & virtual tunnel interface rejection!
    let probe_item_json = json!({
        "outbounds": [{ "tag": "proxy", "protocol": "freedom", "settings": {} }]
    })
    .to_string();

    let items_129: Vec<Value> = (0..129)
        .map(|i| json!({ "xrayJson": probe_item_json, "outboundTag": "proxy", "group": i }))
        .collect();
    let over_128 = invoke_api(
        "pingStreamStart",
        Some(json!({
            "configs": items_129,
            "timeout": 2,
            "concurrency": 4,
            "url": "http://127.0.0.1:80/generate_204"
        })),
    );
    assert_eq!(over_128["success"], false);
    assert_eq!(
        over_128["error"],
        "ping stream contains more than 128 configs"
    );

    for tunnel_if in ["utun0", "UTUN3", "tun0", "tap1", "ppp0", "ipsec0", "wg0"] {
        let rej_batch = invoke_api(
            "pingBatch",
            Some(json!({
                "configs": [{ "xrayJson": probe_item_json, "outboundTag": "proxy" }],
                "timeout": 2,
                "url": "http://127.0.0.1:80/generate_204",
                "interface": tunnel_if
            })),
        );
        assert_eq!(rej_batch["success"], false);
        assert!(
            rej_batch["error"]
                .as_str()
                .unwrap_or("")
                .contains("refusing to probe over virtual tunnel interface"),
            "expected virtual tunnel rejection for {tunnel_if}, got: {rej_batch}"
        );

        let rej_stream = invoke_api(
            "pingStreamStart",
            Some(json!({
                "configs": [{ "xrayJson": probe_item_json, "outboundTag": "proxy", "group": 1 }],
                "timeout": 2,
                "concurrency": 2,
                "url": "http://127.0.0.1:80/generate_204",
                "interface": tunnel_if
            })),
        );
        assert_eq!(rej_stream["success"], false);
        assert!(
            rej_stream["error"]
                .as_str()
                .unwrap_or("")
                .contains("refusing to probe over virtual tunnel interface"),
            "expected virtual tunnel stream rejection for {tunnel_if}, got: {rej_stream}"
        );
    }

    // Individual config's `sockopt.interface = "utun0"` must also be rejected!
    let sockopt_utun_cfg = json!({
        "outbounds": [{
            "tag": "proxy",
            "protocol": "freedom",
            "streamSettings": { "sockopt": { "interface": "utun0" } }
        }]
    })
    .to_string();
    let per_item_rej = invoke_api(
        "pingBatch",
        Some(json!({
            "configs": [{ "xrayJson": sockopt_utun_cfg, "outboundTag": "proxy" }],
            "timeout": 2,
            "url": "http://127.0.0.1:80/generate_204"
        })),
    );
    assert_eq!(per_item_rej["success"], true);
    assert_eq!(per_item_rej["data"]["results"][0]["success"], false);
    assert!(
        per_item_rej["data"]["results"][0]["error"]
            .as_str()
            .unwrap_or("")
            .contains("refusing to probe over virtual tunnel interface")
    );

    // Nonexistent physical interface `en999` fails cleanly in `pingBatch`!
    let http_srv = spawn_http_204_server();
    let probe_url = format!("http://localhost:{}/generate_204", http_srv.port());

    let missing_if_batch = invoke_api(
        "pingBatch",
        Some(json!({
            "configs": [{ "xrayJson": probe_item_json, "outboundTag": "proxy" }],
            "timeout": 2,
            "url": probe_url,
            "interface": "en999"
        })),
    );
    assert_eq!(missing_if_batch["success"], true);
    assert_eq!(missing_if_batch["data"]["results"][0]["success"], false);

    // Live physical/loopback interface `lo0` succeeds end-to-end via `PhysicalInterfaceDnsResolver` + `IP_BOUND_IF`
    // across `pingBatch` AND `pingStreamStart`/`pingStreamPoll`!
    let lo_batch = invoke_api(
        "pingBatch",
        Some(json!({
            "configs": [{ "xrayJson": probe_item_json, "outboundTag": "proxy" }],
            "timeout": 3,
            "url": probe_url,
            "interface": "lo0"
        })),
    );
    assert_eq!(lo_batch["success"], true, "lo_batch failed: {lo_batch}");
    assert_eq!(
        lo_batch["data"]["results"][0]["success"], true,
        "lo0 physical probe must succeed: {lo_batch}"
    );

    let lo_stream_start = invoke_api(
        "pingStreamStart",
        Some(json!({
            "configs": [{ "xrayJson": probe_item_json, "outboundTag": "proxy", "group": 1 }],
            "timeout": 3,
            "concurrency": 2,
            "url": probe_url,
            "interface": "lo0"
        })),
    );
    assert_eq!(lo_stream_start["success"], true, "lo_stream_start: {lo_stream_start}");
    let stream_id = lo_stream_start["data"]["id"]
        .as_str()
        .expect("stream id")
        .to_string();
    let stream_deadline = Instant::now() + Duration::from_secs(3);
    let mut stream_done_ok = false;
    while Instant::now() < stream_deadline {
        let poll_res = invoke_api("pingStreamPoll", Some(json!({ "id": stream_id })));
        assert_eq!(poll_res["success"], true);
        if poll_res["data"]["finished"] == true {
            stream_done_ok = poll_res["data"]["results"][0]["success"] == true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(stream_done_ok, "pingStream over interface lo0 must finish with success=true");

    #[cfg(target_vendor = "apple")]
    {
        use sharcore::physical_dns::PhysicalInterfaceDnsResolver;
        use sc_types::DnsResolver;

        // Reject virtual tunnel & nonexistent interface directly on `PhysicalInterfaceDnsResolver::new`
        let utun_err = PhysicalInterfaceDnsResolver::new("utun0")
            .expect_err("utun0 must fail")
            .to_string();
        assert!(utun_err.contains("refusing to probe over virtual tunnel interface"));

        let en999_err = PhysicalInterfaceDnsResolver::new("en999")
            .expect_err("en999 must fail")
            .to_string();
        assert!(en999_err.contains("en999"));

        let resolver = PhysicalInterfaceDnsResolver::new("lo0")
            .expect("lo0 resolver")
            .with_timeout(Duration::from_secs(2));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("dns test rt");
        rt.block_on(async {
            // 1. Literal IPs & localhost
            assert_eq!(
                resolver.resolve("127.0.0.1").await.expect("v4 lit"),
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
            );
            assert_eq!(
                resolver.resolve("[::1]").await.expect("v6 lit"),
                vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]
            );
            let lh = resolver.resolve("localhost").await.expect("localhost");
            assert!(lh.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
            assert!(lh.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)));

            // 2. Reject `.onion`
            assert!(resolver.resolve("hiddenservice.onion").await.is_err());

            // 3. Real `<dns_sd.h>` `DNSServiceGetAddrInfo` C FFI lookup on `lo0` for `/etc/hosts` `broadcasthost`!
            let bcast_ips = resolver
                .resolve("broadcasthost")
                .await
                .expect("DNSServiceGetAddrInfo must resolve broadcasthost from /etc/hosts on lo0");
            assert!(
                bcast_ips.contains(&IpAddr::V4(Ipv4Addr::BROADCAST)),
                "expected 255.255.255.255 from DNSServiceGetAddrInfo, got: {bcast_ips:?}"
            );
        });
    }
}

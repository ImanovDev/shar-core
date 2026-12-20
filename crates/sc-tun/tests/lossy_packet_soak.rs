//! Deterministic 5% packet-loss + 5% reordering stress test over raw L3 `PacketEndpoint`,
//! driving a real `smoltcp` v0.14 client TCP/IP stack (4 concurrent IPv4/IPv6 streams x 64 KiB
//! + concurrent UDP datagrams) through `sc-tun` into local TCP/UDP echo servers.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sc_proto::build_outbound;
use sc_router::dns::RouterDnsResolver;
use sc_router::router::RouterEngine;
use sc_tun::utun::{build_udp_ip_packet, parse_udp_ip_packet};
use sc_tun::{PacketEndpoint, PacketStatus, start_inbound_with_packets};
use sc_types::SystemDnsResolver;
use sc_types::config::{EngineConfig, InboundConfig, OutboundConfig};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

struct ClientMemDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl ClientMemDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu,
        }
    }
}

struct VecRxToken(Vec<u8>);
impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for VecTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for ClientMemDevice {
    type RxToken<'a> = VecRxToken;
    type TxToken<'a> = VecTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// Deterministic xorshift64 PRNG so loss/reordering patterns are 100% reproducible.
struct LcgRng(u64);
impl LcgRng {
    fn next_u32(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        (x >> 16) as u32
    }
}

/// Returns true if the packet is a TCP data segment (has non-empty TCP payload, not pure SYN/FIN/ACK)
/// so steady-state data transfer experiences full 5% packet loss + 5% packet reordering.
fn is_tcp_data_packet(pkt: &[u8]) -> bool {
    if pkt.is_empty() {
        return false;
    }
    match pkt[0] >> 4 {
        4 if pkt.len() > 40 && pkt[9] == 6 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if pkt.len() < ihl + 20 {
                return false;
            }
            let doff = ((pkt[ihl + 12] >> 4) as usize) * 4;
            pkt.len() > ihl + doff
        }
        6 if pkt.len() > 60 && pkt[6] == 6 => {
            let doff = ((pkt[40 + 12] >> 4) as usize) * 4;
            pkt.len() > 40 + doff
        }
        _ => false,
    }
}

#[test]
fn test_packet_endpoint_lossy_reordered_concurrent_ipv4_ipv6_tcp_and_udp() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");

    let (tcp_v4_echo, tcp_v6_echo, udp_v4_echo) = rt.block_on(async {
        let l4 = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp4");
        let a4 = l4.local_addr().expect("addr4");
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l4.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 32 * 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let l6 = TcpListener::bind("[::1]:0").await.expect("bind tcp6");
        let a6 = l6.local_addr().expect("addr6");
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l6.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 32 * 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let u4 = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp4");
        let ua4 = u4.local_addr().expect("uaddr4");
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = u4.recv_from(&mut buf).await {
                let _ = u4.send_to(&buf[..n], peer).await;
            }
        });

        (a4, a6, ua4)
    });

    let ep = PacketEndpoint::new(512, 1024 * 1024, 1500).expect("packet endpoint");
    let tun_handle = rt.block_on(async {
        let dns_resolver = Arc::new(RouterDnsResolver::new(None, None).expect("dns"));
        let sys_dns: Arc<dyn sc_types::DnsResolver> = Arc::new(SystemDnsResolver);
        let direct_cfg = OutboundConfig {
            tag: Some("direct".into()),
            protocol: "freedom".into(),
            ..Default::default()
        };
        let direct_ob = build_outbound(&direct_cfg, sys_dns).expect("freedom");
        let mut outbounds = HashMap::new();
        outbounds.insert("direct".to_string(), direct_ob);
        let inbound_cfg = InboundConfig {
            tag: Some("tun-lossy".into()),
            protocol: "tun".into(),
            settings: serde_json::json!({ "MTU": 1500 }),
            ..Default::default()
        };
        let engine_cfg = EngineConfig {
            inbounds: vec![inbound_cfg.clone()],
            outbounds: vec![direct_cfg],
            ..Default::default()
        };
        let router = RouterEngine::new(&engine_cfg, outbounds, Arc::clone(&dns_resolver), None)
            .expect("router");
        start_inbound_with_packets(&inbound_cfg, Arc::clone(&ep), router, Some(dns_resolver))
            .await
            .expect("start tun with packets")
    });

    // Build client-side smoltcp 0.14 IPv4 + IPv6 stack
    let mut dev = ClientMemDevice::new(1500);
    let mut iface = Interface::new(
        IfaceConfig::new(HardwareAddress::Ip),
        &mut dev,
        SmolInstant::from_millis(0),
    );
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        addrs.push(IpCidr::new(
            IpAddress::Ipv4(Ipv4Address::new(198, 18, 0, 10)),
            24,
        ));
        addrs.push(IpCidr::new(
            IpAddress::Ipv6(Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10)),
            64,
        ));
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 1))
        .expect("v4 route");
    iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1))
        .expect("v6 route");

    let mut sockets = SocketSet::new(vec![]);
    const STREAM_COUNT: usize = 4;
    const PAYLOAD_PER_STREAM: usize = 64 * 1024;

    let mut expected_payloads = Vec::with_capacity(STREAM_COUNT);
    let mut handles = Vec::with_capacity(STREAM_COUNT);
    let mut sent_offsets = [0usize; STREAM_COUNT];
    let mut close_sent = [false; STREAM_COUNT];
    let mut received_bufs: Vec<Vec<u8>> = (0..STREAM_COUNT)
        .map(|_| Vec::with_capacity(PAYLOAD_PER_STREAM))
        .collect();

    let mut seed_rng = LcgRng(0x00C0_FFEE_1234_5678);
    for idx in 0..STREAM_COUNT {
        let mut data = vec![0u8; PAYLOAD_PER_STREAM];
        for chunk in data.chunks_mut(4) {
            let w = seed_rng.next_u32().to_le_bytes();
            for (b, s) in chunk.iter_mut().zip(w.iter()) {
                *b = *s;
            }
        }
        expected_payloads.push(data);

        let rx_buf = TcpSocketBuffer::new(vec![0u8; 65536]);
        let tx_buf = TcpSocketBuffer::new(vec![0u8; 65536]);
        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
        sock.set_nagle_enabled(false);
        let h = sockets.add(sock);
        let cx = iface.context();
        let s = sockets.get_mut::<tcp::Socket>(h);
        if idx % 2 == 0 {
            let remote = IpEndpoint::new(
                IpAddress::Ipv4(Ipv4Address::new(127, 0, 0, 1)),
                tcp_v4_echo.port(),
            );
            let local = IpEndpoint::new(
                IpAddress::Ipv4(Ipv4Address::new(198, 18, 0, 10)),
                45000 + idx as u16,
            );
            s.connect(cx, remote, local).expect("connect v4");
        } else {
            let remote = IpEndpoint::new(
                IpAddress::Ipv6(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1)),
                tcp_v6_echo.port(),
            );
            let local = IpEndpoint::new(
                IpAddress::Ipv6(Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10)),
                45000 + idx as u16,
            );
            s.connect(cx, remote, local).expect("connect v6");
        }
        handles.push(h);
    }

    let start = Instant::now();
    let deadline = start + Duration::from_secs(12);
    let mut link_rng = LcgRng(0xDEAD_BEEF_CAFE_F00D);
    let mut delayed_uplink: Option<Vec<u8>> = None;
    let mut delayed_downlink: Option<Vec<u8>> = None;
    let mut dropped_uplink = 0usize;
    let mut dropped_downlink = 0usize;
    let mut reordered_packets = 0usize;
    let mut udp_echoed = 0usize;
    let mut udp_next_send = 0usize;

    let udp_cli: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 99)), 53000);
    let mut recv_scratch = vec![0u8; 2048];

    while Instant::now() < deadline {
        let now_ms = start.elapsed().as_millis() as i64;
        let smol_now = SmolInstant::from_millis(now_ms);

        let _ = iface.poll(smol_now, &mut dev, &mut sockets);

        // Pump application writes & reads on all 4 concurrent TCP sockets
        for idx in 0..STREAM_COUNT {
            let sock = sockets.get_mut::<tcp::Socket>(handles[idx]);
            if sock.can_send() && sent_offsets[idx] < PAYLOAD_PER_STREAM {
                let rem = &expected_payloads[idx][sent_offsets[idx]..];
                let n = sock.send_slice(rem).expect("tcp send_slice");
                sent_offsets[idx] += n;
            }
            if sent_offsets[idx] == PAYLOAD_PER_STREAM && !close_sent[idx] && sock.may_send() {
                sock.close();
                close_sent[idx] = true;
            }
            while sock.can_recv() {
                sock.recv(|chunk| {
                    received_bufs[idx].extend_from_slice(chunk);
                    (chunk.len(), ())
                })
                .expect("tcp recv");
            }
        }

        let _ = iface.poll(smol_now, &mut dev, &mut sockets);

        // Interleave periodic raw UDP echo probes while TCP streams battle packet loss
        if udp_next_send < 16
            && start.elapsed() >= Duration::from_millis((udp_next_send as u64) * 30)
        {
            let msg = format!("lossy-udp-probe-{udp_next_send}");
            let pkt = build_udp_ip_packet(
                udp_cli,
                udp_v4_echo,
                msg.as_bytes(),
                0x7000 + udp_next_send as u16,
            )
            .expect("build udp");
            let _ = ep.send_packet(&pkt);
            udp_next_send += 1;
        }

        // Forward client TX -> PacketEndpoint through 5% drop + 5% reorder shim
        while let Some(pkt) = dev.tx.pop_front() {
            if is_tcp_data_packet(&pkt) {
                let roll = link_rng.next_u32() % 100;
                if roll < 5 {
                    dropped_uplink += 1;
                    continue;
                }
                if roll < 10 && delayed_uplink.is_none() {
                    delayed_uplink = Some(pkt);
                    continue;
                }
            }
            if ep.send_packet(&pkt) == PacketStatus::Full {
                continue;
            }
            if let Some(delayed) = delayed_uplink.take() {
                let _ = ep.send_packet(&delayed);
                reordered_packets += 1;
            }
        }
        if dev.tx.is_empty()
            && let Some(delayed) = delayed_uplink.take()
        {
            let _ = ep.send_packet(&delayed);
        }

        // Drain PacketEndpoint egress -> client RX through 5% drop + 5% reorder shim
        let mut drained = 0usize;
        loop {
            let (st, n) = ep.recv_packet(&mut recv_scratch, Some(Duration::from_millis(2)));
            if st != PacketStatus::Ok {
                break;
            }
            let pkt = recv_scratch[..n].to_vec();
            if let Some((src, dst, pay)) = parse_udp_ip_packet(&pkt)
                && src == udp_v4_echo
                && dst == udp_cli
                && pay.starts_with(b"lossy-udp-probe-")
            {
                udp_echoed += 1;
                continue;
            }
            if is_tcp_data_packet(&pkt) {
                let roll = link_rng.next_u32() % 100;
                if roll < 5 {
                    dropped_downlink += 1;
                    continue;
                }
                if roll < 10 && delayed_downlink.is_none() {
                    delayed_downlink = Some(pkt);
                    continue;
                }
            }
            dev.rx.push_back(pkt);
            if let Some(delayed) = delayed_downlink.take() {
                dev.rx.push_back(delayed);
                reordered_packets += 1;
            }
            drained += 1;
            if drained >= 64 {
                break;
            }
        }
        if let Some(delayed) = delayed_downlink.take() {
            dev.rx.push_back(delayed);
        }

        if received_bufs.iter().all(|b| b.len() == PAYLOAD_PER_STREAM) && udp_echoed >= 8 {
            break;
        }
    }

    for idx in 0..STREAM_COUNT {
        assert_eq!(
            received_bufs[idx].len(),
            PAYLOAD_PER_STREAM,
            "stream {idx} incomplete under 5% packet loss + 5% reordering ({} / {PAYLOAD_PER_STREAM})",
            received_bufs[idx].len()
        );
        assert_eq!(
            received_bufs[idx], expected_payloads[idx],
            "stream {idx} payload mismatch under loss + reordering"
        );
    }
    assert!(
        dropped_uplink + dropped_downlink > 5,
        "expected genuine packet drops to occur (uplink={dropped_uplink}, downlink={dropped_downlink})"
    );
    assert!(
        reordered_packets > 3,
        "expected genuine packet reordering to occur ({reordered_packets})"
    );
    assert!(
        udp_echoed >= 8,
        "expected concurrent UDP probes to echo ({udp_echoed})"
    );

    rt.block_on(tun_handle.shutdown());
    assert!(ep.is_closed());
}

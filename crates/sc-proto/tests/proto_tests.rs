//! Unit and live `/private/tmp/xray-oracle/bin/xray` integration tests for `sc-proto`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine;
use bytes::{BufMut, BytesMut};
use sc_proto::blackhole::HTTP_403_RESPONSE;
use sc_proto::hysteria2::{
    BrutalController, Hy2Defragger, Hy2UdpMessage, max_hy2_udp_chunk_payload,
    parse_bandwidth_bytes_per_sec, parse_server_cc_rx_header,
};
use sc_proto::shadowsocks::{
    LegacyCipherKind, Ss2022CipherKind, Ss2022UdpSession, decode_legacy_udp_packet_in_place,
    encode_legacy_udp_packet, evp_bytes_to_key,
};
use sc_proto::vision::{
    CMD_PADDING_CONTINUE, CMD_PADDING_DIRECT, CMD_PADDING_END, DEFAULT_TESTSEED, TrafficState,
    VisionReaderState, VisionStream, is_complete_record, reshape_multi_buffer, xtls_filter_tls,
    xtls_padding, xtls_unpadding,
};
use sc_proto::{build_outbound, trojan, vless};
use sc_types::config::{OutboundConfig, StreamSettings};
use sc_types::{
    AsyncStream, BoxStream, DetachedRawTcp, DnsResolver, ScError, HostOverride, ProxyDialer,
    SystemDnsResolver, TargetAddr, box_io_stream,
};
use parking_lot::Mutex;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, UdpSocket};

fn xray_oracle_bin() -> PathBuf {
    std::env::var_os("XRAY_ORACLE_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/private/tmp/xray-oracle/bin/xray"))
}

// ============================================================================
// Helpers: ephemeral ports, DNS packet builder, echo servers, Xray guard
// ============================================================================

fn reserve_free_tcp_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral tcp");
    listener.local_addr().unwrap().port()
}

fn try_reserve_free_udp_port() -> Option<u16> {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .ok()
        .and_then(|s| s.local_addr().ok())
        .map(|a| a.port())
}

fn build_dns_a_query(txid: u16, domain: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.put_u16(txid);
    pkt.put_u16(0x0100); // standard query, RD=1
    pkt.put_u16(1); // QDCOUNT=1
    pkt.put_u16(0);
    pkt.put_u16(0);
    pkt.put_u16(0);
    for label in domain.split('.') {
        pkt.put_u8(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.put_u8(0);
    pkt.put_u16(1); // QTYPE A
    pkt.put_u16(1); // QCLASS IN
    pkt
}

/// Extract the trailing 4-byte IPv4 address from a single-answer RFC 1035 A response.
fn extract_dns_a_answer_ipv4(resp: &[u8], expected_txid: u16) -> Ipv4Addr {
    assert!(
        resp.len() >= 16,
        "DNS response too short: {} bytes",
        resp.len()
    );
    assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), expected_txid);
    assert_eq!(
        resp[3] & 0x0f,
        0,
        "expected RCODE=0 (NOERROR), got {}",
        resp[3] & 0x0f
    );
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    assert!(ancount >= 1, "expected at least 1 answer RR");
    let n = resp.len();
    Ipv4Addr::new(resp[n - 4], resp[n - 3], resp[n - 2], resp[n - 1])
}

async fn spawn_tcp_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_tcp_banner_server(banner: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = stream.write_all(banner).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

async fn spawn_udp_echo_server(prefix: &'static [u8]) -> io::Result<SocketAddr> {
    let sock = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = sock.local_addr()?;
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let mut reply = Vec::with_capacity(prefix.len() + n);
            reply.extend_from_slice(prefix);
            reply.extend_from_slice(&buf[..n]);
            let _ = sock.send_to(&reply, peer).await;
        }
    });
    Ok(addr)
}

struct XrayGuard {
    child: Child,
    dir: PathBuf,
}

impl Drop for XrayGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn start_xray_instance(config_json: &serde_json::Value, wait_tcp_ports: &[u16]) -> XrayGuard {
    let dir = std::env::temp_dir().join(format!("sc-proto-xray-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("config.json");
    std::fs::write(&cfg_path, serde_json::to_vec_pretty(config_json).unwrap()).unwrap();

    let xray_bin = xray_oracle_bin();
    let mut child = Command::new(&xray_bin)
        .arg("run")
        .arg("-c")
        .arg(&cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn /private/tmp/xray-oracle/bin/xray");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    for &port in wait_tcp_ports {
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                let mut err_out = String::new();
                if let Some(mut se) = child.stderr.take() {
                    use std::io::Read;
                    let _ = se.read_to_string(&mut err_out);
                }
                if let Some(mut so) = child.stdout.take() {
                    use std::io::Read;
                    let _ = so.read_to_string(&mut err_out);
                }
                panic!("xray exited prematurely ({status}):\n{err_out}");
            }
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("timed out waiting for xray port {port}");
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(60)).await;

    XrayGuard { child, dir }
}

// ============================================================================
// 1. Plain-Transport Security Rejection Tests
// ============================================================================

#[test]
fn test_plain_transport_security_rejection_and_private_ip_exemptions() {
    let resolver: Arc<dyn sc_types::DnsResolver> = Arc::new(SystemDnsResolver);

    let vless_pub: OutboundConfig = serde_json::from_value(json!({
        "tag": "proxy",
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": "vpn.example.com",
                "port": 443,
                "users": [{ "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none" }]
            }]
        },
        "streamSettings": { "network": "tcp", "security": "none" }
    }))
    .unwrap();

    let err = match build_outbound(&vless_pub, Arc::clone(&resolver)) {
        Err(e) => e,
        Ok(_) => panic!("expected PlainTransportProhibited for public plain VLESS"),
    };
    assert!(matches!(err, ScError::PlainTransportProhibited(_)));
    let msg = err.to_string().to_lowercase();
    assert!(msg.contains("without tls"), "msg was: {msg}");
    assert!(
        msg.contains("is prohibited unless the server address is a private"),
        "msg was: {msg}"
    );

    let trojan_pub: OutboundConfig = serde_json::from_value(json!({
        "tag": "proxy",
        "protocol": "trojan",
        "settings": {
            "servers": [{
                "address": "1.1.1.1",
                "port": 443,
                "password": "secret"
            }]
        }
    }))
    .unwrap();

    let err = match build_outbound(&trojan_pub, Arc::clone(&resolver)) {
        Err(e) => e,
        Ok(_) => panic!("expected PlainTransportProhibited for public plain Trojan"),
    };
    assert!(matches!(err, ScError::PlainTransportProhibited(_)));
    let msg = err.to_string().to_lowercase();
    assert!(msg.contains("without tls"), "msg was: {msg}");
    assert!(
        msg.contains("is prohibited unless the server address is a private"),
        "msg was: {msg}"
    );

    for host in [
        "127.0.0.1",
        "10.10.0.5",
        "172.16.31.9",
        "192.168.1.1",
        "::1",
        "fd12:3456::1",
        "localhost",
    ] {
        let cfg: OutboundConfig = serde_json::from_value(json!({
            "protocol": "trojan",
            "settings": {
                "servers": [{ "address": host, "port": 10443, "password": "pw" }]
            }
        }))
        .unwrap();
        assert!(
            build_outbound(&cfg, Arc::clone(&resolver)).is_ok(),
            "private/loopback host {host} should be allowed without TLS"
        );
    }

    for sec in ["tls", "reality"] {
        let cfg: OutboundConfig = serde_json::from_value(json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "203.0.113.10",
                    "port": 443,
                    "users": [{ "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none" }]
                }]
            },
            "streamSettings": { "network": "tcp", "security": sec }
        }))
        .unwrap();
        assert!(
            build_outbound(&cfg, Arc::clone(&resolver)).is_ok(),
            "public host with security={sec} should be allowed"
        );
    }
}

// ============================================================================
// 2. Blackhole, Freedom, Loopback & DNS Outbound Tests
// ============================================================================

#[tokio::test]
async fn test_blackhole_blocked_counter_and_http_403() {
    let resolver: Arc<dyn sc_types::DnsResolver> = Arc::new(SystemDnsResolver);

    let bh_http_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "block-http",
        "protocol": "blackhole",
        "settings": {
            "response": { "type": "http" }
        }
    }))
    .unwrap();
    let bh_http = build_outbound(&bh_http_cfg, Arc::clone(&resolver)).unwrap();
    assert!(bh_http.is_ignored_for_health());
    assert_eq!(bh_http.telemetry().blocked_count.load(Ordering::Relaxed), 0);

    let target = TargetAddr::Domain("ads.example.com".into(), 80);
    let mut stream = bh_http.connect_stream(&target).await.unwrap();
    assert_eq!(bh_http.telemetry().blocked_count.load(Ordering::Relaxed), 1);

    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: ads.example.com\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp, HTTP_403_RESPONSE);

    let mut extra = [0u8; 16];
    assert_eq!(stream.read(&mut extra).await.unwrap(), 0);

    let dgram = bh_http.connect_datagram(&target).await.unwrap();
    assert_eq!(bh_http.telemetry().blocked_count.load(Ordering::Relaxed), 2);
    dgram.send_to(b"hello", &target).await.unwrap();
    let mut dbuf = [0u8; 64];
    assert!(matches!(
        dgram.recv_from(&mut dbuf).await,
        Err(ScError::Blocked)
    ));

    let bh_none_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "block",
        "protocol": "block"
    }))
    .unwrap();
    let bh_none = build_outbound(&bh_none_cfg, resolver).unwrap();
    let mut s2 = bh_none.connect_stream(&target).await.unwrap();
    assert_eq!(bh_none.telemetry().blocked_count.load(Ordering::Relaxed), 1);
    let mut r2 = Vec::new();
    s2.read_to_end(&mut r2).await.unwrap();
    assert!(r2.is_empty());
}

#[tokio::test]
async fn test_freedom_loopback_and_dns_outbounds() {
    let resolver: Arc<dyn sc_types::DnsResolver> = Arc::new(SystemDnsResolver);
    let tcp_echo = spawn_tcp_echo_server().await;

    // Freedom TCP
    let freedom_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "direct",
        "protocol": "freedom"
    }))
    .unwrap();
    let freedom = build_outbound(&freedom_cfg, Arc::clone(&resolver)).unwrap();
    assert!(freedom.is_ignored_for_health());

    let mut s = freedom
        .connect_stream(&TargetAddr::Ip(tcp_echo))
        .await
        .unwrap();
    s.write_all(b"freedom-ping").await.unwrap();
    let mut rbuf = [0u8; 12];
    s.read_exact(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf, b"freedom-ping");
    assert_eq!(freedom.telemetry().uplink.load(Ordering::Relaxed), 12);
    assert_eq!(freedom.telemetry().downlink.load(Ordering::Relaxed), 12);

    // Loopback outbound
    let loop_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "loopback-out",
        "protocol": "loopback",
        "settings": { "inboundTag": "tun-in" }
    }))
    .unwrap();
    let loopback = build_outbound(&loop_cfg, Arc::clone(&resolver)).unwrap();
    assert!(loopback.is_ignored_for_health());
    assert_eq!(loopback.protocol_name(), "loopback");

    // DNS outbound synthetic A query (UDP datagram + 2B length-prefixed TCP stream)
    let dns_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "dns-out",
        "protocol": "dns"
    }))
    .unwrap();
    let dns_out = build_outbound(&dns_cfg, resolver).unwrap();
    assert!(dns_out.is_ignored_for_health());

    let dns_target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53));
    let dns_dg = dns_out.connect_datagram(&dns_target).await.unwrap();
    let query = build_dns_a_query(0x1234, "localhost");
    dns_dg.send_to(&query, &dns_target).await.unwrap();
    let mut ubuf = [0u8; 256];
    let (rn, rsrc) = dns_dg.recv_from(&mut ubuf).await.unwrap();
    assert_eq!(rsrc, dns_target);
    assert_eq!(
        extract_dns_a_answer_ipv4(&ubuf[..rn], 0x1234),
        Ipv4Addr::LOCALHOST
    );

    let mut dns_tcp = dns_out.connect_stream(&dns_target).await.unwrap();
    let mut tcp_q = Vec::with_capacity(2 + query.len());
    tcp_q.put_u16(query.len() as u16);
    tcp_q.extend_from_slice(&query);
    dns_tcp.write_all(&tcp_q).await.unwrap();
    let resp_len = dns_tcp.read_u16().await.unwrap() as usize;
    let mut tcp_resp = vec![0u8; resp_len];
    dns_tcp.read_exact(&mut tcp_resp).await.unwrap();
    assert_eq!(
        extract_dns_a_answer_ipv4(&tcp_resp, 0x1234),
        Ipv4Addr::LOCALHOST
    );
}

// ============================================================================
// 3. XTLS Vision Padding/Unpadding & `try_detach_for_vision()` Cutover Tests
// ============================================================================

fn build_synthetic_tls13_client_hello() -> Vec<u8> {
    let body = vec![0u8; 64];
    let mut rec = vec![0x16, 0x03, 0x01];
    let total_hs_len = 4 + body.len();
    rec.extend_from_slice(&(total_hs_len as u16).to_be_bytes());
    rec.push(0x01); // HandshakeType ClientHello
    rec.push(0x00);
    rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
    rec.extend_from_slice(&body);
    rec
}

fn build_synthetic_tls13_server_hello(cipher: u16) -> Vec<u8> {
    let mut hs_body = Vec::new();
    hs_body.extend_from_slice(&[0x03, 0x03]); // legacy_version (offsets 9..11)
    hs_body.extend_from_slice(&[0xaa; 32]); // random (offsets 11..43)
    hs_body.push(32); // session_id_len = 32 (offset 43)
    hs_body.extend_from_slice(&[0xbb; 32]); // session_id (offsets 44..76)
    hs_body.extend_from_slice(&cipher.to_be_bytes()); // cipher suite (offsets 76..78)
    hs_body.push(0x00); // compression method (offset 78)
    let ext = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
    hs_body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    hs_body.extend_from_slice(&ext);

    let hs_len = hs_body.len();
    let rec_len = 4 + hs_len;
    let mut rec = vec![0x16, 0x03, 0x03];
    rec.extend_from_slice(&(rec_len as u16).to_be_bytes());
    rec.push(0x02); // HandshakeType ServerHello
    rec.push(0x00);
    rec.extend_from_slice(&(hs_len as u16).to_be_bytes());
    rec.extend_from_slice(&hs_body);
    assert!(rec.len() >= 79);
    rec
}

fn build_tls13_app_data_record(payload: &[u8]) -> Vec<u8> {
    let mut rec = vec![0x17, 0x03, 0x03];
    rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    rec.extend_from_slice(payload);
    rec
}

#[test]
fn test_vision_primitives_padding_unpadding_reshape_and_tls_filter() {
    let uuid = [0x42u8; 16];
    let mut write_uuid = Some(uuid);

    let f1 = xtls_padding(
        Some(b"hello-vision"),
        CMD_PADDING_CONTINUE,
        &mut write_uuid,
        true,
        DEFAULT_TESTSEED,
    );
    assert_eq!(&f1[..16], &uuid);
    assert!(write_uuid.is_none());
    assert!(f1.len() >= 16 + 5 + 900);

    let f2 = xtls_padding(
        Some(b"-final"),
        CMD_PADDING_END,
        &mut write_uuid,
        false,
        DEFAULT_TESTSEED,
    );
    assert_eq!(f2[0], CMD_PADDING_END);

    // Feed arbitrary 3-byte chunks (splitting Vision 5-byte frame headers mid-header!)
    let mut wire = Vec::new();
    wire.extend_from_slice(&f1);
    wire.extend_from_slice(&f2);
    wire.extend_from_slice(b"-raw-tail");

    let mut rstate = VisionReaderState::default();
    let mut out = Vec::new();
    out.extend_from_slice(&xtls_unpadding(&wire[..25], &uuid, &mut rstate));
    for chunk in wire[25..].chunks(3) {
        if rstate.within_padding_buffers {
            out.extend_from_slice(&xtls_unpadding(chunk, &uuid, &mut rstate));
        } else {
            out.extend_from_slice(chunk);
        }
    }
    assert_eq!(out, b"hello-vision-final-raw-tail");
    assert!(!rstate.within_padding_buffers);
    assert!(!rstate.reader_direct_copy);

    let oversized = vec![0x55u8; 8180];
    let reshaped = reshape_multi_buffer(vec![oversized]);
    assert_eq!(reshaped.len(), 2);
    assert_eq!(reshaped[0].len() + reshaped[1].len(), 8180);

    let r_a = build_tls13_app_data_record(b"part-a");
    let r_b = build_tls13_app_data_record(b"part-b");
    assert!(is_complete_record(&[r_a.as_slice(), r_b.as_slice()]));
    assert!(!is_complete_record(&[&r_a[..r_a.len() - 1]]));

    let sh_ok = build_synthetic_tls13_server_hello(0x1301);
    let mut st_ok = TrafficState::new(uuid);
    xtls_filter_tls(&[sh_ok.as_slice()], &mut st_ok);
    assert!(st_ok.enable_xtls);
    assert_eq!(st_ok.number_of_packet_to_filter, 0);

    let sh_ccm8 = build_synthetic_tls13_server_hello(0x1305);
    let mut st_ccm8 = TrafficState::new(uuid);
    xtls_filter_tls(&[sh_ccm8.as_slice()], &mut st_ccm8);
    assert!(!st_ccm8.enable_xtls);
}

struct MockOuterTlsStream {
    tls_read_data: BytesMut,
    tls_written: Arc<Mutex<Vec<u8>>>,
    detached_flag: Arc<AtomicBool>,
    detach_calls: Arc<AtomicUsize>,
    pending_plaintext: Vec<u8>,
    pending_raw_ciphertext: Vec<u8>,
    raw_duplex: Option<tokio::io::DuplexStream>,
}

impl AsyncRead for MockOuterTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        assert!(
            !self.detached_flag.load(Ordering::SeqCst),
            "outer TLS stream must NOT be read after detach"
        );
        if self.tls_read_data.is_empty() {
            return Poll::Pending;
        }
        let n = buf.remaining().min(self.tls_read_data.len());
        buf.put_slice(&self.tls_read_data.split_to(n));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MockOuterTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        assert!(
            !self.detached_flag.load(Ordering::SeqCst),
            "outer TLS stream must NOT be written after detach"
        );
        self.tls_written.lock().extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for MockOuterTlsStream {
    fn supports_vision_splice(&self) -> bool {
        true
    }

    fn try_detach_for_vision(&mut self) -> Option<DetachedRawTcp> {
        self.detach_calls.fetch_add(1, Ordering::SeqCst);
        self.detached_flag.store(true, Ordering::SeqCst);
        let raw = self.raw_duplex.take()?;
        Some(DetachedRawTcp {
            pending_plaintext: std::mem::take(&mut self.pending_plaintext),
            pending_raw_ciphertext: std::mem::take(&mut self.pending_raw_ciphertext),
            raw_stream: box_io_stream(raw),
        })
    }
}

#[tokio::test]
async fn test_vision_stream_try_detach_for_vision_cutover() {
    let uuid = [0x99u8; 16];
    let vless_req_hdr = vec![0x00, 0xaa, 0xbb];

    let server_hello = build_synthetic_tls13_server_hello(0x1301);
    let server_finished = build_tls13_app_data_record(b"server-finished-tls13");

    let mut srv_uuid_once = Some(uuid);
    let mut server_outer_bytes = BytesMut::new();
    server_outer_bytes.extend_from_slice(&[0x00, 0x00]); // VLESS response header
    server_outer_bytes.extend_from_slice(&xtls_padding(
        Some(&server_hello),
        CMD_PADDING_CONTINUE,
        &mut srv_uuid_once,
        true,
        DEFAULT_TESTSEED,
    ));
    server_outer_bytes.extend_from_slice(&xtls_padding(
        Some(&server_finished),
        CMD_PADDING_DIRECT,
        &mut srv_uuid_once,
        true,
        DEFAULT_TESTSEED,
    ));

    let (raw_client_side, mut raw_server_side) = tokio::io::duplex(32768);
    let tls_written = Arc::new(Mutex::new(Vec::new()));
    let detached_flag = Arc::new(AtomicBool::new(false));
    let detach_calls = Arc::new(AtomicUsize::new(0));

    let mock_outer = MockOuterTlsStream {
        tls_read_data: server_outer_bytes,
        tls_written: Arc::clone(&tls_written),
        detached_flag: Arc::clone(&detached_flag),
        detach_calls: Arc::clone(&detach_calls),
        pending_plaintext: b"buffered-plain|".to_vec(),
        pending_raw_ciphertext: b"buffered-raw-ticket|".to_vec(),
        raw_duplex: Some(raw_client_side),
    };

    let mut vision = VisionStream::new(
        Box::new(mock_outer),
        uuid,
        vless_req_hdr.clone(),
        Some(DEFAULT_TESTSEED),
    );

    let client_hello = build_synthetic_tls13_client_hello();
    vision.write_all(&client_hello).await.unwrap();
    vision.flush().await.unwrap();
    assert!(!vision.is_detached());
    assert!(tls_written.lock().starts_with(&vless_req_hdr));

    let expected_hs_len = server_hello.len() + server_finished.len();
    let mut hs_out = vec![0u8; expected_hs_len];
    vision.read_exact(&mut hs_out).await.unwrap();
    assert_eq!(&hs_out[..server_hello.len()], server_hello.as_slice());
    assert_eq!(&hs_out[server_hello.len()..], server_finished.as_slice());
    assert!(vision.traffic_state().enable_xtls);
    assert!(!vision.is_detached());

    let client_finished = build_tls13_app_data_record(b"client-finished-and-http-get");
    let outer_len_before = tls_written.lock().len();
    vision.write_all(&client_finished).await.unwrap();
    vision.flush().await.unwrap();

    assert!(tls_written.lock().len() > outer_len_before);
    assert!(vision.is_detached());
    assert!(detached_flag.load(Ordering::SeqCst));
    assert_eq!(detach_calls.load(Ordering::SeqCst), 1);

    {
        let outer_uplink = tls_written.lock().clone();
        let after_vless_hdr = &outer_uplink[vless_req_hdr.len()..];
        let mut srv_reader = VisionReaderState::default();
        let unpadded = xtls_unpadding(after_vless_hdr, &uuid, &mut srv_reader);
        assert!(srv_reader.reader_direct_copy);
        let mut expected_uplink = Vec::new();
        expected_uplink.extend_from_slice(&client_hello);
        expected_uplink.extend_from_slice(&client_finished);
        assert_eq!(unpadded, expected_uplink);
    }

    let direct_uplink = build_tls13_app_data_record(b"raw-zero-overhead-payload");
    vision.write_all(&direct_uplink).await.unwrap();
    vision.flush().await.unwrap();

    let mut received_on_raw = vec![0u8; direct_uplink.len()];
    raw_server_side
        .read_exact(&mut received_on_raw)
        .await
        .unwrap();
    assert_eq!(received_on_raw, direct_uplink);

    raw_server_side
        .write_all(b"live-raw-downlink")
        .await
        .unwrap();
    let expected_downlink = b"buffered-plain|buffered-raw-ticket|live-raw-downlink";
    let mut down_buf = vec![0u8; expected_downlink.len()];
    vision.read_exact(&mut down_buf).await.unwrap();
    assert_eq!(&down_buf, expected_downlink);
}

#[test]
fn test_hysteria2_udp_message_defragger_and_bandwidth_parser() {
    assert_eq!(parse_bandwidth_bytes_per_sec("100 mbps"), 12_500_000);
    assert_eq!(parse_bandwidth_bytes_per_sec("50mb"), 50_000_000);
    assert_eq!(parse_bandwidth_bytes_per_sec(""), 0);

    let mut df = Hy2Defragger::default();

    let f0 = Hy2UdpMessage {
        session_id: 7,
        packet_id: 0x1234,
        frag_id: 0,
        frag_count: 3,
        addr: "example.org:53".into(),
        data: b"part-0|".to_vec(),
    };
    let f1 = Hy2UdpMessage {
        session_id: 7,
        packet_id: 0x1234,
        frag_id: 1,
        frag_count: 3,
        addr: "example.org:53".into(),
        data: b"part-1|".to_vec(),
    };
    let f2 = Hy2UdpMessage {
        session_id: 7,
        packet_id: 0x1234,
        frag_id: 2,
        frag_count: 3,
        addr: "example.org:53".into(),
        data: b"part-2".to_vec(),
    };

    let raw0 = f0.serialize().unwrap();
    let raw1 = f1.serialize().unwrap();
    let raw2 = f2.serialize().unwrap();

    assert!(df.feed(Hy2UdpMessage::parse(&raw1).unwrap()).is_none());
    assert!(df.feed(Hy2UdpMessage::parse(&raw1).unwrap()).is_none());
    assert!(df.feed(Hy2UdpMessage::parse(&raw0).unwrap()).is_none());
    let (addr, full) = df
        .feed(Hy2UdpMessage::parse(&raw2).unwrap())
        .expect("all 3 fragments received");
    assert_eq!(addr, "example.org:53");
    assert_eq!(full, b"part-0|part-1|part-2");
}

// ============================================================================
// 4. Live Xray v26.11.9 Oracle Integration Tests (`127.0.0.1`)
// ============================================================================

#[tokio::test]
async fn test_live_xray_vless_xudp_trojan_and_shadowsocks() {
    let xray_bin = xray_oracle_bin();
    if !xray_bin.exists() {
        assert!(
            !std::env::var_os("SHARCORE_REQUIRE_ORACLE")
                .is_some_and(|v| v != "0" && !v.is_empty()),
            "SHARCORE_REQUIRE_ORACLE is set, but XRAY_ORACLE_BIN does not exist at {}",
            xray_bin.display()
        );
        eprintln!(
            "skipping live xray oracle test: {} not present",
            xray_bin.display()
        );
        return;
    }

    let tcp_echo = spawn_tcp_echo_server().await;
    let tcp_banner = spawn_tcp_banner_server(b"220-welcome-banner\r\n").await;

    let vless_port = reserve_free_tcp_port();
    let trojan_port = reserve_free_tcp_port();
    let ss_chacha_port = reserve_free_tcp_port();
    let ss_aes256_port = reserve_free_tcp_port();
    let ss_2022_aes_port = reserve_free_tcp_port();
    let ss_2022_multi_port = reserve_free_tcp_port();
    let ss_2022_chacha_port = reserve_free_tcp_port();

    let vless_uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let vless_custom_id = "sharcore-string-id";
    let mapped = vless::parse_xray_uuid(vless_custom_id).unwrap();
    assert_eq!(mapped[6] >> 4, 5);

    let ss_2022_aes128_psk = base64::engine::general_purpose::STANDARD.encode([0x11u8; 16]);
    let ss_2022_server_psk = base64::engine::general_purpose::STANDARD.encode([0x31u8; 16]);
    let ss_2022_user_psk = base64::engine::general_purpose::STANDARD.encode([0x32u8; 16]);
    let ss_2022_chacha_psk = base64::engine::general_purpose::STANDARD.encode([0x22u8; 32]);

    // Xray hosts static DNS records routed on port 5353 to its built-in `dns` outbound so
    // VLESS XUDP (`0x03`) and Trojan UDP (`0x03`) datagram multiplexing are verified end-to-end
    // against real Xray even inside Seatbelt environments where `AF_INET SOCK_DGRAM` is restricted.
    let xray_cfg = json!({
        "log": { "loglevel": "warning" },
        "dns": {
            "hosts": {
                "alpha.sharcore.internal": "198.51.100.11",
                "beta.sharcore.internal": "198.51.100.22"
            }
        },
        "inbounds": [
            {
                "tag": "in-vless",
                "listen": "127.0.0.1",
                "port": vless_port,
                "protocol": "vless",
                "settings": {
                    "clients": [
                        { "id": vless_uuid },
                        { "id": vless_custom_id }
                    ],
                    "decryption": "none"
                }
            },
            {
                "tag": "in-trojan",
                "listen": "127.0.0.1",
                "port": trojan_port,
                "protocol": "trojan",
                "settings": {
                    "clients": [
                        { "password": "trojan-test-password-123" }
                    ]
                }
            },
            {
                "tag": "in-ss-chacha",
                "listen": "127.0.0.1",
                "port": ss_chacha_port,
                "protocol": "shadowsocks",
                "settings": {
                    "method": "chacha20-ietf-poly1305",
                    "password": "classic-ss-password",
                    "network": "tcp"
                }
            },
            {
                "tag": "in-ss-aes256",
                "listen": "127.0.0.1",
                "port": ss_aes256_port,
                "protocol": "shadowsocks",
                "settings": {
                    "method": "aes-256-gcm",
                    "password": "aes256-ss-password",
                    "network": "tcp"
                }
            },
            {
                "tag": "in-ss-2022-aes",
                "listen": "127.0.0.1",
                "port": ss_2022_aes_port,
                "protocol": "shadowsocks",
                "settings": {
                    "method": "2022-blake3-aes-128-gcm",
                    "password": ss_2022_aes128_psk,
                    "network": "tcp"
                }
            },
            {
                "tag": "in-ss-2022-multi",
                "listen": "127.0.0.1",
                "port": ss_2022_multi_port,
                "protocol": "shadowsocks",
                "settings": {
                    "method": "2022-blake3-aes-128-gcm",
                    "password": ss_2022_server_psk,
                    "users": [
                        { "password": ss_2022_user_psk, "email": "u1@sharcore.test" }
                    ],
                    "network": "tcp"
                }
            },
            {
                "tag": "in-ss-2022-chacha",
                "listen": "127.0.0.1",
                "port": ss_2022_chacha_port,
                "protocol": "shadowsocks",
                "settings": {
                    "method": "2022-blake3-chacha20-poly1305",
                    "password": ss_2022_chacha_psk,
                    "network": "tcp"
                }
            }
        ],
        "outbounds": [
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {
                    "finalRules": [{ "action": "allow" }]
                }
            },
            { "tag": "dns-out", "protocol": "dns" }
        ],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "port": 5353,
                    "outboundTag": "dns-out"
                }
            ]
        }
    });

    let _xray = start_xray_instance(
        &xray_cfg,
        &[
            vless_port,
            trojan_port,
            ss_chacha_port,
            ss_aes256_port,
            ss_2022_aes_port,
            ss_2022_multi_port,
            ss_2022_chacha_port,
        ],
    )
    .await;

    let resolver: Arc<dyn sc_types::DnsResolver> = Arc::new(SystemDnsResolver);
    let dns_dest_a = TargetAddr::Ip(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        5353,
    ));
    let dns_dest_b = TargetAddr::Ip(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        5353,
    ));

    // ------------------------------------------------------------------------
    // A. VLESS TCP (UUID + UUIDv5 string ID + server-speaks-first) + XUDP (`0x03`)
    // ------------------------------------------------------------------------
    for user_id in [vless_uuid, vless_custom_id] {
        let vless_out_cfg: OutboundConfig = serde_json::from_value(json!({
            "tag": "vless-test",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": vless_port,
                    "users": [{ "id": user_id, "encryption": "none" }]
                }]
            }
        }))
        .unwrap();
        let vless_out = build_outbound(&vless_out_cfg, Arc::clone(&resolver)).unwrap();

        let mut s = vless_out
            .connect_stream(&TargetAddr::Ip(tcp_echo))
            .await
            .unwrap();
        let big_payload: Vec<u8> = (0..24_576).map(|i| (i % 251) as u8).collect();
        s.write_all(&big_payload).await.unwrap();
        s.flush().await.unwrap();
        let mut echoed = vec![0u8; big_payload.len()];
        s.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, big_payload);

        let mut bs = vless_out
            .connect_stream(&TargetAddr::Ip(tcp_banner))
            .await
            .unwrap();
        let mut banner = Vec::new();
        bs.read_to_end(&mut banner).await.unwrap();
        assert_eq!(banner, b"220-welcome-banner\r\n");

        // VLESS XUDP (`0x03`): 1st packet (`New` + 8B GlobalID) to `dns_dest_a`,
        // 2nd packet (`Keep` + destination override) to `dns_dest_b`!
        let dg = vless_out.connect_datagram(&dns_dest_a).await.unwrap();
        let mut ubuf = [0u8; 2048];

        let q1 = build_dns_a_query(0x2201, "alpha.sharcore.internal");
        dg.send_to(&q1, &dns_dest_a).await.unwrap();
        let (n1, src1) = tokio::time::timeout(Duration::from_secs(5), dg.recv_from(&mut ubuf))
            .await
            .expect("XUDP recv 1 timeout")
            .unwrap();
        assert_eq!(src1, dns_dest_a);
        assert_eq!(
            extract_dns_a_answer_ipv4(&ubuf[..n1], 0x2201),
            Ipv4Addr::new(198, 51, 100, 11)
        );

        let q2 = build_dns_a_query(0x2202, "beta.sharcore.internal");
        dg.send_to(&q2, &dns_dest_b).await.unwrap();
        let (n2, src2) = tokio::time::timeout(Duration::from_secs(5), dg.recv_from(&mut ubuf))
            .await
            .expect("XUDP recv 2 timeout")
            .unwrap();
        assert_eq!(src2.port(), 5353);
        assert_eq!(
            extract_dns_a_answer_ipv4(&ubuf[..n2], 0x2202),
            Ipv4Addr::new(198, 51, 100, 22)
        );
    }

    // ------------------------------------------------------------------------
    // B. Trojan TCP + UDP (`0x03`)
    // ------------------------------------------------------------------------
    let trojan_out_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "trojan-test",
        "protocol": "trojan",
        "settings": {
            "servers": [{
                "address": "127.0.0.1",
                "port": trojan_port,
                "password": "trojan-test-password-123"
            }]
        }
    }))
    .unwrap();
    let trojan_out = build_outbound(&trojan_out_cfg, Arc::clone(&resolver)).unwrap();

    let mut ts = trojan_out
        .connect_stream(&TargetAddr::Ip(tcp_echo))
        .await
        .unwrap();
    ts.write_all(b"trojan-tcp-payload").await.unwrap();
    let mut t_echo = [0u8; 18];
    ts.read_exact(&mut t_echo).await.unwrap();
    assert_eq!(&t_echo, b"trojan-tcp-payload");

    let tdg = trojan_out.connect_datagram(&dns_dest_a).await.unwrap();
    let mut tubuf = [0u8; 1024];

    let tq1 = build_dns_a_query(0x3301, "alpha.sharcore.internal");
    tdg.send_to(&tq1, &dns_dest_a).await.unwrap();
    let (tn1, tsrc1) = tokio::time::timeout(Duration::from_secs(5), tdg.recv_from(&mut tubuf))
        .await
        .expect("Trojan UDP recv 1 timeout")
        .unwrap();
    assert_eq!(tsrc1, dns_dest_a);
    assert_eq!(
        extract_dns_a_answer_ipv4(&tubuf[..tn1], 0x3301),
        Ipv4Addr::new(198, 51, 100, 11)
    );

    let tq2 = build_dns_a_query(0x3302, "beta.sharcore.internal");
    tdg.send_to(&tq2, &dns_dest_b).await.unwrap();
    let (tn2, tsrc2) = tokio::time::timeout(Duration::from_secs(5), tdg.recv_from(&mut tubuf))
        .await
        .expect("Trojan UDP recv 2 timeout")
        .unwrap();
    assert_eq!(tsrc2.port(), 5353);
    assert_eq!(
        extract_dns_a_answer_ipv4(&tubuf[..tn2], 0x3302),
        Ipv4Addr::new(198, 51, 100, 22)
    );

    // ------------------------------------------------------------------------
    // C. Shadowsocks Classic AEAD & Shadowsocks-2022 (+ Multi-User EIH) TCP
    // ------------------------------------------------------------------------
    let eih_combined_psk = format!("{ss_2022_server_psk}:{ss_2022_user_psk}");
    let ss_cases = [
        (
            ss_chacha_port,
            "chacha20-ietf-poly1305",
            "classic-ss-password",
        ),
        (ss_aes256_port, "aes-256-gcm", "aes256-ss-password"),
        (
            ss_2022_aes_port,
            "2022-blake3-aes-128-gcm",
            ss_2022_aes128_psk.as_str(),
        ),
        (
            ss_2022_multi_port,
            "2022-blake3-aes-128-gcm",
            eih_combined_psk.as_str(),
        ),
        (
            ss_2022_chacha_port,
            "2022-blake3-chacha20-poly1305",
            ss_2022_chacha_psk.as_str(),
        ),
    ];

    for (port, method, password) in ss_cases {
        let ss_cfg: OutboundConfig = serde_json::from_value(json!({
            "tag": format!("ss-{method}-{port}"),
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": "127.0.0.1",
                    "port": port,
                    "method": method,
                    "password": password
                }]
            }
        }))
        .unwrap();
        let ss_out = build_outbound(&ss_cfg, Arc::clone(&resolver)).unwrap();

        let mut ss_stream = ss_out
            .connect_stream(&TargetAddr::Ip(tcp_echo))
            .await
            .unwrap();
        let p1 = format!("hello-from-{method}-part1|");
        let p2: Vec<u8> = (0..20_000).map(|i| ((i * 7) % 255) as u8).collect();
        ss_stream.write_all(p1.as_bytes()).await.unwrap();
        ss_stream.write_all(&p2).await.unwrap();
        ss_stream.flush().await.unwrap();

        let mut got = vec![0u8; p1.len() + p2.len()];
        ss_stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..p1.len()], p1.as_bytes(), "failed on {method}");
        assert_eq!(&got[p1.len()..], p2.as_slice(), "failed on {method}");

        let mut ss_banner = ss_out
            .connect_stream(&TargetAddr::Ip(tcp_banner))
            .await
            .unwrap();
        let mut bdata = Vec::new();
        ss_banner.read_to_end(&mut bdata).await.unwrap();
        assert_eq!(
            bdata, b"220-welcome-banner\r\n",
            "banner failed on {method}"
        );
    }
}

// ============================================================================
// 5. Live UDP Socket & Hysteria2 QUIC/H3 Oracle Test (runs whenever OS permits
//    loopback `SOCK_DGRAM`, e.g. outside Seatbelt subagent sandboxes)
// ============================================================================

fn generate_self_signed_cert(dir: &Path) -> (PathBuf, PathBuf, String) {
    let cert_pem = dir.join("cert.pem");
    let key_pem = dir.join("key.pem");
    let cert_der = dir.join("cert.der");

    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            key_pem.to_str().unwrap(),
            "-out",
            cert_pem.to_str().unwrap(),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl req failed");
    assert!(status.success());

    let status2 = Command::new("openssl")
        .args([
            "x509",
            "-in",
            cert_pem.to_str().unwrap(),
            "-outform",
            "DER",
            "-out",
            cert_der.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl x509 der failed");
    assert!(status2.success());

    let der_bytes = std::fs::read(&cert_der).unwrap();
    let pin_hex = hex::encode(Sha256::digest(&der_bytes));
    (cert_pem, key_pem, pin_hex)
}

#[tokio::test]
async fn test_live_xray_udp_sockets_and_hysteria2_if_permitted() {
    if !xray_oracle_bin().exists() {
        assert!(
            !std::env::var_os("SHARCORE_REQUIRE_ORACLE")
                .is_some_and(|v| v != "0" && !v.is_empty()),
            "SHARCORE_REQUIRE_ORACLE is set, but XRAY_ORACLE_BIN does not exist at {}",
            xray_oracle_bin().display()
        );
        eprintln!(
            "skipping live xray UDP oracle test: {} not present",
            xray_oracle_bin().display()
        );
        return;
    }
    let Some(hy2_port) = try_reserve_free_udp_port() else {
        // Current Seatbelt sandbox blocks `AF_INET SOCK_DGRAM` (`Operation not permitted`);
        // UDP wire encryption/framing is covered by unit tests + XUDP/Trojan stream-UDP tests above.
        return;
    };
    let Ok(udp_echo_a) = spawn_udp_echo_server(b"A:").await else {
        return;
    };
    let Ok(udp_echo_b) = spawn_udp_echo_server(b"B:").await else {
        return;
    };
    let tcp_echo = spawn_tcp_echo_server().await;

    let ss_chacha_port = reserve_free_tcp_port();
    let ss_2022_aes_port = reserve_free_tcp_port();
    let ss_2022_aes128_psk = base64::engine::general_purpose::STANDARD.encode([0x44u8; 16]);

    let cert_dir = std::env::temp_dir().join(format!("sc-proto-cert-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&cert_dir).unwrap();
    let (cert_pem, key_pem, cert_pin_hex) = generate_self_signed_cert(&cert_dir);

    let xray_cfg = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [
            {
                "tag": "in-ss-chacha-udp",
                "listen": "127.0.0.1",
                "port": ss_chacha_port,
                "protocol": "shadowsocks",
                "settings": {
                    "method": "chacha20-ietf-poly1305",
                    "password": "classic-ss-password",
                    "network": "tcp,udp"
                }
            },
            {
                "tag": "in-ss-2022-udp",
                "listen": "127.0.0.1",
                "port": ss_2022_aes_port,
                "protocol": "shadowsocks",
                "settings": {
                    "method": "2022-blake3-aes-128-gcm",
                    "password": ss_2022_aes128_psk,
                    "network": "tcp,udp"
                }
            },
            {
                "tag": "in-hy2",
                "listen": "127.0.0.1",
                "port": hy2_port,
                "protocol": "hysteria",
                "settings": {
                    "version": 2,
                    "clients": [{ "auth": "hy2-secret-token" }]
                },
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "hysteriaSettings": { "version": 2 },
                    "tlsSettings": {
                        "alpn": ["h3"],
                        "certificates": [{
                            "certificateFile": cert_pem.to_str().unwrap(),
                            "keyFile": key_pem.to_str().unwrap()
                        }]
                    }
                }
            }
        ],
        "outbounds": [{
            "tag": "direct",
            "protocol": "freedom",
            "settings": {
                "finalRules": [{ "action": "allow" }]
            }
        }]
    });

    let _xray = start_xray_instance(&xray_cfg, &[ss_chacha_port, ss_2022_aes_port]).await;
    let resolver: Arc<dyn sc_types::DnsResolver> = Arc::new(SystemDnsResolver);

    // Shadowsocks Classic & 2022 live UDP
    for (port, method, pw) in [
        (
            ss_chacha_port,
            "chacha20-ietf-poly1305",
            "classic-ss-password",
        ),
        (
            ss_2022_aes_port,
            "2022-blake3-aes-128-gcm",
            ss_2022_aes128_psk.as_str(),
        ),
    ] {
        let cfg: OutboundConfig = serde_json::from_value(json!({
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{ "address": "127.0.0.1", "port": port, "method": method, "password": pw }]
            }
        }))
        .unwrap();
        let out = build_outbound(&cfg, Arc::clone(&resolver)).unwrap();
        let dg = out
            .connect_datagram(&TargetAddr::Ip(udp_echo_a))
            .await
            .unwrap();
        dg.send_to(b"live-ss-udp", &TargetAddr::Ip(udp_echo_a))
            .await
            .unwrap();
        let mut rbuf = [0u8; 512];
        let (n, src) = tokio::time::timeout(Duration::from_secs(5), dg.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..n], b"A:live-ss-udp");
        assert_eq!(src, TargetAddr::Ip(udp_echo_a));
    }

    // Hysteria2 QUIC/H3 `/auth` (233) + `0x401` TCP + unfrag/frag QUIC Datagram UDP
    let hy2_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "hy2-test",
        "protocol": "hysteria2",
        "settings": { "version": 2, "address": "127.0.0.1", "port": hy2_port },
        "streamSettings": {
            "network": "hysteria",
            "security": "tls",
            "hysteriaSettings": { "version": 2, "auth": "hy2-secret-token" },
            "tlsSettings": {
                "serverName": "localhost",
                "alpn": ["h3"],
                "pinnedPeerCertSha256": cert_pin_hex
            }
        }
    }))
    .unwrap();
    let hy2_out = build_outbound(&hy2_cfg, resolver).unwrap();

    let mut hs = hy2_out
        .connect_stream(&TargetAddr::Ip(tcp_echo))
        .await
        .unwrap();
    hs.write_all(b"hysteria2-tcp-ok").await.unwrap();
    hs.flush().await.unwrap();
    let mut hgot = [0u8; 16];
    hs.read_exact(&mut hgot).await.unwrap();
    assert_eq!(&hgot, b"hysteria2-tcp-ok");

    let hy2_dg = hy2_out
        .connect_datagram(&TargetAddr::Ip(udp_echo_b))
        .await
        .unwrap();
    let large_udp: Vec<u8> = (0..2600).map(|i| b'a' + (i % 26) as u8).collect();
    hy2_dg
        .send_to(&large_udp, &TargetAddr::Ip(udp_echo_b))
        .await
        .unwrap();
    let mut hy_ubuf = vec![0u8; 8192];
    let (hn, hsrc) = tokio::time::timeout(Duration::from_secs(5), hy2_dg.recv_from(&mut hy_ubuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&hy_ubuf[..2], b"B:");
    assert_eq!(&hy_ubuf[2..hn], large_udp.as_slice());
    assert_eq!(hsrc, TargetAddr::Ip(udp_echo_b));

    hy2_out.shutdown();
    let _ = std::fs::remove_dir_all(&cert_dir);
}

// ============================================================================
// 6. Phase 2B Regression & Security Tests
// ============================================================================

#[tokio::test]
async fn test_vless_vision_rejects_non_tls13_outer_transport() {
    let tcp_echo = spawn_tcp_echo_server().await;
    let vless_port = tcp_echo.port();
    let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);

    // Plain TCP on 127.0.0.1 passes transport security check for loopback,
    // so `dial_vless_stream` reaches the runtime `supports_vision_splice()` guard!
    let cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "vision-over-plain",
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": "127.0.0.1",
                "port": vless_port,
                "users": [{
                    "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                    "flow": "xtls-rprx-vision",
                    "encryption": "none"
                }]
            }]
        },
        "streamSettings": { "network": "tcp", "security": "none" }
    }))
    .unwrap();

    let out = build_outbound(&cfg, resolver).unwrap();
    let res = out.connect_stream(&TargetAddr::Ip(tcp_echo)).await;
    let err = match res {
        Err(e) => e,
        Ok(_) => panic!("Vision over non-TLS1.3/REALITY stream must fail"),
    };
    assert!(
        matches!(&err, ScError::Tls(msg) if msg == "XTLS Vision requires outer TLS 1.3 or REALITY"),
        "unexpected error: {err:?}"
    );
    assert_eq!(out.telemetry().dials_failed.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn test_vision_smoltcp_1440_segments_max_tls13_record_and_buffer_release() {
    let uuid = [0x5au8; 16];
    let vless_req_hdr = vec![0x00, 0x11, 0x22, 0x33];

    // Build a large post-quantum-sized ClientHello (~2100 B) and split ServerHello across tiny chunks
    let mut big_ch_body = vec![0xab; 2100];
    big_ch_body[0] = 0x03;
    big_ch_body[1] = 0x03;
    let mut client_hello = vec![0x16, 0x03, 0x01];
    let ch_hs_len = 4 + big_ch_body.len();
    client_hello.extend_from_slice(&(ch_hs_len as u16).to_be_bytes());
    client_hello.push(0x01);
    client_hello.push(0x00);
    client_hello.extend_from_slice(&(big_ch_body.len() as u16).to_be_bytes());
    client_hello.extend_from_slice(&big_ch_body);

    let server_hello = build_synthetic_tls13_server_hello(0x1302);
    let server_finished = build_tls13_app_data_record(b"server-finished-ok");

    // Split ServerHello right through the header/body (< 79B first frame) to verify reassembly!
    let sh_split = 52;
    let mut srv_uuid_once = Some(uuid);
    let mut server_outer_bytes = BytesMut::new();
    server_outer_bytes.extend_from_slice(&[0x00, 0x00]); // VLESS response header
    server_outer_bytes.extend_from_slice(&xtls_padding(
        Some(&server_hello[..sh_split]),
        CMD_PADDING_CONTINUE,
        &mut srv_uuid_once,
        true,
        DEFAULT_TESTSEED,
    ));
    server_outer_bytes.extend_from_slice(&xtls_padding(
        Some(&server_hello[sh_split..]),
        CMD_PADDING_CONTINUE,
        &mut srv_uuid_once,
        true,
        DEFAULT_TESTSEED,
    ));
    server_outer_bytes.extend_from_slice(&xtls_padding(
        Some(&server_finished),
        CMD_PADDING_DIRECT,
        &mut srv_uuid_once,
        true,
        DEFAULT_TESTSEED,
    ));

    let (raw_client_side, mut raw_server_side) = tokio::io::duplex(65536);
    let tls_written = Arc::new(Mutex::new(Vec::new()));
    let detached_flag = Arc::new(AtomicBool::new(false));
    let detach_calls = Arc::new(AtomicUsize::new(0));

    let mock_outer = MockOuterTlsStream {
        tls_read_data: server_outer_bytes,
        tls_written: Arc::clone(&tls_written),
        detached_flag: Arc::clone(&detached_flag),
        detach_calls: Arc::clone(&detach_calls),
        pending_plaintext: b"post-ticket|".to_vec(),
        pending_raw_ciphertext: Vec::new(),
        raw_duplex: Some(raw_client_side),
    };

    let mut vision = VisionStream::new(
        Box::new(mock_outer),
        uuid,
        vless_req_hdr.clone(),
        Some(DEFAULT_TESTSEED),
    );

    // 1. Feed ClientHello in 1440-byte `smoltcp` MSS segments
    for seg in client_hello.chunks(1440) {
        vision.write_all(seg).await.unwrap();
    }
    vision.flush().await.unwrap();
    assert!(vision.traffic_state().is_tls);
    // Only 1 TLS record was started despite 2 TCP segments -> filter budget decremented by 1 (from 8 to 7)!
    assert_eq!(vision.traffic_state().number_of_packet_to_filter, 7);

    // 2. Read fragmented ServerHello + ServerFinished -> XTLS must activate!
    let mut down_hs = vec![0u8; server_hello.len() + server_finished.len()];
    vision.read_exact(&mut down_hs).await.unwrap();
    assert_eq!(&down_hs[..server_hello.len()], server_hello.as_slice());
    assert_eq!(&down_hs[server_hello.len()..], server_finished.as_slice());
    assert!(vision.traffic_state().enable_xtls);

    // 3. Build CCS (6B) + full max-sized TLS 1.3 ApplicationData record (16406 B = 5 + 16401)
    //    followed immediately by a second TLS 1.3 ApplicationData record (4096 B), and feed ALL
    //    of it in 1440-byte `smoltcp` segments!
    let ccs = [0x14u8, 0x03, 0x03, 0x00, 0x01, 0x01];
    let max_rec_body: Vec<u8> = (0..16401).map(|i| (i % 251) as u8).collect();
    let max_rec = build_tls13_app_data_record(&max_rec_body);
    assert_eq!(max_rec.len(), 16406);

    let second_rec_body: Vec<u8> = (0..4091).map(|i| ((i * 3) % 253) as u8).collect();
    let second_rec = build_tls13_app_data_record(&second_rec_body);
    assert_eq!(second_rec.len(), 4096);

    let mut uplink_stream_bytes = Vec::with_capacity(ccs.len() + max_rec.len() + second_rec.len());
    uplink_stream_bytes.extend_from_slice(&ccs);
    uplink_stream_bytes.extend_from_slice(&max_rec);
    uplink_stream_bytes.extend_from_slice(&second_rec);

    for seg in uplink_stream_bytes.chunks(1440) {
        vision.write_all(seg).await.unwrap();
    }
    vision.flush().await.unwrap();

    // Cutover to `0x02` raw splice MUST have happened right at the end of `max_rec`!
    assert!(vision.is_detached());
    assert_eq!(detach_calls.load(Ordering::SeqCst), 1);

    // Drain the `pending_plaintext` ("post-ticket|") from read side so read buffer also empties!
    let mut ticket_tail = [0u8; 12];
    vision.read_exact(&mut ticket_tail).await.unwrap();
    assert_eq!(&ticket_tail, b"post-ticket|");

    // Idle buffer capacities MUST be released (`BytesMut::new()` -> 0 capacity)!
    assert_eq!(vision.write_buf_capacity(), 0);
    assert_eq!(vision.read_buf_capacity(), 0);

    // Verify outer TLS received exact Vision-padded `ClientHello + CCS + max_rec` ending in `0x02`,
    // and `raw_server_side` received exact `second_rec` starting cleanly at `0x17 0x03 0x03`!
    let outer_bytes = tls_written.lock().clone();
    let mut srv_reader = VisionReaderState::default();
    let unpadded = xtls_unpadding(&outer_bytes[vless_req_hdr.len()..], &uuid, &mut srv_reader);
    assert!(srv_reader.reader_direct_copy);
    let mut expected_padded_part = Vec::new();
    expected_padded_part.extend_from_slice(&client_hello);
    expected_padded_part.extend_from_slice(&ccs);
    expected_padded_part.extend_from_slice(&max_rec);
    assert_eq!(unpadded, expected_padded_part);

    let mut spliced_part = vec![0u8; second_rec.len()];
    raw_server_side.read_exact(&mut spliced_part).await.unwrap();
    assert_eq!(spliced_part, second_rec);

    // Also verify single 32768-byte write acceptance (> 16406 B max TLS 1.3 record) in one `poll_write`:
    let (raw2_c, _raw2_s) = tokio::io::duplex(65536);
    let tls_written2 = Arc::new(Mutex::new(Vec::new()));
    let mock2 = MockOuterTlsStream {
        tls_read_data: BytesMut::from(
            xtls_padding(
                Some(&server_hello),
                CMD_PADDING_DIRECT,
                &mut Some(uuid),
                true,
                DEFAULT_TESTSEED,
            )
            .as_slice(),
        ),
        tls_written: tls_written2,
        detached_flag: Arc::new(AtomicBool::new(false)),
        detach_calls: Arc::new(AtomicUsize::new(0)),
        pending_plaintext: Vec::new(),
        pending_raw_ciphertext: Vec::new(),
        raw_duplex: Some(raw2_c),
    };
    let mut vision2 = VisionStream::new_without_vless_headers(Box::new(mock2), uuid, None);
    let mut sh_sink = vec![0u8; server_hello.len()];
    vision2.read_exact(&mut sh_sink).await.unwrap();
    assert!(vision2.traffic_state().enable_xtls);

    // Single `poll_write` of a 16406-byte TLS 1.3 record must accept all 16406 bytes at once (> 16384)!
    let accepted = futures::future::poll_fn(|cx| Pin::new(&mut vision2).poll_write(cx, &max_rec))
        .await
        .unwrap();
    assert_eq!(accepted, 16406);
    vision2.flush().await.unwrap();
    assert!(vision2.is_detached());
    assert_eq!(vision2.write_buf_capacity(), 0);
}

/// Minimal RFC 6455 server handshake + masked frame reader with configurable handshake delay
/// to test `VlessPlainStream` and `TrojanTcpStream` against `DelayedWsStream (?ed=2048)` over 100ms!
async fn accept_delayed_ws_and_capture(
    mut tcp: tokio::net::TcpStream,
    handshake_delay: Duration,
    server_reply: Vec<u8>,
) -> (Vec<u8>, Vec<u8>) {
    use sha1::Sha1;

    let mut req_buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 512];
    let hdr_end = loop {
        let n = tcp.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF reading WS HTTP upgrade");
        req_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let req_str = std::str::from_utf8(&req_buf[..hdr_end]).unwrap();
    let mut ws_key = String::new();
    let mut ws_proto = String::new();
    for line in req_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                ws_key = v.trim().to_owned();
            } else if k.trim().eq_ignore_ascii_case("sec-websocket-protocol") {
                ws_proto = v.trim().to_owned();
            }
        }
    }
    assert!(!ws_key.is_empty(), "missing Sec-WebSocket-Key");

    // Sleep 150ms (> 100ms `header_flush_timer`!) before completing HTTP 101 upgrade!
    tokio::time::sleep(handshake_delay).await;

    let mut sha = Sha1::new();
    sha.update(ws_key.as_bytes());
    sha.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept_b64 = base64::engine::general_purpose::STANDARD.encode(sha.finalize());

    let mut resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept_b64}\r\n"
    );
    if !ws_proto.is_empty() {
        resp.push_str(&format!("Sec-WebSocket-Protocol: {ws_proto}\r\n"));
    }
    resp.push_str("\r\n");
    tcp.write_all(resp.as_bytes()).await.unwrap();
    tcp.flush().await.unwrap();

    // Send one unmasked Binary WS frame back to client (`0x82`, len < 126)
    assert!(server_reply.len() < 126);
    let mut ws_out = Vec::with_capacity(2 + server_reply.len());
    ws_out.push(0x82);
    ws_out.push(server_reply.len() as u8);
    ws_out.extend_from_slice(&server_reply);
    tcp.write_all(&ws_out).await.unwrap();
    tcp.flush().await.unwrap();

    // Read the first masked client Binary WS frame (`FOLLOW_UP_ONLY`)
    let mut fh = [0u8; 2];
    tcp.read_exact(&mut fh).await.unwrap();
    assert_eq!(fh[0] & 0x0f, 0x02, "expected Binary WS frame");
    assert_ne!(fh[1] & 0x80, 0, "client WS frame must be masked");
    let plen = match fh[1] & 0x7f {
        126 => tcp.read_u16().await.unwrap() as usize,
        n => n as usize,
    };
    let mut mask = [0u8; 4];
    tcp.read_exact(&mut mask).await.unwrap();
    let mut frame_data = vec![0u8; plen];
    tcp.read_exact(&mut frame_data).await.unwrap();
    for (i, b) in frame_data.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }

    let early_decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(ws_proto)
        .unwrap_or_default();
    (early_decoded, frame_data)
}

#[tokio::test]
async fn test_vless_and_trojan_delayed_ws_early_data_no_100ms_timer_race() {
    let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);
    let dest = TargetAddr::Domain("echo.example.com".into(), 80);

    // 1. VLESS over WS `?ed=2048` with 150ms WS handshake & concurrent `read` + `write`
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_port = listener.local_addr().unwrap().port();
        let srv_handle = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            // VLESS response header `[0x00, 0x00]` + `"VLESS_WS_OK"`
            let mut reply = vec![0x00, 0x00];
            reply.extend_from_slice(b"VLESS_WS_OK");
            accept_delayed_ws_and_capture(tcp, Duration::from_millis(150), reply).await
        });

        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let cfg: OutboundConfig = serde_json::from_value(json!({
            "tag": "vless-ws-ed",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": ws_port,
                    "users": [{ "id": uuid_str, "encryption": "none" }]
                }]
            },
            "streamSettings": {
                "network": "ws",
                "security": "none",
                "wsSettings": { "path": "/ws?ed=2048" }
            }
        }))
        .unwrap();

        let out = build_outbound(&cfg, Arc::clone(&resolver)).unwrap();
        let stream = out.connect_stream(&dest).await.unwrap();
        let (mut rhalf, mut whalf) = tokio::io::split(stream);

        let reader_fut = async {
            let mut got = [0u8; 11];
            rhalf.read_exact(&mut got).await.unwrap();
            got
        };
        let writer_fut = async {
            // Yield once so `reader_fut` polls first and arms the 100ms timer before our write!
            tokio::task::yield_now().await;
            whalf.write_all(b"FIRST_VLESS_CHUNK").await.unwrap();
            whalf.flush().await.unwrap();
            whalf.write_all(b"SECOND_VLESS_FRAME").await.unwrap();
            whalf.flush().await.unwrap();
        };

        let (got_downlink, ()) = tokio::join!(reader_fut, writer_fut);
        assert_eq!(&got_downlink, b"VLESS_WS_OK");

        let (early_bytes, first_ws_frame) = srv_handle.await.unwrap();
        let expected_hdr = vless::encode_vless_request_header(
            &vless::parse_xray_uuid(uuid_str).unwrap(),
            vless::VlessFlow::None,
            vless::VLESS_CMD_TCP,
            Some(&dest),
        )
        .unwrap();
        let mut expected_early = expected_hdr;
        expected_early.extend_from_slice(b"FIRST_VLESS_CHUNK");
        assert_eq!(early_bytes, expected_early);
        assert_eq!(first_ws_frame, b"SECOND_VLESS_FRAME");
    }

    // 2. Trojan over WS `?ed=2048` with 150ms WS handshake & concurrent `read` + `write`
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_port = listener.local_addr().unwrap().port();
        let srv_handle = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            accept_delayed_ws_and_capture(tcp, Duration::from_millis(150), b"TROJAN_WS_OK".to_vec())
                .await
        });

        let cfg: OutboundConfig = serde_json::from_value(json!({
            "tag": "trojan-ws-ed",
            "protocol": "trojan",
            "settings": {
                "servers": [{
                    "address": "127.0.0.1",
                    "port": ws_port,
                    "password": "trojan-ed-secret"
                }]
            },
            "streamSettings": {
                "network": "ws",
                "security": "none",
                "wsSettings": { "path": "/ws?ed=2048" }
            }
        }))
        .unwrap();

        let out = build_outbound(&cfg, Arc::clone(&resolver)).unwrap();
        let stream = out.connect_stream(&dest).await.unwrap();
        let (mut rhalf, mut whalf) = tokio::io::split(stream);

        let reader_fut = async {
            let mut got = [0u8; 12];
            rhalf.read_exact(&mut got).await.unwrap();
            got
        };
        let writer_fut = async {
            tokio::task::yield_now().await;
            whalf.write_all(b"FIRST_TROJAN_CHUNK").await.unwrap();
            whalf.flush().await.unwrap();
            whalf.write_all(b"SECOND_TROJAN_FRAME").await.unwrap();
            whalf.flush().await.unwrap();
        };

        let (got_downlink, ()) = tokio::join!(reader_fut, writer_fut);
        assert_eq!(&got_downlink, b"TROJAN_WS_OK");

        let (early_bytes, first_ws_frame) = srv_handle.await.unwrap();
        let pw_hex = trojan::trojan_password_hash("trojan-ed-secret");
        let mut expected_early = trojan::encode_trojan_header(&pw_hex, 0x01, &dest).unwrap();
        expected_early.extend_from_slice(b"FIRST_TROJAN_CHUNK");
        assert_eq!(early_bytes, expected_early);
        assert_eq!(first_ws_frame, b"SECOND_TROJAN_FRAME");
    }
}

struct InspectingProxyDialer {
    expected_tag: String,
    observed_in_flight: Arc<AtomicUsize>,
    tracked_telemetry: Arc<sc_types::stats::OutboundTelemetry>,
    calls: Arc<AtomicUsize>,
    upstream_handler: Arc<dyn Fn(TargetAddr) -> BoxStream + Send + Sync>,
}

#[async_trait::async_trait]
impl ProxyDialer for InspectingProxyDialer {
    async fn dial_proxy_stream(
        &self,
        tag: &str,
        target: &TargetAddr,
        depth: u8,
    ) -> sc_types::Result<BoxStream> {
        assert_eq!(tag, self.expected_tag);
        assert_eq!(depth, 1);
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.observed_in_flight.store(
            self.tracked_telemetry.dials_in_flight(),
            Ordering::SeqCst,
        );
        Ok((self.upstream_handler)(target.clone()))
    }
}

#[tokio::test]
async fn test_proxy_dialer_xmux_pool_and_dial_guard_across_outbounds() {
    let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);
    let dest = TargetAddr::Domain("target.example".into(), 443);

    // 1. Verify `set_proxy_dialer` + `begin_dial()` (`dials_in_flight() == 1` mid-dial, `0` after)
    let vless_chained_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "vless-chained",
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": "127.0.0.1",
                "port": 1443,
                "users": [{ "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none" }]
            }]
        },
        "streamSettings": {
            "network": "tcp",
            "security": "none",
            "sockopt": { "dialerProxy": "detour-hop" }
        }
    }))
    .unwrap();

    let vless_chained = build_outbound(&vless_chained_cfg, Arc::clone(&resolver)).unwrap();
    let observed_in_flight = Arc::new(AtomicUsize::new(0));
    let dial_calls = Arc::new(AtomicUsize::new(0));

    let dialer = Arc::new(InspectingProxyDialer {
        expected_tag: "detour-hop".into(),
        observed_in_flight: Arc::clone(&observed_in_flight),
        tracked_telemetry: Arc::clone(vless_chained.telemetry()),
        calls: Arc::clone(&dial_calls),
        upstream_handler: Arc::new(|_target| {
            let (c, mut s) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut sink = [0u8; 256];
                let _ = s.read(&mut sink).await;
                let _ = s.write_all(&[0x00, 0x00]).await;
                let _ = s.write_all(b"CHAINED_PONG").await;
            });
            box_io_stream(c)
        }),
    });
    vless_chained.set_proxy_dialer(dialer);

    let mut stream = vless_chained.connect_stream(&dest).await.unwrap();
    assert_eq!(dial_calls.load(Ordering::SeqCst), 1);
    assert_eq!(observed_in_flight.load(Ordering::SeqCst), 1);
    assert_eq!(vless_chained.telemetry().dials_in_flight(), 0);

    stream.write_all(b"PING").await.unwrap();
    stream.flush().await.unwrap();
    let mut pong = [0u8; 12];
    stream.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"CHAINED_PONG");

    // 2. Verify `XmuxPool` wiring on `xhttp` / `splithttp` for VLESS, Trojan, and Shadowsocks
    for (proto, settings) in [
        (
            "vless",
            json!({
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": 2443,
                    "users": [{ "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none" }]
                }]
            }),
        ),
        (
            "trojan",
            json!({
                "servers": [{ "address": "127.0.0.1", "port": 2444, "password": "pw" }]
            }),
        ),
        (
            "shadowsocks",
            json!({
                "servers": [{
                    "address": "127.0.0.1",
                    "port": 2445,
                    "method": "aes-128-gcm",
                    "password": "pw"
                }]
            }),
        ),
    ] {
        let xh_cfg: OutboundConfig = serde_json::from_value(json!({
            "tag": format!("{proto}-xhttp"),
            "protocol": proto,
            "settings": settings,
            "streamSettings": {
                "network": "splithttp",
                "security": "none",
                "xhttpSettings": {
                    "path": "/xhttp",
                    "xmux": { "maxConnections": 2 }
                }
            }
        }))
        .unwrap();
        let out = build_outbound(&xh_cfg, Arc::clone(&resolver)).unwrap();
        assert!(out.telemetry().mux, "{proto} over splithttp should mark telemetry.mux = true");
        assert_eq!(out.shed_pooled(false), 0);
        assert_eq!(out.shed_pooled(true), 0);
        out.on_network_change();
        out.shutdown();
    }
}

#[tokio::test]
async fn test_hysteria2_brutal_controller_salamander_overhead_and_shutdown() {
    use quinn::congestion::Controller;

    let t0 = std::time::Instant::now();
    // 100 Mbps = 12,500,000 B/s
    let mut brutal = BrutalController::new(12_500_000, t0, 1200);
    brutal.record_ack_bytes(t0, 12_000, Duration::from_millis(50));
    // cwnd = 12,500,000 * 0.050 * 1.5 / 1.0 = 937,500 bytes
    assert_eq!(brutal.window(), 937_500);
    assert_eq!(brutal.metrics().pacing_rate, Some(100_000_000));

    // Simulate 90 ACKed packets (108,000 B) + 10 lost packets (12,000 B) => 10% TSPU packet loss!
    // Unlike CUBIC/NewReno which slash cwnd, Brutal boosts cwnd by `1 / 0.9` to maintain target rate!
    let mut brutal_lossy = BrutalController::new(12_500_000, t0, 1200);
    for _ in 0..90 {
        brutal_lossy.record_ack_bytes(t0 + Duration::from_millis(200), 1200, Duration::from_millis(50));
    }
    for _ in 0..10 {
        brutal_lossy.on_congestion_event(
            t0 + Duration::from_millis(200),
            t0,
            false,
            1200,
        );
    }
    assert!((brutal_lossy.ack_rate() - 0.9).abs() < 1e-6);
    assert!(
        brutal_lossy.window() > brutal.window(),
        "Brutal must compensate packet loss rather than shrinking cwnd: {} vs {}",
        brutal_lossy.window(),
        brutal.window()
    );
    assert_eq!(brutal_lossy.window(), 1_041_666);

    // Extreme > 20% loss must clamp `ack_rate` at `0.8` (`MIN_ACK_RATE`)
    for _ in 0..50 {
        brutal_lossy.on_congestion_event(
            t0 + Duration::from_millis(300),
            t0,
            true,
            1200,
        );
    }
    assert!((brutal_lossy.ack_rate() - 0.8).abs() < 1e-6);

    // Server `Hysteria-CC-RX` header parsing
    assert_eq!(parse_server_cc_rx_header(Some("25000000"), 12_500_000), 25_000_000);
    assert_eq!(parse_server_cc_rx_header(Some("auto"), 12_500_000), 12_500_000);
    assert_eq!(parse_server_cc_rx_header(Some("0"), 12_500_000), 0);
    assert_eq!(parse_server_cc_rx_header(None, 12_500_000), 0);

    // `salamander` 8-byte UDP finalmask overhead accounting in fragment chunk sizing
    let ss_salamander: StreamSettings = serde_json::from_value(json!({
        "network": "hysteria",
        "security": "tls",
        "finalmask": {
            "udp": [{
                "type": "salamander",
                "settings": { "password": "obfs-password" }
            }]
        }
    }))
    .unwrap();
    let overhead = sc_transport::udp_finalmask_overhead_bytes(Some(&ss_salamander));
    assert_eq!(overhead, 8);

    let plain_chunk = max_hy2_udp_chunk_payload(1200, 0, "example.com:53".len()).unwrap();
    let sal_chunk = max_hy2_udp_chunk_payload(1200, overhead, "example.com:53".len()).unwrap();
    assert_eq!(plain_chunk - sal_chunk, 8);

    // Shutdown / network change lifecycle on `Hysteria2Outbound`
    let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);
    let hy2_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "hy2-lifecycle",
        "protocol": "hysteria2",
        "settings": {
            "version": 2,
            "address": "127.0.0.1",
            "port": 4443,
            "up": "100 mbps",
            "down": "200 mbps"
        },
        "streamSettings": {
            "network": "hysteria",
            "security": "tls",
            "hysteriaSettings": { "version": 2, "auth": "secret" },
            "tlsSettings": {
                "serverName": "example.org",
                "verifyPeerCertByName": "example.org,*.example.org"
            }
        }
    }))
    .unwrap();
    let hy2 = build_outbound(&hy2_cfg, resolver).unwrap();
    assert_eq!(hy2.shed_pooled(false), 0);
    hy2.on_network_change();
    hy2.shutdown();

    let after_shutdown = hy2
        .connect_stream(&TargetAddr::Domain("example.org".into(), 443))
        .await;
    assert!(matches!(after_shutdown, Err(ScError::Protocol(m)) if m.contains("shut down")));
}

fn build_dns_query_with_qtype(txid: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.put_u16(txid);
    pkt.put_u16(0x0100);
    pkt.put_u16(1);
    pkt.put_u16(0);
    pkt.put_u16(0);
    pkt.put_u16(0);
    for label in domain.split('.') {
        pkt.put_u8(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.put_u8(0);
    pkt.put_u16(qtype);
    pkt.put_u16(1); // QCLASS IN
    pkt
}

#[tokio::test]
async fn test_loopback_no_direct_leak_and_dns_out_dialer_proxy_and_non_ip_skip() {
    let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);

    // 1. LoopbackOutbound MUST NEVER fall back to FreedomOutbound (zero direct TCP connections!)
    let leak_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let leak_addr = leak_listener.local_addr().unwrap();
    let leaked_conns = Arc::new(AtomicUsize::new(0));
    let leaked_clone = Arc::clone(&leaked_conns);
    tokio::spawn(async move {
        if leak_listener.accept().await.is_ok() {
            leaked_clone.fetch_add(1, Ordering::SeqCst);
        }
    });

    let loop_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "loopback-out",
        "protocol": "loopback",
        "settings": { "inboundTag": "tun-in" }
    }))
    .unwrap();
    let loopback = build_outbound(&loop_cfg, Arc::clone(&resolver)).unwrap();

    let stream_err = match loopback.connect_stream(&TargetAddr::Ip(leak_addr)).await {
        Err(e) => e,
        Ok(_) => panic!("LoopbackOutbound::connect_stream must fail closed"),
    };
    assert!(
        matches!(&stream_err, ScError::Protocol(m) if m == "unresolved or cyclic loopback route"),
        "unexpected loopback stream err: {stream_err:?}"
    );

    let dgram_err = match loopback.connect_datagram(&TargetAddr::Ip(leak_addr)).await {
        Err(e) => e,
        Ok(_) => panic!("LoopbackOutbound::connect_datagram must fail closed"),
    };
    assert!(
        matches!(&dgram_err, ScError::Protocol(m) if m == "unresolved or cyclic loopback route"),
        "unexpected loopback datagram err: {dgram_err:?}"
    );
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(leaked_conns.load(Ordering::SeqCst), 0);

    // 2. DnsOutbound with `XrayConfigBuilder` config: `nonIPQuery: "skip"` + `sockopt.dialerProxy: "proxy"`
    let dns_skip_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "dns-out",
        "protocol": "dns",
        "settings": { "nonIPQuery": "skip" },
        "streamSettings": {
            "sockopt": { "dialerProxy": "proxy" }
        }
    }))
    .unwrap();
    let dns_skip = build_outbound(&dns_skip_cfg, Arc::clone(&resolver)).unwrap();
    let dns_dest = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));

    // HTTPS/SVCB query (`QTYPE = 65`) WITHOUT `ProxyDialer` set MUST fail closed (no direct leak!)
    let https_query = build_dns_query_with_qtype(0x7788, "cloudflare.com", 65);
    let dg_unwired = dns_skip.connect_datagram(&dns_dest).await.unwrap();
    let unwired_err = dg_unwired.send_to(&https_query, &dns_dest).await.unwrap_err();
    assert!(matches!(unwired_err, ScError::Config(_)));

    // Wire `ProxyDialer` and verify:
    // - A query (`QTYPE = 1`) is answered locally by `DnsResolver` (0 proxy calls)
    // - HTTPS/SVCB query (`QTYPE = 65`) is forwarded through `dialerProxy: "proxy"` over RFC 1035 TCP!
    let proxy_calls = Arc::new(AtomicUsize::new(0));
    let proxy_calls_ref = Arc::clone(&proxy_calls);
    let mock_dns_dialer = Arc::new(InspectingProxyDialer {
        expected_tag: "proxy".into(),
        observed_in_flight: Arc::new(AtomicUsize::new(0)),
        tracked_telemetry: Arc::clone(dns_skip.telemetry()),
        calls: proxy_calls_ref,
        upstream_handler: Arc::new(|target| {
            assert_eq!(target, TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)));
            let (c, mut s) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let qlen = s.read_u16().await.unwrap() as usize;
                let mut q = vec![0u8; qlen];
                s.read_exact(&mut q).await.unwrap();
                // Craft NOERROR (`RCODE=0`) upstream response echoing TXID + marker tail `b"SVCB_OK"`
                let mut resp = Vec::with_capacity(q.len() + 7);
                resp.extend_from_slice(&q[0..2]);
                resp.extend_from_slice(&[0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
                resp.extend_from_slice(&q[12..]);
                resp.extend_from_slice(b"SVCB_OK");
                s.write_u16(resp.len() as u16).await.unwrap();
                s.write_all(&resp).await.unwrap();
                let _ = s.shutdown().await;
            });
            box_io_stream(c)
        }),
    });
    dns_skip.set_proxy_dialer(mock_dns_dialer);

    let dg = dns_skip.connect_datagram(&dns_dest).await.unwrap();
    let a_query = build_dns_a_query(0x1111, "localhost");
    dg.send_to(&a_query, &dns_dest).await.unwrap();
    let mut rbuf = [0u8; 512];
    let (an, _) = dg.recv_from(&mut rbuf).await.unwrap();
    assert_eq!(extract_dns_a_answer_ipv4(&rbuf[..an], 0x1111), Ipv4Addr::LOCALHOST);
    assert_eq!(proxy_calls.load(Ordering::SeqCst), 0, "A query must be resolved locally");

    dg.send_to(&https_query, &dns_dest).await.unwrap();
    let (sn, ssrc) = dg.recv_from(&mut rbuf).await.unwrap();
    assert_eq!(ssrc, dns_dest);
    assert_eq!(u16::from_be_bytes([rbuf[0], rbuf[1]]), 0x7788);
    assert_eq!(rbuf[3] & 0x0f, 0, "skip mode must return upstream NOERROR, not REFUSED");
    assert!(rbuf[..sn].ends_with(b"SVCB_OK"));
    assert_eq!(proxy_calls.load(Ordering::SeqCst), 1);

    // Also test RFC 1035 TCP stream through `dns_skip` for `QTYPE = 65`
    let mut tcp_dns = dns_skip.connect_stream(&dns_dest).await.unwrap();
    let mut framed_q = Vec::with_capacity(2 + https_query.len());
    framed_q.put_u16(https_query.len() as u16);
    framed_q.extend_from_slice(&https_query);
    tcp_dns.write_all(&framed_q).await.unwrap();
    let tcp_rlen = tcp_dns.read_u16().await.unwrap() as usize;
    let mut tcp_r = vec![0u8; tcp_rlen];
    tcp_dns.read_exact(&mut tcp_r).await.unwrap();
    assert_eq!(tcp_r[3] & 0x0f, 0);
    assert!(tcp_r.ends_with(b"SVCB_OK"));
    assert_eq!(proxy_calls.load(Ordering::SeqCst), 2);

    // Contrast with `"reject"` (`RCODE=5` REFUSED) and `"drop"`
    let dns_reject_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "dns-reject",
        "protocol": "dns",
        "settings": { "nonIPQuery": "reject" }
    }))
    .unwrap();
    let dns_reject = build_outbound(&dns_reject_cfg, Arc::clone(&resolver)).unwrap();
    let rdg = dns_reject.connect_datagram(&dns_dest).await.unwrap();
    rdg.send_to(&https_query, &dns_dest).await.unwrap();
    let (rn, _) = rdg.recv_from(&mut rbuf).await.unwrap();
    assert!(rn >= 12);
    assert_eq!(rbuf[3] & 0x0f, 5, "reject mode must return RCODE=5 REFUSED");
}

struct DualStackMockResolver {
    ips: Vec<IpAddr>,
}

#[async_trait::async_trait]
impl DnsResolver for DualStackMockResolver {
    async fn resolve(&self, _host: &str) -> sc_types::Result<Vec<IpAddr>> {
        Ok(self.ips.clone())
    }

    fn lookup_host_override(&self, _domain: &str) -> Option<HostOverride> {
        None
    }
}

#[tokio::test]
async fn test_freedom_happy_eyeballs_and_large_shadowsocks_in_place_packets() {
    // 1. FreedomOutbound Happy Eyeballs: first candidate (`[::1]:dead_port`) fails/refuses,
    //    second candidate (`127.0.0.1:echo_port`) succeeds quickly via `connect_tcp_with_addrs`!
    let tcp_echo = spawn_tcp_echo_server().await;
    let mock_res: Arc<dyn DnsResolver> = Arc::new(DualStackMockResolver {
        ips: vec![
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), // port may be closed on v6
            IpAddr::V4(Ipv4Addr::LOCALHOST),           // listening on v4!
        ],
    });
    let freedom_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "direct-he",
        "protocol": "freedom"
    }))
    .unwrap();
    let freedom = build_outbound(&freedom_cfg, mock_res).unwrap();
    let mut s = freedom
        .connect_stream(&TargetAddr::Domain("dual.example".into(), tcp_echo.port()))
        .await
        .unwrap();
    s.write_all(b"he-ok").await.unwrap();
    let mut got = [0u8; 5];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"he-ok");

    // 2. Shadowsocks in-place UDP packet roundtrip > 16 KiB (`24_000` bytes)
    let big_udp: Vec<u8> = (0..24_000).map(|i| (i % 251) as u8).collect();
    let target = TargetAddr::Domain("media.example".into(), 9000);
    let mk = evp_bytes_to_key(b"ss-large-pw", 32);
    let mut wire =
        encode_legacy_udp_packet(LegacyCipherKind::ChaCha20Poly1305, &mk, &target, &big_udp)
            .unwrap();
    let (src, range) =
        decode_legacy_udp_packet_in_place(LegacyCipherKind::ChaCha20Poly1305, &mk, &mut wire)
            .unwrap();
    assert_eq!(src, target);
    assert_eq!(&wire[range], big_udp.as_slice());

    let psk = vec![0x42u8; 16];
    let ss2022 = Ss2022UdpSession::new(Ss2022CipherKind::Aes128Gcm, vec![psk.clone()], psk).unwrap();
    let c_pkt = ss2022.encode_client_packet(&target, &big_udp).unwrap();
    assert!(c_pkt.len() > 24_000 + 16);
}

#[tokio::test]
async fn test_dns_out_4s_tcp_timeout_and_drop_mode() {
    let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);
    let dns_dest = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 53));
    let https_query = build_dns_query_with_qtype(0x9999, "stalled.example", 65);

    // 1. `"drop"` mode silently drops non-A/AAAA queries without queuing a response
    let drop_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "dns-drop",
        "protocol": "dns",
        "settings": { "nonIPQuery": "drop" }
    }))
    .unwrap();
    let dns_drop = build_outbound(&drop_cfg, Arc::clone(&resolver)).unwrap();
    let ddg = dns_drop.connect_datagram(&dns_dest).await.unwrap();
    ddg.send_to(&https_query, &dns_dest).await.unwrap();
    let mut rbuf = [0u8; 128];
    let drop_wait = tokio::time::timeout(Duration::from_millis(50), ddg.recv_from(&mut rbuf)).await;
    assert!(drop_wait.is_err(), "drop mode must not emit any DNS packet");

    // 2. `"skip"` mode enforces 4s TCP timeout when upstream hangs!
    let skip_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "dns-stalled",
        "protocol": "dns",
        "settings": { "nonIPQuery": "skip" },
        "streamSettings": { "sockopt": { "dialerProxy": "proxy" } }
    }))
    .unwrap();
    let dns_stalled = build_outbound(&skip_cfg, resolver).unwrap();
    let hanging_dialer = Arc::new(InspectingProxyDialer {
        expected_tag: "proxy".into(),
        observed_in_flight: Arc::new(AtomicUsize::new(0)),
        tracked_telemetry: Arc::clone(dns_stalled.telemetry()),
        calls: Arc::new(AtomicUsize::new(0)),
        upstream_handler: Arc::new(|_target| {
            let (c, _s_held_in_task) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(60)).await;
                drop(_s_held_in_task);
            });
            box_io_stream(c)
        }),
    });
    dns_stalled.set_proxy_dialer(hanging_dialer);

    let sdg = dns_stalled.connect_datagram(&dns_dest).await.unwrap();
    let t_before = tokio::time::Instant::now();
    let res = sdg.send_to(&https_query, &dns_dest).await;
    let elapsed = t_before.elapsed();
    assert!(
        matches!(res, Err(ScError::Timeout)),
        "expected 4s Timeout, got {res:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(3800) && elapsed < Duration::from_secs(6),
        "unexpected timeout duration: {elapsed:?}"
    );
}

#[tokio::test]
async fn test_freedom_outbound_dialer_proxy_fragment_and_router_dns_resolver() {
    use sc_types::with_proxy_dial_depth;

    // 1. FreedomOutbound with `finalmask.tcp` `fragment` ("5-10" bytes on `tlshello`) splits TLS ClientHello!
    let frag_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let frag_port = frag_listener.local_addr().unwrap().port();
    let srv_task = tokio::spawn(async move {
        let (mut tcp, _) = frag_listener.accept().await.unwrap();
        let mut first_read = [0u8; 64];
        let n1 = tcp.read(&mut first_read).await.unwrap();
        let mut rest = Vec::from(&first_read[..n1]);
        tcp.read_to_end(&mut rest).await.unwrap();
        tcp.write_all(b"OK").await.unwrap();
        (n1, rest.len())
    });

    struct OverrideResolver(SocketAddr);
    #[async_trait::async_trait]
    impl DnsResolver for OverrideResolver {
        async fn resolve(&self, host: &str) -> sc_types::Result<Vec<IpAddr>> {
            if host == "mapped-by-router-dns.example" {
                Ok(vec![self.0.ip()])
            } else {
                Err(ScError::Dns(format!("unexpected domain: {host}")))
            }
        }
        fn lookup_host_override(&self, _domain: &str) -> Option<HostOverride> {
            None
        }
    }

    let frag_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), frag_port);
    let freedom_frag_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "direct-frag",
        "protocol": "freedom",
        "streamSettings": {
            "finalmask": {
                "tcp": [{
                    "type": "fragment",
                    "settings": { "packets": "tlshello", "length": "5-10", "delay": "5-5" }
                }]
            }
        }
    }))
    .unwrap();
    let freedom_frag = build_outbound(&freedom_frag_cfg, Arc::new(OverrideResolver(frag_addr))).unwrap();
    let mut s = freedom_frag
        .connect_stream(&TargetAddr::Domain("mapped-by-router-dns.example".into(), frag_port))
        .await
        .unwrap();
    // Valid 40-byte TLS record header (`0x16 0x03 0x01 0x00 0x23 ...`) triggers `tlshello` fragmenter:
    let mut fake_ch = vec![0x16, 0x03, 0x01, 0x00, 0x23, 0x01, 0x00, 0x00, 0x1f];
    fake_ch.resize(40, 0xaa);
    s.write_all(&fake_ch).await.unwrap();
    s.flush().await.unwrap();
    s.shutdown().await.unwrap();
    let mut ack = [0u8; 2];
    s.read_exact(&mut ack).await.unwrap();
    assert_eq!(&ack, b"OK");
    let (first_chunk_len, total_len) = srv_task.await.unwrap();
    // Each `tlshello` fragment is 5-byte TLS record header + 5..=10 body bytes = 10..=15 bytes,
    // and total wire bytes > 40 because the 35-byte body was split across multiple TLS records!
    assert!(
        (10..=15).contains(&first_chunk_len),
        "expected first TLS record fragment in 10..=15 bytes, got {first_chunk_len}"
    );
    assert!(
        total_len > 40,
        "expected multi-record TLS fragmentation (>40 wire bytes), got {total_len}"
    );

    // At `depth > 0`, FreedomOutbound uses bootstrap resolver instead of recursing into RouterDnsResolver!
    let depth1_res = with_proxy_dial_depth(1, async {
        freedom_frag
            .connect_stream(&TargetAddr::Domain("mapped-by-router-dns.example".into(), frag_port))
            .await
    })
    .await;
    assert!(
        depth1_res.is_err(),
        "outer dialerProxy hop (depth > 0) must use bootstrap DNS rather than RouterDnsResolver"
    );

    // 2. FreedomOutbound with `sockopt.dialerProxy` fails closed without ProxyDialer, and tunnels WITH ProxyDialer!
    let freedom_proxied_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "direct-via-proxy",
        "protocol": "freedom",
        "streamSettings": { "sockopt": { "dialerProxy": "upstream-hop" } }
    }))
    .unwrap();
    let freedom_proxied = build_outbound(&freedom_proxied_cfg, Arc::new(SystemDnsResolver)).unwrap();
    // Without `set_proxy_dialer`, MUST fail closed (never open a raw OS socket!)
    assert!(
        freedom_proxied
            .connect_stream(&TargetAddr::Ip(frag_addr))
            .await
            .is_err()
    );
    assert!(
        freedom_proxied
            .connect_datagram(&TargetAddr::Ip(frag_addr))
            .await
            .is_err()
    );

    let dial_calls = Arc::new(AtomicUsize::new(0));
    let pd = Arc::new(InspectingProxyDialer {
        expected_tag: "upstream-hop".into(),
        observed_in_flight: Arc::new(AtomicUsize::new(0)),
        tracked_telemetry: Arc::clone(freedom_proxied.telemetry()),
        calls: Arc::clone(&dial_calls),
        upstream_handler: Arc::new(|_t| {
            let (c, mut srv) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                let mut b = [0u8; 4];
                if srv.read_exact(&mut b).await.is_ok() {
                    let _ = srv.write_all(&b).await;
                }
            });
            box_io_stream(c)
        }),
    });
    freedom_proxied.set_proxy_dialer(pd);
    let mut ps = freedom_proxied
        .connect_stream(&TargetAddr::Domain("never-touch-os.invalid".into(), 443))
        .await
        .unwrap();
    ps.write_all(b"ping").await.unwrap();
    let mut pgot = [0u8; 4];
    ps.read_exact(&mut pgot).await.unwrap();
    assert_eq!(&pgot, b"ping");
    assert_eq!(dial_calls.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn test_dialer_proxy_quic_udp_fail_closed_and_hysteria2_idle_session_eviction() {
    use bytes::Bytes;
    use sc_proto::hysteria2::Hysteria2Outbound;
    use sc_types::{BoxDatagram, OutboundHandler};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::io::IoSliceMut;
    use std::task::{Context, Poll, Waker};

    // 1. Fail-closed verification: Hysteria2, Shadowsocks UDP, and XHTTP H3 with `sockopt.dialerProxy`
    //    MUST NOT open raw OS UDP sockets when `ProxyDialer` is missing or rejects datagrams!
    struct CountingRejectDatagramDialer(Arc<AtomicUsize>);
    #[async_trait::async_trait]
    impl ProxyDialer for CountingRejectDatagramDialer {
        async fn dial_proxy_stream(
            &self,
            _tag: &str,
            _target: &TargetAddr,
            _depth: u8,
        ) -> sc_types::Result<BoxStream> {
            Err(ScError::Config("stream rejected".into()))
        }
        async fn dial_proxy_datagram(
            &self,
            tag: &str,
            _target: &TargetAddr,
            _depth: u8,
        ) -> sc_types::Result<BoxDatagram> {
            assert_eq!(tag, "outer-hop");
            self.0.fetch_add(1, Ordering::AcqRel);
            Err(ScError::Config("proxied UDP intentionally rejected".into()))
        }
    }

    let panic_dns: Arc<dyn DnsResolver> = Arc::new(DualStackMockResolver { ips: vec![] });
    let dgram_calls = Arc::new(AtomicUsize::new(0));
    let reject_pd: Arc<dyn ProxyDialer> =
        Arc::new(CountingRejectDatagramDialer(Arc::clone(&dgram_calls)));

    // (a) Hysteria2 with `dialerProxy`
    let hy2_proxied_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "hy2-chained",
        "protocol": "hysteria2",
        "settings": { "version": 2, "address": "unresolvable.hy2.invalid", "port": 443 },
        "streamSettings": {
            "network": "hysteria",
            "security": "tls",
            "hysteriaSettings": { "version": 2, "auth": "tok" },
            "sockopt": { "dialerProxy": "outer-hop" }
        }
    }))
    .unwrap();
    let hy2_proxied = build_outbound(&hy2_proxied_cfg, Arc::clone(&panic_dns)).unwrap();
    assert!(
        hy2_proxied
            .connect_stream(&TargetAddr::Domain("example.com".into(), 443))
            .await
            .is_err(),
        "Hysteria2 without ProxyDialer must fail closed"
    );
    hy2_proxied.set_proxy_dialer(Arc::clone(&reject_pd));
    assert!(
        hy2_proxied
            .connect_stream(&TargetAddr::Domain("example.com".into(), 443))
            .await
            .is_err()
    );
    assert_eq!(dgram_calls.load(Ordering::Acquire), 1);

    // (b) XHTTP in H3 mode (`alpn: ["h3"]`) with `dialerProxy`
    let xh_h3_ss: StreamSettings = serde_json::from_value(json!({
        "network": "xhttp",
        "security": "tls",
        "tlsSettings": { "serverName": "h3.example.org", "alpn": ["h3"] },
        "sockopt": { "dialerProxy": "outer-hop" }
    }))
    .unwrap();
    let xh_res = sc_transport::xhttp::connect_xhttp_with_opts(
        &TargetAddr::Domain("unresolvable.h3.invalid".into(), 443),
        Some(&xh_h3_ss),
        &panic_dns,
        Some(&reject_pd),
        None,
        0,
    )
    .await;
    assert!(xh_res.is_err());
    assert_eq!(dgram_calls.load(Ordering::Acquire), 2);

    // (c) Shadowsocks UDP (`connect_datagram`) with `dialerProxy`: both fail-closed AND full encrypted tunnel!
    let ss_udp_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "ss-udp-chained",
        "protocol": "shadowsocks",
        "settings": {
            "servers": [{
                "address": "ss.internal.example",
                "port": 8388,
                "method": "chacha20-ietf-poly1305",
                "password": "chain-ss-password"
            }]
        },
        "streamSettings": { "sockopt": { "dialerProxy": "outer-hop" } }
    }))
    .unwrap();
    let ss_chained = build_outbound(&ss_udp_cfg, Arc::clone(&panic_dns)).unwrap();
    assert!(
        ss_chained
            .connect_datagram(&TargetAddr::Domain("dns.google".into(), 53))
            .await
            .is_err(),
        "SS UDP without ProxyDialer must fail closed"
    );

    struct LoopbackSsServerDatagram {
        rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
        tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    }
    #[async_trait::async_trait]
    impl sc_types::OutboundDatagram for LoopbackSsServerDatagram {
        async fn send_to(&self, payload: &[u8], _target: &TargetAddr) -> sc_types::Result<()> {
            let mk = evp_bytes_to_key(b"chain-ss-password", 32);
            let mut copy = payload.to_vec();
            let (orig_dst, range) =
                decode_legacy_udp_packet_in_place(LegacyCipherKind::ChaCha20Poly1305, &mk, &mut copy)
                    .unwrap();
            let mut echoed = b"PROXIED:".to_vec();
            echoed.extend_from_slice(&copy[range]);
            let enc = encode_legacy_udp_packet(
                LegacyCipherKind::ChaCha20Poly1305,
                &mk,
                &orig_dst,
                &echoed,
            )?;
            let _ = self.tx.send(enc).await;
            Ok(())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> sc_types::Result<(usize, TargetAddr)> {
            let pkt = self
                .rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| ScError::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "eof")))?;
            buf[..pkt.len()].copy_from_slice(&pkt);
            Ok((
                pkt.len(),
                TargetAddr::Domain("ss.internal.example".into(), 8388),
            ))
        }
    }

    struct InMemSsDialer;
    #[async_trait::async_trait]
    impl ProxyDialer for InMemSsDialer {
        async fn dial_proxy_stream(
            &self,
            _tag: &str,
            _target: &TargetAddr,
            _depth: u8,
        ) -> sc_types::Result<BoxStream> {
            Err(ScError::Config("unused".into()))
        }
        async fn dial_proxy_datagram(
            &self,
            tag: &str,
            _target: &TargetAddr,
            _depth: u8,
        ) -> sc_types::Result<BoxDatagram> {
            assert_eq!(tag, "outer-hop");
            let (tx, rx) = tokio::sync::mpsc::channel(8);
            Ok(Box::new(LoopbackSsServerDatagram {
                rx: tokio::sync::Mutex::new(rx),
                tx,
            }))
        }
    }
    ss_chained.set_proxy_dialer(Arc::new(InMemSsDialer));
    let target_udp = TargetAddr::Domain("echo.target.test".into(), 9999);
    let ss_dg = ss_chained.connect_datagram(&target_udp).await.unwrap();
    ss_dg.send_to(b"hello-via-chain", &target_udp).await.unwrap();
    let mut sbuf = [0u8; 128];
    let (sn, ssrc) = ss_dg.recv_from(&mut sbuf).await.unwrap();
    assert_eq!(&sbuf[..sn], b"PROXIED:hello-via-chain");
    assert_eq!(ssrc, target_udp);

    // 2. End-to-end in-memory QUIC Hysteria2 over `sockopt.dialerProxy` + idle session eviction (`must_fix` #5 & #14)!
    #[derive(Default)]
    struct InMemQuinnPipe {
        c2s: parking_lot::Mutex<(std::collections::VecDeque<Vec<u8>>, Option<Waker>)>,
        s2c: parking_lot::Mutex<(std::collections::VecDeque<Vec<u8>>, Option<Waker>)>,
    }

    #[derive(Debug)]
    struct PipePoller;
    impl quinn::UdpPoller for PipePoller {
        fn poll_writable(self: std::pin::Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct ServerSideQuinnSock(Arc<InMemQuinnPipe>, SocketAddr, SocketAddr);
    impl std::fmt::Debug for ServerSideQuinnSock {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("ServerSideQuinnSock")
        }
    }
    impl quinn::AsyncUdpSocket for ServerSideQuinnSock {
        fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
            Box::pin(PipePoller)
        }
        fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
            let mut g = self.0.s2c.lock();
            g.0.push_back(transmit.contents.to_vec());
            if let Some(w) = g.1.take() {
                w.wake();
            }
            Ok(())
        }
        fn poll_recv(
            &self,
            cx: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [quinn::udp::RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let mut g = self.0.c2s.lock();
            if let Some(pkt) = g.0.pop_front() {
                let n = bufs[0].len().min(pkt.len());
                bufs[0][..n].copy_from_slice(&pkt[..n]);
                meta[0] = quinn::udp::RecvMeta {
                    addr: self.2,
                    len: n,
                    stride: n,
                    ecn: None,
                    dst_ip: Some(self.1.ip()),
                };
                Poll::Ready(Ok(1))
            } else {
                g.1 = Some(cx.waker().clone());
                Poll::Pending
            }
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.1)
        }
    }

    struct ClientPipeDatagram(Arc<InMemQuinnPipe>, SocketAddr);
    #[async_trait::async_trait]
    impl sc_types::OutboundDatagram for ClientPipeDatagram {
        async fn send_to(&self, payload: &[u8], _target: &TargetAddr) -> sc_types::Result<()> {
            let mut g = self.0.c2s.lock();
            g.0.push_back(payload.to_vec());
            if let Some(w) = g.1.take() {
                w.wake();
            }
            Ok(())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> sc_types::Result<(usize, TargetAddr)> {
            std::future::poll_fn(|cx| {
                let mut g = self.0.s2c.lock();
                if let Some(pkt) = g.0.pop_front() {
                    let n = buf.len().min(pkt.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    Poll::Ready(Ok((n, TargetAddr::Ip(self.1))))
                } else {
                    g.1 = Some(cx.waker().clone());
                    Poll::Pending
                }
            })
            .await
        }
    }

    let cert_dir = std::env::temp_dir().join(format!("sc-hy2-idle-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&cert_dir).unwrap();
    let (_cert_pem, key_pem, cert_pin_hex) = generate_self_signed_cert(&cert_dir);
    let cert_der_bytes = std::fs::read(cert_dir.join("cert.der")).unwrap();
    let key_der_path = cert_dir.join("key.der");
    let pkcs8_status = std::process::Command::new("openssl")
        .args([
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            key_pem.to_str().unwrap(),
            "-outform",
            "DER",
            "-out",
            key_der_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(pkcs8_status.success());
    let key_der_bytes = std::fs::read(&key_der_path).unwrap();
    let cert_der = vec![CertificateDer::from(cert_der_bytes)];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der_bytes));

    #[allow(deprecated)]
    let ring_prov = Arc::new(rustls::crypto::ring::default_provider());
    let mut srv_tls = rustls::ServerConfig::builder_with_provider(ring_prov)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(cert_der, key_der)
        .unwrap();
    srv_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls).unwrap(),
    ));

    let srv_addr: SocketAddr = "198.51.100.77:443".parse().unwrap();
    let cli_addr: SocketAddr = "198.18.0.10:55000".parse().unwrap();

    struct SpawningHy2PipeDialer {
        quic_srv_cfg: quinn::ServerConfig,
        srv_addr: SocketAddr,
        cli_addr: SocketAddr,
        sessions_spawned: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl ProxyDialer for SpawningHy2PipeDialer {
        async fn dial_proxy_stream(
            &self,
            _tag: &str,
            _target: &TargetAddr,
            _depth: u8,
        ) -> sc_types::Result<BoxStream> {
            Err(ScError::Config("unused".into()))
        }
        async fn dial_proxy_datagram(
            &self,
            tag: &str,
            _target: &TargetAddr,
            _depth: u8,
        ) -> sc_types::Result<BoxDatagram> {
            assert_eq!(tag, "quic-hop");
            self.sessions_spawned.fetch_add(1, Ordering::AcqRel);
            let pipe = Arc::new(InMemQuinnPipe::default());
            let srv_sock = Arc::new(ServerSideQuinnSock(
                Arc::clone(&pipe),
                self.srv_addr,
                self.cli_addr,
            ));
            let rt = quinn::default_runtime().unwrap();
            let ep = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(self.quic_srv_cfg.clone()),
                srv_sock,
                rt,
            )
            .unwrap();
            tokio::spawn(async move {
                if let Some(inc) = ep.accept().await
                    && let Ok(conn) = inc.await
                {
                    let h3_conn = h3_quinn::Connection::new(conn.clone());
                    let mut h3_srv: h3::server::Connection<_, Bytes> =
                        h3::server::Connection::new(h3_conn).await.unwrap();
                    // Answer `/auth` -> HTTP 233
                    if let Ok(Some(resolver)) = h3_srv.accept().await
                        && let Ok((_req, mut stream)) = resolver.resolve_request().await
                    {
                        let resp = http::Response::builder()
                            .status(233)
                            .header("Hysteria-CC-RX", "auto")
                            .body(())
                            .unwrap();
                        let _ = stream.send_response(resp).await;
                        let _ = stream.finish().await;
                    }
                    let _keep_h3 = tokio::spawn(async move {
                        while let Ok(Some(_)) = h3_srv.accept().await {}
                    });
                    // Accept `0x401` raw bidirectional TCP streams and echo after sending `[0x00, 0x00, 0x00]`!
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        tokio::spawn(async move {
                            // Read varint 0x401 (2 bytes: 0x44, 0x01), addr_len + addr, pad_len + pad
                            let mut hdr2 = [0u8; 2];
                            if recv.read_exact(&mut hdr2).await.is_err() {
                                return;
                            }
                            let alen = recv.read_u8().await.unwrap_or(0) as usize;
                            let mut abuf = vec![0u8; alen];
                            let _ = recv.read_exact(&mut abuf).await;
                            // pad varint (1 or 2 bytes)
                            let b0 = recv.read_u8().await.unwrap_or(0);
                            let plen = if (b0 & 0xc0) == 0 {
                                b0 as usize
                            } else {
                                let b1 = recv.read_u8().await.unwrap_or(0);
                                (((b0 & 0x3f) as usize) << 8) | (b1 as usize)
                            };
                            let mut pbuf = vec![0u8; plen];
                            let _ = recv.read_exact(&mut pbuf).await;
                            // Send status=0x00, msg_len=0, pad_len=0
                            let _ = send.write_all(&[0x00, 0x00, 0x00]).await;
                            let mut data = [0u8; 64];
                            if let Ok(Some(n)) = recv.read(&mut data).await {
                                let _ = send.write_all(&data[..n]).await;
                                let _ = send.finish();
                            }
                        });
                    }
                }
            });
            Ok(Box::new(ClientPipeDatagram(pipe, self.srv_addr)))
        }
    }

    let sessions_spawned = Arc::new(AtomicUsize::new(0));
    let hy2_live_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "hy2-idle-evict",
        "protocol": "hysteria2",
        "settings": { "version": 2, "address": "hy2.internal.example", "port": 443 },
        "streamSettings": {
            "network": "hysteria",
            "security": "tls",
            "hysteriaSettings": { "version": 2, "auth": "tok" },
            "tlsSettings": {
                "serverName": "localhost",
                "pinnedPeerCertSha256": cert_pin_hex
            },
            "sockopt": { "dialerProxy": "quic-hop" }
        }
    }))
    .unwrap();
    let hy2_concrete = Arc::new(Hysteria2Outbound::from_config(&hy2_live_cfg, panic_dns).unwrap());
    hy2_concrete.set_idle_timeout(Duration::from_millis(160));
    hy2_concrete.set_proxy_dialer(Arc::new(SpawningHy2PipeDialer {
        quic_srv_cfg,
        srv_addr,
        cli_addr,
        sessions_spawned: Arc::clone(&sessions_spawned),
    }));

    // Stream #1 over proxied QUIC:
    let mut s1 = hy2_concrete
        .connect_stream(&TargetAddr::Domain("app.example".into(), 80))
        .await
        .unwrap();
    s1.write_all(b"hy2-over-proxy-1").await.unwrap();
    s1.flush().await.unwrap();
    let mut g1 = [0u8; 16];
    s1.read_exact(&mut g1).await.unwrap();
    assert_eq!(&g1, b"hy2-over-proxy-1");
    assert!(hy2_concrete.has_alive_session());
    assert_eq!(sessions_spawned.load(Ordering::Acquire), 1);

    // Drop `s1` -> 0 active streams -> idle reaper must close & evict the QUIC session without eternal keep-alive!
    drop(s1);
    let evict_deadline = tokio::time::Instant::now() + Duration::from_millis(800);
    while hy2_concrete.has_alive_session() && tokio::time::Instant::now() < evict_deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !hy2_concrete.has_alive_session(),
        "idle Hysteria2 session must automatically close and evict once idle_timeout elapses"
    );

    // Stream #2 after idle eviction transparently dials a fresh proxied QUIC session!
    let mut s2 = hy2_concrete
        .connect_stream(&TargetAddr::Domain("app.example".into(), 80))
        .await
        .unwrap();
    s2.write_all(b"hy2-over-proxy-2").await.unwrap();
    s2.flush().await.unwrap();
    let mut g2 = [0u8; 16];
    s2.read_exact(&mut g2).await.unwrap();
    assert_eq!(&g2, b"hy2-over-proxy-2");
    assert_eq!(sessions_spawned.load(Ordering::Acquire), 2);

    hy2_concrete.shutdown();
    let _ = std::fs::remove_dir_all(&cert_dir);
}

#[tokio::test]
async fn test_hysteria2_finalmask_quic_params_bbr_brutal_and_window_clamping() {
    use sc_proto::hysteria2::Hysteria2Outbound;
    use sc_types::OutboundHandler;
    use sc_types::config::{
        IOS_MAX_QUIC_CONN_RECEIVE_WINDOW, IOS_MAX_QUIC_STREAM_RECEIVE_WINDOW,
        MACOS_MAX_QUIC_CONN_RECEIVE_WINDOW, MACOS_MAX_QUIC_STREAM_RECEIVE_WINDOW,
        QuicParamsConfig, parse_engine_config,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::io::IoSliceMut;
    use std::task::{Context, Poll, Waker};

    let cert_dir = std::env::temp_dir().join(format!("sc-hy2-qp-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&cert_dir).unwrap();
    let (_cert_pem, key_pem, cert_pin_hex) = generate_self_signed_cert(&cert_dir);
    let cert_der_bytes = std::fs::read(cert_dir.join("cert.der")).unwrap();
    let key_der_path = cert_dir.join("key.der");
    let pkcs8_status = std::process::Command::new("openssl")
        .args([
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            key_pem.to_str().unwrap(),
            "-outform",
            "DER",
            "-out",
            key_der_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(pkcs8_status.success());
    let key_der_bytes = std::fs::read(&key_der_path).unwrap();
    let cert_der = vec![CertificateDer::from(cert_der_bytes)];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der_bytes));

    #[allow(deprecated)]
    let ring_prov = Arc::new(rustls::crypto::ring::default_provider());
    let mut srv_tls = rustls::ServerConfig::builder_with_provider(ring_prov)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(cert_der, key_der)
        .unwrap();
    srv_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls).unwrap(),
    ));

    // 1. Parse config with `Finalmask.QuicParams`: `congestion: "bbr"` + desktop 64 MiB / 128 MiB windows
    let bbr_engine_json = json!({
        "Outbounds": [{
            "Tag": "hy2-bbr",
            "Protocol": "hysteria2",
            "Settings": {
                "Version": 2,
                "Address": "hy2-bbr.internal.example",
                "Port": 443,
                "Up": "50 mbps",
                "Down": "100 mbps"
            },
            "StreamSettings": {
                "Network": "hysteria",
                "Security": "tls",
                "HysteriaSettings": {
                    "Version": 2,
                    "Auth": "secret-bbr",
                    "Up": "120 mbps",
                    "Down": "240 mbps"
                },
                "TlsSettings": {
                    "ServerName": "localhost",
                    "PinnedPeerCertSha256": cert_pin_hex
                },
                "Finalmask": {
                    "QuicParams": {
                        "Congestion": "bbr",
                        "BbrProfile": "aggressive",
                        "BrutalUp": "300 mbps",
                        "BrutalDown": "600 mbps",
                        "KeepAlivePeriod": 1,
                        "MaxIdleTimeout": 999,
                        "InitStreamReceiveWindow": 16_777_216u64,
                        "MaxStreamReceiveWindow": 67_108_864u64,
                        "InitConnectionReceiveWindow": 33_554_432u64,
                        "MaxConnectionReceiveWindow": 134_217_728u64,
                        "DisablePathMTUDiscovery": true
                    }
                },
                "Sockopt": { "DialerProxy": "quic-hop" }
            }
        }]
    })
    .to_string();

    let parsed_bbr_engine = parse_engine_config(&bbr_engine_json).expect("parse bbr quicParams");
    let bbr_ob_cfg = &parsed_bbr_engine.outbounds[0];
    let qp_ref = bbr_ob_cfg
        .stream_settings
        .as_ref()
        .and_then(|s| s.effective_quic_params())
        .expect("effective_quic_params present");

    // Verify iOS 49 MB Jetsam hard ceiling (stream <= 2 MiB, conn <= 6 MiB) AND macOS ceiling (<= 8 MiB / <= 16 MiB)!
    assert_eq!(
        QuicParamsConfig::clamp_receive_windows_for_os(Some(qp_ref), 512 * 1024, 1536 * 1024, true),
        (
            IOS_MAX_QUIC_STREAM_RECEIVE_WINDOW,
            IOS_MAX_QUIC_CONN_RECEIVE_WINDOW
        )
    );
    assert_eq!(
        QuicParamsConfig::clamp_receive_windows_for_os(Some(qp_ref), 512 * 1024, 1536 * 1024, false),
        (
            MACOS_MAX_QUIC_STREAM_RECEIVE_WINDOW,
            MACOS_MAX_QUIC_CONN_RECEIVE_WINDOW
        )
    );

    let hy2_bbr = Arc::new(
        Hysteria2Outbound::from_config(bbr_ob_cfg, Arc::new(sc_types::SystemDnsResolver)).unwrap(),
    );
    let snap_bbr = hy2_bbr.transport_snapshot();
    // Explicit `congestion: "bbr"` MUST zero both `up_bps` and `cc_rx_bytes_per_sec` even with `up`/`down`/`brutalUp`/`brutalDown`!
    assert_eq!(snap_bbr.up_bps, 0, "congestion=bbr must disable BrutalController");
    assert_eq!(
        snap_bbr.cc_rx_bytes_per_sec, 0,
        "congestion=bbr must send Hysteria-CC-RX: 0"
    );
    assert!(!snap_bbr.force_brutal);
    assert!(snap_bbr.bbr_aggressive);
    assert!(snap_bbr.disable_pmtud);
    assert_eq!(snap_bbr.keep_alive_interval, Duration::from_secs(5));
    assert_eq!(snap_bbr.idle_timeout, Duration::from_secs(120));
    assert!(snap_bbr.stream_receive_window <= MACOS_MAX_QUIC_STREAM_RECEIVE_WINDOW);
    assert!(snap_bbr.conn_receive_window <= MACOS_MAX_QUIC_CONN_RECEIVE_WINDOW);

    // 2. Parse config with `finalmask.quicParams` `congestion: "force-brutal"` + `brutalUp` / `brutalDown`:
    let brutal_ob_cfg: OutboundConfig = serde_json::from_value(json!({
        "tag": "hy2-brutal",
        "protocol": "hysteria2",
        "settings": { "version": 2, "address": "hy2-brutal.internal.example", "port": 443 },
        "streamSettings": {
            "network": "hysteria",
            "security": "tls",
            "hysteriaSettings": { "version": 2, "auth": "secret-brutal" },
            "tlsSettings": {
                "serverName": "localhost",
                "pinnedPeerCertSha256": cert_pin_hex
            },
            "finalmask": {
                "quicParams": {
                    "congestion": "force-brutal",
                    "brutalUp": "80 mbps",
                    "brutalDown": "160 mbps",
                    "keepAlivePeriod": 12,
                    "maxIdleTimeout": 45
                }
            },
            "sockopt": { "dialerProxy": "quic-hop" }
        }
    }))
    .unwrap();
    let hy2_brutal = Arc::new(
        Hysteria2Outbound::from_config(&brutal_ob_cfg, Arc::new(sc_types::SystemDnsResolver))
            .unwrap(),
    );
    let snap_brutal = hy2_brutal.transport_snapshot();
    assert_eq!(snap_brutal.up_bps, 10_000_000);
    assert_eq!(snap_brutal.cc_rx_bytes_per_sec, 20_000_000);
    assert!(snap_brutal.force_brutal);
    assert_eq!(snap_brutal.keep_alive_interval, Duration::from_secs(12));
    assert_eq!(snap_brutal.idle_timeout, Duration::from_secs(45));

    // 3. Live in-memory QUIC/H3 `/auth` check verifying wire `Hysteria-CC-RX` header for `bbr` ("0") vs `brutal` ("20000000")!
    #[derive(Default)]
    struct Pipe {
        c2s: parking_lot::Mutex<(std::collections::VecDeque<Vec<u8>>, Option<Waker>)>,
        s2c: parking_lot::Mutex<(std::collections::VecDeque<Vec<u8>>, Option<Waker>)>,
    }
    #[derive(Debug)]
    struct ReadyPoller;
    impl quinn::UdpPoller for ReadyPoller {
        fn poll_writable(self: std::pin::Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    struct SrvSock(Arc<Pipe>, SocketAddr, SocketAddr);
    impl std::fmt::Debug for SrvSock {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("SrvSock")
        }
    }
    impl quinn::AsyncUdpSocket for SrvSock {
        fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
            Box::pin(ReadyPoller)
        }
        fn try_send(&self, tx: &quinn::udp::Transmit<'_>) -> io::Result<()> {
            let mut g = self.0.s2c.lock();
            g.0.push_back(tx.contents.to_vec());
            if let Some(w) = g.1.take() {
                w.wake();
            }
            Ok(())
        }
        fn poll_recv(
            &self,
            cx: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [quinn::udp::RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let mut g = self.0.c2s.lock();
            if let Some(pkt) = g.0.pop_front() {
                let n = bufs[0].len().min(pkt.len());
                bufs[0][..n].copy_from_slice(&pkt[..n]);
                meta[0] = quinn::udp::RecvMeta {
                    addr: self.2,
                    len: n,
                    stride: n,
                    ecn: None,
                    dst_ip: Some(self.1.ip()),
                };
                Poll::Ready(Ok(1))
            } else {
                g.1 = Some(cx.waker().clone());
                Poll::Pending
            }
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.1)
        }
    }
    struct CliDgram(Arc<Pipe>, SocketAddr);
    #[async_trait::async_trait]
    impl sc_types::OutboundDatagram for CliDgram {
        async fn send_to(&self, payload: &[u8], _target: &TargetAddr) -> sc_types::Result<()> {
            let mut g = self.0.c2s.lock();
            g.0.push_back(payload.to_vec());
            if let Some(w) = g.1.take() {
                w.wake();
            }
            Ok(())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> sc_types::Result<(usize, TargetAddr)> {
            std::future::poll_fn(|cx| {
                let mut g = self.0.s2c.lock();
                if let Some(pkt) = g.0.pop_front() {
                    let n = buf.len().min(pkt.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    Poll::Ready(Ok((n, TargetAddr::Ip(self.1))))
                } else {
                    g.1 = Some(cx.waker().clone());
                    Poll::Pending
                }
            })
            .await
        }
    }
    struct RecordingHy2Dialer {
        quic_srv_cfg: quinn::ServerConfig,
        seen_cc_rx: Arc<parking_lot::Mutex<Vec<String>>>,
    }
    #[async_trait::async_trait]
    impl sc_types::ProxyDialer for RecordingHy2Dialer {
        async fn dial_proxy_stream(
            &self,
            _tag: &str,
            _target: &TargetAddr,
            _depth: u8,
        ) -> sc_types::Result<sc_types::BoxStream> {
            Err(sc_types::ScError::Config("unused".into()))
        }
        async fn dial_proxy_datagram(
            &self,
            _tag: &str,
            _target: &TargetAddr,
            _depth: u8,
        ) -> sc_types::Result<sc_types::BoxDatagram> {
            let srv_addr: SocketAddr = "198.51.100.88:443".parse().unwrap();
            let cli_addr: SocketAddr = "198.18.0.22:55001".parse().unwrap();
            let pipe = Arc::new(Pipe::default());
            let srv_sock = Arc::new(SrvSock(Arc::clone(&pipe), srv_addr, cli_addr));
            let rt = quinn::default_runtime().unwrap();
            let ep = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(self.quic_srv_cfg.clone()),
                srv_sock,
                rt,
            )
            .unwrap();
            let seen = Arc::clone(&self.seen_cc_rx);
            tokio::spawn(async move {
                if let Some(inc) = ep.accept().await
                    && let Ok(conn) = inc.await
                {
                    let h3_conn = h3_quinn::Connection::new(conn.clone());
                    let mut h3_srv: h3::server::Connection<_, bytes::Bytes> =
                        h3::server::Connection::new(h3_conn).await.unwrap();
                    if let Ok(Some(resolver)) = h3_srv.accept().await
                        && let Ok((req, mut stream)) = resolver.resolve_request().await
                    {
                        let cc_rx = req
                            .headers()
                            .get("hysteria-cc-rx")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        seen.lock().push(cc_rx);
                        let resp = http::Response::builder()
                            .status(233)
                            .header("Hysteria-CC-RX", "50000000")
                            .body(())
                            .unwrap();
                        let _ = stream.send_response(resp).await;
                        let _ = stream.finish().await;
                    }
                    let _keep = tokio::spawn(async move {
                        while let Ok(Some(_)) = h3_srv.accept().await {}
                    });
                    if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let mut hdr2 = [0u8; 2];
                        let _ = recv.read_exact(&mut hdr2).await;
                        let alen = recv.read_u8().await.unwrap_or(0) as usize;
                        let mut abuf = vec![0u8; alen];
                        let _ = recv.read_exact(&mut abuf).await;
                        let b0 = recv.read_u8().await.unwrap_or(0);
                        let plen = if (b0 & 0xc0) == 0 {
                            b0 as usize
                        } else {
                            let b1 = recv.read_u8().await.unwrap_or(0);
                            (((b0 & 0x3f) as usize) << 8) | (b1 as usize)
                        };
                        let mut pbuf = vec![0u8; plen];
                        let _ = recv.read_exact(&mut pbuf).await;
                        let _ = send.write_all(&[0x00, 0x00, 0x00]).await;
                        let mut data = [0u8; 32];
                        if let Ok(Some(n)) = recv.read(&mut data).await {
                            let _ = send.write_all(&data[..n]).await;
                            let _ = send.finish();
                        }
                    }
                }
            });
            Ok(Box::new(CliDgram(pipe, srv_addr)))
        }
    }

    let seen_cc_rx = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let dialer: Arc<dyn sc_types::ProxyDialer> = Arc::new(RecordingHy2Dialer {
        quic_srv_cfg,
        seen_cc_rx: Arc::clone(&seen_cc_rx),
    });

    hy2_bbr.set_proxy_dialer(Arc::clone(&dialer));
    let mut sb = hy2_bbr
        .connect_stream(&TargetAddr::Domain("check.example".into(), 80))
        .await
        .unwrap();
    sb.write_all(b"ping-bbr").await.unwrap();
    sb.flush().await.unwrap();
    let mut rb = [0u8; 8];
    sb.read_exact(&mut rb).await.unwrap();
    assert_eq!(&rb, b"ping-bbr");

    hy2_brutal.set_proxy_dialer(dialer);
    let mut sf = hy2_brutal
        .connect_stream(&TargetAddr::Domain("check.example".into(), 80))
        .await
        .unwrap();
    sf.write_all(b"ping-bru").await.unwrap();
    sf.flush().await.unwrap();
    let mut rf = [0u8; 8];
    sf.read_exact(&mut rf).await.unwrap();
    assert_eq!(&rf, b"ping-bru");

    assert_eq!(
        seen_cc_rx.lock().as_slice(),
        &["0".to_string(), "20000000".to_string()]
    );

    hy2_bbr.shutdown();
    hy2_brutal.shutdown();
    let _ = std::fs::remove_dir_all(&cert_dir);
}

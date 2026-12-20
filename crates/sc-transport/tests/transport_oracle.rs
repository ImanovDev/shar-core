use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use base64::Engine;
use boring::asn1::Asn1Time;
use boring::bn::{BigNum, MsbOption};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::{PKey, Private};
use boring::rsa::Rsa;
use boring::ssl::{SslAcceptor, SslMethod, SslVersion};
use boring::x509::extension::SubjectAlternativeName;
use boring::x509::{X509, X509NameBuilder};
use bytes::{Buf, Bytes};
use futures::future::poll_fn;
use sc_transport::finalmask::{
    FragmentConfig, FragmentStream, HeaderCustomStream, HeaderCustomTcpConfig, SalamanderConfig,
    SalamanderSocket, UdpHopConfig, UdpHopSocket, wrap_udp_finalmask_socket,
};
use sc_transport::xhttp::connect_xhttp_with_quinn_socket;
use sc_transport::{bind_masked_quinn_socket, connect_transport_stream};
use sc_types::config::{
    FinalMaskConfig, GrpcSettings, HysteriaStreamSettings, MaskEntry, RealitySettings,
    StreamSettings, TlsSettings, WsSettings, XhttpSettings,
};
use sc_types::{DnsResolver, ScError, SystemDnsResolver, TargetAddr, box_io_stream};
use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rand::RngCore;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};

fn xray_oracle_bin() -> std::path::PathBuf {
    std::env::var_os("XRAY_ORACLE_BIN")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/private/tmp/xray-oracle/bin/xray"))
}

// ============================================================================
// Virtual `quinn::AsyncUdpSocket` Fabric (for UDP-restricted sandboxes + multi-port hop tests)
// ============================================================================

struct VirtualPortQueue {
    packets: VecDeque<(SocketAddr, Vec<u8>)>,
    waker: Option<Waker>,
}

#[derive(Default)]
struct VirtualUdpFabric {
    ports: Mutex<HashMap<SocketAddr, Arc<Mutex<VirtualPortQueue>>>>,
}

impl VirtualUdpFabric {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn bind(self: &Arc<Self>, addr: SocketAddr) -> Arc<VirtualUdpSocket> {
        let q = Arc::new(Mutex::new(VirtualPortQueue {
            packets: VecDeque::new(),
            waker: None,
        }));
        self.ports.lock().insert(addr, q.clone());
        Arc::new(VirtualUdpSocket {
            fabric: self.clone(),
            local_addr: addr,
            queue: q,
        })
    }

    fn send_packet(&self, from: SocketAddr, to: SocketAddr, data: Vec<u8>) {
        let target_q = self.ports.lock().get(&to).cloned();
        if let Some(q_arc) = target_q {
            let mut q = q_arc.lock();
            q.packets.push_back((from, data));
            if let Some(w) = q.waker.take() {
                w.wake();
            }
        }
    }
}

struct VirtualUdpSocket {
    fabric: Arc<VirtualUdpFabric>,
    local_addr: SocketAddr,
    queue: Arc<Mutex<VirtualPortQueue>>,
}

impl fmt::Debug for VirtualUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VirtualUdpSocket")
            .field("local_addr", &self.local_addr)
            .finish()
    }
}

#[derive(Debug)]
struct ReadyUdpPoller;

impl UdpPoller for ReadyUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl VirtualUdpSocket {
    async fn recv_raw(&self) -> (Vec<u8>, SocketAddr) {
        poll_fn(|cx| {
            let mut q = self.queue.lock();
            if let Some((src, pkt)) = q.packets.pop_front() {
                Poll::Ready((pkt, src))
            } else {
                q.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }

    fn send_raw(&self, to: SocketAddr, payload: &[u8]) {
        self.fabric
            .send_packet(self.local_addr, to, payload.to_vec());
    }
}

impl AsyncUdpSocket for VirtualUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ReadyUdpPoller)
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if let Some(seg) = transmit.segment_size
            && seg > 0
            && transmit.contents.len() > seg
        {
            for chunk in transmit.contents.chunks(seg) {
                self.send_raw(transmit.destination, chunk);
            }
        } else {
            self.send_raw(transmit.destination, transmit.contents);
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut q = self.queue.lock();
        let mut count = 0usize;
        while count < bufs.len() && count < meta.len() {
            let Some((src, pkt)) = q.packets.pop_front() else {
                break;
            };
            let copy_len = pkt.len().min(bufs[count].len());
            bufs[count][..copy_len].copy_from_slice(&pkt[..copy_len]);
            meta[count] = RecvMeta {
                addr: src,
                len: copy_len,
                stride: copy_len,
                ecn: None,
                dst_ip: Some(self.local_addr.ip()),
            };
            count += 1;
        }
        if count > 0 {
            Poll::Ready(Ok(count))
        } else {
            q.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }
}

// ============================================================================
// Test Helpers: Ephemeral Ports, Cert Gen, Decoy TLS Server, Echo Server, Xray
// ============================================================================

fn reserve_tcp_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral tcp");
    l.local_addr().unwrap().port()
}

fn freedom_allow_loopback() -> Value {
    json!({
        "protocol": "freedom",
        "settings": {
            "finalRules": [{
                "action": "allow",
                "ip": ["127.0.0.0/8", "::1/128"]
            }]
        }
    })
}

struct GeneratedCert {
    cert_pem: String,
    key_pem: String,
    der: Vec<u8>,
    key_pkcs8_der: Vec<u8>,
    sha256_hex: String,
    cert: X509,
    pkey: PKey<Private>,
}

fn generate_self_signed_cert(dns_name: &str) -> GeneratedCert {
    let rsa = Rsa::generate(2048).expect("RSA keygen");
    let pkey = PKey::from_rsa(rsa).expect("PKey from RSA");

    let mut name_builder = X509NameBuilder::new().unwrap();
    name_builder
        .append_entry_by_nid(Nid::COMMONNAME, dns_name)
        .unwrap();
    let name = name_builder.build();

    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
    let serial_asn1 = serial.to_asn1_integer().unwrap();
    builder.set_serial_number(&serial_asn1).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();

    let not_before = Asn1Time::days_from_now(0).unwrap();
    let not_after = Asn1Time::days_from_now(365).unwrap();
    builder.set_not_before(&not_before).unwrap();
    builder.set_not_after(&not_after).unwrap();

    let san = SubjectAlternativeName::new()
        .dns(dns_name)
        .ip("127.0.0.1")
        .build(&builder.x509v3_context(None, None))
        .unwrap();
    builder.append_extension(&san).unwrap();

    builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert = builder.build();

    let der = cert.to_der().unwrap();
    let key_pkcs8_der = pkey.private_key_to_der_pkcs8().unwrap();
    let sha256_hex = hex::encode(Sha256::digest(&der));
    let cert_pem = String::from_utf8(cert.to_pem().unwrap()).unwrap();
    let key_pem = String::from_utf8(pkey.private_key_to_pem_pkcs8().unwrap()).unwrap();

    GeneratedCert {
        cert_pem,
        key_pem,
        der,
        key_pkcs8_der,
        sha256_hex,
        cert,
        pkey,
    }
}

async fn spawn_tcp_echo_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32768];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (port, handle)
}

async fn spawn_decoy_tls13_dest_server() -> (u16, tokio::task::JoinHandle<()>) {
    let cert_bundle = generate_self_signed_cert("example.com");
    let mut acc_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acc_builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acc_builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acc_builder.set_private_key(&cert_bundle.pkey).unwrap();
    acc_builder.set_certificate(&cert_bundle.cert).unwrap();
    acc_builder.set_alpn_select_callback(|_, client_protos| {
        boring::ssl::select_next_proto(b"\x02h2\x08http/1.1", client_protos)
            .ok_or(boring::ssl::AlpnError::NOACK)
    });
    let acceptor = Arc::new(acc_builder.build());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls_stream) = tokio_boring::accept(&acc, tcp).await {
                    let mut buf = [0u8; 1024];
                    let _ = tls_stream.read(&mut buf).await;
                    let _ = tls_stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                        .await;
                }
            });
        }
    });
    (port, handle)
}

struct XrayProcess {
    child: Child,
    cfg_path: std::path::PathBuf,
}

impl XrayProcess {
    async fn start(config_json: &Value, tcp_ready_port: Option<u16>) -> Option<Self> {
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
            return None;
        }
        let cfg_path =
            std::env::temp_dir().join(format!("sc-transport-xray-{}.json", Uuid::new_v4()));
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(config_json).unwrap()).unwrap();

        let mut child = Command::new(&xray_bin)
            .arg("run")
            .arg("-c")
            .arg(&cfg_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn xray");

        if let Some(port) = tcp_ready_port {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    let out = child.wait_with_output().unwrap();
                    let _ = std::fs::remove_file(&cfg_path);
                    panic!(
                        "xray exited early ({status}):\nstdout: {}\nstderr: {}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    );
                }
                if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for xray port {port}"
                );
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        } else {
            tokio::time::sleep(Duration::from_millis(250)).await;
            if let Some(status) = child.try_wait().unwrap() {
                let out = child.wait_with_output().unwrap();
                let _ = std::fs::remove_file(&cfg_path);
                panic!(
                    "xray UDP exited early ({status}):\nstdout: {}\nstderr: {}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }

        Some(Self { child, cfg_path })
    }
}

impl Drop for XrayProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.cfg_path);
    }
}

async fn vless_echo_roundtrip(
    stream: &mut sc_types::BoxStream,
    user_uuid: Uuid,
    echo_port: u16,
    payload: &[u8],
) {
    let mut req = Vec::with_capacity(26 + payload.len());
    req.push(0x00); // VLESS version 0
    req.extend_from_slice(user_uuid.as_bytes());
    req.push(0x00); // addons_len = 0
    req.push(0x01); // command = TCP (0x01)
    req.extend_from_slice(&echo_port.to_be_bytes());
    req.push(0x01); // addr_type = IPv4
    req.extend_from_slice(&[127, 0, 0, 1]);
    req.extend_from_slice(payload);

    stream.write_all(&req).await.expect("VLESS write_all");
    stream.flush().await.expect("VLESS flush");

    let mut resp_hdr = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(8), stream.read_exact(&mut resp_hdr))
        .await
        .expect("timeout waiting for VLESS response header")
        .expect("VLESS read response header");
    assert_eq!(resp_hdr[0], 0x00, "VLESS response version");
    if resp_hdr[1] > 0 {
        let mut addons = vec![0u8; resp_hdr[1] as usize];
        stream.read_exact(&mut addons).await.unwrap();
    }

    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(8), stream.read_exact(&mut echoed))
        .await
        .expect("timeout waiting for VLESS echoed payload")
        .expect("VLESS read echoed payload");
    assert_eq!(echoed, payload);
}

fn generate_reality_keypair() -> (String, String) {
    let mut priv_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut priv_bytes);
    let secret = X25519Secret::from(priv_bytes);
    let public = X25519PublicKey::from(&secret);
    let priv_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret.to_bytes());
    let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public.as_bytes());
    (priv_b64, pub_b64)
}

// ============================================================================
// 1. FinalMask Tests (`salamander`, `udphop`, `fragment`, `header-custom`)
// ============================================================================

#[tokio::test]
async fn test_salamander_roundtrip_and_short_packet_drop() {
    let fabric = VirtualUdpFabric::new();
    let addr_a: SocketAddr = "127.0.0.1:41001".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:41002".parse().unwrap();
    let inspector_addr: SocketAddr = "127.0.0.1:41003".parse().unwrap();

    let raw_a = fabric.bind(addr_a);
    let raw_b = fabric.bind(addr_b);
    let raw_inspector = fabric.bind(inspector_addr);

    let sal_a = Arc::new(SalamanderSocket::new(
        raw_a,
        SalamanderConfig::new("super-secret-psk").unwrap(),
    ));
    let sal_b = Arc::new(SalamanderSocket::new(
        raw_b,
        SalamanderConfig::new("super-secret-psk").unwrap(),
    ));

    // Verify wire format (8-byte salt + BLAKE2b-256 cyclic XOR over >32 bytes).
    let msg = b"Salamander cyclic XOR payload exceeding 32 bytes for full keystream wraparound!!";
    sal_a
        .try_send(&Transmit {
            destination: inspector_addr,
            ecn: None,
            contents: msg,
            segment_size: None,
            src_ip: None,
        })
        .unwrap();

    let (wire_pkt, _) = raw_inspector.recv_raw().await;
    assert_eq!(wire_pkt.len(), 8 + msg.len());
    assert_ne!(&wire_pkt[8..], msg);

    // Inject a 5-byte (< 8B) malformed packet to `sal_b`, followed by a valid Salamander packet from `sal_a`.
    raw_inspector.send_raw(addr_b, &[1, 2, 3, 4, 5]);
    sal_a
        .try_send(&Transmit {
            destination: addr_b,
            ecn: None,
            contents: msg,
            segment_size: None,
            src_ip: None,
        })
        .unwrap();

    let mut recv_storage = [0u8; 256];
    let (plain_len, from_addr) = poll_fn(|cx: &mut Context<'_>| {
        let mut bufs = [IoSliceMut::new(&mut recv_storage)];
        let mut meta = [RecvMeta::default()];
        match sal_b.poll_recv(cx, &mut bufs, &mut meta) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => panic!("poll_recv failed: {e}"),
            Poll::Ready(Ok(n)) => {
                assert_eq!(n, 1);
                Poll::Ready((meta[0].len, meta[0].addr))
            }
        }
    })
    .await;

    assert_eq!(from_addr, addr_a);
    assert_eq!(&recv_storage[..plain_len], msg);
}

#[tokio::test]
async fn test_udphop_port_hopping_and_source_rewrite() {
    let fabric = VirtualUdpFabric::new();
    let p1 = 42001u16;
    let p2 = 42002u16;
    let canonical_remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let client_addr: SocketAddr = "127.0.0.1:53000".parse().unwrap();

    let s1 = fabric.bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p1));
    let s2 = fabric.bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p2));
    let client_raw = fabric.bind(client_addr);

    let hop_cfg = UdpHopConfig::parse_ports_and_interval(&format!("{p1},{p2}"), 1).unwrap();
    let hop_sock = Arc::new(UdpHopSocket::new(client_raw, canonical_remote, hop_cfg));

    // Send first packet to `canonical_remote` (port 443): must arrive on hopped port `p1` or `p2`!
    hop_sock
        .try_send(&Transmit {
            destination: canonical_remote,
            ecn: None,
            contents: b"ping-1",
            segment_size: None,
            src_ip: None,
        })
        .unwrap();

    let first_port = tokio::select! {
        (pkt, src) = s1.recv_raw() => {
            assert_eq!(pkt, b"ping-1");
            assert_eq!(src, client_addr);
            p1
        }
        (pkt, src) = s2.recv_raw() => {
            assert_eq!(pkt, b"ping-1");
            assert_eq!(src, client_addr);
            p2
        }
    };

    // Wait >1s for hop interval and send second packet: must hop to the OTHER port!
    tokio::time::sleep(Duration::from_millis(1100)).await;
    hop_sock
        .try_send(&Transmit {
            destination: canonical_remote,
            ecn: None,
            contents: b"ping-2",
            segment_size: None,
            src_ip: None,
        })
        .unwrap();

    let second_port = tokio::select! {
        (pkt, _) = s1.recv_raw() => {
            assert_eq!(pkt, b"ping-2");
            p1
        }
        (pkt, _) = s2.recv_raw() => {
            assert_eq!(pkt, b"ping-2");
            p2
        }
    };
    assert_ne!(
        first_port, second_port,
        "udphop must hop to a new port after interval"
    );

    // Reply from `s2` (port `42002` != `443`): `UdpHopSocket` MUST rewrite source addr to `canonical_remote` (`127.0.0.1:443`)!
    s2.send_raw(client_addr, b"pong-from-hopped-port");

    let mut in_buf = [0u8; 64];
    let (in_len, rewritten_src) = poll_fn(|cx: &mut Context<'_>| {
        let mut bufs = [IoSliceMut::new(&mut in_buf)];
        let mut meta = [RecvMeta::default()];
        match hop_sock.poll_recv(cx, &mut bufs, &mut meta) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => panic!("udphop poll_recv failed: {e}"),
            Poll::Ready(Ok(cnt)) => {
                assert_eq!(cnt, 1);
                Poll::Ready((meta[0].len, meta[0].addr))
            }
        }
    })
    .await;

    assert_eq!(&in_buf[..in_len], b"pong-from-hopped-port");
    assert_eq!(rewritten_src, canonical_remote);
}

#[tokio::test]
async fn test_udp_finalmask_hysteria_udphop_plus_salamander_composition() {
    let fabric = VirtualUdpFabric::new();
    let hopped_port = 48443u16;
    let canonical_remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let client_local: SocketAddr = "127.0.0.1:54111".parse().unwrap();

    let srv_udp = fabric.bind(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        hopped_port,
    ));
    let client_base = fabric.bind(client_local);

    let ss = StreamSettings {
        hysteria_settings: Some(HysteriaStreamSettings {
            version: Some(2),
            udphop: Some(json!({
                "ports": hopped_port.to_string(),
                "interval": 30
            })),
            ..Default::default()
        }),
        finalmask: Some(FinalMaskConfig {
            tcp: vec![],
            udp: vec![MaskEntry {
                mask_type: "salamander".into(),
                settings: json!({ "password": "composed-mask-secret" }),
            }],
            ..Default::default()
        }),
        ..Default::default()
    };

    let masked_sock = wrap_udp_finalmask_socket(client_base, canonical_remote, Some(&ss)).unwrap();

    // Outgoing: `salamander` (inner) obfuscates payload, `udphop` (outer) rewrites destination 443 -> 48443!
    masked_sock
        .try_send(&Transmit {
            destination: canonical_remote,
            ecn: None,
            contents: b"hello-composed",
            segment_size: None,
            src_ip: None,
        })
        .unwrap();

    let sal = SalamanderConfig::new("composed-mask-secret").unwrap();
    let (mut wire, src) = srv_udp.recv_raw().await;
    assert_eq!(src, client_local);
    let plain_len = sal.deobfuscate_in_place(&mut wire).unwrap();
    assert_eq!(&wire[..plain_len], b"hello-composed");

    // Incoming from hopped port 48443: `udphop` (outer) rewrites source 48443 -> 443, `salamander` (inner) deobfuscates!
    let reply_obfs = sal.obfuscate(b"ack-composed");
    srv_udp.send_raw(client_local, &reply_obfs);

    let mut out_buf = [0u8; 128];
    let (rlen, rsrc) = poll_fn(|cx: &mut Context<'_>| {
        let mut bufs = [IoSliceMut::new(&mut out_buf)];
        let mut meta = [RecvMeta::default()];
        match masked_sock.poll_recv(cx, &mut bufs, &mut meta) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => panic!("recv error: {e}"),
            Poll::Ready(Ok(_)) => Poll::Ready((meta[0].len, meta[0].addr)),
        }
    })
    .await;

    assert_eq!(&out_buf[..rlen], b"ack-composed");
    assert_eq!(rsrc, canonical_remote);
}

#[tokio::test]
async fn test_tcp_fragment_tlshello_and_header_custom_unit() {
    // 1. `fragment` (`tlshello` mode with interval -> splits single TLS record into multiple valid TLS sub-records)
    let (c_half, mut s_half) = tokio::io::duplex(16384);
    let frag_cfg = FragmentConfig::from_settings(&json!({
        "packets": "tlshello",
        "length": "8-12",
        "interval": "1-2"
    }))
    .unwrap();
    let mut frag_stream = FragmentStream::new(box_io_stream(c_half), frag_cfg);

    let fake_ch_body: Vec<u8> = (0u8..45).collect();
    let mut tls_rec = vec![0x16, 0x03, 0x01, 0x00, fake_ch_body.len() as u8];
    tls_rec.extend_from_slice(&fake_ch_body);

    frag_stream.write_all(&tls_rec).await.unwrap();
    frag_stream.flush().await.unwrap();

    let mut reassembled_body = Vec::new();
    let mut sub_record_count = 0usize;
    while reassembled_body.len() < fake_ch_body.len() {
        let mut hdr = [0u8; 5];
        s_half.read_exact(&mut hdr).await.unwrap();
        assert_eq!(&hdr[0..3], &[0x16, 0x03, 0x01]);
        let l = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        assert!(l > 0 && l < fake_ch_body.len());
        let mut part = vec![0u8; l];
        s_half.read_exact(&mut part).await.unwrap();
        reassembled_body.extend_from_slice(&part);
        sub_record_count += 1;
    }
    assert!(
        sub_record_count >= 4,
        "expected >=4 TLS sub-records, got {sub_record_count}"
    );
    assert_eq!(reassembled_body, fake_ch_body);

    // 2. `header-custom` (capture nonce + transform be16(remote_port) + server verification & stripping)
    let (hc_client_io, mut hc_server_io) = tokio::io::duplex(16384);
    let hc_cfg = HeaderCustomTcpConfig::from_settings(&json!({
        "clients": [[
            { "type": "str", "packet": "HL1:" },
            { "rand": 4, "capture": "nonce" },
            { "transform": { "op": "be16", "args": [{ "metadata": "remote_port" }] } }
        ]],
        "servers": [[
            { "type": "str", "packet": "OK:" },
            { "reuse": "nonce" }
        ]]
    }))
    .unwrap();

    let local_sa: SocketAddr = "127.0.0.1:50000".parse().unwrap();
    let remote_sa: SocketAddr = "127.0.0.1:8443".parse().unwrap();
    let mut hc_stream =
        HeaderCustomStream::new(box_io_stream(hc_client_io), hc_cfg, local_sa, remote_sa);

    let srv_task = tokio::spawn(async move {
        let mut client_hdr = [0u8; 10];
        hc_server_io.read_exact(&mut client_hdr).await.unwrap();
        assert_eq!(&client_hdr[0..4], b"HL1:");
        assert_eq!(&client_hdr[8..10], &8443u16.to_be_bytes());

        let mut srv_hdr = Vec::from(&b"OK:"[..]);
        srv_hdr.extend_from_slice(&client_hdr[4..8]);
        hc_server_io.write_all(&srv_hdr).await.unwrap();

        let mut app_in = [0u8; 11];
        hc_server_io.read_exact(&mut app_in).await.unwrap();
        assert_eq!(&app_in, b"app-payload");
        hc_server_io.write_all(b"server-data").await.unwrap();
    });

    hc_stream.write_all(b"app-payload").await.unwrap();
    let mut app_out = [0u8; 11];
    hc_stream.read_exact(&mut app_out).await.unwrap();
    assert_eq!(&app_out, b"server-data");
    srv_task.await.unwrap();
}

// ============================================================================
// 2. BoringSSL uTLS (`Chrome` & `Firefox`) + Vision Splice Detach Test
// ============================================================================

#[tokio::test]
async fn test_boring_tls_chrome_firefox_and_vision_splice_detach() {
    let cert_bundle = generate_self_signed_cert("tls.example.test");
    let mut acc_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acc_builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acc_builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acc_builder.set_private_key(&cert_bundle.pkey).unwrap();
    acc_builder.set_certificate(&cert_bundle.cert).unwrap();
    acc_builder.set_alpn_select_callback(|_, client| {
        boring::ssl::select_next_proto(b"\x02h2\x08http/1.1", client)
            .ok_or(boring::ssl::AlpnError::NOACK)
    });
    let acceptor = Arc::new(acc_builder.build());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let srv_handle = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let acc = acceptor.clone();
            let mut tls_srv = tokio_boring::accept(&acc, &mut tcp).await.unwrap();
            let mut greet = [0u8; 5];
            tls_srv.read_exact(&mut greet).await.unwrap();
            assert_eq!(&greet, b"HELLO");

            tls_srv.write_all(b"VISION_SWITCH").await.unwrap();
            tls_srv.flush().await.unwrap();
            unsafe {
                let ptr = (tls_srv.ssl() as *const boring::ssl::SslRef) as *mut boring_sys::SSL;
                boring_sys::SSL_set_quiet_shutdown(ptr, 1);
            }
            drop(tls_srv);

            tcp.write_all(b"RAW_SPLICE_BYTES").await.unwrap();
            tcp.flush().await.unwrap();

            let mut client_raw = [0u8; 11];
            tcp.read_exact(&mut client_raw).await.unwrap();
            assert_eq!(&client_raw, b"CLIENT_RAW!");
        }
    });

    let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);
    let server = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));

    for fp in ["chrome", "firefox"] {
        let ss = StreamSettings {
            network: Some("tcp".into()),
            security: Some("tls".into()),
            tls_settings: Some(TlsSettings {
                server_name: Some("tls.example.test".into()),
                alpn: vec!["h2".into(), "http/1.1".into()],
                fingerprint: Some(fp.into()),
                pinned_peer_cert_sha256: Some(cert_bundle.sha256_hex.clone()),
                ..Default::default()
            }),
            ..Default::default()
        };

        let mut stream = connect_transport_stream(&server, Some(&ss), &resolver)
            .await
            .unwrap();
        assert_eq!(stream.negotiated_alpn(), Some(&b"h2"[..]));
        assert!(stream.supports_vision_splice());

        stream.write_all(b"HELLO").await.unwrap();
        stream.flush().await.unwrap();

        let mut part = [0u8; 7];
        stream.read_exact(&mut part).await.unwrap();
        assert_eq!(&part, b"VISION_");

        let mut detached = stream
            .try_detach_for_vision()
            .expect("must detach for Vision");
        assert_eq!(detached.pending_plaintext, b"SWITCH");

        let mut remaining_raw = detached.pending_raw_ciphertext;
        while remaining_raw.len() < b"RAW_SPLICE_BYTES".len() {
            let mut tmp = [0u8; 64];
            let n = detached.raw_stream.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            remaining_raw.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(remaining_raw, b"RAW_SPLICE_BYTES");

        detached.raw_stream.write_all(b"CLIENT_RAW!").await.unwrap();
        detached.raw_stream.flush().await.unwrap();
    }

    srv_handle.await.unwrap();
}

// ============================================================================
// 3. Live Xray Loopback Test: REALITY (`Chrome` & `Firefox`, `X25519MLKEM768`)
// ============================================================================

#[tokio::test]
async fn test_live_xray_reality_chrome_and_firefox_and_fallback_reject() {
    let (echo_port, echo_task) = spawn_tcp_echo_server().await;
    let (dest_port, dest_task) = spawn_decoy_tls13_dest_server().await;
    let xray_port = reserve_tcp_port();
    let user_uuid = Uuid::new_v4();
    let (priv_key, pub_key) = generate_reality_keypair();
    let short_id = "a1b2c3d4";

    let xray_cfg = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "port": xray_port,
            "listen": "127.0.0.1",
            "protocol": "vless",
            "settings": {
                "clients": [{ "id": user_uuid.to_string() }],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "show": false,
                    "dest": format!("127.0.0.1:{dest_port}"),
                    "xver": 0,
                    "serverNames": ["example.com"],
                    "privateKey": priv_key,
                    "shortIds": [short_id]
                }
            }
        }],
        "outbounds": [freedom_allow_loopback()]
    });

    let Some(_xray) = XrayProcess::start(&xray_cfg, Some(xray_port)).await else {
        return;
    };
    let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);
    let server = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), xray_port));

    // Test Chrome 155, Firefox 148, and Safari 18+ REALITY handshakes (`X25519MLKEM768` + TCP `fragment` tlshello)
    for fp in ["chrome", "firefox", "safari"] {
        let ss = StreamSettings {
            network: Some("tcp".into()),
            security: Some("reality".into()),
            reality_settings: Some(RealitySettings {
                server_name: Some("example.com".into()),
                fingerprint: Some(fp.into()),
                public_key: pub_key.clone(),
                short_id: short_id.into(),
                spider_x: None,
                mldsa65_verify: None,
                ..Default::default()
            }),
            finalmask: Some(FinalMaskConfig {
                tcp: vec![MaskEntry {
                    mask_type: "fragment".into(),
                    settings: json!({
                        "packets": "tlshello",
                        "length": "40-100",
                        "interval": "0"
                    }),
                }],
                udp: vec![],
                ..Default::default()
            }),
            ..Default::default()
        };

        let mut stream = connect_transport_stream(&server, Some(&ss), &resolver)
            .await
            .unwrap_or_else(|e| panic!("REALITY handshake failed for fingerprint={fp}: {e}"));
        assert!(stream.supports_vision_splice());

        let payload = format!("REALITY live X25519MLKEM768 test payload via {fp}!");
        vless_echo_roundtrip(&mut stream, user_uuid, echo_port, payload.as_bytes()).await;
    }

    // Negative test: wrong short_id triggers Xray REALITY fallback to decoy TLS 1.3 `dest`,
    // which MUST fail HMAC-SHA512 leaf cert verification with `ScError::Tls("REALITY: server cert verification failed")`!
    let bad_ss = StreamSettings {
        network: Some("tcp".into()),
        security: Some("reality".into()),
        reality_settings: Some(RealitySettings {
            server_name: Some("example.com".into()),
            fingerprint: Some("chrome".into()),
            public_key: pub_key,
            short_id: "deadbeef".into(),
            spider_x: None,
            mldsa65_verify: None,
            ..Default::default()
        }),
        ..Default::default()
    };

    let err = match connect_transport_stream(&server, Some(&bad_ss), &resolver).await {
        Ok(_) => panic!("expected REALITY fallback verification error, but succeeded"),
        Err(e) => e,
    };
    match err {
        ScError::Tls(msg) => {
            assert!(
                msg.contains("REALITY: server cert verification failed"),
                "unexpected TLS error message: {msg}"
            );
        }
        other => panic!("expected ScError::Tls, got {other:?}"),
    }

    echo_task.abort();
    dest_task.abort();
}

// ============================================================================
// 4. Live Xray Loopback Test: `gRPC (gun)` + REALITY
// ============================================================================

#[tokio::test]
async fn test_live_xray_grpc_gun_over_reality() {
    let (echo_port, echo_task) = spawn_tcp_echo_server().await;
    let (dest_port, dest_task) = spawn_decoy_tls13_dest_server().await;
    let xray_port = reserve_tcp_port();
    let user_uuid = Uuid::new_v4();
    let (priv_key, pub_key) = generate_reality_keypair();

    let xray_cfg = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "port": xray_port,
            "listen": "127.0.0.1",
            "protocol": "vless",
            "settings": {
                "clients": [{ "id": user_uuid.to_string() }],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "grpc",
                "security": "reality",
                "grpcSettings": {
                    "serviceName": "SharGunService"
                },
                "realitySettings": {
                    "show": false,
                    "dest": format!("127.0.0.1:{dest_port}"),
                    "serverNames": ["example.com"],
                    "privateKey": priv_key,
                    "shortIds": ["0102"]
                }
            }
        }],
        "outbounds": [freedom_allow_loopback()]
    });

    let Some(_xray) = XrayProcess::start(&xray_cfg, Some(xray_port)).await else {
        return;
    };
    let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);
    let server = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), xray_port));

    let ss = StreamSettings {
        network: Some("grpc".into()),
        security: Some("reality".into()),
        grpc_settings: Some(GrpcSettings {
            service_name: Some("SharGunService".into()),
            authority: Some("example.com".into()),
            multi_mode: false,
            user_agent: Some("chrome".into()),
        }),
        reality_settings: Some(RealitySettings {
            server_name: Some("example.com".into()),
            fingerprint: Some("chrome".into()),
            public_key: pub_key,
            short_id: "0102".into(),
            spider_x: None,
            mldsa65_verify: None,
            ..Default::default()
        }),
        ..Default::default()
    };

    let mut stream = connect_transport_stream(&server, Some(&ss), &resolver)
        .await
        .expect("gRPC + REALITY connect");
    assert!(!stream.supports_vision_splice());

    let mut big_payload = vec![0u8; 49_152];
    rand::thread_rng().fill_bytes(&mut big_payload);
    vless_echo_roundtrip(&mut stream, user_uuid, echo_port, &big_payload).await;

    echo_task.abort();
    dest_task.abort();
}

// ============================================================================
// 5. XHTTP Tests (`stream-one` H2 & `packet-up` H2 against live Xray + `packet-up` H3 QUIC)
// ============================================================================

#[tokio::test]
async fn test_live_xray_xhttp_stream_one_and_packet_up_h2() {
    let (echo_port, echo_task) = spawn_tcp_echo_server().await;
    let (dest_port, dest_task) = spawn_decoy_tls13_dest_server().await;
    let xh_one_port = reserve_tcp_port();
    let xh_pkt_port = reserve_tcp_port();
    let user_uuid = Uuid::new_v4();
    let (priv_key, pub_key) = generate_reality_keypair();
    let cert_bundle = generate_self_signed_cert("xh.example.test");

    let cert_file = std::env::temp_dir().join(format!("sc-xh2-cert-{}.pem", Uuid::new_v4()));
    let key_file = std::env::temp_dir().join(format!("sc-xh2-key-{}.pem", Uuid::new_v4()));
    std::fs::write(&cert_file, &cert_bundle.cert_pem).unwrap();
    std::fs::write(&key_file, &cert_bundle.key_pem).unwrap();

    let xray_cfg = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [
            {
                "port": xh_one_port,
                "listen": "127.0.0.1",
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": user_uuid.to_string() }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "xhttpSettings": {
                        "path": "/xh-stream-one",
                        "mode": "stream-one"
                    },
                    "realitySettings": {
                        "show": false,
                        "dest": format!("127.0.0.1:{dest_port}"),
                        "serverNames": ["example.com"],
                        "privateKey": priv_key,
                        "shortIds": [""]
                    }
                }
            },
            {
                "port": xh_pkt_port,
                "listen": "127.0.0.1",
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": user_uuid.to_string() }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "xh.example.test",
                        "certificates": [{
                            "certificateFile": cert_file.to_str().unwrap(),
                            "keyFile": key_file.to_str().unwrap()
                        }]
                    },
                    "xhttpSettings": {
                        "path": "/xh-packet-up",
                        "mode": "packet-up"
                    }
                }
            }
        ],
        "outbounds": [freedom_allow_loopback()]
    });

    let Some(_xray) = XrayProcess::start(&xray_cfg, Some(xh_one_port)).await else {
        return;
    };
    let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);

    // A) `stream-one` H2 over REALITY (Firefox 148)
    let one_target = TargetAddr::Ip(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        xh_one_port,
    ));
    let one_ss = StreamSettings {
        network: Some("xhttp".into()),
        security: Some("reality".into()),
        xhttp_settings: Some(XhttpSettings {
            host: Some("example.com".into()),
            path: Some("/xh-stream-one".into()),
            mode: Some("stream-one".into()),
            headers: HashMap::new(),
            extra: None,
            ..Default::default()
        }),
        reality_settings: Some(RealitySettings {
            server_name: Some("example.com".into()),
            fingerprint: Some("firefox".into()),
            public_key: pub_key,
            short_id: String::new(),
            spider_x: None,
            mldsa65_verify: None,
            ..Default::default()
        }),
        ..Default::default()
    };

    let mut one_stream = connect_transport_stream(&one_target, Some(&one_ss), &resolver)
        .await
        .expect("XHTTP stream-one H2 over REALITY connect");
    vless_echo_roundtrip(
        &mut one_stream,
        user_uuid,
        echo_port,
        b"XHTTP stream-one H2 over REALITY roundtrip!",
    )
    .await;

    // B) `packet-up` H2 over BoringSSL TLS against live Xray (`seq = 0, 1, 2`)
    let pkt_target = TargetAddr::Ip(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        xh_pkt_port,
    ));
    let pkt_ss = StreamSettings {
        network: Some("xhttp".into()),
        security: Some("tls".into()),
        tls_settings: Some(TlsSettings {
            server_name: Some("xh.example.test".into()),
            alpn: vec!["h2".into()],
            fingerprint: Some("chrome".into()),
            pinned_peer_cert_sha256: Some(cert_bundle.sha256_hex),
            ..Default::default()
        }),
        xhttp_settings: Some(XhttpSettings {
            host: Some("xh.example.test".into()),
            path: Some("/xh-packet-up".into()),
            mode: Some("packet-up".into()),
            headers: HashMap::new(),
            extra: None,
            ..Default::default()
        }),
        ..Default::default()
    };

    let mut pkt_stream = connect_transport_stream(&pkt_target, Some(&pkt_ss), &resolver)
        .await
        .expect("XHTTP packet-up H2 connect");
    vless_echo_roundtrip(
        &mut pkt_stream,
        user_uuid,
        echo_port,
        b"XHTTP packet-up #0!",
    )
    .await;
    for seq in 1..=2 {
        let m = format!("XHTTP packet-up follow-up chunk #{seq}");
        pkt_stream.write_all(m.as_bytes()).await.unwrap();
        let mut back = vec![0u8; m.len()];
        pkt_stream.read_exact(&mut back).await.unwrap();
        assert_eq!(back, m.as_bytes());
    }

    let _ = std::fs::remove_file(&cert_file);
    let _ = std::fs::remove_file(&key_file);
    echo_task.abort();
    dest_task.abort();
}

#[tokio::test]
async fn test_xhttp_packet_up_h3_quic_with_salamander_and_udphop() {
    let cert_bundle = generate_self_signed_cert("h3.example.test");

    // 1. If OS UDP sockets are permitted in the current environment, ALSO test against live `/private/tmp/xray-oracle/bin/xray`!
    if let Ok(probe_udp) = std::net::UdpSocket::bind("127.0.0.1:0") {
        let xray_udp_port = probe_udp.local_addr().unwrap().port();
        drop(probe_udp);

        let (echo_port, echo_task) = spawn_tcp_echo_server().await;
        let user_uuid = Uuid::new_v4();
        let cert_file = std::env::temp_dir().join(format!("sc-h3-cert-{}.pem", Uuid::new_v4()));
        let key_file = std::env::temp_dir().join(format!("sc-h3-key-{}.pem", Uuid::new_v4()));
        std::fs::write(&cert_file, &cert_bundle.cert_pem).unwrap();
        std::fs::write(&key_file, &cert_bundle.key_pem).unwrap();

        let xray_cfg = json!({
            "log": { "loglevel": "warning" },
            "inbounds": [{
                "port": xray_udp_port,
                "listen": "127.0.0.1",
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": user_uuid.to_string() }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "h3.example.test",
                        "alpn": ["h3"],
                        "certificates": [{
                            "certificateFile": cert_file.to_str().unwrap(),
                            "keyFile": key_file.to_str().unwrap()
                        }]
                    },
                    "xhttpSettings": {
                        "path": "/xh-packet-h3",
                        "mode": "packet-up"
                    },
                    "finalmask": {
                        "udp": [{
                            "type": "salamander",
                            "settings": { "password": "xray-h3-salamander-key" }
                        }]
                    }
                }
            }],
            "outbounds": [freedom_allow_loopback()]
        });

        let Some(_xray) = XrayProcess::start(&xray_cfg, None).await else {
            return;
        };
        let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);
        let server = TargetAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            xray_udp_port,
        ));
        let ss = StreamSettings {
            network: Some("xhttp".into()),
            security: Some("tls".into()),
            tls_settings: Some(TlsSettings {
                server_name: Some("h3.example.test".into()),
                alpn: vec!["h3".into()],
                fingerprint: Some("chrome".into()),
                pinned_peer_cert_sha256: Some(cert_bundle.sha256_hex.clone()),
                ..Default::default()
            }),
            xhttp_settings: Some(XhttpSettings {
                host: Some("h3.example.test".into()),
                path: Some("/xh-packet-h3".into()),
                mode: Some("packet-up".into()),
                headers: HashMap::new(),
                extra: None,
                ..Default::default()
            }),
            finalmask: Some(FinalMaskConfig {
                tcp: vec![],
                udp: vec![MaskEntry {
                    mask_type: "salamander".into(),
                    settings: json!({ "password": "xray-h3-salamander-key" }),
                }],
                ..Default::default()
            }),
            ..Default::default()
        };

        let (_, _) = bind_masked_quinn_socket(&server, Some(&ss), &resolver)
            .await
            .unwrap();
        let mut live_h3 = connect_transport_stream(&server, Some(&ss), &resolver)
            .await
            .expect("live Xray XHTTP packet-up H3 QUIC connect");
        vless_echo_roundtrip(&mut live_h3, user_uuid, echo_port, b"live Xray H3!").await;
        let _ = std::fs::remove_file(&cert_file);
        let _ = std::fs::remove_file(&key_file);
        echo_task.abort();
    }

    // 2. Always exercise full `quinn` + `h3` + `h3-quinn` + `XHTTP packet-up` + `Salamander` + `UdpHop`
    //    over `quinn::AsyncUdpSocket` verifying exact XHTTP wire paths, session UUID, seq=0..2, and Referer x_padding!
    let fabric = VirtualUdpFabric::new();
    let canonical_srv_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let hopped_srv_addr: SocketAddr = "127.0.0.1:28443".parse().unwrap();
    let client_udp_addr: SocketAddr = "127.0.0.1:58100".parse().unwrap();

    let srv_raw = fabric.bind(hopped_srv_addr);
    let srv_masked: Arc<dyn AsyncUdpSocket> = Arc::new(SalamanderSocket::new(
        srv_raw,
        SalamanderConfig::new("h3-salamander-secret").unwrap(),
    ));

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(
                cert_bundle.der.clone(),
            )],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                cert_bundle.key_pkcs8_der.clone(),
            )),
        )
        .unwrap();
    srv_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls).unwrap(),
    ));
    let runtime = quinn::default_runtime().unwrap();
    let srv_endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(quic_srv_cfg),
        srv_masked,
        runtime,
    )
    .unwrap();

    // Spawn HTTP/3 XHTTP `packet-up` server verifying `GET /xh-h3/{uuid}`, `POST /xh-h3/{uuid}/{seq}`, and `Referer` `x_padding`!
    let srv_task = tokio::spawn(async move {
        let incoming = srv_endpoint.accept().await.unwrap();
        let quinn_conn = incoming.await.unwrap();
        let mut h3_srv = h3::server::Connection::new(h3_quinn::Connection::new(quinn_conn))
            .await
            .unwrap();

        let (down_tx, down_rx) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
        let mut down_rx_opt = Some(down_rx);
        let observed_sid: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let next_expected_seq = Arc::new(Mutex::new(0u64));

        while let Ok(Some(resolver)) = h3_srv.accept().await {
            let (req, mut stream) = resolver.resolve_request().await.unwrap();
            let referer = req
                .headers()
                .get("referer")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(
                referer.contains("x_padding="),
                "missing x_padding in Referer: {referer}"
            );
            let x_count = referer.chars().filter(|&c| c == 'X').count();
            assert!(
                (100..=1000).contains(&x_count),
                "expected 100..=1000 'X' padding chars, got {x_count}"
            );

            let path = req.uri().path().to_string();
            let rest = path
                .strip_prefix("/xh-h3/")
                .expect("path must start with /xh-h3/");

            if req.method() == http::Method::GET {
                assert!(
                    Uuid::parse_str(rest).is_ok(),
                    "session_id must be UUID: {rest}"
                );
                *observed_sid.lock() = Some(rest.to_string());
                let resp = http::Response::builder()
                    .status(200)
                    .header("content-type", "text/event-stream")
                    .body(())
                    .unwrap();
                stream.send_response(resp).await.unwrap();
                let mut down_rx = down_rx_opt.take().expect("single GET downlink");
                tokio::spawn(async move {
                    while let Some(chunk) = down_rx.recv().await {
                        if stream.send_data(chunk).await.is_err() {
                            break;
                        }
                    }
                    let _ = stream.finish().await;
                });
            } else {
                assert_eq!(req.method(), http::Method::POST);
                let (sid, seq_s) = rest.split_once('/').expect("packet-up path /{sid}/{seq}");
                assert!(Uuid::parse_str(sid).is_ok());
                if let Some(ref expected_sid) = *observed_sid.lock() {
                    assert_eq!(sid, expected_sid);
                }
                let seq_num: u64 = seq_s.parse().unwrap();
                {
                    let mut exp = next_expected_seq.lock();
                    assert_eq!(seq_num, *exp, "packet-up seq order");
                    *exp += 1;
                }
                let mut body = Vec::new();
                while let Ok(Some(mut buf)) = stream.recv_data().await {
                    let rem = buf.remaining();
                    body.extend_from_slice(&buf.copy_to_bytes(rem));
                }
                let resp = http::Response::builder().status(200).body(()).unwrap();
                stream.send_response(resp).await.unwrap();
                stream.finish().await.unwrap();

                // Echo payload back on the GET downlink stream!
                let _ = down_tx.send(Bytes::from(body));
            }
        }
    });

    let ss = StreamSettings {
        network: Some("xhttp".into()),
        security: Some("tls".into()),
        tls_settings: Some(TlsSettings {
            server_name: Some("h3.example.test".into()),
            alpn: vec!["h3".into()],
            fingerprint: Some("chrome".into()),
            pinned_peer_cert_sha256: Some(cert_bundle.sha256_hex),
            ..Default::default()
        }),
        xhttp_settings: Some(XhttpSettings {
            host: Some("h3.example.test".into()),
            path: Some("/xh-h3".into()),
            mode: Some("packet-up".into()),
            headers: HashMap::new(),
            extra: None,
            ..Default::default()
        }),
        finalmask: Some(FinalMaskConfig {
            tcp: vec![],
            udp: vec![
                MaskEntry {
                    mask_type: "salamander".into(),
                    settings: json!({ "password": "h3-salamander-secret" }),
                },
                MaskEntry {
                    mask_type: "udphop".into(),
                    settings: json!({
                        "ports": hopped_srv_addr.port().to_string(),
                        "interval": 30
                    }),
                },
            ],
            ..Default::default()
        }),
        ..Default::default()
    };

    let client_raw = fabric.bind(client_udp_addr);
    let client_masked =
        wrap_udp_finalmask_socket(client_raw, canonical_srv_addr, Some(&ss)).unwrap();
    let target = TargetAddr::Ip(canonical_srv_addr);

    let mut h3_stream =
        connect_xhttp_with_quinn_socket(&target, Some(&ss), client_masked, canonical_srv_addr)
            .await
            .expect("XHTTP H3 QUIC + Salamander + UdpHop connect");

    for i in 0..3 {
        let msg = format!("H3 QUIC packet-up payload #{i} over Salamander + UdpHop!");
        h3_stream.write_all(msg.as_bytes()).await.unwrap();
        let mut echoed = vec![0u8; msg.len()];
        tokio::time::timeout(Duration::from_secs(5), h3_stream.read_exact(&mut echoed))
            .await
            .expect("H3 echo timeout")
            .unwrap();
        assert_eq!(echoed, msg.as_bytes());
    }

    drop(h3_stream);
    srv_task.abort();
}

// ============================================================================
// 6. Live Xray Loopback Tests: WebSocket (`?ed=2048`) & TCP `header-custom` + `fragment`
// ============================================================================

#[tokio::test]
async fn test_live_xray_ws_early_data_and_tcp_header_custom() {
    let (echo_port, echo_task) = spawn_tcp_echo_server().await;
    let ws_port = reserve_tcp_port();
    let hc_port = reserve_tcp_port();
    let user_uuid = Uuid::new_v4();
    let cert_bundle = generate_self_signed_cert("ws.example.test");

    let cert_file = std::env::temp_dir().join(format!("sc-ws-cert-{}.pem", Uuid::new_v4()));
    let key_file = std::env::temp_dir().join(format!("sc-ws-key-{}.pem", Uuid::new_v4()));
    std::fs::write(&cert_file, &cert_bundle.cert_pem).unwrap();
    std::fs::write(&key_file, &cert_bundle.key_pem).unwrap();

    let hc_settings = json!({
        "clients": [[
            { "type": "str", "packet": "GET / HTTP/1.1\r\nX-Id: " },
            { "rand": 8, "randRange": "65-90", "capture": "req_id" },
            { "type": "str", "packet": "\r\n\r\n" }
        ]],
        "servers": [[
            { "type": "str", "packet": "HTTP/1.1 200 OK\r\nX-Id: " },
            { "reuse": "req_id" },
            { "type": "str", "packet": "\r\n\r\n" }
        ]]
    });

    let xray_cfg = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [
            {
                "port": ws_port,
                "listen": "127.0.0.1",
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": user_uuid.to_string() }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "ws",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "ws.example.test",
                        "certificates": [{
                            "certificateFile": cert_file.to_str().unwrap(),
                            "keyFile": key_file.to_str().unwrap()
                        }]
                    },
                    "wsSettings": {
                        "path": "/tunnel?ed=2048",
                        "host": "ws.example.test"
                    }
                }
            },
            {
                "port": hc_port,
                "listen": "127.0.0.1",
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": user_uuid.to_string() }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "ws.example.test",
                        "certificates": [{
                            "certificateFile": cert_file.to_str().unwrap(),
                            "keyFile": key_file.to_str().unwrap()
                        }]
                    },
                    "finalmask": {
                        "tcp": [
                            {
                                "type": "fragment",
                                "settings": { "packets": "tlshello", "length": "25-60", "delay": "0" }
                            },
                            {
                                "type": "header-custom",
                                "settings": hc_settings
                            }
                        ]
                    }
                }
            }
        ],
        "outbounds": [freedom_allow_loopback()]
    });

    let Some(_xray) = XrayProcess::start(&xray_cfg, Some(ws_port)).await else {
        return;
    };
    let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);

    // A) WebSocket + TLS + `?ed=2048` early data in `Sec-WebSocket-Protocol`
    let ws_ss = StreamSettings {
        network: Some("ws".into()),
        security: Some("tls".into()),
        tls_settings: Some(TlsSettings {
            server_name: Some("ws.example.test".into()),
            alpn: vec![],
            fingerprint: Some("chrome".into()),
            pinned_peer_cert_sha256: Some(cert_bundle.sha256_hex.clone()),
            ..Default::default()
        }),
        ws_settings: Some(WsSettings {
            path: Some("/tunnel?ed=2048".into()),
            host: Some("ws.example.test".into()),
            headers: HashMap::new(),
            max_early_data: None,
            early_data_header_name: None,
        }),
        ..Default::default()
    };
    let ws_target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ws_port));
    let mut ws_stream = connect_transport_stream(&ws_target, Some(&ws_ss), &resolver)
        .await
        .expect("WS early-data stream setup");
    vless_echo_roundtrip(
        &mut ws_stream,
        user_uuid,
        echo_port,
        b"WS 0-RTT early data via Sec-WebSocket-Protocol!",
    )
    .await;

    // B) TCP `fragment` (inner) + `header-custom` (outer) + TLS against live Xray!
    let hc_ss = StreamSettings {
        network: Some("tcp".into()),
        security: Some("tls".into()),
        tls_settings: Some(TlsSettings {
            server_name: Some("ws.example.test".into()),
            alpn: vec!["h2".into(), "http/1.1".into()],
            fingerprint: Some("firefox".into()),
            pinned_peer_cert_sha256: Some(cert_bundle.sha256_hex),
            ..Default::default()
        }),
        finalmask: Some(FinalMaskConfig {
            tcp: vec![
                MaskEntry {
                    mask_type: "fragment".into(),
                    settings: json!({ "packets": "tlshello", "length": "25-60", "delay": "0" }),
                },
                MaskEntry {
                    mask_type: "header-custom".into(),
                    settings: hc_settings,
                },
            ],
            udp: vec![],
            ..Default::default()
        }),
        ..Default::default()
    };
    let hc_target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), hc_port));
    let mut hc_stream = connect_transport_stream(&hc_target, Some(&hc_ss), &resolver)
        .await
        .expect("TCP header-custom + fragment + TLS connect");
    vless_echo_roundtrip(
        &mut hc_stream,
        user_uuid,
        echo_port,
        b"Live Xray header-custom + fragment roundtrip!",
    )
    .await;

    let _ = std::fs::remove_file(&cert_file);
    let _ = std::fs::remove_file(&key_file);
    echo_task.abort();
}

// ============================================================================
// 7. Live Xray `XHTTP stream-up` + `gRPC multiMode` + `TCP multi-IP fallback`
// ============================================================================

struct MultiIpTestResolver {
    ips: Vec<IpAddr>,
}

#[async_trait::async_trait]
impl DnsResolver for MultiIpTestResolver {
    async fn resolve(&self, _host: &str) -> sc_types::Result<Vec<IpAddr>> {
        Ok(self.ips.clone())
    }

    fn lookup_host_override(&self, _domain: &str) -> Option<sc_types::HostOverride> {
        None
    }
}

#[tokio::test]
async fn test_live_xray_xhttp_stream_up_grpc_multimode_and_tcp_fallback() {
    let (echo_port, echo_task) = spawn_tcp_echo_server().await;
    let (dest_port, dest_task) = spawn_decoy_tls13_dest_server().await;
    let xh_up_port = reserve_tcp_port();
    let grpc_multi_port = reserve_tcp_port();
    let user_uuid = Uuid::new_v4();
    let (priv_key, pub_key) = generate_reality_keypair();

    // Test sequential TCP dial fallback: first IP (`::1`) has no listener on `echo_port` (bound IPv4-only),
    // second IP (`127.0.0.1`) succeeds with `TCP_NODELAY`!
    let custom_resolver: Arc<dyn DnsResolver> = Arc::new(MultiIpTestResolver {
        ips: vec![
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ],
    });
    let dom_target = TargetAddr::Domain("fallback.test".into(), echo_port);
    let mut raw_fb = connect_transport_stream(&dom_target, None, &custom_resolver)
        .await
        .expect("TCP sequential fallback connect");
    raw_fb.write_all(b"tcp-fallback-ok").await.unwrap();
    let mut fb_echo = [0u8; 15];
    raw_fb.read_exact(&mut fb_echo).await.unwrap();
    assert_eq!(&fb_echo, b"tcp-fallback-ok");

    let xray_cfg = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [
            {
                "port": xh_up_port,
                "listen": "127.0.0.1",
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": user_uuid.to_string() }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "xhttpSettings": {
                        "path": "/xh-stream-up",
                        "mode": "stream-up"
                    },
                    "realitySettings": {
                        "show": false,
                        "dest": format!("127.0.0.1:{dest_port}"),
                        "serverNames": ["example.com"],
                        "privateKey": priv_key,
                        "shortIds": ["abcd"]
                    }
                }
            },
            {
                "port": grpc_multi_port,
                "listen": "127.0.0.1",
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": user_uuid.to_string() }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "grpc",
                    "security": "reality",
                    "grpcSettings": {
                        "serviceName": "MultiGunSvc",
                        "multiMode": true
                    },
                    "realitySettings": {
                        "show": false,
                        "dest": format!("127.0.0.1:{dest_port}"),
                        "serverNames": ["example.com"],
                        "privateKey": priv_key,
                        "shortIds": ["abcd"]
                    }
                }
            }
        ],
        "outbounds": [freedom_allow_loopback()]
    });

    let Some(_xray) = XrayProcess::start(&xray_cfg, Some(xh_up_port)).await else {
        return;
    };
    let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);

    // 1. XHTTP `stream-up` over REALITY
    let xh_up_ss = StreamSettings {
        network: Some("splithttp".into()),
        security: Some("reality".into()),
        xhttp_settings: Some(XhttpSettings {
            host: Some("example.com".into()),
            path: Some("/xh-stream-up".into()),
            mode: Some("stream-up".into()),
            headers: HashMap::new(),
            extra: None,
            ..Default::default()
        }),
        reality_settings: Some(RealitySettings {
            server_name: Some("example.com".into()),
            fingerprint: Some("chrome".into()),
            public_key: pub_key.clone(),
            short_id: "abcd".into(),
            spider_x: None,
            mldsa65_verify: None,
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut xh_up = connect_transport_stream(
        &TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), xh_up_port)),
        Some(&xh_up_ss),
        &resolver,
    )
    .await
    .expect("XHTTP stream-up over REALITY connect");
    vless_echo_roundtrip(
        &mut xh_up,
        user_uuid,
        echo_port,
        b"XHTTP stream-up H2 over REALITY!",
    )
    .await;

    // 2. gRPC `multiMode: true` (`TunMulti` / `MultiHunk`) over REALITY
    let grpc_multi_ss = StreamSettings {
        network: Some("grpc".into()),
        security: Some("reality".into()),
        grpc_settings: Some(GrpcSettings {
            service_name: Some("MultiGunSvc".into()),
            authority: Some("example.com".into()),
            multi_mode: true,
            user_agent: Some("firefox".into()),
        }),
        reality_settings: Some(RealitySettings {
            server_name: Some("example.com".into()),
            fingerprint: Some("firefox".into()),
            public_key: pub_key,
            short_id: "abcd".into(),
            spider_x: None,
            mldsa65_verify: None,
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut grpc_multi = connect_transport_stream(
        &TargetAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            grpc_multi_port,
        )),
        Some(&grpc_multi_ss),
        &resolver,
    )
    .await
    .expect("gRPC TunMulti over REALITY connect");
    vless_echo_roundtrip(
        &mut grpc_multi,
        user_uuid,
        echo_port,
        b"gRPC TunMulti MultiHunk over REALITY!",
    )
    .await;

    echo_task.abort();
    dest_task.abort();
}

// ============================================================================
// 8. Phase 2A Integration: `XmuxPool` Rotation / `shed_idle`, `dialerProxy`, & `iOS` REALITY
// ============================================================================

struct CountingLoopbackProxyDialer {
    calls: AtomicUsize,
    forward_to: SocketAddr,
}

#[async_trait::async_trait]
impl sc_types::ProxyDialer for CountingLoopbackProxyDialer {
    async fn dial_proxy_stream(
        &self,
        tag: &str,
        _target: &TargetAddr,
        depth: u8,
    ) -> sc_types::Result<sc_types::BoxStream> {
        assert_eq!(tag, "front-hop");
        assert!(depth <= 4);
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let tcp = TcpStream::connect(self.forward_to)
            .await
            .map_err(ScError::Io)?;
        Ok(box_io_stream(tcp))
    }
}

use std::sync::atomic::AtomicUsize;

#[tokio::test]
async fn test_xmux_pool_rotation_shed_idle_poll_shutdown_and_dialer_proxy() {
    use sc_transport::connect_transport_stream_with_opts;
    use sc_transport::xhttp::XmuxPool;
    use sc_types::config::SockoptConfig;

    let cert_bundle = generate_self_signed_cert("xmux.example.test");
    let mut acc_b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acc_b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    acc_b.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    acc_b.set_private_key(&cert_bundle.pkey).unwrap();
    acc_b.set_certificate(&cert_bundle.cert).unwrap();
    acc_b.set_alpn_select_callback(|_, client| {
        boring::ssl::select_next_proto(b"\x02h2\x08http/1.1", client)
            .ok_or(boring::ssl::AlpnError::NOACK)
    });
    let acceptor = Arc::new(acc_b.build());

    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let tcp_accepts_srv = tcp_accepts.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();

    // H2 echo server counting distinct underlying TCP+TLS connections!
    let srv_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tcp_accepts_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = tokio_boring::accept(&acc, tcp).await else {
                    return;
                };
                let Ok(mut h2_srv) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                    tokio::spawn(async move {
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        let Ok(mut send) = respond.send_response(resp, false) else {
                            return;
                        };
                        let mut body = req.into_body();
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            if send.send_data(chunk, false).is_err() {
                                return;
                            }
                        }
                        let _ = send.send_data(Bytes::new(), true);
                    });
                }
            });
        }
    });

    let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);
    let target = TargetAddr::Ip(srv_addr);

    let ss = StreamSettings {
        network: Some("xhttp".into()),
        security: Some("tls".into()),
        tls_settings: Some(TlsSettings {
            server_name: Some("xmux.example.test".into()),
            alpn: vec![], // Default TLS ALPN `["h2", "http/1.1"]`
            fingerprint: Some("ios".into()),
            pinned_peer_cert_sha256: Some(cert_bundle.sha256_hex.clone()),
            verify_peer_cert_by_name: None,
        }),
        xhttp_settings: Some(XhttpSettings {
            host: Some("xmux.example.test".into()),
            path: Some("/xmux-echo".into()),
            mode: Some("stream-one".into()),
            xmux: Some(json!({
                "maxConnections": 1,
                "cMaxReuseTimes": 2
            })),
            ..Default::default()
        }),
        sockopt: Some(SockoptConfig {
            dialer_proxy: Some("front-hop".into()),
            ..Default::default()
        }),
        ..Default::default()
    };

    // Depth limit guard (`proxy_depth >= 4`) MUST reject dialerProxy chains cleanly!
    let dialer_impl = Arc::new(CountingLoopbackProxyDialer {
        calls: AtomicUsize::new(0),
        forward_to: srv_addr,
    });
    let dialer_dyn: Arc<dyn sc_types::ProxyDialer> = dialer_impl.clone();
    let depth_err = connect_transport_stream_with_opts(
        &target,
        Some(&ss),
        &resolver,
        Some(&dialer_dyn),
        None,
        4,
    )
    .await;
    assert!(depth_err.is_err(), "proxy_depth=4 must be rejected");

    let pool = XmuxPool::from_stream_settings(Some(&ss)).unwrap();

    // Stream #1 & Stream #2 reuse the SAME underlying H2+TLS+dialerProxy connection (`cMaxReuseTimes = 2`)!
    for idx in 1..=2 {
        let mut s = connect_transport_stream_with_opts(
            &target,
            Some(&ss),
            &resolver,
            Some(&dialer_dyn),
            Some(&pool),
            0,
        )
        .await
        .unwrap();
        let msg = format!("xmux-payload-{idx}");
        s.write_all(msg.as_bytes()).await.unwrap();
        // `shutdown().await` MUST wait until final chunk + END_STREAM are flushed onto H2!
        s.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        s.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, msg.as_bytes());
    }

    assert_eq!(
        tcp_accepts.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "streams #1 and #2 must multiplex onto a single TCP+TLS connection"
    );
    assert_eq!(
        dialer_impl.calls.load(std::sync::atomic::Ordering::SeqCst),
        1
    );

    // Stream #3 exceeds `cMaxReuseTimes = 2` -> rotates to a 2nd underlying TCP+TLS connection!
    {
        let mut s3 = connect_transport_stream_with_opts(
            &target,
            Some(&ss),
            &resolver,
            Some(&dialer_dyn),
            Some(&pool),
            0,
        )
        .await
        .unwrap();
        s3.write_all(b"after-rotation").await.unwrap();
        s3.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        s3.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"after-rotation");
    }

    assert_eq!(
        tcp_accepts.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "stream #3 must rotate to a fresh H2 connection after cMaxReuseTimes=2"
    );
    assert_eq!(pool.len(), 1);
    assert_eq!(pool.shed_idle(), 1);
    assert!(pool.is_empty());
    assert_eq!(pool.reset_all(), 0);

    srv_task.abort();
}

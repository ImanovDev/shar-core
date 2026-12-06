use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit, generic_array::GenericArray};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use async_trait::async_trait;
use hkdf::Hkdf;
use sc_router::balancer::ObservatoryTable;
use sc_router::dns::{QTYPE_A, RouterDnsResolver, build_dns_query};
use sc_router::geodata::{
    Attribute, AttributeTypedValue, Cidr, Domain, DomainMatcher, DomainType, GeoIp, GeoIpList,
    GeoSite, GeoSiteList, IpMatcher, list_dat_codes, load_geoip_entry, load_geosite_entry,
};
use sc_router::router::RouterEngine;
use sc_router::sniffer::{sniff_tcp, sniff_udp};
use sc_types::config::{
    BalancerConfig, BalancerStrategy, DnsConfig, EngineConfig, ObservatoryConfig, OutboundConfig,
    RoutingConfig, RoutingRule,
};
use sc_types::stats::OutboundTelemetry;
use sc_types::{
    BoxDatagram, BoxStream, DnsResolver, ScError, HostOverride, OutboundHandler, Result,
    RouteContext, TargetAddr, TrafficDispatcher, box_io_stream,
};
use parking_lot::Mutex;
use prost::Message;
use serde_json::json;
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn resources_dir() -> PathBuf {
    static FIXTURE_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    FIXTURE_DIR
        .get_or_init(|| {
            let dir = std::env::temp_dir().join(format!("sc_router_fixtures_{}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("create fixture dir");

            // 1. Synthetic `geoip.dat` (`PRIVATE`, `RU`)
            let geoip = GeoIpList {
                entry: vec![
                    GeoIp {
                        code: "PRIVATE".to_string(),
                        cidr: vec![
                            Cidr { ip: vec![10, 0, 0, 0], prefix: 8 },
                            Cidr { ip: vec![172, 16, 0, 0], prefix: 12 },
                            Cidr { ip: vec![192, 168, 0, 0], prefix: 16 },
                            Cidr { ip: vec![127, 0, 0, 0], prefix: 8 },
                        ],
                        reverse_match: false,
                    },
                    GeoIp {
                        code: "RU".to_string(),
                        cidr: vec![
                            Cidr { ip: vec![77, 88, 0, 0], prefix: 18 },
                            Cidr { ip: vec![93, 158, 134, 0], prefix: 24 },
                        ],
                        reverse_match: false,
                    },
                ],
            };
            std::fs::write(dir.join("geoip.dat"), geoip.encode_to_vec()).expect("write geoip.dat");

            // 2. Synthetic `geosite.dat` (`CATEGORY-ADS-ALL`, `PRIVATE`)
            let mut ad_domains = vec![Domain {
                r#type: DomainType::RootDomain as i32,
                value: "doubleclick.net".to_string(),
                attribute: vec![],
            }];
            for i in 0..150 {
                ad_domains.push(Domain {
                    r#type: DomainType::RootDomain as i32,
                    value: format!("ad-network-{i}.example"),
                    attribute: vec![],
                });
            }
            let geosite = GeoSiteList {
                entry: vec![
                    GeoSite {
                        code: "CATEGORY-ADS-ALL".to_string(),
                        domain: ad_domains,
                    },
                    GeoSite {
                        code: "PRIVATE".to_string(),
                        domain: vec![Domain {
                            r#type: DomainType::RootDomain as i32,
                            value: "local".to_string(),
                            attribute: vec![],
                        }],
                    },
                ],
            };
            std::fs::write(dir.join("geosite.dat"), geosite.encode_to_vec())
                .expect("write geosite.dat");

            // 3. Synthetic custom `filter.dat` (`CAT-ALPHA`, `CAT-BETA`, `SAFESEARCH-*`)
            let mut alpha_domains = vec![
                Domain {
                    r#type: DomainType::RootDomain as i32,
                    value: "blocked-alpha.example".to_string(),
                    attribute: vec![],
                },
                Domain {
                    r#type: DomainType::RootDomain as i32,
                    value: "blocked-beta.example".to_string(),
                    attribute: vec![],
                },
            ];
            for i in 0..200 {
                alpha_domains.push(Domain {
                    r#type: DomainType::RootDomain as i32,
                    value: format!("alpha-{i}.blocked.example"),
                    attribute: vec![],
                });
            }
            let mut beta_domains = vec![
                Domain {
                    r#type: DomainType::RootDomain as i32,
                    value: "wager-alpha.example".to_string(),
                    attribute: vec![],
                },
                Domain {
                    r#type: DomainType::RootDomain as i32,
                    value: "wager-beta.example".to_string(),
                    attribute: vec![],
                },
            ];
            for i in 0..150 {
                beta_domains.push(Domain {
                    r#type: DomainType::RootDomain as i32,
                    value: format!("beta-{i}.blocked.example"),
                    attribute: vec![],
                });
            }
            let filter_list = GeoSiteList {
                entry: vec![
                    GeoSite { code: "CAT-ALPHA".to_string(), domain: alpha_domains },
                    GeoSite { code: "CAT-BETA".to_string(), domain: beta_domains },
                    GeoSite {
                        code: "SAFESEARCH-GOOGLE".to_string(),
                        domain: vec![
                            Domain { r#type: DomainType::Full as i32, value: "www.google.com".to_string(), attribute: vec![] },
                            Domain { r#type: DomainType::Full as i32, value: "www.google.ru".to_string(), attribute: vec![] },
                        ],
                    },
                    GeoSite {
                        code: "SAFESEARCH-YOUTUBE".to_string(),
                        domain: vec![Domain { r#type: DomainType::Full as i32, value: "www.youtube.com".to_string(), attribute: vec![] }],
                    },
                    GeoSite {
                        code: "SAFESEARCH-BING".to_string(),
                        domain: vec![Domain { r#type: DomainType::Full as i32, value: "www.bing.com".to_string(), attribute: vec![] }],
                    },
                    GeoSite {
                        code: "SAFESEARCH-DUCKDUCKGO".to_string(),
                        domain: vec![Domain { r#type: DomainType::Full as i32, value: "duckduckgo.com".to_string(), attribute: vec![] }],
                    },
                    GeoSite {
                        code: "SAFESEARCH-YANDEX".to_string(),
                        domain: vec![
                            Domain { r#type: DomainType::Full as i32, value: "yandex.ru".to_string(), attribute: vec![] },
                            Domain { r#type: DomainType::Full as i32, value: "www.yandex.ru".to_string(), attribute: vec![] },
                        ],
                    },
                    GeoSite {
                        code: "SAFESEARCH-PIXABAY".to_string(),
                        domain: vec![Domain { r#type: DomainType::Full as i32, value: "pixabay.com".to_string(), attribute: vec![] }],
                    },
                ],
            };
            std::fs::write(dir.join("filter.dat"), filter_list.encode_to_vec())
                .expect("write filter.dat");

            dir
        })
        .clone()
}

// ============================================================================
// 1. GeoData Streaming `.dat` Tests (`filter.dat`, `geosite.dat`, `geoip.dat`, `@attr`)
// ============================================================================

#[test]
fn test_custom_filter_dat_categories_and_matching() {
    let res_dir = resources_dir();
    let filter_path = res_dir.join("filter.dat");

    let codes = list_dat_codes(&filter_path).expect("list_dat_codes on filter.dat");
    for expected in [
        "CAT-ALPHA",
        "CAT-BETA",
        "SAFESEARCH-GOOGLE",
        "SAFESEARCH-YOUTUBE",
        "SAFESEARCH-BING",
        "SAFESEARCH-DUCKDUCKGO",
        "SAFESEARCH-YANDEX",
        "SAFESEARCH-PIXABAY",
    ] {
        assert!(
            codes.iter().any(|c| c == expected),
            "missing required tag {expected} in filter.dat (found: {codes:?})"
        );
    }

    let alpha_site = load_geosite_entry(&filter_path, "cat-alpha").expect("load CAT-ALPHA");
    assert!(
        alpha_site.domain.len() >= 200,
        "expected >=200 cat-alpha domains, got {}",
        alpha_site.domain.len()
    );

    let beta_site = load_geosite_entry(&filter_path, "cat-beta").expect("load CAT-BETA");
    assert!(
        beta_site.domain.len() >= 150,
        "expected >=150 cat-beta domains, got {}",
        beta_site.domain.len()
    );

    let matcher = DomainMatcher::from_rules(
        &[
            "ext:filter.dat:cat-alpha".to_string(),
            "ext:filter.dat:cat-beta".to_string(),
        ],
        DomainType::Plain,
        Some(&res_dir),
    )
    .expect("build DomainMatcher from filter.dat");

    // Blocked categories (case-insensitive, subdomains + exact):
    assert!(matcher.matches("blocked-alpha.example"));
    assert!(matcher.matches("WWW.BLOCKED-ALPHA.EXAMPLE."));
    assert!(matcher.matches("www.blocked-beta.example"));
    assert!(matcher.matches("www.wager-alpha.example"));
    assert!(matcher.matches("wager-beta.example"));

    // Allowed normal sites:
    assert!(!matcher.matches("example.com"));
    assert!(!matcher.matches("www.google.com"));
    assert!(!matcher.matches("apple.com"));

    // SafeSearch Google list from filter.dat:
    let ss_google = DomainMatcher::from_rules(
        &["ext:filter.dat:safesearch-google".to_string()],
        DomainType::Full,
        Some(&res_dir),
    )
    .expect("load safesearch-google");
    assert!(ss_google.matches("www.google.com"));
    assert!(ss_google.matches("WWW.GOOGLE.RU"));
    assert!(!ss_google.matches("example.com"));
}

#[test]
fn test_real_geoip_and_geosite_dat_and_attr_filtering() {
    let res_dir = resources_dir();

    // Streaming seek into 19.9 MB `geoip.dat` for PRIVATE and RU:
    let ru_geoip = load_geoip_entry(&res_dir.join("geoip.dat"), "ru").expect("load geoip:ru");
    assert!(!ru_geoip.cidr.is_empty(), "geoip:ru should have CIDRs");

    let ip_matcher = IpMatcher::from_rules(
        &["geoip:private".to_string(), "203.0.113.0/24".to_string()],
        Some(&res_dir),
    )
    .expect("build IpMatcher");
    assert!(ip_matcher.matches("10.1.2.3".parse().unwrap()));
    assert!(ip_matcher.matches("192.168.1.1".parse().unwrap()));
    assert!(ip_matcher.matches("127.0.0.1".parse().unwrap()));
    assert!(ip_matcher.matches("203.0.113.42".parse().unwrap()));
    assert!(!ip_matcher.matches("1.1.1.1".parse().unwrap()));

    // Negated IP rule (`!10.0.0.0/8`) and nested supernet/subnet coalescing (`10.0.0.0/8` + `10.1.0.0/16`):
    let nested_ip =
        IpMatcher::from_rules(&["10.0.0.0/8".to_string(), "10.1.0.0/16".to_string()], None)
            .unwrap();
    // Crucial check: 10.2.0.1 is after 10.1.0.0/16 and inside 10.0.0.0/8!
    assert!(nested_ip.matches("10.2.0.1".parse().unwrap()));

    let neg_ip = IpMatcher::from_rules(&["!10.0.0.0/8".to_string()], None).unwrap();
    assert!(!neg_ip.matches("10.5.5.5".parse().unwrap()));
    assert!(neg_ip.matches("8.8.8.8".parse().unwrap()));

    // Real `geosite.dat` (`geosite:category-ads-all`):
    let ads_matcher = DomainMatcher::from_rules(
        &["geosite:category-ads-all".to_string()],
        DomainType::Plain,
        Some(&res_dir),
    )
    .expect("load geosite:category-ads-all");
    assert!(ads_matcher.domain_count_estimate() > 100);
    assert!(ads_matcher.matches("doubleclick.net"));

    // Test `@attr` filtering on an encoded GeoSiteList `.dat`:
    let tmp_dir = std::env::temp_dir().join(format!("sc_router_attr_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let custom_dat = tmp_dir.join("custom_attr.dat");
    let list = GeoSiteList {
        entry: vec![GeoSite {
            code: "TESTCAT".to_string(),
            domain: vec![
                Domain {
                    r#type: DomainType::RootDomain as i32,
                    value: "ads.vendor.example".to_string(),
                    attribute: vec![Attribute {
                        key: "ads".to_string(),
                        typed_value: Some(AttributeTypedValue::BoolValue(true)),
                    }],
                },
                Domain {
                    r#type: DomainType::RootDomain as i32,
                    value: "main.vendor.example".to_string(),
                    attribute: vec![],
                },
            ],
        }],
    };
    std::fs::write(&custom_dat, list.encode_to_vec()).unwrap();

    let only_ads = DomainMatcher::from_rules(
        &["ext:custom_attr.dat:testcat@ads".to_string()],
        DomainType::Plain,
        Some(&tmp_dir),
    )
    .unwrap();
    assert!(only_ads.matches("sub.ads.vendor.example"));
    assert!(!only_ads.matches("main.vendor.example"));
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

// ============================================================================
// 2. Sniffer Tests (HTTP Host, TLS SNI, Encrypted QUIC v1 & QUIC v2 Initial SNI)
// ============================================================================

fn build_tls_client_hello_handshake(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut sni_ext_body = Vec::new();
    let list_len = (3 + sni_bytes.len()) as u16;
    sni_ext_body.extend_from_slice(&list_len.to_be_bytes());
    sni_ext_body.push(0x00); // host_name
    sni_ext_body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_ext_body.extend_from_slice(sni_bytes);

    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name
    exts.extend_from_slice(&(sni_ext_body.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext_body);
    // Add supported_versions extension (0x002b) as in TLS 1.3
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.extend_from_slice(&[0x02, 0x03, 0x04]);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // LegacyVersion TLS 1.2
    body.extend_from_slice(&[0xaa; 32]); // Random
    body.push(0x00); // SessionID len = 0
    body.extend_from_slice(&2u16.to_be_bytes()); // CipherSuites len = 2
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(0x01); // Compression methods len = 1
    body.push(0x00); // null compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // ClientHello
    let len = body.len() as u32;
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

fn build_tls_record(sni: &str) -> Vec<u8> {
    let hs = build_tls_client_hello_handshake(sni);
    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn encode_quic_varint_2b(val: usize) -> [u8; 2] {
    assert!(val < 16384);
    let v = (val as u16) | 0x4000;
    v.to_be_bytes()
}

fn hkdf_expand_tls13(prk: &Hkdf<Sha256>, label: &str, out: &mut [u8]) {
    let mut info = Vec::new();
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(0x00);
    prk.expand(&info, out).unwrap();
}

fn build_encrypted_quic_initial_packet(
    version: u32,
    dcid: &[u8],
    pkt_num: u16,
    crypto_offset: usize,
    crypto_slice: &[u8],
) -> Vec<u8> {
    let (salt, type_bits, label_prefix): ([u8; 20], u8, &str) = if version == 0x6b33_43cf {
        (
            [
                0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
                0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
            ],
            0b01,
            "quicv2",
        )
    } else {
        (
            [
                0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
                0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
            ],
            0b00,
            "quic",
        )
    };

    let (_, init_hk) = Hkdf::<Sha256>::extract(Some(&salt), dcid);
    let mut client_in = [0u8; 32];
    hkdf_expand_tls13(&init_hk, "client in", &mut client_in);
    let client_hk = Hkdf::<Sha256>::from_prk(&client_in).unwrap();

    let mut hp_key = [0u8; 16];
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    hkdf_expand_tls13(&client_hk, &format!("{label_prefix} hp"), &mut hp_key);
    hkdf_expand_tls13(&client_hk, &format!("{label_prefix} key"), &mut key);
    hkdf_expand_tls13(&client_hk, &format!("{label_prefix} iv"), &mut iv);

    // Build plaintext CRYPTO frame (0x06) + PADDING so sample (hdr_len+4..hdr_len+20) is well-covered.
    let mut frames = Vec::new();
    frames.push(0x06); // CRYPTO frame
    frames.extend_from_slice(&encode_quic_varint_2b(crypto_offset));
    frames.extend_from_slice(&encode_quic_varint_2b(crypto_slice.len()));
    frames.extend_from_slice(crypto_slice);
    while frames.len() < 32 {
        frames.push(0x00); // PADDING
    }

    let pn_bytes = pkt_num.to_be_bytes(); // 2-byte PN -> pn_len_bits = 0x01
    let first_byte_unmasked = 0xc0 | (type_bits << 4) | 0x01;
    let payload_plus_pn_and_tag_len = 2 + frames.len() + 16;

    let mut unmasked_hdr = Vec::new();
    unmasked_hdr.push(first_byte_unmasked);
    unmasked_hdr.extend_from_slice(&version.to_be_bytes());
    unmasked_hdr.push(dcid.len() as u8);
    unmasked_hdr.extend_from_slice(dcid);
    unmasked_hdr.push(0x00); // SCID len = 0
    unmasked_hdr.push(0x00); // Token len = 0
    unmasked_hdr.extend_from_slice(&encode_quic_varint_2b(payload_plus_pn_and_tag_len));
    let hdr_len = unmasked_hdr.len();
    unmasked_hdr.extend_from_slice(&pn_bytes);

    let mut nonce = iv;
    nonce[10] ^= pn_bytes[0];
    nonce[11] ^= pn_bytes[1];

    let gcm = Aes128Gcm::new_from_slice(&key).unwrap();
    let ciphertext = gcm
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &frames,
                aad: &unmasked_hdr,
            },
        )
        .unwrap();

    let mut pkt = unmasked_hdr;
    pkt.extend_from_slice(&ciphertext);

    // Apply AES-128-ECB header protection
    let mut sample = GenericArray::clone_from_slice(&pkt[hdr_len + 4..hdr_len + 20]);
    let ecb = Aes128::new(GenericArray::from_slice(&hp_key));
    ecb.encrypt_block(&mut sample);
    pkt[0] ^= sample[0] & 0x0f;
    pkt[hdr_len] ^= sample[1];
    pkt[hdr_len + 1] ^= sample[2];
    pkt
}

#[test]
fn test_sniff_http_tls_and_quic_v1_v2() {
    // HTTP/1.1 Host extraction (case-insensitive, port stripped, IP literals ignored):
    let http_req =
        b"GET /index.html HTTP/1.1\r\nUser-Agent: test\r\nHost: Sub.Example.ORG:8080\r\n\r\n";
    assert_eq!(
        sniff_tcp(http_req),
        Some(("http", "sub.example.org".to_string()))
    );

    let http_ip = b"GET / HTTP/1.1\r\nHost: 192.168.1.1:8080\r\n\r\n";
    assert_eq!(sniff_tcp(http_ip), None);

    // TLS ClientHello SNI extraction:
    let tls_pkt = build_tls_record("Video.SharTest.COM");
    assert_eq!(
        sniff_tcp(&tls_pkt),
        Some(("tls", "video.shartest.com".to_string()))
    );

    // TLS ignores IP literals and trailing dots:
    assert_eq!(sniff_tcp(&build_tls_record("1.2.3.4")), None);
    assert_eq!(sniff_tcp(&build_tls_record("trailing.dot.com.")), None);

    // Encrypted QUIC v1 Initial ClientHello:
    let ch = build_tls_client_hello_handshake("QuicV1.Stream.Example");
    let quic_v1_pkt = build_encrypted_quic_initial_packet(
        0x0000_0001,
        b"\x83\x94\xc8\xf0\x3e\x51\x57\x08",
        1,
        0,
        &ch,
    );
    assert_eq!(
        sniff_udp(&quic_v1_pkt),
        Some(("quic", "quicv1.stream.example".to_string()))
    );

    // Encrypted QUIC v2 (`0x6b3343cf`) coalesced out-of-order CRYPTO frames!
    let ch_v2 = build_tls_client_hello_handshake("QuicV2.Coalesced.Example");
    let mid = ch_v2.len() / 2;
    let pkt_part2 = build_encrypted_quic_initial_packet(
        0x6b33_43cf,
        b"\x11\x22\x33\x44\x55\x66\x77\x88",
        2,
        mid,
        &ch_v2[mid..],
    );
    let pkt_part1 = build_encrypted_quic_initial_packet(
        0x6b33_43cf,
        b"\x11\x22\x33\x44\x55\x66\x77\x88",
        1,
        0,
        &ch_v2[..mid],
    );
    let mut coalesced = pkt_part2;
    coalesced.extend_from_slice(&[0x00, 0x00]); // inter-packet zero padding
    coalesced.extend_from_slice(&pkt_part1);
    assert_eq!(
        sniff_udp(&coalesced),
        Some(("quic", "quicv2.coalesced.example".to_string()))
    );
}

// ============================================================================
// 3. RouterEngine + SafeSearch DNS + Content Filter + Balancer LeastPing Tests
// ============================================================================

type RecordedConnections = Arc<Mutex<Vec<(TargetAddr, Vec<u8>)>>>;

struct RecordingMockOutbound {
    tag: String,
    proto: String,
    telemetry: Arc<OutboundTelemetry>,
    recorded: RecordedConnections,
}

impl RecordingMockOutbound {
    fn new(tag: &str, proto: &str) -> (Arc<Self>, RecordedConnections) {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let ob = Arc::new(Self {
            tag: tag.to_string(),
            proto: proto.to_string(),
            telemetry: Arc::new(OutboundTelemetry::new(tag, proto, false, false)),
            recorded: Arc::clone(&recorded),
        });
        (ob, recorded)
    }
}

#[async_trait]
impl OutboundHandler for RecordingMockOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol_name(&self) -> &str {
        &self.proto
    }

    fn telemetry(&self) -> &Arc<OutboundTelemetry> {
        &self.telemetry
    }

    async fn connect_stream(&self, target: &TargetAddr) -> Result<BoxStream> {
        let rec = Arc::clone(&self.recorded);
        let tgt = target.clone();
        let (client, mut server) = tokio::io::duplex(16384);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let n = server.read(&mut buf).await.unwrap_or(0);
            rec.lock().push((tgt, buf[..n].to_vec()));
            let _ = server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await;
            let _ = server.shutdown().await;
        });
        Ok(box_io_stream(client))
    }

    async fn connect_datagram(&self, _target: &TargetAddr) -> Result<BoxDatagram> {
        Err(ScError::Other("mock datagram unused".into()))
    }
}

/// Spawn a minimal RFC 1035 TCP port-53 mock DNS server returning custom IPv4 A answers per domain.
async fn spawn_mock_tcp_dns_server(answers: HashMap<String, Ipv4Addr>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let answers = Arc::new(answers);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let answers = Arc::clone(&answers);
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                while stream.read_exact(&mut len_buf).await.is_ok() {
                    let n = u16::from_be_bytes(len_buf) as usize;
                    if n < 12 {
                        break;
                    }
                    let mut buf = vec![0u8; n];
                    if stream.read_exact(&mut buf).await.is_err() {
                        break;
                    }
                    let mut pos = 12usize;
                    let mut labels = Vec::new();
                    while pos < n && buf[pos] != 0 {
                        let l = buf[pos] as usize;
                        if pos + 1 + l > n {
                            break;
                        }
                        if let Ok(s) = std::str::from_utf8(&buf[pos + 1..pos + 1 + l]) {
                            labels.push(s.to_ascii_lowercase());
                        }
                        pos += 1 + l;
                    }
                    let qname = labels.join(".");
                    let qend = (pos + 5).min(n);
                    let qtype = if pos + 3 <= n {
                        u16::from_be_bytes([buf[pos + 1], buf[pos + 2]])
                    } else {
                        1
                    };

                    let mut resp = Vec::new();
                    resp.extend_from_slice(&buf[0..2]); // TXID
                    if let Some(&ip4) = answers.get(&qname) {
                        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
                        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
                        let ancount: u16 = if qtype == QTYPE_A { 1 } else { 0 };
                        resp.extend_from_slice(&ancount.to_be_bytes());
                        resp.extend_from_slice(&0u16.to_be_bytes());
                        resp.extend_from_slice(&0u16.to_be_bytes());
                        resp.extend_from_slice(&buf[12..qend]);
                        if qtype == QTYPE_A {
                            resp.extend_from_slice(&[0xc0, 0x0c]); // pointer to qname
                            resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
                            resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
                            resp.extend_from_slice(&120u32.to_be_bytes()); // TTL 120
                            resp.extend_from_slice(&4u16.to_be_bytes());
                            resp.extend_from_slice(&ip4.octets());
                        }
                    } else {
                        resp.extend_from_slice(&0x8183u16.to_be_bytes()); // NXDOMAIN
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&0u16.to_be_bytes());
                        resp.extend_from_slice(&0u16.to_be_bytes());
                        resp.extend_from_slice(&0u16.to_be_bytes());
                        resp.extend_from_slice(&buf[12..qend]);
                    }
                    let rlen = (resp.len() as u16).to_be_bytes();
                    if stream.write_all(&rlen).await.is_err() {
                        break;
                    }
                    if stream.write_all(&resp).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn test_router_filter_block_safesearch_cname_zero_ip_and_least_ping() {
    let res_dir = resources_dir();

    // Start primary mock DNS server (like 1.1.1.3 Cloudflare for Families) and secondary fallback:
    let mut primary_records = HashMap::new();
    primary_records.insert(
        "forcesafesearch.google.com".to_string(),
        Ipv4Addr::new(216, 239, 38, 120),
    );
    primary_records.insert(
        "cloudflare-blocked.example".to_string(),
        Ipv4Addr::UNSPECIFIED, // 0.0.0.0 with NOERROR!
    );
    let primary_dns = spawn_mock_tcp_dns_server(primary_records).await;

    let mut fallback_records = HashMap::new();
    // If primary 0.0.0.0 were mistakenly skipped, fallback would return 93.184.216.34!
    fallback_records.insert(
        "cloudflare-blocked.example".to_string(),
        Ipv4Addr::new(93, 184, 216, 34),
    );
    fallback_records.insert(
        "normal.example".to_string(),
        Ipv4Addr::new(93, 184, 216, 34),
    );
    let fallback_dns = spawn_mock_tcp_dns_server(fallback_records).await;

    let dns_cfg = DnsConfig {
        hosts: HashMap::from([
            (
                "ext:filter.dat:safesearch-google".to_string(),
                json!("forcesafesearch.google.com"),
            ),
            ("explicit-zero.test".to_string(), json!("0.0.0.0")),
        ]),
        servers: vec![
            json!(format!("tcp+local://{primary_dns}")),
            json!(format!("tcp+local://{fallback_dns}")),
        ],
        query_strategy: Some("UseIPv4".to_string()),
        tag: Some("dns-internal".to_string()),
    };

    let resolver = Arc::new(
        RouterDnsResolver::new(Some(&dns_cfg), Some(&res_dir)).expect("build RouterDnsResolver"),
    );

    // Verify SafeSearch CNAME override & recursive resolution:
    assert_eq!(
        resolver.lookup_host_override("www.google.com"),
        Some(HostOverride::Domain(
            "forcesafesearch.google.com".to_string()
        ))
    );
    let google_ips = resolver.resolve("www.google.com").await.unwrap();
    assert_eq!(
        google_ips,
        vec![IpAddr::V4(Ipv4Addr::new(216, 239, 38, 120))]
    );

    // Verify raw wire DNS query for SafeSearch synthesizes CNAME + A records:
    let raw_q = build_dns_query("www.google.ru", QTYPE_A);
    let raw_resp = resolver.exchange_raw_dns_query(&raw_q).await.unwrap();
    let ancount = u16::from_be_bytes([raw_resp[6], raw_resp[7]]);
    assert_eq!(
        ancount, 2,
        "expected CNAME + A records in SafeSearch wire DNS response"
    );
    assert!(
        raw_resp.windows(4).any(|w| w == [216, 239, 38, 120]),
        "SafeSearch VIP 216.239.38.120 must appear in wire response"
    );

    // CRITICAL: Verify 0.0.0.0 with NOERROR from primary DNS is accepted, NOT skipped to fallback!
    let cf_ips = resolver
        .resolve("cloudflare-blocked.example")
        .await
        .unwrap();
    assert_eq!(cf_ips, vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]);

    // Build RouterEngine with:
    // - rule 0: ext:filter.dat:cat-alpha + ext:filter.dat:cat-beta -> filter-block (HTTP 403 blackhole)
    // - rule 1: balancer `eu-bal` (leastPing across `proxy-slow` and `proxy-fast`)
    let (proxy_slow, slow_rec) = RecordingMockOutbound::new("proxy-slow", "vless");
    let (proxy_fast, fast_rec) = RecordingMockOutbound::new("proxy-fast", "vless");

    let mut outbounds: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
    outbounds.insert("proxy-slow".to_string(), proxy_slow);
    outbounds.insert("proxy-fast".to_string(), proxy_fast);

    let engine_cfg = EngineConfig {
        outbounds: vec![
            OutboundConfig {
                tag: Some("proxy-slow".to_string()),
                protocol: "vless".to_string(),
                ..Default::default()
            },
            OutboundConfig {
                tag: Some("proxy-fast".to_string()),
                protocol: "vless".to_string(),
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
            balancers: vec![BalancerConfig {
                tag: "eu-bal".to_string(),
                selector: vec!["proxy-".to_string()],
                fallback_tag: None,
                strategy: Some(BalancerStrategy {
                    strategy_type: "leastPing".to_string(),
                    settings: None,
                }),
            }],
            rules: vec![
                RoutingRule {
                    rule_type: Some("field".to_string()),
                    domain: vec![
                        "ext:filter.dat:cat-alpha".to_string(),
                        "ext:filter.dat:cat-beta".to_string(),
                    ],
                    outbound_tag: Some("filter-block".to_string()),
                    ..Default::default()
                },
                RoutingRule {
                    rule_type: Some("field".to_string()),
                    network: Some("tcp,udp".to_string()),
                    balancer_tag: Some("eu-bal".to_string()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }),
        ..Default::default()
    };

    let router = RouterEngine::new(
        &engine_cfg,
        outbounds,
        Arc::clone(&resolver),
        Some(&res_dir),
    )
    .expect("build RouterEngine");

    // Populate RTT observations: `proxy-slow` = 240ms, `proxy-fast` = 35ms
    let obs: &Arc<ObservatoryTable> = router.observatory_table();
    obs.set_status("proxy-slow", true, 240);
    obs.set_status("proxy-fast", true, 35);

    // A) Adult HTTP request over raw IP target -> sniffed as `blocked-alpha.example` -> routed to `filter-block` (HTTP 403)!
    let blocked_ctx = RouteContext {
        inbound_tag: Some("socks-in".to_string()),
        network: "tcp",
        target: TargetAddr::Ip("203.0.113.99:80".parse().unwrap()),
        sniffed_domain: None,
        sniffed_protocol: None,
        source_addr: None,
    };
    let adult_http = b"GET / HTTP/1.1\r\nHost: www.blocked-alpha.example\r\n\r\n";
    let (mut blocked_stream, _) = router
        .dispatch_stream(blocked_ctx, adult_http)
        .await
        .expect("blackhole http stream returns 403 response");
    let mut resp_bytes = Vec::new();
    blocked_stream.read_to_end(&mut resp_bytes).await.unwrap();
    assert!(
        resp_bytes.starts_with(b"HTTP/1.1 403 Forbidden"),
        "expected HTTP 403 from filter-block, got {:?}",
        String::from_utf8_lossy(&resp_bytes)
    );
    assert!(slow_rec.lock().is_empty());
    assert!(fast_rec.lock().is_empty());

    // B) `dns.hosts` override to `0.0.0.0` -> immediate `Err(ScError::Blocked)`!
    let zero_ctx = RouteContext {
        inbound_tag: Some("socks-in".to_string()),
        network: "tcp",
        target: TargetAddr::Domain("explicit-zero.test".to_string(), 443),
        sniffed_domain: None,
        sniffed_protocol: None,
        source_addr: None,
    };
    let zero_res = router.dispatch_stream(zero_ctx, &[]).await;
    assert!(matches!(zero_res, Err(ScError::Blocked)));

    // C) SafeSearch domain (`www.google.com:443`) with TLS ClientHello (`SNI = www.google.com`):
    //    - Routed via `leastPing` balancer -> `proxy-fast` (35ms < 240ms)!
    //    - Dial target rewritten to SafeSearch VIP `216.239.38.120:443`!
    //    - Original TLS ClientHello SNI `www.google.com` preserved in stream bytes!
    let google_tls = build_tls_record("www.google.com");
    let google_ctx = RouteContext {
        inbound_tag: Some("socks-in".to_string()),
        network: "tcp",
        target: TargetAddr::Ip("142.250.180.4:443".parse().unwrap()),
        sniffed_domain: None,
        sniffed_protocol: None,
        source_addr: None,
    };
    let (mut ok_stream, effective_target) = router
        .dispatch_stream(google_ctx, &google_tls)
        .await
        .expect("SafeSearch dispatch succeeds");
    assert_eq!(
        effective_target,
        TargetAddr::Ip("216.239.38.120:443".parse().unwrap())
    );
    let mut ok_reply = Vec::new();
    ok_stream.read_to_end(&mut ok_reply).await.unwrap();
    assert!(ok_reply.starts_with(b"HTTP/1.1 200 OK"));

    assert!(
        slow_rec.lock().is_empty(),
        "leastPing should not pick proxy-slow"
    );
    let fast_calls = fast_rec.lock();
    assert_eq!(fast_calls.len(), 1);
    assert_eq!(
        fast_calls[0].0,
        TargetAddr::Ip("216.239.38.120:443".parse().unwrap())
    );
    assert_eq!(
        sniff_tcp(&fast_calls[0].1),
        Some(("tls", "www.google.com".to_string())),
        "original TLS SNI must be preserved"
    );

    router.shutdown();
}

#[tokio::test]
async fn test_observatory_live_http_probe_and_loopback_rule() {
    // Spawn two real local HTTP servers: one fast (0ms delay), one slow (120ms delay).
    let fast_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fast_addr = fast_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = fast_listener.accept().await {
            let mut b = [0u8; 512];
            let _ = s.read(&mut b).await;
            let _ = s
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });

    let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = slow_listener.accept().await {
            let mut b = [0u8; 512];
            let _ = s.read(&mut b).await;
            tokio::time::sleep(Duration::from_millis(120)).await;
            let _ = s
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });

    struct FixedTcpOutbound {
        tag: String,
        dest: SocketAddr,
        telemetry: Arc<OutboundTelemetry>,
    }

    #[async_trait]
    impl OutboundHandler for FixedTcpOutbound {
        fn tag(&self) -> &str {
            &self.tag
        }
        fn protocol_name(&self) -> &str {
            "vless"
        }
        fn telemetry(&self) -> &Arc<OutboundTelemetry> {
            &self.telemetry
        }
        async fn connect_stream(&self, _target: &TargetAddr) -> Result<BoxStream> {
            let s = tokio::net::TcpStream::connect(self.dest)
                .await
                .map_err(ScError::Io)?;
            Ok(box_io_stream(s))
        }
        async fn connect_datagram(&self, _target: &TargetAddr) -> Result<BoxDatagram> {
            Err(ScError::Other("unused".into()))
        }
    }

    let mut outbounds: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
    outbounds.insert(
        "node-slow".to_string(),
        Arc::new(FixedTcpOutbound {
            tag: "node-slow".to_string(),
            dest: slow_addr,
            telemetry: Arc::new(OutboundTelemetry::new("node-slow", "vless", false, false)),
        }),
    );
    outbounds.insert(
        "node-fast".to_string(),
        Arc::new(FixedTcpOutbound {
            tag: "node-fast".to_string(),
            dest: fast_addr,
            telemetry: Arc::new(OutboundTelemetry::new("node-fast", "vless", false, false)),
        }),
    );

    let cfg = EngineConfig {
        outbounds: vec![
            OutboundConfig {
                tag: Some("node-slow".to_string()),
                protocol: "vless".to_string(),
                ..Default::default()
            },
            OutboundConfig {
                tag: Some("node-fast".to_string()),
                protocol: "vless".to_string(),
                ..Default::default()
            },
            OutboundConfig {
                tag: Some("reentry".to_string()),
                protocol: "loopback".to_string(),
                settings: json!({ "inboundTag": "reentered-tag" }),
                ..Default::default()
            },
        ],
        observatory: Some(ObservatoryConfig {
            subject_selector: vec!["node-".to_string()],
            probe_url: Some(format!("http://{fast_addr}/generate_204")),
            probe_interval: Some("5s".to_string()),
        }),
        routing: Some(RoutingConfig {
            domain_strategy: Some("AsIs".to_string()),
            balancers: vec![BalancerConfig {
                tag: "auto".to_string(),
                selector: vec!["node-".to_string()],
                fallback_tag: None,
                strategy: Some(BalancerStrategy {
                    strategy_type: "leastPing".to_string(),
                    settings: None,
                }),
            }],
            rules: vec![
                RoutingRule {
                    inbound_tag: vec!["initial-in".to_string()],
                    outbound_tag: Some("reentry".to_string()),
                    ..Default::default()
                },
                RoutingRule {
                    inbound_tag: vec!["reentered-tag".to_string()],
                    balancer_tag: Some("auto".to_string()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }),
        ..Default::default()
    };

    let resolver = Arc::new(RouterDnsResolver::new(None, None).unwrap());
    let router = RouterEngine::new(&cfg, outbounds, resolver, None).unwrap();

    // Wait briefly for initial Observatory probe pass to populate RTTs:
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if router.observatory_table().get("node-fast").is_some()
            && router.observatory_table().get("node-slow").is_some()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "observatory did not complete initial probe within 2s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Verify `initial-in` -> `reentry` (loopback) -> `reentered-tag` -> `auto` balancer -> `node-fast`!
    let ctx = RouteContext {
        inbound_tag: Some("initial-in".to_string()),
        network: "tcp",
        target: TargetAddr::Domain("example.com".to_string(), 80),
        sniffed_domain: None,
        sniffed_protocol: None,
        source_addr: None,
    };
    let selected = router.select_outbound_tag(&ctx).await.unwrap();
    assert_eq!(selected, "node-fast");

    router.shutdown();
}

#[tokio::test]
async fn test_doh_boringssl_outbound_dialer_domain_strategy_and_balancers() {
    use boring::asn1::Asn1Time;
    use boring::bn::BigNum;
    use boring::hash::MessageDigest;
    use boring::pkey::PKey;
    use boring::rsa::Rsa;
    use boring::ssl::{SslAcceptor, SslMethod};
    use boring::x509::extension::SubjectAlternativeName;
    use boring::x509::{X509Builder, X509NameBuilder};
    use sc_router::Balancer;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. Generate a self-signed X.509 cert with iPAddress SAN = 127.0.0.1 for BoringSSL DoH test:
    let rsa = Rsa::generate(2048).unwrap();
    let pkey = PKey::from_rsa(rsa).unwrap();
    let mut name_b = X509NameBuilder::new().unwrap();
    name_b.append_entry_by_text("CN", "127.0.0.1").unwrap();
    let name = name_b.build();

    let mut x509_b = X509Builder::new().unwrap();
    x509_b.set_version(2).unwrap();
    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    x509_b.set_serial_number(&serial).unwrap();
    x509_b.set_subject_name(&name).unwrap();
    x509_b.set_issuer_name(&name).unwrap();
    x509_b.set_pubkey(&pkey).unwrap();
    let not_before = Asn1Time::days_from_now(0).unwrap();
    let not_after = Asn1Time::days_from_now(30).unwrap();
    x509_b.set_not_before(&not_before).unwrap();
    x509_b.set_not_after(&not_after).unwrap();
    let san = SubjectAlternativeName::new()
        .ip("127.0.0.1")
        .build(&x509_b.x509v3_context(None, None))
        .unwrap();
    x509_b.append_extension(&san).unwrap();
    x509_b.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert = x509_b.build();

    let tmp_cert_dir = std::env::temp_dir().join(format!("sc_doh_cert_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_cert_dir);
    std::fs::write(tmp_cert_dir.join("cert.pem"), cert.to_pem().unwrap()).unwrap();

    // Start local BoringSSL HTTPS RFC 8484 DoH server (`POST /dns-query` `application/dns-message`):
    let mut acc_b = SslAcceptor::mozilla_modern(SslMethod::tls()).unwrap();
    acc_b.set_private_key(&pkey).unwrap();
    acc_b.set_certificate(&cert).unwrap();
    let acceptor = Arc::new(acc_b.build());

    let doh_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_addr = doh_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = doh_listener.accept().await {
            let acc = Arc::clone(&acceptor);
            tokio::spawn(async move {
                let Ok(mut tls) = tokio_boring::accept(&acc, tcp).await else {
                    return;
                };
                let mut req_buf = vec![0u8; 4096];
                let mut filled = 0usize;
                let mut hdr_end = None;
                let mut content_len = 0usize;
                while filled < req_buf.len() {
                    let Ok(n) = tls.read(&mut req_buf[filled..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    filled += n;
                    if hdr_end.is_none()
                        && let Some(pos) =
                            req_buf[..filled].windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let end = pos + 4;
                        hdr_end = Some(end);
                        let hdr_txt = String::from_utf8_lossy(&req_buf[..end]);
                        for line in hdr_txt.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = hdr_end
                        && filled >= end + content_len
                    {
                        let dns_req = &req_buf[end..end + content_len];
                        // Build DNS response returning 10.42.42.42 (`NOERROR`, TTL=120)
                        let mut dns_resp = Vec::new();
                        dns_resp.extend_from_slice(&dns_req[0..2]); // TXID (= 0 per RFC 8484)
                        dns_resp.extend_from_slice(&0x8180u16.to_be_bytes());
                        dns_resp.extend_from_slice(&1u16.to_be_bytes());
                        dns_resp.extend_from_slice(&1u16.to_be_bytes());
                        dns_resp.extend_from_slice(&0u16.to_be_bytes());
                        dns_resp.extend_from_slice(&0u16.to_be_bytes());
                        dns_resp.extend_from_slice(&dns_req[12..]);
                        dns_resp.extend_from_slice(&[0xc0, 0x0c]);
                        dns_resp.extend_from_slice(&1u16.to_be_bytes());
                        dns_resp.extend_from_slice(&1u16.to_be_bytes());
                        dns_resp.extend_from_slice(&120u32.to_be_bytes());
                        dns_resp.extend_from_slice(&4u16.to_be_bytes());
                        dns_resp.extend_from_slice(&[10, 42, 42, 42]);

                        let http_hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                            dns_resp.len()
                        );
                        let _ = tls.write_all(http_hdr.as_bytes()).await;
                        let _ = tls.write_all(&dns_resp).await;
                        let _ = tls.flush().await;
                        break;
                    }
                }
            });
        }
    });

    let dns_cfg = DnsConfig {
        hosts: HashMap::new(),
        servers: vec![json!(format!(
            "https://127.0.0.1:{}/dns-query",
            doh_addr.port()
        ))],
        query_strategy: Some("UseIPv4".to_string()),
        tag: Some("dns-internal".to_string()),
    };
    let doh_resolver =
        Arc::new(RouterDnsResolver::new(Some(&dns_cfg), Some(&tmp_cert_dir)).unwrap());

    // Install custom outbound dialer counting invocations:
    let dial_count = Arc::new(AtomicUsize::new(0));
    let dial_count_ref = Arc::clone(&dial_count);
    doh_resolver.set_outbound_dialer(Arc::new(move |target, _tag| {
        let dc = Arc::clone(&dial_count_ref);
        Box::pin(async move {
            dc.fetch_add(1, Ordering::Relaxed);
            let TargetAddr::Ip(sa) = target else {
                return Err(ScError::Other("expected IP target".into()));
            };
            let s = tokio::net::TcpStream::connect(sa)
                .await
                .map_err(ScError::Io)?;
            Ok(box_io_stream(s))
        })
    }));

    let ips = doh_resolver.resolve("corp.internal.example").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(10, 42, 42, 42))]);
    assert_eq!(dial_count.load(Ordering::Relaxed), 1);

    // 2. Verify `domainStrategy: "IPIfNonMatch"` resolves `corp.internal.example` -> `10.42.42.42` -> `"direct"`:
    let cfg_ip_non_match = EngineConfig {
        outbounds: vec![
            OutboundConfig {
                tag: Some("proxy".to_string()),
                protocol: "freedom".to_string(),
                ..Default::default()
            },
            OutboundConfig {
                tag: Some("direct".to_string()),
                protocol: "freedom".to_string(),
                ..Default::default()
            },
        ],
        routing: Some(RoutingConfig {
            domain_strategy: Some("IPIfNonMatch".to_string()),
            balancers: vec![],
            rules: vec![RoutingRule {
                ip: vec!["10.0.0.0/8".to_string()],
                outbound_tag: Some("direct".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        }),
        ..Default::default()
    };
    let r_ip = RouterEngine::new(&cfg_ip_non_match, HashMap::new(), doh_resolver, None).unwrap();
    let tag_selected = r_ip
        .select_outbound_tag(&RouteContext {
            inbound_tag: None,
            network: "tcp",
            target: TargetAddr::Domain("corp.internal.example".to_string(), 443),
            sniffed_domain: None,
            sniffed_protocol: None,
            source_addr: None,
        })
        .await
        .unwrap();
    assert_eq!(tag_selected, "direct");

    // 3. Verify Balancer `roundRobin`, `leastLoad`, and `fallbackTag`:
    let tbl = Arc::new(ObservatoryTable::new());
    let rr_bal = Balancer::new(
        &BalancerConfig {
            tag: "rr".to_string(),
            selector: vec!["p-".to_string()],
            fallback_tag: Some("backup".to_string()),
            strategy: Some(BalancerStrategy {
                strategy_type: "roundRobin".to_string(),
                settings: None,
            }),
        },
        &["p-1".to_string(), "p-2".to_string(), "backup".to_string()],
        Arc::clone(&tbl),
    );
    assert_eq!(rr_bal.pick().as_deref(), Some("p-1"));
    assert_eq!(rr_bal.pick().as_deref(), Some("p-2"));
    assert_eq!(rr_bal.pick().as_deref(), Some("p-1"));

    // Mark both dead -> fallbackTag `"backup"` wins!
    tbl.set_status("p-1", false, 0);
    tbl.set_status("p-2", false, 0);
    assert_eq!(rr_bal.pick().as_deref(), Some("backup"));

    // `leastLoad`: lower jitter (`deviation_ms`) wins, and `costs` weights scale RTT/jitter!
    let ll_tbl = Arc::new(ObservatoryTable::new());
    let validity = Duration::from_secs(60);
    ll_tbl.record_sample("n-jittery", Some(20), 10, validity);
    ll_tbl.record_sample("n-jittery", Some(180), 10, validity); // avg=100, dev=80
    ll_tbl.record_sample("n-steady", Some(60), 10, validity);
    ll_tbl.record_sample("n-steady", Some(64), 10, validity); // avg=62, dev=2
    let ll_bal = Balancer::new(
        &BalancerConfig {
            tag: "ll".to_string(),
            selector: vec!["n-".to_string()],
            fallback_tag: None,
            strategy: Some(BalancerStrategy {
                strategy_type: "leastLoad".to_string(),
                settings: None,
            }),
        },
        &["n-jittery".to_string(), "n-steady".to_string()],
        Arc::clone(&ll_tbl),
    );
    assert_eq!(ll_bal.pick().as_deref(), Some("n-steady"));

    // Weighted `leastLoad` (`deviation * cost.sqrt()`: `2 * sqrt(2500) = 100 > 80` makes `n-jittery` win,
    // while `cost = 500` gives `2 * sqrt(500) = 44.7 < 80` keeping `n-steady`!):
    let sub_sqrt_cfg: BalancerConfig = serde_json::from_value(serde_json::json!({
        "tag": "ll-sqrt-check",
        "selector": ["n-"],
        "strategy": {
            "type": "leastLoad",
            "settings": {
                "costs": [
                    { "match": "^n-steady", "value": 500, "regexp": true },
                    { "match": "^n-jittery", "value": 1, "regexp": true }
                ],
                "maxRTT": "4s"
            }
        }
    }))
    .unwrap();
    let ll_sqrt = Balancer::new(
        &sub_sqrt_cfg,
        &["n-jittery".to_string(), "n-steady".to_string()],
        Arc::clone(&ll_tbl),
    );
    assert_eq!(ll_sqrt.pick().as_deref(), Some("n-steady"));

    let weighted_cfg: BalancerConfig = serde_json::from_value(serde_json::json!({
        "tag": "ll-weighted",
        "selector": ["n-"],
        "strategy": {
            "type": "leastLoad",
            "settings": {
                "costs": [
                    { "match": "^n-steady", "value": 2500, "regexp": true },
                    { "match": "^n-jittery", "value": 1, "regexp": true }
                ],
                "maxRTT": "4s"
            }
        }
    }))
    .unwrap();
    let ll_weighted = Balancer::new(
        &weighted_cfg,
        &["n-jittery".to_string(), "n-steady".to_string()],
        ll_tbl,
    );
    assert_eq!(ll_weighted.pick().as_deref(), Some("n-jittery"));

    // 4. Verify multi-hop cascaded `loopback` fallback across 3 balancers:
    let cascade_cfg: EngineConfig = serde_json::from_value(serde_json::json!({
        "outbounds": [
            { "tag": "tier1-node", "protocol": "freedom" },
            { "tag": "tier2-node", "protocol": "freedom" },
            { "tag": "tier3-node", "protocol": "freedom" },
            { "tag": "loop-to-2", "protocol": "loopback", "settings": { "inboundTag": "in-2" } },
            { "tag": "loop-to-3", "protocol": "loopback", "settings": { "inboundTag": "in-3" } }
        ],
        "routing": {
            "balancers": [
                { "tag": "bal-1", "selector": ["tier1-"], "fallbackTag": "loop-to-2", "strategy": { "type": "leastPing" } },
                { "tag": "bal-2", "selector": ["tier2-"], "fallbackTag": "loop-to-3", "strategy": { "type": "leastPing" } },
                { "tag": "bal-3", "selector": ["tier3-"], "strategy": { "type": "roundRobin" } }
            ],
            "rules": [
                { "type": "field", "inboundTag": ["in-2"], "balancerTag": "bal-2" },
                { "type": "field", "inboundTag": ["in-3"], "balancerTag": "bal-3" },
                { "type": "field", "network": "tcp,udp", "balancerTag": "bal-1" }
            ]
        }
    }))
    .unwrap();
    let cascade_resolver = Arc::new(RouterDnsResolver::new(None, None).unwrap());
    let cascade_router =
        RouterEngine::new(&cascade_cfg, HashMap::new(), cascade_resolver, None).unwrap();
    // Neither tier1-node nor tier2-node has been probed yet, and both have fallbackTags ->
    // cascades `bal-1` -> `loop-to-2` -> `bal-2` -> `loop-to-3` -> `bal-3` -> `tier3-node`!
    let chosen_cascade = cascade_router
        .select_outbound_tag(&RouteContext {
            inbound_tag: Some("socks".to_string()),
            network: "tcp",
            target: TargetAddr::Domain("example.com".to_string(), 443),
            sniffed_domain: None,
            sniffed_protocol: None,
            source_addr: None,
        })
        .await
        .unwrap();
    assert_eq!(chosen_cascade, "tier3-node");

    let _ = std::fs::remove_dir_all(&tmp_cert_dir);
}

// ============================================================================
// 4. Phase 2C Tests: Multi-Packet PQ QUIC/TLS Sniffer, Rules/OS/Sniffing/ProxyDialer,
//    SafeSearch Host Priority + Parallel H2 DoH + Singleflight + NXDOMAIN + BurstObservatory
// ============================================================================

/// Build a post-quantum (`X25519MLKEM768`, 1220-byte `key_share`) TLS 1.3 `ClientHello` handshake
/// message (`0x01 || uint24_len || body`). When `key_share_before_sni` is `true`, the 1220-byte
/// `key_share` extension precedes `server_name` (simulating Chrome TLS extension permutation).
fn build_pq_client_hello_handshake(sni: &str, key_share_before_sni: bool) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut sni_ext_body = Vec::new();
    let list_len = (3 + sni_bytes.len()) as u16;
    sni_ext_body.extend_from_slice(&list_len.to_be_bytes());
    sni_ext_body.push(0x00);
    sni_ext_body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_ext_body.extend_from_slice(sni_bytes);

    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
    sni_ext.extend_from_slice(&(sni_ext_body.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(&sni_ext_body);

    // X25519MLKEM768 key_share (group 0x11ec, 1216B key_exchange + 4B entry hdr + 2B list len = 1222B)
    let pq_key = vec![0x5au8; 1216];
    let mut ks_body = Vec::with_capacity(2 + 4 + pq_key.len());
    ks_body.extend_from_slice(&((4 + pq_key.len()) as u16).to_be_bytes());
    ks_body.extend_from_slice(&0x11ecu16.to_be_bytes());
    ks_body.extend_from_slice(&(pq_key.len() as u16).to_be_bytes());
    ks_body.extend_from_slice(&pq_key);

    let mut ks_ext = Vec::new();
    ks_ext.extend_from_slice(&0x0033u16.to_be_bytes());
    ks_ext.extend_from_slice(&(ks_body.len() as u16).to_be_bytes());
    ks_ext.extend_from_slice(&ks_body);

    let mut sup_ver_ext = Vec::new();
    sup_ver_ext.extend_from_slice(&0x002bu16.to_be_bytes());
    sup_ver_ext.extend_from_slice(&3u16.to_be_bytes());
    sup_ver_ext.extend_from_slice(&[0x02, 0x03, 0x04]);

    let mut exts = Vec::new();
    if key_share_before_sni {
        exts.extend_from_slice(&ks_ext);
        exts.extend_from_slice(&sni_ext);
    } else {
        exts.extend_from_slice(&sni_ext);
        exts.extend_from_slice(&ks_ext);
    }
    exts.extend_from_slice(&sup_ver_ext);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0xbb; 32]);
    body.extend_from_slice(&[32]);
    body.extend_from_slice(&[0xcc; 32]); // 32B TLS 1.3 middlebox session_id
    body.extend_from_slice(&6u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    body.push(0x01);
    body.push(0x00);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    let len = body.len() as u32;
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

#[test]
fn test_multipacket_pq_quic_initial_assembler_and_multirecord_tls_sniffer() {
    use sc_router::sniffer::{
        QuicInitialAssembler, QuicSniffStatus, SniffResult, tls_record_incomplete,
    };

    // 1. Multi-packet PQ QUIC Initial (`X25519MLKEM768` before `server_name`) split across 3 UDP datagrams:
    let pq_ch = build_pq_client_hello_handshake("PQ-Stream.SharTest.Example", true);
    assert!(
        pq_ch.len() > 1350,
        "PQ ClientHello must exceed single QUIC MTU"
    );

    let dcid = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c";
    // Split so SNI at the tail is cut right across datagram 2 and datagram 3!
    let cut1 = 700;
    let cut2 = pq_ch.len() - 18;
    let dgram1 = build_encrypted_quic_initial_packet(0x0000_0001, dcid, 1, 0, &pq_ch[..cut1]);
    let dgram2 =
        build_encrypted_quic_initial_packet(0x0000_0001, dcid, 2, cut1, &pq_ch[cut1..cut2]);
    let dgram3 = build_encrypted_quic_initial_packet(0x0000_0001, dcid, 3, cut2, &pq_ch[cut2..]);

    assert!(dgram1.len() <= 1600 && dgram2.len() <= 1600 && dgram3.len() <= 1600);
    // Single-datagram `sniff_udp` cannot see SNI yet on dgram1 alone:
    assert_eq!(sniff_udp(&dgram1), None);

    let mut asm = QuicInitialAssembler::new();
    assert_eq!(asm.feed(&dgram1), QuicSniffStatus::Incomplete);
    assert_eq!(asm.hkdf_derivations(), 1);
    assert_eq!(asm.feed(&dgram2), QuicSniffStatus::Incomplete);
    // HKDF keys cached from packet 1 -> STILL only 1 HKDF derivation!
    assert_eq!(asm.hkdf_derivations(), 1);
    assert_eq!(
        asm.feed(&dgram3),
        QuicSniffStatus::Matched(SniffResult::new("quic", "pq-stream.shartest.example"))
    );
    assert_eq!(asm.hkdf_derivations(), 1);

    // Out-of-order QUIC v2 multi-datagram reassembly (packet 2 arrives before packet 1):
    let pq_v2 = build_pq_client_hello_handshake("Out-Of-Order.QuicV2.Example", true);
    let mid = 900;
    let v2_pkt1 = build_encrypted_quic_initial_packet(
        0x6b33_43cf,
        b"\xaa\xbb\xcc\xdd\xee\xff",
        1,
        0,
        &pq_v2[..mid],
    );
    let v2_pkt2 = build_encrypted_quic_initial_packet(
        0x6b33_43cf,
        b"\xaa\xbb\xcc\xdd\xee\xff",
        2,
        mid,
        &pq_v2[mid..],
    );
    let mut asm_v2 = QuicInitialAssembler::new();
    assert_eq!(asm_v2.feed(&v2_pkt2), QuicSniffStatus::Incomplete);
    assert_eq!(
        asm_v2.feed(&v2_pkt1),
        QuicSniffStatus::Matched(SniffResult::new("quic", "out-of-order.quicv2.example"))
    );
    assert_eq!(asm_v2.hkdf_derivations(), 1);

    // Reject invalid CID length (`dcid_len = 21 > 20`) and non-QUIC UDP payloads immediately:
    let mut bad_dcid_pkt = vec![0xc3, 0x00, 0x00, 0x00, 0x01, 21];
    bad_dcid_pkt.resize(64, 0x42);
    assert_eq!(
        QuicInitialAssembler::new().feed(&bad_dcid_pkt),
        QuicSniffStatus::NotQuic
    );
    assert_eq!(
        QuicInitialAssembler::new().feed(b"\x12\x34dns-or-wireguard-payload"),
        QuicSniffStatus::NotQuic
    );

    // 2. Multi-record TCP TLS ClientHello (`0x16` split across 2 consecutive TLS records):
    // Case A: `key_share` comes first -> record 1 is complete on wire, but `ClientHello` spans into record 2!
    let pq_tls_late_sni = build_pq_client_hello_handshake("MultiRecord.LateSNI.Example", true);
    let r1_len = 700;
    let mut tls_rec1 = Vec::new();
    tls_rec1.extend_from_slice(&[0x16, 0x03, 0x01]);
    tls_rec1.extend_from_slice(&(r1_len as u16).to_be_bytes());
    tls_rec1.extend_from_slice(&pq_tls_late_sni[..r1_len]);

    let r2_slice = &pq_tls_late_sni[r1_len..];
    let mut tls_rec2 = Vec::new();
    tls_rec2.extend_from_slice(&[0x16, 0x03, 0x03]);
    tls_rec2.extend_from_slice(&(r2_slice.len() as u16).to_be_bytes());
    tls_rec2.extend_from_slice(r2_slice);

    // `tls_rec1` has its entire 700B record body, yet `4 + uint24(ch_len)` > 700 and SNI is in rec2:
    assert!(
        tls_record_incomplete(&tls_rec1),
        "must report incomplete when first 0x16 record ended before multi-record ClientHello SNI"
    );
    assert_eq!(sniff_tcp(&tls_rec1), None);

    let mut both_recs = tls_rec1;
    both_recs.extend_from_slice(&tls_rec2);
    assert!(!tls_record_incomplete(&both_recs));
    assert_eq!(
        sniff_tcp(&both_recs),
        Some(("tls", "multirecord.latesni.example".to_string()))
    );

    // Case B: SNI comes early in record 1 while trailing `key_share` is split across records 2 & 3 ->
    // `strict_lengths = false` extracts SNI immediately without waiting for record 3!
    let pq_tls_early_sni = build_pq_client_hello_handshake("Early.MultiRec.Example", false);
    let mut early_two_of_three = Vec::new();
    early_two_of_three.extend_from_slice(&[0x16, 0x03, 0x01]);
    early_two_of_three.extend_from_slice(&200u16.to_be_bytes());
    early_two_of_three.extend_from_slice(&pq_tls_early_sni[..200]);
    early_two_of_three.extend_from_slice(&[0x16, 0x03, 0x03]);
    early_two_of_three.extend_from_slice(&300u16.to_be_bytes());
    early_two_of_three.extend_from_slice(&pq_tls_early_sni[200..500]);

    assert_eq!(
        sniff_tcp(&early_two_of_three),
        Some(("tls", "early.multirec.example".to_string()))
    );
    assert!(!tls_record_incomplete(&early_two_of_three));
}

#[tokio::test]
async fn test_routing_rules_safety_local_os_process_source_loopback_cycle_sniffing_and_dns_intercept()
 {
    use sc_router::router::local_os_matches_for;
    use sc_types::ProxyDialer;
    use sc_types::config::{InboundConfig, SniffingConfig, SockoptConfig, StreamSettings};

    let res_dir = resources_dir();

    // 1. Unit verify `local_os_matches_for` for both iOS and macOS targets:
    assert!(local_os_matches_for(&["ios".into()], "ios"));
    assert!(local_os_matches_for(&["darwin".into()], "ios"));
    assert!(!local_os_matches_for(
        &["macos".into(), "windows".into()],
        "ios"
    ));
    assert!(local_os_matches_for(&["macos".into()], "macos"));
    assert!(local_os_matches_for(&["Darwin".into()], "macos"));
    assert!(!local_os_matches_for(
        &["windows".into(), "android".into()],
        "macos"
    ));

    // 2. Aho-Corasick `keyword:` / `plain:` multi-pattern domain matching:
    let kw_matcher = DomainMatcher::from_rules(
        &[
            "keyword:tracker-alpha".into(),
            "plain:CasinoRoyal".into(),
            "keyword:telemetry-v2".into(),
        ],
        DomainType::Plain,
        None,
    )
    .unwrap();
    assert!(kw_matcher.matches("cdn.CASINOROYAL.example.org"));
    assert!(kw_matcher.matches("api.telemetry-v2.internal"));
    assert!(!kw_matcher.matches("clean.example.org"));

    // 3. Verify foreign `localOS`, `process`, `user`, `attrs`, `vlessRoute`, and empty condition rules
    //    are SKIPPED (never turning into accidental catch-alls!), while `source`/`sourcePort` and `"darwin"` match!
    let cfg_rules: EngineConfig = serde_json::from_value(json!({
        "inbounds": [
            {
                "tag": "empty-dest-in",
                "protocol": "socks",
                "sniffing": { "enabled": true, "destOverride": [] }
            },
            {
                "tag": "excluded-in",
                "protocol": "socks",
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["tls", "http"],
                    "domainsExcluded": ["push.apple.com"]
                }
            },
            {
                "tag": "meta-only-in",
                "protocol": "socks",
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["tls", "http"],
                    "metadataOnly": true
                }
            }
        ],
        "outbounds": [
            { "tag": "default-vpn", "protocol": "vless" },
            { "tag": "wrong-catchall", "protocol": "blackhole" },
            { "tag": "lan-source-out", "protocol": "vless" },
            { "tag": "darwin-apple-out", "protocol": "vless" },
            { "tag": "loop-1", "protocol": "loopback", "settings": { "inboundTag": "loop-in-1" } },
            { "tag": "loop-2", "protocol": "loopback", "settings": { "inboundTag": "loop-in-2" } }
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                { "type": "field", "localOS": ["windows", "android", "linux"], "outboundTag": "wrong-catchall" },
                { "type": "field", "process": ["Telegram.exe", "chrome"], "outboundTag": "wrong-catchall" },
                { "type": "field", "user": ["admin@example.com"], "outboundTag": "wrong-catchall" },
                { "type": "field", "attrs": { ":method": "POST" }, "outboundTag": "wrong-catchall" },
                { "type": "field", "vlessRoute": "1-100", "outboundTag": "wrong-catchall" },
                { "type": "field", "outboundTag": "wrong-catchall" },
                {
                    "type": "field",
                    "source": ["10.88.0.0/16"],
                    "sourcePort": "50000-50100",
                    "outboundTag": "lan-source-out"
                },
                {
                    "type": "field",
                    "localOS": ["darwin"],
                    "domain": ["geosite:category-ads-all"],
                    "outboundTag": "darwin-apple-out"
                },
                {
                    "type": "field",
                    "domain": ["geosite:category-ads-all"],
                    "port": 8443,
                    "outboundTag": "darwin-apple-out"
                },
                { "type": "field", "inboundTag": ["loop-start"], "outboundTag": "loop-1" },
                { "type": "field", "inboundTag": ["loop-in-1"], "outboundTag": "loop-2" },
                { "type": "field", "inboundTag": ["loop-in-2"], "outboundTag": "loop-1" }
            ]
        }
    }))
    .unwrap();

    // DNS config WITHOUT `servers` (only `hosts` SafeSearch), matching full provider configs:
    let dns_no_servers = DnsConfig {
        hosts: HashMap::from([(
            "ext:filter.dat:safesearch-google".to_string(),
            json!("forcesafesearch.google.com"),
        )]),
        servers: vec![],
        query_strategy: Some("UseIPv4".to_string()),
        tag: None,
    };
    let resolver_no_srv =
        Arc::new(RouterDnsResolver::new(Some(&dns_no_servers), Some(&res_dir)).unwrap());
    assert!(!resolver_no_srv.has_explicit_servers());

    let (default_ob, default_rec) = RecordingMockOutbound::new("default-vpn", "vless");
    let (lan_ob, _) = RecordingMockOutbound::new("lan-source-out", "vless");
    let (darwin_ob, _) = RecordingMockOutbound::new("darwin-apple-out", "vless");

    struct DialerRecordingOutbound {
        tag: String,
        telemetry: Arc<OutboundTelemetry>,
        got_dialer: Mutex<Option<Arc<dyn ProxyDialer>>>,
    }
    #[async_trait]
    impl OutboundHandler for DialerRecordingOutbound {
        fn tag(&self) -> &str {
            &self.tag
        }
        fn protocol_name(&self) -> &str {
            "vless"
        }
        fn telemetry(&self) -> &Arc<OutboundTelemetry> {
            &self.telemetry
        }
        fn set_proxy_dialer(&self, dialer: Arc<dyn ProxyDialer>) {
            *self.got_dialer.lock() = Some(dialer);
        }
        async fn connect_stream(&self, target: &TargetAddr) -> Result<BoxStream> {
            // Self-referential chain `self-chain` -> `self-chain` to verify depth <= 4 cap!
            let pd = self.got_dialer.lock().clone().unwrap();
            pd.dial_proxy_stream("self-chain", target, 1).await
        }
        async fn connect_datagram(&self, _target: &TargetAddr) -> Result<BoxDatagram> {
            Err(ScError::Config("no udp".into()))
        }
    }

    let chain_ob = Arc::new(DialerRecordingOutbound {
        tag: "self-chain".to_string(),
        telemetry: Arc::new(OutboundTelemetry::new("self-chain", "vless", false, false)),
        got_dialer: Mutex::new(None),
    });

    let mut obs: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
    obs.insert("default-vpn".into(), default_ob);
    obs.insert("lan-source-out".into(), lan_ob);
    obs.insert("darwin-apple-out".into(), darwin_ob);
    obs.insert(
        "self-chain".into(),
        Arc::clone(&chain_ob) as Arc<dyn OutboundHandler>,
    );

    let router = RouterEngine::new(
        &cfg_rules,
        obs,
        Arc::clone(&resolver_no_srv),
        Some(&res_dir),
    )
    .unwrap();

    // `ProxyDialer` must have been wired into every outbound AND into `RouterDnsResolver`,
    // and recursive `dialerProxy` cycles must abort cleanly at depth > 4:
    assert!(resolver_no_srv.has_proxy_dialer());
    let dialer_installed = chain_ob
        .got_dialer
        .lock()
        .clone()
        .expect("RouterEngine::new must call set_proxy_dialer on all outbounds");
    let cycle_dial = dialer_installed
        .dial_proxy_stream(
            "self-chain",
            &TargetAddr::Domain("example.com".into(), 443),
            1,
        )
        .await;
    assert!(
        cycle_dial.is_err(),
        "cyclic dialerProxy chain must fail at depth > 4"
    );

    // `should_intercept_dns_udp` without explicit `dns.servers`:
    // ONLY SafeSearch / `dns.hosts` domains return `true`; normal domains return `false`!
    assert!(router.should_intercept_dns_udp(Some("www.google.com")));
    assert!(router.should_intercept_dns_udp(Some("WWW.GOOGLE.RU.")));
    assert!(!router.should_intercept_dns_udp(Some("cloudflare.com")));
    assert!(!router.should_intercept_dns_udp(None));

    // Normal traffic must NOT match any of the skipped foreign `localOS`/`process`/empty rules:
    let chosen_normal = router
        .select_outbound_tag(&RouteContext {
            inbound_tag: Some("tun".into()),
            network: "tcp",
            target: TargetAddr::Domain("example.org".into(), 443),
            sniffed_domain: None,
            sniffed_protocol: None,
            source_addr: Some("10.0.0.5:40000".parse().unwrap()),
        })
        .await
        .unwrap();
    assert_eq!(chosen_normal, "default-vpn");

    // Matching `source` CIDR + `sourcePort` routes to `lan-source-out`:
    let chosen_src = router
        .select_outbound_tag(&RouteContext {
            inbound_tag: Some("tun".into()),
            network: "tcp",
            target: TargetAddr::Domain("example.org".into(), 443),
            sniffed_domain: None,
            sniffed_protocol: None,
            source_addr: Some("10.88.4.9:50042".parse().unwrap()),
        })
        .await
        .unwrap();
    assert_eq!(chosen_src, "lan-source-out");

    // Matching `localOS: ["darwin"]` + cached `geosite:category-ads-all` routes to `darwin-apple-out`:
    let chosen_darwin = router
        .select_outbound_tag(&RouteContext {
            inbound_tag: Some("tun".into()),
            network: "tcp",
            target: TargetAddr::Domain("doubleclick.net".into(), 443),
            sniffed_domain: None,
            sniffed_protocol: None,
            source_addr: None,
        })
        .await
        .unwrap();
    assert_eq!(chosen_darwin, "darwin-apple-out");

    // Loopback cycle (`loop-1 -> loop-2 -> loop-1`) MUST return `Err(ScError::Protocol("routing loopback cycle"))`!
    let loop_err = router
        .select_outbound_tag(&RouteContext {
            inbound_tag: Some("loop-start".into()),
            network: "tcp",
            target: TargetAddr::Domain("example.org".into(), 443),
            sniffed_domain: None,
            sniffed_protocol: None,
            source_addr: None,
        })
        .await
        .expect_err("loopback cycle must fail");
    assert!(
        matches!(&loop_err, ScError::Protocol(m) if m == "routing loopback cycle"),
        "unexpected error: {loop_err:?}"
    );

    // Sniffing checks (`destOverride: []`, `domainsExcluded`, `metadataOnly`):
    let tls_hello_apple = build_tls_record("17-courier.push.apple.com");
    let raw_ip_target: SocketAddr = "17.57.144.8:443".parse().unwrap();

    // A) `destOverride: []` -> target remains raw IP `17.57.144.8:443`:
    let (mut s_empty, eff_empty) = router
        .dispatch_stream(
            RouteContext {
                inbound_tag: Some("empty-dest-in".into()),
                network: "tcp",
                target: TargetAddr::Ip(raw_ip_target),
                sniffed_domain: None,
                sniffed_protocol: None,
                source_addr: None,
            },
            &tls_hello_apple,
        )
        .await
        .unwrap();
    let mut r_empty = Vec::new();
    s_empty.read_to_end(&mut r_empty).await.unwrap();
    assert_eq!(eff_empty, TargetAddr::Ip(raw_ip_target));

    // B) `domainsExcluded: ["push.apple.com"]` -> target remains raw IP `17.57.144.8:443`:
    let (mut s_excl, eff_excl) = router
        .dispatch_stream(
            RouteContext {
                inbound_tag: Some("excluded-in".into()),
                network: "tcp",
                target: TargetAddr::Ip(raw_ip_target),
                sniffed_domain: None,
                sniffed_protocol: None,
                source_addr: None,
            },
            &tls_hello_apple,
        )
        .await
        .unwrap();
    let mut r_excl = Vec::new();
    s_excl.read_to_end(&mut r_excl).await.unwrap();
    assert_eq!(eff_excl, TargetAddr::Ip(raw_ip_target));

    // C) `metadataOnly: true` -> payload bytes are not sniffed, target remains raw IP:
    let (mut s_meta, eff_meta) = router
        .dispatch_stream(
            RouteContext {
                inbound_tag: Some("meta-only-in".into()),
                network: "tcp",
                target: TargetAddr::Ip(raw_ip_target),
                sniffed_domain: None,
                sniffed_protocol: None,
                source_addr: None,
            },
            b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n",
        )
        .await
        .unwrap();
    let mut r_meta = Vec::new();
    s_meta.read_to_end(&mut r_meta).await.unwrap();
    assert_eq!(eff_meta, TargetAddr::Ip(raw_ip_target));
    assert_eq!(default_rec.lock().len(), 3);

    // Unused config types sanity check so imports stay clean:
    let _ = (
        InboundConfig::default(),
        SniffingConfig::default(),
        SockoptConfig::default(),
        StreamSettings::default(),
    );
    router.shutdown();
}

#[tokio::test]
async fn test_safesearch_hosts_priority_parallel_h2_doh_singleflight_nxdomain_and_no_dns_leak() {
    use boring::asn1::Asn1Time;
    use boring::bn::BigNum;
    use boring::hash::MessageDigest;
    use boring::pkey::PKey;
    use boring::rsa::Rsa;
    use boring::ssl::{SslAcceptor, SslMethod};
    use boring::x509::extension::SubjectAlternativeName;
    use boring::x509::{X509Builder, X509NameBuilder};
    use bytes::Bytes;
    use sc_router::dns::QTYPE_AAAA;
    use sc_types::OutboundDatagram;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    let res_dir = resources_dir();

    // 1. SafeSearch `ext:filter.dat:*` MUST always take precedence over provider `www.google.com` / `yandex.ru` in `hosts`!
    let conflict_dns_cfg = DnsConfig {
        hosts: HashMap::from([
            ("www.google.com".to_string(), json!("8.8.8.8")),
            ("domain:google.com".to_string(), json!("8.8.4.4")),
            ("yandex.ru".to_string(), json!("77.88.55.88")),
            ("www.yandex.ru".to_string(), json!("77.88.55.88")),
            (
                "ext:filter.dat:safesearch-google".to_string(),
                json!("forcesafesearch.google.com"),
            ),
            (
                "ext:filter.dat:safesearch-yandex".to_string(),
                json!("familysearch.yandex.ru"),
            ),
        ]),
        servers: vec![],
        query_strategy: Some("UseIPv4".to_string()),
        tag: None,
    };
    let ss_resolver =
        RouterDnsResolver::new(Some(&conflict_dns_cfg), Some(&res_dir)).expect("build ss resolver");
    assert_eq!(
        ss_resolver.lookup_host_override("www.google.com"),
        Some(HostOverride::Domain("forcesafesearch.google.com".into()))
    );
    assert_eq!(
        ss_resolver.lookup_host_override("www.google.ru"),
        Some(HostOverride::Domain("forcesafesearch.google.com".into()))
    );
    assert_eq!(
        ss_resolver.lookup_host_override("yandex.ru"),
        Some(HostOverride::Domain("familysearch.yandex.ru".into()))
    );

    // 2. Real TLS + HTTP/2 (`h2`) DoH server testing:
    //    - Parallel H2 stream multiplexing without holding `ep.pooled` lock across network RTT
    //    - `singleflight` deduplication of 10 concurrent identical queries -> 1 upstream request
    //    - `NXDOMAIN` caching for 30s
    //    - `UseIP` 250ms cap on hanging `AAAA` when `A` already succeeded
    //    - `reset_pools()` evicting pooled H2 connection
    let rsa = Rsa::generate(2048).unwrap();
    let pkey = PKey::from_rsa(rsa).unwrap();
    let mut name_b = X509NameBuilder::new().unwrap();
    name_b.append_entry_by_text("CN", "127.0.0.1").unwrap();
    let name = name_b.build();

    let mut x509_b = X509Builder::new().unwrap();
    x509_b.set_version(2).unwrap();
    let serial = BigNum::from_u32(2).unwrap().to_asn1_integer().unwrap();
    x509_b.set_serial_number(&serial).unwrap();
    x509_b.set_subject_name(&name).unwrap();
    x509_b.set_issuer_name(&name).unwrap();
    x509_b.set_pubkey(&pkey).unwrap();
    x509_b
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    x509_b
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    let san = SubjectAlternativeName::new()
        .ip("127.0.0.1")
        .build(&x509_b.x509v3_context(None, None))
        .unwrap();
    x509_b.append_extension(&san).unwrap();
    x509_b.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert = x509_b.build();

    let tmp_cert_dir = std::env::temp_dir().join(format!("sc_h2_doh_cert_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_cert_dir);
    std::fs::write(tmp_cert_dir.join("cert.pem"), cert.to_pem().unwrap()).unwrap();

    let mut acc_b = SslAcceptor::mozilla_modern(SslMethod::tls()).unwrap();
    acc_b.set_private_key(&pkey).unwrap();
    acc_b.set_certificate(&cert).unwrap();
    acc_b.set_alpn_select_callback(|_, client_protos| {
        boring::ssl::select_next_proto(b"\x02h2\x08http/1.1", client_protos)
            .ok_or(boring::ssl::AlpnError::NOACK)
    });
    let acceptor = Arc::new(acc_b.build());

    let h2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_addr = h2_listener.local_addr().unwrap();
    let server_queries = Arc::new(AtomicUsize::new(0));
    let server_queries_ref = Arc::clone(&server_queries);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = h2_listener.accept().await {
            let acc = Arc::clone(&acceptor);
            let sq = Arc::clone(&server_queries_ref);
            tokio::spawn(async move {
                let Ok(tls) = tokio_boring::accept(&acc, tcp).await else {
                    return;
                };
                let Ok(mut h2_conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = h2_conn.accept().await {
                    let sq = Arc::clone(&sq);
                    tokio::spawn(async move {
                        let mut body_stream = req.into_body();
                        let mut wire = Vec::new();
                        while let Some(Ok(chunk)) = body_stream.data().await {
                            let _ = body_stream.flow_control().release_capacity(chunk.len());
                            wire.extend_from_slice(&chunk);
                        }
                        sq.fetch_add(1, Ordering::SeqCst);

                        // Parse qname + qtype from wire query:
                        let mut pos = 12usize;
                        let mut labels = Vec::new();
                        while pos < wire.len() && wire[pos] != 0 {
                            let l = wire[pos] as usize;
                            labels.push(
                                std::str::from_utf8(&wire[pos + 1..pos + 1 + l])
                                    .unwrap_or("")
                                    .to_ascii_lowercase(),
                            );
                            pos += 1 + l;
                        }
                        let qname = labels.join(".");
                        let qend = (pos + 5).min(wire.len());
                        let qtype = u16::from_be_bytes([wire[pos + 1], wire[pos + 2]]);

                        if qname == "broken-v6.example" && qtype == QTYPE_AAAA {
                            // Simulate broken/blackholed IPv6 DNS stalling for 3 seconds!
                            tokio::time::sleep(Duration::from_secs(3)).await;
                        } else {
                            // 90ms artificial network latency to prove parallel H2 multiplexing!
                            tokio::time::sleep(Duration::from_millis(90)).await;
                        }

                        let mut dns_resp = Vec::new();
                        dns_resp.extend_from_slice(&wire[0..2]);
                        if qname.starts_with("nxdomain.") {
                            dns_resp.extend_from_slice(&0x8183u16.to_be_bytes()); // NXDOMAIN (rcode=3)
                            dns_resp.extend_from_slice(&1u16.to_be_bytes());
                            dns_resp.extend_from_slice(&0u16.to_be_bytes());
                            dns_resp.extend_from_slice(&0u16.to_be_bytes());
                            dns_resp.extend_from_slice(&0u16.to_be_bytes());
                            dns_resp.extend_from_slice(&wire[12..qend]);
                        } else if qtype == QTYPE_A {
                            dns_resp.extend_from_slice(&0x8180u16.to_be_bytes());
                            dns_resp.extend_from_slice(&1u16.to_be_bytes());
                            dns_resp.extend_from_slice(&1u16.to_be_bytes());
                            dns_resp.extend_from_slice(&0u16.to_be_bytes());
                            dns_resp.extend_from_slice(&0u16.to_be_bytes());
                            dns_resp.extend_from_slice(&wire[12..qend]);
                            dns_resp.extend_from_slice(&[0xc0, 0x0c]);
                            dns_resp.extend_from_slice(&1u16.to_be_bytes());
                            dns_resp.extend_from_slice(&1u16.to_be_bytes());
                            dns_resp.extend_from_slice(&120u32.to_be_bytes());
                            dns_resp.extend_from_slice(&4u16.to_be_bytes());
                            dns_resp.extend_from_slice(&[198, 51, 100, 77]);
                        } else {
                            // NODATA for AAAA
                            dns_resp.extend_from_slice(&0x8180u16.to_be_bytes());
                            dns_resp.extend_from_slice(&1u16.to_be_bytes());
                            dns_resp.extend_from_slice(&0u16.to_be_bytes());
                            dns_resp.extend_from_slice(&0u16.to_be_bytes());
                            dns_resp.extend_from_slice(&0u16.to_be_bytes());
                            dns_resp.extend_from_slice(&wire[12..qend]);
                        }

                        let resp_hdr = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(())
                            .unwrap();
                        if let Ok(mut send) = respond.send_response(resp_hdr, false) {
                            let _ = send.send_data(Bytes::from(dns_resp), true);
                        }
                    });
                }
            });
        }
    });

    let h2_dns_cfg = DnsConfig {
        hosts: HashMap::new(),
        servers: vec![json!(format!(
            "https://127.0.0.1:{}/dns-query",
            h2_addr.port()
        ))],
        query_strategy: Some("UseIP".to_string()),
        tag: Some("dns-h2".to_string()),
    };
    let h2_resolver =
        Arc::new(RouterDnsResolver::new(Some(&h2_dns_cfg), Some(&tmp_cert_dir)).unwrap());
    assert!(h2_resolver.has_explicit_servers());

    let h2_dials = Arc::new(AtomicUsize::new(0));
    let h2_dials_ref = Arc::clone(&h2_dials);
    h2_resolver.set_outbound_dialer(Arc::new(move |target, _tag| {
        let dc = Arc::clone(&h2_dials_ref);
        Box::pin(async move {
            dc.fetch_add(1, Ordering::SeqCst);
            let TargetAddr::Ip(sa) = target else {
                return Err(ScError::Other("expected IP".into()));
            };
            let s = tokio::net::TcpStream::connect(sa)
                .await
                .map_err(ScError::Io)?;
            Ok(box_io_stream(s))
        })
    }));

    // A) Singleflight: 10 concurrent resolves for the SAME domain (`singleflight.example`)
    //    under `UseIP` (A + AAAA = 2 upstream queries total, NOT 20!) over 1 TCP/TLS H2 connection!
    let mut sf_futs = Vec::new();
    for _ in 0..10 {
        let r = Arc::clone(&h2_resolver);
        sf_futs.push(tokio::spawn(async move {
            r.resolve("singleflight.example").await
        }));
    }
    for jh in sf_futs {
        let ips = jh.await.unwrap().unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);
    }
    assert_eq!(
        h2_dials.load(Ordering::SeqCst),
        1,
        "only 1 H2 connection should open"
    );
    assert_eq!(
        server_queries.load(Ordering::SeqCst),
        2,
        "10 concurrent UseIP resolves must deduplicate to 1 A + 1 AAAA query via singleflight"
    );

    // B) True parallel H2 multiplexing: 6 distinct A queries (each sleeping 90ms on server)
    //    must complete in parallel (~90-220ms) rather than serialized (6 * 90ms = 540ms+)!
    let par_start = Instant::now();
    let mut par_futs = Vec::new();
    for idx in 0..6 {
        let r = Arc::clone(&h2_resolver);
        par_futs.push(tokio::spawn(async move {
            let q = build_dns_query(&format!("mux-{idx}.example"), QTYPE_A);
            r.exchange_raw_dns_query(&q).await
        }));
    }
    for jh in par_futs {
        assert!(jh.await.unwrap().is_ok());
    }
    let par_elapsed = par_start.elapsed();
    assert!(
        par_elapsed < Duration::from_millis(420),
        "expected parallel H2 multiplexing (< 420ms), took {par_elapsed:?}"
    );
    assert_eq!(h2_dials.load(Ordering::SeqCst), 1);

    // C) `NXDOMAIN` cached for 30s:
    let before_nx = server_queries.load(Ordering::SeqCst);
    let nx_q1 = build_dns_query("nxdomain.missing.example", QTYPE_A);
    let nx_r1 = h2_resolver.exchange_raw_dns_query(&nx_q1).await.unwrap();
    assert_eq!(nx_r1[3] & 0x0f, 3);
    assert_eq!(server_queries.load(Ordering::SeqCst), before_nx + 1);

    // Second wire query and `resolve()` hit the 30s NXDOMAIN cache with 0 network queries!
    let nx_q2 = build_dns_query("nxdomain.missing.example", QTYPE_A);
    let nx_r2 = h2_resolver.exchange_raw_dns_query(&nx_q2).await.unwrap();
    assert_eq!(nx_r2[3] & 0x0f, 3);
    assert!(
        h2_resolver
            .resolve("nxdomain.missing.example")
            .await
            .is_err()
    );
    assert_eq!(
        server_queries.load(Ordering::SeqCst),
        before_nx + 1,
        "NXDOMAIN must be served from 30s negative cache without hitting upstream"
    );

    // D) `UseIP` 250ms grace cap when `A` succeeded and `AAAA` hangs for 3s:
    let grace_start = Instant::now();
    let v4_fast = h2_resolver.resolve("broken-v6.example").await.unwrap();
    let grace_elapsed = grace_start.elapsed();
    assert_eq!(v4_fast, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);
    assert!(
        grace_elapsed < Duration::from_millis(900),
        "UseIP should cap hanging AAAA at ~250ms after A (took {grace_elapsed:?})"
    );

    // E) `reset_pools()` drops the cached H2 connection and forces a fresh dial on next query:
    assert_eq!(h2_resolver.reset_pools(), 1);
    assert_eq!(h2_resolver.reset_pools(), 0);
    let fresh_q = build_dns_query("after-reset.example", QTYPE_A);
    assert!(h2_resolver.exchange_raw_dns_query(&fresh_q).await.is_ok());
    assert_eq!(h2_dials.load(Ordering::SeqCst), 2);

    // 3. NO DNS LEAK when proxy dialer fails on non-`+local` TCP DNS, and routed UDP DNS over proxy datagram:
    let leak_probe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let leak_probe_addr = leak_probe_listener.local_addr().unwrap();
    let direct_leak_hits = Arc::new(AtomicUsize::new(0));
    let leak_hits_ref = Arc::clone(&direct_leak_hits);
    tokio::spawn(async move {
        while leak_probe_listener.accept().await.is_ok() {
            leak_hits_ref.fetch_add(1, Ordering::SeqCst);
        }
    });

    let non_local_tcp_cfg = DnsConfig {
        hosts: HashMap::new(),
        servers: vec![json!(format!("tcp://{leak_probe_addr}"))],
        query_strategy: Some("UseIPv4".into()),
        tag: None,
    };
    let strict_resolver = RouterDnsResolver::new(Some(&non_local_tcp_cfg), None).unwrap();
    strict_resolver.set_outbound_dialer(Arc::new(|_target, _tag| {
        Box::pin(async {
            Err(ScError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "proxy tunnel down",
            )))
        })
    }));
    assert!(
        strict_resolver
            .resolve("must-not-leak.example")
            .await
            .is_err(),
        "must fail when proxy dialer errors instead of falling back to direct TcpStream"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        direct_leak_hits.load(Ordering::SeqCst),
        0,
        "non-+local DNS MUST NEVER connect directly when proxy dialer fails!"
    );

    // Routed non-`+local` UDP DNS through `outbound_datagram_dialer`:
    struct MockDnsProxyDatagram {
        rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
        tx: tokio::sync::mpsc::Sender<(Vec<u8>, TargetAddr)>,
    }
    #[async_trait]
    impl OutboundDatagram for MockDnsProxyDatagram {
        async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
            let mut resp = Vec::new();
            resp.extend_from_slice(&payload[0..2]); // echo randomized txid
            resp.extend_from_slice(&0x8180u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&payload[12..]);
            resp.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 203, 0, 113, 88,
            ]);
            let _ = self.tx.send((resp, target.clone())).await;
            Ok(())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
            let (pkt, src) = self.rx.lock().await.recv().await.unwrap();
            buf[..pkt.len()].copy_from_slice(&pkt);
            Ok((pkt.len(), src))
        }
    }

    let udp_dns_cfg = DnsConfig {
        hosts: HashMap::new(),
        servers: vec![json!("8.8.8.8")],
        query_strategy: Some("UseIPv4".into()),
        tag: Some("dns-udp".into()),
    };
    let udp_routed_resolver = RouterDnsResolver::new(Some(&udp_dns_cfg), None).unwrap();
    let udp_dgram_calls = Arc::new(AtomicUsize::new(0));
    let udp_dgram_calls_ref = Arc::clone(&udp_dgram_calls);
    udp_routed_resolver.set_outbound_datagram_dialer(Arc::new(move |target, _tag| {
        let cnt = Arc::clone(&udp_dgram_calls_ref);
        Box::pin(async move {
            cnt.fetch_add(1, Ordering::SeqCst);
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            let dgram: BoxDatagram = Box::new(MockDnsProxyDatagram {
                rx: tokio::sync::Mutex::new(rx),
                tx,
            });
            Ok((dgram, target))
        })
    }));
    let routed_udp_ips = udp_routed_resolver
        .resolve("via-proxy-udp.example")
        .await
        .unwrap();
    assert_eq!(
        routed_udp_ips,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))]
    );
    assert_eq!(udp_dgram_calls.load(Ordering::SeqCst), 1);

    let _ = std::fs::remove_dir_all(&tmp_cert_dir);
}

#[tokio::test]
async fn test_burst_observatory_failover_passive_telemetry_semaphore_leastping_and_leastload() {
    use sc_router::Balancer;
    use sc_router::balancer::start_observatory;
    use sc_types::config::{BurstObservatoryConfig, BurstPingConfig};
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    // 1. `BurstObservatory`: traffic MUST immediately evacuate a node whose latest probe failed (`None`),
    //    even after 9 consecutive fast `15ms` successes in a 10-sample rolling window!
    let burst_tbl = Arc::new(ObservatoryTable::new());
    let validity = Duration::from_secs(600);
    for _ in 0..9 {
        burst_tbl.record_sample("node-primary", Some(15), 10, validity);
    }
    burst_tbl.record_sample("node-secondary", Some(85), 10, validity);

    let burst_lp = Balancer::new(
        &BalancerConfig {
            tag: "burst-lp".into(),
            selector: vec!["node-".into()],
            fallback_tag: None,
            strategy: Some(BalancerStrategy {
                strategy_type: "leastPing".into(),
                settings: None,
            }),
        },
        &["node-primary".into(), "node-secondary".into()],
        Arc::clone(&burst_tbl),
    );
    let burst_ll = Balancer::new(
        &BalancerConfig {
            tag: "burst-ll".into(),
            selector: vec!["node-".into()],
            fallback_tag: None,
            strategy: Some(BalancerStrategy {
                strategy_type: "leastLoad".into(),
                settings: None,
            }),
        },
        &["node-primary".into(), "node-secondary".into()],
        Arc::clone(&burst_tbl),
    );
    assert_eq!(burst_lp.pick().as_deref(), Some("node-primary"));
    assert_eq!(burst_ll.pick().as_deref(), Some("node-primary"));

    // Now `node-primary` dies -> latest sample is `None` -> immediate failover to `node-secondary`!
    burst_tbl.record_sample("node-primary", None, 10, validity);
    assert!(
        !burst_tbl.get("node-primary").unwrap().alive,
        "node-primary must be marked alive=false immediately upon failed BurstObservatory probe"
    );
    assert_eq!(burst_lp.pick().as_deref(), Some("node-secondary"));
    assert_eq!(burst_ll.pick().as_deref(), Some("node-secondary"));

    // Even if `node-primary` briefly answers once (`Some(20)`), the failed sample penalty in its
    // rolling window keeps its jitter (`deviation_ms`) higher than stable `node-secondary` in `leastLoad`!
    burst_tbl.record_sample("node-secondary", Some(85), 10, validity);
    burst_tbl.record_sample("node-primary", Some(20), 10, validity);
    assert_eq!(burst_ll.pick().as_deref(), Some("node-secondary"));

    // 2. Passive `OutboundTelemetry` degradation (`dials_failed` after `last_read`) before next probe:
    let pas_tbl = Arc::new(ObservatoryTable::new());
    pas_tbl.set_status("p-fast", true, 20);
    pas_tbl.set_status("p-backup", true, 90);
    let tel_fast = Arc::new(OutboundTelemetry::new("p-fast", "vless", false, false));
    let tel_backup = Arc::new(OutboundTelemetry::new("p-backup", "vless", false, false));
    let pas_bal = Balancer::new(
        &BalancerConfig {
            tag: "pas".into(),
            selector: vec!["p-".into()],
            fallback_tag: None,
            strategy: Some(BalancerStrategy {
                strategy_type: "leastPing".into(),
                settings: None,
            }),
        },
        &["p-fast".into(), "p-backup".into()],
        Arc::clone(&pas_tbl),
    )
    .with_telemetries(HashMap::from([
        ("p-fast".into(), Arc::clone(&tel_fast)),
        ("p-backup".into(), Arc::clone(&tel_backup)),
    ]));

    assert_eq!(pas_bal.pick().as_deref(), Some("p-fast"));
    // Real user dial fails on `p-fast` -> rank immediately degrades in favor of healthy `p-backup`!
    tel_fast.record_dial_failed(false);
    assert_eq!(pas_bal.pick().as_deref(), Some("p-backup"));
    // Once `p-fast` reads bytes again (or a subsequent probe succeeds), it recovers:
    tel_fast.record_read(32);
    assert_eq!(pas_bal.pick().as_deref(), Some("p-fast"));

    // 3. `leastPing` partial-probe startup: `u-1` probed & failed, `u-2` not yet probed -> returns `Some("u-2")`!
    let part_tbl = Arc::new(ObservatoryTable::new());
    part_tbl.set_status("u-1", false, 0);
    let part_bal = Balancer::new(
        &BalancerConfig {
            tag: "partial".into(),
            selector: vec!["u-".into()],
            fallback_tag: None,
            strategy: Some(BalancerStrategy {
                strategy_type: "leastPing".into(),
                settings: None,
            }),
        },
        &["u-1".into(), "u-2".into()],
        part_tbl,
    );
    assert_eq!(part_bal.pick().as_deref(), Some("u-2"));

    // 4. `leastLoad` `tolerance`, `expected`, and `baselines` uniform top-K selection:
    let adv_tbl = Arc::new(ObservatoryTable::new());
    // `k-flaky`: 1 ok + 1 fail -> fail ratio 0.5 > tolerance 0.25 -> excluded!
    adv_tbl.record_sample("k-flaky", None, 10, validity);
    adv_tbl.record_sample("k-flaky", Some(10), 10, validity);
    // `k-top1` & `k-top2`: dev = 5ms (< 30ms baseline); `k-slow`: dev = 90ms (>= 30ms baseline)
    adv_tbl.record_sample("k-top1", Some(25), 10, validity);
    adv_tbl.record_sample("k-top1", Some(35), 10, validity);
    adv_tbl.record_sample("k-top2", Some(30), 10, validity);
    adv_tbl.record_sample("k-top2", Some(40), 10, validity);
    adv_tbl.record_sample("k-slow", Some(50), 10, validity);
    adv_tbl.record_sample("k-slow", Some(230), 10, validity);

    let adv_cfg: BalancerConfig = serde_json::from_value(json!({
        "tag": "adv-ll",
        "selector": ["k-"],
        "strategy": {
            "type": "leastLoad",
            "settings": {
                "tolerance": 0.25,
                "expected": 2,
                "baselines": ["30ms", "150ms"]
            }
        }
    }))
    .unwrap();
    let adv_bal = Balancer::new(
        &adv_cfg,
        &[
            "k-flaky".into(),
            "k-top1".into(),
            "k-top2".into(),
            "k-slow".into(),
        ],
        adv_tbl,
    );
    let mut picked_set = HashSet::new();
    for _ in 0..40 {
        let p = adv_bal.pick().unwrap();
        assert!(
            p == "k-top1" || p == "k-top2",
            "unexpected node '{p}' picked outside qualified baseline top-2"
        );
        picked_set.insert(p);
    }
    assert_eq!(
        picked_set.len(),
        2,
        "expected uniform random spread across both qualified top nodes"
    );

    // 5. Live `BurstObservatory` background task + `Semaphore::new(6)` concurrency cap across 14 nodes:
    let probe_http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_http_addr = probe_http_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = probe_http_listener.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 256];
                let _ = s.read(&mut b).await;
                let _ = s
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });

    struct ConcurrencyGaugeOutbound {
        tag: String,
        dest: SocketAddr,
        should_fail: Arc<AtomicBool>,
        in_flight: Arc<AtomicUsize>,
        peak_in_flight: Arc<AtomicUsize>,
        telemetry: Arc<OutboundTelemetry>,
    }
    #[async_trait]
    impl OutboundHandler for ConcurrencyGaugeOutbound {
        fn tag(&self) -> &str {
            &self.tag
        }
        fn protocol_name(&self) -> &str {
            "vless"
        }
        fn telemetry(&self) -> &Arc<OutboundTelemetry> {
            &self.telemetry
        }
        async fn connect_stream(&self, _target: &TargetAddr) -> Result<BoxStream> {
            let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak_in_flight.fetch_max(cur, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(35)).await;
            let res = if self.should_fail.load(Ordering::SeqCst) {
                Err(ScError::Io(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "node down",
                )))
            } else {
                let s = tokio::net::TcpStream::connect(self.dest)
                    .await
                    .map_err(ScError::Io)?;
                Ok(box_io_stream(s))
            };
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            res
        }
        async fn connect_datagram(&self, _target: &TargetAddr) -> Result<BoxDatagram> {
            Err(ScError::Config("unused".into()))
        }
    }

    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak_in_flight = Arc::new(AtomicUsize::new(0));
    let mut burst_outbounds: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
    for i in 0..14 {
        let tag = format!("pool-{i:02}");
        burst_outbounds.insert(
            tag.clone(),
            Arc::new(ConcurrencyGaugeOutbound {
                tag: tag.clone(),
                dest: probe_http_addr,
                should_fail: Arc::new(AtomicBool::new(false)),
                in_flight: Arc::clone(&in_flight),
                peak_in_flight: Arc::clone(&peak_in_flight),
                telemetry: Arc::new(OutboundTelemetry::new(&tag, "vless", false, false)),
            }),
        );
    }

    let live_burst_tbl = Arc::new(ObservatoryTable::new());
    let burst_handle = start_observatory(
        None,
        Some(&BurstObservatoryConfig {
            subject_selector: vec!["pool-".into()],
            ping_config: Some(BurstPingConfig {
                destination: Some(format!("http://{probe_http_addr}/generate_204")),
                connectivity: None,
                interval: Some("10s".into()),
                sampling: Some(5),
                timeout: Some("2s".into()),
                http_method: Some("HEAD".into()),
            }),
        }),
        &burst_outbounds,
        Arc::clone(&live_burst_tbl),
    )
    .expect("start_observatory must return handle");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let ready = (0..14)
            .filter(|i| live_burst_tbl.get(&format!("pool-{i:02}")).is_some())
            .count();
        if ready == 14 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "BurstObservatory did not finish probing 14 nodes in time (ready={ready})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let observed_peak = peak_in_flight.load(Ordering::SeqCst);
    assert!(
        (1..=6).contains(&observed_peak),
        "Semaphore::new(6) must cap concurrent probes to <= 6, got peak={observed_peak}"
    );
    burst_handle.shutdown();
}

#[tokio::test]
async fn test_safesearch_and_ip_if_non_match_without_dns_servers_never_leak_to_os_and_unknown_rule_skipped() {
    use sc_router::dns::build_dns_query;
    use sc_types::OutboundDatagram;

    // Mock proxy outbound that answers UDP:53 DNS queries in-memory and records all stream/datagram targets!
    struct ProxyMockDgram {
        dns_queries_seen: Arc<Mutex<Vec<(TargetAddr, String)>>>,
        rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
        tx: tokio::sync::mpsc::Sender<(Vec<u8>, TargetAddr)>,
    }
    #[async_trait]
    impl OutboundDatagram for ProxyMockDgram {
        async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
            assert!(payload.len() >= 12);
            // Extract queried QNAME from wire DNS packet:
            let mut pos = 12usize;
            let mut labels = Vec::new();
            while pos < payload.len() && payload[pos] != 0 {
                let l = payload[pos] as usize;
                labels.push(std::str::from_utf8(&payload[pos + 1..pos + 1 + l]).unwrap().to_string());
                pos += 1 + l;
            }
            let qname = labels.join(".");
            let qtype = u16::from_be_bytes([payload[pos + 1], payload[pos + 2]]);
            self.dns_queries_seen
                .lock()
                .push((target.clone(), qname.clone()));

            // Synthesize valid DNS A response (216.239.38.120 for safesearch, 198.51.100.42 otherwise)
            let ip = if qname.eq_ignore_ascii_case("forcesafesearch.google.com") {
                [216, 239, 38, 120]
            } else {
                [198, 51, 100, 42]
            };
            let mut resp = Vec::new();
            resp.extend_from_slice(&payload[0..2]); // txid
            resp.extend_from_slice(&[0x81, 0x80, 0x00, 0x01]);
            if qtype == 1 {
                resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
                resp.extend_from_slice(&payload[12..pos + 5]);
                resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04]);
                resp.extend_from_slice(&ip);
            } else {
                resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
                resp.extend_from_slice(&payload[12..pos + 5]);
            }
            let _ = self.tx.send((resp, target.clone())).await;
            Ok(())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
            let (pkt, src) = self.rx.lock().await.recv().await.unwrap();
            buf[..pkt.len()].copy_from_slice(&pkt);
            Ok((pkt.len(), src))
        }
    }

    struct DnsAndStreamProxyOutbound {
        tag: String,
        telemetry: Arc<OutboundTelemetry>,
        dns_queries_seen: Arc<Mutex<Vec<(TargetAddr, String)>>>,
        stream_targets_seen: Arc<Mutex<Vec<TargetAddr>>>,
    }
    #[async_trait]
    impl OutboundHandler for DnsAndStreamProxyOutbound {
        fn tag(&self) -> &str {
            &self.tag
        }
        fn protocol_name(&self) -> &str {
            "vless"
        }
        fn telemetry(&self) -> &Arc<OutboundTelemetry> {
            &self.telemetry
        }
        async fn connect_stream(&self, target: &TargetAddr) -> Result<BoxStream> {
            self.stream_targets_seen.lock().push(target.clone());
            let (c, _s) = tokio::io::duplex(256);
            Ok(box_io_stream(c))
        }
        async fn connect_datagram(&self, _target: &TargetAddr) -> Result<BoxDatagram> {
            let (tx, rx) = tokio::sync::mpsc::channel(8);
            Ok(Box::new(ProxyMockDgram {
                dns_queries_seen: Arc::clone(&self.dns_queries_seen),
                rx: tokio::sync::Mutex::new(rx),
                tx,
            }))
        }
    }

    // Config WITHOUT `dns.servers`, WITH SafeSearch CNAME in `dns.hosts`, `domainStrategy: "IPIfNonMatch"`,
    // AND an adversarial/future routing rule containing an unknown condition (`"futureUnknownField"`) pointing to `"direct"`!
    let raw_cfg: EngineConfig = serde_json::from_value(json!({
        "dns": {
            "hosts": {
                "www.google.com": "forcesafesearch.google.com"
            }
        },
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {
                    "type": "field",
                    "ruleTag": "harmless-metadata-allowed",
                    "network": "tcp,udp",
                    "futureUnsupportedCondition": ["10.0.0.0/8"],
                    "outboundTag": "direct"
                },
                {
                    "type": "field",
                    "ip": ["198.51.100.42/32"],
                    "outboundTag": "proxy"
                }
            ]
        },
        "outbounds": [
            { "tag": "proxy", "protocol": "vless", "settings": {} },
            { "tag": "direct", "protocol": "freedom", "settings": {} }
        ]
    }))
    .unwrap();

    let dns_resolver = Arc::new(RouterDnsResolver::new(raw_cfg.dns.as_ref(), None).unwrap());
    assert!(!dns_resolver.has_explicit_servers());

    let dns_seen = Arc::new(Mutex::new(Vec::new()));
    let streams_seen = Arc::new(Mutex::new(Vec::new()));
    let proxy_ob = Arc::new(DnsAndStreamProxyOutbound {
        tag: "proxy".into(),
        telemetry: Arc::new(OutboundTelemetry::new("proxy", "vless", false, false)),
        dns_queries_seen: Arc::clone(&dns_seen),
        stream_targets_seen: Arc::clone(&streams_seen),
    });
    let (direct_ob, direct_recorded) = RecordingMockOutbound::new("direct", "freedom");

    let mut ob_map: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
    ob_map.insert("proxy".into(), proxy_ob);
    ob_map.insert("direct".into(), direct_ob);

    let router = RouterEngine::new(&raw_cfg, ob_map, Arc::clone(&dns_resolver), None).unwrap();

    // 1. Intercepted UDP:53 query for SafeSearch domain `www.google.com` with fallback `9.9.9.9:53`:
    //    MUST tunnel CNAME lookup for `forcesafesearch.google.com` through `proxy` (to `9.9.9.9:53`), NEVER OS `lookup_host`!
    let raw_q = build_dns_query("www.google.com", 1);
    let fallback_dns: SocketAddr = "9.9.9.9:53".parse().unwrap();
    let raw_resp = dns_resolver
        .exchange_raw_dns_query_with_fallback(&raw_q, Some(fallback_dns))
        .await
        .unwrap();
    assert!(raw_resp.len() >= 16);
    assert_eq!(&raw_resp[raw_resp.len() - 4..], &[216, 239, 38, 120]);
    {
        let seen = dns_seen.lock();
        assert!(
            seen.iter().any(|(dst, qn)| *dst == TargetAddr::Ip(fallback_dns)
                && qn.eq_ignore_ascii_case("forcesafesearch.google.com")),
            "SafeSearch CNAME without dns.servers must resolve through VPN tunnel to fallback DNS, seen={seen:?}"
        );
    }

    // 2. Stream dispatch:
    //    - Unknown condition rule (`"futureUnsupportedCondition"` -> `"direct"`) MUST be skipped (0 hits on `direct`!)
    //    - SafeSearch `www.google.com:443` without `dns.servers` rewrites target to `Domain("forcesafesearch.google.com", 443)`
    //      and `IPIfNonMatch` resolves via tunneled DNS (never OS `lookup_host`!)
    let (_s1, eff1) = router
        .dispatch_stream(
            RouteContext {
                inbound_tag: None,
                network: "tcp",
                target: TargetAddr::Domain("www.google.com".into(), 443),
                sniffed_domain: None,
                sniffed_protocol: None,
                source_addr: None,
            },
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        eff1,
        TargetAddr::Domain("forcesafesearch.google.com".into(), 443)
    );
    assert!(
        direct_recorded.lock().is_empty(),
        "rule with unknown condition field must NEVER leak traffic to direct!"
    );
    assert_eq!(
        streams_seen.lock().last(),
        Some(&TargetAddr::Domain("forcesafesearch.google.com".into(), 443))
    );

    // 3. `IPIfNonMatch` on an arbitrary `.invalid` domain resolves via tunneled DNS -> `198.51.100.42` -> matches IP rule `"proxy"`!
    let (_s2, eff2) = router
        .dispatch_stream(
            RouteContext {
                inbound_tag: None,
                network: "tcp",
                target: TargetAddr::Domain("only-inside-vpn.invalid".into(), 8443),
                sniffed_domain: None,
                sniffed_protocol: None,
                source_addr: None,
            },
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        eff2,
        TargetAddr::Domain("only-inside-vpn.invalid".into(), 8443)
    );
    assert!(direct_recorded.lock().is_empty());
    assert_eq!(streams_seen.lock().len(), 2);
    assert!(
        dns_seen
            .lock()
            .iter()
            .any(|(_, qn)| qn.eq_ignore_ascii_case("only-inside-vpn.invalid")),
        "IPIfNonMatch without dns.servers must tunnel DNS through VPN outbound rather than OS lookup_host"
    );

    router.shutdown();
}

// ============================================================================
// Round-2 Regression: Nested Uppercase Xray JSON Keys, StringList, Catch-All
// `selector: [""]` (excluding `filter-block`), `ruleTag` / `domainMatcher`
// ============================================================================

#[tokio::test]
async fn test_round2_nested_uppercase_keys_string_list_and_catchall_balancer() {
    use sc_router::balancer::{Balancer, resolve_subject_tags};
    use std::collections::HashSet;

    let res_dir = resources_dir();
    let res_dir_str = res_dir.to_string_lossy().to_string();

    let raw_provider_adapted_json = json!({
        "Env": {
            "xray.location.asset": res_dir_str
        },
        "DNS": {
            "Hosts": {
                "ext:filter.dat:safesearch-google": "forcesafesearch.google.com",
                "forcesafesearch.google.com": "216.239.38.120"
            },
            "Servers": ["localhost"]
        },
        "Outbounds": [
            {
                "Tag": "node-1",
                "Protocol": "vless",
                "StreamSettings": {
                    "Network": "tcp",
                    "Security": "reality",
                    "Sockopt": { "DialerProxy": "detour" },
                    "RealitySettings": {
                        "ServerName": "example.org",
                        "PublicKey": "test-reality-pk",
                        "ShortId": "0102"
                    },
                    "TlsSettings": {
                        "Alpn": "h2,http/1.1"
                    }
                }
            },
            {
                "Tag": "node-2",
                "Protocol": "vless",
                "StreamSettings": { "Network": "tcp", "Security": "tls" }
            },
            {
                "Tag": "detour",
                "Protocol": "freedom"
            },
            {
                "Tag": "direct",
                "Protocol": "freedom"
            },
            {
                "Tag": "filter-block",
                "Protocol": "blackhole",
                "Settings": { "Response": { "Type": "http" } }
            },
            {
                "Tag": "dns-out",
                "Protocol": "dns"
            }
        ],
        "routing": {
            "DomainStrategy": "AsIs",
            "DomainMatcher": "hybrid",
            "Rules": [
                {
                    "Type": "field",
                    "ruletag": "content-filter-rule",
                    "domainmatcher": "mph",
                    "Domain": ["ext:filter.dat:cat-alpha", "ext:filter.dat:cat-beta"],
                    "OutboundTag": "filter-block"
                },
                {
                    "Type": "field",
                    "RuleTag": "single-string-domain",
                    "DomainMatcher": "linear",
                    "Domain": "example.com",
                    "BalancerTag": "prefix-bal"
                },
                {
                    "Type": "field",
                    "Network": "tcp,udp",
                    "BalancerTag": "catchall-bal"
                }
            ],
            "Balancers": [
                {
                    "Tag": "prefix-bal",
                    "Selector": "node-",
                    "Strategy": { "Type": "roundRobin" }
                },
                {
                    "Tag": "catchall-bal",
                    "selector": [""],
                    "Strategy": { "Type": "roundRobin" }
                }
            ]
        },
        "Observatory": {
            "SubjectSelector": [""],
            "ProbeUrl": "https://www.google.com/generate_204",
            "ProbeInterval": "30s"
        }
    })
    .to_string();

    let cfg = sc_types::config::parse_engine_config(&raw_provider_adapted_json)
        .expect("parse_engine_config must canonicalize nested uppercase Xray keys");

    // 1. Verify nested `StreamSettings`, `Sockopt.DialerProxy`, `RealitySettings`, and `Alpn` `StringList`:
    let node1_ss = cfg.outbounds[0]
        .stream_settings
        .as_ref()
        .expect("StreamSettings preserved");
    assert_eq!(
        node1_ss
            .sockopt
            .as_ref()
            .and_then(|s| s.dialer_proxy.as_deref()),
        Some("detour")
    );
    assert_eq!(
        node1_ss
            .reality_settings
            .as_ref()
            .map(|r| r.effective_public_key()),
        Some("test-reality-pk")
    );
    assert_eq!(
        node1_ss
            .tls_settings
            .as_ref()
            .map(|t| t.alpn.as_slice()),
        Some(&["h2".to_string(), "http/1.1".to_string()][..])
    );

    let dns_resolver = Arc::new(
        RouterDnsResolver::new(cfg.dns.as_ref(), Some(&res_dir))
            .expect("build RouterDnsResolver with uppercase Hosts"),
    );

    // 2. Verify SafeSearch from `"DNS": {"Hosts": ...}` resolves `www.google.com` -> `216.239.38.120`!
    let ss_ips = dns_resolver.resolve("www.google.com").await.unwrap();
    assert_eq!(ss_ips, vec![IpAddr::V4(Ipv4Addr::new(216, 239, 38, 120))]);

    let (n1_ob, n1_rec) = RecordingMockOutbound::new("node-1", "vless");
    let (n2_ob, n2_rec) = RecordingMockOutbound::new("node-2", "vless");
    let (detour_ob, detour_rec) = RecordingMockOutbound::new("detour", "freedom");
    let (direct_ob, direct_rec) = RecordingMockOutbound::new("direct", "freedom");

    let mut ob_map: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
    ob_map.insert("node-1".into(), n1_ob);
    ob_map.insert("node-2".into(), n2_ob);
    ob_map.insert("detour".into(), detour_ob);
    ob_map.insert("direct".into(), direct_ob);

    // Verify `Observatory` `SubjectSelector: [""]` selects ONLY proxy outbounds (`node-1`, `node-2`):
    let obs_tags = resolve_subject_tags(
        &cfg.observatory.as_ref().unwrap().subject_selector,
        &ob_map,
    );
    assert_eq!(obs_tags, vec!["node-1".to_string(), "node-2".to_string()]);

    let router = RouterEngine::new(&cfg, ob_map, Arc::clone(&dns_resolver), Some(&res_dir))
        .expect("build RouterEngine");

    // 3. Verify `filter-block` rule inside `"routing": {"Rules": [...]}` with `"ruletag"` + `"domainmatcher"`
    //    was NOT dropped and actively blocks real `filter.dat` adult domains (`blocked-alpha.example`) with HTTP 403!
    let chosen_adult = router
        .select_outbound_tag(&RouteContext {
            inbound_tag: None,
            network: "tcp",
            target: TargetAddr::Domain("www.blocked-alpha.example".into(), 80),
            sniffed_domain: None,
            sniffed_protocol: None,
            source_addr: None,
        })
        .await
        .unwrap();
    assert_eq!(chosen_adult, "filter-block");

    let (mut blocked_stream, _) = router
        .dispatch_stream(
            RouteContext {
                inbound_tag: None,
                network: "tcp",
                target: TargetAddr::Domain("www.blocked-alpha.example".into(), 80),
                sniffed_domain: None,
                sniffed_protocol: None,
                source_addr: None,
            },
            b"GET / HTTP/1.1\r\nHost: www.blocked-alpha.example\r\n\r\n",
        )
        .await
        .unwrap();
    let mut http_resp = Vec::new();
    blocked_stream.read_to_end(&mut http_resp).await.unwrap();
    assert!(
        String::from_utf8_lossy(&http_resp).starts_with("HTTP/1.1 403 Forbidden"),
        "expected HTTP 403 from filter-block, got {:?}",
        String::from_utf8_lossy(&http_resp)
    );

    // 4. Verify string `"Domain": "example.com"` + `"Selector": "node-"` routes across `node-1` & `node-2`:
    for _ in 0..4 {
        let tag = router
            .select_outbound_tag(&RouteContext {
                inbound_tag: None,
                network: "tcp",
                target: TargetAddr::Domain("sub.example.com".into(), 443),
                sniffed_domain: None,
                sniffed_protocol: None,
                source_addr: None,
            })
            .await
            .unwrap();
        assert!(tag == "node-1" || tag == "node-2", "unexpected prefix-bal pick: {tag}");
    }

    // 5. Verify catch-all `"selector": [""]` in `catchall-bal` picks ONLY `node-1` and `node-2`
    //    and NEVER captures `filter-block`, `direct`, `detour`, or `dns-out`!
    let mut catchall_picks = HashSet::new();
    for _ in 0..32 {
        let tag = router
            .select_outbound_tag(&RouteContext {
                inbound_tag: None,
                network: "tcp",
                target: TargetAddr::Domain("unmatched-allowed.org".into(), 443),
                sniffed_domain: None,
                sniffed_protocol: None,
                source_addr: None,
            })
            .await
            .unwrap();
        assert!(
            tag == "node-1" || tag == "node-2",
            "catch-all selector: [\"\"] must NEVER select non-proxy/blackhole tag '{tag}'"
        );
        catchall_picks.insert(tag);
    }
    assert_eq!(catchall_picks.len(), 2, "catch-all balancer must round-robin both proxy nodes");
    assert!(detour_rec.lock().is_empty());
    assert!(direct_rec.lock().is_empty());
    let _ = (n1_rec, n2_rec);

    // Also verify standalone `Balancer::new` with `selector: [""]`:
    let standalone_bal = Balancer::new(
        &cfg.routing.as_ref().unwrap().balancers[1],
        &[
            "node-1".into(),
            "node-2".into(),
            "filter-block".into(),
            "zz-filter-block".into(),
            "block".into(),
            "direct".into(),
            "dns-out".into(),
        ],
        Arc::new(ObservatoryTable::new()),
    );
    assert_eq!(standalone_bal.candidates(), &["node-1", "node-2"]);

    router.shutdown();
}

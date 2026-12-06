use std::ffi::{CStr, CString};
use std::path::PathBuf;
use std::time::Duration;

use sharcore::{dispatch_json, sc_engine_free_str, sc_engine_invoke};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

static FFI_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn invoke(method: &str, payload: Option<Value>) -> Value {
    let mut req = json!({
        "apiVersion": 3,
        "method": method,
    });
    if let Some(p) = payload {
        req["payload"] = p;
    }
    let c_req = CString::new(req.to_string()).unwrap();
    let raw_ptr = unsafe { sc_engine_invoke(c_req.as_ptr()) };
    assert!(!raw_ptr.is_null());
    let resp_str = unsafe { CStr::from_ptr(raw_ptr) }
        .to_str()
        .unwrap()
        .to_string();
    unsafe { sc_engine_free_str(raw_ptr) };
    serde_json::from_str(&resp_str).expect("valid invoke response json")
}

fn resources_dir() -> PathBuf {
    static FIXTURE_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    FIXTURE_DIR
        .get_or_init(|| {
            use prost::Message;
            use sc_router::geodata::{Domain, DomainType, GeoSite, GeoSiteList};

            let dir = std::env::temp_dir().join(format!("sc_ffi_fixtures_{}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("create ffi fixture dir");
            let filter_list = GeoSiteList {
                entry: vec![
                    GeoSite {
                        code: "CAT-ALPHA".to_string(),
                        domain: vec![Domain {
                            r#type: DomainType::RootDomain as i32,
                            value: "blocked-alpha.example".to_string(),
                            attribute: vec![],
                        }],
                    },
                    GeoSite {
                        code: "CAT-BETA".to_string(),
                        domain: vec![Domain {
                            r#type: DomainType::RootDomain as i32,
                            value: "wager-alpha.example".to_string(),
                            attribute: vec![],
                        }],
                    },
                    GeoSite {
                        code: "SAFESEARCH-GOOGLE".to_string(),
                        domain: vec![
                            Domain {
                                r#type: DomainType::Full as i32,
                                value: "www.google.com".to_string(),
                                attribute: vec![],
                            },
                            Domain {
                                r#type: DomainType::Full as i32,
                                value: "www.google.ru".to_string(),
                                attribute: vec![],
                            },
                        ],
                    },
                ],
            };
            std::fs::write(dir.join("filter.dat"), filter_list.encode_to_vec())
                .expect("write filter.dat");
            dir
        })
        .clone()
}

#[test]
fn test_ffi_envelope_and_lifecycle_contract() {
    let _serial = FFI_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // 1. Bad apiVersion
    let bad =
        serde_json::from_str::<Value>(&dispatch_json(r#"{"apiVersion":2,"method":"xrayVersion"}"#))
            .unwrap();
    assert_eq!(bad["success"], false);
    assert_eq!(bad["error"], "unsupported apiVersion");

    // 2. Unknown method (checked verbatim by client feature detection)
    let unk = invoke("nonExistentMethod", None);
    assert_eq!(unk["success"], false);
    assert_eq!(unk["error"], "unknown method");

    // 3. Version check
    let ver = invoke("xrayVersion", None);
    assert_eq!(ver["success"], true);
    assert_eq!(ver["data"]["version"], "26.11.9");

    // 4. Initial stopped state
    let _ = invoke("stopXray", None);
    let st = invoke("getXrayState", None);
    assert_eq!(st["data"]["running"], false);

    // 5. runtimeStats & shedConns while stopped
    let rt = invoke("runtimeStats", None);
    assert_eq!(rt["success"], true);
    assert_eq!(rt["data"]["running"], false);
    assert_eq!(rt["data"]["conns"], -1);
    assert_eq!(rt["data"]["flows"], -1);

    let shed = invoke("shedConns", Some(json!({"idleMs": 1000, "keep": 5})));
    assert_eq!(shed["success"], true);
    assert_eq!(shed["data"]["running"], false);
    assert_eq!(shed["data"]["open"], -1);

    // 6. getFreePorts
    let ports = invoke(
        "getFreePorts",
        Some(json!({"count": 3, "excludePorts": [80, 443]})),
    );
    assert_eq!(ports["success"], true);
    let arr = ports["data"]["ports"].as_array().unwrap();
    assert_eq!(arr.len(), 3);

    // 7. Plain transport security rejection check (exact substring contract)
    let plain_cfg = json!({
        "outbounds": [{
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "8.8.8.8",
                    "port": 443,
                    "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}]
                }]
            },
            "streamSettings": { "network": "tcp", "security": "none" }
        }]
    });
    let test_plain = invoke(
        "testXray",
        Some(json!({ "xrayJson": plain_cfg.to_string() })),
    );
    assert_eq!(test_plain["success"], false);
    let err_lower = test_plain["error"].as_str().unwrap().to_ascii_lowercase();
    assert!(
        err_lower.contains("without tls")
            && err_lower.contains("is prohibited unless the server address is a private"),
        "unexpected plain transport error: {err_lower}"
    );
}

#[test]
fn test_ffi_filter_blocks_and_traffic_stats_e2e() {
    let _serial = FFI_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = invoke("stopXray", None);

    // Start a tiny local HTTP origin server on 127.0.0.1
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let (origin_addr, _server_guard) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let body = b"sharcore-rust-ok";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                });
            }
        });
        (addr, handle)
    });

    // Allocate a SOCKS5 port
    let socks_port = invoke("getFreePorts", Some(json!({"count": 1})))["data"]["ports"][0]
        .as_u64()
        .unwrap() as u16;

    let asset_dir = resources_dir().to_string_lossy().to_string();
    let cfg = json!({
        "env": {
            "xray.location.asset": asset_dir,
            "xray.location.cert": asset_dir,
        },
        "inbounds": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": "127.0.0.1",
            "port": socks_port,
            "settings": { "auth": "noauth", "udp": true },
            "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true }
        }],
        "outbounds": [
            { "tag": "proxy", "protocol": "freedom", "settings": {} },
            { "tag": "block", "protocol": "blackhole", "settings": {} },
            { "tag": "filter-block", "protocol": "blackhole", "settings": { "response": { "type": "http" } } }
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {
                    "type": "field",
                    "domain": ["ext:filter.dat:cat-alpha", "ext:filter.dat:cat-beta", "full:blocked-adult-test.example"],
                    "outboundTag": "filter-block"
                },
                {
                    "type": "field",
                    "domain": ["full:provider-blocked.example"],
                    "outboundTag": "block"
                }
            ]
        }
    });

    // Validate with testXray first
    let t_res = invoke("testXray", Some(json!({ "xrayJson": cfg.to_string() })));
    assert_eq!(t_res["success"], true, "testXray failed: {t_res}");

    // Start managed instance
    let r_res = invoke("runXray", Some(json!({ "xrayJson": cfg.to_string() })));
    assert_eq!(r_res["success"], true, "runXray failed: {r_res}");
    assert_eq!(invoke("getXrayState", None)["data"]["running"], true);

    // 1) Allowed request through SOCKS5 -> freedom -> local HTTP server
    // 2) Blocked request (sniffed HTTP Host matching filter-block rule) -> HTTP 403 + filter-block count=1
    rt.block_on(async {
        // Allowed request
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
            .await
            .unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greeting = [0u8; 2];
        s.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x00]);
        let ip = match origin_addr.ip() {
            std::net::IpAddr::V4(v4) => v4.octets(),
            _ => unreachable!(),
        };
        let port_be = origin_addr.port().to_be_bytes();
        s.write_all(&[
            0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], port_be[0], port_be[1],
        ])
        .await
        .unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        s.write_all(b"GET / HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.contains("200 OK") && resp_str.contains("sharcore-rust-ok"),
            "got: {resp_str}"
        );

        // Blocked request (Host: blocked-adult-test.example -> sniffed -> filter-block -> 403!)
        let mut s2 = tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
            .await
            .unwrap();
        s2.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        s2.read_exact(&mut greeting).await.unwrap();
        s2.write_all(&[
            0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], port_be[0], port_be[1],
        ])
        .await
        .unwrap();
        s2.read_exact(&mut rep).await.unwrap();
        s2.write_all(
            b"GET / HTTP/1.1\r\nHost: blocked-adult-test.example\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp2 = Vec::new();
        s2.read_to_end(&mut resp2).await.unwrap();
        let resp2_str = String::from_utf8_lossy(&resp2);
        assert!(
            resp2_str.contains("403 Forbidden"),
            "expected 403 from filter-block, got: {resp2_str}"
        );
    });

    // Verify queryStats & queryBlocked & healthSnapshot
    let stats = invoke("queryStats", None);
    assert_eq!(stats["success"], true);
    let proxy_stat = stats["data"]["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "proxy")
        .expect("proxy outbound stats");
    assert!(proxy_stat["uplink"].as_u64().unwrap() > 0);
    assert!(proxy_stat["downlink"].as_u64().unwrap() > 0);

    let blocked = invoke("queryBlocked", None);
    assert_eq!(blocked["success"], true);
    let filter_blk = blocked["data"]["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "filter-block")
        .expect("filter-block counter");
    assert_eq!(filter_blk["count"], 1);
    let prov_blk = blocked["data"]["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "block")
        .expect("provider block counter");
    assert_eq!(prov_blk["count"], 0);

    let health = invoke("healthSnapshot", None);
    assert_eq!(health["success"], true);
    assert_eq!(health["data"]["running"], true);

    // PingBatch & PingStream against local HTTP server alongside running instance!
    let probe_url = format!("http://127.0.0.1:{}/", origin_addr.port());
    let single_probe_cfg = json!({
        "outbounds": [{ "tag": "proxy", "protocol": "freedom", "settings": {} }]
    })
    .to_string();

    let pb = invoke(
        "pingBatch",
        Some(json!({
            "configs": [{ "xrayJson": single_probe_cfg, "outboundTag": "proxy" }],
            "timeout": 3,
            "url": probe_url,
        })),
    );
    assert_eq!(pb["success"], true, "pingBatch failed: {pb}");
    assert_eq!(pb["data"]["results"][0]["success"], true);

    let ps_start = invoke(
        "pingStreamStart",
        Some(json!({
            "configs": [
                { "xrayJson": single_probe_cfg, "outboundTag": "proxy", "group": 1 },
                { "xrayJson": single_probe_cfg, "outboundTag": "proxy", "group": 1 }
            ],
            "timeout": 3,
            "url": probe_url,
            "method": "GET",
            "concurrency": 2
        })),
    );
    assert_eq!(ps_start["success"], true);
    let job_id = ps_start["data"]["id"].as_str().unwrap().to_string();
    let mut finished = false;
    for _ in 0..30 {
        let poll = invoke("pingStreamPoll", Some(json!({ "id": job_id })));
        assert_eq!(poll["success"], true);
        if poll["data"]["finished"] == true {
            finished = true;
            let results = poll["data"]["results"].as_array().unwrap();
            assert!(
                results
                    .iter()
                    .any(|r| r["state"] == "done" && r["success"] == true)
            );
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(finished, "pingStream did not finish in time");

    let stop = invoke("stopXray", None);
    assert_eq!(stop["success"], true);
    assert_eq!(invoke("getXrayState", None)["data"]["running"], false);
}

#[test]
fn test_e2e_inner_tls13_over_vless_reality_vision_against_real_xray() {
    let _serial = FFI_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = invoke("stopXray", None);

    let xray_bin = std::env::var_os("XRAY_ORACLE_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/private/tmp/xray-oracle/bin/xray"));
    if !xray_bin.exists() {
        eprintln!(
            "skipping live xray oracle test: {} not present",
            xray_bin.display()
        );
        return;
    }

    // Generate REALITY X25519 keypair via `xray x25519`
    let key_out = std::process::Command::new(&xray_bin)
        .arg("x25519")
        .output()
        .expect("xray x25519");
    let key_txt = String::from_utf8_lossy(&key_out.stdout);
    let mut priv_key = String::new();
    let mut pub_key = String::new();
    for line in key_txt.lines() {
        let l = line.trim();
        if let Some(rest) = l
            .strip_prefix("PrivateKey:")
            .or_else(|| l.strip_prefix("Private key:"))
        {
            priv_key = rest.trim().to_string();
        } else if let Some(rest) = l
            .strip_prefix("Password (PublicKey):")
            .or_else(|| l.strip_prefix("Password:"))
            .or_else(|| l.strip_prefix("Public key:"))
        {
            pub_key = rest.trim().to_string();
        }
    }
    assert!(
        !priv_key.is_empty() && !pub_key.is_empty(),
        "xray x25519 output: {key_txt}"
    );

    // Generate a temporary self-signed TLS cert via openssl for our local TLS 1.3 origin + REALITY dest
    let tmp_dir = std::env::temp_dir().join(format!("sc-vision-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let cert_path = tmp_dir.join("cert.pem");
    let key_path = tmp_dir.join("key.pem");
    let status = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=www.example.org",
            "-keyout",
            key_path.to_str().unwrap(),
            "-out",
            cert_path.to_str().unwrap(),
        ])
        .stderr(std::process::Stdio::null())
        .status()
        .expect("openssl req");
    assert!(status.success());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // Start local TLS 1.3 HTTPS origin server (serves BOTH as REALITY dest AND as inner HTTPS target!)
    let cert_pem = std::fs::read(&cert_path).unwrap();
    let key_pem = std::fs::read(&key_path).unwrap();
    let (https_origin_addr, _https_handle) = rt.block_on(async {
        use boring::pkey::PKey;
        use boring::ssl::{SslAcceptor, SslMethod, SslVersion};
        use boring::x509::X509;

        let mut acc_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acc_builder.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        acc_builder.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        acc_builder.set_certificate(&X509::from_pem(&cert_pem).unwrap()).unwrap();
        acc_builder.set_private_key(&PKey::private_key_from_pem(&key_pem).unwrap()).unwrap();
        let acceptor = acc_builder.build();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = tokio_boring::accept(&acc, tcp).await {
                        let mut req_buf = vec![0u8; 4096];
                        if let Ok(n) = tls.read(&mut req_buf).await
                            && n > 0
                        {
                            // Return a 128 KiB payload to thoroughly exercise Vision 0x02 direct splice!
                            let body = vec![b'Z'; 131_072];
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = tls.write_all(hdr.as_bytes()).await;
                            let _ = tls.write_all(&body).await;
                            let _ = tls.shutdown().await;
                        }
                    }
                });
            }
        });
        (addr, handle)
    });

    // Start real Xray v26.11.9 server with VLESS + REALITY + xtls-rprx-vision
    let ports = invoke("getFreePorts", Some(json!({"count": 3})))["data"]["ports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u16)
        .collect::<Vec<_>>();
    let xray_port = ports[0];
    let socks_ff_port = ports[1];
    let socks_ch_port = ports[2];

    let user_uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let short_id = "0123456789abcdef";
    let xray_srv_cfg = json!({
        "log": { "loglevel": "debug" },
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": xray_port,
            "protocol": "vless",
            "settings": {
                "clients": [{ "id": user_uuid, "flow": "xtls-rprx-vision" }],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "show": false,
                    "dest": format!("127.0.0.1:{}", https_origin_addr.port()),
                    "xver": 0,
                    "serverNames": ["www.example.org"],
                    "privateKey": priv_key,
                    "shortIds": [short_id]
                }
            }
        }],
        "outbounds": [{
            "protocol": "freedom",
            "settings": {
                "redirect": format!("127.0.0.1:{}", https_origin_addr.port()),
                "finalRules": [{
                    "action": "allow",
                    "ip": ["127.0.0.1/32"]
                }]
            }
        }]
    });
    let srv_cfg_path = tmp_dir.join("xray_srv.json");
    std::fs::write(&srv_cfg_path, xray_srv_cfg.to_string()).unwrap();
    let xray_log_path = tmp_dir.join("xray.log");
    let xray_log_out = std::fs::File::create(&xray_log_path).unwrap();
    let xray_log_err = xray_log_out.try_clone().unwrap();

    struct ChildGuard {
        child: std::process::Child,
        tmp_dir: PathBuf,
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = std::fs::remove_dir_all(&self.tmp_dir);
        }
    }

    let xray_child = std::process::Command::new(&xray_bin)
        .args(["run", "-c", srv_cfg_path.to_str().unwrap()])
        .stdout(std::process::Stdio::from(xray_log_out))
        .stderr(std::process::Stdio::from(xray_log_err))
        .spawn()
        .expect("spawn xray server");
    let _xray_guard = ChildGuard {
        child: xray_child,
        tmp_dir: tmp_dir.clone(),
    };

    // Wait until xray server listens
    for _ in 0..40 {
        if std::net::TcpStream::connect(("127.0.0.1", xray_port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    for (fp, socks_port) in [("firefox", socks_ff_port), ("chrome", socks_ch_port)] {
        let client_cfg = json!({
            "inbounds": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": "127.0.0.1",
                "port": socks_port,
                "settings": { "auth": "noauth", "udp": true },
                "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true }
            }],
            "outbounds": [{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "127.0.0.1",
                        "port": xray_port,
                        "users": [{
                            "id": user_uuid,
                            "encryption": "none",
                            "flow": "xtls-rprx-vision"
                        }]
                    }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": "www.example.org",
                        "fingerprint": fp,
                        "publicKey": pub_key,
                        "shortId": short_id
                    }
                }
            }]
        });

        let r = invoke(
            "runXray",
            Some(json!({ "xrayJson": client_cfg.to_string() })),
        );
        assert_eq!(r["success"], true, "runXray ({fp}) failed: {r}");

        // Tunnel a REAL inner TLS 1.3 HTTPS connection through SOCKS5 -> VLESS+REALITY+Vision -> Xray -> HTTPS origin!
        rt.block_on(async {
            use boring::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};

            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
            s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut g = [0u8; 2];
            s.read_exact(&mut g).await.unwrap();
            let p_be = https_origin_addr.port().to_be_bytes();
            s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, p_be[0], p_be[1]])
                .await
                .unwrap();
            let mut rep = [0u8; 10];
            s.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x00, "SOCKS5 connect failed for fp={fp}");

            let mut b = SslConnector::builder(SslMethod::tls()).unwrap();
            b.set_verify(SslVerifyMode::NONE);
            b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
            b.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
            let cfg = b.build().configure().unwrap();
            let mut inner_tls = tokio_boring::connect(cfg, "www.example.org", s)
                .await
                .unwrap_or_else(|e| {
                    std::thread::sleep(Duration::from_millis(100));
                    let xlog = std::fs::read_to_string(&xray_log_path).unwrap_or_default();
                    panic!("inner TLS 1.3 handshake over Vision ({fp}) failed: {e}\n--- xray.log ---\n{xlog}");
                });

            inner_tls
                .write_all(b"GET /vision HTTP/1.1\r\nHost: www.example.org\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            inner_tls.flush().await.unwrap();

            let mut resp = Vec::new();
            inner_tls.read_to_end(&mut resp).await.unwrap();
            assert!(
                resp.starts_with(b"HTTP/1.1 200 OK"),
                "unexpected header over Vision ({fp}): {:?}",
                &resp[..resp.len().min(64)]
            );
            let z_count = resp.iter().filter(|&&c| c == b'Z').count();
            assert_eq!(z_count, 131_072, "128 KiB Vision 0x02 splice payload mismatch for fp={fp}");
        });

        let _ = invoke("stopXray", None);
    }
}

/// Minimal local VLESS v0 TCP relay for deterministic autonomous E2E tests without external binaries.
async fn spawn_local_vless_relay() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits_clone = std::sync::Arc::clone(&hits);

    let handle = tokio::spawn(async move {
        while let Ok((mut inbound, _)) = listener.accept().await {
            let h = std::sync::Arc::clone(&hits_clone);
            tokio::spawn(async move {
                h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut ver = [0u8; 1];
                if inbound.read_exact(&mut ver).await.is_err() || ver[0] != 0x00 {
                    return;
                }
                let mut uuid_and_alen = [0u8; 17];
                if inbound.read_exact(&mut uuid_and_alen).await.is_err() {
                    return;
                }
                let addons_len = uuid_and_alen[16] as usize;
                if addons_len > 0 {
                    let mut addons = vec![0u8; addons_len];
                    if inbound.read_exact(&mut addons).await.is_err() {
                        return;
                    }
                }
                let mut cmd_buf = [0u8; 1];
                if inbound.read_exact(&mut cmd_buf).await.is_err() {
                    return;
                }
                let cmd = cmd_buf[0];
                if cmd == 0x02 || cmd == 0x03 {
                    // VLESS UDP / XUDP session over TCP (`0x03` Mux): reply `[0x00, 0x00]` and hold stream open!
                    let _ = inbound.write_all(&[0x00, 0x00]).await;
                    let mut sink = [0u8; 256];
                    while let Ok(n) = inbound.read(&mut sink).await {
                        if n == 0 {
                            break;
                        }
                    }
                    return;
                }
                if cmd != 0x01 {
                    return;
                }
                let mut port_atype = [0u8; 3];
                if inbound.read_exact(&mut port_atype).await.is_err() {
                    return;
                }
                let port = u16::from_be_bytes([port_atype[0], port_atype[1]]);
                let atype = port_atype[2];
                let target_host = match atype {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        if inbound.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    0x02 => {
                        let mut dlen = [0u8; 1];
                        if inbound.read_exact(&mut dlen).await.is_err() {
                            return;
                        }
                        let mut dom = vec![0u8; dlen[0] as usize];
                        if inbound.read_exact(&mut dom).await.is_err() {
                            return;
                        }
                        match String::from_utf8(dom) {
                            Ok(s) => s,
                            Err(_) => return,
                        }
                    }
                    0x03 => {
                        let mut ip6 = [0u8; 16];
                        if inbound.read_exact(&mut ip6).await.is_err() {
                            return;
                        }
                        std::net::Ipv6Addr::from(ip6).to_string()
                    }
                    _ => return,
                };

                let Ok(mut upstream) =
                    tokio::net::TcpStream::connect((target_host.as_str(), port)).await
                else {
                    return;
                };
                if inbound.write_all(&[0x00, 0x00]).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut upstream).await;
            });
        }
    });

    (addr, hits, handle)
}

fn build_in_memory_tls_acceptor() -> boring::ssl::SslAcceptor {
    use boring::asn1::Asn1Time;
    use boring::ec::{EcGroup, EcKey};
    use boring::hash::MessageDigest;
    use boring::nid::Nid;
    use boring::pkey::PKey;
    use boring::ssl::{SslAcceptor, SslMethod, SslVersion};
    use boring::x509::{X509Builder, X509NameBuilder};

    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec_key = EcKey::generate(&group).unwrap();
    let pkey = PKey::from_ec_key(ec_key).unwrap();

    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "localhost")
        .unwrap();
    let name = name.build();

    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    let not_before = Asn1Time::days_from_now(0).unwrap();
    let not_after = Asn1Time::days_from_now(2).unwrap();
    builder.set_not_before(&not_before).unwrap();
    builder.set_not_after(&not_after).unwrap();
    builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert = builder.build();

    let mut acc = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acc.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    acc.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    acc.set_certificate(&cert).unwrap();
    acc.set_private_key(&pkey).unwrap();
    acc.build()
}

#[test]
fn test_ffi_shed_conns_breaks_sleeping_proxy_stream_without_doubling_conns_closed() {
    let _serial = FFI_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = invoke("stopXray", None);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let (vless_addr, _vless_hits, _vless_task) = rt.block_on(spawn_local_vless_relay());

    // Origin server that replies "PONG" to "PING" and keeps the TCP connection open while idle.
    let (hold_addr, _hold_task) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut ping = [0u8; 4];
                    if sock.read_exact(&mut ping).await.is_ok() && &ping == b"PING" {
                        let _ = sock.write_all(b"PONG").await;
                        let _ = sock.flush().await;
                        let mut drain = [0u8; 64];
                        while let Ok(n) = sock.read(&mut drain).await {
                            if n == 0 {
                                break;
                            }
                        }
                    }
                });
            }
        });
        (addr, task)
    });

    let socks_port = invoke("getFreePorts", Some(json!({"count": 1})))["data"]["ports"][0]
        .as_u64()
        .unwrap() as u16;

    let cfg = json!({
        "inbounds": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": "127.0.0.1",
            "port": socks_port,
            "settings": { "auth": "noauth", "udp": true }
        }],
        "outbounds": [{
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": vless_addr.port(),
                    "users": [{
                        "id": "11111111-1111-1111-1111-111111111111",
                        "encryption": "none"
                    }]
                }]
            },
            "streamSettings": { "network": "tcp", "security": "none" }
        }]
    });

    let r_res = invoke("runXray", Some(json!({ "xrayJson": cfg.to_string() })));
    assert_eq!(r_res["success"], true, "runXray failed: {r_res}");

    // Open a client connection through SOCKS5 -> VLESS -> hold server and leave it sleeping.
    let mut client_sock = rt.block_on(async {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
            .await
            .unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await.unwrap();
        assert_eq!(g, [0x05, 0x00]);

        let p_be = hold_addr.port().to_be_bytes();
        s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, p_be[0], p_be[1]])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        s.write_all(b"PING").await.unwrap();
        let mut pong = [0u8; 4];
        s.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"PONG");
        s
    });

    // Inspection-only call (`idleMs: 0, keep: 0`) must report `open: 1` without closing anything.
    let inspect = invoke("shedConns", Some(json!({ "idleMs": 0, "keep": 0 })));
    assert_eq!(inspect["success"], true);
    assert_eq!(inspect["data"]["running"], true);
    assert_eq!(inspect["data"]["closed"], 0);
    assert_eq!(inspect["data"]["open"], 1);
    assert_eq!(inspect["data"]["connsClosed"], 0);

    // Wait 120ms so the sleeping proxy stream exceeds `idleMs: 50`, then shed it!
    std::thread::sleep(Duration::from_millis(120));
    let shed = invoke("shedConns", Some(json!({ "idleMs": 50, "keep": 0 })));
    assert_eq!(shed["success"], true, "shedConns failed: {shed}");
    assert_eq!(shed["data"]["running"], true);
    assert_eq!(shed["data"]["closed"], 1, "expected 1 shed flow: {shed}");
    assert_eq!(
        shed["data"]["open"], 0,
        "expected 0 remaining open flows: {shed}"
    );
    assert_eq!(
        shed["data"]["connsClosed"], 0,
        "connsClosed must NOT duplicate closed flows: {shed}"
    );
    assert_eq!(shed["data"]["orphansClosed"], 0);

    // Verify that the sleeping client TCP connection was genuinely severed promptly!
    rt.block_on(async {
        let mut buf = [0u8; 16];
        let read_res = tokio::time::timeout(Duration::from_millis(500), client_sock.read(&mut buf))
            .await
            .expect("shedConns must wake and sever the sleeping proxy stream promptly");
        match read_res {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!("expected EOF or reset after shedConns, got {n} bytes"),
        }
    });

    // Network-change handoff call (`idleMs: 0, keep: 0, orphans: true`) must succeed cleanly.
    let handoff = invoke(
        "shedConns",
        Some(json!({ "idleMs": 0, "keep": 0, "orphans": true })),
    );
    assert_eq!(handoff["success"], true);
    assert_eq!(handoff["data"]["running"], true);
    assert_eq!(handoff["data"]["open"], 0);

    let stop = invoke("stopXray", None);
    assert_eq!(stop["success"], true);
}

#[test]
fn test_ffi_health_snapshot_stays_ok_after_close_notify_and_five_seconds_quiet() {
    let _serial = FFI_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = invoke("stopXray", None);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let (vless_addr, _vless_hits, _vless_task) = rt.block_on(spawn_local_vless_relay());

    // Local TLS 1.3 HTTPS server that answers the request and waits for client's `close_notify`.
    let acceptor = build_in_memory_tls_acceptor();
    let (tls_origin_addr, _tls_task) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = tokio_boring::accept(&acc, tcp).await {
                        let mut req = [0u8; 1024];
                        if let Ok(n) = tls.read(&mut req).await
                            && n > 0
                        {
                            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
                            let _ = tls.write_all(resp).await;
                            let _ = tls.flush().await;
                            // Wait for client's final `close_notify` alert without sending more bytes!
                            let mut eof_buf = [0u8; 64];
                            let _ = tls.read(&mut eof_buf).await;
                        }
                    }
                });
            }
        });
        (addr, task)
    });

    // Silent blackhole TCP server (accepts TCP, reads request, never writes back) to also verify true write-stall!
    let (silent_addr, _silent_task) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut sink = [0u8; 512];
                    while let Ok(n) = tcp.read(&mut sink).await {
                        if n == 0 {
                            break;
                        }
                    }
                });
            }
        });
        (addr, task)
    });

    let socks_port = invoke("getFreePorts", Some(json!({"count": 1})))["data"]["ports"][0]
        .as_u64()
        .unwrap() as u16;

    let cfg = json!({
        "inbounds": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": "127.0.0.1",
            "port": socks_port,
            "settings": { "auth": "noauth", "udp": false },
            "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true }
        }],
        "outbounds": [{
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "127.0.0.1",
                    "port": vless_addr.port(),
                    "users": [{
                        "id": "22222222-2222-2222-2222-222222222222",
                        "encryption": "none"
                    }]
                }]
            },
            "streamSettings": { "network": "tcp", "security": "none" }
        }]
    });

    let r_res = invoke("runXray", Some(json!({ "xrayJson": cfg.to_string() })));
    assert_eq!(r_res["success"], true, "runXray failed: {r_res}");

    // Perform HTTPS request over VLESS, read 200 OK, then send final TLS `close_notify` write & close!
    rt.block_on(async {
        use boring::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};

        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
            .await
            .unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await.unwrap();
        let p_be = tls_origin_addr.port().to_be_bytes();
        s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, p_be[0], p_be[1]])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        let mut b = SslConnector::builder(SslMethod::tls()).unwrap();
        b.set_verify(SslVerifyMode::NONE);
        b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        b.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        let ssl_cfg = b.build().configure().unwrap();
        let mut tls = tokio_boring::connect(ssl_cfg, "localhost", s)
            .await
            .unwrap();

        tls.write_all(
            b"GET /health-check HTTP/1.1\r\nHost: localhost\r\nUser-Agent: sharcore-e2e/1.0\r\n\r\n",
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();

        // Read the exact HTTP response headers + 2-byte body ("OK").
        let mut acc = Vec::new();
        let mut chunk = [0u8; 256];
        while !acc.ends_with(b"\r\n\r\nOK") {
            let n = tls.read(&mut chunk).await.unwrap();
            assert!(n > 0);
            acc.extend_from_slice(&chunk[..n]);
        }

        // Graceful TLS shutdown writes final encrypted `close_notify` alert AFTER the last read!
        tls.shutdown().await.unwrap();
    });

    let snap_initial = invoke("healthSnapshot", None);
    assert_eq!(snap_initial["success"], true);
    let tag0 = &snap_initial["data"]["tags"][0];
    assert_eq!(tag0["tag"], "proxy");
    assert_eq!(tag0["ignored"], false);
    assert_eq!(tag0["verdict"], "ok", "initial health should be ok: {tag0}");
    assert_eq!(tag0["reason"], "reading");

    // Sleep 5.1s of complete silence (> default `writeStallMs = 4000ms`).
    std::thread::sleep(Duration::from_millis(5_100));

    let snap_after_quiet = invoke("healthSnapshot", None);
    assert_eq!(snap_after_quiet["success"], true);
    let tag_after = &snap_after_quiet["data"]["tags"][0];
    assert_eq!(
        tag_after["verdict"], "ok",
        "healthSnapshot MUST remain 'ok' (not false 'suspect') after close_notify + 5s quiet: {tag_after}"
    );
    assert_eq!(tag_after["reason"], "reading");
    assert_eq!(tag_after["issues"], 0);

    // Sanity check: an actually open flow that writes >= 64B and receives NO reply MUST become `suspect` (`no_reply`).
    let _stalled_client = rt.block_on(async {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
            .await
            .unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await.unwrap();
        let p_be = silent_addr.port().to_be_bytes();
        s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, p_be[0], p_be[1]])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        // Read the 2-byte VLESS response header or trigger write without application reply:
        s.write_all(&[b'Q'; 128]).await.unwrap();
        s.flush().await.unwrap();
        s
    });
    std::thread::sleep(Duration::from_millis(160));
    let snap_stalled = invoke("healthSnapshot", Some(json!({ "writeStallMs": 80 })));
    let tag_stalled = &snap_stalled["data"]["tags"][0];
    assert_eq!(
        tag_stalled["verdict"], "suspect",
        "genuinely stalled open flow must be detected as suspect: {tag_stalled}"
    );
    assert_eq!(tag_stalled["reason"], "no_reply");
    assert!(tag_stalled["issues"].as_u64().unwrap() >= 1);

    let _ = invoke("stopXray", None);
}

#[test]
fn test_ffi_concurrent_ping_stream_and_run_stop_xray_no_deadlock() {
    let _serial = FFI_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = invoke("stopXray", None);

    // Null pointer & FFI boundary safety check
    let null_ptr = unsafe { sc_engine_invoke(std::ptr::null()) };
    assert!(!null_ptr.is_null());
    let null_resp: Value =
        serde_json::from_str(unsafe { CStr::from_ptr(null_ptr) }.to_str().unwrap()).unwrap();
    unsafe { sc_engine_free_str(null_ptr) };
    unsafe { sc_engine_free_str(std::ptr::null_mut()) };
    assert_eq!(null_resp["success"], false);
    assert_eq!(null_resp["error"], "request is null");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // Two local VLESS relays (`exit-hop` chained over `front-hop` via `sockopt.dialerProxy`) + HTTP origin!
    let (front_addr, front_hits, _front_task) = rt.block_on(spawn_local_vless_relay());
    let (exit_addr, exit_hits, _exit_task) = rt.block_on(spawn_local_vless_relay());

    let obs_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let obs_hits_srv = std::sync::Arc::clone(&obs_hits);

    let (http_addr, _http_task) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let obs_c = std::sync::Arc::clone(&obs_hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req_line = String::from_utf8_lossy(&buf[..n]);
                    if req_line.contains("/obs") {
                        obs_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    if req_line.contains("/slow") {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    let _ = sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await;
                });
            }
        });
        (addr, task)
    });

    // Verify `sockopt.dialerProxy` chain + case-insensitive `"Outbounds"` key in `pingBatch`!
    let chained_probe_cfg = json!({
        "Outbounds": [
            {
                "tag": "exit-hop",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "127.0.0.1",
                        "port": exit_addr.port(),
                        "users": [{ "id": "33333333-3333-3333-3333-333333333333", "encryption": "none" }]
                    }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "none",
                    "sockopt": { "dialerProxy": "front-hop" }
                }
            },
            {
                "tag": "front-hop",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "127.0.0.1",
                        "port": front_addr.port(),
                        "users": [{ "id": "44444444-4444-4444-4444-444444444444", "encryption": "none" }]
                    }]
                },
                "streamSettings": { "network": "tcp", "security": "none" }
            }
        ]
    })
    .to_string();

    let fast_url = format!("http://127.0.0.1:{}/fast", http_addr.port());
    let slow_url = format!("http://127.0.0.1:{}/slow", http_addr.port());
    let obs_url = format!("http://127.0.0.1:{}/obs", http_addr.port());

    let pb_chain = invoke(
        "pingBatch",
        Some(json!({
            "configs": [{ "xrayJson": chained_probe_cfg, "outboundTag": "exit-hop" }],
            "timeout": 3,
            "url": fast_url,
        })),
    );
    assert_eq!(
        pb_chain["success"], true,
        "chained pingBatch failed: {pb_chain}"
    );
    assert_eq!(
        pb_chain["data"]["results"][0]["success"], true,
        "chained pingBatch item failed: {pb_chain}"
    );
    assert!(front_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    assert!(exit_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);

    // Concurrent stress test:
    // - Background threads continuously launch `pingStreamStart`, `pingStreamPoll`, `pingBatch`,
    //   `shedConns`, `runtimeStats`, and `healthSnapshot`.
    // - Main thread runs a series of 12 `runXray` (with `observatory`!) / `stopXray` cycles.
    // Must complete well within 15s without deadlocking Tokio workers on `core_mu`!
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let stop_workers = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

    let mut worker_threads = Vec::new();
    for worker_idx in 0..2 {
        let stop_flag = std::sync::Arc::clone(&stop_workers);
        let cfg_str = chained_probe_cfg.clone();
        let u_slow = slow_url.clone();
        let u_fast = fast_url.clone();
        worker_threads.push(std::thread::spawn(move || {
            let mut iter = 0usize;
            while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
                iter += 1;
                let items: Vec<Value> = (0..8)
                    .map(|g| {
                        json!({
                            "xrayJson": cfg_str,
                            "outboundTag": "exit-hop",
                            "group": (g / 2) + 1
                        })
                    })
                    .collect();
                let start = invoke(
                    "pingStreamStart",
                    Some(json!({
                        "configs": items,
                        "timeout": 3,
                        "url": if iter.is_multiple_of(2) { &u_slow } else { &u_fast },
                        "method": "HEAD",
                        "concurrency": 4
                    })),
                );
                if start["success"] == true
                    && let Some(id) = start["data"]["id"].as_str()
                {
                    let id = id.to_string();
                    for step in 0..40 {
                        if iter.is_multiple_of(5) && step == 1 {
                            let _ = invoke("pingStreamCancel", Some(json!({ "id": id })));
                            break;
                        }
                        let poll = invoke("pingStreamPoll", Some(json!({ "id": id })));
                        if poll["success"] != true || poll["data"]["finished"] == true {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                if worker_idx == 0 && iter.is_multiple_of(2) {
                    let _ = invoke(
                        "pingBatch",
                        Some(json!({
                            "configs": [{ "xrayJson": cfg_str, "outboundTag": "exit-hop" }],
                            "timeout": 3,
                            "url": u_fast,
                        })),
                    );
                } else {
                    let _ = invoke("runtimeStats", None);
                    let _ = invoke("healthSnapshot", None);
                    let _ = invoke("shedConns", Some(json!({ "idleMs": 0, "keep": 0 })));
                }
            }
        }));
    }

    let stress_runner = std::thread::spawn(move || {
        for i in 0..12 {
            let socks_port = invoke("getFreePorts", Some(json!({"count": 1})))["data"]["ports"][0]
                .as_u64()
                .unwrap() as u16;
            let managed_cfg = json!({
                "inbounds": [{
                    "tag": "socks-in",
                    "protocol": "socks",
                    "listen": "127.0.0.1",
                    "port": socks_port,
                    "settings": { "auth": "noauth", "udp": true }
                }],
                "outbounds": [{
                    "tag": "proxy-1",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "127.0.0.1",
                            "port": front_addr.port(),
                            "users": [{ "id": "55555555-5555-5555-5555-555555555555", "encryption": "none" }]
                        }]
                    },
                    "streamSettings": { "network": "tcp", "security": "none" }
                }],
                "observatory": {
                    "subjectSelector": ["proxy-"],
                    "probeUrl": obs_url,
                    "probeInterval": "80ms"
                },
                "routing": {
                    "balancers": [{
                        "tag": "auto",
                        "selector": ["proxy-"],
                        "strategy": { "type": "leastPing" }
                    }],
                    "rules": [{
                        "type": "field",
                        "network": "tcp,udp",
                        "balancerTag": "auto"
                    }]
                }
            });

            let r = invoke(
                "runXray",
                Some(json!({ "xrayJson": managed_cfg.to_string() })),
            );
            assert_eq!(r["success"], true, "cycle {i} runXray failed: {r}");

            if i == 0 {
                // Give `observatory` background task a brief moment to fire its initial probe!
                for _ in 0..20 {
                    if obs_hits.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            } else {
                std::thread::sleep(Duration::from_millis(15));
            }

            let s = invoke("stopXray", None);
            assert_eq!(s["success"], true, "cycle {i} stopXray failed: {s}");
        }

        assert!(
            obs_hits.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "observatory must execute background HTTP probes when runXray enters Tokio runtime"
        );
        let _ = done_tx.send(());
    });

    done_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("DEADLOCK detected during concurrent pingStreamStart + runXray/stopXray!");

    stop_workers.store(true, std::sync::atomic::Ordering::Relaxed);
    stress_runner.join().unwrap();
    for wt in worker_threads {
        wt.join().unwrap();
    }
    let _ = invoke("stopXray", None);
}

#[test]
fn test_ffi_health_wait_bell_dial_stalled_and_udp_shed() {
    let _serial = FFI_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = invoke("stopXray", None);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // A TCP listener that accepts connections and stalls the TLS handshake forever so `begin_dial` stays in flight!
    let (stalled_tls_addr, _stalled_tls_task) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut hold = [0u8; 256];
                    // Read ClientHello and hang without replying so `connect_tls` stays in flight!
                    let _ = sock.read(&mut hold).await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                });
            }
        });
        (addr, task)
    });

    // Local VLESS relay (supports TCP 0x01 + XUDP 0x02 over TCP — works inside Seatbelt sandboxes without UDP bind!).
    let (vless_udp_addr, _vless_udp_hits, _vless_udp_task) = rt.block_on(spawn_local_vless_relay());

    // Create a Darwin-framed `AF_UNIX` `SOCK_DGRAM` socketpair to drive the `tun` inbound (`xray.tun.fd`).
    let mut tun_fds = [-1_i32; 2];
    let sp_rc =
        unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, tun_fds.as_mut_ptr()) };
    assert_eq!(sp_rc, 0, "socketpair(AF_UNIX, SOCK_DGRAM) failed");
    struct FdPairGuard([i32; 2]);
    impl Drop for FdPairGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = libc::close(self.0[0]);
                let _ = libc::close(self.0[1]);
            }
        }
    }
    let tun_guard = FdPairGuard(tun_fds);

    let ports = invoke("getFreePorts", Some(json!({"count": 2})))["data"]["ports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u16)
        .collect::<Vec<_>>();
    let socks_port = ports[0];
    let closed_port = ports[1];

    let cfg = json!({
        "env": {
            "xray.tun.fd": tun_guard.0[0].to_string()
        },
        "inbounds": [
            {
                "tag": "socks-in",
                "protocol": "socks",
                "listen": "127.0.0.1",
                "port": socks_port,
                "settings": { "auth": "noauth", "udp": false }
            },
            {
                "tag": "tun-in",
                "protocol": "tun",
                "settings": { "mtu": 1500 }
            }
        ],
        "outbounds": [
            {
                "tag": "stalled-node",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "127.0.0.1",
                        "port": stalled_tls_addr.port(),
                        "users": [{ "id": "66666666-6666-6666-6666-666666666666", "encryption": "none" }]
                    }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": { "serverName": "localhost" }
                }
            },
            {
                "tag": "closed-node",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "127.0.0.1",
                        "port": closed_port,
                        "users": [{ "id": "77777777-7777-7777-7777-777777777777", "encryption": "none" }]
                    }]
                },
                "streamSettings": { "network": "tcp", "security": "none" }
            },
            {
                "tag": "xudp-node",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "127.0.0.1",
                        "port": vless_udp_addr.port(),
                        "users": [{ "id": "88888888-8888-8888-8888-888888888888", "encryption": "none" }]
                    }]
                },
                "streamSettings": { "network": "tcp", "security": "none" }
            }
        ],
        "routing": {
            "rules": [
                { "type": "field", "port": 9001, "outboundTag": "stalled-node" },
                { "type": "field", "port": 9002, "outboundTag": "closed-node" },
                { "type": "field", "network": "udp", "outboundTag": "xudp-node" }
            ]
        }
    });

    let r = invoke("runXray", Some(json!({ "xrayJson": cfg.to_string() })));
    assert_eq!(r["success"], true, "runXray failed: {r}");

    // 1) Trigger an in-flight dial to `stalled-node` (port 9001) and verify `dialsInFlight` + `dial_stalled`!
    let _stalled_req = rt.spawn(async move {
        if let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", socks_port)).await {
            let _ = s.write_all(&[0x05, 0x01, 0x00]).await;
            let mut g = [0u8; 2];
            let _ = s.read_exact(&mut g).await;
            let p_be = 9001_u16.to_be_bytes();
            let _ = s
                .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, p_be[0], p_be[1]])
                .await;
            let _ = s.write_all(b"hello").await;
            let mut hold = [0u8; 16];
            let _ = s.read(&mut hold).await;
        }
    });

    std::thread::sleep(Duration::from_millis(140));

    let rt_stats = invoke("runtimeStats", None);
    assert_eq!(rt_stats["success"], true);
    assert!(
        rt_stats["data"]["dialsInFlight"].as_i64().unwrap() >= 1,
        "expected dialsInFlight >= 1: {rt_stats}"
    );

    let snap_dial = invoke("healthSnapshot", Some(json!({ "dialStallMs": 60 })));
    let stalled_tag = snap_dial["data"]["tags"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["tag"] == "stalled-node")
        .expect("stalled-node tag");
    assert_eq!(stalled_tag["verdict"], "suspect", "got: {stalled_tag}");
    assert_eq!(stalled_tag["reason"], "dial_stalled", "got: {stalled_tag}");
    assert!(stalled_tag["dialsInFlight"].as_u64().unwrap() >= 1);
    assert!(
        stalled_tag["signals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "conn"),
        "signals must include 'conn': {stalled_tag}"
    );

    // 2) Verify `healthWait` wakes up IMMEDIATELY via `bell` when `closed-node` fails a dial!
    let base_seq = snap_dial["data"]["seq"].as_u64().unwrap();
    let waiter = std::thread::spawn(move || {
        let t0 = std::time::Instant::now();
        let w = invoke(
            "healthWait",
            Some(json!({ "seq": base_seq, "timeoutMs": 30_000, "dialStallMs": 60 })),
        );
        (t0.elapsed(), w)
    });

    std::thread::sleep(Duration::from_millis(50));
    // Trigger dial failure on `closed-node` (port 9002 -> closed localhost TCP port).
    rt.block_on(async {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
            .await
            .unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await.unwrap();
        let p_be = 9002_u16.to_be_bytes();
        s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, p_be[0], p_be[1]])
            .await
            .unwrap();
        let _ = s.write_all(b"hi").await;
        let mut rep = [0u8; 16];
        let _ = s.read(&mut rep).await;
    });

    let (wait_elapsed, wait_resp) = waiter.join().unwrap();
    assert_eq!(wait_resp["success"], true);
    assert!(
        wait_elapsed < Duration::from_millis(800),
        "healthWait must wake promptly on bell (took {wait_elapsed:?}, not 30s!)"
    );
    let closed_tag = wait_resp["data"]["tags"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["tag"] == "closed-node")
        .expect("closed-node tag");
    assert_eq!(closed_tag["verdict"], "suspect");
    assert_eq!(closed_tag["reason"], "dial_failed");

    // 3) Inject an IPv4 UDP packet into the `utun` inbound fd (`198.18.0.2:53000 -> 93.184.216.34:443`,
    // non-QUIC payload so it bypasses the 4-packet PQ QUIC assembler and immediately opens a UDP flow
    // over `xudp-node`) and verify `udpOpen` in `runtimeStats` + `udpClosed` in `shedConns`!
    {
        let payload = b"custom-app-udp-datagram";
        let ip_len = (20 + 8 + payload.len()) as u16;
        let mut framed = Vec::with_capacity(4 + ip_len as usize);
        framed.extend_from_slice(&2_u32.to_be_bytes()); // AF_INET = 2 on Darwin utun
        // Minimal valid IPv4 + UDP header (checksum 0 allowed for IPv4 UDP)
        let mut ip_hdr = [
            0x45,
            0x00,
            (ip_len >> 8) as u8,
            ip_len as u8,
            0x00,
            0x01,
            0x00,
            0x00,
            64,
            17, // UDP
            0x00,
            0x00,
            198,
            18,
            0,
            2,
            93,
            184,
            216,
            34,
        ];
        let mut sum: u32 = 0;
        for &chunk in ip_hdr.as_chunks::<2>().0 {
            sum += u16::from_be_bytes(chunk) as u32;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let csum = !(sum as u16);
        ip_hdr[10] = (csum >> 8) as u8;
        ip_hdr[11] = csum as u8;
        framed.extend_from_slice(&ip_hdr);

        let udp_len = (8 + payload.len()) as u16;
        framed.extend_from_slice(&53000_u16.to_be_bytes());
        framed.extend_from_slice(&9999_u16.to_be_bytes());
        framed.extend_from_slice(&udp_len.to_be_bytes());
        framed.extend_from_slice(&0_u16.to_be_bytes());
        framed.extend_from_slice(payload);

        let written = unsafe {
            libc::send(
                tun_guard.0[1],
                framed.as_ptr().cast::<libc::c_void>(),
                framed.len(),
                0,
            )
        };
        assert_eq!(written, framed.len() as isize);
    }

    // Wait briefly for `utun` event loop to register the UDP flow over `xudp-node`.
    for _ in 0..20 {
        let st = invoke("runtimeStats", None);
        if st["data"]["udpOpen"].as_u64().unwrap_or(0) >= 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    std::thread::sleep(Duration::from_millis(80));
    let udp_shed = invoke("shedConns", Some(json!({ "idleMs": 40, "keep": 0 })));
    assert_eq!(udp_shed["success"], true);
    assert!(
        udp_shed["data"]["udpClosed"].as_u64().unwrap() >= 1,
        "expected udpClosed >= 1: {udp_shed}"
    );

    let _ = invoke("stopXray", None);
    // Original `tun_guard.0[0]` must still be open (`dupfd` ownership contract)!
    let flags_after_stop = unsafe { libc::fcntl(tun_guard.0[0], libc::F_GETFD) };
    assert!(
        flags_after_stop >= 0,
        "caller's original xray.tun.fd must remain open after stopXray"
    );
}

#[test]
fn test_ffi_dns_outbound_uses_router_dns_and_ping_stream_caps_active_bundles_and_health_seq() {
    let _serial = FFI_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = invoke("stopXray", None);

    // 1. Verify failed `runXray` (inbound bind collision) does NOT advance `healthWait` sequence!
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let hw_before = invoke("healthWait", Some(json!({ "after": 999_999_999u64, "timeoutMs": 10 })));
    let seq_before = hw_before["data"]["seq"].as_u64().unwrap();

    let bad_run = invoke(
        "runXray",
        Some(json!({
            "xrayJson": json!({
                "inbounds": [{
                    "tag": "socks-collide",
                    "protocol": "socks",
                    "listen": "127.0.0.1",
                    "port": occupied_port
                }],
                "outbounds": [{ "tag": "proxy", "protocol": "freedom", "settings": {} }]
            }).to_string()
        })),
    );
    assert_eq!(bad_run["success"], false, "expected bind collision failure: {bad_run}");
    let hw_after = invoke("healthWait", Some(json!({ "after": 999_999_999u64, "timeoutMs": 10 })));
    let seq_after = hw_after["data"]["seq"].as_u64().unwrap();
    assert_eq!(
        seq_after, seq_before,
        "failed start_managed_instance must NOT advance health sequence before inbound bind"
    );
    drop(occupied);

    // 2. Verify `DnsOutbound` (`protocol: "dns"`) inside `runXray` uses `RouterDnsResolver` (`dns.hosts` + SafeSearch NODATA on TYPE 65)!
    let socks_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socks_port = socks_probe.local_addr().unwrap().port();
    drop(socks_probe);

    let dns_cfg = json!({
        "dns": {
            "hosts": {
                "override.internal.example": "203.0.113.99"
            }
        },
        "inbounds": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": "127.0.0.1",
            "port": socks_port,
            "settings": { "udp": true }
        }],
        "routing": {
            "rules": [{
                "type": "field",
                "port": 53,
                "outboundTag": "dns-out"
            }]
        },
        "outbounds": [
            { "tag": "proxy", "protocol": "freedom", "settings": {} },
            { "tag": "dns-out", "protocol": "dns", "settings": { "nonIPQuery": "skip" } }
        ]
    });
    let run_ok = invoke(
        "runXray",
        Some(json!({ "xrayJson": dns_cfg.to_string() })),
    );
    assert_eq!(run_ok["success"], true, "runXray failed: {run_ok}");

    // Connect TCP:53 through SOCKS5 -> routed to `dns-out` -> must resolve `override.internal.example` to `203.0.113.99`!
    {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).unwrap();
        assert_eq!(g, [0x05, 0x00]);
        // CONNECT 8.8.8.8:53
        s.write_all(&[0x05, 0x01, 0x00, 0x01, 8, 8, 8, 8, 0, 53])
            .unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], 0x00);

        let q = sc_router::dns::build_dns_query("override.internal.example", 1);
        let mut framed = Vec::with_capacity(2 + q.len());
        framed.extend_from_slice(&(q.len() as u16).to_be_bytes());
        framed.extend_from_slice(&q);
        s.write_all(&framed).unwrap();

        let mut rlen_b = [0u8; 2];
        s.read_exact(&mut rlen_b).unwrap();
        let rlen = u16::from_be_bytes(rlen_b) as usize;
        let mut rbody = vec![0u8; rlen];
        s.read_exact(&mut rbody).unwrap();
        assert!(
            rbody.ends_with(&[203, 0, 113, 99]),
            "DnsOutbound TCP:53 must use RouterDnsResolver dns.hosts override, got {rbody:02x?}"
        );

        // Also send TYPE 65 (HTTPS) on `override.internal.example` -> must return NODATA (`ANCOUNT = 0`)!
        let mut q65 = q.clone();
        let qlen = q65.len();
        q65[qlen - 4] = 0;
        q65[qlen - 3] = 65;
        let mut f65 = Vec::with_capacity(2 + q65.len());
        f65.extend_from_slice(&(q65.len() as u16).to_be_bytes());
        f65.extend_from_slice(&q65);
        s.write_all(&f65).unwrap();
        s.read_exact(&mut rlen_b).unwrap();
        let mut r65 = vec![0u8; u16::from_be_bytes(rlen_b) as usize];
        s.read_exact(&mut r65).unwrap();
        assert_eq!(r65[3] & 0x0f, 0);
        assert_eq!(u16::from_be_bytes([r65[6], r65[7]]), 0);
    }
    let _ = invoke("stopXray", None);

    // 3. Verify `pingStreamStart` with 10 configs and `concurrency: 2` shuts down each bundle
    //    immediately upon completion so `peak_probe_bundles_for_test() <= 2` and ends at `0`!
    let http_srv = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = http_srv.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in http_srv.incoming().take(10).flatten() {
            std::thread::spawn(move || {
                use std::io::{Read, Write};
                let mut s = stream;
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                std::thread::sleep(Duration::from_millis(25));
                let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
            });
        }
    });

    sharcore::probes::reset_peak_probe_bundles_for_test();
    let single_cfg = json!({
        "outbounds": [{ "tag": "proxy", "protocol": "freedom", "settings": {} }]
    })
    .to_string();
    let items: Vec<_> = (0..10)
        .map(|_| json!({ "xrayJson": single_cfg, "outboundTag": "proxy", "group": 0 }))
        .collect();
    let ps = invoke(
        "pingStreamStart",
        Some(json!({
            "configs": items,
            "timeout": 3,
            "url": format!("http://127.0.0.1:{http_port}/generate_204"),
            "method": "HEAD",
            "concurrency": 2
        })),
    );
    assert_eq!(ps["success"], true);
    let pid = ps["data"]["id"].as_str().unwrap().to_string();
    for _ in 0..60 {
        let poll = invoke("pingStreamPoll", Some(json!({ "id": pid })));
        if poll["data"]["finished"] == true {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(
        sharcore::probes::active_probe_bundles_count(),
        0,
        "all ProbeOutboundBundles must be shut down upon completion"
    );
    let peak = sharcore::probes::peak_probe_bundles_for_test();
    assert!(
        peak <= 2,
        "pingStreamStart with concurrency=2 must never hold >2 live ProbeOutboundBundles (got peak={peak})"
    );
}

#[test]
fn test_ffi_round2_uppercase_nested_filter_safesearch_dialer_proxy_and_catchall_ping() {
    let _serial = FFI_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = invoke("stopXray", None);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // Local HTTP origin server answering `200 OK`
    let (origin_addr, _srv_guard) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nround2-ok")
                        .await;
                });
            }
        });
        (addr, handle)
    });

    let socks_port = invoke("getFreePorts", Some(json!({"count": 1})))["data"]["ports"][0]
        .as_u64()
        .unwrap() as u16;
    let asset_dir = resources_dir().to_string_lossy().to_string();

    // Full config using provider-preserved uppercase nested keys (`Rules`, `Hosts`, `Servers`,
    // `StreamSettings`, `Sockopt`, `DialerProxy`, `ruletag`, `domainmatcher`, `Selector: [""]`)!
    let cfg = json!({
        "Env": {
            "xray.location.asset": asset_dir
        },
        "Inbounds": [{
            "Tag": "socks-in",
            "Protocol": "socks",
            "Listen": "127.0.0.1",
            "Port": socks_port,
            "Settings": { "Auth": "noauth", "Udp": true },
            "Sniffing": { "Enabled": true, "DestOverride": "http,tls,quic", "RouteOnly": true }
        }],
        "DNS": {
            "Hosts": {
                "ext:filter.dat:safesearch-google": "forcesafesearch.google.com",
                "forcesafesearch.google.com": "216.239.38.120"
            },
            "Servers": ["localhost"]
        },
        "Outbounds": [
            {
                "Tag": "chained-proxy",
                "Protocol": "freedom",
                "Settings": {},
                "StreamSettings": {
                    "Sockopt": { "DialerProxy": "detour-hop" }
                }
            },
            {
                "Tag": "detour-hop",
                "Protocol": "freedom",
                "Settings": {
                    "Redirect": format!("127.0.0.1:{}", origin_addr.port())
                }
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
                    "ruletag": "content-filter",
                    "domainmatcher": "mph",
                    "Domain": ["ext:filter.dat:cat-alpha", "full:blocked-round2-ffi.example"],
                    "OutboundTag": "filter-block"
                },
                {
                    "Type": "field",
                    "Port": 53,
                    "OutboundTag": "dns-out"
                },
                {
                    "Type": "field",
                    "Domain": "allowed.round2.example",
                    "OutboundTag": "chained-proxy"
                }
            ],
            "Balancers": [
                {
                    "Tag": "all-bal",
                    "Selector": [""]
                }
            ]
        }
    });

    let t_res = invoke("testXray", Some(json!({ "xrayJson": cfg.to_string() })));
    assert_eq!(t_res["success"], true, "testXray failed: {t_res}");

    let r_res = invoke("runXray", Some(json!({ "xrayJson": cfg.to_string() })));
    assert_eq!(r_res["success"], true, "runXray failed: {r_res}");

    rt.block_on(async {
        // 1. Verify Content-filter (`routing.Rules` + `ruletag` + `domainmatcher`) blocks adult domain!
        let mut sb = tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
            .await
            .unwrap();
        sb.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        sb.read_exact(&mut g).await.unwrap();
        sb.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        sb.read_exact(&mut rep).await.unwrap();
        sb.write_all(
            b"GET / HTTP/1.1\r\nHost: blocked-round2-ffi.example\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut bresp = Vec::new();
        sb.read_to_end(&mut bresp).await.unwrap();
        assert!(
            String::from_utf8_lossy(&bresp).contains("403 Forbidden"),
            "expected HTTP 403 from filter-block, got {:?}",
            String::from_utf8_lossy(&bresp)
        );

        // 2. Verify SafeSearch (`DNS.Hosts`) resolves `www.google.com` -> `216.239.38.120` via TCP:53 `dns-out`!
        let mut sd = tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
            .await
            .unwrap();
        sd.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        sd.read_exact(&mut g).await.unwrap();
        sd.write_all(&[0x05, 0x01, 0x00, 0x01, 8, 8, 8, 8, 0, 53])
            .await
            .unwrap();
        sd.read_exact(&mut rep).await.unwrap();
        let q = sc_router::dns::build_dns_query("www.google.com", 1);
        sd.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
        sd.write_all(&q).await.unwrap();
        let mut rlen_b = [0u8; 2];
        sd.read_exact(&mut rlen_b).await.unwrap();
        let mut rbody = vec![0u8; u16::from_be_bytes(rlen_b) as usize];
        sd.read_exact(&mut rbody).await.unwrap();
        assert!(
            rbody.ends_with(&[216, 239, 38, 120]),
            "SafeSearch CNAME must resolve www.google.com to 216.239.38.120, got {rbody:02x?}"
        );

        // 3. Verify `StreamSettings.Sockopt.DialerProxy: "detour-hop"` REALLY routes traffic through `detour-hop`!
        let mut sa = tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
            .await
            .unwrap();
        sa.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        sa.read_exact(&mut g).await.unwrap();
        // Dial dummy IP 198.18.0.99:80 (which would fail without `DialerProxy` -> `detour-hop` redirect!)
        sa.write_all(&[0x05, 0x01, 0x00, 0x01, 198, 18, 0, 99, 0, 80])
            .await
            .unwrap();
        sa.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        sa.write_all(
            b"GET / HTTP/1.1\r\nHost: allowed.round2.example\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut aresp = Vec::new();
        sa.read_to_end(&mut aresp).await.unwrap();
        let aresp_s = String::from_utf8_lossy(&aresp);
        assert!(
            aresp_s.contains("200 OK") && aresp_s.contains("round2-ok"),
            "DialerProxy detour must deliver traffic to origin, got: {aresp_s}"
        );
    });

    let blocked_stats = invoke("queryBlocked", None);
    assert_eq!(blocked_stats["success"], true);
    let hb_entry = blocked_stats["data"]["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["tag"] == "filter-block")
        .expect("filter-block entry present");
    assert_eq!(hb_entry["count"], 1);

    let traffic_stats = invoke("queryStats", None);
    let detour_entry = traffic_stats["data"]["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["tag"] == "detour-hop")
        .expect("detour-hop traffic entry present");
    assert!(
        detour_entry["uplink"].as_u64().unwrap_or(0) > 0
            && detour_entry["downlink"].as_u64().unwrap_or(0) > 0,
        "detour-hop must record uplink & downlink bytes via DialerProxy: {detour_entry}"
    );

    let _ = invoke("stopXray", None);

    // 4. Verify `pingBatch` in `probes.rs` canonicalizes nested uppercase keys AND skips `filter-block`
    //    when resolving `DialerProxy` pointing to a balancer with `"Selector": "hop-"`!
    let probe_cfg = json!({
        "Outbounds": [
            {
                "Tag": "primary",
                "Protocol": "freedom",
                "StreamSettings": {
                    "Sockopt": { "DialerProxy": "hop-bal" }
                }
            },
            {
                "Tag": "filter-block",
                "Protocol": "blackhole"
            },
            {
                "Tag": "hop-1",
                "Protocol": "freedom",
                "Settings": {
                    "Redirect": format!("127.0.0.1:{}", origin_addr.port())
                }
            }
        ],
        "Routing": {
            "Balancers": [
                {
                    "Tag": "hop-bal",
                    "Selector": "hop-"
                }
            ]
        }
    });
    let pb = invoke(
        "pingBatch",
        Some(json!({
            "configs": [{ "xrayJson": probe_cfg.to_string(), "outboundTag": "primary" }],
            "timeout": 3,
            "url": format!("http://127.0.0.1:{}/", origin_addr.port())
        })),
    );
    assert_eq!(pb["success"], true, "pingBatch response: {pb}");
    assert_eq!(
        pb["data"]["results"][0]["success"], true,
        "pingBatch item must succeed via uppercase StreamSettings.Sockopt.DialerProxy + StringList Selector: {pb}"
    );
}

#[test]
fn test_ffi_android_v3_methods_protector_dns_traffic_reset_and_balancer() {
    let _serial = FFI_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = invoke("stopXray", None);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let method_seen = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let method_seen_srv = method_seen.clone();
    let (origin_addr, _srv_guard) = rt.block_on(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let m_ref = method_seen_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    if let Ok(n) = sock.read(&mut buf).await
                        && n > 0
                    {
                        let first_line = String::from_utf8_lossy(&buf[..n])
                            .lines()
                            .next()
                            .unwrap_or("")
                            .to_string();
                        if let Some(verb) = first_line.split_whitespace().next() {
                            *m_ref.lock().unwrap() = verb.to_string();
                        }
                    }
                    let body = b"android-v3-payload-body";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                });
            }
        });
        (addr, handle)
    });

    // 1. Test C ABI `sc_engine_register_protector`, `sc_engine_set_dns`, `sc_engine_reset_dns`
    static PROTECT_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    unsafe extern "C" fn test_c_protector(fd: libc::c_int, ctx: *mut libc::c_void) -> bool {
        assert!(fd >= 0);
        assert_eq!(ctx as usize, 0xCAFE);
        PROTECT_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        true
    }
    PROTECT_COUNT.store(0, std::sync::atomic::Ordering::Relaxed);
    unsafe {
        sharcore::sc_engine_register_protector(Some(test_c_protector), 0xCAFE as *mut libc::c_void);
        let c_dns = CString::new("1.1.1.1:53,8.8.8.8:53").unwrap();
        sharcore::sc_engine_set_dns(c_dns.as_ptr());
    }
    assert_eq!(sc_types::bootstrap_dns_servers().len(), 2);
    sc_types::protect_socket_fd(7).unwrap();
    assert_eq!(PROTECT_COUNT.load(std::sync::atomic::Ordering::Relaxed), 1);
    sharcore::sc_engine_reset_dns();
    assert!(sc_types::bootstrap_dns_servers().is_empty());
    unsafe {
        sharcore::sc_engine_register_protector(None, std::ptr::null_mut());
    }

    // 2. Test `trafficStats(reset=false / true)` & `balancerStatus` on a running instance
    let socks_port = invoke("getFreePorts", Some(json!({"count": 1})))["data"]["ports"][0]
        .as_u64()
        .unwrap() as u16;
    let cfg = json!({
        "inbounds": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": "127.0.0.1",
            "port": socks_port,
            "settings": { "auth": "noauth", "udp": false },
            "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true }
        }],
        "outbounds": [
            { "tag": "edge-1", "protocol": "freedom", "settings": {} },
            { "tag": "direct", "protocol": "freedom", "settings": {} }
        ],
        "observatory": {
            "subjectSelector": ["edge-"],
            "probeUrl": format!("http://127.0.0.1:{}/obs", origin_addr.port()),
            "probeInterval": "10s"
        },
        "routing": {
            "balancers": [{
                "tag": "auto-bal",
                "selector": ["edge-"],
                "fallbackTag": "edge-1",
                "strategy": { "type": "leastPing" }
            }],
            "rules": [{
                "type": "field",
                "inboundTag": ["socks-in"],
                "balancerTag": "auto-bal"
            }]
        }
    });
    assert_eq!(
        invoke("runXray", Some(json!({ "xrayJson": cfg.to_string() })))["success"],
        true
    );

    let send_one_http = || {
        rt.block_on(async {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
                .await
                .unwrap();
            s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut g = [0u8; 2];
            s.read_exact(&mut g).await.unwrap();
            let ip = match origin_addr.ip() {
                std::net::IpAddr::V4(v4) => v4.octets(),
                _ => unreachable!(),
            };
            let p = origin_addr.port().to_be_bytes();
            s.write_all(&[0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], p[0], p[1]])
                .await
                .unwrap();
            let mut rep = [0u8; 10];
            s.read_exact(&mut rep).await.unwrap();
            s.write_all(b"GET /stats HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            assert!(String::from_utf8_lossy(&out).contains("android-v3-payload-body"));
        });
    };

    send_one_http();

    // `trafficStats(reset=true)` returns positive delta, then immediate `trafficStats(reset=false)` is 0!
    let ts1 = invoke("trafficStats", Some(json!({ "reset": true })));
    assert_eq!(ts1["success"], true);
    assert_eq!(ts1["data"]["running"], true);
    let edge_ts1 = &ts1["data"]["outbounds"]["edge-1"];
    let up1 = edge_ts1["up"].as_u64().unwrap();
    let down1 = edge_ts1["down"].as_u64().unwrap();
    assert!(up1 > 0 && down1 > 0, "expected positive traffic delta: {edge_ts1}");

    let ts2 = invoke("trafficStats", Some(json!({ "reset": false })));
    let edge_ts2 = &ts2["data"]["outbounds"]["edge-1"];
    assert_eq!(edge_ts2["up"], 0);
    assert_eq!(edge_ts2["down"], 0);

    // Cumulative `queryStats` remains unaffected by `trafficStats(reset=true)`!
    let qs = invoke("queryStats", None);
    let edge_qs = qs["data"]["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["tag"] == "edge-1")
        .unwrap();
    assert_eq!(edge_qs["uplink"], up1);
    assert_eq!(edge_qs["downlink"], down1);

    // `balancerStatus` returns `auto-bal` with `targets: ["edge-1"]`!
    let bs = invoke("balancerStatus", Some(json!({ "tags": ["auto-bal"] })));
    assert_eq!(bs["success"], true, "balancerStatus failed: {bs}");
    let bals = bs["data"]["balancers"].as_array().unwrap();
    assert_eq!(bals.len(), 1);
    assert_eq!(bals[0]["tag"], "auto-bal");
    assert_eq!(bals[0]["targets"][0], "edge-1");

    let _ = invoke("stopXray", None);

    // 3. Test `pingBatch` with `method: "GET"` and `pingBatchStart` / `pingBatchPoll`
    let probe_item = json!({
        "outbounds": [{ "tag": "proxy", "protocol": "freedom", "settings": {} }]
    });
    let pb_get = invoke(
        "pingBatch",
        Some(json!({
            "configs": [{ "xrayJson": probe_item.to_string(), "outboundTag": "proxy" }],
            "timeout": 3,
            "method": "GET",
            "url": format!("http://127.0.0.1:{}/probe", origin_addr.port())
        })),
    );
    assert_eq!(pb_get["success"], true, "pingBatch GET failed: {pb_get}");
    assert_eq!(pb_get["data"]["results"][0]["success"], true);
    assert_eq!(*method_seen.lock().unwrap(), "GET");

    let job_id = "android-batch-test-01";
    let start_res = invoke(
        "pingBatchStart",
        Some(json!({
            "id": job_id,
            "configs": [{ "xrayJson": probe_item.to_string(), "outboundTag": "proxy" }],
            "timeout": 3,
            "method": "GET",
            "url": format!("http://127.0.0.1:{}/stream", origin_addr.port())
        })),
    );
    assert_eq!(start_res["success"], true, "pingBatchStart failed: {start_res}");
    let mut finished = false;
    for _ in 0..40 {
        let poll = invoke("pingBatchPoll", Some(json!({ "id": job_id })));
        assert_eq!(poll["success"], true);
        if poll["data"]["finished"] == true {
            assert_eq!(poll["data"]["results"][0]["done"], true);
            assert_eq!(poll["data"]["results"][0]["success"], true);
            finished = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(finished, "pingBatchPoll did not finish in time");
}

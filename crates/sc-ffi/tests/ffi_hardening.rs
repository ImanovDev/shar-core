use std::borrow::Cow;
use std::ffi::{CStr, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::raw::c_char;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use prost::Message;
use sc_router::geodata::{
    Attribute, AttributeTypedValue, Cidr, Domain, DomainType, GeoIp, GeoIpList, GeoSite,
    GeoSiteList,
};
use sc_types::config::{canonical_xray_key, canonicalize_xray_json_keys, parse_engine_config, strip_json_comments};
use sc_types::{DnsResolver, SystemDnsResolver, drop_value_iterative};
use serde_json::{Value, json};
use sharcore::{
    LimitedWriter, MAX_DNS_ENDPOINT_BYTES, MAX_INVOKE_JSON_BYTES, dispatch_json,
    sc_engine_free_str, sc_engine_invoke, sc_engine_register_protector, sc_engine_reset_dns,
    sc_engine_set_dns,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static HARDENING_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn invoke_raw_cstr(ptr: *const c_char) -> Value {
    let raw_ptr = unsafe { sc_engine_invoke(ptr) };
    assert!(!raw_ptr.is_null(), "sc_engine_invoke returned null");
    let resp_str = unsafe { CStr::from_ptr(raw_ptr) }
        .to_str()
        .expect("response must be valid utf-8")
        .to_string();
    unsafe { sc_engine_free_str(raw_ptr) };
    serde_json::from_str(&resp_str).expect("response must be valid json")
}

fn invoke(method: &str, payload: Option<Value>) -> Value {
    let mut req = json!({
        "apiVersion": 3,
        "method": method,
    });
    if let Some(p) = payload {
        req["payload"] = p;
    }
    let c_req = CString::new(req.to_string()).expect("valid cstr");
    invoke_raw_cstr(c_req.as_ptr())
}

fn build_deep_json_array(depth: usize) -> String {
    let mut s = String::with_capacity(depth * 2 + 1);
    for _ in 0..depth {
        s.push('[');
    }
    s.push('0');
    for _ in 0..depth {
        s.push(']');
    }
    s
}

fn build_deep_json_object(depth: usize) -> String {
    let mut s = String::with_capacity(depth * 6 + 1);
    for _ in 0..depth {
        s.push_str(r#"{"A":"#);
    }
    s.push('1');
    for _ in 0..depth {
        s.push('}');
    }
    s
}

fn build_deep_value_tree(depth: usize) -> Value {
    let mut v = Value::Number(1.into());
    for i in 0..depth {
        if i % 2 == 0 {
            v = Value::Array(vec![v]);
        } else {
            let mut m = serde_json::Map::new();
            m.insert("SERVERNAME".to_string(), v);
            v = Value::Object(m);
        }
    }
    v
}

#[test]
fn test_mobile_128kib_stack_safety_deep_json_5000_levels() {
    let _guard = HARDENING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = invoke("stopXray", None);

    let handle = std::thread::Builder::new()
        .name("mobile-128k-stack".into())
        .stack_size(128 * 1024)
        .spawn(|| {
            let deep_arr = build_deep_json_array(5_000);
            let deep_obj = build_deep_json_object(5_000);

            // 1. 5,000-deep array & object through `testXray` via `sc_engine_invoke`
            let test_arr = invoke("testXray", Some(json!({ "xrayJson": deep_arr })));
            assert_eq!(test_arr["success"], false);
            assert!(
                !test_arr["error"].as_str().unwrap_or("").is_empty(),
                "expected clean error for deep array testXray: {test_arr}"
            );

            let test_obj = invoke("testXray", Some(json!({ "xrayJson": deep_obj })));
            assert_eq!(test_obj["success"], false);
            assert!(
                !test_obj["error"].as_str().unwrap_or("").is_empty(),
                "expected clean error for deep object testXray: {test_obj}"
            );

            // 2. 5,000-deep array & object inside an invalid method's `payload` via `sc_engine_invoke`
            let raw_arr_req = format!(
                r#"{{"apiVersion":3,"method":"unknownDeepMethod","payload":{deep_arr}}}"#
            );
            let c_arr = CString::new(raw_arr_req).unwrap();
            let resp_arr = invoke_raw_cstr(c_arr.as_ptr());
            assert_eq!(resp_arr["success"], false);

            let raw_obj_req = format!(
                r#"{{"apiVersion":3,"method":"unknownDeepMethod","payload":{deep_obj}}}"#
            );
            let c_obj = CString::new(raw_obj_req).unwrap();
            let resp_obj = invoke_raw_cstr(c_obj.as_ptr());
            assert_eq!(resp_obj["success"], false);

            // 2b. Valid-looking config with 5,000-deep `stats` Value subtree + duplicate-key envelope
            let deep_cfg = format!(
                r#"{{"stats":{deep_arr},"outbounds":[{{"protocol":"freedom"}}]}}"#
            );
            let test_deep_cfg = invoke("testXray", Some(json!({ "xrayJson": deep_cfg })));
            assert_eq!(test_deep_cfg["success"], false);

            let dup_key_req = format!(
                r#"{{"apiVersion":3,"method":"xrayVersion","a":{deep_arr},"a":1}}"#
            );
            let c_dup = CString::new(dup_key_req).unwrap();
            let resp_dup = invoke_raw_cstr(c_dup.as_ptr());
            assert_eq!(resp_dup["success"], false);

            // 3. Direct 5,000-deep Value tree canonicalization + iterative drop on 128 KiB stack
            let mut val = build_deep_value_tree(5_000);
            canonicalize_xray_json_keys(&mut val);
            // Verify outermost object key was canonicalized from "SERVERNAME" -> "serverName"
            assert!(
                val.as_object()
                    .and_then(|m| m.get("serverName"))
                    .is_some(),
                "expected SERVERNAME canonicalized to serverName"
            );
            drop_value_iterative(val);
        })
        .expect("spawn 128 KiB thread");

    handle
        .join()
        .expect("128 KiB stack thread completed without overflow");
}

#[test]
fn test_bounded_ffi_c_strings_do_not_scan_past_limit() {
    let _guard = HARDENING_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // Allocate a guard-page-backed buffer so reading even 1 byte past MAX_INVOKE_JSON_BYTES + 1
    // triggers a hardware fault (proving `strnlen` stops at MAX_INVOKE_JSON_BYTES + 1).
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    assert!(page_size > 0);
    let total_len = MAX_INVOKE_JSON_BYTES + page_size * 2;
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            total_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED, "mmap failed");

    let guard_page = unsafe { (base as *mut u8).add(MAX_INVOKE_JSON_BYTES + page_size) };
    let prot_rc = unsafe { libc::mprotect(guard_page as *mut libc::c_void, page_size, libc::PROT_NONE) };
    assert_eq!(prot_rc, 0, "mprotect PROT_NONE failed");

    // Place start so that `start + MAX_INVOKE_JSON_BYTES + 1 == guard_page`.
    let start = unsafe { guard_page.sub(MAX_INVOKE_JSON_BYTES + 1) };
    unsafe {
        std::ptr::write_bytes(start, b'x', MAX_INVOKE_JSON_BYTES + 1);
    }

    let resp = invoke_raw_cstr(start as *const c_char);
    assert_eq!(resp["success"], false);
    assert_eq!(
        resp["error"],
        "invoke request exceeds the 16 MiB size limit"
    );

    // Also test `sc_engine_set_dns` bounded at MAX_DNS_ENDPOINT_BYTES + 1 against the guard page!
    sc_types::set_bootstrap_dns(Some("9.9.9.9:53"));
    let dns_start = unsafe { guard_page.sub(MAX_DNS_ENDPOINT_BYTES + 1) };
    unsafe {
        std::ptr::write_bytes(dns_start, b'1', MAX_DNS_ENDPOINT_BYTES + 1);
        sc_engine_set_dns(dns_start as *const c_char);
    }
    assert_eq!(
        sc_types::bootstrap_dns_servers(),
        vec!["9.9.9.9:53".parse().unwrap()],
        "oversized endpoint must be ignored without corrupting bootstrap DNS"
    );
    sc_types::reset_bootstrap_dns();

    unsafe {
        libc::munmap(base, total_len);
    }
}

#[test]
fn test_limited_writer_aborts_streaming_serialization_at_cap() {
    // 1. Small cap aborts immediately
    let mut small = LimitedWriter::new(32);
    let payload = json!({ "data": "a".repeat(256) });
    let err = serde_json::to_writer(&mut small, &payload);
    assert!(err.is_err());
    assert!(small.exceeded());
    assert!(small.into_bytes().len() <= 32);

    // 2. Full 16 MiB cap aborts at 16 MiB + 1 bytes
    let mut writer = LimitedWriter::new(MAX_INVOKE_JSON_BYTES);
    let big_chunks: Vec<String> = (0..18).map(|_| "z".repeat(1024 * 1024)).collect();
    let res = serde_json::to_writer(&mut writer, &big_chunks);
    assert!(res.is_err(), "expected serialization over 16 MiB to fail");
    assert!(writer.exceeded());
    assert!(writer.into_bytes().len() <= MAX_INVOKE_JSON_BYTES);
}

#[test]
fn test_json_comments_stripping_and_expanded_case_folded_keys() {
    let _guard = HARDENING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = invoke("stopXray", None);

    // 1. Zero-copy fast path when no comment markers exist outside strings
    let clean = r#"{"url":"https://example.com/path#frag","note":"/*not a comment*/"}"#;
    let stripped_clean = strip_json_comments(clean);
    assert!(
        matches!(stripped_clean, Cow::Borrowed(_)),
        "expected Cow::Borrowed when comments only appear inside JSON strings"
    );
    assert_eq!(stripped_clean.as_ref(), clean);

    // 2. Full Xray config with //, #, /* */ comments, URLs inside strings, and ALLCAPS inner keys
    let commented_allcaps = r#"
    # Hash comment at top
    {
      // Line comment before ENV
      "ENV": {
        "xray.location.asset": "/tmp/assets",
        "KeepCaseKey": "https://example.com/a//b#anchor"
      },
      /* Multi-line block comment
         with "quotes" and // nested markers
      */
      "OUTBOUNDS": [
        {
          "TAG": "vless-main",
          "PROTOCOL": "vless",
          "SETTINGS": {
            "VNEXT": [
              {
                "ADDRESS": "127.0.0.1",
                "PORT": 443,
                "USERS": [
                  {
                    "ID": "11111111-1111-1111-1111-111111111111",
                    "ENCRYPTION": "none",
                    "DECRYPTION": "none",
                    "ALTERID": 0,
                    "LEVEL": 0,
                    "EMAIL": "user@example.com"
                  }
                ]
              }
            ],
            "FALLBACKS": [],
            "CIPHER": "auto",
            "SNI": "edge.example.com",
            "MTU": 1400
          },
          "STREAMSETTINGS": {
            "NETWORK": "tcp",
            "SECURITY": "reality",
            "TLSSETTINGS": {
              "SERVERNAME": "edge.example.com",
              "SERVERNAMES": ["edge.example.com"],
              "ALLOWINSECURE": false,
              "ALPN": ["h2", "http/1.1"],
              "FINGERPRINT": "chrome"
            },
            "REALITYSETTINGS": {
              "SERVERNAME": "edge.example.com",
              "FINGERPRINT": "chrome",
              "PUBLICKEY": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "PRIVATEKEY": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
              "SHORTID": "0102",
              "SHORTIDS": ["0102", "0304"],
              "SPIDERX": "/path#not-a-comment/*also-literal*/"
            },
            "SOCKOPT": {
              "DIALERPROXY": "direct"
            }
          }
        },
        {
          "TAG": "direct",
          "PROTOCOL": "freedom",
          "SETTINGS": {}
        }
      ]
    }
    "#;

    // Verify canonical_xray_key mappings directly
    assert_eq!(canonical_xray_key("DECRYPTION"), Some("decryption"));
    assert_eq!(canonical_xray_key("FALLBACKS"), Some("fallbacks"));
    assert_eq!(canonical_xray_key("ALTERID"), Some("alterId"));
    assert_eq!(canonical_xray_key("LEVEL"), Some("level"));
    assert_eq!(canonical_xray_key("EMAIL"), Some("email"));
    assert_eq!(canonical_xray_key("CIPHER"), Some("cipher"));
    assert_eq!(canonical_xray_key("SNI"), Some("sni"));
    assert_eq!(canonical_xray_key("ALLOWINSECURE"), Some("allowInsecure"));
    assert_eq!(canonical_xray_key("MTU"), Some("mtu"));
    assert_eq!(canonical_xray_key("SPIDERX"), Some("spiderX"));
    assert_eq!(canonical_xray_key("SHORTID"), Some("shortId"));
    assert_eq!(canonical_xray_key("SHORTIDS"), Some("shortIds"));
    assert_eq!(canonical_xray_key("PUBLICKEY"), Some("publicKey"));
    assert_eq!(canonical_xray_key("PRIVATEKEY"), Some("privateKey"));
    assert_eq!(canonical_xray_key("SERVERNAME"), Some("serverName"));
    assert_eq!(canonical_xray_key("SERVERNAMES"), Some("serverNames"));
    assert_eq!(canonical_xray_key("ALPN"), Some("alpn"));
    assert_eq!(canonical_xray_key("FINGERPRINT"), Some("fingerprint"));
    assert_eq!(canonical_xray_key("DIALERPROXY"), Some("dialerProxy"));

    let cfg = parse_engine_config(commented_allcaps).expect("parse commented ALLCAPS config");
    assert_eq!(
        cfg.env.get("KeepCaseKey").map(String::as_str),
        Some("https://example.com/a//b#anchor")
    );
    let ob = &cfg.outbounds[0];
    assert_eq!(ob.tag.as_deref(), Some("vless-main"));
    let user0 = &ob.settings["vnext"][0]["users"][0];
    assert_eq!(user0["decryption"], json!("none"));
    assert_eq!(user0["alterId"], json!(0));
    assert_eq!(user0["level"], json!(0));
    assert_eq!(user0["email"], json!("user@example.com"));
    assert_eq!(ob.settings["fallbacks"], json!([]));
    assert_eq!(ob.settings["cipher"], json!("auto"));
    assert_eq!(ob.settings["sni"], json!("edge.example.com"));
    assert_eq!(ob.settings["mtu"], json!(1400));

    let ss = ob.stream_settings.as_ref().expect("streamSettings");
    let rs = ss.reality_settings.as_ref().expect("realitySettings");
    assert_eq!(rs.server_name.as_deref(), Some("edge.example.com"));
    assert_eq!(rs.short_id, "0102");
    assert_eq!(
        rs.spider_x.as_deref(),
        Some("/path#not-a-comment/*also-literal*/")
    );
    assert_eq!(
        ss.sockopt.as_ref().and_then(|s| s.dialer_proxy.as_deref()),
        Some("direct")
    );

    // 3. Unclosed block comment fails cleanly
    let unclosed = r#"{"outbounds": []} /* unterminated"#;
    assert!(parse_engine_config(unclosed).is_err());

    // 4. Commented config passes through `testXray` via FFI
    let simple_commented = r#"
    // freedom test config
    {
      # comment
      "OUTBOUNDS": [/* inline */ { "TAG": "direct", "PROTOCOL": "freedom", "SETTINGS": {} }]
    }
    "#;
    let res = invoke("testXray", Some(json!({ "xrayJson": simple_commented })));
    assert_eq!(res["success"], true, "testXray failed: {res}");
}

#[test]
fn test_callback_reentry_tokio_guard_and_release_memory() {
    let _guard = HARDENING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = invoke("stopXray", None);
    sc_types::reset_bootstrap_dns();
    sc_types::set_socket_protector(None);

    // 1. releaseMemory works normally
    let rel = invoke("releaseMemory", None);
    assert_eq!(rel["success"], true);

    // 2. Register a C protector that reenters FFI mutators & control methods!
    struct ReentryState {
        callback_ran: AtomicBool,
        control_blocked_count: AtomicUsize,
        version_succeeded: AtomicBool,
    }

    unsafe extern "C" fn reentrant_protector(_fd: libc::c_int, ctx: *mut libc::c_void) -> bool {
        let state = unsafe { &*(ctx as *const ReentryState) };
        state.callback_ran.store(true, Ordering::SeqCst);
        assert!(sc_types::is_in_host_callback());

        // Reentering mutators must be safe no-ops without RwLock deadlock
        unsafe {
            sc_engine_register_protector(None, std::ptr::null_mut());
            let dns = CString::new("8.8.8.8:53").unwrap();
            sc_engine_set_dns(dns.as_ptr());
            sc_engine_reset_dns();
        }

        // Control methods must fail cleanly without deadlocking on `core_mu`
        for method in [
            "runXray",
            "stopXray",
            "testXray",
            "getXrayState",
            "shedConns",
            "pingBatch",
            "pingBatchStart",
        ] {
            let r = invoke(method, None);
            assert_eq!(r["success"], false, "{method} should fail inside callback");
            assert_eq!(
                r["error"],
                "cannot invoke engine control method from inside a host callback",
                "unexpected error for {method}: {r}"
            );
            state.control_blocked_count.fetch_add(1, Ordering::SeqCst);
        }

        // Non-blocking read-only method still works inside callback
        let v = invoke("xrayVersion", None);
        state
            .version_succeeded
            .store(v["success"] == true, Ordering::SeqCst);
        true
    }

    let state = Box::new(ReentryState {
        callback_ran: AtomicBool::new(false),
        control_blocked_count: AtomicUsize::new(0),
        version_succeeded: AtomicBool::new(false),
    });
    let state_ptr = &*state as *const ReentryState as *mut libc::c_void;

    sc_types::set_bootstrap_dns(Some("9.9.9.9:53"));
    unsafe {
        sc_engine_register_protector(Some(reentrant_protector), state_ptr);
    }

    sc_types::protect_socket_fd(17).expect("reentrant protector returns true");

    assert!(state.callback_ran.load(Ordering::SeqCst));
    assert_eq!(state.control_blocked_count.load(Ordering::SeqCst), 7);
    assert!(state.version_succeeded.load(Ordering::SeqCst));
    assert!(!sc_types::is_in_host_callback());
    assert!(
        sc_types::has_socket_protector(),
        "reentrant clear inside callback must have been a no-op"
    );
    assert_eq!(
        sc_types::bootstrap_dns_servers(),
        vec!["9.9.9.9:53".parse().unwrap()],
        "reentrant set/reset dns inside callback must have been no-ops"
    );

    // Clean up protector and bootstrap DNS
    unsafe {
        sc_engine_register_protector(None, std::ptr::null_mut());
    }
    sc_types::reset_bootstrap_dns();
    assert!(!sc_types::has_socket_protector());

    // 3. Calling blocking methods from an async Tokio thread returns clean error (no Tokio panic!)
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        for method in ["runXray", "testXray", "pingBatch"] {
            let raw = dispatch_json(
                &json!({ "apiVersion": 3, "method": method, "payload": {} }).to_string(),
            );
            let parsed: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(parsed["success"], false);
            assert_eq!(
                parsed["error"],
                "cannot invoke blocking engine method from an async runtime thread",
                "unexpected error for {method} on tokio thread: {parsed}"
            );
        }
    });
}

fn build_dns_response(txid: u16, flags: u16, question: &[u8], answers: &[u8], ancount: u16) -> Vec<u8> {
    let mut resp = Vec::new();
    resp.extend_from_slice(&txid.to_be_bytes());
    resp.extend_from_slice(&flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&ancount.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(question);
    resp.extend_from_slice(answers);
    resp
}

fn encode_question(host: &str, qtype: u16) -> Vec<u8> {
    let mut q = Vec::new();
    for label in host.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

#[test]
fn test_hardened_protected_bootstrap_dns() {
    let _guard = HARDENING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    sc_types::reset_bootstrap_dns();
    sc_types::set_socket_protector(None);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        // 1. `.onion` immediately rejected before any network/OS lookup
        for onion in ["hidden.onion", "HIDDEN.ONION.", "onion"] {
            let err = SystemDnsResolver
                .resolve(onion)
                .await
                .expect_err("expected .onion to fail immediately");
            assert!(
                err.to_string().contains(".onion"),
                "unexpected .onion error: {err}"
            );
        }

        // 2. `localhost` immediately resolved without network I/O
        let local_ips = SystemDnsResolver.resolve("LOCALHOST.").await.unwrap();
        assert_eq!(
            local_ips,
            vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ]
        );

        // 3. Custom bootstrap DNS must NEVER leak to 1.1.1.1 / 8.8.8.8 when configured server fails
        let fail_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fail_addr = fail_udp.local_addr().unwrap();
        let fail_tcp = tokio::net::TcpListener::bind(fail_addr).await.ok();
        let fail_hits = Arc::new(AtomicUsize::new(0));
        let fail_hits_ref = fail_hits.clone();
        let fail_udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = fail_udp.recv_from(&mut buf).await {
                if n < 16 {
                    continue;
                }
                fail_hits_ref.fetch_add(1, Ordering::SeqCst);
                let txid = u16::from_be_bytes([buf[0], buf[1]]);
                // Return SERVFAIL (RCODE=2)
                let resp = build_dns_response(txid, 0x8182, &buf[12..n], &[], 0);
                let _ = fail_udp.send_to(&resp, peer).await;
            }
        });
        let fail_tcp_task = fail_tcp.map(|listener| {
            tokio::spawn(async move {
                while let Ok((mut s, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut lb = [0u8; 2];
                        if s.read_exact(&mut lb).await.is_err() {
                            return;
                        }
                        let qlen = u16::from_be_bytes(lb) as usize;
                        let mut q = vec![0u8; qlen];
                        if s.read_exact(&mut q).await.is_err() || q.len() < 16 {
                            return;
                        }
                        let txid = u16::from_be_bytes([q[0], q[1]]);
                        let resp = build_dns_response(txid, 0x8182, &q[12..], &[], 0);
                        let _ = s.write_all(&(resp.len() as u16).to_be_bytes()).await;
                        let _ = s.write_all(&resp).await;
                    });
                }
            })
        });

        sc_types::set_bootstrap_dns(Some(&fail_addr.to_string()));
        let leak_check = SystemDnsResolver.resolve("example.com").await;
        assert!(
            leak_check.is_err(),
            "custom bootstrap DNS must fail instead of leaking to 1.1.1.1: {leak_check:?}"
        );
        assert!(
            fail_hits.load(Ordering::SeqCst) > 0,
            "expected query to hit custom bootstrap DNS"
        );
        fail_udp_task.abort();
        if let Some(t) = fail_tcp_task {
            t.abort();
        }

        // 4. Spoofed TXID / mismatched QNAME UDP packets ignored, plus TC=1 TCP fallback
        let tcp_srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = tcp_srv.local_addr().unwrap();
        let udp_srv = tokio::net::UdpSocket::bind(srv_addr).await.unwrap();
        let decoy_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
                if n < 16 {
                    continue;
                }
                let txid = u16::from_be_bytes([buf[0], buf[1]]);
                let qtype = u16::from_be_bytes([buf[n - 4], buf[n - 3]]);

                // Send 3 spoofed/mismatched UDP packets before the real response:
                // (a) Wrong source socket (`decoy_udp`) with matching TXID & QNAME (poisoned IP 198.51.100.1)
                let mut poison_ans = Vec::new();
                poison_ans.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                poison_ans.extend_from_slice(&[198, 51, 100, 1]);
                let from_decoy = build_dns_response(txid, 0x8180, &buf[12..n], &poison_ans, 1);
                let _ = decoy_udp.send_to(&from_decoy, peer).await;

                // (b) Wrong TXID from real server (poisoned IP 198.51.100.2)
                let mut poison_txid_ans = Vec::new();
                poison_txid_ans.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                poison_txid_ans.extend_from_slice(&[198, 51, 100, 2]);
                let bad_txid = build_dns_response(
                    txid.wrapping_add(1),
                    0x8180,
                    &buf[12..n],
                    &poison_txid_ans,
                    1,
                );
                let _ = udp_srv.send_to(&bad_txid, peer).await;

                // (c) Matching TXID from real server, but mismatched QNAME (poisoned IP 198.51.100.3)
                let wrong_q = encode_question("evil.spoof.test", qtype);
                let mut poison_qname_ans = Vec::new();
                poison_qname_ans.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                poison_qname_ans.extend_from_slice(&[198, 51, 100, 3]);
                let bad_qname = build_dns_response(txid, 0x8180, &wrong_q, &poison_qname_ans, 1);
                let _ = udp_srv.send_to(&bad_qname, peer).await;

                // (d) Legitimate response: A -> 203.0.113.77 over UDP; AAAA -> TC=1 to trigger TCP!
                if qtype == 28 {
                    let tc_resp = build_dns_response(txid, 0x8380, &buf[12..n], &[], 0);
                    let _ = udp_srv.send_to(&tc_resp, peer).await;
                } else {
                    let mut good_ans = Vec::new();
                    good_ans.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                    good_ans.extend_from_slice(&[203, 0, 113, 77]);
                    let good = build_dns_response(txid, 0x8180, &buf[12..n], &good_ans, 1);
                    let _ = udp_srv.send_to(&good, peer).await;
                }
            }
        });

        let tcp_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_srv.accept().await {
                tokio::spawn(async move {
                    let mut lb = [0u8; 2];
                    if s.read_exact(&mut lb).await.is_err() {
                        return;
                    }
                    let qlen = u16::from_be_bytes(lb) as usize;
                    let mut q = vec![0u8; qlen];
                    if s.read_exact(&mut q).await.is_err() || q.len() < 16 {
                        return;
                    }
                    let txid = u16::from_be_bytes([q[0], q[1]]);
                    let qtype = u16::from_be_bytes([q[q.len() - 4], q[q.len() - 3]]);
                    let mut ans = Vec::new();
                    if qtype == 28 {
                        let v6: Ipv6Addr = "2001:db8::77".parse().unwrap();
                        ans.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
                        ans.extend_from_slice(&v6.octets());
                    } else {
                        ans.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                        ans.extend_from_slice(&[203, 0, 113, 77]);
                    }
                    let resp = build_dns_response(txid, 0x8180, &q[12..], &ans, 1);
                    let _ = s.write_all(&(resp.len() as u16).to_be_bytes()).await;
                    let _ = s.write_all(&resp).await;
                });
            }
        });

        sc_types::set_bootstrap_dns(Some(&srv_addr.to_string()));
        let ips = SystemDnsResolver.resolve("verified.sharcore.test").await.unwrap();
        assert_eq!(ips.len(), 2, "expected only valid v4 + v6, got {ips:?}");
        assert!(ips.contains(&IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))));
        assert!(ips.contains(&IpAddr::V6("2001:db8::77".parse().unwrap())));

        sc_types::reset_bootstrap_dns();
        udp_task.abort();
        tcp_task.abort();
    });
}

#[test]
fn test_count_geo_data_api_v3_geoip_and_geosite_with_attributes() {
    let _guard = HARDENING_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // 1. Missing datDir error
    let missing = invoke("countGeoData", Some(json!({})));
    assert_eq!(missing["success"], false);
    assert_eq!(missing["error"], "missing datDir");

    let tmp_dir =
        std::env::temp_dir().join(format!("sc_count_geodata_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // 2. Reject path traversal in name
    let trav = invoke(
        "countGeoData",
        Some(json!({
            "datDir": tmp_dir.to_string_lossy(),
            "name": "../escape",
            "geoType": "ip"
        })),
    );
    assert_eq!(trav["success"], false);

    // 3. Build synthetic geoip.dat (unsorted codes)
    let geoip_list = GeoIpList {
        entry: vec![
            GeoIp {
                code: "US".to_string(),
                cidr: vec![
                    Cidr {
                        ip: vec![1, 1, 1, 0],
                        prefix: 24,
                    },
                    Cidr {
                        ip: vec![8, 8, 8, 0],
                        prefix: 24,
                    },
                ],
                reverse_match: false,
            },
            GeoIp {
                code: "private".to_string(),
                cidr: vec![Cidr {
                    ip: vec![10, 0, 0, 0],
                    prefix: 8,
                }],
                reverse_match: false,
            },
        ],
    };
    std::fs::write(tmp_dir.join("geoip.dat"), geoip_list.encode_to_vec()).unwrap();

    // Invoke with `.dat` suffix and omitted `geoType` (must infer "ip"!)
    let ip_res = invoke(
        "countGeoData",
        Some(json!({
            "datDir": tmp_dir.to_string_lossy(),
            "name": "geoip.dat"
        })),
    );
    assert_eq!(ip_res["success"], true, "countGeoData geoip failed: {ip_res}");

    let geoip_json: Value =
        serde_json::from_str(&std::fs::read_to_string(tmp_dir.join("geoip.json")).unwrap())
            .unwrap();
    assert_eq!(
        geoip_json,
        json!({
            "categoryCount": 2,
            "ruleCount": 3,
            "codes": [
                { "code": "PRIVATE", "ruleCount": 1 },
                { "code": "US", "ruleCount": 2 }
            ]
        })
    );

    // 4. Build synthetic geosite.dat with `@ads` and `@cn` attributes
    let geosite_list = GeoSiteList {
        entry: vec![
            GeoSite {
                code: "SOCIAL".to_string(),
                domain: vec![
                    Domain {
                        r#type: DomainType::RootDomain as i32,
                        value: "example-social.org".to_string(),
                        attribute: vec![],
                    },
                    Domain {
                        r#type: DomainType::Full as i32,
                        value: "ads.example-social.org".to_string(),
                        attribute: vec![
                            Attribute {
                                key: "ads".to_string(),
                                typed_value: Some(AttributeTypedValue::BoolValue(true)),
                            },
                            Attribute {
                                key: "cn".to_string(),
                                typed_value: Some(AttributeTypedValue::BoolValue(true)),
                            },
                        ],
                    },
                    Domain {
                        r#type: DomainType::Full as i32,
                        value: "track.example-social.org".to_string(),
                        attribute: vec![Attribute {
                            key: "ads".to_string(),
                            typed_value: Some(AttributeTypedValue::BoolValue(true)),
                        }],
                    },
                ],
            },
            GeoSite {
                code: "ALPHA".to_string(),
                domain: vec![Domain {
                    r#type: DomainType::Full as i32,
                    value: "alpha.example".to_string(),
                    attribute: vec![],
                }],
            },
        ],
    };
    std::fs::write(tmp_dir.join("geosite.dat"), geosite_list.encode_to_vec()).unwrap();

    // Invoke with default name (empty -> "geosite") and geoType = "domain"
    let site_res = invoke(
        "countGeoData",
        Some(json!({
            "datDir": tmp_dir.to_string_lossy(),
            "geoType": "domain"
        })),
    );
    assert_eq!(
        site_res["success"], true,
        "countGeoData geosite failed: {site_res}"
    );

    let geosite_json: Value =
        serde_json::from_str(&std::fs::read_to_string(tmp_dir.join("geosite.json")).unwrap())
            .unwrap();
    assert_eq!(
        geosite_json,
        json!({
            "categoryCount": 2,
            "ruleCount": 4,
            "codes": [
                { "code": "ALPHA", "ruleCount": 1 },
                { "code": "SOCIAL", "ruleCount": 3 },
                { "code": "SOCIAL@ads", "ruleCount": 2 },
                { "code": "SOCIAL@cn", "ruleCount": 1 }
            ]
        })
    );

    // Corrupt 6-byte .dat claiming a 4 GiB entry varint must fail closed without OOM allocation.
    let corrupt_path = tmp_dir.join("corrupt.dat");
    std::fs::write(&corrupt_path, [0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f]).unwrap();
    let corrupt_res = invoke(
        "countGeoData",
        Some(json!({
            "datDir": tmp_dir.to_string_lossy(),
            "name": "corrupt",
            "geoType": "ip"
        })),
    );
    assert_eq!(corrupt_res["success"], false);
    assert!(sc_router::geodata::list_dat_codes(&corrupt_path).is_err());
    assert!(sc_router::geodata::load_geoip_entry(&corrupt_path, "US").is_err());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_invalid_bootstrap_dns_fails_closed_and_host_callback_guards_packet_ffi() {
    use sc_types::DnsResolver;
    let _guard = HARDENING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    sc_types::reset_bootstrap_dns();

    // Non-empty unparseable bootstrap DNS must fail closed instead of leaking to OS DNS.
    sc_types::set_bootstrap_dns(Some("not-an-ip-endpoint"));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current_thread runtime");
    let err = rt
        .block_on(sc_types::SystemDnsResolver.resolve("example.org"))
        .expect_err("expected fail-closed DNS error when invalid bootstrap DNS is set");
    assert!(
        err.to_string().contains("invalid custom bootstrap DNS"),
        "unexpected error: {err}"
    );
    sc_types::reset_bootstrap_dns();

    // Inside a host callback, `sc_engine_start_with_packets` and `pingStreamStart` must fail cleanly,
    // and `sc_engine_stop` must return immediately without deadlocking.
    let _cb_guard = sc_types::enter_host_callback();
    let stream_res = invoke("pingStreamStart", Some(json!({ "items": [] })));
    assert_eq!(stream_res["success"], false);
    assert!(
        stream_res["error"]
            .as_str()
            .unwrap_or("")
            .contains("host callback")
    );

    let cfg = br#"{"inbounds":[{"tag":"tun0","protocol":"tun"}],"outbounds":[{"protocol":"freedom"}]}"#;
    let mut ep_out: *mut sharcore::ScPacketEndpoint = std::ptr::null_mut();
    let mut err_out: *mut c_char = std::ptr::null_mut();
    let started = unsafe {
        sharcore::sc_engine_start_with_packets(
            cfg.as_ptr().cast::<c_char>(),
            cfg.len(),
            std::ptr::null(),
            64,
            262_144,
            &raw mut ep_out,
            &raw mut err_out,
        )
    };
    assert!(!started);
    assert!(ep_out.is_null());
    assert!(!err_out.is_null());
    unsafe {
        sharcore::sc_engine_free_str(err_out);
    }
    sharcore::sc_engine_stop();
}

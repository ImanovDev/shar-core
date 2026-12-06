use std::collections::{HashMap, VecDeque};
use std::ffi::c_int;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::ptr;
use std::slice;
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine;
use boring::hash::MessageDigest;
use boring::pkey::Id as PKeyId;
use boring::rsa::Padding as RsaPadding;
use boring::sign::{RsaPssSaltlen, Verifier};
use boring::ssl::{
    SslAlert, SslConnector, SslMethod, SslOptions, SslRef, SslSessionCacheMode, SslVerifyError,
    SslVerifyMode, SslVersion,
};
use boring::x509::X509;
use boring_sys as ffi;
use flate2::read::ZlibDecoder;
use sc_types::config::TlsSettings;
use sc_types::{AsyncStream, BoxStream, DetachedRawTcp, ScError, Result, TargetAddr};
use parking_lot::Mutex;
use rand::Rng;
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_DECOMPRESSED_CERT_LEN: usize = 1 << 20; // 1 MiB safety cap
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_CACHED_SSL_CONNECTORS: usize = 64;

const CHROME_CIPHER_LIST: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";

const SAFARI_CIPHER_LIST: &str = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES256-SHA:ECDHE-RSA-AES128-SHA:AES256-GCM-SHA384:AES128-GCM-SHA256:AES256-SHA:AES128-SHA";

const CHROME_GROUPS_LIST: &str = "X25519MLKEM768:X25519:P-256:P-384";
const SAFARI_GROUPS_LIST: &str = "X25519MLKEM768:X25519:P-256:P-384:P-521";

const CHROME_SIGALGS_LIST: &str = "ECDSA+SHA256:RSA-PSS+SHA256:RSA+SHA256:ECDSA+SHA384:RSA-PSS+SHA384:RSA+SHA384:RSA-PSS+SHA512:RSA+SHA512";

const SAFARI_SIGALGS_LIST: &str = "ECDSA+SHA256:RSA-PSS+SHA256:RSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:RSA-PSS+SHA384:RSA-PSS+SHA512:RSA+SHA384:RSA+SHA512:RSA+SHA1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BrowserFingerprint {
    Chrome,
    Firefox,
    Safari,
    Edge,
}

impl BrowserFingerprint {
    pub fn from_config(fp: Option<&str>) -> Self {
        match fp.unwrap_or("").trim().to_ascii_lowercase().as_str() {
            "firefox" | "ff" => Self::Firefox,
            "safari" | "ios" | "macos" => Self::Safari,
            "edge" | "edg" => Self::Edge,
            "random" | "randomized" | "rand" => {
                const ALL: [BrowserFingerprint; 4] = [
                    BrowserFingerprint::Chrome,
                    BrowserFingerprint::Firefox,
                    BrowserFingerprint::Safari,
                    BrowserFingerprint::Edge,
                ];
                ALL[rand::thread_rng().gen_range(0..ALL.len())]
            }
            _ => Self::Chrome,
        }
    }

    /// Select a browser profile supported natively without hybrid JA3/JA4 artifacts on BoringSSL.
    /// (BoringSSL natively implements Chromium `Chrome`/`Edge` and Apple `libboringssl` `Safari`/`iOS`,
    /// whereas NSS Firefox extensions `0x0022`/`0x001c`/`ffdhe` are built in `reality.rs` raw ClientHello.)
    pub fn from_config_for_boring(fp: Option<&str>) -> Self {
        match fp.unwrap_or("").trim().to_ascii_lowercase().as_str() {
            "safari" | "ios" | "macos" => Self::Safari,
            "edge" | "edg" => Self::Edge,
            "random" | "randomized" | "rand" => {
                const BORING_NATIVE: [BrowserFingerprint; 3] = [
                    BrowserFingerprint::Chrome,
                    BrowserFingerprint::Safari,
                    BrowserFingerprint::Edge,
                ];
                BORING_NATIVE[rand::thread_rng().gen_range(0..BORING_NATIVE.len())]
            }
            // Map `"firefox"` on standard BoringSSL TLS to genuine Chrome 155 rather than
            // emitting a synthetic BoringSSL/NSS hybrid fingerprint.
            _ => Self::Chrome,
        }
    }

    #[inline]
    fn normalize_for_boring(self) -> Self {
        match self {
            Self::Firefox => Self::Chrome,
            other => other,
        }
    }

    pub fn user_agent(self) -> &'static str {
        match self {
            Self::Chrome => {
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"
            }
            Self::Firefox => {
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:148.0) Gecko/20100101 Firefox/148.0"
            }
            Self::Safari => {
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Mobile/15E148 Safari/604.1"
            }
            Self::Edge => {
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36 Edg/145.0.0.0"
            }
        }
    }
}

// ============================================================================
// Shared Root CA & Pinned SHA-256 Verifier (used by both BoringSSL & Quinn H3)
// ============================================================================

#[inline]
fn ssl_ptr(ssl: &SslRef) -> *mut ffi::SSL {
    (ssl as *const SslRef) as *mut ffi::SSL
}

static DEFAULT_ROOT_STORE: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    #[cfg(target_os = "macos")]
    {
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = store.add(cert);
        }
    }
    Arc::new(store)
});

static DEFAULT_WEBPKI_VERIFIER: LazyLock<Arc<WebPkiServerVerifier>> = LazyLock::new(|| {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    WebPkiServerVerifier::builder_with_provider(DEFAULT_ROOT_STORE.clone(), provider)
        .build()
        .expect("failed to build WebPkiServerVerifier")
});

pub fn default_root_store() -> Arc<RootCertStore> {
    DEFAULT_ROOT_STORE.clone()
}

pub(crate) fn default_webpki_verifier() -> &'static Arc<WebPkiServerVerifier> {
    &DEFAULT_WEBPKI_VERIFIER
}

pub fn parse_pinned_hashes(spec: Option<&str>) -> Result<Vec<[u8; 32]>> {
    let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let clean = part.replace(':', "");
        let decoded = hex::decode(&clean)
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(part))
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(part))
            .map_err(|_| {
                ScError::Config(format!("invalid pinnedPeerCertSha256 encoding: '{part}'"))
            })?;
        let arr: [u8; 32] = decoded.try_into().map_err(|_| {
            ScError::Config(format!(
                "incorrect pinnedPeerCertSha256 length (expected 32 bytes): '{part}'"
            ))
        })?;
        out.push(arr);
    }
    Ok(out)
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn parse_verify_names(spec: Option<&str>) -> Vec<String> {
    let Some(raw) = spec else {
        return Vec::new();
    };
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn extract_cert_san_dns_and_ips(leaf_der: &[u8]) -> (Vec<String>, Vec<IpAddr>, Option<String>) {
    let Ok(x509) = X509::from_der(leaf_der) else {
        return (Vec::new(), Vec::new(), None);
    };
    let mut dns_names = Vec::new();
    let mut ips = Vec::new();
    if let Some(sans) = x509.subject_alt_names() {
        for gn in sans {
            if let Some(d) = gn.dnsname() {
                dns_names.push(d.to_ascii_lowercase());
            } else if let Some(ip_bytes) = gn.ipaddress() {
                if let Ok(octets) = <[u8; 4]>::try_from(ip_bytes) {
                    ips.push(IpAddr::V4(Ipv4Addr::from(octets)));
                } else if let Ok(octets) = <[u8; 16]>::try_from(ip_bytes) {
                    ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
            }
        }
    }
    let common_name = x509
        .subject_name()
        .entries_by_nid(boring::nid::Nid::COMMONNAME)
        .next()
        .and_then(|e| e.data().as_utf8().ok())
        .map(|s| s.to_ascii_lowercase());
    (dns_names, ips, common_name)
}

/// Matches a concrete or wildcard SAN entry against a `verifyPeerCertByName` pattern
/// (including wildcard patterns like `*.example.com` as well as exact hostnames / IPs).
fn cert_matches_verify_pattern(
    dns_sans: &[String],
    ip_sans: &[IpAddr],
    common_name: Option<&str>,
    pattern: &str,
) -> bool {
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    if let Ok(ip) = pat.parse::<IpAddr>() {
        return ip_sans.contains(&ip);
    }

    let check_name = |cert_name: &str| -> bool {
        let cname = cert_name.trim().trim_end_matches('.').to_ascii_lowercase();
        if cname.is_empty() {
            return false;
        }
        if let Some(pat_suffix) = pat.strip_prefix("*.") {
            // User configured `*.example.com`: matches exact `*.example.com` wildcard SAN
            // OR any single-label subdomain `<label>.example.com` in the cert!
            if cname == pat {
                return true;
            }
            if let Some(label) = cname.strip_suffix(&format!(".{pat_suffix}")) {
                return !label.is_empty() && !label.contains('.') && !label.contains('*');
            }
            false
        } else if let Some(cert_suffix) = cname.strip_prefix("*.") {
            // Cert has `*.example.com` SAN and user asked for `sub.example.com`
            if let Some(label) = pat.strip_suffix(&format!(".{cert_suffix}")) {
                !label.is_empty() && !label.contains('.') && !label.contains('*')
            } else {
                false
            }
        } else {
            cname == pat
        }
    };

    if !dns_sans.is_empty() {
        dns_sans.iter().any(|d| check_name(d))
    } else if let Some(cn) = common_name {
        check_name(cn)
    } else {
        false
    }
}

/// Build concrete `ServerName` probe candidates for WebPKI verification given a pattern
/// (supporting both concrete names like `dl.example.org` and wildcard patterns like `*.example.org`).
fn candidate_server_names_for_pattern(leaf_der: &[u8], pattern: &str) -> Vec<ServerName<'static>> {
    let pat = pattern.trim().trim_end_matches('.');
    if pat.is_empty() {
        return Vec::new();
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        if suffix.is_empty() || !suffix.contains('.') {
            return Vec::new();
        }
        let mut out = Vec::new();
        // 1. Probe for wildcard SAN `*.suffix` on the certificate itself.
        if let Ok(sn) = ServerName::try_from(format!("wildcard-probe.{suffix}")) {
            out.push(sn);
        }
        // 2. Also probe concrete single-label `<sub_label>.suffix` SANs present on the leaf cert.
        let (dns_sans, _, cn) = extract_cert_san_dns_and_ips(leaf_der);
        let lower_dot_suffix = format!(".{}", suffix.to_ascii_lowercase());
        for cand in dns_sans.iter().chain(cn.iter()) {
            let c = cand.trim_end_matches('.');
            if let Some(label) = c.strip_suffix(&lower_dot_suffix)
                && !label.is_empty()
                && !label.contains('.')
                && !label.contains('*')
                && let Ok(sn) = ServerName::try_from(c.to_owned())
            {
                out.push(sn);
            }
        }
        out
    } else if let Ok(sn) = ServerName::try_from(pat.to_owned()) {
        vec![sn]
    } else {
        Vec::new()
    }
}

fn verify_with_webpki_against_patterns(
    verifier: &WebPkiServerVerifier,
    der_chain: &[CertificateDer<'_>],
    patterns: &[String],
) -> std::result::Result<(), String> {
    let now = UnixTime::now();
    let mut last_err = String::from("no matching certificate name");

    for pat in patterns {
        let candidates = candidate_server_names_for_pattern(der_chain[0].as_ref(), pat);
        if candidates.is_empty() {
            last_err = format!("invalid certificate verification name pattern '{pat}'");
            continue;
        }
        for srv_name in candidates {
            match verifier.verify_server_cert(&der_chain[0], &der_chain[1..], &srv_name, &[], now) {
                Ok(_) => return Ok(()),
                Err(e) => {
                    last_err = format!("certificate verification failed for '{pat}': {e}");
                }
            }
        }
    }
    Err(last_err)
}

pub fn verify_cert_chain_der(
    der_chain: &[CertificateDer<'_>],
    server_name_str: &str,
    pinned_hashes: &[[u8; 32]],
) -> std::result::Result<(), String> {
    verify_cert_chain_der_by_names(der_chain, server_name_str, None, pinned_hashes)
}

pub fn verify_cert_chain_der_by_names(
    der_chain: &[CertificateDer<'_>],
    server_name_str: &str,
    verify_peer_cert_by_name: Option<&str>,
    pinned_hashes: &[[u8; 32]],
) -> std::result::Result<(), String> {
    verify_cert_chain_der_with_verifier(
        der_chain,
        server_name_str,
        verify_peer_cert_by_name,
        pinned_hashes,
        &DEFAULT_WEBPKI_VERIFIER,
    )
}

pub(crate) fn verify_cert_chain_der_with_verifier(
    der_chain: &[CertificateDer<'_>],
    server_name_str: &str,
    verify_peer_cert_by_name: Option<&str>,
    pinned_hashes: &[[u8; 32]],
    default_verifier: &WebPkiServerVerifier,
) -> std::result::Result<(), String> {
    if der_chain.is_empty() {
        return Err("empty server certificate chain".into());
    }

    let explicit_names = parse_verify_names(verify_peer_cert_by_name);
    let effective_patterns = if explicit_names.is_empty() {
        vec![server_name_str.to_string()]
    } else {
        explicit_names.clone()
    };

    if !pinned_hashes.is_empty() {
        let leaf_hash: [u8; 32] = Sha256::digest(der_chain[0].as_ref()).into();
        if pinned_hashes.iter().any(|h| ct_eq_32(&leaf_hash, h)) {
            if !explicit_names.is_empty() {
                let (dns_sans, ip_sans, cn) = extract_cert_san_dns_and_ips(der_chain[0].as_ref());
                if !explicit_names.iter().any(|pat| {
                    cert_matches_verify_pattern(&dns_sans, &ip_sans, cn.as_deref(), pat)
                }) {
                    return Err(format!(
                        "pinned leaf cert does not match verifyPeerCertByName ({})",
                        explicit_names.join(",")
                    ));
                }
            }
            return Ok(());
        }

        // Check if an intermediate/CA cert in chain matches `pinnedPeerCertSha256` (`foundCA`).
        let mut pinned_ca: Option<&CertificateDer<'_>> = None;
        for cert in &der_chain[1..] {
            let ca_hash: [u8; 32] = Sha256::digest(cert.as_ref()).into();
            if pinned_hashes.iter().any(|h| ct_eq_32(&ca_hash, h)) {
                pinned_ca = Some(cert);
                break;
            }
        }

        let Some(ca_der) = pinned_ca else {
            return Err("peer cert is unrecognized (against pinnedPeerCertSha256)".into());
        };

        let mut custom_roots = RootCertStore::empty();
        custom_roots
            .add(ca_der.clone().into_owned())
            .map_err(|e| format!("invalid pinned CA certificate: {e}"))?;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(custom_roots), provider)
                .build()
                .map_err(|e| format!("pinned CA verifier error: {e}"))?;
        verify_with_webpki_against_patterns(&verifier, der_chain, &effective_patterns)
            .map_err(|e| format!("peer cert invalid against pinned CA: {e}"))
    } else {
        verify_with_webpki_against_patterns(default_verifier, der_chain, &effective_patterns)
    }
}

/// Verify an RFC 8446 §4.4.3 TLS 1.3 server `CertificateVerify` message (`cv_body`) against the
/// public key inside `leaf_der` (supports RSA-PSS SHA256/384/512, ECDSA P-256/384/521, Ed25519).
pub fn verify_tls13_cert_verify_signature(
    leaf_der: &[u8],
    cv_body: &[u8],
    transcript_hash: &[u8],
) -> Result<()> {
    if cv_body.len() < 4 {
        return Err(ScError::Tls("TLS 1.3 truncated CertificateVerify".into()));
    }
    let sig_scheme = u16::from_be_bytes([cv_body[0], cv_body[1]]);
    let sig_len = u16::from_be_bytes([cv_body[2], cv_body[3]]) as usize;
    if sig_len == 0 || 4 + sig_len != cv_body.len() {
        return Err(ScError::Tls(
            "TLS 1.3 malformed CertificateVerify signature length".into(),
        ));
    }
    let sig = &cv_body[4..4 + sig_len];

    let x509 = X509::from_der(leaf_der)
        .map_err(|e| ScError::Tls(format!("TLS 1.3 leaf X.509 parse failed: {e}")))?;
    let pkey = x509
        .public_key()
        .map_err(|e| ScError::Tls(format!("TLS 1.3 leaf public key extract failed: {e}")))?;

    let mut signed_msg = Vec::with_capacity(64 + 34 + transcript_hash.len());
    signed_msg.extend_from_slice(&[0x20u8; 64]);
    signed_msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    signed_msg.extend_from_slice(transcript_hash);

    match sig_scheme {
        0x0807 => {
            if pkey.id() != PKeyId::ED25519 {
                return Err(ScError::Tls(
                    "TLS 1.3 CertificateVerify Ed25519 key type mismatch".into(),
                ));
            }
            let mut v = Verifier::new_without_digest(&pkey)
                .map_err(|e| ScError::Tls(format!("Ed25519 verifier init failed: {e}")))?;
            let ok = v
                .verify_oneshot(sig, &signed_msg)
                .map_err(|e| ScError::Tls(format!("Ed25519 verify error: {e}")))?;
            if !ok {
                return Err(ScError::Tls(
                    "TLS 1.3 CertificateVerify Ed25519 signature invalid".into(),
                ));
            }
            Ok(())
        }
        0x0403 | 0x0503 | 0x0603 => {
            if pkey.id() != PKeyId::EC {
                return Err(ScError::Tls(
                    "TLS 1.3 CertificateVerify ECDSA key type mismatch".into(),
                ));
            }
            let md = match sig_scheme {
                0x0403 => MessageDigest::sha256(),
                0x0503 => MessageDigest::sha384(),
                _ => MessageDigest::sha512(),
            };
            let mut v = Verifier::new(md, &pkey)
                .map_err(|e| ScError::Tls(format!("ECDSA verifier init failed: {e}")))?;
            v.update(&signed_msg)
                .map_err(|e| ScError::Tls(format!("ECDSA verifier update failed: {e}")))?;
            let ok = v
                .verify(sig)
                .map_err(|e| ScError::Tls(format!("ECDSA verify error: {e}")))?;
            if !ok {
                return Err(ScError::Tls(
                    "TLS 1.3 CertificateVerify ECDSA signature invalid".into(),
                ));
            }
            Ok(())
        }
        0x0804 | 0x0805 | 0x0806 | 0x0809 | 0x080a | 0x080b => {
            if pkey.id() != PKeyId::RSA {
                return Err(ScError::Tls(
                    "TLS 1.3 CertificateVerify RSA-PSS key type mismatch".into(),
                ));
            }
            let md = match sig_scheme {
                0x0804 | 0x0809 => MessageDigest::sha256(),
                0x0805 | 0x080a => MessageDigest::sha384(),
                _ => MessageDigest::sha512(),
            };
            let mut v = Verifier::new(md, &pkey)
                .map_err(|e| ScError::Tls(format!("RSA-PSS verifier init failed: {e}")))?;
            v.set_rsa_padding(RsaPadding::PKCS1_PSS)
                .map_err(|e| ScError::Tls(format!("set_rsa_padding failed: {e}")))?;
            v.set_rsa_mgf1_md(md)
                .map_err(|e| ScError::Tls(format!("set_rsa_mgf1_md failed: {e}")))?;
            v.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                .map_err(|e| ScError::Tls(format!("set_rsa_pss_saltlen failed: {e}")))?;
            v.update(&signed_msg)
                .map_err(|e| ScError::Tls(format!("RSA-PSS verifier update failed: {e}")))?;
            let ok = v
                .verify(sig)
                .map_err(|e| ScError::Tls(format!("RSA-PSS verify error: {e}")))?;
            if !ok {
                return Err(ScError::Tls(
                    "TLS 1.3 CertificateVerify RSA-PSS signature invalid".into(),
                ));
            }
            Ok(())
        }
        other => Err(ScError::Tls(format!(
            "unsupported TLS 1.3 CertificateVerify scheme 0x{other:04x}"
        ))),
    }
}

/// Rustls `ServerCertVerifier` adapter supporting `pinnedPeerCertSha256`, `verifyPeerCertByName`,
/// and WebPKI roots (used by Quinn H3).
#[derive(Debug)]
pub struct ScRustlsServerVerifier {
    server_name: String,
    verify_peer_cert_by_name: Option<String>,
    pinned_hashes: Vec<[u8; 32]>,
}

impl ScRustlsServerVerifier {
    pub fn new(server_name: String, pinned_hashes: Vec<[u8; 32]>) -> Self {
        Self {
            server_name,
            verify_peer_cert_by_name: None,
            pinned_hashes,
        }
    }

    pub fn with_verify_names(
        server_name: String,
        verify_peer_cert_by_name: Option<String>,
        pinned_hashes: Vec<[u8; 32]>,
    ) -> Self {
        Self {
            server_name,
            verify_peer_cert_by_name,
            pinned_hashes,
        }
    }
}

impl ServerCertVerifier for ScRustlsServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let mut chain = Vec::with_capacity(1 + intermediates.len());
        chain.push(end_entity.clone());
        chain.extend_from_slice(intermediates);

        let name_str = if self.server_name.is_empty() {
            match server_name {
                ServerName::DnsName(d) => d.as_ref().to_string(),
                ServerName::IpAddress(ip) => std::net::IpAddr::from(*ip).to_string(),
                _ => String::new(),
            }
        } else {
            self.server_name.clone()
        };

        verify_cert_chain_der_by_names(
            &chain,
            &name_str,
            self.verify_peer_cert_by_name.as_deref(),
            &self.pinned_hashes,
        )
        .map(|_| rustls::client::danger::ServerCertVerified::assertion())
        .map_err(rustls::Error::General)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        DEFAULT_WEBPKI_VERIFIER.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        DEFAULT_WEBPKI_VERIFIER.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        DEFAULT_WEBPKI_VERIFIER.supported_verify_schemes()
    }
}

// ============================================================================
// BoringSSL Certificate Compression Callbacks (`SSL_CTX_add_cert_compression_alg`)
// ============================================================================

unsafe extern "C" fn bssl_decompress_brotli(
    _ssl: *mut ffi::SSL,
    out: *mut *mut ffi::CRYPTO_BUFFER,
    uncompressed_len: usize,
    in_ptr: *const u8,
    in_len: usize,
) -> c_int {
    if uncompressed_len > MAX_DECOMPRESSED_CERT_LEN || out.is_null() || in_ptr.is_null() {
        return 0;
    }
    let input = unsafe { slice::from_raw_parts(in_ptr, in_len) };
    let mut decompressed = Vec::with_capacity(uncompressed_len.min(65536));
    let mut reader =
        brotli::Decompressor::new(input, 4096).take((uncompressed_len as u64).saturating_add(1));
    if reader.read_to_end(&mut decompressed).is_err() || decompressed.len() != uncompressed_len {
        return 0;
    }
    unsafe { write_crypto_buffer(out, &decompressed) }
}

unsafe extern "C" fn bssl_decompress_zlib(
    _ssl: *mut ffi::SSL,
    out: *mut *mut ffi::CRYPTO_BUFFER,
    uncompressed_len: usize,
    in_ptr: *const u8,
    in_len: usize,
) -> c_int {
    if uncompressed_len > MAX_DECOMPRESSED_CERT_LEN || out.is_null() || in_ptr.is_null() {
        return 0;
    }
    let input = unsafe { slice::from_raw_parts(in_ptr, in_len) };
    let mut decompressed = Vec::with_capacity(uncompressed_len.min(65536));
    let mut reader = ZlibDecoder::new(input).take((uncompressed_len as u64).saturating_add(1));
    if reader.read_to_end(&mut decompressed).is_err() || decompressed.len() != uncompressed_len {
        return 0;
    }
    unsafe { write_crypto_buffer(out, &decompressed) }
}

unsafe fn write_crypto_buffer(out: *mut *mut ffi::CRYPTO_BUFFER, bytes: &[u8]) -> c_int {
    let mut data_ptr: *mut u8 = ptr::null_mut();
    let buf = unsafe { ffi::CRYPTO_BUFFER_alloc(&mut data_ptr, bytes.len()) };
    if buf.is_null() || (data_ptr.is_null() && !bytes.is_empty()) {
        if !buf.is_null() {
            unsafe { ffi::CRYPTO_BUFFER_free(buf) };
        }
        return 0;
    }
    if !bytes.is_empty() {
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), data_ptr, bytes.len());
        }
    }
    unsafe {
        *out = buf;
    }
    1
}

// ============================================================================
//ALPN Wire Encoding Helper
// ============================================================================

pub fn encode_alpn_wire(protos: &[&str]) -> Result<Vec<u8>> {
    let mut wire = Vec::new();
    for p in protos {
        let b = p.as_bytes();
        if b.is_empty() || b.len() > 255 {
            return Err(ScError::Config(format!("invalid ALPN protocol '{p}'")));
        }
        wire.push(b.len() as u8);
        wire.extend_from_slice(b);
    }
    Ok(wire)
}

// ============================================================================
// Record-Boundary Feeding Bridge for Exact XTLS Vision Detach
// ============================================================================

struct SharedRawSlot {
    raw_stream: Option<BoxStream>,
    read_ahead: VecDeque<u8>,
    remaining_in_record: usize,
    read_detached: bool,
}

struct RecordFeedingBridge {
    slot: Arc<Mutex<SharedRawSlot>>,
}

impl AsyncRead for RecordFeedingBridge {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let mut slot = self.slot.lock();
        if slot.read_detached {
            return Poll::Pending;
        }
        loop {
            if slot.remaining_in_record > 0 {
                if !slot.read_ahead.is_empty() {
                    let take = buf
                        .remaining()
                        .min(slot.remaining_in_record)
                        .min(slot.read_ahead.len());
                    let (front, back) = slot.read_ahead.as_slices();
                    if take <= front.len() {
                        buf.put_slice(&front[..take]);
                    } else {
                        buf.put_slice(front);
                        buf.put_slice(&back[..take - front.len()]);
                    }
                    slot.read_ahead.drain(..take);
                    slot.remaining_in_record -= take;
                    return Poll::Ready(Ok(()));
                }

                // `read_ahead` is empty while still inside the current TLS record; read capped bytes directly into `buf` with 0 heap allocations.
                let max_direct = buf.remaining().min(slot.remaining_in_record).min(16384);
                let Some(raw) = slot.raw_stream.as_mut() else {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "underlying stream already detached",
                    )));
                };
                let mut sub_buf = buf.take(max_direct);
                match Pin::new(raw).poll_read(cx, &mut sub_buf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let filled_len = sub_buf.filled().len();
                        let init_len = sub_buf.initialized().len();
                        if filled_len == 0 {
                            slot.remaining_in_record = 0;
                            return Poll::Ready(Ok(()));
                        }
                        // SAFETY: `sub_buf` was created from `buf.take(max_direct)` at `buf.filled..`,
                        // and `poll_read` initialized `init_len` (>= `filled_len`) bytes there.
                        unsafe {
                            buf.assume_init(init_len);
                        }
                        buf.advance(filled_len);
                        slot.remaining_in_record -= filled_len;
                        return Poll::Ready(Ok(()));
                    }
                }
            }

            // At a TLS record boundary (`remaining_in_record == 0`): read until we have the 5-byte TLS record header.
            while slot.read_ahead.len() < 5 {
                let Some(raw) = slot.raw_stream.as_mut() else {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "underlying stream already detached",
                    )));
                };
                let mut temp = [0u8; 8192];
                let mut rbuf = ReadBuf::new(&mut temp);
                match Pin::new(raw).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let filled = rbuf.filled();
                        if filled.is_empty() {
                            if slot.read_ahead.is_empty() {
                                return Poll::Ready(Ok(()));
                            }
                            slot.remaining_in_record = slot.read_ahead.len();
                            break;
                        }
                        slot.read_ahead.extend(filled);
                    }
                }
            }

            if slot.remaining_in_record == 0 && slot.read_ahead.len() >= 5 {
                let b0 = slot.read_ahead[0];
                let b1 = slot.read_ahead[1];
                let len_hi = slot.read_ahead[3];
                let len_lo = slot.read_ahead[4];
                let rec_len = u16::from_be_bytes([len_hi, len_lo]) as usize;
                if (20..=24).contains(&b0) && b1 == 0x03 && rec_len <= 18432 {
                    slot.remaining_in_record = 5 + rec_len;
                } else {
                    slot.remaining_in_record = slot.read_ahead.len();
                }
            }
        }
    }
}

impl AsyncWrite for RecordFeedingBridge {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut slot = self.slot.lock();
        let Some(raw) = slot.raw_stream.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "underlying stream already detached",
            )));
        };
        Pin::new(raw).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut slot = self.slot.lock();
        let Some(raw) = slot.raw_stream.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(raw).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut slot = self.slot.lock();
        let Some(raw) = slot.raw_stream.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(raw).poll_shutdown(cx)
    }
}

// ============================================================================
// `SpliceableBoringStream` & BoringSSL uTLS Handshake
// ============================================================================

pub struct SpliceableBoringStream {
    ssl_stream: Option<tokio_boring::SslStream<RecordFeedingBridge>>,
    slot: Arc<Mutex<SharedRawSlot>>,
    negotiated_alpn: Option<Vec<u8>>,
    can_vision_splice: bool,
    vision_read_bypass: bool,
    vision_write_bypass: bool,
}

// SAFETY: `tokio_boring::SslStream<RecordFeedingBridge>` wraps a per-connection `SSL*` that is
// accessed exclusively via `&mut self` (or read-only getters on `&self`).
unsafe impl Sync for SpliceableBoringStream {}

impl AsyncRead for SpliceableBoringStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.vision_read_bypass {
            let mut slot = self.slot.lock();
            let Some(raw) = slot.raw_stream.as_mut() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TLS stream detached for Vision",
                )));
            };
            return Pin::new(raw).poll_read(cx, buf);
        }
        let Some(s) = self.ssl_stream.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS stream detached for Vision",
            )));
        };
        Pin::new(s).poll_read(cx, buf)
    }
}

impl AsyncWrite for SpliceableBoringStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.vision_write_bypass {
            let mut slot = self.slot.lock();
            let Some(raw) = slot.raw_stream.as_mut() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TLS stream detached for Vision",
                )));
            };
            return Pin::new(raw).poll_write(cx, buf);
        }
        let Some(s) = self.ssl_stream.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS stream detached for Vision",
            )));
        };
        Pin::new(s).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.vision_write_bypass {
            let mut slot = self.slot.lock();
            let Some(raw) = slot.raw_stream.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            return Pin::new(raw).poll_flush(cx);
        }
        let Some(s) = self.ssl_stream.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(s).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.vision_write_bypass {
            let mut slot = self.slot.lock();
            let Some(raw) = slot.raw_stream.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            return Pin::new(raw).poll_shutdown(cx);
        }
        let Some(s) = self.ssl_stream.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(s).poll_shutdown(cx)
    }
}

impl AsyncStream for SpliceableBoringStream {
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.negotiated_alpn.as_deref()
    }

    fn supports_vision_splice(&self) -> bool {
        self.can_vision_splice && self.slot.lock().raw_stream.is_some()
    }

    fn enable_vision_read_bypass(&mut self) -> Option<(Vec<u8>, Vec<u8>)> {
        if !self.can_vision_splice || self.vision_read_bypass {
            return None;
        }
        let mut pending_plaintext = Vec::new();
        if let Some(ssl_stream) = self.ssl_stream.as_ref() {
            let pending_len = ssl_stream.ssl().pending();
            if pending_len > 0 {
                let mut buf = vec![0u8; pending_len];
                let n = unsafe {
                    ffi::SSL_read(
                        ssl_ptr(ssl_stream.ssl()),
                        buf.as_mut_ptr().cast(),
                        pending_len as c_int,
                    )
                };
                if n > 0 {
                    buf.truncate(n as usize);
                    pending_plaintext = buf;
                }
            }
            unsafe {
                ffi::SSL_set_quiet_shutdown(ssl_ptr(ssl_stream.ssl()), 1);
            }
        }
        let pending_raw_ciphertext = {
            let mut slot = self.slot.lock();
            slot.raw_stream.as_ref()?;
            slot.read_detached = true;
            slot.remaining_in_record = 0;
            let bytes: Vec<u8> = slot.read_ahead.drain(..).collect();
            slot.read_ahead = VecDeque::new();
            bytes
        };
        self.vision_read_bypass = true;
        if self.vision_write_bypass {
            self.ssl_stream = None;
        }
        Some((pending_plaintext, pending_raw_ciphertext))
    }

    fn enable_vision_write_bypass(&mut self) -> bool {
        if !self.can_vision_splice || self.vision_write_bypass {
            return false;
        }
        if self.slot.lock().raw_stream.is_none() {
            return false;
        }
        if let Some(ssl_stream) = self.ssl_stream.as_ref() {
            unsafe {
                ffi::SSL_set_quiet_shutdown(ssl_ptr(ssl_stream.ssl()), 1);
            }
        }
        self.vision_write_bypass = true;
        if self.vision_read_bypass {
            self.ssl_stream = None;
        }
        true
    }

    fn try_detach_for_vision(&mut self) -> Option<DetachedRawTcp> {
        if !self.can_vision_splice {
            return None;
        }
        let mut pending_plaintext = Vec::new();
        if let Some(ssl_stream) = self.ssl_stream.take() {
            if !self.vision_read_bypass {
                let pending_len = ssl_stream.ssl().pending();
                if pending_len > 0 {
                    let mut buf = vec![0u8; pending_len];
                    let n = unsafe {
                        ffi::SSL_read(
                            ssl_ptr(ssl_stream.ssl()),
                            buf.as_mut_ptr().cast(),
                            pending_len as c_int,
                        )
                    };
                    if n > 0 {
                        buf.truncate(n as usize);
                        pending_plaintext = buf;
                    }
                }
            }
            unsafe {
                ffi::SSL_set_quiet_shutdown(ssl_ptr(ssl_stream.ssl()), 1);
            }
            drop(ssl_stream);
        }

        let mut slot = self.slot.lock();
        let pending_raw_ciphertext: Vec<u8> = slot.read_ahead.drain(..).collect();
        slot.read_ahead = VecDeque::new();
        let raw_stream = slot.raw_stream.take()?;
        self.can_vision_splice = false;

        Some(DetachedRawTcp {
            pending_plaintext,
            pending_raw_ciphertext,
            raw_stream,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct SslConnectorCacheKey {
    fp: BrowserFingerprint,
    alpn_wire: Vec<u8>,
}

static SSL_CONNECTOR_CACHE: LazyLock<Mutex<HashMap<SslConnectorCacheKey, SslConnector>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn get_or_build_ssl_connector(fp: BrowserFingerprint, alpn_wire: &[u8]) -> Result<SslConnector> {
    let fp = fp.normalize_for_boring();
    let key = SslConnectorCacheKey {
        fp,
        alpn_wire: alpn_wire.to_vec(),
    };
    {
        let cache = SSL_CONNECTOR_CACHE.lock();
        if let Some(existing) = cache.get(&key) {
            return Ok(existing.clone());
        }
    }

    let mut builder = SslConnector::builder(SslMethod::tls())
        .map_err(|e| ScError::Tls(format!("BoringSSL connector init failed: {e}")))?;

    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(|e| ScError::Tls(format!("set_min_proto_version failed: {e}")))?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|e| ScError::Tls(format!("set_max_proto_version failed: {e}")))?;

    builder.set_session_cache_mode(SslSessionCacheMode::OFF);
    builder.enable_ocsp_stapling();
    builder.enable_signed_cert_timestamps();
    // Verification is installed per-SSL object (`ssl.set_custom_verify_callback`), keeping `SSL_CTX` reusable.
    builder.set_verify(SslVerifyMode::PEER);

    match fp {
        BrowserFingerprint::Chrome | BrowserFingerprint::Edge | BrowserFingerprint::Firefox => {
            builder
                .set_cipher_list(CHROME_CIPHER_LIST)
                .map_err(|e| ScError::Tls(format!("Chrome/Edge set_cipher_list failed: {e}")))?;
            builder
                .set_curves_list(CHROME_GROUPS_LIST)
                .map_err(|e| ScError::Tls(format!("Chrome/Edge set_groups_list failed: {e}")))?;
            builder
                .set_sigalgs_list(CHROME_SIGALGS_LIST)
                .map_err(|e| ScError::Tls(format!("Chrome/Edge set_sigalgs_list failed: {e}")))?;
            builder.set_grease_enabled(true);
            builder.set_permute_extensions(true);

            unsafe {
                ffi::SSL_CTX_add_cert_compression_alg(
                    builder.as_ptr(),
                    ffi::TLSEXT_cert_compression_brotli as u16,
                    None,
                    Some(bssl_decompress_brotli),
                );
            }
        }
        BrowserFingerprint::Safari => {
            // Genuine Apple `libboringssl` Safari / iOS never sends TLS 1.2 `session_ticket` (`0x0023`).
            builder.set_options(SslOptions::NO_TICKET);
            builder
                .set_cipher_list(SAFARI_CIPHER_LIST)
                .map_err(|e| ScError::Tls(format!("Safari set_cipher_list failed: {e}")))?;
            builder
                .set_curves_list(SAFARI_GROUPS_LIST)
                .map_err(|e| ScError::Tls(format!("Safari set_groups_list failed: {e}")))?;
            builder
                .set_sigalgs_list(SAFARI_SIGALGS_LIST)
                .map_err(|e| ScError::Tls(format!("Safari set_sigalgs_list failed: {e}")))?;
            builder.set_grease_enabled(true);
            builder.set_permute_extensions(false);

            // Apple Safari / iOS advertises Zlib (1) RFC 8879 certificate compression.
            unsafe {
                ffi::SSL_CTX_add_cert_compression_alg(
                    builder.as_ptr(),
                    ffi::TLSEXT_cert_compression_zlib as u16,
                    None,
                    Some(bssl_decompress_zlib),
                );
            }
        }
    }

    if !alpn_wire.is_empty() {
        builder
            .set_alpn_protos(alpn_wire)
            .map_err(|e| ScError::Tls(format!("set_alpn_protos failed: {e}")))?;
    }

    let connector = builder.build();
    {
        let mut cache = SSL_CONNECTOR_CACHE.lock();
        if cache.len() >= MAX_CACHED_SSL_CONNECTORS {
            cache.clear();
        }
        cache.insert(key, connector.clone());
    }
    Ok(connector)
}

/// Returns the current number of cached `SslConnector` (`SSL_CTX`) instances.
pub fn cached_ssl_connector_count() -> usize {
    SSL_CONNECTOR_CACHE.lock().len()
}

/// Perform BoringSSL TLS 1.2/1.3 client handshake with Chrome, Firefox, Safari/iOS, or Edge uTLS parameters.
pub async fn connect_tls(
    raw_stream: BoxStream,
    server: &TargetAddr,
    tls_settings: Option<&TlsSettings>,
    default_alpn: Option<&[&str]>,
    allow_vision_splice: bool,
) -> Result<BoxStream> {
    tokio::time::timeout(
        TLS_HANDSHAKE_TIMEOUT,
        connect_tls_inner(
            raw_stream,
            server,
            tls_settings,
            default_alpn,
            allow_vision_splice,
        ),
    )
    .await
    .map_err(|_| ScError::Timeout)?
}

async fn connect_tls_inner(
    raw_stream: BoxStream,
    server: &TargetAddr,
    tls_settings: Option<&TlsSettings>,
    default_alpn: Option<&[&str]>,
    allow_vision_splice: bool,
) -> Result<BoxStream> {
    let fp = BrowserFingerprint::from_config_for_boring(
        tls_settings.and_then(|t| t.fingerprint.as_deref()),
    );

    let sni_host = tls_settings
        .and_then(|t| t.server_name.as_deref())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| server.host_str());

    let pinned_hashes =
        parse_pinned_hashes(tls_settings.and_then(|t| t.pinned_peer_cert_sha256.as_deref()))?;
    let verify_by_name = tls_settings
        .and_then(|t| t.verify_peer_cert_by_name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let configured_alpn: Vec<&str> = match tls_settings {
        Some(ts) if !ts.alpn.is_empty() => ts.alpn.iter().map(String::as_str).collect(),
        _ => match default_alpn {
            Some(def) => def.to_vec(),
            None => vec!["h2", "http/1.1"],
        },
    };
    let alpn_wire = encode_alpn_wire(&configured_alpn)?;
    let has_h2_alpn = configured_alpn.iter().any(|p| p.eq_ignore_ascii_case("h2"));

    let connector = get_or_build_ssl_connector(fp, &alpn_wire)?;
    let mut connect_cfg = connector
        .configure()
        .map_err(|e| ScError::Tls(format!("SslConnector configure failed: {e}")))?;
    // Hostname / `verifyPeerCertByName` / `pinnedPeerCertSha256` verification runs in per-SSL callback.
    connect_cfg.set_verify_hostname(false);
    connect_cfg.set_use_server_name_indication(sni_host.parse::<std::net::IpAddr>().is_err());

    let mut ssl = connect_cfg
        .into_ssl(&sni_host)
        .map_err(|e| ScError::Tls(format!("into_ssl failed: {e}")))?;

    let verify_host = sni_host.clone();
    let verify_pins = pinned_hashes;
    let verify_names_opt = verify_by_name;
    ssl.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl_ref: &mut SslRef| {
        let Some(stack) = ssl_ref.peer_cert_chain() else {
            return Err(SslVerifyError::Invalid(SslAlert::CERTIFICATE_REQUIRED));
        };
        let mut der_vec: Vec<Vec<u8>> = Vec::with_capacity(stack.len());
        for x509 in stack {
            let der = x509
                .to_der()
                .map_err(|_| SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))?;
            der_vec.push(der);
        }
        let cert_ders: Vec<CertificateDer<'_>> = der_vec
            .iter()
            .map(|b| CertificateDer::from(b.as_slice()))
            .collect();

        verify_cert_chain_der_by_names(
            &cert_ders,
            &verify_host,
            verify_names_opt.as_deref(),
            &verify_pins,
        )
        .map_err(|_| SslVerifyError::Invalid(SslAlert::CERTIFICATE_UNKNOWN))
    });

    // Enable Chromium GREASE ECH (`0xfe0d`) and ALPS (`0x44cd` for h2) ONLY on Chrome/Edge —
    // never leak Chromium ECH GREASE or ALPS on Firefox or Safari!
    match fp {
        BrowserFingerprint::Chrome | BrowserFingerprint::Edge | BrowserFingerprint::Firefox => {
            ssl.set_enable_ech_grease(true);
            if has_h2_alpn {
                unsafe {
                    ffi::SSL_set_alps_use_new_codepoint(ssl_ptr(&ssl), 1);
                    let _ = ffi::SSL_add_application_settings(
                        ssl_ptr(&ssl),
                        b"h2".as_ptr(),
                        2,
                        ptr::null(),
                        0,
                    );
                }
            }
        }
        BrowserFingerprint::Safari => {
            ssl.set_enable_ech_grease(false);
        }
    }

    let slot = Arc::new(Mutex::new(SharedRawSlot {
        raw_stream: Some(raw_stream),
        read_ahead: VecDeque::with_capacity(8192),
        remaining_in_record: 0,
        read_detached: false,
    }));

    let bridge = RecordFeedingBridge { slot: slot.clone() };
    let ssl_builder = tokio_boring::SslStreamBuilder::new(ssl, bridge);
    let ssl_stream = ssl_builder
        .connect()
        .await
        .map_err(|e| ScError::Tls(format!("TLS handshake failed: {e}")))?;

    let negotiated_alpn = ssl_stream
        .ssl()
        .selected_alpn_protocol()
        .map(|b| b.to_vec());

    let is_tls13 = ssl_stream.ssl().version2() == Some(SslVersion::TLS1_3);

    Ok(Box::new(SpliceableBoringStream {
        ssl_stream: Some(ssl_stream),
        slot,
        negotiated_alpn,
        can_vision_splice: allow_vision_splice && is_tls13,
        vision_read_bypass: false,
        vision_write_bypass: false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use boring::asn1::Asn1Time;
    use boring::bn::{BigNum, MsbOption};
    use boring::nid::Nid;
    use boring::pkey::{PKey, Private};
    use boring::rsa::Rsa;
    use boring::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
    use boring::x509::{X509Builder, X509NameBuilder};
    use std::collections::HashSet;

    fn build_ca_and_leaf(san_dns: &str) -> (X509, [u8; 32], X509, PKey<Private>) {
        let ca_rsa = Rsa::generate(2048).unwrap();
        let ca_key = PKey::from_rsa(ca_rsa).unwrap();
        let mut ca_name = X509NameBuilder::new().unwrap();
        ca_name
            .append_entry_by_nid(Nid::COMMONNAME, "SharCore Test Root CA")
            .unwrap();
        let ca_name = ca_name.build();

        let mut ca_b = X509Builder::new().unwrap();
        ca_b.set_version(2).unwrap();
        let mut ser = BigNum::new().unwrap();
        ser.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
        ca_b.set_serial_number(&ser.to_asn1_integer().unwrap())
            .unwrap();
        ca_b.set_subject_name(&ca_name).unwrap();
        ca_b.set_issuer_name(&ca_name).unwrap();
        ca_b.set_pubkey(&ca_key).unwrap();
        ca_b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        ca_b.set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        ca_b.append_extension(&BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        ca_b.append_extension(
            &KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
        ca_b.sign(&ca_key, MessageDigest::sha256()).unwrap();
        let ca_cert = ca_b.build();
        let ca_der = ca_cert.to_der().unwrap();
        let ca_pin: [u8; 32] = Sha256::digest(&ca_der).into();

        let leaf_rsa = Rsa::generate(2048).unwrap();
        let leaf_key = PKey::from_rsa(leaf_rsa).unwrap();
        let mut leaf_name = X509NameBuilder::new().unwrap();
        leaf_name
            .append_entry_by_nid(Nid::COMMONNAME, san_dns)
            .unwrap();
        let leaf_name = leaf_name.build();

        let mut lb = X509Builder::new().unwrap();
        lb.set_version(2).unwrap();
        let mut lser = BigNum::new().unwrap();
        lser.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
        lb.set_serial_number(&lser.to_asn1_integer().unwrap())
            .unwrap();
        lb.set_subject_name(&leaf_name).unwrap();
        lb.set_issuer_name(&ca_name).unwrap();
        lb.set_pubkey(&leaf_key).unwrap();
        lb.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        lb.set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        lb.append_extension(&BasicConstraints::new().build().unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .dns(san_dns)
            .build(&lb.x509v3_context(Some(&ca_cert), None))
            .unwrap();
        lb.append_extension(&san).unwrap();
        lb.sign(&ca_key, MessageDigest::sha256()).unwrap();
        let leaf_cert = lb.build();

        (ca_cert, ca_pin, leaf_cert, leaf_key)
    }

    #[test]
    fn test_verify_peer_cert_by_name_wildcard_and_fingerprints_and_cache() {
        // 1. Fingerprint profiles & true randomness for `"random"` / `"randomized"`
        assert_eq!(
            BrowserFingerprint::from_config(Some("safari")),
            BrowserFingerprint::Safari
        );
        assert_eq!(
            BrowserFingerprint::from_config(Some("ios")),
            BrowserFingerprint::Safari
        );
        assert_eq!(
            BrowserFingerprint::from_config(Some("edge")),
            BrowserFingerprint::Edge
        );
        let mut sampled = HashSet::new();
        for _ in 0..64 {
            sampled.insert(BrowserFingerprint::from_config(Some("randomized")));
        }
        assert!(
            sampled.len() >= 2,
            "expected 'randomized' fingerprint to sample multiple browser profiles"
        );

        // 2. `SslConnector` (`SSL_CTX`) cache reuse
        let alpn = encode_alpn_wire(&["h2", "http/1.1"]).unwrap();
        let c1 = get_or_build_ssl_connector(BrowserFingerprint::Safari, &alpn).unwrap();
        let count_after_first = cached_ssl_connector_count();
        let c2 = get_or_build_ssl_connector(BrowserFingerprint::Safari, &alpn).unwrap();
        assert_eq!(cached_ssl_connector_count(), count_after_first);
        assert!(std::ptr::eq(c1.context(), c2.context()));

        // 3. `verifyPeerCertByName` with concrete leaf SAN `edge1.cdn.example.org` while SNI is `front.other.net`
        let (ca_cert, ca_pin, leaf_cert, _) = build_ca_and_leaf("edge1.cdn.example.org");
        let chain = vec![
            CertificateDer::from(leaf_cert.to_der().unwrap()),
            CertificateDer::from(ca_cert.to_der().unwrap()),
        ];

        // Without `verifyPeerCertByName`, SNI `front.other.net` fails against pinned CA!
        assert!(verify_cert_chain_der_by_names(&chain, "front.other.net", None, &[ca_pin]).is_err());

        // With `verifyPeerCertByName = "unrelated.org, *.cdn.example.org"`, wildcard pattern matches `edge1.cdn.example.org`!
        verify_cert_chain_der_by_names(
            &chain,
            "front.other.net",
            Some("unrelated.org, *.cdn.example.org"),
            &[ca_pin],
        )
        .expect("wildcard verifyPeerCertByName must accept single-label subdomain SAN");

        // Multi-level mismatch `*.example.org` MUST NOT match `edge1.cdn.example.org`!
        assert!(
            verify_cert_chain_der_by_names(
                &chain,
                "front.other.net",
                Some("*.example.org"),
                &[ca_pin]
            )
            .is_err()
        );

        // 4. `verifyPeerCertByName` when the certificate itself carries wildcard SAN `*.wild.example.org`
        let (w_ca, w_pin, w_leaf, _) = build_ca_and_leaf("*.wild.example.org");
        let w_chain = vec![
            CertificateDer::from(w_leaf.to_der().unwrap()),
            CertificateDer::from(w_ca.to_der().unwrap()),
        ];
        verify_cert_chain_der_by_names(
            &w_chain,
            "front.other.net",
            Some("*.wild.example.org"),
            &[w_pin],
        )
        .expect("wildcard verifyPeerCertByName must accept wildcard SAN cert");
        verify_cert_chain_der_by_names(
            &w_chain,
            "front.other.net",
            Some("node42.wild.example.org"),
            &[w_pin],
        )
        .expect("concrete subdomain in verifyPeerCertByName must match wildcard SAN cert");
    }

    fn parse_tls_client_hello_extensions(record: &[u8]) -> Vec<u16> {
        assert!(record.len() > 43 && record[0] == 0x16 && record[5] == 0x01);
        let body = &record[9..];
        let sid_len = body[34] as usize;
        let mut pos = 35 + sid_len;
        let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2 + cs_len;
        let comp_len = body[pos] as usize;
        pos += 1 + comp_len;
        let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let end = pos + ext_total;
        let mut exts = Vec::new();
        while pos + 4 <= end {
            let et = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let el = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4 + el;
            exts.push(et);
        }
        exts
    }

    #[tokio::test]
    async fn test_boring_safari_omits_session_ticket_and_firefox_random_never_emit_hybrid() {
        use sc_types::box_io_stream;
        use tokio::io::AsyncReadExt;

        let capture_hello = |fp_str: &'static str| async move {
            let (client_io, mut server_io) = tokio::io::duplex(16384);
            let target = TargetAddr::Domain("apple.example.org".into(), 443);
            let ts = TlsSettings {
                server_name: Some("apple.example.org".into()),
                fingerprint: Some(fp_str.into()),
                alpn: vec!["h2".into(), "http/1.1".into()],
                ..Default::default()
            };
            let jh = tokio::spawn(async move {
                let _ = connect_tls(box_io_stream(client_io), &target, Some(&ts), None, false).await;
            });
            let mut raw = vec![0u8; 4096];
            let n = server_io.read(&mut raw).await.unwrap();
            drop(server_io);
            let _ = jh.await;
            raw.truncate(n);
            parse_tls_client_hello_extensions(&raw)
        };

        for fp in ["safari", "ios"] {
            let exts = capture_hello(fp).await;
            assert!(
                !exts.contains(&0x0023),
                "{fp} ClientHello must NOT include session_ticket (0x0023): {exts:04x?}"
            );
            assert!(!exts.contains(&0xfe0d), "{fp} must not send ECH GREASE");
            assert!(!exts.contains(&0x44cd), "{fp} must not send ALPS");
            assert!(exts.contains(&0x001b), "{fp} must send zlib cert compression");
        }

        // `"firefox"` and `"random"` on BoringSSL must always emit GREASE-bearing native profiles
        // (`Chrome`/`Safari`/`Edge`), never a non-GREASE hybrid BoringSSL/NSS ClientHello.
        let is_grease = |v: u16| (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff);
        let ff_exts = capture_hello("firefox").await;
        assert!(
            ff_exts.iter().copied().any(is_grease),
            "firefox on BoringSSL must normalize to genuine GREASE Chrome profile"
        );
        for _ in 0..8 {
            let rnd_exts = capture_hello("random").await;
            assert!(
                rnd_exts.iter().copied().any(is_grease),
                "random on BoringSSL must never emit non-GREASE hybrid profile"
            );
        }
    }
}

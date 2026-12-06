use std::collections::VecDeque;
use std::io::{self, Read};
use std::mem::MaybeUninit;
use std::pin::Pin;
use std::ptr;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, AeadInPlace, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag as AesGcmTag};
use base64::Engine;
use boring::ec::{EcGroup, EcKey, PointConversionForm};
use boring::nid::Nid;
use boring_sys as ffi;
use bytes::Bytes;
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::{Signature, VerifyingKey};
use flate2::read::ZlibDecoder;
use hkdf::Hkdf;
use sc_types::config::RealitySettings;
use sc_types::{AsyncStream, BoxStream, DetachedRawTcp, ScError, Result, TargetAddr};
use hmac::{Hmac, Mac};
use http::{Request, Version};
use rand::seq::SliceRandom;
use rand::{Rng, RngCore};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::CertificateDer;
use sha2::{Digest, Sha256, Sha384, Sha512};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};

use crate::tls::{
    BrowserFingerprint, default_webpki_verifier, encode_alpn_wire,
    verify_cert_chain_der_with_verifier, verify_tls13_cert_verify_signature,
};

type HmacSha256 = Hmac<Sha256>;
type HmacSha384 = Hmac<Sha384>;
type HmacSha512 = Hmac<Sha512>;

const XRAY_VERSION: [u8; 4] = [26, 11, 9, 0];
const MAX_TLS_CIPHERTEXT_LEN: usize = 16384 + 256;
const MAX_TLS_PLAINTEXT_CHUNK: usize = 16384;
const MAX_HANDSHAKE_MSG_LEN: usize = 1 << 20; // 1 MiB cap
const REALITY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);
const SPIDER_H2_TIMEOUT: Duration = Duration::from_millis(2500);
const SPIDER_H1_TIMEOUT: Duration = Duration::from_secs(2);
const SPIDER_CLOSE_TIMEOUT: Duration = Duration::from_millis(500);
const SPIDER_MAX_READ_BYTES: usize = 16 * 1024;
const TLS_ALERT_BAD_CERTIFICATE: u8 = 42;
const TLS_ALERT_DECRYPT_ERROR: u8 = 51;

const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

// ============================================================================
// Public Entrypoint
// ============================================================================

pub async fn connect_reality(
    raw_stream: BoxStream,
    server: &TargetAddr,
    reality_settings: Option<&RealitySettings>,
    default_alpn: Option<&[&str]>,
    allow_vision_splice: bool,
) -> Result<BoxStream> {
    connect_reality_with_verifier(
        raw_stream,
        server,
        reality_settings,
        default_alpn,
        allow_vision_splice,
        default_webpki_verifier(),
    )
    .await
}

pub(crate) async fn connect_reality_with_verifier(
    raw_stream: BoxStream,
    server: &TargetAddr,
    reality_settings: Option<&RealitySettings>,
    default_alpn: Option<&[&str]>,
    allow_vision_splice: bool,
    webpki_verifier: &WebPkiServerVerifier,
) -> Result<BoxStream> {
    tokio::time::timeout(
        REALITY_HANDSHAKE_TIMEOUT,
        connect_reality_inner(
            raw_stream,
            server,
            reality_settings,
            default_alpn,
            allow_vision_splice,
            webpki_verifier,
        ),
    )
    .await
    .map_err(|_| ScError::Timeout)?
}

enum ServerCertAuth {
    Reality([u8; 32]),
    WebPkiFallback(CertificateDer<'static>),
}

async fn connect_reality_inner(
    mut raw_stream: BoxStream,
    server: &TargetAddr,
    reality_settings: Option<&RealitySettings>,
    default_alpn: Option<&[&str]>,
    allow_vision_splice: bool,
    webpki_verifier: &WebPkiServerVerifier,
) -> Result<BoxStream> {
    let settings = reality_settings
        .ok_or_else(|| ScError::Config("missing realitySettings for security=reality".into()))?;

    let server_pbk = decode_reality_public_key(settings.effective_public_key())?;
    let short_id = decode_short_id(&settings.short_id)?;
    let mldsa65_pub = match settings.mldsa65_verify.as_deref() {
        Some(s) if !s.trim().is_empty() => Some(decode_mldsa65_pubkey(s.trim())?),
        _ => None,
    };

    let sni_host = settings
        .server_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| server.host_str());

    let fp = BrowserFingerprint::from_config(settings.fingerprint.as_deref());
    let alpn_list: Vec<&str> = match default_alpn {
        Some(a) if !a.is_empty() => a.to_vec(),
        _ => vec!["h2", "http/1.1"],
    };
    let alpn_wire = encode_alpn_wire(&alpn_list)?;
    let has_h2 = alpn_list.iter().any(|p| p.eq_ignore_ascii_case("h2"));

    // 1. Ephemeral X25519 + ML-KEM-768 (+ optional P-256 for Firefox 148) keypairs.
    let mut x25519_priv_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut x25519_priv_bytes);
    let client_x25519_priv = X25519Secret::from(x25519_priv_bytes);
    let client_x25519_pub = X25519PublicKey::from(&client_x25519_priv);

    let (mlkem_pub_bytes, mlkem_priv) = generate_mlkem768_keypair()?;
    let p256_key = if fp == BrowserFingerprint::Firefox {
        Some(generate_p256_keypair()?)
    } else {
        None
    };

    // 2. Construct authentic Chrome 155 / Firefox 148 / Safari 18+ / Edge ClientHello with zeroed 32-byte SessionId.
    let mut random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut random);

    let mut client_hello = build_client_hello(
        fp,
        &sni_host,
        &random,
        &alpn_wire,
        has_h2,
        &mlkem_pub_bytes,
        client_x25519_pub.as_bytes(),
        p256_key.as_ref().map(|(_, pub_bytes)| pub_bytes.as_slice()),
    )?;

    // Verify exact SessionId offsets (`hello.Raw[38] == 0x20`, `hello.Raw[39..71] == [0; 32]`).
    debug_assert_eq!(client_hello[0], 0x01);
    debug_assert_eq!(client_hello[38], 0x20);
    debug_assert_eq!(&client_hello[39..71], &[0u8; 32]);

    // 3. REALITY ECDH + HKDF-SHA256 + AES-256-GCM seal into SessionId.
    let shared_secret = client_x25519_priv.diffie_hellman(&server_pbk);
    if shared_secret.as_bytes().iter().all(|&b| b == 0) {
        return Err(ScError::Tls(
            "REALITY: invalid low-order server public key".into(),
        ));
    }

    let hk = Hkdf::<Sha256>::new(Some(&random[0..20]), shared_secret.as_bytes());
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key)
        .map_err(|_| ScError::Tls("REALITY: HKDF expand failed".into()))?;

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    let mut auth_plaintext = [0u8; 16];
    auth_plaintext[0..4].copy_from_slice(&XRAY_VERSION);
    auth_plaintext[4..8].copy_from_slice(&now_secs.to_be_bytes());
    auth_plaintext[8..16].copy_from_slice(&short_id);

    let auth_cipher = Aes256Gcm::new_from_slice(&auth_key)
        .map_err(|_| ScError::Tls("REALITY: AES-256-GCM init failed".into()))?;
    let auth_nonce = Nonce::from_slice(&random[20..32]);
    let sealed_session_id = auth_cipher
        .encrypt(
            auth_nonce,
            Payload {
                msg: &auth_plaintext,
                aad: &client_hello, // SessionId[39..71] is all zeros here!
            },
        )
        .map_err(|_| ScError::Tls("REALITY: SessionId encryption failed".into()))?;
    debug_assert_eq!(sealed_session_id.len(), 32);
    client_hello[39..71].copy_from_slice(&sealed_session_id);

    // 4. Transmit ClientHello record (`0x16 0x03 0x01 <u16 len>`).
    let ch_len = u16::try_from(client_hello.len())
        .map_err(|_| ScError::Tls("REALITY: ClientHello too large".into()))?;
    let mut ch_record = Vec::with_capacity(5 + client_hello.len());
    ch_record.extend_from_slice(&[0x16, 0x03, 0x01, (ch_len >> 8) as u8, (ch_len & 0xff) as u8]);
    ch_record.extend_from_slice(&client_hello);

    raw_stream
        .write_all(&ch_record)
        .await
        .map_err(ScError::Io)?;
    raw_stream.flush().await.map_err(ScError::Io)?;

    // 5. Read ServerHello record.
    let mut raw_read_buf = VecDeque::with_capacity(16384);
    let server_hello_raw = read_server_hello(&mut raw_stream, &mut raw_read_buf).await?;
    let parsed_sh = parse_server_hello(&server_hello_raw)?;

    // 6. Compute DHE / X25519MLKEM768 shared secret and TLS 1.3 handshake secrets.
    let dhe_secret = match parsed_sh.key_share_group {
        0x11ec => {
            if parsed_sh.key_share_data.len() != 1088 + 32 {
                return Err(ScError::Tls(format!(
                    "REALITY: invalid X25519MLKEM768 server share length {}",
                    parsed_sh.key_share_data.len()
                )));
            }
            let mlkem_ss = decapsulate_mlkem768(&mlkem_priv, &parsed_sh.key_share_data[..1088])?;
            let mut srv_x_bytes = [0u8; 32];
            srv_x_bytes.copy_from_slice(&parsed_sh.key_share_data[1088..1120]);
            let srv_x_pub = X25519PublicKey::from(srv_x_bytes);
            let x25519_ss = client_x25519_priv.diffie_hellman(&srv_x_pub);
            if x25519_ss.as_bytes().iter().all(|&b| b == 0) {
                return Err(ScError::Tls("REALITY: invalid server X25519 share".into()));
            }
            // Exact BoringSSL / RFC concatenation: `mlkem_ss (32B) || x25519_ss (32B)`.
            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(&mlkem_ss);
            combined.extend_from_slice(x25519_ss.as_bytes());
            combined
        }
        0x001d => {
            if parsed_sh.key_share_data.len() != 32 {
                return Err(ScError::Tls(format!(
                    "REALITY: invalid X25519 server share length {}",
                    parsed_sh.key_share_data.len()
                )));
            }
            let mut srv_x_bytes = [0u8; 32];
            srv_x_bytes.copy_from_slice(&parsed_sh.key_share_data);
            let srv_x_pub = X25519PublicKey::from(srv_x_bytes);
            let x25519_ss = client_x25519_priv.diffie_hellman(&srv_x_pub);
            if x25519_ss.as_bytes().iter().all(|&b| b == 0) {
                return Err(ScError::Tls("REALITY: invalid server X25519 share".into()));
            }
            x25519_ss.as_bytes().to_vec()
        }
        0x0017 => {
            let Some((ref ec_priv, _)) = p256_key else {
                return Err(ScError::Tls(
                    "REALITY: server selected unadvertised P-256 group".into(),
                ));
            };
            compute_p256_ecdh(ec_priv, &parsed_sh.key_share_data)?
        }
        other => {
            return Err(ScError::Tls(format!(
                "REALITY: unsupported server key_share group 0x{other:04x}"
            )));
        }
    };

    let suite = Tls13Suite::from_id(parsed_sh.cipher_suite)?;
    let mut transcript = TranscriptHash::new(suite.hash_alg());
    transcript.update(&client_hello);
    transcript.update(&server_hello_raw);

    let zeros_hash = vec![0u8; suite.hash_len()];
    let empty_hash = transcript.empty_hash();
    let early_secret = suite.hkdf_extract(&zeros_hash, &zeros_hash);
    let derived_0 = suite.derive_secret(&early_secret, b"derived", &empty_hash)?;
    let handshake_secret = suite.hkdf_extract(&derived_0, &dhe_secret);

    let ch_sh_hash = transcript.current_hash();
    let c_hs_traffic = suite.derive_secret(&handshake_secret, b"c hs traffic", &ch_sh_hash)?;
    let s_hs_traffic = suite.derive_secret(&handshake_secret, b"s hs traffic", &ch_sh_hash)?;

    let mut s_hs_cipher = RecordCipher::new(suite, &s_hs_traffic)?;
    let mut c_hs_cipher = RecordCipher::new(suite, &c_hs_traffic)?;

    // 7. Decrypt & verify Server Handshake Flight:
    //    EncryptedExtensions (8) -> [CertificateRequest (13)] -> Certificate (11) / CompressedCertificate (25)
    //    -> CertificateVerify (15) -> Finished (20).
    let mut hs_buf: VecDeque<u8> = VecDeque::new();
    let mut negotiated_alpn: Option<Vec<u8>> = None;
    let mut server_auth: Option<ServerCertAuth> = None;
    let mut got_encrypted_extensions = false;
    let mut got_cert_request = false;
    let mut got_cert_verify = false;

    loop {
        let (msg_type, full_msg) = read_next_encrypted_handshake_msg(
            &mut raw_stream,
            &mut raw_read_buf,
            &mut hs_buf,
            &mut s_hs_cipher,
        )
        .await?;
        let body = &full_msg[4..];

        match msg_type {
            8 => {
                // EncryptedExtensions
                if got_encrypted_extensions {
                    return Err(ScError::Tls(
                        "REALITY: duplicate EncryptedExtensions".into(),
                    ));
                }
                got_encrypted_extensions = true;
                negotiated_alpn = parse_encrypted_extensions_alpn(body)?;
                transcript.update(&full_msg);
            }
            13 => {
                // CertificateRequest (possible if server fell back to a real target)
                got_cert_request = true;
                transcript.update(&full_msg);
            }
            11 | 25 => {
                // Certificate (11) or CompressedCertificate (25)
                if !got_encrypted_extensions || server_auth.is_some() {
                    return Err(ScError::Tls(
                        "REALITY: unexpected Certificate message order".into(),
                    ));
                }
                // Transcript ALWAYS hashes the wire handshake message (`CompressedCertificate` if 25).
                transcript.update(&full_msg);

                let cert_msg_body = if msg_type == 25 {
                    decompress_certificate_message(body)?
                } else {
                    body.to_vec()
                };

                let peer_certs = extract_cert_chain_der(&cert_msg_body)?;
                match verify_reality_leaf_cert(
                    peer_certs[0].as_ref(),
                    &auth_key,
                    mldsa65_pub.as_deref(),
                    &client_hello,
                    &server_hello_raw,
                ) {
                    Ok(ed_pub) => {
                        server_auth = Some(ServerCertAuth::Reality(ed_pub));
                    }
                    Err(_) => {
                        // Temporary REALITY cert check failed: distinguish genuine `dest` fallback
                        // (valid WebPKI certificate for `sni_host`) from active MITM / fake cert!
                        if verify_cert_chain_der_with_verifier(
                            &peer_certs,
                            &sni_host,
                            None,
                            &[],
                            webpki_verifier,
                        )
                        .is_ok()
                        {
                            server_auth =
                                Some(ServerCertAuth::WebPkiFallback(peer_certs[0].clone()));
                        } else {
                            send_encrypted_fatal_alert_and_close(
                                &mut raw_stream,
                                &mut c_hs_cipher,
                                TLS_ALERT_BAD_CERTIFICATE,
                            )
                            .await;
                            return Err(ScError::Tls(
                                "REALITY: server cert verification failed (bad_certificate)".into(),
                            ));
                        }
                    }
                }
            }
            15 => {
                // CertificateVerify
                let Some(ref auth) = server_auth else {
                    return Err(ScError::Tls(
                        "REALITY: CertificateVerify before Certificate".into(),
                    ));
                };
                if got_cert_verify {
                    return Err(ScError::Tls("REALITY: duplicate CertificateVerify".into()));
                }
                let th_before_cv = transcript.current_hash();
                match auth {
                    ServerCertAuth::Reality(ed_pub) => {
                        if let Err(e) =
                            verify_tls13_ed25519_cert_verify(body, ed_pub, &th_before_cv)
                        {
                            send_encrypted_fatal_alert_and_close(
                                &mut raw_stream,
                                &mut c_hs_cipher,
                                TLS_ALERT_DECRYPT_ERROR,
                            )
                            .await;
                            return Err(e);
                        }
                    }
                    ServerCertAuth::WebPkiFallback(leaf_cert) => {
                        if verify_tls13_cert_verify_signature(
                            leaf_cert.as_ref(),
                            body,
                            &th_before_cv,
                        )
                        .is_err()
                        {
                            send_encrypted_fatal_alert_and_close(
                                &mut raw_stream,
                                &mut c_hs_cipher,
                                TLS_ALERT_BAD_CERTIFICATE,
                            )
                            .await;
                            return Err(ScError::Tls(
                                "REALITY: server cert verification failed (invalid fallback CertificateVerify)".into(),
                            ));
                        }
                    }
                }
                got_cert_verify = true;
                transcript.update(&full_msg);
            }
            20 => {
                // Server Finished
                if !got_cert_verify {
                    send_encrypted_fatal_alert_and_close(
                        &mut raw_stream,
                        &mut c_hs_cipher,
                        TLS_ALERT_BAD_CERTIFICATE,
                    )
                    .await;
                    return Err(ScError::Tls(
                        "REALITY: server cert verification failed".into(),
                    ));
                }
                let finished_key =
                    suite.hkdf_expand_label(&s_hs_traffic, b"finished", b"", suite.hash_len())?;
                let th_before_fin = transcript.current_hash();
                let expected_verify = suite.hmac_sign(&finished_key, &th_before_fin);
                if !constant_time_eq(body, &expected_verify) {
                    send_encrypted_fatal_alert_and_close(
                        &mut raw_stream,
                        &mut c_hs_cipher,
                        TLS_ALERT_DECRYPT_ERROR,
                    )
                    .await;
                    return Err(ScError::Tls(
                        "REALITY: server Finished verification failed".into(),
                    ));
                }
                transcript.update(&full_msg);
                break;
            }
            other => {
                return Err(ScError::Tls(format!(
                    "REALITY: unexpected handshake message type {other}"
                )));
            }
        }
    }

    if !hs_buf.is_empty() {
        return Err(ScError::Tls(
            "REALITY: unexpected trailing bytes in handshake record after Server Finished".into(),
        ));
    }

    // 8. Derive Master Secret & Application Traffic Secrets (`c ap traffic`, `s ap traffic`)
    //    using the transcript up to Server Finished (`ClientHello..server Finished`).
    let derived_1 = suite.derive_secret(&handshake_secret, b"derived", &empty_hash)?;
    let master_secret = suite.hkdf_extract(&derived_1, &zeros_hash);
    let ch_sfin_hash = transcript.current_hash();
    let c_ap_traffic = suite.derive_secret(&master_secret, b"c ap traffic", &ch_sfin_hash)?;
    let s_ap_traffic = suite.derive_secret(&master_secret, b"s ap traffic", &ch_sfin_hash)?;

    let read_cipher = RecordCipher::new(suite, &s_ap_traffic)?;
    let write_cipher = RecordCipher::new(suite, &c_ap_traffic)?;

    // 9. Send Client dummy `ChangeCipherSpec` + [empty Certificate if requested] + Encrypted Client `Finished`.
    let mut client_flight = Vec::with_capacity(128);
    // Dummy ChangeCipherSpec (`0x14 0x03 0x03 0x00 0x01 0x01`)
    client_flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

    if got_cert_request {
        // Empty TLS 1.3 Certificate message (`type=11, len=4, context_len=0, cert_list_len=0`)
        let empty_cert_msg = [11u8, 0, 0, 4, 0, 0, 0, 0];
        transcript.update(&empty_cert_msg);
        let enc_cert = c_hs_cipher.encrypt_record(0x16, &empty_cert_msg)?;
        client_flight.extend_from_slice(&enc_cert);
    }

    let c_fin_key = suite.hkdf_expand_label(&c_hs_traffic, b"finished", b"", suite.hash_len())?;
    let th_for_cfin = transcript.current_hash();
    let c_verify_data = suite.hmac_sign(&c_fin_key, &th_for_cfin);
    let c_fin_len = c_verify_data.len() as u32;
    let mut c_fin_msg = Vec::with_capacity(4 + c_verify_data.len());
    c_fin_msg.push(20); // Finished
    c_fin_msg.push(((c_fin_len >> 16) & 0xff) as u8);
    c_fin_msg.push(((c_fin_len >> 8) & 0xff) as u8);
    c_fin_msg.push((c_fin_len & 0xff) as u8);
    c_fin_msg.extend_from_slice(&c_verify_data);

    let enc_client_fin = c_hs_cipher.encrypt_record(0x16, &c_fin_msg)?;
    client_flight.extend_from_slice(&enc_client_fin);

    raw_stream
        .write_all(&client_flight)
        .await
        .map_err(ScError::Io)?;
    raw_stream.flush().await.map_err(ScError::Io)?;

    let is_fallback = matches!(server_auth, Some(ServerCertAuth::WebPkiFallback(_)));

    let mut tls_stream = RealityTlsStream {
        raw_stream: Some(raw_stream),
        raw_read_buf,
        plain_read_buf: VecDeque::with_capacity(16384),
        post_hs_buf: VecDeque::new(),
        suite,
        s_ap_traffic,
        read_cipher,
        write_cipher,
        pending_write_record: Vec::new(),
        pending_write_pos: 0,
        pending_plain_len: None,
        shutdown_sent: false,
        eof_received: false,
        negotiated_alpn,
        can_vision_splice: allow_vision_splice && !is_fallback,
        vision_read_bypass: false,
        vision_write_bypass: false,
    };

    if is_fallback {
        let spider_raw = settings
            .spider_x
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("/");
        let spider_path = if spider_raw.starts_with('/') {
            spider_raw.to_string()
        } else {
            format!("/{spider_raw}")
        };

        perform_spider_x_crawl(&mut tls_stream, &sni_host, &spider_path, fp).await;
        return Err(ScError::Tls(
            "REALITY server fell back to dest (spiderX completed)".into(),
        ));
    }

    Ok(Box::new(tls_stream))
}

async fn send_encrypted_fatal_alert_and_close(
    raw_stream: &mut BoxStream,
    c_hs_cipher: &mut RecordCipher,
    alert_desc: u8,
) {
    if let Ok(alert_rec) = c_hs_cipher.encrypt_record(0x15, &[0x02, alert_desc]) {
        let mut wire = Vec::with_capacity(6 + alert_rec.len());
        wire.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        wire.extend_from_slice(&alert_rec);
        let _ = tokio::time::timeout(SPIDER_CLOSE_TIMEOUT, async {
            let _ = raw_stream.write_all(&wire).await;
            let _ = raw_stream.flush().await;
            let _ = raw_stream.shutdown().await;
        })
        .await;
    }
}

struct MutStreamRef<'a>(&'a mut RealityTlsStream);

impl AsyncRead for MutStreamRef<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for MutStreamRef<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Do not tear down the underlying TLS session inside `h2_conn` drop;
        // explicit `close_notify` is sent right after the spiderX crawl completes.
        let _ = cx;
        Poll::Ready(Ok(()))
    }
}

async fn perform_spider_x_crawl(
    tls_stream: &mut RealityTlsStream,
    sni_host: &str,
    spider_path: &str,
    fp: BrowserFingerprint,
) {
    let ua = fp.user_agent();
    let is_h2 = tls_stream
        .negotiated_alpn()
        .is_some_and(|p| p.eq_ignore_ascii_case(b"h2"));

    if is_h2 {
        let _ = tokio::time::timeout(SPIDER_H2_TIMEOUT, async {
            let mut h2_builder = h2::client::Builder::new();
            h2_builder
                .initial_window_size(512 * 1024)
                .initial_connection_window_size(2 * 1024 * 1024);

            let uri = format!("https://{sni_host}{spider_path}");
            let Ok(req) = Request::builder()
                .method("GET")
                .version(Version::HTTP_2)
                .uri(&uri)
                .header("user-agent", ua)
                .header(
                    "accept",
                    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                )
                .header("accept-language", "en-US,en;q=0.9")
                .body(())
            else {
                return;
            };

            let Ok((send_req, mut h2_conn)) =
                h2_builder.handshake::<_, Bytes>(MutStreamRef(tls_stream)).await
            else {
                return;
            };

            let crawl_fut = async move {
                let Ok(mut ready) = send_req.ready().await else {
                    return;
                };
                let Ok((resp_fut, _send_stream)) = ready.send_request(req, true) else {
                    return;
                };
                let Ok(resp) = resp_fut.await else {
                    return;
                };
                let mut body = resp.into_body();
                let mut total_read = 0usize;
                while total_read < SPIDER_MAX_READ_BYTES {
                    match body.data().await {
                        Some(Ok(chunk)) => {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            total_read += chunk.len();
                        }
                        _ => break,
                    }
                }
            };

            tokio::select! {
                _ = crawl_fut => {}
                _ = &mut h2_conn => {}
            }
        })
        .await;
    } else {
        let _ = tokio::time::timeout(SPIDER_H1_TIMEOUT, async {
            let req = format!(
                "GET {spider_path} HTTP/1.1\r\nHost: {sni_host}\r\nUser-Agent: {ua}\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9\r\nConnection: close\r\n\r\n"
            );
            if tls_stream.write_all(req.as_bytes()).await.is_err() {
                return;
            }
            let _ = tls_stream.flush().await;
            let mut total = 0usize;
            let mut buf = [0u8; 4096];
            while total < SPIDER_MAX_READ_BYTES {
                let rem = (SPIDER_MAX_READ_BYTES - total).min(buf.len());
                match tls_stream.read(&mut buf[..rem]).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => total += n,
                }
            }
        })
        .await;
    }

    let _ = tokio::time::timeout(SPIDER_CLOSE_TIMEOUT, tls_stream.shutdown()).await;
}

// ============================================================================
// `RealityTlsStream` (`AsyncRead + AsyncWrite + AsyncStream`)
// ============================================================================

pub struct RealityTlsStream {
    raw_stream: Option<BoxStream>,
    raw_read_buf: VecDeque<u8>,
    plain_read_buf: VecDeque<u8>,
    post_hs_buf: VecDeque<u8>,
    suite: Tls13Suite,
    s_ap_traffic: Vec<u8>,
    read_cipher: RecordCipher,
    write_cipher: RecordCipher,
    pending_write_record: Vec<u8>,
    pending_write_pos: usize,
    pending_plain_len: Option<usize>,
    shutdown_sent: bool,
    eof_received: bool,
    negotiated_alpn: Option<Vec<u8>>,
    can_vision_splice: bool,
    vision_read_bypass: bool,
    vision_write_bypass: bool,
}

impl RealityTlsStream {
    fn poll_flush_pending_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_write_pos < self.pending_write_record.len() {
            let Some(raw) = self.raw_stream.as_mut() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "REALITY stream already detached",
                )));
            };
            match Pin::new(raw).poll_write(cx, &self.pending_write_record[self.pending_write_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.pending_write_record.clear();
                    self.pending_write_pos = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    self.pending_write_record.clear();
                    self.pending_write_pos = 0;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "REALITY underlying write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.pending_write_pos += n;
                }
            }
        }
        self.pending_write_record.clear();
        self.pending_write_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn handle_post_handshake_bytes(&mut self, data: &[u8]) -> io::Result<()> {
        self.post_hs_buf.extend(data);
        while self.post_hs_buf.len() >= 4 {
            let msg_type = self.post_hs_buf[0];
            let msg_len = ((self.post_hs_buf[1] as usize) << 16)
                | ((self.post_hs_buf[2] as usize) << 8)
                | (self.post_hs_buf[3] as usize);
            if msg_len > MAX_HANDSHAKE_MSG_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "REALITY post-handshake message too large",
                ));
            }
            if self.post_hs_buf.len() < 4 + msg_len {
                break;
            }
            self.post_hs_buf.drain(..4 + msg_len);
            match msg_type {
                4 => {
                    // RFC 8446 §4.6.1 NewSessionTicket: silently ignore.
                }
                24 => {
                    // RFC 8446 §4.6.3 KeyUpdate: advance server application traffic secret.
                    let next_secret = self
                        .suite
                        .hkdf_expand_label(
                            &self.s_ap_traffic,
                            b"traffic upd",
                            b"",
                            self.suite.hash_len(),
                        )
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    self.read_cipher = RecordCipher::new(self.suite, &next_secret)
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    self.s_ap_traffic = next_secret;
                }
                _ => {
                    // Ignore unknown post-handshake message cleanly.
                }
            }
        }
        Ok(())
    }
}

impl AsyncRead for RealityTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if self.vision_read_bypass {
            let Some(raw) = self.raw_stream.as_mut() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "REALITY stream detached",
                )));
            };
            return Pin::new(raw).poll_read(cx, buf);
        }

        loop {
            if !self.plain_read_buf.is_empty() {
                let take = buf.remaining().min(self.plain_read_buf.len());
                let (front, back) = self.plain_read_buf.as_slices();
                if take <= front.len() {
                    buf.put_slice(&front[..take]);
                } else {
                    buf.put_slice(front);
                    buf.put_slice(&back[..take - front.len()]);
                }
                self.plain_read_buf.drain(..take);
                return Poll::Ready(Ok(()));
            }

            if self.eof_received {
                return Poll::Ready(Ok(()));
            }

            // Ensure we have a complete TLS record in `raw_read_buf`.
            let needed = if self.raw_read_buf.len() >= 5 {
                let rec_len =
                    u16::from_be_bytes([self.raw_read_buf[3], self.raw_read_buf[4]]) as usize;
                if rec_len > MAX_TLS_CIPHERTEXT_LEN {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("TLS 1.3 record length {rec_len} exceeds RFC 8446 limit"),
                    )));
                }
                5 + rec_len
            } else {
                5
            };

            if self.raw_read_buf.len() < needed {
                let Some(raw) = self.raw_stream.as_mut() else {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "REALITY stream detached",
                    )));
                };
                let mut tmp = [0u8; 8192];
                let mut rbuf = ReadBuf::new(&mut tmp);
                match Pin::new(raw).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let filled = rbuf.filled();
                        if filled.is_empty() {
                            if self.raw_read_buf.is_empty() {
                                self.eof_received = true;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated TLS 1.3 record before EOF",
                            )));
                        }
                        self.raw_read_buf.extend(filled);
                        continue;
                    }
                }
            }

            // Now ensure full `5 + rec_len` bytes are buffered before decrypting in-place.
            let rec_len = u16::from_be_bytes([self.raw_read_buf[3], self.raw_read_buf[4]]) as usize;
            if rec_len > MAX_TLS_CIPHERTEXT_LEN {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("TLS 1.3 record length {rec_len} exceeds RFC 8446 limit"),
                )));
            }
            let total_rec_len = 5 + rec_len;
            if self.raw_read_buf.len() < total_rec_len {
                continue;
            }

            let outer_type = self.raw_read_buf[0];
            match outer_type {
                0x14 => {
                    // Dummy ChangeCipherSpec: skip.
                    self.raw_read_buf.drain(..total_rec_len);
                    continue;
                }
                0x15 => {
                    let is_close_notify = rec_len >= 2 && self.raw_read_buf[6] == 0;
                    if is_close_notify {
                        self.raw_read_buf.drain(..total_rec_len);
                        self.eof_received = true;
                        return Poll::Ready(Ok(()));
                    }
                    let contig = self.raw_read_buf.make_contiguous();
                    let body_dbg = contig[5..total_rec_len].to_vec();
                    self.raw_read_buf.drain(..total_rec_len);
                    return Poll::Ready(Err(io::Error::other(format!(
                        "REALITY received unencrypted TLS alert: {body_dbg:?}"
                    ))));
                }
                0x17 => {
                    // Decrypt in-place over `VecDeque::make_contiguous()` with 0 Vec allocations!
                    let me = &mut *self;
                    let contig = me.raw_read_buf.make_contiguous();
                    let hdr: [u8; 5] = [contig[0], contig[1], contig[2], contig[3], contig[4]];
                    let decrypt_res = me
                        .read_cipher
                        .decrypt_record_in_place(&hdr, &mut contig[5..total_rec_len]);
                    let (inner_type, plain_len) = match decrypt_res {
                        Ok((it, slice)) => (it, slice.len()),
                        Err(e) => {
                            me.raw_read_buf.drain(..total_rec_len);
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                    };

                    match inner_type {
                        0x17 => {
                            if plain_len == 0 {
                                me.raw_read_buf.drain(..total_rec_len);
                                continue;
                            }
                            let contig_after = me.raw_read_buf.make_contiguous();
                            let content = &contig_after[5..5 + plain_len];
                            let direct = buf.remaining().min(content.len());
                            buf.put_slice(&content[..direct]);
                            if direct < content.len() {
                                me.plain_read_buf.extend(&content[direct..]);
                            }
                            me.raw_read_buf.drain(..total_rec_len);
                            return Poll::Ready(Ok(()));
                        }
                        0x16 => {
                            let contig_after = me.raw_read_buf.make_contiguous();
                            let hs_bytes = contig_after[5..5 + plain_len].to_vec();
                            me.raw_read_buf.drain(..total_rec_len);
                            self.handle_post_handshake_bytes(&hs_bytes)?;
                            continue;
                        }
                        0x15 => {
                            let contig_after = me.raw_read_buf.make_contiguous();
                            let content = &contig_after[5..5 + plain_len];
                            if content.len() >= 2 && content[1] == 0 {
                                me.raw_read_buf.drain(..total_rec_len);
                                self.eof_received = true;
                                return Poll::Ready(Ok(()));
                            }
                            let alert_copy = content.to_vec();
                            me.raw_read_buf.drain(..total_rec_len);
                            return Poll::Ready(Err(io::Error::other(format!(
                                "REALITY received encrypted TLS alert: {alert_copy:?}"
                            ))));
                        }
                        other => {
                            me.raw_read_buf.drain(..total_rec_len);
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected TLS 1.3 inner content type 0x{other:02x}"),
                            )));
                        }
                    }
                }
                other => {
                    self.raw_read_buf.drain(..total_rec_len);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS outer record type 0x{other:02x}"),
                    )));
                }
            }
        }
    }
}

impl AsyncWrite for RealityTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.pending_write_record.is_empty() {
            match self.poll_flush_pending_record(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.pending_plain_len = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    if let Some(n) = self.pending_plain_len.take() {
                        return Poll::Ready(Ok(n));
                    }
                }
            }
        } else if let Some(n) = self.pending_plain_len.take() {
            // `poll_flush` completed flushing the pending ciphertext record in between `poll_write` calls.
            return Poll::Ready(Ok(n));
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if self.vision_write_bypass {
            let Some(raw) = self.raw_stream.as_mut() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "REALITY stream detached",
                )));
            };
            return Pin::new(raw).poll_write(cx, buf);
        }

        let chunk_len = buf.len().min(MAX_TLS_PLAINTEXT_CHUNK);
        let me = &mut *self;
        me.write_cipher
            .encrypt_record_into(0x17, &buf[..chunk_len], &mut me.pending_write_record)
            .map_err(|e| io::Error::other(e.to_string()))?;
        me.pending_write_pos = 0;

        match self.poll_flush_pending_record(cx) {
            Poll::Pending => {
                self.pending_plain_len = Some(chunk_len);
                Poll::Pending
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(chunk_len)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.pending_write_record.is_empty() {
            match self.poll_flush_pending_record(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.pending_plain_len = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    // Keep `self.pending_plain_len` intact so a resumed `poll_write` reports `Ok(n)`
                    // without encrypting the same slice a second time!
                }
            }
        }
        let Some(raw) = self.raw_stream.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(raw).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown_sent && self.raw_stream.is_some() {
            if !self.pending_write_record.is_empty() {
                match self.poll_flush_pending_record(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
            }
            // Send encrypted TLS 1.3 `close_notify` alert (`[0x01, 0x00]`, inner type `0x15`).
            let me = &mut *self;
            if me
                .write_cipher
                .encrypt_record_into(0x15, &[0x01, 0x00], &mut me.pending_write_record)
                .is_ok()
            {
                me.pending_write_pos = 0;
                me.pending_plain_len = None;
            }
            self.shutdown_sent = true;
        }

        if !self.pending_write_record.is_empty() {
            match self.poll_flush_pending_record(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }

        let Some(raw) = self.raw_stream.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(raw).poll_shutdown(cx)
    }
}

impl AsyncStream for RealityTlsStream {
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.negotiated_alpn.as_deref()
    }

    fn supports_vision_splice(&self) -> bool {
        self.can_vision_splice && self.raw_stream.is_some()
    }

    fn enable_vision_read_bypass(&mut self) -> Option<(Vec<u8>, Vec<u8>)> {
        if !self.can_vision_splice || self.vision_read_bypass || self.raw_stream.is_none() {
            return None;
        }
        let pending_plaintext: Vec<u8> = self.plain_read_buf.drain(..).collect();
        let pending_raw_ciphertext: Vec<u8> = self.raw_read_buf.drain(..).collect();
        // Free outer TLS record buffers (~32 KiB saved per spliced connection under 49 MiB cap).
        self.plain_read_buf = VecDeque::new();
        self.raw_read_buf = VecDeque::new();
        self.post_hs_buf = VecDeque::new();
        self.s_ap_traffic = Vec::new();
        self.vision_read_bypass = true;
        Some((pending_plaintext, pending_raw_ciphertext))
    }

    fn enable_vision_write_bypass(&mut self) -> bool {
        if !self.can_vision_splice || self.vision_write_bypass || self.raw_stream.is_none() {
            return false;
        }
        if self.pending_write_record.is_empty() {
            self.pending_write_record = Vec::new();
        }
        self.vision_write_bypass = true;
        self.shutdown_sent = true;
        true
    }

    fn try_detach_for_vision(&mut self) -> Option<DetachedRawTcp> {
        if !self.can_vision_splice {
            return None;
        }
        let raw_stream = self.raw_stream.take()?;
        let pending_plaintext: Vec<u8> = self.plain_read_buf.drain(..).collect();
        let pending_raw_ciphertext: Vec<u8> = self.raw_read_buf.drain(..).collect();
        self.plain_read_buf = VecDeque::new();
        self.raw_read_buf = VecDeque::new();
        self.post_hs_buf = VecDeque::new();
        self.pending_write_record = Vec::new();
        self.s_ap_traffic = Vec::new();
        self.can_vision_splice = false;

        Some(DetachedRawTcp {
            pending_plaintext,
            pending_raw_ciphertext,
            raw_stream,
        })
    }
}

// ============================================================================
// BoringSSL `ML-KEM-768` & `P-256` & `ML-DSA-65` Helpers
// ============================================================================

struct MlKem768KeyHolder(ffi::MLKEM768_private_key);

// SAFETY: `ffi::MLKEM768_private_key` is a plain value struct of coefficient arrays with no interior pointers.
unsafe impl Send for MlKem768KeyHolder {}
unsafe impl Sync for MlKem768KeyHolder {}

fn generate_mlkem768_keypair() -> Result<([u8; 1184], MlKem768KeyHolder)> {
    unsafe {
        ffi::init();
        let mut gen_pub = [0u8; 1184];
        let mut seed = [0u8; 64];
        let mut priv_key: MaybeUninit<ffi::MLKEM768_private_key> = MaybeUninit::uninit();
        ffi::MLKEM768_generate_key(
            gen_pub.as_mut_ptr(),
            seed.as_mut_ptr(),
            priv_key.as_mut_ptr(),
        );
        let priv_key = priv_key.assume_init();

        // Also derive & marshal public key via `MLKEM768_public_from_private` + `MLKEM768_marshal_public_key`.
        let mut pub_struct: MaybeUninit<ffi::MLKEM768_public_key> = MaybeUninit::uninit();
        ffi::MLKEM768_public_from_private(pub_struct.as_mut_ptr(), &priv_key);
        let pub_struct = pub_struct.assume_init();

        let mut marshaled_pub = [0u8; 1184];
        let mut cbb: MaybeUninit<ffi::CBB> = MaybeUninit::uninit();
        if ffi::CBB_init_fixed(
            cbb.as_mut_ptr(),
            marshaled_pub.as_mut_ptr(),
            marshaled_pub.len(),
        ) != 1
        {
            return Err(ScError::Tls("MLKEM768 CBB_init_fixed failed".into()));
        }
        let mut cbb = cbb.assume_init();
        if ffi::MLKEM768_marshal_public_key(&mut cbb, &pub_struct) != 1 {
            return Err(ScError::Tls("MLKEM768_marshal_public_key failed".into()));
        }
        debug_assert_eq!(gen_pub, marshaled_pub);

        Ok((marshaled_pub, MlKem768KeyHolder(priv_key)))
    }
}

fn decapsulate_mlkem768(priv_key: &MlKem768KeyHolder, ciphertext: &[u8]) -> Result<[u8; 32]> {
    if ciphertext.len() != 1088 {
        return Err(ScError::Tls(format!(
            "MLKEM768 ciphertext invalid length: {}",
            ciphertext.len()
        )));
    }
    let mut shared_secret = [0u8; 32];
    let ok = unsafe {
        ffi::MLKEM768_decap(
            shared_secret.as_mut_ptr(),
            ciphertext.as_ptr(),
            ciphertext.len(),
            &priv_key.0,
        )
    };
    if ok != 1 {
        return Err(ScError::Tls("MLKEM768_decap failed".into()));
    }
    Ok(shared_secret)
}

fn generate_p256_keypair() -> Result<(EcKey<boring::pkey::Private>, Vec<u8>)> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|e| ScError::Tls(format!("P-256 group init failed: {e}")))?;
    let key =
        EcKey::generate(&group).map_err(|e| ScError::Tls(format!("P-256 keygen failed: {e}")))?;
    let mut ctx = boring::bn::BigNumContext::new()
        .map_err(|e| ScError::Tls(format!("BigNumContext failed: {e}")))?;
    let pub_bytes = key
        .public_key()
        .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
        .map_err(|e| ScError::Tls(format!("P-256 public point marshal failed: {e}")))?;
    Ok((key, pub_bytes))
}

fn compute_p256_ecdh(
    priv_key: &EcKey<boring::pkey::Private>,
    peer_point_bytes: &[u8],
) -> Result<Vec<u8>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|e| ScError::Tls(format!("P-256 group init failed: {e}")))?;
    let mut ctx = boring::bn::BigNumContext::new()
        .map_err(|e| ScError::Tls(format!("BigNumContext failed: {e}")))?;
    let peer_point = boring::ec::EcPoint::from_bytes(&group, peer_point_bytes, &mut ctx)
        .map_err(|e| ScError::Tls(format!("invalid P-256 server point: {e}")))?;
    let peer_ec = EcKey::from_public_key(&group, &peer_point)
        .map_err(|e| ScError::Tls(format!("P-256 peer EcKey failed: {e}")))?;
    let pkey_priv = boring::pkey::PKey::from_ec_key(priv_key.clone())
        .map_err(|e| ScError::Tls(format!("P-256 PKey priv failed: {e}")))?;
    let pkey_peer = boring::pkey::PKey::from_ec_key(peer_ec)
        .map_err(|e| ScError::Tls(format!("P-256 PKey peer failed: {e}")))?;
    let mut deriver = boring::derive::Deriver::new(&pkey_priv)
        .map_err(|e| ScError::Tls(format!("P-256 Deriver init failed: {e}")))?;
    deriver
        .set_peer(&pkey_peer)
        .map_err(|e| ScError::Tls(format!("P-256 set_peer failed: {e}")))?;
    deriver
        .derive_to_vec()
        .map_err(|e| ScError::Tls(format!("P-256 ECDH failed: {e}")))
}

fn verify_mldsa65(pub_bytes: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pub_bytes.len() != 1952 || sig.len() != 3309 {
        return false;
    }
    unsafe {
        ffi::init();
        let mut cbs = ffi::CBS {
            data: pub_bytes.as_ptr(),
            len: pub_bytes.len(),
        };
        let mut parsed_pub: MaybeUninit<ffi::MLDSA65_public_key> = MaybeUninit::uninit();
        if ffi::MLDSA65_parse_public_key(parsed_pub.as_mut_ptr(), &mut cbs) != 1 || cbs.len != 0 {
            return false;
        }
        let parsed_pub = parsed_pub.assume_init();
        ffi::MLDSA65_verify(
            &parsed_pub,
            sig.as_ptr(),
            sig.len(),
            msg.as_ptr(),
            msg.len(),
            ptr::null(),
            0,
        ) == 1
    }
}

// ============================================================================
// ClientHello Builder (Chrome 155 & Firefox 148)
// ============================================================================

#[inline]
fn boring_grease(seed: u16) -> u16 {
    let b = (seed & 0x00f0) | 0x000a;
    (b << 8) | b
}

#[allow(clippy::too_many_arguments)]
fn build_client_hello(
    fp: BrowserFingerprint,
    sni_host: &str,
    random: &[u8; 32],
    alpn_wire: &[u8],
    has_h2: bool,
    mlkem_pub: &[u8; 1184],
    x25519_pub: &[u8; 32],
    p256_pub: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut rng = rand::thread_rng();
    let is_domain = sni_host.parse::<std::net::IpAddr>().is_err() && !sni_host.is_empty();

    // Shared `X25519MLKEM768` key share payload (`1184 B MLKEM768 || 32 B X25519` = `1216 B`).
    let mut hybrid_share = Vec::with_capacity(1216);
    hybrid_share.extend_from_slice(mlkem_pub);
    hybrid_share.extend_from_slice(x25519_pub);

    let (ciphers, extensions_bytes) = match fp {
        BrowserFingerprint::Chrome | BrowserFingerprint::Edge => {
            let mut seeds = [0u16; 6];
            for s in &mut seeds {
                *s = rng.r#gen();
            }
            let grease_cipher = boring_grease(seeds[0]);
            let grease_group = boring_grease(seeds[1]);
            let grease_ext1 = boring_grease(seeds[2]);
            let mut grease_ext2 = boring_grease(seeds[3]);
            if grease_ext2 == grease_ext1 {
                grease_ext2 ^= 0x1010;
            }
            let grease_ver = boring_grease(seeds[4]);
            let grease_sigalg = boring_grease(seeds[5]);

            let ciphers: Vec<u16> = vec![
                grease_cipher,
                0x1301,
                0x1302,
                0x1303,
                0xc02b,
                0xc02f,
                0xc02c,
                0xc030,
                0xcca9,
                0xcca8,
                0xc013,
                0xc014,
                0x009c,
                0x009d,
                0x002f,
                0x0035,
            ];

            let mut middle_exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(17);

            if is_domain {
                middle_exts.push((0x0000, build_sni_ext(sni_host)?));
            }
            middle_exts.push((0x0017, Vec::new())); // extended_master_secret
            middle_exts.push((0xff01, vec![0x00])); // renegotiation_info
            middle_exts.push((
                0x000a,
                build_u16_list_ext(&[grease_group, 0x11ec, 0x001d, 0x0017, 0x0018]),
            )); // supported_groups
            middle_exts.push((0x000b, vec![0x01, 0x00])); // ec_point_formats
            middle_exts.push((0x0023, Vec::new())); // session_ticket
            if !alpn_wire.is_empty() {
                middle_exts.push((0x0010, build_u16_prefixed(alpn_wire)));
            }
            middle_exts.push((0x0005, vec![0x01, 0x00, 0x00, 0x00, 0x00])); // status_request
            middle_exts.push((
                0x000d,
                build_u16_list_ext(&[
                    grease_sigalg,
                    0x0904,
                    0x0905,
                    0x0906,
                    0x0403,
                    0x0804,
                    0x0401,
                    0x0503,
                    0x0805,
                    0x0501,
                    0x0806,
                    0x0601,
                ]),
            )); // signature_algorithms (Chrome 155)
            middle_exts.push((0x0012, Vec::new())); // signed_certificate_timestamp
            middle_exts.push((
                0x0033,
                build_key_share_ext(&[
                    (grease_group, &[0x00]),
                    (0x11ec, &hybrid_share),
                    (0x001d, x25519_pub),
                ]),
            )); // key_share
            middle_exts.push((0x002d, vec![0x01, 0x01])); // psk_key_exchange_modes
            middle_exts.push((
                0x002b,
                vec![
                    0x06,
                    (grease_ver >> 8) as u8,
                    (grease_ver & 0xff) as u8,
                    0x03,
                    0x04,
                    0x03,
                    0x03,
                ],
            )); // supported_versions
            middle_exts.push((0x001b, vec![0x02, 0x00, 0x02])); // compress_certificate: brotli (2)
            if has_h2 {
                middle_exts.push((0x44cd, vec![0x00, 0x03, 0x02, b'h', b'2'])); // ALPS new codepoint
            }
            if fp == BrowserFingerprint::Chrome {
                // `HelloChrome_155`: valid empty `TrustAnchorIdentifierList` (`[0x00, 0x00]`) in `trust_anchors` (`0xca34`)
                // matching BoringSSL `ext_trust_anchors_parse_clienthello` and Chrome 155 JA4 (`t13d1517h2_...`).
                middle_exts.push((0xca34, vec![0x00, 0x00]));
            }
            let ech_lens = [144usize, 176, 208, 240];
            let ech_payload_len = ech_lens[rng.gen_range(0..ech_lens.len())];
            middle_exts.push((0xfe0d, build_grease_ech_ext(0x0001, ech_payload_len)));

            // Chromium permutes inner extensions while keeping leading and trailing GREASE fixed.
            middle_exts.shuffle(&mut rng);

            let mut all_exts = Vec::with_capacity(middle_exts.len() + 2);
            all_exts.push((grease_ext1, Vec::new()));
            all_exts.extend(middle_exts);
            all_exts.push((grease_ext2, vec![0x00]));

            (ciphers, serialize_extensions(&all_exts))
        }
        BrowserFingerprint::Safari => {
            let mut seeds = [0u16; 5];
            for s in &mut seeds {
                *s = rng.r#gen();
            }
            let grease_cipher = boring_grease(seeds[0]);
            let grease_group = boring_grease(seeds[1]);
            let grease_ext1 = boring_grease(seeds[2]);
            let mut grease_ext2 = boring_grease(seeds[3]);
            if grease_ext2 == grease_ext1 {
                grease_ext2 ^= 0x1010;
            }
            let grease_ver = boring_grease(seeds[4]);

            // Authentic Safari 18 / iOS 18-26 cipher suite order (AES-256 before AES-128, ECDSA before RSA).
            let ciphers: Vec<u16> = vec![
                grease_cipher,
                0x1301,
                0x1302,
                0x1303,
                0xc02c,
                0xc02b,
                0xcca9,
                0xc030,
                0xc02f,
                0xcca8,
                0xc00a,
                0xc009,
                0xc014,
                0xc013,
                0x009d,
                0x009c,
                0x0035,
                0x002f,
            ];

            // Safari / iOS deterministic extension order (no shuffling, Zlib cert compression, no ALPS/ECH GREASE).
            let mut exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(15);
            exts.push((grease_ext1, Vec::new()));
            if is_domain {
                exts.push((0x0000, build_sni_ext(sni_host)?));
            }
            exts.push((0x0017, Vec::new())); // extended_master_secret
            exts.push((0xff01, vec![0x00])); // renegotiation_info
            exts.push((
                0x000a,
                build_u16_list_ext(&[
                    grease_group,
                    0x11ec,
                    0x001d,
                    0x0017,
                    0x0018,
                    0x0019,
                ]),
            )); // supported_groups (Safari 18/26 with X25519MLKEM768)
            exts.push((0x000b, vec![0x01, 0x00])); // ec_point_formats
            if !alpn_wire.is_empty() {
                exts.push((0x0010, build_u16_prefixed(alpn_wire)));
            }
            exts.push((0x0005, vec![0x01, 0x00, 0x00, 0x00, 0x00])); // status_request
            exts.push((
                0x000d,
                build_u16_list_ext(&[
                    0x0403, 0x0804, 0x0401, 0x0503, 0x0603, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
                ]),
            )); // signature_algorithms (Apple SecureTransport / Network.framework, including ecdsa_secp521r1_sha512)
            exts.push((0x0012, Vec::new())); // signed_certificate_timestamp
            exts.push((
                0x0033,
                build_key_share_ext(&[
                    (grease_group, &[0x00]),
                    (0x11ec, &hybrid_share),
                    (0x001d, x25519_pub),
                ]),
            )); // key_share
            exts.push((0x002d, vec![0x01, 0x01])); // psk_key_exchange_modes
            exts.push((
                0x002b,
                vec![
                    0x06,
                    (grease_ver >> 8) as u8,
                    (grease_ver & 0xff) as u8,
                    0x03,
                    0x04,
                    0x03,
                    0x03,
                ],
            )); // supported_versions
            exts.push((0x001b, vec![0x02, 0x00, 0x01])); // compress_certificate: zlib (1)
            exts.push((grease_ext2, vec![0x00]));

            (ciphers, serialize_extensions(&exts))
        }
        BrowserFingerprint::Firefox => {
            let ciphers: Vec<u16> = vec![
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ];

            let mut exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(15);
            if is_domain {
                exts.push((0x0000, build_sni_ext(sni_host)?));
            }
            exts.push((0x0017, Vec::new())); // extended_master_secret
            exts.push((0xff01, vec![0x00])); // renegotiation_info
            exts.push((
                0x000a,
                build_u16_list_ext(&[0x11ec, 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101]),
            )); // supported_groups (Firefox 148)
            exts.push((0x000b, vec![0x01, 0x00])); // ec_point_formats
            exts.push((0x0023, Vec::new())); // session_ticket
            if !alpn_wire.is_empty() {
                exts.push((0x0010, build_u16_prefixed(alpn_wire)));
            }
            exts.push((0x0005, vec![0x01, 0x00, 0x00, 0x00, 0x00])); // status_request
            exts.push((
                0x0022,
                build_u16_list_ext(&[0x0403, 0x0503, 0x0603, 0x0203]),
            )); // delegated_credentials
            exts.push((0x0012, Vec::new())); // signed_certificate_timestamp

            let key_share_body = if let Some(p256) = p256_pub {
                build_key_share_ext(&[
                    (0x11ec, &hybrid_share),
                    (0x001d, x25519_pub),
                    (0x0017, p256),
                ])
            } else {
                build_key_share_ext(&[(0x11ec, &hybrid_share), (0x001d, x25519_pub)])
            };
            exts.push((0x0033, key_share_body));
            exts.push((0x002b, vec![0x04, 0x03, 0x04, 0x03, 0x03])); // supported_versions
            exts.push((
                0x000d,
                build_u16_list_ext(&[
                    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203,
                    0x0201,
                ]),
            )); // signature_algorithms
            exts.push((0x002d, vec![0x01, 0x01])); // psk_key_exchange_modes (psk_dhe_ke)
            exts.push((0x001c, vec![0x40, 0x01])); // record_size_limit (16385)
            exts.push((0x001b, vec![0x04, 0x00, 0x01, 0x00, 0x02])); // compress_certificate: zlib (1), brotli (2)
            let aead_id = if rng.gen_bool(0.5) { 0x0001 } else { 0x0003 };
            exts.push((0xfe0d, build_grease_ech_ext(aead_id, 239))); // GREASE ECH

            (ciphers, serialize_extensions(&exts))
        }
    };

    let mut body = Vec::with_capacity(1800);
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
    body.extend_from_slice(random); // 32 B random
    body.push(0x20); // legacy_session_id length = 32
    body.extend_from_slice(&[0u8; 32]); // 32 zero bytes for REALITY AAD

    let cs_byte_len = (ciphers.len() * 2) as u16;
    body.extend_from_slice(&cs_byte_len.to_be_bytes());
    for cs in ciphers {
        body.extend_from_slice(&cs.to_be_bytes());
    }

    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods = [null]

    let ext_total_len = u16::try_from(extensions_bytes.len())
        .map_err(|_| ScError::Tls("ClientHello extensions overflow".into()))?;
    body.extend_from_slice(&ext_total_len.to_be_bytes());
    body.extend_from_slice(&extensions_bytes);

    let body_len = body.len() as u32;
    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01); // HandshakeType::ClientHello
    handshake.push(((body_len >> 16) & 0xff) as u8);
    handshake.push(((body_len >> 8) & 0xff) as u8);
    handshake.push((body_len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    Ok(handshake)
}

fn build_sni_ext(host: &str) -> Result<Vec<u8>> {
    let hb = host.as_bytes();
    if hb.is_empty() || hb.len() > 255 {
        return Err(ScError::Config(format!("invalid SNI hostname: '{host}'")));
    }
    let name_len = hb.len() as u16;
    let list_len = name_len + 3;
    let mut out = Vec::with_capacity(2 + list_len as usize);
    out.extend_from_slice(&list_len.to_be_bytes());
    out.push(0x00); // host_name type
    out.extend_from_slice(&name_len.to_be_bytes());
    out.extend_from_slice(hb);
    Ok(out)
}

fn build_u16_list_ext(items: &[u16]) -> Vec<u8> {
    let byte_len = (items.len() * 2) as u16;
    let mut out = Vec::with_capacity(2 + items.len() * 2);
    out.extend_from_slice(&byte_len.to_be_bytes());
    for &v in items {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out
}

fn build_u16_prefixed(data: &[u8]) -> Vec<u8> {
    let len = data.len() as u16;
    let mut out = Vec::with_capacity(2 + data.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn build_key_share_ext(shares: &[(u16, &[u8])]) -> Vec<u8> {
    let inner_len: usize = shares.iter().map(|(_, d)| 4 + d.len()).sum();
    let mut out = Vec::with_capacity(2 + inner_len);
    out.extend_from_slice(&(inner_len as u16).to_be_bytes());
    for &(group, data) in shares {
        out.extend_from_slice(&group.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
    }
    out
}

fn build_grease_ech_ext(aead_id: u16, payload_len: usize) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut out = Vec::with_capacity(1 + 2 + 2 + 1 + 2 + 32 + 2 + payload_len);
    out.push(0x00); // ECHClientHelloType::Outer
    out.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
    out.extend_from_slice(&aead_id.to_be_bytes());
    out.push(rng.r#gen()); // random 1-byte config_id
    out.extend_from_slice(&32u16.to_be_bytes()); // encap_key_len = 32
    let mut encap = [0u8; 32];
    rng.fill_bytes(&mut encap);
    out.extend_from_slice(&encap);
    out.extend_from_slice(&(payload_len as u16).to_be_bytes());
    let start = out.len();
    out.resize(start + payload_len, 0);
    rng.fill_bytes(&mut out[start..]);
    out
}

fn serialize_extensions(exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let total: usize = exts.iter().map(|(_, b)| 4 + b.len()).sum();
    let mut out = Vec::with_capacity(total);
    for (ext_type, body) in exts {
        out.extend_from_slice(&ext_type.to_be_bytes());
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
    }
    out
}

// ============================================================================
// Handshake Record & Message Readers + Parsers
// ============================================================================

async fn read_tls_record(
    stream: &mut BoxStream,
    raw_buf: &mut VecDeque<u8>,
) -> Result<([u8; 5], Vec<u8>)> {
    while raw_buf.len() < 5 {
        let mut tmp = [0u8; 8192];
        let n = stream.read(&mut tmp).await.map_err(ScError::Io)?;
        if n == 0 {
            return Err(ScError::Tls(
                "REALITY: unexpected EOF waiting for TLS record header".into(),
            ));
        }
        raw_buf.extend(&tmp[..n]);
    }
    let rec_len = u16::from_be_bytes([raw_buf[3], raw_buf[4]]) as usize;
    if rec_len > MAX_TLS_CIPHERTEXT_LEN {
        return Err(ScError::Tls(format!(
            "REALITY: oversized TLS record ({rec_len} bytes)"
        )));
    }
    while raw_buf.len() < 5 + rec_len {
        let mut tmp = [0u8; 8192];
        let n = stream.read(&mut tmp).await.map_err(ScError::Io)?;
        if n == 0 {
            return Err(ScError::Tls(
                "REALITY: unexpected EOF reading TLS record body".into(),
            ));
        }
        raw_buf.extend(&tmp[..n]);
    }
    let contig = raw_buf.make_contiguous();
    let hdr = [contig[0], contig[1], contig[2], contig[3], contig[4]];
    let body = contig[5..5 + rec_len].to_vec();
    raw_buf.drain(..5 + rec_len);
    Ok((hdr, body))
}

async fn read_server_hello(stream: &mut BoxStream, raw_buf: &mut VecDeque<u8>) -> Result<Vec<u8>> {
    let mut hs_bytes = Vec::new();
    while hs_bytes.len() < 4
        || hs_bytes.len()
            < 4 + (((hs_bytes[1] as usize) << 16)
                | ((hs_bytes[2] as usize) << 8)
                | (hs_bytes[3] as usize))
    {
        let (hdr, body) = read_tls_record(stream, raw_buf).await?;
        if hdr[0] == 0x15 {
            return Err(ScError::Tls(format!(
                "REALITY: server sent TLS alert during ServerHello: {body:?}"
            )));
        }
        if hdr[0] != 0x16 {
            return Err(ScError::Tls(format!(
                "REALITY: expected Handshake (0x16) for ServerHello, got 0x{:02x}",
                hdr[0]
            )));
        }
        hs_bytes.extend_from_slice(&body);
        if hs_bytes.len() > 65536 {
            return Err(ScError::Tls("REALITY: ServerHello too large".into()));
        }
    }

    let msg_len =
        ((hs_bytes[1] as usize) << 16) | ((hs_bytes[2] as usize) << 8) | (hs_bytes[3] as usize);
    if hs_bytes.len() != 4 + msg_len {
        return Err(ScError::Tls(
            "REALITY: unexpected extra bytes in plaintext ServerHello record".into(),
        ));
    }
    if hs_bytes[0] != 0x02 {
        return Err(ScError::Tls(format!(
            "REALITY: expected ServerHello (2), got {}",
            hs_bytes[0]
        )));
    }
    Ok(hs_bytes)
}

struct ParsedServerHello {
    cipher_suite: u16,
    key_share_group: u16,
    key_share_data: Vec<u8>,
}

fn parse_server_hello(sh_raw: &[u8]) -> Result<ParsedServerHello> {
    let body = &sh_raw[4..];
    if body.len() < 38 {
        return Err(ScError::Tls("REALITY: truncated ServerHello".into()));
    }
    let random = &body[2..34];
    if random == HELLO_RETRY_REQUEST_RANDOM {
        return Err(ScError::Tls(
            "REALITY: server cert verification failed (received HelloRetryRequest fallback)".into(),
        ));
    }
    let sid_len = body[34] as usize;
    let mut pos = 35 + sid_len;
    if pos + 3 > body.len() {
        return Err(ScError::Tls(
            "REALITY: malformed ServerHello session_id".into(),
        ));
    }
    let cipher_suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
    let comp_method = body[pos + 2];
    if comp_method != 0 {
        return Err(ScError::Tls(
            "REALITY: non-null compression in ServerHello".into(),
        ));
    }
    pos += 3;
    if pos + 2 > body.len() {
        return Err(ScError::Tls(
            "REALITY: server cert verification failed (TLS 1.2 fallback without extensions)".into(),
        ));
    }
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len != body.len() {
        return Err(ScError::Tls(
            "REALITY: ServerHello extensions length mismatch".into(),
        ));
    }

    let mut negotiated_ver: Option<u16> = None;
    let mut key_share: Option<(u16, Vec<u8>)> = None;

    let mut epos = pos;
    while epos < body.len() {
        if epos + 4 > body.len() {
            return Err(ScError::Tls(
                "REALITY: truncated ServerHello extension".into(),
            ));
        }
        let ext_type = u16::from_be_bytes([body[epos], body[epos + 1]]);
        let ext_len = u16::from_be_bytes([body[epos + 2], body[epos + 3]]) as usize;
        epos += 4;
        if epos + ext_len > body.len() {
            return Err(ScError::Tls(
                "REALITY: ServerHello extension overflow".into(),
            ));
        }
        let ext_data = &body[epos..epos + ext_len];
        epos += ext_len;

        match ext_type {
            0x002b => {
                if ext_data.len() != 2 {
                    return Err(ScError::Tls(
                        "REALITY: invalid supported_versions in ServerHello".into(),
                    ));
                }
                negotiated_ver = Some(u16::from_be_bytes([ext_data[0], ext_data[1]]));
            }
            0x0033 => {
                if ext_data.len() < 4 {
                    return Err(ScError::Tls(
                        "REALITY: truncated key_share in ServerHello".into(),
                    ));
                }
                let grp = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                let klen = u16::from_be_bytes([ext_data[2], ext_data[3]]) as usize;
                if 4 + klen != ext_data.len() {
                    return Err(ScError::Tls(
                        "REALITY: ServerHello key_share length mismatch".into(),
                    ));
                }
                key_share = Some((grp, ext_data[4..].to_vec()));
            }
            _ => {}
        }
    }

    if negotiated_ver != Some(0x0304) {
        return Err(ScError::Tls(
            "REALITY: server cert verification failed (server did not negotiate TLS 1.3)".into(),
        ));
    }
    let Some((key_share_group, key_share_data)) = key_share else {
        return Err(ScError::Tls(
            "REALITY: ServerHello missing key_share extension".into(),
        ));
    };

    Ok(ParsedServerHello {
        cipher_suite,
        key_share_group,
        key_share_data,
    })
}

async fn read_next_encrypted_handshake_msg(
    stream: &mut BoxStream,
    raw_buf: &mut VecDeque<u8>,
    hs_buf: &mut VecDeque<u8>,
    cipher: &mut RecordCipher,
) -> Result<(u8, Vec<u8>)> {
    loop {
        if hs_buf.len() >= 4 {
            let msg_type = hs_buf[0];
            let msg_len =
                ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
            if msg_len > MAX_HANDSHAKE_MSG_LEN {
                return Err(ScError::Tls(
                    "REALITY: handshake message exceeds 1 MiB".into(),
                ));
            }
            if hs_buf.len() >= 4 + msg_len {
                let contig = hs_buf.make_contiguous();
                let msg = contig[..4 + msg_len].to_vec();
                hs_buf.drain(..4 + msg_len);
                return Ok((msg_type, msg));
            }
        }

        let (hdr, mut body) = read_tls_record(stream, raw_buf).await?;
        match hdr[0] {
            0x14 => {
                // Dummy ChangeCipherSpec before encrypted handshake flight.
                continue;
            }
            0x15 => {
                return Err(ScError::Tls(format!(
                    "REALITY: received unencrypted alert during handshake: {body:?}"
                )));
            }
            0x17 => {
                let (inner_type, content) = cipher.decrypt_record_in_place(&hdr, &mut body)?;
                match inner_type {
                    0x16 => {
                        hs_buf.extend(content);
                    }
                    0x15 => {
                        return Err(ScError::Tls(format!(
                            "REALITY: received encrypted alert during handshake: {content:?}"
                        )));
                    }
                    other => {
                        return Err(ScError::Tls(format!(
                            "REALITY: unexpected inner record type 0x{other:02x} during handshake"
                        )));
                    }
                }
            }
            other => {
                return Err(ScError::Tls(format!(
                    "REALITY: unexpected outer record type 0x{other:02x} during handshake"
                )));
            }
        }
    }
}

fn parse_encrypted_extensions_alpn(body: &[u8]) -> Result<Option<Vec<u8>>> {
    if body.len() < 2 {
        return Err(ScError::Tls(
            "REALITY: truncated EncryptedExtensions".into(),
        ));
    }
    let exts_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    if 2 + exts_len != body.len() {
        return Err(ScError::Tls(
            "REALITY: EncryptedExtensions length mismatch".into(),
        ));
    }
    let mut pos = 2;
    let mut alpn = None;
    while pos < body.len() {
        if pos + 4 > body.len() {
            return Err(ScError::Tls(
                "REALITY: malformed extension in EncryptedExtensions".into(),
            ));
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > body.len() {
            return Err(ScError::Tls(
                "REALITY: EncryptedExtensions ext overflow".into(),
            ));
        }
        let ext_data = &body[pos..pos + ext_len];
        pos += ext_len;

        if ext_type == 0x0010 {
            if ext_data.len() < 3 {
                return Err(ScError::Tls(
                    "REALITY: invalid ALPN in EncryptedExtensions".into(),
                ));
            }
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            let proto_len = ext_data[2] as usize;
            if 2 + list_len != ext_data.len() || 1 + proto_len != list_len {
                return Err(ScError::Tls(
                    "REALITY: malformed ALPN protocol in EncryptedExtensions".into(),
                ));
            }
            alpn = Some(ext_data[3..3 + proto_len].to_vec());
        }
    }
    Ok(alpn)
}

fn decompress_certificate_message(body: &[u8]) -> Result<Vec<u8>> {
    if body.len() < 8 {
        return Err(ScError::Tls(
            "REALITY: truncated CompressedCertificate message".into(),
        ));
    }
    let alg = u16::from_be_bytes([body[0], body[1]]);
    let uncompressed_len =
        ((body[2] as usize) << 16) | ((body[3] as usize) << 8) | (body[4] as usize);
    let compressed_len =
        ((body[5] as usize) << 16) | ((body[6] as usize) << 8) | (body[7] as usize);

    if uncompressed_len > MAX_HANDSHAKE_MSG_LEN || 8 + compressed_len != body.len() {
        return Err(ScError::Tls(
            "REALITY: invalid CompressedCertificate lengths".into(),
        ));
    }
    let compressed = &body[8..];
    let mut out = Vec::with_capacity(uncompressed_len.min(65536));
    match alg {
        1 => {
            // Zlib (RFC 8879)
            let mut dec =
                ZlibDecoder::new(compressed).take((uncompressed_len as u64).saturating_add(1));
            dec.read_to_end(&mut out)
                .map_err(|e| ScError::Tls(format!("REALITY: zlib cert decompress failed: {e}")))?;
        }
        2 => {
            // Brotli (RFC 8879)
            let mut dec = brotli::Decompressor::new(compressed, 4096)
                .take((uncompressed_len as u64).saturating_add(1));
            dec.read_to_end(&mut out).map_err(|e| {
                ScError::Tls(format!("REALITY: brotli cert decompress failed: {e}"))
            })?;
        }
        other => {
            return Err(ScError::Tls(format!(
                "REALITY: unsupported CompressedCertificate algorithm {other}"
            )));
        }
    }
    if out.len() != uncompressed_len {
        return Err(ScError::Tls(
            "REALITY: CompressedCertificate decompressed size mismatch".into(),
        ));
    }
    Ok(out)
}

fn extract_cert_chain_der(cert_body: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    if cert_body.is_empty() {
        return Err(ScError::Tls("REALITY: empty Certificate message".into()));
    }
    let ctx_len = cert_body[0] as usize;
    let mut pos = 1 + ctx_len;
    if pos + 3 > cert_body.len() {
        return Err(ScError::Tls(
            "REALITY: truncated Certificate list header".into(),
        ));
    }
    let list_len = ((cert_body[pos] as usize) << 16)
        | ((cert_body[pos + 1] as usize) << 8)
        | (cert_body[pos + 2] as usize);
    pos += 3;
    if pos + list_len != cert_body.len() || list_len < 5 {
        return Err(ScError::Tls(
            "REALITY: server cert verification failed".into(),
        ));
    }
    let mut chain = Vec::new();
    while pos < cert_body.len() {
        if pos + 3 > cert_body.len() {
            return Err(ScError::Tls(
                "REALITY: truncated CertificateEntry length".into(),
            ));
        }
        let cert_len = ((cert_body[pos] as usize) << 16)
            | ((cert_body[pos + 1] as usize) << 8)
            | (cert_body[pos + 2] as usize);
        pos += 3;
        if cert_len == 0 || pos + cert_len + 2 > cert_body.len() {
            return Err(ScError::Tls("REALITY: malformed CertificateEntry".into()));
        }
        let der = cert_body[pos..pos + cert_len].to_vec();
        pos += cert_len;
        let ext_len = u16::from_be_bytes([cert_body[pos], cert_body[pos + 1]]) as usize;
        pos += 2;
        if pos + ext_len > cert_body.len() {
            return Err(ScError::Tls(
                "REALITY: CertificateEntry extensions overflow".into(),
            ));
        }
        pos += ext_len;
        chain.push(CertificateDer::from(der));
    }
    if chain.is_empty() {
        return Err(ScError::Tls(
            "REALITY: server cert verification failed".into(),
        ));
    }
    Ok(chain)
}

// ============================================================================
// REALITY X.509 Ed25519 Certificate + HMAC-SHA512 + CertificateVerify Checks
// ============================================================================

fn verify_reality_leaf_cert(
    leaf_der: &[u8],
    auth_key: &[u8; 32],
    mldsa65_pub: Option<&[u8]>,
    client_hello_raw: &[u8],
    server_hello_raw: &[u8],
) -> Result<[u8; 32]> {
    let Some((ed25519_pub, cert_sig, first_ext_val)) = parse_x509_ed25519_cert(leaf_der) else {
        return Err(ScError::Tls(
            "REALITY: server cert verification failed".into(),
        ));
    };

    let mut mac = <HmacSha512 as Mac>::new_from_slice(auth_key)
        .map_err(|_| ScError::Tls("REALITY: HMAC-SHA512 init failed".into()))?;
    mac.update(&ed25519_pub);
    let expected_sig: [u8; 64] = mac.clone().finalize().into_bytes().into();

    if !constant_time_eq(&expected_sig, &cert_sig) {
        return Err(ScError::Tls(
            "REALITY: server cert verification failed".into(),
        ));
    }

    if let Some(mldsa_pk) = mldsa65_pub {
        let Some(ext_sig) = first_ext_val else {
            return Err(ScError::Tls(
                "REALITY: server cert verification failed".into(),
            ));
        };
        mac.update(client_hello_raw);
        mac.update(server_hello_raw);
        let mldsa_msg: [u8; 64] = mac.finalize().into_bytes().into();
        if !verify_mldsa65(mldsa_pk, &mldsa_msg, &ext_sig) {
            return Err(ScError::Tls(
                "REALITY: server cert verification failed".into(),
            ));
        }
    }

    Ok(ed25519_pub)
}

fn verify_tls13_ed25519_cert_verify(
    cv_body: &[u8],
    ed25519_pub: &[u8; 32],
    transcript_hash: &[u8],
) -> Result<()> {
    if cv_body.len() < 4 {
        return Err(ScError::Tls("REALITY: truncated CertificateVerify".into()));
    }
    let sig_scheme = u16::from_be_bytes([cv_body[0], cv_body[1]]);
    let sig_len = u16::from_be_bytes([cv_body[2], cv_body[3]]) as usize;
    if sig_scheme != 0x0807 || sig_len != 64 || 4 + sig_len != cv_body.len() {
        return Err(ScError::Tls(
            "REALITY: invalid CertificateVerify signature scheme or length".into(),
        ));
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&cv_body[4..68]);

    let vk = VerifyingKey::from_bytes(ed25519_pub)
        .map_err(|_| ScError::Tls("REALITY: invalid Ed25519 public key".into()))?;
    let sig = Signature::from_bytes(&sig_bytes);

    let mut signed_msg = Vec::with_capacity(64 + 34 + transcript_hash.len());
    signed_msg.extend_from_slice(&[0x20u8; 64]);
    signed_msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    signed_msg.extend_from_slice(transcript_hash);

    vk.verify_strict(&signed_msg, &sig)
        .map_err(|_| ScError::Tls("REALITY: CertificateVerify Ed25519 signature invalid".into()))
}

type ParsedEd25519Cert = ([u8; 32], [u8; 64], Option<Vec<u8>>);

/// Minimal exact ASN.1 DER parser extracting `(ed25519_pub_32B, signature_64B, first_extension_value)`
/// from an RFC 5280 + RFC 8410 Ed25519 X.509 Certificate.
fn parse_x509_ed25519_cert(der: &[u8]) -> Option<ParsedEd25519Cert> {
    let (tag, cert_seq, rest) = read_der_tlv(der)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }

    // 1. tbsCertificate
    let (tbs_tag, mut tbs, after_tbs) = read_der_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // 2. signatureAlgorithm
    let (alg_tag, _sig_alg, after_alg) = read_der_tlv(after_tbs)?;
    if alg_tag != 0x30 {
        return None;
    }
    // 3. signatureValue (BIT STRING: 0x00 unused bits + 64-byte signature)
    let (sig_tag, sig_bits, after_sig) = read_der_tlv(after_alg)?;
    if sig_tag != 0x03 || !after_sig.is_empty() || sig_bits.len() != 65 || sig_bits[0] != 0x00 {
        return None;
    }
    let mut cert_sig = [0u8; 64];
    cert_sig.copy_from_slice(&sig_bits[1..65]);

    // Inside TBSCertificate:
    // Optional [0] EXPLICIT Version (`0xa0`)
    if tbs.first().copied() == Some(0xa0) {
        let (_, _, next) = read_der_tlv(tbs)?;
        tbs = next;
    }
    // Skip serialNumber (0x02), signature (0x30), issuer (0x30), validity (0x30), subject (0x30)
    for expected_tag in [0x02u8, 0x30, 0x30, 0x30, 0x30] {
        let (t, _, next) = read_der_tlv(tbs)?;
        if t != expected_tag {
            return None;
        }
        tbs = next;
    }

    // SubjectPublicKeyInfo (`0x30`)
    let (spki_tag, spki, mut rem_tbs) = read_der_tlv(tbs)?;
    if spki_tag != 0x30 {
        return None;
    }
    let (spki_alg_tag, spki_alg, spki_after_alg) = read_der_tlv(spki)?;
    if spki_alg_tag != 0x30 {
        return None;
    }
    let (oid_tag, oid_bytes, _) = read_der_tlv(spki_alg)?;
    // OID 1.3.101.112 (id-Ed25519) = `[0x2b, 0x65, 0x70]`
    if oid_tag != 0x06 || oid_bytes != [0x2b, 0x65, 0x70] {
        return None;
    }
    let (pk_tag, pk_bits, pk_rest) = read_der_tlv(spki_after_alg)?;
    if pk_tag != 0x03 || !pk_rest.is_empty() || pk_bits.len() != 33 || pk_bits[0] != 0x00 {
        return None;
    }
    let mut ed25519_pub = [0u8; 32];
    ed25519_pub.copy_from_slice(&pk_bits[1..33]);

    // Optional extensions (`[3] EXPLICIT` = `0xa3`)
    let mut first_ext_val = None;
    while !rem_tbs.is_empty() {
        let (opt_tag, opt_body, next) = read_der_tlv(rem_tbs)?;
        rem_tbs = next;
        if opt_tag == 0xa3
            && let Some((0x30, exts_seq, _)) = read_der_tlv(opt_body)
            && let Some((0x30, mut ext0, _)) = read_der_tlv(exts_seq)
        {
            // Extension ::= SEQUENCE { extnID OID, critical BOOLEAN OPTIONAL, extnValue OCTET STRING }
            let (id_t, _, after_id) = read_der_tlv(ext0)?;
            if id_t == 0x06 {
                ext0 = after_id;
                if ext0.first().copied() == Some(0x01) {
                    let (_, _, after_crit) = read_der_tlv(ext0)?;
                    ext0 = after_crit;
                }
                if let Some((0x04, val_bytes, _)) = read_der_tlv(ext0) {
                    first_ext_val = Some(val_bytes.to_vec());
                }
            }
        }
    }

    Some((ed25519_pub, cert_sig, first_ext_val))
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let b1 = input[1];
    let (hdr_len, content_len) = if (b1 & 0x80) == 0 {
        (2usize, b1 as usize)
    } else {
        let num_octets = (b1 & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (2 + num_octets, len)
    };
    let end = hdr_len.checked_add(content_len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[hdr_len..end], &input[end..]))
}

// ============================================================================
// RFC 8446 TLS 1.3 Key Schedule & Record AEAD (`0x1301`, `0x1302`, `0x1303`)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HashAlg {
    Sha256,
    Sha384,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tls13Suite {
    Aes128GcmSha256,        // 0x1301
    Aes256GcmSha384,        // 0x1302
    ChaCha20Poly1305Sha256, // 0x1303
}

impl Tls13Suite {
    fn from_id(id: u16) -> Result<Self> {
        match id {
            0x1301 => Ok(Self::Aes128GcmSha256),
            0x1302 => Ok(Self::Aes256GcmSha384),
            0x1303 => Ok(Self::ChaCha20Poly1305Sha256),
            other => Err(ScError::Tls(format!(
                "REALITY: unsupported TLS 1.3 cipher suite 0x{other:04x}"
            ))),
        }
    }

    fn hash_alg(self) -> HashAlg {
        match self {
            Self::Aes256GcmSha384 => HashAlg::Sha384,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => HashAlg::Sha256,
        }
    }

    fn hash_len(self) -> usize {
        match self.hash_alg() {
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hkdf_extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        match self.hash_alg() {
            HashAlg::Sha256 => {
                let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
                prk.to_vec()
            }
            HashAlg::Sha384 => {
                let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
                prk.to_vec()
            }
        }
    }

    fn hkdf_expand_label(
        self,
        prk: &[u8],
        label: &[u8],
        context: &[u8],
        out_len: usize,
    ) -> Result<Vec<u8>> {
        let full_label_len = 6 + label.len();
        let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
        info.extend_from_slice(&(out_len as u16).to_be_bytes());
        info.push(full_label_len as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(context.len() as u8);
        info.extend_from_slice(context);

        let mut out = vec![0u8; out_len];
        match self.hash_alg() {
            HashAlg::Sha256 => {
                let hk = Hkdf::<Sha256>::from_prk(prk)
                    .map_err(|_| ScError::Tls("TLS 1.3 HKDF-SHA256 invalid PRK".into()))?;
                hk.expand(&info, &mut out)
                    .map_err(|_| ScError::Tls("TLS 1.3 HKDF-SHA256 expand failed".into()))?;
            }
            HashAlg::Sha384 => {
                let hk = Hkdf::<Sha384>::from_prk(prk)
                    .map_err(|_| ScError::Tls("TLS 1.3 HKDF-SHA384 invalid PRK".into()))?;
                hk.expand(&info, &mut out)
                    .map_err(|_| ScError::Tls("TLS 1.3 HKDF-SHA384 expand failed".into()))?;
            }
        }
        Ok(out)
    }

    fn derive_secret(self, secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> Result<Vec<u8>> {
        self.hkdf_expand_label(secret, label, transcript_hash, self.hash_len())
    }

    fn hmac_sign(self, key: &[u8], msg: &[u8]) -> Vec<u8> {
        match self.hash_alg() {
            HashAlg::Sha256 => {
                let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC key");
                mac.update(msg);
                mac.finalize().into_bytes().to_vec()
            }
            HashAlg::Sha384 => {
                let mut mac = <HmacSha384 as Mac>::new_from_slice(key).expect("HMAC key");
                mac.update(msg);
                mac.finalize().into_bytes().to_vec()
            }
        }
    }
}

enum TranscriptHash {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl TranscriptHash {
    fn new(alg: HashAlg) -> Self {
        match alg {
            HashAlg::Sha256 => Self::Sha256(Sha256::new()),
            HashAlg::Sha384 => Self::Sha384(Sha384::new()),
        }
    }

    fn empty_hash(&self) -> Vec<u8> {
        match self {
            Self::Sha256(_) => Sha256::digest(b"").to_vec(),
            Self::Sha384(_) => Sha384::digest(b"").to_vec(),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
        }
    }

    fn current_hash(&self) -> Vec<u8> {
        match self {
            Self::Sha256(h) => h.clone().finalize().to_vec(),
            Self::Sha384(h) => h.clone().finalize().to_vec(),
        }
    }
}

enum RecordAead {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
}

struct RecordCipher {
    aead: RecordAead,
    iv: [u8; 12],
    seq: u64,
}

impl RecordCipher {
    fn new(suite: Tls13Suite, traffic_secret: &[u8]) -> Result<Self> {
        let key = suite.hkdf_expand_label(traffic_secret, b"key", b"", suite.key_len())?;
        let iv_vec = suite.hkdf_expand_label(traffic_secret, b"iv", b"", 12)?;
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);

        let aead = match suite {
            Tls13Suite::Aes128GcmSha256 => {
                let c = Aes128Gcm::new_from_slice(&key)
                    .map_err(|_| ScError::Tls("Aes128Gcm init failed".into()))?;
                RecordAead::Aes128(Box::new(c))
            }
            Tls13Suite::Aes256GcmSha384 => {
                let c = Aes256Gcm::new_from_slice(&key)
                    .map_err(|_| ScError::Tls("Aes256Gcm init failed".into()))?;
                RecordAead::Aes256(Box::new(c))
            }
            Tls13Suite::ChaCha20Poly1305Sha256 => {
                let c = ChaCha20Poly1305::new_from_slice(&key)
                    .map_err(|_| ScError::Tls("ChaCha20Poly1305 init failed".into()))?;
                RecordAead::ChaCha20(Box::new(c))
            }
        };

        Ok(Self { aead, iv, seq: 0 })
    }

    fn next_nonce(&mut self) -> Result<[u8; 12]> {
        if self.seq == u64::MAX {
            return Err(ScError::Tls("TLS 1.3 record sequence overflow".into()));
        }
        let mut nonce = self.iv;
        let seq_be = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_be[i];
        }
        self.seq += 1;
        Ok(nonce)
    }

    fn encrypt_record(&mut self, inner_content_type: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(5 + plaintext.len() + 17);
        self.encrypt_record_into(inner_content_type, plaintext, &mut out)?;
        Ok(out)
    }

    fn encrypt_record_into(
        &mut self,
        inner_content_type: u8,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let nonce_bytes = self.next_nonce()?;
        let cipher_len = plaintext
            .len()
            .checked_add(17)
            .ok_or_else(|| ScError::Tls("TLS 1.3 record plaintext overflow".into()))?;
        let len_u16 = u16::try_from(cipher_len)
            .map_err(|_| ScError::Tls("TLS 1.3 record plaintext too large".into()))?;
        let aad = [
            0x17u8,
            0x03,
            0x03,
            (len_u16 >> 8) as u8,
            (len_u16 & 0xff) as u8,
        ];

        out.clear();
        out.reserve(5 + cipher_len);
        out.extend_from_slice(&aad);
        out.extend_from_slice(plaintext);
        out.push(inner_content_type);

        let tag_bytes: [u8; 16] = match &self.aead {
            RecordAead::Aes128(c) => c
                .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), &aad, &mut out[5..])
                .map(|t| t.into())
                .map_err(|_| ScError::Tls("TLS 1.3 AES-128-GCM encrypt failed".into()))?,
            RecordAead::Aes256(c) => c
                .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), &aad, &mut out[5..])
                .map(|t| t.into())
                .map_err(|_| ScError::Tls("TLS 1.3 AES-256-GCM encrypt failed".into()))?,
            RecordAead::ChaCha20(c) => c
                .encrypt_in_place_detached(
                    chacha20poly1305::Nonce::from_slice(&nonce_bytes),
                    &aad,
                    &mut out[5..],
                )
                .map(|t| t.into())
                .map_err(|_| ScError::Tls("TLS 1.3 ChaCha20-Poly1305 encrypt failed".into()))?,
        };
        out.extend_from_slice(&tag_bytes);
        Ok(())
    }

    fn decrypt_record_in_place<'a>(
        &mut self,
        hdr: &[u8; 5],
        ciphertext: &'a mut [u8],
    ) -> Result<(u8, &'a [u8])> {
        if ciphertext.len() < 17 {
            return Err(ScError::Tls("TLS 1.3 ciphertext too short".into()));
        }
        let nonce_bytes = self.next_nonce()?;
        let tag_offset = ciphertext.len() - 16;
        let (in_out, tag_slice) = ciphertext.split_at_mut(tag_offset);

        match &self.aead {
            RecordAead::Aes128(c) => c
                .decrypt_in_place_detached(
                    Nonce::from_slice(&nonce_bytes),
                    hdr,
                    in_out,
                    AesGcmTag::from_slice(tag_slice),
                )
                .map_err(|_| {
                    ScError::Tls("TLS 1.3 AES-128-GCM record authentication failed".into())
                })?,
            RecordAead::Aes256(c) => c
                .decrypt_in_place_detached(
                    Nonce::from_slice(&nonce_bytes),
                    hdr,
                    in_out,
                    AesGcmTag::from_slice(tag_slice),
                )
                .map_err(|_| {
                    ScError::Tls("TLS 1.3 AES-256-GCM record authentication failed".into())
                })?,
            RecordAead::ChaCha20(c) => c
                .decrypt_in_place_detached(
                    chacha20poly1305::Nonce::from_slice(&nonce_bytes),
                    hdr,
                    in_out,
                    chacha20poly1305::Tag::from_slice(tag_slice),
                )
                .map_err(|_| {
                    ScError::Tls("TLS 1.3 ChaCha20-Poly1305 record authentication failed".into())
                })?,
        }

        // Strip RFC 8446 §5.4 zero padding from tail and extract real ContentType.
        let mut end = in_out.len();
        while end > 0 && in_out[end - 1] == 0x00 {
            end -= 1;
        }
        if end == 0 {
            return Err(ScError::Tls(
                "TLS 1.3 inner plaintext missing ContentType byte".into(),
            ));
        }
        let inner_type = in_out[end - 1];
        Ok((inner_type, &in_out[..end - 1]))
    }

    #[cfg(test)]
    fn decrypt_record(&mut self, hdr: &[u8; 5], ciphertext: &[u8]) -> Result<(u8, Vec<u8>)> {
        let mut copy = ciphertext.to_vec();
        let (ct, slice) = self.decrypt_record_in_place(hdr, &mut copy)?;
        Ok((ct, slice.to_vec()))
    }
}

// ============================================================================
// Key / ShortId Decoding & Constant-Time Equality
// ============================================================================

fn decode_reality_public_key(s: &str) -> Result<X25519PublicKey> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(ScError::Config("REALITY public_key cannot be empty".into()));
    }
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(trimmed))
        .map_err(|e| ScError::Config(format!("invalid REALITY public_key base64: {e}")))?;
    let arr: [u8; 32] = decoded
        .try_into()
        .map_err(|_| ScError::Config("REALITY public_key must decode to 32 bytes".into()))?;
    Ok(X25519PublicKey::from(arr))
}

fn decode_short_id(s: &str) -> Result<[u8; 8]> {
    let trimmed = s.trim();
    if trimmed.len() > 16 {
        return Err(ScError::Config(format!(
            "REALITY short_id exceeds 16 hex chars: '{trimmed}'"
        )));
    }
    let mut padded_hex = trimmed.to_string();
    if padded_hex.len() % 2 == 1 {
        padded_hex.push('0');
    }
    let bytes = hex::decode(&padded_hex)
        .map_err(|e| ScError::Config(format!("invalid REALITY short_id hex: {e}")))?;
    let mut out = [0u8; 8];
    out[..bytes.len()].copy_from_slice(&bytes);
    Ok(out)
}

fn decode_mldsa65_pubkey(s: &str) -> Result<Vec<u8>> {
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(s))
        .map_err(|e| ScError::Config(format!("invalid REALITY mldsa65Verify base64: {e}")))?;
    if decoded.len() != 1952 {
        return Err(ScError::Config(format!(
            "REALITY mldsa65Verify must be 1952 bytes, got {}",
            decoded.len()
        )));
    }
    Ok(decoded)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn test_tls13_cipher_suites_and_compressed_certificate() {
        // Test all three TLS 1.3 cipher suites (`0x1301`, `0x1302`, `0x1303`) record roundtrips
        for suite_id in [0x1301u16, 0x1302, 0x1303] {
            let suite = Tls13Suite::from_id(suite_id).unwrap();
            let secret = vec![0x42u8; suite.hash_len()];
            let mut enc = RecordCipher::new(suite, &secret).unwrap();
            let mut dec = RecordCipher::new(suite, &secret).unwrap();

            let msg = b"TLS 1.3 AEAD record test payload";
            let wire = enc.encrypt_record(0x17, msg).unwrap();
            let mut hdr = [0u8; 5];
            hdr.copy_from_slice(&wire[..5]);
            let (ct, plain) = dec.decrypt_record(&hdr, &wire[5..]).unwrap();
            assert_eq!(ct, 0x17);
            assert_eq!(plain, msg);
        }

        // Test RFC 8879 CompressedCertificate decompression: Zlib (1) & Brotli (2)
        let orig = b"synthetic Certificate message body repeated repeated repeated!";
        let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
        zenc.write_all(orig).unwrap();
        let zbytes = zenc.finish().unwrap();

        let mut zbody = Vec::new();
        zbody.extend_from_slice(&1u16.to_be_bytes());
        let ulen = orig.len() as u32;
        let clen = zbytes.len() as u32;
        zbody.extend_from_slice(&[
            ((ulen >> 16) & 0xff) as u8,
            ((ulen >> 8) & 0xff) as u8,
            (ulen & 0xff) as u8,
            ((clen >> 16) & 0xff) as u8,
            ((clen >> 8) & 0xff) as u8,
            (clen & 0xff) as u8,
        ]);
        zbody.extend_from_slice(&zbytes);
        assert_eq!(decompress_certificate_message(&zbody).unwrap(), orig);

        let mut bbytes = Vec::new();
        {
            let mut benc = brotli::CompressorWriter::new(&mut bbytes, 4096, 5, 22);
            benc.write_all(orig).unwrap();
        }
        let mut bbody = Vec::new();
        bbody.extend_from_slice(&2u16.to_be_bytes());
        let bclen = bbytes.len() as u32;
        bbody.extend_from_slice(&[
            ((ulen >> 16) & 0xff) as u8,
            ((ulen >> 8) & 0xff) as u8,
            (ulen & 0xff) as u8,
            ((bclen >> 16) & 0xff) as u8,
            ((bclen >> 8) & 0xff) as u8,
            (bclen & 0xff) as u8,
        ]);
        bbody.extend_from_slice(&bbytes);
        assert_eq!(decompress_certificate_message(&bbody).unwrap(), orig);
    }

    #[tokio::test]
    async fn test_reality_post_handshake_ticket_vision_splice_and_close_notify() {
        let (client_io, mut server_io) = tokio::io::duplex(16384);
        let suite = Tls13Suite::ChaCha20Poly1305Sha256;
        let s_ap = vec![0x11u8; 32];
        let c_ap = vec![0x22u8; 32];

        let mut srv_write_cipher = RecordCipher::new(suite, &s_ap).unwrap();
        let mut stream = RealityTlsStream {
            raw_stream: Some(sc_types::box_io_stream(client_io)),
            raw_read_buf: VecDeque::new(),
            plain_read_buf: VecDeque::new(),
            post_hs_buf: VecDeque::new(),
            suite,
            s_ap_traffic: s_ap,
            read_cipher: RecordCipher::new(suite, &[0x11u8; 32]).unwrap(),
            write_cipher: RecordCipher::new(suite, &c_ap).unwrap(),
            pending_write_record: Vec::new(),
            pending_write_pos: 0,
            pending_plain_len: None,
            shutdown_sent: false,
            eof_received: false,
            negotiated_alpn: Some(b"h2".to_vec()),
            can_vision_splice: true,
            vision_read_bypass: false,
            vision_write_bypass: false,
        };

        // Server sends:
        // 1) Post-handshake NewSessionTicket (msg_type = 4, len = 3, body = [1,2,3])
        // 2) ApplicationData ("OUTER_DATA")
        // 3) Unencrypted raw inner bytes ("RAW_VISION_AFTER")
        let nst_rec = srv_write_cipher
            .encrypt_record(0x16, &[0x04, 0x00, 0x00, 0x03, 1, 2, 3])
            .unwrap();
        let app_rec = srv_write_cipher
            .encrypt_record(0x17, b"OUTER_DATA")
            .unwrap();
        server_io.write_all(&nst_rec).await.unwrap();
        server_io.write_all(&app_rec).await.unwrap();
        server_io.write_all(b"RAW_VISION_AFTER").await.unwrap();

        let mut first_half = [0u8; 6];
        stream.read_exact(&mut first_half).await.unwrap();
        assert_eq!(&first_half, b"OUTER_");

        let mut detached = stream.try_detach_for_vision().unwrap();
        assert_eq!(detached.pending_plaintext, b"DATA");

        let mut raw_tail = detached.pending_raw_ciphertext;
        while raw_tail.len() < b"RAW_VISION_AFTER".len() {
            let mut tmp = [0u8; 32];
            let n = detached.raw_stream.read(&mut tmp).await.unwrap();
            raw_tail.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(raw_tail, b"RAW_VISION_AFTER");

        // Also test clean `close_notify` EOF handling
        let (c2, mut s2) = tokio::io::duplex(4096);
        let mut srv_c2 = RecordCipher::new(Tls13Suite::Aes256GcmSha384, &[0x55u8; 48]).unwrap();
        let mut s_stream = RealityTlsStream {
            raw_stream: Some(sc_types::box_io_stream(c2)),
            raw_read_buf: VecDeque::new(),
            plain_read_buf: VecDeque::new(),
            post_hs_buf: VecDeque::new(),
            suite: Tls13Suite::Aes256GcmSha384,
            s_ap_traffic: vec![0x55u8; 48],
            read_cipher: RecordCipher::new(Tls13Suite::Aes256GcmSha384, &[0x55u8; 48]).unwrap(),
            write_cipher: RecordCipher::new(Tls13Suite::Aes256GcmSha384, &[0x66u8; 48]).unwrap(),
            pending_write_record: Vec::new(),
            pending_write_pos: 0,
            pending_plain_len: None,
            shutdown_sent: false,
            eof_received: false,
            negotiated_alpn: None,
            can_vision_splice: false,
            vision_read_bypass: false,
            vision_write_bypass: false,
        };
        let alert_rec = srv_c2.encrypt_record(0x15, &[0x01, 0x00]).unwrap();
        s2.write_all(&alert_rec).await.unwrap();
        let mut eof_buf = [0u8; 16];
        assert_eq!(s_stream.read(&mut eof_buf).await.unwrap(), 0);
    }

    #[test]
    fn test_reality_chrome155_trust_anchors_and_safari_profile() {
        let alpn = encode_alpn_wire(&["h2", "http/1.1"]).unwrap();
        let random = [0xAAu8; 32];
        let (mlkem_pub, _mlkem_priv) = generate_mlkem768_keypair().unwrap();
        let x25519_pub = [0xBBu8; 32];

        let ch_chrome = build_client_hello(
            BrowserFingerprint::Chrome,
            "example.com",
            &random,
            &alpn,
            true,
            &mlkem_pub,
            &x25519_pub,
            None,
        )
        .unwrap();

        // Parse ClientHello extensions to verify `trust_anchors` (`0xca34`) is present on Chrome 155!
        let parse_ext_types = |ch: &[u8]| -> Vec<u16> {
            let body = &ch[4..];
            let sid_len = body[34] as usize;
            let mut pos = 35 + sid_len;
            let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2 + cs_len;
            let comp_len = body[pos] as usize;
            pos += 1 + comp_len;
            let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            let end = pos + ext_total;
            let mut types = Vec::new();
            while pos < end {
                let et = u16::from_be_bytes([body[pos], body[pos + 1]]);
                let el = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
                pos += 4 + el;
                types.push(et);
            }
            types
        };

        let chrome_exts = parse_ext_types(&ch_chrome);
        assert!(
            chrome_exts.contains(&0xca34),
            "Chrome 155 ClientHello must include trust_anchors (0xca34)"
        );

        let ch_safari = build_client_hello(
            BrowserFingerprint::Safari,
            "example.com",
            &random,
            &alpn,
            true,
            &mlkem_pub,
            &x25519_pub,
            None,
        )
        .unwrap();
        let safari_exts = parse_ext_types(&ch_safari);
        assert!(!safari_exts.contains(&0xca34));
        assert!(!safari_exts.contains(&0xfe0d));
        assert!(!safari_exts.contains(&0x44cd));
        assert!(!safari_exts.contains(&0x0023));
        assert!(safari_exts.contains(&0x001b));

        // Verify Safari `signature_algorithms` (`0x000d`) includes `ecdsa_secp521r1_sha512` (`0x0603`) matching P-521 (`0x0019`).
        let find_ext_body = |ch: &[u8], wanted: u16| -> Option<Vec<u8>> {
            let body = &ch[4..];
            let sid_len = body[34] as usize;
            let mut pos = 35 + sid_len;
            let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2 + cs_len;
            let comp_len = body[pos] as usize;
            pos += 1 + comp_len;
            let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            let end = pos + ext_total;
            while pos + 4 <= end {
                let et = u16::from_be_bytes([body[pos], body[pos + 1]]);
                let el = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
                let data = &body[pos + 4..pos + 4 + el];
                if et == wanted {
                    return Some(data.to_vec());
                }
                pos += 4 + el;
            }
            None
        };
        let safari_sigalgs = find_ext_body(&ch_safari, 0x000d).expect("Safari 0x000d");
        let sig_pairs: Vec<u16> = safari_sigalgs[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        assert!(
            sig_pairs.contains(&0x0603),
            "Safari REALITY signature_algorithms must contain ecdsa_secp521r1_sha512 (0x0603)"
        );

        // Verify Firefox REALITY ClientHello includes mandatory `psk_key_exchange_modes` (`0x002d`) and `session_ticket` (`0x0023`).
        let p256_dummy = [0x04u8; 65];
        let ch_firefox = build_client_hello(
            BrowserFingerprint::Firefox,
            "example.com",
            &random,
            &alpn,
            true,
            &mlkem_pub,
            &x25519_pub,
            Some(&p256_dummy),
        )
        .unwrap();
        let ff_exts = parse_ext_types(&ch_firefox);
        assert!(
            ff_exts.contains(&0x002d),
            "Firefox REALITY ClientHello must contain psk_key_exchange_modes (0x002d)"
        );
        assert!(
            ff_exts.contains(&0x0023),
            "Firefox REALITY ClientHello must contain session_ticket (0x0023)"
        );
        assert_eq!(
            find_ext_body(&ch_firefox, 0x002d).as_deref(),
            Some(&[0x01, 0x01][..])
        );
    }

    #[tokio::test]
    async fn test_reality_spider_x_fallback_http11_and_h2_and_mitm_alert() {
        use boring::asn1::Asn1Time;
        use boring::bn::{BigNum, MsbOption};
        use boring::hash::MessageDigest;
        use boring::nid::Nid;
        use boring::pkey::PKey;
        use boring::rsa::Rsa;
        use boring::ssl::{SslAcceptor, SslMethod, SslVersion};
        use boring::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
        use boring::x509::{X509Builder, X509NameBuilder};
        use futures::future::poll_fn;
        use rustls::RootCertStore;
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use std::sync::Arc;

        // Build trusted test CA + genuine certificate for `dest.example.org`
        let ca_rsa = Rsa::generate(2048).unwrap();
        let ca_pkey = PKey::from_rsa(ca_rsa).unwrap();
        let mut ca_nb = X509NameBuilder::new().unwrap();
        ca_nb
            .append_entry_by_nid(Nid::COMMONNAME, "Spider Test Root CA")
            .unwrap();
        let ca_name = ca_nb.build();

        let mut ca_b = X509Builder::new().unwrap();
        ca_b.set_version(2).unwrap();
        let mut ser = BigNum::new().unwrap();
        ser.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
        ca_b.set_serial_number(&ser.to_asn1_integer().unwrap())
            .unwrap();
        ca_b.set_subject_name(&ca_name).unwrap();
        ca_b.set_issuer_name(&ca_name).unwrap();
        ca_b.set_pubkey(&ca_pkey).unwrap();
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
        ca_b.sign(&ca_pkey, MessageDigest::sha256()).unwrap();
        let ca_cert = ca_b.build();

        let srv_rsa = Rsa::generate(2048).unwrap();
        let srv_pkey = PKey::from_rsa(srv_rsa).unwrap();
        let mut srv_nb = X509NameBuilder::new().unwrap();
        srv_nb
            .append_entry_by_nid(Nid::COMMONNAME, "dest.example.org")
            .unwrap();
        let srv_name = srv_nb.build();

        let mut sb = X509Builder::new().unwrap();
        sb.set_version(2).unwrap();
        let mut sser = BigNum::new().unwrap();
        sser.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
        sb.set_serial_number(&sser.to_asn1_integer().unwrap())
            .unwrap();
        sb.set_subject_name(&srv_name).unwrap();
        sb.set_issuer_name(&ca_name).unwrap();
        sb.set_pubkey(&srv_pkey).unwrap();
        sb.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        sb.set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        sb.append_extension(&BasicConstraints::new().build().unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .dns("dest.example.org")
            .build(&sb.x509v3_context(Some(&ca_cert), None))
            .unwrap();
        sb.append_extension(&san).unwrap();
        sb.sign(&ca_pkey, MessageDigest::sha256()).unwrap();
        let srv_cert = sb.build();

        let mut custom_roots = RootCertStore::empty();
        custom_roots
            .add(CertificateDer::from(ca_cert.to_der().unwrap()))
            .unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let custom_verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(custom_roots), provider)
                .build()
                .unwrap();

        let random_reality_pub = {
            let secret = X25519Secret::from([0x33u8; 32]);
            let pk = X25519PublicKey::from(&secret);
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pk.as_bytes())
        };
        let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443));

        // --- Case 1: Genuine WebPKI fallback over HTTP/1.1 (`spiderX = "/landing?from=reality"`) ---
        {
            let mut acc_b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
            acc_b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
            acc_b.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
            acc_b.set_private_key(&srv_pkey).unwrap();
            acc_b.set_certificate(&srv_cert).unwrap();
            acc_b.add_extra_chain_cert(ca_cert.clone()).unwrap();
            acc_b.set_alpn_select_callback(|_, client| {
                boring::ssl::select_next_proto(b"\x08http/1.1", client)
                    .ok_or(boring::ssl::AlpnError::NOACK)
            });
            let acceptor = acc_b.build();

            let (c_io, s_io) = tokio::io::duplex(65536);
            let srv_task = tokio::spawn(async move {
                let mut tls_srv = tokio_boring::accept(&acceptor, s_io).await.unwrap();
                let mut req_buf = vec![0u8; 2048];
                let n = tls_srv.read(&mut req_buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&req_buf[..n]).to_string();
                tls_srv
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n<html></html>")
                    .await
                    .unwrap();
                let _ = tls_srv.flush().await;
                // Read client `close_notify` -> clean EOF (`0` bytes)
                let mut eof_probe = [0u8; 8];
                let eof_n = tls_srv.read(&mut eof_probe).await.unwrap_or(0);
                (req_str, eof_n)
            });

            let rs = RealitySettings {
                server_name: Some("dest.example.org".into()),
                fingerprint: Some("safari".into()),
                public_key: String::new(),
                password: Some(random_reality_pub.clone()),
                short_id: "0102".into(),
                spider_x: Some("/landing?from=reality".into()),
                mldsa65_verify: None,
            };

            let res = connect_reality_with_verifier(
                sc_types::box_io_stream(c_io),
                &target,
                Some(&rs),
                Some(&["http/1.1"]),
                true,
                &custom_verifier,
            )
            .await;

            match res {
                Err(ScError::Tls(msg)) => {
                    assert_eq!(msg, "REALITY server fell back to dest (spiderX completed)");
                }
                other => panic!("expected spiderX fallback error, got {:?}", other.err()),
            }

            let (seen_req, eof_n) = srv_task.await.unwrap();
            assert!(seen_req.starts_with("GET /landing?from=reality HTTP/1.1\r\n"));
            assert!(seen_req.contains("Host: dest.example.org\r\n"));
            assert_eq!(eof_n, 0, "server must observe clean TLS close_notify");
        }

        // --- Case 2: Genuine WebPKI fallback over HTTP/2 (`ALPN = "h2"`) ---
        {
            let mut acc_b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
            acc_b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
            acc_b.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
            acc_b.set_private_key(&srv_pkey).unwrap();
            acc_b.set_certificate(&srv_cert).unwrap();
            acc_b.add_extra_chain_cert(ca_cert.clone()).unwrap();
            acc_b.set_alpn_select_callback(|_, client| {
                boring::ssl::select_next_proto(b"\x02h2\x08http/1.1", client)
                    .ok_or(boring::ssl::AlpnError::NOACK)
            });
            let acceptor = acc_b.build();

            let (c_io, s_io) = tokio::io::duplex(65536);
            let srv_task = tokio::spawn(async move {
                let tls_srv = tokio_boring::accept(&acceptor, s_io).await.unwrap();
                let mut h2_srv = h2::server::handshake(tls_srv).await.unwrap();
                let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
                let seen_path = req.uri().path_and_query().unwrap().as_str().to_string();
                let seen_auth = req
                    .uri()
                    .authority()
                    .map(|a| a.as_str().to_string())
                    .unwrap_or_default();
                let resp = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                send.send_data(Bytes::from_static(b"<h1>Real Site</h1>"), true)
                    .unwrap();
                let _ = poll_fn(|cx| h2_srv.poll_closed(cx)).await;
                (seen_path, seen_auth)
            });

            let rs = RealitySettings {
                server_name: Some("dest.example.org".into()),
                fingerprint: Some("chrome".into()),
                public_key: random_reality_pub.clone(),
                password: None,
                short_id: "0102".into(),
                spider_x: Some("spider-h2".into()),
                mldsa65_verify: None,
            };

            let res = connect_reality_with_verifier(
                sc_types::box_io_stream(c_io),
                &target,
                Some(&rs),
                Some(&["h2", "http/1.1"]),
                true,
                &custom_verifier,
            )
            .await;

            match res {
                Err(ScError::Tls(msg)) => {
                    assert_eq!(msg, "REALITY server fell back to dest (spiderX completed)");
                }
                other => panic!("expected H2 spiderX fallback error, got {:?}", other.err()),
            }

            let (seen_path, seen_auth) = srv_task.await.unwrap();
            assert_eq!(seen_path, "/spider-h2");
            assert_eq!(seen_auth, "dest.example.org");
        }

        // --- Case 3: Active MITM with untrusted cert -> client sends `bad_certificate (42)` TLS alert! ---
        {
            let mut acc_b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
            acc_b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
            acc_b.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
            acc_b.set_private_key(&srv_pkey).unwrap();
            acc_b.set_certificate(&srv_cert).unwrap();
            let acceptor = acc_b.build();

            let (c_io, s_io) = tokio::io::duplex(65536);
            let srv_task = tokio::spawn(async move {
                // BoringSSL server `accept` will read our encrypted `bad_certificate` alert and fail with SSL alert 42!
                let accept_res = tokio_boring::accept(&acceptor, s_io).await;
                accept_res
                    .expect_err("MITM server must receive fatal alert before handshake finishes")
                    .to_string()
            });

            let rs = RealitySettings {
                server_name: Some("dest.example.org".into()),
                fingerprint: Some("chrome".into()),
                public_key: random_reality_pub,
                password: None,
                short_id: "0102".into(),
                spider_x: Some("/".into()),
                mldsa65_verify: None,
            };

            // Use default WebPKI verifier (does NOT trust `ca_cert`) -> simulates MITM fake cert!
            let res = connect_reality(
                sc_types::box_io_stream(c_io),
                &target,
                Some(&rs),
                Some(&["h2", "http/1.1"]),
                true,
            )
            .await;

            assert!(res.is_err());
            let srv_err = srv_task.await.unwrap().to_ascii_lowercase();
            assert!(
                srv_err.contains("bad_certificate") || srv_err.contains("alert"),
                "expected MITM server to observe bad_certificate alert, got: {srv_err}"
            );
        }
    }

    #[tokio::test]
    async fn test_reality_poll_write_pending_interleaved_flush_and_vision_shrink() {
        use futures::future::poll_fn;

        // Duplex with tiny buffer (32 bytes) forces `Poll::Pending` mid-TLS-record!
        let (c_io, mut s_io) = tokio::io::duplex(32);
        let suite = Tls13Suite::Aes128GcmSha256;
        let mut c_stream = RealityTlsStream {
            raw_stream: Some(sc_types::box_io_stream(c_io)),
            raw_read_buf: VecDeque::with_capacity(16384),
            plain_read_buf: VecDeque::with_capacity(16384),
            post_hs_buf: VecDeque::with_capacity(1024),
            suite,
            s_ap_traffic: vec![0x99u8; 32],
            read_cipher: RecordCipher::new(suite, &[0x99u8; 32]).unwrap(),
            write_cipher: RecordCipher::new(suite, &[0x77u8; 32]).unwrap(),
            pending_write_record: Vec::new(),
            pending_write_pos: 0,
            pending_plain_len: None,
            shutdown_sent: false,
            eof_received: false,
            negotiated_alpn: None,
            can_vision_splice: true,
            vision_read_bypass: false,
            vision_write_bypass: false,
        };
        let mut srv_dec = RecordCipher::new(suite, &[0x77u8; 32]).unwrap();

        let payload = [0x5Au8; 200];

        // Step 1: First `poll_write` accepts & encrypts 200B into a 222B TLS record, writes 32B, and returns `Poll::Pending`.
        let first_poll = poll_fn(|cx| {
            let p = Pin::new(&mut c_stream).poll_write(cx, &payload);
            assert!(matches!(p, Poll::Pending));
            Poll::Ready(())
        })
        .await;
        let () = first_poll;

        // Drain server side concurrently while calling `flush()` BEFORE resuming `poll_write`!
        let reader_task = tokio::spawn(async move {
            let mut hdr = [0u8; 5];
            s_io.read_exact(&mut hdr).await.unwrap();
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            let mut body = vec![0u8; rlen];
            s_io.read_exact(&mut body).await.unwrap();
            let (ct, plain) = srv_dec.decrypt_record(&hdr, &body).unwrap();
            assert_eq!(ct, 0x17);
            // Verify NO duplicate second record was emitted!
            let mut extra = [0u8; 8];
            let extra_res =
                tokio::time::timeout(Duration::from_millis(40), s_io.read(&mut extra)).await;
            assert!(extra_res.is_err(), "must not emit duplicate TLS record");
            plain
        });

        c_stream.flush().await.unwrap();

        // Step 2: Resumed `poll_write` MUST report `Poll::Ready(Ok(200))` without re-encrypting!
        let n = poll_fn(|cx| Pin::new(&mut c_stream).poll_write(cx, &payload))
            .await
            .unwrap();
        assert_eq!(n, payload.len());
        let received = reader_task.await.unwrap();
        assert_eq!(received, payload);

        // Step 3: Enabling Vision read/write bypass frees outer TLS buffers (`capacity() == 0`)!
        assert!(c_stream.raw_read_buf.capacity() >= 16384);
        assert!(c_stream.plain_read_buf.capacity() >= 16384);
        let _ = c_stream.enable_vision_read_bypass().unwrap();
        assert_eq!(c_stream.raw_read_buf.capacity(), 0);
        assert_eq!(c_stream.plain_read_buf.capacity(), 0);
        assert_eq!(c_stream.post_hs_buf.capacity(), 0);
        assert_eq!(c_stream.s_ap_traffic.capacity(), 0);
        assert!(c_stream.enable_vision_write_bypass());
        assert_eq!(c_stream.pending_write_record.capacity(), 0);
    }
}

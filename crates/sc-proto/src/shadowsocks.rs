//! Shadowsocks outbound handler:
//! - Classic AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305`)
//!   with `EVP_BytesToKey` (MD5) + `HKDF-SHA1(info="ss-subkey")` + LE-incrementing in-place AEAD chunking
//! - Shadowsocks-2022 (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`,
//!   `2022-blake3-chacha20-poly1305`) with base64 PSK(s), BLAKE3 KDF, EIH, timestamp & salt echo
//!   verification, and UDP AES-ECB / XChaCha20 sessions with sliding-window replay protection
//!   and reusable 16 KiB receive buffers.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::cipher::{
    BlockDecrypt, BlockEncrypt, KeyInit as BlockKeyInit, generic_array::GenericArray,
};
use aes::{Aes128, Aes256};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use async_trait::async_trait;
use base64::Engine;
use bytes::{Buf, BufMut, BytesMut};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use hkdf::Hkdf;
use sc_transport::xhttp::XmuxPool;
use sc_types::config::{OutboundConfig, StreamSettings};
use sc_types::stats::OutboundTelemetry;
use sc_types::{
    AsyncStream, BoxDatagram, BoxStream, DnsResolver, ScError, OutboundDatagram, OutboundHandler,
    ProxyDialer, Result, TargetAddr,
};
use md5::{Digest as Md5Digest, Md5};
use parking_lot::Mutex as SyncMutex;
use rand::{Rng, RngCore};
use serde::Deserialize;
use sha1::Sha1;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Mutex as AsyncMutex;

use crate::addr::{decode_socks5_addr_port, encode_socks5_addr_port, socks5_addr_port_len};

const AEAD_TAG_LEN: usize = 16;
const LEGACY_MAX_CHUNK_PLAIN: usize = 8158; // xray buf.Size(8192) - 16 - 18
const SS2022_MAX_CHUNK_PLAIN: usize = 16384;
const SS2022_MAX_PADDING: usize = 900;
const SS2022_HEADER_CLIENT: u8 = 0x00;
const SS2022_HEADER_SERVER: u8 = 0x01;
const SS2022_MAX_TIME_DIFF_SECS: u64 = 30;
const INITIAL_UDP_RECV_BUF_CAP: usize = 16384;
const MAX_UDP_RECV_BUF_CAP: usize = 65535;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[inline]
fn read_be_u64_at(slice: &[u8], offset: usize) -> Result<u64> {
    let end = offset.saturating_add(8);
    if slice.len() < end {
        return Err(ScError::Protocol("truncated 8-byte integer".into()));
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&slice[offset..end]);
    Ok(u64::from_be_bytes(b))
}

/// Increment nonce in little-endian byte order (`nonce[0]++` with carry).
#[inline]
pub fn increment_nonce_le(nonce: &mut [u8]) {
    for b in nonce.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            return;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyCipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
}

impl LegacyCipherKind {
    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 | Self::XChaCha20Poly1305 => 32,
        }
    }

    pub fn salt_len(self) -> usize {
        self.key_len()
    }

    pub fn nonce_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 => 24,
            Self::Aes128Gcm | Self::Aes256Gcm | Self::ChaCha20Poly1305 => 12,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ss2022CipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Ss2022CipherKind {
    pub fn key_salt_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    pub fn is_chacha(self) -> bool {
        matches!(self, Self::ChaCha20Poly1305)
    }
}

/// Runtime AEAD cipher wrapper supporting 12-byte and 24-byte nonces with zero-alloc in-place operations.
enum AeadBox {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
    XChaCha20(Box<XChaCha20Poly1305>),
}

impl AeadBox {
    fn from_legacy(kind: LegacyCipherKind, key: &[u8]) -> Result<Self> {
        match kind {
            LegacyCipherKind::Aes128Gcm => Aes128Gcm::new_from_slice(key)
                .map(|c| Self::Aes128(Box::new(c)))
                .map_err(|_| ScError::Protocol("invalid AES-128-GCM key length".into())),
            LegacyCipherKind::Aes256Gcm => Aes256Gcm::new_from_slice(key)
                .map(|c| Self::Aes256(Box::new(c)))
                .map_err(|_| ScError::Protocol("invalid AES-256-GCM key length".into())),
            LegacyCipherKind::ChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(key)
                .map(|c| Self::ChaCha20(Box::new(c)))
                .map_err(|_| ScError::Protocol("invalid ChaCha20-Poly1305 key length".into())),
            LegacyCipherKind::XChaCha20Poly1305 => XChaCha20Poly1305::new_from_slice(key)
                .map(|c| Self::XChaCha20(Box::new(c)))
                .map_err(|_| ScError::Protocol("invalid XChaCha20-Poly1305 key length".into())),
        }
    }

    fn from_ss2022_stream(kind: Ss2022CipherKind, key: &[u8]) -> Result<Self> {
        match kind {
            Ss2022CipherKind::Aes128Gcm => Aes128Gcm::new_from_slice(key)
                .map(|c| Self::Aes128(Box::new(c)))
                .map_err(|_| ScError::Protocol("invalid SS2022 AES-128-GCM key".into())),
            Ss2022CipherKind::Aes256Gcm => Aes256Gcm::new_from_slice(key)
                .map(|c| Self::Aes256(Box::new(c)))
                .map_err(|_| ScError::Protocol("invalid SS2022 AES-256-GCM key".into())),
            Ss2022CipherKind::ChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(key)
                .map(|c| Self::ChaCha20(Box::new(c)))
                .map_err(|_| ScError::Protocol("invalid SS2022 ChaCha20-Poly1305 key".into())),
        }
    }

    fn expected_nonce_len(&self) -> usize {
        match self {
            Self::XChaCha20(_) => 24,
            Self::Aes128(_) | Self::Aes256(_) | Self::ChaCha20(_) => 12,
        }
    }

    fn seal_in_place_detached(
        &self,
        nonce: &[u8],
        buffer: &mut [u8],
    ) -> io::Result<[u8; AEAD_TAG_LEN]> {
        if nonce.len() != self.expected_nonce_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Shadowsocks AEAD nonce length mismatch",
            ));
        }
        let tag = match self {
            Self::Aes128(c) => {
                c.encrypt_in_place_detached(GenericArray::from_slice(nonce), b"", buffer)
            }
            Self::Aes256(c) => {
                c.encrypt_in_place_detached(GenericArray::from_slice(nonce), b"", buffer)
            }
            Self::ChaCha20(c) => {
                c.encrypt_in_place_detached(GenericArray::from_slice(nonce), b"", buffer)
            }
            Self::XChaCha20(c) => {
                c.encrypt_in_place_detached(GenericArray::from_slice(nonce), b"", buffer)
            }
        }
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Shadowsocks AEAD seal failed"))?;
        let mut out = [0u8; AEAD_TAG_LEN];
        out.copy_from_slice(&tag);
        Ok(out)
    }

    fn open_in_place_detached(
        &self,
        nonce: &[u8],
        buffer: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> io::Result<()> {
        if nonce.len() != self.expected_nonce_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Shadowsocks AEAD nonce length mismatch",
            ));
        }
        let ga_tag = GenericArray::from_slice(tag);
        let res = match self {
            Self::Aes128(c) => {
                c.decrypt_in_place_detached(GenericArray::from_slice(nonce), b"", buffer, ga_tag)
            }
            Self::Aes256(c) => {
                c.decrypt_in_place_detached(GenericArray::from_slice(nonce), b"", buffer, ga_tag)
            }
            Self::ChaCha20(c) => {
                c.decrypt_in_place_detached(GenericArray::from_slice(nonce), b"", buffer, ga_tag)
            }
            Self::XChaCha20(c) => {
                c.decrypt_in_place_detached(GenericArray::from_slice(nonce), b"", buffer, ga_tag)
            }
        };
        res.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Shadowsocks AEAD open failed"))
    }

    #[cfg(test)]
    fn seal(&self, nonce: &[u8], plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN);
        out.extend_from_slice(plaintext);
        let tag = self.seal_in_place_detached(nonce, &mut out)?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    #[cfg(test)]
    fn open(&self, nonce: &[u8], ciphertext: &[u8]) -> io::Result<Vec<u8>> {
        if ciphertext.len() < AEAD_TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ciphertext shorter than AEAD tag",
            ));
        }
        let pt_len = ciphertext.len() - AEAD_TAG_LEN;
        let mut buf = ciphertext[..pt_len].to_vec();
        let mut tag = [0u8; AEAD_TAG_LEN];
        tag.copy_from_slice(&ciphertext[pt_len..]);
        self.open_in_place_detached(nonce, &mut buf, &tag)?;
        Ok(buf)
    }
}

/// OpenSSL `EVP_BytesToKey` with MD5 (`D_0 = MD5(pw)`, `D_i = MD5(D_{i-1} || pw)`).
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len + 16);
    let mut prev: Option<[u8; 16]> = None;
    while out.len() < key_len {
        let mut md5 = Md5::new();
        if let Some(p) = &prev {
            md5.update(p);
        }
        md5.update(password);
        let block: [u8; 16] = md5.finalize().into();
        out.extend_from_slice(&block);
        prev = Some(block);
    }
    out.truncate(key_len);
    out
}

/// Classic Shadowsocks `HKDF-SHA1(ikm = master_key, salt = salt, info = b"ss-subkey")`.
pub fn hkdf_sha1_subkey(master_key: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut subkey = vec![0u8; key_len];
    let _ = hk.expand(b"ss-subkey", &mut subkey);
    subkey
}

/// Shadowsocks-2022 BLAKE3 session subkey (`"shadowsocks 2022 session subkey"`).
pub fn ss2022_derive_session_subkey(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut km = Vec::with_capacity(psk.len() + salt.len());
    km.extend_from_slice(psk);
    km.extend_from_slice(salt);
    let derived = blake3::derive_key("shadowsocks 2022 session subkey", &km);
    derived[..key_len].to_vec()
}

/// Shadowsocks-2022 BLAKE3 identity subkey (`"shadowsocks 2022 identity subkey"`).
pub fn ss2022_derive_identity_subkey(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut km = Vec::with_capacity(psk.len() + salt.len());
    km.extend_from_slice(psk);
    km.extend_from_slice(salt);
    let derived = blake3::derive_key("shadowsocks 2022 identity subkey", &km);
    derived[..key_len].to_vec()
}

/// Shadowsocks-2022 EIH PSK hash (`BLAKE3(user_psk)[..16]`).
pub fn ss2022_psk_hash(psk: &[u8]) -> [u8; 16] {
    let h = blake3::hash(psk);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.as_bytes()[..16]);
    out
}

fn aes_ecb_encrypt_block(key: &[u8], input: &[u8; 16]) -> Result<[u8; 16]> {
    let mut block = GenericArray::clone_from_slice(input);
    match key.len() {
        16 => {
            let c = Aes128::new_from_slice(key)
                .map_err(|_| ScError::Protocol("invalid AES-128 block key".into()))?;
            c.encrypt_block(&mut block);
        }
        32 => {
            let c = Aes256::new_from_slice(key)
                .map_err(|_| ScError::Protocol("invalid AES-256 block key".into()))?;
            c.encrypt_block(&mut block);
        }
        _ => return Err(ScError::Protocol("invalid AES block key length".into())),
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    Ok(out)
}

fn aes_ecb_decrypt_block(key: &[u8], input: &[u8; 16]) -> Result<[u8; 16]> {
    let mut block = GenericArray::clone_from_slice(input);
    match key.len() {
        16 => {
            let c = Aes128::new_from_slice(key)
                .map_err(|_| ScError::Protocol("invalid AES-128 block key".into()))?;
            c.decrypt_block(&mut block);
        }
        32 => {
            let c = Aes256::new_from_slice(key)
                .map_err(|_| ScError::Protocol("invalid AES-256 block key".into()))?;
            c.decrypt_block(&mut block);
        }
        _ => return Err(ScError::Protocol("invalid AES block key length".into())),
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    Ok(out)
}

fn parse_ss2022_psk_list(password: &str, key_len: usize, is_chacha: bool) -> Result<Vec<Vec<u8>>> {
    let parts: Vec<&str> = password.split(':').collect();
    if is_chacha && parts.len() > 1 {
        return Err(ScError::Config(
            "Shadowsocks-2022 multi-key EIH is not supported for chacha20-poly1305".into(),
        ));
    }
    let mut list = Vec::with_capacity(parts.len());
    for part in parts {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(part)
            .unwrap_or_else(|_| part.as_bytes().to_vec());
        if decoded.len() != key_len {
            return Err(ScError::Config(format!(
                "invalid Shadowsocks-2022 PSK length: got {} bytes, expected {key_len}",
                decoded.len()
            )));
        }
        list.push(decoded);
    }
    if list.is_empty() {
        return Err(ScError::Config("Shadowsocks-2022 PSK is empty".into()));
    }
    Ok(list)
}

#[derive(Clone)]
enum SsSpec {
    Legacy {
        kind: LegacyCipherKind,
        master_key: Vec<u8>,
    },
    V2022 {
        kind: Ss2022CipherKind,
        psk_list: Vec<Vec<u8>>,
        final_psk: Vec<u8>,
    },
}

impl SsSpec {
    fn parse(method: &str, password: &str) -> Result<Self> {
        let m = method.trim().to_ascii_lowercase();
        match m.as_str() {
            "aes-128-gcm" | "aead_aes_128_gcm" => {
                let kind = LegacyCipherKind::Aes128Gcm;
                Ok(Self::Legacy {
                    kind,
                    master_key: evp_bytes_to_key(password.as_bytes(), kind.key_len()),
                })
            }
            "aes-256-gcm" | "aead_aes_256_gcm" => {
                let kind = LegacyCipherKind::Aes256Gcm;
                Ok(Self::Legacy {
                    kind,
                    master_key: evp_bytes_to_key(password.as_bytes(), kind.key_len()),
                })
            }
            "chacha20-poly1305" | "aead_chacha20_poly1305" | "chacha20-ietf-poly1305" => {
                let kind = LegacyCipherKind::ChaCha20Poly1305;
                Ok(Self::Legacy {
                    kind,
                    master_key: evp_bytes_to_key(password.as_bytes(), kind.key_len()),
                })
            }
            "xchacha20-poly1305" | "aead_xchacha20_poly1305" | "xchacha20-ietf-poly1305" => {
                let kind = LegacyCipherKind::XChaCha20Poly1305;
                Ok(Self::Legacy {
                    kind,
                    master_key: evp_bytes_to_key(password.as_bytes(), kind.key_len()),
                })
            }
            "2022-blake3-aes-128-gcm" => {
                let kind = Ss2022CipherKind::Aes128Gcm;
                let psk_list = parse_ss2022_psk_list(password, kind.key_salt_len(), false)?;
                let final_psk = psk_list.last().cloned().unwrap_or_default();
                Ok(Self::V2022 {
                    kind,
                    psk_list,
                    final_psk,
                })
            }
            "2022-blake3-aes-256-gcm" => {
                let kind = Ss2022CipherKind::Aes256Gcm;
                let psk_list = parse_ss2022_psk_list(password, kind.key_salt_len(), false)?;
                let final_psk = psk_list.last().cloned().unwrap_or_default();
                Ok(Self::V2022 {
                    kind,
                    psk_list,
                    final_psk,
                })
            }
            "2022-blake3-chacha20-poly1305" => {
                let kind = Ss2022CipherKind::ChaCha20Poly1305;
                let psk_list = parse_ss2022_psk_list(password, kind.key_salt_len(), true)?;
                let final_psk = psk_list.last().cloned().unwrap_or_default();
                Ok(Self::V2022 {
                    kind,
                    psk_list,
                    final_psk,
                })
            }
            other => Err(ScError::Config(format!(
                "unsupported Shadowsocks cipher method: {other}"
            ))),
        }
    }
}

/// Encode `[AEAD(u16 BE len), AEAD(part_a || part_b)]` directly into `out` in-place with 0 heap allocations.
fn encode_aead_chunk_parts(
    cipher: &AeadBox,
    nonce: &mut [u8],
    part_a: &[u8],
    part_b: &[u8],
    out: &mut BytesMut,
) -> io::Result<()> {
    let total_len = part_a.len() + part_b.len();
    out.reserve(2 + AEAD_TAG_LEN + total_len + AEAD_TAG_LEN);

    let mut len_block = (total_len as u16).to_be_bytes();
    let len_tag = cipher.seal_in_place_detached(nonce, &mut len_block)?;
    increment_nonce_le(nonce);
    out.extend_from_slice(&len_block);
    out.extend_from_slice(&len_tag);

    let body_start = out.len();
    out.extend_from_slice(part_a);
    out.extend_from_slice(part_b);
    let body_tag = cipher.seal_in_place_detached(nonce, &mut out[body_start..])?;
    increment_nonce_le(nonce);
    out.extend_from_slice(&body_tag);
    Ok(())
}

#[inline]
fn encode_aead_chunk(
    cipher: &AeadBox,
    nonce: &mut [u8],
    payload: &[u8],
    out: &mut BytesMut,
) -> io::Result<()> {
    encode_aead_chunk_parts(cipher, nonce, payload, &[], out)
}

#[inline]
fn decrypt_chunk_len_in_place(
    cipher: &AeadBox,
    nonce: &mut [u8],
    raw_in: &mut BytesMut,
) -> io::Result<u16> {
    let mut len_buf = [raw_in[0], raw_in[1]];
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&raw_in[2..2 + AEAD_TAG_LEN]);
    cipher.open_in_place_detached(nonce, &mut len_buf, &tag)?;
    increment_nonce_le(nonce);
    raw_in.advance(2 + AEAD_TAG_LEN);
    Ok(u16::from_be_bytes(len_buf))
}

#[inline]
fn decrypt_bytes_mut_in_place(
    cipher: &AeadBox,
    nonce: &mut [u8],
    raw_in: &mut BytesMut,
    cipher_len: usize,
    plain_out: &mut BytesMut,
) -> io::Result<()> {
    let mut chunk = raw_in.split_to(cipher_len);
    let plain_len = cipher_len - AEAD_TAG_LEN;
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&chunk[plain_len..]);
    cipher.open_in_place_detached(nonce, &mut chunk[..plain_len], &tag)?;
    increment_nonce_le(nonce);
    chunk.truncate(plain_len);
    if plain_out.is_empty() {
        *plain_out = chunk;
    } else {
        plain_out.extend_from_slice(&chunk);
    }
    Ok(())
}

// ============================================================================
// Classic Shadowsocks AEAD TCP Stream
// ============================================================================

enum LegacyReadState {
    Salt { salt_len: usize },
    ChunkLen,
    ChunkPayload { cipher_len: usize },
    Eof,
}

struct LegacySsStream {
    inner: BoxStream,
    kind: LegacyCipherKind,
    master_key: Vec<u8>,

    // Uplink
    pending_client_salt: Option<Vec<u8>>,
    pending_target_addr: Option<Vec<u8>>,
    handshake_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    header_read_waker: Option<std::task::Waker>,
    up_cipher: AeadBox,
    up_nonce: Vec<u8>,
    write_buf: BytesMut,

    // Downlink
    read_state: LegacyReadState,
    down_cipher: Option<AeadBox>,
    down_nonce: Vec<u8>,
    raw_in: BytesMut,
    plain_out: BytesMut,
}

impl LegacySsStream {
    fn new(
        inner: BoxStream,
        kind: LegacyCipherKind,
        master_key: Vec<u8>,
        target: &TargetAddr,
    ) -> Result<Self> {
        let mut client_salt = vec![0u8; kind.salt_len()];
        rand::thread_rng().fill_bytes(&mut client_salt);
        let up_subkey = hkdf_sha1_subkey(&master_key, &client_salt, kind.key_len());
        let up_cipher = AeadBox::from_legacy(kind, &up_subkey)?;

        let mut addr_bytes = Vec::with_capacity(32);
        encode_socks5_addr_port(&mut addr_bytes, target)?;

        Ok(Self {
            inner,
            kind,
            master_key,
            pending_client_salt: Some(client_salt),
            pending_target_addr: Some(addr_bytes),
            handshake_timer: None,
            header_read_waker: None,
            up_cipher,
            up_nonce: vec![0u8; kind.nonce_len()],
            write_buf: BytesMut::new(),
            read_state: LegacyReadState::Salt {
                salt_len: kind.salt_len(),
            },
            down_cipher: None,
            down_nonce: vec![0u8; kind.nonce_len()],
            raw_in: BytesMut::with_capacity(8192),
            plain_out: BytesMut::new(),
        })
    }

    fn emit_initial_chunk(&mut self, first_payload: &[u8]) -> io::Result<()> {
        if let Some(addr_bytes) = self.pending_target_addr.take() {
            self.handshake_timer = None;
            if let Some(w) = self.header_read_waker.take() {
                w.wake();
            }
            if let Some(salt) = self.pending_client_salt.take() {
                self.write_buf.extend_from_slice(&salt);
            }
            encode_aead_chunk_parts(
                &self.up_cipher,
                &mut self.up_nonce,
                &addr_bytes,
                first_payload,
                &mut self.write_buf,
            )?;
        }
        Ok(())
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            let n = match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Shadowsocks stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            self.write_buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }

    fn try_decode_read_frames(&mut self) -> io::Result<()> {
        loop {
            match self.read_state {
                LegacyReadState::Salt { salt_len } => {
                    if self.raw_in.len() < salt_len {
                        return Ok(());
                    }
                    let server_salt = self.raw_in.split_to(salt_len);
                    let subkey =
                        hkdf_sha1_subkey(&self.master_key, &server_salt, self.kind.key_len());
                    let cipher = AeadBox::from_legacy(self.kind, &subkey)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    self.down_cipher = Some(cipher);
                    self.read_state = LegacyReadState::ChunkLen;
                }
                LegacyReadState::ChunkLen => {
                    if self.raw_in.len() < 2 + AEAD_TAG_LEN {
                        return Ok(());
                    }
                    let cipher = self.down_cipher.as_ref().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "down_cipher not initialized")
                    })?;
                    let plen = decrypt_chunk_len_in_place(
                        cipher,
                        &mut self.down_nonce,
                        &mut self.raw_in,
                    )? as usize;
                    if plen == 0 {
                        self.read_state = LegacyReadState::Eof;
                        return Ok(());
                    }
                    self.read_state = LegacyReadState::ChunkPayload {
                        cipher_len: plen + AEAD_TAG_LEN,
                    };
                }
                LegacyReadState::ChunkPayload { cipher_len } => {
                    if self.raw_in.len() < cipher_len {
                        return Ok(());
                    }
                    let cipher = self.down_cipher.as_ref().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "down_cipher not initialized")
                    })?;
                    decrypt_bytes_mut_in_place(
                        cipher,
                        &mut self.down_nonce,
                        &mut self.raw_in,
                        cipher_len,
                        &mut self.plain_out,
                    )?;
                    self.read_state = LegacyReadState::ChunkLen;
                }
                LegacyReadState::Eof => return Ok(()),
            }
        }
    }
}

impl AsyncRead for LegacySsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !self.plain_out.is_empty() {
                let n = buf.remaining().min(self.plain_out.len());
                buf.put_slice(&self.plain_out.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if matches!(self.read_state, LegacyReadState::Eof) {
                return Poll::Ready(Ok(()));
            }

            if self.pending_target_addr.is_some() {
                let timer = self.handshake_timer.get_or_insert_with(|| {
                    Box::pin(tokio::time::sleep(Duration::from_millis(100)))
                });
                if timer.as_mut().poll(cx).is_ready() {
                    self.emit_initial_chunk(&[])?;
                } else {
                    self.header_read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
            if !self.write_buf.is_empty() {
                let _ = self.poll_drain_write(cx)?;
            }

            let mut scratch = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut scratch);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        if self.raw_in.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated Shadowsocks AEAD chunk at EOF",
                        )));
                    }
                    self.raw_in.extend_from_slice(filled);
                    self.try_decode_read_frames()?;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for LegacySsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }

        let mut offset = 0usize;
        if let Some(addr_len) = self.pending_target_addr.as_ref().map(Vec::len) {
            let first_max = LEGACY_MAX_CHUNK_PLAIN.saturating_sub(addr_len).max(1);
            let take = buf.len().min(first_max);
            self.emit_initial_chunk(&buf[..take])?;
            offset += take;
        } else {
            let accept = buf.len().min(LEGACY_MAX_CHUNK_PLAIN * 2);
            while offset < accept {
                let end = (offset + LEGACY_MAX_CHUNK_PLAIN).min(accept);
                let this = &mut *self;
                encode_aead_chunk(
                    &this.up_cipher,
                    &mut this.up_nonce,
                    &buf[offset..end],
                    &mut this.write_buf,
                )?;
                offset = end;
            }
        }

        if let Poll::Ready(Err(e)) = self.poll_drain_write(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(offset))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending_target_addr.is_some() {
            self.emit_initial_chunk(&[])?;
        }
        match self.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending_target_addr.is_some() {
            self.emit_initial_chunk(&[])?;
        }
        match self.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncStream for LegacySsStream {
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.inner.negotiated_alpn()
    }
}

// ============================================================================
// Shadowsocks-2022 TCP Stream
// ============================================================================

enum Ss2022ReadState {
    ResponseHeader,
    InitialPayload { cipher_len: usize },
    ChunkLen,
    ChunkPayload { cipher_len: usize },
}

struct Ss2022Stream {
    inner: BoxStream,
    kind: Ss2022CipherKind,
    psk_list: Vec<Vec<u8>>,
    final_psk: Vec<u8>,
    client_salt: Vec<u8>,

    // Uplink
    pending_target_addr: Option<Vec<u8>>,
    handshake_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    header_read_waker: Option<std::task::Waker>,
    up_cipher: AeadBox,
    up_nonce: [u8; 12],
    write_buf: BytesMut,

    // Downlink
    read_state: Ss2022ReadState,
    down_cipher: Option<AeadBox>,
    down_nonce: [u8; 12],
    raw_in: BytesMut,
    plain_out: BytesMut,
}

impl Ss2022Stream {
    fn new(
        inner: BoxStream,
        kind: Ss2022CipherKind,
        psk_list: Vec<Vec<u8>>,
        final_psk: Vec<u8>,
        target: &TargetAddr,
    ) -> Result<Self> {
        let key_len = kind.key_salt_len();
        let mut client_salt = vec![0u8; key_len];
        rand::thread_rng().fill_bytes(&mut client_salt);

        let session_key = ss2022_derive_session_subkey(&final_psk, &client_salt, key_len);
        let up_cipher = AeadBox::from_ss2022_stream(kind, &session_key)?;

        let mut addr_bytes = Vec::with_capacity(socks5_addr_port_len(target)?);
        encode_socks5_addr_port(&mut addr_bytes, target)?;

        Ok(Self {
            inner,
            kind,
            psk_list,
            final_psk,
            client_salt,
            pending_target_addr: Some(addr_bytes),
            handshake_timer: None,
            header_read_waker: None,
            up_cipher,
            up_nonce: [0u8; 12],
            write_buf: BytesMut::new(),
            read_state: Ss2022ReadState::ResponseHeader,
            down_cipher: None,
            down_nonce: [0u8; 12],
            raw_in: BytesMut::with_capacity(8192),
            plain_out: BytesMut::new(),
        })
    }

    fn emit_handshake(&mut self, initial_payload: &[u8]) -> io::Result<()> {
        let Some(addr_bytes) = self.pending_target_addr.take() else {
            return Ok(());
        };
        self.handshake_timer = None;
        if let Some(w) = self.header_read_waker.take() {
            w.wake();
        }

        let key_len = self.kind.key_salt_len();
        let pad_len = if initial_payload.len() < SS2022_MAX_PADDING {
            rand::thread_rng().gen_range(1..=SS2022_MAX_PADDING)
        } else {
            0
        };
        let var_hdr_len = addr_bytes.len() + 2 + pad_len + initial_payload.len();
        if var_hdr_len > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SS2022 variable header overflow",
            ));
        }

        let eih_blocks = self.psk_list.len().saturating_sub(1);
        self.write_buf.reserve(
            self.client_salt.len()
                + eih_blocks * 16
                + 11
                + AEAD_TAG_LEN
                + var_hdr_len
                + AEAD_TAG_LEN,
        );
        self.write_buf.extend_from_slice(&self.client_salt);

        // Optional multi-user EIH headers (AES ciphers only).
        for i in 0..eih_blocks {
            let id_subkey =
                ss2022_derive_identity_subkey(&self.psk_list[i], &self.client_salt, key_len);
            let next_hash = ss2022_psk_hash(&self.psk_list[i + 1]);
            let eih = aes_ecb_encrypt_block(&id_subkey, &next_hash)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            self.write_buf.extend_from_slice(&eih);
        }

        // Fixed request header chunk: [0x00, unix_secs_u64_be, var_hdr_len_u16_be] (11B + 16B tag)
        let mut fixed_plain = [0u8; 11];
        fixed_plain[0] = SS2022_HEADER_CLIENT;
        fixed_plain[1..9].copy_from_slice(&now_unix_secs().to_be_bytes());
        fixed_plain[9..11].copy_from_slice(&(var_hdr_len as u16).to_be_bytes());

        let fixed_tag = self
            .up_cipher
            .seal_in_place_detached(&self.up_nonce, &mut fixed_plain)?;
        increment_nonce_le(&mut self.up_nonce);
        self.write_buf.extend_from_slice(&fixed_plain);
        self.write_buf.extend_from_slice(&fixed_tag);

        // Variable request header chunk sealed directly inside `write_buf` in-place
        let var_start = self.write_buf.len();
        self.write_buf.extend_from_slice(&addr_bytes);
        self.write_buf.put_u16(pad_len as u16);
        if pad_len > 0 {
            self.write_buf.put_bytes(0u8, pad_len);
        }
        self.write_buf.extend_from_slice(initial_payload);
        let var_tag = self
            .up_cipher
            .seal_in_place_detached(&self.up_nonce, &mut self.write_buf[var_start..])?;
        increment_nonce_le(&mut self.up_nonce);
        self.write_buf.extend_from_slice(&var_tag);

        Ok(())
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            let n = match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "SS2022 stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            self.write_buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }

    fn try_decode_read_frames(&mut self) -> io::Result<()> {
        let key_len = self.kind.key_salt_len();
        loop {
            match self.read_state {
                Ss2022ReadState::ResponseHeader => {
                    let fixed_plain_len = 1 + 8 + key_len + 2;
                    let needed = key_len + fixed_plain_len + AEAD_TAG_LEN;
                    if self.raw_in.len() < needed {
                        return Ok(());
                    }
                    let mut hdr_bytes = self.raw_in.split_to(needed);
                    let resp_key = ss2022_derive_session_subkey(
                        &self.final_psk,
                        &hdr_bytes[..key_len],
                        key_len,
                    );
                    let cipher = AeadBox::from_ss2022_stream(self.kind, &resp_key)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

                    let ct_end = key_len + fixed_plain_len;
                    let mut tag = [0u8; AEAD_TAG_LEN];
                    tag.copy_from_slice(&hdr_bytes[ct_end..ct_end + AEAD_TAG_LEN]);
                    cipher.open_in_place_detached(
                        &self.down_nonce,
                        &mut hdr_bytes[key_len..ct_end],
                        &tag,
                    )?;
                    increment_nonce_le(&mut self.down_nonce);
                    let fixed_pt = &hdr_bytes[key_len..ct_end];

                    if fixed_pt[0] != SS2022_HEADER_SERVER {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SS2022 invalid response header type",
                        ));
                    }
                    let mut ts_bytes = [0u8; 8];
                    ts_bytes.copy_from_slice(&fixed_pt[1..9]);
                    let srv_ts = u64::from_be_bytes(ts_bytes);
                    if now_unix_secs().abs_diff(srv_ts) > SS2022_MAX_TIME_DIFF_SECS {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SS2022 server timestamp out of tolerance",
                        ));
                    }
                    let echoed_salt = &fixed_pt[9..9 + key_len];
                    if !bool::from(echoed_salt.ct_eq(&self.client_salt)) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SS2022 echoed request salt mismatch",
                        ));
                    }
                    let init_len =
                        u16::from_be_bytes([fixed_pt[9 + key_len], fixed_pt[10 + key_len]])
                            as usize;

                    self.down_cipher = Some(cipher);
                    self.read_state = if init_len > 0 {
                        Ss2022ReadState::InitialPayload {
                            cipher_len: init_len + AEAD_TAG_LEN,
                        }
                    } else {
                        Ss2022ReadState::ChunkLen
                    };
                }
                Ss2022ReadState::InitialPayload { cipher_len } => {
                    if self.raw_in.len() < cipher_len {
                        return Ok(());
                    }
                    let cipher = self.down_cipher.as_ref().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "down_cipher not initialized")
                    })?;
                    decrypt_bytes_mut_in_place(
                        cipher,
                        &mut self.down_nonce,
                        &mut self.raw_in,
                        cipher_len,
                        &mut self.plain_out,
                    )?;
                    self.read_state = Ss2022ReadState::ChunkLen;
                }
                Ss2022ReadState::ChunkLen => {
                    if self.raw_in.len() < 2 + AEAD_TAG_LEN {
                        return Ok(());
                    }
                    let cipher = self.down_cipher.as_ref().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "down_cipher not initialized")
                    })?;
                    let plen = decrypt_chunk_len_in_place(
                        cipher,
                        &mut self.down_nonce,
                        &mut self.raw_in,
                    )? as usize;
                    if plen == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SS2022 zero-length stream chunk is invalid",
                        ));
                    }
                    self.read_state = Ss2022ReadState::ChunkPayload {
                        cipher_len: plen + AEAD_TAG_LEN,
                    };
                }
                Ss2022ReadState::ChunkPayload { cipher_len } => {
                    if self.raw_in.len() < cipher_len {
                        return Ok(());
                    }
                    let cipher = self.down_cipher.as_ref().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "down_cipher not initialized")
                    })?;
                    decrypt_bytes_mut_in_place(
                        cipher,
                        &mut self.down_nonce,
                        &mut self.raw_in,
                        cipher_len,
                        &mut self.plain_out,
                    )?;
                    self.read_state = Ss2022ReadState::ChunkLen;
                }
            }
        }
    }
}

impl AsyncRead for Ss2022Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !self.plain_out.is_empty() {
                let n = buf.remaining().min(self.plain_out.len());
                buf.put_slice(&self.plain_out.split_to(n));
                return Poll::Ready(Ok(()));
            }

            if self.pending_target_addr.is_some() {
                let timer = self.handshake_timer.get_or_insert_with(|| {
                    Box::pin(tokio::time::sleep(Duration::from_millis(100)))
                });
                if timer.as_mut().poll(cx).is_ready() {
                    self.emit_handshake(&[])?;
                } else {
                    self.header_read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
            if !self.write_buf.is_empty() {
                let _ = self.poll_drain_write(cx)?;
            }

            let mut scratch = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut scratch);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        if self.raw_in.is_empty()
                            && !matches!(self.read_state, Ss2022ReadState::ResponseHeader)
                        {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "SS2022 connection closed before response completed",
                        )));
                    }
                    self.raw_in.extend_from_slice(filled);
                    self.try_decode_read_frames()?;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for Ss2022Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }

        let mut offset = 0usize;
        if self.pending_target_addr.is_some() {
            let take = buf.len().min(SS2022_MAX_CHUNK_PLAIN);
            self.emit_handshake(&buf[..take])?;
            offset += take;
        } else {
            let accept = buf.len().min(SS2022_MAX_CHUNK_PLAIN * 2);
            while offset < accept {
                let end = (offset + SS2022_MAX_CHUNK_PLAIN).min(accept);
                let this = &mut *self;
                encode_aead_chunk(
                    &this.up_cipher,
                    &mut this.up_nonce,
                    &buf[offset..end],
                    &mut this.write_buf,
                )?;
                offset = end;
            }
        }

        if let Poll::Ready(Err(e)) = self.poll_drain_write(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(offset))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending_target_addr.is_some() {
            self.emit_handshake(&[])?;
        }
        match self.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending_target_addr.is_some() {
            self.emit_handshake(&[])?;
        }
        match self.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncStream for Ss2022Stream {
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.inner.negotiated_alpn()
    }
}

// ============================================================================
// Shadowsocks UDP Datagrams (Classic AEAD & Shadowsocks-2022)
// ============================================================================

pub fn encode_legacy_udp_packet(
    kind: LegacyCipherKind,
    master_key: &[u8],
    target: &TargetAddr,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let salt_len = kind.salt_len();
    let addr_len = socks5_addr_port_len(target)?;
    let mut packet = Vec::with_capacity(salt_len + addr_len + payload.len() + AEAD_TAG_LEN);
    packet.resize(salt_len, 0u8);
    rand::thread_rng().fill_bytes(&mut packet[..salt_len]);

    let subkey = hkdf_sha1_subkey(master_key, &packet[..salt_len], kind.key_len());
    let cipher = AeadBox::from_legacy(kind, &subkey)?;

    encode_socks5_addr_port(&mut packet, target)?;
    packet.extend_from_slice(payload);

    let zero_nonce = [0u8; 24];
    let tag = cipher
        .seal_in_place_detached(&zero_nonce[..kind.nonce_len()], &mut packet[salt_len..])
        .map_err(ScError::Io)?;
    packet.extend_from_slice(&tag);
    Ok(packet)
}

/// Decrypt a classic Shadowsocks AEAD UDP packet in-place inside `raw`, returning `(source_addr, payload_range)`.
pub fn decode_legacy_udp_packet_in_place(
    kind: LegacyCipherKind,
    master_key: &[u8],
    raw: &mut [u8],
) -> Result<(TargetAddr, Range<usize>)> {
    let salt_len = kind.salt_len();
    if raw.len() <= salt_len + AEAD_TAG_LEN {
        return Err(ScError::Protocol(
            "truncated Shadowsocks AEAD UDP packet".into(),
        ));
    }
    let subkey = hkdf_sha1_subkey(master_key, &raw[..salt_len], kind.key_len());
    let cipher = AeadBox::from_legacy(kind, &subkey)?;
    let pt_end = raw.len() - AEAD_TAG_LEN;
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&raw[pt_end..]);
    let zero_nonce = [0u8; 24];
    cipher
        .open_in_place_detached(&zero_nonce[..kind.nonce_len()], &mut raw[salt_len..pt_end], &tag)
        .map_err(ScError::Io)?;
    let (source, addr_len) = decode_socks5_addr_port(&raw[salt_len..pt_end])?;
    Ok((source, (salt_len + addr_len)..pt_end))
}

pub fn decode_legacy_udp_packet(
    kind: LegacyCipherKind,
    master_key: &[u8],
    raw: &[u8],
) -> Result<(TargetAddr, Vec<u8>)> {
    let mut copy = raw.to_vec();
    let (source, range) = decode_legacy_udp_packet_in_place(kind, master_key, &mut copy)?;
    Ok((source, copy[range].to_vec()))
}

enum SsUdpIo {
    Direct(UdpSocket),
    Proxied {
        dgram: BoxDatagram,
        server: TargetAddr,
    },
}

impl SsUdpIo {
    async fn send(&self, packet: &[u8]) -> Result<()> {
        match self {
            Self::Direct(sock) => sock.send(packet).await.map(|_| ()).map_err(ScError::Io),
            Self::Proxied { dgram, server } => dgram.send_to(packet, server).await,
        }
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        match self {
            Self::Direct(sock) => sock.recv(buf).await.map_err(ScError::Io),
            Self::Proxied { dgram, .. } => dgram.recv_from(buf).await.map(|(n, _)| n),
        }
    }
}

struct LegacySsUdpDatagram {
    io: SsUdpIo,
    kind: LegacyCipherKind,
    master_key: Vec<u8>,
    recv_buf: AsyncMutex<Vec<u8>>,
    telemetry: Arc<OutboundTelemetry>,
}

#[async_trait]
impl OutboundDatagram for LegacySsUdpDatagram {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        let packet = encode_legacy_udp_packet(self.kind, &self.master_key, target, payload)?;
        self.io.send(&packet).await?;
        self.telemetry.record_write(payload.len());
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut raw = self.recv_buf.lock().await;
        let min_cap = buf.len().saturating_add(256).min(MAX_UDP_RECV_BUF_CAP);
        if raw.len() < min_cap {
            raw.resize(min_cap, 0u8);
        }
        loop {
            let n = self.io.recv(&mut raw).await?;
            let raw_cap = raw.len();
            match decode_legacy_udp_packet_in_place(self.kind, &self.master_key, &mut raw[..n]) {
                Ok((source, range)) => {
                    let data = &raw[range];
                    let copy_n = buf.len().min(data.len());
                    buf[..copy_n].copy_from_slice(&data[..copy_n]);
                    self.telemetry.record_read(copy_n);
                    return Ok((copy_n, source));
                }
                Err(_) => {
                    if n == raw_cap && raw_cap < MAX_UDP_RECV_BUF_CAP {
                        raw.resize((raw_cap * 2).min(MAX_UDP_RECV_BUF_CAP), 0u8);
                    }
                }
            }
        }
    }
}

/// 64-packet anti-replay sliding window per server session (`packet.go`).
#[derive(Default)]
struct ReplayWindow {
    initialized: bool,
    max_id: u64,
    bitmap: u64,
}

impl ReplayWindow {
    fn check(&self, pkt_id: u64) -> bool {
        if !self.initialized || pkt_id > self.max_id {
            return true;
        }
        let diff = self.max_id - pkt_id;
        if diff >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << diff)) == 0
    }

    fn add(&mut self, pkt_id: u64) {
        if !self.initialized {
            self.initialized = true;
            self.max_id = pkt_id;
            self.bitmap = 1;
            return;
        }
        if pkt_id > self.max_id {
            let shift = pkt_id - self.max_id;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.max_id = pkt_id;
        } else {
            let diff = self.max_id - pkt_id;
            if diff < 64 {
                self.bitmap |= 1u64 << diff;
            }
        }
    }
}

struct ServerUdpSessionState {
    session_id: u64,
    last_seen_secs: u64,
    window: ReplayWindow,
    body_cipher: Option<AeadBox>,
}

#[derive(Default)]
struct ServerUdpSessionTracker {
    current: Option<ServerUdpSessionState>,
    old: Option<ServerUdpSessionState>,
}

pub struct Ss2022UdpSession {
    kind: Ss2022CipherKind,
    psk_list: Vec<Vec<u8>>,
    final_psk: Vec<u8>,
    client_session_id: u64,
    next_packet_id: AtomicU64,
    client_body_cipher: Option<AeadBox>,
    chacha_udp_cipher: Option<AeadBox>,
    tracker: SyncMutex<ServerUdpSessionTracker>,
}

impl Ss2022UdpSession {
    pub fn new(kind: Ss2022CipherKind, psk_list: Vec<Vec<u8>>, final_psk: Vec<u8>) -> Result<Self> {
        let mut sid_bytes = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut sid_bytes);
        let client_session_id = u64::from_be_bytes(sid_bytes);

        let (client_body_cipher, chacha_udp_cipher) = if kind.is_chacha() {
            let xchacha = XChaCha20Poly1305::new_from_slice(&final_psk)
                .map(|c| AeadBox::XChaCha20(Box::new(c)))
                .map_err(|_| ScError::Protocol("invalid SS2022 XChaCha20 UDP key".into()))?;
            (None, Some(xchacha))
        } else {
            let body_key =
                ss2022_derive_session_subkey(&final_psk, &sid_bytes, kind.key_salt_len());
            let body_cipher = AeadBox::from_ss2022_stream(kind, &body_key)?;
            (Some(body_cipher), None)
        };

        Ok(Self {
            kind,
            psk_list,
            final_psk,
            client_session_id,
            next_packet_id: AtomicU64::new(0),
            client_body_cipher,
            chacha_udp_cipher,
            tracker: SyncMutex::new(ServerUdpSessionTracker::default()),
        })
    }

    pub fn client_session_id(&self) -> u64 {
        self.client_session_id
    }

    pub fn encode_client_packet(&self, target: &TargetAddr, payload: &[u8]) -> Result<Vec<u8>> {
        let pkt_id = self.next_packet_id.fetch_add(1, Ordering::Relaxed);
        let pad_len = if target.port() == 53 && payload.len() < SS2022_MAX_PADDING {
            rand::thread_rng().gen_range(1..=SS2022_MAX_PADDING)
        } else {
            0
        };
        let addr_len = socks5_addr_port_len(target)?;
        let now = now_unix_secs();

        if self.kind.is_chacha() {
            let plain_len = 27 + pad_len + addr_len + payload.len();
            let mut out = Vec::with_capacity(24 + plain_len + AEAD_TAG_LEN);
            out.resize(24, 0u8);
            rand::thread_rng().fill_bytes(&mut out[..24]);

            out.put_u64(self.client_session_id);
            out.put_u64(pkt_id);
            out.put_u8(SS2022_HEADER_CLIENT);
            out.put_u64(now);
            out.put_u16(pad_len as u16);
            if pad_len > 0 {
                out.resize(out.len() + pad_len, 0u8);
            }
            encode_socks5_addr_port(&mut out, target)?;
            out.extend_from_slice(payload);

            let cipher = self
                .chacha_udp_cipher
                .as_ref()
                .ok_or_else(|| ScError::Protocol("missing ChaCha20 UDP cipher".into()))?;
            let mut nonce = [0u8; 24];
            nonce.copy_from_slice(&out[..24]);
            let tag = cipher
                .seal_in_place_detached(&nonce, &mut out[24..])
                .map_err(ScError::Io)?;
            out.extend_from_slice(&tag);
            Ok(out)
        } else {
            let mut raw_hdr = [0u8; 16];
            raw_hdr[0..8].copy_from_slice(&self.client_session_id.to_be_bytes());
            raw_hdr[8..16].copy_from_slice(&pkt_id.to_be_bytes());

            let enc_hdr = aes_ecb_encrypt_block(&self.psk_list[0], &raw_hdr)?;
            let eih_count = self.psk_list.len().saturating_sub(1);

            let mut out = Vec::with_capacity(
                16 + eih_count * 16 + 11 + pad_len + addr_len + payload.len() + AEAD_TAG_LEN,
            );
            out.extend_from_slice(&enc_hdr);

            for i in 0..eih_count {
                let psk_hash = ss2022_psk_hash(&self.psk_list[i + 1]);
                let mut xored = [0u8; 16];
                for k in 0..16 {
                    xored[k] = psk_hash[k] ^ raw_hdr[k];
                }
                let enc_eih = aes_ecb_encrypt_block(&self.psk_list[i], &xored)?;
                out.extend_from_slice(&enc_eih);
            }

            let body_start = out.len();
            out.put_u8(SS2022_HEADER_CLIENT);
            out.put_u64(now);
            out.put_u16(pad_len as u16);
            if pad_len > 0 {
                out.resize(out.len() + pad_len, 0u8);
            }
            encode_socks5_addr_port(&mut out, target)?;
            out.extend_from_slice(payload);

            let body_cipher = self
                .client_body_cipher
                .as_ref()
                .ok_or_else(|| ScError::Protocol("missing AES UDP body cipher".into()))?;
            let tag = body_cipher
                .seal_in_place_detached(&raw_hdr[4..16], &mut out[body_start..])
                .map_err(ScError::Io)?;
            out.extend_from_slice(&tag);
            Ok(out)
        }
    }

    /// Decrypt an SS2022 server UDP packet in-place inside `raw`, returning `(source_addr, payload_range)`.
    pub fn decode_server_packet_in_place(
        &self,
        raw: &mut [u8],
    ) -> Result<(TargetAddr, Range<usize>)> {
        let now = now_unix_secs();

        if self.kind.is_chacha() {
            if raw.len() < 24 + 16 + 1 + 8 + 8 + 2 + AEAD_TAG_LEN {
                return Err(ScError::Protocol(
                    "truncated SS2022 ChaCha20 UDP packet".into(),
                ));
            }
            let pt_end = raw.len() - AEAD_TAG_LEN;
            let mut nonce = [0u8; 24];
            nonce.copy_from_slice(&raw[..24]);
            let mut tag = [0u8; AEAD_TAG_LEN];
            tag.copy_from_slice(&raw[pt_end..]);

            let cipher = self
                .chacha_udp_cipher
                .as_ref()
                .ok_or_else(|| ScError::Protocol("missing ChaCha20 UDP cipher".into()))?;
            cipher
                .open_in_place_detached(&nonce, &mut raw[24..pt_end], &tag)
                .map_err(ScError::Io)?;

            let plain = &raw[24..pt_end];
            if plain.len() < 16 + 1 + 8 + 8 + 2 {
                return Err(ScError::Protocol(
                    "short SS2022 ChaCha20 UDP plaintext".into(),
                ));
            }
            let srv_sid = read_be_u64_at(plain, 0)?;
            let srv_pid = read_be_u64_at(plain, 8)?;
            let (dest, rel_range) = self.parse_server_body_range(&plain[16..], now)?;
            self.verify_and_record_server_session(srv_sid, srv_pid, now)?;
            let abs_start = 24 + 16 + rel_range.start;
            let abs_end = 24 + 16 + rel_range.end;
            return Ok((dest, abs_start..abs_end));
        }

        // AES-128-GCM / AES-256-GCM UDP mode
        if raw.len() < 16 + 1 + 8 + 8 + 2 + AEAD_TAG_LEN {
            return Err(ScError::Protocol("truncated SS2022 AES UDP packet".into()));
        }
        let mut enc_hdr = [0u8; 16];
        enc_hdr.copy_from_slice(&raw[..16]);
        let raw_hdr = aes_ecb_decrypt_block(&self.final_psk, &enc_hdr)?;
        let srv_sid = read_be_u64_at(&raw_hdr, 0)?;
        let srv_pid = read_be_u64_at(&raw_hdr, 8)?;
        let body_nonce = &raw_hdr[4..16];

        let mut tracker = self.tracker.lock();
        let state = self.get_or_init_aes_server_session(&mut tracker, srv_sid, now)?;
        if !state.window.check(srv_pid) {
            return Err(ScError::Protocol(
                "SS2022 duplicate server UDP packet ID".into(),
            ));
        }
        let body_cipher = state
            .body_cipher
            .as_ref()
            .ok_or_else(|| ScError::Protocol("missing AES server body cipher".into()))?;
        let pt_end = raw.len() - AEAD_TAG_LEN;
        let mut tag = [0u8; AEAD_TAG_LEN];
        tag.copy_from_slice(&raw[pt_end..]);
        body_cipher
            .open_in_place_detached(body_nonce, &mut raw[16..pt_end], &tag)
            .map_err(ScError::Io)?;

        let (dest, rel_range) = self.parse_server_body_range(&raw[16..pt_end], now)?;
        state.window.add(srv_pid);
        state.last_seen_secs = now;
        Ok((dest, (16 + rel_range.start)..(16 + rel_range.end)))
    }

    pub fn decode_server_packet(&self, raw: &[u8]) -> Result<(TargetAddr, Vec<u8>)> {
        let mut copy = raw.to_vec();
        let (dest, range) = self.decode_server_packet_in_place(&mut copy)?;
        Ok((dest, copy[range].to_vec()))
    }

    fn get_or_init_aes_server_session<'a>(
        &self,
        tracker: &'a mut ServerUdpSessionTracker,
        srv_sid: u64,
        now: u64,
    ) -> Result<&'a mut ServerUdpSessionState> {
        if tracker
            .current
            .as_ref()
            .is_some_and(|s| s.session_id == srv_sid)
        {
            return tracker
                .current
                .as_mut()
                .ok_or_else(|| ScError::Protocol("missing current UDP session".into()));
        }
        if let Some(old_seen) = tracker
            .old
            .as_ref()
            .filter(|o| o.session_id == srv_sid)
            .map(|o| o.last_seen_secs)
        {
            if now.saturating_sub(old_seen) > 60 {
                tracker.old = None;
                return Err(ScError::Protocol(
                    "SS2022 old server session expired".into(),
                ));
            }
            return tracker
                .old
                .as_mut()
                .ok_or_else(|| ScError::Protocol("missing old UDP session".into()));
        }
        if let Some(old) = tracker.old.as_ref()
            && now.saturating_sub(old.last_seen_secs) < 60
        {
            return Err(ScError::Protocol(
                "SS2022 newer server session rejected while old session < 60s".into(),
            ));
        }

        let sid_be = srv_sid.to_be_bytes();
        let body_key =
            ss2022_derive_session_subkey(&self.final_psk, &sid_be, self.kind.key_salt_len());
        let body_cipher = AeadBox::from_ss2022_stream(self.kind, &body_key)?;
        let new_state = ServerUdpSessionState {
            session_id: srv_sid,
            last_seen_secs: now,
            window: ReplayWindow::default(),
            body_cipher: Some(body_cipher),
        };

        if let Some(cur) = tracker.current.take() {
            tracker.old = Some(cur);
        }
        tracker.current = Some(new_state);
        tracker
            .current
            .as_mut()
            .ok_or_else(|| ScError::Protocol("missing initialized UDP session".into()))
    }

    fn verify_and_record_server_session(&self, srv_sid: u64, srv_pid: u64, now: u64) -> Result<()> {
        let mut tracker = self.tracker.lock();
        if let Some(cur) = tracker.current.as_mut()
            && cur.session_id == srv_sid
        {
            if !cur.window.check(srv_pid) {
                return Err(ScError::Protocol(
                    "SS2022 duplicate ChaCha20 packet ID".into(),
                ));
            }
            cur.window.add(srv_pid);
            cur.last_seen_secs = now;
            return Ok(());
        }
        if let Some(old) = tracker.old.as_mut()
            && old.session_id == srv_sid
        {
            if now.saturating_sub(old.last_seen_secs) > 60 {
                tracker.old = None;
                return Err(ScError::Protocol(
                    "SS2022 old server session expired".into(),
                ));
            }
            if !old.window.check(srv_pid) {
                return Err(ScError::Protocol(
                    "SS2022 duplicate ChaCha20 packet ID".into(),
                ));
            }
            old.window.add(srv_pid);
            old.last_seen_secs = now;
            return Ok(());
        }
        if let Some(old) = tracker.old.as_ref()
            && now.saturating_sub(old.last_seen_secs) < 60
        {
            return Err(ScError::Protocol(
                "SS2022 newer server session rejected while old session < 60s".into(),
            ));
        }

        let mut window = ReplayWindow::default();
        window.add(srv_pid);
        let new_state = ServerUdpSessionState {
            session_id: srv_sid,
            last_seen_secs: now,
            window,
            body_cipher: None,
        };
        if let Some(cur) = tracker.current.take() {
            tracker.old = Some(cur);
        }
        tracker.current = Some(new_state);
        Ok(())
    }

    fn parse_server_body_range(
        &self,
        body_plain: &[u8],
        now: u64,
    ) -> Result<(TargetAddr, Range<usize>)> {
        if body_plain.len() < 1 + 8 + 8 + 2 {
            return Err(ScError::Protocol("short SS2022 server UDP body".into()));
        }
        if body_plain[0] != SS2022_HEADER_SERVER {
            return Err(ScError::Protocol(
                "SS2022 UDP bad server header type".into(),
            ));
        }
        let srv_ts = read_be_u64_at(body_plain, 1)?;
        if now.abs_diff(srv_ts) > SS2022_MAX_TIME_DIFF_SECS {
            return Err(ScError::Protocol(
                "SS2022 UDP server timestamp skewed".into(),
            ));
        }
        let echoed_cid = read_be_u64_at(body_plain, 9)?;
        if echoed_cid != self.client_session_id {
            return Err(ScError::Protocol(
                "SS2022 UDP client session ID mismatch".into(),
            ));
        }
        let pad_len = u16::from_be_bytes([body_plain[17], body_plain[18]]) as usize;
        let offset = 19 + pad_len;
        if body_plain.len() < offset {
            return Err(ScError::Protocol(
                "SS2022 UDP invalid padding length".into(),
            ));
        }
        let (dest, addr_len) = decode_socks5_addr_port(&body_plain[offset..])?;
        Ok((dest, (offset + addr_len)..body_plain.len()))
    }
}

struct Ss2022UdpDatagram {
    io: SsUdpIo,
    session: Ss2022UdpSession,
    recv_buf: AsyncMutex<Vec<u8>>,
    telemetry: Arc<OutboundTelemetry>,
}

impl Ss2022UdpDatagram {
    fn new(
        io: SsUdpIo,
        kind: Ss2022CipherKind,
        psk_list: Vec<Vec<u8>>,
        final_psk: Vec<u8>,
        telemetry: Arc<OutboundTelemetry>,
    ) -> Result<Self> {
        let session = Ss2022UdpSession::new(kind, psk_list, final_psk)?;
        Ok(Self {
            io,
            session,
            recv_buf: AsyncMutex::new(vec![0u8; INITIAL_UDP_RECV_BUF_CAP]),
            telemetry,
        })
    }
}

#[async_trait]
impl OutboundDatagram for Ss2022UdpDatagram {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        let packet = self.session.encode_client_packet(target, payload)?;
        self.io.send(&packet).await?;
        self.telemetry.record_write(payload.len());
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut raw = self.recv_buf.lock().await;
        let min_cap = buf.len().saturating_add(1024).min(MAX_UDP_RECV_BUF_CAP);
        if raw.len() < min_cap {
            raw.resize(min_cap, 0u8);
        }
        loop {
            let n = self.io.recv(&mut raw).await?;
            let raw_cap = raw.len();
            match self.session.decode_server_packet_in_place(&mut raw[..n]) {
                Ok((source, range)) => {
                    let data = &raw[range];
                    let copy_n = buf.len().min(data.len());
                    buf[..copy_n].copy_from_slice(&data[..copy_n]);
                    self.telemetry.record_read(copy_n);
                    return Ok((copy_n, source));
                }
                Err(_) => {
                    if n == raw_cap && raw_cap < MAX_UDP_RECV_BUF_CAP {
                        raw.resize((raw_cap * 2).min(MAX_UDP_RECV_BUF_CAP), 0u8);
                    }
                }
            }
        }
    }
}

// ============================================================================
// Shadowsocks Outbound Handler
// ============================================================================

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SsServerJson {
    #[serde(default)]
    address: String,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    method: String,
    #[serde(default)]
    password: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SsSettingsJson {
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    servers: Vec<SsServerJson>,
}

pub struct ShadowsocksOutbound {
    tag: String,
    server: TargetAddr,
    spec: SsSpec,
    stream_settings: Option<StreamSettings>,
    xmux_pool: Option<XmuxPool>,
    proxy_dialer: SyncMutex<Option<Arc<dyn ProxyDialer>>>,
    resolver: Arc<dyn DnsResolver>,
    telemetry: Arc<OutboundTelemetry>,
}

impl ShadowsocksOutbound {
    pub fn from_config(cfg: &OutboundConfig, resolver: Arc<dyn DnsResolver>) -> Result<Self> {
        let parsed: SsSettingsJson = serde_json::from_value(cfg.settings.clone())
            .map_err(|e| ScError::Config(format!("invalid Shadowsocks settings: {e}")))?;

        let (address, port, method, password) =
            if let Some(addr) = parsed.address.filter(|a| !a.trim().is_empty()) {
                (
                    addr,
                    parsed.port.unwrap_or(0),
                    parsed.method.unwrap_or_default(),
                    parsed.password.unwrap_or_default(),
                )
            } else {
                let srv = parsed.servers.first().ok_or_else(|| {
                    ScError::Config("Shadowsocks settings missing servers[0]".into())
                })?;
                (
                    srv.address.clone(),
                    srv.port,
                    srv.method.clone(),
                    srv.password.clone(),
                )
            };

        let clean_host = address.trim().trim_start_matches('[').trim_end_matches(']');
        if clean_host.is_empty() || port == 0 {
            return Err(ScError::Config(
                "Shadowsocks server address and non-zero port are required".into(),
            ));
        }
        if password.is_empty() {
            return Err(ScError::Config(
                "Shadowsocks password is not specified".into(),
            ));
        }

        let server = if let Ok(ip) = clean_host.parse::<IpAddr>() {
            TargetAddr::Ip(SocketAddr::new(ip, port))
        } else {
            TargetAddr::Domain(clean_host.to_owned(), port)
        };

        let net_lc = cfg
            .stream_settings
            .as_ref()
            .and_then(|s| s.network.as_deref())
            .unwrap_or("tcp")
            .trim()
            .to_ascii_lowercase();
        let xmux_pool = if matches!(net_lc.as_str(), "xhttp" | "splithttp") {
            Some(XmuxPool::from_stream_settings(cfg.stream_settings.as_ref())?)
        } else {
            None
        };

        let spec = SsSpec::parse(&method, &password)?;
        let tag = cfg.tag.clone().unwrap_or_else(|| "proxy".to_owned());
        let mux = cfg.mux.as_ref().map(|m| m.enabled).unwrap_or(false) || xmux_pool.is_some();
        let telemetry = Arc::new(OutboundTelemetry::new(
            tag.clone(),
            "shadowsocks",
            false,
            mux,
        ));

        Ok(Self {
            tag,
            server,
            spec,
            stream_settings: cfg.stream_settings.clone(),
            xmux_pool,
            proxy_dialer: SyncMutex::new(None),
            resolver,
            telemetry,
        })
    }

    async fn bind_connected_udp_socket(&self) -> Result<UdpSocket> {
        let ips = self.resolver.resolve(&self.server.host_str()).await?;
        let candidates = sc_transport::tcp::interleave_happy_eyeballs(&ips);
        let mut last_err: Option<ScError> = None;
        for ip in candidates {
            let remote = SocketAddr::new(ip, self.server.port());
            let bind_addr = if remote.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            match UdpSocket::bind(bind_addr).await {
                Ok(sock) => {
                    #[cfg(unix)]
                    {
                        use std::os::fd::AsRawFd;
                        if let Err(e) =
                            sc_types::protect_socket_for_target(sock.as_raw_fd(), Some(remote.ip()))
                        {
                            last_err = Some(ScError::Io(e));
                            continue;
                        }
                    }
                    match sock.connect(remote).await {
                        Ok(()) => return Ok(sock),
                        Err(e) => last_err = Some(ScError::Io(e)),
                    }
                }
                Err(e) => last_err = Some(ScError::Io(e)),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            ScError::Dns(format!(
                "no UDP address resolved for {}",
                self.server.host_str()
            ))
        }))
    }
}

#[async_trait]
impl OutboundHandler for ShadowsocksOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol_name(&self) -> &str {
        "shadowsocks"
    }

    fn telemetry(&self) -> &Arc<OutboundTelemetry> {
        &self.telemetry
    }

    async fn connect_stream(&self, target: &TargetAddr) -> Result<BoxStream> {
        let _dial_guard = self.telemetry.begin_dial();
        let started = _dial_guard.started_at();
        let dialer = self.proxy_dialer.lock().clone();

        let inner = match sc_transport::connect_transport_stream_with_opts(
            &self.server,
            self.stream_settings.as_ref(),
            &self.resolver,
            dialer.as_ref(),
            self.xmux_pool.as_ref(),
            sc_types::current_proxy_dial_depth(),
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                self.telemetry
                    .record_dial_failed(matches!(e, ScError::Timeout));
                return Err(e);
            }
        };

        let proto_stream: BoxStream = match &self.spec {
            SsSpec::Legacy { kind, master_key } => Box::new(LegacySsStream::new(
                inner,
                *kind,
                master_key.clone(),
                target,
            )?),
            SsSpec::V2022 {
                kind,
                psk_list,
                final_psk,
            } => Box::new(Ss2022Stream::new(
                inner,
                *kind,
                psk_list.clone(),
                final_psk.clone(),
                target,
            )?),
        };

        self.telemetry.record_dial_ok(started);
        Ok(self.telemetry.wrap_stream(proto_stream))
    }

    async fn connect_datagram(&self, _target: &TargetAddr) -> Result<BoxDatagram> {
        let _dial_guard = self.telemetry.begin_dial();
        let started = _dial_guard.started_at();
        let io = if let Some(proxy_tag) =
            sc_transport::configured_dialer_proxy_tag(self.stream_settings.as_ref())
        {
            let dialer = self.proxy_dialer.lock().clone().ok_or_else(|| {
                self.telemetry.record_dial_failed(false);
                ScError::Config(format!(
                    "sockopt.dialerProxy '{proxy_tag}' configured on Shadowsocks UDP outbound without ProxyDialer"
                ))
            })?;
            let next_depth = sc_types::current_proxy_dial_depth().saturating_add(1);
            match dialer
                .dial_proxy_datagram(proxy_tag, &self.server, next_depth)
                .await
            {
                Ok(dgram) => SsUdpIo::Proxied {
                    dgram,
                    server: self.server.clone(),
                },
                Err(e) => {
                    self.telemetry
                        .record_dial_failed(matches!(e, ScError::Timeout));
                    return Err(e);
                }
            }
        } else {
            match self.bind_connected_udp_socket().await {
                Ok(s) => SsUdpIo::Direct(s),
                Err(e) => {
                    self.telemetry
                        .record_dial_failed(matches!(e, ScError::Timeout));
                    return Err(e);
                }
            }
        };

        let dgram: BoxDatagram = match &self.spec {
            SsSpec::Legacy { kind, master_key } => Box::new(LegacySsUdpDatagram {
                io,
                kind: *kind,
                master_key: master_key.clone(),
                recv_buf: AsyncMutex::new(vec![0u8; INITIAL_UDP_RECV_BUF_CAP]),
                telemetry: Arc::clone(&self.telemetry),
            }),
            SsSpec::V2022 {
                kind,
                psk_list,
                final_psk,
            } => Box::new(Ss2022UdpDatagram::new(
                io,
                *kind,
                psk_list.clone(),
                final_psk.clone(),
                Arc::clone(&self.telemetry),
            )?),
        };

        self.telemetry.record_dial_ok(started);
        Ok(dgram)
    }

    fn set_proxy_dialer(&self, dialer: Arc<dyn ProxyDialer>) {
        *self.proxy_dialer.lock() = Some(dialer);
    }

    fn shed_pooled(&self, orphans: bool) -> usize {
        let Some(pool) = &self.xmux_pool else {
            return 0;
        };
        if orphans && self.telemetry.active_flow_count() == 0 {
            pool.reset_all()
        } else {
            pool.shed_idle()
        }
    }

    fn on_network_change(&self) {
        if let Some(pool) = &self.xmux_pool {
            let _ = pool.reset_all();
        }
    }

    fn shutdown(&self) {
        if let Some(pool) = &self.xmux_pool {
            let _ = pool.reset_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_legacy_aead_udp_packet_roundtrip_and_in_place() {
        for kind in [
            LegacyCipherKind::Aes128Gcm,
            LegacyCipherKind::Aes256Gcm,
            LegacyCipherKind::ChaCha20Poly1305,
            LegacyCipherKind::XChaCha20Poly1305,
        ] {
            let master_key = evp_bytes_to_key(b"sharcore-ss-secret", kind.key_len());
            let target = TargetAddr::Domain("dns.google".into(), 53);
            let mut pkt = encode_legacy_udp_packet(kind, &master_key, &target, b"udp-query-data")
                .expect("encode legacy udp");
            let (decoded_addr, decoded_payload) =
                decode_legacy_udp_packet(kind, &master_key, &pkt).expect("decode legacy udp");
            assert_eq!(decoded_addr, target);
            assert_eq!(decoded_payload, b"udp-query-data");

            let (in_place_addr, range) =
                decode_legacy_udp_packet_in_place(kind, &master_key, &mut pkt)
                    .expect("in-place decode legacy udp");
            assert_eq!(in_place_addr, target);
            assert_eq!(&pkt[range], b"udp-query-data");
        }
    }

    #[test]
    fn test_ss2022_udp_aes_and_chacha_client_and_server_packets_with_antireplay() {
        let target = TargetAddr::Domain("resolver.example".into(), 53);

        // 1. AES-128-GCM UDP: client encode -> simulated Xray server decode & reply -> client decode + replay check
        let psk16 = vec![0x33u8; 16];
        let sess_aes = Ss2022UdpSession::new(
            Ss2022CipherKind::Aes128Gcm,
            vec![psk16.clone()],
            psk16.clone(),
        )
        .unwrap();

        let client_pkt = sess_aes
            .encode_client_packet(&target, b"dns-over-ss2022-aes")
            .unwrap();
        let mut enc_hdr = [0u8; 16];
        enc_hdr.copy_from_slice(&client_pkt[..16]);
        let raw_hdr = aes_ecb_decrypt_block(&psk16, &enc_hdr).unwrap();
        assert_eq!(
            u64::from_be_bytes(raw_hdr[..8].try_into().unwrap()),
            sess_aes.client_session_id()
        );
        assert_eq!(u64::from_be_bytes(raw_hdr[8..16].try_into().unwrap()), 0);
        let c_body_key = ss2022_derive_session_subkey(&psk16, &raw_hdr[..8], 16);
        let c_cipher =
            AeadBox::from_ss2022_stream(Ss2022CipherKind::Aes128Gcm, &c_body_key).unwrap();
        let c_plain = c_cipher.open(&raw_hdr[4..16], &client_pkt[16..]).unwrap();
        assert_eq!(c_plain[0], SS2022_HEADER_CLIENT);
        let pad_len = u16::from_be_bytes([c_plain[9], c_plain[10]]) as usize;
        assert!(pad_len >= 1); // port 53 short packet padded per SIP022
        let (parsed_dest, alen) = decode_socks5_addr_port(&c_plain[11 + pad_len..]).unwrap();
        assert_eq!(parsed_dest, target);
        assert_eq!(&c_plain[11 + pad_len + alen..], b"dns-over-ss2022-aes");

        // Build Xray-format server UDP response (`ServerSessionID=0xdeadbeefcafebabe, PacketID=0`)
        let srv_sid: u64 = 0xdead_beef_cafe_babe;
        let mut srv_raw_hdr = [0u8; 16];
        srv_raw_hdr[..8].copy_from_slice(&srv_sid.to_be_bytes());
        srv_raw_hdr[8..16].copy_from_slice(&0u64.to_be_bytes());
        let srv_enc_hdr = aes_ecb_encrypt_block(&psk16, &srv_raw_hdr).unwrap();
        let srv_body_key = ss2022_derive_session_subkey(&psk16, &srv_sid.to_be_bytes(), 16);
        let srv_cipher =
            AeadBox::from_ss2022_stream(Ss2022CipherKind::Aes128Gcm, &srv_body_key).unwrap();
        let mut srv_body = Vec::new();
        srv_body.put_u8(SS2022_HEADER_SERVER);
        srv_body.put_u64(now_unix_secs());
        srv_body.put_u64(sess_aes.client_session_id());
        srv_body.put_u16(0);
        encode_socks5_addr_port(&mut srv_body, &target).unwrap();
        srv_body.extend_from_slice(b"server-aes-reply");
        let srv_ct = srv_cipher.seal(&srv_raw_hdr[4..16], &srv_body).unwrap();
        let mut srv_wire = Vec::from(srv_enc_hdr);
        srv_wire.extend_from_slice(&srv_ct);

        let mut srv_wire_in_place = srv_wire.clone();
        let (r_src, r_range) = sess_aes
            .decode_server_packet_in_place(&mut srv_wire_in_place)
            .unwrap();
        assert_eq!(r_src, target);
        assert_eq!(&srv_wire_in_place[r_range], b"server-aes-reply");
        // Replayed packet with same PacketID must be rejected!
        assert!(sess_aes.decode_server_packet(&srv_wire).is_err());

        // 2. ChaCha20-Poly1305 UDP (`XChaCha20-Poly1305` 24B nonce)
        let psk32 = vec![0x77u8; 32];
        let sess_chacha = Ss2022UdpSession::new(
            Ss2022CipherKind::ChaCha20Poly1305,
            vec![psk32.clone()],
            psk32.clone(),
        )
        .unwrap();
        let c_pkt = sess_chacha
            .encode_client_packet(&target, b"chacha-udp")
            .unwrap();
        assert!(c_pkt.len() > 24 + 16);

        let xchacha =
            AeadBox::XChaCha20(Box::new(XChaCha20Poly1305::new_from_slice(&psk32).unwrap()));
        let srv_nonce = [0x5au8; 24];
        let mut srv_plain = Vec::new();
        srv_plain.put_u64(0x1122_3344_5566_7788);
        srv_plain.put_u64(0);
        srv_plain.put_u8(SS2022_HEADER_SERVER);
        srv_plain.put_u64(now_unix_secs());
        srv_plain.put_u64(sess_chacha.client_session_id());
        srv_plain.put_u16(0);
        encode_socks5_addr_port(&mut srv_plain, &target).unwrap();
        srv_plain.extend_from_slice(b"server-chacha-reply");
        let srv_ct2 = xchacha.seal(&srv_nonce, &srv_plain).unwrap();
        let mut srv_wire2 = Vec::from(srv_nonce);
        srv_wire2.extend_from_slice(&srv_ct2);

        let (r_src2, r_data2) = sess_chacha.decode_server_packet(&srv_wire2).unwrap();
        assert_eq!(r_src2, target);
        assert_eq!(r_data2, b"server-chacha-reply");
        assert!(sess_chacha.decode_server_packet(&srv_wire2).is_err());
    }

    #[tokio::test]
    async fn test_in_place_legacy_and_ss2022_tcp_streams_roundtrip() {
        use sc_types::box_io_stream;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let target = TargetAddr::Domain("echo.sharcore.test".into(), 443);
        let big_payload: Vec<u8> = (0..36_000).map(|i| ((i * 13) % 251) as u8).collect();

        // 1. Classic AEAD (`Aes256Gcm`) in-place TCP stream roundtrip
        {
            let kind = LegacyCipherKind::Aes256Gcm;
            let master_key = evp_bytes_to_key(b"tcp-in-place-secret", kind.key_len());
            let (client_io, mut server_io) = tokio::io::duplex(65536);

            let mk_srv = master_key.clone();
            let target_expected = target.clone();
            let payload_len = big_payload.len();
            let srv_task = tokio::spawn(async move {
                let mut c_salt = vec![0u8; kind.salt_len()];
                server_io.read_exact(&mut c_salt).await.unwrap();
                let up_key = hkdf_sha1_subkey(&mk_srv, &c_salt, kind.key_len());
                let up_cipher = AeadBox::from_legacy(kind, &up_key).unwrap();
                let mut up_nonce = vec![0u8; kind.nonce_len()];

                // Read client chunks until we have `addr + payload_len`
                let mut received = Vec::new();
                let mut addr_parsed: Option<TargetAddr> = None;
                loop {
                    let mut len_ct = [0u8; 2 + AEAD_TAG_LEN];
                    server_io.read_exact(&mut len_ct).await.unwrap();
                    let len_pt = up_cipher.open(&up_nonce, &len_ct).unwrap();
                    increment_nonce_le(&mut up_nonce);
                    let clen = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
                    let mut body_ct = vec![0u8; clen + AEAD_TAG_LEN];
                    server_io.read_exact(&mut body_ct).await.unwrap();
                    let body_pt = up_cipher.open(&up_nonce, &body_ct).unwrap();
                    increment_nonce_le(&mut up_nonce);

                    if addr_parsed.is_none() {
                        let (dest, alen) = decode_socks5_addr_port(&body_pt).unwrap();
                        assert_eq!(dest, target_expected);
                        addr_parsed = Some(dest);
                        received.extend_from_slice(&body_pt[alen..]);
                    } else {
                        received.extend_from_slice(&body_pt);
                    }
                    if received.len() >= payload_len {
                        break;
                    }
                }

                // Echo back in 2 chunks + zero-length EOF chunk
                let srv_salt = [0x9au8; 32];
                let down_key = hkdf_sha1_subkey(&mk_srv, &srv_salt, kind.key_len());
                let down_cipher = AeadBox::from_legacy(kind, &down_key).unwrap();
                let mut down_nonce = vec![0u8; kind.nonce_len()];
                let mut wire_out = BytesMut::new();
                wire_out.extend_from_slice(&srv_salt);
                encode_aead_chunk(&down_cipher, &mut down_nonce, &received[..10_000], &mut wire_out)
                    .unwrap();
                encode_aead_chunk(&down_cipher, &mut down_nonce, &received[10_000..], &mut wire_out)
                    .unwrap();
                encode_aead_chunk(&down_cipher, &mut down_nonce, &[], &mut wire_out).unwrap();
                server_io.write_all(&wire_out).await.unwrap();
                let _ = server_io.shutdown().await;
            });

            let mut stream =
                LegacySsStream::new(box_io_stream(client_io), kind, master_key, &target).unwrap();
            stream.write_all(&big_payload).await.unwrap();
            stream.flush().await.unwrap();

            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, big_payload);
            srv_task.await.unwrap();
        }

        // 2. Shadowsocks-2022 (`2022-blake3-aes-128-gcm` with 2-key EIH) in-place TCP stream roundtrip
        {
            let kind = Ss2022CipherKind::Aes128Gcm;
            let srv_psk = vec![0x11u8; 16];
            let usr_psk = vec![0x22u8; 16];
            let (client_io, mut server_io) = tokio::io::duplex(65536);

            let srv_psk_c = srv_psk.clone();
            let usr_psk_c = usr_psk.clone();
            let target_expected = target.clone();
            let payload_len = big_payload.len();

            let srv_task = tokio::spawn(async move {
                let mut c_salt = [0u8; 16];
                server_io.read_exact(&mut c_salt).await.unwrap();
                let mut eih = [0u8; 16];
                server_io.read_exact(&mut eih).await.unwrap();
                let id_key = ss2022_derive_identity_subkey(&srv_psk_c, &c_salt, 16);
                let dec_eih = aes_ecb_decrypt_block(&id_key, &eih).unwrap();
                assert_eq!(dec_eih, ss2022_psk_hash(&usr_psk_c));

                let up_key = ss2022_derive_session_subkey(&usr_psk_c, &c_salt, 16);
                let up_cipher = AeadBox::from_ss2022_stream(kind, &up_key).unwrap();
                let mut up_nonce = [0u8; 12];

                let mut fixed_ct = [0u8; 11 + AEAD_TAG_LEN];
                server_io.read_exact(&mut fixed_ct).await.unwrap();
                let fixed_pt = up_cipher.open(&up_nonce, &fixed_ct).unwrap();
                increment_nonce_le(&mut up_nonce);
                assert_eq!(fixed_pt[0], SS2022_HEADER_CLIENT);
                let var_len = u16::from_be_bytes([fixed_pt[9], fixed_pt[10]]) as usize;

                let mut var_ct = vec![0u8; var_len + AEAD_TAG_LEN];
                server_io.read_exact(&mut var_ct).await.unwrap();
                let var_pt = up_cipher.open(&up_nonce, &var_ct).unwrap();
                increment_nonce_le(&mut up_nonce);
                let (dest, alen) = decode_socks5_addr_port(&var_pt).unwrap();
                assert_eq!(dest, target_expected);
                let pad_len = u16::from_be_bytes([var_pt[alen], var_pt[alen + 1]]) as usize;
                let mut received = var_pt[alen + 2 + pad_len..].to_vec();

                while received.len() < payload_len {
                    let mut lct = [0u8; 2 + AEAD_TAG_LEN];
                    server_io.read_exact(&mut lct).await.unwrap();
                    let lpt = up_cipher.open(&up_nonce, &lct).unwrap();
                    increment_nonce_le(&mut up_nonce);
                    let clen = u16::from_be_bytes([lpt[0], lpt[1]]) as usize;
                    let mut bct = vec![0u8; clen + AEAD_TAG_LEN];
                    server_io.read_exact(&mut bct).await.unwrap();
                    let bpt = up_cipher.open(&up_nonce, &bct).unwrap();
                    increment_nonce_le(&mut up_nonce);
                    received.extend_from_slice(&bpt);
                }

                // Send SS2022 server response header (with 500B initial payload) + remaining chunk
                let srv_salt = [0x55u8; 16];
                let down_key = ss2022_derive_session_subkey(&usr_psk_c, &srv_salt, 16);
                let down_cipher = AeadBox::from_ss2022_stream(kind, &down_key).unwrap();
                let mut down_nonce = [0u8; 12];

                let init_part = &received[..500];
                let rest_part = &received[500..];
                let mut resp_fixed = Vec::with_capacity(1 + 8 + 16 + 2);
                resp_fixed.put_u8(SS2022_HEADER_SERVER);
                resp_fixed.put_u64(now_unix_secs());
                resp_fixed.extend_from_slice(&c_salt);
                resp_fixed.put_u16(init_part.len() as u16);

                let mut wire_out = BytesMut::new();
                wire_out.extend_from_slice(&srv_salt);
                wire_out.extend_from_slice(&down_cipher.seal(&down_nonce, &resp_fixed).unwrap());
                increment_nonce_le(&mut down_nonce);
                wire_out.extend_from_slice(&down_cipher.seal(&down_nonce, init_part).unwrap());
                increment_nonce_le(&mut down_nonce);
                encode_aead_chunk(&down_cipher, &mut down_nonce, rest_part, &mut wire_out).unwrap();
                server_io.write_all(&wire_out).await.unwrap();
                let _ = server_io.shutdown().await;
            });

            let mut stream = Ss2022Stream::new(
                box_io_stream(client_io),
                kind,
                vec![srv_psk, usr_psk.clone()],
                usr_psk,
                &target,
            )
            .unwrap();
            stream.write_all(&big_payload).await.unwrap();
            stream.flush().await.unwrap();

            let mut echoed = vec![0u8; big_payload.len()];
            stream.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, big_payload);
            srv_task.await.unwrap();
        }
    }
}

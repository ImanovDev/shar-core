//! Protocol sniffing for TCP (`tls` SNI, `http` Host) and UDP (`quic` v1/v2 Initial SNI).

use std::net::IpAddr;

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit, generic_array::GenericArray};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;

const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

const QUIC_V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

const QUIC_DRAFT29_SALT: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99,
];

const MAX_CRYPTO_BUF: usize = 32768;
pub const MAX_QUIC_INITIAL_DATAGRAMS: usize = 4;
pub const MAX_QUIC_CRYPTO_BYTES: usize = 8192;
const QUIC_MAX_CID_LEN: usize = 20;
const STACK_DECRYPT_BUF_LEN: usize = 1600;

/// Extracted protocol and normalized domain name from initial connection payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SniffResult {
    pub protocol: &'static str,
    pub domain: String,
}

impl SniffResult {
    pub fn new(protocol: &'static str, domain: impl Into<String>) -> Self {
        Self {
            protocol,
            domain: domain.into(),
        }
    }

    pub fn into_pair(self) -> (&'static str, String) {
        (self.protocol, self.domain)
    }
}

/// Multi-datagram QUIC Initial sniffing outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuicSniffStatus {
    Matched(SniffResult),
    Incomplete,
    NotQuic,
}

#[derive(Clone, Debug)]
struct CachedQuicKeys {
    version: u32,
    dcid: [u8; QUIC_MAX_CID_LEN],
    dcid_len: u8,
    hp_key: [u8; 16],
    key: [u8; 16],
    iv: [u8; 12],
}

/// Lightweight reassembler for post-quantum (`X25519MLKEM768`) QUIC v1/v2 Initial `CRYPTO` frames
/// split across 1–4 UDP datagrams (up to `8192` bytes).
#[derive(Clone, Debug, Default)]
pub struct QuicInitialAssembler {
    crypto_buf: Vec<u8>,
    received_ranges: Vec<(usize, usize)>,
    cached_keys: Option<CachedQuicKeys>,
    datagrams_seen: u8,
    hkdf_derivations: u8,
    saw_initial: bool,
    terminal_not_quic: bool,
}

impl QuicInitialAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn datagrams_seen(&self) -> usize {
        usize::from(self.datagrams_seen)
    }

    pub fn hkdf_derivations(&self) -> usize {
        usize::from(self.hkdf_derivations)
    }

    pub fn buffered_crypto_bytes(&self) -> usize {
        self.crypto_buf.len()
    }

    fn fail_not_quic(&mut self) -> QuicSniffStatus {
        self.terminal_not_quic = true;
        QuicSniffStatus::NotQuic
    }

    fn resolve_keys(
        &mut self,
        version: u32,
        spec: &QuicVersionSpec,
        dcid: &[u8],
    ) -> Option<([u8; 16], [u8; 16], [u8; 12])> {
        if let Some(ref ck) = self.cached_keys
            && ck.version == version
            && usize::from(ck.dcid_len) == dcid.len()
            && &ck.dcid[..dcid.len()] == dcid
        {
            return Some((ck.hp_key, ck.key, ck.iv));
        }

        let (hp_key, key, iv) = derive_quic_initial_keys(spec, dcid)?;
        let mut dcid_arr = [0u8; QUIC_MAX_CID_LEN];
        dcid_arr[..dcid.len()].copy_from_slice(dcid);
        self.cached_keys = Some(CachedQuicKeys {
            version,
            dcid: dcid_arr,
            dcid_len: dcid.len() as u8,
            hp_key,
            key,
            iv,
        });
        self.hkdf_derivations = self.hkdf_derivations.saturating_add(1);
        Some((hp_key, key, iv))
    }

    /// Feed one UDP datagram (which may itself coalesce multiple QUIC packets) into the assembler.
    pub fn feed(&mut self, mut rest: &[u8]) -> QuicSniffStatus {
        if self.terminal_not_quic || usize::from(self.datagrams_seen) >= MAX_QUIC_INITIAL_DATAGRAMS
        {
            return self.fail_not_quic();
        }
        self.datagrams_seen = self.datagrams_seen.saturating_add(1);

        let mut saw_pkt_in_datagram = false;
        let mut stack_buf = [0u8; STACK_DECRYPT_BUF_LEN];

        while !rest.is_empty() {
            // Strip inter-packet zero padding in coalesced UDP datagrams.
            while rest.first() == Some(&0x00) {
                rest = &rest[1..];
            }
            if rest.is_empty() {
                break;
            }

            let type_byte = rest[0];
            if (type_byte & 0x80) == 0 || (type_byte & 0x40) == 0 {
                // Short header or missing fixed bit: valid at the tail of a coalesced datagram,
                // otherwise not a QUIC Initial packet.
                if !saw_pkt_in_datagram && !self.saw_initial {
                    return self.fail_not_quic();
                }
                break;
            }
            if rest.len() < 7 {
                return self.fail_not_quic();
            }

            let version = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]);
            let Some(spec) = lookup_quic_version(version) else {
                return self.fail_not_quic();
            };

            let dcid_len = rest[5] as usize;
            if dcid_len > QUIC_MAX_CID_LEN || 6 + dcid_len + 1 > rest.len() {
                return self.fail_not_quic();
            }
            let dcid = &rest[6..6 + dcid_len];
            let scid_len = rest[6 + dcid_len] as usize;
            if scid_len > QUIC_MAX_CID_LEN {
                return self.fail_not_quic();
            }
            let mut pos = 7 + dcid_len + scid_len;
            if pos > rest.len() {
                return self.fail_not_quic();
            }

            let long_pkt_type = (type_byte & 0x30) >> 4;
            let is_initial = long_pkt_type == spec.type_initial;

            if is_initial {
                let Some((token_len_u64, vlen)) = read_quic_varint(&rest[pos..]) else {
                    return self.fail_not_quic();
                };
                let Ok(token_len) = usize::try_from(token_len_u64) else {
                    return self.fail_not_quic();
                };
                if token_len > 65535 {
                    return self.fail_not_quic();
                }
                let Some(after_tok) = pos.checked_add(vlen).and_then(|p| p.checked_add(token_len))
                else {
                    return self.fail_not_quic();
                };
                pos = after_tok;
                if pos > rest.len() {
                    return self.fail_not_quic();
                }
            }

            let Some((pkt_len_u64, vlen)) = read_quic_varint(&rest[pos..]) else {
                return self.fail_not_quic();
            };
            let Ok(pkt_len) = usize::try_from(pkt_len_u64) else {
                return self.fail_not_quic();
            };
            if !(4..=65535).contains(&pkt_len) {
                return self.fail_not_quic();
            }
            let hdr_len = pos + vlen;
            let Some(total_pkt_len) = hdr_len.checked_add(pkt_len) else {
                return self.fail_not_quic();
            };
            if rest.len() < total_pkt_len {
                return self.fail_not_quic();
            }

            let current_pkt = &rest[..total_pkt_len];
            rest = &rest[total_pkt_len..];
            saw_pkt_in_datagram = true;

            if !is_initial {
                continue;
            }
            if current_pkt.len() < hdr_len + 20 || pkt_len < 20 {
                return self.fail_not_quic();
            }

            let Some((hp_key, key, iv)) = self.resolve_keys(version, &spec, dcid) else {
                return self.fail_not_quic();
            };

            // Decrypt in-place inside 1600-byte stack buffer for standard MTU packets (0 heap allocs).
            let mut heap_fallback: Vec<u8>;
            let pkt: &mut [u8] = if total_pkt_len <= STACK_DECRYPT_BUF_LEN {
                stack_buf[..total_pkt_len].copy_from_slice(current_pkt);
                &mut stack_buf[..total_pkt_len]
            } else {
                heap_fallback = current_pkt.to_vec();
                &mut heap_fallback[..]
            };

            let mut mask_block = GenericArray::clone_from_slice(&pkt[hdr_len + 4..hdr_len + 20]);
            let ecb = Aes128::new(GenericArray::from_slice(&hp_key));
            ecb.encrypt_block(&mut mask_block);

            pkt[0] ^= mask_block[0] & 0x0f;
            let pn_len = ((pkt[0] & 0x03) + 1) as usize;
            if pkt_len < pn_len + 16 {
                return self.fail_not_quic();
            }
            for i in 0..pn_len {
                pkt[hdr_len + i] ^= mask_block[1 + i];
            }

            let mut nonce = iv;
            for i in 0..pn_len {
                nonce[12 - pn_len + i] ^= pkt[hdr_len + i];
            }

            let (aad, cipher_and_tag) = pkt.split_at_mut(hdr_len + pn_len);
            let msg_len = cipher_and_tag.len() - 16;
            let (plaintext, tag_bytes) = cipher_and_tag.split_at_mut(msg_len);

            let Ok(gcm) = Aes128Gcm::new_from_slice(&key) else {
                return self.fail_not_quic();
            };
            if gcm
                .decrypt_in_place_detached(
                    Nonce::from_slice(&nonce),
                    aad,
                    plaintext,
                    Tag::from_slice(tag_bytes),
                )
                .is_err()
            {
                return self.fail_not_quic();
            }

            if parse_quic_initial_frames(
                plaintext,
                &mut self.crypto_buf,
                &mut self.received_ranges,
                MAX_QUIC_CRYPTO_BYTES,
            )
            .is_none()
            {
                return self.fail_not_quic();
            }

            self.saw_initial = true;

            if let Some(status) = self.evaluate_crypto_progress() {
                return status;
            }
        }

        if !self.saw_initial {
            return self.fail_not_quic();
        }
        if let Some(status) = self.evaluate_crypto_progress() {
            return status;
        }
        if usize::from(self.datagrams_seen) >= MAX_QUIC_INITIAL_DATAGRAMS {
            return self.fail_not_quic();
        }
        QuicSniffStatus::Incomplete
    }

    fn evaluate_crypto_progress(&mut self) -> Option<QuicSniffStatus> {
        let contig = contiguous_prefix_len(&self.received_ranges);
        if contig >= 4 {
            if self.crypto_buf[0] != 0x01 {
                return Some(self.fail_not_quic());
            }
            let ch_total = 4
                + (((self.crypto_buf[1] as usize) << 16)
                    | ((self.crypto_buf[2] as usize) << 8)
                    | (self.crypto_buf[3] as usize));

            if contig >= ch_total {
                // Full ClientHello has been reassembled: either SNI matches or no domain SNI exists.
                if let Some(sni) = parse_client_hello_handshake(&self.crypto_buf[..ch_total], true)
                {
                    return Some(QuicSniffStatus::Matched(SniffResult::new("quic", sni)));
                }
                return Some(self.fail_not_quic());
            }

            if contig >= 42
                && let Some(sni) = parse_client_hello_handshake(&self.crypto_buf[..contig], false)
            {
                return Some(QuicSniffStatus::Matched(SniffResult::new("quic", sni)));
            }

            if ch_total > MAX_QUIC_CRYPTO_BYTES && contig >= MAX_QUIC_CRYPTO_BYTES {
                return Some(self.fail_not_quic());
            }
        }
        None
    }
}

/// Sniff initial TCP payload bytes for TLS ClientHello SNI (`("tls", sni)`) or HTTP/1.x `Host` (`("http", host)`).
pub fn sniff_tcp(buf: &[u8]) -> Option<(&'static str, String)> {
    if buf.is_empty() {
        return None;
    }
    if let Some(host) = sniff_http_host(buf) {
        return Some(("http", host));
    }
    if let Some(sni) = sniff_tls_sni(buf) {
        return Some(("tls", sni));
    }
    None
}

/// Returns `true` when `buf` starts with one or more TLS Handshake records (`0x16 0x03 ...`) whose
/// record body or multi-record `ClientHello` (`4 + uint24(buf[6..9])`) has not fully arrived yet,
/// and early SNI has not been extracted yet.
pub fn tls_record_incomplete(buf: &[u8]) -> bool {
    if buf.is_empty() || buf[0] != 0x16 {
        return false;
    }
    if buf.len() >= 2 && buf[1] != 0x03 {
        return false;
    }
    if buf.len() < 5 {
        return true;
    }

    let mut pos = 0usize;
    let mut total_payload = 0usize;
    let mut record_incomplete = false;
    let mut hs_hdr = [0u8; 4];
    let mut hs_hdr_filled = 0usize;

    while pos < buf.len() {
        if buf[pos] != 0x16 {
            // Non-handshake TLS record (e.g. CCS 0x14 / AppData 0x17) means handshake records ended.
            break;
        }
        if pos + 2 <= buf.len() && buf[pos + 1] != 0x03 {
            return false;
        }
        if pos + 5 > buf.len() {
            record_incomplete = true;
            break;
        }
        let rec_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        if rec_len == 0 || rec_len > 16384 {
            return false;
        }
        let payload_start = pos + 5;
        let avail = buf.len() - payload_start;
        let take = avail.min(rec_len);
        if hs_hdr_filled < 4 && take > 0 {
            let need = (4 - hs_hdr_filled).min(take);
            hs_hdr[hs_hdr_filled..hs_hdr_filled + need]
                .copy_from_slice(&buf[payload_start..payload_start + need]);
            hs_hdr_filled += need;
        }
        total_payload += take;
        if avail < rec_len {
            record_incomplete = true;
            break;
        }
        pos = payload_start + rec_len;
        if total_payload >= MAX_CRYPTO_BUF {
            return false;
        }
    }

    if hs_hdr_filled >= 1 && hs_hdr[0] != 0x01 {
        return false;
    }
    if hs_hdr_filled < 4 {
        return true;
    }
    let ch_expected =
        4 + (((hs_hdr[1] as usize) << 16) | ((hs_hdr[2] as usize) << 8) | (hs_hdr[3] as usize));
    if ch_expected > MAX_CRYPTO_BUF {
        return false;
    }

    (record_incomplete || total_payload < ch_expected) && sniff_tls_sni(buf).is_none()
}

/// Sniff a single UDP datagram with full `QuicSniffStatus` classification.
pub fn sniff_quic_datagram(buf: &[u8]) -> QuicSniffStatus {
    let mut assembler = QuicInitialAssembler::new();
    assembler.feed(buf)
}

/// Sniff UDP datagram for QUIC v1 / v2 / draft-29 Initial ClientHello SNI (`("quic", sni)`).
pub fn sniff_udp(buf: &[u8]) -> Option<(&'static str, String)> {
    match sniff_quic_datagram(buf) {
        QuicSniffStatus::Matched(res) => Some(res.into_pair()),
        QuicSniffStatus::Incomplete | QuicSniffStatus::NotQuic => None,
    }
}

fn validate_domain_no_ip(raw: &str, reject_trailing_dot: bool) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    if reject_trailing_dot && raw.ends_with('.') {
        return None;
    }
    let trimmed = raw.trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.starts_with('[')
        || trimmed.ends_with(']')
    {
        return None;
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b'\\' | b':' | b'@'))
    {
        return None;
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }
    // Also guard all-numeric IPv4-like labels (e.g. "127.0.0.1") already caught above, or pure numeric TLD.
    let last_label = trimmed.rsplit('.').next().unwrap_or("");
    if !last_label.is_empty() && last_label.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn sniff_http_host(buf: &[u8]) -> Option<String> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"CONNECT ",
        b"PATCH ",
        b"TRACE ",
    ];

    let has_method = METHODS
        .iter()
        .any(|m| buf.len() >= m.len() && buf[..m.len()].eq_ignore_ascii_case(m));
    if !has_method {
        return None;
    }

    let scan_slice = &buf[..buf.len().min(16384)];
    let mut lines = scan_slice.split(|&b| b == b'\n');
    let first_line = lines.next()?;
    let first_line = first_line.strip_suffix(b"\r").unwrap_or(first_line);
    // Validate request line has at least METHOD SP TARGET SP HTTP/...
    let mut parts = first_line.split(|&b| b == b' ');
    let _method = parts.next()?;
    let _target = parts.next()?;
    let version = parts.next()?;
    if !version.starts_with(b"HTTP/") && !version.starts_with(b"http/") {
        return None;
    }

    for raw_line in lines {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        let Some(colon_pos) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let key = &line[..colon_pos];
        if !key.eq_ignore_ascii_case(b"host") {
            continue;
        }
        let val_bytes = &line[colon_pos + 1..];
        let val_str = std::str::from_utf8(val_bytes).ok()?.trim();
        if val_str.is_empty() {
            return None;
        }
        let host_only = strip_host_port(val_str)?;
        return validate_domain_no_ip(host_only, false);
    }

    None
}

fn strip_host_port(raw_host: &str) -> Option<&str> {
    if raw_host.starts_with('[') {
        // Bracketed IPv6 literal (with or without port) -> IP literal, not a domain.
        return None;
    }
    if let Some((host, port_str)) = raw_host.rsplit_once(':') {
        if host.contains(':') {
            // Unbracketed IPv6 literal.
            return None;
        }
        if !port_str.is_empty() && port_str.parse::<u16>().is_err() {
            return None;
        }
        Some(host)
    } else {
        Some(raw_host)
    }
}

fn sniff_tls_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }

    // Reassemble one or more consecutive TLS Handshake (0x16) records if fragmented across records.
    let first_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if first_len == 0 || first_len > 16384 {
        return None;
    }

    if 5 + first_len <= buf.len() {
        // Fast single-record path if ClientHello fits inside first record.
        let hs_len_hint = if first_len >= 4 && buf.len() >= 9 && buf[5] == 0x01 {
            4 + (((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize))
        } else {
            first_len
        };
        if first_len >= hs_len_hint {
            return parse_client_hello_handshake(&buf[5..5 + first_len], true);
        }
        if buf.len() == 5 + first_len {
            // Exactly the first TLS record arrived so far, while ClientHello spans multiple records:
            // extract early SNI without requiring trailing key_share records!
            return parse_client_hello_handshake(&buf[5..5 + first_len], false);
        }
    } else {
        // Partial single TLS record (e.g. first 1460B segment of a post-quantum ClientHello):
        // attempt safe extension scan on available bytes without requiring trailing extensions.
        return parse_client_hello_handshake(&buf[5..], false);
    }

    let mut reassembled = Vec::with_capacity(buf.len().min(MAX_CRYPTO_BUF));
    let mut pos = 0usize;
    while pos + 5 <= buf.len() {
        if buf[pos] != 0x16 || buf[pos + 1] != 0x03 {
            break;
        }
        let rlen = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        if rlen == 0 || rlen > 16384 {
            break;
        }
        let end = (pos + 5 + rlen).min(buf.len());
        let remain_cap = MAX_CRYPTO_BUF.saturating_sub(reassembled.len());
        let slice = &buf[pos + 5..end];
        let to_copy = slice.len().min(remain_cap);
        reassembled.extend_from_slice(&slice[..to_copy]);
        if pos + 5 + rlen > buf.len() || reassembled.len() >= MAX_CRYPTO_BUF {
            break;
        }
        pos += 5 + rlen;
    }
    parse_client_hello_handshake(&reassembled, false)
}

/// Parse TLS Handshake `ClientHello` message (`hs[0] == 0x01`, NO 5-byte TLS record header).
/// When `strict_lengths` is `true` (complete TLS record or complete QUIC ClientHello), verifies exact
/// handshake & extension lengths; when `false`, safely extracts `server_name` if fully present in prefix.
fn parse_client_hello_handshake(hs: &[u8], strict_lengths: bool) -> Option<String> {
    if hs.len() < 42 || hs[0] != 0x01 {
        return None;
    }
    let ch_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let body = if strict_lengths {
        if hs.len() < 4 + ch_len {
            return None;
        }
        &hs[4..4 + ch_len]
    } else {
        let avail_end = hs.len().min(4 + ch_len);
        &hs[4..avail_end]
    };

    // LegacyVersion (2B) + Random (32B) + SessionIDLen (1B) = 35 bytes minimum.
    if body.len() < 38 {
        return None;
    }
    // Check LegacyVersion major == 0x03.
    if body[0] != 0x03 {
        return None;
    }

    let mut pos = 34; // after 2B version + 32B random
    let session_id_len = body[pos] as usize;
    pos += 1;
    if session_id_len > 32 || pos + session_id_len > body.len() {
        return None;
    }
    pos += session_id_len;

    if pos + 2 > body.len() {
        return None;
    }
    let cipher_suites_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if cipher_suites_len == 0
        || (cipher_suites_len & 1) != 0
        || pos + cipher_suites_len > body.len()
    {
        return None;
    }
    pos += cipher_suites_len;

    if pos + 1 > body.len() {
        return None;
    }
    let comp_methods_len = body[pos] as usize;
    pos += 1;
    if comp_methods_len == 0 || pos + comp_methods_len > body.len() {
        return None;
    }
    pos += comp_methods_len;

    if pos + 2 > body.len() {
        return None;
    }
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if strict_lengths && pos + exts_len != body.len() {
        return None;
    }
    let exts_end = (pos + exts_len).min(body.len());
    let mut exts = &body[pos..exts_end];

    while exts.len() >= 4 {
        let ext_type = u16::from_be_bytes([exts[0], exts[1]]);
        let ext_len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        exts = &exts[4..];
        if ext_len > exts.len() {
            return None;
        }
        let ext_body = &exts[..ext_len];
        exts = &exts[ext_len..];

        if ext_type == 0x0000 {
            if ext_body.len() < 2 {
                return None;
            }
            let names_len = u16::from_be_bytes([ext_body[0], ext_body[1]]) as usize;
            let mut names = &ext_body[2..];
            if names.len() != names_len {
                return None;
            }
            while names.len() >= 3 {
                let name_type = names[0];
                let name_len = u16::from_be_bytes([names[1], names[2]]) as usize;
                names = &names[3..];
                if name_len > names.len() {
                    return None;
                }
                let name_bytes = &names[..name_len];
                names = &names[name_len..];

                if name_type == 0 {
                    if name_len == 0 {
                        return None;
                    }
                    let raw_sni = std::str::from_utf8(name_bytes).ok()?;
                    return validate_domain_no_ip(raw_sni, true);
                }
            }
            return None;
        }
    }

    None
}

struct QuicVersionSpec {
    type_initial: u8,
    label_prefix: &'static str,
    salt: [u8; 20],
}

fn lookup_quic_version(ver: u32) -> Option<QuicVersionSpec> {
    match ver {
        0x0000_0001 => Some(QuicVersionSpec {
            type_initial: 0b00,
            label_prefix: "quic",
            salt: QUIC_V1_SALT,
        }),
        0x6b33_43cf => Some(QuicVersionSpec {
            type_initial: 0b01,
            label_prefix: "quicv2",
            salt: QUIC_V2_SALT,
        }),
        0xff00_001d => Some(QuicVersionSpec {
            type_initial: 0b00,
            label_prefix: "quic",
            salt: QUIC_DRAFT29_SALT,
        }),
        _ => None,
    }
}

/// Read an RFC 9000 §16 variable-length integer, returning `(value, bytes_consumed)`.
fn read_quic_varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if b.len() < len {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for &byte in &b[1..len] {
        val = (val << 8) | (byte as u64);
    }
    Some((val, len))
}

fn hkdf_expand_label(prk: &Hkdf<Sha256>, prefix: &str, suffix: &str, out: &mut [u8]) -> Option<()> {
    let out_len = u16::try_from(out.len()).ok()?;
    let label_len = prefix.len().checked_add(suffix.len())?;
    let full_label_len = u8::try_from(6usize.checked_add(label_len)?).ok()?;
    let total_info_len = 4 + 6 + label_len;
    if total_info_len > 32 {
        return None;
    }
    let mut info = [0u8; 32];
    let len_be = out_len.to_be_bytes();
    info[0] = len_be[0];
    info[1] = len_be[1];
    info[2] = full_label_len;
    info[3..9].copy_from_slice(b"tls13 ");
    let mut idx = 9;
    info[idx..idx + prefix.len()].copy_from_slice(prefix.as_bytes());
    idx += prefix.len();
    info[idx..idx + suffix.len()].copy_from_slice(suffix.as_bytes());
    idx += suffix.len();
    info[idx] = 0x00;
    idx += 1;
    prk.expand(&info[..idx], out).ok()
}

fn derive_quic_initial_keys(
    spec: &QuicVersionSpec,
    dcid: &[u8],
) -> Option<([u8; 16], [u8; 16], [u8; 12])> {
    let (_prk_bytes, initial_hk) = Hkdf::<Sha256>::extract(Some(&spec.salt), dcid);
    let mut client_in = [0u8; 32];
    hkdf_expand_label(&initial_hk, "client in", "", &mut client_in)?;

    let client_hk = Hkdf::<Sha256>::from_prk(&client_in).ok()?;
    let mut hp_key = [0u8; 16];
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];

    hkdf_expand_label(&client_hk, spec.label_prefix, " hp", &mut hp_key)?;
    hkdf_expand_label(&client_hk, spec.label_prefix, " key", &mut key)?;
    hkdf_expand_label(&client_hk, spec.label_prefix, " iv", &mut iv)?;

    Some((hp_key, key, iv))
}

fn record_range(ranges: &mut Vec<(usize, usize)>, start: usize, end: usize) {
    if start >= end {
        return;
    }
    ranges.push((start, end));
    ranges.sort_unstable_by_key(|&(s, _)| s);
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for &(s, e) in ranges.iter() {
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            if e > last.1 {
                last.1 = e;
            }
            continue;
        }
        merged.push((s, e));
    }
    *ranges = merged;
}

fn contiguous_prefix_len(ranges: &[(usize, usize)]) -> usize {
    match ranges.first() {
        Some(&(0, end)) => end,
        _ => 0,
    }
}

fn parse_quic_initial_frames(
    mut data: &[u8],
    crypto_buf: &mut Vec<u8>,
    received_ranges: &mut Vec<(usize, usize)>,
    max_crypto_bytes: usize,
) -> Option<()> {
    while !data.is_empty() {
        if data[0] == 0x00 {
            let skip = data.iter().take_while(|&&b| b == 0x00).count();
            data = &data[skip..];
            continue;
        }

        let (frame_type, vlen) = read_quic_varint(data)?;
        data = &data[vlen..];

        match frame_type {
            0x01 => {
                // PING frame: 0 bytes body.
            }
            0x02 | 0x03 => {
                // ACK / ACK_ECN frame
                let (_, l1) = read_quic_varint(data)?;
                data = &data[l1..];
                let (_, l2) = read_quic_varint(data)?;
                data = &data[l2..];
                let (ack_range_count, l3) = read_quic_varint(data)?;
                data = &data[l3..];
                let (_, l4) = read_quic_varint(data)?;
                data = &data[l4..];
                for _ in 0..ack_range_count {
                    let (_, gl) = read_quic_varint(data)?;
                    data = &data[gl..];
                    let (_, rl) = read_quic_varint(data)?;
                    data = &data[rl..];
                }
                if frame_type == 0x03 {
                    for _ in 0..3 {
                        let (_, el) = read_quic_varint(data)?;
                        data = &data[el..];
                    }
                }
            }
            0x06 => {
                // CRYPTO frame
                let (offset_u64, ol) = read_quic_varint(data)?;
                data = &data[ol..];
                let (len_u64, ll) = read_quic_varint(data)?;
                data = &data[ll..];

                let offset = usize::try_from(offset_u64).ok()?;
                let length = usize::try_from(len_u64).ok()?;
                if length > data.len() {
                    return None;
                }
                let end = offset.checked_add(length)?;
                if end > max_crypto_bytes {
                    return None;
                }
                if crypto_buf.len() < end {
                    crypto_buf.resize(end, 0);
                }
                crypto_buf[offset..end].copy_from_slice(&data[..length]);
                record_range(received_ranges, offset, end);
                data = &data[length..];
            }
            0x1c => {
                // CONNECTION_CLOSE (transport) frame
                let (_, el) = read_quic_varint(data)?;
                data = &data[el..];
                let (_, fl) = read_quic_varint(data)?;
                data = &data[fl..];
                let (reason_len_u64, rl) = read_quic_varint(data)?;
                data = &data[rl..];
                let reason_len = usize::try_from(reason_len_u64).ok()?;
                if reason_len > data.len() {
                    return None;
                }
                data = &data[reason_len..];
            }
            _ => {
                return None;
            }
        }
    }
    Some(())
}

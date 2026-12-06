//! XUDP Mux packet framing over VLESS Command `0x03` (`common/xudp/xudp.go`).

use std::io;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use base64::Engine;
use bytes::BufMut;
use sc_types::{BoxStream, ScError, OutboundDatagram, Result, TargetAddr};
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::addr::{decode_vless_port_addr, encode_vless_port_addr};

pub const XUDP_MAX_PAYLOAD: usize = 8192 - 666; // 7526

const SESSION_STATUS_NEW: u8 = 0x01;
const SESSION_STATUS_KEEP: u8 = 0x02;
const SESSION_STATUS_KEEP_ALIVE: u8 = 0x04;
const OPTION_DATA: u8 = 0x01;
const NETWORK_UDP: u8 = 0x02;

static XUDP_BASE_KEY: OnceLock<[u8; 32]> = OnceLock::new();
static NEXT_XUDP_NONCE: AtomicU64 = AtomicU64::new(1);

fn xudp_base_key() -> &'static [u8; 32] {
    XUDP_BASE_KEY.get_or_init(|| {
        if let Ok(raw) = std::env::var("XRAY_XUDP_BASEKEY")
            && let Ok(decoded) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(raw.trim())
            && decoded.len() == 32
        {
            let mut key = [0u8; 32];
            key.copy_from_slice(&decoded);
            return key;
        }
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        key
    })
}

/// Compute 8-byte XUDP `GlobalID` via keyed BLAKE3 (`blake3::keyed_hash(base_key, source)`).
pub fn compute_global_id(source_addr_str: &str) -> [u8; 8] {
    let digest = blake3::keyed_hash(xudp_base_key(), source_addr_str.as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest.as_bytes()[..8]);
    out
}

/// Generate a fresh per-association `GlobalID`.
pub fn next_session_global_id() -> [u8; 8] {
    let seq = NEXT_XUDP_NONCE.fetch_add(1, Ordering::Relaxed);
    let port = 10000u16.wrapping_add((seq % 50000) as u16);
    compute_global_id(&format!("udp:127.0.0.1:{port}"))
}

/// Encode a single XUDP frame (`New = 0x01` on first packet with 8B `GlobalID`, `Keep = 0x02` thereafter).
pub fn encode_xudp_packet(
    is_new: bool,
    target: &TargetAddr,
    global_id: &[u8; 8],
    payload: &[u8],
) -> Result<Vec<u8>> {
    if payload.len() > XUDP_MAX_PAYLOAD {
        return Err(ScError::Protocol(format!(
            "XUDP payload length {} exceeds max {XUDP_MAX_PAYLOAD}",
            payload.len()
        )));
    }

    let mut frame = Vec::with_capacity(32 + payload.len());
    // Placeholder for 2B meta_len
    frame.put_u16(0);
    // session_id = 0x0000
    frame.put_u16(0);

    if is_new {
        frame.put_u8(SESSION_STATUS_NEW);
        frame.put_u8(OPTION_DATA);
        frame.put_u8(NETWORK_UDP);
        encode_vless_port_addr(&mut frame, target)?;
        frame.put_slice(global_id);
    } else {
        frame.put_u8(SESSION_STATUS_KEEP);
        frame.put_u8(OPTION_DATA);
        frame.put_u8(NETWORK_UDP);
        encode_vless_port_addr(&mut frame, target)?;
    }

    let meta_len = (frame.len() - 2) as u16;
    let meta_be = meta_len.to_be_bytes();
    frame[0] = meta_be[0];
    frame[1] = meta_be[1];

    frame.put_u16(payload.len() as u16);
    frame.put_slice(payload);
    Ok(frame)
}

/// `OutboundDatagram` backed by XUDP Mux framing over a VLESS (`0x03`) stream.
pub struct XudpDatagram {
    writer: Mutex<(WriteHalf<BoxStream>, bool)>,
    reader: Mutex<ReadHalf<BoxStream>>,
    default_target: TargetAddr,
    global_id: [u8; 8],
    disallow_udp443: bool,
}

impl XudpDatagram {
    pub fn new(
        stream: BoxStream,
        default_target: TargetAddr,
        global_id: [u8; 8],
        disallow_udp443: bool,
    ) -> Self {
        let (read_half, write_half) = tokio::io::split(stream);
        Self {
            writer: Mutex::new((write_half, false)),
            reader: Mutex::new(read_half),
            default_target,
            global_id,
            disallow_udp443,
        }
    }
}

#[async_trait]
impl OutboundDatagram for XudpDatagram {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        if self.disallow_udp443 && target.port() == 443 {
            return Err(ScError::Protocol("XTLS rejected UDP/443 traffic".into()));
        }
        if payload.is_empty() {
            return Ok(());
        }

        let mut guard = self.writer.lock().await;
        let is_new = !guard.1;
        let frame = encode_xudp_packet(is_new, target, &self.global_id, payload)?;
        guard.0.write_all(&frame).await.map_err(ScError::Io)?;
        guard.0.flush().await.map_err(ScError::Io)?;
        guard.1 = true;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut reader = self.reader.lock().await;
        let mut len2 = [0u8; 2];

        loop {
            reader.read_exact(&mut len2).await.map_err(ScError::Io)?;
            let meta_len = u16::from_be_bytes(len2) as usize;
            if !(4..=1024).contains(&meta_len) {
                return Err(ScError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("invalid XUDP metadata length {meta_len}"),
                )));
            }

            let mut meta = vec![0u8; meta_len];
            reader.read_exact(&mut meta).await.map_err(ScError::Io)?;

            let status = meta[2];
            let option = meta[3];
            let mut discard = false;
            let mut source = self.default_target.clone();

            match status {
                SESSION_STATUS_NEW | SESSION_STATUS_KEEP => {
                    if meta_len > 4 && meta[4] == NETWORK_UDP {
                        let (parsed, _) = decode_vless_port_addr(&meta[5..])?;
                        source = parsed;
                    }
                }
                SESSION_STATUS_KEEP_ALIVE => {
                    discard = true;
                }
                _ => {
                    return Err(ScError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "XUDP session ended",
                    )));
                }
            }

            if (option & OPTION_DATA) != 0 {
                reader.read_exact(&mut len2).await.map_err(ScError::Io)?;
                let payload_len = u16::from_be_bytes(len2) as usize;
                if payload_len > 0 {
                    if !discard && payload_len <= buf.len() {
                        reader
                            .read_exact(&mut buf[..payload_len])
                            .await
                            .map_err(ScError::Io)?;
                        return Ok((payload_len, source));
                    }
                    let mut payload = vec![0u8; payload_len];
                    reader.read_exact(&mut payload).await.map_err(ScError::Io)?;
                    if !discard {
                        let n = buf.len().min(payload_len);
                        buf[..n].copy_from_slice(&payload[..n]);
                        return Ok((n, source));
                    }
                }
            }
        }
    }
}

//! Chrome's Initial-packet CRYPTO/PING/PADDING layout.
//!
//! Follows Google QUICHE's `QuicChaosProtector` at
//! https://github.com/google/quiche/blob/417bcfe3af25a4be858e8c3bd2a9d7cb36e44a53/quiche/quic/core/quic_chaos_protector.cc
//! Only the serialized payload changes: packet size, CRYPTO ranges, and the
//! sender's retransmission records remain the same.

use std::ops::Range;

use rand::RngExt;

const MAX_VARINT: u64 = (1 << 62) - 1;

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Counts {
    pub(super) added_crypto: u64,
    pub(super) added_ping: u64,
}

enum Frame {
    Crypto { offset: u64, data: Range<usize> },
    Ack(Range<usize>),
    Ping,
    Padding(usize),
}

impl Frame {
    fn is_ack(&self) -> bool {
        matches!(self, Self::Ack(_))
    }
}

struct Input {
    frames: Vec<Frame>,
    padding: usize,
    crypto_start: u64,
    crypto_end: u64,
}

/// Replace an already padded Initial payload with an equivalent Chrome layout.
///
/// Unsupported frames, malformed encodings, and packets without spare padding
/// return `None` without changing the payload. ACK bytes are copied verbatim;
/// their slots are excluded from the shuffle, as in QUICHE.
pub(super) fn protect(payload: &mut [u8], rng: &mut impl rand::Rng) -> Option<Counts> {
    let Input {
        mut frames,
        mut padding,
        crypto_start,
        crypto_end,
    } = ingest(payload)?;
    let mut counts = Counts::default();
    let max_split_overhead = crypto_header_size(crypto_end, crypto_end - crypto_start);

    // QUICHE chooses 2..=10 split attempts. Short CRYPTO frames or an ACK/PING
    // selected by an attempt can result in fewer actual splits.
    let split_attempts = 2 + random_mod(rng, 9);
    for _ in 0..split_attempts {
        if padding < max_split_overhead {
            break;
        }
        let index = random_mod(rng, frames.len() as u64) as usize;
        let Frame::Crypto { offset, data } = &mut frames[index] else {
            continue;
        };
        if data.len() <= 1 {
            continue;
        }
        let old_overhead = crypto_header_size(*offset, data.len() as u64);
        let first_len = 1 + random_mod(rng, (data.len() - 1) as u64) as usize;
        let second = Frame::Crypto {
            offset: *offset + first_len as u64,
            data: data.start + first_len..data.end,
        };
        let new_overhead = crypto_header_size(*offset, first_len as u64)
            + crypto_header_size(*offset + first_len as u64, (data.len() - first_len) as u64);
        padding -= new_overhead - old_overhead;
        data.end = data.start + first_len;
        frames.push(second);
        counts.added_crypto += 1;
    }

    if padding != 0 {
        let num_ping = (2 + random_mod(rng, 9) as usize).min(padding);
        frames.extend((0..num_ping).map(|_| Frame::Ping));
        padding -= num_ping;
        counts.added_ping = num_ping as u64;
    }

    let mut spread = Vec::with_capacity(frames.len() * 2 + 1);
    for frame in frames {
        let run = random_mod(rng, padding as u64 + 1) as usize;
        if run != 0 && !frame.is_ack() {
            spread.push(Frame::Padding(run));
            padding -= run;
        }
        spread.push(frame);
    }
    if padding != 0 {
        spread.push(Frame::Padding(padding));
    }
    for i in (1..spread.len()).rev() {
        let j = random_mod(rng, i as u64 + 1) as usize;
        if !spread[i].is_ack() && !spread[j].is_ack() {
            spread.swap(i, j);
        }
    }

    // Build separately so every fallback, including an unexpected accounting
    // mismatch, leaves the caller's packet unchanged.
    let mut output = Vec::with_capacity(payload.len());
    for frame in spread {
        match frame {
            Frame::Crypto { offset, data } => {
                output.push(0x06);
                write_varint(offset, &mut output);
                write_varint(data.len() as u64, &mut output);
                output.extend_from_slice(&payload[data]);
            }
            Frame::Ack(bytes) => output.extend_from_slice(&payload[bytes]),
            Frame::Ping => output.push(0x01),
            Frame::Padding(len) => output.resize(output.len() + len, 0),
        }
    }
    if output.len() != payload.len() {
        return None;
    }
    payload.copy_from_slice(&output);
    Some(counts)
}

fn ingest(payload: &[u8]) -> Option<Input> {
    let mut frames = Vec::new();
    let mut position = 0;
    let mut padding = None;
    let mut reclaimed_header_bytes = 0;
    let mut crypto_start = MAX_VARINT;
    let mut crypto_end = 0;
    let mut has_crypto = false;
    while position < payload.len() {
        let start = position;
        let ty = read_varint(payload, &mut position)?;
        match ty {
            0x00 => {
                if padding.is_some() {
                    // QUICHE consumes a single explicit padding frame.
                    return None;
                }
                while payload.get(position) == Some(&0) {
                    position += 1;
                }
                padding = Some(position - start);
            }
            0x01 => {
                frames.push(Frame::Ping);
                reclaimed_header_bytes += position - start - 1;
            }
            0x02 | 0x03 => {
                skip_ack(payload, &mut position, ty == 0x03)?;
                frames.push(Frame::Ack(start..position));
            }
            0x06 => {
                let offset = read_varint(payload, &mut position)?;
                let len = read_varint(payload, &mut position)?;
                let end = offset.checked_add(len).filter(|end| *end <= MAX_VARINT)?;
                let data_end = position.checked_add(usize::try_from(len).ok()?)?;
                if data_end > payload.len() {
                    return None;
                }
                reclaimed_header_bytes += position - start - crypto_header_size(offset, len);
                frames.push(Frame::Crypto {
                    offset,
                    data: position..data_end,
                });
                position = data_end;
                crypto_start = crypto_start.min(offset);
                crypto_end = crypto_end.max(end);
                has_crypto = true;
            }
            _ => return None,
        }
    }
    if !has_crypto {
        return None;
    }
    Some(Input {
        frames,
        padding: padding? + reclaimed_header_bytes,
        crypto_start,
        crypto_end,
    })
}

fn skip_ack(payload: &[u8], position: &mut usize, ecn: bool) -> Option<()> {
    let largest = read_varint(payload, position)?;
    let _delay = read_varint(payload, position)?;
    let range_count = read_varint(payload, position)?;
    let first_range = read_varint(payload, position)?;
    let mut smallest = largest.checked_sub(first_range)?;
    // Each extra range needs at least a one-byte gap and a one-byte length.
    if range_count > ((payload.len() - *position) / 2) as u64 {
        return None;
    }
    for _ in 0..range_count {
        let gap = read_varint(payload, position)?;
        let length = read_varint(payload, position)?;
        let next_largest = smallest.checked_sub(gap)?.checked_sub(2)?;
        smallest = next_largest.checked_sub(length)?;
    }
    if ecn {
        for _ in 0..3 {
            read_varint(payload, position)?;
        }
    }
    Some(())
}

fn read_varint(payload: &[u8], position: &mut usize) -> Option<u64> {
    let first = *payload.get(*position)?;
    let len = 1 << (first >> 6);
    let bytes = payload.get(*position..position.checked_add(len)?)?;
    let mut value = (first & 0x3f) as u64;
    for &byte in &bytes[1..] {
        value = (value << 8) | byte as u64;
    }
    *position += len;
    Some(value)
}

fn varint_size(value: u64) -> usize {
    match value {
        0..=63 => 1,
        64..=16383 => 2,
        16384..=1073741823 => 4,
        _ => 8,
    }
}

fn crypto_header_size(offset: u64, len: u64) -> usize {
    1 + varint_size(offset) + varint_size(len)
}

fn write_varint(value: u64, output: &mut Vec<u8>) {
    let len = varint_size(value);
    let prefix = match len {
        1 => 0,
        2 => 0x40,
        4 => 0x80,
        8 => 0xc0,
        _ => unreachable!(),
    };
    let bytes = value.to_be_bytes();
    let start = output.len();
    output.extend_from_slice(&bytes[8 - len..]);
    output[start] |= prefix;
}

fn random_mod(rng: &mut impl rand::Rng, bound: u64) -> u64 {
    rng.random::<u64>() % bound
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use bytes::Bytes;
    use rand::{rngs::StdRng, SeedableRng};

    use super::*;
    use crate::frame;

    fn crypto(offset: u64, len: usize, output: &mut Vec<u8>) {
        frame::Crypto {
            offset,
            data: (0..len)
                .map(|i| (offset.wrapping_add(i as u64) & 0xff) as u8)
                .collect(),
        }
        .encode(output);
    }

    #[derive(Debug, Default, PartialEq, Eq)]
    struct Decoded {
        bytes: BTreeMap<u64, u8>,
        crypto_count: u64,
        ping_count: u64,
        offsets: Vec<u64>,
    }

    // Use Quinn's actual wire decoder, independently of the transform parser.
    fn decode(payload: &[u8]) -> Decoded {
        let mut result = Decoded::default();
        for frame in frame::Iter::new(Bytes::copy_from_slice(payload)).unwrap() {
            match frame.unwrap() {
                frame::Frame::Crypto(frame) => {
                    result.crypto_count += 1;
                    result.offsets.push(frame.offset);
                    for (i, byte) in frame.data.iter().copied().enumerate() {
                        assert!(result.bytes.insert(frame.offset + i as u64, byte).is_none());
                    }
                }
                frame::Frame::Ping => result.ping_count += 1,
                frame::Frame::Ack(_) | frame::Frame::Padding => {}
                other => panic!("unexpected output frame: {other:?}"),
            }
        }
        result
    }

    #[test]
    fn preserves_crypto_and_packet_size_across_seeds_and_varint_boundaries() {
        let offsets = [
            0,
            63,
            64,
            16383,
            16384,
            1073741823,
            1073741824,
            MAX_VARINT - 2048,
        ];
        for offset in offsets {
            for len in [1, 2, 63, 64, 255, 1024] {
                for padding in [1, 2, 3, 5, 64, 512] {
                    let mut original = Vec::new();
                    crypto(offset, len, &mut original);
                    original.resize(original.len() + padding, 0);
                    let before = decode(&original);
                    for seed in 0..32 {
                        let mut payload = original.clone();
                        let counts =
                            protect(&mut payload, &mut StdRng::seed_from_u64(seed)).unwrap();
                        let after = decode(&payload);
                        assert_eq!(payload.len(), original.len());
                        assert_eq!(after.bytes, before.bytes);
                        assert_eq!(
                            after.crypto_count,
                            before.crypto_count + counts.added_crypto
                        );
                        assert_eq!(after.ping_count, counts.added_ping);
                        assert!(counts.added_crypto <= 10);
                        assert!(counts.added_ping <= 10);
                    }
                }
            }
        }
    }

    #[test]
    fn fragments_reorders_and_varies_the_layout() {
        let mut original = Vec::new();
        crypto(0, 1000, &mut original);
        original.resize(1200, 0);
        let mut layouts = BTreeSet::new();
        let mut reordered = false;
        for seed in 0..64 {
            let mut payload = original.clone();
            let counts = protect(&mut payload, &mut StdRng::seed_from_u64(seed)).unwrap();
            let parsed = decode(&payload);
            assert!(counts.added_crypto >= 1);
            assert!((2..=10).contains(&counts.added_ping));
            reordered |= parsed.offsets.windows(2).any(|pair| pair[0] > pair[1]);
            layouts.insert(payload);
        }
        assert!(reordered);
        assert_eq!(layouts.len(), 64);
    }

    #[test]
    fn preserves_noncontiguous_crypto_and_ack_prefix() {
        for ecn in [false, true] {
            // Two ACK ranges: [90,100] and [80,85], with noncanonical delay
            // encoding to ensure ACK bytes are preserved verbatim.
            let mut original = vec![if ecn { 3 } else { 2 }, 0x40, 100, 0x40, 0, 1, 10, 3, 5];
            if ecn {
                original.extend_from_slice(&[1, 2, 3]);
            }
            let ack_end = original.len();
            crypto(0, 55, &mut original);
            crypto(700, 300, &mut original);
            original.push(1);
            original.resize(1200, 0);
            let before = decode(&original);
            for seed in 0..128 {
                let mut payload = original.clone();
                let counts = protect(&mut payload, &mut StdRng::seed_from_u64(seed)).unwrap();
                let after = decode(&payload);
                assert_eq!(&payload[..ack_end], &original[..ack_end]);
                assert_eq!(after.bytes, before.bytes);
                assert_eq!(
                    after.crypto_count,
                    before.crypto_count + counts.added_crypto
                );
                assert_eq!(after.ping_count, before.ping_count + counts.added_ping);
            }
        }
    }

    #[test]
    fn fallback_is_transactional() {
        let mut no_padding = Vec::new();
        crypto(0, 32, &mut no_padding);
        let mut separated_padding = no_padding.clone();
        separated_padding.push(0);
        crypto(32, 32, &mut separated_padding);
        separated_padding.push(0);
        let mut unsupported = no_padding.clone();
        unsupported.extend_from_slice(&[0x1e, 0, 0]);
        let mut overflow = vec![6];
        write_varint(MAX_VARINT, &mut overflow);
        overflow.extend_from_slice(&[1, 42, 0]);
        for original in [
            Vec::new(),
            vec![0; 1200],
            no_padding,
            separated_padding,
            unsupported,
            overflow,
            vec![6, 0, 12, 1, 2, 0], // Truncated CRYPTO data.
            vec![2, 0, 0, 0, 1, 0],  // ACK range exceeds largest acknowledged.
            vec![0x80],              // Truncated varint.
        ] {
            let mut payload = original.clone();
            assert_eq!(protect(&mut payload, &mut StdRng::seed_from_u64(0)), None);
            assert_eq!(payload, original);
        }
    }
}

//! QUICHE's multi-packet ClientHello layout (quic patch 38).
//!
//! `QuicPacketCreator::MaybeBuildMultiPacketChaosProtectedInitialPacket`,
//! google/quiche 417bcfe3af25a4be858e8c3bd2a9d7cb36e44a53: send a small
//! head and the tail first, then the middle through the normal CRYPTO writer.

use std::ops::Range;

use rand::{Rng, RngExt};

use super::sni_slicing::varint_len;

/// `remaining` excludes frames already queued in this packet; `capacity`
/// excludes only the packet header and authentication tag.
pub(super) fn first_packet_ranges(
    len: usize,
    remaining: usize,
    capacity: usize,
    rng: &mut impl Rng,
) -> Option<[Range<usize>; 2]> {
    let last_offset = len.checked_sub(1)?;
    let header = 1 + varint_len(last_offset as u64) + varint_len(len as u64);
    let first_capacity = remaining.checked_sub(2 * header)?;
    if len <= first_capacity {
        return None;
    }
    let other_capacity = capacity.checked_sub(header)?;
    let occupied = other_capacity.checked_sub(first_capacity)?;
    if other_capacity == 0 {
        return None;
    }
    let total = len.checked_add(occupied)?;
    let packets = total.div_ceil(other_capacity);
    let first_len = total.div_ceil(packets).checked_sub(occupied)?;
    let head_len = 55 + (rng.random::<u64>() % 32) as usize;
    if first_len <= head_len {
        return None;
    }
    let tail_len = first_len - head_len;
    Some([0..head_len, len - tail_len..len])
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn chrome_head_and_tail_leave_the_middle_for_later() {
        let mut rng = StdRng::seed_from_u64(34);
        for len in [1214usize, 1800, 2400, 4000, 16_383, 16_384, 65_535] {
            let [head, tail] = first_packet_ranges(len, 1213, 1213, &mut rng).unwrap();
            assert_eq!(head.start, 0);
            assert!((55..=86).contains(&head.len()));
            assert_eq!(tail.end, len);
            assert!(head.end < tail.start);
            let h = 1 + varint_len((len - 1) as u64) + varint_len(len as u64);
            let packets = (len + h).div_ceil(1213 - h);
            assert_eq!(head.len() + tail.len(), (len + h).div_ceil(packets) - h);
            assert!(head.len() + tail.len() + 2 * h <= 1213);
        }
    }

    #[test]
    fn chrome_multi_packet_fallback_for_small_hello_or_large_token() {
        let mut rng = StdRng::seed_from_u64(34);
        assert!(first_packet_ranges(800, 1213, 1213, &mut rng).is_none());
        assert!(first_packet_ranges(1800, 5, 1213, &mut rng).is_none());
        assert!(first_packet_ranges(1800, 30, 1213, &mut rng).is_none());
        assert!(first_packet_ranges(0, 1213, 1213, &mut rng).is_none());
    }
}

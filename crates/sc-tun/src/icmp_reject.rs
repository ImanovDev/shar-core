//! Clean-room RFC 792 / RFC 1812 ICMPv4 Destination Unreachable (`type = 3, code = 13`)
//! and RFC 4443 ICMPv6 Destination Unreachable (`type = 1, code = 1`) Administratively Prohibited
//! packet synthesis with burst rate limiting.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use parking_lot::Mutex;

use crate::utun::internet_checksum;

/// ICMPv4 Destination Unreachable type (RFC 792).
pub const ICMPV4_TYPE_DEST_UNREACHABLE: u8 = 3;
/// ICMPv4 Communication Administratively Prohibited code (RFC 1812 § 5.2.7.1).
pub const ICMPV4_CODE_ADMIN_PROHIBITED: u8 = 13;

/// ICMPv6 Destination Unreachable type (RFC 4443 § 3.1).
pub const ICMPV6_TYPE_DEST_UNREACHABLE: u8 = 1;
/// ICMPv6 Communication with destination administratively prohibited code (RFC 4443 § 3.1).
pub const ICMPV6_CODE_ADMIN_PROHIBITED: u8 = 1;

/// Default maximum burst / sustained ICMP reject rate per TUN inbound instance.
pub const DEFAULT_ICMP_REJECT_PER_SEC: u32 = 100;

const IPV4_MIN_MTU: usize = 576;
const IPV4_QUOTED_PAYLOAD_CAP: usize = 64;
const IPV6_MIN_MTU: usize = 1280;
const DEFAULT_REJECT_HOP_LIMIT: u8 = 64;

/// Token-bucket rate limiter capping synthesized ICMP reject packets so blocked UDP storms
/// cannot amplify egress traffic.
pub struct IcmpRejectRateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    state: Mutex<(f64, Instant)>,
}

impl IcmpRejectRateLimiter {
    pub fn new(max_per_sec: u32) -> Self {
        let cap = f64::from(max_per_sec.max(1));
        Self {
            capacity: cap,
            refill_per_sec: cap,
            state: Mutex::new((cap, Instant::now())),
        }
    }

    /// Attempt to consume 1 token, returning `true` when an ICMP reject packet may be emitted.
    pub fn allow(&self) -> bool {
        let now = Instant::now();
        let mut g = self.state.lock();
        let elapsed = now.saturating_duration_since(g.1).as_secs_f64();
        g.0 = (g.0 + elapsed * self.refill_per_sec).min(self.capacity);
        g.1 = now;
        if g.0 >= 1.0 {
            g.0 -= 1.0;
            true
        } else {
            false
        }
    }
}

impl Default for IcmpRejectRateLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_ICMP_REJECT_PER_SEC)
    }
}

/// Synthesize a raw Layer-3 IPv4 (ICMPv4 `type=3, code=13`) or IPv6 (ICMPv6 `type=1, code=1`)
/// Administratively Prohibited packet in response to a blocked client `triggering_ip_pkt`.
///
/// Returns `None` if `triggering_ip_pkt` is malformed, an ICMPv4/ICMPv6 error/redirect message,
/// addressed to or from a multicast/broadcast/unspecified address, or a non-initial IP fragment.
pub fn build_icmp_admin_prohibited(triggering_ip_pkt: &[u8], ip_id: u16) -> Option<Vec<u8>> {
    let first = *triggering_ip_pkt.first()?;
    match first >> 4 {
        4 => build_icmpv4_admin_prohibited(triggering_ip_pkt, ip_id),
        6 => build_icmpv6_admin_prohibited(triggering_ip_pkt),
        _ => None,
    }
}

/// Build an RFC 792 / RFC 1812 IPv4 + ICMPv4 Destination Unreachable (`type = 3, code = 13`) packet.
pub fn build_icmpv4_admin_prohibited(triggering_pkt: &[u8], ip_id: u16) -> Option<Vec<u8>> {
    if triggering_pkt.len() < 20 || (triggering_pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((triggering_pkt[0] & 0x0f) as usize) * 4;
    let orig_total_len = u16::from_be_bytes([triggering_pkt[2], triggering_pkt[3]]) as usize;
    if ihl < 20 || orig_total_len < ihl || triggering_pkt.len() < orig_total_len {
        return None;
    }
    let orig_pkt = &triggering_pkt[..orig_total_len];

    // RFC 1812 § 4.3.2.7: never generate ICMP error for non-initial fragments (frag_offset != 0).
    let flags_frag = u16::from_be_bytes([orig_pkt[6], orig_pkt[7]]);
    if (flags_frag & 0x1fff) != 0 {
        return None;
    }

    let orig_src = Ipv4Addr::new(orig_pkt[12], orig_pkt[13], orig_pkt[14], orig_pkt[15]);
    let orig_dst = Ipv4Addr::new(orig_pkt[16], orig_pkt[17], orig_pkt[18], orig_pkt[19]);
    if is_disallowed_ipv4_endpoint(orig_src) || is_disallowed_ipv4_endpoint(orig_dst) {
        return None;
    }

    // RFC 1812 § 4.3.2.7: never send an ICMP error in response to an ICMP error/redirect/reply.
    let orig_proto = orig_pkt[9];
    if orig_proto == 1 {
        if orig_pkt.len() < ihl + 8 {
            return None;
        }
        let orig_icmp_type = orig_pkt[ihl];
        if !matches!(orig_icmp_type, 8 | 13 | 15 | 17) {
            return None;
        }
    }

    // Quote original IPv4 header + up to 64 bytes of L4 payload, capped at 576 total IPv4 bytes.
    let max_quoted_by_mtu = IPV4_MIN_MTU - 20 - 8;
    let quoted_len = orig_pkt
        .len()
        .min(ihl.saturating_add(IPV4_QUOTED_PAYLOAD_CAP))
        .min(max_quoted_by_mtu);
    let total_len = 20 + 8 + quoted_len;
    let total_len_u16 = u16::try_from(total_len).ok()?;

    let mut out = Vec::with_capacity(total_len);
    // Outer IPv4 Header (20B)
    out.push(0x45);
    out.push(0x00);
    out.extend_from_slice(&total_len_u16.to_be_bytes());
    out.extend_from_slice(&ip_id.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00]);
    out.push(DEFAULT_REJECT_HOP_LIMIT);
    out.push(1); // IPPROTO_ICMP
    out.extend_from_slice(&[0x00, 0x00]); // IPv4 header checksum placeholder
    out.extend_from_slice(&orig_dst.octets()); // swapped src
    out.extend_from_slice(&orig_src.octets()); // swapped dst

    // ICMPv4 Header (8B) + Quoted IPv4 Packet
    out.push(ICMPV4_TYPE_DEST_UNREACHABLE);
    out.push(ICMPV4_CODE_ADMIN_PROHIBITED);
    out.extend_from_slice(&[0x00, 0x00]); // ICMPv4 checksum placeholder
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // unused
    out.extend_from_slice(&orig_pkt[..quoted_len]);

    let icmp_csum = internet_checksum(&out[20..]);
    out[22..24].copy_from_slice(&icmp_csum.to_be_bytes());

    let ip_csum = internet_checksum(&out[..20]);
    out[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    Some(out)
}

/// Build an RFC 4443 IPv6 + ICMPv6 Destination Unreachable (`type = 1, code = 1`) packet.
pub fn build_icmpv6_admin_prohibited(triggering_pkt: &[u8]) -> Option<Vec<u8>> {
    if triggering_pkt.len() < 40 || (triggering_pkt[0] >> 4) != 6 {
        return None;
    }
    let orig_payload_len = u16::from_be_bytes([triggering_pkt[4], triggering_pkt[5]]) as usize;
    let orig_total_len = 40usize.checked_add(orig_payload_len)?;
    if triggering_pkt.len() < orig_total_len {
        return None;
    }
    let orig_pkt = &triggering_pkt[..orig_total_len];

    let mut src_oct = [0u8; 16];
    let mut dst_oct = [0u8; 16];
    src_oct.copy_from_slice(&orig_pkt[8..24]);
    dst_oct.copy_from_slice(&orig_pkt[24..40]);
    let orig_src = Ipv6Addr::from(src_oct);
    let orig_dst = Ipv6Addr::from(dst_oct);

    // RFC 4443 § 2.4(e): never respond to multicast or unspecified endpoints.
    if orig_src.is_unspecified()
        || orig_src.is_multicast()
        || orig_dst.is_unspecified()
        || orig_dst.is_multicast()
    {
        return None;
    }

    // Walk IPv6 extension headers to reject non-initial fragments and ICMPv6 errors/redirects.
    let (upper_proto, upper_offset) = inspect_ipv6_upper_layer_for_icmp(orig_pkt)?;
    if upper_proto == 58 {
        if orig_pkt.len() < upper_offset + 4 {
            return None;
        }
        let orig_icmp6_type = orig_pkt[upper_offset];
        // RFC 4443 § 2.1 & § 2.4(e.1)-(e.2): types 0..=127 are ICMPv6 errors; 137 is Redirect.
        if orig_icmp6_type < 128 || orig_icmp6_type == 137 {
            return None;
        }
    }

    // Quote as much of the invoking IPv6 packet as fits within the 1280-byte IPv6 minimum MTU.
    let max_quoted = IPV6_MIN_MTU - 40 - 8;
    let quoted_len = orig_pkt.len().min(max_quoted);
    let icmp6_len = 8 + quoted_len;
    let icmp6_len_u16 = u16::try_from(icmp6_len).ok()?;
    let total_len = 40 + icmp6_len;

    let mut out = Vec::with_capacity(total_len);
    // Outer IPv6 Header (40B)
    out.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    out.extend_from_slice(&icmp6_len_u16.to_be_bytes());
    out.push(58); // IPPROTO_ICMPV6
    out.push(DEFAULT_REJECT_HOP_LIMIT);
    out.extend_from_slice(&orig_dst.octets()); // swapped src
    out.extend_from_slice(&orig_src.octets()); // swapped dst

    // ICMPv6 Header (8B) + Quoted IPv6 Packet
    out.push(ICMPV6_TYPE_DEST_UNREACHABLE);
    out.push(ICMPV6_CODE_ADMIN_PROHIBITED);
    out.extend_from_slice(&[0x00, 0x00]); // ICMPv6 checksum placeholder
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // unused
    out.extend_from_slice(&orig_pkt[..quoted_len]);

    let csum = icmpv6_checksum(orig_dst, orig_src, &out[40..]);
    out[42..44].copy_from_slice(&csum.to_be_bytes());

    Some(out)
}

/// Compute RFC 4443 § 2.3 / RFC 8200 § 8.1 ICMPv6 checksum with IPv6 pseudo-header (`next_hdr = 58`).
pub fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, icmpv6_body: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum = add_be_words(sum, &src.octets());
    sum = add_be_words(sum, &dst.octets());
    sum = add_be_words(sum, &(icmpv6_body.len() as u32).to_be_bytes());
    sum += 58u32;
    sum = add_be_words(sum, icmpv6_body);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Verify both outer IPv4 header checksum and ICMPv4 checksum on a raw IPv4 ICMP packet.
pub fn verify_ipv4_icmp_checksums(ip_pkt: &[u8]) -> bool {
    if ip_pkt.len() < 28 || (ip_pkt[0] >> 4) != 4 || ip_pkt[9] != 1 {
        return false;
    }
    let ihl = ((ip_pkt[0] & 0x0f) as usize) * 4;
    let total_len = u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]) as usize;
    if ihl < 20 || total_len < ihl + 8 || ip_pkt.len() != total_len {
        return false;
    }
    internet_checksum(&ip_pkt[..ihl]) == 0 && internet_checksum(&ip_pkt[ihl..total_len]) == 0
}

/// Verify IPv6 header length and ICMPv6 pseudo-header checksum on a raw IPv6 ICMPv6 packet.
pub fn verify_ipv6_icmp_checksum(ip_pkt: &[u8]) -> bool {
    if ip_pkt.len() < 48 || (ip_pkt[0] >> 4) != 6 || ip_pkt[6] != 58 {
        return false;
    }
    let payload_len = u16::from_be_bytes([ip_pkt[4], ip_pkt[5]]) as usize;
    if 40usize.checked_add(payload_len) != Some(ip_pkt.len()) {
        return false;
    }
    let mut src_oct = [0u8; 16];
    let mut dst_oct = [0u8; 16];
    src_oct.copy_from_slice(&ip_pkt[8..24]);
    dst_oct.copy_from_slice(&ip_pkt[24..40]);
    let src = Ipv6Addr::from(src_oct);
    let dst = Ipv6Addr::from(dst_oct);
    icmpv6_checksum(src, dst, &ip_pkt[40..]) == 0
}

#[inline]
fn is_disallowed_ipv4_endpoint(ip: Ipv4Addr) -> bool {
    ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast()
}

fn inspect_ipv6_upper_layer_for_icmp(orig_pkt: &[u8]) -> Option<(u8, usize)> {
    let mut next_hdr = orig_pkt[6];
    let mut offset = 40usize;
    for _ in 0..8 {
        match next_hdr {
            0 | 43 | 60 => {
                if offset + 2 > orig_pkt.len() {
                    return None;
                }
                let ext_len = (orig_pkt[offset + 1] as usize + 1) * 8;
                next_hdr = orig_pkt[offset];
                offset = offset.checked_add(ext_len)?;
                if offset > orig_pkt.len() {
                    return None;
                }
            }
            44 => {
                // RFC 8200 § 4.5 Fragment Header (8 bytes): reject non-initial fragments!
                if offset + 8 > orig_pkt.len() {
                    return None;
                }
                let frag_off_flags =
                    u16::from_be_bytes([orig_pkt[offset + 2], orig_pkt[offset + 3]]);
                if (frag_off_flags & 0xfff8) != 0 {
                    return None;
                }
                next_hdr = orig_pkt[offset];
                offset += 8;
            }
            51 => {
                // RFC 4302 § 2.2 Authentication Header (AH): length in 32-bit words minus 2.
                if offset + 2 > orig_pkt.len() {
                    return None;
                }
                let ext_len = (orig_pkt[offset + 1] as usize + 2) * 4;
                next_hdr = orig_pkt[offset];
                offset = offset.checked_add(ext_len)?;
                if offset > orig_pkt.len() {
                    return None;
                }
            }
            _ => break,
        }
    }
    // Fail closed if unresolved extension headers (or ESP=50) remain after 8 hops so non-initial
    // fragments or nested ICMPv6 errors can never bypass RFC 4443 § 2.4 suppression.
    if matches!(next_hdr, 0 | 43 | 44 | 50 | 51 | 60) {
        return None;
    }
    Some((next_hdr, offset))
}

#[inline]
fn add_be_words(mut acc: u32, bytes: &[u8]) -> u32 {
    let (pairs, rem) = bytes.as_chunks::<2>();
    for &pair in pairs {
        acc += u32::from(u16::from_be_bytes(pair));
        acc = (acc & 0xffff) + (acc >> 16);
    }
    if let &[last] = rem {
        acc += u32::from(u16::from_be_bytes([last, 0]));
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utun::build_udp_ip_packet;

    #[test]
    fn test_icmpv4_and_icmpv6_admin_prohibited_synthesis_and_guards() {
        let udp4 = build_udp_ip_packet(
            "198.18.0.10:54321".parse().expect("src"),
            "203.0.113.50:443".parse().expect("dst"),
            &[0x42; 200],
            0x1234,
        )
        .expect("udp4");

        let icmp4 = build_icmp_admin_prohibited(&udp4, 0x7788).expect("icmp4");
        assert!(verify_ipv4_icmp_checksums(&icmp4));
        assert_eq!(icmp4[8], 64); // TTL
        assert_eq!(icmp4[9], 1); // ICMP
        assert_eq!(&icmp4[12..16], &[203, 0, 113, 50]); // swapped src
        assert_eq!(&icmp4[16..20], &[198, 18, 0, 10]); // swapped dst
        assert_eq!(icmp4[20], 3); // Dest Unreachable
        assert_eq!(icmp4[21], 13); // Administratively Prohibited
        // Quoted original IPv4 header + 64B payload = 20 + 64 = 84B -> total 112B <= 576B
        assert_eq!(icmp4.len(), 20 + 8 + 20 + 64);
        assert_eq!(&icmp4[28..], &udp4[..84]);

        // Never generate ICMP in response to an ICMP error!
        assert!(build_icmp_admin_prohibited(&icmp4, 0x7789).is_none());

        // Never generate ICMP for multicast/broadcast destination or non-initial IPv4 fragment!
        let mcast4 = build_udp_ip_packet(
            "198.18.0.10:54321".parse().expect("src"),
            "224.0.0.251:5353".parse().expect("dst"),
            b"mdns",
            1,
        )
        .expect("mcast4");
        assert!(build_icmp_admin_prohibited(&mcast4, 1).is_none());

        let bcast4 = build_udp_ip_packet(
            "198.18.0.10:54321".parse().expect("src"),
            "255.255.255.255:67".parse().expect("dst"),
            b"dhcp",
            2,
        )
        .expect("bcast4");
        assert!(build_icmp_admin_prohibited(&bcast4, 2).is_none());

        let mut non_initial_frag = udp4.clone();
        non_initial_frag[6] = 0x00;
        non_initial_frag[7] = 0x01; // frag offset = 8 bytes
        assert!(build_icmp_admin_prohibited(&non_initial_frag, 3).is_none());

        // IPv6 jumbo UDP (> 1280B) capped cleanly at 1280B min-MTU with valid ICMPv6 checksum!
        let udp6 = build_udp_ip_packet(
            "[fd00::10]:54321".parse().expect("src6"),
            "[2001:db8::99]:443".parse().expect("dst6"),
            &[0x99; 1400],
            0,
        )
        .expect("udp6");
        let icmp6 = build_icmp_admin_prohibited(&udp6, 0).expect("icmp6");
        assert_eq!(icmp6.len(), 1280);
        assert!(verify_ipv6_icmp_checksum(&icmp6));
        assert_eq!(icmp6[6], 58);
        assert_eq!(icmp6[7], 64);
        assert_eq!(&icmp6[8..24], &"2001:db8::99".parse::<Ipv6Addr>().expect("ip").octets());
        assert_eq!(&icmp6[24..40], &"fd00::10".parse::<Ipv6Addr>().expect("ip").octets());
        assert_eq!(icmp6[40], 1);
        assert_eq!(icmp6[41], 1);
        assert_eq!(&icmp6[48..], &udp6[..1232]);

        // Never generate ICMPv6 in response to an ICMPv6 error or multicast destination!
        assert!(build_icmp_admin_prohibited(&icmp6, 0).is_none());
        let mcast6 = build_udp_ip_packet(
            "[fd00::10]:54321".parse().expect("src6"),
            "[ff02::fb]:5353".parse().expect("dst6"),
            b"mdns6",
            0,
        )
        .expect("mcast6");
        assert!(build_icmp_admin_prohibited(&mcast6, 0).is_none());

        // Rate limiter caps burst cleanly
        let rl = IcmpRejectRateLimiter::new(3);
        assert!(rl.allow());
        assert!(rl.allow());
        assert!(rl.allow());
        assert!(!rl.allow());
    }
}

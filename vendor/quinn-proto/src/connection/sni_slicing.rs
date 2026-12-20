//! neqo's SNI slicing (quic patch 22): a [`crate::ClientShape::Firefox`]
//! client's first Initial carries its ClientHello cut at the middle of the
//! server name, the part after the cut first, so no packet holds the whole
//! name (`neqo-transport` `CryptoStreams::write_frame`, `sni::find_sni`).

use std::ops::Range;

/// neqo `find_sni`: where the `server_name` extension's first host name
/// lies in a ClientHello message (`buf` may be cut short).
pub(super) fn find_sni(buf: &[u8]) -> Option<Range<usize>> {
    struct Decoder<'a> {
        buf: &'a [u8],
        at: usize,
    }
    impl Decoder<'_> {
        fn skip(&mut self, n: usize) -> Option<()> {
            (n <= self.buf.len() - self.at).then(|| self.at += n)
        }
        fn uint(&mut self, n: usize) -> Option<usize> {
            let bytes = self.buf.get(self.at..self.at + n)?;
            self.at += n;
            Some(bytes.iter().fold(0, |v, b| v << 8 | usize::from(*b)))
        }
        fn skip_vec(&mut self, n: usize) -> Option<()> {
            let len = self.uint(n)?;
            self.skip(len)
        }
    }
    let mut d = Decoder { buf, at: 0 };
    if d.uint(1)? != 1 {
        return None;
    }
    d.skip(3 + 2 + 32)?; // length, version, random
    d.skip_vec(1)?; // session_id
    d.skip_vec(2)?; // cipher_suites
    d.skip_vec(1)?; // compression_methods
    d.skip(2)?;
    while buf.len() - d.at >= 4 {
        let ext_type = d.uint(2)?;
        let ext_len = d.uint(2)?;
        if ext_type == 0 {
            let sni_len = d.uint(2)?;
            if sni_len < 3 {
                return None;
            }
            d.skip(3)?; // name_type and host_name length
            let start = d.at;
            let end = start + sni_len - 3;
            return (end <= buf.len()).then_some(start..end);
        }
        d.skip(ext_len)?;
    }
    None
}

/// neqo `limit_chunks` for `len` bytes cut at `mid` into the first
/// packet's share `limit`: the `(offset, len)` of the left and right chunks
/// that packet carries (it sends the right one first).
pub(crate) fn first_packet_chunks(
    len: usize,
    mid: usize,
    limit: usize,
) -> ((usize, usize), (usize, usize)) {
    let (mut left, mut right_offset, mut right) = (mid, mid, len - mid);
    if left + right <= limit {
        // Both fit: the name is still in two unordered CRYPTO frames.
    } else if left <= limit {
        // The end of the data, so the name's second half goes later.
        let skipped = right + left - limit;
        right_offset += skipped;
        right -= skipped;
    } else if right <= limit {
        // The start of the data, ending before the name.
        left = limit - right;
    } else {
        left = limit / 2;
        right = limit / 2;
    }
    ((0, left), (right_offset, right))
}

/// The bytes of a QUIC varint encoding `x`.
pub(super) fn varint_len(x: u64) -> usize {
    match x {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=1_073_741_823 => 4,
        _ => 8,
    }
}

/// neqo `write_chunk`: how much of a `len`-byte CRYPTO frame at `offset`
/// fits in `remaining` bytes, if any.
pub(super) fn chunk_fits(offset: u64, len: usize, remaining: usize) -> Option<usize> {
    let mut header = 1 + varint_len(offset) + 1;
    if remaining < header + 1 {
        return None;
    }
    let length = len.min(remaining - header);
    header += varint_len(length as u64) - 1;
    Some(len.min(remaining - header))
}

/// The ranges of `0..len` outside `sent`, in order.
pub(crate) fn unsent(len: usize, sent: &[(usize, usize)]) -> Vec<Range<usize>> {
    let mut sent: Vec<_> = sent.iter().filter(|(_, n)| *n > 0).copied().collect();
    sent.sort_unstable();
    let (mut at, mut gaps) = (0, Vec::new());
    for (offset, n) in sent {
        if offset > at {
            gaps.push(at..offset);
        }
        at = at.max(offset + n);
    }
    if at < len {
        gaps.push(at..len);
    }
    gaps
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ClientHello whose `server_name` (`name`) is the extension after
    /// `before` bytes of other extensions, `after` bytes behind it.
    fn hello(name: &str, before: usize, after: usize) -> Vec<u8> {
        let mut exts = Vec::new();
        if before > 0 {
            exts.extend([0xff, 0x01]);
            exts.extend(((before - 4) as u16).to_be_bytes());
            exts.resize(before, 0);
        }
        let n = name.len();
        exts.extend([0, 0]);
        exts.extend(((n + 5) as u16).to_be_bytes());
        exts.extend(((n + 3) as u16).to_be_bytes());
        exts.push(0);
        exts.extend((n as u16).to_be_bytes());
        exts.extend(name.as_bytes());
        if after > 0 {
            exts.extend([0x00, 0x33]);
            exts.extend(((after - 4) as u16).to_be_bytes());
            exts.resize(exts.len() + after - 4, 7);
        }
        let mut body = vec![3, 3];
        body.extend([9; 32]);
        body.push(0);
        body.extend([0, 6, 0x13, 1, 0x13, 3, 0x13, 2, 1, 0]);
        body.extend((exts.len() as u16).to_be_bytes());
        body.extend(exts);
        let mut message = vec![1];
        message.extend(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend(body);
        message
    }

    #[test]
    fn finds_the_host_name_like_neqo() {
        let message = hello("www.example.co.uk", 64, 1500);
        let sni = find_sni(&message).unwrap();
        assert_eq!(&message[sni.clone()], b"www.example.co.uk");
        // A cut-short hello still has it when the name is in.
        assert_eq!(find_sni(&message[..sni.end]), Some(sni.clone()));
        assert_eq!(find_sni(&message[..sni.end - 1]), None);
        assert_eq!(find_sni(&[2, 0, 0, 1]), None);
        assert_eq!(find_sni(&hello("a.b", 0, 0)).map(|r| r.len()), Some(3));
    }

    /// The six Firefox 156 connections of reference capture: a 1899-byte
    /// hello whose SNI split fell at 123 and 1495 (and 87, 80, 82, 172).
    #[test]
    fn cuts_like_firefox_156() {
        for (mid, first, second, rest) in [
            (123, (1073, 826), (0, 123), 123..1073),
            (1495, (1495, 404), (0, 545), 545..1495),
            (87, (1037, 862), (0, 87), 87..1037),
            (172, (1122, 777), (0, 172), 172..1122),
        ] {
            let limit = 1899 / 1899usize.div_ceil(1236);
            let (left, right) = first_packet_chunks(1899, mid, limit);
            assert_eq!((right, left), (first, second), "split at {mid}");
            assert_eq!(unsent(1899, &[left, right]), vec![rest]);
        }
    }

    #[test]
    fn short_and_long_hellos() {
        // One packet holds it all: two frames, nothing left.
        assert_eq!(first_packet_chunks(500, 100, 500), ((0, 100), (100, 400)));
        assert!(unsent(500, &[(0, 100), (100, 400)]).is_empty());
        // Both halves too long: half the share of each.
        assert_eq!(
            first_packet_chunks(4000, 2000, 1333),
            ((0, 666), (2000, 666))
        );
        assert_eq!(
            unsent(4000, &[(0, 666), (2000, 666)]),
            vec![666..2000, 2666..4000]
        );
    }

    #[test]
    fn chunks_fit_like_neqo_write_chunk() {
        assert_eq!(chunk_fits(1073, 826, 2000), Some(826));
        assert_eq!(chunk_fits(1073, 826, 500), Some(500 - 5));
        assert_eq!(chunk_fits(0, 10, 3), None);
        assert_eq!(chunk_fits(0, 100, 50), Some(47), "a 1-byte length");
        assert_eq!(varint_len(63), 1);
        assert_eq!(varint_len(16_384), 4);
    }
}

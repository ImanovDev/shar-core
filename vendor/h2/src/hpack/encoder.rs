//! XRAY PATCH (XRAY-PATCH.md §15): the encoding choices of Go's
//! `golang.org/x/net/http2/hpack` encoder, which the Go peers Xray copies
//! (x/net clients and servers, grpc-go) all use. A field is indexed when it
//! is in a table with its value (static first, then the newest dynamic
//! entry); otherwise its name comes from the static table (the highest
//! index with that name) or else the newest dynamic entry, and every field
//! that fits the table is added to it. A string is Huffman coded only when
//! that is shorter. A peer's SETTINGS_HEADER_TABLE_SIZE always queues a
//! size update, capped at 4096.

use super::{huffman, Header};

use bytes::{BufMut, BytesMut};
use http::header::HeaderName;
use std::collections::VecDeque;

const DEFAULT_MAX_ALLOWED_SIZE: usize = 4 * 1024;

#[derive(Debug)]
pub struct Encoder {
    /// The dynamic table, newest first (HPACK index 62 onwards).
    table: VecDeque<Header>,
    /// Its size in HPACK's accounting.
    size: usize,
    max_size: usize,
    max_allowed_size: usize,
    /// The smallest size set since the last size update (Go `minSize`).
    min_size: Option<usize>,
    size_update: bool,
    /// Reusable buffer for the encoded header block of a single frame.
    ///
    /// A header block only has to live until it is copied into the
    /// connection write buffer, so the buffer that holds it can be reused
    /// across frames instead of being allocated and freed per frame. See
    /// `take_scratch` / `return_scratch`.
    scratch: BytesMut,
    /// XRAY PATCH: this connection's request pseudo-header order.
    pub(crate) pseudo_header_order: crate::frame::PseudoHeaderOrder,
    /// XRAY PATCH: the priority block of each request HEADERS frame.
    pub(crate) headers_priority: Option<[u8; 5]>,
}

impl Encoder {
    pub fn new(max_size: usize, _capacity: usize) -> Encoder {
        Encoder {
            table: VecDeque::new(),
            size: 0,
            max_size: max_size.min(DEFAULT_MAX_ALLOWED_SIZE),
            max_allowed_size: DEFAULT_MAX_ALLOWED_SIZE,
            min_size: None,
            size_update: false,
            scratch: BytesMut::new(),
            pseudo_header_order: Default::default(),
            headers_priority: None,
        }
    }

    /// Takes the reusable buffer for one header-block encode.
    ///
    /// The buffer is returned by `return_scratch` once the encoded block has
    /// been copied into the write buffer. If it is not returned - the
    /// CONTINUATION path keeps it, since the remainder is still needed - the
    /// next call simply starts from a fresh buffer.
    pub(crate) fn take_scratch(&mut self) -> BytesMut {
        std::mem::take(&mut self.scratch)
    }

    /// Returns a fully-written header block buffer for reuse.
    pub(crate) fn return_scratch(&mut self, scratch: BytesMut) {
        self.scratch = scratch;
    }

    /// The peer's table size (Go `SetMaxDynamicTableSize`): capped at the
    /// allowed size, it takes effect now and is announced at the start of
    /// the next header block, even when it does not change.
    pub fn update_max_size(&mut self, val: usize) {
        let val = val.min(self.max_allowed_size);
        self.min_size = Some(self.min_size.map_or(val, |min| min.min(val)));
        self.size_update = true;
        self.max_size = val;
        self.evict(0);
    }

    /// Encode a set of headers into the provide buffer
    pub fn encode<I>(&mut self, headers: I, dst: &mut BytesMut)
    where
        I: IntoIterator<Item = Header<Option<HeaderName>>>,
    {
        let span = tracing::trace_span!("hpack::encode");
        let _e = span.enter();

        if std::mem::take(&mut self.size_update) {
            if let Some(min) = self.min_size.take().filter(|&min| min < self.max_size) {
                encode_size_update(min, dst);
            }
            encode_size_update(self.max_size, dst);
        }

        let mut last_name = None;
        for header in headers {
            let header = match header.reify() {
                Ok(header) => {
                    if let Header::Field { name, .. } = &header {
                        last_name = Some(name.clone());
                    }
                    header
                }
                // Another value of the previous field's name.
                Err(value) => Header::Field {
                    name: last_name
                        .clone()
                        .expect("encoding header without name, but no previous name"),
                    value,
                },
            };
            self.encode_field(header, dst);
        }
    }

    fn encode_field(&mut self, header: Header, dst: &mut BytesMut) {
        let sensitive = header.is_sensitive();
        let (index, exact) = {
            let name = header.name();
            let (name, value) = (name.as_slice(), header.value_slice());
            match search_static(name, value, sensitive) {
                (index, true) => (index, true),
                (index, false) => match self.search_dynamic(name, value, sensitive) {
                    (Some(found), exact) if exact || index == 0 => (found, exact),
                    _ => (index, false),
                },
            }
        };
        if exact {
            encode_int(index, 7, 0x80, dst);
            return;
        }
        let indexing = !sensitive && header.len() <= self.max_size;
        let kind = if sensitive {
            0b0001_0000
        } else if indexing {
            0b0100_0000
        } else {
            0
        };
        if index == 0 {
            dst.put_u8(kind);
            encode_str(header.name().as_slice(), dst);
        } else {
            encode_int(index, if indexing { 6 } else { 4 }, kind, dst);
        }
        encode_str(header.value_slice(), dst);
        if indexing {
            self.evict(header.len());
            self.size += header.len();
            self.table.push_front(header);
        }
    }

    /// The newest dynamic entry with this name and value, else with this
    /// name: (HPACK index, value matched).
    fn search_dynamic(&self, name: &[u8], value: &[u8], sensitive: bool) -> (Option<usize>, bool) {
        let mut by_name = None;
        for (i, entry) in self.table.iter().enumerate() {
            if entry.name().as_slice() != name {
                continue;
            }
            if !sensitive && entry.value_slice() == value {
                return (Some(STATIC_TABLE.len() + 1 + i), true);
            }
            by_name.get_or_insert(STATIC_TABLE.len() + 1 + i);
        }
        (by_name, false)
    }

    /// Evicts the oldest entries until `room` more bytes fit.
    fn evict(&mut self, room: usize) {
        while self.size + room > self.max_size {
            match self.table.pop_back() {
                Some(oldest) => self.size -= oldest.len(),
                None => break,
            }
        }
    }
}

impl Default for Encoder {
    fn default() -> Encoder {
        Encoder::new(4096, 0)
    }
}

/// RFC 7541 Appendix A.
const STATIC_TABLE: [(&[u8], &[u8]); 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

/// Go's static search: the entry with this name and value, else the
/// highest index with this name, else 0: (HPACK index, value matched).
fn search_static(name: &[u8], value: &[u8], sensitive: bool) -> (usize, bool) {
    let mut by_name = 0;
    for (i, (n, v)) in STATIC_TABLE.iter().enumerate().rev() {
        if *n != name {
            continue;
        }
        if !sensitive && *v == value {
            return (i + 1, true);
        }
        if by_name == 0 {
            by_name = i + 1;
        }
    }
    (by_name, false)
}

fn encode_size_update(val: usize, dst: &mut BytesMut) {
    encode_int(val, 5, 0b0010_0000, dst)
}

/// A string literal, Huffman coded only when that is shorter (Go
/// `appendHpackString`).
fn encode_str(val: &[u8], dst: &mut BytesMut) {
    let bits: usize = val
        .iter()
        .map(|&b| huffman::code_length(b) as usize)
        .sum();
    let huffman_len = bits.div_ceil(8);
    if huffman_len < val.len() {
        encode_int(huffman_len, 7, 0x80, dst);
        huffman::encode(val, dst);
    } else {
        encode_int(val.len(), 7, 0, dst);
        dst.put_slice(val);
    }
}

/// Encode an integer into the given destination buffer
fn encode_int<B: BufMut>(
    mut value: usize,   // The integer to encode
    prefix_bits: usize, // The number of bits in the prefix
    first_byte: u8,     // The base upon which to start encoding the int
    dst: &mut B,
) {
    if encode_int_one_byte(value, prefix_bits) {
        dst.put_u8(first_byte | value as u8);
        return;
    }

    let low = (1 << prefix_bits) - 1;

    value -= low;

    dst.put_u8(first_byte | low as u8);

    while value >= 128 {
        dst.put_u8(0b1000_0000 | value as u8);

        value >>= 7;
    }

    dst.put_u8(value as u8);
}

/// Returns true if the in the int can be fully encoded in the first byte.
fn encode_int_one_byte(value: usize, prefix_bits: usize) -> bool {
    value < (1 << prefix_bits) - 1
}


#[cfg(test)]
mod test {
    use super::*;
    use http::*;

    // Expected bytes: Go's golang.org/x/net/http2/hpack v0.61.0 encoder.
    // The workspace compares many more blocks against it at test time
    // (xray-grpc vendor_patches `*_hpack_matches_go_x_net`).

    #[test]
    fn a_name_comes_from_the_highest_static_index_and_raw_beats_equal_huffman() {
        let mut encoder = Encoder::default();
        let res = encode(&mut encoder, vec![method("CONNECT")]);
        assert_eq!(*res, *b"\x43\x07CONNECT");
        let res = encode(&mut encoder, vec![method("CONNECT")]);
        assert_eq!(*res, [0x80 | 62]);
    }

    #[test]
    fn shorter_huffman_is_used() {
        let mut encoder = Encoder::default();
        let res = encode(&mut encoder, vec![header("accept-encoding", "gzip")]);
        assert_eq!(*res, [0x50, 0x83, 0x9b, 0xd9, 0xab]);
    }

    #[test]
    fn a_peer_table_size_is_always_announced_capped() {
        let mut encoder = Encoder::default();
        encoder.update_max_size(65536);
        let res = encode(&mut encoder, vec![method("GET")]);
        assert_eq!(*res, [0x3f, 0xe1, 0x1f, 0x82]);
        encoder.update_max_size(0);
        encoder.update_max_size(4096);
        let res = encode(&mut encoder, vec![method("GET")]);
        assert_eq!(*res, [0x20, 0x3f, 0xe1, 0x1f, 0x82]);
    }

    #[test]
    fn too_large_and_sensitive_fields_are_not_indexed() {
        let mut encoder = Encoder::default();
        encoder.update_max_size(64);
        let _ = encode(&mut encoder, vec![]);
        let res = encode(&mut encoder, vec![header("x-a", &"b".repeat(40))]);
        assert_eq!(res[0], 0);
        assert!(encoder.table.is_empty());
        let mut value = HeaderValue::from_static("secret");
        value.set_sensitive(true);
        let res = encode(
            &mut encoder,
            vec![Header::Field {
                name: Some(header::AUTHORIZATION),
                value,
            }],
        );
        // Never indexed, name 23 on a 4-bit prefix.
        assert_eq!(res[..2], [0x1f, 23 - 15]);
        assert!(encoder.table.is_empty());
    }

    fn encode(e: &mut Encoder, hdrs: Vec<Header<Option<HeaderName>>>) -> BytesMut {
        let mut dst = BytesMut::with_capacity(1024);
        e.encode(&mut hdrs.into_iter(), &mut dst);
        dst
    }

    fn method(s: &str) -> Header<Option<HeaderName>> {
        Header::Method(Method::from_bytes(s.as_bytes()).unwrap())
    }

    fn header(name: &str, val: &str) -> Header<Option<HeaderName>> {
        let name = HeaderName::from_bytes(name.as_bytes()).unwrap();
        let value = HeaderValue::from_bytes(val.as_bytes()).unwrap();
        Header::Field {
            name: Some(name),
            value,
        }
    }
}

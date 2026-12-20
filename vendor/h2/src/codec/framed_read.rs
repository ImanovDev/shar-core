use crate::frame::{self, Frame, Kind, Reason};
use crate::frame::{
    DEFAULT_MAX_FRAME_SIZE, DEFAULT_SETTINGS_HEADER_TABLE_SIZE, MAX_MAX_FRAME_SIZE,
};
use crate::proto::Error;

use crate::hpack;

use futures_core::Stream;

use bytes::{Buf, BytesMut};

use std::io;

use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::AsyncRead;
use tokio::time::{Duration, Instant, Sleep};
use tokio_util::codec::FramedRead as InnerFramedRead;
use tokio_util::codec::{LengthDelimitedCodec, LengthDelimitedCodecError};

// 16 MB "sane default" taken from golang http2
const DEFAULT_SETTINGS_MAX_HEADER_LIST_SIZE: usize = 16 << 20;

#[derive(Debug)]
pub struct FramedRead<T> {
    inner: InnerFramedRead<T, LengthDelimitedCodec>,

    decoder: FrameDecoder,

    // Large DATA enables a bounded pair of read arenas. These remain owned
    // BytesMut tails; retained RecvStream/Bytes slices prohibit reclamation.
    spare_read_buffer: BytesMut,
    bulk_read: bool,
    arena_idle: Option<Pin<Box<Sleep>>>,
    // Bulk DATA since the timer was armed: it re-arms instead of freeing.
    arena_used: bool,
    arena_timeout: Option<Duration>,
    arena_needed: usize,
    oversized_read: bool,

    // The second of two coalesced WINDOW_UPDATE runs, returned next.
    window_update: Option<frame::WindowUpdate>,
}

#[derive(Debug)]
struct FrameDecoder {
    // hpack decoder state
    hpack: hpack::Decoder,

    max_header_list_size: usize,

    max_continuation_frames: usize,

    partial: Option<Partial>,
}

/// Partially loaded headers frame
#[derive(Debug)]
struct Partial {
    /// Empty frame
    frame: Continuable,

    /// Partial header payload
    buf: BytesMut,

    continuation_frames_count: usize,
}

#[derive(Debug)]
enum Continuable {
    Headers(frame::Headers),
    PushPromise(frame::PushPromise),
}

impl<T> FramedRead<T> {
    pub fn new(inner: InnerFramedRead<T, LengthDelimitedCodec>) -> FramedRead<T> {
        let decoder = FrameDecoder::new(inner.decoder().max_frame_length());
        FramedRead {
            inner,
            decoder,
            spare_read_buffer: BytesMut::new(),
            bulk_read: false,
            arena_idle: None,
            arena_used: false,
            arena_timeout: None,
            arena_needed: 0,
            oversized_read: false,
            window_update: None,
        }
    }

    /// Adds the WINDOW_UPDATE frames that follow `first` in the read buffer
    /// to it, or to one other stream's update kept for the next call, until
    /// any other frame, a third stream, a zero increment or a sum above the
    /// largest window. The codec has just returned a frame, so the buffer
    /// starts at a frame header. Increments add up, and nothing is sent
    /// between frames of one read, so the peer cannot tell this apart.
    fn coalesce_window_updates(&mut self, first: &mut frame::WindowUpdate) {
        const LEN: usize = frame::HEADER_LEN + 4;
        let buf = self.inner.read_buffer_mut();
        while buf.len() >= LEN && buf[..4] == [0, 0, 4, Kind::WindowUpdate as u8] {
            let Ok(next) = frame::WindowUpdate::load(frame::Head::parse(buf), &buf[9..LEN]) else {
                break;
            };
            let total = if next.stream_id() == first.stream_id() {
                &mut *first
            } else if let Some(other) = &mut self.window_update {
                if next.stream_id() != other.stream_id() {
                    break;
                }
                other
            } else {
                self.window_update = Some(next);
                buf.advance(LEN);
                continue;
            };
            let sum = total.size_increment() + next.size_increment();
            if sum > crate::proto::MAX_WINDOW_SIZE {
                break;
            }
            *total = frame::WindowUpdate::new(total.stream_id(), sum);
            buf.advance(LEN);
        }
    }

    pub(crate) fn set_receive_buffer_idle_timeout(&mut self, timeout: Option<Duration>) {
        self.arena_timeout = timeout;
    }

    fn prepare_read_arena(&mut self) {
        if !self.bulk_read || !self.inner.read_buffer().is_empty() {
            return;
        }
        // Retention follows observed DATA size, never SETTINGS_MAX_FRAME_SIZE
        // (which can reach 16 MiB). The unchanged codec handles larger frames.
        const MAX_CAPACITY: usize = 64 * 1024;
        let needed = self.arena_needed;
        let capacity = (needed * 2).next_power_of_two().min(MAX_CAPACITY);
        let buffer = self.inner.read_buffer_mut();
        if self.oversized_read {
            *buffer = BytesMut::new();
            self.oversized_read = false;
        }
        if buffer.try_reclaim(needed) && buffer.capacity() <= MAX_CAPACITY {
            return;
        }
        if self.spare_read_buffer.try_reclaim(needed) {
            std::mem::swap(buffer, &mut self.spare_read_buffer);
        } else {
            self.spare_read_buffer = std::mem::replace(buffer, BytesMut::with_capacity(capacity));
        }
        if self.spare_read_buffer.capacity() > MAX_CAPACITY {
            self.spare_read_buffer = BytesMut::new();
        }
    }

    fn poll_arena_idle(&mut self, cx: &mut Context<'_>) {
        use std::future::Future;
        let Some(timer) = self.arena_idle.as_mut() else {
            return;
        };
        while timer.as_mut().poll(cx).is_ready() {
            if std::mem::take(&mut self.arena_used) {
                let timeout = self.arena_timeout.unwrap_or_default();
                timer.as_mut().reset(Instant::now() + timeout);
                continue;
            }
            self.arena_idle = None;
            self.bulk_read = false;
            self.spare_read_buffer = BytesMut::new();
            // Incomplete frames must survive an arbitrarily slow peer.
            if self.inner.read_buffer().is_empty() {
                *self.inner.read_buffer_mut() = BytesMut::new();
            }
            return;
        }
    }

    pub fn get_ref(&self) -> &T {
        self.inner.get_ref()
    }

    pub fn get_mut(&mut self) -> &mut T {
        self.inner.get_mut()
    }

    /// Returns the current max frame size setting
    #[inline]
    pub fn max_frame_size(&self) -> usize {
        self.inner.decoder().max_frame_length()
    }

    /// Updates the max frame size setting.
    ///
    /// Must be within 16,384 and 16,777,215.
    #[inline]
    pub fn set_max_frame_size(&mut self, val: usize) {
        assert!(DEFAULT_MAX_FRAME_SIZE as usize <= val && val <= MAX_MAX_FRAME_SIZE as usize);
        self.inner.decoder_mut().set_max_frame_length(val);
        // Update max CONTINUATION frames too, since its based on this
        self.decoder.set_max_frame_size(val);
    }

    /// Update the max header list size setting.
    #[inline]
    pub fn set_max_header_list_size(&mut self, val: usize) {
        self.decoder
            .set_max_header_list_size(val, self.max_frame_size());
    }

    /// Update the header table size setting.
    #[inline]
    pub fn set_header_table_size(&mut self, val: usize) {
        self.decoder.set_header_table_size(val);
    }
}

fn calc_max_continuation_frames(header_max: usize, frame_max: usize) -> usize {
    // At least this many frames needed to use max header list size
    let min_frames_for_list = (header_max / frame_max).max(1);
    // Some padding for imperfectly packed frames
    // 25% without floats
    let padding = min_frames_for_list >> 2;
    min_frames_for_list.saturating_add(padding).max(5)
}

impl FrameDecoder {
    fn new(max_frame_size: usize) -> Self {
        let max_header_list_size = DEFAULT_SETTINGS_MAX_HEADER_LIST_SIZE;
        FrameDecoder {
            hpack: hpack::Decoder::new(DEFAULT_SETTINGS_HEADER_TABLE_SIZE),
            max_header_list_size,
            max_continuation_frames: calc_max_continuation_frames(
                max_header_list_size,
                max_frame_size,
            ),
            partial: None,
        }
    }

    fn set_max_frame_size(&mut self, val: usize) {
        self.max_continuation_frames = calc_max_continuation_frames(self.max_header_list_size, val);
    }

    fn set_max_header_list_size(&mut self, val: usize, max_frame_size: usize) {
        self.max_header_list_size = val;
        // Update max CONTINUATION frames too, since its based on this
        self.max_continuation_frames = calc_max_continuation_frames(val, max_frame_size);
    }

    fn set_header_table_size(&mut self, val: usize) {
        self.hpack.queue_size_update(val);
    }

    fn decode(&mut self, bytes: BytesMut) -> Result<Option<Frame>, Error> {
        decode_frame(self, bytes)
    }
}

/// Decodes a frame.
///
/// This function is intentionally de-generified and outlined because it is very large.
fn decode_frame(decoder: &mut FrameDecoder, mut bytes: BytesMut) -> Result<Option<Frame>, Error> {
    let span = tracing::trace_span!("FramedRead::decode_frame", offset = bytes.len());
    let _e = span.enter();

    tracing::trace!("decoding frame from {}B", bytes.len());

    // Parse the head
    let head = frame::Head::parse(&bytes);

    if decoder.partial.is_some() && head.kind() != Kind::Continuation {
        proto_err!(conn: "expected CONTINUATION, got {:?}", head.kind());
        return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
    }

    let kind = head.kind();

    tracing::trace!(frame.kind = ?kind);

    macro_rules! header_block {
        ($frame:ident, $head:ident, $bytes:ident) => ({
            // Drop the frame header
            $bytes.advance(frame::HEADER_LEN);

            // Parse the header frame w/o parsing the payload
            let (mut frame, mut payload) = match frame::$frame::load($head, $bytes) {
                Ok(res) => res,
                Err(frame::Error::InvalidDependencyId) => {
                    proto_err!(stream: "invalid HEADERS dependency ID");
                    // A stream cannot depend on itself. An endpoint MUST
                    // treat this as a stream error (Section 5.4.2) of type
                    // `PROTOCOL_ERROR`.
                    return Err(Error::library_reset($head.stream_id(), Reason::PROTOCOL_ERROR));
                },
                Err(e) => {
                    proto_err!(conn: "failed to load frame; err={:?}", e);
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }
            };

            let is_end_headers = frame.is_end_headers();

            // Load the HPACK encoded headers
            match frame.load_hpack(&mut payload, decoder.max_header_list_size, &mut decoder.hpack) {
                Ok(_) => {},
                Err(frame::Error::Hpack(hpack::DecoderError::NeedMore(_))) if !is_end_headers => {},
                Err(frame::Error::MalformedMessage) => {
                    let id = $head.stream_id();
                    proto_err!(stream: "malformed header block; stream={:?}", id);
                    return Err(Error::library_reset(id, Reason::PROTOCOL_ERROR));
                },
                Err(frame::Error::HeaderListWayTooLarge) => {
                    proto_err!(conn: "decoded header list size over abuse limit");
                    return Err(Error::library_go_away_data(
                        Reason::ENHANCE_YOUR_CALM,
                        "header_list_way_too_large",
                    ));
                },
                Err(e) => {
                    proto_err!(conn: "failed HPACK decoding; err={:?}", e);
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }
            }

            if is_end_headers {
                frame.into()
            } else {
                tracing::trace!("loaded partial header block");
                // Defer returning the frame
                decoder.partial = Some(Partial {
                    frame: Continuable::$frame(frame),
                    buf: payload,
                    continuation_frames_count: 0,
                });

                return Ok(None);
            }
        });
    }

    let frame = match kind {
        Kind::Settings => {
            let res = frame::Settings::load(head, &bytes[frame::HEADER_LEN..]);

            res.map_err(|e| {
                proto_err!(conn: "failed to load SETTINGS frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::Ping => {
            let res = frame::Ping::load(head, &bytes[frame::HEADER_LEN..]);

            res.map_err(|e| {
                proto_err!(conn: "failed to load PING frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::WindowUpdate => {
            let res = frame::WindowUpdate::load(head, &bytes[frame::HEADER_LEN..]);

            res.map_err(|e| {
                proto_err!(conn: "failed to load WINDOW_UPDATE frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::Data => {
            bytes.advance(frame::HEADER_LEN);
            let res = frame::Data::load(head, bytes.freeze());

            // TODO: Should this always be connection level? Probably not...
            res.map_err(|e| {
                proto_err!(conn: "failed to load DATA frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::Headers => header_block!(Headers, head, bytes),
        Kind::Reset => {
            let res = frame::Reset::load(head, &bytes[frame::HEADER_LEN..]);
            res.map_err(|e| {
                proto_err!(conn: "failed to load RESET frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::GoAway => {
            let res = frame::GoAway::load(head, &bytes[frame::HEADER_LEN..]);
            res.map_err(|e| {
                proto_err!(conn: "failed to load GO_AWAY frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::PushPromise => header_block!(PushPromise, head, bytes),
        Kind::Priority => {
            if head.stream_id() == 0 {
                // Invalid stream identifier
                proto_err!(conn: "invalid stream ID 0");
                return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
            }

            match frame::Priority::load(head, &bytes[frame::HEADER_LEN..]) {
                Ok(frame) => frame.into(),
                Err(frame::Error::InvalidDependencyId) => {
                    // A stream cannot depend on itself. An endpoint MUST
                    // treat this as a stream error (Section 5.4.2) of type
                    // `PROTOCOL_ERROR`.
                    let id = head.stream_id();
                    proto_err!(stream: "PRIORITY invalid dependency ID; stream={:?}", id);
                    return Err(Error::library_reset(id, Reason::PROTOCOL_ERROR));
                }
                Err(e) => {
                    proto_err!(conn: "failed to load PRIORITY frame; err={:?};", e);
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }
            }
        }
        Kind::Continuation => {
            let is_end_headers = (head.flag() & 0x4) == 0x4;

            let mut partial = match decoder.partial.take() {
                Some(partial) => partial,
                None => {
                    proto_err!(conn: "received unexpected CONTINUATION frame");
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }
            };

            // The stream identifiers must match
            if partial.frame.stream_id() != head.stream_id() {
                proto_err!(conn: "CONTINUATION frame stream ID does not match previous frame stream ID");
                return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
            }

            // Check for CONTINUATION flood
            if is_end_headers {
                partial.continuation_frames_count = 0;
            } else {
                let cnt = partial.continuation_frames_count + 1;
                if cnt > decoder.max_continuation_frames {
                    tracing::debug!(
                        "too_many_continuations, max = {}",
                        decoder.max_continuation_frames
                    );
                    return Err(Error::library_go_away_data(
                        Reason::ENHANCE_YOUR_CALM,
                        "too_many_continuations",
                    ));
                } else {
                    partial.continuation_frames_count = cnt;
                }
            }

            // Extend the buf
            if partial.buf.is_empty() {
                partial.buf = bytes.split_off(frame::HEADER_LEN);
            } else {
                if partial.frame.is_over_size() {
                    // If there was left over bytes previously, they may be
                    // needed to continue decoding, even though we will
                    // be ignoring this frame. This is done to keep the HPACK
                    // decoder state up-to-date.
                    //
                    // Still, we need to be careful, because if a malicious
                    // attacker were to try to send a gigantic string, such
                    // that it fits over multiple header blocks, we could
                    // grow memory uncontrollably again, and that'd be a shame.
                    //
                    // Instead, we use a simple heuristic to determine if
                    // we should continue to ignore decoding, or to tell
                    // the attacker to go away.
                    if partial.buf.len() + bytes.len() > decoder.max_header_list_size {
                        proto_err!(conn: "CONTINUATION frame header block size over ignorable limit");
                        return Err(Error::library_go_away(Reason::COMPRESSION_ERROR));
                    }
                }
                partial.buf.extend_from_slice(&bytes[frame::HEADER_LEN..]);
            }

            match partial.frame.load_hpack(
                &mut partial.buf,
                decoder.max_header_list_size,
                &mut decoder.hpack,
            ) {
                Ok(_) => {}
                Err(frame::Error::Hpack(hpack::DecoderError::NeedMore(_))) if !is_end_headers => {}
                Err(frame::Error::MalformedMessage) => {
                    let id = head.stream_id();
                    proto_err!(stream: "malformed CONTINUATION frame; stream={:?}", id);
                    return Err(Error::library_reset(id, Reason::PROTOCOL_ERROR));
                }
                Err(frame::Error::HeaderListWayTooLarge) => {
                    proto_err!(conn: "decoded CONTINUATION header list size over abuse limit");
                    return Err(Error::library_go_away_data(
                        Reason::ENHANCE_YOUR_CALM,
                        "header_list_way_too_large",
                    ));
                }
                Err(e) => {
                    proto_err!(conn: "failed HPACK decoding; err={:?}", e);
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }
            }

            if is_end_headers {
                partial.frame.into()
            } else {
                decoder.partial = Some(partial);
                return Ok(None);
            }
        }
        Kind::Unknown => {
            // Unknown frames are ignored
            return Ok(None);
        }
    };

    Ok(Some(frame))
}

impl<T> Stream for FramedRead<T>
where
    T: AsyncRead + Unpin,
{
    type Item = Result<Frame, Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let span = tracing::trace_span!("FramedRead::poll_next");
        let _e = span.enter();
        if let Some(frame) = self.window_update.take() {
            return Poll::Ready(Some(Ok(frame.into())));
        }
        loop {
            tracing::trace!("poll");
            self.prepare_read_arena();
            let bytes = match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Ready(Some(Ok(bytes))) => bytes,
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(map_err(e)))),
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending => {
                    self.poll_arena_idle(cx);
                    return Poll::Pending;
                }
            };

            if let Some(timeout) = self.arena_timeout {
                if bytes.len() > 4096 && bytes[3] == Kind::Data as u8 {
                    self.bulk_read = true;
                    self.arena_needed = (bytes.len() + frame::HEADER_LEN)
                        .min(DEFAULT_MAX_FRAME_SIZE as usize + 2 * frame::HEADER_LEN);
                    self.oversized_read |= bytes.len() > 64 * 1024;
                    // A frame only marks the arena; the timer re-arms when
                    // it fires (freed 1-2 timeouts after the last bulk DATA).
                    if self.arena_idle.is_some() {
                        self.arena_used = true;
                    } else {
                        self.arena_used = false;
                        self.arena_idle = Some(Box::pin(tokio::time::sleep(timeout)));
                    }
                }
            }

            tracing::trace!(read.bytes = bytes.len());
            if let Some(frame) = self.decoder.decode(bytes)? {
                tracing::debug!(?frame, "received");
                if let Frame::WindowUpdate(mut first) = frame {
                    self.coalesce_window_updates(&mut first);
                    return Poll::Ready(Some(Ok(first.into())));
                }
                return Poll::Ready(Some(Ok(frame)));
            }
        }
    }
}

fn map_err(err: io::Error) -> Error {
    if let io::ErrorKind::InvalidData = err.kind() {
        if let Some(custom) = err.get_ref() {
            if custom.is::<LengthDelimitedCodecError>() {
                return Error::library_go_away(Reason::FRAME_SIZE_ERROR);
            }
        }
    }
    err.into()
}

// ===== impl Continuable =====

impl Continuable {
    fn stream_id(&self) -> frame::StreamId {
        match *self {
            Continuable::Headers(ref h) => h.stream_id(),
            Continuable::PushPromise(ref p) => p.stream_id(),
        }
    }

    fn is_over_size(&self) -> bool {
        match *self {
            Continuable::Headers(ref h) => h.is_over_size(),
            Continuable::PushPromise(ref p) => p.is_over_size(),
        }
    }

    fn load_hpack(
        &mut self,
        src: &mut BytesMut,
        max_header_list_size: usize,
        decoder: &mut hpack::Decoder,
    ) -> Result<(), frame::Error> {
        match *self {
            Continuable::Headers(ref mut h) => h.load_hpack(src, max_header_list_size, decoder),
            Continuable::PushPromise(ref mut p) => p.load_hpack(src, max_header_list_size, decoder),
        }
    }
}

impl<T> From<Continuable> for Frame<T> {
    fn from(cont: Continuable) -> Self {
        match cont {
            Continuable::Headers(mut headers) => {
                headers.set_end_headers();
                headers.into()
            }
            Continuable::PushPromise(mut push) => {
                push.set_end_headers();
                push.into()
            }
        }
    }
}

#[cfg(test)]
mod arena_tests {
    use super::*;
    use bytes::Bytes;
    use std::collections::VecDeque;
    use tokio::io::ReadBuf;

    #[derive(Default, Debug)]
    pub(super) struct Input {
        chunks: VecDeque<Bytes>,
        eof: bool,
    }
    impl AsyncRead for Input {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if let Some(front) = self.chunks.front_mut() {
                let count = front.len().min(out.remaining());
                out.put_slice(&front.split_to(count));
                if front.is_empty() {
                    self.chunks.pop_front();
                }
                Poll::Ready(Ok(()))
            } else if self.eof {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
    }
    pub(super) fn frame(kind: u8, flags: u8, id: u32, body: &[u8]) -> Bytes {
        let mut out = BytesMut::new();
        out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(&[kind, flags]);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(body);
        out.freeze()
    }
    pub(super) fn reader(input: Bytes) -> FramedRead<Input> {
        let mut reader = FramedRead::new(
            tokio_util::codec::length_delimited::Builder::new()
                .big_endian()
                .length_field_length(3)
                .length_adjustment(9)
                .num_skip(0)
                .new_read(Input {
                    chunks: VecDeque::from([input]),
                    eof: false,
                }),
        );
        reader.set_receive_buffer_idle_timeout(Some(Duration::from_secs(1)));
        reader.set_max_frame_size(DEFAULT_MAX_FRAME_SIZE as usize);
        reader
    }
    pub(super) async fn next(reader: &mut FramedRead<Input>) -> Result<Frame, Error> {
        std::future::poll_fn(|cx| Pin::new(&mut *reader).poll_next(cx))
            .await
            .unwrap()
    }
    pub(super) async fn pending(reader: &mut FramedRead<Input>) {
        assert!(
            std::future::poll_fn(|cx| Poll::Ready(
                Pin::new(&mut *reader).poll_next(cx).is_pending()
            ))
            .await
        );
    }

    #[test]
    fn default_bulk_decoder_needs_no_tokio_time_driver() {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let mut reader = reader(frame(0, 0, 1, &[0x37; 16384]));
                reader.set_receive_buffer_idle_timeout(None);
                assert!(matches!(next(&mut reader).await.unwrap(), Frame::Data(_)));
                pending(&mut reader).await;
                assert!(reader.arena_idle.is_none());
                assert!(!reader.bulk_read);
            });
    }

    #[tokio::test(start_paused = true)]
    async fn larger_negotiated_frames_do_not_expand_the_retained_arena_cache() {
        let mut reader = reader(frame(0, 0, 1, &[0x37; 96 * 1024]));
        reader.set_max_frame_size(128 * 1024);
        let retained = match next(&mut reader).await.unwrap() {
            Frame::Data(data) => data.into_payload(),
            _ => unreachable!(),
        };
        pending(&mut reader).await;
        assert!(reader.inner.read_buffer().capacity() <= 64 * 1024);
        assert!(reader.spare_read_buffer.capacity() <= 64 * 1024);
        tokio::time::advance(Duration::from_millis(1100)).await;
        pending(&mut reader).await;
        assert_eq!(reader.inner.read_buffer().capacity(), 0);
        assert_eq!(reader.spare_read_buffer.capacity(), 0);
        assert_eq!(retained.len(), 96 * 1024);
        assert!(retained.iter().all(|byte| *byte == 0x37));
    }

    #[tokio::test(start_paused = true)]
    async fn retained_padded_data_survives_arena_reuse_idle_release_and_control_frames() {
        let mut wire = BytesMut::new();
        let mut padded = vec![0x37; 16384];
        padded[0] = 2;
        padded[16382..].fill(0);
        wire.extend_from_slice(&frame(0, 8, 1, &padded));
        wire.extend_from_slice(&frame(255, 0, 0, b"unknown"));
        wire.extend_from_slice(&frame(6, 0, 0, &[0; 8]));
        for value in 1..16u8 {
            wire.extend_from_slice(&frame(0, 0, 3, &[value; 16384]));
        }
        let mut reader = reader(wire.freeze());
        let retained = match next(&mut reader).await.unwrap() {
            Frame::Data(data) => data.into_payload(),
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(retained.len(), 16381);
        assert!(matches!(next(&mut reader).await.unwrap(), Frame::Ping(_)));
        for value in 1..16u8 {
            let data = match next(&mut reader).await.unwrap() {
                Frame::Data(data) => data.into_payload(),
                other => panic!("unexpected {other:?}"),
            };
            assert_eq!(&data[..], &[value; 16384]);
        }
        pending(&mut reader).await;
        assert!(reader.inner.read_buffer().capacity() <= 64 * 1024);
        assert!(reader.spare_read_buffer.capacity() <= 64 * 1024);
        // Used since the timer was armed: kept one more timeout, then freed.
        tokio::time::advance(Duration::from_millis(1100)).await;
        pending(&mut reader).await;
        assert!(reader.arena_idle.is_some());
        tokio::time::advance(Duration::from_millis(1000)).await;
        pending(&mut reader).await;
        assert_eq!(reader.inner.read_buffer().capacity(), 0);
        assert_eq!(reader.spare_read_buffer.capacity(), 0);
        assert!(retained.iter().all(|byte| *byte == 0x37));
    }

    #[tokio::test(start_paused = true)]
    async fn idle_release_preserves_partial_headers_and_unchanged_length_and_eof_errors() {
        let first = frame(0, 0, 1, &[0x37; 16384]);
        let second = frame(0, 1, 1, &[0x42; 16384]);
        let mut wire = BytesMut::from(first.as_ref());
        wire.extend_from_slice(&second[..2]);
        let mut reader = reader(wire.freeze());
        assert!(matches!(next(&mut reader).await.unwrap(), Frame::Data(_)));
        pending(&mut reader).await;
        tokio::time::advance(Duration::from_millis(1100)).await;
        pending(&mut reader).await;
        assert_eq!(&reader.inner.read_buffer()[..], &second[..2]);
        reader.get_mut().chunks.push_back(second.slice(2..));
        let data = match next(&mut reader).await.unwrap() {
            Frame::Data(data) => data,
            _ => unreachable!(),
        };
        assert!(data.is_end_stream());
        assert_eq!(&data.payload()[..], &[0x42; 16384]);
        reader
            .get_mut()
            .chunks
            .push_back(frame(0, 0, 1, &[1; 16385]));
        assert!(matches!(
            next(&mut reader).await,
            Err(Error::GoAway(_, Reason::FRAME_SIZE_ERROR, _))
        ));

        let mut truncated = reader_for_eof();
        assert!(matches!(
            next(&mut truncated).await,
            Err(Error::Io(io::ErrorKind::Other, _)) | Err(Error::Io(io::ErrorKind::InvalidData, _))
        ));
    }
    fn reader_for_eof() -> FramedRead<Input> {
        let mut reader = reader(Bytes::from_static(&[0, 0]));
        reader.get_mut().eof = true;
        reader
    }
}

#[cfg(test)]
mod window_update_tests {
    use super::arena_tests::{frame, next, pending, reader};
    use super::*;

    fn update(id: u32, increment: u32) -> bytes::Bytes {
        frame(Kind::WindowUpdate as u8, 0, id, &increment.to_be_bytes())
    }
    async fn expect(reader: &mut FramedRead<super::arena_tests::Input>, id: u32, increment: u32) {
        match next(reader).await.unwrap() {
            Frame::WindowUpdate(frame) => {
                assert_eq!(u32::from(frame.stream_id()), id);
                assert_eq!(frame.size_increment(), increment);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn buffered_window_updates_of_two_streams_coalesce_until_another_frame() {
        let mut wire = BytesMut::new();
        for _ in 0..3 {
            wire.extend_from_slice(&update(1, 4096));
            wire.extend_from_slice(&update(0, 8192));
        }
        // A third stream ends the run; so do a PING and a zero increment.
        wire.extend_from_slice(&update(3, 1));
        wire.extend_from_slice(&update(1, 5));
        wire.extend_from_slice(&frame(Kind::Ping as u8, 0, 0, &[0; 8]));
        wire.extend_from_slice(&update(1, 7));
        wire.extend_from_slice(&update(1, 0));
        let mut reader = reader(wire.freeze());
        expect(&mut reader, 1, 3 * 4096).await;
        expect(&mut reader, 0, 3 * 8192).await;
        expect(&mut reader, 3, 1).await;
        expect(&mut reader, 1, 5).await;
        assert!(matches!(next(&mut reader).await.unwrap(), Frame::Ping(_)));
        expect(&mut reader, 1, 7).await;
        assert!(matches!(
            next(&mut reader).await,
            Err(Error::GoAway(_, Reason::PROTOCOL_ERROR, _))
        ));
    }

    #[tokio::test]
    async fn a_sum_above_the_largest_window_is_not_coalesced() {
        let mut wire = BytesMut::new();
        wire.extend_from_slice(&update(1, 0x7fff_fff0));
        wire.extend_from_slice(&update(1, 0x10));
        wire.extend_from_slice(&update(1, 0x0f));
        let mut reader = reader(wire.freeze());
        expect(&mut reader, 1, 0x7fff_fff0).await;
        expect(&mut reader, 1, 0x1f).await;
        pending(&mut reader).await;
    }
}

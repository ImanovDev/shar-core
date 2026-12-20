//! An asynchronous, HTTP/2 server and client implementation.
//!
//! This library implements the [HTTP/2] specification. The implementation is
//! asynchronous, using [futures] as the basis for the API. The implementation
//! is also decoupled from TCP or TLS details. The user must handle ALPN and
//! HTTP/1.1 upgrades themselves.
//!
//! # Getting started
//!
//! Add the following to your `Cargo.toml` file:
//!
//! ```toml
//! [dependencies]
//! h2 = "0.4"
//! ```
//!
//! # Layout
//!
//! The crate is split into [`client`] and [`server`] modules. Types that are
//! common to both clients and servers are located at the root of the crate.
//!
//! See module level documentation for more details on how to use `h2`.
//!
//! # Handshake
//!
//! Both the client and the server require a connection to already be in a state
//! ready to start the HTTP/2 handshake. This library does not provide
//! facilities to do this.
//!
//! There are three ways to reach an appropriate state to start the HTTP/2
//! handshake.
//!
//! * Opening an HTTP/1.1 connection and performing an [upgrade].
//! * Opening a connection with TLS and use ALPN to negotiate the protocol.
//! * Open a connection with prior knowledge, i.e. both the client and the
//!   server assume that the connection is immediately ready to start the
//!   HTTP/2 handshake once opened.
//!
//! Once the connection is ready to start the HTTP/2 handshake, it can be
//! passed to [`server::handshake`] or [`client::handshake`]. At this point, the
//! library will start the handshake process, which consists of:
//!
//! * The client sends the connection preface (a predefined sequence of 24
//!   octets).
//! * Both the client and the server sending a SETTINGS frame.
//!
//! See the [Starting HTTP/2] in the specification for more details.
//!
//! # Flow control
//!
//! [Flow control] is a fundamental feature of HTTP/2. The `h2` library
//! exposes flow control to the user.
//!
//! An HTTP/2 client or server may not send unlimited data to the peer. When a
//! stream is initiated, both the client and the server are provided with an
//! initial window size for that stream.  A window size is the number of bytes
//! the endpoint can send to the peer. At any point in time, the peer may
//! increase this window size by sending a `WINDOW_UPDATE` frame. Once a client
//! or server has sent data filling the window for a stream, no further data may
//! be sent on that stream until the peer increases the window.
//!
//! There is also a **connection level** window governing data sent across all
//! streams.
//!
//! Managing flow control for inbound data is done through [`FlowControl`].
//! Managing flow control for outbound data is done through [`SendStream`]. See
//! the struct level documentation for those two types for more details.
//!
//! [HTTP/2]: https://http2.github.io/
//! [futures]: https://docs.rs/futures/
//! [`client`]: client/index.html
//! [`server`]: server/index.html
//! [Flow control]: http://httpwg.org/specs/rfc7540.html#FlowControl
//! [`FlowControl`]: struct.FlowControl.html
//! [`SendStream`]: struct.SendStream.html
//! [Starting HTTP/2]: http://httpwg.org/specs/rfc7540.html#starting
//! [upgrade]: https://developer.mozilla.org/en-US/docs/Web/HTTP/Protocol_upgrade_mechanism
//! [`server::handshake`]: server/fn.handshake.html
//! [`client::handshake`]: client/fn.handshake.html

#![deny(
    missing_debug_implementations,
    missing_docs,
    clippy::missing_safety_doc,
    clippy::undocumented_unsafe_blocks
)]
#![allow(clippy::type_complexity, clippy::manual_range_contains)]
// uncomment me to run benchmarks
//#![cfg_attr(test, feature(test))]
#![cfg_attr(test, deny(warnings))]

macro_rules! proto_err {
    (conn: $($msg:tt)+) => {
        tracing::debug!("connection error PROTOCOL_ERROR -- {};", format_args!($($msg)+))
    };
    (stream: $($msg:tt)+) => {
        tracing::debug!("stream error PROTOCOL_ERROR -- {};", format_args!($($msg)+))
    };
}

macro_rules! ready {
    ($e:expr) => {
        match $e {
            ::std::task::Poll::Ready(r) => r,
            ::std::task::Poll::Pending => return ::std::task::Poll::Pending,
        }
    };
}

#[cfg_attr(feature = "unstable", allow(missing_docs))]
mod codec;
mod error;
mod hpack;

#[cfg(not(feature = "unstable"))]
mod proto;

#[cfg(feature = "unstable")]
#[allow(missing_docs)]
pub mod proto;

#[cfg(not(feature = "unstable"))]
mod frame;

#[cfg(feature = "unstable")]
#[allow(missing_docs)]
pub mod frame;

pub mod client;
pub mod ext;
pub mod server;
mod share;

#[cfg(test)]
mod autotune_tests;

#[cfg(fuzzing)]
#[cfg_attr(feature = "unstable", allow(missing_docs))]
pub mod fuzz_bridge;

pub use crate::error::{Error, Reason};

/// XRAY PATCH: when a receiver hands credit back with a WINDOW_UPDATE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refresh {
    /// Upstream: once half of what the window has left is unclaimed.
    Half,
    /// Go's x/net (`inflow.add`): once 4 KiB, or the rest of the window, are.
    Eager,
    Batched,
    /// XRAY PATCH (section 23): Chromium's `IncreaseRecvWindowSize`, as a
    /// read releases credit: once more than half of the full window (its
    /// target) is unclaimed, or 5 s after the last WINDOW_UPDATE.
    Chrome,
    /// XRAY PATCH (section 23): Firefox's `UpdateLocalStreamWindow` and
    /// `UpdateLocalSessionWindow`, as a read releases credit: once 4 MiB
    /// are unclaimed, or the window the peer has left is at most 96 KiB.
    /// Firefox weighs it as DATA comes, counting what its reader took,
    /// the frame that came included when the reader keeps up; here a
    /// read of that frame does, which sends the same credit, and a reader
    /// that stalls gets none for data it has not read (Firefox's
    /// connection credit counts it).
    Firefox,
}

/// XRAY PATCH (section 23): whose rules [`BrowserReceive`] follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserCredit {
    /// Chromium's (Chrome, Edge).
    Chrome,
    /// Firefox's.
    Firefox,
}

/// XRAY PATCH (section 23): how a client receives as a browser: when it
/// hands credit back, what each new stream's window grows by after its
/// HEADERS and whether SETTINGS says MAX_HEADER_LIST_SIZE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrowserReceive {
    /// When credit goes back.
    pub credit: BrowserCredit,
    /// A WINDOW_UPDATE of this much follows each new stream's HEADERS, as
    /// Firefox raises a pulled stream from the window SETTINGS gives every
    /// stream (`AdjustInitialWindow`). 0 for none.
    pub stream_boost: u32,
    /// The MAX_HEADER_LIST_SIZE SETTINGS says (Chrome's), or none
    /// (Firefox's). Only said: the builder's `max_header_list_size` is
    /// what is enforced.
    pub header_list: Option<u32>,
}

/// XRAY PATCH (section 24): receive windows that grow per stream as the
/// stream earns it, from a [`GrowthBudget`], up to `max_window`.
#[derive(Clone, Debug)]
pub struct ReceiveAutotune {
    max_window: u32,
    budget: GrowthBudget,
    ping_payload: [u8; 8],
    ping_gate: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl ReceiveAutotune {
    /// Streams grow up to `max_window` bytes, their growth above the
    /// initial window taken from `budget`.
    pub fn new(max_window: u32, budget: GrowthBudget) -> Self {
        assert!(max_window <= proto::MAX_WINDOW_SIZE);
        ReceiveAutotune {
            max_window,
            budget,
            ping_payload: proto::GRPC_BDP_PING,
            ping_gate: None,
        }
    }

    /// The RTT PING carries `payload` instead of grpc-go's BDP payload.
    pub fn rtt_ping_payload(mut self, payload: [u8; 8]) -> Self {
        self.ping_payload = payload;
        self
    }

    /// No RTT PING goes out until `gate` is true.
    pub fn rtt_ping_after(mut self, gate: std::sync::Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.ping_gate = Some(gate);
        self
    }

    pub(crate) fn max_window(&self) -> u32 {
        self.max_window
    }

    pub(crate) fn budget(&self) -> &GrowthBudget {
        &self.budget
    }

    pub(crate) fn ping_payload(&self) -> [u8; 8] {
        self.ping_payload
    }

    pub(crate) fn ping_gate(&self) -> Option<std::sync::Arc<std::sync::atomic::AtomicBool>> {
        self.ping_gate.clone()
    }
}

/// XRAY PATCH (section 24): bytes of receive window growth, shared by the
/// connections given clones of it.
#[derive(Clone, Debug)]
pub struct GrowthBudget(std::sync::Arc<GrowthPool>);

#[derive(Debug)]
struct GrowthPool {
    size: usize,
    free: std::sync::atomic::AtomicUsize,
}

impl GrowthBudget {
    /// A budget of `bytes`.
    pub fn new(bytes: usize) -> Self {
        GrowthBudget(std::sync::Arc::new(GrowthPool {
            size: bytes,
            free: std::sync::atomic::AtomicUsize::new(bytes),
        }))
    }

    /// Bytes not lent to any stream.
    pub fn available(&self) -> usize {
        self.0.free.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn size(&self) -> usize {
        self.0.size
    }

    pub(crate) fn take(&self, want: usize) -> usize {
        use std::sync::atomic::Ordering::Relaxed;
        let mut free = self.0.free.load(Relaxed);
        loop {
            let got = free.min(want);
            match self
                .0
                .free
                .compare_exchange_weak(free, free - got, Relaxed, Relaxed)
            {
                Ok(_) => return got,
                Err(actual) => free = actual,
            }
        }
    }

    pub(crate) fn put(&self, bytes: usize) {
        self.0
            .free
            .fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
    }
}

std::thread_local! {
    static WINDOW_UPDATES: std::cell::Cell<Refresh> = const { std::cell::Cell::new(Refresh::Half) };
    static BROWSER: std::cell::Cell<Option<BrowserReceive>> = const { std::cell::Cell::new(None) };
    static CONN_ON_RECEIVE: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static AUTOTUNE: std::cell::RefCell<Option<ReceiveAutotune>> = const { std::cell::RefCell::new(None) };
}

/// XRAY PATCH (section 24): runs `f` with every `client::Builder` and
/// `server::Builder` it creates on this thread defaulting to
/// [`server::Builder::receive_autotune`] `autotune`. For stacks such as
/// hyper that build h2 themselves.
pub fn with_receive_autotune<R>(autotune: ReceiveAutotune, f: impl FnOnce() -> R) -> R {
    struct Reset(Option<ReceiveAutotune>);
    impl Drop for Reset {
        fn drop(&mut self) {
            AUTOTUNE.with(|a| *a.borrow_mut() = self.0.take());
        }
    }
    let _reset = Reset(AUTOTUNE.with(|a| a.borrow_mut().replace(autotune)));
    f()
}

pub(crate) fn receive_autotune_default() -> Option<ReceiveAutotune> {
    AUTOTUNE.with(|a| a.borrow().clone())
}

fn with_window_updates<R>(refresh: Refresh, f: impl FnOnce() -> R) -> R {
    struct Reset(Refresh);
    impl Drop for Reset {
        fn drop(&mut self) {
            WINDOW_UPDATES.with(|w| w.set(self.0));
        }
    }
    let _reset = Reset(WINDOW_UPDATES.with(|w| w.replace(refresh)));
    f()
}

/// XRAY PATCH: runs `f` with every `client::Builder` and `server::Builder`
/// it creates on this thread defaulting to
/// [`server::Builder::eager_window_updates`]. For stacks such as hyper that
/// build h2 themselves and do not expose that option.
pub fn with_eager_window_updates<R>(f: impl FnOnce() -> R) -> R {
    with_window_updates(Refresh::Eager, f)
}

/// XRAY PATCH (section 23): runs `f` with every `client::Builder` it
/// creates on this thread receiving as `browser` does. For stacks such as
/// hyper that build h2 themselves.
pub fn with_browser_receive<R>(browser: BrowserReceive, f: impl FnOnce() -> R) -> R {
    struct Reset(Option<BrowserReceive>);
    impl Drop for Reset {
        fn drop(&mut self) {
            BROWSER.with(|b| b.set(self.0));
        }
    }
    let _reset = Reset(BROWSER.with(|b| b.replace(Some(browser))));
    let refresh = match browser.credit {
        BrowserCredit::Chrome => Refresh::Chrome,
        BrowserCredit::Firefox => Refresh::Firefox,
    };
    with_window_updates(refresh, f)
}

/// XRAY PATCH (section 14): runs `f` with every `client::Builder` it
/// creates on this thread defaulting to
/// [`client::Builder::connection_window_on_receive_up_to`] `limit`. For
/// stacks such as hyper that build h2 themselves.
pub fn with_connection_window_on_receive_up_to<R>(limit: u32, f: impl FnOnce() -> R) -> R {
    struct Reset(u32);
    impl Drop for Reset {
        fn drop(&mut self) {
            CONN_ON_RECEIVE.with(|c| c.set(self.0));
        }
    }
    let _reset = Reset(CONN_ON_RECEIVE.with(|c| c.replace(limit)));
    f()
}

pub(crate) fn connection_window_on_receive_default() -> u64 {
    CONN_ON_RECEIVE.with(|c| c.get()) as u64
}

pub(crate) fn window_updates_default() -> Refresh {
    WINDOW_UPDATES.with(|w| w.get())
}

pub(crate) fn browser_default() -> Option<BrowserReceive> {
    BROWSER.with(|b| b.get())
}

/// XRAY PATCH: the header block a server writes for the first response on
/// a connection, `:status` then `fields` in their order, its encoder's table
/// at the peer's SETTINGS_HEADER_TABLE_SIZE when the peer set one.
pub fn first_response_block(
    status: http::StatusCode,
    fields: http::HeaderMap,
    peer_table_size: Option<usize>,
) -> bytes::Bytes {
    let mut encoder = hpack::Encoder::default();
    if let Some(size) = peer_table_size {
        encoder.update_max_size(size);
    }
    let pseudo = frame::Pseudo::response(status);
    frame::Headers::new(frame::StreamId::from(1), pseudo, fields)
        .header_block(&mut encoder)
        .freeze()
}
pub use crate::share::{FlowControl, Ping, PingPong, Pong, RecvStream, SendStream, StreamId};

#[cfg(feature = "unstable")]
pub use codec::{Codec, SendError, UserError};

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Creates a future from a function that returns `Poll`.
fn poll_fn<T, F: FnMut(&mut Context<'_>) -> T>(f: F) -> PollFn<F> {
    PollFn(f)
}

/// The future created by `poll_fn`.
struct PollFn<F>(F);

impl<F> Unpin for PollFn<F> {}

impl<T, F: FnMut(&mut Context<'_>) -> Poll<T>> Future for PollFn<F> {
    type Output = T;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        (self.0)(cx)
    }
}

use crate::codec::Codec;
use crate::frame::Ping;
use crate::proto::{self, PingPayload};

use atomic_waker::AtomicWaker;
use bytes::Buf;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::AsyncWrite;
use tokio::time::Instant;

const RTT_PROBE_INTERVAL: Duration = Duration::from_secs(1);

/// Acknowledges ping requests from the remote.
pub(crate) struct PingPong {
    pending_ping: Option<PendingPing>,
    pending_pong: Option<PingPayload>,
    user_pings: Option<UserPingsRx>,
    pub(crate) incoming_observer: Option<Box<dyn Fn(usize, bool) + Send>>,
    #[cfg(feature = "unstable")]
    pub(crate) go_away_observer: Option<Box<dyn Fn(crate::frame::Reason, &bytes::Bytes) + Send>>,
    rtt_probe: Option<RttProbe>,
    frame_received: bool,
}

#[derive(Debug)]
struct RttProbe {
    payload: PingPayload,
    gate: Option<Arc<AtomicBool>>,
    sent: Option<Instant>,
    last: Option<Instant>,
    data: bool,
    drain: Drain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Drain {
    Off,
    Emptying,
    Empty,
    Measuring,
}

#[derive(Debug)]
pub(crate) struct UserPings(Arc<UserPingsInner>);

#[derive(Debug)]
struct UserPingsRx(Arc<UserPingsInner>);

#[derive(Debug)]
struct UserPingsInner {
    state: AtomicUsize,
    payload: Mutex<PingPayload>,
    origin: Instant,
    last_frame: AtomicU64,
    /// Task to wake up the main `Connection`.
    ping_task: AtomicWaker,
    /// Task to wake up `share::PingPong::poll_pong`.
    pong_task: AtomicWaker,
}

#[derive(Debug)]
struct PendingPing {
    payload: PingPayload,
    sent: bool,
}

/// Status returned from `PingPong::recv_ping`.
#[derive(Debug)]
pub(crate) enum ReceivedPing {
    MustAck,
    Unknown,
    Shutdown,
    Rtt(Duration),
    RttProbed(Duration),
}

/// No user ping pending.
const USER_STATE_EMPTY: usize = 0;
/// User has called `send_ping`, but PING hasn't been written yet.
const USER_STATE_PENDING_PING: usize = 1;
/// User PING has been written, waiting for PONG.
const USER_STATE_PENDING_PONG: usize = 2;
/// We've received user PONG, waiting for user to `poll_pong`.
const USER_STATE_RECEIVED_PONG: usize = 3;
/// The connection is closed.
const USER_STATE_CLOSED: usize = 4;

impl std::fmt::Debug for PingPong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PingPong")
            .field("pending_ping", &self.pending_ping)
            .field("pending_pong", &self.pending_pong)
            .field("user_pings", &self.user_pings)
            .field("rtt_probe", &self.rtt_probe)
            .finish()
    }
}

// ===== impl PingPong =====

impl PingPong {
    pub(crate) fn new() -> Self {
        PingPong {
            pending_ping: None,
            pending_pong: None,
            user_pings: None,
            incoming_observer: None,
            #[cfg(feature = "unstable")]
            go_away_observer: None,
            rtt_probe: None,
            frame_received: false,
        }
    }

    pub(crate) fn enable_rtt_probe(&mut self, payload: PingPayload, gate: Option<Arc<AtomicBool>>) {
        self.rtt_probe = Some(RttProbe {
            payload,
            gate,
            sent: None,
            last: None,
            data: false,
            drain: Drain::Off,
        });
    }

    pub(crate) fn data_moved(&mut self) {
        if let Some(probe) = &mut self.rtt_probe {
            probe.data = true;
        }
    }

    pub(crate) fn frame_received(&mut self) {
        self.frame_received = true;
    }

    pub(crate) fn stamp_received(&mut self) {
        if !std::mem::take(&mut self.frame_received) {
            return;
        }
        if let Some(users) = &self.user_pings {
            let nanos = Instant::now()
                .saturating_duration_since(users.0.origin)
                .as_nanos();
            users
                .0
                .last_frame
                .store(nanos.min(u64::MAX as u128) as u64, Ordering::Relaxed);
        }
    }

    pub(crate) fn send_rtt_probe<T, B>(
        &mut self,
        cx: &mut Context,
        dst: &mut Codec<T, B>,
        drain_due: bool,
    ) -> Poll<io::Result<bool>>
    where
        T: AsyncWrite + Unpin,
        B: Buf,
    {
        let Some(probe) = &mut self.rtt_probe else {
            return Poll::Ready(Ok(false));
        };
        if probe.sent.is_some() {
            return Poll::Ready(Ok(false));
        }
        let now = Instant::now();
        if probe.drain != Drain::Empty {
            if !probe.data {
                return Poll::Ready(Ok(false));
            }
            if let Some(gate) = &probe.gate {
                if !gate.load(Ordering::Relaxed) {
                    return Poll::Ready(Ok(false));
                }
            }
            if let Some(last) = probe.last {
                if now.saturating_duration_since(last) < RTT_PROBE_INTERVAL {
                    return Poll::Ready(Ok(false));
                }
            }
        }
        if !dst.poll_ready(cx)?.is_ready() {
            return Poll::Pending;
        }
        dst.buffer(Ping::new(probe.payload).into())
            .expect("invalid ping frame");
        probe.sent = Some(now);
        probe.last = Some(now);
        let drain = match probe.drain {
            Drain::Empty => Drain::Measuring,
            _ if drain_due => Drain::Emptying,
            _ => Drain::Off,
        };
        probe.drain = drain;
        Poll::Ready(Ok(drain == Drain::Emptying))
    }

    /// Can only be called once. If called a second time, returns `None`.
    pub(crate) fn take_user_pings(&mut self) -> Option<UserPings> {
        if self.user_pings.is_some() {
            return None;
        }

        let user_pings = Arc::new(UserPingsInner {
            state: AtomicUsize::new(USER_STATE_EMPTY),
            payload: Mutex::new(Ping::USER),
            origin: Instant::now(),
            last_frame: AtomicU64::new(0),
            ping_task: AtomicWaker::new(),
            pong_task: AtomicWaker::new(),
        });
        self.user_pings = Some(UserPingsRx(user_pings.clone()));
        Some(UserPings(user_pings))
    }

    pub(crate) fn ping_shutdown(&mut self) {
        assert!(self.pending_ping.is_none());

        self.pending_ping = Some(PendingPing {
            payload: Ping::SHUTDOWN,
            sent: false,
        });
    }

    /// Process a ping
    pub(crate) fn recv_ping(&mut self, ping: Ping) -> ReceivedPing {
        // The caller should always check that `send_pongs` returns ready before
        // calling `recv_ping`.
        assert!(self.pending_pong.is_none());

        if ping.is_ack() {
            if let Some(pending) = self.pending_ping.take() {
                if &pending.payload == ping.payload() {
                    assert_eq!(
                        &pending.payload,
                        &Ping::SHUTDOWN,
                        "pending_ping should be for shutdown",
                    );
                    tracing::trace!("recv PING SHUTDOWN ack");
                    return ReceivedPing::Shutdown;
                }

                // if not the payload we expected, put it back.
                self.pending_ping = Some(pending);
            }

            if let Some(probe) = &mut self.rtt_probe {
                if ping.payload() == &probe.payload {
                    if let Some(sent) = probe.sent.take() {
                        probe.data = false;
                        let rtt = Instant::now().saturating_duration_since(sent);
                        return match probe.drain {
                            Drain::Emptying => {
                                probe.drain = Drain::Empty;
                                ReceivedPing::Rtt(rtt)
                            }
                            Drain::Measuring => {
                                probe.drain = Drain::Off;
                                ReceivedPing::RttProbed(rtt)
                            }
                            Drain::Off | Drain::Empty => ReceivedPing::Rtt(rtt),
                        };
                    }
                }
            }

            if let Some(ref users) = self.user_pings {
                if users.receive_pong(ping.payload()) {
                    tracing::trace!("recv PING USER ack");
                    return ReceivedPing::Unknown;
                }
            }

            // else we were acked a ping we didn't send?
            // The spec doesn't require us to do anything about this,
            // so for resiliency, just ignore it for now.
            tracing::warn!("recv PING ack that we never sent: {:?}", ping);
            ReceivedPing::Unknown
        } else {
            // Save the ping's payload to be sent as an acknowledgement.
            self.pending_pong = Some(ping.into_payload());
            ReceivedPing::MustAck
        }
    }

    /// Send any pending pongs.
    pub(crate) fn send_pending_pong<T, B>(
        &mut self,
        cx: &mut Context,
        dst: &mut Codec<T, B>,
    ) -> Poll<io::Result<()>>
    where
        T: AsyncWrite + Unpin,
        B: Buf,
    {
        if let Some(pong) = self.pending_pong.take() {
            if !dst.poll_ready(cx)?.is_ready() {
                self.pending_pong = Some(pong);
                return Poll::Pending;
            }

            dst.buffer(Ping::pong(pong).into())
                .expect("invalid pong frame");
        }

        Poll::Ready(Ok(()))
    }

    /// Send any pending pings.
    pub(crate) fn send_pending_ping<T, B>(
        &mut self,
        cx: &mut Context,
        dst: &mut Codec<T, B>,
    ) -> Poll<io::Result<()>>
    where
        T: AsyncWrite + Unpin,
        B: Buf,
    {
        if let Some(ref mut ping) = self.pending_ping {
            if !ping.sent {
                if !dst.poll_ready(cx)?.is_ready() {
                    return Poll::Pending;
                }

                dst.buffer(Ping::new(ping.payload).into())
                    .expect("invalid ping frame");
                ping.sent = true;
            }
        } else if let Some(ref users) = self.user_pings {
            // Register first so cancel/send races cannot lose the connection wakeup.
            users.0.ping_task.register(cx.waker());
            // DATA polling stays on the upstream atomic fast path. Serialize
            // payload/state only when an actual user probe is being sent.
            if users.0.state.load(Ordering::Acquire) == USER_STATE_PENDING_PING {
                let payload = users.0.payload.lock().unwrap();
                if users.0.state.load(Ordering::Acquire) == USER_STATE_PENDING_PING {
                    if !dst.poll_ready(cx)?.is_ready() {
                        return Poll::Pending;
                    }
                    dst.buffer(Ping::new(*payload).into())
                        .expect("invalid ping frame");
                    users
                        .0
                        .state
                        .store(USER_STATE_PENDING_PONG, Ordering::Release);
                }
            }
        }

        Poll::Ready(Ok(()))
    }
}

impl ReceivedPing {
    pub(crate) fn is_shutdown(&self) -> bool {
        matches!(*self, Self::Shutdown)
    }
}

// ===== impl UserPings =====

impl UserPings {
    pub(crate) fn send_ping(&self, payload: PingPayload) -> Result<(), Option<proto::Error>> {
        let mut value = self.0.payload.lock().unwrap();
        match self.0.state.load(Ordering::Acquire) {
            USER_STATE_EMPTY => {
                *value = payload;
                self.0
                    .state
                    .store(USER_STATE_PENDING_PING, Ordering::Release);
                drop(value);
                self.0.ping_task.wake();
                Ok(())
            }
            USER_STATE_CLOSED => Err(Some(broken_pipe().into())),
            _ => Err(None),
        }
    }
    pub(crate) fn last_frame_received(&self) -> Instant {
        self.0.origin + Duration::from_nanos(self.0.last_frame.load(Ordering::Relaxed))
    }

    pub(crate) fn cancel_ping(&self) {
        let _value = self.0.payload.lock().unwrap();
        if self.0.state.load(Ordering::Acquire) != USER_STATE_CLOSED {
            self.0.state.store(USER_STATE_EMPTY, Ordering::Release);
        }
    }
    pub(crate) fn poll_pong(&self, cx: &mut Context) -> Poll<Result<(), proto::Error>> {
        self.0.pong_task.register(cx.waker());
        match self.0.state.load(Ordering::Acquire) {
            USER_STATE_RECEIVED_PONG => {
                let _value = self.0.payload.lock().unwrap();
                if self.0.state.load(Ordering::Acquire) == USER_STATE_RECEIVED_PONG {
                    self.0.state.store(USER_STATE_EMPTY, Ordering::Release);
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            }
            USER_STATE_CLOSED => Poll::Ready(Err(broken_pipe().into())),
            _ => Poll::Pending,
        }
    }
}
impl UserPingsRx {
    fn receive_pong(&self, payload: &PingPayload) -> bool {
        let expected = self.0.payload.lock().unwrap();
        if self.0.state.load(Ordering::Acquire) == USER_STATE_PENDING_PONG && &*expected == payload
        {
            self.0
                .state
                .store(USER_STATE_RECEIVED_PONG, Ordering::Release);
            drop(expected);
            self.0.pong_task.wake();
            true
        } else {
            false
        }
    }
}
impl Drop for UserPingsRx {
    fn drop(&mut self) {
        let _expected = self.0.payload.lock().unwrap();
        self.0.state.store(USER_STATE_CLOSED, Ordering::Release);
        self.0.pong_task.wake();
    }
}
fn broken_pipe() -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}

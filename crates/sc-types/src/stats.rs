use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Instant;

use atomic_waker::AtomicWaker;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{AsyncStream, BoxStream};

static NEXT_FLOW_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_DIAL_ID: AtomicU64 = AtomicU64::new(1);

/// Process-monotonic millisecond clock (`>= 1` so `0` strictly means "never").
pub fn monotonic_ms() -> u64 {
    static PROCESS_EPOCH: OnceLock<Instant> = OnceLock::new();
    let start = PROCESS_EPOCH.get_or_init(Instant::now);
    (start.elapsed().as_millis() as u64).saturating_add(1)
}

#[inline]
pub fn now_epoch_ms() -> u64 {
    monotonic_ms()
}

pub type BellCallback = Arc<dyn Fn() + Send + Sync>;
pub type TrackedFlowHandle = Arc<FlowControl>;

#[derive(Debug)]
pub struct FlowControl {
    pub id: u64,
    pub started_ms: u64,
    pub last_active_ms: AtomicU64,
    pub cancelled: AtomicBool,
    pub closed: AtomicBool,
    pub read_eof: AtomicBool,
    pub write_closed: AtomicBool,
    pub has_ever_read: AtomicBool,
    pub bytes_since_last_read: AtomicU64,
    pub pending_write_since_ms: AtomicU64,
    pub read_waker: AtomicWaker,
    pub write_waker: AtomicWaker,
    pub cancel_waker: AtomicWaker,
}

impl FlowControl {
    pub fn new(id: u64, now: u64) -> Self {
        Self {
            id,
            started_ms: now,
            last_active_ms: AtomicU64::new(now),
            cancelled: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            read_eof: AtomicBool::new(false),
            write_closed: AtomicBool::new(false),
            has_ever_read: AtomicBool::new(false),
            bytes_since_last_read: AtomicU64::new(0),
            pending_write_since_ms: AtomicU64::new(0),
            read_waker: AtomicWaker::new(),
            write_waker: AtomicWaker::new(),
            cancel_waker: AtomicWaker::new(),
        }
    }

    #[inline]
    pub fn is_alive(&self) -> bool {
        !self.cancelled.load(Ordering::Acquire) && !self.closed.load(Ordering::Acquire)
    }

    /// Resolves immediately once `shedConns` or `close_all_flows` cancels this flow,
    /// allowing bridge tasks blocked on channel/semaphore backpressure to abort promptly.
    pub async fn wait_cancelled(&self) {
        std::future::poll_fn(|cx| {
            if self.cancelled.load(Ordering::Acquire) {
                return Poll::Ready(());
            }
            self.cancel_waker.register(cx.waker());
            if self.cancelled.load(Ordering::Acquire) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

/// Detects inner/outer TLS teardown records (`Alert` `0x15`, or TLS 1.3 `0x17` record batches
/// ending with a 19-byte RFC 8446 encrypted `close_notify` alert, e.g. `GOAWAY + close_notify`)
/// and plaintext HTTP/2 control-only teardown frames (`GOAWAY`, `RST_STREAM`, `PING/SETTINGS ACK`)
/// that never expect an application reply when the peer uses `SSL_QUIET_SHUTDOWN`.
fn is_session_teardown_write(buf: &[u8]) -> bool {
    if buf.is_empty() || buf.len() > 512 {
        return false;
    }

    // 1. Check contiguous TLS 1.0–1.3 records.
    if buf.len() >= 5 && matches!(buf[0], 0x15 | 0x17) && buf[1] == 0x03 && buf[2] <= 0x04 {
        let mut pos = 0usize;
        let mut all_valid = true;
        let mut saw_tls_alert = false;
        let mut all_tls13_app = true;
        let mut last_rlen = 0usize;

        while pos < buf.len() {
            if pos + 5 > buf.len() {
                all_valid = false;
                break;
            }
            let ctype = buf[pos];
            let maj = buf[pos + 1];
            let min = buf[pos + 2];
            let rlen = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
            if maj != 0x03 || min > 0x04 || rlen == 0 || pos + 5 + rlen > buf.len() {
                all_valid = false;
                break;
            }
            if ctype == 0x15 {
                saw_tls_alert = true;
            }
            if !(ctype == 0x17 && min == 0x03) {
                all_tls13_app = false;
            }
            last_rlen = rlen;
            pos += 5 + rlen;
        }

        // TLS 1.3 Alert (`struct Alert { u8 level; u8 desc; }` = 2B + 1B inner type 0x15 + 16B AEAD tag = 19B).
        if all_valid && (saw_tls_alert || (all_tls13_app && last_rlen == 19)) {
            return true;
        }
    }

    // 2. Check contiguous plaintext HTTP/2 control frames (GOAWAY / RST_STREAM / PING ACK / SETTINGS ACK).
    if buf.len() >= 9 {
        let mut pos = 0usize;
        let mut all_h2_ctrl = true;
        let mut saw_terminal_or_ack = false;

        while pos < buf.len() {
            if pos + 9 > buf.len() {
                all_h2_ctrl = false;
                break;
            }
            let flen =
                ((buf[pos] as usize) << 16) | ((buf[pos + 1] as usize) << 8) | (buf[pos + 2] as usize);
            let ftype = buf[pos + 3];
            let flags = buf[pos + 4];
            if (buf[pos + 5] & 0x80) != 0 || pos + 9 + flen > buf.len() {
                all_h2_ctrl = false;
                break;
            }
            let sid = u32::from_be_bytes([buf[pos + 5], buf[pos + 6], buf[pos + 7], buf[pos + 8]]);
            let ok_ctrl = match ftype {
                0x07 => {
                    saw_terminal_or_ack = true;
                    sid == 0 && flen >= 8
                }
                0x03 => {
                    saw_terminal_or_ack = true;
                    sid != 0 && flen == 4
                }
                0x06 => {
                    let is_ack = (flags & 0x01) != 0;
                    if is_ack {
                        saw_terminal_or_ack = true;
                    }
                    is_ack && sid == 0 && flen == 8
                }
                0x04 => {
                    let is_ack = (flags & 0x01) != 0;
                    if is_ack {
                        saw_terminal_or_ack = true;
                    }
                    is_ack && sid == 0 && flen == 0
                }
                0x08 => flen == 4,
                _ => false,
            };
            if !ok_ctrl {
                all_h2_ctrl = false;
                break;
            }
            pos += 9 + flen;
        }

        if all_h2_ctrl && saw_terminal_or_ack {
            return true;
        }
    }

    false
}

#[derive(Debug)]
pub struct DialGuard {
    telemetry: Arc<OutboundTelemetry>,
    dial_id: u64,
    started_at: Instant,
    started_ms: u64,
}

impl DialGuard {
    #[inline]
    pub fn started_at(&self) -> Instant {
        self.started_at
    }

    #[inline]
    pub fn started_ms(&self) -> u64 {
        self.started_ms
    }
}

impl Drop for DialGuard {
    fn drop(&mut self) {
        let mut g = self.telemetry.active_dials.lock();
        if let Some(pos) = g.iter().position(|(id, _)| *id == self.dial_id) {
            g.swap_remove(pos);
        }
    }
}

/// Per-outbound atomic counters & passive-health state (matches patches 0002, 0004, 0005, 0006, 0007, 0101).
pub struct OutboundTelemetry {
    pub tag: String,
    pub protocol_name: String,
    pub ignored: bool,
    pub mux: bool,
    pub uplink: AtomicU64,
    pub downlink: AtomicU64,
    pub blocked_count: AtomicU64,
    pub dials_ok: AtomicU64,
    pub dials_failed: AtomicU64,
    pub open_conns: AtomicU64,
    pub last_read_epoch_ms: AtomicU64,
    pub last_write_epoch_ms: AtomicU64,
    pub first_byte_ms: AtomicI64,
    pub has_issues: AtomicBool,
    issues: Mutex<Vec<IssueEvent>>,
    flows: Mutex<Vec<Arc<FlowControl>>>,
    active_dials: Mutex<Vec<(u64, u64)>>,
    bell: Mutex<Option<BellCallback>>,
}

impl fmt::Debug for OutboundTelemetry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundTelemetry")
            .field("tag", &self.tag)
            .field("protocol_name", &self.protocol_name)
            .field("ignored", &self.ignored)
            .field("mux", &self.mux)
            .field("uplink", &self.uplink)
            .field("downlink", &self.downlink)
            .field("blocked_count", &self.blocked_count)
            .field("dials_ok", &self.dials_ok)
            .field("dials_failed", &self.dials_failed)
            .field("open_conns", &self.open_conns)
            .field("last_read_epoch_ms", &self.last_read_epoch_ms)
            .field("last_write_epoch_ms", &self.last_write_epoch_ms)
            .field("first_byte_ms", &self.first_byte_ms)
            .field("has_issues", &self.has_issues)
            .field("has_bell", &self.bell.lock().is_some())
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct IssueEvent {
    pub at_ms: u64,
    pub reason: &'static str,
    pub signal: &'static str,
}

impl OutboundTelemetry {
    pub fn new(
        tag: impl Into<String>,
        protocol_name: impl Into<String>,
        ignored: bool,
        mux: bool,
    ) -> Self {
        Self {
            tag: tag.into(),
            protocol_name: protocol_name.into(),
            ignored,
            mux,
            uplink: AtomicU64::new(0),
            downlink: AtomicU64::new(0),
            blocked_count: AtomicU64::new(0),
            dials_ok: AtomicU64::new(0),
            dials_failed: AtomicU64::new(0),
            open_conns: AtomicU64::new(0),
            last_read_epoch_ms: AtomicU64::new(0),
            last_write_epoch_ms: AtomicU64::new(0),
            first_byte_ms: AtomicI64::new(-1),
            has_issues: AtomicBool::new(false),
            issues: Mutex::new(Vec::new()),
            flows: Mutex::new(Vec::new()),
            active_dials: Mutex::new(Vec::new()),
            bell: Mutex::new(None),
        }
    }

    pub fn set_bell(&self, cb: Option<BellCallback>) {
        *self.bell.lock() = cb;
    }

    fn ring_bell(&self) {
        let cb = self.bell.lock().clone();
        if let Some(f) = cb {
            f();
        }
    }

    pub fn begin_dial(self: &Arc<Self>) -> DialGuard {
        let dial_id = NEXT_DIAL_ID.fetch_add(1, Ordering::Relaxed);
        let started_at = Instant::now();
        let started_ms = monotonic_ms();
        self.active_dials.lock().push((dial_id, started_ms));
        DialGuard {
            telemetry: Arc::clone(self),
            dial_id,
            started_at,
            started_ms,
        }
    }

    pub fn dials_in_flight(&self) -> usize {
        self.active_dials.lock().len()
    }

    pub fn has_stalled_dial(&self, dial_stall_ms: u64) -> bool {
        let now = monotonic_ms();
        let g = self.active_dials.lock();
        g.iter()
            .any(|&(_, started_ms)| now.saturating_sub(started_ms) >= dial_stall_ms)
    }

    pub fn has_write_stalled_flow(
        &self,
        write_stall_ms: u64,
        min_request_bytes: u64,
        upload_bytes: u64,
    ) -> bool {
        let now = monotonic_ms();
        let mut g = self.flows.lock();
        g.retain(|f| f.is_alive());
        for f in g.iter() {
            let pw = f.pending_write_since_ms.load(Ordering::Acquire);
            if pw > 0 && now.saturating_sub(pw) >= write_stall_ms {
                let bytes = f.bytes_since_last_read.load(Ordering::Relaxed);
                let within_upload = upload_bytes == 0 || bytes <= upload_bytes;
                let stalled = if f.has_ever_read.load(Ordering::Relaxed) {
                    bytes >= min_request_bytes && within_upload
                } else {
                    bytes > 0 && within_upload
                };
                if stalled {
                    return true;
                }
            }
        }
        false
    }

    #[inline]
    pub fn record_write(&self, n: usize) {
        if n > 0 {
            self.record_write_at(n, monotonic_ms());
        }
    }

    #[inline]
    pub fn record_write_at(&self, n: usize, now: u64) {
        if n > 0 {
            self.uplink.fetch_add(n as u64, Ordering::Relaxed);
            self.last_write_epoch_ms.store(now, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn record_read(&self, n: usize) {
        if n > 0 {
            self.record_read_at(n, monotonic_ms());
        }
    }

    #[inline]
    pub fn record_read_at(&self, n: usize, now: u64) {
        if n > 0 {
            self.downlink.fetch_add(n as u64, Ordering::Relaxed);
            self.last_read_epoch_ms.store(now, Ordering::Relaxed);
            // Fast atomic guard avoids taking `issues.lock()` on every read packet.
            if self.has_issues.load(Ordering::Acquire) {
                let cleared = {
                    let mut g = self.issues.lock();
                    let had = !g.is_empty();
                    g.clear();
                    self.has_issues.store(false, Ordering::Release);
                    had
                };
                if cleared {
                    self.ring_bell();
                }
            }
        }
    }

    pub fn record_blocked(&self) {
        self.blocked_count.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_dial_ok(&self, dial_started: Instant) {
        self.dials_ok.fetch_add(1, Ordering::Relaxed);
        self.first_byte_ms
            .store(dial_started.elapsed().as_millis() as i64, Ordering::Relaxed);
    }

    pub fn record_dial_failed(&self, timed_out: bool) {
        self.dials_failed.fetch_add(1, Ordering::Relaxed);
        let reason = if timed_out {
            "dial_stalled"
        } else {
            "dial_failed"
        };
        self.push_issue(reason, "conn");
    }

    pub fn push_issue(&self, reason: &'static str, signal: &'static str) {
        let now = monotonic_ms();
        {
            let mut g = self.issues.lock();
            g.retain(|e| now.saturating_sub(e.at_ms) <= 60_000);
            g.push(IssueEvent {
                at_ms: now,
                reason,
                signal,
            });
            self.has_issues.store(true, Ordering::Release);
        }
        self.ring_bell();
    }

    pub fn recent_issues(&self, window_ms: u64) -> Vec<IssueEvent> {
        if !self.has_issues.load(Ordering::Acquire) {
            return Vec::new();
        }
        let now = monotonic_ms();
        let mut g = self.issues.lock();
        g.retain(|e| now.saturating_sub(e.at_ms) <= window_ms);
        if g.is_empty() {
            self.has_issues.store(false, Ordering::Release);
        }
        g.clone()
    }

    pub fn register_flow(&self, handle: Arc<FlowControl>) {
        let mut g = self.flows.lock();
        g.retain(|f| f.is_alive());
        g.push(handle);
    }

    pub fn active_flow_count(&self) -> usize {
        let mut g = self.flows.lock();
        g.retain(|f| f.is_alive());
        g.len()
    }

    pub fn shed_idle_flows(&self, idle_ms: u64, keep: usize) -> (usize, usize) {
        let now = monotonic_ms();
        let mut victims: Vec<Arc<FlowControl>> = Vec::new();
        let remaining = {
            let mut g = self.flows.lock();
            // 1) Purge already closed or cancelled flows.
            g.retain(|f| f.is_alive());
            // 2) If both rules are disabled, report open count without closing anything.
            if idle_ms == 0 && keep == 0 {
                return (0, g.len());
            }
            // 3) Close flows quiet for >= idle_ms.
            if idle_ms > 0 {
                let mut idx = 0;
                while idx < g.len() {
                    let last_active = g[idx].last_active_ms.load(Ordering::Relaxed);
                    if now.saturating_sub(last_active) >= idle_ms {
                        victims.push(g.swap_remove(idx));
                    } else {
                        idx += 1;
                    }
                }
            }
            // 4) Enforce `keep` cap by keeping the newest `keep` flows.
            if keep > 0 && g.len() > keep {
                g.sort_by_key(|f| std::cmp::Reverse(f.last_active_ms.load(Ordering::Relaxed)));
                victims.extend(g.drain(keep..));
            }
            g.len()
        };

        let closed = victims.len();
        for flow in victims {
            flow.cancelled.store(true, Ordering::Release);
            flow.pending_write_since_ms.store(0, Ordering::Release);
            flow.read_waker.wake();
            flow.write_waker.wake();
            flow.cancel_waker.wake();
        }
        (closed, remaining)
    }

    /// Unconditionally cancel and wake all active flows on outbound/instance shutdown.
    pub fn close_all_flows(&self) -> usize {
        let victims: Vec<Arc<FlowControl>> = {
            let mut g = self.flows.lock();
            g.retain(|f| f.is_alive());
            std::mem::take(&mut *g)
        };
        let closed = victims.len();
        for flow in victims {
            flow.cancelled.store(true, Ordering::Release);
            flow.pending_write_since_ms.store(0, Ordering::Release);
            flow.read_waker.wake();
            flow.write_waker.wake();
            flow.cancel_waker.wake();
        }
        closed
    }

    /// Wrap an established outbound stream so uplink/downlink, open_conns, passive health, and shedConns work automatically.
    pub fn wrap_stream(self: &Arc<Self>, inner: BoxStream) -> BoxStream {
        let now = monotonic_ms();
        let id = NEXT_FLOW_ID.fetch_add(1, Ordering::Relaxed);
        let flow = Arc::new(FlowControl::new(id, now));
        self.open_conns.fetch_add(1, Ordering::Relaxed);
        self.register_flow(Arc::clone(&flow));
        Box::new(MeteredStream {
            inner,
            telemetry: Arc::clone(self),
            flow,
        })
    }
}

pub struct MeteredStream {
    inner: BoxStream,
    telemetry: Arc<OutboundTelemetry>,
    flow: Arc<FlowControl>,
}

impl Drop for MeteredStream {
    fn drop(&mut self) {
        self.flow.closed.store(true, Ordering::Release);
        self.flow.pending_write_since_ms.store(0, Ordering::Release);
        self.telemetry.open_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

impl AsyncRead for MeteredStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.flow.read_waker.register(cx.waker());
        if self.flow.cancelled.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "connection shed by memory guard",
            )));
        }
        let had_space = buf.remaining() > 0;
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        match &res {
            Poll::Pending => {
                if self.flow.cancelled.load(Ordering::Acquire) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "connection shed by memory guard",
                    )));
                }
            }
            Poll::Ready(Ok(())) => {
                let delta = buf.filled().len().saturating_sub(before);
                if delta == 0 {
                    if had_space {
                        self.flow.read_eof.store(true, Ordering::Release);
                        self.flow.pending_write_since_ms.store(0, Ordering::Release);
                        if self.flow.write_closed.load(Ordering::Acquire) {
                            self.flow.closed.store(true, Ordering::Release);
                        }
                    }
                } else {
                    let now = monotonic_ms();
                    self.flow.last_active_ms.store(now, Ordering::Relaxed);
                    self.flow.has_ever_read.store(true, Ordering::Relaxed);
                    self.flow.bytes_since_last_read.store(0, Ordering::Relaxed);
                    self.flow.pending_write_since_ms.store(0, Ordering::Release);
                    self.telemetry.record_read_at(delta, now);
                }
            }
            Poll::Ready(Err(_)) => {}
        }
        res
    }
}

impl AsyncStream for MeteredStream {
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.inner.negotiated_alpn()
    }
    fn supports_vision_splice(&self) -> bool {
        self.inner.supports_vision_splice()
    }
    fn enable_vision_read_bypass(&mut self) -> Option<(Vec<u8>, Vec<u8>)> {
        self.inner.enable_vision_read_bypass()
    }
    fn enable_vision_write_bypass(&mut self) -> bool {
        self.inner.enable_vision_write_bypass()
    }
    fn try_detach_for_vision(&mut self) -> Option<crate::DetachedRawTcp> {
        self.inner.try_detach_for_vision()
    }
    fn cancellation_handle(&self) -> Option<Arc<FlowControl>> {
        Some(Arc::clone(&self.flow))
    }
}

impl AsyncWrite for MeteredStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.flow.write_waker.register(cx.waker());
        if self.flow.cancelled.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "connection shed by memory guard",
            )));
        }
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        match &res {
            Poll::Pending => {
                if self.flow.cancelled.load(Ordering::Acquire) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "connection shed by memory guard",
                    )));
                }
            }
            Poll::Ready(Ok(n)) if *n > 0 => {
                let now = monotonic_ms();
                let written = &buf[..*n];
                if is_session_teardown_write(written) {
                    // Inner/outer TLS close_notify / Alert or HTTP/2 GOAWAY teardown:
                    // clear pending write timer so SSL_QUIET_SHUTDOWN servers do not trigger false no_reply.
                    self.flow.pending_write_since_ms.store(0, Ordering::Release);
                    self.flow.bytes_since_last_read.store(0, Ordering::Relaxed);
                } else {
                    self.flow
                        .bytes_since_last_read
                        .fetch_add(*n as u64, Ordering::Relaxed);
                    let _ = self.flow.pending_write_since_ms.compare_exchange(
                        0,
                        now,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    );
                }
                self.flow.last_active_ms.store(now, Ordering::Relaxed);
                self.telemetry.record_write_at(*n, now);
            }
            _ => {}
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flow.write_waker.register(cx.waker());
        if self.flow.cancelled.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "connection shed by memory guard",
            )));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flow.write_waker.register(cx.waker());
        if self.flow.cancelled.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "connection shed by memory guard",
            )));
        }
        self.flow.write_closed.store(true, Ordering::Release);
        self.flow.pending_write_since_ms.store(0, Ordering::Release);
        if self.flow.read_eof.load(Ordering::Acquire) {
            self.flow.closed.store(true, Ordering::Release);
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::box_io_stream;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn test_monotonic_ms_never_zero_and_non_decreasing() {
        let t1 = monotonic_ms();
        let t2 = now_epoch_ms();
        assert!(t1 >= 1);
        assert!(t2 >= t1);
    }

    #[tokio::test]
    async fn test_shed_idle_flows_wakes_pending_read_and_respects_zero_and_keep() {
        let tel = Arc::new(OutboundTelemetry::new("proxy", "vless", false, false));

        let (c1, _s1) = tokio::io::duplex(64);
        let (c2, mut s2) = tokio::io::duplex(64);
        let (c3, mut s3) = tokio::io::duplex(64);

        let mut m1 = tel.wrap_stream(box_io_stream(c1));
        tokio::time::sleep(Duration::from_millis(25)).await;
        let mut m2 = tel.wrap_stream(box_io_stream(c2));
        tokio::time::sleep(Duration::from_millis(10)).await;
        let mut m3 = tel.wrap_stream(box_io_stream(c3));

        // Refresh m3 activity so order of newest is m3 > m2 > m1.
        s3.write_all(b"hi").await.unwrap();
        let mut buf3 = [0u8; 2];
        m3.read_exact(&mut buf3).await.unwrap();

        // `idle_ms == 0 && keep == 0` must NOT close anything!
        assert_eq!(tel.shed_idle_flows(0, 0), (0, 3));

        // Spawn reader parked in `Poll::Pending` on m1; shed by `idle_ms` must wake it immediately!
        let reader_handle = tokio::spawn(async move {
            let mut b = [0u8; 16];
            m1.read(&mut b).await
        });
        tokio::task::yield_now().await;

        let (closed_idle, rem_after_idle) = tel.shed_idle_flows(20, 0);
        assert_eq!(closed_idle, 1);
        assert_eq!(rem_after_idle, 2);

        let read_err = tokio::time::timeout(Duration::from_millis(200), reader_handle)
            .await
            .expect("shed read_waker must wake pending read promptly")
            .unwrap()
            .expect_err("shed stream must fail with ConnectionReset");
        assert_eq!(read_err.kind(), io::ErrorKind::ConnectionReset);

        // Refresh m2 vs m3: write on m3 so m3 is newest, then `keep = 1` sheds m2!
        tokio::time::sleep(Duration::from_millis(5)).await;
        m3.write_all(b"ping").await.unwrap();
        let _ = s2.write_all(b"").await;

        let m2_reader = tokio::spawn(async move {
            let mut b = [0u8; 8];
            m2.read(&mut b).await
        });
        tokio::task::yield_now().await;

        assert_eq!(tel.shed_idle_flows(0, 1), (1, 1));
        let m2_err = tokio::time::timeout(Duration::from_millis(200), m2_reader)
            .await
            .expect("keep shed must wake m2")
            .unwrap()
            .expect_err("m2 shed error");
        assert_eq!(m2_err.kind(), io::ErrorKind::ConnectionReset);

        // `close_all_flows` closes remaining m3.
        assert_eq!(tel.close_all_flows(), 1);
        assert_eq!(tel.active_flow_count(), 0);
    }

    #[tokio::test]
    async fn test_half_close_and_eof_mark_closed_without_cancelling_reads() {
        let tel = Arc::new(OutboundTelemetry::new("proxy", "vless", false, false));
        let (c, mut s) = tokio::io::duplex(64);
        let mut m = tel.wrap_stream(box_io_stream(c));

        m.write_all(b"request").await.unwrap();
        m.shutdown().await.unwrap();
        // Write half-close MUST keep flow alive in registry while downlink is still open,
        // so shedConns / close_all_flows can still wake and cancel stalled downloads!
        assert_eq!(tel.active_flow_count(), 1);

        s.write_all(b"response").await.unwrap();
        drop(s);

        let mut out = Vec::new();
        m.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"response");
        // Once read EOF is also observed, both halves are closed -> active_flow_count becomes 0!
        assert_eq!(tel.active_flow_count(), 0);

        // Also verify shedConns cancels a half-closed stream blocked on downlink read!
        let (c_dl, _s_dl_hanging) = tokio::io::duplex(64);
        let mut m_dl = tel.wrap_stream(box_io_stream(c_dl));
        m_dl.write_all(b"GET /big HTTP/1.1\r\n\r\n").await.unwrap();
        m_dl.shutdown().await.unwrap();
        assert_eq!(tel.active_flow_count(), 1);

        let cancel_handle = m_dl.cancellation_handle().expect("cancellation handle");
        tokio::time::sleep(Duration::from_millis(20)).await;
        let dl_task = tokio::spawn(async move {
            let mut b = [0u8; 32];
            m_dl.read(&mut b).await
        });
        tokio::task::yield_now().await;

        assert_eq!(tel.shed_idle_flows(10, 0), (1, 0));
        tokio::time::timeout(Duration::from_millis(100), cancel_handle.wait_cancelled())
            .await
            .expect("cancel_waker must fire promptly");
        let dl_err = tokio::time::timeout(Duration::from_millis(200), dl_task)
            .await
            .expect("half-closed stream must wake on shedConns")
            .unwrap()
            .expect_err("shed stream must return ConnectionReset");
        assert_eq!(dl_err.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn test_tls_close_notify_and_h2_goaway_do_not_trigger_false_write_stall() {
        let tel = Arc::new(OutboundTelemetry::new("proxy", "vless", false, false));

        // 1. Established TLS 1.3 + HTTP/2 stream sends GOAWAY (39B) + close_notify (24B) = 63..72B
        //    followed by SSL_QUIET_SHUTDOWN silence from remote peer before TCP FIN.
        let (c, mut s) = tokio::io::duplex(4096);
        let mut m = tel.wrap_stream(box_io_stream(c));
        s.write_all(b"server-hello-and-200-ok").await.unwrap();
        let mut rbuf = [0u8; 23];
        m.read_exact(&mut rbuf).await.unwrap();
        assert!(!tel.has_write_stalled_flow(0, 64, 262_144));

        // Coalesced TLS 1.3 encrypted HTTP/2 GOAWAY (len=43 -> 48B) + TLS 1.3 close_notify (len=19 -> 24B) = 72B (>= 64B!)
        let mut teardown_batch = vec![0x17, 0x03, 0x03, 0x00, 43];
        teardown_batch.extend_from_slice(&[0xaa; 43]);
        teardown_batch.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 19]);
        teardown_batch.extend_from_slice(&[0xbb; 19]);
        assert_eq!(teardown_batch.len(), 72);

        m.write_all(&teardown_batch).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !tel.has_write_stalled_flow(10, 64, 262_144),
            "GOAWAY + TLS 1.3 close_notify must NOT arm write_stalled!"
        );

        // Split write case: first GOAWAY (48B), then separate TLS 1.3 close_notify (24B) 1ms later
        let mut goaway_only = vec![0x17, 0x03, 0x03, 0x00, 70];
        goaway_only.extend_from_slice(&[0xcc; 70]);
        m.write_all(&goaway_only).await.unwrap();
        let mut close_notify_only = vec![0x17, 0x03, 0x03, 0x00, 19];
        close_notify_only.extend_from_slice(&[0xdd; 19]);
        m.write_all(&close_notify_only).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !tel.has_write_stalled_flow(10, 64, 262_144),
            "trailing TLS 1.3 close_notify must clear prior GOAWAY pending write!"
        );

        // 2. Fresh stream (`has_ever_read == false`) sending TLS 1.2 Alert (`0x15 0x03 0x03`) must NOT stall
        let (c2, _s2) = tokio::io::duplex(1024);
        let mut m2 = tel.wrap_stream(box_io_stream(c2));
        m2.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !tel.has_write_stalled_flow(10, 64, 262_144),
            "TLS Alert on fresh stream must NOT arm write_stalled!"
        );
    }

    #[tokio::test]
    async fn test_bell_dial_guard_and_write_stalled_flow_tracking() {
        let tel = Arc::new(OutboundTelemetry::new("proxy", "vless", false, false));
        let bell_hits = Arc::new(AtomicU64::new(0));
        let hits_clone = Arc::clone(&bell_hits);
        tel.set_bell(Some(Arc::new(move || {
            hits_clone.fetch_add(1, Ordering::SeqCst);
        })));

        // DialGuard RAII
        assert_eq!(tel.dials_in_flight(), 0);
        {
            let _g = tel.begin_dial();
            assert_eq!(tel.dials_in_flight(), 1);
            assert!(tel.has_stalled_dial(0));
            assert!(!tel.has_stalled_dial(60_000));
        }
        assert_eq!(tel.dials_in_flight(), 0);

        // Issues + bell + fast-path clear on read
        tel.record_dial_failed(false);
        assert_eq!(bell_hits.load(Ordering::SeqCst), 1);
        assert!(tel.has_issues.load(Ordering::Acquire));

        let (c, mut s) = tokio::io::duplex(4096);
        let mut m = tel.wrap_stream(box_io_stream(c));

        // Fresh flow (`has_ever_read == false`): even 10 bytes (< min_request_bytes=64) counts as stalled!
        m.write_all(b"0123456789").await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(tel.has_write_stalled_flow(10, 64, 262_144));
        // Unless `bytes > upload_bytes`:
        assert!(!tel.has_write_stalled_flow(10, 64, 5));

        // Server replies -> clears `pending_write_since_ms`, sets `has_ever_read = true`, clears issues & rings bell once!
        s.write_all(b"ok").await.unwrap();
        let mut rbuf = [0u8; 2];
        m.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(bell_hits.load(Ordering::SeqCst), 2);
        assert!(!tel.has_issues.load(Ordering::Acquire));
        assert!(!tel.has_write_stalled_flow(0, 64, 262_144));

        // Subsequent read when `has_issues == false` does NOT ring bell again.
        s.write_all(b"!").await.unwrap();
        let mut rbuf2 = [0u8; 1];
        m.read_exact(&mut rbuf2).await.unwrap();
        assert_eq!(bell_hits.load(Ordering::SeqCst), 2);

        // Now `has_ever_read == true`: small write (< 64 bytes) is NOT considered stalled,
        // while >= 64 bytes IS considered stalled, and second write preserves initial `pending_write_since_ms`.
        m.write_all(&[b'a'; 20]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(!tel.has_write_stalled_flow(10, 64, 262_144));

        // Second write brings total `bytes_since_last_read` to 70 without resetting `pending_write_since_ms`!
        m.write_all(&[b'b'; 50]).await.unwrap();
        assert!(tel.has_write_stalled_flow(10, 64, 262_144));
    }
}

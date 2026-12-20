use crate::frame::Reason;
use crate::proto::{WindowSize, MAX_WINDOW_SIZE};

use crate::Refresh;
use std::fmt;

// We don't want to send WINDOW_UPDATE frames for tiny changes, but instead
// aggregate them when the changes are significant. Many implementations do
// this by keeping a "ratio" of the update version the allowed window size.
//
// While some may wish to represent this ratio as percentage, using a f32,
// we skip having to deal with float math and stick to integers. To do so,
// the "ratio" is represented by 2 i32s, split into the numerator and
// denominator. For example, a 50% ratio is simply represented as 1/2.
//
// An example applying this ratio: If a stream has an allowed window size of
// 100 bytes, WINDOW_UPDATE frames are scheduled when the unclaimed change
// becomes greater than 1/2, or 50 bytes.
const UNCLAIMED_NUMERATOR: i32 = 1;
const UNCLAIMED_DENOMINATOR: i32 = 2;

/// XRAY PATCH: x/net's `inflowMinRefresh`.
const EAGER_REFRESH: i32 = 4 << 10;
const BATCHED_REFRESH: i32 = 8 << 10;
const BATCHED_PARTS: i32 = 12;
const BATCHED_ALONE: i32 = 4 * BATCHED_REFRESH;

/// XRAY PATCH (section 23): Chromium's `kDefaultTimeToBufferSmallWindowUpdates`.
const CHROME_SMALL_UPDATE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// XRAY PATCH (section 23): Firefox's `kMinimumToAck` and
/// `kEmergencyWindowThreshold`.
const FIREFOX_MINIMUM_TO_ACK: i32 = 4 << 20;
const FIREFOX_EMERGENCY_WINDOW: i32 = 96 << 10;

#[test]
#[allow(clippy::assertions_on_constants)]
fn sanity_unclaimed_ratio() {
    assert!(UNCLAIMED_NUMERATOR < UNCLAIMED_DENOMINATOR);
    assert!(UNCLAIMED_NUMERATOR >= 0);
    assert!(UNCLAIMED_DENOMINATOR > 0);
}

#[derive(Copy, Clone, Debug)]
pub struct FlowControl {
    /// Window the peer knows about.
    ///
    /// This can go negative if a SETTINGS_INITIAL_WINDOW_SIZE is received.
    ///
    /// For example, say the peer sends a request and uses 32kb of the window.
    /// We send a SETTINGS_INITIAL_WINDOW_SIZE of 16kb. The peer has to adjust
    /// its understanding of the capacity of the window, and that would be:
    ///
    /// ```notrust
    /// default (64kb) - used (32kb) - settings_diff (64kb - 16kb): -16kb
    /// ```
    window_size: Window,

    /// Window that we know about.
    ///
    /// This can go negative if a user declares a smaller target window than
    /// the peer knows about.
    available: Window,

    /// XRAY PATCH (section 23): a browser's rule found credit due, at a
    /// read or as DATA came; it goes with the next WINDOW_UPDATE.
    due: bool,

    /// XRAY PATCH (section 23): the last WINDOW_UPDATE, or when this window
    /// began (Chromium's `last_recv_window_update_`).
    last_credit: Option<tokio::time::Instant>,
}

impl FlowControl {
    pub fn new() -> FlowControl {
        FlowControl {
            window_size: Window(0),
            available: Window(0),
            due: false,
            last_credit: None,
        }
    }

    /// XRAY PATCH (section 23): the window begins `now`, for Chromium's
    /// 5 s since its last WINDOW_UPDATE.
    pub fn begin(&mut self, now: tokio::time::Instant) {
        self.last_credit = Some(now);
    }

    /// XRAY PATCH (section 23): whether a browser's `refresh` sends credit
    /// now, as a read releases it.
    /// Chromium: once more than half of the full window (available plus
    /// `in_flight`) is unclaimed, or any of it 5 s after the last
    /// WINDOW_UPDATE. Firefox: once 4 MiB are, or the window the peer has
    /// left is at most 96 KiB. Credit due stays so until it goes.
    pub fn check_due(
        &mut self,
        refresh: Refresh,
        in_flight: WindowSize,
        now: tokio::time::Instant,
    ) {
        let unclaimed = self.available.0 as i64 - self.window_size.0 as i64;
        if unclaimed <= 0 {
            return;
        }
        let due = match refresh {
            Refresh::Chrome => {
                let full = self.available.0 as i64 + in_flight as i64;
                unclaimed > full / 2
                    || self.last_credit.is_some_and(|at| {
                        now.saturating_duration_since(at) >= CHROME_SMALL_UPDATE_WAIT
                    })
            }
            Refresh::Firefox => {
                unclaimed >= FIREFOX_MINIMUM_TO_ACK as i64
                    || self.window_size.0 <= FIREFOX_EMERGENCY_WINDOW
            }
            Refresh::Half | Refresh::Eager | Refresh::Batched => false,
        };
        self.due |= due;
    }

    /// XRAY PATCH (sections 14, 23): while streams owe the connection the
    /// credit they got past the limit of what may be credited on receipt, a
    /// browser's credit goes once more of it is unclaimed than the peer has
    /// left: Chromium's half a window, of the window the peer still gets.
    /// What they owe shrinks that window, maybe below the full window's
    /// rule: credit held back under it would otherwise never go.
    pub fn check_short(&mut self, refresh: Refresh) {
        let unclaimed = self.available.0 as i64 - self.window_size.0 as i64;
        if matches!(refresh, Refresh::Chrome | Refresh::Firefox)
            && unclaimed > 0
            && unclaimed > self.window_size.0 as i64
        {
            self.due = true;
        }
    }

    /// XRAY PATCH (section 23): a target window raised on purpose (the
    /// connection's at the start) is credit due under every rule.
    pub fn grant(&mut self) {
        self.due = true;
    }

    /// XRAY PATCH (section 23): a WINDOW_UPDATE went out `now`.
    pub fn credited(&mut self, now: tokio::time::Instant) {
        self.due = false;
        self.last_credit = Some(now);
    }

    /// Returns the window size as known by the peer
    pub fn window_size(&self) -> WindowSize {
        self.window_size.as_size()
    }

    /// Returns the window size available to the consumer
    pub fn available(&self) -> Window {
        self.available
    }

    /// Returns true if there is unavailable window capacity
    pub fn has_unavailable(&self) -> bool {
        if self.window_size < 0 {
            return false;
        }

        self.window_size > self.available
    }

    pub fn claim_capacity(&mut self, capacity: WindowSize) -> Result<(), Reason> {
        self.available.decrease_by(capacity)
    }

    pub fn assign_capacity(&mut self, capacity: WindowSize) -> Result<(), Reason> {
        self.available.increase_by(capacity)
    }

    /// If a WINDOW_UPDATE frame should be sent, returns a positive number
    /// representing the increment to be used.
    ///
    /// If there is no available bytes to be reclaimed, or the number of
    /// available bytes does not reach the threshold, this returns `None`.
    ///
    /// This represents pending outbound WINDOW_UPDATE frames.
    ///
    /// XRAY PATCH: [`Refresh::Eager`] hands credit back like Go's x/net
    /// (`inflow.add`): once 4 KiB are unclaimed, or as much as the window has
    /// left. A browser's ([`Refresh::Chrome`], [`Refresh::Firefox`]) once
    /// [`Self::check_due`] found it due.
    pub fn unclaimed_capacity(
        &self,
        refresh: Refresh,
        in_flight: WindowSize,
    ) -> Option<WindowSize> {
        let available = self.available;

        if self.window_size >= available {
            return None;
        }

        let unclaimed = available.0 - self.window_size.0;
        let threshold = match refresh {
            Refresh::Eager => self.window_size.0.min(EAGER_REFRESH),
            Refresh::Batched => self.batched_threshold(BATCHED_REFRESH, in_flight),
            Refresh::Half => self.window_size.0 / UNCLAIMED_DENOMINATOR * UNCLAIMED_NUMERATOR,
            Refresh::Chrome | Refresh::Firefox if self.due => 0,
            Refresh::Chrome | Refresh::Firefox => return None,
        };

        if unclaimed < threshold {
            None
        } else {
            Some(unclaimed as WindowSize)
        }
    }

    pub fn unclaimed_connection(
        &self,
        beside_stream: bool,
        in_flight: WindowSize,
    ) -> Option<WindowSize> {
        let unclaimed = self.available.0 - self.window_size.0;
        let threshold = match beside_stream {
            true => 1,
            false => self.batched_threshold(BATCHED_ALONE, in_flight),
        };
        (unclaimed >= threshold && unclaimed > 0).then_some(unclaimed as WindowSize)
    }

    fn batched_threshold(&self, least: i32, in_flight: WindowSize) -> i32 {
        let window = self.available.0.saturating_add(in_flight as i32);
        self.window_size.0.min(least.max(window / BATCHED_PARTS))
    }

    /// Increase the window size.
    ///
    /// This is called after receiving a WINDOW_UPDATE frame
    pub fn inc_window(&mut self, sz: WindowSize) -> Result<(), Reason> {
        let (val, overflow) = self.window_size.0.overflowing_add(sz as i32);

        if overflow {
            return Err(Reason::FLOW_CONTROL_ERROR);
        }

        if val > MAX_WINDOW_SIZE as i32 {
            return Err(Reason::FLOW_CONTROL_ERROR);
        }

        tracing::trace!(
            "inc_window; sz={}; old={}; new={}",
            sz,
            self.window_size,
            val
        );

        self.window_size = Window(val);
        Ok(())
    }

    /// Decrement the send-side window size.
    ///
    /// This is called after receiving a SETTINGS frame with a lower
    /// INITIAL_WINDOW_SIZE value.
    pub fn dec_send_window(&mut self, sz: WindowSize) -> Result<(), Reason> {
        tracing::trace!(
            "dec_window; sz={}; window={}, available={}",
            sz,
            self.window_size,
            self.available
        );
        // ~~This should not be able to overflow `window_size` from the bottom.~~ wrong. it can.
        self.window_size.decrease_by(sz)?;
        Ok(())
    }

    /// Decrement the recv-side window size.
    ///
    /// This is called after receiving a SETTINGS ACK frame with a lower
    /// INITIAL_WINDOW_SIZE value.
    pub fn dec_recv_window(&mut self, sz: WindowSize) -> Result<(), Reason> {
        tracing::trace!(
            "dec_recv_window; sz={}; window={}, available={}",
            sz,
            self.window_size,
            self.available
        );
        // This should not be able to overflow `window_size` from the bottom.
        self.window_size.decrease_by(sz)?;
        self.available.decrease_by(sz)?;
        Ok(())
    }

    /// Decrements the window reflecting data has actually been sent. The caller
    /// must ensure that the window has capacity.
    pub fn send_data(&mut self, sz: WindowSize) -> Result<(), Reason> {
        tracing::trace!(
            "send_data; sz={}; window={}; available={}",
            sz,
            self.window_size,
            self.available
        );

        // If send size is zero it's meaningless to update flow control window
        if sz > 0 {
            // Ensure that the argument is correct
            assert!(self.window_size.0 >= sz as i32);

            // Update values
            self.window_size.decrease_by(sz)?;
            self.available.decrease_by(sz)?;
        }
        Ok(())
    }
}

/// The current capacity of a flow-controlled Window.
///
/// This number can go negative when either side has used a certain amount
/// of capacity when the other side advertises a reduction in size.
///
/// This type tries to centralize the knowledge of addition and subtraction
/// to this capacity, instead of having integer casts throughout the source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd)]
pub struct Window(i32);

impl Window {
    pub fn as_size(&self) -> WindowSize {
        if self.0 < 0 {
            0
        } else {
            self.0 as WindowSize
        }
    }

    pub fn checked_size(&self) -> WindowSize {
        assert!(self.0 >= 0, "negative Window");
        self.0 as WindowSize
    }

    pub fn decrease_by(&mut self, other: WindowSize) -> Result<(), Reason> {
        if let Some(v) = self.0.checked_sub(other as i32) {
            self.0 = v;
            Ok(())
        } else {
            Err(Reason::FLOW_CONTROL_ERROR)
        }
    }

    pub fn increase_by(&mut self, other: WindowSize) -> Result<(), Reason> {
        let other = self.add(other)?;
        self.0 = other.0;
        Ok(())
    }

    pub fn add(&self, other: WindowSize) -> Result<Self, Reason> {
        if let Some(v) = self.0.checked_add(other as i32) {
            Ok(Self(v))
        } else {
            Err(Reason::FLOW_CONTROL_ERROR)
        }
    }
}

impl PartialEq<usize> for Window {
    fn eq(&self, other: &usize) -> bool {
        if self.0 < 0 {
            false
        } else {
            (self.0 as usize).eq(other)
        }
    }
}

impl PartialOrd<usize> for Window {
    fn partial_cmp(&self, other: &usize) -> Option<::std::cmp::Ordering> {
        if self.0 < 0 {
            Some(::std::cmp::Ordering::Less)
        } else {
            (self.0 as usize).partial_cmp(other)
        }
    }
}

impl fmt::Display for Window {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl From<Window> for isize {
    fn from(w: Window) -> isize {
        w.0 as isize
    }
}

/// XRAY PATCH (section 23): the browsers' thresholds at their edges.
#[cfg(test)]
mod browser_tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::Instant;

    /// A receive window of `window` with `received` taken and `read` of it
    /// released (unclaimed), begun at `at`.
    fn flow(window: u32, received: u32, read: u32, at: Instant) -> FlowControl {
        let mut flow = FlowControl::new();
        flow.inc_window(window).unwrap();
        flow.assign_capacity(window).unwrap();
        flow.send_data(received).unwrap();
        flow.assign_capacity(read).unwrap();
        flow.begin(at);
        flow
    }

    fn due(mut flow: FlowControl, refresh: Refresh, in_flight: u32, now: Instant) -> Option<u32> {
        flow.check_due(refresh, in_flight, now);
        flow.unclaimed_capacity(refresh, in_flight)
    }

    /// Chromium: strictly more than half of the full window read, or any
    /// of it 5 s after the last WINDOW_UPDATE; not at exactly half, nor
    /// before 5 s.
    #[test]
    fn chrome_credits_past_half_or_after_5_s() {
        let now = Instant::now();
        let half = 3 << 20;
        let at_half = flow(6 << 20, half, half, now);
        assert_eq!(due(at_half, Refresh::Chrome, 0, now), None);
        let past = flow(6 << 20, half + 1, half + 1, now);
        assert_eq!(due(past, Refresh::Chrome, 0, now), Some(half + 1));
        // In-flight data counts toward the full window, not the unclaimed.
        let lagging = flow(6 << 20, 4 << 20, half + 1, now);
        assert_eq!(
            due(lagging, Refresh::Chrome, (4 << 20) - half - 1, now),
            Some(half + 1)
        );
        let small = flow(6 << 20, 100, 100, now);
        let early = now + Duration::from_millis(4999);
        assert_eq!(due(small, Refresh::Chrome, 0, early), None);
        let late = now + Duration::from_secs(5);
        assert_eq!(due(small, Refresh::Chrome, 0, late), Some(100));
        // Nothing read, nothing due, however long.
        let none = flow(6 << 20, 100, 0, now);
        assert_eq!(due(none, Refresh::Chrome, 100, late), None);
    }

    #[test]
    fn batched_credit_goes_at_8_kib_a_twelfth_or_the_rest_and_the_connection_beside_or_at_32_kib() {
        let now = Instant::now();
        let batched = |window, received: u32, read: u32| {
            due(
                flow(window, received, read, now),
                Refresh::Batched,
                received - read,
                now,
            )
        };
        assert_eq!(batched(32 << 10, 8 << 10, (8 << 10) - 1), None);
        assert_eq!(batched(32 << 10, 8 << 10, 8 << 10), Some(8 << 10));
        assert_eq!(batched(384 << 10, 32 << 10, (32 << 10) - 1), None);
        assert_eq!(batched(384 << 10, 32 << 10, 32 << 10), Some(32 << 10));
        assert_eq!(batched(16 << 10, 12 << 10, 4 << 10), Some(4 << 10));
        let connection = flow(1 << 20, 100, 100, now);
        assert_eq!(connection.unclaimed_connection(true, 0), Some(100));
        assert_eq!(connection.unclaimed_connection(false, 0), None);
        let alone = flow(256 << 10, 32 << 10, 32 << 10, now);
        assert_eq!(alone.unclaimed_connection(false, 0), Some(32 << 10));
        let short = flow(256 << 10, 32 << 10, (32 << 10) - 1, now);
        assert_eq!(short.unclaimed_connection(false, 0), None);
    }

    /// Firefox: 4 MiB read, or the window the peer has left at 96 KiB or
    /// less; not one byte short of either.
    #[test]
    fn firefox_credits_at_4_mib_or_96_kib_left() {
        let now = Instant::now();
        let window = 12 << 20;
        let short = flow(window, (4 << 20) - 1, (4 << 20) - 1, now);
        assert_eq!(due(short, Refresh::Firefox, 0, now), None);
        let at = flow(window, 4 << 20, 4 << 20, now);
        assert_eq!(due(at, Refresh::Firefox, 0, now), Some(4 << 20));
        let roomy = flow(256 << 10, (160 << 10) - 1, 1000, now);
        assert_eq!(due(roomy, Refresh::Firefox, 0, now), None);
        let nearly = flow(256 << 10, 160 << 10, 1000, now);
        assert_eq!(due(nearly, Refresh::Firefox, 0, now), Some(1000));
        // No time rule.
        let later = now + Duration::from_secs(60);
        assert_eq!(due(short, Refresh::Firefox, 0, later), None);
    }

    /// Past the limit of credit on receipt (section 14): a browser's credit
    /// goes once more of it is unclaimed than the peer has left, whatever
    /// the full window's rule; not at as much. Upstream's and x/net's rules
    /// are their own.
    #[test]
    fn past_the_limit_credit_goes_once_more_than_the_peer_has_left() {
        let now = Instant::now();
        // 15 MiB, 13 MiB of it received: the peer has 2 MiB left.
        let short = |read| {
            let mut f = flow(15 << 20, 13 << 20, read, now);
            f.check_short(Refresh::Chrome);
            f.unclaimed_capacity(Refresh::Chrome, 0)
        };
        assert_eq!(short(2 << 20), None, "as much as the peer has left");
        assert_eq!(short((2 << 20) + 1), Some((2 << 20) + 1));
        let mut firefox = flow(12 << 20, 6 << 20, 1, now);
        firefox.check_short(Refresh::Firefox);
        assert_eq!(firefox.unclaimed_capacity(Refresh::Firefox, 0), None);
        let mut firefox = flow(12 << 20, 8 << 20, 5 << 20, now);
        firefox.check_short(Refresh::Firefox);
        assert_eq!(
            firefox.unclaimed_capacity(Refresh::Firefox, 0),
            Some(5 << 20)
        );
        let mut half = flow(6 << 20, 4 << 20, (1 << 20) - 1, now);
        half.check_short(Refresh::Half);
        assert_eq!(half.unclaimed_capacity(Refresh::Half, 0), None);
    }

    /// Credit found due stays so until it goes; a target raised on purpose
    /// is due; upstream's and x/net's rules ignore all of it.
    #[test]
    fn due_credit_stays_until_it_goes() {
        let now = Instant::now();
        let mut flow = flow(6 << 20, (3 << 20) + 1, (3 << 20) + 1, now);
        flow.check_due(Refresh::Chrome, 0, now);
        // A later check that finds less does not take it back.
        flow.check_due(Refresh::Chrome, 1 << 30, now);
        assert!(flow.unclaimed_capacity(Refresh::Chrome, 0).is_some());
        flow.credited(now);
        assert_eq!(flow.unclaimed_capacity(Refresh::Chrome, 0), None);
        let mut target = FlowControl::new();
        target.assign_capacity(100).unwrap();
        assert_eq!(target.unclaimed_capacity(Refresh::Firefox, 0), None);
        target.grant();
        assert_eq!(target.unclaimed_capacity(Refresh::Firefox, 0), Some(100));
        // Upstream's half of what the window has left, untouched.
        let half = self::flow(6 << 20, 4 << 20, (1 << 20) - 1, now);
        assert_eq!(due(half, Refresh::Half, 0, now), None);
        let half = self::flow(6 << 20, 4 << 20, 1 << 20, now);
        assert_eq!(due(half, Refresh::Half, 0, now), Some(1 << 20));
        let eager = self::flow(6 << 20, 4096, 4096, now);
        assert_eq!(due(eager, Refresh::Eager, 0, now), Some(4096));
    }
}

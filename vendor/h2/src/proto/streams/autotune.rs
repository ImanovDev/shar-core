use super::store;
use crate::proto::{WindowSize, MAX_WINDOW_SIZE};
use crate::{GrowthBudget, ReceiveAutotune};

use std::time::Duration;
use tokio::time::Instant;

const RTT_FLOOR: Duration = Duration::from_millis(1);
const RTT_PROBE_AFTER: Duration = Duration::from_secs(10);
const RTT_SOFT_FOR: Duration = Duration::from_secs(3);
const RATE_ROUNDS: usize = 6;
const FLAT_ROUNDS: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Gain(u64, u64);

const STARTUP_GAIN: Gain = Gain(4, 1);
const STEADY_GAIN: Gain = Gain(9, 8);
const SOFT_GAIN: Gain = Gain(1, 1);
const SEND_GAIN: Gain = Gain(2, 1);
const LONGEST_CREDIT_LOOP: Gain = Gain(8, 1);
const LEAST_STREAM_WINDOW: WindowSize = 32 * 1024;

#[derive(Debug, Default)]
pub(super) struct PathModel {
    round_start: Option<Instant>,
    round_bytes: u64,
    round_held: WindowSize,
    gap: Option<(u64, Duration)>,
    held: WindowSize,
    rates: [u64; RATE_ROUNDS],
    next: usize,
    full_rate: u64,
    flat_rounds: u8,
    full: bool,
}

impl PathModel {
    pub(super) fn begin(&mut self, now: Instant) {
        self.round_start.get_or_insert(now);
    }

    fn deliver(
        &mut self,
        bytes: WindowSize,
        held: WindowSize,
        now: Instant,
        rtt: Duration,
    ) -> Option<u64> {
        let start = *self.round_start.get_or_insert(now);
        self.round_bytes += u64::from(bytes);
        self.round_held = self.round_held.max(held);
        let elapsed = now.saturating_duration_since(start);
        if elapsed < rtt {
            return None;
        }
        let (bytes, span) = match self.gap.take() {
            Some((bytes, span)) => (bytes + self.round_bytes, span + elapsed),
            None => (self.round_bytes, elapsed),
        };
        if elapsed >= rtt * 2 {
            self.gap = Some((self.round_bytes, elapsed));
        }
        let rate = u128::from(bytes) * 1_000_000_000 / span.as_nanos().max(1);
        self.rates[self.next] = rate.min(u128::from(u64::MAX)) as u64;
        self.next = (self.next + 1) % RATE_ROUNDS;
        self.round_start = Some(now);
        self.round_bytes = 0;
        self.held = std::mem::take(&mut self.round_held);
        let max = self.max_rate();
        if !self.full {
            if max > self.full_rate.saturating_add(self.full_rate / 4) {
                self.full_rate = max;
                self.flat_rounds = 0;
            } else {
                self.flat_rounds += 1;
                self.full = self.flat_rounds >= FLAT_ROUNDS;
            }
        }
        Some(max)
    }

    fn max_rate(&self) -> u64 {
        self.rates.iter().copied().max().unwrap_or(0)
    }

    fn gain(&self, soft: bool) -> Gain {
        match (self.full, soft) {
            (true, true) => SOFT_GAIN,
            (true, false) => STEADY_GAIN,
            (false, _) => STARTUP_GAIN,
        }
    }
}

fn window_for(rate: u64, rtt: Duration, Gain(num, den): Gain) -> WindowSize {
    let bytes =
        u128::from(rate) * rtt.as_nanos() / 1_000_000_000 * u128::from(num) / u128::from(den);
    bytes.min(u128::from(MAX_WINDOW_SIZE)) as WindowSize
}

#[derive(Debug, Default)]
pub(super) struct MinRtt {
    min: Option<Duration>,
    confirmed: Option<Instant>,
}

impl MinRtt {
    pub(super) fn sample(&mut self, rtt: Duration, now: Instant) {
        let min = self.min.map_or(rtt, |min| min.min(rtt));
        if rtt <= min + min / 8 {
            self.confirmed = Some(now);
        }
        self.min = Some(min);
    }

    pub(super) fn probed(&mut self, rtt: Duration, now: Instant) {
        self.min = Some(rtt);
        self.confirmed = Some(now);
    }

    pub(super) fn probe_due(&self, now: Instant) -> bool {
        self.unconfirmed_for(now) >= RTT_PROBE_AFTER + RTT_SOFT_FOR
    }

    fn sized_since(&self, bound: Option<Instant>) -> bool {
        bound.map_or(false, |at| {
            self.confirmed.map_or(true, |confirmed| at >= confirmed)
        })
    }

    fn soft(&self, now: Instant) -> bool {
        let unconfirmed = self.unconfirmed_for(now);
        unconfirmed >= RTT_PROBE_AFTER && unconfirmed < RTT_PROBE_AFTER + RTT_SOFT_FOR
    }

    fn unconfirmed_for(&self, now: Instant) -> Duration {
        self.confirmed
            .map_or(Duration::ZERO, |at| now.saturating_duration_since(at))
    }

    fn min(&self) -> Option<Duration> {
        self.min.map(|rtt| rtt.max(RTT_FLOOR))
    }
}

#[derive(Debug)]
pub(super) struct Autotune {
    max_window: WindowSize,
    budget: GrowthBudget,
    held: usize,
    rtt: MinRtt,
    bound: Option<Instant>,
    connection: PathModel,
}

impl Autotune {
    pub(super) fn new(config: &ReceiveAutotune) -> Self {
        Autotune {
            max_window: config.max_window(),
            budget: config.budget().clone(),
            held: 0,
            rtt: MinRtt::default(),
            bound: None,
            connection: PathModel::default(),
        }
    }

    pub(super) fn rtt_sample(&mut self, rtt: Duration, now: Instant) {
        self.rtt.sample(rtt, now);
    }

    pub(super) fn rtt_probed(&mut self, rtt: Duration, now: Instant) {
        self.rtt.probed(rtt, now);
    }

    pub(super) fn rtt_probe_due(&self, now: Instant) -> bool {
        self.rtt.sized_since(self.bound) && self.rtt.probe_due(now)
    }

    pub(super) fn stream_window(
        &mut self,
        model: &mut PathModel,
        initial: WindowSize,
        (read, unclaimed): (WindowSize, WindowSize),
        now: Instant,
    ) -> Option<WindowSize> {
        let rtt = self.rtt.min()?;
        let rate = model.deliver(read, unclaimed, now, rtt)?;
        let gain = model.gain(self.rtt.soft(now));
        let window = window_for(rate, rtt, gain).saturating_add(model.held);
        let least = initial.min(LEAST_STREAM_WINDOW);
        if model.full && window > least {
            self.bound = Some(now);
        }
        Some(window.clamp(least, initial.max(self.max_window)))
    }

    pub(super) fn connection_window(
        &mut self,
        credited: WindowSize,
        now: Instant,
    ) -> Option<WindowSize> {
        let rtt = self.rtt.min()?;
        let rate = self.connection.deliver(credited, 0, now, rtt)?;
        Some(window_for(rate, rtt, STARTUP_GAIN).min(self.connection_limit()))
    }

    pub(super) fn grow(&mut self, want: WindowSize) -> WindowSize {
        let got = self.budget.take(want as usize);
        self.held += got;
        got as WindowSize
    }

    pub(super) fn give_back(&mut self, bytes: WindowSize) {
        self.held -= bytes as usize;
        self.budget.put(bytes as usize);
    }

    fn connection_limit(&self) -> WindowSize {
        let limit = (self.max_window as usize).saturating_add(self.budget.size());
        limit.min(MAX_WINDOW_SIZE as usize) as WindowSize
    }
}

impl Drop for Autotune {
    fn drop(&mut self) {
        self.budget.put(self.held);
    }
}

#[derive(Debug)]
pub(super) struct SendCap {
    floor: WindowSize,
    budget: Option<GrowthBudget>,
    rtt: MinRtt,
    bound: Option<Instant>,
}

impl SendCap {
    pub(super) fn new(floor: WindowSize, growth: Option<WindowSize>) -> Self {
        SendCap {
            floor,
            budget: growth.map(|bytes| GrowthBudget::new(bytes as usize)),
            rtt: MinRtt::default(),
            bound: None,
        }
    }

    fn cap(&self, stream: &store::Ptr) -> WindowSize {
        match self.budget {
            Some(_) => self.floor.saturating_add(stream.send_growth),
            None => self.floor.max(stream.send_cap),
        }
    }

    fn fund(&self, stream: &mut store::Ptr) {
        let Some(budget) = &self.budget else {
            return;
        };
        let want = stream.send_cap.saturating_sub(self.floor);
        if want > stream.send_growth {
            stream.send_growth += budget.take((want - stream.send_growth) as usize) as WindowSize;
        } else {
            budget.put((stream.send_growth - want) as usize);
            stream.send_growth = want;
        }
    }

    pub(super) fn release(&self, stream: &mut store::Ptr) {
        if let Some(budget) = &self.budget {
            budget.put(std::mem::take(&mut stream.send_growth) as usize);
        }
    }

    pub(super) fn rtt_sample(&mut self, rtt: Duration, now: Instant) {
        self.rtt.sample(rtt, now);
    }

    pub(super) fn rtt_probed(&mut self, rtt: Duration, now: Instant) {
        self.rtt.probed(rtt, now);
    }

    pub(super) fn rtt_probe_due(&self, now: Instant) -> bool {
        self.rtt.sized_since(self.bound) && self.rtt.probe_due(now)
    }

    pub(super) fn capped(&mut self, stream: &store::Ptr, now: Instant) {
        if stream.send_model.full {
            self.bound = Some(now);
        }
    }

    pub(super) fn room(&self, stream: &store::Ptr) -> WindowSize {
        let cap = i64::from(self.cap(stream));
        let assigned = i64::from(stream.send_flow.available().as_size());
        (cap - stream.send_unacked - assigned).clamp(0, i64::from(MAX_WINDOW_SIZE)) as WindowSize
    }

    pub(super) fn sent(&self, stream: &mut store::Ptr, len: WindowSize, now: Instant) {
        stream.send_unacked += i64::from(len);
        stream.send_model.begin(now);
    }

    pub(super) fn credited(&self, stream: &mut store::Ptr, credit: WindowSize, now: Instant) {
        let acked = i64::from(credit).min(stream.send_unacked.max(0)) as WindowSize;
        stream.send_unacked -= i64::from(credit);
        let Some(rtt) = self.rtt.min() else {
            return;
        };
        let Some(rate) = stream.send_model.deliver(acked, 0, now, rtt) else {
            return;
        };
        let model = window_for(rate, rtt, SEND_GAIN);
        let cap = self.cap(stream);
        let limited = std::mem::take(&mut stream.send_limited)
            && !stream.send_model.full
            && model < cap
            && window_for(rate, rtt, LONGEST_CREDIT_LOOP) >= cap;
        if rate < stream.send_paid / 2 {
            stream.send_cap = model;
            stream.send_paid = rate;
        } else if limited && rate >= stream.send_paid.saturating_add(stream.send_paid / 4) {
            let doubled = cap.saturating_mul(2);
            stream.send_cap = model.max(doubled.min(MAX_WINDOW_SIZE));
            stream.send_paid = rate;
        } else {
            stream.send_cap = stream.send_cap.max(model);
        }
        self.fund(stream);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTT: Duration = Duration::from_millis(50);

    fn autotune(max: WindowSize, budget: &GrowthBudget) -> Autotune {
        let mut tune = Autotune::new(&ReceiveAutotune::new(max, budget.clone()));
        tune.rtt_sample(RTT, Instant::now());
        tune
    }

    #[test]
    fn a_round_lasts_a_min_rtt_and_the_window_holds_four_rounds_until_the_rate_stops_rising() {
        let budget = GrowthBudget::new(1 << 30);
        let mut tune = autotune(1 << 30, &budget);
        let mut model = PathModel::default();
        let mut now = Instant::now();
        model.begin(now);
        assert_eq!(tune.stream_window(&mut model, 65535, (65535, 0), now), None);
        now += RTT - Duration::from_millis(1);
        assert_eq!(tune.stream_window(&mut model, 65535, (1, 0), now), None);
        now += Duration::from_millis(1);
        let grown = tune.stream_window(&mut model, 65535, (0, 0), now);
        assert_eq!(grown, Some(4 * 65536));
        for _ in 1..FLAT_ROUNDS {
            now += RTT;
            let window = tune
                .stream_window(&mut model, 65535, (65536, 0), now)
                .unwrap();
            assert!(window >= 2 * 65535, "{window}");
        }
        now += RTT;
        let steady = tune.stream_window(&mut model, 65535, (65536, 0), now);
        assert_eq!(steady, Some(65536 * 9 / 8));
    }

    #[test]
    fn a_rate_that_keeps_rising_keeps_the_startup_gain() {
        let budget = GrowthBudget::new(1 << 30);
        let mut tune = autotune(1 << 30, &budget);
        let mut model = PathModel::default();
        let mut now = Instant::now();
        model.begin(now);
        let mut read = 65536;
        for _ in 0..5 {
            now += RTT;
            let window = tune
                .stream_window(&mut model, 65535, (read, 0), now)
                .unwrap();
            assert_eq!(window, read * 4);
            read = window;
        }
    }

    #[test]
    fn a_slow_or_idle_reader_falls_to_the_least_window_once_its_fast_rounds_age_out() {
        let budget = GrowthBudget::new(1 << 30);
        let mut tune = autotune(1 << 30, &budget);
        let mut model = PathModel::default();
        let mut now = Instant::now();
        model.begin(now);
        now += RTT;
        assert!(
            tune.stream_window(&mut model, 65535, (1 << 20, 0), now)
                .unwrap()
                > 65535
        );
        for _ in 0..RATE_ROUNDS - 1 {
            now += RTT * 20;
            assert!(
                tune.stream_window(&mut model, 65535, (100, 0), now)
                    .unwrap()
                    > 65535
            );
        }
        now += RTT * 20;
        assert_eq!(
            tune.stream_window(&mut model, 65535, (100, 0), now),
            Some(LEAST_STREAM_WINDOW)
        );
    }

    #[test]
    fn a_window_below_the_initial_one_follows_the_rate_down_to_32_kib() {
        let budget = GrowthBudget::new(1 << 30);
        let mut tune = autotune(1 << 30, &budget);
        let mut model = PathModel::default();
        let mut now = Instant::now();
        model.begin(now);
        let mut window = 0;
        for _ in 0..FLAT_ROUNDS + 1 {
            now += RTT;
            window = tune
                .stream_window(&mut model, 65535, (40_000, 0), now)
                .unwrap();
        }
        assert_eq!(window, 45_000);
        assert_eq!(
            tune.stream_window(&mut model, 16_384, (40_000, 0), now + RTT),
            Some(45_000)
        );
        let mut slow = PathModel::default();
        slow.begin(now);
        for _ in 0..FLAT_ROUNDS + 1 {
            now += RTT;
            window = tune
                .stream_window(&mut slow, 65535, (10_000, 0), now)
                .unwrap();
        }
        assert_eq!(window, LEAST_STREAM_WINDOW);
        assert_eq!(
            tune.stream_window(&mut slow, 16_384, (10_000, 0), now + RTT),
            Some(16_384)
        );
    }

    #[test]
    fn a_burst_after_a_gap_is_measured_over_the_gap_too() {
        let budget = GrowthBudget::new(1 << 30);
        let mut tune = autotune(1 << 30, &budget);
        let mut model = PathModel::default();
        let mut now = Instant::now();
        model.begin(now);
        for _ in 0..FLAT_ROUNDS + 1 {
            now += RTT;
            tune.stream_window(&mut model, 65535, (10_000, 0), now);
        }
        now += RTT * 12;
        tune.stream_window(&mut model, 65535, (10_000, 0), now);
        now += RTT;
        let burst = tune.stream_window(&mut model, 65535, (120_000, 0), now);
        assert_eq!(burst, Some(LEAST_STREAM_WINDOW));
        now += RTT;
        let next = tune.stream_window(&mut model, 65535, (120_000, 0), now);
        assert_eq!(next, Some(135_000));
    }

    #[test]
    fn credit_the_reader_holds_back_is_added_to_the_window() {
        let budget = GrowthBudget::new(1 << 30);
        let mut tune = autotune(1 << 30, &budget);
        let mut model = PathModel::default();
        let mut now = Instant::now();
        model.begin(now);
        assert_eq!(
            tune.stream_window(&mut model, 65535, (30_000, 30_000), now),
            None
        );
        now += RTT;
        let window = tune.stream_window(&mut model, 65535, (35_536, 5_000), now);
        assert_eq!(window, Some(4 * 65536 + 30_000));
    }

    #[test]
    fn without_an_rtt_nothing_grows() {
        let budget = GrowthBudget::new(1 << 20);
        let mut tune = Autotune::new(&ReceiveAutotune::new(1 << 20, budget));
        let now = Instant::now();
        let mut model = PathModel::default();
        model.begin(now);
        let later = now + Duration::from_secs(1);
        assert_eq!(
            tune.stream_window(&mut model, 65535, (65535, 0), later),
            None
        );
    }

    #[test]
    fn growth_stops_at_the_maximum_window() {
        let budget = GrowthBudget::new(1 << 30);
        let mut tune = autotune(300_000, &budget);
        let mut model = PathModel::default();
        let now = Instant::now();
        model.begin(now);
        let grown = tune.stream_window(&mut model, 65535, (1 << 24, 0), now + RTT);
        assert_eq!(grown, Some(300_000));
    }

    #[test]
    fn the_min_rtt_falls_with_any_sample_and_rises_only_by_a_probe() {
        let mut rtt = MinRtt::default();
        let start = Instant::now();
        assert!(!rtt.probe_due(start + RTT_PROBE_AFTER * 10));
        rtt.sample(RTT * 2, start);
        rtt.sample(RTT, start + Duration::from_secs(1));
        assert_eq!(rtt.min(), Some(RTT));
        rtt.sample(RTT * 6, start + Duration::from_secs(2));
        assert_eq!(rtt.min(), Some(RTT));
        rtt.probed(RTT * 6, start + Duration::from_secs(3));
        assert_eq!(rtt.min(), Some(RTT * 6));
        rtt.sample(RTT * 3, start + Duration::from_secs(4));
        assert_eq!(rtt.min(), Some(RTT * 3));
        rtt.sample(Duration::from_micros(30), start + Duration::from_secs(5));
        assert_eq!(rtt.min(), Some(RTT_FLOOR));
    }

    #[test]
    fn a_probe_is_due_once_no_sample_came_near_the_min_for_a_while() {
        let mut rtt = MinRtt::default();
        let start = Instant::now();
        rtt.sample(RTT, start);
        rtt.sample(RTT * 9 / 8, start + RTT_PROBE_AFTER / 2);
        let confirmed = start + RTT_PROBE_AFTER / 2;
        for i in 1..20 {
            rtt.sample(RTT * 5 / 4, confirmed + Duration::from_millis(500 * i));
        }
        let due = confirmed + RTT_PROBE_AFTER + RTT_SOFT_FOR;
        assert!(!rtt.soft(confirmed + RTT_PROBE_AFTER - Duration::from_millis(1)));
        assert!(rtt.soft(confirmed + RTT_PROBE_AFTER));
        assert!(!rtt.probe_due(due - Duration::from_millis(1)));
        assert!(!rtt.soft(due));
        assert!(rtt.probe_due(due));
        rtt.probed(RTT * 5 / 4, due);
        assert!(!rtt.probe_due(due + RTT_PROBE_AFTER + RTT_SOFT_FOR - Duration::from_millis(1)));
    }

    #[test]
    fn a_sample_near_the_min_in_the_soft_spell_spares_the_probe() {
        let mut rtt = MinRtt::default();
        let start = Instant::now();
        rtt.sample(RTT, start);
        let soft = start + RTT_PROBE_AFTER + Duration::from_secs(1);
        assert!(rtt.soft(soft));
        rtt.sample(RTT * 9 / 8, soft);
        assert!(!rtt.soft(soft));
        assert!(!rtt.probe_due(start + RTT_PROBE_AFTER + RTT_SOFT_FOR));
    }

    #[test]
    fn in_the_soft_spell_a_steady_window_holds_one_round_of_its_rate() {
        let budget = GrowthBudget::new(1 << 30);
        let mut tune = autotune(1 << 30, &budget);
        let start = Instant::now();
        let mut model = PathModel::default();
        model.begin(start);
        let mut now = start;
        let mut window = None;
        for _ in 0..FLAT_ROUNDS + 1 {
            now += RTT;
            window = tune.stream_window(&mut model, 65535, (80_000, 0), now);
        }
        assert_eq!(window, Some(90_000));
        now = start + RTT_PROBE_AFTER;
        window = tune.stream_window(&mut model, 65535, (80_000, 0), now);
        assert_eq!(window, Some(80_000));
        now = start + RTT_PROBE_AFTER + RTT_SOFT_FOR;
        window = tune.stream_window(&mut model, 65535, (80_000, 0), now);
        assert_eq!(window, Some(90_000));
    }

    #[test]
    fn only_a_steady_window_its_rate_sized_since_the_min_was_confirmed_makes_a_probe_due() {
        let budget = GrowthBudget::new(1 << 30);
        let mut tune = autotune(1 << 30, &budget);
        let start = Instant::now();
        let due = start + RTT_PROBE_AFTER + RTT_SOFT_FOR;
        let mut model = PathModel::default();
        model.begin(start);
        let mut now = start;
        for _ in 0..FLAT_ROUNDS {
            now += RTT;
            tune.stream_window(&mut model, 65535, (1 << 20, 0), now);
        }
        assert!(!tune.rtt_probe_due(due));
        now += RTT;
        tune.stream_window(&mut model, 65535, (1 << 20, 0), now);
        assert!(tune.rtt_probe_due(due));
        tune.rtt_probed(RTT, due);
        let mut slow = PathModel::default();
        slow.begin(due);
        now = due;
        for _ in 0..FLAT_ROUNDS + 2 {
            now += RTT;
            let window = tune.stream_window(&mut slow, 65535, (100, 0), now);
            assert_eq!(window, Some(LEAST_STREAM_WINDOW));
        }
        assert!(!tune.rtt_probe_due(due + RTT_PROBE_AFTER + RTT_SOFT_FOR));
    }

    #[test]
    fn growth_comes_from_the_budget_and_returns_on_drop() {
        let budget = GrowthBudget::new(200_000);
        let mut tune = autotune(1 << 20, &budget);
        assert_eq!(tune.grow(150_000), 150_000);
        assert_eq!(tune.grow(150_000), 50_000);
        assert_eq!(budget.available(), 0);
        tune.give_back(1000);
        assert_eq!(budget.available(), 1000);
        drop(tune);
        assert_eq!(budget.available(), 200_000);
    }

    #[test]
    fn the_connection_window_holds_four_rounds_up_to_the_maximum_and_budget() {
        let budget = GrowthBudget::new(1 << 20);
        let mut tune = autotune(1 << 20, &budget);
        let now = Instant::now();
        tune.connection.begin(now);
        assert_eq!(tune.connection_window(500_000, now + RTT), Some(2_000_000));
        let flood = tune.connection_window(1 << 30, now + RTT * 2);
        assert_eq!(flood, Some(2 << 20));
    }
}

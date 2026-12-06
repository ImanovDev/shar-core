//! Load balancers (`random`, `roundRobin`, `leastPing`, `leastLoad`) and background
//! `Observatory` / `BurstObservatory` HTTP probe workers.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use sc_types::config::{
    BalancerConfig, BalancerCostEntry, BurstObservatoryConfig, ObservatoryConfig,
};
use sc_types::stats::{OutboundTelemetry, monotonic_ms};
use sc_types::{ScError, OutboundHandler, Result, TargetAddr};
use parking_lot::RwLock;
use rand::Rng;
use regex::{Regex, RegexBuilder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use url::Url;

const UNTESTED_DELAY_MS: u64 = 99_999_999;
const DEFAULT_FAIL_PENALTY_MS: u64 = 5_000;
const MAX_CONCURRENT_OBSERVATORY_PROBES: usize = 6;

#[derive(Clone, Debug)]
pub struct NodeObservation {
    pub alive: bool,
    pub delay_ms: u64,
    pub deviation_ms: u64,
    pub fail_count: usize,
    pub all_count: usize,
    pub updated_at: Instant,
    pub updated_mono_ms: u64,
}

#[derive(Default)]
struct RollingHistory {
    samples: VecDeque<(Instant, Option<u64>)>,
    snapshot: Option<NodeObservation>,
}

/// Thread-safe health & RTT table shared between `Observatory` tasks and `Balancer`s.
#[derive(Default)]
pub struct ObservatoryTable {
    entries: RwLock<HashMap<String, RollingHistory>>,
}

impl ObservatoryTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Directly set observation status for an outbound tag (used by single-shot observatory and tests).
    pub fn set_status(&self, tag: &str, alive: bool, delay_ms: u64) {
        let now = Instant::now();
        let mono_ms = monotonic_ms();
        let mut guard = self.entries.write();
        let entry = guard.entry(tag.to_string()).or_default();
        let d = if alive { delay_ms } else { UNTESTED_DELAY_MS };
        entry.snapshot = Some(NodeObservation {
            alive,
            delay_ms: d,
            deviation_ms: if alive { d / 2 } else { UNTESTED_DELAY_MS },
            fail_count: usize::from(!alive),
            all_count: 1,
            updated_at: now,
            updated_mono_ms: mono_ms,
        });
    }

    /// Append a rolling burst-observatory sample (`Some(rtt_ms)` on success, `None` on failure)
    /// and recompute statistics, immediately marking the node dead (`alive = false`) when the
    /// latest probe failed and penalizing failed samples in the rolling window.
    pub fn record_sample(
        &self,
        tag: &str,
        rtt_ms: Option<u64>,
        max_samples: usize,
        validity: Duration,
    ) {
        self.record_sample_with_penalty(
            tag,
            rtt_ms,
            max_samples,
            validity,
            DEFAULT_FAIL_PENALTY_MS,
        );
    }

    pub fn record_sample_with_penalty(
        &self,
        tag: &str,
        rtt_ms: Option<u64>,
        max_samples: usize,
        validity: Duration,
        fail_penalty_ms: u64,
    ) {
        let now = Instant::now();
        let mono_ms = monotonic_ms();
        let cap = max_samples.max(1);
        let penalty_f64 = fail_penalty_ms.max(1_000) as f64;

        let mut guard = self.entries.write();
        let hist = guard.entry(tag.to_string()).or_default();
        while let Some(&(ts, _)) = hist.samples.front() {
            if now.saturating_duration_since(ts) > validity {
                hist.samples.pop_front();
            } else {
                break;
            }
        }
        if hist.samples.len() >= cap {
            hist.samples.pop_front();
        }
        hist.samples.push_back((now, rtt_ms));

        let mut ok_count = 0usize;
        let mut fails = 0usize;
        let mut penalized_values: Vec<f64> = Vec::with_capacity(hist.samples.len());
        for &(_, s) in &hist.samples {
            match s {
                Some(ms) => {
                    ok_count += 1;
                    penalized_values.push(ms as f64);
                }
                None => {
                    fails += 1;
                    penalized_values.push(penalty_f64);
                }
            }
        }
        let all = ok_count + fails;
        // Immediately mark node dead if the most recent probe failed so traffic never sticks
        // to a dead node while older successes remain in the rolling sampling window!
        let alive = rtt_ms.is_some() && ok_count > 0;

        let (delay_ms, deviation_ms) = if ok_count == 0 {
            (UNTESTED_DELAY_MS, UNTESTED_DELAY_MS)
        } else {
            let n = penalized_values.len() as f64;
            let sum: f64 = penalized_values.iter().sum();
            let avg = sum / n;
            let dev = if penalized_values.len() == 1 {
                avg / 2.0
            } else {
                let var = penalized_values
                    .iter()
                    .map(|&x| {
                        let diff = x - avg;
                        diff * diff
                    })
                    .sum::<f64>()
                    / n;
                var.sqrt()
            };
            (avg.round() as u64, dev.round() as u64)
        };

        hist.snapshot = Some(NodeObservation {
            alive,
            delay_ms,
            deviation_ms,
            fail_count: fails,
            all_count: all,
            updated_at: now,
            updated_mono_ms: mono_ms,
        });
    }

    pub fn get(&self, tag: &str) -> Option<NodeObservation> {
        self.entries
            .read()
            .get(tag)
            .and_then(|h| h.snapshot.clone())
    }

    pub fn all_snapshots(&self) -> Vec<(String, NodeObservation)> {
        let guard = self.entries.read();
        let mut out: Vec<(String, NodeObservation)> = guard
            .iter()
            .filter_map(|(k, h)| h.snapshot.as_ref().map(|s| (k.clone(), s.clone())))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrategyKind {
    Random,
    RoundRobin,
    LeastPing,
    LeastLoad,
}

impl StrategyKind {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("roundrobin") => Self::RoundRobin,
            Some("leastping") => Self::LeastPing,
            Some("leastload") => Self::LeastLoad,
            _ => Self::Random,
        }
    }
}

/// Returns `true` if `tag` is a reserved content-filter or routing-profile blackhole tag
/// (`*-block` / `*-blackhole`) that must NEVER be selected as a proxy candidate by any `Balancer`.
pub fn is_reserved_block_tag(tag: &str) -> bool {
    let lower = tag.trim().to_ascii_lowercase();
    lower.ends_with("-block") || lower.ends_with("-blackhole")
}

/// Returns `true` if `tag` is a synthetic untagged placeholder or well-known non-proxy system tag
/// (`blackhole`/`block`/`direct`/`freedom`/`dns`/`loopback`) excluded from catch-all `selector: [""]`.
pub fn is_system_non_proxy_tag(tag: &str) -> bool {
    tag.starts_with("__default")
        || is_reserved_block_tag(tag)
        || matches!(
            tag,
            "block"
                | "blackhole"
                | "direct"
                | "freedom"
                | "routing-profile-direct"
                | "zz-routing-profile-direct"
                | "dns"
                | "dns-out"
                | "loopback"
        )
}

pub struct Balancer {
    tag: String,
    candidates: Vec<String>,
    weights: HashMap<String, f64>,
    max_rtt_ms: Option<u64>,
    tolerance: Option<f64>,
    expected: usize,
    baselines_ms: Vec<u64>,
    fallback_tag: Option<String>,
    strategy: StrategyKind,
    rr_index: AtomicUsize,
    observatory: Arc<ObservatoryTable>,
    telemetries: HashMap<String, Arc<OutboundTelemetry>>,
}

impl Balancer {
    pub fn new(
        cfg: &BalancerConfig,
        all_outbound_tags: &[String],
        observatory: Arc<ObservatoryTable>,
    ) -> Self {
        Self::from_config_filtered(cfg, all_outbound_tags, observatory, |tag, is_catch_all| {
            if tag.is_empty() || tag.starts_with("__default") || is_reserved_block_tag(tag) {
                return false;
            }
            if is_catch_all && is_system_non_proxy_tag(tag) {
                return false;
            }
            true
        })
    }

    pub fn from_config_with_handlers(
        cfg: &BalancerConfig,
        all_outbound_tags: &[String],
        outbounds: &HashMap<String, Arc<dyn OutboundHandler>>,
        observatory: Arc<ObservatoryTable>,
    ) -> Self {
        Self::from_config_filtered(cfg, all_outbound_tags, observatory, |tag, is_catch_all| {
            if tag.is_empty() || tag.starts_with("__default") || is_reserved_block_tag(tag) {
                return false;
            }
            if let Some(h) = outbounds.get(tag) {
                let proto = h.protocol_name().trim().to_ascii_lowercase();
                if matches!(proto.as_str(), "blackhole" | "block" | "dns" | "loopback") {
                    return false;
                }
                if is_catch_all
                    && (h.is_ignored_for_health()
                        || matches!(proto.as_str(), "freedom" | "direct")
                        || is_system_non_proxy_tag(tag))
                {
                    return false;
                }
            } else if is_catch_all && is_system_non_proxy_tag(tag) {
                return false;
            }
            true
        })
    }

    fn from_config_filtered<F>(
        cfg: &BalancerConfig,
        all_outbound_tags: &[String],
        observatory: Arc<ObservatoryTable>,
        mut allow: F,
    ) -> Self
    where
        F: FnMut(&str, bool) -> bool,
    {
        let mut candidates: Vec<String> = all_outbound_tags
            .iter()
            .filter(|tag| {
                cfg.selector
                    .iter()
                    .any(|prefix| allow(tag, prefix.is_empty()) && tag.starts_with(prefix.as_str()))
            })
            .cloned()
            .collect();
        candidates.sort();
        candidates.dedup();

        let strategy = StrategyKind::parse(cfg.strategy.as_ref().map(|s| s.strategy_type.as_str()));
        let settings = cfg.strategy.as_ref().and_then(|s| s.settings.as_ref());
        let weights = settings
            .map(|st| resolve_candidate_weights(&candidates, &st.costs))
            .unwrap_or_default();
        let max_rtt_ms = settings
            .and_then(|st| st.max_rtt.as_deref())
            .and_then(parse_go_duration)
            .map(|d| d.as_millis() as u64)
            .filter(|&ms| ms > 0);
        let tolerance = settings
            .and_then(|st| st.tolerance)
            .filter(|t| t.is_finite() && *t > 0.0)
            .map(|t| t.clamp(0.0, 1.0));
        let expected = settings.and_then(|st| st.expected).unwrap_or(0);
        let baselines_ms = settings
            .map(|st| {
                st.baselines
                    .iter()
                    .filter_map(|b| parse_go_duration(b))
                    .map(|d| d.as_millis() as u64)
                    .filter(|&ms| ms > 0)
                    .collect()
            })
            .unwrap_or_default();
        let fallback_tag = cfg.fallback_tag.clone().filter(|s| !s.is_empty());

        Self {
            tag: cfg.tag.clone(),
            candidates,
            weights,
            max_rtt_ms,
            tolerance,
            expected,
            baselines_ms,
            fallback_tag,
            strategy,
            rr_index: AtomicUsize::new(0),
            observatory,
            telemetries: HashMap::new(),
        }
    }

    pub fn with_telemetries(
        mut self,
        telemetries: HashMap<String, Arc<OutboundTelemetry>>,
    ) -> Self {
        self.telemetries = telemetries;
        self
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn candidates(&self) -> &[String] {
        &self.candidates
    }

    pub fn pick(&self) -> Option<String> {
        if self.candidates.is_empty() {
            return self.fallback_tag.clone();
        }

        let selected = match self.strategy {
            StrategyKind::Random => self.pick_random(),
            StrategyKind::RoundRobin => self.pick_round_robin(),
            StrategyKind::LeastPing => self.pick_least_ping(),
            StrategyKind::LeastLoad => self.pick_least_load(),
        };

        selected.or_else(|| self.fallback_tag.clone())
    }

    fn is_passively_degraded(&self, tag: &str, obs: Option<&NodeObservation>) -> bool {
        let Some(tel) = self.telemetries.get(tag) else {
            return false;
        };
        let last_read = tel.last_read_epoch_ms.load(Ordering::Relaxed);
        let last_ok_probe = obs.filter(|o| o.alive).map_or(0, |o| o.updated_mono_ms);

        if tel.has_issues.load(Ordering::Acquire) {
            let issues = tel.recent_issues(60_000);
            if issues.iter().any(|ev| {
                ev.at_ms >= last_read && (last_ok_probe == 0 || ev.at_ms >= last_ok_probe)
            }) {
                return true;
            }
        }

        tel.dials_failed.load(Ordering::Relaxed) > 0 && last_read == 0 && last_ok_probe == 0
    }

    fn alive_or_unprobed_candidates(&self) -> Vec<&String> {
        let mut healthy: Vec<&String> = Vec::new();
        let mut degraded_alive: Vec<&String> = Vec::new();

        for tag in &self.candidates {
            let obs = self.observatory.get(tag);
            let is_alive = obs.as_ref().is_none_or(|o| o.alive);
            if is_alive {
                if self.is_passively_degraded(tag, obs.as_ref()) {
                    degraded_alive.push(tag);
                } else {
                    healthy.push(tag);
                }
            }
        }

        if !healthy.is_empty() {
            return healthy;
        }
        if !degraded_alive.is_empty() {
            return degraded_alive;
        }
        if self.fallback_tag.is_none() {
            self.candidates.iter().collect()
        } else {
            Vec::new()
        }
    }

    fn pick_random(&self) -> Option<String> {
        let pool = self.alive_or_unprobed_candidates();
        if pool.is_empty() {
            return None;
        }
        let idx = rand::thread_rng().gen_range(0..pool.len());
        Some(pool[idx].clone())
    }

    fn pick_round_robin(&self) -> Option<String> {
        let pool = self.alive_or_unprobed_candidates();
        if pool.is_empty() {
            return None;
        }
        let n = self.rr_index.fetch_add(1, Ordering::Relaxed);
        Some(pool[n % pool.len()].clone())
    }

    fn pick_least_ping(&self) -> Option<String> {
        let mut best_healthy: Option<(&String, u64)> = None;
        let mut best_degraded: Option<(&String, u64)> = None;
        let mut unprobed_healthy: Option<&String> = None;
        let mut unprobed_any: Option<&String> = None;
        let mut any_probed = false;

        for tag in &self.candidates {
            match self.observatory.get(tag) {
                Some(obs) => {
                    any_probed = true;
                    if obs.alive && obs.delay_ms < UNTESTED_DELAY_MS {
                        let degraded = self.is_passively_degraded(tag, Some(&obs));
                        let slot = if degraded {
                            &mut best_degraded
                        } else {
                            &mut best_healthy
                        };
                        match *slot {
                            None => *slot = Some((tag, obs.delay_ms)),
                            Some((_, cur_ms)) if obs.delay_ms < cur_ms => {
                                *slot = Some((tag, obs.delay_ms));
                            }
                            _ => {}
                        }
                    }
                }
                None => {
                    if unprobed_any.is_none() {
                        unprobed_any = Some(tag);
                    }
                    if unprobed_healthy.is_none() && !self.is_passively_degraded(tag, None) {
                        unprobed_healthy = Some(tag);
                    }
                }
            }
        }

        if let Some((tag, _)) = best_healthy {
            return Some(tag.clone());
        }

        // While some nodes are not probed yet and earlier probed node(s) failed (or before any probe
        // finishes when no fallbackTag is configured), return an unprobed node instead of `None`!
        let unprobed_pick = unprobed_healthy.or(unprobed_any);
        if let Some(tag) = unprobed_pick
            && (self.fallback_tag.is_none() || any_probed)
        {
            return Some(tag.clone());
        }

        if let Some((tag, _)) = best_degraded {
            return Some(tag.clone());
        }

        None
    }

    fn pick_least_load(&self) -> Option<String> {
        #[derive(Clone)]
        struct ScoredNode<'a> {
            tag: &'a String,
            obs: NodeObservation,
            degraded: bool,
            dev_cost_ms: f64,
        }

        let mut all_alive: Vec<ScoredNode<'_>> = Vec::new();
        let mut unprobed_healthy: Option<&String> = None;
        let mut unprobed_any: Option<&String> = None;
        let mut any_probed = false;

        for tag in &self.candidates {
            match self.observatory.get(tag) {
                Some(obs) => {
                    any_probed = true;
                    if obs.alive && obs.delay_ms < UNTESTED_DELAY_MS {
                        let cost = self
                            .weights
                            .get(tag)
                            .copied()
                            .filter(|&w| w > 0.0)
                            .unwrap_or(1.0);
                        // Xray LeastLoad weight formula: `deviation * cost.sqrt()`
                        let dev_cost_ms = (obs.deviation_ms as f64) * cost.sqrt();
                        let degraded = self.is_passively_degraded(tag, Some(&obs));
                        all_alive.push(ScoredNode {
                            tag,
                            obs,
                            degraded,
                            dev_cost_ms,
                        });
                    }
                }
                None => {
                    if unprobed_any.is_none() {
                        unprobed_any = Some(tag);
                    }
                    if unprobed_healthy.is_none() && !self.is_passively_degraded(tag, None) {
                        unprobed_healthy = Some(tag);
                    }
                }
            }
        }

        let mut qualified: Vec<ScoredNode<'_>> = all_alive
            .iter()
            .filter(|n| {
                if let Some(max_ms) = self.max_rtt_ms
                    && n.obs.delay_ms >= max_ms
                {
                    return false;
                }
                if let Some(tol) = self.tolerance
                    && n.obs.all_count > 0
                    && ((n.obs.fail_count as f64) / (n.obs.all_count as f64)) > tol
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect();

        // Prefer non-degraded nodes whenever at least one healthy node passed qualification.
        if qualified.iter().any(|n| !n.degraded) {
            qualified.retain(|n| !n.degraded);
        }

        if qualified.is_empty() && self.fallback_tag.is_none() {
            qualified = all_alive;
        }

        if qualified.is_empty() {
            let unprobed_pick = unprobed_healthy.or(unprobed_any);
            if let Some(tag) = unprobed_pick
                && (self.fallback_tag.is_none() || any_probed)
            {
                return Some(tag.clone());
            }
            return None;
        }

        qualified.sort_by(|a, b| {
            a.degraded
                .cmp(&b.degraded)
                .then_with(|| a.dev_cost_ms.total_cmp(&b.dev_cost_ms))
                .then_with(|| a.obs.delay_ms.cmp(&b.obs.delay_ms))
                .then_with(|| a.obs.fail_count.cmp(&b.obs.fail_count))
                .then_with(|| b.obs.all_count.cmp(&a.obs.all_count))
                .then_with(|| a.tag.cmp(b.tag))
        });

        let exp = self.expected.max(1).min(qualified.len());
        let mut count = if self.baselines_ms.is_empty() {
            exp
        } else {
            let mut matched_cnt = 0usize;
            for &baseline_ms in &self.baselines_ms {
                let c = qualified
                    .iter()
                    .take_while(|n| n.dev_cost_ms < (baseline_ms as f64))
                    .count();
                matched_cnt = c;
                if matched_cnt >= exp {
                    break;
                }
            }
            if self.expected > 0 && matched_cnt < exp {
                exp
            } else {
                matched_cnt
            }
        };

        if count == 0 {
            if self.fallback_tag.is_some() {
                return None;
            }
            count = 1;
        }
        count = count.min(qualified.len());

        if count == 1 {
            Some(qualified[0].tag.clone())
        } else {
            let idx = rand::thread_rng().gen_range(0..count);
            Some(qualified[idx].tag.clone())
        }
    }
}

fn resolve_candidate_weights(
    candidates: &[String],
    costs: &[BalancerCostEntry],
) -> HashMap<String, f64> {
    let mut map = HashMap::new();
    if costs.is_empty() {
        return map;
    }
    let compiled: Vec<(Option<Regex>, &BalancerCostEntry)> = costs
        .iter()
        .filter(|c| !c.pattern.is_empty())
        .map(|c| {
            let re = if c.regexp {
                RegexBuilder::new(&c.pattern)
                    .unicode(false)
                    .size_limit(2 * 1024 * 1024)
                    .dfa_size_limit(256 * 1024)
                    .build()
                    .ok()
            } else {
                None
            };
            (re, c)
        })
        .collect();

    for tag in candidates {
        for (re, entry) in &compiled {
            let matched_substr: Option<&str> = if entry.regexp {
                re.as_ref().and_then(|r| r.find(tag)).map(|m| m.as_str())
            } else if tag.contains(&entry.pattern) {
                Some(entry.pattern.as_str())
            } else {
                None
            };
            if let Some(sub) = matched_substr {
                let w = if entry.value > 0.0 {
                    Some(entry.value)
                } else {
                    parse_first_positive_float(sub)
                };
                if let Some(val) = w {
                    map.insert(tag.clone(), val);
                    break;
                }
            }
        }
    }
    map
}

fn parse_first_positive_float(s: &str) -> Option<f64> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            let mut saw_dot = false;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || (bytes[i] == b'.' && !saw_dot)) {
                if bytes[i] == b'.' {
                    saw_dot = true;
                }
                i += 1;
            }
            if let Ok(v) = s[start..i].parse::<f64>()
                && v > 0.0
            {
                return Some(v);
            }
        } else {
            i += 1;
        }
    }
    None
}

pub struct ObservatoryHandle {
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl ObservatoryHandle {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Drop for ObservatoryHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Start background HTTP probe task(s) if `observatory` or `burst_observatory` is configured.
pub fn start_observatory(
    observatory_cfg: Option<&ObservatoryConfig>,
    burst_cfg: Option<&BurstObservatoryConfig>,
    outbounds: &HashMap<String, Arc<dyn OutboundHandler>>,
    table: Arc<ObservatoryTable>,
) -> Option<ObservatoryHandle> {
    if observatory_cfg.is_none() && burst_cfg.is_none() {
        return None;
    }

    // Only spawn background tasks if we are inside an active Tokio runtime.
    let Ok(rt_handle) = tokio::runtime::Handle::try_current() else {
        return None;
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let probe_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_OBSERVATORY_PROBES));
    let mut tasks = Vec::new();

    if let Some(obs) = observatory_cfg {
        let handlers = select_subject_handlers(&obs.subject_selector, outbounds);
        if !handlers.is_empty() {
            let probe_url = obs
                .probe_url
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "https://www.google.com/generate_204".to_string());
            let interval = obs
                .probe_interval
                .as_deref()
                .and_then(parse_go_duration)
                .filter(|d| !d.is_zero())
                .unwrap_or(Duration::from_secs(10));
            let tbl = Arc::clone(&table);
            let sem = Arc::clone(&probe_semaphore);
            let mut rx = shutdown_rx.clone();

            tasks.push(rt_handle.spawn(async move {
                loop {
                    if *rx.borrow() {
                        return;
                    }
                    let mut futs = Vec::with_capacity(handlers.len());
                    for (tag, handler) in &handlers {
                        let tag = tag.clone();
                        let handler = Arc::clone(handler);
                        let url = probe_url.clone();
                        let tbl_ref = Arc::clone(&tbl);
                        let sem_ref = Arc::clone(&sem);
                        let rx_ref = rx.clone();
                        futs.push(async move {
                            let Ok(_permit) = sem_ref.acquire().await else {
                                return;
                            };
                            if *rx_ref.borrow() {
                                return;
                            }
                            match probe_http_rtt(&handler, &url, "GET", Duration::from_secs(5))
                                .await
                            {
                                Ok(rtt) => tbl_ref.set_status(&tag, true, rtt),
                                Err(_) => tbl_ref.set_status(&tag, false, UNTESTED_DELAY_MS),
                            }
                        });
                    }
                    futures::future::join_all(futs).await;

                    tokio::select! {
                        _ = rx.changed() => {
                            if *rx.borrow() {
                                return;
                            }
                        }
                        _ = tokio::time::sleep(interval) => {}
                    }
                }
            }));
        }
    }

    if let Some(burst) = burst_cfg {
        let handlers = select_subject_handlers(&burst.subject_selector, outbounds);
        if !handlers.is_empty() {
            let ping_cfg = burst.ping_config.clone().unwrap_or_default();
            let destination = ping_cfg
                .destination
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    "https://connectivitycheck.gstatic.com/generate_204".to_string()
                });
            let connectivity = ping_cfg.connectivity.filter(|s| !s.is_empty());
            let raw_interval = ping_cfg
                .interval
                .as_deref()
                .and_then(parse_go_duration)
                .unwrap_or(Duration::from_secs(60));
            let interval = if raw_interval.is_zero() {
                Duration::from_secs(60)
            } else {
                raw_interval.max(Duration::from_secs(10))
            };
            let sampling = ping_cfg.sampling.unwrap_or(10).max(1);
            let timeout = ping_cfg
                .timeout
                .as_deref()
                .and_then(parse_go_duration)
                .filter(|d| !d.is_zero())
                .unwrap_or(Duration::from_secs(5));
            let penalty_ms = (timeout.as_millis() as u64).max(1_000);
            let http_method = ping_cfg
                .http_method
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_ascii_uppercase())
                .unwrap_or_else(|| "HEAD".to_string());
            let validity = interval.saturating_mul((2 * sampling) as u32);
            let tbl = Arc::clone(&table);
            let sem = Arc::clone(&probe_semaphore);
            let mut rx = shutdown_rx;

            tasks.push(rt_handle.spawn(async move {
                loop {
                    if *rx.borrow() {
                        return;
                    }
                    let mut futs = Vec::with_capacity(handlers.len());
                    for (tag, handler) in &handlers {
                        let tag = tag.clone();
                        let handler = Arc::clone(handler);
                        let dest = destination.clone();
                        let method = http_method.clone();
                        let conn_check = connectivity.clone();
                        let tbl_ref = Arc::clone(&tbl);
                        let sem_ref = Arc::clone(&sem);
                        let rx_ref = rx.clone();
                        futs.push(async move {
                            let Ok(_permit) = sem_ref.acquire().await else {
                                return;
                            };
                            if *rx_ref.borrow() {
                                return;
                            }
                            match probe_http_rtt(&handler, &dest, &method, timeout).await {
                                Ok(rtt) => {
                                    tbl_ref.record_sample_with_penalty(
                                        &tag,
                                        Some(rtt),
                                        sampling,
                                        validity,
                                        penalty_ms,
                                    );
                                }
                                Err(_) => {
                                    if let Some(ref check_url) = conn_check
                                        && direct_connectivity_ok(check_url, timeout).await.is_err()
                                    {
                                        // Local network down: skip recording a proxy failure.
                                        return;
                                    }
                                    tbl_ref.record_sample_with_penalty(
                                        &tag, None, sampling, validity, penalty_ms,
                                    );
                                }
                            }
                        });
                    }
                    futures::future::join_all(futs).await;

                    tokio::select! {
                        _ = rx.changed() => {
                            if *rx.borrow() {
                                return;
                            }
                        }
                        _ = tokio::time::sleep(interval) => {}
                    }
                }
            }));
        }
    }

    if tasks.is_empty() {
        None
    } else {
        Some(ObservatoryHandle { shutdown_tx, tasks })
    }
}

/// Resolve sorted outbound tags matched by `Observatory` / `BurstObservatory` `subjectSelector`
/// (supporting empty `[]` and catch-all `[""]` while skipping `is_ignored_for_health()` outbounds).
pub fn resolve_subject_tags(
    selectors: &[String],
    outbounds: &HashMap<String, Arc<dyn OutboundHandler>>,
) -> Vec<String> {
    select_subject_handlers(selectors, outbounds)
        .into_iter()
        .map(|(tag, _)| tag)
        .collect()
}

fn select_subject_handlers(
    selectors: &[String],
    outbounds: &HashMap<String, Arc<dyn OutboundHandler>>,
) -> Vec<(String, Arc<dyn OutboundHandler>)> {
    let mut matched: Vec<(String, Arc<dyn OutboundHandler>)> = outbounds
        .iter()
        .filter(|(tag, h)| {
            let proto = h.protocol_name().trim().to_ascii_lowercase();
            if tag.is_empty()
                || tag.starts_with("__default")
                || is_reserved_block_tag(tag)
                || h.is_ignored_for_health()
                || matches!(
                    proto.as_str(),
                    "blackhole" | "block" | "freedom" | "direct" | "dns" | "loopback"
                )
            {
                return false;
            }
            if selectors.is_empty() {
                return true;
            }
            selectors
                .iter()
                .any(|prefix| tag.starts_with(prefix.as_str()))
        })
        .map(|(tag, h)| (tag.clone(), Arc::clone(h)))
        .collect();
    matched.sort_by(|a, b| a.0.cmp(&b.0));
    matched
}

/// Measure HTTP HEAD/GET RTT (ms) through `handler.connect_stream`.
pub async fn probe_http_rtt(
    handler: &Arc<dyn OutboundHandler>,
    probe_url: &str,
    method: &str,
    timeout: Duration,
) -> Result<u64> {
    let parsed = Url::parse(probe_url)
        .map_err(|e| ScError::Config(format!("invalid probe URL '{probe_url}': {e}")))?;
    let is_https = match parsed.scheme() {
        "https" => true,
        "http" => false,
        other => {
            return Err(ScError::Config(format!(
                "unsupported probe URL scheme '{other}'"
            )));
        }
    };
    let raw_host = parsed
        .host_str()
        .ok_or_else(|| ScError::Config("probe URL missing host".into()))?;
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
    let mut path_and_query = if parsed.path().is_empty() {
        "/".to_string()
    } else {
        parsed.path().to_string()
    };
    if let Some(q) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let target = if let Ok(ip) = host.parse::<IpAddr>() {
        TargetAddr::Ip(SocketAddr::new(ip, port))
    } else {
        TargetAddr::Domain(host.clone(), port)
    };

    let host_hdr = if (is_https && port == 443) || (!is_https && port == 80) {
        raw_host.to_string()
    } else {
        format!("{raw_host}:{port}")
    };
    let req_bytes = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();

    let started = Instant::now();
    tokio::time::timeout(timeout, async {
        let stream = handler.connect_stream(&target).await?;
        if is_https {
            let mut tls =
                sc_transport::tls::connect_tls(stream, &target, None, Some(&["http/1.1"]), false)
                    .await?;
            tls.write_all(&req_bytes).await.map_err(ScError::Io)?;
            tls.flush().await.map_err(ScError::Io)?;
            read_http_status_line(&mut tls).await?;
            let _ = tls.shutdown().await;
        } else {
            let mut plain = stream;
            plain.write_all(&req_bytes).await.map_err(ScError::Io)?;
            plain.flush().await.map_err(ScError::Io)?;
            read_http_status_line(&mut plain).await?;
            let _ = plain.shutdown().await;
        }
        Ok::<u64, ScError>(started.elapsed().as_millis() as u64)
    })
    .await
    .map_err(|_| ScError::Timeout)?
}

async fn direct_connectivity_ok(url_str: &str, timeout: Duration) -> Result<()> {
    let parsed = Url::parse(url_str).map_err(|e| ScError::Config(e.to_string()))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| ScError::Config("missing connectivity host".into()))?;
    let port = parsed
        .port()
        .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
    let resolver: Arc<dyn sc_types::DnsResolver> = Arc::new(sc_types::SystemDnsResolver);
    let target = if let Ok(ip) = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>()
    {
        TargetAddr::Ip(SocketAddr::new(ip, port))
    } else {
        TargetAddr::Domain(host.to_string(), port)
    };
    tokio::time::timeout(timeout, async {
        let _tcp = sc_transport::tcp::connect_tcp(&target, None, &resolver).await?;
        Ok(())
    })
    .await
    .map_err(|_| ScError::Timeout)?
}

async fn read_http_status_line<R: tokio::io::AsyncRead + Unpin>(reader: &mut R) -> Result<()> {
    let mut buf = [0u8; 256];
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..]).await.map_err(ScError::Io)?;
        if n == 0 {
            break;
        }
        filled += n;
        if buf[..filled].contains(&b'\n') {
            break;
        }
    }
    if filled < 12 || !buf[..filled].starts_with(b"HTTP/") {
        return Err(ScError::Protocol("invalid HTTP probe response".into()));
    }
    Ok(())
}

/// Parse Go `time.ParseDuration` strings (`"500ms"`, `"10s"`, `"1m30s"`, `"2h"`, etc.).
pub fn parse_go_duration(raw: &str) -> Option<Duration> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s == "0" {
        return Some(Duration::ZERO);
    }
    let bytes = s.as_bytes();
    let mut pos = 0usize;
    let mut total_nanos: u128 = 0;

    while pos < bytes.len() {
        let num_start = pos;
        let mut saw_dot = false;
        while pos < bytes.len() && (bytes[pos].is_ascii_digit() || (bytes[pos] == b'.' && !saw_dot))
        {
            if bytes[pos] == b'.' {
                saw_dot = true;
            }
            pos += 1;
        }
        if pos == num_start {
            return None;
        }
        let num_str = std::str::from_utf8(&bytes[num_start..pos]).ok()?;
        let val: f64 = num_str.parse().ok()?;

        let unit_start = pos;
        while pos < bytes.len() && !bytes[pos].is_ascii_digit() && bytes[pos] != b'.' {
            pos += 1;
        }
        let unit = &bytes[unit_start..pos];
        let unit_nanos: f64 = match unit {
            b"ns" => 1.0,
            b"us" | b"\xc2\xb5s" | b"\xce\xbcs" => 1_000.0,
            b"ms" => 1_000_000.0,
            b"s" => 1_000_000_000.0,
            b"m" => 60.0 * 1_000_000_000.0,
            b"h" => 3600.0 * 1_000_000_000.0,
            _ => return None,
        };
        total_nanos = total_nanos.saturating_add((val * unit_nanos) as u128);
    }

    let secs = (total_nanos / 1_000_000_000) as u64;
    let sub_nanos = (total_nanos % 1_000_000_000) as u32;
    Some(Duration::new(secs, sub_nanos))
}

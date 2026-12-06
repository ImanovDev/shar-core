//! Passive health evaluator & `healthSnapshot` / `healthWait` state machine (matches `xray/health.go`).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use sc_types::OutboundHandler;
use sc_types::stats::{BellCallback, monotonic_ms};
use parking_lot::{Condvar, Mutex, RwLock};
use serde::{Deserialize, Serialize};

const HEALTH_STEP_FAST_MS: u64 = 1_000;
const HEALTH_STEP_SLOW_MS: u64 = 5_000;
const HEALTH_QUIET_TICKS_THRESHOLD: usize = 5;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthRequest {
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub timeout_ms: i64,
    #[serde(default)]
    pub dial_stall_ms: i64,
    #[serde(default)]
    pub write_stall_ms: i64,
    #[serde(default)]
    pub quiet_ms: i64,
    #[serde(default)]
    pub window_ms: i64,
    #[serde(default)]
    pub dead_conns: usize,
    #[serde(default)]
    pub upload_bytes: u64,
    #[serde(default)]
    pub min_request_bytes: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct NormalizedHealthParams {
    pub dial_stall_ms: u64,
    pub write_stall_ms: u64,
    pub quiet_ms: u64,
    pub window_ms: u64,
    pub dead_conns: usize,
    pub upload_bytes: u64,
    pub min_request_bytes: u64,
}

impl HealthRequest {
    pub fn normalized(&self) -> NormalizedHealthParams {
        NormalizedHealthParams {
            dial_stall_ms: if self.dial_stall_ms > 0 {
                self.dial_stall_ms as u64
            } else {
                3_000
            },
            write_stall_ms: if self.write_stall_ms > 0 {
                self.write_stall_ms as u64
            } else {
                4_000
            },
            quiet_ms: if self.quiet_ms > 0 {
                self.quiet_ms as u64
            } else {
                4_000
            },
            window_ms: if self.window_ms > 0 {
                self.window_ms as u64
            } else {
                60_000
            },
            dead_conns: if self.dead_conns > 0 {
                self.dead_conns
            } else {
                2
            },
            upload_bytes: if self.upload_bytes > 0 {
                self.upload_bytes
            } else {
                262_144
            },
            min_request_bytes: if self.min_request_bytes > 0 {
                self.min_request_bytes
            } else {
                64
            },
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthTagReport {
    pub tag: String,
    pub protocol: String,
    pub ignored: bool,
    pub mux: bool,
    pub verdict: String,
    pub reason: String,
    pub issues: usize,
    pub signals: Vec<String>,
    pub dials_ok: u64,
    pub dials_failed: u64,
    pub dials_in_flight: usize,
    pub udp_sockets: usize,
    pub open_conns: usize,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub counter_uplink: i64,
    pub counter_downlink: i64,
    pub last_read_ago_ms: i64,
    pub first_byte_ms: i64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthReport {
    pub running: bool,
    pub generation: u64,
    pub seq: u64,
    pub tags: Vec<HealthTagReport>,
    pub unattributed: usize,
}

pub struct InstanceHealthState {
    pub generation: u64,
    pub ordered_outbounds: Vec<Arc<dyn OutboundHandler>>,
    published_verdicts: Mutex<HashMap<String, String>>,
    quiet_ticks: AtomicUsize,
    last_sampled_bytes: AtomicU64,
}

pub struct GlobalHealthHub {
    generation: AtomicU64,
    seq: AtomicU64,
    current: RwLock<Option<Arc<InstanceHealthState>>>,
    bell_mu: Mutex<u64>,
    bell_cv: Condvar,
}

impl GlobalHealthHub {
    pub fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
            seq: AtomicU64::new(1),
            current: RwLock::new(None),
            bell_mu: Mutex::new(0),
            bell_cv: Condvar::new(),
        }
    }

    pub fn ring(&self) {
        if let Some(st) = self.current.read().as_ref() {
            st.quiet_ticks.store(0, Ordering::Relaxed);
        }
        let mut g = self.bell_mu.lock();
        *g = g.wrapping_add(1);
        self.bell_cv.notify_all();
    }

    pub fn on_instance_start(self: &Arc<Self>, ordered_outbounds: Vec<Arc<dyn OutboundHandler>>) {
        let hub_weak = Arc::downgrade(self);
        let bell_cb: BellCallback = Arc::new(move || {
            if let Some(hub) = hub_weak.upgrade() {
                hub.ring();
            }
        });

        for ob in &ordered_outbounds {
            let tel = ob.telemetry();
            if !ob.is_ignored_for_health() && !tel.ignored {
                tel.set_bell(Some(Arc::clone(&bell_cb)));
            }
        }

        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let state = Arc::new(InstanceHealthState {
            generation,
            ordered_outbounds,
            published_verdicts: Mutex::new(HashMap::new()),
            quiet_ticks: AtomicUsize::new(0),
            last_sampled_bytes: AtomicU64::new(0),
        });
        let prev = self.current.write().replace(state);
        if let Some(old) = prev {
            for ob in &old.ordered_outbounds {
                ob.telemetry().set_bell(None);
            }
        }
        self.seq.fetch_add(1, Ordering::SeqCst);
        self.ring();
    }

    pub fn on_instance_stop(&self) {
        let prev = self.current.write().take();
        if let Some(old) = prev {
            for ob in &old.ordered_outbounds {
                ob.telemetry().set_bell(None);
            }
            self.seq.fetch_add(1, Ordering::SeqCst);
            self.ring();
        }
    }

    pub fn is_running(&self) -> bool {
        self.current.read().is_some()
    }

    pub fn active_outbounds(&self) -> Option<Vec<Arc<dyn OutboundHandler>>> {
        self.current
            .read()
            .as_ref()
            .map(|s| s.ordered_outbounds.clone())
    }

    pub fn snapshot(&self, params: NormalizedHealthParams) -> HealthReport {
        let state_opt = self.current.read().clone();
        let Some(state) = state_opt else {
            return HealthReport {
                running: false,
                generation: self.generation.load(Ordering::SeqCst),
                seq: self.seq.load(Ordering::SeqCst),
                tags: Vec::new(),
                unattributed: 0,
            };
        };

        let now = monotonic_ms();
        let mut tags = Vec::with_capacity(state.ordered_outbounds.len());
        let mut verdict_changed = false;
        let mut pub_map = state.published_verdicts.lock();

        for ob in &state.ordered_outbounds {
            let tag = ob.tag().to_string();
            if tag.is_empty() {
                continue;
            }
            let tel = ob.telemetry();
            let ignored = ob.is_ignored_for_health() || tel.ignored;
            let dials_ok = tel.dials_ok.load(Ordering::Relaxed);
            let dials_failed = tel.dials_failed.load(Ordering::Relaxed);
            let dials_in_flight = tel.dials_in_flight();
            let open_conns = tel.open_conns.load(Ordering::Relaxed) as usize;
            let uplink = tel.uplink.load(Ordering::Relaxed);
            let downlink = tel.downlink.load(Ordering::Relaxed);
            let last_read = tel.last_read_epoch_ms.load(Ordering::Relaxed);
            let first_byte = tel.first_byte_ms.load(Ordering::Relaxed);

            let (verdict, reason, issues, has_conn_issue) = if ignored {
                ("unknown".to_string(), "ignored".to_string(), 0usize, false)
            } else {
                let mut recent = tel.recent_issues(params.window_ms);
                if last_read > 0 {
                    recent.retain(|e| e.at_ms > last_read);
                }

                let dial_stalled = tel.has_stalled_dial(params.dial_stall_ms);
                let write_stalled = tel.has_write_stalled_flow(
                    params.write_stall_ms,
                    params.min_request_bytes,
                    params.upload_bytes,
                );

                let mut dial_failed_cnt = 0usize;
                let mut dial_stalled_cnt = 0usize;
                let mut no_reply_cnt = 0usize;
                let mut tag_no_reply_cnt = 0usize;
                let mut udp_redials_cnt = 0usize;

                for ev in &recent {
                    match ev.reason {
                        "dial_failed" => dial_failed_cnt += 1,
                        "dial_stalled" => dial_stalled_cnt += 1,
                        "no_reply" => no_reply_cnt += 1,
                        "tag_no_reply" => tag_no_reply_cnt += 1,
                        "udp_redials" => udp_redials_cnt += 1,
                        _ => dial_failed_cnt += 1,
                    }
                }
                if dial_stalled {
                    dial_stalled_cnt += 1;
                }
                if write_stalled {
                    no_reply_cnt += 1;
                }

                let issue_count =
                    recent.len() + usize::from(dial_stalled) + usize::from(write_stalled);

                let reason_order: [(&str, usize); 5] = [
                    ("dial_failed", dial_failed_cnt),
                    ("dial_stalled", dial_stalled_cnt),
                    ("no_reply", no_reply_cnt),
                    ("tag_no_reply", tag_no_reply_cnt),
                    ("udp_redials", udp_redials_cnt),
                ];
                let mut primary_reason = "";
                let mut best_cnt = 0usize;
                for (r_name, cnt) in reason_order {
                    if cnt > best_cnt {
                        best_cnt = cnt;
                        primary_reason = r_name;
                    }
                }

                let conn_sig = dial_stalled || write_stalled;

                if issue_count >= params.dead_conns {
                    let quiet_enough =
                        last_read == 0 || now.saturating_sub(last_read) >= params.quiet_ms;
                    let chosen_reason = if primary_reason.is_empty() {
                        "dial_failed"
                    } else {
                        primary_reason
                    }
                    .to_string();
                    if quiet_enough {
                        ("dead".to_string(), chosen_reason, issue_count, conn_sig)
                    } else {
                        ("suspect".to_string(), chosen_reason, issue_count, conn_sig)
                    }
                } else if issue_count > 0 {
                    let chosen_reason = if primary_reason.is_empty() {
                        "no_reply"
                    } else {
                        primary_reason
                    }
                    .to_string();
                    ("suspect".to_string(), chosen_reason, issue_count, conn_sig)
                } else if last_read > 0 {
                    ("ok".to_string(), "reading".to_string(), 0, false)
                } else if dials_ok > 0
                    || dials_failed > 0
                    || dials_in_flight > 0
                    || open_conns > 0
                    || uplink > 0
                {
                    (
                        "unknown".to_string(),
                        "awaiting_reply".to_string(),
                        0,
                        false,
                    )
                } else {
                    ("unknown".to_string(), "no_traffic".to_string(), 0, false)
                }
            };

            let mut signals = Vec::new();
            if dials_ok > 0
                || dials_failed > 0
                || dials_in_flight > 0
                || open_conns > 0
                || has_conn_issue
            {
                signals.push("conn".to_string());
            }
            signals.push("counters".to_string());

            if pub_map.get(&tag) != Some(&verdict) {
                pub_map.insert(tag.clone(), verdict.clone());
                verdict_changed = true;
            }

            let last_read_ago_ms = if last_read == 0 {
                -1
            } else {
                now.saturating_sub(last_read) as i64
            };

            tags.push(HealthTagReport {
                tag,
                protocol: ob.protocol_name().to_string(),
                ignored,
                mux: tel.mux,
                verdict,
                reason,
                issues,
                signals,
                dials_ok,
                dials_failed,
                dials_in_flight,
                udp_sockets: 0,
                open_conns,
                bytes_read: downlink,
                bytes_written: uplink,
                counter_uplink: uplink as i64,
                counter_downlink: downlink as i64,
                last_read_ago_ms,
                first_byte_ms: first_byte,
            });
        }
        drop(pub_map);

        let seq = if verdict_changed {
            self.seq.fetch_add(1, Ordering::SeqCst) + 1
        } else {
            self.seq.load(Ordering::SeqCst)
        };

        HealthReport {
            running: true,
            generation: state.generation,
            seq,
            tags,
            unattributed: 0,
        }
    }

    pub fn wait(&self, req: &HealthRequest) -> HealthReport {
        let params = req.normalized();
        let clamped_ms = req.timeout_ms.clamp(0, 60_000) as u64;
        let deadline = Instant::now() + Duration::from_millis(clamped_ms);
        let mut stopped_quiet_ticks = 0usize;

        loop {
            let ticket = *self.bell_mu.lock();
            let report = self.snapshot(params);
            let now = Instant::now();
            if report.seq != req.seq || now >= deadline {
                return report;
            }

            let step_ms = if let Some(state) = self.current.read().as_ref() {
                let has_active_work = report.tags.iter().filter(|t| !t.ignored).any(|t| {
                    t.open_conns > 0
                        || t.issues > 0
                        || t.dials_in_flight > 0
                        || t.verdict == "suspect"
                        || t.verdict == "dead"
                });
                let total_bytes = report
                    .tags
                    .iter()
                    .filter(|t| !t.ignored)
                    .map(|t| t.bytes_read.wrapping_add(t.bytes_written))
                    .fold(0u64, u64::wrapping_add);
                let prev_bytes = state
                    .last_sampled_bytes
                    .swap(total_bytes, Ordering::Relaxed);

                if has_active_work || total_bytes != prev_bytes {
                    state.quiet_ticks.store(0, Ordering::Relaxed);
                    HEALTH_STEP_FAST_MS
                } else {
                    let ticks = state.quiet_ticks.fetch_add(1, Ordering::Relaxed) + 1;
                    if ticks >= HEALTH_QUIET_TICKS_THRESHOLD {
                        HEALTH_STEP_SLOW_MS
                    } else {
                        HEALTH_STEP_FAST_MS
                    }
                }
            } else {
                stopped_quiet_ticks = stopped_quiet_ticks.saturating_add(1);
                if stopped_quiet_ticks >= HEALTH_QUIET_TICKS_THRESHOLD {
                    HEALTH_STEP_SLOW_MS
                } else {
                    HEALTH_STEP_FAST_MS
                }
            };

            let remaining = deadline.saturating_duration_since(now);
            let step = remaining.min(Duration::from_millis(step_ms));
            let mut g = self.bell_mu.lock();
            if *g == ticket {
                let _ = self.bell_cv.wait_for(&mut g, step);
            }
        }
    }
}

impl Default for GlobalHealthHub {
    fn default() -> Self {
        Self::new()
    }
}

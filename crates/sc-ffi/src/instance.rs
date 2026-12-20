//! Managed core instance lifecycle (`runXray`, `stopXray`, `testXray`, `queryStats`, `queryBlocked`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use sc_proto::build_outbound;
use sc_router::{RouterDnsResolver, RouterEngine};
use sc_tun::{InboundServerHandle, PacketEndpoint, start_inbound, start_inbound_with_packets};
use sc_types::config::EngineConfig;
use sc_types::{DnsResolver, OutboundHandler, SystemDnsResolver};
use parking_lot::Mutex;
use serde::Serialize;

/// Shared lock-free / fine-grained state of the running managed instance exposed to `shedConns`,
/// `runtimeStats`, `trafficStats`, and `balancerStatus` without taking `core_mu`.
pub struct SharedInstanceState {
    pub dns_resolver: Arc<RouterDnsResolver>,
    pub router: Arc<RouterEngine>,
    pub ordered_outbounds: Vec<Arc<dyn OutboundHandler>>,
    pub inbounds: Mutex<Vec<InboundServerHandle>>,
    pub traffic_baseline: Mutex<HashMap<String, (u64, u64)>>,
}

#[derive(Serialize)]
pub struct OutboundUpDown {
    pub up: u64,
    pub down: u64,
}

#[derive(Serialize)]
pub struct BalancerTargetsEntry {
    pub tag: String,
    pub targets: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationEntry {
    pub tag: String,
    pub alive: bool,
    pub delay: i64,
    pub last_seen: i64,
}

impl SharedInstanceState {
    pub fn shed_udp_flows(&self, idle_ms: u64, orphans: bool) -> usize {
        let g = self.inbounds.lock();
        g.iter()
            .map(|inb| inb.shed_udp_flows(idle_ms, orphans))
            .sum()
    }

    pub fn active_udp_flows(&self) -> usize {
        let g = self.inbounds.lock();
        g.iter().map(|inb| inb.active_udp_flows()).sum()
    }

    pub fn collect_traffic_map(&self, reset: bool) -> HashMap<String, OutboundUpDown> {
        let mut baseline = self.traffic_baseline.lock();
        let mut out = HashMap::new();
        for ob in &self.ordered_outbounds {
            let tag = ob.tag();
            if tag.is_empty() {
                continue;
            }
            let tel = ob.telemetry();
            let cur_up = tel.uplink.load(Ordering::Relaxed);
            let cur_down = tel.downlink.load(Ordering::Relaxed);
            let (prev_up, prev_down) = baseline.get(tag).copied().unwrap_or((0, 0));
            let delta_up = cur_up.saturating_sub(prev_up);
            let delta_down = cur_down.saturating_sub(prev_down);
            if reset {
                baseline.insert(tag.to_string(), (cur_up, cur_down));
            }
            out.insert(
                tag.to_string(),
                OutboundUpDown {
                    up: delta_up,
                    down: delta_down,
                },
            );
        }
        out
    }

    pub fn collect_balancer_status(&self, tags: &[String]) -> (Vec<BalancerTargetsEntry>, Vec<ObservationEntry>) {
        let balancers = self
            .router
            .balancer_picks(tags)
            .into_iter()
            .map(|(tag, targets, error)| BalancerTargetsEntry {
                tag,
                targets,
                error,
            })
            .collect();
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let observations = self
            .router
            .observatory_table()
            .all_snapshots()
            .into_iter()
            .map(|(tag, obs)| {
                let age_secs = obs.updated_at.elapsed().as_secs() as i64;
                ObservationEntry {
                    tag,
                    alive: obs.alive,
                    delay: obs.delay_ms as i64,
                    last_seen: now_unix.saturating_sub(age_secs),
                }
            })
            .collect();
        (balancers, observations)
    }
}

pub struct ManagedInstance {
    pub shared: Arc<SharedInstanceState>,
    pub ordered_outbounds: Vec<Arc<dyn OutboundHandler>>,
    pub non_default_blackholes: Vec<(String, Arc<dyn OutboundHandler>)>,
    pub packet_endpoint: Option<Arc<PacketEndpoint>>,
}

impl ManagedInstance {
    pub async fn shutdown(self) {
        if let Some(ref ep) = self.packet_endpoint {
            ep.close();
        }
        // Cancel and wake all active client streams immediately so inbound tasks exit promptly.
        for ob in &self.ordered_outbounds {
            let _ = ob.telemetry().close_all_flows();
        }
        let inbounds = std::mem::take(&mut *self.shared.inbounds.lock());
        for inb in inbounds {
            inb.shutdown().await;
        }
        if let Some(ref ep) = self.packet_endpoint {
            ep.close();
        }
        self.shared.router.shutdown();
        for ob in &self.ordered_outbounds {
            ob.shutdown();
            let _ = ob.telemetry().close_all_flows();
        }
    }
}

/// Parse Xray JSON configuration with recursive case-insensitive structural key canonicalization
/// (`canonicalize_xray_json_keys`), preserving user dictionaries (`env`, `dns.hosts`, `headers`).
pub fn parse_engine_config(raw_json: &str) -> std::result::Result<EngineConfig, String> {
    sc_types::config::parse_engine_config(raw_json)
}

fn extract_asset_dir(cfg: &EngineConfig) -> Option<PathBuf> {
    cfg.env
        .get("xray.location.asset")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("XRAY_LOCATION_ASSET")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
        })
}

fn extract_tun_fd(cfg: &EngineConfig) -> std::result::Result<Option<i32>, String> {
    if let Some(raw) = cfg
        .env
        .get("xray.tun.fd")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let fd = raw
            .parse::<i32>()
            .map_err(|_| format!("invalid xray.tun.fd: {raw}"))?;
        if fd < 0 {
            return Err(format!("invalid negative xray.tun.fd: {fd}"));
        }
        return Ok(Some(fd));
    }
    Ok(None)
}

pub struct PreparedCore {
    pub cfg: EngineConfig,
    pub tun_fd: Option<i32>,
    pub dns_resolver: Arc<RouterDnsResolver>,
    pub router: Arc<RouterEngine>,
    pub ordered_outbounds: Vec<Arc<dyn OutboundHandler>>,
    pub non_default_blackholes: Vec<(String, Arc<dyn OutboundHandler>)>,
}

impl PreparedCore {
    pub fn shutdown_unused(self) {
        self.router.shutdown();
        for ob in &self.ordered_outbounds {
            ob.shutdown();
            let _ = ob.telemetry().close_all_flows();
        }
    }
}

pub fn build_core_components(raw_json: &str) -> std::result::Result<PreparedCore, String> {
    let cfg = parse_engine_config(raw_json)?;
    if cfg.outbounds.is_empty() {
        return Err("config has no outbounds".into());
    }

    let asset_dir = extract_asset_dir(&cfg);
    let asset_ref: Option<&Path> = asset_dir.as_deref();
    let tun_fd = extract_tun_fd(&cfg)?;

    let bootstrap_dns: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);
    let dns_resolver = Arc::new(
        RouterDnsResolver::new(cfg.dns.as_ref(), asset_ref)
            .map_err(|e| format!("failed to build dns: {e}"))?,
    );

    let mut outbound_map: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
    let mut ordered_outbounds: Vec<Arc<dyn OutboundHandler>> =
        Vec::with_capacity(cfg.outbounds.len());
    let mut non_default_blackholes: Vec<(String, Arc<dyn OutboundHandler>)> = Vec::new();

    let default_tag = cfg
        .outbounds
        .first()
        .and_then(|o| o.tag.as_deref())
        .unwrap_or("")
        .to_string();

    for (idx, ob_cfg) in cfg.outbounds.iter().enumerate() {
        let proto = ob_cfg.protocol.trim().to_ascii_lowercase();
        let ob_resolver: Arc<dyn DnsResolver> = match proto.as_str() {
            "dns" | "freedom" | "direct" => Arc::clone(&dns_resolver) as Arc<dyn DnsResolver>,
            _ => Arc::clone(&bootstrap_dns),
        };
        let handler = build_outbound(ob_cfg, ob_resolver).map_err(|e| e.to_string())?;
        let tag = ob_cfg.tag.clone().unwrap_or_default();
        if !tag.is_empty() {
            outbound_map.insert(tag.clone(), Arc::clone(&handler));
            if (proto == "blackhole" || proto == "block") && idx > 0 && tag != default_tag {
                non_default_blackholes.push((tag, Arc::clone(&handler)));
            }
        } else if idx == 0 {
            outbound_map.insert("__default__".to_string(), Arc::clone(&handler));
        }
        ordered_outbounds.push(handler);
    }

    non_default_blackholes.sort_by(|a, b| a.0.cmp(&b.0));

    let router = RouterEngine::new(&cfg, outbound_map, Arc::clone(&dns_resolver), asset_ref)
        .map_err(|e| format!("failed to build router: {e}"))?;

    Ok(PreparedCore {
        cfg,
        tun_fd,
        dns_resolver,
        router,
        ordered_outbounds,
        non_default_blackholes,
    })
}

pub async fn start_managed_instance(
    prepared: PreparedCore,
) -> std::result::Result<ManagedInstance, String> {
    let mut started_inbounds: Vec<InboundServerHandle> =
        Vec::with_capacity(prepared.cfg.inbounds.len());

    for inb_cfg in &prepared.cfg.inbounds {
        match start_inbound(
            inb_cfg,
            prepared.tun_fd,
            Arc::clone(&prepared.router) as Arc<dyn sc_types::TrafficDispatcher>,
            Some(Arc::clone(&prepared.dns_resolver)),
        )
        .await
        {
            Ok(handle) => started_inbounds.push(handle),
            Err(err) => {
                for h in started_inbounds {
                    h.shutdown().await;
                }
                prepared.router.shutdown();
                for ob in &prepared.ordered_outbounds {
                    ob.shutdown();
                    let _ = ob.telemetry().close_all_flows();
                }
                return Err(format!("failed to start inbound: {err}"));
            }
        }
    }

    let shared = Arc::new(SharedInstanceState {
        dns_resolver: prepared.dns_resolver,
        router: prepared.router,
        ordered_outbounds: prepared.ordered_outbounds.clone(),
        inbounds: Mutex::new(started_inbounds),
        traffic_baseline: Mutex::new(HashMap::new()),
    });

    Ok(ManagedInstance {
        shared,
        ordered_outbounds: prepared.ordered_outbounds,
        non_default_blackholes: prepared.non_default_blackholes,
        packet_endpoint: None,
    })
}

pub async fn start_managed_instance_with_packets(
    prepared: PreparedCore,
    tun_tag: &str,
    endpoint: Arc<PacketEndpoint>,
) -> std::result::Result<ManagedInstance, String> {
    let wanted = tun_tag.trim();
    let target_idx = if wanted.is_empty() {
        let tun_indices: Vec<usize> = prepared
            .cfg
            .inbounds
            .iter()
            .enumerate()
            .filter(|(_, inb)| inb.protocol.trim().eq_ignore_ascii_case("tun"))
            .map(|(idx, _)| idx)
            .collect();
        match tun_indices.as_slice() {
            [] => {
                prepared.shutdown_unused();
                return Err("config has no tun inbound".to_string());
            }
            [only] => *only,
            _ => {
                prepared.shutdown_unused();
                return Err(
                    "multiple tun inbounds configured; explicit tun_tag is required".to_string(),
                );
            }
        }
    } else {
        let matching: Vec<usize> = prepared
            .cfg
            .inbounds
            .iter()
            .enumerate()
            .filter(|(_, inb)| inb.tag.as_deref() == Some(wanted))
            .map(|(idx, _)| idx)
            .collect();
        match matching.as_slice() {
            [] => {
                prepared.shutdown_unused();
                return Err(format!("tun inbound tag '{wanted}' not found"));
            }
            [only] => {
                let proto = prepared.cfg.inbounds[*only].protocol.trim().to_string();
                if !proto.eq_ignore_ascii_case("tun") {
                    prepared.shutdown_unused();
                    return Err(format!(
                        "inbound '{wanted}' has protocol '{proto}', expected 'tun'"
                    ));
                }
                *only
            }
            _ => {
                prepared.shutdown_unused();
                return Err(format!("duplicate inbound tag '{wanted}'"));
            }
        }
    };

    let mut started_inbounds: Vec<InboundServerHandle> =
        Vec::with_capacity(prepared.cfg.inbounds.len());

    for (idx, inb_cfg) in prepared.cfg.inbounds.iter().enumerate() {
        let start_res = if idx == target_idx {
            start_inbound_with_packets(
                inb_cfg,
                Arc::clone(&endpoint),
                Arc::clone(&prepared.router) as Arc<dyn sc_types::TrafficDispatcher>,
                Some(Arc::clone(&prepared.dns_resolver)),
            )
            .await
        } else {
            start_inbound(
                inb_cfg,
                prepared.tun_fd,
                Arc::clone(&prepared.router) as Arc<dyn sc_types::TrafficDispatcher>,
                Some(Arc::clone(&prepared.dns_resolver)),
            )
            .await
        };

        match start_res {
            Ok(handle) => started_inbounds.push(handle),
            Err(err) => {
                endpoint.close();
                for h in started_inbounds {
                    h.shutdown().await;
                }
                prepared.router.shutdown();
                for ob in &prepared.ordered_outbounds {
                    ob.shutdown();
                    let _ = ob.telemetry().close_all_flows();
                }
                return Err(format!("failed to start inbound: {err}"));
            }
        }
    }

    let shared = Arc::new(SharedInstanceState {
        dns_resolver: prepared.dns_resolver,
        router: prepared.router,
        ordered_outbounds: prepared.ordered_outbounds.clone(),
        inbounds: Mutex::new(started_inbounds),
        traffic_baseline: Mutex::new(HashMap::new()),
    });

    Ok(ManagedInstance {
        shared,
        ordered_outbounds: prepared.ordered_outbounds,
        non_default_blackholes: prepared.non_default_blackholes,
        packet_endpoint: Some(endpoint),
    })
}

#[derive(Serialize)]
pub struct OutboundTrafficEntry {
    pub tag: String,
    pub uplink: u64,
    pub downlink: u64,
}

#[derive(Serialize)]
pub struct OutboundBlockedEntry {
    pub tag: String,
    pub count: u64,
}

pub fn collect_traffic_stats(inst: &ManagedInstance) -> Vec<OutboundTrafficEntry> {
    let mut out = Vec::new();
    for ob in &inst.ordered_outbounds {
        let tag = ob.tag();
        if tag.is_empty() {
            continue;
        }
        let tel = ob.telemetry();
        out.push(OutboundTrafficEntry {
            tag: tag.to_string(),
            uplink: tel.uplink.load(Ordering::Relaxed),
            downlink: tel.downlink.load(Ordering::Relaxed),
        });
    }
    out
}

pub fn collect_blocked_stats(inst: &ManagedInstance) -> Vec<OutboundBlockedEntry> {
    inst.non_default_blackholes
        .iter()
        .map(|(tag, ob)| OutboundBlockedEntry {
            tag: tag.clone(),
            count: ob.telemetry().blocked_count.load(Ordering::Relaxed),
        })
        .collect()
}

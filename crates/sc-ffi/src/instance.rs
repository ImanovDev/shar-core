//! Managed core instance lifecycle (`runXray`, `stopXray`, `testXray`, `queryStats`, `queryBlocked`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use sc_proto::build_outbound;
use sc_router::{RouterDnsResolver, RouterEngine};
use sc_tun::{InboundServerHandle, start_inbound};
use sc_types::config::EngineConfig;
use sc_types::{DnsResolver, OutboundHandler, SystemDnsResolver};
use parking_lot::Mutex;
use serde::Serialize;

/// Shared lock-free / fine-grained state of the running managed instance exposed to `shedConns`
/// and `runtimeStats` without taking `core_mu`.
pub struct SharedInstanceState {
    pub dns_resolver: Arc<RouterDnsResolver>,
    pub router: Arc<RouterEngine>,
    pub ordered_outbounds: Vec<Arc<dyn OutboundHandler>>,
    pub inbounds: Mutex<Vec<InboundServerHandle>>,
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
}

pub struct ManagedInstance {
    pub shared: Arc<SharedInstanceState>,
    pub ordered_outbounds: Vec<Arc<dyn OutboundHandler>>,
    pub non_default_blackholes: Vec<(String, Arc<dyn OutboundHandler>)>,
}

impl ManagedInstance {
    pub async fn shutdown(self) {
        // Cancel and wake all active client streams immediately so inbound tasks exit promptly.
        for ob in &self.ordered_outbounds {
            let _ = ob.telemetry().close_all_flows();
        }
        let inbounds = std::mem::take(&mut *self.shared.inbounds.lock());
        for inb in inbounds {
            inb.shutdown().await;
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
    });

    Ok(ManagedInstance {
        shared,
        ordered_outbounds: prepared.ordered_outbounds,
        non_default_blackholes: prepared.non_default_blackholes,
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

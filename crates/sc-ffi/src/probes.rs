//! `pingBatch` and `pingStreamStart`/`pingStreamPoll`/`pingStreamCancel` HTTP probe engine.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sc_proto::build_outbound;
use sc_types::config::{BalancerConfig, EngineConfig, OutboundConfig};
use sc_types::{
    BoxStream, DnsResolver, ScError, OutboundHandler, ProxyDialer, Result, TargetAddr,
};
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Semaphore, watch};
use url::Url;

use crate::instance::parse_engine_config;
use crate::physical_dns::{build_probe_dns_resolver, validate_non_tunnel_interface};

pub const PING_DELAY_ERROR: i64 = 10_000;
pub const PING_DELAY_TIMEOUT: i64 = 11_000;
const MAX_PING_BATCH: usize = 32;
const MAX_PING_STREAM_ITEMS: usize = 128;
const MAX_PING_STREAM_JOBS: usize = 4;
const MAX_PROBE_DIAL_DEPTH: u8 = 4;

tokio::task_local! {
    static PROBE_DIAL_DEPTH: u8;
}

static ACTIVE_PROBE_SOCKETS: AtomicUsize = AtomicUsize::new(0);

pub fn active_probe_sockets() -> usize {
    ACTIVE_PROBE_SOCKETS.load(Ordering::Relaxed)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PingBatchItemRequest {
    #[serde(default)]
    pub xray_json: String,
    #[serde(default)]
    pub outbound_tag: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PingBatchRequest {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub configs: Vec<PingBatchItemRequest>,
    #[serde(default)]
    pub timeout: i64,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub interface: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PingBatchPollItemResponse {
    pub done: bool,
    pub success: bool,
    pub delay: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PingBatchPollResponse {
    pub results: Vec<PingBatchPollItemResponse>,
    pub finished: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PingBatchItemResponse {
    pub success: bool,
    pub delay: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PingStreamItemRequest {
    #[serde(default)]
    pub xray_json: String,
    #[serde(default)]
    pub outbound_tag: String,
    #[serde(default)]
    pub group: i64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PingStreamStartRequest {
    #[serde(default)]
    pub configs: Vec<PingStreamItemRequest>,
    #[serde(default)]
    pub timeout: i64,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub concurrency: usize,
    #[serde(default)]
    pub interface: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PingStreamIdRequest {
    #[serde(default)]
    pub id: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PingStreamItemResult {
    pub state: String, // "pending" | "done" | "skipped" | "invalid"
    pub success: bool,
    pub delay: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PingStreamPollResponse {
    pub results: Vec<PingStreamItemResult>,
    pub finished: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

struct ProbeProxyDialer {
    outbounds: HashMap<String, Weak<dyn OutboundHandler>>,
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[async_trait]
impl ProxyDialer for ProbeProxyDialer {
    async fn dial_proxy_stream(
        &self,
        tag: &str,
        target: &TargetAddr,
        depth: u8,
    ) -> Result<BoxStream> {
        let task_depth = PROBE_DIAL_DEPTH
            .try_with(|&d| d)
            .unwrap_or_else(|_| sc_types::current_proxy_dial_depth());
        let next_depth = task_depth.saturating_add(1).max(depth);
        if next_depth > MAX_PROBE_DIAL_DEPTH {
            return Err(ScError::Config(format!(
                "sockopt.dialerProxy depth limit ({MAX_PROBE_DIAL_DEPTH}) exceeded at '{tag}'"
            )));
        }

        let handler = self
            .outbounds
            .get(tag)
            .and_then(Weak::upgrade)
            .ok_or_else(|| ScError::Config(format!("dialerProxy outbound '{tag}' not found")))?;

        // Poll each hop in its own top-level task so chained `connect_stream` futures
        // never stack on top of each other inside the 512 KiB worker stack.
        let target_owned = target.clone();
        let jh = tokio::spawn(async move {
            PROBE_DIAL_DEPTH
                .scope(
                    next_depth,
                    sc_types::with_proxy_dial_depth(next_depth, async move {
                        handler.connect_stream(&target_owned).await
                    }),
                )
                .await
        });
        let mut guard = AbortOnDrop(jh);
        match (&mut guard.0).await {
            Ok(res) => res,
            Err(e) => Err(ScError::Other(format!("proxy dial task cancelled: {e}"))),
        }
    }

    async fn dial_proxy_datagram(
        &self,
        tag: &str,
        target: &TargetAddr,
        depth: u8,
    ) -> Result<sc_types::BoxDatagram> {
        let task_depth = PROBE_DIAL_DEPTH
            .try_with(|&d| d)
            .unwrap_or_else(|_| sc_types::current_proxy_dial_depth());
        let next_depth = task_depth.saturating_add(1).max(depth);
        if next_depth > MAX_PROBE_DIAL_DEPTH {
            return Err(ScError::Config(format!(
                "sockopt.dialerProxy depth limit ({MAX_PROBE_DIAL_DEPTH}) exceeded at '{tag}'"
            )));
        }

        let handler = self
            .outbounds
            .get(tag)
            .and_then(Weak::upgrade)
            .ok_or_else(|| ScError::Config(format!("dialerProxy outbound '{tag}' not found")))?;

        let target_owned = target.clone();
        let jh = tokio::spawn(async move {
            PROBE_DIAL_DEPTH
                .scope(
                    next_depth,
                    sc_types::with_proxy_dial_depth(next_depth, async move {
                        handler.connect_datagram(&target_owned).await
                    }),
                )
                .await
        });
        let mut guard = AbortOnDrop(jh);
        match (&mut guard.0).await {
            Ok(res) => res,
            Err(e) => Err(ScError::Other(format!(
                "proxy datagram dial task cancelled: {e}"
            ))),
        }
    }
}

static ACTIVE_PROBE_BUNDLES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static PEAK_PROBE_BUNDLES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[doc(hidden)]
pub fn active_probe_bundles_count() -> usize {
    ACTIVE_PROBE_BUNDLES.load(Ordering::Acquire)
}

#[doc(hidden)]
pub fn reset_peak_probe_bundles_for_test() {
    PEAK_PROBE_BUNDLES.store(
        ACTIVE_PROBE_BUNDLES.load(Ordering::Acquire),
        Ordering::Release,
    );
}

#[doc(hidden)]
pub fn peak_probe_bundles_for_test() -> usize {
    PEAK_PROBE_BUNDLES.load(Ordering::Acquire)
}

#[derive(Clone)]
struct ProbeOutboundBundle {
    primary: Arc<dyn OutboundHandler>,
    aux_outbounds: Arc<Vec<Arc<dyn OutboundHandler>>>,
    shut_down: Arc<AtomicBool>,
}

impl ProbeOutboundBundle {
    fn new(
        primary: Arc<dyn OutboundHandler>,
        aux_outbounds: Vec<Arc<dyn OutboundHandler>>,
    ) -> Self {
        let cur = ACTIVE_PROBE_BUNDLES.fetch_add(1, Ordering::AcqRel) + 1;
        PEAK_PROBE_BUNDLES.fetch_max(cur, Ordering::AcqRel);
        Self {
            primary,
            aux_outbounds: Arc::new(aux_outbounds),
            shut_down: Arc::new(AtomicBool::new(false)),
        }
    }

    fn shutdown(&self) {
        if !self.shut_down.swap(true, Ordering::AcqRel) {
            ACTIVE_PROBE_BUNDLES.fetch_sub(1, Ordering::AcqRel);
        }
        self.primary.shutdown();
        let _ = self.primary.telemetry().close_all_flows();
        for aux in self.aux_outbounds.iter() {
            aux.shutdown();
            let _ = aux.telemetry().close_all_flows();
        }
    }
}

struct ProbeBundleShutdownGuard(ProbeOutboundBundle);

impl Drop for ProbeBundleShutdownGuard {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

fn validate_probe_url(raw: &str, err_msg: &str) -> std::result::Result<Url, String> {
    let parsed = Url::parse(raw).map_err(|_| err_msg.to_string())?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if (scheme != "http" && scheme != "https") || parsed.host_str().unwrap_or("").is_empty() {
        return Err(err_msg.to_string());
    }
    Ok(parsed)
}

fn collect_dialer_proxy_tags(cfg: &OutboundConfig) -> Vec<String> {
    let mut tags = Vec::new();
    if let Some(t) = cfg
        .stream_settings
        .as_ref()
        .and_then(|s| s.sockopt.as_ref())
        .and_then(|so| so.dialer_proxy.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        tags.push(t.to_string());
    }
    if let Some(dt) = cfg
        .stream_settings
        .as_ref()
        .and_then(|s| s.xhttp_settings.as_ref())
        .and_then(|xh| xh.download_settings.as_ref())
        .and_then(|ds| ds.sockopt.as_ref())
        .and_then(|so| so.dialer_proxy.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !tags.iter().any(|existing| existing == dt)
    {
        tags.push(dt.to_string());
    }
    tags
}

fn is_disallowed_balancer_outbound(ob: &OutboundConfig, tag: &str, catch_all_prefix: bool) -> bool {
    if sc_router::balancer::is_reserved_block_tag(tag) {
        return true;
    }
    let proto = ob.protocol.trim().to_ascii_lowercase();
    if matches!(proto.as_str(), "blackhole" | "block" | "dns" | "loopback") {
        return true;
    }
    if catch_all_prefix
        && (matches!(proto.as_str(), "freedom" | "direct")
            || sc_router::balancer::is_system_non_proxy_tag(tag))
    {
        return true;
    }
    false
}

fn pick_balancer_member<'a>(
    bal: &BalancerConfig,
    outbounds: &'a [OutboundConfig],
) -> Option<&'a OutboundConfig> {
    for ob in outbounds {
        let Some(tag) = ob.tag.as_deref().filter(|t| !t.is_empty()) else {
            continue;
        };
        if bal.selector.iter().any(|sel| {
            !is_disallowed_balancer_outbound(ob, tag, sel.is_empty()) && tag.starts_with(sel.as_str())
        }) {
            return Some(ob);
        }
    }
    if let Some(fb) = bal.fallback_tag.as_deref().filter(|t| !t.is_empty()) {
        return outbounds.iter().find(|o| o.tag.as_deref() == Some(fb));
    }
    None
}

fn select_primary_outbound<'a>(
    cfg: &'a EngineConfig,
    wanted_tag: &str,
) -> std::result::Result<&'a OutboundConfig, String> {
    if cfg.outbounds.is_empty() {
        return Err("ping config has no outbounds".to_string());
    }

    if !wanted_tag.is_empty() {
        let matches: Vec<&OutboundConfig> = cfg
            .outbounds
            .iter()
            .filter(|o| o.tag.as_deref() == Some(wanted_tag))
            .collect();
        if matches.len() > 1 {
            return Err(format!("duplicate outbound tag \"{wanted_tag}\""));
        }
        if let Some(found) = matches.first() {
            return Ok(found);
        }
        return Err(format!("outbound tag \"{wanted_tag}\" not found"));
    }

    let proxies: Vec<&OutboundConfig> = cfg
        .outbounds
        .iter()
        .filter(|o| o.tag.as_deref() == Some("proxy"))
        .collect();
    if proxies.len() > 1 {
        return Err("duplicate outbound tag \"proxy\"".to_string());
    }
    if let Some(found) = proxies.first() {
        return Ok(found);
    }

    Ok(&cfg.outbounds[0])
}

fn inspect_and_apply_probe_interface(
    ob_cfg: &OutboundConfig,
    req_interface: Option<&str>,
) -> std::result::Result<(OutboundConfig, Option<String>), String> {
    let mut existing_iface: Option<String> = None;

    if let Some(raw_if) = ob_cfg
        .stream_settings
        .as_ref()
        .and_then(|s| s.sockopt.as_ref())
        .and_then(|so| so.interface.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        existing_iface = Some(validate_non_tunnel_interface(raw_if)?);
    }

    if let Some(dl_if) = ob_cfg
        .stream_settings
        .as_ref()
        .and_then(|s| s.xhttp_settings.as_ref())
        .and_then(|xh| xh.download_settings.as_ref())
        .and_then(|ds| ds.sockopt.as_ref())
        .and_then(|so| so.interface.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let valid_dl = validate_non_tunnel_interface(dl_if)?;
        if existing_iface.is_none() {
            existing_iface = Some(valid_dl);
        }
    }

    let effective_iface = match req_interface.map(str::trim).filter(|s| !s.is_empty()) {
        Some(req_if) => Some(validate_non_tunnel_interface(req_if)?),
        None => existing_iface,
    };

    let mut patched = ob_cfg.clone();
    if let Some(ref iface) = effective_iface {
        let ss = patched.stream_settings.get_or_insert_with(Default::default);
        ss.sockopt
            .get_or_insert_with(Default::default)
            .interface = Some(iface.clone());
        if let Some(ref mut xh) = ss.xhttp_settings
            && let Some(ref mut ds) = xh.download_settings
        {
            ds.sockopt
                .get_or_insert_with(Default::default)
                .interface = Some(iface.clone());
        }
    }

    Ok((patched, effective_iface))
}

#[allow(clippy::too_many_arguments)]
fn resolve_dialer_proxy_chain(
    cfg: &EngineConfig,
    parent_label: &str,
    dep_tag: &str,
    depth: u8,
    visiting: &mut HashSet<String>,
    built_map: &mut HashMap<String, Arc<dyn OutboundHandler>>,
    aux_list: &mut Vec<Arc<dyn OutboundHandler>>,
    inherited_interface: Option<&str>,
    resolver: &Arc<dyn DnsResolver>,
) -> std::result::Result<(), String> {
    if depth > MAX_PROBE_DIAL_DEPTH {
        return Err(format!(
            "sockopt.dialerProxy depth limit ({MAX_PROBE_DIAL_DEPTH}) exceeded at '{dep_tag}'"
        ));
    }
    if visiting.contains(dep_tag) {
        return Err(format!(
            "outbound dependency cycle detected at tag \"{dep_tag}\""
        ));
    }
    if built_map.contains_key(dep_tag) {
        return Ok(());
    }

    let matches: Vec<&OutboundConfig> = cfg
        .outbounds
        .iter()
        .filter(|o| o.tag.as_deref() == Some(dep_tag))
        .collect();
    if matches.len() > 1 {
        return Err(format!(
            "outbound \"{parent_label}\" depends on duplicate outbound tag \"{dep_tag}\""
        ));
    }

    let target_cfg = if let Some(found) = matches.first() {
        *found
    } else if let Some(bal) = cfg
        .routing
        .as_ref()
        .and_then(|r| r.balancers.iter().find(|b| b.tag == dep_tag))
        && let Some(member) = pick_balancer_member(bal, &cfg.outbounds)
    {
        member
    } else {
        return Err(format!(
            "outbound \"{parent_label}\" depends on missing outbound \"{dep_tag}\""
        ));
    };

    let (patched_target_cfg, hop_iface) =
        inspect_and_apply_probe_interface(target_cfg, inherited_interface)?;
    let hop_resolver = if hop_iface.as_deref() == inherited_interface {
        Arc::clone(resolver)
    } else {
        build_probe_dns_resolver(hop_iface.as_deref())?
    };

    visiting.insert(dep_tag.to_string());
    for nested_dep in collect_dialer_proxy_tags(&patched_target_cfg) {
        resolve_dialer_proxy_chain(
            cfg,
            dep_tag,
            &nested_dep,
            depth + 1,
            visiting,
            built_map,
            aux_list,
            hop_iface.as_deref(),
            &hop_resolver,
        )?;
    }
    visiting.remove(dep_tag);

    // If `dep_tag` was a balancer whose picked member was already built under its own tag, reuse it.
    if let Some(member_tag) = patched_target_cfg.tag.as_deref().filter(|t| !t.is_empty())
        && let Some(existing) = built_map.get(member_tag).cloned()
    {
        built_map.insert(dep_tag.to_string(), existing);
        return Ok(());
    }

    let handler =
        build_outbound(&patched_target_cfg, Arc::clone(&hop_resolver)).map_err(|e| e.to_string())?;
    if let Some(member_tag) = patched_target_cfg.tag.as_deref().filter(|t| !t.is_empty())
        && member_tag != dep_tag
    {
        built_map.insert(member_tag.to_string(), Arc::clone(&handler));
    }
    built_map.insert(dep_tag.to_string(), Arc::clone(&handler));
    aux_list.push(handler);
    Ok(())
}

fn prepare_probe_outbound(
    xray_json: &str,
    wanted_tag: &str,
    req_interface: Option<&str>,
    default_resolver: &Arc<dyn DnsResolver>,
) -> std::result::Result<ProbeOutboundBundle, String> {
    let trimmed = xray_json.trim();
    if trimmed.is_empty() {
        return Err("ping Xray JSON is empty".to_string());
    }
    let cfg = parse_engine_config(trimmed).map_err(|e| format!("invalid ping config: {e}"))?;
    let raw_primary_cfg = select_primary_outbound(&cfg, wanted_tag)?;
    let (primary_cfg, eff_iface) =
        inspect_and_apply_probe_interface(raw_primary_cfg, req_interface)?;

    let req_clean = req_interface.map(str::trim).filter(|s| !s.is_empty());
    let item_resolver = if eff_iface.is_some() && eff_iface.as_deref() != req_clean {
        build_probe_dns_resolver(eff_iface.as_deref())?
    } else if let Some(ref iface) = eff_iface {
        // When `req_interface` was provided, build (or validate) the physical interface resolver.
        let _ = iface;
        Arc::clone(default_resolver)
    } else {
        Arc::clone(default_resolver)
    };

    let primary =
        build_outbound(&primary_cfg, Arc::clone(&item_resolver)).map_err(|e| e.to_string())?;

    let direct_deps = collect_dialer_proxy_tags(&primary_cfg);
    if direct_deps.is_empty() {
        return Ok(ProbeOutboundBundle::new(primary, Vec::new()));
    }

    let primary_label = primary_cfg
        .tag
        .as_deref()
        .filter(|t| !t.is_empty())
        .unwrap_or("__default__");

    let mut visiting = HashSet::new();
    if let Some(t) = primary_cfg.tag.as_deref().filter(|t| !t.is_empty()) {
        visiting.insert(t.to_string());
    }

    let mut built_map: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
    let mut aux_list: Vec<Arc<dyn OutboundHandler>> = Vec::new();

    for dep in direct_deps {
        if let Err(err) = resolve_dialer_proxy_chain(
            &cfg,
            primary_label,
            &dep,
            1,
            &mut visiting,
            &mut built_map,
            &mut aux_list,
            eff_iface.as_deref(),
            &item_resolver,
        ) {
            primary.shutdown();
            for aux in aux_list {
                aux.shutdown();
            }
            return Err(err);
        }
    }

    let weak_outbounds: HashMap<String, Weak<dyn OutboundHandler>> = built_map
        .iter()
        .map(|(k, h)| (k.clone(), Arc::downgrade(h)))
        .collect();
    let dialer: Arc<dyn ProxyDialer> = Arc::new(ProbeProxyDialer {
        outbounds: weak_outbounds,
    });

    primary.set_proxy_dialer(Arc::clone(&dialer));
    for aux in &aux_list {
        aux.set_proxy_dialer(Arc::clone(&dialer));
    }

    Ok(ProbeOutboundBundle::new(primary, aux_list))
}

fn validate_probe_outbound_spec(
    xray_json: &str,
    wanted_tag: &str,
    req_interface: Option<&str>,
    default_resolver: &Arc<dyn DnsResolver>,
) -> std::result::Result<(), String> {
    let bundle = prepare_probe_outbound(xray_json, wanted_tag, req_interface, default_resolver)?;
    bundle.shutdown();
    Ok(())
}

async fn http_probe_once(
    handler: &Arc<dyn OutboundHandler>,
    url: &Url,
    method: &str,
    timeout: Duration,
) -> std::result::Result<i64, (i64, String)> {
    let host = url
        .host_str()
        .ok_or_else(|| (PING_DELAY_ERROR, "missing probe host".to_string()))?
        .to_string();
    let is_https = url.scheme().eq_ignore_ascii_case("https");
    let port = url
        .port_or_known_default()
        .unwrap_or(if is_https { 443 } else { 80 });
    let target = TargetAddr::Domain(host.clone(), port);

    let mut path_and_query = url.path().to_string();
    if path_and_query.is_empty() {
        path_and_query.push('/');
    }
    if let Some(q) = url.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let started = Instant::now();
    ACTIVE_PROBE_SOCKETS.fetch_add(1, Ordering::Relaxed);
    let _guard = scopeguard_probe();

    let fut = async {
        let raw_stream: BoxStream = handler.connect_stream(&target).await?;
        let req_bytes = format!(
            "{method} {path_and_query} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8.7.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );

        if is_https {
            let mut tls = sc_transport::tls::connect_tls(
                raw_stream,
                &target,
                None,
                Some(&["http/1.1"]),
                false,
            )
            .await?;
            tls.write_all(req_bytes.as_bytes()).await?;
            tls.flush().await?;
            read_http_probe_response(&mut tls, method.eq_ignore_ascii_case("GET")).await?;
            let _ = tls.shutdown().await;
        } else {
            let mut s = raw_stream;
            s.write_all(req_bytes.as_bytes()).await?;
            s.flush().await?;
            read_http_probe_response(&mut s, method.eq_ignore_ascii_case("GET")).await?;
            let _ = s.shutdown().await;
        }
        Ok::<(), ScError>(())
    };

    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(())) => Ok(started.elapsed().as_millis() as i64),
        Ok(Err(e)) => {
            let elapsed = started.elapsed().as_millis() as i64;
            let code = if (elapsed - timeout.as_millis() as i64).abs() < 50 {
                PING_DELAY_TIMEOUT
            } else {
                PING_DELAY_ERROR
            };
            Err((code, e.to_string()))
        }
        Err(_) => Err((PING_DELAY_TIMEOUT, "probe timed out".to_string())),
    }
}

fn inspect_http_probe_headers(hdr_bytes: &[u8]) -> (bool, Option<usize>) {
    let text = String::from_utf8_lossy(hdr_bytes);
    let mut lines = text.lines();
    let status_line = lines.next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    // RFC 9112: 1xx, 204 No Content, and 304 Not Modified never carry a message body.
    if (100..200).contains(&status_code) || status_code == 204 || status_code == 304 {
        return (true, Some(0));
    }
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
            && let Ok(parsed) = v.trim().parse::<usize>()
        {
            content_len = Some(parsed);
        }
    }
    (false, content_len)
}

async fn read_http_probe_response<S: tokio::io::AsyncRead + Unpin>(
    s: &mut S,
    drain_body: bool,
) -> Result<()> {
    const MAX_PROBE_BODY_BYTES: usize = 1024 * 1024;
    let mut buf = [0u8; 4096];
    let mut acc = Vec::with_capacity(512);
    let mut headers_done = false;
    let mut body_bytes = 0usize;
    let mut expected_body_len: Option<usize> = None;

    loop {
        let n = s.read(&mut buf).await?;
        if n == 0 {
            if !headers_done {
                return Err(ScError::Protocol("EOF before HTTP response headers".into()));
            }
            if let Some(exp) = expected_body_len {
                let req_min = exp.min(MAX_PROBE_BODY_BYTES);
                if body_bytes < req_min {
                    return Err(ScError::Protocol(format!(
                        "short body: {body_bytes} of {exp} bytes"
                    )));
                }
            }
            return Ok(());
        }
        if !headers_done {
            acc.extend_from_slice(&buf[..n]);
            let hdr_end = acc
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|p| p + 4)
                .or_else(|| acc.windows(2).position(|w| w == b"\n\n").map(|p| p + 2));
            if acc.starts_with(b"HTTP/")
                && let Some(end_idx) = hdr_end
            {
                if !drain_body {
                    return Ok(());
                }
                let (zero_body_status, clen) = inspect_http_probe_headers(&acc[..end_idx]);
                body_bytes = acc.len().saturating_sub(end_idx);
                expected_body_len = clen;
                acc.clear();
                acc.shrink_to_fit();
                if zero_body_status {
                    return Ok(());
                }
                if let Some(exp) = expected_body_len
                    && body_bytes >= exp.min(MAX_PROBE_BODY_BYTES)
                {
                    return Ok(());
                }
                headers_done = true;
            } else if acc.len() > 16_384 {
                if acc.starts_with(b"HTTP/") {
                    if !drain_body {
                        return Ok(());
                    }
                    headers_done = true;
                    acc.clear();
                } else {
                    return Err(ScError::Protocol("invalid HTTP response header".into()));
                }
            }
        } else {
            body_bytes = body_bytes.saturating_add(n);
            if let Some(exp) = expected_body_len
                && body_bytes >= exp.min(MAX_PROBE_BODY_BYTES)
            {
                return Ok(());
            }
            if body_bytes >= MAX_PROBE_BODY_BYTES {
                return Ok(());
            }
        }
    }
}

struct ProbeSocketGuard;
impl Drop for ProbeSocketGuard {
    fn drop(&mut self) {
        ACTIVE_PROBE_SOCKETS.fetch_sub(1, Ordering::Relaxed);
    }
}
fn scopeguard_probe() -> ProbeSocketGuard {
    ProbeSocketGuard
}

pub fn validate_ping_batch(req: &PingBatchRequest) -> std::result::Result<Url, String> {
    if req.configs.is_empty() {
        return Err("ping batch configs are empty".to_string());
    }
    if req.configs.len() > MAX_PING_BATCH {
        return Err(format!(
            "ping batch contains more than {MAX_PING_BATCH} configs"
        ));
    }
    if req.timeout <= 0 {
        return Err("ping batch timeout must be greater than zero".to_string());
    }
    if !req.method.is_empty()
        && !req.method.eq_ignore_ascii_case("HEAD")
        && !req.method.eq_ignore_ascii_case("GET")
    {
        return Err("ping batch method must be HEAD or GET".to_string());
    }
    if let Some(raw_if) = req.interface.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        validate_non_tunnel_interface(raw_if)?;
    }
    validate_probe_url(
        &req.url,
        "ping batch URL must be an absolute HTTP or HTTPS URL",
    )
}

pub async fn run_ping_batch(req: PingBatchRequest, url: Url) -> Vec<PingBatchItemResponse> {
    let req_iface = req
        .interface
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let resolver: Arc<dyn DnsResolver> = match build_probe_dns_resolver(req_iface) {
        Ok(r) => r,
        Err(err) => {
            return (0..req.configs.len())
                .map(|_| PingBatchItemResponse {
                    success: false,
                    delay: PING_DELAY_ERROR,
                    error: Some(err.clone()),
                })
                .collect();
        }
    };
    let timeout = Duration::from_secs(req.timeout as u64);
    let http_method: &'static str = if req.method.eq_ignore_ascii_case("GET") {
        "GET"
    } else {
        "HEAD"
    };

    let mut prepared: Vec<Option<ProbeOutboundBundle>> = Vec::with_capacity(req.configs.len());
    let mut results: Vec<PingBatchItemResponse> = Vec::with_capacity(req.configs.len());

    for item in &req.configs {
        match prepare_probe_outbound(&item.xray_json, &item.outbound_tag, req_iface, &resolver) {
            Ok(bundle) => {
                prepared.push(Some(bundle));
                results.push(PingBatchItemResponse {
                    success: false,
                    delay: PING_DELAY_ERROR,
                    error: None,
                });
            }
            Err(err) => {
                prepared.push(None);
                results.push(PingBatchItemResponse {
                    success: false,
                    delay: PING_DELAY_ERROR,
                    error: Some(err),
                });
            }
        }
    }

    let mut join_set = tokio::task::JoinSet::new();
    for (idx, bundle_opt) in prepared.into_iter().enumerate() {
        if let Some(b) = bundle_opt {
            let u = url.clone();
            join_set.spawn(async move {
                let guard = ProbeBundleShutdownGuard(b);
                let res = http_probe_once(&guard.0.primary, &u, http_method, timeout).await;
                drop(guard);
                (idx, res)
            });
        }
    }

    while let Some(joined) = join_set.join_next().await {
        if let Ok((idx, outcome)) = joined {
            match outcome {
                Ok(delay) => {
                    results[idx] = PingBatchItemResponse {
                        success: true,
                        delay,
                        error: None,
                    };
                }
                Err((delay, msg)) => {
                    results[idx] = PingBatchItemResponse {
                        success: false,
                        delay,
                        error: Some(msg),
                    };
                }
            }
        }
    }

    results
}

// MARK: - PingStream Registry

struct PingStreamJob {
    state: Mutex<JobInner>,
    cancel_tx: watch::Sender<bool>,
}

struct JobInner {
    results: Vec<PingStreamItemResult>,
    finished: bool,
    finished_at: Option<Instant>,
    last_poll: Instant,
    error: Option<String>,
}

pub struct PingStreamRegistry {
    jobs: Mutex<HashMap<String, Arc<PingStreamJob>>>,
}

impl PingStreamRegistry {
    pub fn new() -> Self {
        Self {
            jobs: Mutex::new(HashMap::new()),
        }
    }

    fn sweep_expired(&self, map: &mut HashMap<String, Arc<PingStreamJob>>) {
        let now = Instant::now();
        map.retain(|_, job| {
            let g = job.state.lock();
            if let Some(fin) = g.finished_at {
                now.saturating_duration_since(fin) < Duration::from_secs(30)
            } else {
                true
            }
        });
    }

    pub fn start(
        self: &Arc<Self>,
        rt: &tokio::runtime::Handle,
        req: PingStreamStartRequest,
    ) -> std::result::Result<String, String> {
        if req.configs.is_empty() {
            return Err("ping stream configs are empty".into());
        }
        if req.configs.len() > MAX_PING_STREAM_ITEMS {
            return Err(format!(
                "ping stream contains more than {MAX_PING_STREAM_ITEMS} configs"
            ));
        }
        if req.timeout <= 0 || req.timeout > 30 {
            return Err("ping stream timeout must be within 1...30".into());
        }
        if req.concurrency == 0 || req.concurrency > 16 {
            return Err("ping stream concurrency must be within 1...16".into());
        }
        if let Some(raw_if) = req.interface.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            validate_non_tunnel_interface(raw_if)?;
        }
        let method = if req.method.is_empty() {
            "HEAD".to_string()
        } else if req.method == "HEAD" || req.method == "GET" {
            req.method.clone()
        } else {
            return Err("ping stream method must be HEAD or GET".into());
        };
        let url = validate_probe_url(
            &req.url,
            "ping stream URL must be an absolute HTTP or HTTPS URL",
        )?;

        let mut map = self.jobs.lock();
        self.sweep_expired(&mut map);
        let running_count = map.values().filter(|j| !j.state.lock().finished).count();
        if running_count >= MAX_PING_STREAM_JOBS {
            return Err(format!("too many ping streams ({running_count})"));
        }

        let mut id_bytes = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut id_bytes);
        let id: String = id_bytes.iter().map(|b| format!("{b:02x}")).collect();

        let initial_results = (0..req.configs.len())
            .map(|_| PingStreamItemResult {
                state: "pending".into(),
                success: false,
                delay: 0,
                error: None,
            })
            .collect();

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let job = Arc::new(PingStreamJob {
            state: Mutex::new(JobInner {
                results: initial_results,
                finished: false,
                finished_at: None,
                last_poll: Instant::now(),
                error: None,
            }),
            cancel_tx,
        });
        map.insert(id.clone(), Arc::clone(&job));
        drop(map);

        let reg = Arc::clone(self);
        let job_id = id.clone();
        rt.spawn(async move {
            run_ping_stream_job(reg, job_id, job, cancel_rx, req, url, method).await;
        });

        Ok(id)
    }

    pub fn start_batch(
        self: &Arc<Self>,
        rt: &tokio::runtime::Handle,
        req: PingBatchRequest,
    ) -> std::result::Result<(), String> {
        let job_id = req.id.trim().to_string();
        if job_id.is_empty() {
            return Err("pingBatchStart requires non-empty id".into());
        }
        if req.configs.is_empty() {
            return Err("ping batch configs are empty".into());
        }
        if req.configs.len() > MAX_PING_STREAM_ITEMS {
            return Err(format!(
                "ping batch contains more than {MAX_PING_STREAM_ITEMS} configs"
            ));
        }
        if req.timeout <= 0 || req.timeout > 30 {
            return Err("ping batch timeout must be within 1...30".into());
        }
        if let Some(raw_if) = req.interface.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            validate_non_tunnel_interface(raw_if)?;
        }
        let method = if req.method.is_empty() || req.method.eq_ignore_ascii_case("HEAD") {
            "HEAD".to_string()
        } else if req.method.eq_ignore_ascii_case("GET") {
            "GET".to_string()
        } else {
            return Err("ping batch method must be HEAD or GET".into());
        };
        let url = validate_probe_url(
            &req.url,
            "ping batch URL must be an absolute HTTP or HTTPS URL",
        )?;

        let stream_req = PingStreamStartRequest {
            configs: req
                .configs
                .into_iter()
                .enumerate()
                .map(|(idx, c)| PingStreamItemRequest {
                    xray_json: c.xray_json,
                    outbound_tag: c.outbound_tag,
                    group: idx as i64,
                })
                .collect(),
            timeout: req.timeout,
            url: req.url,
            method: method.clone(),
            concurrency: 6,
            interface: req.interface,
        };

        let mut map = self.jobs.lock();
        self.sweep_expired(&mut map);
        if let Some(prev) = map.remove(&job_id) {
            let _ = prev.cancel_tx.send(true);
        }
        let running_count = map.values().filter(|j| !j.state.lock().finished).count();
        if running_count >= MAX_PING_STREAM_JOBS {
            return Err(format!("too many ping jobs ({running_count})"));
        }

        let initial_results = (0..stream_req.configs.len())
            .map(|_| PingStreamItemResult {
                state: "pending".into(),
                success: false,
                delay: 0,
                error: None,
            })
            .collect();

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let job = Arc::new(PingStreamJob {
            state: Mutex::new(JobInner {
                results: initial_results,
                finished: false,
                finished_at: None,
                last_poll: Instant::now(),
                error: None,
            }),
            cancel_tx,
        });
        map.insert(job_id.clone(), Arc::clone(&job));
        drop(map);

        let reg = Arc::clone(self);
        rt.spawn(async move {
            run_ping_stream_job(reg, job_id, job, cancel_rx, stream_req, url, method).await;
        });
        Ok(())
    }

    pub fn poll_batch(&self, id: &str) -> std::result::Result<PingBatchPollResponse, String> {
        let snap = self.poll(id)?;
        let items = snap
            .results
            .into_iter()
            .map(|r| PingBatchPollItemResponse {
                done: r.state != "pending",
                success: r.success,
                delay: r.delay,
                error: r.error,
            })
            .collect();
        Ok(PingBatchPollResponse {
            results: items,
            finished: snap.finished,
            error: snap.error,
        })
    }

    pub fn poll(&self, id: &str) -> std::result::Result<PingStreamPollResponse, String> {
        let mut map = self.jobs.lock();
        self.sweep_expired(&mut map);
        let Some(job) = map.get(id).cloned() else {
            return Err("ping stream not found".into());
        };
        let resp = {
            let mut g = job.state.lock();
            g.last_poll = Instant::now();
            PingStreamPollResponse {
                results: g.results.clone(),
                finished: g.finished,
                error: g.error.clone(),
            }
        };
        if resp.finished {
            map.remove(id);
        }
        Ok(resp)
    }

    pub fn cancel(&self, id: &str) {
        let mut map = self.jobs.lock();
        if let Some(job) = map.remove(id) {
            let _ = job.cancel_tx.send(true);
            let mut g = job.state.lock();
            g.finished = true;
            g.finished_at = Some(Instant::now());
            g.error = Some("ping stream cancelled".into());
        }
    }
}

impl Default for PingStreamRegistry {
    fn default() -> Self {
        Self::new()
    }
}

async fn run_ping_stream_job(
    _reg: Arc<PingStreamRegistry>,
    _job_id: String,
    job: Arc<PingStreamJob>,
    mut cancel_rx: watch::Receiver<bool>,
    req: PingStreamStartRequest,
    url: Url,
    method: String,
) {
    let req_iface_owned = req
        .interface
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let resolver: Arc<dyn DnsResolver> = match build_probe_dns_resolver(req_iface_owned.as_deref()) {
        Ok(r) => r,
        Err(err) => {
            let mut g = job.state.lock();
            for item_res in &mut g.results {
                *item_res = PingStreamItemResult {
                    state: "invalid".into(),
                    success: false,
                    delay: PING_DELAY_ERROR,
                    error: Some(err.clone()),
                };
            }
            g.finished = true;
            g.finished_at = Some(Instant::now());
            return;
        }
    };
    let mut valid_items: Vec<(usize, PingStreamItemRequest)> =
        Vec::with_capacity(req.configs.len());

    // Validate each config one at a time and immediately release its temporary bundle so
    // we never hold up to 128 pre-built QUIC/H2/H3 outbound bundles in memory simultaneously.
    for (idx, item) in req.configs.into_iter().enumerate() {
        match validate_probe_outbound_spec(
            &item.xray_json,
            &item.outbound_tag,
            req_iface_owned.as_deref(),
            &resolver,
        ) {
            Ok(()) => valid_items.push((idx, item)),
            Err(err) => {
                let mut g = job.state.lock();
                g.results[idx] = PingStreamItemResult {
                    state: "invalid".into(),
                    success: false,
                    delay: PING_DELAY_ERROR,
                    error: Some(err),
                };
            }
        }
    }

    if valid_items.is_empty() {
        let mut g = job.state.lock();
        g.finished = true;
        g.finished_at = Some(Instant::now());
        return;
    }

    // Group cancellation channels (> 0): the first winner immediately cancels siblings in-flight.
    let mut group_cancels: HashMap<i64, (Arc<watch::Sender<bool>>, watch::Receiver<bool>)> =
        HashMap::new();
    for (_, item) in &valid_items {
        if item.group > 0 {
            group_cancels.entry(item.group).or_insert_with(|| {
                let (tx, rx) = watch::channel(false);
                (Arc::new(tx), rx)
            });
        }
    }

    // Watchdog for 20s unpolled abandonment
    let job_wd = Arc::clone(&job);
    let wd_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            let abandoned = {
                let g = job_wd.state.lock();
                if g.finished {
                    return;
                }
                g.last_poll.elapsed() > Duration::from_secs(20)
            };
            if abandoned {
                let _ = job_wd.cancel_tx.send(true);
                let mut g = job_wd.state.lock();
                g.error = Some("ping stream cancelled".into());
                return;
            }
        }
    });

    let sem = Arc::new(Semaphore::new(req.concurrency));
    let timeout = Duration::from_secs(req.timeout as u64);
    let mut join_set = tokio::task::JoinSet::new();

    for (idx, item) in valid_items {
        let sem_c = Arc::clone(&sem);
        let job_c = Arc::clone(&job);
        let url_c = url.clone();
        let method_c = method.clone();
        let resolver_c = Arc::clone(&resolver);
        let req_iface_c = req_iface_owned.clone();
        let mut cancel_c = cancel_rx.clone();
        let group_pair = if item.group > 0 {
            group_cancels
                .get(&item.group)
                .map(|(tx, rx)| (Arc::clone(tx), rx.clone()))
        } else {
            None
        };

        join_set.spawn(async move {
            let permit = tokio::select! {
                _ = cancel_c.changed() => return,
                p = sem_c.acquire_owned() => match p {
                    Ok(p) => p,
                    Err(_) => return,
                }
            };
            let _permit = permit;

            if *cancel_c.borrow() {
                return;
            }
            if let Some((_, ref grx)) = group_pair
                && *grx.borrow()
            {
                let mut g = job_c.state.lock();
                g.results[idx] = PingStreamItemResult {
                    state: "skipped".into(),
                    success: false,
                    delay: 0,
                    error: None,
                };
                return;
            }

            let bundle = match prepare_probe_outbound(
                &item.xray_json,
                &item.outbound_tag,
                req_iface_c.as_deref(),
                &resolver_c,
            ) {
                    Ok(b) => b,
                    Err(err) => {
                        let mut g = job_c.state.lock();
                        g.results[idx] = PingStreamItemResult {
                            state: "invalid".into(),
                            success: false,
                            delay: PING_DELAY_ERROR,
                            error: Some(err),
                        };
                        return;
                    }
                };
            // Drop guard guarantees `bundle.shutdown()` runs immediately when this single probe ends or aborts!
            let bundle_guard = ProbeBundleShutdownGuard(bundle);

            let probe_res = if let Some((_, mut grx)) = group_pair.as_ref().map(|(t, r)| (t, r.clone())) {
                tokio::select! {
                    _ = cancel_c.changed() => return,
                    _ = grx.changed() => {
                        drop(bundle_guard);
                        let mut g = job_c.state.lock();
                        g.results[idx] = PingStreamItemResult {
                            state: "skipped".into(),
                            success: false,
                            delay: 0,
                            error: None,
                        };
                        return;
                    }
                    r = http_probe_once(&bundle_guard.0.primary, &url_c, &method_c, timeout) => r,
                }
            } else {
                tokio::select! {
                    _ = cancel_c.changed() => return,
                    r = http_probe_once(&bundle_guard.0.primary, &url_c, &method_c, timeout) => r,
                }
            };

            // Shut down QUIC/H2/H3 sessions & release permit before recording completion.
            drop(bundle_guard);

            let mut g = job_c.state.lock();
            if let Some((_, ref grx)) = group_pair
                && *grx.borrow()
                && probe_res.is_err()
            {
                g.results[idx] = PingStreamItemResult {
                    state: "skipped".into(),
                    success: false,
                    delay: 0,
                    error: None,
                };
                return;
            }

            match probe_res {
                Ok(delay) => {
                    if let Some((ref gtx, _)) = group_pair {
                        let _ = gtx.send(true);
                    }
                    g.results[idx] = PingStreamItemResult {
                        state: "done".into(),
                        success: true,
                        delay,
                        error: None,
                    };
                }
                Err((delay, msg)) => {
                    g.results[idx] = PingStreamItemResult {
                        state: "done".into(),
                        success: false,
                        delay,
                        error: Some(msg),
                    };
                }
            }
        });
    }

    loop {
        tokio::select! {
            _ = cancel_rx.changed() => {
                if *cancel_rx.borrow() {
                    join_set.abort_all();
                    break;
                }
            }
            next = join_set.join_next() => {
                if next.is_none() {
                    break;
                }
            }
        }
    }
    while join_set.join_next().await.is_some() {}

    wd_handle.abort();

    let mut g = job.state.lock();
    for r in &mut g.results {
        if r.state == "pending" {
            r.state = "skipped".into();
        }
    }
    g.finished = true;
    g.finished_at = Some(Instant::now());
}

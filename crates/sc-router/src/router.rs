//! Core `RouterEngine` implementing `TrafficDispatcher`: sequential Xray rule matching,
//! `domainStrategy` (`AsIs`, `IPIfNonMatch`, `IPOnDemand`), `dns.hosts` SafeSearch & block overrides,
//! TCP HTTP/TLS sniffing (`routeOnly` aware), `loopback` re-evaluation, Balancers & Observatory.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, OnceLock, Weak};
use std::task::{Context, Poll};

use async_trait::async_trait;
use sc_types::config::{EngineConfig, OutboundConfig, RoutingRule, SniffingConfig, StreamSettings};
use sc_types::stats::OutboundTelemetry;
use sc_types::{
    AsyncStream, BoxDatagram, BoxStream, DnsResolver, ScError, HostOverride, OutboundDatagram,
    OutboundHandler, ProxyDialer, Result, RouteContext, TargetAddr, TrafficDispatcher,
    box_io_stream, current_proxy_dial_depth, with_proxy_dial_depth,
};
use parking_lot::{Mutex, RwLock};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::balancer::{Balancer, ObservatoryHandle, ObservatoryTable, start_observatory};
use crate::dns::RouterDnsResolver;
use crate::geodata::{DomainMatcher, DomainType, IpMatcher};
use crate::sniffer;

const MAX_PROXY_DIAL_DEPTH: u8 = 4;
const MAX_LOOPBACK_HOPS: usize = 8;

tokio::task_local! {
    static IN_DNS_OUTBOUND_DIAL: bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainStrategy {
    AsIs,
    IpIfNonMatch,
    IpOnDemand,
}

impl DomainStrategy {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("ipifnonmatch") => Self::IpIfNonMatch,
            Some("ipondemand") => Self::IpOnDemand,
            _ => Self::AsIs,
        }
    }
}

#[derive(Clone, Debug)]
enum RuleDestination {
    Outbound(String),
    Balancer(String),
}

#[derive(Default)]
struct RuleCompileCache {
    domains: HashMap<(Vec<String>, DomainType), Arc<DomainMatcher>>,
    ips: HashMap<Vec<String>, Arc<IpMatcher>>,
}

impl RuleCompileCache {
    fn compile_domains(
        &mut self,
        rules: &[String],
        default_type: DomainType,
        asset_dir: Option<&Path>,
    ) -> Result<Arc<DomainMatcher>> {
        let norm_key: Vec<String> = rules.iter().map(|s| s.trim().to_string()).collect();
        let cache_key = (norm_key, default_type);
        if let Some(existing) = self.domains.get(&cache_key) {
            return Ok(Arc::clone(existing));
        }
        let compiled = Arc::new(DomainMatcher::from_rules(rules, default_type, asset_dir)?);
        self.domains.insert(cache_key, Arc::clone(&compiled));
        Ok(compiled)
    }

    fn compile_ips(
        &mut self,
        rules: &[String],
        asset_dir: Option<&Path>,
    ) -> Result<Arc<IpMatcher>> {
        let norm_key: Vec<String> = rules.iter().map(|s| s.trim().to_string()).collect();
        if let Some(existing) = self.ips.get(&norm_key) {
            return Ok(Arc::clone(existing));
        }
        let compiled = Arc::new(IpMatcher::from_rules(rules, asset_dir)?);
        self.ips.insert(norm_key, Arc::clone(&compiled));
        Ok(compiled)
    }
}

/// Check whether a non-empty `localOS` rule list matches `platform` (`"ios"`, `"macos"`, etc.).
pub fn local_os_matches_for(local_os: &[String], platform: &str) -> bool {
    local_os.iter().any(|raw| {
        let os = raw.trim();
        if os.is_empty() {
            return false;
        }
        match platform {
            "ios" => os.eq_ignore_ascii_case("ios") || os.eq_ignore_ascii_case("darwin"),
            "macos" => os.eq_ignore_ascii_case("macos") || os.eq_ignore_ascii_case("darwin"),
            other => os.eq_ignore_ascii_case(other),
        }
    })
}

fn current_target_os() -> &'static str {
    #[cfg(target_os = "ios")]
    {
        "ios"
    }
    #[cfg(target_os = "macos")]
    {
        "macos"
    }
    #[cfg(not(any(target_os = "ios", target_os = "macos")))]
    {
        std::env::consts::OS
    }
}

struct CompiledRule {
    domain: Option<Arc<DomainMatcher>>,
    ip: Option<Arc<IpMatcher>>,
    source_ip: Option<Arc<IpMatcher>>,
    ports: Option<Vec<(u16, u16)>>,
    source_ports: Option<Vec<(u16, u16)>>,
    networks: Option<Vec<Box<str>>>,
    protocols: Option<Vec<Box<str>>>,
    inbound_tags: Option<HashSet<String>>,
    destination: RuleDestination,
}

impl CompiledRule {
    fn from_config(
        rule: &RoutingRule,
        asset_dir: Option<&Path>,
        cache: &mut RuleCompileCache,
    ) -> Result<Option<Self>> {
        let destination = if let Some(ref out_tag) = rule.outbound_tag
            && !out_tag.is_empty()
        {
            RuleDestination::Outbound(out_tag.clone())
        } else if let Some(ref bal_tag) = rule.balancer_tag
            && !bal_tag.is_empty()
        {
            RuleDestination::Balancer(bal_tag.clone())
        } else {
            return Ok(None);
        };

        if rule.enabled == Some(false) {
            return Ok(None);
        }
        if let Some(ref rt) = rule.rule_type
            && !rt.trim().is_empty()
            && !rt.trim().eq_ignore_ascii_case("field")
        {
            return Ok(None);
        }

        // Skip unsupported server/desktop-only or unknown rule conditions so they NEVER turn into a catch-all!
        let has_unknown_extra = rule.extra_fields.iter().any(|(k, v)| {
            !v.is_null()
                && !k.eq_ignore_ascii_case("ruletag")
                && !k.eq_ignore_ascii_case("rule_tag")
                && !k.eq_ignore_ascii_case("domainmatcher")
                && !k.eq_ignore_ascii_case("domain_matcher")
        });
        if !rule.process.is_empty()
            || !rule.user.is_empty()
            || rule.attrs.as_ref().is_some_and(|v| !v.is_null())
            || rule.vless_route.as_ref().is_some_and(|v| !v.is_null())
            || has_unknown_extra
        {
            return Ok(None);
        }

        let mut has_local_os = false;
        if !rule.local_os.is_empty() {
            if !local_os_matches_for(&rule.local_os, current_target_os()) {
                return Ok(None);
            }
            has_local_os = true;
        }

        let domain = if rule.domain.is_empty() {
            None
        } else {
            Some(cache.compile_domains(&rule.domain, DomainType::Plain, asset_dir)?)
        };

        let ip = if rule.ip.is_empty() {
            None
        } else {
            Some(cache.compile_ips(&rule.ip, asset_dir)?)
        };

        let source_ip = if rule.source.is_empty() {
            None
        } else {
            Some(cache.compile_ips(&rule.source, asset_dir)?)
        };

        let ports = match &rule.port {
            Some(val) => {
                let parsed = parse_port_ranges(val)?;
                if parsed.is_empty() {
                    None
                } else {
                    Some(parsed)
                }
            }
            None => None,
        };

        let source_ports = match &rule.source_port {
            Some(val) => {
                let parsed = parse_port_ranges(val)?;
                if parsed.is_empty() {
                    None
                } else {
                    Some(parsed)
                }
            }
            None => None,
        };

        let networks = rule.network.as_ref().and_then(|s| {
            let list: Vec<Box<str>> = s
                .split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(|part| part.to_ascii_lowercase().into_boxed_str())
                .collect();
            if list.is_empty() { None } else { Some(list) }
        });

        let protocols = if rule.protocol.is_empty() {
            None
        } else {
            let list: Vec<Box<str>> = rule
                .protocol
                .iter()
                .map(|p| p.trim())
                .filter(|p| !p.is_empty())
                .map(|p| p.to_ascii_lowercase().into_boxed_str())
                .collect();
            if list.is_empty() { None } else { Some(list) }
        };

        let inbound_tags = if rule.inbound_tag.is_empty() {
            None
        } else {
            let set: HashSet<String> = rule
                .inbound_tag
                .iter()
                .map(|t| t.trim())
                .filter(|t| !t.is_empty())
                .map(str::to_string)
                .collect();
            if set.is_empty() { None } else { Some(set) }
        };

        let has_any_condition = has_local_os
            || domain.is_some()
            || ip.is_some()
            || source_ip.is_some()
            || ports.is_some()
            || source_ports.is_some()
            || networks.is_some()
            || protocols.is_some()
            || inbound_tags.is_some();

        if !has_any_condition {
            return Ok(None);
        }

        Ok(Some(Self {
            domain,
            ip,
            source_ip,
            ports,
            source_ports,
            networks,
            protocols,
            inbound_tags,
            destination,
        }))
    }

    fn matches_non_ip(&self, ctx: &RouteContext, effective_domain: Option<&str>) -> bool {
        if let Some(ref inbounds) = self.inbound_tags {
            match ctx.inbound_tag.as_deref() {
                Some(t) if inbounds.contains(t) => {}
                _ => return false,
            }
        }

        if let Some(ref nets) = self.networks
            && !nets.iter().any(|n| n.eq_ignore_ascii_case(ctx.network))
        {
            return false;
        }

        if let Some(ref port_ranges) = self.ports {
            let p = ctx.target.port();
            if !port_ranges.iter().any(|&(lo, hi)| p >= lo && p <= hi) {
                return false;
            }
        }

        if let Some(ref src_port_ranges) = self.source_ports {
            let Some(src_sa) = ctx.source_addr else {
                return false;
            };
            let sp = src_sa.port();
            if !src_port_ranges.iter().any(|&(lo, hi)| sp >= lo && sp <= hi) {
                return false;
            }
        }

        if let Some(ref src_ip_matcher) = self.source_ip {
            let Some(src_sa) = ctx.source_addr else {
                return false;
            };
            if !src_ip_matcher.matches(src_sa.ip()) {
                return false;
            }
        }

        if let Some(ref protos) = self.protocols {
            let Some(sniffed) = ctx.sniffed_protocol else {
                return false;
            };
            let sniffed_bytes = sniffed.as_bytes();
            let ok = protos.iter().any(|rule_p| {
                let rb = rule_p.as_bytes();
                (sniffed_bytes.len() >= rb.len()
                    && sniffed_bytes[..rb.len()].eq_ignore_ascii_case(rb))
                    || (rule_p.eq_ignore_ascii_case("http1")
                        && sniffed.eq_ignore_ascii_case("http"))
            });
            if !ok {
                return false;
            }
        }

        if let Some(ref dm) = self.domain {
            let Some(dom) = effective_domain else {
                return false;
            };
            if !dm.matches(dom) {
                return false;
            }
        }

        true
    }

    fn matches_ips(&self, ips: &[IpAddr]) -> bool {
        match &self.ip {
            None => true,
            Some(ip_matcher) => !ips.is_empty() && ips.iter().any(|&ip| ip_matcher.matches(ip)),
        }
    }
}

struct CompiledSniffing {
    cfg: SniffingConfig,
    excluded_domains: Option<Arc<DomainMatcher>>,
}

impl CompiledSniffing {
    fn from_config(
        cfg: SniffingConfig,
        asset_dir: Option<&Path>,
        cache: &mut RuleCompileCache,
    ) -> Result<Self> {
        let excluded_domains = if cfg.domains_excluded.is_empty() {
            None
        } else {
            Some(cache.compile_domains(&cfg.domains_excluded, DomainType::Plain, asset_dir)?)
        };
        Ok(Self {
            cfg,
            excluded_domains,
        })
    }

    fn is_payload_sniff_active(&self) -> bool {
        self.cfg.enabled && !self.cfg.metadata_only && !self.cfg.dest_override.is_empty()
    }

    fn is_excluded(&self, domain: &str) -> bool {
        self.excluded_domains
            .as_ref()
            .is_some_and(|m| m.matches(domain))
    }
}

struct RouterProxyDialer {
    outbounds: HashMap<String, Weak<dyn OutboundHandler>>,
    engine: OnceLock<Weak<RouterEngine>>,
}

impl RouterProxyDialer {
    fn resolve_handler(&self, tag: &str) -> Result<Arc<dyn OutboundHandler>> {
        if let Some(h) = self.outbounds.get(tag).and_then(Weak::upgrade) {
            Ok(h)
        } else if let Some(eng) = self.engine.get().and_then(Weak::upgrade)
            && let Some(picked) = eng.balancers.get(tag).and_then(Balancer::pick)
            && let Some(h) = eng.outbounds.get(&picked)
        {
            Ok(Arc::clone(h))
        } else {
            Err(ScError::Config(format!(
                "dialerProxy outbound '{tag}' not found"
            )))
        }
    }
}

#[async_trait]
impl ProxyDialer for RouterProxyDialer {
    async fn dial_proxy_stream(
        &self,
        tag: &str,
        target: &TargetAddr,
        depth: u8,
    ) -> Result<BoxStream> {
        let task_depth = current_proxy_dial_depth();
        let next_depth = task_depth.saturating_add(1).max(depth);
        if next_depth > MAX_PROXY_DIAL_DEPTH {
            return Err(ScError::Config(format!(
                "sockopt.dialerProxy depth limit ({MAX_PROXY_DIAL_DEPTH}) exceeded at '{tag}'"
            )));
        }

        let handler = self.resolve_handler(tag)?;
        with_proxy_dial_depth(next_depth, async move { handler.connect_stream(target).await }).await
    }

    async fn dial_proxy_datagram(
        &self,
        tag: &str,
        target: &TargetAddr,
        depth: u8,
    ) -> Result<BoxDatagram> {
        let task_depth = current_proxy_dial_depth();
        let next_depth = task_depth.saturating_add(1).max(depth);
        if next_depth > MAX_PROXY_DIAL_DEPTH {
            return Err(ScError::Config(format!(
                "sockopt.dialerProxy depth limit ({MAX_PROXY_DIAL_DEPTH}) exceeded at '{tag}'"
            )));
        }

        let handler = self.resolve_handler(tag)?;
        with_proxy_dial_depth(next_depth, async move {
            handler.connect_datagram(target).await
        })
        .await
    }

    async fn dial_routed_stream(&self, target: &TargetAddr) -> Option<Result<BoxStream>> {
        let eng = self.engine.get().and_then(Weak::upgrade)?;
        if IN_DNS_OUTBOUND_DIAL.try_with(|&v| v).unwrap_or(false) {
            return Some(Err(ScError::Dns(
                "prevented recursive DNS outbound stream dial".into(),
            )));
        }
        let ctx = RouteContext {
            inbound_tag: Some("dns-internal".to_string()),
            network: "tcp",
            target: target.clone(),
            sniffed_domain: None,
            sniffed_protocol: None,
            source_addr: None,
        };
        let res = IN_DNS_OUTBOUND_DIAL
            .scope(true, async move {
                let (stream, _) = eng.dispatch_stream(ctx, &[]).await?;
                Ok(stream)
            })
            .await;
        Some(res)
    }

    async fn dial_routed_datagram(
        &self,
        target: &TargetAddr,
    ) -> Option<Result<(BoxDatagram, TargetAddr)>> {
        let eng = self.engine.get().and_then(Weak::upgrade)?;
        if IN_DNS_OUTBOUND_DIAL.try_with(|&v| v).unwrap_or(false) {
            return Some(Err(ScError::Dns(
                "prevented recursive DNS outbound datagram dial".into(),
            )));
        }
        let ctx = RouteContext {
            inbound_tag: Some("dns-internal".to_string()),
            network: "udp",
            target: target.clone(),
            sniffed_domain: None,
            sniffed_protocol: None,
            source_addr: None,
        };
        let res = IN_DNS_OUTBOUND_DIAL
            .scope(true, async move { eng.dispatch_datagram(ctx).await })
            .await;
        Some(res)
    }
}

pub struct RouterEngine {
    outbounds: HashMap<String, Arc<dyn OutboundHandler>>,
    default_outbound_tag: String,
    loopback_targets: HashMap<String, String>,
    domain_strategy: DomainStrategy,
    rules: Vec<CompiledRule>,
    balancers: HashMap<String, Balancer>,
    inbound_sniffing: HashMap<String, CompiledSniffing>,
    default_sniffing: CompiledSniffing,
    resolver: Arc<RouterDnsResolver>,
    observatory_table: Arc<ObservatoryTable>,
    observatory_handle: Mutex<Option<ObservatoryHandle>>,
}

impl RouterEngine {
    pub fn new(
        config: &EngineConfig,
        mut outbounds: HashMap<String, Arc<dyn OutboundHandler>>,
        resolver: Arc<RouterDnsResolver>,
        asset_dir: Option<&Path>,
    ) -> Result<Arc<Self>> {
        let mut loopback_targets = HashMap::new();
        let mut ordered_outbound_tags = Vec::new();

        for (idx, ob_cfg) in config.outbounds.iter().enumerate() {
            let tag = ob_cfg
                .tag
                .clone()
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| format!("__default_outbound_{idx}"));
            ordered_outbound_tags.push(tag.clone());

            let proto_lc = ob_cfg.protocol.trim().to_ascii_lowercase();
            if proto_lc == "loopback" {
                let target_inbound = ob_cfg
                    .settings
                    .get("inboundTag")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&tag)
                    .to_string();
                loopback_targets.insert(tag.clone(), target_inbound);
            }

            if let std::collections::hash_map::Entry::Vacant(e) = outbounds.entry(tag)
                && let Some(synth) = synthesize_builtin_outbound(e.key(), ob_cfg, &resolver)?
            {
                e.insert(synth);
            }
        }

        // Collect any additional tags present in `outbounds` map even if `config.outbounds` was minimal.
        for k in outbounds.keys() {
            if !ordered_outbound_tags.contains(k) {
                ordered_outbound_tags.push(k.clone());
            }
        }

        let default_outbound_tag = config
            .outbounds
            .first()
            .and_then(|o| o.tag.clone())
            .filter(|t| !t.is_empty())
            .or_else(|| ordered_outbound_tags.first().cloned())
            .unwrap_or_default();

        let mut domain_strategy = DomainStrategy::AsIs;
        let mut compiled_rules = Vec::new();
        let observatory_table = Arc::new(ObservatoryTable::new());
        let mut balancers = HashMap::new();
        let mut compile_cache = RuleCompileCache::default();

        let outbound_telemetries: HashMap<String, Arc<OutboundTelemetry>> = outbounds
            .iter()
            .map(|(k, h)| (k.clone(), Arc::clone(h.telemetry())))
            .collect();

        if let Some(ref routing_cfg) = config.routing {
            domain_strategy = DomainStrategy::parse(routing_cfg.domain_strategy.as_deref());
            for bal_cfg in &routing_cfg.balancers {
                let bal = Balancer::from_config_with_handlers(
                    bal_cfg,
                    &ordered_outbound_tags,
                    &outbounds,
                    Arc::clone(&observatory_table),
                )
                .with_telemetries(outbound_telemetries.clone());
                balancers.insert(bal_cfg.tag.clone(), bal);
            }
            for rule in &routing_cfg.rules {
                if let Some(compiled) =
                    CompiledRule::from_config(rule, asset_dir, &mut compile_cache)?
                {
                    compiled_rules.push(compiled);
                }
            }
        }

        let mut inbound_sniffing = HashMap::new();
        let mut any_sniff_cfg = None;
        for ib in &config.inbounds {
            if let Some(ref sc) = ib.sniffing {
                if any_sniff_cfg.is_none() {
                    any_sniff_cfg = Some(sc.clone());
                }
                if let Some(ref tag) = ib.tag {
                    let compiled_sc =
                        CompiledSniffing::from_config(sc.clone(), asset_dir, &mut compile_cache)?;
                    inbound_sniffing.insert(tag.clone(), compiled_sc);
                }
            }
        }
        let default_sniff_raw = any_sniff_cfg.unwrap_or(SniffingConfig {
            enabled: true,
            dest_override: vec!["http".into(), "tls".into(), "quic".into()],
            route_only: false,
            ..Default::default()
        });
        let default_sniffing =
            CompiledSniffing::from_config(default_sniff_raw, asset_dir, &mut compile_cache)?;

        // Wire ProxyDialer across all outbounds (with weak references to avoid Arc cycles)
        // and pass it to RouterDnsResolver as well.
        let weak_outbounds: HashMap<String, Weak<dyn OutboundHandler>> = outbounds
            .iter()
            .map(|(k, h)| (k.clone(), Arc::downgrade(h)))
            .collect();
        let router_proxy_dialer = Arc::new(RouterProxyDialer {
            outbounds: weak_outbounds,
            engine: OnceLock::new(),
        });
        let proxy_dialer_trait: Arc<dyn ProxyDialer> =
            Arc::clone(&router_proxy_dialer) as Arc<dyn ProxyDialer>;
        for ob in outbounds.values() {
            ob.set_proxy_dialer(Arc::clone(&proxy_dialer_trait));
        }
        if !resolver.has_proxy_dialer() {
            resolver.set_proxy_dialer(Arc::clone(&proxy_dialer_trait));
        }

        let obs_handle = start_observatory(
            config.observatory.as_ref(),
            config.burst_observatory.as_ref(),
            &outbounds,
            Arc::clone(&observatory_table),
        );

        let engine = Arc::new(Self {
            outbounds,
            default_outbound_tag,
            loopback_targets,
            domain_strategy,
            rules: compiled_rules,
            balancers,
            inbound_sniffing,
            default_sniffing,
            resolver: Arc::clone(&resolver),
            observatory_table,
            observatory_handle: Mutex::new(obs_handle),
        });

        let _ = router_proxy_dialer.engine.set(Arc::downgrade(&engine));

        // Wire routed DoH / TCP DNS dialer automatically if caller hasn't set a custom one.
        if !resolver.has_outbound_dialer() {
            let weak_engine = Arc::downgrade(&engine);
            resolver.set_outbound_dialer(Arc::new(move |target, dns_tag| {
                let weak_ref = weak_engine.clone();
                Box::pin(async move {
                    let already_in_dns_dial =
                        IN_DNS_OUTBOUND_DIAL.try_with(|&v| v).unwrap_or(false);
                    if already_in_dns_dial {
                        return Err(ScError::Dns("prevented recursive DNS outbound dial".into()));
                    }
                    let Some(eng) = weak_ref.upgrade() else {
                        return Err(ScError::Other("router engine dropped".into()));
                    };
                    let ctx = RouteContext {
                        inbound_tag: dns_tag.or_else(|| Some("dns-internal".to_string())),
                        network: "tcp",
                        target,
                        sniffed_domain: None,
                        sniffed_protocol: None,
                        source_addr: None,
                    };
                    IN_DNS_OUTBOUND_DIAL
                        .scope(true, async move {
                            let (stream, _) = eng.dispatch_stream(ctx, &[]).await?;
                            Ok(stream)
                        })
                        .await
                })
            }));
        }

        if !resolver.has_outbound_datagram_dialer() {
            let weak_engine = Arc::downgrade(&engine);
            resolver.set_outbound_datagram_dialer(Arc::new(move |target, dns_tag| {
                let weak_ref = weak_engine.clone();
                Box::pin(async move {
                    let already_in_dns_dial =
                        IN_DNS_OUTBOUND_DIAL.try_with(|&v| v).unwrap_or(false);
                    if already_in_dns_dial {
                        return Err(ScError::Dns(
                            "prevented recursive DNS datagram outbound dial".into(),
                        ));
                    }
                    let Some(eng) = weak_ref.upgrade() else {
                        return Err(ScError::Other("router engine dropped".into()));
                    };
                    let ctx = RouteContext {
                        inbound_tag: dns_tag.or_else(|| Some("dns-internal".to_string())),
                        network: "udp",
                        target,
                        sniffed_domain: None,
                        sniffed_protocol: None,
                        source_addr: None,
                    };
                    IN_DNS_OUTBOUND_DIAL
                        .scope(true, async move { eng.dispatch_datagram(ctx).await })
                        .await
                })
            }));
        }

        Ok(engine)
    }

    pub fn observatory_table(&self) -> &Arc<ObservatoryTable> {
        &self.observatory_table
    }

    pub fn balancer_picks(&self, requested_tags: &[String]) -> Vec<(String, Vec<String>, Option<String>)> {
        let mut out = Vec::new();
        if requested_tags.is_empty() {
            let mut keys: Vec<&String> = self.balancers.keys().collect();
            keys.sort();
            for k in keys {
                if let Some(bal) = self.balancers.get(k) {
                    let targets = bal.pick().into_iter().collect::<Vec<_>>();
                    let err = if targets.is_empty() {
                        Some("no available targets".to_string())
                    } else {
                        None
                    };
                    out.push((k.clone(), targets, err));
                }
            }
        } else {
            for tag in requested_tags {
                if let Some(bal) = self.balancers.get(tag) {
                    let targets = bal.pick().into_iter().collect::<Vec<_>>();
                    let err = if targets.is_empty() {
                        Some("no available targets".to_string())
                    } else {
                        None
                    };
                    out.push((tag.clone(), targets, err));
                } else {
                    out.push((
                        tag.clone(),
                        Vec::new(),
                        Some(format!("balancer not found: {tag}")),
                    ));
                }
            }
        }
        out
    }

    pub fn resolver(&self) -> &Arc<RouterDnsResolver> {
        &self.resolver
    }

    pub fn shutdown(&self) {
        if let Some(handle) = self.observatory_handle.lock().take() {
            handle.shutdown();
        }
        for handler in self.outbounds.values() {
            handler.shutdown();
        }
    }

    fn sniffing_for_inbound(&self, inbound_tag: Option<&str>) -> &CompiledSniffing {
        inbound_tag
            .and_then(|t| self.inbound_sniffing.get(t))
            .unwrap_or(&self.default_sniffing)
    }

    fn allows_dest_override(sc: &SniffingConfig, proto: &str) -> bool {
        if !sc.enabled || sc.metadata_only || sc.dest_override.is_empty() {
            return false;
        }
        sc.dest_override.iter().any(|item| {
            let raw = item.trim();
            raw.eq_ignore_ascii_case(proto)
                || raw.eq_ignore_ascii_case("fakedns+others")
                || (raw.eq_ignore_ascii_case("http") && proto.eq_ignore_ascii_case("http1"))
                || (raw.eq_ignore_ascii_case("http1") && proto.eq_ignore_ascii_case("http"))
        })
    }

    /// Evaluate routing rules (and up to 8 cascaded `loopback` hops) to determine the chosen outbound tag.
    pub async fn select_outbound_tag(&self, ctx: &RouteContext) -> Result<String> {
        let mut current_ctx = ctx.clone();
        let mut visited_loopbacks = HashSet::new();

        for _ in 0..=MAX_LOOPBACK_HOPS {
            let candidate_tag = self.evaluate_rules_once(&current_ctx).await?;
            let is_loopback = self.loopback_targets.contains_key(&candidate_tag)
                || self
                    .outbounds
                    .get(&candidate_tag)
                    .is_some_and(|h| h.protocol_name() == "loopback");

            if !is_loopback {
                return Ok(candidate_tag);
            }

            if visited_loopbacks.len() >= MAX_LOOPBACK_HOPS
                || !visited_loopbacks.insert(candidate_tag.clone())
            {
                return Err(ScError::Protocol("routing loopback cycle".into()));
            }

            let new_inbound = self
                .loopback_targets
                .get(&candidate_tag)
                .cloned()
                .unwrap_or(candidate_tag);
            current_ctx.inbound_tag = Some(new_inbound);
        }

        Err(ScError::Protocol("routing loopback cycle".into()))
    }

    async fn evaluate_rules_once(&self, ctx: &RouteContext) -> Result<String> {
        let effective_domain = ctx
            .sniffed_domain
            .as_deref()
            .or_else(|| ctx.target.domain());
        let initial_ips: Vec<IpAddr> = ctx.target.ip().into_iter().collect();

        match self.domain_strategy {
            DomainStrategy::AsIs => {
                for rule in &self.rules {
                    if rule.matches_non_ip(ctx, effective_domain)
                        && rule.matches_ips(&initial_ips)
                        && let Some(tag) = self.resolve_rule_destination(&rule.destination)
                    {
                        return Ok(tag);
                    }
                }
            }
            DomainStrategy::IpIfNonMatch => {
                for rule in &self.rules {
                    if rule.matches_non_ip(ctx, effective_domain)
                        && rule.matches_ips(&initial_ips)
                        && let Some(tag) = self.resolve_rule_destination(&rule.destination)
                    {
                        return Ok(tag);
                    }
                }
                if initial_ips.is_empty()
                    && let Some(dom) = effective_domain
                    && let Ok(resolved_ips) = self.resolver.resolve(dom).await
                    && !resolved_ips.is_empty()
                {
                    for rule in &self.rules {
                        if rule.matches_non_ip(ctx, effective_domain)
                            && rule.matches_ips(&resolved_ips)
                            && let Some(tag) = self.resolve_rule_destination(&rule.destination)
                        {
                            return Ok(tag);
                        }
                    }
                }
            }
            DomainStrategy::IpOnDemand => {
                let mut lazy_ips: Option<Vec<IpAddr>> = if initial_ips.is_empty() {
                    None
                } else {
                    Some(initial_ips)
                };

                for rule in &self.rules {
                    if !rule.matches_non_ip(ctx, effective_domain) {
                        continue;
                    }
                    if rule.ip.is_none() {
                        if let Some(tag) = self.resolve_rule_destination(&rule.destination) {
                            return Ok(tag);
                        }
                        continue;
                    }
                    if lazy_ips.is_none() {
                        let fetched = match effective_domain {
                            Some(dom) => self.resolver.resolve(dom).await.unwrap_or_default(),
                            None => Vec::new(),
                        };
                        lazy_ips = Some(fetched);
                    }
                    if let Some(ref ips) = lazy_ips
                        && rule.matches_ips(ips)
                        && let Some(tag) = self.resolve_rule_destination(&rule.destination)
                    {
                        return Ok(tag);
                    }
                }
            }
        }

        if self.default_outbound_tag.is_empty() {
            return Err(ScError::Config("no default outbound configured".into()));
        }
        Ok(self.default_outbound_tag.clone())
    }

    fn resolve_rule_destination(&self, dest: &RuleDestination) -> Option<String> {
        let picked = match dest {
            RuleDestination::Outbound(tag) => Some(tag.clone()),
            RuleDestination::Balancer(bal_tag) => {
                self.balancers.get(bal_tag).and_then(Balancer::pick)
            }
        }?;
        // Never route internal DNS resolver upstream queries back into a `dns` outbound handler.
        if IN_DNS_OUTBOUND_DIAL.try_with(|&v| v).unwrap_or(false)
            && self
                .outbounds
                .get(&picked)
                .is_some_and(|h| h.protocol_name() == "dns")
        {
            return None;
        }
        Some(picked)
    }

    async fn apply_dns_host_override(&self, domain: &str, port: u16) -> Result<Option<TargetAddr>> {
        let Some(ov) = self.resolver.lookup_host_override(domain) else {
            return Ok(None);
        };
        match ov {
            HostOverride::Ips(ips) => {
                if ips.is_empty() || ips.iter().all(IpAddr::is_unspecified) {
                    return Err(ScError::Blocked);
                }
                Ok(Some(TargetAddr::Ip(SocketAddr::new(ips[0], port))))
            }
            HostOverride::Domain(cname_target) => {
                // SafeSearch CNAME override (e.g. www.google.com -> forcesafesearch.google.com):
                // When explicit `dns.servers` are configured, resolve CNAME target IP via those upstreams;
                // otherwise pass the CNAME domain directly to the proxy outbound so the remote VPN server
                // resolves it with zero extra RTT and zero risk of local DNS leaks!
                if !self.resolver.has_explicit_servers() {
                    return Ok(Some(TargetAddr::Domain(cname_target, port)));
                }
                match self.resolver.resolve(&cname_target).await {
                    Ok(ips) if !ips.is_empty() => {
                        if ips.iter().all(IpAddr::is_unspecified) {
                            return Err(ScError::Blocked);
                        }
                        Ok(Some(TargetAddr::Ip(SocketAddr::new(ips[0], port))))
                    }
                    _ => Ok(Some(TargetAddr::Domain(cname_target, port))),
                }
            }
        }
    }
}

impl Drop for RouterEngine {
    fn drop(&mut self) {
        if let Some(handle) = self.observatory_handle.lock().take() {
            handle.shutdown();
        }
    }
}

#[async_trait]
impl TrafficDispatcher for RouterEngine {
    fn sniff_enabled(&self) -> bool {
        self.default_sniffing.is_payload_sniff_active()
            || self
                .inbound_sniffing
                .values()
                .any(CompiledSniffing::is_payload_sniff_active)
    }

    fn should_intercept_dns_udp(&self, domain_hint: Option<&str>) -> bool {
        if self.resolver.has_explicit_servers() {
            return true;
        }
        if let Some(dom) = domain_hint
            && !dom.is_empty()
            && self.resolver.lookup_host_override(dom).is_some()
        {
            return true;
        }
        false
    }

    async fn dispatch_stream(
        &self,
        mut ctx: RouteContext,
        initial_bytes: &[u8],
    ) -> Result<(BoxStream, TargetAddr)> {
        let cs = self.sniffing_for_inbound(ctx.inbound_tag.as_deref());
        if !cs.is_payload_sniff_active() {
            ctx.sniffed_domain = None;
            ctx.sniffed_protocol = None;
        } else if let Some(proto) = ctx.sniffed_protocol
            && !Self::allows_dest_override(&cs.cfg, proto)
        {
            ctx.sniffed_domain = None;
            ctx.sniffed_protocol = None;
        }

        if ctx.sniffed_domain.is_none()
            && !initial_bytes.is_empty()
            && cs.is_payload_sniff_active()
            && let Some((proto, domain)) = sniffer::sniff_tcp(initial_bytes)
            && Self::allows_dest_override(&cs.cfg, proto)
        {
            ctx.sniffed_protocol = Some(proto);
            ctx.sniffed_domain = Some(domain);
        }

        let mut excluded_from_override = false;
        if let Some(ref dom) = ctx.sniffed_domain {
            excluded_from_override = cs.is_excluded(dom);
            if !cs.cfg.route_only
                && !excluded_from_override
                && matches!(ctx.target, TargetAddr::Ip(_))
            {
                ctx.target = TargetAddr::Domain(dom.clone(), ctx.target.port());
            }
        }

        let effective_domain = ctx
            .sniffed_domain
            .clone()
            .or_else(|| ctx.target.domain().map(str::to_string));

        let mut dial_override = None;
        if let Some(ref dom) = effective_domain
            && (!excluded_from_override || matches!(ctx.target, TargetAddr::Domain(_, _)))
        {
            dial_override = self.apply_dns_host_override(dom, ctx.target.port()).await?;
        }

        let chosen_tag = self.select_outbound_tag(&ctx).await?;
        let handler = self
            .outbounds
            .get(&chosen_tag)
            .ok_or_else(|| ScError::Config(format!("outbound handler '{chosen_tag}' not found")))?;

        let effective_target = dial_override.unwrap_or_else(|| ctx.target.clone());
        let mut stream = handler.connect_stream(&effective_target).await?;
        if !initial_bytes.is_empty() {
            match stream.write_all(initial_bytes).await {
                Ok(()) => {}
                Err(e) if handler.protocol_name() == "blackhole" => {
                    let _ = e;
                }
                Err(e) => return Err(ScError::Io(e)),
            }
        }
        Ok((stream, effective_target))
    }

    async fn dispatch_datagram(&self, mut ctx: RouteContext) -> Result<(BoxDatagram, TargetAddr)> {
        let cs = self.sniffing_for_inbound(ctx.inbound_tag.as_deref());
        if !cs.is_payload_sniff_active() {
            ctx.sniffed_domain = None;
            ctx.sniffed_protocol = None;
        } else if let Some(proto) = ctx.sniffed_protocol
            && !Self::allows_dest_override(&cs.cfg, proto)
        {
            ctx.sniffed_domain = None;
            ctx.sniffed_protocol = None;
        }

        let mut excluded_from_override = false;
        if let Some(ref sniffed_dom) = ctx.sniffed_domain {
            excluded_from_override = cs.is_excluded(sniffed_dom);
            if !cs.cfg.route_only
                && !excluded_from_override
                && matches!(ctx.target, TargetAddr::Ip(_))
                && let Some(proto) = ctx.sniffed_protocol
                && Self::allows_dest_override(&cs.cfg, proto)
            {
                ctx.target = TargetAddr::Domain(sniffed_dom.clone(), ctx.target.port());
            }
        }

        let effective_domain = ctx
            .sniffed_domain
            .clone()
            .or_else(|| ctx.target.domain().map(str::to_string));

        let mut dial_override = None;
        if let Some(ref dom) = effective_domain
            && (!excluded_from_override || matches!(ctx.target, TargetAddr::Domain(_, _)))
        {
            dial_override = self.apply_dns_host_override(dom, ctx.target.port()).await?;
        }

        let chosen_tag = self.select_outbound_tag(&ctx).await?;
        let handler = self
            .outbounds
            .get(&chosen_tag)
            .ok_or_else(|| ScError::Config(format!("outbound handler '{chosen_tag}' not found")))?;

        let effective_target = dial_override.unwrap_or_else(|| ctx.target.clone());
        let dgram = handler.connect_datagram(&effective_target).await?;
        Ok((dgram, effective_target))
    }
}

fn parse_port_ranges(val: &Value) -> Result<Vec<(u16, u16)>> {
    let mut ranges = Vec::new();
    match val {
        Value::Number(n) => {
            let p = n
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .ok_or_else(|| ScError::Config(format!("invalid port number {n}")))?;
            ranges.push((p, p));
        }
        Value::String(s) => {
            for part in s.split(',') {
                let item = part.trim();
                if item.is_empty() {
                    continue;
                }
                if let Some((lo_s, hi_s)) = item.split_once('-') {
                    let lo = lo_s
                        .trim()
                        .parse::<u16>()
                        .map_err(|_| ScError::Config(format!("invalid port range '{item}'")))?;
                    let hi = hi_s
                        .trim()
                        .parse::<u16>()
                        .map_err(|_| ScError::Config(format!("invalid port range '{item}'")))?;
                    ranges.push((lo.min(hi), lo.max(hi)));
                } else {
                    let p = item
                        .parse::<u16>()
                        .map_err(|_| ScError::Config(format!("invalid port '{item}'")))?;
                    ranges.push((p, p));
                }
            }
        }
        Value::Array(arr) => {
            for sub in arr {
                ranges.extend(parse_port_ranges(sub)?);
            }
        }
        Value::Null => {}
        _ => return Err(ScError::Config("invalid routing port value".into())),
    }
    Ok(ranges)
}

// ============================================================================
// Built-in fallback OutboundHandlers (`blackhole`, `dns`, `freedom`)
// used automatically when not already supplied in the `outbounds` HashMap.
// ============================================================================

fn synthesize_builtin_outbound(
    tag: &str,
    cfg: &OutboundConfig,
    resolver: &Arc<RouterDnsResolver>,
) -> Result<Option<Arc<dyn OutboundHandler>>> {
    let proto = cfg.protocol.trim().to_ascii_lowercase();
    match proto.as_str() {
        "blackhole" => {
            let http_403 = cfg
                .settings
                .get("response")
                .and_then(|r| r.get("type"))
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("http"));
            Ok(Some(Arc::new(BuiltinBlackholeOutbound {
                tag: tag.to_string(),
                http_403,
                telemetry: Arc::new(OutboundTelemetry::new(tag, "blackhole", true, false)),
            })))
        }
        "dns" => Ok(Some(Arc::new(BuiltinDnsOutbound {
            tag: tag.to_string(),
            resolver: Arc::clone(resolver),
            telemetry: Arc::new(OutboundTelemetry::new(tag, "dns", true, false)),
        }))),
        "freedom" | "direct" => Ok(Some(Arc::new(BuiltinFreedomOutbound {
            tag: tag.to_string(),
            stream_settings: cfg.stream_settings.clone(),
            resolver: Arc::clone(resolver) as Arc<dyn DnsResolver>,
            proxy_dialer: RwLock::new(None),
            telemetry: Arc::new(OutboundTelemetry::new(tag, "freedom", true, false)),
        }))),
        _ => Ok(None),
    }
}

struct BuiltinBlackholeOutbound {
    tag: String,
    http_403: bool,
    telemetry: Arc<OutboundTelemetry>,
}

struct Http403Stream {
    resp_pos: usize,
}

const HTTP_403_BYTES: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

impl AsyncRead for Http403Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.resp_pos >= HTTP_403_BYTES.len() {
            return Poll::Ready(Ok(()));
        }
        let rem = &HTTP_403_BYTES[self.resp_pos..];
        let to_copy = rem.len().min(buf.remaining());
        buf.put_slice(&rem[..to_copy]);
        self.resp_pos += to_copy;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Http403Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for Http403Stream {}

#[async_trait]
impl OutboundHandler for BuiltinBlackholeOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol_name(&self) -> &str {
        "blackhole"
    }

    fn is_ignored_for_health(&self) -> bool {
        true
    }

    fn telemetry(&self) -> &Arc<OutboundTelemetry> {
        &self.telemetry
    }

    async fn connect_stream(&self, _target: &TargetAddr) -> Result<BoxStream> {
        self.telemetry.record_blocked();
        if self.http_403 {
            Ok(Box::new(Http403Stream { resp_pos: 0 }))
        } else {
            Err(ScError::Blocked)
        }
    }

    async fn connect_datagram(&self, _target: &TargetAddr) -> Result<BoxDatagram> {
        self.telemetry.record_blocked();
        Err(ScError::Blocked)
    }
}

struct BuiltinDnsOutbound {
    tag: String,
    resolver: Arc<RouterDnsResolver>,
    telemetry: Arc<OutboundTelemetry>,
}

struct BuiltinDnsDatagram {
    resolver: Arc<RouterDnsResolver>,
    rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
    tx: tokio::sync::mpsc::Sender<(Vec<u8>, TargetAddr)>,
}

#[async_trait]
impl OutboundDatagram for BuiltinDnsDatagram {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        let resp = self.resolver.exchange_raw_dns_query(payload).await?;
        let _ = self.tx.send((resp, target.clone())).await;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut guard = self.rx.lock().await;
        let (pkt, src) = guard.recv().await.ok_or_else(|| {
            ScError::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "dns closed"))
        })?;
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        Ok((n, src))
    }
}

#[async_trait]
impl OutboundHandler for BuiltinDnsOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol_name(&self) -> &str {
        "dns"
    }

    fn is_ignored_for_health(&self) -> bool {
        true
    }

    fn telemetry(&self) -> &Arc<OutboundTelemetry> {
        &self.telemetry
    }

    async fn connect_stream(&self, _target: &TargetAddr) -> Result<BoxStream> {
        let (client_side, mut server_side) = tokio::io::duplex(16384);
        let resolver = Arc::clone(&self.resolver);
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut len_buf = [0u8; 2];
            while server_side.read_exact(&mut len_buf).await.is_ok() {
                let qlen = u16::from_be_bytes(len_buf) as usize;
                let mut q = vec![0u8; qlen];
                if server_side.read_exact(&mut q).await.is_err() {
                    break;
                }
                if let Ok(resp) = resolver.exchange_raw_dns_query(&q).await
                    && let Ok(rlen) = u16::try_from(resp.len())
                {
                    if server_side.write_all(&rlen.to_be_bytes()).await.is_err() {
                        break;
                    }
                    if server_side.write_all(&resp).await.is_err() {
                        break;
                    }
                } else {
                    break;
                }
            }
        });
        Ok(box_io_stream(client_side))
    }

    async fn connect_datagram(&self, _target: &TargetAddr) -> Result<BoxDatagram> {
        let (tx, rx) = tokio::sync::mpsc::channel(32);
        Ok(Box::new(BuiltinDnsDatagram {
            resolver: Arc::clone(&self.resolver),
            rx: tokio::sync::Mutex::new(rx),
            tx,
        }))
    }
}

struct BuiltinFreedomOutbound {
    tag: String,
    stream_settings: Option<StreamSettings>,
    resolver: Arc<dyn DnsResolver>,
    proxy_dialer: RwLock<Option<Arc<dyn ProxyDialer>>>,
    telemetry: Arc<OutboundTelemetry>,
}

struct BuiltinFreedomDatagram {
    sock_v4: tokio::net::UdpSocket,
    resolver: Arc<dyn DnsResolver>,
}

#[async_trait]
impl OutboundDatagram for BuiltinFreedomDatagram {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        let dest = match target {
            TargetAddr::Ip(sa) => *sa,
            TargetAddr::Domain(d, p) => {
                let ips = self.resolver.resolve(d).await?;
                SocketAddr::new(ips[0], *p)
            }
        };
        self.sock_v4
            .send_to(payload, dest)
            .await
            .map_err(ScError::Io)?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let (n, src) = self.sock_v4.recv_from(buf).await.map_err(ScError::Io)?;
        Ok((n, TargetAddr::Ip(src)))
    }
}

#[async_trait]
impl OutboundHandler for BuiltinFreedomOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol_name(&self) -> &str {
        "freedom"
    }

    fn is_ignored_for_health(&self) -> bool {
        true
    }

    fn telemetry(&self) -> &Arc<OutboundTelemetry> {
        &self.telemetry
    }

    fn set_proxy_dialer(&self, dialer: Arc<dyn ProxyDialer>) {
        *self.proxy_dialer.write() = Some(dialer);
    }

    async fn connect_stream(&self, target: &TargetAddr) -> Result<BoxStream> {
        let pd = self.proxy_dialer.read().clone();
        let depth = current_proxy_dial_depth();
        let raw = sc_transport::connect_transport_stream_with_opts(
            target,
            self.stream_settings.as_ref(),
            &self.resolver,
            pd.as_ref(),
            None,
            depth,
        )
        .await?;
        Ok(self.telemetry.wrap_stream(raw))
    }

    async fn connect_datagram(&self, target: &TargetAddr) -> Result<BoxDatagram> {
        let bind_addr = if target.ip().is_some_and(|ip| ip.is_ipv6()) {
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
        };
        let sock = tokio::net::UdpSocket::bind(bind_addr)
            .await
            .map_err(ScError::Io)?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            sc_types::protect_socket_for_target(sock.as_raw_fd(), target.ip())
                .map_err(ScError::Io)?;
        }
        Ok(Box::new(BuiltinFreedomDatagram {
            sock_v4: sock,
            resolver: Arc::clone(&self.resolver),
        }))
    }
}

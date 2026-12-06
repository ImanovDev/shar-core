//! DNS engine: `dns.hosts` (including custom `ext:<file>.dat:*` CNAMEs), RFC 8484 DoH over BoringSSL,
//! UDP/TCP port-53 wire client, Cloudflare for Families `0.0.0.0`/`::` preservation, and 512-entry TTL cache.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use boring::ssl::{SslConnector, SslMethod};
use bytes::Bytes;
use futures::future::BoxFuture;
use sc_types::config::DnsConfig;
use sc_types::{
    BoxDatagram, BoxStream, DnsResolver, ScError, HostOverride, OutboundHandler, ProxyDialer,
    Result, TargetAddr, box_io_stream,
};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use parking_lot::{Mutex, RwLock};
use rand::Rng;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use url::Url;

use crate::geodata::{DomainMap, DomainMatcher, DomainType, IpMatcher};

const MAX_DNS_CACHE_ENTRIES: usize = 512;
const DEFAULT_DNS_TIMEOUT_MS: u64 = 4_000;
const HOSTS_TTL_SECS: u32 = 10;
const NXDOMAIN_TTL_SECS: u32 = 30;
const AAAA_AFTER_A_GRACE: Duration = Duration::from_millis(250);
const MIN_CACHE_TTL_SECS: u32 = 5;
const MAX_CACHE_TTL_SECS: u32 = 3_600;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_AAAA: u16 = 28;
pub const QCLASS_IN: u16 = 1;

/// Callback allowing DoH / TCP DNS upstream connections to dial through a routed `OutboundHandler`.
pub type OutboundStreamDialer =
    Arc<dyn Fn(TargetAddr, Option<String>) -> BoxFuture<'static, Result<BoxStream>> + Send + Sync>;

/// Callback allowing non-`+local` UDP DNS upstream queries to dial through a routed `OutboundDatagram`.
pub type OutboundDatagramDialer = Arc<
    dyn Fn(TargetAddr, Option<String>) -> BoxFuture<'static, Result<(BoxDatagram, TargetAddr)>>
        + Send
        + Sync,
>;

#[derive(Clone, Debug)]
enum HostRecord {
    Ips(Vec<IpAddr>),
    Domain(String),
    SafeSearchDomain(String),
    Rcode(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueryStrategy {
    UseIp,
    UseIpv4,
    UseIpv6,
}

impl QueryStrategy {
    fn parse(s: Option<&str>) -> Self {
        match s.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("useipv4" | "useip4") => Self::UseIpv4,
            Some("useipv6" | "useip6") => Self::UseIpv6,
            _ => Self::UseIp,
        }
    }

    fn allows_qtype(self, qtype: u16) -> bool {
        !matches!(
            (self, qtype),
            (Self::UseIpv4, QTYPE_AAAA) | (Self::UseIpv6, QTYPE_A)
        )
    }
}

tokio::task_local! {
    static FALLBACK_DNS_UPSTREAM: SocketAddr;
}

struct DriverTaskGuard(JoinHandle<()>);

impl DriverTaskGuard {
    fn abort_now(&self) {
        self.0.abort();
    }
}

impl Drop for DriverTaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

enum PooledHttpSender {
    H2 {
        sender: http2::SendRequest<Full<Bytes>>,
        driver: Arc<DriverTaskGuard>,
    },
    H1 {
        sender: http1::SendRequest<Full<Bytes>>,
        driver: Arc<DriverTaskGuard>,
    },
}

impl PooledHttpSender {
    fn abort_driver(&self) {
        match self {
            Self::H2 { driver, .. } | Self::H1 { driver, .. } => driver.abort_now(),
        }
    }
}

struct DohEndpoint {
    url: Url,
    host: String,
    port: u16,
    path_and_query: String,
    local_only: bool,
    generation: AtomicU64,
    pooled: Mutex<Option<PooledHttpSender>>,
    connect_lock: tokio::sync::Mutex<()>,
}

enum ServerTransport {
    Doh(Arc<DohEndpoint>),
    Udp {
        host: String,
        port: u16,
        local_only: bool,
    },
    Tcp {
        host: String,
        port: u16,
        local_only: bool,
    },
    System,
}

struct UpstreamServer {
    transport: ServerTransport,
    domains: Option<DomainMatcher>,
    expected_ips: Option<IpMatcher>,
    unexpected_ips: Option<IpMatcher>,
    skip_fallback: bool,
    final_query: bool,
    query_strategy: Option<QueryStrategy>,
    tag: Option<String>,
    timeout: Duration,
}

#[derive(Clone, Debug)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    rcode: u8,
    expires_at: Instant,
}

#[derive(Clone, Debug)]
struct ParsedQuestion {
    txid: u16,
    flags: u16,
    qname: String,
    qtype: u16,
    qclass: u16,
    question_end: usize,
}

#[derive(Clone, Debug)]
struct ParsedAnswerSummary {
    rcode: u8,
    truncated: bool,
    ips: Vec<IpAddr>,
    min_ttl: u32,
}

#[derive(Clone, Debug)]
enum SharedDnsError {
    Timeout,
    Blocked,
    Dns(String),
}

impl SharedDnsError {
    fn from_sc(err: &ScError) -> Self {
        match err {
            ScError::Timeout => Self::Timeout,
            ScError::Blocked => Self::Blocked,
            other => Self::Dns(other.to_string()),
        }
    }

    fn to_sc(&self) -> ScError {
        match self {
            Self::Timeout => ScError::Timeout,
            Self::Blocked => ScError::Blocked,
            Self::Dns(msg) => ScError::Dns(msg.clone()),
        }
    }
}

#[derive(Clone, Debug)]
enum InflightState {
    Running,
    Completed(std::result::Result<Vec<u8>, SharedDnsError>),
    LeaderCancelled,
}

struct InflightSlot {
    state: Mutex<InflightState>,
    notify: Notify,
}

struct InflightLeaderGuard<'a> {
    inflight: &'a Mutex<HashMap<(String, u16), Arc<InflightSlot>>>,
    key: Option<(String, u16)>,
    slot: Arc<InflightSlot>,
}

impl<'a> InflightLeaderGuard<'a> {
    fn complete(mut self, outcome: std::result::Result<Vec<u8>, SharedDnsError>) {
        if let Some(key) = self.key.take() {
            self.inflight.lock().remove(&key);
        }
        *self.slot.state.lock() = InflightState::Completed(outcome);
        self.slot.notify.notify_waiters();
    }
}

impl Drop for InflightLeaderGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.inflight.lock().remove(&key);
            *self.slot.state.lock() = InflightState::LeaderCancelled;
            self.slot.notify.notify_waiters();
        }
    }
}

fn is_custom_ext_dat_host_key(key: &str) -> bool {
    let tb = key.trim().as_bytes();
    for prefix in [
        b"ext:".as_slice(),
        b"ext-domain:".as_slice(),
        b"ext-site:".as_slice(),
    ] {
        if tb.len() >= prefix.len() && tb[..prefix.len()].eq_ignore_ascii_case(prefix) {
            let rest = &tb[prefix.len()..];
            if let Some(colon_pos) = rest.iter().position(|&b| b == b':') {
                let file_part = &rest[..colon_pos];
                return !file_part.is_empty() && !file_part.eq_ignore_ascii_case(b"geosite.dat");
            }
        }
    }
    false
}

pub struct RouterDnsResolver {
    hosts: DomainMap<HostRecord>,
    servers: Vec<UpstreamServer>,
    has_explicit_servers: bool,
    query_strategy: QueryStrategy,
    default_tag: Option<String>,
    cert_dir: Option<PathBuf>,
    cache: Mutex<HashMap<(String, u16), CacheEntry>>,
    inflight: Mutex<HashMap<(String, u16), Arc<InflightSlot>>>,
    outbound_dialer: RwLock<Option<OutboundStreamDialer>>,
    outbound_datagram_dialer: RwLock<Option<OutboundDatagramDialer>>,
    proxy_dialer: RwLock<Option<Arc<dyn ProxyDialer>>>,
}

impl RouterDnsResolver {
    pub fn new(dns_cfg: Option<&DnsConfig>, asset_dir: Option<&Path>) -> Result<Self> {
        let mut hosts = DomainMap::new();
        let mut servers = Vec::new();
        let mut query_strategy = QueryStrategy::UseIp;
        let mut default_tag = None;

        if let Some(cfg) = dns_cfg {
            query_strategy = QueryStrategy::parse(cfg.query_strategy.as_deref());
            default_tag = cfg.tag.clone();

            // Sort keys deterministically while placing custom `ext:<file>.dat:*` rules LAST
            // so provider `hosts` entries (e.g. `"www.google.com"`, `"yandex.ru"`) NEVER overwrite SafeSearch/filter CNAMEs!
            let mut host_entries: Vec<(&String, &Value)> = cfg.hosts.iter().collect();
            host_entries.sort_by(|a, b| {
                (is_custom_ext_dat_host_key(a.0), a.0).cmp(&(is_custom_ext_dat_host_key(b.0), b.0))
            });
            for (rule_key, val) in host_entries {
                if let Some(rec) = parse_host_record(val)? {
                    if is_custom_ext_dat_host_key(rule_key) {
                        let ss_rec = match rec {
                            HostRecord::Domain(d) => HostRecord::SafeSearchDomain(d),
                            other => other,
                        };
                        hosts.insert_priority_rule(
                            rule_key,
                            DomainType::Full,
                            asset_dir,
                            ss_rec,
                        )?;
                    } else {
                        hosts.insert_rule(rule_key, DomainType::Full, asset_dir, rec)?;
                    }
                }
            }
            hosts.shrink_to_fit();

            for srv_val in &cfg.servers {
                if let Some(srv) = parse_upstream_server(srv_val, asset_dir, &default_tag)? {
                    servers.push(srv);
                }
            }
        }

        let has_explicit_servers = !servers.is_empty();

        if servers.is_empty() {
            servers.push(UpstreamServer {
                transport: ServerTransport::System,
                domains: None,
                expected_ips: None,
                unexpected_ips: None,
                skip_fallback: false,
                final_query: false,
                query_strategy: None,
                tag: default_tag.clone(),
                timeout: Duration::from_millis(DEFAULT_DNS_TIMEOUT_MS),
            });
        }

        let cert_dir = asset_dir.map(Path::to_path_buf).or_else(|| {
            std::env::var("xray.location.cert")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        });

        Ok(Self {
            hosts,
            servers,
            has_explicit_servers,
            query_strategy,
            default_tag,
            cert_dir,
            cache: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
            outbound_dialer: RwLock::new(None),
            outbound_datagram_dialer: RwLock::new(None),
            proxy_dialer: RwLock::new(None),
        })
    }

    /// Returns `true` iff `dns.servers` configured at least one explicit upstream server
    /// (as opposed to falling back to the synthetic OS `System` resolver).
    pub fn has_explicit_servers(&self) -> bool {
        self.has_explicit_servers
    }

    /// Evict and abort all pooled DoH HTTP/1.1 & HTTP/2 connections (e.g. on Wi-Fi ↔ LTE change
    /// or `shedConns(orphans: true)`), returning the number of pooled connections dropped.
    pub fn reset_pools(&self) -> usize {
        let mut cleared = 0usize;
        for srv in &self.servers {
            if let ServerTransport::Doh(ep) = &srv.transport {
                ep.generation.fetch_add(1, Ordering::AcqRel);
                if let Some(pooled) = ep.pooled.lock().take() {
                    pooled.abort_driver();
                    cleared += 1;
                }
            }
        }
        cleared
    }

    /// Install a routed outbound stream dialer for non-`+local` DoH and TCP DNS servers.
    /// When set, proxy dial errors are returned directly without leaking to direct OS sockets.
    pub fn set_outbound_dialer(&self, dialer: OutboundStreamDialer) {
        *self.outbound_dialer.write() = Some(dialer);
    }

    pub fn has_outbound_dialer(&self) -> bool {
        self.outbound_dialer.read().is_some()
    }

    /// Install a routed outbound datagram dialer for non-`+local` UDP DNS servers.
    pub fn set_outbound_datagram_dialer(&self, dialer: OutboundDatagramDialer) {
        *self.outbound_datagram_dialer.write() = Some(dialer);
    }

    pub fn has_outbound_datagram_dialer(&self) -> bool {
        self.outbound_datagram_dialer.read().is_some()
    }

    /// Install a `ProxyDialer` over `outbounds` for tag-addressed non-`+local` DNS dials.
    pub fn set_proxy_dialer(&self, dialer: Arc<dyn ProxyDialer>) {
        *self.proxy_dialer.write() = Some(dialer);
    }

    pub fn has_proxy_dialer(&self) -> bool {
        self.proxy_dialer.read().is_some()
    }

    /// Convenience helper binding a specific `OutboundHandler` as both stream and datagram DNS dialer.
    pub fn set_outbound_handler(&self, handler: Arc<dyn OutboundHandler>) {
        let stream_handler = Arc::clone(&handler);
        self.set_outbound_dialer(Arc::new(move |target, _tag| {
            let h = Arc::clone(&stream_handler);
            Box::pin(async move { h.connect_stream(&target).await })
        }));
        self.set_outbound_datagram_dialer(Arc::new(move |target, _tag| {
            let h = Arc::clone(&handler);
            Box::pin(async move {
                let dgram = h.connect_datagram(&target).await?;
                Ok((dgram, target))
            })
        }));
    }

    pub fn dns_tag(&self) -> Option<&str> {
        self.default_tag.as_deref()
    }

    fn resolve_hosts_chain(&self, raw_domain: &str) -> Option<HostRecord> {
        let mut current = normalize_dns_name(raw_domain);
        if current.is_empty() {
            return None;
        }
        let mut last_domain: Option<String> = None;
        let mut exact_only = false;
        for _ in 0..5 {
            let found = if exact_only {
                self.hosts.get_exact(&current)
            } else {
                self.hosts.get(&current)
            };
            match found {
                Some(HostRecord::Ips(ips)) => return Some(HostRecord::Ips(ips.clone())),
                Some(HostRecord::Rcode(rc)) => return Some(HostRecord::Rcode(*rc)),
                Some(HostRecord::SafeSearchDomain(next_dom)) => {
                    let norm_next = normalize_dns_name(next_dom);
                    if norm_next.is_empty() || norm_next == current {
                        return Some(HostRecord::Domain(norm_next));
                    }
                    last_domain = Some(norm_next.clone());
                    current = norm_next;
                    // Never allow parent `domain:google.com` provider rules to hijack SafeSearch CNAME target!
                    exact_only = true;
                }
                Some(HostRecord::Domain(next_dom)) => {
                    let norm_next = normalize_dns_name(next_dom);
                    if norm_next.is_empty() || norm_next == current {
                        return Some(HostRecord::Domain(norm_next));
                    }
                    last_domain = Some(norm_next.clone());
                    current = norm_next;
                }
                None => break,
            }
        }
        last_domain.map(HostRecord::Domain)
    }

    fn get_cached(&self, qname: &str, qtype: u16) -> Option<CacheEntry> {
        let now = Instant::now();
        let mut guard = self.cache.lock();
        let key = (qname.to_string(), qtype);
        if let Some(entry) = guard.get(&key) {
            if entry.expires_at > now {
                return Some(entry.clone());
            }
            guard.remove(&key);
        }
        None
    }

    fn put_cached(&self, qname: &str, qtype: u16, ips: Vec<IpAddr>, rcode: u8, ttl_secs: u32) {
        let ttl = ttl_secs.clamp(MIN_CACHE_TTL_SECS, MAX_CACHE_TTL_SECS);
        let now = Instant::now();
        let expires_at = now + Duration::from_secs(u64::from(ttl));
        let mut guard = self.cache.lock();
        if guard.len() >= MAX_DNS_CACHE_ENTRIES {
            guard.retain(|_, v| v.expires_at > now);
            if guard.len() >= MAX_DNS_CACHE_ENTRIES
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(
            (qname.to_string(), qtype),
            CacheEntry {
                ips,
                rcode,
                expires_at,
            },
        );
    }

    /// Exchange a raw RFC 1035 DNS wire query, applying `dns.hosts` (including SafeSearch CNAME
    /// synthesis), TTL cache, DoH / port-53 upstreams, and Cloudflare `0.0.0.0`/`::` preservation.
    pub async fn exchange_raw_dns_query(&self, wire_query: &[u8]) -> Result<Vec<u8>> {
        self.exchange_raw_dns_query_inner(wire_query).await
    }

    /// Exchange a raw RFC 1035 DNS wire query with an optional fallback upstream `SocketAddr`
    /// (e.g. the client's original UDP:53 target inside `utun` / `SOCKS5`) used ONLY when
    /// `dns.servers` is empty so SafeSearch CNAME resolution routes through the VPN tunnel
    /// rather than ever touching the OS physical resolver.
    pub async fn exchange_raw_dns_query_with_fallback(
        &self,
        wire_query: &[u8],
        fallback_upstream: Option<SocketAddr>,
    ) -> Result<Vec<u8>> {
        if let Some(sa) = fallback_upstream {
            FALLBACK_DNS_UPSTREAM
                .scope(sa, self.exchange_raw_dns_query_inner(wire_query))
                .await
        } else {
            self.exchange_raw_dns_query_inner(wire_query).await
        }
    }

    async fn exchange_raw_dns_query_inner(&self, wire_query: &[u8]) -> Result<Vec<u8>> {
        let q = parse_dns_question(wire_query)
            .ok_or_else(|| ScError::Dns("malformed DNS wire query".into()))?;

        if q.qclass == QCLASS_IN && !q.qname.is_empty() {
            // 1. Check `dns.hosts` overrides (static IPs, RCode blocks, SafeSearch CNAMEs).
            if let Some(host_rec) = self.resolve_hosts_chain(&q.qname) {
                match host_rec {
                    HostRecord::Rcode(rc) => {
                        return Ok(build_dns_response(
                            wire_query,
                            &q,
                            rc,
                            None,
                            &[],
                            HOSTS_TTL_SECS,
                        ));
                    }
                    HostRecord::Ips(ips) => {
                        let filtered = filter_ips_for_qtype(&ips, q.qtype);
                        return Ok(build_dns_response(
                            wire_query,
                            &q,
                            0,
                            None,
                            &filtered,
                            HOSTS_TTL_SECS,
                        ));
                    }
                    HostRecord::Domain(cname_target)
                    | HostRecord::SafeSearchDomain(cname_target) => {
                        if q.qtype == QTYPE_CNAME {
                            return Ok(build_dns_response(
                                wire_query,
                                &q,
                                0,
                                Some(&cname_target),
                                &[],
                                60,
                            ));
                        }
                        if q.qtype == QTYPE_A || q.qtype == QTYPE_AAAA {
                            if !self.query_strategy.allows_qtype(q.qtype) {
                                return Ok(build_dns_response(
                                    wire_query,
                                    &q,
                                    0,
                                    Some(&cname_target),
                                    &[],
                                    60,
                                ));
                            }
                            let target_ips =
                                Box::pin(self.resolve_qtype_ips(&cname_target, q.qtype))
                                    .await
                                    .unwrap_or_default();
                            return Ok(build_dns_response(
                                wire_query,
                                &q,
                                0,
                                Some(&cname_target),
                                &target_ips,
                                60,
                            ));
                        }
                        // For HTTPS/SVCB (TYPE65) etc. on SafeSearch-overridden domains, return NODATA
                        // so clients use the SafeSearch CNAME + A/AAAA records instead of SVCB hints.
                        return Ok(build_dns_response(wire_query, &q, 0, None, &[], 60));
                    }
                }
            }

            // 2. Enforce global queryStrategy (e.g. UseIPv4 suppresses AAAA with NODATA).
            if (q.qtype == QTYPE_A || q.qtype == QTYPE_AAAA)
                && !self.query_strategy.allows_qtype(q.qtype)
            {
                return Ok(build_dns_response(wire_query, &q, 0, None, &[], 60));
            }

            // 3. Check bounded TTL cache for A / AAAA queries.
            if (q.qtype == QTYPE_A || q.qtype == QTYPE_AAAA)
                && let Some(cached) = self.get_cached(&q.qname, q.qtype)
            {
                let rem_ttl = cached
                    .expires_at
                    .saturating_duration_since(Instant::now())
                    .as_secs()
                    .max(1) as u32;
                return Ok(build_dns_response(
                    wire_query,
                    &q,
                    cached.rcode,
                    None,
                    &cached.ips,
                    rem_ttl,
                ));
            }
        }

        if q.qclass == QCLASS_IN && !q.qname.is_empty() {
            // 4. Singleflight deduplication across concurrent identical `(qname, qtype)` queries.
            return self.exchange_singleflight(wire_query, &q).await;
        }

        self.query_upstreams_uncached(wire_query, &q).await
    }

    async fn exchange_singleflight(
        &self,
        wire_query: &[u8],
        q: &ParsedQuestion,
    ) -> Result<Vec<u8>> {
        let key = (q.qname.clone(), q.qtype);

        loop {
            if (q.qtype == QTYPE_A || q.qtype == QTYPE_AAAA)
                && let Some(cached) = self.get_cached(&q.qname, q.qtype)
            {
                let rem_ttl = cached
                    .expires_at
                    .saturating_duration_since(Instant::now())
                    .as_secs()
                    .max(1) as u32;
                return Ok(build_dns_response(
                    wire_query,
                    q,
                    cached.rcode,
                    None,
                    &cached.ips,
                    rem_ttl,
                ));
            }

            enum Role {
                Leader(Arc<InflightSlot>),
                Follower(Arc<InflightSlot>),
            }

            let role = {
                let mut map = self.inflight.lock();
                if let Some(existing) = map.get(&key) {
                    Role::Follower(Arc::clone(existing))
                } else {
                    let slot = Arc::new(InflightSlot {
                        state: Mutex::new(InflightState::Running),
                        notify: Notify::new(),
                    });
                    map.insert(key.clone(), Arc::clone(&slot));
                    Role::Leader(slot)
                }
            };

            match role {
                Role::Leader(slot) => {
                    let guard = InflightLeaderGuard {
                        inflight: &self.inflight,
                        key: Some(key),
                        slot,
                    };
                    let res = self.query_upstreams_uncached(wire_query, q).await;
                    match res {
                        Ok(resp) => {
                            guard.complete(Ok(resp.clone()));
                            return Ok(resp);
                        }
                        Err(err) => {
                            guard.complete(Err(SharedDnsError::from_sc(&err)));
                            return Err(err);
                        }
                    }
                }
                Role::Follower(slot) => {
                    let notified = slot.notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();

                    let immediate = slot.state.lock().clone();
                    let final_state = match immediate {
                        InflightState::Running => {
                            notified.await;
                            slot.state.lock().clone()
                        }
                        done => done,
                    };

                    match final_state {
                        InflightState::Completed(Ok(template)) => {
                            return Ok(rewrite_wire_response_for_caller(&template, wire_query, q));
                        }
                        InflightState::Completed(Err(shared_err)) => {
                            return Err(shared_err.to_sc());
                        }
                        InflightState::LeaderCancelled | InflightState::Running => {
                            continue;
                        }
                    }
                }
            }
        }
    }

    async fn query_upstreams_uncached(
        &self,
        wire_query: &[u8],
        q: &ParsedQuestion,
    ) -> Result<Vec<u8>> {
        // Select ordered upstream servers (domain-matched servers first, then fallbacks).
        let ordered = self.select_servers(&q.qname);
        let mut last_wire_resp: Option<(Vec<u8>, u8)> = None;
        let mut last_err: Option<ScError> = None;

        for srv in ordered {
            if let Some(strat) = srv.query_strategy
                && (q.qtype == QTYPE_A || q.qtype == QTYPE_AAAA)
                && !strat.allows_qtype(q.qtype)
            {
                return Ok(build_dns_response(wire_query, q, 0, None, &[], 60));
            }

            match self.query_single_server(srv, wire_query, q).await {
                Ok(mut resp) => {
                    if resp.len() >= 2 {
                        let tx_bytes = q.txid.to_be_bytes();
                        resp[0] = tx_bytes[0];
                        resp[1] = tx_bytes[1];
                    }
                    if let Some(summary) = parse_dns_answer_summary(&resp, q.qtype) {
                        // NOERROR (rcode == 0):
                        // Note: `0.0.0.0` / `::` with NOERROR from 1.1.1.3 MUST be accepted
                        // immediately as a valid answer, NOT skipped!
                        if summary.rcode == 0 {
                            let filtered_ips = apply_server_ip_filters(
                                summary.ips,
                                srv.expected_ips.as_ref(),
                                srv.unexpected_ips.as_ref(),
                            );
                            if let Some(valid_ips) = filtered_ips {
                                if (q.qtype == QTYPE_A || q.qtype == QTYPE_AAAA)
                                    && !valid_ips.is_empty()
                                {
                                    self.put_cached(
                                        &q.qname,
                                        q.qtype,
                                        valid_ips,
                                        0,
                                        summary.min_ttl,
                                    );
                                    return Ok(resp);
                                }
                                if q.qtype != QTYPE_A && q.qtype != QTYPE_AAAA {
                                    return Ok(resp);
                                }
                                // NODATA on A/AAAA (e.g. IPv4-only domain queried for AAAA):
                                // cache brief negative/empty NOERROR and return!
                                self.put_cached(&q.qname, q.qtype, Vec::new(), 0, 30);
                                return Ok(resp);
                            }
                        } else {
                            // NXDOMAIN / SERVFAIL: record response and fall through to next server unless finalQuery.
                            last_wire_resp = Some((resp, summary.rcode));
                        }
                    } else {
                        return Ok(resp);
                    }
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }

            if srv.final_query {
                break;
            }
        }

        if let Some((resp, rcode)) = last_wire_resp {
            if rcode == 3 {
                // Per RFC 2308 §2.1, NXDOMAIN applies to the domain name across all RR types.
                self.put_cached(&q.qname, QTYPE_A, Vec::new(), 3, NXDOMAIN_TTL_SECS);
                self.put_cached(&q.qname, QTYPE_AAAA, Vec::new(), 3, NXDOMAIN_TTL_SECS);
                if q.qtype != QTYPE_A && q.qtype != QTYPE_AAAA {
                    self.put_cached(&q.qname, q.qtype, Vec::new(), 3, NXDOMAIN_TTL_SECS);
                }
            }
            return Ok(resp);
        }
        Err(last_err.unwrap_or_else(|| ScError::Dns(format!("DNS query failed for {}", q.qname))))
    }

    async fn resolve_qtype_ips(&self, domain: &str, qtype: u16) -> Result<Vec<IpAddr>> {
        let norm = normalize_dns_name(domain);
        if norm.is_empty() {
            return Err(ScError::Dns("empty domain".into()));
        }
        if let Some(cached) = self.get_cached(&norm, qtype) {
            if cached.rcode == 0 {
                return Ok(cached.ips);
            }
            return Err(ScError::Dns(format!(
                "DNS rcode {} for {norm}",
                cached.rcode
            )));
        }

        let wire_query = build_dns_query(&norm, qtype);
        let wire_resp = self.exchange_raw_dns_query(&wire_query).await?;
        let summary = parse_dns_answer_summary(&wire_resp, qtype)
            .ok_or_else(|| ScError::Dns(format!("invalid DNS response for {norm}")))?;
        if summary.rcode != 0 {
            return Err(ScError::Dns(format!(
                "DNS rcode {} for {norm}",
                summary.rcode
            )));
        }
        Ok(summary.ips)
    }

    fn select_servers<'a>(&'a self, qname: &str) -> Vec<&'a UpstreamServer> {
        let mut matched = Vec::new();
        let mut fallbacks = Vec::new();
        for srv in &self.servers {
            if let Some(ref dm) = srv.domains
                && !qname.is_empty()
                && dm.matches(qname)
            {
                matched.push(srv);
                if srv.final_query {
                    return matched;
                }
                continue;
            }
            if !srv.skip_fallback {
                fallbacks.push(srv);
            }
        }
        matched.extend(fallbacks);
        if matched.is_empty()
            && let Some(first) = self.servers.first()
        {
            matched.push(first);
        }
        matched
    }

    async fn query_single_server(
        &self,
        srv: &UpstreamServer,
        wire_query: &[u8],
        q: &ParsedQuestion,
    ) -> Result<Vec<u8>> {
        let fut = async {
            match &srv.transport {
                ServerTransport::Doh(ep) => self.query_doh(ep, wire_query, srv.tag.clone()).await,
                ServerTransport::Udp {
                    host,
                    port,
                    local_only,
                } => {
                    let resp = self
                        .query_udp(host, *port, *local_only, srv.tag.clone(), wire_query)
                        .await?;
                    if let Some(sum) = parse_dns_answer_summary(&resp, q.qtype)
                        && sum.truncated
                    {
                        return self
                            .query_tcp(host, *port, *local_only, srv.tag.clone(), wire_query)
                            .await;
                    }
                    Ok(resp)
                }
                ServerTransport::Tcp {
                    host,
                    port,
                    local_only,
                } => {
                    self.query_tcp(host, *port, *local_only, srv.tag.clone(), wire_query)
                        .await
                }
                ServerTransport::System => self.query_system_wire(wire_query, q).await,
            }
        };

        tokio::time::timeout(srv.timeout, fut)
            .await
            .map_err(|_| ScError::Timeout)?
    }

    async fn dial_dns_tcp(
        &self,
        host: &str,
        port: u16,
        local_only: bool,
        tag: Option<String>,
    ) -> Result<BoxStream> {
        let target = if let Ok(ip) = host.parse::<IpAddr>() {
            TargetAddr::Ip(SocketAddr::new(ip, port))
        } else {
            TargetAddr::Domain(host.to_string(), port)
        };

        if !local_only {
            let effective_tag = tag.or_else(|| self.default_tag.clone());
            let maybe_dialer = self.outbound_dialer.read().clone();
            if let Some(dialer) = maybe_dialer {
                // NEVER silently fall back to direct OS socket on proxy dial failure!
                return dialer(target, effective_tag).await;
            }
            let maybe_proxy = self.proxy_dialer.read().clone();
            if let Some(proxy) = maybe_proxy {
                if let Some(ref proxy_tag) = effective_tag
                    && !proxy_tag.is_empty()
                {
                    return proxy.dial_proxy_stream(proxy_tag, &target, 1).await;
                }
                if let Some(routed) = proxy.dial_routed_stream(&target).await {
                    return routed;
                }
                return Err(ScError::Config(
                    "refusing unrouted TCP DNS dial when ProxyDialer is active without outbound tag"
                        .into(),
                ));
            }
        }

        // Direct socket used ONLY for `+local` servers or standalone resolvers without proxy dialers.
        let sock_addr = if let Ok(ip) = host.parse::<IpAddr>() {
            SocketAddr::new(ip, port)
        } else {
            let ips = sc_types::SystemDnsResolver.resolve(host).await?;
            SocketAddr::new(ips[0], port)
        };
        let tcp_sock = if sock_addr.is_ipv6() {
            tokio::net::TcpSocket::new_v6().map_err(ScError::Io)?
        } else {
            tokio::net::TcpSocket::new_v4().map_err(ScError::Io)?
        };
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            sc_types::protect_socket_for_target(tcp_sock.as_raw_fd(), Some(sock_addr.ip()))
                .map_err(ScError::Io)?;
        }
        let tcp = tcp_sock.connect(sock_addr).await.map_err(ScError::Io)?;
        let _ = tcp.set_nodelay(true);
        Ok(box_io_stream(tcp))
    }

    fn find_custom_ca_file(&self) -> Option<PathBuf> {
        let dir = self.cert_dir.as_ref()?;
        for name in ["cert.pem", "cacert.pem", "ca.crt"] {
            let p = dir.join(name);
            if p.exists() {
                return Some(p);
            }
        }
        None
    }

    fn build_ssl_connector(&self, custom_ca: &Path) -> Result<SslConnector> {
        let mut builder = SslConnector::builder(SslMethod::tls())
            .map_err(|e| ScError::Tls(format!("boring builder: {e}")))?;
        let _ = builder.set_ca_file(custom_ca);
        builder
            .set_alpn_protos(b"\x02h2\x08http/1.1")
            .map_err(|e| ScError::Tls(format!("boring alpn: {e}")))?;
        Ok(builder.build())
    }

    async fn open_doh_sender(
        &self,
        ep: &DohEndpoint,
        tag: Option<String>,
    ) -> Result<PooledHttpSender> {
        let raw_stream = self
            .dial_dns_tcp(&ep.host, ep.port, ep.local_only, tag)
            .await?;

        let (tls_box, is_h2): (BoxStream, bool) =
            if let Some(custom_ca) = self.find_custom_ca_file() {
                let connector = self.build_ssl_connector(&custom_ca)?;
                let mut ssl_cfg = connector
                    .configure()
                    .map_err(|e| ScError::Tls(format!("boring configure: {e}")))?;
                if let Ok(ip) = ep.host.parse::<IpAddr>() {
                    ssl_cfg.set_use_server_name_indication(false);
                    ssl_cfg.set_verify_hostname(false);
                    ssl_cfg
                        .param_mut()
                        .set_ip(ip)
                        .map_err(|e| ScError::Tls(format!("boring set_ip: {e}")))?;
                }
                let tls_stream = tokio_boring::connect(ssl_cfg, &ep.host, raw_stream)
                    .await
                    .map_err(|e| ScError::Tls(format!("DoH TLS handshake to {}: {e}", ep.host)))?;
                let h2_sel = tls_stream.ssl().selected_alpn_protocol() == Some(b"h2");
                (box_io_stream(tls_stream), h2_sel)
            } else {
                let target = if let Ok(ip) = ep.host.parse::<IpAddr>() {
                    TargetAddr::Ip(SocketAddr::new(ip, ep.port))
                } else {
                    TargetAddr::Domain(ep.host.clone(), ep.port)
                };
                let tls_stream = sc_transport::tls::connect_tls(
                    raw_stream,
                    &target,
                    None,
                    Some(&["h2", "http/1.1"]),
                    false,
                )
                .await?;
                let h2_sel = tls_stream.negotiated_alpn() == Some(b"h2");
                (tls_stream, h2_sel)
            };

        let io = TokioIo::new(tls_box);

        if is_h2 {
            let (sender, conn) = http2::handshake(TokioExecutor::new(), io)
                .await
                .map_err(|e| ScError::Dns(format!("DoH H2 handshake failed: {e}")))?;
            let driver = Arc::new(DriverTaskGuard(tokio::spawn(async move {
                let _ = conn.await;
            })));
            Ok(PooledHttpSender::H2 { sender, driver })
        } else {
            let (sender, conn) = http1::handshake(io)
                .await
                .map_err(|e| ScError::Dns(format!("DoH H1 handshake failed: {e}")))?;
            let driver = Arc::new(DriverTaskGuard(tokio::spawn(async move {
                let _ = conn.await;
            })));
            Ok(PooledHttpSender::H1 { sender, driver })
        }
    }

    async fn query_doh(
        &self,
        ep: &Arc<DohEndpoint>,
        wire_query: &[u8],
        tag: Option<String>,
    ) -> Result<Vec<u8>> {
        // RFC 8484 §4.1: DNS ID SHOULD be set to 0 in DoH HTTP requests for caching compatibility.
        let mut body_vec = wire_query.to_vec();
        if body_vec.len() >= 2 {
            body_vec[0] = 0;
            body_vec[1] = 0;
        }
        let payload_bytes = Bytes::from(body_vec);

        let authority = if ep.port == 443 {
            if ep.host.contains(':') {
                format!("[{}]", ep.host)
            } else {
                ep.host.clone()
            }
        } else if ep.host.contains(':') {
            format!("[{}]:{}", ep.host, ep.port)
        } else {
            format!("{}:{}", ep.host, ep.port)
        };

        for attempt in 0..2 {
            // Fast lock-free-network check: if an HTTP/2 sender is already pooled and open,
            // clone it and release `ep.pooled` BEFORE awaiting `send_request`!
            let fast_h2 = {
                let mut guard = ep.pooled.lock();
                match guard.as_ref() {
                    Some(PooledHttpSender::H2 { sender, driver }) if !sender.is_closed() => Some((
                        sender.clone(),
                        Arc::clone(driver),
                        ep.generation.load(Ordering::Acquire),
                    )),
                    Some(PooledHttpSender::H2 { .. }) => {
                        *guard = None;
                        None
                    }
                    _ => None,
                }
            };

            if let Some((mut h2_sender, _driver, gen_snapshot)) = fast_h2 {
                let uri = format!("https://{authority}{}", ep.path_and_query);
                let req = http::Request::builder()
                    .method(http::Method::POST)
                    .uri(uri)
                    .header(http::header::CONTENT_TYPE, "application/dns-message")
                    .header(http::header::ACCEPT, "application/dns-message")
                    .body(Full::new(payload_bytes.clone()))
                    .map_err(|e| ScError::Dns(format!("DoH request build: {e}")))?;

                match h2_sender.send_request(req).await {
                    Ok(resp) => return collect_doh_response_bytes(&ep.url, resp).await,
                    Err(e) => {
                        if ep.generation.load(Ordering::Acquire) == gen_snapshot {
                            let mut guard = ep.pooled.lock();
                            if matches!(
                                guard.as_ref(),
                                Some(PooledHttpSender::H2 { sender, .. }) if sender.is_closed()
                            ) {
                                *guard = None;
                            }
                        }
                        if attempt == 1 {
                            return Err(ScError::Dns(format!("DoH H2 request failed: {e}")));
                        }
                        continue;
                    }
                }
            }

            // Cold start or HTTP/1.1 keep-alive path: serialize connection setup via `connect_lock`.
            let conn_guard = ep.connect_lock.lock().await;
            let gen_snapshot = ep.generation.load(Ordering::Acquire);

            enum AcquiredSender {
                H2(http2::SendRequest<Full<Bytes>>, Arc<DriverTaskGuard>),
                H1(http1::SendRequest<Full<Bytes>>, Arc<DriverTaskGuard>),
            }

            let existing = {
                let mut guard = ep.pooled.lock();
                match guard.take() {
                    Some(PooledHttpSender::H2 { sender, driver }) if !sender.is_closed() => {
                        let cloned = sender.clone();
                        let drv = Arc::clone(&driver);
                        *guard = Some(PooledHttpSender::H2 { sender, driver });
                        Some(AcquiredSender::H2(cloned, drv))
                    }
                    Some(PooledHttpSender::H1 { sender, driver }) if !sender.is_closed() => {
                        Some(AcquiredSender::H1(sender, driver))
                    }
                    _ => None,
                }
            };

            let acquired = match existing {
                Some(acq) => acq,
                None => match self.open_doh_sender(ep, tag.clone()).await? {
                    PooledHttpSender::H2 { sender, driver } => {
                        let cloned = sender.clone();
                        let drv = Arc::clone(&driver);
                        if ep.generation.load(Ordering::Acquire) == gen_snapshot {
                            *ep.pooled.lock() = Some(PooledHttpSender::H2 { sender, driver });
                        }
                        AcquiredSender::H2(cloned, drv)
                    }
                    PooledHttpSender::H1 { sender, driver } => AcquiredSender::H1(sender, driver),
                },
            };

            match acquired {
                AcquiredSender::H2(mut h2_sender, _driver) => {
                    // Release `conn_guard` BEFORE awaiting network I/O on HTTP/2!
                    drop(conn_guard);
                    let uri = format!("https://{authority}{}", ep.path_and_query);
                    let req = http::Request::builder()
                        .method(http::Method::POST)
                        .uri(uri)
                        .header(http::header::CONTENT_TYPE, "application/dns-message")
                        .header(http::header::ACCEPT, "application/dns-message")
                        .body(Full::new(payload_bytes.clone()))
                        .map_err(|e| ScError::Dns(format!("DoH request build: {e}")))?;

                    match h2_sender.send_request(req).await {
                        Ok(resp) => return collect_doh_response_bytes(&ep.url, resp).await,
                        Err(e) => {
                            if ep.generation.load(Ordering::Acquire) == gen_snapshot {
                                *ep.pooled.lock() = None;
                            }
                            if attempt == 1 {
                                return Err(ScError::Dns(format!("DoH H2 request failed: {e}")));
                            }
                        }
                    }
                }
                AcquiredSender::H1(mut h1_sender, driver) => {
                    // For HTTP/1.1, hold `conn_guard` and do NOT return `h1_sender` to `ep.pooled`
                    // until the entire response body has been drained!
                    if let Err(e) = h1_sender.ready().await {
                        drop(conn_guard);
                        if attempt == 1 {
                            return Err(ScError::Dns(format!("DoH H1 not ready: {e}")));
                        }
                        continue;
                    }
                    let req = http::Request::builder()
                        .method(http::Method::POST)
                        .uri(&ep.path_and_query)
                        .header(http::header::HOST, &authority)
                        .header(http::header::CONTENT_TYPE, "application/dns-message")
                        .header(http::header::ACCEPT, "application/dns-message")
                        .body(Full::new(payload_bytes.clone()))
                        .map_err(|e| ScError::Dns(format!("DoH request build: {e}")))?;

                    match h1_sender.send_request(req).await {
                        Ok(resp) => {
                            let body_res = collect_doh_response_bytes(&ep.url, resp).await;
                            if body_res.is_ok()
                                && ep.generation.load(Ordering::Acquire) == gen_snapshot
                                && !h1_sender.is_closed()
                            {
                                *ep.pooled.lock() = Some(PooledHttpSender::H1 {
                                    sender: h1_sender,
                                    driver,
                                });
                            }
                            drop(conn_guard);
                            return body_res;
                        }
                        Err(e) => {
                            drop(conn_guard);
                            if attempt == 1 {
                                return Err(ScError::Dns(format!("DoH H1 request failed: {e}")));
                            }
                        }
                    }
                }
            }
        }
        Err(ScError::Dns("DoH retries exhausted".into()))
    }

    async fn query_udp(
        &self,
        host: &str,
        port: u16,
        local_only: bool,
        tag: Option<String>,
        wire_query: &[u8],
    ) -> Result<Vec<u8>> {
        if !local_only {
            let effective_tag = tag.or_else(|| self.default_tag.clone());
            let maybe_dgram_dialer = self.outbound_datagram_dialer.read().clone();
            if let Some(dgram_dialer) = maybe_dgram_dialer {
                let target = if let Ok(ip) = host.parse::<IpAddr>() {
                    TargetAddr::Ip(SocketAddr::new(ip, port))
                } else {
                    TargetAddr::Domain(host.to_string(), port)
                };

                match dgram_dialer(target, effective_tag.clone()).await {
                    Ok((dgram, send_target)) => {
                        let txid: u16 = rand::thread_rng().r#gen();
                        let mut out_pkt = wire_query.to_vec();
                        if out_pkt.len() >= 2 {
                            let b = txid.to_be_bytes();
                            out_pkt[0] = b[0];
                            out_pkt[1] = b[1];
                        }
                        dgram.send_to(&out_pkt, &send_target).await?;

                        let mut rx_buf = vec![0u8; 4096];
                        loop {
                            let (n, _) = dgram.recv_from(&mut rx_buf).await?;
                            if n < 12 {
                                continue;
                            }
                            let rx_id = u16::from_be_bytes([rx_buf[0], rx_buf[1]]);
                            if rx_id == txid {
                                rx_buf.truncate(n);
                                return Ok(rx_buf);
                            }
                        }
                    }
                    Err(ScError::Config(_) | ScError::Other(_) | ScError::Protocol(_))
                        if self.has_outbound_dialer() || self.has_proxy_dialer() =>
                    {
                        // Outbound does not support UDP datagrams: tunnel DNS over TCP via the same proxy
                        // rather than leaking UDP DNS onto the local physical interface!
                        return self
                            .query_tcp(host, port, false, effective_tag, wire_query)
                            .await;
                    }
                    Err(e) => return Err(e),
                }
            }
            if self.has_outbound_dialer() || self.has_proxy_dialer() {
                // Stream proxy dialer is configured without datagram dialer: tunnel DNS over TCP!
                return self
                    .query_tcp(host, port, false, effective_tag, wire_query)
                    .await;
            }
        }

        let remote = if let Ok(ip) = host.parse::<IpAddr>() {
            SocketAddr::new(ip, port)
        } else {
            let ips = sc_types::SystemDnsResolver.resolve(host).await?;
            SocketAddr::new(ips[0], port)
        };
        let bind_addr = if remote.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let sock = tokio::net::UdpSocket::bind(bind_addr)
            .await
            .map_err(ScError::Io)?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            sc_types::protect_socket_for_target(sock.as_raw_fd(), Some(remote.ip()))
                .map_err(ScError::Io)?;
        }
        sock.connect(remote).await.map_err(ScError::Io)?;

        let txid: u16 = rand::thread_rng().r#gen();
        let mut out_pkt = wire_query.to_vec();
        if out_pkt.len() >= 2 {
            let b = txid.to_be_bytes();
            out_pkt[0] = b[0];
            out_pkt[1] = b[1];
        }
        sock.send(&out_pkt).await.map_err(ScError::Io)?;

        let mut rx_buf = vec![0u8; 4096];
        loop {
            let n = sock.recv(&mut rx_buf).await.map_err(ScError::Io)?;
            if n < 12 {
                continue;
            }
            let rx_id = u16::from_be_bytes([rx_buf[0], rx_buf[1]]);
            if rx_id == txid {
                rx_buf.truncate(n);
                return Ok(rx_buf);
            }
        }
    }

    async fn query_tcp(
        &self,
        host: &str,
        port: u16,
        local_only: bool,
        tag: Option<String>,
        wire_query: &[u8],
    ) -> Result<Vec<u8>> {
        let len_u16 = u16::try_from(wire_query.len())
            .map_err(|_| ScError::Dns("DNS query too large for TCP".into()))?;
        let mut stream = self.dial_dns_tcp(host, port, local_only, tag).await?;

        let txid: u16 = rand::thread_rng().r#gen();
        let mut framed = Vec::with_capacity(2 + wire_query.len());
        framed.extend_from_slice(&len_u16.to_be_bytes());
        framed.extend_from_slice(wire_query);
        if wire_query.len() >= 2 {
            let b = txid.to_be_bytes();
            framed[2] = b[0];
            framed[3] = b[1];
        }
        stream.write_all(&framed).await.map_err(ScError::Io)?;
        stream.flush().await.map_err(ScError::Io)?;

        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await.map_err(ScError::Io)?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        if resp_len < 12 {
            return Err(ScError::Dns("short TCP DNS response".into()));
        }
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await.map_err(ScError::Io)?;
        Ok(resp)
    }

    async fn query_system_wire(&self, wire_query: &[u8], q: &ParsedQuestion) -> Result<Vec<u8>> {
        // CRITICAL LEAK GUARD: When wired to a VPN router (`outbound_dialer` / `outbound_datagram_dialer`
        // / `proxy_dialer`), NEVER call `tokio::net::lookup_host` on the OS physical interface!
        // Instead, tunnel the DNS query over the VPN to the caller's fallback DNS IP or 1.1.1.1 / 8.8.8.8.
        if self.has_outbound_datagram_dialer()
            || self.has_outbound_dialer()
            || self.has_proxy_dialer()
        {
            let mut upstreams: Vec<(String, u16)> = Vec::with_capacity(3);
            if let Ok(sa) = FALLBACK_DNS_UPSTREAM.try_with(|&sa| sa) {
                let p = if sa.port() == 0 { 53 } else { sa.port() };
                upstreams.push((sa.ip().to_string(), p));
            }
            for default_ip in ["1.1.1.1", "8.8.8.8"] {
                if !upstreams.iter().any(|(h, p)| h == default_ip && *p == 53) {
                    upstreams.push((default_ip.to_string(), 53));
                }
            }
            let mut last_err = None;
            for (host, port) in upstreams {
                match self
                    .query_udp(&host, port, false, self.default_tag.clone(), wire_query)
                    .await
                {
                    Ok(resp) => {
                        if let Some(sum) = parse_dns_answer_summary(&resp, q.qtype)
                            && sum.truncated
                        {
                            match self
                                .query_tcp(&host, port, false, self.default_tag.clone(), wire_query)
                                .await
                            {
                                Ok(tcp_resp) => return Ok(tcp_resp),
                                Err(e) => {
                                    last_err = Some(e);
                                    continue;
                                }
                            }
                        }
                        return Ok(resp);
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            return Err(last_err.unwrap_or_else(|| {
                ScError::Dns("routed fallback DNS resolution failed".into())
            }));
        }

        if (q.qtype == QTYPE_A || q.qtype == QTYPE_AAAA) && !q.qname.is_empty() {
            match sc_types::SystemDnsResolver.resolve(&q.qname).await {
                Ok(all_ips) => {
                    let filtered = filter_ips_for_qtype(&all_ips, q.qtype);
                    return Ok(build_dns_response(wire_query, q, 0, None, &filtered, 60));
                }
                Err(_) => {
                    return Ok(build_dns_response(wire_query, q, 3, None, &[], 30));
                }
            }
        }
        Ok(build_dns_response(wire_query, q, 0, None, &[], 30))
    }
}

#[async_trait]
impl DnsResolver for RouterDnsResolver {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        let trimmed = host.trim();
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let domain = normalize_dns_name(trimmed);
        if domain.is_empty() {
            return Err(ScError::Dns("empty hostname".into()));
        }

        let lookup_target = match self.resolve_hosts_chain(&domain) {
            Some(HostRecord::Ips(ips)) => {
                let filtered = filter_ips_by_strategy(&ips, self.query_strategy);
                if filtered.is_empty() {
                    return Ok(ips);
                }
                return Ok(filtered);
            }
            Some(HostRecord::Rcode(rc)) => {
                return Err(ScError::Dns(format!(
                    "domain {domain} blocked by dns.hosts (#{rc})"
                )));
            }
            Some(HostRecord::Domain(cname_target) | HostRecord::SafeSearchDomain(cname_target)) => {
                cname_target
            }
            None => domain,
        };

        let mut out_ips = Vec::new();
        let mut last_err = None;

        match self.query_strategy {
            QueryStrategy::UseIpv4 => match self.resolve_qtype_ips(&lookup_target, QTYPE_A).await {
                Ok(ips) => out_ips.extend(ips),
                Err(e) => last_err = Some(e),
            },
            QueryStrategy::UseIpv6 => {
                match self.resolve_qtype_ips(&lookup_target, QTYPE_AAAA).await {
                    Ok(ips) => out_ips.extend(ips),
                    Err(e) => last_err = Some(e),
                }
            }
            QueryStrategy::UseIp => {
                let fut_a = self.resolve_qtype_ips(&lookup_target, QTYPE_A);
                let fut_aaaa = self.resolve_qtype_ips(&lookup_target, QTYPE_AAAA);
                tokio::pin!(fut_a);
                tokio::pin!(fut_aaaa);

                let (v4_res, v6_res) = tokio::select! {
                    res_a = &mut fut_a => {
                        let has_v4 = matches!(&res_a, Ok(ips) if !ips.is_empty());
                        let res_aaaa = if has_v4 {
                            // Do not stall on broken/blackholed IPv6 DNS longer than 250ms once IPv4 A succeeded!
                            tokio::time::timeout(AAAA_AFTER_A_GRACE, &mut fut_aaaa)
                                .await
                                .unwrap_or(Err(ScError::Timeout))
                        } else {
                            fut_aaaa.await
                        };
                        (res_a, res_aaaa)
                    }
                    res_aaaa = &mut fut_aaaa => {
                        let res_a = fut_a.await;
                        (res_a, res_aaaa)
                    }
                };

                let mut v4_has_zero_block = false;
                match v4_res {
                    Ok(ips) => {
                        v4_has_zero_block =
                            !ips.is_empty() && ips.iter().all(IpAddr::is_unspecified);
                        out_ips.extend(ips);
                    }
                    Err(e) => last_err = Some(e),
                }
                match v6_res {
                    Ok(ips) => {
                        // If v4 returned [0.0.0.0] block, keep unspecified block consistent.
                        if !v4_has_zero_block || ips.iter().all(IpAddr::is_unspecified) {
                            out_ips.extend(ips);
                        }
                    }
                    Err(e) => {
                        if out_ips.is_empty() {
                            last_err = Some(e);
                        }
                    }
                }
            }
        }

        if out_ips.is_empty() {
            return Err(last_err
                .unwrap_or_else(|| ScError::Dns(format!("no addresses resolved for {host}"))));
        }
        Ok(out_ips)
    }

    fn lookup_host_override(&self, domain: &str) -> Option<HostOverride> {
        match self.resolve_hosts_chain(domain)? {
            HostRecord::Ips(ips) => Some(HostOverride::Ips(ips)),
            HostRecord::Domain(target) | HostRecord::SafeSearchDomain(target) => {
                Some(HostOverride::Domain(target))
            }
            HostRecord::Rcode(_) => {
                Some(HostOverride::Ips(vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]))
            }
        }
    }

    async fn exchange_dns_query(&self, wire_query: &[u8]) -> Option<Result<Vec<u8>>> {
        Some(self.exchange_raw_dns_query(wire_query).await)
    }

    fn has_explicit_upstreams(&self) -> bool {
        self.has_explicit_servers
    }
}

fn normalize_dns_name(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn filter_ips_for_qtype(ips: &[IpAddr], qtype: u16) -> Vec<IpAddr> {
    ips.iter()
        .copied()
        .filter(|ip| {
            matches!(
                (ip, qtype),
                (IpAddr::V4(_), QTYPE_A) | (IpAddr::V6(_), QTYPE_AAAA)
            )
        })
        .collect()
}

fn filter_ips_by_strategy(ips: &[IpAddr], strategy: QueryStrategy) -> Vec<IpAddr> {
    ips.iter()
        .copied()
        .filter(|ip| {
            !matches!(
                (strategy, ip),
                (QueryStrategy::UseIpv4, IpAddr::V6(_)) | (QueryStrategy::UseIpv6, IpAddr::V4(_))
            )
        })
        .collect()
}

fn apply_server_ip_filters(
    ips: Vec<IpAddr>,
    expected: Option<&IpMatcher>,
    unexpected: Option<&IpMatcher>,
) -> Option<Vec<IpAddr>> {
    let mut cur = ips;
    if let Some(exp) = expected
        && !cur.is_empty()
    {
        // Preserve 0.0.0.0 / :: filtering answers from Cloudflare Family DNS.
        if !cur.iter().all(IpAddr::is_unspecified) {
            cur.retain(|ip| exp.matches(*ip));
            if cur.is_empty() {
                return None;
            }
        }
    }
    if let Some(unexp) = unexpected
        && !cur.is_empty()
    {
        cur.retain(|ip| !unexp.matches(*ip));
        if cur.is_empty() {
            return None;
        }
    }
    Some(cur)
}

fn parse_host_record(val: &Value) -> Result<Option<HostRecord>> {
    match val {
        Value::String(s) => parse_single_host_target(s),
        Value::Array(arr) => {
            let mut ips = Vec::new();
            let mut domain_candidate = None;
            for item in arr {
                let Some(s) = item.as_str() else {
                    continue;
                };
                match parse_single_host_target(s)? {
                    Some(HostRecord::Ips(v)) => ips.extend(v),
                    Some(HostRecord::Rcode(rc)) => return Ok(Some(HostRecord::Rcode(rc))),
                    Some(HostRecord::Domain(d) | HostRecord::SafeSearchDomain(d))
                        if domain_candidate.is_none() =>
                    {
                        domain_candidate = Some(d);
                    }
                    Some(HostRecord::Domain(_) | HostRecord::SafeSearchDomain(_)) => {}
                    None => {}
                }
            }
            if !ips.is_empty() {
                Ok(Some(HostRecord::Ips(ips)))
            } else {
                Ok(domain_candidate.map(HostRecord::Domain))
            }
        }
        _ => Ok(None),
    }
}

fn parse_single_host_target(s: &str) -> Result<Option<HostRecord>> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Some(rc_str) = trimmed.strip_prefix('#') {
        let rc = rc_str
            .parse::<u8>()
            .map_err(|_| ScError::Config(format!("invalid dns.hosts rcode '{trimmed}'")))?;
        return Ok(Some(HostRecord::Rcode(rc)));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(Some(HostRecord::Ips(vec![ip])));
    }
    Ok(Some(HostRecord::Domain(normalize_dns_name(trimmed))))
}

fn parse_upstream_server(
    val: &Value,
    asset_dir: Option<&Path>,
    default_tag: &Option<String>,
) -> Result<Option<UpstreamServer>> {
    match val {
        Value::String(addr) => {
            let Some(transport) = parse_server_address(addr, None)? else {
                return Ok(None);
            };
            Ok(Some(UpstreamServer {
                transport,
                domains: None,
                expected_ips: None,
                unexpected_ips: None,
                skip_fallback: false,
                final_query: false,
                query_strategy: None,
                tag: default_tag.clone(),
                timeout: Duration::from_millis(DEFAULT_DNS_TIMEOUT_MS),
            }))
        }
        Value::Object(obj) => {
            let addr = obj
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(|| ScError::Config("dns.servers object missing 'address'".into()))?;
            let explicit_port = obj
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0);
            let Some(transport) = parse_server_address(addr, explicit_port)? else {
                return Ok(None);
            };

            let domains = match obj.get("domains") {
                Some(Value::Array(dom_arr)) => {
                    let rules: Vec<String> = dom_arr
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect();
                    if rules.is_empty() {
                        None
                    } else {
                        Some(DomainMatcher::from_rules(
                            &rules,
                            DomainType::Plain,
                            asset_dir,
                        )?)
                    }
                }
                Some(Value::String(dom_str)) if !dom_str.trim().is_empty() => Some(
                    DomainMatcher::from_rules(
                        std::slice::from_ref(dom_str),
                        DomainType::Plain,
                        asset_dir,
                    )?,
                ),
                _ => None,
            };

            let expected_ips = parse_server_ip_list(
                obj.get("expectedIPs").or_else(|| obj.get("expectIPs")),
                asset_dir,
            )?;
            let unexpected_ips = parse_server_ip_list(obj.get("unexpectedIPs"), asset_dir)?;

            let skip_fallback = obj
                .get("skipFallback")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let final_query = obj
                .get("finalQuery")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let query_strategy = obj
                .get("queryStrategy")
                .and_then(Value::as_str)
                .map(|s| QueryStrategy::parse(Some(s)));
            let tag = obj
                .get("tag")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| default_tag.clone());
            let timeout_ms = obj
                .get("timeoutMs")
                .and_then(Value::as_u64)
                .filter(|&ms| ms > 0)
                .unwrap_or(DEFAULT_DNS_TIMEOUT_MS);

            Ok(Some(UpstreamServer {
                transport,
                domains,
                expected_ips,
                unexpected_ips,
                skip_fallback,
                final_query,
                query_strategy,
                tag,
                timeout: Duration::from_millis(timeout_ms),
            }))
        }
        _ => Err(ScError::Config("invalid entry in dns.servers".into())),
    }
}

fn parse_server_ip_list(
    val: Option<&Value>,
    asset_dir: Option<&Path>,
) -> Result<Option<IpMatcher>> {
    let rules: Vec<String> = match val {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str())
            .filter(|&s| s != "*")
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) if !s.trim().is_empty() && s.trim() != "*" => {
            vec![s.trim().to_string()]
        }
        _ => return Ok(None),
    };
    if rules.is_empty() {
        return Ok(None);
    }
    Ok(Some(IpMatcher::from_rules(&rules, asset_dir)?))
}

fn parse_server_address(addr: &str, explicit_port: Option<u16>) -> Result<Option<ServerTransport>> {
    let trimmed = addr.trim();
    if trimmed.eq_ignore_ascii_case("fakedns") {
        return Ok(None);
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok(Some(ServerTransport::System));
    }

    if trimmed.starts_with("https://") || trimmed.starts_with("https+local://") {
        let local_only = trimmed.starts_with("https+local://");
        let normalized_url_str = if local_only {
            trimmed.replacen("https+local://", "https://", 1)
        } else {
            trimmed.to_string()
        };
        let parsed = Url::parse(&normalized_url_str)
            .map_err(|e| ScError::Config(format!("invalid DoH URL '{trimmed}': {e}")))?;
        let raw_host = parsed
            .host_str()
            .ok_or_else(|| ScError::Config(format!("DoH URL missing host: {trimmed}")))?;
        let host = raw_host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = explicit_port.or_else(|| parsed.port()).unwrap_or(443);
        let mut path_and_query = if parsed.path().is_empty() || parsed.path() == "/" {
            "/dns-query".to_string()
        } else {
            parsed.path().to_string()
        };
        if let Some(q) = parsed.query() {
            path_and_query.push('?');
            path_and_query.push_str(q);
        }
        return Ok(Some(ServerTransport::Doh(Arc::new(DohEndpoint {
            url: parsed,
            host,
            port,
            path_and_query,
            local_only,
            generation: AtomicU64::new(0),
            pooled: Mutex::new(None),
            connect_lock: tokio::sync::Mutex::new(()),
        }))));
    }

    if let Some(rest) = trimmed
        .strip_prefix("tcp+local://")
        .map(|r| (r, true))
        .or_else(|| trimmed.strip_prefix("tcp://").map(|r| (r, false)))
    {
        let (host, port) = split_dns_host_port(rest.0, explicit_port.unwrap_or(53))?;
        return Ok(Some(ServerTransport::Tcp {
            host,
            port,
            local_only: rest.1,
        }));
    }

    if let Some(rest) = trimmed
        .strip_prefix("udp+local://")
        .map(|r| (r, true))
        .or_else(|| trimmed.strip_prefix("udp://").map(|r| (r, false)))
    {
        let (host, port) = split_dns_host_port(rest.0, explicit_port.unwrap_or(53))?;
        return Ok(Some(ServerTransport::Udp {
            host,
            port,
            local_only: rest.1,
        }));
    }

    let (host, port) = split_dns_host_port(trimmed, explicit_port.unwrap_or(53))?;
    Ok(Some(ServerTransport::Udp {
        host,
        port,
        local_only: false,
    }))
}

fn split_dns_host_port(raw: &str, default_port: u16) -> Result<(String, u16)> {
    let clean = raw.trim_end_matches('/');
    if let Ok(sa) = clean.parse::<SocketAddr>() {
        return Ok((sa.ip().to_string(), sa.port()));
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok((ip.to_string(), default_port));
    }
    if clean.starts_with('[')
        && let Some(end_bracket) = clean.find(']')
    {
        let inner = &clean[1..end_bracket];
        let rest = &clean[end_bracket + 1..];
        if rest.is_empty() {
            return Ok((inner.to_string(), default_port));
        }
        if let Some(p_str) = rest.strip_prefix(':') {
            let port = p_str
                .parse::<u16>()
                .map_err(|_| ScError::Config(format!("invalid DNS port in '{raw}'")))?;
            return Ok((inner.to_string(), port));
        }
    }
    if let Some((h, p_str)) = clean.rsplit_once(':')
        && !h.contains(':')
    {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| ScError::Config(format!("invalid DNS port in '{raw}'")))?;
        return Ok((h.to_string(), port));
    }
    if clean.is_empty() {
        return Err(ScError::Config("empty DNS server host".into()));
    }
    Ok((clean.to_string(), default_port))
}

// ============================================================================
// RFC 1035 DNS Wire Codec
// ============================================================================

/// Build a minimal RFC 1035 standard recursive query (`RD = 1`) for `(domain, qtype)`.
pub fn build_dns_query(domain: &str, qtype: u16) -> Vec<u8> {
    let txid: u16 = rand::thread_rng().r#gen();
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    encode_dns_name(domain, &mut pkt);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
    pkt
}

fn encode_dns_name(domain: &str, out: &mut Vec<u8>) {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return;
    }
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out.push(0);
}

fn decode_dns_name(msg: &[u8], start_offset: usize) -> Option<(String, usize)> {
    let mut labels: Vec<&str> = Vec::new();
    let mut pos = start_offset;
    let mut end_after_first_jump = None;
    let mut jumps = 0usize;

    loop {
        if pos >= msg.len() || jumps > 32 {
            return None;
        }
        let len = msg[pos];
        if len == 0 {
            if end_after_first_jump.is_none() {
                end_after_first_jump = Some(pos + 1);
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= msg.len() {
                return None;
            }
            if end_after_first_jump.is_none() {
                end_after_first_jump = Some(pos + 2);
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (msg[pos + 1] as usize);
            if ptr >= msg.len() {
                return None;
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        let l = len as usize;
        if pos + 1 + l > msg.len() {
            return None;
        }
        let label = std::str::from_utf8(&msg[pos + 1..pos + 1 + l]).ok()?;
        labels.push(label);
        pos += 1 + l;
    }

    let consumed_end = end_after_first_jump?;
    Some((labels.join(".").to_ascii_lowercase(), consumed_end))
}

fn parse_dns_question(msg: &[u8]) -> Option<ParsedQuestion> {
    if msg.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    if qdcount == 0 {
        return Some(ParsedQuestion {
            txid,
            flags,
            qname: String::new(),
            qtype: 0,
            qclass: 0,
            question_end: 12,
        });
    }
    let (qname, after_name) = decode_dns_name(msg, 12)?;
    if after_name + 4 > msg.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([msg[after_name], msg[after_name + 1]]);
    let qclass = u16::from_be_bytes([msg[after_name + 2], msg[after_name + 3]]);
    Some(ParsedQuestion {
        txid,
        flags,
        qname,
        qtype,
        qclass,
        question_end: after_name + 4,
    })
}

fn parse_dns_answer_summary(msg: &[u8], requested_qtype: u16) -> Option<ParsedAnswerSummary> {
    if msg.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let truncated = (flags & 0x0200) != 0;
    let rcode = (flags & 0x000f) as u8;
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, after_name) = decode_dns_name(msg, pos)?;
        pos = after_name.checked_add(4)?;
        if pos > msg.len() {
            return None;
        }
    }

    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;

    for _ in 0..ancount {
        let (_, after_name) = decode_dns_name(msg, pos)?;
        if after_name + 10 > msg.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([msg[after_name], msg[after_name + 1]]);
        let rclass = u16::from_be_bytes([msg[after_name + 2], msg[after_name + 3]]);
        let ttl = u32::from_be_bytes([
            msg[after_name + 4],
            msg[after_name + 5],
            msg[after_name + 6],
            msg[after_name + 7],
        ]);
        let rdlength = u16::from_be_bytes([msg[after_name + 8], msg[after_name + 9]]) as usize;
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start.checked_add(rdlength)?;
        if rdata_end > msg.len() {
            return None;
        }
        let rdata = &msg[rdata_start..rdata_end];

        if rclass == QCLASS_IN {
            min_ttl = min_ttl.min(ttl);
            if rtype == QTYPE_A
                && rdlength == 4
                && (requested_qtype == QTYPE_A || requested_qtype == 0)
            {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                )));
            } else if rtype == QTYPE_AAAA
                && rdlength == 16
                && (requested_qtype == QTYPE_AAAA || requested_qtype == 0)
            {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(rdata);
                ips.push(IpAddr::V6(Ipv6Addr::from(arr)));
            }
        }
        pos = rdata_end;
    }

    if min_ttl == u32::MAX {
        min_ttl = 60;
    }

    Some(ParsedAnswerSummary {
        rcode,
        truncated,
        ips,
        min_ttl,
    })
}

fn build_dns_response(
    wire_query: &[u8],
    q: &ParsedQuestion,
    rcode: u8,
    cname_target: Option<&str>,
    ips: &[IpAddr],
    ttl: u32,
) -> Vec<u8> {
    let rd_bit = q.flags & 0x0100;
    let opcode_bits = q.flags & 0x7800;
    // QR=1 (0x8000), RA=1 (0x0080), preserve OPCODE & RD, set RCODE.
    let resp_flags: u16 = 0x8080 | opcode_bits | rd_bit | u16::from(rcode & 0x0f);

    let has_cname = cname_target.is_some();
    let ancount = (usize::from(has_cname) + ips.len()) as u16;
    let qdcount: u16 = if q.question_end > 12 { 1 } else { 0 };

    let mut out = Vec::with_capacity(64 + ips.len() * 28);
    out.extend_from_slice(&q.txid.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&qdcount.to_be_bytes());
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    if qdcount == 1 {
        out.extend_from_slice(&wire_query[12..q.question_end]);
    }

    if let Some(cname) = cname_target {
        encode_dns_name(&q.qname, &mut out);
        out.extend_from_slice(&QTYPE_CNAME.to_be_bytes());
        out.extend_from_slice(&QCLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        let mut rdata = Vec::with_capacity(cname.len() + 2);
        encode_dns_name(cname, &mut rdata);
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata);
    }

    let owner_name = cname_target.unwrap_or(&q.qname);
    for ip in ips {
        encode_dns_name(owner_name, &mut out);
        match ip {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&QTYPE_A.to_be_bytes());
                out.extend_from_slice(&QCLASS_IN.to_be_bytes());
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
                out.extend_from_slice(&QCLASS_IN.to_be_bytes());
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
        }
    }

    out
}

async fn collect_doh_response_bytes(
    ep_url: &Url,
    resp: http::Response<hyper::body::Incoming>,
) -> Result<Vec<u8>> {
    if !resp.status().is_success() {
        return Err(ScError::Dns(format!(
            "DoH server {} returned HTTP {}",
            ep_url,
            resp.status()
        )));
    }
    let collected = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| ScError::Dns(format!("DoH body read: {e}")))?
        .to_bytes();
    if collected.len() < 12 || collected.len() > 65535 {
        return Err(ScError::Dns("invalid DoH DNS message length".into()));
    }
    Ok(collected.to_vec())
}

fn rewrite_wire_response_for_caller(
    template: &[u8],
    caller_query: &[u8],
    caller_q: &ParsedQuestion,
) -> Vec<u8> {
    let mut out = template.to_vec();
    if out.len() >= 2 {
        let tx = caller_q.txid.to_be_bytes();
        out[0] = tx[0];
        out[1] = tx[1];
    }
    // Preserve caller's original question casing (DNS 0x20) if question section layout matches.
    if out.len() >= caller_q.question_end
        && caller_query.len() >= caller_q.question_end
        && caller_q.question_end > 12
        && u16::from_be_bytes([out[4], out[5]]) == 1
        && let Some((_, after_name)) = decode_dns_name(&out, 12)
        && after_name + 4 == caller_q.question_end
    {
        out[12..caller_q.question_end].copy_from_slice(&caller_query[12..caller_q.question_end]);
    }
    out
}

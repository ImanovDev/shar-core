use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine;
use bytes::{Buf, Bytes, BytesMut};
use futures::future::poll_fn;
use sc_types::config::{
    QuicParamsConfig, StreamSettings, XhttpSettings, canonicalize_xray_json_keys,
};
use sc_types::{AsyncStream, BoxStream, DnsResolver, ScError, ProxyDialer, Result, TargetAddr};
use http::header::{HeaderName, HeaderValue};
use http::{Method, Request, StatusCode, Version};
use parking_lot::Mutex;
use rand::Rng;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::PollSender;
use url::Url;
use uuid::Uuid;

use crate::finalmask::Int32Range;
use crate::tls::{ScRustlsServerVerifier, parse_pinned_hashes};

const DEFAULT_CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36";
const MAX_STREAM_CHUNK: usize = 65536;
const MAX_EACH_POST_BYTES_CAP: usize = 256 * 1024;
const XHTTP_CHANNEL_CAPACITY: usize = 8;
const XHTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const DEFAULT_MOBILE_MAX_CONNECTIONS: i32 = 2;
const DEFAULT_MAX_CONCURRENCY_CAP_CONNECTIONS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum XhttpMode {
    StreamOne,
    StreamUp,
    PacketUp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Placement {
    Path,
    Query,
    Header,
    Cookie,
    QueryInHeader,
}

impl Placement {
    fn from_str_opt(s: Option<&str>, default: Self) -> Result<Self> {
        match s.unwrap_or("").trim().to_ascii_lowercase().as_str() {
            "" => Ok(default),
            "path" => Ok(Self::Path),
            "query" => Ok(Self::Query),
            "header" => Ok(Self::Header),
            "cookie" => Ok(Self::Cookie),
            "queryinheader" => Ok(Self::QueryInHeader),
            other => Err(ScError::Config(format!(
                "invalid xhttp placement: '{other}'"
            ))),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XmuxLimits {
    pub max_connections: Int32Range,
    pub max_concurrency: Int32Range,
    pub c_max_reuse_times: Int32Range,
    pub h_max_request_times: Int32Range,
    pub h_max_reusable_secs: Int32Range,
    pub h_keep_alive_period_secs: Option<u64>,
}

impl Default for XmuxLimits {
    fn default() -> Self {
        Self {
            max_connections: Int32Range::new(
                DEFAULT_MOBILE_MAX_CONNECTIONS,
                DEFAULT_MOBILE_MAX_CONNECTIONS,
            ),
            max_concurrency: Int32Range::new(0, 0),
            c_max_reuse_times: Int32Range::new(0, 0),
            h_max_request_times: Int32Range::new(600, 900),
            h_max_reusable_secs: Int32Range::new(1800, 3000),
            h_keep_alive_period_secs: None,
        }
    }
}

impl XmuxLimits {
    pub fn from_json(val: Option<&Value>) -> Result<Self> {
        let Some(v) = val.filter(|v| !v.is_null()) else {
            return Ok(Self::default());
        };
        let obj = v
            .as_object()
            .ok_or_else(|| ScError::Config("xhttp xmux must be a JSON object".into()))?;

        let mut max_connections = Int32Range::from_json(obj.get("maxConnections"))?;
        let max_concurrency = Int32Range::from_json(obj.get("maxConcurrency"))?;
        let c_max_reuse_times = Int32Range::from_json(obj.get("cMaxReuseTimes"))?;
        let mut h_max_request_times = Int32Range::from_json(obj.get("hMaxRequestTimes"))?;
        let mut h_max_reusable_secs = Int32Range::from_json(obj.get("hMaxReusableSecs"))?;

        if max_connections.from < 0
            || max_concurrency.from < 0
            || c_max_reuse_times.from < 0
            || h_max_request_times.from < 0
            || h_max_reusable_secs.from < 0
        {
            return Err(ScError::Config(
                "xhttp xmux limits must be non-negative".into(),
            ));
        }

        if max_connections.to == 0 && max_concurrency.to == 0 {
            max_connections = Int32Range::new(
                DEFAULT_MOBILE_MAX_CONNECTIONS,
                DEFAULT_MOBILE_MAX_CONNECTIONS,
            );
        }
        if h_max_request_times.to == 0 {
            h_max_request_times = Int32Range::new(600, 900);
        }
        if h_max_reusable_secs.to == 0 {
            h_max_reusable_secs = Int32Range::new(1800, 3000);
        }

        let h_keep_alive_period_secs = obj
            .get("hKeepAlivePeriod")
            .and_then(|x| x.as_i64())
            .filter(|&n| n > 0)
            .map(|n| n as u64);

        Ok(Self {
            max_connections,
            max_concurrency,
            c_max_reuse_times,
            h_max_request_times,
            h_max_reusable_secs,
            h_keep_alive_period_secs,
        })
    }

    fn effective_max_connections(&self) -> usize {
        if self.max_connections.to > 0 {
            (self.max_connections.sample_inclusive().max(1) as usize)
                .min(DEFAULT_MAX_CONCURRENCY_CAP_CONNECTIONS)
        } else if self.max_concurrency.to > 0 {
            DEFAULT_MAX_CONCURRENCY_CAP_CONNECTIONS
        } else {
            DEFAULT_MOBILE_MAX_CONNECTIONS as usize
        }
    }
}

#[derive(Clone)]
struct ResolvedXhttpConfig {
    mode: XhttpMode,
    scheme: &'static str,
    host: String,
    normalized_path: String,
    base_query: String,
    headers: Vec<(HeaderName, HeaderValue)>,
    uplink_method: Method,
    no_grpc_header: bool,
    x_padding_bytes: Int32Range,
    x_padding_obfs_mode: bool,
    x_padding_placement: Placement,
    x_padding_header: HeaderName,
    x_padding_key: String,
    x_padding_tokenish: bool,
    session_placement: Placement,
    session_key: String,
    seq_placement: Placement,
    seq_key: String,
    uplink_data_placement: Placement,
    uplink_data_key: String,
    uplink_chunk_size: Int32Range,
    max_each_post_bytes: usize,
    min_posts_interval_ms: Int32Range,
    xmux: Option<XmuxLimits>,
    download_settings: Option<Box<StreamSettings>>,
    download_target_override: Option<TargetAddr>,
}

// ============================================================================
// `XmuxPool`: Thread-Safe H2 & H3 Connection Multiplexing Pool
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum PoolLane {
    Primary,
    Download,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PoolKey {
    target: TargetAddr,
    lane: PoolLane,
    use_h3: bool,
}

struct PooledEntry {
    key: PoolKey,
    client: XhttpClient,
    created_at: Instant,
    max_reusable_dur: Duration,
    max_reuse_times: Option<u64>,
    max_request_times: Option<u64>,
    max_concurrency: Option<usize>,
    reuse_count: AtomicU64,
    active_streams: Arc<AtomicUsize>,
}

impl PooledEntry {
    fn new(key: PoolKey, client: XhttpClient, limits: &XmuxLimits) -> Self {
        let max_secs = limits.h_max_reusable_secs.sample_inclusive().max(1) as u64;
        let max_reuse_times = if limits.c_max_reuse_times.to > 0 {
            Some(limits.c_max_reuse_times.sample_inclusive().max(1) as u64)
        } else {
            None
        };
        let max_request_times = if limits.h_max_request_times.to > 0 {
            Some(limits.h_max_request_times.sample_inclusive().max(1) as u64)
        } else {
            None
        };
        let max_concurrency = if limits.max_concurrency.to > 0 {
            Some(limits.max_concurrency.sample_inclusive().max(1) as usize)
        } else {
            None
        };

        Self {
            key,
            client,
            created_at: Instant::now(),
            max_reusable_dur: Duration::from_secs(max_secs),
            max_reuse_times,
            max_request_times,
            max_concurrency,
            reuse_count: AtomicU64::new(0),
            active_streams: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn is_retired(&self, now: Instant) -> bool {
        if !self.client.is_healthy() {
            return true;
        }
        if now.duration_since(self.created_at) >= self.max_reusable_dur {
            return true;
        }
        if let Some(max_r) = self.max_reuse_times
            && self.reuse_count.load(Ordering::Relaxed) >= max_r
        {
            return true;
        }
        if let Some(max_req) = self.max_request_times
            && self.client.request_count() >= max_req
        {
            return true;
        }
        false
    }

    fn has_capacity(&self) -> bool {
        match self.max_concurrency {
            Some(max_c) => self.active_streams.load(Ordering::Relaxed) < max_c,
            None => true,
        }
    }
}

struct StreamLeaseGuard {
    counters: Vec<Arc<AtomicUsize>>,
}

impl StreamLeaseGuard {
    fn acquire(counters: Vec<Arc<AtomicUsize>>) -> Self {
        for c in &counters {
            c.fetch_add(1, Ordering::Relaxed);
        }
        Self { counters }
    }
}

impl Drop for StreamLeaseGuard {
    fn drop(&mut self) {
        for c in &self.counters {
            c.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

struct XmuxPoolInner {
    default_limits: XmuxLimits,
    entries: Mutex<Vec<Arc<PooledEntry>>>,
    dial_lock: tokio::sync::Mutex<()>,
}

/// Thread-safe H2/H3 connection pool honoring Xray `xmux` rotation limits
/// (`maxConnections`, `maxConcurrency`, `cMaxReuseTimes`, `hMaxRequestTimes`, `hMaxReusableSecs`).
#[derive(Clone)]
pub struct XmuxPool {
    inner: Arc<XmuxPoolInner>,
}

impl Default for XmuxPool {
    fn default() -> Self {
        Self::new()
    }
}

impl XmuxPool {
    pub fn new() -> Self {
        Self::with_limits(XmuxLimits::default())
    }

    pub fn with_limits(limits: XmuxLimits) -> Self {
        Self {
            inner: Arc::new(XmuxPoolInner {
                default_limits: limits,
                entries: Mutex::new(Vec::new()),
                dial_lock: tokio::sync::Mutex::new(()),
            }),
        }
    }

    pub fn from_json(xmux_val: Option<&Value>) -> Result<Self> {
        Ok(Self::with_limits(XmuxLimits::from_json(xmux_val)?))
    }

    pub fn from_stream_settings(stream_settings: Option<&StreamSettings>) -> Result<Self> {
        let xh = stream_settings.and_then(|s| s.xhttp_settings.as_ref());
        let extra_obj = xh
            .and_then(|x| x.extra.as_ref())
            .and_then(|v| v.as_object());
        let xmux_val = xh
            .and_then(|x| x.xmux.as_ref())
            .filter(|v| !v.is_null())
            .or_else(|| xh.and_then(|x| x.root_extra.get("xmux")))
            .or_else(|| extra_obj.and_then(|o| o.get("xmux")));
        Self::from_json(xmux_val)
    }

    pub fn len(&self) -> usize {
        self.inner.entries.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Evict and close all pooled connections that currently have 0 active streams (plus any retired/dead slots).
    pub fn shed_idle(&self) -> usize {
        let mut evicted: Vec<Arc<PooledEntry>> = Vec::new();
        let now = Instant::now();
        {
            let mut entries = self.inner.entries.lock();
            let mut i = 0;
            while i < entries.len() {
                let idle = entries[i].active_streams.load(Ordering::Relaxed) == 0;
                if idle || entries[i].is_retired(now) {
                    let removed = entries.swap_remove(i);
                    evicted.push(removed);
                } else {
                    i += 1;
                }
            }
        }
        let mut closed = 0usize;
        for entry in evicted {
            if entry.active_streams.load(Ordering::Relaxed) == 0 {
                entry.client.force_close();
            }
            closed += 1;
        }
        closed
    }

    /// Evict and forcibly close every pooled H2/H3 connection immediately (e.g. on network change or shutdown).
    pub fn reset_all(&self) -> usize {
        let drained: Vec<Arc<PooledEntry>> = {
            let mut entries = self.inner.entries.lock();
            std::mem::take(&mut *entries)
        };
        let count = drained.len();
        for entry in drained {
            entry.client.force_close();
        }
        count
    }

    fn try_select_locked(
        entries: &mut Vec<Arc<PooledEntry>>,
        key: &PoolKey,
        max_conns: usize,
    ) -> Option<(XhttpClient, Arc<AtomicUsize>)> {
        let now = Instant::now();
        entries.retain(|e| !e.is_retired(now));

        let mut matching_count = 0usize;
        let mut best_idle: Option<&Arc<PooledEntry>> = None;
        let mut best_loaded: Option<(&Arc<PooledEntry>, usize)> = None;

        for e in entries.iter().filter(|e| &e.key == key) {
            matching_count += 1;
            if !e.has_capacity() {
                continue;
            }
            let active = e.active_streams.load(Ordering::Relaxed);
            if active == 0 && best_idle.is_none() {
                best_idle = Some(e);
            }
            match best_loaded {
                None => best_loaded = Some((e, active)),
                Some((_, best_act)) if active < best_act => best_loaded = Some((e, active)),
                _ => {}
            }
        }

        // Always reuse an idle healthy connection immediately; if all existing connections are busy
        // and the pool still has room below `maxConnections`, return `None` so a second connection can be dialed;
        // once `matching_count >= max_conns`, multiplex onto the least-loaded connection!
        let chosen = if let Some(idle) = best_idle {
            Some(idle)
        } else if matching_count >= max_conns {
            best_loaded.map(|(e, _)| e)
        } else {
            None
        };

        if let Some(entry) = chosen {
            let prev = entry.reuse_count.fetch_add(1, Ordering::Relaxed);
            if let Some(max_r) = entry.max_reuse_times
                && prev + 1 >= max_r
            {
                let client = entry.client.clone();
                let counter = entry.active_streams.clone();
                let ptr = Arc::as_ptr(entry);
                entries.retain(|x| !std::ptr::eq(Arc::as_ptr(x), ptr));
                return Some((client, counter));
            }
            return Some((entry.client.clone(), entry.active_streams.clone()));
        }

        None
    }
}

struct XmuxDialParams<'a> {
    key: PoolKey,
    override_limits: Option<XmuxLimits>,
    server: &'a TargetAddr,
    stream_settings: Option<&'a StreamSettings>,
    resolver: &'a Arc<dyn DnsResolver>,
    proxy_dialer: Option<&'a Arc<dyn ProxyDialer>>,
    proxy_depth: u8,
}

impl XmuxPool {
    async fn acquire_or_dial(
        &self,
        params: XmuxDialParams<'_>,
    ) -> Result<(XhttpClient, Arc<AtomicUsize>)> {
        let limits = params.override_limits.unwrap_or(self.inner.default_limits);
        let max_conns = limits.effective_max_connections();

        {
            let mut entries = self.inner.entries.lock();
            if let Some(hit) = Self::try_select_locked(&mut entries, &params.key, max_conns) {
                return Ok(hit);
            }
        }

        let _dial_guard = self.inner.dial_lock.lock().await;
        {
            let mut entries = self.inner.entries.lock();
            if let Some(hit) = Self::try_select_locked(&mut entries, &params.key, max_conns) {
                return Ok(hit);
            }
        }

        let fresh_client = open_http_client(
            params.server,
            params.stream_settings,
            params.resolver,
            params.proxy_dialer,
            params.proxy_depth,
            limits.h_keep_alive_period_secs,
        )
        .await?;

        let entry = Arc::new(PooledEntry::new(params.key, fresh_client.clone(), &limits));
        entry.reuse_count.store(1, Ordering::Relaxed);
        let active_counter = entry.active_streams.clone();

        // Only keep in pool if `cMaxReuseTimes` wasn't immediately exhausted at `1`.
        if entry.max_reuse_times.is_none_or(|m| m > 1) {
            self.inner.entries.lock().push(entry);
        }

        Ok((fresh_client, active_counter))
    }
}

pub async fn connect_xhttp(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
) -> Result<BoxStream> {
    connect_xhttp_with_opts(server, stream_settings, resolver, None, None, 0).await
}

pub async fn connect_xhttp_with_opts(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
    proxy_dialer: Option<&Arc<dyn ProxyDialer>>,
    xmux_pool: Option<&XmuxPool>,
    proxy_depth: u8,
) -> Result<BoxStream> {
    let cfg = resolve_xhttp_config(server, stream_settings)?;

    if cfg.mode == XhttpMode::StreamOne && cfg.download_settings.is_some() {
        return Err(ScError::Config(
            "xhttp downloadSettings is disallowed in stream-one mode".into(),
        ));
    }

    let mut lease_counters: Vec<Arc<AtomicUsize>> = Vec::new();

    let uplink_client = if let Some(pool) = xmux_pool {
        let key = PoolKey {
            target: server.clone(),
            lane: PoolLane::Primary,
            use_h3: should_use_h3(stream_settings),
        };
        let (c, counter) = pool
            .acquire_or_dial(XmuxDialParams {
                key,
                override_limits: cfg.xmux,
                server,
                stream_settings,
                resolver,
                proxy_dialer,
                proxy_depth,
            })
            .await?;
        lease_counters.push(counter);
        c
    } else {
        open_http_client(
            server,
            stream_settings,
            resolver,
            proxy_dialer,
            proxy_depth,
            cfg.xmux.and_then(|x| x.h_keep_alive_period_secs),
        )
        .await?
    };

    let (downlink_client, downlink_cfg) = if let Some(ref dl_ss) = cfg.download_settings {
        let dl_target = cfg.download_target_override.as_ref().unwrap_or(server);
        let dl_cfg = resolve_xhttp_config(dl_target, Some(dl_ss))?;
        let dl_client = if let Some(pool) = xmux_pool {
            let key = PoolKey {
                target: dl_target.clone(),
                lane: PoolLane::Download,
                use_h3: should_use_h3(Some(dl_ss)),
            };
            let (c, counter) = pool
                .acquire_or_dial(XmuxDialParams {
                    key,
                    override_limits: dl_cfg.xmux,
                    server: dl_target,
                    stream_settings: Some(dl_ss),
                    resolver,
                    proxy_dialer,
                    proxy_depth,
                })
                .await?;
            lease_counters.push(counter);
            c
        } else {
            open_http_client(
                dl_target,
                Some(dl_ss),
                resolver,
                proxy_dialer,
                proxy_depth,
                dl_cfg.xmux.and_then(|x| x.h_keep_alive_period_secs),
            )
            .await?
        };
        (dl_client, dl_cfg)
    } else {
        (uplink_client.clone(), cfg.clone())
    };

    connect_xhttp_with_clients(
        cfg,
        downlink_cfg,
        uplink_client,
        downlink_client,
        StreamLeaseGuard::acquire(lease_counters),
    )
    .await
}

/// Connect XHTTP over an already-bound `quinn::AsyncUdpSocket` (used for HTTP/3 QUIC testing & custom sockets).
pub async fn connect_xhttp_with_quinn_socket(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    udp_sock: Arc<dyn quinn::AsyncUdpSocket>,
    remote_addr: std::net::SocketAddr,
) -> Result<BoxStream> {
    let cfg = resolve_xhttp_config(server, stream_settings)?;
    let dl_cfg = cfg.clone();
    let keep_alive = cfg.xmux.and_then(|x| x.h_keep_alive_period_secs);
    let client =
        open_h3_client_with_socket(server, stream_settings, udp_sock, remote_addr, keep_alive)
            .await?;
    connect_xhttp_with_clients(
        cfg,
        dl_cfg,
        client.clone(),
        client,
        StreamLeaseGuard::acquire(Vec::new()),
    )
    .await
}

async fn connect_xhttp_with_clients(
    cfg: ResolvedXhttpConfig,
    downlink_cfg: ResolvedXhttpConfig,
    uplink_client: XhttpClient,
    downlink_client: XhttpClient,
    lease_guard: StreamLeaseGuard,
) -> Result<BoxStream> {
    let (write_tx, write_rx) = mpsc::channel::<Bytes>(XHTTP_CHANNEL_CAPACITY);
    let (read_tx, read_rx) = mpsc::channel::<io::Result<Bytes>>(XHTTP_CHANNEL_CAPACITY);
    let (uplink_done_tx, uplink_done_rx) = oneshot::channel::<io::Result<()>>();
    let mut tasks = JoinSet::new();

    match cfg.mode {
        XhttpMode::StreamOne => {
            spawn_stream_one(
                &mut tasks,
                uplink_client.clone(),
                cfg,
                write_rx,
                read_tx,
                uplink_done_tx,
            )
            .await?;
        }
        XhttpMode::StreamUp => {
            let session_id = Uuid::new_v4().hyphenated().to_string();
            spawn_stream_down(
                &mut tasks,
                downlink_client.clone(),
                downlink_cfg,
                session_id.clone(),
                read_tx,
            )
            .await?;
            spawn_stream_up_uplink(
                &mut tasks,
                uplink_client.clone(),
                cfg,
                session_id,
                write_rx,
                uplink_done_tx,
            )
            .await?;
        }
        XhttpMode::PacketUp => {
            let session_id = Uuid::new_v4().hyphenated().to_string();
            spawn_stream_down(
                &mut tasks,
                downlink_client.clone(),
                downlink_cfg,
                session_id.clone(),
                read_tx,
            )
            .await?;
            spawn_packet_up_uplink(
                &mut tasks,
                uplink_client.clone(),
                cfg,
                session_id,
                write_rx,
                uplink_done_tx,
            );
        }
    }

    Ok(Box::new(XhttpStream {
        write_tx: PollSender::new(write_tx),
        read_rx: Mutex::new(read_rx),
        uplink_done_rx: Mutex::new(Some(uplink_done_rx)),
        read_chunk: Bytes::new(),
        eof: false,
        _tasks: Mutex::new(tasks),
        _lease_guard: lease_guard,
        _uplink_guard: uplink_client,
        _downlink_guard: downlink_client,
    }))
}

// ============================================================================
// Configuration & Request Builder (`03-transports-finalmask.md` §§1.1–1.4)
// ============================================================================

fn parse_download_target_override(raw_dl: Option<&Value>, default_port: u16) -> Option<TargetAddr> {
    let obj = raw_dl?.as_object()?;
    let addr_str = obj
        .get("address")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let port = obj
        .get("port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p > 0)
        .unwrap_or(default_port);
    if let Ok(ip) = addr_str.parse::<std::net::IpAddr>() {
        Some(TargetAddr::Ip(std::net::SocketAddr::new(ip, port)))
    } else {
        Some(TargetAddr::Domain(addr_str.to_string(), port))
    }
}

fn resolve_xhttp_config(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
) -> Result<ResolvedXhttpConfig> {
    let xh: Option<&XhttpSettings> = stream_settings.and_then(|s| s.xhttp_settings.as_ref());
    let extra_obj = xh
        .and_then(|x| x.extra.as_ref())
        .and_then(|v| v.as_object());

    // Read settings from BOTH root `xhttpSettings` (`root_extra`) AND nested `xhttpSettings.extra`!
    let get_extra = |key: &str| -> Option<&Value> {
        xh.and_then(|x| x.root_extra.get(key))
            .filter(|v| !v.is_null())
            .or_else(|| extra_obj.and_then(|o| o.get(key)).filter(|v| !v.is_null()))
    };

    let security = stream_settings
        .and_then(|s| s.security.as_deref())
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase();
    let is_reality = security == "reality";
    let is_tls = security == "tls";
    let scheme = if is_tls || is_reality {
        "https"
    } else {
        "http"
    };

    let raw_dl_json = get_extra("downloadSettings");
    let download_target_override = parse_download_target_override(raw_dl_json, server.port());

    let download_settings: Option<Box<StreamSettings>> =
        if let Some(direct_dl) = xh.and_then(|x| x.download_settings.as_ref()) {
            Some(direct_dl.clone())
        } else {
            match raw_dl_json {
                Some(v) if !v.is_null() => {
                    let mut dl_val = v.clone();
                    canonicalize_xray_json_keys(&mut dl_val);
                    Some(Box::new(serde_json::from_value(dl_val).map_err(|e| {
                        ScError::Config(format!("invalid xhttp downloadSettings: {e}"))
                    })?))
                }
                _ => None,
            }
        };

    let raw_xmux_val = xh
        .and_then(|x| x.xmux.as_ref())
        .filter(|v| !v.is_null())
        .or_else(|| get_extra("xmux"));
    let xmux = match raw_xmux_val {
        Some(v) => Some(XmuxLimits::from_json(Some(v))?),
        None => None,
    };

    let raw_mode = xh
        .and_then(|x| x.mode.as_deref())
        .unwrap_or("auto")
        .trim()
        .to_ascii_lowercase();
    let mode = match raw_mode.as_str() {
        "" | "auto" => {
            if is_reality {
                if download_settings.is_some() {
                    XhttpMode::StreamUp
                } else {
                    XhttpMode::StreamOne
                }
            } else {
                XhttpMode::PacketUp
            }
        }
        "stream-one" => XhttpMode::StreamOne,
        "stream-up" => XhttpMode::StreamUp,
        "packet-up" => XhttpMode::PacketUp,
        other => {
            return Err(ScError::Config(format!(
                "unsupported xhttp mode: '{other}'"
            )));
        }
    };

    let session_placement = Placement::from_str_opt(
        get_extra("sessionIDPlacement").and_then(|v| v.as_str()),
        Placement::Path,
    )?;
    let session_key = get_extra("sessionIDKey")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if session_placement == Placement::Header {
                "X-Session".to_string()
            } else {
                "x_session".to_string()
            }
        });

    let seq_placement = Placement::from_str_opt(
        get_extra("seqPlacement").and_then(|v| v.as_str()),
        Placement::Path,
    )?;
    let seq_key = get_extra("seqKey")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if seq_placement == Placement::Header {
                "X-Seq".to_string()
            } else {
                "x_seq".to_string()
            }
        });

    let raw_path = xh.and_then(|x| x.path.as_deref()).unwrap_or("/");
    let (p_part, q_part) = match raw_path.split_once('?') {
        Some((p, q)) => (p, q.to_string()),
        None => (raw_path, String::new()),
    };
    let mut normalized_path = if p_part.is_empty() || !p_part.starts_with('/') {
        format!("/{p_part}")
    } else {
        p_part.to_string()
    };
    if (session_placement == Placement::Path || seq_placement == Placement::Path)
        && !normalized_path.ends_with('/')
    {
        normalized_path.push('/');
    }

    // Host priority: xhttpSettings.host -> tls.serverName -> reality.serverName -> server.host_str()
    let host = xh
        .and_then(|x| x.host.as_deref())
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string())
        .or_else(|| {
            stream_settings
                .and_then(|s| s.tls_settings.as_ref())
                .and_then(|t| t.server_name.as_deref())
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_string())
        })
        .or_else(|| {
            stream_settings
                .and_then(|s| s.reality_settings.as_ref())
                .and_then(|r| r.server_name.as_deref())
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| match server.ip() {
            Some(std::net::IpAddr::V6(v6)) => format!("[{v6}]:{}", server.port()),
            _ => {
                let default_port = if scheme == "https" { 443 } else { 80 };
                if server.port() == default_port {
                    server.host_str()
                } else {
                    format!("{}:{}", server.host_str(), server.port())
                }
            }
        });

    // Headers
    let mut merged_map: HashMap<String, String> = HashMap::new();
    if let Some(extra_hdrs) = get_extra("headers").and_then(|v| v.as_object()) {
        for (k, v) in extra_hdrs {
            if let Some(s) = v.as_str() {
                merged_map.insert(k.clone(), s.to_string());
            }
        }
    }
    if let Some(xh_cfg) = xh {
        for (k, v) in &xh_cfg.headers {
            merged_map.insert(k.clone(), v.clone());
        }
    }

    let mut headers = Vec::new();
    let mut has_ua = false;
    for (k, v) in &merged_map {
        if k.eq_ignore_ascii_case("host") {
            return Err(ScError::Config(
                "xhttpSettings.headers must not contain 'Host'; use xhttpSettings.host".into(),
            ));
        }
        if k.eq_ignore_ascii_case("user-agent") {
            has_ua = true;
        }
        let hn = HeaderName::from_bytes(k.trim().as_bytes())
            .map_err(|e| ScError::Config(format!("invalid xhttp header name '{k}': {e}")))?;
        let hv = HeaderValue::from_str(v)
            .map_err(|e| ScError::Config(format!("invalid xhttp header value for '{k}': {e}")))?;
        headers.push((hn, hv));
    }
    if !has_ua {
        headers.push((
            http::header::USER_AGENT,
            HeaderValue::from_static(DEFAULT_CHROME_UA),
        ));
    }
    for (dk, dv) in [
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-dest", "empty"),
        ("sec-fetch-site", "same-origin"),
        ("cache-control", "no-cache"),
        ("pragma", "no-cache"),
        ("accept", "*/*"),
        ("accept-language", "en-US,en;q=0.9"),
    ] {
        if !headers.iter().any(|(k, _)| k.as_str() == dk) {
            headers.push((HeaderName::from_static(dk), HeaderValue::from_static(dv)));
        }
    }

    // x-padding config
    let mut x_padding_bytes = Int32Range::from_json(get_extra("xPaddingBytes"))?;
    if x_padding_bytes.from == 0 && x_padding_bytes.to == 0 {
        x_padding_bytes = Int32Range::new(100, 1000);
    } else if x_padding_bytes.from <= 0 || x_padding_bytes.to <= 0 {
        return Err(ScError::Config(
            "xhttp xPaddingBytes must be positive".into(),
        ));
    }
    let x_padding_obfs_mode = get_extra("xPaddingObfsMode")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let (x_padding_placement, x_padding_header_str, x_padding_key, x_padding_tokenish) =
        if !x_padding_obfs_mode {
            (
                Placement::QueryInHeader,
                "Referer",
                "x_padding".to_string(),
                false,
            )
        } else {
            let pl = Placement::from_str_opt(
                get_extra("xPaddingPlacement").and_then(|v| v.as_str()),
                Placement::QueryInHeader,
            )?;
            let hdr = get_extra("xPaddingHeader")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("X-Padding");
            let key = get_extra("xPaddingKey")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("x_padding")
                .to_string();
            let tokenish = get_extra("xPaddingMethod")
                .and_then(|v| v.as_str())
                .is_some_and(|m| m.eq_ignore_ascii_case("tokenish"));
            (pl, hdr, key, tokenish)
        };
    let x_padding_header = HeaderName::from_bytes(x_padding_header_str.as_bytes())
        .map_err(|e| ScError::Config(format!("invalid xPaddingHeader: {e}")))?;

    let method_str = get_extra("uplinkHTTPMethod")
        .and_then(|v| v.as_str())
        .unwrap_or("POST")
        .trim()
        .to_ascii_uppercase();
    if method_str == "GET" && mode != XhttpMode::PacketUp {
        return Err(ScError::Config(
            "xhttp uplinkHTTPMethod=GET is only valid in packet-up mode".into(),
        ));
    }
    let uplink_method = Method::from_bytes(method_str.as_bytes())
        .map_err(|e| ScError::Config(format!("invalid uplinkHTTPMethod '{method_str}': {e}")))?;

    let no_grpc_header = get_extra("noGRPCHeader")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let uplink_data_placement = match get_extra("uplinkDataPlacement")
        .and_then(|v| v.as_str())
        .unwrap_or("auto")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "auto" | "body" => Placement::Path, // represents body placement
        "header" => {
            if mode != XhttpMode::PacketUp {
                return Err(ScError::Config(
                    "uplinkDataPlacement=header requires packet-up mode".into(),
                ));
            }
            Placement::Header
        }
        "cookie" => {
            if mode != XhttpMode::PacketUp {
                return Err(ScError::Config(
                    "uplinkDataPlacement=cookie requires packet-up mode".into(),
                ));
            }
            Placement::Cookie
        }
        other => {
            return Err(ScError::Config(format!(
                "invalid uplinkDataPlacement: '{other}'"
            )));
        }
    };

    let uplink_data_key = get_extra("uplinkDataKey")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if uplink_data_placement == Placement::Cookie {
                "x_data".to_string()
            } else {
                "X-Data".to_string()
            }
        });

    let mut max_post_range = Int32Range::from_json(get_extra("scMaxEachPostBytes"))?;
    if max_post_range.from == 0 && max_post_range.to == 0 {
        max_post_range = Int32Range::new(1_000_000, 1_000_000);
    }
    let max_each_post_bytes =
        (max_post_range.sample().max(4096) as usize).min(MAX_EACH_POST_BYTES_CAP);

    let mut uplink_chunk_size = Int32Range::from_json(get_extra("uplinkChunkSize"))?;
    if uplink_chunk_size.from == 0 && uplink_chunk_size.to == 0 {
        uplink_chunk_size = match uplink_data_placement {
            Placement::Cookie => Int32Range::new(2048, 3072),
            Placement::Header => Int32Range::new(3000, 4000),
            _ => Int32Range::new(
                max_post_range.from.clamp(4096, MAX_EACH_POST_BYTES_CAP as i32),
                max_post_range.to.clamp(4096, MAX_EACH_POST_BYTES_CAP as i32),
            ),
        };
    } else if uplink_chunk_size.from < 64 {
        uplink_chunk_size.from = 64;
        if uplink_chunk_size.to < 64 {
            uplink_chunk_size.to = 64;
        }
    }
    if matches!(
        uplink_data_placement,
        Placement::Path | Placement::Query | Placement::QueryInHeader
    ) {
        uplink_chunk_size.from = uplink_chunk_size.from.min(MAX_EACH_POST_BYTES_CAP as i32);
        uplink_chunk_size.to = uplink_chunk_size.to.min(MAX_EACH_POST_BYTES_CAP as i32);
    }

    let min_posts_interval_ms = if get_extra("scMinPostsIntervalMs").is_some() {
        Int32Range::from_json(get_extra("scMinPostsIntervalMs"))?
    } else {
        Int32Range::new(30, 30)
    };

    Ok(ResolvedXhttpConfig {
        mode,
        scheme,
        host,
        normalized_path,
        base_query: q_part,
        headers,
        uplink_method,
        no_grpc_header,
        x_padding_bytes,
        x_padding_obfs_mode,
        x_padding_placement,
        x_padding_header,
        x_padding_key,
        x_padding_tokenish,
        session_placement,
        session_key,
        seq_placement,
        seq_key,
        uplink_data_placement,
        uplink_data_key,
        uplink_chunk_size,
        max_each_post_bytes,
        min_posts_interval_ms,
        xmux,
        download_settings,
        download_target_override,
    })
}

/// RFC 7541 Appendix B / RFC 9204 §4.1.2 canonical Huffman bit lengths per byte.
const HPACK_HUFFMAN_CODE_BITS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

pub fn hpack_huffman_encoded_len(s: &str) -> usize {
    let bits: usize = s
        .as_bytes()
        .iter()
        .map(|&b| HPACK_HUFFMAN_CODE_BITS[b as usize] as usize)
        .sum();
    bits.div_ceil(8)
}

fn generate_x_padding(cfg: &ResolvedXhttpConfig) -> String {
    let target_bytes = cfg.x_padding_bytes.sample().clamp(1, 16384) as usize;
    if !cfg.x_padding_tokenish {
        return "X".repeat(target_bytes);
    }
    // Base62 averages 6.4032 Huffman bits/char (0.8004 bytes/char). Generate an initial
    // random Base62 string near `target_bytes * 5 / 4`, then adjust against exact RFC 7541
    // Huffman bit lengths so `bits.div_ceil(8) == target_bytes` strictly holds even on
    // zero-width ranges like `"200-200"` and at the upper boundary of `"100-1000"`.
    let approx_chars = ((target_bytes * 5) / 4).max(1);
    const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut rng = rand::thread_rng();
    let mut bytes = Vec::with_capacity(approx_chars + 4);
    let mut bits: usize = 0;
    for _ in 0..approx_chars {
        let ch = BASE62[rng.gen_range(0..62)];
        bytes.push(ch);
        bits += HPACK_HUFFMAN_CODE_BITS[ch as usize] as usize;
    }
    while bits.div_ceil(8) > target_bytes && bytes.len() > 1 {
        if let Some(removed) = bytes.pop() {
            bits -= HPACK_HUFFMAN_CODE_BITS[removed as usize] as usize;
        }
    }
    let mut toggle = false;
    while bits.div_ceil(8) < target_bytes {
        // `'X'` (88) and `'Z'` (90) are Base62 characters with exact 8-bit Huffman codes (+1 byte each).
        let ch = if toggle { b'Z' } else { b'X' };
        toggle = !toggle;
        bytes.push(ch);
        bits += HPACK_HUFFMAN_CODE_BITS[ch as usize] as usize;
    }
    String::from_utf8(bytes).unwrap_or_default()
}

/// Build an HTTP `Request<()>` with exact Xray `ApplyXPaddingToRequest` + `ApplyMetaToRequest` order!
fn build_xhttp_request(
    cfg: &ResolvedXhttpConfig,
    method: Method,
    version: Version,
    session_id: Option<&str>,
    seq_str: Option<&str>,
    set_grpc_content_type: bool,
    packet_payload: Option<&[u8]>,
) -> Result<(Request<()>, Option<Bytes>)> {
    let base_url_str = if cfg.base_query.is_empty() {
        format!("{}://{}{}", cfg.scheme, cfg.host, cfg.normalized_path)
    } else {
        format!(
            "{}://{}{}?{}",
            cfg.scheme, cfg.host, cfg.normalized_path, cfg.base_query
        )
    };

    let mut req_url = Url::parse(&base_url_str)
        .map_err(|e| ScError::Config(format!("invalid xhttp base URL '{base_url_str}': {e}")))?;

    let mut extra_headers: Vec<(HeaderName, HeaderValue)> = cfg.headers.clone();
    let mut cookies: Vec<String> = Vec::new();

    // 1. Apply `x-padding` BEFORE `ApplyMetaToRequest` (matches Xray §1.4)!
    let pad_val = generate_x_padding(cfg);
    if !cfg.x_padding_obfs_mode || cfg.x_padding_placement == Placement::QueryInHeader {
        let mut ref_url = req_url.clone();
        ref_url.set_query(Some(&format!("{}={pad_val}", cfg.x_padding_key)));
        let hv = HeaderValue::from_str(ref_url.as_str())
            .map_err(|e| ScError::Config(format!("invalid Referer padding header: {e}")))?;
        extra_headers.push((cfg.x_padding_header.clone(), hv));
    } else {
        match cfg.x_padding_placement {
            Placement::Header => {
                let hv = HeaderValue::from_str(&pad_val)
                    .map_err(|e| ScError::Config(format!("invalid X-Padding header: {e}")))?;
                extra_headers.push((cfg.x_padding_header.clone(), hv));
            }
            Placement::Cookie => {
                cookies.push(format!("{}={pad_val}", cfg.x_padding_key));
            }
            Placement::Query => {
                req_url
                    .query_pairs_mut()
                    .append_pair(&cfg.x_padding_key, &pad_val);
            }
            _ => {}
        }
    }

    // 2. Apply `sessionId` and `seq` (`ApplyMetaToRequest`, §1.3)!
    let mut path_str = req_url.path().to_string();
    if let Some(sid) = session_id
        && !sid.is_empty()
    {
        match cfg.session_placement {
            Placement::Path => {
                if !path_str.ends_with('/') {
                    path_str.push('/');
                }
                path_str.push_str(sid);
            }
            Placement::Query => {
                req_url.query_pairs_mut().append_pair(&cfg.session_key, sid);
            }
            Placement::Header => {
                let hn = HeaderName::from_bytes(cfg.session_key.as_bytes())
                    .map_err(|e| ScError::Config(format!("invalid session header: {e}")))?;
                let hv = HeaderValue::from_str(sid)
                    .map_err(|e| ScError::Config(format!("invalid session value: {e}")))?;
                extra_headers.push((hn, hv));
            }
            Placement::Cookie => {
                cookies.push(format!("{}={sid}", cfg.session_key));
            }
            Placement::QueryInHeader => {}
        }
    }

    if let Some(seq) = seq_str
        && !seq.is_empty()
    {
        match cfg.seq_placement {
            Placement::Path => {
                if !path_str.ends_with('/') {
                    path_str.push('/');
                }
                path_str.push_str(seq);
            }
            Placement::Query => {
                req_url.query_pairs_mut().append_pair(&cfg.seq_key, seq);
            }
            Placement::Header => {
                let hn = HeaderName::from_bytes(cfg.seq_key.as_bytes())
                    .map_err(|e| ScError::Config(format!("invalid seq header: {e}")))?;
                let hv = HeaderValue::from_str(seq)
                    .map_err(|e| ScError::Config(format!("invalid seq value: {e}")))?;
                extra_headers.push((hn, hv));
            }
            Placement::Cookie => {
                cookies.push(format!("{}={seq}", cfg.seq_key));
            }
            Placement::QueryInHeader => {}
        }
    }
    req_url.set_path(&path_str);

    // 3. Packet payload placement (`body` vs `header` vs `cookie`)
    let mut body_bytes: Option<Bytes> = None;
    if let Some(payload) = packet_payload {
        match cfg.uplink_data_placement {
            Placement::Header => {
                let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
                let mut rest = encoded.as_str();
                let mut idx = 0usize;
                while !rest.is_empty() {
                    let take = (cfg.uplink_chunk_size.sample().max(64) as usize).min(rest.len());
                    let (chunk, next) = rest.split_at(take);
                    rest = next;
                    let hname =
                        HeaderName::from_bytes(format!("{}-{idx}", cfg.uplink_data_key).as_bytes())
                            .map_err(|e| {
                                ScError::Config(format!("invalid uplink data header: {e}"))
                            })?;
                    let hval = HeaderValue::from_str(chunk)
                        .map_err(|e| ScError::Config(format!("invalid uplink data val: {e}")))?;
                    extra_headers.push((hname, hval));
                    idx += 1;
                }
            }
            Placement::Cookie => {
                let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
                let mut rest = encoded.as_str();
                let mut idx = 0usize;
                while !rest.is_empty() {
                    let take = (cfg.uplink_chunk_size.sample().max(64) as usize).min(rest.len());
                    let (chunk, next) = rest.split_at(take);
                    rest = next;
                    cookies.push(format!("{}_{idx}={chunk}", cfg.uplink_data_key));
                    idx += 1;
                }
            }
            _ => {
                let cl_val = HeaderValue::from_str(&payload.len().to_string())
                    .map_err(|e| ScError::Config(format!("invalid content-length header: {e}")))?;
                extra_headers.push((http::header::CONTENT_LENGTH, cl_val));
                body_bytes = Some(Bytes::copy_from_slice(payload));
            }
        }
    }

    if set_grpc_content_type && !cfg.no_grpc_header {
        extra_headers.push((
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/grpc"),
        ));
    }

    if !cookies.is_empty() {
        let joined = cookies.join("; ");
        let hv = HeaderValue::from_str(&joined)
            .map_err(|e| ScError::Config(format!("invalid Cookie header: {e}")))?;
        extra_headers.push((http::header::COOKIE, hv));
    }

    let mut builder = Request::builder()
        .method(method)
        .version(version)
        .uri(req_url.as_str());

    for (hn, hv) in extra_headers {
        builder = builder.header(hn, hv);
    }

    let req = builder
        .body(())
        .map_err(|e| ScError::Config(format!("failed to build xhttp request: {e}")))?;
    Ok((req, body_bytes))
}

// ============================================================================
// Unified HTTP/2 (`h2`) & HTTP/3 (`quinn` + `h3` + `h3-quinn`) Client Engine
// ============================================================================

enum XhttpConnKind {
    H2 {
        send_req: h2::client::SendRequest<Bytes>,
        driver_task: JoinHandle<()>,
    },
    H3 {
        endpoint: quinn::Endpoint,
        conn: quinn::Connection,
        send_req: tokio::sync::Mutex<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>,
        driver_task: JoinHandle<()>,
    },
}

struct XhttpClientInner {
    kind: XhttpConnKind,
    request_count: AtomicU64,
    closed: AtomicBool,
}

impl XhttpClientInner {
    fn force_close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        match &self.kind {
            XhttpConnKind::H2 { driver_task, .. } => {
                driver_task.abort();
            }
            XhttpConnKind::H3 {
                endpoint,
                conn,
                driver_task,
                ..
            } => {
                conn.close(0u32.into(), b"");
                endpoint.close(0u32.into(), b"");
                driver_task.abort();
            }
        }
    }
}

impl Drop for XhttpClientInner {
    fn drop(&mut self) {
        self.force_close();
    }
}

#[derive(Clone)]
struct XhttpClient {
    inner: Arc<XhttpClientInner>,
}

impl XhttpClient {
    fn http_version(&self) -> Version {
        match &self.inner.kind {
            XhttpConnKind::H2 { .. } => Version::HTTP_2,
            XhttpConnKind::H3 { .. } => Version::HTTP_3,
        }
    }

    fn note_request(&self) {
        self.inner.request_count.fetch_add(1, Ordering::Relaxed);
    }

    fn request_count(&self) -> u64 {
        self.inner.request_count.load(Ordering::Relaxed)
    }

    fn is_healthy(&self) -> bool {
        if self.inner.closed.load(Ordering::Relaxed) {
            return false;
        }
        match &self.inner.kind {
            XhttpConnKind::H2 { driver_task, .. } => !driver_task.is_finished(),
            XhttpConnKind::H3 {
                conn, driver_task, ..
            } => !driver_task.is_finished() && conn.close_reason().is_none(),
        }
    }

    fn force_close(&self) {
        self.inner.force_close();
    }
}

/// Enables HTTP/3 QUIC ONLY when `security == "tls"` and `tlsSettings.alpn` consists solely of `["h3"]`.
pub fn should_use_h3(stream_settings: Option<&StreamSettings>) -> bool {
    let Some(ss) = stream_settings else {
        return false;
    };
    let sec = ss.security.as_deref().unwrap_or("").trim();
    if !sec.eq_ignore_ascii_case("tls") {
        return false;
    }
    ss.tls_settings.as_ref().is_some_and(|ts| {
        ts.alpn.len() == 1 && ts.alpn[0].trim().eq_ignore_ascii_case("h3")
    })
}

async fn open_http_client(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
    proxy_dialer: Option<&Arc<dyn ProxyDialer>>,
    proxy_depth: u8,
    keep_alive_secs: Option<u64>,
) -> Result<XhttpClient> {
    if should_use_h3(stream_settings) {
        open_h3_client(
            server,
            stream_settings,
            resolver,
            proxy_dialer,
            proxy_depth,
            keep_alive_secs,
        )
        .await
    } else {
        open_h2_client(
            server,
            stream_settings,
            resolver,
            proxy_dialer,
            proxy_depth,
        )
        .await
    }
}

async fn open_h2_client(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
    proxy_dialer: Option<&Arc<dyn ProxyDialer>>,
    proxy_depth: u8,
) -> Result<XhttpClient> {
    tokio::time::timeout(XHTTP_CONNECT_TIMEOUT, async {
        // Browser-authentic default ALPN `["h2", "http/1.1"]` for both TLS and REALITY unless overridden.
        let default_alpn: Option<&[&str]> = Some(&["h2", "http/1.1"]);

        let transport = crate::connect_secured_tcp_with_opts(
            server,
            stream_settings,
            resolver,
            proxy_dialer,
            proxy_depth,
            default_alpn,
            false,
        )
        .await?;

        let mut h2_builder = h2::client::Builder::new();
        crate::configure_low_ram_h2_client(&mut h2_builder);

        let (send_req, h2_conn) = h2_builder
            .handshake(transport)
            .await
            .map_err(|e| ScError::Protocol(format!("XHTTP HTTP/2 handshake failed: {e}")))?;

        let driver_task = tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        Ok(XhttpClient {
            inner: Arc::new(XhttpClientInner {
                kind: XhttpConnKind::H2 {
                    send_req,
                    driver_task,
                },
                request_count: AtomicU64::new(0),
                closed: AtomicBool::new(false),
            }),
        })
    })
    .await
    .map_err(|_| ScError::Timeout)?
}

async fn open_h3_client(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
    proxy_dialer: Option<&Arc<dyn ProxyDialer>>,
    proxy_depth: u8,
    keep_alive_secs: Option<u64>,
) -> Result<XhttpClient> {
    let (udp_sock, remote_addr) = crate::bind_masked_quinn_socket_with_opts(
        server,
        stream_settings,
        resolver,
        proxy_dialer,
        proxy_depth,
    )
    .await?;
    open_h3_client_with_socket(
        server,
        stream_settings,
        udp_sock,
        remote_addr,
        keep_alive_secs,
    )
    .await
}

async fn open_h3_client_with_socket(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    udp_sock: Arc<dyn quinn::AsyncUdpSocket>,
    remote_addr: std::net::SocketAddr,
    keep_alive_secs: Option<u64>,
) -> Result<XhttpClient> {
    let tls_cfg = stream_settings.and_then(|s| s.tls_settings.as_ref());
    let sni_host = tls_cfg
        .and_then(|t| t.server_name.as_deref())
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| server.host_str());
    let pinned_hashes =
        parse_pinned_hashes(tls_cfg.and_then(|t| t.pinned_peer_cert_sha256.as_deref()))?;
    let verify_by_name = tls_cfg
        .and_then(|t| t.verify_peer_cert_by_name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let verifier = Arc::new(ScRustlsServerVerifier::with_verify_names(
        sni_host.clone(),
        verify_by_name,
        pinned_hashes,
    ));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut rustls_client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| ScError::Tls(format!("XHTTP H3 rustls builder failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    rustls_client_cfg.alpn_protocols = vec![b"h3".to_vec()];
    rustls_client_cfg.enable_early_data = true;

    let quic_crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(rustls_client_cfg))
            .map_err(|e| ScError::Tls(format!("XHTTP H3 QuicClientConfig failed: {e}")))?;

    let quic_params = stream_settings.and_then(StreamSettings::effective_quic_params);
    let mut quic_client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport_cfg = quinn::TransportConfig::default();
    let idle_secs = quic_params
        .and_then(QuicParamsConfig::clamped_max_idle_timeout_secs)
        .unwrap_or(60);
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(idle_secs)) {
        transport_cfg.max_idle_timeout(Some(idle));
    }
    let ka_secs = keep_alive_secs
        .map(|s| s.clamp(2, 60))
        .or_else(|| quic_params.and_then(QuicParamsConfig::clamped_keep_alive_secs))
        .unwrap_or(10);
    transport_cfg.keep_alive_interval(Some(Duration::from_secs(ka_secs)));
    let (stream_win, conn_win) =
        QuicParamsConfig::effective_receive_windows(quic_params, 512 * 1024, 2 * 1024 * 1024);
    transport_cfg.stream_receive_window(stream_win.into());
    transport_cfg.receive_window(conn_win.into());
    if quic_params
        .and_then(|qp| qp.disable_path_mtu_discovery)
        .unwrap_or(false)
    {
        transport_cfg.mtu_discovery_config(None);
    }
    let mut bbr_cfg = quinn::congestion::BbrConfig::default();
    if quic_params
        .and_then(|qp| qp.bbr_profile.as_deref())
        .is_some_and(|p| p.trim().eq_ignore_ascii_case("aggressive"))
    {
        bbr_cfg.initial_window(32 * 1200);
    }
    transport_cfg.congestion_controller_factory(Arc::new(bbr_cfg));
    quic_client_cfg.transport_config(Arc::new(transport_cfg));

    let runtime = quinn::default_runtime()
        .ok_or_else(|| ScError::Other("no tokio runtime available for quinn".into()))?;
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        udp_sock,
        runtime,
    )
    .map_err(ScError::Io)?;

    let connecting = match endpoint.connect_with(quic_client_cfg, remote_addr, &sni_host) {
        Ok(c) => c,
        Err(e) => {
            endpoint.close(0u32.into(), b"");
            return Err(ScError::Tls(format!("XHTTP QUIC connect setup failed: {e}")));
        }
    };

    let quinn_conn = match tokio::time::timeout(Duration::from_secs(10), connecting).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => {
            endpoint.close(0u32.into(), b"");
            return Err(ScError::Tls(format!("XHTTP QUIC handshake failed: {e}")));
        }
        Err(_) => {
            endpoint.close(0u32.into(), b"");
            return Err(ScError::Timeout);
        }
    };

    let h3_quinn_conn = h3_quinn::Connection::new(quinn_conn.clone());
    let (mut h3_driver, send_req) = match h3::client::builder()
        .max_field_section_size(65536)
        .build::<_, _, Bytes>(h3_quinn_conn)
        .await
    {
        Ok(pair) => pair,
        Err(e) => {
            quinn_conn.close(0u32.into(), b"");
            endpoint.close(0u32.into(), b"");
            return Err(ScError::Protocol(format!(
                "XHTTP HTTP/3 client build failed: {e}"
            )));
        }
    };

    let driver_task = tokio::spawn(async move {
        let _ = poll_fn(|cx| h3_driver.poll_close(cx)).await;
    });

    Ok(XhttpClient {
        inner: Arc::new(XhttpClientInner {
            kind: XhttpConnKind::H3 {
                endpoint,
                conn: quinn_conn,
                send_req: tokio::sync::Mutex::new(send_req),
                driver_task,
            },
            request_count: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        }),
    })
}

// ============================================================================
// Mode Workers: `stream-one`, `stream-down`, `stream-up`, `packet-up`
// ============================================================================

async fn send_h2_chunk(send: &mut h2::SendStream<Bytes>, mut chunk: Bytes) -> io::Result<()> {
    while !chunk.is_empty() {
        let want = chunk.len();
        send.reserve_capacity(want);
        let cap = poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "H2 send stream closed"))?
            .map_err(|e| io::Error::other(format!("H2 capacity error: {e}")))?;
        if cap == 0 {
            continue;
        }
        let n = cap.min(chunk.len());
        let part = chunk.split_to(n);
        send.send_data(part, false)
            .map_err(|e| io::Error::other(format!("H2 send_data error: {e}")))?;
    }
    Ok(())
}

async fn pump_h2_response_to_channel(
    response_fut: h2::client::ResponseFuture,
    read_tx: mpsc::Sender<io::Result<Bytes>>,
) {
    let resp = match response_fut.await {
        Ok(r) => r,
        Err(e) => {
            let _ = read_tx
                .send(Err(io::Error::other(format!(
                    "XHTTP H2 response failed: {e}"
                ))))
                .await;
            return;
        }
    };
    if resp.status() != StatusCode::OK {
        let _ = read_tx
            .send(Err(io::Error::other(format!(
                "XHTTP H2 unexpected status {}",
                resp.status()
            ))))
            .await;
        return;
    }
    let mut body = resp.into_body();
    while let Some(res) = body.data().await {
        match res {
            Ok(chunk) => {
                let len = chunk.len();
                if len == 0 {
                    continue;
                }
                if read_tx.send(Ok(chunk)).await.is_err() {
                    return;
                }
                // Release HTTP/2 stream & connection window capacity ONLY AFTER `read_tx`
                // accepts the chunk so slow downstream consumers apply true H2 flow control!
                let _ = body.flow_control().release_capacity(len);
            }
            Err(e) => {
                if e.reason() != Some(h2::Reason::NO_ERROR) {
                    let _ = read_tx
                        .send(Err(io::Error::other(format!("XHTTP H2 body error: {e}"))))
                        .await;
                }
                return;
            }
        }
    }
}

async fn pump_h3_response_to_channel<S>(
    mut recv_stream: h3::client::RequestStream<S, Bytes>,
    read_tx: mpsc::Sender<io::Result<Bytes>>,
) where
    S: h3::quic::RecvStream,
{
    let resp = match recv_stream.recv_response().await {
        Ok(r) => r,
        Err(e) => {
            let _ = read_tx
                .send(Err(io::Error::other(format!(
                    "XHTTP H3 response failed: {e}"
                ))))
                .await;
            return;
        }
    };
    if resp.status() != StatusCode::OK {
        let _ = read_tx
            .send(Err(io::Error::other(format!(
                "XHTTP H3 unexpected status {}",
                resp.status()
            ))))
            .await;
        return;
    }
    loop {
        match recv_stream.recv_data().await {
            Ok(Some(mut buf)) => {
                let rem = buf.remaining();
                if rem > 0 {
                    let bytes = buf.copy_to_bytes(rem);
                    if read_tx.send(Ok(bytes)).await.is_err() {
                        return;
                    }
                }
            }
            Ok(None) => return,
            Err(e) => {
                let _ = read_tx
                    .send(Err(io::Error::other(format!(
                        "XHTTP H3 recv_data error: {e}"
                    ))))
                    .await;
                return;
            }
        }
    }
}

async fn spawn_stream_one(
    tasks: &mut JoinSet<()>,
    client: XhttpClient,
    cfg: ResolvedXhttpConfig,
    mut write_rx: mpsc::Receiver<Bytes>,
    read_tx: mpsc::Sender<io::Result<Bytes>>,
    uplink_done_tx: oneshot::Sender<io::Result<()>>,
) -> Result<()> {
    let (req, _) = build_xhttp_request(
        &cfg,
        cfg.uplink_method.clone(),
        client.http_version(),
        None,
        None,
        true,
        None,
    )?;

    client.note_request();
    match &client.inner.kind {
        XhttpConnKind::H2 { send_req, .. } => {
            let mut ready = send_req
                .clone()
                .ready()
                .await
                .map_err(|e| ScError::Protocol(format!("XHTTP H2 stream-one ready failed: {e}")))?;
            let (resp_fut, mut send_stream) = ready
                .send_request(req, false)
                .map_err(|e| ScError::Protocol(format!("XHTTP H2 stream-one send failed: {e}")))?;

            tasks.spawn(async move {
                while let Some(chunk) = write_rx.recv().await {
                    if let Err(e) = send_h2_chunk(&mut send_stream, chunk).await {
                        let _ = uplink_done_tx.send(Err(e));
                        return;
                    }
                }
                let fin_res = send_stream
                    .send_data(Bytes::new(), true)
                    .map_err(|e| io::Error::other(format!("H2 END_STREAM error: {e}")));
                let _ = uplink_done_tx.send(fin_res);
            });
            tasks.spawn(pump_h2_response_to_channel(resp_fut, read_tx));
        }
        XhttpConnKind::H3 { send_req, .. } => {
            let req_stream =
                send_req.lock().await.send_request(req).await.map_err(|e| {
                    ScError::Protocol(format!("XHTTP H3 stream-one send failed: {e}"))
                })?;
            let (mut send_half, recv_half) = req_stream.split();

            tasks.spawn(async move {
                while let Some(chunk) = write_rx.recv().await {
                    if let Err(e) = send_half.send_data(chunk).await {
                        let _ = uplink_done_tx.send(Err(io::Error::other(format!(
                            "H3 send_data error: {e}"
                        ))));
                        return;
                    }
                }
                let fin_res = send_half
                    .finish()
                    .await
                    .map_err(|e| io::Error::other(format!("H3 finish error: {e}")));
                let _ = uplink_done_tx.send(fin_res);
            });
            tasks.spawn(pump_h3_response_to_channel(recv_half, read_tx));
        }
    }
    Ok(())
}

async fn spawn_stream_down(
    tasks: &mut JoinSet<()>,
    client: XhttpClient,
    cfg: ResolvedXhttpConfig,
    session_id: String,
    read_tx: mpsc::Sender<io::Result<Bytes>>,
) -> Result<()> {
    let (req, _) = build_xhttp_request(
        &cfg,
        Method::GET,
        client.http_version(),
        Some(&session_id),
        None,
        false,
        None,
    )?;

    client.note_request();
    match &client.inner.kind {
        XhttpConnKind::H2 { send_req, .. } => {
            let mut ready = send_req
                .clone()
                .ready()
                .await
                .map_err(|e| ScError::Protocol(format!("XHTTP H2 GET ready failed: {e}")))?;
            let (resp_fut, _send_stream) = ready
                .send_request(req, true)
                .map_err(|e| ScError::Protocol(format!("XHTTP H2 GET send failed: {e}")))?;
            tasks.spawn(pump_h2_response_to_channel(resp_fut, read_tx));
        }
        XhttpConnKind::H3 { send_req, .. } => {
            let mut req_stream = send_req
                .lock()
                .await
                .send_request(req)
                .await
                .map_err(|e| ScError::Protocol(format!("XHTTP H3 GET send failed: {e}")))?;
            req_stream
                .finish()
                .await
                .map_err(|e| ScError::Protocol(format!("XHTTP H3 GET finish failed: {e}")))?;
            let (_send_half, recv_half) = req_stream.split();
            tasks.spawn(pump_h3_response_to_channel(recv_half, read_tx));
        }
    }
    Ok(())
}

async fn spawn_stream_up_uplink(
    tasks: &mut JoinSet<()>,
    client: XhttpClient,
    cfg: ResolvedXhttpConfig,
    session_id: String,
    mut write_rx: mpsc::Receiver<Bytes>,
    uplink_done_tx: oneshot::Sender<io::Result<()>>,
) -> Result<()> {
    let (req, _) = build_xhttp_request(
        &cfg,
        cfg.uplink_method.clone(),
        client.http_version(),
        Some(&session_id),
        None,
        true,
        None,
    )?;

    client.note_request();
    match &client.inner.kind {
        XhttpConnKind::H2 { send_req, .. } => {
            let mut ready = send_req
                .clone()
                .ready()
                .await
                .map_err(|e| ScError::Protocol(format!("XHTTP H2 stream-up ready failed: {e}")))?;
            let (resp_fut, mut send_stream) = ready
                .send_request(req, false)
                .map_err(|e| ScError::Protocol(format!("XHTTP H2 stream-up send failed: {e}")))?;

            tasks.spawn(async move {
                while let Some(chunk) = write_rx.recv().await {
                    if let Err(e) = send_h2_chunk(&mut send_stream, chunk).await {
                        let _ = uplink_done_tx.send(Err(e));
                        return;
                    }
                }
                let fin_res = send_stream
                    .send_data(Bytes::new(), true)
                    .map_err(|e| io::Error::other(format!("H2 END_STREAM error: {e}")));
                let _ = uplink_done_tx.send(fin_res);
            });
            // Discard keepalive bytes on `stream-up` POST response.
            tasks.spawn(async move {
                if let Ok(resp) = resp_fut.await {
                    let mut body = resp.into_body();
                    while let Some(Ok(chunk)) = body.data().await {
                        let _ = body.flow_control().release_capacity(chunk.len());
                    }
                }
            });
        }
        XhttpConnKind::H3 { send_req, .. } => {
            let req_stream =
                send_req.lock().await.send_request(req).await.map_err(|e| {
                    ScError::Protocol(format!("XHTTP H3 stream-up send failed: {e}"))
                })?;
            let (mut send_half, mut recv_half) = req_stream.split();

            tasks.spawn(async move {
                while let Some(chunk) = write_rx.recv().await {
                    if let Err(e) = send_half.send_data(chunk).await {
                        let _ = uplink_done_tx.send(Err(io::Error::other(format!(
                            "H3 send_data error: {e}"
                        ))));
                        return;
                    }
                }
                let fin_res = send_half
                    .finish()
                    .await
                    .map_err(|e| io::Error::other(format!("H3 finish error: {e}")));
                let _ = uplink_done_tx.send(fin_res);
            });
            tasks.spawn(async move {
                if recv_half.recv_response().await.is_ok() {
                    while let Ok(Some(_)) = recv_half.recv_data().await {}
                }
            });
        }
    }
    Ok(())
}

fn spawn_packet_up_uplink(
    tasks: &mut JoinSet<()>,
    client: XhttpClient,
    cfg: ResolvedXhttpConfig,
    session_id: String,
    mut write_rx: mpsc::Receiver<Bytes>,
    uplink_done_tx: oneshot::Sender<io::Result<()>>,
) {
    tasks.spawn(async move {
        let mut seq: u64 = 0;
        let mut last_post: Option<Instant> = None;
        let mut drain_tasks: JoinSet<()> = JoinSet::new();

        let mut pending_carry: Option<Bytes> = None;

        loop {
            let first = match pending_carry.take() {
                Some(c) => c,
                None => match write_rx.recv().await {
                    Some(c) => c,
                    None => break,
                },
            };
            while drain_tasks.try_join_next().is_some() {}

            // Coalesce immediately buffered chunks up to `max_each_post_bytes` (`scMaxEachPostBytes`,
            // capped at `MAX_EACH_POST_BYTES_CAP`) without exceeding the cap in `BytesMut`.
            let cap_hint = first.len().clamp(2048, cfg.max_each_post_bytes);
            let mut batch = BytesMut::with_capacity(cap_hint);
            batch.extend_from_slice(&first);
            while batch.len() < cfg.max_each_post_bytes {
                match write_rx.try_recv() {
                    Ok(more) => {
                        if batch.len().saturating_add(more.len()) <= cfg.max_each_post_bytes {
                            batch.extend_from_slice(&more);
                        } else {
                            let room = cfg.max_each_post_bytes - batch.len();
                            batch.extend_from_slice(&more[..room]);
                            pending_carry = Some(more.slice(room..));
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }

            let mut remaining = batch.freeze();
            while !remaining.is_empty() {
                let take = remaining.len().min(cfg.max_each_post_bytes);
                let payload = remaining.split_to(take);

                // Honor `scMinPostsIntervalMs` between consecutive packet-up requests (`seq > 0`).
                if let Some(prev) = last_post
                    && cfg.min_posts_interval_ms.to > 0
                {
                    let min_ms = cfg.min_posts_interval_ms.sample().max(0) as u64;
                    let target_dur = Duration::from_millis(min_ms);
                    let elapsed = prev.elapsed();
                    if elapsed < target_dur {
                        tokio::time::sleep(target_dur - elapsed).await;
                    }
                }
                last_post = Some(Instant::now());

                let seq_str = seq.to_string();
                seq += 1;

                let (req, body_opt) = match build_xhttp_request(
                    &cfg,
                    cfg.uplink_method.clone(),
                    client.http_version(),
                    Some(&session_id),
                    Some(&seq_str),
                    false,
                    Some(&payload),
                ) {
                    Ok(pair) => pair,
                    Err(e) => {
                        let _ = uplink_done_tx.send(Err(io::Error::other(e.to_string())));
                        return;
                    }
                };

                client.note_request();
                match &client.inner.kind {
                    XhttpConnKind::H2 { send_req, .. } => {
                        let Ok(mut ready) = send_req.clone().ready().await else {
                            let _ = uplink_done_tx.send(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "XHTTP H2 packet-up connection closed",
                            )));
                            return;
                        };
                        let has_body = body_opt.as_ref().is_some_and(|b| !b.is_empty());
                        let Ok((resp_fut, mut send_stream)) = ready.send_request(req, !has_body)
                        else {
                            let _ = uplink_done_tx.send(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "XHTTP H2 packet-up send_request failed",
                            )));
                            return;
                        };
                        if let Some(body) = body_opt
                            && !body.is_empty()
                        {
                            if let Err(e) = send_h2_chunk(&mut send_stream, body).await {
                                let _ = uplink_done_tx.send(Err(e));
                                return;
                            }
                            let _ = send_stream.send_data(Bytes::new(), true);
                        }
                        // Drain response inside bounded child `JoinSet` so cancelling `XhttpStream` aborts all drains cleanly!
                        drain_tasks.spawn(async move {
                            if let Ok(resp) = resp_fut.await {
                                let mut body = resp.into_body();
                                while let Some(Ok(c)) = body.data().await {
                                    let _ = body.flow_control().release_capacity(c.len());
                                }
                            }
                        });
                    }
                    XhttpConnKind::H3 { send_req, .. } => {
                        let mut req_stream = {
                            let mut guard = send_req.lock().await;
                            let Ok(s) = guard.send_request(req).await else {
                                let _ = uplink_done_tx.send(Err(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "XHTTP H3 packet-up send_request failed",
                                )));
                                return;
                            };
                            s
                        };
                        if let Some(body) = body_opt
                            && !body.is_empty()
                            && let Err(e) = req_stream.send_data(body).await
                        {
                            let _ = uplink_done_tx.send(Err(io::Error::other(format!(
                                "XHTTP H3 packet-up send_data failed: {e}"
                            ))));
                            return;
                        }
                        if let Err(e) = req_stream.finish().await {
                            let _ = uplink_done_tx.send(Err(io::Error::other(format!(
                                "XHTTP H3 packet-up finish failed: {e}"
                            ))));
                            return;
                        }
                        let (_send_half, mut recv_half) = req_stream.split();
                        drain_tasks.spawn(async move {
                            if recv_half.recv_response().await.is_ok() {
                                while let Ok(Some(_)) = recv_half.recv_data().await {}
                            }
                        });
                    }
                }
            }
        }
        let _ = uplink_done_tx.send(Ok(()));
    });
}

// ============================================================================
// `XhttpStream` (`AsyncRead + AsyncWrite + AsyncStream`)
// ============================================================================

pub struct XhttpStream {
    write_tx: PollSender<Bytes>,
    read_rx: Mutex<mpsc::Receiver<io::Result<Bytes>>>,
    uplink_done_rx: Mutex<Option<oneshot::Receiver<io::Result<()>>>>,
    read_chunk: Bytes,
    eof: bool,
    _tasks: Mutex<JoinSet<()>>,
    _lease_guard: StreamLeaseGuard,
    _uplink_guard: XhttpClient,
    _downlink_guard: XhttpClient,
}

impl AsyncRead for XhttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !self.read_chunk.is_empty() {
                let take = buf.remaining().min(self.read_chunk.len());
                buf.put_slice(&self.read_chunk[..take]);
                let _ = self.read_chunk.split_to(take);
                return Poll::Ready(Ok(()));
            }

            if self.eof {
                return Poll::Ready(Ok(()));
            }

            let next = {
                let mut rx = self.read_rx.lock();
                rx.poll_recv(cx)
            };

            match next {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.read_chunk = chunk;
                }
            }
        }
    }
}

impl AsyncWrite for XhttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.write_tx.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XHTTP uplink closed",
            ))),
            Poll::Ready(Ok(())) => {
                let take = buf.len().min(MAX_STREAM_CHUNK);
                let chunk = Bytes::copy_from_slice(&buf[..take]);
                self.write_tx
                    .send_item(chunk)
                    .map(|()| take)
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP uplink closed"))
                    .into()
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_tx.close();
        let mut rx_opt = self.uplink_done_rx.lock();
        if let Some(rx) = rx_opt.as_mut() {
            match Pin::new(rx).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(res)) => {
                    *rx_opt = None;
                    return Poll::Ready(res);
                }
                Poll::Ready(Err(_)) => {
                    *rx_opt = None;
                    return Poll::Ready(Ok(()));
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for XhttpStream {}

#[cfg(test)]
mod tests {
    use super::*;
    use sc_types::config::TlsSettings;
    use serde_json::json;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn test_xhttp_root_extra_tokenish_huffman_padding_and_should_use_h3() {
        let server = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443));

        // 1. Deserialize `XhttpSettings` with root-level fields (`root_extra` + `xmux` + `downloadSettings`)
        let ss: StreamSettings = serde_json::from_value(json!({
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": {
                "serverName": "xh.example.org"
            },
            "xhttpSettings": {
                "path": "/api",
                "mode": "packet-up",
                "noGRPCHeader": true,
                "scMaxEachPostBytes": 500000,
                "xPaddingBytes": "200-200",
                "xPaddingObfsMode": true,
                "xPaddingPlacement": "header",
                "xPaddingHeader": "X-Pad",
                "xPaddingMethod": "tokenish",
                "xmux": {
                    "maxConnections": 3,
                    "cMaxReuseTimes": 10
                },
                "downloadSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "dl.example.org",
                        "alpn": ["h3"]
                    }
                }
            }
        }))
        .unwrap();

        let cfg = resolve_xhttp_config(&server, Some(&ss)).unwrap();
        assert!(cfg.no_grpc_header);
        assert_eq!(cfg.max_each_post_bytes, MAX_EACH_POST_BYTES_CAP);
        assert!(cfg.x_padding_tokenish);
        assert!(cfg.download_settings.is_some());
        let xmux = cfg.xmux.expect("xmux parsed from root xhttpSettings");
        assert_eq!(xmux.max_connections, Int32Range::new(3, 3));
        assert_eq!(xmux.c_max_reuse_times, Int32Range::new(10, 10));
        // Unset `hMaxRequestTimes` / `hMaxReusableSecs` default to `600..900` and `1800..3000`
        assert_eq!(xmux.h_max_request_times, Int32Range::new(600, 900));
        assert_eq!(xmux.h_max_reusable_secs, Int32Range::new(1800, 3000));

        // 2. `"tokenish"` strictly matches exact RFC 7541 HPACK Huffman wire byte length (`200-200` -> 200 B)
        for _ in 0..500 {
            let pad = generate_x_padding(&cfg);
            assert!(pad.chars().all(|c| c.is_ascii_alphanumeric()));
            assert_eq!(hpack_huffman_encoded_len(&pad), 200);
        }

        // 3. `should_use_h3` is true ONLY when `security == "tls"` AND `alpn == ["h3"]`
        assert!(!should_use_h3(Some(&ss))); // default empty alpn -> H2
        assert!(should_use_h3(cfg.download_settings.as_deref())); // `alpn: ["h3"]` -> H3

        let mixed_alpn = StreamSettings {
            security: Some("tls".into()),
            tls_settings: Some(TlsSettings {
                alpn: vec!["h3".into(), "h2".into()],
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(
            !should_use_h3(Some(&mixed_alpn)),
            "mixed alpn ['h3', 'h2'] must not force H3"
        );

        // 4. Default `"100-1000"` `tokenish` padding NEVER exceeds upper bound `1000` in HPACK Huffman
        let default_ss: StreamSettings = serde_json::from_value(json!({
            "network": "xhttp",
            "xhttpSettings": {
                "path": "/x",
                "xPaddingBytes": "100-1000",
                "xPaddingMethod": "tokenish",
                "scMaxEachPostBytes": 50_000_000
            }
        }))
        .unwrap();
        let default_cfg = resolve_xhttp_config(&server, Some(&default_ss)).unwrap();
        assert_eq!(default_cfg.max_each_post_bytes, MAX_EACH_POST_BYTES_CAP);
        for _ in 0..1000 {
            let pad = generate_x_padding(&default_cfg);
            let hlen = hpack_huffman_encoded_len(&pad);
            assert!(
                (100..=1000).contains(&hlen),
                "tokenish Huffman byte length {hlen} escaped [100, 1000]"
            );
        }
    }

    #[tokio::test]
    async fn test_xhttp_separate_download_settings_uses_downlink_authority_path_and_headers() {
        use sc_types::SystemDnsResolver;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        let dl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dl_port = dl_listener.local_addr().unwrap().port();

        let (payload_tx, mut payload_rx) = mpsc::channel::<Bytes>(8);

        let up_srv = tokio::spawn(async move {
            let (tcp, _) = up_listener.accept().await.unwrap();
            let mut h2_srv = h2::server::handshake(tcp).await.unwrap();
            while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                assert_eq!(req.uri().authority().map(|a| a.as_str()), Some("up.example.org"));
                assert!(
                    req.uri().path().starts_with("/up-path/"),
                    "unexpected uplink path: {}",
                    req.uri().path()
                );
                assert_eq!(
                    req.headers().get("x-lane").and_then(|v| v.to_str().ok()),
                    Some("uplink")
                );
                let mut body = req.into_body();
                while let Some(Ok(chunk)) = body.data().await {
                    let _ = body.flow_control().release_capacity(chunk.len());
                    let _ = payload_tx.send(chunk).await;
                }
                let resp = http::Response::builder().status(200).body(()).unwrap();
                let _ = respond.send_response(resp, true);
            }
        });

        let dl_srv = tokio::spawn(async move {
            let (tcp, _) = dl_listener.accept().await.unwrap();
            let mut h2_srv = h2::server::handshake(tcp).await.unwrap();
            if let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                // Reject with HTTP 421 if uplink `:authority`, path, or headers leaked into `stream-down`!
                let ok_host = req.uri().authority().map(|a| a.as_str()) == Some("dl.cdn.example.net");
                let ok_path = req.uri().path().starts_with("/dl-path/");
                let ok_hdr =
                    req.headers().get("x-lane").and_then(|v| v.to_str().ok()) == Some("downlink");
                if !ok_host || !ok_path || !ok_hdr {
                    let bad = http::Response::builder().status(421).body(()).unwrap();
                    let _ = respond.send_response(bad, true);
                    return;
                }
                let resp = http::Response::builder().status(200).body(()).unwrap();
                let mut send_body = respond.send_response(resp, false).unwrap();
                let h2_drive = tokio::spawn(async move {
                    while h2_srv.accept().await.is_some() {}
                });
                if let Some(up_data) = payload_rx.recv().await {
                    let mut reply = Vec::from(&b"DL:"[..]);
                    reply.extend_from_slice(&up_data);
                    let _ = send_body.send_data(Bytes::from(reply), true);
                }
                let _ = h2_drive.await;
            }
        });

        let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);
        let up_server = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), up_port));
        let ss: StreamSettings = serde_json::from_value(json!({
            "network": "xhttp",
            "security": "none",
            "xhttpSettings": {
                "mode": "packet-up",
                "host": "up.example.org",
                "path": "/up-path",
                "headers": { "X-Lane": "uplink" },
                "extra": {
                    "downloadSettings": {
                        "address": "127.0.0.1",
                        "port": dl_port,
                        "network": "xhttp",
                        "security": "none",
                        "xhttpSettings": {
                            "host": "dl.cdn.example.net",
                            "path": "/dl-path",
                            "headers": { "X-Lane": "downlink" }
                        }
                    }
                }
            }
        }))
        .unwrap();

        let mut stream = connect_xhttp(&up_server, Some(&ss), &resolver).await.unwrap();
        stream.write_all(b"split-ok").await.unwrap();
        stream.flush().await.unwrap();
        let mut got = [0u8; 11];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"DL:split-ok");

        up_srv.abort();
        dl_srv.abort();
    }

    #[tokio::test]
    async fn test_xhttp_h2_xmux_stalled_stream_does_not_stall_sibling_streams() {
        use sc_types::SystemDnsResolver;
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted_tcp_conns = Arc::new(AtomicUsize::new(0));
        let accepted_srv = Arc::clone(&accepted_tcp_conns);

        let srv_task = tokio::spawn(async move {
            // Accept exactly ONE TCP/H2 connection: `maxConnections: 1` must multiplex all streams here!
            let (tcp, _) = listener.accept().await.unwrap();
            accepted_srv.fetch_add(1, Ordering::AcqRel);
            let mut h2_srv = h2::server::Builder::new()
                .initial_window_size(512 * 1024)
                .initial_connection_window_size(2 * 1024 * 1024)
                .handshake::<_, Bytes>(tcp)
                .await
                .unwrap();

            while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                tokio::spawn(async move {
                    let mut req_body = req.into_body();
                    // Read initial 4-byte marker from client (`b"STAL"` or `b"LIVE"`).
                    let mut marker = Vec::with_capacity(4);
                    while marker.len() < 4 {
                        let Some(Ok(chunk)) = req_body.data().await else {
                            return;
                        };
                        let clen = chunk.len();
                        marker.extend_from_slice(&chunk);
                        let _ = req_body.flow_control().release_capacity(clen);
                    }

                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let mut send_body = respond.send_response(resp, false).unwrap();

                    // Stream 2 MiB response body (`> 2x H2_LOW_RAM_CONN_WINDOW`).
                    let total = 2 * 1024 * 1024;
                    let mut sent = 0usize;
                    let tag_byte = marker[0];
                    while sent < total {
                        let want = (total - sent).min(32 * 1024);
                        send_body.reserve_capacity(want);
                        let Some(Ok(cap)) =
                            std::future::poll_fn(|cx| send_body.poll_capacity(cx)).await
                        else {
                            break;
                        };
                        if cap == 0 {
                            continue;
                        }
                        let take = cap.min(want);
                        let payload: Vec<u8> = (sent..sent + take)
                            .map(|i| (i as u8).wrapping_add(tag_byte))
                            .collect();
                        sent += take;
                        if send_body
                            .send_data(Bytes::from(payload), sent >= total)
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });

        let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);
        let server = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        let ss: StreamSettings = serde_json::from_value(json!({
            "network": "xhttp",
            "security": "none",
            "xhttpSettings": {
                "mode": "stream-one",
                "path": "/mux",
                "xmux": {
                    "maxConnections": 1
                }
            }
        }))
        .unwrap();
        let pool = XmuxPool::from_stream_settings(Some(&ss)).unwrap();

        // Open 3 multiplexed XHTTP streams on the single H2 connection, read only 64 bytes each,
        // and STOP reading their 2 MiB response bodies!
        let mut stalled_streams = Vec::with_capacity(3);
        for _ in 0..3 {
            let mut s =
                connect_xhttp_with_opts(&server, Some(&ss), &resolver, None, Some(&pool), 0)
                    .await
                    .unwrap();
            s.write_all(b"STAL").await.unwrap();
            s.flush().await.unwrap();
            let mut head = [0u8; 64];
            s.read_exact(&mut head).await.unwrap();
            stalled_streams.push(s);
        }

        // Give the server time to fill the stalled streams' H2 windows + channel buffers.
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(pool.len(), 1);
        assert_eq!(accepted_tcp_conns.load(Ordering::Acquire), 1);

        // Open a live sibling stream on the SAME H2 connection and verify all 2 MiB transfer cleanly!
        let mut live =
            connect_xhttp_with_opts(&server, Some(&ss), &resolver, None, Some(&pool), 0)
                .await
                .unwrap();
        live.write_all(b"LIVE").await.unwrap();
        live.flush().await.unwrap();

        let received = tokio::time::timeout(Duration::from_secs(5), async {
            let mut out = Vec::with_capacity(2 * 1024 * 1024);
            live.read_to_end(&mut out).await.unwrap();
            out
        })
        .await
        .expect("live sibling XHTTP H2 stream must complete 2 MiB transfer without stalling");

        assert_eq!(received.len(), 2 * 1024 * 1024);
        for (i, &b) in received.iter().enumerate() {
            let expected = (i as u8).wrapping_add(b'L');
            if b != expected {
                panic!("XHTTP sibling stream byte mismatch at {i}: got {b}, expected {expected}");
            }
        }
        assert_eq!(accepted_tcp_conns.load(Ordering::Acquire), 1);

        drop(stalled_streams);
        srv_task.abort();
    }
}

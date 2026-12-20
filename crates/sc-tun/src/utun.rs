//! Darwin/iOS `utun` userspace stack (`[0,0,0,2]` / `[0,0,0,30]` framing, `smoltcp` v0.14 AnyIP TCP
//! with tiered 96-session buffers & 4 MiB global byte backpressure, Full-Cone UDP/QUIC with
//! multi-datagram PQ `QuicInitialAssembler`, 4s rejected cache, and leak-free port-53 DNS handling).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use bytes::Bytes;
use sc_router::dns::RouterDnsResolver;
use sc_router::sniffer::{self, QuicInitialAssembler, QuicSniffStatus};
use sc_types::config::{InboundConfig, SniffingConfig};
use sc_types::stats::monotonic_ms;
use sc_types::{ScError, Result, RouteContext, TargetAddr, TrafficDispatcher};
use parking_lot::Mutex;
use rand::Rng;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address, Ipv6Address,
};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use crate::icmp_reject::{IcmpRejectRateLimiter, build_icmp_admin_prohibited};
use crate::packet_endpoint::PacketEndpoint;

pub const DARWIN_UTUN_AF_INET: [u8; 4] = [0, 0, 0, 2];
pub const DARWIN_UTUN_AF_INET6: [u8; 4] = [0, 0, 0, 30];

pub const MAX_TCP_SESSIONS: usize = 96;
pub const MAX_UDP_FLOWS: usize = 64;
pub const TCP_SOCKET_BUF_BYTES: usize = 64 * 1024;

const FAST_TCP_TIER_SLOTS: usize = 8;
const FAST_TCP_RX_BUF_BYTES: usize = 64 * 1024;
const FAST_TCP_TX_BUF_BYTES: usize = 128 * 1024;
const COMPACT_TCP_RX_BUF_BYTES: usize = 16 * 1024;
const COMPACT_TCP_TX_BUF_BYTES: usize = 32 * 1024;

const TCP_CHANNEL_BOUND: usize = 6;
const TCP_BRIDGE_BUDGET_KB: usize = 4 * 1024; // 4 MiB global cap in 1 KiB permits
const MAX_TCP_CHUNK_BYTES: usize = 32 * 1024;
const TCP_DOWNLINK_BUF_BYTES: usize = 16 * 1024;
const TCP_DOWNLINK_IDLE_RELEASE: Duration = Duration::from_secs(2);

const TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const TCP_HALF_CLOSED_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_SNIFF_WINDOW: Duration = Duration::from_millis(100);

const QUIC_SNIFF_WINDOW: Duration = Duration::from_millis(60);
const UDP_DNS_IDLE_MS: u64 = 15_000;
const UDP_GENERAL_IDLE_MS: u64 = 60_000;
const UDP_REJECTED_TTL_MS: u64 = 4_000;
const MAX_REJECTED_UDP_SLOTS: usize = 256;
const UDP_RECV_BUF_BYTES: usize = 8 * 1024;
const UDP_UPLINK_CHAN_BOUND: usize = 32;

const MAX_TUN_OUT_QUEUE: usize = 256;
const MAX_TUN_OUT_BYTES: usize = 1024 * 1024; // 1 MiB hard ceiling across MTU 1280..=9000
const MAX_DEVICE_RX_QUEUE: usize = 256;
const MAX_DEVICE_RX_BYTES: usize = 512 * 1024; // 512 KiB ingress burst ceiling
const MAX_DEVICE_TX_BYTES: usize = 512 * 1024; // 512 KiB smoltcp egress burst ceiling
const MAX_READ_BATCH_PACKETS: usize = 128;
const UDP_TX_CHAN_CAPACITY: usize = 128;
const MAX_DNS_INTERCEPT_CONCURRENCY: usize = 32;
const DEFAULT_TUN_MTU: usize = 1500;

static NEXT_IPV4_ID: AtomicU16 = AtomicU16::new(1);
static NEXT_UDP_FLOW_ID: AtomicU64 = AtomicU64::new(1);

#[inline]
fn chunk_permits_kb(len: usize) -> u32 {
    len.div_ceil(1024).clamp(1, TCP_BRIDGE_BUDGET_KB) as u32
}

/// Duplicate `provided_fd` via `F_DUPFD_CLOEXEC` and set `O_NONBLOCK` on the duplicate only.
/// Returns `OwnedFd` owning ONLY the duplicate (never closing `provided_fd`).
fn duplicate_tun_fd(provided_fd: RawFd) -> Result<OwnedFd> {
    if provided_fd < 0 {
        return Err(ScError::Config(format!(
            "invalid negative tun_fd: {provided_fd}"
        )));
    }
    let dup_fd = unsafe { libc::fcntl(provided_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(ScError::Io(io::Error::last_os_error()));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(dup_fd) };

    let flags = unsafe { libc::fcntl(dup_fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(ScError::Io(io::Error::last_os_error()));
    }
    if unsafe { libc::fcntl(dup_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(ScError::Io(io::Error::last_os_error()));
    }

    // Best-effort raise socket buffers when backed by `AF_UNIX, SOCK_DGRAM` in tests (no-op on kernel utun).
    let buf_sz: libc::c_int = 262_144;
    unsafe {
        let _ = libc::setsockopt(
            dup_fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&raw const buf_sz).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            dup_fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw const buf_sz).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    Ok(owned)
}

fn resolve_tun_fd(cfg: &InboundConfig, explicit_fd: Option<i32>) -> Result<RawFd> {
    if let Some(fd) = explicit_fd {
        return Ok(fd);
    }
    if let Some(fd_u64) = cfg.settings.get("fd").and_then(|v| v.as_i64())
        && let Ok(fd) = i32::try_from(fd_u64)
    {
        return Ok(fd);
    }
    for env_key in ["xray.tun.fd", "XRAY_TUN_FD"] {
        if let Ok(val) = std::env::var(env_key)
            && let Ok(fd) = val.trim().parse::<i32>()
        {
            return Ok(fd);
        }
    }
    Err(ScError::Config("missing tun_fd for tun inbound".into()))
}

// ============================================================================
// Virtual smoltcp IP Device (Single-Alloc Framed TX + Checksum::Tx)
// ============================================================================

struct VirtualTunDevice {
    mtu: usize,
    darwin_framing: bool,
    rx_queue: VecDeque<Vec<u8>>,
    rx_bytes: usize,
    /// Outgoing frames (`[4B Darwin family || IP packet]` on Darwin `utun`, raw L3 IP on `PacketEndpoint` / Linux / Android).
    tx_queue: VecDeque<Vec<u8>>,
    tx_bytes: usize,
}

impl VirtualTunDevice {
    #[cfg(test)]
    fn new(mtu: usize) -> Self {
        Self::new_with_framing(mtu, cfg!(target_vendor = "apple"))
    }

    fn new_with_framing(mtu: usize, darwin_framing: bool) -> Self {
        Self {
            mtu,
            darwin_framing,
            rx_queue: VecDeque::with_capacity(64),
            rx_bytes: 0,
            tx_queue: VecDeque::with_capacity(64),
            tx_bytes: 0,
        }
    }

    fn push_rx_bounded(&mut self, pkt: &[u8]) -> bool {
        if self.rx_queue.len() >= MAX_DEVICE_RX_QUEUE
            || self.rx_bytes.saturating_add(pkt.len()) > MAX_DEVICE_RX_BYTES
        {
            return false;
        }
        self.rx_bytes += pkt.len();
        self.rx_queue.push_back(pkt.to_vec());
        true
    }

    fn pop_tx(&mut self) -> Option<Vec<u8>> {
        let framed = self.tx_queue.pop_front()?;
        self.tx_bytes = self.tx_bytes.saturating_sub(framed.len());
        Some(framed)
    }
}

struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct FramedTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
    tx_bytes: &'a mut usize,
    darwin_framing: bool,
}

impl<'a> TxToken for FramedTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        if self.darwin_framing {
            let mut framed = vec![0u8; 4 + len];
            let res = f(&mut framed[4..]);
            if let Some(&first_ip_byte) = framed.get(4) {
                let prefix = match first_ip_byte >> 4 {
                    4 => Some(DARWIN_UTUN_AF_INET),
                    6 => Some(DARWIN_UTUN_AF_INET6),
                    _ => None,
                };
                if let Some(hdr) = prefix {
                    framed[..4].copy_from_slice(&hdr);
                    *self.tx_bytes = self.tx_bytes.saturating_add(framed.len());
                    self.tx_queue.push_back(framed);
                }
            }
            res
        } else {
            let mut raw = vec![0u8; len];
            let res = f(&mut raw);
            if matches!(raw.first().map(|b| b >> 4), Some(4 | 6)) {
                *self.tx_bytes = self.tx_bytes.saturating_add(raw.len());
                self.tx_queue.push_back(raw);
            }
            res
        }
    }
}

impl Device for VirtualTunDevice {
    type RxToken<'a> = VecRxToken;
    type TxToken<'a> = FramedTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        self.rx_bytes = self.rx_bytes.saturating_sub(pkt.len());
        Some((
            VecRxToken(pkt),
            FramedTxToken {
                tx_queue: &mut self.tx_queue,
                tx_bytes: &mut self.tx_bytes,
                darwin_framing: self.darwin_framing,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self.tx_queue.len() >= MAX_TUN_OUT_QUEUE || self.tx_bytes >= MAX_DEVICE_TX_BYTES {
            return None;
        }
        Some(FramedTxToken {
            tx_queue: &mut self.tx_queue,
            tx_bytes: &mut self.tx_bytes,
            darwin_framing: self.darwin_framing,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        // Compute checksums ONLY on egress to XNU utun; never re-verify packets emitted by iOS kernel!
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.tcp = Checksum::Tx;
        caps.checksum.udp = Checksum::Tx;
        caps.checksum.icmpv4 = Checksum::Tx;
        caps.checksum.icmpv6 = Checksum::Tx;
        caps
    }
}

// ============================================================================
// Bridged TCP & Full-Cone UDP State
// ============================================================================

struct TcpBridgeChunk {
    bytes: Bytes,
    _permit: OwnedSemaphorePermit,
}

enum OutboundTcpEvent {
    Data(TcpBridgeChunk),
    Eof,
}

enum TcpSessionStage {
    Listening {
        listen_dst: SocketAddr,
    },
    Active {
        inbound_tx: Option<mpsc::Sender<TcpBridgeChunk>>,
        outbound_rx: mpsc::Receiver<OutboundTcpEvent>,
        pending_tx: Option<(TcpBridgeChunk, usize)>,
        pending_eof: bool,
        aborted: Arc<AtomicBool>,
        task_handle: JoinHandle<()>,
    },
}

struct TcpSessionEntry {
    handle: SocketHandle,
    stage: TcpSessionStage,
    fast_tier: bool,
    last_active: Instant,
}

struct UdpFlowEntry {
    flow_id: u64,
    uplink_tx: mpsc::Sender<(Bytes, TargetAddr)>,
    last_active_ms: Arc<AtomicU64>,
    has_ever_received: Arc<AtomicBool>,
    is_dns_port: bool,
    reader_task: JoinHandle<()>,
}

struct UtunUdpState {
    /// Full-Cone UDP NAT table keyed by client local `src_sa`.
    flows: Mutex<HashMap<SocketAddr, UdpFlowEntry>>,
    /// Zero-buffer 4-second negative cache for blocked/rejected `(src_sa, dst_sa)` pairs.
    rejected: Mutex<HashMap<(SocketAddr, SocketAddr), u64>>,
    icmp_limiter: IcmpRejectRateLimiter,
    darwin_framing: bool,
    force_housekeeping: AtomicBool,
    wakeup: Arc<Notify>,
}

impl UtunUdpState {
    fn new(wakeup: Arc<Notify>, darwin_framing: bool) -> Self {
        Self {
            flows: Mutex::new(HashMap::with_capacity(MAX_UDP_FLOWS)),
            rejected: Mutex::new(HashMap::new()),
            icmp_limiter: IcmpRejectRateLimiter::default(),
            darwin_framing,
            force_housekeeping: AtomicBool::new(false),
            wakeup,
        }
    }

    #[inline]
    fn build_udp_egress(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        build_egress_udp_ip_packet(src, dst, payload, next_ip_id(), self.darwin_framing)
    }

    fn emit_icmp_reject(&self, triggering_l3_pkt: &[u8], udp_tx_chan: &mpsc::Sender<Vec<u8>>) {
        if triggering_l3_pkt.is_empty() || !self.icmp_limiter.allow() {
            return;
        }
        let Some(raw_icmp) = build_icmp_admin_prohibited(triggering_l3_pkt, next_ip_id()) else {
            return;
        };
        let egress = if self.darwin_framing {
            let Some(framed) = prepend_darwin_utun_header(&raw_icmp) else {
                return;
            };
            framed
        } else {
            raw_icmp
        };
        let _ = udp_tx_chan.try_send(egress);
    }

    fn record_rejected(&self, src_sa: SocketAddr, dst_sa: SocketAddr) {
        let now_ms = monotonic_ms();
        let expires_ms = now_ms.saturating_add(UDP_REJECTED_TTL_MS);
        let mut rej = self.rejected.lock();
        if rej.len() >= MAX_REJECTED_UDP_SLOTS {
            rej.retain(|_, &mut exp| now_ms < exp);
            if rej.len() >= MAX_REJECTED_UDP_SLOTS
                && let Some(oldest_key) = rej.iter().min_by_key(|(_, exp)| **exp).map(|(k, _)| *k)
            {
                rej.remove(&oldest_key);
            }
        }
        rej.insert((src_sa, dst_sa), expires_ms);
    }

    fn is_rejected(&self, src_sa: SocketAddr, dst_sa: SocketAddr, now_ms: u64) -> bool {
        let mut rej = self.rejected.lock();
        if let Some(&exp) = rej.get(&(src_sa, dst_sa)) {
            if now_ms < exp {
                return true;
            }
            rej.remove(&(src_sa, dst_sa));
        }
        false
    }

    fn remove_flow_if_id(&self, src_sa: SocketAddr, flow_id: u64) {
        let mut flows = self.flows.lock();
        if flows.get(&src_sa).is_some_and(|f| f.flow_id == flow_id) {
            flows.remove(&src_sa);
        }
    }

    fn evict_expired(&self) {
        let now_ms = monotonic_ms();
        {
            let mut flows = self.flows.lock();
            evict_expired_udp_flows_locked(&mut flows, now_ms);
        }
        {
            let mut rej = self.rejected.lock();
            rej.retain(|_, &mut exp| now_ms < exp);
        }
    }

    fn shed_flows(&self, idle_ms: u64, orphans: bool) -> usize {
        let now_ms = monotonic_ms();
        let enforce_idle = idle_ms > 0 && idle_ms < u64::MAX;
        if !enforce_idle && !orphans {
            let mut flows = self.flows.lock();
            flows.retain(|_, flow| {
                if flow.reader_task.is_finished() {
                    flow.reader_task.abort();
                    false
                } else {
                    true
                }
            });
            return 0;
        }

        let mut closed = 0usize;
        {
            let mut flows = self.flows.lock();
            flows.retain(|_, flow| {
                if flow.reader_task.is_finished() {
                    flow.reader_task.abort();
                    return false;
                }
                let idle = now_ms.saturating_sub(flow.last_active_ms.load(Ordering::Relaxed));
                let close_by_idle = enforce_idle && idle >= idle_ms;
                let close_orphan =
                    orphans && !flow.has_ever_received.load(Ordering::Relaxed) && idle >= 1_000;
                if close_by_idle || close_orphan {
                    flow.reader_task.abort();
                    closed += 1;
                    false
                } else {
                    true
                }
            });
        }
        if orphans {
            let mut rej = self.rejected.lock();
            rej.retain(|_, &mut exp| now_ms < exp);
        }
        self.force_housekeeping.store(true, Ordering::Release);
        self.wakeup.notify_one();
        closed
    }

    fn active_count(&self) -> usize {
        let mut flows = self.flows.lock();
        flows.retain(|_, flow| {
            if flow.reader_task.is_finished() {
                flow.reader_task.abort();
                false
            } else {
                true
            }
        });
        flows.len()
    }

    fn abort_all(&self) {
        let mut flows = self.flows.lock();
        for (_, flow) in flows.drain() {
            flow.reader_task.abort();
        }
        self.rejected.lock().clear();
    }
}

pub(crate) struct UtunServerInner {
    pub shutdown_tx: watch::Sender<bool>,
    pub shed_udp: crate::ShedUdpFn,
    pub count_udp: crate::CountUdpFn,
    pub loop_task: JoinHandle<()>,
}

enum TunBackend {
    Fd(AsyncFd<OwnedFd>),
    Packets(Arc<PacketEndpoint>),
}

pub(crate) async fn start_utun_inbound(
    cfg: &InboundConfig,
    tun_fd: Option<i32>,
    dispatcher: Arc<dyn TrafficDispatcher>,
    dns_resolver: Option<Arc<RouterDnsResolver>>,
) -> Result<UtunServerInner> {
    let raw_fd = resolve_tun_fd(cfg, tun_fd)?;
    let dup_fd = duplicate_tun_fd(raw_fd)?;
    let async_fd = unsafe { AsyncFd::register(dup_fd) }.map_err(|e| ScError::Io(e.into()))?;
    spawn_utun_server(cfg, TunBackend::Fd(async_fd), dispatcher, dns_resolver)
}

pub(crate) async fn start_utun_inbound_with_packets(
    cfg: &InboundConfig,
    endpoint: Arc<PacketEndpoint>,
    dispatcher: Arc<dyn TrafficDispatcher>,
    dns_resolver: Option<Arc<RouterDnsResolver>>,
) -> Result<UtunServerInner> {
    spawn_utun_server(cfg, TunBackend::Packets(endpoint), dispatcher, dns_resolver)
}

fn spawn_utun_server(
    cfg: &InboundConfig,
    backend: TunBackend,
    dispatcher: Arc<dyn TrafficDispatcher>,
    dns_resolver: Option<Arc<RouterDnsResolver>>,
) -> Result<UtunServerInner> {
    let mtu = cfg
        .settings
        .get("mtu")
        .and_then(|v| v.as_u64())
        .map(|v| (v as usize).clamp(1280, 9000))
        .unwrap_or(DEFAULT_TUN_MTU);

    let darwin_framing = matches!(backend, TunBackend::Fd(_)) && cfg!(target_vendor = "apple");
    let inbound_tag = cfg.tag.clone();
    let sniffing = cfg.sniffing.clone();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let seed: u16 = rand::thread_rng().r#gen();
    NEXT_IPV4_ID.store(seed.max(1), Ordering::Relaxed);

    let tcp_wakeup = Arc::new(Notify::new());
    let udp_state = Arc::new(UtunUdpState::new(Arc::clone(&tcp_wakeup), darwin_framing));
    let udp_for_shed = Arc::clone(&udp_state);
    let udp_for_count = Arc::clone(&udp_state);

    let shed_udp: crate::ShedUdpFn =
        Arc::new(move |idle_ms, orphans| udp_for_shed.shed_flows(idle_ms, orphans));
    let count_udp: crate::CountUdpFn = Arc::new(move || udp_for_count.active_count());

    let loop_task = tokio::spawn(run_utun_event_loop(
        backend,
        mtu,
        darwin_framing,
        inbound_tag,
        sniffing,
        dispatcher,
        dns_resolver,
        udp_state,
        tcp_wakeup,
        shutdown_rx,
    ));

    Ok(UtunServerInner {
        shutdown_tx,
        shed_udp,
        count_udp,
        loop_task,
    })
}

#[inline]
fn smol_now(epoch: Instant) -> SmolInstant {
    let micros = epoch.elapsed().as_micros().min(i64::MAX as u128) as i64;
    SmolInstant::from_micros(micros)
}

#[inline]
fn is_fatal_tun_io_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EBADF | libc::ENXIO | libc::ENODEV)
    )
}

#[allow(clippy::too_many_arguments)]
async fn run_utun_event_loop(
    backend: TunBackend,
    mtu: usize,
    darwin_framing: bool,
    inbound_tag: Option<String>,
    sniffing: Option<SniffingConfig>,
    dispatcher: Arc<dyn TrafficDispatcher>,
    dns_resolver: Option<Arc<RouterDnsResolver>>,
    udp_state: Arc<UtunUdpState>,
    tcp_wakeup: Arc<Notify>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let epoch = Instant::now();
    let mut device = VirtualTunDevice::new_with_framing(mtu, darwin_framing);
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = rand::thread_rng().r#gen();
    let mut iface = Interface::new(iface_cfg, &mut device, smol_now(epoch));
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::UNSPECIFIED), 0));
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(Ipv6Address::UNSPECIFIED), 0));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::UNSPECIFIED);
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::UNSPECIFIED);

    let mut sockets = SocketSet::new(Vec::with_capacity(MAX_TCP_SESSIONS));
    let mut tcp_sessions: Vec<TcpSessionEntry> = Vec::with_capacity(MAX_TCP_SESSIONS);
    let tcp_mem_sem = Arc::new(Semaphore::new(TCP_BRIDGE_BUDGET_KB));
    let dns_intercept_sem = Arc::new(Semaphore::new(MAX_DNS_INTERCEPT_CONCURRENCY));

    // Channel carrying outgoing datagrams (`[family_4B || ip_pkt]` on Darwin `utun`, raw L3 IP on `PacketEndpoint`).
    let (udp_tx_chan, mut udp_rx_chan) = mpsc::channel::<Vec<u8>>(UDP_TX_CHAN_CAPACITY);

    let mut tun_out_queue: VecDeque<Vec<u8>> = VecDeque::with_capacity(64);
    let mut tun_out_bytes: usize = 0;
    let mut read_buf = match &backend {
        TunBackend::Fd(_) => vec![0u8; (mtu + 512).clamp(4096, 65540)],
        TunBackend::Packets(_) => Vec::new(),
    };
    let mut last_housekeeping = Instant::now();

    let want_sniff = sniffing
        .as_ref()
        .map_or_else(|| dispatcher.sniff_enabled(), |s| s.enabled);

    loop {
        match &backend {
            TunBackend::Fd(async_fd) => {
                // 1. Move pre-framed outgoing frames from `smoltcp` device into `tun_out_queue` (zero alloc/copy).
                while let Some(framed) = device.pop_tx() {
                    push_tun_out_bounded(&mut tun_out_queue, &mut tun_out_bytes, framed);
                }
                // 2. Drain any ready UDP/ICMP response frames without awaiting.
                while let Ok(udp_framed) = udp_rx_chan.try_recv() {
                    push_tun_out_bounded(&mut tun_out_queue, &mut tun_out_bytes, udp_framed);
                }
                // 3. Flush `tun_out_queue` non-blockingly to `utun` fd.
                if !flush_tun_out_nonblocking(async_fd, &mut tun_out_queue, &mut tun_out_bytes) {
                    break;
                }
            }
            TunBackend::Packets(ep) => {
                while let Some(raw_pkt) = device.pop_tx() {
                    ep.stack_send(raw_pkt);
                }
                while let Ok(udp_pkt) = udp_rx_chan.try_recv() {
                    ep.stack_send(udp_pkt);
                }
                if ep.is_closed() {
                    break;
                }
                let mut drained = 0usize;
                while drained < MAX_READ_BATCH_PACKETS {
                    let Some(pkt) = ep.stack_try_recv() else {
                        break;
                    };
                    drained += 1;
                    if let Some(ip_pkt) = decode_raw_ip_frame(&pkt) {
                        handle_incoming_ip_packet(
                            ip_pkt,
                            epoch,
                            &mut iface,
                            &mut device,
                            &mut sockets,
                            &mut tcp_sessions,
                            &udp_state,
                            &inbound_tag,
                            want_sniff,
                            &dispatcher,
                            &dns_resolver,
                            &dns_intercept_sem,
                            &udp_tx_chan,
                        );
                        if device.rx_queue.len() >= 64 {
                            let _ = iface.poll(smol_now(epoch), &mut device, &mut sockets);
                            while let Some(raw_pkt) = device.pop_tx() {
                                ep.stack_send(raw_pkt);
                            }
                        }
                    }
                }
                if drained > 0 {
                    let _ = iface.poll(smol_now(epoch), &mut device, &mut sockets);
                    let dirty = pump_tcp_sessions(
                        &mut tcp_sessions,
                        &mut sockets,
                        &tcp_mem_sem,
                        &inbound_tag,
                        want_sniff,
                        &dispatcher,
                        &tcp_wakeup,
                    );
                    if dirty {
                        let _ = iface.poll(smol_now(epoch), &mut device, &mut sockets);
                    }
                    while let Some(raw_pkt) = device.pop_tx() {
                        ep.stack_send(raw_pkt);
                    }
                    while let Ok(udp_pkt) = udp_rx_chan.try_recv() {
                        ep.stack_send(udp_pkt);
                    }
                    if drained == MAX_READ_BATCH_PACKETS {
                        if *shutdown_rx.borrow() || ep.is_closed() {
                            break;
                        }
                        tokio::task::yield_now().await;
                        continue;
                    }
                }
            }
        }

        // 4. Periodic or forced housekeeping for expired UDP NAT flows & stale TCP sockets.
        let forced_hk = udp_state.force_housekeeping.swap(false, Ordering::AcqRel);
        if forced_hk || last_housekeeping.elapsed() >= Duration::from_secs(5) {
            last_housekeeping = Instant::now();
            udp_state.evict_expired();
            reap_stale_tcp_sessions(&mut tcp_sessions, &mut sockets);
        }

        // 5. Compute next smoltcp timer delay.
        let now_smol = smol_now(epoch);
        let poll_delay = match iface.poll_delay(now_smol, &sockets) {
            Some(SmolDuration::ZERO) => Some(Duration::ZERO),
            Some(d) => Some(Duration::from_micros(d.total_micros())),
            None => None,
        };

        // 6. Event multiplex wait.
        if let Some(Duration::ZERO) = poll_delay {
            // Immediate re-poll requested by smoltcp.
        } else {
            match &backend {
                TunBackend::Fd(async_fd) => {
                    let has_pending_writes = !tun_out_queue.is_empty();
                    let mut fatal_fd_err = false;

                    tokio::select! {
                        biased;

                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        wr_res = async_fd.writable(), if has_pending_writes => {
                            match wr_res {
                                Ok(mut guard) => {
                                    guard.clear_ready();
                                    if !flush_tun_out_nonblocking(async_fd, &mut tun_out_queue, &mut tun_out_bytes) {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        Some(udp_framed) = udp_rx_chan.recv() => {
                            push_tun_out_bounded(&mut tun_out_queue, &mut tun_out_bytes, udp_framed);
                        }
                        read_guard = async_fd.readable() => {
                            match read_guard {
                                Ok(mut guard) => {
                                    let mut batch_pkts = 0usize;
                                    loop {
                                        if batch_pkts >= MAX_READ_BATCH_PACKETS {
                                            break;
                                        }
                                        match guard.try_io(|inner| read_once_fd(inner.get_ref().as_raw_fd(), &mut read_buf)) {
                                            Ok(Ok(n)) if n >= 20 => {
                                                batch_pkts += 1;
                                                if let Some(ip_pkt) = decode_tun_inbound_frame(&read_buf[..n]) {
                                                    handle_incoming_ip_packet(
                                                        ip_pkt,
                                                        epoch,
                                                        &mut iface,
                                                        &mut device,
                                                        &mut sockets,
                                                        &mut tcp_sessions,
                                                        &udp_state,
                                                        &inbound_tag,
                                                        want_sniff,
                                                        &dispatcher,
                                                        &dns_resolver,
                                                        &dns_intercept_sem,
                                                        &udp_tx_chan,
                                                    );
                                                    if device.rx_queue.len() >= 64 {
                                                        let _ = iface.poll(smol_now(epoch), &mut device, &mut sockets);
                                                    }
                                                }
                                            }
                                            Ok(Ok(_)) => continue,
                                            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                                            Ok(Err(e)) if is_fatal_tun_io_error(&e) => {
                                                fatal_fd_err = true;
                                                break;
                                            }
                                            Ok(Err(_)) => break,
                                            Err(_would_block) => break,
                                        }
                                    }
                                }
                                Err(_) => {
                                    fatal_fd_err = true;
                                }
                            }
                        }
                        _ = tcp_wakeup.notified() => {}
                        _ = async {
                            match poll_delay {
                                Some(d) => tokio::time::sleep(d).await,
                                None => tokio::time::sleep(Duration::from_secs(5)).await,
                            }
                        } => {}
                    }

                    if fatal_fd_err {
                        break;
                    }
                }
                TunBackend::Packets(ep) => {
                    let notified = ep.stack_notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();

                    if ep.is_closed() {
                        break;
                    }
                    if let Some(pkt) = ep.stack_try_recv() {
                        if let Some(ip_pkt) = decode_raw_ip_frame(&pkt) {
                            handle_incoming_ip_packet(
                                ip_pkt,
                                epoch,
                                &mut iface,
                                &mut device,
                                &mut sockets,
                                &mut tcp_sessions,
                                &udp_state,
                                &inbound_tag,
                                want_sniff,
                                &dispatcher,
                                &dns_resolver,
                                &dns_intercept_sem,
                                &udp_tx_chan,
                            );
                        }
                    } else {
                        tokio::select! {
                            biased;

                            changed = shutdown_rx.changed() => {
                                if changed.is_err() || *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            Some(udp_pkt) = udp_rx_chan.recv() => {
                                ep.stack_send(udp_pkt);
                            }
                            () = &mut notified => {
                                if ep.is_closed() {
                                    break;
                                }
                            }
                            _ = tcp_wakeup.notified() => {}
                            _ = async {
                                match poll_delay {
                                    Some(d) => tokio::time::sleep(d).await,
                                    None => tokio::time::sleep(Duration::from_secs(5)).await,
                                }
                            } => {}
                        }
                    }
                }
            }
        }

        // 7. Poll smoltcp ingress + egress, pump TCP bridges, and poll egress again if sockets changed.
        let _ = iface.poll(smol_now(epoch), &mut device, &mut sockets);

        let state_dirty = pump_tcp_sessions(
            &mut tcp_sessions,
            &mut sockets,
            &tcp_mem_sem,
            &inbound_tag,
            want_sniff,
            &dispatcher,
            &tcp_wakeup,
        );

        if state_dirty {
            let _ = iface.poll(smol_now(epoch), &mut device, &mut sockets);
        }
    }

    // Clean teardown: abort all TCP & UDP tasks; close duplicated fd or mark PacketEndpoint closed!
    for entry in tcp_sessions {
        if let TcpSessionStage::Active { task_handle, .. } = entry.stage {
            task_handle.abort();
        }
    }
    udp_state.abort_all();
    match backend {
        TunBackend::Fd(async_fd) => drop(async_fd),
        TunBackend::Packets(ep) => ep.close(),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_incoming_ip_packet(
    ip_pkt: &[u8],
    epoch: Instant,
    iface: &mut Interface,
    device: &mut VirtualTunDevice,
    sockets: &mut SocketSet<'static>,
    tcp_sessions: &mut Vec<TcpSessionEntry>,
    udp_state: &Arc<UtunUdpState>,
    inbound_tag: &Option<String>,
    want_sniff: bool,
    dispatcher: &Arc<dyn TrafficDispatcher>,
    dns_resolver: &Option<Arc<RouterDnsResolver>>,
    dns_intercept_sem: &Arc<Semaphore>,
    udp_tx_chan: &mpsc::Sender<Vec<u8>>,
) {
    // 1. Intercept IPv4 / IPv6 UDP packets directly before smoltcp!
    if let Some((src_sa, dst_sa, udp_payload)) = parse_udp_ip_packet(ip_pkt) {
        handle_incoming_udp(
            ip_pkt,
            src_sa,
            dst_sa,
            udp_payload,
            udp_state,
            inbound_tag,
            want_sniff,
            dispatcher,
            dns_resolver,
            dns_intercept_sem,
            udp_tx_chan,
        );
        return;
    }

    // 2. Handle incoming TCP SYN without ever dropping parallel SYNs with `TCP RST`:
    //    Ensure an unpaired `State::Listen` socket exists for `dst_sa` and immediately poll
    //    `iface.poll(...)` so that socket transitions to `SynReceived` before the next packet!
    if let Some((src_sa, dst_sa)) = inspect_tcp_syn_endpoints(ip_pkt) {
        if !device.rx_queue.is_empty() {
            let _ = iface.poll(smol_now(epoch), device, sockets);
        }
        let already_paired = prepare_for_incoming_syn(src_sa, dst_sa, sockets, tcp_sessions);
        if !already_paired {
            ensure_tcp_listener(dst_sa, sockets, tcp_sessions);
        }
        if device.push_rx_bounded(ip_pkt) {
            let _ = iface.poll(smol_now(epoch), device, sockets);
        }
        return;
    }

    // 3. Queue non-SYN TCP / ICMP packet into smoltcp device batch with strict queue & byte bounds.
    let _ = device.push_rx_bounded(ip_pkt);
}

/// Check if an active or half-open socket already owns `(src_sa, dst_sa)` (retransmitted `SYN`),
/// or evict a stale `TimeWait`/`Closing`/`Closed` socket on port reuse so the new `SYN` succeeds.
fn prepare_for_incoming_syn(
    src_sa: SocketAddr,
    dst_sa: SocketAddr,
    sockets: &mut SocketSet<'static>,
    tcp_sessions: &mut Vec<TcpSessionEntry>,
) -> bool {
    let mut idx = 0;
    while idx < tcp_sessions.len() {
        let handle = tcp_sessions[idx].handle;
        let (same_tuple, state) = {
            let sock = sockets.get::<tcp::Socket>(handle);
            let matched = sock
                .local_endpoint()
                .is_some_and(|ep| ip_endpoint_to_socket_addr(ep) == dst_sa)
                && sock
                    .remote_endpoint()
                    .is_some_and(|ep| ip_endpoint_to_socket_addr(ep) == src_sa);
            (matched, sock.state())
        };

        if same_tuple {
            match state {
                tcp::State::Closed | tcp::State::TimeWait | tcp::State::Closing => {
                    let victim = tcp_sessions.swap_remove(idx);
                    let sock = sockets.get_mut::<tcp::Socket>(victim.handle);
                    sock.abort();
                    sockets.remove(victim.handle);
                    if let TcpSessionStage::Active { task_handle, .. } = victim.stage {
                        task_handle.abort();
                    }
                    continue;
                }
                _ => return true,
            }
        }
        idx += 1;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn handle_incoming_udp(
    raw_ip_pkt: &[u8],
    src_sa: SocketAddr,
    dst_sa: SocketAddr,
    payload: &[u8],
    udp_state: &Arc<UtunUdpState>,
    inbound_tag: &Option<String>,
    want_sniff: bool,
    dispatcher: &Arc<dyn TrafficDispatcher>,
    dns_resolver: &Option<Arc<RouterDnsResolver>>,
    dns_intercept_sem: &Arc<Semaphore>,
    udp_tx_chan: &mpsc::Sender<Vec<u8>>,
) {
    // 1. Intercept UDP:53 into local `dns_resolver` ONLY when `should_intercept_dns_udp` is true
    //    (explicit `dns.servers` configured OR `qname` matches `dns.hosts` / SafeSearch).
    //    Otherwise route UDP:53 through `dispatcher.dispatch_datagram` to prevent DNS leaks!
    if dst_sa.port() == 53
        && let Some(resolver) = dns_resolver
    {
        let qname = extract_dns_query_domain(payload);
        if dispatcher.should_intercept_dns_udp(qname.as_deref()) {
            let Ok(dns_permit) = Arc::clone(dns_intercept_sem).try_acquire_owned() else {
                // Drop excess DNS storm packets when 32 concurrent DNS exchanges are already in-flight.
                return;
            };
            let resolver_clone = Arc::clone(resolver);
            let disp_clone = Arc::clone(dispatcher);
            let udp_state_dns = Arc::clone(udp_state);
            let tag_clone = inbound_tag.clone();
            let tx_clone = udp_tx_chan.clone();
            let query_vec = payload.to_vec();
            let orig_ip_vec = raw_ip_pkt.to_vec();

            tokio::spawn(async move {
                let _permit = dns_permit;
                if let Ok(dns_resp) = resolver_clone
                    .exchange_raw_dns_query_with_fallback(&query_vec, Some(dst_sa))
                    .await
                {
                    if let Some(framed) = udp_state_dns.build_udp_egress(dst_sa, src_sa, &dns_resp)
                    {
                        let _ = tx_clone.send(framed).await;
                    }
                    return;
                }
                let ctx = RouteContext {
                    inbound_tag: tag_clone,
                    network: "udp",
                    target: TargetAddr::Ip(dst_sa),
                    sniffed_domain: None,
                    sniffed_protocol: None,
                    source_addr: Some(src_sa),
                };
                match disp_clone.dispatch_datagram(ctx).await {
                    Ok((dgram, dst_target)) => {
                        if dgram.send_to(&query_vec, &dst_target).await.is_ok() {
                            let mut rbuf = vec![0u8; 4096];
                            match tokio::time::timeout(
                                Duration::from_secs(5),
                                dgram.recv_from(&mut rbuf),
                            )
                            .await
                            {
                                Ok(Ok((n, _))) => {
                                    if let Some(framed) =
                                        udp_state_dns.build_udp_egress(dst_sa, src_sa, &rbuf[..n])
                                    {
                                        let _ = tx_clone.send(framed).await;
                                    }
                                }
                                Ok(Err(ScError::Blocked)) => {
                                    udp_state_dns.emit_icmp_reject(&orig_ip_vec, &tx_clone);
                                }
                                _ => {}
                            }
                        }
                    }
                    Err(ScError::Blocked) => {
                        udp_state_dns.emit_icmp_reject(&orig_ip_vec, &tx_clone);
                    }
                    Err(_) => {}
                }
            });
            return;
        }
    }

    let now_ms = monotonic_ms();

    // 2. Drop storms of QUIC Initial retries to blocked/rejected `(src_sa, dst_sa)` pairs in O(1) with 0B buffers.
    if udp_state.is_rejected(src_sa, dst_sa, now_ms) {
        return;
    }

    let pkt_bytes = Bytes::copy_from_slice(payload);
    let pkt_target = TargetAddr::Ip(dst_sa);

    // 3. Fast zero-spawn Full-Cone lookup by `src_sa`: enqueue directly into flow's FIFO channel!
    let mut flows = udp_state.flows.lock();
    if let Some(existing) = flows.get(&src_sa) {
        if !existing.reader_task.is_finished() {
            existing.last_active_ms.store(now_ms, Ordering::Relaxed);
            match existing
                .uplink_tx
                .try_send((pkt_bytes.clone(), pkt_target.clone()))
            {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => return,
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
        if let Some(dead) = flows.remove(&src_sa) {
            dead.reader_task.abort();
        }
        drop(flows);
        if udp_state.is_rejected(src_sa, dst_sa, now_ms) {
            return;
        }
        flows = udp_state.flows.lock();
    }

    // 4. Enforce max 64 UDP flows: evict expired first, then longest-idle (`AtomicU64` timestamp).
    if flows.len() >= MAX_UDP_FLOWS {
        evict_expired_udp_flows_locked(&mut flows, now_ms);
        if flows.len() >= MAX_UDP_FLOWS
            && let Some(oldest_key) = flows
                .iter()
                .min_by_key(|(_, f)| f.last_active_ms.load(Ordering::Relaxed))
                .map(|(k, _)| *k)
            && let Some(victim) = flows.remove(&oldest_key)
        {
            victim.reader_task.abort();
        }
    }

    let flow_id = NEXT_UDP_FLOW_ID.fetch_add(1, Ordering::Relaxed);
    let (uplink_tx, uplink_rx) = mpsc::channel::<(Bytes, TargetAddr)>(UDP_UPLINK_CHAN_BOUND);
    let _ = uplink_tx.try_send((pkt_bytes, pkt_target));

    let last_active_ms = Arc::new(AtomicU64::new(now_ms));
    let has_ever_received = Arc::new(AtomicBool::new(false));

    let actor_task = spawn_udp_flow_task(
        flow_id,
        raw_ip_pkt.to_vec(),
        src_sa,
        dst_sa,
        inbound_tag.clone(),
        want_sniff,
        Arc::clone(dispatcher),
        Arc::clone(udp_state),
        Arc::clone(&last_active_ms),
        Arc::clone(&has_ever_received),
        uplink_rx,
        udp_tx_chan.clone(),
    );

    flows.insert(
        src_sa,
        UdpFlowEntry {
            flow_id,
            uplink_tx,
            last_active_ms,
            has_ever_received,
            is_dns_port: dst_sa.port() == 53,
            reader_task: actor_task,
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn spawn_udp_flow_task(
    flow_id: u64,
    first_raw_ip_pkt: Vec<u8>,
    src_sa: SocketAddr,
    first_dst_sa: SocketAddr,
    inbound_tag: Option<String>,
    want_sniff: bool,
    dispatcher: Arc<dyn TrafficDispatcher>,
    udp_state: Arc<UtunUdpState>,
    last_active_ms: Arc<AtomicU64>,
    has_ever_received: Arc<AtomicBool>,
    mut uplink_rx: mpsc::Receiver<(Bytes, TargetAddr)>,
    udp_tx_chan: mpsc::Sender<Vec<u8>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Some((first_pkt, first_target)) = uplink_rx.recv().await else {
            udp_state.remove_flow_if_id(src_sa, flow_id);
            return;
        };

        let first_dst_ip_target = TargetAddr::Ip(first_dst_sa);
        let mut pending_pkts: Vec<(Bytes, TargetAddr)> = Vec::with_capacity(4);

        // Multi-datagram post-quantum QUIC Initial (`X25519MLKEM768`) assembly (up to 4 pkts / 60ms):
        let (sniffed_protocol, sniffed_domain) = if want_sniff {
            let mut assembler = QuicInitialAssembler::new();
            let mut status = assembler.feed(&first_pkt);
            pending_pkts.push((first_pkt, first_target));

            if matches!(status, QuicSniffStatus::Incomplete) {
                let deadline = tokio::time::Instant::now() + QUIC_SNIFF_WINDOW;
                while matches!(status, QuicSniffStatus::Incomplete)
                    && pending_pkts.len() < sniffer::MAX_QUIC_INITIAL_DATAGRAMS
                {
                    match tokio::time::timeout_at(deadline, uplink_rx.recv()).await {
                        Ok(Some((pkt, target))) => {
                            if target == first_dst_ip_target {
                                status = assembler.feed(&pkt);
                            }
                            pending_pkts.push((pkt, target));
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
            }

            let extracted = match status {
                QuicSniffStatus::Matched(res) => {
                    let (p, d) = res.into_pair();
                    (Some(p), Some(d))
                }
                QuicSniffStatus::Incomplete | QuicSniffStatus::NotQuic => (None, None),
            };
            drop(assembler);
            extracted
        } else {
            pending_pkts.push((first_pkt, first_target));
            (None, None)
        };

        let ctx = RouteContext {
            inbound_tag,
            network: "udp",
            target: first_dst_ip_target.clone(),
            sniffed_domain,
            sniffed_protocol,
            source_addr: Some(src_sa),
        };

        let (dgram, effective_target) = match dispatcher.dispatch_datagram(ctx).await {
            Ok(pair) => pair,
            Err(err) => {
                if matches!(err, ScError::Blocked) {
                    udp_state.emit_icmp_reject(&first_raw_ip_pkt, &udp_tx_chan);
                }
                udp_state.record_rejected(src_sa, first_dst_sa);
                udp_state.remove_flow_if_id(src_sa, flow_id);
                return;
            }
        };

        let trigger_ip_slot = Mutex::new(Some(first_raw_ip_pkt));

        let uplink_loop = async {
            for (pkt, pkt_target) in pending_pkts.drain(..) {
                let send_dst = if pkt_target == first_dst_ip_target {
                    &effective_target
                } else {
                    &pkt_target
                };
                dgram.send_to(&pkt, send_dst).await?;
            }
            drop(pending_pkts);

            while let Some((pkt, pkt_target)) = uplink_rx.recv().await {
                let now_ms = monotonic_ms();
                if let TargetAddr::Ip(dst_ip_sa) = pkt_target
                    && udp_state.is_rejected(src_sa, dst_ip_sa, now_ms)
                {
                    continue;
                }
                let send_dst = if pkt_target == first_dst_ip_target {
                    &effective_target
                } else {
                    &pkt_target
                };
                dgram.send_to(&pkt, send_dst).await?;
            }
            Ok::<(), ScError>(())
        };

        let downlink_loop = async {
            let mut rbuf = vec![0u8; UDP_RECV_BUF_BYTES];
            loop {
                let (n, from_target) = dgram.recv_from(&mut rbuf).await?;
                if !has_ever_received.swap(true, Ordering::Relaxed) {
                    // Release the initial triggering L3 packet buffer once live UDP traffic flows.
                    let _ = trigger_ip_slot.lock().take();
                }
                last_active_ms.store(monotonic_ms(), Ordering::Relaxed);

                let reply_src_sa = resolve_full_cone_reply_src(
                    src_sa,
                    first_dst_sa,
                    &effective_target,
                    &from_target,
                );
                if let Some(framed) =
                    udp_state.build_udp_egress(reply_src_sa, src_sa, &rbuf[..n])
                    && udp_tx_chan.send(framed).await.is_err()
                {
                    return Ok::<(), ScError>(());
                }
            }
        };

        let blocked = tokio::select! {
            up_res = uplink_loop => matches!(up_res, Err(ScError::Blocked)),
            down_res = downlink_loop => matches!(down_res, Err(ScError::Blocked)),
        };

        if blocked {
            udp_state.record_rejected(src_sa, first_dst_sa);
            if let Some(orig_ip) = trigger_ip_slot.lock().take() {
                udp_state.emit_icmp_reject(&orig_ip, &udp_tx_chan);
            }
        }
        udp_state.remove_flow_if_id(src_sa, flow_id);
    })
}

/// Map `from_target` returned by `OutboundDatagram::recv_from` back to the source `SocketAddr`
/// placed in the return IPv4/IPv6 header for Full-Cone NAT.
fn resolve_full_cone_reply_src(
    client_src_sa: SocketAddr,
    first_dst_sa: SocketAddr,
    first_effective_target: &TargetAddr,
    from_target: &TargetAddr,
) -> SocketAddr {
    match from_target {
        TargetAddr::Ip(raw_from_sa) => {
            let normalized = match (client_src_sa.ip(), raw_from_sa.ip()) {
                (IpAddr::V4(_), IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
                    Some(v4) => SocketAddr::new(IpAddr::V4(v4), raw_from_sa.port()),
                    None => first_dst_sa,
                },
                (IpAddr::V6(_), IpAddr::V4(_)) => first_dst_sa,
                _ => *raw_from_sa,
            };
            // Reverse DNAT when `dns.hosts` rewrote `first_dst_sa -> eff_sa`; otherwise preserve real `from`!
            if let TargetAddr::Ip(eff_sa) = first_effective_target
                && *eff_sa != first_dst_sa
                && normalized == *eff_sa
            {
                first_dst_sa
            } else {
                normalized
            }
        }
        TargetAddr::Domain(_, _) => first_dst_sa,
    }
}

fn evict_expired_udp_flows_locked(flows: &mut HashMap<SocketAddr, UdpFlowEntry>, now_ms: u64) {
    flows.retain(|_, flow| {
        let timeout_ms = if flow.is_dns_port {
            UDP_DNS_IDLE_MS
        } else {
            UDP_GENERAL_IDLE_MS
        };
        let idle_ms = now_ms.saturating_sub(flow.last_active_ms.load(Ordering::Relaxed));
        if idle_ms >= timeout_ms || flow.reader_task.is_finished() {
            flow.reader_task.abort();
            false
        } else {
            true
        }
    });
}

// ============================================================================
// Tiered TCP Listeners, Stale Socket Reaping & Global Backpressure Bridge
// ============================================================================

fn ensure_tcp_listener(
    dst_sa: SocketAddr,
    sockets: &mut SocketSet<'static>,
    tcp_sessions: &mut Vec<TcpSessionEntry>,
) {
    // Reuse an existing unpaired socket already in `State::Listen` for `dst_sa`.
    for entry in tcp_sessions.iter() {
        if let TcpSessionStage::Listening { listen_dst } = entry.stage
            && listen_dst == dst_sa
        {
            let sock = sockets.get::<tcp::Socket>(entry.handle);
            if sock.state() == tcp::State::Listen {
                return;
            }
        }
    }

    // Reap closed, expired half-open (`>15s`), and stale half-closed (`>30s`) sockets first!
    reap_stale_tcp_sessions(tcp_sessions, sockets);

    // Enforce strict 96-session cap: evict Closing/TimeWait -> FinWait2/CloseWait/LastAck ->
    // Listen/SynReceived BEFORE ever touching live `Established` sessions!
    if tcp_sessions.len() >= MAX_TCP_SESSIONS {
        let victim_idx = tcp_sessions
            .iter()
            .enumerate()
            .min_by_key(|(_, entry)| {
                let sock = sockets.get::<tcp::Socket>(entry.handle);
                let rank = match sock.state() {
                    tcp::State::Closed | tcp::State::TimeWait | tcp::State::Closing => 0u8,
                    tcp::State::FinWait2
                    | tcp::State::LastAck
                    | tcp::State::CloseWait
                    | tcp::State::FinWait1 => 1u8,
                    tcp::State::Listen | tcp::State::SynReceived | tcp::State::SynSent => 2u8,
                    tcp::State::Established => 3u8,
                };
                (rank, entry.last_active)
            })
            .map(|(idx, _)| idx);

        if let Some(idx) = victim_idx {
            let victim = tcp_sessions.swap_remove(idx);
            let sock = sockets.get_mut::<tcp::Socket>(victim.handle);
            sock.abort();
            sockets.remove(victim.handle);
            if let TcpSessionStage::Active { task_handle, .. } = victim.stage {
                task_handle.abort();
            }
        }
    }

    // Tiered smoltcp buffers: first 8 concurrent slots get 64K RX / 128K TX; slots 9..96 get 16K RX / 32K TX.
    let fast_in_use = tcp_sessions.iter().filter(|e| e.fast_tier).count();
    let fast_tier = fast_in_use < FAST_TCP_TIER_SLOTS;
    let (rx_bytes, tx_bytes) = if fast_tier {
        (FAST_TCP_RX_BUF_BYTES, FAST_TCP_TX_BUF_BYTES)
    } else {
        (COMPACT_TCP_RX_BUF_BYTES, COMPACT_TCP_TX_BUF_BYTES)
    };

    let rx_buf = TcpSocketBuffer::new(vec![0u8; rx_bytes]);
    let tx_buf = TcpSocketBuffer::new(vec![0u8; tx_bytes]);
    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
    // `vendor/smoltcp` v0.14 enforces a 200ms minimum RTO (`RTTE_MIN_RTO = 200`) by default.
    sock.set_nagle_enabled(false);
    sock.set_ack_delay(None);
    sock.set_timeout(Some(SmolDuration::from_secs(120)));
    sock.set_keep_alive(Some(SmolDuration::from_secs(120)));

    let listen_addr = match dst_sa.ip() {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    };
    let ep = IpListenEndpoint {
        addr: Some(listen_addr),
        port: dst_sa.port(),
    };
    if sock.listen(ep).is_err() {
        return;
    }

    let handle = sockets.add(sock);
    let now = Instant::now();
    tcp_sessions.push(TcpSessionEntry {
        handle,
        stage: TcpSessionStage::Listening { listen_dst: dst_sa },
        fast_tier,
        last_active: now,
    });
}

fn reap_stale_tcp_sessions(
    tcp_sessions: &mut Vec<TcpSessionEntry>,
    sockets: &mut SocketSet<'static>,
) {
    let now = Instant::now();
    let mut i = 0;
    while i < tcp_sessions.len() {
        let should_reap = {
            let sock = sockets.get::<tcp::Socket>(tcp_sessions[i].handle);
            let idle = now.saturating_duration_since(tcp_sessions[i].last_active);
            match sock.state() {
                tcp::State::Closed => true,
                tcp::State::Listen | tcp::State::SynReceived | tcp::State::SynSent => {
                    idle > TCP_HANDSHAKE_TIMEOUT
                }
                tcp::State::FinWait2
                | tcp::State::CloseWait
                | tcp::State::LastAck
                | tcp::State::Closing
                | tcp::State::TimeWait => idle > TCP_HALF_CLOSED_TIMEOUT,
                _ => false,
            }
        };
        if should_reap {
            let entry = tcp_sessions.swap_remove(i);
            let sock = sockets.get_mut::<tcp::Socket>(entry.handle);
            sock.abort();
            sockets.remove(entry.handle);
            if let TcpSessionStage::Active { task_handle, .. } = entry.stage {
                task_handle.abort();
            }
        } else {
            i += 1;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn pump_tcp_sessions(
    tcp_sessions: &mut Vec<TcpSessionEntry>,
    sockets: &mut SocketSet<'static>,
    tcp_mem_sem: &Arc<Semaphore>,
    inbound_tag: &Option<String>,
    want_sniff: bool,
    dispatcher: &Arc<dyn TrafficDispatcher>,
    tcp_wakeup: &Arc<Notify>,
) -> bool {
    let mut state_dirty = false;
    let now = Instant::now();

    let mut idx = 0;
    while idx < tcp_sessions.len() {
        let handle = tcp_sessions[idx].handle;
        let sock = sockets.get_mut::<tcp::Socket>(handle);

        if sock.state() == tcp::State::Closed {
            let entry = tcp_sessions.swap_remove(idx);
            sockets.remove(entry.handle);
            if let TcpSessionStage::Active { task_handle, .. } = entry.stage {
                task_handle.abort();
            }
            continue;
        }

        // Upgrade newly established sockets from `Listening` -> `Active` Tokio bridge task.
        if let TcpSessionStage::Listening { listen_dst } = tcp_sessions[idx].stage
            && (sock.may_send() || sock.may_recv())
        {
            let dst_sa = sock
                .local_endpoint()
                .map(ip_endpoint_to_socket_addr)
                .unwrap_or(listen_dst);
            let src_sa = sock.remote_endpoint().map(ip_endpoint_to_socket_addr);

            let (inbound_tx, inbound_rx) = mpsc::channel::<TcpBridgeChunk>(TCP_CHANNEL_BOUND);
            let (outbound_tx, outbound_rx) = mpsc::channel::<OutboundTcpEvent>(TCP_CHANNEL_BOUND);
            let aborted = Arc::new(AtomicBool::new(false));

            let task_handle = spawn_tcp_bridge_task(
                src_sa,
                dst_sa,
                inbound_tag.clone(),
                want_sniff,
                Arc::clone(dispatcher),
                inbound_rx,
                outbound_tx,
                Arc::clone(&aborted),
                Arc::clone(tcp_mem_sem),
                Arc::clone(tcp_wakeup),
            );

            tcp_sessions[idx].stage = TcpSessionStage::Active {
                inbound_tx: Some(inbound_tx),
                outbound_rx,
                pending_tx: None,
                pending_eof: false,
                aborted,
                task_handle,
            };
            tcp_sessions[idx].last_active = now;
        }

        let TcpSessionEntry {
            stage, last_active, ..
        } = &mut tcp_sessions[idx];

        if let TcpSessionStage::Active {
            inbound_tx,
            outbound_rx,
            pending_tx,
            pending_eof,
            aborted,
            task_handle,
        } = stage
        {
            // Immediate non-blocking abort path: even when `!sock.can_send()` and `outbound_rx` is full,
            // drain all queued `TcpBridgeChunk`s so `OwnedSemaphorePermit`s from the 4 MiB budget are freed!
            if aborted.load(Ordering::Acquire) {
                *inbound_tx = None;
                *pending_tx = None;
                *pending_eof = false;
                while outbound_rx.try_recv().is_ok() {}
                task_handle.abort();
                if sock.state() != tcp::State::Closed {
                    sock.abort();
                    state_dirty = true;
                }
                idx += 1;
                continue;
            }
            // A) Uplink (`smoltcp` rx_buf -> Tokio task) directly via `sock.recv`, gated by channel & 4 MiB semaphore!
            if let Some(tx) = inbound_tx {
                while sock.can_recv() {
                    let Ok(chan_permit) = tx.try_reserve() else {
                        break;
                    };
                    let avail_kb = tcp_mem_sem.available_permits();
                    if avail_kb == 0 {
                        break;
                    }
                    let recv_res = sock.recv(|slice| {
                        if slice.is_empty() {
                            return (0, None);
                        }
                        let max_bytes = avail_kb.saturating_mul(1024).min(MAX_TCP_CHUNK_BYTES);
                        let take = slice.len().min(max_bytes);
                        if take == 0 {
                            return (0, None);
                        }
                        let needed_kb = chunk_permits_kb(take);
                        match Arc::clone(tcp_mem_sem).try_acquire_many_owned(needed_kb) {
                            Ok(mem_permit) => {
                                let bytes = Bytes::copy_from_slice(&slice[..take]);
                                (
                                    take,
                                    Some(TcpBridgeChunk {
                                        bytes,
                                        _permit: mem_permit,
                                    }),
                                )
                            }
                            Err(_) => (0, None),
                        }
                    });
                    match recv_res {
                        Ok(Some(chunk)) => {
                            chan_permit.send(chunk);
                            *last_active = now;
                            state_dirty = true;
                        }
                        _ => break,
                    }
                }
                if !sock.may_recv() && !sock.can_recv() {
                    *inbound_tx = None;
                }
            }

            // B) Downlink (Tokio task -> `smoltcp` tx_buf), honoring smoltcp send window backpressure!
            loop {
                if let Some((chunk, offset)) = pending_tx {
                    if !sock.may_send() {
                        *pending_tx = None;
                        break;
                    }
                    if !sock.can_send() {
                        break;
                    }
                    match sock.send_slice(&chunk.bytes[*offset..]) {
                        Ok(written) if written > 0 => {
                            *offset += written;
                            *last_active = now;
                            state_dirty = true;
                            if *offset >= chunk.bytes.len() {
                                // Dropping `chunk` immediately releases its `OwnedSemaphorePermit`!
                                *pending_tx = None;
                            } else {
                                break;
                            }
                        }
                        _ => break,
                    }
                }

                if *pending_eof {
                    sock.close();
                    *pending_eof = false;
                    state_dirty = true;
                    break;
                }

                match outbound_rx.try_recv() {
                    Ok(OutboundTcpEvent::Data(chunk)) => {
                        if !chunk.bytes.is_empty() {
                            *pending_tx = Some((chunk, 0));
                        }
                    }
                    Ok(OutboundTcpEvent::Eof) => {
                        *pending_eof = true;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        if sock.may_send() {
                            sock.close();
                            state_dirty = true;
                        }
                        break;
                    }
                }
            }
        }

        idx += 1;
    }

    state_dirty
}

async fn poll_read_ready<R: AsyncRead + Unpin>(rd: &mut R, dst: &mut [u8]) -> io::Result<usize> {
    if dst.is_empty() {
        return Ok(0);
    }
    std::future::poll_fn(|cx| {
        let mut rbuf = ReadBuf::new(dst);
        match Pin::new(&mut *rd).poll_read(cx, &mut rbuf) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(rbuf.filled().len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Ready(Ok(0)),
        }
    })
    .await
}

#[allow(clippy::too_many_arguments)]
fn spawn_tcp_bridge_task(
    src_sa: Option<SocketAddr>,
    dst_sa: SocketAddr,
    inbound_tag: Option<String>,
    want_sniff: bool,
    dispatcher: Arc<dyn TrafficDispatcher>,
    mut inbound_rx: mpsc::Receiver<TcpBridgeChunk>,
    outbound_tx: mpsc::Sender<OutboundTcpEvent>,
    aborted: Arc<AtomicBool>,
    mem_sem: Arc<Semaphore>,
    wakeup: Arc<Notify>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut initial_bytes = Vec::new();
        let mut client_eof = false;

        if want_sniff {
            let deadline = Instant::now() + TCP_SNIFF_WINDOW;
            loop {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() || initial_bytes.len() >= 16384 {
                    break;
                }
                match tokio::time::timeout(rem, inbound_rx.recv()).await {
                    Ok(Some(chunk)) => {
                        initial_bytes.extend_from_slice(&chunk.bytes);
                        drop(chunk);
                        wakeup.notify_one();
                        if !sniffer::tls_record_incomplete(&initial_bytes) {
                            break;
                        }
                    }
                    Ok(None) => {
                        client_eof = true;
                        break;
                    }
                    Err(_) => break,
                }
            }
        }

        let ctx = RouteContext {
            inbound_tag,
            network: "tcp",
            target: TargetAddr::Ip(dst_sa),
            sniffed_domain: None,
            sniffed_protocol: None,
            source_addr: src_sa,
        };

        let out_stream = match dispatcher.dispatch_stream(ctx, &initial_bytes).await {
            Ok((s, _)) => {
                drop(initial_bytes);
                s
            }
            Err(_) => {
                drop(initial_bytes);
                aborted.store(true, Ordering::Release);
                wakeup.notify_one();
                return;
            }
        };

        let cancel_ctrl = out_stream.cancellation_handle();
        let (mut rd, mut wr) = tokio::io::split(out_stream);

        let wakeup_ul = Arc::clone(&wakeup);
        let uplink = async move {
            if client_eof {
                let _ = wr.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            while let Some(chunk) = inbound_rx.recv().await {
                wr.write_all(&chunk.bytes).await?;
                drop(chunk);
                wakeup_ul.notify_one();
            }
            wr.flush().await?;
            let _ = wr.shutdown().await;
            Ok(())
        };

        let wakeup_dl = Arc::clone(&wakeup);
        let outbound_tx_dl = outbound_tx;
        let mem_sem_dl = Arc::clone(&mem_sem);
        let downlink = async move {
            let mut buf = vec![0u8; TCP_DOWNLINK_BUF_BYTES];
            let mut idle_probe = [0u8; 64];

            loop {
                let n = if buf.is_empty() {
                    let first_n = rd.read(&mut idle_probe).await?;
                    if first_n == 0 {
                        0
                    } else {
                        buf.resize(TCP_DOWNLINK_BUF_BYTES, 0);
                        buf[..first_n].copy_from_slice(&idle_probe[..first_n]);
                        let extra = poll_read_ready(&mut rd, &mut buf[first_n..]).await?;
                        first_n + extra
                    }
                } else {
                    match tokio::time::timeout(TCP_DOWNLINK_IDLE_RELEASE, rd.read(&mut buf)).await {
                        Ok(res) => res?,
                        Err(_) => {
                            // Release 16 KiB heap buffer after >2s read idle!
                            buf = Vec::new();
                            continue;
                        }
                    }
                };

                if n == 0 {
                    let _ = outbound_tx_dl.send(OutboundTcpEvent::Eof).await;
                    wakeup_dl.notify_one();
                    return Ok::<(), io::Error>(());
                }

                let needed_kb = chunk_permits_kb(n);
                let Ok(mem_permit) = Arc::clone(&mem_sem_dl).acquire_many_owned(needed_kb).await
                else {
                    return Ok(());
                };
                let chunk = TcpBridgeChunk {
                    bytes: Bytes::copy_from_slice(&buf[..n]),
                    _permit: mem_permit,
                };
                if outbound_tx_dl
                    .send(OutboundTcpEvent::Data(chunk))
                    .await
                    .is_err()
                {
                    return Ok(());
                }
                wakeup_dl.notify_one();
            }
        };

        let cancelled_fut = async {
            match &cancel_ctrl {
                Some(fc) => fc.wait_cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::pin!(uplink);
        tokio::pin!(downlink);
        tokio::pin!(cancelled_fut);

        let errored = tokio::select! {
            biased;
            () = &mut cancelled_fut => true,
            up_res = &mut uplink => match up_res {
                Ok(()) => tokio::select! {
                    biased;
                    () = &mut cancelled_fut => true,
                    dl_res = &mut downlink => dl_res.is_err(),
                },
                Err(_) => true,
            },
            down_res = &mut downlink => match down_res {
                Ok(()) => tokio::select! {
                    biased;
                    () = &mut cancelled_fut => true,
                    ul_res = &mut uplink => ul_res.is_err(),
                },
                Err(_) => true,
            },
        };

        if errored {
            // Never await `outbound_tx.send(...)` here: if `!sock.can_send()` filled `outbound_tx`,
            // awaiting on the channel would deadlock the task for 120s. `aborted` + `wakeup`
            // triggers immediate `outbound_rx` drain & `sock.abort()` on the next loop tick!
            aborted.store(true, Ordering::Release);
            wakeup.notify_one();
        }
    })
}

fn ip_endpoint_to_socket_addr(ep: IpEndpoint) -> SocketAddr {
    let ip = match ep.addr {
        IpAddress::Ipv4(v4) => {
            let b = v4.octets();
            IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
        }
        IpAddress::Ipv6(v6) => {
            let b = v6.octets();
            IpAddr::V6(Ipv6Addr::from(b))
        }
    };
    SocketAddr::new(ip, ep.port)
}

// ============================================================================
// Minimal Panic-Free RFC 1035 Query Domain Extractor (DNS Leak Guard)
// ============================================================================

pub(crate) fn extract_dns_query_domain(msg: &[u8]) -> Option<String> {
    if msg.len() < 12 {
        return None;
    }
    // Must be standard query (QR == 0) with QDCOUNT >= 1
    if (msg[2] & 0x80) != 0 || u16::from_be_bytes([msg[4], msg[5]]) == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut out = String::with_capacity(32);
    let mut jumps = 0usize;

    loop {
        if pos >= msg.len() || jumps > 16 {
            return None;
        }
        let len = msg[pos];
        if len == 0 {
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= msg.len() {
                return None;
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
        let next = pos.checked_add(1)?.checked_add(l)?;
        if next > msg.len() || out.len() + l + 1 > 255 {
            return None;
        }
        let label = std::str::from_utf8(&msg[pos + 1..next]).ok()?;
        if !out.is_empty() {
            out.push('.');
        }
        for ch in label.chars() {
            out.push(ch.to_ascii_lowercase());
        }
        pos = next;
    }

    if out.is_empty() { None } else { Some(out) }
}

// ============================================================================
// Darwin utun I/O & Raw IPv4/IPv6 Packet / 64-bit Checksum Helpers
// ============================================================================

fn read_once_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

fn write_once_fd(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    let rc = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

fn push_tun_out_bounded(
    tun_out_queue: &mut VecDeque<Vec<u8>>,
    tun_out_bytes: &mut usize,
    frame: Vec<u8>,
) {
    if tun_out_queue.len() >= MAX_TUN_OUT_QUEUE
        || tun_out_bytes.saturating_add(frame.len()) > MAX_TUN_OUT_BYTES
    {
        return;
    }
    *tun_out_bytes += frame.len();
    tun_out_queue.push_back(frame);
}

/// Returns `false` only on fatal unrecoverable descriptor error (`EBADF` / `ENXIO` / `ENODEV`).
fn flush_tun_out_nonblocking(
    async_fd: &AsyncFd<OwnedFd>,
    tun_out_queue: &mut VecDeque<Vec<u8>>,
    tun_out_bytes: &mut usize,
) -> bool {
    let raw_fd = async_fd.get_ref().as_raw_fd();
    while let Some(front) = tun_out_queue.front() {
        match write_once_fd(raw_fd, front) {
            Ok(_) => {
                if let Some(popped) = tun_out_queue.pop_front() {
                    *tun_out_bytes = tun_out_bytes.saturating_sub(popped.len());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            // Note: on Darwin AF_UNIX SOCK_DGRAM, ENOBUFS (55) is transient backpressure!
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => break,
            Err(e) if is_fatal_tun_io_error(&e) => return false,
            Err(_) => {
                // Drop malformed/oversized frame rather than wedging the queue forever.
                if let Some(popped) = tun_out_queue.pop_front() {
                    *tun_out_bytes = tun_out_bytes.saturating_sub(popped.len());
                }
            }
        }
    }
    true
}

/// Validate a raw Layer-3 IPv4 or IPv6 TUN packet (Linux / Android `IFF_NO_PI` / `VpnService`).
pub fn decode_raw_ip_frame(frame: &[u8]) -> Option<&[u8]> {
    let first = *frame.first()?;
    match first >> 4 {
        4 if frame.len() >= 20 => Some(frame),
        6 if frame.len() >= 40 => Some(frame),
        _ => None,
    }
}

#[inline]
fn decode_tun_inbound_frame(frame: &[u8]) -> Option<&[u8]> {
    #[cfg(target_vendor = "apple")]
    {
        strip_darwin_utun_header(frame)
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        decode_raw_ip_frame(frame)
    }
}

/// Strip 4-byte big-endian Darwin `utun` family header (`[0,0,0,2]` IPv4 or `[0,0,0,30]` IPv6).
pub fn strip_darwin_utun_header(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() <= 4 {
        return None;
    }
    let family = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
    let ip_pkt = &frame[4..];
    let version = ip_pkt[0] >> 4;
    match (family, version) {
        (2, 4) | (30, 6) => Some(ip_pkt),
        _ => None,
    }
}

/// Prepend 4-byte big-endian Darwin `utun` family header (`[0,0,0,2]` IPv4 or `[0,0,0,30]` IPv6).
pub fn prepend_darwin_utun_header(ip_pkt: &[u8]) -> Option<Vec<u8>> {
    let first = *ip_pkt.first()?;
    let prefix = match first >> 4 {
        4 => DARWIN_UTUN_AF_INET,
        6 => DARWIN_UTUN_AF_INET6,
        _ => return None,
    };
    let mut out = Vec::with_capacity(4 + ip_pkt.len());
    out.extend_from_slice(&prefix);
    out.extend_from_slice(ip_pkt);
    Some(out)
}

fn next_ip_id() -> u16 {
    NEXT_IPV4_ID.fetch_add(1, Ordering::Relaxed)
}

/// Inspect an IPv4 or IPv6 packet and return `Some((src_sockaddr, dst_sockaddr))` iff it is an initial TCP `SYN` (`!ACK`).
pub fn inspect_tcp_syn_endpoints(ip_pkt: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    let ver = *ip_pkt.first()? >> 4;
    match ver {
        4 => {
            if ip_pkt.len() < 20 {
                return None;
            }
            let ihl = ((ip_pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || ip_pkt.len() < ihl + 14 {
                return None;
            }
            let flags_frag = u16::from_be_bytes([ip_pkt[6], ip_pkt[7]]);
            if (flags_frag & 0x1fff) != 0 {
                return None;
            }
            if ip_pkt[9] != 6 {
                return None;
            }
            let tcp = &ip_pkt[ihl..];
            let tcp_flags = tcp[13];
            // SYN (0x02) set, ACK (0x10) and RST (0x04) clear
            if (tcp_flags & 0x16) != 0x02 {
                return None;
            }
            let src_ip = Ipv4Addr::new(ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15]);
            let dst_ip = Ipv4Addr::new(ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]);
            let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
            let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
            Some((
                SocketAddr::new(IpAddr::V4(src_ip), src_port),
                SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
            ))
        }
        6 => {
            let (next_hdr, l4_offset) = skip_ipv6_ext_headers(ip_pkt)?;
            if next_hdr != 6 || ip_pkt.len() < l4_offset + 14 {
                return None;
            }
            let tcp = &ip_pkt[l4_offset..];
            let tcp_flags = tcp[13];
            if (tcp_flags & 0x16) != 0x02 {
                return None;
            }
            let mut src_arr = [0u8; 16];
            let mut dst_arr = [0u8; 16];
            src_arr.copy_from_slice(&ip_pkt[8..24]);
            dst_arr.copy_from_slice(&ip_pkt[24..40]);
            let src_ip = Ipv6Addr::from(src_arr);
            let dst_ip = Ipv6Addr::from(dst_arr);
            let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
            let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
            Some((
                SocketAddr::new(IpAddr::V6(src_ip), src_port),
                SocketAddr::new(IpAddr::V6(dst_ip), dst_port),
            ))
        }
        _ => None,
    }
}

/// Inspect an IPv4 or IPv6 packet and return `Some(dst_sockaddr)` iff it is an initial TCP `SYN` (`!ACK`).
pub fn inspect_tcp_syn_destination(ip_pkt: &[u8]) -> Option<SocketAddr> {
    inspect_tcp_syn_endpoints(ip_pkt).map(|(_, dst)| dst)
}

/// Parse raw IPv4 (`proto == 17`) or IPv6 (`next_header == 17`) UDP packet into `(src, dst, payload)`.
pub fn parse_udp_ip_packet(ip_pkt: &[u8]) -> Option<(SocketAddr, SocketAddr, &[u8])> {
    let ver = *ip_pkt.first()? >> 4;
    match ver {
        4 => {
            if ip_pkt.len() < 28 {
                return None;
            }
            let ihl = ((ip_pkt[0] & 0x0f) as usize) * 4;
            let total_len = u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]) as usize;
            if ihl < 20 || total_len < ihl + 8 || ip_pkt.len() < total_len {
                return None;
            }
            let flags_frag = u16::from_be_bytes([ip_pkt[6], ip_pkt[7]]);
            if (flags_frag & 0x3fff) != 0 {
                // Drop fragmented IPv4 UDP packets safely.
                return None;
            }
            if ip_pkt[9] != 17 {
                return None;
            }
            let src_ip = Ipv4Addr::new(ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15]);
            let dst_ip = Ipv4Addr::new(ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]);
            let udp = &ip_pkt[ihl..total_len];
            let src_port = u16::from_be_bytes([udp[0], udp[1]]);
            let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
            let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
            if udp_len < 8 || udp.len() < udp_len {
                return None;
            }
            Some((
                SocketAddr::new(IpAddr::V4(src_ip), src_port),
                SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
                &udp[8..udp_len],
            ))
        }
        6 => {
            let (next_hdr, l4_offset) = skip_ipv6_ext_headers(ip_pkt)?;
            if next_hdr != 17 || ip_pkt.len() < l4_offset + 8 {
                return None;
            }
            let ipv6_payload_len = u16::from_be_bytes([ip_pkt[4], ip_pkt[5]]) as usize;
            let ip_end = (40 + ipv6_payload_len).min(ip_pkt.len());
            if ip_end < l4_offset + 8 {
                return None;
            }
            let mut src_arr = [0u8; 16];
            let mut dst_arr = [0u8; 16];
            src_arr.copy_from_slice(&ip_pkt[8..24]);
            dst_arr.copy_from_slice(&ip_pkt[24..40]);
            let src_ip = Ipv6Addr::from(src_arr);
            let dst_ip = Ipv6Addr::from(dst_arr);

            let udp = &ip_pkt[l4_offset..ip_end];
            let src_port = u16::from_be_bytes([udp[0], udp[1]]);
            let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
            let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
            if udp_len < 8 || udp.len() < udp_len {
                return None;
            }
            Some((
                SocketAddr::new(IpAddr::V6(src_ip), src_port),
                SocketAddr::new(IpAddr::V6(dst_ip), dst_port),
                &udp[8..udp_len],
            ))
        }
        _ => None,
    }
}

fn skip_ipv6_ext_headers(ip_pkt: &[u8]) -> Option<(u8, usize)> {
    if ip_pkt.len() < 40 || (ip_pkt[0] >> 4) != 6 {
        return None;
    }
    let mut next_hdr = ip_pkt[6];
    let mut offset = 40usize;
    // Walk standard Hop-by-Hop (0), Routing (43), Destination Options (60) headers.
    for _ in 0..8 {
        if matches!(next_hdr, 0 | 43 | 60) {
            if offset + 2 > ip_pkt.len() {
                return None;
            }
            let hdr_ext_len = (ip_pkt[offset + 1] as usize + 1) * 8;
            next_hdr = ip_pkt[offset];
            offset = offset.checked_add(hdr_ext_len)?;
            if offset > ip_pkt.len() {
                return None;
            }
        } else {
            break;
        }
    }
    Some((next_hdr, offset))
}

/// Build a single-alloc Darwin `utun`-framed (`[0,0,0,2]` / `[0,0,0,30]`) or raw L3 IPv4/IPv6 UDP packet.
fn build_egress_udp_ip_packet(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    ip_id: u16,
    darwin_framing: bool,
) -> Option<Vec<u8>> {
    if !darwin_framing {
        return build_udp_ip_packet(src, dst, payload, ip_id);
    }
    build_darwin_framed_udp_ip_packet(src, dst, payload, ip_id)
}

fn build_darwin_framed_udp_ip_packet(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    ip_id: u16,
) -> Option<Vec<u8>> {
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) => {
            let udp_len = 8usize.checked_add(payload.len())?;
            let total_len = 20usize.checked_add(udp_len)?;
            let total_len_u16 = u16::try_from(total_len).ok()?;
            let udp_len_u16 = u16::try_from(udp_len).ok()?;

            let mut pkt = Vec::with_capacity(4 + total_len);
            pkt.extend_from_slice(&DARWIN_UTUN_AF_INET);
            // IPv4 Header (20B at offset 4..24)
            pkt.push(0x45);
            pkt.push(0x00);
            pkt.extend_from_slice(&total_len_u16.to_be_bytes());
            pkt.extend_from_slice(&ip_id.to_be_bytes());
            pkt.extend_from_slice(&[0x40, 0x00]); // DF
            pkt.push(64); // TTL
            pkt.push(17); // UDP
            pkt.extend_from_slice(&[0x00, 0x00]);
            pkt.extend_from_slice(&src_ip.octets());
            pkt.extend_from_slice(&dst_ip.octets());

            let ip_csum = internet_checksum(&pkt[4..24]);
            pkt[14..16].copy_from_slice(&ip_csum.to_be_bytes());

            // UDP Header (8B at offset 24..32) + Payload
            pkt.extend_from_slice(&src.port().to_be_bytes());
            pkt.extend_from_slice(&dst.port().to_be_bytes());
            pkt.extend_from_slice(&udp_len_u16.to_be_bytes());
            pkt.extend_from_slice(&[0x00, 0x00]);
            pkt.extend_from_slice(payload);

            let udp_csum = udp_v4_checksum(src_ip, dst_ip, &pkt[24..]);
            pkt[30..32].copy_from_slice(&udp_csum.to_be_bytes());
            Some(pkt)
        }
        (IpAddr::V6(src_ip), IpAddr::V6(dst_ip)) => {
            let udp_len = 8usize.checked_add(payload.len())?;
            let udp_len_u16 = u16::try_from(udp_len).ok()?;
            let total_len = 40 + udp_len;

            let mut pkt = Vec::with_capacity(4 + total_len);
            pkt.extend_from_slice(&DARWIN_UTUN_AF_INET6);
            // IPv6 Header (40B at offset 4..44)
            pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
            pkt.extend_from_slice(&udp_len_u16.to_be_bytes());
            pkt.push(17);
            pkt.push(64);
            pkt.extend_from_slice(&src_ip.octets());
            pkt.extend_from_slice(&dst_ip.octets());

            // UDP Header (8B at offset 44..52) + Payload
            pkt.extend_from_slice(&src.port().to_be_bytes());
            pkt.extend_from_slice(&dst.port().to_be_bytes());
            pkt.extend_from_slice(&udp_len_u16.to_be_bytes());
            pkt.extend_from_slice(&[0x00, 0x00]);
            pkt.extend_from_slice(payload);

            let udp_csum = udp_v6_checksum(src_ip, dst_ip, &pkt[44..]);
            pkt[50..52].copy_from_slice(&udp_csum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

/// Build a valid RFC 791 / RFC 8200 + RFC 768 checksummed IPv4 or IPv6 UDP packet (without 4-byte utun header).
pub fn build_udp_ip_packet(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    ip_id: u16,
) -> Option<Vec<u8>> {
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) => {
            let udp_len = 8usize.checked_add(payload.len())?;
            let total_len = 20usize.checked_add(udp_len)?;
            let total_len_u16 = u16::try_from(total_len).ok()?;
            let udp_len_u16 = u16::try_from(udp_len).ok()?;

            let mut pkt = Vec::with_capacity(total_len);
            pkt.push(0x45);
            pkt.push(0x00);
            pkt.extend_from_slice(&total_len_u16.to_be_bytes());
            pkt.extend_from_slice(&ip_id.to_be_bytes());
            pkt.extend_from_slice(&[0x40, 0x00]);
            pkt.push(64);
            pkt.push(17);
            pkt.extend_from_slice(&[0x00, 0x00]);
            pkt.extend_from_slice(&src_ip.octets());
            pkt.extend_from_slice(&dst_ip.octets());

            let ip_csum = internet_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            pkt.extend_from_slice(&src.port().to_be_bytes());
            pkt.extend_from_slice(&dst.port().to_be_bytes());
            pkt.extend_from_slice(&udp_len_u16.to_be_bytes());
            pkt.extend_from_slice(&[0x00, 0x00]);
            pkt.extend_from_slice(payload);

            let udp_csum = udp_v4_checksum(src_ip, dst_ip, &pkt[20..]);
            pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());
            Some(pkt)
        }
        (IpAddr::V6(src_ip), IpAddr::V6(dst_ip)) => {
            let udp_len = 8usize.checked_add(payload.len())?;
            let udp_len_u16 = u16::try_from(udp_len).ok()?;
            let total_len = 40 + udp_len;

            let mut pkt = Vec::with_capacity(total_len);
            pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
            pkt.extend_from_slice(&udp_len_u16.to_be_bytes());
            pkt.push(17);
            pkt.push(64);
            pkt.extend_from_slice(&src_ip.octets());
            pkt.extend_from_slice(&dst_ip.octets());

            pkt.extend_from_slice(&src.port().to_be_bytes());
            pkt.extend_from_slice(&dst.port().to_be_bytes());
            pkt.extend_from_slice(&udp_len_u16.to_be_bytes());
            pkt.extend_from_slice(&[0x00, 0x00]);
            pkt.extend_from_slice(payload);

            let udp_csum = udp_v6_checksum(src_ip, dst_ip, &pkt[40..]);
            pkt[46..48].copy_from_slice(&udp_csum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

/// RFC 1071 16-bit one's complement checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = accumulate_u16_words(0, data);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[inline]
#[allow(clippy::chunks_exact_to_as_chunks)]
fn accumulate_u16_words(initial: u32, data: &[u8]) -> u32 {
    let mut acc: u64 = u64::from(initial);
    let mut chunks8 = data.chunks_exact(8);
    for c in &mut chunks8 {
        let w = u64::from_be_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        acc += (w >> 32) + (w & 0xffff_ffff);
    }
    let mut chunks2 = chunks8.remainder().chunks_exact(2);
    for c in &mut chunks2 {
        acc += u64::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let &[rem] = chunks2.remainder() {
        acc += u64::from(u16::from_be_bytes([rem, 0]));
    }
    acc = (acc & 0xffff_ffff) + (acc >> 32);
    acc = (acc & 0xffff) + (acc >> 16);
    acc as u32
}

pub fn udp_v4_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum = accumulate_u16_words(sum, &src.octets());
    sum = accumulate_u16_words(sum, &dst.octets());
    sum += 17u32;
    sum += udp_segment.len() as u32;
    sum = accumulate_u16_words(sum, udp_segment);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    if csum == 0 { 0xffff } else { csum }
}

pub fn udp_v6_checksum(src: Ipv6Addr, dst: Ipv6Addr, udp_segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum = accumulate_u16_words(sum, &src.octets());
    sum = accumulate_u16_words(sum, &dst.octets());
    let len_be = (udp_segment.len() as u32).to_be_bytes();
    sum = accumulate_u16_words(sum, &len_be);
    sum += 17u32;
    sum = accumulate_u16_words(sum, udp_segment);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    if csum == 0 { 0xffff } else { csum }
}

/// Verify both IPv4 header checksum and UDP checksum on a raw IPv4 UDP packet.
pub fn verify_ipv4_udp_checksums(ip_pkt: &[u8]) -> bool {
    if ip_pkt.len() < 28 || (ip_pkt[0] >> 4) != 4 || ip_pkt[9] != 17 {
        return false;
    }
    let ihl = ((ip_pkt[0] & 0x0f) as usize) * 4;
    let total_len = u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]) as usize;
    if ihl < 20 || total_len < ihl + 8 || ip_pkt.len() < total_len {
        return false;
    }
    if internet_checksum(&ip_pkt[..ihl]) != 0 {
        return false;
    }
    let src = Ipv4Addr::new(ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15]);
    let dst = Ipv4Addr::new(ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]);
    let udp = &ip_pkt[ihl..total_len];
    let rx_udp_csum = u16::from_be_bytes([udp[6], udp[7]]);
    if rx_udp_csum == 0 {
        return true;
    }
    let mut sum = 0u32;
    sum = accumulate_u16_words(sum, &src.octets());
    sum = accumulate_u16_words(sum, &dst.octets());
    sum += 17u32;
    sum += udp.len() as u32;
    sum = accumulate_u16_words(sum, udp);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (sum as u16) == 0xffff
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::chunks_exact_to_as_chunks)]
    fn reference_checksum_16bit(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        let mut chunks = data.chunks_exact(2);
        for c in &mut chunks {
            sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
        }
        if let &[rem] = chunks.remainder() {
            sum += u32::from(u16::from_be_bytes([rem, 0]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn test_u64_vectorized_checksum_matches_reference_across_all_alignments() {
        for len in [
            0usize, 1, 2, 3, 7, 8, 9, 15, 16, 17, 31, 63, 64, 65, 513, 1472, 9001,
        ] {
            let mut patterned = Vec::with_capacity(len);
            for i in 0..len {
                patterned.push(((i.wrapping_mul(131)).wrapping_add(17) & 0xff) as u8);
            }
            assert_eq!(
                internet_checksum(&patterned),
                reference_checksum_16bit(&patterned),
                "mismatch on patterned buffer of len {len}"
            );

            let all_ones = vec![0xffu8; len];
            assert_eq!(
                internet_checksum(&all_ones),
                reference_checksum_16bit(&all_ones),
                "mismatch on 0xFF carry-stress buffer of len {len}"
            );

            let all_zeros = vec![0x00u8; len];
            assert_eq!(
                internet_checksum(&all_zeros),
                reference_checksum_16bit(&all_zeros),
                "mismatch on zero buffer of len {len}"
            );
        }
    }

    #[test]
    fn test_extract_dns_query_domain_panic_free_on_valid_and_malformed_inputs() {
        let q = sc_router::dns::build_dns_query("SafeSearch.Google.COM.", 1);
        assert_eq!(
            extract_dns_query_domain(&q).as_deref(),
            Some("safesearch.google.com")
        );

        // Response packet (QR == 1) must be ignored:
        let mut resp = q.clone();
        resp[2] |= 0x80;
        assert_eq!(extract_dns_query_domain(&resp), None);

        // Truncated, self-looping pointer, and non-UTF8 inputs must return None without panicking:
        assert_eq!(extract_dns_query_domain(&[]), None);
        assert_eq!(extract_dns_query_domain(&[0u8; 11]), None);
        let loop_pkt = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c,
        ];
        assert_eq!(extract_dns_query_domain(&loop_pkt), None);
        let bad_utf8 = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff,
            0xfe, 0x00, 0x00, 0x01, 0x00, 0x01,
        ];
        assert_eq!(extract_dns_query_domain(&bad_utf8), None);
    }

    #[test]
    fn test_virtual_tun_device_and_out_queue_enforce_byte_caps_at_mtu_9000() {
        let mut dev = VirtualTunDevice::new(9000);
        let jumbo = vec![0x45u8; 9000];
        let mut accepted_rx = 0usize;
        for _ in 0..256 {
            if dev.push_rx_bounded(&jumbo) {
                accepted_rx += 1;
            }
        }
        assert!(dev.rx_bytes <= MAX_DEVICE_RX_BYTES);
        assert!(
            accepted_rx < 64,
            "MTU 9000 rx_queue must stop at 512 KiB ({accepted_rx} frames), not 256 frames"
        );

        let mut out_q = VecDeque::new();
        let mut out_bytes = 0usize;
        for _ in 0..256 {
            push_tun_out_bounded(&mut out_q, &mut out_bytes, vec![0u8; 9004]);
        }
        assert!(out_bytes <= MAX_TUN_OUT_BYTES);
        assert!(
            out_q.len() <= 120,
            "MTU 9000 tun_out_queue must cap at 1 MiB ({} frames), never 22.5 MB",
            out_q.len()
        );
    }

    #[test]
    fn test_raw_l3_tun_framing_ipv4_and_ipv6_roundtrip() {
        let v4_pkt = build_udp_ip_packet(
            "10.200.0.2:51234".parse().unwrap(),
            "1.1.1.1:53".parse().unwrap(),
            b"hello-android-tun",
            0x1337,
        )
        .unwrap();
        assert!(verify_ipv4_udp_checksums(&v4_pkt));
        assert_eq!(decode_raw_ip_frame(&v4_pkt), Some(v4_pkt.as_slice()));
        let (src4, dst4, pay4) = parse_udp_ip_packet(&v4_pkt).unwrap();
        assert_eq!(src4, "10.200.0.2:51234".parse().unwrap());
        assert_eq!(dst4, "1.1.1.1:53".parse().unwrap());
        assert_eq!(pay4, b"hello-android-tun");

        let v6_pkt = build_udp_ip_packet(
            "[fd00::2]:51234".parse().unwrap(),
            "[2606:4700:4700::1111]:53".parse().unwrap(),
            b"hello-android-tun-v6",
            0,
        )
        .unwrap();
        assert_eq!(decode_raw_ip_frame(&v6_pkt), Some(v6_pkt.as_slice()));
        let (src6, dst6, pay6) = parse_udp_ip_packet(&v6_pkt).unwrap();
        assert_eq!(src6, "[fd00::2]:51234".parse().unwrap());
        assert_eq!(dst6, "[2606:4700:4700::1111]:53".parse().unwrap());
        assert_eq!(pay6, b"hello-android-tun-v6");

        // Malformed / short / Darwin-prefixed frames must be rejected by decode_raw_ip_frame:
        assert_eq!(decode_raw_ip_frame(&[]), None);
        assert_eq!(decode_raw_ip_frame(&[0x45; 19]), None);
        assert_eq!(decode_raw_ip_frame(&[0x60; 39]), None);
        assert_eq!(decode_raw_ip_frame(&[0, 0, 0, 2, 0x45, 0, 0, 20]), None);
    }
}

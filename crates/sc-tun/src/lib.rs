//! Inbound tunnel layer: smoltcp userspace IPv4/IPv6 over utun fd + local SOCKS5/HTTP inbound.

pub mod icmp_reject;
pub mod packet_endpoint;
pub mod socks;
pub mod utun;

use std::net::SocketAddr;
use std::sync::Arc;

pub use packet_endpoint::{DEFAULT_MAX_PACKET_SIZE, PacketEndpoint, PacketStatus};

use sc_proto as _;
use sc_router::dns::RouterDnsResolver;
pub use sc_types::TargetAddr;
use sc_types::config::InboundConfig;
use sc_types::{ScError, Result, TrafficDispatcher};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub(crate) type ShedUdpFn = Arc<dyn Fn(u64, bool) -> usize + Send + Sync>;
pub(crate) type CountUdpFn = Arc<dyn Fn() -> usize + Send + Sync>;

/// Metadata summary for a running inbound server.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InboundSummary {
    pub protocol: String,
    pub local_addr: Option<SocketAddr>,
}

/// Handle to a running `utun`, `socks`, `http`, or `mixed` inbound server.
pub struct InboundServerHandle {
    local_addr: Option<SocketAddr>,
    shutdown_tx: watch::Sender<bool>,
    shed_udp: ShedUdpFn,
    count_udp: CountUdpFn,
    task: JoinHandle<()>,
}

impl InboundServerHandle {
    /// Local bound `SocketAddr` for `socks`, `http`, and `mixed` TCP listeners (`None` for `tun`).
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// Close idle (`>= idle_ms` when `idle_ms > 0`) and/or orphan UDP flows on this inbound
    /// without blocking the caller, returning the exact count of closed live UDP flows.
    pub fn shed_udp_flows(&self, idle_ms: u64, orphans: bool) -> usize {
        (self.shed_udp)(idle_ms, orphans)
    }

    /// Return the current count of live inbound UDP flows tracked by this server.
    pub fn active_udp_flows(&self) -> usize {
        (self.count_udp)()
    }

    /// Gracefully stop the inbound listener / `utun` event loop and release resources
    /// (closing ONLY the duplicated `utun` fd, never the caller's original `tun_fd`).
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let mut task = self.task;
        if tokio::time::timeout(std::time::Duration::from_secs(2), &mut task)
            .await
            .is_err()
        {
            task.abort();
            let _ = task.await;
        }
    }
}

/// Start an inbound listener (`socks`, `http`, `mixed`) or Darwin `utun` userspace stack (`tun`).
pub async fn start_inbound(
    cfg: &InboundConfig,
    tun_fd: Option<i32>,
    dispatcher: Arc<dyn TrafficDispatcher>,
    dns_resolver: Option<Arc<RouterDnsResolver>>,
) -> Result<InboundServerHandle> {
    let proto = cfg.protocol.trim().to_ascii_lowercase();
    match proto.as_str() {
        "socks" | "socks5" => {
            let inner =
                socks::start_proxy_inbound(cfg, socks::ProxyMode::Socks, dispatcher, dns_resolver)
                    .await?;
            Ok(InboundServerHandle {
                local_addr: Some(inner.local_addr),
                shutdown_tx: inner.shutdown_tx,
                shed_udp: inner.shed_udp,
                count_udp: inner.count_udp,
                task: inner.accept_task,
            })
        }
        "http" => {
            let inner =
                socks::start_proxy_inbound(cfg, socks::ProxyMode::Http, dispatcher, dns_resolver)
                    .await?;
            Ok(InboundServerHandle {
                local_addr: Some(inner.local_addr),
                shutdown_tx: inner.shutdown_tx,
                shed_udp: inner.shed_udp,
                count_udp: inner.count_udp,
                task: inner.accept_task,
            })
        }
        "mixed" => {
            let inner =
                socks::start_proxy_inbound(cfg, socks::ProxyMode::Mixed, dispatcher, dns_resolver)
                    .await?;
            Ok(InboundServerHandle {
                local_addr: Some(inner.local_addr),
                shutdown_tx: inner.shutdown_tx,
                shed_udp: inner.shed_udp,
                count_udp: inner.count_udp,
                task: inner.accept_task,
            })
        }
        "tun" => {
            let inner = utun::start_utun_inbound(cfg, tun_fd, dispatcher, dns_resolver).await?;
            Ok(InboundServerHandle {
                local_addr: None,
                shutdown_tx: inner.shutdown_tx,
                shed_udp: inner.shed_udp,
                count_udp: inner.count_udp,
                task: inner.loop_task,
            })
        }
        other => Err(ScError::Config(format!(
            "unsupported inbound protocol '{other}'"
        ))),
    }
}

/// Start a `tun` userspace TCP/IP + Full-Cone UDP stack bound to an in-memory raw Layer-3
/// [`PacketEndpoint`] (without any OS `utun` file descriptor or 4-byte Darwin family prefix).
pub async fn start_inbound_with_packets(
    cfg: &InboundConfig,
    endpoint: Arc<PacketEndpoint>,
    dispatcher: Arc<dyn TrafficDispatcher>,
    dns_resolver: Option<Arc<RouterDnsResolver>>,
) -> Result<InboundServerHandle> {
    let proto = cfg.protocol.trim().to_ascii_lowercase();
    if proto != "tun" {
        return Err(ScError::Config(format!(
            "PacketEndpoint requires inbound protocol 'tun', got '{proto}'"
        )));
    }
    let inner =
        utun::start_utun_inbound_with_packets(cfg, endpoint, dispatcher, dns_resolver).await?;
    Ok(InboundServerHandle {
        local_addr: None,
        shutdown_tx: inner.shutdown_tx,
        shed_udp: inner.shed_udp,
        count_udp: inner.count_udp,
        task: inner.loop_task,
    })
}

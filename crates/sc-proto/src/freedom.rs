//! Freedom / Direct outbound handler: direct TCP via RFC 8305 Happy Eyeballs + 8s timeout
//! (`sc_transport::tcp::connect_tcp_with_addrs`) and zero-extra-alloc UDP resolved through
//! `DnsResolver` with `OutboundTelemetry` byte & flow accounting.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use sc_types::config::{OutboundConfig, SockoptConfig, StreamSettings};
use sc_types::stats::OutboundTelemetry;
use sc_types::{
    BoxDatagram, BoxStream, DnsResolver, ScError, HostOverride, OutboundDatagram, OutboundHandler,
    ProxyDialer, Result, SystemDnsResolver, TargetAddr, current_proxy_dial_depth,
};
use parking_lot::Mutex as SyncMutex;
use serde::Deserialize;
use tokio::net::UdpSocket;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum IpPreference {
    #[default]
    Any,
    Ipv4Only,
    Ipv6Only,
    Ipv4First,
    Ipv6First,
}

impl IpPreference {
    fn from_strategy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "useipv4" | "useip4" | "forceipv4" | "forceip4" => Self::Ipv4Only,
            "useipv6" | "useip6" | "forceipv6" | "forceip6" => Self::Ipv6Only,
            "useipv4v6" | "useip46" | "forceipv4v6" | "forceip46" => Self::Ipv4First,
            "useipv6v4" | "useip64" | "forceipv6v4" | "forceip64" => Self::Ipv6First,
            _ => Self::Any,
        }
    }

    fn order_ips(self, mut ips: Vec<IpAddr>) -> Vec<IpAddr> {
        match self {
            Self::Any => ips,
            Self::Ipv4Only => {
                ips.retain(IpAddr::is_ipv4);
                ips
            }
            Self::Ipv6Only => {
                ips.retain(IpAddr::is_ipv6);
                ips
            }
            Self::Ipv4First => {
                ips.sort_by_key(|ip| if ip.is_ipv4() { 0u8 } else { 1u8 });
                ips
            }
            Self::Ipv6First => {
                ips.sort_by_key(|ip| if ip.is_ipv6() { 0u8 } else { 1u8 });
                ips
            }
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FreedomSettingsJson {
    #[serde(default)]
    domain_strategy: Option<String>,
    #[serde(default)]
    target_strategy: Option<String>,
    #[serde(default)]
    redirect: Option<String>,
}

#[derive(Clone, Debug)]
struct RedirectSpec {
    host: Option<String>,
    port: u16,
}

fn parse_redirect(raw: &str) -> Result<RedirectSpec> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or_else(|| ScError::Config(format!("invalid freedom redirect: {raw}")))?;
        let port: u16 = p
            .parse()
            .map_err(|_| ScError::Config(format!("invalid freedom redirect port: {raw}")))?;
        return Ok(RedirectSpec {
            host: if h.is_empty() {
                None
            } else {
                Some(h.to_owned())
            },
            port,
        });
    }
    let (h, p) = s
        .rsplit_once(':')
        .ok_or_else(|| ScError::Config(format!("invalid freedom redirect: {raw}")))?;
    let port: u16 = p
        .parse()
        .map_err(|_| ScError::Config(format!("invalid freedom redirect port: {raw}")))?;
    Ok(RedirectSpec {
        host: if h.is_empty() {
            None
        } else {
            Some(h.to_owned())
        },
        port,
    })
}

pub(crate) async fn resolve_target_ips(
    resolver: &Arc<dyn DnsResolver>,
    target: &TargetAddr,
    pref: IpPreference,
) -> Result<(Vec<IpAddr>, u16)> {
    let port = target.port();
    if let Some(ip) = target.ip() {
        let ordered = pref.order_ips(vec![ip]);
        if ordered.is_empty() {
            return Err(ScError::Dns(format!(
                "target IP {ip} excluded by outbound IP strategy"
            )));
        }
        return Ok((ordered, port));
    }

    let mut domain = target.host_str();
    for _ in 0..5 {
        match resolver.lookup_host_override(&domain) {
            Some(HostOverride::Ips(ips)) if !ips.is_empty() => {
                let ordered = pref.order_ips(ips);
                if ordered.is_empty() {
                    return Err(ScError::Dns(format!(
                        "no matching IP family in host override for {domain}"
                    )));
                }
                return Ok((ordered, port));
            }
            Some(HostOverride::Domain(next)) => {
                domain = next;
            }
            _ => break,
        }
    }

    let ips = resolver.resolve(&domain).await?;
    let ordered = pref.order_ips(ips);
    if ordered.is_empty() {
        return Err(ScError::Dns(format!(
            "no addresses matching IP strategy resolved for {domain}"
        )));
    }
    Ok((ordered, port))
}

struct FreedomResolverAdapter {
    inner: Arc<dyn DnsResolver>,
    bootstrap: Arc<dyn DnsResolver>,
    pref: IpPreference,
}

#[async_trait]
impl DnsResolver for FreedomResolverAdapter {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        let probe = if let Ok(ip) = host.parse::<IpAddr>() {
            TargetAddr::Ip(SocketAddr::new(ip, 0))
        } else {
            TargetAddr::Domain(host.to_owned(), 0)
        };
        // When `FreedomOutbound` is acting as a `sockopt.dialerProxy` detour (e.g. `vless -> fragment`),
        // honor static IP overrides from `dns.hosts` first, then resolve the proxy server address via
        // bootstrap DNS so we never recurse into non-`+local` DoH routed over that very proxy!
        if current_proxy_dial_depth() > 0 {
            if let Some(HostOverride::Ips(ips)) = self.inner.lookup_host_override(host)
                && !ips.is_empty()
            {
                let ordered = self.pref.order_ips(ips);
                if !ordered.is_empty() {
                    return Ok(ordered);
                }
            }
            let (ips, _) = resolve_target_ips(&self.bootstrap, &probe, self.pref).await?;
            return Ok(ips);
        }

        let (ips, _) = resolve_target_ips(&self.inner, &probe, self.pref).await?;
        Ok(ips)
    }

    fn lookup_host_override(&self, domain: &str) -> Option<HostOverride> {
        self.inner.lookup_host_override(domain)
    }
}

struct ProxiedFreedomDatagram {
    inner: BoxDatagram,
    redirect: Option<RedirectSpec>,
    telemetry: Arc<OutboundTelemetry>,
}

#[async_trait]
impl OutboundDatagram for ProxiedFreedomDatagram {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        let effective = apply_redirect(target, self.redirect.as_ref());
        self.inner.send_to(payload, &effective).await?;
        self.telemetry.record_write(payload.len());
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let (n, src) = self.inner.recv_from(buf).await?;
        self.telemetry.record_read(n);
        Ok((n, src))
    }
}

struct FreedomUdpDatagram {
    sock: UdpSocket,
    is_ipv6_sock: bool,
    pref: IpPreference,
    redirect: Option<RedirectSpec>,
    resolver: Arc<dyn DnsResolver>,
    telemetry: Arc<OutboundTelemetry>,
}

#[async_trait]
impl OutboundDatagram for FreedomUdpDatagram {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        let effective = apply_redirect(target, self.redirect.as_ref());
        let packet_pref = match (self.pref, self.is_ipv6_sock) {
            (IpPreference::Any, true) => IpPreference::Ipv6Only,
            (IpPreference::Any, false) => IpPreference::Ipv4Only,
            (other, _) => other,
        };
        let (ips, port) = resolve_target_ips(&self.resolver, &effective, packet_pref).await?;
        let dest = SocketAddr::new(ips[0], port);
        let sent = self
            .sock
            .send_to(payload, dest)
            .await
            .map_err(ScError::Io)?;
        self.telemetry.record_write(sent);
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        // Read directly into caller's `buf` without intermediate heap allocations.
        let (n, src) = self.sock.recv_from(buf).await.map_err(ScError::Io)?;
        self.telemetry.record_read(n);
        Ok((n, TargetAddr::Ip(src)))
    }
}

fn apply_redirect(target: &TargetAddr, redirect: Option<&RedirectSpec>) -> TargetAddr {
    let Some(r) = redirect else {
        return target.clone();
    };
    let port = if r.port != 0 { r.port } else { target.port() };
    if let Some(host) = &r.host {
        if let Ok(ip) = host.parse::<IpAddr>() {
            TargetAddr::Ip(SocketAddr::new(ip, port))
        } else {
            TargetAddr::Domain(host.clone(), port)
        }
    } else {
        target.with_port(port)
    }
}

pub struct FreedomOutbound {
    tag: String,
    protocol_label: String,
    pref: IpPreference,
    redirect: Option<RedirectSpec>,
    stream_settings: Option<StreamSettings>,
    sockopt: Option<SockoptConfig>,
    proxy_dialer: SyncMutex<Option<Arc<dyn ProxyDialer>>>,
    adapted_resolver: Arc<dyn DnsResolver>,
    telemetry: Arc<OutboundTelemetry>,
}

impl FreedomOutbound {
    pub fn from_config(cfg: &OutboundConfig, resolver: Arc<dyn DnsResolver>) -> Result<Self> {
        let parsed: FreedomSettingsJson = if cfg.settings.is_null() {
            FreedomSettingsJson::default()
        } else {
            serde_json::from_value(cfg.settings.clone())
                .map_err(|e| ScError::Config(format!("invalid freedom settings: {e}")))?
        };

        let strat = parsed
            .target_strategy
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(parsed.domain_strategy.as_deref())
            .unwrap_or("");
        let pref = IpPreference::from_strategy(strat);

        let redirect = match parsed.redirect.as_deref().map(str::trim) {
            Some(s) if !s.is_empty() => Some(parse_redirect(s)?),
            _ => None,
        };

        let stream_settings = cfg.stream_settings.clone();
        let sockopt = stream_settings.as_ref().and_then(|s| s.sockopt.clone());

        let adapted_resolver: Arc<dyn DnsResolver> = Arc::new(FreedomResolverAdapter {
            inner: Arc::clone(&resolver),
            bootstrap: Arc::new(SystemDnsResolver),
            pref,
        });

        let tag = cfg.tag.clone().unwrap_or_else(|| "direct".to_owned());
        let protocol_label = cfg.protocol.to_ascii_lowercase();
        let telemetry = Arc::new(OutboundTelemetry::new(
            tag.clone(),
            protocol_label.clone(),
            true,
            false,
        ));

        Ok(Self {
            tag,
            protocol_label,
            pref,
            redirect,
            stream_settings,
            sockopt,
            proxy_dialer: SyncMutex::new(None),
            adapted_resolver,
            telemetry,
        })
    }
}

#[async_trait]
impl OutboundHandler for FreedomOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol_name(&self) -> &str {
        &self.protocol_label
    }

    fn is_ignored_for_health(&self) -> bool {
        true
    }

    fn telemetry(&self) -> &Arc<OutboundTelemetry> {
        &self.telemetry
    }

    fn set_proxy_dialer(&self, dialer: Arc<dyn ProxyDialer>) {
        *self.proxy_dialer.lock() = Some(dialer);
    }

    async fn connect_stream(&self, target: &TargetAddr) -> Result<BoxStream> {
        let started = Instant::now();
        let effective = apply_redirect(target, self.redirect.as_ref());
        let dialer = self.proxy_dialer.lock().clone();
        let depth = current_proxy_dial_depth();

        let stream = match sc_transport::connect_transport_stream_with_opts(
            &effective,
            self.stream_settings.as_ref(),
            &self.adapted_resolver,
            dialer.as_ref(),
            None,
            depth,
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                self.telemetry
                    .record_dial_failed(matches!(e, ScError::Timeout));
                return Err(e);
            }
        };

        self.telemetry.record_dial_ok(started);
        Ok(self.telemetry.wrap_stream(stream))
    }

    async fn connect_datagram(&self, target: &TargetAddr) -> Result<BoxDatagram> {
        let started = Instant::now();
        let effective = apply_redirect(target, self.redirect.as_ref());

        // Honor `sockopt.dialerProxy` on UDP as well (tunneling or failing closed — NEVER leaking direct UDP!).
        if let Some(tag) = sc_transport::configured_dialer_proxy_tag(self.stream_settings.as_ref())
        {
            let depth = current_proxy_dial_depth();
            let dialer = match self.proxy_dialer.lock().clone() {
                Some(d) => d,
                None => {
                    self.telemetry.record_dial_failed(false);
                    return Err(ScError::Config(format!(
                        "freedom sockopt.dialerProxy '{tag}' requested for UDP, but no ProxyDialer is configured"
                    )));
                }
            };
            let dgram = match dialer.dial_proxy_datagram(tag, &effective, depth + 1).await {
                Ok(d) => d,
                Err(e) => {
                    self.telemetry
                        .record_dial_failed(matches!(e, ScError::Timeout));
                    return Err(e);
                }
            };
            self.telemetry.record_dial_ok(started);
            return Ok(Box::new(ProxiedFreedomDatagram {
                inner: dgram,
                redirect: self.redirect.clone(),
                telemetry: Arc::clone(&self.telemetry),
            }));
        }

        let (ips, _) = match resolve_target_ips(&self.adapted_resolver, &effective, self.pref).await
        {
            Ok(v) => v,
            Err(e) => {
                self.telemetry.record_dial_failed(false);
                return Err(e);
            }
        };

        let is_ipv6 = ips[0].is_ipv6();
        let bind_addr = if is_ipv6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };

        let sock = match sc_transport::tcp::bind_udp_socket_with_sockopt(bind_addr, self.sockopt.as_ref()) {
            Ok(s) => s,
            Err(e) => {
                self.telemetry.record_dial_failed(false);
                return Err(e);
            }
        };

        self.telemetry.record_dial_ok(started);
        Ok(Box::new(FreedomUdpDatagram {
            sock,
            is_ipv6_sock: is_ipv6,
            pref: self.pref,
            redirect: self.redirect.clone(),
            resolver: Arc::clone(&self.adapted_resolver),
            telemetry: Arc::clone(&self.telemetry),
        }))
    }
}

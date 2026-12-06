//! Proxy protocols: VLESS (+ Vision + XUDP), Hysteria2, Trojan, Shadowsocks AEAD/2022,
//! Freedom, Blackhole, Loopback, and DNS outbounds.

pub mod addr;
pub mod blackhole;
pub mod dns_out;
pub mod freedom;
pub mod hysteria2;
pub mod loopback;
pub mod shadowsocks;
pub mod trojan;
pub mod vision;
pub mod vless;
pub mod xudp;

use std::net::IpAddr;
use std::sync::Arc;

use sc_types::config::OutboundConfig;
use sc_types::{DnsResolver, ScError, OutboundHandler, Result};

/// Returns `true` if `host` is a loopback, RFC 1918 / RFC 4193 private IP, link-local IP, or `localhost`.
pub fn is_private_or_loopback_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if clean.is_empty() {
        return false;
    }

    if clean == "localhost" || clean.ends_with(".localhost") {
        return true;
    }

    if let Ok(ip) = clean.parse::<IpAddr>() {
        return is_private_or_loopback_ip(ip);
    }

    false
}

fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            // 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16
            v4.is_loopback() || v4.is_private() || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_private_or_loopback_ip(IpAddr::V4(mapped_v4));
            }
            // ::1, fc00::/7 (unique local), fe80::/10 (link-local)
            v6.is_loopback() || (v6.octets()[0] & 0xfe) == 0xfc || v6.is_unicast_link_local()
        }
    }
}

/// Enforce Xray v26.10.31+ transport security policy (`validateOutboundTransportSecurity`):
/// VLESS (with `"none"` / empty encryption) and Trojan require `"tls"` or `"reality"` unless
/// the server address is a private or loopback IP / `localhost`.
pub fn validate_outbound_transport_security(cfg: &OutboundConfig) -> Result<()> {
    let proto = cfg.protocol.trim().to_ascii_lowercase();
    let security = cfg
        .stream_settings
        .as_ref()
        .and_then(|s| s.security.as_deref())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if security == "tls" || security == "reality" {
        return Ok(());
    }

    match proto.as_str() {
        "vless" => {
            let (server_addr, encryption) = vless::extract_vless_security_info(cfg)?;
            let enc = encryption.trim().to_ascii_lowercase();
            if (enc.is_empty() || enc == "none") && !is_private_or_loopback_host(&server_addr) {
                return Err(ScError::PlainTransportProhibited(
                    "vless outbound without tls/reality is prohibited unless the server address is a private IP"
                        .to_owned(),
                ));
            }
        }
        "trojan" => {
            let server_addr = trojan::extract_trojan_server_address(cfg)?;
            if !is_private_or_loopback_host(&server_addr) {
                return Err(ScError::PlainTransportProhibited(
                    "trojan outbound without tls/reality is prohibited unless the server address is a private IP"
                        .to_owned(),
                ));
            }
        }
        _ => {}
    }

    Ok(())
}

/// Build an `OutboundHandler` from a normalized `OutboundConfig`.
pub fn build_outbound(
    cfg: &OutboundConfig,
    resolver: Arc<dyn DnsResolver>,
) -> Result<Arc<dyn OutboundHandler>> {
    validate_outbound_transport_security(cfg)?;

    let proto = cfg.protocol.trim().to_ascii_lowercase();
    match proto.as_str() {
        "vless" => Ok(Arc::new(vless::VlessOutbound::from_config(cfg, resolver)?)),
        "hysteria" | "hysteria2" => Ok(Arc::new(hysteria2::Hysteria2Outbound::from_config(
            cfg, resolver,
        )?)),
        "trojan" => Ok(Arc::new(trojan::TrojanOutbound::from_config(
            cfg, resolver,
        )?)),
        "shadowsocks" | "ss" => Ok(Arc::new(shadowsocks::ShadowsocksOutbound::from_config(
            cfg, resolver,
        )?)),
        "freedom" | "direct" => Ok(Arc::new(freedom::FreedomOutbound::from_config(
            cfg, resolver,
        )?)),
        "blackhole" | "block" => Ok(Arc::new(blackhole::BlackholeOutbound::from_config(cfg)?)),
        "loopback" => Ok(Arc::new(loopback::LoopbackOutbound::from_config(
            cfg, resolver,
        )?)),
        "dns" => Ok(Arc::new(dns_out::DnsOutbound::from_config(cfg, resolver)?)),
        other => Err(ScError::Config(format!(
            "unsupported outbound protocol: {other}"
        ))),
    }
}

use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;

/// Deserialize an Xray `StringList` field accepting a JSON array of strings (preserving all
/// elements including `""` for catch-all `selector: [""]`), a single JSON string (`""` -> empty
/// `Vec`, non-empty `s` -> `vec![s]`), or `null`.
pub fn deserialize_string_list<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct StringListVisitor;

    impl<'de> Visitor<'de> for StringListVisitor {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a string, an array of strings, or null")
        }

        fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            if v.is_empty() {
                Ok(Vec::new())
            } else {
                Ok(vec![v.to_owned()])
            }
        }

        fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Self::Value, E> {
            if v.is_empty() {
                Ok(Vec::new())
            } else {
                Ok(vec![v])
            }
        }

        fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
            while let Some(opt) = seq.next_element::<Option<String>>()? {
                if let Some(s) = opt {
                    out.push(s);
                }
            }
            Ok(out)
        }
    }

    deserializer.deserialize_any(StringListVisitor)
}

/// Deserialize a comma-splittable Xray `StringList` field (such as `tlsSettings.alpn` and
/// `sniffing.destOverride`), accepting `["h2", "http/1.1"]`, `"h2,http/1.1"`, or `null`.
pub fn deserialize_comma_string_list<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct CommaStringListVisitor;

    impl<'de> Visitor<'de> for CommaStringListVisitor {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a comma-separated string, an array of strings, or null")
        }

        fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            Ok(v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect())
        }

        fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
            while let Some(opt) = seq.next_element::<Option<String>>()? {
                if let Some(s) = opt {
                    out.push(s);
                }
            }
            Ok(out)
        }
    }

    deserializer.deserialize_any(CommaStringListVisitor)
}

pub fn deserialize_opt_string_or_number<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct StrOrNumVisitor;

    impl<'de> Visitor<'de> for StrOrNumVisitor {
        type Value = Option<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a string, number, or null")
        }

        fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            Ok(Some(v.to_owned()))
        }

        fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
            if v <= 0 {
                Ok(Some("0".to_owned()))
            } else {
                Ok(Some(v.to_string()))
            }
        }

        fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
            if !v.is_finite() || v <= 0.0 {
                Ok(Some("0".to_owned()))
            } else {
                Ok(Some((v as u64).to_string()))
            }
        }
    }

    deserializer.deserialize_any(StrOrNumVisitor)
}

fn deserialize_opt_secs<'de, D>(deserializer: D) -> std::result::Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OptSecsVisitor;

    impl<'de> Visitor<'de> for OptSecsVisitor {
        type Value = Option<u64>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("seconds as integer, duration string, or null")
        }

        fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
            Ok(Some(v.max(0) as u64))
        }

        fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
            if !v.is_finite() || v <= 0.0 {
                Ok(Some(0))
            } else {
                Ok(Some(v.round() as u64))
            }
        }

        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            let s = v.trim();
            if s.is_empty() {
                return Ok(None);
            }
            if let Ok(n) = s.parse::<u64>() {
                return Ok(Some(n));
            }
            if let Some(sec_str) = s.strip_suffix("ms")
                && let Ok(ms) = sec_str.trim().parse::<f64>()
            {
                return Ok(Some(((ms / 1000.0).round().max(0.0)) as u64));
            }
            if let Some(sec_str) = s.strip_suffix('s')
                && let Ok(secs) = sec_str.trim().parse::<f64>()
            {
                return Ok(Some((secs.round().max(0.0)) as u64));
            }
            if let Some(min_str) = s.strip_suffix('m')
                && let Ok(mins) = min_str.trim().parse::<f64>()
            {
                return Ok(Some(((mins * 60.0).round().max(0.0)) as u64));
            }
            Err(E::custom(format!("invalid duration seconds: '{v}'")))
        }
    }

    deserializer.deserialize_any(OptSecsVisitor)
}

/// Normalized Xray-compatible JSON configuration accepted by `runXray`, `testXray`, and probes.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineConfig {
    #[serde(default)]
    pub log: Option<LogConfig>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,
    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,
    #[serde(default)]
    pub routing: Option<RoutingConfig>,
    #[serde(default)]
    pub dns: Option<DnsConfig>,
    #[serde(default)]
    pub observatory: Option<ObservatoryConfig>,
    #[serde(default)]
    pub burst_observatory: Option<BurstObservatoryConfig>,
    #[serde(default)]
    pub stats: Option<Value>,
    #[serde(default)]
    pub policy: Option<Value>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogConfig {
    #[serde(default)]
    pub loglevel: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InboundConfig {
    #[serde(default)]
    pub tag: Option<String>,
    pub protocol: String,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub settings: Value,
    #[serde(default)]
    pub sniffing: Option<SniffingConfig>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SniffingConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, deserialize_with = "deserialize_comma_string_list")]
    pub dest_override: Vec<String>,
    #[serde(default)]
    pub route_only: bool,
    #[serde(default, deserialize_with = "deserialize_string_list")]
    pub domains_excluded: Vec<String>,
    #[serde(default)]
    pub metadata_only: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboundConfig {
    #[serde(default)]
    pub tag: Option<String>,
    pub protocol: String,
    #[serde(default)]
    pub settings: Value,
    #[serde(default)]
    pub stream_settings: Option<StreamSettings>,
    #[serde(default)]
    pub mux: Option<MuxConfig>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MuxConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub concurrency: Option<i32>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamSettings {
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub security: Option<String>,
    #[serde(default)]
    pub tls_settings: Option<TlsSettings>,
    #[serde(default)]
    pub reality_settings: Option<RealitySettings>,
    #[serde(default)]
    pub ws_settings: Option<WsSettings>,
    #[serde(default)]
    pub grpc_settings: Option<GrpcSettings>,
    #[serde(default, alias = "splithttpSettings")]
    pub xhttp_settings: Option<XhttpSettings>,
    #[serde(default)]
    pub hysteria_settings: Option<HysteriaStreamSettings>,
    #[serde(default)]
    pub finalmask: Option<FinalMaskConfig>,
    #[serde(default)]
    pub quic_params: Option<QuicParamsConfig>,
    #[serde(default)]
    pub sockopt: Option<SockoptConfig>,
}

impl StreamSettings {
    /// Returns `finalmask.quicParams` (Xray v26.10.31+) or legacy `streamSettings.quicParams`.
    pub fn effective_quic_params(&self) -> Option<&QuicParamsConfig> {
        self.finalmask
            .as_ref()
            .and_then(|fm| fm.quic_params.as_ref())
            .or(self.quic_params.as_ref())
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsSettings {
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_comma_string_list")]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default, alias = "pinnedPeerCertSha256")]
    pub pinned_peer_cert_sha256: Option<String>,
    #[serde(default)]
    pub verify_peer_cert_by_name: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RealitySettings {
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub short_id: String,
    #[serde(default)]
    pub spider_x: Option<String>,
    #[serde(default)]
    pub mldsa65_verify: Option<String>,
}

impl RealitySettings {
    pub fn effective_public_key(&self) -> &str {
        match self.password.as_deref() {
            Some(p) if !p.trim().is_empty() => p.trim(),
            _ => &self.public_key,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WsSettings {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub max_early_data: Option<usize>,
    #[serde(default)]
    pub early_data_header_name: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcSettings {
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub authority: Option<String>,
    #[serde(default)]
    pub multi_mode: bool,
    #[serde(default)]
    pub user_agent: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct XhttpSettings {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub extra: Option<Value>,
    #[serde(default)]
    pub xmux: Option<Value>,
    #[serde(default)]
    pub download_settings: Option<Box<StreamSettings>>,
    #[serde(flatten)]
    pub root_extra: HashMap<String, Value>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HysteriaStreamSettings {
    #[serde(default)]
    pub version: Option<u8>,
    #[serde(default)]
    pub auth: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    pub up: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    pub down: Option<String>,
    #[serde(default)]
    pub udphop: Option<Value>,
}

pub const MIN_QUIC_STREAM_RECEIVE_WINDOW: u32 = 64 * 1024;
pub const MIN_QUIC_CONN_RECEIVE_WINDOW: u32 = 256 * 1024;
pub const IOS_MAX_QUIC_STREAM_RECEIVE_WINDOW: u32 = 2 * 1024 * 1024;
pub const IOS_MAX_QUIC_CONN_RECEIVE_WINDOW: u32 = 6 * 1024 * 1024;
pub const MACOS_MAX_QUIC_STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
pub const MACOS_MAX_QUIC_CONN_RECEIVE_WINDOW: u32 = 16 * 1024 * 1024;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuicParamsConfig {
    #[serde(default)]
    pub congestion: Option<String>,
    #[serde(default)]
    pub bbr_profile: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    pub brutal_up: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    pub brutal_down: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_secs")]
    pub keep_alive_period: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_opt_secs")]
    pub max_idle_timeout: Option<u64>,
    #[serde(default)]
    pub init_stream_receive_window: Option<u64>,
    #[serde(default)]
    pub max_stream_receive_window: Option<u64>,
    #[serde(default, alias = "initConnReceiveWindow")]
    pub init_connection_receive_window: Option<u64>,
    #[serde(default, alias = "maxConnReceiveWindow")]
    pub max_connection_receive_window: Option<u64>,
    #[serde(default)]
    pub max_incoming_streams: Option<i64>,
    #[serde(default, rename = "disablePathMTUDiscovery")]
    pub disable_path_mtu_discovery: Option<bool>,
}

impl QuicParamsConfig {
    /// Clamped keep-alive interval in `5..=60` seconds when explicitly positive (`> 0`).
    pub fn clamped_keep_alive_secs(&self) -> Option<u64> {
        self.keep_alive_period
            .filter(|&s| s > 0)
            .map(|s| s.clamp(5, 60))
    }

    /// Clamped max idle timeout in `15..=120` seconds when explicitly positive (`> 0`).
    pub fn clamped_max_idle_timeout_secs(&self) -> Option<u64> {
        self.max_idle_timeout
            .filter(|&s| s > 0)
            .map(|s| s.clamp(15, 120))
    }

    /// Compute `(stream_receive_window, conn_receive_window)` clamped to platform memory ceilings:
    /// - iOS (`is_ios == true`): `stream <= 2 MiB`, `conn <= 6 MiB` (49 MB Jetsam guard!)
    /// - macOS / other (`is_ios == false`): `stream <= 8 MiB`, `conn <= 16 MiB`
    pub fn clamp_receive_windows_for_os(
        qp: Option<&Self>,
        default_stream: u32,
        default_conn: u32,
        is_ios: bool,
    ) -> (u32, u32) {
        let (max_stream_cap, max_conn_cap) = if is_ios {
            (
                IOS_MAX_QUIC_STREAM_RECEIVE_WINDOW,
                IOS_MAX_QUIC_CONN_RECEIVE_WINDOW,
            )
        } else {
            (
                MACOS_MAX_QUIC_STREAM_RECEIVE_WINDOW,
                MACOS_MAX_QUIC_CONN_RECEIVE_WINDOW,
            )
        };

        let raw_stream = qp.and_then(|q| {
            q.max_stream_receive_window
                .filter(|&v| v > 0)
                .or_else(|| q.init_stream_receive_window.filter(|&v| v > 0))
        });
        let stream_win = match raw_stream {
            Some(v) => v.clamp(
                u64::from(MIN_QUIC_STREAM_RECEIVE_WINDOW),
                u64::from(max_stream_cap),
            ) as u32,
            None => default_stream.clamp(MIN_QUIC_STREAM_RECEIVE_WINDOW, max_stream_cap),
        };

        let raw_conn = qp.and_then(|q| {
            q.max_connection_receive_window
                .filter(|&v| v > 0)
                .or_else(|| q.init_connection_receive_window.filter(|&v| v > 0))
        });
        let min_conn = MIN_QUIC_CONN_RECEIVE_WINDOW.max(stream_win);
        let conn_win = match raw_conn {
            Some(v) => v.clamp(u64::from(min_conn), u64::from(max_conn_cap)) as u32,
            None => default_conn.max(min_conn).min(max_conn_cap),
        };

        (stream_win, conn_win)
    }

    /// Compute `(stream_receive_window, conn_receive_window)` for the active compile-time OS target.
    pub fn effective_receive_windows(
        qp: Option<&Self>,
        default_stream: u32,
        default_conn: u32,
    ) -> (u32, u32) {
        #[cfg(target_os = "ios")]
        const IS_IOS: bool = true;
        #[cfg(not(target_os = "ios"))]
        const IS_IOS: bool = false;

        Self::clamp_receive_windows_for_os(qp, default_stream, default_conn, IS_IOS)
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FinalMaskConfig {
    #[serde(default)]
    pub tcp: Vec<MaskEntry>,
    #[serde(default)]
    pub udp: Vec<MaskEntry>,
    #[serde(default)]
    pub quic_params: Option<QuicParamsConfig>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MaskEntry {
    #[serde(rename = "type")]
    pub mask_type: String,
    #[serde(default)]
    pub settings: Value,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SockoptConfig {
    #[serde(default)]
    pub dialer_proxy: Option<String>,
    #[serde(default)]
    pub tcp_fast_open: Option<bool>,
    #[serde(default)]
    pub tcp_no_delay: Option<bool>,
    #[serde(default)]
    pub interface: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingConfig {
    #[serde(default)]
    pub domain_strategy: Option<String>,
    #[serde(default, alias = "domainmatcher", alias = "DomainMatcher")]
    pub domain_matcher: Option<String>,
    #[serde(default)]
    pub rules: Vec<RoutingRule>,
    #[serde(default)]
    pub balancers: Vec<BalancerConfig>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingRule {
    #[serde(default, rename = "type", alias = "Type")]
    pub rule_type: Option<String>,
    #[serde(default, alias = "RuleTag", alias = "ruletag", alias = "rule_tag")]
    pub rule_tag: Option<String>,
    #[serde(
        default,
        alias = "DomainMatcher",
        alias = "domainmatcher",
        alias = "domain_matcher"
    )]
    pub domain_matcher: Option<String>,
    #[serde(default, alias = "Webhook")]
    pub webhook: Option<Value>,
    #[serde(default, alias = "Enabled")]
    pub enabled: Option<bool>,
    #[serde(
        default,
        deserialize_with = "deserialize_string_list",
        alias = "domains",
        alias = "Domain",
        alias = "Domains"
    )]
    pub domain: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_string_list",
        alias = "IP",
        alias = "ips",
        alias = "IPs"
    )]
    pub ip: Vec<String>,
    #[serde(default, alias = "Port")]
    pub port: Option<Value>,
    #[serde(default, alias = "Network")]
    pub network: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_string_list",
        alias = "Protocol",
        alias = "protocols",
        alias = "Protocols"
    )]
    pub protocol: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_string_list",
        alias = "InboundTag"
    )]
    pub inbound_tag: Vec<String>,
    #[serde(default, alias = "OutboundTag")]
    pub outbound_tag: Option<String>,
    #[serde(default, alias = "BalancerTag")]
    pub balancer_tag: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_string_list",
        alias = "Process",
        alias = "processes",
        alias = "Processes"
    )]
    pub process: Vec<String>,
    #[serde(
        default,
        rename = "localOS",
        deserialize_with = "deserialize_string_list",
        alias = "LocalOS",
        alias = "localOs"
    )]
    pub local_os: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_string_list",
        alias = "sourceIP",
        alias = "sourceCIDR",
        alias = "Source",
        alias = "SourceIP",
        alias = "SourceCIDR"
    )]
    pub source: Vec<String>,
    #[serde(default, alias = "SourcePort")]
    pub source_port: Option<Value>,
    #[serde(
        default,
        deserialize_with = "deserialize_string_list",
        alias = "User",
        alias = "users",
        alias = "Users"
    )]
    pub user: Vec<String>,
    #[serde(default, alias = "Attrs")]
    pub attrs: Option<Value>,
    #[serde(default, alias = "VlessRoute")]
    pub vless_route: Option<Value>,
    #[serde(default, flatten)]
    pub extra_fields: HashMap<String, Value>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BalancerConfig {
    pub tag: String,
    #[serde(default, deserialize_with = "deserialize_string_list")]
    pub selector: Vec<String>,
    #[serde(default)]
    pub fallback_tag: Option<String>,
    #[serde(default)]
    pub strategy: Option<BalancerStrategy>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BalancerStrategy {
    #[serde(rename = "type")]
    pub strategy_type: String,
    #[serde(default)]
    pub settings: Option<BalancerStrategySettings>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BalancerStrategySettings {
    #[serde(default)]
    pub costs: Vec<BalancerCostEntry>,
    #[serde(default, rename = "maxRTT")]
    pub max_rtt: Option<String>,
    #[serde(default)]
    pub expected: Option<usize>,
    #[serde(default)]
    pub tolerance: Option<f64>,
    #[serde(default, deserialize_with = "deserialize_string_list")]
    pub baselines: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BalancerCostEntry {
    #[serde(default, rename = "match")]
    pub pattern: String,
    #[serde(default)]
    pub value: f64,
    #[serde(default)]
    pub regexp: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsConfig {
    #[serde(default)]
    pub hosts: HashMap<String, Value>,
    #[serde(default)]
    pub servers: Vec<Value>,
    #[serde(default)]
    pub query_strategy: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservatoryConfig {
    #[serde(default, deserialize_with = "deserialize_string_list")]
    pub subject_selector: Vec<String>,
    #[serde(default)]
    pub probe_url: Option<String>,
    #[serde(default)]
    pub probe_interval: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BurstObservatoryConfig {
    #[serde(default, deserialize_with = "deserialize_string_list")]
    pub subject_selector: Vec<String>,
    #[serde(default)]
    pub ping_config: Option<BurstPingConfig>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BurstPingConfig {
    #[serde(default)]
    pub destination: Option<String>,
    #[serde(default)]
    pub connectivity: Option<String>,
    #[serde(default)]
    pub interval: Option<String>,
    #[serde(default)]
    pub sampling: Option<usize>,
    #[serde(default)]
    pub timeout: Option<String>,
    #[serde(default)]
    pub http_method: Option<String>,
}

/// Map an ASCII case-insensitive Xray structural JSON key to its canonical `camelCase` form.
pub fn canonical_xray_key(raw: &str) -> Option<&'static str> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 48 || !raw.is_ascii() {
        return None;
    }
    let mut lower_buf = [0u8; 48];
    for (i, &b) in bytes.iter().enumerate() {
        lower_buf[i] = b.to_ascii_lowercase();
    }
    // Safe: `raw.is_ascii()` guarantees lowercased bytes are valid UTF-8.
    let lower = std::str::from_utf8(&lower_buf[..bytes.len()]).ok()?;

    let canon = match lower {
        // Root sections & log
        "inbounds" => "inbounds",
        "outbounds" => "outbounds",
        "routing" => "routing",
        "dns" => "dns",
        "observatory" => "observatory",
        "burstobservatory" | "burst_observatory" => "burstObservatory",
        "stats" => "stats",
        "policy" => "policy",
        "env" => "env",
        "log" => "log",
        "loglevel" => "loglevel",
        // Routing, rules & balancers
        "rules" => "rules",
        "balancers" => "balancers",
        "domainstrategy" => "domainStrategy",
        "domainmatcher" | "domain_matcher" => "domainMatcher",
        "type" => "type",
        "domain" => "domain",
        "domains" => "domains",
        "ip" => "ip",
        "ips" => "ips",
        "source" => "source",
        "sourceip" => "sourceIP",
        "sourcecidr" => "sourceCIDR",
        "sourceport" => "sourcePort",
        "inboundtag" => "inboundTag",
        "outboundtag" => "outboundTag",
        "balancertag" => "balancerTag",
        "ruletag" | "rule_tag" => "ruleTag",
        "process" => "process",
        "processes" => "processes",
        "localos" => "localOS",
        "user" => "user",
        "users" => "users",
        "attrs" => "attrs",
        "vlessroute" => "vlessRoute",
        "webhook" => "webhook",
        "selector" => "selector",
        "fallbacktag" => "fallbackTag",
        "strategy" => "strategy",
        "costs" => "costs",
        "match" => "match",
        "value" => "value",
        "regexp" => "regexp",
        "maxrtt" => "maxRTT",
        "expected" => "expected",
        "tolerance" => "tolerance",
        "baselines" => "baselines",
        // DNS
        "hosts" => "hosts",
        "servers" => "servers",
        "querystrategy" => "queryStrategy",
        "clientip" => "clientIp",
        "disablecache" => "disableCache",
        "disablefallback" => "disableFallback",
        "disablefallbackifmatch" => "disableFallbackIfMatch",
        "expectedips" => "expectedIPs",
        "expectips" => "expectIPs",
        "unexpectedips" => "unexpectedIPs",
        "skipfallback" => "skipFallback",
        "finalquery" => "finalQuery",
        "timeoutms" => "timeoutMs",
        // Inbound / Outbound / Sniffing / Mux
        "tag" => "tag",
        "protocol" => "protocol",
        "protocols" => "protocols",
        "listen" => "listen",
        "port" => "port",
        "settings" => "settings",
        "sniffing" => "sniffing",
        "enabled" => "enabled",
        "destoverride" => "destOverride",
        "routeonly" => "routeOnly",
        "domainsexcluded" => "domainsExcluded",
        "metadataonly" => "metadataOnly",
        "mux" => "mux",
        "concurrency" => "concurrency",
        // Outbound & inbound protocol settings
        "vnext" => "vnext",
        "address" => "address",
        "id" => "id",
        "flow" => "flow",
        "encryption" => "encryption",
        "decryption" => "decryption",
        "fallbacks" => "fallbacks",
        "alterid" => "alterId",
        "level" => "level",
        "email" => "email",
        "cipher" => "cipher",
        "sni" => "sni",
        "allowinsecure" => "allowInsecure",
        "mtu" => "mtu",
        "testseed" => "testseed",
        "method" => "method",
        "targetstrategy" => "targetStrategy",
        "redirect" => "redirect",
        "response" => "response",
        "customresponsedata" => "customResponseData",
        "rewritenetwork" => "rewriteNetwork",
        "rewriteaddress" => "rewriteAddress",
        "rewriteport" => "rewritePort",
        "nonipquery" => "nonIPQuery",
        "accounts" => "accounts",
        "pass" => "pass",
        // StreamSettings & transports
        "streamsettings" => "streamSettings",
        "network" => "network",
        "security" => "security",
        "tlssettings" => "tlsSettings",
        "servername" => "serverName",
        "servernames" => "serverNames",
        "alpn" => "alpn",
        "fingerprint" => "fingerprint",
        "pinnedpeercertsha256" => "pinnedPeerCertSha256",
        "verifypeercertbyname" => "verifyPeerCertByName",
        "realitysettings" => "realitySettings",
        "publickey" => "publicKey",
        "privatekey" => "privateKey",
        "password" => "password",
        "shortid" => "shortId",
        "shortids" => "shortIds",
        "spiderx" => "spiderX",
        "mldsa65verify" => "mldsa65Verify",
        "wssettings" => "wsSettings",
        "path" => "path",
        "host" => "host",
        "headers" => "headers",
        "maxearlydata" => "maxEarlyData",
        "earlydataheadername" => "earlyDataHeaderName",
        "grpcsettings" => "grpcSettings",
        "servicename" => "serviceName",
        "authority" => "authority",
        "multimode" => "multiMode",
        "useragent" => "userAgent",
        "xhttpsettings" => "xhttpSettings",
        "splithttpsettings" => "splithttpSettings",
        "mode" => "mode",
        "extra" => "extra",
        "xmux" => "xmux",
        "downloadsettings" => "downloadSettings",
        "maxconnections" => "maxConnections",
        "maxconcurrency" => "maxConcurrency",
        "cmaxreusetimes" => "cMaxReuseTimes",
        "hmaxrequesttimes" => "hMaxRequestTimes",
        "hmaxreusablesecs" => "hMaxReusableSecs",
        "hkeepaliveperiod" => "hKeepAlivePeriod",
        "xpaddingbytes" => "xPaddingBytes",
        "xpaddingobfsmode" => "xPaddingObfsMode",
        "xpaddingplacement" => "xPaddingPlacement",
        "xpaddingheader" => "xPaddingHeader",
        "xpaddingkey" => "xPaddingKey",
        "xpaddingmethod" => "xPaddingMethod",
        "uplinkhttpmethod" => "uplinkHTTPMethod",
        "nogrpcheader" => "noGRPCHeader",
        "uplinkdataplacement" => "uplinkDataPlacement",
        "uplinkdatakey" => "uplinkDataKey",
        "scmaxeachpostbytes" => "scMaxEachPostBytes",
        "uplinkchunksize" => "uplinkChunkSize",
        "scminpostsintervalms" => "scMinPostsIntervalMs",
        "sessionidplacement" => "sessionIDPlacement",
        "sessionidkey" => "sessionIDKey",
        "seqplacement" => "seqPlacement",
        "seqkey" => "seqKey",
        // Hysteria2, FinalMask, QuicParams & Sockopt
        "hysteriasettings" => "hysteriaSettings",
        "version" => "version",
        "auth" => "auth",
        "up" => "up",
        "down" => "down",
        "udphop" => "udphop",
        "finalmask" => "finalmask",
        "tcp" => "tcp",
        "udp" => "udp",
        "quicparams" => "quicParams",
        "congestion" => "congestion",
        "brutalup" => "brutalUp",
        "brutaldown" => "brutalDown",
        "bbrprofile" => "bbrProfile",
        "keepaliveperiod" => "keepAlivePeriod",
        "maxidletimeout" => "maxIdleTimeout",
        "initstreamreceivewindow" => "initStreamReceiveWindow",
        "maxstreamreceivewindow" => "maxStreamReceiveWindow",
        "initconnectionreceivewindow" | "initconnreceivewindow" => "initConnectionReceiveWindow",
        "maxconnectionreceivewindow" | "maxconnreceivewindow" => "maxConnectionReceiveWindow",
        "maxincomingstreams" => "maxIncomingStreams",
        "disablepathmtudiscovery" => "disablePathMTUDiscovery",
        "sockopt" => "sockopt",
        "dialerproxy" => "dialerProxy",
        "tcpfastopen" => "tcpFastOpen",
        "tcpnodelay" => "tcpNoDelay",
        "interface" => "interface",
        "from" => "from",
        "to" => "to",
        "packets" => "packets",
        "lengths" => "lengths",
        "length" => "length",
        "delays" => "delays",
        "delay" => "delay",
        "intervals" => "intervals",
        "maxsplit" => "maxSplit",
        "psk" => "psk",
        "ports" => "ports",
        "remoteports" => "remotePorts",
        "remoteips" => "remoteIPs",
        "clients" => "clients",
        "client" => "client",
        "server" => "server",
        "packet" => "packet",
        "rand" => "rand",
        "randrange" => "randRange",
        "reuse" => "reuse",
        "transform" => "transform",
        "capture" => "capture",
        "save" => "save",
        "op" => "op",
        "args" => "args",
        "bytes" => "bytes",
        "u64" => "u64",
        "metadata" => "metadata",
        // Observatory & BurstObservatory
        "subjectselector" => "subjectSelector",
        "probeurl" => "probeUrl",
        "probeinterval" => "probeInterval",
        "pingconfig" => "pingConfig",
        "destination" => "destination",
        "connectivity" => "connectivity",
        "interval" => "interval",
        "sampling" => "sampling",
        "timeout" => "timeout",
        "httpmethod" => "httpMethod",
        _ => return None,
    };

    Some(canon)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyCanonScope {
    Root,
    Dns,
    General,
}

fn should_preserve_child_map_keys(scope: KeyCanonScope, canonical_key: &str) -> bool {
    match canonical_key {
        // User environment dictionary (`"xray.location.asset"`, `"xray.tun.fd"`, etc.)
        "env" if scope == KeyCanonScope::Root => true,
        // `dns.hosts` keys are domain names and `ext:filter.dat:*` patterns
        "hosts" if scope == KeyCanonScope::Dns => true,
        // HTTP headers (`wsSettings.headers`, `xhttpSettings.headers`, `extra.headers`)
        "headers" => true,
        // HTTP/2 routing rule attribute match dictionary (`":method"`, etc.)
        "attrs" => true,
        _ => false,
    }
}

fn next_scope_for_child(scope: KeyCanonScope, canonical_key: &str) -> KeyCanonScope {
    if scope == KeyCanonScope::Root && canonical_key == "dns" {
        KeyCanonScope::Dns
    } else {
        KeyCanonScope::General
    }
}

/// Strip Xray-style JSON comments (`// ...`, `# ...`, and `/* ... */`) outside string literals
/// while preserving string contents verbatim and keeping line numbers intact.
///
/// Returns `Cow::Borrowed(raw)` without allocating whenever no comments occur outside strings.
pub fn strip_json_comments(raw: &str) -> Cow<'_, str> {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    if !bytes.contains(&b'/') && !bytes.contains(&b'#') {
        return Cow::Borrowed(raw);
    }

    let mut out: Option<String> = None;
    let mut last_copied = 0usize;
    let mut i = 0usize;
    let mut in_string = false;

    while i < len {
        let b = bytes[i];
        if in_string {
            if b == b'\\' {
                if i + 1 < len && bytes[i + 1].is_ascii() {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }

        // Line comment: `// ...` or `# ...`
        if b == b'#' || (b == b'/' && i + 1 < len && bytes[i + 1] == b'/') {
            let buf = out.get_or_insert_with(|| String::with_capacity(len));
            buf.push_str(&raw[last_copied..i]);
            i += if b == b'#' { 1 } else { 2 };
            while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            last_copied = i;
            continue;
        }

        // Block comment: `/* ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let comment_start = i;
            let mut j = i + 2;
            let mut closed = false;
            while j + 1 < len {
                if bytes[j] == b'*' && bytes[j + 1] == b'/' {
                    j += 2;
                    closed = true;
                    break;
                }
                j += 1;
            }
            if closed {
                let buf = out.get_or_insert_with(|| String::with_capacity(len));
                buf.push_str(&raw[last_copied..comment_start]);
                let mut emitted_ws = false;
                for &cb in &bytes[comment_start..j] {
                    if cb == b'\n' {
                        buf.push('\n');
                        emitted_ws = true;
                    }
                }
                if !emitted_ws {
                    buf.push(' ');
                }
                i = j;
                last_copied = j;
                continue;
            }
            // Leave unclosed `/*` verbatim so downstream JSON parsing reports a clean syntax error.
            i += 2;
            continue;
        }

        i += 1;
    }

    match out {
        None => Cow::Borrowed(raw),
        Some(mut buf) => {
            buf.push_str(&raw[last_copied..]);
            Cow::Owned(buf)
        }
    }
}

/// Iteratively canonicalize Xray structural JSON keys to `camelCase` while leaving user-data
/// dictionaries (`env`, `dns.hosts`, `wsSettings.headers`, `xhttpSettings.headers`, `attrs`)
/// untouched. Safe for arbitrarily deep JSON trees on small mobile thread stacks (e.g. 128 KiB).
pub fn canonicalize_xray_json_keys(val: &mut Value) {
    let mut stack: Vec<(&mut Value, KeyCanonScope)> = vec![(val, KeyCanonScope::Root)];
    while let Some((cur, scope)) = stack.pop() {
        match cur {
            Value::Array(arr) => {
                for item in arr.iter_mut() {
                    stack.push((item, KeyCanonScope::General));
                }
            }
            Value::Object(map) => {
                let needs_rename = map
                    .keys()
                    .any(|k| matches!(canonical_xray_key(k), Some(canon) if canon != k));

                if needs_rename {
                    let old_entries: Vec<(String, Value)> =
                        std::mem::take(map).into_iter().collect();
                    let mut new_map = Map::with_capacity(old_entries.len());
                    let mut deferred: Vec<(&'static str, Value)> = Vec::new();

                    // Pass 1: preserve exact canonical keys (and unknown keys) first, matching Go `encoding/json`
                    // precedence where an exact-case struct field match wins over a folded match.
                    for (k, v) in old_entries {
                        match canonical_xray_key(&k) {
                            Some(canon) if canon == k => {
                                new_map.insert(k, v);
                            }
                            Some(canon) => {
                                deferred.push((canon, v));
                            }
                            None => {
                                new_map.insert(k, v);
                            }
                        }
                    }

                    // Pass 2: insert folded keys whose canonical target was not already present verbatim.
                    for (canon, v) in deferred {
                        if !new_map.contains_key(canon) {
                            new_map.insert(canon.to_owned(), v);
                        } else {
                            crate::drop_value_iterative(v);
                        }
                    }

                    *map = new_map;
                }

                for (k, child) in map.iter_mut() {
                    if !should_preserve_child_map_keys(scope, k) {
                        stack.push((child, next_scope_for_child(scope, k)));
                    }
                }
            }
            _ => {}
        }
    }
}

/// Maximum structural JSON bracket/brace nesting depth permitted across FFI requests and configs.
pub const MAX_JSON_NESTING_DEPTH: usize = 128;

/// Verify that a JSON string's structural `{` / `[` nesting depth outside string literals
/// does not exceed `max_depth`, preventing recursive `serde_json::Value` clone/drop stack
/// overflows on 128 KiB mobile threads before any heap tree is allocated.
pub fn check_json_nesting_depth(raw: &str, max_depth: usize) -> std::result::Result<(), String> {
    let bytes = raw.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if b == b'\\' {
                i = i.saturating_add(2);
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > max_depth {
                        return Err(format!(
                            "json nesting depth exceeds the maximum limit of {max_depth}"
                        ));
                    }
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
        i += 1;
    }
    Ok(())
}

/// Parse an Xray JSON configuration string with comment stripping, mobile-stack-safe
/// deserialization, and iterative case-insensitive key canonicalization.
pub fn parse_engine_config(raw_json: &str) -> std::result::Result<EngineConfig, String> {
    let stripped = strip_json_comments(raw_json);
    let trimmed = stripped.trim();
    if trimmed.is_empty() {
        return Err("Xray JSON is empty".into());
    }
    check_json_nesting_depth(trimmed, MAX_JSON_NESTING_DEPTH)?;
    let mut de = serde_json::Deserializer::from_str(trimmed);
    let mut val = Value::deserialize(serde_stacker::Deserializer::new(&mut de))
        .map_err(|e| format!("invalid config json: {e}"))?;
    if let Err(e) = de.end() {
        crate::drop_value_iterative(val);
        return Err(format!("invalid config json: {e}"));
    }
    canonicalize_xray_json_keys(&mut val);
    let res = EngineConfig::deserialize(serde_stacker::Deserializer::new(&val))
        .map_err(|e| format!("invalid config json: {e}"));
    crate::drop_value_iterative(val);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_reality_settings_both_public_key_and_password_coexist() {
        let dual: RealitySettings = serde_json::from_value(json!({
            "serverName": "example.org",
            "publicKey": "pbk-legacy",
            "password": "pbk-password",
            "shortId": "0102"
        }))
        .expect("must deserialize when both publicKey and password are present");
        assert_eq!(dual.effective_public_key(), "pbk-password");

        let empty_pw: RealitySettings = serde_json::from_value(json!({
            "publicKey": "pbk-only",
            "password": ""
        }))
        .unwrap();
        assert_eq!(empty_pw.effective_public_key(), "pbk-only");
    }

    #[test]
    fn test_extended_xhttp_routing_tls_sniffing_and_balancer_fields() {
        let xh: XhttpSettings = serde_json::from_value(json!({
            "path": "/x",
            "mode": "packet-up",
            "xmux": { "maxConcurrency": "16-32" },
            "downloadSettings": {
                "network": "xhttp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "dl.example.org",
                    "verifyPeerCertByName": "dl.example.org,*.example.org"
                }
            },
            "scMaxEachPostBytes": 1000000,
            "noGRPCHeader": true
        }))
        .expect("deserialize XhttpSettings with xmux, downloadSettings, root_extra");

        assert!(xh.xmux.is_some());
        assert_eq!(
            xh.download_settings
                .as_ref()
                .and_then(|d| d.tls_settings.as_ref())
                .and_then(|t| t.verify_peer_cert_by_name.as_deref()),
            Some("dl.example.org,*.example.org")
        );
        assert_eq!(
            xh.root_extra.get("scMaxEachPostBytes"),
            Some(&json!(1000000))
        );
        assert_eq!(xh.root_extra.get("noGRPCHeader"), Some(&json!(true)));

        let rule: RoutingRule = serde_json::from_value(json!({
            "type": "field",
            "process": ["Telegram"],
            "localOS": ["ios", "macos"],
            "sourceIP": ["10.0.0.0/8"],
            "sourcePort": "1024-65535",
            "user": ["u1"],
            "attrs": { ":method": "GET" },
            "vlessRoute": "1-10",
            "outboundTag": "proxy"
        }))
        .expect("deserialize extended RoutingRule");
        assert_eq!(rule.process, vec!["Telegram"]);
        assert_eq!(rule.local_os, vec!["ios", "macos"]);
        assert_eq!(rule.source, vec!["10.0.0.0/8"]);
        assert!(rule.source_port.is_some());
        assert_eq!(rule.user, vec!["u1"]);
        assert!(rule.attrs.is_some());
        assert!(rule.vless_route.is_some());
        assert!(rule.extra_fields.is_empty());

        let unknown_rule: RoutingRule = serde_json::from_value(json!({
            "type": "field",
            "ruleTag": "keep-metadata",
            "sourceCIDR": ["192.168.0.0/16"],
            "futureCondition": ["secret-filter"],
            "outboundTag": "direct"
        }))
        .expect("deserialize rule with extra_fields");
        assert_eq!(unknown_rule.rule_tag.as_deref(), Some("keep-metadata"));
        assert_eq!(unknown_rule.source, vec!["192.168.0.0/16"]);
        assert!(unknown_rule.extra_fields.contains_key("futureCondition"));

        let sniff: SniffingConfig = serde_json::from_value(json!({
            "enabled": true,
            "domainsExcluded": ["push.apple.com"],
            "metadataOnly": true
        }))
        .unwrap();
        assert_eq!(sniff.domains_excluded, vec!["push.apple.com"]);
        assert!(sniff.metadata_only);

        let bs: BalancerStrategySettings = serde_json::from_value(json!({
            "baselines": ["50ms", "200ms"]
        }))
        .unwrap();
        assert_eq!(bs.baselines, vec!["50ms", "200ms"]);
    }

    #[test]
    fn test_canonicalize_xray_json_keys_preserves_user_maps_and_normalizes_nested() {
        let mut raw = json!({
            "Env": {
                "xray.location.asset": "/var/assets",
                "Host": "must-stay-capitalized"
            },
            "DNS": {
                "Hosts": {
                    "Domain": "1.2.3.4",
                    "Host": "5.6.7.8",
                    "ext:filter.dat:safesearch-google": "forcesafesearch.google.com"
                },
                "Servers": [
                    { "Address": "https://1.1.1.1/dns-query", "Domains": ["geosite:ru"] }
                ]
            },
            "Outbounds": [
                {
                    "Tag": "proxy",
                    "Protocol": "vless",
                    "StreamSettings": {
                        "Network": "ws",
                        "Security": "reality",
                        "Sockopt": { "DialerProxy": "detour" },
                        "RealitySettings": {
                            "ServerName": "example.com",
                            "PublicKey": "pk",
                            "ShortId": "01"
                        },
                        "WsSettings": {
                            "Path": "/ws",
                            "Headers": {
                                "User-Agent": "CustomUA/1.0",
                                "Host": "cdn.example.com"
                            }
                        }
                    }
                }
            ],
            "Routing": {
                "DomainMatcher": "hybrid",
                "Rules": [
                    {
                        "Type": "field",
                        "ruletag": "content-filter",
                        "domainmatcher": "mph",
                        "Domain": "example.com",
                        "OutboundTag": "filter-block"
                    }
                ],
                "Balancers": [
                    {
                        "Tag": "auto",
                        "Selector": "node-"
                    }
                ]
            }
        });

        canonicalize_xray_json_keys(&mut raw);
        let cfg: EngineConfig = serde_json::from_value(raw).expect("deserialize canonicalized cfg");

        // User-data maps MUST keep their exact keys untouched:
        assert_eq!(
            cfg.env.get("xray.location.asset").map(String::as_str),
            Some("/var/assets")
        );
        assert_eq!(
            cfg.env.get("Host").map(String::as_str),
            Some("must-stay-capitalized")
        );
        let dns = cfg.dns.as_ref().expect("dns present");
        assert_eq!(dns.hosts.get("Domain"), Some(&json!("1.2.3.4")));
        assert_eq!(dns.hosts.get("Host"), Some(&json!("5.6.7.8")));
        assert_eq!(
            dns.hosts.get("ext:filter.dat:safesearch-google"),
            Some(&json!("forcesafesearch.google.com"))
        );
        assert_eq!(dns.servers[0]["address"], json!("https://1.1.1.1/dns-query"));
        assert_eq!(dns.servers[0]["domains"], json!(["geosite:ru"]));

        let ob = &cfg.outbounds[0];
        let ss = ob.stream_settings.as_ref().expect("streamSettings");
        assert_eq!(
            ss.sockopt.as_ref().and_then(|s| s.dialer_proxy.as_deref()),
            Some("detour")
        );
        assert_eq!(
            ss.reality_settings
                .as_ref()
                .map(|r| r.effective_public_key()),
            Some("pk")
        );
        let ws_hdrs = &ss.ws_settings.as_ref().expect("wsSettings").headers;
        assert_eq!(ws_hdrs.get("User-Agent").map(String::as_str), Some("CustomUA/1.0"));
        assert_eq!(ws_hdrs.get("Host").map(String::as_str), Some("cdn.example.com"));

        let routing = cfg.routing.as_ref().expect("routing");
        assert_eq!(routing.domain_matcher.as_deref(), Some("hybrid"));
        let r0 = &routing.rules[0];
        assert_eq!(r0.rule_tag.as_deref(), Some("content-filter"));
        assert_eq!(r0.domain_matcher.as_deref(), Some("mph"));
        assert_eq!(r0.domain, vec!["example.com"]);
        assert!(r0.extra_fields.is_empty());
        assert_eq!(routing.balancers[0].selector, vec!["node-"]);
    }

    #[test]
    fn test_string_list_and_quic_params_clamping() {
        let tls: TlsSettings = serde_json::from_value(json!({
            "serverName": "sni.example",
            "alpn": "h2, http/1.1"
        }))
        .unwrap();
        assert_eq!(tls.alpn, vec!["h2", "http/1.1"]);

        let catchall_bal: BalancerConfig = serde_json::from_value(json!({
            "tag": "all",
            "selector": [""]
        }))
        .unwrap();
        assert_eq!(catchall_bal.selector, vec![""]);

        let single_obs: ObservatoryConfig = serde_json::from_value(json!({
            "subjectSelector": "eu-"
        }))
        .unwrap();
        assert_eq!(single_obs.subject_selector, vec!["eu-"]);

        let qp: QuicParamsConfig = serde_json::from_value(json!({
            "congestion": "bbr",
            "bbrProfile": "aggressive",
            "brutalUp": "100 mbps",
            "brutalDown": 50000000,
            "keepAlivePeriod": 2,
            "maxIdleTimeout": 300,
            "maxStreamReceiveWindow": 67_108_864u64,
            "maxConnectionReceiveWindow": 134_217_728u64
        }))
        .unwrap();
        assert_eq!(qp.clamped_keep_alive_secs(), Some(5));
        assert_eq!(qp.clamped_max_idle_timeout_secs(), Some(120));
        assert_eq!(
            QuicParamsConfig::clamp_receive_windows_for_os(Some(&qp), 512 * 1024, 1536 * 1024, true),
            (2 * 1024 * 1024, 6 * 1024 * 1024)
        );
        assert_eq!(
            QuicParamsConfig::clamp_receive_windows_for_os(Some(&qp), 512 * 1024, 1536 * 1024, false),
            (8 * 1024 * 1024, 16 * 1024 * 1024)
        );
    }
}

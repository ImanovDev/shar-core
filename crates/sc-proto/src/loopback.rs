//! Loopback outbound handler (`protocol == "loopback"`, `is_ignored_for_health() == true`).
//! Re-routing is performed by `sc-router`; if execution ever reaches `LoopbackOutbound` directly
//! (e.g. due to a cyclic or unresolved loopback rule), it strictly fails closed without leaking direct traffic.

use std::sync::Arc;

use async_trait::async_trait;
use sc_types::config::OutboundConfig;
use sc_types::stats::OutboundTelemetry;
use sc_types::{BoxDatagram, BoxStream, DnsResolver, ScError, OutboundHandler, Result, TargetAddr};
use serde::Deserialize;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoopbackSettingsJson {
    #[serde(default)]
    inbound_tag: Option<String>,
}

pub struct LoopbackOutbound {
    tag: String,
    inbound_tag: Option<String>,
    telemetry: Arc<OutboundTelemetry>,
}

impl LoopbackOutbound {
    pub fn from_config(cfg: &OutboundConfig, _resolver: Arc<dyn DnsResolver>) -> Result<Self> {
        let parsed: LoopbackSettingsJson = if cfg.settings.is_null() {
            LoopbackSettingsJson::default()
        } else {
            serde_json::from_value(cfg.settings.clone())
                .map_err(|e| ScError::Config(format!("invalid loopback settings: {e}")))?
        };

        let tag = cfg.tag.clone().unwrap_or_else(|| "loopback".to_owned());
        let telemetry = Arc::new(OutboundTelemetry::new(tag.clone(), "loopback", true, false));

        Ok(Self {
            tag,
            inbound_tag: parsed.inbound_tag.filter(|s| !s.is_empty()),
            telemetry,
        })
    }

    pub fn inbound_tag(&self) -> Option<&str> {
        self.inbound_tag.as_deref()
    }
}

#[async_trait]
impl OutboundHandler for LoopbackOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol_name(&self) -> &str {
        "loopback"
    }

    fn is_ignored_for_health(&self) -> bool {
        true
    }

    fn telemetry(&self) -> &Arc<OutboundTelemetry> {
        &self.telemetry
    }

    async fn connect_stream(&self, _target: &TargetAddr) -> Result<BoxStream> {
        Err(ScError::Protocol("unresolved or cyclic loopback route".into()))
    }

    async fn connect_datagram(&self, _target: &TargetAddr) -> Result<BoxDatagram> {
        Err(ScError::Protocol("unresolved or cyclic loopback route".into()))
    }
}

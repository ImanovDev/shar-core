//! Blackhole / Block outbound handler: increments `blocked_count` on every blocked stream/datagram
//! and supports `"none"`, `"http"` (`403 Forbidden`), and `"custom"` responses.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use base64::Engine;
use bytes::Bytes;
use sc_types::config::OutboundConfig;
use sc_types::stats::OutboundTelemetry;
use sc_types::{
    AsyncStream, BoxDatagram, BoxStream, ScError, OutboundDatagram, OutboundHandler, Result,
    TargetAddr,
};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const HTTP_403_RESPONSE: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlackholeResponseJson {
    #[serde(default, rename = "type")]
    response_type: String,
    #[serde(default)]
    custom_response_data: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlackholeSettingsJson {
    #[serde(default)]
    response: Option<BlackholeResponseJson>,
}

struct BlackholeStream {
    response: Bytes,
    offset: usize,
}

impl AsyncRead for BlackholeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.response.len() && buf.remaining() > 0 {
            let rem = self.response.len() - self.offset;
            let n = buf.remaining().min(rem);
            buf.put_slice(&self.response[self.offset..self.offset + n]);
            self.offset += n;
        }
        // Once `offset == response.len()`, leaving `buf` unfilled signals clean EOF (`Ok(0)`).
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for BlackholeStream {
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

impl AsyncStream for BlackholeStream {}

struct BlackholeDatagram;

#[async_trait]
impl OutboundDatagram for BlackholeDatagram {
    async fn send_to(&self, _payload: &[u8], _target: &TargetAddr) -> Result<()> {
        Ok(())
    }

    async fn recv_from(&self, _buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        Err(ScError::Blocked)
    }
}

pub struct BlackholeOutbound {
    tag: String,
    protocol_label: String,
    response_bytes: Bytes,
    telemetry: Arc<OutboundTelemetry>,
}

impl BlackholeOutbound {
    pub fn from_config(cfg: &OutboundConfig) -> Result<Self> {
        let parsed: BlackholeSettingsJson = if cfg.settings.is_null() {
            BlackholeSettingsJson::default()
        } else {
            serde_json::from_value(cfg.settings.clone())
                .map_err(|e| ScError::Config(format!("invalid blackhole settings: {e}")))?
        };

        let response_bytes = match parsed.response {
            None => Bytes::new(),
            Some(resp) => match resp.response_type.trim().to_ascii_lowercase().as_str() {
                "" | "none" => Bytes::new(),
                "http" => Bytes::from_static(HTTP_403_RESPONSE),
                "custom" => {
                    let raw = base64::engine::general_purpose::STANDARD
                        .decode(resp.custom_response_data.trim())
                        .map_err(|e| {
                            ScError::Config(format!(
                                "failed to decode blackhole customResponseData: {e}"
                            ))
                        })?;
                    Bytes::from(raw)
                }
                other => {
                    return Err(ScError::Config(format!(
                        "unknown blackhole response type: {other}"
                    )));
                }
            },
        };

        let tag = cfg.tag.clone().unwrap_or_else(|| "block".to_owned());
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
            response_bytes,
            telemetry,
        })
    }
}

#[async_trait]
impl OutboundHandler for BlackholeOutbound {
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

    async fn connect_stream(&self, _target: &TargetAddr) -> Result<BoxStream> {
        self.telemetry.record_blocked();
        Ok(Box::new(BlackholeStream {
            response: self.response_bytes.clone(),
            offset: 0,
        }))
    }

    async fn connect_datagram(&self, _target: &TargetAddr) -> Result<BoxDatagram> {
        self.telemetry.record_blocked();
        Ok(Box::new(BlackholeDatagram))
    }
}

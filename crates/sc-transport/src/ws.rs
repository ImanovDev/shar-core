use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use base64::Engine;
use bytes::Bytes;
use futures::{Sink, Stream};
use sc_types::config::StreamSettings;
use sc_types::{AsyncStream, BoxStream, DnsResolver, ScError, ProxyDialer, Result, TargetAddr};
use http::header::{HeaderName, HeaderValue};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use url::Url;

const DEFAULT_CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36";
const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Clone)]
struct ResolvedWsParams {
    uri: String,
    host_header: String,
    headers: Vec<(HeaderName, HeaderValue)>,
    max_early_data: usize,
    early_data_header: HeaderName,
}

pub async fn connect_ws(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
) -> Result<BoxStream> {
    connect_ws_with_opts(server, stream_settings, resolver, None, 0).await
}

pub async fn connect_ws_with_opts(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
    proxy_dialer: Option<&Arc<dyn ProxyDialer>>,
    proxy_depth: u8,
) -> Result<BoxStream> {
    let params = resolve_ws_params(server, stream_settings)?;

    if params.max_early_data > 0 {
        return Ok(Box::new(DelayedWsStream::new(
            server.clone(),
            stream_settings.cloned(),
            resolver.clone(),
            proxy_dialer.cloned(),
            proxy_depth,
            params,
        )));
    }

    let ws_stream = dial_ws_once(
        server,
        stream_settings,
        resolver,
        proxy_dialer,
        proxy_depth,
        &params,
        None,
    )
    .await?;
    Ok(Box::new(WsStreamAdapter::new(ws_stream)))
}

fn resolve_ws_params(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
) -> Result<ResolvedWsParams> {
    let ws_cfg = stream_settings.and_then(|s| s.ws_settings.as_ref());
    let security = stream_settings
        .and_then(|s| s.security.as_deref())
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase();
    let is_tls = security == "tls";
    if security == "reality" {
        return Err(ScError::Config(
            "REALITY security is not supported with WebSocket transport".into(),
        ));
    }

    let raw_path = ws_cfg.and_then(|w| w.path.as_deref()).unwrap_or("/");
    let (normalized_path, path_ed) = extract_ws_path_and_ed(raw_path)?;

    let max_early_data = if path_ed > 0 {
        path_ed
    } else {
        ws_cfg.and_then(|w| w.max_early_data).unwrap_or(0)
    };

    let early_hdr_str = ws_cfg
        .and_then(|w| w.early_data_header_name.as_deref())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Sec-WebSocket-Protocol");
    let early_data_header = HeaderName::from_bytes(early_hdr_str.trim().as_bytes())
        .map_err(|e| ScError::Config(format!("invalid earlyDataHeaderName: {e}")))?;

    // Host resolution priority per Xray §3.2:
    // wsSettings.host -> wsSettings.headers["Host"] -> tlsSettings.serverName -> server.host_str()
    let mut header_host_override: Option<String> = None;
    let mut extra_headers: Vec<(HeaderName, HeaderValue)> = Vec::new();
    let mut has_user_agent = false;

    if let Some(w) = ws_cfg {
        for (k, v) in &w.headers {
            if k.eq_ignore_ascii_case("host") {
                if header_host_override.is_none() && !v.trim().is_empty() {
                    header_host_override = Some(v.trim().to_string());
                }
                continue;
            }
            if k.eq_ignore_ascii_case("user-agent") {
                has_user_agent = true;
            }
            let hname = HeaderName::from_bytes(k.trim().as_bytes())
                .map_err(|e| ScError::Config(format!("invalid ws header name '{k}': {e}")))?;
            let hval = HeaderValue::from_str(v)
                .map_err(|e| ScError::Config(format!("invalid ws header value for '{k}': {e}")))?;
            extra_headers.push((hname, hval));
        }
    }

    if !has_user_agent {
        extra_headers.push((
            http::header::USER_AGENT,
            HeaderValue::from_static(DEFAULT_CHROME_UA),
        ));
    }

    // Default browser `"ws"` fetch headers if not explicitly provided
    for (default_k, default_v) in [
        ("pragma", "no-cache"),
        ("cache-control", "no-cache"),
        ("accept", "*/*"),
        ("accept-language", "en-US,en;q=0.9"),
    ] {
        if !extra_headers.iter().any(|(k, _)| k.as_str() == default_k) {
            extra_headers.push((
                HeaderName::from_static(default_k),
                HeaderValue::from_static(default_v),
            ));
        }
    }

    let host_header = ws_cfg
        .and_then(|w| w.host.as_deref())
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string())
        .or(header_host_override)
        .or_else(|| {
            if is_tls {
                stream_settings
                    .and_then(|s| s.tls_settings.as_ref())
                    .and_then(|t| t.server_name.as_deref())
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| server.host_str());

    let scheme = if is_tls { "wss" } else { "ws" };
    let uri_host = match server.ip() {
        Some(std::net::IpAddr::V6(v6)) => format!("[{v6}]"),
        _ => server.host_str(),
    };
    let default_port = if is_tls { 443 } else { 80 };
    let authority = if server.port() == default_port {
        uri_host
    } else {
        format!("{uri_host}:{}", server.port())
    };
    let uri = format!("{scheme}://{authority}{normalized_path}");

    Ok(ResolvedWsParams {
        uri,
        host_header,
        headers: extra_headers,
        max_early_data,
        early_data_header,
    })
}

fn extract_ws_path_and_ed(raw_path: &str) -> Result<(String, usize)> {
    let with_slash = if raw_path.is_empty() {
        "/".to_string()
    } else if raw_path.starts_with('/') {
        raw_path.to_string()
    } else {
        format!("/{raw_path}")
    };

    let dummy_base = format!("http://localhost{with_slash}");
    let parsed = Url::parse(&dummy_base)
        .map_err(|e| ScError::Config(format!("invalid wsSettings.path '{raw_path}': {e}")))?;

    let mut ed_val = 0usize;
    let mut kept_pairs: Vec<(String, String)> = Vec::new();
    for (k, v) in parsed.query_pairs() {
        if k == "ed" && !v.is_empty() {
            ed_val = v.parse::<usize>().map_err(|_| {
                ScError::Config(format!("invalid ?ed= parameter in ws path: '{v}'"))
            })?;
        } else {
            kept_pairs.push((k.into_owned(), v.into_owned()));
        }
    }

    let mut clean_url = parsed;
    clean_url.set_query(None);
    if !kept_pairs.is_empty() {
        let mut qp = clean_url.query_pairs_mut();
        for (k, v) in &kept_pairs {
            qp.append_pair(k, v);
        }
    }

    let mut out = clean_url.path().to_string();
    if let Some(q) = clean_url.query()
        && !q.is_empty()
    {
        out.push('?');
        out.push_str(q);
    }
    Ok((out, ed_val))
}

async fn dial_ws_once(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
    proxy_dialer: Option<&Arc<dyn ProxyDialer>>,
    proxy_depth: u8,
    params: &ResolvedWsParams,
    early_data: Option<&[u8]>,
) -> Result<WebSocketStream<BoxStream>> {
    tokio::time::timeout(
        WS_CONNECT_TIMEOUT,
        dial_ws_once_inner(
            server,
            stream_settings,
            resolver,
            proxy_dialer,
            proxy_depth,
            params,
            early_data,
        ),
    )
    .await
    .map_err(|_| ScError::Timeout)?
}

async fn dial_ws_once_inner(
    server: &TargetAddr,
    stream_settings: Option<&StreamSettings>,
    resolver: &Arc<dyn DnsResolver>,
    proxy_dialer: Option<&Arc<dyn ProxyDialer>>,
    proxy_depth: u8,
    params: &ResolvedWsParams,
    early_data: Option<&[u8]>,
) -> Result<WebSocketStream<BoxStream>> {
    let transport = crate::connect_secured_tcp_with_opts(
        server,
        stream_settings,
        resolver,
        proxy_dialer,
        proxy_depth,
        Some(&["http/1.1"]),
        false,
    )
    .await?;

    let mut request = params
        .uri
        .as_str()
        .into_client_request()
        .map_err(|e| ScError::Config(format!("invalid WebSocket URI '{}': {e}", params.uri)))?;

    for (k, v) in &params.headers {
        request.headers_mut().insert(k.clone(), v.clone());
    }
    let host_val = HeaderValue::from_str(&params.host_header)
        .map_err(|e| ScError::Config(format!("invalid WebSocket Host header: {e}")))?;
    request.headers_mut().insert(http::header::HOST, host_val);

    if let Some(ed) = early_data
        && !ed.is_empty()
    {
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ed);
        let ed_val = HeaderValue::from_str(&encoded)
            .map_err(|e| ScError::Config(format!("invalid early data header value: {e}")))?;
        request
            .headers_mut()
            .insert(params.early_data_header.clone(), ed_val);
    }

    let (ws_stream, _resp) = tokio_tungstenite::client_async(request, transport)
        .await
        .map_err(|e| ScError::Protocol(format!("WebSocket handshake failed: {e}")))?;

    Ok(ws_stream)
}

// ============================================================================
// `WsStreamAdapter`: `WebSocketStream<BoxStream>` -> `AsyncStream`
// ============================================================================

struct WsInner {
    ws: WebSocketStream<BoxStream>,
    read_chunk: Bytes,
    pending_flush_len: Option<usize>,
    flushed_unreported_len: Option<usize>,
    closing: bool,
    eof: bool,
}

pub struct WsStreamAdapter {
    inner: Mutex<WsInner>,
}

impl WsStreamAdapter {
    fn new(ws: WebSocketStream<BoxStream>) -> Self {
        Self {
            inner: Mutex::new(WsInner {
                ws,
                read_chunk: Bytes::new(),
                pending_flush_len: None,
                flushed_unreported_len: None,
                closing: false,
                eof: false,
            }),
        }
    }
}

impl AsyncRead for WsStreamAdapter {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut st = self.inner.lock();
        loop {
            if !st.read_chunk.is_empty() {
                let take = buf.remaining().min(st.read_chunk.len());
                buf.put_slice(&st.read_chunk[..take]);
                let _ = st.read_chunk.split_to(take);
                return Poll::Ready(Ok(()));
            }
            if st.eof {
                return Poll::Ready(Ok(()));
            }

            match Pin::new(&mut st.ws).poll_next(cx) {
                Poll::Pending => {
                    // Flush any queued automatic Pong frames if ready.
                    let _ = Pin::new(&mut st.ws).poll_flush(cx);
                    return Poll::Pending;
                }
                Poll::Ready(None) => {
                    st.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(msg))) => match msg {
                    Message::Binary(b) => {
                        if b.is_empty() {
                            continue;
                        }
                        st.read_chunk = b;
                    }
                    Message::Text(t) => {
                        let b = Bytes::from(t);
                        if b.is_empty() {
                            continue;
                        }
                        st.read_chunk = b;
                    }
                    Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {
                        let _ = Pin::new(&mut st.ws).poll_flush(cx);
                        continue;
                    }
                    Message::Close(_) => {
                        st.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                },
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(ws_err_to_io(e)));
                }
            }
        }
    }
}

impl AsyncWrite for WsStreamAdapter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut st = self.inner.lock();
        if let Some(n) = st.flushed_unreported_len.take() {
            return Poll::Ready(Ok(n));
        }
        if let Some(flushed_len) = st.pending_flush_len {
            match Pin::new(&mut st.ws).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    st.pending_flush_len = None;
                    return Poll::Ready(Err(ws_err_to_io(e)));
                }
                Poll::Ready(Ok(())) => {
                    st.pending_flush_len = None;
                    return Poll::Ready(Ok(flushed_len));
                }
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        match Pin::new(&mut st.ws).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(ws_err_to_io(e))),
            Poll::Ready(Ok(())) => {}
        }

        let len = buf.len();
        if let Err(e) =
            Pin::new(&mut st.ws).start_send(Message::Binary(Bytes::copy_from_slice(buf)))
        {
            return Poll::Ready(Err(ws_err_to_io(e)));
        }

        match Pin::new(&mut st.ws).poll_flush(cx) {
            Poll::Pending => {
                st.pending_flush_len = Some(len);
                Poll::Pending
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(ws_err_to_io(e))),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(len)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.inner.lock();
        match Pin::new(&mut st.ws).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                st.pending_flush_len = None;
                st.flushed_unreported_len = None;
                Poll::Ready(Err(ws_err_to_io(e)))
            }
            Poll::Ready(Ok(())) => {
                if let Some(n) = st.pending_flush_len.take() {
                    st.flushed_unreported_len = Some(n);
                }
                Poll::Ready(Ok(()))
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.inner.lock();
        if !st.closing
            && let Poll::Ready(Ok(())) = Pin::new(&mut st.ws).poll_ready(cx)
        {
            let _ = Pin::new(&mut st.ws).start_send(Message::Close(None));
            st.closing = true;
        }
        match Pin::new(&mut st.ws).poll_close(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(ws_err_to_io(e))),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncStream for WsStreamAdapter {}

fn ws_err_to_io(err: tokio_tungstenite::tungstenite::Error) -> io::Error {
    match err {
        tokio_tungstenite::tungstenite::Error::Io(io_err) => io_err,
        tokio_tungstenite::tungstenite::Error::ConnectionClosed
        | tokio_tungstenite::tungstenite::Error::AlreadyClosed => {
            io::Error::new(io::ErrorKind::ConnectionAborted, err.to_string())
        }
        other => io::Error::other(other.to_string()),
    }
}

// ============================================================================
// `DelayedWsStream` for `?ed=N` Early Data (`03-transports-finalmask.md` §3.3)
// ============================================================================

type DialWsFuture = Pin<Box<dyn Future<Output = Result<WebSocketStream<BoxStream>>> + Send>>;

struct IdleWsDial {
    server: TargetAddr,
    stream_settings: Option<StreamSettings>,
    resolver: Arc<dyn DnsResolver>,
    proxy_dialer: Option<Arc<dyn ProxyDialer>>,
    proxy_depth: u8,
    params: ResolvedWsParams,
}

enum DelayedState {
    Idle(Box<IdleWsDial>),
    Dialing {
        fut: DialWsFuture,
        early_consumed_len: Option<usize>,
    },
    Connected {
        adapter: Box<WsStreamAdapter>,
        pending_early_ack: Option<usize>,
    },
    Failed,
}

struct DelayedWsStream {
    state: Mutex<DelayedState>,
    read_waker: Mutex<Option<Waker>>,
}

impl DelayedWsStream {
    fn new(
        server: TargetAddr,
        stream_settings: Option<StreamSettings>,
        resolver: Arc<dyn DnsResolver>,
        proxy_dialer: Option<Arc<dyn ProxyDialer>>,
        proxy_depth: u8,
        params: ResolvedWsParams,
    ) -> Self {
        Self {
            state: Mutex::new(DelayedState::Idle(Box::new(IdleWsDial {
                server,
                stream_settings,
                resolver,
                proxy_dialer,
                proxy_depth,
                params,
            }))),
            read_waker: Mutex::new(None),
        }
    }

    fn wake_reader(&self) {
        if let Some(w) = self.read_waker.lock().take() {
            w.wake();
        }
    }
}

impl AsyncRead for DelayedWsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut st = self.state.lock();
        match &mut *st {
            DelayedState::Connected { adapter, .. } => Pin::new(&mut **adapter).poll_read(cx, buf),
            DelayedState::Failed => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "WebSocket early-data dial failed",
            ))),
            DelayedState::Idle(_) | DelayedState::Dialing { .. } => {
                *self.read_waker.lock() = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for DelayedWsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut st = self.state.lock();
            match &mut *st {
                DelayedState::Idle(_) => {
                    let DelayedState::Idle(idle) = std::mem::replace(&mut *st, DelayedState::Failed)
                    else {
                        unreachable!()
                    };
                    let IdleWsDial {
                        server,
                        stream_settings,
                        resolver,
                        proxy_dialer,
                        proxy_depth,
                        params,
                    } = *idle;

                    let (ed_payload, early_consumed_len) =
                        if !buf.is_empty() && buf.len() <= params.max_early_data {
                            (Some(buf.to_vec()), Some(buf.len()))
                        } else {
                            (None, None)
                        };

                    let fut: DialWsFuture = Box::pin(async move {
                        dial_ws_once(
                            &server,
                            stream_settings.as_ref(),
                            &resolver,
                            proxy_dialer.as_ref(),
                            proxy_depth,
                            &params,
                            ed_payload.as_deref(),
                        )
                        .await
                    });
                    *st = DelayedState::Dialing {
                        fut,
                        early_consumed_len,
                    };
                }
                DelayedState::Dialing {
                    fut,
                    early_consumed_len,
                } => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        *st = DelayedState::Failed;
                        drop(st);
                        self.wake_reader();
                        return Poll::Ready(Err(io::Error::other(e.to_string())));
                    }
                    Poll::Ready(Ok(ws_stream)) => {
                        let consumed = *early_consumed_len;
                        *st = DelayedState::Connected {
                            adapter: Box::new(WsStreamAdapter::new(ws_stream)),
                            pending_early_ack: None,
                        };
                        drop(st);
                        self.wake_reader();
                        if let Some(n) = consumed {
                            // Early data was already delivered inside `Sec-WebSocket-Protocol`!
                            return Poll::Ready(Ok(n));
                        }
                        // Otherwise (`buf.len() > max_early_data`), loop to send `buf` as a Binary frame!
                        continue;
                    }
                },
                DelayedState::Connected {
                    adapter,
                    pending_early_ack,
                } => {
                    if let Some(n) = pending_early_ack.take() {
                        // Handshake finished inside an earlier `poll_flush`: report consumed early-data
                        // bytes without sending `buf` a second time!
                        return Poll::Ready(Ok(n));
                    }
                    return Pin::new(&mut **adapter).poll_write(cx, buf);
                }
                DelayedState::Failed => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "WebSocket early-data dial failed",
                    )));
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.state.lock();
        match &mut *st {
            DelayedState::Connected { adapter, .. } => Pin::new(&mut **adapter).poll_flush(cx),
            DelayedState::Failed => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WebSocket early-data dial failed",
            ))),
            DelayedState::Idle(_) => Poll::Ready(Ok(())),
            DelayedState::Dialing {
                fut,
                early_consumed_len,
            } => match fut.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(e)) => {
                    *st = DelayedState::Failed;
                    drop(st);
                    self.wake_reader();
                    Poll::Ready(Err(io::Error::other(e.to_string())))
                }
                Poll::Ready(Ok(ws_stream)) => {
                    let pending_early_ack = *early_consumed_len;
                    *st = DelayedState::Connected {
                        adapter: Box::new(WsStreamAdapter::new(ws_stream)),
                        pending_early_ack,
                    };
                    drop(st);
                    self.wake_reader();
                    Poll::Ready(Ok(()))
                }
            },
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.state.lock();
        match &mut *st {
            DelayedState::Connected { adapter, .. } => Pin::new(&mut **adapter).poll_shutdown(cx),
            _ => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncStream for DelayedWsStream {}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{FutureExt, StreamExt};
    use futures::future::poll_fn;
    use sc_types::SystemDnsResolver;
    use sc_types::config::WsSettings;
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::handshake::server::{Request as WsReq, Response as WsResp};

    #[tokio::test]
    async fn test_delayed_ws_early_data_interleaved_poll_flush_no_duplicate() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let captured_proto = Arc::new(Mutex::new(String::new()));
            let cap_clone = captured_proto.clone();
            let mut ws_srv =
                tokio_tungstenite::accept_hdr_async(tcp, move |req: &WsReq, mut resp: WsResp| {
                    if let Some(p) = req.headers().get("sec-websocket-protocol") {
                        *cap_clone.lock() = p.to_str().unwrap_or("").to_string();
                        resp.headers_mut()
                            .insert("sec-websocket-protocol", p.clone());
                    }
                    Ok(resp)
                })
                .await
                .unwrap();

            // Read the ONLY subsequent Binary frame ("FOLLOW_UP") — early data MUST NOT be duplicated as a frame!
            let msg = ws_srv.next().await.unwrap().unwrap();
            let bin = match msg {
                Message::Binary(b) => b.to_vec(),
                other => panic!("expected Binary frame, got {other:?}"),
            };
            let proto_hdr = captured_proto.lock().clone();
            (proto_hdr, bin)
        });

        let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);
        let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        let ss = StreamSettings {
            network: Some("ws".into()),
            security: Some("none".into()),
            ws_settings: Some(WsSettings {
                path: Some("/ws?ed=2048".into()),
                host: Some("localhost".into()),
                headers: HashMap::new(),
                max_early_data: None,
                early_data_header_name: None,
            }),
            ..Default::default()
        };

        let mut ws_stream = connect_ws(&target, Some(&ss), &resolver).await.unwrap();
        let early = b"EARLY_HEADER_BYTES";

        // 1) Start `poll_write` once so `DelayedWsStream` enters `Dialing { early_consumed_len: Some(18) }`.
        let initial_poll = poll_fn(|cx| {
            let res = Pin::new(&mut *ws_stream).poll_write(cx, early);
            Poll::Ready(res)
        })
        .await;

        match initial_poll {
            Poll::Pending => {
                // 2) Drive the WS handshake to completion via `flush()` BEFORE calling `poll_write` again!
                ws_stream.flush().await.unwrap();
                // 3) Resumed `poll_write(early)` MUST return `Ok(18)` from `pending_early_ack` without sending a Binary frame!
                let n = poll_fn(|cx| Pin::new(&mut *ws_stream).poll_write(cx, early))
                    .await
                    .unwrap();
                assert_eq!(n, early.len());
            }
            Poll::Ready(res) => {
                assert_eq!(res.unwrap(), early.len());
            }
        }

        // 4) Now write follow-up payload -> this should be the FIRST Binary frame seen by the server!
        ws_stream.write_all(b"FOLLOW_UP").await.unwrap();
        ws_stream.flush().await.unwrap();

        let (proto_b64, first_frame) = srv_task.await.unwrap();
        let decoded_early = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(proto_b64)
            .unwrap();
        assert_eq!(decoded_early, early);
        assert_eq!(first_frame, b"FOLLOW_UP");
        let _ = FutureExt::now_or_never(ws_stream.shutdown());
    }
}

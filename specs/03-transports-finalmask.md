# `xray-core` v26.11.9 Wire & Config Specification for `shar-core`

Source baseline: `/private/tmp/xray-oracle/v26.11.9/xray-core/`.

---

## 0. Shared Primitives & Parsing Rules

### 0.1 `Int32Range` (`infra/conf/common.go`)
- Deserializes from either a JSON integer (`N` -> `From=N, To=N`) or a JSON string (`"A-B"` or `"N"` or `""`).
- `ParseRangeString`:
  - `""` -> `(0, 0)`
  - `"N"` or `"-N"` -> `(N, N)`
  - `"A-B"`, `"-A-B"`, `"-A--B"` -> `(left, right)`
- `ensureOrder()` swaps `From`/`To` if `From > To` (`From <= To` always holds after unmarshaling).

### 0.2 `crypto.RandBetween(from, to)` & `crypto.RandBytesBetween(b, from, to)` (`common/crypto/crypto.go`)
- `RandBetween(from, to)` samples uniformly on the **half-open** interval `[from, to)` when `to - from >= 2`, and returns `from` when `to - from <= 1` (swapping `from`/`to` if `from > to`).
  - Note: callers that want inclusive `[a, b]` pass `(a, b + 1)` (e.g. `udphop`, `noise` `<r>`/`<rc>`/`<rd>`); callers passing `(r.From, r.To)` directly (e.g. `splithttp` `RangeConfig.rand()`, `fragment`, `header-custom` delays) sample `[From, To)` (or `From` when `From == To` or `To == From + 1`).
- `RandBytesBetween(b, from, to)` fills `b` with random bytes and maps each byte into **closed** `[from, to]`:
  - If `from > to`, swap.
  - If `to - from == 255`, leave raw CSPRNG bytes (`0..=255`).
  - Otherwise `b[i] = from + b[i] % (to - from + 1)`.

### 0.3 `utils.TryDefaultHeadersWith(header, variant)` (`common/utils/browser.go`)
- If `header` has no `"User-Agent"` key, applies `"chrome"` masquerade + `variant` headers.
- If `"User-Agent"` is literally `"chrome"`, `"firefox"`, `"safari"`, `"edge"`, `"curl"`, or `"golang"`, replaces/sets headers for that browser + `variant`. Otherwise leaves `"User-Agent"` untouched and applies `variant` headers with `browser = ""`.
- `"chrome"` sets:
  - `User-Agent`: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/<N>.0.0.0 Safari/537.36` (where `<N>` starts at `144` as of 2026-01-13 + `(days - 35 - floor(r^2 * 105)) / 35`).
  - `Sec-CH-UA`: Chromium GREASEd brand list matching `<N>`.
  - `Sec-CH-UA-Mobile`: `?0`
  - `Sec-CH-UA-Platform`: `"Windows"`
  - `DNT`: `1`
  - `Accept-Language`: `en-US,en;q=0.9`
- Variant `"fetch"` (used by `splithttp`):
  - `Sec-Fetch-Mode: cors`, `Sec-Fetch-Dest: empty`, `Sec-Fetch-Site: same-origin`
  - If unset: `Priority` (`u=1, i` for chrome/edge; `u=4` for firefox; `u=3, i` for safari), `Cache-Control: no-cache`, `Pragma: no-cache`, `Accept: */*`.
- Variant `"ws"` (used by `websocket`):
  - `Sec-Fetch-Mode: websocket`, `Sec-Fetch-Dest: empty` (`websocket` for safari), `Sec-Fetch-Site: same-origin`
  - If unset: `Cache-Control: no-cache`, `Pragma: no-cache`, `Accept: */*`.

### 0.4 Stream Transport & Security Envelope (`infra/conf/transport_internet.go`)
- `streamSettings.network` (alias `method`): `"xhttp"` / `"splithttp"` -> `"splithttp"`, `"grpc"` -> `"grpc"`, `"ws"` / `"websocket"` -> `"websocket"`, `"raw"` / `"tcp"` -> `"tcp"`, etc.
- `streamSettings.security`: `""` / `"none"`, `"tls"`, `"reality"`.
  - `"reality"` is only valid for `network` in `{"tcp", "splithttp", "grpc"}`.
- `streamSettings.xhttpSettings` is an alias for `splithttpSettings` (takes precedence if both set).

---

## 1. XHTTP (`splithttp` / `xhttpSettings`)

### 1.1 JSON Schema & Defaults (`infra/conf/transport_internet.go`, `transport/internet/splithttp/config.go`)

Under `streamSettings.xhttpSettings` (or `splithttpSettings`):

| JSON Key | Type | Default | Notes / Validation |
|---|---|---|---|
| `host` | `string` | `""` | Overrides HTTP `Host` / `:authority`. Priority: `host` -> `tls.serverName` -> `reality.serverName` -> `dest.address`. |
| `path` | `string` | `"/"` | May contain `?query`. Normalized path gets leading `/`, plus trailing `/` if `sessionIDPlacement == "path"` or `seqPlacement == "path"` (except `stream-one` which does not append session/seq). |
| `mode` | `string` | `"auto"` | One of `"auto"`, `"packet-up"`, `"stream-up"`, `"stream-one"`. |
| `headers` | `map<string,string>` | `{}` | Must NOT contain `"host"` (case-insensitive); build fails if present. |
| `xPaddingBytes` | `Int32Range` | `100-1000` | If non-zero, both `From > 0` and `To > 0` required (`<= 0` fails). Zero `{0,0}` normalizes to `From=100, To=1000`. |
| `xPaddingObfsMode` | `bool` | `false` | When `false`, forces `queryInHeader` on `Referer` with key `x_padding` and method `repeat-x`. |
| `xPaddingKey` | `string` | `"x_padding"` | Used when `xPaddingObfsMode == true`. |
| `xPaddingHeader` | `string` | `"X-Padding"` | Used when `xPaddingObfsMode == true` and placement is `"header"` or `"queryInHeader"`. |
| `xPaddingPlacement` | `string` | `"queryInHeader"` | One of `"cookie"`, `"header"`, `"query"`, `"queryInHeader"`. |
| `xPaddingMethod` | `string` | `"repeat-x"` | One of `"repeat-x"`, `"tokenish"`. |
| `uplinkHTTPMethod` | `string` | `"POST"` | Uppercased. `"GET"` is only allowed when `mode == "packet-up"`. |
| `sessionIDPlacement` | `string` | `"path"` | One of `"path"`, `"cookie"`, `"header"`, `"query"`. |
| `sessionIDKey` | `string` | `""` -> `"x_session"` (`cookie`/`query`) or `"X-Session"` (`header`) | Ignored when placement is `"path"`. |
| `sessionIDTable` | `string` | `""` | Custom ASCII alphabet or preset name (`ALPHABET`, `Alphabet`, `BASE36`, `Base62`, `HEX`, `alphabet`, `base36`, `hex`, `number`). Requires `sessionIDLength.from > 0` and search space `sum_{k=from..to} |table|^k >= 2^31` (`2<<30`). |
| `sessionIDLength` | `Int32Range` | `0-0` | If `sessionIDTable == ""` or `length <= 0`, generates UUID v4 lowercase hyphenated (`36` ASCII chars). |
| `seqPlacement` | `string` | `"path"` | One of `"path"`, `"cookie"`, `"header"`, `"query"`. |
| `seqKey` | `string` | `""` -> `"x_seq"` (`cookie`/`query`) or `"X-Seq"` (`header`) | Ignored when placement is `"path"`. |
| `uplinkDataPlacement` | `string` | `"auto"` (normalized to `"body"` on client) | `"auto"`, `"body"`, `"cookie"`, `"header"`. (`"cookie"`/`"header"` only valid in `"packet-up"`). |
| `uplinkDataKey` | `string` | `"x_data"` (`cookie`) or `"X-Data"` (`auto`/`header`) | Chunked into `{key}-{i}` (header) or `{key}_{i}` (cookie). |
| `uplinkChunkSize` | `Int32Range` | cookie: `2048-3072`, header: `3000-4000`, else `scMaxEachPostBytes` | Minimum `From` clamped to `64` if specified `< 64`. |
| `noGRPCHeader` | `bool` | `false` | When `false`, `stream-up` and `stream-one` uplink requests set `Content-Type: application/grpc`. |
| `noSSEHeader` | `bool` | `false` | Server-side: suppresses `Content-Type: text/event-stream` on GET downlink / `stream-one` responses. |
| `scMaxEachPostBytes` | `Int32Range` | `1000000-1000000` | Must have `From > 0`. |
| `scMinPostsIntervalMs` | `Int32Range` | `30-30` | Minimum interval in ms between consecutive `packet-up` uplink requests. |
| `scMaxBufferedPosts` | `int64` | `30` | Server-side upload reorder queue capacity. |
| `scStreamUpServerSecs` | `Int32Range` | `20-80` | Server-side keepalive/padding interval on `stream-up` uplink response. |
| `serverMaxHeaderBytes` | `int32` | `8192` | Must be `>= 0`. |
| `xmux` | `XmuxConfig` | See below | If entire `xmux` struct is zero, defaults to: `maxConnections: 3-3`, `hMaxRequestTimes: 600-900`, `hMaxReusableSecs: 1800-3000`. |
| `downloadSettings` | `*StreamConfig` | `nil` | Separate stream settings for GET downlink. Disallowed in `"stream-one"` mode. |
| `h2Params` | `json.RawMessage` | `null` | Passed to server `http.Server.HTTP2`. |
| `extra` | `json.RawMessage` | `null` | If present, unmarshaled as `SplitHTTPConfig` and replaces all fields EXCEPT `host`, `path`, and `mode` (which are preserved from outer `xhttpSettings`). |

#### `xmux` Sub-object
| JSON Key | Type | Default (when `xmux` omitted) |
|---|---|---|
| `maxConcurrency` | `Int32Range` | `0-0` (mutually exclusive with `maxConnections.To > 0`) |
| `maxConnections` | `Int32Range` | `3-3` |
| `cMaxReuseTimes` | `Int32Range` | `0-0` |
| `hMaxRequestTimes` | `Int32Range` | `600-900` |
| `hMaxReusableSecs` | `Int32Range` | `1800-3000` |
| `hKeepAlivePeriod` | `int64` | `0` (seconds; for H2 `ReadIdleTimeout`, `0` -> `45s` (`ChromeH2KeepAlivePeriod`), `< 0` -> disabled `0`; for H3 `KeepAlivePeriod`, `0` -> `10s` (`QuicgoH3KeepAlivePeriod`)) |

---

### 1.2 Mode Resolution (`auto`) & HTTP Version Selection (`splithttp/dialer.go`)

#### Mode Resolution (`Dial`, lines 379–388)
When `mode` is `""` or `"auto"`:
1. Start with `mode = "packet-up"`.
2. If `realitySettings` (`realityConfig != nil`) is active:
   - `mode = "stream-one"` if `downloadSettings == nil`,
   - `mode = "stream-up"` if `downloadSettings != nil`.
*(Note: plain TCP, TLS, and HTTP/3 without REALITY all resolve `"auto"` to `"packet-up"`.)*

#### HTTP Version Selection (`decideHTTPVersion`, lines 125–142)
Evaluated independently for uplink (`streamSettings`) and downlink (`downloadSettings` if present):
1. If `realityConfig != nil` -> `"2"` (HTTP/2 over REALITY).
2. Else if `tlsConfig == nil` -> `"1.1"` (plaintext HTTP/1.1).
3. Else if `len(tlsConfig.NextProtocol) != 1` (e.g. `alpn` omitted or `["h2", "http/1.1"]`) -> `"2"` (HTTP/2 over TLS).
4. Else if `tlsConfig.NextProtocol[0] == "http/1.1"` -> `"1.1"` (HTTP/1.1 over TLS).
5. Else if `tlsConfig.NextProtocol[0] == "h3"` -> `"3"` (HTTP/3 over QUIC/UDP; `dest.Network` is forced to `UDP`).
6. Else -> `"2"`.

#### Transport Client Setup (`createHTTPClient`)
- **HTTP/3 (`"3"`)**:
  - Uses UDP socket (wrapped by `finalmask.DialUDP` if present) + QUIC (`quic-go` `Transport.DialEarly`) + `http3.Transport`.
  - Default `quicConfig`: `MaxIdleTimeout = 300s`, `KeepAlivePeriod = 10s` (or `xmux.hKeepAlivePeriod` if `> 0`), `MaxIncomingStreams = -1`, `ChromeParrot = !quicParams.disableChromeParrot` (when ChromeParrot is enabled, uses `ZeroLengthConnectionIDGenerator` on client), `DisablePathMTUDiscovery` (enabled if OS not Linux/Windows/Darwin).
  - Congestion control from `finalmask.quicParams.congestion`: `""` or `"bbr"` (default, `bbrProfile` default `"standard"`), `"reno"`, `"force-brutal"`.
- **HTTP/2 (`"2"`)**:
  - `http2.Transport` dialing TCP (via `finalmask.DialTCP` if present), then REALITY (`reality.UClient`) or TLS (`tls.UClient` if fingerprint set, else `tls.Client`).
  - `IdleConnTimeout = 300s`, `ReadIdleTimeout = 45s` (unless `xmux.hKeepAlivePeriod != 0`; `< 0` disables).
- **HTTP/1.1 (`"1.1"`)**:
  - `http.Transport` with `DisableKeepAlives: true` for streaming GET/POST (`OpenStream`).
  - For `packet-up` `PostPacket`: serializes the entire HTTP/1.1 request to bytes and writes directly onto a raw pooled `net.Conn` (`H1Conn` pool, keeping persistent keep-alive connections without reading pipelined responses until needed).

---

### 1.3 URL, Path, Session ID, Sequence Number & Metadata Placement

#### URL Construction (`Dial`, `GetNormalizedPath`, `GetNormalizedQuery`)
- `scheme`: `"https"` if `tlsConfig != nil || realityConfig != nil`, else `"http"`.
- `host`: `config.host` -> `tls.serverName` -> `reality.serverName` -> `dest.address`.
- `path`: split `config.path` on first `'?'` into `(p, q)`:
  - If `p == ""` or `p[0] != '/'`, prepend `'/'`.
  - If `sessionIDPlacement == "path"` or `seqPlacement == "path"`, append `'/'` if `p` does not end with `'/'`.
- `rawQuery`: `q` (empty if no `'?'`).

#### Session ID (`GenerateSessionID`)
- Generated once per `Dial` unless `mode == "stream-one"` (where `sessionId = ""`).
- Default: lowercase hyphenated UUID v4 (`xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx`, 36 bytes).
- If `sessionIDTable != ""` and `length = rand(sessionIDLength) > 0`: `length` bytes uniformly sampled from `sessionIDTable` (with `PredefinedTable` expansion).

#### Path & Metadata Placement (`ApplyMetaToRequest`)
- **`stream-one`**: URL path stays `GetNormalizedPath()` (no `sessionId`, no `seq`).
- **`stream-up` / `stream-down` (GET)**: `ApplyMetaToRequest(req, sessionId, "")`:
  - `sessionIDPlacement == "path"` -> appends `sessionId` to path: `/{normalizedPath}/{sessionId}` (single slash between segments).
  - `"query"` -> sets query param `{sessionIDKey}={sessionId}` (`x_session` by default).
  - `"header"` -> sets header `{sessionIDKey}: {sessionId}` (`X-Session` by default).
  - `"cookie"` -> adds cookie `{sessionIDKey}={sessionId}` (`x_session` by default).
- **`packet-up` (uplink packets)**: `ApplyMetaToRequest(req, sessionId, seqStr)`:
  - `seq` is a per-connection `uint64` starting at `0`, incremented by `1` for each uplink packet (`"0"`, `"1"`, `"2"`, ...).
  - With default `"path"` placements for both: URL path becomes `/{normalizedPath}/{sessionId}/{seq}` (if `normalizedPath` is `"/"`, this is `/{sessionId}/{seq}`).
  - Non-path placements use `seqKey` (`x_seq` for cookie/query, `X-Seq` for header).

---

### 1.4 `x-padding` Wire Algorithm (`xpadding.go`, `config.go`)

1. Length `L`: sampled per request via `RandBetween(xPaddingBytes.From, xPaddingBytes.To)` (default `[100, 1000)`, i.e. 100..999).
2. Placement & method:
   - If `xPaddingObfsMode == false` (default):
     - `placement = "queryInHeader"`, `header = "Referer"`, `key = "x_padding"`, `method = "repeat-x"`.
   - If `xPaddingObfsMode == true`:
     - Uses configured `xPaddingPlacement`, `xPaddingHeader`, `xPaddingKey`, `xPaddingMethod`.
3. Value generation (`GeneratePadding(method, L)`):
   - `"repeat-x"` (default): ASCII `'X'` repeated `L` times. (In HPACK/QPACK static Huffman table, `'X'` and `'Z'` have 8-bit codes, so wire Huffman length equals `L`).
   - `"tokenish"`:
     - `n = max(1, ceil(L / 0.8))` uniform CSPRNG chars from Base62 (`0-9A-Za-z`, rejection-sampled with `limit = 256 - (256 % 62) = 248`).
     - Loop up to 150 iterations computing `cur = hpack.HuffmanEncodeLength(s)` (sum of HPACK static Huffman bit lengths, `ceil(total_bits / 8)`):
       - If `|cur - L| <= 2`: return `s`.
       - If `cur < L`: append alternating `'X'`, `'Z'`.
       - If `cur > L` and `len(s) > 1`: drop last byte.
4. Wire attachment (`ApplyXPaddingToRequest`, applied **before** `ApplyMetaToRequest`!):
   - `"queryInHeader"` (default): parses `request.URL` (`RawURL` before `ApplyMetaToRequest` mutates path/query), sets `u.RawQuery = key + "=" + paddingValue` (note: replaces any query on that Referer URL), and sets header `header` to `u.String()`, e.g.:
     `Referer: https://example.com/path/?x_padding=XXXX...`
   - `"header"`: sets header `header: paddingValue`.
   - `"cookie"`: adds `Cookie: {key}={paddingValue}` (Go `http.Cookie{Name: key, Value: paddingValue, Path: "/"}` -> serialized as `Cookie: key=paddingValue` in `http.Request`).
   - `"query"`: sets query param `{key}={paddingValue}` on `req.URL`.

---

### 1.5 `packet-up` Batching, Body Limits, Payload Placement & `stream-down` Reading

#### `packet-up` Uplink (`dialer.go` lines 503–588)
- `maxUploadSize = scMaxEachPostBytes.rand()` (default `1_000_000` bytes).
- Writes from upper protocol go into `uploadWriter` -> buffered `pipe` with size limit `max(0, maxUploadSize - 2048)` (where `buf.Size = 2048`). `uploadWriter.Write(b)` splits `b` into `2048`-byte chunks and pushes them into the pipe so multiple small `Write()` calls batch together in the pipe while waiting for the previous POST's `WroteRequest` or `scMinPostsIntervalMs` timer.
- Sender goroutine loops:
  1. `remainder = uploadPipeReader.ReadMultiBuffer()` (drains all currently buffered bytes from the pipe).
  2. Splits `remainder` in slices of at most `maxUploadSize` bytes (`buf.SplitSize(remainder, maxUploadSize)`).
  3. For each `chunk`:
     - Assigns `seqStr = strconv.FormatInt(seq, 10)`, `seq += 1`.
     - If `scMinPostsIntervalMs.From > 0`: sleeps `RandBetween(From, To) * ms - time.Since(lastWrite)` if positive.
     - Updates `lastWrite = time.Now()`.
     - Rotates `xmux` client if `dynamicXmuxClient.LeftRequests.Add(-1) <= 0` or `time.Now() > UnreusableAt`.
     - Dispatches `PostPacket(ctx, requestURL, sessionId, seqStr, chunk)` in a goroutine, and **waits on `<-wroteRequest.Wait()`** (fires when HTTP request headers+body are written to the transport, or on error) before sending the next chunk—preserving strict pipelined ordering on the wire while allowing concurrent in-flight HTTP responses.
- Payload encoding (`FillPacketRequest`):
  - `uplinkDataPlacement == "body"` or `"auto"` (client treats `"auto"` as `"body"`): raw binary bytes in HTTP request body (`Content-Length: len(data)`), method `uplinkHTTPMethod` (default `POST`).
  - `uplinkDataPlacement == "header"`: encodes payload with `base64.RawURLEncoding` (no `=`), splits into chunks of `uplinkChunkSize.rand()` chars (default `3000-4000`), sets headers `{uplinkDataKey}-0`, `{uplinkDataKey}-1`, ...
  - `uplinkDataPlacement == "cookie"`: encodes payload with `base64.RawURLEncoding`, splits into chunks of `uplinkChunkSize.rand()` chars (default `2048-3072`), adds cookies `{uplinkDataKey}_0`, `{uplinkDataKey}_1`, ...
  - Server decodes `header` + `cookie` + `body` (concatenated in that order if server has `"auto"`), verifies `len(payload) <= scMaxEachPostBytes.To` (else `413`), and pushes `{Seq: seq, Payload: payload}` into a min-heap reorder queue (`uploadQueue`, capacity `scMaxBufferedPosts`, default `30`).

#### `stream-up` & `stream-one` Uplink (`OpenStream`)
- Method: `uplinkHTTPMethod` (default `"POST"`).
- Body: streaming `io.PipeReader` (`request.Body != nil`).
- If `!noGRPCHeader`: sets `Content-Type: application/grpc` (raw bytes directly in HTTP body; **no** 5-byte gRPC prefix or protobuf framing).
- Note: in `stream-one`, the single request carries both uplink body and downlink response body. In `stream-up`, uplink response body is discarded (`io.Copy(io.Discard, resp.Body)`); server may send periodic `'X'` keepalive bytes on it every `scStreamUpServerSecs` if `Referer != ""` or `xPaddingObfsMode` padding was accepted.

#### `stream-down` (GET Downlink)
- Opened via `OpenStream(ctx, requestURL2, sessionId, body=nil, uploadOnly=false)` -> HTTP `GET` with `FillStreamRequest` headers + padding + sessionId (no `seq`, no `Content-Type: application/grpc`).
- Server responds `200 OK` with `X-Accel-Buffering: no`, `Cache-Control: no-store`, and `Content-Type: text/event-stream` (unless `noSSEHeader: true`), flushing headers immediately.
- Client wraps `resp.Body` in `WaitReadCloser`; `Read()` blocks until `200 OK` headers arrive, then streams raw response body bytes directly to the upper layer (if status `!= 200`, `WaitReadCloser` is closed and `Read` returns `io.ErrClosedPipe`).

---

## 2. gRPC (`grpcSettings`)

### 2.1 JSON Schema & Defaults (`infra/conf/transport_internet.go`, `transport/internet/grpc/config.proto`)

Under `streamSettings.grpcSettings`:

| JSON Key | Type | Default | Notes |
|---|---|---|---|
| `authority` | `string` | `""` | HTTP/2 `:authority` override. |
| `serviceName` | `string` | `""` | Service/path template (see §2.2). |
| `multiMode` | `bool` | `false` | `false` -> `Tun` (`Hunk`); `true` -> `TunMulti` (`MultiHunk`). |
| `idle_timeout` | `int32` | `0` | Seconds; `<= 0` normalized to `0` (disables keepalive if both timeouts `0` and `permit_without_stream == false`). |
| `health_check_timeout` | `int32` | `0` | Seconds; `<= 0` normalized to `0`. |
| `permit_without_stream` | `bool` | `false` | HTTP/2 PING keepalive without active streams. |
| `initial_windows_size` | `int32` | `0` | HTTP/2 initial stream window size; `< 0` normalized to `0` (gRPC-Go default). |
| `user_agent` | `string` | `""` | `"chrome"` or `""` -> `utils.ChromeUA`; `"firefox"` -> `utils.FirefoxUA`; `"edge"` -> `utils.MSEdgeUA`; `"golang"` -> `""` (empty); any other string -> used verbatim. |

### 2.2 `serviceName` & `:path` Escaping (`transport/internet/grpc/config.go`)

Two modes based on whether `serviceName` starts with `'/'`:
1. **Standard (`!strings.HasPrefix(serviceName, "/")`)**:
   - `escapedService = url.PathEscape(serviceName)`
   - `streamName = "Tun"` (if `multiMode == false`) or `"TunMulti"` (if `multiMode == true`)
   - HTTP/2 `:path` = `"/" + escapedService + "/" + streamName`
   - Example: `"GunService"` -> `"/GunService/Tun"` (or `"/GunService/TunMulti"`). Note: `""` -> `"//Tun"`.
2. **Custom path (`strings.HasPrefix(serviceName, "/")`)**:
   - Let `lastIdx = strings.LastIndex(serviceName, "/")`; if `lastIdx < 1`, `lastIdx = 1`.
   - `rawService = serviceName[1:lastIdx]` (between leading `/` and final `/`).
   - Split `rawService` by `"/"`, apply `url.PathEscape` to each part, rejoin with `"/"` -> `escapedService`.
   - `endingPath = serviceName[strings.LastIndex(serviceName, "/")+1:]` (after final `/`), split on `"|"`:
     - If `!multiMode`: `streamName = url.PathEscape(parts[0])`.
     - If `multiMode`: if `len(parts) == 1` (client-only single path), `streamName = url.PathEscape(parts[0])`; else `streamName = url.PathEscape(parts[1])`.
   - HTTP/2 `:path` = `"/" + escapedService + "/" + streamName`.
   - Example: `"/a/b/c"` -> `escapedService = "a/b"`, `streamName = "c"`, `:path = "/a/b/c"`.

### 2.3 HTTP/2 Connection & Request Headers (`transport/internet/grpc/dial.go`)
- Underlying socket: TCP (via `finalmask.DialTCP` if configured, else `DialSystem`), then:
  - If `tls`: `tls.UClient` (if `fingerprint` set) or `tls.Client` (note: client uses `tlsConfig.GetTLSConfig(tls.WithDestination(dest))` without `WithNextProto`, so `NextProtos` defaults to `["h2", "http/1.1"]` unless set in `tlsSettings.alpn`; server sets `WithNextProto("h2")`).
  - If `reality`: `reality.UClient`.
- gRPC client passes `grpc.WithTransportCredentials(insecure.NewCredentials())` over that already-encrypted `net.Conn`.
- `:authority` priority:
  1. `grpcSettings.authority` (if non-empty)
  2. `tlsSettings.serverName` (if `tlsConfig != nil` and non-empty)
  3. `dest.address` (if `realityConfig == nil` and `dest.address` is a domain)
  4. `""` otherwise.
- Request headers sent by gRPC-Go `NewStream` on HTTP/2 `POST`:
  - `:method: POST`
  - `:path: /{escapedService}/{streamName}`
  - `:authority: {authority}`
  - `content-type: application/grpc`
  - `te: trailers`
  - `user-agent`: overridden via `setUserAgent` (reflection on `dopts.copts.UserAgent` so `grpc-go/<ver>` suffix is **NOT** appended). When `user_agent` is `""` or `"chrome"`, sends bare `ChromeUA`; when `"golang"`, `UserAgent` is `""`.

### 2.4 Wire Framing (`encoding/stream.proto`, `encoding/hunkconn.go`, `encoding/multiconn.go`)
Standard gRPC Length-Prefixed-Message framing (uncompressed) over the HTTP/2 DATA stream:
- **5-byte gRPC frame header**:
  - Byte `0`: `0x00` (Compressed-Flag = 0)
  - Bytes `1..4`: `u32` big-endian length `N` of the serialized protobuf message.
- **`multiMode == false` (`Hunk`)**:
  - Protobuf schema: `message Hunk { bytes data = 1; }`
  - For each `Write(buf)` (if `buf` is written):
    - Tag byte: `(1 << 3) | 2` = `0x0a` (field 1, wire type 2 = length-delimited)
    - Length prefix: unsigned LEB128 varint of `len(buf)`
    - Payload: `buf` raw bytes (`len(buf)` bytes)
    - So gRPC frame `N = 1 + varint_len(len(buf)) + len(buf)`.
    - Note: if `len(buf) == 0`, proto3 omits empty `bytes` field, so `N = 0` (`[0x00, 0x00, 0x00, 0x00, 0x00]`).
- **`multiMode == true` (`MultiHunk`)**:
  - Protobuf schema: `message MultiHunk { repeated bytes data = 1; }`
  - For each `WriteMultiBuffer(mb)`:
    - Filters `b` in `mb` with `b.Len() > 0`.
    - Concatenates `[0x0a, varint(b.Len()), b.Bytes()...]` for each non-empty buffer `b`.
    - Wraps the concatenated bytes in the 5-byte `[0x00, u32_be(N)]` gRPC frame header.
- **Read path**:
  - Reads gRPC frames from HTTP/2 DATA stream, decodes `Hunk` / `MultiHunk` protobuf, buffers `hunk.Data` slices and returns bytes sequentially to `Read()` / `ReadMultiBuffer()`. `io.EOF` on `Recv()` returns `io.EOF`.

---

## 3. WebSocket (`wsSettings`)

### 3.1 JSON Schema & `?ed=<N>` Extraction (`infra/conf/transport_internet.go`, `transport/internet/websocket/config.go`)

Under `streamSettings.wsSettings`:

| JSON Key | Type | Default | Notes |
|---|---|---|---|
| `host` | `string` | `""` | HTTP `Host` header override. |
| `path` | `string` | `"/"` | May contain `?ed=<N>` (see below). Normalized: `""` -> `"/"`, missing leading `'/'` -> `'/' + path`. |
| `headers` | `map<string,string>` | `{}` | Custom HTTP headers. If `"host"` (case-insensitive) is present here: promoted to `host` if `host == ""`, and deleted from `headers` (deprecated). |
| `acceptProxyProtocol` | `bool` | `false` | Server-side PROXY protocol support. |
| `heartbeatPeriod` | `uint32` | `0` | Seconds (`0` = disabled). When non-zero, spawns loop sleeping `heartbeatPeriod` seconds then sending WebSocket `Ping` (`0x9`, empty payload). |

#### `?ed=<N>` Early Data Extraction (`WebSocketConfig.Build()`, lines 630–640)
1. Parse `c.Path` with `url.Parse`.
2. If query param `"ed"` is non-empty:
   - Parse integer `Ed, _ := strconv.Atoi(q.Get("ed"))` -> stored as `uint32(Ed)` (`config.Ed`).
   - Delete `"ed"` from query (`q.Del("ed")`), re-encode `u.RawQuery = q.Encode()`, update `path = u.String()`.
   - E.g. `"/ws?ed=2048"` -> `config.Path = "/ws"`, `config.Ed = 2048`. `"/ws?foo=1&ed=2048"` -> `config.Path = "/ws?foo=1"`, `config.Ed = 2048`.

### 3.2 Handshake, Headers & TLS (`transport/internet/websocket/dialer.go`)
- Underlying dial: TCP via `finalmask.DialTCP` (if present) or `DialSystem`.
- If `tlsConfig != nil`:
  - Scheme `"wss"`, `tlsConfig = tConfig.GetTLSConfig(tls.WithDestination(dest), tls.WithNextProto("http/1.1"))` (sets ALPN to `["http/1.1"]` only if `tlsSettings.alpn` was empty).
  - If `fingerprint` is set, calls `cn.WebsocketHandshakeContext(ctx)` and `cn.VerifyHostname(tlsConfig.ServerName)` unless `InsecureSkipVerify`.
- Request URI: `ws://` or `wss://` + `destHost` (`dest.address` + `":" + dest.port` unless default port 80/443) + `GetNormalizedPath()`.
- Request Headers (`GetRequestHeader` + `Dial`):
  1. Custom `headers` from `wsSettings.headers`.
  2. `utils.TryDefaultHeadersWith(header, "ws")`.
  3. `Host` header (overwrites any `Host` from `headers`):
     - `wsSettings.host` -> `tlsConfig.ServerName` -> `dest.address`.
  4. If `ed != nil` (early data bytes present):
     - `Sec-WebSocket-Protocol: <base64.RawURLEncoding.EncodeToString(ed)>`
     - `RawURLEncoding` = RFC 4648 URL-safe alphabet (`A-Z`, `a-z`, `0-9`, `-`, `_`) with **no `=` padding**.
     - *(Note: server `hub.go` accepts `+`/`/`/`=` as well via replacer, and echoes back the exact `Sec-WebSocket-Protocol` header in the `101 Switching Protocols` response).*

### 3.3 Early Data (`ed > 0`) & Frame Behavior (`dialer.go`, `connection.go`)
- If `config.Ed == 0`: dials WebSocket immediately during `Dial()`.
- If `config.Ed > 0`: returns `delayDialConn` immediately without opening TCP/WS yet:
  - `Read()` blocks until the first `Write()` completes dialing (`<-d.dialed`).
  - First `Write(b)`:
    - If `len(b) <= int(config.Ed)`: sets `ed = b`, dials WebSocket with `Sec-WebSocket-Protocol` carrying `ed`, signals `d.dialed`, and **returns `len(b), nil` without sending a WebSocket data frame** (the early data was already delivered in the HTTP Upgrade header!).
    - If `len(b) > int(config.Ed)`: sets `ed = nil` (no `Sec-WebSocket-Protocol` header), dials WebSocket, signals `d.dialed`, and writes `b` as a WebSocket Binary message frame.
- Data framing (`connection.go`):
  - Every `Write(b)` / `WriteMultiBuffer(mb)` (compacted) sends a single RFC 6455 **Binary** (`opcode = 0x2`) WebSocket message (client-masked).
  - `Read(b)` reads across WebSocket message readers seamlessly; on `CloseNormalClosure (1000)` or `CloseNoStatusReceived (1005)` returns `io.EOF`.
  - `Close()` attempts to send a Close frame (`status = 1000`, 5s write deadline) then closes the socket.

---

## 4. `finalmask` (`streamSettings.finalmask`)

### 4.1 JSON Schema & Mask Registry (`infra/conf/transport_finalmask.go`)

```json
"finalmask": {
  "tcp": [ { "type": "<name>", "settings": { ... } } ],
  "udp": [ { "type": "<name>", "settings": { ... } } ],
  "quicParams": { ... }
}
```
If `"settings"` is omitted or null, it defaults to `{}`.

#### Registered `"type"` Values
- **`finalmask.tcp`**: `"filter"`, `"header-custom"`, `"fragment"`, `"sudoku"`, `"xmc"`
- **`finalmask.udp`**: `"filter"`, `"header-custom"`, `"mkcp-legacy"`, `"noise"`, `"salamander"`, `"sudoku"`, `"xdns"`, `"xicmp"`, `"realm"`, `"udphop"`

### 4.2 Composition Order: Outer vs. Inner (`finalmask/finalmask.go`, `memory_settings.go`)

In `NewFinalMask(tcpMasks, udpMasks, ...)`:
```go
slices.Reverse(tcpMasks)
slices.Reverse(udpMasks)
```
**Crucial rule**: Because the slices are reversed on construction and then wrapped sequentially from index `0` to `len-1`:
- **Index `0` in JSON is INNERMOST** (closest to TLS / REALITY / XHTTP / gRPC / WS).
- **Index `len - 1` (last element) in JSON is OUTERMOST** (closest to the OS TCP/UDP socket).

#### Special Composition Rules
1. **`HandleDial()` / `HandleListen()` masks** (`udphop` has `HandleDial()`, `xicmp` has `HandleDial()` + `HandleListen()`):
   - After reversal, a mask with `HandleDial()` (or `HandleListen()`) MUST be at `fm.*Masks[0]` — i.e. **it MUST be the LAST element in the JSON array** (otherwise `DialTCP`/`DialUDP`/`ListenPacket` fails with `"incorrect index"`).
   - It creates/manages the underlying transport connection via `dialer.DialUDP` / `dialer.DialTCP` instead of `FinalMask` calling `fm.dialUDP` first.
2. **TCP `Listen()` masks** (`filter` implements `Listen(net.Listener)`):
   - Installed around the `net.Listener` before per-connection `WrapConnServer` wrappers run in `TCPListener.Accept()`.
3. **UDP `HeaderConn()` batching** (`salamander` (non-Gecko), `mkcp-legacy`):
   - Consecutive `HeaderConn()` masks are grouped into a single `headerManagerConn` (buffer limit `UDPSize = 4096` bytes).
   - On `WriteTo(p, addr)`: `p` is placed at `b[sum:]` (`sum = sum of HeaderConn sizes`), then each `conns[i]` runs from `len(conns)-1` down to `0` (JSON inner-to-outer), prepending/obfuscating in-place before writing `b[:n]` to the underlying `PacketConn`.
   - On `ReadFrom(p)`: drops packets with `n < sum`, then runs `conns[i]` from `0` to `len(conns)-1` (JSON outer-to-inner), stripping/deobfuscating `sizes[i]` bytes per layer.

---

### 4.3 UDP `salamander` (`finalmask/salamander/`)

#### JSON Config
```json
{
  "type": "salamander",
  "settings": {
    "password": "secret-at-least-4-bytes",
    "packetSize": "512-1200" // optional Int32Range; triggers Gecko mode if To > 0
  }
}
```
- **Validation**:
  - `len(password) >= 4` (`ErrPSKTooShort` if `< 4`).
  - If `packetSize.To > 0`: requires `packetSize.From > 0` and `packetSize.To <= 2048` (selects `GeckoConfig`; otherwise standard `Config`).

#### Standard Salamander Wire Algorithm (`salamander.go`, `conn.go`)
- Constants: `smSaltLen = 8`, `smKeyLen = 32` (`blake2b.Size256`).
- Implements `HeaderConn()` (`Size() == 8`).
- **Encrypt / `Obfuscate(in, out)`** (`len(out) == len(in) + 8`):
  1. Generate 8 cryptographically random bytes: `salt = rand(8)` -> `out[0..8]`.
  2. Compute 32-byte keystream: `key = BLAKE2b-256(PSK || salt)` (unkeyed BLAKE2b with 32-byte digest over `password` UTF-8 bytes concatenated with the 8-byte `salt`).
  3. For `i = 0 .. len(in) - 1`: `out[8 + i] = in[i] ^ key[i % 32]`.
- **Decrypt / `Deobfuscate(in, out)`** (`len(in) >= 8`, `outLen = len(in) - 8`):
  1. Extract `salt = in[0..8]`.
  2. Compute `key = BLAKE2b-256(PSK || salt)`.
  3. For `i = 0 .. outLen - 1`: `out[i] = in[8 + i] ^ key[i % 32]`.
  - Note: in `headerManagerConn`, a packet with `len < 8` is dropped; an empty 0-byte inner payload (`len(in) == 8`) yields 0-byte `out`.

#### Gecko Variant (`gecko.go`, when `packetSize.To > 0`)
- Does NOT implement `HeaderConn()`; wraps `PacketConn` directly and applies Salamander obfuscation (`[8-byte salt][XOR]`) to every outgoing/incoming UDP datagram.
- **WriteTo(p)**:
  - If `p[0] & 0x80 == 0` (QUIC short header): passes `p` directly to Salamander `writeObfs`.
  - If `p[0] & 0x80 != 0` (QUIC long header): splits `p` into `chunks` in `[2, 8]` equal-ish slices (`chunkSize = len(p)/chunks`, last slice takes remainder), increments atomic `msgID (u8)`, and wraps each chunk in a Gecko frame before Salamander `writeObfs`:
    - Byte `0`: `0x80`
    - Byte `1`: `msgID` (`u8`)
    - Byte `2`: `(chunkIdx << 4) | (totalChunks & 0x0f)`
    - Bytes `3..4`: `padLen` (`u16` big-endian), chosen randomly so total obfuscated packet `8 + 5 + chunkLen + padLen` lies in `[max(minPkt, base), maxPkt]` (0 if `base > maxPkt`).
    - Bytes `5 .. 5+padLen`: random padding bytes.
    - Remaining bytes: `chunk`.
- **ReadFrom**: Salamander-deobfuscates; if `buf[0] & 0x80 == 0`, returns directly; otherwise parses Gecko header and reassembles by `(addr.String(), msgID)` (8s TTL, max 8 per source, 4096 global).

---

### 4.4 UDP `udphop` (`finalmask/udphop/`, `infra/conf/transport_finalmask.go`)

#### JSON Config
```json
{
  "type": "udphop",
  "settings": {
    "mode": "intervalLocal,intervalRemote",
    "interval": "30-60",
    "remoteIPs": ["1.2.3.4", "1.2.3.0/24"],
    "remotePorts": "20000-20100,443"
  }
}
```
- **Client-only**: `WrapPacketConnServer` returns `"udphop: client only"`. Implements `HandleDial()` (must be the **last** entry in `finalmask.udp`).
- **`mode`**: comma-separated (`strings.Split(c.Mode, ",")`), case-insensitive tokens:
  - `"intervallocal"` -> `local = true` (re-dial local UDP socket on each hop)
  - `"intervalremote"` -> `remote = true` (pick new remote IP/port on each hop)
  - `"perconnremote"` -> `remoteOnce = true` (pick random remote IP/port once at dial)
  - Any other token (including `""` if `mode == ""`) causes a build error `"invalid mode ..."`.
- **`interval`**: `Int32Range` in seconds.
  - If `From == 0 && To == 0`, defaults to `30-30`.
  - Must have `From >= 5` (`To >= From >= 5`).
  - Hop ticker period: `RandBetween(intervalMin, intervalMax + 1)` seconds (inclusive `[From, To]`).
- **`remoteIPs`**: each string parsed as CIDR prefix (`netip.ParsePrefix`) or single IP (`netip.ParseAddr` -> `/32` or `/128`).
  - `randPrefix(p)`: if single IP (`/32` or `/128`), returns exact IP; otherwise replaces host bits (`bits >= prefix`) with CSPRNG bytes while preserving the top `prefix` bits.
- **`remotePorts`**: `PortList` parsed from JSON int or comma-separated port/range string (e.g. `"80,443,1000-2000"`). Ranges are expanded into a flat `[]uint32` of all ports `From..=To` (`Ports()`).
- **Runtime behavior (`udpHopConn`)**:
  - At dial: if `remote || remoteOnce`, overwrites `dest.Address` (if `len(remoteIPs) > 0`) and `dest.Port` (if `len(remotePorts) > 0`) uniformly at random before calling `dialer.DialUDP(dest)`.
  - On each hop tick:
    - If `remote`: picks new random `c.addr.IP` (if `remoteIPs` non-empty) and random `c.addr.Port` (if `remotePorts` non-empty).
    - If `local`: calls `dialer.DialUDP` to `(c.addr.IP, c.addr.Port)` (reverts `c.addr` on error), copies deadlines, closes `c.pre` (the socket from 2 hops ago!), sets `c.pre = c.cur`, `c.cur = newConn`, and spawns a `recv(c.cur)` goroutine feeding `readCh`. (Keeping `c.pre` open for one hop interval lets in-flight responses on the old local port still arrive!)
  - `WriteTo(p, _)` always sends to `c.addr` via `c.cur.WriteTo(p, c.addr)`.

---

### 4.5 TCP `fragment` (`finalmask/fragment/`, `infra/conf/transport_finalmask.go`)

#### JSON Config
```json
{
  "type": "fragment",
  "settings": {
    "packets": "tlshello",
    "length": "10-20",
    "delay": "10-20",
    "lengths": ["5-10", "20-30"],
    "delays": ["0", "10-20"],
    "maxSplit": "0"
  }
}
```
- **`packets`** (`string`, default `""`):
  - `"tlshello"` (case-insensitive) -> `PacketsFrom = 0, PacketsTo = 1`.
  - `""` -> `PacketsFrom = 0, PacketsTo = 0` (applies to **every** `Write()`).
  - `"A-B"` or `"N"` -> `ParseRangeString`, `PacketsFrom` cannot be `0` (`>= 1`). (Wait: `ParseRangeString` does NOT swap `From`/`To`, unlike `Int32Range`).
- **`lengths` vs `length`**: if `len(lengths) > 0`, uses `lengths`; else single-entry `[length]`. Last entry's `From` must be `!= 0`.
- **`delays` vs `delay`**: if `len(delays) > 0`, uses `delays`; else single-entry `[delay]`.
- **`maxSplit`**: `Int32Range` (`0` = unlimited). At the start of each fragmented `Write`, samples `maxSplit = RandBetween(MaxSplitMin, MaxSplitMax)`.
- Segment `segIdx` (0-based) looks up `lengths[min(segIdx, len(lengths)-1)]` and `delays[min(segIdx, len(delays)-1)]`.

#### Exact Write Wire Algorithm (`fragment/conn.go`)
`c.count` starts at `0` and increments by `1` on every `Write(p)` call (`c.count++`).
1. **TLS Hello Mode (`PacketsFrom == 0 && PacketsTo == 1`)**:
   - Only activates when `c.count == 1 && len(p) > 5 && p[0] == 22` (`0x16`, TLS Handshake record) and `len(p) >= recordLen`, where `recordLen = 5 + ((int(p[3]) << 8) | int(p[4]))`. Otherwise calls `c.Conn.Write(p)` unfragmented.
   - Extracts `data = p[5:recordLen]`.
   - Splits `data` from `from = 0` with `splitNum = 0`:
     - `to = from + RandBetween(lengthMin, lengthMax)`.
     - If `to > len(data)` or `(maxSplit > 0 && splitNum + 1 >= maxSplit)`: `to = len(data)`.
     - Builds a valid 5-byte TLS record for `data[from:to]`:
       `[p[0], p[1], p[2], byte(l >> 8), byte(l)] || data[from:to]` where `l = to - from`.
     - If `mergeTlsHelloSegments()` (`len(delaysMax) == 1 && delaysMax[0] == 0`): appends sub-record to `hello` buffer (all sub-records sent in a single `c.Conn.Write(hello)` at the end, with no sleep!).
     - Else: immediately calls `c.Conn.Write(subRecord)`, then if `delayMax > 0` sleeps `RandBetween(delayMin, delayMax)` ms.
   - After `from == len(data)`: if `len(p) > recordLen`, writes trailing bytes `p[recordLen:]` in one unfragmented `c.Conn.Write`.
2. **Generic TCP Packet Mode**:
   - If `PacketsFrom != 0 && (c.count < PacketsFrom || c.count > PacketsTo)`: calls `c.Conn.Write(p)` unfragmented.
   - Otherwise (`PacketsFrom == 0 && PacketsTo == 0`, or `PacketsFrom <= c.count <= PacketsTo`):
     - Splits raw `p` into slices `p[from:to]` using `RandBetween(lengthMin, lengthMax)` and `maxSplit` identically, calling `c.Conn.Write(p[from:to])` and sleeping `RandBetween(delayMin, delayMax)` ms (when `delayMax > 0`) after each segment.
- `Read()` passes straight through `net.Conn.Read`.

---

### 4.6 TCP `header-custom` (`finalmask/header/custom/`, `infra/conf/transport_finalmask.go`)

#### JSON Config (`HeaderCustomTCP`)
```json
{
  "type": "header-custom",
  "settings": {
    "clients": [ [ /* TCPItem */ ], ... ],
    "servers": [ [ /* TCPItem */ ], ... ],
    "errors":  [ [ /* TCPItem */ ], ... ]
  }
}
```
Each outer array is a list of `TCPSequence`s (`[][]TCPItem`). (`errors` is server-only: sent by server if client sequence `i` fails verification and `i < len(errors)`).

#### `TCPItem` Fields
| JSON Key | Type | Default | Rules / Semantics |
|---|---|---|---|
| `delay` | `Int32Range` | `0-0` | Milliseconds. Before emitting this item (if `DelayMax > 0`), flushes any buffered sequence bytes written so far and sleeps `RandBetween(DelayMin, DelayMax)` ms. |
| `rand` | `int32` | `0` | Emit/expect `rand` random bytes. |
| `randRange` | `*Int32Range` | `0-255` | Valid `[0, 255]`. Each random byte is `RandBytesBetween(..., From, To)`. |
| `type` | `string` | `""` (`"array"`) | Encoding of `packet` (and `bytes` in `transform`): `""`/`"array"` (JSON byte array or base64 string per Go `[]byte`), `"str"` (UTF-8 string), `"hex"`, `"base64"` (StdEncoding). |
| `packet` | `json.RawMessage` | `null` | Static byte literal decoded according to `type`. |
| `reuse` | `string` | `""` | Variable name (`^[A-Za-z_][A-Za-z0-9_]*$`) referencing bytes previously captured via `capture`. |
| `transform` | `*CustomTransform` | `null` | Computed byte expression (see below). |
| `capture` | `string` | `""` | Variable name (`^[A-Za-z_][A-Za-z0-9_]*$`) to save this item's produced/matched bytes into `ctx.vars[capture]`. |

**Validation**: At most **one** of `{packet (len>0), rand (>0), reuse (non-empty), transform (non-nil)}` may be set per item; if `capture != ""`, **exactly one** must be set. If none is set (and `capture == ""`), item produces/reads `0` bytes (still honors `delay`).

#### `CustomTransform` Expression Language (`evaluator.go`)
```json
{
  "op": "<op>",
  "args": [
    { "type": "hex|str|base64|array", "bytes": ... },
    { "u64": 123 },
    { "reuse": "var_name" },
    { "metadata": "remote_port" },
    { "transform": { "op": "...", "args": [...] } }
  ]
}
```
- Each `CustomTransformArg` must set **exact one** of `bytes`, `u64`, `reuse`, `metadata`, `transform`.
- **Supported `op`s**:
  - Byte-producing (have statically measurable width for `Read` sequences):
    - `concat(bytes...)` -> concatenation
    - `slice(bytes, offset_u64, length_u64)` -> subslice (length arg must be literal `u64` when measured on read)
    - `be16(u64)`, `be32(u64)`, `le16(u64)`, `le32(u64)`, `le64(u64)` -> fixed-width integer encoding (bounds-checked)
    - `pad(bytes, target_u64, fill_bytes)` -> pads `bytes` on right by repeating `fill_bytes` up to `target_u64` (target arg must be literal `u64` on read)
    - `truncate(bytes, length_u64)` -> prefix of `length_u64` bytes (length arg must be literal `u64` on read)
  - `u64`-producing:
    - `add(a, b)`, `sub(a, b)`, `and(a, b)`, `or(a, b)`, `shl(v, s)`, `shr(v, s)`, `xor16(a, b)` (masked `0xFFFF`), `xor32(a, b)` (masked `0xFFFFFFFF`).
- **Supported `metadata` names** (all `u64`, loaded from `LocalAddr` / `RemoteAddr` when TCP/UDP):
  - `local_port`, `dst_port_u16` (= `local_port`)
  - `remote_port`, `src_port_u16` (= `remote_port`)
  - `local_ip4_u32`, `dst_ip4_u32` (= `local_ip4_u32`, IPv4 big-endian `u32`, absent for non-IPv4)
  - `remote_ip4_u32`, `src_ip4_u32` (= `remote_ip4_u32`)

#### Exact Client Write & Read Behavior (`header/custom/tcp.go`)
- State at construction (`NewConnClientTCP`): `wg` counter = `1`, `auth = false`, `state = stateStore(ttl = 5s)` keyed by `localAddr.String() + "|" + remoteAddr.String()`.
- **`Read(p)`**:
  - Calls `c.wg.Wait()` (blocks until the handshake in `Write` finishes!).
  - If `!c.auth`: returns `0, errors.New("header auth failed")`.
  - Otherwise delegates to `c.Conn.Read(p)`.
- **`Write(p)`**:
  - On the **first** `Write(p)` call (`c.once.Do`):
    1. Creates `evalContext` with `local` and `remote` address metadata; if `stateStore` has a non-expired (`5s`) entry for `local|remote`, seeds `ctx.vars` with a clone of it.
    2. Interleaves `clients` and `servers` sequences:
       - For `i = 0 .. len(clients) - 1`:
         - Writes `clients[i]`: iterates items; if `item.DelayMax > 0`, flushes any accumulated `merged` bytes via `Conn.Write`, resets `merged`, and sleeps `RandBetween(DelayMin, DelayMax)` ms; evaluates item (saving to `ctx.vars[Save]` if set) and appends to `merged`. After loop, flushes remaining `merged` in one `Conn.Write`. On failure -> `wg.Done()`, returns.
         - If `j < len(servers)`: reads & verifies `servers[j]` (for each item: computes `length = measureItem(...)`, calls `io.ReadFull(Conn, buf[:length])`, verifies equality with `Packet` / `ctx.vars[Var]` / evaluated `Expr`, or accepts any bytes if `Rand > 0`; if `Save != ""`, stores `buf[:length]` into `ctx.vars[Save]`). On mismatch/EOF/error -> `wg.Done()`, returns. Increment `j`.
       - For remaining `j < len(servers)`: reads & verifies `servers[j]` identically.
    3. Saves `ctx.vars` into `stateStore`, sets `c.auth = true`, calls `c.wg.Done()`.
  - Calls `c.wg.Wait()`.
  - If `!c.auth`: returns `0, errors.New("header auth failed")`.
  - Otherwise calls `c.Conn.Write(p)` (all subsequent `Write(p)` calls pass directly through to `c.Conn.Write(p)`).

*(For completeness, `header-custom` UDP has `"mode"`: `""`/`"prefix"` (prepends `client` header to every `WriteTo` and strips/validates `server` header on every `ReadFrom`, state TTL 5s keyed by `addr.String()`) and `"standalone"` (on first `WriteTo` to an unseen `addr`, sends `client` packet, blocks waiting for exact-length `server` packet response in background reader loop, stores `vars` with 5s TTL, then sends `p` unprefixed).)*

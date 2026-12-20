# Engineering Specification: `crates/sc-ffi` (LibXray v26.11.9 Drop-in Replacement)

This specification defines the exact wire protocol, FFI boundary, concurrency model, state machines, configuration `env` handling, and error contracts required for `crates/sc-ffi` to replace Go `libXray` (`v26.11.9` + patches `0001`–`0008`, `0101`) without breaking `host VPN applications, `PacketTunnel`, or `xraycheck`.

---

## 1. FFI Entry Point & Size Limits

### 1.1 Entry Symbols
- **C ABI (`SharCore.h`, Apple & POSIX)**:
  - `char *sc_engine_invoke(const char *request_json)` — takes a UTF-8 NUL-terminated JSON string (bounded via `strnlen` to `16 MiB + 1`) and returns a heap-allocated NUL-terminated UTF-8 JSON string.
  - `void sc_engine_free_str(char *ptr)` — frees strings returned by `sc_engine_invoke` or `sc_engine_start_with_packets` (`out_error`).
  - `void sc_engine_register_protector(bool (*cb)(int fd, void *ctx), void *ctx)` — optional global outbound socket protector (`cb == NULL` clears).
  - `void sc_engine_set_dns(const char *endpoint)` / `void sc_engine_reset_dns(void)` — optional comma-separated physical bootstrap DNS servers queried over protected sockets (non-empty unparseable input fails closed so outbound bootstrap resolution never leaks through OS/public DNS).
  - `bool sc_engine_start_with_packets(const char *config_json, size_t config_len, const char *tun_tag, size_t max_packets, size_t max_bytes, ScPacketEndpoint **out_endpoint, char **out_error)` — starts the singleton managed engine attached to an in-memory raw Layer-3 `ScPacketEndpoint` (`OK=0`, `EMPTY=1`, `FULL=2`, `CLOSED=3`, `INVALID=4`, `TOO_LARGE=5`, `BUFFER_TOO_SMALL=6`).
  - `void sc_engine_stop(void)` — stops the singleton managed engine.
  - `int32_t sc_packet_send(const ScPacketEndpoint *ep, const uint8_t *packet, size_t len)` / `int32_t sc_packet_recv(const ScPacketEndpoint *ep, uint8_t *buf, size_t cap, size_t *out_len, uint32_t timeout_ms)` (passing `(NULL, 0)` performs a non-destructive `BUFFER_TOO_SMALL=6` size peek into `*out_len`) / `uint64_t sc_packet_output_dropped(const ScPacketEndpoint *ep)` / `void sc_packet_close(const ScPacketEndpoint *ep)` / `void sc_packet_free(ScPacketEndpoint *ep)`.
- **Android JNI (`SharCore.aar`, `dev.imanov.sharcore.SharCore`)**:
  - `SharCore.invoke(String requestJson) -> String`
  - `SharCore.registerProtector(SocketProtector protector)` / `SharCore.clearProtector()` (`boolean protectFd(int fd)` — wired to `android.net.VpnService#protect(int)`)
  - `SharCore.setDns(String endpoint)` / `SharCore.resetDns()`

### 1.2 JSON Size Limits (`invoke.go`)
- `maxInvokeJSONSizeMiB = 16`
- `maxInvokeJSONBytes = 16 * 1024 * 1024` (`16_777_216` bytes)
- **Request check**: Checked on raw input byte length *before* JSON parsing (`len(requestJSON) > maxInvokeJSONBytes`).
  - On violation, return failure response with exact error:
    `"invoke request exceeds the 16 MiB size limit"`
- **Response check**: Checked on serialized response byte length (`len(raw) > maxInvokeJSONBytes`).
  - On violation, return failure response with exact error:
    `"invoke response exceeds the 16 MiB size limit"`

---

## 2. Envelope & Response Format

### 2.1 Request Envelope (`LibXrayInvokeRequest`)
```json
{
  "apiVersion": 3,
  "method": "<methodName>",
  "payload": { ... }
}
```
| Field | JSON Key | Type | Required | Notes |
|---|---|---|---|---|
| `APIVersion` | `apiVersion` | `int` | Yes | Must equal `3` (`LibXrayAPIVersion = 3`). Any other value (including `0`/omitted) fails with `"unsupported apiVersion"`. |
| `Method` | `method` | `string` | Yes | Case-sensitive method identifier. Unknown or empty method fails with `"unknown method"`. |
| `Payload` | `payload` | `json.RawMessage` (JSON object) | Conditional | Optional/omitted for parameterless methods (`stopXray`, `getXrayState`, `xrayVersion`, `queryStats`, `queryBlocked`, `runtimeStats`). When `len(payload) == 0` or `null`, deserializes to the zero-value struct of that method's request type. |

### 2.2 Response Envelope (`invokeResponse`)
All fields are ALWAYS emitted (no `omitempty` on the outer envelope):
```json
{
  "success": true,
  "data": {},
  "error": ""
}
```
| Field | JSON Key | Type | Success Value | Error Value |
|---|---|---|---|---|
| `Success` | `success` | `bool` | `true` | `false` |
| `Data` | `data` | `any \| null` | Method response object, or `{}` for no-data methods | `null` |
| `Err` | `error` | `string` | `""` | Non-empty error string |

- **Marshal failure fallback** (hardcoded literal):
  `{"success":false,"data":null,"error":"failed to encode response"}`
- **Swift decoder contract (`XrayCoreInvoke.parse`)**:
  - Requires top-level JSON object with boolean `"success"`. Otherwise returns `.failure(.invalidResponse)`.
  - If `success == false`: reads `"error"` as `String`; if missing or empty, substitutes `"unknown error"`. Returns `.failure(.rejected(message))`.
  - If `success == true`: extracts `"data" as? [String: Any] ?? [:]`.

### 2.3 Envelope-Level Error Strings
| Condition | Exact `error` String |
|---|---|
| `len(requestJSON) > 16 MiB` | `"invoke request exceeds the 16 MiB size limit"` |
| `len(responseJSON) > 16 MiB` | `"invoke response exceeds the 16 MiB size limit"` |
| `apiVersion != 3` | `"unsupported apiVersion"` |
| Unrecognized `method` | `"unknown method"` *(checked verbatim by `client feature detection` and `TunnelMemoryWatch.unknownMethod`)* |
| Malformed JSON in envelope or payload | JSON parser error string |

---

## 3. Concurrency, Locking & Lifecycle Rules

`sc-ffi` MUST preserve the exact blocking vs. non-blocking (`TryLock`) vs. lock-free semantics of `coreServerMu` and auxiliary locks:

| Lock / Mechanism | Scope & Semantics |
|---|---|
| **`coreServerMu` (blocking mutex)** | Guards `coreServer` lifecycle, `blockedInstalled` wrappers, and probe server creation/teardown.<br>Acquired **blocking** by: `runXray`, `stopXray`, `getXrayState`, `testXray`, `pingBatch` (for the **entire** duration of the batch), and `pingStreamStart` background worker **only** during `startPingBatchServer` and `closePingBatchServer` (NOT while HTTP probes are in flight). |
| **`coreServerMu.TryLock()` (non-blocking)** | Used by `queryStats` and `queryBlocked`. If `coreServerMu` is currently held (by `runXray`, `stopXray`, `pingBatch`, `testXray`, `getXrayState`, or `pingStream` server start/close), MUST return immediately with error `"xray core is busy"` (`ErrBusy`). |
| **No `coreServerMu` (lock-free atomic + dedicated mutex)** | - `xrayVersion`: no locks.<br>- `getFreePorts`: no global locks.<br>- `pingStreamStart` / `pingStreamPoll` / `pingStreamCancel`: use `pingStreamMu` + per-job `job.mu` (never block on `coreServerMu` on the FFI caller thread).<br>- `healthSnapshot` / `healthWait`: read atomic `healthCurrent` pointer, lock `healthState.mu` and `healthBellMu`. Never take `coreServerMu`.<br>- `runtimeStats`: reads atomic `healthCurrent`, `flowCurrent`, and `probeSockets` (`sync.Map`/concurrent map), locks `healthState.mu` briefly to count conns/dials/sockets. Never takes `coreServerMu`.<br>- `shedConns`: reads atomic `flowCurrent` and `healthCurrent`, locks `flowState.mu` / `healthState.mu` only to select victim handles/sockets and then **releases all mutexes before closing sockets or cancelling flows**. Never takes `coreServerMu`. |

### 3.1 Managed Instance Wrapper Order (`RunXray`)
When starting a managed instance via `runXray`:
1. Acquire `coreServerMu` (blocking). If `coreServer != nil`, return `"xray is already running"`.
2. Build instance from `xrayJson`.
3. Install blackhole counting wrappers first (`wrapBlackholes` in `blocked.go`) on tagged non-default `"blackhole"` outbounds.
4. Install application flow wrappers outermost (`flowsInstall` in `flows.go`) on all tagged outbounds, preserving the default outbound designation (`RemoveHandler` clears default; first `AddHandler` re-establishes it). Outer flow wrapper delegates `GetOutbound()` through `blockedHandler.GetOutbound()` so passive health still sees `"blackhole"` and ignores it.
5. Call `healthStart(server, xrayJSON)` (increments `generation`, stores `healthCurrent`, increments `healthSeq`, rings `healthBell`).
6. Call `server.Start()`.
   - If `Start()` fails: call `flowsStop()`, `healthStop()` (increments `healthSeq`, rings `healthBell`), clear `blockedInstalled = nil`, close `server`, call `st.closeAll()` on the captured `healthState` to close any sockets opened during failed startup, and return the error.
7. Set `coreServer = server`.

### 3.2 Managed Instance Teardown (`StopXray`)
1. Acquire `coreServerMu` (blocking).
2. If `coreServer == nil`, return `{}` (idempotent no-op).
3. Capture `st = healthCurrent.Load()`.
4. Call `healthStop()` (swaps `healthCurrent` to `nil`; if non-nil, increments `healthSeq` and rings `healthBell` so blocked `healthWait` callers return immediately with `running: false`).
5. Call `flowsStop()` (stores `nil` in `flowCurrent`).
6. Close `coreServer`, set `coreServer = nil`, clear `blockedInstalled = nil` (both cleared regardless of whether `Close()` returns an error).
7. If `st != nil`, call `st.closeAll()` to force-close any lingering TCP `healthConn`s and UDP sockets recorded in `tagHealth.udp` / `st.stray.udp`.
8. Return `Close()` error if non-nil, else `{}`.

---

## 4. Method Specifications

### 4.1 `runXray`
Starts the singleton managed Xray instance.
- **Request Payload (`RunXrayRequest`)**:
  ```json
  { "xrayJson": "<string>" }
  ```
  - `xrayJson` (`string`, `omitempty`): serialized Xray JSON configuration.
- **Response `data`**: `{}`
- **Locking**: Acquires `coreServerMu` (blocking).
- **Errors**:
  - `"xray is already running"` if a managed instance is already active.
  - Config parsing / building / startup errors from Xray.
  - **Plain transport security validation (`xray-core/infra/conf/xray.go`)** — MUST reject outbound VLESS without TLS/encryption or Trojan without TLS targeting non-private IP/domain with exact messages (Swift checks `lowercased().contains("without tls") && lowercased().contains("is prohibited unless the server address is a private")`):
    - `"vless without TLS or other encryption is prohibited unless the server address is a private IP or domain"`
    - `"trojan without TLS is prohibited unless the server address is a private IP or domain"`
    *(Private targets exempt: `ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()` or domain matching `geodata.GetPrivateDomainMatcher()`).*

---

### 4.2 `stopXray`
Stops the singleton managed Xray instance if running.
- **Request Payload**: None / `{}`.
- **Response `data`**: `{}`
- **Locking**: Acquires `coreServerMu` (blocking).
- **Behavior**: No-op success (`{}`) when already stopped. Wakes `healthWait` waiters, stops flows/health, closes instance and remaining tracked sockets.

---

### 4.3 `getXrayState`
Returns whether the managed Xray instance is currently running.
- **Request Payload**: None / `{}`.
- **Response `data` (`GetXrayStateResponse`)**:
  ```json
  { "running": true }
  ```
  - `running` (`bool`, always emitted): `coreServer != nil && coreServer.IsRunning()`.
- **Locking**: Acquires `coreServerMu` (blocking).

---

### 4.4 `xrayVersion`
Returns the Xray-core version string.
- **Request Payload**: None / `{}`.
- **Response `data` (`XrayVersionResponse`)**:
  ```json
  { "version": "26.11.9" }
  ```
  - `version` (`string`, `omitempty`): 3-part semver `major.minor.patch` (Swift `XrayCoreInvoke.versionCode` parses `split(separator: ".")` with `count == 3` into `major * 10000 + minor * 100 + patch`).
- **Locking**: Lock-free.

---

### 4.5 `testXray`
Validates and constructs an Xray instance from `xrayJson` and immediately closes it without calling `Start()`.
- **Request Payload (`TestXrayRequest`)**:
  ```json
  { "xrayJson": "<string>" }
  ```
- **Response `data`**: `{}`
- **Locking**: Acquires `coreServerMu` (blocking).
- **Behavior**: Uses plain instance construction (no `blocked` wrappers, no `flowsInstall`, no `healthStart`).
- **Errors**:
  - `"testXray requires an isolated process without a managed Xray instance"` if `coreServer != nil`.
  - Any config parse/build error (including the plain transport prohibited messages in §4.1).

---

### 4.6 `getFreePorts`
Allocates `count` distinct free TCP ports on `localhost:0` (`127.0.0.1:0`), excluding `excludePorts`, then closes listeners before returning.
- **Request Payload (`GetFreePortsRequest`)**:
  ```json
  { "count": 1, "excludePorts": [1080, 10808] }
  ```
  - `count` (`int`, `omitempty`, default `0`)
  - `excludePorts` (`[]int`, `omitempty`)
- **Validation (`nodep/port.go`)**:
  1. For each `port` in `excludePorts`: if `port < 1 || port > 65535`:
     `"excluded port must be between 1 and 65535: <port>"`
  2. Deduplicate `excludePorts` into `excluded` set.
  3. If `count < 0 || count > 65535 - len(excluded)`:
     `"requested port count exceeds the available range: <count>"`
  4. Holds rejected listeners open until `count` distinct non-excluded ports are gathered, then closes all listeners via `defer`.
- **Response `data` (`GetFreePortsResponse`)**:
  ```json
  { "ports": [54321] }
  ```
  - `ports` (`[]int`, `omitempty` — omitted if `count == 0` / empty nil slice).

---

### 4.7 `pingBatch`
Synchronously HTTP-HEAD probes up to 5 outbound configs in a single temporary probe instance without inbounds.
- **Request Payload (`PingBatchRequest`)**:
  ```json
  {
    "configs": [
      { "xrayJson": "<string>", "outboundTag": "<string>" }
    ],
    "timeout": 5,
    "url": "https://www.gstatic.com/generate_204"
  }
  ```
  - `configs`: array of `{ "xrayJson": string, "outboundTag": string }`
  - `timeout`: `int` (seconds)
  - `url`: `string`
- **Request-Level Validation (fails entire `Invoke`)**:
  1. `len(configs) == 0` -> `"ping batch configs are empty"`
  2. `len(configs) > 5` (`maxPingBatchConfigs = 5`) -> `"ping batch contains more than 5 configs"`
  3. `timeout <= 0` -> `"ping batch timeout must be greater than zero"` *(Swift also restricts client-side to `1...15`)*
  4. `url` must pass `url.ParseRequestURI` with `parsedURL.Host != ""` and `parsedURL.Scheme` in `{"http", "https"}` -> `"ping batch URL must be an absolute HTTP or HTTPS URL"`
- **Locking**: Acquires `coreServerMu` (blocking) for the entire batch duration after validation succeeds. Can run concurrently with the managed instance (`probeTrack` isolates its sockets from passive health; outbound tags are prefixed with `"__libxray_ping_<itemIndex>_<order>"`).
- **Outbound Resolution & Dependency Extraction (`preparePingOutbounds`)**:
  - Parses JSON (supporting Xray JSON comments via `confJSON.Reader`) for `{"outbounds": [...]}`. Rejects trailing JSON values (`"ping config contains multiple JSON values"`), empty string (`"ping Xray JSON is empty"`), or empty outbounds array (`"ping config has no outbounds"`).
  - Target selection:
    - If `outboundTag != ""`: looks up `outboundTag`; errors if duplicate (`"duplicate outbound tag %q"`) or missing (`"outbound tag %q not found"`).
    - Else if `"proxy"` tag exists: uses `"proxy"`; errors if duplicate (`` `duplicate outbound tag "proxy"` ``).
    - Else: uses index `0`.
  - Walks `streamSettings.sockopt.dialerProxy` dependencies recursively (detects cycles `"outbound dependency cycle detected at tag %q"`, duplicate deps `"outbound %q depends on duplicate outbound tag %q"`, missing deps `"outbound %q depends on missing outbound %q"`).
  - Rewrites tags to `"__libxray_ping_<itemIndex>_<order>"` and updates `dialerProxy` references.
  - Per-item config/build errors do NOT fail the batch; they record `{"success": false, "delay": 10000, "error": "<err>"}`.
  - If all items failed config preparation, returns results immediately without starting a probe instance.
- **Probe Execution**:
  - Builds temporary `core.Instance` with only `mergedOutbounds`, calls `probeTrack(server)`, `server.Start()`. Instance build/create/start errors fail the whole call:
    - `"failed to build ping batch config: <err>"`
    - `"failed to create ping batch instance: <err>"`
    - `"failed to start ping batch instance: <err>"`
  - Runs 1 worker per prepared item concurrently over a channel.
  - Each worker issues HTTP `HEAD` (`DisableKeepAlives: true`, `http.Client.Timeout = timeout * 1s`), dialing `"tcp:<address>"` (`tcp`/`tcp4`/`tcp6`; other networks fail with `"unsupported ping network %q"`) with forced outbound tag in session context.
  - Delay is elapsed milliseconds to response headers; body is closed without reading; HTTP status code is not checked.
  - Delay sentinel values on error (`nodep/measure.go`):
    - `PingDelayTimeout = 11000` if `math.Abs(float64(delay - int64(timeout)*1000)) < 50`
    - `PingDelayError = 10000` otherwise
  - Teardown: `server.Close()`, then `probeRelease(server)` closes any in-flight raw sockets.
- **Response `data` (`PingBatchResponse`)**:
  ```json
  {
    "results": [
      { "success": true, "delay": 142 },
      { "success": false, "delay": 10000, "error": "..." }
    ]
  }
  ```
  - `error` (`string`, `omitempty`): omitted when empty (`success: true`).

---

### 4.8 `pingStreamStart`
Validates and starts an asynchronous sliding-window probe job over up to 128 items, returning immediately with a job ID.
- **Request Payload (`PingStreamStartRequest`)**:
  ```json
  {
    "configs": [
      { "xrayJson": "<string>", "outboundTag": "<string>", "group": 0 }
    ],
    "timeout": 5,
    "url": "https://www.gstatic.com/generate_204",
    "method": "HEAD",
    "concurrency": 4,
    "interfaceName": "en0"
  }
  ```
  - `group` (`int`, `omitempty`, default `0`): if `> 0`, items sharing the same `group` belong to one server; the first successful probe in the group cancels the group context, marking uncompleted siblings `"skipped"`.
  - `method` (`string`, `omitempty`): `""` defaults to `"HEAD"`. Allowed: `""`, `"HEAD"`, `"GET"`.
  - `interfaceName` (`string`, `omitempty`): optional physical network interface (e.g. `"en0"`, `"pdp_ip0"`); rejects virtual tunnel interfaces (`utun*`, `tun*`, `tap*`, `ppp*`, `ipsec*`, `wg*`) and resolves probe hostnames on Apple platforms directly via `<dns_sd.h>` `DNSServiceGetAddrInfo` scoped to `if_nametoindex(interfaceName)`.
- **Validation Limits & Exact Error Strings**:
  1. `len(configs) == 0` -> `"ping stream configs are empty"`
  2. `len(configs) > 128` (`maxPingStreamConfigs = 128`) -> `"ping stream contains more than 128 configs"`
  3. `timeout <= 0 || timeout > 30` (`maxPingStreamTimeout = 30`) -> `"ping stream timeout must be within 1...30"`
  4. `concurrency <= 0 || concurrency > 16` (`maxPingStreamConcurrency = 16`) -> `"ping stream concurrency must be within 1...16"`
  5. `method != "" && method != "HEAD" && method != "GET"` -> `"ping stream method must be HEAD or GET"`
  6. `url` absolute `http` or `https` with non-empty host -> `"ping stream URL must be an absolute HTTP or HTTPS URL"`
  7. Active non-finished jobs `>= 4` (`maxPingStreamJobs = 4`) -> `"too many ping streams (<running>)"`
- **Job ID & Lifecycle**:
  - `id`: 8 random bytes encoded as 16 lowercase hex chars.
  - All slots initialized to `state: "pending", success: false, delay: 0`.
  - Invalid per-item configs immediately get `state: "invalid", success: false, delay: 10000, error: "<err>"`.
  - Background worker acquires `coreServerMu` **only** during `startPingBatchServer(merged)` and `closePingBatchServer(server)` (not during HTTP probes).
  - If `startPingBatchServer` fails, all valid tasks are set to `state: "invalid"` and the job finishes with `job.err = err`.
  - **Abandon watchdog**: Checks every `1s`; if `time.Since(lastPoll) > 20s` (`pingStreamAbandonAfter = 20 * time.Second`), cancels the job (`job.err = "ping stream cancelled"`).
  - **Auto-cleanup**: `30s` (`pingStreamKeepFinished = 30 * time.Second`) after `finish()`, removes unpolled finished job from registry.
  - **HTTP client difference vs `pingBatch`**:
    - Redirects are NOT followed: `CheckRedirect` returns `http.ErrUseLastResponse` (delay measured on first response headers).
    - Timeout classification: `delay >= int64(timeout)*1000 - 50` -> `11000`, else `10000`.
- **Response `data` (`PingStreamStartResponse`)**:
  ```json
  { "id": "a1b2c3d4e5f60708" }
  ```

---

### 4.9 `pingStreamPoll`
Returns a snapshot of a ping stream job. Updates `lastPoll`. If `finished == true`, removes the job from the registry immediately after reading.
- **Request Payload (`PingStreamIDRequest`)**:
  ```json
  { "id": "a1b2c3d4e5f60708" }
  ```
- **Errors**:
  - `"ping stream not found"` if `id` is not in the job map (e.g., unknown, already collected, or expired after 30s).
- **Response `data` (`PingStreamPollResponse`)**:
  ```json
  {
    "results": [
      { "state": "done", "success": true, "delay": 120 },
      { "state": "pending", "success": false, "delay": 0 },
      { "state": "skipped", "success": false, "delay": 0 },
      { "state": "invalid", "success": false, "delay": 10000, "error": "..." }
    ],
    "finished": false
  }
  ```
  - `state` values: `"pending"`, `"done"`, `"skipped"`, `"invalid"`.
  - `finished` (`bool`, always emitted).
  - `error` (`string`, `omitempty`): present when the job itself terminated with an error (e.g. `"ping stream cancelled"` or probe server startup error). Note: envelope `success` is still `true` in this case.

---

### 4.10 `pingStreamCancel`
Cancels in-flight probes for a ping stream job and removes it from the job map.
- **Request Payload (`PingStreamIDRequest`)**:
  ```json
  { "id": "a1b2c3d4e5f60708" }
  ```
- **Response `data`**: `{}`
- **Behavior**: Unknown/already-removed `id` is NOT an error (returns `{}`).

---

### 4.11 `queryStats`
Reads cumulative outbound traffic counters of the running managed instance without resetting them.
- **Request Payload**: None / `{}`.
- **Locking**: `coreServerMu.TryLock()`.
- **Errors**:
  - `"xray core is busy"` if `TryLock` fails.
  - `"xray is not running"` if `coreServer == nil`.
- **Behavior**: Reads stats counters matching `"outbound>>><tag>>>>traffic>>>uplink"` and `"outbound>>><tag>>>>traffic>>>downlink"`. Returns empty array `[]` (not `null`) if `stats.Manager` is absent or no counters exist.
- **Response `data` (`QueryStatsResponse`)**:
  ```json
  {
    "outbounds": [
      { "tag": "proxy", "uplink": 1024, "downlink": 8192 }
    ]
  }
  ```

---

### 4.12 `queryBlocked`
Reads cumulative connection counts routed into each tagged non-default `blackhole` outbound of the running managed instance.
- **Request Payload**: None / `{}`.
- **Locking**: `coreServerMu.TryLock()`.
- **Errors**:
  - `"xray core is busy"` if `TryLock` fails.
  - `"xray is not running"` if `coreServer == nil`.
- **Behavior**:
  - Wrappers are installed in `newCountedInstance` before `flowsInstall` and before `server.Start()`.
  - Untags (`tag == ""`), the default outbound (`tag == defaultTag`), and non-`blackhole` outbounds are NOT wrapped.
  - Each `Dispatch` increments an `atomic.Int64` counter (TCP connection or UDP flow). Counters die with the instance (`blockedInstalled = nil` on stop or failed start).
  - Outbounds are ordered lexicographically by `tag` (`sort.SliceStable`). Returns `[]` (never `null`) if no tagged non-default blackhole outbounds exist.
- **Response `data` (`QueryBlockedResponse`)**:
  ```json
  {
    "outbounds": [
      { "tag": "filter-block", "count": 42 }
    ]
  }
  ```

---

### 4.13 `healthSnapshot`
Immediately evaluates and returns passive health of all tagged outbounds of the managed instance (or a not-running report).
- **Request Payload (`HealthRequest`, `seq` and `timeoutMs` ignored)**:
  ```json
  {
    "dialStallMs": 3000,
    "writeStallMs": 4000,
    "quietMs": 4000,
    "windowMs": 60000,
    "deadConns": 2,
    "uploadBytes": 262144,
    "minRequestBytes": 64
  }
  ```
  All fields are optional (`omitempty`); values `<= 0` fall back to defaults (see §5.1).
- **Locking**: Does NOT take `coreServerMu`.
- **Response `data` (`HealthReport`)**: See §5.5.

---

### 4.14 `healthWait`
Long-polls passive health until `report.seq != seq` (verdict changed, instance started, or instance stopped) or `timeoutMs` expires.
- **Request Payload (`HealthRequest`)**:
  ```json
  {
    "seq": 1,
    "timeoutMs": 30000,
    "dialStallMs": 3000,
    "writeStallMs": 4000,
    "quietMs": 4000,
    "windowMs": 60000,
    "deadConns": 2,
    "uploadBytes": 262144,
    "minRequestBytes": 64
  }
  ```
  - `seq` (`uint64`, `omitempty`): last observed `seq`. Passing `0` (or omitted) returns immediately because initial `healthSeq` starts at `1`.
  - `timeoutMs` (`int64`, `omitempty`): clamped to `maxHealthWait = 60_000` ms (`60s`). Values `<= 0` evaluate once and return immediately (`remaining <= 0`).
- **Locking**: Does NOT take `coreServerMu`.
- **Response `data` (`HealthReport`)**: See §5.5.

---

### 4.15 `runtimeStats`
Returns a memory/runtime/connection snapshot.
- **Request Payload**: None / `{}`.
- **Locking**: Does NOT take `coreServerMu`.
- **Response `data` (`RuntimeStats`)**:
  ```json
  {
    "heapAlloc": 0,
    "heapInuse": 0,
    "heapIdle": 0,
    "heapReleased": 0,
    "heapSys": 0,
    "heapObjects": 0,
    "stackInuse": 0,
    "stackSys": 0,
    "gcSys": 0,
    "otherSys": 0,
    "sys": 0,
    "nextGC": 0,
    "numGC": 0,
    "numGoroutine": 1,
    "memoryLimit": 31457280,
    "running": false,
    "conns": -1,
    "dialsInFlight": -1,
    "flows": -1,
    "udpSockets": 0,
    "unattributed": 0,
    "udpOpen": 0,
    "strayOpen": 0,
    "probeSockets": 0
  }
  ```
  - When no managed instance is active (`healthCurrent == nil` / `flowCurrent == nil`): `running` is `false`; `conns`, `dialsInFlight`, and `flows` are `-1`; `udpSockets`, `unattributed`, `udpOpen`, `strayOpen` are `0`.
  - `memoryLimit`: `int64` (`math.MaxInt64` when unlimited; `30 * 1024 * 1024` on iOS when `memory.InitForceFree()` ran).
  - `probeSockets`: live unclosed sockets across active `pingBatch`/`pingStream` probe instances.
  - Note: Swift `XrayRuntimeStats.from` requires `heapAlloc`, `heapInuse`, `heapIdle`, `heapReleased`, `stackInuse`, `sys`, `numGoroutine`, `numGC`.

---

### 4.16 `shedConns`
Closes idle application flows, idle outbound TCP connections, and optionally orphan TCP/UDP sockets of the managed instance (PacketTunnel memory guard).
- **Request Payload (`ShedConnsRequest`)**:
  ```json
  { "idleMs": 15000, "keep": 20, "orphans": false }
  ```
  - `idleMs` (`int64`, `omitempty`): `<= 0` disables the idle-age rule.
  - `keep` (`int`, `omitempty`): `<= 0` disables the max open flows cap.
  - `orphans` (`bool`, `omitempty`): when `true`, also closes orphan TCP and UDP sockets (`ShedConnsWith`).
- **Locking**: Does NOT take `coreServerMu`. Collects candidates under `flowState.mu` / `healthState.mu`, releases locks, then closes.
- **Shedding Algorithm (`shed_conns.go`, `flows.go`)**:
  1. If `flowCurrent == nil && healthCurrent == nil`: return `{ "running": false, "closed": 0, "open": -1, "connsClosed": 0, "connsOpen": -1, "orphansClosed": 0, "udpClosed": 0 }`.
  2. **Application flows** (`flowCurrent`):
     - Every flow through a tagged outbound with `session.InboundFromContext(ctx) != nil` and `len(session.OutboundsFromContext(ctx)) <= 1` is tracked (`lastActive` updated on non-empty `ReadMultiBuffer` / `ReadMultiBufferTimeout` / `WriteMultiBuffer`).
     - Sort un-shed flows ascending by `lastActive`.
     - Mark flows with `lastActive <= now - idleMs` (when `idleMs > 0`).
     - If remaining flows `> keep` (when `keep > 0`), extend selection to `len(all) - keep` quietest flows.
     - End each victim once (`shed.CompareAndSwap(false, true)`): cancel flow context and interrupt both `reader` and `writer`. Increment `closed`.
     - `open` = count of remaining un-shed flows.
  3. **Outbound TCP connections** (`healthCurrent`, supplement for idle pooled transports like mux/xhttp):
     - Only when `idleMs > 0`: pick all tracked TCP connections (`st.connTagsLocked()`, including `ignored` and `stray`) with `lastActive <= now - idleMs`, quietest first (`keep = 0`).
     - For each not already closed, close the raw `net.Conn` and increment `connsClosed`.
  4. **Orphans** (only when `orphans == true`):
     - `orphanBulkBytes = 512`, `orphanQuiet = 5s` (`5_000_000_000` ns).
     - **Stray TCP orphans**: close every unattributed (`st.stray.conns`) TCP connection whose `lastBulk <= now - 5s` (reads/writes `< 512` bytes like keepalives do NOT update `lastBulk`). Increment `orphansClosed`.
     - **Idle UDP sockets**: compute `busy = flows.busyTags()` (tags with at least one un-shed flow). For every tag in `st.connTagsLocked()` where `th == st.stray || !busy[th.tag]`, close all open sockets in `th.udp`. For each tag with `closed > 0`, add `closed` to `th.udpShedCredit` (so subsequent replacement QUIC sockets are NOT counted as `udp_redials`), and add `closed` to `udpClosed`.
  5. `connsOpen` = total remaining connections across `st.connTagsLocked()`.
- **Response `data` (`ShedResult`)**:
  ```json
  {
    "running": true,
    "closed": 3,
    "open": 12,
    "connsClosed": 1,
    "connsOpen": 8,
    "orphansClosed": 0,
    "udpClosed": 0
  }
  ```
  - Note: `XrayShedResult.from` requires `"closed"` and `"open"`.

---

## 5. Passive Health State Machine (`xray/health.go`)

### 5.1 Threshold Defaults (`HealthParams.normalized()`)
Any field `<= 0` is replaced by its default:

| JSON Field | Default | Unit | Meaning |
|---|---|---|---|
| `dialStallMs` | `3000` | ms | Unfinished dial becomes a problem after this duration |
| `writeStallMs` | `4000` | ms | Pending write without read becomes a problem after this duration |
| `quietMs` | `4000` | ms | `dead` verdict requires no read on the tag for at least this duration |
| `windowMs` | `60000` | ms | Problems older than `windowMs` are forgotten |
| `deadConns` | `2` | count | Independent problem connections required for `dead` |
| `uploadBytes` | `262144` (`256 * 1024`) | bytes | Pending writes `>= uploadBytes` are treated as active upload (TCP ACKs), not a stall |
| `minRequestBytes` | `64` | bytes | A non-fresh connection (or tag stats counter) must write `>= 64` bytes to be considered stalled |

### 5.2 Verdicts, Reasons & Signals
- **Verdicts**: `"ok"`, `"suspect"`, `"dead"`, `"unknown"`
- **Reasons** (machine-readable):
  - Non-problem reasons: `"reading"`, `"no_traffic"`, `"awaiting_reply"`, `"ignored"`
  - Problem reasons in priority tie-break order (`healthReasonOrder`):
    1. `"dial_failed"`
    2. `"dial_stalled"`
    3. `"no_reply"`
    4. `"tag_no_reply"`
    5. `"udp_redials"`
- **`signals` array**: Ordered subset of `["conn", "udp", "counters"]`:
  - Include `"conn"` if `th.sawConn || th.dialsFailed > 0`
  - Include `"udp"` if `th.udpSockets > 0`
  - Include `"counters"` if `th.counterSampled` (i.e. stats feature present and sampled at least once)
- **Ignored protocols** (`ignoredProtocol`): `"freedom"`, `"blackhole"`, `"dns"`, `"loopback"`.
  - Their `ignored` flag is `true`. Their TCP/UDP sockets are still tracked in `th.conns` / `th.udp` for `shedConns` and `closeAll()`, but dials/verdicts are NOT evaluated; `evaluateHealth` immediately returns `verdict: "unknown", reason: "ignored"`.
- **Protocol name (`handlerProtocol`)**: Extracted from the inner proxy package name (e.g., `"vless"`, `"trojan"`, `"hysteria"`, `"shadowsocks_2022"`, `"freedom"`, `"blackhole"`, `"dns"`, `"loopback"`).

### 5.3 Dial Attribution & Socket Tracking
Every outgoing socket dialed by the managed instance is intercepted by the system dialer wrapper:
1. If context belongs to a registered probe instance (`probeSet(instance) != nil`): record in probe `socketSet` (if already released, close socket and return `"instance is closed"`). Do NOT track in passive health.
2. If `instance.IsClosed()`: return `"instance is closed"`.
3. If `healthCurrent == nil`, or `(instance != nil && instance != st.instance)`, or `(instance == nil && lastOutboundTag.HasPrefix("__libxray_ping_"))`: pass through untracked.
4. **Tag attribution (`attribute`)**:
   - Primary: last outbound tag from `session.OutboundsFromContext(ctx)`.
   - Fallback (for mux/xhttp workers whose context lacks an outbound tag): match `dest.Address` (lowercased, brackets stripped) against `addrTags` map built from `outbounds[].settings` (walking up to depth 6 for `"address"`/`"port"` and `"endpoint"`). Lookup `"host:port"` first, then `"host"`. Ambiguous addresses shared by multiple tags map to `""`.
   - If no tag matches (`th == nil`): increment `st.unattributed`, track socket in `st.stray` (UDP -> `st.stray.udp.add`, TCP -> `wrap(st.stray, conn)`). `stray` is counted in `runtimeStats` and shed by `shedConns`, never evaluated in `HealthReport.tags`.
5. **UDP sockets** (non-ignored tag): NOT wrapped (QUIC/finalmask need raw socket). Increment `th.udpSockets`. If `th.udpShedCredit > 0`, decrement `th.udpShedCredit` and return; else append `now` to `th.udpRecent` (capped at `32` entries) and ring `healthBell`.
6. **TCP dials & connections** (non-ignored tag):
   - `beginDial`: record `start = now` in `th.dials`. If `st.idleSamples >= 10`, ring `healthBell`.
   - `endDial`: remove from `th.dials`. If `err == nil`, `dialsOK++`. If `err != nil && ctx.Err() == nil`, `dialsFailed++`, append `{at: now, kind: "dial_failed"}` to `th.problems` (capped at `32`), ring `healthBell`. (Cancelled dials like happy-eyeballs losers are NOT failures.)
   - Wrap `net.Conn` in `healthConn` (no `ReaderFrom`/`WriterTo`/`syscall.Conn` so `readv`/`writev`/`splice` cannot bypass counters):
     - `Read` (`n > 0`): `bytesRead += n`, `th.lastRead = now`, `c.lastActive = now`, if `n >= 512` `c.lastBulk = now`. On first read (`c.firstRead == 0`), set `th.firstByteMs = (now - opened) / 1ms`. Clear `c.pendingSince = 0, c.pendingWritten = 0`. If `th.wantRead` CAS `true -> false`, ring `healthBell`.
     - `Write` (`n > 0`): `bytesWritten += n`, `c.lastActive = now`, if `n >= 512` `c.lastBulk = now`. If `c.pendingSince == 0`, set `c.pendingSince = now`. `c.pendingWritten += n`.
     - `Close`: once via `closed` CAS, remove from `th.conns`; if `pendingSince != 0`, append `{since, until: now, written: pendingWritten, fresh: firstRead == 0}` to `th.closedPending` (capped at `32`).

### 5.4 Stats Counter Sampling (`st.sample`)
Executed inside `st.report()` for every non-ignored tag that has `upCounter` and `downCounter`:
- First sample initializes `counterUp = up`, `counterDown = down`, `counterSampled = true`.
- Subsequent samples:
  - If `down > counterDown`: update `th.lastRead = max(th.lastRead, now)`, reset `counterPendingSince = 0`, `counterPendingBytes = 0`, mark `moved = true`.
  - Else if `up > counterUp`: if `counterPendingSince == 0`, set `counterPendingSince = now`; `counterPendingBytes += (up - counterUp)`; mark `moved = true`.
- If any tag `moved`: `st.idleSamples = 0`; else if `st.idleSamples < 10`: `st.idleSamples++`.

### 5.5 Exact `evaluateHealth(in, now, p)` State Machine
All internal timestamps are monotonic nanoseconds (`ms = 1_000_000` ns):

1. **Ignored check**:
   - If `in.ignored`: return `{verdict: "unknown", reason: "ignored", issues: 0, next: 0}`.
2. **Cutoff calculation**:
   - `cutoff = now - p.WindowMs * ms`
   - If `in.lastRead > cutoff`: `cutoff = in.lastRead` (any read clears all prior problems).
3. **Helper `later(at)`**: tracks the earliest future wakeup time `next > now` (`if at > now && (next == 0 || at < next) { next = at }`).
4. **Helper `consider(at, kind) -> bool`**:
   - If `at > now`: call `later(at)`, return `false`.
   - If `at <= cutoff`: return `false`.
   - Otherwise: call `later(at + p.WindowMs * ms)` (problem expiration time), `counts[kind]++`, return `true`.
5. **Evaluate problem sources**:
   - **Recorded problems** (`in.problems`, e.g. `"dial_failed"`): for each `problem`, if `consider(problem.at, problem.kind)` then `issues++`.
   - **Stalled in-flight dials** (`in.dialStarts`): for each `start`, if `consider(start + p.DialStallMs*ms, "dial_stalled")` then `issues++`.
   - **Pending connections** (`in.pendings` = `closedPending` + open conns with `pendingSince != 0`):
     - Skip if `pending.written >= p.UploadBytes` OR (`!pending.fresh && pending.written < p.MinRequestBytes`).
     - Let `at = pending.since + p.WriteStallMs*ms`.
     - Skip if `pending.until != 0 && pending.until < at` (closed before stalling).
     - If `consider(at, "no_reply")` then `issues++`.
   - **Tag-level stats counters** (`tagIssue`, does NOT increment `issues`):
     - If `in.counterPendingSince != 0 && in.counterPendingBytes >= p.MinRequestBytes && in.counterPendingBytes < p.UploadBytes`:
       `tagIssue = consider(in.counterPendingSince + p.WriteStallMs*ms, "tag_no_reply")`.
   - **UDP QUIC redials** (`udpIssue`, does NOT increment `issues`):
     - Count `udpAfter` = number of `created` in `in.udpSockets` where `created > cutoff`.
     - If `udpAfter >= p.DeadConns && len(in.udpSockets) > 0`:
       `udpIssue = consider(in.udpSockets[len(in.udpSockets)-1] + p.WriteStallMs*ms, "udp_redials")`.
6. **Verdict decision**:
   - `issues >= p.DeadConns`:
     - Let `quietAt = in.lastRead + p.QuietMs*ms`.
     - If `in.lastRead == 0 || now >= quietAt`: `verdict = "dead"`.
     - Else: `verdict = "suspect"`, call `later(quietAt)`.
   - Else if `issues > 0 || tagIssue || udpIssue`:
     - `verdict = "suspect"`.
   - Else if `in.lastRead != 0`:
     - `verdict = "ok"`, `reason = "reading"`.
   - Else if `in.activity` (`sawConn || len(dials) > 0 || dialsFailed > 0 || udpSockets > 0 || counterPendingSince != 0`):
     - `verdict = "unknown"`, `reason = "awaiting_reply"`.
   - Else:
     - `verdict = "unknown"`, `reason = "no_traffic"`.
7. **Reason selection (when `reason == ""`)**:
   - Iterate `healthReasonOrder = ["dial_failed", "dial_stalled", "no_reply", "tag_no_reply", "udp_redials"]`; pick first `kind` achieving the strict maximum (`counts[kind] > best`).
8. **Return** `{verdict, reason, issues, next}`.

### 5.6 `generation`, `seq` & Long-Polling (`HealthWait`)
- **`generation` (`uint64`)**: Global atomic counter starting at `0`, incremented by `1` on each `healthStart()` (stays at last value when stopped).
- **`seq` (`uint64`)**: Global atomic counter initialized to `1` at process startup. Incremented by `1` on:
  1. `healthStart()`
  2. `healthStop()` (only if `healthCurrent` was non-nil)
  3. Any `st.report()` call where at least one tag's evaluated `verdict` differs from `st.published[tag]` (note: `st.published` starts empty, so the very first `report()` on a new instance records `"unknown"`/`"ignored"` verdicts for every tag and increments `seq`!).
- **Tag ordering**: Tags in `HealthReport.tags` are sorted by config appearance order from `parseHealthConfig`, then lexicographically for any tags not found in JSON.
- **`wantRead`**: In `st.report()`, `th.wantRead.Store(!th.ignored && v.verdict != "ok")` so the next read wakes waiters immediately.
- **`HealthWait(after, timeout, params)` loop**:
  1. Normalize `params`; clamp `timeout <= 60s`. `deadline = now + timeout`.
  2. Loop:
     - Capture `bell := healthBell()` **before** evaluating state so no ring between evaluation and `select` is missed.
     - If `healthCurrent != nil`, run `report, next = st.report(p)` and pick sampler interval: `1s` (`healthSampleFast`) if `idleSamples < 10`, else `5s` (`healthSampleSlow`). Else `report = notRunningReport()` (`running: false`, `tags: []`).
     - If `report.seq != after || time.Until(deadline) <= 0`: return `report`.
     - Compute `wait = min(remaining, interval_if_running, untilNext_if_next_nonzero)`, clamped to `>= 1ms`.
     - Wait on `select { <-bell, <-timer(wait) }`.

### 5.7 `HealthReport` & `HealthTag` JSON Schema
```json
{
  "running": true,
  "generation": 1,
  "seq": 2,
  "tags": [
    {
      "tag": "proxy",
      "protocol": "vless",
      "ignored": false,
      "mux": false,
      "verdict": "ok",
      "reason": "reading",
      "issues": 0,
      "signals": ["conn", "counters"],
      "dialsOk": 1,
      "dialsFailed": 0,
      "dialsInFlight": 0,
      "udpSockets": 0,
      "openConns": 1,
      "bytesRead": 4096,
      "bytesWritten": 512,
      "counterUplink": 512,
      "counterDownlink": 4096,
      "lastReadAgoMs": 120,
      "firstByteMs": 85
    }
  ],
  "unattributed": 0
}
```
- `counterUplink`, `counterDownlink`: `-1` when `counterSampled == false` (stats not enabled/sampled yet).
- `lastReadAgoMs`: `-1` when `lastRead == 0` (never read).
- `firstByteMs`: `-1` when no wrapped connection has read a byte yet.
- `tags` and `signals`: always arrays (`[]`), never `null`.

---

## 6. Root `env` Configuration Keys

Xray configuration JSON accepts a root `"env"` object (`map[string]string`). Before building/starting the instance (`xray-core/infra/conf/xray.go`), all key-value pairs in root `"env"` are applied to the process environment (`os.Setenv(key, value)`). Swift `XrayCoreInvoke.injectingAssetLocation(_:into:extraEnv:)` strips any case-variant of `"env"` (`key.uppercased().lowercased() == "env"`) and writes the normalized `"env"` object.

| Root `env` Key | Value Format | Semantics |
|---|---|---|
| `"xray.location.asset"` | Directory path string | Directory containing `geoip.dat` / `geosite.dat`. Swift omits this key when the directory string is empty (to avoid relative CWD lookup). |
| `"xray.location.cert"` | Directory path string | Directory containing TLS CA certificates. Set to the same directory as `xray.location.asset` by `injectingAssetLocation` when non-empty. |
| `"xray.tun.fd"` | Decimal integer string (e.g. `"17"`) | File descriptor of the TUN interface passed by Apple `NetworkExtension` (`utun` with 4-byte `[0,0,0,2]`/`[0,0,0,30]` family header on `target_vendor = "apple"`) or Android `VpnService` / Linux `IFF_NO_PI` (raw Layer-3 IPv4/IPv6 packets on non-Apple targets).<br>**`dupfd` ownership contract**:<br>1. Parse integer fd from `xray.tun.fd` (fallback `XRAY_TUN_FD`).<br>2. Duplicate via `fcntl(providedFd, F_DUPFD_CLOEXEC, 0)`.<br>3. Set non-blocking (`O_NONBLOCK`) on the **duplicated** fd (on error, close only the duplicate).<br>4. Wrap only the duplicate for TUN I/O and close **only the duplicate** when the TUN inbound/instance stops (`ownsFd: false`). The original `providedFd` remains owned by the host (`NetworkExtension` or `ParcelFileDescriptor`). |

---

## 7. Cross-Platform Extensions (`apiVersion: 3`)

In addition to `queryStats` (cumulative totals), `sc-ffi` implements the Android `apiVersion: 3` extensions without locking `coreServerMu`:
- `trafficStats`: `{ "reset"?: bool }` -> `{ "running": bool, "outbounds": { "<tag>": { "up": u64, "down": u64 } } | null }` (returns per-tag byte deltas since the previous `reset: true` call while keeping `queryStats` cumulative).
- `balancerStatus`: `{ "tags"?: string[] }` -> `{ "balancers": [{ "tag": string, "targets": string[], "error"?: string }], "observations": [{ "tag": string, "alive": bool, "delay": int64, "lastSeen": int64 }] }`.
- `pingBatch`: supports optional `"method": "HEAD" | "GET"` (`"HEAD"` default; `"GET"` drains up to 64 KiB of response body).
- `pingBatchStart` / `pingBatchPoll`: caller-supplied `"id"` wrapper around `PingStreamRegistry` returning `{ "finished": bool, "results": [{ "done": bool, "success": bool, "delay": int64, "error"?: string }] }`.
- `runtimeStats` resident memory: uses `task_info(MACH_TASK_BASIC_INFO)` (`phys_footprint` / `resident_size`) on Apple platforms and `/proc/self/statm` (`VmRSS`) on Linux/Android.
- `releaseMemory`: `{}` -> `{}` (triggers platform allocator page relief — `malloc_zone_pressure_relief(NULL, 0)` on Apple, `dlsym("mallopt")` `M_PURGE_ALL`/`M_PURGE` on Android API 24+, and `malloc_trim(0)` on glibc Linux).
- `countGeoData`: `{ "name"?: string, "geoType"?: "ip" | "domain", "datDir": string }` -> `{ "categoryCount": usize, "ruleCount": usize, "codes": [{ "code": string, "ruleCount": usize }] }` (streaming protobuf counter over `<name>.dat`, bounded to 64 MiB per entry; errors `"missing datDir"` if `datDir == ""`).

---

## 8. Additional Methods in Upstream `libXray` `Invoke` Router

For completeness, `invoke.go` / `invoke_model.go` also define these non-tunnel utility methods under `apiVersion: 3`:
- `decodeSubscriptionText`: `{ "text"?: string, "age"?: { "secretKey"?: string } }` -> `{ "text": string }`
- `convertShareLinksToXrayJson`: `{ "text"?: string, "age"?: { "secretKey"?: string } }` -> Xray JSON object
- `convertXrayJsonToShareLinks`: `{ "xrayJson"?: string }` -> `{ "links"?: string }`
- `generateAgeKeyPair`: `{ "keyType"?: "x25519" | "hybrid" }` -> `{ "secretKey"?: string, "publicKey"?: string }`

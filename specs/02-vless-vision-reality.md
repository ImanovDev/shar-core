# `shar-core` Wire & Protocol Engineering Specification

Derived directly from:
- `xray-core` `v26.11.9` (`/private/tmp/xray-oracle/v26.11.9/xray-core`)
- `github.com/xtls/reality` `v0.0.0-20261108101329-4bb46b2afd8b`
- `github.com/refraction-networking/utls` `v1.8.3-0.20261108164504-a13c59ffe98b`

All multi-byte integer fields are **big-endian** unless explicitly noted.

---

## 1. VLESS Request & Response Wire Format

Source: `proxy/vless/encoding/encoding.go`, `proxy/vless/encoding/addons.go`, `proxy/vless/encoding/addons.pb.go`, `proxy/vless/outbound/outbound.go`, `common/protocol/address.go`, `common/protocol/headers.go`, `common/protocol/payload.go`.

### 1.1 Request Header

```
+----------+----------+------------+-----------------+---------+------+-----------+-------------------+
| version  |   uuid   | addons_len | addons_protobuf | command | port | addr_type |       addr        |
|   1 B    |   16 B   |    1 B     |  addons_len B   |   1 B   | 2 B  |    1 B    |     variable      |
+----------+----------+------------+-----------------+---------+------+-----------+-------------------+
                                                                 \_____________ omitted when ____________/
                                                                     command == 0x03 (Mux) or 0x04 (Rvs)
```

| Field | Size | Encoding / Values |
| :--- | :--- | :--- |
| `version` | `1 B` | `0x00` (`encoding.Version`) |
| `uuid` | `16 B` | Raw 16-byte user UUID (`MemoryAccount.ID.Bytes()`, big-endian RFC 4122 bytes) |
| `addons_len` | `1 B` | `u8` byte length of `addons_protobuf` (`0x00` when `Flow != "xtls-rprx-vision"`) |
| `addons_protobuf` | `addons_len B` | Proto3-encoded `xray.proxy.vless.encoding.Addons` (see §1.2) |
| `command` | `1 B` | `0x01` = TCP (`RequestCommandTCP`), `0x02` = UDP (`RequestCommandUDP`), `0x03` = Mux (`RequestCommandMux`), `0x04` = Reverse (`RequestCommandRvs`) |
| `port` | `2 B` | `u16` BE. **Omitted** when `command == 0x03` or `0x04` (`encoding.go:50`) |
| `addr_type` | `1 B` | **Omitted** when `command == 0x03` or `0x04`. Values: `0x01` = IPv4, `0x02` = Domain, `0x03` = IPv6 (`payload.go:13-15`) |
| `addr` | `variable` | **Omitted** when `command == 0x03` or `0x04`. Encoding per `addr_type`:<br>• `0x01`: `4 B` raw IPv4<br>• `0x02`: `1 B` length `L` (`u8`) + `L B` domain (`[0-9a-zA-Z\-._]`, checked `len <= 256` by `isDomainTooLong`, though `byte(256)` overflows `u8`; enforce `1..=255`)<br>• `0x03`: `16 B` raw IPv6 |

**Outbound UDP / Vision / Cone rules (`outbound.go:246-258, 303-307`)**:
- `Flow == "xtls-rprx-vision-udp443"`: sets `allowUDP443 = true` and truncates `requestAddons.Flow` to the first 16 bytes (`"xtls-rprx-vision"`).
- `Flow == "xtls-rprx-vision"` with `command == 0x02` (UDP) and `port == 443` and `!allowUDP443`: rejected locally (`"XTLS rejected UDP/443 traffic"`).
- When `command == 0x02` (UDP) AND (`Flow == "xtls-rprx-vision"` OR (`cone == true && port != 53 && port != 443`)):
  - Outbound rewrites `command = 0x03` (`Mux`), internal destination `"v1.mux.cool:666"`, omits `port`/`addr_type`/`addr` from the VLESS request header, and frames UDP packets via XUDP (§3).

### 1.2 Addons Protobuf (`addons.proto`)

```protobuf
syntax = "proto3";
package xray.proxy.vless.encoding;
message Addons {
  string Flow = 1;
  bytes Seed = 2;
}
```

- `EncodeHeaderAddons` (`addons.go:17-37`) only marshals `Addons` when `addons.Flow == "xtls-rprx-vision"`; otherwise it writes a single `0x00` byte.
- When `Flow == "xtls-rprx-vision"` and `Seed` is empty, the exact serialized protobuf is **18 bytes** (`addons_len = 0x12`):
  ```
  12 0a 10 78 74 6c 73 2d 72 70 72 78 2d 76 69 73 69 6f 6e
  │  │  │  └──────────────── "xtls-rprx-vision" (16 B) ────────────┘
  │  │  └─ string length = 16
  │  └─ field 1, wire type 2 (length-delimited): (1 << 3) | 2 = 0x0a
  └─ addons_len = 18
  ```

### 1.3 Response Header

```
+----------+------------+-----------------+
| version  | addons_len | addons_protobuf |
|   1 B    |    1 B     |  addons_len B   |
+----------+------------+-----------------+
```

- `version` (`1 B`): MUST equal `request.Version` (`0x00`), else error.
- `addons_len` (`1 B`): `u8` length of `addons_protobuf`. Current `xray-core` inbound (`inbound.go:544`) sends empty `Addons{}`, i.e. `[0x00, 0x00]` on the wire, though `DecodeResponseHeader` supports parsing non-zero proto3 `Addons`.

### 1.4 Non-Vision Body Framing

- **TCP (`0x01`)**: Raw bidirectional byte stream.
- **UDP (`0x02`, non-Mux)**: Each packet is framed with a `2 B` big-endian length prefix (`LengthPacketReader` / `MultiLengthPacketWriter`, `addons.go:87-191`):
  ```
  +-------------+-------------------+
  | payload_len |      payload      |
  |   2 B BE    |   payload_len B   |
  +-------------+-------------------+
  ```
  `MultiLengthPacketWriter` drops packets with `len == 0` or `len + 2 > 8192` (`buf.Size = 8192`, max `8190` bytes per buffer).
- **Mux (`0x03`)**: XUDP framing (§3).

---

## 2. XTLS Vision (`xtls-rprx-vision`) State Machine

Source: `proxy/proxy.go` (`TrafficState`, `VisionReader`, `VisionWriter`, `XtlsFilterTls`, `XtlsPadding`, `XtlsUnpadding`, `IsCompleteRecord`, `ReshapeMultiBuffer`, `UnwrapRawConn`), `proxy/vless/outbound/outbound.go`, `common/buf/buffer.go` (`buf.Size = 8192`).

### 2.1 Outer Transport Preconditions (Client)

- Outer TLS connection MUST have negotiated **TLS 1.3** (`0x0304`) or REALITY (`outbound.go:268-276, 346-356`).
- Outer transport MUST be raw TCP/TLS/REALITY without intermediate framing layers (WebSocket/gRPC/etc. cannot be unwrapped for direct copy).
- When `Flow == "xtls-rprx-vision"` is combined with XUDP (`Command = 0x03`):
  - Uplink chain: `Application -> XUDP PacketWriter -> VisionWriter -> Outer TLS/REALITY`
  - Downlink chain: `Outer TLS/REALITY -> VisionReader -> BufferedReader -> XUDP PacketReader -> Application`

### 2.2 `TrafficState` Initialization (`NewTrafficState`)

Shared across uplink and downlink for a single VLESS connection:

```rust
struct TrafficState {
    user_uuid: [u8; 16],
    number_of_packet_to_filter: i32, // init: 8
    enable_xtls: bool,               // init: false
    is_tls12_or_above: bool,         // init: false
    is_tls: bool,                    // init: false
    cipher: u16,                     // init: 0
    remaining_server_hello: i32,     // init: -1
    // Client uses OutboundState for uplink writer & downlink reader:
    writer: WriterLinkState, // is_padding: true, writer_direct_copy: false
    reader: ReaderLinkState, // within_padding_buffers: true, reader_direct_copy: false,
                             // remaining_command: -1, remaining_content: -1,
                             // remaining_padding: -1, current_command: 0
}
```

### 2.3 Inner TLS Detection: `XtlsFilterTls` (`proxy.go:624-675`)

Runs on **both** uplink (`VisionWriter` before padding) and downlink (`VisionReader` after unpadding) while `number_of_packet_to_filter > 0`.

Constants:
- `TlsClientHandShakeStart = [0x16, 0x03]`
- `TlsServerHandShakeStart = [0x16, 0x03, 0x03]`
- `TlsApplicationDataStart = [0x17, 0x03, 0x03]`
- `TlsHandshakeTypeClientHello = 0x01`
- `TlsHandshakeTypeServerHello = 0x02`
- `Tls13SupportedVersions = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]`
- Recognized TLS 1.3 cipher suites (`Tls13CipherSuiteDic`):
  - `0x1301` (`TLS_AES_128_GCM_SHA256`) -> enables XTLS
  - `0x1302` (`TLS_AES_256_GCM_SHA384`) -> enables XTLS
  - `0x1303` (`TLS_CHACHA20_POLY1305_SHA256`) -> enables XTLS
  - `0x1304` (`TLS_AES_128_CCM_SHA256`) -> enables XTLS
  - `0x1305` (`TLS_AES_128_CCM_8_SHA256`) -> **does NOT enable XTLS** (recognized in dict, excluded at `proxy.go:658`)

Algorithm per buffer `b` in `MultiBuffer`:
1. `number_of_packet_to_filter -= 1`
2. If `b.len() >= 6`:
   - **ServerHello**: if `b[0..3] == [0x16, 0x03, 0x03]` AND `b[5] == 0x02`:
     - `remaining_server_hello = ((u16::from_be_bytes([b[3], b[4]])) as i32) + 5`
     - `is_tls12_or_above = true`
     - `is_tls = true`
     - If `b.len() >= 79 && remaining_server_hello >= 79`:
       - `session_id_len = b[43] as usize` (offset: 5B record header + 4B handshake header + 2B version + 32B random = 43)
       - (Guard `43 + session_id_len + 3 <= b.len()` in Rust; Go reads `b[43 + session_id_len + 1 .. + 3]`)
       - `cipher = u16::from_be_bytes([b[44 + session_id_len], b[45 + session_id_len]])`
   - **ClientHello**: else if `b[0..2] == [0x16, 0x03]` AND `b[5] == 0x01`:
     - `is_tls = true`
3. If `remaining_server_hello > 0`:
   - `end = min(remaining_server_hello as usize, b.len())`
   - `remaining_server_hello -= b.len() as i32`
   - Search `b[..end]` for subslice `[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]`:
     - If found:
       - If `cipher` is in `{0x1301, 0x1302, 0x1303, 0x1304}`: `enable_xtls = true`
       - `number_of_packet_to_filter = 0`
       - `return`
     - Else if `remaining_server_hello <= 0`:
       - (Inner TLS 1.2 or older confirmed)
       - `number_of_packet_to_filter = 0`
       - `return`

### 2.4 Vision Padding Wire Format (`XtlsPadding`, `proxy.go:501-537`)

```
+-----------------------+---------+-------------+-------------+-------------+-------------+
| user_uuid (1st only)  | command | content_len | padding_len |   content   |   padding   |
|        16 B           |   1 B   |   2 B BE    |   2 B BE    | content_len | padding_len |
+-----------------------+---------+-------------+-------------+-------------+-------------+
```

- **16-byte UUID prefix**: Written **only on the very first padded frame** emitted by `VisionWriter` (`writeOnceUserUUID`), then cleared (`None`). Note: `VisionWriter` and `VisionReader` have independent first-frame UUID prefixes per direction.
- **Command byte** (`1 B`):
  - `0x00` = `CommandPaddingContinue` — more padded frames follow.
  - `0x01` = `CommandPaddingEnd` — last padded frame; subsequent bytes are unpadded **but still go through the outer TLS connection** (used for non-TLS traffic, TLS <= 1.2, or TLS 1.3 with `0x1305`).
  - `0x02` = `CommandPaddingDirect` — last padded frame; **all subsequent bytes on this direction bypass outer TLS and go directly over the raw TCP socket** (XTLS splice / direct copy).
- **Default `testseed`**: `[900, 500, 900, 256]` (used whenever `len(account.Testseed) < 4`).
- **Padding length formula** (`content_len = b.len()` or `0` if empty camouflage frame; `BUF_SIZE = 8192`):
  - If `content_len < testseed[0]` AND `long_padding == true`:
    - `padding_len = rand_uniform_u32(0..testseed[1]) + testseed[2] - content_len`
    - With default seed: `rand(0..500) + 900 - content_len`, making `content_len + padding_len` in `[900, 1399]`.
  - Else:
    - `padding_len = rand_uniform_u32(0..testseed[3])` (with default seed: `0..=255`).
  - **Clamp**:
    - `if padding_len > 8192 - 21 - content_len { padding_len = 8192 - 21 - content_len }`
    - (`21 = 16 B UUID + 5 B frame header`; ensures total emitted frame `<= 8192` bytes.)
  - Padding bytes are `padding_len` bytes (content ignored by receiver; `0x00` or uninitialized pool bytes in Go).

### 2.5 `VisionWriter` State Machine (`proxy.go:326-409, 412-498`)

Initial request timing (`outbound.go:322-344`):
- After encoding the VLESS request header into a buffered writer, the client waits up to **500 ms** for the first inner payload chunk so VLESS header + first Vision frame coalesce in one outer TLS record.
- If the 500 ms timeout fires before any payload arrives (`outbound.go:331-337`), `VisionWriter` is called with an empty marker `[None]` -> emits `XtlsPadding(empty, CommandPaddingContinue (0x00), &uuid, long_padding = true)` (a `900..1399` byte camouflage block) and flushes.

On each `WriteMultiBuffer(mb)`:
1. **Direct-copy switch check** (armed on the *previous* write):
   - If `writer_direct_copy == true`:
     - Suppress outer TLS `close_notify` (when closing later, close underlying TCP socket directly without sending TLS `close_notify` alert, preventing `BAD_RECORD_MAC` in peer's inner TLS).
     - Unwrap underlying raw TCP `TcpStream` (bypassing outer TLS/REALITY encryption).
     - Set `writer_direct_copy = false`.
   - (If `is_padding == false` and already switched, write `mb` directly to raw TCP.)
2. **Filter inner TLS**:
   - If `number_of_packet_to_filter > 0`: run `XtlsFilterTls(&mb, &state)`.
3. **If `is_padding == true`**:
   - **Empty camouflage write**: emit `XtlsPadding(nil, 0x00, &uuid, true)`.
   - **Normal write**:
     1. Compute `is_complete = IsCompleteRecord(mb)`:
        - Scans the concatenated bytes of `mb` verifying that it consists of one or more **exact** TLS ApplicationData records (`0x17 0x03 0x03 <len: u16 BE> <len bytes>`) with zero trailing/partial bytes (`header_len == 5 && record_len == 0` at end).
     2. `mb = ReshapeMultiBuffer(mb)`:
        - For any chunk `b` with `b.len() >= 8192 - 21` (`8171`):
          - Find `idx = last_index_of(b, [0x17, 0x03, 0x03])`.
          - If `idx < 21 || idx > 8171`: set `idx = 8192 / 2` (`4096`).
          - Split `b` into `b[..idx]` and `b[idx..]`.
     3. Set `long_padding = state.is_tls`.
     4. Loop over `i, b` in `mb`:
        - **Branch 1 — Inner TLS ApplicationData detected**:
          If `state.is_tls && b.len() >= 6 && b[0..3] == [0x17, 0x03, 0x03] && is_complete`:
          - If `state.enable_xtls`: set `writer_direct_copy = true` (takes effect on the *next* write!).
          - `command =`
            - if `i < mb.len() - 1`: `0x00` (`CommandPaddingContinue`)
            - else if `state.enable_xtls`: `0x02` (`CommandPaddingDirect`)
            - else: `0x01` (`CommandPaddingEnd`)
          - Replace `mb[i] = XtlsPadding(b, command, &uuid, true)` (note `longPadding` forced `true` here!)
          - Set `is_padding = false`, `long_padding = false`, `continue`.
        - **Branch 2 — Non-TLS-1.2+ early termination**:
          Else if `!state.is_tls12_or_above && state.number_of_packet_to_filter <= 1`:
          - Set `is_padding = false`
          - Replace `mb[i] = XtlsPadding(b, CommandPaddingEnd (0x01), &uuid, long_padding)`
          - **`break`** (remaining chunks `mb[i+1..]` are written unpadded!).
        - **Branch 3 — Continue padding**:
          - `command = 0x00` (or `0x01`/`0x02` if `i == mb.len() - 1 && !is_padding`, unreachable in normal flow).
          - Replace `mb[i] = XtlsPadding(b, command, &uuid, long_padding)`.
4. Write all resulting buffers in `mb` to the current underlying writer (outer TLS if not yet switched).

### 2.6 `VisionReader` & `XtlsUnpadding` State Machine (`proxy.go:203-289, 540-621`)

Per-direction reader state:
- `within_padding_buffers: bool` (init `true`)
- `reader_direct_copy: bool` (init `false`)
- `remaining_command: i32` (init `-1`)
- `remaining_content: i32` (init `-1`)
- `remaining_padding: i32` (init `-1`)
- `current_command: u8` (init `0`)

On each `ReadMultiBuffer()`:
1. Read `buffer` from current reader (initially outer TLS/REALITY decrypted stream).
2. If `buffer.is_empty()`, return as-is.
3. If `reader_direct_copy == true`: return `buffer` immediately (reader is already raw TCP).
4. If `within_padding_buffers || number_of_packet_to_filter > 0`:
   - For each chunk `b` in `buffer`, run `XtlsUnpadding(b)`:
     - **Initial state check** (`remaining_command == -1 && remaining_content == -1 && remaining_padding == -1`):
       - If `b.len() >= 21 && b[..16] == state.user_uuid`:
         - Advance `b` by 16 bytes; set `remaining_command = 5`.
       - Else:
         - Return `b` unmodified (not a Vision-padded block).
     - **Byte/slice loop while `b.len() > 0`**:
       - If `remaining_command > 0`: consume 1 byte `d` from `b`:
         - `remaining_command == 5`: `current_command = d`
         - `remaining_command == 4`: `remaining_content = (d as i32) << 8`
         - `remaining_command == 3`: `remaining_content |= d as i32`
         - `remaining_command == 2`: `remaining_padding = (d as i32) << 8`
         - `remaining_command == 1`: `remaining_padding |= d as i32`
         - `remaining_command -= 1`
       - Else if `remaining_content > 0`:
         - `n = min(b.len(), remaining_content as usize)`
         - Append `b[..n]` to `out`, advance `b` by `n`, `remaining_content -= n as i32`.
       - Else (`remaining_padding > 0`):
         - `n = min(b.len(), remaining_padding as usize)`
         - Discard `n` bytes from `b`, `remaining_padding -= n as i32`.
       - **Block completion check**: if `remaining_command <= 0 && remaining_content <= 0 && remaining_padding <= 0`:
         - If `current_command == 0` (`CommandPaddingContinue`):
           - `remaining_command = 5` (next Vision frame header follows immediately).
         - Else (`current_command != 0`):
           - Reset `remaining_command = -1`, `remaining_content = -1`, `remaining_padding = -1`.
           - If `b.len() > 0`, append remaining bytes of `b` to `out` and `break`.
   - After unpadding all chunks in `buffer`:
     - If `remaining_content > 0 || remaining_padding > 0 || current_command == 0`:
       - `within_padding_buffers = true`
     - Else if `current_command == 1` (`CommandPaddingEnd`):
       - `within_padding_buffers = false`
     - Else if `current_command == 2` (`CommandPaddingDirect`):
       - `within_padding_buffers = false`
       - `reader_direct_copy = true`
5. If `number_of_packet_to_filter > 0`:
   - Run `XtlsFilterTls(&buffer, &mut state)` on the unpadded `buffer`.
6. **Direct-copy cutover** (if `reader_direct_copy` just became `true`):
   - Drain any buffered already-decrypted plaintext (`input`) and any buffered unread raw TLS ciphertext (`rawInput`) from the outer TLS/REALITY connection, appending `input` then `rawInput` to `buffer` in order. (With BoringSSL `SslStream`, drain `SSL_pending` / `read_buf` plaintext and any unconsumed bytes from the socket/BIO buffer before detaching `TcpStream`.)
   - Call `SuppressOuterCloseNotify` on outer TLS/REALITY conn.
   - Replace reader with raw underlying `TcpStream`.
   - Return `buffer`. All future reads come directly from `TcpStream`.

---

## 3. XUDP Mux Wire Format (over VLESS Command `0x03`)

Source: `common/xudp/xudp.go`, `common/mux/frame.go`, `proxy/vless/outbound/outbound.go`.

### 3.1 Full XUDP Packet Layout

Each UDP datagram is sent as one XUDP frame over the VLESS `0x03` stream:

```
+----------+------------+--------+--------+----------------------------------+-------------+---------+
| meta_len | session_id | status | option |         conditional meta         | payload_len | payload |
|  2 B BE  |   2 B BE   |  1 B   |  1 B   | (0 B or net+port+addr[+globalID])|   2 B BE    |   len B |
+----------+------------+--------+--------+----------------------------------+-------------+---------+
           \___________________ meta_len bytes _____________________________/  \__ iff option & 0x01 __/
```

### 3.2 Field Definitions

| Field | Size | Values / Semantics |
| :--- | :--- | :--- |
| `meta_len` | `2 B` | `u16` BE. Byte length of `[session_id .. end of conditional meta]`. Must be `>= 4` (`<= 512` in `mux.FrameMetadata`). Does **not** include `meta_len`, `payload_len`, or `payload`. |
| `session_id` | `2 B` | `u16` BE. `xudp.PacketWriter` always writes `0x0000` (`xudp.go:105`). |
| `status` | `1 B` | `0x01` = `SessionStatusNew` (first packet on stream)<br>`0x02` = `SessionStatusKeep` (subsequent packets)<br>`0x03` = `SessionStatusEnd`<br>`0x04` = `SessionStatusKeepAlive` |
| `option` | `1 B` | Bitmask: `0x01` = `OptionData` (`payload_len` + `payload` follow metadata), `0x02` = `OptionError`. `xudp.PacketWriter` always writes `0x01`. |

#### Conditional Metadata by `status`

1. **`status == 0x01` (`New`)** (`xudp.go:106-114`):
   - `network`: `1 B` — `0x01` (TCP) or `0x02` (UDP). XUDP always writes `0x02`.
   - `port`: `2 B` BE (`u16`).
   - `addr_type`: `1 B` (`0x01` IPv4, `0x02` Domain, `0x03` IPv6) + `addr` bytes (`4 B`, `1 B len + domain`, or `16 B`).
   - `global_id`: `8 B` (written by `xudp.PacketWriter` whenever packet is a user proxy request (`b.UDP != nil`), even if all zeros; `mux.FrameMetadata.UnmarshalFromBuffer` reads it if `b.Len() >= 8` after address).
2. **`status == 0x02` (`Keep`)** (`xudp.go:116-122`, `166-180`):
   - If packet carries a destination address (`b.UDP != nil` / `meta_len > 4 && meta[4] == 0x02`):
     - `network`: `1 B` (`0x02` = UDP)
     - `port`: `2 B` BE (`u16`)
     - `addr_type`: `1 B` + `addr` bytes
     - (**No `global_id`** on `Keep` frames.)
   - Otherwise (no destination override): conditional metadata is empty (`meta_len = 4`).
3. **`status == 0x03` (`End`)**:
   - No conditional address. Note `xudp.PacketReader` treats `0x03` (and any unknown status) as `io.EOF` (`xudp.go:183-185`).
4. **`status == 0x04` (`KeepAlive`)**:
   - No conditional address (`meta_len >= 4`). `xudp.PacketReader` sets `discard = true`, still reads and discards `payload_len + payload` if `meta[3] == 1` (`OptionData`).

#### Payload Section

- Present in `xudp.PacketReader` iff `meta[3] == 0x01` (`option == OptionData`):
  - `payload_len`: `2 B` BE (`u16`).
  - `payload`: `payload_len` bytes.
- `xudp.PacketWriter` skips buffers with `len == 0` or `len + 666 > 8192` (max `7526` bytes per buffer).
- `xudp.PacketReader` discards packets with `payload_len == 0` or `discard == true`.

### 3.3 `GlobalID` Computation (`xudp.GetGlobalID`, `xudp.go:34-79`)

- Enabled when `cone == true` AND inbound is UDP from `"dokodemo-door"`, `"socks"`, `"shadowsocks"`, or `"tun"`; otherwise `[0u8; 8]`.
- Keyed **BLAKE3** (`32`-byte key = `BaseKey`, randomly generated per process or loaded from `XRAY_XUDP_BASEKEY` base64url; output length `8` bytes):
  - `global_id = blake3::keyed_hash(&base_key, inbound_source_addr_string.as_bytes())[..8]`
  - `inbound_source_addr_string` is `inbound.Source.String()`, e.g., `"udp:127.0.0.1:54321"`.

---

## 4. REALITY Client Handshake

Source: `transport/internet/reality/reality.go`, `transport/internet/reality/config.go`, `core/core.go`, and `github.com/xtls/reality` (`tls.go`, `handshake_server_tls13.go`, `handshake_messages.go`).

### 4.1 TLS & KeyShare Preconditions

- Must use **TLS 1.3** (`0x0304`) with `SessionTicketsDisabled = true` (no PSK / session ticket resumption).
- **CRITICAL Server KeyShare Check (`reality/tls.go:215-239`)**:
  The REALITY server iterates `clientHello.keyShares` in wire order:
  1. When `group == 0x11ec` (`X25519MLKEM768`) and `len(data) == 1216` (`1184` ML-KEM-768 encapsulation key + `32` X25519 pubkey): sets `peerPub2 = data[1184..1216]` and continues.
  2. When `group == 0x001d` (`X25519`) and `len(data) == 32`: sets `peerPub = data[0..32]` and **breaks immediately**.
  3. After the loop: **`if peerPub2 == nil`, the server REJECTS the ClientHello and falls back to `dest`!**
  4. If `peerPub == nil`, `peerPub = peerPub2` (uses X25519 share embedded in `X25519MLKEM768`).
  - **Consequence for `shar-core`**:
    - The ClientHello `key_share` extension **MUST** contain `X25519MLKEM768` (`0x11ec`) **before** any standalone `X25519` (`0x001d`) share (or only `X25519MLKEM768` without standalone `X25519`).
    - The client's X25519 private key used for REALITY auth ECDH MUST correspond to `peerPub` (the standalone `X25519` key share if sent after `X25519MLKEM768`, or the trailing 32-byte X25519 key of `X25519MLKEM768` if standalone `X25519` is not sent; in Firefox 148 both reuse the same X25519 key).

### 4.2 `ClientHello` Authentication Payload & Encryption

Fixed ClientHello handshake message layout (`hello.Raw`, **excluding** the 5-byte TLS record header `16 03 01 <len16>`):

```
Offset  Size   Field
0       1      HandshakeType = 0x01 (ClientHello)
1       3      u24 BE handshake body length
4       2      legacy_version = 0x0303 (TLS 1.2)
6       32     random (ClientHello.Random)
38      1      legacy_session_id length = 0x20 (32)
39      32     legacy_session_id (ClientHello.SessionId)
71      ...    cipher_suites, compression_methods, extensions
```

Step-by-step client algorithm (`reality.go:164-200`):

1. **Zero `SessionId` in raw ClientHello**:
   - Build ClientHello with a 32-byte `SessionId` (`hello.Raw[38] == 0x20`) and set `hello.Raw[39..71]` to **`[0u8; 32]`** (all zeros).
2. **Build 16-byte plaintext**:
   ```
   Offset  Size  Value
   0       1     core.Version_x (26 for xray v26.11.9)
   1       1     core.Version_y (11 for xray v26.11.9)
   2       1     core.Version_z (9  for xray v26.11.9)
   3       1     0x00 (reserved)
   4       4     u32 BE Unix timestamp in seconds (now_secs)
   8       8     short_id (0..8 bytes left-aligned, remaining bytes zero-padded)
   ```
3. **ECDH shared secret**:
   - `shared_key = X25519(client_ephemeral_x25519_priv, server_pbk)` (`32 B`), where `server_pbk` is the server's static 32-byte X25519 public key.
4. **Key derivation (HKDF-SHA256)**:
   - `salt = ClientHello.Random[0..20]` (`20 B`, i.e., `hello.Raw[6..26]`)
   - `ikm = shared_key` (`32 B`)
   - `info = b"REALITY"` (`7 B`)
   - `auth_key = HKDF-SHA256(ikm, salt, info, len=32)` -> **32 bytes**.
5. **AEAD Encryption (AES-256-GCM)**:
   - Note: `auth_key` is 32 bytes, so Go's `aes.NewCipher(authKey)` + `cipher.NewGCM` (`crypto.NewAesGcm`) uses **AES-256-GCM** (NOT AES-128-GCM).
   - `key = auth_key` (`32 B`)
   - `nonce = ClientHello.Random[20..32]` (`12 B`, i.e., `hello.Raw[26..38]`)
   - `plaintext` = 16-byte plaintext from Step 2
   - `aad` = entire ClientHello **handshake message** (`hello.Raw[0..]`, starting at `0x01`, **not** including the 5-byte TLS record header), with `hello.Raw[38] == 0x20` and **`hello.Raw[39..71] == [0u8; 32]`** (32 zero bytes in the `SessionId` field!).
   - `ciphertext_with_tag = AES-256-GCM.seal(key, nonce, plaintext, aad)` -> `16 B ciphertext + 16 B GCM tag = 32 B`.
   *(Verified identically on server in `reality/tls.go:256-260`: server copies `sessionId`, zeros `hs.clientHello.sessionId` in `hs.clientHello.original`, and calls `aead.Open(..., hs.clientHello.original)`.)*
6. **Write `SessionId`**:
   - Copy `ciphertext_with_tag` (32 bytes) into `hello.Raw[39..71]`, leaving `hello.Raw[38] == 0x20`.
   - Transmit the TLS record (`16 03 01 <u16 len>` + `hello.Raw`).

### 4.3 Server Certificate Verification vs Fallback Detection

Source: `reality.go:101-140, 207-300`, `reality/handshake_server_tls13.go:142-166`.

Server behavior:
- When ClientHello authenticates (`ServerNames` contains SNI, `ClientVer` in `[MinClientVer, MaxClientVer]`, `|now - ClientTime| <= MaxTimeDiff`, `ClientShortId` in `ShortIds`), the REALITY server completes TLS 1.3 using an ephemeral **Ed25519** certificate whose trailing 64-byte X.509 signature is replaced with:
  - `sig = HMAC-SHA512(key = auth_key, msg = ed25519_pubkey_32B)` (`64 B`).
- If server also has `Mldsa65Key` configured, the certificate includes an X.509 extension (`cert.Extensions[0]`) whose `Value` (`3309 B`) is `ML-DSA-65.SignDeterministic(HMAC-SHA512(auth_key, ed25519_pubkey_32B || clientHello_raw || serverHello_raw))`.
- When ClientHello fails authentication (or active probe), the server transparently proxies raw TCP bytes to `dest`, so the client receives the **real** target website's certificate.

Client verification algorithm (`VerifyPeerCertificate`):
1. Parse leaf certificate `certs[0]`.
2. Check if `certs[0]` SubjectPublicKeyInfo is **Ed25519** (`pub: [u8; 32]`):
   - Compute `mac = HMAC-SHA512(key = auth_key, msg = pub)`.
   - Check constant-time equality: `mac == certs[0].signature` (`64 B`).
   - If equal:
     - If `mldsa65_verify` public key is configured:
       - Require `!certs[0].extensions.is_empty()`.
       - Compute `digest = HMAC-SHA512(key = auth_key, msg = pub || clientHello_raw || serverHello_raw)`.
       - Verify `ML-DSA-65(mldsa65_verify, digest, certs[0].extensions[0].value)`.
       - If valid -> `verified = true`, accept connection.
     - Else (`mldsa65_verify` empty) -> `verified = true`, accept connection.
3. If not Ed25519 or HMAC/ML-DSA check fails (`verified == false`):
   - It is either the fallback target server's real certificate or a MITM.
   - Standard X.509 chain verification runs against `ServerName`.
   - **After TLS handshake completes, if `!verified` (even if X.509 succeeded!), the REALITY client MUST reject the connection** (`"REALITY: processed invalid connection"`). Optionally, to mimic a real browser before closing, `xray-core` issues decoy HTTP/2 GET requests over the fallback connection (`SpiderX`/`SpiderY`) and sleeps before returning error.

---

## 5. uTLS Chrome & Firefox ClientHello Parameters (for BoringSSL `SslConnectorBuilder`)

Source: `utls/u_parrots.go`, `utls/u_common.go`, `utls/u_tls_extensions.go`, `utls/u_ech.go`, `utls/u_trust_anchors.go`, `utls/u_chrome155.go`, `utls/cipher_suites.go`, `utls/common.go`, `transport/internet/tls/tls.go`.

In `xray-core`:
- `"chrome"` / `""` -> `HelloChrome_Auto` = **`HelloChrome_155`** (also listed in `ModernFingerprints`: `HelloChrome_133`, `HelloChrome_131`, `HelloChrome_120`).
- `"firefox"` -> `HelloFirefox_Auto` = **`HelloFirefox_148`** (also in `ModernFingerprints`: `HelloFirefox_120`).
- **Important compatibility note**: `reality` `v0.0.0-20261108` requires `X25519MLKEM768` (`0x11ec`) in `key_share` before `X25519`. `HelloChrome_131`, `HelloChrome_133`, `HelloChrome_155`, and `HelloFirefox_148` all satisfy this; `HelloChrome_120` and `HelloFirefox_120` do **not**.

### 5.1 GREASE Generation (`utls/u_tls_extensions.go:994-1002`)

BoringSSL GREASE values have the form `0xωaωa` where `ω ∈ 0..=15` (`{0x0a0a, 0x1a1a, 0x2a2a, ..., 0xfafa}`):
```rust
fn boring_grease(seed: u16) -> u16 {
    let b = (seed & 0x00f0) | 0x000a;
    (b << 8) | b
}
```
Independent GREASE slots: `cipher`, `group` (shared by `supported_groups` and `key_share`), `extension1`, `extension2` (guaranteed `ext1 != ext2`; if equal, `seed2 ^= 0x1010`), `version`, `signature_algorithm`.

### 5.2 Chrome (`HelloChrome_155` / `HelloChrome_133` / `HelloChrome_131`)

#### Cipher Suites (16 entries, exact order)
1. `GREASE`
2. `0x1301` — `TLS_AES_128_GCM_SHA256`
3. `0x1302` — `TLS_AES_256_GCM_SHA384`
4. `0x1303` — `TLS_CHACHA20_POLY1305_SHA256`
5. `0xc02b` — `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`
6. `0xc02f` — `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`
7. `0xc02c` — `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`
8. `0xc030` — `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`
9. `0xcca9` — `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`
10. `0xcca8` — `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`
11. `0xc013` — `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA`
12. `0xc014` — `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA`
13. `0x009c` — `TLS_RSA_WITH_AES_128_GCM_SHA256`
14. `0x009d` — `TLS_RSA_WITH_AES_256_GCM_SHA384`
15. `0x002f` — `TLS_RSA_WITH_AES_128_CBC_SHA`
16. `0x0035` — `TLS_RSA_WITH_AES_256_CBC_SHA`

BoringSSL `set_cipher_list` (TLS 1.2 suites; TLS 1.3 suites are always active when `max_proto_version == TLS1_3`):
```
ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA
```

#### Groups / Curves & Key Shares
- **Supported Groups (`0x000a`)**:
  `[GREASE, X25519MLKEM768 (0x11ec / 4588), X25519 (0x001d / 29), P-256 / prime256v1 (0x0017 / 23), P-384 / secp384r1 (0x0018 / 24)]`
  BoringSSL `set_groups_list`: `"X25519MLKEM768:X25519:P-256:P-384"` (GREASE group added automatically when `set_grease_enabled(true)`).
- **Key Shares (`0x0033`)**:
  1. `GREASE` (`data = [0x00]`, 1 byte)
  2. `X25519MLKEM768` (`0x11ec`, `1216 B` = `1184 B` ML-KEM-768 encapsulation key || `32 B` X25519 public key)
  3. `X25519` (`0x001d`, `32 B` X25519 public key)

#### Signature Algorithms (`0x000d`)
- **`HelloChrome_131` / `HelloChrome_133`** (8 schemes):
  `[0x0403 (ecdsa_secp256r1_sha256), 0x0804 (rsa_pss_rsae_sha256), 0x0401 (rsa_pkcs1_sha256), 0x0503 (ecdsa_secp384r1_sha384), 0x0805 (rsa_pss_rsae_sha384), 0x0501 (rsa_pkcs1_sha384), 0x0806 (rsa_pss_rsae_sha512), 0x0601 (rsa_pkcs1_sha512)]`
  BoringSSL `set_sigalgs_list`: `"ECDSA+SHA256:RSA-PSS+SHA256:RSA+SHA256:ECDSA+SHA384:RSA-PSS+SHA384:RSA+SHA384:RSA-PSS+SHA512:RSA+SHA512"`
- **`HelloChrome_155`** prepends 4 entries before the 8 above (12 total):
  `[GREASE, 0x0904 (MLDSA44), 0x0905 (MLDSA65), 0x0906 (MLDSA87), ...8 classical schemes...]`

#### Other Chrome Parameters & Extensions
- **Compression Methods**: `[0x00]` (`null`)
- **Supported Versions (`0x002b`)**: `[GREASE, 0x0304 (TLS 1.3), 0x0303 (TLS 1.2)]`
- **ALPN (`0x0010`)**: `["h2", "http/1.1"]` (wire: `02 "h2" 08 "http/1.1"`)
- **EC Point Formats (`0x000b`)**: `[0x00]` (uncompressed)
- **PSK Key Exchange Modes (`0x002d`)**: `[0x01]` (`psk_dhe_ke`)
- **GREASE (`SSL_CTX_set_grease_enabled(..., true)`)**:
  - Leading GREASE extension (empty body, 0 B)
  - Trailing GREASE extension (different GREASE ID, `0x00` 1 B body)
  - GREASE cipher, GREASE group + 1 B `0x00` key_share, GREASE supported_version, (and GREASE sigalg in Chrome 155)
- **GREASE ECH (`0xfe0d`)** (`BoringGREASEECH`, `u_ech.go:201-224, 320-330`):
  - Wire body: `type=0x00 (Outer)` | `kdf_id=0x0001 (HKDF-SHA256)` | `aead_id=0x0001 (AES-128-GCM)` | `config_id=rand(1 B)` | `encap_key_len=32 (u16 BE)` | `encap_key (32 B)` | `payload_len (u16 BE)` | `random payload`
  - `payload_len` chosen randomly from `{144, 176, 208, 240}` (plaintext `{128, 160, 192, 224}` + `16 B` tag).
- **Certificate Compression (`0x001b` = 27)**: `[0x0002]` (`CertCompressionBrotli`, `SSL_CTX_add_cert_compression_alg` for Brotli).
- **ALPS (`application_settings`)**:
  - `HelloChrome_131` (and `120`): extension ID **`17513` (`0x4469`)**, `["h2"]`
  - `HelloChrome_133` & `HelloChrome_155`: extension ID **`17613` (`0x44cd`)**, `["h2"]` (`SSL_set_alps_use_new_codepoint(..., true)` + `SSL_add_application_settings(..., "h2")`)
- **Permute Extensions**: `true` (`ShuffleChromeTLSExtensions` / `SSL_CTX_set_permute_extensions(..., true)`): shuffles all extensions **except** leading GREASE, trailing GREASE, `padding` (`21`), and `pre_shared_key` (`41`), which remain positionally fixed.
- **Additional extensions in Chrome**: `server_name` (`0x0000`), `extended_master_secret` (`0x0017`), `renegotiation_info` (`0xff01`, `[0x00]`), `session_ticket` (`0x0023`, empty), `status_request` (`0x0005`, `01 0000 0000`), `signed_certificate_timestamp` (`0x0012`, empty), and in `HelloChrome_155` only: `trust_anchors` (`0xca34`) with the 28 Chrome Root Store IDs (`u_chrome155.go:7-38`).
- **Padding (`21` = `0x0015`)**: `BoringPaddingStyle`: if unpadded ClientHello length `L` satisfies `255 < L < 512`, pad to `512` (`padding_len = max(1, 512 - L - 4)`). Not emitted in Chrome 131/133/155 because `X25519MLKEM768` + GREASE ECH already makes ClientHello > 512 B.

---

### 5.3 Firefox (`HelloFirefox_148` / `HelloFirefox_120`)

#### Cipher Suites (17 entries, exact order, NO GREASE)
1. `0x1301` — `TLS_AES_128_GCM_SHA256`
2. `0x1303` — `TLS_CHACHA20_POLY1305_SHA256` *(note: ChaCha20 before AES-256-GCM)*
3. `0x1302` — `TLS_AES_256_GCM_SHA384`
4. `0xc02b` — `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`
5. `0xc02f` — `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`
6. `0xcca9` — `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`
7. `0xcca8` — `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`
8. `0xc02c` — `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`
9. `0xc030` — `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`
10. `0xc00a` — `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA`
11. `0xc009` — `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA`
12. `0xc013` — `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA`
13. `0xc014` — `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA`
14. `0x009c` — `TLS_RSA_WITH_AES_128_GCM_SHA256`
15. `0x009d` — `TLS_RSA_WITH_AES_256_GCM_SHA384`
16. `0x002f` — `TLS_RSA_WITH_AES_128_CBC_SHA`
17. `0x0035` — `TLS_RSA_WITH_AES_256_CBC_SHA`

#### Groups / Curves & Key Shares
- **Supported Groups (`0x000a`)**:
  - `HelloFirefox_148`: `[X25519MLKEM768 (0x11ec), X25519 (0x001d), P-256 (0x0017), P-384 (0x0018), P-521 (0x0019), ffdhe2048 (0x0100), ffdhe3072 (0x0101)]`
  - `HelloFirefox_120`: `[X25519 (0x001d), P-256 (0x0017), P-384 (0x0018), P-521 (0x0019), ffdhe2048 (0x0100), ffdhe3072 (0x0101)]`
  *(Note: BoringSSL does not support `ffdhe2048`/`ffdhe3072` natively; if using `SslConnectorBuilder`, configure `"X25519MLKEM768:X25519:P-256:P-384:P-521"` or patch ClientHello bytes for exact group list.)*
- **Key Shares (`0x0033`)**:
  - `HelloFirefox_148`:
    1. `X25519MLKEM768` (`0x11ec`, `1216 B`)
    2. `X25519` (`0x001d`, `32 B`, **reuses the same X25519 ephemeral keypair** as `X25519MLKEM768`)
    3. `P-256` (`0x0017`, `65 B` uncompressed EC point)
  - `HelloFirefox_120`: `[X25519 (32 B), P-256 (65 B)]`

#### Signature Algorithms (`0x000d`, 11 schemes, exact order)
1. `0x0403` — `ecdsa_secp256r1_sha256`
2. `0x0503` — `ecdsa_secp384r1_sha384`
3. `0x0603` — `ecdsa_secp521r1_sha512`
4. `0x0804` — `rsa_pss_rsae_sha256`
5. `0x0805` — `rsa_pss_rsae_sha384`
6. `0x0806` — `rsa_pss_rsae_sha512`
7. `0x0401` — `rsa_pkcs1_sha256`
8. `0x0501` — `rsa_pkcs1_sha384`
9. `0x0601` — `rsa_pkcs1_sha512`
10. `0x0203` — `ecdsa_sha1`
11. `0x0201` — `rsa_pkcs1_sha1`

#### Other Firefox Parameters & Fixed Extension Order
- **GREASE**: **Disabled** (`false`).
- **Permute Extensions**: **Disabled** (`false`) — Firefox emits extensions in a **fixed** order:
  - `HelloFirefox_148`:
    1. `server_name` (`0x0000`)
    2. `extended_master_secret` (`0x0017`)
    3. `renegotiation_info` (`0xff01`, `[0x00]`)
    4. `supported_groups` (`0x000a`)
    5. `ec_point_formats` (`0x000b`, `[0x00]`)
    6. `application_layer_protocol_negotiation` (`0x0010`: `["h2", "http/1.1"]`)
    7. `status_request` (`0x0005`: OCSP)
    8. `delegated_credentials` (`0x0022` = 34): `[0x0403, 0x0503, 0x0603, 0x0203]`
    9. `signed_certificate_timestamp` (`0x0012`)
    10. `key_share` (`0x0033`)
    11. `supported_versions` (`0x002b`: `[0x0304, 0x0303]`)
    12. `signature_algorithms` (`0x000d`)
    13. `record_size_limit` (`0x001c` = 28): `[0x40, 0x01]` (`0x4001 = 16385`)
    14. `compress_certificate` (`0x001b` = 27): `[0x0001 (zlib), 0x0002 (brotli), 0x0003 (zstd)]`
    15. `encrypted_client_hello` (`0xfe0d` GREASE): KDF `0x0001` (HKDF-SHA256), AEAD randomly `{0x0001 (AES-128-GCM), 0x0003 (ChaCha20-Poly1305)}`, `config_id` random `1 B`, `encap_key` `32 B`, `payload_len = 239` (`223 + 16`)
  - *(Note: `HelloFirefox_120` includes `session_ticket` (`0x0023`) after `ec_point_formats` and `psk_key_exchange_modes` (`0x002d`, `[0x01]`) after `signature_algorithms`, and omits `signed_certificate_timestamp` and `compress_certificate`.)*
- **ALPS**: **Disabled** (not present in Firefox).
- **BoringSSL note for `shar-core`**: BoringSSL's `SslConnectorBuilder` handles TLS 1.3 cipher suites, `set_cipher_list`, `set_groups_list`, `set_sigalgs_list`, `set_alpn_protos`, `set_grease_enabled`, `set_permute_extensions`, `set_alps_use_new_codepoint` / `add_application_settings`, and `add_cert_compression_alg` (Brotli). Chrome-specific extensions not directly exposed by standard `SslConnectorBuilder` (`trust_anchors`, GREASE ECH `0xfe0d`) and Firefox-specific fixed ordering / `delegated_credentials` / `record_size_limit` / `ffdhe` groups / `X25519` cipher-order (`AES-128-GCM`, `ChaCha20`, `AES-256-GCM`) / `X25519MLKEM768`+`X25519` dual key share require either BoringSSL custom extension callbacks (`SSL_CTX_add_custom_ext`) + `boring` FFI or ClientHello construction/patching before the REALITY `SessionId` seal.

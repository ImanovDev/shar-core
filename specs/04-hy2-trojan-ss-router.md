# Xray-core v26.11.9 Wire & Configuration Engineering Specification

Source tree: `/private/tmp/xray-oracle/v26.11.9/xray-core/` (with `github.com/apernet/quic-go v0.61.1-0.20260806010916-184d081eef3e`).
All multi-byte integers are **big-endian** unless explicitly marked little-endian.
All QUIC variable-length integers (**QUIC varint**) follow RFC 9000 §16 (2-bit length prefix in MSB of first byte: `00` = 1B `[0..63]`, `01` = 2B `[0..16383]`, `10` = 4B `[0..1073741823]`, `11` = 8B `[0..4611686018427387903]`).

---

## 1. Hysteria2 Client

Sources: `proxy/hysteria/{protocol,client,server}.go`, `proxy/hysteria/account/config.go`, `transport/internet/hysteria/{config,dialer,conn,hub}.go`, `infra/conf/{hysteria,transport_method,transport_finalmask}.go`, `github.com/apernet/quic-go/http3/{transport,server,frames}.go`.

### 1.1 QUIC Transport & ALPN

- **ALPN**: `"h3"` (`http3.NextProtoH3`, enforced by `http3.Transport.dial` overriding `tls.Config.NextProtos = []string{"h3"}`).
- **QUIC Configuration Defaults** (`transport/internet/hysteria/dialer.go`):
  - `InitialStreamReceiveWindow`: `8388608` (8 MiB)
  - `MaxStreamReceiveWindow`: `8388608` (8 MiB)
  - `InitialConnectionReceiveWindow`: `20971520` (`8388608 * 5 / 2`, 20 MiB)
  - `MaxConnectionReceiveWindow`: `20971520` (20 MiB)
  - `MaxIdleTimeout`: `30s`
  - `EnableDatagrams`: `true`
  - `MaxDatagramFrameSize`: `1200`
  - `OmitMaxDatagramFrameSize`: `true` (overridden to `false` inside `apernet/quic-go` when `ChromeParrot` is `true`, which is the default unless `disableChromeParrot: true`)
  - `ChromeParrot`: `!quicParams.DisableChromeParrot` (when enabled, uses `quic.ZeroLengthConnectionIDGenerator{}` for client SCID)
- **QUIC Application Close Codes**:
  - `0x100` (`closeErrCodeOK`, H3 `NO_ERROR`) on normal close
  - `0x101` (`closeErrCodeProtocolError`, H3 `GENERAL_PROTOCOL_ERROR`) on auth failure

### 1.2 HTTP/3 `/auth` Handshake

Before opening any proxy TCP stream or sending UDP datagrams, the client sends a single HTTP/3 `POST` request over the QUIC connection (`dialer.go:166-197`):

- **Method**: `POST`
- **URI**: `https://hysteria/auth` (`:scheme` = `"https"`, `:authority` / `Host` = `"hysteria"`, `:path` = `"/auth"`)
- **Request Headers**:
  - `Hysteria-Auth`: `<auth string>`
  - `Hysteria-CC-RX`: `<decimal uint64 of BrutalDown in bytes/sec>` (sent as `"0"` if unconfigured)
  - `Hysteria-Padding`: random ASCII string from `[a-zA-Z0-9]` (`62` chars) of length `L ∈ [256, 2048)`
- **Response Validation**:
  - Expected HTTP status code: **`233`** (`StatusAuthOK`). Any other status fails authentication and closes the QUIC connection with `0x101`.
  - Response headers returned by server (`hub.go:103-106`):
    - `Hysteria-UDP`: `"true"` or `"false"`
    - `Hysteria-CC-RX`: decimal `uint64` server receive bandwidth in bytes/sec (`0` if unlimited/unset)
    - `Hysteria-Padding`: random `[a-zA-Z0-9]` string of length `L ∈ [256, 2048)`
- **Congestion Control Selection**:
  - `"reno"`: default QUIC Reno
  - `"bbr"`: BBR with `bbrProfile` (`"conservative"`, `"standard"` [default], `"aggressive"`)
  - `""` / `"brutal"`: if `BrutalUp == 0 || serverCCRX == 0`, falls back to BBR; otherwise Brutal at `min(BrutalUp, serverCCRX)` B/s
  - `"force-brutal"`: Brutal at `BrutalUp` B/s regardless of `serverCCRX`

### 1.3 TCP Stream Framing (`0x401`)

Each proxied TCP flow opens a new QUIC bidirectional stream (`conn.OpenStream()`).

#### Client -> Server: Stream Type + `TCPRequest`

1. **Frame Type Varint** (`conn.go:47`): QUIC varint **`0x401`** (`FrameTypeTCPRequest`), encoded on the wire as 2 bytes: **`0x44 0x01`** (`(0x401 | 0x4000)`).
   - Server's `http3.Server.StreamDispatcher` peeks the first QUIC varint on each bidirectional stream; if `0x401`, it consumes the varint (`hub.go:127`) and passes the stream to Hysteria's TCP handler.
2. **`TCPRequest`** (`protocol.go:27-76`):
   ```
   +------------------------+------------------------+-------------------------+-----------------+
   | Address Length         | Address                | Padding Length          | Padding         |
   | (QUIC varint, 1..2048) | (UTF-8 "host:port")    | (QUIC varint, 0..4096)  | (random ASCII)  |
   +------------------------+------------------------+-------------------------+-----------------+
   ```
   - `Address`: `target.NetAddr()` (e.g. `"1.2.3.4:443"`, `"[2001:db8::1]:443"`, `"example.com:443"`). Server enforces `1 <= addrLen <= 2048` (`MaxAddressLength`).
   - `Padding`: Client generates `[a-zA-Z0-9]` string of length `L ∈ [64, 512)` (`TcpRequestPadding`). Server enforces `paddingLen <= 4096` (`MaxPaddingLength`).
3. **Raw TCP Uplink Payload** follows immediately after the padding bytes.

#### Server -> Client: `TCPResponse`

```
+--------------+------------------------+------------------------+-------------------------+-----------------+
| Status       | Message Length         | Message                | Padding Length          | Padding         |
| (1 byte)     | (QUIC varint, 0..2048) | (UTF-8 bytes, optional)| (QUIC varint, 0..4096)  | (random ASCII)  |
+--------------+------------------------+------------------------+-------------------------+-----------------+
```
- `Status`: `0x00` = OK, `0x01` = error (any non-zero fails with `Message`).
- `Message`: error description when `Status != 0`; empty (`msgLen == 0`) on success. Server enforces `msgLen <= 2048` (`MaxMessageLength`).
- `Padding`: Server generates `[a-zA-Z0-9]` string of length `L ∈ [128, 1024)` (`TcpResponsePadding`). Client enforces `paddingLen <= 4096`.
- **Raw TCP Downlink Payload** follows immediately after the padding bytes.

### 1.4 UDP QUIC Datagram Framing & Fragmentation

UDP packets are transmitted over QUIC `DATAGRAM` frames (RFC 9221) after `/auth` succeeds.

#### `UDPMessage` Wire Format (`protocol.go:143-215`)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Session ID (uint32 BE)                 |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Packet ID (uint16 BE)   | Frag ID (u8)  |Frag Count (u8)|
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Address Length (QUIC varint, 1..2048)         ...             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Address (UTF-8 "host:port", Address Length bytes) ...         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Data (remaining bytes; parser requires >= 1 byte) ...         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- `Session ID` (4B BE): Client allocates monotonically starting at `1` (`udpSessionManager.next = 1` in `dialer.go:225`) per UDP association; `InterConn.Write` overwrites bytes `[0:4]` with `c.id`.
- `Packet ID` (2B BE): `0x0000` when unfragmented (`FragCount == 1`); `uint16(rand.Intn(0xFFFF)) + 1` (`1..65535`) when fragmented.
- `Frag ID` (1B): `0`-based fragment index (`0 .. FragCount - 1`).
- `Frag Count` (1B): Total fragments (`1` if unfragmented).
- `Address Length` (QUIC varint): `1 <= lAddr <= 2048` (`MaxMessageLength`).
- `Address`: UTF-8 `"host:port"` (`"1.2.3.4:53"`, `"[::1]:53"`, `"dns.google:53"`).
- `Data`: UDP payload bytes (`ParseUDPMessage` rejects `len(Data) == 0` with `"invalid message length"`).

#### Fragmentation (`client.go:199-220`, `protocol.go:250-277`)

1. Client first attempts to send a single unfragmented `UDPMessage` (`PacketID=0, FragID=0, FragCount=1`).
2. If QUIC rejects it with `quic.DatagramTooLargeError` (carrying `MaxDatagramPayloadSize`):
   - Assign `PacketID = uint16(rand.Intn(0xFFFF)) + 1`.
   - `headerSize = 8 + len(varint(len(Addr))) + len(Addr)`.
   - `maxPayloadSize = MaxDatagramPayloadSize - headerSize`. (If `<= 0`, cannot fragment.)
   - `fragCount = uint8((len(Data) + maxPayloadSize - 1) / maxPayloadSize)`.
   - Split `Data` into `fragCount` contiguous slices of at most `maxPayloadSize` bytes, setting `FragID = 0 .. fragCount-1`, `FragCount = fragCount`, and send each as a separate QUIC datagram.

#### Defragmentation (`protocol.go:283-323`)

- `Defragger` tracks **one** `pktID` at a time:
  - If `FragCount <= 1`, return message immediately without modifying state.
  - If `FragID >= FragCount`, drop (`return nil`).
  - If `m.PacketID != d.pktID || m.FragCount != uint8(len(d.frags))`, discard previous incomplete fragments and initialize a new fragment array of length `FragCount`.
  - Ignore duplicate `FragID` (`d.frags[m.FragID] != nil`).
  - When `count == FragCount`, concatenate `frags[0..FragCount-1].Data` in order, set `FragID = 0, FragCount = 1`, and return assembled message.
- Note: `UDPReader.ReadFrom` reads datagrams into a `[1500]byte` stack buffer (`client.go:239`).

---

## 2. Trojan Client

Sources: `proxy/trojan/{protocol,client,config,validator}.go`, `common/protocol/address.go`, `infra/conf/trojan.go`.

### 2.1 Password Hashing & Constants

- **Key (`MemoryAccount.Key`)**: 56 ASCII bytes = lowercase hexadecimal encoding of `SHA-224(UTF8(password))` (`crypto/sha256.New224()` -> 28 bytes -> 56 lowercase hex chars `[0-9a-f]`).
- **CRLF**: `0x0D 0x0A` (`\r\n`).
- **Commands**:
  - `0x01`: TCP (`commandTCP`)
  - `0x03`: UDP (`commandUDP`)

### 2.2 SOCKS5 Address Encoding (`addrParser`)

Implemented in `common/protocol/address.go` (`portLastAddressParser` with `AddressFamilyByte(0x01, IPv4)`, `0x04 -> IPv6`, `0x03 -> Domain`):

| `ATYP` | Address Type | Address Bytes | Port Bytes | Total Bytes |
| --- | --- | --- | --- | --- |
| `0x01` | IPv4 | 4 bytes (raw IPv4) | 2 bytes (`uint16` BE) | `7` |
| `0x03` | Domain | 1 byte `L` (`uint8`, `len(domain) <= 255`) + `L` ASCII/UTF-8 domain bytes | 2 bytes (`uint16` BE) | `4 + L` |
| `0x04` | IPv6 | 16 bytes (raw IPv6) | 2 bytes (`uint16` BE) | `19` |

### 2.3 Connection Request Header

Sent once on the stream (typically TLS) before any payload (`ConnWriter.writeHeader`, `protocol.go:64-95`):

```
+---------------------------+--------+---------+--------------------+--------+
| SHA-224 Hex Password      | CRLF   | Command | SOCKS5 Addr + Port | CRLF   |
| (56 ASCII bytes)          | 0d 0a  | (1B)    | (variable)         | 0d 0a  |
+---------------------------+--------+---------+--------------------+--------+
```

- **TCP (`Command = 0x01`)**: Raw TCP uplink and downlink bytes follow immediately after the trailing `CRLF` (there is no server response header). `Client.Process` buffers up to `100ms` (`CopyOnceTimeout`) to coalesce the Trojan header and initial payload into one write.
- **UDP (`Command = 0x03`)**: Both uplink and downlink over the stream use `PacketWriter`/`PacketReader` framing below.

### 2.4 UDP Packet Framing (`PacketWriter` / `PacketReader`)

Each UDP datagram sent or received over the Trojan stream is framed as (`protocol.go:125-150, 220-262`):

```
+--------------------+--------------------+--------+-----------------------+
| SOCKS5 Addr + Port | Payload Length     | CRLF   | UDP Payload           |
| (variable)         | (uint16 BE, 2B)    | 0d 0a  | (Payload Length bytes)|
+--------------------+--------------------+--------+-----------------------+
```

- `PacketReader` enforces `Payload Length <= 8192` (`maxLength`), rejecting larger frames with `"oversize payload"`.
- On uplink, if a buffered packet carries a per-packet destination (`b.UDP != nil`), that `Address:Port` is encoded; otherwise the initial `Target` is used.

---

## 3. Shadowsocks Client (Legacy AEAD & Shadowsocks 2022)

Sources: `proxy/shadowsocks/{config,protocol,client}.go`, `common/crypto/{auth,chunk}.go`, `common/buf/buffer.go`, `proxy/shadowsocks_2022/{shadowsocks_2022,cipher,kdf,stream,packet,outbound,config}.go`, `infra/conf/shadowsocks.go`.

> **Note**: In Xray-core v26.11.9, `proxy/shadowsocks/` supports **only AEAD ciphers** (legacy stream/OTA ciphers are removed).

### 3.1 Legacy Shadowsocks AEAD (`proxy/shadowsocks/`)

#### Supported Ciphers & Parameters

| Config `method` aliases (case-insensitive) | `KeyBytes` | `IVBytes` (Salt) | AEAD Nonce Size | AEAD Tag Size |
| --- | --- | --- | --- | --- |
| `aes-128-gcm`, `aead_aes_128_gcm` | 16 | 16 | 12 | 16 |
| `aes-256-gcm`, `aead_aes_256_gcm` | 32 | 32 | 12 | 16 |
| `chacha20-poly1305`, `aead_chacha20_poly1305`, `chacha20-ietf-poly1305` | 32 | 32 | 12 | 16 |
| `xchacha20-poly1305`, `aead_xchacha20_poly1305`, `xchacha20-ietf-poly1305` | 32 | 32 | 24 | 16 |

#### Key Derivation (`EVP_BytesToKey` + `HKDF-SHA1`)

1. **Master Key** (`passwordToCipherKey([]byte(password), KeyBytes)` in `proxy/shadowsocks/config.go:187-202`):
   - `D_0 = MD5(password_utf8)` (16 bytes)
   - `D_i = MD5(D_{i-1} || password_utf8)` (16 bytes)
   - `masterKey = (D_0 || D_1 || ...)[:KeyBytes]`
2. **Session / Packet Subkey** (`hkdfSHA1`, `config.go:204-207`):
   - `subkey = HKDF-SHA1(ikm = masterKey, salt = salt[0:IVBytes], info = []byte("ss-subkey"), outLen = KeyBytes)`
   - (`golang.org/x/crypto/hkdf.New(sha1.New, masterKey, salt, []byte("ss-subkey"))`)

#### AEAD Nonce Initialization & Increment (`common/crypto/auth.go:30-49`)

- `GenerateAEADNonceWithSize(nonceSize)` initializes `c` to `nonceSize` bytes of `0xFF`, and increments **before** returning on every `Seal`/`Open` call in **little-endian** order:
  ```go
  for i := range c {
      c[i]++
      if c[i] != 0 { break }
  }
  ```
- Therefore:
  - 1st AEAD operation uses `0x00, 0x00, ..., 0x00`
  - 2nd AEAD operation uses `0x01, 0x00, ..., 0x00`
  - 3rd AEAD operation uses `0x02, 0x00, ..., 0x00`, etc.

#### AEAD TCP Stream Framing

- **Client -> Server**:
  1. Random `clientSalt` (`IVBytes` bytes, sent in plaintext once).
  2. `subkey_up = HKDF-SHA1(masterKey, clientSalt, "ss-subkey")`.
  3. Sequence of AEAD chunks. **Chunk 1's plaintext** begins with `SOCKS5_Addr_Port` (same `ATYP` `0x01`/`0x03`/`0x04` format as Trojan §2.2; server masks `ATYP & 0x0F` on read), optionally followed immediately by initial TCP payload bytes.
- **Server -> Client**:
  1. Random `serverSalt` (`IVBytes` bytes, sent in plaintext once).
  2. `subkey_down = HKDF-SHA1(masterKey, serverSalt, "ss-subkey")`.
  3. Sequence of AEAD chunks carrying raw downlink TCP payload (no address header).
- **Chunk Wire Layout** (`AuthenticationWriter` + `AEADChunkSizeParser`, `auth.go:249-310`, `chunk.go:43-64`):
  ```
  +-------------------------------+-------------------------------+
  | Encrypted Length (2B BE)      | Encrypted Payload             |
  | Seal(subkey, n++, uint16_be)  | Seal(subkey, n++, payload)    |
  | (2 + 16 = 18 bytes)           | (len + 16 bytes)              |
  +-------------------------------+-------------------------------+
  ```
  - Associated Data (`AAD`): `nil` (empty) for both length and payload seals.
  - Note: Xray's `AuthenticationWriter` caps each chunk's plaintext `len` to `buf.Size(8192) - 16(tag) - 18(sizeChunk) = 8158` bytes (standard SIP002 allows up to `0x3FFF = 16383` bytes; `AuthenticationReader` accepts any `uint16` chunk length). A zero-length chunk (`size == 16`, i.e. encrypted length `0`) signals EOF in `AuthenticationReader`.

#### AEAD UDP Packet Format (`EncodePacket` / `DecodePacket`, `config.go:161-185`)

Each UDP datagram is self-contained (no length chunking):

```
+-----------------------+-----------------------------------------------+
| Salt                  | AEAD_Seal(subkey, zero_nonce, plaintext, nil) |
| (IVBytes random)      | Plaintext = SOCKS5_Addr_Port || UDP_Payload   |
+-----------------------+-----------------------------------------------+
```
- `subkey = HKDF-SHA1(masterKey, salt, "ss-subkey")`.
- `zero_nonce`: `12` zero bytes (`0x00 * 12`) for `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`; `24` zero bytes (`0x00 * 24`) for `xchacha20-poly1305`.
- Note on receive: `DecodeUDPPacket` masks `plaintext[0] &= 0x0F` before parsing `SOCKS5_Addr_Port`.

---

### 3.2 Shadowsocks 2022 (`proxy/shadowsocks_2022/`)

#### Supported Ciphers & Parameters

| `method` (lowercased) | `KeySaltLength` | Stream AEAD | UDP Cipher | Multi-Key EIH |
| --- | --- | --- | --- | --- |
| `2022-blake3-aes-128-gcm` | 16 | AES-128-GCM (12B nonce, 16B tag) | AES-128-ECB header + AES-128-GCM body | Yes |
| `2022-blake3-aes-256-gcm` | 32 | AES-256-GCM (12B nonce, 16B tag) | AES-256-ECB header + AES-256-GCM body | Yes |
| `2022-blake3-chacha20-poly1305` | 32 | ChaCha20-Poly1305 (12B nonce, 16B tag) | XChaCha20-Poly1305 (24B nonce, 16B tag) | No |

#### Key Parsing & BLAKE3 KDF (`kdf.go`)

- **PSK Parsing**: `password` split on `":"` into `pskList`. Each part is `base64.StdEncoding.DecodeString` (falls back to raw UTF-8 bytes if base64 fails) and must have exact length `KeySaltLength`. `finalPSK = pskList[len(pskList)-1]`.
- **Session Subkey**: `blake3.DeriveKey(out[KeySaltLength], "shadowsocks 2022 session subkey", psk || salt)`
- **Identity Subkey (EIH)**: `blake3.DeriveKey(out[KeySaltLength], "shadowsocks 2022 identity subkey", psk || salt)`
- **User PSK Hash (EIH)**: `blake3.Sum512(userPSK)[:16]` (`AESBlockSize = 16`)
- **Stream Nonce (`StreamNonceSize = 12`)**: Starts at `0x00 * 12` for the first `Seal`/`Open`, incremented **after** each `Seal`/`Open` little-endian (`IncreaseNonce`: `nonce[i]++` from `i = 0`).

#### Shadowsocks 2022 TCP Wire Format (`stream.go`)

- **Client -> Server Handshake** (single write):
  1. `clientSalt` (`KeySaltLength` random bytes).
  2. For each `i` in `0 .. len(pskList)-2` (multi-user EIH, AES methods only):
     - `identitySubkey = DeriveIdentitySubKey(pskList[i], clientSalt, KeySaltLength)`
     - `eih_i = AES_Encrypt(identitySubkey, BLAKE3_512(pskList[i+1])[:16])` (16 bytes)
  3. Derive `sessionKey = DeriveSessionSubKey(finalPSK, clientSalt, KeySaltLength)` and create `AEAD`.
  4. **Fixed Request Header Chunk** (11B plaintext + 16B tag = 27 bytes):
     - Plaintext: `type (0x00, 1B) || timestamp (uint64 BE Unix seconds, 8B) || varHeaderLen (uint16 BE, 2B)`
     - Encrypted with `nonce = 0`, then `IncreaseNonce(nonce)`.
  5. **Variable Request Header Chunk** (`varHeaderLen` bytes plaintext + 16B tag):
     - Plaintext: `SOCKS5_Addr_Port || paddingLen (uint16 BE, 2B) || zeroPadding (paddingLen * 0x00) || initialPayload`
     - `paddingLen`: if `len(initialPayload) < 900` (`MaxPaddingLength`), random integer in `[1, 900]`; else `0`. (Server rejects if `paddingLen == 0 && len(initialPayload) == 0`; server also enforces `|now - timestamp| <= 30s`.)
     - Encrypted with `nonce = 1`, then `IncreaseNonce(nonce)`.
  6. **Subsequent TCP Uplink Chunks**: for each payload slice (`1 <= len <= 65535`):
     - `AEAD_Seal(sessionKey, nonce++, uint16_be(len), nil)` (18 bytes) + `AEAD_Seal(sessionKey, nonce++, payload, nil)` (`len + 16` bytes).
- **Server -> Client Handshake**:
  1. `serverSalt` (`KeySaltLength` random bytes).
  2. Derive `respKey = DeriveSessionSubKey(finalPSK, serverSalt, KeySaltLength)`, fresh `nonce = 0`.
  3. **Fixed Response Header Chunk** (`1 + 8 + KeySaltLength + 2` plaintext + 16B tag):
     - Plaintext: `type (0x01, 1B) || serverTimestamp (uint64 BE, 8B) || echoedClientSalt (KeySaltLength B) || initialPayloadLen (uint16 BE, 2B)`
     - Client verifies `type == 0x01`, `|now - serverTimestamp| <= 30s`, `echoedClientSalt == clientSalt`.
  4. If `initialPayloadLen > 0`: **Initial Response Payload Chunk** (`initialPayloadLen` + 16B tag) sealed with `nonce = 1` (no separate length chunk).
  5. **Subsequent TCP Downlink Chunks**: `[AEAD(uint16_be(len)), AEAD(payload)]` using `nonce++`.

#### Shadowsocks 2022 UDP Wire Format (`packet.go`)

- `clientSessionID`: random `uint64` (8B BE); `packetID`: starts at `0`, increments by `1` per packet (`uint64` BE).
- `paddingLen`: if `dest.Port == 53 && len(payload) < 900`, random in `[1, 900]`; else `0`.
- **AES Modes (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`)**:
  - `rawHeader` (16B): `clientSessionID (8B BE) || packetID (8B BE)`.
  - `encryptedHeader` (16B): `AES_Encrypt(pskList[0], rawHeader)`.
  - Optional EIH (if `len(pskList) > 1`): for `i = 0 .. len(pskList)-2`, `AES_Encrypt(pskList[i], BLAKE3_512(pskList[i+1])[:16] XOR rawHeader)`.
  - `bodyKey = DeriveSessionSubKey(finalPSK, clientSessionID_8B_BE, KeySaltLength)`.
  - `bodyNonce` (12B): `rawHeader[4:16]` (low 4B of `sessionID` + 8B `packetID`).
  - Client body plaintext: `type (0x00, 1B) || timestamp (uint64 BE, 8B) || paddingLen (uint16 BE, 2B) || zeroPadding(paddingLen) || SOCKS5_Addr_Port || payload`.
  - Server body plaintext (for decoding responses): `type (0x01, 1B) || timestamp (uint64 BE, 8B) || echoedClientSessionID (8B BE) || paddingLen (uint16 BE, 2B) || zeroPadding(paddingLen) || SOCKS5_Addr_Port || payload`; server uses `serverSessionID || serverPacketID` in its 16B AES-ECB header and derives body key from `serverSessionID_8B_BE`.
- **ChaCha20 Mode (`2022-blake3-chacha20-poly1305`)**:
  - `nonce` (24B random) sent in plaintext.
  - Plaintext (client): `sessionID (8B BE) || packetID (8B BE) || 0x00 (1B) || timestamp (8B BE) || paddingLen (2B BE) || zeroPadding(paddingLen) || SOCKS5_Addr_Port || payload`.
  - Plaintext (server response): `serverSessionID (8B BE) || serverPacketID (8B BE) || 0x01 (1B) || timestamp (8B BE) || clientSessionID (8B BE) || paddingLen (2B BE) || zeroPadding(paddingLen) || SOCKS5_Addr_Port || payload`.
  - Encrypted with `XChaCha20-Poly1305(psk, nonce, plaintext, aad=nil)`.
- Client UDP validation (`ClientUDPSession.DecodePacket`): `|now - timestamp| <= 30s`, `HeaderType == 0x01`, `ClientSessionID == s.clientSessionID`, anti-replay sliding window per `serverSessionID`, and rejects new `serverSessionID` if an `old` server session was seen `< 60s` ago.

---

## 4. GeoIP & GeoSite `.dat` Protobuf Wire Schema & Matching Rules

Sources: `common/geodata/{geodat.proto,geodat_loader.go,rule_parser.go,domain_matcher.go,ip_matcher.go,consts.go}`, `common/geodata/strmatcher/{matchers,matchergroup_mph,matchergroup_domain}.go`, `app/router/condition.go`.

> **Path Note**: In Xray-core v26.11.9, the `.dat` protobuf schema lives at `common/geodata/geodat.proto` (replacing the older `app/router/routercommon/common.proto`), with identical protobuf3 wire layout for `Domain`, `GeoSite`, `GeoSiteList`, `CIDR`, `GeoIP`, and `GeoIPList`.

### 4.1 Exact Protobuf3 Wire Schema (`common/geodata/geodat.proto`)

```protobuf
syntax = "proto3";
package xray.common.geodata;

message Domain {
  enum Type {
    Substr = 0; // Substring match (legacy name: Plain)
    Regex  = 1; // Regular expression match
    Domain = 2; // Domain & subdomain match (legacy name: RootDomain)
    Full   = 3; // Exact full-domain match
  }
  Type type = 1;
  string value = 2;

  message Attribute {
    string key = 1;
    oneof typed_value {
      bool bool_value = 2;
      int64 int_value = 3;
    }
  }
  repeated Attribute attribute = 3;
}

message GeoSite {
  string code = 1;
  repeated Domain domain = 2;
}

message GeoSiteList {
  repeated GeoSite entry = 1;
}

message CIDR {
  bytes ip = 1;     // 4 bytes (IPv4) or 16 bytes (IPv6)
  uint32 prefix = 2; // 0..32 (IPv4) or 0..128 (IPv6)
}

message GeoIP {
  string code = 1;
  repeated CIDR cidr = 2;
  bool reverse_match = 3;
}

message GeoIPList {
  repeated GeoIP entry = 1;
}
```

#### Streaming `.dat` Seek Assumption (`geodat_loader.go:143-182`)

`seek()` scans `GeoSiteList` / `GeoIPList` without decoding the whole file by reading each top-level entry directly:
- Expects field tag byte `0x0a` (field `1`, wire type `2` = length-delimited), varint `bodyL`, and inside the entry expects the first field to be `code`: byte `0x0a` (field `1`, wire type `2`), single-byte length `len(code)` (so `len(code) < 128`), and exact byte match against uppercased `code`.
- When loading a `GeoSite` entry (`loadSite`), `siteDecoder` streams `GeoSite` fields (`1`: UTF-8 `code`, `2`: `Domain` submessages) and checks UTF-8 validity on `code`, `Domain.value`, and `Attribute.key`.

### 4.2 Rule Syntax (`rule_parser.go`)

#### Domain Rules (`ParseDomainRules` / `ParseDomainRule`)

- `geosite:<code>[@attr1[@attr2...]]` -> rewritten to `ext:geosite.dat:<code>[@attrs]`.
- `ext:<file>:<code_with_attrs>`, `ext-domain:...`, `ext-site:...`:
  - Split `<code_with_attrs>` at first `@`: `code` is **uppercased** (`strings.ToUpper`), `attrs` is **lowercased** (`strings.ToLower`).
  - Trailing `@` or empty `@@` is a syntax error.
  - Attribute filtering (`decodeDomain`, `NewAllAttrsMatcher`): a `Domain` entry in `GeoSite` is included **iff** for every requested `@attr` token, there is an `Attribute` whose `key == attr` (exact string comparison against `attr`, which was lowercased; `bool_value`/`int_value` are ignored).
- Custom rule prefixes (not `ext:` / `geosite:`):
  - `regexp:<pattern>` -> `Domain_Regex`, value `<pattern>`
  - `domain:<pattern>` -> `Domain_Domain`, value `<pattern>`
  - `full:<pattern>` -> `Domain_Full`, value `<pattern>`
  - `keyword:<pattern>` -> `Domain_Substr`, value `<pattern>`
  - `dotless:<substr>` -> `Domain_Regex`, value `^[^.]*$` (if empty) or `^[^.]*<substr>[^.]*$` (error if `<substr>` contains `.`)
  - No prefix -> `defaultType`:
    - `Domain_Substr` (`0`) in routing `domain`/`domains`, DNS `servers[].domains`, sniffing `domainsExcluded`
    - `Domain_Full` (`3`) in DNS `hosts` and `/etc/hosts`

#### Domain Matching Semantics & Case Sensitivity (`condition.go`, `domain_matcher.go`, `strmatcher/matchers.go`, `matchergroup_mph.go`)

1. **Input normalization**:
   - Routing (`DomainMatcher.Apply` / `ApplyDomain`), DNS (`sortClients`, `StaticHosts.lookup`), and Sniffing (`shouldOverride`) all pass `strings.ToLower(domain)` into the matcher. (Note: DNS `LookupIP` also trims one trailing `.` first via `strings.TrimSuffix(domain, ".")`.)
2. **Pattern normalization** (`parseDomain` in `domain_matcher.go:196-212`):
   - `Domain_Substr` (`0`): pattern is **lowercased** (`strings.ToLower(d.Value)`); matches if `strings.Contains(input, pattern)`.
   - `Domain_Domain` (`2`): pattern is **lowercased**; matches if `input == pattern` OR `strings.HasSuffix(input, "." + pattern)`.
     - **Leading-dot edge case** (`matchergroup_mph.go:88-91`): if `pattern` starts with `'.'` (e.g. `.example.com`), `MphMatcherGroup` registers both `.example.com` and a parent-only rule for `example.com` that matches subdomains (`*.example.com`) but **not** bare `example.com`.
   - `Domain_Full` (`3`): pattern is **lowercased**; matches if `input == pattern`.
   - `Domain_Regex` (`1`): pattern is **NOT lowercased** (`strmatcher.Regex.New(d.Value)`). Compiled with Go `regexp` (RE2). Because callers lowercase `input` before matching, patterns containing uppercase literals will not match lowercased domains unless `(?i)` is used.

#### IP Rules (`ParseIPRules`, `ip_matcher.go`)

- Leading `!` characters toggle `reverse` boolean (`!a` -> `reverse=true`, `!!a` -> `reverse=false`).
- `geoip:[!]<code>` -> rewritten to `ext:geoip.dat:[!]<code>`.
- `ext:<file>:[!]<code>` / `ext-ip:...`: `code` is **uppercased**; `!` on `code` XORs with outer `reverse`. (Note: `GeoIP.reverse_match` inside the `.dat` file is NOT read by `loadIP`—only `geoip.Cidr` is loaded; `reverse` comes solely from `!` in the rule string.)
- Without `ext:`/`geoip:`: parsed as CIDR (`ip/prefix`, or bare IP -> `/32` for IPv4, `/128` for IPv6).
- **Matching**:
  - Invalid IP always returns `false` (even if `reverse == true`).
  - Valid IPv4 checks `ipv4Set.Contains(ip) != reverse`; valid IPv6 checks `ipv6Set.Contains(ip) != reverse` (provided the respective IPv4/IPv6 set is non-empty, otherwise returns `false` — note `if max4 == 0xff { return false }` means an empty IPv4 set returns `false` even when `reverse == true`!).
  - Multi-IP slicing (`AnyMatch`, `Matches`, `FilterIPs`) uses a `/24` (IPv4) or `/64` (IPv6) bucketing optimization when the matcher's `maxPrefix <= 24` (IPv4) or `<= 64` (IPv6).

---

## 5. Sniffing (`http`, `tls`, `quic`)

Sources: `app/dispatcher/{default.go,sniffer.go}`, `common/protocol/http/{sniff.go,headers.go}`, `common/protocol/tls/sniff.go`, `common/protocol/quic/{sniff.go,qtls_go118.go}`.

### 5.1 Dispatcher Sniffing Pipeline (`app/dispatcher/default.go:378-432`)

- Allocates a 32767-byte buffer; deadline `200ms`; stops after `2` `ErrNoClue` attempts or deadline expiry (`ErrProtoNeedMoreData` does not increment `totalAttempt`).
- **TCP Sniffers (in order)**: `http.SniffHTTP` -> `tls.SniffTLS` -> `bittorrent.SniffBittorrent`.
- **UDP Sniffers (in order)**: `quic.SniffQUIC` -> `bittorrent.SniffUTP`.
- (`FakeDNS` / `fakedns+others` metadata sniffer runs first if FakeDNS is active.)

### 5.2 HTTP Sniffer (`common/protocol/http/sniff.go`)

1. Checks if `b` starts (case-insensitively) with any method in `["get", "post", "head", "put", "delete", "options", "connect"]`. If `len(b) < len(m)` for a method that didn't match yet, returns `ErrNoClue` (note: this check runs per method in array order, so e.g. 3 bytes `"POS"` returns `ErrNoClue` on `"post"`). If none match and `len(b)` is long enough, returns `errNotHTTPMethod`.
2. Splits `b` by `'\n'`.
3. If `content.Attributes` was empty:
   - Splits `lines[0]` by `' '`; if 3 parts, sets `:method` = `parts[0]` and `:path` = `parts[1]`.
4. Iterates `lines[1:]` until an empty line (`len == 0`):
   - Splits on first `':'` into `key = strings.ToLower(parts[0])`, `value = strings.TrimSpace(parts[1])`.
   - Sets `content.Attributes[key] = value`.
   - If `key == "host"`: lowercases `value`, calls `ParseHost(rawHost, 80)` (`net.SplitHostPort`, defaults port to 80 if missing), sets `sh.host = dest.Address.String()`.
5. Returns `Protocol() = "http1"`, `Domain() = sh.host` if `len(sh.host) > 0`; else `ErrNoClue`.

### 5.3 TLS ClientHello SNI (`common/protocol/tls/sniff.go`)

1. **TLS Record Header** (`SniffTLS`, minimum 5 bytes, else `ErrNoClue`):
   - `b[0] == 0x16` (Handshake record)
   - `b[1] == 0x03` (`IsValidTLSVersion`: major must be `3`; minor unchecked)
   - `headerLen = uint16_be(b[3:5])`; requires `5 + headerLen <= len(b)` (else `ErrNoClue`).
2. **ClientHello Body** (`ReadClientHello(data = b[5 : 5+headerLen])`):
   - Requires `len(data) >= 42` (4B Handshake msg type+len + 2B ClientVersion + 32B Random + 1B+SessionID...); else `ErrNoClue`.
   - `sessionIDLen = data[38]` (must be `<= 32` and `39 + sessionIDLen <= len(data)`). Advance to `39 + sessionIDLen`.
   - `cipherSuiteLen = uint16_be(data[0:2])` (must be even and `2 + cipherSuiteLen <= len(data)`). Advance `2 + cipherSuiteLen`.
   - `compressionMethodsLen = data[0]` (requires `1 + compressionMethodsLen <= len(data)`). Advance `1 + compressionMethodsLen`.
   - `extensionsLength = uint16_be(data[0:2])`; advance 2 bytes; requires **`extensionsLength == len(data)`** (exact match).
   - Loop extensions while `len(data) != 0`:
     - `extType = uint16_be(data[0:2])`, `extLen = uint16_be(data[2:4])`, advance 4 bytes.
     - If `extType == 0x0000` (`server_name`):
       - `d = data[:extLen]`, `namesLen = uint16_be(d[0:2])`, `d = d[2:]`; requires `len(d) == namesLen`.
       - Loop `ServerName` entries: `nameType = d[0]`, `nameLen = uint16_be(d[1:3])`, `d = d[3:]`.
       - When `nameType == 0` (`host_name`):
         - Reject `nameLen == 0`.
         - If any byte `<= 0x20` (`' '`), return `protocol.ErrProtoNeedMoreData`.
         - Reject if last byte `== '.'`.
         - Return `Protocol() = "tls"`, `Domain() = string(d[:nameLen])`.
     - Advance `data` by `extLen`.

### 5.4 QUIC Initial ClientHello SNI (`common/protocol/quic/sniff.go`)

1. Loops over coalesced QUIC packets in UDP datagram `b` (stripping `0x00` padding bytes between packets), maintaining a 32767-byte `CRYPTO` reassembly buffer (`cryptoDataBuf`).
2. **Long Header Check**:
   - `typeByte = b[0]`. Requires `(typeByte & 0x80) != 0` (Long Header) and `(typeByte & 0x40) != 0` (Fixed Bit).
   - Reads 4-byte `versionNumber` (`uint32` BE) and looks up spec:

| Version Name | `ver` (`uint32` BE) | `typeInitial` `(typeByte & 0x30) >> 4` | `labelPrefix` | `initialSalt` (20 bytes hex) |
| --- | --- | --- | --- | --- |
| Draft-29 | `0xff00001d` | `0b00` (`0`) | `"quic"` | `afbfec289993d24c9e9786f19c6111e04390a899` |
| QUIC v1 | `0x00000001` | `0b00` (`0`) | `"quic"` | `38762cf7f55934b34d179ae6a4c80cadccbb7f0a` |
| QUIC v2 | `0x6b3343cf` | `0b01` (`1`) | `"quicv2"` | `0dede3def700a6db819381be6e269dcbf9bd2ed9` |

3. Reads `DCIDLen (1B)` + `destConnID`, then `SCIDLen (1B)` + `srcConnID`.
4. Checks `isQUICInitial = ((typeByte & 0x30) >> 4) == spec.typeInitial`.
   - If Initial: reads `tokenLen` (QUIC varint `<= 65535`) and skips `tokenLen` bytes.
5. Reads `packetLen` (QUIC varint `4 <= packetLen <= 65535`). `hdrLen` is current offset before Packet Number. If `len(b) < hdrLen + packetLen`, returns `ErrNoClue`. If `!isQUICInitial`, advances `b` past this packet and continues.
6. **Initial Key Derivation** (SHA-256 HKDF):
   - `initialSecret = HKDF-Extract(SHA-256, salt = initialSalt, ikm = destConnID)`
   - `clientIn = HKDF-Expand-Label(initialSecret, "client in", 32)`
   - `hpKey = HKDF-Expand-Label(clientIn, labelPrefix + " hp", 16)`
   - `key = HKDF-Expand-Label(clientIn, labelPrefix + " key", 16)`
   - `iv = HKDF-Expand-Label(clientIn, labelPrefix + " iv", 12)`
   - **`HKDF-Expand-Label(secret, label, length)`** (`sniff.go:292-306`):
     ```
     info = uint16_be(length) || uint8(6 + len(label)) || "tls13 " || label || 0x00
     out  = HKDF-Expand(SHA-256, secret, info, length)
     ```
     For QUIC v1, labels passed to `HKDF-Expand-Label` are `"client in"`, `"quic hp"`, `"quic key"`, `"quic iv"`.
     For QUIC v2, labels are `"client in"`, `"quicv2 hp"`, `"quicv2 key"`, `"quicv2 iv"`.
7. **Header Protection Removal**:
   - Sample 16 bytes at `b[hdrLen+4 : hdrLen+20]` (requires `len(b) >= hdrLen + 20`).
   - `mask = AES-128-ECB_Encrypt(hpKey, sample)`.
   - Unmask first byte: `b[0] ^= (mask[0] & 0x0F)`.
   - `pnLen = int(b[0] & 0x03) + 1` (1..4 bytes).
   - Unmask packet number: for `i = 0 .. pnLen-1`, `b[hdrLen+i] ^= mask[i+1]`.
8. **Payload Decryption (AES-128-GCM, TLS 1.3 nonce)**:
   - Construct 12-byte big-endian `pnPadded`: `12 - pnLen` zero bytes followed by the `pnLen` unmasked packet number bytes.
   - `nonce = iv XOR pnPadded` (`AEADAESGCMTLS13` in `qtls_go118.go` / Go `crypto/tls.aeadAESGCMTLS13`).
   - `AAD = b[:hdrLen + pnLen]`.
   - `ciphertext = b[hdrLen + pnLen : hdrLen + packetLen]`.
   - Decrypt with `AES-128-GCM(key, nonce, ciphertext, AAD)`.
9. **Initial Frame Parsing & `CRYPTO` Reassembly**:
   - Loops frames in `decrypted`:
     - `0x00` (`PADDING`): skip consecutive zero bytes.
     - `0x01` (`PING`): 0 payload bytes.
     - `0x02` / `0x03` (`ACK` / `ACK_ECN`): skips `LargestAck`, `AckDelay`, `AckRangeCount`, `FirstAckRange`, `AckRangeCount * (Gap, AckRangeLen)`, plus 3 ECN varints if `0x03`.
     - `0x06` (`CRYPTO`): reads `offset` (varint `<= 65535`) and `length` (varint `<= len(remaining)`), extends `cryptoDataBuf` (max 32767B) if needed, copies `length` bytes into `cryptoDataBuf[offset : offset+length]`.
     - `0x1c` (`CONNECTION_CLOSE`): skips `ErrorCode`, `FrameType`, `ReasonLen`, `Reason`.
     - Any other frame type returns `errNotQUICInitial`.
10. Calls `tls.ReadClientHello(cryptoDataBuf[:cryptoLen])`. On success, returns `Protocol() = "quic"`, `Domain() = sni`. If `ReadClientHello` fails (e.g. ClientHello split across multiple Initial packets), advances `b` to `restPayload`; if all packets in datagram lack full ClientHello, returns `protocol.ErrProtoNeedMoreData`.

---

## 6. DNS, Routing Rules, Balancers & Observatory JSON Specifications

### 6.1 DNS (`app/dns/`, `infra/conf/dns.go`)

#### Top-Level `"dns"` JSON Object

| JSON Field | Type | Default / Behavior |
| --- | --- | --- |
| `servers` | `[]NameServerConfig` | If empty, adds a single `"localhost"` client |
| `script` | `string` | Lua DNS script (cannot be combined with `disableFallback`, `disableFallbackIfMatch`, `enableParallelQuery`, or server `domains`/`skipFallback`/`finalQuery`) |
| `hosts` | `map[string] (string \| []string)` | Static domain->IP/domain/rcode mappings; rule keys default to `Domain_Full` (`full:`). Value `"#N"` maps to DNS RCode `N` (`#0` -> `ErrEmptyResponse`). Domain-to-domain replacement unwraps up to depth `5`. Returned IP TTL = `10` |
| `clientIp` | `string` (IPv4 or IPv6) | Global EDNS0 Client Subnet (`EDNS0SUBNET` code `0x8`, mask `/24` for IPv4, `/96` for IPv6) |
| `tag` | `string` | Inbound tag for DNS outbound traffic (if empty, `"xray.system.<uuid>"`) |
| `queryStrategy` | `string` | `"UseIP"` (default, v4+v6), `"UseIPv4"`/`"UseIP4"`, `"UseIPv6"`/`"UseIP6"`, `"UseSystem"`/`"UseSys"` (checks OS routes) |
| `disableCache` | `bool` | `false` |
| `serveStale` | `bool` | `false` (when `true`, expired records with `serveExpiredTTL == 0 \|\| -serveExpiredTTL < ttl` return immediately with TTL `1` and trigger async background refresh) |
| `serveExpiredTTL` | `uint32` | `0` (seconds past expiry to keep serving stale; `0` = unlimited) |
| `disableFallback` | `bool` | `false` |
| `disableFallbackIfMatch` | `bool` | `false` |
| `enableParallelQuery` | `bool` | `false` |
| `useSystemHosts` | `bool` | `false` (reads `/etc/hosts` or `%SystemRoot%\System32\drivers\etc\hosts`) |

#### `servers[]` Entry (string shorthand `"<address>"` or object)

| JSON Field | Type | Notes |
| --- | --- | --- |
| `id` | `string` | Optional identifier |
| `address` | `string` | `"localhost"`, `"fakedns"`, IP (UDP DNS, default port `53`), `"tcp://..."`, `"tcp+local://..."`, `"https://..."` (DoH via dispatcher, uTLS `HelloChrome_Auto`, POST `application/dns-message`, EDNS0 padding `100..299`B, `X-Padding` `100..999`B), `"https+local://..."`, `"h2c://..."`, `"h2c+local://..."`, `"quic+local://..."` (DoQ, default port `853`, ALPNs `["http/1.1", "h2", "doq"]`, 2-byte BE length-prefixed DNS message per QUIC stream) |
| `port` | `uint16` | Port for UDP IP nameservers (defaults to `53` if `0`) |
| `clientIp` | `string` | Overrides global `dns.clientIp` |
| `skipFallback` | `bool` | Excluded from fallback round-robin list |
| `domains` | `StringList` | Domain rules (default `Domain_Substr`); `localhost` server auto-prepends dotless regex `^[^.]+$` and domains `local`, `localdomain`, `localhost`, `lan`, `home.arpa`, `example`, `invalid`, `test` |
| `expectedIPs` / `expectIPs` | `StringList` | IP rules (`"*"` sets `actPrior = true`: prefer matching IPs if any match, else keep all; without `"*"`, filters to matching IPs and fails with `ErrEmptyResponse` if none match) |
| `unexpectedIPs` | `StringList` | IP rules (`"*"` sets `actUnprior = true`: drop matching IPs only if non-matching remain; without `"*"`, drops matching IPs and fails if none remain) |
| `queryStrategy` | `string` | Per-server override (narrows global `queryStrategy`) |
| `tag` | `string` | Per-server inbound tag override |
| `timeoutMs` | `uint64` | Query timeout in ms (`0` -> `4000ms`) |
| `disableCache` | `*bool` | Per-server override |
| `serveStale` | `*bool` | Per-server override |
| `serveExpiredTTL` | `*uint32` | Per-server override |
| `finalQuery` | `bool` | Stops adding subsequent servers to `sortClients` list once this server is selected |

- **Query Resolution Order**: Strip trailing `.` -> static `hosts` -> `script` (if set) -> `parallelQuery` or `serialQuery`. In `serialQuery`, matched domain clients run first (sorted by matcher rule index), followed by non-`skipFallback` fallback clients unless suppressed by `disableFallback` or `disableFallbackIfMatch && hasMatch`. In `parallelQuery`, adjacent clients with identical `policyID` are grouped and raced concurrently; groups are awaited in order.

---

### 6.2 Routing Rules (`app/router/`, `infra/conf/router.go`)

#### Top-Level `"routing"` JSON Object

- `domainStrategy`: `"AsIs"` (default), `"IpIfNonMatch"` (evaluates all rules without DNS; if none match and target has a domain, resolves IPs via DNS and re-evaluates all rules), `"IpOnDemand"` (resolves target domain lazily whenever any IP rule is evaluated).
- `rules`: `[]Rule` (evaluated top-to-bottom; first matching rule wins).
- `balancers`: `[]BalancingRule`.
- `script`: `string` (mutually exclusive with `domainStrategy` and `rules`).

#### Rule Fields (`RawFieldRule`)

All specified fields in a single rule are **ANDed**; values within a single field are **ORed**. At least one condition field and either `outboundTag` or `balancerTag` is required.

| JSON Field | Type | Matching Semantics |
| --- | --- | --- |
| `ruleTag` | `string` | Optional unique rule identifier |
| `outboundTag` | `string` | Target outbound tag (mutually exclusive with `balancerTag`) |
| `balancerTag` | `string` | Target balancer tag |
| `domain` / `domains` | `StringList` | Domain rules (default `Domain_Substr`); matched against lowercased target domain |
| `ip` | `StringList` | IP/CIDR/`geoip:`/`ext:` rules matched against target IPs (any IP match = true) |
| `port` | `PortList` (`int`, `"80,443"`, `"1000-2000"`) | Target port |
| `network` | `NetworkList` (`"tcp"`, `"udp"`, `"unix"`) | Connection network |
| `sourceIP` / `source` | `StringList` | IP rules matched against source IPs |
| `sourcePort` | `PortList` | Source port |
| `localIP` | `StringList` | IP rules matched against local listen IPs |
| `localPort` | `PortList` | Local listen port |
| `user` | `StringList` | User email exact match, or `"regexp:<re>"` |
| `vlessRoute` | `PortList` | VLESS route field |
| `inboundTag` | `StringList` | Exact match on inbound tag |
| `protocol` | `StringList` | Prefix match (`strings.HasPrefix(sniffedProtocol, p)`) |
| `attrs` | `map[string]string` | Lowercased attribute key -> Go regexp match against sniffed HTTP attributes |
| `process` | `StringList` | Local process name (`.exe` trimmed), abs path, folder (trailing `/`), `"self/"`, `"xray/"` |
| `localOS` | `StringList` | Case-insensitive match against `runtime.GOOS` (resolved at build time) |
| `webhook` | `{ "url": string, "deduplication": uint32, "headers": map[string]string }` | Fires webhook notification on match |

---

### 6.3 Balancers & Strategies (`app/router/balancing.go`, `strategy_*.go`)

#### `"balancers[]"` JSON Object

| JSON Field | Type | Notes |
| --- | --- | --- |
| `tag` | `string` | Required, unique balancer tag |
| `selector` | `StringList` | Required; selects all outbounds whose tag has **any** selector as a prefix (`strings.HasPrefix(tag, selector)`), sorted lexicographically |
| `strategy` | `{ "type": string, "settings": object }` | `type` (case-insensitive): `"random"` (default if `""`), `"roundRobin"`, `"leastPing"`, `"leastLoad"` |
| `fallbackTag` | `string` | Returned if `SelectOutbounds()` errors or strategy returns `""` |

#### Strategy Behaviors

1. **`random`** (`strategy_random.go`):
   - If `fallbackTag != ""` (which requires `observatory`/`burstObservatory`), filters `candidates` to `Alive == true` (candidates absent from observation report are treated as alive).
   - Uniform random pick from remaining candidates; returns `""` (triggering `fallbackTag`) if empty.
2. **`roundRobin`** (`strategy_roundrobin` in `balancing.go`):
   - Same `Alive` filtering as `random` when `fallbackTag != ""`.
   - Cycles `tags[index % n]` under a mutex, incrementing `index = (index + 1) % n`.
3. **`leastPing`** (`strategy_leastping.go`):
   - Requires observatory (`observatory` or `burstObservatory`).
   - Iterates `ObservationResult.Status`, picks `OutboundTag` present in `candidates` with `Alive == true` and minimum `Delay` (`< 99999999` ms). Returns `""` if none alive.
4. **`leastLoad`** (`strategy_leastload.go`, `weight.go`, `infra/conf/router_strategy.go`):
   - Requires observatory.
   - `settings` JSON fields (`strategyLeastLoadConfig`):
     - `costs`: `[{ "regexp": bool, "match": string, "value": float32 }]` (tag weight rules; if `value > 0`, uses `value`, else parses first `\d+(\.\d+)?` from matched substring; default weight = `1.0`; scales deviation via `value * cost^0.5`).
     - `baselines`: `[]duration.Duration` (Go duration strings e.g. `"100ms"`, `"1s"`; `<= 0` entries ignored).
     - `expected`: `int32` (clamped `>= 0`; target node count).
     - `maxRTT`: `duration.Duration` (clamped `>= 0`; if `!= 0`, excludes nodes with `Delay >= maxRTT.Milliseconds()`).
     - `tolerance`: `float64` (clamped to `[0, 1]`; if `HealthPing.All > 0 && tolerance > 0`, excludes nodes with `Fail / All > tolerance`).
   - Filters `Status` to `Alive == true`, in `candidates`, passing `maxRTT` and `tolerance`.
   - Sorts qualified nodes ascending by: `RTTDeviationCost` -> `RTTAverage` -> `CountFail` -> descending `CountAll` -> lexicographical `Tag`.
   - Selection from sorted `nodes`:
     - If `expected > len(nodes)`: uses all `nodes`.
     - Effective `exp = max(expected, 1)`. If `len(baselines) == 0`, takes `nodes[:exp]`.
     - If `len(baselines) > 0`: iterates `baselines` in order, expanding `count` to include all prefix nodes with `RTTDeviationCost < baseline`, stopping at first baseline where `count >= exp`. If `settings.Expected > 0 && count < exp`, bumps `count = exp`.
     - Picks uniformly at random (`dice.Roll(len(selected))`) from `nodes[:count]`.

---

### 6.4 `observatory` & `burstObservatory` JSON Fields

Sources: `infra/conf/observatory.go`, `infra/conf/router_strategy.go`, `infra/conf/cfgcommon/duration/duration.go`, `app/observatory/{observer.go,config.proto}`, `app/observatory/burst/{burstobserver.go,healthping.go,healthping_result.go,ping.go,config.proto}`.

All `Duration` fields accept Go `time.ParseDuration` strings (e.g. `"5s"`, `"1m"`, `"500ms"`).

#### Top-Level `"observatory"` JSON Object (`ObservatoryConfig`)

| JSON Field | Type | Default & Behavior |
| --- | --- | --- |
| `subjectSelector` | `[]string` | Outbound tag prefixes to probe (`HandlerSelector.Select`) |
| `probeURL` | `string` | Default `"https://www.google.com/generate_204"` (HTTP `GET`, redirects not followed, 5s HTTP & TLS timeout) |
| `probeInterval` | `Duration` | Default `10s`. When `enableConcurrency == false`, sleeps `probeInterval` **after each outbound**; when `true`, probes all concurrently then sleeps `probeInterval` |
| `enableConcurrency` | `bool` | `false` (sequential vs parallel probing) |

#### Top-Level `"burstObservatory"` JSON Object (`BurstObservatoryConfig`)

| JSON Field | Type | Default & Behavior |
| --- | --- | --- |
| `subjectSelector` | `[]string` | Outbound tag prefixes to monitor |
| `pingConfig` | `HealthCheckSettings` (required) | Health check configuration (error if `nil`) |

**`pingConfig` Object (`HealthCheckSettings`)**:

| JSON Field | Type | Default & Behavior |
| --- | --- | --- |
| `destination` | `string` | Default `"https://connectivitycheck.gstatic.com/generate_204"` |
| `connectivity` | `string` | Optional direct (non-proxied) URL; if proxy probe fails and `connectivity` also fails, network is considered down and failed result is NOT recorded |
| `interval` | `Duration` | Default `1m`; minimum `10s` (values `< 10s` other than `0` are clamped to `10s`) |
| `sampling` | `int` | Default `10` (ring buffer capacity; full round period = `interval * sampling`, sample validity = `2 * interval * sampling`; `sampling` probes per outbound scheduled at uniform random times within each round) |
| `timeout` | `Duration` | Default `5s` |
| `httpMethod` | `string` | Default `"HEAD"` (trimmed; if `"GET"`, drains response body) |

- **Statistics (`HealthPingRTTS.getStatistics`)**:
  - Ignores `rttUntested` and entries older than `validity = 2 * interval * sampling`.
  - `All = cnt + Fail`; `Alive = (All != Fail)`.
  - `Delay` (ms) = `Average.Milliseconds()`.
  - For `cnt >= 2`: population standard deviation `Deviation = sqrt(sum((rtt_i - Average)^2) / cnt)`.
  - For `cnt == 1`: `Deviation = Average / 2` (prevents single-sample nodes from scoring `0` deviation).

# SharCore

Modular, ultra-low-memory Rust proxy & userspace TUN network engine for Apple (`iOS`, `iPadOS`, `macOS`) and `Android` VPN clients, implementing an Xray-compatible JSON configuration pipeline (`v26.11.9` wire baseline) and a panic-safe `Invoke` (`apiVersion = 3`) C & JNI ABI.

Designed from the ground up for constrained mobile sandboxes — Apple's `NEPacketTunnelProvider` (~4–7 MB physical memory footprint under heavy multi-stream traffic, well inside iOS's 49 MB Jetsam ceiling) and Android's `VpnService` (16 KB ELF page-aligned `SharCore.aar` with built-in `protect(fd)` socket exemption and protected bootstrap DNS) — without Go runtime overhead or external `tun2socks` bridges.

---

## Official Reference App

- **Application**: **Halal Filter** ([halal-app.dev](https://halal-app.dev))
- **Publisher**: Elevate Talent LLC
- **Apple Bundle ID**: `com.elevatetalent.halalfilter` (App Store ID: `6843917837`)
- **Status**: Official, maintainer-authorized first-party client built on `SharCore` (`v0.2.0+`).

---

## Highlights

- **Protocols (`sc-proto`)**:
  - `VLESS` (`xtls-rprx-vision` asymmetric raw splice with outer TLS 1.3 verification, `UUIDv5`, `XUDP` `0x03`)
  - `Hysteria2` (`quinn` QUIC with `BBR` & `Hysteria Brutal`, `finalmask.quicParams`, `salamander` MTU accounting)
  - `Trojan`
  - `Shadowsocks` (AEAD & 2022 BLAKE3 in-place without per-packet heap allocations)
  - `Freedom`, `Blackhole` (HTTP `403` + per-tag dispatch counters), `Loopback` (fail-closed), `DNS` (`nonIPQuery`, `dialerProxy`)
- **Transports & Anti-DPI (`sc-transport`)**:
  - BoringSSL (`mlkem` post-quantum `X25519MLKEM768`) with accurate browser fingerprints (`Chrome 155` with `trust_anchors`, `Firefox 148`, `Safari/iOS`, `Edge`, `random`), cached `SSL_CTX`, and `verifyPeerCertByName`
  - `REALITY` TLS 1.3 (`X25519MLKEM768` + `X25519` + `Ed25519`/`HMAC-SHA512`, active `spiderX` web crawler fallback over H2/H1.1)
  - `XHTTP` / `SplitHTTP` (`stream-one`, `stream-up`, `packet-up`, `downloadSettings`, H2/H3 `XmuxPool`, RFC 7541 Huffman `tokenish` padding)
  - `gRPC` (`gun` & `multi` with H2 flow-control backpressure), `WebSocket` (`?ed=` early data), `TCP` (RFC 8305 Happy Eyeballs, `IP_BOUND_IF`, `sockopt.dialerProxy` proxy chains)
  - `finalmask` pipeline: `fragment` (`TCP_NODELAY`), `header-custom`, `salamander`, `udphop` (`intervalLocal` socket rotation)
- **Routing, Sniffing & DNS (`sc-router`)**:
  - Streaming `.dat` loader (`geoip.dat`, `geosite.dat`, and custom `ext:<file>.dat:<tag>` lists) backed by ASCII `RegexSet` + `Aho-Corasick`
  - Multi-packet post-quantum `QUIC Initial` (`v1`/`v2`), multi-record `TLS ClientHello`, and `HTTP` domain sniffer
  - Parallel HTTP/2 RFC 8484 DoH + `singleflight` deduplication, `dns.hosts` static & CNAME overrides (including SafeSearch VIP synthesis and `TYPE 65` HTTPS/SVCB suppression), zero-leak tunnel routing
  - Load balancers (`random`, `roundRobin`, `leastPing`, `leastLoad`) with `observatory` and `burstObservatory` background probes
- **Direct Userspace Tunnel (`sc-tun`)**:
  - `smoltcp` IPv4/IPv6 TCP/IP stack (200 ms min RTO, TCP SACK, growable ring buffers, heap out-of-order `Assembler`) over Darwin `utun` (`[0,0,0,2]`/`[0,0,0,30]` family header), Linux/Android `VpnService` (`IFF_NO_PI` raw Layer-3 `env.xray.tun.fd`), or direct host-driven Layer-3 packet queues (`PacketEndpoint` C ABI for `NEPacketTunnelFlow`)
  - RFC-compliant `ICMPv4 (3,13)` / `ICMPv6 (1,1)` Administratively Prohibited synthesis (100/s token bucket) on blocked UDP/QUIC flows for instant browser TCP/TLS fallback
  - Local `SOCKS5` (RFC 1928/1929 + `UDP ASSOCIATE`), `HTTP CONNECT`, and `mixed` inbound servers with 96-slot accept backpressure and half-close idle timeouts
- **Neutral C & Android JNI ABI (`sc-ffi`)**:
  - Exported C ABI (`sc_engine_invoke`, `sc_engine_free_str`, `sc_engine_register_protector`, `sc_engine_set_dns`, `sc_engine_reset_dns`, plus raw L3 packet tunnel `sc_engine_start_with_packets`, `sc_engine_stop`, `sc_packet_send`, `sc_packet_recv`, `sc_packet_output_dropped`, `sc_packet_close`, `sc_packet_free`) and Android JNI (`dev.imanov.sharcore.SharCore`, `SocketProtector`), all guarded by `catch_unwind` (`panic = "unwind"`), bounded `strnlen`, 128-level JSON depth & `128 KiB` mobile thread stack guards, and host-callback reentrancy checks
  - Full `Invoke` `apiVersion = 3` JSON contract (`runXray`, `stopXray`, `getXrayState`, `xrayVersion`, `testXray`, `getFreePorts`, `countGeoData`, `releaseMemory`, `queryStats`, `trafficStats`, `queryBlocked`, `balancerStatus`, `pingBatch`, `pingBatchStart`/`Poll`, `pingStreamStart`/`Poll`/`Cancel` up to 128 configs with Apple `<dns_sd.h>` physical-interface DNS binding, `healthSnapshot`/`Wait`, `runtimeStats`, `shedConns`)

---

## Crate Layout

| Crate | Responsibility |
| --- | --- |
| `crates/sc-types` | Traits (`AsyncStream`, `OutboundHandler`, `DnsResolver`, `TrafficDispatcher`), case-insensitive Xray JSON config parser, stream telemetry & `AtomicWaker` flow shedding |
| `crates/sc-transport` | TCP Happy Eyeballs, BoringSSL uTLS fingerprints, `REALITY`, Vision splice, `XHTTP`, `gRPC`, `WebSocket`, `finalmask` |
| `crates/sc-proto` | `VLESS`, `Hysteria2`, `Trojan`, `Shadowsocks`, `Freedom`, `Blackhole`, `Loopback`, `DNS` outbounds |
| `crates/sc-router` | Streaming `.dat` geodata/filter matchers, `HTTP`/`TLS`/PQ-`QUIC` sniffer, DoH/DNS engine, balancers & observatories |
| `crates/sc-tun` | `smoltcp` Darwin `utun` packet engine + `SOCKS5`/`HTTP`/`mixed` local inbounds |
| `crates/sc-ffi` | `libsharcore` static/shared library implementing `sc_engine_invoke` / `sc_engine_free_str` |

Detailed wire and protocol specifications live in [`specs/`](specs/).

---

## Quick Start (Apple / Swift)

### Option 1: Swift Package Manager

Add `https://github.com/ImanovDev/shar-core` in Xcode (**File → Add Package Dependencies…**) or in `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/ImanovDev/shar-core.git", from: "0.3.0")
]
```

Link the `SharCore` product (`libc++` and `libresolv` are linked automatically by the SwiftPM wrapper target).

### Option 2: Build `SharCore.xcframework` from Source

Prerequisites: `rustup` (with `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `aarch64-apple-darwin`, `x86_64-apple-darwin`), Xcode Command Line Tools, and `cmake` (for BoringSSL).

```bash
# Universal release build (iOS + iOS Simulator + universal macOS) -> dist/SharCore.xcframework
./scripts/build-apple.sh

# Fast development build (iOS + iOS Simulator + Apple Silicon macOS)
SHAR_CORE_TARGETS=ios ./scripts/build-apple.sh

# Custom framework bundle identifier & output directory
SHAR_CORE_BUNDLE_ID=com.example.vpn.SharCore \
SHAR_CORE_OUTPUT=/path/to/Frameworks/SharCore.xcframework \
./scripts/build-apple.sh
```

When linking `SharCore.xcframework` manually without SwiftPM, add `libc++.tbd` and `libresolv.tbd` to **Frameworks and Libraries**.

### Calling from Swift

```swift
import Foundation
import SharCore

enum CoreEngine {
    static func invoke(_ requestJSON: String) -> String {
        requestJSON.withCString { cReq in
            guard let rawReply = sc_engine_invoke(cReq) else {
                return #"{"success":false,"data":null,"error":"null core response"}"#
            }
            defer { sc_engine_free_str(rawReply) }
            return String(cString: rawReply)
        }
    }
}
```

Example request (`apiVersion = 3`):

```json
{
  "apiVersion": 3,
  "method": "runXray",
  "payload": {
    "xrayJson": "{ ... }"
  }
}
```

See [`specs/01-ffi-invoke.md`](specs/01-ffi-invoke.md) for the complete method and payload reference.

---

## Quick Start (Android / Kotlin)

### Option 1: Prebuilt `SharCore.aar`

Download `SharCore.aar` from [GitHub Releases](https://github.com/ImanovDev/shar-core/releases) (`arm64-v8a` + `armeabi-v7a`, 16 KB ELF page-aligned for Android 15+ / Google Play, standalone static C++ runtime with consumer R8 rules) and add it to your module:

```kotlin
dependencies {
    implementation(files("libs/SharCore.aar"))
}
```

### Option 2: Build `SharCore.aar` from Source

Prerequisites: `rustup` (`aarch64-linux-android`, `armv7-linux-androideabi`), Android NDK r26+, JDK 11+, and `cmake`.

```bash
# Release AAR (arm64-v8a + armeabi-v7a) -> dist/SharCore.aar
./scripts/build-android.sh

# Include x86_64 Android Emulator slice
SHAR_CORE_ABIS=all ./scripts/build-android.sh
```

### Calling from Kotlin (`VpnService`)

```kotlin
import android.net.VpnService
import dev.imanov.sharcore.SharCore

// Inside VpnService before starting the tunnel:
SharCore.registerProtector { fd -> protect(fd) }
SharCore.setDns("1.1.1.1:53,8.8.8.8:53")

val tunPfd = Builder()
    .setMtu(1500)
    .addAddress("10.200.0.2", 30)
    .addRoute("0.0.0.0", 0)
    .addDnsServer("1.1.1.1")
    .establish() ?: error("VPN permission not granted")

// Pass tunPfd.fd via root "env": { "xray.tun.fd": "${tunPfd.fd}" } in xrayJson
// (SharCore duplicates the fd with F_DUPFD_CLOEXEC and leaves tunPfd owned by VpnService)
val replyJson = SharCore.invoke(requestJson)
```

---

## Testing & Upstream Diffing

```bash
# Run unit & end-to-end integration suites across all workspace crates
cargo test --workspace

# Strict lint check
cargo clippy --workspace --all-targets -- -D warnings

# Track client-relevant changes between upstream XTLS/libXray & Xray-core tags
python3 scripts/libxray-diff.py --from v26.11.9 --to latest
```

---

## На русском

**SharCore** — универсальное модульное сетевое ядро для VPN-клиентов на Rust, совместимое по JSON-конфигурации и контракту вызовов `Invoke` (`apiVersion = 3`) с экосистемой `Xray-core` / `libXray` (база протоколов — `v26.11.9`).

- **Никаких зашитых клиентских списков**: ядро не содержит встроенных доменных баз или продуктовой логики конкретного приложения; стандартные `geoip.dat`, `geosite.dat` и любые внешние базы (`ext:<файл>.dat:<тег>`) подключаются динамически через `env.xray.location.asset`.
- **Память и прямой туннель (`Apple` и `Android`)**: встроенный стек `smoltcp` читает `utun` на iOS/macOS и сырой Layer-3 `tun_fd` `VpnService` на Android напрямую по файловому дескриптору `env.xray.tun.fd` без `tun2socks` и Go-рантайма (рабочий расход — ~4–7 МБ под лимит 49 МБ Network Extension на iOS; на Android — `protect(fd)` для всех исходящих TCP/UDP-сокетов, защищённый bootstrap-DNS и выравнивание сегментов ELF по 16 КБ под Android 15+).
- **Сборка и подключение**: готовые `SharCore.xcframework.zip` (SwiftPM / Xcode) и `SharCore.aar` (`arm64-v8a`, `armeabi-v7a`) публикуются в GitHub Releases при выпуске тега `v*`, либо собираются локально скриптами `./scripts/build-apple.sh` и `./scripts/build-android.sh`.

---

## License

Released under the [MIT License](LICENSE).

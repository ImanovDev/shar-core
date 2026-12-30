# Состояние проекта (`shar-core`)

Обновлено: 2026-12-30

## Актуальный снимок

- **Репозиторий:** `ImanovDev/shar-core` (public, лицензия MIT, ветка `main`)
- **Текущий релиз:** `v0.3.0` (`22670ce`, workspace `Cargo.toml` = `0.3.0`, Rust edition 2024, wire baseline `v26.11.9`)
- **Крейты:** `sc-types`, `sc-transport`, `sc-proto`, `sc-router`, `sc-tun`, `sc-ffi` (`vendor/`: `smoltcp`, `quinn-proto`, `h2`, `h3`, `qpack`)
- **Публикуемые артефакты:** `SharCore.xcframework.zip` (`Package.swift`, Apple iOS/iPadOS/macOS) и `SharCore.aar` (`arm64-v8a`, `armeabi-v7a`, 16 КБ ELF alignment, Android API 24+)

## Что работает

- **Прямой туннель и L3-стек (`sc-tun`, `sc-ffi`):** Darwin `utun`, Linux/Android raw L3 `tun_fd`, прямой пакетный C ABI (`sc_engine_start_with_packets`, `sc_packet_*` для `NEPacketTunnelFlow`), синтез `ICMPv4 (3,13)` / `ICMPv6 (1,1)` при блокировке UDP/QUIC, `smoltcp` с TCP SACK и динамическими буферами.
- **Протоколы и транспорты (`sc-proto`, `sc-transport`, `sc-router`):** `VLESS` (`Vision`, `XUDP`), `Hysteria2` (`BBR`, `Brutal`, `salamander`, `udphop`), `Trojan`, `Shadowsocks` (AEAD & 2022), BoringSSL (`mlkem`), `REALITY` (`spiderX`), `XHTTP` (`XmuxPool`), `gRPC`, `WebSocket`, `finalmask`, потоковый `.dat`-загрузчик, DNS/DoH, балансировщики и физическая привязка DNS-проб на Apple (`<dns_sd.h>`).
- **Укрепление FFI/JNI и памяти:** защита глубины JSON (128), стека потоков (`128 KiB`), реентерабельности `SocketProtector`, fail-closed bootstrap DNS, `countGeoData` и `releaseMemory`.
- **Потребители в экосистеме:** влито `v0.3.0` в `halal-vpn` (iOS/macOS) и `halal-vpn-android` (Android); в `README.md` добавлен блок **Official Reference App** для `Halal Filter` (`com.elevatetalent.halalfilter`).
- **CI и релизы:** `.github/workflows/ci.yml` (`macos-15` clippy+test и `ubuntu-latest` Android AAR), `.github/workflows/release.yml` (публикация по тегу `v*`), `.github/workflows/docs-check.yml`.

## Что дальше

1. Поддерживать синхронность `Package.swift`, `README.md` и `specs/` при следующих релизах `v0.x`.
2. Перенести изменения из локальной ветки `feat/engine-hardening` (если в ней есть незавершённые улучшения сверх `v0.3.0`) или закрыть её после ревью.

> Реестр задач — в [tasks/INDEX.md](tasks/INDEX.md).

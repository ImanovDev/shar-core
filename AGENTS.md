# shar-core — инструкции проекта

Прочитай [состояние](docs/STATE.md) и [README](README.md).
**SharCore** — модульное низкопамятьевое Rust VPN-ядро (`Cargo.toml`, edition 2024, v0.3.0) для Apple (`iOS`, `iPadOS`, `macOS` — `SharCore.xcframework` / SwiftPM) и `Android` (`SharCore.aar` с 16 КБ ELF-выравниванием), реализующее Xray-совместимый JSON-конвейер (`v26.11.9` wire baseline) и C/JNI ABI (`Invoke` `apiVersion = 3` + raw L3 `PacketEndpoint`).

## Границы и правила
- **Публичный open-source репозиторий (MIT):** никаких приватных токенов, ссылок подписок, закрытых доменов/IP или зашитых клиентских списков доменов; гео- и фильтр-базы (`geoip.dat`, `geosite.dat`, `ext:<file>.dat:<tag>`) передаются только снаружи через `env.xray.location.asset`.
- **Граница FFI/JNI (`crates/sc-ffi`):** `panic = "unwind"`, все экспортируемые функции защищены `catch_unwind`, ограничением глубины JSON (128), стеком мобильных потоков (`128 KiB`) и проверкой реентерабельности host-коллбэков (`SocketProtector`). Не допускать утечки путей машины сборки (в скриптах сборки используется `--remap-path-prefix`).
- **Патченные зависимости (`vendor/`):** `smoltcp`, `quinn-proto`, `h2`, `h3`, `qpack` подключены через `[patch.crates-io]` — при обновлении `Cargo.lock` проверять совместимость с патчами в `vendor/`.
- **Git и процесс:** начинать с `git fetch` и `git pull --ff-only`; не прятать чужие правки; не добавлять AI Co-Authored-By.

## Смежные проекты
- **`~/projects/halal/vpn-clients/halal-vpn`** (`ImanovDev/halal_vpn`) — iOS/macOS-клиент **Halal Filter** (официальный референсный клиент в `README.md`; собирает `SharCore.xcframework` скриптом scripts/build-shar-core.sh).
- **`~/projects/halal/vpn-clients/halal-vpn-android`** (`ImanovDev/halal_vpn_android`) — Android-клиент (собирает `SharCore.aar` скриптом core/build_shar_core.sh).
- **Атлас экосистемы:** `~/projects/halal/docs/ECOSYSTEM.md`.

## Команды проверок и сборки
- **Документация:** `node scripts/check-docs.mjs` (также CI `.github/workflows/docs-check.yml`).
- **Линтер и тесты workspace:**
  ```sh
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  ```
- **Сборка Apple (`SharCore.xcframework`):** `./scripts/build-apple.sh` (`SHAR_CORE_TARGETS=ios` для быстрой сборки, `SHAR_CORE_ZIP=1` для релиза + sha256).
- **Сборка Android (`SharCore.aar`, 16 KB ELF):** `./scripts/build-android.sh` (`SHAR_CORE_ABIS=arm64-v8a` или `all`).
- **Сверка с апстримом Xray/libXray:** `python3 scripts/libxray-diff.py --from v26.11.9 --to latest`.

## CI и релизы
- `.github/workflows/ci.yml` — на PR и `main` гоняет `cargo clippy` + `cargo test` на `macos-15` и сборку/проверку `SharCore.aar` (`arm64-v8a`) на `ubuntu-latest`.
- `.github/workflows/release.yml` — по тегу `v*` или `workflow_dispatch` собирает и загружает в GitHub Releases `SharCore.xcframework.zip` и `SharCore.aar` с `.sha256`; при выпуске новой версии обновляется checksum в `Package.swift`.

## Карта документов
| Файл | На какой вопрос отвечает |
| --- | --- |
| [README.md](README.md) | Архитектура крейтов, быстрый старт Apple/Android, Official Reference App |
| [docs/STATE.md](docs/STATE.md) | Текущая версия, релизы, CI/CD и ближайшие шаги |
| [docs/tasks/INDEX.md](docs/tasks/INDEX.md) | Реестр задач и Task-ADR репозитория |
| [specs/01-ffi-invoke.md](specs/01-ffi-invoke.md) | Контракт `crates/sc-ffi` (`Invoke` v3, C/JNI ABI, `env`, ошибки) |
| [specs/02-vless-vision-reality.md](specs/02-vless-vision-reality.md) | Спецификация `VLESS`, `xtls-rprx-vision`, `REALITY` (`v26.11.9`) |
| [specs/03-transports-finalmask.md](specs/03-transports-finalmask.md) | Транспорты (`XHTTP`, `gRPC`, `WS`, `TCP`) и `finalmask` |
| [specs/04-hy2-trojan-ss-router.md](specs/04-hy2-trojan-ss-router.md) | `Hysteria2`, `Trojan`, `Shadowsocks`, маршрутизация, DNS и балансировщики |

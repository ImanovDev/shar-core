# 2026-12-30 — Модернизация документации под стандарт экосистемы Halal

## Контекст

`shar-core` используется как общее Rust-ядро для `halal-vpn` и `halal-vpn-android`, но до этого не имел `AGENTS.md`, `CLAUDE.md`, `docs/STATE.md`, реестра задач `docs/tasks/INDEX.md` и автоматической проверки документации (`scripts/check-docs.mjs` v2).

## Что сделано

- Заведён `AGENTS.md` (≤100 строк / ≤10 КБ) по реальным `Cargo.toml`, `README.md`, `scripts/`, `.github/workflows/` и истории `git log`, с разделом «Смежные проекты» (`~/projects/halal/vpn-clients/halal-vpn`, `~/projects/halal/vpn-clients/halal-vpn-android`, Атлас `~/projects/halal/docs/ECOSYSTEM.md`) и картой документов.
- Заведён `CLAUDE.md` (`@AGENTS.md`).
- Заведён снимок состояния `docs/STATE.md` (≤80 строк / ≤8 КБ) и реестр `docs/tasks/INDEX.md`.
- Скопирован `scripts/check-docs.mjs` (v2) и добавлен workflow `.github/workflows/docs-check.yml`.

## Затронутые смежные проекты

- Код и FFI/JNI-контракты не менялись; в `AGENTS.md` зафиксированы связи с `~/projects/halal/vpn-clients/halal-vpn` и `~/projects/halal/vpn-clients/halal-vpn-android`.

## Проверки

- `node scripts/check-docs.mjs` — проверка ссылок, бюджетов размеров, `CLAUDE.md` и синхронизации `docs/tasks/INDEX.md` (exit 0).

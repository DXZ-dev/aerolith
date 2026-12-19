# CLAUDE.md — AEROLITH working rules

Start every session by reading `DEVELOPMENT_STATUS.md` (state + exact next task). Requirements live in
`docs/MASTER_SPEC.md`; architecture in `ARCHITECTURE.md`. Never touch `../animated-shorts-studio`.

## Priority (owner, 2026-12-19)
Linux Server (Debian/Ubuntu) with web admin UI, install.sh and systemd first. Windows app after.

## Commands
- Build/test: `cargo test --workspace` (focused: `cargo test -p dns-engine`)
- Lint (CI gate): `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings`
- Run: `cargo run -p aerolith-server -- --config config/aerolith.example.toml` (DNS 127.0.0.1:15353, API 127.0.0.1:8053)
- Validate config: `aerolithd --config <file> --check-config`
- Windows dev note: port 5353 is taken by mDNS (os error 10013) — use 15353.

## Rules
- No fake data anywhere: unmeasured values are `null` / "insufficient data"; unimplemented UI says so.
- Every system/config change goes through the change journal (`Storage::record_change`).
- Config structs use `deny_unknown_fields`; add validation in `Config::validate`.
- API is unauthenticated today → the daemon refuses non-loopback `api.listen`. Keep it that way until auth+TLS land.
- Tests run against real loopback sockets (see `crates/dns-engine/tests/pipeline.rs`), never against public DNS.
- Small targeted edits; one module at a time; update DEVELOPMENT_STATUS.md + CHANGELOG.md per milestone.
- GitHub: public repo https://github.com/DXZ-dev/aerolith (created 2026-12-19). Commit as
  `DXZ-dev <225771718+DXZ-dev@users.noreply.github.com>` (repo-local config) — never the owner's personal email.
  Owner/repo stay configurable in `[updates]`; never hardcode them in code. Releases only from green CI.

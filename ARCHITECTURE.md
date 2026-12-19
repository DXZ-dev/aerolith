# Architecture

```
              ┌──────────── AEROLITH Desktop (Windows) ────────────┐
              │ WinUI/.NET GUI ──named pipe──► aerolith service     │
              └──────────────────────────────┬─────────────────────┘
                                             │ REST + WebSocket (TLS, auth)
              ┌──────────── AEROLITH Server (Linux) ───────────────┐
 clients ─DNS─► dns-engine ─► filter-engine ─► cache-engine ─► upstreams (UDP/TCP/DoH/DoT/Unbound)
              │      │                                              │
              │  aerolith-core (config, SQLite, audit/change journal, lifecycle)
              │  shared-api (Axum REST/WS)   platform modules (nftables, tc, systemd)
              └─────────────────────────────────────────────────────┘
```

## Workspace layout
| Path | Role | Status |
|---|---|---|
| `crates/aerolith-core` | config (TOML), paths, logging, SQLite + migrations, change journal, service lifecycle | phase 1 |
| `crates/cache-engine` | TTL-aware LRU DNS cache, thresholds, statistics | phase 2/3 |
| `crates/filter-engine` | blocklist parsing (hosts / domains / AdGuard DNS syntax), matcher with explanations | phase 3 |
| `crates/dns-engine` | DNS listeners (UDP/TCP), upstream clients, resolution pipeline, failover | phase 2 |
| `crates/dns-intelligence` | resolver benchmarking and weighted selection with hysteresis | phase 2 (planned) |
| `crates/shared-api` | API DTOs and Axum router | phase 1 |
| `apps/server` | `aerolithd` binary (Linux service; also runs on Windows for development) | phase 1/4 |
| `apps/windows` | .NET desktop app + Windows service host | phase 5 (planned) |

Crates are created when their phase starts — no empty placeholder crates. Planned crates from the
spec (device-discovery, activity-classifier, adaptive-network, bandwidth-manager, gaming/streaming/
download-intelligence, diagnostics, smart-routing, security-engine) will be added in their phases.

## Rules
- Business logic is OS-independent and lives in crates; OS integration lives behind traits in
  `platform` modules (`#[cfg(target_os)]`).
- Every system change goes through the change journal (reason, previous state, validation, rollback).
- The engine never trusts list content, API input, or update artifacts: parse, validate, then use.
- The management API binds to loopback by default; remote access requires TLS + authentication.

## Key decisions
- DNS wire format: `hickory-proto` (mature, pure Rust). Resolution pipeline is ours.
- SQLite via `rusqlite` (bundled) — synchronous, run on a blocking pool; simpler than SQLx for an
  embedded single-writer store.
- Windows GUI: WinUI 3 preferred; final choice recorded in docs when phase 5 starts (WinUI 3 templates
  are not installed in the current dev machine; WPF is the fallback).

# AEROLITH — Development Status
_Last updated: 2026-12-19_

## Current phase
Phases 0–1 done; phase 2/3 partially done. **Priority: Linux Server + web UI (phase 4) before Windows.**

## Done (verified by tests or real runs)
| Module | What works | Evidence |
|---|---|---|
| aerolith-core | typed TOML config (unknown keys rejected, validation), tracing, SQLite + migrations, change journal, hourly DNS counters | 8 unit tests |
| cache-engine | TTL-aware LRU, TTL cap (never extended), 70/85/95 % cleanup, hit/miss/eviction/expired, per-type stats, cleanup history | 4 unit tests |
| filter-engine | hosts / domain / AdGuard `||x^` and `@@` parsing, duplicate/malformed/unsupported counts, allow > deny > exception > block, explanation per decision | 5 unit tests |
| dns-engine | UDP+TCP listeners, forwarding with random upstream id + response validation, ordered failover, health/recovery, SERVFAIL failover, TC→TCP retry, negative caching (RFC 2308), FORMERR, UDP truncation | 10 integration tests on loopback |
| shared-api | REST v1: health, dns/stats, dns/upstreams, cache/stats, cache/clear (journaled), filter/summary, filter/explain, journal | 3 tests |
| aerolithd | loads config + lists, serves DNS + API, persists counters, refuses non-loopback API | manual run 2026-12-19: real queries via Cloudflare, cache hit, block, NXDOMAIN OK |

Totals: 30 tests passing; `cargo clippy -D warnings` and `cargo fmt --check` clean (Windows, Rust 1.100.1).

## Not yet done / known limitations
- Repo public at https://github.com/DXZ-dev/aerolith. CI (fmt + clippy + 30 tests) green on ubuntu-latest and windows-latest (run 50546777774, 2026-12-19).
- Linux verified only via CI unit/integration tests; daemon never run as a real Linux service yet.
- Not started: DoH/DoT/DoQ, resolver benchmarking + weighted selection, remote list download/versioning,
  web UI, auth/TLS, systemd/install scripts, device discovery, Windows app, adaptive network, shaping,
  diagnostics, Update Center.
- Upstream health is per-process only (not persisted).

## Exact next task
Phase 4 (Linux Server), in this order:
1. `installers/linux/`: systemd unit (`aerolith` user, `CAP_NET_BIND_SERVICE`, hardening), `install.sh`,
   `uninstall.sh`, config template in `/etc/aerolith/aerolith.toml`, data in `/var/lib/aerolith`.
2. Web admin UI served by aerolithd (static, embedded) using only real API data: Overview, DNS, Protection,
   Blocklists, Cache, Activity Log; unimplemented screens labelled.
3. Admin authentication (argon2 password, session token) — then allow non-loopback API with TLS.
4. Linux CI build (x86_64 + ARM64) and release workflow.

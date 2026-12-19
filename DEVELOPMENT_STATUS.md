# AEROLITH — Development Status
_Last updated: 2026-12-19_

## Current phase
Phase 4 (Linux Server) in progress. Priority set by the owner: Linux Server + web UI before Windows.

## Done (verified by tests, CI or real runs)
| Module | What works | Evidence |
|---|---|---|
| aerolith-core | typed TOML config (unknown keys rejected), tracing, SQLite + 3 migrations, change journal, DNS counters, admin credential | 10 unit tests |
| cache-engine | TTL-aware LRU, TTL cap (never extended), 70/85/95 % cleanup, stats per type, cleanup history | 4 unit tests |
| filter-engine | hosts / domains / AdGuard `||x^` `@@` parsing, dup/malformed/unsupported counts, precedence, explanations | 5 unit tests |
| dns-engine | UDP+TCP, forwarding (random id, response validation), ordered failover + recovery, SERVFAIL failover, TC→TCP, negative cache, FORMERR | 10 loopback integration tests |
| shared-api | REST v1 + auth (argon2id, sessions, throttling, Origin check, password change revokes sessions) | 5 tests |
| aerolithd | DNS + web UI + API, `--check-config`, `set-admin-password`, refuses non-loopback API (no TLS yet) | real run on Windows 2026-12-19 |
| Web UI | Overview (query pipeline), DNS Intelligence, DNS Protection (explain), Blocklist Sources, Cache, Activity Log, login/setup screens; other 11 screens labelled "Not available yet"; strict CSP | checked in browser 2026-12-19 |
| Linux install | install.sh (OS/arch detection, SHA-256 verify, user, dirs, hardened unit, config validation, health check, rollback), update.sh, uninstall.sh (--purge), package-linux.sh | CI job `linux-install` on Ubuntu + systemd |

CI: fmt + clippy + 35 tests on ubuntu & windows; `linux-install` job installs, queries with dig (UDP/TCP),
logs in, reconfigures, upgrades, rejects a tampered archive and purges.

## Not done / known limitations
- No release published yet; `release.yml` (draft releases, x86_64 + aarch64, SHA256SUMS) not yet run.
- No TLS → web UI only via loopback / SSH tunnel. No signature verification of releases (checksums only).
- Blocklists only from local files (no download/scheduling/versions); no DoH/DoT; no resolver benchmarking.
- Not started: device discovery, Windows app, adaptive network, shaping, diagnostics, Update Center UI.
- Owner's Ubuntu VM (192.168.18.70) not yet set up: waiting for SSH key access (no password login by Claude).

## Exact next task
1. Deploy to the owner's VM once SSH key access exists: tag v0.1.0 → draft release → test install.sh there.
2. TLS for the web UI (self-signed by default, custom cert option) so it can listen on the LAN.
3. Blocklist manager: download from URL with validation, last-known-good versions, scheduled updates.
4. Resolver benchmarking + weighted selection with hysteresis (DNS Intelligence).
5. Device discovery (DHCP leases, ARP/ND) → Device Manager screen.

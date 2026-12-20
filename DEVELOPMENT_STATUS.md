# AEROLITH — Development Status
_Last updated: 2026-12-19_

## Current phase
Phase 4 (Linux Server) in progress. Priority set by the owner: Linux Server + web UI before Windows.

## Done (verified by tests, CI or real runs)
| Module | What works | Evidence |
|---|---|---|
| aerolith-core | typed TOML config (unknown keys rejected), tracing, SQLite + 3 migrations, change journal, DNS counters, admin credential | 10 unit tests |
| cache-engine | TTL-aware LRU, TTL cap (never extended), 70/85/95 % cleanup, stats per type, cleanup history | 4 unit tests |
| filter-engine | hosts / domains / AdGuard `||x^` `@@` parsing, dup/malformed/unsupported counts, precedence, explanations | 6 unit tests |
| dns-engine | UDP+TCP, forwarding (random id, response validation), ordered failover + recovery, SERVFAIL failover, TC→TCP, negative cache, FORMERR | 10 loopback integration tests |
| shared-api | REST v1 + auth (argon2id, sessions, throttling, Origin check incl. HTTP/2 authority, password change revokes sessions), first-run setup with one-time code, `/system` | 8 tests |
| aerolithd | DNS + web UI + API, `--check-config`, `set-admin-password`, refuses non-loopback API (no TLS yet) | real run on Windows 2026-12-19 |
| Web UI | Redesigned after the Figma file (navy/cyan, sidebar with icons, bordered cards). Overview, DNS Intelligence, DNS Protection (explain), Blocklist Sources, Cache, Activity Log; 4-step first-run assistant (welcome, code+password, devices, done); login; other screens labelled "Soon" / "Not available yet"; strict CSP | checked in browser 2026-12-19 (v0.1.2) |
| Settings & blocklists (0.1.3) | web-set DNS/web addresses (`settings.toml`, live DNS rebind, self-restart for web), blocklist download/validate/refresh, 6-step wizard | CI step "Settings and blocklists" |
| 0.1.4 modules | persistent sessions (DB, sliding 30 days); resolver benchmark + re-order + auto-select; devices (ARP + DNS clients + router names); gaming/streaming/downloads/adaptive detection from DNS; bandwidth (/proc/net/dev); diagnostics; routing; server manager; update center | unit tests + CI API checks + local browser run 2026-12-19 |
| Linux install | install.sh (OS/arch detection, SHA-256 verify, user, dirs, hardened unit, config validation, health check, rollback), update.sh, uninstall.sh (--purge), package-linux.sh | CI job `linux-install` on Ubuntu + systemd |

CI: fmt + clippy + 35 tests on ubuntu & windows; `linux-install` job installs, queries with dig (UDP/TCP),
logs in, reconfigures, upgrades, rejects a tampered archive and purges.

## Not done / known limitations
- Releases up to v0.1.3 exist as **drafts**; publishing is the owner's decision.
- TLS is self-signed or admin-provided (no ACME). Releases verified by checksum only (no signatures).
- No DoH/DoT upstreams. No DHCP lease reading or IPv6 neighbour discovery for devices.
- Shaping, priority profiles, game ping/jitter, gateway failover need gateway mode (not started; labelled in the UI).
- Windows app postponed by the owner until the server is complete.

## Test deployment (owner's VM)
- `root@192.168.18.70`, Ubuntu 24.04 in an LXC container; SSH key `~/.ssh/aerolith_vm` (on the owner's PC).
- v0.1.0 installed 2026-12-19 from the draft release assets with `install.sh --archive` (checksum OK, healthy);
  upgraded in place to v0.1.1 and then v0.1.2 the same day (backups in /var/backups/aerolith, config preserved).
- The owner set the admin password on the VM (CLI). v0.1.1 rejected browser logins over HTTPS
  ("cross-origin request rejected", HTTP/2 has no Host header) — fixed in v0.1.2 and verified on the VM.
- Web UI: https://192.168.18.70:8053/ (self-signed, http:// redirects; backup of the previous config:
  /etc/aerolith/aerolith.toml.before-https). Certificate SHA-256 fingerprint starts 0B:37:89:85.
- Config changes made for testing (backup: /etc/aerolith/aerolith.toml.orig): DNS also listens on
  192.168.18.70:53; StevenBlack hosts list at /var/lib/aerolith/lists/stevenblack.hosts (91,974 rules).
- Verified from the owner's PC over the LAN: resolution 4–5 ms, cache 1 ms, ads/trackers → 0.0.0.0, NXDOMAIN OK;
  API returns 401 without login.
- The VM had no DNS servers configured in systemd-resolved; Claude set `resolvectl dns eth0 1.1.1.1`
  (runtime only, lost on reboot) to install curl and jq. The VM's own resolver config is otherwise untouched.

- 2026-12-19: upgraded to 0.1.4 from CI artifact (sha 153777c9…); `session_hours` raised 12 → 720
  (backup /etc/aerolith/aerolith.toml.before-sessions); DB migration 4 applied; blocking and resolution OK.

## Exact next task
1. Next server work: DoH/DoT upstreams, DHCP lease import for device names, gateway mode design (shaping, profiles).

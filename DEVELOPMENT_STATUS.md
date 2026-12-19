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
| Linux install | install.sh (OS/arch detection, SHA-256 verify, user, dirs, hardened unit, config validation, health check, rollback), update.sh, uninstall.sh (--purge), package-linux.sh | CI job `linux-install` on Ubuntu + systemd |

CI: fmt + clippy + 35 tests on ubuntu & windows; `linux-install` job installs, queries with dig (UDP/TCP),
logs in, reconfigures, upgrades, rejects a tampered archive and purges.

## Not done / known limitations
- Releases v0.1.0, v0.1.1 and v0.1.2 exist as **drafts** (release.yml green: tests, x86_64 + aarch64 packages, SHA256SUMS).
  Publishing it is the owner's decision; until then `install.sh` without `--archive` finds no release.
- TLS is self-signed or admin-provided (no ACME). No signature verification of releases (checksums only).
- Blocklists only from local files (no download/scheduling/versions); no DoH/DoT; no resolver benchmarking.
- Not started: device discovery, Windows app, adaptive network, shaping, diagnostics, Update Center UI.
- Scoped IPv6 hosts lines (`fe80::1%lo0`) were counted as malformed; fixed after v0.1.0 (counted as unsupported).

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

## Exact next task
Owner wants setup to feel like AdGuard Home's first run: everything from the browser.
1. Settings API + wizard steps: choose DNS listen addresses (list the server's interfaces) and the
   web interface address from the browser. Needs config writes to a file the service may write
   (e.g. /var/lib/aerolith/override.toml, journaled, validated, restart/apply) — /etc is read-only to it.
2. Wizard/Blocklists step: pick recommended lists → needs the blocklist downloader below.
3. Blocklist manager: download from URL with validation, last-known-good versions, scheduled updates.
4. Resolver benchmarking + weighted selection with hysteresis (DNS Intelligence).
5. Device discovery (DHCP leases, ARP/ND) → Device Manager screen.

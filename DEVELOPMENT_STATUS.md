# AEROLITH — Development Status
_Last updated: 2026-12-20_

## 2026-12-20 round (0.1.5, all on the test VM; workspace tests and clippy green locally)
Added: glass UI + Ctrl+K, query log, local DNS/safe search, regex rules + categorised lists, protection options, password/2FA/API tokens,
device schedules, backups with restore, game connection quality (24 games), alerts (Telegram/webhook), network doctor + report +
unusual-behaviour detection, Prometheus metrics, connection-type check, DoT/DoH for devices, Docker files, Proxmox script.
Measured: ~27,000 cached answers/s from one Python client on loopback (median 36 µs); 4,000 garbage/mutated packets survived (test).
**Not verified / not done:** Docker image and Proxmox script never run on real hosts; schedules, restore and alerts delivery (real Telegram)
not exercised end to end; server-to-server sync, local Unbound detection, DoQ, a real recursive resolver, Android/iPhone trusted
certificate automation, gateway-mode traffic priority per device. No release was cut for 0.1.5 (no CI-built artifacts yet).
Next task: push, wait for CI green, then tag v0.1.5 only from the CI artifacts.

## 2026-12-20 (0.1.8)
Added ntfy and Home Assistant alert channels (+ docs/HOME_ASSISTANT.md). Verified: unit tests with fake receivers, run on the test VM
(event + notify service + ntfy JSON received with the right paths/auth; token never in API output or logs; read token refused on writes;
admin token pauses a group without a browser Origin). **Not verified:** a real Home Assistant or ntfy server, real Telegram delivery.
Still open: per-device traffic bytes (needs router accounting on real hardware), publicly trusted certificate for Android/iPhone DoT
(needs a domain the owner controls), UniFi/other router brands, router UI E2E for OpenWrt/SNMP kinds.

## 2026-12-21 (0.1.15) — pilot device selection fix
Owner could not start the gateway pilot: the device select reset on every redraw. Fixed in app.js (remembered choice + typed IP). Tested only against a stubbed API in a browser. The service on the VM already has CAP_NET_ADMIN via the systemd drop-in (owner approved). Pilot with real traffic still untested.

## 2026-12-21 (0.1.14) — milestone 1 of the engineering directive: audit and stability
Audit written (`docs/audits/INITIAL_AUDIT.md`: 16 findings, feature inventory with honest classes). Fixed first: 17 dependency advisories (DNS parser, SQLite, LRU), unbounded UDP task creation, database integrity/version checks without restart loops, optional API-token expiry, Docker context and health check, CI dependency audit, SBOM in releases. Verified: full workspace suite green on the new parser (167 tests incl. new ones: UDP flood is bounded and recovers, newer/damaged database refused untouched, token expiry through the API), `cargo audit` 0 vulnerabilities, SBOM generated locally (234 components). **Not verified yet:** Docker health check and CI audit job (first run is the CI after this commit), release workflow SBOM step, the 0.1.14 package on the test VM. **Open from the audit:** no local DNSSEC validation, fuzzing/soak tests, SSRF review, readiness/liveness endpoints, granular permissions, release signing.

## 2026-12-20 (0.1.13)
Interaction layer for all screens (`apps/server/web/ux.js`, `ux.css`): collapsible cards with remembered state, details sheet for table rows, phone cards for wide tables, swipe tray, pull to refresh, swipe between main screens, chart read-outs, count-up numbers, loading bar. Fixed line charts that drew nothing. Verified in a browser against a temporary local instance (desktop and 375 px): fold/unfold and persistence, collapse all, doctor findings open/close, sheet open/close with the real controls moved in and restored, swipe tray (pause 1 hour fired the real select), pull to refresh called render, swipe between tabs, chart read-out. Touch gestures were driven with synthetic touch events, and table rows with a synthetic table (this server has no devices on Windows). **Not verified:** on a physical phone (real finger gestures, scroll conflicts), with real device data, Spanish labels, screen readers.

## 2026-12-20 (0.1.12)
Phone tab bar (Overview, Devices, Protection, Doctor, More) so the panel on a phone does not depend on finding the menu button. Verified in a 375 px viewport against a temporary local instance: each tab navigates and is highlighted, More opens and closes the drawer, hidden on desktop. **Not verified:** on a physical phone or inside the Android app, Spanish labels on screen.

## 2026-12-20 (0.1.11)
Settings has a "Phone app (Android)" card: the server fetches the newest `android-v*` APK from the configured GitHub repository, verifies it against the published SHA256SUMS and serves it (`/api/v1/app/android`, `/api/v1/app/android/apk`). Verified: unit tests (checksum lookup, release selection); a local temporary instance fetched the real published APK from GitHub and served exactly the same bytes (SHA-256 matches the release); the card renders in the panel. **Not verified:** the mismatch/offline paths against a live server, installing the APK downloaded from the panel on a phone.

## 2026-12-20 (0.1.10)
Added the Android app (apps/android, docs/ANDROID.md) and a phone layout for the panel; fixed a stray "null" in the side menu.
Verified on an Android 14 x86_64 emulator against a temporary server on the test VM (real self-signed TLS): certificate fingerprint shown matches `openssl x509 -fingerprint`, trust flow, panel login, menu drawer, notifications for devices waiting for approval, a new device (one device removed from the app's memory to simulate it) and a rejected token; release APK (R8-shrunk, signed) installs and connects. **Not verified:** a physical phone, real OEM battery limits on background checks, "server not answering" on a real Wi-Fi drop, report/backup downloads in the app, Android versions other than 14.

## 2026-12-20 (0.1.9)
Added quarantine, 4 alert events, groups in automatic profiles, monthly report, Grafana dashboard, read-only login, encrypted backups.
Verified on the test VM (temp instance): quarantined client gets 0.0.0.0 and is released on approval; unknown group refused in a profile;
read-only login gets 200 on status pages and 403 on writes, query log, tokens, alerts, routers; encrypted backup round trip with the CLI
(wrong passphrase refused, group restored, no passphrase in the log). Unit tests: encryption (tamper/truncate/wrong key), read-only rules,
report escaping, slow-speed rule, group expansion. **Not verified:** a real new device being quarantined, Grafana import, real incidents for the new alerts.

## Current phase
Phase 4 (Linux Server) in progress. The product is the Linux server with its web UI; there is no Windows edition (owner decision).

## Done (verified by tests, CI or real runs)
| Module | What works | Evidence |
|---|---|---|
| aerolith-core | typed TOML config (unknown keys rejected), tracing, SQLite + 3 migrations, change journal, DNS counters, admin credential | 10 unit tests |
| cache-engine | TTL-aware LRU, TTL cap (never extended), 70/85/95 % cleanup, stats per type, cleanup history | 4 unit tests |
| filter-engine | hosts / domains / `||x^` `@@` parsing, dup/malformed/unsupported counts, precedence, explanations | 6 unit tests |
| dns-engine | UDP+TCP, forwarding (random id, response validation), ordered failover + recovery, SERVFAIL failover, TC→TCP, negative cache, FORMERR | 10 loopback integration tests |
| shared-api | REST v1 + auth (argon2id, sessions, throttling, Origin check incl. HTTP/2 authority, password change revokes sessions), first-run setup with one-time code, `/system` | 8 tests |
| aerolithd | DNS + web UI + API, `--check-config`, `set-admin-password`, refuses non-loopback API (no TLS yet) | real run 2026-12-19 |
| Web UI | Redesigned after the Figma file (navy/cyan, sidebar with icons, bordered cards). Overview, DNS Intelligence, DNS Protection (explain), Blocklist Sources, Cache, Activity Log; 4-step first-run assistant (welcome, code+password, devices, done); login; other screens labelled "Soon" / "Not available yet"; strict CSP | checked in browser 2026-12-19 (v0.1.2) |
| Settings & blocklists (0.1.3) | web-set DNS/web addresses (`settings.toml`, live DNS rebind, self-restart for web), blocklist download/validate/refresh, 6-step wizard | CI step "Settings and blocklists" |
| 0.1.4 modules | persistent sessions (DB, sliding 30 days); resolver benchmark + re-order + auto-select; devices (ARP + DNS clients + router names); gaming/streaming/downloads/adaptive detection from DNS; bandwidth (/proc/net/dev); diagnostics; routing; server manager; update center | unit tests + CI API checks + local browser run 2026-12-19 |
| Linux install | install.sh (OS/arch detection, SHA-256 verify, user, dirs, hardened unit, config validation, health check, rollback), update.sh, uninstall.sh (--purge), package-linux.sh | CI job `linux-install` on Ubuntu + systemd |

CI: fmt + clippy + 35 tests on ubuntu; `linux-install` job installs, queries with dig (UDP/TCP),
logs in, reconfigures, upgrades, rejects a tampered archive and purges.

## Not done / known limitations
- Router integration (MikroTik, OpenWrt, SNMP v2c) is read-only (no per-device traffic yet: that needs accounting or kid-control enabled on the router). It was tested against a simulated RouterOS, not a real one. Not started: other vendors (OpenWrt/ubus, UniFi, SNMP for generic switches), smart-home devices, firewall-style reports.
- Spanish covers the interface labels and the fixed texts the server sends (scan, speed, services); the long network-doctor findings and some error messages are still English. The Overview layout is per browser, not per server.
- Speed numbers come from a light 5 MB/1 MB test against a public speed-test endpoint (about 144 MB a day on the default hourly schedule; can be turned off). Service status is reachability and response time from this server only.
- Hardware sizing adapts the cache profile and the query-log size; worker threads follow the CPUs the runtime sees. Not tested on a real VPS other than the LXC test VM.
- 2026-12-20 batch (pause, presets, device filter, threat set, secure-DNS and generated-name detection, weekly report, server sync): tested end to end on the VM with temporary instances. Not done: per-device traffic bytes (needs gateway mode or router counters), OpenWrt build, publicly trusted certificates, real game-server ping, mobile app. A newly-registered-domains list was not added because no verified source URL exists.
- Automatic profiles (2026-12-20): activity is inferred from DNS lookups of known services (10-minute window, 3+ lookups); it cannot see traffic, and only the built-in service list is recognised. Blocking affects new lookups only.
- Releases: v0.1.5 was published on 2026-12-20; 0.1.6 (this round: automatic profiles, everyday controls, threat protection, sync, customizable overview, Spanish/English, hardware sizing, network scan) is cut from green CI. The `install.sh` asset of v0.1.5 still has the VERSION bug; 0.1.6 ships the fixed one.
- TLS is self-signed or admin-provided (no ACME). Releases verified by checksum only (no signatures).
- DNSSEC is checked per resolver but not validated locally; DoQ and Unbound recursion are not implemented.
- Gateway mode (shaping, per-device bandwidth, game ping/jitter, profiles that change traffic) is designed (docs/GATEWAY_MODE.md) and
  readiness-checked, **not enabled**: needs the owner's authorization. Route failover between several WANs is monitored only.
- Device discovery: IPv4 ARP, IPv6 NDP (via `ip -6 neigh`, folded into the same device by MAC) and DNS clients; no DHCP server of our own; the vendor table is small on purpose.
- Prediction (local pattern learning), optimization levels 1–3, WebSocket live updates, OpenAPI docs, query-log retention controls,
  backup/restore of the database, regex rules: not started. Per-device category limits exist (known-service list only).
- Windows app: dropped by the owner (2026-12-20).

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

- 2026-12-20: owner asked to work directly on the VM (no git/CI for now). Source in /root/src/aerolith, `/root/deploy.sh`
  builds, backs up, restarts and rolls back. VM runs 0.1.5 (auto resolver selection, prefetch, hedged queries, stale, user rules).
  Not committed to git yet; v0.1.4 draft release exists.

## Exact next task
1. Next server work: DoH/DoT upstreams, DHCP lease import for device names, gateway mode design (shaping, profiles).


## 2026-12-20 additions
- DoH (`/dns-query`) and DoT (`dns.dot_listen`) served to private-network devices with the web certificate; DoT enabled on the test VM at 192.168.18.70:853. Tested with real TLS sockets. Not done: DoQ, trusted certificate automation (Let's Encrypt), Apple profiles.
- Connection type check (NAT / CGNAT hints / IPv6), device self-names (mDNS, NetBIOS), per-device category limits.
- Logo and favicon. `docs/CAPABILITIES.md` lists what the server does and what it does not do yet.

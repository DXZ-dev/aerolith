# Changelog
Format: Keep a Changelog. Versioning: SemVer.

## [Unreleased]

## [0.1.15] - 2026-12-21
### Fixed
- Bandwidth → gateway pilot: the chosen device was lost whenever the screen redrew (every 5 s, or right after choosing), so "Start pilot" never had a device. The choice is now remembered, and the address can also be typed when the device is not in the list. Checked in a browser against a stubbed API; not yet with real pilot traffic.

## [0.1.14] - 2026-12-21
### Security
- Dependencies: `hickory-proto` 0.25 → 0.26 (16 advisories, among them memory amplification from the record counts in a DNS header and CPU exhaustion while encoding names), `rusqlite` 0.32 → 0.44 (SQLite advisory), `lru` 0.12 → 0.19 (soundness advisories). `cargo audit` reports no vulnerabilities; CI now runs it on every change.
- DNS: the number of UDP queries answered at once is bounded (default 4096); beyond it datagrams are dropped and counted in `aerolith_overload_dropped_total` instead of growing memory. A failing socket no longer spins a CPU core.
- API tokens can expire: `expires_days` (1–3650) when creating one; expired tokens are refused and the list shows the end date. Without it a token does not expire, as before.
### Changed
- Database: integrity check when opening, 5 s busy timeout, a database written by a newer version is refused untouched, and a service that cannot use its database exits with status 78 which systemd does not restart in a loop.
- Docker: `.dockerignore`, `--locked` build and a health check (asserted in CI). Release builds now include a CycloneDX software bill of materials listed in `SHA256SUMS`.
### Added
- `docs/audits/INITIAL_AUDIT.md`, `docs/INSTALLATION.md` (what was tested on which platform).

## [0.1.13] - 2026-12-20
### Added
- Every screen: cards can be collapsed and expanded (the choice is remembered; "Collapse all" / "Expand all" per screen), findings in the Network doctor open on tap, and wide tables open a details sheet when a row is tapped (side panel on desktop, bottom sheet on phones). On phones wide tables become cards, a row can be swiped left for quick actions (details, pause for one hour, resume), the screen can be pulled down to refresh and swiped left/right between Overview, Devices, Protection and Doctor.
- Charts: area fill, a read-out when you hover or touch (values per series), bar charts show their values on touch, numbers count up when they change, a thin bar shows while data loads, and screens fade in. Reduced-motion settings turn the motion off.
### Fixed
- Line charts drew no lines (the SVG helper appended nested lists as text). They now draw.
- Live refresh no longer replaces a screen while a details sheet, a swipe tray or a form field is in use.

## [0.1.12] - 2026-12-20
### Added
- Phone tab bar: on narrow screens (and in the Android app) the panel shows Overview, Devices, Protection, Doctor and More at the bottom, so the main screens are one tap away; More opens the full menu.

## [0.1.11] - 2026-12-20
### Added
- Settings now has a "Phone app (Android)" card. The server finds the newest `android-v*` release of the configured repository, downloads the APK, checks it against the release's SHA-256 list and serves it at `/api/v1/app/android/apk`, so a phone can install it from the panel. If there is no release, no checksum, or the checksum does not match, nothing is served and the card says why.

## [0.1.10] - 2026-12-20
### Added
- AEROLITH for Android (apps/android, docs/ANDROID.md): opens the full panel on the phone, pins the server certificate you trust, saves downloads, and sends optional notifications (new device, devices waiting for approval, server not answering) from a read-only token.
- The panel now has a phone layout: the menu is a drawer opened by a button.
### Fixed
- The side menu printed the word "null" under "Service running" for administrators (a missing read-only note was rendered as text).

## [0.1.9] - 2026-12-20
### Added
- Quarantine for new devices (opt-in): a device that appears after AEROLITH has learned the network cannot look up names until you approve it; you can also quarantine any device by hand. Works through DNS only.
- Four more alert events: internet much slower than usual, a popular service stops answering, a router or switch stops answering (three failed reads), a new smart-home device appears.
- Automatic profiles can target a device group (`group:NAME`).
- Monthly report: a self-contained page (last 30 days) to keep, print or save as PDF.
- Grafana dashboard for the Prometheus metrics (docs/MONITORING.md).
- Read-only login: a second password that can look at the status pages but cannot change anything or open credentials, tokens, alerts, backups, router details or the query log. Its sessions live in memory (a restart signs them out) and end when its password changes or is removed.
- Encrypted backups: download a copy encrypted with a passphrase (argon2id + ChaCha20-Poly1305) and put it back with `aerolithd restore-backup FILE.enc`; the Settings screen now also lists, makes, restores and deletes the daily backups.

### Not verified
- The automatic quarantine of a genuinely new device on a real network (the mechanism, blocking and approving, was run on the test VM; the "new device appears" trigger is the existing detector).
- The Grafana dashboard in a real Grafana; slow-internet and service-down alerts in real incidents.

## [0.1.8] - 2026-12-20
### Added
- Alert channels: ntfy (phone push with no account) and Home Assistant (every alert as the event `aerolith_alert`, plus an optional notification service). Webhook bodies now also carry `content` for Discord-style hooks. Tokens are never shown again, never logged, never in error messages. Tested end to end against simulated receivers (unit tests and a run on the test VM), not against a real Home Assistant or ntfy server.
- docs/HOME_ASSISTANT.md: automation example for the event, and REST sensors and commands that use API tokens (a read token can only look; an admin token can pause a device group).

### Fixed
- "1 concesiones DHCP" in Spanish.

## [0.1.7] - 2026-12-20
### Fixed
- Spanish interface: about a third of the translations in 0.1.6 were attached to the wrong English text (an off-by-one in how they were generated), so many labels and notes in Local DNS, Blocklist sources, Settings and Devices showed the wrong sentence. They are realigned and re-checked.
- Gateway setup: the permission step is now commands that can be pasted as they are.

### Added
- Routers and switches also via OpenWrt (ubus over HTTPS) and any switch or router with SNMP v2c (read-only GET-NEXT), besides MikroTik. See docs/ROUTERS.md.
- Smart-home devices are recognised from the cloud services they look up (cameras, plugs and bulbs, speakers, TVs, robot vacuums); the scan warns when several share the network with computers.
- Device groups: pause, give a profile to, or resume several devices at once.
- Query log export to CSV or JSON (cells that a spreadsheet could run as a formula are neutralised).
- Routers and switches: read-only connection to MikroTik RouterOS 7 (REST API) showing model, load, interface rates and DHCP leases; host names from the router's DHCP server are offered as device names. Private https addresses only, passwords never shown. Tested against simulated RouterOS answers (unit tests and an end-to-end run), not yet against a real router.
- Unnamed devices show the maker of their network card as their name.


## [0.1.6] - 2026-12-20
### Added
- Customizable Overview: add, hide, drag, reorder and resize cards (saved in the browser); new cards for connected devices, internet speed (light automatic test, schedule you choose), services and sites that are slow or unreachable today, and the network scan.
- Spanish and English interface with a language selector (follows the browser by default).
- Hardware-aware sizing: CPUs, usable memory (container limits honoured), disk and virtual or physical machine are detected at every start and at install time (`aerolithd --print-hardware`); the query log size follows the machine. A network scan every six hours (and on demand) turns what it measures into a short list of improvements.
- Everyday controls: pause the internet for one device or everyone, ready-made device profiles (bedtime, school hours, work focus, guest), and skipping the blocklists for one device.
- One-click threat protection (phishing, scams, malware, abused TLDs); detection of devices using their own secure DNS and of bursts of machine-generated names; Firefox secure-DNS check answered so it keeps using this network's DNS.
- Weekly report by Telegram/webhook (Mondays 09:00, opt-in); two servers can follow one main server (shared rules, lists, names, limits and profiles).
- Automatic profiles: each device shows what it is doing now (gaming, streaming, videos, social, downloading, browsing, idle) from its recent DNS lookups, and rules can block categories while it happens (for example, pause downloads elsewhere while someone games). Starts and ends are journaled. Telegram added to the known services.
- Glass interface: translucent blurred panels over an animated depth background, smoother interactions, Ctrl+K screen search; respects reduced motion.
- Query log (memory or disk, retention and privacy choices), Local DNS (names, wildcards, forwards, safe search), regex rules and categorised blocklists.
- Protection options: blocked-name answer mode and a per-device rate limit.
- Account security: password change, two-factor codes (TOTP), read-only or admin API tokens.
- Device schedules (days and hours) in per-device limits.
- Backups: daily automatic, manual, restore with integrity check.
- Game connection quality (24 games): DNS time, ping, jitter, loss and grade, trend; measured from this server (not from a device's Wi-Fi).
- Alerts (Telegram, webhook): DNS down/recovered, list update failed, new device, unusual device behaviour, backup failed.
- Network doctor: plain-language findings with evidence and advice, 7-day report, per-device unusual-behaviour detection.
- Connection type check (CGNAT hints, NAT mapping, IPv6), device names from mDNS/NetBIOS, DoT and DoH for your devices, logo.
- Prometheus metrics at `/api/v1/metrics` (read-token), Docker files, Proxmox helper script (both untested on real hosts).
### Removed
- The Windows edition (owner decision 2026-12-20).

## [0.1.5] - 2026-12-20
### Added
- Automatic resolver selection on by default: measures Cloudflare, Google, Quad9, OpenDNS and your own
  resolvers every 10 minutes (configurable), keeps the best first with two backups, hysteresis 15 % / 2 ms twice in a row.
- Speed: popular names are refreshed before they expire (prefetch); if the preferred resolver is slower
  than usual the next one is asked in parallel (hedged query); RFC 8767 serve-stale when every resolver fails.
- Your own allow/deny rules, permanent or temporary, from the Blocklist Sources screen.
- Encrypted DNS: DNS over TLS and DNS over HTTPS upstreams (certificates always verified, connections reused), preferred by
  the automatic selection; DNSSEC support is tested for every resolver in the benchmark (AEROLITH relies on validating
  resolvers, it does not validate itself); detects networks that intercept plain DNS and then prefers encrypted DNS.
- Devices: names from a local DHCP lease file when present, manufacturer for known address blocks, device type guessed from name, manufacturer or services (with the basis shown).
- Cache profiles chosen automatically from memory or by the owner (restarts the service); settings export/import; restore the previous version of a list.
- Internet connections monitor (per-interface probes) and a read-only gateway-mode readiness check (docs/GATEWAY_MODE.md); automatic route failover is not enabled (needs authorization).
- DNS Intelligence is fully automatic: every scan (5/10/20 min, your choice) re-ranks the primary and the backups; no manual positions.
- Resolvers from the configuration file (e.g. StevenBlack) can be turned off or removed from the interface (the file is not edited; can be brought back).
- Overview redesigned with live charts: network quality ring, latency and DNS activity charts, real-time traffic, tool shortcuts.
- Bufferbloat test (method and grading adapted from the owner's Velkor): ping while the line is full, grade A+–F, suggested QoS limits. Started by the owner only.
- Encrypted DNS connections are kept warm (no TLS handshake on lookups); scan interval in seconds (30 s–24 h, default 60 s); IPv6 neighbours folded into devices; docs/API.md.
- Gateway mode, prepared: guided plan in Bandwidth with a CAKE smart-queue step (preview, Apply, automatic health check and rollback, Undo, journal). Nothing runs on its own.
- Gateway pilot: one chosen device can use the server as its gateway for a limited time (own nftables table, forwarding on/off, counters, automatic expiry, one-click end).
- Custom rules with wildcards, regular expressions and exceptions (||domain^ syntax, linear-time regex, line-numbered errors, nothing saved on error); `GET/PUT /filter/custom-rules`.
- Blocklist catalog by category: ads, malware, phishing, scams, adult, gambling, social, cryptomining, telemetry, bypass protection (all URLs checked reachable when added).
- DNS over HTTPS (`/dns-query` on the web address) and DNS over TLS (`dns.dot_listen`) served to private-network devices, using the web certificate; Settings card with per-device instructions and certificate download.
- Logo (docs/assets/logo.svg), favicon and brand mark in the UI.
- Connection type check (Diagnostics): NAT mapping via STUN, CGNAT / double NAT hints from the path, IPv6 status, with advice. Read-only, every 6 h or on demand (`GET/POST /netcheck`).
- Device names: devices are also asked for their own name (mDNS, NetBIOS); order: you > DHCP > device itself > router.
- Per-device limits: block categories of known services (games, streaming, video, social, downloads) for one device, for a time or until removed; applied in the DNS path before the cache.
- Network health score 0–100 from probes every 30 s (latency, jitter, failed probes, DNS speed, availability), each factor's
  contribution shown, "insufficient data" until 10 measurements; interface MTU, errors and drops in Diagnostics.

## [0.1.4] - 2026-12-19
### Added
- Persistent administrator sessions: stored hashed (SHA-256) in the database, they survive restarts
  and updates and renew with use; default `session_hours` is now 720 (30 days, sliding).
- DNS Intelligence: resolver benchmark (real lookups of popular names; median, jitter, success),
  add/remove/re-order upstream resolvers from the web interface, optional automatic selection of
  the fastest resolver every 6 hours with 20 % hysteresis. All changes are journaled.
- Devices & profiles: ARP neighbours plus every DNS client, names from the router (reverse DNS) or
  set by the administrator, per-device query and block counters.
- Gaming, Streaming, Downloads and Adaptive network: per-device service detection from DNS lookups
  (about 100 known services). Only counters are kept in memory; no browsing history is stored.
- Bandwidth: real traffic of the server's interfaces, sampled every 5 s.
### Fixed
- `install.sh` without a terminal (e.g. over non-interactive SSH) now asks for `--yes` instead of failing on `/dev/tty`.
- Diagnostics: router, internet (IPv4/IPv6), each resolver, resolution through AEROLITH and HTTPS,
  with a plain-language summary of where a problem is.
- Smart routing (routing table, gateway), Server manager (CPU, memory, disk, uptime) and
  Update center (latest GitHub release, release notes, update command).
### Not available yet (labelled in the interface)
- Traffic shaping, priority profiles, game ping/jitter and gateway failover: they need AEROLITH in
  the traffic path (gateway mode).

## [0.1.3] - 2026-12-19
### Added
- Settings from the web interface, stored in `data_dir/settings.toml` on top of the configuration
  file (delete it to go back to the file's values); every change is validated and journaled.
  - DNS listen addresses: chosen from the server's network interfaces, applied without a restart
    (the previous addresses are restored if the new ones cannot be bound).
  - Web interface address: the service restarts itself (exit status 75, `RestartForceExitStatus`);
    the self-signed certificate is re-issued when the new address is not covered. If the saved
    address cannot be bound at startup, the configuration file's address is used.
- Blocklist manager: add popular lists or any https:// list, turn lists on/off, remove, update now;
  downloads are size-limited, validated (no web pages, real rules) and the previous copy is kept
  (`<id>.prev.txt`); enabled lists update daily; list hosts are resolved through AEROLITH's own
  upstreams, so downloads work without a system resolver.
- Setup assistant: new Network and Blocklists steps; new Settings screen.
- `aerolithd --print-effective`; the installer uses it to show the addresses really in use.
- Filtering is on by default when the configuration does not say otherwise; the Blocklist Sources
  screen warns when it is turned off.
- New installations serve the web interface on the machine's private LAN address over HTTPS by
  default (`--web-listen 127.0.0.1:8053` keeps it local-only).
### Fixed
- Lists in ||domain^ syntax: part-of-name patterns (`||ads-`, `.example^`, `://host^`) and IP rules are
  counted as unsupported instead of malformed or misread; `||domain$important` without `^` is accepted.

## [0.1.2] - 2026-12-19
### Added
- First-run setup assistant in the web interface: welcome, administrator password (authorised by a
  one-time setup code that the installer prints and the service stores in `data_dir/setup-code`),
  how to point devices at the server, done. The command-line `set-admin-password` still works.
- `GET /api/v1/system`: installation facts for the dashboard (listen addresses, TLS, filter state).
- Redesigned web interface following the AEROLITH Figma design (dashboard, DNS Intelligence,
  protection, blocklists, cache, activity log), still showing only measured data.
### Fixed
- Logging in over HTTPS failed with "cross-origin request rejected": browsers use HTTP/2, which
  sends no `Host` header, so the origin check now also reads the request authority.

## [0.1.1] - 2026-12-19
### Added
- HTTPS for the web interface: `api.tls = "self_signed"` (certificate generated once) or `"custom"`.
  Plain `http://` requests on the same port are redirected to `https://`.
- The web interface can listen on a LAN address (requires TLS and login); only private-network
  clients are accepted unless `api.allow_public_clients = true`.
- `install.sh --web-listen ADDR`.
### Fixed
- Scoped IPv6 hosts lines (`fe80::1%lo0`) are counted as unsupported, not malformed.

## [0.1.0] - 2026-12-19
### Added
- Repository foundation, documentation and CI workflow.
- Core: typed configuration, SQLite storage with migrations, change journal, logging.
- Cache engine with TTL-aware LRU and threshold cleanup.
- Filter engine for hosts/domain/||domain^ lists with explainable decisions.
- DNS engine: UDP/TCP server, forwarding, failover, negative caching, TC→TCP fallback.
- Management REST API v1 and the `aerolithd` daemon.
- Linux installer (`install.sh`, `update.sh`, `uninstall.sh`), hardened systemd unit, packaging script.
- Embedded web administration interface (Overview, DNS Intelligence, DNS Protection, Blocklists, Cache, Activity Log).
- Administrator authentication (argon2id, sessions, login throttling, Origin check).
- CI installation test on Ubuntu with systemd; release workflow producing draft releases with checksums.

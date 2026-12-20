# AEROLITH — Master Specification (authoritative, condensed)

Received 2026-12-19 from the project owner (two overlapping versions; merged here without dropping
requirements). Name "AEROLITH" is provisional pending trademark/domain/repo checks.
Figma reference (visual guidance only, never blocking):
https://www.figma.com/design/kPaNXwmYn1YE3iRjZ27dkG/Sin-t%C3%ADtulo?node-id=0-1
(design is being produced externally; the owner allows Claude to modify it when needed for the
implementation. Requires the Figma MCP connector to be authorised via `/mcp`.)

## 0. Ground rules
- Real, installable, maintainable product — not a mockup. Every feature shown as functional must be
  real; unimplemented features are labelled "unavailable / under development".
- Never fabricate measurements, statistics or test results. Insufficient data is shown as such.
- Never claim DNS optimization lowers ping of an established game connection. Distinguish DNS latency,
  network latency, congestion, routing and Wi‑Fi problems.
- Optimizations are logged, justified, validated, reversible (previous state recorded, rollback).
- No mandatory cloud, subscription or external AI. Local-first, privacy by design, no hidden telemetry.
- Do not touch `D:\Claude2.0\animated-shorts-studio`. Do not invent a GitHub owner/repo: make it configurable.
- Never claim a push/release succeeded unless it did. Never publish untested artifacts.
- Work incrementally; persist progress in DEVELOPMENT_STATUS.md; CLAUDE.md holds working rules.

## 1. Editions
- **Desktop (Windows 10/11 x64):** GUI + Windows Service (closing the GUI never stops the service), tray,
  autostart, local DNS engine, filtering, DNS intelligence, cache, gaming/streaming/download detection,
  diagnostics, optimization, Server Manager, Update Center. Works standalone without a server.
- **Server (Ubuntu 22.04+ LTS, Debian 12+; physical, VM, Proxmox; Docker later):** DNS service,
  filtering, cache, device discovery/inventory, activity classification, adaptive profiles, bandwidth
  management, diagnostics, smart routing, statistics, authenticated remote API. Works without Desktop.
- Shared: Rust core, API definitions, config format, DNS/filter/cache logic, classification, policies.
  OS-specific code lives in dedicated modules; do not force identical networking implementations.

## 2. Stack
Rust stable, Tokio, Axum, Serde, SQLite (with migrations), Tracing, strongly typed interfaces.
Windows: C# / .NET LTS, WinUI 3 preferred, Windows Service, WFP/ETW/native APIs where appropriate,
secure local IPC (named pipes). Linux: systemd, nftables, iproute2, tc, CAKE, FQ‑CoDel, HTB.
REST + WebSocket API, documented, authenticated, TLS for remote, not public by default.
SQLite stores: config, devices, profiles, DNS/cache stats, blocklist metadata, optimization history,
diagnostics, security events, service state, update history. No unnecessary browsing data.

## 3. DNS Intelligence
Providers: Cloudflare, Google, Quad9, OpenDNS, Control D, CleanBrowsing, ad-filtering public DNS, ISP, custom; show
their differing privacy/security properties. Protocols: UDP, TCP, DoH, DoT, DoQ where supported.
Benchmark from the user's network (not geography; consider anycast): min/avg/median/max, jitter,
timeout rate, availability, reliability across repeats, protocol support, DNSSEC; multiple
representative domains, never a single sample. Weighted, configurable selection (latency, stability,
availability, privacy, security, protocol, preference). Primary + secondary, automatic failover,
recovery detection, periodic re-evaluation, manual override, hysteresis + minimum stability period.
CDN awareness: avoid resolver changes that worsen endpoint selection. Gaming DNS diagnostics separate
from gaming network diagnostics.

## 4. Recursion (optional Unbound)
Modes: recursive, forwarding, encrypted, custom. DNSSEC validation, QNAME minimisation, cache, local
overrides, rewrites, custom upstreams, privacy options, query-logging controls. Modular: product works
with Unbound disabled/absent. Document install requirements.

## 5. Filtering / adblock
Formats: hosts, domain lists, ||domain^ (adblock-style) syntax where compatible, regex where supported.
Candidate sources (verify before integrating): StevenBlack hosts, HaGeZi, OISD, a DNS-oriented ads filter,
EasyList (where DNS-compatible), URLhaus. List manager: add/remove/enable/disable/update/schedule, status,
last update, rule count, blocked count, duplicates, malformed lines, conflicts, false-positive hints,
failed updates, import/export, restore previous versions. Validate before activation; keep last
known-good; never execute list content; only supported formats. Categories: ads, trackers, malware,
phishing, fraud, telemetry, adult, social, cryptomining, custom. Allowlist, denylist, custom rules,
per-device and per-group policies, temporary exceptions. Every block is explainable (rule + source).
Do not promise blocking of all ads in encrypted/first-party delivery.

## 6. Cache
TTL-aware, LRU (or better) eviction, hit/miss/eviction/expired stats, per-record-type stats, configurable
max memory, memory monitoring, controlled prefetch, persistence only where safe. Default thresholds
(configurable): 0–70 % normal; 70–85 % purge expired; 85–95 % evict least useful; 95–100 % intensive
cleanup. Never extend TTL beyond permitted values; no stale serving without explicit documented policy.
Profiles: Balanced, Maximum Performance, Low Memory, Server, Gaming. Cleanup operations are recorded.

## 7. Devices (server)
Sources: DHCP leases, ARP, IPv6 ND, router integrations, interfaces, passive observation, user mappings.
Handle randomized MACs and changing IPs; never depend on MAC alone; IPv4+IPv6. Per device: name, IP,
MAC, vendor, category, status, up/down traffic, detected activities, active profile, health, history.
Manual naming and profile assignment.

## 8. Adaptive Network Intelligence (core differentiator)
Classify activities per flow/application, multiple concurrent activities per device (e.g. game +
Discord + OBS + browser + download). Policy = device identity + app identity + activity + network
conditions + user prefs + available bandwidth. Each classification carries confidence; uncertain →
safe default, no invented identity, no aggressive prioritisation, manual correction allowed.
Profiles: Gaming Ultra, Streaming, Video Conference, Browsing, Download, Mobile, Smart Home, Balanced,
Custom (all configurable). Lifecycle: detect → identify device → confidence → evaluate conditions →
compute policy → apply (when supported) → monitor → adjust → remove when activity ends. Hysteresis and
minimum policy durations.

## 9. Bandwidth management
Real control (Linux tc/CAKE/FQ‑CoDel/HTB/nftables chosen for topology). Modes: Maximum Performance,
Smart Balance, Maximum Throughput. Per-device/app/activity priority, up/down management, minimums where
feasible, maximum limits, dynamic allocation, fairness, congestion monitoring, safe fallback. Never
reserve unused bandwidth; never promise more than the ISP link. Network-wide control requires the server
in the traffic path (gateway, transparent bridge, router integration); DNS-only cannot shape traffic.
Never silently change gateway settings; provide a guided deployment.

## 10. Gaming / Streaming / Download intelligence
Gaming targets: Fortnite, Minecraft, Hytale, Steam, Epic, Riot, Xbox, Discord, user-defined (configurable
DB). Linux: traffic observation. Not ports/domains alone. Per-game
monitoring, DNS diagnostics, destination analysis, latency, jitter, loss, route, congestion, stability,
reports. Never claim to pick a better game server unless the game permits it.
Streaming targets: YouTube, Netflix, Twitch, Discord streaming, OBS, configurable. Detection,
up/down monitoring, stability, buffering diagnostics where observable; respect encryption; show confidence.
Downloads: detection, per-device/app limits where supported, background management, congestion-aware
scheduling; no restriction when idle.

## 11. Diagnostics, routing, optimisation, prediction, recovery, health score
Diagnostics: DNS latency/availability, gateway, internet, loss, jitter, MTU, Wi‑Fi signal, Ethernet,
up/down saturation, congestion, routes, interface errors → attribute to local/router/Wi‑Fi/Ethernet/
ISP/DNS/remote/congestion in plain language; don't recommend DNS changes for Wi‑Fi problems.
Smart routing (after core is stable): route diagnostics, multi-gateway/multi-WAN, failover, policy
routing, optional WireGuard, per-device/app routing; validated, reversible changes only.
Optimisation levels: L1 recommendations; L2 authorised reversible automation; L3 explicit confirmation
for system networking/firewall/routing. No registry tweaks, never disable security.
Prediction: local deterministic/statistical models of recurring patterns; explain; no certainty claims.
Recovery: DNS failover (detect, test alternate, switch, log, monitor, restore preferred when stable);
network loss handling; auto-revert optimisations causing instability.
Health score 0–100 from real metrics (latency, jitter, loss, DNS, availability, stability, congestion),
showing each contribution; "insufficient data" when lacking measurements.

## 12. UI (dark, modern, real data only)
Screens: Overview, DNS Intelligence, DNS Protection, Blocklist Sources, Cache Intelligence, Device
Manager, Adaptive Network Intelligence, Bandwidth Allocation, Gaming, Streaming, Download Intelligence,
Network Diagnostics, Smart Routing, Activity Log, Server Manager, Settings, Update Center.
No dead buttons. Server Manager: add/remove/connect/disconnect/auth, health, remote config, devices,
DNS, blocklists, cache, diagnostics, profiles, bandwidth, update status.

## 13. Installers and distribution
Windows: MSI/EXE (WiX suggested), x64, dependency checks, service install/config, firewall rules if
needed, tray, startup option, upgrade, repair, clean uninstall, config preservation option; test it.
Linux: install.sh / update.sh / uninstall.sh, systemd units, config templates, dependency checks,
backup/restore, diagnostics scripts. Installer: detect OS/distro/arch, deps, fetch release, verify
integrity, service account, dirs, permissions, binaries, units, validate config, start, health check,
print instructions. Not root at runtime unless required; never silently modify DNS/gateway.
GitHub: public-ready repo, Actions CI (Rust, Linux server, Windows app, installers, unit+integration),
releases with Windows installer, Linux x86_64 (+ARM64), checksums, notes; owner/repo configurable.

## 14. Update Center (mandatory)
Check, current/available version, notes, download, install, auto-check toggle, history; GitHub Releases
API, centralised owner/repo config, no hardcoded URLs. Windows: metadata → pick artifact → download →
checksum → signature when available → ask user → coordinate services → install → keep config → verify
→ report. Linux: check → artifact → checksum/signature → backup config → compatibility → stop →
install → validate → restart → health → rollback. Never `git pull` in production.

## 15. Security
Least privilege, secure local IPC, authenticated remote admin, TLS, input validation, safe parsing,
update verification, service isolation, audit logs, no plaintext passwords, no arbitrary command
execution via API, admin not public by default, safe blocklist handling, secure temp files, safe
install scripts, configurable query logging + retention, no external disclosure without authorisation.

## 16. Testing
Unit, integration, DNS, cache, filter, API, security, installer, update, recovery, Windows/Linux service,
performance. Scenarios: upstream down / secondary up, cache full, expiry, invalid blocklist, duplicate
rules, network down/restored, gateway down, server/app restart, failed update, rollback, many devices,
many activities per device, congestion, IPv4, IPv6. Report only tests actually executed.

## 17. Phases
0 Foundation · 1 Shared core · 2 DNS engine · 3 Cache & filtering · 4 Linux server · 5 Windows desktop ·
6 Adaptive network · 7 Gaming/streaming/download · 8 Advanced networking · 9 Production readiness.

## 18. Definition of done
Implementation + configuration + API + UI + passing tests + error handling + docs + verified behaviour,
without breaking existing functionality. Production requires all of: Windows install/service/installer,
Linux install/service, DNS, benchmarking, failover, filtering, cache, devices, classification, adaptive
profiles, bandwidth (when in path), gaming/streaming/download, diagnostics, secure remote admin, GitHub
updates, recovery, tests and docs.


> **Owner decision 2026-12-20:** the Windows edition (desktop app, service, MSI, Windows updates) is dropped. Every Windows-specific requirement above is void; the product is the Linux server and its web interface.

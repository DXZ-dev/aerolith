# AEROLITH — initial engineering audit

Date: 2026-12-21 · Version audited: 0.1.13 (commit 72ede52) · Method: reading the source, running the full test suite,
`cargo audit` against the RustSec database, and reading the CI and installer files. Nothing below is estimated from
the documentation: every status was checked in the code or by running it. Where a check was not possible it says so.

Size: 5 library crates + the server binary, about 20,000 lines of Rust, 167 automated tests (27 core, 84 server,
5, 11, 16 DNS pipeline, 10, 14 API), CI jobs: `rust`, `linux-install`, `docker`, `audit` (new).

Severity: CRITICAL · HIGH · MEDIUM · LOW · INFO. Status: FIXED (this milestone, with a test) · OPEN · DOCUMENTED (limit stated, no change).

## 1. Findings

| ID | Sev. | Component · location | Problem | Impact | Status |
|---|---|---|---|---|---|
| F-01 | HIGH | DNS engine · `crates/dns-engine/src/server.rs` `serve_udp` | One task was spawned per UDP datagram with no global limit; the per-device rate limit runs inside the task, after it exists. | A flood from many (spoofed) sources grows tasks and memory without bound; the DNS core can be starved. | **FIXED** — in-flight limit (default 4096, adjustable), excess datagrams dropped and counted (`aerolith_overload_dropped_total`). Test `udp_flood_is_bounded_and_the_server_recovers`. |
| F-02 | MEDIUM | DNS engine · `serve_udp` | A persistent `recv_from` error (for example out of file descriptors) looped without pause. | One CPU core pinned, log noise. | **FIXED** — short back-off after repeated errors. |
| F-03 | HIGH | Dependencies · `Cargo.lock` | `cargo audit` reported 17 vulnerabilities: 16 in `hickory-proto 0.25.2` (among them memory amplification from header record counts and CPU exhaustion in name-compression encoding, both reachable from a DNS server) and 1 in `libsqlite3-sys 0.30`; `lru 0.12` had two soundness advisories. The many DNSSEC-validation advisories in `hickory-proto` are not reachable: AEROLITH builds it without the DNSSEC feature. | Remote denial of service through crafted packets; SQLite issue through stored data. | **FIXED** — `hickory-proto 0.26.4`, `rusqlite 0.44`, `lru 0.19`. Whole suite re-run green. `cargo audit` now reports 0 vulnerabilities. Remaining notice: `rustls-pemfile` is unmaintained (via `axum-server`), tracked as F-14. |
| F-04 | MEDIUM | Data integrity · `crates/aerolith-core/src/storage.rs` | No integrity check when opening the database; no busy timeout; a database written by a newer version was opened and used silently; a service that cannot open its database restarted in a loop. | Silent damage, "database is locked" errors under load, restart loops that hide the real problem. | **FIXED** — `PRAGMA quick_check` at open (refuses with instructions, changes nothing), 5 s busy timeout, `synchronous=NORMAL` with WAL, refusal of a newer schema without touching it, exit status 78 with `RestartPreventExitStatus=78` in the unit. Three tests (newer schema, damaged file, version untouched). |
| F-05 | MEDIUM | Security · API tokens (`storage.rs`, `shared-api/src/account.rs`, `auth.rs`) | API tokens never expired. | A leaked token works forever. | **PARTLY FIXED** — optional `expires_days` (1–3650) stored in migration 8, enforced on every request, shown in the token list. Default is still "no expiry" for backwards compatibility. **OPEN:** the web form does not offer the choice yet; rotation is "create new, delete old". Tests: range check, use, expiry refused. |
| F-06 | MEDIUM | Supply chain · `.github/workflows` | No dependency audit in CI; no SBOM; releases carry SHA-256 sums but no signature or build attestation. | Vulnerable dependencies can return unnoticed; consumers cannot verify provenance beyond a checksum from the same place. | **PARTLY FIXED** — `audit` job added to CI. **OPEN:** SBOM in releases, signed checksums or build attestation. |
| F-07 | HIGH | DNS engine · DNSSEC | There is no local DNSSEC validation. The engine forwards the DO bit and the benchmark probes whether an upstream validates (`bench.rs`), nothing more. | Answers are only as trustworthy as the chosen upstream and the encrypted transport. | **DOCUMENTED / OPEN** — see section 3. Not claimed anywhere as available. |
| F-08 | INFO | Docker · `installers/docker` | No `.dockerignore` (the whole `target/` and `.git` went into every build), no `HEALTHCHECK`, a header comment saying the image had never been built although CI builds and runs it. | Slow builds, no orchestrator health signal, wrong status text. | **FIXED** — `.dockerignore`, bash-only health check (also asserted in CI), `--locked` build, comment corrected. Health check verified only by the CI run that follows this commit. |
| F-09 | MEDIUM | Web UI · `app.js` `lineChart`/`svgEl` | Line charts drew no lines: nested lists were appended as text. | Latency charts empty. | **FIXED in 0.1.13**. |
| F-10 | LOW | Releases | Drafts v0.1.0–v0.1.4 are still unpublished; v0.1.12 had been left as a draft after installation. | Confusing release list. | 0.1.12 published; old drafts left for the owner to delete (nothing is deleted without authorisation). |
| F-11 | MEDIUM | Tests | No fuzzing or property-based tests; the only malformed-input test sends 4,000 mutated packets once. No long-running (soak) test; no automated restore-from-backup test in CI (the restore command validates a copy with `integrity_check`). | Parser regressions and slow leaks can go unnoticed. | **OPEN**. |
| F-12 | MEDIUM | Observability | Prometheus metrics exist (queries, blocked, cache, resolver health and latency, rate limit, uptime). There is one `/health` endpoint, no separate liveness/readiness, no API latency or database metrics. | Orchestrators cannot tell "alive" from "ready"; no API/DB visibility. | **OPEN**. |
| F-13 | MEDIUM | Security · authorisation | Roles are: administrator, read-only viewer, API token `read` or `admin`. There are no granular permissions. | Cannot give a user "pause devices only". | **OPEN** (documented). |
| F-14 | LOW | Dependencies | `rustls-pemfile 2.2.0` is unmaintained (pulled by `axum-server`). | None known; no patched release exists. | **OPEN**, monitored by the CI audit job. |
| F-16 | LOW | Hardening · systemd unit | The unit has no `SystemCallFilter`. | Wider kernel surface than needed if the process is compromised. | **OPEN** (add `@system-service` filter and test on the VM). |
| F-15 | MEDIUM | Security · SSRF review | The server downloads blocklists and release information from configured URLs. Whether every fetch refuses private/loopback targets was not audited in this milestone. | Possible internal-network probing by an administrator-chosen URL. | **OPEN — not yet audited**. |

Reviewed and found sound (no change needed): production code contains about 20 `unwrap`/`expect` calls, all on constant
addresses or startup-only values; no SQL is built with `format!` (all queries are parameterised); external commands
(`tc`, `nft`, `ip`) are invoked with fixed arguments, not strings built from user input; the systemd unit already
runs as a dedicated user with only `CAP_NET_BIND_SERVICE`, `NoNewPrivileges`, `ProtectSystem=strict`, `MemoryDenyWriteExecute`, a restricted address-family list and
no syscall filter (see F-16); sessions are stored hashed, expire, are revoked on password change; login is throttled;
state-changing requests check the Origin; TCP DNS is bounded (512 connections, idle timeout); EDNS payload is clamped
to 1232; responses over the client's limit are truncated.

## 2. Feature inventory

IMPLEMENTED = works and has automated or recorded real-run evidence. PARTIAL = works with stated gaps. EXPERIMENTAL = exists, little evidence.

| Area | Class | Evidence / gap |
|---|---|---|
| DNS over UDP/TCP, forwarding, failover, TC→TCP, negative cache, FORMERR/SERVFAIL | IMPLEMENTED | 16 loopback pipeline tests |
| Cache: TTL-aware LRU, prefetch, stale answers (RFC 8767), cleanup levels | IMPLEMENTED | cache and pipeline tests |
| Filtering: lists, allow/deny, wildcard, regex, categories, per-device policy and schedules | IMPLEMENTED | filter and server tests; schedules not run against real devices |
| Per-device rate limit, overload protection | IMPLEMENTED | pipeline tests (new for overload) |
| Encrypted upstreams DoT/DoH with certificate verification | IMPLEMENTED | used against real resolvers on the test VM; no automated test against a local TLS server |
| DNSSEC local validation | **Not implemented** | F-07 |
| DoT/DoH for devices | PARTIAL | works with a self-signed certificate; no trusted certificate for phones without a domain |
| Web panel, auth (argon2id, sessions, TOTP, read-only login, API tokens) | IMPLEMENTED | 14 API tests, real runs |
| Device discovery (ARP/neighbour, DHCP names, mDNS/NetBIOS, vendor names), quarantine | IMPLEMENTED | simulated devices only in tests; real new-device arrival not observed |
| Per-device traffic bytes | **Not implemented** | needs router accounting on real hardware |
| Router integrations MikroTik, OpenWrt, SNMP (read-only) | EXPERIMENTAL | unit tests with fake endpoints; never run against real routers |
| Gateway mode: CAKE and one-device pilot | EXPERIMENTAL | tested on a dummy interface on the test VM; no real client traffic |
| Game connection quality (24 targets, measured from the server) | IMPLEMENTED (as measurement) | measures the server's path, not a player's; the desktop agent does not exist |
| Alerts: Telegram, webhook, ntfy, Home Assistant | PARTIAL | fake receivers only |
| Server-to-server rule sync | EXPERIMENTAL | not run between two real servers |
| Backups, encrypted backups, restore | IMPLEMENTED | round trip tested; scheduled restore test absent (F-11) |
| Linux installer (Debian/Ubuntu), update, uninstall, rollback | IMPLEMENTED | CI job on an Ubuntu runner, test VM Ubuntu 24.04 |
| Docker image | PARTIAL | built, started and queried in CI on an Ubuntu runner; not yet run on other hosts |
| Android app | PARTIAL | emulator only |
| Clustering/high availability, desktop agent, bandwidth backends, SBOM/signing | **Not implemented** | |

## 3. Failure strategy of the DNS core

1. *What can fail:* all upstreams, the cache, the filter lists, the database, an optional subsystem (scanner, router poller, alerts).
2. *Detection:* per-upstream failure counters and health; panics in optional tasks are isolated by `tokio::spawn`; startup refuses a bad configuration (`--check-config`) or a bad database (exit 78).
3. *When it fails:* upstream failure → failover, then a stale answer, then SERVFAIL; overload → datagrams dropped and counted; optional subsystem failure does not stop DNS.
4. *Recovery:* upstreams are retried automatically after `recovery_secs`; systemd restarts on crashes but not on exit 78.
5. *Needs an administrator:* damaged or newer database, invalid configuration, port 53 already in use.
6. *Integrity:* SQLite WAL, integrity check at open, migrations versioned and refused when newer.

## 4. Next milestones (in this order, stability first)

1. Prove the new Docker health check and CI audit job on GitHub; publish 0.1.14 with this milestone.
2. DNS correctness tests: EDNS edge cases, oversized and compressed-pointer-loop packets, TCP framing abuse; a `cargo-fuzz` target for the message parser.
3. SSRF review of all outgoing fetches (F-15); token expiry in the web form (F-05).
4. DNSSEC: decide between a validating upstream resolver kept isolated (existing `docs/UNBOUND.md` path) and in-process validation; document the result either way.
5. Liveness/readiness endpoints and API/database metrics (F-12).
6. SBOM and release signing (F-06).

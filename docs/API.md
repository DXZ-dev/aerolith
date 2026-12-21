# AEROLITH HTTP API (v1)

Base: `https://<server>:8053/api/v1`. Everything except `/health`, `/auth/status`, `/auth/setup` and
`/auth/login` needs a logged-in session (cookie set by login). Browser requests must send an `Origin`
that matches the host (cross-origin writes are rejected). Responses are JSON. Values that cannot be
measured are `null`, never invented. Every change made through the API is recorded in the journal.

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness, version, uptime (no login) |
| GET | `/auth/status` | Whether a password exists / you are logged in (no login) |
| POST | `/auth/setup` | First run: one-time setup code + new password |
| POST | `/auth/login`, `/auth/logout` | Start / end a session |
| GET | `/system` | Server summary: listeners, filter, cache profile, TLS |
| GET | `/dns/stats` | Query counters (blocked, cached, forwarded, failed) |
| GET | `/dns/upstreams` | Resolver health and measured latency |
| GET | `/dns/resolvers` | Resolvers in use, catalog, last scan, automatic-scan settings |
| POST | `/dns/benchmark` | Scan now (applies the result when automatic selection is on) |
| PUT | `/settings/auto-select` | `{enabled, secs?, encrypted?}` — automatic scan, interval (30 s–24 h), encrypted DNS |
| PUT | `/settings/upstreams` | Set the resolver list by hand |
| GET/PUT | `/settings`, `/settings/dns`, `/settings/web` | Settings, DNS listen address, web address |
| GET | `/filter/summary` | Loaded lists and rule counts |
| GET | `/filter/explain?domain=` | Why a domain is blocked or allowed |
| GET/POST | `/lists`, `/lists/refresh` | Managed lists; download all now |
| PUT/DELETE | `/lists/{id}` | Turn a list on/off; remove it |
| POST | `/lists/{id}/restore` | Go back to the previous version of a list |
| POST | `/local-lists` | `{name, action: on\|off\|removed}` for lists from the config file |
| GET/POST | `/rules`, `/rules/remove` | Your allow/deny rules (optionally temporary) |
| GET | `/cache/stats`, POST `/cache/clear` | Cache statistics, clear |
| GET/PUT | `/cache/profile` | Cache profile (automatic by memory, or chosen) |
| GET | `/devices` | Devices (IPv4 + IPv6 folded by MAC), counters, services seen |
| PUT | `/devices/name` | Give a device a name |
| GET | `/traffic` | Per-interface throughput (last 10 min) |
| GET | `/health-score` | Network quality score, factors, history, DNS timeline |
| GET/POST | `/bufferbloat` | Last result / start the bufferbloat test (~30 s of full load) |
| POST | `/diagnostics` | Layer-by-layer connectivity test |
| GET | `/routing`, `/wans`, `/gateway` | Routes, per-connection probes, gateway-mode readiness (read-only) |
| GET | `/server`, `/updates` | Host status; release check |
| GET | `/app/android`, `/app/android/apk` | Newest published Android app (version, size, SHA-256); the checksum-verified APK itself |
| GET | `/journal` | Change journal |
| GET/POST | `/export`, `/import` | Settings backup (JSON) |
| GET | `/gateway/plan?iface=&mbps=` | Gateway-mode plan: steps, exact commands, blockers (read-only) |
| POST | `/gateway/apply`, `/gateway/undo` | `{iface, mbps}` / `{iface}` — install or remove the smart queue (needs CAP_NET_ADMIN) |
| POST/DELETE | `/gateway/pilot` | Start (`{device_ip, wan, minutes}`) / end the single-device gateway pilot |
| PUT | `/devices/policy` | `{key (MAC or IP), blocked: [gaming\|streaming\|video\|social\|downloads], minutes?}` — per-device category limits; empty list removes them |
| GET/POST | `/netcheck` | last / run the connection type check (NAT, CGNAT hints, IPv6) |
| GET/POST | `/dns-query` | DNS over HTTPS (RFC 8484), private clients only, no login |
| GET | `/encrypted-server` | DoH/DoT status, certificate mode, server addresses |
| GET | `/encrypted-server/certificate` | download the web certificate (aerolith.crt) |
| GET/PUT | `/filter/custom-rules` | `{text}` — your rules, one per line (domains, wildcards, /regex/, @@ exceptions); invalid lines reject the save |
| GET/PUT/DELETE | `/querylog` | Search recent lookups / set recording mode and retention / clear |
| GET/PUT | `/local-dns` | `{rewrites, forwards, safe_search}` |
| GET/PUT | `/settings/protection` | `{block_mode: null_ip\|nxdomain, rate_limit_qps}` |
| GET/POST/DELETE | `/backups`, `/backups/{name}`, `/backups/{name}/restore` | list / make / delete / restore (restarts the service) |
| GET | `/games` | Catalog with last results and history; POST `/games/test` `{ids?}` runs the test |
| POST | `/auth/password` | Change password (revokes other sessions) |
| GET/POST | `/auth/2fa`, `/auth/2fa/begin`, `/enable`, `/disable` | Two-factor codes |
| GET/POST/DELETE | `/tokens`, `/tokens/{id}` | API tokens (`aer_…`, scope read or admin); not manageable with a token |
| POST | `/qr` | `{text}` → `{svg}` |
| GET | `/family` | Device profile presets, current pauses and devices without blocklists |
| POST | `/pause`, `/resume` | Pause or resume the internet for one device (`key`) or everyone |
| PUT | `/devices/filter` | Skip the blocklists for one device; POST `/devices/preset` applies a ready-made profile |
| GET/POST | `/threat-protection` | Status and one-click enable of the threat lists |
| GET/PUT | `/sync`, GET `/sync/export`, POST `/sync/now` | Follow another AEROLITH server (read-only token) |
| GET | `/internet` | Light speed test results and the status of popular services; POST `/internet/test` (`speed` or `services`), PUT `/internet/settings` (`speed_every_min`) |
| GET/PUT | `/routers` | Routers and switches read by AEROLITH (`kind` mikrotik, openwrt or snmp); PUT adds or updates one (`name`, `kind`, `url` private address, `user`, `password`), DELETE `/routers/{id}`, POST `/routers/{id}/poll`. See docs/ROUTERS.md |
| GET/PUT | `/groups` | Device groups; DELETE `/groups/{name}`, POST `/groups/{name}/preset` (`preset`), `/groups/{name}/pause` (`minutes`), `/groups/{name}/resume` |
| GET | `/querylog/export` | `format=csv` (default) or `json`, optional `client`, `q`, `outcome`, `limit` (up to 20000) |
| GET | `/scan`, `/hardware` | Last network scan with suggestions; machine detection and sizing; POST `/scan/run` |
| GET/PUT | `/auto-profiles` | Automatic profiles: rules, the ones active now, templates (PUT replaces the list). `/devices` also carries each device's `activity` |
| GET/PUT | `/alerts` | Alert channels (Telegram, webhook, `ntfy_url`, Home Assistant `ha_url`/`ha_token`/`ha_service`) and events (secrets never returned); POST `/alerts/test`. See docs/HOME_ASSISTANT.md |
| GET/PUT/POST | `/quarantine`, `/quarantine/enabled` (`{enabled}`), `/quarantine/{key}/add`, `/quarantine/{key}/approve`, `/quarantine/approve-all` | Quarantine for new devices |
| GET | `/report/export?days=30` | Self-contained HTML report (download) |
| GET/POST/DELETE | `/auth/viewer` | Read-only login: whether it exists / set its password (`{password}`) / remove it; `/auth/status` carries `role` |
| POST | `/backups/{name}/export` | `{passphrase}` → encrypted backup file (`.enc`); restore with `aerolithd restore-backup FILE.enc` |
| GET | `/anomalies` | Unusual device behaviour seen recently |
| GET | `/doctor`, `/report?days=` | Network doctor findings; usage report |
| GET | `/metrics` | Prometheus text format (use a read token) |


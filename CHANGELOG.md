# Changelog
Format: Keep a Changelog. Versioning: SemVer.

## [Unreleased]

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
- AdGuard-syntax lists: part-of-name patterns (`||ads-`, `.example^`, `://host^`) and IP rules are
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
- Filter engine for hosts/domain/AdGuard DNS lists with explainable decisions.
- DNS engine: UDP/TCP server, forwarding, failover, negative caching, TC→TCP fallback.
- Management REST API v1 and the `aerolithd` daemon.
- Linux installer (`install.sh`, `update.sh`, `uninstall.sh`), hardened systemd unit, packaging script.
- Embedded web administration interface (Overview, DNS Intelligence, DNS Protection, Blocklists, Cache, Activity Log).
- Administrator authentication (argon2id, sessions, login throttling, Origin check).
- CI installation test on Ubuntu with systemd; release workflow producing draft releases with checksums.

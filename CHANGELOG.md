# Changelog
Format: Keep a Changelog. Versioning: SemVer.

## [Unreleased]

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

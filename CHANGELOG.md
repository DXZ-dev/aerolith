# Changelog
Format: Keep a Changelog. Versioning: SemVer.

## [Unreleased]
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

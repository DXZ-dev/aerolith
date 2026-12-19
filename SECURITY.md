# Security policy
Report vulnerabilities privately through GitHub Security Advisories of the official repository
(owner/repo is configured in `config/aerolith.example.toml` → `[updates]`). Do not open public issues.

Supported versions: only the latest release during pre-1.0.

Defaults: management API on loopback only; no telemetry; query logging configurable with retention;
blocklists are parsed as data only; updates are verified (SHA-256, signatures when available).
Details: [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md).

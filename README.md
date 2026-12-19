# AEROLITH

Network intelligence, DNS protection and adaptive optimization — one ecosystem, two editions:

- **AEROLITH Server** (Linux: Ubuntu 22.04+, Debian 12+) — network-wide DNS, filtering, cache,
  device inventory, diagnostics and (when deployed in the traffic path) bandwidth management.
- **AEROLITH Desktop** (Windows 10/11 x64) — local DNS protection, diagnostics, activity
  detection and management of AEROLITH Servers.

> Status: early development. See [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) for what actually
> works today. Nothing listed as "planned" is implemented yet. The name is provisional.

## What AEROLITH will not claim
DNS optimisation speeds up name resolution and can influence CDN endpoint choice. It does **not**
lower the ping of an established game connection. AEROLITH reports DNS latency, network latency,
congestion and Wi‑Fi problems separately and never shows invented measurements.

## Building from source
Requirements: Rust stable (1.80+). On Windows the MSVC toolchain.

```
cargo build --workspace
cargo test --workspace
cargo run -p aerolith-server -- --config config/aerolith.example.toml
```

## Documentation
[ARCHITECTURE.md](ARCHITECTURE.md) · [ROADMAP.md](ROADMAP.md) · [SECURITY.md](SECURITY.md) ·
[docs/](docs/) (DNS engine, network architecture, adaptive network, security model, install, release).

## License
Dual-licensed under MIT or Apache-2.0 (see LICENSE). License choice is provisional until the owner confirms.

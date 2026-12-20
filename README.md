<p align="center"><img src="docs/assets/logo.svg" alt="AEROLITH logo" width="96"></p>

<h1 align="center">AEROLITH</h1>
<p align="center">Network intelligence and DNS protection for your home or office network.<br>
One small Linux server that blocks ads and trackers for every device, watches the health of your connection and tells you in plain words what is wrong.</p>

## Install (Ubuntu 22.04+, Debian 12+; x86_64 and aarch64)
Paste this in a terminal. It downloads the latest release, verifies its SHA-256 checksum, creates the service user, writes the
configuration and starts a hardened systemd service. An existing installation is upgraded in place and its settings are kept.

```
curl -fsSL https://raw.githubusercontent.com/DXZ-dev/aerolith/main/installers/linux/install.sh | sudo bash -s -- --yes
```

Then open the address it prints (`https://<this-server>:8053/`; the certificate is self-signed, accept the warning once) and follow the
setup assistant: you set the administrator password with a one-time code shown in the terminal. Nothing changes on your network until you
point your router's DHCP DNS (or a single device) at the server. Remove it with `sudo /opt/aerolith/share/uninstall.sh [--purge]`.
Read the script first if you prefer: [installers/linux/install.sh](installers/linux/install.sh). More options: [docs/INSTALL_LINUX.md](docs/INSTALL_LINUX.md).

## What it does
- **Blocks ads, trackers and malware** for the whole network with community blocklists, your own rules (domains, wildcards, regex, exceptions), per-device limits by category and by schedule, and safe search.
- **Fast, resilient DNS**: cache with prefetch, automatic choice of the fastest resolvers (re-measured every few minutes), failover, encrypted upstreams (DoT/DoH), and DoT/DoH for your own devices.
- **Knows your network**: device inventory with names (DHCP, mDNS, NetBIOS), connection-type check (CGNAT, double NAT, IPv6), bufferbloat test, per-connection monitoring.
- **Games and streaming**: connection quality (delay, jitter, loss) towards 24 popular online games, measured from the server.
- **Network doctor**: findings with evidence and advice, a 7-day report, and unusual-behaviour detection per device.
- **Alerts** by Telegram or webhook; Prometheus metrics; query log with privacy choices; local DNS names; daily backups with restore; two-factor login and API tokens.
- **Modern glass web interface** (Ctrl+K to jump to any screen), strict content security policy, no external assets.

Everything shown is measured on your network; what has not been measured says so. The list of features and their limits is in
[docs/CAPABILITIES.md](docs/CAPABILITIES.md).

## What AEROLITH does not claim
DNS optimisation speeds up name resolution and can influence CDN endpoint choice. It does **not** lower the ping of an established game
connection. Game results are the server's connection time to each publisher's services, not your device's Wi‑Fi or the match server.
DNS-based limits can be bypassed by apps that use their own secure DNS. Traffic shaping needs the server in the traffic path (gateway mode,
off by default). Docker files and the Proxmox script are provided but have not been run on real hosts yet.

## Build from source
Rust stable (1.80+): `cargo test --workspace` and `cargo run -p aerolith-server -- --config config/aerolith.example.toml`.

## Documentation
[ARCHITECTURE.md](ARCHITECTURE.md) · [CHANGELOG.md](CHANGELOG.md) · [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) · [SECURITY.md](SECURITY.md) · [docs/](docs/)

## License
Dual-licensed under MIT or Apache-2.0 (see LICENSE). License choice is provisional until the owner confirms.

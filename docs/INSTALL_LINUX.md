# Installing AEROLITH Server (Linux)
> Not yet available. The installer (`installers/linux/install.sh`) is built in phase 4.
> Until then run from source: `cargo run -p aerolith-server -- --config config/aerolith.example.toml`.

Planned procedure: download `install.sh` from the official release, verify its SHA-256, run with sudo.
The script detects distro/arch, fetches the matching release artifact, verifies it, creates the
`aerolith` user, installs systemd units, validates config, starts the service and runs a health check.
It never modifies system DNS or gateway configuration without asking.

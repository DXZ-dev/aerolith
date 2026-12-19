# Installing AEROLITH Server (Linux)
Supported: Debian 12+, Ubuntu 22.04+ (x86_64, aarch64) with systemd.

## Install
```
curl -fsSLO https://github.com/DXZ-dev/aerolith/releases/latest/download/install.sh
less install.sh            # read it first
sudo bash install.sh
```
The installer detects the distribution and architecture, downloads the matching release, verifies its
SHA-256 against the release's `SHA256SUMS`, creates the `aerolith` system user, installs
`/opt/aerolith/bin/aerolithd`, `/etc/aerolith/aerolith.toml` and a hardened `aerolith.service`,
validates the configuration, starts the service and checks its health. It does **not** change system
DNS, DHCP or gateway settings.

From a local archive (e.g. built with `scripts/package-linux.sh`):
`sudo ./install.sh --archive aerolith-server-X.Y.Z-linux-x86_64.tar.gz` (needs the `.sha256` beside it).

## First steps
1. Set the administrator password: `sudo -u aerolith /opt/aerolith/bin/aerolithd --config /etc/aerolith/aerolith.toml set-admin-password`
2. Open the web interface. By default it listens on `127.0.0.1:8053` (SSH tunnel:
   `ssh -L 8053:127.0.0.1:8053 user@server`). To open it from your LAN, install with
   `--web-listen 192.168.1.10:8053`, or set in `[api]`: `listen = "192.168.1.10:8053"` and
   `tls = "self_signed"`, then `sudo systemctl restart aerolith` and browse to https://192.168.1.10:8053/
   (http:// is redirected). The certificate is self-signed: the browser warns once; accept it.
   Only private-network clients can connect.
3. Serve your LAN: add the server's LAN address to `[dns] listen` (e.g. `"192.168.1.10:53"`), then
   `sudo systemctl restart aerolith`, and point your router's DHCP DNS (or single devices) at it.
   On Ubuntu, `systemd-resolved` uses 127.0.0.53:53 — that does not conflict with a LAN address.

## Update, uninstall, logs
- `sudo /opt/aerolith/share/update.sh` (`--check` to only compare versions). Backs up binary and config,
  rolls back automatically if the new version fails its health check.
- `sudo /opt/aerolith/share/uninstall.sh` keeps config and data; `--purge` removes them (a config backup
  stays in `/var/backups/aerolith`).
- `journalctl -u aerolith -f`

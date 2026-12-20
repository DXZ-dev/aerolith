# Installing AEROLITH Server (Linux)
Supported: Debian 12+, Ubuntu 22.04+ (x86_64, aarch64) with systemd.

## Install
```
curl -fsSLO https://raw.githubusercontent.com/DXZ-dev/aerolith/main/installers/linux/install.sh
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
1. At the end of the installation the installer prints the web address and a **one-time setup code**
   (also in `/var/lib/aerolith/setup-code`). By default the web interface listens on the machine's
   private LAN address, port 8053, over HTTPS with a self-signed certificate: the browser warns once;
   accept it. `http://` is redirected. Only private-network clients can connect.
   (`--web-listen 127.0.0.1:8053` keeps it local-only; then use `ssh -L 8053:127.0.0.1:8053 user@server`.)
2. Open it and follow the setup assistant: create the administrator password (with the setup code),
   choose where DNS listens (tick the LAN address), pick blocklists, and see how to point the router
   or devices at the server. Everything can be changed later under **Settings** and **Blocklist Sources**.
3. Point your router's DHCP DNS (or single devices) at the server's LAN address.
   On Ubuntu, `systemd-resolved` uses 127.0.0.53:53 — that does not conflict with a LAN address.

Settings made in the browser are stored in `/var/lib/aerolith/settings.toml` on top of
`/etc/aerolith/aerolith.toml`. Delete that file and restart the service to go back to the file's
values. The command line still works: `sudo -u aerolith /opt/aerolith/bin/aerolithd --config
/etc/aerolith/aerolith.toml set-admin-password`.

## Update, uninstall, logs
- `sudo /opt/aerolith/share/update.sh` (`--check` to only compare versions). Backs up binary and config,
  rolls back automatically if the new version fails its health check.
- `sudo /opt/aerolith/share/uninstall.sh` keeps config and data; `--purge` removes them (a config backup
  stays in `/var/backups/aerolith`).
- `journalctl -u aerolith -f`

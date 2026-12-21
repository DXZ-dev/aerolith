# Installing AEROLITH

AEROLITH runs on Linux (Debian, Ubuntu and other systemd distributions) and in Docker. There is no Windows or macOS edition.

## What has been tested where

| Platform | How | Evidence |
|---|---|---|
| Ubuntu 24.04 (x86_64) | installer | the author's test server runs every release installed this way |
| Ubuntu (latest GitHub runner) | installer | CI job `linux-install`: install, query by UDP and TCP, login, reconfigure, upgrade, tampered archive refused, uninstall |
| Debian 12 and Ubuntu 22.04+ | installer | release binaries are built on Ubuntu 22.04 (glibc 2.35) so they start on Debian 12 and newer; **not yet run on a Debian host** |
| Docker (Debian 12 image) | `installers/docker` | CI job `docker`: image built, started with host networking, DNS answered over UDP and TCP, API healthy, process not root, health check `healthy` |
| aarch64 (Raspberry Pi class, ARM VPS) | installer | release tarball is built and its binary starts in CI; **never run on real ARM hardware** |

## Linux with the installer

Download the release files, check them, then install. Do not pipe a script into a root shell.

```bash
VER=0.1.13
curl -fLO https://github.com/DXZ-dev/aerolith/releases/download/v$VER/aerolith-server-$VER-linux-x86_64.tar.gz
curl -fLO https://github.com/DXZ-dev/aerolith/releases/download/v$VER/SHA256SUMS
curl -fLO https://github.com/DXZ-dev/aerolith/releases/download/v$VER/install.sh
sha256sum -c SHA256SUMS --ignore-missing
less install.sh                      # read it first
sudo bash install.sh --archive aerolith-server-$VER-linux-x86_64.tar.gz
```

It creates the `aerolith` user, installs a hardened systemd unit, validates the configuration, starts the service and
checks its health. Port 53 is not taken over: AEROLITH listens on `127.0.0.1` until you choose the network address in the
web interface (the installer prints the one-time setup code and the address). Upgrade with `sudo /opt/aerolith/share/update.sh`;
uninstall with `sudo /opt/aerolith/share/uninstall.sh` (add `--purge` to also delete the data).

If something already uses port 53 (`systemd-resolved`, `dnsmasq`, `unbound`), AEROLITH does not stop it. Choose another
address in Settings or move the other service yourself.

## Docker

```bash
git clone https://github.com/DXZ-dev/aerolith && cd aerolith
docker compose -f installers/docker/compose.yml up -d --build
docker compose -f installers/docker/compose.yml ps          # STATUS shows "healthy" after about 30 s
docker compose -f installers/docker/compose.yml logs aerolith | grep -i "setup code"
```

- The compose file uses **host networking** so AEROLITH sees real device addresses (names, per-device rules, discovery).
  With bridged networking every device would look like the Docker gateway; use it only if you do not need per-device features.
- Out of the box the container serves DNS on `127.0.0.1:5353` and the panel on `127.0.0.1:8053`, like the installer.
  To serve your network, mount your own configuration over `/etc/aerolith/aerolith.toml` (copy `installers/docker/aerolith.toml`),
  set `dns.listen` to the host address on port 53, and set `api.listen` with `tls = "self_signed"` for LAN access. Binding port 53
  needs the container to keep `NET_BIND_SERVICE` (the compose file adds it).
- Data lives in the `aerolith-data` volume (`/var/lib/aerolith`): back it up before upgrading the image.
- The health check passes when the web/API port answers (200 or a redirect to https).
- No image is published to a registry yet: you build it from source.

## Proxmox

`installers/proxmox` has a helper script (`aerolith-lxc.sh`) that creates a Debian LXC container. It has not been run on a real Proxmox host.

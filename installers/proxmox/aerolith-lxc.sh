#!/usr/bin/env bash
# Creates a Debian LXC container on a Proxmox host and installs AEROLITH inside it.
# Run as root on the Proxmox host:  bash aerolith-lxc.sh [CTID]
# Status: NOT tested on a real Proxmox host yet. It only uses standard `pct` commands; read it before running.
set -euo pipefail
CTID="${1:-$(pvesh get /cluster/nextid)}"
TEMPLATE_STORAGE="${TEMPLATE_STORAGE:-local}"
ROOTFS_STORAGE="${ROOTFS_STORAGE:-local-lvm}"
REPO="${AEROLITH_REPO:-https://github.com/DXZ-dev/aerolith}"
pveam update >/dev/null
TPL="$(pveam available --section system | awk '/debian-12-standard/ {print $2}' | tail -1)"
[ -n "$TPL" ] || { echo "No Debian 12 template found"; exit 1; }
pveam download "$TEMPLATE_STORAGE" "$TPL" >/dev/null || true
pct create "$CTID" "$TEMPLATE_STORAGE:vztmpl/$TPL" --hostname aerolith --cores 2 --memory 512 --swap 256 \
  --rootfs "$ROOTFS_STORAGE:4" --net0 name=eth0,bridge=vmbr0,ip=dhcp --unprivileged 1 --features nesting=1 --onboot 1
pct start "$CTID"; sleep 8
pct exec "$CTID" -- bash -c "apt-get update -qq && apt-get install -y -qq curl ca-certificates git build-essential pkg-config libssl-dev iputils-tracepath"
echo "Container $CTID is ready. Inside it, follow docs/INSTALL_LINUX.md (build or release binary), then run installers/linux/install.sh."
echo "Repository: $REPO"

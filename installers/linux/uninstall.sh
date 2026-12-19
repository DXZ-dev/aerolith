#!/usr/bin/env bash
# Remove AEROLITH Server.
#   sudo uninstall.sh           # remove program and service; keep configuration and data
#   sudo uninstall.sh --purge   # also remove configuration, data and the 'aerolith' user
#                               # (a final backup of the configuration is kept in /var/backups/aerolith)
set -euo pipefail
PURGE=0; ASSUME_YES=0
for a in "$@"; do
  case "$a" in
    --purge) PURGE=1 ;;
    --yes|-y) ASSUME_YES=1 ;;
    -h|--help) sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 1 ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }

if [[ $ASSUME_YES -eq 0 ]]; then
  msg="Remove AEROLITH Server"; [[ $PURGE -eq 1 ]] && msg="$msg AND its configuration and data"
  read -r -p "$msg? [y/N] " ans </dev/tty || ans=n
  [[ "$ans" =~ ^[Yy]$ ]] || { echo "aborted"; exit 1; }
fi

if systemctl list-unit-files aerolith.service >/dev/null 2>&1; then
  systemctl disable --now aerolith >/dev/null 2>&1 || true
fi
rm -f /etc/systemd/system/aerolith.service
systemctl daemon-reload
rm -rf /opt/aerolith
echo "==> Program and service removed."

if [[ $PURGE -eq 1 ]]; then
  if [[ -d /etc/aerolith ]]; then
    b="/var/backups/aerolith/$(date -u +%Y%m%dT%H%M%SZ)-purge"
    install -d -m 0700 "$b"
    cp -a /etc/aerolith "$b/" 2>/dev/null || true
    echo "==> Configuration backed up to $b"
  fi
  rm -rf /etc/aerolith /var/lib/aerolith
  if getent passwd aerolith >/dev/null; then userdel aerolith || true; fi
  echo "==> Configuration, data and service user removed."
else
  echo "    Kept: /etc/aerolith (configuration), /var/lib/aerolith (data). Use --purge to remove them."
fi

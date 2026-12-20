#!/usr/bin/env bash
# AEROLITH Server installer / upgrader for Debian 12+ and Ubuntu 22.04+.
#
#   sudo ./install.sh                       # latest release from GitHub
#   sudo ./install.sh --version v0.2.0      # a specific release
#   sudo ./install.sh --archive FILE.tar.gz # a local release archive (needs FILE.tar.gz.sha256 or --sha256)
#
# It never changes system DNS, DHCP or gateway settings. Re-running it upgrades in place:
# the configuration is preserved, the previous binary is backed up and restored if the new
# version fails its health check.
set -euo pipefail

REPO="DXZ-dev/aerolith"
WANT_VERSION="latest"
ARCHIVE=""
SHA256=""
DNS_LISTEN=()
WEB_LISTEN=""
ASSUME_YES=0
NO_START=0
FORCE_UNSUPPORTED=0

PREFIX=/opt/aerolith
CONF_DIR=/etc/aerolith
CONF="$CONF_DIR/aerolith.toml"
DATA_DIR=/var/lib/aerolith
BACKUP_ROOT=/var/backups/aerolith
UNIT=/etc/systemd/system/aerolith.service
SVC_USER=aerolith

say()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
  cat <<EOF

Options:
  --version TAG        release tag to install (default: latest)
  --repo OWNER/NAME    GitHub repository (default: $REPO)
  --archive FILE       install from a local release archive instead of downloading
  --sha256 HEX         expected SHA-256 of --archive (else FILE.sha256 / SHA256SUMS beside it)
  --dns-listen ADDR    DNS listen address for a NEW configuration (repeatable), e.g. 192.168.1.10:53
  --web-listen ADDR    web interface address for a NEW configuration. Default: this machine's private
                       LAN address on port 8053 over HTTPS (self-signed certificate), so setup can be
                       finished from another computer; 127.0.0.1:8053 keeps it local-only
  --no-start           install but do not start the service
  --yes                do not ask for confirmation
  --force-unsupported  continue on an untested distribution
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) WANT_VERSION="${2:?}"; shift 2 ;;
    --repo) REPO="${2:?}"; shift 2 ;;
    --archive) ARCHIVE="${2:?}"; shift 2 ;;
    --sha256) SHA256="${2:?}"; shift 2 ;;
    --dns-listen) DNS_LISTEN+=("${2:?}"); shift 2 ;;
    --web-listen) WEB_LISTEN="${2:?}"; shift 2 ;;
    --no-start) NO_START=1; shift ;;
    --yes|-y) ASSUME_YES=1; shift ;;
    --force-unsupported) FORCE_UNSUPPORTED=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "run as root (sudo $0 ...)"
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "invalid --repo"
[[ "$WANT_VERSION" == latest || "$WANT_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.]+)?$ ]] || die "invalid --version"
for a in "${DNS_LISTEN[@]}"; do
  [[ "$a" =~ ^([0-9.]+|\[[0-9a-fA-F:]+\]):[0-9]+$ ]] || die "invalid --dns-listen address: $a"
done
if [[ -n "$WEB_LISTEN" ]]; then
  [[ "$WEB_LISTEN" =~ ^([0-9.]+|\[[0-9a-fA-F:]+\]):[0-9]+$ ]] || die "invalid --web-listen address: $WEB_LISTEN"
fi

# --- 1-3. operating system, distribution, architecture --------------------------------------
[[ "$(uname -s)" == Linux ]] || die "AEROLITH Server requires Linux"
[[ -r /etc/os-release ]] || die "cannot read /etc/os-release"
# shellcheck disable=SC1091
. /etc/os-release
supported=0
case "${ID:-}" in
  debian) [[ "${VERSION_ID%%.*}" -ge 12 ]] 2>/dev/null && supported=1 ;;
  ubuntu) [[ "${VERSION_ID%%.*}" -ge 22 ]] 2>/dev/null && supported=1 ;;
esac
if [[ $supported -eq 0 ]]; then
  [[ $FORCE_UNSUPPORTED -eq 1 ]] || die "unsupported distribution: ${PRETTY_NAME:-unknown} (Debian 12+ / Ubuntu 22.04+; use --force-unsupported to try anyway)"
  warn "continuing on untested distribution ${PRETTY_NAME:-unknown}"
fi
case "$(uname -m)" in
  x86_64|amd64) ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac
say "System: ${PRETTY_NAME:-$ID} ($ARCH)"

# --- 4. dependencies --------------------------------------------------------------------------
need=(tar sha256sum systemctl getent useradd install curl)
missing=()
for c in "${need[@]}"; do command -v "$c" >/dev/null || missing+=("$c"); done
if [[ ${#missing[@]} -gt 0 ]]; then
  die "missing required commands: ${missing[*]} (on Debian/Ubuntu: apt-get install -y curl tar coreutils systemd passwd)"
fi
[[ -d /run/systemd/system ]] || die "systemd is not running on this machine"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
chmod 700 "$TMP"

# --- 5-6. retrieve and verify the release ------------------------------------------------------
verify_sha() { # file expected
  local got; got="$(sha256sum "$1" | awk '{print $1}')"
  [[ "${got,,}" == "${2,,}" ]] || die "checksum mismatch for $(basename "$1"): expected $2, got $got"
  say "Checksum verified (SHA-256 $got)"
}

if [[ -n "$ARCHIVE" ]]; then
  [[ -f "$ARCHIVE" ]] || die "archive not found: $ARCHIVE"
  if [[ -z "$SHA256" ]]; then
    if [[ -f "$ARCHIVE.sha256" ]]; then
      SHA256="$(awk '{print $1}' "$ARCHIVE.sha256")"
    elif [[ -f "$(dirname "$ARCHIVE")/SHA256SUMS" ]]; then
      SHA256="$(awk -v n="$(basename "$ARCHIVE")" '$2==n || $2=="*"n {print $1}' "$(dirname "$ARCHIVE")/SHA256SUMS")"
    fi
  fi
  [[ -n "$SHA256" ]] || die "no checksum for $ARCHIVE (provide --sha256, $ARCHIVE.sha256 or SHA256SUMS)"
  cp "$ARCHIVE" "$TMP/pkg.tar.gz"
  verify_sha "$TMP/pkg.tar.gz" "$SHA256"
else
  api="https://api.github.com/repos/$REPO/releases/$([[ $WANT_VERSION == latest ]] && echo latest || echo "tags/$WANT_VERSION")"
  say "Fetching release metadata from $api"
  curl -fsSL --proto '=https' -H 'Accept: application/vnd.github+json' "$api" -o "$TMP/release.json" \
    || die "could not fetch release metadata (no published release yet, or no network)"
  TAG="$(grep -m1 '"tag_name"' "$TMP/release.json" | sed -E 's/.*"tag_name": *"([^"]+)".*/\1/')"
  ASSET="aerolith-server-${TAG#v}-linux-$ARCH.tar.gz"
  url_of() { grep -o "\"browser_download_url\": *\"[^\"]*/$1\"" "$TMP/release.json" | sed -E 's/.*"(https[^"]+)"/\1/' | head -1; }
  PKG_URL="$(url_of "$ASSET")"; SUMS_URL="$(url_of SHA256SUMS)"
  [[ -n "$PKG_URL" ]] || die "release $TAG has no asset $ASSET"
  [[ -n "$SUMS_URL" ]] || die "release $TAG has no SHA256SUMS; refusing to install an unverifiable artifact"
  say "Downloading $ASSET ($TAG)"
  curl -fsSL --proto '=https' "$PKG_URL" -o "$TMP/pkg.tar.gz"
  curl -fsSL --proto '=https' "$SUMS_URL" -o "$TMP/SHA256SUMS"
  SHA256="$(awk -v n="$ASSET" '$2==n || $2=="*"n {print $1}' "$TMP/SHA256SUMS")"
  [[ -n "$SHA256" ]] || die "SHA256SUMS has no entry for $ASSET"
  verify_sha "$TMP/pkg.tar.gz" "$SHA256"
fi

mkdir "$TMP/x"
tar -xzf "$TMP/pkg.tar.gz" -C "$TMP/x" --no-same-owner
SRC="$(find "$TMP/x" -mindepth 1 -maxdepth 1 -type d | head -1)"
for f in bin/aerolithd share/aerolith.service share/aerolith.toml; do
  [[ -f "$SRC/$f" ]] || die "archive is missing $f"
done
NEW_VERSION="$("$SRC/bin/aerolithd" --version | awk '{print $2}')" || die "packaged binary does not run on this system"

UPGRADE=0
OLD_VERSION=""
if [[ -x "$PREFIX/bin/aerolithd" ]]; then
  UPGRADE=1
  OLD_VERSION="$("$PREFIX/bin/aerolithd" --version 2>/dev/null | awk '{print $2}' || true)"
fi

if [[ $UPGRADE -eq 1 ]]; then
  say "Upgrading AEROLITH Server ${OLD_VERSION:-unknown} -> $NEW_VERSION (configuration is preserved)"
else
  say "Installing AEROLITH Server $NEW_VERSION"
  echo "    binary  -> $PREFIX/bin/aerolithd"
  echo "    config  -> $CONF"
  echo "    data    -> $DATA_DIR"
  echo "    service -> aerolith.service (user '$SVC_USER', only CAP_NET_BIND_SERVICE)"
  echo "    System DNS, DHCP and gateway settings are NOT modified."
fi
if [[ $ASSUME_YES -eq 0 ]]; then
  if [[ -t 0 ]]; then
    read -r -p "Continue? [y/N] " ans
  elif (: </dev/tty) 2>/dev/null; then
    read -r -p "Continue? [y/N] " ans </dev/tty
  else
    die "no terminal for confirmation; re-run with --yes"
  fi
  [[ "$ans" =~ ^[Yy]$ ]] || die "aborted"
fi

# --- 7-9. service account, directories, permissions -------------------------------------------
if ! getent passwd "$SVC_USER" >/dev/null; then
  useradd --system --no-create-home --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SVC_USER"
  say "Created system user $SVC_USER"
fi
install -d -m 0755 -o root -g root "$PREFIX" "$PREFIX/bin" "$PREFIX/share"
install -d -m 0750 -o root -g "$SVC_USER" "$CONF_DIR"
install -d -m 0750 -o "$SVC_USER" -g "$SVC_USER" "$DATA_DIR" "$DATA_DIR/lists"
install -d -m 0700 -o root -g root "$BACKUP_ROOT"

BACKUP=""
if [[ $UPGRADE -eq 1 ]]; then
  BACKUP="$BACKUP_ROOT/$(date -u +%Y%m%dT%H%M%SZ)-${OLD_VERSION:-unknown}"
  install -d -m 0700 "$BACKUP"
  cp -a "$PREFIX/bin/aerolithd" "$BACKUP/aerolithd"
  [[ -f "$CONF" ]] && cp -a "$CONF" "$BACKUP/aerolith.toml"
  [[ -f "$UNIT" ]] && cp -a "$UNIT" "$BACKUP/aerolith.service"
  say "Backup written to $BACKUP"
fi

rollback() {
  [[ -n "$BACKUP" ]] || return 0
  warn "rolling back to ${OLD_VERSION:-previous version}"
  install -m 0755 "$BACKUP/aerolithd" "$PREFIX/bin/aerolithd"
  [[ -f "$BACKUP/aerolith.service" ]] && install -m 0644 "$BACKUP/aerolith.service" "$UNIT"
  systemctl daemon-reload
  systemctl restart aerolith || true
}

# --- 10. binaries -----------------------------------------------------------------------------
install -m 0755 -o root -g root "$SRC/bin/aerolithd" "$PREFIX/bin/aerolithd.new"
mv -f "$PREFIX/bin/aerolithd.new" "$PREFIX/bin/aerolithd"
for s in install.sh uninstall.sh update.sh; do
  [[ -f "$SRC/$s" ]] && install -m 0755 -o root -g root "$SRC/$s" "$PREFIX/share/$s"
done
echo "$NEW_VERSION" > "$PREFIX/VERSION"
echo "$REPO" > "$PREFIX/REPO"

if [[ ! -f "$CONF" ]]; then
  install -m 0640 -o root -g "$SVC_USER" "$SRC/share/aerolith.toml" "$CONF"
  if [[ ${#DNS_LISTEN[@]} -gt 0 ]]; then
    list="$(printf '"%s", ' "${DNS_LISTEN[@]}")"; list="[${list%, }]"
    sed -i "0,/^listen = \[.*\]/s//listen = $list/" "$CONF"
  fi
  say "Wrote default configuration $CONF"
  if [[ -z "$WEB_LISTEN" ]]; then
    # Like other home DNS servers, open the setup page on the LAN (private addresses only).
    lan_ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1); exit}}')"
    if [[ "$lan_ip" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]]; then
      WEB_LISTEN="$lan_ip:8053"
    else
      say "No private LAN address found: the web interface stays on 127.0.0.1:8053"
    fi
  fi
  if [[ -n "$WEB_LISTEN" && "$WEB_LISTEN" != 127.0.0.1:* ]]; then
    sed -i "s|^listen = \"127.0.0.1:8053\"|listen = \"$WEB_LISTEN\"|; s|^tls = \"off\"|tls = \"self_signed\"|" "$CONF"
  elif [[ -n "$WEB_LISTEN" ]]; then
    sed -i "s|^listen = \"127.0.0.1:8053\"|listen = \"$WEB_LISTEN\"|" "$CONF"
  fi
elif [[ ${#DNS_LISTEN[@]} -gt 0 || -n "$WEB_LISTEN" ]]; then
  warn "--dns-listen/--web-listen ignored: $CONF already exists (edit it manually)"
fi

# --- 11. validate configuration ---------------------------------------------------------------
if ! runuser -u "$SVC_USER" -- "$PREFIX/bin/aerolithd" --config "$CONF" --check-config; then
  rollback
  die "configuration $CONF is not valid for $NEW_VERSION"
fi

# --- 12. systemd ------------------------------------------------------------------------------
install -m 0644 -o root -g root "$SRC/share/aerolith.service" "$UNIT"
systemctl daemon-reload
systemctl enable aerolith >/dev/null 2>&1

if [[ $NO_START -eq 1 ]]; then
  say "Installed. Start with: sudo systemctl start aerolith"
  exit 0
fi

# --- 13-14. start and health check ------------------------------------------------------------
# Hardware check: what this machine is and how AEROLITH sizes itself to it (it re-checks at every start).
hw="$(runuser -u "$SVC_USER" -- "$PREFIX/bin/aerolithd" --config "$CONF" --print-hardware 2>/dev/null || true)"
if [[ -n "$hw" ]]; then
  say "This machine: $(sed -n 's/^machine=//p' <<<"$hw"), $(sed -n 's/^cpus=//p' <<<"$hw") CPU, $(sed -n 's/^memory_usable=//p' <<<"$hw") memory, $(sed -n 's/^disk_free=//p' <<<"$hw") free disk"
  say "Sized as a $(sed -n 's/^tier=//p' <<<"$hw") machine: cache profile $(sed -n 's/^cache_profile=//p' <<<"$hw"), $(sed -n 's/^query_log_entries=//p' <<<"$hw") recent queries kept"
  sed -n 's/^note=/    note: /p' <<<"$hw"
fi
# Effective addresses: the configuration file plus settings changed in the web interface.
effective="$(runuser -u "$SVC_USER" -- "$PREFIX/bin/aerolithd" --config "$CONF" --print-effective 2>/dev/null || true)"
api_listen="$(sed -n 's/^api_listen=//p' <<<"$effective")"; api_listen="${api_listen:-127.0.0.1:8053}"
api_tls="$(sed -n 's/^api_tls=//p' <<<"$effective")"
dns_now="$(sed -n 's/^dns_listen=//p' <<<"$effective")"
scheme=http; curl_tls=()
if [[ -n "$api_tls" && "$api_tls" != off ]]; then scheme=https; curl_tls=(-k); fi
# A wildcard listen address is reachable through loopback for the health check.
check_host="${api_listen/0.0.0.0/127.0.0.1}"; check_host="${check_host/\[::\]/[::1]}"
systemctl restart aerolith
healthy=0
for _ in $(seq 1 20); do
  if curl -fsS "${curl_tls[@]}" --max-time 2 "$scheme://$check_host/api/v1/health" -o "$TMP/health.json" 2>/dev/null; then healthy=1; break; fi
  sleep 1
done
if [[ $healthy -ne 1 ]]; then
  journalctl -u aerolith -n 30 --no-pager >&2 || true
  rollback
  die "service failed its health check (log above). Common cause: another DNS server already uses the configured address/port."
fi
say "Service is running and healthy: $(cat "$TMP/health.json")"

# --- 15. instructions -------------------------------------------------------------------------
setup_msg() {
  local f=/var/lib/aerolith/setup-code
  for _ in 1 2 3 4 5; do [[ -s $f ]] && break; sleep 1; done
  if [[ -s $f ]]; then
    printf '  Finish setup in your browser:  %s://%s/\n' "$scheme" "$api_listen"
    printf '  One-time setup code:           %s\n' "$(cat "$f")"
    printf '  (also readable later with: sudo cat %s)\n' "$f"
  else
    printf '  Administrator password: already set (change it with: sudo -u %s %s/bin/aerolithd --config %s set-admin-password)\n' "$SVC_USER" "$PREFIX" "$CONF"
  fi
}
cat <<EOF

AEROLITH Server $NEW_VERSION is installed.
$(setup_msg)

  Status:      systemctl status aerolith
  Logs:        journalctl -u aerolith -f
  Config:      $CONF   (validate: sudo -u $SVC_USER $PREFIX/bin/aerolithd --config $CONF --check-config)
  Web UI/API:  $scheme://$api_listen/$([[ $scheme == https ]] && echo "   (self-signed certificate: accept the browser warning once)" || echo "   (from another PC: ssh -L 8053:$api_listen user@this-server)")
  Update:      sudo $PREFIX/share/update.sh
  Uninstall:   sudo $PREFIX/share/uninstall.sh [--purge]

DNS currently listens on: ${dns_now:-unknown}
Choose the network addresses and blocklists in the web interface (setup assistant or Settings).
EOF

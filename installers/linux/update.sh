#!/usr/bin/env bash
# Update AEROLITH Server from GitHub Releases (never from git).
#   sudo update.sh            # check, confirm, install the latest release
#   update.sh --check         # only report installed vs latest version
#   sudo update.sh --yes      # non-interactive
# The installer verifies the SHA-256 checksum, backs up the binary and configuration,
# validates the configuration, restarts the service and rolls back if the health check fails.
set -euo pipefail
PREFIX=/opt/aerolith
REPO="$(cat "$PREFIX/REPO" 2>/dev/null || echo DXZ-dev/aerolith)"
CHECK_ONLY=0; PASS=()
for a in "$@"; do
  case "$a" in
    --check) CHECK_ONLY=1 ;;
    --yes|-y) PASS+=(--yes) ;;
    -h|--help) sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 1 ;;
  esac
done
installed="$(cat "$PREFIX/VERSION" 2>/dev/null || echo none)"
json="$(curl -fsSL --proto '=https' -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/$REPO/releases/latest")" \
  || { echo "could not query GitHub Releases for $REPO" >&2; exit 1; }
tag="$(printf '%s' "$json" | grep -m1 '"tag_name"' | sed -E 's/.*"tag_name": *"([^"]+)".*/\1/')"
latest="${tag#v}"
echo "installed: $installed   latest: $latest   ($REPO)"
if [[ "$installed" == "$latest" ]]; then echo "Already up to date."; exit 0; fi
# Only move forward: refuse to "update" to an older version.
if [[ "$installed" != none ]] && [[ "$(printf '%s\n%s\n' "$installed" "$latest" | sort -V | tail -1)" != "$latest" ]]; then
  echo "Installed version is newer than the latest release; nothing to do."; exit 0
fi
[[ $CHECK_ONLY -eq 1 ]] && { echo "Update available."; exit 0; }
[[ $EUID -eq 0 ]] || { echo "run as root to install the update" >&2; exit 1; }
exec "$PREFIX/share/install.sh" --repo "$REPO" --version "$tag" "${PASS[@]}"

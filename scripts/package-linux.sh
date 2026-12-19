#!/usr/bin/env bash
# Build a Linux release archive from an already-built binary.
#   scripts/package-linux.sh <path/to/aerolithd> <arch: x86_64|aarch64> <out-dir>
# Produces <out-dir>/aerolith-server-<version>-linux-<arch>.tar.gz and a .sha256 file.
set -euo pipefail
BIN="${1:?binary}"; ARCH="${2:?arch}"; OUT="${3:?out dir}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(grep -m1 '^version' "$ROOT/Cargo.toml" | sed -E 's/.*"(.*)".*/\1/')"
NAME="aerolith-server-$VERSION-linux-$ARCH"
STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/$NAME/bin" "$STAGE/$NAME/share" "$OUT"
install -m 0755 "$BIN" "$STAGE/$NAME/bin/aerolithd"
install -m 0644 "$ROOT/installers/linux/aerolith.service" "$ROOT/installers/linux/aerolith.toml" "$STAGE/$NAME/share/"
install -m 0755 "$ROOT"/installers/linux/{install,uninstall,update}.sh "$STAGE/$NAME/"
install -m 0644 "$ROOT/LICENSE" "$ROOT/README.md" "$STAGE/$NAME/"
tar -C "$STAGE" --owner=0 --group=0 -czf "$OUT/$NAME.tar.gz" "$NAME"
(cd "$OUT" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
echo "$OUT/$NAME.tar.gz"

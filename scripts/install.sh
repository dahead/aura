#!/usr/bin/env bash
#
# install.sh — build aura and install the binary to a prefix.
#
# Usage:
#   scripts/install.sh [--prefix DIR]
#
#   --prefix DIR   Install prefix. The binary goes to DIR/bin/aura.
#                  Default: $HOME/.local
#
# Environment:
#   DESTDIR        Optional staging root prepended to the install path
#                  (useful for packaging). Default: empty.
#
# Examples:
#   scripts/install.sh                      # -> ~/.local/bin/aura
#   scripts/install.sh --prefix /usr/local  # -> /usr/local/bin/aura (may need sudo)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

PREFIX="$HOME/.local"
DESTDIR="${DESTDIR:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      PREFIX="${2:?--prefix requires a directory}"
      shift 2
      ;;
    -h|--help)
      grep '^#' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

echo ">> Building aura (release profile)"
cargo build --release

BIN_SRC="target/release/aura"
DEST_DIR="${DESTDIR}${PREFIX}/bin"
DEST="${DEST_DIR}/aura"

echo ">> Installing to $DEST"
install -Dm755 "$BIN_SRC" "$DEST"

echo ">> Installed: $DEST"
if [[ ":$PATH:" != *":${PREFIX}/bin:"* ]]; then
  echo ">> Note: ${PREFIX}/bin is not on your PATH. Add it, e.g.:"
  echo "     export PATH=\"${PREFIX}/bin:\$PATH\""
fi

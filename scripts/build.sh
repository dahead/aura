#!/usr/bin/env bash
#
# build.sh — build aura in release mode and run its checks.
#
# Usage:
#   scripts/build.sh [--debug] [--no-checks]
#
#   --debug       Build the debug profile instead of release.
#   --no-checks   Skip `cargo test` and `cargo clippy`.

set -euo pipefail

# Resolve the project root (parent of this script's directory).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

PROFILE="release"
RUN_CHECKS=1

for arg in "$@"; do
  case "$arg" in
    --debug)     PROFILE="debug" ;;
    --no-checks) RUN_CHECKS=0 ;;
    -h|--help)
      grep '^#' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

echo ">> Building aura ($PROFILE profile)"
if [[ "$PROFILE" == "release" ]]; then
  cargo build --release
  BIN="target/release/aura"
else
  cargo build
  BIN="target/debug/aura"
fi

if [[ "$RUN_CHECKS" -eq 1 ]]; then
  echo ">> Running tests"
  cargo test
  echo ">> Running clippy"
  cargo clippy --all-targets -- -D warnings
fi

echo ">> Done: $ROOT_DIR/$BIN"

#!/usr/bin/env bash
#
# serve.sh — run the aura web server.
#
# Usage:
#   scripts/serve.sh [--release] [-- <aura-web args>]
#
#   --release   Build/run the optimized release binary.
#   Anything after `--` is passed to aura-web (e.g. --addr 0.0.0.0:9000).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

PROFILE_FLAG=()
PASSTHROUGH=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --release) PROFILE_FLAG=(--release); shift ;;
    --) shift; PASSTHROUGH=("$@"); break ;;
    -h|--help)
      grep '^#' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

exec cargo run -p aura-web "${PROFILE_FLAG[@]}" -- "${PASSTHROUGH[@]}"

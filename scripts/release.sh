#!/usr/bin/env bash
#
# release.sh — build portable, statically linked release binaries and package
# them for publishing on Codeberg Releases.
#
# Produces a fully static musl build (target x86_64-unknown-linux-musl by
# default) so users can run aura on any x86_64 Linux without a Rust toolchain
# and without a matching glibc. Output lands in dist/.
#
# Usage:
#   scripts/release.sh [--target TRIPLE] [--no-checks]
#
#   --target TRIPLE   Rust target triple. Default: x86_64-unknown-linux-musl
#   --no-checks       Skip `cargo test` and `cargo clippy`.
#
# Requirements:
#   - cargo-zigbuild   cargo install --locked cargo-zigbuild
#   - zig              C cross-compiler used by cargo-zigbuild (Arch: pacman -S zig)
#   aura links C code (tree-sitter, lzma-sys, zstd-sys), so a musl-capable C
#   cross compiler is required; cargo-zigbuild provides it via zig.
#
# Output (in dist/):
#   aura-v<version>-<target>.tar.gz   aura + aura-web + README + LICENSE
#   SHA256SUMS                        checksum of the tarball

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

TARGET="x86_64-unknown-linux-musl"
RUN_CHECKS=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      TARGET="${2:?--target requires a triple}"
      shift 2
      ;;
    --no-checks)
      RUN_CHECKS=0
      shift
      ;;
    -h|--help)
      awk '/^#/{sub(/^# ?/, ""); print; next} {exit}' "$0"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

# --- Preflight -------------------------------------------------------------

if ! command -v cargo-zigbuild >/dev/null 2>&1; then
  echo "Error: cargo-zigbuild is not available." >&2
  echo "  Install it:  cargo install --locked cargo-zigbuild" >&2
  exit 1
fi

if ! command -v zig >/dev/null 2>&1; then
  echo "Error: zig is not on PATH (cargo-zigbuild needs it as the C compiler)." >&2
  echo "  Arch:  pacman -S zig" >&2
  echo "  Other: https://ziglang.org/download/" >&2
  exit 1
fi

echo ">> Ensuring rustup target $TARGET is installed"
rustup target add "$TARGET" >/dev/null

# --- Version ---------------------------------------------------------------

VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
if [[ -z "$VERSION" ]]; then
  echo "Error: could not read version from Cargo.toml" >&2
  exit 1
fi

# --- Checks ----------------------------------------------------------------

if [[ "$RUN_CHECKS" -eq 1 ]]; then
  echo ">> Running tests"
  cargo test
  echo ">> Running clippy"
  cargo clippy --all-targets -- -D warnings
fi

# --- Build -----------------------------------------------------------------

echo ">> Building release binaries for $TARGET (static musl)"
cargo zigbuild --release --target "$TARGET"

BIN_DIR="target/$TARGET/release"

# --- Stage -----------------------------------------------------------------

PKG="aura-v$VERSION-$TARGET"
STAGE="dist/$PKG"

echo ">> Staging $STAGE"
rm -rf "$STAGE"
mkdir -p "$STAGE"

for bin in aura aura-web; do
  cp "$BIN_DIR/$bin" "$STAGE/$bin"
  if command -v strip >/dev/null 2>&1; then
    strip "$STAGE/$bin" || echo ">> Warning: strip failed for $bin (continuing)"
  else
    echo ">> Warning: strip not found; shipping unstripped $bin"
  fi
done

cp README.md "$STAGE/README.md"
if [[ -f LICENSE ]]; then
  cp LICENSE "$STAGE/LICENSE"
fi

# --- Package ---------------------------------------------------------------

TARBALL="$PKG.tar.gz"
echo ">> Packaging dist/$TARBALL"
tar -czf "dist/$TARBALL" -C dist "$PKG"

echo ">> Writing dist/SHA256SUMS"
( cd dist && sha256sum "$TARBALL" > SHA256SUMS )

# --- Done ------------------------------------------------------------------

echo ">> Done."
echo "   Artifacts:"
echo "     $ROOT_DIR/dist/$TARBALL"
echo "     $ROOT_DIR/dist/SHA256SUMS"
echo
echo "   Publish on Codeberg:"
echo "     1. Tag the release:   git tag v$VERSION && git push origin v$VERSION"
echo "     2. On Codeberg, open Releases -> New Release for tag v$VERSION."
echo "     3. Attach dist/$TARBALL and dist/SHA256SUMS as assets."

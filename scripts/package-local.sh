#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="$(awk -F'"' '/^version = / { print $2; exit }' Cargo.toml)"
ARCH="$(uname -m)"
OUT_DIR="$ROOT_DIR/releases"
STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/omnivault-pkg.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT

echo "==> Packaging OmniVault v${VERSION} (${ARCH}) into ${OUT_DIR}"
mkdir -p "$OUT_DIR"

echo "==> [1/3] Building Admin Console (/admin/ and /library/)"
(
  cd "$ROOT_DIR/admin-web"
  if [ ! -d node_modules ]; then
    npm ci
  fi
  npm run build
  npm run build:library
)

echo "==> [2/3] Building release omni-vault binary"
cargo build --release --locked

echo "==> [3/3] Creating archive and SHA256SUMS.txt"
mkdir -p "$STAGE_DIR/pkg/admin" "$STAGE_DIR/pkg/admin-library" "$STAGE_DIR/pkg/deploy"
cp "$ROOT_DIR/target/release/omni-vault" "$STAGE_DIR/pkg/omni-vault"
chmod +x "$STAGE_DIR/pkg/omni-vault"
cp -R "$ROOT_DIR/admin-web/dist/." "$STAGE_DIR/pkg/admin/"
cp -R "$ROOT_DIR/admin-web/dist-library/." "$STAGE_DIR/pkg/admin-library/"
cp "$ROOT_DIR/tools/restore.py" "$STAGE_DIR/pkg/restore.py"
cp "$ROOT_DIR/deploy/"* "$STAGE_DIR/pkg/deploy/"

ARCHIVE_NAME="omnivault-v${VERSION}-linux-${ARCH}.tar.gz"
rm -f "$OUT_DIR"/omnivault-v*-linux-*.tar.gz "$OUT_DIR/SHA256SUMS.txt"
tar -czf "$OUT_DIR/$ARCHIVE_NAME" -C "$STAGE_DIR/pkg" .

(
  cd "$OUT_DIR"
  sha256sum "$ARCHIVE_NAME" > SHA256SUMS.txt
  sha256sum -c SHA256SUMS.txt
)

echo "==> Done! Artifacts in $OUT_DIR:"
ls -lh "$OUT_DIR"

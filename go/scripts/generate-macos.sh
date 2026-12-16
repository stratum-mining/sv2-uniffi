#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_DIR="$(cd "$GO_DIR/.." && pwd)"
BINDGEN_GO="${UNIFFI_BINDGEN_GO:-uniffi-bindgen-go}"

# Build the objects in libsv2.a for the macOS version Go links for by default,
# so the linker does not warn about objects newer than the binary.
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"

cd "$REPO_DIR"

echo "Generating native binaries..."
cargo build --release

echo "Generating Go bindings..."
"$BINDGEN_GO" "$REPO_DIR/target/release/libsv2.dylib" --library --out-dir "$GO_DIR"

echo "Copying libraries libsv2.a..."
cp "$REPO_DIR/target/release/libsv2.a" "$GO_DIR/sv2/"

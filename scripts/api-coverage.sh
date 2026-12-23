#!/bin/sh
# Check that the exported API covers the public API of the crates it exposes:
#
#   scripts/api-coverage.sh
#
# has rustdoc describe each of those crates as JSON, which needs a nightly
# toolchain (NIGHTLY, default "nightly"), and hands the result to
# scripts/api-coverage.py with api-coverage.txt and the sources under src/.
# CARGO_TARGET_DIR is honoured; by default the docs go in target/api.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
NIGHTLY=${NIGHTLY:-nightly}
TARGET_DIR=${CARGO_TARGET_DIR:-"$HERE/target"}/api
# the crates whose public API the exported API is held to
CRATES="channels_sv2 codec_sv2 common_messages_sv2 extensions_sv2 job_declaration_sv2 mining_sv2 template_distribution_sv2"

set --
for crate in $CRATES; do
	cargo "+$NIGHTLY" rustdoc --quiet --manifest-path "$HERE/Cargo.toml" --locked --target-dir "$TARGET_DIR" \
		-p "$crate" --lib -- -Z unstable-options --output-format json
	set -- "$@" "$TARGET_DIR/doc/$crate.json"
done
python3 "$HERE/scripts/api-coverage.py" "$HERE/api-coverage.txt" "$HERE/src" "$@"

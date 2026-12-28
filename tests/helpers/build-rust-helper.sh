#!/bin/sh
# Tests can share one native build. Never copy a cross-compiled router binary.
set -eu
if [ -n "${ASCLASH_TEST_HELPER:-}" ]; then
    cp "$ASCLASH_TEST_HELPER" "$1"
else
    root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
    target=${CARGO_TARGET_DIR:-$root/luci-app-asclash/src/helper/target}
    cargo build --release --locked --manifest-path "$root/luci-app-asclash/src/helper/Cargo.toml" --target-dir "$target"
    cp "$target/release/asclash-helper" "$1"
fi

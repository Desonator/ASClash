#!/usr/bin/env bash
# Reuse the project's isolated network namespace tests with the Rust helper.
set -euo pipefail
export TEST_RUST_HELPER
TEST_RUST_HELPER=$(realpath -e "$1")
[[ $(stat -f -c %T /tmp) == tmpfs ]]
work=$(mktemp -d /tmp/asclash-integration.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
export TMPDIR=$work GO_BIN=$work/helper-builder
cat >"$GO_BIN" <<'SH'
#!/bin/sh
set -eu
[ "$1" = build ] && [ "$2" = -o ]
case "$3" in
    "$TMPDIR"/*/helper|"$TMPDIR"/*/bin/cidr-intersect) cp "$TEST_RUST_HELPER" "$3" ;;
    *) exit 1 ;;
esac
SH
chmod +x "$GO_BIN"
cd "$(dirname "$0")/../../.."
sh tests/test-grouped-nft-refresh-transaction.sh
sh tests/test-nft-full-rebuild.sh

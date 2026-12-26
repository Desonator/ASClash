#!/usr/bin/env bash
# Isolated Linux experiment. No OpenWrt packaging, deployment or Go fallback.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(realpath -m "$1")
[[ $(stat -f -c %T /tmp) == tmpfs ]]
work=$(mktemp -d /tmp/asclash-helper.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
export TMPDIR=$work CARGO_TARGET_DIR=$work/target
cd "$here"
case "${3:-curl}" in
    curl) flags=() ;;
    rustls) flags=(--features https) ;;
    *) echo "Expected curl or rustls" >&2; exit 1 ;;
esac
# Native unit tests must use the host compiler even for an SDK build.
env -u CC -u AR cargo test --locked "${flags[@]}"
case "${2:-native}" in
    native)
        cargo build --release --locked "${flags[@]}"
        file=$CARGO_TARGET_DIR/release/asclash-helper
        ;;
    arm64)
        : "${CC:?set CC to the OpenWrt musl cross compiler}"
        target=aarch64-unknown-linux-musl
        export CC_aarch64_unknown_linux_musl=$CC
        export AR_aarch64_unknown_linux_musl=${AR:-${CC%gcc}ar}
        export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=$CC
        unset CC AR
        cargo build --release --locked --target "$target" "${flags[@]}"
        file=$CARGO_TARGET_DIR/$target/release/asclash-helper
        readelf -l -d "$file" >"$work/elf"
        if grep -Eq 'NEEDED|INTERP' "$work/elf"; then
            echo "Unexpected runtime dependency" >&2
            exit 1
        fi
        ;;
    *) echo "Expected native or arm64" >&2; exit 1 ;;
esac
install -m 755 "$file" "$out"

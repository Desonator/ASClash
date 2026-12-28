#!/bin/sh
set -eu
target=$1
cc=$2
build=$3
output=$4
case "$target" in
    x86_64-unknown-linux-musl|aarch64-unknown-linux-musl|armv7-unknown-linux-musleabihf) ;;
    *) echo "Unsupported target: $target" >&2; exit 1 ;;
esac
key=$(printf '%s' "$target" | tr '-' '_')
upper=$(printf '%s' "$key" | tr '[:lower:]' '[:upper:]')
unset CC AR CFLAGS CXX CXXFLAGS CPPFLAGS LDFLAGS RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
env "CC_$key=$cc" "AR_$key=${cc%gcc}ar" "CARGO_TARGET_${upper}_LINKER=$cc" \
    "${ASCLASH_CARGO:-cargo}" build --locked --release --manifest-path "$(dirname "$0")/Cargo.toml" \
    --target "$target" --target-dir "$build"
install -m 755 "$build/$target/release/asclash-helper" "$output"

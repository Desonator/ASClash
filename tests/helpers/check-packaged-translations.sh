#!/bin/sh
# Compare installed LuCI catalogs with the source using the SDK's compiler.
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for lang in ru zh-cn; do
    file="$1/usr/lib/lua/luci/i18n/asclash.$lang.lmo"
    "$2" "$root/luci-app-asclash/po/$lang/asclash.po" "$work/$lang.lmo"
    [ -s "$file" ] && cmp "$work/$lang.lmo" "$file" || {
        echo "Missing or incorrect LuCI catalog: $lang" >&2
        exit 1
    }
done

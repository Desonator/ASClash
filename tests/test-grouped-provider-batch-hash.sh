#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
for name in grouped_provider_hashes attach_grouped_provider_hashes; do
    sed -n "/^$name() {/,/^}/p" "$rules"
done > "$w/functions"
. "$w/functions"
printf '%s\n' one > "$w/first file"
printf '%s\n' two > "$w/other"
rows=$(printf '%s\n' 'missing|ipcidr|file|missing' 'first|ipcidr|file|./first file' "other|ipcidr|file|$w/other")
check() {
    local file="$1" row="$2" found
    found=$(md5sum "$file")
    grep -Fxq "${found%% *}|$row" "$w/hashed"
}
attach_grouped_provider_hashes "$w" "$rows" "$(grouped_provider_hashes "$w" "$rows")" > "$w/hashed"
grep -Fxq '|missing|ipcidr|file|missing' "$w/hashed"
check "$w/first file" 'first|ipcidr|file|./first file'
check "$w/other" "other|ipcidr|file|$w/other"
printf '%s\n' appeared > "$w/missing"
printf '%s\n' changed > "$w/other"
attach_grouped_provider_hashes "$w" "$rows" "$(grouped_provider_hashes "$w" "$rows")" > "$w/hashed"
check "$w/missing" 'missing|ipcidr|file|missing'
check "$w/other" "other|ipcidr|file|$w/other"
rows=$(printf '%s\n' "$rows" "domain|domain|file|$w/domain" undefined)
printf '%s\n' excluded > "$w/domain"
attach_grouped_provider_hashes "$w" "$rows" "$(grouped_provider_hashes "$w" "$rows" plain)" > "$w/hashed"
check "$w/first file" 'first|ipcidr|file|./first file'
grep -Fxq "|domain|domain|file|$w/domain" "$w/hashed"
grep -Fxq '|undefined' "$w/hashed"
echo 'Grouped batch hash mapping and file rechecks passed.'

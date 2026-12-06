#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
for name in grouped_provider_hashes attach_grouped_provider_hashes firewall_provider_content_rows; do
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
firewall_provider_content_rows "$w" "$rows" > "$w/hashed"
if firewall_provider_content_rows "$w" "$rows" '' true >/dev/null; then exit 1; fi
grep -Fxq '|missing|ipcidr|file|missing' "$w/hashed"
check "$w/first file" 'first|ipcidr|file|./first file'
check "$w/other" "other|ipcidr|file|$w/other"
printf '%s\n' appeared > "$w/missing"
printf '%s\n' changed > "$w/other"
firewall_provider_content_rows "$w" "$rows" > "$w/hashed"
check "$w/missing" 'missing|ipcidr|file|missing'
check "$w/other" "other|ipcidr|file|$w/other"
baseline=$(firewall_provider_content_rows "$w" "$rows" '' true)
[ "$(firewall_provider_content_rows "$w" "$rows" '' true)" = "$baseline" ]
printf '%s\n' updated > "$w/other"
[ "$(firewall_provider_content_rows "$w" "$rows" '' true)" != "$baseline" ]
: > "$w/other"
if firewall_provider_content_rows "$w" "$rows" '' true >/dev/null; then exit 1; fi
printf '%s\n' changed > "$w/other"
rows=$(printf '%s\n' "$rows" "domain|domain|file|$w/domain" undefined)
printf '%s\n' excluded > "$w/domain"
firewall_provider_content_rows "$w" "$rows" plain > "$w/hashed"
check "$w/first file" 'first|ipcidr|file|./first file'
grep -Fxq "|domain|domain|file|$w/domain" "$w/hashed"
grep -Fxq '|undefined' "$w/hashed"
[ "$(firewall_provider_content_rows "$w" "$rows" plain true)" = "$baseline" ]

# One unreadable source must not discard the rest of the batch.
partial_rows=$(printf '%s\n' 'first|ipcidr|file|./first file' "other|ipcidr|file|$w/other" 'missing|ipcidr|file|missing')
md5sum() {
    if [ "$#" -gt 1 ]; then
        command md5sum "$1" "$3"
        return 1
    fi
    command md5sum "$@"
}
firewall_provider_content_rows "$w" "$partial_rows" > "$w/hashed"
check "$w/first file" 'first|ipcidr|file|./first file'
check "$w/missing" 'missing|ipcidr|file|missing'
grep -Fxq "|other|ipcidr|file|$w/other" "$w/hashed"
if firewall_provider_content_rows "$w" "$partial_rows" '' true >/dev/null; then exit 1; fi
echo 'Grouped batch hash mapping and file rechecks passed.'

#!/bin/sh
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RULES_SCRIPT="$SCRIPT_DIR/../luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT INT TERM
FAKEIP_WHITELIST_IPS_FILE="$TEST_DIR/whitelist"
FAKEIP_WHITELIST_FILE="$TEST_DIR/source"
nft_rebuild_batch="$TEST_DIR/batch"
msg() { :; }
profile_run() { shift; "$@"; }
nft() { :; }
# Exercise the actual production batching block with a large file, preserving
# batch boundaries and every input CIDR for all supported filter modes.
{
    printf 'populate() {\n'
    awk '
        /# Create nft set for fakeip whitelist IP-CIDR entries/ { active=1 }
        active && /^    case "\$MODE"/ { exit }
        active { print }
    ' "$RULES_SCRIPT"
    printf '}\n'
} > "$TEST_DIR/functions"
for name in is_ipcidr_whitelist_mode fakeip_whitelist_source_key stage_fakeip_whitelist_entries fakeip_whitelist_digest is_valid_ip is_valid_ipv4_cidr filter_auto_fakeip_entries; do
    awk -v name="$name" '
        $0 ~ ("^" name "\\(\\) \\{") { active=1 }
        active { print }
        active && /^}$/ { exit }
    ' "$RULES_SCRIPT" >> "$TEST_DIR/functions"
done
. "$TEST_DIR/functions"
{
    printf '%s\n' '' '192.0.2.1' '000.001.002.003/32' '255.255.255.255/0' \
        '192.0.2.1/32' '192.0.2.1/32' '192.0.2.1/00' '192.0.2.1/033' \
        '192.0.2.1/33' '256.0.0.1/24' '0000.0.0.1/24' '192.0.2.1/24/1' \
        ' 192.0.2.1/24' '192.0.2.1/24 ' '2001:db8::/32' '192.0.2.1|tag'
    printf '192.0.2.1/24\r\n'
    awk 'BEGIN {
        n=split("0 9 10 99 100 199 200 249 250 255 256", octets)
        for (i=1; i<=n; i++) for (p=0; p<=35; p++) printf "%s.0.2.1/%d\n", octets[i], p
    }'
} | sort -u > "$TEST_DIR/auto-input"
while IFS= read -r row; do
    if is_valid_ipv4_cidr "$row"; then printf '%s\n' "$row"; fi
done < "$TEST_DIR/auto-input" > "$TEST_DIR/auto-expected"
filter_auto_fakeip_entries < "$TEST_DIR/auto-input" > "$TEST_DIR/auto-actual"
cmp "$TEST_DIR/auto-expected" "$TEST_DIR/auto-actual"

for fake_ip_filter_mode in blacklist whitelist rule ""; do
    for count in 0 1 500 501 1201; do
        awk -v n="$count" 'BEGIN { for (i=0; i<n; i++) printf "10.%d.%d.0/24\n", int(i/256), i%256 }' > "$FAKEIP_WHITELIST_IPS_FILE"
        : > "$nft_rebuild_batch"
        populate
        if [ -z "$fake_ip_filter_mode" ]; then [ ! -s "$nft_rebuild_batch" ]; continue; fi
        [ "$(wc -l < "$nft_rebuild_batch")" -eq $(((count + 499) / 500)) ]
        sed 's/^add element inet clash fakeip_whitelist { //; s/ }$//' "$nft_rebuild_batch" | tr ',' '\n' > "$TEST_DIR/actual"
        cmp "$FAKEIP_WHITELIST_IPS_FILE" "$TEST_DIR/actual"
    done
done
# Failed reads keep the previous snapshot and clean the staging file.
read_fakeip_whitelist_entries() { echo partial; return 1; }
cp "$FAKEIP_WHITELIST_IPS_FILE" "$TEST_DIR/previous"
if stage_fakeip_whitelist_entries; then exit 1; fi
cmp "$FAKEIP_WHITELIST_IPS_FILE" "$TEST_DIR/previous"
[ ! -e "${FAKEIP_WHITELIST_IPS_FILE}.tmp.$$" ]
read_fakeip_whitelist_entries() { [ ! -f "$FAKEIP_WHITELIST_FILE" ] || cat "$FAKEIP_WHITELIST_FILE"; }
printf '%s\n' '192.0.2.0/24' > "$FAKEIP_WHITELIST_FILE"
stage_fakeip_whitelist_entries
[ "$(cat "$FAKEIP_WHITELIST_IPS_FILE")" = 192.0.2.0/24 ]
[ "$grouped_whitelist_input" = "$FAKEIP_WHITELIST_IPS_FILE" ]
# Refresh metadata from older versions once and preserve the borrowed path
# on subsequent hits without reopening the staged source.
fakeip_whitelist_source_key > "${FAKEIP_WHITELIST_IPS_FILE}.source-key"
stage_fakeip_whitelist_entries
[ "$grouped_whitelist_input" = "$FAKEIP_WHITELIST_IPS_FILE" ]
read_fakeip_whitelist_entries() { return 1; }
stage_fakeip_whitelist_entries
[ "$grouped_whitelist_input" = "$FAKEIP_WHITELIST_IPS_FILE" ]
printf '%s\n' '198.51.100.0/24' > "$FAKEIP_WHITELIST_FILE"
if stage_fakeip_whitelist_entries; then exit 1; fi
[ "$(cat "$FAKEIP_WHITELIST_IPS_FILE")" = 192.0.2.0/24 ]
[ -z "$grouped_whitelist_input" ]
read_fakeip_whitelist_entries() { cat "$FAKEIP_WHITELIST_FILE"; : > "$FAKEIP_WHITELIST_FILE"; }
if stage_fakeip_whitelist_entries; then exit 1; fi
[ "$(cat "$FAKEIP_WHITELIST_IPS_FILE")" = 192.0.2.0/24 ]
read_fakeip_whitelist_entries() { [ ! -f "$FAKEIP_WHITELIST_FILE" ] || cat "$FAKEIP_WHITELIST_FILE"; }
stage_fakeip_whitelist_entries
[ ! -s "$FAKEIP_WHITELIST_IPS_FILE" ]
rm -f "$FAKEIP_WHITELIST_FILE"
stage_fakeip_whitelist_entries
[ ! -s "$FAKEIP_WHITELIST_IPS_FILE" ]
printf '%s\n' '198.51.100.0/24' '192.0.2.0/24' '198.51.100.0/24' > "$FAKEIP_WHITELIST_FILE"
digest=$(LC_ALL=C sort -u "$FAKEIP_WHITELIST_FILE" | sha256sum)
sort() {
    if [ "$1" = -u ] && [ "${2:-}" = -o ]; then
        command sort -u "$4"
    else
        command sort "$@"
    fi
}
stage_fakeip_whitelist_entries > "$TEST_DIR/stdout"
[ ! -s "$TEST_DIR/stdout" ]
printf '%s\n' '192.0.2.0/24' '198.51.100.0/24' | cmp - "$FAKEIP_WHITELIST_IPS_FILE"
[ -z "$grouped_whitelist_input" ]
stage_fakeip_whitelist_entries
[ -z "$grouped_whitelist_input" ]
[ "$(fakeip_whitelist_digest)" = "${digest%% *}" ]
printf '%s\n' '203.0.113.0/24' > "$FAKEIP_WHITELIST_FILE"
sort() { return 1; }
if stage_fakeip_whitelist_entries; then exit 1; fi
[ ! -e "${FAKEIP_WHITELIST_IPS_FILE}.tmp.$$.raw" ]
[ "$(fakeip_whitelist_digest)" = "${digest%% *}" ]
printf '%s\n' 'Whitelist file pipeline tests passed.'

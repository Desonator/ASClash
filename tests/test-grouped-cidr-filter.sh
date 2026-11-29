#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
awk '/^filter_valid_provider_entries\(\) \{/ { active=1 } active { print } active && /^}$/ { exit }' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" > "$work/filter"
. "$work/filter"

{
    printf '%s\n' '0.0.0.0/0' '255.255.255.255/32' '000192.0000.002.001/00032' '198.51.100.10'
    printf '\t203.0.113.0/24 \r\n'
    printf '\t192.0.2.0/24  |udp|50000  \r\n'
    printf '%s\n' '' '256.0.0.1/24' '192.0.2.1/33' '192.0.2.1/' '::1' \
        '192.0.2/24' '192.0.2.1.2/24' '192.0.+2.1/24' '192.0.2.1/-1' \
        '192.0.2.1/24/32' '192.0.2.1/24; invalid'
    printf '203.0.113.5|tcp|443'
} | filter_valid_provider_entries > "$work/output"
cat > "$work/expected" <<'EOF'
0.0.0.0/0
255.255.255.255/32
000192.0000.002.001/00032
198.51.100.10
203.0.113.0/24
EOF
printf '%s\n' '192.0.2.0/24|udp|50000  ' '203.0.113.5|tcp|443' >> "$work/expected"
cmp "$work/expected" "$work/output"
echo 'Grouped CIDR filter tests passed.'

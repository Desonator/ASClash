#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n '/^apply_nft_encrypted_dns_block() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" > "$work/function"
. "$work/function"

device_bypass_lan() { [ "${NO_LAN:-0}" = 0 ] && printf '%s\n' br-lan; }
extract_device_bypass_sources() { printf '%s\n' 192.168.1.111/32; }
warn() { printf '%s\n' "$*" >> "$work/warnings"; }
nft() { printf '%s\n' "$*" >> "$work/nft"; }

BLOCK_ENCRYPTED_DNS=false
apply_nft_encrypted_dns_block
[ ! -e "$work/nft" ]
BLOCK_ENCRYPTED_DNS=true
NO_LAN=1 apply_nft_encrypted_dns_block
[ -s "$work/warnings" ] && [ ! -e "$work/nft" ]
apply_nft_encrypted_dns_block
cat > "$work/expected" <<'EOF'
add chain inet clash encrypted_dns_block { type filter hook prerouting priority -151; policy accept; }
add rule inet clash encrypted_dns_block iifname br-lan ip saddr 192.168.1.111/32 return
add rule inet clash encrypted_dns_block iifname br-lan meta nfproto ipv4 fib daddr type unicast tcp dport 853 counter drop
add rule inet clash encrypted_dns_block iifname br-lan meta nfproto ipv4 fib daddr type unicast udp dport 853 counter drop
EOF
cmp "$work/expected" "$work/nft"
nft() { return 1; }
if apply_nft_encrypted_dns_block; then
    echo 'Firewall staging failure was ignored' >&2
    exit 1
fi
echo 'DoT/DoQ scope, DIRECT exclusion and staging failure checks passed.'

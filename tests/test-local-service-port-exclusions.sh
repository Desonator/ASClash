#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n -e '/^apply_nft_clash_exclusions_mangle() {/,/^}/p' -e '/^apply_nft_output_rules() {/,/^}/p' \
    -e '/^apply_nft_clash_exclusions_output() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" > "$work/functions"
. "$work/functions"
nft() { printf '%s\n' "$*"; }
msg() { :; }
apply_nft_interface_exclusion_output() { :; }
is_ipcidr_whitelist_mode() { return 1; }
TPROXY_PORT=17999
REDIRECT_PORT=17893
MARK_CLASH_ROUTING=2
MARK_TPROXY=1
MARK_TUN_UDP=3
PROXY_MODE=redirect_tproxy
RESERVED_NETWORKS=
apply_nft_clash_exclusions_mangle > "$work/rules"
apply_nft_output_rules '' '' '198.18.0.0/15' >> "$work/rules"
for proto in tcp udp; do
    grep -Fxq "add rule inet clash CLASH_MARK fib daddr type local $proto dport {7890, 7891, 7892, 7893, 7894} return" "$work/rules"
    grep -Fxq "add rule inet clash CLASH_MARK fib daddr type local $proto dport 17999 return" "$work/rules"
done
for chain in CLASH_MARK output; do
    grep -Fxq "add rule inet clash $chain fib daddr type local tcp dport 17893 return" "$work/rules"
done
! grep -E 'inet clash (CLASH_MARK|output) (tcp|udp) dport' "$work/rules"
grep -Fxq 'add rule inet clash output meta skuid 0 return' "$work/rules"
printf '%s\n' 'Service destination-port exemptions are local-only; own-process exemption is preserved.'

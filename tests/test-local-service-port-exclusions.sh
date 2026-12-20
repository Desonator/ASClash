#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n -e '/^apply_nft_output_rules() {/,/^}/p' \
    -e '/^apply_nft_clash_exclusions_output() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" > "$work/functions"
. "$work/functions"
nft() { printf '%s\n' "$*"; }
msg() { :; }
apply_nft_interface_exclusion_output() { :; }
is_ipcidr_whitelist_mode() { return 1; }
TPROXY_PORT=17999
MARK_CLASH_ROUTING=2
MARK_TPROXY=1
MARK_TUN_UDP=3
PROXY_MODE=redirect_tproxy
RESERVED_NETWORKS=
apply_nft_output_rules '' '' '198.18.0.0/15' > "$work/rules"
awk '
    /inet clash output fib daddr type local return$/ { local_return=NR }
    /meta mark set/ && !first_mark { first_mark=NR }
    END { exit !(local_return && first_mark && local_return < first_mark) }
' "$work/rules"
grep -Fxq 'add rule inet clash output meta skuid 0 return' "$work/rules"
printf '%s\n' 'Local destinations return before output marking; own-process exemption is preserved.'

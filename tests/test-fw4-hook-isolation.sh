#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="${RULES_SCRIPT:-$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules}"
for f in write_firewall_hook_file sync_legacy_firewall_reload_hooks install_firewall_reload_hook remove_firewall_reload_hook; do
    sed -n "/^$f() {/,/^}/p" "$rules"
done | sed "s@/var/etc/@$work/@g; s@mkdir -p /var/etc@mkdir -p $work@; s@-d /var/etc@-d $work@" > "$work/functions"
. "$work/functions"

# Model a different process's unconfirmed offload trial and a LuCI draft.
# Failure is observable even if the hook ignores individual UCI errors.
printf '%s\n' 'firewall.@defaults[0].flow_offloading_hw=1' 'firewall.lan.input=DROP' > "$work/pending"
cp "$work/pending" "$work/pending-reference"
printf '%s\n' 'firewall.@defaults[0].flow_offloading_hw=0' > "$work/committed"
cp "$work/committed" "$work/committed-reference"
: > "$work/uci-writes"
auto=1
uci() {
    [ "$1" != -q ] || shift
    case "$1" in
        get)
            case "$2" in
                'firewall.@defaults[0].auto_includes') printf '%s\n' "$auto" ;;
                firewall.asclash) printf '%s\n' include ;;
                firewall.asclash.path) printf '%s\n' "$work/asclash.include" ;;
                firewall.asclash.enabled|firewall.asclash.fw4_compatible) printf '%s\n' 1 ;;
                *) return 1 ;;
            esac
            ;;
        *)
            printf '%s\n' "$*" >> "$work/uci-writes"
            if [ "$1" = commit ]; then
                cp "$work/pending" "$work/committed"
                : > "$work/pending"
            fi
            ;;
    esac
}
remove_firewall_reload_hook
if [ -s "$work/uci-writes" ]; then
    echo 'ASClash wrote shared firewall staging during stop' >&2
    exit 1
fi
install_firewall_reload_hook
test -s "$work/asclash-tun-forward.nft"
if grep -q repair_forward_rules "$work/asclash.include"; then exit 1; fi
cmp "$work/pending" "$work/pending-reference"
cmp "$work/committed" "$work/committed-reference"
test ! -s "$work/uci-writes"

# Feed the packaged ruleset-post fragment to real nftables with the fw4
# input and forward chains. A reload must restore exactly the TUN rules.
mkdir "$work/nft"
sed "s@/var/etc/@$work/nft/@" \
    "$root/luci-app-asclash/rootfs/usr/share/nftables.d/ruleset-post/90-asclash-tun.nft" > "$work/fragment"
cat > "$work/reload" <<EOF
table inet fw4
flush table inet fw4
table inet fw4 {
    chain input { type filter hook input priority filter; policy drop; }
    chain forward { type filter hook forward priority filter; policy drop; }
}
include "$work/fragment"
EOF
unshare -Urn sh -eu -c '
    work=$1
    nft -f "$work/reload"
    if nft list table inet fw4 | grep -Fq asclash-fwd; then exit 1; fi
    cp "$work/asclash-tun-forward.nft" "$work/nft/"
    nft -f "$work/reload"
    nft -f "$work/reload"
    [ "$(nft list chain inet fw4 input | grep -Fc asclash-fwd)" -eq 1 ]
    [ "$(nft list chain inet fw4 forward | grep -Fc asclash-fwd)" -eq 2 ]
    rm "$work/nft/asclash-tun-forward.nft"
    nft -f "$work/reload"
    if nft list table inet fw4 | grep -Fq asclash-fwd; then exit 1; fi
' sh "$work"

# Respect auto_includes=0, reusing the old hook without rewriting UCI.
auto=0
install_firewall_reload_hook
test ! -e "$work/asclash-tun-forward.nft"
grep -Fq 'repair_forward_rules reload' "$work/asclash.include"
remove_firewall_reload_hook
if grep -q repair_forward_rules "$work/asclash.include"; then exit 1; fi
test ! -s "$work/uci-writes"
cmp "$work/pending" "$work/pending-reference"
cmp "$work/committed" "$work/committed-reference"
echo 'fw4 reload and stop preserve TUN forwarding policy, offload trial, and pending UCI edits.'

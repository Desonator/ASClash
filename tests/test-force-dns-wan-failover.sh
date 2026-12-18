#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
for f in get_wan_interface get_excluded_interfaces apply_nft_force_dns_redirect \
    force_dns_wan_devices force_dns_known_wan_devices force_dns_wan_rules \
    refresh_force_dns_wan_unlocked; do
    sed -n "/^$f() {/,/^}/p" "$rules"
done > "$work/functions"

unshare -Urn sh -eu -c '
    . "$1/functions"
    uci() { printf "%s\n" 53; }
    msg() { :; }
    MODE=exclude FORCE_DNS_REDIRECT=true AUTO_DETECT_WAN=true
    DETECTED_WAN=wan-old EXCLUDED_INTERFACES=guest-excluded
    ip link set lo up
    for dev in wan-old wan-backup wan-new; do
        ip link add "$dev" type dummy
        ip link set "$dev" up
    done
    ip route add default dev wan-old metric 10
    ip route add default dev wan-backup metric 200
    nft add table inet clash
    apply_nft_force_dns_redirect
    # Initial policy excludes both WANs before any forced redirect.
    assert_guard() {
        guard=$(nft -s list chain inet clash dns_wan_guard)
        for dev in "$@"; do
            [ "$(printf "%s\n" "$guard" | grep -Fc "iifname \"$dev\"")" -eq 2 ]
        done
    }
    assert_guard wan-old wan-backup
    nft -s list chain inet clash dns_redirect > "$1/rules-before"
    grep -Fq "jump dns_wan_guard" "$1/rules-before"
    grep -Fq "iifname \"guest-excluded\"" "$1/rules-before"

    # Make a previously unknown uplink the default, retaining the two
    # earlier exclusions even during a period with no usable route.
    ip link set wan-old down
    ip route add default dev wan-new metric 5
    test "$(get_wan_interface true)" = wan-new
    nft() {
        if [ "$1" = -f ]; then
            { cat; printf "%s\n" "delete set inet clash nonexistent_fixture"; } | command nft "$@"
        else
            command nft "$@"
        fi
    }
    if refresh_force_dns_wan_unlocked 2>/dev/null; then exit 1; fi
    if command nft -s list chain inet clash dns_wan_guard | grep -Fq wan-new; then exit 1; fi
    unset -f nft
    refresh_force_dns_wan_unlocked
    assert_guard wan-old wan-backup wan-new
    ip route flush table main default
    refresh_force_dns_wan_unlocked
    # No batch is submitted again for unchanged existing WAN interfaces.
    ip route add default dev wan-new metric 5
    nft() {
        if [ "$1" = -f ]; then echo "unexpected nft mutation" >&2; exit 1; fi
        command nft "$@"
    }
    refresh_force_dns_wan_unlocked
    assert_guard wan-old wan-backup wan-new
    nft -s list chain inet clash dns_redirect > "$1/rules-after"
    cmp "$1/rules-before" "$1/rules-after"
' sh "$work"
printf '%s\n' 'Forced DNS WAN exclusions passed for primary, standby, failover, atomic rollback and an unchanged policy.'

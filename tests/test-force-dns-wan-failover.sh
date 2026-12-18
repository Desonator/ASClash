#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
for f in get_wan_interface get_excluded_interfaces apply_nft_force_dns_redirect \
    force_dns_wan_devices force_dns_known_wan_devices force_dns_confirmed_lan_device force_dns_wan_exclusions force_dns_wan_rules \
    refresh_force_dns_wan_unlocked; do
    sed -n "/^$f() {/,/^}/p" "$rules"
done > "$work/functions"

unshare -Urn sh -eu -c '
    . "$1/functions"
    uci() { printf "%s\n" 53; }
    ubus() {
        [ "$*" = "call network.interface dump" ] && [ "${lan_known:-false}" = true ]
    }
    jsonfilter() {
        cat >/dev/null
        case "$2" in
            *.up) printf "%s\n" true ;;
            *.l3_device) printf "%s\n" wan-old ;;
            *.interface) printf "%s\n" "${lan_roles:-lan}" ;;
            *) return 1 ;;
        esac
    }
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

    # An old WAN still registered to another logical network, or with
    # any IPv4 default route, remains protected even if LAN shares it.
    lan_known=true
    lan_roles=$(printf "%s\n" lan standby)
    refresh_force_dns_wan_unlocked
    assert_guard wan-old
    unset lan_roles
    ip link set wan-old up
    ip route add default dev wan-old metric 900
    refresh_force_dns_wan_unlocked
    assert_guard wan-old
    ip route flush table main default
    refresh_force_dns_wan_unlocked
    assert_guard wan-old
    ip route add default dev wan-new metric 5

    # Confirmed LAN reassignment. A failed nft transaction must keep all
    # guards intact, then the successful refresh retires just the old WAN.
    nft() {
        if [ "$1" = -f ]; then
            { cat; printf "%s\n" "delete set inet clash nonexistent_fixture"; } | command nft "$@"
        else
            command nft "$@"
        fi
    }
    if refresh_force_dns_wan_unlocked 2>/dev/null; then exit 1; fi
    assert_guard wan-old wan-backup wan-new
    unset -f nft
    nft -s list chain inet clash dns_wan_guard > "$1/old-guard"
    refresh_force_dns_wan_unlocked
    assert_guard wan-backup wan-new
    if force_dns_known_wan_devices | grep -Fxq wan-old; then exit 1; fi
    nft -s list chain inet clash dns_redirect | cmp - "$1/rules-before"

    # A staged rebuild still reads the previous live chain until commit.
    MODE=explicit
    get_included_interfaces() { printf "%s\n" wan-old; }
    old_guard="$1/old-guard"
    nft delete table inet clash
    nft add table inet clash
    nft() {
        if [ "$*" = "-s list chain inet clash dns_wan_guard" ]; then cat "$old_guard"
        else command nft "$@"; fi
    }
    apply_nft_force_dns_redirect
    unset -f nft
    if force_dns_known_wan_devices | grep -Fxq wan-old; then exit 1; fi
    assert_guard wan-backup wan-new
    nft -s list chain inet clash dns_redirect | grep -F "iifname \"wan-old\"" | grep -Fq "redirect"
' sh "$work"
printf '%s\n' 'Forced DNS WAN exclusions passed for failover, atomic rollback and confirmed LAN reassignment.'

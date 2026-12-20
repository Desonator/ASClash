#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
for f in get_wan_interface get_auto_wan_interfaces get_excluded_interfaces apply_nft_interface_exclusion_mangle apply_nft_interface_exclusion_output apply_nft_force_dns_redirect \
    read_live_wan_policy force_dns_wan_devices force_dns_known_wan_devices force_dns_confirmed_lan_device force_dns_wan_exclusions force_dns_wan_rules \
    refresh_force_dns_wan_unlocked; do
    sed -n "/^$f() {/,/^}/p" "$rules"
done | sed "s@/opt/clash/lib/asclash-dns-listener.sh@$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh@" > "$work/functions"

unshare -Urn sh -eu -c '
    . "$1/functions"
    uci() {
        case "$*" in
            "get network.wan.device") printf "%s\n" wan-configured ;;
            "get dhcp.@dnsmasq[0].port"|"-q get dhcp.@dnsmasq[0].port")
                [ "${fail_port_read:-false}" = false ] && [ -n "${fixture_port:-}" ] || return 1
                printf "%s\n" "$fixture_port"
                ;;
            "-q show dhcp.@dnsmasq[0]")
                [ "${fail_section_read:-false}" = false ] || return 1
                printf "%s\n" "dhcp.cfg0001=dnsmasq"
                if [ -n "${fixture_port:-}" ]; then
                    printf "%s\n" "dhcp.cfg0001.port=$fixture_port"
                fi
                ;;
            *) printf "%s\n" 53 ;;
        esac
    }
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
    warn() { :; }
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
    expected_excluded=$(printf "%s\n" guest-excluded wan-backup wan-old)
    if [ "$(get_excluded_interfaces)" != "$expected_excluded" ]; then
        echo "General interception did not exclude both WAN uplinks" >&2
        exit 1
    fi

    # Exercise general interception independently of the forced DNS guard.
    ip route flush table main default
    ip -4 addr add 192.0.2.2/24 dev wan-old
    ip -4 addr add 198.51.100.2/24 dev wan-backup
    ip route add default nexthop via 192.0.2.1 dev wan-old weight 1 nexthop via 198.51.100.1 dev wan-backup weight 1
    test "$(get_excluded_interfaces)" = "$expected_excluded"
    test "$(AUTO_DETECT_WAN=false get_excluded_interfaces)" = guest-excluded
    nft add chain inet clash mangle
    nft add chain inet clash output
    apply_nft_interface_exclusion_mangle "$(get_excluded_interfaces)"
    apply_nft_interface_exclusion_output "$(get_excluded_interfaces)"
    for dev in wan-old wan-backup guest-excluded; do
        nft -s list chain inet clash mangle | grep -Fq "iifname \"$dev\" return"
        nft -s list chain inet clash output | grep -Fq "oifname \"$dev\" return"
    done
    ip route flush table main default
    test "$(DETECTED_WAN= get_excluded_interfaces)" = "$(printf "%s\n" guest-excluded wan-configured)"
    ip route add default dev wan-old metric 10
    ip route add default dev wan-backup metric 200
    if fixture_port=5353 fail_port_read=true apply_nft_force_dns_redirect; then
        echo "Failed UCI port read unexpectedly enabled forced DNS" >&2
        exit 1
    fi
    if fail_section_read=true apply_nft_force_dns_redirect; then
        echo "Unreadable UCI section unexpectedly enabled forced DNS" >&2
        exit 1
    fi
    fixture_port=5353 apply_nft_force_dns_redirect
    fixture_port=0 apply_nft_force_dns_redirect
    if nft list chain inet clash dns_redirect >/dev/null 2>&1; then
        echo "Unexpected DNS redirect when port 53 was not confirmed" >&2
        exit 1
    fi
    # A readable section without an explicit port selects the default.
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
    for proto in udp tcp; do
        grep -F "iifname \"guest-excluded\"" "$1/rules-before" | grep -Fq "$proto dport 53 counter return"
    done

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
    nft -a -s list chain inet clash dns_wan_guard | grep -F "iifname \"wan-backup\"" > "$1/backup-before"
    nft add rule inet clash dns_wan_guard counter comment fixture-custom
    nft() {
        if [ "$1" = -f ]; then
            command nft add rule inet clash dns_wan_guard counter comment fixture-late || return 1
        fi
        command nft "$@"
    }
    refresh_force_dns_wan_unlocked
    unset -f nft
    assert_guard wan-backup wan-new
    for fixture in fixture-custom fixture-late; do
        if ! nft -s list chain inet clash dns_wan_guard | grep -Fq "$fixture"; then
            echo "DNS WAN refresh erased $fixture" >&2
            exit 1
        fi
    done
    nft -a -s list chain inet clash dns_wan_guard | grep -F "iifname \"wan-backup\"" | cmp - "$1/backup-before"
    if force_dns_known_wan_devices | grep -Fxq wan-old; then exit 1; fi
    if nft -s list chain inet clash dns_redirect | grep -Fq "iifname \"wan-old\""; then
        echo "The reassigned LAN still bypasses forced DNS through a static WAN rule" >&2
        exit 1
    fi
    nft -s list chain inet clash dns_redirect | cmp - "$1/rules-before"
    udp_handle=$(nft -a -s list chain inet clash dns_wan_guard |
        awk "/iifname \"wan-new\" .*udp dport 53/ { print \$NF }")
    tcp_before=$(nft -a -s list chain inet clash dns_wan_guard | grep -F "iifname \"wan-new\"" | grep -F "tcp dport 53")
    nft delete rule inet clash dns_wan_guard handle "$udp_handle"
    refresh_force_dns_wan_unlocked
    assert_guard wan-new
    nft -a -s list chain inet clash dns_wan_guard | grep -Fxq "$tcp_before"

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

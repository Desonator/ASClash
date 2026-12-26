#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
sed -n '/^get_wan_interface() {/,/^}/p' "$rules" > "$work/function"
. "$work/function"

msg() { :; }
ip() {
    # Also accept the previous invocation so the negative PPPoE fixture
    # detects the route-selection bug, not just a difference in arguments.
    case "$*" in
        '-4 route show default'|'route show default')
            printf '%s\n' "$fixture_routes"
            [ "${fixture_route_error:-false}" = false ]
            ;;
        *) return 1 ;;
    esac
}
uci() {
    [ "$*" = 'get network.wan.device' ] || return 1
    printf '%s\n' wan-configured
}
expect() {
    expected=$1
    shift
    actual=$(get_wan_interface "$@")
    [ "$actual" = "$expected" ] ||
        { printf 'expected WAN <%s>, got <%s>\n' "$expected" "$actual" >&2; exit 1; }
}

AUTO_DETECT_WAN=true
DETECTED_WAN=
fixture_routes='default via 192.0.2.1 dev wan-backup metric 200
default dev pppoe-wan scope link metric 10'
expect pppoe-wan
DETECTED_WAN=lo
fixture_route_error=true expect lo
DETECTED_WAN=

# An existing cached interface is only a fallback, even during failover.
DETECTED_WAN=lo
expect pppoe-wan
fixture_routes='default dev pppoe-wan scope link metric 10 linkdown
default dev wan-dead metric 5 dead
default via 192.0.2.1 dev wan-backup metric 200'
expect wan-backup

# Missing metric has the usual priority 0; device need not be field 5.
fixture_routes='default via 192.0.2.1 dev wan-backup metric 200
default dev pppoe-wan proto static scope link'
expect pppoe-wan

AUTO_DETECT_WAN=false
expect ''
expect pppoe-wan true
AUTO_DETECT_WAN=true

# Cold start retains hints, without selecting an inactive route as primary.
fixture_routes='default dev pppoe-wan linkdown'
expect lo
DETECTED_WAN=
expect wan-configured
mkdir -p "$work/net/br-old" "$work/net/br-live" "$work/net/br-configured"
sed -n '/^get_lan_interface() {/,/^}/p' "$rules" |
    sed "s@/sys/class/net/@$work/net/@g" > "$work/lan"
. "$work/lan"
AUTO_DETECT_LAN=true DETECTED_LAN=br-old
ubus() { [ "$*" = 'call network.interface.lan status' ] || return 1; printf '%s\n' "$live"; }
jsonfilter() { [ "$*" = '-e @.l3_device' ] || return 1; cat; }
uci() { [ "$*" = 'get network.lan.device' ] || return 1; printf '%s\n' "$configured"; }
live=br-live configured=br-configured
[ "$(get_lan_interface)" = br-live ]
live=missing
[ "$(get_lan_interface)" = br-configured ]
configured=
[ "$(get_lan_interface)" = br-old ]
AUTO_DETECT_LAN=false
[ -z "$(get_lan_interface)" ]
printf '%s\n' 'WAN selection: PPPoE, metrics, failover and cold-boot fallback passed.'

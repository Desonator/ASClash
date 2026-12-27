#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n '/^fakeip_block_status() {/,/^}/p; /^client_route_lookup() {/,/^}/p; /^client_route_status() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" > "$work/functions"
. "$work/functions"
MARK_TPROXY=0x0001 MARK_TUN_UDP=0x0003
active_nft_proxy_mode() { echo "$fixture_mode"; }
get_lan_interface() { echo br-lan; }
nft() {
    case "$*" in
        '-t list chain inet clash CLASH_MARK') echo 'comment "asclash-fake-ip:198.18.0.1/16|rule"' ;;
        '-t list chain inet clash mangle')
            echo 'iifname "br-lan" jump device_bypass'
            echo 'iifname "br-lan" jump CLASH_MARK' ;;
        'list chain inet clash device_bypass') echo 'ip saddr 192.168.8.2 counter packets 0 bytes 0 accept' ;;
        'list chain inet clash fakeip_guard') echo 'counter packets 0 bytes 0 drop comment "asclash-fakeip-blocked"' ;;
        *) return 1 ;;
    esac
}
ip() {
    case "$*" in
        '-o -4 addr show') echo '8: clash-tun inet 198.18.0.1/16' ;;
        '-4 neigh show dev br-lan')
            echo '192.168.8.2 lladdr 02:00:00:00:00:02 REACHABLE'
            [ "$neighbour" = yes ] || return 0
            echo '192.168.8.3 lladdr 02:00:00:00:00:03 STALE' ;;
        '-4 route get 198.18.0.2 from 192.168.8.3 iif br-lan mark '*)
            case "$outcome" in
                unsupported) return 1 ;;
                local) echo 'local 198.18.0.2 dev lo table local' ;;
                conflict) echo '198.18.0.2 dev wan table 122' ;;
                ok)
                    case "$fixture_mode:${10}" in
                        mixed:0x0003|tun:0x0001|redirect_tun:0x0003) echo '198.18.0.2 dev clash-tun' ;;
                        *) echo 'local 198.18.0.2 dev lo' ;;
                    esac ;;
            esac ;;
        *) return 1 ;;
    esac
}
neighbour=yes
for fixture_mode in tproxy tun mixed redirect_tun redirect_tproxy; do
    for outcome in ok conflict unsupported local; do
        case "$outcome" in unsupported|local) state=unknown ;; *) state=$outcome ;; esac
        expected='blocked|0'
        case "$fixture_mode" in redirect_*) ;; *) expected="$expected
mark1|$state" ;; esac
        case "$fixture_mode" in mixed|redirect_*) expected="$expected
mark3|$state" ;; esac
        actual=$(client_route_status)
        [ "$actual" = "$expected" ] || { echo "$fixture_mode $outcome: $actual" >&2; exit 1; }
    done
done
neighbour=no
[ "$(client_route_status)" = 'blocked|0' ]
nft() {
    [ "$*" = "list chain inet clash fakeip_guard" ] || return 1
    printf '%s\n' 'iif != 0 counter packets 3 bytes 180 drop comment "asclash-fakeip-blocked-lan"'
    [ "$partial" = yes ] || printf '%s\n' 'counter packets 7 bytes 380 drop comment "asclash-fakeip-blocked-router"'
}
partial=no
[ "$(fakeip_block_status)" = 'blocked|10
blocked-lan|3
blocked-router|7' ]
partial=yes
if fakeip_block_status; then exit 1; fi
echo 'LAN route lookup excludes DIRECT clients and local destinations and handles all five modes.'

#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n '/^restart_reuse_tun_guard() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" > "$work/guard"
. "$work/guard"
TABLE_TPROXY=100
TABLE_TUN_UDP=102
SETTINGS_FILE="$work/settings"
printf '%s\n' PROXY_MODE=mixed > "$SETTINGS_FILE"
validate_policy_routing_state() { [ "${ROUTING_OK:-false}" = true ]; }
ip() {
    case "$*" in
        'route replace unreachable default table 102 metric 42760') touch "$work/guard-installed" ;;
        'route del unreachable default table 102 metric 42760')
            [ "${DELETE_FAILS:-false}" = false ] && [ -f "$work/guard-installed" ] || return 1
            rm "$work/guard-installed" ;;
        'route show table 102')
            [ "${READ_FAILS:-false}" = false ] || return 1
            printf '%s\n' 'default dev clash-tun scope link'
            if [ -f "$work/guard-installed" ]; then
                printf '%s\n' 'unreachable default metric 42760'
            fi ;;
        *) return 2 ;;
    esac
}

ROUTING_OK=true restart_reuse_tun_guard hold
[ -f "$work/guard-installed" ]
if restart_reuse_tun_guard release; then exit 1; fi
[ -f "$work/guard-installed" ]
if DELETE_FAILS=true restart_reuse_tun_guard abort; then exit 1; fi
[ -f "$work/guard-installed" ]
restart_reuse_tun_guard abort
[ ! -e "$work/guard-installed" ]
restart_reuse_tun_guard abort
if READ_FAILS=true restart_reuse_tun_guard abort; then exit 1; fi
echo 'Aborted TUN restart removes only the temporary route, including on degraded routing.'

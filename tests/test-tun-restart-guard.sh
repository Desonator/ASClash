#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n -e '/^TUN_RESTART_GUARD_PROTOCOL=/p' -e '/^TUN_FAIL_CLOSED_METRIC=/p' \
    -e '/^restart_tun_guard_tables() {/,/^}/p' -e '/^tun_guard_tables() {/,/^}/p' -e '/^tun_fail_closed_guard_present() {/,/^}/p' -e '/^ensure_tun_fail_closed_guard() {/,/^}/p' \
    -e '/^restart_reuse_tun_guard() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" > "$work/guard"
. "$work/guard"
TABLE_TPROXY=100
TABLE_TUN_UDP=102
SETTINGS_FILE="$work/settings"
printf '%s\n' PROXY_MODE=mixed > "$SETTINGS_FILE"
validate_policy_routing_state() { [ "${ROUTING_OK:-false}" = true ]; }
active_nft_proxy_mode() { printf '%s\n' mixed; }
tun_route_fallback_unlocked() { [ "${FALLBACK_FAILS:-false}" = false ]; }
ip() {
    case "$*" in
        "-4 route add unreachable default table 102 metric 42760 proto $TUN_RESTART_GUARD_PROTOCOL")
            touch "$work/guard-installed" ;;
        "-4 route del unreachable default table 102 metric 42760 proto $TUN_RESTART_GUARD_PROTOCOL")
            [ "${DELETE_FAILS:-false}" = false ] && [ -f "$work/guard-installed" ] || return 1
            rm "$work/guard-installed" ;;
        "-4 route show table all proto $TUN_RESTART_GUARD_PROTOCOL")
            [ "${READ_FAILS:-false}" = false ] || return 1
            if [ -f "$work/guard-installed" ]; then
                printf 'unreachable default table 102 proto %s metric 42760\n' "$TUN_RESTART_GUARD_PROTOCOL"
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
if FALLBACK_FAILS=true restart_reuse_tun_guard abort; then exit 1; fi
[ -f "$work/guard-installed" ]
restart_reuse_tun_guard abort
[ ! -e "$work/guard-installed" ]
restart_reuse_tun_guard abort
if READ_FAILS=true restart_reuse_tun_guard abort; then exit 1; fi
sed -n -e '/^active_nft_proxy_mode() {/,/^}/p' \
    -e '/^tun_route_fallback_unlocked() {/,/^}/p' \
    -e '/^validate_policy_routing_state() {/,/^}/p' \
    -e '/^policy_route_exists() {/,/^}/p' \
    -e '/^policy_rule_exists() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" >> "$work/guard"
printf '%s\n' PROXY_MODE=redirect_tun > "$SETTINGS_FILE"
unshare -Urn sh -eu -c '
    . "$1/guard"
    SETTINGS_FILE="$1/settings"
    msg() { :; }
    warn() { printf "%s\n" "$*" >&2; }
    TABLE_TPROXY=100 TABLE_TUN_UDP=101 PREF_TPROXY=1000 PREF_TUN_UDP=1001
    MARK_TPROXY=0x1 MARK_TUN_UDP=0x3
    nft add table inet clash
    nft add chain inet clash proxy "{ type filter hook prerouting priority -100; policy accept; }"
    nft add chain inet clash tcp_redirect_prerouting "{ type nat hook prerouting priority -99; policy accept; }"
    ip link set lo up
    ip link add wan-test type dummy
    ip link set wan-test up
    ip route add default dev wan-test
    ip rule add pref 1001 fwmark 0x3 table 101
    ip rule add pref 1400 fwmark 0x42 table 100
    ip route add local default dev lo table 100

    bring_up_tun() {
        ip link add clash-tun type dummy
        ip link set clash-tun up
        ip route replace default dev clash-tun table 101
        ensure_tun_fail_closed_guard 101
        restart_reuse_tun_guard hold
    }

    for remove_event in first queued; do
        printf "%s\n" PROXY_MODE=redirect_tun > "$SETTINGS_FILE"
        bring_up_tun
        printf "%s\n" PROXY_MODE=tproxy > "$SETTINGS_FILE"
        ip link del clash-tun
        if [ "$remove_event" = first ]; then
            tun_route_fallback_unlocked
            ip route show table 101 | grep -Eq "^unreachable default[[:space:]]*$"
        fi
        restart_reuse_tun_guard abort
        [ -z "$(restart_tun_guard_tables)" ]
        ip route show table 101 | grep -Eq "^unreachable default[[:space:]]*$"
        if ip route get 198.51.100.19 mark 0x3 2>/dev/null; then
            echo "Marked traffic escaped through the main table after abort" >&2
            exit 1
        fi
    done

    bring_up_tun
    restart_reuse_tun_guard release
    if ip route show table 101 | grep -Fq "metric 42760"; then exit 1; fi
    ip route get 203.0.113.14 mark 0x42 | grep -Fq "dev lo table 100"

    ip -4 route add default dev wan-test table 101 metric 42760
    if restart_reuse_tun_guard hold 2>/dev/null; then exit 1; fi
    [ -z "$(restart_tun_guard_tables)" ]
    restart_reuse_tun_guard abort
    ip -4 route show table 101 | grep -Eq "^default dev wan-test .*metric 42760"
' sh "$work"
echo 'TUN restart tracks the installed guard across settings changes and preserves foreign routes.'

#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="${RULES_SCRIPT:-$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules}"
sed -n -e '/^TUN_RESTART_GUARD_PROTOCOL=/p' -e '/^TUN_FAIL_CLOSED_METRIC=/p' \
    -e '/^snapshot_nft_policy_routes() (/,/^)/p' "$rules" > "$work/functions"
for f in restart_tun_guard_tables tun_guard_tables tun_fail_closed_guard_present ensure_tun_fail_closed_guard \
    setup_routing_rules teardown_routing_rules restore_nft_policy_routes policy_routes_match_mode \
    tun_route_setup_unlocked tun_route_ensure_policy_state tun_route_ensure_rule validate_policy_routing_state \
    policy_rule_exists policy_route_exists; do
    sed -n "/^$f() {/,/^}/p" "$rules"
done >> "$work/functions"

for mode in tun mixed redirect_tun; do
    unshare -Urn sh -eu -c '
        . "$1/functions"
        PROXY_MODE="$2"
        MARK_TPROXY=0x1 MARK_TUN_UDP=0x3
        TABLE_TPROXY=100 TABLE_TUN_UDP=101 PREF_TPROXY=1000 PREF_TUN_UDP=1001
        msg() { :; }
        warn() { printf "%s\n" "$*" >&2; }
        pidof() { return 0; }
        setup_tun() { ip link add clash-tun type dummy; ip link set clash-tun up; }
        ip link set lo up
        ip link add uplink-test type dummy
        ip link set uplink-test up
        ip addr add 192.0.2.1/24 dev uplink-test
        ip route add default dev uplink-test
        # A routing package outside ASClash can own a separate mark and table.
        ip route add 203.0.113.0/24 dev uplink-test table 220
        ip rule add pref 1200 fwmark 0x40 table 220
        external_route() {
            ip -4 route get 203.0.113.5 mark 0x40 | grep -Fq "dev uplink-test table 220"
        }
        case "$PROXY_MODE" in tun) table=100; mark=0x1 ;; *) table=101; mark=0x3 ;; esac

        setup_tun
        setup_routing_rules
        ip -4 route get 203.0.113.5 mark "$mark" | grep -Fq "dev clash-tun table $table"
        ip -4 route get 203.0.113.5 | grep -Fq "dev uplink-test"
        external_route
        if [ "$PROXY_MODE" = mixed ]; then
            ip -4 route get 203.0.113.5 mark 0x1 | grep -Fq "dev lo table 100"
        fi
        # Explicitly do not invoke the normal remove hotplug handler.
        ip link del clash-tun
        if ip -4 route get 203.0.113.5 mark "$mark" >"$1/lookup" 2>&1; then
            printf "Marked %s packet escaped after TUN removal: %s\n" "$PROXY_MODE" "$(cat "$1/lookup")" >&2
            exit 1
        fi
        ip -4 route get 203.0.113.5 | grep -Fq "dev uplink-test"
        external_route
        setup_tun
        tun_route_setup_unlocked "$PROXY_MODE"
        validate_policy_routing_state report "$PROXY_MODE"
        # Upgrade in-place: the old live TUN route needs only one extra
        # route, without deleting or replacing any existing route/rule.
        ip -4 route del unreachable default table "$table" metric "$TUN_FAIL_CLOSED_METRIC" proto "$TUN_RESTART_GUARD_PROTOCOL"
        ip() {
            case "$*" in
                *" route del "*|*" route replace "*|*" rule add "*|*" rule del "*)
                    printf "%s\n" "unexpected in-place route mutation: $*" >&2
                    exit 1 ;;
            esac
            command ip "$@"
        }
        setup_routing_rules "$PROXY_MODE"
        unset -f ip
        validate_policy_routing_state report "$PROXY_MODE"
        snapshot_nft_policy_routes >"$1/snapshot"
        grep -Fxq "$table|fail-closed" "$1/snapshot"
        teardown_routing_rules
        [ -z "$(snapshot_nft_policy_routes)" ]
        external_route
        restore_nft_policy_routes "$1/snapshot"
        snapshot_nft_policy_routes | cmp - "$1/snapshot"
        external_route
        ip link del clash-tun
        if ip -4 route get 203.0.113.5 mark "$mark" >/dev/null 2>&1; then exit 1; fi
        teardown_routing_rules
        ip -4 route get 203.0.113.5 mark "$mark" | grep -Fq "dev uplink-test"
        external_route
        printf "%s: protects against disappearance before hotplug, restores and cleans up\n" "$PROXY_MODE"
    ' sh "$work" "$mode"
done

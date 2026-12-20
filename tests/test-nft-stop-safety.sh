#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n -e '/^stop_unlocked() {/,/^}/p' -e '/^remove_nft_delta_rollback_guard() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" > "$work/functions"
. "$work/functions"

GROUPED_REFRESH_POLICY_FILE="$work/policy"
GROUPED_FAKEIP_APPLIED_DIGEST_FILE="$work/digest"
record() { printf '%s\n' "$*" >> "$work/calls"; }
msg() { :; }
warn() { :; }
load_all_settings_once() { :; }
hash() { :; }
teardown_nft_tun_forward_rules() { record fw4-cleanup; }
snapshot_nft_policy_routes() {
    record route-snapshot
    [ "$state" != route_error ] || return 1
    printf '%s\n' '101|rule'
}
teardown_routing_rules() {
    [ "$#" -eq 1 ] && [ "$1" = '101|rule' ] || return 1
    record route-cleanup
}
remove_firewall_reload_hook() { record hook-cleanup; }
restore_bridge_nf_call() { record bridge-cleanup; }
nft() {
    case "$*" in
        "-t list tables")
            record list
            [ "$state" != read_error ] || return 1
            printf '%s\n' 'table inet fw4' 'table inet clash_other' 'table ip clash'
            case "$state" in absent|guard_only) ;; *) printf '%s\n' 'table inet clash' ;; esac
            case "$state" in guard_only|guard_error) printf '%s\n' 'table inet asclash_delta_rollback_guard' ;; esac
            ;;
        "delete table inet clash")
            record delete
            [ "$state" != delete_error ]
            ;;
        "delete table inet asclash_delta_rollback_guard")
            record delete-guard
            [ "$state" != guard_error ]
            ;;
        *) return 1 ;;
    esac
}

for state in read_error route_error delete_error absent present guard_only guard_error; do
    : > "$work/calls"
    : > "$GROUPED_REFRESH_POLICY_FILE"
    : > "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE"
    status=0
    stop_unlocked || status=$?
    case "$state" in
        read_error|route_error|delete_error|guard_error)
            [ "$status" -ne 0 ]
            [ -f "$GROUPED_REFRESH_POLICY_FILE" ]
            [ -f "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE" ]
            if grep -q cleanup "$work/calls"; then
                echo "Unexpected cleanup after $state" >&2
                exit 1
            fi
            ;;
        *)
            [ "$status" -eq 0 ]
            [ ! -e "$GROUPED_REFRESH_POLICY_FILE" ]
            [ ! -e "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE" ]
            grep -Fxq route-cleanup "$work/calls"
            ;;
    esac
    case "$state" in
        read_error|route_error|absent|guard_only)
            if grep -Fxq delete "$work/calls"; then
                echo "Unexpected firewall deletion in $state" >&2
                exit 1
            fi
            ;;
        *) grep -Fxq delete "$work/calls" ;;
    esac
    case "$state" in
        guard_only|guard_error) grep -Fxq delete-guard "$work/calls" ;;
        *)
            if grep -Fxq delete-guard "$work/calls"; then
                echo "Unexpected rollback guard deletion in $state" >&2
                exit 1
            fi
            ;;
    esac
done
printf '%s\n' 'Firewall stop preserves routing and policy state on nft read/delete failures.'

sed -n -e '/^recover_orphaned_policy_routes() {/,/^}/p' \
    -e '/^remove_nft_delta_rollback_guard() {/,/^}/p' \
    -e '/^TUN_RESTART_GUARD_PROTOCOL=/p' -e '/^TUN_FAIL_CLOSED_METRIC=/p' \
    -e '/^restart_tun_guard_tables() {/,/^}/p' -e '/^tun_guard_tables() {/,/^}/p' -e '/^tun_fail_closed_guard_present() {/,/^}/p' -e '/^ensure_tun_fail_closed_guard() {/,/^}/p' \
    -e '/^teardown_routing_rules() {/,/^}/p' \
    -e '/^snapshot_nft_policy_routes() (/,/^)/p' \
    -e '/^policy_rule_exists() {/,/^}/p' \
    -e '/^tun_route_ensure_rule() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" > "$work/orphan-functions"
unshare -Urn sh -eu -c '
    . "$1"
    TABLE_TPROXY=100 TABLE_TUN_UDP=101
    MARK_TPROXY=0x1 MARK_TUN_UDP=0x3
    PREF_TPROXY=1000 PREF_TUN_UDP=1001
    warn() { printf "%s\n" "$*" >&2; }
    ip rule add pref 1000 fwmark 0x1 table 100
    ip rule add pref 1000 from 192.0.2.0/24 fwmark 0x1 table 100
    before=$(ip -4 rule show)
    tun_route_ensure_rule 0x1 100 1000
    [ "$(ip -4 rule show)" = "$before" ]
    ip rule add pref 1001 fwmark 0x3 table 101
    ip route add local default dev lo table 100
    ip route add unreachable default table 101
    ip route add unreachable default metric 99 table 101
    ip route add unreachable 198.51.100.0/24 table 100
    nft add table inet clash
    if recover_orphaned_policy_routes; then exit 1; fi
    policy_rule_exists 0x1 100 1000
    nft delete table inet clash
    recover_orphaned_policy_routes
    if ip -4 route show table 101 | grep -Eq "^unreachable default[[:space:]]*$"; then exit 1; fi
    ip rule show | grep -Fq "from 192.0.2.0/24 fwmark 0x1 lookup 100"
    ip route show table 101 | grep -Fq "unreachable default metric 99"
    ip route show table 100 | grep -Fq "unreachable 198.51.100.0/24"
    recover_orphaned_policy_routes
    teardown_routing_rules
    ip rule show | grep -Fq "from 192.0.2.0/24 fwmark 0x1 lookup 100"
    ip route show table 101 | grep -Fq "unreachable default metric 99"
    if tun_route_ensure_rule 0x1 100 1000 2>/dev/null; then
        policy_rule_exists 0x1 100 1000
    fi
    ip -4 rule show | grep -Fq "from 192.0.2.0/24 fwmark 0x1 lookup 100"
    tun_route_ensure_rule 0x3 101 1001
    policy_rule_exists 0x3 101 1001
' sh "$work/orphan-functions"
printf '%s\n' 'Policy route cleanup and TUN recovery preserve foreign rules.'

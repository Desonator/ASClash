#!/bin/sh
set -eu
repo=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
src="$repo/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

# Only load the functions under test: never execute the service entry point.
sed -n '/^snapshot_nft_policy_routes() (/,/^)/p; /^teardown_routing_rules() {/,/^}/p; /^policy_rule_exists() {/,/^}/p; /^tun_guard_tables() {/,/^}/p; /^restart_tun_guard_tables() {/,/^}/p' "$src" > "$tmp/functions"
. "$tmp/functions"
TABLE_TPROXY=100 TABLE_TUN_UDP=101
MARK_TPROXY=0x0001 MARK_TUN_UDP=0x0003
PREF_TPROXY=1000 PREF_TUN_UDP=1001
TUN_RESTART_GUARD_PROTOCOL=242 TUN_FAIL_CLOSED_METRIC=42761

# The optional live leg runs inside a fresh network namespace only.
if [ "${1:-}" = --live ]; then
    warn() { printf '%s\n' "$*" >&2; }
    ip link set lo up
    ip -4 route add local default dev lo table 101
    ip -4 rule add pref 1001 fwmark 0x3 lookup 101
    ip -4 route add 192.0.2.0/24 dev lo table 101
    expected='101|local
101|rule'
    [ "$(snapshot_nft_policy_routes)" = "$expected" ]
    teardown_routing_rules
    [ -z "$(snapshot_nft_policy_routes)" ]
    ip -4 route show table 101 | grep -q '^192.0.2.0/24 dev lo'
    ip -4 route add unreachable default table 101 proto 242 metric 42761
    ip -4 rule add pref 1001 fwmark 0x3 lookup 101
    expected='101|fail-closed
101|rule'
    [ "$(snapshot_nft_policy_routes)" = "$expected" ]
    teardown_routing_rules
    [ -z "$(snapshot_nft_policy_routes)" ]
    echo 'PASS: real IPv4 route cleanup and TUN guard on an isolated kernel namespace'
    exit 0
fi
if command -v unshare >/dev/null && command -v ip >/dev/null &&
   unshare -Urn ip -4 route show >/dev/null 2>&1; then
    unshare -Urn sh "$0" --live
fi

ip() {
    case "$*" in
        '-4 route show table 100')
            printf '%s\n' 'Dump terminated' >&2
            return 2 ;;
        '-4 route show table all proto 242') return 0 ;;
        '-4 -o -N route show table all')
            printf '%s\n' "$route_dump"
            [ "$fail_dump" = 0 ] ;;
        '-4 route del local default dev lo metric 0 table 101')
            [ "$check_teardown" = 1 ] || return 2
            route_dump='2 default dev lo table 150 scope 254'
            printf '%s\n' 'deleted ASClash local route' >> "$tmp/operations" ;;
        '-4 rule del pref 1001 from all fwmark 0x0003 table 101')
            [ "$check_teardown" = 1 ] || return 2
            rule_dump='32766: from all lookup main'
            printf '%s\n' 'deleted ASClash mark rule' >> "$tmp/operations" ;;
        '-4 rule show')
            printf '%s\n' "$rule_dump"
            [ "$fail_rules" = 0 ] ;;
        *) printf 'Unexpected ip command: %s\n' "$*" >&2; return 2 ;;
    esac
}

fail_dump=0 fail_rules=0 check_teardown=0
rule_dump='0: from all lookup local
1001:   from all fwmark 0x3 lookup 101
32766: from all lookup main'
route_dump='2 default dev lo table 101 scope 254
2 default dev lo table 150 scope 254
local default dev lo scope 254
192.0.2.0/24 dev br-lan table 101 scope 253'
expected='101|local
101|rule'
actual=$(snapshot_nft_policy_routes)
[ "$actual" = "$expected" ] || { printf 'Unexpected r29 recovery snapshot:\n%s\n' "$actual" >&2; exit 1; }

check_teardown=1
teardown_routing_rules
[ "$(cat "$tmp/operations")" = 'deleted ASClash local route
deleted ASClash mark rule' ]
[ "$route_dump" = '2 default dev lo table 150 scope 254' ]
[ "$rule_dump" = '32766: from all lookup main' ]
check_teardown=0

route_dump='2 default dev lo table 100 scope 254
1 default dev clash-tun table 101 scope 253 linkdown
7 default table 101 proto 242 metric 42760
7 default table 101 proto 242 metric 42761
7 default table 101 proto 99 metric 42761
7 default table 150 proto 242 metric 42761
7 default table 100'
rule_dump='1000: from all fwmark 0x1 lookup 100
1001: from all fwmark 0x0003/0xffffffff lookup 101
1002: from all fwmark 0x3 lookup 101'
expected='100|local
101|tun
101|guard
101|fail-closed
100|unreachable
100|rule
101|rule'
actual=$(snapshot_nft_policy_routes)
[ "$actual" = "$expected" ] || { printf 'Unexpected guarded TUN snapshot:\n%s\n' "$actual" >&2; exit 1; }

fail_dump=1
if snapshot_nft_policy_routes > "$tmp/snapshot"; then
    echo 'Accepted a partial route dump' >&2; exit 1
fi
[ ! -s "$tmp/snapshot" ]
fail_dump=0
fail_rules=1
if snapshot_nft_policy_routes > "$tmp/snapshot"; then
    echo 'Accepted a failed rule dump' >&2; exit 1
fi
[ ! -s "$tmp/snapshot" ]
fail_rules=0
route_dump='' rule_dump=''
[ -z "$(snapshot_nft_policy_routes)" ]
echo 'PASS: empty table, route ownership, guard retention, incomplete snapshots, already stopped'

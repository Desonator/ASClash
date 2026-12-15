#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n '/^stop_unlocked() {/,/^}/p' "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" > "$work/functions"
. "$work/functions"

GROUPED_REFRESH_POLICY_FILE="$work/policy"
GROUPED_FAKEIP_APPLIED_DIGEST_FILE="$work/digest"
record() { printf '%s\n' "$*" >> "$work/calls"; }
msg() { :; }
warn() { :; }
load_all_settings_once() { :; }
hash() { :; }
teardown_nft_tun_forward_rules() { record fw4-cleanup; }
teardown_routing_rules() { record route-cleanup; }
remove_firewall_reload_hook() { record hook-cleanup; }
restore_bridge_nf_call() { record bridge-cleanup; }
nft() {
    case "$*" in
        "-t list tables")
            record list
            [ "$state" != read_error ] || return 1
            printf '%s\n' 'table inet fw4' 'table inet clash_other' 'table ip clash'
            [ "$state" = absent ] || printf '%s\n' 'table inet clash'
            ;;
        "delete table inet clash")
            record delete
            [ "$state" != delete_error ]
            ;;
        *) return 1 ;;
    esac
}

for state in read_error delete_error absent present; do
    : > "$work/calls"
    : > "$GROUPED_REFRESH_POLICY_FILE"
    : > "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE"
    status=0
    stop_unlocked || status=$?
    case "$state" in
        read_error|delete_error)
            [ "$status" -ne 0 ]
            [ -f "$GROUPED_REFRESH_POLICY_FILE" ] && [ -f "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE" ]
            ! grep -q cleanup "$work/calls"
            ;;
        *)
            [ "$status" -eq 0 ]
            [ ! -e "$GROUPED_REFRESH_POLICY_FILE" ] && [ ! -e "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE" ]
            grep -Fxq route-cleanup "$work/calls"
            ;;
    esac
    case "$state" in
        read_error|absent) ! grep -Fxq delete "$work/calls" ;;
        *) grep -Fxq delete "$work/calls" ;;
    esac
done
printf '%s\n' 'Firewall stop preserves routing and policy state on nft read/delete failures.'

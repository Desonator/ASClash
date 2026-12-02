#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
sed -n -e '/^capture_grouped_refresh_policy() (/,/^)/p' \
    -e '/^remember_grouped_refresh_policy() {/,/^}/p' "$rules" |
    sed "s@/tmp/clash/.grouped-policy@$work/.grouped-policy@g" > "$work/functions"
. "$work/functions"
CONFIG_FILE="$work/config"
SETTINGS_FILE="$work/settings"
SUBSCRIPTION_CACHE_FILE="$work/subscription"
GROUPED_REFRESH_POLICY_FILE="$work/recorded-policy"
printf 'config\n' > "$CONFIG_FILE"
printf 'settings\n' > "$SETTINGS_FILE"
printf 'resolver\n' > "$SUBSCRIPTION_CACHE_FILE"
uci() { printf '%s\n' "$*"; }
ip() {
    [ "${FAIL_IP:-0}" -eq 0 ] || return 1
    printf '%s %s\n' "$*" "${ROUTE_REVISION:-1}"
}
nft() {
    case "$*" in
        '-s list table inet clash')
            printf 'chain CLASH_GROUPED {\n}\n'
            printf 'chain CLASH_MARK {\n'
            [ "${MISSING_JUMP:-0}" -eq 1 ] || printf ' jump CLASH_GROUPED\n'
            printf 'ruleset %s\n}\n' "${NFT_REVISION:-1}"
            ;;
        '-s -t list table inet fw4') printf 'fw4\n' ;;
        *) return 1 ;;
    esac
}
ASCLASH_OPERATION_LOCK_HELD=true
capture_grouped_refresh_policy > "$work/baseline"
capture_grouped_refresh_policy > "$work/current"
cmp "$work/baseline" "$work/current"
remember_grouped_refresh_policy
cmp "$work/baseline" "$GROUPED_REFRESH_POLICY_FILE"
FAIL_IP=1 remember_grouped_refresh_policy
[ ! -e "$GROUPED_REFRESH_POLICY_FILE" ]
remember_grouped_refresh_policy
cmp "$work/baseline" "$GROUPED_REFRESH_POLICY_FILE"
ROUTE_REVISION=2 capture_grouped_refresh_policy > "$work/current"
if cmp -s "$work/baseline" "$work/current"; then exit 1; fi
NFT_REVISION=2 capture_grouped_refresh_policy > "$work/current"
if cmp -s "$work/baseline" "$work/current"; then exit 1; fi
printf 'settings changed\n' >> "$SETTINGS_FILE"
capture_grouped_refresh_policy > "$work/current"
if cmp -s "$work/baseline" "$work/current"; then exit 1; fi
if MISSING_JUMP=1 capture_grouped_refresh_policy || FAIL_IP=1 capture_grouped_refresh_policy ||
   ASCLASH_OPERATION_LOCK_HELD=false capture_grouped_refresh_policy; then
    echo 'Incomplete state was accepted' >&2
    exit 1
fi
set -- "$work"/.grouped-policy.*
[ ! -e "$1" ]
echo 'Grouped refresh policy evidence and failure tests passed.'

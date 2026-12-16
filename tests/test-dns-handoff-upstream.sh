#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
script="$root/luci-app-asclash/rootfs/etc/init.d/clash"
sed -n -e '/^restart_dnsmasq() {/,/^}/p' \
    -e '/^apply_dns_and_confirm_policy() (/,/^)/p' "$script" |
    sed -e 's@/etc/init.d/dnsmasq@mock_dnsmasq_init@g' \
        -e "s@/tmp/clash@$work@g" > "$work/functions"
. "$work/functions"

DNS_BACKUP_FILE="$work/backup"
CLASH_DIR="$work"
mkdir -p "$CLASH_DIR/lib"
: > "$CLASH_DIR/lib/asclash-dns-listener.sh"
log() { printf '%s\n' "$*" >> "$work/calls"; }
msg() { :; }
uci() { printf '%s\n' 53; }
main_dnsmasq_listeners() { printf '%s\n' 41; }
main_dnsmasq_listener_pids() { main_dnsmasq_listeners; }
setup_dns() { log "setup $1"; }
dns_upstream_health() { [ "$1" = "$target" ] && printf '%s\n' healthy; }
mock_dnsmasq_init() { log "dnsmasq $1"; }
dns_settings_match() { log "readback $1"; [ "${READBACK_MATCHES:-true}" = true ]; }
restore_dnsmasq() { log restore; }
wait_for_main_dnsmasq() {
    [ "$1" = " 41 " ] || return 1
    log "ready ${2:-unchecked}"
    if [ "${2:-}" = check-upstream ]; then
        [ "$3" = "$target" ] || return 1
        return "${VERIFY_RC:-0}"
    fi
}

target=127.0.0.1#7874
expected() {
    printf '%s\n' "setup $target" 'dnsmasq restart' 'ready check-upstream' \
        "readback $target" "$@" > "$work/expected"
    cmp "$work/expected" "$work/calls"
    : > "$work/calls"
}

if VERIFY_RC=2 apply_dns_and_confirm_policy setup "$target"; then
    echo 'DNS handoff succeeded despite a confirmed upstream failure' >&2
    exit 1
fi
expected restore

READBACK_MATCHES=false VERIFY_RC=2 apply_dns_and_confirm_policy setup "$target" && exit 1
expected

apply_dns_and_confirm_policy setup "$target"
expected
echo 'Post-switch DNS verification rolls back a confirmed outage and preserves changed user settings.'

#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
script="$root/luci-app-asclash/rootfs/etc/init.d/clash"
sed -n -e '/^restart_dnsmasq() {/,/^}/p' \
    -e '/^complete_clash_start() {/,/^}/p' -e '/^activate_clash_dns() {/,/^}/p' \
    -e '/^setup_dns_and_confirm_policy() {/,/^}/p' \
    -e '/^apply_dns_and_confirm_policy() (/,/^)/p' "$script" |
    sed -e 's@/etc/init.d/dnsmasq@mock_dnsmasq_init@g' \
        -e "s@/tmp/clash@$work@g" > "$work/functions"
. "$work/functions"

DNS_BACKUP_FILE="$work/backup"
DNS_RESTART_STATE="$work/confirmed"
committed_dhcp_fingerprint() { echo original; }
dns_uci_clean() { return 0; }
CLASH_DIR="$work"
mkdir -p "$CLASH_DIR/lib"
sed -n -e '/^dnsmasq_option_is_absent() {/,/^}/p' -e '/^dnsmasq_read_option() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh" > "$CLASH_DIR/lib/asclash-dns-listener.sh"
log() { printf '%s\n' "$*" >> "$work/calls"; }
msg() { :; }
uci() { printf '%s\n' 53; }
main_dnsmasq_listeners() { printf '%s\n' 41; }
main_dnsmasq_listener_pids() { main_dnsmasq_listeners; }
setup_dns() { log "setup $1"; }
dns_upstream_health() { [ "$1" = "$target" ] && printf '%s\n' healthy; }
mock_dnsmasq_init() { log "dnsmasq $1"; }
dns_settings_match() { log "readback $1"; [ "${READBACK_MATCHES:-true}" = true ]; }
restore_dnsmasq() { log restore; [ "${RESTORE_FAILS:-false}" = false ]; }
wait_for_main_dnsmasq() {
    [ "$1" = " 41 " ] || return 1
    log "ready ${2:-unchecked}"
    if [ "${2:-}" = check-upstream ]; then
        [ "$3" = "$target" ] || return 1
        return "${VERIFY_RC:-0}"
    fi
}

target=127.0.0.1#7874
asclash_dns_core_pid() { printf '%s\n' 42; }
expected() {
    printf '%s\n' "setup $target" 'dnsmasq reload' 'ready check-upstream' \
        "readback $target" "$@" > "$work/expected"
    cmp "$work/expected" "$work/calls"
    : > "$work/calls"
}

rc=0
VERIFY_RC=2 apply_dns_and_confirm_policy setup "$target" 42 || rc=$?
[ "$rc" = 2 ]
expected restore

rc=0
READBACK_MATCHES=false VERIFY_RC=2 apply_dns_and_confirm_policy setup "$target" 42 || rc=$?
[ "$rc" = 1 ]
expected

apply_dns_and_confirm_policy setup "$target" 42
expected

DNS_COLD_RETRY="$work/cold-retry"
CLASH_RULES="$work/absent-rules"
clash_start_prepared=true
clash_dns_target="$target"
report_clash_startup() { :; }
wait_for_clash_runtime() { clash_runtime_pid=42; }
wait_for_core_dns() { [ "$1" = "$target" ] && [ "${2:-}" = 42 ]; }
stop() { log stop; [ "${STOP_FAILS:-false}" = false ]; }

(
    : > "$work/calls"
    : > "$DNS_BACKUP_FILE"
    current_pid=42
    asclash_dns_core_pid() { printf '%s\n' "$current_pid"; }
    dns_settings_match() { return 1; }
    restore_dnsmasq() { log restore; current_pid=43; }
    if complete_clash_start; then exit 1; fi
    printf '%s\n' restore stop > "$work/expected"
    if ! cmp -s "$work/expected" "$work/calls"; then
        echo 'DNS handoff attempted setup after restoring DNS for a replaced core' >&2
        exit 1
    fi
    rm -f "$DNS_BACKUP_FILE"
)
: > "$work/calls"

(
    phase=probe
    asclash_dns_core_pid() {
        if [ -f "$work/replaced" ]; then printf '%s\n' 43; else printf '%s\n' 42; fi
    }
    dns_upstream_health() {
        [ "$phase" != probe ] || : > "$work/replaced"
        printf '%s\n' healthy
    }
    restart_dnsmasq() { log 'dnsmasq restart'; : > "$work/replaced"; return "$restart_result"; }
    action=boot
    restart_result=2
    if complete_clash_start || [ "$(cat "$work/calls")" != stop ]; then
        echo 'DNS setup proceeded after replacement during the upstream probe' >&2
        exit 1
    fi
    phase=restart
    for restart_result in 0 2; do
        rm -f "$work/replaced"
        : > "$work/calls"
        if complete_clash_start || [ -e "$DNS_COLD_RETRY" ]; then
            echo 'DNS handoff accepted readiness or a cold retry for the replacement PID' >&2
            exit 1
        fi
        printf '%s\n' "setup $target" 'dnsmasq restart' "readback $target" restore stop > "$work/expected"
        cmp "$work/expected" "$work/calls"
    done
)
: > "$work/calls"

for action in boot start; do
    if VERIFY_RC=2 complete_clash_start; then exit 1; fi
    expected restore stop
    [ -f "$DNS_COLD_RETRY" ]
    rm -f "$DNS_COLD_RETRY"
done

action=restart
if VERIFY_RC=2 complete_clash_start; then exit 1; fi
expected restore stop
[ ! -e "$DNS_COLD_RETRY" ]

action=boot
if VERIFY_RC=3 complete_clash_start; then exit 1; fi
expected restore stop
[ ! -e "$DNS_COLD_RETRY" ]
(
    dns_upstream_health() { return 1; }
    if complete_clash_start; then exit 1; fi
    [ "$(cat "$work/calls")" = stop ]
    [ ! -e "$DNS_COLD_RETRY" ]
)
: > "$work/calls"
if VERIFY_RC=1 complete_clash_start; then exit 1; fi
printf '%s\n' "setup $target" 'dnsmasq reload' 'ready check-upstream' \
    'dnsmasq restart' 'ready check-upstream' stop > "$work/expected"
cmp "$work/expected" "$work/calls"
: > "$work/calls"
[ ! -e "$DNS_COLD_RETRY" ]

if VERIFY_RC=2 RESTORE_FAILS=true complete_clash_start; then exit 1; fi
expected restore stop
[ ! -e "$DNS_COLD_RETRY" ]

if VERIFY_RC=2 STOP_FAILS=true complete_clash_start; then exit 1; fi
expected restore stop
[ ! -e "$DNS_COLD_RETRY" ]
echo 'Post-switch DNS verification rolls back a confirmed outage and preserves changed user settings.'
echo 'Cold starts reschedule a confirmed post-switch outage only after DNS rollback and service stop.'

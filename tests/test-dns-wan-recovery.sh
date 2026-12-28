#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
init="$root/luci-app-asclash/rootfs/etc/init.d/clash"
sed -n -e '/^complete_clash_start() {/,/^}/p' -e '/^activate_clash_dns() {/,/^}/p' \
    -e '/^report_clash_startup() {/,/^}/p' \
    -e '/^clash_procd_has_no_instances() {/,/^}/p' \
    -e '/^cold_retry_[a-z_]*() {/,/^}/p' \
    -e '/^recover_wan() {/,/^}/p' -e '/^recover_core() {/,/^}/p' -e '/^recover_watch_check() {/,/^}/p' \
    -e '/^verify_fallback_dns() {/,/^}/p' -e '/^recover_running_dns() {/,/^}/p' -e '/^dns_health_record() (/,/^)/p' \
    -e '/^dnsmasq_settings_fingerprint() {/,/^}/p' -e '/^committed_dhcp_fingerprint() {/,/^}/p' "$init" |
    sed "s@/etc/config/dhcp@$work/dhcp@g" > "$work/functions"
. "$work/functions"
recover_bypass_dns_lan() { :; }
request_dns_guard_check() { :; }
CLASH_DIR=$work
CLASH_RULES=$work/no-rules
printf '%s\n' '#!/bin/sh' 'test "$*" = cleanup-dns-guards' > "$CLASH_RULES"
chmod +x "$CLASH_RULES"
DNS_COLD_RETRY=$work/cold-retry
DNS_HEALTH_FILE=$work/health
DNS_BACKUP_FILE=$work/dns-backup
RECOVERY_STATUS_FILE=$work/recovery
printf '%s\n' 'config dnsmasq' > "$work/dhcp"
mkdir "$work/lib"
cp "$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh" "$work/lib/"
cat >> "$work/lib/asclash-dns-listener.sh" <<'SH'
asclash_dns_spec() { printf '%s\n' "$clash_dns_target"; }
asclash_dns_target() { printf '%s\n' "$1"; }
asclash_dns_core_pid() { printf '%s\n' "$fixture_pid"; }
SH
record() { printf '%s\n' "$*" >> "$work/calls"; }
msg() { :; }
wait_for_clash_runtime() { [ "${runtime:-ready}" = ready ]; }
wait_for_core_dns() { return "${probe:-0}"; }
stop() { record stop; rm -f "$DNS_COLD_RETRY" "$DNS_HEALTH_FILE"; }
start() { [ "$locked" = true ]; record start; }
procd_lock() { locked=true; }
ip() { printf '%s\n' "$route"; }
ubus() { echo call >> "$work/procd-reads"; printf '%s\n' "$registration"; }
uci() {
    if [ "$*" = '-q changes dhcp' ]; then
        [ -z "${test_staged_changes:-}" ] || printf '%s\n' "$test_staged_changes"
        return 0
    fi
    [ "$*" = '-q show dhcp.@dnsmasq[0]' ] && [ "${uci_error:-false}" = false ] || return 1
    printf 'dhcp.cfg0001.server=%s\n' "${dnsmasq_server:-192.0.2.53}"
}
jsonfilter() {
    case "$2:$4" in
        '{"active":true}:@.clash.instances.*.running') printf '%s\n' true ;;
        '{"clash":{"instances":{}}}:@.clash') printf '%s\n' '{"instances":{}}' ;;
        '{"clash":{"instances":{}}}:@.clash.instances') printf '%s\n' '{}' ;;
        '{"clash":{"instances":{"core":{"running":true}}}}:@.clash') printf '%s\n' '{"instances":{"core":{"running":true}}}' ;;
        '{"clash":{"instances":{"core":{"running":true}}}}:@.clash.instances')
            [ "${INSTANCES_UNREADABLE:-false}" = false ] || return 1
            printf '%s\n' '{"core":{"running":true}}' ;;
        '{"clash":{"triggers":[]}}:@.clash') printf '%s\n' '{"triggers":[]}' ;;
        *) return 1 ;;
    esac
}
dns_core_answering() { return "${probe:-0}"; }
dns_settings_match() { [ "${managed:-true}" = true ] && [ -f "$DNS_BACKUP_FILE" ]; }
setup_dns_and_confirm_policy() {
    [ "${2:-}" = "$fixture_pid" ] || return 1
    record attach "$1"
    printf 'DNS_SERVER=%s\n' "$1" > "$DNS_BACKUP_FILE"
    [ "${attach_fails:-false}" = false ]
}
wait_for_main_dnsmasq() {
    [ "$2" = check-fallback ] || exit 1
    return "${fallback_rc:-0}"
}
restore_dnsmasq() {
    record restore
    [ "${restore_fails:-false}" = false ] || return 1
    [ "${1:-}" = keep-backup ] || rm -f "$DNS_BACKUP_FILE"
}
expect_calls() { printf '%s\n' "$@" > "$work/expected"; cmp "$work/expected" "$work/calls"; }
clash_start_prepared=true
clash_dns_target=127.0.0.1#7874
registration=$(printf '{\n\t\n}')
# Some BusyBox builds leave JSON line breaks intact with tr -d '[:space:]'.
tr() {
    if [ "$*" = '-d [:space:]' ]; then cat; else command tr "$@"; fi
}
route=''
: > "$work/calls"
action=boot
probe=2
! complete_clash_start
[ -f "$DNS_COLD_RETRY" ]
expect_calls stop
recover_wan
[ -f "$DNS_COLD_RETRY" ]
route='default via 192.0.2.1 dev wan0 linkdown'
recover_wan
[ -f "$DNS_COLD_RETRY" ]
route='default metric 10
    nexthop via 192.0.2.1 dev wan0 weight 1 linkdown
    nexthop via 198.51.100.1 dev wan1 weight 1 dead'
recover_wan
[ -f "$DNS_COLD_RETRY" ]
expect_calls stop
route='default metric 10
    nexthop via 192.0.2.1 dev wan0 weight 1 linkdown
    nexthop via 198.51.100.1 dev wan1 weight 1'
recover_wan
recover_wan
[ ! -e "$DNS_COLD_RETRY" ]
expect_calls stop start
grep -Eq '\|monitoring\|[0-9]+\|wan-retry$' "$RECOVERY_STATUS_FILE"
rm -f "$RECOVERY_STATUS_FILE"

# A lost ifup is also picked up on the next watch check once the route exists.
: > "$work/procd-reads"
action=start
! complete_clash_start
action=recover_core
registration='{"clash":{"instances":{}}}'
route=''
recover_core watch
grep -Eq '^[0-9]+\|waiting-wan\|\|$' "$RECOVERY_STATUS_FILE"
route='default via 192.0.2.1 dev wan0'
recover_core watch
grep -Eq '^[0-9]+\|monitoring\|[0-9]+\|wan-retry$' "$RECOVERY_STATUS_FILE"
[ ! -e "$DNS_COLD_RETRY" ]
[ "$(wc -l < "$work/procd-reads")" -eq 2 ]

# A burst of WAN events and the timer share a monotonic deadline. Only
# confirmed upstream failures after successful cleanup may rearm it.
(
    now_tick=100
    provider_wait_uptime() { echo "$now_tick"; }
    address=192.0.2.10
    ip() {
        case "$*" in
            *addr*) echo "2: wan0 inet $address/24 scope global wan0 valid_lft ${lease:-60}sec" ;;
            *) echo "$route" ;;
        esac
    }
    start() { echo start >> "$work/attempts"; complete_clash_start; }
    action=recover_core
    probe=2
    : > "$DNS_COLD_RETRY"
    for delay in 60 120 240 300 300; do
        : > "$work/attempts"
        recover_core watch || :
        [ "$(wc -l < "$work/attempts")" -eq 1 ]
        [ -s "$DNS_COLD_RETRY" ]
        grep -Eq "\\|retry-delay\\|.*\\|$delay\$" "$RECOVERY_STATUS_FILE"
        now_tick=$((now_tick + delay - 1))
        cp "$RECOVERY_STATUS_FILE" "$work/before-hotplug"
        lease=5 action=recover_wan recover_wan
        cmp "$work/before-hotplug" "$RECOVERY_STATUS_FILE"
        recover_core watch
        [ "$(wc -l < "$work/attempts")" -eq 1 ]
        if [ "$delay" != 300 ] || [ "${capped:-false}" = false ]; then
            now_tick=$((now_tick + 1))
        fi
        if [ "$delay" = 300 ]; then capped=true; fi
    done
    address=192.0.2.11
    action=recover_wan recover_wan || :
    grep -Eq '\|retry-delay\|.*\|60$' "$RECOVERY_STATUS_FILE"
    route='default via 192.0.2.2 dev wan0'
    recover_core watch || :
    [ "$(wc -l < "$work/attempts")" -eq 3 ]
    now_tick=$((now_tick + 60))
    probe=1
    recover_core watch || :
    [ ! -e "$DNS_COLD_RETRY" ]
    recover_wan
    [ "$(wc -l < "$work/attempts")" -eq 4 ]
    # A successful retry disarms both triggers and removes the stale delay.
    probe=2
    : > "$DNS_COLD_RETRY"
    recover_core watch || :
    now_tick=$((now_tick + 60))
    start() { echo start >> "$work/attempts"; }
    action=recover_wan recover_wan
    [ ! -e "$DNS_COLD_RETRY" ]
    grep -Eq '\|monitoring\|[0-9]+\|wan-retry$' "$RECOVERY_STATUS_FILE"
    action=recover_wan recover_wan
    [ "$(wc -l < "$work/attempts")" -eq 6 ]
)

# Bad/missing sockets and user-triggered reload failures must not arm a retry.
action=boot
probe=1
! complete_clash_start
[ ! -e "$DNS_COLD_RETRY" ]
action=restart
probe=2
ASCLASH_SERVICE_JOB_STATUS="$work/clash.status-xyz"
printf '%s\n' 'xyz|executing' > "$ASCLASH_SERVICE_JOB_STATUS"
runtime=unready
! complete_clash_start
grep -Fxq 'xyz|runtime-checks' "$ASCLASH_SERVICE_JOB_STATUS"
runtime=ready
! complete_clash_start
grep -Fxq 'xyz|dns-checks' "$ASCLASH_SERVICE_JOB_STATUS"
unset ASCLASH_SERVICE_JOB_STATUS
[ ! -e "$DNS_COLD_RETRY" ]
action=boot
! complete_clash_start
stop
recover_wan
[ ! -e "$DNS_COLD_RETRY" ]
action=boot
! complete_clash_start
registration='{"active":true}'
recover_wan
[ -e "$DNS_COLD_RETRY" ]
rm -f "$DNS_COLD_RETRY"

# If procd metadata cannot be read, keep the only retry available until the
# router can confirm that procd has no registered Clash instance.
(
    : > "$work/calls"
    : > "$DNS_COLD_RETRY"
    registration='{"clash":{"instances":{"core":{"running":true}}}}'
    route='default via 192.0.2.1 dev wan0'
    INSTANCES_UNREADABLE=true recover_wan
    [ -f "$DNS_COLD_RETRY" ]
    [ ! -s "$work/calls" ]
    recover_wan
    [ -f "$DNS_COLD_RETRY" ]
    [ ! -s "$work/calls" ]
    registration='{"clash":{"triggers":[]}}'
    recover_wan
    recover_wan
    [ ! -e "$DNS_COLD_RETRY" ]
    expect_calls start
)

# Two consecutive upstream failures on the same live core fall back to
# dnsmasq; healthy recovery takes no service restart or cleanup.
action=recover_core
fixture_pid=42
printf 'DNS_SERVER=%s\n' "$clash_dns_target" > "$DNS_BACKUP_FILE"
: > "$work/calls"
probe=2
recover_core
[ -f "$DNS_BACKUP_FILE" ]
probe=0
recover_core
[ ! -s "$work/calls" ] && [ ! -e "$DNS_HEALTH_FILE" ]
# A policy-only response must reset the failure count without switching DNS.
probe=2
recover_core
probe=3
recover_core
[ ! -s "$work/calls" ] && [ ! -e "$DNS_HEALTH_FILE" ]
(
    probe=2
    recover_core watch
    for fallback_rc in 2 3; do
        if recover_core watch; then exit 1; fi
        grep -Eq '^[0-9]+\|error\|[0-9]+\|dns-fallback-(failed|unknown)$' "$RECOVERY_STATUS_FILE"
        grep -q '^fallback ' "$DNS_HEALTH_FILE"
        expect_calls restore
    done
    fallback_rc=0
    recover_core watch
    grep -Eq '^[0-9]+\|dns-fallback\|[0-9]+\|dns-fallback$' "$RECOVERY_STATUS_FILE"
    probe=0
    recover_core watch
    expect_calls restore "attach $clash_dns_target"
    [ ! -f "$DNS_HEALTH_FILE" ]
)
: > "$work/calls"
probe=2
recover_core watch
[ ! -s "$work/calls" ] && [ -f "$DNS_BACKUP_FILE" ]
recover_core watch
grep -Eq '^[0-9]+\|dns-fallback\|[0-9]+\|dns-fallback$' "$RECOVERY_STATUS_FILE"
recover_core watch
grep -Eq '^[0-9]+\|dns-fallback\|[0-9]+\|dns-fallback$' "$RECOVERY_STATUS_FILE"
expect_calls restore
[ ! -e "$DNS_BACKUP_FILE" ]
probe=3
recover_core
expect_calls restore
[ ! -e "$DNS_BACKUP_FILE" ] && [ -f "$DNS_HEALTH_FILE" ]
probe=0
recover_core watch
grep -Eq '^[0-9]+\|monitoring\|[0-9]+\|dns-restored$' "$RECOVERY_STATUS_FILE"
expect_calls restore "attach $clash_dns_target"
[ -f "$DNS_BACKUP_FILE" ] && [ ! -e "$DNS_HEALTH_FILE" ]

# UCI may fail on the very tick that switches to normal DNS. Resume only
# against the same committed configuration and with no staged DHCP edits.
(
    for edit in unchanged committed staged; do
        : > "$work/calls"
        probe=2
        recover_core
        if uci_error=true recover_core; then exit 1; fi
        expect_calls restore
        [ ! -e "$DNS_BACKUP_FILE" ]
        grep -Eq '^fallback 42 .* dhcp:[0-9a-f]{64}$' "$DNS_HEALTH_FILE"
        probe=0
        if uci_error=true recover_core; then exit 1; fi
        expect_calls restore
        case "$edit" in
            committed) printf '%s\n' "option local '/changed/'" >> "$work/dhcp" ;;
            staged) test_staged_changes="dhcp.cfg0001.server='192.0.2.54'" ;;
        esac
        recover_core
        [ ! -e "$DNS_HEALTH_FILE" ]
        if [ "$edit" = unchanged ]; then
            expect_calls restore "attach $clash_dns_target"
            [ -f "$DNS_BACKUP_FILE" ]
        else
            expect_calls restore
            [ ! -e "$DNS_BACKUP_FILE" ]
            printf 'DNS_SERVER=%s\n' "$clash_dns_target" > "$DNS_BACKUP_FILE"
        fi
    done
)

# Do not forward to a stale PID or take over user-managed dnsmasq.
: > "$work/calls"
probe=2
managed=false
recover_core
recover_core
[ ! -s "$work/calls" ]
managed=true
recover_core
recover_core
fixture_pid=43
probe=0
recover_core
expect_calls restore
[ ! -e "$DNS_BACKUP_FILE" ] && [ ! -e "$DNS_HEALTH_FILE" ]

# A failed dnsmasq restart while reattaching restores the fallback and can retry.
fixture_pid=42
printf 'DNS_SERVER=%s\n' "$clash_dns_target" > "$DNS_BACKUP_FILE"
probe=2
recover_core
recover_core
probe=0
attach_fails=true
! recover_core watch
grep -Eq '^[0-9]+\|error\|[0-9]+\|dns-restored$' "$RECOVERY_STATUS_FILE"
[ -e "$DNS_HEALTH_FILE" ] && [ ! -e "$DNS_BACKUP_FILE" ]
attach_fails=false
recover_core
[ ! -e "$DNS_HEALTH_FILE" ] && [ -f "$DNS_BACKUP_FILE" ]

# A temporary UCI read failure preserves the pending recovery. A manual DNS
# edit cancels it instead of suppressing the new server.
: > "$work/calls"
probe=2
recover_core
recover_core
probe=0
if uci_error=true recover_core; then exit 1; fi
[ -f "$DNS_HEALTH_FILE" ] && [ ! -e "$DNS_BACKUP_FILE" ]
dnsmasq_server=192.0.2.54 recover_core
expect_calls restore
[ ! -e "$DNS_HEALTH_FILE" ] && [ ! -e "$DNS_BACKUP_FILE" ]

# An earlier release could leave a fallback record with no configuration baseline.
printf 'fallback %s %s\n' "$fixture_pid" "$clash_dns_target" > "$DNS_HEALTH_FILE"
recover_core
expect_calls restore
[ ! -e "$DNS_HEALTH_FILE" ] && [ ! -e "$DNS_BACKUP_FILE" ]
echo 'Cold WAN retry and live DNS failover/recovery passed.'

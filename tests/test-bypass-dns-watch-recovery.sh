#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export FIXTURE="$work"
service="${CLASH_TEST_INIT:-$root/luci-app-asclash/rootfs/etc/init.d/clash}"
bypass="$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-bypass-dns"
marker="$work/marker"
sed -n -e '/^recover_core() {/,/^}/p' -e '/^recover_watch_check() {/,/^}/p' -e '/^recover_bypass_dns_lan() (/,/^)/p' \
    -e '/^request_dns_guard_check() {/,/^}/p' "$service" |
    sed -e "s@/tmp/clash/device-bypass.suspended@$marker@g" \
        -e "s@/var/run/asclash-lan-dns-recover.flock@$work/recovery.lock@g" > "$work/recover"
sed -n -e '/^start_service() {/,/^}/p' -e '/^bypass_dns_recovery_port_free() (/,/^)/p' "$bypass" |
    sed -e "s@/tmp/clash/device-bypass.suspended@$marker@g" \
        -e "s@/opt/clash/bin/clash-rules@$work/rules@g" \
        -e "s@/opt/clash/settings@$work/settings@g" > "$work/start"
cat > "$work/rules" <<'RULES'
#!/bin/sh
case "$*" in
    cleanup-dns-guards)
        touch "$FIXTURE/guard-cleanup"
        [ ! -e "$FIXTURE/guard-cleanup-failed" ] || exit 9
        ;;
    device-bypass-selected) test -f "$FIXTURE/selected" ;;
    'wan-dns-ready loopback') test -f "$FIXTURE/owned" && test ! -f "$FIXTURE/degraded" ;;
    wan-dns-owned-loopback) test -f "$FIXTURE/owned" ;;
    'wan-dns-owned-loopback degraded')
        test -f "$FIXTURE/owned" && test -f "$FIXTURE/degraded"
        ;;
    device-bypass-ready) test -f "$FIXTURE/active-lan" ;;
    'device-bypass-ready pid')
        test -f "$FIXTURE/active-lan" || exit 1
        printf '%s\n' 123
        ;;
    'device-bypass-recover 123'|device-bypass-recover)
        printf '%s\n' restore-nft >> "$FIXTURE/calls"
        test ! -f "$FIXTURE/nft-failure" || exit 1
        rm -f "$FIXTURE/marker"
        ;;
    'device-bypass-failed wan-only')
        printf '%s\n' keep-wan-only >> "$FIXTURE/calls"
        test ! -f "$FIXTURE/nft-failure" && test ! -f "$FIXTURE/wan-only-nft-failure" || exit 1
        printf '%s\n' wan-only > "$FIXTURE/marker"
        ;;
    'device-bypass-failed listener-lost')
        printf '%s\n' suspend-nft >> "$FIXTURE/calls"
        test ! -f "$FIXTURE/nft-failure"
        ;;
    device-bypass-interface)
        test ! -f "$FIXTURE/no-lan-device" || exit 1
        printf '%s\n' br-lan
        ;;
    *) exit 1 ;;
esac
RULES
cat > "$work/init" <<'INIT'
#!/bin/sh
set -eu
. "$FIXTURE/start"
test "$*" = start
printf '%s\n' probe >> "$FIXTURE/calls"
CLASH_DIR=${TEST_DNS_LIB%/lib/*}
ubus() {
    test "$*" = 'call service list {"name":"asclash-bypass-dns"}'
    test ! -e "$FIXTURE/locked-list-failed" || return 1
    case "${LOCKED_GUARD_STATE:-stopped}" in
        absent) printf '%s\n' '{ }' ;;
        string-root) printf '%s\n' '"{}"' ;;
        *) printf '%s\n' "${LOCKED_GUARD_STATE:-stopped}" ;;
    esac
}
json_cleanup() { locked_state=absent; }
json_load() {
    case "$1" in invalid|'{ }') : ;; *) locked_state=$1 ;; esac
}
json_select() {
    case "$1:$locked_state" in
        guard-watch:absent) return 1 ;;
        asclash-bypass-dns:*|instances:*|guard-watch:*) return 0 ;;
        *) return 1 ;;
    esac
}
json_is_a() { test "$*" = 'running boolean' && test "$locked_state" != missing-running; }
json_get_var() {
    test "$*" = 'running running'
    case "$locked_state" in running) running=1 ;; *) running=0 ;; esac
}
json_get_keys() {
    test "$*" = keys
    case "$locked_state" in
        respawning) keys='running respawn' ;;
        respawn-policy) keys='running respawn_policy' ;;
        pending) keys='running next_restart' ;;
        *) keys=running ;;
    esac
}
netstat() {
    test "$*" = -lnp
    test ! -e "$FIXTURE/socket-read-failed" || return 1
    if [ -f "$FIXTURE/sockets" ]; then cat "$FIXTURE/sockets"; fi
}
bypass_dns_parameters() {
    bypass_dns_port=1053
    if [ -f "$FIXTURE/no-fresh-dns" ]; then
        bypass_dns_wan_device=wan-new
        return 2
    fi
    bypass_dns_upstreams=192.0.2.53
    if [ -f "$FIXTURE/concurrent-wan" ]; then rm -f "$FIXTURE/degraded"; fi
    if [ ! -f "$FIXTURE/selected" ]; then
        return 0
    fi
    if [ -f "$FIXTURE/local-ready" ]; then
        bypass_dns_interface=br-lan
        bypass_dns_domain=lan
        bypass_dns_server=127.0.0.1
        bypass_dns_main_port=53
    else
        bypass_dns_wan_only=true
    fi
    # Model another recovery already in progress after the caller read
    # the marker but before the procd instance is published.
    if [ -f "$FIXTURE/concurrent" ]; then
        printf '%s\n' suspended > "$FIXTURE/marker"
    fi
}
procd_open_instance() { test "$*" = guard-watch; }
procd_set_param() {
    if [ "$1" = command ]; then printf '%s\n' "$@" > "$FIXTURE/candidate"; fi
}
procd_close_instance() {
    if [ -f "$FIXTURE/reject-publication" ]; then
        printf '%s\n' rejected >> "$FIXTURE/calls"
        return 1
    fi
    printf '%s\n' published >> "$FIXTURE/calls"
    rm -f "$FIXTURE/degraded"
}
start_service
INIT
chmod +x "$work/rules" "$work/init"
export TEST_DNS_LIB="$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh"
. "$work/recover"
CLASH_RULES="$work/rules"
BYPASS_DNS_INIT="$work/init"
SETTINGS_FILE="$work/settings"
DNS_COLD_RETRY="$work/cold-retry"
DNS_HEALTH_FILE="$work/dns-health"
RECOVERY_STATUS_FILE="$work/recovery-status"
action=recover_core
procd_lock() { :; }
ubus() {
    case "$*" in
        'call service signal {"name":"asclash-bypass-dns","instance":"guard-watch","signal":10}')
            : > "$work/guard-check-requested"
            return "${GUARD_SIGNAL_RC:-0}"
            ;;
        'call service list {"name":"asclash-bypass-dns"}')
            [ "${GUARD_LIST_RC:-0}" = 0 ] || return 1
            case "${GUARD_INSTANCE:-absent}" in
                absent) printf '%s\n' '{ }' ;;
                *) printf '%s\n' "${GUARD_INSTANCE:-absent}" ;;
            esac
            ;;
        'call service list {"name":"clash"}') printf '%s\n' '{}' ;;
        *) return 1 ;;
    esac
}
kill() { [ "$*" = '-l USR1' ] && printf '%s\n' 10; }
jsonfilter() {
    case "$4" in
        '@.clash.instances.*.running') printf '%s\n' true ;;
        '@["asclash-bypass-dns"].instances["guard-watch"]')
            case "$2" in running|stopped) printf '%s\n' "$2" ;; *) return 1 ;; esac
            ;;
        '@.running') [ "$2" = stopped ] && printf '%s\n' false || printf '%s\n' true ;;
        '@')
            case "$2" in
                absent) printf '%s\n' '{ }' ;;
                invalid) return 1 ;;
                *) printf '%s\n' '{"asclash-bypass-dns":{}}' ;;
            esac
            ;;
        *) return 1 ;;
    esac
}
recover_running_dns() { return "${DNS_RC:-0}"; }
assert_watch_state() { grep -Eq "^[0-9]+[|]$1[|]" "$RECOVERY_STATUS_FILE"; }
printf '%s\n' WAN_DNS_ENABLED=true > "$SETTINGS_FILE"
printf '%s\n' wan-only > "$marker"
: > "$work/selected"
# A foreign or absent WAN listener must not trigger a replacement.
recover_core watch
test ! -e "$work/calls"
test -e "$work/guard-cleanup"
test -e "$work/guard-check-requested"
: > "$work/owned"

# Main resolver not ready: preserve the working WAN-only instance.
recover_core
test "$(cat "$marker")" = wan-only
test ! -e "$work/candidate"

# The hotplug path owns this lock while it checks the same listener.
(
    flock -n 6
    : > "$work/calls"
    recover_core watch
    test ! -s "$work/calls"
    assert_watch_state monitoring
) 6>>"$work/recovery.lock"
: > "$work/local-ready"
: > "$work/concurrent"
recover_core
test ! -e "$work/candidate"
rm "$work/concurrent"
printf '%s\n' wan-only > "$marker"
touch "$work/degraded" "$work/no-fresh-dns"
recover_core watch
test ! -e "$work/candidate"
test "$(cat "$marker")" = wan-only
assert_watch_state monitoring
if GUARD_SIGNAL_RC=6 recover_core watch; then
    echo 'Recovery watcher reported success despite a refused guard check' >&2
    exit 1
fi
assert_watch_state error
for state in absent legacy stopped; do
    GUARD_SIGNAL_RC=4 GUARD_INSTANCE="$state" recover_core watch
    assert_watch_state monitoring
done
GUARD_SIGNAL_RC=252 GUARD_INSTANCE=absent recover_core watch
assert_watch_state monitoring
for state in running invalid; do
    if GUARD_SIGNAL_RC=4 GUARD_INSTANCE="$state" recover_core watch; then exit 1; fi
    assert_watch_state error
done
if GUARD_SIGNAL_RC=4 GUARD_LIST_RC=1 recover_core watch; then exit 1; fi
assert_watch_state error
rm "$work/no-fresh-dns"

# IPv4 upstreams can return before either the LAN device or local DNS zone.
# Keep DIRECT redirects suspended and bring loopback WAN DNS back first.
rm "$work/local-ready"
touch "$work/no-lan-device" "$work/concurrent-wan"
recover_core watch
test ! -e "$work/candidate"
rm "$work/concurrent-wan"
touch "$work/degraded" "$work/nft-failure"
recover_core watch
test ! -e "$work/candidate"
rm "$work/nft-failure"
: > "$work/calls"
recover_core watch
if [ ! -f "$work/candidate" ]; then
    echo 'WAN DNS did not recover while the DIRECT LAN was unavailable' >&2
    exit 1
fi
grep -Fxq -- '--listen-address=127.0.0.1' "$work/candidate"
grep -Fxq -- '--server=192.0.2.53' "$work/candidate"
if grep -q '^--interface=' "$work/candidate"; then exit 1; fi
test "$(cat "$marker")" = wan-only
recover_core watch
test "$(grep -c '^published$' "$work/calls")" -eq 1
test "$(grep -c '^keep-wan-only$' "$work/calls")" -eq 1
rm "$work/no-lan-device" "$work/candidate"
touch "$work/local-ready"
: > "$work/calls"

# Main DNS comes back with no LAN/WAN event. A failure of the separate
# primary DNS health probe must not suppress local-zone recovery.
: > "$work/reject-publication"
recover_core watch
test "$(cat "$work/calls")" = "$(printf 'probe\nrejected')"
if [ "$(cat "$marker")" != wan-only ]; then
    echo 'Rejected LAN publication changed the WAN-only marker' >&2
    exit 1
fi
test -e "$work/owned"
rm "$work/reject-publication"
: > "$work/calls"
rc=0
DNS_RC=2 recover_core watch || rc=$?
test "$rc" -eq 2
if [ ! -f "$work/candidate" ]; then
    echo 'LAN listener was not republished after the local zone returned' >&2
    exit 1
fi
grep -Fxq -- '--interface=br-lan' "$work/candidate"
grep -Fxq -- '--server=192.0.2.53' "$work/candidate"
grep -Fxq -- '--server=/lan/127.0.0.1#53' "$work/candidate"
if grep -Fxq -- '--except-interface=lo' "$work/candidate"; then exit 1; fi
test "$(cat "$marker")" = wan-only
test "$(grep -c '^published$' "$work/calls")" -eq 1
# Model the confirmed child callback. Merely publishing its command did
# not change the marker, and the periodic retry is safe after readiness.
printf '%s\n' suspended > "$marker"
: > "$work/active-lan"
: > "$work/calls"
recover_core
test "$(cat "$work/calls")" = restore-nft
test ! -e "$marker"
printf '%s\n' 'WAN-only DNS promoted to a guarded LAN listener after dnsmasq recovery, without a network event.'

# Standalone WAN DNS has no DIRECT marker. Recover only an owned degraded
# listener and keep it on loopback after IPv4 DNS becomes available.
rm "$work/selected" "$work/candidate" "$work/owned"
: > "$work/calls"
touch "$work/degraded" "$work/no-fresh-dns"
recover_core watch
test ! -s "$work/calls"
touch "$work/owned"
printf '%s\n' WAN_DNS_ENABLED=false > "$SETTINGS_FILE"
recover_core watch
test ! -s "$work/calls"
printf '%s\n' WAN_DNS_ENABLED=true > "$SETTINGS_FILE"
recover_core watch
test ! -e "$work/candidate"
assert_watch_state monitoring
rm "$work/no-fresh-dns"
touch "$work/concurrent-wan"
recover_core watch
test ! -e "$work/candidate"
rm "$work/concurrent-wan"
touch "$work/degraded"
recover_core watch
if [ ! -f "$work/candidate" ]; then
    echo 'Standalone WAN DNS did not recover after IPv4 DNS returned' >&2
    exit 1
fi
grep -Fxq -- '--server=192.0.2.53' "$work/candidate"
grep -Fxq -- '--listen-address=127.0.0.1' "$work/candidate"
if grep -q '^--interface=' "$work/candidate"; then exit 1; fi
test ! -e "$marker"
recover_core watch
test "$(grep -c '^published$' "$work/calls")" -eq 1

# A stopped standalone instance can be republished once procd has exhausted
# its retries, provided the current port remains free under the procd lock.
rm "$work/candidate" "$work/owned"
: > "$work/calls"
for state in running respawning respawn-policy pending absent invalid missing-running; do
    GUARD_SIGNAL_RC=4 GUARD_INSTANCE=stopped LOCKED_GUARD_STATE="$state" recover_core watch
    test ! -e "$work/candidate"
done
for fault in locked-list-failed socket-read-failed no-fresh-dns; do
    touch "$work/$fault"
    GUARD_SIGNAL_RC=4 GUARD_INSTANCE=stopped recover_core watch
    test ! -e "$work/candidate"
    rm "$work/$fault"
done
for socket in 'tcp 0 0 127.0.0.1:1053 0.0.0.0:* LISTEN 123/other' \
              'udp 0 0 0.0.0.0:1053 0.0.0.0:* 123/other' \
              'udp6 0 0 :::1053 :::* 123/other'; do
    printf '%s\n' "$socket" > "$work/sockets"
    GUARD_SIGNAL_RC=4 GUARD_INSTANCE=stopped recover_core watch
    test ! -e "$work/candidate"
done
printf '%s\n' 'tcp 0 0 192.0.2.1:1053 0.0.0.0:* LISTEN 123/other' > "$work/sockets"
GUARD_SIGNAL_RC=4 GUARD_INSTANCE=stopped recover_core watch
if [ ! -f "$work/candidate" ]; then
    echo 'The stopped standalone WAN DNS instance was not restarted on a free loopback port' >&2
    exit 1
fi
grep -Fxq -- '--server=192.0.2.53' "$work/candidate"
grep -Fxq -- '--listen-address=127.0.0.1' "$work/candidate"
test ! -e "$marker"
recover_core watch
test "$(grep -c '^published$' "$work/calls")" -eq 1
rm "$work/sockets"

# A cold-start failure can leave no service registered at all.
rm -f "$work/owned" "$work/candidate"
touch "$work/no-fresh-dns"
GUARD_SIGNAL_RC=4 GUARD_INSTANCE=absent LOCKED_GUARD_STATE=absent recover_core watch
test ! -e "$work/candidate"
rm "$work/no-fresh-dns"
for state in running stopped legacy invalid string-root; do
    GUARD_SIGNAL_RC=4 GUARD_INSTANCE=absent LOCKED_GUARD_STATE="$state" recover_core watch
    test ! -e "$work/candidate"
done
printf '%s\n' 'udp 0 0 127.0.0.1:1053 0.0.0.0:* 123/other' > "$work/sockets"
GUARD_SIGNAL_RC=4 GUARD_INSTANCE=absent LOCKED_GUARD_STATE=absent recover_core watch
test ! -e "$work/candidate"
rm "$work/sockets"
: > "$work/calls"
GUARD_SIGNAL_RC=4 GUARD_INSTANCE=absent LOCKED_GUARD_STATE=absent recover_core watch
if [ ! -f "$work/candidate" ]; then
    echo 'Standalone WAN DNS did not recover after its initial procd registration was missed' >&2
    exit 1
fi
grep -Fxq -- '--listen-address=127.0.0.1' "$work/candidate"
grep -Fxq -- '--server=192.0.2.53' "$work/candidate"
test ! -e "$marker"
test "$(cat "$work/calls")" = "$(printf 'probe\npublished')"

# A stopped WAN-only instance can be replaced while DIRECT is suspended.
# Recover loopback first if the local zone is still unavailable.
: > "$work/selected"
rm -f "$work/local-ready" "$work/candidate" "$work/active-lan"
printf '%s\n' wan-only > "$marker"
: > "$work/calls"
GUARD_SIGNAL_RC=4 GUARD_INSTANCE=stopped recover_core watch
if [ ! -f "$work/candidate" ]; then
    echo 'Stopped WAN-only DNS was not restored while DIRECT was suspended' >&2
    exit 1
fi
grep -Fxq -- '--listen-address=127.0.0.1' "$work/candidate"
grep -Fxq -- '--server=192.0.2.53' "$work/candidate"
test "$(cat "$marker")" = wan-only
test "$(cat "$work/calls")" = "$(printf 'probe\nkeep-wan-only\npublished')"

# If the local zone is back, publish the guarded LAN listener directly.
# Revalidate the marker, stopped instance and full LAN bind under the lock.
: > "$work/local-ready"
rm "$work/candidate"
: > "$work/calls"
touch "$work/concurrent"
GUARD_SIGNAL_RC=4 GUARD_INSTANCE=stopped recover_core watch
test ! -e "$work/candidate"
rm "$work/concurrent"
printf '%s\n' wan-only > "$marker"
LOCKED_GUARD_STATE=respawning GUARD_SIGNAL_RC=4 GUARD_INSTANCE=stopped recover_core watch
test ! -e "$work/candidate"
printf '%s\n' 'tcp 0 0 192.0.2.1:1053 0.0.0.0:* LISTEN 123/other' > "$work/sockets"
GUARD_SIGNAL_RC=4 GUARD_INSTANCE=stopped recover_core watch
test ! -e "$work/candidate"
rm "$work/sockets"
: > "$work/calls"
GUARD_SIGNAL_RC=4 GUARD_INSTANCE=stopped recover_core watch
grep -Fxq -- '--interface=br-lan' "$work/candidate"
grep -Fxq -- '--server=/lan/127.0.0.1#53' "$work/candidate"
test "$(cat "$marker")" = wan-only
test "$(cat "$work/calls")" = "$(printf 'probe\npublished')"

# After losing the LAN listener from an active DIRECT setup, recover WAN DNS
# independently even before the interface and the local zone return.
printf '%s\n' suspended > "$marker"
rm -f "$work/local-ready" "$work/candidate" "$work/active-lan"
touch "$work/no-lan-device"
: > "$work/calls"
for fault in no-fresh-dns socket-read-failed nft-failure wan-only-nft-failure; do
    touch "$work/$fault"
    rc=0
    GUARD_SIGNAL_RC=4 GUARD_INSTANCE=stopped recover_core watch || rc=$?
    if [ "$fault" = nft-failure ]; then test "$rc" -ne 0; else test "$rc" -eq 0; fi
    test ! -e "$work/candidate"
    test "$(cat "$marker")" = suspended
    rm "$work/$fault"
done
printf '%s\n' 'udp 0 0 127.0.0.1:1053 0.0.0.0:* 123/other' > "$work/sockets"
GUARD_SIGNAL_RC=4 GUARD_INSTANCE=stopped recover_core watch
test ! -e "$work/candidate"
test "$(cat "$marker")" = suspended
rm "$work/sockets"
: > "$work/calls"
GUARD_SIGNAL_RC=4 GUARD_INSTANCE=stopped recover_core watch
if [ ! -f "$work/candidate" ]; then
    echo 'WAN DNS did not recover from suspended before the DIRECT LAN returned' >&2
    exit 1
fi
grep -Fxq -- '--listen-address=127.0.0.1' "$work/candidate"
grep -Fxq -- '--server=192.0.2.53' "$work/candidate"
test "$(cat "$marker")" = wan-only
test "$(cat "$work/calls")" = "$(printf 'suspend-nft\nprobe\nkeep-wan-only\npublished')"
: > "$work/owned"
rm "$work/no-lan-device" "$work/candidate"
touch "$work/local-ready"
: > "$work/calls"
recover_core watch
grep -Fxq -- '--interface=br-lan' "$work/candidate"
grep -Fxq -- '--server=/lan/127.0.0.1#53' "$work/candidate"
test "$(cat "$marker")" = wan-only
test "$(cat "$work/calls")" = "$(printf 'probe\npublished')"

# Cold start with DIRECT may leave no instance at all. Cover both suspension
# markers, including a retry after a transition wrote wan-only.
rm -f "$work/owned" "$work/local-ready" "$work/candidate"
touch "$work/no-lan-device"
for state in suspended wan-only; do
    printf '%s\n' "$state" > "$marker"
    GUARD_SIGNAL_RC=4 GUARD_INSTANCE=absent LOCKED_GUARD_STATE=running recover_core watch
    test ! -e "$work/candidate"
    printf '%s\n' 'tcp 0 0 127.0.0.1:1053 0.0.0.0:* LISTEN 123/other' > "$work/sockets"
    GUARD_SIGNAL_RC=4 GUARD_INSTANCE=absent LOCKED_GUARD_STATE=absent recover_core watch
    test ! -e "$work/candidate"
    rm "$work/sockets"
    test "$(cat "$marker")" = "$state"
    : > "$work/calls"
    GUARD_SIGNAL_RC=4 GUARD_INSTANCE=absent LOCKED_GUARD_STATE=absent recover_core watch
    if [ ! -f "$work/candidate" ]; then
        echo "WAN DNS did not recover from $state without a registered procd instance" >&2
        exit 1
    fi
    grep -Fxq -- '--listen-address=127.0.0.1' "$work/candidate"
    grep -Fxq -- '--server=192.0.2.53' "$work/candidate"
    test "$(cat "$marker")" = wan-only
    test "$(grep -c '^published$' "$work/calls")" -eq 1
    if grep -Fxq restore-nft "$work/calls"; then exit 1; fi
    rm "$work/candidate"
done
rm "$work/no-lan-device"
touch "$work/local-ready"

# The callback may time out before the new LAN dnsmasq binds both sockets.
# Recover with that listener's PID on the next tick, without republishing it.
printf '%s\n' wan-only > "$marker"
: > "$work/active-lan"
: > "$work/nft-failure"
: > "$work/calls"
if recover_core watch; then
    echo 'WAN-only recovery skipped a ready LAN listener or ignored the failed nft restore' >&2
    exit 1
fi
test "$(cat "$marker")" = wan-only
test "$(cat "$work/calls")" = restore-nft
rm "$work/nft-failure"
: > "$work/calls"
recover_core watch
test "$(cat "$work/calls")" = restore-nft
test ! -e "$marker"
test ! -e "$work/candidate"

# DIRECT-only: no LAN listener survived the failure, no WAN-only listener
# exists, and the main local zone is healthy again without LAN hotplug.
printf '%s\n' WAN_DNS_ENABLED=false > "$SETTINGS_FILE"
: > "$work/selected"
printf '%s\n' suspended > "$marker"
: > "$work/calls"
rm -f "$work/owned" "$work/candidate" "$work/active-lan"
: > "$work/nft-failure"
if recover_core watch; then
    echo 'Recovery watcher ignored a failed retry of DIRECT suspension' >&2
    exit 1
fi
test "$(cat "$work/calls")" = suspend-nft
assert_watch_state error
test ! -e "$work/candidate"
rm "$work/nft-failure"
: > "$work/calls"
recover_core watch
test "$(head -n 1 "$work/calls")" = suspend-nft
grep -Fxq -- '--interface=br-lan' "$work/candidate"
grep -Fxq -- '--except-interface=lo' "$work/candidate"
test "$(grep -c '^published$' "$work/calls")" -eq 1

# Keep the live listener and retry just the nft transaction on the next check.
: > "$work/active-lan"
: > "$work/nft-failure"
: > "$work/calls"
if recover_core watch; then
    echo 'Recovery watcher reported success after a failed DIRECT nft restore' >&2
    exit 1
fi
test "$(cat "$work/calls")" = restore-nft
test "$(cat "$marker")" = suspended
assert_watch_state error
rc=0
DNS_RC=2 recover_core watch || rc=$?
test "$rc" -eq 2
assert_watch_state error
test "$(grep -c '^restore-nft$' "$work/calls")" -eq 2
rm "$work/nft-failure"
recover_core watch
test "$(grep -c '^restore-nft$' "$work/calls")" -eq 3
test "$(wc -l < "$work/calls")" -eq 3
test ! -e "$marker"
assert_watch_state monitoring
: > "$work/calls"
recover_core watch
test ! -s "$work/calls"
printf '%s\n' suspended > "$marker"
rc=0
GUARD_SIGNAL_RC=6 DNS_RC=2 recover_core watch || rc=$?
test "$rc" -eq 2
test "$(cat "$work/calls")" = restore-nft
test ! -e "$marker"
assert_watch_state error
printf '%s\n' suspended > "$marker"
: > "$work/guard-cleanup-failed"
: > "$work/calls"
rc=0
recover_core watch || rc=$?
if [ "$rc" -eq 0 ]; then
    echo 'Recovery watcher ignored a failed DNS guard cleanup' >&2
    exit 1
fi
test "$rc" -eq 9
test "$(cat "$work/calls")" = restore-nft
test ! -e "$marker"
assert_watch_state error
rc=0
GUARD_SIGNAL_RC=6 recover_core watch || rc=$?
test "$rc" -eq 6
rm "$work/guard-cleanup-failed"
recover_core watch
assert_watch_state monitoring
echo 'DIRECT DNS returns without hotplug and a failed nft restore retries without replacing the listener.'

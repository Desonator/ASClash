#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
CLASH_DIR=$work
DNS_RESTART_STATE=$work/confirmed
mkdir "$work/lib"
: > "$work/lib/asclash-dns-listener.sh"
sed -n -e '/^restart_dnsmasq() {/,/^}/p' -e '/^wait_for_main_dnsmasq() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/etc/init.d/clash" |
    sed -e 's@/etc/init.d/dnsmasq@mock_restart@g' -e 's@"$helper" dns-listener@probe dns-listener@g' > "$work/functions"
. "$work/functions"
echo 40 > "$work/pid"
stamp=100 config_hash=A result=0 fail=false
msg() { :; }
sleep() { :; }
dnsmasq_read_option() { echo 53; }
committed_dhcp_fingerprint() { echo "$config_hash"; }
dns_uci_clean() { [ "${pending:-no}" = no ]; }
main_dnsmasq_listeners() { cat "$work/pid"; }
main_dnsmasq_instance_pid() { echo 20; }
dnsmasq_is_instance_process() { [ "$2" = 20 ]; }
asclash_process_start_time() { echo "$stamp"; }
forced_dns_lan_addresses() { echo 192.168.1.1; }
probe() { [ "$*" = 'dns-listener ready 53 192.168.1.1' ]; }
check_dnsmasq_upstream() {
    echo "$4 $3" >> "$work/checks"
    return "$result"
}
mock_restart() {
    echo "$1" >> "$work/restarts"
    [ "$fail" = false ] || return 1
    if [ "$1" = reload ]; then
        case "${reload_behavior:-replace}" in
            unchanged) return 0 ;;
            fail) return 1 ;;
            partial) echo 900 > "$work/pid"; return 1 ;;
            race) echo changed > "$work/race" ;;
        esac
    fi
    if [ "${reload_behavior:-}" = partial ]; then
        # A failed restart that leaves the partial replacement alive.
        return 0
    fi
    echo "$(( $(cat "$work/pid") + 1 ))" > "$work/pid"
}
expect() {
    count=$(wc -l < "$work/restarts")
    [ "$count" -eq "$1" ] || { echo "expected $1 restarts, got $count" >&2; exit 1; }
}
activate() { restart_dnsmasq check-upstream core; }
dns_unchanged_digest=A
activate
activate
expect 1
[ "$(grep -cx 'check-upstream core' "$work/checks")" -eq 2 ]
stamp=101
activate
expect 2
echo 60 > "$work/pid"
activate
expect 3
config_hash=B dns_unchanged_digest=B
activate
expect 4
dns_unchanged_digest=''
activate
expect 5
dns_unchanged_digest=B
restart_dnsmasq allow-disabled
expect 5
grep -qx 'check-fallback ' "$work/checks"
result=2
rc=0
activate || rc=$?
[ "$rc" -eq 2 ] && [ ! -e "$DNS_RESTART_STATE" ] || exit 1
expect 6
result=0
activate
expect 7
fail=true
if restart_dnsmasq; then exit 1; fi
[ ! -e "$DNS_RESTART_STATE" ]
fail=false
activate
expect 9
pending=yes
if activate; then exit 1; fi
[ ! -e "$DNS_RESTART_STATE" ]
expect 9
pending=no
activate
expect 10
result=3
rc=0
activate || rc=$?
[ "$rc" -eq 3 ] && [ ! -e "$DNS_RESTART_STATE" ] || exit 1
expect 11
result=0
config_hash=C
if activate; then exit 1; fi
expect 11
echo 'dnsmasq restart reuse checks passed'

# A real settings change should normally replace only the affected instance.
dns_unchanged_digest=''
result=0
committed_dhcp_fingerprint() { if [ -f "$work/race" ]; then echo changed; else echo C; fi; }
for reload_behavior in replace unchanged fail; do
    : > "$work/restarts"
    activate
    [ -s "$DNS_RESTART_STATE" ]
    case "$reload_behavior" in
        replace) [ "$(cat "$work/restarts")" = reload ] ;;
        *) [ "$(cat "$work/restarts")" = "$(printf 'reload\nrestart')" ] ;;
    esac
done
reload_behavior=replace
for result in 2 3; do
    : > "$work/restarts"
    rc=0
    activate || rc=$?
    [ "$rc" = "$result" ] && [ ! -e "$DNS_RESTART_STATE" ] || exit 1
    [ "$(cat "$work/restarts")" = reload ]
done
result=0
reload_behavior=partial
: > "$work/restarts"
if activate; then exit 1; fi
[ ! -e "$DNS_RESTART_STATE" ]
[ "$(cat "$work/restarts")" = "$(printf 'reload\nrestart')" ]
reload_behavior=replace
: > "$work/restarts"
pending=yes
if activate; then exit 1; fi
[ ! -s "$work/restarts" ]
pending=no
reload_behavior=race
if activate; then exit 1; fi
[ ! -e "$DNS_RESTART_STATE" ]
echo 'dnsmasq reload and fallback checks passed'

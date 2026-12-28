#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
awk '/^run_with_timeout\(\) \(/ { active=1 } active { print } active && /^\)$/ { exit }' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" > "$work/function"
. "$work/function"
TMPDIR=$work
export TMPDIR
stamp() { awk '{ printf "%.0f\n", $1 * 1000 }' /proc/uptime; }

start=$(stamp)
for n in 1 2 3 4; do
    [ "$(run_with_timeout 2 printf '%s\n' OK)" = OK ]
done
[ "$(($(stamp) - start))" -lt 3000 ]

status=0
run_with_timeout 2 sh -c 'printf "%s\n" "failure output"; exit 7' > "$work/failure" || status=$?
[ "$status" -eq 7 ]
grep -Fxq 'failure output' "$work/failure"

status=0
start=$(stamp)
run_with_timeout 1 sh -c 'trap "" TERM; printf "%s\n" "partial output"; exec sleep 10' > "$work/timeout" || status=$?
[ "$status" -eq 124 ]
[ "$(($(stamp) - start))" -lt 3500 ]
grep -Fxq 'partial output' "$work/timeout"

for dir in "$work"/asclash-timeout.*; do [ ! -e "$dir" ]; done

# Let the watchdog start only after the parent has tried to cancel it.
awk '
    /^[[:space:]]*local timer=/ {
        print "        while [ ! -e \"$DNS_TIMEOUT_CANCEL_SENT\" ]; do command sleep 1; done"
    }
    { print }
' "$work/function" > "$work/late-watchdog"
(
    . "$work/late-watchdog"
    DNS_TIMEOUT_CANCEL_SENT="$work/cancel-sent"
    DNS_TIMEOUT_LATE_TIMER="$work/late-timer"
    kill() {
        if [ "$#" -eq 1 ]; then
            : > "$DNS_TIMEOUT_CANCEL_SENT"
        else
            command kill "$@"
        fi
    }
    sleep() {
        : > "$DNS_TIMEOUT_LATE_TIMER"
        exec sleep "$@"
    }
    run_with_timeout 2 printf '%s\n' OK > "$work/late-output"
    grep -Fxq OK "$work/late-output"
    if [ -e "$DNS_TIMEOUT_LATE_TIMER" ]; then
        echo 'DNS watchdog started a timer after the parent cancelled it' >&2
        exit 1
    fi
)

# Deliver cancellation after starting sleep but before recording its PID.
awk '
    /^[[:space:]]*timer=\$!$/ {
        print "        started_timer=$!"
        print "        printf \"%s\\n\" \"$started_timer\" > \"$DNS_TIMEOUT_TIMER_TRACE\""
        print "        read -r self rest < /proc/self/stat"
        print "        kill -TERM \"$self\""
    }
    { print }
' "$work/function" > "$work/early-cancel"
(
    . "$work/early-cancel"
    DNS_TIMEOUT_TIMER_TRACE="$work/timer-pid"
    run_with_timeout 8 sh -c 'sleep 1; printf "%s\n" OK' > "$work/early-output"
    grep -Fxq OK "$work/early-output"
    timer_pid=$(cat "$work/timer-pid")
    state=$(awk '{print $3}' "/proc/$timer_pid/stat" 2>/dev/null) || state=
    if [ -n "$state" ] && [ "$state" != Z ]; then
        kill "$timer_pid" 2>/dev/null || :
        echo 'Cancelling DNS watchdog before PID assignment left its timer running' >&2
        exit 1
    fi
)
(
    DNS_TIMEOUT_READY="$work/ready"
    sleep() {
        trap '' TERM
        read -r timer_pid rest < /proc/self/stat
        printf '%s\n' "$timer_pid" > "$DNS_TIMEOUT_READY"
        exec sleep "$@"
    }
    run_with_timeout 8 sh -c 'while [ ! -s "$1" ]; do :; done; printf "%s\n" OK' sh "$DNS_TIMEOUT_READY" > "$work/ready-output"
    grep -Fxq OK "$work/ready-output"
    timer_pid=$(cat "$work/ready")
    state=$(awk '{print $3}' "/proc/$timer_pid/stat" 2>/dev/null) || state=
    if [ -n "$state" ] && [ "$state" != Z ]; then
        kill -KILL "$timer_pid" 2>/dev/null || :
        echo 'Cancelling DNS watchdog left a timer that ignored TERM running' >&2
        exit 1
    fi
)
echo 'DNS command timeout tests passed.'

# BusyBox can print the resolver address and valid-looking partial answers.
# Only successful lookups may contribute IPv4 addresses to the cache.
sed -n -e '/^parse_proxy_dns_ipv4() {/,/^}/p' -e '/^resolve_domain() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" > "$work/resolve"
. "$work/resolve"
has_network_route() { return 0; }
DOMAIN_RESOLVE_TIMEOUT=2
ASCLASH_PROVIDER_GO_HELPER=proxy-dns-test
nslookup() { :; }
getent() { :; }
run_with_timeout() {
    shift
    case "$1:${LOOKUP_MODE:-}" in
        nslookup:empty|nslookup:retry-timeout|nslookup:retry-fails)
            printf '%s\n' 'Server: 127.0.0.1' 'Address: 127.0.0.1:53' '' ;;
        proxy-dns-test:empty|proxy-dns-test:retry-timeout|proxy-dns-test:retry-fails)
            [ "$2:$3:$4" = 'proxy-dns-ipv4:example.test:198.19.1.64/26' ] || return 1
            printf '%s\n' '192.0.2.4'
            case "$LOOKUP_MODE" in retry-timeout) return 124 ;; retry-fails) return 1 ;; esac ;;
        proxy-dns-test:timeout|proxy-dns-test:only-synthetic)
            printf '%s\n' '192.0.2.5' ;;
        nslookup:ok)
            printf '%s\n' 'Server: resolver' 'Address: 192.0.2.53' 'Name: example.test' \
                'Address: 192.0.2.1' 'Address: 2001:db8::1' 'Address: 192.0.2.1' 'Address: 999.0.2.1'
            ;;
        nslookup:synthetic)
            printf '%s\n' 'Server: resolver' 'Address 1: 192.0.2.53' 'Address 2: 192.0.2.54' \
                'Name: example.test' 'Address: 198.19.1.65'
            ;;
        getent:synthetic) printf '%s\n' '198.19.1.66 example.test' '198.19.1.130 example.test' ;;
        nslookup:only-synthetic) printf '%s\n' 'Name: example.test' 'Address: 198.19.1.127' ;;
        getent:only-synthetic) printf '%s\n' '198.19.1.64 example.test' ;;
        nslookup:aaaa|nslookup:aaaa-timeout)
            printf '%s\n' 'Name: example.test' 'Address: 2001:db8::1' ;;
        proxy-dns-test:aaaa|proxy-dns-test:aaaa-timeout)
            [ "$2:$3:$4" = 'proxy-dns-ipv4:example.test:198.19.1.64/26' ] || return 1
            [ "$LOOKUP_MODE" = aaaa ] || return 124 ;;
        nslookup:timeout)
            printf '%s\n' 'Name: example.test' 'Address: 192.0.2.2'
            return 124
            ;;
        nslookup:fallback) printf '%s\n' 'Name: example.test' 'Address: 192.0.2.999' ;;
        getent:fallback) printf '%s\n' '192.0.2.999 example.test' '192.0.2.3 example.test' ;;
        *) return 1 ;;
    esac
}
[ "$(LOOKUP_MODE=ok resolve_domain example.test)" = '192.0.2.1' ]
if LOOKUP_MODE=timeout resolve_domain example.test > "$work/timeout-lookup"; then exit 1; fi
[ ! -s "$work/timeout-lookup" ]
[ "$(LOOKUP_MODE=fallback resolve_domain example.test)" = '192.0.2.3' ]
firewall_config_snapshot="$work/snapshot"
mkdir "$firewall_config_snapshot"
printf '%s\n' '198.19.1.64/26|blacklist' > "$firewall_config_snapshot/fake-ip"
[ "$(LOOKUP_MODE=empty resolve_domain example.test)" = '192.0.2.4' ]
for mode in retry-timeout retry-fails; do
    if LOOKUP_MODE="$mode" resolve_domain example.test > "$work/retry"; then exit 1; fi
    [ ! -s "$work/retry" ]
done
[ "$(LOOKUP_MODE=synthetic resolve_domain example.test)" = '198.19.1.130' ]
if LOOKUP_MODE=only-synthetic resolve_domain example.test > "$work/fake-lookup"; then exit 1; fi
[ ! -s "$work/fake-lookup" ]
LOOKUP_MODE=aaaa resolve_domain example.test > "$work/aaaa-lookup"
[ ! -s "$work/aaaa-lookup" ]
if LOOKUP_MODE=aaaa-timeout resolve_domain example.test > "$work/aaaa-timeout"; then exit 1; fi
[ ! -s "$work/aaaa-timeout" ]
echo 'Subscription DNS rejects partial output and ignores resolver metadata.'

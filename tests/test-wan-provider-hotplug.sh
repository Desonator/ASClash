#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export TEST_ROOT="$work"
mkdir "$work/bin"
replace_sleep() {
    # A detached worker may still be executing the previous stub.
    cat > "$work/bin/sleep.next" && chmod +x "$work/bin/sleep.next" &&
        mv -f "$work/bin/sleep.next" "$work/bin/sleep"
}
printf 'external-controller: 127.0.0.1:9090\nsecret: fixture-secret\n' > "$work/config.yaml"
printf '%s\n' INTERFACE_MODE=explicit > "$work/settings"
sed -e "s@/opt/clash/config.yaml@$work/config.yaml@g" \
    -e "s@/opt/clash/settings@$work/settings@g" \
    -e "s@/opt/clash/bin/clash-rules@$work/bin/clash-rules@g" \
    -e "s@/opt/clash/bin/asclash-bypass-dns@$work/bin/bypass-dns@g" \
    -e "s@/opt/clash/lib/yaml-scalar.sh@$work/yaml-scalar.sh@g" \
    -e "s@/opt/clash/lib/asclash-dns-listener.sh@$work/asclash-dns-listener.sh@g" \
    -e "s@/opt/clash/lib/grouped-go/cidr-intersect@$work/bin/provider-helper@g" \
    -e "s@/tmp/asclash-wan-provider-update.lock@$work/lock@g" \
    -e "s@/var/run/asclash-wan-provider-update.flock@$work/lockfile@g" \
    -e "s@/var/run/asclash-wan-provider-update@$work/lock@g" \
    -e "s@/var/run/asclash-wan-provider-pending@$work/pending@g" \
    -e "s@/var/run/asclash-wan-provider-late.flock@$work/late-lock@g" \
    -e "s@/var/run/asclash-wan-provider-reconnect@$work/reconnect@g" \
    -e "s@/var/run/asclash-wan-backup-pending@$work/pending-failover@g" \
    -e "s@/var/run/asclash-uplink-provider-@$work/uplink-@g" \
    -e "s@/var/run/asclash-wan-dns-@$work/wan-dns-@g" \
    -e "s@/var/run/asclash-wan-exclusions@$work/exclusions@g" \
    -e "s@/etc/hotplug.d/iface/40-clash@$work/hotplug@g" \
    "$root/luci-app-asclash/rootfs/etc/hotplug.d/iface/40-clash" > "$work/hotplug"
cp "$root/luci-app-asclash/rootfs/opt/clash/lib/yaml-scalar.sh" "$work/yaml-scalar.sh"
cp "$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh" "$work/asclash-dns-listener.sh"
"${GO_BIN:-go}" build -o "$work/bin/provider-helper" "$root/luci-app-asclash/src/cidr-intersect/cidr-prepare.go"

cat > "$work/bin/clash-rules" <<'EOF'
#!/bin/sh
if [ "$1" = refresh-wan-exclusions ]; then
    printf '%s\n' "$1" >> "$TEST_ROOT/forced-dns-refresh"
    case "${SNAPSHOT_FIXTURE:-}" in
        retry) [ -f "$TEST_ROOT/retry" ] || { : > "$TEST_ROOT/retry"; exit 75; } ;;
        unstable) exit 75 ;;
        stop) : > "$TEST_ROOT/stopped"; exit 75 ;;
    esac
    if [ -f "$TEST_ROOT/state" ]; then
        cat "$TEST_ROOT/state" >> "$TEST_ROOT/seen"
        while [ -f "$TEST_ROOT/hold" ]; do /bin/sleep .02; done
    fi
    exit 0
fi
[ "$1" = wan-update ] || exit 1
case "${LOCAL_FIXTURE:-success}" in
    temporary) if [ -e "$TEST_ROOT/local" ]; then rc=0; else rc=75; fi ;;
    persistent) rc=75 ;;
    failure) rc=1 ;;
    *) rc=0 ;;
esac
printf '%s\n' "$1" >> "$TEST_ROOT/local"
exit "$rc"
EOF
cat > "$work/bin/curl" <<'EOF'
#!/bin/sh
for arg do
    case "$arg" in *fixture-secret*) exit 99 ;; esac
done
while [ "$#" -gt 0 ]; do
    case "$1" in
        -X) method="$2"; shift ;;
        -o) output="$2"; shift ;;
        --config) grep -Fxq 'header = "Authorization: Bearer fixture-secret"' "$2" || exit 98; shift ;;
        http://127.0.0.1:9090/*) resource=${1#http://127.0.0.1:9090} ;;
    esac
    shift
done
printf '%s %s\n' "$method" "$resource" >> "$TEST_ROOT/http"
case "$method $resource" in
    'GET /providers/proxies')
        if [ "${HOLD_PROVIDER:-0}" = 1 ]; then
            : > "$TEST_ROOT/provider-held"
            for n in $(seq 1 100); do
                [ -e "$TEST_ROOT/release-provider" ] && break
                /bin/sleep 0.1
            done
            [ -e "$TEST_ROOT/release-provider" ] || exit 97
        fi
        printf '%s\n' '{"providers":{"Subscription":{"proxies":[{"name":"Node"}],"vehicleType":"HTTP"},"Local":{"vehicleType":"File"}}}' > "$output"
        printf 200 ;;
    'GET /providers/rules')
        printf '%s\n' '{"providers":{"Remote":{"vehicleType":"HTTP"},"Rules File":{"vehicleType":"File"}}}' > "$output"
        printf 200 ;;
    'PUT /providers/proxies/Subscription')
        case "${PROXY_FIXTURE:-persistent}" in
            temporary)
                if [ -e "$TEST_ROOT/first-proxy-put" ]; then printf 200
                else : > "$TEST_ROOT/first-proxy-put"; printf 503; fi ;;
            unauthorized) printf 401 ;;
            *) printf 502 ;;
        esac ;;
    'PUT /providers/rules/Remote') printf 000; exit 28 ;;
    *) exit 97 ;;
esac
EOF
cat > "$work/bin/ip" <<'EOF'
#!/bin/sh
[ ! -e "$TEST_ROOT/route-missing" ] || exit 0
if [ -f "$TEST_ROOT/route-list" ]; then
    cat "$TEST_ROOT/route-list"
elif [ -e "$TEST_ROOT/backup-route" ]; then
    printf '%s\n' 'default dev pppoe-backup scope link'
else
    printf '%s\n' 'default dev pppoe-wan scope link'
fi
EOF
cat > "$work/bin/ubus" <<'EOF'
#!/bin/sh
[ "$*" = 'call network.interface dump' ] || exit 1
printf '%s\n' '{"interface":[{"interface":"backup","l3_device":"pppoe-backup"}]}'
EOF
cat > "$work/bin/jsonfilter" <<'EOF'
#!/bin/sh
grep -Fq '"l3_device":"pppoe-backup"' || exit 1
[ "$*" = "-e @.interface[@.l3_device='pppoe-backup'].interface" ] || exit 1
printf '%s\n' backup
EOF
cat > "$work/bin/bypass-dns" <<'EOF'
#!/bin/sh
[ "$1" = start ] && [ ! -e "$TEST_ROOT/route-missing" ] || exit 1
printf '%s\n' "$1" >> "$TEST_ROOT/dns-calls"
EOF
replace_sleep <<'EOF'
#!/bin/sh
case "$1" in 3|5) exit 0 ;; 1) exec /bin/sleep .1 ;; esac
: > "$TEST_ROOT/in-delay"
for n in 1 2 3 4 5; do
    [ ! -e "$TEST_ROOT/in-delay" ] && exit 0
    /bin/sleep 1
done
EOF
cat > "$work/bin/pgrep" <<'EOF'
#!/bin/sh
[ ! -f "$TEST_ROOT/stopped" ] || exit 1
if [ -f "$TEST_ROOT/replaced" ]; then echo 222; else echo 111; fi
EOF
printf '%s\n' '#!/bin/sh' 'printf "%s\n" "$*" >> "$TEST_ROOT/messages"' > "$work/bin/logger"
chmod +x "$work/bin/"*
PATH="$work/bin:$PATH"
export PATH
cat > "$work/bin/nft" <<'EOF'
#!/bin/sh
[ "$*" = '-t list set inet clash wan_intercept_exclusions' ] && [ -e "$TEST_ROOT/active-wan-set" ]
EOF
chmod +x "$work/bin/nft"

# Opt in to real delays only for the isolated WAN baseline. All API, network
# and firewall commands still use the fixtures above. Never time compilation.
if [ "${1:-}" = --benchmark ]; then
    printf '%s\n' FORCE_DNS_REDIRECT=true INTERFACE_MODE=exclude AUTO_DETECT_WAN=true > "$work/settings"
    replace_sleep <<'EOF'
#!/bin/sh
exec /bin/sleep "$@"
EOF
    now_ms() { awk '{printf "%.0f\n", $1 * 1000}' /proc/uptime; }
    start=$(now_ms)
    PROXY_FIXTURE=persistent ACTION=ifup INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
    returned=$(now_ms)
    # Distinguish return from completion when provider work runs in the background.
    for n in $(seq 1 400); do
        if grep -q 'WAN update (iface=wan)' "$work/messages" 2>/dev/null &&
           [ -s "$work/forced-dns-refresh" ]; then break; fi
        /bin/sleep .1
    done
    grep -q 'WAN update (iface=wan)' "$work/messages"
    [ -s "$work/local" ] && [ -s "$work/http" ] || exit 1
    completed=$(now_ms)
    before=$(wc -l < "$work/forced-dns-refresh")
    for n in $(seq 1 10); do
        ACTION=ifupdate INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
    done
    # Fixed observation window after the last event, not a timing assertion.
    /bin/sleep 2
    after=$(wc -l < "$work/forced-dns-refresh")
    printf 'ifup_return_ms=%s provider_complete_ms=%s api_calls=%s local_updates=%s ifupdate_events=10 extra_wan_refresh_calls=%s\n' \
        "$((returned-start))" "$((completed-start))" "$(wc -l < "$work/http")" "$(wc -l < "$work/local")" "$((after-before))"
    exit 0
fi

# The real hook must return before the settling delay ends. Test the sourced
# form used by hotplug-call. No provider request may reach a replacement core.
cp "$work/bin/sleep" "$work/normal-sleep"
replace_sleep <<'EOF'
#!/bin/sh
: > "$TEST_ROOT/sleeping"
for n in $(seq 1 80); do
    [ ! -e "$TEST_ROOT/sleeping" ] && exit 0
    /bin/sleep .1
done
exit 1
EOF
for state in stopped replaced disconnected; do
    (
        ACTION=ifup INTERFACE=wan DEVICE=pppoe-wan sh -c '. "$TEST_ROOT/hotplug"'
        : > "$work/returned"
    ) &
    caller=$!
    for n in $(seq 1 40); do
        if [ -f "$work/returned" ] && [ -f "$work/sleeping" ]; then break; fi
        /bin/sleep .05
    done
    [ -f "$work/returned" ] && [ -f "$work/sleeping" ] || {
        echo "WAN hotplug did not return during the settling delay" >&2
        : > "$work/stopped"
        rm -f "$work/sleeping"
        wait "$caller" || :
        exit 1
    }
    wait "$caller"
    if flock -n "$work/lockfile" true; then exit 1; fi
    if [ "$state" = disconnected ]; then
        # A delayed ifdown can still see the old route.
        ACTION=ifdown INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
    else
        : > "$work/$state"
    fi
    rm -f "$work/sleeping"
    flock -w 3 "$work/lockfile" true
    [ ! -e "$work/http" ] && [ ! -e "$work/local" ] || exit 1
    if [ "$state" = disconnected ]; then
        [ -f "$work/reconnect" ]
        rm -f "$work/reconnect"
        rmdir "$work/pending-failover"
    fi
    rm -f "$work/$state" "$work/returned" "$work/pending"
done
replace_sleep < "$work/normal-sleep"
cp "$work/hotplug" "$work/async-hook"

# Subsequent assertions inspect completed work. Only the test copy waits for
# the provider child. Early exits (DNS only, duplicate, queued) stay immediate.
cat >> "$work/hotplug" <<'EOF'
if [ "${INTERRUPT_UPDATE:-0}" = 1 ]; then echo "$!" > "$TEST_ROOT/worker-pid"; fi
wait "$!"
EOF
ACTION=ifup INTERFACE=lan DEVICE=br-lan sh "$work/hotplug"
[ ! -e "$work/http" ]
# Firewall WAN exclusions refresh even with the optional resolver disabled
# and while the shared provider lock is occupied.
printf '%s\n' FORCE_DNS_REDIRECT=false INTERFACE_MODE=exclude AUTO_DETECT_WAN=true > "$work/settings"
(
    flock -n 8
    ACTION=ifup INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug" 8>&-
    for n in $(seq 1 30); do
        [ ! -e "$work/forced-dns-refresh" ] || break
        /bin/sleep .1
    done
    [ "$(cat "$work/forced-dns-refresh")" = refresh-wan-exclusions ]
    [ ! -e "$work/http" ] && [ ! -e "$work/dns-calls" ]
    flock -u 8
) 8>>"$work/lockfile"

# Hold the leading refresh while mixed updates arrive. The follow-up must
# use the latest live state, including changes made after the last event.
printf 'first\n' > "$work/state"
: > "$work/hold"
ACTION=ifupdate INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
for n in $(seq 1 100); do [ ! -s "$work/seen" ] || break; /bin/sleep .02; done
[ "$(cat "$work/seen")" = first ]
for n in 1 2 3 4 5; do
    ACTION=ifupdate INTERFACE=lan DEVICE=br-lan sh "$work/hotplug"
    ACTION=ifupdate INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
done
printf 'latest\n' > "$work/state"
rm "$work/hold"
for n in $(seq 1 150); do grep -qx latest "$work/seen" && break; /bin/sleep .02; done
flock -w 4 "$work/exclusions.flock" true
printf 'first\nlatest\n' > "$work/expected"
cmp "$work/expected" "$work/seen" || { echo 'Repeated WAN/LAN updates did not converge' >&2; exit 1; }
rm "$work/state"

# Route loss and a pending failover cannot wait behind ordinary updates.
(
    flock -n 5
    for urgent in route-missing pending-failover; do
        rm -f "$work/forced-dns-refresh"
        mkdir "$work/$urgent"
        ACTION=ifupdate INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug" 5>&-
        for n in $(seq 1 100); do
            [ ! -s "$work/forced-dns-refresh" ] || break
            /bin/sleep .02
        done
        [ -s "$work/forced-dns-refresh" ] && [ ! -e "$work/exclusions.pending" ] || exit 1
        rmdir "$work/$urgent"
    done
) 5>>"$work/exclusions.flock"

# No second ifupdate is needed. A stopped core cancels the retry and
# persistent disagreement cannot start an unbounded loop.
for scenario in retry unstable stop; do
    rm -f "$work/forced-dns-refresh" "$work/messages"
    SNAPSHOT_FIXTURE=$scenario ACTION=ifupdate INTERFACE=lan DEVICE=br-lan sh "$work/hotplug"
    for n in $(seq 1 100); do
        [ ! -s "$work/forced-dns-refresh" ] || break
        /bin/sleep .02
    done
    flock -w 4 "$work/exclusions.flock" true
    expected=2
    if [ "$scenario" = stop ]; then expected=1; rm "$work/stopped"; fi
    [ "$(wc -l < "$work/forced-dns-refresh")" -eq "$expected" ]
    if [ "$scenario" = unstable ]; then
        grep -q "WAN state still unconfirmed" "$work/messages"
    else
        [ ! -s "$work/messages" ]
    fi
done

rm -f "$work/forced-dns-refresh"
ACTION=ifupdate INTERFACE=lan DEVICE=br-lan sh "$work/hotplug"
for n in $(seq 1 30); do
    [ ! -e "$work/forced-dns-refresh" ] || break
    /bin/sleep .1
done
[ "$(cat "$work/forced-dns-refresh")" = refresh-wan-exclusions ]
[ ! -e "$work/http" ] && [ ! -e "$work/dns-calls" ]

rm -f "$work/forced-dns-refresh"
printf '%s\n' FORCE_DNS_REDIRECT=false INTERFACE_MODE=explicit > "$work/settings"
: > "$work/active-wan-set"
ACTION=ifupdate INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
for n in $(seq 1 30); do
    [ ! -e "$work/forced-dns-refresh" ] || break
    /bin/sleep .1
done
[ "$(cat "$work/forced-dns-refresh")" = refresh-wan-exclusions ]
rm "$work/active-wan-set"

printf '%s\n' WAN_DNS_ENABLED=true > "$work/settings"
touch "$work/route-missing"
LOCAL_FIXTURE=persistent ACTION=ifup INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug" &
first=$!
i=0
while [ ! -f "$work/in-delay" ] && [ "$i" -lt 5 ]; do
    /bin/sleep 1
    i=$((i + 1))
done
[ -f "$work/in-delay" ]
ACTION=ifup INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
[ ! -e "$work/dns-calls" ]
rm -f "$work/route-missing"
# Keep the provider sleep on hold: DNS must catch the route independently.
for n in $(seq 1 30); do
    [ ! -e "$work/dns-calls" ] || break
    /bin/sleep .1
done
[ "$(cat "$work/dns-calls")" = start ]
[ ! -e "$work/http" ]
rm -f "$work/in-delay"
wait "$first"
[ "$(cat "$work/dns-calls")" = start ]
[ ! -e "$work/lock" ]
# A live route must refresh DNS even when the provider lock is occupied
# and the non-reconnect provider branch will exit immediately.
(
    flock -n 8
    ACTION=ifup INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug" 8>&-
    flock -u 8
) 8>>"$work/lockfile"
[ "$(wc -l < "$work/dns-calls")" -eq 2 ]
printf '%s\n' 'GET /providers/proxies' 'PUT /providers/proxies/Subscription' \
    'PUT /providers/proxies/Subscription' \
    'GET /providers/rules' 'PUT /providers/rules/Remote' > "$work/expected"
cmp "$work/expected" "$work/http"
[ "$(grep -Fxc wan-update "$work/local")" -eq 2 ]
grep -Fxq -- '-p daemon.warn -t clash-hotplug WAN update (iface=wan): proxies: 0 ok, 1 failed (first failure: HTTP 502); rules: 0 ok, 1 failed (first failure: curl exit 28); local firewall and proxy cache: deferred' "$work/messages"
[ "$(wc -l < "$work/messages")" -eq 1 ]
rm -f "$work/http" "$work/local" "$work/messages"
replace_sleep <<'EOF'
#!/bin/sh
if [ "$1" = 3 ] && [ "${DROP_ROUTE_DURING_RETRY:-0}" = 1 ]; then
    : > "$TEST_ROOT/route-missing"
fi
EOF
LOCAL_FIXTURE=temporary PROXY_FIXTURE=temporary ACTION=ifup INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
cmp "$work/expected" "$work/http"
grep -Fq 'proxies: 1 ok, 0 failed; rules: 0 ok, 1 failed' "$work/messages"
[ "$(grep -Fxc wan-update "$work/local")" -eq 2 ]
grep -Fq 'local firewall and proxy cache: completed' "$work/messages"
if grep -Eq '503|fixture-secret|Subscription' "$work/messages"; then exit 1; fi
rm -f "$work/http" "$work/local" "$work/messages"
LOCAL_FIXTURE=failure PROXY_FIXTURE=unauthorized ACTION=ifup INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
[ "$(grep -Fc 'PUT /providers/proxies/Subscription' "$work/http")" -eq 1 ]
grep -Fq 'proxies: 0 ok, 1 failed (first failure: HTTP 401)' "$work/messages"
[ "$(cat "$work/local")" = wan-update ]
grep -Fq 'local firewall and proxy cache: failed (exit 1)' "$work/messages"
grep -q '^-p daemon.err ' "$work/messages"
rm -f "$work/http" "$work/local" "$work/messages"
LOCAL_FIXTURE=persistent DROP_ROUTE_DURING_RETRY=1 ACTION=ifup INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
printf '%s\n' 'GET /providers/proxies' 'PUT /providers/proxies/Subscription' | cmp - "$work/http"
[ ! -e "$work/local" ]
grep -Fq 'WAN update cancelled: uplink changed' "$work/messages"
[ -e "$work/route-missing" ]
rm -f "$work/route-missing"

# SIGKILL bypasses the EXIT trap. Once the delayed child leaves, the next
# WAN event must run and clean the abandoned working directory.
rm -f "$work/http" "$work/local" "$work/messages"
replace_sleep <<'EOF'
#!/bin/sh
if [ "${INTERRUPT_UPDATE:-0}" = 1 ]; then
    : > "$TEST_ROOT/interrupted-delay"
    while [ -e "$TEST_ROOT/interrupted-delay" ]; do /bin/sleep 0.1; done
    : > "$TEST_ROOT/delay-finished"
fi
EOF
INTERRUPT_UPDATE=1 ACTION=ifup INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug" &
interrupted=$!
for n in 1 2 3 4 5; do
    [ ! -e "$work/interrupted-delay" ] || break
    /bin/sleep 1
done
[ -e "$work/interrupted-delay" ]
replace_sleep < "$work/bin/sleep"
kill -KILL "$(cat "$work/worker-pid")"
wait "$interrupted" 2>/dev/null || :
rm -f "$work/interrupted-delay"
for n in 1 2 3 4 5; do
    [ ! -e "$work/delay-finished" ] || break
    /bin/sleep 1
done
[ -e "$work/delay-finished" ]
flock -w 2 "$work/lockfile" true
[ -d "$work/lock" ]
printf '%s\n' 'stale fixture' > "$work/lock/auth"
printf '%s\n' 'stale response' > "$work/lock/response"
ACTION=ifup INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
cmp "$work/expected" "$work/http"
[ "$(cat "$work/local")" = wan-update ]
[ -f "$work/lockfile" ]
[ ! -e "$work/lock" ]

rm -f "$work/http" "$work/local" "$work/messages"
: > "$work/route-missing"
ACTION=ifup INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
[ -f "$work/pending" ]
ACTION=ifupdate INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
[ ! -e "$work/http" ]
[ -f "$work/pending" ]
rm -f "$work/route-missing"
replace_sleep <<'EOF'
#!/bin/sh
if [ "$1" = 1 ]; then
    : > "$TEST_ROOT/late-update-waiting"
    exec /bin/sleep 1
fi
EOF
(
    flock -n 8
    (
        ACTION=ifupdate INTERFACE=wan DEVICE=pppoe-wan sh "$work/async-hook"
        : > "$work/late-returned"
    ) 8>&- &
    late_update=$!
    for n in 1 2 3 4 5; do
        if [ -e "$work/late-update-waiting" ] && [ -e "$work/late-returned" ]; then break; fi
        /bin/sleep 1
    done
    [ -e "$work/late-update-waiting" ]
    [ -e "$work/late-returned" ]
    if flock -n "$work/late-lock" true; then exit 1; fi
    ACTION=ifupdate INTERFACE=wan DEVICE=pppoe-wan sh "$work/async-hook" 8>&-
    [ ! -e "$work/http" ]
    flock -u 8
    wait "$late_update"
) 8>>"$work/lockfile"
flock -w 4 "$work/late-lock" true
flock -w 4 "$work/lockfile" true
cmp "$work/expected" "$work/http"
[ "$(cat "$work/local")" = wan-update ]
[ ! -e "$work/pending" ]
grep -Fq 'WAN update (iface=wan):' "$work/messages"
ACTION=ifupdate INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
cmp "$work/expected" "$work/http"
[ "$(cat "$work/local")" = wan-update ]

# A real reconnect arriving during provider I/O must run after that cycle.
rm -f "$work/http" "$work/local" "$work/messages"
HOLD_PROVIDER=1 ACTION=ifup INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug" &
old_update=$!
for n in 1 2 3 4 5; do
    [ -e "$work/provider-held" ] && break
    /bin/sleep 1
done
[ -e "$work/provider-held" ]
ACTION=ifdown INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
reconnect_recorded=false
[ ! -f "$work/reconnect" ] || reconnect_recorded=true
ACTION=ifup INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
ACTION=ifup INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
provider_gets_before_release=$(grep -Fxc 'GET /providers/proxies' "$work/http")
: > "$work/release-provider"
wait "$old_update"
[ "$reconnect_recorded" = true ]
[ "$provider_gets_before_release" -eq 1 ]
for n in 1 2 3 4 5; do
    if [ -f "$work/local" ] && grep -Fxq wan-update "$work/local"; then break; fi
    /bin/sleep 1
done
{ printf '%s\n' 'GET /providers/proxies'; cat "$work/expected"; } | cmp - "$work/http"
[ "$(cat "$work/local")" = wan-update ]
[ ! -e "$work/reconnect" ]
flock -w 2 "$work/lockfile" true

# A backup uplink taking the default route must get one turn after the old
# uplink stops its in-flight provider request.
rm -f "$work/http" "$work/local" "$work/messages" "$work/provider-held" "$work/release-provider"
HOLD_PROVIDER=1 ACTION=ifup INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug" &
old_update=$!
for n in 1 2 3 4 5; do
    [ -e "$work/provider-held" ] && break
    /bin/sleep 1
done
[ -e "$work/provider-held" ]
: > "$work/backup-route"
ACTION=ifup INTERFACE=backup DEVICE=pppoe-backup sh "$work/hotplug"
ACTION=ifup INTERFACE=backup DEVICE=pppoe-backup sh "$work/hotplug"
provider_gets_before_release=$(grep -Fxc 'GET /providers/proxies' "$work/http")
: > "$work/release-provider"
wait "$old_update"
[ "$provider_gets_before_release" -eq 1 ]
for n in 1 2 3 4 5; do
    if [ -f "$work/local" ] && grep -Fxq wan-update "$work/local"; then break; fi
    /bin/sleep 1
done
{ printf '%s\n' 'GET /providers/proxies'; cat "$work/expected"; } | cmp - "$work/http"
[ "$(cat "$work/local")" = wan-update ]
grep -Fq 'WAN update (iface=backup):' "$work/messages"
flock -w 2 "$work/uplink-pppoe-backup.flock" true

# The queued event may lose its route before getting the common lock.
rm -f "$work/http" "$work/local"
(
    flock -n 8
    ACTION=ifup INTERFACE=backup DEVICE=pppoe-backup sh "$work/hotplug" 8>&-
    rm -f "$work/backup-route"
) 8>>"$work/lockfile"
flock -w 2 "$work/uplink-pppoe-backup.flock" true
[ ! -e "$work/http" ]
[ ! -e "$work/local" ]

# No backup ifup is emitted when an already-up interface becomes preferred.
ACTION=ifdown INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
[ ! -e "$work/http" ]
cat > "$work/route-list" <<'EOF'
default dev pppoe-wan metric 1 linkdown
default dev tertiary metric 30
default metric 20
    nexthop via 192.0.2.1 dev pppoe-wan weight 1 dead
    nexthop via 198.51.100.1 dev pppoe-backup weight 1
EOF
ACTION=ifdown INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
for n in 1 2 3 4 5; do
    if [ -f "$work/local" ] && grep -Fxq wan-update "$work/local"; then break; fi
    /bin/sleep 1
done
cmp "$work/expected" "$work/http"
[ "$(cat "$work/local")" = wan-update ]
flock -w 2 "$work/uplink-pppoe-backup.flock" true
rm -f "$work/route-list"

# The backup default route can become visible only in a later ifupdate.
rm -f "$work/http" "$work/local"
: > "$work/route-missing"
ACTION=ifdown INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
[ -d "$work/pending-failover" ]
ACTION=ifupdate INTERFACE=backup DEVICE=pppoe-backup sh "$work/hotplug"
[ ! -e "$work/http" ]
rm -f "$work/route-missing"
: > "$work/backup-route"
ACTION=ifupdate INTERFACE=tertiary DEVICE=tertiary sh "$work/hotplug"
[ ! -e "$work/http" ]
(
    flock -n 8
    ACTION=ifupdate INTERFACE=backup DEVICE=pppoe-backup sh "$work/hotplug" 8>&-
    ACTION=ifupdate INTERFACE=backup DEVICE=pppoe-backup sh "$work/hotplug" 8>&-
    [ -d "$work/pending-failover" ]
    [ ! -e "$work/http" ]
) 8>>"$work/lockfile"
for n in 1 2 3 4 5; do
    if [ -f "$work/local" ] && grep -Fxq wan-update "$work/local"; then break; fi
    /bin/sleep 1
done
flock -w 2 "$work/uplink-pppoe-backup.flock" true
[ ! -e "$work/pending-failover" ]
ACTION=ifupdate INTERFACE=backup DEVICE=pppoe-backup sh "$work/hotplug"
cmp "$work/expected" "$work/http"
[ "$(cat "$work/local")" = wan-update ]
rm -f "$work/backup-route"

printf '%s\n' 'external-controller: 192.0.2.10:9090' > "$work/config.yaml"
rm -f "$work/http" "$work/local"
printf '%s\n' '#!/bin/sh' 'exit 0' | replace_sleep
ACTION=ifup INTERFACE=wan DEVICE=pppoe-wan sh "$work/hotplug"
[ ! -e "$work/http" ]
[ "$(cat "$work/local")" = wan-update ]
grep -Fq 'providers skipped: API controller is not loopback-bound' "$work/messages"
echo 'WAN provider hotplug selects HTTP providers, coalesces events and reports partial failures.'

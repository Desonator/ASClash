#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
if [ -z "${DNSMASQ_BIN:-}" ]; then
    echo 'Skipping WAN DNS transition traffic check: DNSMASQ_BIN is not set.'
    exit 0
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

"${GO_BIN:-go}" build -o "$work/query" "$root/tests/helpers/device-bypass-dns-query.go"
cat > "$work/rules" <<'EOF'
#!/bin/sh
case "$*" in
    'device-bypass-failed listener-lost nowait')
        [ "${REJECT_SUSPEND:-false}" != true ] || exit 1
        if "$REAL_NFT" -t list chain inet clash device_bypass_dns >/dev/null 2>&1; then
            "$REAL_NFT" flush chain inet clash device_bypass_dns || exit 1
            printf 'suspended\n' > suspended
        fi
        ;;
    device-bypass-recover*) ;;
    *) exit 1 ;;
esac
EOF
chmod +x "$work/rules"
listener_lib="$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh"
sed -e "s@/usr/sbin/dnsmasq@$DNSMASQ_BIN@g" \
    -e "s@/opt/clash/lib/asclash-dns-listener.sh@$listener_lib@g" \
    -e "s@/opt/clash/bin/clash-rules@$work/rules@g" \
    -e "s@/tmp/clash/device-bypass.suspended@$work/suspended@g" \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-bypass-dns-watch" > "$work/watch"
sed -n -e '/^apply_nft_device_bypass() {/,/^}/p' -e '/^cleanup_dns_guards() {/,/^}/p' \
    -e '/^read_dns_guard_handle() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" |
    sed "s@/opt/clash/lib/asclash-dns-listener.sh@$listener_lib@g" > "$work/functions"
mkdir "$work/bin"
cat > "$work/bin/nft" <<'EOF'
#!/bin/sh
case "$*" in
    "delete table inet handle "*)
        [ "${REJECT_GUARD_SWEEP:-false}" != true ] || exit 1
        [ "${REJECT_GUARD_DELETE:-false}" != true ] || exit 1
        if [ ! -e "$FAILURE_FILE" ]; then
            : > "$FAILURE_FILE"
            exit 1
        fi
        ;;
    "-a -e -f -"|"-a -s -e -f -")
        if [ -n "${CHANGE_GUARD_ON_CREATE:-}" ]; then
            reply=$("$REAL_NFT" "$@") || exit 1
            table=$(printf '%s\n' "$reply" | awk '$1 == "create" && $2 == "table" { print $4 }')
            "$REAL_NFT" delete table inet "$table" || exit 1
            if [ "$CHANGE_GUARD_ON_CREATE" = replace ]; then
                "$REAL_NFT" "create table inet $table { comment \"replacement-at-launch\"; }" || exit 1
            fi
            printf '%s\n' "$table" > changed-guard
            printf '%s\n' "$reply"
            exit 0
        fi
        if [ -n "${PAUSE_GUARD_CREATE:-}" ]; then
            "$REAL_NFT" "$@" || exit 1
            : > "$PAUSE_GUARD_CREATE"
            sleep 2
            exit 0
        fi
        ;;
esac
exec "$REAL_NFT" "$@"
EOF
chmod +x "$work/bin/nft"
REAL_NFT=$(command -v nft)
FAILURE_FILE="$work/guard-delete-failed"
export REAL_NFT FAILURE_FILE

PATH="$work/bin:$PATH" unshare -Urn sh -eu -c '
    cd "$1"
    . ./functions
    unshare -n sleep 50 & peer=$!
    watcher=
    cleanup() {
        [ -z "$watcher" ] || kill "$watcher" 2>/dev/null || :
        kill "$peer" 2>/dev/null || :
        wait 2>/dev/null || :
    }
    trap cleanup EXIT
    ip link set lo up
    ip link add router0 type veth peer name client0
    ip link set client0 netns "$peer"
    ip addr add 192.0.2.1/24 dev router0
    ip link set router0 up
    nsenter -t "$peer" -n ip addr add 192.0.2.2/24 dev client0
    nsenter -t "$peer" -n ip addr add 192.0.2.3/24 dev client0
    nsenter -t "$peer" -n ip link set client0 up

    # Use a non-default port to verify that protection follows the listener.
    DEVICE_BYPASS_DNS_PORT=1153
    device_bypass_sources=192.0.2.2/32
    device_bypass_interface=router0
    MARK_TPROXY=0x1 MARK_TUN_UDP=0x3
    sh ./watch --no-daemon --conf-file=/dev/null --no-resolv --no-hosts \
        --interface=router0 --port="$DEVICE_BYPASS_DNS_PORT" \
        --address=/audit.test/203.0.113.53 > dns.log 2>&1 & watcher=$!
    probe() { ./query "$1" 127.0.0.1 audit.test 203.0.113.53 "127.0.0.1:$DEVICE_BYPASS_DNS_PORT"; }
    check_direct_blocked() {
        if nsenter -t "$peer" -n ./query "$1" 192.0.2.3 audit.test 203.0.113.53 "192.0.2.1:$DEVICE_BYPASS_DNS_PORT" 2>/dev/null; then
            printf "%s\n" "Unselected LAN client reached the WAN DNS port during $2 ($1)" >&2
            exit 1
        fi
    }
    for proto in udp tcp; do
        probe "$proto"
        check_direct_blocked "$proto" startup
    done
    kill -USR1 "$watcher"
    probe udp
    probe tcp

    nft add table inet clash
    nft add chain inet clash mangle "{ type filter hook prerouting priority -150; policy accept; }"
    apply_nft_device_bypass 198.18.0.0/15
    for proto in udp tcp; do
        nsenter -t "$peer" -n ./query "$proto" 192.0.2.2 audit.test 203.0.113.53
    done

    nft delete table inet clash
    for proto in udp tcp; do
        probe "$proto"
        check_direct_blocked "$proto" teardown
    done
    nft add table inet clash
    nft add chain inet clash mangle "{ type filter hook prerouting priority -150; policy accept; }"
    apply_nft_device_bypass 198.18.0.0/15
    kill "$watcher"
    if ! wait "$watcher"; then
        echo "The watcher did not recover from a transient guard deletion failure" >&2
        exit 1
    fi
    if nft list chain inet clash device_bypass_dns | grep -Fq "redirect"; then
        echo "Stopping LAN DNS left redirects to a closed port" >&2
        exit 1
    fi
    grep -Fxq suspended suspended
    nft delete table inet clash
    [ -e "$FAILURE_FILE" ]
    if nft list table inet "asclash_dns_guard_$watcher" >/dev/null 2>&1; then
        echo "The stopped resolver left its guard installed" >&2
        exit 1
    fi
    "$DNSMASQ_BIN" --no-daemon --conf-file=/dev/null --no-resolv --no-hosts \
        --interface=router0 --port="$DEVICE_BYPASS_DNS_PORT" \
        --address=/audit.test/203.0.113.53 > replacement.log 2>&1 & watcher=$!
    for proto in udp tcp; do
        nsenter -t "$peer" -n ./query "$proto" 192.0.2.3 audit.test 203.0.113.53 "192.0.2.1:$DEVICE_BYPASS_DNS_PORT"
    done
    kill "$watcher"
    wait "$watcher" 2>/dev/null || :
    rm suspended
    REJECT_SUSPEND=true PAUSE_GUARD_CREATE="$1/guard-created" sh ./watch --no-daemon --conf-file=/dev/null --no-resolv --no-hosts \
        --interface=router0 --port="$DEVICE_BYPASS_DNS_PORT" > startup.log 2>&1 & watcher=$!
    for attempt in 1 2 3 4 5; do
        [ ! -e "$1/guard-created" ] || break
        sleep 0.1
    done
    [ -e "$1/guard-created" ]
    kill "$watcher"
    wait "$watcher"
    grep -Fxq suspended suspended
    if nft list table inet "asclash_dns_guard_$watcher" >/dev/null 2>&1; then
        echo "A signal during watcher startup left the guard installed" >&2
        exit 1
    fi
    watcher=

    # A failed deletion leaves a marked table for the periodic recovery.
    REJECT_GUARD_DELETE=true sh ./watch --no-daemon --conf-file=/dev/null --no-resolv --no-hosts \
        --listen-address=127.0.0.1 --bind-interfaces --port="$DEVICE_BYPASS_DNS_PORT" \
        --server=192.0.2.53 --address=/audit.test/203.0.113.53 > orphan.log 2>&1 & watcher=$!
    probe udp
    started=$(awk "{ sub(/^.*\\) /, \"\"); print \$20 }" "/proc/$watcher/stat")
    kill "$watcher"
    if wait "$watcher"; then exit 1; fi
    orphan="asclash_dns_guard_$watcher"
    watcher=
    nft list table inet "$orphan" | grep -Fq "192.0.2.53"
    nft list table inet "$orphan" | grep -Fq "\"asclash-wan-dns-guard:$started\""
    nft "create table inet asclash_dns_guard_$peer { comment \"asclash-wan-dns-guard\"; }"
    nft "create table inet asclash_dns_guard_99999999"
    if REJECT_GUARD_SWEEP=true cleanup_dns_guards; then
        echo "Recovery accepted a rejected guard deletion" >&2
        exit 1
    fi
    nft list table inet "$orphan" >/dev/null
    cleanup_dns_guards
    if nft list table inet "$orphan" >/dev/null 2>&1; then
        echo "The expired WAN DNS guard survived recovery" >&2
        exit 1
    fi
    nft list table inet "asclash_dns_guard_$peer" >/dev/null
    nft list table inet asclash_dns_guard_99999999 >/dev/null
    candidate=asclash_dns_guard_$peer
    started=$(awk "{ sub(/^.*\\) /, \"\"); print \$20 }" "/proc/$peer/stat")
    nft delete table inet "$candidate"
    nft "create table inet $candidate { comment \"asclash-wan-dns-guard:$((started + 1))\"; }"
    cleanup_dns_guards
    if nft list table inet "$candidate" >/dev/null 2>&1; then
        echo "A reused PID kept the previous listener’s WAN DNS guard installed" >&2
        exit 1
    fi
    nft "create table inet $candidate { comment \"asclash-wan-dns-guard:$started\"; }"
    cleanup_dns_guards
    nft list table inet "$candidate" >/dev/null
    nft delete table inet "$candidate"
    for race in read delete replace; do
        candidate=asclash_dns_guard_99999998
        command nft "create table inet $candidate { comment \"asclash-wan-dns-guard\"; }"
        nft() {
            case "$race:$*" in
                "read:-a -t list table inet $candidate"|"delete:delete table inet handle "*|"replace:delete table inet handle "*)
                    command nft delete table inet "$candidate" || return 1
                    if [ "$race" = replace ]; then
                        command nft "create table inet $candidate { comment \"other owner\"; }" || return 1
                    fi
                    ;;
            esac
            command nft "$@"
        }
        cleanup_dns_guards
        unset -f nft
        if [ "$race" = replace ]; then
            nft list table inet "$candidate" | grep -Fq "\"other owner\""
        elif nft list table inet "$candidate" >/dev/null 2>&1; then
            exit 1
        fi
    done

    sh ./watch --no-daemon --conf-file=/dev/null --no-resolv --no-hosts \
        --listen-address=127.0.0.1 --bind-interfaces --port="$DEVICE_BYPASS_DNS_PORT" \
        --server=192.0.2.53 --address=/audit.test/203.0.113.53 > swapped.log 2>&1 & watcher=$!
    probe udp
    swapped="asclash_dns_guard_$watcher"
    nft delete table inet "$swapped"
    nft "create table inet $swapped { comment \"replacement\"; }"
    kill "$watcher"
    wait "$watcher"
    watcher=
    if ! nft list table inet "$swapped" | grep -Fq "\"replacement\""; then
        echo "Stopping the watcher deleted an unrelated replacement table" >&2
        exit 1
    fi
    for change in delete replace; do
        rc=0
        CHANGE_GUARD_ON_CREATE="$change" timeout 2 sh ./watch --no-daemon --conf-file=/dev/null \
            --no-resolv --no-hosts --interface=router0 --port="$DEVICE_BYPASS_DNS_PORT" > "$change-at-launch.log" 2>&1 || rc=$?
        if [ "$rc" -ne 1 ]; then
            echo "DNS listener survived $change of its guard before launch" >&2
            exit 1
        fi
        if [ "$change" = replace ]; then
            nft list table inet "$(cat changed-guard)" | grep -Fq "\"replacement-at-launch\""
        fi
    done

    for change in delete prerouting output replace; do
        rm -f suspended
        sh ./watch --no-daemon --conf-file=/dev/null --no-resolv --no-hosts \
            --interface=router0 --port="$DEVICE_BYPASS_DNS_PORT" --server=192.0.2.53 \
            --address=/audit.test/203.0.113.53 > "live-$change.log" 2>&1 & watcher=$!
        probe udp
        table="asclash_dns_guard_$watcher"
        case "$change" in
            delete) nft delete table inet "$table" ;;
            prerouting|output) nft flush chain inet "$table" "$change" ;;
            replace)
                handle=$(nft -a -s list chain inet "$table" prerouting | awk "/counter drop/ { print \$NF }")
                nft replace rule inet "$table" prerouting handle "$handle" counter
                ;;
        esac
        kill -USR1 "$watcher"
        for attempt in 1 2 3 4 5 6 7 8 9 10; do
            kill -0 "$watcher" 2>/dev/null || break
            sleep .1
        done
        if kill -0 "$watcher" 2>/dev/null; then
            echo "DNS watcher ignored live guard change: $change" >&2
            exit 1
        fi
        rc=0
        wait "$watcher" || rc=$?
        [ "$rc" -eq 1 ]
        watcher=
        if ss -lntu | grep -Eq ":$DEVICE_BYPASS_DNS_PORT[[:space:]]"; then
            echo "DNS sockets remained open after losing the active guard" >&2
            exit 1
        fi
    done
' sh "$work"
echo 'WAN DNS blocks direct LAN requests before apply and after teardown, preserving loopback and bypass redirects.'

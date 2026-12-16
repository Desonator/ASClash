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
sed -e "s@/usr/sbin/dnsmasq@$DNSMASQ_BIN@g" \
    -e "s@/opt/clash/bin/clash-rules@/bin/true@g" \
    -e "s@/tmp/clash/device-bypass.suspended@$work/suspended@g" \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-bypass-dns-watch" > "$work/watch"
sed -n '/^apply_nft_device_bypass() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" > "$work/functions"

unshare -Urn sh -eu -c '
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
    kill "$watcher"
    wait "$watcher"
    if nft list table inet "asclash_dns_guard_$watcher" >/dev/null 2>&1; then
        echo "The stopped resolver left its guard installed" >&2
        exit 1
    fi
    watcher=
' sh "$work"
echo 'WAN DNS blocks direct LAN requests before apply and after teardown, preserving loopback and bypass redirects.'

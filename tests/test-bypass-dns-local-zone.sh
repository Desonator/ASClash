#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
if [ -z "${DNSMASQ_BIN:-}" ]; then
    echo 'Skipping bypass DNS local-zone traffic check: DNSMASQ_BIN is not set.'
    exit 0
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
runtime="$root/luci-app-asclash/rootfs/opt/clash"
mkdir -p "$work/lib/grouped-go"
cp "$runtime/lib/asclash-dns-listener.sh" "$work/lib/"
(
    cd "$root/luci-app-asclash/src/cidr-intersect"
    "${GO_BIN:-go}" build -mod=readonly -tags listparser -o "$work/lib/grouped-go/cidr-intersect" .
)
"${GO_BIN:-go}" build -o "$work/query" "$root/tests/helpers/device-bypass-dns-query.go"
sed -e "s@^CLASH_DIR=/opt/clash@CLASH_DIR=$work@" \
    -e "s@/opt/clash/settings@$work/settings@g" \
    -e 's@/opt/clash/bin/clash-rules@mock_rules@g' \
    -e "s@/opt/clash/bin/asclash-bypass-dns-watch@$work/watch@g" \
    -e "s@/var/run/asclash-bypass-dns.pid@$work/bypass.pid@g" \
    "$runtime/bin/asclash-bypass-dns" > "$work/service"
sed -e "s@/usr/sbin/dnsmasq@$DNSMASQ_BIN@g" \
    -e "s@/opt/clash/lib/asclash-dns-listener.sh@$work/lib/asclash-dns-listener.sh@g" \
    -e "s@/opt/clash/bin/clash-rules@/bin/true@g" \
    -e "s@/tmp/clash/device-bypass.suspended@$work/suspended@g" \
    "$runtime/bin/asclash-bypass-dns-watch" > "$work/watch"
chmod +x "$work/watch"
sed -n -e '/^apply_nft_output_rules() {/,/^}/p' \
    -e '/^apply_nft_interface_exclusion_output() {/,/^}/p' \
    -e '/^apply_nft_clash_exclusions_output() {/,/^}/p' "$runtime/bin/clash-rules" > "$work/output-functions"
printf '%s\n' DEVICE_BYPASS_DNS_UPSTREAM=192.0.2.53 WAN_DNS_ENABLED=true > "$work/settings"

unshare -Urn sh -eu -c '
    cd "$1"
    . ./service
    CLASH_DIR="$1"
    unshare -n sleep 40 & peer=$!
    main= upstream= watch_pid=
    cleanup() {
        for process in "$watch_pid" "$main" "$upstream" "$peer"; do
            [ -z "$process" ] || kill "$process" 2>/dev/null || :
        done
        wait 2>/dev/null || :
    }
    trap cleanup EXIT
    ip link set lo up
    ip link add router0 type veth peer name client0
    ip link set client0 netns "$peer"
    ip addr add 192.0.2.1/24 dev router0
    ip link set router0 up
    nsenter -t "$peer" -n ip addr add 192.0.2.53/24 dev client0
    nsenter -t "$peer" -n ip link set client0 up

    nsenter -t "$peer" -n "$DNSMASQ_BIN" --no-daemon --conf-file=/dev/null --no-resolv --no-hosts \
        --listen-address=192.0.2.53 --bind-interfaces --address=/audit-wan.test/203.0.113.53 > wan.log 2>&1 & upstream=$!
    . ./output-functions
    msg() { :; }
    is_ipcidr_whitelist_mode() { return 0; }
    PROXY_MODE=redirect_tun MARK_TPROXY=1 MARK_TUN_UDP=3 MARK_CLASH_ROUTING=2 TPROXY_PORT=7894
    ip link add clash-tun type dummy
    ip link set clash-tun up
    ip route add default dev clash-tun table 101
    ip rule add pref 1001 fwmark 3 table 101
    nft add table inet clash
    nft add chain inet clash output "{ type route hook output priority -98; policy accept; }"
    nft add set inet clash direct_subnets "{ type ipv4_addr; }"
    nft add set inet clash fakeip_whitelist "{ type ipv4_addr; }"
    nft add element inet clash fakeip_whitelist "{ 192.0.2.53, 192.0.2.55 }"
    apply_nft_output_rules "" whitelist 198.18.0.0/15
    nft add chain inet clash witness "{ type filter hook postrouting priority 0; policy accept; }"
    nft add rule inet clash witness oifname router0 ip daddr 192.0.2.53 udp dport 53 meta mark 2 counter comment wan-udp
    nft add rule inet clash witness oifname router0 ip daddr 192.0.2.53 tcp dport 53 meta mark 2 counter comment wan-tcp
    nft add rule inet clash witness oifname clash-tun ip daddr 192.0.2.53 udp dport 853 counter comment normal-cidr
    nft add rule inet clash witness oifname clash-tun ip daddr 192.0.2.55 udp dport 53 counter comment other-dns
    mock_rules() {
        case "$1" in device-bypass-selected) return 0 ;; device-bypass-interface) printf "%s\n" router0 ;; *) return 1 ;; esac
    }
    uci() {
        case "$*" in
            "-q -X show dhcp.@dnsmasq[0]") printf "%s\n" dhcp.cfg01=dnsmasq ;;
            *.domain) printf "%s\n" home.arpa ;;
            *.local) printf "%s\n" /home.arpa/ ;;
            *.port) printf "%s\n" "$MAIN_PORT" ;;
            *) return 1 ;;
        esac
    }
    ubus() { printf "{"dnsmasq":{"instances":{"cfg01":{"pid":%s}}}}\n" "$main"; }
    jsonfilter() {
        [ "$4" = "@.dnsmasq.instances[\"cfg01\"].pid" ] || return 1
        printf "%s\n" "$main"
    }
    netstat() {
        ss -H -4 -lntup | awk "
            /dnsmasq/ {
                id=\$7; sub(/^.*pid=/, \"\", id); sub(/,.*\$/, \"\", id)
                print \$1, 0, 0, \$5, \$6, (\$1==\"tcp\" ? \"LISTEN\" : \"\"), id \"/dnsmasq\"
            }
        "
    }
    procd_open_instance() { :; }
    procd_close_instance() { :; }
    procd_set_param() {
        [ "$1" = command ] || return 0
        shift
        printf "%s\n" "$@" > args
    }
    for MAIN_PORT in 53 8053; do
        "$DNSMASQ_BIN" --no-daemon --conf-file=/dev/null --no-resolv --no-hosts \
            --listen-address=192.0.2.1 --port="$MAIN_PORT" --bind-interfaces --local=/home.arpa/ \
            --address=/router.home.arpa/192.0.2.1 > main.log 2>&1 & main=$!
        ./query udp 192.0.2.1 router.home.arpa 192.0.2.1 "192.0.2.1:$MAIN_PORT"
        if ! (start_service) ||
           ! grep -Fxq -- "--interface=router0" args ||
           ! grep -Fxq -- "--server=/home.arpa/192.0.2.1#$MAIN_PORT" args; then
            echo "The bypass resolver did not keep LAN DNS with main port $MAIN_PORT" >&2
            exit 1
        fi
        set --
        while IFS= read -r arg; do
            # The test user namespace cannot switch to the dnsmasq system group.
            [ "$arg" != --keep-in-foreground ] || arg=--no-daemon
            set -- "$@" "$arg"
        done < args
        "$@" --log-facility=- > bypass.log 2>&1 & watch_pid=$!
        for proto in udp tcp; do
            ./query "$proto" 127.0.0.1 router.home.arpa 192.0.2.1 127.0.0.1:1053
            if ! ./query "$proto" 127.0.0.1 audit-wan.test 203.0.113.53 127.0.0.1:1053; then
                echo "Selective interception captured WAN DNS over $proto" >&2
                exit 1
            fi
        done
        python3 -c "import socket; sock=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sock.sendto(b\"ASClash\", (\"192.0.2.53\", 853)); sock.sendto(b\"ASClash\", (\"192.0.2.55\", 53))"
        kill "$watch_pid" "$main"
        wait "$watch_pid" "$main" 2>/dev/null || :
        if nft list table inet "asclash_dns_guard_$watch_pid" >/dev/null 2>&1; then
            echo "WAN DNS left its nft policy behind after shutdown" >&2
            exit 1
        fi
        watch_pid= main=
    done
    ./watch --no-daemon --conf-file=/dev/null --no-resolv --no-hosts --port=1053 \
        --listen-address=127.0.0.1 --bind-interfaces --server=192.0.2.53 > wan-only.log 2>&1 & watch_pid=$!
    for proto in udp tcp; do
        ./query "$proto" 127.0.0.1 audit-wan.test 203.0.113.53 127.0.0.1:1053
    done
    kill "$watch_pid"
    wait "$watch_pid"
    if nft list table inet "asclash_dns_guard_$watch_pid" >/dev/null 2>&1; then exit 1; fi
    watch_pid=
    for witness in wan-udp wan-tcp normal-cidr other-dns; do
        nft list chain inet clash witness | grep -Eq "counter packets [1-9][0-9]* .*$witness"
    done
' sh "$work"
echo 'The bypass resolver forwards the local DNS zone to the managed LAN-only dnsmasq over UDP and TCP.'

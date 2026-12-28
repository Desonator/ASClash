#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
runtime="$root/luci-app-asclash/rootfs/opt/clash"
go_source="$root/luci-app-asclash/src/cidr-intersect"
"${GO_BIN:-go}" build -o "$work/helper-go" "$go_source/cidr-prepare.go" \
    "$go_source/nft-generation_linux.go" "$go_source/nft-set-elements_linux.go"
cat > "$work/helper" <<'EOF'
#!/bin/sh
if [ "$1" = apply-nft-wan-exclusions ]; then
    if [ "${WAN_DRIFT_BEFORE_SUBMIT:-false}" = true ]; then
        nft add element inet clash wan_intercept_exclusions '{ "wan-late" }' || exit 1
    fi
    if [ "${WAN_INVALID_ELEMENT:-false}" = true ]; then
        printf '%s\n' 'invalid interface' | "${0%/*}/helper-go" "$@"
        exit "$?"
    fi
fi
exec "${0%/*}/helper-go" "$@"
EOF
chmod +x "$work/helper"
for function in get_wan_interface get_auto_wan_interfaces get_excluded_interfaces \
    apply_nft_interface_exclusion_mangle apply_nft_explicit_interface_mangle apply_nft_marking_mangle \
    read_live_wan_policy wan_intercept_elements wan_intercept_known_interfaces apply_nft_wan_intercept_exclusions refresh_wan_intercept_exclusions \
    force_dns_confirmed_lan_device force_dns_wan_exclusions force_dns_wan_devices force_dns_wan_rules \
    refresh_force_dns_wan_unlocked refresh_wan_exclusions_unlocked wan_snapshot_lan wan_snapshot_current; do
    sed -n "/^$function() {/,/^}/p" "$runtime/bin/clash-rules"
done | sed -e "s@/opt/clash/lib/asclash-dns-listener.sh@$runtime/lib/asclash-dns-listener.sh@" \
    -e "s@/opt/clash/lib/grouped-go/cidr-intersect@$work/helper@" > "$work/functions"

unshare -Urn sh -eu -c '
    . "$1/functions"
    unshare -n sleep 30 & peer=$!
    trap '\''kill "$peer" 2>/dev/null || :; wait "$peer" 2>/dev/null || :'\'' EXIT
    msg() { :; }
    ubus() { return 1; }
    MODE=exclude AUTO_DETECT_WAN=true DETECTED_WAN= EXCLUDED_INTERFACES=guest-excluded
    PROXY_MODE=tproxy MARK_TPROXY=1 MARK_TUN_UDP=3

    ip link add wan-old type dummy
    ip link set wan-old up
    ip link add wan-new type veth peer name wan-peer
    ip link set wan-peer netns "$peer"
    ip addr add 10.249.0.1/24 dev wan-new
    ip link set wan-new up
    nsenter -t "$peer" -n ip addr add 10.249.0.2/24 dev wan-peer
    nsenter -t "$peer" -n ip link set wan-peer up
    nsenter -t "$peer" -n ip route add default via 10.249.0.1
    ip route add default dev wan-old metric 100

    nft add table inet clash
    nft add chain inet clash mangle "{ type filter hook prerouting priority -150; policy accept; }"
    nft add chain inet clash CLASH_MARK
    nft add rule inet clash mangle iifname wan-new udp dport 8081 counter comment fixture-ingress
    apply_nft_wan_intercept_exclusions
    apply_nft_interface_exclusion_mangle "$(get_excluded_interfaces manual)"
    nft add rule inet clash mangle jump CLASH_MARK
    apply_nft_marking_mangle ""

    ip route add default via 10.249.0.2 dev wan-new metric 5
    if WAN_INVALID_ELEMENT=true refresh_wan_intercept_exclusions 2>"$1/invalid"; then exit 1; fi
    grep -Fq "invalid interface in WAN exclusions" "$1/invalid"
    set_contents() { nft -s list set inet clash wan_intercept_exclusions; }
    set_contents | grep -Fq "\"wan-old\""
    if set_contents | grep -Fq "\"wan-new\""; then exit 1; fi

    send_packet() {
        nsenter -t "$peer" -n python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b\"ASClash\", (\"11.0.0.2\", 8081))"
    }
    udp_packets() {
        nft list chain inet clash CLASH_MARK | awk "/asclash-full-udp/ { for (i=1;i<NF;i++) if (\$i==\"packets\") print \$(i+1) }"
    }
    wait_for_ingress() {
        for attempt in 1 2 3 4 5; do
            if nft list chain inet clash mangle |
                grep -Eq "counter packets $1 .*fixture-ingress"; then return 0; fi
            sleep 0.1
        done
        return 1
    }
    send_packet
    wait_for_ingress 1
    [ "$(udp_packets)" -eq 1 ]
    if WAN_DRIFT_BEFORE_SUBMIT=true refresh_wan_intercept_exclusions 2>"$1/stale"; then
        echo "Stale WAN exclusion update unexpectedly succeeded" >&2
        exit 1
    fi
    grep -Fq "nft set transaction rejected" "$1/stale"
    set_contents | grep -Fq "\"wan-late\""
    set_contents | grep -Fq "\"wan-old\""
    if set_contents | grep -Fq "\"wan-new\""; then exit 1; fi
    nft delete element inet clash wan_intercept_exclusions "{ \"wan-late\" }"
    refresh_wan_intercept_exclusions
    send_packet
    wait_for_ingress 2
    [ "$(udp_packets)" -eq 1 ]
    set_contents | grep -Fq "\"wan-new\""
    nft -s list chain inet clash mangle | grep -Fq "iifname \"guest-excluded\" return"
    ip route del default via 10.249.0.2 dev wan-new metric 5
    refresh_wan_intercept_exclusions
    set_contents | grep -Fq "\"wan-new\""
    # Exercise both live policies against the same LAN transition.
    nft add chain inet clash dns_wan_guard
    force_dns_wan_rules wan-new | nft -f -
    ubus() { [ "${offline:-0}" = 0 ] || return 1; printf "%s\n" fixture; }
    jsonfilter() {
        cat >/dev/null
        case "$2" in
            *.up) echo true ;;
            *.l3_device) echo wan-new ;;
            *.interface) echo lan ;;
            *.address) echo "$lan_address" ;;
            *) return 1 ;;
        esac
    }
    # Even when netifd is unavailable, protect a newly visible uplink
    # without retiring the previous guard.
    ip link add wan-extra type dummy
    ip link set wan-extra up
    ip route add default dev wan-extra metric 400
    rc=0
    offline=1 refresh_wan_exclusions_unlocked || rc=$?
    [ "$rc" -eq 75 ]
    for dev in wan-new wan-extra; do
        set_contents | grep -Fq "$dev"
        nft list chain inet clash dns_wan_guard | grep -Fq "$dev"
    done
    lan_address=10.249.0.99
    nft -s list table inet clash > "$1/before"
    rc=0
    refresh_wan_exclusions_unlocked || rc=$?
    nft -s list table inet clash > "$1/after"
    cmp "$1/before" "$1/after" || { echo "Removed protection before LAN address confirmation" >&2; exit 1; }
    [ "$rc" -eq 75 ]
    lan_address=10.249.0.1
    # A metric change between capture and submission invalidates the plan.
    marker=$1/read
    ip() {
        if [ "$*" = "-4 route show default" ]; then
            if [ -f "$marker" ]; then echo "default dev wan-old metric 901"; return; fi
            : > "$marker"
        fi
        command ip "$@"
    }
    rc=0
    refresh_wan_exclusions_unlocked || rc=$?
    [ "$rc" -eq 75 ]
    nft -s list table inet clash > "$1/after"
    cmp "$1/before" "$1/after"
    unset -f ip
    refresh_wan_exclusions_unlocked
    if nft list chain inet clash dns_wan_guard | grep -q wan-new; then exit 1; fi
    if set_contents | grep -Fq "\"wan-new\""; then exit 1; fi
    set_contents | grep -Fq "\"wan-old\""
    if nft -s list chain inet clash CLASH_MARK | grep -Fq "iifname \"wan-old\""; then exit 1; fi

    # Explicit mode still protects an included standby WAN during full interception.
    MODE=explicit AUTO_DETECT_WAN=false
    get_included_interfaces() { printf "%s\n" wan-old wan-new; }
    force_dns_confirmed_lan_device() { return 1; }
    ip route add default via 10.249.0.2 dev wan-new metric 200
    nft flush chain inet clash mangle
    nft flush chain inet clash CLASH_MARK
    nft delete set inet clash wan_intercept_exclusions
    nft add rule inet clash mangle iifname wan-new udp dport 8081 counter comment fixture-ingress
    apply_nft_explicit_interface_mangle ""
    apply_nft_marking_mangle ""
    send_packet
    wait_for_ingress 1
    if [ "$(udp_packets)" -ne 0 ]; then
        echo "Explicit interception marked a packet from the standby WAN" >&2
        exit 1
    fi
    set_contents | grep -Fq "\"wan-old\""
    set_contents | grep -Fq "\"wan-new\""

    # A lost default does not retire the guard, but a confirmed move to LAN does.
    ip route del default via 10.249.0.2 dev wan-new metric 200
    refresh_wan_intercept_exclusions
    send_packet
    wait_for_ingress 2
    [ "$(udp_packets)" -eq 0 ]
    force_dns_confirmed_lan_device() { printf "%s\n" wan-new; }
    refresh_wan_intercept_exclusions
    send_packet
    wait_for_ingress 3
    [ "$(udp_packets)" -eq 1 ]

    generation=$("$1/helper" nft-generation)
    printf "%s\n" wan-max-len-123 | "$1/helper" apply-nft-wan-exclusions "$generation"
    set_contents | grep -Fq "\"wan-max-len-123\""
    generation=$("$1/helper" nft-generation)
    "$1/helper" apply-nft-wan-exclusions "$generation" < /dev/null
    if set_contents | grep -Fq "elements ="; then exit 1; fi
' sh "$work"
printf '%s\n' 'Live WAN exclusions protect ingress in both interface modes and preserve the previous set on transaction error.'

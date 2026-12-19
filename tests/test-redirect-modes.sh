#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for fn in get_config_redirect_port apply_nft_tcp_redirect apply_nft_tproxy_proxy \
    apply_nft_marking_mangle setup_routing_rules teardown_routing_rules restart_tun_guard_tables \
    active_nft_proxy_mode policy_routes_match_mode tun_guard_tables tun_fail_closed_guard_present ensure_tun_fail_closed_guard tun_route_fallback_unlocked tun_route_setup_unlocked \
    tun_route_ensure_policy_state tun_route_ensure_rule validate_policy_routing_state \
    repair_policy_routing_state policy_route_exists policy_rule_exists \
    apply_nft_output_rules apply_nft_interface_exclusion_output apply_nft_clash_exclusions_output; do
    sed -n "/^$fn() {/,/^}/p" "$rules"
done > "$work/functions"
sed -n -e '/^TUN_RESTART_GUARD_PROTOCOL=/p' -e '/^TUN_FAIL_CLOSED_METRIC=/p' \
    -e '/^readonly REDIRECT_CT_BIT=/p' \
    -e '/^snapshot_nft_policy_routes() (/,/^)/p' "$rules" >> "$work/functions"
. "$work/functions"

CONFIG_FILE="$work/config"
cat > "$CONFIG_FILE" <<'YAML'
allow-lan: false
listeners:
  # ASCLASH:TCP-REDIRECT-BEGIN
  - name: asclash-redir
    type: redir
    listen: 0.0.0.0
    port: 17893
  # ASCLASH:TCP-REDIRECT-END
YAML
REDIRECT_PORT=$(get_config_redirect_port)
[ "$REDIRECT_PORT" = 17893 ]
printf '%s\n' 'dns:' '  redir-port: 7893' > "$CONFIG_FILE"
if get_config_redirect_port; then exit 1; fi
printf '%s\n' 'redir-port: 65536' > "$CONFIG_FILE"
if get_config_redirect_port; then exit 1; fi

nft() { printf '%s\n' "$*"; }
msg() { :; }
get_wan_interface() { [ "$1" = true ] && printf "%s\n" upstream0; }
is_ipcidr_whitelist_mode() { return 1; }
MARK_TPROXY=0x0001
MARK_TUN_UDP=0x0003
TPROXY_PORT=7894
for PROXY_MODE in redirect_tun redirect_tproxy; do
    {
        printf '%s\n' 'add table inet clash' 'add chain inet clash CLASH_MARK' \
            'add chain inet clash proxy { type filter hook prerouting priority -100; policy accept; }'
        apply_nft_marking_mangle 198.18.0.0/15
        apply_nft_tcp_redirect
        apply_nft_tproxy_proxy
    } > "$work/$PROXY_MODE.nft"
    grep -Fq 'meta l4proto udp counter meta mark set 0x0003' "$work/$PROXY_MODE.nft"
    grep -Fq 'tcp_redirect_prerouting ct status dnat return' "$work/$PROXY_MODE.nft"
    [ "$(grep -Fc 'meta mark 0x0001 meta l4proto tcp ct mark set ct mark or 0x40000000 counter redirect to :17893' "$work/$PROXY_MODE.nft")" -eq 2 ]
    grep -Fq 'tcp_redirect_guard tcp dport 17893 counter drop' "$work/$PROXY_MODE.nft"
    unshare -Urn "${NFT_BIN:-nft}" -c -f "$work/$PROXY_MODE.nft"
    {
        printf '%s\n' 'add table inet clash' 'add chain inet clash CLASH_MARK' \
            'add chain inet clash proxy { type filter hook prerouting priority -100; policy accept; }'
        apply_nft_marking_mangle ''
        apply_nft_tcp_redirect
        apply_nft_tproxy_proxy
    } > "$work/$PROXY_MODE-full.nft"
    unshare -Urn "${NFT_BIN:-nft}" -c -f "$work/$PROXY_MODE-full.nft"
done
! grep -Fq 'tproxy ip to' "$work/redirect_tun.nft"
grep -Fq 'meta mark 0x0003 meta l4proto udp counter tproxy ip to 127.0.0.1:7894' "$work/redirect_tproxy.nft"
unshare -Urn sh -eu -c '
    . "$1/functions"
    msg() { :; }
    warn() { printf "%s\n" "$*" >&2; }
    pidof() { return 0; }
    load_all_settings_once() { PROXY_MODE=$saved_mode; }
    MARK_TPROXY=0x0001 MARK_TUN_UDP=0x0003
    TABLE_TPROXY=100 TABLE_TUN_UDP=101 PREF_TPROXY=1000 PREF_TUN_UDP=1001
    ip link set lo up
    ip link add clash-tun type dummy
    ip link set clash-tun up
    ip link add wan-test type dummy
    ip link set wan-test up

    # For a same-mode update, not a single route/rule mutation is allowed.
    # A final-state-only test cannot see an intermediate fall-through to WAN.
    ip() {
        case "$*" in
            *" route del "*|*" route add "*|*" route replace "*|*" rule del "*|*" rule add "*)
                [ "${preserve_routes:-0}" -eq 0 ] || { echo "unexpected route mutation: $*" >&2; exit 97; }
                ;;
        esac
        command ip "$@"
    }
    for scenario in redirect_tproxy redirect_tun tun mixed tproxy; do
        PROXY_MODE=$scenario
        setup_routing_rules
        preserve_routes=1
        setup_routing_rules "$scenario"
        preserve_routes=0
        validate_policy_routing_state quiet "$scenario"
    done

    # A real mode switch must still reconcile; a missing route or stale
    # ASClash-owned rule must not be accepted by the preserve shortcut.
    PROXY_MODE=redirect_tproxy
    setup_routing_rules tproxy
    validate_policy_routing_state quiet redirect_tproxy
    if policy_rule_exists 0x1 100 1000; then exit 1; fi
    ip -4 route del local default dev lo table 101
    setup_routing_rules redirect_tproxy
    validate_policy_routing_state quiet redirect_tproxy
    ip -4 route add local default dev lo table 100
    ip -4 rule add pref 1000 fwmark 0x1 table 100
    setup_routing_rules redirect_tproxy
    if policy_rule_exists 0x1 100 1000; then exit 1; fi

    nft -f "$1/redirect_tproxy.nft"
    [ "$(active_nft_proxy_mode)" = redirect_tproxy ]
    PROXY_MODE=redirect_tproxy
    setup_routing_rules
    PROXY_MODE=redirect_tun
    tun_route_setup_unlocked
    ip -4 route get 203.0.113.4 mark 0x3 | grep -Fq "dev lo table 101"

    nft delete table inet clash
    nft add table inet clash
    nft add chain inet clash proxy "{ type filter hook prerouting priority -100; policy accept; }"
    [ "$(active_nft_proxy_mode)" = tun ]
    PROXY_MODE=tun
    setup_routing_rules
    ip -4 rule add pref 1400 fwmark 0x42 table 101
    ip -4 route add default dev wan-test table 101
    ip link del clash-tun
    PROXY_MODE=redirect_tun
    tun_route_fallback_unlocked
    ip -4 route get 203.0.113.4 mark 0x1 | grep -Fq "dev lo table 100"
    ip -4 route get 203.0.113.4 mark 0x42 | grep -Fq "dev wan-test table 101"
    ip link add clash-tun type dummy
    ip link set clash-tun up
    saved_mode=redirect_tun
    tun_route_setup_unlocked
    ip -4 route get 203.0.113.4 mark 0x1 | grep -Fq "dev clash-tun table 100"
    ip -4 route get 203.0.113.4 mark 0x42 | grep -Fq "dev wan-test table 101"

    TPROXY_PORT=7894
    for PROXY_MODE in mixed tproxy; do
        nft flush chain inet clash proxy
        apply_nft_tproxy_proxy
        [ "$(active_nft_proxy_mode)" = "$PROXY_MODE" ]
    done
    nft delete table inet clash
    nft -f "$1/redirect_tun.nft"
    [ "$(active_nft_proxy_mode)" = redirect_tun ]
    PROXY_MODE=redirect_tun
    setup_routing_rules
    PROXY_MODE=tproxy
    saved_mode=tproxy
    validate_policy_routing_state
    repair_policy_routing_state
    ip -4 rule show | grep -Fq "fwmark 0x3 lookup 101"
    if policy_rule_exists 0x1 100 1000; then exit 1; fi
    ip -4 route del default dev clash-tun table 101
    if validate_policy_routing_state; then exit 1; fi
    repair_policy_routing_state
    ip -4 route get 203.0.113.4 mark 0x3 | grep -Fq "dev clash-tun table 101"
' sh "$work"
printf '%s\n' 'TCP REDIRECT and both UDP paths passed nftables validation.'


# Locally generated synthetic Fake-IP traffic has an initial WAN route.
# Exercise actual nft OUTPUT rules, without reaching external interfaces.
unshare -Urn sh -eu -c '
    . "$1/functions"
    nft_bin=$2
    nft() { command "$nft_bin" "$@"; }
    msg() { :; }
    is_ipcidr_whitelist_mode() { [ "$1" = rule ]; }
    PROXY_MODE=redirect_tproxy MARK_TPROXY=0x1 MARK_TUN_UDP=0x3 MARK_CLASH_ROUTING=0x2
    TPROXY_PORT=7894 REDIRECT_PORT=17893 RESERVED_NETWORKS=
    ip link set lo up
    ip link add wan-test type dummy
    ip addr add 192.0.2.1/24 dev wan-test
    ip link set wan-test up
    ip route add default dev wan-test
    ip -4 route get 198.18.0.11 | grep -Fq "dev wan-test"
    ip route add local default dev lo table 101
    ip rule add pref 1001 fwmark 0x3 table 101

    for scope in exclude explicit; do
        excluded=
        [ "$scope" != exclude ] || excluded=wan-test
        nft add table inet clash
        nft add chain inet clash output "{ type route hook output priority mangle; policy accept; }"
        nft add chain inet clash observed "{ type filter hook output priority -149; policy accept; }"
        nft add set inet clash direct_subnets "{ type ipv4_addr; }"
        nft add element inet clash direct_subnets "{ 198.18.0.22 }"
        nft add set inet clash fakeip_whitelist "{ type ipv4_addr; }"
        nft add element inet clash fakeip_whitelist "{ 203.0.113.20 }"
        nft add set inet clash proxy_servers "{ type ipv4_addr; }"
        apply_nft_output_rules "$excluded" rule 198.18.0.0/15

        nft add rule inet clash observed ip daddr 198.18.0.11 tcp dport 18443 meta mark 0x1 counter comment fake_tcp
        nft add rule inet clash observed ip daddr 198.18.0.11 udp dport 18443 meta mark 0x3 counter comment fake_udp
        nft add rule inet clash observed ip daddr 198.18.0.22 udp dport 18443 meta mark 0 counter comment direct
        nft add rule inet clash observed ip daddr 198.18.0.33 udp dport 18443 meta mark 0x2 counter comment loop_guard
        nft add rule inet clash observed ip daddr 198.18.0.44 udp dport 18443 meta mark 0x8000 counter comment foreign_mark
        nft add rule inet clash observed ip daddr 203.0.113.21 udp dport 18443 meta mark 0 counter comment ordinary
        real_mark=0
        [ "$scope" != explicit ] || real_mark=0x3
        nft add rule inet clash observed ip daddr 203.0.113.20 udp dport 18443 meta mark "$real_mark" counter comment real_cidr
        python3 - <<"PYTHON"
import socket

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
    listener.bind(("0.0.0.0", 18443))
    listener.settimeout(1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as source:
        source.sendto(b"fake-ip", ("198.18.0.11", 18443))
    assert listener.recv(7) == b"fake-ip", "Fake-IP UDP never reached the local route"

for ip, kind, mark in [
    ("198.18.0.11", socket.SOCK_STREAM, 0),
    ("198.18.0.22", socket.SOCK_DGRAM, 0),
    ("198.18.0.33", socket.SOCK_DGRAM, 2),
    ("198.18.0.44", socket.SOCK_DGRAM, 0x8000),
    ("203.0.113.20", socket.SOCK_DGRAM, 0),
    ("203.0.113.21", socket.SOCK_DGRAM, 0),
]:
    with socket.socket(socket.AF_INET, kind) as sock:
        if mark:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        if kind == socket.SOCK_STREAM:
            sock.setblocking(False)
            sock.connect_ex((ip, 18443))
        else:
            sock.sendto(b"test", (ip, 18443))
PYTHON
        observed=$(nft list chain inet clash observed)
        for label in fake_tcp fake_udp direct loop_guard foreign_mark ordinary real_cidr; do
            printf "%s\n" "$observed" | grep -Eq "counter packets [1-9][0-9]* bytes [0-9]+ comment \"${label}\"$" ||
                { printf "%s: missing expected OUTPUT mark for %s\n%s\n" "$scope" "$label" "$observed" >&2; exit 1; }
        done
        nft delete table inet clash
    done
' sh "$work" "${NFT_BIN:-nft}"
printf '%s\n' 'Router-local Fake-IP OUTPUT and WAN exclusions passed nftables validation.'

if [ -n "${DNSMASQ_BIN:-}" ]; then
    "${GO_BIN:-go}" build -o "$work/query" "$root/tests/helpers/device-bypass-dns-query.go"
    unshare -Urn sh -eu -c '
        work=$1
        nft_bin=$(command -v "$2")
        . "$work/functions"
        msg() { :; }
        load_all_settings_once() { :; }
        nft() { command "$nft_bin" "$@"; }
        PROXY_MODE=redirect_tun
        MARK_TPROXY=0x0001 MARK_TUN_UDP=0x0003
        TABLE_TPROXY=100 TABLE_TUN_UDP=101 PREF_TPROXY=1000 PREF_TUN_UDP=1001
        unshare -n sleep 30 & client=$!
        unshare -n sleep 30 & upstream=$!
        trap "kill $client $upstream 2>/dev/null || :; wait 2>/dev/null || :" EXIT
        ip link add br-lan type veth peer name client0
        ip link set client0 netns "$client"
        ip link add clash-tun type veth peer name upstream0
        ip link set upstream0 netns "$upstream"
        ip addr add 192.0.2.1/24 dev br-lan
        ip addr add 203.0.113.1/24 dev clash-tun
        ip link set br-lan up
        ip link set clash-tun up
        nsenter -t "$client" -n ip addr add 192.0.2.2/24 dev client0
        nsenter -t "$client" -n ip link set client0 up
        nsenter -t "$client" -n ip route add default via 192.0.2.1
        nsenter -t "$upstream" -n ip addr add 203.0.113.2/24 dev upstream0
        nsenter -t "$upstream" -n ip addr add 198.18.0.9/32 dev upstream0
        nsenter -t "$upstream" -n ip link set upstream0 up
        nsenter -t "$upstream" -n ip route add default via 203.0.113.1
        sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.clash-tun.rp_filter=0
        "$nft_bin" -f "$work/redirect_tun.nft"
        "$nft_bin" add chain inet clash mangle "{ type filter hook prerouting priority -150; policy accept; }"
        "$nft_bin" add rule inet clash mangle iifname br-lan jump CLASH_MARK
        setup_routing_rules
        nsenter -t "$upstream" -n "$DNSMASQ_BIN" --no-daemon --conf-file=/dev/null --no-resolv \
            --no-hosts --listen-address=198.18.0.9 --bind-interfaces --port=5353 \
            --address=/audit.test/192.0.2.99 > "$work/dns.log" 2>&1 &
        dns=$!
        trap "kill $client $upstream $dns 2>/dev/null || :; wait 2>/dev/null || :" EXIT
        query_udp() {
            nsenter -t "$client" -n "$work/query" udp 192.0.2.2 audit.test 192.0.2.99 198.18.0.9:5353
        }
        query_udp || { cat "$work/dns.log" >&2; exit 1; }
        "$nft_bin" list chain inet clash CLASH_MARK |
            grep -Eq "udp counter packets [1-9][0-9]* .*mark set 0x00000003"

        # A fresh connection outside Fake-IP is not marked in selective mode
        # but is forwarded to the same TUN DNS server in general mode.
        nsenter -t "$upstream" -n ip addr add 198.20.0.9/32 dev upstream0
        ip route add 198.20.0.9/32 dev clash-tun
        nsenter -t "$upstream" -n "$DNSMASQ_BIN" --no-daemon --conf-file=/dev/null --no-resolv \
            --no-hosts --listen-address=198.20.0.9 --bind-interfaces --port=5353 \
            --address=/audit.test/192.0.2.99 > "$work/full-dns.log" 2>&1 &
        full_dns=$!
        trap "kill $client $upstream $dns $full_dns 2>/dev/null || :; wait 2>/dev/null || :" EXIT
        "$nft_bin" flush chain inet clash CLASH_MARK
        sed -n "/^add rule inet clash CLASH_MARK /p" "$work/redirect_tun-full.nft" |
            "$nft_bin" -f -
        nsenter -t "$client" -n "$work/query" udp 192.0.2.2 audit.test 192.0.2.99 198.20.0.9:5353 ||
            { cat "$work/full-dns.log" >&2; exit 1; }
        "$nft_bin" list chain inet clash CLASH_MARK |
            grep -Eq "udp counter packets [1-9][0-9]* .*asclash-full-udp"
        "$nft_bin" flush chain inet clash CLASH_MARK
        sed -n "/^add rule inet clash CLASH_MARK /p" "$work/redirect_tun.nft" | "$nft_bin" -f -

        # Replace the tunnel path with one reachable only from the main table.
        ip link set clash-tun name audit-wan
        ip route del default dev audit-wan table 101
        ip route add 198.18.0.9/32 via 203.0.113.2 dev audit-wan
        tun_route_fallback_unlocked
        if query_udp 2>/dev/null; then
            echo "Marked UDP escaped through the main table after TUN removal" >&2
            exit 1
        fi
        "$nft_bin" flush chain inet clash mangle
        query_udp

        ip route del 198.18.0.9/32 via 203.0.113.2 dev audit-wan
        ip link set audit-wan name clash-tun
        setup_routing_rules
        "$nft_bin" add rule inet clash mangle iifname br-lan jump CLASH_MARK
        query_udp
    ' sh "$work" "${NFT_BIN:-nft}"
    printf '%s\n' 'UDP passed via TUN, stayed blocked during removal and recovered after restoration.'
fi

#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n -e '/^is_valid_ip() {/,/^}/p' -e '/^readonly REDIRECT_CT_BIT=/p' \
    -e '/^apply_nft_encrypted_dns_block() {/,/^}/p' -e '/^apply_nft_tcp_redirect() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" > "$work/function"
. "$work/function"

device_bypass_lan() { [ "${NO_LAN:-0}" = 0 ] && printf '%s\n' br-lan; }
extract_device_bypass_sources() { printf '%s\n' 192.168.1.111/32; }
warn() { printf '%s\n' "$*" >> "$work/warnings"; }
nft() { printf '%s\n' "$*" >> "$work/nft"; }

BLOCK_ENCRYPTED_DNS=false
apply_nft_encrypted_dns_block
[ ! -e "$work/nft" ]
BLOCK_ENCRYPTED_DNS=true
NO_LAN=1 apply_nft_encrypted_dns_block
[ -s "$work/warnings" ] && [ ! -e "$work/nft" ]
apply_nft_encrypted_dns_block
cat > "$work/expected" <<'EOF'
add chain inet clash encrypted_dns_block { type filter hook prerouting priority -98; policy accept; }
add rule inet clash encrypted_dns_block ct status dnat ct mark and 0x40000000 == 0 return
add rule inet clash encrypted_dns_block iifname br-lan ip saddr 192.168.1.111/32 return
add rule inet clash encrypted_dns_block iifname br-lan meta nfproto ipv4 fib daddr type unicast tcp dport 853 counter drop
add rule inet clash encrypted_dns_block iifname br-lan meta nfproto ipv4 fib daddr type unicast udp dport 853 counter drop
add rule inet clash encrypted_dns_block iifname br-lan meta nfproto ipv4 meta l4proto tcp ct mark and 0x40000000 != 0 ct original proto-dst 853 counter drop
EOF
cmp "$work/expected" "$work/nft"
for policy in tcp udp; do
    : > "$work/nft"
    ENCRYPTED_DNS_EXEMPT_IPS=192.0.2.4,192.0.2.5 BLOCK_ENCRYPTED_DNS=$policy apply_nft_encrypted_dns_block
    grep -q "ip saddr 192.0.2.4 return" "$work/nft"
    grep -q "ip saddr 192.0.2.5 return" "$work/nft"
    grep -q "$policy dport 853 counter drop" "$work/nft"
    if [ "$policy" = tcp ]; then
        grep -q 'ct original proto-dst 853' "$work/nft"
        ! grep -q 'udp dport' "$work/nft" || exit 1
    else
        ! grep -Eq 'tcp|proto-dst' "$work/nft" || exit 1
    fi
done
: > "$work/nft"
for bad in 192.0.2.300 192.0.2.0/24 '*,1.2.3.4'; do
    if ENCRYPTED_DNS_EXEMPT_IPS=$bad apply_nft_encrypted_dns_block; then exit 1; fi
done
[ ! -s "$work/nft" ]
nft() { return 1; }
if apply_nft_encrypted_dns_block; then
    echo 'Firewall staging failure was ignored' >&2
    exit 1
fi

unshare -Urn sh -eu -c '
    . "$1/function"
    device_bypass_lan() { printf "%s\n" lan; }
    extract_device_bypass_sources() { printf "%s\n" 192.0.2.3/32; }
    msg() { :; }
    PROXY_MODE=redirect_tproxy MARK_TPROXY=1 REDIRECT_PORT=17893
    unshare -n sleep 20 & peer=$!
    trap "kill $peer 2>/dev/null || :; wait $peer 2>/dev/null || :" EXIT
    ip link add lan type veth peer name client
    ip link set client netns "$peer"
    ip addr add 192.0.2.1/24 dev lan
    ip link set lan up
    nsenter -t "$peer" -n ip addr add 192.0.2.2/24 dev client
    nsenter -t "$peer" -n ip addr add 192.0.2.3/24 dev client
    nsenter -t "$peer" -n ip addr add 192.0.2.4/24 dev client
    nsenter -t "$peer" -n ip link set client up
    nsenter -t "$peer" -n ip route add default via 192.0.2.1
    ip link add uplink type dummy
    ip addr add 10.17.0.1/24 dev uplink
    ip link set uplink up
    ip route add default dev uplink
    sysctl -qw net.ipv4.ip_forward=1
    nft add table inet fw4
    nft add chain inet fw4 dstnat "{ type nat hook prerouting priority -100; policy accept; }"
    nft add chain inet fw4 witness "{ type filter hook forward priority 0; policy accept; }"
    nft add table inet clash
    nft add chain inet clash fixture_mark "{ type filter hook prerouting priority -150; policy accept; }"
    nft add rule inet clash fixture_mark iifname lan ip daddr 11.0.0.16 tcp dport 853 meta mark set "$MARK_TPROXY"
    apply_nft_tcp_redirect
    for transport in tcp udp; do
        nft add rule inet fw4 dstnat iifname lan ip daddr 11.0.0.17 "$transport" dport 853 dnat ip to 10.17.0.2
        nft add rule inet fw4 witness oifname uplink ip daddr 10.17.0.2 "$transport" dport 853 counter comment "forward-$transport"
        nft add rule inet fw4 witness oifname uplink ip daddr 11.0.0.18 "$transport" dport 853 counter comment "ordinary-$transport"
    done
    probe() {
        nsenter -t "$peer" -n python3 -c "
import socket, sys
source, destination = sys.argv[1:]
with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    tcp.bind((source, 0))
    tcp.setblocking(False)
    tcp.connect_ex((destination, 853))
    udp.bind((source, 0))
    udp.sendto(b\"ASClash\", (destination, 853))
" "$1" "$2"
    }

    probe 192.0.2.2 11.0.0.17
    ENCRYPTED_DNS_EXEMPT_IPS=192.0.2.4 BLOCK_ENCRYPTED_DNS=true apply_nft_encrypted_dns_block
    probe 192.0.2.4 11.0.0.18
    probe 192.0.2.2 11.0.0.17
    probe 192.0.2.2 11.0.0.18
    probe 192.0.2.3 11.0.0.18
    probe 192.0.2.2 11.0.0.16
    sleep 0.15
    nft list chain inet fw4 witness > "$1/witness"
    for transport in tcp udp; do
        if ! grep -Eq "counter packets 2 .*forward-$transport" "$1/witness"; then
            echo "DoT/DoQ policy interrupted fw4 port forwarding for $transport" >&2
            cat "$1/witness" >&2
            exit 1
        fi
        grep -Eq "counter packets 2 .*ordinary-$transport" "$1/witness"
    done
    nft list chain inet clash tcp_redirect_prerouting | grep -Eq "counter packets 1 .*redirect to :17893"
    nft list chain inet clash encrypted_dns_block | grep -Eq "ct original proto-dst 853 counter packets 1 .*drop"
    for policy in tcp udp; do
        nft delete chain inet clash encrypted_dns_block
        BLOCK_ENCRYPTED_DNS=$policy apply_nft_encrypted_dns_block
        probe 192.0.2.2 11.0.0.18
        probe 192.0.2.2 11.0.0.16
        sleep 0.1
        nft list chain inet clash encrypted_dns_block > "$1/active"
        nft list chain inet fw4 witness > "$1/witness"
        if [ "$policy" = tcp ]; then
            grep -Eq "ct original proto-dst 853 counter packets 1 .*drop" "$1/active"
            grep -Eq "counter packets 2 .*ordinary-tcp" "$1/witness"
            grep -Eq "counter packets 3 .*ordinary-udp" "$1/witness"
        else
            grep -Eq "udp dport 853 counter packets 2 .*drop" "$1/active"
            grep -Eq "counter packets 3 .*ordinary-tcp" "$1/witness"
            grep -Eq "counter packets 3 .*ordinary-udp" "$1/witness"
        fi
    done
' sh "$work"
echo 'DoT/DoQ preserves both port forwards and DIRECT while blocking external DNS, including TCP REDIRECT.'

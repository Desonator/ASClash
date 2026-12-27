#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
CLASH_DIR="$work"
mkdir -p "$work/lib/grouped-go"
. "$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh"
(
    cd "$root/luci-app-asclash/src/cidr-intersect"
    "${GO_BIN:-go}" build -mod=readonly -tags listparser -o "$work/lib/grouped-go/cidr-intersect" .
)
uci() {
    if [ "$2" = show ]; then
        [ "${PRIMARY:-yes}" = yes ] && [ "${FAIL_SECTION_READ:-0}" = 0 ] || return 1
        printf '%s\n' 'dhcp.cfg0001=dnsmasq'
        if [ -n "${PORT:-}" ]; then printf 'dhcp.cfg0001.port=%s\n' "$PORT"; fi
        return 0
    fi
    case "$3" in
        'dhcp.@dnsmasq[0]') test "${PRIMARY:-yes}" = yes ;;
        *.disabled) printf '%s\n' "${DISABLED:-0}" ;;
        *.listen_address) [ -n "${LISTEN_ADDRESS:-}" ] && printf '%s\n' "$LISTEN_ADDRESS" ;;
        *.interface) [ -n "${DNS_INTERFACE:-}" ] && printf '%s\n' "$DNS_INTERFACE" ;;
        *.notinterface) [ -n "${DNS_EXCLUDED_INTERFACE:-}" ] && printf '%s\n' "$DNS_EXCLUDED_INTERFACE" ;;
        *.port) [ "${FAIL_PORT_READ:-0}" = 0 ] && [ -n "${PORT:-}" ] && printf '%s\n' "$PORT" ;;
        *.server) printf '%s\n' "${SERVERS:-}" ;;
        *) return 1 ;;
    esac
}
ip() {
    [ "$*" = '-o -4 addr show' ] && [ "${IP_FAIL:-0}" = 0 ] || return 1
    printf '%s\n' '1: lo inet 127.0.0.1/8 scope host lo' \
        '2: br-lan inet 192.0.2.1/24 scope global br-lan' \
        '3: wan inet 198.51.100.12/24 scope global wan'
}
expect() {
    local wanted="$1" upstream="$2" host="${3:-127.0.0.1}" actual=0
    printf "dns:\n  enable: true\n  listen: '127.0.0.1:7874'\n  nameserver: ['udp://%s:%s']\n" \
        "$host" "$upstream" > "$work/config.yaml"
    asclash_dns_spec "$work/config.yaml" >"$work/spec" 2>"$work/err" || actual=$?
    [ "$actual" -eq "$wanted" ] || { printf "expected %s got %s for %s\n" "$wanted" "$actual" "$upstream"; cat "$work/spec" "$work/err"; return 1; }
    case "$wanted" in
        24) grep -Fq 'DNS loop:' "$work/err" ;;
        1) [ ! -s "$work/spec" ] && grep -Fq 'Could not read the main dnsmasq port' "$work/err" ;;
        0) grep -Fxq '127.0.0.1|127.0.0.1|7874' "$work/spec" ;;
    esac
}
# The WAN/DIRECT listener is reserved even before either feature is enabled.
for listener in ':1053' '0.0.0.0:1053' '192.0.2.22:1053' '[::1]:1053'; do
    printf "base: &dns {enable: true, listen: '%s'}\ndns: {<<: *dns}\n" "$listener" > "$work/config.yaml"
    actual=0
    asclash_dns_spec "$work/config.yaml" >"$work/spec" 2>"$work/err" || actual=$?
    [ "$actual" = 21 ] && [ ! -s "$work/spec" ] || exit 1
    grep -Fq 'Choose a different dns.listen port' "$work/err"
done
expect 24 53
expect 0 1053
SERVERS='192.0.2.53' expect 0 1053
PORT=8053 expect 24 8053
PORT=8053 FAIL_PORT_READ=1 expect 1 8053
FAIL_SECTION_READ=1 expect 1 53
PORT=8053 expect 0 53
PORT=0 expect 0 53
PRIMARY=no expect 0 53
DISABLED=1 expect 0 53
LISTEN_ADDRESS=192.0.2.1 expect 0 53
LISTEN_ADDRESS=127.0.0.1 expect 24 53
expect 24 53 127.0.0.2
LISTEN_ADDRESS=0.0.0.0 expect 24 53 127.0.0.2
LISTEN_ADDRESS=127.0.0.1 expect 0 53 127.0.0.2
LISTEN_ADDRESS='192.0.2.1 127.0.0.2' expect 24 53 127.0.0.2
PORT=8053 LISTEN_ADDRESS=127.0.0.2 expect 24 8053 127.0.0.2
LISTEN_ADDRESS=127.0.0.2 expect 0 1053 127.0.0.2
LISTEN_ADDRESS=192.0.2.1 expect 24 53 192.0.2.1
LISTEN_ADDRESS=192.0.2.1 expect 0 53 198.51.100.12
LISTEN_ADDRESS=192.0.2.53 expect 0 53 192.0.2.53
expect 24 53 192.0.2.1
LISTEN_ADDRESS=0.0.0.0 expect 24 53 192.0.2.1
expect 0 53 192.0.2.53
expect 0 1053 192.0.2.1
DNS_INTERFACE=lan expect 0 53 198.51.100.12
DNS_EXCLUDED_INTERFACE=wan expect 0 53 198.51.100.12
IP_FAIL=1 expect 0 53 192.0.2.1
IP_FAIL=1 expect 24 53
SERVERS='192.0.2.53' expect 24 53
SERVERS='127.0.0.1#7874 192.0.2.53' expect 24 53
SERVERS='/lan/192.0.2.53' expect 24 53
printf '%s\n' DNS_SERVER_OWNED=1 'DNS_SERVER=127.0.0.1#17854' > "$work/.dns_backup"
SERVERS='127.0.0.1#17854' expect 24 53
printf '%s\n' DNS_SERVER_OWNED=0 'DNS_SERVER=127.0.0.1#17854' > "$work/.dns_backup"
SERVERS='127.0.0.1#17854' expect 24 53
printf '%s\n' 'Preflight rejects DNS loops that would start after switching dnsmasq to Mihomo.'

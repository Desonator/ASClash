#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
CLASH_DIR="$work"
mkdir -p "$work/lib/grouped-go"
. "$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh"
(
    cd "$root/luci-app-asclash/experimental"
    "${GO_BIN:-go}" build -mod=readonly -tags listparser -o "$work/lib/grouped-go/cidr-intersect" .
)
uci() {
    case "$3" in
        'dhcp.@dnsmasq[0]') test "${PRIMARY:-yes}" = yes ;;
        *.disabled) printf '%s\n' "${DISABLED:-0}" ;;
        *.listen_address) [ -n "${LISTEN_ADDRESS:-}" ] && printf '%s\n' "$LISTEN_ADDRESS" ;;
        *.port) test -n "${PORT:-}" && printf '%s\n' "$PORT" ;;
        *.server) printf '%s\n' "${SERVERS:-}" ;;
        *) return 1 ;;
    esac
}
expect() {
    local wanted="$1" upstream="$2" host="${3:-127.0.0.1}" actual=0
    printf "dns:\n  enable: true\n  listen: '127.0.0.1:7874'\n  nameserver: ['udp://%s:%s']\n" \
        "$host" "$upstream" > "$work/config.yaml"
    asclash_dns_spec "$work/config.yaml" >"$work/spec" 2>"$work/err" || actual=$?
    [ "$actual" -eq "$wanted" ] || { printf "expected %s got %s for %s\n" "$wanted" "$actual" "$upstream"; cat "$work/spec" "$work/err"; return 1; }
    if [ "$wanted" -eq 24 ]; then
        grep -Fq 'DNS loop:' "$work/err"
    else
        grep -Fxq '127.0.0.1|127.0.0.1|7874' "$work/spec"
    fi
}
expect 24 53
expect 0 1053
SERVERS='192.0.2.53' expect 0 1053
PORT=8053 expect 24 8053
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
SERVERS='192.0.2.53' expect 24 53
SERVERS='127.0.0.1#7874 192.0.2.53' expect 24 53
SERVERS='/lan/192.0.2.53' expect 24 53
printf '%s\n' DNS_SERVER_OWNED=1 'DNS_SERVER=127.0.0.1#17854' > "$work/.dns_backup"
SERVERS='127.0.0.1#17854' expect 24 53
printf '%s\n' DNS_SERVER_OWNED=0 'DNS_SERVER=127.0.0.1#17854' > "$work/.dns_backup"
SERVERS='127.0.0.1#17854' expect 24 53
printf '%s\n' 'Preflight rejects DNS loops that would start after switching dnsmasq to Mihomo.'

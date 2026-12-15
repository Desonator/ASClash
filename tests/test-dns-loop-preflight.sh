#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
CLASH_DIR="$work"
mkdir -p "$work/lib/grouped-go"
. "$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh"
cat > "$work/lib/grouped-go/cidr-intersect" <<'HELPER'
#!/bin/sh
test "$1 $2" = 'dns-listener config' || exit 1
if [ -n "$4" ] && [ "$3" = "$4" ]; then printf 'loop|'; fi
printf '127.0.0.1|127.0.0.1|7874\n'
HELPER
chmod +x "$work/lib/grouped-go/cidr-intersect"
uci() {
    case "$3" in
        'dhcp.@dnsmasq[0]') test "${PRIMARY:-yes}" = yes ;;
        *.disabled) printf '%s\n' "${DISABLED:-0}" ;;
        *.port) test -n "${PORT:-}" && printf '%s\n' "$PORT" ;;
        *.server) printf '%s\n' "${SERVERS:-}" ;;
        *) return 1 ;;
    esac
}
expect() {
    local wanted="$1" upstream="$2" actual=0
    asclash_dns_spec "$upstream" >"$work/spec" 2>"$work/err" || actual=$?
    [ "$actual" -eq "$wanted" ] || { printf "expected %s got %s for %s\n" "$wanted" "$actual" "$upstream"; cat "$work/spec" "$work/err"; return 1; }
    if [ "$wanted" -eq 24 ]; then
        grep -Fq 'DNS loop:' "$work/err"
    else
        grep -Fxq '127.0.0.1|127.0.0.1|7874' "$work/spec"
    fi
}
expect 24 53
expect 0 1053
PORT=8053 expect 24 8053
PORT=8053 expect 0 53
PORT=0 expect 0 53
PRIMARY=no expect 0 53
DISABLED=1 expect 0 53
SERVERS='127.0.0.1#7874 192.0.2.53' expect 0 53
printf '%s\n' DNS_SERVER_OWNED=1 'DNS_SERVER=127.0.0.1#17854' > "$work/.dns_backup"
SERVERS='127.0.0.1#17854' expect 24 53
printf '%s\n' DNS_SERVER_OWNED=0 'DNS_SERVER=127.0.0.1#17854' > "$work/.dns_backup"
SERVERS='127.0.0.1#17854' expect 0 53

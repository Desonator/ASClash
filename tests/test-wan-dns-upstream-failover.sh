#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
init="${BYPASS_INIT_UNDER_TEST:-$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-bypass-dns}"
runtime="$root/luci-app-asclash/rootfs/opt/clash/bin"
sed -e "s@^CLASH_DIR=/opt/clash\$@CLASH_DIR=$runtime/..@" \
    -e "s@/opt/clash/settings@$work/settings@g" \
    -e 's@/opt/clash/bin/clash-rules@clash_rules@g' \
    -e "s@/tmp/clash/device-bypass.suspended@$work/suspended@g" \
    -e "s@/var/run/asclash-bypass-dns.pid@$work/dnsmasq.pid@g" "$init" > "$work/init"
. "$work/init"
printf '%s\n' 'WAN_DNS_ENABLED=true' 'DEVICE_BYPASS_DNS_PORT=1153' > "$work/settings"

wan=wan-old netifd_ok=true FIXTURE_REGISTERED=true FIXTURE_CANDIDATES=192.0.2.53 selected=false
ip() {
    case "$1" in
        -4) [ -z "$wan" ] || printf 'default dev %s scope link\n' "$wan" ;;
        -o) printf '%s\n' '1: lo inet 127.0.0.1/8 scope host lo' ;;
        *) return 1 ;;
    esac
}
ubus() {
    case "$2" in
        network.interface) [ "$netifd_ok" = true ] && printf '%s\n' '{"interface":[]}' ;;
        service) printf '%s\n' '{"asclash-bypass-dns":{}}' ;;
        *) return 1 ;;
    esac
}
jsonfilter() {
    cat >/dev/null
    case "$2" in
        *.l3_device) [ "$FIXTURE_REGISTERED" = true ] && printf '%s\n' "$wan" ;;
        *dns-server*'[*]')
            [ "${FIXTURE_DNS_READ_OK:-true}" = true ] && [ -n "$FIXTURE_CANDIDATES" ] &&
                printf '%s\n' "$FIXTURE_CANDIDATES"
            ;;
        *dns-server*)
            [ "${FIXTURE_DNS_ARRAY_OK:-true}" = true ] || return 1
            if [ -n "$FIXTURE_CANDIDATES" ]; then
                printf '[ "%s" ]\n' "$FIXTURE_CANDIDATES"
            else
                printf '%s\n' '[ ]'
            fi
            ;;
        *.command*)
            [ "${FIXTURE_PROCD_JSON_OK:-true}" = true ] || return 1
            [ ! -f "$work/args" ] || cat "$work/args"
            ;;
        *) return 1 ;;
    esac
}
clash_rules() {
    case "$*" in
        device-bypass-selected) [ "$selected" = true ] ;;
        device-bypass-interface) printf '%s\n' br-lan ;;
        'device-bypass-failed wan-only') printf '%s\n' wan-only > "$work/suspended" ;;
        *) return 1 ;;
    esac
}
bypass_dns_lan_parameters() {
    bypass_dns_interface=br-lan
    bypass_dns_domain=lan
    bypass_dns_server=127.0.0.1
    bypass_dns_main_port=53
}
procd_open_instance() { :; }
procd_set_param() {
    [ "$1" = command ] || return 0
    shift
    printf '%s\n' "$@" > "$work/args"
}
procd_close_instance() { :; }

( start_service )
grep -Fxq -- '--server=192.0.2.53' "$work/args"
cp "$work/args" "$work/old"
# Missing route, bad netifd snapshot, and temporary loss of DNS on the same
# uplink must not replace the current instance.
if ( wan='' start_service ); then exit 1; fi
if ( netifd_ok=false start_service ); then exit 1; fi
( FIXTURE_CANDIDATES='' start_service ) || :
cmp "$work/args" "$work/old"

# netifd still identifies the same WAN but has temporarily lost its DNS
# metadata. A failed jsonfilter read must leave both listener and bypass intact.
rc=0
( FIXTURE_CANDIDATES='' FIXTURE_PROCD_JSON_OK=false selected=true start_service ) || rc=$?
if [ "$rc" -ne 1 ] || ! cmp -s "$work/args" "$work/old" || [ -e "$work/suspended" ]; then
    echo 'Failed procd metadata read replaced the same-WAN listener or suspended device bypass' >&2
    exit 1
fi

# An unreadable DNS list on a new WAN cannot start a degraded listener.
if ( wan=wan-new FIXTURE_CANDIDATES=198.51.100.53 FIXTURE_DNS_READ_OK=false selected=true start_service ); then
    echo 'A failed DNS server lookup replaced the listener on WAN failover' >&2
    exit 1
fi
if ( wan=wan-new FIXTURE_CANDIDATES='' FIXTURE_DNS_ARRAY_OK=false selected=true start_service ); then
    echo 'An unreadable DNS server array was treated as an empty array' >&2
    exit 1
fi
cmp "$work/args" "$work/old"
[ ! -e "$work/suspended" ]

# Confirmed absence of IPv4 DNS cannot reuse the old IPv4 server.
( wan=wan-empty FIXTURE_CANDIDATES='' selected=true start_service )
grep -Fxq -- '--asclash-wan-device=wan-empty' "$work/args"
grep -Fxq -- '--asclash-wan-no-ipv4' "$work/args"
test "$(cat "$work/suspended")" = wan-only
if ! ( wan=wan-new FIXTURE_CANDIDATES=2001:db8::53 selected=true start_service ); then
    echo 'WAN change with no IPv4 DNS did not publish the degraded listener' >&2
    exit 1
fi
grep -Fxq -- '--asclash-wan-device=wan-new' "$work/args"
grep -Fxq -- '--asclash-wan-no-ipv4' "$work/args"
grep -Fxq -- '--listen-address=127.0.0.1' "$work/args"
if grep -Eq '^--server=|^--interface=' "$work/args"; then exit 1; fi
test "$(cat "$work/suspended")" = wan-only
cp "$work/args" "$work/degraded"
if ( wan=wan-other FIXTURE_REGISTERED=false start_service ); then exit 1; fi
cmp "$work/args" "$work/degraded"
( wan=wan-new FIXTURE_CANDIDATES='' selected=true start_service )
cmp "$work/args" "$work/degraded"

# New IPv4 DNS (and an explicit override) both restore usable configuration.
( wan=wan-new FIXTURE_CANDIDATES=198.51.100.53 selected=true start_service )
grep -Fxq -- '--server=198.51.100.53' "$work/args"
grep -Fxq -- '--interface=br-lan' "$work/args"
if grep -Fxq -- '--asclash-wan-no-ipv4' "$work/args"; then exit 1; fi
cp "$work/args" "$work/restored"
# An invalid explicit override is not a confirmed automatic failover.
# Keeping the active listener also preserves DNS for selected LAN devices.
cp "$work/settings" "$work/settings-auto"
printf '%s\n' 'DEVICE_BYPASS_DNS_UPSTREAM=127.0.0.1' >> "$work/settings"
if ( wan=wan-other FIXTURE_CANDIDATES='' selected=true start_service ); then
    echo 'Invalid explicit upstream replaced the usable LAN listener' >&2
    exit 1
fi
cmp "$work/args" "$work/restored"
mv "$work/settings-auto" "$work/settings"
printf '%s\n' 'DEVICE_BYPASS_DNS_UPSTREAM=203.0.113.53' >> "$work/settings"
( wan='' netifd_ok=false start_service )
grep -Fxq -- '--server=203.0.113.53' "$work/args"
printf '%s\n' 'WAN DNS keeps a working listener on transient gaps, discards stale upstreams on failover, and recovers on IPv4 or an explicit override.'

if [ -n "${DNSMASQ_BIN:-}" ]; then
    sed -e "s@/usr/sbin/dnsmasq@$DNSMASQ_BIN@g" \
        -e "s@/opt/clash/lib/asclash-dns-listener.sh@$runtime/../lib/asclash-dns-listener.sh@g" \
        "$runtime/asclash-bypass-dns-watch" > "$work/watch"
    unshare -Urn sh -eu -c '
        cd "$1"
        ip link set lo up
        sed -e "1d" -e "s/^--keep-in-foreground$/--no-daemon/" degraded > watcher-args
        set -- $(cat watcher-args)
        sh ./watch "$@" > watcher.log 2>&1 &
        pid=$!
        trap "cat watcher.log >&2; kill $pid 2>/dev/null || :; wait $pid 2>/dev/null || :" EXIT
        python3 - << "PYTHON"
import socket, struct, time

request = bytes.fromhex("abcd010000010000000000000377616e04746573740000010001")
address = ("127.0.0.1", 1153)
def query(kind):
    with socket.socket(socket.AF_INET, kind) as s:
        s.settimeout(.4)
        if kind == socket.SOCK_DGRAM:
            s.sendto(request, address)
            return s.recv(512)
        s.connect(address)
        s.sendall(struct.pack("!H", len(request)) + request)
        buf = b""
        while len(buf) < 14:
            part = s.recv(512)
            if not part:
                raise OSError("short DNS reply")
            buf += part
        return buf[2:]

for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
    for attempt in range(8):
        try:
            response = query(kind)
            break
        except OSError:
            if attempt == 7:
                raise
            time.sleep(.1)
    status = response[3] & 15
    assert response[:2] == request[:2] and status in (2, 5), response.hex()
PYTHON
    ' sh "$work"
    printf '%s\n' 'Real dnsmasq rejects degraded UDP and TCP queries promptly, without a stale upstream.'
fi

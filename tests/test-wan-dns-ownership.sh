#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
init="$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-bypass-dns"
sed -n -e '/^device_bypass_dns_listening() {/,/^}/p' \
       -e '/^asclash_bypass_dns_owned() {/,/^}/p' \
       -e '/^wan_dns_listener_status() {/,/^}/p' "$rules" |
    sed "s@/proc/\$pid@$work/\$pid@g" > "$work/functions"
. "$work/functions"
DEVICE_BYPASS_DNS_PORT=1053
mkdir "$work/123" "$work/124"
printf 'PPid:\t456\n' > "$work/123/status"
printf 'PPid:\t777\n' > "$work/124/status"
owned_args() {
    printf '%s\000' /usr/sbin/dnsmasq --pid-file=/var/run/asclash-bypass-dns.pid \
        --server=192.0.2.53 "$@" > "$work/123/cmdline"
}
owned_args
cp "$work/123/cmdline" "$work/124/cmdline"
emit_sockets() {
    printf 'tcp 0 0 %s:1053 0.0.0.0:* LISTEN %s/dnsmasq\n' "$1" "$2"
    printf 'udp 0 0 %s:1053 0.0.0.0:* %s/dnsmasq\n' "$1" "${3:-$2}"
}
ubus() { [ "$4" = '{"name":"asclash-bypass-dns"}' ]; echo 456; }
jsonfilter() { cat; }
netstat() { emit_sockets 127.0.0.1 123; }
[ "$(wan_dns_listener_status)" = 'wan-dns|127.0.0.1:1053|192.0.2.53' ]
if wan_dns_listener_status loopback; then exit 1; fi
owned_args --listen-address=127.0.0.1
wan_dns_listener_status loopback >/dev/null
owned_args
netstat() { emit_sockets 127.0.0.1 124; }
if wan_dns_listener_status; then exit 1; fi
netstat() { emit_sockets 127.0.0.1 123 124; }
if wan_dns_listener_status; then exit 1; fi
netstat() { emit_sockets 127.0.0.1 124; emit_sockets 0.0.0.0 123; }
wan_dns_listener_status >/dev/null
if wan_dns_listener_status loopback; then exit 1; fi
owned_args --except-interface=lo
if wan_dns_listener_status; then exit 1; fi
netstat() { :; }
if wan_dns_listener_status; then exit 1; fi

# Mirror OpenWrt rc_procd: service replacement is unconditional if the
# service callback returns. No viable WAN DNS must abort the invocation.
sed -n '/^start_service() {/,/^}/p' "$init" > "$work/start"
(
    . "$work/start"
    bypass_dns_parameters() { return 1; }
    set +e
    start_service
    : > "$work/empty-service-published"
) && exit 1
[ ! -e "$work/empty-service-published" ]
echo 'WAN DNS listener ownership and preservation during WAN transition passed.'

#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
init="$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-bypass-dns"
sed -n -e '/^device_bypass_dns_listening() {/,/^}/p' \
       -e '/^asclash_bypass_dns_owned() {/,/^}/p' \
       -e '/^wan_dns_listener_args() {/,/^}/p' \
       -e '/^wan_dns_listener_status() {/,/^}/p' \
       -e '/^wan_dns_loopback_degraded() {/,/^}/p' \
       -e '/^prepare_device_bypass() {/,/^}/p' \
       -e '/^diagnostic_bypass_dns_target() {/,/^}/p' "$rules" |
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
emit_sockets() {
    printf 'tcp 0 0 %s:1053 0.0.0.0:* LISTEN %s/dnsmasq\n' "$1" "$2"
    printf 'udp 0 0 %s:1053 0.0.0.0:* %s/dnsmasq\n' "$1" "${3:-$2}"
}
ubus() { [ "$4" = '{"name":"asclash-bypass-dns"}' ]; echo 456; }
jsonfilter() {
    case "$*" in
        *.command*)
            [ ! -f "$work/procd-read-error" ] || return 1
            cat "$work/procd-command"
            ;;
        *) cat ;;
    esac
}
netstat() { emit_sockets 127.0.0.1 123; }
[ "$(wan_dns_listener_status)" = 'wan-dns|127.0.0.1:1053|192.0.2.53' ]
[ "$(diagnostic_bypass_dns_target)" = '127.0.0.1:1053' ]
printf '%s\000' /usr/sbin/dnsmasq --pid-file=/var/run/asclash-bypass-dns.pid \
    --listen-address=127.0.0.1 > "$work/123/cmdline"
wan_dns_listener_args loopback >/dev/null
if wan_dns_listener_status; then exit 1; fi
printf '%s\n' '--asclash-wan-device=wan-new' '--asclash-wan-no-ipv4' > "$work/procd-command"
wan_dns_loopback_degraded
touch "$work/procd-read-error"
if wan_dns_loopback_degraded; then exit 1; fi
rm "$work/procd-read-error"
printf '%s\n' '--asclash-wan-device=wan-new' '--server=192.0.2.53' > "$work/procd-command"
if wan_dns_loopback_degraded; then exit 1; fi
owned_args
if wan_dns_listener_status loopback; then exit 1; fi
owned_args --listen-address=127.0.0.1
wan_dns_listener_status loopback >/dev/null
cp "$work/123/cmdline" "$work/124/cmdline"
netstat() { emit_sockets 127.0.0.1 124; }
if wan_dns_listener_args loopback; then exit 1; fi
if wan_dns_listener_status; then exit 1; fi
netstat() { emit_sockets 127.0.0.1 123 124; }
if wan_dns_listener_args loopback; then exit 1; fi
if wan_dns_listener_status; then exit 1; fi
netstat() { emit_sockets 127.0.0.1 124; emit_sockets 0.0.0.0 123; }
wan_dns_listener_status >/dev/null
if wan_dns_listener_status loopback; then exit 1; fi
owned_args --except-interface=lo --interface=br-lan
if wan_dns_listener_status; then exit 1; fi
extract_device_bypass_sources() { echo 192.168.1.11; }
device_bypass_lan() { echo br-lan; }
ip() { printf '%s\n' '1: br-lan inet 192.168.1.1/24 brd 192.168.1.255 scope global br-lan'; }
[ "$(diagnostic_bypass_dns_target)" = '192.168.1.1:1053' ]
owned_args --except-interface=lo --interface=br-other
if diagnostic_bypass_dns_target; then exit 1; fi
netstat() { :; }
if wan_dns_listener_status; then exit 1; fi
if diagnostic_bypass_dns_target; then exit 1; fi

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

api="$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-api"
mkdir -p "$work/api/bin" "$work/api/lib/grouped-go"
sed '/^validate_encoded_segment()/,$d' "$api" | sed "s@/opt/clash@$work/api@g" > "$work/api/probe"
printf '%s\n' 'WAN_DNS_ENABLED=true' > "$work/api/settings"
cat > "$work/api/lib/grouped-go/cidr-intersect" <<'SH'
#!/bin/sh
case "$2" in
    config) printf '%s\n' '0.0.0.0|127.0.0.1|7874' ;;
    diagnostics) printf '%s\n' "$3" "$4" "$5" ;;
    *) exit 2 ;;
esac
SH
cat > "$work/api/bin/clash-rules" <<'SH'
#!/bin/sh
[ "$*" = diagnostic-bypass-dns-target ] && printf '%s\n' '192.168.1.1:1053'
SH
cat > "$work/api/bin/uci" <<'SH'
#!/bin/sh
case "$3" in
    'dhcp.@dnsmasq[0]') printf '%s\n' dnsmasq ;;
    'dhcp.@dnsmasq[0].disabled') printf '%s\n' "${TEST_MAIN_DISABLED:-0}" ;;
    'dhcp.@dnsmasq[0].port') printf '%s\n' 5353 ;;
    'dhcp.@dnsmasq[0].listen_address') printf '%s\n' '::1 192.168.1.1' ;;
    *) exit 2 ;;
esac
SH
chmod +x "$work/api/lib/grouped-go/cidr-intersect" "$work/api/bin/clash-rules" "$work/api/bin/uci"
export PATH="$work/api/bin:$PATH"
[ "$(sh "$work/api/probe" dns-diagnostics)" = "$(printf '%s\n' '192.168.1.1:5353' '127.0.0.1:7874' '192.168.1.1:1053')" ]
[ "$(TEST_MAIN_DISABLED=1 sh "$work/api/probe" dns-diagnostics | head -n 1)" = disabled ]
if sh "$work/api/probe" dns-diagnostics 192.0.2.10; then exit 1; fi
echo 'WAN DNS listener ownership and preservation during WAN transition passed.'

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
ubus() {
    [ "$4" = '{"name":"asclash-bypass-dns"}' ] || return 1
    echo 456
    [ "${UBUS_FAILED:-false}" = false ]
}
jsonfilter() {
    case "$*" in
        *.command*)
            [ ! -f "$work/procd-read-error" ] || return 1
            cat "$work/procd-command"
            ;;
        *) printf '%s\n' "$2" ;;
    esac
}
netstat() {
    emit_sockets 127.0.0.1 123
    [ "${NETSTAT_FAILED:-false}" = false ]
}
if pid=$(NETSTAT_FAILED=true device_bypass_dns_listening 1053 127.0.0.1 pid) || [ -n "$pid" ]; then
    echo 'A failed socket snapshot reported a DIRECT DNS owner' >&2
    exit 1
fi
if NETSTAT_FAILED=true wan_dns_listener_status; then
    echo 'WAN DNS reported ready after a failed socket snapshot' >&2
    exit 1
fi
[ "$(wan_dns_listener_status)" = 'wan-dns|127.0.0.1:1053|192.0.2.53' ]
if UBUS_FAILED=true wan_dns_listener_status; then
    echo 'WAN DNS accepted a PID from a failed procd lookup' >&2
    exit 1
fi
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

# Exercise the output LuCI consumes even when old DIRECT rules are still live.
sed -n '/^    device-bypass-status)/,/^        ;;/p' "$rules" | sed '1d;$d' > "$work/status-command"
load_all_settings_once() { :; }
nft() {
    case "$*" in
        'list chain inet clash mangle') printf '%s\n' 'iifname "br-lan" jump device_bypass' ;;
        'list chain inet clash device_bypass') printf '%s\n' 'ip saddr 192.168.1.11 counter packets 1 bytes 20 accept' ;;
        'list chain inet clash device_bypass_dns') printf '%s\n' 'ip saddr 192.168.1.11 udp dport 53 counter redirect to :1053' ;;
        *) return 1 ;;
    esac
}
netstat() { emit_sockets 0.0.0.0 123; }
owned_args --interface=br-other
( . "$work/status-command" ) > "$work/status"
if grep -Fxq 'listener|active' "$work/status"; then
    echo 'DIRECT diagnostics reported an active listener on a different LAN' >&2
    exit 1
fi
grep -Fxq 'wan-dns|127.0.0.1:1053|192.0.2.53' "$work/status"
grep -Fxq direct "$work/status"
grep -q 'redirect to :1053' "$work/status"
owned_args --interface=br-lan --except-interface=lo
( . "$work/status-command" ) > "$work/status"
grep -Fxq 'listener|active' "$work/status"
if grep -q '^wan-dns|' "$work/status"; then exit 1; fi
extract_device_bypass_sources() { :; }
( . "$work/status-command" ) > "$work/status"
if grep -Fxq 'listener|active' "$work/status"; then exit 1; fi
netstat() { emit_sockets 127.0.0.1 123; }
owned_args --listen-address=127.0.0.1
( . "$work/status-command" ) > "$work/status"
grep -Fxq 'wan-dns|127.0.0.1:1053|192.0.2.53' "$work/status"
if grep -Fxq 'listener|active' "$work/status"; then exit 1; fi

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
    diagnostics)
        if [ "${FULL_REPORT:-0}" = 1 ]; then
            printf 'target|main|%s\ntarget|core|%s\ntarget|wan|%s\n' "$3" "$4" "$5"
        else
            printf '%s\n' "$3" "$4" "$5"
        fi ;;
    upstream-health)
        echo "$3:$4" >> "$calls"
        case "${TEST_HEALTH:-healthy}:$4" in
            errors:5353) echo failed ;;
            errors:7874) exit 1 ;;
            errors:1053) echo junk ;;
            *) echo healthy ;;
        esac ;;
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
export calls="$work/api/probed"
cat > "$work/api/.dns_backup" <<'DNS'
DNS_SUPPRESSED_SERVER=127.0.0.1#5053
DNS_SUPPRESSED_SERVER=127.0.0.1#5053
DNS_SUPPRESSED_SERVER=192.0.2.10#53
DNS_SUPPRESSED_SERVER=127.0.0.1#99999
DNS_SUPPRESSED_SERVER=127.0.0.1#5054
DNS_SUPPRESSED_SERVER=127.0.0.1#5055
DNS_SUPPRESSED_SERVER=127.0.0.1#5056
DNS_SUPPRESSED_SERVER=127.0.0.1#5057
DNS
FULL_REPORT=1 sh "$work/api/probe" dns-diagnostics > "$work/report"
# A restored server is never a separate diagnostic target, even on loopback.
printf '%s\n' 127.0.0.1:7874 192.168.1.1:1053 192.168.1.1:5353 > "$work/expected-probes"
LC_ALL=C sort "$calls" | diff -u "$work/expected-probes" -
if grep -Eq 'saved|505[3-7]' "$work/report"; then exit 1; fi
for name in main core wan; do grep -Fxq "upstream|$name|healthy" "$work/report"; done
FULL_REPORT=1 TEST_HEALTH=errors sh "$work/api/probe" dns-diagnostics > "$work/report"
grep -Fxq 'upstream|main|failed' "$work/report"
grep -Fxq 'upstream|core|unknown' "$work/report"
grep -Fxq 'upstream|wan|unknown' "$work/report"
echo 'WAN DNS listener ownership and preservation during WAN transition passed.'

#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
init="$root/luci-app-asclash/rootfs/etc/init.d/clash"
watch="$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-bypass-dns-watch"
sed -e "s@/usr/sbin/dnsmasq@$work/failing-dnsmasq@g" -e "s@/opt/clash/bin/clash-rules@$work/rules-probe@g" \
    -e "s@/opt/clash/lib/asclash-dns-listener.sh@$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh@g" \
    -e "s@/tmp/clash/device-bypass.suspended@$work/lost-marker@g" "$watch" > "$work/watch"
printf '%s\n' '#!/bin/sh' "touch '$work/dnsmasq-started'" 'exit 7' > "$work/failing-dnsmasq"
printf '%s\n' '#!/bin/sh' 'test "$1" = device-bypass-failed' "printf 'called\\n' > '$work/watcher-call'" > "$work/rules-probe"
chmod +x "$work/failing-dnsmasq" "$work/rules-probe"
printf '%s\n' 'exit "$TEST_SUSPEND_RC"' >> "$work/rules-probe"
mkdir -p "$work/mock-bin"
cat > "$work/mock-bin/nft" <<'EOF'
#!/bin/sh
if [ "$*" = '-a -s -e -f -' ]; then
    create=$(awk '$1 == "create" && $2 == "table" { print }')
    table=$(printf '%s\n' "$create" | awk '{ print $4 }')
    [ "${TEST_GUARD_RC:-0}" -eq 0 ] || exit "$TEST_GUARD_RC"
    [ "${TEST_NO_GUARD_ECHO:-false}" != true ] || exit 0
    printf '%s\n' "$create" | awk -F '"' '{ print $2 }' > "$(dirname "$0")/guard-comment"
    printf 'create table inet %s # handle 1\n' "$table"
    printf 'add chain inet %s prerouting { type filter hook prerouting priority dstnat - 3; policy accept; } # handle 2\n' "$table"
    printf 'add rule inet %s prerouting iifname != "lo" fib daddr type local meta l4proto { tcp, udp } th dport 1053 counter drop # handle 3\n' "$table"
    exit 0
fi
if [ "$1 $2 $3 $4 $5 $6" = '-a -s -t list table inet' ]; then
    [ "${TEST_GUARD_READ_RC:-0}" = 0 ] || exit 1
    printf 'table inet %s { # handle 1\n' "$7"
    printf '    comment "%s"\n' "$(cat "$(dirname "$0")/guard-comment")"
    printf '%s\n' '    chain prerouting { # handle 2' \
        '        type filter hook prerouting priority dstnat - 3; policy accept;' \
        '        iifname != "lo" fib daddr type local meta l4proto { tcp, udp } th dport 1053 counter drop # handle 3' \
        '    }' '}'
    exit 0
fi
[ "$1 $2" = 'delete table' ]
EOF
chmod +x "$work/mock-bin/nft"
rc=0
TEST_SUSPEND_RC=1 PATH="$work/mock-bin:$PATH" sh "$work/watch" --interface=br-lan --port=1053 || rc=$?
[ "$rc" -eq 7 ] && [ "$(cat "$work/watcher-call")" = called ]
grep -Fxq suspended "$work/lost-marker"
rm "$work/lost-marker"
rm "$work/watcher-call" "$work/dnsmasq-started"
rc=0
TEST_SUSPEND_RC=0 TEST_GUARD_RC=1 PATH="$work/mock-bin:$PATH" sh "$work/watch" --interface=br-lan --port=1053 || rc=$?
[ "$rc" -eq 1 ]
[ "$(cat "$work/watcher-call")" = called ]
[ ! -e "$work/dnsmasq-started" ]
rm "$work/watcher-call"
rc=0
TEST_NO_GUARD_ECHO=true TEST_SUSPEND_RC=0 PATH="$work/mock-bin:$PATH" sh "$work/watch" --interface=br-lan --port=1053 || rc=$?
[ "$rc" -eq 1 ] && [ ! -e "$work/dnsmasq-started" ] && [ -e "$work/watcher-call" ]
rm "$work/watcher-call"
rc=0
TEST_GUARD_READ_RC=1 TEST_SUSPEND_RC=0 PATH="$work/mock-bin:$PATH" sh "$work/watch" --interface=br-lan --port=1053 || rc=$?
[ "$rc" -eq 1 ] && [ ! -e "$work/dnsmasq-started" ] && [ -e "$work/watcher-call" ]
rm "$work/watcher-call"
rc=0
sh "$work/watch" --listen-address=127.0.0.1 || rc=$?
[ "$rc" -eq 7 ] && [ ! -e "$work/watcher-call" ]
sed -n -e '/^start_device_bypass_dns() {/,/^}/p' -e '/^stop_device_bypass_dns() {/,/^}/p' "$init" |
    sed "s@/tmp/clash/device-bypass.suspended@$work/suspended@g" > "$work/lifecycle"
(
    . "$work/lifecycle"
    SETTINGS_FILE="$work/settings"
    BYPASS_DNS_INIT=bypass_dns
    CLASH_RULES=clash_rules
    bypass_dns() { printf '%s\n' "$1" >> "$work/calls"; }
    msg() { printf '%s\n' "$*" >> "$work/messages"; }
    ubus() {
        case "$3" in
            delete)
                printf '%s\n' stop >> "$work/calls"
                if [ "${UBUS_RESULT:-0}" -ne 0 ]; then
                    printf '%s\n' 'Command failed: Not found' >&2
                    return "$UBUS_RESULT"
                fi ;;
            list)
                if [ "${UBUS_REGISTERED:-false}" = true ]; then
                    printf '%s\n' '{"asclash-bypass-dns":{}}'
                else
                    printf '%s\n' '{}'
                fi ;;
        esac
    }
    clash_rules() {
        case "$1" in
            device-bypass-selected) [ "${TEST_SELECTED:-false}" = true ] ;;
            device-bypass-ready) [ "${TEST_DNS_READY:-false}" = true ] ;;
            wan-dns-ready) [ "${TEST_WAN_READY:-false}" = true ] ;;
        esac
    }
    sleep() { :; }
    : > "$SETTINGS_FILE"
    start_device_bypass_dns
    [ ! -e "$work/calls" ]
    printf '%s\n' WAN_DNS_ENABLED=true > "$SETTINGS_FILE"
    TEST_WAN_READY=true start_device_bypass_dns
    [ "$(cat "$work/calls")" = start ]
    rm "$work/calls"
    : > "$SETTINGS_FILE"
    if TEST_SELECTED=true start_device_bypass_dns; then
        echo 'unready DNS was accepted' >&2
        exit 1
    fi
    printf '%s\n' start stop > "$work/expected"
    cmp "$work/expected" "$work/calls"
    : > "$work/calls"
    touch "$work/suspended"
    TEST_SELECTED=true TEST_DNS_READY=true start_device_bypass_dns
    [ "$(cat "$work/calls")" = start ]
    [ ! -e "$work/suspended" ]
    : > "$work/calls"
    printf '%s\n' WAN_DNS_ENABLED=true > "$SETTINGS_FILE"
    printf '%s\n' wan-only > "$work/suspended"
    TEST_SELECTED=true TEST_DNS_READY=true TEST_WAN_READY=true start_device_bypass_dns
    [ "$(cat "$work/calls")" = start ]
    if [ "$(cat "$work/suspended" 2>/dev/null)" != wan-only ]; then
        echo 'Startup re-enabled device bypass while WAN DNS was loopback-only' >&2
        exit 1
    fi
    UBUS_RESULT=4 stop_device_bypass_dns
    UBUS_RESULT=252 stop_device_bypass_dns
    [ ! -e "$work/messages" ]
    if UBUS_RESULT=252 UBUS_REGISTERED=true stop_device_bypass_dns; then
        exit 1
    fi
    grep -q 'Failed to stop separate DNS (ubus status 252)' "$work/messages"
)
dns_init="$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-bypass-dns"
hotplug="$root/luci-app-asclash/rootfs/etc/hotplug.d/iface/40-clash"
sed '/^# WAN ifup can arrive/,$d' "$hotplug" |
    sed -e "s@/opt/clash/settings@$work/hotplug-settings@" \
        -e "s@/opt/clash/lib/asclash-dns-listener.sh@$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh@" \
        -e "s@/var/run/asclash-wan-@$work/asclash-wan-@g" \
        -e "s@/var/run/asclash-lan-dns-recover.flock@$work/lan-dns-recover.flock@" \
        -e "s@/tmp/clash/device-bypass.suspended@$work/hotplug-suspended@" \
        -e 's@^    ) </dev/null >/dev/null 2>\&1 \&$@    )@' \
        -e 's@/opt/clash/bin/asclash-bypass-dns@bypass_dns@' \
        -e 's@/opt/clash/bin/clash-rules refresh-wan-exclusions@true@' \
        -e 's@/opt/clash/bin/clash-rules device-bypass-selected@selected@' \
        -e 's@/opt/clash/bin/clash-rules device-bypass-interface@lan_device@' > "$work/hotplug"
(
    pgrep() { [ "${CORE_RUNNING:-true}" = true ]; }
    ip() { printf '%s\n' 'default dev backup0'; }
    ubus() {
        case "$2" in
            network.interface.home) printf '%s\n' br-home ;;
            *) printf '%s\n' '{"interface":[]}' ;;
        esac
    }
    jsonfilter() { if [ "$2" = '@.l3_device' ]; then cat; else cat >/dev/null; fi; }
    selected() { [ "${DIRECT_SELECTED:-false}" = true ]; }
    lan_device() { printf '%s\n' br-home; }
    sleep() { :; }
    bypass_dns() {
        if [ -n "${ASCLASH_BYPASS_DNS_RECOVER_DEVICE:-}" ]; then
            printf '%s %s\n' "$1" "$ASCLASH_BYPASS_DNS_RECOVER_DEVICE" >> "$work/lan-calls"
            if [ "${LAN_DNS_DELAYED:-false}" = true ] && [ ! -e "$work/lan-dns-ready" ]; then
                : > "$work/lan-dns-ready"
                return 1
            fi
            rm -f "$work/hotplug-suspended"
        else
            printf '%s\n' "$1" >> "$work/hotplug-calls"
        fi
    }
    printf '%s\n' WAN_DNS_ENABLED=true > "$work/hotplug-settings"
    (ACTION=ifupdate INTERFACE=wan; . "$work/hotplug")
    (ACTION=ifup INTERFACE=lan; . "$work/hotplug")
    (ACTION=ifupdate INTERFACE=backup DEVICE=backup0; . "$work/hotplug")
    (ACTION=ifdown INTERFACE=wan; . "$work/hotplug")
    (ACTION=ifup INTERFACE=wan CORE_RUNNING=false; . "$work/hotplug")
    printf '%s\n' WAN_DNS_ENABLED=false > "$work/hotplug-settings"
    (ACTION=ifupdate INTERFACE=wan; . "$work/hotplug")
    (ACTION=ifupdate INTERFACE=wan DIRECT_SELECTED=true; . "$work/hotplug")
    printf '%s\n' start start start start > "$work/hotplug-expected"
    cmp "$work/hotplug-expected" "$work/hotplug-calls"
    printf '%s\n' WAN_DNS_ENABLED=true > "$work/hotplug-settings"
    (ACTION=ifup INTERFACE=home DEVICE=br-home DIRECT_SELECTED=true; . "$work/hotplug")
    printf '%s\n' wan-only > "$work/hotplug-suspended"
    (ACTION=ifup INTERFACE=guest DEVICE=br-guest DIRECT_SELECTED=true; . "$work/hotplug")
    (ACTION=ifupdate INTERFACE=home DEVICE=br-home; . "$work/hotplug")
    (ACTION=ifup INTERFACE=home DEVICE=br-home DIRECT_SELECTED=true CORE_RUNNING=false; . "$work/hotplug")
    [ ! -e "$work/lan-calls" ]
    (ACTION=ifup INTERFACE=home DEVICE=br-home DIRECT_SELECTED=true LAN_DNS_DELAYED=true; . "$work/hotplug")
    if [ ! -e "$work/lan-calls" ]; then
        echo 'Returning bypass LAN did not trigger DNS recovery' >&2
        exit 1
    fi
    (ACTION=ifupdate INTERFACE=home DEVICE=br-home DIRECT_SELECTED=true; . "$work/hotplug")
    printf '%s\n' wan-only > "$work/hotplug-suspended"
    (ACTION=ifupdate INTERFACE=home DEVICE= DIRECT_SELECTED=true; . "$work/hotplug")
    printf '%s\n' 'start br-home' 'start br-home' 'start br-home' > "$work/lan-expected"
    cmp "$work/lan-expected" "$work/lan-calls"
    [ ! -e "$work/hotplug-suspended" ]
    printf '%s\n' WAN_DNS_ENABLED=false > "$work/hotplug-settings"
    for lan_action in ifup ifupdate; do
        printf '%s\n' suspended > "$work/hotplug-suspended"
        rm -f "$work/lan-calls" "$work/lan-dns-ready"
        (ACTION="$lan_action" INTERFACE=home DEVICE=br-home DIRECT_SELECTED=true LAN_DNS_DELAYED=true; . "$work/hotplug")
        if [ -e "$work/hotplug-suspended" ]; then
            echo "Suspended bypass did not recover on LAN $lan_action with WAN DNS disabled" >&2
            exit 1
        fi
        printf '%s\n' 'start br-home' 'start br-home' > "$work/lan-expected"
        cmp "$work/lan-expected" "$work/lan-calls"
    done
    cmp "$work/hotplug-expected" "$work/hotplug-calls"
)
sed -n -e '/^bypass_dns_previous_wan() {/,/^}/p' -e '/^bypass_dns_parameters() {/,/^}/p' -e '/^bypass_dns_lan_parameters() {/,/^}/p' \
    -e '/^start_service() {/,/^}/p' "$dns_init" |
    sed -e "s@/opt/clash/settings@$work/settings@g" -e 's@/opt/clash/bin/clash-rules@clash_rules@g' \
        -e "s@/tmp/clash/device-bypass.suspended@$work/suspended@g" > "$work/dns-parameters"
(
    . "$work/dns-parameters"
    CLASH_DIR="$root/luci-app-asclash/rootfs/opt/clash"
    bypass_dns_local_server() { printf '%s\n' "${TEST_LOCAL_DNS:-127.0.0.1}"; }
    : > "$work/settings"
    ubus() { printf '%s\n' 2001:db8::53 127.0.0.1 192.0.2.1 203.0.113.53; }
    jsonfilter() {
        case "$2" in
            *.l3_device) sed -n "s/.*l3_device='\([^']*\)'.*/\1/p" <<EOF
$2
EOF
                cat >/dev/null ;;
            *) cat ;;
        esac
    }
    ip() {
        case "$1" in
            -4)
                if [ "${TEST_MULTIPATH:-false}" = true ]; then
                    printf '%s\n' 'default dev backup0 metric 20' \
                        'default metric 10 nexthop dev pppoe-wan weight 1 linkdown nexthop dev pppoe-backup weight 1'
                else
                    printf '%s\n' 'default dev backup0 metric 20' "default dev ${TEST_WAN:-pppoe-wan} metric 10${TEST_PRIMARY_FLAGS:+ $TEST_PRIMARY_FLAGS}"
                fi
                ;;
            *) printf '%s\n' '1: lo inet 127.0.0.1/8' '2: br-lan inet 192.0.2.1/24' ;;
        esac
    }
    clash_rules() {
        case "$1" in
            device-bypass-selected) [ "${TEST_SELECTED:-true}" = true ] ;;
            device-bypass-interface) printf '%s\n' br-lan ;;
            device-bypass-failed)
                [ "$2" = wan-only ] && [ "${TEST_SUSPEND_FAILS:-false}" = false ] || return 1
                printf '%s\n' "$2" > "$work/suspended" ;;
        esac
    }
    uci() {
        if [ "$2" = show ]; then
            printf '%s\n' 'dhcp.cfg0001=dnsmasq' "dhcp.cfg0001.port=${TEST_MAIN_PORT:-53}"
            return 0
        fi
        case "$3" in
            *.domain) printf '%s\n' lan ;;
            *.local) [ "${TEST_LOCAL_UNAVAILABLE:-false}" = false ] && printf '%s\n' /lan/ ;;
            *.port) [ "${TEST_MAIN_PORT_READ_FAIL:-false}" = false ] && printf '%s\n' "${TEST_MAIN_PORT:-53}" ;;
        esac
    }
    bypass_dns_parameters
    [ "$bypass_dns_port" = 1053 ] && [ "$bypass_dns_upstreams" = 203.0.113.53 ]
    TEST_MULTIPATH=true bypass_dns_parameters
    [ "$bypass_dns_wan_device" = pppoe-backup ]
    printf '%s\n' 'DEVICE_BYPASS_DNS_PORT=2053' 'DEVICE_BYPASS_DNS_UPSTREAM=192.0.2.53' > "$work/settings"
    bypass_dns_parameters
    [ "$bypass_dns_port" = 2053 ] && [ "$bypass_dns_upstreams" = 192.0.2.53 ]
    procd_open_instance() { :; }
    procd_close_instance() { :; }
    procd_set_param() {
        if [ "$1" = command ]; then
            shift
            printf '%s\n' "$@" > "$work/dns-args"
        fi
    }
    # rc.common invokes start_service and then closes the service even on a
    # nonzero return. A transient lookup failure must abort that invocation.
    if (
        bypass_dns_parameters() { return 1; }
        start_service
        : > "$work/empty-replacement"
    ); then exit 1; fi
    [ ! -e "$work/empty-replacement" ]
    start_service
    grep -Fxq -- --except-interface=lo "$work/dns-args"
    if grep -Fxq -- --all-servers "$work/dns-args"; then exit 1; fi
    printf '%s\n' WAN_DNS_ENABLED=true >> "$work/settings"
    start_service
    grep -Fxq -- --interface=br-lan "$work/dns-args"
    grep -Fxq -- '--server=/lan/127.0.0.1#53' "$work/dns-args"
    TEST_LOCAL_DNS=192.0.2.1 start_service
    grep -Fxq -- '--server=/lan/192.0.2.1#53' "$work/dns-args"
    if grep -Fxq -- --except-interface=lo "$work/dns-args"; then exit 1; fi
    for port_state in collision unreadable; do
        if [ "$port_state" = collision ]; then
            TEST_MAIN_PORT=2053 start_service
        else
            TEST_MAIN_PORT=8053 TEST_MAIN_PORT_READ_FAIL=true start_service
        fi
        grep -Fxq -- --listen-address=127.0.0.1 "$work/dns-args"
        if grep -Fq -- '--server=/lan/' "$work/dns-args"; then exit 1; fi
    done
    rm -f "$work/suspended"
    TEST_SELECTED=false start_service
    grep -Fxq -- --listen-address=127.0.0.1 "$work/dns-args"
    grep -Fxq -- --bind-interfaces "$work/dns-args"
    grep -Fxq -- --port=2053 "$work/dns-args"
    if grep -Eq '^--interface=|^--server=/' "$work/dns-args"; then exit 1; fi
    rm -f "$work/dns-args" "$work/suspended"
    if ! ( TEST_LOCAL_UNAVAILABLE=true start_service ); then
        echo 'Unavailable LAN zone prevented explicitly enabled loopback WAN DNS' >&2
        exit 1
    fi
    [ "$(cat "$work/suspended")" = wan-only ]
    grep -Fxq -- --listen-address=127.0.0.1 "$work/dns-args"
    grep -Fxq -- --server=192.0.2.53 "$work/dns-args"
    if grep -Eq '^--interface=|^--server=/' "$work/dns-args"; then exit 1; fi
    rm "$work/dns-args"
    if ( TEST_LOCAL_UNAVAILABLE=true TEST_SUSPEND_FAILS=true start_service ); then exit 1; fi
    [ ! -e "$work/dns-args" ]
    if ( ASCLASH_BYPASS_DNS_RECOVER_DEVICE=br-lan TEST_LOCAL_UNAVAILABLE=true start_service ); then exit 1; fi
    if ( ASCLASH_BYPASS_DNS_RECOVER_DEVICE=br-guest start_service ); then exit 1; fi
    [ ! -e "$work/dns-args" ]
    [ "$(cat "$work/suspended")" = wan-only ]
    ASCLASH_BYPASS_DNS_RECOVER_DEVICE=br-lan start_service
    [ "$(cat "$work/suspended")" = wan-only ]
    grep -Fxq -- --interface=br-lan "$work/dns-args"
    printf '%s\n' suspended > "$work/suspended"
    sed -i '/^WAN_DNS_ENABLED=/d' "$work/settings"
    rm "$work/dns-args"
    if ( ASCLASH_BYPASS_DNS_RECOVER_DEVICE=br-lan TEST_LOCAL_UNAVAILABLE=true start_service ); then exit 1; fi
    [ ! -e "$work/dns-args" ]
    [ "$(cat "$work/suspended")" = suspended ]
    ASCLASH_BYPASS_DNS_RECOVER_DEVICE=br-lan start_service
    grep -Fxq -- --interface=br-lan "$work/dns-args"
    grep -Fxq -- --except-interface=lo "$work/dns-args"
    if grep -Fxq -- --listen-address=127.0.0.1 "$work/dns-args"; then exit 1; fi
    printf '%s\n' WAN_DNS_ENABLED=true > "$work/settings"
    ubus() { printf '%s\n' 192.0.2.53 203.0.113.53 192.0.2.53; }
    TEST_SELECTED=false start_service
    grep -Fxq -- --all-servers "$work/dns-args"
    printf '%s\n' --server=192.0.2.53 --server=203.0.113.53 > "$work/wan-upstreams"
    grep '^--server=' "$work/dns-args" | cmp - "$work/wan-upstreams"
    jsonfilter() {
        case "$2" in
            *"l3_device='backup0'"*.l3_device) cat >/dev/null; printf '%s\n' backup0 ;;
            *"l3_device='pppoe-wan'"*.l3_device) cat >/dev/null; printf '%s\n' pppoe-wan ;;
            *"l3_device='backup0'"*) printf '%s\n' 198.51.100.53 ;;
            *"l3_device='pppoe-wan'"*) cat ;;
            *".command[*]") cat >/dev/null; cat "$work/dns-args" ;;
            *) return 1 ;;
        esac
    }
    TEST_SELECTED=false TEST_WAN=backup0 start_service
    grep '^--server=' "$work/dns-args" | grep -Fxq -- --server=198.51.100.53
    for route_flag in linkdown dead; do
        TEST_SELECTED=false TEST_PRIMARY_FLAGS="$route_flag" start_service
        printf '%s\n' --server=198.51.100.53 > "$work/backup-upstream"
        grep '^--server=' "$work/dns-args" | cmp - "$work/backup-upstream"
    done
    TEST_SELECTED=false start_service
    grep '^--server=' "$work/dns-args" | cmp - "$work/wan-upstreams"
    ubus() { printf '%s\n' 2001:db8::53 127.0.0.1 203.0.113.53; }
    TEST_SELECTED=false start_service
    grep -Fxq -- --server=203.0.113.53 "$work/dns-args"
    if grep -Eq '^--all-servers$|^--server=192\.0\.2\.53$' "$work/dns-args"; then exit 1; fi
    ubus() { printf '%s\n' 127.0.0.1 192.0.2.1; }
    cp "$work/dns-args" "$work/wan-before-gap"
    ( TEST_SELECTED=false start_service; : > "$work/published-after-gap" )
    [ ! -e "$work/published-after-gap" ]
    cmp "$work/wan-before-gap" "$work/dns-args"
)
sed -n -e '/^device_bypass_lan() {/,/^}/p' -e '/^prepare_device_bypass() {/,/^}/p' \
    -e '/^device_bypass_local_zone_ready() {/,/^}/p' \
    -e '/^device_bypass_dns_listening() {/,/^}/p' \
    -e '/^read_device_bypass_table() {/,/^}/p' \
    -e '/^apply_nft_device_bypass() {/,/^}/p' -e '/^disable_device_bypass_unlocked() {/,/^}/p' \
    -e '/^recover_device_bypass_unlocked() {/,/^}/p' "$rules" |
    sed -e "s@/tmp/clash/device-bypass.suspended@$work/suspended@g" \
        -e "s@/opt/clash/lib/asclash-dns-listener.sh@$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh@g" > "$work/functions"
if [ -n "${DNSMASQ_BIN:-}" ]; then
    "${GO_BIN:-go}" build -o "$work/query" "$root/tests/helpers/device-bypass-dns-query.go"
    mkdir -p "$work/lib/grouped-go"
    (
        cd "$root/luci-app-asclash/src/cidr-intersect"
        "${GO_BIN:-go}" build -mod=readonly -tags listparser -o "$work/lib/grouped-go/cidr-intersect" .
    )
fi

unshare -Urn sh -eu -c '
    w=$1
    nft_bin=$2
    . "$w/functions"
    CLASH_DIR=$w
    DEVICE_BYPASS_DNS_PORT=1053
    MARK_TPROXY=0x0001 MARK_TUN_UDP=0x0003
    load_all_settings_once() { :; }
    extract_device_bypass_sources() { printf "192.0.2.2/32\n"; }
    get_wan_interface() { printf "wan0\n"; }
    get_lan_interface() { printf "%s\n" "${TEST_LAN:-router0}"; }
    netstat() {
        if [ -n "${zone_socket_pid:-}" ] && kill -0 "$zone_socket_pid" 2>/dev/null; then
            printf "tcp 0 0 127.0.0.1:53 0.0.0.0:* LISTEN %s/dnsmasq\n" "$zone_socket_pid"
            printf "udp 0 0 127.0.0.1:53 0.0.0.0:* %s/dnsmasq\n" "$zone_socket_pid"
        fi
        printf "tcp 0 0 0.0.0.0:1053 0.0.0.0:* LISTEN 123/%s\n" "${TEST_DAEMON:-dnsmasq}"
        printf "udp 0 0 0.0.0.0:1053 0.0.0.0:* 123/%s\n" "${TEST_DAEMON:-dnsmasq}"
    }
    uci() { printf "%s\n" dhcp.primary=dnsmasq; }
    ubus() { printf "%s\n" "{}"; }
    jsonfilter() { kill -0 "$main_dns_pid" 2>/dev/null && printf "%s\n" "$main_dns_pid"; }
    asclash_bypass_dns_owned() {
        [ "$1" = 123 ] && [ "${TEST_FOREIGN_DNS:-false}" != true ] || return 1
        printf "%s\n" "--interface=${TEST_DNS_INTERFACE:-router0}" "--server=/home.arpa/127.0.0.1#53"
    }
    nft() {
        if [ "${TEST_REJECT_TABLE_READ:-false}" = true ] && [ "$*" = "-t list table inet clash" ]; then
            return 1
        fi
        if [ "${TEST_REJECT_TABLES_READ:-false}" = true ] && [ "$*" = "-t list tables" ]; then
            return 1
        fi
        if [ "${TEST_REJECT_GUARD_READ:-false}" = true ] && [ "$*" = "list chain inet clash device_bypass_dns_input" ]; then
            return 1
        fi
        if [ "$*" = "-f -" ] &&
            { [ "${TEST_REJECT_REPLACE:-false}" = true ] || [ "${TEST_REJECT_SUSPEND:-false}" = true ] ||
              [ "${TEST_INTERRUPT_SUSPEND:-false}" = true ]; }; then
            cat > "$w/test-batch"
            if { [ "${TEST_REJECT_REPLACE:-false}" = true ] && grep -q "^replace rule inet clash mangle " "$w/test-batch"; } ||
               { [ "${TEST_REJECT_SUSPEND:-false}" = true ] && grep -qx "flush chain inet clash device_bypass" "$w/test-batch"; }; then
                printf "%s\n" "delete chain inet clash nonexistent_for_test" >> "$w/test-batch"
            fi
            command "$nft_bin" "$@" < "$w/test-batch" || return $?
            if [ "${TEST_INTERRUPT_SUSPEND:-false}" = true ]; then return 143; fi
        else
            command "$nft_bin" "$@"
        fi
    }
    if TEST_FOREIGN_DNS=true prepare_device_bypass; then
        echo "unrelated dnsmasq accepted" >&2; exit 1
    fi
    if TEST_DAEMON=clash prepare_device_bypass || TEST_LAN=wan0 prepare_device_bypass; then
        echo "unsafe resolver or WAN accepted" >&2; exit 1
    fi
    prepare_device_bypass

    unshare -n sleep 60 &
    peer=$!
    pids=$peer
    trap '\''kill $pids 2>/dev/null || :; wait 2>/dev/null || :'\'' EXIT
    ip link add router0 type veth peer name client0
    ip link set client0 netns "$peer"
    ip addr add 192.0.2.1/24 dev router0
    ip link set router0 up
    ip link set lo up
    nsenter -t "$peer" -n ip addr add 192.0.2.2/24 dev client0
    nsenter -t "$peer" -n ip addr add 192.0.2.3/24 dev client0
    nsenter -t "$peer" -n ip link set client0 up

    disable_device_bypass_unlocked wan-only
    [ "$(cat "$w/suspended")" = wan-only ]
    (
        device_bypass_local_zone_ready() { :; }
        recover_device_bypass_unlocked 123
    )
    [ "$(cat "$w/suspended")" = suspended ]
    if nft -t list table inet clash >/dev/null 2>&1; then exit 1; fi
    rm -f "$w/suspended"
    nft add table inet clash
    nft add chain inet clash mangle "{ type filter hook prerouting priority -150; policy accept; }"
    apply_nft_device_bypass 198.18.0.0/15
    nft add rule inet clash mangle ip saddr 192.0.2.3 counter comment control
    if [ -n "${DNSMASQ_BIN:-}" ]; then
        start_dns() {
            "$DNSMASQ_BIN" --no-daemon --pid-file="$w/dns-$1.pid" \
                --conf-file=/dev/null --no-resolv --no-hosts --cache-size=0 --log-facility=- "$@" > "$w/dns-$1.log" 2>&1 &
            pids="$pids $!"
            dns_pid=$!
        }
        start_dns --port=53 --local=/home.arpa/ --address=/router.home.arpa/192.0.2.1 --address=/public.test/198.18.0.4
        main_dns_pid=$dns_pid
        zone_socket_pid=$main_dns_pid
        start_dns --port=1054 --address=/public.test/203.0.113.4
        start_dns --port=1053 --interface=router0 --all-servers --server=127.0.0.1#1055 --server=127.0.0.1#1054 --server=/home.arpa/127.0.0.1#53
        bypass_dns_pid=$dns_pid
        for protocol in udp tcp; do
            "$w/query" "$protocol" 127.0.0.1 public.test 203.0.113.4 127.0.0.1:1053
            nsenter -t "$peer" -n "$w/query" "$protocol" 192.0.2.2 public.test 203.0.113.4 ||
                { cat "$w"/dns-*.log >&2; nft list chain inet clash device_bypass_dns >&2; exit 1; }
            nsenter -t "$peer" -n "$w/query" "$protocol" 192.0.2.2 router.home.arpa 192.0.2.1
            nsenter -t "$peer" -n "$w/query" "$protocol" 192.0.2.3 public.test 198.18.0.4
            for source in 192.0.2.2 192.0.2.3; do
                if nsenter -t "$peer" -n "$w/query" "$protocol" "$source" public.test 203.0.113.4 192.0.2.1:1053 2>/dev/null; then
                    echo "Direct access to the bypass DNS port from $source ($protocol)" >&2; exit 1
                fi
            done
        done
        awk "\$1 == \"VmRSS:\" {print \"Device DNS test listener RSS:\", \$2, \$3}" "/proc/$bypass_dns_pid/status"
    fi
    nsenter -t "$peer" -n ping -c 1 -W 1 -I 192.0.2.2 192.0.2.1 >/dev/null
    nsenter -t "$peer" -n ping -c 1 -W 1 -I 192.0.2.3 192.0.2.1 >/dev/null
    nsenter -t "$peer" -n nc -w 1 -s 192.0.2.2 192.0.2.1 53 </dev/null || :
    printf x | nsenter -t "$peer" -n nc -u -w 1 -s 192.0.2.2 192.0.2.1 53 || :
    nft list chain inet clash device_bypass | grep -Eq "ip saddr 192.0.2.2 counter packets [1-9][0-9]* .* accept"
    nft list chain inet clash mangle | grep -Eq "ip saddr 192.0.2.3 counter packets [1-9][0-9]* .* comment"
    for proto in tcp udp; do
        nft list chain inet clash device_bypass_dns |
            grep -Eq "$proto dport 53 counter packets [1-9][0-9]* .* redirect to :1053"
    done
    if [ -n "${DNSMASQ_BIN:-}" ]; then
        kill "$bypass_dns_pid"
        wait "$bypass_dns_pid" 2>/dev/null || :
        warn() { :; }
        GROUPED_REFRESH_POLICY_FILE="$w/grouped-baseline"
        touch "$GROUPED_REFRESH_POLICY_FILE"
        nft list chain inet clash device_bypass_dns > "$w/dns-rules-before"
        if TEST_REJECT_TABLE_READ=true disable_device_bypass_unlocked wan-only; then
            echo "Unreadable nft table was treated as absent" >&2; exit 1
        fi
        [ ! -e "$w/suspended" ]
        if TEST_FOREIGN_DNS=true TEST_REJECT_TABLE_READ=true disable_device_bypass_unlocked listener-lost; then
            echo "Lost listener reported suspended despite a failed nft read" >&2; exit 1
        fi
        grep -Fxq suspended "$w/suspended"
        if TEST_FOREIGN_DNS=true TEST_REJECT_SUSPEND=true disable_device_bypass_unlocked listener-lost 2>/dev/null; then
            echo "Lost listener reported suspended despite a rejected nft batch" >&2; exit 1
        fi
        grep -Fxq suspended "$w/suspended"
        rm "$w/suspended"
        mv() {
            if [ "${TEST_REJECT_MARKER:-false}" = true ]; then return 1; fi
            command mv "$@"
        }
        if TEST_REJECT_MARKER=true disable_device_bypass_unlocked wan-only; then
            echo "DIRECT reported suspension despite a failed marker write" >&2; exit 1
        fi
        [ ! -e "$w/suspended" ]
        if ! nft list chain inet clash device_bypass_dns | cmp "$w/dns-rules-before" -; then
            echo "Failed marker write changed live DIRECT rules" >&2; exit 1
        fi
        [ -e "$GROUPED_REFRESH_POLICY_FILE" ]
        if TEST_REJECT_SUSPEND=true disable_device_bypass_unlocked wan-only 2>"$w/suspend-failed"; then
            echo "DIRECT reported suspension despite a rejected nft transaction" >&2; exit 1
        fi
        grep -Fq nonexistent_for_test "$w/suspend-failed"
        if [ -e "$w/suspended" ]; then
            echo "Rejected nft suspension published a WAN-only marker" >&2; exit 1
        fi
        [ -e "$GROUPED_REFRESH_POLICY_FILE" ]
        printf "%s\n" suspended > "$w/suspended"
        if TEST_REJECT_SUSPEND=true disable_device_bypass_unlocked wan-only 2>"$w/suspend-failed"; then
            exit 1
        fi
        [ "$(cat "$w/suspended")" = suspended ]
        nft list chain inet clash device_bypass_dns | cmp "$w/dns-rules-before" -
        if TEST_INTERRUPT_SUSPEND=true disable_device_bypass_unlocked wan-only; then
            echo "DIRECT reported success after an interrupted nft submission" >&2; exit 1
        fi
        [ "$(cat "$w/suspended")" = wan-only ] && [ ! -e "$GROUPED_REFRESH_POLICY_FILE" ]
        if nft list chain inet clash device_bypass_dns | grep -q "redirect"; then exit 1; fi
        disable_device_bypass_unlocked
        [ "$(cat "$w/suspended")" = wan-only ]
        for protocol in udp tcp; do
            nsenter -t "$peer" -n "$w/query" "$protocol" 192.0.2.2 public.test 198.18.0.4
            nsenter -t "$peer" -n "$w/query" "$protocol" 192.0.2.3 public.test 198.18.0.4
        done
        start_dns --port=1053 --interface=router0 --server=127.0.0.1#1054 --server=/home.arpa/127.0.0.1#53
        extract_fake_ip_config() { printf "198.18.0.0/15|whitelist\n"; }
        msg() { :; }
        if TEST_DNS_INTERFACE=loopback recover_device_bypass_unlocked 123; then
            echo "DIRECT recovered while WAN DNS was configured as loopback-only" >&2; exit 1
        fi
        if recover_device_bypass_unlocked || recover_device_bypass_unlocked 321; then
            echo "DIRECT accepted WAN-only promotion without the new listener PID" >&2; exit 1
        fi
        if TEST_REJECT_MARKER=true recover_device_bypass_unlocked 123; then
            echo "DIRECT resumed despite failure to save LAN readiness" >&2; exit 1
        fi
        [ "$(cat "$w/suspended")" = wan-only ]
        if nft list chain inet clash device_bypass_dns | grep -q "redirect"; then exit 1; fi
        printf "%s\n" suspended > "$w/suspended"
        if TEST_REJECT_TABLE_READ=true recover_device_bypass_unlocked 123; then
            echo "DIRECT recovery accepted an unreadable active nft table" >&2; exit 1
        fi
        if TEST_REJECT_TABLE_READ=true TEST_REJECT_TABLES_READ=true recover_device_bypass_unlocked 123; then
            echo "DIRECT recovery accepted an unreadable nft inventory" >&2; exit 1
        fi
        [ "$(cat "$w/suspended")" = suspended ]
        if nft list chain inet clash device_bypass_dns | grep -q "redirect"; then exit 1; fi
        if recover_device_bypass_unlocked 321; then
            echo "DIRECT recovered using an unrelated DNS process" >&2; exit 1
        fi
        # The existing jump still points to router0. An owned wildcard
        # dnsmasq configured for another LAN cannot receive its redirects.
        kill "$dns_pid"
        wait "$dns_pid" 2>/dev/null || :
        ip link add otherlan type dummy
        ip addr add 198.51.100.1/24 dev otherlan
        ip link set otherlan up
        start_dns --port=1053 --interface=otherlan --server=127.0.0.1#1054
        if TEST_DNS_INTERFACE=otherlan recover_device_bypass_unlocked 123; then
            echo "DIRECT recovered with an owned DNS listener on the wrong LAN" >&2; exit 1
        fi
        [ "$(cat "$w/suspended")" = suspended ]
        if nft list chain inet clash device_bypass_dns | grep -q "redirect"; then exit 1; fi
        for protocol in udp tcp; do
            nsenter -t "$peer" -n "$w/query" "$protocol" 192.0.2.2 public.test 198.18.0.4
        done
        kill "$dns_pid"
        wait "$dns_pid" 2>/dev/null || :
        start_dns --port=1053 --interface=router0 --server=127.0.0.1#1054 --server=/home.arpa/127.0.0.1#53
        printf "%s\n" wan-only > "$w/suspended"
        if TEST_DNS_INTERFACE=otherlan prepare_device_bypass "" pid; then
            echo "Readiness reported a DNS PID on the wrong LAN" >&2; exit 1
        fi
        ready_pid=$(prepare_device_bypass "" pid)
        [ "$ready_pid" = 123 ]
        kill "$main_dns_pid"
        wait "$main_dns_pid" 2>/dev/null || :
        if recover_device_bypass_unlocked "$ready_pid"; then
            echo "DIRECT resumed with its delegated DNS zone down" >&2; exit 1
        fi
        [ "$(cat "$w/suspended")" = wan-only ]
        if nft list chain inet clash device_bypass_dns | grep -q "redirect"; then exit 1; fi
        "$w/query" udp 127.0.0.1 public.test 203.0.113.4 127.0.0.1:1053
        bypass_dns_pid=$dns_pid
        start_dns --port=1056 --local=/home.arpa/
        main_dns_pid=$dns_pid
        start_dns --port=53 --listen-address=127.0.0.1 --bind-interfaces --local=/home.arpa/ --address=/router.home.arpa/192.0.2.99
        zone_socket_pid=$dns_pid
        "$w/query" tcp 127.0.0.1 router.home.arpa 192.0.2.99 127.0.0.1:53
        if recover_device_bypass_unlocked "$ready_pid"; then
            echo "DIRECT accepted a different dnsmasq on the original local DNS port" >&2; exit 1
        fi
        [ "$(cat "$w/suspended")" = wan-only ]
        if nft list chain inet clash device_bypass_dns | grep -q "redirect"; then exit 1; fi
        kill "$dns_pid"
        wait "$dns_pid" 2>/dev/null || :
        start_dns --port=53 --local=/home.arpa/ --address=/router.home.arpa/192.0.2.1 --address=/public.test/198.18.0.4
        main_dns_pid=$dns_pid
        zone_socket_pid=$main_dns_pid
        dns_pid=$bypass_dns_pid
        "$w/query" tcp 127.0.0.1 router.home.arpa 192.0.2.1
        TEST_REJECT_GUARD_READ=true recover_device_bypass_unlocked "$ready_pid"
        [ ! -e "$w/suspended" ]
        nft list chain inet clash device_bypass_dns_input | awk "
            /ct status dnat .* accept/ { accepts++; if (drops) exit 1 }
            /dport 1053 .* drop/ { drops++ }
            END { if (accepts != 2 || drops != 1) exit 1 }
        "
        for protocol in udp tcp; do
            nsenter -t "$peer" -n "$w/query" "$protocol" 192.0.2.2 public.test 203.0.113.4
            nsenter -t "$peer" -n "$w/query" "$protocol" 192.0.2.3 public.test 198.18.0.4
        done
        disable_device_bypass_unlocked
        if TEST_LAN=router1 recover_device_bypass_unlocked 123; then
            echo "DIRECT moved to a LAN without its DNS listener" >&2; exit 1
        fi
        nft list chain inet clash mangle | grep -Fq "iifname \"router0\" jump device_bypass"
        kill "$dns_pid"
        wait "$dns_pid" 2>/dev/null || :
        ip link set router0 down
        ip link set router0 name router1
        ip link set router1 up
        start_dns --port=1053 --interface=router1 --server=127.0.0.1#1054 --server=/home.arpa/127.0.0.1#53
        if TEST_LAN=router1 TEST_DNS_INTERFACE=router1 TEST_REJECT_REPLACE=true \
            recover_device_bypass_unlocked 123 2>"$w/replace-failed"; then
            echo "DIRECT recovered despite a rejected nft transaction" >&2; exit 1
        fi
        [ -e "$w/suspended" ]
        nft list chain inet clash mangle | grep -Fq "iifname \"router0\" jump device_bypass"
        if nft list chain inet clash device_bypass_dns | grep -q "redirect"; then exit 1; fi
        if ! TEST_LAN=router1 TEST_DNS_INTERFACE=router1 recover_device_bypass_unlocked; then
            echo "DIRECT did not recover on the changed LAN with its DNS listener" >&2; exit 1
        fi
        grep -Fq nonexistent_for_test "$w/replace-failed"
        [ ! -e "$w/suspended" ]
        nft list chain inet clash mangle | grep -E "jump device_bypass|comment \"control\"" > "$w/mangle-rules"
        [ "$(wc -l < "$w/mangle-rules")" -eq 2 ]
        head -n 1 "$w/mangle-rules" | grep -Fq "iifname \"router1\" jump device_bypass"
        tail -n 1 "$w/mangle-rules" | grep -Fq "comment \"control\""
        for protocol in udp tcp; do
            nsenter -t "$peer" -n "$w/query" "$protocol" 192.0.2.2 public.test 203.0.113.4
            nsenter -t "$peer" -n "$w/query" "$protocol" 192.0.2.3 public.test 198.18.0.4
            if nsenter -t "$peer" -n "$w/query" "$protocol" 192.0.2.2 public.test 203.0.113.4 192.0.2.1:1053 2>/dev/null; then
                echo "Changed LAN accessed the bypass DNS directly ($protocol)" >&2; exit 1
            fi
        done
        kill "$dns_pid"
        wait "$dns_pid" 2>/dev/null || :
        start_dns --port=1053 --listen-address=127.0.0.1 --bind-interfaces --server=127.0.0.1#1054
        for protocol in udp tcp; do
            "$w/query" "$protocol" 127.0.0.1 public.test 203.0.113.4 127.0.0.1:1053
            if nsenter -t "$peer" -n "$w/query" "$protocol" 192.0.2.2 public.test 203.0.113.4 192.0.2.1:1053 2>/dev/null; then
                echo "WAN-only DNS answered on LAN ($protocol)" >&2; exit 1
            fi
        done
    fi
' sh "$work" "${NFT_BIN:-nft}"
echo 'Device bypass and per-client TCP/UDP DNS redirect passed in an isolated network.'

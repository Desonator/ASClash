#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n -e '/^main_dnsmasq_instance_pid() {/,/^}/p' \
    -e '/^dnsmasq_is_instance_process() {/,/^}/p' \
    -e '/^main_dnsmasq_listeners() {/,/^}/p' \
    -e '/^dns_upstream_health() {/,/^}/p' \
    -e '/^check_dnsmasq_upstream() {/,/^}/p' \
    -e '/^wait_for_main_dnsmasq() {/,/^}/p' "$root/luci-app-asclash/rootfs/etc/init.d/clash" |
    sed "s@/proc/\$pid/status@$work/proc/\$pid/status@g" > "$work/functions"
. "$work/functions"
CLASH_DIR="$work"
mkdir -p "$work/proc/42" "$work/proc/80" "$work/lib/grouped-go"
printf 'PPid:\t41\n' > "$work/proc/42/status"
printf 'PPid:\t79\n' > "$work/proc/80/status"
cat > "$work/lib/grouped-go/cidr-intersect" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "${0%/lib/grouped-go/cidr-intersect}/queries"
EOF
chmod +x "$work/lib/grouped-go/cidr-intersect"

uci() {
    case "$*" in
        '-q -X show dhcp.@dnsmasq[0]') printf 'dhcp.%s=dnsmasq\n' "$TEST_PRIMARY_SECTION" ;;
        '-q get dhcp.@dnsmasq[0].port') printf '%s\n' 53 ;;
        *) return 1 ;;
    esac
}
ubus() {
    [ "$*" = 'call service list {"name":"dnsmasq"}' ] || return 1
    printf '{"dnsmasq":{"instances":{"%s":{"pid":%s},"guest":{"pid":79}}}}\n' \
        "$TEST_PRIMARY_SECTION" "$TEST_OWNER"
}
jsonfilter() {
    case "$4" in
        "@.dnsmasq.instances[\"$TEST_PRIMARY_SECTION\"].pid")
            [ "${PRIMARY_MISSING:-false}" = false ] || return 1
            printf '%s\n' "$TEST_OWNER" ;;
        *) return 1 ;;
    esac
}
forced_dns_lan_addresses() { :; }
sleep() { :; }
netstat() { printf '%s\n' "$sockets"; }
listener() {
    printf 'tcp 0 0 %s:53 0.0.0.0:* LISTEN %s/dnsmasq\n' "$1" "$2"
    printf 'udp 0 0 %s:53 0.0.0.0:* %s/dnsmasq\n' "$1" "$2"
}

TEST_PRIMARY_SECTION=cfg01411c
TEST_OWNER=41
sockets=$(listener 192.0.2.2 80)
if wait_for_main_dnsmasq " " check-upstream; then
    echo 'The secondary dnsmasq was accepted in place of the missing main instance' >&2
    exit 1
fi
[ ! -e "$work/queries" ]
sockets="$sockets
$(listener 192.0.2.1 42)"
wait_for_main_dnsmasq " " check-upstream
printf '%s\n' 'dns-listener ready 53 192.0.2.1' \
    'dns-listener upstream-health 192.0.2.1 53' > "$work/expected"
cmp "$work/expected" "$work/queries"

if wait_for_main_dnsmasq " 42 " check-upstream; then exit 1; fi
if PRIMARY_MISSING=true wait_for_main_dnsmasq " " check-upstream; then exit 1; fi
cmp "$work/expected" "$work/queries"

# An unjailed named instance owns the sockets itself.
TEST_PRIMARY_SECTION=main
TEST_OWNER=42
wait_for_main_dnsmasq " "
echo 'Readiness and upstream probing use only the dnsmasq instance for the first UCI section.'

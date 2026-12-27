#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
{
    sed -n -e '/^main_dnsmasq_instance_pid() {/,/^}/p' \
        -e '/^dnsmasq_option_is_absent() {/,/^}/p' -e '/^dnsmasq_read_option() {/,/^}/p' \
        -e '/^dnsmasq_is_instance_process() {/,/^}/p' \
        -e '/^main_dnsmasq_listeners() {/,/^}/p' "$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh"
    sed -n -e '/^dns_upstream_health() {/,/^}/p' -e '/^check_dnsmasq_upstream() {/,/^}/p' \
        -e '/^wait_for_main_dnsmasq() {/,/^}/p' "$root/luci-app-asclash/rootfs/etc/init.d/clash"
} |
    sed "s@/proc/\$pid/status@$work/proc/\$pid/status@g" > "$work/functions"
. "$work/functions"
CLASH_DIR="$work"
mkdir -p "$work/proc/42" "$work/proc/80" "$work/lib/grouped-go"
printf 'PPid:\t41\n' > "$work/proc/42/status"
printf 'PPid:\t79\n' > "$work/proc/80/status"
cat > "$work/lib/grouped-go/cidr-intersect" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "${0%/lib/grouped-go/cidr-intersect}/queries"
case "$*" in
    'dns-listener ready 53 192.0.2.1')
        [ "${LOCAL_PROBES_DOWN:-false}" = false ] ;;
    'dns-listener upstream-health 192.0.2.1 53')
        [ "${FIRST_HEALTH:-healthy}" != unavailable ] || exit 1
        printf '%s\n' "${FIRST_HEALTH:-healthy}" ;;
    'dns-listener upstream-health 192.0.2.2 53')
        printf '%s\n' "${SECOND_HEALTH:-healthy}" ;;
    'dns-listener upstream-health 127.0.0.1 7874')
        printf '%s\n' healthy ;;
esac
EOF
chmod +x "$work/lib/grouped-go/cidr-intersect"

uci() {
    case "$*" in
        '-q -X show dhcp.@dnsmasq[0]') printf 'dhcp.%s=dnsmasq\n' "$TEST_PRIMARY_SECTION" ;;
        '-q get dhcp.@dnsmasq[0].port') [ "${FAIL_PORT_READ:-false}" = false ] && printf '%s\n' 53 ;;
        '-q show dhcp.@dnsmasq[0]') printf '%s\n' 'dhcp.main=dnsmasq' 'dhcp.main.port=8053' ;;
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
netstat() {
    printf '%s\n' "$fixture_sockets"
    [ "${NETSTAT_FAILED:-false}" = false ]
}
listener() {
    printf 'tcp 0 0 %s:53 0.0.0.0:* LISTEN %s/dnsmasq\n' "$1" "$2"
    printf 'udp 0 0 %s:53 0.0.0.0:* %s/dnsmasq\n' "$1" "$2"
}

TEST_PRIMARY_SECTION=cfg01411c
TEST_OWNER=41
fixture_sockets=$(listener 192.0.2.2 80)
if wait_for_main_dnsmasq " " check-upstream; then
    echo 'The secondary dnsmasq was accepted in place of the missing main instance' >&2
    exit 1
fi
[ ! -e "$work/queries" ]
fixture_sockets="$fixture_sockets
$(listener 192.0.2.1 42)"
if pid=$(NETSTAT_FAILED=true main_dnsmasq_listeners 192.0.2.1 "" 53) || [ -n "$pid" ]; then
    echo 'A failed socket snapshot reported a dnsmasq owner' >&2
    exit 1
fi
if NETSTAT_FAILED=true wait_for_main_dnsmasq " " check-upstream; then
    echo 'A failed socket snapshot confirmed main DNS readiness' >&2
    exit 1
fi
[ ! -e "$work/queries" ]
wait_for_main_dnsmasq " " check-upstream
printf '%s\n' 'dns-listener ready 53 192.0.2.1' \
    'dns-listener upstream-health 192.0.2.1 53' > "$work/expected"
cmp "$work/expected" "$work/queries"

if wait_for_main_dnsmasq " 42 " check-upstream; then exit 1; fi
if PRIMARY_MISSING=true wait_for_main_dnsmasq " " check-upstream; then exit 1; fi
cmp "$work/expected" "$work/queries"

for verify in '' check-upstream; do
    : > "$work/queries"
    rc=0
    LOCAL_PROBES_DOWN=true wait_for_main_dnsmasq " " "$verify" || rc=$?
    if [ "$rc" != 1 ]; then
        echo 'Readiness accepted open TCP/UDP sockets without a local DNS reply' >&2
        exit 1
    fi
    [ "$(grep -c '^dns-listener ready 53 192.0.2.1$' "$work/queries")" = 5 ]
    [ "$(wc -l < "$work/queries")" = 5 ]
done

# An unjailed named instance owns the sockets itself.
TEST_PRIMARY_SECTION=main
TEST_OWNER=42
wait_for_main_dnsmasq " "
: > "$work/queries"
if FAIL_PORT_READ=true wait_for_main_dnsmasq " "; then
    echo 'Readiness accepted a listener on port 53 after a UCI port read error' >&2
    exit 1
fi
[ ! -s "$work/queries" ]

# Both LAN addresses belong to the managed instance. A working first address
# must not hide a failed second address, even if the first probe was unavailable.
fixture_sockets="$(listener 192.0.2.1 42)
$(listener 192.0.2.2 42)"
forced_dns_lan_addresses() { printf '%s\n' 192.0.2.1 192.0.2.2; }
msg() { :; }
for first in unavailable nonsense; do
    rc=0
    FIRST_HEALTH="$first" wait_for_main_dnsmasq " " check-upstream || rc=$?
    [ "$rc" = 3 ]
done
for first in healthy unavailable inconclusive; do
    : > "$work/queries"
    rc=0
    FIRST_HEALTH="$first" SECOND_HEALTH=failed wait_for_main_dnsmasq " " check-upstream || rc=$?
    if [ "$rc" != 2 ]; then
        echo 'Readiness ignored an upstream failure on the second required LAN address' >&2
        exit 1
    fi
    printf '%s\n' 'dns-listener ready 53 192.0.2.1 192.0.2.2' \
        'dns-listener upstream-health 192.0.2.1 53' \
        'dns-listener upstream-health 192.0.2.2 53' > "$work/expected"
    cmp "$work/expected" "$work/queries"
done

: > "$work/queries"
FIRST_HEALTH=inconclusive SECOND_HEALTH=inconclusive \
    wait_for_main_dnsmasq " " check-upstream '127.0.0.1#7874'
printf '%s\n' 'dns-listener upstream-health 127.0.0.1 7874' >> "$work/expected"
cmp "$work/expected" "$work/queries"
echo 'Readiness and upstream probing use only the dnsmasq instance for the first UCI section.'

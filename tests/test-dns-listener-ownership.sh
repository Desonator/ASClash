#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
CLASH_DIR="$root/luci-app-asclash/rootfs/opt/clash"
. "$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh"
netstat() { printf '%s\n' "$fixture_sockets"; }
asclash_dns_core_pid() { printf '%s\n' "${core_pid:-}"; }
[ "$(asclash_dns_target '0.0.0.0|127.0.0.1|7874')" = 127.0.0.1#7874 ]
[ -z "$(asclash_dns_target '')" ]
core_pid=42
fixture_sockets='tcp 0 0 127.0.0.1:7874 0.0.0.0:* LISTEN 42/clash
udp 0 0 127.0.0.1:7874 0.0.0.0:* 42/clash'
asclash_dns_preflight '0.0.0.0|127.0.0.1|7874'
asclash_dns_socket_table ready 127.0.0.1 7874 42
(
    CLASH_DIR=$(mktemp -d)
    trap 'rm -rf "$CLASH_DIR"' EXIT
    fixture_sockets=
    printf '%s\n' WAN_DNS_ENABLED=true > "$CLASH_DIR/settings"
    rc=0
    asclash_dns_preflight '0.0.0.0|127.0.0.1|1053' 2>"$CLASH_DIR/error" || rc=$?
    [ "$rc" -eq 21 ]
    grep -Fq 'reserved for WAN/DIRECT DNS' "$CLASH_DIR/error"
    rc=0
    asclash_dns_preflight '192.0.2.1|192.0.2.1|1053' 2>/dev/null || rc=$?
    [ "$rc" -eq 21 ]
    printf '%s\n' WAN_DNS_ENABLED=true DEVICE_BYPASS_DNS_PORT=1153 > "$CLASH_DIR/settings"
    rc=0
    asclash_dns_preflight '127.0.0.1|127.0.0.1|1053' 2>/dev/null || rc=$?
    [ "$rc" -eq 21 ]
    rc=0
    asclash_dns_preflight '127.0.0.1|127.0.0.1|1153' 2>/dev/null || rc=$?
    [ "$rc" -eq 21 ]
    mkdir "$CLASH_DIR/bin"
    printf '%s\n' '#!/bin/sh' '[ "$1" = device-bypass-selected ]' > "$CLASH_DIR/bin/clash-rules"
    chmod +x "$CLASH_DIR/bin/clash-rules"
    printf '%s\n' WAN_DNS_ENABLED=false > "$CLASH_DIR/settings"
    rc=0
    asclash_dns_preflight '192.0.2.1|192.0.2.1|1053' 2>/dev/null || rc=$?
    [ "$rc" -eq 21 ]
)
fixture_sockets='tcp 0 0 127.0.0.1:7874 0.0.0.0:* LISTEN 42/clash
udp 0 0 127.0.0.1:7874 0.0.0.0:* 80/dnsmasq'
if asclash_dns_socket_table ready 127.0.0.1 7874 42; then exit 1; else [ "$?" -eq 21 ]; fi
if asclash_dns_preflight '0.0.0.0|127.0.0.1|7874'; then exit 1; else [ "$?" -eq 21 ]; fi
asclash_dns_preflight '192.0.2.1|192.0.2.1|7874'
fixture_sockets='tcp 0 0 127.0.0.1:7874 0.0.0.0:* LISTEN 42/clash'
if asclash_dns_socket_table ready 127.0.0.1 7874 42; then exit 1; fi
fixture_sockets='tcp 0 0 0.0.0.0:7874 0.0.0.0:* LISTEN -
udp 0 0 0.0.0.0:7874 0.0.0.0:* -'
if asclash_dns_preflight '127.0.0.1|127.0.0.1|7874'; then exit 1; else [ "$?" -eq 21 ]; fi
fixture_sockets='tcp6 0 0 :::7874 :::* LISTEN 42/clash
udp6 0 0 :::7874 :::* 42/clash'
asclash_dns_socket_table ready 127.0.0.1 7874 42
fixture_sockets='tcp6 0 0 :::7874 :::* LISTEN 80/dnsmasq
udp6 0 0 ::1:7874 :::* 80/dnsmasq'
[ "$(asclash_dns_socket_table preflight 0.0.0.0 7874 42)" = tcp ]
fixture_sockets='tcp6 0 0 ::ffff:127.0.0.1:7874 :::* LISTEN 80/dnsmasq'
if asclash_dns_preflight '0.0.0.0|127.0.0.1|7874'; then exit 1; else [ "$?" -eq 21 ]; fi

# The service must not even query a DNS process other than the current core.
init="$root/luci-app-asclash/rootfs/etc/init.d/clash"
eval "$(sed -n -e '/^dns_core_answering() {/,/^}/p' -e '/^wait_for_core_dns() {/,/^}/p' "$init")"
sleep() { :; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
CLASH_DIR="$work"
mkdir -p "$work/lib/grouped-go"
cat > "$work/lib/grouped-go/cidr-intersect" <<'PROBE'
#!/bin/sh
[ "$*" = 'dns-listener upstream 127.0.0.1 7874' ] || exit 2
touch "${0%/lib/grouped-go/cidr-intersect}/probes"
[ "${TEST_UPSTREAM_DOWN:-0}" != 1 ]
PROBE
chmod +x "$work/lib/grouped-go/cidr-intersect"
fixture_sockets='tcp 0 0 127.0.0.1:7874 0.0.0.0:* LISTEN 80/dnsmasq
udp 0 0 127.0.0.1:7874 0.0.0.0:* 80/dnsmasq'
if wait_for_core_dns 127.0.0.1#7874 42; then exit 1; fi
test ! -e "$work/probes"
fixture_sockets=$(printf '%s\n' "$fixture_sockets" | sed 's|80/dnsmasq|42/clash|g')
wait_for_core_dns 127.0.0.1#7874 42
test -f "$work/probes"
rc=0
TEST_UPSTREAM_DOWN=1 wait_for_core_dns 127.0.0.1#7874 42 || rc=$?
[ "$rc" -eq 2 ]
(
    dns_core_answering() {
        printf '%s\n' "$2" >> "$work/probed-pids"
        [ "$2" = 43 ] || return 2
    }
    sleep() { core_pid=43; }
    rc=0
    wait_for_core_dns 127.0.0.1#7874 42 || rc=$?
    if [ "$rc" -ne 1 ] || [ "$(cat "$work/probed-pids")" != 42 ]; then
        echo 'DNS readiness probed a replacement PID during startup' >&2
        exit 1
    fi
)
echo 'DNS wildcard handling and TCP/UDP ownership checks passed.'

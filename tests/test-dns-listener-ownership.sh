#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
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
eval "$(sed -n '/^wait_for_core_dns() {/,/^}/p' "$init")"
sleep() { :; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
busybox() { printf '%s\n' "$*" >>"$work/probes"; }
fixture_sockets='tcp 0 0 127.0.0.1:7874 0.0.0.0:* LISTEN 80/dnsmasq
udp 0 0 127.0.0.1:7874 0.0.0.0:* 80/dnsmasq'
if wait_for_core_dns 127.0.0.1#7874; then exit 1; fi
test ! -e "$work/probes"
fixture_sockets=$(printf '%s\n' "$fixture_sockets" | sed 's|80/dnsmasq|42/clash|g')
wait_for_core_dns 127.0.0.1#7874
test -s "$work/probes"
echo 'DNS wildcard handling and TCP/UDP ownership checks passed.'

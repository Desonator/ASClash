#!/bin/sh
# Called from test-nft-full-rebuild.sh with isolated LAN, router and WAN.
set -eu
w=$1 peer=$2 server=$3
lan() { nsenter -t "$peer" -n "$@"; }
wan() { nsenter -t "$server" -n "$@"; }
up() { lan upnpc -u http://192.0.2.1:51234/rootDesc.xml "$@"; }
ip link show dnat-client >/dev/null
ip link show dnat-server >/dev/null
ip link set lo up
lan ip link set lo up
wan ip link set lo up
ip addr add 11.0.0.16/32 dev dnat-server
nft -f - <<'NFT'
table inet filter {
    chain miniupnpd {}
    chain prerouting_miniupnpd {}
    chain postrouting_miniupnpd {}
    chain pre { type nat hook prerouting priority -101; policy accept; jump prerouting_miniupnpd; }
    chain post { type nat hook postrouting priority 100; policy accept; jump postrouting_miniupnpd; }
    chain forward { type filter hook forward priority 0; policy accept; jump miniupnpd; }
}
NFT
cat > "$w/upnp.conf" <<'EOF'
ext_ifname=dnat-server
ext_ip=11.0.0.16
listening_ip=dnat-client
port=51234
enable_upnp=yes
secure_mode=yes
allow 8877 192.0.2.2/32 8877
deny 0-65535 0.0.0.0/0 0-65535
EOF
miniupnpd -d -f "$w/upnp.conf" -P "$w/upnp.pid" > "$w/upnp.log" 2>&1 &
daemon=$!
trap 'kill "$daemon" 2>/dev/null || :; wait "$daemon" 2>/dev/null || :; ip addr del 11.0.0.16/32 dev dnat-server; nft delete table inet filter' EXIT
for attempt in 1 2 3 4 5; do
    up -s >/dev/null 2>&1 && break
    sleep 0.2
done
up -a 192.0.2.2 8877 8877 UDP 120
nft list chain inet filter prerouting_miniupnpd | grep -q 8877
lan python3 - "$w/echo-ready" <<'PY' &
import pathlib, socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(4)
    sock.bind(("192.0.2.2", 8877))
    pathlib.Path(sys.argv[1]).touch()
    data, addr = sock.recvfrom(50)
    sock.sendto(data, addr)
PY
listener=$!
for attempt in 1 2 3 4 5; do
    [ ! -f "$w/echo-ready" ] || break
    sleep 0.2
done
wan python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(2)
    sock.connect(("11.0.0.16", 8877))
    sock.send(b"fixture")
    assert sock.recv(50) == b"fixture"
PY
wait "$listener"
up -d 8877 UDP
nft list chain inet filter prerouting_miniupnpd > "$w/upnp-after"
if grep -q 8877 "$w/upnp-after"; then exit 1; fi
echo "UPnP mapping, bidirectional UDP and deletion passed"

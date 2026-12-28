#!/bin/sh
# Optional OpenWrt 25.12.7 integration test. Run from a Linux checkout:
# sh tests/openwrt-wan.sh [path-to-second-checkout]
# Requires curl, gzip, Python 3, QEMU x86, iproute2, unshare, nsenter and TAP.
# Downloads a pinned image and signed package index before isolating both VMs.
# Only the actual WAN selector is extracted, not the entire ASClash service.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d /tmp/asclash-wan.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
mkdir "$work/www"
i=0
for tree in "$root" "$@"; do
    i=$((i+1))
    file="$work/www/selector$i"
    echo 'msg() { :; }' > "$file"
    sed -n '/^get_wan_interface() {/,/^}/p' "$tree/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" | tr -d '\r' >> "$file"
    grep -q '^get_wan_interface()' "$file"
    echo "selector$i: $tree"
done
export count=$i
cd "$work"
base=https://downloads.openwrt.org/releases/25.12.7
image=openwrt-25.12.7-x86-64-generic-ext4-combined.img.gz
curl -fsSL --retry 2 "$base/targets/x86/64/$image" -o disk.gz
echo '968ef1e1c9aaa312048a13f175c9fe98de758b304fffa08cb9e61e182fca4821  disk.gz' | sha256sum -c -
gzip -dc disk.gz > router.img
cp router.img ac.img
for pkg in packages.adb rp-pppoe-common-4.0-r2.apk rp-pppoe-server-4.0-r2.apk; do
    curl -fsSL --retry 2 "$base/packages/x86_64/packages/$pkg" -o "www/$pkg"
done
echo fixture >www/probe
cat >console.py <<'PY'
import socket, sys, time
with socket.socket(socket.AF_UNIX) as s:
    s.settimeout(45)
    s.connect(sys.argv[1])
    s.sendall(b"\r")
    time.sleep(.3)
    # Pace the emulated UART and keep the end marker out of the echoed line.
    data = (sys.argv[2] + "; echo DONE''VM:$?\r").encode()
    for i in range(0, len(data), 16):
        s.sendall(data[i:i+16])
        time.sleep(.04)
    buf = b""
    while b"\n" not in buf.partition(b"DONEVM:")[2]:
        chunk = s.recv(4096)
        if not chunk:
            raise SystemExit("serial console closed")
        buf += chunk
    output, _, status = buf.partition(b"DONEVM:")
    print(output.decode(errors="replace").replace("\r", ""))
    sys.exit(int(status.splitlines()[0]))
PY

unshare -Urn sh -eu <<'LAB'
pids=""
cleanup() {
    for p in $pids; do kill "$p" 2>/dev/null || :; done
    wait || :
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
ip link set lo up
ip addr add 203.0.113.9/32 dev lo
for n in lan wan wan2 ac; do
    ip tuntap add "$n" mode tap
    ip link set "$n" up
done
unshare -n sleep 480 &
peer=$!
pids=$peer
sleep .3
client() { nsenter -t "$peer" -n "$@"; }
ip link add port type veth peer name client
ip link set client netns "$peer"
bridge() {
    ip link add "$1" type bridge
    ip link set "$2" master "$1"
    ip link set "$3" master "$1"
    ip link set "$1" up
}
bridge localnet lan port
bridge uplink wan ac
ip link set port up
ip addr add 192.0.2.1/24 dev uplink
ip addr add 198.51.100.1/24 dev wan2
client ip link set lo up
client ip link set client up
client ip addr add 192.168.1.5/24 dev client
client ip route add default via 192.168.1.1
python3 -m http.server 8080 --directory www --bind 203.0.113.9 >http.log 2>&1 &
pids="$pids $!"
nic() {
    echo "-netdev tap,id=$1,ifname=$1,script=no,downscript=no -device virtio-net-pci,netdev=$1,mac=52:54:00:00:01:0$2"
}
boot() {
    qemu-system-x86_64 -accel tcg -cpu max -m 384 -smp 2 -display none -monitor none \
        -chardev socket,id=ser,path="$1",server=on,wait=off,logfile="$1.log" -serial chardev:ser \
        -drive file="$1.img",format=raw,if=virtio $2 &
    pids="$pids $!"
}
boot router "$(nic lan 1) $(nic wan 2) $(nic wan2 3)"
boot ac "$(nic ac 4)"
router() { python3 console.py router "$1"; }
ac() { python3 console.py ac "$1"; }
wait_boot() {
    for i in $(seq 1 120); do
        if grep -qs 'br-lan: .* entered forwarding state' "$1.log"; then return; fi
        sleep 1
    done
    tail "$1.log"
    exit 1
}
wait_boot ac
wait_boot router
ac 'ip addr add 192.0.2.10/24 dev br-lan;ip route add default via 192.0.2.1'
ac 'echo http://203.0.113.9:8080/packages.adb >/tmp/repos;apk --repositories-file /tmp/repos update && apk --repositories-file /tmp/repos add rp-pppoe-server' >apk.log || { tail apk.log; exit 1; }
ac 'echo noauth >/tmp/pppopt;pppoe-server -k -I br-lan -O /tmp/pppopt -L 10.77.0.1 -R 10.77.0.2 -N 3'
ac 'nft insert rule inet fw4 forward iifname "ppp*" oifname br-lan ip daddr 203.0.113.9 counter accept;nft insert rule inet fw4 srcnat oifname br-lan ip daddr 203.0.113.9 counter masquerade'
router 'uci set network.wan.proto=static;uci set network.wan.ipaddr=192.0.2.2;uci set network.wan.netmask=255.255.255.0;uci set network.wan.gateway=192.0.2.1;uci set network.wan.metric=10;uci set network.wan2=interface;uci set network.wan2.device=eth2;uci set network.wan2.proto=static;uci set network.wan2.ipaddr=198.51.100.2;uci set network.wan2.netmask=255.255.255.0;uci set network.wan2.gateway=198.51.100.1;uci set network.wan2.metric=20;uci add_list firewall.@zone[1].network=wan2;uci commit'
router '/etc/init.d/network restart;sleep 5;fw4 reload'
check_path() {
    ok=no
    for attempt in $(seq 1 30); do
        if client curl --noproxy '*' --max-time 2 -fsS "http://203.0.113.9:8080/probe" -o reply 2>/dev/null &&
            cmp reply www/probe && [ "$(tail -1 http.log | cut -d' ' -f1)" = "$2" ]; then
            ok=yes
            break
        fi
        sleep 1
    done
    [ "$ok" = yes ] || { tail http.log; exit 1; }
    for n in $(seq 1 "$count"); do
        router "test -s /tmp/selector$n || wget -qO /tmp/selector$n http://203.0.113.9:8080/selector$n; . /tmp/selector$n;echo selected=\$(get_wan_interface true)" >out
        grep -qx "selected=$1" out || { cat out; exit 1; }
    done
    echo "PASS $1 via $2 ($count selectors)"
}
check_path eth1 192.0.2.2
router 'ifdown wan'
check_path eth2 198.51.100.2
router 'ifup wan'
check_path eth1 192.0.2.2
router 'uci set network.wan.proto=pppoe;uci set network.wan.username=fixture;uci set network.wan.ipv6=0;uci delete network.wan.ipaddr;uci delete network.wan.netmask;uci delete network.wan.gateway;uci commit network;ubus call network reload'
check_path pppoe-wan 192.0.2.10
router 'fw4 reload'
check_path pppoe-wan 192.0.2.10
router 'ifdown wan'
check_path eth2 198.51.100.2
router 'ifup wan'
check_path pppoe-wan 192.0.2.10
LAB

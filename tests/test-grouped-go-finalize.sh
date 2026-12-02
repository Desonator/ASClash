#!/bin/sh
set -eu
export LC_ALL=C
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
experimental="$root/luci-app-asclash/experimental"
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
fixture="$root/tests/helpers/run-grouped-generator-fixture.sh"

mkdir -p "$work/providers" "$work/go/go" "$work/failed/go"
"${GO_BIN:-go}" build -o "$work/go/go/cidr-intersect" "$experimental/cidr-prepare.go"
sed -e "/^    # BEGIN grouped artifact finalization\$/r $experimental/grouped-finalize-go.sh" \
    -e '/^    # BEGIN grouped artifact finalization$/,/^    # END grouped artifact finalization$/d' \
    "$rules" > "$work/packaged"
cat > "$work/manifest" <<'EOF'
alpha|ipcidr|file|alpha.txt
beta|ipcidr|file|beta.txt
EOF
cat > "$work/rules" <<'EOF'
RULE-SET:alpha|tcp|443|VPN
RULE-SET:beta|udp|53|VPN
RULE-SET:beta;IP-CIDR:192.0.2.0/25|tcp|8443|VPN
EOF
printf '%s\n' 192.0.2.0/25 192.0.2.128/25 192.0.2.0/25 > "$work/providers/alpha.txt"
printf '%s\n' 192.0.2.128/25 192.0.2.0/25 > "$work/providers/beta.txt"

run() {
    TEST_APPLY_GROUPED=1 sh "$fixture" "$1" "$work/providers" "$work/rules" "$work/manifest" "$work/$2"
}
run "$rules" shell
run "$work/packaged" go
for f in fakeip_port_groups fakeip_port_groups.stats fakeip_port_summary.txt fakeip_port_groups.nft; do
    cmp "$work/shell/runtime/$f" "$work/go/runtime/$f"
done
for f in "$work/shell/runtime"/fakeip_port_group_set_*.cidr; do
    cmp "$f" "$work/go/runtime/${f##*/}"
done
cmp "$work/shell/nft-apply-called" "$work/go/nft-apply-called"

printf '%s\n' '#!/bin/sh' 'exit 1' > "$work/failed/go/cidr-intersect"
chmod +x "$work/failed/go/cidr-intersect"
mkdir -p "$work/failed/runtime"
cp "$work/shell/runtime/fakeip_port_groups.nft" "$work/failed/runtime/"
if run "$work/packaged" failed; then
    echo 'Go finalization failure was ignored' >&2
    exit 1
fi
[ ! -e "$work/failed/nft-apply-called" ]
[ ! -e "$work/failed/runtime/fakeip_port_groups.digest" ]
cmp "$work/shell/runtime/fakeip_port_groups.nft" "$work/failed/runtime/fakeip_port_groups.nft"
set -- "$work/failed/runtime"/.grouped-finalize.*
[ ! -e "$1" ]
mkdir -p "$work/limited/go"
cp "$work/go/go/cidr-intersect" "$work/limited/go/"
if TEST_GROUPED_MAX_GROUPS=1 run "$work/packaged" limited; then
    echo 'Grouped limit was ignored' >&2
    exit 1
fi
[ ! -e "$work/limited/nft-apply-called" ]
[ ! -e "$work/limited/runtime/fakeip_port_groups.digest" ]
echo 'Grouped Go finalization parity and failure tests passed.'

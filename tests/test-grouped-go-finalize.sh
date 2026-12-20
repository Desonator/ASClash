#!/bin/sh
set -eu
export LC_ALL=C
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
go_source="$root/luci-app-asclash/src/cidr-intersect"
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
fixture="$root/tests/helpers/run-grouped-generator-fixture.sh"

mkdir -p "$work/providers" "$work/go/go" "$work/failed/go"
"${GO_BIN:-go}" build -o "$work/go/go/cidr-intersect" "$go_source/cidr-prepare.go"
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
run "$rules" go
grep -Fq 'alpha|tcp|443|2|' "$work/go/runtime/fakeip_port_summary.txt"
grep -Fq 'beta|udp|53|2|' "$work/go/runtime/fakeip_port_summary.txt"
[ "$(cut -d'|' -f1 "$work/go/runtime/fakeip_port_groups" | sort -u | wc -l)" -eq 2 ]
grep -Fq 'tcp dport 8443' "$work/go/nft-apply-called"

cat > "$work/actions.yaml" <<'EOF'
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter-mode: rule
rules:
  - AND,((IP-CIDR,203.0.113.7/32),(NETWORK,udp),(DST-PORT,9443)),PROXY-DIRECT
  - AND,((IP-CIDR,198.51.100.1/32),(NETWORK,udp),(DST-PORT,9443)),"di rect"
  - AND,((IP-CIDR,198.51.100.2/32),(NETWORK,udp),(DST-PORT,9443)),reject
  - AND,((IP-CIDR,198.51.100.3/32),(NETWORK,udp),(DST-PORT,9443)),REJECT-DROP
  - AND,((IP-CIDR,198.51.100.4/32),(NETWORK,udp),(DST-PORT,9443)),PASS
EOF
TEST_GROUPED_CONFIG="$work/actions.yaml" TEST_USE_GO_SNAPSHOT=1 \
    ASCLASH_TEST_GO_HELPER="$work/go/go/cidr-intersect" run "$rules" actions
for action in DIRECT REJECT REJECT-DROP PASS; do
    grep -Fq "skipped|excluded-action-$action|1|" "$work/actions/runtime/grouped-diagnostics"
done
printf '%s\n' '203.0.113.7/32' | cmp - "$work/actions/runtime"/fakeip_port_group_set_*.cidr
grep -Fq 'udp dport 9443' "$work/actions/nft-apply-called"

cat > "$work/failed/go/cidr-intersect" <<EOF
#!/bin/sh
[ "\$1" != finalize-grouped ] || exit 1
exec "$work/go/go/cidr-intersect" "\$@"
EOF
chmod +x "$work/failed/go/cidr-intersect"
mkdir -p "$work/failed/runtime"
cp "$work/go/runtime/fakeip_port_groups.nft" "$work/failed/runtime/"
if run "$rules" failed; then
    echo 'Go finalization failure was ignored' >&2
    exit 1
fi
[ ! -e "$work/failed/nft-apply-called" ]
[ ! -e "$work/failed/runtime/fakeip_port_groups.digest" ]
cmp "$work/go/runtime/fakeip_port_groups.nft" "$work/failed/runtime/fakeip_port_groups.nft"
set -- "$work/failed/runtime"/.grouped-finalize.*
[ ! -e "$1" ]
mkdir -p "$work/limited/go"
cp "$work/go/go/cidr-intersect" "$work/limited/go/"
if TEST_GROUPED_MAX_GROUPS=1 run "$rules" limited; then
    echo 'Grouped limit was ignored' >&2
    exit 1
fi
[ ! -e "$work/limited/nft-apply-called" ]
[ ! -e "$work/limited/runtime/fakeip_port_groups.digest" ]
echo 'Grouped Go finalization and failure tests passed.'

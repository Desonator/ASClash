#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
fixture="$root/tests/helpers/run-grouped-generator-fixture.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/providers"
printf '%s\n' '192.0.2.0/24' > "$work/providers/tcp.txt"
printf '%s\n' '203.0.113.0/24' > "$work/providers/udp.txt"
printf '%s\n' 'RULE-SET:tcp|tcp|443|VPN' 'RULE-SET:udp|udp|50000|VPN' > "$work/canonical"
printf '%s\n' 'tcp|ipcidr|file|tcp.txt' 'udp|ipcidr|file|udp.txt' > "$work/manifest"

run() {
    mkdir -p "$work/$1"
    TEST_APPLY_GROUPED=1 TEST_PROXY_MODE="${2:-mixed}" sh "$fixture" "$rules" \
        "$work/providers" "$work/canonical" "$work/manifest" "$work/$1" > "$work/$1/log" 2>&1 ||
        { cat "$work/$1/log" >&2; exit 1; }
}

run warm
grep -Fq 'udp dport 50000' "$work/warm/nft-apply-called"
cp "$work/warm/nft-apply-called" "$work/original-batch"
for scenario in changed-mode changed-rules changed-config changed-auto corrupt-batch unapplied too-old; do
    cp -R "$work/warm" "$work/$scenario"
done

mv "$work/providers/udp.txt" "$work/offline"
rm "$work/warm/runtime/fakeip_port_groups.applied.digest"
run warm
cmp "$work/original-batch" "$work/warm/nft-apply-called"
grep -Fq 'reusing the previous complete batch' "$work/warm/log"

assert_partial() {
    grep -Fq 'tcp dport' "$work/$1/nft-apply-called"
    if grep -Fq 'udp dport 50000' "$work/$1/nft-apply-called"; then
        echo "Unexpected UDP fallback in $1" >&2
        exit 1
    fi
    [ ! -e "$work/$1/runtime/fakeip_port_groups.digest.complete" ]
}

run cold
assert_partial cold
run changed-mode tun
assert_partial changed-mode
printf '%s\n' 'dns: {enable: true, enhanced-mode: fake-ip, fake-ip-filter-mode: blacklist}' \
    'rules:' '  - AND,((RULE-SET,tcp),(NETWORK,tcp),(DST-PORT,443)),VPN' \
    '  - AND,((RULE-SET,udp),(NETWORK,udp),(DST-PORT,50000)),VPN' > "$work/config.yaml"
TEST_GROUPED_CONFIG="$work/config.yaml" run changed-config
assert_partial changed-config
TEST_AUTO_CIDR=10.1.0.0/24 run changed-auto
assert_partial changed-auto
printf '%s\n' 'RULE-SET:tcp|tcp|8443|VPN' 'RULE-SET:udp|udp|50000|VPN' > "$work/canonical"
run changed-rules
assert_partial changed-rules
grep -Fq 'tcp dport 8443' "$work/changed-rules/nft-apply-called"
printf '%s\n' 'RULE-SET:tcp|tcp|443|VPN' 'RULE-SET:udp|udp|50000|VPN' > "$work/canonical"
printf 'damaged\n' >> "$work/corrupt-batch/runtime/fakeip_port_groups.nft"
run corrupt-batch
assert_partial corrupt-batch
rm "$work/unapplied/runtime/fakeip_port_groups.digest.complete.applied"
run unapplied
assert_partial unapplied
rm "$work/too-old/runtime/fakeip_port_groups.digest.complete"
run too-old
assert_partial too-old

printf '%s\n' '203.0.113.128/25' > "$work/providers/udp.txt"
run warm
grep -Fq '203.0.113.128-203.0.113.255' "$work/warm/nft-apply-called"
mv "$work/offline" "$work/providers/udp.txt"
run warm
cmp "$work/original-batch" "$work/warm/nft-apply-called"
echo 'Grouped provider outage tests passed.'

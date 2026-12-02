#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
fixture="$root/tests/helpers/run-grouped-generator-fixture.sh"
mkdir "$work/providers"
printf '%s\n' 'a|ipcidr|file|a.txt' 'b|ipcidr|file|b.txt' > "$work/manifest"
printf '%s\n' 'RULE-SET:a;IP-CIDR:192.0.2.0/25|tcp|443|VPN' 'RULE-SET:b|udp|50000|VPN' > "$work/rules"
printf '%s\n' 192.0.2.0/24 > "$work/providers/a.txt"
printf '%s\n' 203.0.113.0/24 > "$work/providers/b.txt"
# Simulate a hard failure after the fallback is exhausted.
sed '/^intersect_grouped_cidrs() {/,/^}/ s/^    profile_run grouped_cidr_intersect intersect_ipv4_cidr_files .*$/    printf "partial\\n" > "$output"; return 3/' "$rules" > "$work/failing-rules"
run() {
    TEST_APPLY_GROUPED=1 sh "$fixture" "$1" "$work/providers" "$work/rules" "$work/manifest" "$work/$2"
}
run "$rules" warm
cp "$work/warm/nft-apply-called" "$work/baseline"
grep -q 'tcp dport 443' "$work/baseline"
printf '%s\n' 192.0.2.0/25 > "$work/providers/a.txt"
for scenario in warm cold; do
    if run "$work/failing-rules" "$scenario" > "$work/log" 2>&1; then
        echo "Expected hard intersection failure ($scenario)" >&2
        exit 1
    fi
    grep -q 'Grouped CIDR intersection failed' "$work/log"
done
cmp "$work/baseline" "$work/warm/nft-apply-called"
cmp "$work/baseline" "$work/warm/runtime/fakeip_port_groups.nft"
[ ! -e "$work/cold/nft-apply-called" ]
printf '%s\n' 192.0.2.128/25 > "$work/providers/a.txt"
run "$rules" empty
grep -q 'udp dport 50000' "$work/empty/nft-apply-called"
if grep -q 'tcp dport 443' "$work/empty/nft-apply-called"; then exit 1; fi
echo 'Grouped intersection failure and valid empty-output tests passed.'

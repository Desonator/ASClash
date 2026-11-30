#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
fixture="$root/tests/helpers/run-grouped-generator-fixture.sh"
mkdir "$work/providers"
printf '%s\n' '192.0.2.0/24' > "$work/providers/top.txt"
printf '%s\n' 'RULE-SET:top;IP-CIDR:192.0.2.0/25|tcp|443|VPN' > "$work/rules"
printf '%s\n' 'top|ipcidr|file|top.txt' > "$work/manifest"

run() {
    TEST_APPLY_GROUPED=1 TEST_REBUILD_GROUPED=1 TEST_DAMAGE_GROUPED_ARTIFACT="$2" \
        sh "$fixture" "$rules" "$work/providers" "$work/rules" "$work/manifest" "$work/$1"
}
run intact 0
printf '%s\n' 'cache|grouped_list|miss' 'cache|grouped_list|hit' > "$work/expected"
grep '^cache|grouped_list|' "$work/intact/profile" > "$work/actual"
cmp "$work/expected" "$work/actual"
for stage in grouped_rule_loop grouped_provider_read grouped_provider_filter grouped_cidr_intersect grouped_artifacts; do
    grep -Eq "^timing\|$stage\|[0-9]+\|0$" "$work/intact/profile"
    [ "$(grep -c "^timing|$stage|" "$work/intact/profile")" -eq 1 ]
done
run damaged 1
printf '%s\n' 'cache|grouped_list|miss' 'cache|grouped_list|miss' > "$work/expected"
grep '^cache|grouped_list|' "$work/damaged/profile" > "$work/actual"
cmp "$work/expected" "$work/actual"
cmp "$work/intact/nft-apply-called" "$work/damaged/nft-apply-called"
echo 'Grouped rebuild reuse tests passed.'

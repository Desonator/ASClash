#!/bin/sh
set -eu
export LC_ALL=C
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
fixture="$root/tests/helpers/run-grouped-generator-fixture.sh"

snapshot=${1:-}
provider_dir="$work/providers"
cache_dir="$work/mrs_cache"
CONFIG_FILE="$work/config.yaml"
if [ -n "$snapshot" ]; then
    cp "$snapshot/config.yaml" "$CONFIG_FILE"
    provider_dir="$snapshot"
    cache_dir="$snapshot/mrs_cache"
else
mkdir "$provider_dir"
cat > "$CONFIG_FILE" <<'EOF'
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-filter-mode: rule
  fake-ip-filter:
    - RULE-SET,auto,fake-ip
rule-providers:
  auto:
    behavior: ipcidr
    type: file
    path: ./auto.txt
  grouped:
    behavior: ipcidr
    type: file
    path: ./grouped.txt
rules:
  - IP-CIDR,203.0.113.0/24,PROXY,no-resolve
  - AND,((RULE-SET,grouped),(NETWORK,tcp),(DST-PORT,443,8080-8880)),PROXY
EOF
printf '%s\n' 192.0.2.0/24 > "$work/providers/auto.txt"
printf '%s\n' 192.0.2.0/24 198.51.100.0/24 > "$work/providers/grouped.txt"
fi
"${GO_BIN:-go}" build -o "$work/cidr-intersect" "$root/luci-app-asclash/experimental/cidr-prepare.go"
for name in extract_rule_providers extract_proxy_rule_set_names extract_grouped_port_rules \
    extract_proxy_ip_cidr_rules get_fakeip_whitelist_provider_names \
    is_valid_ipv4_cidr is_valid_ip generate_fakeip_whitelist_auto filter_auto_fakeip_entries \
    select_rule_provider_rows extract_ipv4_cidr_from_rule_provider_file extract_fake_ip_config \
    prepare_grouped_ipcidr_file run_grouped_renderer_stage; do
    sed -n -e "/^$name() {/,/^}/p" -e "/^$name() (/,/^)/p" "$rules"
done | sed -e "s@/tmp/clash@$work/runtime@g" \
    -e "s@/opt/clash/lib/grouped-go@$work@g" \
    -e "s@/opt/clash/lst/mrs_cache@$cache_dir@g" > "$work/functions"
. "$work/functions"
warn() { printf '%s\n' "$*" >&2; }
msg() { :; }
profile_run() { shift; "$@"; }
get_providers_base_dir() { printf '%s\n' "$provider_dir"; }
firewall_config_snapshot="$work/snapshot"
mkdir "$firewall_config_snapshot"
cp "$CONFIG_FILE" "$firewall_config_snapshot/source"
"$work/cidr-intersect" read-firewall-config "$firewall_config_snapshot" < "$firewall_config_snapshot/source"
fake_ip_config=$(extract_fake_ip_config)
FAKE_IP_FILTER_MODE=${fake_ip_config#*|}
AUTO_FAKEIP_DEFER_MISSING=false
grouped_source_capture_dir=

mkdir "$work/runtime-projection" "$work/go"
extract_rule_providers > "$work/runtime-projection/providers"
if [ -n "$snapshot" ] && awk -F'|' '$4 ~ /^\// || $4 ~ /(^|\/)\.\.(\/|$)/ { invalid=1 } END { exit !invalid }' "$work/runtime-projection/providers"; then
    echo 'Snapshot contains a provider path outside the test directory.' >&2
    exit 1
fi
extract_proxy_rule_set_names > "$work/runtime-projection/proxy"
extract_grouped_port_rules "" > "$work/runtime-projection/grouped"
FAKEIP_WHITELIST_SUMMARY_FILE="$work/runtime-projection/plain-summary"
generate_fakeip_whitelist_auto > "$work/runtime-projection/plain"
printf '%s\n' "$AUTO_FAKEIP_ISSUES" > "$work/runtime-projection/plain-issues"

"$work/cidr-intersect" read-firewall-config < "$CONFIG_FILE" > "$work/config.json"
python3 - "$work" <<'PY'
import json
import sys
from pathlib import Path

work = Path(sys.argv[1])
config = json.loads((work / "config.json").read_text())
outputs = {
    "providers": ["|".join(p[k] for k in ("name", "behavior", "type", "path"))
                  for p in config["providers"]],
    "proxy": config["proxy_providers"],
    "grouped": config["grouped_rules"],
    "auto": config["auto_providers"],
    "inline": config["plain_cidrs"],
}
for name, rows in outputs.items():
    (work / "go" / name).write_text("".join(row + "\n" for row in rows))
PY
(
    extract_rule_providers() { cat "$work/go/providers"; }
    get_fakeip_whitelist_provider_names() { cat "$work/go/auto"; }
    extract_proxy_ip_cidr_rules() { cat "$work/go/inline"; }
    FAKEIP_WHITELIST_SUMMARY_FILE="$work/go/plain-summary"
    generate_fakeip_whitelist_auto > "$work/go/plain"
    printf '%s\n' "$AUTO_FAKEIP_ISSUES" > "$work/go/plain-issues"
)
cmp "$work/runtime-projection/plain" "$work/go/plain"
cmp "$work/runtime-projection/plain-summary" "$work/go/plain-summary"
cmp "$work/runtime-projection/plain-issues" "$work/go/plain-issues"

run_grouped() {
    path="$work/$1"
    TEST_FIXTURE_CONFIG="$CONFIG_FILE" TEST_APPLY_GROUPED=1 \
        TEST_MRS_CACHE="$cache_dir" \
        TEST_PROXY_RULE_SET_NAMES="$(cat "$path/proxy")" TEST_AUTO_CIDR="$(cat "$path/plain")" \
        sh "$fixture" "$rules" "$provider_dir" "$path/grouped" "$path/providers" "$path/result"
}
run_grouped runtime-projection
run_grouped go
for f in fakeip_port_groups fakeip_port_groups.stats fakeip_port_summary.txt fakeip_port_groups.nft; do
    cmp "$work/runtime-projection/result/runtime/$f" "$work/go/result/runtime/$f"
done
for f in "$work/runtime-projection/result/runtime"/fakeip_port_group_set_*.cidr; do
    cmp "$f" "$work/go/result/runtime/${f##*/}"
done
if [ -n "$snapshot" ]; then
    cmp "$work/runtime-projection/result/nft-apply-called" "$work/go/result/nft-apply-called"
    printf 'Snapshot grouped stats: '
    cat "$work/go/result/runtime/fakeip_port_groups.stats"
    printf 'Snapshot plain entries: '
    wc -l < "$work/go/plain"
    printf 'Snapshot unresolved plain providers: '
    awk 'NF { n++ } END { print n+0 }' "$work/go/plain-issues"
    printf 'Snapshot unresolved grouped providers: '
    awk 'NF { n++ } END { print n+0 }' "$work/go/result/runtime/fakeip_port_missing_sources.txt"
    exit 0
fi
grep -Fq '198.51.100.0-198.51.100.255' "$work/go/result/nft-apply-called"
if grep -Fq '192.0.2.0-192.0.2.255' "$work/go/result/nft-apply-called"; then
    echo 'AUTO coverage was not subtracted' >&2
    exit 1
fi
cp "$work/go/result/nft-apply-called" "$work/original"
mv "$work/providers/grouped.txt" "$work/offline"
run_grouped runtime-projection
run_grouped go
cmp "$work/original" "$work/runtime-projection/result/nft-apply-called"
cmp "$work/original" "$work/go/result/nft-apply-called"
echo 'Go JSON and runtime snapshot produced the same whitelist, grouped sets and nft batch, including provider outage.'

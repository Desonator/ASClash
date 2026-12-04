#!/bin/sh
set -eu
export LC_ALL=C
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
package="$root/luci-app-asclash"
rules="$package/rootfs/opt/clash/bin/clash-rules"

"${GO_BIN:-go}" build -o "$work/helper" "$package/experimental/cidr-prepare.go"
for name in is_valid_ip is_valid_ipv4_cidr extract_fake_ip_config extract_rule_providers \
    extract_proxy_ip_cidr_rules extract_grouped_port_rules extract_proxy_rule_set_names \
    extract_fake_ip_filter_rule_sets extract_fake_ip_filter_rule_sets_comma_fake_ip \
    get_fakeip_whitelist_provider_names prepare_firewall_config_snapshot start_unlocked; do
    sed -n "/^$name() {/,/^}/p" "$rules"
done | sed -e "s@/tmp/clash/.firewall-config@$work/.firewall-config@g" \
    -e "s@/opt/clash/lib/grouped-go/cidr-intersect@$work/helper@g" > "$work/functions"
. "$work/functions"
warn() { printf '%s\n' "$*" >&2; }

cat > "$work/config.yaml" <<'EOF'
dns:
  enable: true
  enhanced-mode: 'fake-ip'
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter-mode: 'rule'
  fake-ip-filter:
    - 'RULE-SET:colon-only'
    - 'RULE-SET,comma-only,fake-ip'
    - 'RULE-SET,real-only,real-ip'
rule-providers:
  alpha:
    type: file
    path: './alpha.txt'
    behavior: ipcidr
  beta:
    path: /tmp/beta.mrs
rules:
  - RULE-SET,beta,PROXY
  - RULE-SET,alpha,PROXY
  - OR,((RULE-SET,alpha),(RULE-SET,or-only)),PROXY
  - OR,((RULE-SET,ignored),(RULE-SET,ignored-too)),DIRECT
  - OR,((RULE-SET,ignored-source),(SRC-IP-CIDR,192.0.2.1/32)),PROXY
  - OR,((RULE-SET,ignored-port),(SRC-PORT,12345)),PROXY
  - OR,((NOT,((RULE-SET,negated))),(RULE-SET,nested-only)),PROXY
  - RULE-SET,source-provider,PROXY,src
  - SRC-IP-CIDR,192.0.2.1/32,PROXY
  - RULE-SET,ignored,PASS
  - IP-CIDR,203.0.113.0/24,PROXY
  - IP-CIDR,192.0.2.0/24,PROXY,no-resolve
  - IP-CIDR,192.0.2.0/24,PROXY
  - IP-CIDR,192.0.2.33/32,PROXY,src
  - IP-CIDR,198.51.100.0/24,DIRECT
  - IP-CIDR,198.51.100.0/24,PASS
  - IP-CIDR,::/0,PROXY
  - IP-CIDR,::/0,PROXY,no-resolve
  - IP-CIDR,0000.0.0.1/24,PROXY,no-resolve
  - IP-CIDR,192.0.2.0/024,PROXY,no-resolve
  - IP-CIDR,010.000.000.001/24,PROXY,no-resolve # keep padded octet
  - AND,((IP-CIDR,192.0.2.0/24),(RULE-SET,alpha),(NETWORK,TCP),(DST-PORT,80,443,8080-8880)),PROXY
  - AND,((RULE-SET,beta),(DST-PORT,53)),PROXY
  - AND,((RULE-SET,beta),(NETWORK,udp),(DST-PORT,53)),DIRECT
  - AND,((RULE-SET,beta),(NETWORK,icmp),(DST-PORT,53)),PROXY
  - AND,((RULE-SET,beta),(NETWORK,tcp),(NETWORK,udp),(DST-PORT,53)),PROXY
  - AND,((RULE-SET,beta),(DST-PORT,53),(DST-PORT,54)),PROXY
  - AND,((DOMAIN,example.test),(DST-PORT,53)),PROXY
  - AND,((SRC-IP-CIDR,192.0.2.1/32),(DST-PORT,53)),PROXY
  - AND,((IP-CIDR,203.0.113.0/24),(SRC-IP-CIDR,192.0.2.1/32),(NETWORK,tcp),(DST-PORT,443)),PROXY
  - AND,((IP-CIDR,198.51.100.1/32),(SRC-PORT,12345),(NETWORK,tcp),(DST-PORT,443)),PROXY
  - AND,((IP-CIDR,198.51.100.2/32),(DOMAIN,example.test),(NETWORK,tcp),(DST-PORT,443)),PROXY
  - AND,((NOT,((IP-CIDR,198.51.100.3/32))),(NETWORK,tcp),(DST-PORT,443)),PROXY
  - AND,((IP-CIDR,198.51.100.4/32,src),(NETWORK,tcp),(DST-PORT,443)),PROXY
  - AND,((IP-CIDR,198.51.100.5/32),(NETWORK,tcp),(DST-PORT,443)),PASS
  - AND,((RULE-SET,missing),(DST-PORT,53)),PROXY # unresolved provider stays in the grouped result
EOF
sed "s/fake-ip-filter-mode: 'rule'/fake-ip-filter-mode: 'whitelist'/" "$work/config.yaml" > "$work/whitelist.yaml"
for CONFIG_FILE in "$package/rootfs/opt/clash/config.yaml" "$work/config.yaml" "$work/whitelist.yaml" "$@"; do
    extract_fake_ip_config > "$work/fakeip"
    fakeip=$(cat "$work/fakeip")
    FAKE_IP_FILTER_MODE=${fakeip#*|} get_fakeip_whitelist_provider_names > "$work/auto"
    extract_rule_providers > "$work/providers"
    extract_proxy_ip_cidr_rules > "$work/plain"
    extract_grouped_port_rules "$work/grouped-diagnostics" > "$work/grouped"
    "$work/helper" read-firewall-config < "$CONFIG_FILE" > "$work/go.json"
    python3 - "$work" <<'PY'
import json
import sys
from pathlib import Path

work = Path(sys.argv[1])
config = json.loads((work / "go.json").read_text())
fakeip = (
    f'{config["fake_ip_range"]}|{config["fake_ip_filter_mode"]}'
    if config["fake_ip_range"] else ""
)
assert fakeip == (work / "fakeip").read_text().rstrip("\n")
providers = ["|".join(p[k] for k in ("name", "behavior", "type", "path"))
             for p in config["providers"]]
assert providers == (work / "providers").read_text().splitlines()
for key, name in (("plain_cidrs", "plain"), ("grouped_rules", "grouped"), ("auto_providers", "auto")):
    expected = (work / name).read_text().splitlines()
    assert config[key] == expected, key
assert sorted(config["grouped_diagnostics"]) == sorted(
    (work / "grouped-diagnostics").read_text().splitlines()
), "grouped_diagnostics"
PY
done
CONFIG_FILE="$work/config.yaml"
extract_proxy_ip_cidr_rules > "$work/actual"
grep -Fxq '203.0.113.0/24' "$work/actual"
if grep -Fxq '192.0.2.33/32' "$work/actual"; then exit 1; fi
extract_proxy_rule_set_names > "$work/actual"
if grep -Eq '^(ignored-port|negated|nested-only|source-provider)$' "$work/actual"; then exit 1; fi
extract_grouped_port_rules "$work/skip-reasons" > "$work/actual"
if grep -Fq '198.51.100.' "$work/actual"; then exit 1; fi
grep -Fq 'skipped|unsupported-source-port|1|' "$work/skip-reasons"
grep -Fq 'skipped|unsupported-and-condition|4|' "$work/skip-reasons"
grep -Fq 'skipped|excluded-action-PASS|1|' "$work/skip-reasons"
printf '%s\n' alpha beta comma-only or-only > "$work/expected"
FAKE_IP_FILTER_MODE=rule get_fakeip_whitelist_provider_names > "$work/actual"
cmp "$work/expected" "$work/actual"
printf '%s\n' alpha beta colon-only or-only > "$work/expected"
FAKE_IP_FILTER_MODE=whitelist get_fakeip_whitelist_provider_names > "$work/actual"
cmp "$work/expected" "$work/actual"
cat > "$work/quoted.yaml" <<'EOF'
rule-providers:
  alpha:
    type: file
    path: './alpha #1.txt'
rules:
  - 'IP-CIDR,192.0.2.0/24,PROXY,no-resolve' # quoted YAML scalar
  - 'AND,((RULE-SET,alpha),(DST-PORT,443)),PROXY'
EOF
CONFIG_FILE="$work/quoted.yaml"
extract_rule_providers > "$work/providers"
extract_proxy_ip_cidr_rules > "$work/plain"
extract_grouped_port_rules "" > "$work/grouped"
"$work/helper" read-firewall-config < "$CONFIG_FILE" > "$work/go.json"
python3 - "$work" <<'PY'
import json
import sys
from pathlib import Path

work = Path(sys.argv[1])
config = json.loads((work / "go.json").read_text())
# The firewall projection follows .44 while the ordered rules remain visible.
assert (work / "providers").read_text().splitlines() == ["alpha|classical|file|./alpha"]
assert (work / "plain").read_text() == (work / "grouped").read_text() == ""
assert config["providers"][0]["path"] == "./alpha"
assert config["plain_cidrs"] == config["grouped_rules"] == []
assert config["rules"][0] == "IP-CIDR,192.0.2.0/24,PROXY,no-resolve"
PY
echo 'Go firewall config projection matches Shell for Fake-IP, providers, AUTO, plain CIDRs and grouped rules.'

profile_run() { shift; "$@"; }
CONFIG_FILE="$work/live.yaml"
cp "$work/config.yaml" "$CONFIG_FILE"
firewall_config_snapshot=
prepare_firewall_config_snapshot "$work/helper"
[ -n "$firewall_config_snapshot" ]
first=$firewall_config_snapshot
extract_grouped_port_rules "$work/snapshot-diagnostics" > "$work/snapshot-grouped"
(firewall_config_snapshot=; extract_grouped_port_rules "$work/shell-diagnostics") > "$work/shell-grouped"
cmp "$work/shell-grouped" "$work/snapshot-grouped"
sort "$work/snapshot-diagnostics" > "$work/actual"
sort "$work/shell-diagnostics" > "$work/expected"
cmp "$work/expected" "$work/actual"
if extract_grouped_port_rules "$work/missing/diagnostics" > "$work/bad-output" 2>/dev/null; then
    echo 'Grouped diagnostics write error was ignored' >&2
    exit 1
fi
[ ! -s "$work/bad-output" ]
mkdir "$work/capture"
printf '%s\n' snapshot-only > "$firewall_config_snapshot/grouped-rules"
grouped_source_capture_dir="$work/capture" extract_grouped_port_rules "" > "$work/captured-grouped"
cmp "$work/shell-grouped" "$work/captured-grouped"
grep -q '^AND,' "$work/capture/parser-rules"
extract_fake_ip_config > "$work/actual"
printf '%s\n' '198.18.0.1/16|rule' > "$work/expected"
cmp "$work/expected" "$work/actual"
for extractor in extract_rule_providers extract_proxy_rule_set_names extract_proxy_ip_cidr_rules get_fakeip_whitelist_provider_names; do
    FAKE_IP_FILTER_MODE=rule "$extractor" > "$work/actual"
    (firewall_config_snapshot=; FAKE_IP_FILTER_MODE=rule "$extractor") > "$work/expected"
    cmp "$work/expected" "$work/actual"
done
prepare_firewall_config_snapshot "$work/helper"
[ "$first" = "$firewall_config_snapshot" ]
cp "$work/whitelist.yaml" "$CONFIG_FILE"
prepare_firewall_config_snapshot "$work/helper"
[ "$first" != "$firewall_config_snapshot" ]
[ ! -e "$first" ]
extract_fake_ip_config > "$work/actual"
printf '%s\n' '198.18.0.1/16|whitelist' > "$work/expected"
cmp "$work/expected" "$work/actual"
printf '%s\n' 'dns: {enable: true}' > "$CONFIG_FILE"
prepare_firewall_config_snapshot "$work/helper"
[ -z "$firewall_config_snapshot" ]
echo 'Go firewall config snapshot reuse, invalidation and fallback passed.'

apply_firewall_policy_with_capture() {
    [ "$1" = startup ] || return 1
    printf '%s\n' "$firewall_config_snapshot" > "$work/start-snapshot"
    [ -z "$firewall_config_snapshot" ] || [ -s "$firewall_config_snapshot/source" ] || return 1
    return "$apply_status"
}
apply_status=0
start_unlocked
[ ! -s "$work/start-snapshot" ] || [ -z "$(cat "$work/start-snapshot")" ]
cp "$work/config.yaml" "$CONFIG_FILE"
apply_status=7
status=0
start_unlocked || status=$?
[ "$status" -eq 7 ]
start_snapshot=$(cat "$work/start-snapshot")
[ -n "$start_snapshot" ] && [ ! -e "$start_snapshot" ]
echo 'Startup snapshot fallback, exit status and cleanup passed.'

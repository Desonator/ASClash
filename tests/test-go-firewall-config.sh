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
    get_fakeip_whitelist_provider_names prepare_firewall_config_snapshot with_firewall_config_snapshot \
    start_unlocked restart_unlocked restart_firewall_unlocked; do
    sed -n "/^$name() {/,/^}/p" "$rules"
done | sed -e "s@/tmp/clash/.firewall-config@$work/.firewall-config@g" \
    -e "s@/tmp/clash/asclash-config-parser.txt@$work/config-parser.txt@g" \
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
  - AND,((IP-CIDR,192.0.2.128/25),(NETWORK,tcp)),PROXY
  - AND,((RULE-SET,beta),(NETWORK,udp)),PROXY
  - AND,((IP-CIDR,192.0.2.129/32),(NETWORK,tcp)),DIRECT
  - AND,((IP-CIDR,192.0.2.130/32)),PROXY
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
extract_grouped_port_rules "$work/grouped-diagnostics" > "$work/actual"
grep -Fxq 'IP-CIDR:192.0.2.128/25|tcp||PROXY' "$work/actual"
grep -Fxq 'RULE-SET:beta|udp||PROXY' "$work/actual"
grep -q '^skipped|missing-network-and-dst-port|1|' "$work/grouped-diagnostics"
if grep -Eq '192\.0\.2\.(129|130)/32' "$work/actual"; then exit 1; fi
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
grep -Eq '^go\|\|[0-9]+$' "$work/config-parser.txt"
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
(firewall_config_snapshot=; grouped_source_capture_dir="$work/capture" extract_grouped_port_rules "") > "$work/shell-captured-grouped"
cp "$work/capture/parser-rules" "$work/shell-captured-inputs"
rm "$work/capture/parser-rules"
cp "$firewall_config_snapshot/grouped-rules" "$work/original-grouped"
printf '%s\n' snapshot-only > "$firewall_config_snapshot/grouped-rules"
grouped_source_capture_dir="$work/capture" extract_grouped_port_rules "" > "$work/captured-grouped"
grep -qx 'snapshot-only' "$work/captured-grouped"
cmp "$work/shell-captured-inputs" "$work/capture/parser-rules"
mv "$work/original-grouped" "$firewall_config_snapshot/grouped-rules"
mv "$firewall_config_snapshot/grouped-inputs" "$work/original-inputs"
truncate -s 16777217 "$firewall_config_snapshot/grouped-inputs"
grouped_source_capture_dir="$work/capture" extract_grouped_port_rules "" > "$work/captured-grouped"
cmp "$work/shell-grouped" "$work/captured-grouped"
[ -e "$work/capture/parser-rules.failed" ]
mv "$work/original-inputs" "$firewall_config_snapshot/grouped-inputs"
rm "$work/capture/parser-rules.failed"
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
cat > "$CONFIG_FILE" <<'YAML'
dns: {enable: true, enhanced-mode: fake-ip, fake-ip-filter-mode: whitelist, fake-ip-filter: ['RULE-SET:alpha']}
rule-providers: {alpha: {type: file, behavior: ipcidr, path: ./alpha.txt}}
rules: ['IP-CIDR,192.0.2.0/24,PROXY', 'AND,((RULE-SET,alpha),(NETWORK,tcp)),PROXY', 'AND,((IP-CIDR,203.0.113.0/24),(NETWORK,udp)),DIRECT']
YAML
prepare_firewall_config_snapshot "$work/helper"
[ -n "$firewall_config_snapshot" ]
[ "$(extract_fake_ip_config)" = '198.18.0.0/15|whitelist' ]
[ "$(extract_rule_providers)" = 'alpha|ipcidr|file|./alpha.txt' ]
[ "$(extract_proxy_ip_cidr_rules)" = '192.0.2.0/24' ]
[ "$(FAKE_IP_FILTER_MODE=whitelist get_fakeip_whitelist_provider_names)" = alpha ]
[ "$(grouped_source_capture_dir="$work/capture" extract_grouped_port_rules '')" = 'RULE-SET:alpha|tcp||PROXY' ]
grep -Fq 'AND,((RULE-SET,alpha),(NETWORK,tcp)),PROXY' "$work/capture/parser-rules"

cat > "$CONFIG_FILE" <<'YAML'
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-filter-mode: whitelist
  fake-ip-filter: ['RULE-SET:alpha']
rule-providers:
  alpha: {type: file, behavior: ipcidr, path: ./alpha.txt}
  beta:
    type: file
    behavior: ipcidr
    path: ./beta.txt
YAML
prepare_firewall_config_snapshot "$work/helper"
[ "$(extract_rule_providers)" = 'alpha|ipcidr|file|./alpha.txt
beta|ipcidr|file|./beta.txt' ]
[ "$(FAKE_IP_FILTER_MODE=whitelist get_fakeip_whitelist_provider_names)" = alpha ]

printf '%s\n' 'rules: ["IP-CIDR,192.0.2.0/24,PROXY"' > "$CONFIG_FILE"
if prepare_firewall_config_snapshot "$work/helper"; then
    echo 'Malformed flow configuration did not block publication' >&2
    exit 1
fi
[ -z "$firewall_config_snapshot" ]
grep -Eq '^blocked\|invalid-flow\|[0-9]+$' "$work/config-parser.txt"
printf '%s\n' 'dns: *shared' > "$CONFIG_FILE"
if prepare_firewall_config_snapshot "$work/helper"; then
    echo 'Unknown alias fell back to Shell' >&2
    exit 1
fi
[ -z "$firewall_config_snapshot" ]
grep -Eq '^blocked\|invalid-alias\|[0-9]+$' "$work/config-parser.txt"
cat > "$CONFIG_FILE" <<'YAML'
x-anchors:
  provider: &provider
    type: http
    behavior: classical
    path: ./default.yaml
    interval: 86400
    proxy: VPN
rule-providers:
  alpha:
    path: ./alpha.txt
    <<: *provider
    behavior: ipcidr
  beta:
    <<: *provider
    type: file
  gamma:
    <<: *provider
rules:
  - AND,((RULE-SET,alpha),(NETWORK,tcp)),PROXY
YAML
prepare_firewall_config_snapshot "$work/helper"
grep -Eq '^go\|\|[0-9]+$' "$work/config-parser.txt"
[ "$(extract_rule_providers)" = 'alpha|ipcidr|http|./alpha.txt
beta|classical|file|./default.yaml
gamma|classical|http|./default.yaml' ]
[ "$(extract_grouped_port_rules '')" = 'RULE-SET:alpha|tcp||PROXY' ]
printf '%s\n' 'dns: null' > "$CONFIG_FILE"
prepare_firewall_config_snapshot "$work/helper"
[ -z "$firewall_config_snapshot" ]
grep -Eq '^shell\|unsupported-dns\|[0-9]+$' "$work/config-parser.txt"
prepare_firewall_config_snapshot "$work/missing-helper"
grep -Eq '^shell\|helper-unavailable\|[0-9]+$' "$work/config-parser.txt"
cat > "$CONFIG_FILE" <<'YAML'
dns: {
  enable: true,
  enhanced-mode: fake-ip, # comment between fields
  fake-ip-filter-mode: whitelist,
  fake-ip-filter: [
    'RULE-SET:alpha',
  ],
}
rule-providers: {
  alpha: {
    type: file, behavior: ipcidr, path: ./alpha.txt
  },
}
rules: [
  "IP-CIDR,192.0.2.0/24,PROXY",

  'AND,((RULE-SET,alpha),(NETWORK,tcp)),PROXY',
  'AND,((IP-CIDR,203.0.113.0/24),(NETWORK,udp)),DIRECT',
]
YAML
prepare_firewall_config_snapshot "$work/helper"
grep -Eq '^go\|\|[0-9]+$' "$work/config-parser.txt"
[ "$(extract_fake_ip_config)" = '198.18.0.0/15|whitelist' ]
[ "$(extract_rule_providers)" = 'alpha|ipcidr|file|./alpha.txt' ]
[ "$(extract_proxy_ip_cidr_rules)" = '192.0.2.0/24' ]
[ "$(FAKE_IP_FILTER_MODE=whitelist get_fakeip_whitelist_provider_names)" = alpha ]
[ "$(extract_grouped_port_rules '')" = 'RULE-SET:alpha|tcp||PROXY' ]
multiline_snapshot="$firewall_config_snapshot"
cp -R "$multiline_snapshot" "$work/multiline-snapshot"
cat > "$CONFIG_FILE" <<'YAML'
x-anchors:
  filter: &filter ['RULE-SET:alpha']
  path: &alpha_path ./alpha.txt
  dns: &shared_dns
    enable: true
    enhanced-mode: fake-ip
    fake-ip-filter-mode: whitelist
    fake-ip-filter: *filter
  providers: &shared_providers
    alpha:
      type: file
      behavior: ipcidr
      path: *alpha_path
  rules: &shared_rules ['IP-CIDR,192.0.2.0/24,PROXY', 'AND,((RULE-SET,alpha),(NETWORK,tcp)),PROXY', 'AND,((IP-CIDR,203.0.113.0/24),(NETWORK,udp)),DIRECT']
dns: *shared_dns
rule-providers: *shared_providers
rules: *shared_rules
YAML
prepare_firewall_config_snapshot "$work/helper"
grep -Eq '^go\|\|[0-9]+$' "$work/config-parser.txt"
for artifact in fake-ip providers proxy-providers auto-providers plain-cidrs grouped-inputs grouped-rules grouped-diagnostics; do
    cmp "$work/multiline-snapshot/$artifact" "$firewall_config_snapshot/$artifact"
done
printf '%s\n' 'x-dns: &shared_dns {enable: true}' 'dns:' '  <<: *shared_dns' > "$CONFIG_FILE"
if prepare_firewall_config_snapshot "$work/helper"; then
    echo 'Unsupported YAML merge reached the Shell fallback' >&2
    exit 1
fi
grep -Eq '^blocked\|invalid-alias\|[0-9]+$' "$work/config-parser.txt"

printf '%s\n' 'rules: [' '  "IP-CIDR,192.0.2.0/24,PROXY"' 'dns:' '  enable: true' > "$CONFIG_FILE"
if prepare_firewall_config_snapshot "$work/helper"; then
    echo 'Unclosed multiline rules reached the Shell fallback' >&2
    exit 1
fi
grep -Eq '^blocked\|invalid-flow\|[0-9]+$' "$work/config-parser.txt"
printf '%s\n' 'dns: null' > "$CONFIG_FILE"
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
rm -f "$work/start-snapshot"
printf '%s\n' 'rules: ["IP-CIDR,192.0.2.0/24,PROXY"' > "$CONFIG_FILE"
if start_unlocked; then
    echo 'Malformed flow configuration reached startup' >&2
    exit 1
fi
[ ! -e "$work/start-snapshot" ]
stop_unlocked() { : > "$work/stopped"; }
if restart_unlocked; then
    echo 'Malformed flow configuration reached restart' >&2
    exit 1
fi
[ ! -e "$work/stopped" ]
cp "$work/config.yaml" "$CONFIG_FILE"
apply_status=7
status=0
start_unlocked || status=$?
[ "$status" -eq 7 ]
start_snapshot=$(cat "$work/start-snapshot")
[ -n "$start_snapshot" ] && [ ! -e "$start_snapshot" ]
apply_status=0
restart_unlocked
[ -e "$work/stopped" ]
start_snapshot=$(cat "$work/start-snapshot")
[ -n "$start_snapshot" ] && [ ! -e "$start_snapshot" ]
cp "$work/config-parser.txt" "$work/parser-report-before"
readiness_check() {
    [ -n "$firewall_config_snapshot" ] &&
        [ "$(extract_fake_ip_config)" = '198.18.0.1/16|rule' ]
}
with_firewall_config_snapshot quiet readiness_check
cmp "$work/parser-report-before" "$work/config-parser.txt"
(
    profile_run() {
        shift
        "$@" || return $?
        printf '\n# edited during parsing\n' >> "$CONFIG_FILE"
    }
    if prepare_firewall_config_snapshot "$work/helper"; then
        echo 'Changed configuration fell back to Shell' >&2
        exit 1
    fi
    [ -z "$firewall_config_snapshot" ]
    grep -Eq '^blocked\|config-changed\|[0-9]+$' "$work/config-parser.txt"
)
echo 'Startup snapshot fallback, exit status and cleanup passed.'

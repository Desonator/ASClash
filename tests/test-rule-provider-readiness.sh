#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
"${GO_BIN:-go}" build -o "$work/helper" "$root/luci-app-asclash/src/cidr-intersect/cidr-prepare.go"
awk '
    /^[A-Za-z_][A-Za-z_0-9]*\(\) \{/ {
        name=$1; sub(/\(\)$/, "", name)
        active=(name ~ /^(rule_provider_files_ready|is_ipcidr_whitelist_mode|extract_fake_ip_config|extract_rule_providers|get_providers_base_dir|extract_grouped_port_rules|extract_proxy_rule_set_names|grouped_rule_set_operands|select_rule_provider_rows|get_fakeip_whitelist_provider_names)$/)
    }
    active { print }
' "$rules" > "$work/functions"
. "$work/functions"
warn() { printf '%s\n' "$*" >&2; }
load_all_settings_once() { :; }
CONFIG_FILE="$work/config.yaml"
GROUPED_FAKEIP_DIAGNOSTICS_FILE="$work/diagnostics"
GROUPED_FAKEIP_PORT_RULES_ENABLED=true

readiness() (
    firewall_config_snapshot="$work/snapshot"
    mkdir -p "$firewall_config_snapshot"
    cp "$CONFIG_FILE" "$firewall_config_snapshot/source"
    "$work/helper" read-firewall-config "$firewall_config_snapshot" < "$firewall_config_snapshot/source" || exit 1
    rule_provider_files_ready "$@"
)

config() {
    cat > "$CONFIG_FILE" <<EOF
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.0/15
  fake-ip-filter-mode: $1
  fake-ip-filter:
    - RULE-SET:auto-colon
    - RULE-SET,auto-comma,fake-ip
rules:
  - RULE-SET,nested,VPN
  - AND,((RULE-SET,top),(NETWORK,udp),(DST-PORT,50000)),VPN
rule-providers:
  unused:
    behavior: domain
    path: ./unused.mrs
  nested:
    behavior: classical
    path: ./nested.txt
  top:
    behavior: ipcidr
    path: $work/top.txt
  auto-colon:
    behavior: ipcidr
    path: ./auto-colon.txt
  auto-comma:
    behavior: ipcidr
    path: ./auto-comma.txt
EOF
}

blocked() {
    if readiness; then
        echo "Startup readiness ignored $1" >&2
        exit 1
    fi
}

config whitelist
printf '%s\n' 'data' > "$work/nested.txt"
printf '%s\n' 'data' > "$work/top.txt"
blocked 'missing AUTO provider in whitelist mode'
printf '%s\n' 'data' > "$work/auto-colon.txt"
readiness
! readiness --no-dependencies
[ ! -e "$GROUPED_FAKEIP_DIAGNOSTICS_FILE" ]

config rule
blocked 'missing AUTO provider in rule mode'
printf '%s\n' 'data' > "$work/auto-comma.txt"
readiness
: > "$work/top.txt"
blocked 'empty grouped operand'
rm "$work/nested.txt"
status=0
report=$(readiness --report) || status=$?
[ "$status" -eq 1 ]
[ "$report" = "$(printf '%s\n' 'nested(missing)' 'top(empty)')" ]
printf '%s\n' 'data' > "$work/nested.txt"
blocked 'grouped operand'
printf '%s\n' 'data' > "$work/top.txt"
rm "$work/nested.txt"
blocked 'nested classical provider'
GROUPED_FAKEIP_PORT_RULES_ENABLED=false
blocked 'ordinary CIDR provider with grouped rules disabled'
printf '%s\n' 'data' > "$work/nested.txt"
rm "$work/top.txt"
readiness

GROUPED_FAKEIP_PORT_RULES_ENABLED=true
config blacklist
blocked 'missing rule provider in blacklist mode'
printf '%s\n' data > "$work/top.txt"
printf '%s\n' data > "$work/nested.txt"
rm "$work/auto-colon.txt" "$work/auto-comma.txt"
readiness
rm "$work/nested.txt" "$work/top.txt"
sed -i 's/enhanced-mode: fake-ip/enhanced-mode: redir-host/' "$CONFIG_FILE"
readiness
readiness --no-dependencies
echo 'Rule-provider readiness tests passed.'

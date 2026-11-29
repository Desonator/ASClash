#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
awk '
    /^[A-Za-z_][A-Za-z_0-9]*\(\) \{/ {
        name=$1; sub(/\(\)$/, "", name)
        active=(name ~ /^(rule_provider_files_ready|is_ipcidr_whitelist_mode|extract_fake_ip_config|is_valid_ipv4_cidr|is_valid_ip|extract_rule_providers|get_providers_base_dir|extract_grouped_port_rules|extract_proxy_rule_set_names|grouped_rule_set_operands|select_rule_provider_rows|get_fakeip_whitelist_provider_names|extract_fake_ip_filter_rule_sets|extract_fake_ip_filter_rule_sets_comma_fake_ip)$/)
    }
    active { print }
' "$rules" > "$work/functions"
. "$work/functions"
warn() { printf '%s\n' "$*" >&2; }
load_all_settings_once() { :; }
CONFIG_FILE="$work/config.yaml"
GROUPED_FAKEIP_DIAGNOSTICS_FILE="$work/diagnostics"
AUTO_FAKEIP_WHITELIST=true
GROUPED_FAKEIP_PORT_RULES_ENABLED=true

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
    if rule_provider_files_ready; then
        echo "Startup readiness ignored $1" >&2
        exit 1
    fi
}

config whitelist
printf '%s\n' 'data' > "$work/nested.txt"
printf '%s\n' 'data' > "$work/top.txt"
blocked 'missing AUTO provider in whitelist mode'
printf '%s\n' 'data' > "$work/auto-colon.txt"
rule_provider_files_ready
[ ! -e "$GROUPED_FAKEIP_DIAGNOSTICS_FILE" ]

config rule
blocked 'missing AUTO provider in rule mode'
printf '%s\n' 'data' > "$work/auto-comma.txt"
rule_provider_files_ready
: > "$work/top.txt"
blocked 'empty grouped operand'
rm "$work/nested.txt"
status=0
report=$(rule_provider_files_ready --report) || status=$?
[ "$status" -eq 1 ]
[ "$report" = "$(printf '%s\n' 'nested(missing)' 'top(empty)')" ]
printf '%s\n' 'data' > "$work/nested.txt"
AUTO_FAKEIP_WHITELIST=false
blocked 'grouped operand with AUTO disabled'
printf '%s\n' 'data' > "$work/top.txt"
rm "$work/nested.txt"
blocked 'nested classical provider with AUTO disabled'
GROUPED_FAKEIP_PORT_RULES_ENABLED=false
rule_provider_files_ready

AUTO_FAKEIP_WHITELIST=true
GROUPED_FAKEIP_PORT_RULES_ENABLED=true
config blacklist
rule_provider_files_ready
echo 'Rule-provider readiness tests passed.'

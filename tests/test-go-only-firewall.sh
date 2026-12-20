#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
helper="$work/cidr-intersect"
"${GO_BIN:-go}" build -o "$helper" "$root/luci-app-asclash/experimental/cidr-prepare.go"

mkdir "$work/providers" "$work/runtime"
printf '%s\n' 198.51.100.0/24 > "$work/providers/alpha.txt"
printf '%s\n' 203.0.113.0/24 > "$work/providers/beta.txt"
cat > "$work/config" <<'YAML'
x-anchors:
  defaults: &provider {type: file, behavior: ipcidr}
  dns: &fake_dns
    enable: true
    enhanced-mode: fake-ip
    fake-ip-filter-mode: blacklist
dns: *fake_dns
rule-providers:
  alpha:
    <<: *provider
    path: ./alpha.txt
  beta:
    path: ./beta.txt
    <<: *provider
rules: [
  'IP-CIDR,192.0.2.1/32,PROXY',
  'AND,((RULE-SET,alpha),(NETWORK,tcp)),PROXY',
  'AND,((RULE-SET,beta),(DST-PORT,443)),PROXY',
  'AND,((IP-CIDR,192.0.2.2/32),(NETWORK,udp)),DIRECT',
]
YAML

for fn in prepare_firewall_config_snapshot with_firewall_config_snapshot start_unlocked restart_unlocked \
    restart_firewall_unlocked grouped_policy_drift_confirmed run_update_cycle rule_provider_files_ready is_ipcidr_whitelist_mode \
    extract_fake_ip_config live_fake_ip_policy_matches extract_rule_providers extract_proxy_rule_set_names get_fakeip_whitelist_provider_names \
    extract_grouped_port_rules select_rule_provider_rows grouped_rule_set_operands \
    extract_proxy_ip_cidr_rules capture_restart_reuse_sources capture_restart_reuse_provider_rows \
    firewall_provider_content_rows grouped_provider_hashes attach_grouped_provider_hashes update_fakeip_whitelist_sets; do
    sed -n "/^$fn() {/,/^}/p" "$rules"
done | sed "s@/tmp/clash@$work/runtime@g; s@/opt/clash/lib/grouped-go/cidr-intersect@$helper@g" > "$work/functions"
sed -n -e '/^apply_fakeip_whitelist_replacement() (/,/^)/p' \
    -e '/^plan_fakeip_whitelist_update() {/,/^}/p' "$rules" |
    sed "s@/tmp/clash@$work/runtime@g" >> "$work/functions"
. "$work/functions"
ASCLASH_PROVIDER_GO_HELPER="$work/nft-helper"
cat > "$ASCLASH_PROVIDER_GO_HELPER" <<'EOF'
#!/bin/sh
case "$1" in
    plan-fakeip-whitelist-update)
        grep -Fq '"auto-merge":true' || exit 1
        printf '%s\n' 'set fakeip_whitelist'
        cat "$2"
        ;;
    apply-nft-set-update)
        [ "$2" = 1 ] || exit 1
        cat > "${0%/*}/plain-applied"
        ;;
    *) exec "${0%/*}/cidr-intersect" "$@" ;;
esac
EOF
chmod +x "$ASCLASH_PROVIDER_GO_HELPER"

CONFIG_FILE="$work/live.yaml"
cp "$work/config" "$CONFIG_FILE"
warn() { printf '%s\n' "$*" >&2; }
msg() { :; }
profile_run() { shift; "$@"; }
bypass_set_memory_available() { :; }
grouped_nft_generation() { printf '%s\n' 1; }
get_providers_base_dir() { printf '%s\n' "$work/providers"; }
load_all_settings_once() { :; }
GROUPED_FAKEIP_PORT_RULES_ENABLED=true
GROUPED_FAKEIP_PORT_RULES_DRY_RUN=false
GROUPED_FAKEIP_DIGEST_FILE="$work/grouped-digest"
GROUPED_FAKEIP_APPLIED_DIGEST_FILE="$work/grouped-applied"
GROUPED_FAKEIP_MISSING_SOURCES_FILE="$work/grouped-missing"
FAKEIP_WHITELIST_IPS_FILE="$work/whitelist"
FAKEIP_WHITELIST_DIGEST_FILE="$work/whitelist-digest"
SETTINGS_FILE="$work/settings"
printf '%s\n' 'PROXY_MODE=tproxy' > "$SETTINGS_FILE"
printf '%s\n' source-key same > "$FAKEIP_WHITELIST_IPS_FILE.source-key"
printf '%s\n' baseline > "$GROUPED_FAKEIP_DIGEST_FILE"
cp "$GROUPED_FAKEIP_DIGEST_FILE" "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE"

verify_projection() {
    [ "$(extract_fake_ip_config)" = '198.18.0.0/15|blacklist' ] &&
        [ "$(extract_proxy_ip_cidr_rules)" = '192.0.2.1/32' ] &&
        [ "$(extract_grouped_port_rules '')" = 'RULE-SET:alpha|tcp||PROXY
RULE-SET:beta|*|443|PROXY' ]
}
apply_firewall_policy_with_capture() { verify_projection && printf '%s\n' "$1" >> "$work/applied"; }
stop_unlocked() { printf '%s\n' stop >> "$work/applied"; }
update_rules() { verify_projection && update_fakeip_whitelist_sets && printf '%s\n' update >> "$work/applied"; }
acquire_update_lock() { :; }
release_update_lock() { :; }
grouped_atomic_refresh_enabled() { return 1; }
begin_list_diagnostics() { ASCLASH_FAKEIP_STATE=checking; ASCLASH_GROUPED_STATE=checking; }
set_list_progress() { :; }
finalize_grouped_list_diagnostics() { :; }
write_list_diagnostics() { :; }
fakeip_whitelist_source_key() { printf '%s\n' source-key; }
hash() { [ "$1" = nft ]; }
refresh_fakeip_whitelist_file() {
    [ "$FAKE_IP_FILTER_MODE" = blacklist ] || return 1
    FAKEIP_REFRESH_ISSUES= FAKEIP_REFRESH_FALLBACK=false FAKEIP_REFRESH_STATE=manual
}
stage_fakeip_whitelist_entries() {
    extract_proxy_ip_cidr_rules > "$FAKEIP_WHITELIST_IPS_FILE" || return 1
    grouped_whitelist_input="$FAKEIP_WHITELIST_IPS_FILE"
}
generate_grouped_port_sources() { [ "$1" = "$FAKEIP_WHITELIST_IPS_FILE" ] && verify_projection; }
fakeip_whitelist_digest() { sha256sum < "$FAKEIP_WHITELIST_IPS_FILE" | cut -d' ' -f1; }
verify_live_fakeip_whitelist() { [ -s "$work/plain-applied" ]; }
verify_unchanged_grouped_policy() { :; }
nft() {
    if [ "$*" = '-t list chain inet clash CLASH_MARK' ]; then
        printf '%s\n' 'comment "asclash-fake-ip:198.18.0.0/15|blacklist"'
        return
    fi
    case "$1" in
        -a) printf '%s\n' '{"nftables":[{"set":{"family":"inet","table":"clash","name":"fakeip_whitelist","type":"ipv4_addr","flags":["interval"],"auto-merge":true}}]}' ;;
        -t) [ "$*" = '-t list set inet clash fakeip_whitelist' ] ;;
        *) return 1 ;;
    esac
}

start_unlocked
restart_unlocked
run_update_cycle update ready
with_firewall_config_snapshot report update_fakeip_whitelist_sets
grep -Fxq 'set fakeip_whitelist' "$work/plain-applied"
grep -Fxq '192.0.2.1/32' "$work/plain-applied"
cp "$work/plain-applied" "$work/plain-before"
with_firewall_config_snapshot quiet rule_provider_files_ready --report
with_firewall_config_snapshot quiet capture_restart_reuse_sources > "$work/reuse"
grep -Eq '^[0-9a-f]{32}\|alpha\|ipcidr\|file\|\./alpha\.txt$' "$work/reuse"
grep -Eq '^[0-9a-f]{32}\|beta\|ipcidr\|file\|\./beta\.txt$' "$work/reuse"
provider_evidence=$(printf 'providers-v2\n'; grep -E '^[0-9a-f]{32}\|' "$work/reuse")
with_firewall_config_snapshot quiet capture_restart_reuse_sources "$provider_evidence" > "$work/reuse-verified"
cmp "$work/reuse" "$work/reuse-verified"
printf '%s\n' 198.51.100.0/25 > "$work/providers/alpha.txt"
if with_firewall_config_snapshot quiet capture_restart_reuse_sources "$provider_evidence" > "$work/reuse-changed"; then
    echo 'Restart reuse accepted a provider changed after generation' >&2
    exit 1
fi
[ ! -s "$work/reuse-changed" ]
printf '%s\n' 198.51.100.0/24 > "$work/providers/alpha.txt"

# Run the real grouped generator and capture path using the production Go snapshot.
TEST_USE_GO_SNAPSHOT=1 TEST_GROUPED_CONFIG="$work/config" TEST_CAPTURE_SOURCES=1 \
    TEST_APPLY_GROUPED=1 ASCLASH_TEST_GO_HELPER="$helper" \
    sh "$root/tests/helpers/run-grouped-generator-fixture.sh" "$rules" \
        "$work/providers" /dev/null /dev/null "$work/batch"
grep -Eq 'ip daddr @fp_[0-9a-f]+ meta l4proto tcp counter meta mark set' "$work/batch/nft-apply-called"
grep -Fq 'tcp dport 443' "$work/batch/nft-apply-called"
grep -Fq 'udp dport 443' "$work/batch/nft-apply-called"
cp "$work/applied" "$work/before"

printf '%s\n' 'rules: [' '  "IP-CIDR,192.0.2.0/24,PROXY"' > "$CONFIG_FILE"
if restart_unlocked || run_update_cycle update ready; then exit 1; fi
grep -q '^blocked|invalid-flow|' "$work/runtime/asclash-config-parser.txt"
cp "$work/config" "$CONFIG_FILE"
mv "$helper" "$helper.saved"
if start_unlocked || run_update_cycle update ready; then exit 1; fi
mv "$helper.saved" "$helper"
grep -q '^blocked|helper-unavailable|' "$work/runtime/asclash-config-parser.txt"
profile_run() {
    shift
    "$@" || return $?
    printf '\n# changed during parsing\n' >> "$CONFIG_FILE"
}
if restart_unlocked || run_update_cycle update ready; then exit 1; fi
grep -q '^blocked|config-changed|' "$work/runtime/asclash-config-parser.txt"
cmp "$work/before" "$work/applied"
cmp "$work/plain-before" "$work/plain-applied"
echo 'Go-only startup, restart, update, provider readiness, rebuild and failure checks passed.'

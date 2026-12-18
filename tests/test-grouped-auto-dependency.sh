#!/bin/sh
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RULES_SCRIPT="$SCRIPT_DIR/../luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT INT TERM
for name in fakeip_whitelist_header fakeip_whitelist_managed legacy_fakeip_whitelist_bounds read_fakeip_whitelist_entries fakeip_whitelist_source_key stage_fakeip_whitelist_entries profile_now_ms profile_run select_rule_provider_rows grouped_rule_set_operands grouped_digest_provider_rows grouped_provider_hashes attach_grouped_provider_hashes firewall_provider_content_rows generate_grouped_port_sources_impl prepare_grouped_text_ipcidr prepare_grouped_ipcidr_file run_grouped_renderer_stage run_grouped_nft_batch render_grouped_port_nft_batch apply_grouped_port_nft_rules_impl filter_valid_provider_entries; do
    awk -v name="$name" '
        $0 ~ ("^" name "\\(\\) [({]") { active=1 }
        active && /^[A-Za-z_][A-Za-z0-9_]*\(\) [({]/ && $0 !~ ("^" name "\\(\\) [({]") { exit }
        active { print }
    ' "$RULES_SCRIPT"
done | sed "s@/tmp/clash@$TEST_DIR/runtime@g; s@/opt/clash/lib/grouped-go@$TEST_DIR@g" > "$TEST_DIR/functions"
"${GO_BIN:-go}" build -o "$TEST_DIR/cidr-intersect" "$SCRIPT_DIR/../luci-app-asclash/experimental/cidr-prepare.go"
ASCLASH_PROVIDER_GO_HELPER="$TEST_DIR/cidr-intersect"
export ASCLASH_PROVIDER_GO_HELPER
. "$TEST_DIR/functions"
mkdir -p "$TEST_DIR/runtime"
CONFIG_FILE="$TEST_DIR/config"
printf '%s\n' 'dns:' '  enable: true' '  enhanced-mode: fake-ip' '  fake-ip-filter-mode: whitelist' 'rule-providers:' '  alpha:' '    behavior: ipcidr' '    type: file' '    path: ./alpha.txt' '  names:' '    behavior: domain' '    type: file' '    path: ./names.txt' 'rules:' '  - RULE-SET,alpha,VPN' '  - RULE-SET,names,VPN' '  - AND,((IP-CIDR,10.0.0.0/24),(NETWORK,tcp),(DST-PORT,443)),VPN' > "$CONFIG_FILE"
printf '%s\n' '192.0.2.0/24' > "$TEST_DIR/alpha.txt"
printf '%s\n' 'example.test' > "$TEST_DIR/names.txt"
FAKEIP_WHITELIST_FILE="$TEST_DIR/whitelist"
fakeip_whitelist_header > "$FAKEIP_WHITELIST_FILE"
GROUPED_FAKEIP_PORT_RULES_ENABLED=true
GROUPED_FAKEIP_MAX_GROUPS=32
GROUPED_FAKEIP_MAX_CIDRS=150000
GROUPED_FAKEIP_DIGEST_FILE="$TEST_DIR/runtime/digest"
GROUPED_FAKEIP_STATS_FILE="$TEST_DIR/runtime/stats"
GROUPED_FAKEIP_SUMMARY_FILE="$TEST_DIR/runtime/summary"
GROUPED_FAKEIP_MISSING_SOURCES_FILE="$TEST_DIR/runtime/missing"
GROUPED_FAKEIP_BATCH_DIGEST_FILE="$TEST_DIR/runtime/batch-digest"
GROUPED_FAKEIP_BATCH_CHECKSUM_FILE="$TEST_DIR/runtime/batch-checksum"
GROUPED_FAKEIP_APPLIED_DIGEST_FILE="$TEST_DIR/runtime/applied-digest"
ASCLASH_PROFILE_FILE=''
MARK_TPROXY=0x80
MARK_TUN_UDP=0x81
PROXY_MODE=mixed
extract_grouped_port_rules() { printf '%s\n' 'IP-CIDR:10.0.0.0/24|tcp|443|VPN'; }
extract_rule_providers() { printf '%s\n' 'alpha|ipcidr|file|./alpha.txt' 'names|domain|file|./names.txt'; }
extract_proxy_rule_set_names() { printf '%s\n' alpha names; }
get_providers_base_dir() { printf '%s\n' "$TEST_DIR"; }
msg() { :; }
warn() { printf '%s\n' "$*" >&2; }
generate_grouped_port_sources_impl
original=$(cat "$GROUPED_FAKEIP_DIGEST_FILE")
digest_helper="$SCRIPT_DIR/../luci-app-asclash/experimental/grouped-and-generation-digest.sh"
recomputed=$(sh "$digest_helper" "$RULES_SCRIPT" "$CONFIG_FILE" "$FAKEIP_WHITELIST_FILE" 32 150000)
[ "$recomputed" = "$original" ] || { echo 'Standalone digest differs from production generator' >&2; exit 1; }
printf '%s\n' 'another.test' >> "$TEST_DIR/names.txt"
generate_grouped_port_sources_impl
[ "$(cat "$GROUPED_FAKEIP_DIGEST_FILE")" = "$original" ] || { echo 'Top-level domain changes invalidated grouped IP-CIDR rules' >&2; exit 1; }
[ "$(sh "$digest_helper" "$RULES_SCRIPT" "$CONFIG_FILE" "$FAKEIP_WHITELIST_FILE" 32 150000)" = "$original" ]
[ "$(grouped_digest_provider_rows 'names|domain|file|./names.txt' names)" = 'names|domain|file|./names.txt' ]
printf '%s\n' '198.51.100.0/24' >> "$TEST_DIR/alpha.txt"
changed=$(sh "$digest_helper" "$RULES_SCRIPT" "$CONFIG_FILE" "$FAKEIP_WHITELIST_FILE" 32 150000)
[ "$changed" != "$original" ] || { echo 'Provider changes must affect source digest' >&2; exit 1; }
generate_grouped_port_sources_impl
[ "$changed" = "$(cat "$GROUPED_FAKEIP_DIGEST_FILE")" ] || { echo 'Provider-dependent digest differs from production generator' >&2; exit 1; }
original=$changed
[ -s "$TEST_DIR/runtime/fakeip_port_groups" ]
printf 'cached batch\n' > "$TEST_DIR/runtime/fakeip_port_groups.nft"
# Only the ordinary AUTO list changes; config/grouped rule is identical.
{ fakeip_whitelist_header; printf '%s\n' '10.0.0.0/24'; } > "$FAKEIP_WHITELIST_FILE"
generate_grouped_port_sources_impl
[ "$(cat "$GROUPED_FAKEIP_DIGEST_FILE")" != "$original" ]
recomputed=$(sh "$digest_helper" "$RULES_SCRIPT" "$CONFIG_FILE" "$FAKEIP_WHITELIST_FILE" 32 150000)
[ "$recomputed" = "$(cat "$GROUPED_FAKEIP_DIGEST_FILE")" ] || { echo 'AUTO-dependent digest differs from production generator' >&2; exit 1; }
[ ! -s "$TEST_DIR/runtime/fakeip_port_groups" ]
(
    FAKEIP_WHITELIST_IPS_FILE="$TEST_DIR/runtime/plain-cidrs"
    stage_fakeip_whitelist_entries
    [ "$grouped_whitelist_input" = "$FAKEIP_WHITELIST_IPS_FILE" ]
    # Force regeneration and fail if grouped tries to create a second copy.
    rm -f "$GROUPED_FAKEIP_DIGEST_FILE"
    read_fakeip_whitelist_entries() { return 91; }
    generate_grouped_port_sources_impl "$grouped_whitelist_input"
    [ "$(cat "$GROUPED_FAKEIP_DIGEST_FILE")" = "$recomputed" ]
    [ ! -s "$TEST_DIR/runtime/fakeip_port_groups" ]
    printf '%s\n' '10.0.0.0/24' | cmp - "$FAKEIP_WHITELIST_IPS_FILE"
    rm -f "$GROUPED_FAKEIP_DIGEST_FILE"
    profile_run() {
        [ "$1" != grouped_finalize_go ] || return 92
        shift
        "$@"
    }
    if generate_grouped_port_sources_impl "$grouped_whitelist_input"; then exit 1; fi
    printf '%s\n' '10.0.0.0/24' | cmp - "$FAKEIP_WHITELIST_IPS_FILE"
)
# Migration preserves the grouped cache key for identical generated coverage.
# Legacy rows outside a complete AUTO block cannot affect its digest.
printf '%s\n' '203.0.113.0/24' '# AUTO-BEGIN' '10.0.0.0/24' '# AUTO-END' '198.51.100.0/24' > "$FAKEIP_WHITELIST_FILE"
[ "$(sh "$digest_helper" "$RULES_SCRIPT" "$CONFIG_FILE" "$FAKEIP_WHITELIST_FILE" 32 150000)" = "$recomputed" ]
# Removing unconditional coverage must restore the conditional group.
fakeip_whitelist_header > "$FAKEIP_WHITELIST_FILE"
generate_grouped_port_sources_impl
[ -s "$TEST_DIR/runtime/fakeip_port_groups" ]
GROUPED_FAKEIP_PORT_RULES_DRY_RUN=true
hash() { return 0; }
nft() {
    case "$1" in
        -c) return 0 ;;
        -f) [ "$GROUPED_FAKEIP_PORT_RULES_DRY_RUN" = false ] ;;
        *) return 99 ;;
    esac
}
ASCLASH_PROFILE_FILE="$TEST_DIR/profile"
apply_grouped_port_nft_rules_impl
printf "%s\n" grouped_nft_render_go grouped_nft_render grouped_nft_check > "$TEST_DIR/expected-stages"
cut -d "|" -f 2 "$ASCLASH_PROFILE_FILE" | diff - "$TEST_DIR/expected-stages"

# A verified cached batch only needs submission on the next application.
: > "$ASCLASH_PROFILE_FILE"
GROUPED_FAKEIP_PORT_RULES_DRY_RUN=false
apply_grouped_port_nft_rules_impl
printf "%s\n" grouped_nft_apply > "$TEST_DIR/expected-stages"
cut -d "|" -f 2 "$ASCLASH_PROFILE_FILE" | diff - "$TEST_DIR/expected-stages"
set_key=$(awk -F'|' 'NR == 1 { print $1; exit }' "$TEST_DIR/runtime/fakeip_port_groups")
set_short=$(printf '%s' "${set_key#set_}" | cut -c1-12)
grep -Fqx "add element inet clash fp_${set_short} { 10.0.0.0-10.0.0.255 }" "$TEST_DIR/runtime/fakeip_port_groups.nft"
printf '%s\n' 'Grouped cache tracks unconditional AUTO coverage correctly.'

# A valid checksum must not allow reuse of a batch from the old renderer.
batch="$TEST_DIR/runtime/fakeip_port_groups.nft"
sed 's/10\.0\.0\.0-10\.0\.0\.255/10.0.0.0\/24/' "$batch" > "$batch.old"
mv "$batch.old" "$batch"
md5sum "$batch" | awk '{print $1}' > "$GROUPED_FAKEIP_BATCH_CHECKSUM_FILE"
printf '%s|%s|%s|%s' "$(cat "$GROUPED_FAKEIP_DIGEST_FILE")" "$PROXY_MODE" "$MARK_TPROXY" "$MARK_TUN_UDP" |
    md5sum | awk '{print $1}' > "$GROUPED_FAKEIP_BATCH_DIGEST_FILE"
: > "$ASCLASH_PROFILE_FILE"
apply_grouped_port_nft_rules_impl
grep -Eq '^timing\|grouped_nft_render_go\|[0-9]+\|0$' "$ASCLASH_PROFILE_FILE"
grep -Fqx "add element inet clash fp_${set_short} { 10.0.0.0-10.0.0.255 }" "$batch"
printf '%s\n' 'Grouped cache regenerates batches from the old renderer.'

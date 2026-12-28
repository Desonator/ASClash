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
for stage in grouped_rule_loop grouped_provider_prepare_helper grouped_cidr_intersect_helper grouped_cidr_intersect grouped_finalize_helper grouped_artifacts; do
    grep -Eq "^timing\|$stage\|[0-9]+\|0$" "$work/intact/profile"
    [ "$(grep -c "^timing|$stage|" "$work/intact/profile")" -eq 1 ]
done
run damaged 1
printf '%s\n' 'cache|grouped_list|miss' 'cache|grouped_list|miss' > "$work/expected"
grep '^cache|grouped_list|' "$work/damaged/profile" > "$work/actual"
cmp "$work/expected" "$work/actual"
cmp "$work/intact/nft-apply-called" "$work/damaged/nft-apply-called"
TEST_REPLACE_GROUPED_PROVIDER=top.txt run replaced 0
grep '^cache|grouped_list|' "$work/replaced/profile" > "$work/actual"
cmp "$work/expected" "$work/actual"
grep -Fq '192.0.2.0-192.0.2.63' "$work/replaced/nft-apply-called"
echo 'Grouped rebuild reuse tests passed.'

# A failed application must be retried even when the generation digest is unchanged.
sed -n -e '/^grouped_atomic_refresh_enabled() {/,/^}/p' -e '/^grouped_policy_drift_confirmed() {/,/^}/p' -e '/^run_update_cycle() {/,/^}/p' "$rules" |
    sed "s@/opt/clash/lib/asclash-helper@$work/helper@g" > "$work/update"
. "$work/update"
GROUPED_FAKEIP_DIGEST_FILE="$work/generated"
GROUPED_FAKEIP_APPLIED_DIGEST_FILE="$work/applied"
GROUPED_FAKEIP_PORT_RULES_ENABLED=true
GROUPED_FAKEIP_PORT_RULES_DRY_RUN=false
printf '%s\n' new > "$GROUPED_FAKEIP_DIGEST_FILE"
printf '%s\n' old > "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE"
acquire_update_lock() { :; }
release_update_lock() { :; }
begin_list_diagnostics() { :; }
set_list_progress() { :; }
update_rules() { :; }
hash() { :; }
msg() { :; }
warn() { :; }
grouped_source_artifact_digest() { echo artifacts; }
finalize_grouped_list_diagnostics() { :; }
write_list_diagnostics() { :; }
prepare_firewall_config_snapshot() { :; }
capture_restart_reuse_provider_rows() { printf '%s\n' fixture-provider; }
verify_unchanged_grouped_policy() { return "${TEST_GROUPED_READBACK_RC:-0}"; }
apply_firewall_policy_with_capture() {
    [ "$1" = update ] || return 1
    printf '%s\n' called >> "$work/retries"
    cp "$GROUPED_FAKEIP_DIGEST_FILE" "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE"
}
run_update_cycle update ready
run_update_cycle update ready
[ "$(wc -l < "$work/retries")" -eq 1 ]
echo 'Grouped update retries an unapplied digest once.'

FAKEIP_WHITELIST_DIGEST_FILE="$work/plain-digest"
unset ASCLASH_GROUPED_ATOMIC_REFRESH
if grouped_atomic_refresh_enabled; then exit 1; fi
printf '%s\n' '#!/bin/sh' 'exit 0' > "$work/helper"
chmod +x "$work/helper"
grouped_atomic_refresh_enabled
if ASCLASH_GROUPED_ATOMIC_REFRESH=false grouped_atomic_refresh_enabled; then exit 1; fi
update_rules() {
    if [ "$grouped_refresh_defer_whitelist" = true ]; then grouped_refresh_whitelist_digest=plain; fi
}
try_grouped_refresh_transaction() {
    [ "$1" = plain ] && [ "$2" = new ] || return 1
    [ "$restart_reuse_provider_evidence" = fixture-provider ] || exit 1
    printf '%s\n' attempted >> "$work/atomic"
    return "$TEST_ATOMIC_STATUS"
}
TEST_ATOMIC_STATUS=1
if run_update_cycle update ready; then
    echo 'Rejected transaction was incorrectly reported as successful' >&2
    exit 1
fi
[ "$(wc -l < "$work/retries")" -eq 1 ]
TEST_ATOMIC_STATUS=2
run_update_cycle update ready
[ "$(wc -l < "$work/retries")" -eq 2 ]
TEST_ATOMIC_STATUS=0
run_update_cycle update ready
[ "$(wc -l < "$work/retries")" -eq 2 ]
[ "$(wc -l < "$work/atomic")" -eq 3 ]
ASCLASH_GROUPED_ATOMIC_REFRESH=false run_update_cycle update ready
[ "$(wc -l < "$work/atomic")" -eq 3 ]
echo 'Update falls back only when atomic refresh is ineligible.'
update_rules() { :; }
TEST_GROUPED_READBACK_RC=1 run_update_cycle update ready
[ "$(wc -l < "$work/retries")" -eq 2 ]
TEST_GROUPED_READBACK_RC=5 run_update_cycle update ready
[ "$(wc -l < "$work/retries")" -eq 3 ]
run_update_cycle update ready
[ "$(wc -l < "$work/retries")" -eq 3 ]

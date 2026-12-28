#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
go_bin=${GO_BIN:-go}
"$go_bin" build -o "$work/helper-go" "$root/luci-app-asclash/src/cidr-intersect/cidr-prepare.go"
cat > "$work/helper" <<'EOF'
#!/bin/sh
case "$1" in
    plan-nft-ipv4-set-update)
        [ "${TEST_LOW_GROUPED_MEMORY:-false}" != true ] || exit 75
        [ "${TEST_EMPTY_DELTA:-false}" != true ] || exit 0
        printf '%s\n' 'set fakeip_whitelist' '3221225984 3221226111'
        ;;
    apply-nft-set-update)
        [ "$2" = 2 ] || exit 3
        [ ! -e "${0%/*}/whitelist-digest" ] || exit 3
        cat > "${0%/*}/submitted"
        [ "${TEST_REJECT:-0}" -eq 0 ] || exit 1
        exit "${TEST_NFT_RC:-0}"
        ;;
    *) exec "${0%/*}/helper-go" "$@" ;;
esac
EOF
chmod +x "$work/helper"

# Distinguish an unreadable snapshot from a decoded, divergent policy.
rc=0
printf '%s\n' '{' | "$work/helper" verify-empty-grouped-policy 2>"$work/readback-error" || rc=$?
[ "$rc" -eq 1 ]
rc=0
printf '%s\n' '{"nftables":[]}' | "$work/helper" verify-empty-grouped-policy 2>"$work/readback-error" || rc=$?
[ "$rc" -eq 5 ]
sed -n -e '/^changed_firewall_policy_components() {/,/^}/p' \
    -e '/^address_countdown_matches() (/,/^)/p' \
    -e '/^try_grouped_refresh_transaction() (/,/^)/p' \
    -e '/^plan_nft_ipv4_set_update() {/,/^}/p' \
    -e '/^read_bypass_set_references() {/,/^}/p' \
    -e '/^render_bypass_set_replacement() {/,/^}/p' \
    -e '/^grouped_policy_drift_confirmed() {/,/^}/p' \
    -e '/^run_update_cycle() {/,/^}/p' "$rules" |
    sed -e "s@/tmp/clash@$work@g" -e "s@/opt/clash/lib/grouped-go/cidr-intersect@$work/helper@g" > "$work/functions"
. "$work/functions"

GROUPED_REFRESH_POLICY_FILE="$work/policy"
GROUPED_FAKEIP_DIGEST_FILE="$work/generated"
GROUPED_FAKEIP_APPLIED_DIGEST_FILE="$work/applied"
GROUPED_FAKEIP_BATCH_CHECKSUM_FILE="$work/checksum"
GROUPED_FAKEIP_BATCH_DIGEST_FILE="$work/batch-digest"
GROUPED_FAKEIP_MISSING_SOURCES_FILE="$work/missing"
FAKEIP_WHITELIST_DIGEST_FILE="$work/whitelist-digest"
FAKEIP_WHITELIST_IPS_FILE="$work/whitelist"
PROXY_MODE=mixed MARK_TPROXY=0x0001 MARK_TUN_UDP=0x0003
printf 'before  ./routes\n' > "$GROUPED_REFRESH_POLICY_FILE"
printf '%s\n' old > "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE"
printf '%s\n' old-plain > "$FAKEIP_WHITELIST_DIGEST_FILE"
printf '%s\n' 192.0.2.0/25 > "$FAKEIP_WHITELIST_IPS_FILE"
printf '%s\n' 'set_0123456789ab|tcp|443|mark' > "$work/fakeip_port_groups"
cat > "$work/fakeip_port_groups.nft" <<'EOF'
add set inet clash fp_0123456789ab { type ipv4_addr; flags interval; auto-merge; }
add element inet clash fp_0123456789ab { 192.0.2.0/25 }
add rule inet clash CLASH_MARK ip daddr @fp_0123456789ab tcp dport 443 counter meta mark set 0x0001
EOF
md5sum "$work/fakeip_port_groups.nft" | cut -d' ' -f1 > "$GROUPED_FAKEIP_BATCH_CHECKSUM_FILE"
cp "$work/fakeip_port_groups.nft" "$work/previous"
profile_run() { shift; "$@"; }
bypass_set_memory_available() {
    [ "${TEST_LOW_MEMORY:-false}" = false ] &&
        { [ "${TEST_LOW_GROUPED_MEMORY:-false}" = false ] || [ "$#" -eq 1 ]; }
}
render_grouped_port_nft_batch() { sed 's@192.0.2.0/25@192.0.2.128/25@' "$work/previous" > "$1"; }
capture_grouped_refresh_policy() {
    if [ -n "${3:-}" ]; then
        TEST_MOVED_JUMP=false TEST_MISSING_JUMP=false TEST_PORT_DRIFT=false TEST_ACTION_DRIFT=false nft -j -s list table inet clash > "$3" || return 1
        [ "${TEST_PRECOMMIT_DRIFT:-false}" != true ] || : > "$work/generation-drift"
    fi
    if [ -n "${TIMER_RAW:-}" ]; then
        printf '%s  ./addresses\n' "$TIMER_RAW"
        printf 'lft-v1 11000\naddresses 1 599sec 499sec\n' > "$4"
        printf '%s\n' "$timer_live" > "$5/live-addresses"
    fi
    printf '%s  ./routes\n' "${TEST_POLICY:-before}"
}
grouped_nft_generation() {
    if [ -e "$work/generation-drift" ] ||
       { [ "$1" = nft-generation ] && [ -e "$work/readback-drift" ]; }; then
        printf '%s\n' 3
    else
        printf '%s\n' 2
    fi
}
capture_live_grouped_evidence() {
    nft -j -s list table inet clash > "$1"
}
policy_routes_match_mode() {
    [ "$1" = "$PROXY_MODE" ] &&
        [ "${TEST_PRECOMMIT_ROUTE_DRIFT:-false}" != true ] &&
        [ ! -e "$work/route-drift" ]
}
verify_grouped_refresh_snapshot() {
    "$work/helper" verify-grouped-policy "$1/next" "$FAKEIP_WHITELIST_IPS_FILE" "$1/clash-before" "$2" < "$1/live-policy"
}
remember_grouped_refresh_policy() {
    if [ "$#" -gt 0 ]; then
        cmp "$1" "$work/verified-policy" || return 1
        grep -Fxq 'before  ./routes' "$2" || return 1
        : > "$work/recorded-verified-policy"
    fi
    capture_grouped_refresh_policy > "$GROUPED_REFRESH_POLICY_FILE"
}
warn() { :; }
msg() { printf '%s\n' "$*" >> "$work/messages"; }
mv() {
    for destination do :; done
    if [ "$destination" = "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE" ]; then
        [ ! -e "$FAKEIP_WHITELIST_DIGEST_FILE" ] || exit 3
    fi
    command mv "$@"
}
nft() {
    if [ "$*" = '-a -j -s -t list set inet clash fakeip_whitelist' ]; then
        printf '%s\n' '{"nftables":[{"set":{"family":"inet","table":"clash","name":"fakeip_whitelist","type":"ipv4_addr","flags":["interval"],"auto-merge":true}}]}'
        return 0
    fi
    if [ "$*" = '-a -t list table inet clash' ]; then
        printf '%s\n' 'table inet clash {' 'set fakeip_whitelist { # handle 9' 'type ipv4_addr' 'flags interval' 'auto-merge' '}' '}'
        return 0
    fi
    direct='{"rule":{"family":"inet","table":"clash","chain":"CLASH_MARK","expr":[{"return":null}]}}'
    jump='{"rule":{"family":"inet","table":"clash","chain":"CLASH_MARK","expr":[{"jump":{"target":"CLASH_GROUPED"}}]}}'
    if [ "$*" = '-j -s list chain inet clash CLASH_MARK' ]; then
        printf '{"nftables":[%s,%s]}\n' "$direct" "$jump"
        return 0
    fi
    if [ "$*" = '-j -s list table inet clash' ]; then
        plain=192.0.2.0/25 grouped=192.0.2.128/25 port=443 mark=1
        [ "${TEST_DRIFT:-false}" != true ] || plain=192.0.2.0/24
        [ "${TEST_GROUPED_DRIFT:-false}" != true ] || grouped=192.0.2.0/24
        [ ! -e "$work/readback-drift" ] || grouped=192.0.2.0/24
        [ "${TEST_PORT_DRIFT:-false}" != true ] || port=444
        [ "${TEST_ACTION_DRIFT:-false}" != true ] || mark=3
        merge='"auto-merge":true,'
        [ "${TEST_MIXED_AUTO_MERGE:-false}" != true ] || merge=''
        printf '{"nftables":[{"set":{"family":"inet","table":"clash","name":"fakeip_whitelist","type":"ipv4_addr","flags":["interval"],"auto-merge":true,"elem":["%s"]}},{"set":{"family":"inet","table":"clash","name":"fp_0123456789ab","type":"ipv4_addr","flags":["interval"],"handle":42,%s"elem":["%s"]}}' "$plain" "$merge" "$grouped"
        priority=-150
        [ ! -e "$work/priority-drift" ] || priority=-149
        printf ',{"chain":{"family":"inet","table":"clash","name":"mangle","type":"filter","hook":"prerouting","prio":%s,"policy":"accept"}}' "$priority"
        printf ',{"chain":{"family":"inet","table":"clash","name":"CLASH_GROUPED"}}'
        for name in direct_subnets proxy_servers; do
            element=192.0.2.51
            [ ! -f "$work/drift-$name" ] || element=192.0.2.52
            printf ',{"set":{"family":"inet","table":"clash","name":"%s","type":"ipv4_addr","flags":["interval"],"auto-merge":true,"elem":["%s"]}}' "$name" "$element"
        done
        case "${TEST_MOVED_JUMP:-false}:${TEST_MISSING_JUMP:-false}" in
            true:*) printf ',%s,%s' "$jump" "$direct" ;;
            false:true) printf ',%s' "$direct" ;;
            *) printf ',%s,%s' "$direct" "$jump" ;;
        esac
        for chain in mangle output device_bypass; do
            verdict=return
            [ ! -f "$work/drift-$chain" ] || verdict=drop
            printf ',{"rule":{"family":"inet","table":"clash","chain":"%s","expr":[{"%s":null}]}}' "$chain" "$verdict"
        done
        printf ',{"rule":{"family":"inet","table":"clash","chain":"CLASH_GROUPED","handle":43,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"@fp_0123456789ab"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":%s}},{"counter":{"packets":4,"bytes":200}},{"mangle":{"key":{"meta":{"key":"mark"}},"value":%s}}]}}' "$port" "$mark"
        printf ']}\n'
        return 0
    fi
    if [ "$*" = '-a -s -t list table inet clash' ]; then
        [ "${TEST_READBACK_DRIFT:-false}" != true ] || : > "$work/readback-drift"
        printf '%s\n' 'table inet clash {' "set fp_0123456789ab { # handle ${TEST_TEXT_HANDLE:-42}" auto-merge '}' '}'
        return 0
    fi
    [ "$1" = -f ] || return 1
    [ ! -e "$FAKEIP_WHITELIST_DIGEST_FILE" ] || exit 2
    cp "$2" "$work/submitted"
    [ "${TEST_REJECT:-0}" -eq 0 ] || return 1
    [ -z "${TEST_BYPASS_DRIFT:-}" ] || : > "$work/drift-$TEST_BYPASS_DRIFT"
    [ "${TEST_PRIORITY_DRIFT:-false}" != true ] || : > "$work/priority-drift"
    [ "${TEST_POSTCOMMIT_ROUTE_DRIFT:-false}" != true ] || : > "$work/route-drift"
    return "${TEST_NFT_RC:-0}"
}

rc=0
TEST_POLICY=changed try_grouped_refresh_transaction new-plain new || rc=$?
[ "$rc" -eq 2 ]
[ ! -e "$work/submitted" ]
grep -Fxq 'DEBUG: Grouped atomic refresh skipped: policy-changed (routes)' "$work/messages"
timer_live='2: wan inet 192.0.2.1/24 valid_lft 599sec preferred_lft 499sec'
old_raw=$(printf '%s\n' '2: wan inet 192.0.2.1/24 valid_lft 600sec preferred_lft 500sec' | sha256sum)
live_raw=$(printf '%s\n' "$timer_live" | sha256sum)
printf '%s  ./addresses\nbefore  ./routes\n' "${old_raw%% *}" > "$GROUPED_REFRESH_POLICY_FILE"
printf 'lft-v1 10000\naddresses 1 600sec 500sec\n' > "$GROUPED_REFRESH_POLICY_FILE.timers"
rc=0
# The timer exception must still reach and respect the final generation check.
TEST_PRECOMMIT_DRIFT=true TIMER_RAW=${live_raw%% *} try_grouped_refresh_transaction new-plain new || rc=$?
[ "$rc" -eq 1 ] && [ ! -e "$work/submitted" ] || exit 1
grep -Fxq 'DEBUG: Grouped refresh: address lifetime countdown' "$work/messages"
rm "$work/generation-drift"
rc=0
TIMER_RAW=${live_raw%% *} TEST_POLICY=changed try_grouped_refresh_transaction new-plain new || rc=$?
[ "$rc" -eq 2 ] && [ ! -e "$work/submitted" ] || exit 1
grep -Fxq 'DEBUG: Grouped atomic refresh skipped: policy-changed (addresses,routes)' "$work/messages"
printf 'before  ./routes\n' > "$GROUPED_REFRESH_POLICY_FILE"
rm "$GROUPED_REFRESH_POLICY_FILE.timers"
rc=0
TEST_PRECOMMIT_DRIFT=true try_grouped_refresh_transaction new-plain new || rc=$?
[ "$rc" -eq 1 ]
[ ! -e "$work/submitted" ]
[ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = old-plain ]
rm "$work/generation-drift"
nft -j -s list table inet clash > "$work/verified-policy"
if TEST_PRECOMMIT_ROUTE_DRIFT=true try_grouped_refresh_transaction new-plain new; then
    echo 'Submitted grouped refresh without matching policy routes' >&2
    exit 1
fi
[ ! -e "$work/submitted" ]
[ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = old-plain ]
if TEST_POSTCOMMIT_ROUTE_DRIFT=true try_grouped_refresh_transaction new-plain new; then
    echo 'Confirmed grouped refresh after policy routes changed during submission' >&2
    exit 1
fi
[ -s "$work/submitted" ]
[ ! -e "$FAKEIP_WHITELIST_DIGEST_FILE" ]
[ ! -e "$GROUPED_REFRESH_POLICY_FILE" ]
[ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = old ]
cmp "$work/previous" "$work/fakeip_port_groups.nft"
rm "$work/route-drift" "$work/submitted"
remember_grouped_refresh_policy
printf '%s\n' old-plain > "$FAKEIP_WHITELIST_DIGEST_FILE"
rc=0
TEST_REJECT=1 try_grouped_refresh_transaction new-plain new || rc=$?
[ "$rc" -eq 1 ]
cmp "$work/previous" "$work/fakeip_port_groups.nft"
[ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = old ]
[ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = old-plain ]
rc=0
TEST_NFT_RC=143 try_grouped_refresh_transaction new-plain new || rc=$?
[ "$rc" -eq 1 ]
[ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = old ]
[ ! -e "$FAKEIP_WHITELIST_DIGEST_FILE" ]
for drift in TEST_DRIFT TEST_GROUPED_DRIFT TEST_MISSING_JUMP TEST_PORT_DRIFT TEST_ACTION_DRIFT TEST_MOVED_JUMP; do
    rc=0
    (export "$drift=true"; try_grouped_refresh_transaction new-plain new) || rc=$?
    [ "$rc" -eq 1 ]
    [ ! -e "$FAKEIP_WHITELIST_DIGEST_FILE" ]
    [ ! -e "$GROUPED_REFRESH_POLICY_FILE" ]
    [ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = old ]
    cmp "$work/previous" "$work/fakeip_port_groups.nft"
    remember_grouped_refresh_policy
done
for chain in mangle output device_bypass direct_subnets proxy_servers; do
    if TEST_BYPASS_DRIFT="$chain" try_grouped_refresh_transaction new-plain new; then
        echo "Confirmed atomic refresh after $chain changed" >&2
        exit 1
    fi
    [ ! -e "$FAKEIP_WHITELIST_DIGEST_FILE" ]
    [ ! -e "$GROUPED_REFRESH_POLICY_FILE" ]
    [ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = old ]
    rm "$work/drift-$chain"
    remember_grouped_refresh_policy
done
if TEST_PRIORITY_DRIFT=true try_grouped_refresh_transaction new-plain new; then
    echo 'Confirmed atomic refresh after base chain priority changed' >&2
    exit 1
fi
[ ! -e "$FAKEIP_WHITELIST_DIGEST_FILE" ]
rm "$work/priority-drift"
remember_grouped_refresh_policy
if TEST_MIXED_AUTO_MERGE=true TEST_TEXT_HANDLE=99 try_grouped_refresh_transaction new-plain new; then
    echo 'Accepted auto-merge from a different set handle' >&2
    exit 1
fi
remember_grouped_refresh_policy
if TEST_MIXED_AUTO_MERGE=true TEST_READBACK_DRIFT=true try_grouped_refresh_transaction new-plain new; then
    echo 'Confirmed policy despite element changes during readback' >&2
    exit 1
fi
[ ! -e "$FAKEIP_WHITELIST_DIGEST_FILE" ]
[ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = old ]
rm "$work/readback-drift"
remember_grouped_refresh_policy
TEST_MIXED_AUTO_MERGE=true nft -j -s list table inet clash > "$work/verified-policy"
TEST_MIXED_AUTO_MERGE=true try_grouped_refresh_transaction new-plain new
[ -e "$work/recorded-verified-policy" ]
[ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = new ]
[ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = new-plain ]
grep -Fq 'delete set inet clash fakeip_whitelist' "$work/submitted"
grep -Fxq 'delete rule inet clash CLASH_GROUPED handle 43' "$work/submitted"
grep -Fq '192.0.2.128/25' "$work/fakeip_port_groups.nft"
nft -j -s list table inet clash > "$work/verified-policy"
rm "$work/submitted"
try_grouped_refresh_transaction new-plain newer
[ ! -e "$work/submitted" ]
TEST_EMPTY_DELTA=true grouped_refresh_force_whitelist=true try_grouped_refresh_transaction new-plain newer
[ ! -e "$work/submitted" ]
grouped_refresh_force_whitelist=true try_grouped_refresh_transaction new-plain newer
grep -Fxq 'set fakeip_whitelist' "$work/submitted"

# If every previous grouped rule is now unsupported, the digest disappears.
# The active batch still has to be replaced, except in dry-run.
(
    GROUPED_FAKEIP_PORT_RULES_ENABLED=true
    GROUPED_FAKEIP_PORT_RULES_DRY_RUN=false
    acquire_update_lock() { :; }
    release_update_lock() { :; }
    grouped_atomic_refresh_enabled() { :; }
    capture_restart_reuse_provider_rows() { printf '%s\n' fixture; }
    begin_list_diagnostics() { :; }
    set_list_progress() { :; }
    prepare_firewall_config_snapshot() { :; }
    grouped_source_artifact_digest() { :; }
    finalize_grouped_list_diagnostics() { :; }
    write_list_diagnostics() { :; }
    hash() { :; }
    update_rules() { rm -f "$GROUPED_FAKEIP_DIGEST_FILE"; }
    apply_firewall_policy_with_capture() {
        [ "${TEST_DEFER_FULL:-false}" != true ] || return 75
        printf '%s\n' "$1" >> "$work/rebuilds"
        rm -f "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE"
    }

    printf '%s\n' old > "$GROUPED_FAKEIP_DIGEST_FILE"
    printf '%s\n' old > "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE"
    TEST_DEFER_FULL=true run_update_cycle update ready
    [ "$ASCLASH_LIST_CYCLE_PHASE" = deferred ]
    [ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = old ]
    [ ! -e "$work/rebuilds" ]
    printf '%s\n' old > "$GROUPED_FAKEIP_DIGEST_FILE"
    run_update_cycle update ready
    [ "$(cat "$work/rebuilds")" = update ]
    [ ! -e "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE" ]

    GROUPED_FAKEIP_PORT_RULES_DRY_RUN=true
    printf '%s\n' old > "$GROUPED_FAKEIP_DIGEST_FILE"
    printf '%s\n' old > "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE"
    run_update_cycle update ready
    [ "$(cat "$work/rebuilds")" = update ]
    [ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = old ]

    GROUPED_FAKEIP_PORT_RULES_DRY_RUN=false
    hash() { return 1; }
    if run_update_cycle wan ready; then
        echo 'Changed grouped policy was reported as applied without nftables' >&2
        exit 1
    fi
    [ "$ASCLASH_LIST_CYCLE_PHASE" = failed ]
    [ "$ASCLASH_GROUPED_STATE" = error ]
    [ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = old ]
    [ "$(cat "$work/rebuilds")" = update ]

    hash() { :; }
    update_rules() { exit 2; }
    update_fakeip_whitelist_sets() {
        [ "$grouped_refresh_defer_whitelist" = true ] || exit 3
        grouped_refresh_whitelist_digest=next-plain
        printf '%s\n' next > "$GROUPED_FAKEIP_DIGEST_FILE"
    }
    # Both digests must survive a rejected batch, including on this entry point.
    rm -f "$work/submitted"
    TEST_LOW_GROUPED_MEMORY=true run_update_cycle whitelist-update ready
    [ "$ASCLASH_LIST_CYCLE_PHASE" = deferred ]
    [ ! -e "$work/submitted" ]
    [ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = old ]
    [ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = new-plain ]
    if TEST_REJECT=1 run_update_cycle whitelist-update ready; then exit 1; fi
    [ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = old ]
    [ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = new-plain ]
    run_update_cycle whitelist-update ready
    [ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = next ]
    [ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = next-plain ]
    grep -Fxq 'set fakeip_whitelist' "$work/submitted"

    rm -f "$GROUPED_FAKEIP_DIGEST_FILE" "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE"
    update_rules() { :; }
    verify_live_empty_grouped_policy() {
        [ -f "$work/live-empty" ] && return 0
        return "${TEST_EMPTY_READBACK_RC:-5}"
    }
    apply_firewall_policy_with_capture() {
        : > "$work/live-empty"
        printf '%s\n' repaired >> "$work/rebuilds"
    }
    TEST_EMPTY_READBACK_RC=1 run_update_cycle update ready
    [ ! -e "$work/live-empty" ]
    run_update_cycle update ready
    [ -f "$work/live-empty" ]
    run_update_cycle update ready
    [ "$(grep -c '^repaired$' "$work/rebuilds")" -eq 1 ]
)
echo 'Grouped refresh dispatch, rollback and confirmation tests passed.'

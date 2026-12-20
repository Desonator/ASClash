#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RULES_SCRIPT="$SCRIPT_DIR/../luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT INT TERM

sed -n -e '/^update_rules() {/,/^}/p' \
    -e '/^is_ipcidr_whitelist_mode() {/,/^}/p' \
    -e '/^live_fake_ip_policy_matches() {/,/^}/p' \
    -e '/^set_list_progress() {/,/^}/p' \
    -e '/^write_requested_list_progress() {/,/^}/p' \
    -e '/^discard_requested_list_result() {/,/^}/p' \
    -e '/^submit_requested_list_batch() {/,/^}/p' \
    -e '/^run_requested_update() {/,/^}/p' \
    -e '/^run_periodic_update() {/,/^}/p' \
    -e '/^run_update_cycle() {/,/^}/p' \
    -e '/^publish_fakeip_list_file() {/,/^}/p' \
    -e '/^backup_legacy_fakeip_whitelist() {/,/^}/p' \
    -e '/^fakeip_whitelist_header() {/,/^}/p' \
    -e '/^fakeip_whitelist_managed() {/,/^}/p' \
    -e '/^legacy_fakeip_whitelist_bounds() {/,/^}/p' \
    -e '/^read_fakeip_whitelist_entries() {/,/^}/p' \
    -e '/^fakeip_whitelist_source_key() {/,/^}/p' \
    -e '/^refresh_fakeip_whitelist_file_impl() {/,/^}/p' \
    -e '/^apply_fakeip_whitelist_replacement() (/,/^)/p' \
    -e '/^plan_nft_ipv4_set_update() {/,/^}/p' \
    -e '/^update_fakeip_whitelist_sets() {/,/^}/p' "$RULES_SCRIPT" |
    sed "s@/tmp/clash@$TEST_DIR@g; s@/opt/clash/lst@$TEST_DIR/lst@g" > "$TEST_DIR/update-function.sh"

cat > "$TEST_DIR/test.sh" <<'EOF'
#!/bin/sh
set -eu
. "$1"
ASCLASH_UPDATE_DEFERRED=false
ASCLASH_FAKEIP_STATE=unknown
ASCLASH_GROUPED_STATE=unknown
hash() { return 0; }
nft() { return 1; }
msg() { :; }
warn() { :; }
update_fakeip_whitelist_sets() { printf '%s\n' 'unexpected firewall-set refresh' >&2; return 91; }
cache_subscription_ips() { printf '%s\n' 'unexpected subscription cache refresh' >&2; return 92; }
update_rules
[ "$ASCLASH_UPDATE_DEFERRED" = true ]
[ "$ASCLASH_FAKEIP_STATE" = waiting ]
[ "$ASCLASH_GROUPED_STATE" = waiting ]
EOF

sh "$TEST_DIR/test.sh" "$TEST_DIR/update-function.sh"

(
    . "$TEST_DIR/update-function.sh"
    GROUPED_FAKEIP_PORT_RULES_ENABLED=true
    GROUPED_FAKEIP_PORT_RULES_DRY_RUN=false
    grouped_refresh_defer_whitelist=true
    grouped_refresh_whitelist_digest=""
    ASCLASH_PROGRESS_ID=test
    ASCLASH_UPDATE_DEFERRED=false
    GROUPED_FAKEIP_MISSING_SOURCES_FILE="$TEST_DIR/missing"
    GROUPED_FAKEIP_DIGEST_FILE="$TEST_DIR/generated"
    GROUPED_FAKEIP_APPLIED_DIGEST_FILE="$TEST_DIR/applied"
    FAKEIP_WHITELIST_DIGEST_FILE="$TEST_DIR/whitelist"
    FAKEIP_WHITELIST_IPS_FILE="$TEST_DIR/whitelist-ips"
    : > "$FAKEIP_WHITELIST_IPS_FILE"
    SUBSCRIPTION_CACHE_FILE="$TEST_DIR/subscription"
    PROXY_SERVERS_APPLIED_FILE="$TEST_DIR/proxy-applied"
    : > "$PROXY_SERVERS_APPLIED_FILE"
    digest=$(sha256sum < /dev/null)
    printf '%s\n' "${digest%% *}" > "$PROXY_SERVERS_APPLIED_FILE.nft-digest"
    replace_proxy_servers() { [ -z "$(cat)" ]; }
    bypass_set_memory_available() { [ "${low_memory:-false}" = false ]; }
    grouped_nft_generation() { printf '%s\n' 1; }
    printf '%s\n' previous > "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE"
    printf '%s\n' previous-plain > "$FAKEIP_WHITELIST_DIGEST_FILE"
    hash() { :; }
    nft() {
        case "$*" in
            '-t list table inet clash'|'-t list set inet clash proxy_servers'|'-j -s list set inet clash proxy_servers') return 0 ;;
            '-t list chain inet clash CLASH_MARK')
                printf '%s\n' 'comment "asclash-fake-ip:198.18.0.0/15|whitelist"'
                return ;;
        esac
        printf '%s\n' "$*" >> "$TEST_DIR/unexpected-nft"
        return 1
    }
    msg() { :; }
    warn() { :; }
    set_list_progress() { progress="$1"; }
    load_all_settings_once() { :; }
    profile_run() { shift; "$@"; }
    extract_fake_ip_config() { printf '%s\n' '198.18.0.0/15|whitelist'; }
    refresh_fakeip_whitelist_file() {
        FAKEIP_REFRESH_ISSUES=""
        FAKEIP_REFRESH_FALLBACK=false
        FAKEIP_REFRESH_STATE="${plain_state:-generated}"
        FAKEIP_LEGACY_PENDING="${legacy_pending:-false}"
    }
    stage_fakeip_whitelist_entries() { :; }
    fakeip_whitelist_digest() { printf '%s\n' new-plain; }
    generate_grouped_port_sources() {
        printf '%s\n' new > "$GROUPED_FAKEIP_DIGEST_FILE"
    }
    cache_subscription_ips() { touch "$TEST_DIR/cache-refreshed"; }
    extract_server_ips() { :; }
    printf '%s\n' 'provider-a|/missing|missing' > "$GROUPED_FAKEIP_MISSING_SOURCES_FILE"
    update_rules
    [ "$ASCLASH_UPDATE_DEFERRED" = true ]
    [ "$ASCLASH_GROUPED_STATE" = partial ]
    [ ! -e "$TEST_DIR/cache-refreshed" ]
    [ -z "$grouped_refresh_whitelist_digest" ]
    [ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = previous ]
    [ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = previous-plain ]

    ASCLASH_UPDATE_DEFERRED=false
    GROUPED_FAKEIP_PORT_RULES_ENABLED=false legacy_pending=true update_rules
    [ "$ASCLASH_UPDATE_DEFERRED" = true ]
    [ ! -e "$TEST_DIR/cache-refreshed" ] && [ -z "$grouped_refresh_whitelist_digest" ]
    [ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = previous-plain ]

    ASCLASH_UPDATE_DEFERRED=false
    rm "$GROUPED_FAKEIP_MISSING_SOURCES_FILE"
    update_rules
    [ "$ASCLASH_UPDATE_DEFERRED" = false ]
    [ "$grouped_refresh_whitelist_digest" = new-plain ]
    [ -e "$TEST_DIR/cache-refreshed" ]

    grouped_refresh_whitelist_digest=""
    ASCLASH_UPDATE_DEFERRED=false
    rm "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE"
    rm "$TEST_DIR/cache-refreshed"
    printf '%s\n' 'provider-a|/missing|missing' > "$GROUPED_FAKEIP_MISSING_SOURCES_FILE"
    update_rules
    [ "$ASCLASH_UPDATE_DEFERRED" = true ]
    [ ! -e "$TEST_DIR/cache-refreshed" ]
    [ -z "$grouped_refresh_whitelist_digest" ]
    [ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = previous-plain ]

    ASCLASH_UPDATE_DEFERRED=false
    rm "$GROUPED_FAKEIP_MISSING_SOURCES_FILE"
    plain_state=fallback
    update_rules
    [ "$ASCLASH_UPDATE_DEFERRED" = true ]
    [ ! -e "$TEST_DIR/cache-refreshed" ]
    [ -z "$grouped_refresh_whitelist_digest" ]
    [ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = previous-plain ]

    ASCLASH_UPDATE_DEFERRED=false
    plain_state=generated
    update_rules
    [ "$ASCLASH_UPDATE_DEFERRED" = false ]
    [ "$grouped_refresh_whitelist_digest" = new-plain ]
    [ -e "$TEST_DIR/cache-refreshed" ]

    grouped_refresh_whitelist_digest=""
    rm "$FAKEIP_WHITELIST_DIGEST_FILE"
    printf '%s\n' 'provider-a|/missing|missing' > "$GROUPED_FAKEIP_MISSING_SOURCES_FILE"
    update_rules
    [ "$ASCLASH_UPDATE_DEFERRED" = false ]
    [ "$grouped_refresh_whitelist_digest" = new-plain ]

    extract_fake_ip_config() { printf '%s' "$policy"; }
    for policy in '' '198.18.0.0/15|blacklist' '198.19.0.0/16|whitelist'; do
        : > "$TEST_DIR/unexpected-nft"
        if update_rules; then
            printf 'Refreshed rules despite changed Fake-IP policy (%s)\n' "$policy" >&2
            exit 1
        fi
        [ "$progress" = failed ]
        [ "$ASCLASH_FAKEIP_ISSUES" = '*||restart-required' ]
        [ ! -s "$TEST_DIR/unexpected-nft" ]
    done

    policy='198.18.0.0/15|whitelist'
    GROUPED_FAKEIP_PORT_RULES_ENABLED=false
    FAKEIP_WHITELIST_IPS_FILE="$TEST_DIR/whitelist-ips"
    printf '%s\n' '192.0.2.0/24' > "$FAKEIP_WHITELIST_IPS_FILE"
    printf '%s\n' previous-plain > "$FAKEIP_WHITELIST_DIGEST_FILE"
    ASCLASH_PROVIDER_GO_HELPER="$TEST_DIR/plain-helper"
    cat > "$ASCLASH_PROVIDER_GO_HELPER" <<'EOF'
#!/bin/sh
[ "$1:$2" = plan-nft-ipv4-set-update:fakeip_whitelist ] || exit 1
grep -Fq '"auto-merge":true' || exit 1
printf '%s\n' 'set fakeip_whitelist' '3221225984 3221226239'
EOF
    chmod +x "$ASCLASH_PROVIDER_GO_HELPER"
    profile_run() {
        if [ "$1" != plain_nft ]; then
            shift
            "$@"
            return $?
        fi
        [ "$5:$6:$7" = "$ASCLASH_PROVIDER_GO_HELPER:apply-nft-set-update:1" ] || exit 2
        [ ! -e "$FAKEIP_WHITELIST_DIGEST_FILE" ] || exit 2
        grep -Fxq 'set fakeip_whitelist' || exit 2
        printf 'submit\n' >> "$TEST_DIR/plain-submissions"
        return "${plain_submit_rc:-0}"
    }
    nft() {
        case "$*" in
            '-t list chain inet clash CLASH_MARK')
                printf '%s\n' 'comment "asclash-fake-ip:198.18.0.0/15|whitelist"' ;;
            '-t list set inet clash fakeip_whitelist') return 0 ;;
            '-a -j -s -t list set inet clash fakeip_whitelist')
                [ "${fail_set_read:-false}" = false ] || return 1
                printf '%s\n' '{"nftables":[{"set":{"family":"inet","table":"clash","name":"fakeip_whitelist","type":"ipv4_addr","flags":["interval"],"auto-merge":true}}]}' ;;
            *) printf '%s\n' "$*" >> "$TEST_DIR/unexpected-nft"; return 1 ;;
        esac
    }
    ASCLASH_UPDATE_DEFERRED=false
    low_memory=true update_fakeip_whitelist_sets
    [ "$ASCLASH_UPDATE_DEFERRED" = true ]
    [ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = previous-plain ]
    [ ! -e "$TEST_DIR/plain-submissions" ]
    ASCLASH_UPDATE_DEFERRED=false
    fail_set_read=true
    if update_fakeip_whitelist_sets; then exit 1; fi
    [ "$progress" = failed ]
    [ ! -s "$TEST_DIR/unexpected-nft" ]
    [ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = previous-plain ]
    [ ! -e "$TEST_DIR/plain-submissions" ]

    fail_set_read=false
    verify_live_fakeip_whitelist() { [ -e "$TEST_DIR/plain-live" ]; }
    plain_submit_rc=143
    if update_fakeip_whitelist_sets; then exit 1; fi
    [ ! -e "$FAKEIP_WHITELIST_DIGEST_FILE" ]
    plain_submit_rc=0
    if update_fakeip_whitelist_sets; then exit 1; fi
    [ "$ASCLASH_FAKEIP_STATE:$progress" = error:failed ]
    [ ! -e "$FAKEIP_WHITELIST_DIGEST_FILE" ]
    : > "$TEST_DIR/plain-live"
    update_fakeip_whitelist_sets
    [ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = new-plain ]
    [ "$(wc -l < "$TEST_DIR/plain-submissions")" -eq 3 ]
    update_fakeip_whitelist_sets
    [ "$(wc -l < "$TEST_DIR/plain-submissions")" -eq 3 ]
    rm "$TEST_DIR/plain-live"
    if update_fakeip_whitelist_sets; then exit 1; fi
    [ "$(wc -l < "$TEST_DIR/plain-submissions")" -eq 4 ]
    [ ! -e "$FAKEIP_WHITELIST_DIGEST_FILE" ]
)
(
    . "$TEST_DIR/update-function.sh"
    ASCLASH_LIST_PROGRESS_FILE="$TEST_DIR/asclash-list-progress"
    ASCLASH_UPDATE_DEFERRED=false
    acquire_update_lock() { return 1; }
    run_update_cycle update ready
    run_periodic_update() {
        case "$1" in
            requested-a) ASCLASH_UPDATE_DEFERRED=true ;;
            requested-b) run_update_cycle update ready "$1" ;;
            *) return 2 ;;
        esac
    }
    run_requested_update requested-a run_periodic_update
    if run_requested_update requested-b run_periodic_update; then
        exit 1
    fi
    [ "$(cat "$ASCLASH_LIST_PROGRESS_FILE.status-requested-a")" = 'requested-a|deferred' ]
    [ "$(cat "$ASCLASH_LIST_PROGRESS_FILE.status-requested-b")" = 'requested-b|failed' ]

    acquire_update_lock() { locked=true; }
    release_update_lock() { locked=false; }
    kill() {
        [ "$locked:$1:$2" = true:-0:123 ] || exit 2
        checked=true
        return 1
    }
    grouped_atomic_refresh_enabled() { exit 3; }
    if ASCLASH_POST_START_PID=123 run_requested_update stale-core run_update_cycle post-start ready; then
        exit 1
    fi
    [ "$checked:$locked" = true:false ]
    [ "$(cat "$ASCLASH_LIST_PROGRESS_FILE.status-stale-core")" = 'stale-core|failed' ]
)
(
    . "$TEST_DIR/update-function.sh"
    sed -n '/^msg() {/,/^}/p' "$RULES_SCRIPT" > "$TEST_DIR/journal-functions.sh"
    . "$TEST_DIR/journal-functions.sh"
    ASCLASH_LIST_PROGRESS_FILE="$TEST_DIR/journal-progress"
    CLASH_RULES_QUIET=0
    ASCLASH_LOG_LEVEL=info
    journal="$TEST_DIR/journal"
    logger() { printf '%s\n' "$*" >> "$journal"; }
    refresh_direct_subnets() { return 3; }
    run_prepared_update() {
        ASCLASH_UPDATE_DEFERRED=false
        ASCLASH_FAKEIP_STATE=applied
        ASCLASH_GROUPED_STATE=applied
        case "$3" in
            manual-retained) ASCLASH_FAKEIP_STATE=fallback; ASCLASH_GROUPED_STATE=partial ;;
            manual-deferred) ASCLASH_UPDATE_DEFERRED=true ;;
            manual-failed) return 1 ;;
        esac
    }

    run_periodic_update
    run_requested_update after-start run_prepared_update post-start ready
    run_requested_update manual-deferred run_periodic_update
    if run_requested_update manual-failed run_periodic_update; then exit 1; fi
    [ ! -e "$journal" ]

    run_requested_update manual-ok run_periodic_update
    run_requested_update manual-retained run_periodic_update
    [ "$(cat "$ASCLASH_LIST_PROGRESS_FILE.status-manual-ok")" = 'manual-ok|applied' ]
    sed 's/clash-rules\[[0-9]*\]/clash-rules/' "$journal" > "$TEST_DIR/journal-normalized"
    cat > "$TEST_DIR/journal-expected" <<'EOF'
-p daemon.info -st clash-rules Manual rule-list check completed: CIDR=applied AND=applied
-p daemon.info -st clash-rules Manual rule-list check completed: CIDR=fallback AND=partial
EOF
    cmp "$TEST_DIR/journal-expected" "$TEST_DIR/journal-normalized"
)
(
    . "$TEST_DIR/update-function.sh"
    sed -n -e '/^nft_stage_command() {/,/^}/p' -e '/^nft() {/,/^}/p' "$RULES_SCRIPT" > "$TEST_DIR/nft-functions.sh"
    . "$TEST_DIR/nft-functions.sh"
    mkdir "$TEST_DIR/nft-bin"
    cat > "$TEST_DIR/nft-bin/nft" <<'EOF'
#!/bin/sh
[ "$*" != "-f $TEST_DIR/rejected-batch" ]
EOF
    chmod +x "$TEST_DIR/nft-bin/nft"
    export TEST_DIR
    PATH="$TEST_DIR/nft-bin:$PATH"
    NFT_FAILURE_TRACKER=""
    : > "$TEST_DIR/sample-batch"
    ASCLASH_LIST_PROGRESS_FILE="$TEST_DIR/requested-list-progress"
    ASCLASH_PROGRESS_ID=update-fixture
    ASCLASH_UPDATE_DEFERRED=false
    run_prepared_update() {
        local token="$3"
        set_list_progress building
        [ "$(cat "$ASCLASH_LIST_PROGRESS_FILE.status-$token")" = "$token|building" ] || return 1
        set_list_progress applying
        [ "$(cat "$ASCLASH_LIST_PROGRESS_FILE.status-$token")" = "$token|building" ] || return 1
        grep -q '^update-fixture|applying|' "$ASCLASH_LIST_PROGRESS_FILE" || return 1
        if [ "$token" = unchanged-job ]; then
            nft -c -f "$TEST_DIR/sample-batch"
            nft_rebuild_batch="$TEST_DIR/staged-batch" nft -f "$TEST_DIR/sample-batch"
            [ "$(cat "$ASCLASH_LIST_PROGRESS_FILE.status-$token")" = "$token|building" ]
            return $?
        fi
        if [ "$token" = failed-job ]; then
            nft -f "$TEST_DIR/rejected-batch"
            return $?
        fi
        (nft -f "$TEST_DIR/sample-batch") || return 1
        set_list_progress applied
        [ "$(cat "$ASCLASH_LIST_PROGRESS_FILE.status-$token")" = "$token|applying" ] || return 1
        if [ "$token" = deferred-job ]; then ASCLASH_UPDATE_DEFERRED=true; fi
        if [ "$token" = unconfirmed-job ]; then discard_requested_list_result; fi
    }
    run_requested_update active-job run_prepared_update post-start ready
    [ "$(cat "$ASCLASH_LIST_PROGRESS_FILE.status-active-job")" = 'active-job|applied|updated' ]
    run_requested_update unchanged-job run_prepared_update post-start ready
    [ "$(cat "$ASCLASH_LIST_PROGRESS_FILE.status-unchanged-job")" = 'unchanged-job|applied|unchanged' ]
    run_requested_update timeout-job run_prepared_update post-start timeout
    [ "$(cat "$ASCLASH_LIST_PROGRESS_FILE.status-timeout-job")" = 'timeout-job|applied' ]
    run_requested_update unconfirmed-job run_prepared_update post-start ready
    [ "$(cat "$ASCLASH_LIST_PROGRESS_FILE.status-unconfirmed-job")" = 'unconfirmed-job|applied' ]
    if run_requested_update failed-job run_prepared_update post-start ready; then exit 1; fi
    [ "$(cat "$ASCLASH_LIST_PROGRESS_FILE.status-failed-job")" = 'failed-job|failed' ]
    run_requested_update deferred-job run_prepared_update post-start ready
    [ "$(cat "$ASCLASH_LIST_PROGRESS_FILE.status-deferred-job")" = 'deferred-job|deferred' ]
    set_list_progress building
    [ "$(cat "$ASCLASH_LIST_PROGRESS_FILE.status-active-job")" = 'active-job|applied|updated' ]
    [ -z "$(find "$TEST_DIR" -name '*.result.*' -print)" ]
)
(
    . "$TEST_DIR/update-function.sh"
    FAKE_IP_FILTER_MODE=whitelist
    FAKEIP_WHITELIST_FILE="$TEST_DIR/lst/whitelist.txt"
    FAKEIP_WHITELIST_SUMMARY_FILE="$TEST_DIR/lst/summary.txt"
    ASCLASH_PROFILE_FILE=""
    source_digest="$TEST_DIR/lst/mrs_cache/.whitelist_src_digest"
    mkdir -p "${source_digest%/*}"
    { fakeip_whitelist_header; printf '%s\n' 192.0.2.0/24; } > "$FAKEIP_WHITELIST_FILE"
    printf '%s\n' 'entries|1' 'provider|old|1' > "$FAKEIP_WHITELIST_SUMMARY_FILE"
    printf '%s\n' old > "$source_digest"
    cp "$FAKEIP_WHITELIST_FILE" "$TEST_DIR/old-whitelist"
    cp "$FAKEIP_WHITELIST_SUMMARY_FILE" "$TEST_DIR/old-summary"
    msg() { :; }
    warn() { :; }
    profile_now_ms() { printf '%s\n' 0; }
    profile_run() { shift; "$@"; }
    get_providers_base_dir() { printf '%s\n' "$TEST_DIR"; }
    get_fakeip_whitelist_provider_names() { :; }
    extract_proxy_ip_cidr_rules() { printf '%s\n' 198.51.100.0/24; }
    extract_rule_providers() { :; }
    select_rule_provider_rows() { :; }
    firewall_provider_content_rows() { :; }
    generate_fakeip_whitelist_auto() {
        AUTO_FAKEIP_INCOMPLETE=false AUTO_FAKEIP_ISSUES=""
        printf '%s\n' 'entries|1' 'provider|inline|1' > "$2"
        printf '%s\n' 198.51.100.0/24 > "$1"
    }
    mv() {
        for destination do :; done
        [ "$destination" != "${reject_destination:-}" ] || return 1
        command mv "$@"
    }
    if reject_destination="$FAKEIP_WHITELIST_FILE" refresh_fakeip_whitelist_file_impl; then exit 1; fi
    [ "$FAKEIP_REFRESH_STATE" = error ]
    cmp "$TEST_DIR/old-whitelist" "$FAKEIP_WHITELIST_FILE"
    cmp "$TEST_DIR/old-summary" "$FAKEIP_WHITELIST_SUMMARY_FILE"
    [ ! -e "$source_digest" ]
    printf '%s\n' old > "$source_digest"
    if reject_destination="$FAKEIP_WHITELIST_SUMMARY_FILE" refresh_fakeip_whitelist_file_impl; then exit 1; fi
    [ ! -e "$source_digest" ]
    refresh_fakeip_whitelist_file_impl
    grep -Fxq '198.51.100.0/24' "$FAKEIP_WHITELIST_FILE"
    grep -Fxq 'provider|inline|1' "$FAKEIP_WHITELIST_SUMMARY_FILE"
    [ "$(cat "$source_digest")" != old ]
)
printf '%s\n' 'Update deferral and incomplete provider recovery tests passed.'

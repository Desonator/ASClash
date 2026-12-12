#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RULES_SCRIPT="$SCRIPT_DIR/../luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT INT TERM

sed -n -e '/^update_rules() {/,/^}/p' \
    -e '/^is_ipcidr_whitelist_mode() {/,/^}/p' \
    -e '/^live_fake_ip_policy_matches() {/,/^}/p' \
    -e '/^run_requested_update() {/,/^}/p' \
    -e '/^run_update_cycle() {/,/^}/p' \
    -e '/^update_fakeip_whitelist_sets() {/,/^}/p' "$RULES_SCRIPT" |
    sed "s@/tmp/clash@$TEST_DIR@g" > "$TEST_DIR/update-function.sh"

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
    SUBSCRIPTION_CACHE_FILE="$TEST_DIR/subscription"
    PROXY_SERVERS_APPLIED_FILE="$TEST_DIR/proxy-applied"
    : > "$PROXY_SERVERS_APPLIED_FILE"
    printf '%s\n' previous > "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE"
    printf '%s\n' previous-plain > "$FAKEIP_WHITELIST_DIGEST_FILE"
    hash() { :; }
    nft() {
        case "$*" in
            '-t list table inet clash'|'-t list set inet clash proxy_servers') return 0 ;;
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
printf '%s\n' 'Update deferral and incomplete provider recovery tests passed.'

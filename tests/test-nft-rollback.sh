#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RULES_SCRIPT="$SCRIPT_DIR/../luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT INT TERM

awk '
  /^rollback_nft_rules\(\) \{/ { active=1 }
  active && /^[A-Za-z_][A-Za-z0-9_]*\(\) \{/ && $0 !~ /^rollback_nft_rules\(\) \{/ { exit }
  active { print }
' "$RULES_SCRIPT" | sed "s@/tmp/clash@$TEST_DIR@g" > "$TEST_DIR/rollback.sh"
sed -n -e '/^nft_stage_command() {/,/^}/p' -e '/^nft() {/,/^}/p' "$RULES_SCRIPT" >> "$TEST_DIR/rollback.sh"
sed -n '/^stage_nft_delta_rollback_chain() {/,/^}/p' "$RULES_SCRIPT" >> "$TEST_DIR/rollback.sh"
sed -n '/^restore_nft_policy_routes() {/,/^}/p' "$RULES_SCRIPT" >> "$TEST_DIR/rollback.sh"
sed -n '/^stage_nft_rollback_route_guard() {/,/^}/p' "$RULES_SCRIPT" >> "$TEST_DIR/rollback.sh"
sed -n -e '/^read_nft_clash_table_handle() {/,/^}/p' \
    -e '/^protect_nft_rollback() {/,/^}/p' \
    -e '/^remove_nft_delta_rollback_guard() {/,/^}/p' "$RULES_SCRIPT" >> "$TEST_DIR/rollback.sh"
sed -n '/^finish_nft_rollback_routing() {/,/^}/p' "$RULES_SCRIPT" |
    sed "s@/tmp/clash@$TEST_DIR@g" >> "$TEST_DIR/rollback.sh"
sed -n '/^apply_nft_traffic_observation() {/,/^}/p' "$RULES_SCRIPT" >> "$TEST_DIR/rollback.sh"

(
    . "$TEST_DIR/rollback.sh"
    NFT_FAILURE_TRACKER="$TEST_DIR/observation-failed"
    nft_rebuild_batch="$TEST_DIR/observation.nft"
    MARK_TPROXY=0x0001 MARK_TUN_UDP=0x0003
    device_bypass_lan() { printf '%s\n' br-lan; }
    apply_nft_traffic_observation
    [ ! -e "$NFT_FAILURE_TRACKER" ]
    [ "$(wc -l < "$nft_rebuild_batch")" -eq 3 ]
    grep -Fq 'iifname "br-lan"' "$nft_rebuild_batch"
    grep -Fq 'counter comment "asclash-observed-core"' "$nft_rebuild_batch"
    grep -Fq 'counter comment "asclash-observed-direct"' "$nft_rebuild_batch"
)

cat > "$TEST_DIR/nft" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$NFT_CALLS"
if [ "$1" = -f ]; then cat "$2" >> "$NFT_CALLS"; fi
exit 0
EOF
chmod +x "$TEST_DIR/nft"

cat > "$TEST_DIR/test.sh" <<'EOF'
#!/bin/sh
set -eu
. "$1"
NFT_FAILURE_TRACKER=''
NFT_PREVIOUS_TABLE_SNAPSHOT="$2"
NFT_PREVIOUS_TUN_FORWARD=true
NFT_ROLLBACK_TABLE_HANDLE=17
PROXY_MODE=tproxy
NFT_CALLS="$3"
msg() { :; }
warn() { :; }
teardown_nft_tun_forward_rules() { :; }
apply_nft_tun_forward_rules() { printf 'forward-rules-restored-in-%s\n' "$PROXY_MODE" >> "$NFT_CALLS"; }
TABLE_TPROXY=100 TABLE_TUN_UDP=101 PREF_TPROXY=1000 PREF_TUN_UDP=1001
MARK_TPROXY=0x1 MARK_TUN_UDP=0x3
ip() { printf 'ip %s\n' "$*" >> "$NFT_CALLS"; }
export NFT_CALLS
if rollback_nft_rules '' true; then
  printf '%s\n' 'Rollback should report the failed rebuild.' >&2
  exit 1
fi
EOF

printf '%s\n' 'table inet clash { }' > "$TEST_DIR/previous.nft"
printf '%s\n' '101|local' '101|rule' > "$TEST_DIR/previous.nft.routes"
if PATH="$TEST_DIR:$PATH" sh "$TEST_DIR/test.sh" "$TEST_DIR/rollback.sh" "$TEST_DIR/previous.nft" "$TEST_DIR/nft-calls"; then :; fi
grep -F -q 'delete table inet handle 17' "$TEST_DIR/nft-calls"
grep -F -q 'table inet clash { }' "$TEST_DIR/nft-calls"
grep -F -q 'forward-rules-restored-in-mixed' "$TEST_DIR/nft-calls"
grep -Fxq 'ip -4 route replace local default dev lo table 101' "$TEST_DIR/nft-calls"
grep -Fxq 'ip -4 rule add pref 1001 fwmark 0x3 table 101' "$TEST_DIR/nft-calls"
[ ! -e "$TEST_DIR/previous.nft" ] || { printf '%s\n' 'Rollback snapshot was not cleaned.' >&2; exit 1; }
[ ! -e "$TEST_DIR/previous.nft.routes" ]

# Exercise the real route snapshot/restore on every mode without touching
# the host network. Keep a foreign route and rule as negative controls.
sed -n \
    -e '/^TUN_RESTART_GUARD_PROTOCOL=/p' -e '/^TUN_FAIL_CLOSED_METRIC=/p' \
    -e '/^restart_tun_guard_tables() {/,/^}/p' -e '/^tun_guard_tables() {/,/^}/p' -e '/^tun_fail_closed_guard_present() {/,/^}/p' -e '/^ensure_tun_fail_closed_guard() {/,/^}/p' \
    -e '/^snapshot_nft_policy_routes() (/,/^)/p' \
    -e '/^restore_nft_policy_routes() {/,/^}/p' \
    -e '/^setup_routing_rules() {/,/^}/p' \
    -e '/^teardown_routing_rules() {/,/^}/p' \
    -e '/^policy_rule_exists() {/,/^}/p' "$RULES_SCRIPT" > "$TEST_DIR/routing"
unshare -Urn sh -eu -c '
    w=$1
    . "$w/routing"
    TABLE_TPROXY=100 TABLE_TUN_UDP=101 PREF_TPROXY=1000 PREF_TUN_UDP=1001
    MARK_TPROXY=0x1 MARK_TUN_UDP=0x3
    msg() { :; }
    ip() {
        if [ "$*" = "-4 route show table 100" ] && [ "${TEST_FAIL_ROUTE_READ:-false}" = true ]; then
            printf "%s\n" "RTNETLINK answers: Input/output error" >&2
            return 2
        fi
        if [ "$*" = "-4 rule show" ] && [ "${TEST_FAIL_RULE_READ:-false}" = true ]; then
            return 2
        fi
        if [ "$*" = "-4 route replace local default dev lo table 100" ] &&
            [ "${TEST_FAIL_ROUTE_RESTORE:-false}" = true ]; then
            return 2
        fi
        command ip "$@"
    }
    [ -z "$(snapshot_nft_policy_routes)" ]
    PROXY_MODE=tproxy
    setup_routing_rules
    if TEST_FAIL_ROUTE_READ=true snapshot_nft_policy_routes > "$w/failed-routes"; then
        echo "A failed route read produced a usable rollback snapshot" >&2; exit 1
    fi
    if TEST_FAIL_RULE_READ=true snapshot_nft_policy_routes > "$w/failed-rules"; then
        echo "A failed policy rule read produced a usable rollback snapshot" >&2; exit 1
    fi
    snapshot_nft_policy_routes > "$w/healthy"
    grep -Fxq "100|local" "$w/healthy"
    grep -Fxq "100|rule" "$w/healthy"
    ip -4 route add local default dev lo table 101
    ip -4 rule add pref 1001 fwmark 0x3 table 101
    snapshot_nft_policy_routes > "$w/both-tables"
    teardown_routing_rules
    if TEST_FAIL_ROUTE_RESTORE=true restore_nft_policy_routes "$w/both-tables"; then
        echo "Route restore reported success despite a failed route" >&2; exit 1
    fi
    if policy_rule_exists 0x1 100 1000; then
        echo "Restore installed the TPROXY mark rule without its route" >&2; exit 1
    fi
    policy_rule_exists 0x3 101 1001
    ip -4 route show table 101 | grep -q "^local default dev lo"
    teardown_routing_rules
    restore_nft_policy_routes "$w/both-tables"
    snapshot_nft_policy_routes | cmp "$w/both-tables" -
    teardown_routing_rules
    ip link add clash-tun type dummy
    ip link set clash-tun up
    ip -4 route add blackhole 192.0.2.0/24 table 101
    ip -4 route add unreachable default table 101 metric 42760
    ip -4 rule add pref 900 fwmark 0x9 table 101
    for mode in redirect_tproxy tproxy mixed tun redirect_tun; do
        PROXY_MODE=$mode
        setup_routing_rules
        ip -4 route add unreachable default table 100 metric 42760 proto "$TUN_RESTART_GUARD_PROTOCOL"
        snapshot_nft_policy_routes > "$w/before"
        grep -Fxq "100|guard" "$w/before"
        ! grep -Fxq "101|guard" "$w/before"
        ip -4 rule show > "$w/rules-before"
        ip -4 route show table all > "$w/routes-before"
        PROXY_MODE=tun
        teardown_routing_rules
        restore_nft_policy_routes "$w/before"
        ip -4 rule show > "$w/rules-after"
        ip -4 route show table all > "$w/routes-after"
        cmp "$w/rules-before" "$w/rules-after"
        sort "$w/routes-before" > "$w/routes-sorted-before"
        sort "$w/routes-after" > "$w/routes-sorted-after"
        cmp "$w/routes-sorted-before" "$w/routes-sorted-after"
        grep -q "blackhole 192.0.2.0/24" "$w/routes-after"
        grep -q "^900:" "$w/rules-after"
        ip -4 route del unreachable default table 100 metric 42760 proto "$TUN_RESTART_GUARD_PROTOCOL"
        printf "Rollback routing parity: %s\n" "$mode"
    done
    teardown_routing_rules
    . "$w/rollback.sh"
    msg() { :; }
    warn() { :; }
    teardown_nft_tun_forward_rules() { :; }
    ip link add auditwan type dummy
    ip addr add 198.51.100.1/24 dev auditwan
    ip link set auditwan up
    rollback_routes="$w/previous-policy.nft"
    for rollback_mode in full delta; do
        command nft add table inet clash
        NFT_PREVIOUS_TABLE_SNAPSHOT="$rollback_routes"
        NFT_PREVIOUS_TUN_FORWARD=false
        NFT_PREVIOUS_DELTA_GENERATION=""
        if [ "$rollback_mode" = full ]; then
            NFT_ROLLBACK_TABLE_HANDLE=$(command nft -a -t list table inet clash | read_nft_clash_table_handle)
            printf "%s\n" "add table inet clash" > "$rollback_routes"
        else
            : > "$rollback_routes"
            NFT_PREVIOUS_DELTA_GENERATION=123
            grouped_nft_generation() { echo 123; }
        fi
        printf "%s\n" "100|local" "101|local" "100|rule" "101|rule" > "$rollback_routes.routes"
        if TEST_FAIL_ROUTE_RESTORE=true rollback_nft_rules "" true; then exit 1; fi
        [ -s "$rollback_routes.routes" ]
        if ! command nft list chain inet clash routing_rollback_guard > "$w/guard"; then
            echo "Failed policy rollback left mark 1 without an egress guard ($rollback_mode)" >&2; exit 1
        fi
        grep -q "meta mark 0x00000001.*drop" "$w/guard"
        if grep -q "meta mark 0x00000003" "$w/guard"; then exit 1; fi
        ping -m 1 -c 1 -W 1 198.51.100.2 >/dev/null 2>&1 || :
        command nft list chain inet clash routing_rollback_guard |
            grep -Eq "meta mark 0x00000001.*counter packets [1-9][0-9]* .*drop"
        policy_rule_exists 0x3 101 1001
        if [ "$rollback_mode" = full ]; then
            teardown_routing_rules
            NFT_PREVIOUS_TABLE_SNAPSHOT="$rollback_routes"
            NFT_ROLLBACK_TABLE_HANDLE=$(command nft -a -t list table inet clash | read_nft_clash_table_handle)
            if rollback_nft_rules "" true; then exit 1; fi
            policy_rule_exists 0x1 100 1000
            policy_rule_exists 0x3 101 1001
            if command nft list chain inet clash routing_rollback_guard 2>/dev/null; then exit 1; fi
        fi
        command nft delete table inet clash
        teardown_routing_rules
    done
    command nft add table inet clash
    command nft add chain inet clash mark_path "{ type route hook output priority mangle; policy accept; }"
    command nft add rule inet clash mark_path ip daddr 198.51.100.2 meta mark set 1
    command nft -a -t list table inet clash > "$w/active-delta"
    delta_handle=$(sed -n "s/^table inet clash { # handle //p" "$w/active-delta")
    [ -n "$delta_handle" ]
    grouped_nft_generation() { echo 124; }
    printf "%s\n" "add chain inet clash stale_reverse_batch" > "$rollback_routes"
    printf "%s\n" "100|local" "100|rule" > "$rollback_routes.routes"
    NFT_PREVIOUS_TABLE_SNAPSHOT="$rollback_routes"
    NFT_PREVIOUS_DELTA_GENERATION=123
    NFT_ROLLBACK_TABLE_HANDLE="$delta_handle"
    if rollback_nft_rules "" true; then exit 1; fi
    command nft -a -t list table inet clash | cmp "$w/active-delta" -
    if ! command nft list table inet asclash_delta_rollback_guard >/dev/null; then
        echo "A changed nft generation left marked egress unprotected" >&2; exit 1
    fi
    ping -m 1 -c 1 -W 1 198.51.100.2 >/dev/null 2>&1 || :
    command nft list chain inet asclash_delta_rollback_guard routing_rollback_guard |
        grep -Eq "meta mark 0x00000001.*counter packets [1-9][0-9]* .*drop"
    remove_nft_delta_rollback_guard
    command nft delete table inet clash
    command nft add table inet clash
    command nft add chain inet clash foreign_chain
    command nft -a -t list table inet clash > "$w/replacement"
    NFT_PREVIOUS_TABLE_SNAPSHOT="$rollback_routes"
    NFT_PREVIOUS_DELTA_GENERATION=123
    NFT_ROLLBACK_TABLE_HANDLE="$delta_handle"
    if rollback_nft_rules "" true; then exit 1; fi
    command nft -a -t list table inet clash | cmp "$w/replacement" -
    if command nft list table inet asclash_delta_rollback_guard 2>/dev/null; then exit 1; fi
    command nft delete table inet clash
    command nft add table inet clash
    command nft add chain inet clash mark_path "{ type route hook output priority mangle; policy accept; }"
    command nft add rule inet clash mark_path ip daddr 198.51.100.2 meta mark set 1
    command nft -a -t list table inet clash > "$w/full-candidate"
    full_handle=$(read_nft_clash_table_handle < "$w/full-candidate")
    printf "%s\n" "add table inet clash" "delete chain inet clash nonexistent_for_test" > "$rollback_routes"
    NFT_PREVIOUS_TABLE_SNAPSHOT="$rollback_routes"
    NFT_ROLLBACK_TABLE_HANDLE="$full_handle"
    if rollback_nft_rules "" true 2>"$w/full-rejection"; then exit 1; fi
    grep -q nonexistent_for_test "$w/full-rejection"
    command nft -a -t list table inet clash | cmp "$w/full-candidate" -
    [ -s "$rollback_routes" ] && [ -s "$rollback_routes.routes" ]
    if ! command nft list table inet asclash_delta_rollback_guard >/dev/null; then
        echo "Rejected full rollback left its active candidate unprotected" >&2; exit 1
    fi
    ping -m 1 -c 1 -W 1 198.51.100.2 >/dev/null 2>&1 || :
    command nft list chain inet asclash_delta_rollback_guard routing_rollback_guard |
        grep -Eq "meta mark 0x00000001.*counter packets [1-9][0-9]* .*drop"
    remove_nft_delta_rollback_guard
    command nft add table inet fw4
    command nft add chain inet fw4 rollback_control
    teardown_nft_tun_forward_rules() {
        # Replace the candidate after rollback starts but before it submits.
        command nft delete table inet clash
        command nft add table inet clash
        command nft add chain inet clash foreign_chain
        command nft -a -t list table inet clash > "$w/full-replacement"
        nft delete chain inet fw4 rollback_control
    }
    printf "%s\n" "add table inet clash" "add chain inet clash previous_owned" > "$rollback_routes"
    NFT_PREVIOUS_TABLE_SNAPSHOT="$rollback_routes"
    NFT_ROLLBACK_TABLE_HANDLE="$full_handle"
    if rollback_nft_rules "" true 2>"$w/full-rejection"; then exit 1; fi
    if ! command nft -a -t list table inet clash | cmp "$w/full-replacement" -; then
        echo "Full rollback replaced a table it no longer owns" >&2; exit 1
    fi
    [ -s "$rollback_routes" ] && [ -s "$rollback_routes.routes" ]
    command nft list chain inet fw4 rollback_control >/dev/null
    if command nft list table inet asclash_delta_rollback_guard 2>/dev/null; then exit 1; fi
    NFT_PREVIOUS_TABLE_SNAPSHOT="$rollback_routes"
    warn() { printf "%s\n" "$*" >&2; }
    if rollback_nft_rules "" true 2>"$w/no-handle"; then exit 1; fi
    grep -q "Could not identify the active nftables table" "$w/no-handle"
    command nft -a -t list table inet clash | cmp "$w/full-replacement" -
    command nft list chain inet fw4 rollback_control >/dev/null
    command nft delete table inet clash
    command nft add table inet clash
    command nft add set inet clash direct_subnets "{ type ipv4_addr; flags interval; }"
    stage="$w/.nft-rebuild.race"
    mkdir "$stage"
    printf "%s\n" "add element inet clash direct_subnets { 192.0.2.0/24 }" > "$stage/delta"
    printf "%s\n" "flush set inet clash direct_subnets" \
        "add element inet clash direct_subnets { 198.51.100.0/24 }" > "$stage/delta-reverse"
    stage_nft_delta_rollback_chain "$stage"
    command nft -f "$stage/delta"
    NFT_ROLLBACK_TABLE_HANDLE=$(command nft -a -t list table inet clash | read_nft_clash_table_handle)
    NFT_PREVIOUS_TABLE_SNAPSHOT="$stage/delta-reverse"
    NFT_PREVIOUS_DELTA_GENERATION=123
    grouped_nft_generation() {
        # Replace the table after reading the expected generation.
        command nft delete table inet clash
        command nft add table inet clash
        command nft add set inet clash direct_subnets "{ type ipv4_addr; flags interval; }"
        command nft add element inet clash direct_subnets "{ 203.0.113.0/24 }"
        command nft -a -t list table inet clash > "$w/delta-replacement"
        echo 123
    }
    if rollback_nft_rules "" false 2>"$w/delta-race"; then exit 1; fi
    grep -Fq -f "$stage/delta-rollback-chain" "$w/delta-race"
    command nft -a -t list table inet clash | cmp "$w/delta-replacement" -
    command nft list set inet clash direct_subnets | grep -Fq "203.0.113.0/24"
    [ -s "$stage/delta-reverse" ]
' sh "$TEST_DIR"
printf '%s\n' 'nftables rollback snapshot tests passed.'

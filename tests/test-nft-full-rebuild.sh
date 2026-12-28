#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/state"
sed '/^case "$1" in$/,$d' "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" |
    sed -e "s@/tmp/clash@$work/state@g" -e "s@/var/run/asclash-rules.flock@$work/state/operation.flock@g" \
        -e "s@/opt/clash/direct-subnets-cache.json@$work/state/direct-subnets-cache.json@g" \
        -e "s@/opt/clash/lib/grouped-go@$work/bin@g" \
        -e "s@/opt/clash/lib/asclash-dns-listener.sh@$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh@g" > "$work/functions"
"${GO_BIN:-go}" build -o "$work/bin/cidr-intersect" \
    "$root/luci-app-asclash/src/cidr-intersect/cidr-prepare.go" \
    "$root/luci-app-asclash/src/cidr-intersect/nft-generation_linux.go" \
    "$root/luci-app-asclash/src/cidr-intersect/nft-set-elements_linux.go"
cat > "$work/bin/nft" <<'EOF'
#!/bin/sh
batch=""
case "$*" in
    "-s list set inet clash wan_intercept_exclusions")
        [ "${FAIL_WAN_READ:-}" != set ] || exit 1
        ;;
    "-s list chain inet clash dns_wan_guard"|"-a -s list chain inet clash dns_wan_guard")
        [ "${FAIL_WAN_READ:-}" != chain ] || exit 1
        ;;
    "-f "*) batch="$2" ;;
    *" -e "*|" -e "*|"-e "*) echo "Unexpected nft transaction echo" >&2; exit 1 ;;
esac
if [ "${batch##*/}" = transaction ]; then
    if grep -Eq '^(add|create) table inet clash$' "$batch" &&
       grep -Eq '^add element inet clash (direct_subnets|proxy_servers|fakeip_whitelist|fp_[0-9a-f]+) ' "$batch"; then
        echo "Full rebuild submitted standalone additions to an ASClash set" >&2
        exit 1
    fi
    if [ "${INTERRUPT_AFTER_COMMIT:-false}" = true ]; then
        "$REAL_NFT" "$@" || exit $?
        exit 143
    fi
    if [ "${FAIL_NFT_COMMIT:-false}" = true ] ||
       { [ -n "${FAIL_NFT_COMMIT_ONCE:-}" ] && [ ! -e "$FAIL_NFT_COMMIT_ONCE" ] &&
         touch "$FAIL_NFT_COMMIT_ONCE"; }; then
        { cat "$batch"; printf '%s\n' 'delete chain inet clash chain_that_does_not_exist'; } |
            "$REAL_NFT" -f -
        exit $?
    fi
fi
exec "$REAL_NFT" "$@"
EOF
chmod +x "$work/bin/nft"
REAL_NFT=${NFT_BIN:-$(command -v nft)}
export REAL_NFT
export ASCLASH_TEST_HELPERS="$root/tests/helpers"
PATH="$work/bin:$PATH" unshare -Urn sh -eu -c '
    w=$1
    . "$w/functions"
    ASCLASH_PROFILE_FILE=""
    load_all_settings_once() { :; }
    msg() { :; }
    warn() { :; }
    prepare_device_bypass() { return 0; }
    get_included_interfaces() { printf "br-lan\n"; }
    get_wan_interface() { printf "pppoe-wan\n"; }
    # This fixture has no LAN reassignment. Isolate nft read failures from netifd.
    wan_snapshot_lan() { return 0; }
    uci() {
        case "$*" in
            "-q get dhcp.@dnsmasq[0].port")
                [ "${fail_port_read:-false}" = false ] || return 1
                printf "53\n"
                ;;
            "-q show dhcp.@dnsmasq[0]")
                printf "%s\n" "dhcp.cfg0001=dnsmasq" "dhcp.cfg0001.port=53"
                ;;
            *) printf "53\n" ;;
        esac
    }
    MODE=explicit GROUPED_FAKEIP_PORT_RULES_ENABLED=true GROUPED_FAKEIP_PORT_RULES_DRY_RUN=false
    FAKE_IP_FILTER_MODE=whitelist
    : > "$FAKEIP_WHITELIST_IPS_FILE"
    FORCE_DNS_REDIRECT=true REDIRECT_PORT=17893 TPROXY_PORT=7894 BLOCK_QUIC=true
    printf "set_0123456789ab|tcp|443|proxy\n" > "$w/state/fakeip_port_groups"
    printf "203.0.113.0/24\n" > "$w/state/fakeip_port_group_set_0123456789ab.cidr"
    printf "original\n" > "$GROUPED_FAKEIP_DIGEST_FILE"
    command nft add table inet fw4
    command nft add chain inet fw4 input
    command nft add chain inet fw4 forward
    PROXY_MODE=mixed
    # Exercise empty sets, overlapping intervals and multiple netlink messages.
    command nft add table inet clash
    command nft add set inet clash direct_subnets "{ type ipv4_addr; flags interval; auto-merge; }"
    command nft add set inet clash proxy_servers "{ type ipv4_addr; flags interval; auto-merge; }"
    command nft add element inet clash direct_subnets "{ 198.18.0.0/15 }"
    command nft add element inet clash proxy_servers "{ 192.0.2.1 }"
    batch_generation=$("$w/bin/cidr-intersect" nft-generation)
    {
        printf "%s\n" "set direct_subnets"
        awk "BEGIN { for (i=0; i<1024; i++) printf \"%.0f %.0f\\n\", 3323068416+i*4, 3323068417+i*4 }"
        printf "%s\n" "4294967295 4294967295" "set proxy_servers"
    } | "$w/bin/cidr-intersect" apply-nft-set-update "$batch_generation"
    command nft list set inet clash direct_subnets | grep -Fq "198.18.15.252"
    command nft list set inet clash direct_subnets | grep -Fq "255.255.255.255"
    if command nft list set inet clash proxy_servers | grep -q "elements"; then exit 1; fi
    batch_generation=$("$w/bin/cidr-intersect" nft-generation)
    if printf "%s\n" "set direct_subnets" "set fakeip_whitelist" |
        "$w/bin/cidr-intersect" apply-nft-set-update "$batch_generation" 2>"$w/batch-rejected"; then
        echo "Invalid set update committed despite a missing set" >&2; exit 1
    fi
    grep -Fq "nft set transaction rejected" "$w/batch-rejected"
    command nft list set inet clash direct_subnets | grep -Fq "255.255.255.255"
    command nft delete table inet clash
    for current in absent present; do
        if [ "$current" = present ]; then
            apply_nft_rules_impl "" "" ""
        fi
        command nft -a -s list table inet fw4 > "$w/fw4-before-clash-race"
        (
            profile_run() {
                local step="$1"
                shift
                if [ "$step" = firewall_nft_commit ]; then
                    if [ "$current" = present ]; then command nft delete table inet clash; fi
                    command nft add table inet clash
                    command nft add chain inet clash foreign_chain
                    command nft -a -s list table inet clash > "$w/live-clash-race"
                fi
                "$@"
            }
            if apply_nft_rules_impl "" "" "" 2>"$w/clash-race-error"; then
                echo "Full rebuild overwrote a concurrent table with initial state $current" >&2; exit 1
            fi
            command nft -a -s list table inet clash | cmp "$w/live-clash-race" -
            command nft -a -s list table inet fw4 | cmp "$w/fw4-before-clash-race" -
        )
        command nft delete table inet clash
    done
    # The real staged rebuild must accept ifname set references as expressions.
    # Test both ingress paths and the exclude-mode output path.
    (
        FORCE_DNS_REDIRECT=true AUTO_DETECT_WAN=true EXCLUDED_INTERFACES=guest-excluded
        force_dns_confirmed_lan_device() { return 1; }
        unshare -n sleep 30 & peer=$!
        trap "kill $peer 2>/dev/null || :; wait $peer 2>/dev/null || :" EXIT
        ip link add wan-primary type dummy
        ip link add wan-standby type veth peer name standby-peer
        ip link set standby-peer netns "$peer"
        ip addr add 192.0.2.1/24 dev wan-standby
        ip link set wan-primary up
        ip link set wan-standby up
        nsenter -t "$peer" -n ip addr add 192.0.2.2/24 dev standby-peer
        nsenter -t "$peer" -n ip link set standby-peer up
        nsenter -t "$peer" -n ip route add default via 192.0.2.1
        ip route add default dev wan-primary metric 10
        ip route add default dev wan-standby metric 200
        for MODE in explicit exclude; do
            apply_nft_rules_impl "" "" ""
            command nft -s list chain inet clash mangle | grep -Fq "iifname @wan_intercept_exclusions return"
            command nft -s list set inet clash wan_intercept_exclusions > "$w/wan"
            grep -Fq "\"wan-primary\"" "$w/wan"
            grep -Fq "\"wan-standby\"" "$w/wan"
        done
        command nft -s list chain inet clash output | grep -Fq "oifname @wan_intercept_exclusions return"
        grep -F "add set inet clash wan_intercept_exclusions" "$NFT_PREVIOUS_TABLE_SNAPSHOT" > "$w/wan-rollback"
        grep -Fq "\"wan-primary\"" "$w/wan-rollback"
        grep -Fq "\"wan-standby\"" "$w/wan-rollback"
        unshare -n "$REAL_NFT" -c -f "$NFT_PREVIOUS_TABLE_SNAPSHOT"

        # A successful full rebuild must keep known uplinks until their role is resolved.
        ip route del default dev wan-standby metric 200
        command nft -s list table inet clash > "$w/wan-active"
        for object in set chain; do
            read_rc=0
            FAIL_WAN_READ="$object" refresh_wan_exclusions_unlocked || read_rc=$?
            if [ "$read_rc" -ne 1 ]; then
                echo "Expected a read failure for WAN $object, got $read_rc" >&2
                exit 1
            fi
            if FAIL_WAN_READ="$object" apply_nft_rules_impl "" "" ""; then
                echo "Rebuilt firewall after losing access to the live WAN $object" >&2
                exit 1
            fi
            command nft -s list table inet clash > "$w/wan-after-read-failure"
            cmp "$w/wan-active" "$w/wan-after-read-failure"
        done
        apply_nft_rules_impl "" "" ""
        if ! command nft -s list set inet clash wan_intercept_exclusions | grep -Fq "\"wan-standby\""; then
            echo "Full rebuild dropped the known standby WAN while its default route was absent" >&2
            exit 1
        fi
        command nft add table inet fixture
        command nft add chain inet fixture ingress "{ type filter hook prerouting priority -151; policy accept; }"
        command nft add rule inet fixture ingress iifname wan-standby udp dport 8443 counter
        send_standby_probe() {
            nsenter -t "$peer" -n python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b\"ASClash\", (\"198.19.0.16\", 8443))"
            for attempt in 1 2 3 4 5; do
                if command nft list chain inet fixture ingress | grep -Fq "counter packets $1 bytes"; then
                    return 0
                fi
                sleep 0.1
            done
            return 1
        }
        send_standby_probe 1
        command nft list chain inet clash CLASH_MARK | grep -Eq "counter packets 0 .*asclash-full-udp"
        force_dns_confirmed_lan_device() { printf "%s\n" wan-standby; }
        apply_nft_rules_impl "" "" ""
        if command nft -s list set inet clash wan_intercept_exclusions | grep -Fq "\"wan-standby\""; then
            echo "Full rebuild retained a WAN exclusion after the interface became LAN" >&2
            exit 1
        fi
        send_standby_probe 2
        command nft list chain inet clash CLASH_MARK | grep -Eq "counter packets 1 .*asclash-full-udp"
        command nft delete table inet fixture
        command nft delete table inet clash
        ip link del wan-primary
        ip link del wan-standby
    )
    repair_forward_rules
    ! command nft list table inet fw4 | grep -q asclash-fwd
    command nft add table inet clash
    if repair_forward_rules; then echo "unrecognized live policy accepted" >&2; exit 1; fi
    command nft delete table inet clash
    apply_nft_rules_impl "" 198.18.0.0/15 whitelist
    for transport in udp tcp; do
        command nft list chain inet clash dns_redirect |
            grep -q "iifname \"lo\".*$transport dport 53.*return"
    done
    command nft -s list table inet clash > "$w/before-port-error"
    if fail_port_read=true apply_nft_rules_impl "" 198.18.0.0/15 whitelist; then
        echo "Rebuilt firewall with an unreadable dnsmasq port" >&2
        exit 1
    fi
    command nft -s list table inet clash > "$w/after-port-error"
    cmp "$w/before-port-error" "$w/after-port-error"
    # A provider can populate the initially empty set without a full rebuild.
    [ ! -s "$FAKEIP_WHITELIST_IPS_FILE" ]
    for chain in CLASH_MARK output; do
        [ "$(command nft list chain inet clash "$chain" | grep -c "@fakeip_whitelist")" -eq 2 ]
    done
    [ ! -e "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE" ]
    command nft add element inet clash fp_0123456789ab "{ 192.0.2.99 }"
    if publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"; then
        echo "Confirmed grouped rebuild after live elements changed" >&2
        exit 1
    fi
    [ ! -e "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE" ]
    command nft delete element inet clash fp_0123456789ab "{ 192.0.2.99 }"
    for name in direct_subnets proxy_servers; do
        command nft add element inet clash "$name" "{ 192.0.2.99 }"
        if publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"; then
            echo "Confirmed rebuild with unexpected elements in $name" >&2
            exit 1
        fi
        [ ! -e "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE" ]
        command nft delete element inet clash "$name" "{ 192.0.2.99 }"
    done
    move_grouped_jump_first() {
        jump_handle=$(command nft -a list chain inet clash CLASH_MARK |
            sed -n "/jump CLASH_GROUPED/s/.*# handle //p")
        command nft delete rule inet clash CLASH_MARK handle "$jump_handle"
        command nft insert rule inet clash CLASH_MARK jump CLASH_GROUPED
    }
    move_grouped_jump_first
    if publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"; then
        echo "Confirmed a reordered grouped jump before the first readback" >&2
        exit 1
    fi
    [ ! -e "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE" ]
    rm -rf "$NFT_REBUILD_PENDING"
    apply_nft_rules_impl "" 198.18.0.0/15 whitelist
    for chain in CLASH_MARK output; do
        bypass_handle=$(command nft -a list chain inet clash "$chain" |
            sed -n "/ip daddr @direct_subnets return/s/.*# handle //p")
        command nft replace rule inet clash "$chain" handle "$bypass_handle" ip daddr 192.0.2.99 return
        if publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"; then
            echo "Confirmed a changed $chain bypass expression before first readback" >&2
            exit 1
        fi
        [ ! -e "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE" ]
        rm -rf "$NFT_REBUILD_PENDING"
        apply_nft_rules_impl "" 198.18.0.0/15 whitelist
    done
    cp "$NFT_REBUILD_PENDING/expected-direct" "$w/expected-direct.original"
    printf "%s\n" "192.0.2.99" > "$NFT_REBUILD_PENDING/expected-direct"
    if publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"; then
        echo "Confirmed a rebuild with mismatched staged DIRECT contents" >&2
        exit 1
    fi
    mv "$w/expected-direct.original" "$NFT_REBUILD_PENDING/expected-direct"
    command nft add table inet concurrent_change
    if publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"; then
        echo "Confirmed a rebuild across an unrelated concurrent nft transaction" >&2
        exit 1
    fi
    command nft delete table inet concurrent_change
    rm -rf "$NFT_REBUILD_PENDING"
    apply_nft_rules_impl "" 198.18.0.0/15 whitelist
    publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"
    rm -rf "$NFT_REBUILD_PENDING"
    [ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = original ]
    mkdir "$w/compact-refresh"
    cp "$w/state/fakeip_port_groups.nft" "$w/compact-refresh/next"
    capture_live_grouped_evidence "$w/compact-refresh/clash-before"
    grep -Fq set_digests "$w/compact-refresh/clash-before"
    capture_live_grouped_evidence "$w/compact-refresh/live-policy"
    cmp "$w/compact-refresh/clash-before" "$w/compact-refresh/live-policy"
    command nft -a -s -t list table inet clash > "$w/compact-refresh/metadata.text"
    verify_grouped_refresh_snapshot "$w/compact-refresh" "$w/compact-refresh/metadata.text"
    command nft add element inet clash proxy_servers "{ 192.0.2.99 }"
    capture_live_grouped_evidence "$w/compact-refresh/live-policy"
    if verify_grouped_refresh_snapshot "$w/compact-refresh" "$w/compact-refresh/metadata.text"; then
        echo "Confirmed refresh after bypass set contents changed" >&2
        exit 1
    fi
    command nft delete element inet clash proxy_servers "{ 192.0.2.99 }"
    verify_unchanged_grouped_policy
    for hook_chain in output_route mangle_prerouting dnat_prerouting; do
        command nft "add chain inet clash $hook_chain { policy drop; }"
        if verify_unchanged_grouped_policy; then
            echo "Accepted changed $hook_chain policy with identical rules" >&2
            exit 1
        fi
        command nft "add chain inet clash $hook_chain { policy accept; }"
    done
    verify_unchanged_grouped_policy
    command nft insert rule inet clash mangle return comment audit_bypass
    if verify_unchanged_grouped_policy; then
        echo "Accepted new mangle bypass after confirmation" >&2
        exit 1
    fi
    bypass_handle=$(command nft -a list chain inet clash mangle |
        sed -n "/audit_bypass/s/.*# handle //p")
    command nft delete rule inet clash mangle handle "$bypass_handle"
    (
        # Keep the grouped chain and sets intact, but move its jump ahead of bypass.
        move_grouped_jump_first
        if verify_unchanged_grouped_policy; then
            echo "Accepted a grouped jump moved ahead of bypass rules" >&2
            exit 1
        fi
    )
    # Restore the canonical parent chain for subsequent checks.
    apply_nft_rules_impl "" 198.18.0.0/15 whitelist
    publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"
    rm -rf "$NFT_REBUILD_PENDING"
    verify_live_fakeip_whitelist
    command nft add element inet clash fakeip_whitelist "{ 0.0.0.0, 255.255.255.255 }"
    if verify_live_fakeip_whitelist; then
        echo "Accepted unexpected boundary addresses in the whitelist" >&2
        exit 1
    fi
    printf "%s\n" 0.0.0.0 255.255.255.255 > "$FAKEIP_WHITELIST_IPS_FILE"
    verify_live_fakeip_whitelist
    command nft flush set inet clash fakeip_whitelist
    : > "$FAKEIP_WHITELIST_IPS_FILE"
    command nft add element inet clash fp_0123456789ab "{ 192.0.2.99 }"
    if verify_unchanged_grouped_policy; then exit 1; fi
    command nft delete element inet clash fp_0123456789ab "{ 192.0.2.99 }"
    validate_forward_state
    handle=$(command nft -a list chain inet fw4 forward |
        sed -n "s/.*oifname.*asclash-fwd.*# handle //p")
    command nft delete rule inet fw4 forward handle "$handle"
    if PROXY_MODE=tproxy validate_forward_state; then echo "incomplete TUN hooks accepted" >&2; exit 1; fi
    command nft add rule inet fw4 forward oifname clash-tun drop comment asclash-fwd
    if validate_forward_state; then echo "invalid TUN hook accepted" >&2; exit 1; fi
    command nft -s list table inet fw4 > "$w/partial-fw4"
    if FAIL_NFT_COMMIT=true repair_forward_rules; then
        echo "invalid TUN repair unexpectedly committed" >&2; exit 1
    fi
    command nft -s list table inet fw4 > "$w/failed-fw4"
    cmp "$w/partial-fw4" "$w/failed-fw4"
    PROXY_MODE=tproxy FAIL_NFT_COMMIT_ONCE="$w/retry-triggered" repair_forward_rules_after_reload
    [ -f "$w/retry-triggered" ]
    validate_forward_state
    command nft flush table inet fw4
    command nft add chain inet fw4 input
    command nft add chain inet fw4 forward
    command nft add rule inet fw4 forward ip daddr 192.0.2.1 accept comment foreign
    flock "$CLASH_RULES_UPDATE_LOCK" sh -c "touch \"\$1/fw4-lock-ready\"; for i in 1 2 3 4 5; do [ ! -e \"\$1/fw4-lock-release\" ] || exit 0; sleep 1; done" sh "$w" &
    holder=$!
    while [ ! -e "$w/fw4-lock-ready" ]; do command sleep 0.05; done
    (
        sleep() {
            # Collapse the initial lock wait and release only for the retry.
            if [ "$1" -eq 2 ]; then
                touch "$w/fw4-lock-release"
                while ! flock -n "$CLASH_RULES_UPDATE_LOCK" true; do command sleep 0.05; done
            fi
        }
        repair_forward_rules_after_reload
    )
    wait "$holder"
    [ -e "$w/fw4-lock-release" ]
    validate_forward_state
    repair_forward_rules
    [ "$(command nft list table inet fw4 | grep -c asclash-fwd)" -eq 3 ]
    command nft list chain inet fw4 forward | grep -q foreign
    command nft add chain inet clash rollback_verification
    command nft add rule inet clash rollback_verification tcp dport "{ 443, 8443 }" \
        counter packets 17 bytes 256 comment rollback-fixture
    command nft add element inet clash proxy_servers \
        "{ 0.0.0.0, 198.51.100.1-198.51.100.13, 203.0.113.0/24, 255.255.255.255 }"
    command nft -s list table inet clash > "$w/before"
    command nft -s list table inet fw4 > "$w/fw4-before"
    printf "replacement\n" > "$GROUPED_FAKEIP_DIGEST_FILE"
    printf "original-plain\n" > "$FAKEIP_WHITELIST_DIGEST_FILE"
    PROXY_MODE=redirect_tproxy
    for available in 1 20480 262144; do
        rm -f "$w/rebuild-snapshot-read"
        printf "MemAvailable: %s kB\n" "$available" > "$w/rebuild-meminfo"
        rc=0
        (
            awk() {
                if [ "${4:-}" = /proc/meminfo ]; then
                    command awk "$1" "$2" "$3" "$w/rebuild-meminfo"
                else
                    command awk "$@"
                fi
            }
            profile_run() {
                if [ "$1" = firewall_nft_rollback_snapshot ]; then
                    : > "$w/rebuild-snapshot-read"
                    printf "MemAvailable: 1 kB\n" > "$w/rebuild-meminfo"
                fi
                shift
                "$@"
            }
            apply_nft_rules_impl "" 198.18.0.0/15 whitelist
        ) || rc=$?
        [ "$rc" -eq 75 ]
        if [ "$available" -eq 262144 ]; then
            [ -e "$w/rebuild-snapshot-read" ]
        else
            [ ! -e "$w/rebuild-snapshot-read" ]
        fi
        command nft -s list table inet clash | cmp - "$w/before"
        command nft -s list table inet fw4 | cmp - "$w/fw4-before"
        [ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = original ]
        [ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = original-plain ]
    done
    if (
        profile_run() {
            local stage="$1"
            shift
            "$@" || return $?
            if [ "$stage" = firewall_nft_rollback_snapshot ]; then
                command nft add chain inet clash snapshot_drift
            fi
        }
        apply_nft_rules_impl "" 198.18.0.0/15 whitelist
    ); then
        echo "Rebuild committed despite nftables generation drift" >&2; exit 1
    fi
    command nft delete chain inet clash snapshot_drift
    command nft -s list table inet clash | cmp - "$w/before"
    command nft -s list table inet fw4 | cmp - "$w/fw4-before"
    [ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = original-plain ]
    if FAIL_NFT_COMMIT=true apply_nft_rules_impl "" 198.18.0.0/15 whitelist; then
        echo "invalid transaction unexpectedly committed" >&2; exit 1
    fi
    command nft -s list table inet clash > "$w/after"
    command nft -s list table inet fw4 > "$w/fw4-after"
    cmp "$w/before" "$w/after"
    cmp "$w/fw4-before" "$w/fw4-after"
    [ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = original ]
    [ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = original-plain ]
    apply_nft_rules_impl "" 198.18.0.0/15 whitelist
    [ ! -e "$FAKEIP_WHITELIST_DIGEST_FILE" ]
    [ "$firewall_nft_result" = full ]
    [ -n "$NFT_ROLLBACK_TABLE_HANDLE" ]
    [ "$NFT_ROLLBACK_TABLE_HANDLE" = "$(command nft -a -s -t list table inet clash | read_nft_clash_table_handle)" ]
    command nft list chain inet clash tcp_redirect_prerouting | grep -q "redirect to :17893"
    command nft list chain inet clash CLASH_GROUPED | grep -q "@fp_0123456789ab"
    ! command nft list table inet fw4 | grep -q asclash-fwd
    rollback_nft_rules "" || :
    command nft list chain inet clash rollback_verification | grep -Fq "counter packets 17 bytes 256"
    command nft -s list table inet clash > "$w/after"
    command nft -s list table inet fw4 > "$w/fw4-after"
    cmp "$w/before" "$w/after"
    cmp "$w/fw4-before" "$w/fw4-after"
    [ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = original ]
    rm -rf "$NFT_REBUILD_PENDING"
    apply_nft_rules_impl "" 198.18.0.0/15 whitelist
    publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"
    [ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = replacement ]
    rm -rf "$NFT_REBUILD_PENDING"
    for mode in tproxy tun mixed redirect_tun redirect_tproxy; do
        PROXY_MODE=$mode
        apply_nft_rules_impl "" 198.18.0.0/15 whitelist
        command nft list chain inet clash CLASH_GROUPED | grep -q "@fp_0123456789ab"
        case "$mode" in
            tun|mixed|redirect_tun)
                [ "$(command nft list table inet fw4 | grep -c asclash-fwd)" -eq 3 ] ;;
            *)
                ! command nft list table inet fw4 | grep -q asclash-fwd ;;
        esac
        publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"
        rm -rf "$NFT_REBUILD_PENDING"
        printf "Full nftables rebuild: %s\n" "$mode"
    done
    # Both destinations match the grouped CIDR; only one is an explicit bypass.
    (
        unshare -n sleep 30 &
        peer=$!
        trap "kill $peer 2>/dev/null || :; wait $peer 2>/dev/null || :" EXIT
        ip link add br-lan type veth peer name audit-peer
        ip link set audit-peer netns "$peer"
        ip addr add 203.0.113.254/24 dev br-lan
        ip link set br-lan up
        nsenter -t "$peer" -n ip addr add 203.0.113.3/24 dev audit-peer
        nsenter -t "$peer" -n ip link set audit-peer up
        for target in 198.18.0.9 203.0.113.1 203.0.113.2; do
            nsenter -t "$peer" -n ip route add "$target/32" via 203.0.113.254
        done
        # A vendor classifier can run after mangle. Check both transports
        # before NAT in each mode, without needing a running proxy socket.
        for mode in tproxy tun mixed redirect_tun redirect_tproxy; do
            PROXY_MODE=$mode
            apply_nft_rules_impl "" 198.18.0.0/15 whitelist
            publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"
            rm -rf "$NFT_REBUILD_PENDING"
            command nft add chain inet clash audit_vendor "{ type filter hook prerouting priority -149; policy accept; }"
            command nft add rule inet clash audit_vendor ip daddr 198.18.0.9 meta mark set 0x1000
            command nft add chain inet clash audit_marks "{ type filter hook prerouting priority -140; policy accept; }"
            case "$mode" in tun|tproxy) udp=1 ;; *) udp=3 ;; esac
            command nft add rule inet clash audit_marks tcp dport 8443 meta mark 1 counter drop
            command nft add rule inet clash audit_marks udp dport 8443 meta mark "$udp" counter drop
            nsenter -t "$peer" -n python3 -c "
import socket
for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
    with socket.socket(type=kind) as sock:
        sock.setblocking(False)
        if kind == socket.SOCK_STREAM:
            sock.connect_ex((\"198.18.0.9\", 8443))
        else:
            sock.sendto(b\"probe\", (\"198.18.0.9\", 8443))
"
            for attempt in 1 2 3 4 5; do
                observed=$(command nft list chain inet clash audit_marks)
                [ "$(printf "%s\n" "$observed" | grep -c "counter packets 1 ")" = 2 ] && break
                sleep 0.1
            done
            [ "$(printf "%s\n" "$observed" | grep -c "counter packets 1 ")" = 2 ] || exit 1
        done
        for block_quic in true false true; do
            BLOCK_QUIC="$block_quic" apply_nft_rules_impl "" 198.18.0.0/15 whitelist
            publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"
            rm -rf "$NFT_REBUILD_PENDING"
            command nft add chain inet clash audit_quic "{ type filter hook prerouting priority -97; policy accept; }"
            command nft add rule inet clash audit_quic ip daddr 198.18.0.9 udp dport 443 meta mark "$MARK_TUN_UDP" counter
            printf quic | nsenter -t "$peer" -n nc -u -w 1 198.18.0.9 443 >/dev/null 2>&1 || :
            live=$(command nft list chain inet clash CLASH_MARK)
            observed=$(command nft list chain inet clash audit_quic)
            if [ "$block_quic" = true ]; then
                printf "%s\n" "$live" | grep -Eq "meta nfproto ipv4 udp dport 443 reject|udp dport 443 reject with icmp port-unreachable"
                printf "%s\n" "$observed" | grep -Fq "counter packets 0 bytes 0"
            else
                if printf "%s\n" "$live" | grep -Eq "udp dport 443 reject"; then exit 1; fi
                printf "%s\n" "$observed" | grep -Eq "counter packets [1-9][0-9]* "
            fi
        done
        echo "QUIC policy toggling blocks UDP/443 or passes it with the interception mark"
        mkdir "$w/direct-snapshot"
        printf "203.0.113.1/32\n" > "$w/direct-snapshot/direct-subnets"
        firewall_config_snapshot="$w/direct-snapshot" apply_nft_rules_impl "" 198.18.0.0/15 whitelist
        publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"
        rm -rf "$NFT_REBUILD_PENDING"
        command nft add chain inet clash audit_marks "{ type filter hook prerouting priority -97; policy accept; }"
        command nft add rule inet clash audit_marks ip daddr 203.0.113.1 tcp dport 443 meta mark 0 counter comment direct
        command nft add rule inet clash audit_marks ct original ip daddr 203.0.113.2 meta l4proto tcp meta mark 1 counter comment grouped
        for target in 203.0.113.1 203.0.113.2; do
            nsenter -t "$peer" -n nc -w 1 "$target" 443 </dev/null || :
        done
        for path in direct grouped; do
            command nft list chain inet clash audit_marks |
                grep -Eq "counter packets [1-9][0-9]* .*comment \"$path\""
        done
        echo "DIRECT takes precedence over grouped AND on incoming TCP"
    )
    command nft -s list table inet clash > "$w/direct-before"
    if (
        direct_subnet_elements() {
            printf "%s\n" "add element inet clash direct_subnets { 203.0.113.99 }"
            return 1
        }
        firewall_config_snapshot="$w/direct-snapshot" apply_nft_rules_impl "" 198.18.0.0/15 whitelist
    ); then
        echo "Partial DIRECT batch was accepted" >&2
        exit 1
    fi
    command nft -s list table inet clash > "$w/direct-after"
    cmp "$w/direct-before" "$w/direct-after"
    printf "192.0.2.0/24\n" > "$FAKEIP_WHITELIST_IPS_FILE"
    if (
        awk() {
            for file do :; done
            if [ "$file" = "$FAKEIP_WHITELIST_IPS_FILE" ]; then
                printf "%s\n" "add element inet clash fakeip_whitelist { 192.0.2.0/24 }"
                return 1
            fi
            command awk "$@"
        }
        apply_nft_rules_impl "" 198.18.0.0/15 whitelist
    ); then
        echo "Partial Fake-IP CIDR batch was accepted" >&2
        exit 1
    fi
    command nft -s list table inet clash > "$w/plain-after"
    cmp "$w/direct-before" "$w/plain-after"
    rm -f "$FAKEIP_WHITELIST_IPS_FILE"
    ip -4 rule add pref 777 fwmark 0x3 lookup 101
    ip -4 rule add pref 1001 fwmark 0x3/0xff lookup 101
    if policy_rule_exists 0x3 101 1001; then echo "foreign policy rule accepted" >&2; exit 1; fi
    ip -4 rule add pref 1001 fwmark 0x3 lookup 101
    policy_rule_exists 0x3 101 1001

    # A dry-run rebuild may reuse the rendered batch but cannot certify it.
    printf "complete\n" > "${GROUPED_FAKEIP_DIGEST_FILE}.complete.applied"
    GROUPED_FAKEIP_PORT_RULES_DRY_RUN=true
    apply_nft_rules_impl "" 198.18.0.0/15 whitelist
    publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"
    rm -rf "$NFT_REBUILD_PENDING"
    [ ! -e "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE" ]
    [ ! -e "${GROUPED_FAKEIP_DIGEST_FILE}.complete.applied" ]
    [ -s "$w/state/fakeip_port_groups.nft" ]
    ! command nft list chain inet clash CLASH_GROUPED | grep -q "ip daddr @fp_"
    GROUPED_FAKEIP_PORT_RULES_DRY_RUN=false

    printf "previous\n" > "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE"
    printf "complete\n" > "${GROUPED_FAKEIP_DIGEST_FILE}.complete.applied"
    rm -f "$w/state/fakeip_port_groups"
    apply_nft_rules_impl "" 198.18.0.0/15 whitelist
    publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"
    [ ! -e "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE" ]
    [ ! -e "${GROUPED_FAKEIP_DIGEST_FILE}.complete.applied" ]
    if command nft list chain inet clash CLASH_GROUPED | grep -q "ip daddr @fp_"; then
        echo "old grouped rules survived an empty rebuild" >&2
        exit 1
    fi
    command nft -j -s -t list table inet clash > "$w/empty-grouped.json"
    "$w/bin/cidr-intersect" verify-empty-grouped-policy < "$w/empty-grouped.json"
    command nft add rule inet clash CLASH_GROUPED counter
    command nft -j -s -t list table inet clash > "$w/empty-grouped.json"
    if "$w/bin/cidr-intersect" verify-empty-grouped-policy < "$w/empty-grouped.json"; then exit 1; fi
    printf "previous-plain\n" > "$FAKEIP_WHITELIST_DIGEST_FILE"
    PROXY_MODE=tproxy
    if INTERRUPT_AFTER_COMMIT=true apply_nft_rules_impl "" 198.18.0.0/15 whitelist; then
        echo "Interrupted transaction was reported as confirmed" >&2; exit 1
    fi
    [ ! -e "$FAKEIP_WHITELIST_DIGEST_FILE" ]
    if command nft list chain inet clash tcp_redirect_prerouting >/dev/null 2>&1; then
        echo "Simulated interruption did not commit the replacement" >&2; exit 1
    fi
    FAKE_IP_FILTER_MODE=blacklist
    apply_nft_rules_impl "" 198.18.0.0/15 blacklist
    command nft list chain inet clash CLASH_MARK | grep -Fq "ip daddr @proxy_servers return"
    command nft list chain inet clash output | grep -Fq "ip saddr @proxy_servers return"
    command nft list chain inet clash output | grep -Fq "ip daddr @proxy_servers return"
    ip link add audit-out type veth peer name audit-out-peer
    ip addr add 198.18.0.1/24 dev audit-out
    ip link set audit-out up
    ip link set audit-out-peer up
    command nft add chain inet clash audit_output "{ type filter hook output priority -97; policy accept; }"
    command nft add rule inet clash audit_output ip daddr 198.18.0.2 udp dport 55300 meta mark "$MARK_TPROXY" counter comment intercepted
    command nft add rule inet clash audit_output ip daddr 198.18.0.2 udp dport 55300 meta mark 0 counter comment bypassed
    printf x | nc -u -w 1 198.18.0.2 55300 >/dev/null 2>&1 || :
    command nft list chain inet clash audit_output | grep -Eq "counter packets [1-9][0-9]* .*comment \"intercepted\""
    command nft add element inet clash proxy_servers "{ 198.18.0.2 }"
    printf x | nc -u -w 1 198.18.0.2 55300 >/dev/null 2>&1 || :
    command nft list chain inet clash audit_output | grep -Eq "counter packets [1-9][0-9]* .*comment \"bypassed\""

    # Exercise the normal builder, including set references in several chains,
    # and prove that live structural drift invalidates the cached structure.
    mkdir -p "$w/selective/direct"
    firewall_config_snapshot="$w/selective/direct"
    PROXY_MODE=mixed FAKE_IP_FILTER_MODE=whitelist
    printf "set_0123456789ab|tcp|443|proxy\n" > "$w/state/fakeip_port_groups"
    for file in "$firewall_config_snapshot/direct-subnets" "$FAKEIP_WHITELIST_IPS_FILE" "$w/state/fakeip_port_group_set_0123456789ab.cidr"; do
        printf "192.0.2.1\n" > "$file"
    done
    printf "selective-before\n" > "$GROUPED_FAKEIP_DIGEST_FILE"
    apply_nft_rules_impl 192.0.2.1 198.18.0.0/15 whitelist
    [ "$firewall_nft_result" = full ]
    publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"
    remember_nft_rebuild_shape "$NFT_REBUILD_PENDING"
    [ -s "$w/state/nft-rebuild-shape" ]
    # A late DIRECT edit must survive a rejected attempt to publish remote subnets.
    (
        SETTINGS_FILE="$w/selective/source-settings"
        CONFIG_FILE="$w/selective/source-config"
        printf "DIRECT_SUBNETS_URL=fixture\n" > "$SETTINGS_FILE"
        printf "dns: {enable: false}\n" > "$CONFIG_FILE"
        mkdir "$w/selective/remote"
        stage="$w/selective/remote"
        cp "$SETTINGS_FILE" "$stage/settings"
        cp "$CONFIG_FILE" "$stage/config"
        printf "192.0.2.128/25\n" > "$stage/direct-subnets"
        printf "candidate\n" > "$stage/candidate"
        printf "old\n" > "$w/state/direct-subnets-cache.json"
        printf "deferred\n" > "$DIRECT_SUBNETS_PENDING_FILE"
        profile_run() {
            shift
            command nft add element inet clash direct_subnets "{ 198.51.100.250 }" || return 1
            "$@"
        }
        nft() {
            if [ "$1" = -f ]; then
                command nft add element inet clash direct_subnets "{ 198.51.100.250 }" || return 1
            fi
            command nft "$@"
        }
        if publish_direct_subnets fixture "$stage/candidate" "$stage" ready 2>"$stage/error"; then
            echo "Stale DIRECT subnet transaction unexpectedly succeeded" >&2
            exit 1
        fi
        grep -Fq "nft set transaction rejected" "$stage/error"
        grep -Fxq old "$w/state/direct-subnets-cache.json"
        grep -Fxq deferred "$DIRECT_SUBNETS_PENDING_FILE"
        command nft list set inet clash direct_subnets | grep -Fq "198.51.100.250"
        command nft list set inet clash direct_subnets | grep -Fq "192.0.2.1"
        command nft -a -s list chain inet clash CLASH_MARK > "$stage/rules-before"
        profile_run() { shift; "$@"; }
        publish_direct_subnets fixture "$stage/candidate" "$stage" ready
        grep -Fxq candidate "$w/state/direct-subnets-cache.json"
        [ ! -e "$DIRECT_SUBNETS_PENDING_FILE" ]
        command nft list set inet clash direct_subnets | grep -Fq "192.0.2.128/25"
        command nft -a -s list chain inet clash CLASH_MARK | cmp - "$stage/rules-before"
        printf "192.0.2.1\n" > "$stage/direct-subnets"
        printf "restored\n" > "$stage/candidate"
        publish_direct_subnets fixture "$stage/candidate" "$stage" ready
    )
    rm -f "$DIRECT_SUBNETS_PENDING_FILE" "$w/state/direct-subnets-cache.json"
    # A normal DIRECT replacement reorders declarations without changing any rule.
    command nft -s -t list table inet clash > "$w/before-set-order"
    render_bypass_set_replacement direct_subnets "$firewall_config_snapshot/direct-subnets" "$w/selective"
    command nft -f "$w/selective/bypass-replacement.nft"
    command nft -s -t list table inet clash > "$w/after-set-order"
    if cmp -s "$w/before-set-order" "$w/after-set-order"; then
        echo "DIRECT fixture did not reorder the live declarations" >&2; exit 1
    fi
    ASCLASH_PROFILE_FILE="$w/selective/profile"
    ip link add clash-tun type dummy
    ip link set clash-tun up
    setup_routing_rules
    : > "$ASCLASH_PROFILE_FILE"
    for file in "$firewall_config_snapshot/direct-subnets" "$FAKEIP_WHITELIST_IPS_FILE" "$w/state/fakeip_port_group_set_0123456789ab.cidr"; do
        printf "192.0.2.2\n" > "$file"
    done
    printf "selective-after\n" > "$GROUPED_FAKEIP_DIGEST_FILE"
    (
        profile_run() {
            local step="$1"
            shift
            if [ "$step" = firewall_nft_commit ]; then
                command nft add element inet clash direct_subnets "{ 198.51.100.17 }"
            fi
            "$@"
        }
        if apply_nft_rules_impl 192.0.2.2 198.18.0.0/15 whitelist 2>"$w/delta-race"; then
            echo "Set update ignored a concurrent generation change" >&2; exit 1
        fi
        grep -Fq "nft set transaction rejected" "$w/delta-race"
        command nft list set inet clash direct_subnets | grep -Fq "198.51.100.17"
        command nft list set inet clash fakeip_whitelist | grep -Fq "192.0.2.1"
    )
    command nft delete element inet clash direct_subnets "{ 198.51.100.17 }"
    command nft -a -s list chain inet clash CLASH_MARK > "$w/delta-chain-before"
    : > "$ASCLASH_PROFILE_FILE"
    apply_nft_rules_impl 192.0.2.2 198.18.0.0/15 whitelist
    [ "$firewall_nft_result" = sets ]
    [ -z "$NFT_PREVIOUS_TABLE_SNAPSHOT" ]
    command nft -a -s list chain inet clash CLASH_MARK | cmp "$w/delta-chain-before" -
    summarize_profile | grep -Fxq "nft|sets|changed|1"
    for name in direct_subnets proxy_servers fakeip_whitelist fp_0123456789ab; do
        command nft list set inet clash "$name" | grep -Fq "192.0.2.2"
    done
    finish_firewall_rebuild_routing "$firewall_nft_result" mixed
    publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"
    remember_nft_rebuild_shape "$NFT_REBUILD_PENDING"
    old_generation=$(grouped_nft_generation nft-generation)
    apply_nft_rules_impl 192.0.2.2 198.18.0.0/15 whitelist
    [ "$firewall_nft_result" = unchanged ]
    [ -z "$NFT_PREVIOUS_TABLE_SNAPSHOT" ]
    [ "$(grouped_nft_generation nft-generation)" = "$old_generation" ]
    summarize_profile | grep -Fxq "nft|unchanged|identical|1"
    grep -Fq "\"Generation\":\"$old_generation\"" "$w/state/nft-set-digests"
    cp "$w/state/nft-rebuild-shape" "$w/unchanged-baseline"
    (
        nft_rebuild_live_shape() { return 1; }
        remember_nft_rebuild_shape "$NFT_REBUILD_PENDING"
    )
    cmp "$w/unchanged-baseline" "$w/state/nft-rebuild-shape"
    command nft add element inet clash direct_subnets "{ 198.51.100.17 }"
    foreign_generation=$(grouped_nft_generation nft-generation)
    [ "$foreign_generation" != "$old_generation" ]
    remember_nft_rebuild_shape "$NFT_REBUILD_PENDING"
    [ ! -e "$w/state/nft-rebuild-shape" ]
    # Restore the earlier structure baseline to exercise set-only drift recovery.
    mv "$w/unchanged-baseline" "$w/state/nft-rebuild-shape"
    apply_nft_rules_impl 192.0.2.2 198.18.0.0/15 whitelist
    grep -Fq "\"Generation\":\"$foreign_generation\"" "$w/state/nft-set-digests"
    [ "$(grouped_nft_generation nft-generation)" != "$foreign_generation" ]
    if command nft list set inet clash direct_subnets | grep -Fq "198.51.100.17"; then exit 1; fi
    teardown_routing_rules
    # A provider change keeps many CIDRs unchanged even when a full batch is required.
    printf "198.51.100.9\n" >> "$FAKEIP_WHITELIST_IPS_FILE"
    printf "203.0.113.37\n" >> "$w/state/fakeip_port_group_set_0123456789ab.cidr"
    printf "provider-changed\n" > "$GROUPED_FAKEIP_DIGEST_FILE"
    command nft -s list table inet clash > "$w/before-provider-rebuild"
    if FAIL_NFT_COMMIT=true apply_nft_rules_impl 192.0.2.2 198.18.0.0/15 whitelist 2>"$w/provider-rebuild-error"; then
        echo "A rejected provider rebuild was reported as successful" >&2; exit 1
    fi
    command nft -s list table inet clash | cmp "$w/before-provider-rebuild" -
    apply_nft_rules_impl 192.0.2.2 198.18.0.0/15 whitelist
    [ "$firewall_nft_result" = full ]
    [ -s "$NFT_PREVIOUS_TABLE_SNAPSHOT" ]
    sed "/^delete table inet handle /q" "$NFT_REBUILD_PENDING/transaction" > "$w/provider-rebuild-prefix"
    for name in direct_subnets proxy_servers fakeip_whitelist fp_0123456789ab; do
        grep -Fxq "flush set inet clash $name" "$w/provider-rebuild-prefix"
        command nft get element inet clash "$name" "{ 192.0.2.2 }" >/dev/null
    done
    command nft get element inet clash fakeip_whitelist "{ 198.51.100.9 }" >/dev/null
    command nft get element inet clash fp_0123456789ab "{ 203.0.113.37 }" >/dev/null
    finish_firewall_rebuild_routing "$firewall_nft_result" mixed
    publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"
    remember_nft_rebuild_shape "$NFT_REBUILD_PENDING"
    # Move the second rule to the head without adding or deleting any expression.
    command nft -a -s list chain inet clash CLASH_MARK > "$w/mark-before"
    awk '\''/# handle [0-9]+$/ && /^\t\t/ && ++rule == 2 {
        print "delete rule inet clash CLASH_MARK handle " $NF
        sub(/ # handle [0-9]+$/, "")
        print "insert rule inet clash CLASH_MARK " $0
    }'\'' "$w/mark-before" > "$w/reorder-rules.nft"
    [ -s "$w/reorder-rules.nft" ]
    command nft -f "$w/reorder-rules.nft"
    : > "$ASCLASH_PROFILE_FILE"
    apply_nft_rules_impl 192.0.2.2 198.18.0.0/15 whitelist
    [ "$firewall_nft_result" = full ]
    summarize_profile | grep -Fxq "nft|full|live-shape-changed|1"
    publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"
    remember_nft_rebuild_shape "$NFT_REBUILD_PENDING"
    command nft add chain inet clash structural_drift
    apply_nft_rules_impl 192.0.2.2 198.18.0.0/15 whitelist
    [ "$firewall_nft_result" = full ]
    if command nft list chain inet clash structural_drift >/dev/null 2>&1; then exit 1; fi
    publish_nft_rebuild_grouped_files "$NFT_REBUILD_PENDING"
    remember_nft_rebuild_shape "$NFT_REBUILD_PENDING"
    # An upgrade may leave a baseline in the previous two-field format.
    cut -d " " -f2- "$w/state/nft-rebuild-shape" > "$w/old-baseline"
    mv "$w/old-baseline" "$w/state/nft-rebuild-shape"
    : > "$ASCLASH_PROFILE_FILE"
    apply_nft_rules_impl 192.0.2.2 198.18.0.0/15 whitelist
    [ "$firewall_nft_result" = full ]
    summarize_profile | grep -Fxq "nft|full|baseline-format|1"

    # A new fw4 port forward can match CIDR interception on its original
    # destination. Test both forwarded and router-originated DNAT on the wire.
    (
        PROXY_MODE=redirect_tun MODE=explicit FORCE_DNS_REDIRECT=false BLOCK_QUIC=false
        get_included_interfaces() { printf "%s\n" dnat-client; }
        get_lan_interface() { printf "%s\n" dnat-client; }
        command nft delete table inet clash
        if ip link show clash-tun >/dev/null 2>&1; then ip link del clash-tun; fi
        unshare -n sleep 60 & peer=$!
        trap "kill $peer 2>/dev/null || :; wait $peer 2>/dev/null || :" EXIT
        ip link add dnat-client type veth peer name dnat-peer
        ip link set dnat-peer netns "$peer"
        ip addr add 192.0.2.1/24 dev dnat-client
        ip link set dnat-client up
        nsenter -t "$peer" -n ip addr add 192.0.2.2/24 dev dnat-peer
        nsenter -t "$peer" -n ip link set dnat-peer up
        nsenter -t "$peer" -n ip route add default via 192.0.2.1
        ip link add dnat-server type dummy
        ip addr add 10.17.0.1/24 dev dnat-server
        ip link set dnat-server up
        ip link add clash-tun type dummy
        ip link set clash-tun up
        ip route replace default dev dnat-server
        sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0
        command nft add chain inet fw4 fixture_dstnat "{ type nat hook prerouting priority -100; policy accept; }"
        command nft add rule inet fw4 fixture_dstnat iifname dnat-client ip daddr 11.0.0.16 udp dport 8443 dnat ip to 10.17.0.2
        command nft add chain inet fw4 fixture_output_nat "{ type nat hook output priority -100; policy accept; }"
        command nft add rule inet fw4 fixture_output_nat ip daddr 198.18.0.9 udp dport 8444 dnat ip to 10.17.0.2
        command nft add chain inet fw4 fixture_egress "{ type filter hook postrouting priority 0; policy accept; }"
        command nft add rule inet fw4 fixture_egress ip daddr 10.17.0.2 oifname dnat-server udp dport 8443 counter comment expected-forward
        command nft add rule inet fw4 fixture_egress ip daddr 10.17.0.2 oifname dnat-server udp dport 8444 counter comment expected-output
        command nft add rule inet fw4 fixture_egress ip daddr 11.0.0.16 oifname clash-tun udp dport 8445 counter comment expected-tun
        printf "%s\n" "11.0.0.16/32" > "$FAKEIP_WHITELIST_IPS_FILE"
        apply_nft_rules_impl "" 198.18.0.0/15 whitelist
        setup_routing_rules
        udp_probe="import socket, sys; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b\"ASClash\", (sys.argv[1], int(sys.argv[2])))"
        nsenter -t "$peer" -n python3 -c "$udp_probe" 11.0.0.16 8443
        python3 -c "$udp_probe" 198.18.0.9 8444
        nsenter -t "$peer" -n python3 -c "$udp_probe" 11.0.0.16 8445
        for verdict in expected-forward expected-output expected-tun; do
            for attempt in 1 2 3 4 5; do
                command nft list chain inet fw4 fixture_egress > "$w/dnat-egress"
                if grep -Eq "counter packets 1 .*comment \"$verdict\"" "$w/dnat-egress"; then break; fi
                sleep 0.1
            done
            if ! grep -Eq "counter packets 1 .*comment \"$verdict\"" "$w/dnat-egress"; then
                echo "Unexpected routing after DNAT or interception: $verdict" >&2
                cat "$w/dnat-egress" >&2
                exit 1
            fi
        done
        command nft list chain inet clash traffic_observation | grep -Eq "counter packets 1 .*asclash-observed-core"

        # The QUIC toggle covers ordinary traffic. An explicit UDP/443
        # port forward and a destination in the DIRECT set keep their paths.
        sysctl -qw net.ipv6.conf.all.forwarding=1
        ip -6 addr add 2001:db8:11::1/64 dev dnat-client nodad
        ip -6 addr add 2001:db8:12::1/64 dev dnat-server nodad
        nsenter -t "$peer" -n ip -6 addr add 2001:db8:11::2/64 dev dnat-peer nodad
        nsenter -t "$peer" -n ip -6 route add default via 2001:db8:11::1
        command nft add rule inet fw4 fixture_egress oifname dnat-server ip6 daddr 2001:db8:12::2 udp dport 443 counter comment quic-ipv6
        command nft add rule inet fw4 fixture_dstnat iifname dnat-client ip daddr 11.0.0.17 udp dport 443 counter dnat ip to 10.17.0.2
        command nft add rule inet fw4 fixture_egress ip daddr 10.17.0.2 oifname dnat-server udp dport 443 counter comment quic-forwarded
        command nft add rule inet fw4 fixture_egress ip daddr 11.0.0.16 oifname clash-tun udp dport 443 counter comment quic-tun
        command nft add rule inet fw4 fixture_egress ip daddr 11.0.0.18 oifname dnat-server udp dport 443 counter comment quic-direct
        probes=0
        for block_quic in false true; do
            BLOCK_QUIC="$block_quic" apply_nft_rules_impl "" 198.18.0.0/15 whitelist
            command nft add element inet clash direct_subnets "{ 11.0.0.18 }"
            nsenter -t "$peer" -n python3 -c "import socket; socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).sendto(b\"ASClash\", (\"2001:db8:12::2\", 443))"
            for target in 11.0.0.16 11.0.0.17 11.0.0.18; do
                nsenter -t "$peer" -n python3 -c "$udp_probe" "$target" 443
            done
            probes=$((probes + 1))
            for attempt in 1 2 3 4 5; do
                command nft list chain inet fw4 fixture_egress > "$w/quic-egress"
                if grep -Eq "counter packets $probes .*quic-direct" "$w/quic-egress"; then break; fi
                sleep 0.1
            done
            grep -Eq "counter packets $probes .*quic-direct" "$w/quic-egress"
            if ! grep -Eq "counter packets $probes .*quic-forwarded" "$w/quic-egress"; then
                echo "QUIC policy interrupted an explicit fw4 UDP/443 port forward" >&2
                cat "$w/quic-egress" >&2
                exit 1
            fi
            grep -Eq "counter packets 1 .*quic-tun" "$w/quic-egress"
            for attempt in 1 2 3 4 5; do
                command nft list chain inet fw4 fixture_egress > "$w/quic-ipv6"
                if grep -Eq "counter packets $probes .*quic-ipv6" "$w/quic-ipv6"; then break; fi
                sleep 0.1
            done
            if ! grep -Eq "counter packets $probes .*quic-ipv6" "$w/quic-ipv6"; then
                echo "IPv4 QUIC policy interrupted IPv6 forwarding" >&2
                exit 1
            fi
        done

        # A failing TUN route must affect only packets still eligible after
        # output DNAT has had a chance to change their destination.
        command nft add rule inet fw4 fixture_egress ip daddr 198.18.0.9 oifname dnat-server udp dport 8447 counter comment unexpected-wan
        for PROXY_MODE in redirect_tun mixed tun; do
            apply_nft_rules_impl "" 198.18.0.0/15 whitelist
            setup_routing_rules
            tun_table="$TABLE_TUN_UDP"
            [ "$PROXY_MODE" != tun ] || tun_table="$TABLE_TPROXY"
            ip route del default dev clash-tun table "$tun_table"
            if ! python3 -c "$udp_probe" 198.18.0.9 8444; then
                echo "Local output DNAT failed while the TUN route was absent in $PROXY_MODE" >&2
                exit 1
            fi
            python3 -c "
import errno, socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    try:
        sock.sendto(b\"ASClash\", (\"198.18.0.9\", 8447))
    except OSError as exc:
        if exc.errno not in (errno.EHOSTUNREACH, errno.ENETUNREACH):
            raise
    else:
        sys.exit(\"Untranslated Fake-IP packet bypassed fail-closed routing\")
"
        done
        command nft list chain inet fw4 fixture_egress | grep -Eq "counter packets 4 .*expected-output"
        command nft list chain inet fw4 fixture_egress | grep -Eq "counter packets 0 .*unexpected-wan"

        # Check real listeners as well as marks. A later classification hook
        # can still mark packets but leave the TCP REDIRECT rule without input.
        PROXY_MODE=redirect_tproxy FORCE_DNS_REDIRECT=true
        apply_nft_rules_impl "" 198.18.0.0/15 whitelist
        setup_routing_rules
        ip link set lo up
        python3 -c "
import pathlib, socket, sys
with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    tcp.bind((\"0.0.0.0\", 17893))
    tcp.listen()
    tcp.settimeout(6)
    udp.setsockopt(socket.SOL_IP, 19, 1)  # Linux IP_TRANSPARENT
    udp.bind((\"0.0.0.0\", 7894))
    udp.settimeout(6)
    pathlib.Path(sys.argv[1]).touch()
    for payload in (b\"R\", b\"L\"):
        client, _ = tcp.accept()
        with client:
            assert client.recv(64) == payload
    assert udp.recvfrom(64)[0] == b\"ASClash\"
" "$w/proxy-ready" > "$w/proxy-receive.log" 2>&1 &
        receiver=$!
        trap "kill $peer $receiver 2>/dev/null || :; wait 2>/dev/null || :" EXIT
        for attempt in 1 2 3 4 5; do
            [ ! -e "$w/proxy-ready" ] || break
            sleep 0.1
        done
        if [ ! -e "$w/proxy-ready" ]; then cat "$w/proxy-receive.log" >&2; exit 1; fi
        nsenter -t "$peer" -n python3 -c "import socket; socket.create_connection((\"11.0.0.16\", 8446), 2).sendall(b\"R\")"
        python3 -c "import socket; socket.create_connection((\"198.18.0.9\", 8446), 2).sendall(b\"L\")"
        nsenter -t "$peer" -n python3 -c "$udp_probe" 11.0.0.16 8445
        wait "$receiver" || { cat "$w/proxy-receive.log" >&2; exit 1; }
        command nft list chain inet clash traffic_observation | grep -Eq "counter packets 2 .*asclash-observed-core"
        nsenter -t "$peer" -n python3 -c "$udp_probe" 11.0.0.16 53
        for attempt in 1 2 3 4 5; do
            command nft list chain inet clash dns_redirect > "$w/forced-dns"
            if grep -Eq "counter packets 1 .*asclash-force-dns-udp" "$w/forced-dns"; then break; fi
            sleep 0.1
        done
        grep -Eq "counter packets 1 .*asclash-force-dns-udp" "$w/forced-dns"

        # The client address matches a plain CIDR or a grouped UDP rule
        # only on the return leg. Neither match should capture the reply.
        PROXY_MODE=redirect_tun FORCE_DNS_REDIRECT=false
        get_included_interfaces() { printf "%s\n" dnat-client dnat-server; }
        ip link del dnat-server
        unshare -n sleep 45 & server=$!
        trap "kill $peer $server 2>/dev/null || :; wait 2>/dev/null || :" EXIT
        ip link add dnat-server type veth peer name responder
        ip link set responder netns "$server"
        ip addr add 10.17.0.1/24 dev dnat-server
        ip link set dnat-server up
        nsenter -t "$server" -n ip addr add 10.17.0.2/24 dev responder
        nsenter -t "$server" -n ip link set responder up
        nsenter -t "$server" -n ip route add default via 10.17.0.1
        nsenter -t "$peer" -n ip addr add 192.0.2.3/24 dev dnat-peer
        mkdir "$w/reply-policy"
        : > "$w/reply-policy/direct-subnets"
        printf "%s\n" "192.0.2.2/32" "11.0.0.16/32" > "$FAKEIP_WHITELIST_IPS_FILE"
        printf "%s\n" "set_0123456789ab|udp|8554|proxy" > "$w/state/fakeip_port_groups"
        printf "%s\n" "192.0.2.3/32" "11.0.0.17/32" > "$w/state/fakeip_port_group_set_0123456789ab.cidr"
        printf "%s\n" reply-fixture > "$GROUPED_FAKEIP_DIGEST_FILE"
        firewall_config_snapshot="$w/reply-policy" apply_nft_rules_impl "" 198.18.0.0/15 whitelist
        setup_routing_rules
        command nft add rule inet fw4 fixture_egress ip daddr 11.0.0.16 oifname clash-tun udp dport 8554 counter comment original-plain
        command nft add rule inet fw4 fixture_egress ip daddr 11.0.0.17 oifname clash-tun udp dport 8554 counter comment original-grouped
        command nft add rule inet fw4 fixture_egress iifname dnat-server ip daddr 192.0.2.2 oifname dnat-client udp dport 8554 ct direction reply counter comment reply-plain
        command nft add rule inet fw4 fixture_egress iifname dnat-server ip daddr 192.0.2.3 oifname dnat-client udp dport 8554 ct direction reply counter comment reply-grouped
        command nft add rule inet fw4 fixture_egress ip saddr 192.0.2.1 ip daddr 192.0.2.2 oifname dnat-client udp dport 8554 ct direction reply counter comment reply-local
        nsenter -t "$peer" -n python3 -c "$udp_probe" 11.0.0.16 8554
        nsenter -t "$peer" -n python3 -c "$udp_probe" 11.0.0.17 8554
        echo_server="
import pathlib, socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind((sys.argv[1], 8553))
    sock.settimeout(6)
    pathlib.Path(sys.argv[2]).touch()
    for _ in range(int(sys.argv[3])):
        data, source = sock.recvfrom(64)
        sock.sendto(data, source)
"
        nsenter -t "$server" -n python3 -c "$echo_server" 10.17.0.2 "$w/forward-reply-ready" 2 &
        forward_echo=$!
        python3 -c "$echo_server" 192.0.2.1 "$w/local-reply-ready" 1 &
        local_echo=$!
        trap "kill $peer $server $forward_echo $local_echo 2>/dev/null || :; wait 2>/dev/null || :" EXIT
        for attempt in 1 2 3 4 5; do
            if [ -f "$w/forward-reply-ready" ] && [ -f "$w/local-reply-ready" ]; then break; fi
            sleep 0.1
        done
        [ -f "$w/forward-reply-ready" ] && [ -f "$w/local-reply-ready" ] || exit 1
        reply_probe="
import socket, sys
source, destination = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind((source, 8554))
    sock.settimeout(1)
    sock.sendto(b\"ASClash\", (destination, 8553))
    assert sock.recvfrom(64)[0] == b\"ASClash\"
"
        assert_reply() {
            if ! nsenter -t "$peer" -n python3 -c "$reply_probe" "$1" "$2"; then
                echo "Selective policy intercepted a reply on $1 $2" >&2
                exit 1
            fi
        }
        assert_reply 192.0.2.2 10.17.0.2
        assert_reply 192.0.2.3 10.17.0.2
        assert_reply 192.0.2.2 192.0.2.1
        wait "$forward_echo"
        wait "$local_echo"
        command nft list chain inet fw4 fixture_egress > "$w/reply-egress"
        for verdict in original-plain original-grouped reply-plain reply-grouped reply-local; do
            if ! grep -Eq "counter packets 1 .*comment \"$verdict\"" "$w/reply-egress"; then
                echo "Unexpected selective routing: $verdict" >&2
                cat "$w/reply-egress" >&2
                exit 1
            fi
        done

        # External policy wins for real addresses, including grouped and plain
        # CIDRs. Synthetic destinations are meaningful only to this core.
        ip route replace default dev dnat-server table 122
        ip rule add pref 730 fwmark 0x10000 table 122
        command nft add chain inet fw4 fixture_classifier "{ type filter hook prerouting priority -152; policy accept; }"
        command nft add rule inet fw4 fixture_classifier iifname dnat-client udp sport 8555 udp dport 8554 meta mark set 0x10000
        command nft add rule inet fw4 fixture_egress iifname dnat-client oifname dnat-server udp sport 8555 udp dport 8554 meta mark 0x10000 counter comment external-route
        command nft add chain inet fw4 fixture_late "{ type filter hook prerouting priority -149; policy accept; }"
        command nft add rule inet fw4 fixture_late ip daddr 198.18.0.10 meta mark set 0x1000
        command nft add rule inet fw4 fixture_egress iifname dnat-client oifname clash-tun ip daddr 198.18.0.0/15 udp sport 8555 udp dport 8554 counter comment synthetic-tun
        for address in 11.0.0.19 11.0.0.16 11.0.0.17 198.18.0.9 198.18.0.10; do
            nsenter -t "$peer" -n python3 -c "
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind((\"192.0.2.2\", 8555))
    sock.sendto(b\"ASClash\", (sys.argv[1], 8554))
" "$address"
        done
        for attempt in 1 2 3 4 5; do
            command nft list chain inet fw4 fixture_egress > "$w/external-egress"
            if grep -Eq "counter packets 2 .*synthetic-tun" "$w/external-egress"; then break; fi
            sleep 0.1
        done
        if ! grep -Eq "counter packets 3 .*external-route" "$w/external-egress"; then
            echo "Selective interception overrode external policy routing" >&2
            cat "$w/external-egress" >&2
            exit 1
        fi
        grep -Eq "counter packets 2 .*synthetic-tun" "$w/external-egress"
        # A higher-priority source rule ignores the restored mark entirely.
        ip rule add pref 729 from 192.0.2.0/24 to 198.18.0.0/15 lookup 122
        validate_policy_routing_state report redirect_tun
        client_route_status | grep -Fxq "mark3|conflict"
        nsenter -t "$peer" -n python3 -c "$udp_probe" 198.18.0.11 8554
        command nft list chain inet clash fakeip_guard | grep -Eq "counter packets 1 .*asclash-fakeip-blocked-lan"
        ip rule del pref 729
        sample=$(client_route_status)
        printf "%s\n" "$sample" | grep -Fxq "mark3|ok"
        printf "%s\n" "$sample" | grep -Fxq "blocked|1"
        nsenter -t "$peer" -n python3 -c "$udp_probe" 198.18.0.11 8554
        command nft list chain inet clash fakeip_guard | grep -Eq "counter packets 1 .*asclash-fakeip-blocked-lan"

        printf "%s\n" "$sample" | grep -Fxq "blocked-lan|1"
        printf "%s\n" "$sample" | grep -Fxq "blocked-router|0"
        ip rule add pref 729 to 198.18.0.12 lookup 122
        python3 -c "
import socket
try:
    socket.socket(2, 2).sendto(b\"test\", (\"198.18.0.12\", 8556))
except PermissionError:
    pass
else:
    raise AssertionError(\"router Fake-IP packet escaped\")
"
        ip rule del pref 729
        sample=$(fakeip_block_status)
        printf "%s\n" "$sample" | grep -Fxq "blocked|2"
        printf "%s\n" "$sample" | grep -Fxq "blocked-lan|1"
        printf "%s\n" "$sample" | grep -Fxq "blocked-router|1"

        # An omitted filter mode still needs the synthetic range guard.
        # Keep full interception for other destinations, including UDP.
        apply_nft_rules_impl "" 198.18.0.1/16 ""
        command nft list chain inet clash CLASH_MARK | grep -q "asclash-full-tcp"
        command nft list chain inet clash CLASH_MARK | grep -q "asclash-full-udp"
        command nft add rule inet fw4 fixture_egress oifname dnat-server ip daddr 198.18.0.9 udp dport 9555 counter comment synthetic-leak
        command nft add rule inet fw4 fixture_egress oifname clash-tun ip daddr 11.0.0.19 udp dport 9555 counter comment general-tun
        ip rule add pref 729 from 192.0.2.0/24 to 198.18.0.0/16 lookup 122
        nsenter -t "$peer" -n python3 -c "$udp_probe" 198.18.0.9 9555
        nsenter -t "$peer" -n python3 -c "$udp_probe" 11.0.0.19 9555
        ip rule del pref 729
        command nft list chain inet clash fakeip_guard | grep -Eq "counter packets 1 .*asclash-fakeip-blocked-lan"
        command nft list chain inet fw4 fixture_egress | grep -Eq "counter packets 0 .*synthetic-leak"
        command nft list chain inet fw4 fixture_egress | grep -Eq "counter packets 1 .*general-tun"
        apply_nft_rules_impl "" 198.18.0.0/15 whitelist

        # Model dynamic port mapping on an already running firewall. A new
        # five-tuple after deletion must go back through the normal TUN path.
        command nft add chain inet fw4 fixture_upnp "{ type nat hook prerouting priority -101; policy accept; }"
        command nft add rule inet fw4 fixture_upnp iifname dnat-client ip daddr 11.0.0.16 udp dport 8654 dnat ip to 10.17.0.2
        command nft add rule inet fw4 fixture_egress ip daddr 10.17.0.2 udp dport 8654 counter comment dyn-forward
        command nft add rule inet fw4 fixture_egress ip daddr 11.0.0.16 oifname clash-tun udp dport 8654 counter comment dyn-tun
        for path in dyn-forward dyn-tun; do
            if [ "$path" = dyn-tun ]; then
                command nft flush chain inet fw4 fixture_upnp
                sport=8656
            else
                sport=8655
            fi
            nsenter -t "$peer" -n python3 -c "
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind((\"192.0.2.2\", int(sys.argv[1])))
    sock.sendto(b\"dynamic\", (\"11.0.0.16\", 8654))
" "$sport"
            for attempt in 1 2 3 4 5; do
                command nft list chain inet fw4 fixture_egress > "$w/dynamic-egress"
                if grep -Eq "counter packets 1 .*comment \"$path\"" "$w/dynamic-egress"; then break; fi
                sleep 0.1
            done
            grep -Eq "counter packets 1 .*comment \"$path\"" "$w/dynamic-egress"
        done
        echo "Dynamic DNAT installation and removal passed"

        # Run an actual IGD only in the isolated router namespace.
        if [ "${ASCLASH_TEST_UPNP:-0}" = 1 ]; then
            sh "$ASCLASH_TEST_HELPERS/upnp-forward.sh" "$w" "$peer" "$server"
        fi

        # Optional kernel integration: wg, ping, WireGuard and 802.1Q required.
        if [ "${ASCLASH_TEST_VPN:-0}" = 1 ]; then
            remote() { nsenter -t "$server" -n "$@"; }
            client() { nsenter -t "$peer" -n "$@"; }
            router() { "$@"; }
            umask 077
            for side in client router; do
                if [ "$side" = client ]; then k=1; else k=2; fi
                wg genkey > "$w/server.key"
                wg genkey > "$w/client.key"
                remote ip link add s$k type wireguard
                "$side" ip link add c$k type wireguard
                remote wg set s$k private-key "$w/server.key" listen-port 5182$k \
                    peer "$(wg pubkey < "$w/client.key")" allowed-ips 172.23.$k.2/32
                "$side" wg set c$k private-key "$w/client.key" \
                    peer "$(wg pubkey < "$w/server.key")" allowed-ips 172.23.$k.1/32 endpoint 10.17.0.2:5182$k
                remote ip addr add 172.23.$k.1/30 dev s$k
                remote ip link set s$k up
                "$side" ip addr add 172.23.$k.2/30 dev c$k
                "$side" ip link set c$k up
                "$side" ping -c 2 -i 0.3 -W 1 172.23.$k.1 >/dev/null
                remote ping -c 1 -W 1 172.23.$k.2 >/dev/null
                echo "WireGuard $side passed in both directions"
            done
            for tag in 10 20; do
                ip link add link dnat-client name v$tag type vlan id $tag
                client ip link add link dnat-peer name v$tag type vlan id $tag
                ip addr add 172.26.$tag.1/24 dev v$tag
                ip link set v$tag up
                client ip addr add 172.26.$tag.2/24 dev v$tag
                client ip link set v$tag up
                client ping -c 1 -W 1 172.26.$tag.1 >/dev/null
            done
            get_included_interfaces() { printf "%s\n" dnat-client dnat-server v10 v20; }
            firewall_config_snapshot="$w/reply-policy" apply_nft_rules_impl "" 198.18.0.0/15 whitelist
            for tag in 10 20; do
                client ip route replace 10.17.0.2 via 172.26.$tag.1 dev v$tag
                client ping -c 1 -W 1 10.17.0.2 >/dev/null
                echo "VLAN $tag forwarding passed"
            done
            client ip route del 10.17.0.2
        fi

        # The same CIDR contains an address on the router and a remote
        # destination. Verify which socket receives each real connection.
        PROXY_MODE=tproxy
        printf "%s\n" "192.0.2.0/24" > "$FAKEIP_WHITELIST_IPS_FILE"
        firewall_config_snapshot="$w/reply-policy" apply_nft_rules_impl "" 198.18.0.0/15 whitelist
        setup_routing_rules
        nsenter -t "$peer" -n ip route add 192.0.2.20/32 via 192.0.2.1
        python3 -c "
import pathlib, socket, sys
from contextlib import ExitStack

def listener(stack, kind, port, transparent=False):
    sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
    if transparent:
        sock.setsockopt(socket.SOL_IP, 19, 1)  # Linux IP_TRANSPARENT
    sock.bind((\"0.0.0.0\", port))
    sock.settimeout(5)
    if kind == socket.SOCK_STREAM:
        sock.listen()
    return sock

with ExitStack() as stack:
    local_udp = listener(stack, socket.SOCK_DGRAM, 8623)
    local_tcp = listener(stack, socket.SOCK_STREAM, 8623)
    proxy_udp = listener(stack, socket.SOCK_DGRAM, 7894, True)
    proxy_tcp = listener(stack, socket.SOCK_STREAM, 7894, True)
    pathlib.Path(sys.argv[1]).touch()
    for sock, expected in ((local_tcp, b\"lan\"), (proxy_tcp, b\"remote\")):
        connection, _ = sock.accept()
        with connection:
            assert connection.recv(32) == expected
    assert local_udp.recvfrom(32)[0] == b\"lan\"
    assert local_udp.recvfrom(32)[0] == b\"router\"
    assert proxy_udp.recvfrom(32)[0] == b\"remote\"
" "$w/local-service-ready" > "$w/local-service.log" 2>&1 &
        local_service=$!
        trap "kill $peer $server $local_service 2>/dev/null || :; wait 2>/dev/null || :" EXIT
        for attempt in 1 2 3 4 5; do
            [ ! -e "$w/local-service-ready" ] || break
            sleep 0.1
        done
        [ -e "$w/local-service-ready" ] || { cat "$w/local-service.log" >&2; exit 1; }
        if ! nsenter -t "$peer" -n python3 -c "
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    for address, payload in ((\"192.0.2.1\", b\"lan\"), (\"192.0.2.20\", b\"remote\")):
        udp.sendto(payload, (address, 8623))
        with socket.create_connection((address, 8623), 2) as tcp:
            tcp.sendall(payload)
"; then
            echo "Selective interception prevented a service connection" >&2
            exit 1
        fi
        python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b\"router\", (\"192.0.2.1\", 8623))"
        if ! wait "$local_service"; then
            echo "Selective interception sent traffic to the wrong socket" >&2
            cat "$w/local-service.log" >&2
            exit 1
        fi
    )
    (
        PROXY_MODE=mixed MODE=explicit DEVICE_BYPASS_DNS_PORT=1053
        marker="$w/state/device-bypass.suspended"
        prepare_device_bypass() {
            device_bypass_sources=192.0.2.2/32
            device_bypass_interface=br-lan
            [ "$TEST_DIRECT_READY" = true ]
        }
        TEST_DIRECT_READY=true apply_nft_rules_impl "" 198.18.0.0/15 whitelist
        rm -rf "$NFT_REBUILD_PENDING"
        command nft list chain inet clash device_bypass_dns > "$w/direct-before"
        grep -q "redirect to :1053" "$w/direct-before"
        if TEST_DIRECT_READY=false FAIL_NFT_COMMIT=true apply_nft_rules_impl "" 198.18.0.0/15 whitelist 2>"$w/direct-rebuild-error"; then
            echo "DIRECT suspension test unexpectedly committed" >&2; exit 1
        fi
        grep -Fq chain_that_does_not_exist "$w/direct-rebuild-error"
        command nft list chain inet clash device_bypass_dns | cmp "$w/direct-before" -
        if [ -e "$marker" ]; then
            echo "Rejected rebuild left a DIRECT suspension marker" >&2; exit 1
        fi
        TEST_DIRECT_READY=true apply_nft_rules_impl "" 198.18.0.0/15 whitelist
        rm -rf "$NFT_REBUILD_PENDING"
        command nft list chain inet clash device_bypass_dns | grep -q "redirect to :1053"
        TEST_DIRECT_READY=false apply_nft_rules_impl "" 198.18.0.0/15 whitelist
        [ ! -e "$marker" ]
        # Routing failure discards the staged marker along with the rebuild.
        rollback_nft_rules "" || :
        rm -rf "$NFT_REBUILD_PENDING"
        [ ! -e "$marker" ]
        command nft list chain inet clash device_bypass_dns | grep -q "redirect to :1053"
        TEST_DIRECT_READY=false apply_nft_rules_impl "" 198.18.0.0/15 whitelist
        warn() { return 1; }
        publish_nft_rebuild_device_bypass "$NFT_REBUILD_PENDING"
        [ "$(cat "$marker")" = suspended ]
        if command nft list chain inet clash device_bypass_dns 2>/dev/null | grep -q "redirect to :1053"; then exit 1; fi
    )
' sh "$work"
echo 'Full nftables rebuild commits rules and fw4 hooks together, and preserves live state on failure.'

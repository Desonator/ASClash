#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
source="$root/luci-app-asclash/src/cidr-intersect"
"${GO_BIN:-go}" build -o "$work/helper" "$source/cidr-prepare.go" \
    "$source/nft-generation_linux.go" "$source/nft-set-elements_linux.go"

cat > "$work/initial" <<'EOF'
add table inet clash
add chain inet clash CLASH_MARK
add chain inet clash CLASH_GROUPED
add set inet clash fakeip_whitelist { type ipv4_addr; flags interval; auto-merge; }
add rule inet clash CLASH_MARK ip daddr 127.0.0.0/8 return
add rule inet clash CLASH_MARK jump CLASH_GROUPED
add rule inet clash CLASH_MARK ip daddr @fakeip_whitelist meta l4proto tcp counter packets 17 bytes 680 meta mark set 0x0001
add rule inet clash CLASH_MARK meta l4proto tcp counter meta mark set 0x0001
EOF
cat > "$work/old" <<'EOF'
add set inet clash fp_000000000000 { type ipv4_addr; flags interval; auto-merge; }
add element inet clash fp_000000000000 { 203.0.113.0/25 }
add set inet clash fp_0123456789ab { type ipv4_addr; flags interval; auto-merge; }
add element inet clash fp_0123456789ab { 192.0.2.0/25 }
add set inet clash fp_abcdef012345 { type ipv4_addr; flags interval; auto-merge; }
add element inet clash fp_abcdef012345 { 198.51.100.0/24 }
add rule inet clash CLASH_MARK ip daddr @fp_0123456789ab tcp dport { 443, 8000-8010 } counter meta mark set 0x0001
add rule inet clash CLASH_MARK ip daddr @fp_abcdef012345 udp dport 53 counter reject
add rule inet clash CLASH_MARK ip daddr @fp_000000000000 tcp dport 8443 counter reject
add rule inet clash CLASH_MARK ip daddr @fp_000000000000 meta l4proto udp counter meta mark set 0x0003
EOF
sed -e 's@192.0.2.0/25@192.0.2.128/25@g' -e '/fp_abcdef012345/d' "$work/old" > "$work/new"
: > "$work/empty"
printf '%s\n' 192.0.2.128/25 > "$work/old-whitelist"
printf '%s\n' 192.0.2.0/25 > "$work/new-whitelist"
printf '%s\n' "not-a-CIDR" > "$work/invalid-whitelist"
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
sed -n -e '/^plan_nft_ipv4_set_update() {/,/^}/p' \
    -e '/^apply_fakeip_whitelist_replacement() (/,/^)/p' \
    -e '/^read_bypass_set_references() {/,/^}/p' \
    -e '/^render_bypass_set_replacement() {/,/^}/p' "$rules" |
    sed "s@/tmp/clash/@$work/@g" > "$work/replacement"
sed -n '/^run_grouped_nft_batch() (/,/^)/p' "$rules" |
    sed "s@/tmp/clash/.grouped-chain@$work/.grouped-chain@g" > "$work/submit"
sed -n -e '/^run_grouped_renderer_stage() (/,/^)/p' \
    -e '/^render_grouped_port_nft_batch() {/,/^}/p' \
    -e '/^apply_grouped_port_nft_rules_impl() {/,/^}/p' "$rules" |
    sed -e "s@/tmp/clash@$work@g" -e "s@/opt/clash/lib/grouped-go/cidr-intersect@$work/hung-renderer@g" > "$work/render"
cat > "$work/hung-renderer" <<'EOF'
#!/bin/sh
trap '' TERM
printf '%s\n' 'flush table inet clash'
exec sleep 30
EOF
chmod +x "$work/hung-renderer"

# Run nft exclusively in a fresh user and network namespace.
unshare -Urn sh -eu -c '
    w=$1
    nft=$2
    ASCLASH_PROVIDER_GO_HELPER="$w/helper"
    FAKEIP_WHITELIST_DIGEST_FILE="$w/live-whitelist-digest"
    . "$w/replacement"
    bypass_set_memory_available() { :; }
    grouped_nft_generation() { "$w/helper" "$1"; }
    warn() { printf "%s\n" "$*" >&2; }
    profile_run() {
        shift
        if [ "${insert_late_element:-false}" = true ]; then
            "$nft" "add element inet clash fakeip_whitelist { 198.51.100.250 }" || return 1
        fi
        "$@"
    }
    capture_table() {
        "$nft" -a -j -s list table inet clash > "$w/$1.json"
        "$nft" -a -t list table inet clash > "$w/$1.text"
    }
    "$nft" -f "$w/initial"
    capture_table before-seed
    "$w/helper" grouped-refresh-batch "$w/empty" "$w/old" "$w/before-seed.json" "$w/old-whitelist" > "$w/seed"
    "$nft" -f "$w/seed"
    capture_table before-timeout
    (
        . "$w/render"
        . "$w/submit"
        GROUPED_FAKEIP_PORT_RULES_ENABLED=true GROUPED_FAKEIP_PORT_RULES_DRY_RUN=false
        GROUPED_FAKEIP_BATCH_DIGEST_FILE="$w/batch-digest"
        GROUPED_FAKEIP_BATCH_CHECKSUM_FILE="$w/batch-checksum"
        GROUPED_FAKEIP_APPLIED_DIGEST_FILE="$w/applied-digest"
        GROUPED_FAKEIP_DIGEST_FILE="$w/source-digest"
        GROUPED_FAKEIP_STATS_FILE="$w/stats"
        PROXY_MODE=redirect_tproxy MARK_TPROXY=0x0001 MARK_TUN_UDP=0x0003
        cp "$w/old" "$w/fakeip_port_groups.nft"
        printf "%s\n" group > "$w/fakeip_port_groups"
        printf "%s\n" previous > "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE"
        printf "%s\n" changed > "$GROUPED_FAKEIP_DIGEST_FILE"
        rc=0
        apply_grouped_port_nft_rules_impl 2>"$w/render-error" || rc=$?
        [ "$rc" -eq 1 ]
        grep -Fq "cached batch was preserved" "$w/render-error"
        cmp "$w/old" "$w/fakeip_port_groups.nft"
        grep -qx previous "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE"
    )
    capture_table after-timeout
    cmp "$w/before-timeout.json" "$w/after-timeout.json"
    cmp "$w/before-timeout.text" "$w/after-timeout.text"
    "$nft" -a list chain inet clash CLASH_GROUPED > "$w/grouped-before-whitelist"
    "$nft" -a list chain inet clash CLASH_MARK > "$w/plain-before-whitelist"
    printf "%s\n" previous > "$FAKEIP_WHITELIST_DIGEST_FILE"
    if insert_late_element=true apply_fakeip_whitelist_replacement "$w/new-whitelist" 2>"$w/whitelist-error"; then
        echo "Stale whitelist transaction unexpectedly succeeded" >&2
        exit 1
    fi
    grep -Fq "transaction rejected" "$w/whitelist-error"
    [ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = previous ]
    "$nft" list set inet clash fakeip_whitelist | grep -Fq "198.51.100.250"
    "$nft" list set inet clash fakeip_whitelist | grep -Fq "192.0.2.128/25"
    apply_fakeip_whitelist_replacement "$w/new-whitelist"
    "$nft" list set inet clash fakeip_whitelist | grep -Fq "192.0.2.0/25"

    # An earlier mutation can fail even when the last operation gets an ACK.
    # direct_subnets does not exist yet; the Fake-IP change must roll back.
    generation=$("$w/helper" nft-generation)
    if printf "%s\n" "set direct_subnets" "set fakeip_whitelist" "0 0" |
        "$w/helper" apply-nft-set-update "$generation" 2>"$w/early-mutation-error"; then
        echo "The terminal ACK masked an earlier mutation error" >&2
        exit 1
    fi
    grep -Fq "transaction rejected" "$w/early-mutation-error"
    "$nft" list set inet clash fakeip_whitelist | grep -Fq "192.0.2.0/25"
    [ "$("$w/helper" nft-generation)" = "$generation" ]

    apply_fakeip_whitelist_replacement "$w/new-whitelist"
    [ "$("$w/helper" nft-generation)" = "$generation" ]
    "$nft" -a list chain inet clash CLASH_GROUPED | cmp - "$w/grouped-before-whitelist"
    "$nft" -a list chain inet clash CLASH_MARK | cmp - "$w/plain-before-whitelist"
    apply_fakeip_whitelist_replacement /dev/null
    if "$nft" list set inet clash fakeip_whitelist | grep -Fq "elements ="; then
        echo "Empty Fake-IP list did not clear the live set" >&2
        exit 1
    fi
    apply_fakeip_whitelist_replacement "$w/old-whitelist"
    capture_table before-refresh
    "$w/helper" grouped-refresh-batch "$w/old" "$w/new" "$w/before-refresh.json" > "$w/refresh"
    if grep -Eq "^(add|delete) (set|element) inet clash fp_000000000000\b" "$w/refresh"; then
        echo "unchanged set was rewritten" >&2
        exit 1
    fi
    if "$w/helper" grouped-refresh-batch "$w/old" "$w/new" "$w/before-refresh.json" "$w/invalid-whitelist" > "$w/invalid" 2>/dev/null; then
        echo "invalid whitelist unexpectedly accepted" >&2
        exit 1
    fi
    nft() { command "$nft" "$@"; }
    render_bypass_set_replacement fakeip_whitelist "$w/new-whitelist" "$w"
    cat "$w/bypass-replacement.nft" >> "$w/refresh"
    cp "$w/refresh" "$w/rejected"
    printf "%s\n" "delete chain inet clash no_such_chain" >> "$w/rejected"
    "$nft" -j -s list chain inet clash CLASH_MARK > "$w/parent-before.json"
    "$nft" -a list table inet clash > "$w/before"
    if "$nft" -f "$w/rejected" 2>"$w/error"; then
        echo "invalid transaction unexpectedly succeeded" >&2
        exit 1
    fi
    "$nft" -a list table inet clash > "$w/after-rejection"
    cmp "$w/before" "$w/after-rejection"
    # A late rule referencing a set slated for deletion must reject the whole batch.
    "$nft" add rule inet clash CLASH_GROUPED ip daddr @fp_0123456789ab counter comment concurrent_reference
    "$nft" -a list table inet clash > "$w/before-reference"
    if "$nft" -f "$w/refresh" 2>"$w/reference-error"; then
        echo "Refresh deleted a set referenced by a concurrent rule" >&2
        exit 1
    fi
    "$nft" -a list table inet clash | cmp - "$w/before-reference"
    handle=$("$nft" -a list chain inet clash CLASH_GROUPED | awk "/concurrent_reference/ {print \$NF}")
    "$nft" delete rule inet clash CLASH_GROUPED handle "$handle"
    "$nft" add rule inet clash CLASH_GROUPED counter comment concurrent_edit
    "$nft" -f "$w/refresh"
    handle=$("$nft" -a list chain inet clash CLASH_GROUPED | awk "/concurrent_edit/ {print \$NF}")
    [ -n "$handle" ] || { echo "Refresh erased a concurrent rule" >&2; exit 1; }
    "$nft" delete rule inet clash CLASH_GROUPED handle "$handle"
    "$nft" -a list chain inet clash CLASH_MARK | grep -Fq "counter packets 17 bytes 680"
    "$nft" list chain inet clash CLASH_MARK > "$w/parent"
    "$nft" list table inet clash > "$w/incremental"
    "$nft" list chain inet clash CLASH_GROUPED > "$w/incremental-grouped"
    for set in fakeip_whitelist fp_000000000000 fp_0123456789ab; do
        "$nft" list set inet clash "$set" > "$w/incremental-$set"
    done
    "$nft" list set inet clash fakeip_whitelist | grep -Fq "192.0.2.0/25"
    "$nft" -a -j -s list set inet clash fakeip_whitelist > "$w/live-whitelist"
    "$nft" -a -t list set inet clash fakeip_whitelist > "$w/live-whitelist.text"
    "$w/helper" verify-fakeip-whitelist "$w/new-whitelist" "$w/live-whitelist.text" < "$w/live-whitelist"
    if "$w/helper" verify-fakeip-whitelist "$w/old-whitelist" "$w/live-whitelist.text" < "$w/live-whitelist" 2>/dev/null; then
        echo "Old CIDRs were accepted as the live whitelist" >&2
        exit 1
    fi
    "$nft" "add set inet clash audit_concat { type ipv4_addr . inet_service; }"
    capture_table live-table
    "$nft" delete set inet clash audit_concat
    "$w/helper" verify-grouped-policy "$w/new" "$w/new-whitelist" "$w/parent-before.json" "$w/live-table.text" < "$w/live-table.json"
    "$nft" "add set inet clash direct_subnets { type ipv4_addr; flags interval; auto-merge; }"
    "$nft" "add element inet clash direct_subnets { 198.51.100.0/24 }"
    "$nft" -j -s list table inet clash > "$w/direct-before.json"
    "$nft" flush set inet clash direct_subnets
    capture_table direct-after
    if "$w/helper" verify-grouped-policy "$w/new" "$w/new-whitelist" "$w/direct-before.json" "$w/direct-after.text" < "$w/direct-after.json"; then
        echo "Grouped confirmation ignored changes to the live DIRECT set" >&2
        exit 1
    fi
    "$nft" delete set inet clash direct_subnets
    handle=$("$nft" -a list chain inet clash CLASH_MARK | awk "/jump CLASH_GROUPED/ {print \$NF}")
    "$nft" delete rule inet clash CLASH_MARK handle "$handle"
    "$nft" insert rule inet clash CLASH_MARK jump CLASH_GROUPED
    capture_table moved-jump
    if "$w/helper" verify-grouped-policy "$w/new" "$w/new-whitelist" "$w/parent-before.json" "$w/moved-jump.text" < "$w/moved-jump.json" 2>/dev/null; then
        echo "Grouped jump moved ahead of bypass was accepted" >&2
        exit 1
    fi
    "$nft" flush chain inet clash CLASH_MARK
    grep "^add rule inet clash CLASH_MARK " "$w/initial" | "$nft" -f -
    for verdict in jump goto; do
        "$nft" insert rule inet clash CLASH_MARK ip daddr 192.0.2.1 "$verdict" CLASH_GROUPED comment duplicate-jump
        capture_table duplicate-jump
        if "$w/helper" verify-grouped-policy "$w/new" "$w/new-whitelist" "" "$w/duplicate-jump.text" < "$w/duplicate-jump.json" 2>/dev/null; then
            echo "An extra grouped $verdict was accepted" >&2
            exit 1
        fi
        handle=$("$nft" -a list chain inet clash CLASH_MARK | awk "/duplicate-jump/ {print \$NF}")
        "$nft" delete rule inet clash CLASH_MARK handle "$handle"
    done
    if "$w/helper" verify-grouped-policy "$w/old" "$w/new-whitelist" "" "$w/live-table.text" < "$w/live-table.json" 2>/dev/null; then
        echo "Old grouped sets were accepted as the live sets" >&2
        exit 1
    fi
    sed -n "s/^add rule inet clash CLASH_MARK /add rule inet clash CLASH_GROUPED /p" "$w/new" > "$w/grouped-rules"
    for drift in protocol port action order; do
        "$nft" flush chain inet clash CLASH_GROUPED
        case "$drift" in
            protocol) sed "s/meta l4proto udp/meta l4proto tcp/" "$w/grouped-rules" ;;
            port) sed "s/443, 8000/444, 8000/" "$w/grouped-rules" ;;
            action) sed "s/meta mark set 0x0001/meta mark set 0x0003/" "$w/grouped-rules" ;;
            order) tac "$w/grouped-rules" ;;
        esac > "$w/modified-rules"
        "$nft" -f "$w/modified-rules"
        capture_table modified-table
        if "$w/helper" verify-grouped-policy "$w/new" "$w/new-whitelist" "" "$w/modified-table.text" < "$w/modified-table.json" 2>/dev/null; then
            echo "Modified grouped $drift was accepted" >&2
            exit 1
        fi
    done
    "$nft" flush chain inet clash CLASH_GROUPED
    "$nft" -f "$w/grouped-rules"
    grep -Fq "192.0.2.128/25" "$w/incremental"
    if grep -Fq "fp_abcdef012345" "$w/incremental"; then exit 1; fi
    capture_table before-clear
    "$w/helper" grouped-refresh-batch "$w/new" "$w/empty" "$w/before-clear.json" "$w/empty" > "$w/clear"
    "$nft" -f "$w/clear"
    "$nft" list table inet clash > "$w/cleared"
    if grep -Fq "fp_0123456789ab" "$w/cleared" || grep -Fq "192.0.2.0/25" "$w/cleared"; then exit 1; fi
    "$nft" list chain inet clash CLASH_MARK > "$w/parent-after"
    cmp "$w/parent" "$w/parent-after"
    "$nft" delete table inet clash
    "$nft" -f "$w/initial"
    "$nft" "add element inet clash fakeip_whitelist { 192.0.2.0/25 }"
    . "$w/submit"
    nft() { command "$nft" "$@"; }
    grouped_use_regular_chain=true run_grouped_nft_batch check "$w/new"
    grouped_use_regular_chain=true run_grouped_nft_batch apply "$w/new"
    "$nft" list chain inet clash CLASH_MARK | cmp - "$w/parent"
    "$nft" list chain inet clash CLASH_GROUPED | cmp - "$w/incremental-grouped"
    for set in fakeip_whitelist fp_000000000000 fp_0123456789ab; do
        "$nft" list set inet clash "$set" | cmp - "$w/incremental-$set"
    done

    handle=$("$nft" -a list chain inet clash CLASH_MARK | awk "/@fakeip_whitelist/ {print \$NF}")
    "$nft" delete rule inet clash CLASH_MARK handle "$handle"
    "$nft" delete set inet clash fakeip_whitelist
    "$nft" "add set inet clash fakeip_whitelist { type ipv4_addr; flags interval; }"
    "$nft" "add element inet clash fakeip_whitelist { 192.0.2.0/25 }"
    if "$nft" "add element inet clash fakeip_whitelist { 192.0.2.64-192.0.2.191 }" 2> "$w/overlap-error"; then exit 1; fi
    "$nft" -j -s list set inet clash fakeip_whitelist > "$w/no-merge"
    if "$w/helper" verify-fakeip-whitelist "$w/new-whitelist" < "$w/no-merge" 2> "$w/verify-error"; then
        echo "Accepted matching whitelist without auto-merge" >&2
        exit 1
    fi
    grep -Fq "live fakeip_whitelist set does not confirm auto-merge" "$w/verify-error"
    "$nft" delete set inet clash fakeip_whitelist
    "$nft" "add set inet clash fakeip_whitelist { type ipv4_addr; flags interval; auto-merge; }"
    "$nft" "add element inet clash fakeip_whitelist { 192.0.2.0/25 }"

    "$nft" -j -s list table inet clash | sed "s/\"auto-merge\":[[:space:]]*true,[[:space:]]*//g" > "$w/legacy-table"
    "$nft" -a -s -t list table inet clash > "$w/legacy-text"
    "$nft" -j -s list chain inet clash CLASH_MARK > "$w/legacy-parent.json"
    "$w/helper" verify-grouped-policy "$w/new" "$w/new-whitelist" "$w/legacy-parent.json" "$w/legacy-text" < "$w/legacy-table"
    sed "s/# handle [0-9][0-9]*/# handle 999999/g" "$w/legacy-text" > "$w/wrong-handles"
    if "$w/helper" verify-grouped-policy "$w/new" "$w/new-whitelist" "$w/legacy-parent.json" "$w/wrong-handles" < "$w/legacy-table" 2> "$w/verify-error"; then
        echo "Accepted auto-merge evidence for a different set handle" >&2
        exit 1
    fi
    grep -Fq "live fakeip_whitelist set does not confirm auto-merge" "$w/verify-error"

    "$nft" delete set inet clash fakeip_whitelist
    "$nft" "add set inet clash fakeip_whitelist { type ipv4_addr; flags interval,constant; auto-merge; }"
    "$nft" "add element inet clash fakeip_whitelist { 192.0.2.0/25 }"
    "$nft" add chain inet clash constant_test
    "$nft" add rule inet clash constant_test ip daddr @fakeip_whitelist return
    if "$nft" flush set inet clash fakeip_whitelist 2> "$w/flush-error"; then
        echo "Unexpectedly flushed a bound constant set" >&2
        exit 1
    fi
    "$nft" -j -s list table inet clash > "$w/constant-table"
    if "$w/helper" verify-fakeip-whitelist "$w/new-whitelist" < "$w/constant-table" 2> "$w/verify-error"; then
        echo "Accepted matching whitelist with the constant flag" >&2
        exit 1
    fi
    grep -Fq "live fakeip_whitelist set must have only the interval flag" "$w/verify-error"
    if "$w/helper" verify-grouped-policy "$w/new" "$w/new-whitelist" < "$w/constant-table" 2> "$w/verify-error"; then exit 1; fi
    grep -Fq "live fakeip_whitelist set must have only the interval flag" "$w/verify-error"
    "$nft" delete chain inet clash constant_test

    "$nft" delete set inet clash fakeip_whitelist
    "$nft" "add set inet clash fakeip_whitelist { type ipv4_addr; flags interval; size 1; }"
    "$nft" "add element inet clash fakeip_whitelist { 192.0.2.0/25 }"
    "$nft" -j -s list table inet clash > "$w/limited-table"
    if "$w/helper" verify-fakeip-whitelist "$w/new-whitelist" < "$w/limited-table" 2> "$w/verify-error"; then
        echo "Accepted matching whitelist with a size limit" >&2
        exit 1
    fi
    grep -Fq "live fakeip_whitelist set has an unexpected size limit: 1" "$w/verify-error"
    if "$w/helper" verify-grouped-policy "$w/new" "$w/new-whitelist" < "$w/limited-table" 2> "$w/verify-error"; then exit 1; fi
    grep -Fq "live fakeip_whitelist set has an unexpected size limit: 1" "$w/verify-error"
    "$nft" delete set inet clash fakeip_whitelist
    "$nft" "add set inet clash fakeip_whitelist { type ipv4_addr; flags interval; auto-merge; }"
    "$nft" "add element inet clash fakeip_whitelist { 192.0.2.0/25 }"

    "$nft" "add set inet clash proxy_servers { type ipv4_addr; flags interval; size 1; }"
    "$nft" "add element inet clash proxy_servers { 192.0.2.0/25 }"
    "$nft" -j -s list set inet clash proxy_servers > "$w/limited-proxy"
    if "$w/helper" verify-proxy-server-set "$w/new-whitelist" < "$w/limited-proxy" 2> "$w/verify-error"; then exit 1; fi
    grep -Fq "live proxy_servers set has an unexpected size limit: 1" "$w/verify-error"

    "$nft" flush chain inet clash CLASH_GROUPED
    "$nft" delete set inet clash fp_0123456789ab
    "$nft" "add set inet clash fp_0123456789ab { type ipv4_addr; flags interval; size 1; }"
    "$nft" "add element inet clash fp_0123456789ab { 192.0.2.128/25 }"
    "$nft" -f "$w/grouped-rules"
    capture_table limited-grouped
    if "$w/helper" verify-grouped-policy "$w/new" "$w/new-whitelist" "" "$w/limited-grouped.text" < "$w/limited-grouped.json" 2> "$w/verify-error"; then exit 1; fi
    grep -Fq "live fp_0123456789ab set has an unexpected size limit: 1" "$w/verify-error"
' sh "$work" "${NFT_BIN:-nft}"
echo 'Grouped nft replacement, removal, rollback and rebuild parity passed.'

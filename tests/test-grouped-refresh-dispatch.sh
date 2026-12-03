#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
go_bin=${GO_BIN:-go}
"$go_bin" build -o "$work/helper" "$root/luci-app-asclash/experimental/cidr-prepare.go"
sed -n -e '/^changed_firewall_policy_components() {/,/^}/p' \
    -e '/^try_grouped_refresh_transaction() (/,/^)/p' "$rules" |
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
render_grouped_port_nft_batch() { sed 's@192.0.2.0/25@192.0.2.128/25@' "$work/previous" > "$1"; }
capture_grouped_refresh_policy() { printf '%s  ./routes\n' "${TEST_POLICY:-before}"; }
remember_grouped_refresh_policy() { capture_grouped_refresh_policy > "$GROUPED_REFRESH_POLICY_FILE"; }
warn() { :; }
msg() { printf '%s\n' "$*" >> "$work/messages"; }
nft() {
    [ "$1" = -f ] || return 1
    cp "$2" "$work/submitted"
    [ "${TEST_REJECT:-0}" -eq 0 ]
}

rc=0
TEST_POLICY=changed try_grouped_refresh_transaction new-plain new || rc=$?
[ "$rc" -eq 2 ]
[ ! -e "$work/submitted" ]
grep -Fxq 'Grouped atomic refresh skipped: policy-changed (routes)' "$work/messages"
rc=0
TEST_REJECT=1 try_grouped_refresh_transaction new-plain new || rc=$?
[ "$rc" -eq 1 ]
cmp "$work/previous" "$work/fakeip_port_groups.nft"
[ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = old ]
[ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = old-plain ]
try_grouped_refresh_transaction new-plain new
[ "$(cat "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE")" = new ]
[ "$(cat "$FAKEIP_WHITELIST_DIGEST_FILE")" = new-plain ]
grep -Fq 'flush set inet clash fakeip_whitelist' "$work/submitted"
grep -Fq 'flush chain inet clash CLASH_GROUPED' "$work/submitted"
grep -Fq '192.0.2.128/25' "$work/fakeip_port_groups.nft"
try_grouped_refresh_transaction new-plain newer
if grep -Fq fakeip_whitelist "$work/submitted"; then
    echo 'unchanged whitelist was rewritten' >&2
    exit 1
fi
echo 'Grouped refresh dispatch, rollback and confirmation tests passed.'

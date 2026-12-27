#!/usr/bin/env bash
# All kernel mutations are confined to a fresh user and network namespace.
set -euo pipefail
debug=$(realpath -e "$1")
release=$(realpath -e "$2")

work=$(mktemp -d "$TMPDIR"/asclash-nft.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
cd "$work"
unshare -Urn bash -eu -o pipefail -s -- "$debug" "$release" <<'NS'
debug=$1
release=$2
cat >batch <<'EOF'
create table inet clash
add chain inet clash CLASH_MARK
add chain inet clash CLASH_GROUPED
add rule inet clash CLASH_MARK jump CLASH_GROUPED
add set inet clash fakeip_whitelist { type ipv4_addr; flags interval; auto-merge; }
add element inet clash fakeip_whitelist { 192.0.2.0/24 }
add set inet clash proxy_servers { type ipv4_addr; flags interval; auto-merge; }
add set inet clash direct_subnets { type ipv4_addr; flags interval; auto-merge; }
EOF
nft -f batch
echo 192.0.2.0/24 >expected
: >empty
snapshot() {
    nft -a -t list table inet clash >text
    nft -a -j -s -t list table inet clash >meta
}
same() {
    "$debug" "$@" <meta >debug.out
    "$release" "$@" <meta >release.out
    cmp debug.out release.out
}
snapshot
same nft-generation
same nft-next-generation
same verify-empty-grouped-policy
same live-nft-set-digest fakeip_whitelist text expected
same verify-live-fakeip-whitelist expected text
same verify-live-grouped-policy empty expected "" text
same write-nft-rollback-table text
for action in capture-live-nft-policy confirm-grouped-rebuild; do
    args=("$action")
    if [[ $action == confirm* ]]; then args+=(empty expected text empty empty); fi
    for variant in debug release; do
        "${!variant}" "${args[@]}" <meta | python3 -c 'import sys,json;print(json.dumps(json.load(sys.stdin),sort_keys=True))' >"$variant.json"
    done
    cmp debug.json release.json
done
echo 198.51.100.0/24 >next
same plan-nft-ipv4-set-update fakeip_whitelist next text
gen=$("$release" nft-generation)
"$release" apply-nft-set-update "$gen" <release.out
snapshot
same verify-live-fakeip-whitelist next text
if "$release" apply-nft-set-update "$gen" < <(echo 'set fakeip_whitelist'); then exit 1; fi
same verify-live-fakeip-whitelist next text
hash=$("$debug" nft-rebuild-shape <batch)
gen=$("$release" nft-generation)
"$debug" plan-nft-set-update "$hash" debug.plan /proc/meminfo missing "$gen" <batch >debug.cache
"$release" plan-nft-set-update "$hash" release.plan /proc/meminfo missing "$gen" <batch >release.cache
cmp debug.plan release.plan
cmp debug.cache release.cache
"$release" apply-nft-set-update "$gen" <release.plan
snapshot
same verify-live-fakeip-whitelist expected text
nft 'add set inet clash wan_intercept_exclusions { type ifname; }'
printf 'lo\nclash-tun\nwan0\n' | "$release" apply-nft-wan-exclusions "$("$release" nft-generation)"
nft list set inet clash wan_intercept_exclusions | grep -q wan0
snapshot
same write-nft-rollback-table text
nft delete table inet clash
nft -f release.out
snapshot
same verify-live-fakeip-whitelist expected text
echo 'Isolated nft generation, updates, stale generation rejection and rollback passed'
NS

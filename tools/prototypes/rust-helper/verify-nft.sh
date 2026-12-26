#!/usr/bin/env bash
# All kernel mutations are confined to a fresh user and network namespace.
set -euo pipefail
go=$(realpath -e "$1")
rs=$(realpath -e "$2")
[[ $(stat -f -c %T /tmp) == tmpfs ]]
work=$(mktemp -d /tmp/asclash-nft.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
cd "$work"
unshare -Urn bash -eu -o pipefail -s -- "$go" "$rs" <<'NS'
go=$1
rs=$2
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
    "$go" "$@" <meta >go.out
    "$rs" "$@" <meta >rs.out
    cmp go.out rs.out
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
    for prog in "$go" "$rs"; do
        "$prog" "${args[@]}" <meta | python3 -c 'import sys,json;print(json.dumps(json.load(sys.stdin),sort_keys=True))' >"$(basename "$prog").json"
    done
    cmp "$(basename "$go").json" "$(basename "$rs").json"
done
echo 198.51.100.0/24 >next
same plan-nft-ipv4-set-update fakeip_whitelist next text
gen=$("$rs" nft-generation)
"$rs" apply-nft-set-update "$gen" <rs.out
snapshot
same verify-live-fakeip-whitelist next text
if "$rs" apply-nft-set-update "$gen" < <(echo 'set fakeip_whitelist'); then exit 1; fi
same verify-live-fakeip-whitelist next text
hash=$("$go" nft-rebuild-shape <batch)
gen=$("$rs" nft-generation)
"$go" plan-nft-set-update "$hash" go.plan /proc/meminfo missing "$gen" <batch >go.cache
"$rs" plan-nft-set-update "$hash" rs.plan /proc/meminfo missing "$gen" <batch >rs.cache
cmp go.plan rs.plan
cmp go.cache rs.cache
"$rs" apply-nft-set-update "$gen" <rs.plan
snapshot
same verify-live-fakeip-whitelist expected text
nft 'add set inet clash wan_intercept_exclusions { type ifname; }'
printf 'lo\nclash-tun\nwan0\n' | "$rs" apply-nft-wan-exclusions "$("$rs" nft-generation)"
nft list set inet clash wan_intercept_exclusions | grep -q wan0
snapshot
same write-nft-rollback-table text
nft delete table inet clash
nft -f rs.out
snapshot
same verify-live-fakeip-whitelist expected text
echo 'Isolated nft generation, updates, stale generation rejection and rollback passed'
NS

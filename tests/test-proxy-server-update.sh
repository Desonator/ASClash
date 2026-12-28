#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"${GO_BIN:-go}" build -o "$work/helper" \
    "$root/luci-app-asclash/src/cidr-intersect/cidr-prepare.go" \
    "$root/luci-app-asclash/src/cidr-intersect/nft-generation_linux.go" \
    "$root/luci-app-asclash/src/cidr-intersect/nft-set-elements_linux.go"

sed -n -e '/^extract_server_ips() {/,/^}/p' -e '/^collect_firewall_server_ips() {/,/^}/p' \
    -e '/^live_nft_set_digest() (/,/^)/p' -e '/^proxy_servers_live_digest() {/,/^}/p' -e '/^update_rules() {/,/^}/p' \
    -e '/^read_bypass_set_references() {/,/^}/p' -e '/^replace_proxy_servers() (/,/^)/p' \
    -e '/^plan_nft_ipv4_set_update() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" |
    sed "s@/tmp/clash@$work@g" > "$work/functions"
sed -n -e '/^extract_subscription_ips() {/,/^}/p' -e '/^cache_subscription_ips() {/,/^}/p' \
    -e '/^extract_proxy_providers() {/,/^}/p' "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" |
    sed "s@/tmp/clash@$work@g" > "$work/subscription-functions"

unshare -Urn sh -eu -s "$work" "${NFT_BIN:-nft}" <<'EOF'
work=$1
real_nft=$2
. "$work/functions"
CONFIG_FILE="$work/config"
firewall_config_snapshot="$work/snapshot"
mkdir "$firewall_config_snapshot"
printf '%s\n' static.example static.example > "$firewall_config_snapshot/proxy-servers"
printf '%s\n' 'example|./example.yaml|0' > "$firewall_config_snapshot/subscription-providers"
SUBSCRIPTION_CACHE_FILE="$work/subscription"
PROXY_SERVERS_APPLIED_FILE="$work/applied"
ASCLASH_UPDATE_DEFERRED=false
ASCLASH_PROVIDER_GO_HELPER="$work/helper"
cat > "$CONFIG_FILE" <<'YAML'
proxies:
  - name: static
    server: "static.example" # comment
proxy-providers:
  example:
    type: file
YAML

msg() { :; }
warn() { :; }
bypass_set_memory_available() { [ "${LOW_MEMORY:-false}" = false ]; }
update_fakeip_whitelist_sets() { :; }
cache_subscription_ips() {
    if [ "${FAIL_SUBSCRIPTION:-false}" = true ]; then
        ASCLASH_UPDATE_DEFERRED=true
        return 0
    fi
    printf '%s\n' 192.0.2.11 > "$SUBSCRIPTION_CACHE_FILE"
}
extract_proxy_providers() { printf '%s\n' 'unexpected provider parsing' >&2; exit 90; }
is_valid_ip() { case "$1" in 192.0.2.*) return 0 ;; esac; return 1; }
resolve_domain() {
    [ "$1" = static.example ] || return 1
    printf '%s\n' "$1" >> "$work/lookups"
    [ "${FAIL_DNS:-false}" = false ] || return 1
    [ "${STATIC_IPV6_ONLY:-false}" = false ] || return 0
    printf '%s\n' "${STATIC_IP:-192.0.2.20}"
}
nft() {
    if [ "${FAIL_TABLE_READ:-false}" = true ] && [ "$*" = '-a -s -t list table inet clash' ]; then
        return 1
    elif [ "$1" = -j ] && [ "${FAIL_READBACK:-false}" = true ]; then
        return 1
    elif [ "$1" = -j ] && [ "${LEGACY_JSON:-false}" = true ]; then
        command "$real_nft" "$@" | sed 's/,[[:space:]]*"auto-merge":[[:space:]]*true//g'
    elif [ "$1" = -a ] && [ "${FAIL_TEXT_READBACK:-false}" = true ]; then
        return 1
    elif [ "$1" = -a ] && [ "${DRIFT_DURING_READBACK:-false}" = true ]; then
        command "$real_nft" "$@" &&
            command "$real_nft" 'add element inet clash proxy_servers { 192.0.2.99 }'
    else
        command "$real_nft" "$@"
    fi
}
profile_run() {
    profile="$1"
    shift
    if [ "$profile" != proxy_nft_commit ]; then
        "$@"
        return $?
    fi
    if [ "${DRIFT_BEFORE_COMMIT:-false}" = true ]; then
        command "$real_nft" 'add element inet clash proxy_servers { 192.0.2.99 }' || return 1
    fi
    [ "${FAIL_COMMIT:-false}" = false ] || return 1
    "$@" || return $?
    if [ "${DRIFT_AFTER_COMMIT:-false}" = true ]; then
        command "$real_nft" 'add element inet clash proxy_servers { 192.0.2.99 }' || return 1
    fi
    [ "${INTERRUPT_AFTER_COMMIT:-false}" = false ] || return 143
}
hash() { [ "$1" = nft ]; }

nft add table inet clash
nft 'add set inet clash proxy_servers { type ipv4_addr; flags interval; auto-merge; }'
nft 'add element inet clash proxy_servers { 192.0.2.10, 192.0.2.20 }'
nft add chain inet clash CLASH_MARK
nft add chain inet clash output
nft 'add rule inet clash CLASH_MARK ip daddr @proxy_servers return'
nft 'add rule inet clash output ip saddr @proxy_servers return'
nft 'add rule inet clash output ip daddr @proxy_servers return'
nft -a -s -t list chain inet clash output > "$work/output-before"
printf '%s\n' 192.0.2.10 192.0.2.20 > "$PROXY_SERVERS_APPLIED_FILE"
LEGACY_JSON=true proxy_servers_live_digest "$PROXY_SERVERS_APPLIED_FILE" > "$work/legacy-digest"
grep -Eq '^[0-9a-f]{64}$' "$work/legacy-digest"
if LEGACY_JSON=true FAIL_TEXT_READBACK=true proxy_servers_live_digest "$PROXY_SERVERS_APPLIED_FILE" > "$work/legacy-digest"; then exit 1; fi
[ ! -s "$work/legacy-digest" ]
if LEGACY_JSON=true DRIFT_DURING_READBACK=true proxy_servers_live_digest "$PROXY_SERVERS_APPLIED_FILE" > "$work/legacy-digest"; then exit 1; fi
[ ! -s "$work/legacy-digest" ]
nft 'delete element inet clash proxy_servers { 192.0.2.99 }'

update_rules
[ ! -e "$SUBSCRIPTION_CACHE_FILE" ]
printf '%s\n' '198.18.0.1/16|' > "$firewall_config_snapshot/fake-ip"
update_rules
[ ! -e "$SUBSCRIPTION_CACHE_FILE" ]
printf '%s\n' '198.18.0.0/15|blacklist' > "$firewall_config_snapshot/fake-ip"
printf '%s\n' preserved > "$PROXY_SERVERS_APPLIED_FILE.nft-digest"
LOW_MEMORY=true FAIL_COMMIT=true update_rules
[ "$ASCLASH_UPDATE_DEFERRED" = true ]
printf '%s\n' 192.0.2.10 192.0.2.20 | cmp - "$PROXY_SERVERS_APPLIED_FILE"
grep -Fxq preserved "$PROXY_SERVERS_APPLIED_FILE.nft-digest"
nft list set inet clash proxy_servers | grep -q 192.0.2.10
ASCLASH_UPDATE_DEFERRED=false
if FAIL_TABLE_READ=true update_rules; then
    echo 'Injected nft layout read failure was ignored' >&2
    exit 1
fi
printf '%s\n' 192.0.2.10 192.0.2.20 | cmp - "$PROXY_SERVERS_APPLIED_FILE"
nft list set inet clash proxy_servers | grep -q 192.0.2.10

if DRIFT_BEFORE_COMMIT=true update_rules; then
    echo 'Stale proxy transaction unexpectedly succeeded' >&2
    exit 1
fi
printf '%s\n' 192.0.2.10 192.0.2.20 | cmp - "$PROXY_SERVERS_APPLIED_FILE"
grep -Fxq preserved "$PROXY_SERVERS_APPLIED_FILE.nft-digest"
nft list set inet clash proxy_servers | grep -Fq 192.0.2.99
nft 'delete element inet clash proxy_servers { 192.0.2.99 }'

if FAIL_COMMIT=true update_rules; then
    echo 'Injected nft commit failure was ignored' >&2
    exit 1
fi
[ "$(cat "$SUBSCRIPTION_CACHE_FILE")" = 192.0.2.11 ]
printf '%s\n' 192.0.2.10 192.0.2.20 | cmp - "$PROXY_SERVERS_APPLIED_FILE"
grep -Fxq preserved "$PROXY_SERVERS_APPLIED_FILE.nft-digest"
nft list set inet clash proxy_servers | grep -q 192.0.2.10

# An unreadable subscription with no cache must not flush live exclusions.
rm -f "$SUBSCRIPTION_CACHE_FILE"
ASCLASH_UPDATE_DEFERRED=false
FAIL_SUBSCRIPTION=true update_rules
[ "$ASCLASH_UPDATE_DEFERRED" = true ]
[ ! -e "$SUBSCRIPTION_CACHE_FILE" ]
nft list set inet clash proxy_servers | grep -q 192.0.2.10
nft list set inet clash proxy_servers | grep -q 192.0.2.20

ASCLASH_UPDATE_DEFERRED=false
FAIL_DNS=true update_rules
[ "$ASCLASH_UPDATE_DEFERRED" = true ]
nft list set inet clash proxy_servers | grep -q 192.0.2.10
nft list set inet clash proxy_servers | grep -q 192.0.2.20

mv "$firewall_config_snapshot/proxy-servers" "$work/proxy-servers"
update_rules
[ "$ASCLASH_UPDATE_DEFERRED" = true ]
nft list set inet clash proxy_servers | grep -q 192.0.2.10
mv "$work/proxy-servers" "$firewall_config_snapshot/proxy-servers"

ASCLASH_UPDATE_DEFERRED=false
: > "$work/lookups"
update_rules
[ "$ASCLASH_UPDATE_DEFERRED" = false ]
[ "$(cat "$work/lookups")" = static.example ]
nft list set inet clash proxy_servers | grep -q 192.0.2.11
nft list set inet clash proxy_servers | grep -q 192.0.2.20
printf '%s\n' 192.0.2.11 192.0.2.20 | cmp - "$PROXY_SERVERS_APPLIED_FILE"
nft -a -s -t list chain inet clash output | cmp - "$work/output-before"
# An unchanged complete list must not submit another transaction.
FAIL_COMMIT=true update_rules

# The recorded IPs match the desired list, but the active set was reset.
nft flush set inet clash proxy_servers
nft 'add element inet clash proxy_servers { 192.0.2.99 }'
update_rules
nft list set inet clash proxy_servers | grep -q 192.0.2.11
nft list set inet clash proxy_servers | grep -q 192.0.2.20
if nft list set inet clash proxy_servers | grep -q 192.0.2.99; then exit 1; fi
FAIL_COMMIT=true update_rules

mv "$firewall_config_snapshot/subscription-providers" "$work/providers"
ASCLASH_UPDATE_DEFERRED=false
update_rules
[ "$ASCLASH_UPDATE_DEFERRED" = true ]
printf '%s\n' 192.0.2.11 192.0.2.20 | cmp - "$PROXY_SERVERS_APPLIED_FILE"

# A valid empty manifest must ignore the old subscription IP cache.
: > "$firewall_config_snapshot/subscription-providers"
ASCLASH_UPDATE_DEFERRED=false
update_rules
[ "$ASCLASH_UPDATE_DEFERRED" = false ]
printf '%s\n' 192.0.2.20 | cmp - "$PROXY_SERVERS_APPLIED_FILE"

# A DNS change replaces the old exclusion without a firewall restart.
STATIC_IP=192.0.2.21 update_rules
printf '%s\n' 192.0.2.21 | cmp - "$PROXY_SERVERS_APPLIED_FILE"
nft list set inet clash proxy_servers | grep -q 192.0.2.21
if nft list set inet clash proxy_servers | grep -q 192.0.2.20; then exit 1; fi
if DRIFT_AFTER_COMMIT=true STATIC_IP=192.0.2.22 update_rules; then
    echo 'Concurrent modification of committed proxy set was confirmed' >&2
    exit 1
fi
[ ! -e "$PROXY_SERVERS_APPLIED_FILE" ]
STATIC_IP=192.0.2.22 update_rules
printf '%s\n' 192.0.2.22 | cmp - "$PROXY_SERVERS_APPLIED_FILE"
if nft list set inet clash proxy_servers | grep -Fq 192.0.2.99; then exit 1; fi

mv() {
    for destination do :; done
    if [ "${FAIL_CONFIRM_WRITE:-false}" = true ] && [ "$destination" = "$PROXY_SERVERS_APPLIED_FILE" ]; then
        return 1
    fi
    command mv "$@"
}
retry_ip=22
for fault in INTERRUPT_AFTER_COMMIT FAIL_READBACK FAIL_CONFIRM_WRITE; do
    retry_ip=$((retry_ip + 1))
    if (
        export "$fault=true" STATIC_IP="192.0.2.$retry_ip"
        update_rules
    ); then
        echo "Unconfirmed proxy set accepted after $fault" >&2
        exit 1
    fi
    [ ! -e "$PROXY_SERVERS_APPLIED_FILE" ]
    nft list set inet clash proxy_servers | grep -Fq "192.0.2.$retry_ip"
    STATIC_IP="192.0.2.$retry_ip" update_rules
    printf '192.0.2.%s\n' "$retry_ip" | cmp - "$PROXY_SERVERS_APPLIED_FILE"
done
STATIC_IPV6_ONLY=true update_rules
[ "$ASCLASH_UPDATE_DEFERRED" = false ]
[ -f "$PROXY_SERVERS_APPLIED_FILE" ] && [ -z "$(cat "$PROXY_SERVERS_APPLIED_FILE")" ]
if nft list set inet clash proxy_servers | grep -Fq "192.0.2.$retry_ip"; then exit 1; fi

# Run the real subscription cache and firewall refresh with rotating DNS.
. "$work/subscription-functions"
ASCLASH_PROFILE_FILE=""
get_providers_base_dir() { printf '%s\n' "$work"; }
profile_now_ms() { printf '0\n'; }
extract_servers_from_subscription() { cat "$1"; }
printf '%s\n' 'shared|./shared|0' > "$firewall_config_snapshot/subscription-providers"
printf '%s\n' shared.example six.example > "$work/shared"
printf '%s\n' shared.example six.example > "$firewall_config_snapshot/proxy-servers"
resolve_domain() {
    printf '%s\n' "$1" >> "$work/lookups"
    case "$1" in
        six.example) return 0 ;;
        shared.example)
            if [ "$(grep -Fxc shared.example "$work/lookups")" -gt 1 ]; then
                printf '192.0.2.99\n'
            else
                printf '192.0.2.%s\n' "$TEST_FIRST_IP" 42
            fi
            [ "${FAIL_DNS:-false}" = false ]
            ;;
        *) return 1 ;;
    esac
}
for TEST_FIRST_IP in 40 41; do
    : > "$work/lookups"
    update_rules
    printf '%s\n' shared.example six.example | cmp - "$work/lookups"
    printf '192.0.2.%s\n' "$TEST_FIRST_IP" 42 | cmp - "$SUBSCRIPTION_CACHE_FILE"
    cmp "$SUBSCRIPTION_CACHE_FILE" "$PROXY_SERVERS_APPLIED_FILE"
    nft list set inet clash proxy_servers | grep -q "192.0.2.$TEST_FIRST_IP"
    if nft list set inet clash proxy_servers | grep -Fq 192.0.2.99; then exit 1; fi
done
: > "$work/lookups"
FAIL_DNS=true collect_firewall_server_ips update > "$work/rebuild-ips"
cmp "$PROXY_SERVERS_APPLIED_FILE" "$work/rebuild-ips"
[ ! -s "$work/lookups" ]
(
    firewall_config_snapshot="$work/replaced-snapshot"
    mkdir "$firewall_config_snapshot"
    : > "$firewall_config_snapshot/subscription-providers"
    printf '%s\n' shared.example > "$firewall_config_snapshot/proxy-servers"
    TEST_FIRST_IP=45 collect_firewall_server_ips update > "$work/rebuild-ips"
    printf '%s\n' 192.0.2.42 192.0.2.45 | cmp - "$work/rebuild-ips"
    printf '%s\n' shared.example | cmp - "$work/lookups"
)
: > "$work/lookups"
FAIL_DNS=true update_rules
[ "$ASCLASH_UPDATE_DEFERRED" = true ]
printf '%s\n' shared.example six.example | cmp - "$work/lookups"
printf '%s\n' 192.0.2.41 192.0.2.42 | cmp - "$SUBSCRIPTION_CACHE_FILE"
cmp "$SUBSCRIPTION_CACHE_FILE" "$PROXY_SERVERS_APPLIED_FILE"

# Custom references must prevent a replacement before clearing confirmation.
nft add chain inet clash custom
nft 'add rule inet clash custom ip daddr @proxy_servers counter return'
cp "$PROXY_SERVERS_APPLIED_FILE.nft-digest" "$work/digest-before"
if printf '%s\n' 192.0.2.43 | replace_proxy_servers; then exit 1; fi
cmp "$SUBSCRIPTION_CACHE_FILE" "$PROXY_SERVERS_APPLIED_FILE"
cmp "$work/digest-before" "$PROXY_SERVERS_APPLIED_FILE.nft-digest"
nft delete chain inet clash custom

# Whitelist mode keeps a populated set without exclusion rules.
nft flush chain inet clash CLASH_MARK
nft flush chain inet clash output
printf '%s\n' 192.0.2.43 | replace_proxy_servers
printf '%s\n' 192.0.2.43 | cmp - "$PROXY_SERVERS_APPLIED_FILE"
EOF
printf '%s\n' 'Proxy server commit retry and incomplete static DNS checks passed.'

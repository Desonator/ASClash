#!/bin/sh
# Verify the DNS preparation runs before the operation lock, and never
# publishes partial or stale inputs.
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/runtime" "$tmp/projection"
p="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
sed -n -e '/^proxy_dns_refresh_inputs() (/,/^)/p' \
    -e '/^prepare_proxy_dns_refresh() (/,/^)/p' \
    -e '/^prepared_proxy_dns_is_current() {/,/^}/p' \
    -e '/^apply_prepared_proxy_dns() {/,/^}/p' \
    -e '/^run_prepared_update() {/,/^}/p' "$p" |
    sed -e "s@/var/run/asclash-proxy-dns.flock@$tmp/dns.lock@g" -e "s@/tmp/clash@$tmp/runtime@g" > "$tmp/impl"
. "$tmp/impl"
CONFIG_FILE="$tmp/config"
SETTINGS_FILE="$tmp/settings"
readonly SUBSCRIPTION_CACHE_FILE="$tmp/runtime/cache"
ASCLASH_PROFILE_FILE="$tmp/profile"
scenario=ok
printf 'provider|./provider|300\n' > "$tmp/providers"
printf original > "$CONFIG_FILE"
printf settings > "$SETTINGS_FILE"
printf provider-original > "$tmp/provider"
printf generation-1 > "$tmp/generation"
printf route1 > "$tmp/routes"
printf old > "$SUBSCRIPTION_CACHE_FILE"
printf old-live > "$tmp/live"
nft() { [ "$*" = '-t list table inet clash' ]; }
ip() { cat "$tmp/routes"; }
uci() { printf 'stable-dhcp\n'; }
get_providers_base_dir() { printf '%s\n' "$tmp"; }
grouped_nft_generation() { [ "$1" = nft-generation ] || return 2; cat "$tmp/generation"; }
msg() { :; }
warn() { printf '%s\n' "$*" >> "$tmp/warnings"; }
(
    firewall_config_snapshot="$tmp/projection"
    cp "$CONFIG_FILE" "$firewall_config_snapshot/source"
    printf 'first|./provider|300\nsecond|./provider two|300\n' > "$firewall_config_snapshot/subscription-providers"
    cp "$tmp/provider" "$tmp/provider two"
    sha256sum() {
        if [ "$#" -gt 0 ]; then
            printf '%s\n' "$@" >> "$tmp/batch-args"
            if [ "${fail_batch:-false}" = true ]; then
                command sha256sum "$1"
                return 1
            fi
        fi
        command sha256sum "$@"
    }
    proxy_dns_refresh_inputs > "$tmp/input-before"
    printf '%s\n' "$tmp/provider" "$tmp/provider two" > "$tmp/expected-args"
    if ! cmp -s "$tmp/expected-args" "$tmp/batch-args"; then
        echo 'Provider fingerprints were not read in one batch' >&2
        exit 1
    fi
    if grep -Fq "$tmp/provider" "$tmp/input-before"; then exit 1; fi
    cp "$tmp/provider two" "$tmp/provider three"
    sed 's/provider two/provider three/' "$firewall_config_snapshot/subscription-providers" > "$tmp/renamed"
    mv "$tmp/renamed" "$firewall_config_snapshot/subscription-providers"
    proxy_dns_refresh_inputs > "$tmp/input-path-change"
    if cmp -s "$tmp/input-before" "$tmp/input-path-change"; then exit 1; fi
    printf new-content > "$tmp/provider three"
    proxy_dns_refresh_inputs > "$tmp/input-content-change"
    if cmp -s "$tmp/input-path-change" "$tmp/input-content-change"; then exit 1; fi
    if fail_batch=true proxy_dns_refresh_inputs > "$tmp/input-failed"; then exit 1; fi
)
prepare_firewall_config_snapshot() {
    firewall_config_snapshot=$(mktemp -d "$tmp/projection/project.XXXXXX")
    cp "$CONFIG_FILE" "$firewall_config_snapshot/source"
    cp "$tmp/providers" "$firewall_config_snapshot/subscription-providers"
    printf 'static.example.test\n' > "$firewall_config_snapshot/proxy-servers"
    if [ "$scenario" != inactive ]; then
        printf '198.18.0.0/15|rule\n' > "$firewall_config_snapshot/fake-ip"
    fi
}
cache_subscription_ips() {
    # Another firewall operation can acquire the real lock while DNS runs.
    flock -n "$tmp/firewall.lock" touch "$tmp/acquired-during-dns" || return 1
    if [ "$scenario" = partial ]; then
        printf 'subscription|dns|5|3\n' >> "$ASCLASH_PROFILE_FILE"
        ASCLASH_UPDATE_DEFERRED=true
        return 0
    fi
    if [ "$scenario" = concurrent ]; then
        : > "$tmp/dns-started"
        n=0
        while [ ! -f "$tmp/dns-release" ]; do
            n=$((n + 1)); [ "$n" -lt 250 ] || return 1
            sleep 0.02
        done
    fi
    printf '198.51.100.4\n' > "$1"
    printf 'timing|subscription_dns|100|0\n' >> "$ASCLASH_PROFILE_FILE"
}
extract_server_ips() {
    [ "$1" = strict ] && grep -Fxq '198.51.100.4' "$2" || return 1
    [ "$scenario" != staticfail ] || return 1
    printf '198.51.100.4\n203.0.113.8\n'
    case "$scenario" in
        during) printf changed-during > "$tmp/provider" ;;
        configduring) printf other > "$CONFIG_FILE" ;;
    esac
    return 0
}
replace_proxy_servers() {
    [ "$scenario" != nftfail ] || return 1
    [ "$scenario" != memory ] || return 75
    cat > "$tmp/live"
}
run_update_cycle() {
    local firewall_config_snapshot prepared_proxy_dns_current=false
    ASCLASH_UPDATE_DEFERRED=false
    exec 7>>"$tmp/firewall.lock"
    flock -n 7
    case "$scenario" in
        generation) printf new-gen > "$tmp/generation" ;;
        config) printf switched > "$CONFIG_FILE" ;;
        route) printf route2 > "$tmp/routes" ;;
    esac
    if prepared_proxy_dns_is_current "$prepared_proxy_dns"; then
        prepared_proxy_dns_current=true
    fi
    prepare_firewall_config_snapshot
    case "$scenario" in
        provider) printf another-provider > "$tmp/provider" ;;
        settings) printf switched > "$SETTINGS_FILE" ;;
    esac
    local rc=0
    apply_prepared_proxy_dns "$prepared_proxy_dns" || rc=$?
    rm -rf "$firewall_config_snapshot"
    exec 7>&-
    return "$rc"
}
for scenario in partial staticfail during configduring generation config provider settings route memory nftfail ok; do
    printf old > "$SUBSCRIPTION_CACHE_FILE"
    printf old-live > "$tmp/live"
    printf original > "$CONFIG_FILE"
    printf settings > "$SETTINGS_FILE"
    printf provider-original > "$tmp/provider"
    printf generation-1 > "$tmp/generation"
    printf route1 > "$tmp/routes"
    rc=0
    : > "$tmp/warnings"
    run_prepared_update update ready || rc=$?
    if [ "$scenario" = partial ]; then
        [ "$(wc -l < "$tmp/warnings")" -eq 1 ]
        grep -Fq '3 of 5' "$tmp/warnings"
        grep -Fxq 'subscription|dns|5|3' "$ASCLASH_PROFILE_FILE"
    fi
    [ -f "$tmp/acquired-during-dns" ]
    case "$scenario" in
        ok)
            [ "$rc" -eq 0 ] && [ "$ASCLASH_UPDATE_DEFERRED" = false ]
            grep -Fxq '198.51.100.4' "$SUBSCRIPTION_CACHE_FILE"
            grep -Fxq '203.0.113.8' "$tmp/live"
            grep -Fq 'timing|subscription_dns|' "$ASCLASH_PROFILE_FILE"
            ;;
        *)
            [ "$(cat "$SUBSCRIPTION_CACHE_FILE")" = old ]
            [ "$(cat "$tmp/live")" = old-live ]
            if [ "$scenario" = nftfail ]; then [ "$rc" -eq 1 ]; else
                [ "$rc" -eq 0 ] && [ "$ASCLASH_UPDATE_DEFERRED" = true ]
            fi
            ;;
    esac
done
scenario=inactive
rm -f "$tmp/acquired-during-dns"
run_prepared_update update ready
[ ! -f "$tmp/acquired-during-dns" ]
scenario=concurrent
run_prepared_update update ready & worker=$!
n=0
while [ ! -f "$tmp/dns-started" ]; do
    n=$((n+1)); [ "$n" -lt 150 ] || exit 1
    sleep 0.02
done
run_prepared_update update ready
[ "$ASCLASH_UPDATE_DEFERRED" = true ]
rc=0
run_prepared_update wan ready || rc=$?
[ "$rc" -eq 75 ]
flock -n "$tmp/firewall.lock" true
: > "$tmp/dns-release"
wait "$worker"
printf '%s\n' 'DNS staging, stale inputs, publication, and overlapping updates passed.'

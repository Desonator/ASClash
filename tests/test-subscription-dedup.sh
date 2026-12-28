#!/bin/sh
set -eu
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT INT TERM
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RULES_SCRIPT="$SCRIPT_DIR/../luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
"${GO_BIN:-go}" build -o "$TEST_DIR/cidr-intersect" "$SCRIPT_DIR/../luci-app-asclash/src/cidr-intersect/cidr-prepare.go"
awk '
  /^extract_subscription_ips\(\) \{/ { active=1 }
  active && /^[A-Za-z_][A-Za-z0-9_]*\(\) \{/ && $0 !~ /^extract_subscription_ips\(\) \{/ { exit }
  active { print }
' "$RULES_SCRIPT" | sed "s@/tmp/clash@$TEST_DIR@g" > "$TEST_DIR/functions"
awk '
  /^cache_subscription_ips\(\) \{/ { active=1 }
  active && /^[A-Za-z_][A-Za-z0-9_]*\(\) \{/ && $0 !~ /^cache_subscription_ips\(\) \{/ { exit }
  active { print }
' "$RULES_SCRIPT" >> "$TEST_DIR/functions"
sed -n '/^extract_proxy_providers() {/,/^}/p' "$RULES_SCRIPT" >> "$TEST_DIR/functions"
. "$TEST_DIR/functions"
ASCLASH_PROFILE_FILE="$TEST_DIR/profile"
profile_now_ms() { printf '100\n'; }
msg() { :; }
get_providers_base_dir() { printf '%s\n' "$TEST_DIR"; }
profile_run() { shift; "$@"; }
CONFIG_FILE="$TEST_DIR/config.yaml"
cat > "$CONFIG_FILE" <<'YAML'
x-defaults: &provider {type: http, interval: 10}
proxy-providers: {
  one: {path: first, <<: *provider},
  two: {
    <<: *provider,
    path: second,
    interval: 20,
    health-check: {interval: 60},
  },
}
YAML
printf 'one|first|10\ntwo|second|20\n' > "$TEST_DIR/providers-expected"
if firewall_config_snapshot='' extract_proxy_providers; then exit 1; fi
mkdir "$TEST_DIR/snapshot"
firewall_config_snapshot="$TEST_DIR/snapshot"
"$TEST_DIR/cidr-intersect" read-firewall-config "$TEST_DIR/snapshot" < "$CONFIG_FILE"
extract_proxy_providers > "$TEST_DIR/providers-actual"
cmp "$TEST_DIR/providers-expected" "$TEST_DIR/providers-actual"
sed -n -e '/^extract_servers_from_subscription() {/,/^}/p' \
    -e '/^parsed_provider_cache() {/,/^}/p' "$RULES_SCRIPT" |
    sed "s@/tmp/clash@$TEST_DIR@g" > "$TEST_DIR/parser"
. "$TEST_DIR/parser"
ASCLASH_PROVIDER_GO_HELPER="$TEST_DIR/cidr-intersect"
printf '%s\n' 'vless://token@one.example:443' 'vmess://token@two.example?param' \
    'ss://token@three.example:443' 'trojan://token@four.example:443' \
    'vless://token@host.example:443?redirect=https://a@ignored.example:1234' \
    'trojan://token@fragment.example:443#label@ignored.example:4321' \
    'vless://token@[2001:db8::1]:443' 'ss://token@[::ffff:192.0.2.5]:443' \
    'vless://token@:443' 'unsupported://token@ignored.example:443' > "$TEST_DIR/urls"
printf '%s\n' one.example two.example three.example four.example host.example fragment.example 192.0.2.5 > "$TEST_DIR/urls-expected"
extract_servers_from_subscription "$TEST_DIR/urls" > "$TEST_DIR/urls-actual"
cmp "$TEST_DIR/urls-expected" "$TEST_DIR/urls-actual"
{ base64 "$TEST_DIR/urls" | tr -d '\n'; printf '\n\n'; } > "$TEST_DIR/urls-encoded"
extract_servers_from_subscription "$TEST_DIR/urls-encoded" > "$TEST_DIR/urls-actual"
cmp "$TEST_DIR/urls-expected" "$TEST_DIR/urls-actual"
base64 "$TEST_DIR/urls" | sed 's/$/  /' > "$TEST_DIR/urls-wrapped"
extract_servers_from_subscription "$TEST_DIR/urls-wrapped" > "$TEST_DIR/urls-actual"
cmp "$TEST_DIR/urls-expected" "$TEST_DIR/urls-actual"
printf '%s' 'ss://x@a:1' | base64 > "$TEST_DIR/urls-short"
extract_servers_from_subscription "$TEST_DIR/urls-short" > "$TEST_DIR/urls-actual"
printf 'a\n' | cmp - "$TEST_DIR/urls-actual"
printf '%s' 'ss://x@url-safe.example:1#???' | base64 | tr -d '=\n' | sed 'y|+/|-_|' > "$TEST_DIR/urls-safe"
grep -q '[-_]' "$TEST_DIR/urls-safe"
extract_servers_from_subscription "$TEST_DIR/urls-safe" > "$TEST_DIR/urls-actual"
printf 'url-safe.example\n' | cmp - "$TEST_DIR/urls-actual"
{ cat "$TEST_DIR/urls-short"; printf 'dGVzdA==\n'; } > "$TEST_DIR/urls-after-padding"
if extract_servers_from_subscription "$TEST_DIR/urls-after-padding" > "$TEST_DIR/urls-actual"; then exit 1; fi
[ ! -s "$TEST_DIR/urls-actual" ]
printf '%051d=invalid\n' 0 > "$TEST_DIR/urls-invalid"
if extract_servers_from_subscription "$TEST_DIR/urls-invalid" > "$TEST_DIR/urls-actual"; then exit 1; fi
[ ! -s "$TEST_DIR/urls-actual" ]
printf '%s\n' 'vless://token@:443' > "$TEST_DIR/urls-no-host"
if extract_servers_from_subscription "$TEST_DIR/urls-no-host" > "$TEST_DIR/urls-actual"; then exit 1; fi
[ ! -s "$TEST_DIR/urls-actual" ]
printf '%s\n' 'vless://token@[2001:db8::1]:443' > "$TEST_DIR/urls-v6"
extract_servers_from_subscription "$TEST_DIR/urls-v6" > "$TEST_DIR/urls-actual"
[ ! -s "$TEST_DIR/urls-actual" ]
cat "$TEST_DIR/urls-v6" "$TEST_DIR/urls-no-host" > "$TEST_DIR/urls-incomplete"
if extract_servers_from_subscription "$TEST_DIR/urls-incomplete" > "$TEST_DIR/urls-actual"; then exit 1; fi
[ ! -s "$TEST_DIR/urls-actual" ]
encoded_url() {
    printf '%s://' "$1"
    printf '%s' "$2" | base64 | tr -d '\n'
    printf '#note@ignored.example:9\n'
}
{
    encoded_url vmess '{"add":"vmess.example","port":"443","host":"ignored.example"}'
    encoded_url vmess '{"add":"192.0.2.6","port":443}'
    encoded_url ss 'aes-128-gcm:synthetic@password@ss.example:8388'
    encoded_url ss 'aes-128-gcm:synthetic@[::ffff:192.0.2.7]:8388'
    encoded_url ss 'aes-128-gcm:synthetic@2001:db8::1:8388'
} > "$TEST_DIR/inner-urls"
printf '%s\n' vmess.example 192.0.2.6 ss.example 192.0.2.7 > "$TEST_DIR/inner-expected"
extract_servers_from_subscription "$TEST_DIR/inner-urls" > "$TEST_DIR/urls-actual"
cmp "$TEST_DIR/inner-expected" "$TEST_DIR/urls-actual"
base64 "$TEST_DIR/inner-urls" | sed 'y|+/|-_|' | tr -d '=' > "$TEST_DIR/inner-wrapped"
extract_servers_from_subscription "$TEST_DIR/inner-wrapped" > "$TEST_DIR/urls-actual"
cmp "$TEST_DIR/inner-expected" "$TEST_DIR/urls-actual"
encoded_url vmess '{"add":"[2001:db8::2]","port":443}' > "$TEST_DIR/inner-v6"
extract_servers_from_subscription "$TEST_DIR/inner-v6" > "$TEST_DIR/urls-actual"
[ ! -s "$TEST_DIR/urls-actual" ]
cat > "$TEST_DIR/yaml-subscription" <<'YAML'
x-server: &server quoted.example
proxies: # subscription
  - name: first
    server: *server
    ws-opts:
      server: not-a-proxy.example
  - {name: second, server: 'flow.example'}
  - {name: placeholder, server: 0.0.0.0}
  - {name: ipv6, server: '[2001:db8::2]'}
  - {name: mapped, server: '::ffff:192.0.2.3'}
YAML
printf '%s\n' quoted.example flow.example 192.0.2.3 > "$TEST_DIR/yaml-expected"
extract_servers_from_subscription "$TEST_DIR/yaml-subscription" > "$TEST_DIR/yaml-actual"
cmp "$TEST_DIR/yaml-expected" "$TEST_DIR/yaml-actual"
printf '%s\n' 'proxies: [{server: *missing}]' > "$TEST_DIR/yaml-invalid"
if extract_servers_from_subscription "$TEST_DIR/yaml-invalid" > "$TEST_DIR/yaml-actual" 2>/dev/null; then exit 1; fi
[ ! -s "$TEST_DIR/yaml-actual" ]
printf '%s\n' 'proxies: []' > "$TEST_DIR/yaml-empty"
extract_servers_from_subscription "$TEST_DIR/yaml-empty" > "$TEST_DIR/yaml-actual"
[ ! -s "$TEST_DIR/yaml-actual" ]
for response in '<html>Subscription unavailable</html>' 'error: subscription expired'; do
    printf '%s\n' "$response" > "$TEST_DIR/yaml-invalid"
    if extract_servers_from_subscription "$TEST_DIR/yaml-invalid" > "$TEST_DIR/yaml-actual" 2>/dev/null; then exit 1; fi
    [ ! -s "$TEST_DIR/yaml-actual" ]
done
extract_servers_from_subscription() {
    cat "$1" || return 1
    [ "${FAIL_PROVIDER:-}" != "$1" ]
}
is_valid_ip() { case "$1" in 192.0.2.*) return 0;; *) return 1;; esac; }
resolve_domain() {
    printf '%s\n' "$1" >> "$TEST_DIR/lookups"
    [ "$1" != ipv6-only.example ] || return 0
    printf '%s\n' "${RESOLVED_TEST_IP:-192.0.2.50}"
    [ "$1" != fail.example ]
}
printf 'same.example\n192.0.2.1\nsame.example\n' > "$TEST_DIR/first"
printf 'same.example\nother.example\n' > "$TEST_DIR/second"
extract_subscription_ips > "$TEST_DIR/result"
[ "$(wc -l < "$TEST_DIR/lookups")" -eq 2 ]
[ "$(grep -c '^same.example$' "$TEST_DIR/lookups")" -eq 1 ]
grep -q '^subscription|servers|5|3$' "$TEST_DIR/profile"
grep -q '^subscription|dns|2|0$' "$TEST_DIR/profile"
grep -q '^timing|subscription_dns|0|0$' "$TEST_DIR/profile"
printf 'fail.example\n' >> "$TEST_DIR/second"
if extract_subscription_ips > "$TEST_DIR/result"; then exit 1; fi
[ "$(grep -c '^192.0.2.50$' "$TEST_DIR/result")" -eq 2 ]
grep -q '^subscription|dns|3|1$' "$TEST_DIR/profile"
grep -q '^timing|subscription_dns|0|1$' "$TEST_DIR/profile"
# A failed staged lookup must publish one actionable warning and preserve
# both the public cache and the live set. No provider hostnames in the warning.
(
    sed -n '/^apply_prepared_proxy_dns() {/,/^}/p' "$RULES_SCRIPT" > "$TEST_DIR/apply"
    . "$TEST_DIR/apply"
    stage="$TEST_DIR/staged"
    mkdir "$stage"
    ASCLASH_PROFILE_FILE="$stage/profile"
    ASCLASH_UPDATE_DEFERRED=false
    prepared_proxy_dns_current=false
    SUBSCRIPTION_CACHE_FILE="$TEST_DIR/public"
    printf '192.0.2.77\n' > "$SUBSCRIPTION_CACHE_FILE"
    msg() { case "$*" in WARNING:*) warn "$*" ;; esac; }
    warn() { printf '%s\n' "$*" >> "$TEST_DIR/warnings"; }
    replace_proxy_servers() { exit 1; }
    cache_subscription_ips "$stage/subscriptions" staged
    [ "$ASCLASH_UPDATE_DEFERRED" = true ]
    [ ! -e "$stage/subscriptions" ]
    ASCLASH_UPDATE_DEFERRED=false
    ASCLASH_PROFILE_FILE="$TEST_DIR/report"
    apply_prepared_proxy_dns "$stage"
    [ "$ASCLASH_UPDATE_DEFERRED" = true ]
    [ "$(cat "$SUBSCRIPTION_CACHE_FILE")" = 192.0.2.77 ]
    [ "$(wc -l < "$TEST_DIR/warnings")" -eq 1 ]
    grep -Fq '1 of 3' "$TEST_DIR/warnings"
    if grep -Fq 'example' "$TEST_DIR/warnings"; then exit 1; fi
    grep -Fxq 'subscription|dns|3|1' "$TEST_DIR/report"
)
sort() { [ "${FAIL_SORT:-false}" = false ] || return 1; command sort "$@"; }
: > "$TEST_DIR/profile"
: > "$TEST_DIR/lookups"
if FAIL_SORT=true extract_subscription_ips > "$TEST_DIR/result"; then exit 1; fi
[ ! -s "$TEST_DIR/result" ]
[ ! -s "$TEST_DIR/lookups" ]
grep -q '^timing|subscription_scan|0|1$' "$TEST_DIR/profile"
for failure in unreadable empty missing; do
    : > "$TEST_DIR/lookups"
    : > "$TEST_DIR/profile"
    case "$failure" in
        unreadable) FAIL_PROVIDER="$TEST_DIR/second" ;;
        empty) FAIL_PROVIDER=""; : > "$TEST_DIR/second" ;;
        missing) rm "$TEST_DIR/second" ;;
    esac
    if extract_subscription_ips > "$TEST_DIR/result"; then exit 1; fi
    [ ! -s "$TEST_DIR/result" ]
    [ ! -s "$TEST_DIR/lookups" ]
    grep -q '^subscription|provider_errors|1|0$' "$TEST_DIR/profile"
done
SUBSCRIPTION_CACHE_FILE="$TEST_DIR/cache"
# Simulate an interrupted refresh left by an older package.
SUBSCRIPTION_LOCK_FILE="$TEST_DIR/clash_subscription.lock"
mkdir "$SUBSCRIPTION_LOCK_FILE"
sleep() { echo 'Subscription refresh waited on the legacy lock' >&2; exit 1; }
printf '192.0.2.77\n' > "$SUBSCRIPTION_CACHE_FILE"
ASCLASH_UPDATE_DEFERRED=false
cache_subscription_ips
[ "$ASCLASH_UPDATE_DEFERRED" = true ]
[ "$(cat "$SUBSCRIPTION_CACHE_FILE")" = 192.0.2.77 ]
printf 'same.example\n' > "$TEST_DIR/second"
cache_subscription_ips
grep -q '^192.0.2.1$' "$SUBSCRIPTION_CACHE_FILE"
grep -q '^192.0.2.50$' "$SUBSCRIPTION_CACHE_FILE"
[ -d "$SUBSCRIPTION_LOCK_FILE" ]
cp "$SUBSCRIPTION_CACHE_FILE" "$TEST_DIR/cache-before"
printf '%s\n' ipv6-only.example > "$TEST_DIR/first"
printf '%s\n' ipv6-only.example > "$TEST_DIR/second"
ASCLASH_UPDATE_DEFERRED=false
cache_subscription_ips
[ "$ASCLASH_UPDATE_DEFERRED" = false ]
[ -f "$SUBSCRIPTION_CACHE_FILE" ] && [ ! -s "$SUBSCRIPTION_CACHE_FILE" ]
cp "$TEST_DIR/cache-before" "$SUBSCRIPTION_CACHE_FILE"
. "$TEST_DIR/parser"
ASCLASH_OPERATION_LOCK_HELD=true
(
    eval "$(sed -n '/^extract_servers_from_subscription() {/,/^}/p' "$RULES_SCRIPT" |
        sed '1s/^extract_servers_from_subscription/read_subscription/')"
    subscription="$TEST_DIR/racing-subscription"
    printf '%s\n' 'ss://x@original.example:443' > "$subscription"
    extract_servers_from_subscription() {
        if [ "${2:-}" != uncached ]; then
            read_subscription "$@"
            return $?
        fi
        local status=0
        mv "$1" "$1.original"
        printf '%s\n' 'ss://x@replacement.example:443' > "$1"
        read_subscription "$@" || status=$?
        mv -f "$1.original" "$1"
        return "$status"
    }
    if extract_servers_from_subscription "$subscription" > "$TEST_DIR/racing-result"; then
        echo 'Subscription cache accepted a substituted file' >&2
        exit 1
    fi
    [ ! -s "$TEST_DIR/racing-result" ]
    [ "$(find "$TEST_DIR/parsed_provider_cache" -type f | wc -l)" -eq 0 ]
    . "$TEST_DIR/parser"
    [ "$(extract_servers_from_subscription "$subscription")" = original.example ]
    [ "$(extract_servers_from_subscription "$subscription")" = original.example ]
    [ "$(extract_servers_from_subscription "$TEST_DIR/urls-safe")" = url-safe.example ]
    extract_servers_from_subscription "$TEST_DIR/yaml-subscription" > "$TEST_DIR/racing-result"
    cmp "$TEST_DIR/yaml-expected" "$TEST_DIR/racing-result"
)
printf '%s\n' 'ss://x@cache.example:443' > "$TEST_DIR/first"
cp "$TEST_DIR/first" "$TEST_DIR/second"
: > "$TEST_DIR/profile"
cache_subscription_ips
grep -Fxq 'cache|provider|miss' "$TEST_DIR/profile"
grep -Fxq 'cache|provider|hit' "$TEST_DIR/profile"
grep -Fxq 192.0.2.50 "$SUBSCRIPTION_CACHE_FILE"
: > "$TEST_DIR/profile"
: > "$TEST_DIR/lookups"
RESOLVED_TEST_IP=192.0.2.51 cache_subscription_ips
[ "$(grep -Fxc 'cache|provider|hit' "$TEST_DIR/profile")" -eq 2 ]
[ "$(cat "$TEST_DIR/lookups")" = cache.example ]
[ "$(cat "$SUBSCRIPTION_CACHE_FILE")" = 192.0.2.51 ]
printf '%s\n' 'ss://x@other.example:443' > "$TEST_DIR/second"
: > "$TEST_DIR/profile"
: > "$TEST_DIR/lookups"
cache_subscription_ips
grep -Fxq 'cache|provider|miss' "$TEST_DIR/profile"
printf '%s\n' cache.example other.example | cmp - "$TEST_DIR/lookups"
cp "$TEST_DIR/cache-before" "$SUBSCRIPTION_CACHE_FILE"
cp "$TEST_DIR/yaml-empty" "$TEST_DIR/first"
{
    awk 'BEGIN { for (i=0; i<1500; i++) printf "vless://x@node-%d.example:443\n", i }' | base64
    printf '!\n'
} > "$TEST_DIR/urls-damaged-tail"
{
    cat "$TEST_DIR/inner-urls"
    encoded_url vmess '{"add":"failed.example","port":65536}'
} > "$TEST_DIR/urls-damaged-vmess"
{
    cat "$TEST_DIR/inner-urls"
    encoded_url ss 'aes-128-gcm:synthetic@failed.example:0'
} > "$TEST_DIR/urls-damaged-ss"
for damaged in urls-no-host urls-damaged-tail urls-damaged-vmess urls-damaged-ss; do
    cp "$TEST_DIR/$damaged" "$TEST_DIR/second"
    ASCLASH_UPDATE_DEFERRED=false
    : > "$TEST_DIR/lookups"
    cache_subscription_ips
    [ "$ASCLASH_UPDATE_DEFERRED" = true ]
    [ ! -s "$TEST_DIR/lookups" ]
    cmp "$TEST_DIR/cache-before" "$SUBSCRIPTION_CACHE_FILE"
done
cp "$TEST_DIR/yaml-empty" "$TEST_DIR/second"
ASCLASH_UPDATE_DEFERRED=false
cache_subscription_ips
[ "$ASCLASH_UPDATE_DEFERRED" = false ]
[ -f "$SUBSCRIPTION_CACHE_FILE" ] && [ ! -s "$SUBSCRIPTION_CACHE_FILE" ]
cp "$TEST_DIR/cache-before" "$SUBSCRIPTION_CACHE_FILE"
rm "$firewall_config_snapshot/subscription-providers"
if cache_subscription_ips; then exit 1; fi
cmp "$TEST_DIR/cache-before" "$SUBSCRIPTION_CACHE_FILE"
[ -d "$SUBSCRIPTION_LOCK_FILE" ]
printf '%s\n' 'proxy-providers: {}' > "$CONFIG_FILE"
"$TEST_DIR/cidr-intersect" read-firewall-config "$TEST_DIR/snapshot" < "$CONFIG_FILE"
cache_subscription_ips
[ ! -s "$SUBSCRIPTION_CACHE_FILE" ]
printf '%s\n' 'Subscription DNS deduplication and incomplete-source checks passed.'

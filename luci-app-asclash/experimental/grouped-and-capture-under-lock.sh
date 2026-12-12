#!/bin/sh
# Experimental capture phase. Only run under grouped-and-short-lock.sh with a
# disposable test lock; validation is intentionally deferred.
set -u
umask 077
fail() { printf 'capture under lock: %s\n' "$1" >&2; exit 2; }
[ "$#" -eq 9 ] || [ "$#" -eq 10 ] || { echo 'Usage: sh grouped-and-capture-under-lock.sh MANIFEST OUTPUT LOCK RULES CONFIG WHITELIST CACHE MAX-GROUPS MAX-CIDRS [SETTINGS]' >&2; exit 64; }
manifest=$1 output=$2 lock=$3 rules=$4 config=$5 whitelist=$6 cache=$7 groups=$8 cidrs=$9
settings=${10:-/opt/clash/settings}
dir=${0%/*}; [ "$dir" != "$0" ] || dir=.
[ -n "${ASCLASH_SHADOW_LOCK_TOKEN:-}" ] || fail 'lock token missing'
case "$ASCLASH_SHADOW_LOCK_TOKEN" in shadow-*[!a-zA-Z0-9_-]*|*[!a-zA-Z0-9_-]*|'') fail 'invalid lock token' ;; shadow-*) ;; *) fail 'invalid lock token' ;; esac
[ -d "$lock" ] && [ ! -L "$lock" ] && [ -f "$lock/$ASCLASH_SHADOW_LOCK_TOKEN" ] && [ ! -L "$lock/$ASCLASH_SHADOW_LOCK_TOKEN" ] || fail 'lock ownership missing'
[ ! -e "$output" ] && [ ! -L "$output" ] || fail 'output already exists'
mkdir "$output" || fail 'cannot create capture directory'
complete=false
cleanup() { [ "$complete" = true ] || rm -rf "$output"; }
trap cleanup 0
trap 'exit 1' HUP INT TERM
mkdir "$output/.routing-stage" || fail 'cannot stage routing context'
stage="$output/.routing-stage"
case "$stage" in /*) ;; *) stage="$PWD/$stage" ;; esac
tcp_mark=$(sed -n 's/^MARK_TPROXY="\([^"]*\)"$/\1/p' "$rules") || fail 'cannot read TCP mark'
tun_udp_mark=$(sed -n 's/^MARK_TUN_UDP="\([^"]*\)"$/\1/p' "$rules") || fail 'cannot read TUN UDP mark'
mode=$(sed -n 's/^PROXY_MODE="\([^"]*\)"$/\1/p' "$rules") || fail 'cannot read default proxy mode'
if [ -f "$settings" ]; then
    mode=$(awk -v default_mode="$mode" 'BEGIN { mode=default_mode } /^PROXY_MODE=/ { mode=substr($0, 12) } END { print mode }' "$settings") || fail 'cannot read proxy mode'
fi
printf '%s|%s|%s\n' "$mode" "$tcp_mark" "$tun_udp_mark" > "$stage/routing" || fail 'cannot stage routing context'
cat "$manifest" > "$stage/original-manifest" || fail 'cannot stage artifact manifest'
{ awk '1' "$stage/original-manifest" && printf 'routing|%s\n' "$stage/routing"; } > "$stage/manifest" || fail 'cannot prepare artifact manifest'
sh "$dir/grouped-and-snapshot.sh" "$stage/manifest" "$output/artifacts" "$lock" || fail 'cannot capture artifacts'
cmp -s "$manifest" "$stage/original-manifest" || fail 'artifact manifest changed during capture'
rm -f "$stage/routing" "$stage/original-manifest" "$stage/manifest" && rmdir "$stage" || fail 'cannot remove routing staging files'
ASCLASH_SHADOW_EVIDENCE_DIR="$output/evidence" sh "$dir/grouped-and-collect-input.sh" "$rules" "$config" "$whitelist" "$cache" "$groups" "$cidrs" "$output/evidence/input.json" || fail 'cannot capture input'
cmp -s "$output/artifacts/digest" "$output/evidence/generation" || fail 'captured generations differ'
[ -f "$lock/$ASCLASH_SHADOW_LOCK_TOKEN" ] && [ ! -L "$lock/$ASCLASH_SHADOW_LOCK_TOKEN" ] || fail 'lock ownership lost'
complete=true
printf '%s\n' 'capture under lock: inputs and artifacts captured; validation is pending'

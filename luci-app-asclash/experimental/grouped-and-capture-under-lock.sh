#!/bin/sh
# Experimental capture phase. Only run under grouped-and-short-lock.sh with a
# disposable test lock; validation and Ucode are intentionally deferred.
set -u
umask 077
fail() { printf 'capture under lock: %s\n' "$1" >&2; exit 2; }
[ "$#" -eq 9 ] || { echo 'Usage: sh grouped-and-capture-under-lock.sh MANIFEST OUTPUT LOCK RULES CONFIG WHITELIST CACHE MAX-GROUPS MAX-CIDRS' >&2; exit 64; }
manifest=$1 output=$2 lock=$3 rules=$4 config=$5 whitelist=$6 cache=$7 groups=$8 cidrs=$9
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
sh "$dir/grouped-and-snapshot.sh" "$manifest" "$output/artifacts" "$lock" || fail 'cannot capture artifacts'
ASCLASH_SHADOW_EVIDENCE_DIR="$output/evidence" sh "$dir/grouped-and-collect-input.sh" "$rules" "$config" "$whitelist" "$cache" "$groups" "$cidrs" "$output/evidence/input.json" || fail 'cannot capture input'
cmp -s "$output/artifacts/digest" "$output/evidence/generation" || fail 'captured generations differ'
[ -f "$lock/$ASCLASH_SHADOW_LOCK_TOKEN" ] && [ ! -L "$lock/$ASCLASH_SHADOW_LOCK_TOKEN" ] || fail 'lock ownership lost'
complete=true
printf '%s\n' 'capture under lock: inputs and artifacts captured; validation is pending'

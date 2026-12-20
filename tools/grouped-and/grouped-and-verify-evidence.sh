#!/bin/sh
# Validate a private captured input after the capture lock has been released.
set -u
umask 077
fail() { printf 'verify evidence: %s\n' "$1" >&2; exit 2; }
[ "$#" -eq 7 ] || { echo 'Usage: sh grouped-and-verify-evidence.sh RULES CONFIG WHITELIST CACHE-DIR MAX-GROUPS MAX-CIDRS EVIDENCE' >&2; exit 64; }
rules=$1 config=$2 whitelist=$3 cache=$4 groups=$5 cidrs=$6 evidence=$7
dir=${0%/*}; [ "$dir" != "$0" ] || dir=.
[ -f "$evidence/complete" ] && [ -r "$evidence/input.json" ] && [ -r "$evidence/input.md5" ] && [ -r "$evidence/generation" ] && [ -r "$evidence/providers" ] && [ -r "$evidence/providers.md5" ] || fail 'incomplete evidence'
[ -r "$dir/grouped-and-generation-digest.sh" ] && [ -r "$dir/grouped-and-verify-provider-cache.sh" ] &&
    [ -r "$dir/grouped-and-collect-input.sh" ] || fail 'helper missing'
expected=$(cat "$evidence/generation") || fail 'cannot read generation'
before=$(sh "$dir/grouped-and-generation-digest.sh" "$rules" "$config" "$whitelist" "$groups" "$cidrs") || fail 'cannot compute generation'
[ "$before" = "$expected" ] || fail 'source generation changed since capture'
input_hash=$(md5sum "$evidence/input.json") || fail 'cannot hash input'; input_hash=${input_hash%% *}
expected_input=$(cat "$evidence/input.md5") || fail 'cannot read input checksum'
[ "$input_hash" = "$expected_input" ] || fail 'captured input changed'
manifest_hash=$(md5sum "$evidence/providers") || fail 'cannot hash evidence manifest'; manifest_hash=${manifest_hash%% *}
expected_manifest=$(cat "$evidence/providers.md5") || fail 'cannot read manifest checksum'
[ "$manifest_hash" = "$expected_manifest" ] || fail 'captured provider manifest changed'
while IFS='|' read -r name behavior source file extra || [ -n "${name:-}${behavior:-}${source:-}${file:-}${extra:-}" ]; do
    [ -n "${name:-}" ] && [ -n "${source:-}" ] && [ -n "${file:-}" ] && [ -z "${extra:-}" ] || fail 'invalid provider evidence'
    case "$file" in provider-*.cidr) index=${file#provider-}; index=${index%.cidr}; case "$index" in ''|*[!0-9]*) fail 'invalid provider file' ;; esac ;; *) fail 'invalid provider file' ;; esac
    case "$source" in /*) ;; *) fail 'provider source must be absolute' ;; esac
    sh "$dir/grouped-and-verify-provider-cache.sh" "$rules" "$source" "$behavior" "$evidence/$file" "$cache/parsed_provider_cache" > /dev/null || fail 'captured provider cannot be verified'
done < "$evidence/providers"
work=$(mktemp -d "${TMPDIR:-/tmp}/asclash-verify-evidence.XXXXXX") || fail 'cannot create temporary directory'
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
# Replay selection outside the capture lock to verify the complete input,
# including nested rules that have no entry in the top-level manifest.
ASCLASH_SHADOW_EVIDENCE_DIR= sh "$dir/grouped-and-collect-input.sh" \
    "$rules" "$config" "$whitelist" "$cache" "$groups" "$cidrs" "$work/input.json" > /dev/null ||
    fail 'cannot reconstruct input from sources'
cmp -s "$work/input.json" "$evidence/input.json" || fail 'captured input differs from sources'
after=$(sh "$dir/grouped-and-generation-digest.sh" "$rules" "$config" "$whitelist" "$groups" "$cidrs") || fail 'cannot recheck generation'
[ "$after" = "$expected" ] || fail 'source generation changed during verification'
current_input=$(md5sum "$evidence/input.json") || fail 'input disappeared'; current_input=${current_input%% *}
current_manifest=$(md5sum "$evidence/providers") || fail 'manifest disappeared'; current_manifest=${current_manifest%% *}
[ "$current_input" = "$input_hash" ] && [ "$current_manifest" = "$manifest_hash" ] || fail 'evidence changed during verification'
printf '%s\n' 'verify evidence: provider data and generation agree'

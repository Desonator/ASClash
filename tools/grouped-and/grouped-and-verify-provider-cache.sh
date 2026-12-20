#!/bin/sh
# Verify normalized and parsed caches against the current source, including
# the saved conversion for MRS providers.
set -u
umask 077
fail() { printf 'provider cache verify: %s\n' "$1" >&2; exit 2; }
[ "$#" -eq 5 ] || { echo 'Usage: sh grouped-and-verify-provider-cache.sh RULES SOURCE BEHAVIOR NORMALIZED PARSED-DIR' >&2; exit 64; }
rules=$1 source=$2 behavior=$3 normalized=$4 parsed_dir=$5
[ -r "$rules" ] && [ -s "$source" ] && [ -r "$source" ] && [ -r "$normalized" ] || fail 'source or cache unreadable'
case "$behavior" in classical|ipcidr) ;; *) fail 'unsupported behavior' ;; esac
grep -Fq 'local cache_version=v3' "$rules" &&
    grep -Fq 'digest|$behavior|$kind|$format|$cache_version' "$rules" || fail 'unsupported parsed-cache key format'
hash=sha256sum
command -v "$hash" >/dev/null 2>&1 || hash=md5sum
source_before=$("$hash" "$source") || fail 'cannot hash source'; source_before=${source_before%% *}
format=text cache_version=v7
case "$source" in *.mrs) format=mrs cache_version=v3 ;; esac
key=$(printf '%s\n' "$source_before|$behavior|ipv4|$format|$cache_version" | "$hash") || fail 'cannot derive key'; key=${key%% *}
parsed="$parsed_dir/$key.parsed"
[ -f "$parsed" ] && [ ! -L "$parsed" ] && [ -r "$parsed" ] || fail 'content-keyed parsed cache missing'
parse_source=$source
if [ "$format" = mrs ]; then
    conversion_dir=${ASCLASH_MRS_CACHE_DIR:-/opt/clash/lst/mrs_cache}
    parse_source="$conversion_dir/v2_${behavior}_${source_before}.txt"
    [ -f "$parse_source" ] && [ ! -L "$parse_source" ] && [ -r "$parse_source" ] || fail 'content-keyed MRS conversion missing'
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/asclash-provider-check.XXXXXX") || fail 'cannot create temporary directory'
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
awk '
    /^filter_valid_provider_entries\(\) \{/ { active=1 }
    active && /^[A-Za-z_][A-Za-z0-9_]*\(\) \{/ && $0 !~ /^filter_valid_provider_entries\(\) \{/ { exit }
    active { sub(/\r$/, ""); print }
' "$rules" > "$work/filter.sh" || fail 'cannot extract filter'
[ -s "$work/filter.sh" ] || fail 'provider filter missing'
helper=${ASCLASH_PROVIDER_GO_HELPER:-/opt/clash/lib/grouped-go/cidr-intersect}
[ -x "$helper" ] || fail 'Go provider parser missing'
. "$work/filter.sh"
parsed_before=$("$hash" "$parsed") || fail 'cannot hash parsed cache'; parsed_before=${parsed_before%% *}
parse_before=$("$hash" "$parse_source") || fail 'cannot hash parse source'; parse_before=${parse_before%% *}
filter_valid_provider_entries < "$parsed" > "$work/filtered" || fail 'cannot filter parsed cache'
LC_ALL=C sort -u "$work/filtered" > "$work/normalized" || fail 'cannot sort parsed cache'
cmp -s "$work/normalized" "$normalized" || fail 'normalized cache differs from content-keyed parsed cache'
if [ "$format" = mrs ]; then
    "$helper" parse-list mrs "$behavior" "$source" "$work/converted" "$hash" "$source_before" ||
        fail 'cannot decode MRS source'
    cmp -s "$work/converted" "$parse_source" || fail 'saved MRS conversion differs from source'
fi
"$helper" "extract-$behavior" "$hash" "$parse_before" < "$parse_source" > "$work/reparsed" || fail 'cannot reparse provider text'
filter_valid_provider_entries < "$work/reparsed" > "$work/reparsed-filtered" || fail 'cannot filter reparsed provider'
LC_ALL=C sort -u "$work/reparsed-filtered" > "$work/reparsed-normalized" || fail 'cannot sort reparsed provider'
cmp -s "$work/reparsed-normalized" "$normalized" || fail 'parsed cache differs from provider text'
source_after=$("$hash" "$source") || fail 'source disappeared'; source_after=${source_after%% *}
parsed_after=$("$hash" "$parsed") || fail 'parsed cache disappeared'; parsed_after=${parsed_after%% *}
parse_after=$("$hash" "$parse_source") || fail 'parse source disappeared'; parse_after=${parse_after%% *}
[ "$source_before" = "$source_after" ] && [ "$parsed_before" = "$parsed_after" ] && [ "$parse_before" = "$parse_after" ] || fail 'source or parsed cache changed during verification'
printf '%s\n' 'provider cache verify: content-keyed cache agrees'

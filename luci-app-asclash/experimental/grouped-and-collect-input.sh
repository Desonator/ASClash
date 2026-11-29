#!/bin/sh
# Collect only selected rule/provider data; do not copy the full config.
# The caller must verify the production generation digest before and after.
set -u
umask 077
fail() { printf 'collect input: %s\n' "$1" >&2; exit 2; }
[ "$#" -eq 7 ] || { echo 'Usage: sh grouped-and-collect-input.sh RULES CONFIG WHITELIST CACHE-DIR MAX-GROUPS MAX-CIDRS OUTPUT' >&2; exit 64; }
rules_script=$1 config=$2 whitelist=$3 cache=$4 groups=$5 cidrs=$6 output=$7
dir=${0%/*}; [ "$dir" != "$0" ] || dir=.
[ -r "$dir/grouped-and-generation-digest.sh" ] && [ -r "$dir/grouped-and-resolver-export.sh" ] && [ -r "$dir/grouped-and-verify-provider-cache.sh" ] || fail 'helper missing'
[ -d "$cache" ] || fail 'provider cache directory missing'
[ ! -e "$output" ] && [ ! -L "$output" ] || fail 'output already exists'
config_size=$(wc -c < "$config") || fail 'cannot measure config'
whitelist_size=$(wc -c < "$whitelist") || fail 'cannot measure whitelist'
[ "$((config_size + whitelist_size))" -le 16777216 ] || fail 'config and whitelist exceed limit'
work=$(mktemp -d "${TMPDIR:-/tmp}/asclash-input.XXXXXX") || fail 'cannot create temporary directory'
evidence=${ASCLASH_SHADOW_EVIDENCE_DIR:-}
evidence_created=false completed=false
cleanup() {
    rm -rf "$work"
    if [ "$evidence_created" = true ] && [ "$completed" != true ]; then rm -rf "$evidence"; fi
}
trap cleanup 0
trap 'exit 1' HUP INT TERM
if [ -n "$evidence" ]; then
    case "$evidence" in /*) ;; *) fail 'evidence directory must be absolute' ;; esac
    [ "$output" = "$evidence/input.json" ] || fail 'evidence output path must be input.json inside evidence'
    mkdir "$evidence" || fail 'cannot create evidence directory'
    evidence_created=true
    : > "$evidence/providers"
fi
ASCLASH_CAPTURE_DIR="$work" sh "$dir/grouped-and-generation-digest.sh" "$rules_script" "$config" "$whitelist" "$groups" "$cidrs" > "$work/generation" || fail 'cannot collect source metadata'
# Refuse YAML shapes needing full decoding; never silently reinterpret them.
awk '
    /^rules:[[:space:]]*$/ { active=1; next }
    active && /^[^[:space:]]/ { active=0 }
    active && /AND,/ {
        sub(/\r$/, "")
        if ($0 !~ /^[[:space:]]*-[[:space:]]*AND,/) exit 1
        line=$0; sub(/^[[:space:]]*-[[:space:]]*/, "", line)
        if (line ~ /["\047\\#]/) exit 1
        print line
    }
' "$config" > "$work/rules" || fail 'unsupported top-level AND YAML shape'
awk '/^#[[:space:]]*AUTO-BEGIN/ { active=1; next } /^#[[:space:]]*AUTO-END/ { active=0; next } active && $0 !~ /^#/ && NF { print }' "$whitelist" > "$work/auto" || fail 'cannot collect AUTO'
awk -F'|' 'NF >= 4 { n=split($1,a,";"); for(i=1;i<=n;i++) if(a[i] ~ /^RULE-SET:/) { sub(/^RULE-SET:/,"",a[i]); print a[i] } }' "$work/canonical-rules" | sort -u > "$work/top-names" || fail 'cannot collect top-level providers'
: > "$work/provider-manifest"
: > "$work/nested-manifest"
: > "$work/copied-checks"
: > "$work/seen"
base=$(dirname "$config")
number=0 total=0
while IFS='|' read -r name behavior kind path extra || [ -n "${name:-}${behavior:-}${kind:-}${path:-}${extra:-}" ]; do
    [ -n "${name:-}" ] || continue
    [ -z "${extra:-}" ] || fail 'invalid provider metadata'
    case "$name" in *[!a-zA-Z0-9_.@-]*) fail 'unsupported provider name' ;; esac
    grep -Fqx "$name" "$work/seen" && fail 'duplicate provider name'
    printf '%s\n' "$name" >> "$work/seen"
    case "$path" in ./*) full="$base/${path#./}" ;; /*) full=$path ;; *) full="$base/$path" ;; esac
    case "$full" in *'|'*|*'
'*) fail 'unsupported provider path' ;; esac
    number=$((number + 1)); [ "$number" -le 128 ] || fail 'too many providers'
    if grep -Fqx "$name" "$work/top-names"; then
        [ -s "$full" ] && [ -r "$full" ] || fail 'required provider source is missing or empty'
        key=$(printf '%s|%s|%s' "$name" "$behavior" "$full" | md5sum); key=${key%% *}
        source="$cache/fakeip_provider_${key}.cidr"
        [ -r "$source" ] || fail 'required normalized provider cache missing'
        size=$(wc -c < "$source") || fail 'cannot measure provider cache'
        [ "$size" -le 16777216 ] || fail 'provider cache exceeds limit'
        total=$((total + size)); [ "$total" -le 16777216 ] || fail 'selected providers exceed limit'
        before=$(md5sum "$source") || fail 'cannot hash provider cache'; before=${before%% *}
        cp "$source" "$work/provider-$number" || fail 'cannot copy provider cache'
        copied=$(md5sum "$work/provider-$number") || fail 'cannot hash provider copy'; copied=${copied%% *}
        [ "$before" = "$copied" ] || fail 'provider cache changed during copy'
        if [ "$evidence_created" = true ]; then
            cp "$work/provider-$number" "$evidence/provider-$number.cidr" || fail 'cannot preserve provider evidence'
            printf '%s|%s|%s|provider-%s.cidr\n' "$name" "$behavior" "$full" "$number" >> "$evidence/providers"
        else
            sh "$dir/grouped-and-verify-provider-cache.sh" "$rules_script" "$full" "$behavior" "$work/provider-$number" "$cache/parsed_provider_cache" > /dev/null || fail 'provider cache cannot be verified against source'
        fi
        printf '%s|%s\n' "$before" "$source" >> "$work/copied-checks"
        printf '%s|%s\n' "$name" "$work/provider-$number" >> "$work/provider-manifest"
    fi
    if [ "$behavior" = classical ] && [ -f "$full" ]; then
        case "$full" in *.yaml|*.yml|*.txt) ;; *) fail 'unsupported classical provider format' ;; esac
        size=$(wc -c < "$full") || fail 'cannot measure classical provider'
        [ "$size" -le 16777216 ] || fail 'classical provider exceeds limit'
        total=$((total + size)); [ "$total" -le 16777216 ] || fail 'selected providers exceed limit'
        awk '/AND,/ { sub(/\r$/, ""); if ($0 !~ /^[[:space:]]*-[[:space:]]*AND,/ || $0 ~ /["\047\\#]/) exit 1; print }' "$full" > "$work/nested-$number" || fail 'unsupported nested AND YAML shape'
        [ -s "$work/nested-$number" ] && printf '%s|%s\n' "$name" "$work/nested-$number" >> "$work/nested-manifest"
    fi
done < "$work/providers"
while IFS= read -r name; do
    [ -z "$name" ] || awk -F'|' -v n="$name" '$1 == n { found=1 } END { exit !found }' "$work/provider-manifest" || fail 'top-level provider is undefined'
done < "$work/top-names"
while IFS='|' read -r before source; do
    current=$(md5sum "$source") || fail 'provider cache disappeared'; current=${current%% *}
    [ "$current" = "$before" ] || fail 'provider cache changed during collection'
done < "$work/copied-checks"
sh "$dir/grouped-and-resolver-export.sh" "$work/rules" "$work/provider-manifest" "$work/auto" "$work/nested-manifest" > "$work/input.json" || fail 'cannot export input'
mv "$work/input.json" "$output" || fail 'cannot publish input'
if [ "$evidence_created" = true ]; then
    cp "$work/generation" "$evidence/generation" || fail 'cannot preserve generation'
    md5sum "$output" | awk '{print $1}' > "$evidence/input.md5" || fail 'cannot hash captured input'
    md5sum "$evidence/providers" | awk '{print $1}' > "$evidence/providers.md5" || fail 'cannot hash evidence manifest'
    : > "$evidence/complete" || fail 'cannot mark evidence complete'
fi
completed=true
printf '%s\n' 'collect input: prepared selected rules and providers'

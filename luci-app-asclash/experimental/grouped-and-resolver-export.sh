#!/bin/sh
# Export preselected rules, normalized provider files and AUTO CIDRs as JSON.
# Provider manifest rows are name|absolute-file-path. No runtime files are changed.
set -u
fail() { printf 'resolver export: %s\n' "$1" >&2; exit 2; }
[ "$#" -eq 3 ] || [ "$#" -eq 4 ] || { echo 'Usage: sh grouped-and-resolver-export.sh RULES MANIFEST AUTO [NESTED-MANIFEST]' >&2; exit 64; }
rules=$1 manifest=$2 auto=$3
[ -r "$rules" ] && [ -r "$manifest" ] && [ -r "$auto" ] || fail 'input is unreadable'
tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/asclash-resolver-export.XXXXXX") || fail 'cannot create temporary directory'
trap 'rm -rf "$tmpdir"' 0
trap 'exit 1' HUP INT TERM
# The manifest is deliberately narrow: provider names cannot inject JSON or
# separators, and file paths are never interpreted by a shell.
while IFS='|' read -r name file extra || [ -n "${name:-}${file:-}${extra:-}" ]; do
    [ -n "${name:-}" ] && [ -n "${file:-}" ] && [ -z "${extra:-}" ] || fail 'invalid manifest row'
    case "$name" in *[!a-zA-Z0-9_.@-]*) fail 'unsupported provider name' ;; esac
    case "$file" in /*) ;; *) fail 'provider path must be absolute' ;; esac
    [ -r "$file" ] || fail 'provider file is unreadable'
done < "$manifest"
awk 'seen[$1]++ { exit 1 }' FS='|' "$manifest" || fail 'duplicate provider name'
if [ "$#" -eq 4 ]; then
    nested=$4
    [ -r "$nested" ] || fail 'nested manifest is unreadable'
    while IFS='|' read -r name file extra || [ -n "${name:-}${file:-}${extra:-}" ]; do
        [ -n "${name:-}" ] && [ -n "${file:-}" ] && [ -z "${extra:-}" ] || fail 'invalid nested manifest row'
        case "$name" in *[!a-zA-Z0-9_.@-]*) fail 'unsupported nested provider name' ;; esac
        case "$file" in /*) ;; *) fail 'nested provider path must be absolute' ;; esac
        [ -r "$file" ] || fail 'nested provider file is unreadable'
    done < "$nested"
    awk 'seen[$1]++ { exit 1 }' FS='|' "$nested" || fail 'duplicate nested provider name'
fi
{
    printf '{"rules":['
    awk 'BEGIN { first=1 } { if ($0 ~ /[[:cntrl:]]/) exit 1; gsub(/\\/, "\\\\"); gsub(/"/, "\\\""); if (!first) printf ","; first=0; printf "\"%s\"", $0 }' "$rules" || fail 'invalid rule text'
    printf '],"provider_cidrs":{'
    first=1
    while IFS='|' read -r name file extra; do
        [ "$first" = 1 ] || printf ','
        first=0
        printf '"%s":[' "$name"
        awk 'BEGIN { first=1 } { if ($0 !~ /^[0-9.\/]+$/) exit 1; if (!first) printf ","; first=0; printf "\"%s\"", $0 }' "$file" || fail 'invalid provider CIDR row'
        printf ']'
    done < "$manifest"
    printf '},"auto_cidrs":['
    awk 'BEGIN { first=1 } { if ($0 !~ /^[0-9.\/]+$/) exit 1; if (!first) printf ","; first=0; printf "\"%s\"", $0 }' "$auto" || fail 'invalid AUTO CIDR row'
    printf ']'
    if [ "$#" -eq 4 ]; then
        printf ',"nested_provider_rules":{'
        first=1
        while IFS='|' read -r name file extra; do
            [ "$first" = 1 ] || printf ','
            first=0
            printf '"%s":[' "$name"
            awk 'BEGIN { first=1 } { if ($0 ~ /[[:cntrl:]]/) exit 1; gsub(/\\/, "\\\\"); gsub(/"/, "\\\""); if (!first) printf ","; first=0; printf "\"%s\"", $0 }' "$file" || fail "invalid nested rule text for $name"
            printf ']'
        done < "$nested"
        printf '}'
    fi
    printf ',"nft":{"sets":[],"groups":[]}}\n'
} > "$tmpdir/input.json"
cat "$tmpdir/input.json"

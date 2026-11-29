#!/bin/sh
# Recompute the current generator=6 source digest without modifying runtime.
# Extract parser functions from the supplied trusted clash-rules, but direct
# parser diagnostics to a private temporary file.
set -u
umask 077
fail() { printf 'generation digest: %s\n' "$1" >&2; exit 2; }
[ "$#" -eq 5 ] || { echo 'Usage: sh grouped-and-generation-digest.sh CLASH-RULES CONFIG WHITELIST MAX-GROUPS MAX-CIDRS' >&2; exit 64; }
rules_script=$1 CONFIG_FILE=$2 FAKEIP_WHITELIST_FILE=$3 max_groups=$4 max_cidrs=$5
[ -r "$rules_script" ] && [ -r "$CONFIG_FILE" ] && [ -r "$FAKEIP_WHITELIST_FILE" ] || fail 'input is unreadable'
case "$max_groups:$max_cidrs" in *[!0-9:]*|:*|*:) fail 'invalid limits' ;; esac
grep -Fq 'generator=6\n' "$rules_script" || fail 'unsupported generator version'
work=$(mktemp -d "${TMPDIR:-/tmp}/asclash-generation.XXXXXX") || fail 'cannot create temporary directory'
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
for name in extract_rule_providers extract_proxy_rule_set_names extract_grouped_port_rules select_rule_provider_rows; do
    awk -v name="$name" '
        $0 ~ ("^" name "\\(\\) \\{") { active=1 }
        active && /^[A-Za-z_][A-Za-z0-9_]*\(\) \{/ && $0 !~ ("^" name "\\(\\) \\{") { exit }
        active { sub(/\r$/, ""); print }
    ' "$rules_script" > "$work/$name" || fail 'cannot extract parser function'
    [ -s "$work/$name" ] || fail 'parser function missing'
done
GROUPED_FAKEIP_DIAGNOSTICS_FILE="$work/diagnostics"
. "$work/extract_rule_providers"
. "$work/extract_proxy_rule_set_names"
. "$work/extract_grouped_port_rules"
. "$work/select_rule_provider_rows"
rules=$(extract_grouped_port_rules) || fail 'cannot extract grouped rules'
providers=$(extract_rule_providers) || fail 'cannot extract providers'
rule_set_names=$(extract_proxy_rule_set_names) || fail 'cannot extract provider names'
classical_candidates=$(printf '%s\n%s\n' "$rule_set_names" "$(printf '%s\n' "$rules" | awk -F'|' 'NF >= 4 { n=split($1,a,";"); for(i=1;i<=n;i++) if(a[i] ~ /^RULE-SET:/) {sub(/^RULE-SET:/,"",a[i]); print a[i]} }')" | grep -v '^$' | sort -u)
referenced_providers=$(select_rule_provider_rows "$providers" "$classical_candidates") || fail 'cannot select providers'
if [ -n "${ASCLASH_CAPTURE_DIR:-}" ]; then
    [ -d "$ASCLASH_CAPTURE_DIR" ] && [ -w "$ASCLASH_CAPTURE_DIR" ] || fail 'capture directory is unavailable'
    printf '%s\n' "$rules" > "$ASCLASH_CAPTURE_DIR/canonical-rules" || fail 'cannot capture canonical rules'
    printf '%s\n' "$classical_candidates" > "$ASCLASH_CAPTURE_DIR/provider-names" || fail 'cannot capture provider names'
    printf '%s\n' "$referenced_providers" > "$ASCLASH_CAPTURE_DIR/providers" || fail 'cannot capture provider metadata'
fi
base_dir=$(dirname "$CONFIG_FILE")
digest_input=$(printf 'generator=6\n%s\n%s\n%s\nlimits=%s|%s\n' "$CONFIG_FILE" "$rules" "$classical_candidates" "$max_groups" "$max_cidrs")
auto_digest=$(awk '/^#[[:space:]]*AUTO-BEGIN/ { active=1; next } /^#[[:space:]]*AUTO-END/ { active=0; next } active && $0 !~ /^#/ && NF { print }' "$FAKEIP_WHITELIST_FILE" | md5sum) || fail 'cannot hash AUTO'
digest_input="$digest_input\nauto=${auto_digest%% *}"
while IFS='|' read -r provider behavior kind path; do
    [ -n "$provider" ] || continue
    case "$path" in ./*) full="$base_dir/${path#./}" ;; /*) full=$path ;; *) full="$base_dir/$path" ;; esac
    digest_input="$digest_input\n$provider|$behavior|$kind|$path"
    if [ -f "$full" ]; then
        checksum=$(md5sum "$full") || fail 'cannot hash provider'
        digest_input="$digest_input\n$full:${checksum%% *}"
    else
        digest_input="$digest_input\nmissing:$full"
    fi
done <<EOF
$referenced_providers
EOF
printf '%b\n' "$digest_input" | md5sum | awk '{print $1}'

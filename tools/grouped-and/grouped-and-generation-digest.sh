#!/bin/sh
# Recompute the current source digest without modifying runtime.
# Use the same Go projection as the runtime and keep inputs in a private snapshot.
set -u
umask 077
fail() { printf 'generation digest: %s\n' "$1" >&2; exit 2; }
[ "$#" -eq 5 ] || { echo 'Usage: sh grouped-and-generation-digest.sh CLASH-RULES CONFIG WHITELIST MAX-GROUPS MAX-CIDRS' >&2; exit 64; }
rules_script=$1 CONFIG_FILE=$2 FAKEIP_WHITELIST_FILE=$3 max_groups=$4 max_cidrs=$5
[ -r "$rules_script" ] && [ -r "$CONFIG_FILE" ] && [ -r "$FAKEIP_WHITELIST_FILE" ] || fail 'input is unreadable'
case "$max_groups:$max_cidrs" in *[!0-9:]*|:*|*:) fail 'invalid limits' ;; esac
grep -Fq 'generator=10\n' "$rules_script" || fail 'unsupported generator version'
# The provider-parser generation is part of the runtime cache key. Read it
# from the supplied rules script so a parser upgrade also invalidates evidence.
parser_generation=$(sed -n "s/.*grouped_digest=\$(printf '\(provider-parser=[0-9][0-9]*\)\\\\n%b\\\\n'.*/\1/p" "$rules_script")
case "$parser_generation" in
    *'
'*) fail 'ambiguous provider parser generation' ;;
    '') grep -Fq "grouped_digest=\$(printf '%b\\n'" "$rules_script" || fail 'unsupported provider parser generation' ;;
esac
work=$(mktemp -d "${TMPDIR:-/tmp}/asclash-generation.XXXXXX") || fail 'cannot create temporary directory'
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
helper=${ASCLASH_PROVIDER_GO_HELPER:-/opt/clash/lib/grouped-go/cidr-intersect}
[ -x "$helper" ] || fail 'Go configuration parser missing'
"$helper" read-firewall-config "$work" < "$CONFIG_FILE" || fail 'cannot parse configuration'
for name in select_rule_provider_rows grouped_rule_set_operands grouped_digest_provider_rows fakeip_whitelist_header fakeip_whitelist_managed legacy_fakeip_whitelist_bounds read_fakeip_whitelist_entries; do
    awk -v name="$name" '
        $0 ~ ("^" name "\\(\\) \\{") { active=1 }
        active && /^[A-Za-z_][A-Za-z0-9_]*\(\) \{/ && $0 !~ ("^" name "\\(\\) \\{") { exit }
        active { sub(/\r$/, ""); print }
    ' "$rules_script" > "$work/$name" || fail 'cannot extract parser function'
    [ -s "$work/$name" ] || [ "$name" != select_rule_provider_rows ] || fail 'parser function missing'
done
. "$work/select_rule_provider_rows"
. "$work/grouped_rule_set_operands"
. "$work/grouped_digest_provider_rows"
. "$work/fakeip_whitelist_header"
. "$work/fakeip_whitelist_managed"
. "$work/legacy_fakeip_whitelist_bounds"
. "$work/read_fakeip_whitelist_entries"
rules=$(cat "$work/grouped-rules") || fail 'cannot extract grouped rules'
providers=$(cat "$work/providers") || fail 'cannot extract providers'
rule_set_names=$(cat "$work/proxy-providers") || fail 'cannot extract provider names'
classical_candidates=$(printf '%s\n%s\n' "$rule_set_names" "$(printf '%s\n' "$rules" | awk -F'|' 'NF >= 4 { n=split($1,a,";"); for(i=1;i<=n;i++) if(a[i] ~ /^RULE-SET:/) {sub(/^RULE-SET:/,"",a[i]); print a[i]} }')" | grep -v '^$' | sort -u)
referenced_providers=$(select_rule_provider_rows "$providers" "$classical_candidates") || fail 'cannot select providers'
read_fakeip_whitelist_entries > "$work/auto" || fail 'cannot collect generated CIDRs'
if [ -n "${ASCLASH_CAPTURE_DIR:-}" ]; then
    [ -d "$ASCLASH_CAPTURE_DIR" ] && [ -w "$ASCLASH_CAPTURE_DIR" ] || fail 'capture directory is unavailable'
    printf '%s\n' "$rules" > "$ASCLASH_CAPTURE_DIR/canonical-rules" || fail 'cannot capture canonical rules'
    printf '%s\n' "$classical_candidates" > "$ASCLASH_CAPTURE_DIR/provider-names" || fail 'cannot capture provider names'
    printf '%s\n' "$referenced_providers" > "$ASCLASH_CAPTURE_DIR/providers" || fail 'cannot capture provider metadata'
    cp "$work/auto" "$ASCLASH_CAPTURE_DIR/auto" || fail 'cannot capture generated CIDRs'
fi
digest_providers=$referenced_providers
if command -v grouped_digest_provider_rows >/dev/null 2>&1; then
    required_top=$(printf '%s\n' "$rules" | grouped_rule_set_operands) || fail 'cannot extract grouped operands'
    digest_providers=$(grouped_digest_provider_rows "$referenced_providers" "$required_top") || fail 'cannot select digest providers'
fi
base_dir=$(dirname "$CONFIG_FILE")
digest_input=$(printf 'generator=10\n%s\n%s\n%s\nlimits=%s|%s\n' "$CONFIG_FILE" "$rules" "$classical_candidates" "$max_groups" "$max_cidrs")
auto_digest=$(md5sum < "$work/auto") || fail 'cannot hash generated CIDRs'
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
$digest_providers
EOF
{
    [ -z "$parser_generation" ] || printf '%s\n' "$parser_generation"
    printf '%b\n' "$digest_input"
} | md5sum | awk '{print $1}'

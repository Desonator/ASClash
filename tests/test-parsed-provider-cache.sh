#!/bin/sh
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RULES_SCRIPT="$SCRIPT_DIR/../luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT INT TERM
export TEST_DIR
extract_function() {
    sed -n -e "/^$1() {/,/^}/p" -e "/^$1() (/,/^)/p" "$RULES_SCRIPT"
}

{
    for name in profile_now_ms profile_run run_grouped_renderer_stage parsed_provider_cache extract_ipv4_cidr_from_rule_provider_file prepare_grouped_ipcidr_file extract_classical_and_ipcidr_entries is_valid_ip is_valid_ipv4_cidr intersect_ipv4_cidr_files; do
        extract_function "$name"
    done
} | sed -e 's@/tmp/clash@'"$TEST_DIR"'/runtime@g' \
    -e 's@/opt/clash/lst/mrs_cache@'"$TEST_DIR"'/persistent@g' \
    -e "s@/opt/clash/lib/grouped-go@$TEST_DIR@g" > "$TEST_DIR/functions"
"${GO_BIN:-go}" build -o "$TEST_DIR/cidr-intersect.real" "$SCRIPT_DIR/../luci-app-asclash/src/cidr-intersect/cidr-prepare.go"
. "$TEST_DIR/functions"
ASCLASH_PROFILE_FILE=""
warn() { printf '%s\n' "$*" >&2; }
mkdir -p "$TEST_DIR/a" "$TEST_DIR/b" "$TEST_DIR/runtime"
# Stub native MRS decoding so failures and source replacement are deterministic.
# All text extraction still runs through the real Go helper.
cat > "$TEST_DIR/cidr-intersect" <<'EOF'
#!/bin/sh
case "${1:-}:${2:-}:${3:-}" in
    parse-list:mrs:ipcidr) ;;
    *) exec "$TEST_DIR/cidr-intersect.real" "$@" ;;
esac
echo call >> "$TEST_DIR/calls"
case "$(cat "$4")" in
    fail) echo partial > "$5"; exit 2 ;;
    mutate) printf '%s\n' changed > "$4"; echo partial > "$5" ;;
    empty) : > "$5" ;;
    *) cat "$4" > "$5" ;;
esac
EOF
chmod +x "$TEST_DIR/cidr-intersect"
ASCLASH_OPERATION_LOCK_HELD=true
printf '%s\n' '10.0.0.0/24' > "$TEST_DIR/a/same.mrs"
printf '%s\n' '20.0.0.0/24' > "$TEST_DIR/b/same.mrs"
parse() { extract_ipv4_cidr_from_rule_provider_file "$1" "${2:-ipcidr}"; }
[ "$(parse "$TEST_DIR/a/same.mrs")" = 10.0.0.0/24 ]
[ "$(parse "$TEST_DIR/b/same.mrs")" = 20.0.0.0/24 ]
[ "$(parse "$TEST_DIR/a/same.mrs")" = 10.0.0.0/24 ]
[ "$(wc -l < "$TEST_DIR/calls")" -eq 2 ]
# Identical bytes at a different path reuse the completed parse.
cp "$TEST_DIR/a/same.mrs" "$TEST_DIR/b/copy.mrs"
parse "$TEST_DIR/b/copy.mrs" > /dev/null
[ "$(wc -l < "$TEST_DIR/calls")" -eq 2 ]
# Preserve plain rows and the existing fallback behavior.
printf '%s\n' '192.0.2.1/32' '999.0.0.0/80' '  - 192.0.2.2/32 # comment' '2001:db8::/32' 'garbage' > "$TEST_DIR/edges.txt"
printf '%s\n' '192.0.2.1/32' '999.0.0.0/80' '192.0.2.2/32' 'garbage' > "$TEST_DIR/expected"
extract_ipv4_cidr_from_rule_provider_file "$TEST_DIR/edges.txt" ipcidr uncached > "$TEST_DIR/result"
cmp "$TEST_DIR/expected" "$TEST_DIR/result"
printf '%s\n' 'payload:' ' - ip-cidr,192.0.2.1/32,No-Resolve' \
    ' - IP-CIDR,192.0.2.2/32,src' ' - IP-CIDR,192.0.2.1/32' ' - IP-CIDR,invalid' > "$TEST_DIR/classical.yaml"
printf '%s\n' '192.0.2.1/32' '192.0.2.1/32' invalid > "$TEST_DIR/expected"
parse "$TEST_DIR/classical.yaml" classical > "$TEST_DIR/result"
cmp "$TEST_DIR/expected" "$TEST_DIR/result"

mv "$TEST_DIR/cidr-intersect" "$TEST_DIR/cidr-intersect.saved"
printf '%s\n' '198.51.100.0/24' > "$TEST_DIR/parse-failure.txt"
before=$(find "$TEST_DIR/runtime/parsed_provider_cache" -name '*.parsed' | wc -l)
if parse "$TEST_DIR/parse-failure.txt" ipcidr > "$TEST_DIR/result"; then exit 1; fi
[ ! -s "$TEST_DIR/result" ]
[ "$(find "$TEST_DIR/runtime/parsed_provider_cache" -name '*.parsed' | wc -l)" -eq "$before" ]
mv "$TEST_DIR/cidr-intersect.saved" "$TEST_DIR/cidr-intersect"
# Behavior and content both invalidate, including same-length replacements.
if parse "$TEST_DIR/a/same.mrs" classical > "$TEST_DIR/result"; then exit 1; fi
[ ! -s "$TEST_DIR/result" ]
printf '%s\n' '30.0.0.0/24' > "$TEST_DIR/a/same.mrs"
[ "$(parse "$TEST_DIR/a/same.mrs")" = 30.0.0.0/24 ]
[ "$(wc -l < "$TEST_DIR/calls")" -eq 3 ]
printf '%s\n' empty > "$TEST_DIR/empty.mrs"
[ -z "$(parse "$TEST_DIR/empty.mrs")" ]
[ -z "$(parse "$TEST_DIR/empty.mrs")" ]
[ "$(wc -l < "$TEST_DIR/calls")" -eq 4 ]
printf '%s\n' fail > "$TEST_DIR/fail.mrs"
before=$(find "$TEST_DIR/runtime/parsed_provider_cache" -name '*.parsed' | wc -l)
if parse "$TEST_DIR/fail.mrs" > "$TEST_DIR/result"; then exit 1; fi
if parse "$TEST_DIR/fail.mrs" > "$TEST_DIR/result"; then exit 1; fi
[ ! -s "$TEST_DIR/result" ]
[ "$(find "$TEST_DIR/runtime/parsed_provider_cache" -name '*.parsed' | wc -l)" -eq "$before" ]
[ "$(wc -l < "$TEST_DIR/calls")" -eq 6 ]
# Unlocked calls do not write or prune shared cache state.
ASCLASH_OPERATION_LOCK_HELD=false
parse "$TEST_DIR/a/same.mrs" > /dev/null
[ "$(wc -l < "$TEST_DIR/calls")" -eq 6 ]
[ "$(find "$TEST_DIR/runtime/parsed_provider_cache" -name '*.parsed' | wc -l)" -eq "$before" ]
ASCLASH_OPERATION_LOCK_HELD=true
# Nested parses preserve the existing intersection semantics.
printf '%s\n' '- AND,((IP-CIDR,10.0.0.0/24),(IP-CIDR,10.0.0.128/25),(NETWORK,tcp),(DST-PORT,443))' > "$TEST_DIR/nested.yaml"
reject_substituted_provider() (
    local provider="$1" before
    shift
    before=$(find "$TEST_DIR/runtime/parsed_provider_cache" -name '*.parsed' | wc -l)
    profile_run() {
        local stage="$1" rc=0
        shift
        if [ "$stage" != provider_parse_text ]; then
            "$@"
            return $?
        fi
        mv "$provider" "$provider.original"
        sed 's/10\.0\.0\./10.1.0./g' "$provider.original" > "$provider"
        "$@" || rc=$?
        mv -f "$provider.original" "$provider"
        return "$rc"
    }
    if "$@" > "$TEST_DIR/result"; then
        echo "Provider cache accepted a substituted file: $provider" >&2
        exit 1
    fi
    [ ! -s "$TEST_DIR/result" ]
    [ "$(find "$TEST_DIR/runtime/parsed_provider_cache" -name '*.parsed' | wc -l)" -eq "$before" ]
)
before=$(find "$TEST_DIR/runtime/parsed_provider_cache" -name '*.parsed' | wc -l)
reject_substituted_provider "$TEST_DIR/nested.yaml" extract_classical_and_ipcidr_entries "$TEST_DIR/nested.yaml"
[ "$(extract_classical_and_ipcidr_entries "$TEST_DIR/nested.yaml")" = '10.0.0.128/25|tcp|443' ]
[ "$(extract_classical_and_ipcidr_entries "$TEST_DIR/nested.yaml")" = '10.0.0.128/25|tcp|443' ]
[ "$(find "$TEST_DIR/runtime/parsed_provider_cache" -name '*.parsed' | wc -l)" -eq "$((before + 1))" ]
printf '%s\n' '10.0.0.2/32' '10.0.0.1/32' '10.0.0.2/32' > "$TEST_DIR/ipv4-expected"
for behavior in ipcidr classical; do
    provider="$TEST_DIR/racing-$behavior.txt"
    case "$behavior" in
        ipcidr) cp "$TEST_DIR/ipv4-expected" "$provider" ;;
        classical) sed 's/^/IP-CIDR,/' "$TEST_DIR/ipv4-expected" > "$provider" ;;
    esac
    reject_substituted_provider "$provider" parse "$provider" "$behavior"
    parse "$provider" "$behavior" > "$TEST_DIR/result"
    cmp "$TEST_DIR/ipv4-expected" "$TEST_DIR/result"
    parse "$provider" "$behavior" > "$TEST_DIR/result"
    cmp "$TEST_DIR/ipv4-expected" "$TEST_DIR/result"
done
# Source replacement during conversion must publish neither cache nor output.
printf '%s\n' mutate > "$TEST_DIR/mutate.mrs"
before=$(find "$TEST_DIR/runtime/parsed_provider_cache" -name '*.parsed' | wc -l)
if parse "$TEST_DIR/mutate.mrs" > "$TEST_DIR/result"; then exit 1; fi
[ ! -s "$TEST_DIR/result" ]
[ "$(find "$TEST_DIR/runtime/parsed_provider_cache" -name '*.parsed' | wc -l)" -eq "$before" ]
# A failing parser must not cache partial stdout. Enable real profile_run to
# check hit/miss records and nonzero per-format parse timing results.
ASCLASH_PROFILE_FILE="$TEST_DIR/profile"
profile_now_ms() { printf '1\n'; }
printf '%s\n' '10.9.0.0/24' > "$TEST_DIR/error.txt"
mv "$TEST_DIR/cidr-intersect" "$TEST_DIR/cidr-intersect.saved"
cat > "$TEST_DIR/cidr-intersect" <<'EOF'
#!/bin/sh
printf '%s\n' partial
exit 1
EOF
chmod +x "$TEST_DIR/cidr-intersect"
if parse "$TEST_DIR/error.txt" ipcidr > "$TEST_DIR/result"; then exit 1; fi
mv -f "$TEST_DIR/cidr-intersect.saved" "$TEST_DIR/cidr-intersect"
[ ! -s "$TEST_DIR/result" ]
[ "$(find "$TEST_DIR/runtime/parsed_provider_cache" -name '*.parsed' | wc -l)" -eq "$before" ]
parse "$TEST_DIR/error.txt" ipcidr > /dev/null
parse "$TEST_DIR/error.txt" ipcidr > /dev/null
grep -q '^cache|provider|hit$' "$ASCLASH_PROFILE_FILE"
grep -q '^cache|provider|miss$' "$ASCLASH_PROFILE_FILE"
grep -q '^timing|provider_parse_text|0|1$' "$ASCLASH_PROFILE_FILE"
grep -q '^timing|provider_hash|0|0$' "$ASCLASH_PROFILE_FILE"
grep -q '^timing|provider_cache_read|0|0$' "$ASCLASH_PROFILE_FILE"
# A simulated reboot clears only RAM state; persistent conversion is reused.
calls_before=$(wc -l < "$TEST_DIR/calls")
rm -f "$TEST_DIR/runtime/parsed_provider_cache"/*.parsed
sha256sum() {
    if [ "$#" -eq 1 ] && [ "$1" = "$TEST_DIR/b/same.mrs" ]; then
        printf '%s\n' source >> "$TEST_DIR/hash-calls"
    fi
    command sha256sum "$@"
}
[ "$(parse "$TEST_DIR/b/same.mrs")" = 20.0.0.0/24 ]
[ "$(wc -l < "$TEST_DIR/hash-calls")" -eq 2 ]
unset -f sha256sum
grep -q '^timing|provider_parse_mrs|0|0$' "$ASCLASH_PROFILE_FILE"
[ "$(wc -l < "$TEST_DIR/calls")" -eq "$calls_before" ]
# Both count and byte limits are enforced on publication.
cache="$TEST_DIR/runtime/parsed_provider_cache"
dd if=/dev/zero of="$cache/oversize.parsed" bs=1024 count=16385 2>/dev/null
i=0
while [ "$i" -lt 70 ]; do
    printf '%s\n' "10.0.$i.0/24" > "$cache/seed$i.parsed"
    i=$((i + 1))
done
printf '%s\n' '10.1.0.0/24' > "$TEST_DIR/plain.txt"
parse "$TEST_DIR/plain.txt" ipcidr > /dev/null
[ "$(find "$cache" -name '*.parsed' | wc -l)" -le 64 ]
[ "$(find "$cache" -name '.parse.*' | wc -l)" -eq 0 ]
[ "$(cat "$cache"/*.parsed | wc -c)" -le 16777216 ]
printf '%s\n' 'Parsed provider cache tests passed.'

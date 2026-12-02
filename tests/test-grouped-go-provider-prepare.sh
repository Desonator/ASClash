#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
fragment="$root/luci-app-asclash/experimental/grouped-provider-go.sh"
harness="$root/tests/helpers/run-grouped-generator-fixture.sh"
sed -e "/^prepare_grouped_text_ipcidr() {/r $fragment" \
    -e '/^prepare_grouped_text_ipcidr() {/,/^}/d' \
    -e '/^filter_grouped_nested_entries() {/,/^}/d' "$rules" > "$w/go-rules"
mkdir -p "$w/providers" "$w/go/go"
printf 'payload:\n  - 192.0.2.0/24 # example\n' > "$w/providers/plain.txt"
printf 'payload:\n  - AND,((IP-CIDR,203.0.113.0/24),(IP-CIDR,203.0.113.0/25),(NETWORK,udp),(DST-PORT,50000))\n  - IP-CIDR,198.51.100.0/24,no-resolve\n' > "$w/providers/classical.yaml"
printf '%s\n' 'RULE-SET:plain|tcp|443|VPN' 'RULE-SET:classic|tcp|8443|VPN' > "$w/rules"
printf '%s\n' 'plain|ipcidr|file|plain.txt' 'classic|classical|file|classical.yaml' > "$w/manifest"
run() {
    TEST_PROXY_RULE_SET_NAMES=classic TEST_APPLY_GROUPED=1 sh "$harness" "$1" "$w/providers" "$w/rules" "$w/manifest" "$w/$2"
}
helper="$w/go/go/cidr-intersect"
if [ -n "${GO_PROVIDER_BIN:-}" ]; then
    cp "$GO_PROVIDER_BIN" "$helper"
else
    cat > "$helper" <<'EOF'
#!/bin/sh
case "$#" in
    0) printf '%s\n' '192.0.2.0/24' ;;
    1)
        case "$1" in
            filter-cidr) cat ;;
            prepare-classical) printf '%s\n' '198.51.100.0/24' ;;
            *) exit 2 ;;
        esac
        ;;
esac
EOF
fi
chmod +x "$helper"
run "$rules" shell
run "$w/go-rules" go
cmp "$w/shell/nft-apply-called" "$w/go/nft-apply-called"
grep -q 'udp dport 50000' "$w/go/nft-apply-called"
printf '192.0.2.128/25\n' > "$w/providers/plain.txt"
mv "$helper" "$helper.real"
cat > "$helper" <<'EOF'
#!/bin/sh
if [ "$#" -eq 0 ]; then echo partial; exit 3; fi
exec "$0.real" "$@"
EOF
chmod +x "$helper"
if run "$w/go-rules" go > "$w/log" 2>&1; then exit 1; fi
grep -Fq 'Grouped IP-CIDR preparation failed' "$w/log"
cmp "$w/shell/nft-apply-called" "$w/go/runtime/fakeip_port_groups.nft"
[ "$(wc -l < "$w/go/nft-apply-paths")" -eq 1 ]
echo 'Grouped Go provider integration and failure tests passed.'

# Exercise the real conversion/cache lifecycle with a private converter stub.
mkdir "$w/mrs-cache"
converter="$w/converter"
cat > "$converter" <<'EOF'
#!/bin/sh
printf '%s\n' call >> "${4}.calls"
[ "$(cat "$4")" != fail ] || exit 9
printf '%s\n' '192.0.2.0/24' > "$5"
EOF
chmod +x "$converter"
{
    sed -n '/^extract_ipv4_cidr_from_rule_provider_file() {/,/^}/p' "$rules"
    cat "$fragment"
} | sed "s@/opt/clash/lst/mrs_cache@$w/mrs-cache@g; s@/opt/clash/lib/grouped-go@$w/go/go@g; s@/opt/clash/bin/clash@$converter@g; s@/tmp/clash@$w@g" > "$w/provider-functions"
. "$w/provider-functions"
profile_run() { shift; "$@"; }
run_grouped_renderer_stage() { "$@"; }
ASCLASH_OPERATION_LOCK_HELD=true
mv "$helper.real" "$helper"
printf '%s\n' mock-mrs > "$w/provider.mrs"
prepare_grouped_text_ipcidr "$w/provider.mrs" ipcidr > "$w/cold"
prepare_grouped_text_ipcidr "$w/provider.mrs" ipcidr > "$w/warm"
cmp "$w/cold" "$w/warm"
grep -qx '192.0.2.0/24' "$w/warm"
[ "$(wc -l < "$w/provider.mrs.calls")" -eq 1 ]
printf '%s\n' fail > "$w/failing.mrs"
if prepare_grouped_text_ipcidr "$w/failing.mrs" ipcidr > "$w/out"; then exit 1; fi
[ ! -s "$w/out" ]
mv "$helper" "$helper.real"
cat > "$helper" <<'EOF'
#!/bin/sh
echo partial
exit 3
EOF
chmod +x "$helper"
printf '%s\n' new-mrs > "$w/helper-failure.mrs"
if prepare_grouped_text_ipcidr "$w/helper-failure.mrs" ipcidr > "$w/out"; then exit 1; fi
[ -s "$w/helper-failure.mrs.calls" ]
echo 'Grouped Go MRS conversion, cache reuse and failure checks passed.'

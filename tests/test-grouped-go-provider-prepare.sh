#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
harness="$root/tests/helpers/run-grouped-generator-fixture.sh"
mkdir -p "$w/providers" "$w/go/go"
printf 'payload:\n  - 192.0.2.0/24 # example\n' > "$w/providers/plain.txt"
cat > "$w/providers/classical.yaml" <<'EOF'
payload:
  - AND,((IP-CIDR,203.0.113.0/24),(IP-CIDR,203.0.113.0/25),(NETWORK,udp),(DST-PORT,50000))
  - AND,((IP-CIDR,203.0.113.128/25),(NETWORK,udp),(DST-PORT,50000))
  - AND,((IP-CIDR,203.0.113.128/25),(NETWORK,udp),(DST-PORT,50000))
  - AND,((IP-CIDR,203.0.113.64/26),(NETWORK,tcp))
  - AND,((IP-CIDR,10.0.0.0/24),(NETWORK,udp),(DST-PORT,50000))
  - IP-CIDR,198.51.100.0/24,no-resolve
EOF
printf '%s\n' 'RULE-SET:plain|tcp|443|VPN' 'RULE-SET:classic|tcp|8443|VPN' > "$w/rules"
printf '%s\n' 'plain|ipcidr|file|plain.txt' 'classic|classical|file|classical.yaml' > "$w/manifest"
run() {
    TEST_PROXY_RULE_SET_NAMES=classic TEST_APPLY_GROUPED=1 sh "$harness" "$1" "$w/providers" "$w/rules" "$w/manifest" "$w/$2"
}
helper="$w/go/go/cidr-intersect"
"${GO_BIN:-go}" build -o "$helper.base" "$root/luci-app-asclash/src/cidr-intersect/cidr-prepare.go"
cat > "$helper" <<EOF
#!/bin/sh
set -eu
if [ "\$1" = finalize-grouped ]; then
    key=\$(printf '%s' udp_50000 | md5sum)
    key=\${key%% *}
    if [ "\$(grep -Fxc "\$key|udp|50000|proxy" "\$2/fakeip_port_groups")" -ne 1 ] ||
       [ "\$(grep -Fxc "\$key|classic" "\$2/fakeip_port_provider_sources")" -ne 1 ]; then
        echo 'Repeated CIDRs emitted duplicate grouped metadata' >&2
        exit 1
    fi
    printf '%s\n' 203.0.113.0/25 203.0.113.128/25 | cmp - "\$2/fakeip_port_group_\$key.cidr"
fi
exec "$helper.base" "\$@"
EOF
chmod +x "$helper"
run "$rules" go
cp "$w/go/nft-apply-called" "$w/baseline"
grep -q 'udp dport 50000' "$w/go/nft-apply-called"
grep -Eq '^classic\|tcp\|\|[0-9]+\|set_[0-9a-f]+\|1$' "$w/go/runtime/fakeip_port_summary.txt"
printf '192.0.2.128/25\n' > "$w/providers/plain.txt"
mv "$helper.base" "$helper.real"
cat > "$helper" <<'EOF'
#!/bin/sh
if [ "$#" -eq 0 ] || [ "$1:$2" = prepare-verified-provider:ipcidr ]; then echo partial; exit 3; fi
exec "$0.real" "$@"
EOF
chmod +x "$helper"
if run "$rules" go > "$w/log" 2>&1; then exit 1; fi
grep -Fq 'Grouped IP-CIDR preparation failed' "$w/log"
cmp "$w/baseline" "$w/go/runtime/fakeip_port_groups.nft"
[ "$(wc -l < "$w/go/nft-apply-paths")" -eq 1 ]
echo 'Grouped Go provider integration and failure tests passed.'

# Exercise the real native conversion and persistent cache lifecycle.
mkdir "$w/mrs-cache"
(
    cd "$root/luci-app-asclash/src/cidr-intersect"
    GO111MODULE=on "${GO_BIN:-go}" build -mod=readonly -tags listparser -o "$helper.real" .
)
cat > "$helper" <<'EOF'
#!/bin/sh
if [ "${1:-}" = prepare-grouped-mrs ]; then
    printf '%s\n' call >> "$2.calls"
elif [ "${FAIL_PREPARE:-0}" = 1 ]; then
    echo partial
    exit 3
fi
exec "$0.real" "$@"
EOF
chmod +x "$helper"
{
    sed -n '/^extract_ipv4_cidr_from_rule_provider_file() {/,/^}/p' "$rules"
    sed -n -e '/^prepare_grouped_text_ipcidr() {/,/^}/p' -e '/^prepare_grouped_ipcidr_file() {/,/^}/p' "$rules"
} | sed "s@/opt/clash/lst/mrs_cache@$w/mrs-cache@g; s@/opt/clash/lib/grouped-go@$w/go/go@g; s@/tmp/clash@$w@g" > "$w/provider-functions"
. "$w/provider-functions"
profile_run() { shift; "$@"; }
run_grouped_renderer_stage() { "$@"; }
ASCLASH_OPERATION_LOCK_HELD=true
check_flow_payload() {
    local payload="$1" expected="$2" digest
    shift 2
    printf '%s\n' "$payload" > "$w/flow.yaml"
    digest=$(sha256sum < "$w/flow.yaml")
    "$helper" "$@" sha256sum "${digest%% *}" < "$w/flow.yaml" > "$w/flow-result"
    printf '%s\n' "$expected" | cmp - "$w/flow-result"
}
check_flow_payload 'payload: [192.0.2.0/24]' '192.0.2.0/24' extract-ipcidr
check_flow_payload 'payload: [192.0.2.0/24]' '192.0.2.0/24' prepare-verified-provider ipcidr
check_flow_payload 'payload: ["IP-CIDR,192.0.2.0/24,no-resolve"]' '192.0.2.0/24' extract-classical
check_flow_payload 'payload: ["IP-CIDR,192.0.2.0/24,no-resolve"]' '192.0.2.0/24' prepare-verified-provider classical
check_flow_payload 'payload: ["AND,((IP-CIDR,192.0.2.0/24),(NETWORK,tcp),(DST-PORT,443))"]' \
    '192.0.2.0/24|tcp|443' prepare-verified-classical-and
for behavior in ipcidr classical; do
    case "$behavior" in
        ipcidr) printf '%s\n' '192.0.2.0/24' > "$w/racing.txt" ;;
        classical) printf '%s\n' 'IP-CIDR,192.0.2.0/24,no-resolve' > "$w/racing.txt" ;;
    esac
    sed 's/192\.0\.2/203.0.113/' "$w/racing.txt" > "$w/replacement.txt"
    prepare_grouped_text_ipcidr "$w/racing.txt" "$behavior" > "$w/out"
    grep -qx '192.0.2.0/24' "$w/out"
    (
        profile_run() {
            shift
            mv "$w/racing.txt" "$w/original.txt"
            cp "$w/replacement.txt" "$w/racing.txt"
            local rc=0
            "$@" || rc=$?
            mv -f "$w/original.txt" "$w/racing.txt"
            return "$rc"
        }
        if prepare_grouped_text_ipcidr "$w/racing.txt" "$behavior" > "$w/out"; then
            echo "Accepted substituted $behavior provider" >&2
            exit 1
        fi
        [ ! -s "$w/out" ]
    )
done
printf '%s' 'KLUv/SA+BQEAeE1SUwEBAAAAAP//wAAC/wYAMwkYijAgwVJghYABFAE=' | base64 -d > "$w/provider.mrs"
printf '%s' 'KLUv/SA+8QEATVJTAQEAAAAAAAAAAQAAAAAAAAAAAQAAAAAAAAABAAAAAAAAAAAAAP//ywBxAAAAAAAAAAAAAAD//8sAcf8=' |
    base64 -d > "$w/replacement.mrs"
cp "$w/provider.mrs" "$w/racing.mrs"
for stage in provider_mrs_decode_go provider_mrs_fused_go; do
    (
        profile_run() {
            local current_stage="$1" status=0
            shift
            if [ "$current_stage" != "$stage" ]; then
                "$@"
                return $?
            fi
            mv "$w/racing.mrs" "$w/original.mrs"
            cp "$w/replacement.mrs" "$w/racing.mrs"
            "$@" || status=$?
            mv -f "$w/original.mrs" "$w/racing.mrs"
            return "$status"
        }
        parse_racing_mrs() {
            case "$stage" in
                provider_mrs_decode_go) extract_ipv4_cidr_from_rule_provider_file "$w/racing.mrs" ipcidr uncached ;;
                provider_mrs_fused_go) prepare_grouped_text_ipcidr "$w/racing.mrs" ipcidr ;;
            esac
        }
        if parse_racing_mrs > "$w/out"; then
            echo "Accepted substituted MRS provider via $stage" >&2
            exit 1
        fi
        [ ! -s "$w/out" ]
        [ -z "$(find "$w/mrs-cache" -type f -print)" ]
    )
done
prepare_grouped_text_ipcidr "$w/provider.mrs" ipcidr > "$w/cold"
prepare_grouped_text_ipcidr "$w/provider.mrs" ipcidr > "$w/warm"
cmp "$w/cold" "$w/warm"
grep -qx '192.0.2.0/24' "$w/warm"
[ "$(wc -l < "$w/provider.mrs.calls")" -eq 1 ]
printf '%s\n' fail > "$w/failing.mrs"
if prepare_grouped_text_ipcidr "$w/failing.mrs" ipcidr > "$w/out"; then exit 1; fi
[ ! -s "$w/out" ]
FAIL_PREPARE=1
export FAIL_PREPARE
if prepare_grouped_text_ipcidr "$w/provider.mrs" ipcidr > "$w/out"; then exit 1; fi
[ "$(wc -l < "$w/provider.mrs.calls")" -eq 1 ]
echo 'Grouped Go MRS conversion, cache reuse and failure checks passed.'

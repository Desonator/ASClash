#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
verify="$root/luci-app-asclash/experimental/grouped-and-verify-provider-cache.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
ASCLASH_PROVIDER_GO_HELPER="$tmp/provider-go"
export ASCLASH_PROVIDER_GO_HELPER
(
    cd "$root/luci-app-asclash/experimental"
    GO111MODULE=on "${GO_BIN:-go}" build -mod=readonly -tags listparser -o "$ASCLASH_PROVIDER_GO_HELPER" .
)
mkdir "$tmp/parsed"
printf '%s\n' 'payload:' '  - IP-CIDR,192.0.2.0/24' '  - IP-CIDR,10.0.0.0/8' '  - IP-CIDR,invalid' '  - IP-CIDR,192.0.2.0/24' > "$tmp/provider.yaml"
cp "$tmp/provider.yaml" "$tmp/original.yaml"
printf '%s\n' '192.0.2.0/24' '10.0.0.0/8' 'invalid' '192.0.2.0/24' > "$tmp/raw"
printf '%s\n' '10.0.0.0/8' '192.0.2.0/24' > "$tmp/normalized"
digest=$(sha256sum "$tmp/provider.yaml"); digest=${digest%% *}
key=$(printf '%s\n' "$digest|classical|ipv4|text|v7" | sha256sum); key=${key%% *}
cp "$tmp/raw" "$tmp/parsed/$key.parsed"
sh "$verify" "$rules" "$tmp/provider.yaml" classical "$tmp/normalized" "$tmp/parsed" >/dev/null
mv "$tmp/parsed/$key.parsed" "$tmp/saved.parsed"
if sh "$verify" "$rules" "$tmp/provider.yaml" classical "$tmp/normalized" "$tmp/parsed" >/dev/null 2>&1; then exit 1; fi
ln -s "$tmp/saved.parsed" "$tmp/parsed/$key.parsed"
if sh "$verify" "$rules" "$tmp/provider.yaml" classical "$tmp/normalized" "$tmp/parsed" >/dev/null 2>&1; then exit 1; fi
rm "$tmp/parsed/$key.parsed"
mv "$tmp/saved.parsed" "$tmp/parsed/$key.parsed"
mkdir "$tmp/bin"
cat > "$tmp/bin/sha256sum" <<'EOF'
#!/bin/sh
case "${1:-}" in
    *.parsed) if [ ! -e "$ASCLASH_TEST_MARKER" ]; then : > "$ASCLASH_TEST_MARKER"; printf 'during-check\n' >> "$ASCLASH_TEST_SOURCE"; fi ;;
esac
exec /usr/bin/sha256sum "$@"
EOF
chmod +x "$tmp/bin/sha256sum"
if PATH="$tmp/bin:$PATH" ASCLASH_TEST_SOURCE="$tmp/provider.yaml" ASCLASH_TEST_MARKER="$tmp/marker" sh "$verify" "$rules" "$tmp/provider.yaml" classical "$tmp/normalized" "$tmp/parsed" >/dev/null 2>&1; then exit 1; fi
cp "$tmp/original.yaml" "$tmp/provider.yaml"
printf '%s\n' '198.51.100.0/24' > "$tmp/normalized"
printf '%s\n' '198.51.100.0/24' > "$tmp/parsed/$key.parsed"
if sh "$verify" "$rules" "$tmp/provider.yaml" classical "$tmp/normalized" "$tmp/parsed" >/dev/null 2>&1; then echo 'Matching corrupted caches must not be trusted' >&2; exit 1; fi
cp "$tmp/raw" "$tmp/parsed/$key.parsed"
printf '%s\n' '10.0.0.0/8' '192.0.2.0/24' > "$tmp/normalized"
printf '%s\n' '198.51.100.0/24' >> "$tmp/normalized"
if sh "$verify" "$rules" "$tmp/provider.yaml" classical "$tmp/normalized" "$tmp/parsed" >/dev/null 2>&1; then exit 1; fi
printf '%s\n' '10.0.0.0/8' '192.0.2.0/24' > "$tmp/normalized"
printf '%s\n' 'changed source' >> "$tmp/provider.yaml"
if sh "$verify" "$rules" "$tmp/provider.yaml" classical "$tmp/normalized" "$tmp/parsed" >/dev/null 2>&1; then exit 1; fi
mkdir "$tmp/mrs-conversions"
printf '%s' 'KLUv/SA+BQEAeE1SUwEBAAAAAP//wAAC/wYAMwkYijAgwVJghYABFAE=' | base64 -d > "$tmp/provider.mrs"
mrs_hash=$(sha256sum "$tmp/provider.mrs"); mrs_hash=${mrs_hash%% *}
mrs_key=$(printf '%s\n' "$mrs_hash|ipcidr|ipv4|mrs|v3" | sha256sum); mrs_key=${mrs_key%% *}
printf '%s\n' '203.0.113.0/24' > "$tmp/parsed/$mrs_key.parsed"
printf '%s\n' '203.0.113.0/24' > "$tmp/mrs-normalized"
if ASCLASH_MRS_CACHE_DIR="$tmp/mrs-conversions" sh "$verify" "$rules" "$tmp/provider.mrs" ipcidr "$tmp/mrs-normalized" "$tmp/parsed" >/dev/null 2>&1; then exit 1; fi
printf '%s\n' '203.0.113.0/24' > "$tmp/mrs-conversions/v2_ipcidr_${mrs_hash}.txt"
if ASCLASH_MRS_CACHE_DIR="$tmp/mrs-conversions" sh "$verify" "$rules" "$tmp/provider.mrs" ipcidr "$tmp/mrs-normalized" "$tmp/parsed" > "$tmp/verify.log" 2>&1; then
    echo 'Matching corrupted MRS caches must not be trusted' >&2
    exit 1
fi
grep -Fq 'saved MRS conversion differs from source' "$tmp/verify.log"
printf '%s\n' '192.0.2.0/24' > "$tmp/mrs-conversions/v2_ipcidr_${mrs_hash}.txt"
cp "$tmp/mrs-conversions/v2_ipcidr_${mrs_hash}.txt" "$tmp/parsed/$mrs_key.parsed"
cp "$tmp/parsed/$mrs_key.parsed" "$tmp/mrs-normalized"
ASCLASH_MRS_CACHE_DIR="$tmp/mrs-conversions" sh "$verify" "$rules" "$tmp/provider.mrs" ipcidr "$tmp/mrs-normalized" "$tmp/parsed" >/dev/null
printf '%s\n' '198.51.100.0/24' >> "$tmp/mrs-conversions/v2_ipcidr_${mrs_hash}.txt"
if ASCLASH_MRS_CACHE_DIR="$tmp/mrs-conversions" sh "$verify" "$rules" "$tmp/provider.mrs" ipcidr "$tmp/mrs-normalized" "$tmp/parsed" >/dev/null 2>&1; then exit 1; fi
echo 'Grouped provider cache verification tests passed.'

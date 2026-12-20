#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
tools="$root/tools/grouped-and"
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
ASCLASH_PROVIDER_GO_HELPER="$tmp/provider-go"
export ASCLASH_PROVIDER_GO_HELPER
"${GO_BIN:-go}" build -o "$ASCLASH_PROVIDER_GO_HELPER" "$root/luci-app-asclash/src/cidr-intersect/cidr-prepare.go"
mkdir -p "$tmp/cache/parsed_provider_cache"
cat > "$tmp/config.yaml" <<'EOF'
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-filter-mode: whitelist
rule-providers:
  alpha:
    behavior: ipcidr
    type: file
    path: ./alpha.txt
  nested:
    behavior: classical
    type: file
    path: ./nested.yaml
rules:
  - RULE-SET,nested,VPN
  - AND,((RULE-SET,alpha),(NETWORK,tcp),(DST-PORT,443)),VPN
EOF
printf '%s\n' '192.0.2.0/24' > "$tmp/alpha.txt"
printf 'payload:\r\n  - AND,((IP-CIDR,203.0.113.0/24),(NETWORK,udp),(DST-PORT,50000))\r\n' > "$tmp/nested.yaml"
printf '%s\n' '# ASClash generated IP-CIDR v1' '10.0.0.0/24' > "$tmp/whitelist"
key=$(printf 'alpha|ipcidr|%s' "$tmp/alpha.txt" | md5sum); key=${key%% *}
cp "$tmp/alpha.txt" "$tmp/cache/fakeip_provider_${key}.cidr"
source_hash=$(sha256sum "$tmp/alpha.txt"); source_hash=${source_hash%% *}
parsed_key=$(printf '%s\n' "$source_hash|ipcidr|ipv4|text|v7" | sha256sum); parsed_key=${parsed_key%% *}
cp "$tmp/alpha.txt" "$tmp/cache/parsed_provider_cache/$parsed_key.parsed"
sh "$tools/grouped-and-collect-input.sh" "$rules" "$tmp/config.yaml" "$tmp/whitelist" "$tmp/cache" 32 150000 "$tmp/input.json" > /dev/null
python3 -c 'import json,sys; x=json.load(open(sys.argv[1])); assert len(x["rules"])==1 and x["provider_cidrs"]["alpha"]==["192.0.2.0/24"] and x["auto_cidrs"]==["10.0.0.0/24"] and len(x["nested_provider_rules"]["nested"])==1' "$tmp/input.json"
ASCLASH_SHADOW_EVIDENCE_DIR="$tmp/evidence" sh "$tools/grouped-and-collect-input.sh" "$rules" "$tmp/config.yaml" "$tmp/whitelist" "$tmp/cache" 32 150000 "$tmp/evidence/input.json" > /dev/null
sh "$tools/grouped-and-verify-evidence.sh" "$rules" "$tmp/config.yaml" "$tmp/whitelist" "$tmp/cache" 32 150000 "$tmp/evidence" > /dev/null
printf 'PROXY_MODE=tun\nPROXY_MODE=redirect_tproxy\n' > "$tmp/settings"
printf 'digest|%s\n' "$tmp/evidence/generation" > "$tmp/capture-manifest"
sh "$tools/grouped-and-short-lock.sh" "$tmp/capture-lock" 5 sh "$tools/grouped-and-capture-under-lock.sh" \
    "$tmp/capture-manifest" "$tmp/capture" "$tmp/capture-lock" "$rules" "$tmp/config.yaml" "$tmp/whitelist" "$tmp/cache" 32 150000 "$tmp/settings" > /dev/null
grep -Fxq 'redirect_tproxy|0x0001|0x0003' "$tmp/capture/artifacts/routing"
routing_checksum=$(md5sum < "$tmp/capture/artifacts/routing")
grep -Fq "routing|${routing_checksum%% *}|" "$tmp/capture/artifacts/checksums"
cp "$tmp/evidence/providers" "$tmp/original-providers"
: > "$tmp/evidence/providers"
if sh "$tools/grouped-and-verify-evidence.sh" "$rules" "$tmp/config.yaml" "$tmp/whitelist" "$tmp/cache" 32 150000 "$tmp/evidence" >/dev/null 2>&1; then exit 1; fi
cp "$tmp/original-providers" "$tmp/evidence/providers"
cp "$tmp/evidence/input.json" "$tmp/original-input.json"
printf ' ' >> "$tmp/evidence/input.json"
if sh "$tools/grouped-and-verify-evidence.sh" "$rules" "$tmp/config.yaml" "$tmp/whitelist" "$tmp/cache" 32 150000 "$tmp/evidence" >/dev/null 2>&1; then exit 1; fi
cp "$tmp/original-input.json" "$tmp/evidence/input.json"
cp "$tmp/evidence/input.md5" "$tmp/original-input.md5"
sed 's/203\.0\.113\.0\/24/198.51.100.0\/24/' "$tmp/original-input.json" > "$tmp/evidence/input.json"
grep -Fq '198.51.100.0/24' "$tmp/evidence/input.json"
md5sum "$tmp/evidence/input.json" | awk '{print $1}' > "$tmp/evidence/input.md5"
if sh "$tools/grouped-and-verify-evidence.sh" "$rules" "$tmp/config.yaml" "$tmp/whitelist" "$tmp/cache" 32 150000 "$tmp/evidence" > "$tmp/verify.log" 2>&1; then
    echo 'Accepted different nested provider rules with a matching input checksum' >&2
    exit 1
fi
grep -Fq 'captured input differs from sources' "$tmp/verify.log"
cp "$tmp/original-input.json" "$tmp/evidence/input.json"
cp "$tmp/original-input.md5" "$tmp/evidence/input.md5"
printf '%s\n' '198.51.100.0/24' > "$tmp/evidence/provider-1.cidr"
if sh "$tools/grouped-and-verify-evidence.sh" "$rules" "$tmp/config.yaml" "$tmp/whitelist" "$tmp/cache" 32 150000 "$tmp/evidence" >/dev/null 2>&1; then exit 1; fi
rm "$tmp/cache/fakeip_provider_${key}.cidr"
if sh "$tools/grouped-and-collect-input.sh" "$rules" "$tmp/config.yaml" "$tmp/whitelist" "$tmp/cache" 32 150000 "$tmp/missing.json" >/dev/null 2>&1; then exit 1; fi
[ ! -e "$tmp/missing.json" ]
cp "$tmp/alpha.txt" "$tmp/cache/fakeip_provider_${key}.cidr"
mv "$tmp/alpha.txt" "$tmp/alpha-away.txt"
if sh "$tools/grouped-and-collect-input.sh" "$rules" "$tmp/config.yaml" "$tmp/whitelist" "$tmp/cache" 32 150000 "$tmp/source-missing.json" >/dev/null 2>&1; then exit 1; fi
[ ! -e "$tmp/source-missing.json" ]
mv "$tmp/alpha-away.txt" "$tmp/alpha.txt"
mkdir "$tmp/bin"
cat > "$tmp/bin/cp" <<'EOF'
#!/bin/sh
/bin/cp "$@" || exit 1
case "$1" in *fakeip_provider_*.cidr) printf '198.51.100.0/24\n' >> "$1" ;; esac
EOF
chmod +x "$tmp/bin/cp"
if PATH="$tmp/bin:$PATH" sh "$tools/grouped-and-collect-input.sh" "$rules" "$tmp/config.yaml" "$tmp/whitelist" "$tmp/cache" 32 150000 "$tmp/racing.json" >/dev/null 2>&1; then exit 1; fi
[ ! -e "$tmp/racing.json" ]
cp "$tmp/alpha.txt" "$tmp/cache/fakeip_provider_${key}.cidr"
printf '%s\n' '  - "AND,((IP-CIDR,10.0.0.0/24),(DST-PORT,443)),VPN"' >> "$tmp/config.yaml"
if sh "$tools/grouped-and-collect-input.sh" "$rules" "$tmp/config.yaml" "$tmp/whitelist" "$tmp/cache" 32 150000 "$tmp/unsupported.json" >/dev/null 2>&1; then exit 1; fi
[ ! -e "$tmp/unsupported.json" ]
echo 'Grouped input collection tests passed.'

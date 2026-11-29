#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
exp="$root/luci-app-asclash/experimental"
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
[ -n "${UCODE_BIN:-}" ] || { echo 'Set UCODE_BIN to the host Ucode executable' >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf '%s\n' 'IP-CIDR:10.1.0.0/16|tcp|443|VPN' > "$tmp/rules"
: > "$tmp/providers"
sh "$root/tests/helpers/run-grouped-generator-fixture.sh" "$rules" "$root/tests/fixtures/grouped-and-provider-files" "$tmp/rules" "$tmp/providers" "$tmp"
# The harness uses a fake nft and dry-run; supply the applied marker only in
# this isolated fixture to exercise the snapshot verifier.
cp "$tmp/runtime/fakeip_port_groups.digest" "$tmp/runtime/fakeip_port_groups.applied.digest"
printf '%s\n' 'rules:' '  - AND,((IP-CIDR,10.1.0.0/16),(NETWORK,tcp),(DST-PORT,443)),VPN' > "$tmp/config.yaml"
printf '%s\n' 'PROXY_MODE=mixed' > "$tmp/settings"
run_shadow() {
    ASCLASH_SHADOW_RULES="$rules" ASCLASH_SHADOW_CONFIG="$tmp/config.yaml" \
    ASCLASH_SHADOW_WHITELIST="$tmp/whitelist.txt" ASCLASH_SHADOW_SETTINGS="$tmp/settings" \
    ASCLASH_SHADOW_RUNTIME="$tmp/runtime" ASCLASH_SHADOW_TCP_MARK=0x80 ASCLASH_SHADOW_TUN_MARK=0x81 \
    UCODE_MODULE="$exp/grouped-and.uc" sh "$exp/grouped-and-run-shadow.sh"
}
run_shadow > "$tmp/log" 2>&1 || { cat "$tmp/log" >&2; exit 1; }
grep -q 'shadow: identical' "$tmp/log"
printf '%s\n' '10.2.0.0/16' >> "$tmp/whitelist.txt"
# A manual whitelist entry lies outside AUTO and must not affect the digest.
run_shadow > "$tmp/log" 2>&1 || { cat "$tmp/log" >&2; exit 1; }
printf '%s\n' '# AUTO-BEGIN' '10.1.0.0/16' '# AUTO-END' > "$tmp/whitelist.txt"
if run_shadow > "$tmp/log" 2>&1; then echo 'Changed AUTO must reject stale snapshot' >&2; exit 1; fi
grep -q 'source generation differs from snapshot' "$tmp/log"
# A stale normalized provider cache must produce a mismatch even if the raw
# provider and therefore the production source digest remain unchanged.
provider_dir="$tmp/provider-case"
mkdir "$provider_dir"
fixture="$provider_dir/first.yaml"
cp "$root/tests/fixtures/grouped-and-provider-files/first.yaml" "$fixture"
printf '%s\n' 'RULE-SET:first|tcp|443|VPN' > "$provider_dir/rules"
printf 'first|classical|file|%s\n' "$fixture" > "$provider_dir/providers"
sh "$root/tests/helpers/run-grouped-generator-fixture.sh" "$rules" "$root/tests/fixtures/grouped-and-provider-files" "$provider_dir/rules" "$provider_dir/providers" "$provider_dir"
cp "$provider_dir/runtime/fakeip_port_groups.digest" "$provider_dir/runtime/fakeip_port_groups.applied.digest"
printf '%s\n' 'rule-providers:' '  first:' '    behavior: classical' '    type: file' "    path: $fixture" 'rules:' '  - AND,((RULE-SET,first),(NETWORK,tcp),(DST-PORT,443)),VPN' > "$provider_dir/config.yaml"
printf '%s\n' 'PROXY_MODE=mixed' > "$provider_dir/settings"
mkdir "$provider_dir/runtime/parsed_provider_cache"
source_hash=$(sha256sum "$fixture"); source_hash=${source_hash%% *}
parsed_key=$(printf '%s\n' "$source_hash|classical|ipv4|text|v1" | sha256sum); parsed_key=${parsed_key%% *}
printf '%s\n' '10.2.1.0/24' '10.2.0.0/24' '10.2.0.0/24' 'invalid' > "$provider_dir/runtime/parsed_provider_cache/$parsed_key.parsed"
run_provider_shadow() {
    ASCLASH_SHADOW_RULES="$rules" ASCLASH_SHADOW_CONFIG="$provider_dir/config.yaml" \
    ASCLASH_SHADOW_WHITELIST="$provider_dir/whitelist.txt" ASCLASH_SHADOW_SETTINGS="$provider_dir/settings" \
    ASCLASH_SHADOW_RUNTIME="$provider_dir/runtime" ASCLASH_SHADOW_TCP_MARK=0x80 ASCLASH_SHADOW_TUN_MARK=0x81 \
    UCODE_MODULE="$exp/grouped-and.uc" sh "$exp/grouped-and-run-shadow.sh"
}
run_provider_shadow > "$provider_dir/log" 2>&1 || { cat "$provider_dir/log" >&2; exit 1; }
printf 'metadata|%s\nbatch|%s\ndigest|%s\napplied-digest|%s\nbatch-checksum|%s\n' \
    "$provider_dir/runtime/fakeip_port_groups" "$provider_dir/runtime/fakeip_port_groups.nft" \
    "$provider_dir/runtime/fakeip_port_groups.digest" "$provider_dir/runtime/fakeip_port_groups.applied.digest" \
    "$provider_dir/runtime/fakeip_port_groups.nft.md5" > "$provider_dir/capture-manifest"
for file in "$provider_dir"/runtime/fakeip_port_group_set_*.cidr; do printf '%s|%s\n' "${file##*/}" "$file" >> "$provider_dir/capture-manifest"; done
fake_lock="$provider_dir/isolated.lock"
sh "$exp/grouped-and-short-lock.sh" "$fake_lock" 5 sh "$exp/grouped-and-capture-under-lock.sh" \
    "$provider_dir/capture-manifest" "$provider_dir/captured" "$fake_lock" "$rules" "$provider_dir/config.yaml" \
    "$provider_dir/whitelist.txt" "$provider_dir/runtime" 32 150000 > "$provider_dir/capture.log" 2>&1 || { cat "$provider_dir/capture.log" >&2; exit 1; }
[ ! -e "$fake_lock" ]
sh "$exp/grouped-and-verify-evidence.sh" "$rules" "$provider_dir/config.yaml" "$provider_dir/whitelist.txt" "$provider_dir/runtime" 32 150000 "$provider_dir/captured/evidence" > /dev/null
cp "$provider_dir/captured/evidence/input.json" "$provider_dir/captured/artifacts/input.json"
UCODE_MODULE="$exp/grouped-and.uc" sh "$exp/grouped-and-pipeline.sh" "$provider_dir/captured/artifacts" 0x80 0x81 > "$provider_dir/captured.log" 2>&1 || { cat "$provider_dir/captured.log" >&2; exit 1; }
grep -q 'shadow: identical' "$provider_dir/captured.log"
cp "$fixture" "$provider_dir/first.saved"
printf '%s\n' '  - IP-CIDR,198.51.100.0/24' >> "$fixture"
if sh "$exp/grouped-and-verify-evidence.sh" "$rules" "$provider_dir/config.yaml" "$provider_dir/whitelist.txt" "$provider_dir/runtime" 32 150000 "$provider_dir/captured/evidence" >/dev/null 2>&1; then echo 'Changed source must invalidate captured evidence' >&2; exit 1; fi
cp "$provider_dir/first.saved" "$fixture"
provider_key=$(printf 'first|classical|%s' "$fixture" | md5sum); provider_key=${provider_key%% *}
printf '%s\n' '198.51.100.0/24' >> "$provider_dir/runtime/fakeip_provider_${provider_key}.cidr"
if run_provider_shadow > "$provider_dir/log" 2>&1; then echo 'Stale provider cache must be rejected' >&2; exit 1; fi
grep -q 'normalized cache differs from content-keyed parsed cache' "$provider_dir/log"
echo 'Grouped one-command shadow tests passed.'

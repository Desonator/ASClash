#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
exp="$root/luci-app-asclash/experimental"
rules_script="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
[ -n "${UCODE_BIN:-}" ] || { echo 'Set UCODE_BIN' >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for mode in tproxy tun mixed; do
    d="$tmp/$mode"; mkdir "$d"
    printf '%s\n' 'IP-CIDR:10.1.0.0/16|tcp|443|VPN' 'IP-CIDR:10.2.0.0/16|udp|50000|VPN' > "$d/rules"
    : > "$d/providers"
    TEST_PROXY_MODE="$mode" sh "$root/tests/helpers/run-grouped-generator-fixture.sh" "$rules_script" "$root/tests/fixtures/grouped-and-provider-files" "$d/rules" "$d/providers" "$d"
    cp "$d/runtime/fakeip_port_groups.digest" "$d/runtime/fakeip_port_groups.applied.digest"
    printf '%s\n' 'rules:' '  - AND,((IP-CIDR,10.1.0.0/16),(NETWORK,tcp),(DST-PORT,443)),VPN' '  - AND,((IP-CIDR,10.2.0.0/16),(NETWORK,udp),(DST-PORT,50000)),VPN' > "$d/config.yaml"
    printf 'PROXY_MODE=%s\n' "$mode" > "$d/settings"
    ASCLASH_SHADOW_RULES="$rules_script" ASCLASH_SHADOW_CONFIG="$d/config.yaml" \
    ASCLASH_SHADOW_WHITELIST="$d/whitelist.txt" ASCLASH_SHADOW_SETTINGS="$d/settings" \
    ASCLASH_SHADOW_RUNTIME="$d/runtime" ASCLASH_SHADOW_TCP_MARK=0x80 ASCLASH_SHADOW_TUN_MARK=0x81 \
    UCODE_MODULE="$exp/grouped-and.uc" sh "$exp/grouped-and-run-shadow.sh" > "$d/log" 2>&1 || { cat "$d/log" >&2; exit 1; }
    grep -q 'shadow: identical' "$d/log"
    udp_mark=0x80; [ "$mode" != mixed ] || udp_mark=0x81
    grep -F 'udp dport 50000 counter meta mark set ' "$d/runtime/fakeip_port_groups.nft" | grep -Fq "$udp_mark"
done
echo 'Grouped shadow mode matrix tests passed (tproxy, tun, mixed).'

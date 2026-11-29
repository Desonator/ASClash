#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
experimental="$root/luci-app-asclash/experimental"
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/cache"
printf '%s\n' 'rules:' '  - AND,((IP-CIDR,10.0.0.0/24),(NETWORK,tcp),(DST-PORT,443)),VPN' > "$tmp/config"
: > "$tmp/whitelist"
printf '192.0.2.0/24\n' > "$tmp/cidrs"
key=$(md5sum "$tmp/cidrs"); key=${key%% *}
cp "$tmp/cidrs" "$tmp/fakeip_port_group_set_${key}.cidr"
printf 'set_%s|tcp|443|proxy\n' "$key" > "$tmp/metadata"
printf 'example batch\n' > "$tmp/batch"
md5sum "$tmp/batch" | awk '{print $1}' > "$tmp/batch-checksum"
sh "$experimental/grouped-and-generation-digest.sh" "$rules" "$tmp/config" "$tmp/whitelist" 32 150000 > "$tmp/digest"
cp "$tmp/digest" "$tmp/applied-digest"
printf '{}\n' > "$tmp/input.json"
printf '#!/bin/sh\nexec sleep 2\n' > "$tmp/slow-ucode"
chmod +x "$tmp/slow-ucode"
printf '# AUTO-BEGIN\n10.1.0.0/16\n# AUTO-END\n' > "$tmp/whitelist"
if UCODE_BIN="$tmp/slow-ucode" UCODE_MODULE="$experimental/grouped-and.uc" sh "$experimental/grouped-and-generation-guard.sh" "$tmp" 0x80 0x81 "$rules" "$tmp/config" "$tmp/whitelist" 32 150000 "$tmp/lock" "$tmp/cache" > "$tmp/log" 2>&1; then exit 1; fi
grep -q 'source generation differs from snapshot' "$tmp/log"
: > "$tmp/whitelist"
( sleep 1; printf '# AUTO-BEGIN\n10.2.0.0/16\n# AUTO-END\n' > "$tmp/whitelist" ) &
modifier=$!
if UCODE_BIN="$tmp/slow-ucode" UCODE_MODULE="$experimental/grouped-and.uc" sh "$experimental/grouped-and-generation-guard.sh" "$tmp" 0x80 0x81 "$rules" "$tmp/config" "$tmp/whitelist" 32 150000 "$tmp/lock" "$tmp/cache" > "$tmp/log" 2>&1; then exit 1; fi
wait "$modifier"
grep -q 'source generation changed during comparison' "$tmp/log"
: > "$tmp/whitelist"
( sleep 1; mkdir "$tmp/lock" ) &
modifier=$!
if UCODE_BIN="$tmp/slow-ucode" UCODE_MODULE="$experimental/grouped-and.uc" sh "$experimental/grouped-and-generation-guard.sh" "$tmp" 0x80 0x81 "$rules" "$tmp/config" "$tmp/whitelist" 32 150000 "$tmp/lock" "$tmp/cache" > "$tmp/log" 2>&1; then exit 1; fi
wait "$modifier"
grep -q 'operation lock is active after comparison' "$tmp/log"
rmdir "$tmp/lock"
echo 'Grouped generation guard tests passed.'

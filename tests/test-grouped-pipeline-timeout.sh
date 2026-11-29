#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf '192.0.2.0/24\n' > "$tmp/cidrs"
key=$(md5sum "$tmp/cidrs"); key=${key%% *}
cp "$tmp/cidrs" "$tmp/fakeip_port_group_set_${key}.cidr"
printf 'set_%s|tcp|443|proxy\n' "$key" > "$tmp/metadata"
printf 'example batch\n' > "$tmp/batch"
md5sum "$tmp/batch" | awk '{print $1}' > "$tmp/batch-checksum"
printf 'digest\n' > "$tmp/digest"
cp "$tmp/digest" "$tmp/applied-digest"
printf '{}\n' > "$tmp/input.json"
printf '#!/bin/sh\ntrap "" TERM\nexec sleep 10\n' > "$tmp/slow-ucode"
chmod +x "$tmp/slow-ucode"
start=$(date +%s)
if ASCLASH_SHADOW_TIMEOUT_SEC=1 UCODE_BIN="$tmp/slow-ucode" UCODE_MODULE="$root/luci-app-asclash/experimental/grouped-and.uc" \
    sh "$root/luci-app-asclash/experimental/grouped-and-pipeline.sh" "$tmp" 0x80 0x81 > "$tmp/log" 2>&1; then
    echo 'Expected resolver timeout failure' >&2; exit 1
fi
[ "$(($(date +%s) - start))" -lt 5 ] || { echo 'Resolver timeout did not interrupt the process' >&2; exit 1; }
grep -q 'resolver failed or exceeded its time limit' "$tmp/log"
echo 'Grouped pipeline timeout test passed.'

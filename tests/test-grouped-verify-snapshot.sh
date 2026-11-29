#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
script="$root/luci-app-asclash/experimental/grouped-and-verify-snapshot.sh"
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
printf '192.0.2.0/24\n' > "$d/cidrs"
digest=$(md5sum "$d/cidrs"); digest=${digest%% *}
cp "$d/cidrs" "$d/fakeip_port_group_set_${digest}.cidr"
printf 'set_%s|tcp|443|proxy\n' "$digest" > "$d/metadata"
printf 'example batch\n' > "$d/batch"
md5sum "$d/batch" | awk '{print $1}' > "$d/batch-checksum"
printf 'example-digest\n' > "$d/digest"
cp "$d/digest" "$d/applied-digest"
sh "$script" "$d" >/dev/null
printf 'old-digest\n' > "$d/applied-digest"
if sh "$script" "$d" >/dev/null 2>&1; then exit 1; fi
cp "$d/digest" "$d/applied-digest"
printf 'unreferenced\n' > "$d/fakeip_port_group_set_00000000000000000000000000000000.cidr"
if sh "$script" "$d" >/dev/null 2>&1; then exit 1; fi
rm "$d/fakeip_port_group_set_00000000000000000000000000000000.cidr"
printf 'changed\n' >> "$d/fakeip_port_group_set_${digest}.cidr"
if sh "$script" "$d" >/dev/null 2>&1; then exit 1; fi
cp "$d/cidrs" "$d/fakeip_port_group_set_${digest}.cidr"
printf 'changed\n' >> "$d/batch"
if sh "$script" "$d" >/dev/null 2>&1; then exit 1; fi
printf 'Grouped snapshot verification tests passed.\n'

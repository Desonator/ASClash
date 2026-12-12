#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
script="$root/luci-app-asclash/experimental/grouped-and-verify-snapshot.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
ASCLASH_PROVIDER_GO_HELPER="$work/cidr-intersect"
export ASCLASH_PROVIDER_GO_HELPER
"${GO_BIN:-go}" build -o "$ASCLASH_PROVIDER_GO_HELPER" "$root/luci-app-asclash/experimental/cidr-prepare.go"
d="$work/source"
mkdir "$d"
printf '192.0.2.0/24\n' > "$d/cidrs"
digest=$(md5sum "$d/cidrs"); digest=${digest%% *}
cp "$d/cidrs" "$d/fakeip_port_group_set_${digest}.cidr"
printf 'set_%s|tcp|443|proxy\nset_%s|udp|50000-50002|proxy\nset_%s|tcp||reject\n' \
    "$digest" "$digest" "$digest" > "$d/metadata"
cp "$d/metadata" "$d/fakeip_port_groups"
"$ASCLASH_PROVIDER_GO_HELPER" render-grouped "$d" 0x0001 0x0003 > "$d/batch"
md5sum "$d/batch" | awk '{print $1}' > "$d/batch-checksum"
printf 'example-digest\n' > "$d/digest"
cp "$d/digest" "$d/applied-digest"
printf 'mixed|0x0001|0x0003\n' > "$d/routing"
for name in metadata batch digest applied-digest batch-checksum routing "fakeip_port_group_set_${digest}.cidr"; do
    printf '%s|%s\n' "$name" "$d/$name"
done > "$work/manifest"
sh "$root/luci-app-asclash/experimental/grouped-and-snapshot.sh" "$work/manifest" "$work/snapshot" "$work/lock" >/dev/null
sed 's/tcp dport 443/tcp dport 8443/' "$d/batch" > "$work/changed-batch"
grep -Fq 'tcp dport 8443' "$work/changed-batch"
cp "$d/batch" "$work/original-batch"
cp "$work/changed-batch" "$d/batch"
md5sum "$d/batch" | awk '{print $1}' > "$d/batch-checksum"
sh "$root/luci-app-asclash/experimental/grouped-and-snapshot.sh" "$work/manifest" "$work/mismatch" "$work/lock" >/dev/null
if sh "$script" "$work/mismatch" > "$work/verify.log" 2>&1; then
    echo 'Accepted a snapshot whose batch and metadata describe different ports' >&2
    exit 1
fi
grep -Fq 'batch rules differ from snapshot metadata or CIDRs' "$work/verify.log"
cp "$work/original-batch" "$d/batch"
md5sum "$d/batch" | awk '{print $1}' > "$d/batch-checksum"
"$ASCLASH_PROVIDER_GO_HELPER" render-grouped "$d" 0x0009 0x0003 > "$d/batch"
md5sum "$d/batch" | awk '{print $1}' > "$d/batch-checksum"
sh "$root/luci-app-asclash/experimental/grouped-and-snapshot.sh" "$work/manifest" "$work/wrong-mark" "$work/lock" >/dev/null
if sh "$script" "$work/wrong-mark" > "$work/verify.log" 2>&1; then
    echo 'Accepted a batch whose TCP mark differs from the captured routing context' >&2
    exit 1
fi
grep -Fq 'batch rules differ from snapshot metadata or CIDRs' "$work/verify.log"
for mode in tproxy tun mixed redirect_tun redirect_tproxy; do
    case "$mode" in tproxy|tun) udp_mark=0x0001 ;; *) udp_mark=0x0003 ;; esac
    printf '%s|0x0001|0x0003\n' "$mode" > "$d/routing"
    "$ASCLASH_PROVIDER_GO_HELPER" render-grouped "$d" 0x0001 "$udp_mark" > "$d/batch"
    md5sum "$d/batch" | awk '{print $1}' > "$d/batch-checksum"
    sh "$root/luci-app-asclash/experimental/grouped-and-snapshot.sh" "$work/manifest" "$work/$mode" "$work/lock" >/dev/null
    sh "$script" "$work/$mode" >/dev/null
done
d="$work/snapshot"
sh "$script" "$d" >/dev/null
sed 's/|443|/|8443|/' "$work/source/metadata" > "$d/metadata"
if sh "$script" "$d" > "$work/verify.log" 2>&1; then
    echo 'Accepted changed snapshot metadata with the original capture checksum' >&2
    exit 1
fi
grep -Fq 'snapshot checksum differs: metadata' "$work/verify.log"
cp "$work/source/metadata" "$d/metadata"
cp "$d/checksums" "$work/original-checksums"
sed '/^metadata|/d' "$work/original-checksums" > "$d/checksums"
if sh "$script" "$d" >/dev/null 2>&1; then exit 1; fi
cp "$work/original-checksums" "$d/checksums"
grep '^metadata|' "$work/original-checksums" >> "$d/checksums"
if sh "$script" "$d" >/dev/null 2>&1; then exit 1; fi
cp "$work/original-checksums" "$d/checksums"
refresh_checksums() {
    for file in "$d"/*; do
        name=${file##*/}
        [ "$name" != checksums ] || continue
        checksum=$(md5sum < "$file")
        printf '%s|%s|%s\n' "$name" "${checksum%% *}" "$work/source/$name"
    done > "$d/checksums"
}
printf 'old-digest\n' > "$d/applied-digest"
refresh_checksums
if sh "$script" "$d" >/dev/null 2>&1; then exit 1; fi
cp "$d/digest" "$d/applied-digest"
printf 'unreferenced\n' > "$d/fakeip_port_group_set_00000000000000000000000000000000.cidr"
refresh_checksums
if sh "$script" "$d" >/dev/null 2>&1; then exit 1; fi
rm "$d/fakeip_port_group_set_00000000000000000000000000000000.cidr"
printf 'changed\n' >> "$d/fakeip_port_group_set_${digest}.cidr"
refresh_checksums
if sh "$script" "$d" >/dev/null 2>&1; then exit 1; fi
cp "$work/source/cidrs" "$d/fakeip_port_group_set_${digest}.cidr"
printf 'changed\n' >> "$d/batch"
refresh_checksums
if sh "$script" "$d" >/dev/null 2>&1; then exit 1; fi
printf 'Grouped snapshot verification tests passed.\n'

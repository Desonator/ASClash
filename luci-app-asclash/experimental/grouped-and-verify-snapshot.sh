#!/bin/sh
# Check internal agreement of copied production grouped artifacts.
set -u
fail() { printf 'snapshot verify: %s\n' "$1" >&2; exit 2; }
[ "$#" -eq 1 ] || { echo 'Usage: sh grouped-and-verify-snapshot.sh DIRECTORY' >&2; exit 64; }
dir=$1
for name in metadata batch digest applied-digest batch-checksum; do
    [ -s "$dir/$name" ] || fail 'required artifact missing or empty'
done
source_digest=$(cat "$dir/digest") || fail 'cannot read source digest'
applied_digest=$(cat "$dir/applied-digest") || fail 'cannot read applied digest'
[ "$source_digest" = "$applied_digest" ] || fail 'source and applied digests differ'
batch_digest=$(md5sum "$dir/batch") || fail 'cannot hash batch'
expected_batch_digest=$(cat "$dir/batch-checksum") || fail 'cannot read batch checksum'
[ "${batch_digest%% *}" = "$expected_batch_digest" ] || fail 'batch checksum differs'
while IFS='|' read -r key network ports action extra || [ -n "${key:-}${network:-}${ports:-}${action:-}${extra:-}" ]; do
    [ "${#key}" -eq 36 ] || fail 'invalid metadata key'
    case "$key" in set_*) digest=${key#set_} ;; *) fail 'invalid metadata key' ;; esac
    case "$digest" in *[!0123456789abcdef]*) fail 'invalid metadata digest' ;; esac
    [ -z "${extra:-}" ] || fail 'invalid metadata row'
    file="$dir/fakeip_port_group_${key}.cidr"
    [ -s "$file" ] || fail 'referenced CIDR set missing'
    actual=$(md5sum "$file") || fail 'cannot hash CIDR set'
    [ "${actual%% *}" = "$digest" ] || fail 'CIDR content does not match set key'
done < "$dir/metadata"
for file in "$dir"/fakeip_port_group_set_*.cidr; do
    [ -e "$file" ] || continue
    key=${file##*/fakeip_port_group_}; key=${key%.cidr}
    awk -F'|' -v k="$key" '$1 == k { found=1 } END { exit !found }' "$dir/metadata" || fail 'unreferenced CIDR set'
done
printf '%s\n' 'snapshot verify: artifacts agree'

#!/bin/sh
# Check internal agreement of copied production grouped artifacts.
set -u
umask 077
fail() { printf 'snapshot verify: %s\n' "$1" >&2; exit 2; }
[ "$#" -eq 1 ] || { echo 'Usage: sh grouped-and-verify-snapshot.sh DIRECTORY' >&2; exit 64; }
dir=$1
checksums="$dir/checksums"
[ -f "$checksums" ] && [ ! -L "$checksums" ] && [ -s "$checksums" ] || fail 'snapshot checksums missing or empty'
awk -F'|' 'seen[$1]++ { exit 1 }' "$checksums" || fail 'duplicate snapshot checksum entry'
declared=0
while IFS='|' read -r name checksum source || [ -n "${name:-}${checksum:-}${source:-}" ]; do
    case "$name" in ''|*[!a-zA-Z0-9_.@-]*|.|..|checksums) fail 'invalid snapshot checksum name' ;; esac
    case "$source" in /*) ;; *) fail 'invalid snapshot checksum source' ;; esac
    [ "${#checksum}" -eq 32 ] || fail 'invalid snapshot checksum'
    case "$checksum" in *[!0123456789abcdef]*) fail 'invalid snapshot checksum' ;; esac
    file="$dir/$name"
    [ -f "$file" ] && [ ! -L "$file" ] || fail "snapshot artifact missing or invalid: $name"
    actual=$(md5sum < "$file") || fail "cannot hash snapshot artifact: $name"
    [ "${actual%% *}" = "$checksum" ] || fail "snapshot checksum differs: $name"
    declared=$((declared + 1))
done < "$checksums"
present=0
for file in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
    [ "${file##*/}" != checksums ] || continue
    [ -e "$file" ] || [ -L "$file" ] || continue
    present=$((present + 1))
done
[ "$declared" -eq "$present" ] || fail 'snapshot contains an unlisted artifact'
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
helper=${ASCLASH_PROVIDER_GO_HELPER:-/opt/clash/lib/grouped-go/cidr-intersect}
[ -x "$helper" ] || fail 'Go grouped renderer missing'
# The snapshot carries no routing settings. Recover each protocol's mark
# from the batch, requiring a single numeric mark for that protocol.
marks=$(awk '
    $1 == "add" && $2 == "rule" && $(NF-3) == "meta" && $(NF-2) == "mark" && $(NF-1) == "set" {
        protocol = ($9 == "meta" ? $11 : $9)
        if ((protocol != "tcp" && protocol != "udp") || $NF !~ /^(0[xX][0-9a-fA-F]+|[0-9]+)$/ ||
            (protocol in mark && mark[protocol] != $NF)) exit 1
        mark[protocol] = $NF
    }
    END { print ("tcp" in mark ? mark["tcp"] : "0x0"), ("udp" in mark ? mark["udp"] : "0x0") }
' "$dir/batch") || fail 'invalid or inconsistent batch marks'
set -- $marks
work=$(mktemp -d "${TMPDIR:-/tmp}/asclash-verify-snapshot.XXXXXX") || fail 'cannot create temporary directory'
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
cp "$dir/metadata" "$work/fakeip_port_groups" || fail 'cannot stage grouped metadata'
for file in "$dir"/fakeip_port_group_set_*.cidr; do
    [ -e "$file" ] || continue
    cp "$file" "$work/" || fail 'cannot stage grouped CIDRs'
done
"$helper" render-grouped "$work" "$1" "$2" > "$work/batch" || fail 'cannot render snapshot metadata'
cmp -s "$work/batch" "$dir/batch" || fail 'batch rules differ from snapshot metadata or CIDRs'
printf '%s\n' 'snapshot verify: artifacts agree'

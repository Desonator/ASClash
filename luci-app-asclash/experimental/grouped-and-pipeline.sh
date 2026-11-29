#!/bin/sh
# Manual offline comparison from an already prepared snapshot. No nft calls.
set -u
umask 077
fail() { printf 'pipeline: %s\n' "$1" >&2; exit 2; }
[ "$#" -eq 3 ] || { echo 'Usage: UCODE_BIN=... UCODE_MODULE=... sh grouped-and-pipeline.sh SNAPSHOT TCP-MARK UDP-MARK' >&2; exit 64; }
dir=$1 tcp_mark=$2 udp_mark=$3
[ -n "${UCODE_BIN:-}" ] && [ -x "$UCODE_BIN" ] || fail 'Ucode executable missing'
[ -n "${UCODE_MODULE:-}" ] && [ -r "$UCODE_MODULE" ] || fail 'Ucode module missing'
[ -r "$dir/input.json" ] || fail 'snapshot input.json missing'
script_dir=${0%/*}; [ "$script_dir" != "$0" ] || script_dir=.
for helper in grouped-and-verify-snapshot.sh grouped-and-export.sh grouped-and-shadow.sh grouped-and-resolver-rows.uc; do
    [ -r "$script_dir/$helper" ] || fail 'helper missing'
done
sh "$script_dir/grouped-and-verify-snapshot.sh" "$dir" || fail 'snapshot artifacts are inconsistent'
tmp=$(mktemp -d "${TMPDIR:-/tmp}/asclash-pipeline.XXXXXX") || fail 'cannot create temporary directory'
resolver_pid='' watchdog_pid=''
cleanup() {
    [ -z "$watchdog_pid" ] || kill "$watchdog_pid" 2>/dev/null || :
    [ -z "$resolver_pid" ] || kill "$resolver_pid" 2>/dev/null || :
    rm -rf "$tmp"
}
trap cleanup 0
trap 'exit 1' HUP INT TERM
# Apply a per-process virtual-memory cap to this helper and its children.
ulimit -v 65536 2>/dev/null || fail 'cannot enforce 64 MiB virtual-memory limit'
mkdir "$tmp/sets" || fail 'cannot create sets directory'
input_size=$(wc -c < "$dir/input.json") || fail 'cannot measure resolver input'
[ "$input_size" -le 16777216 ] || fail 'resolver input exceeds 16 MiB'
timeout_seconds=${ASCLASH_SHADOW_TIMEOUT_SEC:-30}
case "$timeout_seconds" in ''|*[!0-9]*) fail 'invalid resolver timeout' ;; esac
[ "$timeout_seconds" -ge 1 ] && [ "$timeout_seconds" -le 30 ] || fail 'resolver timeout must be 1 to 30 seconds'
# The resolver is exec'd so the watchdog can enforce the deadline even if
# the interpreter ignores TERM. All candidate output belongs to this temp dir.
( exec "$UCODE_BIN" -S -F "ASCLASH_INPUT=$dir/input.json" -D ASCLASH_OUTPUT=full "$UCODE_MODULE" ) > "$tmp/result.json" &
resolver_pid=$!
( sleep "$timeout_seconds"; kill -KILL "$resolver_pid" 2>/dev/null ) </dev/null >/dev/null 2>&1 &
watchdog_pid=$!
wait "$resolver_pid"; resolver_status=$?
resolver_pid=''
kill "$watchdog_pid" 2>/dev/null || :
wait "$watchdog_pid" 2>/dev/null || :
watchdog_pid=''
[ "$resolver_status" -eq 0 ] || fail 'resolver failed or exceeded its time limit'
"$UCODE_BIN" -S -F "RESULT=$tmp/result.json" "$script_dir/grouped-and-resolver-rows.uc" > "$tmp/rows" || fail 'resolver result invalid'
awk -F'|' -v dir="$tmp" '
    NF != 5 { exit 1 }
    { key=$1 FS $2 FS $3 FS $4; if (!(key in ids)) { ids[key]=++count; print count, $2, $3, $4 > dir "/groups" }
      print $5 > (dir "/group-" ids[key] ".cidr") }
' OFS='|' "$tmp/rows" || fail 'cannot build group files'
[ -s "$tmp/groups" ] || fail 'resolver emitted no groups'
: > "$tmp/metadata"
while IFS='|' read -r index network ports action; do
    file="$tmp/group-$index.cidr"
    LC_ALL=C sort -u "$file" > "$tmp/sorted" || fail 'cannot sort CIDRs'
    digest=$(md5sum "$tmp/sorted") || fail 'cannot hash CIDRs'
    digest=${digest%% *}
    target="$tmp/sets/fakeip_port_group_set_${digest}.cidr"
    if [ -e "$target" ]; then cmp -s "$tmp/sorted" "$target" || fail 'set digest collision'; else cp "$tmp/sorted" "$target" || fail 'cannot copy CIDRs'; fi
    printf 'set_%s|%s|%s|%s\n' "$digest" "$network" "$ports" "$action" >> "$tmp/metadata"
done < "$tmp/groups"
LC_ALL=C sort -u "$tmp/metadata" > "$tmp/metadata.sorted" || fail 'cannot sort metadata'
sh "$script_dir/grouped-and-export.sh" "$tmp/metadata.sorted" "$tmp/sets" "$tcp_mark" "$udp_mark" > "$tmp/render.json" || fail 'cannot export renderer input'
sh "$script_dir/grouped-and-shadow.sh" "$tmp/render.json" "$dir/batch"

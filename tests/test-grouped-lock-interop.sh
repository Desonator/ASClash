#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
source_file="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
short_lock="$root/luci-app-asclash/experimental/grouped-and-short-lock.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/runtime"
for name in acquire_update_lock release_update_lock with_operation_lock; do
    awk -v name="$name" '
        $0 ~ ("^" name "\\(\\) \\{") { active=1 }
        active && /^[A-Za-z_][A-Za-z0-9_]*\(\) \{/ && $0 !~ ("^" name "\\(\\) \\{") { exit }
        active { sub(/\r$/, ""); print }
    ' "$source_file"
done | awk -v runtime="$tmp/runtime" '{ gsub(/\/tmp\/clash/, runtime); print }' > "$tmp/functions.sh"
. "$tmp/functions.sh"
CLASH_RULES_UPDATE_LOCK="$tmp/runtime/operation.lock"
ASCLASH_OPERATION_LOCK_HELD=false
msg() { :; }
warn() { :; }
observe() { printf 'ran\n' > "$tmp/operation-ran"; }
sh "$short_lock" "$CLASH_RULES_UPDATE_LOCK" 5 sh -c 'sleep 2' > "$tmp/holder.log" 2>&1 &
holder=$!
tries=0
while [ ! -d "$CLASH_RULES_UPDATE_LOCK" ]; do
    tries=$((tries + 1)); [ "$tries" -lt 4 ] || exit 1
    sleep 1
done
if acquire_update_lock; then echo 'Production update acquired a held lock' >&2; exit 1; fi
[ ! -e "$tmp/operation-ran" ]
with_operation_lock observe
# The production release function resets EXIT traps; restore test cleanup.
trap 'rm -rf "$tmp"' EXIT
wait "$holder"
[ -f "$tmp/operation-ran" ] || { echo 'Production start did not resume after release' >&2; exit 1; }
[ ! -e "$CLASH_RULES_UPDATE_LOCK" ]
echo 'Grouped lock interoperability tests passed.'

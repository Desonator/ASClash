#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
source_file="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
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
flock "$CLASH_RULES_UPDATE_LOCK" sh -c 'touch "$1"; sleep 2' sh "$tmp/ready" &
holder=$!
tries=0
while [ ! -f "$tmp/ready" ]; do
    tries=$((tries + 1)); [ "$tries" -lt 4 ] || exit 1
    sleep 1
done
if acquire_update_lock; then echo 'Production update acquired a held lock' >&2; exit 1; fi
[ ! -e "$tmp/operation-ran" ]
with_operation_lock observe
wait "$holder"
[ -f "$tmp/operation-ran" ] || { echo 'Production start did not resume after release' >&2; exit 1; }
flock -n "$CLASH_RULES_UPDATE_LOCK" true

export CLASH_RULES_UPDATE_LOCK
for signal in TERM KILL; do
    rm -f "$tmp/ready"
    sh -c '
        . "$1/functions.sh"
        msg() { :; }
        acquire_update_lock || exit 1
        touch "$1/ready"
        sleep 1
        touch "$1/continued"
    ' sh "$tmp" &
    holder=$!
    while [ ! -f "$tmp/ready" ]; do sleep 0.05; done
    kill "-$signal" "$holder"
    wait "$holder" 2>/dev/null || :
    [ ! -e "$tmp/continued" ]
    with_operation_lock observe
done
echo 'Grouped lock interoperability tests passed.'

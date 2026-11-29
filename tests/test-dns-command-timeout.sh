#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
awk '/^run_with_timeout\(\) \(/ { active=1 } active { print } active && /^\)$/ { exit }' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" > "$work/function"
. "$work/function"
TMPDIR=$work
export TMPDIR
stamp() { awk '{ printf "%.0f\n", $1 * 1000 }' /proc/uptime; }

start=$(stamp)
for n in 1 2 3 4; do
    [ "$(run_with_timeout 2 printf '%s\n' OK)" = OK ]
done
[ "$(($(stamp) - start))" -lt 3000 ]

status=0
run_with_timeout 2 sh -c 'printf "%s\n" "failure output"; exit 7' > "$work/failure" || status=$?
[ "$status" -eq 7 ]
grep -Fxq 'failure output' "$work/failure"

status=0
start=$(stamp)
run_with_timeout 1 sh -c 'trap "" TERM; printf "%s\n" "partial output"; exec sleep 10' > "$work/timeout" || status=$?
[ "$status" -eq 124 ]
[ "$(($(stamp) - start))" -lt 3500 ]
grep -Fxq 'partial output' "$work/timeout"

for dir in "$work"/asclash-timeout.*; do [ ! -e "$dir" ]; done
echo 'DNS command timeout tests passed.'

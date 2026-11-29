#!/bin/sh
# Collect the pipeline input from the live sources between digest checks.
# This is optimistic: a change that reverts between checks can go undetected.
set -u
fail() { printf 'generation guard: %s\n' "$1" >&2; exit 2; }
[ "$#" -eq 10 ] || { echo 'Usage: sh grouped-and-generation-guard.sh SNAPSHOT TCP-MARK UDP-MARK RULES CONFIG WHITELIST MAX-GROUPS MAX-CIDRS LOCK PROVIDER-CACHE' >&2; exit 64; }
snapshot=$1 tcp_mark=$2 udp_mark=$3 rules=$4 config=$5 whitelist=$6 groups=$7 cidrs=$8 lock=$9 cache=${10}
dir=${0%/*}; [ "$dir" != "$0" ] || dir=.
[ -r "$dir/grouped-and-generation-digest.sh" ] && [ -r "$dir/grouped-and-pipeline.sh" ] && [ -r "$dir/grouped-and-collect-input.sh" ] || fail 'helper missing'
[ -s "$snapshot/digest" ] || fail 'snapshot digest missing'
expected=$(cat "$snapshot/digest") || fail 'cannot read snapshot digest'
[ ! -e "$lock" ] && [ ! -L "$lock" ] || fail 'operation lock is active'
before=$(sh "$dir/grouped-and-generation-digest.sh" "$rules" "$config" "$whitelist" "$groups" "$cidrs") || fail 'cannot compute initial generation'
[ "$before" = "$expected" ] || fail 'source generation differs from snapshot'
work=$(mktemp -d "${TMPDIR:-/tmp}/asclash-generation-guard.XXXXXX") || fail 'cannot create temporary directory'
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
mkdir "$work/snapshot" || fail 'cannot create private working snapshot'
for name in metadata batch digest applied-digest batch-checksum; do
    cp "$snapshot/$name" "$work/snapshot/$name" || fail 'cannot copy snapshot artifact'
done
for file in "$snapshot"/fakeip_port_group_set_*.cidr; do
    [ -f "$file" ] || continue
    cp "$file" "$work/snapshot/${file##*/}" || fail 'cannot copy snapshot set'
done
sh "$dir/grouped-and-collect-input.sh" "$rules" "$config" "$whitelist" "$cache" "$groups" "$cidrs" "$work/snapshot/input.json" > "$work/collect.log" || fail 'cannot collect input'
sh "$dir/grouped-and-pipeline.sh" "$work/snapshot" "$tcp_mark" "$udp_mark" > "$work/stdout" 2> "$work/stderr"
pipeline_status=$?
after=$(sh "$dir/grouped-and-generation-digest.sh" "$rules" "$config" "$whitelist" "$groups" "$cidrs") || fail 'cannot compute final generation'
[ ! -e "$lock" ] && [ ! -L "$lock" ] || fail 'operation lock is active after comparison'
[ "$after" = "$before" ] || fail 'source generation changed during comparison'
printf '%s\n' 'generation guard: collected selected inputs and source digest matched before and after'
cat "$work/stdout"
cat "$work/stderr" >&2
case "$pipeline_status" in 0|1|2) exit "$pipeline_status" ;; *) fail 'unexpected pipeline failure' ;; esac

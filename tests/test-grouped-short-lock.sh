#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
tools="$root/tools/grouped-and"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
lock="$tmp/operation.lock"
printf 'one\n' > "$tmp/source"
printf 'sample|%s\n' "$tmp/source" > "$tmp/manifest"
mkdir "$lock"
if sh "$tools/grouped-and-short-lock.sh" "$lock" 2 true >/dev/null 2>&1; then exit 1; fi
[ -d "$lock" ]
rmdir "$lock"
sh "$tools/grouped-and-short-lock.sh" "$lock" 3 sh "$tools/grouped-and-snapshot.sh" "$tmp/manifest" "$tmp/snapshot" "$lock" >/dev/null
[ ! -e "$lock" ]
cmp "$tmp/source" "$tmp/snapshot/sample"
if sh "$tools/grouped-and-short-lock.sh" "$lock" 2 sh -c 'exit 7' >/dev/null 2>&1; then exit 1; fi
[ ! -e "$lock" ]
if sh "$tools/grouped-and-short-lock.sh" "$lock" 1 sh -c 'exec sleep 5' > "$tmp/timeout.log" 2>&1; then exit 1; fi
grep -q 'exceeded its time budget' "$tmp/timeout.log"
[ ! -e "$lock" ]
if sh "$tools/grouped-and-short-lock.sh" "$lock" 2 sh -c 'rm "$1/$ASCLASH_SHADOW_LOCK_TOKEN"; rmdir "$1"; mkdir "$1"; : > "$1/foreign"' sh "$lock" >/dev/null 2>&1; then exit 1; fi
[ -f "$lock/foreign" ]
rm "$lock/foreign"
rmdir "$lock"
sh "$tools/grouped-and-short-lock.sh" "$lock" 5 sh -c 'sleep 2' > "$tmp/background.log" 2>&1 &
holder=$!
tries=0
while [ ! -d "$lock" ]; do
    tries=$((tries + 1)); [ "$tries" -lt 4 ] || exit 1
    sleep 1
done
if mkdir "$lock" 2>/dev/null; then echo 'Concurrent operation acquired a held lock' >&2; exit 1; fi
wait "$holder"
[ ! -e "$lock" ]
sh "$tools/grouped-and-short-lock.sh" "$lock" 5 sh -c 'exec sleep 4' > "$tmp/signal.log" 2>&1 &
holder=$!
tries=0
while [ ! -d "$lock" ]; do
    tries=$((tries + 1)); [ "$tries" -lt 4 ] || exit 1
    sleep 1
done
kill -TERM "$holder"
wait "$holder" 2>/dev/null || :
[ ! -e "$lock" ] || { echo 'TERM left the operation lock behind' >&2; exit 1; }
# The watchdog must remove its own disposable lock after a killed holder.
sh "$tools/grouped-and-short-lock.sh" "$lock" 3 sh -c 'exec sleep 5' > "$tmp/sigkill.log" 2>&1 &
holder=$!
tries=0
while [ ! -f "$lock/"shadow-* ]; do
    tries=$((tries + 1)); [ "$tries" -lt 4 ] || exit 1
    sleep 1
done
kill -KILL "$holder"
wait "$holder" 2>/dev/null || :
sleep 5
[ ! -e "$lock" ] || { echo 'Watchdog did not recover the killed holder lock' >&2; exit 1; }
# If another actor replaces the directory, the old watchdog must not delete it.
sh "$tools/grouped-and-short-lock.sh" "$lock" 3 sh -c 'exec sleep 5' > "$tmp/replaced.log" 2>&1 &
holder=$!
tries=0
while [ ! -f "$lock/"shadow-* ]; do
    tries=$((tries + 1)); [ "$tries" -lt 4 ] || exit 1
    sleep 1
done
kill -KILL "$holder"
wait "$holder" 2>/dev/null || :
rm -f "$lock/"shadow-*
rmdir "$lock"
mkdir "$lock"
: > "$lock/foreign"
sleep 5
[ -f "$lock/foreign" ] || { echo 'Watchdog removed a replacement lock' >&2; exit 1; }
rm "$lock/foreign"
rmdir "$lock"
echo 'Grouped short lock tests passed.'

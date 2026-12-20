#!/bin/sh
# Experimental lock holder for short read-only captures; not used by runtime.
# A TERM watchdog is best-effort, not a hard deadline for blocked child I/O.
# An independent watchdog attempts cleanup after holder death. Do not use the
# production lock until startup races and recovery have been reviewed.
set -u
umask 077
fail() { printf 'short lock: %s\n' "$1" >&2; exit 2; }
[ "$#" -ge 3 ] || { echo 'Usage: sh grouped-and-short-lock.sh LOCK MAX-SECONDS COMMAND [ARG...]' >&2; exit 64; }
lock=$1 limit=$2; shift 2
case "$limit" in ''|*[!0-9]*) fail 'invalid timeout' ;; esac
[ "$limit" -ge 1 ] && [ "$limit" -le 5 ] || fail 'timeout must be 1 to 5 seconds'
work=$(mktemp -d "${TMPDIR:-/tmp}/asclash-lock.XXXXXX") || fail 'cannot create temporary directory'
token="shadow-$$-${work##*.}"
owned=false child='' watchdog=''
cleanup() {
    [ -z "$watchdog" ] || kill "$watchdog" 2>/dev/null || :
    [ -z "$child" ] || kill "$child" 2>/dev/null || :
    if [ "$owned" = true ] && [ -f "$lock/$token" ] && [ ! -L "$lock/$token" ]; then
        rm -f "$lock/$token"
        rmdir "$lock" 2>/dev/null || printf '%s\n' 'short lock: could not release owned lock' >&2
    fi
    rm -rf "$work"
}
trap cleanup 0
trap 'exit 1' HUP INT TERM
mkdir "$lock" 2>/dev/null || fail 'operation lock is busy'
owned=true
: > "$lock/$token" || fail 'cannot create ownership token'
ASCLASH_SHADOW_LOCK_TOKEN=$token; export ASCLASH_SHADOW_LOCK_TOKEN
owner=$$
"$@" &
child=$!
(
    sleep "$limit"
    if kill -0 "$owner" 2>/dev/null; then
        : > "$work/timed-out"
        kill "$child" 2>/dev/null || :
    fi
    # The holder may be killed without running a trap. Only remove our own
    # marker and an otherwise empty directory after the holder has gone.
    while kill -0 "$owner" 2>/dev/null; do sleep 1; done
    if [ -f "$lock/$token" ] && [ ! -L "$lock/$token" ] && [ ! -L "$lock" ]; then
        rm -f "$lock/$token"
        rmdir "$lock" 2>/dev/null || :
    fi
    rm -rf "$work"
) </dev/null >/dev/null 2>&1 &
watchdog=$!
wait "$child"; status=$?
child=''
kill "$watchdog" 2>/dev/null || :
wait "$watchdog" 2>/dev/null || :
watchdog=''
[ -f "$lock/$token" ] && [ ! -L "$lock/$token" ] || fail 'lock ownership lost'
[ ! -e "$work/timed-out" ] || fail 'capture exceeded its time budget'
[ "$status" -eq 0 ] || fail 'capture failed'
printf '%s\n' 'short lock: capture finished and lock will be released'

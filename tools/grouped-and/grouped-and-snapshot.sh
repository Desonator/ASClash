#!/bin/sh
# Copy selected inputs only, and reject detected concurrent changes.
# The caller supplies a manifest: safe-name|absolute-source-path.
set -u
umask 077
fail() { printf 'snapshot: %s\n' "$1" >&2; exit 2; }
[ "$#" -eq 3 ] || { echo 'Usage: sh grouped-and-snapshot.sh MANIFEST OUTPUT-DIRECTORY OPERATION-LOCK' >&2; exit 64; }
manifest=$1 output=$2 lock=$3
[ -r "$manifest" ] || fail 'manifest is unreadable'
[ ! -e "$output" ] && [ ! -L "$output" ] || fail 'output already exists'
check_lock() {
    if [ -n "${ASCLASH_SHADOW_LOCK_TOKEN:-}" ]; then
        case "$ASCLASH_SHADOW_LOCK_TOKEN" in shadow-*[!a-zA-Z0-9_-]*|*[!a-zA-Z0-9_-]*|'' ) return 1 ;; shadow-*) ;; *) return 1 ;; esac
        [ -d "$lock" ] && [ ! -L "$lock" ] && [ -f "$lock/$ASCLASH_SHADOW_LOCK_TOKEN" ] && [ ! -L "$lock/$ASCLASH_SHADOW_LOCK_TOKEN" ]
    else
        [ ! -e "$lock" ] && [ ! -L "$lock" ]
    fi
}
check_lock || fail 'operation lock is active or ownership was lost'
manifest_hash=$(md5sum "$manifest") || fail 'cannot hash manifest'
work="${output}.tmp.$$"
mkdir "$work" || fail 'cannot create private temporary directory'
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
: > "$work/checksums"
count=0 total=0
while IFS='|' read -r name file extra || [ -n "${name:-}${file:-}${extra:-}" ]; do
    [ -n "${name:-}" ] && [ -n "${file:-}" ] && [ -z "${extra:-}" ] || fail 'invalid manifest row'
    case "$name" in *[!a-zA-Z0-9_.@-]*|.|..|checksums) fail 'invalid snapshot name' ;; esac
    case "$file" in /*) ;; *) fail 'source path must be absolute' ;; esac
    [ -f "$file" ] && [ -r "$file" ] || fail 'source file is missing or unreadable'
    [ ! -e "$work/$name" ] && [ ! -L "$work/$name" ] || fail 'duplicate snapshot name'
    count=$((count + 1)); [ "$count" -le 128 ] || fail 'too many files'
    size=$(wc -c < "$file") || fail 'cannot measure source'
    total=$((total + size)); [ "$total" -le 16777216 ] || fail 'snapshot exceeds 16 MiB'
    before=$(md5sum "$file") || fail 'cannot hash source'
    cp "$file" "$work/$name" || fail 'cannot copy source'
    copied=$(md5sum "$work/$name") || fail 'cannot hash copy'
    [ "${before%% *}" = "${copied%% *}" ] || fail 'source changed during copy'
    printf '%s|%s|%s\n' "$name" "${before%% *}" "$file" >> "$work/checksums"
done < "$manifest"
[ "$count" -gt 0 ] || fail 'empty manifest'
# Check the original manifest and every source again after the last copy.
while IFS='|' read -r name digest file; do
    current=$(md5sum "$file") || fail 'source disappeared after copy'
    [ "${current%% *}" = "$digest" ] || fail 'source changed during snapshot'
done < "$work/checksums"
current_manifest_hash=$(md5sum "$manifest") || fail 'manifest disappeared'
[ "${manifest_hash%% *}" = "${current_manifest_hash%% *}" ] || fail 'manifest changed during snapshot'
check_lock || fail 'operation began or lock ownership was lost during snapshot'
mv "$work" "$output" || fail 'cannot publish snapshot'
printf 'snapshot: %s files, %s bytes\n' "$count" "$total"

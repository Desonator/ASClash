#!/bin/sh
# Compare an existing ipcidr MRS cache with a fresh host-side conversion.
set -eu
if [ "$#" -ne 3 ]; then
    echo 'Usage: sh test-grouped-mrs-conversion.sh MIHOMO SOURCE.mrs EXPECTED.txt' >&2
    exit 64
fi
converter=$1
source_file=$2
expected=$3
[ -x "$converter" ] && [ -s "$source_file" ] && [ -f "$expected" ]
work=$(mktemp -d)
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM

# Run on a Linux host. Address space and file-size limits are hard limits.
# GOMEMLIMIT is a Go runtime target and does not bound RSS.
(
    ulimit -v 1048576
    ulimit -f 2048
    export GOMEMLIMIT=64MiB GOMAXPROCS=1
    /usr/bin/time -f 'conversion_seconds=%e peak_rss_kib=%M' \
        timeout -k 2 15 "$converter" convert-ruleset ipcidr mrs "$source_file" "$work/fresh.txt"
)
cmp "$expected" "$work/fresh.txt"
echo 'MRS conversion matches cached text.'

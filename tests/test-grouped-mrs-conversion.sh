#!/bin/sh
# Compare an existing ipcidr MRS cache with a fresh host-side conversion.
set -eu
if [ "$#" -ne 3 ] && [ "$#" -ne 2 ]; then
    echo 'Usage: sh test-grouped-mrs-conversion.sh MIHOMO SOURCE.mrs EXPECTED.txt | MIHOMO HELPER' >&2
    exit 64
fi
converter=$1
work=$(mktemp -d)
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
if [ "$#" -eq 2 ]; then
    # The gaps keep adjacent prefixes from collapsing into a single CIDR.
    source_file="$work/source.mrs"
    expected="$work/cache"
    awk 'BEGIN { for (i=0; i<32768; i++) printf "10.%d.%d.0/25\n", int(i/256), i%256 }' > "$work/source.txt"
    "$converter" convert-ruleset ipcidr text "$work/source.txt" "$source_file"
    digest=$(sha256sum "$source_file")
    "$2" parse-list mrs ipcidr "$source_file" "$expected" sha256sum "${digest%% *}"
    cmp "$work/source.txt" "$expected"
else
    source_file=$2
    expected=$3
fi
[ -x "$converter" ] && [ -s "$source_file" ] && [ -f "$expected" ]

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

#!/bin/sh

# Offline bridge from production-shaped shell artifacts to the Ucode renderer.
# This helper is not installed or called by clash-rules and never invokes nft.

set -u

usage() {
	printf '%s\n' "Usage: UCODE_BIN=/path/to/ucode UCODE_MODULE=/path/to/grouped-and.uc $0 <metadata-file> <group-files-dir> <tcp-mark> <udp-mark> <shell-candidate.nft>" >&2
	exit 64
}

fail() {
	printf 'shadow artifacts: %s\n' "$1" >&2
	exit 2
}

[ "$#" -eq 5 ] || usage

script_dir=${0%/*}
[ "$script_dir" != "$0" ] || script_dir=.
exporter="$script_dir/grouped-and-export.sh"
comparator="$script_dir/grouped-and-shadow.sh"
[ -r "$exporter" ] || fail 'artifact exporter is missing or unreadable'
[ -r "$comparator" ] || fail 'batch comparator is missing or unreadable'

metadata=$1
group_dir=$2
tcp_mark=$3
udp_mark=$4
shell_batch=$5

tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/asclash-shadow-artifacts.XXXXXX") || fail 'cannot create temporary directory'
trap 'rm -rf "$tmpdir"' 0
trap 'exit 1' HUP INT TERM

if ! sh "$exporter" "$metadata" "$group_dir" "$tcp_mark" "$udp_mark" > "$tmpdir/input.json"; then
	fail 'could not export shell artifacts'
fi

sh "$comparator" "$tmpdir/input.json" "$shell_batch"

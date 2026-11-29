#!/bin/sh

# Manual, isolated comparison helper. This file is not installed or called by
# clash-rules. It only renders a Ucode candidate and compares it with a shell
# candidate supplied by the caller; it never invokes nft or changes runtime.

set -u

usage() {
	printf '%s\n' "Usage: UCODE_BIN=/path/to/ucode UCODE_MODULE=/path/to/grouped-and.uc $0 <input.json> <shell-candidate.nft>" >&2
	exit 64
}

[ "$#" -eq 2 ] || usage
[ -n "${UCODE_BIN:-}" ] || usage
[ -n "${UCODE_MODULE:-}" ] || usage
[ -x "$UCODE_BIN" ] || { printf '%s\n' 'shadow: UCODE_BIN is not executable' >&2; exit 69; }
[ -r "$UCODE_MODULE" ] || { printf '%s\n' 'shadow: UCODE_MODULE is not readable' >&2; exit 66; }
[ -r "$1" ] || { printf '%s\n' 'shadow: input JSON is not readable' >&2; exit 66; }
[ -r "$2" ] || { printf '%s\n' 'shadow: shell candidate is not readable' >&2; exit 66; }

tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/asclash-shadow.XXXXXX") || {
	printf '%s\n' 'shadow: cannot create temporary directory' >&2
	exit 73
}
trap 'rm -rf "$tmpdir"' 0
trap 'exit 1' HUP INT TERM

candidate="$tmpdir/ucode-candidate.nft"
if ! "$UCODE_BIN" -S -F "ASCLASH_INPUT=$1" -D ASCLASH_OUTPUT=shadow-batch "$UCODE_MODULE" >"$candidate"; then
	code=$(sed -n 's/^ASCLASH_ERROR://p' "$candidate" | sed -n '1p')
	if [ -n "$code" ]; then
		printf 'shadow: Ucode renderer rejected input: %s\n' "$code" >&2
	else
		printf '%s\n' 'shadow: Ucode execution failed; comparison aborted' >&2
	fi
	exit 2
fi

if cmp -s "$2" "$candidate"; then
	printf '%s\n' 'shadow: identical'
	exit 0
fi

printf '%s\n' 'shadow: mismatch' >&2
if command -v diff >/dev/null 2>&1; then
	# Keep router-side SSH output bounded even when a large batch differs.
	diff -u "$2" "$candidate" 2>&1 | head -n 80 >&2 || :
	printf '%s\n' 'shadow: diff output limited to 80 lines' >&2
	printf 'shadow: bytes shell=%s ucode=%s\n' \
		"$(wc -c < "$2" | tr -d '[:space:]')" \
		"$(wc -c < "$candidate" | tr -d '[:space:]')" >&2
elif command -v cmp >/dev/null 2>&1; then
	printf '%s\n' 'shadow: diff is unavailable; first differing byte positions (byte position shell-byte ucode-byte):' >&2
	cmp -l "$2" "$candidate" 2>&1 | head -n 40 >&2 || :
	printf 'shadow: bytes shell=%s ucode=%s\n' \
		"$(wc -c < "$2" | tr -d '[:space:]')" \
		"$(wc -c < "$candidate" | tr -d '[:space:]')" >&2
else
	printf '%s\n' 'shadow: diff/cmp unavailable; cannot print mismatch details' >&2
fi
exit 1

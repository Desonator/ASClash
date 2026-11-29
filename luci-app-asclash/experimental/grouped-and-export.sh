#!/bin/sh

# Convert already-normalized grouped shell artifacts into the Ucode renderer
# JSON contract. This is an offline/manual tool and is not called by runtime.

set -u

fail() {
	printf 'export: %s\n' "$1" >&2
	exit 2
}

usage() {
	printf '%s\n' "Usage: $0 <metadata-file> <group-files-dir> <tcp-mark> <udp-mark>" >&2
	exit 64
}

valid_mark() {
	case "$1" in
		0x*|0X*)
			digits=${1#??}
			[ -n "$digits" ] || return 1
			case "$digits" in *[!0123456789abcdefABCDEF]*) return 1 ;; esac
			;;
		'') return 1 ;;
		*) case "$1" in *[!0123456789]*) return 1 ;; esac ;;
	esac
}

valid_key() {
	[ "${#1}" -eq 36 ] || return 1
	case "$1" in
		set_*) digest=${1#set_} ;;
		*) return 1 ;;
	esac
	case "$digest" in *[!0123456789abcdefABCDEF]*) return 1 ;; esac
}

valid_ports_chars() {
	[ -n "$1" ] || return 1
	case "$1" in *[!0123456789,-]*) return 1 ;; esac
}

[ "$#" -eq 4 ] || usage
metadata=$1
group_dir=$2
tcp_mark=$3
udp_mark=$4
[ -r "$metadata" ] || fail 'metadata file is not readable'
[ -d "$group_dir" ] || fail 'group files directory does not exist'
valid_mark "$tcp_mark" || fail 'invalid TCP mark'
valid_mark "$udp_mark" || fail 'invalid UDP mark'

tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/asclash-export.XXXXXX") || fail 'cannot create temporary directory'
trap 'rm -rf "$tmpdir"' 0
trap 'exit 1' HUP INT TERM
output="$tmpdir/input.json"

# Validate metadata first so malformed rows cannot yield a partial document.
while IFS='|' read -r key network ports action extra || [ -n "${key:-}${network:-}${ports:-}${action:-}${extra:-}" ]; do
	[ -n "${key:-}" ] || fail 'empty metadata row'
	[ -z "${extra:-}" ] || fail 'metadata row has extra fields'
	valid_key "$key" || fail 'invalid set key in metadata'
	case "$network" in tcp|udp|'*') ;; *) fail 'invalid network in metadata' ;; esac
	valid_ports_chars "$ports" || fail 'invalid port characters in metadata'
	case "$action" in proxy|reject) ;; *) fail 'invalid action in metadata' ;; esac
done < "$metadata"

{
	printf '{"rules":[],"provider_cidrs":{},"auto_cidrs":[],"nft":{"tcp_mark":"%s","udp_mark":"%s","sets":[' "$tcp_mark" "$udp_mark"
	first=true
	for set_file in "$group_dir"/fakeip_port_group_set_*.cidr; do
		[ -s "$set_file" ] || continue
		set_key=${set_file##*/fakeip_port_group_}
		set_key=${set_key%.cidr}
		valid_key "$set_key" || fail 'invalid set filename'
		$first || printf ','
		first=false
		printf '{"key":"%s","cidrs":[' "$set_key"
		first_cidr=true
		while IFS= read -r cidr || [ -n "$cidr" ]; do
			[ -n "$cidr" ] || fail 'empty CIDR row'
			case "$cidr" in *[!0123456789./]*) fail 'unsafe CIDR characters' ;; esac
			$first_cidr || printf ','
			first_cidr=false
			printf '"%s"' "$cidr"
		done < "$set_file"
		[ "$first_cidr" = false ] || fail 'empty set file'
		printf ']}'
	done
	printf '],"groups":['
	first=true
	while IFS='|' read -r key network ports action extra || [ -n "${key:-}${network:-}${ports:-}${action:-}${extra:-}" ]; do
		set_file="$group_dir/fakeip_port_group_${key}.cidr"
		[ -s "$set_file" ] || continue
		$first || printf ','
		first=false
		printf '{"key":"%s","network":"%s","ports":"%s","action":"%s"}' \
			"$key" "$network" "$ports" "$action"
	done < "$metadata"
	printf ']}}\n'
} > "$output"

cat "$output"

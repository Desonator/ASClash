#!/bin/sh
set -eu

manifest=$1
provider_dir=$2
while IFS='|' read -r name behavior file; do
	[ -n "$name" ] || continue
	extract_ipv4_cidr_from_rule_provider_file "$provider_dir/$file" "$behavior" uncached \
		| filter_valid_provider_entries \
		| LC_ALL=C sort -u \
		| awk -F'|' -v provider="$name" 'NF { print provider "|" $1 }'
done < "$manifest"

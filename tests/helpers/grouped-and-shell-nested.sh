#!/bin/sh
set -eu
source_file=$1
fixture=$2
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for name in is_valid_ip is_valid_ipv4_cidr intersect_ipv4_cidr_files extract_classical_and_ipcidr_entries; do
    awk -v name="$name" '$0 ~ ("^" name "\\(\\) \\{") {active=1} active && /^[A-Za-z_][A-Za-z0-9_]*\(\) \{/ && $0 !~ ("^" name "\\(\\) \\{") {exit} active {sub(/\r$/, ""); print}' "$source_file"
done | awk -v work="$work" '{gsub(/\/tmp\/clash/, work); print}' > "$work/functions.sh"
. "$work/functions.sh"
extract_classical_and_ipcidr_entries "$fixture" uncached

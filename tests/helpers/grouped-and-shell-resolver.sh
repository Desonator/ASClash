#!/bin/sh
set -eu

mkdir -p /tmp/clash
records_file=$1
provider_dir=$2
auto_file=$3
work_dir=$4
results="$work_dir/resolved.txt"
: > "$results"
rule_index=0

while IFS='|' read -r operand_spec network ports action; do
	[ -n "$operand_spec" ] || continue
	rule_index=$((rule_index + 1))
	operands="$work_dir/operands.$rule_index"
	current="$work_dir/current.$rule_index"
	next="$work_dir/next.$rule_index"
	operand_file="$work_dir/operand.$rule_index"
	printf '%s\n' "$operand_spec" | tr ';' '\n' > "$operands"
	operand_count=0
	valid=true

	while IFS= read -r operand; do
		[ -n "$operand" ] || continue
		case "$operand" in
			RULE-SET:*)
				provider=${operand#RULE-SET:}
				provider_file="$provider_dir/$provider.txt"
				[ -s "$provider_file" ] || { valid=false; break; }
				filter_valid_provider_entries < "$provider_file" | LC_ALL=C sort -u > "$operand_file"
				;;
			IP-CIDR:*)
				cidr=${operand#IP-CIDR:}
				printf '%s\n' "$cidr" | filter_valid_provider_entries | LC_ALL=C sort -u > "$operand_file"
				;;
			*) valid=false; break ;;
		esac
		[ -s "$operand_file" ] || { valid=false; break; }
		if [ "$operand_count" -eq 0 ]; then
			cp "$operand_file" "$current"
		else
			intersect_ipv4_cidr_files "$current" "$operand_file" > "$next"
			mv -f "$next" "$current"
		fi
		operand_count=$((operand_count + 1))
	done < "$operands"

	if [ "$valid" = true ] && [ -s "$current" ]; then
		awk -v auto_file="$auto_file" '
			BEGIN { while ((getline value < auto_file) > 0) covered[value]=1; close(auto_file) }
			NF && !covered[$0] { print }
		' "$current" | while IFS= read -r cidr; do
			[ -n "$cidr" ] && printf '%s|%s|proxy|%s\n' "$network" "$ports" "$cidr" >> "$results"
		done
	fi
	done < "$records_file"

LC_ALL=C sort -u "$results"

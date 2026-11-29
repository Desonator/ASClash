#!/bin/sh
set -eu

RULES_SCRIPT=$1
PROVIDER_DIR=$2
RULES_FILE=$3
PROVIDER_MANIFEST=$4
TEST_ROOT=$5
TEST_RUNTIME="$TEST_ROOT/runtime"
FUNCTIONS="$TEST_ROOT/functions.sh"

mkdir -p "$TEST_RUNTIME"
for name in \
	profile_now_ms select_rule_provider_rows \
	extract_ipv4_cidr_from_rule_provider_file extract_classical_and_ipcidr_entries \
	is_valid_ip is_valid_ipv4_cidr intersect_ipv4_cidr_files filter_valid_provider_entries \
	generate_grouped_port_sources_impl apply_grouped_port_nft_rules_impl; do
	awk -v name="$name" '
		$0 ~ ("^" name "\\(\\) \\{") { active=1 }
		active && /^[A-Za-z_][A-Za-z0-9_]*\(\) \{/ && $0 !~ ("^" name "\\(\\) \\{") { exit }
		active { print }
	' "$RULES_SCRIPT"
done | awk -v runtime="$TEST_RUNTIME" '{ sub(/\r$/, ""); gsub(/\/tmp\/clash/, runtime); print }' > "$FUNCTIONS"

. "$FUNCTIONS"

CONFIG_FILE="$TEST_ROOT/config.yaml"
: > "$CONFIG_FILE"
FAKEIP_WHITELIST_FILE="$TEST_ROOT/whitelist.txt"
printf '%s\n' '# AUTO-BEGIN' '10.0.0.0/24' '# AUTO-END' > "$FAKEIP_WHITELIST_FILE"
GROUPED_FAKEIP_PORT_RULES_ENABLED=true
GROUPED_FAKEIP_PORT_RULES_DRY_RUN=true
GROUPED_FAKEIP_MAX_GROUPS=32
GROUPED_FAKEIP_MAX_CIDRS=150000
GROUPED_FAKEIP_DIGEST_FILE="$TEST_RUNTIME/fakeip_port_groups.digest"
GROUPED_FAKEIP_STATS_FILE="$TEST_RUNTIME/fakeip_port_groups.stats"
GROUPED_FAKEIP_SUMMARY_FILE="$TEST_RUNTIME/fakeip_port_summary.txt"
GROUPED_FAKEIP_BATCH_DIGEST_FILE="$TEST_RUNTIME/fakeip_port_groups.nft.digest"
GROUPED_FAKEIP_BATCH_CHECKSUM_FILE="$TEST_RUNTIME/fakeip_port_groups.nft.md5"
GROUPED_FAKEIP_APPLIED_DIGEST_FILE="$TEST_RUNTIME/fakeip_port_groups.applied.digest"
GROUPED_FAKEIP_MISSING_SOURCES_FILE="$TEST_RUNTIME/fakeip_port_missing_sources.txt"
MARK_TPROXY=0x80
MARK_TUN_UDP=0x81
PROXY_MODE=${TEST_PROXY_MODE:-mixed}
ASCLASH_PROFILE_FILE=''

profile_run() { shift; "$@"; }
extract_grouped_port_rules() { cat "$RULES_FILE"; }
extract_rule_providers() { cat "$PROVIDER_MANIFEST"; }
extract_proxy_rule_set_names() { :; }
get_providers_base_dir() { printf '%s\n' "$PROVIDER_DIR"; }
msg() { :; }
warn() { printf '%s\n' "$*" >&2; }
sort() {
	for arg in "$@"; do
		[ "$arg" != -o ] || { printf '%s\n' 'sort -o is unavailable on target BusyBox' >&2; return 1; }
		case "$arg" in
			*fakeip_port_group_*.cidr) [ "${TEST_FAIL_GROUP_SORT:-0}" != 1 ] || return 1 ;;
		esac
	done
	command sort "$@"
}
hash() { return 0; }
nft() {
	case "$1" in
		-c) return 0 ;;
		-f) : > "$TEST_ROOT/nft-apply-called"; return 99 ;;
		*) return 99 ;;
	esac
}

generate_grouped_port_sources_impl
apply_grouped_port_nft_rules_impl
[ -s "$TEST_RUNTIME/fakeip_port_groups" ]
[ -s "$TEST_RUNTIME/fakeip_port_groups.nft" ]
[ ! -e "$TEST_ROOT/nft-apply-called" ]

#!/bin/sh
set -eu

RULES_SCRIPT=$1
PROVIDER_DIR=$2
RULES_FILE=$3
PROVIDER_MANIFEST=$4
TEST_ROOT=$5
TEST_RUNTIME="$TEST_ROOT/runtime"
FUNCTIONS="$TEST_ROOT/functions.sh"
capture=${TEST_CAPTURE_GENERATION:-0}
if [ "$capture" = 1 ]; then
	# Hold the private fixture's kernel lock through publication. Keep the
	# lock file in place so every invocation opens the same inode.
	capture_lock="$TEST_ROOT/operation.lock"
	exec 9>>"$capture_lock"
	flock -n 9 || exit 75
	capture_name=${TEST_CAPTURE_NAME:-capture}
	case "$capture_name" in capture|capture-next) ;; *) exit 1 ;; esac
	published="$TEST_ROOT/$capture_name"
	capture_dir="$TEST_ROOT/capture.pending"
	[ ! -e "$published" ] || exit 1
	# This path belongs to the fixture. Acquiring the lock proves no other
	# capture cycle can still be using an abandoned staging directory.
	rm -rf "$capture_dir"
	trap 'if [ -d "$capture_dir" ]; then rm -rf "$capture_dir"; fi' 0
	trap 'exit 1' HUP INT TERM
fi

mkdir -p "$TEST_RUNTIME"
if [ ! -x "$TEST_ROOT/go/cidr-intersect" ]; then
    root=$(CDPATH='' cd -- "$(dirname "$0")/../.." && pwd)
    mkdir -p "$TEST_ROOT/go"
    if [ -n "${ASCLASH_TEST_GO_HELPER:-}" ]; then
        cp "$ASCLASH_TEST_GO_HELPER" "$TEST_ROOT/go/cidr-intersect"
    else
        "${GO_BIN:-go}" build -o "$TEST_ROOT/go/cidr-intersect" "$root/luci-app-asclash/src/cidr-intersect/cidr-prepare.go"
    fi
fi
for name in \
	profile_now_ms profile_run select_rule_provider_rows clear_grouped_port_artifacts \
	fakeip_whitelist_header fakeip_whitelist_managed legacy_fakeip_whitelist_bounds read_fakeip_whitelist_entries \
	extract_ipv4_cidr_from_rule_provider_file extract_classical_and_ipcidr_entries \
	is_valid_ip is_valid_ipv4_cidr intersect_ipv4_cidr_files filter_valid_provider_entries \
	extract_rule_providers extract_proxy_rule_set_names extract_grouped_port_rules grouped_rule_set_operands grouped_digest_provider_rows grouped_source_artifact_digest record_grouped_source_operand grouped_provider_hashes attach_grouped_provider_hashes firewall_provider_content_rows generate_grouped_port_sources_impl capture_grouped_renderer_snapshot run_grouped_renderer_stage intersect_grouped_cidrs prepare_grouped_text_ipcidr prepare_grouped_ipcidr_file run_grouped_nft_batch render_grouped_port_nft_batch apply_grouped_port_nft_rules_impl prepare_firewall_config_snapshot with_firewall_config_snapshot start_unlocked apply_firewall_policy_with_capture; do
	awk -v name="$name" '
		$0 ~ ("^" name "\\(\\) [({]") { active=1 }
		active && /^[A-Za-z_][A-Za-z0-9_]*\(\) [({]/ && $0 !~ ("^" name "\\(\\) [({]") { exit }
		active { print }
	' "$RULES_SCRIPT"
done | awk -v runtime="$TEST_RUNTIME" -v go="$TEST_ROOT/go" -v cache="${TEST_MRS_CACHE:-$TEST_ROOT/mrs_cache}" '
    { sub(/\r$/, ""); gsub(/\/tmp\/clash/, runtime); gsub(/\/opt\/clash\/lib\/grouped-go/, go); gsub(/\/opt\/clash\/lst\/mrs_cache/, cache); print }
' > "$FUNCTIONS"

if [ "$capture" = 1 ]; then
	awk '
		/^generate_grouped_port_sources_impl\(\) \{/ { active=1 }
	active && /rule_set_names=\$\(extract_proxy_rule_set_names\)/ {
		print "    printf \"%s\\n\" \"$rules\" > \"$capture_dir/rules\" || return 1"; rules++
		}
		active && /if \[ -f "\$_full" \]; then/ {
			print "        record_provider_source \"$_full\" || return 1"; sources++
		}
		active && /# Scan referenced classical providers/ {
			print "    cp \"$auto_file\" \"$capture_dir/auto\" || return 1"; auto++
		}
		active && /if extract_classical_and_ipcidr_entries "\$nested_input"/ {
			print "        record_provider_input payload \"$provider\" \"$full_path\" || return 1"
			sub(/"\$nested_input"/, "\"$capture_dir/$input_id\""); payload++
		}
		active && /\[ -s "\$nested_source" \]/ {
			print "        record_provider_input nested \"$provider\" \"$nested_source\" || return 1"; nested++
		}
		active && /operand_file="\$provider_cache"/ {
			print; print "                    record_provider_input top \"$provider\" \"$operand_file\" || exit 1"; top++; next
		}
		active && /^    local finalized_dir / { active=0 }
		{ print }
		END { if (rules!=1 || sources!=1 || auto!=1 || payload!=1 || nested!=1 || top!=1) exit 1 }
	' "$FUNCTIONS" > "$FUNCTIONS.instrumented"
	FUNCTIONS="$FUNCTIONS.instrumented"
fi
. "$FUNCTIONS"

CONFIG_FILE="$TEST_ROOT/config.yaml"
: > "$CONFIG_FILE"
GROUPED_FAKEIP_DIAGNOSTICS_FILE="$TEST_RUNTIME/grouped-diagnostics"
FAKEIP_WHITELIST_FILE="$TEST_ROOT/whitelist.txt"
{ fakeip_whitelist_header; printf '%s\n' "${TEST_AUTO_CIDR:-10.0.0.0/24}"; } > "$FAKEIP_WHITELIST_FILE"
GROUPED_FAKEIP_PORT_RULES_ENABLED=true
GROUPED_FAKEIP_PORT_RULES_DRY_RUN=true
if [ "${TEST_APPLY_GROUPED:-0}" = 1 ]; then
	GROUPED_FAKEIP_PORT_RULES_DRY_RUN=false
	ASCLASH_OPERATION_LOCK_HELD=${TEST_OPERATION_LOCK_HELD:-true}
fi
GROUPED_FAKEIP_MAX_GROUPS=${TEST_GROUPED_MAX_GROUPS:-32}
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
if [ "${TEST_REBUILD_GROUPED:-0}" = 1 ]; then
	ASCLASH_PROFILE_FILE="$TEST_ROOT/profile"
	: > "$ASCLASH_PROFILE_FILE"
fi

if [ -n "${TEST_GROUPED_CONFIG:-}" ]; then
	cp "$TEST_GROUPED_CONFIG" "$CONFIG_FILE"
else
	if [ -n "${TEST_FIXTURE_CONFIG:-}" ]; then
		cp "$TEST_FIXTURE_CONFIG" "$CONFIG_FILE"
	fi
	extract_grouped_port_rules() { cat "$RULES_FILE"; }
fi
if [ "${TEST_USE_GO_SNAPSHOT:-0}" != 1 ]; then
	extract_rule_providers() { cat "$PROVIDER_MANIFEST"; }
	extract_proxy_rule_set_names() { printf '%s\n' "${TEST_PROXY_RULE_SET_NAMES:-}"; }
fi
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
		-c) ! grep -Fqx invalid-go-batch "$3" ;;
		-f)
			printf '%s\n' "$2" >> "$TEST_ROOT/nft-apply-paths"
			cp "$2" "$TEST_ROOT/nft-apply-called"
			[ "${TEST_APPLY_GROUPED:-0}" = 1 ] && [ "${TEST_FAIL_GROUPED_APPLY:-0}" = 0 ]
			;;
		*) return 99 ;;
	esac
}
cp() {
	case "$2" in
		*/.grouped-shadow.*/batch) [ "${TEST_FAIL_RENDERER_CAPTURE:-0}" != 1 ] || return 1 ;;
		*/.grouped-sources.*/top-*) [ "${TEST_FAIL_SOURCE_CAPTURE:-0}" != 1 ] || return 1 ;;
	esac
	command cp "$@"
}

if [ "$capture" = 1 ]; then
	# Each capture test observes a complete regeneration, even on retry.
	rm -f "$GROUPED_FAKEIP_DIGEST_FILE"
	mkdir "$capture_dir"
	: > "$capture_dir/provider-sources"
	: > "$capture_dir/providers"
	record_provider_source() {
		if [ -f "$1" ]; then
			source_hash=$(md5sum < "$1") || return 1
			source_hash=${source_hash%% *}
		else
			source_hash=missing
		fi
		printf '%s|%s\n' "$source_hash" "$1" >> "$capture_dir/provider-sources"
	}
	record_provider_input() {
		input_id=$(printf '%s' "$1|$2" | md5sum) || return 1
		input_id=${input_id%% *}.input
		if [ -f "$capture_dir/$input_id" ]; then
			cmp -s "$3" "$capture_dir/$input_id" || return 1
		else
			cp "$3" "$capture_dir/$input_id" || return 1
			printf '%s|%s|%s\n' "$1" "$2" "$input_id" >> "$capture_dir/providers" || return 1
		fi
	}
fi
if [ "${TEST_CAPTURE_SOURCES:-0}" = 1 ]; then
	apply_firewall_policy() {
		generate_grouped_port_sources_impl || return 1
		apply_grouped_port_nft_rules_impl || return 1
		[ "${TEST_FAIL_AFTER_GROUPED_APPLY:-0}" != 1 ]
	}
	ASCLASH_CAPTURE_GROUPED_SOURCES=true start_unlocked
else
	if [ -n "${TEST_GROUPED_CONFIG:-}" ]; then
		prepare_firewall_config_snapshot
	fi
	generate_grouped_port_sources_impl
	if [ "${TEST_REBUILD_GROUPED:-0}" = 1 ]; then
		grouped_rebuild_source_digest=$(cat "$GROUPED_FAKEIP_DIGEST_FILE")
		grouped_rebuild_artifact_digest=$(grouped_source_artifact_digest)
		if [ -n "${TEST_REPLACE_GROUPED_PROVIDER:-}" ]; then
			printf '%s\n' '192.0.2.0/26' > "$PROVIDER_DIR/$TEST_REPLACE_GROUPED_PROVIDER"
		fi
		if [ "${TEST_DAMAGE_GROUPED_ARTIFACT:-0}" = 1 ]; then
			set -- "$TEST_RUNTIME"/fakeip_port_group_set_*.cidr
			printf '%s\n' '198.51.100.0/24' >> "$1"
		fi
		generate_grouped_port_sources_impl
	fi
	apply_grouped_port_nft_rules_impl
fi
[ -s "$TEST_RUNTIME/fakeip_port_groups" ]
[ -s "$TEST_RUNTIME/fakeip_port_groups.nft" ]
if [ "${TEST_APPLY_GROUPED:-0}" = 1 ]; then
	cmp "$TEST_ROOT/nft-apply-called" "$TEST_RUNTIME/fakeip_port_groups.nft"
	cmp "$GROUPED_FAKEIP_DIGEST_FILE" "$GROUPED_FAKEIP_APPLIED_DIGEST_FILE"
else
	[ ! -e "$TEST_ROOT/nft-apply-called" ]
fi
if [ "$capture" = 1 ]; then
	wait_for_test_gate() {
		gate=$1
		[ -n "$gate" ] || return 0
		printf 'ready\n' > "$gate.ready"
		tries=0
		while [ ! -f "$gate" ]; do
			tries=$((tries + 1))
			[ "$tries" -le 10 ] || exit 1
			sleep 1 9>&-
		done
	}
	wait_for_test_gate "${TEST_CAPTURE_GATE:-}"
	cp "$capture_dir/provider-sources" "$TEST_ROOT/provider-sources.before"
	: > "$capture_dir/provider-sources"
	while IFS='|' read -r checksum source; do
		record_provider_source "$source"
	done < "$TEST_ROOT/provider-sources.before"
	cmp -s "$TEST_ROOT/provider-sources.before" "$capture_dir/provider-sources" || {
		echo 'Provider changed while generating the snapshot' >&2
		exit 1
	}
	cp "$GROUPED_FAKEIP_DIGEST_FILE" "$capture_dir/digest"
	cp "$TEST_RUNTIME/fakeip_port_groups.nft" "$capture_dir/batch"
	cp "$TEST_RUNTIME/fakeip_port_groups" "$capture_dir/metadata"
	cp "$GROUPED_FAKEIP_BATCH_CHECKSUM_FILE" "$capture_dir/batch-checksum"
	for set_file in "$TEST_RUNTIME"/fakeip_port_group_set_*.cidr; do cp "$set_file" "$capture_dir/"; done
	[ ! -e "$published" ]
	mv "$capture_dir" "$published"
	wait_for_test_gate "${TEST_CAPTURE_PUBLISHED_GATE:-}"
fi

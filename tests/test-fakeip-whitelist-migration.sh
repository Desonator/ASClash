#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM
sed -n \
    -e '/^is_ipcidr_whitelist_mode() {/,/^}/p' \
    -e '/^fakeip_whitelist_header() {/,/^}/p' \
    -e '/^fakeip_whitelist_managed() {/,/^}/p' \
    -e '/^legacy_fakeip_whitelist_bounds() {/,/^}/p' \
    -e '/^read_fakeip_whitelist_entries() {/,/^}/p' \
    -e '/^filter_auto_fakeip_entries() {/,/^}/p' \
    -e '/^generate_fakeip_whitelist_auto() {/,/^}/p' \
    -e '/^backup_legacy_fakeip_whitelist() {/,/^}/p' \
    -e '/^publish_fakeip_list_file() {/,/^}/p' \
    -e '/^refresh_fakeip_whitelist_file_impl() {/,/^}/p' \
    -e '/^fakeip_whitelist_source_key() {/,/^}/p' \
    -e '/^stage_fakeip_whitelist_entries() {/,/^}/p' "$rules" |
    sed "s@/tmp/clash@$work/run@g; s@/opt/clash/lst@$work/lst@g" > "$work/functions"
. "$work/functions"

FAKEIP_WHITELIST_FILE="$work/lst/fakeip-whitelist-ipcidr.txt"
FAKEIP_WHITELIST_SUMMARY_FILE="$work/lst/fakeip-whitelist-summary.txt"
FAKEIP_WHITELIST_IPS_FILE="$work/run/entries"
backup="${FAKEIP_WHITELIST_FILE}.manual-backup"
source_digest="$work/lst/mrs_cache/.whitelist_src_digest"
ASCLASH_PROFILE_FILE=""
AUTO_FAKEIP_DEFER_MISSING=true
FAKE_IP_FILTER_MODE=whitelist
mkdir -p "$work/lst/mrs_cache" "$work/run"

msg() { :; }
warn() { :; }
profile_run() { shift; "$@"; }
profile_now_ms() { printf '%s\n' 0; }
get_providers_base_dir() { printf '%s\n' "$work"; }
get_fakeip_whitelist_provider_names() { printf '%s' "${providers:-}"; }
extract_proxy_ip_cidr_rules() { printf '%s' "${inline_cidr:-}"; }
extract_rule_providers() { printf '%s' "${provider_definition:-}"; }
select_rule_provider_rows() { [ -z "$2" ] || printf '%s\n' "$1"; }
firewall_provider_content_rows() { [ -z "$2" ] || printf '|%s\n' "$2"; }
extract_ipv4_cidr_from_rule_provider_file() { cat "$1"; }
mv() {
    for destination do :; done
    [ "$destination" != "${reject_destination:-}" ] || return 1
    command mv "$@"
}

# A first start with no sources and a valid empty result still gets a
# managed list and a reusable source digest, without a legacy backup.
refresh_fakeip_whitelist_file_impl
fakeip_whitelist_managed
stage_fakeip_whitelist_entries
[ ! -s "$FAKEIP_WHITELIST_IPS_FILE" ] && [ ! -e "$backup" ]
grep -Fxq 'entries|0' "$FAKEIP_WHITELIST_SUMMARY_FILE"
(
    ASCLASH_PROFILE_FILE="$work/empty-profile"
    read_fakeip_whitelist_entries() { : > "$work/unexpected-read"; return 1; }
    refresh_fakeip_whitelist_file_impl
    grep -Fxq 'cache|plain_list|hit' "$ASCLASH_PROFILE_FILE"
    [ ! -e "$work/unexpected-read" ]
)

providers=undefined
inline_cidr='198.51.100.64/26'
refresh_fakeip_whitelist_file_impl
[ "$FAKEIP_REFRESH_STATE" = partial ]
[ "$FAKEIP_REFRESH_ISSUES" = '*||providers-unavailable' ]
stage_fakeip_whitelist_entries
printf '%s\n' "$inline_cidr" | cmp - "$FAKEIP_WHITELIST_IPS_FILE"

# Mixed legacy input. Simulate an older staging key and manual IPs in tmpfs.
printf '%s\n' '203.0.113.0/24' '# AUTO-BEGIN: generated' '# provider hint' \
    '192.0.2.0/24' '# AUTO-END' '203.0.113.99' > "$FAKEIP_WHITELIST_FILE"
cp "$FAKEIP_WHITELIST_FILE" "$work/legacy"
printf '%s\n' 'entries|1' 'provider|upstream|1' > "$FAKEIP_WHITELIST_SUMMARY_FILE"
printf '%s\n' previous > "$source_digest"
printf '%s\n' '203.0.113.0/24' '192.0.2.0/24' > "$FAKEIP_WHITELIST_IPS_FILE"
old_hash=$(sha256sum < "$FAKEIP_WHITELIST_FILE")
printf 'v3:sha256:%s\n' "${old_hash%% *}" > "${FAKEIP_WHITELIST_IPS_FILE}.source-key"
providers=upstream
provider_definition='upstream|ipcidr|file|./upstream.txt'
inline_cidr='198.51.100.0/24'
AUTO_FAKEIP_WHITELIST=false

# Before providers load, only the old generated part may be staged. The
# live-refresh path treats this result as pending migration.
refresh_fakeip_whitelist_file_impl
[ "$FAKEIP_LEGACY_PENDING" = true ] && [ "$FAKEIP_REFRESH_STATE" = fallback ]
cmp "$work/legacy" "$FAKEIP_WHITELIST_FILE"
[ ! -e "$backup" ]
stage_fakeip_whitelist_entries
printf '%s\n' '192.0.2.0/24' | cmp - "$FAKEIP_WHITELIST_IPS_FILE"

printf '%s\n' '192.0.2.128/25' '192.0.2.128/25' '999.0.0.0/24' > "$work/upstream.txt"
(
    filter_auto_fakeip_entries() { printf '%s\n' '192.0.2.128/25'; return 1; }
    if refresh_fakeip_whitelist_file_impl; then exit 1; fi
    [ "$FAKEIP_REFRESH_STATE" = error ]
    cmp "$work/legacy" "$FAKEIP_WHITELIST_FILE"
    grep -Fxq 'entries|1' "$FAKEIP_WHITELIST_SUMMARY_FILE"
    [ "$(cat "$source_digest")" = previous ] && [ ! -e "$backup" ]
    [ -z "$(find "$work/run" -name 'clash_autowl_*' -print)" ]
)
if reject_destination="$backup" refresh_fakeip_whitelist_file_impl; then exit 1; fi
cmp "$work/legacy" "$FAKEIP_WHITELIST_FILE"
[ ! -e "$backup" ] && [ "$(cat "$source_digest")" = previous ]

# An interruption after backing up and before publishing is safe to retry.
if reject_destination="$FAKEIP_WHITELIST_FILE" refresh_fakeip_whitelist_file_impl; then exit 1; fi
cmp "$work/legacy" "$FAKEIP_WHITELIST_FILE"
printf '%s\n' '203.0.113.0/24' '203.0.113.99' | cmp - "$backup"
[ ! -e "$source_digest" ]
cp "$backup" "$work/expected-backup"

# If the list is published before the summary fails, the retry must neither
# overwrite the backup nor recover its old addresses into the next list.
if reject_destination="$FAKEIP_WHITELIST_SUMMARY_FILE" refresh_fakeip_whitelist_file_impl; then exit 1; fi
fakeip_whitelist_managed
[ ! -e "$source_digest" ]
refresh_fakeip_whitelist_file_impl
cmp "$work/expected-backup" "$backup"
stage_fakeip_whitelist_entries
printf '%s\n' '192.0.2.128/25' '198.51.100.0/24' | cmp - "$FAKEIP_WHITELIST_IPS_FILE"
grep -Fxq 'entries|2' "$FAKEIP_WHITELIST_SUMMARY_FILE"

# Both checksum and row count must agree on a repeat start.
ASCLASH_PROFILE_FILE="$work/profile"
touch "$ASCLASH_PROFILE_FILE"
(
    read_fakeip_whitelist_entries() { : > "$work/unexpected-read"; return 1; }
    refresh_fakeip_whitelist_file_impl
    grep -Fxq 'cache|plain_list|hit' "$ASCLASH_PROFILE_FILE"
    [ ! -e "$work/unexpected-read" ]
)
cp "$FAKEIP_WHITELIST_FILE" "$work/confirmed"
cp "$source_digest" "$work/confirmed-digest"
(
    wc() { return 1; }
    if refresh_fakeip_whitelist_file_impl; then exit 1; fi
    cmp "$work/confirmed" "$FAKEIP_WHITELIST_FILE"
    cmp "$work/confirmed-digest" "$source_digest"
    grep -Fxq 'entries|2' "$FAKEIP_WHITELIST_SUMMARY_FILE"
    [ -z "$(find "$work/run" -name 'fakeip_whitelist_source_issues.*' -print)" ]
)
printf '%s\n' 'entries|99' > "$FAKEIP_WHITELIST_SUMMARY_FILE"
: > "$ASCLASH_PROFILE_FILE"
refresh_fakeip_whitelist_file_impl
grep -Fxq 'cache|plain_list|miss' "$ASCLASH_PROFILE_FILE"
grep -Fxq 'entries|2' "$FAKEIP_WHITELIST_SUMMARY_FILE"

# Equal row counts do not let externally edited payloads pass as generated.
{ fakeip_whitelist_header; printf '%s\n' '192.0.2.128/25' '203.0.113.1/32'; } > "$FAKEIP_WHITELIST_FILE"
refresh_fakeip_whitelist_file_impl
stage_fakeip_whitelist_entries
printf '%s\n' '192.0.2.128/25' '198.51.100.0/24' | cmp - "$FAKEIP_WHITELIST_IPS_FILE"

# Provider failure must never promote the altered file to the live candidate.
{ fakeip_whitelist_header; printf '%s\n' '192.0.2.128/25' '203.0.113.1/32'; } > "$FAKEIP_WHITELIST_FILE"
mv "$work/upstream.txt" "$work/upstream.offline"
if refresh_fakeip_whitelist_file_impl; then exit 1; fi
[ "$FAKEIP_REFRESH_STATE" = error ]
printf '%s\n' '192.0.2.128/25' '198.51.100.0/24' | cmp - "$FAKEIP_WHITELIST_IPS_FILE"
mv "$work/upstream.offline" "$work/upstream.txt"
refresh_fakeip_whitelist_file_impl

providers='' provider_definition='' inline_cidr=''
refresh_fakeip_whitelist_file_impl
stage_fakeip_whitelist_entries
[ ! -s "$FAKEIP_WHITELIST_IPS_FILE" ]
cmp "$work/expected-backup" "$backup"

# A legacy file without markers, or with an interrupted AUTO block, must
# never become a source of active CIDRs. Preserve the raw entries on conversion.
for form in unmarked incomplete; do
    FAKEIP_WHITELIST_FILE="$work/lst/$form.txt"
    if [ "$form" = incomplete ]; then printf '%s\n' '# AUTO-BEGIN' > "$FAKEIP_WHITELIST_FILE"; fi
    printf '%s\n' '203.0.113.7/32' >> "$FAKEIP_WHITELIST_FILE"
    stage_fakeip_whitelist_entries
    [ ! -s "$FAKEIP_WHITELIST_IPS_FILE" ]
    refresh_fakeip_whitelist_file_impl
    printf '%s\n' '203.0.113.7/32' | cmp - "${FAKEIP_WHITELIST_FILE}.manual-backup"
    fakeip_whitelist_managed
done

printf '%s\n' 'Automatic Fake-IP list startup, legacy backup, outage and retry passed.'

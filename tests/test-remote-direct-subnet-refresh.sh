#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mock_root=$work
DIRECT_SUBNETS_PENDING_FILE="$work/pending"
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
sed -n -e '/^direct_subnet_elements() {/,/^}/p' -e '/^publish_direct_subnets() {/,/^}/p' \
    -e '/^verify_live_direct_subnets() {/,/^}/p' \
    -e '/^read_bypass_set_references() {/,/^}/p' \
    -e '/^plan_nft_ipv4_set_update() {/,/^}/p' \
    -e '/^live_nft_set_digest() (/,/^)/p' \
    -e '/^direct_subnets_refresh_timestamp() {/,/^}/p' "$rules" |
    sed -e "s@/opt/clash/direct-subnets-cache.json@$work/cache@" \
        -e "s@/tmp/clash/direct-subnets.updated@$work/updated@" \
        -e "s@/tmp/clash/.nft-set@$work/.nft-set@" \
        -e "s@/opt/clash/lib/grouped-go/cidr-intersect@$work/helper@" > "$work/functions"
. "$work/functions"
SETTINGS_FILE="$work/input-settings"
CONFIG_FILE="$work/input-config"
source=https://raw.githubusercontent.com/example/lists/main/ipv4.txt
printf '%s\n' "DIRECT_SUBNETS_URL=$source" > "$SETTINGS_FILE"
printf '%s\n' 'dns: {enable: false}' > "$CONFIG_FILE"
cat > "$work/helper" <<'EOF'
#!/bin/sh
case "$1" in
    read-firewall-config)
        if [ -f "$4" ] && grep -Fxq cached "$4"; then
            printf '%s\n' 198.51.100.0/24 > "$2/direct-subnets"
        else
            printf '%s\n' 192.0.2.0/24 > "$2/direct-subnets"
        fi
        ;;
    nft-generation) printf '%s\n' 1 ;;
    plan-nft-ipv4-set-update)
        [ "$2" = direct_subnets ] || exit 1
        [ "${low_planner_memory:-0}" = 0 ] || exit 75
        grep -Fq '"auto-merge":true' || exit 1
        printf '%s\n' 'set direct_subnets'
        case "$(cat "$3")" in
            192.0.2.0/24) printf '%s\n' '3221225984 3221226239' ;;
            198.51.100.0/24) printf '%s\n' '3325256704 3325256959' ;;
            *) exit 1 ;;
        esac
        ;;
    live-nft-set-digest)
        [ "$2" = direct_subnets ] || exit 1
        read -r subnet < "$4" || exit 1
        if [ -n "$3" ]; then
            grep -Fxq 'auto-merge' "$3" && grep -Fxq "{\"elem\":[\"$subnet\"]}"
        else
            grep -Fxq "{\"auto-merge\":true,\"elem\":[\"$subnet\"]}"
        fi
        ;;
esac
EOF
chmod +x "$work/helper"
direct_subnet_source() { sed -n 's/^DIRECT_SUBNETS_URL=//p' "$SETTINGS_FILE"; }
msg() { :; }
warn() { printf '%s\n' "$*" >&2; }
bypass_set_memory_available() { [ "${low_memory:-0}" = 0 ]; }
profile_run() {
    [ "$1:$5:$6:$7" = "direct_nft_commit:$mock_root/helper:apply-nft-set-update:1" ] || return 1
    [ "${reject_apply:-0}" = 0 ] || return 1
    cat > "$mock_root/applied"
    [ "${interrupt_after_apply:-0}" = 0 ] || return 143
}
mv() {
    [ "${reject_publish:-0}" = 0 ] || return 1
    command mv "$@"
}
nft() {
    case "$*" in
        "-t list tables")
            [ "${reject_tables:-0}" = 0 ] || return 1
            printf '%s\n' "table inet fw4"
            [ "${firewall_stopped:-0}" = 1 ] || printf '%s\n' "table inet clash"
            return 0
            ;;
        "-t list set inet clash direct_subnets") [ "${missing_set:-0}" = 0 ]; return $? ;;
        "-a -s -t list table inet clash")
            [ "${reject_check:-0}" = 0 ] || return 1
            cat <<'EOF'
table inet clash { # handle 1
    set direct_subnets { # handle 2
        type ipv4_addr
        flags interval
        auto-merge
    }
    chain CLASH_MARK { # handle 3
        ip daddr @direct_subnets return # handle 4
    }
    chain output { # handle 5
        ip daddr @direct_subnets return # handle 6
    }
EOF
            if [ "${unexpected_reference:-0}" = 1 ]; then
                printf '%s\n' '    chain custom { # handle 7' '        ip daddr @direct_subnets counter return # handle 8' '    }'
            fi
            printf '%s\n' '}'
            return 0
            ;;
        "-a -s -t list set inet clash direct_subnets") printf '%s\n' 'auto-merge'; return 0 ;;
        "-a -j -s -t list set inet clash direct_subnets")
            printf '%s\n' '{"auto-merge":true}'
            return 0
            ;;
        "-j -a -s -t list set inet clash direct_subnets")
            if [ -n "${expected_during_readback:-}" ]; then
                grep -Fxq "$expected_during_readback" "$mock_root/cache" || return 1
            fi
            if [ "${drift_after_apply:-0}" = 1 ]; then
                printf '%s\n' '{"auto-merge":true,"elem":["192.0.2.0/24","203.0.113.0/24"]}'
            elif grep -Fxq '3325256704 3325256959' "$mock_root/applied"; then
                if [ "${legacy_readback:-0}" = 1 ]; then
                    printf '%s\n' '{"elem":["198.51.100.0/24"]}'
                else
                    printf '%s\n' '{"auto-merge":true,"elem":["198.51.100.0/24"]}'
                fi
            else
                printf '%s\n' '{"auto-merge":true,"elem":["192.0.2.0/24"]}'
            fi
            return 0
            ;;
    esac
    return 1
}
mkdir "$work/stage"
printf '%s\n' old > "$work/cache"
printf '%s\n' new > "$work/stage/candidate"
rc=0
low_memory=1 publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage" || rc=$?
[ "$rc" -eq 75 ]
grep -Fxq old "$work/cache"
grep -Fxq deferred "$DIRECT_SUBNETS_PENDING_FILE"
[ ! -e "$work/applied" ]
rm "$DIRECT_SUBNETS_PENDING_FILE"
rc=0
low_planner_memory=1 publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage" || rc=$?
[ "$rc" -eq 75 ]
grep -Fxq old "$work/cache"
grep -Fxq deferred "$DIRECT_SUBNETS_PENDING_FILE"
[ ! -e "$work/applied" ]
rm "$DIRECT_SUBNETS_PENDING_FILE"
if reject_tables=1 publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage"; then exit 1; fi
grep -Fxq old "$work/cache"
[ ! -e "$work/applied" ]
if missing_set=1 publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage"; then exit 1; fi
grep -Fxq old "$work/cache"
[ ! -e "$work/applied" ]
if reject_check=1 publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage"; then exit 1; fi
grep -Fxq old "$work/cache"
[ ! -e "$work/applied" ]
if unexpected_reference=1 publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage"; then exit 1; fi
grep -Fxq old "$work/cache"
[ ! -e "$work/applied" ]
if reject_apply=1 publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage"; then exit 1; fi
grep -Fxq old "$work/cache"
[ ! -e "$work/applied" ]
[ ! -e "$DIRECT_SUBNETS_PENDING_FILE" ]
printf '%s\n' new > "$work/stage/candidate"
if publish_direct_subnets "$source.changed" "$work/stage/candidate" "$work/stage"; then exit 1; fi
rc=0
(interrupt_after_apply=1 publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage") || rc=$?
[ "$rc" -eq 1 ]
grep -Fxq old "$work/cache"
[ -f "$DIRECT_SUBNETS_PENDING_FILE" ]
[ -f "$work/applied" ]
if drift_after_apply=1 publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage"; then exit 1; fi
grep -Fxq old "$work/cache"
[ -f "$work/applied" ]
printf '%s\n' new > "$work/stage/candidate"
expected_during_readback=old publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage"
grep -Fxq new "$work/cache"
[ ! -e "$DIRECT_SUBNETS_PENDING_FILE" ]
printf '%s\n' 'set direct_subnets' '3221225984 3221226239' | cmp - "$work/applied"

# A cache hit must pass the same readback.
printf '%s\n' cached > "$work/stage/candidate"
if drift_after_apply=1 publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage" ready; then exit 1; fi
grep -Fxq new "$work/cache"
printf '%s\n' cached > "$work/stage/candidate"
reject_check=1 reject_apply=1 publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage" ready
grep -Fxq cached "$work/cache"

# A cache hit still repairs a mismatched live set before publishing.
printf '%s\n' 'set direct_subnets' '3325256704 3325256959' > "$work/applied"
printf '%s\n' cached > "$work/stage/candidate"
publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage" ready
grep -Fxq '3221225984 3221226239' "$work/applied"
grep -Fxq cached "$work/cache"

printf '%s\n' unpublished > "$work/stage/candidate"
if reject_publish=1 publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage" 2> "$work/publish-error"; then exit 1; fi
grep -Fxq cached "$work/cache"
grep -Fq 'set applied but the cache could not be published' "$work/publish-error"
[ -f "$DIRECT_SUBNETS_PENDING_FILE" ]
if drift_after_apply=1 publish_direct_subnets "$source" "$work/cache" "$work/stage" recover; then exit 1; fi
[ -f "$DIRECT_SUBNETS_PENDING_FILE" ]
reject_publish=1 expected_during_readback=cached publish_direct_subnets "$source" "$work/cache" "$work/stage" recover
grep -Fxq '3325256704 3325256959' "$work/applied"
grep -Fxq cached "$work/cache"
[ ! -e "$DIRECT_SUBNETS_PENDING_FILE" ]
: > "$DIRECT_SUBNETS_PENDING_FILE"
reject_check=1 reject_apply=1 publish_direct_subnets "$source" "$work/cache" "$work/stage" recover
[ ! -e "$DIRECT_SUBNETS_PENDING_FILE" ]
: > "$DIRECT_SUBNETS_PENDING_FILE"
legacy_readback=1 reject_check=1 reject_apply=1 publish_direct_subnets "$source" "$work/cache" "$work/stage" recover
[ ! -e "$DIRECT_SUBNETS_PENDING_FILE" ]

# An interrupted first refresh must leave the public cache absent.
rm "$work/cache"
rc=0
(interrupt_after_apply=1 publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage") || rc=$?
[ "$rc" -eq 1 ]
[ ! -e "$work/cache" ]
reject_publish=1 publish_direct_subnets "$source" "$work/cache" "$work/stage" recover
[ ! -e "$work/cache" ]
[ ! -e "$DIRECT_SUBNETS_PENDING_FILE" ]

# With a readable firewall and no Clash table the next start can use the cache.
rm "$work/applied"
printf '%s\n' stopped > "$work/stage/candidate"
firewall_stopped=1 publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage"
grep -Fxq stopped "$work/cache"
[ ! -e "$DIRECT_SUBNETS_PENDING_FILE" ]
[ ! -e "$work/applied" ]

export mock_root
cat > "$work/status" <<'EOF'
#!/bin/sh
printf '%s\n' "$1" >> "$mock_root/status-calls"
case "$1" in
    direct-subnet-refresh-timestamp) cat "$2" ;;
    *) exit 1 ;;
esac
EOF
chmod +x "$work/status"
printf '100\n' > "$work/cache"
[ "$(direct_subnets_refresh_timestamp "$source" "$work/cache" "$work/status" 300)" = 100 ]
[ "$(direct_subnets_refresh_timestamp "$source" "$work/cache" "$work/status" 301)" = 100 ]
[ "$(wc -l < "$work/status-calls")" -eq 1 ]
printf '200\n' > "$work/cache"
[ "$(direct_subnets_refresh_timestamp "$source" "$work/cache" "$work/status" 300)" = 200 ]
[ "$(direct_subnets_refresh_timestamp "$source $source.changed" "$work/cache" "$work/status" 300)" = 200 ]
[ "$(wc -l < "$work/status-calls")" -eq 3 ]
[ "$(direct_subnets_refresh_timestamp "$source $source.changed" "$work/cache" "$work/status" 299)" = 200 ]
[ "$(wc -l < "$work/status-calls")" -eq 4 ]
grep -Fxq direct-subnet-refresh-timestamp "$work/status-calls"
echo 'GitHub subnet update, stale source and rollback checks passed.'

# Isolate the normal entry point while retaining real flock semantics.
sed -n -e '/^refresh_multiple_direct_subnets() (/,/^)/p' \
    -e '/^refresh_direct_subnets() (/,/^)/p' "$rules" |
    sed -e "s@/opt/clash/direct-subnets-cache.json@$mock_root/cache@" \
        -e "s@/opt/clash/lib/grouped-go/cidr-intersect@$mock_root/helper@" \
        -e "s@/opt/clash/.direct-subnets\.@$mock_root/refresh.@" \
        -e "s@/tmp/clash/.direct-subnets-recovery\.@$mock_root/recovery.@" \
        -e "s@/var/run/asclash-direct-subnets.flock@$mock_root/direct.flock@" > "$mock_root/locking-functions"
. "$mock_root/locking-functions"
other=https://raw.githubusercontent.com/example/lists/main/ipv4-other.txt
printf '%s\n' "DIRECT_SUBNETS_URL=$source $other" > "$SETTINGS_FILE"
cat > "$mock_root/helper" <<'EOF'
#!/bin/sh
case "$1" in
    direct-subnets-url)
        case "$2" in
            https://github.com/example/lists/blob/main/ipv4.txt)
                printf '%s\n' https://raw.githubusercontent.com/example/lists/main/ipv4.txt ;;
            *) printf '%s\n' "$2" ;;
        esac
        ;;
    direct-subnet-refresh-timestamp) printf '%s\n' "${refresh_timestamp:-0}" ;;
    direct-subnet-sources-status) printf '%s\n' "$3" ;;
    reuse-direct-subnet-cache) exit 4 ;;
    prepare-direct-subnet-cache|prepare-direct-mrs-cache)
        if [ "${invalid_source:-}" = "$2" ] || [ "${all_sources_invalid:-0}" = 1 ]; then
            printf '%s\n' incomplete
            exit 1
        fi
        cat
        ;;
    select-direct-subnet-cache)
        [ "${uncached_source:-}" != "$3" ] || exit 1
        printf '%s\n' cached
        ;;
    combine-direct-subnet-caches) shift; cat "$@" ;;
    *) exit 2 ;;
esac
EOF
curl() {
    # The transaction lock is free throughout the download.
    flock -n "$mock_root/firewall.flock" true || return 1
    # Another DIRECT refresh cannot publish over this one.
    if flock -n "$mock_root/direct.flock" true; then return 1; fi
    printf '%s\n' download >> "$mock_root/events"
    [ "${all_sources_unavailable:-0}" = 0 ] || return 22
    for arg do
        [ "$arg" != "${unavailable_source:-}" ] || return 22
    done
    while [ "$#" -gt 0 ]; do
        if [ "$1" = -o ]; then printf 'fetched\n' > "$2"; break; fi
        shift
    done
    printf '200'
}
with_operation_lock() (
    flock -n 7 || exit 1
    "$@"
) 7>>"$mock_root/firewall.flock"
mktemp() {
    case "$*" in
        "-d $mock_root/refresh."*) [ "${reject_refresh_work:-0}" = 0 ] || return 1 ;;
    esac
    command mktemp "$@"
}
publish_direct_subnets() {
    if flock -n "$mock_root/firewall.flock" true || flock -n "$mock_root/direct.flock" true; then
        return 1
    fi
    if [ "${4:-}" = recover ]; then
        [ "$2" = "$mock_root/cache" ] || return 1
        printf '%s\n' recover >> "$mock_root/events"
        [ "${reject_recovery:-0}" = 0 ] || return 1
        rm -f "$DIRECT_SUBNETS_PENDING_FILE"
        return
    fi
    cmp -s "$2" "$mock_root/expected-cache" || return 1
    printf '%s\n' publish >> "$mock_root/events"
    rm -f "$DIRECT_SUBNETS_PENDING_FILE"
}
printf 'fetched\nfetched\n' > "$mock_root/expected-cache"
refresh_direct_subnets
printf 'download\ndownload\npublish\n' | cmp - "$mock_root/events"
: > "$mock_root/events"
printf 'cached\nfetched\n' > "$mock_root/expected-cache"
refresh_direct_subnets source "$other"
printf 'download\npublish\n' | cmp - "$mock_root/events"
: > "$mock_root/events"
printf 'fetched\ncached\n' > "$mock_root/expected-cache"
rc=0
unavailable_source="$other" refresh_direct_subnets 2> "$mock_root/partial-out" || rc=$?
[ "$rc" -eq 3 ]
grep -Fq 'used cached lists for 1 ' "$mock_root/partial-out"
printf 'download\ndownload\npublish\n' | cmp - "$mock_root/events"
: > "$mock_root/events"
rc=0
unavailable_source="$other" refresh_direct_subnets periodic 2> "$mock_root/partial-out" || rc=$?
[ "$rc" -eq 3 ]
grep -Fq 'used cached lists for 1 ' "$mock_root/partial-out"
printf 'download\ndownload\npublish\n' | cmp - "$mock_root/events"
: > "$mock_root/events"
rc=0
unavailable_source="$other" refresh_direct_subnets source "$other" || rc=$?
[ "$rc" -eq 1 ]
printf 'download\n' | cmp - "$mock_root/events"
: > "$mock_root/events"
printf 'cached\ncached\n' > "$mock_root/expected-cache"
for mode in manual periodic; do
    set --
    [ "$mode" != periodic ] || set -- periodic
    rc=0
    all_sources_unavailable=1 refresh_direct_subnets "$@" 2> "$mock_root/outage-out" || rc=$?
    [ "$rc" -eq 1 ]
    grep -Fq 'DIRECT subnet refresh could not' "$mock_root/outage-out"
    printf 'download\ndownload\n' | cmp - "$mock_root/events"
    : > "$mock_root/events"
done
for suffix in txt mrs; do
    invalid="${other%.*}.$suffix"
    printf '%s\n' "DIRECT_SUBNETS_URL=$source $invalid" > "$SETTINGS_FILE"
    printf 'fetched\ncached\n' > "$mock_root/expected-cache"
    rc=0
    invalid_source="$invalid" refresh_direct_subnets || rc=$?
    [ "$rc" -eq 3 ]
    printf 'download\ndownload\npublish\n' | cmp - "$mock_root/events"
    : > "$mock_root/events"
    rc=0
    invalid_source="$invalid" refresh_direct_subnets source "$invalid" || rc=$?
    [ "$rc" -eq 1 ]
    printf 'download\n' | cmp - "$mock_root/events"
    : > "$mock_root/events"
    rc=0
    invalid_source="$invalid" uncached_source="$invalid" refresh_direct_subnets || rc=$?
    [ "$rc" -eq 1 ]
    printf 'download\ndownload\n' | cmp - "$mock_root/events"
    : > "$mock_root/events"
done
rc=0
all_sources_invalid=1 refresh_direct_subnets || rc=$?
[ "$rc" -eq 1 ]
printf 'download\ndownload\n' | cmp - "$mock_root/events"
: > "$mock_root/events"
alias=https://github.com/example/lists/blob/main/ipv4.txt
printf '%s\n' "DIRECT_SUBNETS_URL=$source $alias $other" > "$SETTINGS_FILE"
printf 'fetched\nfetched\n' > "$mock_root/expected-cache"
refresh_direct_subnets
printf 'download\ndownload\npublish\n' | cmp - "$mock_root/events"
: > "$mock_root/events"
printf 'fetched\ncached\n' > "$mock_root/expected-cache"
refresh_direct_subnets source "$alias"
printf 'download\npublish\n' | cmp - "$mock_root/events"
: > "$mock_root/events"
printf '%s\n' "DIRECT_SUBNETS_URL=$source $other" > "$SETTINGS_FILE"
if refresh_direct_subnets source "$alias"; then exit 1; fi
if refresh_direct_subnets source "$source $other"; then exit 1; fi
[ ! -s "$mock_root/events" ]
(
    flock -n 8
    rc=0
    refresh_direct_subnets source "$other" > "$mock_root/busy-out" 2>&1 || rc=$?
    [ "$rc" -eq 75 ]
    refresh_direct_subnets periodic
) 8>>"$mock_root/direct.flock"
[ ! -s "$mock_root/events" ]
grep -Fq 'Another DIRECT subnet refresh is running' "$mock_root/busy-out"
rm -f "$mock_root/updated"
refresh_timestamp=$(date +%s)
printf 'fetched\nfetched\n' > "$mock_root/expected-cache"
refresh_timestamp="$refresh_timestamp" refresh_direct_subnets periodic
[ ! -s "$mock_root/events" ]
printf '%s\n' deferred > "$DIRECT_SUBNETS_PENDING_FILE"
refresh_timestamp="$refresh_timestamp" refresh_direct_subnets periodic
printf 'download\ndownload\npublish\n' | cmp - "$mock_root/events"
[ ! -e "$DIRECT_SUBNETS_PENDING_FILE" ]
: > "$mock_root/events"
: > "$DIRECT_SUBNETS_PENDING_FILE"
refresh_timestamp="$refresh_timestamp" refresh_direct_subnets periodic
printf 'recover\ndownload\ndownload\npublish\n' | cmp - "$mock_root/events"
[ ! -e "$DIRECT_SUBNETS_PENDING_FILE" ]
: > "$mock_root/events"
: > "$DIRECT_SUBNETS_PENDING_FILE"
rc=0
all_sources_unavailable=1 refresh_direct_subnets periodic || rc=$?
[ "$rc" -eq 1 ]
printf 'recover\ndownload\ndownload\n' | cmp - "$mock_root/events"
[ ! -e "$DIRECT_SUBNETS_PENDING_FILE" ]
: > "$mock_root/events"
: > "$DIRECT_SUBNETS_PENDING_FILE"
rc=0
reject_recovery=1 all_sources_unavailable=1 refresh_direct_subnets periodic || rc=$?
[ "$rc" -eq 1 ]
printf 'recover\ndownload\ndownload\n' | cmp - "$mock_root/events"
[ -f "$DIRECT_SUBNETS_PENDING_FILE" ]
: > "$mock_root/events"
rc=0
reject_refresh_work=1 refresh_direct_subnets periodic || rc=$?
[ "$rc" -eq 1 ]
printf 'recover\n' | cmp - "$mock_root/events"
[ ! -e "$DIRECT_SUBNETS_PENDING_FILE" ]
echo 'Multiple DIRECT sources download without the firewall lock and publish under both locks.'

# The status query accepts the displayed settings snapshot even after a reorder.
{
    printf 'CLASH_RULES_UPDATE_LOCK="%s"\n' "$mock_root/firewall.flock"
    printf 'direct_subnet_source() { printf "%%s\\n" "%s"; }\n' "$other $source"
    printf 'case "$1" in\n'
    sed -n '/^    direct-subnets-status)/,/^        if \[ "${2:-}" = source \]/p' "$rules" |
        sed -e '$d' -e "s@/opt/clash/lib/grouped-go/cidr-intersect@$mock_root/helper@"
    printf ';;\nesac\n'
} > "$mock_root/status-entry"
[ "$(sh "$mock_root/status-entry" direct-subnets-status sources "$source $other")" = "$source $other" ]
[ "$(sh "$mock_root/status-entry" direct-subnets-status sources)" = "$other $source" ]
(
    flock -n 7
    rc=0
    sh "$mock_root/status-entry" direct-subnets-status sources > "$mock_root/status-while-applying" || rc=$?
    [ "$rc" -eq 75 ]
    [ ! -s "$mock_root/status-while-applying" ]
) 7>>"$mock_root/firewall.flock"
[ "$(sh "$mock_root/status-entry" direct-subnets-status sources "$source $other")" = "$source $other" ]

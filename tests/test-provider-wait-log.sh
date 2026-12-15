#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
awk '/^wait_for_firewall_providers\(\) \{/ { active=1 } active { print } active && /^}$/ { exit }' \
    "$root/luci-app-asclash/rootfs/etc/init.d/clash" > "$work/function"
. "$work/function"

CLK=0
MODE=ready
CLASH_RULES=rules
provider_wait_uptime() { printf '%s\n' "$CLK"; }
sleep() { CLK=$((CLK + $1)); }
msg() { printf '%s\n' "$*"; }
kill() {
    [ "$1:$2" = '-0:123' ] &&
        { [ "$MODE" != replaced ] || [ "$CLK" -lt 7 ]; } &&
        [ "$MODE" != stopped ]
}
pgrep() { [ "$MODE" != stopped ]; }
rules() {
    case "$1:$2" in
        rule-providers-ready:--no-dependencies) [ "$MODE" = no-dependencies ] ;;
        rule-providers-ready:--report)
            if [ "$MODE" = ready ]; then
                if [ "$CLK" -lt 9 ]; then
                    printf '%s\n' 'cloudfront(missing)' 'as-stormwall@eu(empty)'
                elif [ "$CLK" -lt 11 ]; then
                    printf '%s\n' 'cloudfront(missing)'
                else
                    return 0
                fi
            fi
            return 1
            ;;
        post-start-update:*)
            [ "${ASCLASH_POST_START_PID:-}" = 123 ] || return 1
            printf 'update=%s\n' "$2"
            [ "$#" -lt 3 ] || printf 'token=%s\n' "$3" ;;
        *) return 2 ;;
    esac
}

wait_for_firewall_providers 123 > "$work/actual"
cat > "$work/expected" <<'EOF'
Firewall providers pending after 5s: cloudfront(missing) as-stormwall@eu(empty)
Firewall providers pending after 9s: cloudfront(missing)
Firewall providers ready after 11s; starting list update
update=ready
EOF
cmp "$work/expected" "$work/actual"

CLK=0
ASCLASH_RESTART_LIST_TOKEN=editor-request wait_for_firewall_providers 123 > "$work/actual"
printf 'token=editor-request\n' >> "$work/expected"
cmp "$work/expected" "$work/actual"
CLK=0
if ASCLASH_RESTART_LIST_TOKEN=editor-request wait_for_firewall_providers '' > "$work/actual"; then exit 1; fi
if grep -q '^update=' "$work/actual"; then exit 1; fi

MODE=timeout
CLK=0
wait_for_firewall_providers 123 > "$work/actual"
cat > "$work/expected" <<'EOF'
Firewall providers pending after 5s: status unavailable
Firewall provider wait timed out after 65s: status unavailable; starting list update
update=timeout
EOF
cmp "$work/expected" "$work/actual"

MODE=stopped
if wait_for_firewall_providers 123 > "$work/actual"; then exit 1; fi
[ ! -s "$work/actual" ]

MODE=replaced
CLK=0
if wait_for_firewall_providers 123 > "$work/actual"; then exit 1; fi
[ "$CLK" -eq 7 ]
if grep -q '^update=' "$work/actual"; then exit 1; fi
MODE=no-dependencies
CLK=0
ASCLASH_RESTART_LIST_TOKEN=editor-request wait_for_firewall_providers 123 > "$work/actual"
[ "$CLK" -eq 0 ]
cat > "$work/expected" <<'EOF'
Firewall providers ready after 0s; starting list update
update=ready
token=editor-request
EOF
cmp "$work/expected" "$work/actual"
echo 'Provider wait logging tests passed.'

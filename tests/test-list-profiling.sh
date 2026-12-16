#!/bin/sh
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RULES_SCRIPT="$SCRIPT_DIR/../luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT INT TERM
for name in profile_now_ms profile_run; do
    awk -v name="$name" '
        $0 ~ ("^" name "\\(\\) \\{") { active=1 }
        active && /^[A-Za-z_][A-Za-z0-9_]*\(\) \{/ && $0 !~ ("^" name "\\(\\) \\{") { exit }
        active { print }
    ' "$RULES_SCRIPT" >> "$TEST_DIR/functions"
done
. "$TEST_DIR/functions"
(
    sed "s|/proc/uptime|$TEST_DIR/uptime|g" "$TEST_DIR/functions" > "$TEST_DIR/clock-functions"
    . "$TEST_DIR/clock-functions"
    awk() { return 99; }
    for sample in 0.00:0 0.08:80 0.10:100 1.09:1090 199.99:199990 200.00:200000 2678400.07:2678400070; do
        printf '%s 825.26\n' "${sample%:*}" > "$TEST_DIR/uptime"
        [ "$(profile_now_ms)" = "${sample#*:}" ]
    done
)
ASCLASH_PROFILE_FILE="$TEST_DIR/profile"
state=before
success() { state=after; printf 'payload\n'; }
failure() { return 7; }
profile_run generation success > "$TEST_DIR/output"
[ "$state" = after ]
[ "$(cat "$TEST_DIR/output")" = payload ]
if profile_run parsing failure; then exit 1; else rc=$?; fi
[ "$rc" -eq 7 ]
grep -Eq '^timing\|generation\|[0-9]+\|0$' "$ASCLASH_PROFILE_FILE"
grep -Eq '^timing\|parsing\|[0-9]+\|7$' "$ASCLASH_PROFILE_FILE"
ASCLASH_PROFILE_FILE=''
[ "$(profile_run generation success)" = payload ]
printf '%s\n' 'List profiling preserves stdout, state and exit status.'

# Exercise the actual startup wrapper plus lock and profile publication, with
# isolated paths and mocked firewall commands. Internal rebuilds are separate.
mkdir "$TEST_DIR/router"
for name in with_operation_lock summarize_profile publish_startup_profile start; do
    awk -v name="$name" '
        $0 ~ ("^" name "\\(\\) \\{") { active=1 }
        active { print; if ($0 == "}") exit }
    ' "$RULES_SCRIPT" | sed "s|/tmp/clash|$TEST_DIR/router|g" >> "$TEST_DIR/start-functions"
done
. "$TEST_DIR/start-functions"
ASCLASH_STARTUP_DIAGNOSTICS_FILE="$TEST_DIR/router/startup.txt"
ASCLASH_LIST_CYCLE_ACTIVE=false
ASCLASH_OPERATION_LOCK_HELD=false
stub_lock_status=0
stub_start_status=0
warn() { :; }
acquire_update_lock() { [ "$1" -eq 30 ]; return "$stub_lock_status"; }
release_update_lock() { [ "$ASCLASH_OPERATION_LOCK_HELD" = false ]; }
stub_firewall_apply() { return "$stub_start_status"; }
start_unlocked() { profile_run firewall_apply stub_firewall_apply; }
start
grep -Eq '^cycle\|complete\|[0-9]+\|service-start$' "$ASCLASH_STARTUP_DIAGNOSTICS_FILE"
for stage in firewall_lock_wait firewall_apply firewall_start_total; do
    grep -Eq "^timing\\|$stage\\|[0-9]+\\|1\\|0$" "$ASCLASH_STARTUP_DIAGNOSTICS_FILE"
done
cp "$ASCLASH_STARTUP_DIAGNOSTICS_FILE" "$TEST_DIR/before"
ASCLASH_LIST_CYCLE_ACTIVE=true start
cmp "$TEST_DIR/before" "$ASCLASH_STARTUP_DIAGNOSTICS_FILE"
stub_start_status=7
if start; then exit 1; else rc=$?; fi
[ "$rc" -eq 7 ]
grep -Eq '^cycle\|failed\|[0-9]+\|service-start$' "$ASCLASH_STARTUP_DIAGNOSTICS_FILE"
grep -Eq '^timing\|firewall_apply\|[0-9]+\|1\|1$' "$ASCLASH_STARTUP_DIAGNOSTICS_FILE"
stub_lock_status=1
if start; then exit 1; fi
grep -Eq '^timing\|firewall_lock_wait\|[0-9]+\|1\|1$' "$ASCLASH_STARTUP_DIAGNOSTICS_FILE"
if grep -q '^timing|firewall_apply|' "$ASCLASH_STARTUP_DIAGNOSTICS_FILE"; then exit 1; fi
printf '%s\n' 'Startup timing is independent of background refresh, including startup and lock errors.'

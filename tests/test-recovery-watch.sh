#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
timer=
cleanup() {
    if [ -n "$timer" ]; then kill "$timer" 2>/dev/null || :; wait "$timer" || :; fi
    rm -rf "$work"
}
trap cleanup EXIT
export work
script="$root/luci-app-asclash/rootfs/etc/init.d/clash"
sed -n -e '/^clash_procd_has_no_instances() {/,/^}/p' \
    -e '/^recover_watch_sync() {/,/^}/p' -e '/^recover_watch_stop() {/,/^}/p' \
    -e '/^recover_watch_check() {/,/^}/p' "$script" > "$work/functions"
. "$work/functions"
DNS_COLD_RETRY="$work/cold"
DNS_BACKUP_FILE="$work/backup"
RECOVERY_STATUS_FILE="$work/status"
procd_lock() { locked=true; }
recover_core() {
    printf '%s\n' pass >> "$work/empty-core-checks"
    [ "${cleanup_fails:-false}" = false ]
}
ubus() {
    case "$3:$4" in
        'list:{"name":"clash"}') [ "$locked" = true ]; printf '%s\n' "$core" ;;
        'list:{"name":"asclash-recovery"}') printf '%s\n' "$watch" ;;
        'set:{"name":"asclash-recovery",'*) printf '%s\n' "$4" > "$work/start" ;;
        'delete:{"name":"asclash-recovery"}')
            [ "${STOP_FAILS:-false}" = false ] || return 1
            : > "$work/stop" ;;
        *) return 1 ;;
    esac
}
jsonfilter() {
    case "$2:$4" in
        "$running_core":'@.clash.instances.*.running')
            [ "${RUNNING_UNREADABLE:-false}" = false ] || return 1
            echo true ;;
        "$retrying_core":'@.clash.instances.*.running') echo false ;;
        "$running_core":'@.clash') printf '%s\n' '{"instances":{"core":{"running":true}}}' ;;
        "$retrying_core":'@.clash') printf '%s\n' '{"instances":{"core":{"running":false}}}' ;;
        "$running_core":'@.clash.instances')
            [ "${INSTANCES_UNREADABLE:-false}" = false ] || return 1
            printf '%s\n' '{"core":{"running":true}}' ;;
        "$retrying_core":'@.clash.instances') printf '%s\n' '{"core":{"running":false}}' ;;
        "$live_watch":'@["asclash-recovery"]')
            [ "${WATCH_UNREADABLE:-false}" = false ] || return 1
            printf '%s\n' '{"instances":{"timer":{"running":true}}}' ;;
        *) return 1 ;;
    esac
}
running_core='{"clash":{"instances":{"core":{"running":true}}}}'
retrying_core='{"clash":{"instances":{"core":{"running":false}}}}'
core='{}'
live_watch='{"asclash-recovery":{"instances":{"timer":{"running":true}}}}'
watch=$(printf '{\n\t\n}')
recover_watch_sync
[ ! -e "$work/start" ]
[ "$(cat "$work/empty-core-checks")" = pass ]
cleanup_fails=true recover_watch_sync
grep -Fq '"/opt/clash/bin/asclash-recovery-watch","60"' "$work/start"
rm "$work/start"
touch "$RECOVERY_STATUS_FILE"
recover_watch_stop
[ ! -e "$work/stop" ]
[ ! -e "$RECOVERY_STATUS_FILE" ]
for core in "$running_core" "$retrying_core"; do
    recover_watch_sync
    grep -Fq '/opt/clash/bin/asclash-recovery-watch' "$work/start"
    rm "$work/start"
done
core=$running_core
RUNNING_UNREADABLE=true recover_watch_sync
grep -Fq '/opt/clash/bin/asclash-recovery-watch' "$work/start"
rm "$work/start"
RUNNING_UNREADABLE=true INSTANCES_UNREADABLE=true recover_watch_sync
grep -Fq '/opt/clash/bin/asclash-recovery-watch' "$work/start"
rm "$work/start"
core='{}'
for state in "$DNS_COLD_RETRY" "$DNS_BACKUP_FILE"; do
    : > "$state"
    recover_watch_sync
    [ -f "$work/start" ]
    rm "$work/start" "$state"
done
[ "$(wc -l < "$work/empty-core-checks")" -eq 2 ]
watch=$live_watch
printf '%s\n' '123|monitoring||' > "$RECOVERY_STATUS_FILE"
if WATCH_UNREADABLE=true recover_watch_stop; then exit 1; fi
[ ! -e "$work/stop" ]
grep -Fxq '123|monitoring||' "$RECOVERY_STATUS_FILE"
if STOP_FAILS=true recover_watch_stop; then exit 1; fi
[ ! -e "$work/stop" ]
grep -Fxq '123|monitoring||' "$RECOVERY_STATUS_FILE"
recover_watch_stop
[ -f "$work/stop" ]
[ ! -e "$RECOVERY_STATUS_FILE" ]

(
    DNS_HEALTH_FILE="$work/health"
    recover_core() { return "${CHECK_RC:-0}"; }
    date() { [ "${FAIL_REPORT:-}" != date ] && printf '%s\n' 456; }
    mktemp() { [ "${FAIL_REPORT:-}" != mktemp ] && command mktemp "$@"; }
    mv() { [ "${FAIL_REPORT:-}" != mv ] && command mv "$@"; }

    printf '%s\n' '123|waiting-wan|120|wan-retry' > "$work/previous-status"
    cp "$work/previous-status" "$RECOVERY_STATUS_FILE"
    for failure in mktemp mv date; do
        if FAIL_REPORT="$failure" recover_watch_check; then
            echo "Recovery check returned success after $failure failed" >&2
            exit 1
        fi
        cmp "$work/previous-status" "$RECOVERY_STATUS_FILE"
        set -- "$RECOVERY_STATUS_FILE".*
        [ ! -e "$1" ]
    done

    rc=0
    CHECK_RC=2 recover_watch_check || rc=$?
    [ "$rc" -eq 2 ]
    grep -Fxq '456|error|120|wan-retry' "$RECOVERY_STATUS_FILE"
    recover_watch_check
    grep -Fxq '456|monitoring|120|wan-retry' "$RECOVERY_STATUS_FILE"
)

# Exercise the packaged worker entry point with a local mock init action and
# short sleeps, including a failed probe. It must continue without stderr spam.
sed -e "s|/etc/init.d/clash|$work/init|" \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-recovery-watch" > "$work/watch"
cat > "$work/init" <<'MOCK'
#!/bin/sh
[ "$*" = 'recover_core watch' ] || exit 99
echo tick >> "$work/ticks"
echo ignored deliberately >&2
exit 1
MOCK
chmod 755 "$work/init"
sh "$work/watch" 0.1 >"$work/output" 2>&1 &
timer=$!
n=0
until [ -f "$work/ticks" ] && [ "$(wc -l < "$work/ticks")" -ge 2 ]; do
    n=$((n+1))
    [ "$n" -lt 50 ]
    sleep 0.05
done
kill "$timer"
wait "$timer"
timer=
ticks=$(wc -l < "$work/ticks")
sleep 0.25
[ "$(wc -l < "$work/ticks")" = "$ticks" ]
[ ! -s "$work/output" ]
printf '%s\n' 'Recovery monitor registration, separate lifecycle and quiet repeating worker passed.'

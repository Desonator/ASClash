#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
script="$root/luci-app-asclash/rootfs/etc/init.d/clash"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n -e '/^activate_clash_dns() {/,/^}/p' -e '/^restart() {/,/^}/p' \
    -e '/^stop_service() {/,/^}/p' -e '/^validate_clash_config() {/,/^}/p' "$script" > "$work/functions"
. "$work/functions"

record() { printf '%s\n' "$1" >> "$work/calls"; }
msg() { :; }
read_dns_target() { printf '%s\n' "$clash_dns_target"; }
dns_settings_match() { [ -n "$1" ] && [ "${matching:-false}" = true ]; }
pidof() { :; }
remove_firewall_rules() { :; }
stop_device_bypass_dns() { :; }
restore_dnsmasq() { record restore; }
restart_dnsmasq() { record dnsmasq; }
setup_dns() { record setup; }
setup_dns_and_confirm_policy() { setup_dns "$1" && restart_dnsmasq; }
wait_for_core_dns() { record probe; [ "${ready:-true}" = true ]; }
stop() { stop_service; }
start() {
    if ! activate_clash_dns; then
        keep_dns=false stop
        return 1
    fi
}

clash_dns_target='127.0.0.1#7874'
DNS_BACKUP_FILE="$work/backup"
CLASH_RULES="$work/absent-rules"
matching=true restart
[ "$(cat "$work/calls")" = probe ]

: > "$work/calls"
activate_clash_dns
printf '%s\n' probe setup dnsmasq > "$work/expected"
cmp "$work/expected" "$work/calls"

: > "$work/calls"
if ready=false activate_clash_dns; then exit 1; fi
[ "$(cat "$work/calls")" = probe ]

: > "$work/calls"
stop_service
[ "$(cat "$work/calls")" = restore ]

ubus() {
    [ "$*" = 'call service list {"name":"clash"}' ] || return 1
    printf '%s\n' "${registration:-}"
}
(
    action=stop
    registration=$(printf '{\n\t\n}')
    stop_service
    exit 42
)
(
    action=stop
    registration='{"clash":{"instances":{}}}'
    stop_service
    record registered
)
(
    action=restart
    registration='{}'
    stop_service
    record restarting
)
grep -Fxq registered "$work/calls"
grep -Fxq restarting "$work/calls"

fake_core() {
    printf '%s\n' 'WARN[2026-12-03T07:59:19Z] proxy-domain provider is Classical, only matching it contain domain rule' >&2
    printf '%s\n' 'time="2026-12-03T08:03:08.070315774Z" level=warning msg="ru-block provider is Classical, only matching it contain domain rule"' >&2
    printf '%s\n' 'WARN[2026-12-03T07:59:19Z] unrelated warning' >&2
    return "${core_result:-0}"
}
CLASH_DIR="$work"
CLASH_BIN=fake_core
[ "$(validate_clash_config)" = 'WARN[2026-12-03T07:59:19Z] unrelated warning' ]
status=0
core_result=7 validate_clash_config > "$work/core.log" 2>&1 || status=$?
[ "$status" -eq 7 ]
grep -Fq 'provider is Classical' "$work/core.log"
grep -Fq 'unrelated warning' "$work/core.log"

cat > "$work/clash-rules" <<'EOF'
#!/bin/sh
case "$1" in restart-reuse-eligible|restart-reuse-tun-guard) exit 0 ;; esac
exit 1
EOF
chmod +x "$work/clash-rules"
CLASH_RULES="$work/clash-rules"
service_running() { :; }
remove_firewall_rules() { record remove-firewall; }
start() {
    if [ "$keep_firewall" = true ]; then
        record reuse-failed
        return 1
    fi
    record full-start
}
: > "$work/calls"
matching=true restart
printf '%s\n' reuse-failed remove-firewall full-start > "$work/expected"
cmp "$work/expected" "$work/calls"
: > "$work/calls"
ASCLASH_RESTART_REUSE=false matching=true restart
printf '%s\n' remove-firewall full-start > "$work/expected"
cmp "$work/expected" "$work/calls"
printf '%s\n' 'DNS restart and readiness ordering passed.'

#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RULES_SCRIPT="$SCRIPT_DIR/../luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
HOTPLUG_SCRIPT="$SCRIPT_DIR/../luci-app-asclash/rootfs/etc/hotplug.d/net/99-clash-tun"
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT INT TERM

extract_function() {
	awk -v name="$1" '
		$0 ~ ("^" name "\\(\\) \\{") { active=1 }
		active && $0 ~ /^[A-Za-z_][A-Za-z0-9_]*\(\) \{/ && $0 !~ ("^" name "\\(\\) \\{") { exit }
		active { print }
	' "$RULES_SCRIPT"
}

{
	printf '%s\n' '#!/bin/sh' 'MARK_TPROXY=0x0001' 'MARK_TUN_UDP=0x0003' 'TABLE_TPROXY=100' 'TABLE_TUN_UDP=101' 'PREF_TPROXY=1000' 'PREF_TUN_UDP=1001' 'ASCLASH_OPERATION_LOCK_HELD=false' "CLASH_RULES_UPDATE_LOCK=$TEST_DIR/operation.flock" 'msg() { :; }' 'warn() { :; }'
	extract_function acquire_update_lock
	extract_function release_update_lock
	extract_function with_operation_lock
	extract_function tun_route_ensure_rule
	extract_function setup_routing_rules
	extract_function teardown_routing_rules
	sed -n -e '/^TUN_RESTART_GUARD_PROTOCOL=/p' -e '/^TUN_FAIL_CLOSED_METRIC=/p' "$RULES_SCRIPT"
	extract_function restart_tun_guard_tables
	extract_function tun_guard_tables
	extract_function tun_fail_closed_guard_present
	extract_function ensure_tun_fail_closed_guard
	sed -n '/^snapshot_nft_policy_routes() (/,/^)/p' "$RULES_SCRIPT"
	extract_function tun_route_ensure_policy_state
	extract_function active_nft_proxy_mode
	extract_function tun_route_setup_unlocked
	extract_function tun_route_fallback_unlocked
	extract_function policy_route_exists
	extract_function policy_rule_exists
	extract_function validate_policy_routing_state
	extract_function repair_policy_routing_state
	cat <<'EOF'
ip() {
  printf '%s\n' "$*" >> "$IP_CALLS"
  case "$*" in
    'link show dev clash-tun') [ "${TUN_PRESENT:-false}" = true ];;
    'rule del '*|'route del '*) return 1 ;;
    '-4 rule del '*|'-4 route del '*) POLICY_HEALTHY=false; LOCAL_UDP_ROUTE=false ;;
    "-4 route show table all proto $TUN_RESTART_GUARD_PROTOCOL")
        if [ "${POLICY_HEALTHY:-false}" = true ]; then
            printf 'unreachable default table 101 proto %s metric %s\n' "$TUN_RESTART_GUARD_PROTOCOL" "$TUN_FAIL_CLOSED_METRIC"
        fi ;;
    '-4 rule show')
        if [ "${POLICY_HEALTHY:-false}" = true ]; then
            printf '%s\n' '1000: from all fwmark 0x1 lookup 100' '1001: from all fwmark 0x3 lookup 101'
        fi ;;
    '-4 route show table 100')
        [ "${POLICY_HEALTHY:-false}" = false ] || printf '%s\n' 'local default dev lo' ;;
    '-4 route show table 101')
        if [ "${POLICY_HEALTHY:-false}" = true ]; then
            printf '%s\n' 'default dev clash-tun'
        elif [ "${LOCAL_UDP_ROUTE:-false}" = true ]; then
            printf '%s\n' 'local default dev lo'
        fi ;;
    'route replace default dev clash-tun table 101')
        [ "${FAIL_TUN_ROUTE:-false}" = false ] || return 1
        POLICY_HEALTHY=true ;;
    *) return 0 ;;
  esac
}
nft() {
    [ "${FIREWALL_ACTIVE:-true}" = true ] || return 1
    [ "$*" = '-s -t list table inet clash' ] || return 0
    printf '%s\n' 'table inet clash {' 'chain proxy {' 'type filter hook prerouting priority dstnat; policy accept;'
    case "$LIVE_MODE" in
        mixed|tproxy) printf '%s\n' 'meta mark 0x00000001 meta l4proto tcp counter tproxy ip to 127.0.0.1:7894' ;;
    esac
    case "$LIVE_MODE" in
        redirect_tproxy|tproxy) printf '%s\n' 'meta l4proto udp counter tproxy ip to 127.0.0.1:7894' ;;
    esac
    printf '%s\n' '}'
    case "$LIVE_MODE" in redirect_*) printf '%s\n' 'chain tcp_redirect_prerouting {' '}' ;; esac
    printf '%s\n' '}'
}
pidof() { return 0; }
load_all_settings_once() { :; }
PROXY_MODE=mixed
LIVE_MODE=mixed
setup_routing_rules
first_fallback=$(grep -n 'route replace unreachable default table 101' "$IP_CALLS" | head -n 1 | cut -d: -f1)
udp_rule=$(grep -n 'rule add pref 1001' "$IP_CALLS" | head -n 1 | cut -d: -f1)
[ -n "$first_fallback" ] && [ -n "$udp_rule" ] && [ "$first_fallback" -lt "$udp_rule" ] || {
  printf '%s\n' 'MIXED UDP fail-closed route was not installed before its policy rule.' >&2
  exit 1
}
tun_route_fallback_unlocked
grep -Fxq -- '-4 route add unreachable default table 101' "$IP_CALLS" || {
  printf '%s\n' 'MIXED tunnel removal did not restore an unreachable default route.' >&2
  exit 1
}
: > "$IP_CALLS"
PROXY_MODE=tproxy
LIVE_MODE=tun
POLICY_HEALTHY=false
tun_route_fallback_unlocked
grep -Fxq -- '-4 route add local default dev lo table 100' "$IP_CALLS" || {
  printf '%s\n' 'TUN removal did not restore its local fail-closed fallback.' >&2
  exit 1
}
: > "$IP_CALLS"
LIVE_MODE=redirect_tproxy
PROXY_MODE=redirect_tun
tun_route_fallback_unlocked
tun_route_setup_unlocked
[ ! -s "$IP_CALLS" ]
: > "$IP_CALLS"
PROXY_MODE=redirect_tun
setup_routing_rules
grep -Fq 'route replace unreachable default table 101' "$IP_CALLS"
! grep -Fq 'rule add pref 1000 ' "$IP_CALLS"
: > "$IP_CALLS"
PROXY_MODE=redirect_tproxy
setup_routing_rules
grep -Fq 'route replace local default dev lo table 101' "$IP_CALLS"
! grep -Fq 'rule add pref 1000 ' "$IP_CALLS"
LOCAL_UDP_ROUTE=true tun_route_fallback_unlocked
! grep -Fq 'route replace unreachable default table 101' "$IP_CALLS"
: > "$IP_CALLS"
LIVE_MODE=redirect_tun
TUN_PRESENT=true tun_route_fallback_unlocked
! grep -Eq '^(route replace|-4 route add)' "$IP_CALLS"
: > "$IP_CALLS"
FIREWALL_ACTIVE=false tun_route_fallback_unlocked
[ ! -s "$IP_CALLS" ]
: > "$IP_CALLS"
PROXY_MODE=mixed
LIVE_MODE=mixed
POLICY_HEALTHY=true
tun_route_setup_unlocked
repair_policy_routing_state
if grep -Eq '^(-4 )?(rule|route) (add|del|replace)' "$IP_CALLS"; then
  printf '%s\n' 'Healthy policy routing was rewritten.' >&2
  exit 1
fi
POLICY_HEALTHY=false
if FAIL_TUN_ROUTE=true repair_policy_routing_state; then
  printf '%s\n' 'Failed TUN route replacement reported success.' >&2
  exit 1
fi
repair_policy_routing_state
validate_policy_routing_state
EOF
} > "$TEST_DIR/test.sh"

IP_CALLS="$TEST_DIR/ip-calls" sh "$TEST_DIR/test.sh"
grep -F -q 'tun_route_fallback' "$HOTPLUG_SCRIPT" || {
	printf '%s\n' 'TUN interface remove event is not wired to the route fallback.' >&2
	exit 1
}
printf '%s\n' 'TUN route fallback tests passed.'

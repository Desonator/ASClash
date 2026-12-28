#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
script="$root/luci-app-asclash/rootfs/etc/init.d/clash"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n -e '/^activate_clash_dns() {/,/^}/p' -e '/^restart_prepared() {/,/^}/p' \
    -e '/^wait_for_clash_stop() {/,/^}/p' \
    -e '/^abort_restart_tun_guard() {/,/^}/p' -e '/^abort_clash_stop() {/,/^}/p' \
    -e '/^stop_service() {/,/^}/p' -e '/^validate_clash_config() {/,/^}/p' -e '/^start_service() {/,/^}/p' \
    -e '/^wait_for_clash_runtime() {/,/^}/p' -e '/^service_started() {/,/^}/p' \
    -e '/^complete_clash_start() {/,/^}/p' -e '/^report_clash_startup() {/,/^}/p' \
    -e '/^clash_procd_has_no_instances() {/,/^}/p' \
    -e '/^recover_core() {/,/^}/p' -e '/^recover_watch_check() {/,/^}/p' "$script" > "$work/functions"
. "$work/functions"
recover_bypass_dns_lan() { :; }
request_dns_guard_check() { :; }
CLASH_DIR="$work"
DNS_COLD_RETRY="$work/cold-retry"
DNS_HEALTH_FILE="$work/dns-health"
RECOVERY_STATUS_FILE="$work/recovery"
mkdir -p "$work/lib"
cat >"$work/lib/asclash-dns-listener.sh" <<'SH'
asclash_dns_spec() { printf '0.0.0.0|%s|%s\n' "${clash_dns_target%#*}" "${clash_dns_target##*#}"; }
asclash_dns_target() { printf '%s\n' "$clash_dns_target"; }
asclash_dns_preflight() { [ "${TEST_DNS_CONFLICT:-false}" = false ]; }
SH
restart() { restart_prepared "$@"; }

record() { printf '%s\n' "$1" >> "$work/calls"; }
msg() { :; }
dns_settings_match() { [ -n "$1" ] && [ "${matching:-false}" = true ]; }
pidof() { :; }
recover_watch_sync() { :; }
recover_watch_stop() { :; }
remove_firewall_rules() { :; }
stop_device_bypass_dns() { :; }
restore_dnsmasq() { record restore; }
restart_dnsmasq() { record dnsmasq; }
setup_dns() { record setup; }
setup_dns_and_confirm_policy() { setup_dns "$1" && restart_dnsmasq; }
apply_dns_and_confirm_policy() { [ "$1" = restore ] && restore_dnsmasq; }
wait_for_core_dns() { record probe; [ "${ready:-true}" = true ]; }
asclash_dns_core_pid() { printf '%s\n' 42; }
clash_runtime_pid=42
validate_restart_config() { [ "${TEST_INVALID_CORE:-false}" = false ]; }
running=false
service_running() { [ "$running" = true ]; }
stop() { stop_service && running=false; }
start() {
    if ! activate_clash_dns; then
        stop
        return 1
    fi
}

(
    DNS_BACKUP_FILE="$work/.dns_backup"
    procd_lock() { locked=true; }
    ubus() {
        [ "${locked:-false}" = true ] && [ "$state" != unavailable ] || return 1
        if [ "$3" = list ] && [ "$4" = '{"name":"asclash-bypass-dns"}' ]; then
            if [ "${bypass_registered:-false}" = true ]; then
                printf '%s\n' '{"asclash-bypass-dns":{}}'
            else
                printf '%s\n' '{}'
            fi
            return 0
        fi
        case "$3:$state" in
            delete:failed)
                [ "$4" = '{"name":"clash"}' ] || return 1
                record unregister
                state=unregistered
                ;;
            list:unregistered) printf '{\n}\n' ;;
            list:*) printf '%s\n' "$state" ;;
            *) return 1 ;;
        esac
    }
    jsonfilter() {
        case "$2:$4" in
            'running:@.clash.instances.*.running') printf '%s\n' true ;;
            'triggers-only:@.clash') printf '%s\n' '{"triggers":[]}' ;;
            'unknown-instance:@.clash'|'instances-unreadable:@.clash') printf '%s\n' '{"instances":{"instance1":{}}}' ;;
            'unknown-instance:@.clash.instances') printf '%s\n' '{"instance1":{}}' ;;
            'retrying:@.clash.instances.*.respawn.retry')
                [ "${RETRY_UNREADABLE:-false}" = false ] || return 1
                printf '%s\n' 5 ;;
            'retrying:@.clash.instances')
                [ "${INSTANCES_UNREADABLE:-false}" = false ] || return 1
                printf '%s\n' '{"core":{"running":false,"respawn":{"retry":5}}}' ;;
            'failed:@.clash.instances') printf '%s\n' '{"core":{"running":false}}' ;;
            'retrying:@.clash.instances.*.running'|'failed:@.clash.instances.*.running')
                printf '%s\n' false ;;
            *) return 1 ;;
        esac
    }
    restore_dnsmasq() { record "restore${1:+:$1}"; [ "${dns_fail:-false}" = false ]; }
    remove_firewall_rules() { record firewall; [ "${firewall_fail:-false}" = false ]; }
    stop_device_bypass_dns() { record bypass; [ "${bypass_fail:-false}" = false ]; }
    nft() { printf '%s\n' "${tables:-}"; }
    mock_clash_rules() {
        [ "$*" != cleanup-dns-guards ] || return 0
        [ "$*" = recover-orphaned-policy-routes ] || return 1
        if [ "${orphan_routes:-false}" = true ]; then record orphan-routes; fi
        [ "${orphan_routes_fail:-false}" = false ]
    }
    CLASH_RULES=mock_clash_rules

    : > "$work/calls"
    for state in unregistered triggers-only; do
        recover_core
        [ ! -s "$work/calls" ]
    done
    state=unregistered
    tables='table inet clash' recover_core
    printf '%s\n' firewall bypass restore > "$work/expected"
    cmp "$work/expected" "$work/calls"
    : > "$work/calls"
    if tables='table inet clash' bypass_fail=true recover_core; then exit 1; fi
    bypass_registered=true orphan_routes=true recover_core
    printf '%s\n' firewall bypass restore:keep-backup orphan-routes bypass > "$work/expected"
    cmp "$work/expected" "$work/calls"
    : > "$work/calls"
    touch "$DNS_BACKUP_FILE"
    for state in running retrying unknown-instance instances-unreadable invalid; do
        recover_core
        [ ! -s "$work/calls" ]
    done
    state=retrying
    RETRY_UNREADABLE=true recover_core
    [ ! -s "$work/calls" ]
    RETRY_UNREADABLE=true INSTANCES_UNREADABLE=true recover_core
    [ ! -s "$work/calls" ]
    state=unavailable
    if recover_core || [ -s "$work/calls" ]; then exit 1; fi

    for state in unregistered triggers-only; do
        recover_core
        printf '%s\n' firewall bypass restore > "$work/expected"
        cmp "$work/expected" "$work/calls"
        : > "$work/calls"
    done
    state=unregistered
    if firewall_fail=true recover_core; then exit 1; fi
    printf '%s\n' firewall restore:keep-backup > "$work/expected"
    cmp "$work/expected" "$work/calls"
    : > "$work/calls"

    state=failed
    if dns_fail=true recover_core; then exit 1; fi
    printf '%s\n' restore firewall bypass > "$work/expected"
    cmp "$work/expected" "$work/calls"
    : > "$work/calls"

    if firewall_fail=true recover_core; then exit 1; fi
    printf '%s\n' restore firewall > "$work/expected"
    cmp "$work/expected" "$work/calls"
    : > "$work/calls"

    keep_firewall=true recover_core watch
    grep -Eq '^[0-9]+\|monitoring\|[0-9]+\|network-restored$' "$RECOVERY_STATUS_FILE"
    rm -f "$DNS_BACKUP_FILE"
    recover_core watch
    printf '%s\n' restore firewall bypass unregister > "$work/expected"
    cmp "$work/expected" "$work/calls"
    grep -Eq '^[0-9]+\|monitoring\|[0-9]+\|network-restored$' "$RECOVERY_STATUS_FILE"
)

(
    : > "$work/calls"
    restore_upgrade_config_backup() { record restore-upgrade; }
    check_files() { record check-files; return 42; }

    (running=true PKG_UPGRADE=1 start_service; exit 99)
    [ "$(cat "$work/calls")" = restore-upgrade ]

    : > "$work/calls"
    status=0
    running=false PKG_UPGRADE=1 start_service || status=$?
    [ "$status" -eq 1 ]
    printf '%s\n' restore-upgrade check-files > "$work/expected"
    cmp "$work/expected" "$work/calls"
)
: > "$work/calls"

clash_dns_target='127.0.0.1#7874'
DNS_BACKUP_FILE="$work/backup"
CLASH_RULES="$work/absent-rules"
matching=true restart
printf '%s\n' restore probe setup dnsmasq > "$work/expected"
cmp "$work/expected" "$work/calls"

: > "$work/calls"
activate_clash_dns
printf '%s\n' probe setup dnsmasq > "$work/expected"
cmp "$work/expected" "$work/calls"

# Matching settings and a ready Mihomo must not bypass the managed DNS handoff.
(
    : > "$work/calls"
    setup_dns_and_confirm_policy() { record dnsmasq-not-ready; return 1; }
    if keep_dns=true matching=true activate_clash_dns; then exit 1; fi
    printf '%s\n' probe dnsmasq-not-ready > "$work/expected"
    cmp "$work/expected" "$work/calls"
)

: > "$work/calls"
if ready=false activate_clash_dns; then exit 1; fi
[ "$(cat "$work/calls")" = probe ]

: > "$work/calls"
stop_service
[ "$(cat "$work/calls")" = restore ]

ubus() {
    [ "$*" = 'call service list {"name":"clash"}' ] || return 1
    printf '%s\n' "${mock_registration:-}"
}
(
    action=stop
    mock_registration=$(printf '{\n\t\n}')
    touch "$DNS_COLD_RETRY" "$DNS_HEALTH_FILE"
    stop_service
    exit 42
)
[ ! -e "$DNS_COLD_RETRY" ]
[ ! -e "$DNS_HEALTH_FILE" ]
(
    action=stop
    mock_registration='{"clash":{"instances":{}}}'
    stop_service
    record registered
)
(
    action=restart
    mock_registration='{}'
    stop_service
    record restarting
)
grep -Fxq registered "$work/calls"
grep -Fxq restarting "$work/calls"

status=0
(
    action=stop
    remove_firewall_rules() { return 1; }
    stop_device_bypass_dns() { record unexpected-bypass-stop; }
    restore_dnsmasq() { record restored-before-firewall-failure; }
    stop_service
    record unexpected-procd-kill
) || status=$?
[ "$status" -eq 1 ]
if grep -q '^unexpected-' "$work/calls"; then exit 1; fi

# An unreadable route snapshot must not change DNS, firewall or core.
printf '%s\n' 'fallback 42 127.0.0.1#7874 fixture' > "$work/expected-dns-health"
cp "$work/expected-dns-health" "$DNS_HEALTH_FILE"
: > "$DNS_COLD_RETRY"
(
    : > "$work/calls"
    CLASH_RULES="$work/failed-stop-preflight"
    export STOP_PREFLIGHT_CALLS="$work/calls"
    cat > "$CLASH_RULES" <<'SH'
#!/bin/sh
printf '%s\n' "$1" >> "$STOP_PREFLIGHT_CALLS"
exit 1
SH
    chmod +x "$CLASH_RULES"
    restore_dnsmasq() { record unexpected-dns-restore; }
    remove_firewall_rules() { record unexpected-firewall-stop; }
    stop_device_bypass_dns() { record unexpected-bypass-stop; }
    stop_service
    record unexpected-procd-kill
) && exit 1
[ "$(cat "$work/calls")" = stop-preflight ]
cmp "$work/expected-dns-health" "$DNS_HEALTH_FILE"
[ -f "$DNS_COLD_RETRY" ]
rm -f "$DNS_COLD_RETRY" "$DNS_HEALTH_FILE"

# rc.common calls procd_kill even after a nonzero return from stop_service.
# On DNS restore failure the init action must exit before removing anything.
(
    : > "$work/calls"
    restore_dnsmasq() { record dns-restore-failed; return 1; }
    remove_firewall_rules() { record unexpected-firewall-stop; }
    stop_device_bypass_dns() { record unexpected-bypass-stop; }
    rc_common_stop() { stop_service; record unexpected-procd-kill; }
    rc_common_stop
) && exit 1
[ "$(cat "$work/calls")" = dns-restore-failed ]

(
    : > "$work/calls"
    restore_dnsmasq() { record dns-restored; }
    remove_firewall_rules() { record firewall-stopped; }
    stop_device_bypass_dns() { record bypass-stopped; }
    ubus() { printf '%s\n' '{"clash":{"instances":{}}}'; }
    rc_common_stop() { stop_service; record core-stopped; }
    rc_common_stop
    printf '%s\n' dns-restored firewall-stopped bypass-stopped core-stopped > "$work/expected"
    cmp "$work/expected" "$work/calls"
)

(
    eval "$(sed -n '/^validate_restart_config() (/,/^)/p' "$script")"
    CLASH_DIR="$work"; CLASH_BIN="$work/bin-core"; SETTINGS_FILE="$work/restart-settings"
    mkdir -p "$work/lib/grouped-go"
    cat > "$work/lib/grouped-go/cidr-intersect" <<'MOCK'
#!/bin/sh
[ "$1" = core-config-prepare ] && [ "$2" = "$EXPECTED_BIN" ] || exit 1
[ "$RESTART_KIND" != meow ] || cp "$3" "$4"
printf '%s\n' "$RESTART_KIND"
MOCK
    chmod +x "$work/lib/grouped-go/cidr-intersect"
    EXPECTED_BIN="$CLASH_BIN"; export EXPECTED_BIN
    printf '%s\n' 'PROXY_MODE=mixed' > "$SETTINGS_FILE"
    printf '%s\n' 'mode: rule' > "$work/config.yaml"
    cp "$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-core-paths.sh" "$work/lib/"
    validate_clash_config() {
        if [ "$RESTART_KIND" = meow ]; then
            [ -f "$clash_runtime_config" ] && cmp "$CLASH_DIR/config.yaml" "$clash_runtime_config"
        else
            [ -z "$clash_runtime_config" ]
        fi
    }
    RESTART_KIND=native validate_restart_config
    RESTART_KIND=meow validate_restart_config
    printf '%s\n' 'PROXY_MODE=redirect' > "$SETTINGS_FILE"
    if RESTART_KIND=meow validate_restart_config; then exit 1; fi
)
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
case "$1" in
    check-firewall-config) exit "${ASCLASH_TEST_PREFLIGHT_STATUS:-0}" ;;
    stop-preflight|restart-reuse-eligible|restart-reuse-tun-guard) exit 0 ;;
esac
exit 1
EOF
chmod +x "$work/clash-rules"
CLASH_RULES="$work/clash-rules"
(
    : > "$work/calls"
    running=true
    CLASH_RULES=mock_rules
    mock_rules() {
        case "$*" in
            'restart-reuse-tun-guard hold') record guard-held ;;
            'restart-reuse-tun-guard abort') record guard-aborted ;;
            'check-firewall-config'|stop-preflight|restart-reuse-eligible) : ;;
            *) return 1 ;;
        esac
    }
    # restart checks that the rules command is executable.
    cd "$work"
    touch mock_rules
    chmod +x mock_rules
    restore_dnsmasq() { record fallback-failed; return 1; }
    stop_device_bypass_dns() { record unexpected-bypass-stop; return 1; }
    stop() { stop_service; record unexpected-procd-kill; }
    matching=true restart
) && exit 1
printf '%s\n' guard-held fallback-failed guard-aborted > "$work/expected"
cmp "$work/expected" "$work/calls"
(
    : > "$work/calls"
    running=true
    stop_device_bypass_dns() { record unexpected-sidecar-stop; }
    stop() { stop_service; running=false; record core-stopped; }
    start() { [ "$keep_firewall" = true ]; record reuse-with-normal-dns; }
    matching=true restart
    printf '%s\n' restore core-stopped reuse-with-normal-dns > "$work/expected"
    cmp "$work/expected" "$work/calls"
)
(
    . "$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh"
    eval "$(sed -n -e '/^forced_dns_lan_addresses() {/,/^}/p' -e '/^dns_upstream_health() {/,/^}/p' \
        -e '/^check_dnsmasq_upstream() {/,/^}/p' \
        -e '/^wait_for_main_dnsmasq() {/,/^}/p' "$script")"
    uci() { printf '%s\n' 53; }
    main_dnsmasq_instance_pid() { printf '%s\n' 11; }
    dnsmasq_is_instance_process() { [ "$1" = "$2" ]; }
    sleep() { :; }
    netstat() { printf '%s\n' "$sockets"; }
    nft() {
        case "$*" in
            '-t list chain inet clash dns_redirect') [ -n "${rules:-}" ] && printf '%s\n' "$rules" ;;
            '-t list chain inet clash dns_wan_guard') [ -n "${guard:-}" ] && printf '%s\n' "$guard" ;;
            *) return 1 ;;
        esac
    }
    mkdir -p "$CLASH_DIR/lib/grouped-go"
    cat > "$CLASH_DIR/lib/grouped-go/cidr-intersect" <<'EOF'
#!/bin/sh
case "$1 $2 $3 $4" in
    'dns-listener ready 53 127.0.0.1') : ;;
    'dns-listener ready 53 192.0.2.1') [ "${LAN_DNS_DOWN:-false}" = false ] ;;
    "dns-listener upstream-health ${CHECK_ENDPOINT:-192.0.2.1} 53") printf '%s\n' "${DNS_HEALTH:-healthy}" ;;
    'dns-listener upstream-health 127.0.0.1 7874') printf '%s\n' "${CORE_DNS_HEALTH:-healthy}" ;;
    *) exit 1 ;;
esac
EOF
    chmod +x "$CLASH_DIR/lib/grouped-go/cidr-intersect"
    ip() {
        [ "$*" = '-o -4 addr show' ] && [ "${IP_READ_FAIL:-false}" = false ] || return 1
        printf '%s\n' '1: lo inet 127.0.0.1/8 scope host lo' \
            '7: br-lan inet 192.0.2.1/24 scope global br-lan' \
            '9: wan inet 203.0.113.1/24 scope global wan'
        if [ "${GUEST_IPV4:-true}" = true ]; then
            printf '%s\n' '8: br-guest inet 198.51.100.1/24 scope global br-guest'
        fi
    }
    sockets='tcp 0 0 127.0.0.1:53 0.0.0.0:* LISTEN 11/dnsmasq
udp 0 0 127.0.0.1:53 0.0.0.0:* 12/dnsmasq
udp 0 0 127.0.0.1:1053 0.0.0.0:* 11/dnsmasq'
    if wait_for_main_dnsmasq " "; then exit 1; fi
    sockets="$sockets
udp 0 0 127.0.0.1:53 0.0.0.0:* 11/dnsmasq"
    if wait_for_main_dnsmasq " 11 "; then exit 1; fi
    wait_for_main_dnsmasq " 19 "
    rules='iifname "br-lan" meta nfproto ipv4 udp dport 53 redirect to :53 comment "asclash-force-dns-udp"'
    if wait_for_main_dnsmasq " "; then exit 1; fi
    sockets="tcp 0 0 192.0.2.1:53 0.0.0.0:* LISTEN 11/dnsmasq
udp 0 0 192.0.2.1:53 0.0.0.0:* 11/dnsmasq"
    wait_for_main_dnsmasq " "
    rc=0
    DNS_HEALTH=failed wait_for_main_dnsmasq " " check-upstream || rc=$?
    [ "$rc" = 2 ]
    DNS_HEALTH=inconclusive wait_for_main_dnsmasq " " check-upstream
    DNS_HEALTH=inconclusive wait_for_main_dnsmasq " " check-upstream '127.0.0.1#7874'
    rc=0
    DNS_HEALTH=inconclusive CORE_DNS_HEALTH=inconclusive \
        wait_for_main_dnsmasq " " check-upstream '127.0.0.1#7874' || rc=$?
    [ "$rc" = 3 ]
    rc=0
    DNS_HEALTH=inconclusive wait_for_main_dnsmasq " " check-fallback || rc=$?
    [ "$rc" = 3 ]
    DNS_HEALTH=healthy wait_for_main_dnsmasq " " check-upstream
    rc=0
    rules='' DNS_HEALTH=failed wait_for_main_dnsmasq " " check-upstream || rc=$?
    [ "$rc" = 2 ]
    rules="$rules
iifname \"br-guest\" meta nfproto ipv4 udp dport 53 redirect to :53 comment \"asclash-force-dns-udp\""
    if wait_for_main_dnsmasq " "; then exit 1; fi
    GUEST_IPV4=false wait_for_main_dnsmasq " "
    if IP_READ_FAIL=true wait_for_main_dnsmasq " "; then exit 1; fi
    rules="$rules
iifname \"wan\" meta nfproto ipv4 udp dport 53 return comment \"asclash-force-dns-excluded-interface\"
iifname \"wan\" meta nfproto ipv4 udp dport 53 redirect to :53 comment \"asclash-force-dns-udp\""
    [ "$(GUEST_IPV4=false forced_dns_lan_addresses)" = 192.0.2.1 ]
    sockets="tcp 0 0 0.0.0.0:53 0.0.0.0:* LISTEN 11/dnsmasq
udp 0 0 0.0.0.0:53 0.0.0.0:* 11/dnsmasq"
    if LAN_DNS_DOWN=true wait_for_main_dnsmasq " "; then exit 1; fi
    wait_for_main_dnsmasq " "
    rules='iifname "wan" meta nfproto ipv4 udp dport 53 return comment "asclash-force-dns-excluded-interface"
iifname "br-guest" meta nfproto ipv4 udp dport 53 return comment "asclash-force-dns-excluded-interface"
meta nfproto ipv4 udp dport 53 redirect to :53 comment "asclash-force-dns-udp"'
    [ "$(forced_dns_lan_addresses)" = 192.0.2.1 ]

    # Exclude mode with dnsmasq bound only to LAN and WAN skipped by a separate chain.
    sockets='tcp 0 0 192.0.2.1:53 0.0.0.0:* LISTEN 11/dnsmasq
udp 0 0 192.0.2.1:53 0.0.0.0:* 11/dnsmasq'
    rules='  jump dns_wan_guard
meta nfproto ipv4 udp dport 53 redirect to :53 comment "asclash-force-dns-udp"
meta nfproto ipv4 tcp dport 53 redirect to :53 comment "asclash-force-dns-tcp"'
    guard='iifname "wan" meta nfproto ipv4 udp dport 53 counter accept comment "asclash-force-dns-wan"'
    if GUEST_IPV4=false wait_for_main_dnsmasq " " check-upstream; then exit 1; fi
    guard="$guard
iifname \"wan\" meta nfproto ipv4 tcp dport 53 counter accept comment \"asclash-force-dns-wan\""
    GUEST_IPV4=false wait_for_main_dnsmasq " " check-upstream
    if wait_for_main_dnsmasq " " check-upstream; then exit 1; fi
    if GUEST_IPV4=false guard='' wait_for_main_dnsmasq " " check-upstream; then exit 1; fi
    rules=$(printf '%s\n' "$rules" | sed '/jump dns_wan_guard/d')
    if GUEST_IPV4=false wait_for_main_dnsmasq " " check-upstream; then exit 1; fi
)
(
    . "$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh"
    eval "$(sed -n -e '/^restart_dnsmasq() {/,/^}/p' -e '/^restore_dnsmasq() {/,/^}/p' "$script" |
        sed 's@/etc/init.d/dnsmasq@mock_dnsmasq_init@g')"
    DNS_BACKUP_FILE="$work/dns-ready-backup"
    DNS_RESTART_STATE="$work/confirmed"
    committed_dhcp_fingerprint() { echo original; }
    dns_uci_clean() { return 0; }
    : > "$DNS_BACKUP_FILE"
    uci() {
        case "$2" in
            get) [ "${FAIL_PORT_READ:-false}" = false ] && printf '%s\n' "${port:-53}" ;;
            show) printf '%s\n' 'dhcp.cfg0001=dnsmasq' "dhcp.cfg0001.port=${port:-53}" ;;
            *) return 1 ;;
        esac
    }
    main_dnsmasq_listeners() { [ "$3" = "${port:-53}" ] && printf '%s\n' 41; }
    wait_for_main_dnsmasq() {
        [ "$1" = " 41 " ] && [ "$4" = "${port:-53}" ] && [ "${ready:-false}" = true ]
    }
    mock_dnsmasq_init() { [ "$1" = restart ] && : > "$work/dnsmasq-restarted"; }
    restore_dns() { :; }
    if restart_dnsmasq || restore_dnsmasq; then exit 1; fi
    [ -f "$DNS_BACKUP_FILE" ]
    ready=true restore_dnsmasq keep-backup
    [ -f "$DNS_BACKUP_FILE" ]
    ready=true restore_dnsmasq
    [ ! -f "$DNS_BACKUP_FILE" ]
    if port=0 restart_dnsmasq; then exit 1; fi
    port=0 restart_dnsmasq allow-disabled
    rm -f "$work/dnsmasq-restarted"
    if FAIL_PORT_READ=true port=0 restart_dnsmasq; then exit 1; fi
    if [ -e "$work/dnsmasq-restarted" ]; then
        echo 'dnsmasq restarted after an error reading its port' >&2
        exit 1
    fi
    port=8053 ready=true restart_dnsmasq
)
(
    : > "$work/calls"
    stop() { record unexpected-stop; }
    if ASCLASH_TEST_PREFLIGHT_STATUS=1 restart; then exit 1; fi
    if TEST_INVALID_CORE=true restart; then exit 1; fi
    [ ! -s "$work/calls" ]
)
remove_firewall_rules() { record remove-firewall; }
stop_device_bypass_dns() { record stop-sidecar; }
start() {
    if [ "$keep_firewall" = true ]; then
        record reuse-failed
        return 1
    fi
    record full-start
}
: > "$work/calls"
running=true
matching=true restart
printf '%s\n' restore reuse-failed restore remove-firewall stop-sidecar full-start > "$work/expected"
cmp "$work/expected" "$work/calls"
: > "$work/calls"
running=true
ASCLASH_RESTART_REUSE=false matching=true restart
printf '%s\n' restore remove-firewall stop-sidecar full-start > "$work/expected"
cmp "$work/expected" "$work/calls"

(
    stop() { return 1; }
    start() { record unexpected-start; }
    if restart; then exit 1; fi
)
(
    running=true
    stop() { :; }
    sleep() { :; }
    start() { record unexpected-start; }
    if restart; then exit 1; fi
)
if grep -q '^unexpected-start$' "$work/calls"; then exit 1; fi
(
    running=true
    stop() { :; }
    sleep() { running=false; }
    start() { record delayed-stop-start; }
    restart
)
grep -Fxq delayed-stop-start "$work/calls"

cat > "$CLASH_RULES" <<'EOF'
#!/bin/sh
printf '%s\n' "$1" >> "$READINESS_CALLS"
case "$1" in
    core-listeners-ready) [ "${FAIL_LISTENERS:-false}" = false ] ;;
    repair_forward_rules) [ "${FAIL_FORWARD:-false}" = false ] ;;
    *) exit 0 ;;
esac
EOF
READINESS_CALLS="$work/calls"
export READINESS_CALLS
SETTINGS_FILE="$work/settings"
clash_start_prepared=true
ubus() { :; }
jsonfilter() { printf '%s\n' 42; }
asclash_dns_core_pid() {
    local reply
    reply=$(ubus call service list '{"name":"clash"}') || return 1
    jsonfilter -s "$reply" -e '@.clash.instances.*.pid'
}
ip() { return 0; }
sleep() { :; }
activate_clash_dns() { record dns; }
wait_for_firewall_providers() { :; }
stop() { record cleanup; }
printf '%s\n' 'PROXY_MODE=redirect_tproxy' > "$SETTINGS_FILE"
: > "$work/calls"
if FAIL_LISTENERS=true service_started; then exit 1; fi
[ "$(grep -c '^core-listeners-ready$' "$work/calls")" = 6 ]
grep -Fxq cleanup "$work/calls"
if grep -Fxq dns "$work/calls"; then exit 1; fi

(
    : > "$work/calls"
    ubus() { printf '%s\n' 42; return 1; }
    jsonfilter() { printf '%s\n' "$2"; }
    if wait_for_clash_runtime || [ -s "$work/calls" ]; then
        echo 'Runtime readiness accepted a PID from a failed procd lookup' >&2
        exit 1
    fi
    ubus() {
        if [ ! -e "$work/runtime-procd-retry" ]; then
            touch "$work/runtime-procd-retry"
            printf '%s\n' 42
            return 1
        fi
        printf '%s\n' 43
    }
    wait_for_clash_runtime
    [ "$clash_runtime_pid" = 43 ]
    [ "$(cat "$work/calls")" = "$(printf 'core-listeners-ready\nvalidate_policy')" ]
)

(
    printf '%s\n' 'PROXY_MODE=mixed' > "$SETTINGS_FILE"
    : > "$work/calls"
    startup_pid=42
    ubus() { printf '%s\n' "$startup_pid"; }
    jsonfilter() { printf '%s\n' "$2"; }
    ip() { [ "$startup_pid" = 43 ]; }
    sleep() { startup_pid=43; }
    if service_started; then
        echo 'Startup accepted a replacement PID after waiting for TUN' >&2
        exit 1
    fi
    printf '%s\n' core-listeners-ready tun_route_setup repair_forward_rules validate_policy cleanup > "$work/expected"
    cmp "$work/expected" "$work/calls"
)
(
    printf '%s\n' 'PROXY_MODE=redirect_tproxy' > "$SETTINGS_FILE"
    : > "$work/calls"
    asclash_dns_core_pid() { printf '%s\n' 42; return 1; }
    if keep_firewall=true service_started; then
        echo 'Startup accepted a PID from a failed final procd lookup' >&2
        exit 1
    fi
    printf '%s\n' core-listeners-ready validate_policy > "$work/expected"
    cmp "$work/expected" "$work/calls"
)

tr() { command tr -d e; }
printf 'PROXY_MODE= mixed\t\r\n' > "$SETTINGS_FILE"
: > "$work/calls"
if FAIL_FORWARD=true service_started; then exit 1; fi
printf '%s\n' core-listeners-ready tun_route_setup repair_forward_rules cleanup > "$work/expected"
cmp "$work/expected" "$work/calls"

: > "$work/calls"
keep_firewall=true service_started
printf '%s\n' core-listeners-ready tun_route_setup repair_forward_rules validate_policy dns restart-reuse-tun-guard > "$work/expected"
cmp "$work/expected" "$work/calls"
(
    eval "$(sed -n '/^apply_dns_and_confirm_policy() (/,/^)/p' "$script" |
        sed -e "s@/tmp/clash/grouped-refresh-policy.sources@$work/reuse.sources@g"             -e "s@/tmp/clash/.startup-dns@$work/.startup-dns@g")"
    printf '%s\n' fixture > "$work/reuse.sources"
    DNS_BACKUP_FILE="$work/reuse.dns.backup"
    printf '%s\n' 'DNS_SUPPRESSED_SERVER=192.0.2.53' > "$DNS_BACKUP_FILE"
    : > "$work/calls"
    changed=false
    dns_upstream_health() { printf '%s\n' inconclusive; }
    uci() {
        printf '%s\n' "config dnsmasq 'main'"
        if [ "$changed" = false ]; then
            printf '\toption cachesize %s\n\toption noresolv %s\n\tlist server %s\n' "'0'" "'1'" "'127.0.0.1#7874'"
        else
            printf '\toption cachesize %s\n\toption noresolv %s\n' "'150'" "'0'"
        fi
        if [ "$changed" = true ]; then
            printf "\tlist server '192.0.2.53'\n"
        fi
        printf "config dhcp 'lan'\n\toption interface 'lan'\n"
        if [ "$changed" = true ] && [ "${unrelated:-false}" = true ]; then
            printf "\toption leasetime '1h'\n"
        fi
    }
    tr() { command tr "$@"; }
    main_dnsmasq_listeners() { printf '%s\n' 41; }
    wait_for_main_dnsmasq() { [ "$1" = " 41 " ]; }
    restore_dnsmasq() { changed=true; }
    mock_reuse_rules() {
        [ "$1" = confirm-start-dns-policy ] && [ "$2" != "$3" ] || exit 1
        record confirm-dns-only
    }
    CLASH_RULES=mock_reuse_rules
    apply_dns_and_confirm_policy restore 127.0.0.1#7874
    [ "$(cat "$work/calls")" = confirm-dns-only ]
    : > "$work/calls"
    unrelated=true apply_dns_and_confirm_policy restore 127.0.0.1#7874
    [ ! -s "$work/calls" ]
    if matching=false apply_dns_and_confirm_policy setup 127.0.0.1#7874 42; then
        echo 'DNS setup succeeded despite a failed readback' >&2
        exit 1
    fi
)
printf '%s\n' 'DNS restart and readiness ordering passed.'

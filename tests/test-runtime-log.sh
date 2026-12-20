#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n '/^stop_service() {/,/^}/p; /^abort_clash_stop() {/,/^}/p; /^complete_clash_start() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/etc/init.d/clash" > "$work/stop"
sed -n '/^warn() {/,/^}/p' "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" > "$work/warn"
. "$work/stop"
. "$work/warn"

msg() { printf '%s\n' "$*"; }
logger() { printf '%s\n' "$*"; }
restore_dnsmasq() { [ "${restore_fails:-false}" != true ]; }
remove_firewall_rules() { :; }
stop_device_bypass_dns() { :; }
abort_restart_tun_guard() { :; }
DNS_COLD_RETRY="$work/cold"
DNS_HEALTH_FILE="$work/health"
action=restart
CLASH_RULES="$work/no-rules"

keep_firewall=true stop_service > "$work/log"
grep -Fxq 'DNS cleanup complete; keeping firewall policy for restart' "$work/log"
if (keep_dns=true keep_firewall=true restore_fails=true stop_service) > "$work/log"; then exit 1; fi
grep -Fq 'ERROR: DNS could not be restored' "$work/log"
if grep -q 'cleanup complete' "$work/log"; then exit 1; fi

keep_firewall=false stop_service > "$work/log"
grep -Fxq 'Clash firewall and DNS cleanup complete' "$work/log"
if (restore_fails=true stop_service) > "$work/log"; then exit 1; fi
grep -Fq 'ERROR: DNS could not be restored' "$work/log"
if grep -q 'cleanup complete' "$work/log"; then exit 1; fi

report_clash_startup() { :; }
wait_for_clash_runtime() { :; }
activate_clash_dns() { :; }
CLASH_RULES="$work/no-rules"
clash_start_prepared=true keep_firewall=false clash_dns_target= complete_clash_start > "$work/log"
grep -Fxq 'Clash service ready: data listeners and routing verified; DNS mode=system' "$work/log"
clash_start_prepared=true keep_firewall=false clash_dns_target=127.0.0.1:7874 complete_clash_start > "$work/log"
grep -Fxq 'Clash service ready: data listeners and routing verified; DNS mode=Mihomo' "$work/log"

warn 'Temporary firewall degradation' > "$work/log"
warn 'CRITICAL: Could not roll back the nftables set update' >> "$work/log"
grep -q '^-p daemon.warn ' "$work/log"
grep -q '^-p daemon.err .*CRITICAL:' "$work/log"
printf '%s\n' 'Runtime journal distinguishes cleanup, reused policy and failed rollback.'

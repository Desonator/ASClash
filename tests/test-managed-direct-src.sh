#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
for name in is_valid_ip extract_device_bypass_sources; do
    sed -n "/^$name() {/,/^}/p" "$rules"
done > "$work/functions"
. "$work/functions"
CONFIG_FILE="$work/config"
SETTINGS_FILE="$work/settings"
printf '%s\n' rules: '  - SRC-IP-CIDR,192.168.1.110/32,DIRECT # ASCLASH:DEVICE-DIRECT' > "$CONFIG_FILE"
: > "$SETTINGS_FILE"
[ -z "$(extract_device_bypass_sources)" ]
printf '%s\n' 'DEVICE_BYPASS_IPS=192.168.1.111,192.168.1.111,255.256.0.1,192.168.1.0/24' > "$SETTINGS_FILE"
[ "$(extract_device_bypass_sources)" = 192.168.1.111/32 ]
printf '%s\n' 'DEVICE_BYPASS_IPS=' >> "$SETTINGS_FILE"
[ -z "$(extract_device_bypass_sources)" ]
echo 'Device bypass reads only the selected IPv4 addresses in ASClash settings.'

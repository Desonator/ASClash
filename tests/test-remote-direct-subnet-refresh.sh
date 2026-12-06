#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mock_root=$work
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
sed -n -e '/^direct_subnet_elements() {/,/^}/p' -e '/^publish_direct_subnets() {/,/^}/p' "$rules" |
    sed -e "s@/opt/clash/direct-subnets-cache.json@$work/cache@" \
        -e "s@/opt/clash/lib/grouped-go/cidr-intersect@$work/helper@" > "$work/functions"
. "$work/functions"
SETTINGS_FILE="$work/input-settings"
CONFIG_FILE="$work/input-config"
source=https://raw.githubusercontent.com/example/lists/main/ipv4.txt
printf '%s\n' "DIRECT_SUBNETS_URL=$source" > "$SETTINGS_FILE"
printf '%s\n' 'dns: {enable: false}' > "$CONFIG_FILE"
cat > "$work/helper" <<'EOF'
#!/bin/sh
[ "$1" = read-firewall-config ] && [ -f "$4" ] &&
    printf '%s\n' 192.0.2.0/24 > "$2/direct-subnets"
EOF
chmod +x "$work/helper"
direct_subnet_source() { sed -n 's/^DIRECT_SUBNETS_URL=//p' "$SETTINGS_FILE"; }
msg() { :; }
warn() { printf '%s\n' "$*" >&2; }
nft() {
    case "$1" in
        -c) [ "${reject_check:-0}" = 0 ] ;;
        -f)
            [ "${reject_apply:-0}" = 0 ] || return 1
            cp "$2" "$mock_root/applied"
            ;;
    esac
}
mkdir "$work/stage"
printf '%s\n' old > "$work/cache"
printf '%s\n' new > "$work/stage/candidate"
if reject_check=1 publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage"; then exit 1; fi
grep -Fxq old "$work/cache"
[ ! -e "$work/applied" ]
if reject_apply=1 publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage"; then exit 1; fi
grep -Fxq old "$work/cache"
[ ! -e "$work/applied" ]
printf '%s\n' new > "$work/stage/candidate"
if publish_direct_subnets "$source.changed" "$work/stage/candidate" "$work/stage"; then exit 1; fi
publish_direct_subnets "$source" "$work/stage/candidate" "$work/stage"
grep -Fxq new "$work/cache"
grep -Fxq 'flush set inet clash direct_subnets' "$work/applied"
grep -Fxq 'add element inet clash direct_subnets { 192.0.2.0/24 }' "$work/applied"
echo 'GitHub subnet update, stale source and rollback checks passed.'

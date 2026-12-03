#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for fn in get_config_redirect_port apply_nft_tcp_redirect apply_nft_tproxy_proxy apply_nft_marking_mangle; do
    sed -n "/^$fn() {/,/^}/p" "$rules"
done > "$work/functions"
. "$work/functions"

CONFIG_FILE="$work/config"
cat > "$CONFIG_FILE" <<'YAML'
allow-lan: false
listeners:
  # ASCLASH:TCP-REDIRECT-BEGIN
  - name: asclash-redir
    type: redir
    listen: 0.0.0.0
    port: 17893
  # ASCLASH:TCP-REDIRECT-END
YAML
REDIRECT_PORT=$(get_config_redirect_port)
[ "$REDIRECT_PORT" = 17893 ]
printf '%s\n' 'dns:' '  redir-port: 7893' > "$CONFIG_FILE"
if get_config_redirect_port; then exit 1; fi
printf '%s\n' 'redir-port: 65536' > "$CONFIG_FILE"
if get_config_redirect_port; then exit 1; fi

nft() { printf '%s\n' "$*"; }
msg() { :; }
is_ipcidr_whitelist_mode() { return 1; }
MARK_TPROXY=0x0001
MARK_TUN_UDP=0x0003
TPROXY_PORT=7894
for PROXY_MODE in redirect_tun redirect_tproxy; do
    {
        printf '%s\n' 'add table inet clash' 'add chain inet clash CLASH_MARK' \
            'add chain inet clash proxy { type filter hook prerouting priority -100; policy accept; }'
        apply_nft_marking_mangle 198.18.0.0/15
        apply_nft_tcp_redirect
        apply_nft_tproxy_proxy
    } > "$work/$PROXY_MODE.nft"
    grep -Fq 'meta l4proto udp counter meta mark set 0x0003' "$work/$PROXY_MODE.nft"
    grep -Fq 'tcp_redirect_prerouting ct status dnat return' "$work/$PROXY_MODE.nft"
    [ "$(grep -Fc 'meta mark 0x0001 meta l4proto tcp ct mark set ct mark or 0x40000000 counter redirect to :17893' "$work/$PROXY_MODE.nft")" -eq 2 ]
    grep -Fq 'tcp_redirect_guard tcp dport 17893 counter drop' "$work/$PROXY_MODE.nft"
    unshare -Urn "${NFT_BIN:-nft}" -c -f "$work/$PROXY_MODE.nft"
done
! grep -Fq 'tproxy ip to' "$work/redirect_tun.nft"
grep -Fq 'meta mark 0x0003 meta l4proto udp counter tproxy ip to 127.0.0.1:7894' "$work/redirect_tproxy.nft"
printf '%s\n' 'TCP REDIRECT and both UDP paths passed nftables validation.'

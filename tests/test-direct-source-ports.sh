#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for fn in apply_nft_direct_source_ports nft_stage_command build_nft_rules direct_subnet_elements; do
    sed -n "/^$fn() {/,/^}/p" "$rules"
done > "$work/functions"
sed -n -e '/^MARK_TPROXY=/p' -e '/^MARK_TUN_UDP=/p' -e '/^readonly REDIRECT_CT_BIT=/p' "$rules" >> "$work/functions"
. "$work/functions"
nft() { nft_stage_command "$@"; }
msg() { :; }
profile_run() { shift; "$@"; }
is_ipcidr_whitelist_mode() { [ "${1:-}" = rule ]; }
teardown_nft_tun_forward_rules() { :; }
apply_nft_encrypted_dns_block() { :; }
apply_nft_force_dns_redirect() { FORCE_DNS_REDIRECT_ACTIVE=true; }
apply_nft_device_bypass() { :; }
apply_nft_explicit_interface_mangle() { nft add rule inet clash mangle iifname br-lan jump CLASH_MARK; }
apply_nft_output_rules() { :; }
get_excluded_interfaces() { printf '%s\n' wan; }
apply_nft_interface_exclusion_mangle() { :; }
apply_nft_loop_prevention_mangle() { :; }
apply_nft_clash_exclusions_mangle() { :; }
apply_nft_quic_blocking_mangle() { :; }
apply_nft_dhcp_mangle() { :; }
apply_nft_reserved_networks_mangle() { :; }
apply_nft_server_exclusions_mangle() { :; }
apply_grouped_port_nft_rules() { nft add rule inet clash CLASH_GROUPED counter; }
apply_nft_marking_mangle() { nft add rule inet clash CLASH_MARK counter comment final-proxy-mark; }
apply_nft_traffic_observation() { :; }
apply_nft_tcp_redirect() { :; }
apply_nft_tproxy_proxy() { :; }
apply_nft_tun_forward_rules() { :; }
firewall_config_snapshot="$work"
NFT_PREVIOUS_TABLE_SNAPSHOT=
FORCE_DNS_REDIRECT=true
BLOCK_QUIC=false
PROXY_MODE=tproxy
FAKEIP_WHITELIST_IPS_FILE="$work/unused"
# Prepared union of a manual LAN bypass and a remote GitHub prefix.
printf '%s\n' '172.18.0.0/16' '8.8.8.0/24' > "$work/direct-subnets"

for policy in selective general_fake_ip general_real_ip; do
    fake_range=''
    mode=''
    case "$policy" in
        selective) fake_range='198.18.0.0/15'; mode=rule; dns_range="$fake_range" ;;
        general_fake_ip) dns_range='198.19.0.0/16' ;;
        general_real_ip) dns_range='' ;;
    esac
    printf 'tcp|6881|%s\nudp|6881|%s\nudp|65535|%s\n' "$dns_range" "$dns_range" "$dns_range" > "$work/direct-source-ports"
    for MODE in explicit exclude; do
        nft_rebuild_batch="$work/$policy-$MODE"
        build_nft_rules '' "$fake_range" "$mode" >> "$nft_rebuild_batch"
        grep -Fq 'add element inet clash direct_subnets { 172.18.0.0/16, 8.8.8.0/24 }' "$nft_rebuild_batch"
        [ "$(grep -Fc 'comment "asclash-src-port-' "$nft_rebuild_batch")" -eq 3 ]
        if [ -n "$dns_range" ]; then
            grep -Fq "ip daddr != $dns_range tcp sport 6881 counter return" "$nft_rebuild_batch"
            grep -Fq "ip daddr != $dns_range udp sport 65535 counter return" "$nft_rebuild_batch"
        else
            grep -Fq 'meta nfproto ipv4 tcp sport 6881 counter return comment "asclash-src-port-tcp-6881-real"' "$nft_rebuild_batch"
        fi
        awk '
            /CLASH_MARK ip daddr @direct_subnets return/ { subnets=NR }
            /CLASH_MARK meta nfproto ipv4 tcp dport 53 return/ { dns=NR }
            /comment "asclash-src-port-tcp-/ { ports=NR }
            /comment "final-proxy-mark"/ { end=NR }
            END { exit !(subnets && subnets < dns && dns < ports && ports < end) }
        ' "$nft_rebuild_batch"
    done
done
: > "$work/direct-source-ports"
[ -z "$(apply_nft_direct_source_ports)" ]
printf '%s\n' 'Source-port bypass, CIDR bypass, and forced DNS are ordered before both mark paths.'

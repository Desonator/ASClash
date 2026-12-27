#!/bin/sh
# Execute the actual packaged binary, including on cross targets.
set -eu
helper=$1
case "$2" in
    x86_64) runner= ;;
    aarch64_cortex-a53) runner=qemu-aarch64 ;;
    arm_cortex-a7_neon-vfpv4) runner=qemu-arm ;;
    *) echo "Unsupported package architecture: $2" >&2; exit 1 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '%s\n' 'dns: {enable: true, listen: "192.0.2.5:1053"}' >"$work/config"
result=$($runner "$helper" dns-listener config "$work/config" 53 '' '')
[ "$result" = 'reserved|1053' ]
printf '%s\n' 'dns: {enable: true, listen: ":7874"}' >"$work/config"
result=$($runner "$helper" dns-listener config "$work/config" 53 '' '')
[ "$result" = '0.0.0.0|127.0.0.1|7874' ]
result=$(printf '%s\n' 'proxies: [{server: proxy.example}]' | $runner "$helper" read-proxy-subscription-servers)
[ "$result" = 'proxy.example' ]
echo "Verified $2"

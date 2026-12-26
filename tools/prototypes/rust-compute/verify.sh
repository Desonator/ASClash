#!/usr/bin/env bash
# Differential smoke tests for two complete Linux helpers. To run ARM64,
# set RUNNER=qemu-aarch64 or RUNNER=qemu-aarch64-static.
set -euo pipefail
go_helper=$(realpath -e "$1")
rust_helper=$(realpath -e "$2")
[[ $(stat -f -c %T /tmp) == tmpfs ]]
work=$(mktemp -d /tmp/asclash-compare.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
cd "$work"
compare() {
    local expected=$1 code=0
    shift
    ${RUNNER:+"$RUNNER"} "$go_helper" "$@" <input >reference 2>go.err || code=$?
    [[ $code == "$expected" ]]
    code=0
    ${RUNNER:+"$RUNNER"} "$rust_helper" "$@" <input >candidate 2>rust.err || code=$?
    [[ $code == "$expected" ]]
    cmp reference candidate
    cmp go.err rust.err
}
printf '%s\n' 'payload: [192.0.2.0/24, 10.0.0.1/32]' >input
compare 0 extract-ipcidr
grep -Fxq '192.0.2.0/24' candidate
printf '%s\n' 'IP-CIDR,10.0.0.0/8,no-resolve' 'IP-CIDR,11.0.0.0/8,src' >input
compare 0 extract-classical sha256sum "$(sha256sum input | cut -d' ' -f1)"
grep -Fxq '10.0.0.0/8' candidate
compare 1 extract-classical sha256sum invalid
printf '%s\n' '010.000.000.001/032' '10.0.0.2/31' '255.255.255.255' >left
printf '%s\n' '0.0.0.0/0' >right
compare 0 intersect-cidr left right
grep -Fxq '255.255.255.255/32' candidate
echo '10.1.2.3/33' >>right
compare 1 intersect-cidr left right
[[ ! -s candidate ]]
printf '%s\n' 'dns:' '  enable: true' '  enhanced-mode: fake-ip' '  fake-ip-filter-mode: whitelist' >input
compare 0 read-firewall-config
echo "CLI parity passed"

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
printf '%s\n' 'AND,((IP-CIDR,10.0.0.0/8),(NETWORK,tcp),(DST-PORT,443))' >input
compare 0 prepare-classical-and
grep -Fxq '10.0.0.0/8|tcp|443' candidate
printf '%s\n' 'AND,((IP-CIDR,10.0.0.0/8),(IP-CIDR,10.1.0.0/16),(NETWORK,UDP))' >>input
compare 0 prepare-classical-and
[[ $(wc -l <candidate) == 2 ]]
mkdir groups
echo 'set_123456789abc|tcp|443|mark' >groups/fakeip_port_groups
rows=groups/fakeip_port_group_set_123456789abc.cidr
awk 'BEGIN {for(i=0;i<28001;i++) printf "10.%d.%d.%d/31\n",int(i/16384),int(i/64)%256,i%64*4}' >"$rows"
compare 0 render-grouped groups 0x1 0x3
[[ $(grep -c '^add element ' candidate) == 2 ]]
echo '10.0.0.0/33' >>"$rows"
compare 1 render-grouped groups 0x1 0x3
# Single raw zstd block with 126 bytes of MRS data. Numeric order differs
# from the textual order required by grouped sets.
{
    printf '\x28\xb5\x2f\xfd\x20\x7e\xf1\x03\x00MRS\x01\x01'
    head -c 7 /dev/zero
    printf '\003'
    head -c 8 /dev/zero
    printf '\001'
    head -c 7 /dev/zero
    printf '\003'
    for octet in 2 10 255; do
        for endpoint in 1 2; do
            head -c 10 /dev/zero
            printf '\xff\xff\x0a%b\0\0' "\\$(printf '%03o' "$octet")"
        done
    done
} >input.mrs
compare 0 prepare-grouped-mrs input.mrs cache
[[ $(head -1 candidate) == 10.10.0.0/32 ]]
cp cache saved
printf 'invalid' >input.mrs
compare 1 prepare-grouped-mrs input.mrs cache
cmp cache saved
echo "CLI parity passed"

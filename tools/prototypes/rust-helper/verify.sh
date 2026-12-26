#!/usr/bin/env bash
# Differential tests for the implemented CLI subset. To run ARM64,
# set RUNNER=qemu-aarch64 or RUNNER=qemu-aarch64-static.
set -euo pipefail
go_helper=$(realpath -e "$1")
rust_helper=$(realpath -e "$2")
root=$(cd "$(dirname "$0")/../../.." && pwd)
[[ $(stat -f -c %T /tmp) == tmpfs ]]
work=$(mktemp -d /tmp/asclash-compare.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
cd "$work"
compare() {
    local expected=$1 code=0
    shift
    local artifact=
    case ${1:-} in
        parse-list) artifact=$5 ;;
        prepare-grouped-mrs) artifact=$3 ;;
    esac
    if [[ -n $artifact && -f $artifact ]]; then
        cp "$artifact" previous
    fi
    ${RUNNER:+"$RUNNER"} "$go_helper" "$@" <input >reference 2>go.err || code=$?
    [[ $code == "$expected" ]] || { echo "Go exit $code: $*" >&2; cat go.err >&2; exit 1; }
    if [[ -n $artifact ]]; then
        mv "$artifact" expected-file
        if [[ -f previous ]]; then mv previous "$artifact"; fi
    fi
    code=0
    ${RUNNER:+"$RUNNER"} "$rust_helper" "$@" <input >candidate 2>rust.err || code=$?
    [[ $code == "$expected" ]] || { echo "Rust exit $code: $*" >&2; cat rust.err >&2; exit 1; }
    if [[ -n $artifact ]]; then cmp expected-file "$artifact"; fi
    cmp reference candidate || { echo "stdout mismatch $*" >&2; exit 1; }
    if [[ $* == "prepare-grouped-mrs input.mrs cache" && $expected == 1 ]]; then [[ -s go.err && -s rust.err ]]; return; fi
    cmp go.err rust.err || { cat go.err rust.err >&2; exit 1; }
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
printf '0.0.0.0/0\n' >right
printf '0.0.0.0/0\n' >left
compare 0 intersect-cidr left right
printf '%s\n' '0.0.0.0/0|tcp|443' '010.0.0.1/32' '010.0.0.1/32' '1.2.3.256' >input
compare 0 filter-cidr
compare 0 filter-cidr-unique
printf '010.0.0.1/32\n' >exclude
compare 0 subtract-sorted-rows exclude
printf 'a|one\nb|two\na|three\n' >manifest
printf 'b\nmissing\na\na\n' >input
compare 0 select-provider-rows manifest selected
compare 0 select-provider-rows manifest manifest
# Reproducible coverage of prefix boundaries, padded input and mixed conditions.
python3 - <<'PY'
from random import Random
from ipaddress import IPv4Address
r = Random(981)
with open("left","w") as left, open("right","w") as right, open("input","w") as lines:
    for i in range(12000):
        addr = IPv4Address(r.randrange(2**32))
        mask = r.randrange(17,33)
        left.write(f"{addr}/{mask}\n")
        right.write(f"{addr}/{r.randrange(17,33):03d}\n")
        parts = [f"IP-CIDR,{addr}/{mask}", r.choice(["NETWORK,tcp","NETWORK,UDP","DST-PORT,53,80-90"])]
        if i%3 == 0:
            parts.append(f"IP-CIDR,{addr}/24")
        if i%5 == 0:
            parts.append(r.choice(["IP-CIDR,0.0.0.0/32","NETWORK,udp","DST-PORT,80-","DOMAIN,x"]))
        r.shuffle(parts)
        lines.write(" - AND,((" + "), (".join(parts) + ")) # comment\n")
PY
compare 0 intersect-cidr left right
compare 0 prepare-classical-and
awk 'BEGIN{print "payload:";for(i=0;i<140000;i++) print "  - 192.0.2.0/24"}' >big.yaml
compare 0 parse-list yaml ipcidr big.yaml result
printf '192.0.2.0/24\n' | cmp - result
printf 'rules: &r [10.1.0.0/16, 10.1.0.0/16, 1.2.3.4]\npayload: *r\n' >input
compare 0
compare 0 prepare-verified-provider ipcidr md5sum "$(md5sum input | cut -d' ' -f1)"
compare 1 prepare-verified-provider ipcidr md5sum invalid
[[ ! -s candidate ]]
printf 'payload:\n  - IP-CIDR,10.0.0.0/8,no-resolve\n  - IP-CIDR,10.0.0.1/32,src\n' >input
compare 0 prepare-classical
printf 'payload: [10.1.2.3/16, 192.0.2.0/24]\n' >input
compare 0 parse-list yaml direct input result
printf '10.1.0.0/16\n192.0.2.0/24\n' | cmp - result
cp result old
echo '0.0.0.0/0' >input
compare 1 parse-list text direct input result
cmp old result
printf '%s\n' 'AND,((IP-CIDR,10.0.0.0/8),(NETWORK,tcp),(DST-PORT,443))' >input
compare 0 prepare-classical-and
grep -Fxq '10.0.0.0/8|tcp|443' candidate
printf '%s\n' 'AND,((IP-CIDR,10.0.0.0/8),(IP-CIDR,10.1.0.0/16),(NETWORK,UDP))' >>input
compare 0 prepare-classical-and
[[ $(wc -l <candidate) == 2 ]]
printf '%s\n' 'AND,((NETWORK,UDP), (IP-CIDR,10.0.0.0/8),(DST-PORT,53,80-90))' 'AND,((IP-CIDR,10.0.0.0/8),(NETWORK,tcp),(NETWORK,udp))' >>input
compare 0 prepare-verified-classical-and sha256sum "$(sha256sum input | cut -d' ' -f1)"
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
compare 0 parse-list mrs ipcidr input.mrs result
cmp result saved
compare 1 prepare-grouped-mrs input.mrs cache sha256sum invalid
cmp cache saved
printf 'invalid' >input.mrs
compare 1 prepare-grouped-mrs input.mrs cache
cmp cache saved
mkdir raw expected actual
id=0123456789abcdef0123456789abcdef
printf '%s|tcp|443|mark\n%s|udp|53|reject\n' "$id" "$id" >raw/fakeip_port_groups
echo "$id|A & B" >raw/fakeip_port_provider_sources
echo "A|$id|inline" >raw/fakeip_port_provider_ui_map
printf '10.0.0.0/8\n10.0.0.0/8\n192.0.2.1/32\n' >"raw/fakeip_port_group_$id.cidr"
cp "raw/fakeip_port_group_$id.cidr" "raw/fakeip_provider_ui_${id}_inline.cidr"
echo '10.0.0.0/8' >auto
for mode in normalize-grouped-sets finalize-grouped; do
    extra=()
    if [[ $mode == finalize-grouped ]]; then extra=(auto); fi
    mkdir "expected/$mode" "actual/$mode"
    ${RUNNER:+"$RUNNER"} "$go_helper" "$mode" raw "expected/$mode" "${extra[@]}"
    ${RUNNER:+"$RUNNER"} "$rust_helper" "$mode" raw "actual/$mode" "${extra[@]}"
    diff -ru "expected/$mode" "actual/$mode"
    compare 1 "$mode" raw "actual/$mode"
done
compare 0 render-grouped actual/finalize-grouped 0x1 0x3
grep -q 'counter reject' candidate
echo "Parity passed"
if [[ -z ${RUNNER:-} ]] && ! command -v busybox >/dev/null; then
    echo "BusyBox absent, skipping shell integration fixtures" >&2
elif [[ -z ${RUNNER:-} ]]; then
    # These two original shell fixtures use GO_BIN only to populate their
    # private helper paths. Exercise the Rust binary without a Go fallback.
    export TEST_RUST_HELPER="$rust_helper" TMPDIR="$work"
    export GO_BIN="$work/place-helper"
    cat >"$GO_BIN" <<'SH'
#!/bin/sh
set -eu
[ "$1" = build ]
while [ "$#" -gt 1 ]; do
    if [ "$1" = -o ]; then
        case "$2" in
            "$TMPDIR"/*) exec cp "$TEST_RUST_HELPER" "$2" ;;
        esac
        exit 1
    fi
    shift
done
exit 1
SH
    chmod +x "$GO_BIN"
    cd "$root"
    sh tests/test-grouped-go-provider-prepare.sh
    sh tests/test-grouped-go-renderer.sh
fi

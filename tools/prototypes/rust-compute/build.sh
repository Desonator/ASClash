#!/usr/bin/env bash
# Build an isolated full helper. The release package never imports this bridge.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
src=$here/../../../luci-app-asclash/src/cidr-intersect
out=$(realpath -m "$1")
[[ $(stat -f -c %T /tmp) == tmpfs ]]
work=$(mktemp -d /tmp/asclash-rust.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
mkdir "$work/tmp"
export TMPDIR="$work/tmp" GOTMPDIR="$work/tmp" CGO_ENABLED=1 GOOS=linux
export GOARCH=${GOARCH:-amd64}
case "$GOARCH" in
    amd64) target=x86_64-unknown-linux-gnu ;;
    arm64) target=aarch64-unknown-linux-musl; : "${CC:?set CC to the OpenWrt musl cross compiler}" ;;
    *) echo "Unsupported experimental target $GOARCH" >&2; exit 1 ;;
esac
mkdir -p "$work/src/cidr-intersect"
ln -s "$(realpath "$src/../../rootfs")" "$work/rootfs"
cp "$src"/*.go "$src"/go.{mod,sum} "$here"/bridge*.go "$work/src/cidr-intersect/"
cd "$work/src/cidr-intersect"
if [[ ${2:-} == goand ]]; then
    cp "$here/simple.go" .
    sed -i '/address, network, ports := classicalANDCondition(flatLogicLeaves(body))/c\        address, network, ports := simpleAND(body)\n        if address == "" { address, network, ports = classicalANDCondition(flatLogicLeaves(body)) }' cidr-prepare.go
    grep -q 'ports := simpleAND(body)' cidr-prepare.go
    export CGO_ENABLED=0
    if [[ $GOARCH == amd64 ]]; then
        go test -mod=readonly -tags listparser,goand ./...
    fi
    go build -trimpath -mod=readonly -tags listparser,goand -ldflags="-s -w" -o "$out" .
    exit
fi
# Replace only these functions in the private copy. Fail if the production
# entry points have moved. The Go reference stays available for parity tests.
sed -i -e 's/^func scanProvider(/func goProvider(/' \
    -e 's/^func scanClassicalProvider(/func goClassical(/' \
    -e 's/^func intersectCIDRs(/func goIntersect(/' \
    -e 's/^func prepareClassicalAND(/func goPrepareClassicalAND(/' \
    -e 's/^func renderSet(/func goRenderSet(/' \
    -e '/^func readRanges(/,/^}/s/return mergeIPv4Ranges(ranges), nil/return rustNormalize(ranges), nil/' cidr-prepare.go
grep -q 'return rustNormalize(ranges), nil' cidr-prepare.go
sed -i '/slices.SortFunc(rows, func(a, b cidrRow)/,/^[[:space:]]*})$/c\ rustSortMRS(rows)' list-parser.go
grep -q 'rustSortMRS(rows)' list-parser.go
rustc --edition=2021 --crate-type staticlib -C panic=abort -C opt-level=3 -C lto=fat \
    --target "$target" "$here/compute.rs" -o "$work/libcompute.a"
export CGO_LDFLAGS="-L$work -lcompute"
tags=listparser,rustcompute,netgo,osusergo
if [[ $GOARCH == amd64 ]]; then
    go test -mod=readonly -tags "$tags" ./...
fi
go build -mod=readonly -trimpath -tags "$tags" -ldflags="-s -w -linkmode external -extldflags -static" -o "$work/helper" .
readelf -d -l "$work/helper" > "$work/elf"
if grep -Eq 'NEEDED|INTERP' "$work/elf"; then
    echo 'Unexpected dynamic dependency' >&2
    exit 1
fi
install -m 755 "$work/helper" "$out"

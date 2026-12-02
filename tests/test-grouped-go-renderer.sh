#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
harness="$root/tests/helpers/run-grouped-generator-fixture.sh"
fragment="$root/luci-app-asclash/experimental/grouped-render-go.sh"
sed -e "/^render_grouped_port_nft_batch() {/r $fragment" \
    -e '/^render_grouped_port_nft_batch() {/,/^}/d' "$rules" > "$work/go-rules"
mkdir "$work/providers"
printf '%s\n' '192.0.2.0/24' > "$work/providers/test.txt"
printf '%s\n' 'RULE-SET:test|tcp|80,443|VPN' 'RULE-SET:test|udp|50000-50100|VPN' > "$work/rules"
printf '%s\n' 'test|ipcidr|file|test.txt' > "$work/manifest"

invoke() {
    ASCLASH_GROUPED_UCODE_RENDERER=false TEST_APPLY_GROUPED=1 \
        sh "$harness" "$1" "$work/providers" "$work/rules" "$work/manifest" "$run"
}

run="$work/shell"
invoke "$rules"
cp "$run/nft-apply-called" "$work/baseline"

run="$work/go"
mkdir -p "$run/go"
helper="$run/go/cidr-intersect"
if [ -n "${GO_RENDER_BIN:-}" ]; then
    cp "$GO_RENDER_BIN" "$helper"
else
    printf '#!/bin/sh\n[ "$1" = render-grouped ] || exit 2\ncat "%s"\n' "$work/baseline" > "$helper"
fi
chmod +x "$helper"
invoke "$work/go-rules"
cmp "$work/baseline" "$run/nft-apply-called"

printf '%s\n' '192.0.2.128/25' > "$work/providers/test.txt"
printf '#!/bin/sh\necho partial\nexit 3\n' > "$helper"
for mode in warm reject missing empty; do
    case "$mode" in
        warm) expected='rendering failed' ;;
        reject) run="$work/reject"; expected='failed validation' ;;
        missing) run="$work/missing"; expected='rendering failed' ;;
        empty) run="$work/empty"; expected='rendering failed' ;;
    esac
    mkdir -p "$run/go"
    case "$mode" in
        reject) printf '#!/bin/sh\necho invalid-go-batch\n' > "$run/go/cidr-intersect"; chmod +x "$run/go/cidr-intersect" ;;
        empty) printf '#!/bin/sh\nexit 0\n' > "$run/go/cidr-intersect"; chmod +x "$run/go/cidr-intersect" ;;
    esac
    if invoke "$work/go-rules" > "$work/log" 2>&1; then exit 1; fi
    grep -Fq "$expected" "$work/log"
    if [ "$mode" = warm ]; then
        cmp "$work/baseline" "$run/runtime/fakeip_port_groups.nft"
        [ "$(wc -l < "$run/nft-apply-paths")" -eq 1 ]
    else
        [ ! -e "$run/nft-apply-called" ]
    fi
done
echo 'Grouped Go renderer parity and failure tests passed.'

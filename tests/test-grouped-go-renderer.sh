#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
harness="$root/tests/helpers/run-grouped-generator-fixture.sh"
mkdir "$work/providers"
printf '%s\n' '192.0.2.0/24' > "$work/providers/test.txt"
printf '%s\n' 'RULE-SET:test|tcp|80,443|VPN' 'RULE-SET:test|udp|50000-50100|VPN' > "$work/rules"
printf '%s\n' 'test|ipcidr|file|test.txt' > "$work/manifest"

invoke() {
    TEST_APPLY_GROUPED=1 \
        sh "$harness" "$1" "$work/providers" "$work/rules" "$work/manifest" "$run"
}

run="$work/go"
invoke "$rules"
cp "$run/nft-apply-called" "$work/baseline"
grep -Fq 'tcp dport { 80,443 }' "$work/baseline"
grep -Fq 'udp dport 50000-50100' "$work/baseline"
mv "$run/go/cidr-intersect" "$work/helper"

stub_render() {
    mkdir -p "$run/go"
    {
        printf '%s\n' '#!/bin/sh' 'if [ "$1" = render-grouped ]; then' "$@" 'fi'
        printf 'exec "%s" "$@"\n' "$work/helper"
    } > "$run/go/cidr-intersect"
    chmod +x "$run/go/cidr-intersect"
}

printf '%s\n' '192.0.2.128/25' > "$work/providers/test.txt"
for mode in warm reject empty; do
    case "$mode" in
        warm) stub_render 'echo partial; exit 3'; expected='rendering failed' ;;
        reject) run="$work/reject"; stub_render 'echo invalid-go-batch; exit 0'; expected='failed validation' ;;
        empty) run="$work/empty"; stub_render 'exit 0'; expected='rendering failed' ;;
    esac
    if invoke "$rules" > "$work/log" 2>&1; then exit 1; fi
    grep -Fq "$expected" "$work/log"
    if [ "$mode" = warm ]; then
        cmp "$work/baseline" "$run/runtime/fakeip_port_groups.nft"
        [ "$(wc -l < "$run/nft-apply-paths")" -eq 1 ]
    else
        [ ! -e "$run/nft-apply-called" ]
    fi
done
echo 'Grouped Go renderer and failure tests passed.'

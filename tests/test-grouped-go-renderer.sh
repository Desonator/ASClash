#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
harness="$root/tests/helpers/run-grouped-generator-fixture.sh"
mkdir "$work/providers"
awk 'BEGIN { for (i=0;i<501;i++) printf "192.0.%d.%d/32\n",int(i/256),i%256 }' > "$work/providers/test.txt"
printf '%s\n' 'RULE-SET:test|tcp|80,443|VPN' 'RULE-SET:test|udp|50000-50100|VPN' 'RULE-SET:test|*|8080|VPN' > "$work/rules"
printf '%s\n' 'test|ipcidr|file|test.txt' > "$work/manifest"

invoke() {
    ASCLASH_GROUPED_GO_RENDERER="$1" ASCLASH_GROUPED_UCODE_RENDERER=false TEST_APPLY_GROUPED=1 \
        sh "$harness" "$rules" "$work/providers" "$work/rules" "$work/manifest" "$run" > "$run/log" 2>&1
    [ "$(wc -l < "$run/nft-apply-paths")" -eq 1 ]
}

run="$work/shell"
mkdir "$run"
invoke false
cp "$run/nft-apply-called" "$work/baseline"

run="$work/missing"
mkdir "$run"
invoke true
cmp "$work/baseline" "$run/nft-apply-called"

for mode in fail reject success; do
    run="$work/$mode"
    mkdir -p "$run/go"
    helper="$run/go/cidr-prepare"
    case "$mode" in
        fail) printf '#!/bin/sh\necho partial\nexit 3\n' > "$helper" ;;
        reject) printf '#!/bin/sh\necho invalid-go-batch\n' > "$helper" ;;
        success)
            if [ -n "${GO_RENDER_BIN:-}" ]; then
                cp "$GO_RENDER_BIN" "$helper"
            else
                printf '#!/bin/sh\ncat "%s"\n' "$work/baseline" > "$helper"
            fi
            ;;
    esac
    chmod +x "$helper"
    invoke true
    cmp "$work/baseline" "$run/nft-apply-called"
    case "$mode" in
        fail) grep -q 'Grouped Go renderer failed' "$run/log" ;;
        reject) grep -q 'Grouped Go batch failed validation' "$run/log" ;;
        success) ! grep -q 'rendering the shell batch' "$run/log" ;;
    esac
done
echo 'Grouped Go renderer parity and fallback tests passed.'

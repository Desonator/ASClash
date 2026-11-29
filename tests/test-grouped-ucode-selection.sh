#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
exp="$root/luci-app-asclash/experimental"
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
harness="$root/tests/helpers/run-grouped-generator-fixture.sh"
mkdir "$work/providers"
printf '%s\n' '192.0.2.0/24' > "$work/providers/test.txt"
printf '%s\n' 'RULE-SET:test|udp|50000|VPN' > "$work/rules"
printf '%s\n' 'test|ipcidr|file|test.txt' > "$work/manifest"

prepare() {
    run="$work/$1"
    mkdir -p "$run/bin" "$run/renderer"
    cp "$exp/grouped-and-export.sh" "$exp/grouped-and.uc" "$run/renderer/"
}
invoke() {
    PATH="$run/bin:$PATH" ASCLASH_GROUPED_UCODE_RENDERER="$1" TEST_APPLY_GROUPED=1 \
        sh "$harness" "$rules" "$work/providers" "$work/rules" "$work/manifest" "$run" > "$run/log" 2>&1
}
assert_one_submission() {
    [ "$(wc -l < "$run/nft-apply-paths")" -eq 1 ]
    for path in "$run/runtime"/.grouped-render.*; do [ ! -e "$path" ]; done
}
assert_shell() {
    assert_one_submission
    grep -q '/fakeip_port_groups.nft.tmp\.' "$run/nft-apply-paths"
    cmp "$work/baseline" "$run/nft-apply-called"
}

prepare default
invoke false
cp "$run/nft-apply-called" "$work/baseline"
assert_shell

prepare unavailable
rm "$run/renderer/grouped-and.uc"
invoke true
assert_shell
grep -q 'renderer unavailable' "$run/log"

if ! command -v ucode >/dev/null 2>&1; then
    prepare missing-interpreter
    invoke true
    assert_shell
    grep -q 'renderer unavailable' "$run/log"
fi

prepare invalid
printf '#!/bin/sh\nexit 2\n' > "$run/bin/ucode"
chmod +x "$run/bin/ucode"
invoke true
assert_shell
grep -q 'renderer failed or differed' "$run/log"

prepare mismatch
printf '#!/bin/sh\nprintf "different batch\\n"\n' > "$run/bin/ucode"
chmod +x "$run/bin/ucode"
invoke true
assert_shell
grep -q 'renderer failed or differed' "$run/log"

prepare timeout
printf '#!/bin/sh\ntrap "" TERM\nexec sleep 15\n' > "$run/bin/ucode"
chmod +x "$run/bin/ucode"
start=$(date +%s)
invoke true
[ "$(($(date +%s) - start))" -lt 15 ]
assert_shell
grep -q 'renderer failed or differed' "$run/log"

if [ -n "${UCODE_BIN:-}" ]; then
    prepare match
    ln -s "$UCODE_BIN" "$run/bin/ucode"
    invoke true
    assert_one_submission
    grep -q '/\.grouped-render\..*/batch$' "$run/nft-apply-paths"
    cmp "$work/baseline" "$run/nft-apply-called"

    prepare apply-failed
    ln -s "$UCODE_BIN" "$run/bin/ucode"
    status=0
    TEST_FAIL_GROUPED_APPLY=1 invoke true || status=$?
    [ "$status" -eq 1 ]
    assert_one_submission
    grep -q '/\.grouped-render\..*/batch$' "$run/nft-apply-paths"
    [ ! -e "$run/runtime/fakeip_port_groups.applied.digest" ]
    [ ! -e "$run/runtime/fakeip_port_groups.nft" ]

    prepare cached
    ln -s "$UCODE_BIN" "$run/bin/ucode"
    invoke false
    rm "$run/nft-apply-paths"
    status=0
    TEST_FAIL_GROUPED_APPLY=1 invoke true || status=$?
    [ "$status" -eq 1 ]
    assert_one_submission
    grep -q '/\.grouped-render\..*/batch$' "$run/nft-apply-paths"
    cmp "$work/baseline" "$run/runtime/fakeip_port_groups.nft"
fi
echo 'Grouped Ucode selection tests passed.'

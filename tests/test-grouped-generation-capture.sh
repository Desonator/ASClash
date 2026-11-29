#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
rules_script="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
harness="$root/tests/helpers/run-grouped-generator-fixture.sh"
tmp=$(mktemp -d)
pid=''
trap '[ -z "$pid" ] || { kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; }; rm -rf "$tmp"' EXIT
mkdir "$tmp/providers"
printf '%s\n' '192.0.2.0/24' > "$tmp/providers/top.txt"
printf '%s\n' 'payload:' '  - AND,((IP-CIDR,203.0.113.0/24),(NETWORK,udp),(DST-PORT,50000))' > "$tmp/providers/voice.yaml"
printf '%s\n' 'RULE-SET:top|tcp|443|VPN' > "$tmp/rules"
printf '%s\n' 'top|ipcidr|file|top.txt' 'voice|classical|file|voice.yaml' > "$tmp/manifest"

launch() {
    run="$tmp/$1"
    mkdir "$run"
    before_gate="$run/go"
    after_gate=''
    if [ "${2:-before}" = after ]; then
        before_gate=''
        after_gate="$run/go"
    fi
    TEST_PROXY_RULE_SET_NAMES=voice TEST_CAPTURE_GATE="$before_gate" TEST_CAPTURE_PUBLISHED_GATE="$after_gate" \
        TEST_CAPTURE_GENERATION=1 sh "$harness" "$rules_script" \
        "$tmp/providers" "$tmp/rules" "$tmp/manifest" "$run" > "$run/log" 2>&1 &
    pid=$!
    tries=0
    while [ ! -f "$run/go.ready" ]; do
        if ! kill -0 "$pid" 2>/dev/null || [ "$tries" -ge 10 ]; then cat "$run/log" >&2; exit 1; fi
        tries=$((tries + 1))
        sleep 1
    done
}

capture() {
    TEST_PROXY_RULE_SET_NAMES=voice TEST_CAPTURE_NAME="$1" TEST_CAPTURE_GENERATION=1 sh "$harness" "$rules_script" \
        "$tmp/providers" "$tmp/rules" "$tmp/manifest" "$run"
}

assert_busy() {
    status=0
    capture "$1" || status=$?
    [ "$status" -eq 75 ]
}

assert_unlocked() (
    exec 8>>"$run/operation.lock"
    flock -n 8
)

stop_capture() {
    kill "-$1" "$pid"
    if wait "$pid"; then echo "Capture survived SIG$1" >&2; exit 1; fi
    pid=''
}

snapshot_checksums() (
    cd "$1"
    LC_ALL=C
    export LC_ALL
    sha256sum ./*
)

launch concurrent
[ ! -e "$run/capture" ]
cp "$run/capture.pending/provider-sources" "$run/staged-sources"
assert_busy capture
cmp "$run/staged-sources" "$run/capture.pending/provider-sources"
: > "$run/go"
wait "$pid" || { cat "$run/log" >&2; exit 1; }
pid=''
assert_unlocked
cmp "$tmp/rules" "$run/capture/rules"
grep -Fxq '10.0.0.0/24' "$run/capture/auto"
top=$(awk -F'|' '$1 == "top" && $2 == "top" { print $3 }' "$run/capture/providers")
nested=$(awk -F'|' '$1 == "nested" && $2 == "voice" { print $3 }' "$run/capture/providers")
payload=$(awk -F'|' '$1 == "payload" && $2 == "voice" { print $3 }' "$run/capture/providers")
grep -Fxq '192.0.2.0/24' "$run/capture/$top"
grep -Fxq '203.0.113.0/24|udp|50000' "$run/capture/$nested"
cmp "$tmp/providers/voice.yaml" "$run/capture/$payload"
cmp "$run/capture/batch" "$run/runtime/fakeip_port_groups.nft"
cmp "$run/capture/digest" "$run/runtime/fakeip_port_groups.digest"
if [ -n "${UCODE_BIN:-}" ]; then
    exp="$root/luci-app-asclash/experimental"
    printf '%s\n' 'AND,((RULE-SET,top),(NETWORK,tcp),(DST-PORT,443)),VPN' > "$run/decoded-rules"
    printf 'top|%s\n' "$run/capture/$top" > "$run/decoded-providers"
    printf 'voice|%s\n' "$run/capture/$payload" > "$run/decoded-nested"
    sh "$exp/grouped-and-resolver-export.sh" "$run/decoded-rules" "$run/decoded-providers" "$run/capture/auto" "$run/decoded-nested" > "$run/capture/input.json"
    # The fixture uses dry-run, so provide the applied marker only for its verifier.
    cp "$run/capture/digest" "$run/capture/applied-digest"
    UCODE_MODULE="$exp/grouped-and.uc" sh "$exp/grouped-and-pipeline.sh" "$run/capture" 0x80 0x81 > "$run/compare.log" 2>&1 ||
        { cat "$run/compare.log" >&2; exit 1; }
    grep -q 'shadow: identical' "$run/compare.log"
fi

launch changed
printf '%s\n' '198.51.100.0/24' >> "$tmp/providers/top.txt"
: > "$run/go"
if wait "$pid"; then echo 'Changed provider was published' >&2; exit 1; fi
pid=''
grep -q 'Provider changed while generating the snapshot' "$run/log"
[ ! -e "$run/capture" ]
[ ! -e "$run/capture.pending" ]
assert_unlocked

launch interrupted
stop_capture TERM
[ ! -e "$run/capture" ]
[ ! -e "$run/capture.pending" ]
assert_unlocked

launch killed-before
stop_capture KILL
[ ! -e "$run/capture" ]
[ -d "$run/capture.pending" ]
: > "$run/capture.pending/abandoned"
capture capture
[ ! -e "$run/capture.pending" ]
[ ! -e "$run/capture/abandoned" ]
cmp "$run/capture/batch" "$run/runtime/fakeip_port_groups.nft"
assert_unlocked

launch killed-after after
[ -s "$run/capture/batch" ]
[ ! -e "$run/capture.pending" ]
assert_busy capture-next
[ ! -e "$run/capture-next" ]
snapshot_checksums "$run/capture" > "$run/original"
stop_capture KILL
snapshot_checksums "$run/capture" > "$run/actual"
cmp "$run/original" "$run/actual"
printf '%s\n' '192.0.2.0/25' > "$tmp/providers/top.txt"
capture capture-next
[ ! -e "$run/capture.pending" ]
cmp "$run/capture-next/batch" "$run/runtime/fakeip_port_groups.nft"
if cmp -s "$run/capture/batch" "$run/capture-next/batch"; then
    echo 'New provider contents did not change the generated batch' >&2
    exit 1
fi
snapshot_checksums "$run/capture" > "$run/actual"
cmp "$run/original" "$run/actual"
assert_unlocked
echo 'Grouped generation capture tests passed.'

renderer_fixture() {
    run="$tmp/renderer-$1"
    mkdir "$run"
    TEST_APPLY_GROUPED=1 ASCLASH_CAPTURE_GROUPED_RENDERER="$2" TEST_OPERATION_LOCK_HELD="$3" \
        TEST_FAIL_RENDERER_CAPTURE="$4" sh "$harness" "$rules_script" \
        "$tmp/providers" "$tmp/rules" "$tmp/manifest" "$run" > "$run/log" 2>&1 ||
        { cat "$run/log" >&2; exit 1; }
}

renderer_fixture enabled true true 0
set -- "$run/runtime"/grouped-shadow.*
[ "$#" -eq 1 ]
snapshot=$1
cmp "$snapshot/batch" "$run/nft-apply-called"
cmp "$snapshot/metadata" "$run/runtime/fakeip_port_groups"
cmp "$snapshot/digest" "$run/runtime/fakeip_port_groups.applied.digest"
printf '%s\n' 0x80 0x81 > "$run/marks"
cmp "$snapshot/marks" "$run/marks"
for cidr in "$snapshot"/*.cidr; do cmp "$cidr" "$run/runtime/${cidr##*/}"; done
if [ -n "${UCODE_BIN:-}" ]; then
    UCODE_MODULE="$exp/grouped-and.uc" sh "$exp/grouped-and-shadow-artifacts.sh" \
        "$snapshot/metadata" "$snapshot" 0x80 0x81 "$snapshot/batch" > "$run/shadow.log" 2>&1 ||
        { cat "$run/shadow.log" >&2; exit 1; }
    sed 's/0x80/0x82/g' "$snapshot/batch" > "$run/wrong-batch"
    status=0
    UCODE_MODULE="$exp/grouped-and.uc" sh "$exp/grouped-and-shadow-artifacts.sh" \
        "$snapshot/metadata" "$snapshot" 0x80 0x81 "$run/wrong-batch" > "$run/shadow.log" 2>&1 || status=$?
    [ "$status" -eq 1 ]
    grep -q 'shadow: mismatch' "$run/shadow.log"
    cmp "$snapshot/batch" "$run/nft-apply-called"
fi

assert_no_renderer_snapshot() {
    for snapshot_path in "$run/runtime"/grouped-shadow.* "$run/runtime"/.grouped-shadow.*; do
        [ ! -e "$snapshot_path" ]
    done
}
renderer_fixture disabled false true 0
assert_no_renderer_snapshot
renderer_fixture unlocked true false 0
assert_no_renderer_snapshot
renderer_fixture copy-failed true true 1
assert_no_renderer_snapshot
grep -q 'Could not capture grouped renderer snapshot' "$run/log"
echo 'Grouped renderer snapshot tests passed.'

run="$tmp/renderer-sources"
mkdir "$run"
decoded='AND,((RULE-SET,top),(NETWORK,tcp),(DST-PORT,443)),VPN'
printf 'rules:\n  - %s # comment\n' "$decoded" > "$tmp/grouped-config.yaml"
TEST_GROUPED_CONFIG="$tmp/grouped-config.yaml" TEST_APPLY_GROUPED=1 TEST_CAPTURE_SOURCES=1 TEST_PROXY_RULE_SET_NAMES=voice ASCLASH_CAPTURE_GROUPED_RENDERER=false \
    sh "$harness" "$rules_script" "$tmp/providers" "$tmp/rules" "$tmp/manifest" "$run"
set -- "$run/runtime"/grouped-shadow.*
[ "$#" -eq 1 ]
snapshot=$1
cmp "$snapshot/batch" "$run/nft-apply-called"
cmp "$snapshot/digest" "$snapshot/sources/source-digest"
cmp "$snapshot/digest" "$snapshot/sources/applied-in-cycle"
cmp "$tmp/rules" "$snapshot/sources/rules"
printf '%s\n' "$decoded" > "$run/decoded"
cmp "$run/decoded" "$snapshot/sources/parser-rules"
grep -Fxq '10.0.0.0/24' "$snapshot/sources/auto"
top=$(awk -F'|' '$1 == "top" && $2 == "top" { print $3 }' "$snapshot/sources/providers")
nested=$(awk -F'|' '$1 == "nested" && $2 == "voice" { print $3 }' "$snapshot/sources/providers")
payload=$(awk -F'|' '$1 == "payload" && $2 == "voice" { print $3 }' "$snapshot/sources/providers")
cmp "$tmp/providers/top.txt" "$snapshot/sources/$top"
cmp "$tmp/providers/voice.yaml" "$snapshot/sources/$payload"
grep -Fxq '203.0.113.0/24|udp|50000' "$snapshot/sources/$nested"
if [ -n "${UCODE_BIN:-}" ]; then
    cp "$run/nft-apply-called" "$run/applied-before-shadow"
    cp "$run/runtime/fakeip_port_groups.applied.digest" "$run/digest-before-shadow"
    mkdir "$run/shadow-bin"
    printf '#!/bin/sh\n: > "$UNEXPECTED_NFT_CALL"\nexit 1\n' > "$run/shadow-bin/nft"
    chmod +x "$run/shadow-bin/nft"
    replay() {
        PATH="$run/shadow-bin:$PATH" UNEXPECTED_NFT_CALL="$run/shadow-called-nft" \
            UCODE_BIN="$1" UCODE_MODULE="$2" sh "$exp/grouped-and-replay-sources.sh" --parser-inputs "$snapshot"
    }
    assert_shell_batch_preserved() {
        [ ! -e "$run/shadow-called-nft" ]
        cmp "$run/applied-before-shadow" "$run/nft-apply-called"
        cmp "$run/applied-before-shadow" "$run/runtime/fakeip_port_groups.nft"
        cmp "$run/digest-before-shadow" "$run/runtime/fakeip_port_groups.applied.digest"
    }
    UCODE_MODULE="$exp/grouped-and.uc" sh "$exp/grouped-and-replay-sources.sh" "$snapshot" > "$run/replay.log" 2>&1 ||
        { cat "$run/replay.log" >&2; exit 1; }
    grep -q 'shadow: identical' "$run/replay.log"
    UCODE_MODULE="$exp/grouped-and.uc" sh "$exp/grouped-and-replay-sources.sh" --parser-inputs "$snapshot" > "$run/replay.log" 2>&1 ||
        { cat "$run/replay.log" >&2; exit 1; }
    grep -q 'shadow: identical' "$run/replay.log"
    printf 'let broken = ;\n' > "$run/bad-module.uc"
    status=0
    replay "$UCODE_BIN" "$run/bad-module.uc" > "$run/replay.log" 2>&1 || status=$?
    [ "$status" -eq 2 ]
    grep -qi 'syntax error' "$run/replay.log"
    assert_shell_batch_preserved

    printf '#!/bin/sh\ntrap "" TERM\nexec sleep 10\n' > "$run/slow-ucode"
    chmod +x "$run/slow-ucode"
    status=0
    start=$(date +%s)
    ASCLASH_SHADOW_TIMEOUT_SEC=1 replay "$run/slow-ucode" "$exp/grouped-and.uc" > "$run/replay.log" 2>&1 || status=$?
    [ "$status" -eq 2 ]
    [ "$(($(date +%s) - start))" -lt 10 ]
    grep -q 'resolver failed or exceeded its time limit' "$run/replay.log"
    assert_shell_batch_preserved

    sed 's/50000/50001/' "$snapshot/sources/$payload" > "$run/other-payload"
    cp "$run/other-payload" "$snapshot/sources/$payload"
    status=0
    replay "$UCODE_BIN" "$exp/grouped-and.uc" > "$run/replay.log" 2>&1 || status=$?
    [ "$status" -eq 1 ]
    grep -q 'shadow: mismatch' "$run/replay.log"
    assert_shell_batch_preserved
    printf '%s\n' '198.51.100.0/24' > "$snapshot/sources/$top"
    status=0
    UCODE_MODULE="$exp/grouped-and.uc" sh "$exp/grouped-and-replay-sources.sh" "$snapshot" > "$run/replay.log" 2>&1 || status=$?
    [ "$status" -eq 1 ]
    grep -q 'shadow: mismatch' "$run/replay.log"
fi

run="$tmp/renderer-sources-copy-failed"
mkdir "$run"
TEST_APPLY_GROUPED=1 TEST_CAPTURE_SOURCES=1 TEST_FAIL_SOURCE_CAPTURE=1 ASCLASH_CAPTURE_GROUPED_RENDERER=false \
    sh "$harness" "$rules_script" "$tmp/providers" "$tmp/rules" "$tmp/manifest" "$run" > "$run/log" 2>&1
assert_no_renderer_snapshot
grep -q 'Grouped source snapshot was incomplete' "$run/log"

run="$tmp/renderer-sources-start-failed"
mkdir "$run"
status=0
TEST_APPLY_GROUPED=1 TEST_CAPTURE_SOURCES=1 TEST_FAIL_AFTER_GROUPED_APPLY=1 ASCLASH_CAPTURE_GROUPED_RENDERER=false \
    sh "$harness" "$rules_script" "$tmp/providers" "$tmp/rules" "$tmp/manifest" "$run" > "$run/log" 2>&1 || status=$?
[ "$status" -eq 1 ]
[ -s "$run/nft-apply-called" ]
assert_no_renderer_snapshot
echo 'Grouped source snapshot tests passed.'

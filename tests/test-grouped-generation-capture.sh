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
    TEST_PROXY_RULE_SET_NAMES=voice TEST_CAPTURE_GATE="$run/go" TEST_CAPTURE_GENERATION=1 sh "$harness" "$rules_script" \
        "$tmp/providers" "$tmp/rules" "$tmp/manifest" "$run" > "$run/log" 2>&1 &
    pid=$!
    tries=0
    while [ ! -f "$run/capture-ready" ]; do
        if ! kill -0 "$pid" 2>/dev/null || [ "$tries" -ge 10 ]; then cat "$run/log" >&2; exit 1; fi
        tries=$((tries + 1))
        sleep 1
    done
    [ -d "$run/operation.lock" ]
    [ ! -e "$run/capture" ]
}

launch concurrent
status=0
TEST_CAPTURE_GENERATION=1 sh "$harness" "$rules_script" "$tmp/providers" "$tmp/rules" "$tmp/manifest" "$run" || status=$?
[ "$status" -eq 75 ]
: > "$run/go"
wait "$pid" || { cat "$run/log" >&2; exit 1; }
pid=''
[ ! -e "$run/operation.lock" ]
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
[ ! -e "$run/capture" ] && [ ! -e "$run/capture.pending" ] && [ ! -e "$run/operation.lock" ]

launch interrupted
kill -TERM "$pid"
if wait "$pid"; then echo 'Interrupted capture unexpectedly succeeded' >&2; exit 1; fi
pid=''
[ ! -e "$run/capture" ] && [ ! -e "$run/capture.pending" ] && [ ! -e "$run/operation.lock" ]
echo 'Grouped generation capture tests passed.'

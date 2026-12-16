#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export MOCK="$work" PATH="$work/bin:$PATH"
mkdir "$work/bin"
sed -e "s@^state=.*@state=$work/state@" \
    -e 's@/etc/init.d/firewall@mock-firewall@g' \
    -e 's/remaining=45/remaining=3/' \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-offload" > "$work/helper"
cat > "$work/bin/stub" <<'EOF'
#!/bin/sh
case "${0##*/}" in
uci)
    [ "$1" != -q ] || shift
    case "$1" in
    set) printf '%s\n' "$2" >> "$MOCK/pending" ;;
    changes)
        [ ! -e "$MOCK/fail-changes" ] || exit 1
        cat "$MOCK/pending" 2>/dev/null || :
        ;;
    get) grep -hF "$2=" "$MOCK/saved" "$MOCK/pending" 2>/dev/null | tail -n 1 | cut -d= -f2 ;;
    revert) rm -f "$MOCK/pending" ;;
    commit) mv "$MOCK/pending" "$MOCK/saved" ;;
    esac
    ;;
fw4) [ ! -e "$MOCK/fail-check" ] ;;
mock-firewall) printf '%s\n' reload >> "$MOCK/reloads" ;;
ubus) : ;;
jsonfilter) printf '%s\n' br-lan ;;
nft)
    case "$*" in
    'list flowtable inet fw4 ft')
        mode=$(grep -h 'flow_offloading=' "$MOCK/saved" "$MOCK/pending" 2>/dev/null | tail -n 1)
        case "$mode" in *=1) ;; *) exit 1 ;; esac
        flags=$(grep -h 'flow_offloading_hw=' "$MOCK/saved" "$MOCK/pending" 2>/dev/null | tail -n 1)
        case "$flags" in *=1) echo 'flags offload';; esac
        ;;
    '-t list chain inet fw4 forward') echo 'flow add @ft' ;;
    '-c -f -') cat > "$MOCK/probe" ;;
    esac
    ;;
esac
EOF
chmod +x "$work/bin/stub"
for tool in uci fw4 mock-firewall ubus jsonfilter nft; do ln -s stub "$work/bin/$tool"; done
run() { sh "$work/helper" "$@"; }
wait_for() {
    for i in 1 2 3 4 5 6; do
        status_output=$(run status)
        if printf '%s\n' "$status_output" | grep -Fxq "trial|$1"; then return; fi
        sleep 1
    done
    run status >&2
    return 1
}
assert_hardware_active() {
    status_output=$(run status)
    printf '%s\n' "$status_output" | grep -Fxq 'active|hardware'
}
run check hardware
grep -Fq 'flags offload' "$work/probe"
[ ! -e "$work/pending" ] && [ ! -e "$work/reloads" ]
run apply hardware
wait_for ready
remaining=$(printf '%s\n' "$status_output" | sed -n 's/^remaining|//p')
[ "$remaining" -ge 0 ] && [ "$remaining" -le 45 ]
run confirm
wait_for applied
if printf '%s\n' "$status_output" | grep -q '^remaining|'; then exit 1; fi
assert_hardware_active
# The worker has already written its result but still holds the trial directory.
mkdir "$work/state/trial"
status_output=$(run status)
printf '%s\n' "$status_output" | grep -Fxq 'trial|checking'
if printf '%s\n' "$status_output" | grep -Fxq 'trial|applied'; then exit 1; fi
rmdir "$work/state/trial"
wait_for applied
run apply software
wait_for ready
wait_for reverted
assert_hardware_active
[ ! -e "$work/pending" ]
touch "$work/fail-check"
run apply off
wait_for failed
assert_hardware_active
[ ! -e "$work/pending" ]
printf 'unrelated=1\n' > "$work/pending"
run apply software
wait_for busy
grep -Fxq 'unrelated=1' "$work/pending"
reloads_before=$(wc -l < "$work/reloads")
touch "$work/fail-changes"
run apply software
wait_for failed
grep -Fxq 'unrelated=1' "$work/pending"
[ "$(wc -l < "$work/reloads")" -eq "$reloads_before" ]
echo 'Flow offload precheck, confirm, timeout rollback and failure tests passed.'

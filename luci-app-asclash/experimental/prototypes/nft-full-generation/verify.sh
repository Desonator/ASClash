#!/bin/sh
set -eu

prototype_dir=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
root=$(CDPATH= cd -- "$prototype_dir/../../../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/state"

go build -o "$work/bin/full-generation" "$prototype_dir/main_linux_amd64.go"
experimental="$root/luci-app-asclash/experimental"
(
    cd "$experimental"
    go build -mod=readonly -o "$work/bin/cidr-intersect" \
        cidr-prepare.go nft-generation_linux.go nft-set-elements_linux.go
)
sed '/^case "$1" in$/,$d' "$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules" |
    sed -e "s@/tmp/clash@$work/state@g" \
        -e "s@/opt/clash/lib/grouped-go@$work/bin@g" \
        -e "s@/opt/clash/lib/asclash-dns-listener.sh@$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-dns-listener.sh@g" \
        > "$work/functions"

unshare -Urn sh -eu -c '
    work=$1
    . "$work/functions"
    ASCLASH_PROFILE_FILE=""
    PROXY_MODE=mixed MODE=explicit
    GROUPED_FAKEIP_PORT_RULES_ENABLED=false
    FORCE_DNS_REDIRECT=false BLOCK_QUIC=false
    REDIRECT_PORT=17893 TPROXY_PORT=7894
    load_all_settings_once() { :; }
    msg() { :; }
    warn() { :; }
    prepare_device_bypass() { return 0; }
    get_included_interfaces() { printf "%s\n" br-lan; }
    get_wan_interface() { printf "%s\n" wan; }

    assert_tables() {
        nft -a -s list table inet clash | cmp "$1/clash" -
        nft -a -s list table inet fw4 | cmp "$1/fw4" -
    }
    save_tables() {
        mkdir -p "$1"
        nft -a -s list table inet clash > "$1/clash"
        nft -a -s list table inet fw4 > "$1/fw4"
    }

    command nft add table inet fw4
    command nft add chain inet fw4 input
    command nft add chain inet fw4 forward
    apply_nft_rules_impl "" "" ""
    command nft list table inet fw4 | grep -Fq asclash-fwd

    profile_run() {
        local step="$1" batch
        shift
        if [ "$step" = firewall_nft_commit ]; then
            for batch do :; done
            cp "$batch" "$work/full.nft"
            printf "%s\n" "$generation" > "$work/expected"
            return 1
        fi
        "$@"
    }
    plan_and_capture() {
        rm -f "$work/full.nft" "$work/expected"
        if apply_nft_rules_impl "" "" ""; then
            echo "The ordinary apply path unexpectedly submitted the laboratory batch" >&2
            exit 1
        fi
        [ -s "$work/full.nft" ] && [ -s "$work/expected" ]
        expected=$(cat "$work/expected")
        save_tables "$work/before-capture"
        "$work/bin/full-generation" capture "$work/full.nft" "$work/full.batch"
        assert_tables "$work/before-capture"
        [ "$(grouped_nft_generation nft-generation)" = "$expected" ]
    }

    PROXY_MODE=redirect_tproxy BLOCK_QUIC=true
    plan_and_capture
    command nft add chain inet clash concurrent_edit
    save_tables "$work/after-concurrent-edit"
    rc=0
    "$work/bin/full-generation" submit "$expected" "$work/full.batch" || rc=$?
    [ "$rc" -eq 3 ]
    assert_tables "$work/after-concurrent-edit"
    echo "Stale generation rejected: both inet clash and inet fw4 were preserved."

    plan_and_capture
    "$work/bin/full-generation" submit "$expected" "$work/full.batch"
    if command nft list chain inet clash concurrent_edit 2>/dev/null; then exit 1; fi
    if command nft list table inet fw4 | grep -Fq asclash-fwd; then exit 1; fi
    command nft list chain inet clash tcp_redirect_prerouting | grep -Fq "redirect to :17893"
    echo "Fresh generation accepted: interception and fw4 hooks were updated together."
' sh "$work"

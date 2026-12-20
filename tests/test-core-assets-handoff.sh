#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
CLASH_DIR="$work/clash"
mkdir -p "$CLASH_DIR/lib/grouped-go"
(cd "$root/luci-app-asclash/src/cidr-intersect" && go build -tags listparser -o "$CLASH_DIR/lib/grouped-go/cidr-intersect" .)
CLASH_BIN="$CLASH_DIR/core"
SETTINGS_FILE="$CLASH_DIR/settings"
printf 'core\n' > "$CLASH_BIN"
printf 'mode: rule\n' > "$CLASH_DIR/config.yaml"
printf 'PROXY_MODE=redirect_tproxy\n' > "$SETTINGS_FILE"
. "$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-core-assets.sh"

offer() {
    receiver=$(mktemp -d "$CLASH_DIR/.core-apply.XXXXXX")
    core_asset_stage=$(mktemp -d "$CLASH_DIR/.core-stage.XXXXXX")
    cp "$CLASH_DIR/config.yaml" "$core_asset_stage/original.yaml"
    cp "$CLASH_DIR/config.yaml" "$core_asset_stage/config.yaml"
    cp "$SETTINGS_FILE" "$core_asset_stage/settings"
    printf '{}\n' > "$core_asset_stage/assets.json"
    mkdir -p "$core_asset_stage/.asclash-preload/rules"
    printf 'snapshot only\n' > "$core_asset_stage/.asclash-preload/rules/test.txt"
    core_assets_offer "$receiver" "$(core_assets_handoff_identity "$receiver")"
}

offer
test -z "$core_asset_stage"
ASCLASH_APPLY_ASSETS="$receiver"
core_assets_claim
test -z "${ASCLASH_APPLY_ASSETS:-}"
test -f "$core_asset_stage/.asclash-preload/rules/test.txt"
[ ! -d "$CLASH_DIR/.asclash-preload" ]
[ ! -d "$receiver/ready" ]
[ -d "$receiver/claimed" ]
ASCLASH_APPLY_ASSETS="$receiver"
if core_assets_claim; then exit 1; fi
core_assets_discard

offer
printf 'changed config\n' > "$CLASH_DIR/config.yaml"
ASCLASH_APPLY_ASSETS="$receiver"
if core_assets_claim; then exit 1; fi
[ -d "$receiver/ready" ]

offer
printf 'changed settings\n' > "$SETTINGS_FILE"
ASCLASH_APPLY_ASSETS="$receiver"
if core_assets_claim; then exit 1; fi

offer
printf 'replaced executable\n' > "$CLASH_BIN"
ASCLASH_APPLY_ASSETS="$receiver"
if core_assets_claim; then exit 1; fi

offer
mkdir "$work/outside"
ln -s "$receiver" "$CLASH_DIR/.core-apply.fake"
ASCLASH_APPLY_ASSETS="$CLASH_DIR/.core-apply.fake"
if core_assets_claim; then exit 1; fi
if core_assets_handoff_identity "$CLASH_DIR/.core-apply../.."; then exit 1; fi
chmod 755 "$receiver"
if core_assets_handoff_identity "$receiver"; then exit 1; fi

echo 'Only an unchanged, private and unclaimed asset snapshot can be reused.'

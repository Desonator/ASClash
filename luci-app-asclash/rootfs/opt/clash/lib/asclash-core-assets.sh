# Native Mihomo-family startup uses the same staged data for the configuration
# test and activation. The stage is on disk, alongside the managed cache.
core_assets_prepare() {
    local status=0
    core_asset_stage=$(mktemp -d "$CLASH_DIR/.core-stage.XXXXXX") || return 1
    if GOMAXPROCS=1 GOGC=25 "$CLASH_DIR/lib/grouped-go/cidr-intersect" core-assets prepare \
        "$CLASH_DIR" "$1" "$SETTINGS_FILE" "$core_asset_stage" &&
       "$CLASH_BIN" -d "$core_asset_stage" -f "$core_asset_stage/config.yaml" -t; then
        return 0
    else
        status=$?
        core_assets_discard
        return "$status"
    fi
}

core_assets_discard() {
    [ -n "${core_asset_stage:-}" ] || return 0
    rm -rf -- "$core_asset_stage"
    core_asset_stage=""
}

core_assets_finish() {
    [ -n "${core_asset_stage:-}" ] || return 0
    GOMAXPROCS=1 GOGC=25 "$CLASH_DIR/lib/grouped-go/cidr-intersect" core-assets "$1" \
        "$CLASH_DIR" "$core_asset_stage" || return 1
    core_assets_discard
}

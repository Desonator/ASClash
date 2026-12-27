# Native Mihomo-family startup uses the same staged data for the configuration
# test and activation. The stage is on disk, alongside the managed cache.
core_assets_prepare() {
    local status=0 operation=prepare
    [ "${2:-}" != check ] || operation=prepare-check
    core_asset_stage=$(mktemp -d "$CLASH_DIR/.core-stage.XXXXXX") || return 1
    if GOMAXPROCS=1 GOGC=25 "$CLASH_DIR/lib/grouped-go/cidr-intersect" core-assets "$operation" \
        "$CLASH_DIR" "$1" "$SETTINGS_FILE" "$core_asset_stage" &&
       core_assets_validate &&
       { [ "${2:-}" = check ] || core_assets_publish_geo; }; then
        return 0
    else
        status=$?
        core_assets_discard
        return "$status"
    fi
}

core_assets_validate() (
    local profile
    profile=$(GOMAXPROCS=1 GOGC=25 "$CLASH_DIR/lib/grouped-go/cidr-intersect" core-assets validation-memory \
        "$core_asset_stage") || exit 23
    if [ "$profile" = geo ]; then
        export GOMAXPROCS=1 GOGC=25
    fi
    exec "$CLASH_BIN" -d "$core_asset_stage" -f "$core_asset_stage/config.yaml" -t
)

core_assets_publish_geo() {
    GOMAXPROCS=1 GOGC=25 "$CLASH_DIR/lib/grouped-go/cidr-intersect" core-assets cache-validated \
        "$CLASH_DIR" "$core_asset_stage"
}

core_assets_discard() {
    [ -n "${core_asset_stage:-}" ] || return 0
    rm -rf -- "$core_asset_stage"
    core_asset_stage=""
}

# The user YAML stays in CLASH_DIR. Keep the effective file on tmpfs, and
# publish it by rename only after the core has validated the complete stage.
native_runtime=/tmp/clash/.native-runtime.yaml
native_runtime_replace() (
    umask 077
    tmp=$(mktemp "${native_runtime}.XXXXXX") || exit 1
    trap 'rm -f "$tmp"' EXIT
    [ ! -d "$native_runtime" ] && cat "$1" > "$tmp" &&
        mv -f "$tmp" "$native_runtime"
)

native_runtime_publish() {
    local stage="$1"
    if [ -e "$native_runtime" ]; then
        [ -f "$native_runtime" ] && [ ! -L "$native_runtime" ] || return 1
        cmp -s "$native_runtime" "$stage/config.yaml" && return 0
        cp "$native_runtime" "$stage/previous.yaml" || return 1
    else
        : > "$stage/no-runtime" || return 1
    fi
    native_runtime_replace "$stage/config.yaml"
}

native_runtime_rollback() {
    local stage="$1"
    [ -f "$stage/previous.yaml" ] || [ -f "$stage/no-runtime" ] || return 0
    cmp -s "$native_runtime" "$stage/config.yaml" || return 0
    if [ -f "$stage/previous.yaml" ]; then
        native_runtime_replace "$stage/previous.yaml"
    else
        rm -f "$native_runtime"
    fi
}

core_assets_finish() {
    [ -n "${core_asset_stage:-}" ] || return 0
    if [ "$1" = rollback ] && [ -f "$CLASH_DIR/lib/native-runtime" ]; then
        native_runtime_rollback "$core_asset_stage" || return 1
    fi
    GOMAXPROCS=1 GOGC=25 "$CLASH_DIR/lib/grouped-go/cidr-intersect" core-assets "$1" \
        "$CLASH_DIR" "$core_asset_stage" || return 1
    core_assets_discard
}


# Only an apply worker can supply a root-owned private directory under CLASH_DIR.
# It owns cleanup; init atomically claims just the validated snapshot once.
core_assets_handoff_identity() {
    local receiver="$1"
    shift
    GOMAXPROCS=1 GOGC=25 "$CLASH_DIR/lib/grouped-go/cidr-intersect" core-assets handoff-id \
        "$CLASH_DIR" "$receiver" "$CLASH_BIN" "$@"
}

core_assets_offer() {
    local receiver="$1" identity="$2"
    [ ! -e "$receiver/ready" ] && [ ! -L "$receiver/ready" ] || return 1
    [ -n "$identity" ] && [ "$(core_assets_handoff_identity "$receiver")" = "$identity" ] || return 1
    printf '%s\n' "$identity" > "$core_asset_stage/validated-core" || return 1
    mv "$core_asset_stage" "$receiver/ready" || return 1
    core_asset_stage=""
}

core_assets_claim() {
    local receiver="${ASCLASH_APPLY_ASSETS:-}" ready identity current_identity
    # Do not inherit the offered stage into a retry, rollback, or child core.
    unset ASCLASH_APPLY_ASSETS
    ready="$receiver/ready"
    current_identity=$(core_assets_handoff_identity "$receiver" ready) || return 1
    [ ! -e "$receiver/claimed" ] && [ ! -L "$receiver/claimed" ] || return 1
    [ -f "$ready/config.yaml" ] && [ -f "$ready/assets.json" ] || return 1
    identity=$(cat "$ready/validated-core") || return 1
    [ -n "$identity" ] && [ "$current_identity" = "$identity" ] || return 1
    cmp -s "$CLASH_DIR/config.yaml" "$ready/original.yaml" || return 1
    if [ -e "$SETTINGS_FILE" ]; then
        cmp -s "$SETTINGS_FILE" "$ready/settings" || return 1
    else
        [ -f "$ready/settings" ] && [ ! -s "$ready/settings" ] || return 1
    fi
    mv "$ready" "$receiver/claimed" || return 1
    core_asset_stage="$receiver/claimed"
}

core_assets_prepare_or_claim() {
    if [ -n "${ASCLASH_APPLY_ASSETS:-}" ]; then
        # Meow does not offer a native snapshot. If the installed core has
        # changed to native since validation, an empty offer must fail closed.
        core_assets_claim
        return $?
    fi
    core_assets_prepare "$1"
}

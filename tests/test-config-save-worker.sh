#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export work
mkdir -p "$work/bin"
mkdir -p "$work/lib/grouped-go"
sed -e "s@/opt/clash@$work@g" \
    -e "s@/tmp/luci-indexcache@$work/luci-indexcache@g" \
    -e "s@/tmp/asclash-config-save.status@$work/status@g" \
    -e "s@/var/run/asclash-config-source.flock@$work/source.flock@g" \
    -e "s@/var/run/asclash-rules.flock@$work/operation.flock@g" \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-config-save" > "$work/worker"
REAL_MV=$(command -v mv)
export REAL_MV
cat > "$work/bin/mv" <<'EOF'
#!/bin/sh
if [ "${FAIL_SETTINGS_RENAME:-false}" = true ] && [ "$3" = "$work/settings" ]; then
    exit 1
fi
exec "$REAL_MV" "$@"
EOF
chmod +x "$work/bin/mv"
export PATH="$work/bin:$PATH"

cat > "$work/bin/clash" <<'EOF'
#!/bin/sh
[ "$#" -eq 5 ] && [ "$1" = -d ] && [ "$2" = "$work" ] &&
    [ "$3" = -f ] && [ "$5" = -t ] || exit 2
printf '%s\n' core >> "$work/validation"
grep -Fq 'reject-core' "$4" && exit 7
exit 0
EOF
cat > "$work/lib/grouped-go/cidr-intersect" <<'EOF'
#!/bin/sh
if [ "$#" -eq 4 ] && [ "$1" = core-config-prepare ]; then
    printf '%s\n' native
    exit 0
fi
if [ "$1" = preview-fakeip-filter ]; then
    printf '%s\n' "$*"
    cat
    exit 0
fi
[ "$#" -eq 5 ] && [ "$1" = read-firewall-config ] &&
    [ -d "$2" ] && [ "$3" = "$work/settings" ] || exit 2
printf '%s\n' "$2" > "$work/snapshot"
printf '%s\n' firewall >> "$work/validation"
grep -Fq 'reject-firewall' && exit 9
exit 0
EOF
chmod +x "$work/bin/clash" "$work/lib/grouped-go/cidr-intersect"

preview="$work/config.yaml.tmp-fakeip-test"
printf '%s\n' 'rules: [MATCH,DIRECT]' > "$preview"
! sh "$work/worker" preview-fakeip-filter "$preview" rule true || exit 1
[ "$(sh "$work/worker" fakeip-assistant true)" = true ]
[ "$(sh "$work/worker" fakeip-capture-rest true)" = true ]
[ "$(sh "$work/worker" preview-fakeip-filter "$preview" rule true)" = "$(printf '%s\n' 'preview-fakeip-filter rule capture-rest' 'rules: [MATCH,DIRECT]')" ]
! sh "$work/worker" preview-fakeip-filter "$preview" whitelist true || exit 1
! sh "$work/worker" preview-fakeip-filter "$work/settings" rule false || exit 1
[ ! -e "$work/config.yaml" ]

candidate="$work/config.yaml.tmp-validate"
printf '%s\n' valid > "$candidate"
sh "$work/worker" validate-config "$candidate" core
[ "$(cat "$work/validation")" = core ]
sh "$work/worker" validate-config "$candidate" full
[ "$(tail -n 1 "$work/validation")" = firewall ]
[ ! -e "$(cat "$work/snapshot")" ]
[ ! -e "$work/config.yaml" ]

printf '%s\n' reject-core > "$candidate"
status=0
sh "$work/worker" validate-config "$candidate" full || status=$?
[ "$status" -eq 7 ]
[ "$(tail -n 1 "$work/validation")" = core ]
printf '%s\n' reject-firewall > "$candidate"
if sh "$work/worker" validate-config "$candidate" full; then exit 1; fi
[ ! -e "$(cat "$work/snapshot")" ]
ln -s "$candidate" "$work/config.yaml.tmp-symlink"
if sh "$work/worker" validate-config "$work/config.yaml.tmp-symlink" core; then exit 1; fi

snapshot() {
    local snapshot
    snapshot=$(sh "$work/worker" snapshot) || return 1
    settings_revision=${snapshot%%|*}
    config_revision=${snapshot#*|}
}

run_job() {
    local token="$1" expected="$2" i=0
    printf '%s\n' "${3:-new mode}" > "$work/settings.tmp-$token"
    printf 'new config\n' > "$work/config.yaml.tmp-$token"
    sh "$work/worker" save-pair "$token" "$work/settings.tmp-$token" "$work/config.yaml.tmp-$token" \
        "$settings_revision" "$config_revision" > /dev/null
    while ! grep -Fxq "$token|$expected" "$work/status" 2>/dev/null; do
        i=$((i + 1))
        if [ "$i" -gt 10 ]; then cat "$work/status"; return 1; fi
        sleep 1
    done
    flock "$work/operation.flock" true
    [ ! -e "$work/settings.tmp-$token" ] && [ ! -e "$work/config.yaml.tmp-$token" ]
}

printf 'old config\n' > "$work/config.yaml"
snapshot
[ "$settings_revision" = missing ]
run_job first-save done
grep -Fxq 'new config' "$work/config.yaml"
grep -Fxq 'new mode' "$work/settings"

printf 'old mode\n' > "$work/settings"
printf 'old config\n' > "$work/config.yaml"
snapshot
FAIL_SETTINGS_RENAME=true run_job failed-settings failed
grep -Fxq 'old config' "$work/config.yaml"
grep -Fxq 'old mode' "$work/settings"

printf 'newer config\n' > "$work/config.yaml"
run_job stale-config conflict
grep -Fxq 'newer config' "$work/config.yaml"
grep -Fxq 'old mode' "$work/settings"

snapshot
printf 'editor config\n' > "$work/config.yaml.tmp-editor"
new_revision=$(sh "$work/worker" commit-config "$work/config.yaml.tmp-editor" "$config_revision")
printf 'another config\n' > "$work/config.yaml"
printf 'older config\n' > "$work/config.yaml.tmp-rollback"
if sh "$work/worker" commit-config "$work/config.yaml.tmp-rollback" "$new_revision"; then exit 1; fi
grep -Fxq 'another config' "$work/config.yaml"

sed -e "s@/opt/clash@$work@g" \
    -e "s@/var/run/asclash-rules.flock@$work/operation.flock@g" \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-reload" > "$work/reload"
status=0
sh "$work/reload" "$new_revision" || status=$?
[ "$status" -eq 12 ]
snapshot
status=0
flock "$work/operation.flock" sh "$work/reload" "$config_revision" || status=$?
[ "$status" -eq 11 ]

cat > "$work/bin/jsonfilter" <<'EOF'
#!/bin/sh
sed -n 's/^{"mode":"\([^"]*\)"}$/\1/p' "$2"
EOF
chmod +x "$work/bin/jsonfilter"
printf '{"mode":"remote"}\n' > "$work/.config-source.json"
snapshot
run_job active-source source-active 'CONFIG_SOURCE_URL_ENABLED=false'
grep -Fxq 'old mode' "$work/settings"
grep -Fxq 'another config' "$work/config.yaml"
printf '{"mode":"manual"}\n' > "$work/.config-source.json"
run_job disable-source done 'CONFIG_SOURCE_URL_ENABLED=false'
grep -Fxq 'CONFIG_SOURCE_URL_ENABLED=false' "$work/settings"

[ "$(sh "$work/worker" diagnostics-tab)" = true ]
touch "$work/luci-indexcache.12345678.json"
[ "$(sh "$work/worker" diagnostics-tab false)" = false ]
[ -f "$work/.luci-diagnostics-disabled" ]
[ ! -e "$work/luci-indexcache.12345678.json" ]
[ "$(sh "$work/worker" diagnostics-tab)" = false ]
if sh "$work/worker" diagnostics-tab invalid; then exit 1; fi
[ "$(sh "$work/worker" diagnostics-tab true)" = true ]
[ ! -e "$work/.luci-diagnostics-disabled" ]
[ "$(sh "$work/worker" diagnostics-tab)" = true ]

snapshot
[ "$(sh "$work/worker" smart-weights true)" = true ]
grep -Fxq true "$work/.luci-smart-weights"
[ "$(sh "$work/worker" smart-weights false)" = false ]
grep -Fxq false "$work/.luci-smart-weights"
if sh "$work/worker" smart-weights invalid; then exit 1; fi
[ "$(sh "$work/worker" snapshot)" = "$settings_revision|$config_revision" ]

printf 'settings only\n' > "$work/settings.tmp-settings-only"
sh "$work/worker" save-pair settings-only "$work/settings.tmp-settings-only" - "$settings_revision" "$config_revision" > /dev/null
i=0
while ! grep -Fxq 'settings-only|done' "$work/status"; do
    i=$((i + 1))
    [ "$i" -le 10 ] || exit 1
    sleep 1
done
grep -Fxq 'settings only' "$work/settings"
[ "$(sha256sum < "$work/config.yaml" | cut -d ' ' -f 1)" = "$config_revision" ]
[ ! -e "$work/settings.tmp-settings-only" ]

snapshot
[ "$(sh "$work/worker" source-url-enabled true)" = true ]
printf '{"mode":"remote"}\n' > "$work/.config-source.json"
if sh "$work/worker" source-url-enabled false 2>"$work/error"; then exit 1; fi
grep -Fxq source-active "$work/error"
grep -Fxq true "$work/.config-source-url-enabled"
printf '{"mode":"manual"}\n' > "$work/.config-source.json"
if flock "$work/source.flock" sh "$work/worker" source-url-enabled false 2>"$work/error"; then exit 1; fi
grep -Fxq source-busy "$work/error"
[ "$(sh "$work/worker" source-url-enabled false)" = false ]
grep -Fxq false "$work/.config-source-url-enabled"
[ "$(sh "$work/worker" snapshot)" = "$settings_revision|$config_revision" ]

printf '%s\n' 'Settings pair rollback, first save and stale revision guards passed.'

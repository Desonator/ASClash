#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export work
mkdir -p "$work/bin"
mkdir -p "$work/lib/grouped-go"
cp "$root/luci-app-asclash/rootfs/opt/clash/lib/asclash-core-assets.sh" "$work/lib/"
cat >"$work/lib/asclash-dns-listener.sh" <<'SH'
asclash_dns_spec() {
    case "$1" in
        *.tmp-*) printf '%s' "${TEST_NEW_DNS-}" ;;
        *) printf '%s' "${TEST_OLD_DNS-}" ;;
    esac
}
asclash_dns_target() { [ -z "$1" ] || printf '127.0.0.1#%s' "${1##*|}"; }
asclash_dns_preflight() { [ "${TEST_DNS_CONFLICT:-false}" != true ] || return 21; }
SH
sed -e "s@/opt/clash@$work@g" \
    -e "s@/tmp/luci-indexcache@$work/luci-indexcache@g" \
    -e "s@/tmp/asclash-config-save.status@$work/status@g" \
    -e "s@/tmp/asclash-config-apply.last@$work/apply-last@g" \
    -e "s@/tmp/asclash-config-source.status@$work/source-status@g" \
    -e "s@/var/run/asclash-config-source.flock@$work/source.flock@g" \
    -e "s@/var/run/asclash-rules.flock@$work/operation.flock@g" \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-config-save" > "$work/worker"
REAL_MV=$(command -v mv)
sed -i "s@/etc/init.d/clash@$work/init-clash@g" "$work/worker"
export REAL_MV
cat > "$work/bin/mv" <<'EOF'
#!/bin/sh
if [ "${FAIL_SETTINGS_RENAME:-false}" = true ] && [ "$3" = "$work/settings" ]; then
    exit 1
fi
if [ "${FAIL_LINK_TARGET_RENAME:-false}" = true ] && [ "$3" = "$work/custom/user.yaml" ]; then
    exit 1
fi
exec "$REAL_MV" "$@"
EOF
chmod +x "$work/bin/mv"
cat > "$work/bin/logger" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$work/journal"
EOF
chmod +x "$work/bin/logger"
export PATH="$work/bin:$PATH"

cat > "$work/bin/clash" <<'EOF'
#!/bin/sh
[ "$#" -eq 5 ] && [ "$1" = -d ] && [ "${2%/*}" = "$work" ] &&
    [ "$3" = -f ] && [ "$5" = -t ] || exit 2
printf '%s\n' core >> "$work/validation"
grep -Fq 'reject-core' "$4" && exit 7
exit 0
EOF
cat > "$work/lib/grouped-go/cidr-intersect" <<'EOF'
#!/bin/sh
if [ "$1" = config-memory-check ]; then
    [ "${TEST_BIG_CONFIG_OOM:-false}" != true ]
    exit $?
fi
if [ "$#" -eq 4 ] && [ "$1" = core-config-prepare ]; then
    printf '%s\n' native
    exit 0
fi
if [ "$1" = prepare-native-config ]; then
    [ "$2" = "$4" ] || cp "$2" "$4"
    exit $?
fi
if [ "$1" = core-assets ] && [ "$2" = prepare-check ]; then
    cp "$4" "$6/config.yaml"
    exit $?
fi
if [ "$1" = core-assets ] && [ "$2" = validation-memory ]; then
    [ "${TEST_GEO_CONFIG_OOM:-false}" != true ]
    exit $?
fi
if [ "$1" = core-assets ] && [ "$2" = handoff-id ]; then
    test -d "$4" && echo test-core
    exit $?
fi
if [ "$1" = core-assets ] && [ "$2" = cache-validated ]; then
    printf '%s\n' publish >> "$work/cache-actions"
    exit 0
fi
if [ "$1" = core-assets ] && [ "$2" = check-live ]; then
    exit 0
fi
if [ "$1" = preview-fakeip-filter ]; then
    printf '%s\n' "$*"
    cat
    exit 0
fi
[ "$1" != direct-source-port-policy ] || exit 0
if [ "$1" = validate-direct-source-ports ]; then
    grep -q "DIRECT_SOURCE_PORTS=bad" "$2" && exit 1
    exit 0
fi
if [ "$1" = fake-ip-policy ]; then
    sed -n 's/^policy: //p'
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
status=0
TEST_GEO_CONFIG_OOM=true sh "$work/worker" validate-config "$candidate" core || status=$?
[ "$status" -eq 23 ]
[ "$(cat "$work/validation")" = core ]
sh "$work/worker" validate-config "$candidate" full
[ "$(tail -n 1 "$work/validation")" = firewall ]
[ ! -e "$(cat "$work/snapshot")" ]
[ ! -e "$work/config.yaml" ]
[ ! -e "$work/cache-actions" ]
preflight_rc=0
TEST_DNS_CONFLICT=true sh "$work/worker" validate-config "$candidate" full-apply || preflight_rc=$?
[ "$preflight_rc" -eq 21 ] && [ ! -e "$work/cache-actions" ]
sh "$work/worker" validate-config "$candidate" full-apply
grep -Fxq publish "$work/cache-actions"
rm "$work/cache-actions"

printf '%s\n' reject-core > "$candidate"
status=0
sh "$work/worker" validate-config "$candidate" full || status=$?
[ "$status" -eq 7 ]
[ "$(tail -n 1 "$work/validation")" = core ]
printf '%s\n' reject-firewall > "$candidate"
if sh "$work/worker" validate-config "$candidate" full-apply; then exit 1; fi
[ ! -e "$work/cache-actions" ]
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
    while ! grep -Fxq "$token|$expected" "$work/status-$token" 2>/dev/null; do
        i=$((i + 1))
        if [ "$i" -gt 10 ]; then cat "$work/status-$token"; return 1; fi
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
printf 'expired|done\n' > "$work/status-expired"
touch -t 200001010000 "$work/status-expired"
snapshot
run_job second-save done 'second mode'
grep -Fxq 'first-save|done' "$work/status-first-save"
grep -Fxq 'second-save|done' "$work/status-second-save"
grep -Fxq 'second mode' "$work/settings"
[ ! -e "$work/status-expired" ]

snapshot
run_job bad-exemption failed 'ENCRYPTED_DNS_EXEMPT_IPS=192.0.2.300'
grep -Fxq 'second mode' "$work/settings"
run_job bad-policy failed 'BLOCK_ENCRYPTED_DNS=invalid'
grep -Fxq 'second mode' "$work/settings"
run_job dns-allowed done 'BLOCK_ENCRYPTED_DNS=udp
ENCRYPTED_DNS_EXEMPT_IPS=192.0.2.4,192.0.2.5'
grep -Fxq 'BLOCK_ENCRYPTED_DNS=udp' "$work/settings"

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

mkdir "$work/custom"
mv "$work/config.yaml" "$work/custom/user.yaml"
chmod 640 "$work/custom/user.yaml"
ln -s custom/user.yaml "$work/config.yaml"
snapshot
printf 'linked editor config\n' > "$work/config.yaml.tmp-linked"
exec 6<"$work/custom/user.yaml"
if FAIL_LINK_TARGET_RENAME=true sh "$work/worker" commit-manual-config "$work/config.yaml.tmp-linked" "$config_revision"; then
    exit 1
fi
test "$(readlink "$work/config.yaml")" = custom/user.yaml
grep -Fxq 'another config' "$work/custom/user.yaml"
test -z "$(find "$work/custom" -name '.asclash-config.*' -print)"
linked_revision=$(sh "$work/worker" commit-manual-config "$work/config.yaml.tmp-linked" "$config_revision")
test "$(readlink "$work/config.yaml")" = custom/user.yaml
grep -Fxq 'linked editor config' "$work/config.yaml"
test "$(stat -c %a "$work/custom/user.yaml")" = 640
IFS= read -r previous_config <&6
exec 6<&-
test "$previous_config" = 'another config'
printf 'another config\n' > "$work/config.yaml.tmp-linked-rollback"
sh "$work/worker" commit-config "$work/config.yaml.tmp-linked-rollback" "$linked_revision" >/dev/null
test "$(readlink "$work/config.yaml")" = custom/user.yaml
grep -Fxq 'another config' "$work/custom/user.yaml"
snapshot
FAIL_LINK_TARGET_RENAME=true run_job linked-target-failure failed
FAIL_SETTINGS_RENAME=true run_job linked-settings-failure failed
test "$(readlink "$work/config.yaml")" = custom/user.yaml
grep -Fxq 'another config' "$work/custom/user.yaml"
grep -Fxq 'old mode' "$work/settings"
test "$(stat -c %a "$work/custom/user.yaml")" = 640
test -z "$(find "$work/custom" \( -name '.asclash-config.*' -o -name '.config-save.*' \) -print)"
run_job linked-pair done
test "$(readlink "$work/config.yaml")" = custom/user.yaml
grep -Fxq 'new config' "$work/custom/user.yaml"
grep -Fxq 'new mode' "$work/settings"
test "$(stat -c %a "$work/custom/user.yaml")" = 640
printf 'another config\n' > "$work/custom/user.yaml"
printf 'old mode\n' > "$work/settings"
rm "$work/config.yaml"
mv "$work/custom/user.yaml" "$work/config.yaml"

sed -e "s@/opt/clash@$work@g" \
    -e "s@/var/run/asclash-rules.flock@$work/operation.flock@g" \
    -e "s@/var/run/asclash-config-source.flock@$work/source.flock@g" \
    -e "s@/tmp/clash/.meow-runtime.yaml@$work/meow-runtime.yaml@g" \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-reload" > "$work/reload"
ln -s "$work/worker" "$work/bin/asclash-config-save"
chmod +x "$work/worker"
status=0
sh "$work/reload" "$new_revision" || status=$?
[ "$status" -eq 12 ]
grep -Eq '^[0-9]+\|reload\|validation\|failed\|$' "$work/apply-last"
cp "$work/apply-last" "$work/reload-last"
snapshot
status=0
flock "$work/operation.flock" sh "$work/reload" "$config_revision" || status=$?
[ "$status" -eq 11 ]
cmp "$work/reload-last" "$work/apply-last"

cat > "$work/bin/nft" <<'EOF'
#!/bin/sh
[ ! -e "$work/nft-fails" ] || exit 1
[ ! -e "$work/no-policy-comment" ] || exit 0
printf '\tcomment "asclash-fake-ip:%s"\n' "${TEST_LIVE_POLICY:-|}"
EOF
cat > "$work/bin/curl" <<'EOF'
#!/bin/sh
touch "$work/reload-request"
printf '\n204'
EOF
chmod +x "$work/bin/nft" "$work/bin/curl"
cat > "$work/lib/yaml-scalar.sh" <<'EOF'
yaml_scalar() { [ "$1" != external-controller ] || printf ':9090\n'; }
EOF
status=0
flock "$work/source.flock" sh "$work/reload" "$config_revision" > "$work/reload-reply" 2>&1 || status=$?
[ "$status" -eq 14 ]
[ ! -e "$work/reload-request" ]
[ "$(flock -n "$work/operation.flock" true; printf '%s' "$?")" = 0 ]
mv "$work/config.yaml" "$work/custom/first.yaml"
cp "$work/custom/first.yaml" "$work/custom/second.yaml"
ln -s custom/first.yaml "$work/config.yaml"
snapshot
rm "$work/config.yaml"
ln -s custom/second.yaml "$work/config.yaml"
test "$(sh "$work/worker" config-revision)" != "$config_revision"
cp "$work/settings" "$work/settings-before-retarget"
run_job retargeted-pair conflict
cmp "$work/settings-before-retarget" "$work/settings"
cmp "$work/custom/first.yaml" "$work/custom/second.yaml"
printf 'stale rollback\n' > "$work/config.yaml.tmp-stale-rollback"
status=0
sh "$work/worker" commit-config "$work/config.yaml.tmp-stale-rollback" "$config_revision" || status=$?
[ "$status" -eq 3 ]
cmp "$work/custom/first.yaml" "$work/custom/second.yaml"
printf 'retargeted editor config\n' > "$work/config.yaml.tmp-retargeted"
status=0
sh "$work/worker" commit-manual-config "$work/config.yaml.tmp-retargeted" "$config_revision" || status=$?
[ "$status" -eq 3 ]
cmp "$work/custom/first.yaml" "$work/custom/second.yaml"
status=0
sh "$work/reload" "$config_revision" || status=$?
[ "$status" -eq 12 ]
snapshot
updated_revision=$(sh "$work/worker" commit-manual-config "$work/config.yaml.tmp-retargeted" "$config_revision")
test "$(sh "$work/reload" "$updated_revision")" = "$(printf '\n204')"
# Simulate a direct disk edit while the active nftables policy still has the old range.
printf '%s\n' 'policy: 198.19.0.0/16|rule' > "$work/config.yaml"
cp "$work/config.yaml" "$work/config.yaml.tmp-live-policy"
rm -f "$work/reload-request"
for scenario in changed absent unreadable; do
    case "$scenario" in
        absent) touch "$work/no-policy-comment" ;;
        unreadable) rm "$work/no-policy-comment"; touch "$work/nft-fails" ;;
    esac
    status=0
    TEST_LIVE_POLICY='198.18.0.0/16|rule' sh "$work/worker" check-reload-policy "$work/config.yaml.tmp-live-policy" || status=$?
    [ "$status" -eq 3 ]
    status=0
    TEST_LIVE_POLICY='198.18.0.0/16|rule' sh "$work/reload" "$(sh "$work/worker" config-revision)" || status=$?
    [ "$status" -eq 13 ] && [ ! -e "$work/reload-request" ]
done
rm "$work/nft-fails"
(
    export TEST_LIVE_POLICY='198.19.0.0/16|rule'
    export TEST_OLD_DNS='127.0.0.1|127.0.0.1|7874'
    for TEST_NEW_DNS in '' '127.0.0.1|127.0.0.1|7875' '0.0.0.0|127.0.0.1|7874'; do
        export TEST_NEW_DNS
        status=0
        sh "$work/worker" check-reload-policy "$work/config.yaml.tmp-live-policy" || status=$?
        [ "$status" -eq 25 ] || exit 1
    done
    TEST_NEW_DNS=$TEST_OLD_DNS
    echo 'DNS_SERVER=127.0.0.1#7874' > "$work/.dns_backup"
    sh "$work/worker" check-reload-policy "$work/config.yaml.tmp-live-policy"
    echo 'DNS_SERVER=127.0.0.1#7875' > "$work/.dns_backup"
    status=0
    sh "$work/worker" verify-live-reload-policy || status=$?
    [ "$status" -eq 25 ] || exit 1
    rm "$work/.dns_backup"
)
TEST_LIVE_POLICY='198.19.0.0/16|rule' sh "$work/worker" check-reload-policy "$work/config.yaml.tmp-live-policy"
test "$(TEST_LIVE_POLICY='198.19.0.0/16|rule' sh "$work/reload" "$(sh "$work/worker" config-revision)")" = "$(printf '\n204')"
# Restore the ordinary fixture expectations for the existing stale-revision checks.
printf '%s\n' 'retargeted editor config' > "$work/config.yaml"
updated_revision=$(sh "$work/worker" config-revision)
printf 'another config\n' > "$work/config.yaml.tmp-retargeted-rollback"
test "$(sh "$work/worker" commit-config "$work/config.yaml.tmp-retargeted-rollback" "$updated_revision")" = "$config_revision"
cmp "$work/custom/first.yaml" "$work/custom/second.yaml"
test "$(readlink "$work/config.yaml")" = custom/second.yaml
rm "$work/config.yaml"
mv "$work/custom/first.yaml" "$work/config.yaml"

cat > "$work/bin/jsonfilter" <<'EOF'
#!/bin/sh
if [ "$1" = -s ]; then
    case "$4:$2" in
        '@:'\{*\}) printf '%s\n' "$2" ;;
        '@.clash.instances.*.running:'*'"running":true'*) printf '%s\n' true ;;
        *) exit 1 ;;
    esac
    exit
fi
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

touch "$work/lib/native-runtime"
run_job cached-settings conflict
[ "$(sh "$work/worker" snapshot)" = "$settings_revision|$config_revision" ]
printf 'settings only\n' > "$work/settings.tmp-settings-only"
sh "$work/worker" save-pair settings-only "$work/settings.tmp-settings-only" - "$settings_revision" "$config_revision" > /dev/null
i=0
while ! grep -Fxq 'settings-only|done' "$work/status-settings-only"; do
    i=$((i + 1))
    [ "$i" -le 10 ] || exit 1
    sleep 1
done
grep -Fxq 'settings only' "$work/settings"
[ "$(sha256sum < "$work/config.yaml" | cut -d ' ' -f 1)" = "$config_revision" ]
[ ! -e "$work/settings.tmp-settings-only" ]
rm -f "$work/lib/native-runtime"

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

printf '%s\n' 'slow|queued' > "$work/source-status-slow"
[ "$(flock "$work/source.flock" sh "$work/worker" source job-status slow)" = 'slow|queued' ]
[ "$(sh "$work/worker" source job-status slow)" = 'slow|unknown' ]
printf '%s\n' 'slow|queued|rolling-back' > "$work/source-status-slow"
[ "$(flock "$work/source.flock" sh "$work/worker" source job-status slow)" = 'slow|queued|rolling-back' ]
[ "$(sh "$work/worker" source job-status slow)" = 'slow|unknown|rolling-back' ]
[ "$(sh "$work/worker" source job-status missing)" = 'missing|unknown' ]
printf '%s\n' 'slow|done' > "$work/source-status-slow"
[ "$(flock "$work/source.flock" sh "$work/worker" source job-status slow)" = 'slow|done' ]

printf '%s\n' 'Settings pair rollback, first save and stale revision guards passed.'

cat > "$work/init-clash" <<'EOF'
#!/bin/sh
case "$1" in
    start|stop|enable|disable)
        [ ! -e /proc/self/fd/8 ] || exit 2
        if flock -n "$work/source.flock" true; then exit 2; fi
        if [ -n "${TEST_SERVICE_JOB_TOKEN:-}" ]; then
            grep -Fxq "$TEST_SERVICE_JOB_TOKEN|executing" "$work/status-$TEST_SERVICE_JOB_TOKEN" || exit 2
        fi
        printf '%s\n' "$1" >> "$work/service-actions"
        printf '%s\n' "${ASCLASH_RESTART_LIST_TOKEN:-}" > "$work/service-list-token"
        [ ! -f "$work/fail-$1" ] ;;
    restart)
        flock -n "$work/operation.flock" true || exit 1
        # Init runs without the inherited descriptor, while the worker owns the lock.
        [ ! -e /proc/self/fd/8 ] || exit 1
        if [ -f "$work/settings.tmp-source-during-restart" ]; then
            status=0
            sh "$work/worker" source start during-restart manual "$work/settings.tmp-source-during-restart" || status=$?
            printf '%s\n' "$status" > "$work/source-start-during-restart"
            [ "$status" -eq 75 ] || exit 1
        fi
        printf '%s\n' "${ASCLASH_RESTART_LIST_TOKEN:-}" > "$work/restart-list-token"
        if [ -f "$work/dns-start-fails" ]; then
            [ "$ASCLASH_SERVICE_JOB_STATUS" = "$work/status-dns-failure" ] || exit 2
            printf '%s\n' 'dns-failure|dns-checks' > "$ASCLASH_SERVICE_JOB_STATUS"
            exit 1
        fi
        [ ! -f "$work/restart-fails" ] ;;
    running)
        if [ -n "${TEST_SERVICE_JOB_TOKEN:-}" ]; then
            grep -Fxq "$TEST_SERVICE_JOB_TOKEN|verifying" "$work/status-$TEST_SERVICE_JOB_TOKEN" || exit 2
        fi
        exit 0 ;;
    *) exit 2 ;;
esac
EOF
chmod +x "$work/init-clash"
status=0
flock "$work/source.flock" sh "$work/worker" restart-service blocked-restart > "$work/restart-reply" 2>&1 || status=$?
[ "$status" -eq 75 ]
[ ! -e "$work/status-blocked-restart" ]
[ ! -e "$work/restart-list-token" ]

touch "$work/restart-fails"
[ "$(sh "$work/worker" restart-service first-restart)" = started ]
flock "$work/source.flock" true
grep -Fxq 'first-restart|failed' "$work/status-first-restart"
[ ! -s "$work/restart-list-token" ] || [ -z "$(cat "$work/restart-list-token")" ]
[ "$(sh "$work/worker" restart-service with-lists lists)" = started ]
flock "$work/source.flock" true
grep -Fxq 'with-lists' "$work/restart-list-token"
rm "$work/restart-fails"
: > "$work/settings.tmp-source-during-restart"
[ "$(sh "$work/worker" restart-service second-restart)" = started ]
flock "$work/source.flock" true
grep -Fxq 'second-restart|done' "$work/status-second-restart"
grep -Fxq 'first-restart|failed' "$work/status-first-restart"
[ "$(cat "$work/source-start-during-restart")" = 75 ]
[ ! -e "$work/source-status-during-restart" ]
[ -f "$work/settings.tmp-source-during-restart" ]
rm "$work/settings.tmp-source-during-restart"
touch "$work/dns-start-fails"
[ "$(sh "$work/worker" restart-service dns-failure lists)" = started ]
flock "$work/source.flock" true
grep -Fxq 'dns-failure|failed|dns-checks' "$work/status-dns-failure"
rm "$work/dns-start-fails"

cat > "$work/bin/ubus" <<'EOF'
#!/bin/sh
if [ -n "${TEST_SERVICE_JOB_TOKEN:-}" ]; then
    grep -Fxq "$TEST_SERVICE_JOB_TOKEN|verifying" "$work/status-$TEST_SERVICE_JOB_TOKEN" || exit 2
fi
if [ -f "$work/ubus-fails" ]; then exit 1; fi
if [ -f "$work/ubus-transient" ]; then
    rm "$work/ubus-transient"
    exit 1
fi
cat "$work/service-status"
EOF
cat > "$work/bin/sleep" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod +x "$work/bin/ubus" "$work/bin/sleep"

for action in start stop; do
    status=0
    flock "$work/source.flock" sh "$work/worker" service-state "$action" 2>"$work/error" || status=$?
    [ "$status" -eq 75 ]
done
[ ! -e "$work/service-actions" ]

printf '%s\n' '{"clash":{"instances":{"instance":{"running":true}}}}' > "$work/service-status"
touch "$work/fail-start"
if sh "$work/worker" service-state start; then exit 1; fi
grep -Fxq start "$work/service-actions"
[ "$(wc -l < "$work/service-actions")" -eq 1 ]
rm "$work/fail-start"
: > "$work/service-actions"
[ "$(sh "$work/worker" service-state start)" = running ]
printf '%s\n' start > "$work/expected"
cmp "$work/expected" "$work/service-actions"

: > "$work/service-actions"
touch "$work/ubus-fails"
status=0
sh "$work/worker" service-state stop >"$work/stop-result" || status=$?
[ "$status" -eq 1 ]
grep -Fxq unconfirmed "$work/stop-result"
printf '%s\n' stop > "$work/expected"
cmp "$work/expected" "$work/service-actions"

: > "$work/service-actions"
rm "$work/ubus-fails"
touch "$work/ubus-transient"
printf '%s\n' '{}' > "$work/service-status"
[ "$(sh "$work/worker" service-state stop)" = stopped ]
printf '%s\n' stop > "$work/expected"
cmp "$work/expected" "$work/service-actions"

status=0
flock "$work/source.flock" sh "$work/worker" service-job blocked-start start 2>"$work/error" || status=$?
[ "$status" -eq 75 ]
[ ! -e "$work/status-blocked-start" ]
if sh "$work/worker" service-job no-boot-change enable; then exit 1; fi
[ ! -e "$work/status-no-boot-change" ]

: > "$work/service-actions"
[ "$(TEST_SERVICE_JOB_TOKEN=manual-start sh "$work/worker" service-job manual-start start)" = started ]
flock "$work/source.flock" true
grep -Fxq 'manual-start|done' "$work/status-manual-start"
grep -Fxq manual-start "$work/service-list-token"
[ "$(TEST_SERVICE_JOB_TOKEN=manual-stop sh "$work/worker" service-job manual-stop stop)" = started ]
flock "$work/source.flock" true
grep -Fxq 'manual-stop|done' "$work/status-manual-stop"
[ -z "$(cat "$work/service-list-token")" ]
printf '%s\n' start stop > "$work/expected"
cmp "$work/expected" "$work/service-actions"

touch "$work/ubus-fails"
[ "$(sh "$work/worker" service-job unconfirmed-stop stop)" = started ]
flock "$work/source.flock" true
grep -Fxq 'unconfirmed-stop|failed|verifying' "$work/status-unconfirmed-stop"
rm "$work/ubus-fails"

# Exercise the real transaction with a mocked init/procd and sandboxed files.
cat > "$work/init-clash" <<'MOCK'
#!/bin/sh
[ ! -e /proc/self/fd/8 ] || exit 2
case "$1" in
    restart)
        if flock -n "$work/source.flock" true; then exit 2; fi
        if [ -n "${ASCLASH_RESTART_LIST_TOKEN:-}" ]; then
            [ -s "${ASCLASH_APPLY_ASSETS:?}/ready/config.yaml" ] || exit 2
            [ -f "$ASCLASH_APPLY_ASSETS/ready/validated-core" ] || exit 2
        else
            [ -z "${ASCLASH_APPLY_ASSETS:-}" ] || exit 2
        fi
        printf '%s:%s\n' "${ASCLASH_RESTART_LIST_TOKEN:-rollback}" "$(cat "$work/config.yaml")" >> "$work/apply-actions"
        if [ -f "$work/concurrent-change" ] && [ -n "${ASCLASH_RESTART_LIST_TOKEN:-}" ]; then
            printf '%s\n' external > "$work/config.yaml"
            exit 1
        fi
        if grep -Fxq broken "$work/config.yaml" || [ -f "$work/always-broken" ]; then
            printf '%s\n' '{}' > "$work/service-status"
            exit 1
        fi
        printf '%s\n' '{"clash":{"instances":{"instance":{"running":true}}}}' > "$work/service-status"
        ;;
    stop) printf '%s\n' '{}' > "$work/service-status" ;;
    recover_core) : ;;
    *) exit 2 ;;
esac
MOCK
chmod +x "$work/init-clash"
rm -f "$work/config.yaml" "$work/.config-source.json"
printf '%s\n' old > "$work/config.yaml"
printf '%s\n' '{"clash":{"instances":{"instance":{"running":true}}}}' > "$work/service-status"
stage="$work/config.yaml.tmp-apply"
apply_job() {
    printf '%s\n' "$2" > "$stage"
    [ "$(sh "$work/worker" apply-config-restart "$1" "$stage" "$3")" = started ]
    flock "$work/source.flock" true
    cat "$work/status-$1"
}
old=$(sh "$work/worker" config-revision)
memory_candidate="$work/config.yaml.tmp-memcheck"
awk 'BEGIN{for(i=0;i<27000;i++)print "# Large test config."}' >"$memory_candidate"
mem_status=0
TEST_BIG_CONFIG_OOM=true sh "$work/worker" validate-config "$memory_candidate" full || mem_status=$?
[ "$mem_status" -eq 23 ] && [ "$(sh "$work/worker" config-revision)" = "$old" ]
rm "$memory_candidate"
printf '%s\n' good > "$stage"
status=0
flock "$work/source.flock" sh "$work/worker" apply-config-restart blocked-apply "$stage" "$old" || status=$?
[ "$status" -eq 75 ] && [ "$(cat "$work/config.yaml")" = old ] && [ -f "$stage" ]
[ ! -e "$work/status-blocked-apply" ]
for action in commit-manual-config commit-settings save-pair; do
    status=0
    flock "$work/source.flock" sh "$work/worker" "$action" "$stage" "$old" || status=$?
    [ "$status" -eq 75 ]
done
[ "$(apply_job stale-edit good stale)" = 'stale-edit|conflict' ]
[ "$(apply_job invalid-edit reject-core "$old")" = 'invalid-edit|invalid' ]
grep -Eq '^[0-9]+\|restart\|core-checks\|invalid\|invalid-edit$' "$work/apply-last"
grep -Fxq -- '-p daemon.err -t asclash-config-save Configuration restart: invalid (stage=core-checks)' "$work/journal"
[ "$(TEST_GEO_CONFIG_OOM=true apply_job geo-memory good "$old")" = 'geo-memory|config-memory' ]
[ "$(cat "$work/config.yaml")" = old ]
[ ! -e "$work/apply-actions" ]
[ "$(apply_job apply-good good "$old")" = "apply-good|done|$(sh "$work/worker" config-revision)|none" ]
grep -Eq '^[0-9]+\|restart\|startup\|done\|apply-good$' "$work/apply-last"
grep -Fxq -- '-p daemon.info -t asclash-config-save Configuration restart: done (stage=startup)' "$work/journal"
[ "$(cat "$work/config.yaml")" = good ]
good=$(sh "$work/worker" config-revision)
[ "$(apply_job apply-broken broken "$good")" = 'apply-broken|rolled-back' ]
grep -Eq '^[0-9]+\|restart\|startup\|rolled-back\|apply-broken$' "$work/apply-last"
grep -Fxq -- '-p daemon.warning -t asclash-config-save Configuration restart: rolled-back (stage=startup)' "$work/journal"
[ "$(cat "$work/config.yaml")" = good ]
printf '%s\n' 'apply-good:good' 'apply-broken:broken' 'rollback:good' > "$work/expected"
cmp "$work/expected" "$work/apply-actions"
# A stopped core must remain stopped if the attempted start fails.
printf '%s\n' '{}' > "$work/service-status"
[ "$(apply_job apply-stopped broken "$good")" = 'apply-stopped|rolled-back' ]
[ "$(cat "$work/service-status")" = '{}' ]
# A successful disk rollback does not imply service recovery.
printf '%s\n' '{"clash":{"instances":{"instance":{"running":true}}}}' > "$work/service-status"
touch "$work/always-broken"
[ "$(apply_job apply-service-fails broken "$good")" = 'apply-service-fails|rollback-service-failed' ]
[ "$(cat "$work/config.yaml")" = good ]
rm "$work/always-broken"
# Do not overwrite an intervening edit, and keep the backup for recovery.
touch "$work/concurrent-change"
[ "$(apply_job apply-interrupted broken "$good")" = 'apply-interrupted|rollback-failed' ]
[ "$(cat "$work/config.yaml")" = external ]
[ "$(cat "$work"/config.yaml.tmp-rollback-*)" = good ]
rm "$work/concurrent-change" "$work/config.yaml"
printf '%s\n' linked-old > "$work/linked.yaml"
chmod 640 "$work/linked.yaml"
ln -s "$work/linked.yaml" "$work/config.yaml"
linked=$(sh "$work/worker" config-revision)
[ "$(apply_job apply-linked broken "$linked")" = 'apply-linked|rolled-back' ]
[ -L "$work/config.yaml" ] && [ "$(cat "$work/linked.yaml")" = linked-old ]
[ "$(stat -c %a "$work/linked.yaml")" = 640 ]
# Use the installed policy to decide whether the editor should wait on lists.
expected=$(sh "$work/worker" config-revision)
actual=$(TEST_LIVE_POLICY='198.18.0.1/16|' apply_job apply-general good "$expected")
[ "$actual" = "apply-general|done|$(sh "$work/worker" config-revision)|none" ]
expected=$(sh "$work/worker" config-revision)
actual=$(TEST_LIVE_POLICY='198.18.0.0/15|rule' apply_job apply-selective good "$expected")
[ "$actual" = "apply-selective|done|$(sh "$work/worker" config-revision)|selective" ]
touch "$work/nft-fails"
expected=$(sh "$work/worker" config-revision)
actual=$(apply_job apply-unreadable good "$expected")
[ "$actual" = "apply-unreadable|done|$(sh "$work/worker" config-revision)|unknown" ]
printf '%s\n' 'Atomic restart, rollback and source lock checks passed.'

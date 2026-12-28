#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
HELPER="$SCRIPT_DIR/../luci-app-asclash/rootfs/opt/clash/bin/asclash-update"
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT INT TERM

extract_function() {
	awk -v name="$1" '
		$0 ~ ("^" name "\\(.*\\) \\{") { active=1 }
		active && $0 ~ /^[A-Za-z_][A-Za-z0-9_]*\(\) \{/ && $0 !~ ("^" name "\\(.*\\) \\{") { exit }
		active { print }
	' "$HELPER"
}

cat > "$TEST_DIR/multi.json" <<'EOF'
{
  "tag_name": "v4.8.2.46",
  "assets": [
    { "browser_download_url": "https://github.com/Desonator/ASClash/releases/download/v4.8.2.46/luci-app-asclash_4.8.2.46_x86_64.ipk" },
    { "browser_download_url": "https://github.com/Desonator/ASClash/releases/download/v4.8.2.46/luci-app-asclash_4.8.2.46_all.ipk" },
    { "browser_download_url": "https://github.com/Desonator/ASClash/releases/download/v4.8.2.46/luci-app-asclash_4.8.2.46_aarch64_cortex-a53.ipk" },
    { "browser_download_url": "https://github.com/Desonator/ASClash/releases/download/v4.8.2.46/luci-app-asclash-4.8.2.46-r1_x86_64.apk" },
    { "browser_download_url": "https://github.com/Desonator/ASClash/releases/download/v4.8.2.46/luci-app-asclash-4.8.2.46-r1_aarch64_cortex-a53.apk" }
  ]
}
EOF
for caller in "$SCRIPT_DIR/../install-asclash.sh"; do
    awk '/^release_package_url\(\) \{/ { active=1 } active { print } active && /^\}$/ { exit }' \
        "$caller" > "$TEST_DIR/select"
    . "$TEST_DIR/select"
    json=$(cat "$TEST_DIR/multi.json")
    url=$(release_package_url "$json" ipk aarch64_cortex-a53 4.8.2.46)
    [ "${url##*/}" = luci-app-asclash_4.8.2.46_aarch64_cortex-a53.ipk ]
    [ -z "$(release_package_url "$json" ipk mipsel_24kc 4.8.2.46)" ]
    url=$(release_package_url "$json" apk aarch64_cortex-a53 4.8.2.46)
    [ "${url##*/}" = luci-app-asclash-4.8.2.46-r1_aarch64_cortex-a53.apk ]
    [ -z "$(release_package_url "$json" apk mipsel_24kc 4.8.2.46)" ]
    [ -z "$(release_package_url "$json" apk '' 4.8.2.46 || :)" ]
    [ -z "$(release_package_url "$json" apk aarch64_cortex-a53 4.8.2.47)" ]
    json=$(printf '%s' "$json" | tr '\n' ' ')
    [ "$(release_package_url "$json" apk aarch64_cortex-a53 4.8.2.46)" = "$url" ]
done

for arch in aarch64_cortex-a53 arm_cortex-a7_neon-vfpv4 mipsel_24kc x86_64; do
    for format in ipk apk; do
        asset="https://github.com/Desonator/ASClash/releases/download/v4.8.6.0/luci-app-asclash_4.8.6.0-r1_$arch.$format"
        json=$(printf '{"browser_download_url": "%s"}\n' "$asset")
        [ "$(release_package_url "$json" "$format" "$arch" 4.8.6.0)" = "$asset" ]
    done
done

printf '%s\n' aarch64_cortex-a53 > "$TEST_DIR/apk-arch"
apk() { [ "$*" = '--print-arch' ] && printf '%s\n' aarch64; }
for caller in "$HELPER" "$SCRIPT_DIR/../install-asclash.sh"; do
    awk '/^apk_accepts_arch\(\) \{/ { active=1 } active { print } active && /^\}$/ { exit }' "$caller" |
        sed "s@/etc/apk/arch@$TEST_DIR/apk-arch@g" > "$TEST_DIR/arch-check"
    . "$TEST_DIR/arch-check"
    apk_accepts_arch aarch64_cortex-a53
    if apk_accepts_arch aarch64; then exit 1; fi
done
rm "$TEST_DIR/apk-arch"
apk_accepts_arch aarch64
if apk_accepts_arch aarch64_cortex-a53; then exit 1; fi

extract_function package_install_confirmed > "$TEST_DIR/confirm"
. "$TEST_DIR/confirm"
opkg() { printf 'Package: luci-app-asclash\nVersion: %s\nStatus: %s\n' "$test_version" "$test_status"; }
apk() {
    [ "$*" = 'list --installed --manifest luci-app-asclash' ] || return 1
    printf 'luci-app-asclash %s\n' "$test_version"
}
test_version=4.8.6.0-r1
test_status='install ok installed'
ipk='https://github.com/Desonator/ASClash/releases/download/v4.8.6.0/luci-app-asclash_4.8.6.0-r1_aarch64_cortex-a53.ipk'
apk_url="${ipk%.ipk}.apk"
package_install_confirmed ipk "$ipk"
package_install_confirmed apk "$apk_url"
package_install_confirmed ipk 'https://github.com/Desonator/ASClash/releases/download/v4.8.6.0/luci-app-asclash_4.8.6.0_aarch64_cortex-a53.ipk'
test_status='install ok unpacked'
if package_install_confirmed ipk "$ipk"; then exit 1; fi
test_status='install ok installed'
test_version=4.8.6.0-r2
if package_install_confirmed ipk "$ipk" || package_install_confirmed apk "$apk_url"; then exit 1; fi
test_version=4.8.5.0-r1
if package_install_confirmed ipk "$ipk" || package_install_confirmed apk "$apk_url"; then exit 1; fi
test_version=4.8.6.4_rc1-r1
package_install_confirmed apk 'https://example.test/luci-app-asclash-4.8.6.4_rc1-r1_aarch64_cortex-a53.apk'
if package_install_confirmed apk 'https://example.test/luci-app-asclash-4.8.6.4-r1_aarch64_cortex-a53.apk'; then exit 1; fi

printf '%s\n' 'ASClash package release selection and installed version confirmation tests passed.'

# Exercise the real asynchronous entry point with an isolated package manager.
mkdir -p "$TEST_DIR/bin" "$TEST_DIR/legacy.lock"
printf '%s\n' "DISTRIB_ARCH='aarch64_cortex-a53'" > "$TEST_DIR/release"
printf '%s\n' aarch64_cortex-a53 > "$TEST_DIR/architectures"
mkdir -p "$TEST_DIR/clash/bin"
echo "mode: rule" > "$TEST_DIR/clash/config.yaml"
sed -e "s|^CLASH_DIR=/opt/clash|CLASH_DIR=$TEST_DIR/clash|" \
    -e "s|/var/run/asclash-package-update.flock|$TEST_DIR/update.flock|g" \
    -e "s|/tmp/asclash-update.lock|$TEST_DIR/legacy.lock|g" \
    -e "s|/tmp/asclash-update.status|$TEST_DIR/update.status|g" \
    -e "s|/tmp/asclash-update-install.log|$TEST_DIR/install.log|g" \
    -e "s|/tmp/luci-app-asclash-update\.|$TEST_DIR/file.|g" \
    -e "s|/etc/openwrt_release|$TEST_DIR/release|g" \
    -e "s|/etc/apk/arch|$TEST_DIR/architectures|g" "$HELPER" > "$TEST_DIR/worker"
export TEST_DIR
# The worker fixture models a disabled, stopped service.
sed -i -e "s|^INIT=.*|INIT=$TEST_DIR/bin/init|" -e '/^service_pid() {/,/^}/c service_pid() { echo stopped; }' "$TEST_DIR/worker"
printf '#!/bin/sh\nexit 1\n' > "$TEST_DIR/bin/init"
if ! command -v jsonfilter >/dev/null 2>&1; then
    cat > "$TEST_DIR/bin/jsonfilter" <<'STUB'
#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
const input = args.includes('-s') ? args[args.indexOf('-s') + 1] : fs.readFileSync(0, 'utf8');
const expr = args[args.indexOf('-e') + 1];
const json = JSON.parse(input);
if (expr === '@.assets[*]') {
    for (const asset of json.assets || []) process.stdout.write(JSON.stringify(asset) + '\n');
} else if (Object.hasOwn(json, expr.slice(2)) && json[expr.slice(2)] != null) {
    process.stdout.write(String(json[expr.slice(2)]) + '\n');
}
STUB
fi
printf 'package\n' > "$TEST_DIR/original.apk"
digest=$(sha256sum "$TEST_DIR/original.apk")
node - "$TEST_DIR" "${digest%% *}" <<'FIXTURES'
const fs = require('node:fs');
const [dir, digest] = process.argv.slice(2);
const release = version => {
    const tag = 'v' + version;
    const prefix = 'https://github.com/Desonator/ASClash/releases/download/' + tag;
    return { tag_name: tag, draft: false, prerelease: false, assets: [
        { browser_download_url: prefix + '/luci-app-asclash-' + version + '-r1_x86_64.apk', digest: 'sha256:' + '0'.repeat(64) },
        { browser_download_url: prefix + '/luci-app-asclash-' + version + '-r1_aarch64_cortex-a53.apk', digest: 'sha256:' + digest }
    ] };
};
const pinned = release('4.8.2.46');
const latest = release('4.8.2.47');
const invalidDigest = value => ({ ...pinned, assets: [pinned.assets[0], { ...pinned.assets[1], digest: value }] });
const fixtures = {
    pinned, latest,
    missing: invalidDigest(null), invalid: invalidDigest('sha256:1234'),
    ambiguous: { ...pinned, assets: [...pinned.assets, pinned.assets[1]] },
    wrong_arch: { ...pinned, assets: pinned.assets.slice(0, 1) },
    prerelease: { ...pinned, prerelease: true },
    draft: { ...pinned, draft: true }
};
for (const [name, value] of Object.entries(fixtures))
    fs.writeFileSync(dir + '/' + name + '.json', JSON.stringify(value, null, 2));
FIXTURES
printf '%s\n' pinned > "$TEST_DIR/tag-response"
cat > "$TEST_DIR/bin/curl" <<'STUB'
#!/bin/sh
case "$*" in
    *'/releases/latest') cat "$TEST_DIR/latest.json" ;;
    *'/releases/tags/v4.8.2.46') cat "$TEST_DIR/$(cat "$TEST_DIR/tag-response").json" ;;
    *'/download/v4.8.2.46/luci-app-asclash-4.8.2.46-r1_aarch64_cortex-a53.apk '*)
        for arg do output=$arg; done
        printf '%s\n' downloaded >> "$TEST_DIR/downloads"
        if [ -f "$TEST_DIR/tamper" ]; then printf 'different content\n' > "$output"
        else cp "$TEST_DIR/original.apk" "$output"; fi
        ;;
    *) exit 95 ;;
esac
STUB
cat > "$TEST_DIR/bin/apk" <<'STUB'
#!/bin/sh
case "$1" in
    add)
        [ ! -e "/proc/$$/fd/9" ] || exit 91
        [ -f "$3" ] || exit 92
        case "${4:-}" in
            --simulate)
                [ "$5 $6 $7" = "--no-network --repositories-file /dev/null" ] || exit 93
                [ ! -f "$TEST_DIR/need-deps" ]; exit $? ;;
            --no-network)
                [ "$5 $6" = "--repositories-file /dev/null" ] || exit 94
                echo local >> "$TEST_DIR/paths" ;;
            "") echo repo >> "$TEST_DIR/paths" ;;
            *) exit 96 ;;
        esac
        printf '%s\n' add >> "$TEST_DIR/installs"
        if [ -f "$TEST_DIR/fail" ]; then
            printf '%s\n' 'Package manager detail 1' 'Package manager detail 2'
            exit 7
        fi
        if [ -f "$TEST_DIR/hold" ]; then sleep 1; fi
        ;;
    list) printf '%s\n' 'luci-app-asclash 4.8.2.46-r1' ;;
    *) exit 2 ;;
esac
STUB
printf '%s\n' '#!/bin/sh' 'printf "%s\n" "$*" >> "$TEST_DIR/journal"' > "$TEST_DIR/bin/logger"
chmod +x "$TEST_DIR/bin/"*
PATH="$TEST_DIR/bin:$PATH"
export PATH
# Exercise the standalone installer with the same JSON parser as the updater.
(
    sed -n -e '/^ASCLASH_API=/p' -e '/^ASCLASH_LAST_GO=/p' -e '/^ASCLASH_CHANNEL=/p' \
        -e '/^release_package_url() {/,/^}/p' -e '/^fetch_asclash_release() {/,/^}/p' \
        "$SCRIPT_DIR/../install-asclash.sh" > "$TEST_DIR/installer"
    . "$TEST_DIR/installer"
    B= N=
    info() { :; }
    die() { exit 1; }
    curl() {
        for arg do endpoint=$arg; done
        [ "$endpoint" = "https://api.github.com/repos/Desonator/ASClash/releases/$expected" ] || return 1
        printf '{"tag_name":"v%s","draft":false,"prerelease":%s,"assets":[{"browser_download_url":"https://github.com/Desonator/ASClash/releases/download/v%s/luci-app-asclash_%s-r1_%s.%s"}]}\n' \
            "$version" "$preview" "$version" "$version" "$asset_arch" "$ext"
    }
    for PKG_MGR in apk opkg; do
        ext=apk; [ "$PKG_MGR" = apk ] || ext=ipk
        for ARCH_PKG in mipsel_24kc aarch64_cortex-a53 arm_cortex-a7_neon-vfpv4 x86_64; do
            expected=latest version=4.10.0.0 preview=false asset_arch=$ARCH_PKG
            if [ "$ASCLASH_CHANNEL" = legacy ] || [ "$ARCH_PKG" = mipsel_24kc ]; then
                expected=tags/v4.9.1.5 version=4.9.1.5
                if (version=4.10.0.0; fetch_asclash_release); then exit 1; fi
                if (curl() { return 22; }; fetch_asclash_release); then exit 1; fi
            else
                (version=4.9.1.2; fetch_asclash_release; [ "$ASCLASH_VER" = 4.9.1.2 ])
            fi
            fetch_asclash_release
            [ "$ASCLASH_VER" = "$version" ]
            if (asset_arch=all; fetch_asclash_release); then exit 1; fi
            if (preview=true; fetch_asclash_release); then exit 1; fi
        done
    done
)
wait_for_status() {
    for attempt in 1 2 3 4 5; do
        if grep -Fqx "$1|4.8.2.46" "$TEST_DIR/update.status" 2>/dev/null &&
            flock -n "$TEST_DIR/update.flock" true; then return 0; fi
        sleep 1
    done
    cat "$TEST_DIR/update.status" "$TEST_DIR/install.log" >&2
    return 1
}
if sh "$TEST_DIR/worker" start || sh "$TEST_DIR/worker" start '4.8.2.46_rc1' ||
   sh "$TEST_DIR/worker" start '4.8.2.46/other'; then exit 1; fi
[ "$(sh "$TEST_DIR/worker" check)" = 4.8.2.47 ]
for spec in mipsel_24kc:4 mips_24kc:3; do
    printf "DISTRIB_ARCH='%s'\\n" "${spec%:*}" > "$TEST_DIR/release"
    for cmd in check 'start 4.10.0.0'; do
        rc=0
        sh "$TEST_DIR/worker" $cmd || rc=$?
        [ "$rc" = "${spec#*:}" ]
    done
done
[ ! -e "$TEST_DIR/installs" ]
printf "%s\\n" "DISTRIB_ARCH='aarch64_cortex-a53'" > "$TEST_DIR/release"
: > "$TEST_DIR/downloads"
ln -s /dev/null "$TEST_DIR/clash/settings"
sh "$TEST_DIR/worker" start 4.8.2.46 >/dev/null
wait_for_status backup-failed
[ ! -e "$TEST_DIR/installs" ]
rm "$TEST_DIR/clash/settings"
touch "$TEST_DIR/clash/bin/clash"
chmod +x "$TEST_DIR/clash/bin/clash"
cat > "$TEST_DIR/clash/bin/asclash-config-save" <<'CHECK'
#!/bin/sh
[ "$1" = validate-config ] && [ "$3" = full ] || exit 2
echo changed > "$2"
exit 1
CHECK
chmod +x "$TEST_DIR/clash/bin/asclash-config-save"
sh "$TEST_DIR/worker" start 4.8.2.46 >/dev/null
wait_for_status config-failed
grep -qx 'mode: rule' "$TEST_DIR/clash/config.yaml"
[ ! -e "$TEST_DIR/installs" ]
rm "$TEST_DIR/clash/bin/clash"
: > "$TEST_DIR/journal"
: > "$TEST_DIR/downloads"
: > "$TEST_DIR/hold"
[ "$(sh "$TEST_DIR/worker" start 4.8.2.46)" = started ]
[ "$(sh "$TEST_DIR/worker" start 4.8.2.46)" = running ]
case "$(sh "$TEST_DIR/worker" status)" in
    'queued|4.8.2.46'|'downloading|4.8.2.46'|'verifying|4.8.2.46'|'saving|4.8.2.46'|'preflight|4.8.2.46'|'preparing-return|4.8.2.46'|'installing|4.8.2.46'|'checking|4.8.2.46'|'done|4.8.2.46') ;;
    *) exit 1 ;;
esac
wait_for_status done
[ "$(wc -l < "$TEST_DIR/installs")" -eq 1 ]
: > "$TEST_DIR/fail"
[ "$(sh "$TEST_DIR/worker" start 4.8.2.46)" = started ]
wait_for_status failed
grep -Fxq -- "-p daemon.err -t asclash-update ASClash 4.8.2.46 installation failed (apk exit 7); see $TEST_DIR/install.log" "$TEST_DIR/journal"
[ "$(grep -c 'daemon.err' "$TEST_DIR/journal")" -eq 1 ]
[ "$(grep -c '^Package manager detail' "$TEST_DIR/install.log")" -eq 2 ]
if grep -q 'Package manager detail' "$TEST_DIR/journal"; then exit 1; fi
rm "$TEST_DIR/fail"
[ "$(cat "$TEST_DIR/paths")" = "$(printf 'local\nlocal')" ]
touch "$TEST_DIR/need-deps"
[ "$(sh "$TEST_DIR/worker" start 4.8.2.46)" = started ]
wait_for_status done
[ "$(wc -l < "$TEST_DIR/installs")" -eq 3 ]
[ "$(tail -1 "$TEST_DIR/paths")" = repo ]
for metadata in latest missing invalid ambiguous wrong_arch draft prerelease; do
    printf '%s\n' "$metadata" > "$TEST_DIR/tag-response"
    [ "$(sh "$TEST_DIR/worker" start 4.8.2.46)" = started ]
    wait_for_status failed
done
[ "$(wc -l < "$TEST_DIR/downloads")" -eq 3 ]
printf '%s\n' pinned > "$TEST_DIR/tag-response"
: > "$TEST_DIR/tamper"
[ "$(sh "$TEST_DIR/worker" start 4.8.2.46)" = started ]
wait_for_status integrity-failed
[ "$(wc -l < "$TEST_DIR/installs")" -eq 3 ]
rm "$TEST_DIR/tamper"

for phase in queued downloading verifying saving preflight installing checking preparing-return rolling-back; do
    printf '%s|4.8.2.46\n' "$phase" > "$TEST_DIR/update.status"
    [ "$(sh "$TEST_DIR/worker" status)" = 'interrupted|4.8.2.46' ]
    grep -Fxq 'interrupted|4.8.2.46' "$TEST_DIR/update.status"
done
[ "$(sh "$TEST_DIR/worker" start 4.8.2.46)" = started ]
wait_for_status done
[ "$(wc -l < "$TEST_DIR/installs")" -eq 4 ]
for directory in "$TEST_DIR"/file.*; do [ ! -e "$directory" ]; done
printf '%s\n' 'Updater locking, retry and package cleanup passed.'

# No unconditional restart. A listener failure or a changed PID cannot pass.
(
    eval "$(sed -n '/^verify_service() {/,/^}/p' "$HELPER")"
    old_enabled=disable
    enabled_state() { echo disable; }
    old_pid=123
    service_pid() { echo 123; }
    CLASH_DIR="$TEST_DIR/clash"
    sleep() { :; }
    printf '#!/bin/sh\nexit 1\n' > "$CLASH_DIR/bin/clash-rules"
    chmod +x "$CLASH_DIR/bin/clash-rules"
    if verify_service; then exit 1; fi
    printf '#!/bin/sh\nexit 0\n' > "$CLASH_DIR/bin/clash-rules"
    verify_service
    old_pid=stopped
    service_pid() { echo stopped; }
    verify_service
    INIT="$TEST_DIR/async-stop"
    printf '#!/bin/sh\ntouch "$TEST_DIR/stop-request"\n' > "$INIT"
    chmod +x "$INIT"
    service_pid() {
        if [ -f "$TEST_DIR/reaped" ]; then echo stopped; else echo 123; fi
    }
    sleep() { [ -e "$TEST_DIR/stop-request" ] && touch "$TEST_DIR/reaped"; }
    verify_service
    [ -f "$TEST_DIR/reaped" ]
)

# A corrupt rollback package must never reach the package manager.
(
    eval "$(sed -n '/^restore_state() {/,/^run_update() {/p' "$HELPER" | sed '$d')"
    package_dir=$TEST_DIR/recovery
    CLASH_DIR=$TEST_DIR/clash
    USER_FILES=config.yaml
    mkdir -p "$package_dir/state"
    cp "$CLASH_DIR/config.yaml" "$package_dir/state/"
    echo broken > "$CLASH_DIR/config.yaml"
    return_file=$TEST_DIR/original.apk
    return_url=old
    format=ipk
    package_install_confirmed() { [ -f "$TEST_DIR/restored" ]; }
    opkg() { [ "$*" = "--force-downgrade install $return_file" ] && touch "$TEST_DIR/restored"; }
    state_matches() { cmp -s "$CLASH_DIR/config.yaml" "$package_dir/state/config.yaml"; }
    confirm_runtime() { state_matches; }
    return_digest=invalid
    if rollback; then exit 1; fi
    [ ! -f "$TEST_DIR/restored" ]
    return_digest=$(sha256sum "$return_file" | cut -d' ' -f1)
    rollback
    state_matches
)

# Drive an actual version change through the asynchronous worker. The package
# manager drops settings after replacing the package, as in the OpenWrt lab.
sed 's/4\.8\.2\.46/4.8.2.45/g' "$TEST_DIR/pinned.json" > "$TEST_DIR/previous.json"
cat > "$TEST_DIR/bin/curl" <<'STUB'
#!/bin/sh
case "$*" in
    *'/tags/v4.8.2.46') cat "$TEST_DIR/pinned.json" ;;
    *'/tags/v4.8.2.45') cat "$TEST_DIR/previous.json" ;;
    *'/download/'*)
        for output do :; done
        cp "$TEST_DIR/original.apk" "$output"
        case "$output" in
            */previous.apk) if [ -f "$TEST_DIR/bad-return" ]; then echo broken >> "$output"; fi ;;
        esac ;;
    *) exit 95 ;;
esac
STUB
cat > "$TEST_DIR/bin/apk" <<'STUB'
#!/bin/sh
case "$1" in
    list) echo "luci-app-asclash $(cat "$TEST_DIR/version")-r1" ;;
    add)
        [ ! -e "/proc/$$/fd/9" ] || exit 91
        case "$*" in
            *--simulate*) exit 0 ;;
            *"--no-network --repositories-file /dev/null "*/previous.apk)
                [ ! -f "$TEST_DIR/reject-return" ] || exit 97
                echo 4.8.2.45 > "$TEST_DIR/version" ;;
            *luci-app-asclash.apk*)
                echo 4.8.2.46 > "$TEST_DIR/version"
                rm -f "$TEST_DIR/clash/settings" ;;
            *) exit 96 ;;
        esac ;;
    *) exit 98 ;;
esac
STUB
echo 4.8.2.45 > "$TEST_DIR/version"
echo PROXY_MODE=redirect_tproxy > "$TEST_DIR/clash/settings"
touch "$TEST_DIR/bad-return"
sh "$TEST_DIR/worker" start 4.8.2.46 >/dev/null
wait_for_status return-unavailable
grep -qx 4.8.2.45 "$TEST_DIR/version"
rm "$TEST_DIR/bad-return"
sh "$TEST_DIR/worker" start 4.8.2.46 >/dev/null
wait_for_status rolled-back
grep -qx 4.8.2.45 "$TEST_DIR/version"
grep -qx PROXY_MODE=redirect_tproxy "$TEST_DIR/clash/settings"
for directory in "$TEST_DIR"/file.*; do [ ! -e "$directory" ]; done
touch "$TEST_DIR/reject-return"
sh "$TEST_DIR/worker" start 4.8.2.46 >/dev/null
wait_for_status rollback-failed
grep -qx PROXY_MODE=redirect_tproxy "$TEST_DIR"/file.*/state/settings
grep -q 'private backup retained' "$TEST_DIR/journal"
printf '%s\n' 'Rollback checksum, previous version, settings and rescue copy passed.'

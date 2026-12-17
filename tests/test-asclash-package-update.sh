#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
HELPER="$SCRIPT_DIR/../luci-app-asclash/rootfs/opt/clash/bin/asclash-update"
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT INT TERM

if grep -Fq '/etc/init.d/clash' "$HELPER"; then
	echo 'ASClash package updater must not restart the Mihomo service' >&2
	exit 1
fi

extract_function() {
	awk -v name="$1" '
		$0 ~ ("^" name "\\(.*\\) \\{") { active=1 }
		active && $0 ~ /^[A-Za-z_][A-Za-z0-9_]*\(\) \{/ && $0 !~ ("^" name "\\(.*\\) \\{") { exit }
		active { print }
	' "$HELPER"
}

{
	printf '%s\n' '#!/bin/sh'
	extract_function release_version
	extract_function release_package_url
	cat <<'EOF'
json=$(cat "$1")
version=$(release_version "$json")
format=${2:-ipk}
url=$(release_package_url "$json" "$format" aarch64_cortex-a53 "$version")
printf '%s|%s\n' "$version" "$url"
EOF
} > "$TEST_DIR/test.sh"
chmod +x "$TEST_DIR/test.sh"

cat > "$TEST_DIR/release.json" <<'EOF'
{
  "tag_name": "v4.8.2.46",
  "assets": [
    { "name": "mihomo-linux-arm64-v1.19.34.gz", "browser_download_url": "https://github.com/Desonator/ASClash/releases/download/v4.8.2.46/mihomo.gz" },
    { "name": "luci-app-asclash_4.8.2.46_all.ipk", "browser_download_url": "https://github.com/Desonator/ASClash/releases/download/v4.8.2.46/luci-app-asclash_4.8.2.46_all.ipk" },
    { "name": "luci-app-asclash-4.8.2.46-r1.apk", "browser_download_url": "https://github.com/Desonator/ASClash/releases/download/v4.8.2.46/luci-app-asclash-4.8.2.46-r1.apk" }
  ]
}
EOF

actual=$(sh "$TEST_DIR/test.sh" "$TEST_DIR/release.json" ipk)
expected='4.8.2.46|'
[ "$actual" = "$expected" ] || { printf 'Wrong IPK release selected: %s\n' "$actual" >&2; exit 1; }

actual=$(sh "$TEST_DIR/test.sh" "$TEST_DIR/release.json" apk)
expected='4.8.2.46|'
[ "$actual" = "$expected" ] || { printf 'Wrong APK release selected: %s\n' "$actual" >&2; exit 1; }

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
for caller in "$HELPER" "$SCRIPT_DIR/../install-asclash.sh"; do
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
sed -e "s|/var/run/asclash-package-update.flock|$TEST_DIR/update.flock|g" \
    -e "s|/tmp/asclash-update.lock|$TEST_DIR/legacy.lock|g" \
    -e "s|/tmp/asclash-update.status|$TEST_DIR/update.status|g" \
    -e "s|/tmp/asclash-update-install.log|$TEST_DIR/install.log|g" \
    -e "s|/tmp/luci-app-asclash-update\.|$TEST_DIR/file.|g" \
    -e "s|/etc/openwrt_release|$TEST_DIR/release|g" \
    -e "s|/etc/apk/arch|$TEST_DIR/architectures|g" "$HELPER" > "$TEST_DIR/worker"
export TEST_DIR
cat > "$TEST_DIR/bin/curl" <<'STUB'
#!/bin/sh
case "$*" in
    *api.github.com*) cat "$TEST_DIR/multi.json" ;;
    *) for arg do output=$arg; done; printf 'package\n' > "$output" ;;
esac
STUB
cat > "$TEST_DIR/bin/apk" <<'STUB'
#!/bin/sh
case "$1" in
    add)
        [ ! -e "/proc/$$/fd/9" ] || exit 91
        [ -f "$3" ] || exit 92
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
wait_for_status() {
    for attempt in 1 2 3 4 5; do
        if grep -Fqx "$1|4.8.2.46" "$TEST_DIR/update.status" 2>/dev/null &&
            flock -n "$TEST_DIR/update.flock" true; then return 0; fi
        sleep 1
    done
    cat "$TEST_DIR/update.status" "$TEST_DIR/install.log" >&2
    return 1
}
: > "$TEST_DIR/hold"
[ "$(sh "$TEST_DIR/worker" start)" = started ]
[ "$(sh "$TEST_DIR/worker" start)" = running ]
wait_for_status done
[ "$(wc -l < "$TEST_DIR/installs")" -eq 1 ]
: > "$TEST_DIR/fail"
[ "$(sh "$TEST_DIR/worker" start)" = started ]
wait_for_status failed
grep -Fxq -- "-p daemon.err -t asclash-update ASClash 4.8.2.46 installation failed (apk exit 7); see $TEST_DIR/install.log" "$TEST_DIR/journal"
[ "$(grep -c 'daemon.err' "$TEST_DIR/journal")" -eq 1 ]
[ "$(grep -c '^Package manager detail' "$TEST_DIR/install.log")" -eq 2 ]
if grep -q 'Package manager detail' "$TEST_DIR/journal"; then exit 1; fi
rm "$TEST_DIR/fail"
[ "$(sh "$TEST_DIR/worker" start)" = started ]
wait_for_status done
[ "$(wc -l < "$TEST_DIR/installs")" -eq 3 ]
for directory in "$TEST_DIR"/file.*; do [ ! -e "$directory" ]; done
printf '%s\n' 'Updater locking, retry and package cleanup passed.'

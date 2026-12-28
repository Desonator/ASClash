#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n -e '/^remove_legacy_package() {/,/^}/p' -e '/^validate_asclash_package() {/,/^}/p' \
    -e '/^install_asclash() {/,/^}/p' -e '/^stop_clash_for_kernel_install() {/,/^}/p' "$root/install-asclash.sh" |
    sed "s@/etc/init.d/clash@$work/clash@g" > "$work/functions"
. "$work/functions"
export work
cat > "$work/clash" <<'MOCK'
#!/bin/sh
[ "$1" = stop ] || exit 2
printf '%s\n' legacy-stop >> "$work/events"
[ ! -f "$work/stop-fails" ] || exit 1
rm -f "$work/running"
MOCK
chmod +x "$work/clash"
warn() { :; }
log() { :; }
die() { exit 23; }
pidof() { [ -f "$work/running" ]; }
curl() {
    printf '%s\n' download >> "$work/events"
    [ ! -f "$work/download-fails" ] || return 1
    for arg do out="$arg"; done
    printf '%s\n' 'apk bytes' > "$out"
}
pkg_update() { [ -f "$work/legacy" ] || exit 26; }
install_deps() { [ -f "$work/legacy" ] || exit 27; }
apk() {
    case "$*" in
        'info -e luci-app-ssclash') [ -f "$work/legacy" ] ;;
        "--allow-untrusted verify $INSTALL_WORK/luci-app-asclash.apk")
            printf '%s\n' verify >> "$work/events"
            [ ! -f "$work/corrupt" ] ;;
        "adbdump $INSTALL_WORK/luci-app-asclash.apk")
            cat "$work/meta" ;;
        'del luci-app-ssclash')
            [ ! -f "$work/running" ] || return 1
            printf '%s\n' legacy-remove >> "$work/events"; rm -f "$work/legacy" ;;
        "add --allow-untrusted $INSTALL_WORK/luci-app-asclash.apk --simulate --no-network --repositories-file /dev/null")
            [ ! -f "$work/legacy" ] ;;
        "add --allow-untrusted $INSTALL_WORK/luci-app-asclash.apk --no-network --repositories-file /dev/null")
            echo local >> "$work/events" ;;
        "add --allow-untrusted $INSTALL_WORK/luci-app-asclash.apk")
            [ ! -f "$work/legacy" ] || return 1
            printf '%s\n' install >> "$work/events" ;;
        *) return 2 ;;
    esac
}
INSTALL_WORK="$work"
PKG_MGR=apk
ASCLASH_VER=4.9.0.1
ARCH_PKG=aarch64_cortex-a53
ASCLASH_APK_URL=https://example.test/luci-app-asclash.apk
printf '%s\n' 'info:' '  name: luci-app-asclash' '  version: 4.9.0.1-r1' '  arch: aarch64_cortex-a53' 'paths:' > "$work/meta"
touch "$work/legacy" "$work/running"
for failure in download-fails corrupt stop-fails; do
    : > "$work/events"
    touch "$work/$failure"
    status=0
    (install_asclash) || status=$?
    [ "$status" -eq 23 ] && [ -f "$work/legacy" ] && [ -f "$work/running" ]
    case "$failure" in
        download-fails) printf '%s\n' download ;;
        corrupt) printf '%s\n' download verify ;;
        stop-fails) printf '%s\n' download verify legacy-stop ;;
    esac > "$work/expected"
    cmp "$work/expected" "$work/events"
    rm "$work/$failure"
done
sed -i 's/aarch64_cortex-a53/x86_64/' "$work/meta"
if (install_asclash); then exit 1; fi
[ -f "$work/legacy" ] && [ -f "$work/running" ]
sed -i 's/x86_64/aarch64_cortex-a53/' "$work/meta"
: > "$work/events"
install_asclash
printf '%s\n' download verify legacy-stop legacy-remove install > "$work/expected"
cmp "$work/expected" "$work/events"

# Minimal standard SDK IPK layout and rejection of bad versions/truncated files.
mkdir "$work/ipk-control" "$work/ipk-data" "$work/ipk-outer"
printf '%s\n' 'Package: luci-app-asclash' 'Version: 4.9.0.1-r1' 'Architecture: aarch64_cortex-a53' > "$work/ipk-control/control"
printf '%s\n' data > "$work/ipk-data/file"
(cd "$work/ipk-control" && tar -czf "$work/ipk-outer/control.tar.gz" ./control)
(cd "$work/ipk-data" && tar -czf "$work/ipk-outer/data.tar.gz" ./file)
printf '%s\n' 2.0 > "$work/ipk-outer/debian-binary"
(cd "$work/ipk-outer" && tar -czf "$work/fixture.ipk" ./debian-binary ./control.tar.gz ./data.tar.gz)
validate_asclash_package opkg "$work/fixture.ipk"
if ASCLASH_VER=4.9.0.2 validate_asclash_package opkg "$work/fixture.ipk"; then exit 1; fi
head -c 80 "$work/fixture.ipk" > "$work/truncated.ipk"
if validate_asclash_package opkg "$work/truncated.ipk" >/dev/null 2>&1; then exit 1; fi
: > "$work/events"
install_asclash
[ "$(tail -1 "$work/events")" = local ]
echo 'Legacy migration verifies the staged package and confirms stop before uninstall.'

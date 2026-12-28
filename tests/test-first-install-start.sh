#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
sed -n '/^start_service() {/,/^}/p' "$root/luci-app-asclash/rootfs/etc/init.d/clash" |
    sed "s@/var/run/@$work/@g" >start
. ./start
restore_upgrade_config_backup() { :; }
disable() { echo disabled >>events; }
msg() { :; }
check_files() { echo checked >>events; return 1; }
CLASH_BIN="$work/missing"
DNS_COLD_RETRY="$work/retry"
DNS_HEALTH_FILE="$work/health"
mark="$work/asclash-first-start.$PPID"
unset pkgname PKG_UPGRADE ASCLASH_UPDATE_KEEP_STOPPED
(ASCLASH_UPDATE_KEEP_STOPPED=1 start_service; exit 7)
[ ! -e events ]
# A stale marker must not suppress manual or later package starts.
lock="$work/asclash-package-update.flock"
echo stopped > "$lock"
(
    exec 9>>"$lock"
    flock -n 9
    pkgname=luci-app-asclash start_service
    exit 7
)
[ ! -e events ]
(pkgname=luci-app-asclash start_service; exit 7)
[ "$(cat events)" = disabled ]
: >events
# opkg sets pkgname locally but does not export it to the init process.
# Exercise the generated hook with both package formats.
CLASH_DIR="$work"
sed -n '/if \[ "$(CONFIG_USE_APK)" != y \]/,/^[[:space:]]*fi$/p' "$root/luci-app-asclash/Makefile" |
    sed 's/\$\$/\$/g' | sed "s@/var/run/@$work/@g" >hook
[ -s hook ]
for format in y n; do
    sed "s/\\\$(CONFIG_USE_APK)/$format/" hook >generated
    (pkgname=luci-app-asclash; . ./generated)
    if [ "$format" = y ]; then [ ! -d "$work/asclash-first-start.$$" ]; fi
done
mv "$work/asclash-first-start.$$" "$mark"
(start_service; exit 7)
[ ! -d "$mark" ] && [ "$(cat events)" = disabled ] || exit 1
# Manual retries, other callers, broken links and upgrades still check files.
expect_check() {
    : >events
    if (start_service); then exit 1; fi
    [ "$(cat events)" = checked ]
}
expect_check
pkgname=unrelated expect_check
mkdir "$mark.other"
expect_check
mkdir "$mark"
ln -s absent "$CLASH_BIN"
expect_check
mkdir "$mark"
service_running() { return 1; }
PKG_UPGRADE=1 pkgname=luci-app-asclash expect_check
echo 'Only the first package start without a core is skipped.'

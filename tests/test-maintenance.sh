#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/clash
cache=$root/lst/mrs_cache
mkdir -p "$cache" "$root/lib" "$root/bin/.kernel-install.ABC123" "$root/.ui-upgrade-conflicts.ABC123" "$work/run"
sed -e "s@^root=/opt/clash@root=$root@" -e "s@^report=.*@report=$work/report@" \
    -e "s@^run=/var/run@run=$work/run@" luci-app-asclash/rootfs/opt/clash/bin/asclash-maintenance > "$work/script"
cp luci-app-asclash/rootfs/opt/clash/config.yaml "$root/config.yaml.apk-new"
sha256sum "$root/config.yaml.apk-new" | cut -d ' ' -f1 > "$root/lib/config-default.sha256"
cd "$root"
printf 'mode: direct\n' > config.yaml
cp config.yaml config.yaml-opkg
cp config.yaml .config-upgrade-conflict.abc123
cp config.yaml .config.yaml.upgrade.bak
cp config.yaml user.yaml
ln -s user.yaml config.yaml.opkg-new
ln -s ../../user.yaml "$cache/.conversion.SYMLNK"
old=$cache/v1_ipcidr_0123456789abcdef0123456789abcdef.txt
cp user.yaml "$old"
cp user.yaml "$cache/v2_ipcidr_0123456789abcdef0123456789abcdef.txt"
cp user.yaml "$cache/v1_custom.txt"
cp user.yaml "$cache/.conversion.Abc123"
sh "$work/script" scan > "$work/scan"
cmp "$work/scan" "$work/report"
test "$(grep -c '^safe|' "$work/scan")" = 3
test -f "$old" && test -f config.yaml.apk-new || exit 1
grep -q '^review|dashboard|' "$work/scan"
grep -q '^review|kernel|' "$work/scan"
for lock in maintenance package-update kernel-install config-source rules; do
    (
        exec 6>>"$work/run/asclash-$lock.flock"
        flock 6
        rc=0
        sh "$work/script" cleanup 6>&- || rc=$?
        test "$rc" = 75
    )
    test -f "$old"
done
mv lst real
ln -s real lst
sh "$work/script" cleanup > "$work/result"
test -f "$old"
test ! -e config.yaml.apk-new
rm lst
mv real lst
sh "$work/script" migrate > "$work/result"
test ! -e "$old"
test ! -e "$cache/.conversion.Abc123"
test -L "$cache/.conversion.SYMLNK"
test -L config.yaml.opkg-new
for f in .config-upgrade-conflict.abc123 .config.yaml.upgrade.bak config.yaml-opkg user.yaml "$cache/v1_custom.txt" "$cache"/v2_*.txt; do
    cmp config.yaml "$f"
done
sh "$work/script" cleanup | grep -Eq '^result\|[0-9]+\|0\|0$'
if sh "$work/script" cleanup user.yaml; then exit 1; fi
echo 'Maintenance scan, locks, migration and preservation passed'

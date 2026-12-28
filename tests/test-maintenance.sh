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
cp "$root/config.yaml.apk-new" "$work/default"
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
mkdir "$work/tools"
printf '#!/bin/sh\nexit 1\n' > "$work/tools/stat"
chmod +x "$work/tools/stat"
PATH="$work/tools:$PATH" sh "$work/script" scan > "$work/scan"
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
# A previous scan is not authorization to remove a file that has changed.
cp config.yaml config.yaml.apk-new
mv lst real
ln -s real lst
sh "$work/script" cleanup > "$work/result"
test -f "$old"
cmp config.yaml config.yaml.apk-new
cp "$work/default" config.yaml.apk-new
rm lst
mv real lst
# A failed unlink must be reported, leave the old cache and allow a retry.
printf '#!/bin/sh\nexit 1\n' > "$work/tools/rm"
chmod +x "$work/tools/rm"
if PATH="$work/tools:$PATH" sh "$work/script" cleanup > "$work/result"; then exit 1; fi
grep -q '^result|.*|1$' "$work/result"
test -f "$old"
rm "$work/tools/rm"
sh "$work/script" migrate > "$work/result"
test ! -e config.yaml.apk-new
test ! -e "$old"
test ! -e "$cache/.conversion.Abc123"
test -L "$cache/.conversion.SYMLNK"
test -L config.yaml.opkg-new
for f in .config-upgrade-conflict.abc123 .config.yaml.upgrade.bak config.yaml-opkg user.yaml "$cache/v1_custom.txt" "$cache"/v2_*.txt; do
    cmp config.yaml "$f"
done
# The first cleanup failed, the retry removed one file of each type.
grep -Eq '^event\|cleanup\|[0-9]+\|0\|1\|' "$work/result"
grep -Eq '^last\|migrate\|[0-9]+\|[1-9][0-9]*\|0\|1\|1\|1\|' "$work/result"
printf 'temporary' > "$cache/.conversion.TMP123"
sh "$work/script" cleanup > "$work/result"
grep -Eq '^last\|cleanup\|[0-9]+\|9\|0\|0\|0\|1\|' "$work/result"
grep -E '^last\|(cleanup|migrate)\|' "$work/result" > "$work/expected"
mkdir .asclash-preload ui
cp user.yaml .asclash-preload/rule
cp user.yaml ui/index.html
cp user.yaml cache.db
cp user.yaml 'private provider name'
mkdir "$work/external"
dd if=/dev/zero of="$work/external/example" bs=1024 count=64 2>/dev/null
ln -s "$work/external" proxy_providers
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13; do
    sh "$work/script" scan > "$work/result"
done
test "$(grep -c '^event|scan|' "$work/result")" -eq 12
test "$(grep -c '^event|' "$work/result")" -eq 12
test "$(grep -c '^last|' "$work/result")" -eq 3
grep -E '^last\|(cleanup|migrate)\|' "$work/result" | cmp "$work/expected" -
for name in core ui lists database preload configuration other; do
    grep -Eq "^usage\\|$name\\|[0-9]+$" "$work/result"
done
test "$(awk -F'|' '$1=="usage" {n+=$3} END {print n}' "$work/result")" = "$(du -sk . | awk '{print $1}')"
if grep -Eq 'private provider|external|example|^usage\|providers\|[1-9]' "$work/result"; then exit 1; fi
# BusyBox on AX6S reports success and zero blocks with -x on overlayfs.
cat > "$work/tools/du" <<'STUB'
#!/bin/sh
echo called >> "$trace"
case "$1" in
    -*x*) printf '0\t./bin\n0\t.\n'; exit 0 ;;
esac
"$real_du" "$@" || exit 1
if [ -n "$late" ]; then printf '%s\n' "$late" >> "$mounts"; fi
STUB
chmod +x "$work/tools/du"
export real_du="$(command -v du)" trace="$work/trace" mounts="$work/mountinfo" late=
sed "s@/proc/self/mountinfo@$mounts@g" "$work/script" > "$work/probe"
probe() {
    : > "$trace"
    PATH="$work/tools:$PATH" sh "$work/probe" scan > "$work/result"
}
base='1 0 0:1 / / rw - overlay overlay rw'
bind="2 1 0:1 /outside $root/ui/nested rw - overlay overlay rw"
printf '%s\n' "$base" "3 1 0:2 / ${root}-other rw - tmpfs tmpfs rw" > "$mounts"
probe
test "$(awk -F'|' '$1=="usage" {n+=$3} END {print n}' "$work/result")" = "$(du -sk . | awk '{print $1}')"
late=$bind
probe
grep -qx 'usage|unavailable|0' "$work/result"
late=
for entry in "$bind" "4 1 0:2 / $root/lst rw - tmpfs tmpfs rw" invalid ''; do
    printf '%s\n' "$base" "$entry" > "$mounts"
    probe
    test ! -s "$trace"
    grep -qx 'usage|unavailable|0' "$work/result"
done
rm "$mounts"
probe
test ! -s "$trace"
grep -qx 'usage|unavailable|0' "$work/result"
printf '#!/bin/sh\necho "0 ."\n' > "$work/tools/du"
PATH="$work/tools:$PATH" sh "$work/script" scan > "$work/result"
grep -qx 'usage|unavailable|0' "$work/result"
printf '#!/bin/sh\necho "10 ."\nexit 1\n' > "$work/tools/du"
chmod +x "$work/tools/du"
PATH="$work/tools:$PATH" sh "$work/script" scan > "$work/result"
grep -qx 'usage|unavailable|0' "$work/result"
grep -E '^last\|(cleanup|migrate)\|' "$work/result" | cmp "$work/expected" -
echo 'Bounded maintenance history and disk accounting passed'
sh "$work/script" cleanup | grep -Eq '^result\|[0-9]+\|0\|0$'
if sh "$work/script" cleanup user.yaml; then exit 1; fi
echo 'Maintenance scan, locks, migration and preservation passed'

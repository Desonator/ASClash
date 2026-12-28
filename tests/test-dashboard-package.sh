#!/bin/sh
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for hook in preinst postinst; do
    awk -v hook="$hook" '
        $1 == "define" && $2 == "Package/$(PKG_NAME)/" hook { body = 1; next }
        body && $0 == "endef" { exit }
        body { gsub(/\$\$/, "$"); print }
    ' "$repo/luci-app-asclash/Makefile" > "$tmp/$hook"
done

export IPKG_INSTROOT="$tmp/root"
clash="$IPKG_INSTROOT/opt/clash"
seed="$IPKG_INSTROOT/usr/share/asclash/default-ui"
sample="$repo/luci-app-asclash/rootfs/opt/clash/config.yaml"
test -z "$(grep -E '^external-ui(-url)?[[:space:]]*:' "$sample")"
grep -q '^external-controller:' "$sample"
test ! -e "$repo/luci-app-asclash/rootfs/opt/clash/ui"
sh "$tmp/preinst"
mkdir -p "$clash/lib"
sha256sum "$sample" | cut -d ' ' -f1 > "$clash/lib/config-default.sha256"
cp "$sample" "$clash/config.yaml"
sh "$tmp/postinst"
cmp "$sample" "$clash/config.yaml"
test ! -e "$clash/ui"
test ! -L "$clash/ui"
test ! -e "$seed"

mkdir -p "$seed"
printf 'bundled\n' > "$seed/index.html"
mkdir "$clash/ui"
cp "$seed/index.html" "$clash/ui/index.html"

printf 'external-ui: ./user-dashboard\nexternal-ui-url: https://example.com/archive.zip\n' > "$clash/config.yaml"
cp "$clash/config.yaml" "$tmp/expected.yaml"
mkdir -p "$clash/user-dashboard"
printf 'custom\n' > "$clash/user-dashboard/index.html"
printf 'custom live files\n' > "$clash/ui/index.html"
printf 'preserved asset\n' > "$clash/ui/.asset"
printf 'untouched outside target\n' > "$tmp/link-target"
printf 'https://example.com/dashboard/\n' > "$clash/.luci-dashboard-url"
printf "%s" "$clash/user-dashboard" > "$clash/.luci-dashboard-fork"
printf '%s\n' '{"url":"https://example.com/new/","fork":""}' > "$clash/.luci-dashboard-selection.json"
sh "$tmp/preinst"
rm "$seed/index.html"
rmdir "$seed"
printf 'replacement index\n' > "$clash/ui/index.html"
rm "$clash/ui/.asset"
ln -s "$tmp/link-target" "$clash/ui/.asset"
printf 'new asset\n' > "$clash/ui/new.css"
cp "$sample" "$clash/config.yaml"
sh "$tmp/postinst"
cmp "$tmp/expected.yaml" "$clash/config.yaml"
test "$(cat "$clash/ui/index.html")" = 'custom live files'
test ! -L "$clash/ui/.asset"
test "$(cat "$clash/ui/.asset")" = 'preserved asset'
test "$(cat "$tmp/link-target")" = 'untouched outside target'
test "$(cat "$clash/ui/new.css")" = 'new asset'
test "$(cat "$clash/user-dashboard/index.html")" = 'custom'
test "$(cat "$clash/.luci-dashboard-url")" = 'https://example.com/dashboard/'
test "$(cat "$clash/.luci-dashboard-fork")" = "$clash/user-dashboard"
test "$(cat "$clash/.luci-dashboard-selection.json")" = '{"url":"https://example.com/new/","fork":""}'

printf 'before interrupted upgrade\n' > "$clash/ui/index.html"
printf 'only in the first snapshot\n' > "$clash/ui/previous.css"
sh "$tmp/preinst"
printf 'edited after interruption\n' > "$clash/ui/index.html"
rm "$clash/ui/previous.css"
printf 'new user stylesheet\n' > "$clash/ui/custom.css"
sh "$tmp/preinst"
printf 'second package replacement\n' > "$clash/ui/index.html"
rm "$clash/ui/custom.css"
sh "$tmp/postinst"
test "$(cat "$clash/ui/index.html")" = 'edited after interruption'
test "$(cat "$clash/ui/previous.css")" = 'only in the first snapshot'
test "$(cat "$clash/ui/custom.css")" = 'new user stylesheet'

set -- "$clash"/.ui-upgrade-conflicts.*/ui/index.html
test "$#" -eq 1
test "$(cat "$1")" = 'before interrupted upgrade'
test ! -e "$clash/.ui-upgrade"

printf 'user panel before unpacking\n' > "$clash/ui/index.html"
printf 'external-controller: ":9191"\nexternal-ui: ./user-dashboard\n' > "$clash/config.yaml"
cp "$clash/config.yaml" "$tmp/expected.yaml"
ln -s index.html "$clash/ui/current.html"
ln -s previous.css "$clash/ui/changing.html"
sh "$tmp/preinst"
printf 'package panel left by interrupted unpacking\n' > "$clash/ui/index.html"
cp "$sample" "$clash/config.yaml"
rm "$clash/ui/changing.html"
ln -s new.css "$clash/ui/changing.html"
sh "$tmp/preinst"
cmp "$tmp/expected.yaml" "$clash/.config.yaml.upgrade.bak"
sh "$tmp/preinst"
printf 'package panel on retry\n' > "$clash/ui/index.html"
sh "$tmp/postinst"
cmp "$tmp/expected.yaml" "$clash/config.yaml"
test "$(cat "$clash/ui/index.html")" = 'package panel left by interrupted unpacking'
test "$(readlink "$clash/ui/current.html")" = index.html
test "$(readlink "$clash/ui/changing.html")" = new.css
test -z "$(find "$clash" -path '*/.ui-upgrade-conflicts.*/ui/current.html' -print)"
set -- "$clash"/.ui-upgrade-conflicts.*/ui/changing.html
test "$#" -eq 1
test "$(readlink "$1")" = previous.css
saved=0
for conflict in "$clash"/.ui-upgrade-conflicts.*/ui/index.html; do
    if [ "$(cat "$conflict")" = 'user panel before unpacking' ]; then
        saved=1
    fi
done
test "$saved" -eq 1

# Retry after a user edit must preserve both versions.
sh "$tmp/preinst"
printf 'mode: direct\n' > "$clash/config.yaml"
sh "$tmp/preinst"
cp "$sample" "$clash/config.yaml"
sh "$tmp/postinst"
grep -qx 'mode: direct' "$clash/config.yaml"
set -- "$clash"/.config-upgrade-conflict.*
test "$#" -eq 1
cmp "$tmp/expected.yaml" "$1"

# A configure-only retry must protect edits even without another preinst.
sh "$tmp/preinst"
printf 'mode: global\n' > "$clash/config.yaml"
sh "$tmp/postinst"
grep -qx 'mode: global' "$clash/config.yaml"
grep -qx 'mode: direct' "$clash"/.config-upgrade-conflict.*
test ! -e "$clash/.config.yaml.upgrade.bak"

printf 'external-controller: ":9191"\n' > "$clash/user-config.yaml"
for config_target in user-config.yaml missing-config.yaml; do
    rm -f "$clash/config.yaml"
    ln -s "$config_target" "$clash/config.yaml"
    sh "$tmp/preinst"
    test "$(readlink "$clash/.config.yaml.upgrade.bak")" = "$config_target"
    rm -f "$clash/config.yaml"
    cp "$sample" "$clash/config.yaml"
    sh "$tmp/postinst"
    test "$(readlink "$clash/config.yaml")" = "$config_target"
done
test "$(cat "$clash/user-config.yaml")" = 'external-controller: ":9191"'
rm -f "$clash/config.yaml"

rm -rf "$clash/ui"
printf 'external-ui: ""\n' > "$clash/config.yaml"
cp "$clash/config.yaml" "$tmp/expected.yaml"
sh "$tmp/preinst"
sh "$tmp/postinst"
cmp "$tmp/expected.yaml" "$clash/config.yaml"
test ! -e "$clash/ui"

for target in user-dashboard unavailable-dashboard; do
    ln -s "$target" "$clash/ui"
    sh "$tmp/preinst"
    rm "$clash/ui"
    sh "$tmp/postinst"
    test "$(readlink "$clash/ui")" = "$target"
    rm "$clash/ui"
done
test "$(cat "$clash/user-dashboard/index.html")" = 'custom'

printf 'Optional dashboard, legacy seed removal, upgrade preservation and symlinks passed.\n'

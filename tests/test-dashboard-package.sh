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
mkdir -p "$seed"
printf 'bundled\n' > "$seed/index.html"
sh "$tmp/preinst"
sh "$tmp/postinst"
cmp "$seed/index.html" "$clash/ui/index.html"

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
printf 'replacement index\n' > "$clash/ui/index.html"
rm "$clash/ui/.asset"
ln -s "$tmp/link-target" "$clash/ui/.asset"
printf 'new asset\n' > "$clash/ui/new.css"
printf 'package sample\n' > "$clash/config.yaml"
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

rm -rf "$clash/ui"
printf 'external-ui: ""\n' > "$clash/config.yaml"
cp "$clash/config.yaml" "$tmp/expected.yaml"
sh "$tmp/preinst"
sh "$tmp/postinst"
cmp "$tmp/expected.yaml" "$clash/config.yaml"
test ! -e "$clash/ui"

printf 'Dashboard package seed, upgrade preservation and disabled state passed.\n'

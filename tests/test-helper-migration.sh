#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
lib=$work/root/opt/clash/lib
old=$lib/grouped-go/cidr-intersect
mkdir -p "$lib/grouped-go"
printf 'old helper\n' > "$old"
if [ -n "${ASCLASH_TEST_HELPER:-}" ]; then
    cp "$ASCLASH_TEST_HELPER" "$work/asclash-helper"
else
    sh tests/helpers/build-rust-helper.sh "$work/asclash-helper"
fi
{
    sed -n '/^define Package\/Install\/Helper$/,/^endef$/p' luci-app-asclash/Makefile
    printf 'install:\n\t$(call Package/Install/Helper,$(PKG_BUILD_DIR)/root)\n'
} > "$work/Makefile"
make -s -f "$work/Makefile" PKG_BUILD_DIR="$work" INSTALL_DIR='install -d' INSTALL_BIN='install -m755' install
[ "$(readlink "$old")" = ../asclash-helper ]
[ -x "$lib/asclash-helper" ]
for executable in "$old" "$lib/asclash-helper"; do
    printf 'mode: rule\n' | "$executable" read-firewall-config > "$work/result"
    test -s "$work/result"
done
echo 'Helper migration passed'

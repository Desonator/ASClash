#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
INSTALLER="$SCRIPT_DIR/../install-asclash.sh"
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT INT TERM

extract_function() {
	awk -v name="$1" '
		$0 ~ ("^" name "\\(\\) \\{") { active=1 }
		active && $0 ~ /^[A-Za-z_][A-Za-z0-9_]*\(\) \{/ && $0 !~ ("^" name "\\(\\) \\{") { exit }
		active { print }
	' "$INSTALLER"
}

{
	printf '%s\n' '#!/bin/sh'
	extract_function choose_mihomo_source
	extract_function get_mihomo_asset_list
	extract_function find_mihomo_asset
	cat <<'EOF'
info() { :; }
OFFICIAL_MIHOMO_REPO=MetaCubeX/mihomo
PRIZRAK_MIHOMO_REPO=legiz-ru/Prizrak-Core
ASCLASH_KERNEL_SOURCE=prizrak
choose_mihomo_source
[ "$MIHOMO_REPO" = "$PRIZRAK_MIHOMO_REPO" ]
[ "$MIHOMO_API" = "https://api.github.com/repos/$PRIZRAK_MIHOMO_REPO/releases/latest" ]
MIHOMO_REPO=legiz-ru/Prizrak-Core
MIHOMO_VER=v1.19.34-r4
MIHOMO_ARCH=arm64
MIHOMO_ASSET_LIST=$(get_mihomo_asset_list < "$1")
find_mihomo_asset
printf '%s|%s\n' "$MIHOMO_ASSET_FILENAME" "$MIHOMO_URL"
EOF
} > "$TEST_DIR/test.sh"

cat > "$TEST_DIR/prizrak-release.json" <<'EOF'
{
  "assets": [
    {
      "name": "prizrak-core-linux-arm64-v1.19.34-r4.gz",
      "browser_download_url": "https://example.invalid/prizrak-arm64.gz"
    },
    {
      "name": "prizrak-kroha-linux-arm64-v1.19.34-r4.gz",
      "browser_download_url": "https://example.invalid/kroha-arm64.gz"
    }
  ]
}
EOF

actual=$(sh "$TEST_DIR/test.sh" "$TEST_DIR/prizrak-release.json")
expected='prizrak-core-linux-arm64-v1.19.34-r4.gz|https://example.invalid/prizrak-arm64.gz'
if [ "$actual" != "$expected" ]; then
	printf 'Unexpected Prizrak asset selection.\nExpected: %s\nActual:   %s\n' "$expected" "$actual" >&2
	exit 1
fi

printf '%s\n' 'Installer kernel asset selection test passed.'

{
    extract_function apk_accepts_arch | sed "s@/etc/apk/arch@$TEST_DIR/apk-arch@g"
    extract_function detect_arch
    extract_function find_mihomo_asset
    extract_function install_deps
    cat <<'EOF'
info() { :; }
log() { :; }
die() { exit 1; }
opkg() {
    if [ "$1" = print-architecture ]; then printf 'arch %s 10\n' "${MANAGER_ARCH:-$DISTRIB_ARCH}";
    else printf 'opkg %s\n' "$*"; fi
}
apk() {
    if [ "$1" = --print-arch ]; then printf '%s\n' "${MANAGER_ARCH:-$DISTRIB_ARCH}";
    else printf 'apk %s\n' "$*"; fi
}
while IFS='|' read -r DISTRIB_ARCH arch asset; do
    for PKG_MGR in opkg apk; do
        detect_arch
        [ "$MIHOMO_ARCH" = "$arch" ]
        if (MANAGER_ARCH=unknown_board; detect_arch); then exit 1; fi
    done
    for MIHOMO_REPO in MetaCubeX/mihomo legiz-ru/Prizrak-Core; do
        prefix=$(printf '%s' "${MIHOMO_REPO#*/}" | tr '[:upper:]' '[:lower:]')
        MIHOMO_VER=v1.2.3
        expected="$prefix-linux-$asset-$MIHOMO_VER.gz"
        MIHOMO_ASSET_LIST="$expected|https://github.com/$MIHOMO_REPO/releases/download/$MIHOMO_VER/$expected"
        find_mihomo_asset
        [ "$MIHOMO_ASSET_FILENAME" = "$expected" ]
    done
done <<'MATRIX'
aarch64_cortex-a53|arm64|arm64
arm_cortex-a7_neon-vfpv4|armv7|armv7
x86_64|amd64-compatible|amd64-v1
MATRIX
if (DISTRIB_ARCH=mipsel_24kc; detect_arch); then exit 1; fi
if (DISTRIB_ARCH=mips_24kc; detect_arch); then exit 1; fi
deps='luci-base coreutils-base64 firewall4 kmod-nft-tproxy kmod-tun curl'
[ "$(PKG_MGR=opkg install_deps)" = "opkg install $deps" ]
[ "$(PKG_MGR=apk install_deps)" = "apk add $deps" ]
EOF
} > "$TEST_DIR/matrix.sh"
sh -eu "$TEST_DIR/matrix.sh"
printf '%s\n' 'Installer architecture and dependency matrix passed.'

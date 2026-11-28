#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
INIT_SCRIPT="$SCRIPT_DIR/../luci-app-asclash/rootfs/etc/init.d/clash"
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT INT TERM

extract_function() {
	awk -v name="$1" '
		$0 ~ ("^" name "\\(\\) \\{") { active=1 }
		active && /^[A-Za-z_][A-Za-z0-9_]*\(\) \{/ && $0 !~ ("^" name "\\(\\) \\{") { exit }
		active { print }
	' "$INIT_SCRIPT"
}

{
	printf '%s\n' '#!/bin/sh'
	for fn in first_install_marker_path first_install_pending enable_autostart_links enable package_upgrade_start_should_be_skipped record_package_upgrade_state; do
		extract_function "$fn"
	done
	cat <<'EOF'
CLASH_DIR="/opt/clash"
IPKG_INSTROOT="$TEST_DIR/root"
initscript="$TEST_DIR/root/etc/init.d/clash"
START=21
STOP=79
PACKAGE_UPGRADE_STATE_FILE="$TEST_DIR/root/tmp/asclash-package-upgrade-state"
msg() { :; }
EOF
} > "$TEST_DIR/functions.sh"

cat > "$TEST_DIR/test.sh" <<'EOF'
#!/bin/sh
set -eu
TEST_DIR="$2"
. "$1"
root_clash="$IPKG_INSTROOT$CLASH_DIR"
mkdir -p "$root_clash" "$(dirname "$initscript")" "$IPKG_INSTROOT/etc/rc.d" "$(dirname "$PACKAGE_UPGRADE_STATE_FILE")"
printf 'example config\n' > "$root_clash/config.yaml"
hash=$(md5sum "$root_clash/config.yaml" | cut -d' ' -f1)
marker=$(first_install_marker_path)
printf '%s\n' "$hash" > "$marker"

# A first-install example config must neither start nor enable the service.
if ! first_install_pending; then exit 10; fi
if package_upgrade_start_should_be_skipped; then :; else exit 25; fi
enable
[ ! -e "$IPKG_INSTROOT/etc/rc.d/S21clash" ] || exit 11
[ ! -e "$IPKG_INSTROOT/etc/rc.d/K79clash" ] || exit 12

# Once the user changes config, enabling autostart is allowed and creates the
# standard OpenWrt S/K links. The safety marker is then consumed.
printf 'user config\n' > "$root_clash/config.yaml"
enable
[ ! -e "$marker" ] || exit 13
[ -L "$IPKG_INSTROOT/etc/rc.d/S21clash" ] || exit 14
[ -L "$IPKG_INSTROOT/etc/rc.d/K79clash" ] || exit 15

# Preserve a deliberately stopped service across an upgrade, but let a
# previously running service restart. Manual starts ignore/clear stale state.
PKG_UPGRADE=1
printf 'stopped\n' > "$PACKAGE_UPGRADE_STATE_FILE"
if package_upgrade_start_should_be_skipped; then :; else exit 16; fi
[ ! -e "$PACKAGE_UPGRADE_STATE_FILE" ] || exit 17
printf 'running\n' > "$PACKAGE_UPGRADE_STATE_FILE"
if package_upgrade_start_should_be_skipped; then exit 18; fi
[ ! -e "$PACKAGE_UPGRADE_STATE_FILE" ] || exit 19
printf 'stopped\n' > "$PACKAGE_UPGRADE_STATE_FILE"
unset PKG_UPGRADE
if package_upgrade_start_should_be_skipped; then exit 20; fi
[ ! -e "$PACKAGE_UPGRADE_STATE_FILE" ] || exit 21

# The pre-stop hook records whether an opkg-driven service stop interrupted a
# running core; normal user stops must not create upgrade state.
PKG_UPGRADE=1
pidof() { return 0; }
record_package_upgrade_state
[ "$(cat "$PACKAGE_UPGRADE_STATE_FILE")" = running ] || exit 22
# A package pre-upgrade hook may have written an enabled-link fallback before
# stop_service runs; the stop hook must overwrite it with the exact live state.
pidof() { return 1; }
record_package_upgrade_state
[ "$(cat "$PACKAGE_UPGRADE_STATE_FILE")" = stopped ] || exit 23
unset PKG_UPGRADE
rm -f "$PACKAGE_UPGRADE_STATE_FILE"
record_package_upgrade_state
[ ! -e "$PACKAGE_UPGRADE_STATE_FILE" ] || exit 24
EOF

sh "$TEST_DIR/test.sh" "$TEST_DIR/functions.sh" "$TEST_DIR/sandbox"
printf '%s\n' 'Service lifecycle guards preserve first-install and upgrade state.'

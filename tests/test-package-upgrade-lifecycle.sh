#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
MAKEFILE="$SCRIPT_DIR/../luci-app-asclash/Makefile"
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT INT TERM

extract_hook() {
	awk -v hook="$1" '
		index($0, "define Package/$(PKG_NAME)/" hook) == 1 { active=1; next }
		active && /^endef$/ { exit }
		active { print }
	' "$MAKEFILE" | sed 's/\$\$/\$/g' | tr -d '\r' > "$2"
}

extract_hook preinst "$TEST_DIR/preinst.sh"
extract_hook postinst "$TEST_DIR/postinst.sh"
extract_hook postrm "$TEST_DIR/postrm.sh"

grep -Fq '.asclash-config-upgrade-pending' "$TEST_DIR/preinst.sh"
grep -Fq '.asclash-dns-upgrade-pending' "$TEST_DIR/preinst.sh"
grep -Fq 'PKG_UPGRADE' "$TEST_DIR/preinst.sh"
grep -Fq 'chown 0:0 "$INIT_SCRIPT" || exit 1' "$TEST_DIR/postinst.sh"
grep -Fq 'PKG_UPGRADE' "$TEST_DIR/postinst.sh"
grep -Fq 'rm -rf /tmp/clash' "$TEST_DIR/postrm.sh"
if grep -Fq 'rm -f /opt/clash/.dns_backup' "$TEST_DIR/postrm.sh"; then
	echo 'Uninstall must retain an unrestored DNS backup for recovery.' >&2
	exit 1
fi

awk '
	index($0, "case \"$1\" in") == 1 { active=1 }
	active { print }
	active && /^[[:space:]]*esac[[:space:]]*$/ { exit }
' "$TEST_DIR/postrm.sh" > "$TEST_DIR/upgrade-guard.raw"
tr -d '\r' < "$TEST_DIR/upgrade-guard.raw" > "$TEST_DIR/upgrade-guard"
[ -s "$TEST_DIR/upgrade-guard" ] || { echo 'postrm upgrade guard is missing' >&2; exit 1; }
{
	printf '%s\n' '#!/bin/sh'
	cat "$TEST_DIR/upgrade-guard"
	printf '%s\n' 'printf cleanup-ran'
} > "$TEST_DIR/run-guard.sh"
for action in upgrade failed-upgrade abort-upgrade; do
	[ -z "$(sh "$TEST_DIR/run-guard.sh" "$action" 4.8.5.10)" ]
done
[ "$(sh "$TEST_DIR/run-guard.sh" remove)" = cleanup-ran ]

make_root() {
	root="$1"
	mkdir -p "$root/etc" "$root/opt/clash"
	cat > "$root/etc/rc.common" <<'EOF'
#!/bin/sh
exit 0
EOF
	chmod +x "$root/etc/rc.common"
}

# Simulate a package upgrade from an old postrm that deletes the legacy backup
# names: new preinst snapshots them under names the old script does not know.
UPGRADE_ROOT="$TEST_DIR/upgrade-root"
make_root "$UPGRADE_ROOT"
printf 'user config\n' > "$UPGRADE_ROOT/opt/clash/config.yaml"
printf 'CACHESIZE=150\nNORESOLV=0\nDNS_SERVER=127.0.0.1#7874\nDNS_SERVER_OWNED=1\n' > "$UPGRADE_ROOT/opt/clash/.dns_backup"
IPKG_INSTROOT="$UPGRADE_ROOT" PKG_UPGRADE=1 sh "$TEST_DIR/preinst.sh"
cmp "$UPGRADE_ROOT/opt/clash/config.yaml" "$UPGRADE_ROOT/opt/clash/.asclash-config-upgrade-pending"
cmp "$UPGRADE_ROOT/opt/clash/.dns_backup" "$UPGRADE_ROOT/opt/clash/.asclash-dns-upgrade-pending"
rm -f "$UPGRADE_ROOT/opt/clash/config.yaml" "$UPGRADE_ROOT/opt/clash/.dns_backup"
IPKG_INSTROOT="$UPGRADE_ROOT" PKG_UPGRADE=1 sh "$TEST_DIR/postinst.sh"
[ "$(cat "$UPGRADE_ROOT/opt/clash/config.yaml")" = 'user config' ]
grep -F -x -q 'NORESOLV=0' "$UPGRADE_ROOT/opt/clash/.dns_backup"
[ ! -e "$UPGRADE_ROOT/opt/clash/.asclash-config-upgrade-pending" ]
[ ! -e "$UPGRADE_ROOT/opt/clash/.asclash-dns-upgrade-pending" ]
[ ! -e "$UPGRADE_ROOT/opt/clash/.first-install-pending" ]

# First install and reinstall over an unowned config both defer enable/start.
for install_case in clean reinstall; do
	ROOT="$TEST_DIR/$install_case-root"
	make_root "$ROOT"
	if [ "$install_case" = reinstall ]; then
		printf 'existing config\n' > "$ROOT/opt/clash/config.yaml"
	fi
	IPKG_INSTROOT="$ROOT" sh "$TEST_DIR/preinst.sh"
	[ "$(cat "$ROOT/opt/clash/.first-install-pending")" = PENDING ]
	if [ "$install_case" = clean ]; then
		printf 'example config\n' > "$ROOT/opt/clash/config.yaml"
	else
		mv "$ROOT/opt/clash/.asclash-config-upgrade-pending" "$ROOT/opt/clash/config.yaml"
	fi
	IPKG_INSTROOT="$ROOT" sh "$TEST_DIR/postinst.sh"
	if [ "$install_case" = reinstall ]; then
		[ "$(cat "$ROOT/opt/clash/config.yaml")" = 'existing config' ]
	fi
	expected_hash=$(md5sum "$ROOT/opt/clash/config.yaml" | cut -d' ' -f1)
	[ "$(cat "$ROOT/opt/clash/.first-install-pending")" = "$expected_hash" ]
done

printf '%s\n' 'Package install/upgrade/remove hooks preserve config, DNS backups, first-install and root ownership.'

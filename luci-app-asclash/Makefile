# Copyright 2024-2026 ZeroChaos (https://github.com/zerolabnet/SSClash)
# ASClash fork modifications copyright 2026 Desonator (https://github.com/Desonator/ASClash)
# This is free software, licensed under the GNU General Public License v2.

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-asclash
PKG_VERSION:=4.8.5.10
PKG_RELEASE:=1
PKG_MAINTAINER:=Desonator <https://github.com/Desonator>

# rpcd's rc.list only exposes init scripts owned by root:root.
PKG_FILE_MODES:=/etc/init.d/clash:root:root:0755

LUCI_TITLE:=ASClash LuCI Support
LUCI_DEPENDS:=+luci-base +coreutils-base64 +firewall4 +kmod-nft-tproxy +kmod-tun +curl
LUCI_PKGARCH:=all

PKG_BUILD_DEPENDS:=luci-base/host

include $(INCLUDE_DIR)/package.mk

define Package/$(PKG_NAME)
	SECTION:=luci
	CATEGORY:=LuCI
	SUBMENU:=3. Applications
	TITLE:=$(LUCI_TITLE)
	DEPENDS:=$(LUCI_DEPENDS)
	PKGARCH:=$(LUCI_PKGARCH)
	CONFLICTS:=luci-app-ssclash
endef

define Package/$(PKG_NAME)/description
	LuCI interface for ASClash (Advanced Simple Clash), an OpenWrt Clash manager.
endef

define Build/Prepare
	# No preparation steps required
endef

define Build/Compile
	@mkdir -p $(PKG_BUILD_DIR)/po/ru
	@if [ -f "./rootfs/po/ru/asclash.po" ]; then \
		$(STAGING_DIR_HOSTPKG)/bin/po2lmo \
			"./rootfs/po/ru/asclash.po" \
			"$(PKG_BUILD_DIR)/po/ru/asclash.lmo"; \
	fi
	@mkdir -p $(PKG_BUILD_DIR)/po/zh-cn
	@if [ -f "./rootfs/po/zh-cn/asclash.po" ]; then \
		$(STAGING_DIR_HOSTPKG)/bin/po2lmo \
			"./rootfs/po/zh-cn/asclash.po" \
			"$(PKG_BUILD_DIR)/po/zh-cn/asclash.lmo"; \
	fi
endef

define Package/$(PKG_NAME)/conffiles
/opt/clash/config.yaml
endef

define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./rootfs/etc/init.d/clash $(1)/etc/init.d/

	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./rootfs/etc/hotplug.d/iface/40-clash $(1)/etc/hotplug.d/iface/
	$(INSTALL_DIR) $(1)/etc/hotplug.d/net
	$(INSTALL_BIN) ./rootfs/etc/hotplug.d/net/99-clash-tun $(1)/etc/hotplug.d/net/

	$(INSTALL_DIR) $(1)/opt/clash/bin
	$(INSTALL_BIN) ./rootfs/opt/clash/bin/clash-rules $(1)/opt/clash/bin/
	$(INSTALL_BIN) ./rootfs/opt/clash/bin/asclash-api $(1)/opt/clash/bin/
	$(INSTALL_BIN) ./rootfs/opt/clash/bin/asclash-reload $(1)/opt/clash/bin/
	$(INSTALL_BIN) ./rootfs/opt/clash/bin/asclash-update $(1)/opt/clash/bin/

	$(INSTALL_DIR) $(1)/opt/clash
	$(INSTALL_DATA) ./rootfs/opt/clash/config.yaml $(1)/opt/clash/

	$(INSTALL_DIR) $(1)/opt/clash/ui
	$(CP) ./rootfs/opt/clash/ui/* $(1)/opt/clash/ui/

	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./rootfs/usr/share/luci/menu.d/luci-app-asclash.json $(1)/usr/share/luci/menu.d/

	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./rootfs/usr/share/rpcd/acl.d/luci-app-asclash.json $(1)/usr/share/rpcd/acl.d/

	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/asclash
	$(CP) ./rootfs/www/luci-static/resources/view/asclash/* $(1)/www/luci-static/resources/view/asclash/

	$(INSTALL_DIR) $(1)/opt/clash/lst

ifdef CONFIG_USE_APK
	$(INSTALL_DIR) $(1)/etc/apk/protected_paths.d
	$(INSTALL_DATA) ./rootfs/etc/apk/protected_paths.d/asclash.list $(1)/etc/apk/protected_paths.d/
endif

	@if [ -f "$(PKG_BUILD_DIR)/po/ru/asclash.lmo" ]; then \
		$(INSTALL_DIR) $(1)/usr/lib/lua/luci/i18n; \
		$(INSTALL_DATA) "$(PKG_BUILD_DIR)/po/ru/asclash.lmo" \
			"$(1)/usr/lib/lua/luci/i18n/asclash.ru.lmo"; \
	fi
	@if [ -f "$(PKG_BUILD_DIR)/po/zh-cn/asclash.lmo" ]; then \
		$(INSTALL_DIR) $(1)/usr/lib/lua/luci/i18n; \
		$(INSTALL_DATA) "$(PKG_BUILD_DIR)/po/zh-cn/asclash.lmo" \
			"$(1)/usr/lib/lua/luci/i18n/asclash.zh-cn.lmo"; \
	fi
endef

define Package/$(PKG_NAME)/preinst
#!/bin/sh
ROOT="$${IPKG_INSTROOT:-}"
CLASH_DIR="$${ROOT}/opt/clash"
mkdir -p "$$CLASH_DIR" 2>/dev/null || exit 1
write_upgrade_copy() {
	source="$$1"
	destination="$$2"
	temp="$${destination}.tmp.$$$$"
	rm -f "$$temp"
	cp -p "$$source" "$$temp" && mv -f "$$temp" "$$destination" || {
		rm -f "$$temp"
		return 1
	}
}
if [ "$${PKG_UPGRADE:-}" = "1" ]; then
	[ ! -f "$$CLASH_DIR/config.yaml" ] || \
		write_upgrade_copy "$$CLASH_DIR/config.yaml" "$$CLASH_DIR/.asclash-config-upgrade-pending" || exit 1
	if [ -z "$$ROOT" ] && [ ! -f /tmp/asclash-package-upgrade-state ]; then
		upgrade_state=stopped
		if pidof clash >/dev/null 2>&1; then
			upgrade_state=running
		elif [ -L /etc/rc.d/S21clash ] && \
		     ! grep -q 'record_package_upgrade_state()' /etc/init.d/clash 2>/dev/null; then
			# Legacy init scripts were stopped before preinst and could not save
			# running state; an enabled link is the safest available fallback.
			upgrade_state=running
		fi
		printf '%s\n' "$$upgrade_state" > /tmp/asclash-package-upgrade-state || exit 1
	fi
else
	[ ! -f "$$CLASH_DIR/config.yaml" ] || \
		write_upgrade_copy "$$CLASH_DIR/config.yaml" "$$CLASH_DIR/.asclash-config-upgrade-pending" || exit 1
	printf '%s\n' PENDING > "$$CLASH_DIR/.first-install-pending" || exit 1
fi
[ ! -f "$$CLASH_DIR/.dns_backup" ] || \
	write_upgrade_copy "$$CLASH_DIR/.dns_backup" "$$CLASH_DIR/.asclash-dns-upgrade-pending" || exit 1
exit 0
endef

define Package/$(PKG_NAME)/postinst
#!/bin/sh
ROOT="$${IPKG_INSTROOT:-}"
CLASH_DIR="$${ROOT}/opt/clash"
INIT_SCRIPT="$${ROOT}/etc/init.d/clash"
if [ -f "$$INIT_SCRIPT" ]; then
	chown 0:0 "$$INIT_SCRIPT" || exit 1
	chmod 0755 "$$INIT_SCRIPT" || exit 1
fi

if [ -f "$$CLASH_DIR/.asclash-config-upgrade-pending" ]; then
	mv -f "$$CLASH_DIR/.asclash-config-upgrade-pending" "$$CLASH_DIR/config.yaml" || exit 1
	rm -f "$$CLASH_DIR/.config.yaml.upgrade.bak"
elif [ -f "$$CLASH_DIR/.config.yaml.upgrade.bak" ]; then
	mv -f "$$CLASH_DIR/.config.yaml.upgrade.bak" "$$CLASH_DIR/config.yaml" || exit 1
	FIRST_INSTALL=0
fi
if [ "$${PKG_UPGRADE:-}" = "1" ]; then
	FIRST_INSTALL=0
else
	FIRST_INSTALL=1
fi

if [ -f "$$CLASH_DIR/.asclash-dns-upgrade-pending" ]; then
	if [ -f "$$CLASH_DIR/.dns_backup" ]; then
		rm -f "$$CLASH_DIR/.asclash-dns-upgrade-pending"
	else
		mv -f "$$CLASH_DIR/.asclash-dns-upgrade-pending" "$$CLASH_DIR/.dns_backup" || exit 1
	fi
fi

if [ "$$FIRST_INSTALL" = "1" ] && [ ! -f "$$CLASH_DIR/.first-install-pending" ]; then
	printf '%s\n' PENDING > "$$CLASH_DIR/.first-install-pending" || exit 1
fi
if [ -f "$$CLASH_DIR/.first-install-pending" ] && [ -f "$$CLASH_DIR/config.yaml" ]; then
	first_install_hash=$$(md5sum "$$CLASH_DIR/config.yaml" 2>/dev/null | cut -d' ' -f1)
	[ -n "$$first_install_hash" ] || exit 1
	temp_marker="$$CLASH_DIR/.first-install-pending.tmp.$$$$"
	printf '%s\n' "$$first_install_hash" > "$$temp_marker" && mv -f "$$temp_marker" "$$CLASH_DIR/.first-install-pending" || {
		rm -f "$$temp_marker"
		exit 1
	}
fi

if [ -z "$$ROOT" ]; then
	/etc/init.d/rpcd reload
	rm -f /tmp/luci-*

	# On first install the default config.yaml is just a usable example
	# (no real proxies configured). Prevent auto-start on next boot so the
	# user can edit /opt/clash/config.yaml first. "Start Service" in LuCI
	# re-enables it via `/etc/init.d/clash enable`.
	if [ "$$FIRST_INSTALL" = "1" ]; then
		/etc/init.d/clash disable 2>/dev/null || true
	fi

	# Ensure periodic clash-rules update cron job exists
	CRON_FILE="/etc/crontabs/root"
	CRON_LINE="*/30 * * * * /opt/clash/bin/clash-rules update >/dev/null 2>&1"

	[ -f "$$CRON_FILE" ] || touch "$$CRON_FILE"
	if ! grep -Fq "/opt/clash/bin/clash-rules update" "$$CRON_FILE" 2>/dev/null; then
		echo "$$CRON_LINE" >> "$$CRON_FILE"
		/etc/init.d/cron restart >/dev/null 2>&1 || true
	fi
else
	"$$ROOT/etc/rc.common" "$$INIT_SCRIPT" disable 2>/dev/null || true
fi
exit 0
endef

define Package/$(PKG_NAME)/postrm
#!/bin/sh
case "$$1" in
	upgrade|failed-upgrade|abort-upgrade)
		# opkg calls the old postrm during upgrades; preserve runtime state.
		exit 0
		;;
esac
[ -n "$$IPKG_INSTROOT" ] || {
	# Clean up cron job for clash-rules update, if present
	CRON_FILE="/etc/crontabs/root"
	if [ -f "$$CRON_FILE" ]; then
		sed -i '\|/opt/clash/bin/clash-rules update|d' "$$CRON_FILE" 2>/dev/null || true
		/etc/init.d/cron restart >/dev/null 2>&1 || true
	fi

	rm -rf /opt/clash/ui
	rm -f /opt/clash/ruleset
	# A remaining DNS backup means stop/restore could not verify recovery; keep it.
	rm -rf /tmp/clash
	rm -f /tmp/asclash-package-upgrade-state /opt/clash/.first-install-pending
	rm -rf /www/luci-static/resources/view/asclash /www/luci-static/resources/view/ssclash
	rm -f /usr/lib/lua/luci/i18n/asclash.*.lmo /usr/lib/lua/luci/i18n/ssclash.*.lmo
	rm -f /etc/hotplug.d/iface/40-clash
	rm -f /etc/hotplug.d/net/99-clash-tun
	rm -f /etc/apk/protected_paths.d/asclash.list /etc/apk/protected_paths.d/ssclash.list
}
endef

$(eval $(call BuildPackage,$(PKG_NAME)))

# Copyright 2024-2026 ZeroChaos (https://github.com/zerolabnet/SSClash)
# ASClash fork modifications copyright 2026 Desonator (https://github.com/Desonator/ASClash)
# This is free software, licensed under the GNU General Public License v2.

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-asclash
PKG_VERSION:=4.10.0.0
PKG_RELEASE:=1
PKG_MAINTAINER:=Desonator <https://github.com/Desonator>

# rpcd's rc.list only exposes init scripts owned by root:root.
PKG_FILE_MODES:=/etc/init.d/clash:root:root:0755

LUCI_TITLE:=ASClash LuCI Support
# Policy snapshots need the numeric route protocol from iproute2.
LUCI_DEPENDS:=+luci-base +coreutils-base64 +firewall4 +kmod-nft-tproxy +kmod-tun +curl +ip
ASCLASH_LANGS:=ru zh-cn
LUCI_PKGARCH:=$(ARCH_PACKAGES)

PKG_BUILD_DEPENDS:=luci-base/host

ASCLASH_CARGO ?= cargo
ASCLASH_TARGET_aarch64_cortex-a53:=aarch64-unknown-linux-musl
ASCLASH_TARGET_x86_64:=x86_64-unknown-linux-musl
ASCLASH_TARGET_arm_cortex-a7_neon-vfpv4:=armv7-unknown-linux-musleabihf
ASCLASH_TARGET:=$(ASCLASH_TARGET_$(ARCH_PACKAGES))
ASCLASH_MACHINE_aarch64_cortex-a53:=AArch64
ASCLASH_MACHINE_x86_64:=Advanced Micro Devices X86-64
ASCLASH_MACHINE_arm_cortex-a7_neon-vfpv4:=ARM

include $(INCLUDE_DIR)/package.mk

# Rust release binaries are already stripped. Preserve the ELF section table.
RSTRIP:=:

define Package/$(PKG_NAME)
	SECTION:=luci
	CATEGORY:=LuCI
	SUBMENU:=3. Applications
	TITLE:=$(LUCI_TITLE)
	DEPENDS:=$(LUCI_DEPENDS) $(if $(CONFIG_USE_APK),!luci-app-ssclash)
	PKGARCH:=$(LUCI_PKGARCH)
	CONFLICTS:=luci-app-ssclash
endef

define Package/$(PKG_NAME)/description
	LuCI interface for ASClash (Advanced Simple Clash), an OpenWrt Clash manager.
endef

define Build/Prepare
	# No preparation steps required
endef

# Use the SDK linker and archiver for Rust and the bundled zstd native code.
define Build/Compile/Helper
	@test -n "$(ASCLASH_TARGET)" || { echo "Unsupported ASClash architecture: $(ARCH_PACKAGES)" >&2; exit 1; }
	mkdir -p $(PKG_BUILD_DIR)
	$(if $(ASCLASH_RUST_HELPER),$(Build/Compile/Prebuilt),$(Build/Compile/Cargo))
	@cd "$(PKG_BUILD_DIR)" && LC_ALL=C $(TARGET_CROSS)readelf -h -l -d asclash-helper > helper.elf && \
		grep -Exq ' +Machine: +$(ASCLASH_MACHINE_$(ARCH_PACKAGES))' helper.elf && ! grep -Eq 'INTERP|NEEDED' helper.elf
endef

define Build/Compile/Cargo
	ASCLASH_CARGO="$(ASCLASH_CARGO)" sh ./src/helper/build.sh "$(ASCLASH_TARGET)" "$(TARGET_CROSS)gcc" "$(PKG_BUILD_DIR)/cargo" "$(PKG_BUILD_DIR)/asclash-helper"
endef

define Build/Compile/Prebuilt
	$(INSTALL_BIN) "$(ASCLASH_RUST_HELPER)" "$(PKG_BUILD_DIR)/asclash-helper"
	@cd "$(PKG_BUILD_DIR)" && printf '%s  asclash-helper\n' "$(ASCLASH_RUST_SHA256)" | sha256sum -c -
endef

define Build/Compile
	@if LC_ALL=C grep -IlP '\r' ./rootfs/etc/init.d/* ./rootfs/etc/hotplug.d/*/* ./rootfs/opt/clash/bin/*; then \
		echo "Packaged shell scripts must use LF line endings" >&2; exit 1; \
	fi
	$(Build/Compile/Helper)
	@mkdir -p $(PKG_BUILD_DIR)/po
	@set -e; $(foreach lang,$(ASCLASH_LANGS), \
		$(STAGING_DIR_HOSTPKG)/bin/po2lmo "./po/$(lang)/asclash.po" \
			"$(PKG_BUILD_DIR)/po/asclash.$(lang).lmo";)
endef

define Package/$(PKG_NAME)/conffiles
/opt/clash/config.yaml
endef

define Package/Install/Helper
	$(INSTALL_DIR) $(1)/opt/clash/lib/grouped-go
	$(INSTALL_BIN) "$(PKG_BUILD_DIR)/asclash-helper" $(1)/opt/clash/lib/asclash-helper
	ln -sf ../asclash-helper $(1)/opt/clash/lib/grouped-go/cidr-intersect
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
	$(INSTALL_BIN) ./rootfs/opt/clash/bin/asclash-bypass-dns $(1)/opt/clash/bin/
	$(INSTALL_BIN) ./rootfs/opt/clash/bin/asclash-bypass-dns-watch $(1)/opt/clash/bin/
	$(INSTALL_BIN) ./rootfs/opt/clash/bin/asclash-recovery-watch $(1)/opt/clash/bin/
	$(Package/Install/Helper)
	$(INSTALL_DIR) $(1)/opt/clash/lib
	$(INSTALL_DATA) ./rootfs/opt/clash/lib/yaml-scalar.sh $(1)/opt/clash/lib/
	$(INSTALL_DATA) ./rootfs/opt/clash/lib/asclash-core-paths.sh $(1)/opt/clash/lib/
	$(INSTALL_DATA) ./rootfs/opt/clash/lib/asclash-core-assets.sh $(1)/opt/clash/lib/
	$(INSTALL_DATA) ./rootfs/opt/clash/lib/asclash-dns-listener.sh $(1)/opt/clash/lib/
	touch $(1)/opt/clash/lib/native-runtime
	$(INSTALL_BIN) ./rootfs/opt/clash/bin/asclash-api $(1)/opt/clash/bin/
	$(INSTALL_BIN) ./rootfs/opt/clash/bin/asclash-offload $(1)/opt/clash/bin/
	$(INSTALL_BIN) ./rootfs/opt/clash/bin/asclash-reload $(1)/opt/clash/bin/
	$(INSTALL_BIN) ./rootfs/opt/clash/bin/asclash-update $(1)/opt/clash/bin/
	$(INSTALL_BIN) ./rootfs/opt/clash/bin/asclash-maintenance $(1)/opt/clash/bin/
	$(INSTALL_BIN) ./rootfs/opt/clash/bin/asclash-operations $(1)/opt/clash/bin/
	$(INSTALL_BIN) ./rootfs/opt/clash/bin/asclash-kernel-install $(1)/opt/clash/bin/
	$(INSTALL_BIN) ./rootfs/opt/clash/bin/asclash-config-save $(1)/opt/clash/bin/
	$(INSTALL_BIN) ./rootfs/opt/clash/bin/asclash-dashboard $(1)/opt/clash/bin/

	$(INSTALL_DIR) $(1)/opt/clash
	$(INSTALL_DATA) ./rootfs/opt/clash/config.yaml $(1)/opt/clash/
	sha256sum ./rootfs/opt/clash/config.yaml | cut -d ' ' -f1 > $(1)/opt/clash/lib/config-default.sha256
	test -s $(1)/opt/clash/lib/config-default.sha256

	$(INSTALL_DIR) $(1)/usr/share/nftables.d/ruleset-post
	$(INSTALL_DATA) ./rootfs/usr/share/nftables.d/ruleset-post/90-asclash-tun.nft $(1)/usr/share/nftables.d/ruleset-post/

	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./rootfs/usr/share/luci/menu.d/luci-app-asclash.json $(1)/usr/share/luci/menu.d/

	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./rootfs/usr/share/rpcd/acl.d/luci-app-asclash.json $(1)/usr/share/rpcd/acl.d/

	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/asclash
	$(CP) ./rootfs/www/luci-static/resources/view/asclash/* $(1)/www/luci-static/resources/view/asclash/
	$(SED) "s/^const ASCLASH_VERSION = .*;/const ASCLASH_VERSION = '$(PKG_VERSION)';/" $(1)/www/luci-static/resources/view/asclash/utils.js
	$(INSTALL_DIR) $(1)/www/cgi-bin
	$(INSTALL_BIN) ./rootfs/www/cgi-bin/asclash-direct-export $(1)/www/cgi-bin/

	$(INSTALL_DIR) $(1)/opt/clash/lst

ifdef CONFIG_USE_APK
	$(INSTALL_DIR) $(1)/etc/apk/protected_paths.d
	$(INSTALL_DATA) ./rootfs/etc/apk/protected_paths.d/asclash.list $(1)/etc/apk/protected_paths.d/
endif

	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/i18n
	@set -e; $(foreach lang,$(ASCLASH_LANGS), \
		$(INSTALL_DATA) "$(PKG_BUILD_DIR)/po/asclash.$(lang).lmo" \
			"$(1)/usr/lib/lua/luci/i18n/asclash.$(lang).lmo";)
endef

define Package/$(PKG_NAME)/preinst
#!/bin/sh
CLASH_DIR="$${IPKG_INSTROOT:-}/opt/clash"
mkdir -p "$$CLASH_DIR" || exit 1
CONFIG_BACKUP="$$CLASH_DIR/.config.yaml.upgrade.bak"
LIVE="$$CLASH_DIR/config.yaml"
DEFAULT_HASH="$$CLASH_DIR/lib/config-default.sha256"
# An interrupted unpack can leave either the template or a newer user edit.
# Only a verified template can be discarded in favour of the saved file.
if [ -e "$$CONFIG_BACKUP" ] || [ -L "$$CONFIG_BACKUP" ]; then
	[ ! -d "$$CONFIG_BACKUP" ] || exit 1
	if [ -L "$$LIVE" ] || [ -f "$$LIVE" ]; then
		if [ ! -L "$$LIVE" ] && [ ! -L "$$CONFIG_BACKUP" ] &&
		   cmp -s "$$LIVE" "$$CONFIG_BACKUP"; then
			:
		elif [ -L "$$LIVE" ] && [ -L "$$CONFIG_BACKUP" ] &&
		     a="$$(readlink "$$LIVE" && printf .)" && b="$$(readlink "$$CONFIG_BACKUP" && printf .)" && [ "$$a" = "$$b" ]; then
			:
		elif [ ! -L "$$LIVE" ] && [ -f "$$DEFAULT_HASH" ] &&
		     digest="$$(sha256sum "$$LIVE")" && [ "$${digest%% *}" = "$$(cat "$$DEFAULT_HASH")" ]; then
			:
		else
			conflict="$$(mktemp "$$CLASH_DIR/.config-upgrade-conflict.XXXXXX")" || exit 1
			mv -f "$$CONFIG_BACKUP" "$$conflict" || exit 1
			printf 'ASClash: previous configuration saved at %s\n' "$$conflict" >&2
		fi
	fi
fi
if { [ -f "$$LIVE" ] || [ -L "$$LIVE" ]; } &&
   [ ! -e "$$CONFIG_BACKUP" ] && [ ! -L "$$CONFIG_BACKUP" ]; then
	CONFIG_STAGE="$$(mktemp -d "$$CLASH_DIR/.config.yaml.upgrade.XXXXXX")" || exit 1
	if ! cp -a "$$CLASH_DIR/config.yaml" "$$CONFIG_STAGE/config.yaml" ||
	   ! mv "$$CONFIG_STAGE/config.yaml" "$$CONFIG_BACKUP"; then
		rm -rf "$$CONFIG_STAGE"
		exit 1
	fi
	rmdir "$$CONFIG_STAGE" || exit 1
fi
# Older packages own files in ui/ and may remove them during upgrade.
UI_BACKUP="$$CLASH_DIR/.ui-upgrade"
UI_PREVIOUS="$$UI_BACKUP.previous"
if [ ! -d "$$UI_BACKUP" ] && [ -d "$$UI_PREVIOUS" ]; then
	mv "$$UI_PREVIOUS" "$$UI_BACKUP" || exit 1
fi
merge_previous_ui() (
	if [ -d "$$1" ] && [ ! -L "$$1" ] && [ -d "$$2" ] && [ ! -L "$$2" ]; then
		for entry in "$$1"/* "$$1"/.[!.]* "$$1"/..?*; do
			[ -e "$$entry" ] || [ -L "$$entry" ] || continue
			merge_previous_ui "$$entry" "$$2/$${entry##*/}" "$$3/$${entry##*/}" || exit 1
		done
	elif [ ! -e "$$2" ] && [ ! -L "$$2" ]; then
		cp -a "$$1" "$$2"
	elif [ -f "$$1" ] && [ ! -L "$$1" ] && [ -f "$$2" ] && [ ! -L "$$2" ] &&
	     cmp -s "$$1" "$$2"; then
		return 0
	elif [ -L "$$1" ] && [ -L "$$2" ] &&
	     old_link="$$(readlink "$$1" && printf .)" &&
	     current_link="$$(readlink "$$2" && printf .)" &&
	     [ "$$old_link" = "$$current_link" ]; then
		return 0
	else
		# A retry cannot distinguish a user edit from a file left by unpacking.
		mkdir -p "$${3%/*}" && cp -a "$$1" "$$3"
	fi
)
if [ -e "$$CLASH_DIR/ui" ] || [ -L "$$CLASH_DIR/ui" ]; then
	UI_STAGE="$$(mktemp -d "$$CLASH_DIR/.ui-upgrade.XXXXXX")" || exit 1
	if ! cp -a "$$CLASH_DIR/ui" "$$UI_STAGE/ui"; then
		rm -rf "$$UI_STAGE"
		exit 1
	fi
	if [ -e "$$UI_BACKUP/ui" ] || [ -L "$$UI_BACKUP/ui" ]; then
		UI_CONFLICTS="$$(mktemp -d "$$CLASH_DIR/.ui-upgrade-conflicts.XXXXXX")" || {
			rm -rf "$$UI_STAGE"
			exit 1
		}
		if ! merge_previous_ui "$$UI_BACKUP/ui" "$$UI_STAGE/ui" "$$UI_CONFLICTS/ui"; then
			rm -rf "$$UI_STAGE" "$$UI_CONFLICTS"
			exit 1
		fi
		if [ -e "$$UI_CONFLICTS/ui" ] || [ -L "$$UI_CONFLICTS/ui" ]; then
			printf 'ASClash: previous dashboard files with conflicts saved in %s\n' "$$UI_CONFLICTS" >&2
		else
			rmdir "$$UI_CONFLICTS" || exit 1
		fi
	fi
	# A retry captures the current files first. Keep the earlier snapshot
	# until the merged replacement has been published.
	if [ -d "$$UI_BACKUP" ]; then
		if ! rm -rf "$$UI_PREVIOUS" || ! mv "$$UI_BACKUP" "$$UI_PREVIOUS"; then
			rm -rf "$$UI_STAGE"
			exit 1
		fi
	fi
	if ! mv "$$UI_STAGE" "$$UI_BACKUP"; then
		rm -rf "$$UI_STAGE"
		exit 1
	fi
	rm -rf "$$UI_PREVIOUS" || exit 1
fi
exit 0
endef

define Package/$(PKG_NAME)/postinst
#!/bin/sh
if [ -n "$$IPKG_INSTROOT" ]; then
	INIT_SCRIPT="$$IPKG_INSTROOT/etc/init.d/clash"
else
	INIT_SCRIPT="/etc/init.d/clash"
fi
if [ -f "$$INIT_SCRIPT" ]; then
	chown 0:0 "$$INIT_SCRIPT" || exit 1
	chmod 0755 "$$INIT_SCRIPT" || exit 1
fi
CLASH_DIR="$${IPKG_INSTROOT:-}/opt/clash"
if [ -f "$$CLASH_DIR/.config.yaml.upgrade.bak" ] || [ -L "$$CLASH_DIR/.config.yaml.upgrade.bak" ]; then
	[ ! -d "$$CLASH_DIR/config.yaml" ] || exit 1
	# Package managers may retry configuration without re-running preinst.
	live="$$CLASH_DIR/config.yaml"
	saved="$$CLASH_DIR/.config.yaml.upgrade.bak"
	hash="$$CLASH_DIR/lib/config-default.sha256"
	if { [ ! -e "$$live" ] && [ ! -L "$$live" ]; } ||
	   { [ -f "$$live" ] && [ ! -L "$$live" ] && [ -f "$$hash" ] &&
	     digest="$$(sha256sum "$$live")" && [ "$${digest%% *}" = "$$(cat "$$hash")" ]; }; then
		mv "$$saved" "$$live" || exit 1
	elif { [ -f "$$live" ] && [ ! -L "$$live" ] && [ ! -L "$$saved" ] && cmp -s "$$live" "$$saved"; } ||
	     { [ -L "$$live" ] && [ -L "$$saved" ] &&
	       a="$$(readlink "$$live" && printf .)" && b="$$(readlink "$$saved" && printf .)" && [ "$$a" = "$$b" ]; }; then
		rm -f "$$saved" || exit 1
	else
		conflict="$$(mktemp "$$CLASH_DIR/.config-upgrade-conflict.XXXXXX")" || exit 1
		mv -f "$$saved" "$$conflict" || exit 1
		printf 'ASClash: previous configuration saved at %s\n' "$$conflict" >&2
	fi
	FIRST_INSTALL=0
elif [ "$${PKG_UPGRADE:-}" = "1" ]; then
	FIRST_INSTALL=0
else
	FIRST_INSTALL=1
fi
UI_BACKUP="$$CLASH_DIR/.ui-upgrade"
UI_PREVIOUS="$$UI_BACKUP.previous"
if [ ! -d "$$UI_BACKUP" ] && [ -d "$$UI_PREVIOUS" ]; then
	mv "$$UI_PREVIOUS" "$$UI_BACKUP" || exit 1
fi
restore_ui() (
	if [ -d "$$1" ] && [ ! -L "$$1" ] && [ -d "$$2" ] && [ ! -L "$$2" ]; then
		for entry in "$$1"/* "$$1"/.[!.]* "$$1"/..?*; do
			[ -e "$$entry" ] || [ -L "$$entry" ] || continue
			restore_ui "$$entry" "$$2/$${entry##*/}" || exit 1
		done
	else
		# Replace the entry itself, including any conflicting symlink.
		rm -rf "$$2" && cp -a "$$1" "$$2"
	fi
)
if [ -d "$$UI_BACKUP" ]; then
	if [ ! -e "$$CLASH_DIR/ui" ] && [ ! -L "$$CLASH_DIR/ui" ]; then
		mv "$$UI_BACKUP/ui" "$$CLASH_DIR/ui" || exit 1
	else
		restore_ui "$$UI_BACKUP/ui" "$$CLASH_DIR/ui" || exit 1
	fi
	rm -rf "$$UI_PREVIOUS" "$$UI_BACKUP" || exit 1
fi
[ -n "$$IPKG_INSTROOT" ] || {
	/etc/init.d/rpcd reload
	rm -f /tmp/luci-indexcache

	# On first install the default config.yaml is just a usable example
	# (no real proxies configured). Prevent auto-start on next boot so the
	# user can edit /opt/clash/config.yaml first. "Start Service" in LuCI
	# re-enables it via `/etc/init.d/clash enable`.
	if [ "$$FIRST_INSTALL" = "1" ]; then
		/etc/init.d/clash disable 2>/dev/null || true
		# opkg sources this hook before the automatic start. APK has already
		# called start with pkgname exported and needs no marker.
		if [ "$(CONFIG_USE_APK)" != y ] &&
		   [ ! -e "$$CLASH_DIR/bin/clash" ] && [ ! -L "$$CLASH_DIR/bin/clash" ]; then
			mkdir "/var/run/asclash-first-start.$$$$" || exit 1
		fi
	fi

	# Arm the procd timer on upgrades even if the running core is kept.
	/etc/init.d/clash recover_watch_sync || exit 1
	# Retain the firewall list refresh; migrate only our exact old job.
	CRON_ENTRY="/etc/crontabs/root"
	CRON_RETRY="/var/run/asclash-source-cron.retry"
	CRON_RULES="*/30 * * * * /opt/clash/bin/clash-rules update >/dev/null 2>&1"
	CRON_RECOVER="* * * * * [ -x /etc/init.d/clash ] && /etc/init.d/clash recover_core >/dev/null 2>&1"

	(
		exec 9>>/var/run/asclash-source-cron.flock || exit 1
		flock 9 || exit 1
		CRON_LINKED=false
		[ ! -L "$$CRON_ENTRY" ] || CRON_LINKED=true
		CRON_FILE=$$(readlink -fn "$$CRON_ENTRY" && printf '.') || exit 1
		CRON_FILE=$${CRON_FILE%.}
		[ "$$CRON_LINKED" != true ] || [ -f "$$CRON_FILE" ] || exit 1
		cron_destination_matches() {
			CRON_CURRENT=$$(readlink -fn "$$CRON_ENTRY" && printf '.') || return 1
			[ "$${CRON_CURRENT%.}" = "$$CRON_FILE" ] && [ ! -L "$$CRON_FILE" ] || return 1
			case "$$CRON_LINKED" in
				true) [ -L "$$CRON_ENTRY" ] && [ -f "$$CRON_FILE" ] ;;
				*) [ ! -L "$$CRON_ENTRY" ] && { [ ! -e "$$CRON_ENTRY" ] || [ -f "$$CRON_ENTRY" ]; } ;;
			esac
		}
		[ -f "$$CRON_FILE" ] || touch "$$CRON_FILE" || exit 1
		CRON_SNAPSHOT=""
		CRON_STAGE=""
		CRON_PUBLISHED=""
		cron_metadata() {
			local listing
			listing=$$(LC_ALL=C ls -ldn -- "$$1") || return 1
			printf '%s\\n' "$$listing" | awk '
				NR == 1 && NF >= 4 && $$3 ~ /^[0-9]+$$/ && $$4 ~ /^[0-9]+$$/ {
					print $$1 ":" $$3 ":" $$4
					ok = 1
				}
				END { if (!ok) exit 1 }
			'
		}
		cron_matches_file() {
			local saved current
			cmp -s "$$1" "$$CRON_FILE" || return 1
			saved=$$(cron_metadata "$$1") && current=$$(cron_metadata "$$CRON_FILE") || return 1
			[ "$$saved" = "$$current" ] && cron_destination_matches
		}
		trap 'rm -f "$$CRON_SNAPSHOT" "$$CRON_STAGE" "$$CRON_PUBLISHED"' EXIT
		CRON_SNAPSHOT="$$(mktemp "$$CRON_FILE.asclash-prev.XXXXXX")" || exit 1
		CRON_STAGE="$$(mktemp "$$CRON_FILE.asclash.XXXXXX")" || exit 1
		cp -p "$$CRON_FILE" "$$CRON_SNAPSHOT" || exit 1
		cp -p "$$CRON_SNAPSHOT" "$$CRON_STAGE" || exit 1
		awk -v obsolete="$$CRON_RECOVER" -v rules="$$CRON_RULES" '
			$$0 == obsolete { next }
			$$0 == rules { seen = 1 }
			{ print }
			END { if (!seen) print rules }
		' "$$CRON_SNAPSHOT" > "$$CRON_STAGE" || exit 1
		if ! cmp -s "$$CRON_STAGE" "$$CRON_SNAPSHOT"; then
			CRON_PUBLISHED="$$(mktemp "$$CRON_FILE.asclash-published.XXXXXX")" || exit 1
			cp -p "$$CRON_STAGE" "$$CRON_PUBLISHED" || exit 1
			: > "$$CRON_RETRY" || exit 1
			cron_matches_file "$$CRON_SNAPSHOT" || exit 1
			mv -f "$$CRON_STAGE" "$$CRON_FILE" || exit 1
		fi
		if [ -e "$$CRON_RETRY" ]; then
			if ! /etc/init.d/cron restart >/dev/null 2>&1; then
				# Restore only our own write, preserving any concurrent edit.
				if [ -n "$$CRON_PUBLISHED" ] && cron_matches_file "$$CRON_PUBLISHED"; then
					mv -f "$$CRON_SNAPSHOT" "$$CRON_FILE" || exit 1
					/etc/init.d/cron restart >/dev/null 2>&1 && rm -f "$$CRON_RETRY"
				fi
				exit 1
			fi
			rm -f "$$CRON_RETRY" || exit 1
		fi
	) || exit 1
	/opt/clash/bin/asclash-config-save source sync-cron || exit 1
	/opt/clash/bin/asclash-maintenance migrate >/dev/null ||
		echo "ASClash: maintenance deferred, check Diagnostics" >&2
}
exit 0
endef

define Package/$(PKG_NAME)/postrm
#!/bin/sh

# opkg may run the old removal hook while replacing a package.
[ "$${PKG_UPGRADE:-}" != "1" ] || exit 0
[ "$${1:-}" != "upgrade" ] || exit 0
[ -n "$$IPKG_INSTROOT" ] || {
	POSTRM_RC=0
	if WATCH_STATUS=$$(ubus call service list '{"name":"asclash-recovery"}') &&
	   { [ "$$(printf '%s\n' "$$WATCH_STATUS" | awk '{ gsub(/[[:space:]]/, ""); printf "%s", $$0 }')" = '{}' ] ||
	     ubus call service delete '{"name":"asclash-recovery"}' >/dev/null; }; then
		rm -f /tmp/asclash-recovery-status || POSTRM_RC=1
	else
		echo "ASClash: could not stop the DNS recovery timer" >&2
		POSTRM_RC=1
	fi
	# Remove the exact cron entries emitted by ASClash releases.
	CRON_ENTRY="/etc/crontabs/root"
	CRON_RETRY="/var/run/asclash-source-cron.retry"
	(
		exec 9>>/var/run/asclash-source-cron.flock || exit 1
		flock 9 || exit 1
		CRON_LINKED=false
		[ ! -L "$$CRON_ENTRY" ] || CRON_LINKED=true
		CRON_FILE=$$(readlink -fn "$$CRON_ENTRY" && printf '.') || exit 1
		CRON_FILE=$${CRON_FILE%.}
		[ "$$CRON_LINKED" != true ] || [ -f "$$CRON_FILE" ] || exit 1
		cron_destination_matches() {
			CRON_CURRENT=$$(readlink -fn "$$CRON_ENTRY" && printf '.') || return 1
			[ "$${CRON_CURRENT%.}" = "$$CRON_FILE" ] && [ ! -L "$$CRON_FILE" ] || return 1
			case "$$CRON_LINKED" in
				true) [ -L "$$CRON_ENTRY" ] && [ -f "$$CRON_FILE" ] ;;
				*) [ ! -L "$$CRON_ENTRY" ] && { [ ! -e "$$CRON_ENTRY" ] || [ -f "$$CRON_ENTRY" ]; } ;;
			esac
		}
		cron_metadata() {
			local listing
			listing=$$(LC_ALL=C ls -ldn -- "$$1") || return 1
			printf '%s\\n' "$$listing" | awk '
				NR == 1 && NF >= 4 && $$3 ~ /^[0-9]+$$/ && $$4 ~ /^[0-9]+$$/ {
					print $$1 ":" $$3 ":" $$4
					ok = 1
				}
				END { if (!ok) exit 1 }
			'
		}
		if [ -f "$$CRON_FILE" ]; then
			CRON_SNAPSHOT=""
			CRON_STAGE=""
			trap 'rm -f "$$CRON_SNAPSHOT" "$$CRON_STAGE"' EXIT
			CRON_SNAPSHOT="$$(mktemp "$$CRON_FILE.asclash-prev.XXXXXX")" || exit 1
			CRON_STAGE="$$(mktemp "$$CRON_FILE.asclash.XXXXXX")" || exit 1
			cp -p "$$CRON_FILE" "$$CRON_SNAPSHOT" || exit 1
			cp -p "$$CRON_SNAPSHOT" "$$CRON_STAGE" || exit 1
			awk '
				BEGIN {
					source_job = "/opt/clash/bin/asclash-config-save source tick >/dev/null 2>&1"
					daily = "* * * * * " source_job
					interval = "*/15 * * * * " source_job
					marker = " # ASCLASH:CONFIG-SOURCE"
					rules = "*/30 * * * * /opt/clash/bin/clash-rules update >/dev/null 2>&1"
					recover = "* * * * * [ -x /etc/init.d/clash ] && /etc/init.d/clash recover_core >/dev/null 2>&1"
				}
				$$0 != rules && $$0 != recover && $$0 != daily && $$0 != interval &&
				$$0 != daily marker && $$0 != interval marker
			' "$$CRON_SNAPSHOT" > "$$CRON_STAGE" || exit 1
			if ! cmp -s "$$CRON_STAGE" "$$CRON_SNAPSHOT"; then
				: > "$$CRON_RETRY" || exit 1
				cmp -s "$$CRON_SNAPSHOT" "$$CRON_FILE" || exit 1
				CRON_SAVED_ATTRS=$$(cron_metadata "$$CRON_SNAPSHOT") || exit 1
				CRON_CURRENT_ATTRS=$$(cron_metadata "$$CRON_FILE") || exit 1
				[ "$$CRON_SAVED_ATTRS" = "$$CRON_CURRENT_ATTRS" ] && cron_destination_matches || exit 1
				mv -f "$$CRON_STAGE" "$$CRON_FILE" || exit 1
			fi
		fi
		if [ -e "$$CRON_RETRY" ]; then
			/etc/init.d/cron restart >/dev/null 2>&1 && rm -f "$$CRON_RETRY"
		fi
	) || {
		echo "ASClash: could not clean up scheduled cron jobs" >&2
		POSTRM_RC=1
	}

	rm -f /opt/clash/ruleset
	# Keep a remaining .dns_backup for recovery if DNS rollback failed.
	rm -rf /tmp/clash
	rm -rf /www/luci-static/resources/view/asclash /www/luci-static/resources/view/ssclash
	rm -f /usr/lib/lua/luci/i18n/asclash.*.lmo /usr/lib/lua/luci/i18n/ssclash.*.lmo
	rm -f /opt/clash/.config.yaml.upgrade.bak
	rm -f /etc/hotplug.d/iface/40-clash
	rm -f /etc/hotplug.d/net/99-clash-tun
	rm -f /etc/apk/protected_paths.d/asclash.list /etc/apk/protected_paths.d/ssclash.list || exit 1
	exit "$$POSTRM_RC"
}
endef

$(eval $(call BuildPackage,$(PKG_NAME)))

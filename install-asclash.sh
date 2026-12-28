#!/bin/sh
# ================================================================
#  ASClash Auto-Installer for OpenWrt
#  Поддерживаемые версии: OpenWrt 22.03+ с firewall4/nftables
#  Архитектуры пакетов: aarch64_cortex-a53, arm_cortex-a7_neon-vfpv4, mipsel_24kc, x86_64
#  https://github.com/Desonator/ASClash
# ================================================================

ASCLASH_API="https://api.github.com/repos/Desonator/ASClash/releases"
ASCLASH_LAST_GO=4.9.1.5
ASCLASH_CHANNEL=stable
OFFICIAL_MIHOMO_REPO="MetaCubeX/mihomo"
PRIZRAK_MIHOMO_REPO="legiz-ru/Prizrak-Core"
MIHOMO_REPO=""
MIHOMO_BASE=""
MIHOMO_API=""
CLASH_BIN="/opt/clash/bin/clash"
ASCLASH_SETTINGS_FILE="/opt/clash/settings"

# ASCLASH_VER и URL пакетов заполняются в fetch_asclash_release()
ASCLASH_VER=""
ASCLASH_APK_URL=""
ASCLASH_IPK_URL=""
PKG_UPDATED=0 # станет 1, если ensure_curl() уже обновил индекс

# ── цвета ───────────────────────────────────────────────────────
# printf '\033[Xm' корректно интерпретируется в любом POSIX sh
if [ -t 1 ] && [ "${TERM:-dumb}" != "dumb" ]; then
    R=$(printf '\033[0;31m') G=$(printf '\033[0;32m') Y=$(printf '\033[1;33m')
    C=$(printf '\033[0;36m') B=$(printf '\033[1m')    N=$(printf '\033[0m')
else
    R='' G='' Y='' C='' B='' N=''
fi
log()  { printf "%s[+]%s %s\n" "$G" "$N" "$*"; }
info() { printf "%s[i]%s %s\n" "$C" "$N" "$*"; }
warn() { printf "%s[!]%s %s\n" "$Y" "$N" "$*"; }
die()  { printf "%s[✗] %s%s\n" "$R" "$*" "$N" >&2; exit 1; }
sep()  { printf "%s%s%s\n"     "$C" "────────────────────────────────────────" "$N"; }

# ================================================================
#  0. Гарантируем наличие curl
#     Вызывается после detect_openwrt (нужен PKG_MGR),
#     но до любых сетевых запросов
# ================================================================
ensure_curl() {
    if command -v curl >/dev/null 2>&1; then
        info "curl: уже установлен ($(curl --version | head -1 | cut -d' ' -f1-2))"
        return 0
    fi

    warn "curl не найден — устанавливаю..."
    if [ "$PKG_MGR" = "apk" ]; then
        apk update  || die "apk update завершился с ошибкой"
        apk add curl || die "Не удалось установить curl"
    else
        opkg update  || die "opkg update завершился с ошибкой"
        opkg install curl || die "Не удалось установить curl"
    fi

    command -v curl >/dev/null 2>&1 || die "curl всё равно недоступен после установки"
    log "curl установлен"

    # Флаг: индекс пакетов уже обновлён — pkg_update() повторно не нужен
    PKG_UPDATED=1
}

# ================================================================
#  1. Версия OpenWrt и пакетный менеджер
# ================================================================
detect_openwrt() {
    [ -f /etc/openwrt_release ] || die "Не найден /etc/openwrt_release — это OpenWrt?"
    . /etc/openwrt_release

    OW_RELEASE="${DISTRIB_RELEASE:-unknown}"
    OW_MAJOR=$(echo "$OW_RELEASE" | cut -d. -f1)

    info "OpenWrt: ${B}${OW_RELEASE}${N}"

    # OpenWrt 25+ использует apk; 21-24 — opkg
    if [ "${OW_MAJOR:-0}" -ge 25 ] 2>/dev/null; then
        PKG_MGR="apk"
    else
        PKG_MGR="opkg"
    fi
    info "Пакетный менеджер: ${B}${PKG_MGR}${N}"

    case "$OW_MAJOR" in
        ''|*[!0-9]*) die "Не удалось определить версию OpenWrt: $OW_RELEASE" ;;
    esac
    [ "$OW_MAJOR" -ge 22 ] || die "Требуется OpenWrt 22.03 или новее с firewall4/nftables; iptables не поддерживается"

    command -v "$PKG_MGR" >/dev/null 2>&1 || die "Не найден пакетный менеджер $PKG_MGR"
}

# ================================================================
#  2. Определение архитектуры → имя файла ядра mihomo
# ================================================================
apk_accepts_arch() {
    if [ -s /etc/apk/arch ]; then
        awk -v arch="$1" '$1 == arch { found=1 } END { exit !found }' /etc/apk/arch
    else
        [ "$(apk --print-arch 2>/dev/null)" = "$1" ]
    fi
}

detect_arch() {
    ARCH_PKG="${DISTRIB_ARCH:-}"
    case "$ARCH_PKG" in
        aarch64_cortex-a53) MIHOMO_ARCH=arm64 ;;
        arm_cortex-a7_neon-vfpv4) MIHOMO_ARCH=armv7 ;;
        mipsel_24kc) MIHOMO_ARCH=mipsle-softfloat ;;
        x86_64) MIHOMO_ARCH=amd64-compatible ;;
        *) die "Архитектура OpenWrt не поддерживается: ${ARCH_PKG:-DISTRIB_ARCH отсутствует}" ;;
    esac
    case "$PKG_MGR" in
        apk)
            apk_accepts_arch "$ARCH_PKG" ||
                die "Архитектура apk не совпадает с $ARCH_PKG"
            ;;
        opkg)
            opkg print-architecture 2>/dev/null | awk -v arch="$ARCH_PKG" '
                $1 == "arch" && $2 == arch { found=1 }
                END { exit !found }
            ' || die "opkg не поддерживает архитектуру $ARCH_PKG"
            ;;
    esac
    info "OpenWrt target: ${DISTRIB_TARGET:-неизвестен}"
    info "Архитектура пакета: $ARCH_PKG; ядро Mihomo: $MIHOMO_ARCH"
}

# ================================================================
#  3. Обновление индекса пакетов
# ================================================================
pkg_update() {
    if [ "$PKG_UPDATED" = "1" ]; then
        info "Индекс пакетов уже обновлён — пропускаю"
        return 0
    fi
    log "Обновление списка пакетов..."
    if [ "$PKG_MGR" = "apk" ]; then
        apk update || die "apk update завершился с ошибкой"
    else
        opkg update || die "opkg update завершился с ошибкой"
    fi
    PKG_UPDATED=1
}

# ================================================================
#  4. Установка зависимостей
# ================================================================
install_deps() {
    local action=install
    [ "$PKG_MGR" != apk ] || action=add
    set -- luci-base coreutils-base64 firewall4 kmod-nft-tproxy kmod-tun curl
    log "Установка зависимостей: $*"
    "$PKG_MGR" "$action" "$@" || die "Ошибка установки зависимостей через $PKG_MGR"
}

# ================================================================
#  5а. Получение последнего релиза ASClash через GitHub API
# ================================================================
installer_has_tty() {
    [ -r /dev/tty ] && [ -w /dev/tty ] || return 1
    # Permission bits alone do not prove that this process has a controlling
    # terminal (cron and remote command runners may still see /dev/tty).
    ( : </dev/tty ) 2>/dev/null
}

choose_mihomo_source() {
    local saved_repo="" default_choice="1" answer="" has_tty="false"
    if [ -f "$ASCLASH_SETTINGS_FILE" ]; then
        saved_repo=$(sed -n 's/^MIHOMO_RELEASE_REPO=//p' "$ASCLASH_SETTINGS_FILE" | head -n 1 | tr -d '\r')
    fi
    [ "$saved_repo" = "$PRIZRAK_MIHOMO_REPO" ] && default_choice="2"

    case "${ASCLASH_KERNEL_SOURCE:-}" in
        official) answer="1" ;;
        prizrak) answer="2" ;;
        "") ;;
        *) die "Неверное значение ASCLASH_KERNEL_SOURCE='${ASCLASH_KERNEL_SOURCE}'. Допустимо: official или prizrak." ;;
    esac

    if [ -z "$answer" ] && installer_has_tty; then
        has_tty="true"
        {
            printf '\nВыберите источник ядра Mihomo:\n'
            printf '  1) Официальный Mihomo (%s)\n' "$OFFICIAL_MIHOMO_REPO"
            printf '  2) Prizrak-Core (%s)\n' "$PRIZRAK_MIHOMO_REPO"
            printf 'Выбор [1/2, Enter — %s]: ' "$default_choice"
        } > /dev/tty
        IFS= read -r answer < /dev/tty || answer=""
    fi

    if [ -z "$answer" ] && [ "$has_tty" != "true" ]; then
        if [ "$saved_repo" = "$OFFICIAL_MIHOMO_REPO" ] || [ "$saved_repo" = "$PRIZRAK_MIHOMO_REPO" ]; then
            answer="$default_choice"
            info "Терминал недоступен; использую ранее сохранённый источник: $saved_repo"
        else
            die "Нельзя показать меню выбора ядра без терминала. Запустите установщик интерактивно или задайте ASCLASH_KERNEL_SOURCE=official либо ASCLASH_KERNEL_SOURCE=prizrak."
        fi
    fi

    [ -n "$answer" ] || answer="$default_choice"
    case "$answer" in
        1) MIHOMO_REPO="$OFFICIAL_MIHOMO_REPO" ;;
        2) MIHOMO_REPO="$PRIZRAK_MIHOMO_REPO" ;;
        *) die "Неверный выбор источника ядра: $answer (допустимо 1 или 2)" ;;
    esac

    MIHOMO_BASE="https://github.com/$MIHOMO_REPO/releases"
    MIHOMO_API="https://api.github.com/repos/$MIHOMO_REPO/releases/latest"
    info "Источник ядра: $MIHOMO_REPO"
}

release_package_url() {
    local json="$1" format="$2" arch="$3" version="$4"
    [ -n "$arch" ] && [ -n "$version" ] || return 1
    printf '%s\n' "$json" | awk -v format="$format" -v arch="$arch" -v version="$version" '
        BEGIN {
            prefix="https://github.com/Desonator/ASClash/releases/download/v" version "/luci-app-asclash"
            tail="_" arch "." format
        }
        {
            while (match($0, /"browser_download_url"[[:space:]]*:[[:space:]]*"[^"]+"/)) {
                url=substr($0,RSTART,RLENGTH)
                $0=substr($0,RSTART+RLENGTH)
                sub(/^[^:]*:[[:space:]]*"/,"",url)
                sub(/"$/,"",url)
                if (index(url,prefix)!=1 || substr(url,length(url)-length(tail)+1)!=tail) continue
                middle=substr(url,length(prefix)+1,length(url)-length(prefix)-length(tail))
                if (substr(middle,1,1)!="_" && (format!="apk" || substr(middle,1,1)!="-")) continue
                if (substr(middle,2,length(version))!=version) continue
                revision=substr(middle,length(version)+2)
                if (revision!="" && revision !~ /^-r[0-9]+$/) continue
                exact=url
                count++
            }
        }
        END { if (count==1) print exact }
    '
}

fetch_asclash_release() {
    local endpoint="$ASCLASH_API/latest" tag pinned=
    if [ "$ASCLASH_CHANNEL" = legacy ] || [ "$ARCH_PKG" = mipsel_24kc ]; then
        pinned=$ASCLASH_LAST_GO
        endpoint="$ASCLASH_API/tags/v$ASCLASH_LAST_GO"
        info "Для $ARCH_PKG выбрана последняя версия на Go — v$ASCLASH_LAST_GO."
    fi
    command -v jsonfilter >/dev/null 2>&1 || die "Для проверки релиза нужен jsonfilter."
    RELEASE_JSON=$(curl -fsSL --connect-timeout 15 --max-time 30 "$endpoint") || {
        [ -z "$pinned" ] || die "Релиз Go v$pinned недоступен. Проверьте, опубликован ли релиз, и есть ли доступ к GitHub. Другую версию установщик не выберет."
        die "Не удалось получить релиз ASClash: $endpoint"
    }
    [ "$(printf '%s' "$RELEASE_JSON" | jsonfilter -e '@.draft')" = false ] &&
        [ "$(printf '%s' "$RELEASE_JSON" | jsonfilter -e '@.prerelease')" = false ] ||
        die "Не найден стабильный релиз ASClash"
    tag=$(printf '%s' "$RELEASE_JSON" | jsonfilter -e '@.tag_name') || die "Не удалось прочитать тег ASClash"
    printf '%s\n' "$tag" | grep -Eq '^v[0-9]+([.][0-9]+){2,3}$' || die "Некорректный тег ASClash"
    ASCLASH_VER=${tag#v}
    if [ -n "$pinned" ] && [ "$ASCLASH_VER" != "$pinned" ]; then
        die "Ожидался релиз ASClash v$ASCLASH_LAST_GO"
    fi
    info "Выбранная версия ASClash: ${B}v${ASCLASH_VER}${N}"

    ASCLASH_APK_URL=$(release_package_url "$RELEASE_JSON" apk "$ARCH_PKG" "$ASCLASH_VER")
    ASCLASH_IPK_URL=$(release_package_url "$RELEASE_JSON" ipk "$ARCH_PKG" "$ASCLASH_VER")

    if [ "$PKG_MGR" = "apk" ]; then
        [ -z "$ASCLASH_APK_URL" ] && die "Не найден пакет .apk ASClash для ${ARCH_PKG:-неизвестной архитектуры}"
        info "Пакет: ${B}${ASCLASH_APK_URL##*/}${N}"
    else
        [ -z "$ASCLASH_IPK_URL" ] && die "Не найден пакет .ipk ASClash для ${ARCH_PKG:-неизвестной архитектуры}"
        info "Пакет: ${B}${ASCLASH_IPK_URL##*/}${N}"
    fi
}

# ================================================================
#  5б. Установка пакета luci-app-asclash
# ================================================================
remove_legacy_package() {
    local legacy_installed=0
    if [ "$PKG_MGR" = "apk" ]; then
        apk info -e luci-app-ssclash >/dev/null 2>&1 && legacy_installed=1
    else
        opkg list-installed 2>/dev/null | grep -q '^luci-app-ssclash[[:space:]]' && legacy_installed=1
    fi

    [ "$legacy_installed" = "1" ] || return 0

    warn "Обнаружен старый пакет luci-app-ssclash; переношу установку на luci-app-asclash."
    warn "Конфигурация в /opt/clash/config.yaml и пользовательские данные сохраняются."
    stop_clash_for_kernel_install

    if [ "$PKG_MGR" = "apk" ]; then
        apk del luci-app-ssclash || die "Не удалось удалить старый пакет luci-app-ssclash"
    else
        opkg remove luci-app-ssclash || die "Не удалось удалить старый пакет luci-app-ssclash"
    fi
}

validate_asclash_package() {
    local meta format="$1" package="$2" control_member data_member marker_member control_entry members
    if [ "$format" = apk ]; then
        apk --allow-untrusted verify "$package" || return 1
        meta=$(apk adbdump "$package") || return 1
        # Read fields in any order below; adbdump also lists payload paths.
        meta=$(printf '%s\n' "$meta" | awk '
            /^info:$/ { info=1; next }
            info && /^[^[:space:]#]/ { exit }
            info && /^  (name|version|arch): / { sub(/^  /,""); print }
        ') || return 1
        printf '%s\n' "$meta" | awk -F ': ' -v arch="$ARCH_PKG" -v version="$ASCLASH_VER" '
            $1=="name" { names++; name=$2 }
            $1=="arch" { arches++; actual=$2 }
            $1=="version" { versions++; ver=$2 }
            END { suffix=substr(ver,length(version)+1)
                  exit !(names==1 && arches==1 && versions==1 && name=="luci-app-asclash" &&
                         actual==arch && index(ver,version)==1 && (suffix=="" || suffix ~ /^-r[0-9]+$/)) }
        '
    else
        # OpenWrt SDK IPKs are gzip-compressed tar archives. Stream only the
        # two known members; never extract arbitrary package paths here.
        gzip -t "$package" || return 1
        members=$(tar -tzf "$package") || return 1
        marker_member=$(printf '%s\n' "$members" | grep -Ex '(\./)?debian-binary') || return 1
        [ "$(tar -xOzf "$package" "$marker_member")" = 2.0 ] || return 1
        control_member=$(printf '%s\n' "$members" | grep -Ex '(\./)?control\.tar\.gz') || return 1
        data_member=$(printf '%s\n' "$members" | grep -Ex '(\./)?data\.tar\.gz') || return 1
        control_entry=$(tar -xOzf "$package" "$control_member" | tar -tzf - |
            grep -Ex '(\./)?control') || return 1
        meta=$(tar -xOzf "$package" "$control_member" | tar -xOzf - "$control_entry") || return 1
        tar -xOzf "$package" "$data_member" | tar -tzf - >/dev/null || return 1
        printf '%s\n' "$meta" | awk -F ': ' -v arch="$ARCH_PKG" -v version="$ASCLASH_VER" '
            $1=="Package" { names++; name=$2 }
            $1=="Architecture" { arches++; actual=$2 }
            $1=="Version" { versions++; ver=$2 }
            END { suffix=substr(ver,length(version)+1)
                  exit !(names==1 && arches==1 && versions==1 && name=="luci-app-asclash" &&
                         actual==arch && index(ver,version)==1 && (suffix=="" || suffix ~ /^-r?[0-9]+$/)) }
        '
    fi
}

install_asclash() {
    local package url
    log "Загрузка ASClash v${ASCLASH_VER}..."
    case "$PKG_MGR" in
        apk) package="$INSTALL_WORK/luci-app-asclash.apk"; url="$ASCLASH_APK_URL" ;;
        opkg) package="$INSTALL_WORK/luci-app-asclash.ipk"; url="$ASCLASH_IPK_URL" ;;
        *) die "Неизвестный пакетный менеджер" ;;
    esac
    curl -fL --retry 2 --connect-timeout 15 --max-time 300 "$url" -o "$package" ||
        die "Ошибка загрузки пакета ASClash; старый пакет не удалён"
    validate_asclash_package "$PKG_MGR" "$package" ||
        die "Пакет ASClash повреждён или не соответствует версии и архитектуре; старый пакет не удалён"

    if [ "$PKG_MGR" = apk ]; then
        set -- add --allow-untrusted "$package"
        if apk "$@" --simulate --no-network --repositories-file /dev/null >/dev/null 2>&1; then
            set -- "$@" --no-network --repositories-file /dev/null
        else
            # Resolve prerequisites before stopping the legacy service.
            pkg_update
            install_deps
        fi
    fi
    remove_legacy_package
    log "Установка пакета..."
    if [ "$PKG_MGR" = apk ]; then
        apk "$@" || die "Ошибка установки .apk"
    else
        opkg install "$package" || die "Ошибка установки .ipk"
    fi
}

# ================================================================
#  6. Загрузка и установка ядра mihomo
# ================================================================
get_mihomo_asset_list() {
    awk '
        /"name"[[:space:]]*:/ {
            line=$0
            sub(/.*"name"[[:space:]]*:[[:space:]]*"/, "", line)
            sub(/".*/, "", line)
            asset_name=line
        }
        /"browser_download_url"[[:space:]]*:/ {
            line=$0
            sub(/.*"browser_download_url"[[:space:]]*:[[:space:]]*"/, "", line)
            sub(/".*/, "", line)
            if (asset_name != "" && line != "") print asset_name "|" line
            asset_name=""
        }
    '
}

find_mihomo_asset() {
    local owner_repo candidate_arches candidate expected asset_line matches count
    owner_repo=$(printf '%s\n' "${MIHOMO_REPO#*/}" | awk '{ print tolower($0) }')
    case "$MIHOMO_ARCH" in
        amd64-compatible|amd64) candidate_arches="amd64-v1 amd64-compatible" ;;
        *) candidate_arches="$MIHOMO_ARCH" ;;
    esac

    for candidate in $candidate_arches; do
        for expected in "${owner_repo}-linux-${candidate}-${MIHOMO_VER}.gz" "mihomo-linux-${candidate}-${MIHOMO_VER}.gz"; do
            asset_line=$(printf '%s\n' "$MIHOMO_ASSET_LIST" | awk -F'|' -v name="$expected" '$1 == name { match_row=$0; count++ } END { if (count==1) print match_row }')
            if [ -n "$asset_line" ]; then
                MIHOMO_ASSET_FILENAME=${asset_line%%|*}
                MIHOMO_URL=${asset_line#*|}
                return 0
            fi
        done

        matches=$(printf '%s\n' "$MIHOMO_ASSET_LIST" | awk -F'|' -v suffix="-linux-${candidate}-${MIHOMO_VER}.gz" '
            $1 ~ /-linux-/ && length($1) >= length(suffix) \
                && substr($1, length($1)-length(suffix)+1) == suffix \
                && tolower($1) !~ /compressed/ { print }
        ')
        count=$(printf '%s\n' "$matches" | grep -c .)
        if [ "$count" -eq 1 ]; then
            MIHOMO_ASSET_FILENAME=${matches%%|*}
            MIHOMO_URL=${matches#*|}
            return 0
        fi
    done
    return 1
}

persist_mihomo_source() {
    local settings_file="$ASCLASH_SETTINGS_FILE" temp_file
    mkdir -p /opt/clash || return 1
    temp_file="${settings_file}.tmp.$$"
    if [ -f "$settings_file" ]; then
        sed '/^MIHOMO_RELEASE_REPO=/d' "$settings_file" > "$temp_file" || return 1
    else
        : > "$temp_file" || return 1
    fi
    printf 'MIHOMO_RELEASE_REPO=%s\n' "$MIHOMO_REPO" >> "$temp_file" || {
        rm -f "$temp_file"
        return 1
    }
    mv -f "$temp_file" "$settings_file"
}

prepare_mihomo() {
    log "Получаю последний стабильный релиз из $MIHOMO_REPO..."
    MIHOMO_JSON=$(curl -fsSL --connect-timeout 15 --max-time 30 "$MIHOMO_API") \
        || die "Не удалось получить релиз из $MIHOMO_REPO"
    [ -n "$MIHOMO_JSON" ] || die "GitHub API вернул пустой ответ ($MIHOMO_REPO)"

    MIHOMO_VER=$(printf '%s' "$MIHOMO_JSON" \
        | grep '"tag_name"' | head -1 \
        | sed 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/')
    [ -n "$MIHOMO_VER" ] || die "Не удалось распарсить tag_name из релиза $MIHOMO_REPO"

    MIHOMO_ASSET_LIST=$(printf '%s' "$MIHOMO_JSON" | get_mihomo_asset_list)
    if ! find_mihomo_asset; then
        die "В релизе $MIHOMO_REPO нет однозначного архива .gz для архитектуры $MIHOMO_ARCH"
    fi
    info "Релиз: ${B}${MIHOMO_VER}${N}; asset: ${MIHOMO_ASSET_FILENAME}"

    case "$MIHOMO_URL" in
        "$MIHOMO_BASE/download/$MIHOMO_VER/$MIHOMO_ASSET_FILENAME") ;;
        *) die "Недопустимый URL ядра для $MIHOMO_REPO" ;;
    esac

    INSTALL_WORK=$(mktemp -d /tmp/asclash-install.XXXXXX) || die "Не удалось создать временный каталог"
    trap 'rm -rf "$INSTALL_WORK"' 0
    trap 'exit 1' HUP INT TERM
    curl -fL --retry 2 --connect-timeout 15 --max-time 300 \
        "$MIHOMO_URL" -o "$INSTALL_WORK/clash.gz" || die "Не удалось загрузить ядро Mihomo"
    gunzip -c "$INSTALL_WORK/clash.gz" > "$INSTALL_WORK/clash" || die "Не удалось распаковать ядро Mihomo"
    rm -f "$INSTALL_WORK/clash.gz"
    chmod 0755 "$INSTALL_WORK/clash" || die "Не удалось сделать ядро исполняемым"
    MIHOMO_BINARY_VERSION=$("$INSTALL_WORK/clash" -v 2>&1) ||
        die "Ядро не запускается на $ARCH_PKG: $MIHOMO_BINARY_VERSION"
}

install_mihomo() {
    local staged token worker result
    if [ "$CLASH_UPGRADE" = 1 ]; then
        worker=/opt/clash/bin/asclash-kernel-install
        [ -x "$worker" ] && grep -q ASCLASH_INSTALL_BINARY "$worker" ||
            die "Пакет не поддерживает безопасную замену ядра. Обновите пакет ASClash."
        local observed=0
        /etc/init.d/clash transaction_state || observed=$?
        case "$CLASH_WAS_RUNNING:$observed" in
            1:3) /etc/init.d/clash start && /etc/init.d/clash transaction_state ready ||
                die "Не удалось восстановить службу после обновления пакета" ;;
            0:0) stop_clash_for_kernel_install ;;
            0:3|1:0) ;;
            *) die "Не удалось подтвердить состояние службы" ;;
        esac
        token="install-$-$(date +%s)"
        ASCLASH_INSTALL_BINARY="$INSTALL_WORK/clash" "$worker" start "$token" "$MIHOMO_REPO" "$MIHOMO_URL" ||
            die "Замена ядра не завершена. Проверьте диагностику и журнал ASClash."
        result=$(cat "/tmp/asclash-kernel-install.status-$token")
        case "$result" in
            "done|$token|") ;;
            "pending|$token|configuration") CLASH_PENDING=1; warn "Ядро подготовлено. Проверьте конфигурацию и завершите активацию в LuCI."; return 0 ;;
            *) die "Результат замены ядра не подтверждён" ;;
        esac
        "$worker" set-repository "$MIHOMO_REPO" || die "Ядро заменено, но источник не сохранён"
        log "Ядро установлено: $MIHOMO_BINARY_VERSION"
        return 0
    fi
    stop_clash_for_kernel_install
    mkdir -p "$(dirname "$CLASH_BIN")" || die "Не удалось создать каталог ядра"
    staged=$(mktemp "$CLASH_BIN.XXXXXX") || die "Не удалось подготовить файл ядра"
    if ! cp "$INSTALL_WORK/clash" "$staged" || ! chmod 0755 "$staged" || ! mv -f "$staged" "$CLASH_BIN"; then
        rm -f "$staged"
        die "Не удалось заменить ядро Mihomo"
    fi
    persist_mihomo_source || die "Ядро установлено, но не удалось сохранить выбранный источник в /opt/clash/settings"
    log "Ядро установлено: $MIHOMO_BINARY_VERSION"
}

stop_clash_for_kernel_install() {
    pidof clash >/dev/null 2>&1 || return 0
    [ -x /etc/init.d/clash ] || die "Процесс clash запущен, но скрипт службы недоступен; установка остановлена"
    warn "Сервис clash запущен — останавливаю перед заменой ядра Mihomo..."
    /etc/init.d/clash stop || die "Не удалось остановить службу clash; ядро не заменено"
    local attempt=0
    while pidof clash >/dev/null 2>&1; do
        [ "$attempt" -lt 10 ] || die "Процесс clash не завершился; ядро не заменено"
        sleep 1
        attempt=$((attempt + 1))
    done
}

# ================================================================
#  MAIN
# ================================================================
sep
printf "  ${B}ASClash Auto-Installer${N}\n"
sep

detect_openwrt
detect_arch
choose_mihomo_source
ensure_curl
fetch_asclash_release
prepare_mihomo
sep

[ "$PKG_MGR" = apk ] || pkg_update
sep

# Запоминаем, был ли сервис включён до установки/обновления пакета
CLASH_UPGRADE=0
CLASH_WAS_RUNNING=0
if [ -x "$CLASH_BIN" ] || [ -f /opt/clash/config.yaml ]; then
    CLASH_UPGRADE=1
    if [ -x /etc/init.d/clash ] && grep -q transaction_state /etc/init.d/clash; then
        /etc/init.d/clash transaction_state
        case $? in
            0) CLASH_WAS_RUNNING=1 ;;
            3) ;;
            *) die "Не удалось определить состояние службы до обновления" ;;
        esac
    elif pidof clash >/dev/null 2>&1; then
        CLASH_WAS_RUNNING=1
    fi
fi
CLASH_WAS_ENABLED=0
if [ -x /etc/init.d/clash ] && /etc/init.d/clash enabled 2>/dev/null; then
    CLASH_WAS_ENABLED=1
    info "Сервис clash был включён — состояние будет восстановлено после обновления"
fi

[ "$PKG_MGR" = apk ] || install_deps
sep
install_asclash

# Если сервис был включён до обновления — восстанавливаем enabled-состояние,
# которое post-install скрипт пакета сбросил в disabled
if [ "$CLASH_WAS_ENABLED" = "1" ] && [ -x /etc/init.d/clash ]; then
    log "Восстанавливаю автозапуск сервиса clash..."
    /etc/init.d/clash enable
fi
sep

CLASH_PENDING=0
install_mihomo
sep
[ "$CLASH_PENDING" = 0 ] || exit 0
if [ "$CLASH_UPGRADE" = 1 ]; then
    log "Обновление завершено. Состояние службы сохранено."
    exit 0
fi

log "${G}Установка завершена!${N}"
echo ""
info "Следующие шаги:"
echo "  1. Открой LuCI → Services → ASClash"
echo "  2. Вставь свою конфигурацию Clash/Mihomo в редактор"
echo "  3. Сохрани конфигурацию и перезапусти ядро из LuCI"
echo ""
sep

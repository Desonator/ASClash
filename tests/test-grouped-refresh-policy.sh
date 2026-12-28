#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
sed -n -e '/^TUN_RESTART_GUARD_PROTOCOL=/p' \
    -e '/^profile_now_ms() {/,/^}/p' \
    -e '/^capture_address_timers() (/,/^)/p' \
    -e '/^address_countdown_matches() (/,/^)/p' \
    -e '/^capture_grouped_refresh_policy() (/,/^)/p' \
    -e '/^changed_firewall_policy_components() {/,/^}/p' \
    -e '/^restart_reuse_policy_view() {/,/^}/p' \
    -e '/^capture_restart_dependencies() (/,/^)/p' \
    -e '/^report_restart_dependencies() (/,/^)/p' \
    -e '/^core_listeners_ready() {/,/^}/p' \
    -e '/^remember_grouped_refresh_policy() {/,/^}/p' \
    -e '/^confirm_start_dns_policy() (/,/^)/p' \
    -e '/^check_restart_reuse_shadow() (/,/^)/p' "$rules" |
    sed -e "s@/tmp/clash/.grouped-policy@$work/.grouped-policy@g" \
        -e "s@/opt/clash/config.yaml@$work/original.yaml@g" \
        -e "s@/opt/clash/bin/clash@$work/core@g" \
        -e "s@/tmp/clash/.meow-runtime.yaml@$work/meow.yaml@g" \
        -e "s@/opt/clash/lib/grouped-go/cidr-intersect@$work/core-listener-probe@g" \
        -e "s@/tmp/clash/.restart-shadow@$work/.restart-shadow@g" > "$work/functions"
. "$work/functions"
capture_restart_reuse_sources() { printf '%s\n' "${TEST_REUSE_SOURCES:-whitelist|fixture}"; }
with_firewall_config_snapshot() { shift; "$@"; }
CONFIG_FILE="$work/config"
SETTINGS_FILE="$work/settings"
SUBSCRIPTION_CACHE_FILE="$work/subscription"
GROUPED_REFRESH_POLICY_FILE="$work/recorded-policy"
printf 'config\n' > "$CONFIG_FILE"
printf 'settings\n' > "$SETTINGS_FILE"
printf 'resolver\n' > "$SUBSCRIPTION_CACHE_FILE"
uci() { printf '%s%s\n' "$*" "${UCI_SUFFIX:-}"; }
ip() {
    [ "${FAIL_IP:-0}" -eq 0 ] || return 1
    printf '%s %s\n' "$*" "${ROUTE_REVISION:-1}"
}
nft() {
    case "$*" in
        '-s -t list table inet fw4') printf 'fw4%s\n' "${FW4_SUFFIX:-}" ;;
        *) return 1 ;;
    esac
}
capture_live_grouped_evidence() {
    [ "${MISSING_JUMP:-0}" -eq 0 ] || return 1
    printf '{"nftables":[{"revision":%s}]}\n' "${NFT_REVISION:-1}" > "$1"
}
ASCLASH_OPERATION_LOCK_HELD=true
CLASH_RULES_UPDATE_LOCK="$work/lock"
profile_now_ms() { printf '%s\n' "${TEST_MS:-10000}"; }
acquire_update_lock() { mkdir "$CLASH_RULES_UPDATE_LOCK"; }
msg() { printf '%s\n' "$*"; }
capture_grouped_refresh_policy > "$work/baseline"
capture_grouped_refresh_policy > "$work/current"
cmp "$work/baseline" "$work/current"
capture_grouped_refresh_policy "" "" "$work/clash-before" > "$work/current"
cmp "$work/baseline" "$work/current"
checksum=$(sha256sum < "$work/clash-before")
[ "${checksum%% *}" = "$(awk '$2=="./clash" {print $1}' "$work/current")" ]
remember_grouped_refresh_policy
cmp "$work/baseline" "$GROUPED_REFRESH_POLICY_FILE"
NFT_REVISION=2 capture_live_grouped_evidence "$work/verified-clash"
NFT_REVISION=2 capture_grouped_refresh_policy > "$work/expected"
NFT_REVISION=3 ROUTE_REVISION=2 UCI_SUFFIX=changed FW4_SUFFIX=changed \
    remember_grouped_refresh_policy "$work/verified-clash" "$work/baseline"
cmp "$work/expected" "$GROUPED_REFRESH_POLICY_FILE"
NFT_REVISION=2 check_restart_reuse_shadow true >/dev/null
NFT_REVISION=2 ROUTE_REVISION=2 UCI_SUFFIX=changed FW4_SUFFIX=changed \
    check_restart_reuse_shadow | grep -Fq 'full apply (live policy changed: addresses,dhcp,firewall,fw4,links,network,routes,rules)'
remember_grouped_refresh_policy
check_restart_reuse_shadow | grep -Fq 'candidate (sources and live policy match)'
check_restart_reuse_shadow true >/dev/null
if TEST_REUSE_SOURCES=changed check_restart_reuse_shadow true >/dev/null; then exit 1; fi
TEST_REUSE_SOURCES=changed check_restart_reuse_shadow | grep -Fq 'full apply (provider or whitelist contents changed)'
ROUTE_REVISION=2 check_restart_reuse_shadow | grep -Fq 'full apply (live policy changed: addresses,links,routes,rules)'
NFT_REVISION=2 check_restart_reuse_shadow | grep -Fq 'full apply (live policy changed: clash)'
before=$(awk '$2=="./dhcp" {print $1}' "$GROUPED_REFRESH_POLICY_FILE")
uci() { printf '%s %s\n' "$*" "${DHCP_REVISION:-1}"; }
after=$(DHCP_REVISION=2 uci export dhcp | sha256sum)
after=${after%% *}
confirm_start_dns_policy "$before" "$after"
cmp "$work/baseline" "$GROUPED_REFRESH_POLICY_FILE"
DHCP_REVISION=2 confirm_start_dns_policy "$before" "$after"
[ "$(awk '$2=="./dhcp" {print $1}' "$GROUPED_REFRESH_POLICY_FILE")" = "$after" ]
sed '/ \.\/dhcp$/d' "$GROUPED_REFRESH_POLICY_FILE" > "$work/non-dhcp"
sed '/ \.\/dhcp$/d' "$work/baseline" > "$work/non-dhcp-baseline"
cmp "$work/non-dhcp" "$work/non-dhcp-baseline"
uci() { printf '%s\n' "$*"; }
FAIL_IP=1 remember_grouped_refresh_policy
[ ! -e "$GROUPED_REFRESH_POLICY_FILE" ]
[ ! -e "${GROUPED_REFRESH_POLICY_FILE}.sources" ]
remember_grouped_refresh_policy
cmp "$work/baseline" "$GROUPED_REFRESH_POLICY_FILE"
ROUTE_REVISION=2 capture_grouped_refresh_policy > "$work/current"
if cmp -s "$work/baseline" "$work/current"; then exit 1; fi
NFT_REVISION=2 capture_grouped_refresh_policy > "$work/current"
if cmp -s "$work/baseline" "$work/current"; then exit 1; fi
printf 'settings changed\n' >> "$SETTINGS_FILE"
capture_grouped_refresh_policy > "$work/current"
if cmp -s "$work/baseline" "$work/current"; then exit 1; fi
if MISSING_JUMP=1 capture_grouped_refresh_policy || FAIL_IP=1 capture_grouped_refresh_policy ||
   ASCLASH_OPERATION_LOCK_HELD=false capture_grouped_refresh_policy; then
    echo 'Incomplete state was accepted' >&2
    exit 1
fi
set -- "$work"/.grouped-policy.*
[ ! -e "$1" ]

TABLE_TPROXY=100 TABLE_TUN_UDP=101
printf 'PROXY_MODE=mixed\n' > "$SETTINGS_FILE"
ip() {
    case "$*" in
        '-o link show')
            printf '2: br-lan: UP\n'
            [ "${TUN_GONE:-0}" -eq 1 ] || printf '18: clash-tun: UP\n'
            ;;
        '-o -4 addr show')
            printf '2: br-lan inet %s/24 scope global %s valid_lft %s preferred_lft %s\n' \
                "${TEST_IP:-192.0.2.1}" "${TEST_FLAGS:-dynamic}" "${VALID:-600sec}" "${PREFERRED:-500sec}"
            [ "${TUN_GONE:-0}" -eq 1 ] || printf '18: clash-tun inet 198.18.0.1/30\n'
            ;;
        '-4 route show table all')
            printf 'default via %s dev pppoe-wan\n' "${WAN_GATEWAY:-192.0.2.254}"
            if [ "$fixture_mode" = mixed ]; then
                printf 'local default dev lo table 100 scope host\n'
            fi
            if [ "${TUN_GONE:-0}" -eq 1 ]; then
                case "$fixture_mode" in
                    tun) printf 'local default dev lo table 100 scope host\n' ;;
                    *) printf 'unreachable default table 101\n' ;;
                esac
                printf 'unreachable default table %s proto %s metric 42760\n' "$TUN_TABLE" "$TUN_RESTART_GUARD_PROTOCOL"
            else
                printf 'default dev clash-tun table %s\n' "$TUN_TABLE"
            fi
            if [ "${FOREIGN_DEFAULT:-0}" -eq 1 ]; then
                printf 'unreachable default table 100 metric 40000\n'
            fi
            if [ "${FOREIGN_GUARD:-0}" -eq 1 ]; then
                printf 'unreachable default table %s proto static metric 42760\n' "$TUN_TABLE"
            fi
            if [ "${FOREIGN_FALLBACK:-0}" -eq 1 ]; then
                case "$fixture_mode" in
                    tun) printf 'unreachable default table 101\n' ;;
                    redirect_tun) printf 'local default dev lo table 100 scope host\n' ;;
                esac
            fi
            ;;
        *) printf '%s\n' "$*" ;;
    esac
}
for fixture_mode in tproxy redirect_tproxy mixed redirect_tun tun; do
    printf 'PROXY_MODE=%s\n' "$fixture_mode" > "$SETTINGS_FILE"
    case "$fixture_mode" in tun) TUN_TABLE=100 ;; *) TUN_TABLE=101 ;; esac
    ASCLASH_LOG_LEVEL=info remember_grouped_refresh_policy
    [ -s "$GROUPED_REFRESH_POLICY_FILE.timers" ]
    TEST_MS=11000 VALID=599sec PREFERRED=499sec check_restart_reuse_shadow true > "$work/result"
    grep -Fq 'candidate (address lifetime countdown)' "$work/result"
    if TEST_MS=11000 VALID=601sec PREFERRED=501sec check_restart_reuse_shadow true >/dev/null; then exit 1; fi
    if TEST_MS=11000 VALID=550sec PREFERRED=450sec check_restart_reuse_shadow true >/dev/null; then exit 1; fi
    cp "$GROUPED_REFRESH_POLICY_FILE" "$work/strict"
    ASCLASH_LOG_LEVEL=debug
    remember_grouped_refresh_policy
    cmp "$work/strict" "$GROUPED_REFRESH_POLICY_FILE"
    TEST_MS=11000 VALID=599sec PREFERRED=499sec check_restart_reuse_shadow true > "$work/result"
    grep -Fq 'candidate (address lifetime countdown)' "$work/result"
    for change in TEST_MS=9000 TEST_MS=40000 VALID=601sec VALID=598sec VALID=0sec PREFERRED=0sec VALID=forever VALID=bad TEST_IP=192.0.2.2 TEST_FLAGS=deprecated WAN_GATEWAY=192.0.2.250 NFT_REVISION=2 TEST_REUSE_SOURCES=changed; do
        (
            TEST_MS=11000 VALID=599sec PREFERRED=499sec
            export "$change"
            if check_restart_reuse_shadow true > "$work/result"; then exit 1; fi
            grep -q 'full apply' "$work/result"
        )
    done
    printf 'stale\n' > "$GROUPED_REFRESH_POLICY_FILE.timers"
    if TEST_MS=11000 VALID=599sec PREFERRED=499sec check_restart_reuse_shadow true > "$work/result"; then exit 1; fi
    check_restart_reuse_shadow true >/dev/null
    # After a confirmed grouped update the new raw hashes and timer sample
    # must advance together, including the restart view without the TUN.
    TEST_MS=11000 VALID=599sec PREFERRED=499sec capture_grouped_refresh_policy "" "" "$work/verified" "$work/sample" > "$work/new-policy"
    remember_grouped_refresh_policy "$work/verified" "$work/new-policy" "" "$work/sample"
    grep -qx 'lft-v1 11000' "$GROUPED_REFRESH_POLICY_FILE.timers"
    TEST_MS=12000 VALID=598sec PREFERRED=498sec check_restart_reuse_shadow true >/dev/null
    case "$fixture_mode" in
        mixed|tun|redirect_tun) TUN_GONE=1 TEST_MS=12000 VALID=598sec PREFERRED=498sec check_restart_reuse_shadow true >/dev/null ;;
    esac
done
# The dependency report must not turn a strict rejection into acceptance
# or reject a previously eligible firewall reuse just because the core changed.
(
    fixture_mode=tproxy
    for name in grouped_provider_hashes attach_grouped_provider_hashes firewall_provider_content_rows capture_restart_reuse_provider_rows; do
        sed -n "/^$name() {/,/^}/p" "$rules"
    done > "$work/providers.sh"
    . "$work/providers.sh"
    get_providers_base_dir() { echo "$work"; }
    extract_rule_providers() { printf '%s\n' 'first|ipcidr|file|one' 'second|ipcidr|file|two'; }
    capture_restart_reuse_sources() { capture_restart_reuse_provider_rows; }
    printf '192.0.2.0/24\n' > "$work/one"
    printf '198.51.100.0/24\n' > "$work/two"
    printf 'PROXY_MODE=tproxy\n' > "$SETTINGS_FILE"
    printf 'private-source\n' > "$work/original.yaml"
    printf 'binary-v1\n' > "$work/core"
    printf 'helper-v1\n' > "$work/core-listener-probe"
    chmod +x "$work/core" "$work/core-listener-probe"
    startup_profile=true
    ASCLASH_LOG_LEVEL=debug
    remember_grouped_refresh_policy
    check_restart_reuse_shadow true > "$work/result"
    grep -Fq 'yaml=same helper=same core=same lists=same policy=same' "$work/result"
    for file in original.yaml core core-listener-probe; do
        cp "$work/$file" "$work/saved"
        printf 'replacement\n' > "$work/$file"
        check_restart_reuse_shadow true > "$work/result"
        case "$file" in original.yaml) key=yaml ;; core) key=core ;; *) key=helper ;; esac
        grep -Fq "$key=changed" "$work/result"
        mv "$work/saved" "$work/$file"
    done
    printf 'meow runtime\n' > "$work/meow.yaml"
    check_restart_reuse_shadow true > "$work/result"
    grep -Fq 'yaml=changed' "$work/result"
    rm "$work/meow.yaml"
    chmod -x "$work/core"
    check_restart_reuse_shadow true > "$work/result"
    grep -Fq 'core=unknown' "$work/result"
    chmod +x "$work/core"
    cp "$CONFIG_FILE" "$work/config.saved"
    printf 'different effective YAML\n' > "$CONFIG_FILE"
    if check_restart_reuse_shadow true > "$work/result"; then exit 1; fi
    grep -Fq 'yaml=changed' "$work/result"
    mv "$work/config.saved" "$CONFIG_FILE"
    printf '192.0.2.0/25\n' > "$work/one"
    if check_restart_reuse_shadow true > "$work/result"; then exit 1; fi
    grep -Fq 'lists=changed policy=same' "$work/result"
    if NFT_REVISION=2 check_restart_reuse_shadow true > "$work/result"; then exit 1; fi
    grep -Fq 'lists=changed policy=changed' "$work/result"
    rm "$work/one"
    if check_restart_reuse_shadow true > "$work/result"; then exit 1; fi
    grep -Fq 'lists=unknown policy=same' "$work/result"
    printf '192.0.2.0/24\n' > "$work/one"
    if NFT_REVISION=2 check_restart_reuse_shadow true > "$work/result"; then exit 1; fi
    grep -Fq 'lists=same policy=changed' "$work/result"
    if MISSING_JUMP=1 check_restart_reuse_shadow true > "$work/result"; then exit 1; fi
    grep -Fq 'policy=unknown' "$work/result"
    printf 'PROXY_MODE=tun\n' > "$SETTINGS_FILE"
    if check_restart_reuse_shadow true > "$work/result"; then exit 1; fi
    grep -Fq 'yaml=changed' "$work/result"
    printf 'PROXY_MODE=tproxy\n' > "$SETTINGS_FILE"
    if grep -q 'private-source' "$GROUPED_REFRESH_POLICY_FILE.deps" "$work/result"; then exit 1; fi
    printf 'truncated\n' > "$GROUPED_REFRESH_POLICY_FILE.deps"
    check_restart_reuse_shadow true > "$work/result"
    grep -Fq 'yaml=unknown helper=unknown core=unknown' "$work/result"
    ASCLASH_LOG_LEVEL=info remember_grouped_refresh_policy
    [ ! -e "$GROUPED_REFRESH_POLICY_FILE.deps" ]
    rm "$work/core-listener-probe"
)
ASCLASH_LOG_LEVEL=info
for fixture_mode in mixed redirect_tun tun; do
    printf 'PROXY_MODE=%s\n' "$fixture_mode" > "$SETTINGS_FILE"
    case "$fixture_mode" in tun) TUN_TABLE=100 ;; *) TUN_TABLE=101 ;; esac
    remember_grouped_refresh_policy
    TUN_GONE=1 check_restart_reuse_shadow true | grep -Fq 'candidate (sources and live policy match)'
    TUN_GONE=1 WAN_GATEWAY=192.0.2.250 check_restart_reuse_shadow | grep -Fq 'live policy changed: restart-routes'
    if TUN_GONE=1 FOREIGN_DEFAULT=1 check_restart_reuse_shadow true >/dev/null; then exit 1; fi
    FOREIGN_GUARD=1 check_restart_reuse_shadow | grep -Fq 'live policy changed: restart-routes'
    if [ "$fixture_mode" != mixed ]; then
        FOREIGN_FALLBACK=1 check_restart_reuse_shadow | grep -Fq 'live policy changed: restart-routes'
    fi
done

unshare -Urn sh -eu -c '
    . "$1/functions"
    ASCLASH_OPERATION_LOCK_HELD=true TABLE_TPROXY=100 TABLE_TUN_UDP=101
    CONFIG_FILE="$1/config" SETTINGS_FILE="$1/settings" SUBSCRIPTION_CACHE_FILE="$1/subscription"
    uci() { printf "%s\n" "$*"; }
    capture_live_grouped_evidence() { nft -s -t list table inet clash > "$1"; }
    nft add table inet fw4
    nft add table inet clash
    ip link set lo up
    ip link add clash-tun type dummy
    ip link set clash-tun up
    ip route add default dev clash-tun table 100
    ip -4 rule add pref 1000 fwmark 0x1 table 100

    # Use real kernel lifetimes and real ip -o formatting, including the
    # backslash separating the lifetime fields from the address line.
    GROUPED_REFRESH_POLICY_FILE="$1/kernel-policy"
    ip link add lease0 type dummy
    ip link set lease0 up
    ip addr add 192.0.2.1/24 dev lease0 valid_lft 600 preferred_lft 500
    ip addr add 198.51.100.1/24 dev lease0 valid_lft 900 preferred_lft 800
    capture_grouped_refresh_policy "" "" "" "$GROUPED_REFRESH_POLICY_FILE.timers" > "$GROUPED_REFRESH_POLICY_FILE"
    sleep 2
    capture_grouped_refresh_policy "" "" "" "$1/timers" "$1" > "$1/current"
    components=$(changed_firewall_policy_components "$GROUPED_REFRESH_POLICY_FILE" "$1/current")
    [ "$components" = addresses,restart-addresses ]
    address_countdown_matches "$components" "$GROUPED_REFRESH_POLICY_FILE" "$1/current" "$1"
    ip addr change 192.0.2.1/24 dev lease0 valid_lft 700 preferred_lft 600
    capture_grouped_refresh_policy "" "" "" "$1/timers" "$1" > "$1/current"
    if address_countdown_matches "$components" "$GROUPED_REFRESH_POLICY_FILE" "$1/current" "$1"; then exit 1; fi
    ip link del lease0

    capture_reuse_view() {
        capture_grouped_refresh_policy > "$1/raw" &&
            restart_reuse_policy_view tun "$1/raw"
    }
    capture_reuse_view "$1" > "$1/kernel-baseline"
    ip route add unreachable default table 101
    capture_reuse_view "$1" > "$1/kernel-current"
    if cmp -s "$1/kernel-baseline" "$1/kernel-current"; then exit 1; fi
    ip route del unreachable default table 101

    ip route add unreachable default table 100 proto static metric 42760
    capture_reuse_view "$1" > "$1/kernel-current"
    if cmp -s "$1/kernel-baseline" "$1/kernel-current"; then exit 1; fi
    ip route del unreachable default table 100 proto static metric 42760

    ip route add unreachable default table 100 proto "$TUN_RESTART_GUARD_PROTOCOL" metric 42760
    ip link del clash-tun
    ip route add local default dev lo table 100
    capture_reuse_view "$1" > "$1/kernel-current"
    cmp "$1/kernel-baseline" "$1/kernel-current"
    ip route append unreachable default table 100 proto static metric 42760
    capture_reuse_view "$1" > "$1/kernel-current"
    if cmp -s "$1/kernel-baseline" "$1/kernel-current"; then exit 1; fi
' sh "$work"

get_config_redirect_port() { printf '%s\n' 17893; }
get_config_tproxy_port() { printf '%s\n' 7894; }
cat > "$work/core-listener-probe" <<'SH'
#!/bin/sh
[ "$1" = core-ipv4-listeners ] && [ "$2" = "$EXPECTED_CORE_PID" ] &&
    [ "$3 $4 $5" = "$EXPECTED_PENDING_PORTS" ] && [ "$PROBE_RESULT" = ok ] || exit 1
grep -Fq "$EXPECTED_CORE_PID/clash"
SH
chmod +x "$work/core-listener-probe"
EXPECTED_CORE_PID=$$
PROBE_RESULT=ok
export EXPECTED_CORE_PID EXPECTED_PENDING_PORTS PROBE_RESULT
netstat() {
    printf '%s\n' "tcp 0 0 0.0.0.0:17893 0.0.0.0:* LISTEN $$/clash"
    [ "${WITHOUT_TCP_TPROXY:-0}" -eq 1 ] || printf '%s\n' "tcp 0 0 0.0.0.0:7894 0.0.0.0:* LISTEN $$/clash"
    [ "${WITHOUT_UDP_TPROXY:-0}" -eq 1 ] || printf '%s\n' "udp 0 0 0.0.0.0:7894 0.0.0.0:* $$/clash"
    [ "${NETSTAT_FAILED:-false}" = false ]
}
for mode in tproxy tun mixed redirect_tun redirect_tproxy; do
    printf 'PROXY_MODE=%s\n' "$mode" > "$SETTINGS_FILE"
    case "$mode" in
        tproxy) EXPECTED_PENDING_PORTS='7894 7894 both' ;;
        mixed) EXPECTED_PENDING_PORTS='7894 0 tcp' ;;
        redirect_tproxy) EXPECTED_PENDING_PORTS='17893 7894 udp' ;;
        redirect_tun) EXPECTED_PENDING_PORTS='17893 0 none' ;;
        *) EXPECTED_PENDING_PORTS=unused ;;
    esac
    core_listeners_ready "$$" </dev/null
done
if PROBE_RESULT=fail core_listeners_ready "$$"; then
    echo 'An unverified transparent UDP listener passed readiness in redirect_tproxy mode' >&2
    exit 1
fi
(
    printf 'PROXY_MODE=redirect_tun\n' > "$SETTINGS_FILE"
    if PROBE_RESULT=fail core_listeners_ready "$$"; then
        echo 'REDIRECT accepted an unverified IPv4 wildcard socket' >&2
        exit 1
    fi
)
printf 'PROXY_MODE=redirect_tproxy\n' > "$SETTINGS_FILE"
if WITHOUT_UDP_TPROXY=1 core_listeners_ready "$$"; then exit 1; fi
if NETSTAT_FAILED=true core_listeners_ready "$$"; then
    echo 'A failed socket snapshot confirmed readiness of the TPROXY core' >&2
    exit 1
fi
(
    sed() { printf '%s\n' tun; return 1; }
    if core_listeners_ready "$$"; then
        echo 'A failed settings read bypassed core listener readiness' >&2
        exit 1
    fi
)
printf 'PROXY_MODE=mixed\n' > "$SETTINGS_FILE"
if WITHOUT_TCP_TPROXY=1 core_listeners_ready "$$"; then exit 1; fi
(
    printf 'PROXY_MODE=tproxy\n' > "$SETTINGS_FILE"
    EXPECTED_PENDING_PORTS='7894 7894 both'
    netstat() {
        printf '%s\n' "tcp6 0 0 :::7894 :::* LISTEN $$/clash" "udp6 0 0 :::7894 :::* $$/clash"
    }
    if PROBE_RESULT=fail core_listeners_ready "$$"; then
        echo 'Unverified IPv6 sockets passed IPv4 readiness' >&2
        exit 1
    fi
    core_listeners_ready "$$"
    printf 'PROXY_MODE=redirect_tproxy\n' > "$SETTINGS_FILE"
    netstat() {
        printf '%s\n' "tcp 0 0 0.0.0.0:17893 0.0.0.0:* LISTEN $$/clash" "udp6 0 0 :::7894 :::* $$/clash"
    }
    EXPECTED_PENDING_PORTS='17893 7894 udp' core_listeners_ready "$$"
)
(
    # BusyBox uses "tcp" for IPv6 sockets as well as native IPv4.
    printf 'PROXY_MODE=redirect_tun\n' > "$SETTINGS_FILE"
    netstat() { printf '%s\n' "tcp 0 0 $bind_address:17893 :::* LISTEN $$/clash"; }
    EXPECTED_PENDING_PORTS='17893 0 none'
    bind_address=::
    if PROBE_RESULT=fail core_listeners_ready "$$"; then
        echo "REDIRECT trusted an unverified BusyBox dual-stack candidate" >&2
        exit 1
    fi
    core_listeners_ready "$$"
    for bind_address in 127.0.0.1 192.0.2.1; do
        if core_listeners_ready "$$"; then
            echo "REDIRECT accepted a listener restricted to $bind_address" >&2
            exit 1
        fi
    done
    for bind_address in ::1 ::ffff:127.0.0.1 ::ffff:192.0.2.1; do
        if PROBE_RESULT=fail core_listeners_ready "$$"; then
            echo "REDIRECT trusted an unverified BusyBox TCP row for $bind_address" >&2
            exit 1
        fi
    done
    bind_address=0.0.0.0
    core_listeners_ready "$$"
)
echo 'Grouped refresh policy evidence and failure tests passed.'

#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
reload="$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-reload"
awk '/^helper=/{active=1} /^\. \/opt\/clash\/lib\/yaml-scalar.sh/{exit} active{print}' "$reload" |
    sed 's@^helper=.*@helper=$WORK/helper@' > "$work/guard"

cat > "$work/helper" <<'HELPER'
#!/bin/sh
if [ "$1" = core-assets ] && [ "$2" = check-live ]; then
    [ "${ASSET_CHANGE:-0}" = 0 ]
    exit $?
fi
[ "$1" = direct-source-port-policy ] || exit 2
cat
HELPER
chmod +x "$work/helper"
printf '%s\n' 'asclash-src-port-tcp-6881-real' 'asclash-src-port-udp-6881-real' > "$work/both"
printf '%s\n' 'asclash-src-port-tcp-6881-198.18.0.0-15' 'asclash-src-port-udp-6881-198.18.0.0-15' > "$work/changed"
: > "$work/empty"
export WORK="$work"

check() {
    expected=$1
    rc=0
    CONFIG_FILE="$work/$2" ACTIVE="$3" sh -eu -c '
        nft() {
            case "$ACTIVE" in
                both)
                    printf "%s\n" "counter return comment \"asclash-src-port-udp-6881-real\""
                    printf "%s\n" "counter return comment \"asclash-src-port-tcp-6881-real\""
                    ;;
                legacy) printf "%s\n" "counter return comment \"asclash-sport-tcp-6881\"" ;;
                empty) : ;;
                error) return 1 ;;
            esac
        }
        . "$WORK/guard"
    ' > "$work/result" 2>&1 || rc=$?
    if [ "$rc" -ne "$expected" ]; then
        cat "$work/result" >&2
        printf 'Unexpected result for %s/%s: %s\n' "$2" "$3" "$rc" >&2
        exit 1
    fi
}

check 0 both both
check 0 empty empty
check 13 both empty
check 13 empty both
check 13 changed both
check 13 empty legacy
check 13 empty error
ASSET_CHANGE=1 check 13 both both
echo 'Reload requires restart on source-port changes or unreadable firewall state.'

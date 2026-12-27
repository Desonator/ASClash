#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)/luci-app-asclash/rootfs
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"
sed -e "s|/opt/clash|$work|g" -e "s|/etc/init.d/clash|$work/init|g" \
    -e "s|/tmp/asclash-operation|$work/history|g" -e "s|/etc/crontabs/root|$work/cron|g" \
    -e "s|/var/run/asclash-source-cron.retry|$work/retry|g" "$root/opt/clash/bin/asclash-operations" > "$work/report"
sed -n '/^transaction_state() {/,/^}/p' "$root/etc/init.d/clash" > "$work/state"
. "$work/state"
CLASH_BIN=/proc/$$/exe
ubus() { echo '{"clash":{}}'; }
jsonfilter() {
    case "$4" in
        '@') return 0 ;;
        *.running) echo true ;;
        *.pid) echo "$$" ;;
        '@.mode') echo remote ;;
        '@.profile.hours') echo 6 ;;
        '@.updated') echo 18000 ;;
        *) return 1 ;;
    esac
}
pidof() { return 1; }
transaction_state ready
CLASH_BIN="$work/state"
rc=0
transaction_state ready || rc=$?
[ "$rc" = 4 ]
ubus() { return 1; }
rc=0
transaction_state || rc=$?
[ "$rc" = 2 ]
ubus() { echo '{}'; }
sed -n '/^jsonfilter() {$/,/^}/p' "$0" > "$work/filter"
jsonfilter() { [ "$4" = '@' ]; }
rc=0
transaction_state || rc=$?
[ "$rc" = 3 ]
. "$work/filter"
echo 'MIHOMO_RELEASE_REPO=https://private.invalid/secret' > "$work/settings"
echo secret > "$work/.config-source.json"
printf '#!/bin/sh\nexit 4\n' > "$work/init"
chmod +x "$work/init"
if sh "$work/report" record ../secret; then exit 1; fi
sh "$work/report" record rollback
echo "*/15 * * * * $work/bin/asclash-config-save source tick >/dev/null 2>&1 # ASCLASH:CONFIG-SOURCE" > "$work/cron"
( set +e; set -- status; . "$work/report" ) > "$work/result"
grep -q '^rollback=[0-9]' "$work/result"
grep -qx runtime=different "$work/result"
grep -qx schedule=matched "$work/result"
grep -qx next=39600 "$work/result"
if grep -Eq 'secret|private' "$work/result"; then exit 1; fi
echo rules > "$work/config.yaml"
sha256sum < "$work/config.yaml" | cut -d ' ' -f 1 > "$work/history-revision"
( set +e; set -- status; . "$work/report" ) | grep -qx yaml=matched
echo other > "$work/config.yaml"
( set +e; set -- status; . "$work/report" ) | grep -qx yaml=changed
touch "$work/retry"
( set +e; set -- status; . "$work/report" ) | grep -qx schedule=mismatch
echo "Operation diagnostics and service-state checks passed."

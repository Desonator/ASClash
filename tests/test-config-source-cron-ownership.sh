#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export work
mkdir -p "$work/crontabs" "$work/clash" "$work/bin"
REAL_AWK=$(command -v awk)
export REAL_AWK
REAL_STAT=$(command -v stat)
stat() { "$REAL_STAT" "$@"; }
export PATH="$work/bin:$PATH"

cat > "$work/bin/stat" <<'EOF'
#!/bin/sh
echo 'stat: not found' >&2
exit 127
EOF
chmod +x "$work/bin/stat"
# Default CI hosts use GNU ls. Reject options absent from the OpenWrt
# applet, and let the same fixture run against the actual stock applet.
ASCLASH_TEST_LS=${ASCLASH_TEST_LS:-$(command -v ls)}
export ASCLASH_TEST_LS
cat > "$work/bin/ls" <<'EOF'
#!/bin/sh
[ "$#" -eq 3 ] && [ "$1" = -ldn ] && [ "$2" = -- ] || {
    printf '%s\n' 'Unexpected arguments for OpenWrt ls' >&2
    exit 2
}
exec "$ASCLASH_TEST_LS" "$@"
EOF
chmod +x "$work/bin/ls"


sed -e "s|^CLASH_DIR=/opt/clash$|CLASH_DIR=$work/clash|" \
    -e "s|/etc/crontabs|$work/crontabs|g" \
    -e "s|/etc/init.d/cron|$work/bin/cron|g" \
    -e "s|/var/run/asclash-source-cron|$work/source-cron|g" \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-config-save" > "$work/worker"

cat > "$work/bin/awk" <<'EOF'
#!/bin/sh
"$REAL_AWK" "$@" || exit $?
if [ -e "$work/edit-during-read" ]; then
    rm "$work/edit-during-read"
    printf '%s\n' '18 4 * * * /example-added-while-reading' >> "$work/crontabs/root"
fi
if [ -e "$work/chmod-during-read" ]; then
    for input do
        case "$input" in
            "$work/crontabs/root.asclash-prev."*)
                rm "$work/chmod-during-read"
                chmod 0600 "$work/crontabs/root"
                break ;;
        esac
    done
fi
if [ -e "$work/retarget-cron-during-read" ]; then
    rm "$work/retarget-cron-during-read"
    ln -sfn ../other-schedule "$work/crontabs/root"
fi
EOF
cat > "$work/bin/cron" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$work/cron-calls"
if [ -e "$work/edit-during-restart" ]; then
    rm "$work/edit-during-restart"
    printf '%s\n' '19 4 * * * /example-added-during-restart' >> "$work/crontabs/root"
    exit 1
fi
if [ -e "$work/chmod-during-restart" ]; then
    rm "$work/chmod-during-restart"
    chmod 0600 "$work/crontabs/root"
    exit 1
fi
if [ -e "$work/fail-restart-once" ]; then
    rm "$work/fail-restart-once"
    exit 1
fi
EOF
cat > "$work/bin/clash-init" <<'EOF'
#!/bin/sh
[ "$1" = recover_watch_sync ] && [ ! -e "$work/fail-watch-sync" ]
EOF
chmod +x "$work/bin/awk" "$work/bin/cron" "$work/bin/clash-init"

cron="$work/crontabs/root"
source_job='/opt/clash/bin/asclash-config-save source tick >/dev/null 2>&1'
source_line="*/15 * * * * $source_job # ASCLASH:CONFIG-SOURCE"
rules_line='*/30 * * * * /opt/clash/bin/clash-rules update >/dev/null 2>&1'
recover_line='* * * * * [ -x /etc/init.d/clash ] && /etc/init.d/clash recover_core >/dev/null 2>&1'
user_job="5 4 * * * /usr/bin/flock -n /tmp/custom-source.lock $source_job"
printf '%s\n' "$source_line" "$user_job" > "$cron"
chmod 0640 "$cron"
: > "$work/edit-during-read"
sh "$work/worker" source sync-cron
printf '%s\n' "$user_job" '18 4 * * * /example-added-while-reading' > "$work/expected"
cmp "$work/expected" "$cron"
if [ "$(stat -c %a "$cron")" != 640 ]; then
    echo 'Source cron synchronization changed crontab permissions' >&2
    exit 1
fi

printf '%s\n' "$source_line" "$user_job" > "$cron"
: > "$work/edit-during-restart"
if sh "$work/worker" source sync-cron; then exit 1; fi
printf '%s\n' "$user_job" '19 4 * * * /example-added-during-restart' > "$work/expected"
cmp "$work/expected" "$cron"
[ "$(stat -c %a "$cron")" = 640 ]
[ -f "$work/source-cron.retry" ]
sh "$work/worker" source sync-cron
[ ! -e "$work/source-cron.retry" ]

(
    mv "$cron" "$work/regular-cron"
    printf '%s\n' "$source_line" "$user_job" > "$work/linked-schedule"
    chmod 0640 "$work/linked-schedule"
    cp "$work/linked-schedule" "$work/schedule-before"
    ln -s ../linked-schedule "$cron"

    : > "$work/fail-restart-once"
    if sh "$work/worker" source sync-cron; then exit 1; fi
    [ "$(readlink "$cron")" = ../linked-schedule ]
    cmp "$work/schedule-before" "$work/linked-schedule"
    sh "$work/worker" source sync-cron
    [ "$(readlink "$cron")" = ../linked-schedule ]
    [ "$(stat -c %a "$work/linked-schedule")" = 640 ]
    printf '%s\n' "$user_job" > "$work/linked-expected"
    cmp "$work/linked-expected" "$work/linked-schedule"

    cp "$work/schedule-before" "$work/linked-schedule"
    printf '%s\n' '6 4 * * * /example-other-task' > "$work/other-schedule"
    cp "$work/other-schedule" "$work/other-expected"
    : > "$work/retarget-cron-during-read"
    if sh "$work/worker" source sync-cron; then exit 1; fi
    [ "$(readlink "$cron")" = ../other-schedule ]
    cmp "$work/schedule-before" "$work/linked-schedule"
    cmp "$work/other-expected" "$work/other-schedule"

    ln -sfn ../missing-schedule "$cron"
    if sh "$work/worker" source sync-cron; then exit 1; fi
    [ "$(readlink "$cron")" = ../missing-schedule ]
    [ ! -e "$work/missing-schedule" ]
    mv -f "$work/regular-cron" "$cron"
)

printf '%s\n' "$source_line" "$user_job" > "$cron"
chmod 0640 "$cron"
: > "$work/chmod-during-read"
sh "$work/worker" source sync-cron
printf '%s\n' "$user_job" > "$work/expected"
cmp "$work/expected" "$cron"
[ "$(stat -c %a "$cron")" = 600 ]

printf '%s\n' "$source_line" "$user_job" > "$cron"
chmod 0640 "$cron"
: > "$work/chmod-during-restart"
if sh "$work/worker" source sync-cron; then exit 1; fi
cmp "$work/expected" "$cron"
[ "$(stat -c %a "$cron")" = 600 ]
sh "$work/worker" source sync-cron
[ ! -e "$work/source-cron.retry" ]

# Exercise the post-upgrade cron block with no stat, including a relative
# crontab symlink. Keep the target, permissions and unrelated lines intact.
hook_entry="$work/hook/root"
mkdir -p "$work/hook"
hook_target="$work/hook/local-root"
printf '%s\n' "$user_job" "$recover_line" > "$hook_target"
chmod 0640 "$hook_target"
ln -s local-root "$hook_entry"
"$REAL_AWK" '
    /# Retain the firewall list refresh/ { hook=1 }
    hook && /asclash-config-save source sync-cron/ { exit }
    hook { gsub(/\$\$/, "$"); print }
' "$root/luci-app-asclash/Makefile" |
    sed -e "s|/etc/crontabs/root|$hook_entry|" \
        -e "s|/etc/init.d/cron|$work/bin/cron|" \
        -e "s|/var/run/asclash-source-cron|$work/hook-cron|g" > "$work/post-upgrade-cron"
sh "$work/post-upgrade-cron"
[ -L "$hook_entry" ] && [ "$(readlink "$hook_entry")" = local-root ]
[ "$(stat -c '%a' "$hook_target")" = 640 ]
printf '%s\n' "$user_job" "$rules_line" > "$work/expected-hook"
cmp "$work/expected-hook" "$hook_target"
sh "$work/post-upgrade-cron"
cmp "$work/expected-hook" "$hook_target"

# Run the removal hook with router commands and paths isolated.
"$REAL_AWK" '/^define .*\/postrm$/ { postrm=1; next }
    postrm && /^endef$/ { exit }
    postrm { gsub(/\$\$/, "$"); print }
' "$root/luci-app-asclash/Makefile" |
    sed -e "s|/etc/crontabs/root|$cron|" \
        -e "s|/etc/init.d/cron|$work/bin/cron|" \
        -e "s|/var/run/asclash-source-cron|$work/source-cron|g" > "$work/postrm"
grep -q 'ASCLASH:CONFIG-SOURCE' "$work/postrm"
user_rules='6 4 * * * /usr/bin/flock -n /tmp/custom-rules.lock /opt/clash/bin/clash-rules update'
printf '%s\n' "$user_job" "$user_rules" "# $rules_line" > "$work/expected"
printf '%s\n' 'DNS_SERVER=127.0.0.1#7874' 'DNS_SERVER_OWNED=1' > "$work/expected-backup"
cp "$work/expected-backup" "$work/clash/.dns_backup"
run_postrm() (
    unset -f stat
    watch_state="$1"
    set -- remove
    PKG_UPGRADE= IPKG_INSTROOT=
    ubus() {
        case "$3:$watch_state" in
            list:absent) printf '{\n}\n' ;;
            list:present|list:delete-failed) printf '%s\n' '{"asclash-recovery":{"instances":{"timer":{"running":true}}}}' ;;
            delete:present) : > "$work/timer-deleted" ;;
            *) return 1 ;;
        esac
    }
    flock() {
        [ "${POSTRM_LOCK_FAILS:-false}" = false ] || return 1
        command flock "$@"
    }
    rm() {
        for file do
            case "$file" in
                /opt/clash/.dns_backup) command rm -f "$work/clash/.dns_backup" ;;
                /tmp/asclash-recovery-status) command rm -f "$work/recovery-status" ;;
                "$work"/*) command rm -f -- "$file" ;;
            esac
        done
    }
    . "$work/postrm"
)
chmod 0640 "$cron"
for watch_state in delete-failed list-failed absent present; do
    cat "$work/expected" > "$cron"
    printf '%s\n' "$source_line" "* * * * * $source_job" "$rules_line" "$recover_line" >> "$cron"
    printf '%s\n' '123|monitoring||' > "$work/recovery-status"
    case "$watch_state" in
        *-failed)
            if run_postrm "$watch_state" 2>"$work/postrm-error"; then
                echo "postrm unexpectedly succeeded when the watchdog operation failed" >&2
                exit 1
            fi
            grep -Fxq '123|monitoring||' "$work/recovery-status"
            grep -Fq 'could not stop the DNS recovery timer' "$work/postrm-error"
            [ ! -e "$work/timer-deleted" ] ;;
        *)
            run_postrm "$watch_state"
            [ ! -e "$work/recovery-status" ] ;;
    esac
    cmp "$work/expected" "$cron"
    if [ "$(stat -c %a "$cron")" != 640 ]; then
        echo 'postrm changed crontab permissions' >&2
        exit 1
    fi
    cmp "$work/expected-backup" "$work/clash/.dns_backup"
done
[ -e "$work/timer-deleted" ]

# A package removal through a crontab symlink updates the target, not the link.
mv "$cron" "$cron.target"
ln -s "${cron##*/}.target" "$cron"
printf '%s\n' "$source_line" "$rules_line" >> "$cron.target"
run_postrm absent
[ -L "$cron" ] && cmp "$work/expected" "$cron.target"
[ "$(stat -c %a "$cron.target")" = 640 ]
rm -f "$cron"
mv "$cron.target" "$cron"

cat "$work/expected" > "$cron"
printf '%s\n' "$source_line" "$rules_line" >> "$cron"
cp "$cron" "$work/pre-postrm-lock-failure"
printf '%s\n' '123|monitoring||' > "$work/recovery-status"
if POSTRM_LOCK_FAILS=true run_postrm absent 2>"$work/postrm-error"; then
    echo 'postrm unexpectedly succeeded after failing to lock crontab' >&2
    exit 1
fi
grep -Fq 'could not clean up scheduled cron jobs' "$work/postrm-error"
cmp "$work/pre-postrm-lock-failure" "$cron"
[ ! -e "$work/recovery-status" ]
cmp "$work/expected-backup" "$work/clash/.dns_backup"
run_postrm absent
cmp "$work/expected" "$cron"

printf '%s\n' "$source_line" "$rules_line" >> "$cron"
chmod 0640 "$cron"
cp "$cron" "$work/pre-postrm-chmod"
: > "$work/chmod-during-read"
if run_postrm absent 2>"$work/postrm-error"; then
    echo 'postrm unexpectedly published a stale crontab mode' >&2
    exit 1
fi
cmp "$work/pre-postrm-chmod" "$cron"
[ "$(stat -c %a "$cron")" = 600 ]
run_postrm absent
cmp "$work/expected" "$cron"
[ "$(stat -c %a "$cron")" = 600 ]
[ ! -e "$work/source-cron.retry" ]

printf '%s\n' "$rules_line" >> "$cron"
: > "$work/cron-calls"
: > "$work/fail-restart-once"
if run_postrm absent 2>"$work/postrm-error"; then
    echo 'postrm unexpectedly succeeded after cron restart failed' >&2
    exit 1
fi
cmp "$work/expected" "$cron"
[ "$(wc -l < "$work/cron-calls")" -eq 1 ]
printf '%s\n' '11 6 * * * /example-added-after-removal' >> "$cron"
cp "$cron" "$work/postrm-with-user-edit"
run_postrm absent
if [ "$(wc -l < "$work/cron-calls")" -ne 2 ]; then
    echo 'postrm skipped a pending cron restart on retry' >&2
    exit 1
fi
cmp "$work/postrm-with-user-edit" "$cron"
[ ! -e "$work/source-cron.retry" ]
run_postrm absent
[ "$(wc -l < "$work/cron-calls")" -eq 2 ]
cat "$work/expected" > "$cron"

# Keep the stock firewall refresh, removing only the old recovery entry.
"$REAL_AWK" '/^define .*\/postinst$/ { postinst=1 }
    postinst && /\/etc\/init.d\/clash recover_watch_sync/ { cron=1 }
    cron && /asclash-config-save source sync-cron/ { exit }
    cron { gsub(/\$\$/, "$"); print }
' "$root/luci-app-asclash/Makefile" |
    sed -e "s|/etc/crontabs/root|$cron|" \
        -e "s|/etc/init.d/cron|$work/bin/cron|" \
        -e "s|/etc/init.d/clash recover_watch_sync|$work/bin/clash-init recover_watch_sync|" \
        -e "s|/var/run/asclash-source-cron|$work/source-cron|g" > "$work/postinst-cron"
grep -q 'CRON_RECOVER=' "$work/postinst-cron"
custom_recover='3 4 * * * /etc/init.d/clash recover_core'
printf '%s\n' "$recover_line" "$recover_line" "$custom_recover" >> "$cron"
chmod 0600 "$cron"
cp "$cron" "$work/pre-migration"
: > "$work/fail-watch-sync"
if sh "$work/postinst-cron"; then exit 1; fi
cmp "$work/pre-migration" "$cron"
rm "$work/fail-watch-sync"
: > "$work/fail-restart-once"
if sh "$work/postinst-cron"; then exit 1; fi
cmp "$work/pre-migration" "$cron"
sh "$work/postinst-cron"
[ "$(stat -c %a "$cron")" = 600 ]
printf '%s\n' "$custom_recover" "$rules_line" >> "$work/expected"
cmp "$work/expected" "$cron"
sh "$work/postinst-cron"
cmp "$work/expected" "$cron"
cp "$work/expected" "$work/postinst-migrated"

cp "$work/pre-migration" "$cron"
: > "$work/cron-calls"
: > "$work/edit-during-restart"
if sh "$work/postinst-cron"; then exit 1; fi
printf '%s\n' '19 4 * * * /example-added-during-restart' >> "$work/expected"
cmp "$work/expected" "$cron"
[ "$(wc -l < "$work/cron-calls")" -eq 1 ]
: > "$work/fail-restart-once"
if sh "$work/postinst-cron"; then
    echo 'postinst skipped the pending cron restart' >&2
    exit 1
fi
cmp "$work/expected" "$cron"
[ -e "$work/source-cron.retry" ]
sh "$work/postinst-cron"
cmp "$work/expected" "$cron"
[ ! -e "$work/source-cron.retry" ]
[ "$(wc -l < "$work/cron-calls")" -eq 3 ]
sh "$work/postinst-cron"
[ "$(wc -l < "$work/cron-calls")" -eq 3 ]

cp "$work/pre-migration" "$cron"
chmod 0640 "$cron"
: > "$work/chmod-during-read"
if sh "$work/postinst-cron"; then
    echo 'postinst unexpectedly published a stale crontab mode' >&2
    exit 1
fi
cmp "$work/pre-migration" "$cron"
[ "$(stat -c %a "$cron")" = 600 ]
sh "$work/postinst-cron"
cmp "$work/postinst-migrated" "$cron"
[ "$(stat -c %a "$cron")" = 600 ]

cp "$work/pre-migration" "$cron"
chmod 0640 "$cron"
: > "$work/cron-calls"
: > "$work/chmod-during-restart"
if sh "$work/postinst-cron"; then exit 1; fi
cmp "$work/postinst-migrated" "$cron"
[ "$(stat -c %a "$cron")" = 600 ]
[ "$(wc -l < "$work/cron-calls")" -eq 1 ]
[ -e "$work/source-cron.retry" ]
sh "$work/postinst-cron"
cmp "$work/postinst-migrated" "$cron"
[ "$(stat -c %a "$cron")" = 600 ]
[ "$(wc -l < "$work/cron-calls")" -eq 2 ]
[ ! -e "$work/source-cron.retry" ]

printf '%s\n' 'ASClash cron ownership, concurrent edit and guarded rollback tests passed.'

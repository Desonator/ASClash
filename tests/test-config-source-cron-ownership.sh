#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export work
mkdir -p "$work/crontabs" "$work/clash" "$work/bin"
REAL_AWK=$(command -v awk)
export REAL_AWK
export PATH="$work/bin:$PATH"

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
EOF
cat > "$work/bin/cron" <<'EOF'
#!/bin/sh
if [ -e "$work/edit-during-restart" ]; then
    rm "$work/edit-during-restart"
    printf '%s\n' '19 4 * * * /example-added-during-restart' >> "$work/crontabs/root"
    exit 1
fi
EOF
chmod +x "$work/bin/awk" "$work/bin/cron"

cron="$work/crontabs/root"
source_job='/opt/clash/bin/asclash-config-save source tick >/dev/null 2>&1'
source_line="*/15 * * * * $source_job # ASCLASH:CONFIG-SOURCE"
rules_line='*/30 * * * * /opt/clash/bin/clash-rules update >/dev/null 2>&1'
recover_line='* * * * * [ -x /etc/init.d/clash ] && /etc/init.d/clash recover_core >/dev/null 2>&1'
user_job="5 4 * * * /usr/bin/flock -n /tmp/custom-source.lock $source_job"
printf '%s\n' "$source_line" "$user_job" > "$cron"
: > "$work/edit-during-read"
sh "$work/worker" source sync-cron
printf '%s\n' "$user_job" '18 4 * * * /example-added-while-reading' > "$work/expected"
cmp "$work/expected" "$cron"

printf '%s\n' "$source_line" "$user_job" > "$cron"
: > "$work/edit-during-restart"
if sh "$work/worker" source sync-cron; then exit 1; fi
printf '%s\n' "$user_job" '19 4 * * * /example-added-during-restart' > "$work/expected"
cmp "$work/expected" "$cron"
[ -f "$work/source-cron.retry" ]
sh "$work/worker" source sync-cron
[ ! -e "$work/source-cron.retry" ]

# Run only the cron section of postrm. The remaining hook removes router files.
"$REAL_AWK" '/^define .*\/postrm$/ { postrm=1 }
    postrm && /CRON_FILE="\/etc\/crontabs\/root"/ { cron=1 }
    cron && /rm -f \/opt\/clash\/ruleset/ { exit }
    cron { gsub(/\$\$/, "$"); print }
' "$root/luci-app-asclash/Makefile" |
    sed -e "s|/etc/crontabs/root|$cron|" \
        -e "s|/etc/init.d/cron|$work/bin/cron|" \
        -e "s|/var/run/asclash-source-cron.flock|$work/source-cron.flock|" > "$work/postrm-cron"
grep -q 'ASCLASH:CONFIG-SOURCE' "$work/postrm-cron"
user_rules='6 4 * * * /usr/bin/flock -n /tmp/custom-rules.lock /opt/clash/bin/clash-rules update'
printf '%s\n' "$user_job" "$user_rules" "# $rules_line" > "$work/expected"
cat "$work/expected" > "$cron"
printf '%s\n' "$source_line" "* * * * * $source_job" "$rules_line" "$recover_line" >> "$cron"
sh "$work/postrm-cron"
cmp "$work/expected" "$cron"

# Install the stock firewall update and recovery jobs.
"$REAL_AWK" '/^define .*\/postinst$/ { postinst=1 }
    postinst && /CRON_FILE="\/etc\/crontabs\/root"/ { cron=1 }
    cron && /asclash-config-save source sync-cron/ { exit }
    cron { gsub(/\$\$/, "$"); print }
' "$root/luci-app-asclash/Makefile" |
    sed -e "s|/etc/crontabs/root|$cron|" \
        -e "s|/etc/init.d/cron|$work/bin/cron|" > "$work/postinst-cron"
grep -q 'CRON_RECOVER=' "$work/postinst-cron"
sh "$work/postinst-cron"
printf '%s\n' "$rules_line" "$recover_line" >> "$work/expected"
cmp "$work/expected" "$cron"
sh "$work/postinst-cron"
cmp "$work/expected" "$cron"

printf '%s\n' 'ASClash cron ownership, concurrent edit and guarded rollback tests passed.'

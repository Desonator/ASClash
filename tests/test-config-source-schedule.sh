#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export work
mkdir -p "$work/crontabs" "$work/clash/lib/grouped-go" "$work/bin"
export PATH="$work/bin:$PATH"

sed -e "s|^CLASH_DIR=/opt/clash$|CLASH_DIR=$work/clash|" \
    -e "s|/etc/crontabs|$work/crontabs|g" \
    -e "s|/etc/init.d/cron|$work/bin/cron|g" \
    -e "s|/var/run/asclash-|$work/asclash-|g" \
    -e "s|/tmp/asclash-config-source.status|$work/source.status|g" \
    -e "s|/tmp/asclash-config-apply.last|$work/apply-last|g" \
    -e "s|/tmp/asclash-source-daily-attempt|$work/attempt|g" \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-config-save" > "$work/worker"
cat > "$work/bin/jsonfilter" <<'EOF'
#!/bin/sh
case "$4" in
    '@.mode') sed -n '1p' "$2" ;;
    '@.profile.hours') sed -n '2p' "$2" ;;
    '@.profile.dailyAt') sed -n '3p' "$2" ;;
    '@.updated') sed -n '4p' "$2" ;;
esac
EOF
cat > "$work/bin/date" <<'EOF'
#!/bin/sh
case "$1" in
    -d) printf '%s\n' "$LAST_DAY" ;;
    +%s) printf '%s\n' "$NOW_EPOCH" ;;
    *) printf '%s\n' "$NOW" ;;
esac
EOF
cat > "$work/bin/cron" <<'EOF'
#!/bin/sh
printf '%s\n' "$1" >> "$work/restarts"
if [ -f "$work/fail-cron-once" ]; then
    [ ! -f "$work/fail-cron-twice" ] || { rm -f "$work/fail-cron-twice"; exit 1; }
    rm -f "$work/fail-cron-once"
    exit 1
fi
EOF
cat > "$work/clash/lib/grouped-go/cidr-intersect" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$work/ticks"
case "${ASCLASH_SOURCE_JOB_STATUS:-}" in
    */source.status-partial) echo active-schedule >&2; exit 1 ;;
    */source.status-first) printf '%s\n' 'first|queued|validated' > "$ASCLASH_SOURCE_JOB_STATUS" ;;
esac
EOF
chmod +x "$work/bin/"* "$work/clash/lib/grouped-go/cidr-intersect"

cron="$work/crontabs/root"
state="$work/clash/.config-source.json"
job='/opt/clash/bin/asclash-config-save source tick >/dev/null 2>&1'
managed_job="$job # ASCLASH:CONFIG-SOURCE"
{
    printf '# %s\n5 * * * * /example-other-job\n' "$job"
    printf '5 4 * * * /usr/bin/flock -n /tmp/custom-source.lock %s\n' "$job"
    printf '10 4 * * * %s\n' "$job"
} > "$work/other"
cat "$work/other" > "$cron"
printf '*/15 * * * * %s\n' "$job" >> "$cron"
sh "$work/worker" source sync-cron
cmp "$work/other" "$cron"
sh "$work/worker" source sync-cron
[ "$(wc -l < "$work/restarts")" -eq 1 ]

printf 'remote\n24\n\n0\n' > "$state"
sh "$work/worker" source sync-cron
grep -Fxq "*/15 * * * * $managed_job" "$cron"
printf 'remote\n0\n04:30\n0\n' > "$state"
sh "$work/worker" source sync-cron
grep -Fxq "* * * * * $managed_job" "$cron"
[ "$(wc -l < "$cron")" -eq 5 ]
grep -Fxq "5 4 * * * /usr/bin/flock -n /tmp/custom-source.lock $job" "$cron"

export NOW='2026-12-08 04:29' LAST_DAY='2026-12-07 04:30' NOW_EPOCH=2000
sh "$work/worker" source tick
[ ! -e "$work/ticks" ]
export NOW='2026-12-08 04:31'
sh "$work/worker" source tick
sh "$work/worker" source tick
[ "$(wc -l < "$work/ticks")" -eq 1 ]
export NOW_EPOCH=2900
sh "$work/worker" source tick
[ "$(wc -l < "$work/ticks")" -eq 2 ]
export LAST_DAY='2026-12-08 04:31' NOW_EPOCH=4000
sh "$work/worker" source tick
[ "$(wc -l < "$work/ticks")" -eq 2 ]
export LAST_DAY='2026-12-08 04:00'
sh "$work/worker" source tick
[ "$(wc -l < "$work/ticks")" -eq 3 ]

printf 'remote\n0\n\n0\n' > "$state"
sh "$work/worker" source sync-cron
cmp "$work/other" "$cron"

# Verify that existing jobs survive a failed reload and a retry installs the new job.
printf 'remote\n24\n\n0\n' > "$state"
: > "$work/fail-cron-once"
if sh "$work/worker" source sync-cron; then exit 1; fi
cmp "$work/other" "$cron"
sh "$work/worker" source sync-cron
grep -Fxq "*/15 * * * * $managed_job" "$cron"

# A failed first installation must not leave a cron file that looks applied.
rm -f "$cron"
: > "$work/fail-cron-once"
if sh "$work/worker" source sync-cron; then exit 1; fi
[ ! -e "$cron" ]
sh "$work/worker" source sync-cron
grep -Fxq "*/15 * * * * $managed_job" "$cron"

# When both restart attempts fail, retry even if the old file already matches.
: > "$work/fail-cron-once"
: > "$work/fail-cron-twice"
printf 'remote\n0\n04:30\n0\n' > "$state"
if sh "$work/worker" source sync-cron; then exit 1; fi
grep -Fxq "*/15 * * * * $managed_job" "$cron"
[ -f "$work/asclash-source-cron.retry" ]
printf 'remote\n24\n\n0\n' > "$state"
before=$(wc -l < "$work/restarts")
sh "$work/worker" source sync-cron
[ "$(wc -l < "$work/restarts")" -eq "$((before + 1))" ]
[ ! -e "$work/asclash-source-cron.retry" ]

stage="$work/clash/settings.tmp-partial"
echo '{}' > "$stage"
sh "$work/worker" source start partial remote "$stage"
flock "$work/asclash-config-source.flock" true
grep -Fq '|source|activated|active-schedule|' "$work/apply-last"

printf 'expired|done\n' > "$work/source.status-expired"
touch -t 200001010000 "$work/source.status-expired"
for token in first second; do
    stage="$work/clash/settings.tmp-$token"
    printf '{}\n' > "$stage"
    reply=$(flock "$work/asclash-rules.flock" sh "$work/worker" source start "$token" remote-download "$stage")
    [ "$reply" = started ]
    flock "$work/asclash-config-source.flock" true
    [ ! -e "$stage" ]
done
[ "$(sh "$work/worker" source job-status first)" = 'first|done|validated' ]
grep -Fxq 'second|done' "$work/source.status-second"
[ ! -e "$work/source.status-expired" ]

printf '%s\n' 'Config source cron scheduling, catch-up, retry, cleanup and rollback passed.'

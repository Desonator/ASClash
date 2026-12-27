#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fixture="$work"
export fixture
mkdir -p "$work/clash/bin" "$work/clash/lib/grouped-go" "$work/bin"
printf 'current YAML\n' > "$work/clash/custom.yaml"
ln -s custom.yaml "$work/clash/config.yaml"
printf '%s\n' 'asclash_dns_spec() { :; }' > "$work/clash/lib/asclash-dns-listener.sh"
cat > "$work/clash/lib/grouped-go/cidr-intersect" <<'EOF'
#!/bin/sh
[ "$1" = read-firewall-config ] && [ ! -e "$fixture/fail-firewall-validation" ]
EOF
chmod +x "$work/clash/lib/grouped-go/cidr-intersect"
sed -e "s@/opt/clash@$work/clash@g" \
    -e "s@/etc/init.d/clash@$work/init@g" \
    -e "s@/tmp/asclash-kernel-install@$work/install@g" \
    -e "s@/var/run/asclash-kernel-install@$work/install@g" \
    -e "s@/var/run/asclash-config-source.flock@$work/source.flock@g" \
    -e "s@/var/run/asclash-rules.flock@$work/rules.flock@g" \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-kernel-install" > "$work/worker"

cat > "$work/init" <<'EOF'
#!/bin/sh
case "$1" in
    transaction_state) [ ! -e "$fixture/unknown" ] || exit 2; [ -e "$fixture/running" ] || exit 3 ;;
    stop)
        echo stop >> "$fixture/calls"
        for backup in "$fixture"/clash/bin/.kernel-install.*/previous; do
            if [ "$backup" -ef "$fixture/clash/bin/clash" ]; then touch "$fixture/backup-linked"; fi
        done
        if [ -e "$fixture/save-before-swap" ]; then
            flock "$fixture/rules.flock" sh -c 'printf "%s\n" "saved during stop" > "$fixture/clash/custom.yaml"'
        fi
        rm -f "$fixture/running"
        ;;
    start)
        echo start >> "$fixture/calls"
        flock -n "$fixture/rules.flock" true || exit 1
        touch "$fixture/running"
        if [ -e "$fixture/fail-start" ] && grep -q '^# new$' "$fixture/clash/bin/clash"; then
            exit 1
        fi
        ;;
esac
EOF
cat > "$work/bin/curl" <<'EOF'
#!/bin/sh
if [ -e "$fixture/bad-gzip" ]; then printf 'not gzip\n'; exit 0; fi
gzip -c "$fixture/new" || exit 1
[ ! -e "$fixture/fail-download" ]
EOF
cat > "$work/new" <<'EOF'
#!/bin/sh
# new
case " $* " in *" -t "*) [ ! -e "$fixture/fail-validation" ] ;; *) exit 0 ;; esac
EOF
printf '%s\n' '#!/bin/sh' 'printf "%s\n" "$*" >> "$fixture/journal"' > "$work/bin/logger"
chmod +x "$work/bin/curl" "$work/bin/logger" "$work/init"
export PATH="$work/bin:$PATH"
settings="$work/clash/settings"
if sh "$work/worker" set-repository owner/repo; then exit 1; fi
[ ! -e "$settings" ]
ln -s custom-settings "$settings"
printf '# settings\nPROXY_MODE=mixed\nMIHOMO_RELEASE_REPO=owner/old\nEXTRA=keep\nMIHOMO_RELEASE_REPO=owner/duplicate\n' > "$work/clash/custom-settings"
(
    flock -n 9
    if sh "$work/worker" set-repository owner/repo; then exit 1; fi
    printf 'WAN_DNS_ENABLED=true\n' >> "$settings"
) 9>>"$work/rules.flock"
sh "$work/worker" set-repository owner/repo
[ "$(readlink "$settings")" = custom-settings ]
printf '# settings\nPROXY_MODE=mixed\nMIHOMO_RELEASE_REPO=owner/repo\nEXTRA=keep\nWAN_DNS_ENABLED=true\n' > "$work/settings-expected"
cmp "$work/settings-expected" "$settings"

cat > "$work/bin/awk" <<'EOF'
#!/bin/sh
printf '%s\n' partial
exit 1
EOF
chmod +x "$work/bin/awk"
if sh "$work/worker" set-repository owner/failed; then exit 1; fi
cmp "$work/settings-expected" "$settings"
rm "$work/bin/awk"
if sh "$work/worker" set-repository "$(printf 'owner/repo\nEXTRA=changed')"; then exit 1; fi
cmp "$work/settings-expected" "$settings"

printf 'old kernel\n' > "$work/old"
target="$work/clash/bin/clash"
cp "$work/old" "$target"
touch "$work/running"

run_job() {
    local token="$1" expected="$2" i=0
    sh "$work/worker" start "$token" MetaCubeX/mihomo \
        'https://github.com/MetaCubeX/mihomo/releases/download/v1/mihomo.gz'
    wait_job "$token" "$expected" "${3:-}"
}

wait_job() {
    local token="$1" expected="$2" i=0
    while ! grep -Fxq "$expected|$token|${3:-}" "$work/install.status-$token" 2>/dev/null; do
        i=$((i + 1))
        if [ "$i" -gt 15 ]; then cat "$work/install.status-$token" "$work/install.log"; return 1; fi
        sleep 1
    done
    flock "$work/install.flock" true
}

echo 'activating|stale|' > "$work/install.status-stale"
[ "$(sh "$work/worker" job-status stale)" = 'unknown|stale|' ]
if sh "$work/worker" job-status ../bad; then exit 1; fi
touch "$work/unknown"
run_job badstate failed service-unknown
cmp "$work/old" "$target"
[ ! -e "$work/calls" ]
rm "$work/unknown"

touch "$work/fail-download"
ASCLASH_INSTALL_BINARY="$work/absent" sh "$work/worker" start prepared MetaCubeX/mihomo \
    'https://github.com/MetaCubeX/mihomo/releases/download/v1/mihomo.gz' && exit 1
grep -q '^failed|prepared|' "$work/install.status-prepared"
run_job bad-download failed download
cmp "$work/old" "$target"
[ -e "$work/running" ] && [ ! -e "$work/calls" ]
rm "$work/fail-download"

touch "$work/bad-gzip"
run_job bad-stream failed staging
grep -Fxq 'failed|bad-download|download' "$work/install.status-bad-download"
cmp "$work/old" "$target"
[ -e "$work/running" ] && [ ! -e "$work/calls" ]
rm "$work/bad-gzip"

if [ -c /dev/full ]; then
    REAL_GZIP=$(command -v gzip)
    export REAL_GZIP
    cat > "$work/bin/gzip" <<'EOF'
#!/bin/sh
if [ -e "$fixture/no-space" ] && [ "$1" = -dc ]; then
    exec "$REAL_GZIP" "$@" >/dev/full
fi
exec "$REAL_GZIP" "$@"
EOF
    chmod +x "$work/bin/gzip"
    touch "$work/no-space"
    run_job no-space failed staging
    cmp "$work/old" "$target"
    [ -e "$work/running" ] && [ ! -e "$work/calls" ]
    rm "$work/no-space"
fi

rm "$work/running"
touch "$work/fail-firewall-validation"
run_job bad-firewall pending configuration
grep -Fxq -- '-p daemon.info -t asclash-kernel-install Kernel prepared; activation is waiting for configuration' "$work/journal"
[ "$(sh "$work/worker" pending)" = 'bad-firewall|MetaCubeX/mihomo|false' ]
cmp "$work/old" "$target"
[ "$(cat "$work/clash/config.yaml")" = 'current YAML' ]
[ ! -e "$work/clash/.kernel-last-config.yaml" ]
[ ! -e "$work/clash/bin/kernel-origin.json" ]
[ ! -e "$work/running" ]
[ ! -e "$work/calls" ]
rm "$work/fail-firewall-validation"
touch "$work/running"

touch "$work/fail-validation"
run_job bad-config pending configuration
[ "$(sh "$work/worker" pending)" = 'bad-config|MetaCubeX/mihomo|false' ]
cmp "$work/old" "$target"
[ -e "$work/running" ] && [ ! -e "$work/calls" ]
rm "$work/fail-validation"
printf 'legacy draft\n' > "$work/clash/bin/.kernel-pending/draft.yaml"
[ "$(sh "$work/worker" editor bad-config)" = "$(printf 'legacy\nlegacy draft')" ]
draft="$work/clash/config.yaml.tmp-kernel-check-draft"
printf 'new YAML\n' > "$draft"
snapshot=$(sh "$work/worker" snapshot)
revision=$(printf '%s\n' "$snapshot" | head -n 1)
[ "$(printf '%s\n' "$snapshot" | tail -n +2)" = 'current YAML' ]
sh "$work/worker" check check-draft bad-config "$draft" "$revision"
wait_job check-draft checked
[ "$(sh "$work/worker" editor bad-config)" = "$(printf '%s\nnew YAML' "$revision")" ]
[ "$(cat "$work/clash/config.yaml")" = 'current YAML' ]
[ ! -e "$work/calls" ]

pending="$work/clash/bin/.kernel-pending"
cp "$pending/draft-state" "$work/draft-before"
REAL_MV=$(command -v mv)
export REAL_MV
cat > "$work/bin/mv" <<'EOF'
#!/bin/sh
case "$1:$2" in */.kernel-install.*/pending:*/.kernel-pending) exit 1 ;; esac
exec "$REAL_MV" "$@"
EOF
chmod +x "$work/bin/mv"
touch "$work/fail-validation"
run_job rejected-replacement failed staging
rm "$work/fail-validation" "$work/bin/mv"
[ "$(sh "$work/worker" pending)" = 'bad-config|MetaCubeX/mihomo|false' ]
cmp "$work/draft-before" "$pending/draft-state"
[ ! -e "$pending.previous" ]

# Simulate interruption after moving the old candidate aside.
mv "$pending" "$pending.previous"
[ "$(sh "$work/worker" pending)" = 'bad-config|MetaCubeX/mihomo|false' ]
[ "$(sh "$work/worker" editor bad-config)" = "$(cat "$work/draft-before")" ]

printf 'concurrent edit\n' > "$work/clash/custom.yaml"
cp "$draft" "$work/clash/config.yaml.tmp-kernel-stale"
sh "$work/worker" activate stale bad-config "$work/clash/config.yaml.tmp-kernel-stale" "$revision"
wait_job stale failed config-changed
[ "$(cat "$work/clash/custom.yaml")" = 'concurrent edit' ]
[ ! -e "$work/calls" ]
[ ! -e "$work/clash/.kernel-last-config.yaml" ]
[ "$(sh "$work/worker" editor bad-config)" = "$(printf '%s\nnew YAML' "$revision")" ]
cmp "$work/draft-before" "$pending/draft-state"
[ ! -e "$pending.previous" ]
printf 'current YAML\n' > "$work/clash/custom.yaml"
cp "$work/clash/custom.yaml" "$work/clash/other.yaml"
ln -sfn other.yaml "$work/clash/config.yaml"
mv "$work/clash/config.yaml.tmp-kernel-stale" "$work/clash/config.yaml.tmp-kernel-retargeted"
sh "$work/worker" activate retargeted bad-config "$work/clash/config.yaml.tmp-kernel-retargeted" "$revision"
wait_job retargeted failed config-changed
[ ! -e "$work/calls" ]
[ "$(cat "$work/clash/other.yaml")" = 'current YAML' ]
ln -sfn custom.yaml "$work/clash/config.yaml"

echo saved > "$work/clash/.kernel-last-config.yaml"
touch "$work/fail-start"
mv "$draft" "$work/clash/config.yaml.tmp-kernel-bad-launch"
sh "$work/worker" activate bad-launch bad-config "$work/clash/config.yaml.tmp-kernel-bad-launch" "$revision"
wait_job bad-launch failed start
grep -Fq -- '-p daemon.err -t asclash-kernel-install Kernel installation failed at start;' "$work/journal"
[ "$(readlink "$work/clash/config.yaml")" = custom.yaml ]
[ "$(cat "$work/clash/custom.yaml")" = 'current YAML' ]
[ "$(cat "$work/clash/config.yaml")" = 'current YAML' ]
[ "$(sh "$work/worker" pending)" = 'bad-config|MetaCubeX/mihomo|true' ]
cmp "$work/old" "$target"
[ -e "$work/running" ]
[ -e "$work/backup-linked" ]
printf '%s\n' stop start stop start | cmp - "$work/calls"
[ ! -e "$work/clash/bin/kernel-origin.json" ]
grep -qx saved "$work/clash/.kernel-last-config.yaml"
rm "$work/fail-start"

: > "$work/calls"
mv "$work/clash/config.yaml.tmp-kernel-bad-launch" "$work/clash/config.yaml.tmp-kernel-good-during-service"
sh "$work/worker" activate good-during-service bad-config "$work/clash/config.yaml.tmp-kernel-good-during-service" "$revision"
wait_job good-during-service done
grep -Fxq -- '-p daemon.info -t asclash-kernel-install Kernel installed and Clash restarted' "$work/journal"
[ "$(readlink "$work/clash/config.yaml")" = custom.yaml ]
[ "$(cat "$work/clash/custom.yaml")" = 'new YAML' ]
cmp "$work/new" "$target"
[ "$(cat "$work/clash/config.yaml")" = 'new YAML' ]
[ "$(cat "$work/clash/.kernel-last-config.yaml")" = 'current YAML' ]
[ "$(sh "$work/worker" pending)" = '||true' ]
printf '%s\n' stop start | cmp - "$work/calls"
[ -e "$work/running" ]
grep -q '"repo":"MetaCubeX/mihomo"' "$work/clash/bin/kernel-origin.json"

rm "$work/running"
: > "$work/calls"
touch "$work/fail-validation"
run_job discard-config pending configuration
rm "$work/fail-validation"
! sh "$work/worker" discard old-token || exit 1
(
    flock -n 7
    ! sh "$work/worker" discard discard-config || exit 1
) 7>>"$work/install.flock"
[ "$(sh "$work/worker" pending)" = 'discard-config|MetaCubeX/mihomo|true' ]
sh "$work/worker" discard discard-config
[ "$(sh "$work/worker" pending)" = '||true' ]
cmp "$work/new" "$target"
[ "$(cat "$work/clash/config.yaml")" = 'new YAML' ]
[ ! -s "$work/calls" ]
cp "$work/old" "$target"
REAL_MV=$(command -v mv)
export REAL_MV
cat > "$work/bin/mv" <<'EOF'
#!/bin/sh
case "$*" in
    *"/kernel "*"/bin/clash")
        if flock -n "$fixture/rules.flock" sh -c 'printf "%s\n" "concurrent edit" > "$fixture/clash/custom.yaml"'; then
            exit 1
        fi
        ;;
esac
exec "$REAL_MV" "$@"
EOF
chmod +x "$work/bin/mv"
run_job good-while-stopped done
rm "$work/bin/mv"
cmp "$work/new" "$target"
[ "$(cat "$work/clash/config.yaml")" = 'new YAML' ]
[ ! -e "$work/running" ] && [ ! -s "$work/calls" ]

cp "$work/old" "$target"
touch "$work/running" "$work/save-before-swap"
run_job changed-before-swap failed config-changed
rm "$work/save-before-swap"
cmp "$work/old" "$target"
[ "$(cat "$work/clash/config.yaml")" = 'saved during stop' ]
[ -e "$work/running" ]
printf '%s\n' stop start | cmp - "$work/calls"

# A failed metadata rename must restore the previous binary and service state.
cp "$work/old" "$target"
cp "$work/clash/bin/kernel-origin.json" "$work/origin-before"
touch "$work/running"
: > "$work/calls"
cat > "$work/bin/mv" <<'EOF'
#!/bin/sh
case "$*" in *"/origin "*"/kernel-origin.json") exit 1 ;; esac
exec "$REAL_MV" "$@"
EOF
chmod +x "$work/bin/mv"
echo last-good > "$work/clash/.kernel-last-config.yaml"
run_job failed-origin failed metadata
grep -qx last-good "$work/clash/.kernel-last-config.yaml"
cmp "$work/old" "$target"
cmp "$work/origin-before" "$work/clash/bin/kernel-origin.json"
[ -e "$work/running" ]
printf '%s\n' stop start stop start | cmp - "$work/calls"
rm "$work/bin/mv"
# The installer uses the prepared executable synchronously, without another fetch.
touch "$work/fail-download"
ASCLASH_INSTALL_BINARY="$work/new" sh "$work/worker" start local MetaCubeX/mihomo \
    'https://github.com/MetaCubeX/mihomo/releases/download/v1/mihomo.gz'
grep -qx 'done|local|' "$work/install.status-local"
cmp "$work/new" "$target"
[ -e "$work/running" ]
printf '%s\n' 'Kernel worker validates before stop and rolls back failed startup or metadata publication.'

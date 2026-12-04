#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fixture="$work"
export fixture
mkdir -p "$work/clash/bin" "$work/bin"
sed -e "s@/opt/clash@$work/clash@g" \
    -e "s@/etc/init.d/clash@$work/init@g" \
    -e "s@/tmp/asclash-kernel-install@$work/install@g" \
    -e "s@/var/run/asclash-kernel-install@$work/install@g" \
    "$root/luci-app-asclash/rootfs/opt/clash/bin/asclash-kernel-install" > "$work/worker"

cat > "$work/init" <<'EOF'
#!/bin/sh
case "$1" in
    running) [ -e "$fixture/running" ] ;;
    stop)
        echo stop >> "$fixture/calls"
        for backup in "$fixture"/clash/bin/.kernel-install.*/previous; do
            if [ "$backup" -ef "$fixture/clash/bin/clash" ]; then touch "$fixture/backup-linked"; fi
        done
        rm -f "$fixture/running"
        ;;
    start)
        echo start >> "$fixture/calls"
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
chmod +x "$work/bin/curl" "$work/init"
export PATH="$work/bin:$PATH"
printf 'old kernel\n' > "$work/old"
target="$work/clash/bin/clash"
cp "$work/old" "$target"
touch "$work/running"

run_job() {
    local token="$1" expected="$2" i=0
    sh "$work/worker" start "$token" MetaCubeX/mihomo \
        'https://github.com/MetaCubeX/mihomo/releases/download/v1/mihomo.gz'
    while ! grep -Fxq "$expected|$token|${3:-}" "$work/install.status" 2>/dev/null; do
        i=$((i + 1))
        if [ "$i" -gt 15 ]; then cat "$work/install.status" "$work/install.log"; return 1; fi
        sleep 1
    done
    flock "$work/install.flock" true
}

touch "$work/fail-download"
run_job bad-download failed download
cmp "$work/old" "$target"
[ -e "$work/running" ] && [ ! -e "$work/calls" ]
rm "$work/fail-download"

touch "$work/bad-gzip"
run_job bad-stream failed staging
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

touch "$work/fail-validation"
run_job bad-config failed validation
cmp "$work/old" "$target"
[ -e "$work/running" ] && [ ! -e "$work/calls" ]
rm "$work/fail-validation"

touch "$work/fail-start"
run_job bad-launch failed start
cmp "$work/old" "$target"
[ -e "$work/running" ]
[ -e "$work/backup-linked" ]
printf '%s\n' stop start stop start | cmp - "$work/calls"
[ ! -e "$work/clash/bin/kernel-origin.json" ]
rm "$work/fail-start"

: > "$work/calls"
run_job good-during-service done
cmp "$work/new" "$target"
printf '%s\n' stop start | cmp - "$work/calls"
[ -e "$work/running" ]
grep -q '"repo":"MetaCubeX/mihomo"' "$work/clash/bin/kernel-origin.json"

rm "$work/running"
: > "$work/calls"
run_job good-while-stopped done
[ ! -e "$work/running" ] && [ ! -s "$work/calls" ]
printf '%s\n' 'Kernel worker validates before stop, rolls back failed startup, and preserves prior service state.'

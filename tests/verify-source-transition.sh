#!/bin/sh
# Pass the static Go helper first and the Rust helper second. No router or network.
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
base="$work/opt/clash"
mkdir -p "$base/bin" "$work/bin" "$work/etc/init.d" "$work/dev" "$work/tmp"
touch "$work/dev/null"
cp "$1" "$work/go"
cp "$2" "$work/rust"
cp "$(command -v busybox)" "$work/bin/busybox"
ln -s busybox "$work/bin/sh"
for tool in cp mktemp rm mv; do ln -s busybox "$work/bin/$tool"; done
ldd "$work/bin/busybox" "$work/rust" 2>/dev/null |
    awk '/=> \//{print $3} /^[[:space:]]*\/.*ld-linux/{print $1}' |
    sort -u | while read -r lib; do cp -L --parents "$lib" "$work"; done
cat > "$work/etc/init.d/clash" <<'EOF'
#!/bin/sh
[ "$1" = transaction_state ] && exit 3
exit 1
EOF
cat > "$base/bin/asclash-config-save" <<'EOF'
#!/bin/sh
cd /opt/clash || exit 1
case "$1" in
    validate-config) test -s "$2" ;;
    commit-config) cp "$2" config.yaml ;;
    commit-source-state) cp "$2" .config-source.json ;;
    source) [ "$2" = sync-cron ] && [ ! -e fail-cron ] ;;
    *) exit 1 ;;
esac
EOF
chmod +x "$work/etc/init.d/clash" "$base/bin/asclash-config-save"
run() { PATH=/usr/sbin:/usr/bin:/bin unshare -Urn chroot "$work" "/$1" config-source "$2"; }
echo true > "$base/.config-source-url-enabled"
echo 'mode: rule' > "$base/config.yaml"
cp "$base/config.yaml" "$work/original"
touch "$base/settings"
printf '#!/bin/sh\necho "Mihomo v1.19.5"\n' > "$base/bin/clash"
chmod +x "$base/bin/clash"
# Render a draft for both implementations without modifying the live files.
echo PROXY_MODE=redirect_tproxy > "$base/settings"
echo 'rules: []' > "$base/draft"
for impl in go rust; do
    if [ "$impl" = go ]; then
        run go preview-remote < "$base/draft" > "$work/preview"
        run go preview-manual < "$base/draft" > "$work/local-preview"
        grep -q '7894' "$work/local-preview"
    else
        PATH=/usr/sbin:/usr/bin:/bin unshare -Urn chroot "$work" /rust preview-native /opt/clash /opt/clash/draft > "$work/preview"
    fi
    # Optional package roots exercise the exact LuCI worker on both branches.
    if [ "$#" -eq 4 ]; then
        mkdir -p "$base/lib/grouped-go"
        if [ "$impl" = go ]; then
            package=$3
            ln -s /go "$base/lib/grouped-go/cidr-intersect"
        else
            package=$4
            ln -s /rust "$base/lib/asclash-helper"
        fi
        cp "$package/rootfs/opt/clash/bin/asclash-config-save" "$work/worker"
        preview() { PATH=/usr/sbin:/usr/bin:/bin unshare -Urn chroot "$work" /bin/sh /worker preview-yaml "$@"; }
        file=/opt/clash/config.yaml.tmp-view-test
        for mode in manual remote local; do
            cp "$base/draft" "$work$file"
            preview "$file" "$mode"
            grep -q '17893' "$work$file"
            grep -q '7894' "$work$file"
        done
        echo 'rules: [' > "$work$file"
        if preview "$file" local; then exit 1; fi
        rm "$work$file"
        if preview /opt/clash/config.yaml remote; then exit 1; fi
        ln -s config.yaml "$work$file"
        if preview "$file" manual; then exit 1; fi
        rm "$work$file"
        [ -z "$(find "$base" -name 'config.yaml.tmp-view-*')" ]
    fi
    grep -q '17893' "$work/preview"
    grep -q '7894' "$work/preview"
    cmp "$base/config.yaml" "$work/original"
    [ ! -e "$base/.config-source.json" ]
done
: > "$base/settings"
for impl in go rust; do
    echo '{"url":"https://example.invalid/test","yaml":"rules: []"}' > "$base/.config-source-url-draft.json"
    touch "$base/fail-cron"
    if echo '{"url":"https://example.invalid/test"}' | run "$impl" remote 2>"$work/error"; then exit 1; fi
    grep -q active-schedule "$work/error" || { cat "$work/error"; exit 1; }
    rm "$base/fail-cron"
    [ ! -e "$base/.config-source-url-draft.json" ]
    cmp "$base/.config-source-manual.yaml" "$work/original"
    other=go
    if [ "$impl" = go ]; then other=rust; fi
    run "$other" status | grep -Eq '"mode": *"remote"'
    echo '{"url":"https://example.invalid/test","hours":12}' | run "$other" schedule
    run "$impl" status | grep -Eq '"hours": *12'
    run "$other" manual-draft > "$work/local"
    cmp "$work/local" "$work/original"
    run "$other" manual < "$work/local"
    run "$impl" status | grep -Eq '"mode": *"manual"'
done
echo 'Go and Rust source transitions passed'

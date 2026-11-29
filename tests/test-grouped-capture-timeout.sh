#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
exp="$root/luci-app-asclash/experimental"
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin" "$tmp/cache"
printf '%s\n' 'content' > "$tmp/source"
printf 'metadata|%s\n' "$tmp/source" > "$tmp/manifest"
printf '%s\n' 'rules:' '  - AND,((IP-CIDR,10.0.0.0/24),(NETWORK,tcp),(DST-PORT,443)),VPN' > "$tmp/config"
: > "$tmp/whitelist"
cat > "$tmp/bin/cp" <<'EOF'
#!/bin/sh
sleep 3
exec /bin/cp "$@"
EOF
chmod +x "$tmp/bin/cp"
if PATH="$tmp/bin:$PATH" sh "$exp/grouped-and-short-lock.sh" "$tmp/lock" 1 sh "$exp/grouped-and-capture-under-lock.sh" \
    "$tmp/manifest" "$tmp/output" "$tmp/lock" "$rules" "$tmp/config" "$tmp/whitelist" "$tmp/cache" 32 150000 > "$tmp/log" 2>&1; then
    echo 'Capture unexpectedly succeeded after timeout' >&2; exit 1
fi
sleep 4
[ ! -e "$tmp/lock" ] || { echo 'Timed-out capture left the test lock behind' >&2; exit 1; }
[ ! -e "$tmp/output" ] || { echo 'Timed-out capture left a publishable output' >&2; exit 1; }
echo 'Grouped capture timeout cleanup test passed.'

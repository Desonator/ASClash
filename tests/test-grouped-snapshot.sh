#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
script="$root/luci-app-asclash/experimental/grouped-and-snapshot.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf 'alpha\n' > "$tmp/a"
printf 'beta\n' > "$tmp/b"
printf 'rules|%s\nauto|%s\n' "$tmp/a" "$tmp/b" > "$tmp/manifest"
sh "$script" "$tmp/manifest" "$tmp/snapshot" "$tmp/lock" >/dev/null
cmp "$tmp/a" "$tmp/snapshot/rules"
cmp "$tmp/b" "$tmp/snapshot/auto"
[ "$(stat -c %a "$tmp/snapshot")" = 700 ]
mkdir "$tmp/lock"
if sh "$script" "$tmp/manifest" "$tmp/locked" "$tmp/lock" >/dev/null 2>&1; then exit 1; fi
[ ! -e "$tmp/locked" ]
rmdir "$tmp/lock"
mkdir "$tmp/bin"
cat > "$tmp/bin/cp" <<'EOF'
#!/bin/sh
/bin/cp "$@" || exit 1
printf 'changed\n' >> "$1"
EOF
chmod +x "$tmp/bin/cp"
if PATH="$tmp/bin:$PATH" sh "$script" "$tmp/manifest" "$tmp/changed" "$tmp/lock" >/dev/null 2>&1; then exit 1; fi
[ ! -e "$tmp/changed" ]
printf 'same|%s\nsame|%s\n' "$tmp/a" "$tmp/b" > "$tmp/duplicate"
if sh "$script" "$tmp/duplicate" "$tmp/duplicate-output" "$tmp/lock" >/dev/null 2>&1; then exit 1; fi
[ ! -e "$tmp/duplicate-output" ]
echo 'Grouped snapshot tests passed.'

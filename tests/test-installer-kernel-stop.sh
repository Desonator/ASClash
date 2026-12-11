#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export STOP_RESULT WORK
WORK="$work"

sed -n '/^stop_clash_for_kernel_install() {/,/^}/p' "$root/install-asclash.sh" |
    sed "s@/etc/init.d/clash@$work/clash@g" > "$work/functions"
. "$work/functions"

cat > "$work/clash" <<'EOF'
#!/bin/sh
[ "$1" = stop ] || exit 1
printf 'stop\n' >> "$WORK/calls"
exit "$STOP_RESULT"
EOF
chmod +x "$work/clash"

warn() { :; }
die() { printf '%s\n' "$*" >&2; exit 23; }
pidof() { [ -e "$work/running" ]; }
sleep() {
    printf 'wait\n' >> "$work/calls"
    [ "${STUCK:-false}" = true ] || rm -f "$work/running"
}

: > "$work/calls"
stop_clash_for_kernel_install
[ ! -s "$work/calls" ]

touch "$work/running"
STOP_RESULT=1
status=0
(stop_clash_for_kernel_install; printf 'replace\n' >> "$work/calls") 2>"$work/error" || status=$?
[ "$status" -eq 23 ]
[ "$(cat "$work/calls")" = stop ]

: > "$work/calls"
STOP_RESULT=0
stop_clash_for_kernel_install
printf 'stop\nwait\n' > "$work/expected"
cmp "$work/expected" "$work/calls"

touch "$work/running"
: > "$work/calls"
status=0
(STUCK=true; stop_clash_for_kernel_install; printf 'replace\n' >> "$work/calls") 2>"$work/error" || status=$?
[ "$status" -eq 23 ]
[ "$(grep -c '^wait$' "$work/calls")" -eq 10 ]
! grep -q '^replace$' "$work/calls"
chmod -x "$work/clash"
: > "$work/calls"
status=0
(stop_clash_for_kernel_install) 2>"$work/error" || status=$?
[ "$status" -eq 23 ]
[ ! -s "$work/calls" ]
echo 'Installer waits for Clash to exit and rejects failed or incomplete stops.'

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

# The package can stop a previously running service during legacy migration.
sed -n '/^install_mihomo() {/,/^}/p' "$root/install-asclash.sh" |
    sed -e "s@/etc/init.d/clash@$work/init@g" -e "s@/opt/clash/bin/asclash-kernel-install@$work/worker@g" \
        -e "s@/tmp/asclash-kernel-install.status-@$work/status-@g" > "$work/install"
. "$work/install"
log() { :; }
CLASH_UPGRADE=1
INSTALL_WORK="$work"
MIHOMO_REPO=MetaCubeX/mihomo
MIHOMO_BINARY_VERSION=test
MIHOMO_URL=https://example.invalid/test.gz
cat > "$work/init" <<'EOF'
#!/bin/sh
echo "$*" >> "$WORK/trace"
case "$1" in
    transaction_state) [ -e "$WORK/up" ] || exit 3 ;;
    start) touch "$WORK/up" ;;
    *) exit 2 ;;
esac
EOF
cat > "$work/worker" <<'EOF'
#!/bin/sh
case "$1" in
    start)
        [ "$ASCLASH_INSTALL_BINARY" = "$WORK/clash" ] || exit 1
        echo install >> "$WORK/trace"
        if [ -e "$WORK/pending" ]; then
            echo "pending|$2|configuration" > "$WORK/status-$2"
        else
            echo "done|$2|" > "$WORK/status-$2"
        fi ;;
    set-repository) echo "$*" >> "$WORK/trace" ;;
    *) exit 1 ;;
esac
EOF
chmod +x "$work/worker" "$work/init"
CLASH_WAS_RUNNING=0
install_mihomo
printf '%s\n' transaction_state install "set-repository $MIHOMO_REPO" | cmp - "$work/trace"
: > "$work/trace"
touch "$work/pending"
CLASH_WAS_RUNNING=1
install_mihomo
[ "$CLASH_PENDING" = 1 ]
printf '%s\n' transaction_state start 'transaction_state ready' install | cmp - "$work/trace"

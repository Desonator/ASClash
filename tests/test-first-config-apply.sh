#!/bin/sh
# Run this from the repository root; all service actions target fixture scripts.
set -eu
SOURCE=luci-app-asclash/rootfs/opt/clash/bin/asclash-config-save
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
export ROOT="$work/clash"
mkdir -p "$ROOT/bin" "$ROOT/lib/grouped-go" "$work/bin"
export PATH="$work/bin:$PATH"
chmod 700 "$work"
sed -e "s|^CLASH_DIR=/opt/clash$|CLASH_DIR=$ROOT|" \
    -e "s|^STATUS_FILE=/tmp/asclash-config-save.status$|STATUS_FILE=$work/status|" \
    -e "s|/tmp/asclash-config-apply.last|$work/apply-last|g" \
    -e "s|^LOCK_FILE=/var/run/asclash-rules.flock$|LOCK_FILE=$work/rules.lock|" \
    -e "s|^SOURCE_LOCK_FILE=/var/run/asclash-config-source.flock$|SOURCE_LOCK_FILE=$work/source.lock|" \
    -e "s|/etc/init.d/clash |$work/service |g" "$SOURCE" > "$work/save"
cat >"$ROOT/lib/asclash-dns-listener.sh" <<'SH'
asclash_dns_spec() { :; }
asclash_dns_preflight() { [ "${TEST_FAIL:-}" != dns-conflict ] || return 21; }
SH
cat > "$ROOT/lib/asclash-core-assets.sh" <<'SH'
core_assets_discard() { return 0; }
core_assets_publish_geo() { return 0; }
core_assets_handoff_identity() { test -d "$1" && echo test-core; }
core_assets_offer() { mv "$core_asset_stage" "$1/ready" && core_asset_stage=""; }
core_assets_prepare() { core_asset_stage="$ROOT/bootstrap"; mkdir -p "$core_asset_stage"; cp "$1" "$core_asset_stage/config.yaml" && ! grep -q '^bad:' "$1"; }
SH
cat > "$ROOT/lib/grouped-go/cidr-intersect" <<'SH'
#!/bin/sh
case "$1" in core-config-prepare) echo native;; esac
SH
cat > "$work/bin/ubus" <<'SH'
#!/bin/sh
if [ -f "$ROOT/running" ]; then echo running; else echo stopped; fi
SH
cat > "$work/bin/jsonfilter" <<'SH'
#!/bin/sh
if [ "$4" = '@.clash.instances.*.running' ]; then
    [ "$2" != running ] || echo true
fi
exit 0
SH
cat > "$work/service" <<'SH'
#!/bin/sh
echo "$1" >> "$ROOT/service-actions"
case "$1" in
    start)
        [ -f "$ASCLASH_APPLY_ASSETS/ready/config.yaml" ] || exit 2
        if [ "${TEST_FAIL:-}" = change ]; then
            echo 'mode: direct' > "$ROOT/config.yaml"
            touch "$ROOT/running"
            exit 1
        fi
        if [ "${TEST_FAIL:-}" = 1 ]; then
            touch "$ROOT/running"
            exit 1
        fi
        touch "$ROOT/running"
        ;;
    stop) rm -f "$ROOT/running" ;;
    *) exit 2 ;;
esac
SH
chmod +x "$work/service" "$work/bin/ubus" "$work/bin/jsonfilter" "$ROOT/lib/grouped-go/cidr-intersect"
run() {
    name=$1; data=$2; failure=$3; expect=$4
    rm -f "$ROOT/config.yaml" "$ROOT/running" "$ROOT/service-actions"
    f="$ROOT/config.yaml.tmp-$name"
    printf '%s\n' "$data" > "$f"
    TEST_FAIL="$failure" sh "$work/save" apply-config-restart "$name" "$f" missing >/dev/null
    i=0
    while ! grep -qE "^$name\\|$expect" "$work/status-$name"; do
        i=$((i+1))
        if [ "$i" -gt 80 ]; then cat "$work/status-$name"; cat "$ROOT/service-actions" 2>/dev/null || :; exit 1; fi
        sleep 0.05
    done
    grep -Eq "^[0-9]+\|restart\|[^|]+\|[^|]+\|$name$" "$work/apply-last"
    flock "$work/source.lock" true
}
run ok 'mode: rule' '' 'done\|'
[ -f "$ROOT/config.yaml" ] && [ "$(cat "$ROOT/service-actions")" = start ]
run invalid 'bad: true' '' 'invalid$'
[ ! -e "$ROOT/config.yaml" ] && [ ! -e "$ROOT/service-actions" ]
run failure 'mode: rule' 1 'rolled-back$'
[ ! -e "$ROOT/config.yaml" ] && [ ! -e "$ROOT/running" ]
[ "$(cat "$ROOT/service-actions")" = "$(printf 'start\nstop')" ]
run concurrent 'mode: rule' change 'rollback-failed$'
grep -qx 'mode: direct' "$ROOT/config.yaml"
run dns-conflict 'mode: rule' dns-conflict 'dns-port-conflict$'
[ ! -e "$ROOT/config.yaml" ] && [ ! -e "$ROOT/service-actions" ]
grep -Eq '^[0-9]+\|restart\|dns-checks\|dns-port-conflict\|dns-conflict$' "$work/apply-last"
echo '5 first-apply cases passed'

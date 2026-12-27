#!/usr/bin/env bash
# Both programs see a temporary /opt/clash and simulated init/ubus only.
set -euo pipefail

work=$(mktemp -d "$TMPDIR"/asclash-source.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
debug=$(realpath -e "$1")
release=$(realpath -e "$2")
busy=$(command -v busybox)
for variant in debug release; do
    helper=${!variant}
    root="$work/$variant"
    base=$root/opt/clash
    mkdir -p "$base/bin" "$root"/{bin,tmp,dev,etc/init.d}
    touch "$root/dev/null"
    cp "$helper" "$root/helper"
    cp "$busy" "$root/bin/busybox"
    for cmd in sh cp mv date; do ln -s busybox "$root/bin/$cmd"; done
    while read -r lib; do
        cp -L --parents "$lib" "$root"
    done < <(ldd "$busy" "$helper" | awk '/=> \//{print $3} /^[[:space:]]*\/.*ld-linux/{print $1}' | sort -u)
    cat >"$base/bin/asclash-config-save" <<'SH'
#!/bin/sh
cd /opt/clash || exit 1
case "$1" in
    validate-config) [ -s "$2" ] && [ ! -f reject ] ;;
    commit-config) cp "$2" config.yaml ;;
    commit-source-state) cp "$2" .config-source.json ;;
    source) [ "$2" = sync-cron ] ;;
    *) exit 1 ;;
esac
SH
    cat >"$root/etc/init.d/clash" <<'SH'
#!/bin/sh
case "$1" in
    transaction_state) [ ! -f /opt/clash/unknown ] || exit 2; exit 0 ;;
    restart) [ ! -f /opt/clash/fail ] || [ -z "$ASCLASH_APPLY_ASSETS" ] ;;
    *) exit 1 ;;
esac
SH
    cat >"$base/bin/clash" <<'SH'
#!/bin/sh
echo 'Mihomo v1.19.5'
SH
    cat >"$root/bin/ubus" <<'SH'
#!/bin/sh
echo '{"access":true}'
SH
    chmod 755 "$base/bin/"* "$root/etc/init.d/clash" "$root/bin/ubus"
    run() { PATH=/usr/sbin:/usr/bin:/bin unshare -Urn chroot "$root" /helper "$@"; }
    echo 'DIRECT_SUBNETS_URL=https://raw.githubusercontent.com/org/repo/main/file.txt' >"$base/settings"
    echo '{"source":"https://raw.githubusercontent.com/org/repo/main/file.txt","rows":["192.0.2.0/24"]}' >"$base/direct-subnets-cache.json"
    echo -n 'sessionid=0123456789abcdef0123456789abcdef&source=https://raw.githubusercontent.com/org/repo/main/file.txt' |
        REQUEST_METHOD=POST run direct-subnet-export-cgi >"$root/download"
    grep -q '192.0.2.0/24' "$root/download"
    printf 'external-ui: ./dashboard\nexternal-controller: 127.0.0.1:9090\n' >"$base/config.yaml"
    run core-identity >"$root/core"
    run dashboard controllers >"$root/dashboard"
    run config-source status >"$root/status"
    run config-source manual-draft >"$root/manual"
    echo '{"userAgent":"test"}' | run config-source profile-save
    run config-source profile >"$root/profile"
    echo 'rules: []' | run config-source profile-prepare >"$root/prepared"
    if echo '{}' | run config-source check 2>/dev/null; then exit 1; fi
    echo 'rules: []' | run config-source manual-save
    cmp "$root/manual" "$base/config.yaml"
    touch "$base/reject"
    if echo 'rules: []' | run config-source manual 2>/dev/null; then exit 1; fi
    cmp "$root/manual" "$base/config.yaml"
    mv "$base/reject" "$base/fail"
    if echo 'rules: []' | run config-source manual 2>/dev/null; then exit 1; fi
    cmp "$root/manual" "$base/config.yaml"
    mv "$base/fail" "$base/done"
    echo 'rules: []' | run config-source manual
    cp "$base/config.yaml" "$root/applied"
    echo true >"$base/.config-source-url-enabled"
    echo '{"url":"https://example.invalid/sub","yaml":"rules:\n  - MATCH,DIRECT\n"}' >"$base/.config-source-url-draft.json"
    echo keep > "$base/.config-source-manual.yaml"
    touch "$base/unknown"
    if echo '{"url":"https://example.invalid/sub"}' | run config-source remote 2>"$root/error"; then exit 1; fi
    grep -q service-unknown "$root/error"
    cmp "$root/applied" "$base/config.yaml"
    grep -qx keep "$base/.config-source-manual.yaml"
    rm "$base/unknown"
    echo '{"url":"https://example.invalid/sub"}' | run config-source remote
    echo '{"url":"https://example.invalid/sub","hours":12}' | run config-source schedule
    run config-source tick
    cp "$base/config.yaml" "$root/remote"
    cp "$base/.config-source.json" "$root/state"
    if [[ $variant == release ]]; then
        printf 'PROXY_MODE=redirect_tun\nTUN_STACK=system\n' > "$base/settings"
        printf '# preserve\r\ndefaults: &d {udp: true}\r\nlisteners: [{name: Local-Games, <<: *d}]\r\nrules: []' > "$root/exact"
        run config-source manual < "$root/exact"
        cmp "$root/exact" "$base/config.yaml"
        echo '{"url":"https://example.invalid/sub","yaml":"# original\nmode: rule\nrules: []"}' >"$base/.config-source-url-draft.json"
        echo '{"url":"https://example.invalid/sub"}' | run config-source remote
        printf '# original\nmode: rule\nrules: []' > "$root/exact"
        cmp "$root/exact" "$base/config.yaml"
    fi
done
python3 - "$work/debug" "$work/release" <<'PY'
import json, sys, yaml
from pathlib import Path
a,b=map(Path,sys.argv[1:])
for name in ("download","manual","prepared"):
    assert (a/name).read_bytes()==(b/name).read_bytes(),name
for name in ("applied","remote"):
    assert yaml.safe_load((a/name).read_text())==yaml.safe_load((b/name).read_text()),name
for name in ("core","dashboard","status","profile","state"):
    left,right=[json.loads((d/name).read_text()) for d in (a,b)]
    if name=="state":
        assert left.pop("updated") and right.pop("updated")
    assert left==right,(name,left,right)
print("Isolated source, core, dashboard and CGI parity passed")
PY

# Run the actual hot-reload transaction against a stub controller. Neither
# a rejected PUT nor a successful PUT may replace the editor document.
(
repo=$(cd "$(dirname "$0")/../.." && pwd)
lib="$repo/luci-app-asclash/rootfs/opt/clash"
base="$work/reload"
mkdir "$base"
r="$release"
cd "$base"
mkdir -p bin lib tmp
ln -s "$r" lib/asclash-helper
touch lib/native-runtime
cp "$lib/lib/yaml-scalar.sh" lib/
sed "s@/tmp/clash@$base/tmp@g" "$lib/lib/asclash-core-assets.sh" >lib/asclash-core-assets.sh
sed "s@/opt/clash@$base@g;s@/var/run@$base@g;s@/tmp/clash@$base/tmp@g" "$lib/bin/asclash-reload" >reload
export PATH="$base/bin:$PATH"
printf '#!/bin/sh\nexit 0\n' >bin/nft
cp bin/nft bin/asclash-config-save
cat >bin/curl <<'EOF'
#!/bin/sh
grep -q 'updated' tmp/.native-runtime.yaml || exit 1
echo "$HTTP"
EOF
chmod +x bin/*
printf 'PROXY_MODE=redirect_tproxy\n' > settings
printf 'external-controller: 127.0.0.1:9090\nx-fork: old\nrules: []\n' > config.yaml
"$r" prepare-native-config config.yaml settings tmp/.native-runtime.yaml
cp tmp/.native-runtime.yaml before
sed -i 's/old/updated/' config.yaml
cp config.yaml source
HTTP=400 sh reload >response
grep -qx 400 response
cmp before tmp/.native-runtime.yaml
cmp source config.yaml
HTTP=204 sh reload >response
grep -qx 204 response
grep -q updated tmp/.native-runtime.yaml
cmp source config.yaml
echo "reload HTTP rollback and success passed"
)

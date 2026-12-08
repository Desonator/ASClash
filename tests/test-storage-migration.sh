#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n '/^prepare_clash_storage() (/,/^)/p; /^setup_clash_directories() {/,/^}/p' \
    "$root/luci-app-asclash/rootfs/etc/init.d/clash" > "$work/functions"
. "$work/functions"
msg() { :; }

RULESET_LINK="$work/flash/ruleset"
RULESET_TMPFS="$work/ram/ruleset"
PROXY_PROVIDERS_LINK="$work/flash/proxy_providers"
PROXY_PROVIDERS_TMPFS="$work/ram/proxy_providers"
mkdir -p "$RULESET_LINK" "$PROXY_PROVIDERS_LINK"
printf 'rules\n' > "$RULESET_LINK/local.yaml"
printf 'provider\n' > "$PROXY_PROVIDERS_LINK/provider.yaml"

assert_contents() {
    [ "$(cat "$RULESET_LINK/local.yaml")" = rules ]
    [ "$(cat "$PROXY_PROVIDERS_LINK/provider.yaml")" = provider ]
}
cp() {
    [ "${FAIL_COPY:-false}" = false ] || return 1
    command cp "$@"
}
mv() {
    case "$1:${FAIL_PUBLISH:-false}" in */next:true) return 1 ;; esac
    command mv "$@"
}

USE_TMPFS_RULES=true
if FAIL_COPY=true setup_clash_directories; then exit 1; fi
if FAIL_PUBLISH=true setup_clash_directories; then exit 1; fi
[ ! -L "$RULESET_LINK" ]
assert_contents
setup_clash_directories
[ "$(readlink "$RULESET_LINK")" = "$RULESET_TMPFS" ]
[ "$(readlink "$PROXY_PROVIDERS_LINK")" = "$PROXY_PROVIDERS_TMPFS" ]
assert_contents

USE_TMPFS_RULES=false
if FAIL_COPY=true setup_clash_directories; then exit 1; fi
if FAIL_PUBLISH=true setup_clash_directories; then exit 1; fi
[ "$(readlink "$RULESET_LINK")" = "$RULESET_TMPFS" ]
assert_contents
setup_clash_directories
[ ! -L "$RULESET_LINK" ] && [ ! -L "$PROXY_PROVIDERS_LINK" ]
assert_contents

# A previous path left between renames is restored before a retry.
command mv "$RULESET_LINK" "$RULESET_LINK.asclash-previous"
setup_clash_directories
assert_contents
[ ! -e "$RULESET_LINK.asclash-previous" ]

# Reboot can clear tmpfs before a pending change to persistent storage is applied.
rm "$RULESET_LINK/local.yaml"
rmdir "$RULESET_LINK"
ln -s "$work/missing-after-reboot" "$RULESET_LINK"
setup_clash_directories
[ -d "$RULESET_LINK" ] && [ ! -L "$RULESET_LINK" ]
[ "$(cat "$PROXY_PROVIDERS_LINK/provider.yaml")" = provider ]
echo 'Ruleset and proxy-provider storage migration, rollback and recovery passed.'

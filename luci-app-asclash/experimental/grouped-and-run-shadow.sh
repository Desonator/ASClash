#!/bin/sh
# Offline, one-command shadow comparison; never applies nft or restarts service.
set -u
umask 077
fail() { printf 'shadow run: %s\n' "$1" >&2; exit 2; }
[ "$#" -eq 0 ] || { echo 'Usage: UCODE_BIN=... UCODE_MODULE=... sh grouped-and-run-shadow.sh' >&2; exit 64; }
rules=${ASCLASH_SHADOW_RULES:-/opt/clash/bin/clash-rules}
config=${ASCLASH_SHADOW_CONFIG:-/opt/clash/config.yaml}
whitelist=${ASCLASH_SHADOW_WHITELIST:-/opt/clash/lst/fakeip-whitelist-ipcidr.txt}
settings=${ASCLASH_SHADOW_SETTINGS:-/opt/clash/settings}
runtime=${ASCLASH_SHADOW_RUNTIME:-/tmp/clash}
lock="$runtime/clash-rules-update.lock"
dir=${0%/*}; [ "$dir" != "$0" ] || dir=.
for helper in grouped-and-snapshot.sh grouped-and-generation-guard.sh; do [ -r "$dir/$helper" ] || fail 'helper missing'; done
[ -r "$rules" ] && [ -r "$config" ] && [ -r "$whitelist" ] && [ -r "$settings" ] || fail 'source file unreadable'
settings_hash=$(md5sum "$settings") || fail 'cannot hash settings'; settings_hash=${settings_hash%% *}
rules_hash=$(md5sum "$rules") || fail 'cannot hash rules script'; rules_hash=${rules_hash%% *}
mode=tproxy groups=32 cidrs=150000
while IFS='=' read -r key value; do
    case "$key" in
        PROXY_MODE) mode=$value ;;
        GROUPED_FAKEIP_MAX_GROUPS) groups=$value ;;
        GROUPED_FAKEIP_MAX_CIDRS) cidrs=$value ;;
    esac
done < "$settings"
case "$mode" in mixed|tun|tproxy) ;; *) fail 'unsupported proxy mode' ;; esac
case "$groups:$cidrs" in *[!0-9:]*|:*|*:) fail 'invalid grouped limits' ;; esac
tcp_mark=${ASCLASH_SHADOW_TCP_MARK:-$(awk -F'"' '/^MARK_TPROXY="/ { print $2; exit }' "$rules")}
tun_mark=${ASCLASH_SHADOW_TUN_MARK:-$(awk -F'"' '/^MARK_TUN_UDP="/ { print $2; exit }' "$rules")}
[ -n "$tcp_mark" ] && [ -n "$tun_mark" ] || fail 'marks missing'
udp_mark=$tcp_mark
[ "$mode" = mixed ] && udp_mark=$tun_mark
work=$(mktemp -d "${TMPDIR:-/tmp}/asclash-shadow-run.XXXXXX") || fail 'cannot create private directory'
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
printf 'metadata|%s\nbatch|%s\ndigest|%s\napplied-digest|%s\nbatch-checksum|%s\nbatch-digest|%s\n' \
    "$runtime/fakeip_port_groups" "$runtime/fakeip_port_groups.nft" "$runtime/fakeip_port_groups.digest" \
    "$runtime/fakeip_port_groups.applied.digest" "$runtime/fakeip_port_groups.nft.md5" "$runtime/fakeip_port_groups.nft.digest" > "$work/manifest"
found=false
for file in "$runtime"/fakeip_port_group_set_*.cidr; do
    [ -f "$file" ] || continue
    found=true
    printf '%s|%s\n' "${file##*/}" "$file" >> "$work/manifest"
done
[ "$found" = true ] || fail 'no grouped sets found'
sh "$dir/grouped-and-snapshot.sh" "$work/manifest" "$work/snapshot" "$lock" > "$work/snapshot.log" || fail 'cannot capture artifacts'
source_digest=$(cat "$work/snapshot/digest") || fail 'cannot read source digest'
batch_digest=$(printf '%s|%s|%s|%s' "$source_digest" "$mode" "$tcp_mark" "$tun_mark" | md5sum); batch_digest=${batch_digest%% *}
actual_batch_digest=$(cat "$work/snapshot/batch-digest") || fail 'cannot read batch digest'
[ "$batch_digest" = "$actual_batch_digest" ] || fail 'batch generation digest differs'
sh "$dir/grouped-and-generation-guard.sh" "$work/snapshot" "$tcp_mark" "$udp_mark" "$rules" "$config" "$whitelist" "$groups" "$cidrs" "$lock" "$runtime" > "$work/guard.out" 2> "$work/guard.err"
status=$?
settings_after=$(md5sum "$settings") || fail 'settings disappeared'; settings_after=${settings_after%% *}
rules_after=$(md5sum "$rules") || fail 'rules script disappeared'; rules_after=${rules_after%% *}
[ "$settings_after" = "$settings_hash" ] && [ "$rules_after" = "$rules_hash" ] || fail 'settings or rules script changed during comparison'
[ ! -e "$lock" ] && [ ! -L "$lock" ] || fail 'operation lock active after comparison'
cat "$work/snapshot.log"
cat "$work/guard.out"
cat "$work/guard.err" >&2
case "$status" in 0|1|2) exit "$status" ;; *) fail 'unexpected guard failure' ;; esac

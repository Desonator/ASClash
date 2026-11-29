#!/bin/sh
# Replay canonical shell inputs from one published snapshot.
set -eu
umask 077
fail() { printf 'source replay: %s\n' "$1" >&2; exit 2; }
[ "$#" -eq 1 ] || fail 'expected one snapshot directory'
snapshot=$(CDPATH='' cd -- "$1" && pwd) || fail 'cannot open snapshot'
dir=${0%/*}; [ "$dir" != "$0" ] || dir=.
sources="$snapshot/sources"
cmp -s "$snapshot/digest" "$sources/source-digest" &&
    cmp -s "$snapshot/digest" "$sources/applied-in-cycle" || fail 'cycle digests differ'
work=$(mktemp -d "${TMPDIR:-/tmp}/asclash-source-replay.XXXXXX")
trap 'rm -rf "$work"' 0
trap 'exit 2' HUP INT TERM
awk -F'|' '
    !NF { next }
    NF != 4 || $2 !~ /^(tcp|udp|\*)$/ || $3 !~ /^[0-9,-]+$/ || $4 == "" { exit 1 }
    {
        n=split($1, parts, ";")
        line="AND,("
        for (i=1; i<=n; i++) {
            if (parts[i] !~ /^(RULE-SET:[a-zA-Z0-9_.@-]+|IP-CIDR:[0-9.\/]+)$/) exit 1
            sub(/:/, ",", parts[i])
            line=line "(" parts[i] "),"
        }
        if ($2 != "*") line=line "(NETWORK," $2 "),"
        print line "(DST-PORT," $3 "))," $4
    }
' "$sources/rules" > "$work/rules" || fail 'invalid canonical rule'
: > "$work/top"
: > "$work/nested"
while IFS='|' read -r kind name file extra; do
    case "$kind" in top|nested) ;; *) fail 'invalid provider kind' ;; esac
    case "$name" in ''|*[!a-zA-Z0-9_.@-]*) fail 'invalid provider name' ;; esac
    key=$(printf '%s' "$name" | md5sum)
    [ -z "$extra" ] && [ "$file" = "$kind-${key%% *}" ] &&
        [ -f "$sources/$file" ] && [ ! -L "$sources/$file" ] || fail 'invalid provider file'
    if [ "$kind" = nested ]; then
        awk -F'|' '
            NF != 3 || $1 !~ /^[0-9.\/]+$/ || $2 !~ /^(tcp|udp|\*)$/ || $3 !~ /^[0-9,-]+$/ { exit 1 }
            { network=($2 == "*" ? "" : "(NETWORK," $2 "),"); print "AND,((IP-CIDR," $1 ")," network "(DST-PORT," $3 "))" }
        ' "$sources/$file" > "$work/$file" || fail 'invalid nested row'
        printf '%s|%s\n' "$name" "$work/$file" >> "$work/nested"
    else
        printf '%s|%s\n' "$name" "$sources/$file" >> "$work/top"
    fi
done < "$sources/providers"
sh "$dir/grouped-and-resolver-export.sh" "$work/rules" "$work/top" "$sources/auto" "$work/nested" > "$work/input.json" || fail 'cannot export input'
for file in metadata batch digest; do ln -s "$snapshot/$file" "$work/$file"; done
for file in "$snapshot"/fakeip_port_group_set_*.cidr; do ln -s "$file" "$work/"; done
cp "$sources/applied-in-cycle" "$work/applied-digest"
checksum=$(md5sum "$work/batch")
printf '%s\n' "${checksum%% *}" > "$work/batch-checksum"
tcp=$(sed -n '1p' "$snapshot/marks")
udp=$(sed -n '2p' "$snapshot/marks")
sh "$dir/grouped-and-pipeline.sh" "$work" "$tcp" "$udp"

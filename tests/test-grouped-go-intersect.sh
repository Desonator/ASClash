#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
for fn in profile_now_ms profile_run run_grouped_renderer_stage intersect_grouped_cidrs is_valid_ip is_valid_ipv4_cidr prepare_grouped_ipcidr_file extract_classical_and_ipcidr_entries intersect_ipv4_cidr_files; do
    awk -v fn="$fn" '
        $0 ~ ("^" fn "\\(\\) [({]") { active=1 }
        active { print }
        active && /^[})]$/ { exit }
    ' "$rules"
done > "$work/raw"
sed "s@/opt/clash/lib@$work@g; s@/tmp/clash@$work@g" "$work/raw" > "$work/functions"
. "$work/functions"

warn() { printf '%s\n' "$*" >> "$work/warnings"; }
ASCLASH_PROFILE_FILE="$work/profile"
printf '%s\n' '192.0.2.0/24' > "$work/left"
printf '%s\n' '192.0.2.0/25' > "$work/right"
printf '%s\n' '192.0.2.0/25' > "$work/expected"

cat > "$work/asclash-helper" <<'EOF'
#!/bin/sh
case "$1" in
    prepare-classical-and) cat >/dev/null; printf '%s\n' '192.0.2.0/25|tcp|443'; exit ;;
    intersect-cidr) ;;
    *) exit 2 ;;
esac
cat "$3"
EOF
chmod +x "$work/asclash-helper"

intersect_grouped_cidrs "$work/left" "$work/right" "$work/out"
cmp "$work/expected" "$work/out"
grep -Eq '^timing\|grouped_cidr_intersect_helper\|[0-9]+\|0$' "$work/profile"

printf '%s\n' '- AND,((IP-CIDR,192.0.2.0/24),(IP-CIDR,192.0.2.0/25),(NETWORK,tcp),(DST-PORT,443))' > "$work/nested"
extract_classical_and_ipcidr_entries "$work/nested" uncached > "$work/out"
grep -qx '192.0.2.0/25|tcp|443' "$work/out"

cat > "$work/asclash-helper" <<'EOF'
#!/bin/sh
printf '%s\n' partial
exit 3
EOF
if intersect_grouped_cidrs "$work/left" "$work/right" "$work/out"; then exit 1; fi
grep -Eq '^timing\|grouped_cidr_intersect_helper\|[0-9]+\|3$' "$ASCLASH_PROFILE_FILE"
rm "$work/asclash-helper"
if intersect_grouped_cidrs "$work/left" "$work/right" "$work/out"; then exit 1; fi
rc=0
extract_classical_and_ipcidr_entries "$work/nested" uncached > "$work/out" || rc=$?
[ "$rc" -eq 3 ]
[ ! -s "$work/out" ]
[ "$(wc -l < "$work/warnings")" -eq 3 ]
echo 'Grouped Rust intersection success and hard failure tests passed.'

# The configuration worker ignores TERM before it starts clash-rules.
(
    trap '' TERM
    exec sh -eu -c '
        . "$1/functions"
        TMPDIR="$1/watchdog"
        mkdir "$TMPDIR"
        started=$(profile_now_ms)
        run_grouped_renderer_stage printf "%s\n" complete > "$1/out"
        rc=0
        run_grouped_renderer_stage sh -c "exit 42" || rc=$?
        elapsed=$(($(profile_now_ms) - started))
        grep -qx complete "$1/out"
        [ "$rc" -eq 42 ]
        if [ "$elapsed" -ge 4500 ]; then
            printf "Grouped watchdog cancellation took %s ms with TERM ignored.\n" "$elapsed" >&2
            exit 1
        fi
        [ -z "$(ls -A "$TMPDIR")" ]
    ' sh "$work"
)

# Full nft rebuilds use descriptor 3 for the staged command stream.
busybox ash -eu -c '
    . "$1/functions"
    started=$(profile_now_ms)
    {
        {
            (
                ulimit -f 8192 &&
                run_grouped_renderer_stage printf "%s\n" rendered
            ) > "$1/rendered"
            printf "%s\n" staged >&3
        } 3>&1 1>&4 | cat > "$1/staged"
    } 4>&1
    elapsed=$(($(profile_now_ms) - started))
    grep -qx rendered "$1/rendered"
    grep -qx staged "$1/staged"
    if [ "$elapsed" -ge 4500 ]; then
        printf "Grouped watchdog cancellation took %s ms during nft staging.\n" "$elapsed" >&2
        exit 1
    fi
' ash "$work" 2> "$work/staging-errors" || { cat "$work/staging-errors" >&2; exit 1; }
[ ! -s "$work/staging-errors" ]

cat > "$work/asclash-helper" <<'EOF'
#!/bin/sh
trap '' TERM
printf '%s\n' partial
exec sleep 30
EOF
chmod +x "$work/asclash-helper"
started=$(profile_now_ms)
rc=0
(
    trap '' TERM
    exec sh -eu -c '
        . "$1/functions"
        warn() { :; }
        ASCLASH_PROFILE_FILE="$1/profile"
        TMPDIR="$1/watchdog" intersect_grouped_cidrs "$1/left" "$1/right" "$1/out"
    ' sh "$work"
) || rc=$?
elapsed=$(($(profile_now_ms) - started))
[ "$rc" -eq 3 ]
[ "$elapsed" -ge 4000 ] && [ "$elapsed" -lt 12000 ]
grep -Eq '^timing\|grouped_cidr_intersect_helper\|[0-9]+\|137$' "$ASCLASH_PROFILE_FILE"
[ -z "$(ls -A "$work/watchdog")" ]
printf 'Grouped Rust watchdog stopped hung helper after %s ms.\n' "$elapsed"

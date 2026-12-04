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
sed "s@/opt/clash/lib/grouped-go@$work@g; s@/tmp/clash@$work@g" "$work/raw" > "$work/functions"
. "$work/functions"

warn() { printf '%s\n' "$*" >> "$work/warnings"; }
ASCLASH_PROFILE_FILE="$work/profile"
printf '%s\n' '192.0.2.0/24' > "$work/left"
printf '%s\n' '192.0.2.0/25' > "$work/right"
printf '%s\n' '192.0.2.0/25' > "$work/expected"

cat > "$work/cidr-intersect" <<'EOF'
#!/bin/sh
case "$1" in
    prepare-classical-and) cat >/dev/null; printf '%s\n' '192.0.2.0/25|tcp|443'; exit ;;
    intersect-cidr) ;;
    *) exit 2 ;;
esac
cat "$3"
EOF
chmod +x "$work/cidr-intersect"

intersect_grouped_cidrs "$work/left" "$work/right" "$work/out"
cmp "$work/expected" "$work/out"
grep -Eq '^timing\|grouped_cidr_intersect_go\|[0-9]+\|0$' "$work/profile"

printf '%s\n' '- AND,((IP-CIDR,192.0.2.0/24),(IP-CIDR,192.0.2.0/25),(NETWORK,tcp),(DST-PORT,443))' > "$work/nested"
extract_classical_and_ipcidr_entries "$work/nested" uncached > "$work/out"
grep -qx '192.0.2.0/25|tcp|443' "$work/out"

cat > "$work/cidr-intersect" <<'EOF'
#!/bin/sh
printf '%s\n' partial
exit 3
EOF
if intersect_grouped_cidrs "$work/left" "$work/right" "$work/out"; then exit 1; fi
grep -Eq '^timing\|grouped_cidr_intersect_go\|[0-9]+\|3$' "$ASCLASH_PROFILE_FILE"
rm "$work/cidr-intersect"
if intersect_grouped_cidrs "$work/left" "$work/right" "$work/out"; then exit 1; fi
rc=0
extract_classical_and_ipcidr_entries "$work/nested" uncached > "$work/out" || rc=$?
[ "$rc" -eq 3 ]
[ ! -s "$work/out" ]
[ "$(wc -l < "$work/warnings")" -eq 3 ]
echo 'Grouped Go intersection success and hard failure tests passed.'
cat > "$work/cidr-intersect" <<'EOF'
#!/bin/sh
printf '%s\n' partial
exec sleep 30
EOF
chmod +x "$work/cidr-intersect"
started=$(profile_now_ms)
rc=0
intersect_grouped_cidrs "$work/left" "$work/right" "$work/out" || rc=$?
elapsed=$(($(profile_now_ms) - started))
[ "$rc" -eq 3 ]
[ "$elapsed" -lt 20000 ]
grep -Eq '^timing\|grouped_cidr_intersect_go\|[0-9]+\|137$' "$ASCLASH_PROFILE_FILE"
printf 'Grouped Go watchdog stopped hung helper after %s ms.\n' "$elapsed"

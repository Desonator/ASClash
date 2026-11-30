#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
rules="$root/luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for fn in profile_now_ms profile_run run_grouped_renderer_stage prepare_grouped_mrs_with_go; do
    awk -v fn="$fn" '
        $0 ~ ("^" fn "\\(\\) [({]") { active=1 }
        active { print }
        active && /^[})]$/ { exit }
    ' "$rules"
done | sed "s@/opt/clash/lib/grouped-go@$work@g; s@/opt/clash/lst/mrs_cache@$work@g" > "$work/functions"
. "$work/functions"

ASCLASH_PROFILE_FILE="$work/profile"
ASCLASH_OPERATION_LOCK_HELD=true
ASCLASH_GROUPED_GO=false
source="$work/input.mrs"
output="$work/prepared"
printf '%s\n' original > "$source"
digest=$(sha256sum "$source")
text="$work/v1_ipcidr_${digest%% *}.txt"
awk 'BEGIN { for (i=0; i<6000; i++) print "192.0.2.0/24" }' > "$text"
cat > "$work/cidr-prepare" <<'EOF'
#!/bin/sh
sort -u
EOF
chmod +x "$work/cidr-prepare"

if prepare_grouped_mrs_with_go "$source" ipcidr "$output"; then exit 1; fi
[ ! -e "$output" ]
ASCLASH_GROUPED_GO=true
prepare_grouped_mrs_with_go "$source" ipcidr "$output"
[ "$(cat "$output")" = '192.0.2.0/24' ]
grep -Eq '^timing\|grouped_provider_go\|[0-9]+\|0$' "$ASCLASH_PROFILE_FILE"

cat > "$work/cidr-prepare" <<'EOF'
#!/bin/sh
printf '%s\n' partial
exit 3
EOF
if prepare_grouped_mrs_with_go "$source" ipcidr "$output"; then exit 1; fi
[ "$(cat "$output")" = '192.0.2.0/24' ]
grep -Eq '^timing\|grouped_provider_go\|[0-9]+\|3$' "$ASCLASH_PROFILE_FILE"

printf '%s\n' '192.0.2.0/24' > "$text"
if prepare_grouped_mrs_with_go "$source" ipcidr "$output"; then exit 1; fi
[ "$(wc -l < "$ASCLASH_PROFILE_FILE")" -eq 2 ]
echo 'Grouped Go provider opt-in and fallback checks passed.'

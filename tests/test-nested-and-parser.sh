#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RULES_SCRIPT="$SCRIPT_DIR/../luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT INT TERM

extract_function() {
	sed -n -e "/^$1() {/,/^}/p" -e "/^$1() (/,/^)/p" "$RULES_SCRIPT"
}

{
	printf '%s\n' '#!/bin/sh' 'ASCLASH_PROFILE_FILE=""' 'warn() { printf "%s\n" "$*" >&2; }'
	extract_function profile_now_ms
	extract_function profile_run
	extract_function run_grouped_renderer_stage
	extract_function is_valid_ip
	extract_function is_valid_ipv4_cidr
	extract_function intersect_ipv4_cidr_files
	extract_function prepare_grouped_ipcidr_file
	extract_function extract_classical_and_ipcidr_entries
} | sed "s@/opt/clash/lib/grouped-go@$TEST_DIR@g; s@/tmp/clash@$TEST_DIR@g" > "$TEST_DIR/functions.sh"
"${GO_BIN:-go}" build -o "$TEST_DIR/cidr-intersect" "$SCRIPT_DIR/../luci-app-asclash/src/cidr-intersect/cidr-prepare.go"
{
	cat "$TEST_DIR/functions.sh"
	printf '%s\n' 'extract_classical_and_ipcidr_entries "$1"'
} > "$TEST_DIR/parser.sh"

cat > "$TEST_DIR/rules.yaml" <<'EOF'
- AND,((IP-CIDR,10.1.2.0/24),(IP-CIDR,10.1.2.128/25),(NETWORK,tcp),(DST-PORT,443))
- AND,((IP-CIDR,10.1.2.0/24),(IP-CIDR,10.1.3.0/24),(NETWORK,udp),(DST-PORT,53))
- AND,((IP-CIDR,10.1.2.0/24),(DOMAIN,example.org),(NETWORK,tcp),(DST-PORT,443))
- NOT,((AND,((IP-CIDR,10.1.4.0/24),(NETWORK,tcp),(DST-PORT,443))))
- AND,((IP-CIDR,10.1.5.0/24),(SRC-PORT,1337),(NETWORK,tcp),(DST-PORT,443))
- AND,((IP-CIDR,10.1.6.0/24),(NETWORK,udp))
- AND,((IP-CIDR,10.1.7.0/24),(NETWORK,icmp))
- AND,((IP-CIDR,10.1.8.0/24))
- AND,((IP-CIDR,10.1.9.0/24),(IP-CIDR,2001:db8::/32),(NETWORK,tcp))
- AND,((IP-CIDR,10.1.10.0/24),(DST-PORT,53,443))
- AND,((IP-CIDR,10.1.11.5),(IP-CIDR,10.1.11.0/24),(NETWORK,tcp))
EOF

actual=$(sh "$TEST_DIR/parser.sh" "$TEST_DIR/rules.yaml")
expected='10.1.2.128/25|tcp|443
10.1.6.0/24|udp|
10.1.10.0/24|*|53,443
10.1.11.5/32|tcp|'

if [ "$actual" != "$expected" ]; then
	printf 'Unexpected parser result.\nExpected: %s\nActual:   %s\n' "$expected" "$actual" >&2
	exit 1
fi

printf '%s\n' '10.2.0.128/25' '10.2.1.128/25' > "$TEST_DIR/left.cidrs"
printf '%s\n' '10.2.0.0/16' > "$TEST_DIR/right.cidrs"
. "$TEST_DIR/functions.sh"
actual=$(intersect_ipv4_cidr_files "$TEST_DIR/left.cidrs" "$TEST_DIR/right.cidrs")
expected='10.2.0.128/25
10.2.1.128/25'
if [ "$actual" != "$expected" ]; then
	printf 'Wide-range intersection lost a disjoint CIDR.\nExpected:\n%s\nActual:\n%s\n' "$expected" "$actual" >&2
	exit 1
fi

printf '%s\n' '0.0.0.0/0' > "$TEST_DIR/left.cidrs"
for expected in '10.0.0.0/24' '0.0.0.0/32'; do
    printf '%s\n' "$expected" > "$TEST_DIR/right.cidrs"
    actual=$(intersect_ipv4_cidr_files "$TEST_DIR/left.cidrs" "$TEST_DIR/right.cidrs")
    [ "$actual" = "$expected" ] || {
        printf 'Unexpected /0 intersection.\nExpected:\n%s\nActual:\n%s\n' "$expected" "$actual" >&2
        exit 1
    }
done

expected='2.16.0.0/20
13.24.0.0/13
223.26.0.0/16'
printf '%s\n' '223.26.0.0/16' '13.24.0.0/13' '2.16.0.0/20' > "$TEST_DIR/left.cidrs"
printf '%s\n' '0.0.0.0/0' > "$TEST_DIR/right.cidrs"
for order in left right; do
    case "$order" in
        left) actual=$(intersect_ipv4_cidr_files "$TEST_DIR/left.cidrs" "$TEST_DIR/right.cidrs") ;;
        right) actual=$(intersect_ipv4_cidr_files "$TEST_DIR/right.cidrs" "$TEST_DIR/left.cidrs") ;;
    esac
    if [ "$actual" != "$expected" ]; then
        printf 'IPv4 range ordering failed (%s).\nExpected:\n%s\nActual:\n%s\n' "$order" "$expected" "$actual" >&2
        exit 1
    fi
done

printf '%s\n' 'Nested AND CIDR intersection tests passed.'

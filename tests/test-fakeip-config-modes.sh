#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RULES_SCRIPT="$SCRIPT_DIR/../luci-app-asclash/rootfs/opt/clash/bin/clash-rules"
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT INT TERM

extract_function() {
	awk -v name="$1" '
		$0 ~ ("^" name "\\(\\) \\{") { active=1 }
		active && $0 ~ /^[A-Za-z_][A-Za-z0-9_]*\(\) \{/ && $0 !~ ("^" name "\\(\\) \\{") { exit }
		active { print }
	' "$RULES_SCRIPT"
}

"${GO_BIN:-go}" build -o "$TEST_DIR/cidr-intersect" "$SCRIPT_DIR/../luci-app-asclash/src/cidr-intersect/cidr-prepare.go"
check_fake_ip() {
	"$TEST_DIR/cidr-intersect" read-firewall-config "$TEST_DIR" < "$1" || return 1
	cat "$TEST_DIR/fake-ip"
}

for mode in fake-ip redir-host normal; do
	for filter_mode in blacklist whitelist rule; do
		cat > "$TEST_DIR/config.yaml" <<EOF
dns:
  enable: true
  enhanced-mode: "$mode"
  fake-ip-range: "198.18.0.0/15"
  fake-ip-filter-mode: "$filter_mode"
rules:
  - IP-CIDR,203.0.113.0/24,PROXY
  - AND,((IP-CIDR,192.0.2.0/24),(NETWORK,tcp),(DST-PORT,443)),PROXY
EOF
		actual=$(check_fake_ip "$TEST_DIR/config.yaml")
		case "$mode" in
			fake-ip)
				grep -Fxq '203.0.113.0/24' "$TEST_DIR/plain-cidrs"
				grep -Fxq 'IP-CIDR:192.0.2.0/24|tcp|443|PROXY' "$TEST_DIR/grouped-rules"
				[ "$actual" = "198.18.0.0/15|$filter_mode" ] || {
					printf 'Unexpected fake-ip parse result for %s/%s: %s\n' "$mode" "$filter_mode" "$actual" >&2
					exit 1
				}
				;;
			redir-host|normal)
				[ ! -s "$TEST_DIR/plain-cidrs" ]
				[ ! -s "$TEST_DIR/grouped-rules" ]
				[ ! -s "$TEST_DIR/grouped-inputs" ]
				[ -z "$actual" ] || {
					printf 'Expected no fake-ip policy for %s/%s, got: %s\n' "$mode" "$filter_mode" "$actual" >&2
					exit 1
				}
				;;
		esac
	done
done

(
	eval "$(extract_function is_ipcidr_whitelist_mode)"
	eval "$(extract_function apply_nft_marking_mangle)"
	eval "$(extract_function apply_nft_output_rules)"
	eval "$(extract_function nft_stage_command)"
	nft() { nft_stage_command "$@"; }
	msg() { :; }
	get_wan_interface() { [ "$1" = true ] && printf "%s\n" pppoe-wan; }
	apply_nft_interface_exclusion_output() { :; }
	apply_nft_clash_exclusions_output() { :; }
	FAKEIP_WHITELIST_IPS_FILE="$TEST_DIR/cidrs"
	printf '%s\n' '203.0.113.0/24' > "$FAKEIP_WHITELIST_IPS_FILE"
	PROXY_MODE=mixed MARK_TPROXY=1 MARK_TUN_UDP=3 MARK_CLASH_ROUTING=2 RESERVED_NETWORKS=
	for FAKE_IP_FILTER_MODE in blacklist whitelist rule; do
		apply_nft_marking_mangle 198.18.0.0/15 > "$TEST_DIR/mangle"
		apply_nft_output_rules '' "$FAKE_IP_FILTER_MODE" 198.18.0.0/15 > "$TEST_DIR/output"
		grep -Fq 'ip daddr 198.18.0.0/15 meta l4proto tcp' "$TEST_DIR/mangle"
		grep -Fq 'ip daddr @fakeip_whitelist meta l4proto udp' "$TEST_DIR/mangle"
		grep -Fq 'ip daddr @fakeip_whitelist meta mark 0 meta l4proto tcp' "$TEST_DIR/output"
	done
	FAKE_IP_FILTER_MODE=
	apply_nft_marking_mangle '' > "$TEST_DIR/mangle"
	apply_nft_output_rules '' '' '' > "$TEST_DIR/output"
	grep -Fq 'meta nfproto ipv4 iifname "pppoe-wan" return' "$TEST_DIR/mangle"
	grep -Fq 'meta nfproto ipv4 iifname "lo" return' "$TEST_DIR/mangle"
	grep -Fq 'meta nfproto ipv4 iifname "clash-tun" return' "$TEST_DIR/mangle"
	grep -Fq 'fib daddr type unicast ct direction original meta mark 0 meta l4proto tcp counter meta mark set 1 comment "asclash-full-tcp"' "$TEST_DIR/mangle"
	grep -Fq 'fib daddr type unicast ct direction original meta mark 0 meta l4proto udp counter meta mark set 3 comment "asclash-full-udp"' "$TEST_DIR/mangle"
	! grep -Fq '@fakeip_whitelist' "$TEST_DIR/mangle"
	for PROXY_MODE in tun tproxy mixed redirect_tun redirect_tproxy; do
		case "$PROXY_MODE" in mixed|redirect_tun|redirect_tproxy) udp_mark=3 ;; *) udp_mark=1 ;; esac
		apply_nft_marking_mangle '' > "$TEST_DIR/mangle"
		grep -Fq "meta l4proto tcp counter meta mark set 1 comment \"asclash-full-tcp\"" "$TEST_DIR/mangle"
		grep -Fq "meta l4proto udp counter meta mark set $udp_mark comment \"asclash-full-udp\"" "$TEST_DIR/mangle"
	done
	if grep -Fq 'meta mark set' "$TEST_DIR/output"; then exit 1; fi
	grep -Fq 'ip daddr @direct_subnets return' "$TEST_DIR/output"
)

cat > "$TEST_DIR/config.yaml" <<'EOF'
dns:
  enable: true
  enhanced-mode: fake-ip
  # fake-ip-filter-mode: blacklist
rules:
  - IP-CIDR,203.0.113.0/24,PROXY
  - AND,((IP-CIDR,192.0.2.0/24),(NETWORK,tcp),(DST-PORT,443)),PROXY
EOF
[ "$(check_fake_ip "$TEST_DIR/config.yaml")" = '198.18.0.0/15|' ]
sed -i '/^  enhanced-mode:/a\  fake-ip-range: 198.18.0.1/16' "$TEST_DIR/config.yaml"
[ "$(check_fake_ip "$TEST_DIR/config.yaml")" = '198.18.0.1/16|' ]
[ ! -s "$TEST_DIR/plain-cidrs" ]
[ ! -s "$TEST_DIR/grouped-rules" ]
[ ! -s "$TEST_DIR/grouped-inputs" ]

cat > "$TEST_DIR/config.yaml" <<'EOF'
dns:
  enable: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.0/15
EOF
[ -z "$(check_fake_ip "$TEST_DIR/config.yaml")" ] || {
	echo 'Disabled Mihomo DNS unexpectedly enabled Fake-IP firewall policy' >&2
	exit 1
}

{
	printf '%s\n' '#!/bin/sh'
	extract_function get_config_tproxy_port
	printf '%s\n' 'CONFIG_FILE="$1"' 'get_config_tproxy_port'
} > "$TEST_DIR/tproxy-port.sh"
chmod +x "$TEST_DIR/tproxy-port.sh"
printf '%s\n' 'tproxy-port: "9000" # custom listener' > "$TEST_DIR/config.yaml"
[ "$(sh "$TEST_DIR/tproxy-port.sh" "$TEST_DIR/config.yaml")" = '9000' ] || {
	echo 'Custom TPROXY port was not parsed' >&2
	exit 1
}
[ "$(sh "$TEST_DIR/tproxy-port.sh" "$TEST_DIR/missing.yaml")" = '7894' ] || {
	echo 'Default TPROXY port changed unexpectedly' >&2
	exit 1
}

grep -Fq 'tproxy ip to 127.0.0.1:"$TPROXY_PORT"' "$RULES_SCRIPT"
! grep -Fq 'tproxy ip to 127.0.0.1:7894' "$RULES_SCRIPT"

printf '%s\n' 'Fake-IP/DNS modes and configurable TPROXY port tests passed.'

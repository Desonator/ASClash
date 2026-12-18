#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
INIT_SCRIPT="$SCRIPT_DIR/../luci-app-asclash/rootfs/etc/init.d/clash"
export CLASH_DIR="$SCRIPT_DIR/../luci-app-asclash/rootfs/opt/clash"
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT INT TERM

sed -n -e '/^dnsmasq_option_is_absent() {/,/^}/p' -e '/^dnsmasq_read_option() {/,/^}/p' \
    -e '/^dnsmasq_restore_option() {/,/^}/p' -e '/^dnsmasq_option_matches_backup() {/,/^}/p' \
    -e '/^dnsmasq_read_servers() {/,/^}/p' -e '/^restore_dns() {/,/^}/p' \
    -e '/^restore_dnsmasq() {/,/^}/p' "$INIT_SCRIPT" > "$TEST_DIR/restore.sh"
sed -n -e '/^write_dns_backup() {/,/^}/p' -e '/^general_dns_servers() {/,/^}/p' \
    -e '/^setup_dns() {/,/^}/p' -e '/^dns_settings_match() {/,/^}/p' "$INIT_SCRIPT" >> "$TEST_DIR/restore.sh"

cat > "$TEST_DIR/test.sh" <<'EOF'
#!/bin/sh
set -eu
. "$1"
DNS_BACKUP_FILE="$2"
DNS_SERVERS="$3"
DNS_CACHESIZE=0
DNS_NORESOLV=1
expected_cachesize=150
expected_noresolv=0
UCI_COMMIT_FAIL="$4"
DNS_RESTART_FAIL="${6:-false}"
msg() { :; }
restart_attempts=0
committed=false
restart_dnsmasq() {
  restart_attempts=$((restart_attempts + 1))
  [ "$restart_attempts" -gt 1 ] || [ "$DNS_RESTART_FAIL" != true ]
}
uci() {
  [ "$1" != -q ] || shift
  case "$1" in
    get)
      case "$2" in
        dhcp.@dnsmasq\[0\].server)
          [ -n "$DNS_SERVERS" ] || return 1
          [ "${FAIL_SERVER_SETUP_READ:-false}" = false ] || return 1
          [ "$committed" = false ] || [ "${FAIL_SERVER_READBACK:-false}" = false ] || return 1
          printf '%s\n' "$DNS_SERVERS" ;;
        dhcp.@dnsmasq\[0\].cachesize)
          [ "${FAIL_SETUP_OPTION_READ:-}" != cachesize ] && [ -n "$DNS_CACHESIZE" ] && printf '%s\n' "$DNS_CACHESIZE" ;;
        dhcp.@dnsmasq\[0\].noresolv)
          [ "${FAIL_SETUP_OPTION_READ:-}" != noresolv ] && [ -n "$DNS_NORESOLV" ] && printf '%s\n' "$DNS_NORESOLV" ;;
      esac
      ;;
    del_list)
      [ "${FAIL_SERVER_REMOVAL:-false}" = false ] || return 1
      value=${2#*=}
      DNS_SERVERS=$(printf '%s\n' "$DNS_SERVERS" | tr ' ' '\n' |
        grep -F -x -v "$value" | paste -sd ' ' -)
      ;;
    add_list) DNS_SERVERS="${DNS_SERVERS:+$DNS_SERVERS }${2#*=}" ;;
    set)
      case "$2" in
        dhcp.@dnsmasq\[0\].cachesize=*) DNS_CACHESIZE=${2#*=} ;;
        dhcp.@dnsmasq\[0\].noresolv=*) DNS_NORESOLV=${2#*=} ;;
      esac
      ;;
    delete)
      [ "${FAIL_OPTION_DELETE:-}" != "${2##*.}" ] || return 1
      case "$2" in
        dhcp.@dnsmasq\[0\].cachesize) [ -n "$DNS_CACHESIZE" ] || return 1; DNS_CACHESIZE='' ;;
        dhcp.@dnsmasq\[0\].noresolv) [ -n "$DNS_NORESOLV" ] || return 1; DNS_NORESOLV='' ;;
      esac
      ;;
    show)
      [ "$committed" = false ] || [ "${FAIL_OPTIONS_READBACK:-false}" = false ] || return 1
      printf '%s\n' 'dhcp.cfg0001=dnsmasq'
      if [ -n "$DNS_SERVERS" ]; then printf 'dhcp.cfg0001.server=%s\n' "$DNS_SERVERS"; fi
      if [ -n "$DNS_CACHESIZE" ]; then printf 'dhcp.cfg0001.cachesize=%s\n' "$DNS_CACHESIZE"; fi
      if [ -n "$DNS_NORESOLV" ]; then printf 'dhcp.cfg0001.noresolv=%s\n' "$DNS_NORESOLV"; fi
      ;;
    commit)
      [ "$UCI_COMMIT_FAIL" != true ] || return 1
      committed=true ;;
    *) return 2 ;;
  esac
}

if [ -n "${TEST_RESTORE_OPTION:-}" ]; then
  case "$TEST_RESTORE_OPTION" in
    cachesize) expected_cachesize='' ;;
    noresolv) expected_noresolv='' ;;
  esac
  if restore_dnsmasq; then
    echo "Restore unexpectedly succeeded after a $TEST_RESTORE_OPTION deletion or readback failure." >&2
    exit 1
  fi
  [ -f "$DNS_BACKUP_FILE" ]
  [ "$restart_attempts" -eq 0 ]
  FAIL_OPTION_DELETE='' FAIL_OPTIONS_READBACK=false
fi

if [ "${FAIL_SERVER_REMOVAL:-false}:${FAIL_SERVER_READBACK:-false}" != false:false ]; then
  if restore_dnsmasq; then
    echo 'Restore unexpectedly succeeded after a server removal or readback failure.' >&2
    exit 1
  fi
  [ -f "$DNS_BACKUP_FILE" ]
  [ "$restart_attempts" -eq 0 ]
  if [ "${FAIL_SERVER_REMOVAL:-false}" = true ]; then
    [ "$DNS_SERVERS" = "$3" ]
  fi
  FAIL_SERVER_REMOVAL=false FAIL_SERVER_READBACK=false
fi

if [ "${7:-false}" = true ]; then
  if [ "${TEST_UNSET_OPTIONS:-false}" = true ]; then
    expected_cachesize=''
    expected_noresolv=''
  fi
  DNS_CACHESIZE="$expected_cachesize"
  DNS_NORESOLV="$expected_noresolv"
  if [ "${TEST_SETUP_READ_FAILURE:-false}" = true ]; then
    if FAIL_SERVER_SETUP_READ=true setup_dns '127.0.0.1#7874'; then
      echo 'DNS setup assigned ownership after failing to read the existing server list.' >&2
      exit 1
    fi
    [ ! -e "$DNS_BACKUP_FILE" ]
    [ "$DNS_SERVERS" = "$3" ]
    [ "$DNS_CACHESIZE" = 150 ]
    [ "$DNS_NORESOLV" = 0 ]
    [ "$committed" = false ]
    restore_dnsmasq
    [ "$restart_attempts" -eq 0 ]
    [ "$DNS_SERVERS" = "$3" ]
  fi
  if [ -n "${TEST_SETUP_OPTION_READ_FAILURE:-}" ]; then
    if FAIL_SETUP_OPTION_READ="$TEST_SETUP_OPTION_READ_FAILURE" setup_dns '127.0.0.1#7874'; then
      echo "DNS setup made a backup after failing to read $TEST_SETUP_OPTION_READ_FAILURE." >&2
      exit 1
    fi
    [ ! -e "$DNS_BACKUP_FILE" ]
    [ "$DNS_SERVERS" = "$3" ]
    [ "$DNS_CACHESIZE" = "$expected_cachesize" ]
    [ "$DNS_NORESOLV" = "$expected_noresolv" ]
    [ "$committed" = false ]
  fi
  setup_dns '127.0.0.1#7874'
  grep -Fxq 'DNS_SERVER_OWNED=0' "$DNS_BACKUP_FILE"
  grep -Fxq "CACHESIZE=$expected_cachesize" "$DNS_BACKUP_FILE"
  grep -Fxq "NORESOLV=$expected_noresolv" "$DNS_BACKUP_FILE"
  dns_settings_match '127.0.0.1#7874'
  case "$3" in
    */lan/*)
      [ "$DNS_SERVERS" = '/lan/192.168.1.1 127.0.0.1#7874' ]
      setup_dns '127.0.0.1#7874'
      [ "$DNS_SERVERS" = '/lan/192.168.1.1 127.0.0.1#7874' ]
      ;;
  esac
fi
if [ "${6:-false}" = true ]; then
  if restore_dnsmasq; then
    echo 'Restore unexpectedly succeeded when dnsmasq restart failed.' >&2
    exit 1
  fi
  [ -f "$DNS_BACKUP_FILE" ]
  [ "$DNS_SERVERS" = "$5" ]
fi
restore_dnsmasq
[ "$DNS_SERVERS" = "$5" ]
[ "$DNS_CACHESIZE" = "$expected_cachesize" ]
[ "$DNS_NORESOLV" = "$expected_noresolv" ]
[ ! -f "$DNS_BACKUP_FILE" ]
if [ "${6:-false}" = true ]; then
  [ "$restart_attempts" -eq 2 ]
else
  [ "$restart_attempts" -eq 1 ]
fi
EOF

printf 'CACHESIZE=150\nNORESOLV=0\nDNS_SERVER=127.0.0.1#7874\nDNS_SERVER_OWNED=1\n' > "$TEST_DIR/backup"
if sh "$TEST_DIR/test.sh" "$TEST_DIR/restore.sh" "$TEST_DIR/backup" '127.0.0.1#7874' true '' 2>/dev/null; then
	printf '%s\n' 'Restore unexpectedly succeeded when UCI commit failed.' >&2
	exit 1
fi
[ -f "$TEST_DIR/backup" ] || { printf '%s\n' 'DNS backup was removed after failed commit.' >&2; exit 1; }

sh "$TEST_DIR/test.sh" "$TEST_DIR/restore.sh" "$TEST_DIR/backup" \
	'9.9.9.9 127.0.0.1#7874 /lan/192.168.1.1' false '9.9.9.9 /lan/192.168.1.1' true
[ ! -f "$TEST_DIR/backup" ] || { printf '%s\n' 'DNS backup was not removed after verified restore.' >&2; exit 1; }

for failure in removal-and-readback readback; do
	removal_fails=false
	[ "$failure" != removal-and-readback ] || removal_fails=true
	printf 'CACHESIZE=150\nNORESOLV=0\nDNS_SERVER=127.0.0.1#7874\nDNS_SERVER_OWNED=1\n' > "$TEST_DIR/failure-backup"
	FAIL_SERVER_REMOVAL="$removal_fails" FAIL_SERVER_READBACK=true \
		sh "$TEST_DIR/test.sh" "$TEST_DIR/restore.sh" "$TEST_DIR/failure-backup" \
		'9.9.9.9 127.0.0.1#7874' false '9.9.9.9'
done

for option in cachesize noresolv; do
	for failure in delete readback; do
		cachesize=150 noresolv=0
		case "$option" in
			cachesize) cachesize='' ;;
			noresolv) noresolv='' ;;
		esac
		printf 'CACHESIZE=%s\nNORESOLV=%s\nDNS_SERVER=127.0.0.1#7874\nDNS_SERVER_OWNED=1\n' \
			"$cachesize" "$noresolv" > "$TEST_DIR/option-backup"
		fail_delete='' fail_readback=false
		case "$failure" in
			delete) fail_delete="$option" ;;
			readback) fail_readback=true ;;
		esac
		TEST_RESTORE_OPTION="$option" FAIL_OPTION_DELETE="$fail_delete" FAIL_OPTIONS_READBACK="$fail_readback" \
			sh "$TEST_DIR/test.sh" "$TEST_DIR/restore.sh" "$TEST_DIR/option-backup" \
			'9.9.9.9 127.0.0.1#7874' false '9.9.9.9'
	done
done

printf 'CACHESIZE=150\nNORESOLV=0\nDNS_SERVER=127.0.0.1#7874\nDNS_SERVER_OWNED=1\n' > "$TEST_DIR/no-server-backup"
sh "$TEST_DIR/test.sh" "$TEST_DIR/restore.sh" "$TEST_DIR/no-server-backup" '127.0.0.1#7874' false ''

printf 'CACHESIZE=150\nNORESOLV=0\nDNS_SERVER=9.9.9.9\nDNS_SERVER_OWNED=0\n' > "$TEST_DIR/external-backup"
sh "$TEST_DIR/test.sh" "$TEST_DIR/restore.sh" "$TEST_DIR/external-backup" '9.9.9.9' false '9.9.9.9'
[ ! -f "$TEST_DIR/external-backup" ] || { printf '%s\n' 'Externally owned DNS config was not restored.' >&2; exit 1; }

sh "$TEST_DIR/test.sh" "$TEST_DIR/restore.sh" "$TEST_DIR/existing-default" \
	'127.0.0.1#7874' false '127.0.0.1#7874' false true
TEST_SETUP_READ_FAILURE=true sh "$TEST_DIR/test.sh" "$TEST_DIR/restore.sh" "$TEST_DIR/setup-read-failure" \
	'127.0.0.1#7874' false '127.0.0.1#7874' false true
for option in cachesize noresolv; do
	TEST_SETUP_OPTION_READ_FAILURE="$option" sh "$TEST_DIR/test.sh" "$TEST_DIR/restore.sh" "$TEST_DIR/$option-read-failure" \
		'127.0.0.1#7874' false '127.0.0.1#7874' false true
done
TEST_UNSET_OPTIONS=true sh "$TEST_DIR/test.sh" "$TEST_DIR/restore.sh" "$TEST_DIR/setup-unset-options" \
	'127.0.0.1#7874' false '127.0.0.1#7874' false true
sh "$TEST_DIR/test.sh" "$TEST_DIR/restore.sh" "$TEST_DIR/shared-wan" \
	'/lan/192.168.1.1 127.0.0.1#1053 127.0.0.1#7874 /#/9.9.9.9 /*/9.9.9.10 /./9.9.9.11' false \
	'/lan/192.168.1.1 127.0.0.1#1053 127.0.0.1#7874 /#/9.9.9.9 /*/9.9.9.10 /./9.9.9.11' true true

printf '%s\n' 'DNS restore ownership and backup-retention tests passed.'

sed -n '/^dns_upstream_status() {/,/^}/p' "$CLASH_DIR/bin/clash-rules" |
    sed -e "s@/opt/clash/.dns_backup@$TEST_DIR/status-backup@g" \
        -e "s@/opt/clash/lib/@$CLASH_DIR/lib/@g" > "$TEST_DIR/status.sh"
. "$TEST_DIR/status.sh"
printf '%s\n' 'DNS_SERVER=127.0.0.1#7874' > "$TEST_DIR/status-backup"
uci() {
    case "$3" in
        *.server) printf '%s\n' "$servers" ;;
        *.noresolv) [ -n "$noresolv" ] && printf '%s\n' "$noresolv" ;;
    esac
}
noresolv=1
for selector in /#/ '/*/' /./; do
    servers="127.0.0.1#7874 ${selector}127.0.0.1#1053"
    [ "$(dns_upstream_status)" = competing-upstream ]
done
servers='127.0.0.1#7874 /lan/192.168.1.1'
[ -z "$(dns_upstream_status)" ]
noresolv=
[ "$(dns_upstream_status)" = system-resolver-enabled ]
noresolv=0
servers="$servers 9.9.9.9"
[ "$(dns_upstream_status)" = 'competing-upstream
system-resolver-enabled' ]
noresolv=1
servers='9.9.9.9'
[ "$(dns_upstream_status)" = managed-upstream-missing ]

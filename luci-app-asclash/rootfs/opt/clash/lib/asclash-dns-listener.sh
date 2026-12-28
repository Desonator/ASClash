# Shared, read-only DNS listener and uplink checks.
asclash_process_start_time() {
    awk '
        # Strip PID and comm, which can itself contain spaces and parentheses.
        sub(/^.*\) /, "") && $20 ~ /^[0-9]+$/ { print $20; found = 1 }
        END { exit !found }
    ' "/proc/$1/stat" 2>/dev/null
}

dnsmasq_option_is_absent() {
	local option="$1" section
	section=$(uci -q show 'dhcp.@dnsmasq[0]') || return 1
	printf '%s\n' "$section" | awk -F= -v option="$option" '
		/^dhcp\.[^.]+=dnsmasq$/ { found = 1 }
		$1 ~ /^dhcp\.[^.]+\.[^.]+$/ && split($1, path, /\./) == 3 && path[3] == option { present = 1 }
		END { exit !(found && !present) }
	'
}

dnsmasq_read_option() {
	local option="$1" value
	if value=$(uci -q get "dhcp.@dnsmasq[0].$option"); then
		printf '%s\n' "$value"
		return 0
	fi
	# A failed get is safe to treat as absent only if a readable section confirms it.
	dnsmasq_option_is_absent "$option" || return 1
	printf '%s\n' "${2:-}"
}

asclash_default_uplink() {
    local routes
    if [ "$#" -ge 3 ]; then
        routes=$3
    else
        routes=$(ip -4 route show default) || return 1
    fi
    printf '%s\n' "$routes" | awk -v wanted="${1:-}" -v selection="${2:-best}" '
        function consider(first, last,    i, device) {
            for (i = first; i <= last; i++) {
                if ($i == "linkdown" || $i == "dead") return
                if ($i == "dev" && i < last) device = $(i + 1)
            }
            if (device == "" || device == "lo" || device == "clash-tun" ||
                (wanted != "" && device != wanted)) return
            if (selection == "all" && !seen[device]++) print device
            if (best == "" || metric < best_metric) {
                best = device
                best_metric = metric
            }
        }
        $1 != "nexthop" {
            active = ($1 == "default")
            if (!active) next
            metric = 0
            for (first = 2; first <= NF && $first != "nexthop"; first++) {
                if ($first == "metric" && first < NF) metric = $(first + 1) + 0
                if ($first == "linkdown" || $first == "dead") active = 0
            }
            if (!active) next
            if (first > NF) consider(2, NF)
        }
        $1 == "nexthop" { first = 1 }
        active {
            for (last = first + 1; last <= NF + 1; last++) {
                if (last > NF || $last == "nexthop") {
                    consider(first + 1, last - 1)
                    first = last
                }
            }
        }
        END { if (selection != "all") { if (best == "") exit 1; print best } }
    '
}

asclash_general_dns_servers() {
    # These selectors match every domain, unlike the unqualified-name selector "//".
    awk -F/ 'NF && $0 !~ /^\// { print; next }
        { for (i = 2; i < NF; i++) if ($i == "#" || $i == "*" || $i == ".") { print; break } }'
}

asclash_dns_spec() {
    local section='dhcp.@dnsmasq[0]' port= addresses= local_addresses= network_addresses spec
    # setup_dns owns only the first dnsmasq instance. Pass its address list
    # separately so explicit bindings are checked against the core upstreams.
    if uci -q get "$section" >/dev/null &&
       [ "$(uci -q get "$section.disabled" || :)" != 1 ]; then
        port=$(dnsmasq_read_option port 53) || {
            printf '%s\n' 'Could not read the main dnsmasq port for DNS loop validation.' >&2
            return 1
        }
        case "$port" in 0|*[!0-9]*) port= ;; esac
        addresses=$(uci -q get "$section.listen_address" || :)
        # Without interface restrictions, a bound address that currently
        # belongs to this router can also point back to the managed dnsmasq.
        if [ -n "$port" ] &&
           [ -z "$(uci -q get "$section.interface" || :)" ] &&
           [ -z "$(uci -q get "$section.notinterface" || :)" ] &&
           network_addresses=$(ip -o -4 addr show 2>/dev/null); then
            local_addresses=$(printf '%s\n' "$network_addresses" |
                awk '$3 == "inet" { split($4, address, "/"); print address[1] }')
        fi
    fi
    spec=$(GOMAXPROCS=1 GOGC=25 "$CLASH_DIR/lib/grouped-go/cidr-intersect" dns-listener config "$1" "$port" "$addresses" "$local_addresses") || return 1
    case "$spec" in
        reserved\|1053)
            printf '%s\n' 'Port 1053 is reserved for WAN/DIRECT DNS. Choose a different dns.listen port.' >&2
            return 21 ;;
        loop\|*) ;;
        *) printf '%s' "$spec"; return 0 ;;
    esac

    # setup_dns replaces the main dnsmasq's general upstreams with Mihomo.
    # An upstream that answers before the switch cannot break the resulting loop.
    printf 'DNS loop: Mihomo uses the main dnsmasq on port %s, which forwards queries back to Mihomo. Set an independent upstream in dns.nameserver. If DNS via WAN is enabled, use the separate address shown in Settings (default: udp://127.0.0.1:1053).\n' "$port" >&2
    return 24
}

asclash_dns_core_pid() {
    local reply pid
    reply=$(ubus call service list '{"name":"clash"}') || return 1
    jsonfilter -s "$reply" -e '@' >/dev/null || return 1
    pid=$(jsonfilter -s "$reply" -e '@.clash.instances.*.pid') || pid=
    case "$pid" in
        ''|0) return 0 ;;
        *[!0-9]*) return 1 ;;
    esac
    if kill -0 "$pid" 2>/dev/null; then
        printf '%s\n' "$pid"
    fi
}

# Return 21 for a definite IPv4 overlap and print protocols where
# netstat cannot tell whether a foreign IPv6 wildcard also accepts IPv4. An occupied port on
# a different specific IPv4 address does not prevent the requested bind.
asclash_dns_socket_table() {
    local mode="$1" address="$2" port="$3" pid="$4" sockets
    sockets=$(netstat -lnp 2>/dev/null) || return 1
    printf '%s\n' "$sockets" | awk -v mode="$mode" -v host="$address" -v port="$port" -v pid="$pid" '
        $1 ~ /^(tcp|udp)6?$/ {
            proto = substr($1, 1, 3)
            if (proto == "tcp" && $6 != "LISTEN") next
            if ($4 !~ (":" port "$")) next
            addr = $4
            sub(/:[0-9]+$/, "", addr)
            gsub(/^\[|\]$/, "", addr)
            sub(/^::ffff:/, "", addr)
            own = (pid != "" && index($NF, pid "/") == 1)
            if (addr == "::") {
                if (own) owned6[proto] = 1; else wildcard6[proto] = 1
                next
            }
            if (addr != "*" && addr !~ /^[0-9.]+$/) next
            if (addr != host && addr != "0.0.0.0" && addr != "*" && host != "0.0.0.0") next
            if (!own) overlap = 1
            if (own && (addr == host || addr == "0.0.0.0" || addr == "*")) owned4[proto] = 1
        }
        END {
            if (overlap) exit 21
            if (mode == "ready") {
                exit !((owned4["tcp"] || owned6["tcp"]) && (owned4["udp"] || owned6["udp"]))
            }
            if (wildcard6["tcp"] && !owned4["tcp"] && !owned6["tcp"]) print "tcp"
            if (wildcard6["udp"] && !owned4["udp"] && !owned6["udp"]) print "udp"
        }'
}

asclash_dns_preflight() {
    local spec="$1" host port pid probes proto reserved rc=0
    [ -n "$spec" ] || return 0
    host=${spec%%|*}
    port=${spec##*|}
    reserved=$(sed -n 's/^DEVICE_BYPASS_DNS_PORT=//p' "$CLASH_DIR/settings" 2>/dev/null) || reserved=
    if [ "$port" = 1053 ] || { [ "$port" = "${reserved:-1053}" ] &&
       { "$CLASH_DIR/bin/clash-rules" device-bypass-selected >/dev/null 2>&1 ||
         { grep -qx 'WAN_DNS_ENABLED=true' "$CLASH_DIR/settings" 2>/dev/null &&
           { [ "$host" = 0.0.0.0 ] || [ "$host" = 127.0.0.1 ]; }; }; }; }; then
        printf 'DNS listen address %s:%s conflicts with the port reserved for WAN/DIRECT DNS. Choose a different dns.listen port.\n' "$host" "$port" >&2
        return 21
    fi
    pid=$(asclash_dns_core_pid) || {
        printf '%s\n' 'Could not verify the current Clash process before applying the DNS listener.' >&2
        return 1
    }
    probes=$(asclash_dns_socket_table preflight "$host" "$port" "$pid") || rc=$?
    if [ "$rc" -eq 0 ]; then
        for proto in $probes; do
            if ! GOMAXPROCS=1 GOGC=25 "$CLASH_DIR/lib/grouped-go/cidr-intersect" dns-listener probe "$proto" "$host" "$port" 2>/dev/null; then
                rc=21
                break
            fi
        done
    fi
    if [ "$rc" -eq 21 ]; then
        printf 'DNS listen address %s:%s is already in use by another service (TCP or UDP).\n' "$host" "$port" >&2
    elif [ "$rc" -ne 0 ]; then
        printf '%s\n' 'Could not inspect local DNS sockets before applying the configuration.' >&2
    fi
    return "$rc"
}

asclash_dns_target() {
    [ -n "$1" ] || return 0
    local target="${1#*|}"
    printf '%s#%s\n' "${target%|*}" "${target##*|}"
}

main_dnsmasq_instance_pid() {
	local section instance status pid
	section=$(uci -q -X show 'dhcp.@dnsmasq[0]') || return 1
	# procd uses the UCI section name, including for anonymous sections.
	instance=$(printf '%s\n' "$section" | sed -n '1s/^dhcp\.\([[:alnum:]_]\{1,\}\)=dnsmasq$/\1/p')
	[ -n "$instance" ] || return 1
	status=$(ubus call service list '{"name":"dnsmasq"}') || return 1
	pid=$(jsonfilter -s "$status" -e "@.dnsmasq.instances[\"$instance\"].pid") || return 1
	case "$pid" in ''|*[!0-9]*|0|1) return 1 ;; esac
	printf '%s\n' "$pid"
}

dnsmasq_is_instance_process() {
	local pid="$1" instance_pid="$2"
	# With ujail, procd reports the supervisor and the sockets belong to its child.
	while [ "$pid" != "$instance_pid" ]; do
		case "$pid" in ''|*[!0-9]*|0|1) return 1 ;; esac
		pid=$(awk '/^PPid:/ { print $2; exit }' "/proc/$pid/status" 2>/dev/null) || return 1
	done
}

main_dnsmasq_listeners() {
	local port="${3:-}" required="${1:-}" selected_pid="${2:-}" sockets
	[ -n "$port" ] || port=$(dnsmasq_read_option port 53) || return 1
	case "$port" in ''|0|*[!0-9]*) return 1 ;; esac
	sockets=$(netstat -lnp 2>/dev/null) || return 1
	printf '%s\n' "$sockets" | awk -v port="$port" -v required="$required" -v selected_pid="$selected_pid" '
		$4 ~ ("^[0-9.]+:" port "$") && $NF ~ "^[0-9]+/dnsmasq$" {
			endpoint=$4 SUBSEP $NF
			if ($1 == "tcp" && $6 == "LISTEN") tcp[endpoint]=$NF
			if ($1 == "udp") udp[endpoint]=1
		}
		END {
			n = split(required, addresses, /[[:space:]]+/)
			for (e in tcp) if (udp[e]) {
				split(e, fields, SUBSEP)
				if (selected_pid != "") {
					split(fields[2], process, "/")
					if (process[1] == selected_pid) {
						sub(/:[0-9]+$/, "", fields[1])
						print fields[1]
					}
					continue
				}
				bound[fields[2], fields[1]] = 1
				owners[fields[2]] = 1
			}
			for (owner in owners) {
				ok = 1
				for (i = 1; i <= n; i++) {
					if (addresses[i] != "" && !bound[owner, "0.0.0.0:" port] &&
					    !bound[owner, addresses[i] ":" port]) ok = 0
				}
				if (ok) { split(owner, process, "/"); print process[1] }
			}
		}'
}

#!/usr/bin/env bash
set -euo pipefail
go=$(realpath -e "$1")
rs=$(realpath -e "$2")
root=$(cd "$(dirname "$0")/../../.." && pwd)
[[ $(stat -f -c %T /tmp) == tmpfs ]]
work=$(mktemp -d /tmp/asclash-firewall.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
cd "$work"
export TMPDIR=$work
run() {
    local binary=$1 label=$2 expected=$3 rc=0
    shift 3
    if [[ -n ${RUNNER:-}  ]]; then
        "$RUNNER" "$binary" "$@" <input >"$label.out" 2>"$label.err" || rc=$?
    else
        "$binary" "$@" <input >"$label.out" 2>"$label.err" || rc=$?
    fi
    if (( rc != expected )); then
        echo "$label $* returned $rc, expected $expected" >&2
        cat "$label.err" >&2
        exit 1
    fi
}
compare() {
    local code=$1
    shift
    run "$go" go "$code" "$@"
    run "$rs" rs "$code" "$@"
    diff -u go.out rs.out
    diff -u go.err rs.err
}
snapshot() {
    local label=$1
    shift
    mkdir "$label-go" "$label-rs"
    run "$go" go 0 read-firewall-config "$label-go" "$@"
    run "$rs" rs 0 read-firewall-config "$label-rs" "$@"
    diff -ru "$label-go" "$label-rs"
}
cat >input <<'YAML'
x-fork: {unknown: [one, two], flag: true}
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter-mode: rule
  fake-ip-filter: ['RULE-SET,extra,fake-ip']
proxy-providers:
  remote: {type: http, interval: 3600, path: ./remote.yaml}
rule-providers:
  alpha:
    behavior: ipcidr
    path: ./alpha
proxies:
  - {name: vpn, server: edge.example}
  - server: "::ffff:192.0.2.1"
  - server: "2001:db8::1"
  - server: 0.0.0.0
rules:
  - IP-CIDR,192.0.2.0/24,VPN
  - IP-CIDR,192.0.2.0/24,VPN
  - OR,((RULE-SET,beta),(RULE-SET,alpha)),VPN
  - AND,((IP-CIDR,10.0.0.0/8),(RULE-SET,alpha),(DST-PORT,80,443)),VPN
  - AND,((RULE-SET,beta),(SRC-PORT,80)),VPN
  - AND,((RULE-SET,beta),(NETWORK,tcp)),DIRECT
  - AND,((RULE-SET,beta),(NETWORK,udp)),REJECT-DROP
  - MATCH,VPN
YAML
cp input original
compare 0 read-firewall-config
compare 0 fake-ip-policy
compare 0 read-proxy-providers
compare 0 read-proxy-servers
snapshot basic
printf 'DIRECT_SOURCE_PORTS=both:53,tcp:443,tcp:53\nDIRECT_SUBNETS=10.0.0.1/8,192.168.0.0/16\n' >settings
compare 0 validate-direct-source-ports settings
compare 0 direct-source-port-policy settings
snapshot local settings
echo 'DIRECT_SUBNETS_URL=https://github.com/org/repo/blob/main/rules.txt' >>settings
echo '{"source":"https://raw.githubusercontent.com/org/repo/main/rules.txt","rows":["203.0.113.1/24"]}' >cache
snapshot remote settings cache
first=https://github.com/org/repo/blob/main/rules.txt
second=https://cdn.jsdelivr.net/gh/org/repo@main/more.txt
printf '%s\n' '{"source":"https://raw.githubusercontent.com/org/repo/main/rules.txt","rows":["203.0.113.1/24"],"updated":123,"digest":"abc"}' >one
printf '%s\n' '{"source":"https://raw.githubusercontent.com/org/repo/main/more.txt","rows":["10.0.0.0/8","203.0.113.1/24"],"updated":200}' >two
compare 0 combine-direct-subnet-caches one two
cp go.out both
compare 0 select-direct-subnet-cache both "$first"
compare 0 direct-subnets-cache-status both "$second" show
compare 0 direct-subnets-cache-status both "$second" page 1
compare 1 direct-subnets-cache-status both "$second" page -1
compare 0 direct-subnet-sources-status both "$first $second"
compare 0 direct-subnet-refresh-timestamp both "$first $second" 150
compare 0 direct-subnet-refresh-timestamp both "$first $second" 201
compare 0 direct-subnet-refresh-timestamp one "$second" 201
compare 1 select-direct-subnet-cache one "$second"
for cycle in cold warm damaged changed; do
    if [[ $cycle == damaged ]]; then
        printf 'corrupt' >>go.prepared
        printf 'corrupt' >>rs.prepared
    elif [[ $cycle == changed ]]; then
        echo 'DIRECT_SUBNETS=10.0.0.0/8' >>settings
    fi
    mkdir "$cycle-go" "$cycle-rs"
    run "$go" go 0 read-firewall-config "$cycle-go" settings cache go.prepared
    run "$rs" rs 0 read-firewall-config "$cycle-rs" settings cache rs.prepared
    cmp go.prepared rs.prepared
    diff -ru "$cycle-go" "$cycle-rs"
done
echo 'DIRECT_SOURCE_PORTS=tcp:01' >bad
compare 1 validate-direct-source-ports bad
echo 'DIRECT_SUBNETS=198.18.1.1/24' >bad
mkdir failed
compare 1 read-firewall-config failed bad
[[ ! -e failed/fake-ip ]]
cmp original input
cat >input <<'YAML'
x:
  default: &default {behavior: ipcidr, type: http, path: ./default}
  dns: &dns {enable: true, enhanced-mode: fake-ip, fake-ip-filter-mode: rule}
  rules: &rules ['RULE-SET,alpha,VPN','AND,((RULE-SET,alpha),(NETWORK,tcp)),VPN']
dns:
  <<: *dns
  fake-ip-filter-mode: whitelist
  fake-ip-filter: ['RULE-SET:beta']
rule-providers:
  alpha:
    <<: *default
    type: file
rules: *rules
YAML
compare 0 read-firewall-config
snapshot aliases
printf "rule-providers:\n  example:\n    path: './alpha #1.txt'\n" >input
compare 0 read-firewall-config
snapshot quoted
printf 'x-server: &server static.example\nproxies:\n- name: proxy\n  server: *server\n  ws-opts:\n    server: ignored.example\n' >input
compare 0 read-proxy-servers
snapshot servers
printf 'dns:\n  enable: 1\n' >input
compare 1 read-firewall-config
printf 'dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: ::1\n' >input
compare 1 read-firewall-config
printf 'dns: *missing\n' >input
compare 3 read-firewall-config
printf 'rules: ["bad"\n' >input
compare 2 read-firewall-config
printf 'dns: null\n' >input
compare 1 read-firewall-config
printf 'dns: {}\n---\nrules: []\n' >input
compare 1 read-firewall-config
echo 'Firewall parity passed'
if [[ -z ${RUNNER:-}  ]]; then
    export TEST_RUST_HELPER=$rs GO_BIN=$work/helper-builder
    cat >"$GO_BIN" <<'SH'
#!/bin/sh
set -eu
[ "$1" = build ] && [ "$2" = -o ] && [ "$3" = "$TMPDIR"/$(basename "$(dirname "$3")")/helper ] || exit 1
cp "$TEST_RUST_HELPER" "$3"
SH
    chmod +x "$GO_BIN"
    cd "$root"
    sh tests/test-go-firewall-config.sh
fi

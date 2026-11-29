#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf '%s\n' 'AND,((RULE-SET,sample),(DST-PORT,443)),Proxy' > "$tmp/rules"
printf '%s\n' 'quote"and\backslash' >> "$tmp/rules"
printf 'sample|%s\n' "$tmp/provider" > "$tmp/manifest"
printf '%s\n' '10.0.0.0/8' '192.0.2.1/32' > "$tmp/provider"
printf '%s\n' '10.0.0.0/8' > "$tmp/auto"
printf 'nested|%s\n' "$tmp/nested-rules" > "$tmp/nested-manifest"
printf '%s\n' '- AND,((IP-CIDR,192.0.2.0/24),(DST-PORT,80))' > "$tmp/nested-rules"
sh "$root/luci-app-asclash/experimental/grouped-and-resolver-export.sh" "$tmp/rules" "$tmp/manifest" "$tmp/auto" "$tmp/nested-manifest" > "$tmp/input.json"
python3 -c 'import json,sys; x=json.load(open(sys.argv[1])); assert x["rules"][1] == "quote\"and\\backslash" and len(x["provider_cidrs"]["sample"])==2 and x["auto_cidrs"]==["10.0.0.0/8"] and len(x["nested_provider_rules"]["nested"])==1' "$tmp/input.json"
printf '%s\n' 'not-a-cidr"}' >> "$tmp/provider"
if sh "$root/luci-app-asclash/experimental/grouped-and-resolver-export.sh" "$tmp/rules" "$tmp/manifest" "$tmp/auto" > "$tmp/bad.json" 2>/dev/null; then exit 1; fi
[ ! -s "$tmp/bad.json" ]
echo 'Resolver export tests passed.'

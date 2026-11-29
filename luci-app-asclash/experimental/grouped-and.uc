#!/usr/bin/ucode -S

/*
 * Experimental pure parser/renderer. Not installed or called by clash-rules.
 * Input JSON contains YAML-decoded top-level rules and, separately, resolved
 * CIDR sets and normalized group conditions for nft rendering. This module
 * does not read YAML/providers/caches, choose modes/marks, validate or apply
 * nft, or perform rollback; those remain production shell responsibilities.
 */

function unquote(value) {
	value = trim(value);
	if (length(value) >= 2) {
		let first = substr(value, 0, 1), last = substr(value, length(value) - 1, 1);
		if ((first == "\"" && last == "\"") || (first == "'" && last == "'"))
			return substr(value, 1, length(value) - 2);
	}
	return value;
}

function matching_paren(value, start) {
	let depth = 0, quote = "", escaped = false;
	for (let i = start; i < length(value); i++) {
		let ch = substr(value, i, 1);
		if (quote != "") {
			if (escaped) { escaped = false; continue; }
			if (ch == "\\") { escaped = true; continue; }
			if (ch == quote) quote = "";
			continue;
		}
		if (ch == "\"" || ch == "'") { quote = ch; continue; }
		if (ch == "(") depth++;
		else if (ch == ")") {
			depth--;
			if (depth == 0) return i;
			if (depth < 0) return -1;
		}
	}
	return -1;
}

function note_skip(diag, reason, line) {
	if (index(diag.order, reason) < 0) push(diag.order, reason);
	let count = diag.counts[reason];
	diag.counts[reason] = (count == null ? 0 : count) + 1;
	if (diag.samples[reason] == null) diag.samples[reason] = substr(line, 0, 180);
}

function valid_decimal(value, min, max) {
	if (value == "") return false;
	for (let i = 0; i < length(value); i++) {
		let ch = substr(value, i, 1);
		if (ch < "0" || ch > "9") return false;
	}
	let n = int(value);
	return n >= min && n <= max;
}

function valid_ports(value) {
	let entries = split(value, ",");
	if (length(entries) == 0) return false;
	for (let entry in entries) {
		entry = trim(entry);
		let range = split(entry, "-");
		if (length(range) == 1) {
			if (!valid_decimal(range[0], 0, 65535)) return false;
		}
		else if (length(range) == 2) {
			if (!valid_decimal(range[0], 0, 65535) || !valid_decimal(range[1], 0, 65535) || int(range[0]) > int(range[1])) return false;
		}
		else return false;
	}
	return true;
}

function parse_group_body(body) {
	let matchers = [], pos = 0;
	while (pos < length(body)) {
		let ch = substr(body, pos, 1);
		if (ch == "," || ch == " " || ch == "\t" || ch == "\r" || ch == "\n") { pos++; continue; }
		if (ch != "(") return { error: "malformed-rule-or-missing-action" };
		let end = matching_paren(body, pos);
		if (end < 0) return { error: "malformed-rule-or-missing-action" };
		let tuple = substr(body, pos + 1, end - pos - 1), comma = index(tuple, ",");
		if (comma <= 0) return { error: "malformed-rule-or-missing-action" };
		push(matchers, { matcher: uc(trim(substr(tuple, 0, comma))), value: trim(substr(tuple, comma + 1)) });
		pos = end + 1;
	}
	return { matchers: matchers };
}

function parse_grouped_rules(rules) {
	let records = [], diag = { order: [], counts: {}, samples: {} }, accepted = 0;
	if (type(rules) != "array") rules = [];
	for (let raw in rules) {
		if (type(raw) != "string") continue;
		let line = trim(raw);
		if (substr(line, 0, 2) == "- ") line = trim(substr(line, 2));
		if (substr(line, 0, 4) != "AND,") continue;
		let start = 4;
		if (substr(line, start, 1) != "(") { note_skip(diag, "malformed-rule-or-missing-action", line); continue; }
		let end = matching_paren(line, start);
		if (end < 0) { note_skip(diag, "malformed-rule-or-missing-action", line); continue; }
		let suffix = trim(substr(line, end + 1));
		if (substr(suffix, 0, 1) != ",") { note_skip(diag, "malformed-rule-or-missing-action", line); continue; }
		let action = unquote(substr(suffix, 1));
		if (action == "") { note_skip(diag, "missing-action", line); continue; }
		if (index(action, ",") >= 0 || index(action, "\n") >= 0 || index(action, "\r") >= 0) { note_skip(diag, "malformed-rule-or-missing-action", line); continue; }
		let action_upper = uc(action);
		if (action_upper == "DIRECT" || action_upper == "REJECT" || action_upper == "REJECT-DROP") {
			note_skip(diag, `excluded-action-${action_upper}`, line);
			continue;
		}
		let parsed = parse_group_body(substr(line, start + 1, end - start - 1));
		if (parsed.error != null) { note_skip(diag, parsed.error, line); continue; }

		let rule_sets = [], cidrs = [], networks = [], ports = [], unsupported = "", malformed = false;
		for (let item in parsed.matchers) {
			let fields = split(item.value, ",");
			switch (item.matcher) {
			case "RULE-SET":
				if (length(fields) != 1 || unquote(fields[0]) == "") malformed = true;
				else push(rule_sets, unquote(fields[0]));
				break;
			case "IP-CIDR":
				if (length(fields) != 1 || unquote(fields[0]) == "") malformed = true;
				else push(cidrs, unquote(fields[0]));
				break;
			case "NETWORK":
				if (length(fields) != 1 || unquote(fields[0]) == "") malformed = true;
				else push(networks, lc(unquote(fields[0])));
				break;
			case "DST-PORT":
				let normalized = [];
				for (let field in fields) push(normalized, trim(unquote(field)));
				push(ports, join(",", normalized));
				break;
			default:
				unsupported = lc(item.matcher);
				break;
			}
			if (malformed || unsupported != "") break;
		}
		if (malformed) { note_skip(diag, "malformed-rule-or-missing-action", line); continue; }
		if (unsupported != "") { note_skip(diag, `unsupported-condition-${unsupported}`, line); continue; }
		if (length(rule_sets) == 0 && length(cidrs) == 0) { note_skip(diag, "no-supported-ip-cidr-operand", line); continue; }
		if (length(networks) > 1 || (length(networks) == 1 && networks[0] != "tcp" && networks[0] != "udp")) {
			note_skip(diag, "unsupported-or-multiple-network", line);
			continue;
		}
		if (length(ports) != 1) { note_skip(diag, "missing-or-multiple-dst-port", line); continue; }
		if (ports[0] == "") { note_skip(diag, "empty-dst-port", line); continue; }
		if (!valid_ports(ports[0])) { note_skip(diag, "invalid-dst-port", line); continue; }

		let operands = [];
		for (let name in rule_sets) push(operands, { type: "RULE-SET", value: name });
		for (let cidr in cidrs) push(operands, { type: "IP-CIDR", value: cidr });
		push(records, { operands: operands, network: length(networks) == 0 ? "*" : networks[0], ports: ports[0], action: action });
		accepted++;
	}
	let skipped = [];
	for (let reason in diag.order) push(skipped, { reason: reason, count: diag.counts[reason], sample: diag.samples[reason] });
	return { records: records, diagnostics: { accepted: accepted, skipped: skipped } };
}

function sorted_unique_strings(values) {
	let out = [], sorted = sort(values);
	for (let value in sorted)
		if (length(out) == 0 || out[length(out) - 1] != value) push(out, value);
	return out;
}

function parse_ipv4_cidr_range(value) {
	if (type(value) != "string") return null;
	let parts = split(value, "/");
	if (length(parts) < 1 || length(parts) > 2) return null;
	let prefix = 32;
	if (length(parts) == 2) {
		if (!valid_decimal(parts[1], 0, 32)) return null;
		prefix = int(parts[1]);
	}
	let octets = split(parts[0], ".");
	if (length(octets) != 4) return null;
	for (let octet in octets) if (!valid_decimal(octet, 0, 255)) return null;
	let address = (((int(octets[0]) * 256 + int(octets[1])) * 256 + int(octets[2])) * 256 + int(octets[3]));
	let size = 1;
	for (let i = prefix; i < 32; i++) size *= 2;
	let first = int(address / size) * size;
	return { first: first, last: first + size - 1 };
}

function range_ipv4_text(value) {
	return sprintf("%d.%d.%d.%d",
		int(value / 16777216), int(value / 65536) % 256,
		int(value / 256) % 256, value % 256);
}

function merge_ipv4_ranges(ranges) {
	let sorted = [];
	for (let range in ranges) {
		let low = 0, high = length(sorted);
		while (low < high) {
			let middle = int((low + high) / 2), current = sorted[middle];
			if (current.first < range.first || (current.first == range.first && current.last <= range.last))
				low = middle + 1;
			else high = middle;
		}
		push(sorted, null);
		for (let i = length(sorted) - 1; i > low; i--) sorted[i] = sorted[i - 1];
		sorted[low] = range;
	}
	let merged = [];
	for (let range in sorted) {
		let last = length(merged) - 1;
		if (last >= 0 && range.first <= merged[last].last + 1) {
			if (range.last > merged[last].last) merged[last].last = range.last;
		}
		else push(merged, { first: range.first, last: range.last });
	}
	return merged;
}

function cidr_list_ranges(cidrs) {
	let ranges = [];
	for (let cidr in cidrs) {
		let range = parse_ipv4_cidr_range(cidr);
		if (range != null) push(ranges, range);
	}
	return merge_ipv4_ranges(ranges);
}

function ipv4_ranges_to_cidrs(ranges) {
	let cidrs = [];
	for (let range in merge_ipv4_ranges(ranges)) {
		let first = range.first, last = range.last;
		while (first <= last) {
			let size = 1, prefix = 32;
			while (size <= 2147483648 && first % (size * 2) == 0) {
				size *= 2;
				prefix--;
			}
			let remaining = last - first + 1;
			while (size > remaining) {
				size = int(size / 2);
				prefix++;
			}
			push(cidrs, `${range_ipv4_text(first)}/${prefix}`);
			first += size;
		}
	}
	return cidrs;
}

function intersect_cidr_lists(left, right) {
	let a = cidr_list_ranges(left), b = cidr_list_ranges(right);
	let overlaps = [], i = 0, j = 0;
	while (i < length(a) && j < length(b)) {
		let first = a[i].first > b[j].first ? a[i].first : b[j].first;
		let last = a[i].last < b[j].last ? a[i].last : b[j].last;
		if (first <= last) push(overlaps, { first: first, last: last });
		if (a[i].last < b[j].last) i++;
		else j++;
	}
	return ipv4_ranges_to_cidrs(overlaps);
}

function valid_provider_cidrs(values) {
	let valid = [];
	if (type(values) != "array") return valid;
	for (let value in values)
		if (parse_ipv4_cidr_range(value) != null) push(valid, value);
	return sorted_unique_strings(valid);
}

function note_resolver_skip(diag, reason, sample) {
	if (index(diag.order, reason) < 0) push(diag.order, reason);
	let count = diag.counts[reason];
	diag.counts[reason] = (count == null ? 0 : count) + 1;
	if (diag.samples[reason] == null) diag.samples[reason] = sample;
}

function resolve_grouped_cidrs(records, providers, auto_cidrs) {
	let diag = { order: [], counts: {}, samples: {} };
	if (type(records) != "array")
		return { groups: [], diagnostics: { resolved: 0, skipped: [], error: "invalid-parser-records" } };
	if (type(providers) != "object")
		return { groups: [], diagnostics: { resolved: 0, skipped: [], error: "invalid-provider-cidrs" } };
	if (type(auto_cidrs) != "array")
		return { groups: [], diagnostics: { resolved: 0, skipped: [], error: "invalid-auto-cidrs" } };
	let auto = {};
	for (let cidr in auto_cidrs) {
		if (parse_ipv4_cidr_range(cidr) == null)
			return { groups: [], diagnostics: { resolved: 0, skipped: [], error: "invalid-auto-cidr" } };
		auto[cidr] = true;
	}
	let by_key = {}, order = [], resolved_count = 0;
	for (let record in records) {
		if (type(record) != "object" || type(record.operands) != "array" || length(record.operands) == 0) {
			note_resolver_skip(diag, "invalid-parser-record", "");
			continue;
		}
		let result = null, sources = [], reason = "", sample = "";
		for (let operand in record.operands) {
			if (type(operand) != "object") { reason = "invalid-operand"; break; }
			let values = [];
			if (operand.type == "RULE-SET") {
				sample = `RULE-SET:${operand.value}`;
				let provider = providers[operand.value];
				if (provider == null) { reason = "missing-provider"; break; }
				if (type(provider) != "array") { reason = "invalid-provider-data"; break; }
				values = valid_provider_cidrs(provider);
				if (length(values) == 0) { reason = "empty-provider"; break; }
			}
			else if (operand.type == "IP-CIDR") {
				sample = `IP-CIDR:${operand.value}`;
				if (parse_ipv4_cidr_range(operand.value) == null) { reason = "invalid-inline-cidr"; break; }
				values = [ operand.value ];
			}
			else { reason = "unsupported-operand"; break; }
			push(sources, `${operand.type}:${operand.value}`);
			if (result == null) result = values;
			else result = intersect_cidr_lists(result, values);
			if (length(result) == 0) { reason = "empty-intersection"; break; }
		}
		if (reason != "") {
			note_resolver_skip(diag, reason, sample);
			continue;
		}
		let remaining = [];
		for (let cidr in result) if (!auto[cidr]) push(remaining, cidr);
		if (length(remaining) == 0) {
			note_resolver_skip(diag, "covered-by-auto", sample);
			continue;
		}
		let key = `${record.network}|${record.ports}|proxy`, group = by_key[key];
		if (group == null) {
			group = { network: record.network, ports: record.ports, action: "proxy", cidrs: [], sources: [], seen_cidrs: {}, seen_sources: {} };
			by_key[key] = group;
			push(order, key);
		}
		for (let cidr in remaining) if (!group.seen_cidrs[cidr]) {
			group.seen_cidrs[cidr] = true;
			push(group.cidrs, cidr);
		}
		for (let source in sources) if (!group.seen_sources[source]) {
			group.seen_sources[source] = true;
			push(group.sources, source);
		}
		resolved_count++;
	}
	let groups = [], skipped = [];
	for (let key in order) {
		let group = by_key[key];
		push(groups, { network: group.network, ports: group.ports, action: group.action,
			cidrs: sorted_unique_strings(group.cidrs), sources: sorted_unique_strings(group.sources) });
	}
	for (let reason in diag.order)
		push(skipped, { reason: reason, count: diag.counts[reason], sample: diag.samples[reason] });
	return { groups: groups, diagnostics: { resolved: resolved_count, skipped: skipped, error: null } };
}

/* Classical provider payloads supply AND rules without a terminal action.
 * Keep these groups separate from top-level groups: the shell uses different
 * condition keys for nested and top-level rules before content deduplication. */
function resolve_nested_provider_rules(providers, auto_cidrs) {
	if (type(providers) != "object")
		return { groups: [], diagnostics: { error: "invalid-nested-providers" } };
	let records = [], skipped = 0;
	for (let name in providers) {
		let rules = providers[name];
		if (type(rules) != "array")
			return { groups: [], diagnostics: { error: "invalid-nested-provider-rules" } };
		for (let raw in rules) {
			if (type(raw) != "string") { skipped++; continue; }
			let line = trim(raw);
			if (substr(line, 0, 2) == "- ") line = trim(substr(line, 2));
			line = unquote(line);
			if (substr(line, 0, 4) != "AND,") continue;
			let parsed = parse_grouped_rules([ `${line},proxy` ]);
			if (length(parsed.records) != 1) { skipped++; continue; }
			let record = parsed.records[0], supported = true;
			for (let operand in record.operands)
				if (operand.type != "IP-CIDR") supported = false;
			if (!supported) { skipped++; continue; }
			push(records, record);
		}
	}
	let resolved = resolve_grouped_cidrs(records, {}, auto_cidrs);
	resolved.diagnostics.parser_skipped = skipped;
	return resolved;
}

function valid_ipv4_cidr(value) {
	// Rendering validates the text without computing address ranges.
	let fields = match(value, /^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)(\/([0-9]+))?$/);
	if (fields == null || !fields[0] || length(fields[0]) != length(value)) return false;
	for (let i = 1; i <= 4; i++) {
		let octet = int(fields[i]);
		if (!(octet >= 0 && octet <= 255)) return false;
	}
	let prefix = fields[6] == null ? 32 : int(fields[6]);
	return prefix >= 0 && prefix <= 32;
}

function valid_hex(value) {
	if (value == "") return false;
	for (let i = 0; i < length(value); i++)
		if (index("0123456789abcdefABCDEF", substr(value, i, 1)) < 0) return false;
	return true;
}

function valid_mark(value) {
	value = sprintf("%s", value);
	if (substr(value, 0, 2) == "0x" || substr(value, 0, 2) == "0X") return valid_hex(substr(value, 2));
	return valid_decimal(value, 0, 4294967295);
}

function valid_key(key) {
	return length(key) == 36 && substr(key, 0, 4) == "set_" && valid_hex(substr(key, 4));
}

function render_grouped_nft(nft) {
	if (type(nft) != "object" || type(nft.sets) != "array" || type(nft.groups) != "array")
		return { lines: [], error: "invalid-nft-input" };
	let tcp_mark = nft.tcp_mark, udp_mark = nft.udp_mark;
	if (tcp_mark == null) tcp_mark = "0x80";
	if (udp_mark == null) udp_mark = tcp_mark;
	if (!valid_mark(tcp_mark) || !valid_mark(udp_mark)) return { lines: [], error: "invalid-mark" };
	tcp_mark = sprintf("%s", tcp_mark);
	udp_mark = sprintf("%s", udp_mark);
	let set_names = {}, set_data = {}, lines = [];
	for (let set in nft.sets) {
		if (type(set) != "object" || !valid_key(set.key) || type(set.cidrs) != "array") return { lines: [], error: "invalid-set" };
		let short = substr(set.key, 4, 12), name = `fp_${short}`, cidrs = [], seen = {};
		for (let cidr in set.cidrs) {
			if (type(cidr) != "string" || !valid_ipv4_cidr(cidr)) return { lines: [], error: `invalid-cidr-in-${set.key}` };
			if (!seen[cidr]) { seen[cidr] = true; push(cidrs, cidr); }
		}
		if (length(cidrs) == 0) return { lines: [], error: `empty-set-${set.key}` };
		if (set_names[name] != null && set_names[name] != set.key) return { lines: [], error: "set-name-collision" };
		if (set_data[set.key] != null && join("\n", set_data[set.key]) != join("\n", cidrs)) return { lines: [], error: `duplicate-set-content-mismatch-${set.key}` };
		if (set_names[name] == null) { set_names[name] = set.key; set_data[set.key] = cidrs; }
	}
	let emitted = {};
	for (let set in nft.sets) {
		let key = set.key;
		if (emitted[key]) continue;
		emitted[key] = true;
		let name = `fp_${substr(key, 4, 12)}`;
		push(lines, `add set inet clash ${name} { type ipv4_addr; flags interval; auto-merge; }`);
		let values = set_data[key];
		for (let offset = 0; offset < length(values); offset += 500) {
			let chunk = [];
			for (let i = offset; i < offset + 500 && i < length(values); i++) push(chunk, values[i]);
			push(lines, `add element inet clash ${name} { ${join(", ", chunk)} }`);
		}
	}
	for (let group in nft.groups) {
		if (type(group) != "object" || !valid_key(group.key) || set_names[`fp_${substr(group.key, 4, 12)}`] != group.key)
			return { lines: [], error: "group-references-unknown-set" };
		if (group.network != "tcp" && group.network != "udp" && group.network != "*") return { lines: [], error: "invalid-network" };
		if (type(group.ports) != "string" || !valid_ports(group.ports)) return { lines: [], error: "invalid-ports" };
		if (group.action != "proxy" && group.action != "reject") return { lines: [], error: "invalid-action" };
		let name = `fp_${substr(group.key, 4, 12)}`;
		let port_expr = index(group.ports, ",") >= 0 ? `{ ${group.ports} }` : group.ports;
		let networks = group.network == "*" ? [ "tcp", "udp" ] : [ group.network ];
		for (let network in networks) {
			let line = `add rule inet clash CLASH_MARK ip daddr @${name} ${network} dport ${port_expr} counter `;
			if (group.action == "reject") line += "reject";
			else line += `meta mark set ${network == "tcp" ? tcp_mark : udp_mark}`;
			push(lines, line);
		}
	}
	return { lines: lines, batch: length(lines) == 0 ? "" : `${join("\n", lines)}\n`, error: null };
}

let input = ASCLASH_INPUT;
if (type(input) != "object") input = {};
let parser = parse_grouped_rules(input.rules);
let resolver = resolve_grouped_cidrs(parser.records, input.provider_cidrs, input.auto_cidrs);
let output = { parser: parser, resolver: resolver, generator: render_grouped_nft(input.nft) };
if (input.nested_provider_rules != null)
	output.nested_resolver = resolve_nested_provider_rules(input.nested_provider_rules, input.auto_cidrs);
if (ASCLASH_OUTPUT == "shadow-batch") {
	if (output.generator.error != null) {
		printf("ASCLASH_ERROR:%s\n", output.generator.error);
		exit(1);
	}
	printf("%s", output.generator.batch);
}
else {
	printf("%J\n", output);
}

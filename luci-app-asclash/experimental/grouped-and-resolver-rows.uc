#!/usr/bin/ucode -S
/* Internal bridge: expose resolver groups as restricted, line-oriented data. */
if (type(RESULT) != "object" || type(RESULT.resolver) != "object" ||
    type(RESULT.resolver.groups) != "array" || RESULT.resolver.diagnostics.error != null) {
	warn("resolver rows: invalid top-level result\n"); exit(2);
}
let collections = [ { origin: "top", result: RESULT.resolver } ];
if (type(RESULT.parser) != "object" || type(RESULT.parser.diagnostics) != "object" ||
    type(RESULT.parser.diagnostics.skipped) != "array") {
	warn("resolver rows: invalid parser diagnostics\n"); exit(2);
}
warn(sprintf("resolver rows: top parser accepted=%d skipped-reasons=%d\n",
	RESULT.parser.diagnostics.accepted, length(RESULT.parser.diagnostics.skipped)));
for (let skipped in RESULT.parser.diagnostics.skipped)
	warn(sprintf("resolver rows: top parser skipped %s=%d\n", skipped.reason, skipped.count));
if (RESULT.nested_resolver != null) {
	if (type(RESULT.nested_resolver) != "object" || type(RESULT.nested_resolver.groups) != "array" ||
	    RESULT.nested_resolver.diagnostics.error != null) {
		warn("resolver rows: invalid nested result\n"); exit(2);
	}
	push(collections, { origin: "nested", result: RESULT.nested_resolver });
}
for (let collection in collections) {
	if (type(collection.result.diagnostics.skipped) != "array") {
		warn("resolver rows: invalid resolver diagnostics\n"); exit(2);
	}
	for (let skipped in collection.result.diagnostics.skipped) {
		warn(sprintf("resolver rows: %s resolver skipped %s=%d\n", collection.origin, skipped.reason, skipped.count));
		if (skipped.reason != "covered-by-auto" && skipped.reason != "empty-intersection") {
			warn("resolver rows: unresolved inputs require review\n"); exit(2);
		}
	}
	if (collection.origin == "nested" && collection.result.diagnostics.parser_skipped > 0)
		warn(sprintf("resolver rows: nested parser skipped=%d\n", collection.result.diagnostics.parser_skipped));
	for (let group in collection.result.groups) {
		if (type(group) != "object" || type(group.cidrs) != "array" || length(group.cidrs) == 0 ||
		    (group.network != "tcp" && group.network != "udp" && group.network != "*") ||
		    type(group.ports) != "string" || !match(group.ports, /^[0-9,-]+$/) || group.action != "proxy") {
			warn("resolver rows: invalid group\n"); exit(2);
		}
		for (let cidr in group.cidrs) {
			if (type(cidr) != "string" || !match(cidr, /^[0-9.\/]+$/)) {
				warn("resolver rows: invalid CIDR\n"); exit(2);
			}
			printf("%s|%s|%s|%s|%s\n", collection.origin, group.network, group.ports, group.action, cidr);
		}
	}
}

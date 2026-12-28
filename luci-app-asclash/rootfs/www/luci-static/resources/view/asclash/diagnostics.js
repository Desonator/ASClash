'use strict';
'require view';
'require fs';
'require view.asclash.coreidentity as coreIdentity';
'require view.asclash.utils';

const FILES = {
	settings: '/opt/clash/settings',
	whitelist: '/opt/clash/lst/fakeip-whitelist-summary.txt',
	grouped: '/opt/clash/lst/fakeip-port-summary.txt',
	parserDiagnostics: '/tmp/clash/fakeip_port_parser_diagnostics.txt',
	configParser: '/tmp/clash/asclash-config-parser.txt',
	listProgress: '/tmp/clash/asclash-list-progress',
	deviceBypassState: '/tmp/clash/device-bypass.suspended',
	groupedSourceDigest: '/tmp/clash/fakeip_port_groups.digest',
	groupedAppliedDigest: '/tmp/clash/fakeip_port_groups.applied.digest',
	listDiagnostics: '/tmp/clash/asclash-list-diagnostics.txt'
};

async function read(path) {
	return L.resolveDefault(fs.read(path), '');
}

async function command(path, args) {
	try {
		const result = await fs.exec(path, args);
		return { ok: result.code === 0, code: result.code, output: String(result.stdout || '').trim(), error: String(result.stderr || '').trim() };
	} catch (e) {
		return { ok: false, code: null, output: '', error: e.message || String(e) };
	}
}

function parseGroupedSummary(text) {
	const rows = String(text || '').split(/\r?\n/).filter(Boolean).map(line => {
		const [providers, network, ports, providerCount, setName, setCount] = line.split('|');
		return {
			providers: String(providers || '').split(/\s*&\s*|,\s*/).map(s => s.trim()).filter(Boolean),
			network: String(network || '*').toUpperCase(),
			ports: ports || '',
			cidrs: Number(providerCount) || 0,
			set: setName || `${providers}|${network}|${ports}`,
			setCidrs: Number(setCount) || Number(providerCount) || 0
		};
	});
	const sets = new Map();
	const providers = new Map();
	for (const row of rows) {
		if (!sets.has(row.set)) sets.set(row.set, row.setCidrs);
		for (const provider of row.providers) {
			if (!providers.has(provider)) providers.set(provider, { cidrs: 0, conditions: new Set() });
			const item = providers.get(provider);
			item.cidrs = Math.max(item.cidrs, row.cidrs);
			item.conditions.add(`${row.network} · ${row.ports || _('All ports')}`);
		}
	}
	return { rows, sets, providers, total: [...sets.values()].reduce((a, b) => a + b, 0) };
}

function parseWhitelistSummary(text) {
	const providers = String(text || '').split(/\r?\n/).filter(line => line.startsWith('provider|')).map(line => {
		const [, name, count] = line.split('|');
		return { name, count: Number(count) || 0 };
	});
	const match = String(text || '').match(/^entries\|(\d+)$/m);
	return { providers, total: match ? Number(match[1]) : providers.reduce((sum, row) => sum + row.count, 0) };
}

function parseForcedDnsCounters(redirectChainText) {
	const result = {
		udp: { rules: 0, flows: 0, bytes: 0 },
		tcp: { rules: 0, flows: 0, bytes: 0 },
		excludedInterfaces: { flows: 0, bytes: 0 },
		directSources: { flows: 0, bytes: 0 },
		existingDnat: { flows: 0, bytes: 0 }
	};
	function counterFor(line) {
		const counter = line.match(/counter\s+packets\s+(\d+)\s+bytes\s+(\d+)/i);
		return counter ? { packets: Number(counter[1]) || 0, bytes: Number(counter[2]) || 0 } : { packets: 0, bytes: 0 };
	}
	for (const line of String(redirectChainText || '').split(/\r?\n/)) {
		const match = line.match(/"asclash-force-dns-(udp|tcp|excluded-interface|wan|direct-source|existing-dnat)"/);
		if (!match) continue;
		const counter = counterFor(line);
		if (match[1] === 'udp' || match[1] === 'tcp') {
			const item = result[match[1]];
			item.rules++;
			item.flows += counter.packets;
		} else {
			const key = ['excluded-interface', 'wan'].includes(match[1]) ? 'excludedInterfaces'
				: match[1] === 'direct-source' ? 'directSources' : 'existingDnat';
			result[key].flows += counter.packets;
			result[key].bytes += counter.bytes;
		}
	}
	return result;
}

function formatForcedDnsCounters(counters) {
	return [
		E('div', {}, _('Redirected DNS packets: UDP %d · TCP %d').format(counters.udp.flows, counters.tcp.flows)),
		E('div', {}, [
			E('div', {}, _('Bypassed DNS packets')),
			E('ul', {}, [
				E('li', {}, _('Excluded interfaces: %d').format(counters.excludedInterfaces.flows)),
				E('li', {}, _('DIRECT sources: %d').format(counters.directSources.flows)),
				E('li', {}, _('Existing DNAT: %d').format(counters.existingDnat.flows))
			])
		])
	];
}

function parseApiResponse(result) {
	const output = String(result && result.output || '');
	const statusMatch = output.match(/\n(\d{3})\s*$/);
	const httpStatus = statusMatch ? Number(statusMatch[1]) : 0;
	const body = statusMatch ? output.slice(0, statusMatch.index) : output;
	return { httpStatus, body };
}

async function mihomoApiRequest(endpoint) {
	if (!['version', 'connections'].includes(endpoint))
		return { ok: false, code: null, output: '', error: _('Unsupported Mihomo API endpoint.') };
	return command('/opt/clash/bin/asclash-api', [endpoint]);
}

function apiHelperError(result) {
	if (result.code === 3) return _('API controller is not configured.');
	if (result.code === 4) return _('API check skipped: controller is not bound to loopback.');
	if (result.code === 5) return _('The configured API secret contains unsupported line breaks.');
	return '';
}

async function checkMihomoApi() {
	const result = await mihomoApiRequest('version');
	const helperError = apiHelperError(result);
	if (helperError) return { state: 'unknown', detail: helperError };
	const { httpStatus, body } = parseApiResponse(result);
	if (httpStatus === 401 || httpStatus === 403)
		return { state: 'error', detail: _('Mihomo API authentication failed (HTTP %d).').format(httpStatus) };
	if (!result.ok || httpStatus < 200 || httpStatus >= 300)
		return { state: 'error', detail: httpStatus ? _('API returned HTTP %d.').format(httpStatus) : _('Mihomo API did not respond.') };
	try {
		const payload = JSON.parse(body || '{}');
		const version = String(payload.version || payload.Version || '').trim();
		return { state: 'ok', detail: version ? _('Mihomo API version: %s').format(version) : _('Mihomo API responded; version was not reported.') };
	} catch (_e) {
		return { state: 'warning', detail: _('API returned an unexpected response (HTTP %d).').format(httpStatus) };
	}
}

function settingValue(settings, key) {
	const match = String(settings || '').match(new RegExp('^' + key + '=(.*)$', 'm'));
	return match ? match[1].trim() : '';
}

async function isHandledLanSource(sourceIP, settings) {
	if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(sourceIP)) return false;
	const route = await command('/sbin/ip', ['-4', 'route', 'get', sourceIP]);
	const devMatch = route.output.match(/\bdev\s+(\S+)/);
	if (!route.ok || !devMatch || devMatch[1] === 'lo') return false;
	const iface = devMatch[1];
	const mode = settingValue(settings, 'INTERFACE_MODE').toLowerCase();
	const included = new Set(settingValue(settings, 'INCLUDED_INTERFACES').split(',').map(item => item.trim()).filter(Boolean));
	const excluded = new Set(settingValue(settings, 'EXCLUDED_INTERFACES').split(',').map(item => item.trim()).filter(Boolean));
	if (mode === 'explicit') {
		if (settingValue(settings, 'AUTO_DETECT_LAN') === 'true') {
			const detected = settingValue(settings, 'DETECTED_LAN');
			if (detected) included.add(detected);
		}
		return included.has(iface);
	}
	if (mode === 'exclude') {
		if (settingValue(settings, 'AUTO_DETECT_WAN') === 'true') {
			const detected = settingValue(settings, 'DETECTED_WAN');
			if (detected) excluded.add(detected);
		}
		return !excluded.has(iface);
	}
	return false;
}

function conntrackTcpFlows(text) {
	const flows = new Map();
	for (const line of String(text || '').split(/\r?\n/)) {
		if (!/\btcp\b/.test(line)) continue;
		const fields = [...line.matchAll(/(?:^|\s)(src|dst|sport|dport|packets|bytes)=([^\s]+)/g)];
		const tuple = {};
		const packetValues = [];
		const byteValues = [];
		for (const [, key, value] of fields) {
			if (['src', 'dst', 'sport', 'dport'].includes(key) && tuple[key] == null) tuple[key] = value;
			else if (key === 'packets') packetValues.push(Number(value) || 0);
			else if (key === 'bytes') byteValues.push(Number(value) || 0);
		}
		if (!tuple.src || !tuple.dst || !tuple.sport || !tuple.dport) continue;
		const key = `${tuple.src}:${tuple.sport}>${tuple.dst}:${tuple.dport}`;
		flows.set(key, {
			key,
			source: tuple.src,
			packets: packetValues[0] || 0,
			bytes: byteValues[0] || 0,
			accounting: packetValues.length > 0 || byteValues.length > 0,
			synSent: /\bSYN_SENT\b/.test(line),
			unreplied: /\[UNREPLIED\]/.test(line)
		});
	}
	return flows;
}

function parseMihomoConnections(result) {
	const helperError = apiHelperError(result);
	if (helperError) return { error: helperError };
	const { httpStatus, body } = parseApiResponse(result);
	if (httpStatus === 401 || httpStatus === 403)
		return { error: _('Mihomo API authentication failed (HTTP %d).').format(httpStatus) };
	if (!result.ok || httpStatus < 200 || httpStatus >= 300)
		return { error: httpStatus ? _('Mihomo API returned HTTP %d while checking connections.').format(httpStatus) : _('Mihomo API did not respond while checking connections.') };
	try {
		const payload = JSON.parse(body || '{}');
		const connections = Array.isArray(payload.connections) ? payload.connections : [];
		const flows = new Map();
		for (const connection of connections) {
			const metadata = connection.metadata || {};
			if (String(metadata.network || '').toUpperCase() !== 'TCP') continue;
			const sourceIP = String(metadata.sourceIP || '').replace(/^::ffff:/i, '');
			const destinationIP = String(metadata.destinationIP || '').replace(/^::ffff:/i, '');
			const sourcePort = String(metadata.sourcePort || '');
			const destinationPort = String(metadata.destinationPort || '');
			const inboundType = String(metadata.type || '').trim().toLowerCase();
			if (!sourceIP || !destinationIP || !sourcePort || !destinationPort) continue;
			const key = `${sourceIP}:${sourcePort}>${destinationIP}:${destinationPort}`;
			flows.set(key, {
				key,
				source: sourceIP,
				inboundType,
				bytes: (Number(connection.upload) || 0) + (Number(connection.download) || 0)
			});
		}
		return { flows };
	} catch (_e) {
		return { error: _('Mihomo API returned an unexpected connections response.') };
	}
}

function nftPacketCount(text, chainRule) {
	let total = 0;
	for (const line of String(text || '').split(/\r?\n/)) {
		if (chainRule && !chainRule.test(line)) continue;
		const match = line.match(/counter\s+packets\s+(\d+)/i);
		if (match) total += Number(match[1]) || 0;
	}
	return total;
}

function waitForProbeSample(ms = 2500) {
	return new Promise(resolve => setTimeout(resolve, ms));
}

async function runTproxyProbe(settings, updateStatus) {
	const attempts = 3;
	const suspectCounts = new Map();
	let observedCandidates = 0;
	let observedApiTcpFlows = 0;
	let observedApiTproxyFlows = 0;
	let observedApiByteGrowth = 0;
	let conntrackUnavailable = false;
	const sourceInterfaceCache = new Map();
	const isLanSource = async address => {
		if (!sourceInterfaceCache.has(address))
			sourceInterfaceCache.set(address, await isHandledLanSource(address, settings));
		return sourceInterfaceCache.get(address);
	};
	for (let attempt = 1; attempt <= attempts; attempt++) {
		updateStatus(_('TPROXY test: sampling active LAN TCP traffic, pass %d of %d…').format(attempt, attempts), 'warning');
		const [conntrackBeforeResult, apiBeforeResult, nftBefore] = await Promise.all([
			command('/opt/clash/bin/asclash-api', ['conntrack']),
			mihomoApiRequest('connections'),
			command('/usr/sbin/nft', ['-a', 'list', 'chain', 'inet', 'clash', 'proxy'])
		]);
		const apiBefore = parseMihomoConnections(apiBeforeResult);
		if (apiBefore.error) return updateStatus(apiBefore.error, 'error');
		const conntrackBefore = conntrackTcpFlows(conntrackBeforeResult.output);
		await waitForProbeSample();
		const [conntrackAfterResult, apiAfterResult, nftAfter] = await Promise.all([
			command('/opt/clash/bin/asclash-api', ['conntrack']),
			mihomoApiRequest('connections'),
			command('/usr/sbin/nft', ['-a', 'list', 'chain', 'inet', 'clash', 'proxy'])
		]);
		const apiAfter = parseMihomoConnections(apiAfterResult);
		if (apiAfter.error) return updateStatus(apiAfter.error, 'error');
		const conntrackAfter = conntrackTcpFlows(conntrackAfterResult.output);
		observedApiTcpFlows = Math.max(observedApiTcpFlows, apiAfter.flows.size);
		let growingLanTproxyFlow = false;
		for (const [key, after] of apiAfter.flows) {
			if (after.inboundType === 'tproxy') observedApiTproxyFlows++;
			if (after.inboundType !== 'tproxy') continue;
			const before = apiBefore.flows.get(key);
			if (!before || after.bytes <= before.bytes) continue;
			observedApiByteGrowth++;
			if (await isLanSource(after.source)) growingLanTproxyFlow = true;
		}

		const movingUnreplied = [];
		for (const [key, after] of conntrackAfter) {
			const before = conntrackBefore.get(key);
			if (!before || !before.accounting || !after.accounting) continue;
			if ((after.packets > before.packets || after.bytes > before.bytes) && after.synSent && after.unreplied && !apiAfter.flows.has(key) && await isLanSource(after.source))
				movingUnreplied.push(key);
		}
		observedCandidates += movingUnreplied.length;
		const tproxyDelta = nftAfter.ok && nftBefore.ok
			? nftPacketCount(nftAfter.output) - nftPacketCount(nftBefore.output)
			: 0;
		if (growingLanTproxyFlow && tproxyDelta > 0)
			return updateStatus(_('TPROXY confirmed: an active LAN TCP connection arrived through Mihomo’s TPROXY inbound and transferred data.'), 'ok');
		if (tproxyDelta > 0) {
			for (const key of movingUnreplied)
				suspectCounts.set(key, (suspectCounts.get(key) || 0) + 1);
		}
		if (conntrackBeforeResult.code === 6 || conntrackAfterResult.code === 6)
			conntrackUnavailable = true;
	}

	const repeatedSuspects = [...suspectCounts.values()].filter(count => count >= 2).length;
	if (repeatedSuspects)
		return updateStatus(_('Possible TPROXY receive issue: %d retransmitting LAN flow(s) were not visible in Mihomo while TPROXY counters increased. This is a warning, not proof of a kernel defect.').format(repeatedSuspects), 'warning');
	if (observedCandidates)
		return updateStatus(_('Inconclusive: active unanswered LAN flows were seen, but the observations did not consistently match TPROXY counters and Mihomo API connections.'), 'warning');
	if (conntrackUnavailable)
		return updateStatus(_('Inconclusive: this kernel does not expose conntrack flow data required to identify an unanswered LAN flow.'), 'warning');
	if (observedApiByteGrowth)
		return updateStatus(_('Mihomo TCP traffic increased, but no growing connection was identified as coming from a processed LAN interface.'), 'warning');
	if (observedApiTcpFlows && !observedApiTproxyFlows)
		return updateStatus(_('Mihomo showed active TCP connections, but none was identified as a TPROXY inbound.'), 'warning');
	if (!observedApiTcpFlows)
		return updateStatus(_('No active TCP connections were visible in the Mihomo API during the test window. This does not rule out UDP/QUIC traffic.'), 'unknown');
	return updateStatus(_('Inconclusive: no active proxied LAN TCP flow could be correlated. Generate traffic to a destination expected to use Mihomo and run the test again.'), 'unknown');
}

async function sampleLanTraffic(startSampling) {
	const readCounters = async () => {
		const result = await command('/usr/sbin/nft', ['-a', 'list', 'chain', 'inet', 'clash', 'traffic_observation']);
		return result.ok ? view_asclash_utils.interceptionCounters(result.output) : null;
	};
	const before = await readCounters();
	if (!before) return ['warning', _('LAN traffic counters are unavailable.')];
	startSampling();
	await waitForProbeSample(8000);
	const after = await readCounters();
	const scope = view_asclash_utils.observedTrafficScope(before, after);
	if (scope === 'unknown') return ['warning', _('LAN traffic counters changed or became unavailable. Run the test again.')];
	if (scope === 'idle') return ['warning', _('No new LAN connections were observed during the test.')];
	return ['success', _('New LAN packets marked for interception: %d · Bypassing interception: %d').format(
		after.core - before.core, after.direct - before.direct)];
}

function formatGroupedSkipReason(reason) {
	const labels = {
		'malformed-rule-or-missing-action': _('Malformed AND syntax or the action field is missing; check parentheses, commas and the rule target.'),
		'missing-action': _('The rule has no target/action after the closing AND expression.'),
		'unsupported-source-cidr': _('Source address conditions are handled by the core.'),
		'unsupported-source-port': _('SRC-PORT conditions are handled by the core.'),
		'unsupported-and-condition': _('The AND rule contains a condition that ASClash cannot represent in nftables.'),
		'no-supported-ip-cidr-operand': _('No supported IP-CIDR or RULE-SET operand was found inside the AND expression.'),
		'unsupported-or-multiple-network': _('NETWORK is unsupported or specified more than once; use one TCP or UDP condition.'),
		'missing-or-multiple-dst-port': _('DST-PORT is missing or repeated; provide exactly one destination-port condition.'),
		'missing-network-and-dst-port': _('Specify NETWORK (TCP or UDP), DST-PORT, or both.'),
		'empty-dst-port': _('DST-PORT has no usable port values; specify ports or ranges.')
	};
	if (labels[reason]) return labels[reason];
	if (reason.startsWith('excluded-action-')) return _('Intentionally ignored terminal action %s (for example DIRECT/REJECT); it is not a parser failure.').format(reason.slice('excluded-action-'.length));
	return _('Unrecognized parser note (%s)').format(reason || '—');
}

function performanceStageLabel(stage) {
	stage = String(stage || '').replace(/_go$/, '_helper');
	if (/^(grouped_provider_prepare(_classical|_mrs)?|grouped_nested_parse|provider_extract_(ipcidr|classical|domain))_helper$/.test(stage))
		return _('Provider parsing');
	const labels = { config_parse: _('Configuration parsing'), provider_scan: _('Provider scanning'),
		provider_parse: _('Provider parsing'), provider: _('Parsed providers'),
		plain_list: _('IP-CIDR list without conditions'), grouped_list: _('IP-CIDR list with AND conditions'),
		firewall_apply: _('Firewall application'), grouped_nft: _('Grouped nftables application'),
		plain_nft: _('IP-CIDR set application'), subscription_scan: _('Subscription file scanning'),
		subscription_dns: _('Subscription DNS resolution'),
		firewall_config_helper: _('Reading firewall settings with the Rust helper'),
		firewall_lock_wait: _('Waiting for the firewall lock'),
		firewall_nft_commit: _('Applying the nftables batch'),
		firewall_nft_device_bypass: _('Device bypass rules'),
		firewall_nft_marking: _('Traffic marking rules'),
		firewall_nft_output: _('Outgoing traffic rules'),
		firewall_nft_redirect: _('Redirect rules'),
		firewall_nft_rollback_snapshot: _('Saving firewall state for rollback'),
		firewall_nft_tproxy: _('Tproxy rules'),
		firewall_nft_tun_forward: _('TUN forwarding rules'),
		firewall_nft_whitelist: _('IP-CIDR interception rules'),
		firewall_policy_routing: _('Policy routing'),
		firewall_server_ips: _('Collecting proxy server addresses'),
		firewall_settings: _('Reading firewall settings'),
		firewall_start_total: _('Total firewall startup time'),
		firewall_whitelist_stage: _('Preparing the IP-CIDR set'),
		grouped_cidr_intersect: _('Intersecting CIDR lists'),
		grouped_cidr_intersect_helper: _('Intersecting CIDR lists with the Rust helper'),
		grouped_finalize_helper: _('Finalizing grouped rules with the Rust helper'),
		grouped_nft_apply: _('Applying grouped rules to nftables'),
		grouped_nft_atomic: _('Atomic update of grouped rules'),
		grouped_nft_check: _('Checking grouped nftables rules'),
		grouped_nft_render: _('Generating grouped nftables rules'),
		grouped_nft_render_helper: _('Generating grouped nftables rules with the Rust helper'),
		grouped_provider_filter: _('Filtering provider entries'),
		grouped_provider_read: _('Reading a provider for grouped rules'),
		provider_cache_read: _('Reading the provider cache'),
		provider_hash: _('Calculating the provider checksum'),
		provider_mrs_decode_helper: _('Decoding the MRS provider'),
		provider_mrs_fused_helper: _('Reading and filtering the MRS provider')
	};
	return Object.hasOwn(labels, stage) ? labels[stage] : _('Unknown stage (%s)').format(stage || '—');
}

function parseListDiagnostics(text) {
	const report = {
		performance: { timings: [], cache: [], subscription: {}, nft: [] },
		cycle: { phase: 'unknown', time: 0, trigger: 'unknown' },
		fakeip: { state: 'unknown', fallback: false, issues: [] },
		grouped: { state: 'unknown', fallback: false, issues: [] }
	};
	for (const line of String(text || '').split(/\r?\n/).filter(Boolean)) {
		const [kind, a, b, c, d] = line.split('|');
		if (kind === 'timing') {
			// A truncated record must never imply zero submission errors.
			if (![b, c, d].every(value => /^\d+$/.test(value) && Number.isSafeInteger(Number(value))) ||
				!Number(c) || Number(d) > Number(c)) continue;
			report.performance.timings.push({ stage: a, ms: Number(b), calls: Number(c), errors: Number(d) });
		}
		else if (kind === 'cache') report.performance.cache.push({ stage: a, outcome: b, count: Number(c) || 0 });
		else if (kind === 'subscription') report.performance.subscription[a] = { total: Number(b) || 0, unique: Number(c) || 0 };
		else if (kind === 'nft' && /^[1-9]\d*$/.test(c) && Number.isSafeInteger(Number(c)))
			report.performance.nft.push({ path: a, reason: b, count: Number(c) });
		if (kind === 'cycle') report.cycle = { phase: a || 'unknown', time: Number(b) || 0, trigger: c || 'unknown' };
		else if (kind === 'fakeip') report.fakeip = { ...report.fakeip, state: a || 'unknown', fallback: b === 'true' };
		else if (kind === 'grouped') report.grouped = { ...report.grouped, state: a || 'unknown', fallback: b === 'true' };
		else if (kind === 'fakeip_issue') report.fakeip.issues.push({ provider: a || '', path: b || '', reason: c || '' });
		else if (kind === 'grouped_issue') report.grouped.issues.push({ provider: a || '', path: b || '', reason: c || '' });
	}
	for (const section of [report.fakeip, report.grouped]) {
		const seen = new Set();
		section.issues = section.issues.filter(issue => {
			const key = `${issue.provider}|${issue.path}|${issue.reason}`;
			if (seen.has(key)) return false;
			seen.add(key);
			return true;
		});
	}
	return report;
}

// Paths describe planner decisions. A full rebuild can still fail or be deferred.
function firewallPlan(report) {
	const paths = {
		full: _('Full rebuild'), sets: _('Sets only'),
		unchanged: _('No rewrite'), deferred: _('Deferred')
	};
	const reasons = {
		'no-live-table': _('No active ASClash table'),
		'missing-baseline': _('No saved rule snapshot'),
		'missing-candidate-shape': _('New rule structure unavailable'),
		'baseline-format': _('Invalid rule snapshot'),
		'candidate-shape-changed': _('Generated rule structure changed'),
		'live-read-failed': _('Could not read active rules'),
		'live-shape-changed': _('Active rules changed'),
		'set-plan-unsupported': _('Set-only update unavailable'),
		'policy-routing-unconfirmed': _('Policy routing not confirmed'),
		'low-memory': _('Low available memory'),
		changed: _('Set contents changed'), identical: _('Rules and sets match')
	};
	return report.performance.nft.filter(row => Object.hasOwn(paths, row.path)).map(row =>
		paths[row.path] + ' · ' + (Object.hasOwn(reasons, row.reason) ? reasons[row.reason] : _('Unknown')) +
		(row.count > 1 ? ' × ' + row.count : ''));
}

function firewallPlanRows(report) {
	const rows = firewallPlan(report);
	if (!rows.length) return [];
	return [E('div', { class: 'asc-firewall-plan' }, [
		E('strong', {}, _('Firewall plan')),
		...rows.map(label => E('div', {}, label))
	])];
}

function lastListCycleResult(report) {
	const { phase } = report.cycle;
	if (phase === 'failed') return _('List update failed');
	if (phase === 'deferred') {
		const { dns, provider_errors: files } = report.performance.subscription;
		if (files && Number.isSafeInteger(files.total) && files.total > 0)
			return _('Unreadable subscription files') + ': ' + files.total + ' · ' + _('Proxy IPs unchanged');
		if (dns && Number.isSafeInteger(dns.total) && Number.isSafeInteger(dns.unique) &&
			dns.unique > 0 && dns.unique <= dns.total)
			return _('Subscription DNS failures') + ': ' + dns.unique + ' / ' + dns.total + ' · ' + _('Proxy IPs unchanged');
		return _('List refresh deferred');
	}
	if (phase === 'timeout') return _('Provider wait timed out');
	if (phase !== 'complete') return null;
	const states = [report.fakeip.state, report.grouped.state];
	if (states.includes('error')) return _('List update failed');
	if (states.includes('fallback') || report.fakeip.fallback || report.grouped.fallback)
		return _('Previous list retained');
	if (states.includes('partial')) return _('Partially applied');
	if (states.some(state => ['timeout', 'generated', 'not-applied'].includes(state)))
		return _('Completed with warnings');
	const commits = report.performance.timings.filter(row =>
		row.stage === 'firewall_nft_commit' || row.stage === 'grouped_nft_atomic');
	if (commits.some(row => row.errors > 0)) return _('Completed with warnings');
	if (commits.some(row => row.calls > 0 && !row.errors))
		return _('Firewall update applied');
	if (report.performance.nft.length && report.performance.nft.every(row => row.path === 'unchanged'))
		return _('Firewall rules unchanged');
	return _('List check completed');
}

function parseDNSDiagnostics(text) {
	const targets = new Map();
	for (const line of text.split('\n')) {
		const [kind, name, value, outcome, ms] = line.split('|');
		if (kind === 'target' && ['main', 'core', 'wan'].includes(name))
			targets.set(name, { address: value, probes: [] });
		else if (kind === 'upstream' && targets.has(name))
			targets.get(name).health = ['healthy', 'failed', 'inconclusive'].includes(value) ? value : 'unknown';
		else if (kind === 'probe' && targets.has(name) && ['udp', 'tcp'].includes(value) && /^\d+$/.test(ms))
			targets.get(name).probes.push({ transport: value.toUpperCase(), outcome, ms: Number(ms) });
	}
	return targets;
}

function parseApplyDiagnostics(text) {
	const [time, operation, phase, result, token] = text.trim().split('|');
	return /^\d+$/.test(time) && ['restart', 'reload', 'source'].includes(operation) && phase && result
		? { time: Number(time), operation, phase, result, token: /^[\w-]{1,64}$/.test(token || '') ? token : '' } : null;
}

function dnsProbeRows(targets) {
	const names = { main: _('Main dnsmasq'), core: _('Mihomo DNS'), wan: _('WAN / DIRECT DNS') };
	const outcomes = { answer: _('DNS query answered'), empty: _('Reply without an answer'), truncated: _('Truncated reply'),
		invalid: _('Invalid DNS reply'), 'no-reply': _('No DNS reply') };
	return Object.entries(names).map(([name, label]) => {
		const target = targets?.get(name);
		const address = target?.address;
		const tcpAnswered = target?.probes.some(probe => probe.transport === 'TCP' && probe.outcome === 'answer');
		const transports = address && address !== 'disabled' && address !== 'unavailable' ? ['UDP', 'TCP'].map(transport => {
			const probe = target.probes.find(item => item.transport === transport);
			const outcome = probe?.outcome;
			if (transport === 'UDP' && outcome === 'truncated' && tcpAnswered)
				return { transport, ms: probe.ms, state: 'ok', description: _('Truncated UDP reply. TCP answered.') };
			const description = /^rcode-\d{1,3}$/.test(outcome) ? _('DNS response code %s').format(outcome.slice(6)) :
				(Object.hasOwn(outcomes, outcome) ? outcomes[outcome] : _('Not checked'));
			return { transport, ms: probe?.ms, description,
				state: !probe ? 'unknown' : outcome === 'answer' ? 'ok' : 'warning' };
		}) : [];
		if (address && !['disabled', 'unavailable'].includes(address)) {
			const health = target.health;
			transports.push({ transport: _('External DNS'), state: health === 'healthy' ? 'ok' : 'warning',
				description: health === 'healthy' ? _('Fresh lookup succeeded') :
					health === 'failed' ? _('External lookup failed') :
					health === 'inconclusive' ? _('Inconclusive DNS reply') : _('Not checked') });
		}
		return { label, address, transports };
	});
}

function dnsProbeStatus(targets) {
	if (!targets) return ['unknown', _('Not checked')];
	const active = [...targets.values()].filter(t => !['disabled', 'unavailable'].includes(t.address));
	const failed = active.filter(t => t.health === 'failed').length;
	if (failed && failed === active.length)
		return ['error', _('External DNS failed on all tested active listeners')];
	if (failed) return ['warning', _('External DNS failed on some active listeners')];
	const incomplete = dnsProbeRows(targets).some(row => row.address === 'unavailable' ||
		(row.address !== 'disabled' && (row.transports.length === 0 || row.transports.some(probe => probe.state !== 'ok'))));
	return incomplete ? ['warning', _('Completed with warnings')] : ['ok', _('Completed')];
}

function dnsProbeCard(light, recordResult) {
	const rows = targets => dnsProbeRows(targets).map(({ label, address, transports }) => {
		const active = address && address !== 'disabled' && address !== 'unavailable';
		return E('li', { class: 'asclash-diagnostics-probe-row' }, [
			E('div', { class: 'asclash-diagnostics-probe-target' }, [
				E('strong', {}, label),
				active ? E('code', {}, address) : statePill(address === 'disabled' ? 'disabled' : 'unknown')
			]),
			active ? E('div', { class: 'asclash-diagnostics-probe-transports' }, transports.map(({ transport, ms, state, description }) =>
				E('div', { class: 'asclash-diagnostics-probe-transport' }, [
					E('div', { class: 'asclash-diagnostics-row' }, [E('strong', {}, transport),
						ms != null ? E('span', {}, _('%d ms').format(ms)) : null].filter(Boolean)),
					E('span', { 'data-state': state }, description)
				]))) : null
		].filter(Boolean));
	});
	const result = E('ul', { class: 'asclash-diagnostics-probe-results' }, rows());
	const alert = view_asclash_utils.createInlineAlert(light);
	const button = E('button', { type: 'button', class: 'btn cbi-button-action' }, _('Test DNS from the router'));
	button.addEventListener('click', async () => {
		button.disabled = true;
		recordResult(null);
		alert.show(_('Checking…'));
		try {
			const reply = await command('/opt/clash/bin/asclash-api', ['dns-diagnostics']);
			const targets = parseDNSDiagnostics(reply.output);
			if (!reply.ok || !['main', 'core', 'wan'].every(name => targets.has(name))) throw new Error('DNS diagnostics failed');
			result.replaceChildren(...rows(targets));
			recordResult(targets);
			const [tone, label] = dnsProbeStatus(targets);
			alert.show(label, tone === 'ok' ? 'success' : tone);
		} catch (_e) {
			result.replaceChildren(...rows());
			alert.show(_('Diagnostics refresh failed'), 'error');
		} finally {
			button.disabled = false;
		}
	});
	return card(_('DNS listener checks'), E('div', { class: 'asclash-diagnostics-content' }, [
		E('p', { class: 'cbi-section-descr' }, _('UDP and TCP timings may include cached or Fake-IP answers. External DNS uses fresh TXT and SOA queries. Test interception from a LAN client.')),
		E('div', { class: 'asclash-diagnostics-actions' }, [button]),
		alert.element,
		result
	]));
}

function applicationResult(apply) {
	if (!apply) return ['unknown', _('No recorded configuration application.')];
	if (apply.result === 'done')
		return ['ok', apply.operation === 'reload' ? _('Mihomo accepted the reload') : _('Completed')];
	if (apply.result === 'active-schedule') return ['warning', _('Configuration active. Check the update schedule.')];
	if (apply.result === 'active-draft') return ['warning', _('Configuration active. The saved draft could not be removed.')];
	if (apply.result === 'active-both') return ['warning', _('Configuration active. Check the schedule and saved draft.')];
	if (apply.result === 'service-unknown') return ['unknown', _('Could not confirm service state. No changes were applied.')];
	if (apply.result === 'unknown') return ['unknown', _('Result could not be confirmed')];
	const results = { 'dns-port-conflict': _('DNS port conflict'), 'dns-loop': _('DNS forwarding loop'),
		'config-memory': _('Insufficient available memory'), 'rolled-back': _('Previous configuration restored'),
		'rollback-failed': _('Rollback failed'), 'rollback-service-failed': _('Could not restore the service state'),
		invalid: _('Configuration validation failed'), conflict: _('Configuration changed while it was being applied') };
	return ['error', Object.hasOwn(results, apply.result) ? results[apply.result] : _('Failed')];
}

function applicationOperation(apply) {
	const operations = { restart: _('Save & Restart core'), reload: _('Save and reload without restarting'), source: _('Apply configuration source') };
	return apply ? operations[apply.operation] : null;
}

function applyDiagnosticsCard(readApplication = async () => parseApplyDiagnostics(await read('/tmp/asclash-config-apply.last'))) {
	return detailsPane(_('Show application and startup details'), async () => {
		const [apply, profile] = await Promise.all([readApplication(), read('/tmp/clash/asclash-startup-diagnostics.txt')]);
		const startup = parseListDiagnostics(profile);
		const phases = { validation: _('Configuration validation'), commit: _('Saving configuration'), startup: _('Clash startup'),
			'dns-checks': _('Checking startup DNS'), 'core-checks': _('Kernel configuration test'),
			'firewall-checks': _('Checking firewall configuration'), 'runtime-checks': _('Checking Clash data listeners and routing'),
			api: _('Mihomo API'), 'draft-loaded': _('Checking the saved URL configuration'),
			validated: _('Applying the selected configuration'), restarting: _('Restarting Clash with the selected configuration'),
			'rolling-back': _('Restoring the previous configuration'), activated: _('The selected configuration was activated') };
		const content = [apply ? E('div', { class: 'asclash-diagnostics-row' }, [
			E('strong', {}, applicationOperation(apply)), E('span', {}, compactDate(apply.time)),
			statePill(...applicationResult(apply)),
			E('span', {}, Object.hasOwn(phases, apply.phase) ? phases[apply.phase] : _('Not checked'))
		]) : E('p', {}, _('No recorded configuration application.'))];
		if (apply?.token && apply.result === 'done') {
			const [token, phase] = (await read(FILES.listProgress + '.status-' + apply.token)).trim().split('|');
			const states = { applied: ['ok', _('Applied')], failed: ['error', _('Failed')],
				deferred: ['warning', _('Deferred')], building: ['pending', _('Building')], applying: ['pending', _('Applying')] };
			const status = token === apply.token && Object.hasOwn(states, phase) ? statePill(...states[phase]) : statePill('unknown');
			content.push(E('div', { class: 'asclash-diagnostics-row' }, [_('Rule-list generation and application'), status]));
		}
		if (startup.cycle.time) {
			content.push(E('h4', {}, _('Last firewall startup profile')));
			const states = { complete: ['ok', _('Completed')], deferred: ['warning', _('Deferred')], failed: ['error', _('Failed')] };
			content.push(E('div', { class: 'asclash-diagnostics-row' }, [
				compactDate(startup.cycle.time), Object.hasOwn(states, startup.cycle.phase)
					? statePill(...states[startup.cycle.phase]) : statePill('unknown')
			]));
			content.push(...firewallPlanRows(startup));
			content.push(E('div', {}, startup.performance.timings.map(row => E('div', {},
				performanceStageLabel(row.stage) + ': ' + _('%d ms · Calls: %d · Errors: %d').format(row.ms, row.calls, row.errors)))));
		}
		return content;
	});
}

function diagnosticEvent(title, result, time) {
	return E('div', { class: 'asclash-diagnostics-event' }, [
		E('strong', {}, title),
		E('div', { class: 'asclash-diagnostics-row' }, [
			E('span', {}, result),
			time ? E('span', { class: 'asclash-diagnostics-recovery-time' }, compactDate(time)) : null
		].filter(Boolean))
	]);
}

function formatDiagnosticsReport(summary, version, installedCore, application, dnsTargets, lanResult) {
	// Export only selected statuses and numeric results. Raw files, error messages,
	// server and client addresses, and provider names never enter the report.
	const line = (label, value) => `${label}: ${value}`;
	const timed = (result, time) => [result, compactDate(time)].filter(Boolean).join(' · ');
	const safeVersion = value => /^[vV]?\d[\w.+-]{0,63}$/.test(value || '') ? value : _('Unknown');
	const dns = dnsTargets ? dnsProbeRows(dnsTargets).map(({ label, address, transports }) => line(label,
		transports.length ? transports.map(({ transport, description, ms }) =>
			[transport, description, ms == null ? '' : _('%d ms').format(ms)].filter(Boolean).join(' ')).join(' · ')
			: address === 'disabled' ? _('Disabled') : _('Not checked'))) : [];
	return [
		line('ASClash', safeVersion(version)),
		line(_('Installed core'), [installedCore?.kind, safeVersion(installedCore?.version)].filter(Boolean).join(' ')),
		line(_('Last successful check'), summary.checkedAt || _('Not checked')),
		...(summary.stale ? [_('Diagnostics refresh failed')] : []),
		line(_('ASClash status'), summary.service), line(_('Mihomo API'), summary.api),
		line(_('Configured mode'), summary.mode),
		...summary.items.map(({ title, label }) => line(title, label)),
		...(summary.routeDetails || []),
		line(_('Forced DNS'), summary.forceDns),
		line(_('IP-CIDR list without conditions'), summary.plain), line(_('IP-CIDR list with AND conditions'), summary.grouped),
		line(_('Last configuration application'), timed([applicationOperation(application), applicationResult(application)[1]].filter(Boolean).join(' · '), application?.time)),
		line(_('Last list cycle'), timed(summary.listsEvent, summary.listsTime)),
		line(_('Last recovery action'), timed(summary.recoveryEvent, summary.recoveryTime)),
		line(_('DNS listener checks'), dns.length ? '' : _('Not checked')), ...dns,
		line(_('LAN traffic test'), lanResult || _('Not checked'))
	].join('\n');
}

async function copyDiagnosticsReport(text, fallback) {
	if (navigator.clipboard?.writeText) {
		try {
			await navigator.clipboard.writeText(text);
			return true;
		} catch (_e) { /* LuCI may be served over HTTP. */ }
	}
	fallback.hidden = false;
	fallback.value = text;
	fallback.focus();
	fallback.select();
	try { return document.execCommand('copy'); } catch (_e) { return false; }
}

function providerIssueNote(state, issues) {
	if (!issues.length || !['fallback', 'partial', 'error'].includes(state)) return null;
	const title = state === 'fallback'
		? _('Provider files are unavailable; the previous list was retained.')
		: state === 'error' ? _('The list update failed; check these provider sources.')
			: _('Some sources were not included in the generated list.');
	const entries = issues.map(issue => E('li', {}, [
		E('strong', {}, issue.provider || _('Unknown provider')),
		issue.path ? ` — ${issue.path}` : '',
		issue.reason === 'missing' ? ` (${_('file not found')})` :
		issue.reason === 'undefined' ? ` (${_('Provider is not defined')})` :
			issue.reason === 'parse-error' ? ` (${_('Provider could not be parsed')})` :
			issue.reason === 'providers-unavailable' ? ` (${_('rule-provider definitions are unavailable')})` : ''
	]));
	return E('div', { 'class': 'alert-message warning', 'style': 'margin-top:6px;padding:6px 8px;' }, [
		E('span', {}, [title, ' ', _('Affected providers: %d').format(issues.length)]),
		E('details', { class: 'asc-fold' }, [E('summary', {}, _('Show provider files')), E('ul', { 'style': 'margin:4px 0 0;padding-left:20px;' }, entries)])
	]);
}

function statePill(state, label) {
	const labels = { ok: _('OK'), warning: _('Needs attention'), error: _('Problem'), unknown: _('Not checked'), pending: _('Check in progress'), disabled: _('Disabled') };
	return E('span', { class: 'asclash-diagnostics-pill', 'data-tone': state }, label || labels[state] || labels.unknown);
}

function formatDiagnosticLogLine(line) {
	const text = String(line || '');
	const marker = text.indexOf(': Auto fakeip whitelist:');
	if (marker < 0) return text;

	const prefix = text.slice(0, marker + 2);
	const message = text.slice(marker + 2);
	let match = message.match(/^Auto fakeip whitelist: provider '([^']+)' file not found: (.+) \(skipped\)$/);
	if (match)
		return prefix + _('Fake-IP whitelist provider "%s": file not found: %s (skipped)').format(match[1], match[2]);

	match = message.match(/^Auto fakeip whitelist: provider '([^']+)' is referenced but not defined \(skipped\)$/);
	if (match)
		return prefix + _('Fake-IP whitelist provider "%s" is referenced but not defined (skipped)').format(match[1]);

	match = message.match(/^Auto fakeip whitelist: provider '([^']+)' could not be parsed: (.+) \(skipped\)$/);
	if (match)
		return prefix + _('Fake-IP whitelist provider "%s" could not be parsed: %s (skipped)').format(match[1], match[2]);

	if (message === 'Auto fakeip whitelist: rule-providers are referenced but none could be parsed')
		return prefix + _('Auto fake-IP whitelist: referenced rule-providers could not be parsed.');

	return text;
}

function statusPill(ok, yes, no) {
	return ok === null ? statePill('unknown') : statePill(ok ? 'ok' : 'error', ok ? yes : no);
}

function card(title, content, extraStyle, help) {
	const heading = E('h3', { class: 'asclash-diagnostics-heading' }, title);
	return E('section', { class: 'cbi-section asclash-diagnostics-card', style: extraStyle || '' }, [
		help ? detailsPane(help.title, help.content, heading) : heading, content
	]);
}

function parseMaintenance(text) {
	const rows = String(text || '').trim().split('\n');
	const result = /^result\|(\d+)\|(\d+)\|([01])$/.exec(rows.pop());
	if (!result) return null;
	const files = [], history = [], latest = {}, usage = {};
	for (const line of rows) {
		const entry = /^(event|last)\|(scan|cleanup|migrate)\|(\d+)\|(\d+)\|([01])\|(\d+)\|(\d+)\|(\d+)\|(\d+)\|(\d+)$/.exec(line);
		if (entry) {
			const [, type, action, ...numbers] = entry;
			const [time, removed, failed, templates, obsolete, temporary, safe, review] = numbers.map(Number);
			if (!numbers.every(n => Number.isSafeInteger(Number(n)))) return null;
			const item = { action, time, removed, failed, templates, obsolete, temporary, safe, review };
			if (type === 'event') {
				if (history.length >= 12) return null;
				history.push(item);
			} else {
				if (latest[action]) return null;
				latest[action] = item;
			}
			continue;
		}
		const bucket = /^usage\|(core|library|ui|lists|preload|database|providers|configuration|other|unavailable)\|(\d+)$/.exec(line);
		if (bucket) {
			const value = Number(bucket[2]) * 1024;
			if (Object.hasOwn(usage, bucket[1]) || !Number.isSafeInteger(value)) return null;
			usage[bucket[1]] = value;
			continue;
		}
		const match = /^(safe|review)\|(template|config|kernel|dashboard|temporary|obsolete)\|(\d+)\|([a-zA-Z0-9_./?-]+)$/.exec(line);
		if (!match) return null;
		files.push({ safe: match[1] === 'safe', group: match[2], size: Number(match[3]), path: match[4] });
	}
	return { files, history, latest, usage, time: Number(result[1]), removed: Number(result[2]), failed: result[3] === '1' };
}

function maintenanceCard(light, changed) {
	const actions = { migrate: _('Automatic cleanup'), cleanup: _('Manual cleanup'), scan: _('File scan') };
	const buckets = {
		core: _('Core and scripts'), library: _('Helper and libraries'), ui: _('Dashboard files'),
		lists: _('Lists and MRS cache'), preload: _('Preloaded resources'), database: _('Mihomo cache'),
		providers: _('Provider files'), configuration: _('Configuration and settings'), other: _('Other files')
	};
	function activity(action, item) {
		const row = [E('strong', {}, actions[action])];
		if (!item) row.push(E('small', {}, _('No record since startup')));
		else {
			const count = item.templates + item.obsolete + item.temporary;
			const timestamp = new Date(item.time * 1000).toLocaleString();
			row.push(E('small', {}, timestamp));
			row.push(E('span', {}, action === 'scan'
				? _('Eligible: %s · Retained: %s').format(item.safe, item.review)
				: _('Files removed: %s · %s').format(count, size(item.removed))));
			const groups = ['template', 'obsolete', 'temporary'];
			const details = [item.templates, item.obsolete, item.temporary]
				.map((n, i) => n ? labels[groups[i]] + ' × ' + n : '').filter(Boolean);
			if (details.length) row.push(E('small', {}, details.join(' · ')));
			if (item.failed) row.push(statePill('error', _('Maintenance incomplete')));
		}
		return E('div', { class: 'asc-operation', 'data-operation': action }, row);
	}
	function storage(usage) {
		const entries = Object.entries(usage).filter(([, bytes]) => bytes > 0).sort((a, b) => b[1] - a[1]);
		const used = entries.reduce((sum, [, bytes]) => sum + bytes, 0);
		if ('unavailable' in usage || !Object.keys(usage).length)
			return E('small', {}, _('Storage usage unavailable. Scan files to retry.'));
		return E('div', { class: 'asc-storage' }, [
			E('strong', {}, _('Space used in /opt/clash: %s').format(size(used))),
			...entries.map(([key, bytes]) => E('div', { class: 'asc-storage-row' }, [
				E('span', {}, buckets[key]),
				E('span', { class: 'asc-storage-track', 'aria-hidden': 'true' }, [
					E('span', { style: 'width:' + (100 * bytes / used).toFixed(2) + '%' })
				]),
				E('b', {}, size(bytes))
			])),
			E('small', {}, _('Estimated disk usage. Linked directories are excluded.'))
		]);
	}

	const labels = {
		template: _('Package configuration copies'), config: _('Configuration recovery'),
		dashboard: _('Dashboard conflicts and backups'), kernel: _('Interrupted core installations'),
		temporary: _('Temporary cache files'), obsolete: _('Obsolete MRS cache')
	};
	const size = n => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KiB' : (n / 1048576).toFixed(1) + ' MiB';
	const alert = view_asclash_utils.createInlineAlert(light);
	const body = E('div', { class: 'asclash-diagnostics-content' }, _('Not checked'));
	const scan = E('button', { type: 'button', class: 'btn', click: () => run('scan') }, _('Scan files'));
	const clean = E('button', { type: 'button', class: 'btn cbi-button-action', click: () => run('cleanup') }, _('Remove safe files'));
	clean.disabled = true;
	let busy = false, sequence = 0, available = false;
	const draw = data => {
		available = data?.files.some(f => f.safe) || false;
		clean.disabled = busy || !available;
		if (!data) {
			body.replaceChildren(E('span', {}, _('Not checked')));
			changed('unknown');
			return;
		}
		const review = data.files.some(f => !f.safe);
		const tone = data.failed ? 'error' : review ? 'warning' : 'ok';
		const total = data.files.reduce((n, f) => n + (f.safe ? f.size : 0), 0);
		const nodes = [E('div', { class: 'asclash-diagnostics-meta' }, [
			statePill(tone, data.failed ? _('Maintenance incomplete') : review ? _('Review retained files') : _('Scan complete')),
			E('small', {}, compactDate(data.time))
		])];
		for (const [key, label] of Object.entries(labels)) {
			const files = data.files.filter(f => f.group === key);
			if (!files.length) continue;
			nodes.push(E('details', { class: 'asc-fold' }, [
				E('summary', {}, label + ' · ' + files.length),
				...files.map(f => E('div', { class: 'asclash-diagnostics-row' }, [
					E('code', {}, f.path),
					statePill(f.safe ? 'ok' : 'warning', f.safe ? _('Safe to remove') + ' · ' + size(f.size) : _('Retained'))
				]))
			]));
		}
		nodes.push(E('div', {}, _('Available for cleanup: %s').format(size(total))));
		if (!data.history.length && data.removed)
			nodes.push(E('div', {}, _('Removed files totalling %s').format(size(data.removed))));
		nodes.push(E('div', { class: 'asc-operations' }, ['migrate', 'cleanup'].map(key => activity(key, data.latest[key]))));
		nodes.push(storage(data.usage));
		if (data.history.length) nodes.push(E('details', { class: 'asc-history asc-fold' }, [
			E('summary', {}, _('Operation log') + ' · ' + data.history.length),
			E('div', { class: 'asc-fold-body' }, data.history.map(item => activity(item.action, item)))
		]));
		body.replaceChildren(...nodes);
		changed(tone);
	};
	async function cached() {
		if (busy) return;
		const id = ++sequence;
		const text = await read('/tmp/asclash-maintenance.last');
		if (id === sequence) draw(parseMaintenance(text));
	}
	async function run(action) {
		if (busy || (action === 'cleanup' && !available)) return;
		sequence++;
		busy = scan.disabled = clean.disabled = true;
		alert.show(_('Checking…'));
		try {
			const result = await command('/opt/clash/bin/asclash-maintenance', [action]);
			const data = parseMaintenance(result.output);
			if (data) draw(data);
			if (!result.ok || !data || data.failed) {
				alert.show(result.code === 75 ? _('Another operation is running. Retry later.') : _('Maintenance incomplete'), 'error');
			} else {
				alert.show(action === 'cleanup' ? _('Removed files totalling %s').format(size(data.removed)) : _('Scan complete'), 'success');
			}
		} finally {
			busy = scan.disabled = false;
			clean.disabled = !available;
		}
	}
	const element = E('div', { id: 'asclash-diag-maintenance' }, [card(_('File maintenance'),
		E('div', { class: 'asclash-diagnostics-content' }, [
			E('div', { class: 'cbi-section-descr' }, _('Expand a group to inspect files. Backups and conflicts are kept for manual review.')),
			body, E('div', { class: 'asclash-diagnostics-actions' }, [scan, clean]), alert.element
		]))]);
	return { element, cached };
}

function operationDetails(response) {
	if (!response.ok) return [E('p', {}, _('Diagnostics refresh failed'))];
	const data = Object.create(null);
	for (const line of response.output.split('\n')) {
		const pair = /^([a-z_-]+)=([a-zA-Z0-9_.:/-]+)$/.exec(line);
		if (pair) data[pair[1]] = pair[2];
	}
	const unknown = _('Not checked');
	const states = {
		matched: _('Matches'), stopped: _('Stopped'), missing: _('Absent'), present: _('Present'),
		remote: _('URL configuration'), manual: _('Local configuration'), disabled: _('Disabled'),
		different: _('A different executable is running'), changed: _('YAML changed after activation'),
		mismatch: _('Check cron and the saved schedule')
	};
	const state = key => Object.hasOwn(states, data[key]) ? states[data[key]] : unknown;
	const time = key => compactDate(Number(data[key])) || '—';
	const row = (label, value, warning) => E('div', { class: 'asclash-diagnostics-row' }, [
		E('strong', {}, label), warning ? statePill('warning', value) : E('span', { style: 'overflow-wrap:anywhere' }, value || unknown)
	]);
	return [
		row(_('Installed core'), state('binary')),
		row(_('Running process matches installed core'), state('runtime'), data.runtime === 'different'),
		row(_('Installed core source'), data.origin),
		row(_('Selected release source'), data.selected),
		row(_('Pending core'), data.candidate || state('pending')),
		row(_('Last core replacement'), time('installed')),
		row(_('Last core rollback'), time('rollback')),
		row(_('Incomplete core rollback'), time('rollback_failed'), Number(data.rollback_failed) > Math.max(+data.installed || 0, +data.rollback || 0)),
		row(_('YAML backup before core replacement'), state('kernel-last-config')),
		row(_('Configuration source'), state('mode')),
		...(data.mode === 'remote' ? [row(_('Saved YAML vs last URL activation'), state('yaml'), data.yaml === 'changed')] : []),
		row(_('Local YAML backup'), state('config-source-manual')),
		row(_('Last validated URL download'), time('downloaded')),
		row(_('Last URL activation or refresh'), compactDate(Math.max(+data.activated || 0, +data.updated || 0)) || '—'),
		row(_('Last failed URL attempt'), time('failed')),
		row(_('Update schedule'), state('schedule'), data.schedule === 'mismatch'),
		...(data.schedule === 'matched' ? [data.daily
			? row(_('Daily check (router time)'), data.daily)
			: row(_('Next scheduled check (estimate)'), time('next'))] : []),
		E('small', {}, _('Operation history is kept in RAM until reboot. A dash means no record.'))
	];
}

function compactDate(timestamp) {
	const date = new Date(timestamp * 1000);
	return timestamp && Number.isFinite(date.getTime()) ? new Intl.DateTimeFormat(undefined, {
		day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit'
	}).format(date) : '';
}

function listSection(title, state, statusText, metrics, note) {
	return E('div', { class: 'asclash-diagnostics-tile asclash-diagnostics-content' }, [
		E('div', { class: 'asclash-diagnostics-actions' }, [
			E('h4', {}, title), statePill(state, statusText)
		]),
		E('div', {}, metrics), note
	].filter(Boolean));
}

function hasActiveGroupedRules(markChain, groupedChain) {
	if (markChain.code === null)
		return null;
	if (!markChain.ok)
		return false;
	if (/\bjump\s+CLASH_GROUPED\b/.test(markChain.output))
		return groupedChain.code === null ? null : groupedChain.ok && /@fp_[a-f0-9]+\b/.test(groupedChain.output);
	return /@fp_[a-f0-9]+\b/.test(markChain.output);
}

function bypassAddresses(settings) {
	return [...new Set(settingValue(settings, 'DEVICE_BYPASS_IPS').split(',').map(value => value.trim()).filter(value => {
		const octets = value.split('.');
		return octets.length === 4 && octets.every(octet => /^\d{1,3}$/.test(octet) && Number(octet) <= 255);
	}))];
}

function bypassCounters(addresses, acceptRules, dnsRules) {
	const rows = new Map(addresses.map(address => [address, { address, direct: null, tcp: null, udp: null }]));
	for (const [output, dns] of [[acceptRules, false], [dnsRules, true]]) {
		for (const line of String(output || '').split(/\r?\n/)) {
			const address = line.match(/\bip saddr (\S+)/)?.[1]?.replace(/\/32$/, '');
			const row = rows.get(address);
			const packets = line.match(/\bcounter packets (\d+)/)?.[1];
			if (!row || packets == null) continue;
			if (!dns && /\baccept\s*$/.test(line)) row.direct = Number(packets);
			if (dns && /\bredirect to\b/.test(line)) {
				const protocol = line.match(/\b(tcp|udp) dport 53\b/)?.[1];
				if (protocol) row[protocol] = Number(packets);
			}
		}
	}
	return [...rows.values()];
}

function detailsPane(title, content, heading, className) {
	const body = E('div');
	const details = E('details', { class: heading ? 'asclash-diagnostics-help' : (className || 'asclash-diagnostics-detail-card') + ' asc-fold' }, [
		E('summary', { 'data-diagnostics-label': title }, heading ? [heading, E('span', { class: 'asclash-diagnostics-help-label asc-help', role: 'img', title, 'aria-label': title })] : title),
		body
	]);
	details.diagnosticsContent = content;
	let sequence = 0;
	details.refreshDiagnosticsContent = async () => {
		const request = ++sequence;
		if (!details.open) return;
		body.textContent = _('Loading…');
		try {
			const children = await details.diagnosticsContent();
			if (request === sequence) body.replaceChildren(...children);
		} catch (_e) {
			if (request === sequence) body.textContent = _('Diagnostics refresh failed');
		}
	};
	details.addEventListener('toggle', details.refreshDiagnosticsContent);
	return details;
}

function updateLastCheck(element, data, stale) {
	const unavailable = data.files[FILES.settings] == null;
	element.dataset.state = stale || unavailable ? 'warning' : '';
	element.textContent = unavailable ? _('Not checked') :
		(stale ? _('Diagnostics refresh failed. Last successful check: %s') : _('Last successful check: %s')).format(data.checkedAt);
}

function patchDiagnosticsSection(container, next, manualRefresh) {
	const markup = next.outerHTML;
	if (container.diagnosticsMarkup === markup) {
		const readers = new Map([...next.querySelectorAll('details')].map(details => [details.firstChild.dataset.diagnosticsLabel, details.diagnosticsContent]));
		for (const details of container.querySelectorAll('details')) {
			details.diagnosticsContent = readers.get(details.firstChild.dataset.diagnosticsLabel);
			if (manualRefresh && details.open) details.refreshDiagnosticsContent();
		}
		return;
	}
	const open = new Set([...container.querySelectorAll('details[open] > summary')].map(item => item.dataset.diagnosticsLabel));
	for (const details of next.querySelectorAll('details')) {
		details.open = open.has(details.firstChild.dataset.diagnosticsLabel);
	}
	const focused = document.activeElement;
	const focusKey = item => item.dataset.diagnosticsLabel ?? item.getAttribute('href') ?? item.textContent;
	const label = container.contains(focused) ? focusKey(focused) : null;
	container.replaceChildren(next);
	container.diagnosticsMarkup = markup;
	if (label !== null)
		[...next.querySelectorAll('summary, button, a[href^="#asclash-diag-"]')].find(item => focusKey(item) === label)?.focus({ preventScroll: true });
}

function configParserStatus(text) {
	const [state, reason, timestamp] = String(text || '').trim().split('|');
	const statuses = {
		helper: ['ok', _('Rust snapshot ready')],
		go: ['ok', _('Rust snapshot ready')],
		shell: ['warning', _('Shell fallback')],
		blocked: ['error', _('Application blocked')]
	};
	const reasons = {
		'helper-unavailable': _('Rust helper unavailable'),
		'stage-unavailable': _('Could not create the snapshot directory'),
		'config-copy-failed': _('Could not copy config.yaml for analysis'),
		'config-changed': _('config.yaml changed during analysis'),
		'invalid-flow': _('Invalid or unsupported inline YAML'),
		'invalid-alias': _('Invalid or unsupported YAML alias'),
		'unsupported-dns': _('Unsupported DNS section format'),
		'unsupported-rules': _('Unsupported rules section format'),
		'unsupported-provider': _('Unsupported rule-provider format'),
		'invalid-dns-value': _('Invalid DNS configuration value'),
		'invalid-direct-subnet': _('Invalid subnet in the direct bypass list'),
		'direct-subnet-overlap': _('A direct bypass subnet overlaps the Fake-IP range'),
		'helper-failed': _('Rust helper could not prepare the snapshot')
	};
	const [tone, label] = Object.hasOwn(statuses, state) ? statuses[state] : ['unknown', _('Not checked')];
	return E('div', { class: 'asclash-diagnostics-tile' }, [
		E('div', { class: 'asclash-diagnostics-row' }, [
			_('Firewall configuration parser'), statePill(tone, label),
			...(Number(timestamp) > 0 ? [E('small', {}, compactDate(Number(timestamp)))] : [])
		]),
		...(Object.hasOwn(reasons, reason) ? [E('div', {}, reasons[reason])] : [])
	]);
}

function formatBypassPackets(value, previous) {
	if (value == null) return '—';
	return previous != null && value > previous ? `${value} (+${value - previous})` : String(value);
}

function configuredProxyMode(settings) {
	return String(settings || '').match(/^PROXY_MODE=(\S+)/m)?.[1].toLowerCase() || 'unknown';
}

function forcedDnsConfigured(settings) {
	return /^FORCE_DNS_REDIRECT=true\s*$/mi.test(settings || '');
}

function encryptedDnsStatus(mode, result) {
	const title = _('Encrypted DNS blocking (port 853)');
	if (!result?.ok)
		return { title, text: _('Not checked'), warning: !!result };
	const packets = { tcp: null, udp: null };
	for (const line of result.output.split('\n')) {
		const match = line.match(/\b(tcp dport|udp dport|ct original proto-dst) 853 counter packets (\d+) bytes \d+ drop\b/);
		if (!match) continue;
		const proto = match[1] === 'udp dport' ? 'udp' : 'tcp';
		packets[proto] = (packets[proto] || 0) + Number(match[2]);
	}
	const active = Object.keys(packets).filter(proto => packets[proto] !== null);
	const expected = mode === 'true' ? 'tcp,udp' : mode;
	if (!active.length || active.join(',') !== expected)
		return { title, text: _('Rules missing'), warning: true };
	const counts = active.map(proto => proto.toUpperCase() + '/853 · ' + packets[proto]).join(' / ');
	const warning = active.some(proto => packets[proto] > 0);
	return { title, warning, text: _('Packets blocked since rules were installed') + ' — ' + counts +
		(warning ? '. ' + _('If Private DNS or a VPN fails, check the device IP exceptions in DNS settings.') : '') };
}

async function readForcedDnsRules() {
	const redirect = await command('/usr/sbin/nft', ['-a', 'list', 'chain', 'inet', 'clash', 'dns_redirect']);
	if (redirect.ok && /^\s*jump dns_wan_guard\b/m.test(redirect.output))
		redirect.guard = await command('/usr/sbin/nft', ['-a', 'list', 'chain', 'inet', 'clash', 'dns_wan_guard']);
	return redirect;
}

function forcedDnsIngressRisk(redirect, firewall, wanGuard = '') {
	const lines = String(redirect || '').split('\n');
	const interfaces = line => {
		const match = line.match(/\biifname\s+(?:"([^"]+)"|\{([^}]*)\})/);
		return match?.[1] ? [match[1]] : Array.from((match?.[2] || '').matchAll(/"([^"]+)"/g), entry => entry[1]);
	};
	const eligible = lines.filter(line => /"asclash-force-dns-(?:udp|tcp)"/.test(line));
	if (!eligible.length) return false;
	const selected = new Set(eligible.flatMap(interfaces));
	const excluded = new Set(lines.filter(line => line.includes('"asclash-force-dns-excluded-interface"')).flatMap(interfaces));
	const catchesAll = eligible.some(line => !/\biifname\b/.test(line));
	const chains = new Map(Array.from(String(firewall || '').matchAll(/^\s*chain\s+(\w+)\s*\{\s*\n([\s\S]*?)^\s*\}/gm),
		([, name, body]) => [name, body.split('\n')]));
	const input = chains.get('input') || [];
	const isIPv4 = line => !/\b(?:ip6|ipv6)\b/.test(line);
	const dnsPort = (line, transport) => new RegExp(`\\b(?:${transport}|th) dport 53(?:\\s|$)`).test(line) &&
		(!/\bmeta l4proto\s+(?:udp|tcp)\b/.test(line) || line.includes('meta l4proto ' + transport));
	const canAcceptDns = (line, transport) => isIPv4(line) && /\baccept(?:\s|$)/.test(line) &&
		(!/\bdport\b/.test(line) || dnsPort(line, transport));
	return ['udp', 'tcp'].some(transport => {
		const wanExcluded = new Set(wanGuard.split('\n')
			.filter(line => line.includes('"asclash-force-dns-wan"') && canAcceptDns(line, transport) && dnsPort(line, transport))
			.flatMap(interfaces));
		return input.some(line => {
			if (!isIPv4(line)) return false;
			if (/\biifname\b/.test(line) && !interfaces(line)
				.some(name => !excluded.has(name) && !wanExcluded.has(name) && (selected.has(name) || catchesAll))) return false;
			if (dnsPort(line, transport) && /\b(?:drop|reject)(?:\s|$)/.test(line)) return true;
			const zone = line.match(/\b(?:jump|goto)\s+(input_\w+)\b/)?.[1];
			const zoneRules = chains.get(zone) || [];
			return zoneRules.some(rule => /\b(?:jump|goto)\s+(?:drop|reject)_from_/.test(rule)) &&
				!zoneRules.some(rule => canAcceptDns(rule, transport));
		});
	});
}

const routingCommands = {
	route100: ['route', 'show', 'table', '100'],
	route101: ['route', 'show', 'table', '101'],
	tunLink: ['link', 'show', 'clash-tun']
};

const modeRoutingChecks = {
	mixed: ['route100', 'route101', 'tunLink'],
	tproxy: ['route100'],
	tun: ['route100', 'tunLink'],
	redirect_tproxy: ['route101'],
	redirect_tun: ['route101', 'tunLink']
};

async function readRoutingChecks(names, available = {}) {
	return Object.fromEntries(await Promise.all(names.map(async name =>
		[name, available[name] ?? await command('/sbin/ip', routingCommands[name])])));
}

function fakeipBlocks(result, previous) {
	if (!result?.ok) return null;
	const read = key => {
		const value = new RegExp('^' + key + '\\|([0-9]+)$', 'm').exec(result.output);
		return value && Number.isSafeInteger(Number(value[1])) ? Number(value[1]) : null;
	};
	const total = read('blocked'), lan = read('blocked-lan'), router = read('blocked-router');
	if (total == null || ((lan != null || router != null) &&
		(lan == null || router == null || total !== lan + router))) return null;
	const comparable = previous && (previous.lan == null) === (lan == null) &&
		total >= previous.total && (lan == null || (lan >= previous.lan && router >= previous.router));
	return { total, lan, router, delta: comparable ? total - previous.total : null };
}

return view.extend({
	load: async function(previous, manualRefresh = false) {
		const summaries = [FILES.whitelist, FILES.grouped, FILES.parserDiagnostics];
		const paths = Object.values(FILES).filter(path => !summaries.includes(path));
		const settings = L.resolveDefault(fs.read(FILES.settings), null);
		const [fileValues, nft, rules, routing, serviceRunning, whitelistSet, markChain, dnsRedirect, api, recovery] = await Promise.all([
			Promise.all(paths.map(path => path === FILES.settings ? settings : read(path))),
			command('/usr/sbin/nft', ['list', 'chains', 'inet']),
			command('/sbin/ip', ['rule', 'show']),
			settings.then(value => {
				const mode = configuredProxyMode(value);
				return readRoutingChecks(Object.hasOwn(modeRoutingChecks, mode) ? modeRoutingChecks[mode] : []);
			}),
			view_asclash_utils.getClashRunning(null),
			command('/usr/sbin/nft', ['-t', 'list', 'set', 'inet', 'clash', 'fakeip_whitelist']),
			command('/usr/sbin/nft', ['list', 'chain', 'inet', 'clash', 'CLASH_MARK']),
			settings.then(value => forcedDnsConfigured(value) ? readForcedDnsRules() : null),
			checkMihomoApi(),
			view_asclash_utils.getRecoveryStatus()
		]);
		const files = Object.fromEntries(paths.map((path, index) => [path, fileValues[index]]));
		const summariesChanged = !previous || previous.serviceRunning !== serviceRunning ||
			[FILES.listDiagnostics, FILES.listProgress, FILES.groupedSourceDigest, FILES.groupedAppliedDigest, FILES.settings]
				.some(path => previous.files[path] !== files[path]);
		const addresses = bypassAddresses(files[FILES.settings]);
		const wanDnsEnabled = /^WAN_DNS_ENABLED=true\r?$/m.test(files[FILES.settings] || '');
		// A FIB lookup samples one neighbour. Do not repeat it on every poll.
		const probeRoute = manualRefresh || previous?.serviceRunning !== true ||
			previous?.rules?.output !== rules.output || previous?.files?.[FILES.settings] !== files[FILES.settings];
		const encryptedMode = /^BLOCK_ENCRYPTED_DNS=(true|tcp|udp)\r?$/m.exec(files[FILES.settings] || '')?.[1];
		const [blockSample, bypass, dnsUpstream, groupedChain, fw4DnsInput, encryptedRules, summaryValues] = await Promise.all([
			serviceRunning !== true ? null : probeRoute
				? command('/opt/clash/bin/clash-rules', ['client-route-status'])
				: nft.ok && /\bchain\s+fakeip_guard\b/.test(nft.output)
					? command('/opt/clash/bin/clash-rules', ['fakeip-block-status']) : null,
			addresses.length || wanDnsEnabled ? command('/opt/clash/bin/clash-rules', ['device-bypass-status']) : null,
			serviceRunning === true ? command('/opt/clash/bin/clash-rules', ['dns-upstream-status']) : null,
			markChain.ok && /\bjump\s+CLASH_GROUPED\b/.test(markChain.output)
				? command('/usr/sbin/nft', ['list', 'chain', 'inet', 'clash', 'CLASH_GROUPED']) : null,
			serviceRunning === true && dnsRedirect?.ok && forcedDnsConfigured(files[FILES.settings])
				? command('/usr/sbin/nft', ['-s', '-t', 'list', 'table', 'inet', 'fw4']) : null,
			serviceRunning === true && encryptedMode
				? command('/usr/sbin/nft', ['list', 'chain', 'inet', 'clash', 'encrypted_dns_block']) : null,
			Promise.all(summaries.map(path => summariesChanged || previous.files[path] == null
				? fs.read(path).catch(error => error?.name === 'NotFoundError' ? '' : null)
				: previous.files[path]))
		]);
		summaries.forEach((path, index) => { files[path] = summaryValues[index]; });
		const [directRules, redirectRules] = (bypass?.output || '').split(/^dns$/m);
		const wanDns = /^wan-dns\|(127\.0\.0\.1:[0-9]+)\|((?:[0-9.]+(?:,[0-9.]+)*)?)$/m.exec(directRules);
		const previousBypass = new Map((previous?.bypass || []).map(row => [row.address, row]));
		return { files, nft, rules, ...routing, serviceRunning,
			clientRoute: serviceRunning !== true || probeRoute ? blockSample : previous.clientRoute,
			blocks: fakeipBlocks(blockSample, previous?.files?.[FILES.settings] === files[FILES.settings] ? previous?.blocks : null),
			encryptedDns: encryptedMode ? encryptedDnsStatus(encryptedMode, encryptedRules) : null,
			whitelistSet, markChain, groupedChain, dnsRedirect, api, recovery, checkedAt: new Date().toLocaleString(),
			forcedDnsIngressRisk: fw4DnsInput?.ok && dnsRedirect.guard?.ok !== false &&
				forcedDnsIngressRisk(dnsRedirect.output, fw4DnsInput.output, dnsRedirect.guard?.output),
			bypass: bypassCounters(addresses, directRules, redirectRules).map(row => ({ ...row, previous: previousBypass.get(row.address) })),
			listener: bypass?.ok ? /^listener\|active$/m.test(directRules) : null,
			wanDnsEnabled, wanDnsChecked: bypass?.ok === true, wanDns,
			dnsUpstreamIssues: dnsUpstream?.ok ? dnsUpstream.output.split('\n') : [] };
	},

	renderSections: function(data, dnsTargets, application) {
		const { files, nft, rules, route100, route101, tunLink, serviceRunning, whitelistSet, markChain, groupedChain, dnsRedirect, api } = data;
		const whitelist = parseWhitelistSummary(files[FILES.whitelist]);
		const grouped = parseGroupedSummary(files[FILES.grouped]);
		const progressFields = String(files[FILES.listProgress] || '').trim().split('|');
		const progressPhase = progressFields[1] || 'unknown';
		const progressTime = Number(progressFields[2]) || 0;
		const groupedSourceDigest = String(files[FILES.groupedSourceDigest] || '').trim();
		const groupedAppliedDigest = String(files[FILES.groupedAppliedDigest] || '').trim();
		const groupedEnabled = !/^GROUPED_FAKEIP_PORT_RULES_ENABLED=false\s*$/mi.test(files[FILES.settings] || '');
		const parserReportAvailable = groupedEnabled && !!files[FILES.parserDiagnostics];
		const parserReport = parserReportAvailable ? String(files[FILES.parserDiagnostics]).split(/\r?\n/).filter(Boolean).map(line => line.split('|')) : [];
		const accepted = parserReportAvailable ? (Number((parserReport.find(row => row[0] === 'accepted') || [])[1]) || 0) : 0;
		const skipped = parserReportAvailable ? parserReport.filter(row => row[0] === 'skipped') : [];
		const proxyMode = configuredProxyMode(files[FILES.settings]);
		const forceDnsEnabled = forcedDnsConfigured(files[FILES.settings]);
		const forceDnsCounters = parseForcedDnsCounters([dnsRedirect?.output, dnsRedirect?.guard?.output].join('\n'));
		const forceDnsRulesActive = forceDnsCounters.udp.rules > 0 && forceDnsCounters.tcp.rules > 0;
		const forceDnsState = files[FILES.settings] == null ? _('Not checked') : !forceDnsEnabled ? _('Disabled')
			: serviceRunning === false ? _('Service stopped')
			: serviceRunning == null || dnsRedirect?.code == null || dnsRedirect.guard?.ok === false ? _('Not checked')
			: forceDnsRulesActive ? (data.forcedDnsIngressRisk ? _('Check firewall input') : _('Redirect rules installed')) : _('Rules missing');
		const forceDnsTone = files[FILES.settings] == null || dnsRedirect?.guard?.ok === false ? 'unknown' : forceDnsEnabled && serviceRunning === true && dnsRedirect?.code != null
			? (forceDnsRulesActive && !data.forcedDnsIngressRisk ? 'ok' : 'warning') : forceDnsEnabled ? 'unknown' : 'disabled';
		const forceDnsStatusPill = statePill(forceDnsTone, forceDnsState);
		forceDnsStatusPill.id = 'asclash-force-dns-status';
		const forceDnsCounterText = E('div', { id: 'asclash-force-dns-counters', class: 'asclash-diagnostics-dns-counters' },
			forceDnsEnabled ? formatForcedDnsCounters(forceDnsCounters) : []);
		const check = (result, present) => result?.code == null ? null : present;
		const both = (a, b) => [a, b].includes(false) ? false : [a, b].includes(null) ? null : true;
		const hasClashTable = nft.ok && /table\s+inet\s+clash\b/i.test(nft.output);
		const nftOk = check(nft, hasClashTable && /chain\s+mangle\b/i.test(nft.output) && /chain\s+proxy\b/i.test(nft.output) && /chain\s+CLASH_MARK\b/i.test(nft.output));
		const tproxyRule = check(rules, /^1000:[ \t]+from all fwmark (?:0x0*1|1)(?:\/(?:0xffffffff|4294967295))?[ \t]+lookup 100[ \t]*$/im.test(rules.output));
		const tunRule = check(rules, /^1001:[ \t]+from all fwmark (?:0x0*3|3)(?:\/(?:0xffffffff|4294967295))?[ \t]+lookup 101[ \t]*$/im.test(rules.output));
		const localRoute100 = check(route100, /\blocal\s+default\b.*\bdev\s+lo\b/i.test(route100?.output || ''));
		const tunRoute100 = check(route100, /\bdefault\b.*\bdev\s+clash-tun\b/i.test(route100?.output || ''));
		const tunRoute101 = check(route101, /\bdefault\b.*\bdev\s+clash-tun\b/i.test(route101?.output || ''));
		const tunInterface = check(tunLink, tunLink?.ok);
		const redirectReady = check(nft, /\bchain tcp_redirect_prerouting\b/.test(nft.output) && /\bchain tcp_redirect_output\b/.test(nft.output));
		const udpLocalRoute = check(route101, /\blocal\s+default\b.*\bdev\s+lo\b/i.test(route101?.output || ''));
		const skippedCounts = new Map();
		for (const row of skipped) {
			if (String(row[1] || '').startsWith('excluded-action-')) continue;
			const reason = formatGroupedSkipReason(row[1] || '');
			skippedCounts.set(reason, (skippedCounts.get(reason) || 0) + (Number(row[2]) || 0));
		}
		const skippedSummary = [...skippedCounts.entries()].map(([reason, count]) => `${reason} (${count})`);
		const listDiagnostics = parseListDiagnostics(files[FILES.listDiagnostics]);
		const cycleResult = lastListCycleResult(listDiagnostics);
		const cycleSource = {
			'service-start': _('Clash startup'),
			'post-start': _('Clash startup'),
			'wan': _('WAN event'),
			'update': _('List refresh'),
			'whitelist-update': _('IP-CIDR list refresh')
		}[listDiagnostics.cycle.trigger];

		const whitelistActive = whitelist.total === 0 ? true : check(whitelistSet, whitelistSet.ok);
		const groupedActive = !groupedEnabled || grouped.total === 0 ? true
			: !!groupedSourceDigest && groupedSourceDigest === groupedAppliedDigest && hasActiveGroupedRules(markChain, groupedChain);
		const fakeState = listDiagnostics.fakeip.state;
		const groupedState = listDiagnostics.grouped.state;
		const listCycle = listDiagnostics.cycle.phase;
		const listHasError = fakeState === 'error' || groupedState === 'error' || (listCycle === 'complete' && (whitelistActive === false || (groupedState === 'applied' && groupedActive === false)));
		const listHasWarning = ['timeout', 'partial', 'fallback', 'generated', 'not-applied'].includes(fakeState) || ['timeout', 'partial', 'fallback', 'generated', 'not-applied'].includes(groupedState) || ['timeout', 'deferred'].includes(listCycle) || skippedSummary.length > 0;
		const listsState = listCycle === 'failed' || (listCycle === 'waiting' && progressPhase === 'failed') ? 'error'
			: serviceRunning !== true ? 'unknown'
			: listHasError ? 'error'
			: ['waiting', 'checking'].includes(listCycle) ? 'pending'
			: ['timeout', 'deferred'].includes(listCycle) ? 'warning'
			: whitelistActive === null || groupedActive === null ? 'unknown'
			: listCycle === 'complete' && !listHasWarning ? 'ok' : listHasWarning ? 'warning' : 'unknown';
		const listsStatus = listCycle === 'failed' || (listCycle === 'waiting' && progressPhase === 'failed') ? _('List update failed')
			: serviceRunning === false ? _('Service stopped')
			: serviceRunning == null ? _('Not checked')
			: listCycle === 'waiting' ? _('Waiting for provider files')
			: listCycle === 'checking' ? _('Checking provider files')
			: listCycle === 'timeout' ? _('Provider wait timed out')
			: listCycle === 'deferred' ? (fakeState === 'waiting' && groupedState === 'waiting'
				? _('Firewall is not active; list refresh is deferred until Clash starts')
				: _('List update deferred. See the system log for details.'))
			: listsState === 'ok' ? _('Rule lists applied') : listsState === 'error' ? _('Problem')
			: listsState === 'warning' && listCycle === 'complete' ? _('Completed with warnings') : _('Not checked');
		const fakeStatus = fakeState === 'waiting' || fakeState === 'checking' ? _('Waiting for providers')
			: fakeState === 'fallback' ? _('Previous list retained')
			: fakeState === 'partial' ? _('Partially applied')
			: fakeState === 'error' ? _('Update failed')
			: fakeState === 'disabled' ? _('Disabled')
			: fakeState === 'empty' ? _('No entries')
			: fakeState.startsWith('applied') ? (whitelistActive === null ? _('Not checked') : whitelistActive ? _('Set is present') : _('Set is missing'))
			: whitelist.total === 0 ? _('No entries') : _('Not checked');
		const fakeSectionState = ['waiting', 'checking'].includes(fakeState) ? 'pending' : fakeState === 'disabled' ? 'disabled' : ['fallback', 'partial'].includes(fakeState) ? 'warning' : fakeState === 'error' || (fakeState.startsWith('applied') && whitelistActive === false) ? 'error' : fakeState.startsWith('applied') && whitelistActive !== null ? 'ok' : 'unknown';
		const fakeNote = providerIssueNote(fakeState, listDiagnostics.fakeip.issues);
		const groupedStatus = !groupedEnabled ? _('Disabled') : groupedState === 'waiting' || groupedState === 'checking' ? _('Waiting for providers')
			: groupedState === 'fallback' ? _('Previous list retained')
			: groupedState === 'partial' ? _('Partially applied')
			: groupedState === 'error' ? _('Update failed')
			: groupedState === 'disabled' ? _('Disabled')
			: groupedState === 'empty' ? _('No entries')
			: groupedState === 'not-applied' || groupedState === 'generated' ? _('Generated, not applied')
			: groupedState === 'applied' ? (groupedActive === null ? _('Not checked') : groupedActive ? _('Rules are active') : _('Not confirmed active'))
			: grouped.total === 0 ? _('No entries') : _('Not checked');
		const groupedSectionState = !groupedEnabled || groupedState === 'disabled' ? 'disabled' : ['waiting', 'checking'].includes(groupedState) ? 'pending' : ['fallback', 'partial', 'generated', 'not-applied'].includes(groupedState) ? 'warning'
			: groupedState === 'error' || (groupedState === 'applied' && groupedActive === false) ? 'error'
			: (groupedState === 'applied' && groupedActive !== null) || groupedState === 'empty' ? 'ok' : 'unknown';
		const groupedIssueNote = providerIssueNote(groupedState, listDiagnostics.grouped.issues);
		const groupedNotes = [];
		if (groupedIssueNote) groupedNotes.push(groupedIssueNote);
		if (skippedSummary.length) groupedNotes.push(E('p', { 'class': 'alert-message warning', 'style': 'margin:6px 0 0;padding:6px 8px;' }, [_('Parser notes: '), skippedSummary.join('; ')]));
		const groupedNote = groupedNotes.length ? E('div', {}, groupedNotes) : null;
		const groupedMetrics = parserReportAvailable
			? _('Accepted: %d · Skipped: %d · nft sets: %d · CIDR entries: %d').format(accepted, skipped.reduce((sum, row) => sum + (Number(row[2]) || 0), 0), grouped.sets.size, grouped.total)
			: _('Accepted: — · Skipped: — · nft sets: %d · CIDR entries: %d').format(grouped.sets.size, grouped.total);
		const listHeading = E('div', { class: 'asclash-diagnostics-list-heading' }, [
			E('h3', { class: 'asclash-diagnostics-heading' }, _('Rule-list generation and application')),
			E('div', { class: 'asclash-diagnostics-list-status' }, [
				statePill(listsState, listsStatus),
				E('span', { 'class': 'cbi-section-descr', 'style': 'margin:0;font-size:var(--asc-caption-size);line-height:18px;' }, compactDate(listDiagnostics.cycle.time || progressTime))
			])
		]);
		const listsCard = E('div', {}, [
			detailsPane(_('How to read the rule-list checks'), () => [
				E('p', {}, _('List status is based on the last generation cycle and the presence of the expected firewall objects. A retained list means ASClash is still using the last successful result. Open the provider details or the journal to see which input failed.')),
				E('p', {}, _('CIDR totals describe the generated data. Traffic counters and connection tests are separate checks.'))
			], listHeading),
			E('p', { class: 'asc-diag-intro' }, _('These checks compare the last generated lists with the active firewall sets.')),
			...(cycleResult ? [E('div', { class: 'asc-list-cycle' }, [
				E('strong', {}, _('Last list cycle')), E('span', {}, cycleResult),
				cycleSource ? E('small', {}, cycleSource) : null
			].filter(Boolean))] : []),
			configParserStatus(files[FILES.configParser]),
			E('div', { 'class': 'asclash-diagnostics-list-grid' }, [
				listSection(_('IP-CIDR list without conditions'), serviceRunning === true ? fakeSectionState : 'unknown',
					serviceRunning === true ? fakeStatus : _('Not checked'),
					_('CIDR entries: %d · Providers: %d').format(whitelist.total, whitelist.providers.length), fakeNote),
				listSection(_('IP-CIDR list with AND conditions'), serviceRunning === true ? groupedSectionState : 'unknown',
					serviceRunning === true ? groupedStatus : _('Not checked'), groupedMetrics, groupedNote)
			]),
			detailsPane(_('Processing performance'), () => [
						E('p', { 'class': 'cbi-section-descr' }, _('Last rule-list cycle. Timings include nested stages and must not be added together. Clock resolution: approximately 10 ms.')),
						...firewallPlanRows(listDiagnostics),
						!listDiagnostics.performance.timings.length && !listDiagnostics.performance.cache.length &&
							!Object.keys(listDiagnostics.performance.subscription).length
							? E('p', { class: 'cbi-section-descr' }, _('No timing data yet. Run a rule-list update to collect measurements.')) : null,
						E('div', {}, listDiagnostics.performance.timings.map(row => E('div', {},
							performanceStageLabel(row.stage) + ': ' + _('%d ms · Calls: %d · Errors: %d').format(row.ms, row.calls, row.errors)))),
						E('div', {}, listDiagnostics.performance.cache.map(row => E('div', {},
							performanceStageLabel(row.stage) + ': ' + (row.outcome === 'hit' ? _('Cache hit') : _('Cache miss')) + ' × ' + row.count))),
						listDiagnostics.performance.subscription.servers ? E('div', {}, _('Subscription servers: %d · Unique addresses: %d').format(listDiagnostics.performance.subscription.servers.total, listDiagnostics.performance.subscription.servers.unique)) : null,
						listDiagnostics.performance.subscription.dns ? E('div', {}, _('Subscription DNS lookups: %d · Failed: %d').format(listDiagnostics.performance.subscription.dns.total, listDiagnostics.performance.subscription.dns.unique)) : null,
						listDiagnostics.performance.subscription.provider_errors && listDiagnostics.performance.subscription.provider_errors.total ? E('div', {}, _('Subscription provider read failures: %d').format(listDiagnostics.performance.subscription.provider_errors.total)) : null
					].filter(Boolean), null, 'asclash-diagnostics-detail-card')
		]);

		const modeLabel = view_asclash_utils.proxyModeLabel(proxyMode);
		const modeChecks = proxyMode === 'redirect_tun' || proxyMode === 'redirect_tproxy'
			? [[_('Firewall chains'), nftOk], [_('TCP REDIRECT'), redirectReady], [_('UDP policy rule'), tunRule],
				...(proxyMode === 'redirect_tun' ? [[_('TUN interface'), tunInterface], [_('UDP route via clash-tun'), tunRoute101]] : [[_('Local route in table 101'), udpLocalRoute]])]
			: proxyMode === 'mixed'
			? [[_('Firewall chains'), nftOk], [_('TPROXY rule and local route'), both(tproxyRule, localRoute100)], [_('UDP policy rule'), tunRule], [_('TUN interface'), tunInterface], [_('UDP route via clash-tun'), tunRoute101]]
			: proxyMode === 'tun'
				? [[_('Firewall chains'), nftOk], [_('Policy rule'), tproxyRule], [_('TUN interface and route'), both(tunInterface, tunRoute100)]]
				: proxyMode === 'tproxy'
					? [[_('Firewall chains'), nftOk], [_('TPROXY rule'), tproxyRule], [_('Local route in table 100'), localRoute100]]
					: [[_('Configured network mode'), false]];
		const sample = serviceRunning === true && data.clientRoute?.ok ? data.clientRoute.output : '';
		const marks = proxyMode === 'mixed' ? ['mark1', 'mark3'] : [proxyMode.startsWith('redirect_') ? 'mark3' : 'mark1'];
		const results = sample.split('\n');
		const conflict = marks.some(mark => results.includes(mark + '|conflict'));
		const routeLabel = conflict ? _('Routing conflict') :
			marks.every(mark => results.includes(mark + '|ok')) ? _('Consistent') : _('Not checked');
		const blocks = data.blocks;
		const growing = blocks?.delta > 0;
		const markCount = name => (markChain?.ok ? markChain.output : '').split('\n').reduce((sum, rule) =>
			sum + (rule.includes(name) ? Number(/counter packets (\d+)/.exec(rule)?.[1] || 0) : 0), 0);
		const restored = markCount('asclash-fakeip-restored');
		const external = markCount('asclash-external-policy');
		const externalOnly = serviceRunning === true && external > 0 &&
			['asclash-full-tcp', 'asclash-full-udp'].every(name => markChain.output.includes(name) && !markCount(name));
		const externalWarning = externalOnly ? _('External marks detected, but full interception has recorded no TCP or UDP packets. Check VPN and Multi-WAN policies.') : '';
		const blockedLabel = blocks ? _('Fake-IP packets blocked on an unexpected route: %d').format(blocks.total) : '';
		const increase = growing ? _('New Fake-IP packets blocked since the previous check: %d').format(blocks.delta) : '';
		const routeDetails = serviceRunning !== true ? [] : [
			_('Last LAN route check: %s').format(routeLabel),
			restored ? _('Fake-IP packets with corrected marks: %d').format(restored) : '',
			external ? _('Packets left to external routing policies: %d').format(external) : '',
			blockedLabel,
			blocks?.lan != null ? _('Blocked Fake-IP packets from LAN: %d, from router: %d').format(blocks.lan, blocks.router) : '',
			increase, externalWarning
		].filter(Boolean);
		const missingModeChecks = modeChecks.filter(([, ok]) => ok === false).map(([label]) => label);
		const routingOk = missingModeChecks.length ? false : modeChecks.some(([, ok]) => ok === null) ? null : true;
		const modeCard = card(_('Network mode consistency'), E('div', {}, [
			E('p', { class: 'asc-diag-intro' }, _('Compare the selected mode with active firewall rules and routes.')),
			E('div', { class: 'asclash-diagnostics-row' }, [_('Configured mode'), E('strong', {}, modeLabel),
				serviceRunning !== true ? statePill('unknown', serviceRunning === false ? _('Service stopped') : _('Not checked')) :
					conflict ? statePill('error', routeLabel) : statusPill(routingOk, _('Consistent'), _('Mismatch'))]),
			serviceRunning === true ? E('div', { class: 'asclash-diagnostics-grid' }, modeChecks.map(([label, ok]) =>
				E('div', { class: 'asclash-diagnostics-tile asclash-diagnostics-row' }, [E('span', { class: 'asclash-diagnostics-label' }, label), statusPill(ok, _('Present'), _('Missing'))]))) : null,
			serviceRunning === true ? E('div', { class: 'asclash-route-sample' }, [
				...routeDetails.map(text => E('div', {}, text)),
				blocks?.total && !growing && !conflict ? statePill('info', blocks.delta === null ?
					_('First sample. Refresh to check for new blocks.') : _('No new Fake-IP blocks since the previous check.')) : null,
				E('small', {}, _('Refresh diagnostics to check the marked route for one LAN neighbour. Counters cover the lifetime of the rules.')),
				conflict ? E('p', { class: 'alert-message warning' },
					_('Check the priority of VPN and Multi-WAN rules. A client route can bypass ASClash even when its routing tables are present.')) : null
			].filter(Boolean)) : null,
			serviceRunning === true && routingOk === false ? E('p', { 'class': 'alert-message warning', 'style': 'margin:10px 0 0;' }, [_('Missing or inconsistent components: %s. Compare the configured mode with the active nftables chains, ip rules, routes and TUN interface; after changing network-mode settings, restart the Clash service.').format(missingModeChecks.join(', '))]) : null,
			detailsPane(_('Raw network details'), async () => {
				const [rawRouting, flowtables, dnsRules] = await Promise.all([
					readRoutingChecks(Object.keys(routingCommands), data),
					command('/usr/sbin/nft', ['list', 'flowtables']),
					dnsRedirect ?? readForcedDnsRules()
				]);
				const { route100, route101, tunLink } = rawRouting;
				return [
					E('h4', {}, _('nftables chains')), E('pre', { 'style': 'text-align:left;white-space:pre-wrap;overflow-wrap:anywhere;max-height:180px;overflow:auto;' }, nft.output || nft.error || _('No output')),
					E('h4', {}, _('nftables flowtables')), E('pre', {}, flowtables.output || flowtables.error || _('No output')),
					E('h4', {}, _('ip rule')), E('pre', { 'style': 'text-align:left;white-space:pre-wrap;overflow-wrap:anywhere;max-height:180px;overflow:auto;' }, rules.output || rules.error || _('No output')),
					E('h4', {}, _('Routing table 100')), E('pre', { 'style': 'text-align:left;white-space:pre-wrap;overflow-wrap:anywhere;' }, route100.output || route100.error || _('Empty')),
					E('h4', {}, _('Routing table 101')), E('pre', { 'style': 'text-align:left;white-space:pre-wrap;overflow-wrap:anywhere;' }, route101.output || route101.error || _('Empty')),
					E('h4', {}, _('TUN interface')), E('pre', { 'style': 'text-align:left;white-space:pre-wrap;overflow-wrap:anywhere;' }, tunLink.output || tunLink.error || _('Not present')),
					E('h4', {}, _('Forced DNS redirect rules (TCP/UDP 53)')), E('pre', { 'style': 'text-align:left;white-space:pre-wrap;overflow-wrap:anywhere;max-height:180px;overflow:auto;' },
						[dnsRules.output || dnsRules.error, dnsRules.guard?.output || dnsRules.guard?.error].filter(Boolean).join('\n') || _('No output')),
					(['tun', 'mixed', 'redirect_tun'].includes(proxyMode) ? E('p', { 'class': 'cbi-section-descr' }, _('On a virtual TUN interface, state UNKNOWN alone is not an error. Check the UP flag and active route as well.')) : null)
				].filter(Boolean);
			}, null, 'asclash-diagnostics-detail-card')
		].filter(Boolean)), undefined, {
			title: _('How to read the network checks'),
			content: () => [
				E('p', {}, _('These checks compare the selected mode with the active nftables chains, policy rules, routes and TUN interface. Open Raw network details to inspect a missing component.')),
				E('p', {}, _('Matching rules and routes confirm the router configuration. Site availability also depends on DNS answers, the core and the upstream proxy.'))
			]
		});


		const bypassSuspended = (files[FILES.deviceBypassState] || '').trim() === 'suspended';
		const bypassConfigured = data.bypass.length > 0;
		const bypassReady = row => !bypassSuspended && data.listener === true &&
			row.direct !== null && row.udp !== null && row.tcp !== null;
		const bypassHealthy = serviceRunning === true && bypassConfigured && data.bypass.every(bypassReady);
		const bypassStatus = !bypassConfigured ? statePill('unknown', _('No devices selected for bypass.'))
			: serviceRunning === false ? statePill('unknown', _('Service stopped'))
			: serviceRunning !== true || data.listener === null ? statePill('unknown', _('Not checked'))
			: statusPill(bypassHealthy, _('Active'), _('Not confirmed active'));
		const dnsHelp = {
			title: _('How to read DNS diagnostics'),
			content: () => [
				E('p', {}, _('Forced DNS counters show matches for the TCP and UDP port 53 rules. Bypass counters show why packets skipped redirection. A counter increase confirms a firewall match; it does not confirm a DNS answer or measure encrypted DNS.')),
				E('p', {}, _('The loopback address is the local WAN DNS listener. The upstream list shows where that listener forwards queries. Use the DNS listener checks to test the response.'))
			]
		};
		const dnsUpstreamIssues = data.dnsUpstreamIssues || [];
		const dnsUpstreamMissing = dnsUpstreamIssues.includes('managed-upstream-missing');
		const competingDnsUpstream = dnsUpstreamIssues.includes('competing-upstream');
		const systemDnsWarning = dnsUpstreamIssues.includes('system-resolver-enabled')
			? _('dnsmasq can also use system DNS servers. Some queries may bypass the core DNS and its Fake-IP policy.')
			: null;
		const recovery = data.recovery || { state: 'unknown' };
		const recoveryTone = recovery.state === 'error' ? 'error'
			: ['waiting-wan', 'retry-delay', 'dns-fallback'].includes(recovery.state) ? 'warning'
			: recovery.state === 'monitoring' ? 'ok' : 'unknown';
		const recoveryEvent = {
			'dns-fallback': _('Switched DNS to dnsmasq'),
			'dns-fallback-failed': _('Restored dnsmasq could not resolve external names'),
			'dns-fallback-unknown': _('Could not verify restored DNS'),
			'dns-restored': _('Restored forwarding to Mihomo DNS'),
			'wan-retry': _('Retried Clash startup after WAN recovery'),
			'network-restored': _('Released interception after a Clash failure')
		}[recovery.event];
		const dnsCard = card(_('DNS and device bypass'), E('div', {}, [
			E('p', { class: 'asc-diag-intro' }, _('Mihomo handles regular requests. Devices set to bypass it use WAN DNS on port 1053.')),
			...(data.forcedDnsIngressRisk ? [E('p', { class: 'alert-message warning' },
				_('An input rule or zone policy may block redirected DNS. Check TCP and UDP port 53 from a client on the affected network.'))] : []),
			...(dnsUpstreamMissing ? [E('p', { class: 'alert-message warning' },
				_('The Mihomo DNS server is missing from dnsmasq.'))] : []),
			...(competingDnsUpstream ? [E('p', { class: 'alert-message warning' },
				_('dnsmasq has another global DNS server. Some queries may bypass the core DNS and its Fake-IP policy.'))] : []),
			...(systemDnsWarning ? [E('p', { class: 'alert-message warning' }, systemDnsWarning)] : []),
			E('div', { class: 'asclash-diagnostics-grid' }, [
				E('div', { class: 'asclash-diagnostics-tile' }, [
					E('div', { class: 'asclash-diagnostics-row' }, [_('Forced DNS'), forceDnsStatusPill]),
					...(forceDnsEnabled && serviceRunning === true ? [forceDnsCounterText] : []),
					...(data.encryptedDns ? [E('div', { class: 'asclash-diagnostics-dns-counters' },
						[data.encryptedDns.title + ' — ' + data.encryptedDns.text])] : [])
				]),
				E('div', { class: 'asclash-diagnostics-tile' }, [
					E('div', { class: 'asclash-diagnostics-row' }, [
						_('DNS via WAN'),
						files[FILES.settings] == null ? statePill('unknown', _('Not checked')) : !data.wanDnsEnabled ? statePill('unknown', _('Disabled')) :
							!data.wanDnsChecked ? statePill('unknown', _('Not checked')) :
								statusPill(!!data.wanDns, _('Active'), _('Missing'))
					]),
					...(data.wanDnsEnabled && data.wanDns ? [
						E('div', { class: 'asclash-diagnostics-row' }, E('code', {}, data.wanDns[1])),
						...(data.wanDns[2] ? [
							E('div', { class: 'asclash-diagnostics-row' }, _('Upstream DNS: %s').format(data.wanDns[2].split(',').join(', ')))
						] : [])
					] : [])
				])
			]),
			E('div', { class: 'asclash-diagnostics-row' }, [_('DIRECT device bypass'), bypassStatus]),
			data.bypass.length ? E('p', {}, [
				_('Separate DNS listener'), ' ', data.listener == null
					? statePill('unknown') : statusPill(data.listener, _('Active'), _('Missing'))
			]) : null,
			data.bypass.length && bypassSuspended
				? E('p', { class: 'alert-message warning' }, _('Suspended: separate DNS unavailable')) : null,
			data.bypass.length ? E('div', { class: 'asclash-diagnostics-bypass' }, data.bypass.map(row => E('div', {}, [
				E('strong', {}, row.address), ' ',
				serviceRunning === true && bypassReady(row)
					? statePill('ok', _('Active')) : statePill('unknown', _('Not confirmed active')),
				E('div', {}, _('Packets: DIRECT %s · DNS UDP %s · DNS TCP %s').format(
					formatBypassPackets(row.direct, row.previous?.direct),
					formatBypassPackets(row.udp, row.previous?.udp),
					formatBypassPackets(row.tcp, row.previous?.tcp)))
			]))) : null
		].filter(Boolean)), undefined, dnsHelp);
		const dnsProblem = data.encryptedDns?.warning || forceDnsTone === 'warning' || dnsUpstreamMissing || competingDnsUpstream || systemDnsWarning ||
			(data.wanDnsEnabled && data.wanDnsChecked && !data.wanDns) ||
			(bypassConfigured && data.listener !== null && !bypassHealthy);
		const recoveryLabel = view_asclash_utils.recoveryStatusLabel(recovery, serviceRunning);
		const serviceTone = serviceRunning == null ? 'unknown' : serviceRunning ? 'ok' : 'warning';
		const serviceLabel = serviceRunning == null ? _('Not checked') : serviceRunning ? _('Service running') : _('Service stopped');
		const apiTone = serviceRunning === true ? api.state : 'unknown';
		const apiLabel = apiTone === 'ok' ? _('API reachable') : apiTone === 'error' ? _('Problem') :
			apiTone === 'warning' ? _('Needs attention') : _('Not checked');
		const routingLabel = conflict ? routeLabel : serviceRunning !== true || routingOk === null ? _('Not checked') :
			routingOk ? _('Consistent') : _('Mismatch');
		const attention = [];
		if (serviceRunning === false) attention.push([serviceTone, _('ASClash status'), serviceLabel, 'network']);
		if (serviceRunning === true) {
			if (api.state !== 'ok') attention.push([api.state, _('Mihomo API'), api.detail || _('Not checked'), 'network']);
			if (conflict || routingOk === false) attention.push(['error', _('Network mode'), routingLabel, 'network']);
			if (growing && !conflict) attention.push(['warning', _('Traffic interception'), increase, 'network']);
			if (externalOnly) attention.push(['warning', _('Traffic interception'), externalWarning, 'network']);
			if (['error', 'warning'].includes(listsState)) attention.push([listsState, _('Rule-list generation and application'), listsStatus, 'lists']);
			if (data.encryptedDns?.warning) attention.push(['warning', data.encryptedDns.title, data.encryptedDns.text, 'dns']);
			if (forceDnsTone === 'warning') attention.push(['warning', _('Forced DNS'), forceDnsState, 'dns']);
			if (dnsUpstreamMissing) attention.push(['warning', _('DNS and device bypass'), _('The Mihomo DNS server is missing from dnsmasq.'), 'dns']);
			if (competingDnsUpstream) attention.push(['warning', _('DNS and device bypass'), _('Another global DNS upstream is configured'), 'dns']);
			if (systemDnsWarning) attention.push(['warning', _('DNS and device bypass'), systemDnsWarning, 'dns']);
			if (data.wanDnsEnabled && data.wanDnsChecked && !data.wanDns)
				attention.push(['warning', _('DNS via WAN'), _('Missing'), 'dns']);
			if (bypassConfigured && data.listener !== null && !bypassHealthy)
				attention.push(['warning', _('DIRECT device bypass'), _('Not confirmed active'), 'dns']);
		}
		if (['warning', 'error'].includes(recoveryTone))
			attention.push([recoveryTone, _('Automatic recovery'),
				recovery.state === 'error' && recovery.event?.startsWith('dns-fallback-') ? recoveryEvent || recoveryLabel : recoveryLabel, 'events']);
		const [dnsTone, dnsLabel] = dnsProbeStatus(dnsTargets);
		if (dnsTargets && dnsTone !== 'ok') attention.push([dnsTone, _('DNS listener checks'), dnsLabel, 'dns']);
		// Pending probes and unavailable readings have their own neutral status.
		const actionable = attention.filter(([tone]) => tone === 'error' || tone === 'warning')
			.sort(([a], [b]) => Number(b === 'error') - Number(a === 'error'));
		const overviewItems = [
			{ target: 'dns', title: _('DNS'), tone: dnsProblem && dnsTone !== 'error' ? 'warning' : dnsTone,
				label: dnsProblem && dnsTone !== 'error' ? _('Needs attention') : dnsLabel, detail: _('Last router DNS test') },
			{ target: 'network', title: _('Traffic interception'), tone: conflict ? 'error' : serviceRunning !== true || routingOk === null
				? 'unknown' : !routingOk ? 'error' : growing || externalOnly ? 'warning' : 'ok',
				label: routingOk && !conflict && (growing || externalOnly) ? _('Needs attention') : routingLabel, detail: modeLabel },
			{ target: 'lists', title: _('Rule lists'), tone: listsState, label: listsStatus, detail: cycleResult },
			{ target: 'events', title: _('Automatic recovery'), tone: recoveryTone, label: recoveryLabel,
				detail: recovery.retryAt ? _('Next startup attempt from %s').format(compactDate(recovery.retryAt))
					: recovery.checkedAt ? _('Last recovery check: %s').format(compactDate(recovery.checkedAt)) : '' }
		];
		const priorities = E('div', { class: 'asc-priorities' }, [
			actionable.length ? E('ul', { class: 'asclash-diagnostics-attention' },
				actionable.map(([tone, label, detail, target]) => E('li', { 'data-state': tone }, [
					E('a', { href: '#asclash-diag-' + target }, label), ' · ', detail
				]))) : null
		].filter(Boolean));
		const overview = card(_('Overall status'), E('div', {}, [
			E('div', { class: 'asclash-diagnostics-runtime' }, [
				E('span', {}, [_('ASClash status'), statePill(serviceTone, serviceLabel)]),
				E('span', {}, [_('Mihomo API'), statePill(apiTone, apiLabel)])
			]),
			E('div', { class: 'asclash-diagnostics-overview' }, overviewItems.map(({ target, title, tone, label, detail }) =>
				E('a', { href: '#asclash-diag-' + target, 'data-target': target }, [
					E('strong', {}, title), tone !== 'ok' ? statePill(tone, label) : null, detail ? E('small', {}, detail) : null
				].filter(Boolean)))),
			recoveryEvent && recovery.eventAt ? E('a', { class: 'asclash-diagnostics-last-event', href: '#asclash-diag-events' }, [
				E('strong', {}, _('Last recovery action')), ' · ', recoveryEvent, ' · ', compactDate(recovery.eventAt)
			]) : null
		].filter(Boolean)));
		const listsEvent = [cycleResult || listsStatus, cycleSource].filter(Boolean).join(' · ');
		const events = E('div', { class: 'asclash-diagnostics-events' }, [
			[_('Last configuration application'), [applicationOperation(application), applicationResult(application)[1]].filter(Boolean).join(' · '), application?.time],
			[_('Last list cycle'), listsEvent, listDiagnostics.cycle.time || progressTime],
			[_('Last recovery action'), recoveryEvent || _('Not checked'), recovery.eventAt]
		].sort((left, right) => (right[2] || 0) - (left[2] || 0)).map(event => diagnosticEvent(...event)));
		const summary = { items: overviewItems, serviceTone, apiTone, routeDetails,
            issues: actionable.map(entry => entry[3]), service: serviceLabel, api: apiLabel,
			checkedAt: files[FILES.settings] == null ? '' : data.checkedAt,
			mode: modeLabel, forceDns: forceDnsState, plain: fakeStatus, grouped: groupedStatus,
			listsEvent, listsTime: listDiagnostics.cycle.time || progressTime,
			recoveryEvent: recoveryEvent || _('Not checked'), recoveryTime: recovery.eventAt };
		return { priorities, overview, modeCard, listsCard, dnsCard, events, summary, proxyMode };
	},

	render: function(initial) {
		let current = initial;
		let polling = false;
		let probing = false;
		let stale = false;
		let summary, core, application, dnsTargets, lanResult;
		const light = view_asclash_utils.isLightTheme();
		const lastCheck = E('div', { class: 'cbi-section-descr', 'aria-live': 'polite' });
		const installedCore = E('div', { class: 'cbi-section-descr' });
		const refreshCore = async () => {
			const status = await L.resolveDefault(coreIdentity.installedStatus(), null);
			core = status?.detected ? { kind: coreIdentity.coreName(status.kind), version: status.version } : null;
			installedCore.textContent = _('Installed core: %s').format(core ? [core.kind, core.version].join(' ') : _('Unknown'));
		};
		refreshCore();
		let applicationRead = 0;
		const readApplication = async () => {
			const request = ++applicationRead;
			const result = parseApplyDiagnostics(await read('/tmp/asclash-config-apply.last'));
			if (request === applicationRead) {
				application = result;
				update(current, false);
			}
			return result;
		};
		const applyReport = applyDiagnosticsCard(readApplication);
		let operationRows = [], operationTone = 'pending', operationRead = 0;
		const operations = detailsPane(_('Core and URL configuration'), () => operationRows);
		const operationBox = E('div', { id: 'asclash-diag-operations' }, [operations]);
		const operationAlert = E('div', { class: 'asc-operation-alert' });
		const refreshOperations = async () => {
			const request = ++operationRead;
			const result = await command('/opt/clash/bin/asclash-operations', ['status']);
			if (request !== operationRead) return;
			operationRows = operationDetails(result);
			const warnings = operationRows.filter(row => row.querySelector('[data-tone=warning]'));
			operationTone = warnings.length ? 'warning' :
				result.ok && /^runtime=(matched|stopped)$/m.test(result.output) &&
				/^schedule=(matched|disabled)$/m.test(result.output) ? 'ok' : 'unknown';
			operationAlert.replaceChildren(...warnings.map(row =>
				E('a', { href:'#asclash-diag-operations', click: () => { operations.open = true; } },
					row.querySelector('strong').textContent + ' · ' + row.querySelector('[data-tone]').textContent)));
			operationAlert.hidden = !warnings.length;
			if (operations.open) await operations.refreshDiagnosticsContent();
			showIssues();
		};
		operations.id = 'asclash-operations';
		operations.classList.add('asc-fold', 'asc-diag-group');
		operations.querySelector('summary').replaceChildren(
			E('strong', {}, _('Core and URL configuration')), E('span', { class:'asc-result' }));
		readApplication();
		const refresh = E('button', { type: 'button', class: 'btn', click: () => Promise.all([
			refreshDiagnostics(true), refreshCore(), maintenance.cached(), refreshOperations(), applyReport.open ? applyReport.refreshDiagnosticsContent() : readApplication()
		]) }, _('Refresh diagnostics'));
		const copyAlert = view_asclash_utils.createInlineAlert(light);
		const reportField = E('textarea', { class: 'asclash-diagnostics-report', readonly: '', hidden: '',
			'aria-label': _('Diagnostics report'), rows: 7 });
		const copy = E('button', { type: 'button', class: 'btn', click: async () => {
			copy.disabled = true;
			reportField.hidden = true;
			try {
				const text = formatDiagnosticsReport(summary, view_asclash_utils.ASCLASH_VERSION, core, application, dnsTargets, lanResult);
				const copied = await copyDiagnosticsReport(text, reportField);
				if (copied && !reportField.hidden) {
					reportField.hidden = true;
					copy.disabled = false;
					copy.focus();
				}
				copyAlert.show(copied ? _('Diagnostics report copied') : _('Copy the selected report manually.'), copied ? 'success' : 'warning');
			} finally {
				copy.disabled = false;
			}
		} }, _('Copy diagnostics report'));
		const autoRefresh = E('input', { type: 'checkbox', class: 'asclash-switch' });
		autoRefresh.checked = true;
		const listAlert = view_asclash_utils.createInlineAlert(light);
		const checkLists = E('button', { type: 'button', class: 'btn cbi-button-action', 'data-action': 'refresh', click: async () => {
			if (polling || probing) {
				listAlert.show(_('Check in progress'));
				return;
			}
			checkLists.disabled = true;
			listAlert.show(_('Checking…'));
			try {
				if (!await refreshDiagnostics()) {
					listAlert.show(_('Diagnostics refresh failed'), 'error');
					return;
				}
				const { tone, label } = summary.items.find(item => item.target === 'lists');
				listAlert.show(label, tone === 'ok' ? 'success' : tone === 'error' ? 'error' :
					tone === 'warning' ? 'warning' : 'pending');
			} finally {
				checkLists.disabled = false;
			}
		} }, _('Check rule lists'));
		const lanAlert = view_asclash_utils.createInlineAlert(light);
		const tproxyAlert = view_asclash_utils.createInlineAlert(light);
		const lanProbe = E('button', { type: 'button', class: 'btn cbi-button-action', 'data-action': 'refresh', click: async () => {
			probing = true;
			lanProbe.disabled = probe.disabled = true;
			lanResult = null;
			lanAlert.show(_('Checking…'));
			try {
				const [tone, result] = await sampleLanTraffic(() => lanAlert.show(_('Open a new IPv4 connection from a LAN device now.')));
				lanResult = result;
				lanAlert.show(result, tone);
			} catch (_e) {
				lanAlert.show(_('Diagnostics refresh failed'), 'error');
			} finally {
				probing = false;
				lanProbe.disabled = probe.disabled = false;
			}
		} }, _('Test LAN traffic'));
		const probe = E('button', { type: 'button', class: 'btn cbi-button-action', 'data-action': 'refresh', click: async () => {
			probing = true;
			lanProbe.disabled = probe.disabled = true;
			try {
				await runTproxyProbe(current.files[FILES.settings] || '', (message, state) => {
					tproxyAlert.show(message, state === 'ok' ? 'success' : state === 'error' ? 'error' :
						state === 'warning' ? 'warning' : 'pending');
				});
			} catch (_e) {
				tproxyAlert.show(_('The TPROXY test could not complete; check API access and system diagnostics.'), 'error');
			} finally {
				probing = false;
				lanProbe.disabled = probe.disabled = false;
			}
		} }, _('Test TPROXY reception'));
		const tproxyDetails = E('details', { class: 'asclash-diagnostics-detail-card asc-fold' }, [
			E('summary', {}, _('TPROXY reception test')),
			E('div', { class: 'asclash-diagnostics-content' }, [
				E('p', {}, _('Open a new TCP connection from a LAN device while the test is running.')),
				E('p', {}, _('This check helps verify that Mihomo accepts client TCP traffic redirected through TPROXY, including on kernels or firmware with possible transparent-proxy compatibility issues. It observes current connections only; it does not generate traffic or change firewall rules, and it does not test UDP/QUIC.')),
				E('div', { class: 'asclash-diagnostics-actions' }, [probe]), tproxyAlert.element
			])
		]);
		const probeCard = card(_('LAN traffic test'), E('div', { class: 'asclash-diagnostics-content' }, [
			E('p', {}, _('Open a new IPv4 connection from a LAN device to collect a sample. Selective interception requires observing both marked traffic and bypass. Firewall marks do not confirm delivery to Mihomo.')),
			E('div', { class: 'asclash-diagnostics-actions' }, [lanProbe]), lanAlert.element, tproxyDetails
		]));
		const journal = detailsPane(_('Recent parser and firewall messages'), async () => {
				const result = await command('/sbin/logread', ['-e', 'clash']);
				const warnings = result.output.split(/\r?\n/).filter(line => {
					const entry = view_asclash_utils.parseClashLogEntry(line);
					return entry && (entry.source === 'clash-rules' || entry.source === 'asclash-fw4') &&
						(view_asclash_utils.isClashLogWarning(entry.level) || view_asclash_utils.isClashLogError(entry.level));
				}).slice(-30).map(formatDiagnosticLogLine);
				return warnings.length ? [E('pre', {}, warnings.join('\n'))] : [E('p', {},
					result.code == null ? _('Diagnostics refresh failed') : _('No parser or firewall warnings found in the current system log buffer.'))];
			});
		const slots = Object.fromEntries(['priorities', 'overview', 'modeCard', 'listsCard', 'dnsCard', 'events'].map(key => [key, E('div')]));
		const icon = (path, teal = false) => {
			const stroke = teal ? (light ? '087453' : '63e1bc') : (light ? '245bcc' : '93bdff');
			return `url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23${stroke}' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='${path}'/%3E%3C/svg%3E")`;
		};
		slots.overview.className = 'asclash-diagnostics-overall';
		let onlyIssues = false;
		let maintenanceTone = 'unknown';
		const maintenance = maintenanceCard(light, tone => {
			maintenanceTone = tone;
			if (summary) showIssues();
		});
		maintenance.cached();
		const totals = E('div', { class: 'asc-check-counts' });
		const issueCount = E('strong', { class:'asc-issue-count' });
		const tips = E('div', {});
		const advice = E('details', { class: 'asc-advice asc-fold' }, [E('summary', {}, _('What to check')), tips]);
		let firstReport = true;
		const filter = E('button', { class: 'btn', type: 'button', 'aria-pressed': 'false', click: () => {
			onlyIssues = !onlyIssues;
			filter.setAttribute('aria-pressed', String(onlyIssues));
			showIssues();
		} }, _('Only problems'));
		const root = E('div', { class: 'asclash-diagnostics' }, [
			E('style', {}, view_asclash_utils.viewStyles('.asclash-diagnostics', '.asclash-diagnostics-card', light) + `
				.asclash-diagnostics {
					--diag-card:var(--asc-surface);
					--diag-ink:var(--asc-text);
					--diag-muted:var(--asc-muted);
					--diag-edge:var(--asc-border);
					--diag-bg:var(--asc-bg);
					--diag-accent:var(--asc-accent);
					--diag-ok:var(--asc-ok);
					--diag-warn:var(--asc-warn);
					--diag-error:var(--asc-error);
					container:as-diag / inline-size; min-width:0; overflow-wrap:anywhere;
					font:var(--asc-body); color:var(--diag-ink);
				}
				.asclash-diagnostics [hidden] { display:none!important; }
				.asclash-diagnostics :is(button,a,summary,input,textarea):focus-visible {
					outline:2px solid var(--diag-accent); outline-offset:3px;
				}
				.asclash-diagnostics .asclash-diagnostics-heading, .asclash-diagnostics-toolbar h2 {
					display:flex; align-items:center; gap:8px; margin:0 0 6px; padding:0;
					color:var(--diag-ink); font:var(--asc-section); text-align:left;
				}
				.asclash-diagnostics .asclash-diagnostics-heading {
					font:var(--asc-heading);color:var(--asc-heading-ink);letter-spacing:normal;text-transform:none;
					margin:0;min-width:0;overflow-wrap:anywhere;
				}
				.asclash-diagnostics-toolbar h2 { font:var(--asc-title); }
				.asclash-diagnostics-heading::before, .asclash-diagnostics-toolbar h2::before {
					content:""; flex:0 0 18px; height:18px;
					background:var(--diag-icon) center/17px no-repeat;
				}
				.asclash-diagnostics-toolbar { --diag-icon:${icon('M2 12h5l3-8 4 16 3-8h5')}; }
				.asclash-diagnostics-overall { --diag-icon:${icon('M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z')}; }
				[data-check="dns"], #asclash-diag-dns { --diag-icon:${icon('M3 4h18v6H3z M3 14h18v6H3z M7 7h1 M7 17h1', true)}; }
				[data-check="network"], #asclash-diag-network { --diag-icon:${icon('M9 3h6v5H9z M3 16h6v5H3z M15 16h6v5h-6z M12 8v4 M6 16v-4h12v4', true)}; }
				[data-check="lists"], #asclash-diag-lists { --diag-icon:${icon('M4 5h1 M9 5h11 M4 12h1 M9 12h11 M4 19h1 M9 19h11')}; }
				.asc-diag-group > summary::before {
					content:'';flex:none;width:18px;height:18px;background:var(--diag-icon) center/contain no-repeat;
				}
				.asc-diag-group > summary .asc-result { margin-inline-start:auto;max-width:52%; }
				.asc-diag-group.asc-fold > summary::after { margin-inline-start:4px; }
				.asclash-diagnostics .asc-diag-group > :not(summary) { padding:12px 14px;margin:0; }
				.asc-list-cycle { display:flex;align-items:baseline;flex-wrap:wrap;gap:4px 16px;margin:10px 0; }
				.asc-firewall-plan { margin:8px 0;padding:8px 12px;border-inline-start:3px solid var(--asc-accent);background:var(--asc-band);overflow-wrap:anywhere; }
				.asc-list-cycle small { color:var(--asc-muted);font-size:var(--asc-caption-size); }
				@container as-diag (max-width:640px) {
					.asc-list-cycle { display:grid;gap:4px; }
				}
				.asclash-diagnostics-meta { color:var(--diag-muted);font-size:var(--asc-caption-size); }
				#asclash-operations { --diag-icon:${icon('M5 5h14v14H5z M9 9h6v6H9z')}; }
				#asclash-diag-maintenance > section > .asclash-diagnostics-heading { display:none; }
				#asclash-operations .asclash-diagnostics-row { padding:7px 0;border-bottom:1px solid var(--diag-edge); }
				@container as-diag (max-width:480px) {
					.asclash-diagnostics .asc-diag-group > summary {
						display:grid;grid-template-columns:18px minmax(0,1fr) 12px;gap:4px 8px;
					}
					.asc-diag-group > summary::before { grid-area:1/1; }
					.asc-diag-group > summary > strong { grid-area:1/2; }
					.asc-diag-group > summary .asc-result { grid-area:2/2;max-width:100%;margin:0; }
					.asc-diag-group > summary::after { grid-area:1/3/3/4; }
					#asclash-operations .asclash-diagnostics-row { display:grid;gap:4px;justify-items:start; }
				}
				.asc-diag-group[hidden] { display:none; }
				.asclash-route-sample {
					display:grid; grid-template-columns:minmax(0,1fr); gap:5px;
					margin:12px 0; overflow-wrap:anywhere; font-variant-numeric:tabular-nums;
				}
				.asclash-route-sample > [data-tone=info] {
					justify-self:start; white-space:normal; max-width:100%; box-sizing:border-box;
					padding:5px 9px; border-radius:5px; line-height:1.45;
				}
				.asclash-route-sample > small { color:var(--diag-muted); line-height:1.5; }
				#asclash-diag-maintenance .asc-history > .asc-fold-body { padding:0 14px; }
				#asclash-diag-maintenance .asc-history .asc-operation:first-child { border-top:0; }
				#asclash-diag-maintenance .asc-history .asc-operation > * { min-width:0; overflow-wrap:anywhere; }
				@container as-diag (min-width:601px) {
					#asclash-diag-maintenance .asc-history .asc-operation {
						grid-template-columns:minmax(0,1fr) auto; gap:4px 16px; align-items:baseline;
					}
					#asclash-diag-maintenance .asc-history .asc-operation > :nth-child(2) {
						justify-self:end; font-variant-numeric:tabular-nums;
					}
					#asclash-diag-maintenance .asc-history .asc-operation > :nth-child(n+3) { grid-column:1/-1; }
				}
				#asclash-diag-maintenance .asc-operations {
					display:grid; grid-template-columns:repeat(auto-fit,minmax(min(100%,240px),1fr)); gap:12px;
				}
				#asclash-diag-maintenance .asc-operation {
					display:grid; align-content:start; justify-items:start; min-width:0; gap:4px;
					border-top:1px solid var(--diag-edge); padding:10px 0;
				}
				#asclash-diag-maintenance small { color:var(--diag-muted); font-size:13px; }
				#asclash-diag-maintenance .asc-storage { display:grid; gap:8px; margin:10px 0; }
				#asclash-diag-maintenance .asc-storage-row {
					display:grid; grid-template-columns:minmax(0,1fr) minmax(0,2fr) 6rem; gap:12px; align-items:center;
				}
				#asclash-diag-maintenance .asc-storage-row b { text-align:right; font-variant-numeric:tabular-nums; }
				#asclash-diag-maintenance .asc-storage-track { background:var(--diag-edge); height:8px; border-radius:6px; }
				#asclash-diag-maintenance .asc-storage-track span {
					display:block; height:100%; min-width:2px; background:var(--diag-accent); border-radius:6px;
				}
				@container as-diag (max-width:600px) {
					#asclash-diag-maintenance .asc-storage-row { grid-template-columns:minmax(0,1fr) auto; gap:4px; }
					#asclash-diag-maintenance .asc-storage-track { grid-column:1/-1; grid-row:2; }
				}
				[data-check="maintenance"], #asclash-diag-maintenance { --diag-icon:${icon('M4 7h16v13H4z M8 7V4h8v3 M8 13l3 3 5-6', true)}; }
				[data-check="events"], #asclash-diag-events { --diag-icon:${icon('M3 11a9 9 0 1 1 2 7 M3 5v6h6 M12 7v5l4 2')}; }
				.asclash-diagnostics-toolbar, .asclash-diagnostics-actions, .asclash-diagnostics-meta {
					display:flex; flex-wrap:wrap; align-items:center; gap:8px 12px;
				}
				.asclash-diagnostics-toolbar { justify-content:space-between; }
				.asclash-diagnostics-toolbar h2, .asclash-diagnostics-meta > div,
				.asclash-diagnostics-content > p, .asclash-diagnostics-content h4 { margin:0; }
				.asclash-diagnostics-meta { margin-top:8px; font-size:var(--asc-caption-size); color:var(--diag-muted); justify-content:space-between; }
				.asclash-diagnostics-meta [data-state=warning] { font-weight:600; }
				.asclash-diagnostics-toolbar label { display:inline-flex; align-items:center; gap:7px; cursor:pointer; margin:0; min-height:36px; }
				.asclash-diagnostics-toolbar button.btn:first-child { background:var(--asc-primary); border-color:var(--asc-primary); color:white; }
				.asclash-diagnostics-content { display:grid; gap:8px; min-width:0; }
				.asclash-diagnostics .asclash-diagnostics-probe-results {
					display:grid; gap:6px; margin:0; padding:0; list-style:none;
				}
				.asclash-diagnostics-probe-row {
					display:grid; grid-template-columns:minmax(0,1fr) minmax(0,2fr); gap:8px 12px;
					padding:10px 0; border-bottom:1px solid var(--diag-edge);
				}
				.asclash-diagnostics-probe-target { display:flex; flex-direction:column; align-items:flex-start; gap:4px; }
				.asclash-diagnostics-probe-target code { max-width:100%; white-space:normal; }
				.asclash-diagnostics-probe-transports {
					display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:6px 10px;
				}
				.asclash-diagnostics-probe-transport {
					min-width:0; border-inline-start:1px solid var(--diag-edge); padding-inline-start:10px;
				}
				@media (max-width:640px) {
					.asclash-diagnostics-probe-row { grid-template-columns:minmax(0,1fr); }
					.asclash-diagnostics-toolbar > .asclash-diagnostics-actions { flex-basis:100%; }
				}
				.asclash-diagnostics-list-grid, .asclash-diagnostics-bypass, .asclash-diagnostics-grid {
					display:grid; grid-template-columns:repeat(auto-fit,minmax(min(100%,290px),1fr)); gap:8px;
				}
				.asc-advice a { display:block;padding:4px; }
				.asc-check-bar,.asc-check-counts { display:flex;align-items:center;gap:6px;flex-wrap:wrap; }
				.asc-check-bar { margin-bottom:7px;justify-content:space-between; }
				.asc-check-counts > span { font:var(--asc-label);background:var(--asc-bg);border-radius:16px;padding:4px 10px;
					background:color-mix(in srgb,currentColor 10%,var(--asc-surface)); }
				@container (max-width:520px) {
					.asc-check-counts { width:100%;display:grid;grid-template-columns:repeat(2,minmax(0,1fr)); }
					.asc-check-counts > span { padding:5px 7px;border-radius:6px;align-self:stretch;display:flex;align-items:center; }
					.asc-check-bar .btn { width:100%; }
				}
				.asc-check-bar .btn[aria-pressed=true] { background:var(--asc-primary);color:white; }
				.asclash-diagnostics [hidden] { display:none!important; }
				.asclash-diagnostics-overview {
					display:grid; grid-template-columns:repeat(auto-fit,minmax(min(100%,188px),1fr)); gap:8px; margin-top:8px;
				}
				.asclash-diagnostics-overview > a, .asclash-diagnostics-bypass > div, .asclash-diagnostics-tile {
					padding:9px 0; border-bottom:1px solid var(--diag-edge);
					min-width:0; overflow-wrap:anywhere;
				}
				.asclash-diagnostics-overview > a {
					display:flex; flex-direction:column; align-items:flex-start; gap:3px;
					color:inherit; text-decoration:none; padding:9px 0;
				}
				.asclash-diagnostics-overview > a:hover, .asclash-diagnostics-overview > a:focus-visible {
					border-color:var(--diag-accent); color:var(--diag-accent);
				}
				.asclash-diagnostics-overview small { color:var(--diag-muted); font-size:var(--asc-caption-size); }
				@container as-diag (min-width:840px) {
					.asclash-diagnostics-overview { grid-template-columns:repeat(2,minmax(0,1fr));column-gap:32px; }
					.asclash-diagnostics-overview > a { flex-flow:row wrap;align-items:center;justify-content:space-between; }
					.asclash-diagnostics-overview small { flex-basis:100%; }
				}
				.asclash-diagnostics-runtime { display:flex; flex-wrap:wrap; gap:4px 14px; }
				.asclash-diagnostics-runtime > span { display:inline-flex; align-items:center; flex-wrap:wrap; gap:4px 7px; min-width:0; }
				.asc-operation-alert a {
					display:block;background:color-mix(in srgb,var(--asc-warn) 9%,transparent);
					color:var(--asc-warn);border-inline-start:3px solid currentColor;padding:8px 12px;margin:4px 0;
				}
				.asclash-diagnostics-attention {
					margin:8px 0 0;padding:0;list-style:none;
				}
				.asclash-diagnostics .alert-message.warning { color:var(--diag-warn);box-shadow:none;margin:0;border:0; }
				.asclash-diagnostics .alert-message.warning,
				.asclash-diagnostics-attention li {
					border-inline-start:3px solid currentColor;padding:10px 12px;background:var(--asc-bg);
					background:color-mix(in srgb,currentColor 10%,var(--asc-surface));border-radius:6px;
				}
				.asclash-diagnostics-attention li + li { margin-top:4px; }
				.asclash-diagnostics-attention a { color:inherit; font-weight:600; text-decoration:underline; }
				.asclash-diagnostics-last-event { display:block; margin-top:8px; }
				.asclash-diagnostics [id^="asclash-diag-"] { scroll-margin-top:90px; }
				.asclash-diagnostics-event { padding:6px 0 6px 10px; border-inline-start:2px solid rgba(127,127,127,.4); }
				.asclash-diagnostics-events { display:grid; gap:8px; }
				.asclash-diagnostics-report { box-sizing:border-box; width:100%; max-width:100%; resize:vertical; margin-bottom:12px; padding:10px; color:var(--diag-ink); background:var(--diag-bg); border:1px solid var(--diag-edge); border-radius:10px; }
				.asclash-diagnostics-report[hidden] { display:none; }
				@container as-diag (max-width:800px) {
					.asclash-diagnostics-overview { grid-template-columns:repeat(2,minmax(0,1fr)); }
					.asclash-diagnostics-toolbar > .asclash-diagnostics-actions { flex-basis:100%; }
				}
				@container as-diag (max-width:640px) {
					.asclash-diagnostics-toolbar label { min-height:44px; }
					.asclash-diagnostics-probe-row { grid-template-columns:minmax(0,1fr); }
					.asclash-diagnostics-actions button.btn { flex:1 1 40%; min-height:44px; }
					.asclash-diagnostics-toolbar label { flex-basis:100%; }
					.asclash-diagnostics-meta { gap:4px; }
				}
				@container as-diag (max-width:480px) {
					.asclash-diagnostics-overview, .asclash-diagnostics-probe-transports { grid-template-columns:minmax(0,1fr); }
					.asclash-diagnostics-overview > a { flex-flow:row wrap; justify-content:space-between; align-items:center; }
					.asclash-diagnostics-overview small { flex-basis:100%; }
				}
				.asclash-diagnostics-label { flex:1 1 8rem; min-width:0; overflow-wrap:break-word; }
				.asclash-diagnostics-pill {
					box-sizing:border-box; display:inline-block; max-width:100%; padding:3px 8px;
					border-radius:12px; background:rgba(127,140,160,.13); color:var(--diag-muted);
					font-size:var(--asc-caption-size); font-weight:600; white-space:normal; overflow-wrap:anywhere;
				}
				.asclash-diagnostics-pill[data-tone=ok] { color:var(--diag-ok); background:rgba(12,176,130,.11); }
				.asclash-diagnostics-pill[data-tone=warning] { color:var(--diag-warn); background:rgba(224,146,21,.13); }
				.asclash-diagnostics-pill[data-tone=info], .asclash-diagnostics-pill[data-tone=pending] { color:var(--diag-accent); background:rgba(60,124,245,.12); }
				.asclash-diagnostics-pill[data-tone=error] { color:var(--diag-error); background:rgba(229,64,92,.11); }
				.asclash-diagnostics-list-heading, .asclash-diagnostics-list-status {
					display:flex; flex-wrap:wrap; align-items:center; gap:6px 10px; min-width:0;
				}
				.asclash-diagnostics-list-status { border-inline-start:1px solid rgba(127,127,127,.55); padding-inline-start:10px; }
				.asclash-diagnostics-grid, .asclash-diagnostics-list-grid { margin:4px 0; }
				.asclash-diagnostics-row { display:flex; flex-wrap:wrap; align-items:center; gap:4px 8px; }
				.asclash-diagnostics-recovery-time { opacity:.8; min-width:0; overflow-wrap:anywhere; }
				.asclash-diagnostics-content > .asclash-diagnostics-actions:has(> h4) { justify-content:space-between; }
				.asclash-diagnostics-tile > .asclash-diagnostics-row + .asclash-diagnostics-row { margin-top:6px; }
				.asclash-diagnostics-dns-counters { display:grid; gap:6px; margin-top:6px; }
				.asclash-diagnostics-dns-counters ul { margin:2px 0 0; padding-inline-start:1.25em; }
				.asclash-diagnostics summary { cursor:pointer; padding:4px 0; }
				.asclash-diagnostics .asclash-diagnostics-help > summary {
					display:flex; align-items:center; flex-wrap:wrap; gap:6px 10px;
					list-style:none; padding:0; margin:0 0 6px;
				}
				.asclash-diagnostics-help > summary::-webkit-details-marker { display:none; }
				.asclash-diagnostics-help > summary::before { display:none; }
				.asclash-diagnostics .asclash-diagnostics-help > summary,
				.asclash-diagnostics .asclash-diagnostics-card > .asclash-diagnostics-heading {
					box-sizing:border-box;margin:12px 0 10px;padding:7px 8px 7px 11px;
					background:var(--asc-band);border-inline-start:var(--asc-edge);border-radius:2px;
				}
				.asclash-diagnostics h4 {
					font:var(--asc-section);color:var(--asc-text);padding-bottom:5px;
					border-bottom:1px solid;border-image:var(--asc-rule) 1;
				}
				.asclash-diagnostics .asc-check-counts span[data-count="0"] { color:var(--diag-muted);background:transparent; }
				.asclash-diagnostics .asc-diag-intro { color:var(--diag-muted);margin:4px 0 12px;font-size:13px; }
				#asclash-diag-dns > section { --diag-icon:${icon('M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14M15 15l6 6M7 10l2 2 4-4')}; }
				#asclash-diag-network > section { --diag-icon:${icon('M2 12h5l3-8 4 16 3-8h5', true)}; }
				.asclash-diagnostics-help {
					--asclash-help-accent:${light ? '#5b368f' : '#d8baff'};
					--asclash-help-border:${light ? '#8b63bb' : '#a57cd4'};
					--asclash-help-tint:${light ? 'rgba(91,54,143,.07)' : 'rgba(203,166,255,.08)'};
				}
				.asclash-diagnostics-help-label { margin-inline-start:auto; }
				.asclash-diagnostics-help > div {
					margin:8px 0; padding:10px 12px; border:1px solid var(--diag-edge);
					border-inline-start:3px solid var(--asclash-help-border); border-radius:4px;
					background:var(--asclash-help-tint); line-height:1.4;
				}
				.asclash-diagnostics-list-actions { margin-top:8px; }
				.asclash-diagnostics-help p { margin:0; }
				.asclash-diagnostics-help p + p { margin-top:6px; }
				.asclash-diagnostics .asc-fold .asc-fold > summary { min-height:44px;padding:8px 12px; }
				.asclash-diagnostics .asc-fold > .asclash-diagnostics-row { padding-inline:12px; }
				.asclash-diagnostics .asc-advice > div { padding:6px 12px; }
				.asclash-diagnostics-detail-card > div { padding:8px 10px; min-width:0; }
				.asclash-diagnostics pre { white-space:pre-wrap; overflow-wrap:anywhere; max-height:300px; overflow:auto; }
				.asclash-diagnostics [data-state=error] { color:${light ? '#a61e32' : '#ff9ba9'}; }
				.asclash-diagnostics [data-state=ok] { color:${light ? '#146c43' : '#89dbad'}; }
				.asclash-diagnostics [data-state=warning] { color:${light ? '#794808' : '#f4c57c'}; }
			`),
			E('section', { class: 'asclash-diagnostics-card' }, [
				E('div', { class: 'asclash-diagnostics-toolbar' }, [
					E('h2', {}, _('Diagnostics')),
					E('div', { class: 'asclash-diagnostics-actions' }, [
						refresh, copy, E('label', {}, [autoRefresh, _('Automatic refresh')])
					])
				]),
				E('div', { class: 'asclash-diagnostics-meta' }, [lastCheck, installedCore])
			]),
			copyAlert.element, reportField,
			E('div', { class: 'asc-check-bar' }, [totals, filter]), issueCount, slots.priorities, operationAlert, advice, slots.overview,
			E('div', { id: 'asclash-diag-dns' }, [slots.dnsCard, dnsProbeCard(light, value => {
				dnsTargets = value;
				update(current, false);
			})]),
			E('div', { id: 'asclash-diag-network' }, [slots.modeCard, probeCard]),
			E('section', { id: 'asclash-diag-lists', class: 'cbi-section asclash-diagnostics-card' }, [
				slots.listsCard, E('div', { class: 'asclash-diagnostics-actions asclash-diagnostics-list-actions' }, [checkLists]), listAlert.element
			]),
			operationBox, E('details', { class:'asc-fold asc-diag-group', 'data-check':'maintenance' }, [
				E('summary', {}, [E('strong', {}, _('File maintenance')), E('span', { class:'asc-result' })]),
				maintenance.element
			]),
			E('div', { id: 'asclash-diag-events' }, [card(_('Recent events'),
				E('div', { class: 'asclash-diagnostics-content' }, [slots.events, applyReport, journal]))]),
			view_asclash_utils.createVersionFooter()
		]);
		const groups = new Map([['maintenance', maintenance.element.parentElement], ['operations', operations]]);
		function updateGroup(group, tone, label, issue) {
			if (issue && !group.wasIssue) group.open = true;
			group.wasIssue = issue;
			group.querySelector('summary .asc-result').replaceChildren(statePill(tone, label));
		}
		root.addEventListener('click', event => {
			const link = event.target.closest('a[href^="#asclash-diag-"]');
			const group = link && groups.get(link.hash.slice('#asclash-diag-'.length));
			if (group) group.open = true;
		});
		function showIssues() {
			const issues = new Set(summary.issues);
			const tones = [summary.serviceTone, summary.apiTone, maintenanceTone, operationTone];
			const operationIssue = operationTone === 'warning';
			operationBox.hidden = onlyIssues && !operationIssue;
			if (operationIssue) issues.add('operations');
			const maintenanceIssue = ['warning', 'error'].includes(maintenanceTone);
			if (maintenanceIssue) issues.add('maintenance');
			const files = groups.get('maintenance');
			files.hidden = onlyIssues && !maintenanceIssue;
			updateGroup(files, maintenanceTone, null, maintenanceIssue);
			updateGroup(operations, operationTone, null, operationIssue);
			for (const item of summary.items) {
				const bad = ['warning', 'error'].includes(item.tone);
				const tone = !bad && issues.has(item.target) && item.target === 'dns' ? 'warning' : item.tone;
				tones.push(tone);
				if (bad) issues.add(item.target);
				const hidden = onlyIssues && !issues.has(item.target);
				const section = root.querySelector('#asclash-diag-' + item.target);
				if (section) {
					let group = groups.get(item.target);
					if (!group) {
						group = E('details', { class: 'asc-diag-group asc-fold', 'data-check':item.target }, [
							E('summary', {}, [E('strong', {}, item.title), E('span', { class:'asc-result' })])
						]);
						section.before(group);
						group.appendChild(section);
						groups.set(item.target, group);
					}
					group.hidden = hidden;
					updateGroup(group, tone, item.label, issues.has(item.target));
				}
				const link = slots.overview.querySelector('[data-target="' + item.target + '"]');
				if (link) link.hidden = hidden;
			}
			const hints = {
				operations: _('Core and URL configuration'),
				maintenance: _('Review retained files'),
				dns: _('Check the DNS test and upstream servers below.'),
				network: _('Check the service and interception rules below.'),
				lists: _('Review the last list update below.'),
				events: _('Review recent recovery events below.')
			};
			advice.hidden = !issues.size || onlyIssues;
			if (firstReport) advice.open = tones.includes('error');
			firstReport = false;
			tips.replaceChildren(...Array.from(issues, key =>
				E('a', { href: '#asclash-diag-' + key }, hints[key])));
			const labels = { pending: _('In progress'), ok: _('Healthy'), warning: _('Checks with warnings'), error: _('Checks with errors'), unknown: _('Not checked') };
			totals.replaceChildren(...Object.entries(labels).filter(([tone]) => tone !== 'pending' || tones.includes(tone)).map(([tone, label]) => {
				const count = tones.filter(t => (labels[t] ? t : 'unknown') === tone).length;
				return E('span', { 'data-state': tone, 'data-count': String(count) }, label + ' · ' + count);
			}));
			const count = summary.issues.length + operationAlert.childElementCount;
			issueCount.hidden = count === 0;
			issueCount.textContent = _('Messages requiring attention: %d').format(count);
			if (stale) totals.prepend(E('span', { 'data-state': 'warning' }, _('Previous reading')));
			else if (onlyIssues && !issues.size) totals.appendChild(E('span', {}, _('No warnings or errors')));
		}
		const update = (data, manualRefresh) => {
			const sections = this.renderSections(data, dnsTargets, application);
			for (const key of Object.keys(slots)) patchDiagnosticsSection(slots[key], sections[key], manualRefresh);
			if (data.serviceRunning !== current.serviceRunning || sections.proxyMode !== configuredProxyMode(current.files[FILES.settings])) {
				lanResult = null;
				lanAlert.show('');
				tproxyAlert.show('');
			}
			summary = { ...sections.summary, stale };
			showIssues();
			probeCard.hidden = data.serviceRunning !== true;
			tproxyDetails.hidden = !['mixed', 'tproxy'].includes(sections.proxyMode);
			updateLastCheck(lastCheck, data, stale);
		};
		const refreshDiagnostics = async (manualRefresh = false) => {
			if (!root.isConnected) { clearInterval(timer); return; }
			if (document.hidden || polling || probing) return;
			polling = true;
			refresh.disabled = true;
			try {
				const next = await this.load(current, manualRefresh);
				if (!root.isConnected) return;
				if (next.files[FILES.settings] == null || (next.serviceRunning == null && next.nft.code == null)) throw new Error(_('LuCI could not reach the router service.'));
				stale = false;
				update(next, manualRefresh);
				current = next;
				return true;
			} catch (_e) {
				stale = true;
				updateLastCheck(lastCheck, current, true);
				summary = { ...summary, stale: true };
				showIssues();
			} finally {
				refresh.disabled = false;
				polling = false;
			}
		};
		update(initial);
		refreshOperations();
		const timer = setInterval(() => {
			if (!root.isConnected) clearInterval(timer);
			else if (autoRefresh.checked) refreshDiagnostics();
		}, 15000);
		return root;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});

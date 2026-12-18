'use strict';
const fs = require('fs');
const path = require('path');
const assert = require('assert');
const source = fs.readFileSync(path.join(__dirname, '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/diagnostics.js'), 'utf8');
const utils = fs.readFileSync(path.join(__dirname, '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/utils.js'), 'utf8');
const proxyModeLabel = new Function('_', utils.slice(utils.indexOf('const proxyModeLabels'), utils.indexOf('function formatClashLogMessage')) + '\nreturn proxyModeLabel;')(key => key);
const start = source.indexOf('function parseListDiagnostics(');
const end = source.indexOf('\nfunction providerIssueNote(', start);
const parse = new Function(source.slice(start, end) + '\nreturn parseListDiagnostics;')();
const report = parse('cycle|complete|123|update\ntiming|plain_list|110|2|1\ncache|provider|hit|5\ncache|provider|miss|2\nfakeip|applied|false\n');
assert.deepStrictEqual(report.performance.timings, [{ stage: 'plain_list', ms: 110, calls: 2, errors: 1 }]);
assert.deepStrictEqual(report.performance.cache, [{ stage: 'provider', outcome: 'hit', count: 5 }, { stage: 'provider', outcome: 'miss', count: 2 }]);
assert.equal(report.fakeip.state, 'applied');
assert.deepStrictEqual(parse('subscription|servers|12|3\nsubscription|dns|2|1').performance.subscription, { servers: { total: 12, unique: 3 }, dns: { total: 2, unique: 1 } });
assert.deepStrictEqual(parse('fakeip|applied|false').performance, { timings: [], cache: [], subscription: {}, nft: [] });
const lastResult = new Function('_', source.slice(start, end) + '\nreturn lastListCycleResult;')(key => key);
const complete = 'cycle|complete|123|update\n';
assert.equal(lastResult(parse(complete + 'nft|unchanged|identical|1')), 'Firewall rules unchanged');
assert.equal(lastResult(parse(complete + 'timing|firewall_nft_commit|110|1|0')), 'Firewall update applied');
assert.equal(lastResult(parse(complete + 'nft|full|manual|1')), 'List check completed');
assert.equal(lastResult(parse(complete + 'fakeip|fallback|true\ntiming|firewall_nft_commit|110|1|0')), 'Previous list retained');
assert.equal(lastResult(parse('cycle|deferred|123|update\nnft|unchanged|identical|1')), 'List refresh deferred');
assert.equal(lastResult(parse('cycle|failed|123|update\ntiming|firewall_nft_commit|110|1|0')), 'List update failed');
assert.equal(lastResult(parse('cycle|checking|123|update')), null);
const parseManual = new Function(source.slice(start, end) + '\nreturn { parseDNSDiagnostics, parseApplyDiagnostics };')();
const dnsProbe = parseManual.parseDNSDiagnostics('target|main|127.0.0.1:53\nprobe|main|udp|answer|3\nprobe|main|tcp|no-reply|1000\ntarget|core|unavailable\ntarget|wan|disabled');
assert.deepStrictEqual(dnsProbe.get('main').probes, [
	{ transport: 'UDP', outcome: 'answer', ms: 3 }, { transport: 'TCP', outcome: 'no-reply', ms: 1000 }
]);
assert.equal(dnsProbe.get('wan').address, 'disabled');
assert.deepStrictEqual(parseManual.parseApplyDiagnostics('1700000000|restart|dns-checks|rolled-back|abc-123'), {
	time: 1700000000, operation: 'restart', phase: 'dns-checks', result: 'rolled-back', token: 'abc-123'
});
assert.equal(parseManual.parseApplyDiagnostics(''), null);
assert.equal(parseManual.parseApplyDiagnostics('1700000000|restart|startup|done|../status').token, '');

async function checkManualDiagnostics() {
	const requests = [];
	const E = (tag, attrs = {}, children = []) => ({
		tag, attrs, children, dataset: {},
		addEventListener(name, callback) { this[name] = callback; },
		replaceChildren(...items) { this.children = items; }
	});
	let malformed = false;
	const command = async (path, args) => {
		requests.push([path, ...args]);
		return { ok: true, output: malformed ? '' :
			'target|wan|127.0.0.1:1053\nprobe|wan|tcp|answer|4\nprobe|wan|udp|truncated|1\ntarget|main|unavailable\ntarget|core|disabled' };
	};
	const read = async path => {
		requests.push(path);
		if (path.endsWith('.last')) return '1700000000|restart|startup|done|abc-123';
		if (path.endsWith('.status-abc-123')) return 'different-token|applied';
		return '';
	};
	const create = new Function('E', '_', 'command', 'read', 'card', 'statePill', 'detailsPane', 'compactDate', 'FILES',
		source.slice(start, end) + '\nreturn { dnsProbeCard, applyDiagnosticsCard };');
	const blocks = create(E, value => Object.assign(new String(value), { format: (...args) => value.replace(/%[ds]/g, () => args.shift()) }),
		command, read, (title, body) => body, (state, label) => ({ state, label }), (title, load) => ({ load }),
		String, { listProgress: '/tmp/clash/asclash-list-progress' });
	const [, actions, result] = blocks.dnsProbeCard().children;
	const [button, status] = actions.children;
	const report = blocks.applyDiagnosticsCard();
	assert.deepStrictEqual(requests, [], 'Rendering must not run any manual diagnostics');
	assert.equal(button.attrs.type, 'button');
	assert.equal(status.attrs.role, 'status');
	assert.equal(result.tag, 'ul');
	assert.equal(result.children.length, 3);
	await button.click();
	assert.deepStrictEqual(requests, [['/opt/clash/bin/asclash-api', 'dns-diagnostics']]);
	assert.deepStrictEqual(result.children.map(row => String(row.children[0].children[0].children)),
		['Main dnsmasq', 'Mihomo DNS', 'WAN / DIRECT DNS'], 'Listener order must remain fixed');
	assert.equal(result.children[1].children[0].children[1].state, 'disabled');
	const transports = result.children[2].children[1].children;
	assert.match(JSON.stringify(transports[0]), /UDP.*1 ms.*Truncated reply/);
	assert.equal(transports[0].children[1].attrs['data-state'], 'warning');
	assert.match(JSON.stringify(transports[1]), /TCP.*4 ms.*DNS query answered/);
	assert.equal(status.dataset.state, 'ok');
	malformed = true;
	await button.click();
	assert.equal(status.dataset.state, 'error');
	assert.equal(button.disabled, false);
	assert.equal(result.children[2].children.length, 1, 'A failed probe must clear stale transport results');
	const contents = await report.load();
	assert.equal(requests.at(-1), '/tmp/clash/asclash-list-progress.status-abc-123');
	assert.equal(contents[1].children[1].state, 'unknown', 'An unrelated firewall run must not confirm this application');
}
console.log('Performance diagnostics and legacy reports parsed correctly.');

const groupedStart = source.indexOf('function hasActiveGroupedRules(');
const groupedEnd = source.indexOf('\nreturn view.extend(', groupedStart);
const groupedActive = new Function(source.slice(groupedStart, groupedEnd) + '\nreturn hasActiveGroupedRules;')();
const missing = { ok: false, output: '' };
const grouped = { ok: true, output: 'ip daddr @fp_0123456789ab tcp dport 443' };
const parent = { ok: true, output: 'jump CLASH_GROUPED' };
assert.strictEqual(groupedActive(parent, grouped), true);
assert.strictEqual(groupedActive(parent, missing), false);
assert.strictEqual(groupedActive({ ok: true, output: '' }, grouped), false);
assert.strictEqual(groupedActive(grouped, missing), true);
const unreadable = { code: null, ok: false, output: '' };
assert.strictEqual(groupedActive(grouped, unreadable), true);
assert.strictEqual(groupedActive(parent, unreadable), null);
assert.strictEqual(groupedActive(unreadable, grouped), null);

const calls = [];
let groupedJump = false;
let failGroupedSummary = false;
let missingGroupedSummary = false;
let appliedDigest = '';
let serviceRunning = true;
let failSettings = false;
let packets = 8;
let routingMode = '';
let dnsRulesAvailable = true;
const forcedDnsRules = 'iifname "br-guest" udp dport 53 redirect to :53 comment "asclash-force-dns-udp"\n' +
	'iifname "br-guest" tcp dport 53 redirect to :53 comment "asclash-force-dns-tcp"';
let fw4DnsRules = '';
let dnsUpstreamStatus = '';
let settings = 'PROXY_MODE=mixed\nDEVICE_BYPASS_IPS=192.168.1.111,192.168.1.112\nWAN_DNS_ENABLED=true';
const mockFs = {
	async read(file) {
		calls.push(file);
		if (file.endsWith('/fakeip_port_groups.applied.digest')) return appliedDigest;
		if (file.endsWith('/settings')) {
			if (failSettings) throw new Error('RPC unavailable');
			return settings;
		}
		if (file.endsWith('fakeip-port-summary.txt')) {
			if (failGroupedSummary) throw new Error('RPC unavailable');
			if (missingGroupedSummary) throw Object.assign(new Error('File missing'), { name: 'NotFoundError' });
			return 'provider|tcp|443|5|set|5';
		}
		return '';
	},
	async exec(file, args) {
		calls.push([file, ...args].join(' '));
		if (args.at(-1) === 'dns_redirect') {
			if (!dnsRulesAvailable) throw new Error('RPC unavailable');
			return { code: 0, stdout: forcedDnsRules };
		}
		if (args.join(' ') === '-s -t list table inet fw4') return { code: 0, stdout: fw4DnsRules };
		if (args[0] === 'dns-upstream-status') return { code: 0, stdout: dnsUpstreamStatus };
		if (routingMode && file === '/sbin/ip') {
			if (args[0] === 'rule') return { code: 0, stdout: '1000: from all fwmark 0x1 lookup 100\n1001: from all fwmark 0x3 lookup 101' };
			if (args[0] === 'route') {
				const local = args[3] === '100' ? routingMode !== 'tun' : routingMode === 'redirect_tproxy';
				return { code: 0, stdout: local ? 'local default dev lo' : 'default dev clash-tun' };
			}
		}
		if (routingMode && args.join(' ') === 'list chains inet')
			return { code: 0, stdout: 'table inet clash {\nchain mangle {}\nchain proxy {}\nchain CLASH_MARK {}\nchain tcp_redirect_prerouting {}\nchain tcp_redirect_output {}\n}' };
		if (args.join(' ') === 'list flowtables') return { code: 0, stdout: 'mock flowtables' };
		if (args.includes('CLASH_MARK')) return { code: 0, stdout: groupedJump ? 'jump CLASH_GROUPED' : grouped.output };
		if (args[0] === 'version') return { code: 0, stdout: '{}\n200' };
		if (args[0] === 'device-bypass-status') return { code: 0, stdout: [
			'listener|active', 'wan-dns|127.0.0.1:1053|1.1.1.1,9.9.9.9', 'direct',
			'ip saddr 192.168.1.111 ip daddr 198.18.0.0/15 counter packets 3 bytes 180 drop',
			`ip saddr 192.168.1.111 counter packets ${packets} bytes 800 accept`,
			'dns',
			'ip saddr 192.168.1.111 udp dport 53 counter packets 2 bytes 120 redirect to :1053',
			'ip saddr 192.168.1.111 tcp dport 53 counter packets 0 bytes 0 redirect to :1053'
		].join('\n') };
		return { code: 0, stdout: '' };
	}
};
const diagnostics = new Function('view', 'fs', 'L', 'view_asclash_utils', '_', 'E', source)(
	{ extend: view => view }, mockFs, { resolveDefault: (result, fallback) => result.catch(() => fallback) },
	{ getClashRunning: async () => serviceRunning, proxyModeLabel, getRecoveryStatus: async () => ({ state: 'monitoring' }),
		recoveryStatusLabel: status => status.state },
	message => Object.assign(new String(message), { format: (...args) => message.replace(/%[ds]/g, () => args.shift()) }),
	(tag, attrs, children) => ({
		tag, attrs, children,
		addEventListener() {}
	})
);
function assertNoNullChildren(node) {
	if (!node?.tag || !Array.isArray(node.children)) return;
	for (const child of node.children) {
		assert.notStrictEqual(child, null, `LuCI renders null as text in <${node.tag}>`);
		assertNoNullChildren(child);
	}
}
async function checkPolling() {
	failSettings = true;
	const incomplete = await diagnostics.load();
	assert.strictEqual(incomplete.files['/opt/clash/settings'], null);
	for (const section of Object.values(diagnostics.renderSections(incomplete))) assertNoNullChildren(section);
	failSettings = false;
	const initial = await diagnostics.load(incomplete);
	assert.strictEqual(initial.listener, true);
	assert.strictEqual(initial.wanDnsEnabled, true);
	assert.deepStrictEqual(initial.wanDns.slice(1), ['127.0.0.1:1053', '1.1.1.1,9.9.9.9']);
	assert.deepStrictEqual(initial.bypass.map(({ previous, ...row }) => row), [
		{ address: '192.168.1.111', direct: 8, tcp: 0, udp: 2 },
		{ address: '192.168.1.112', direct: null, tcp: null, udp: null }
	]);
	assert(calls.some(call => call.endsWith('fakeip-port-summary.txt')));
	assert(!calls.some(call => call.includes('logread')));
	assert(calls.some(call => call.includes('-t list set')));
	assert(!calls.some(call => call.endsWith(' CLASH_GROUPED')));
	groupedJump = true;
	calls.length = 0;
	packets = 10;
	const refreshed = await diagnostics.load(initial);
	assert(calls.some(call => call.endsWith(' CLASH_GROUPED')));
	assert(!calls.some(call => call.endsWith('fakeip-port-summary.txt')));
	assert.strictEqual(refreshed.bypass[0].previous.direct, 8);
	assert.strictEqual(refreshed.bypass[0].direct, 10);
	failGroupedSummary = true;
	const failedSummary = await diagnostics.load();
	failGroupedSummary = false;
	calls.length = 0;
	const recoveredSummary = await diagnostics.load(failedSummary);
	assert(calls.some(call => call.endsWith('fakeip-port-summary.txt')));
	assert(!calls.some(call => call.endsWith('fakeip-whitelist-summary.txt')));
	assert(Object.values(recoveredSummary.files).includes('provider|tcp|443|5|set|5'));
	calls.length = 0;
	appliedDigest = 'new-digest';
	const appliedSummary = await diagnostics.load(recoveredSummary);
	assert(calls.some(call => call.endsWith('fakeip-port-summary.txt')));
	calls.length = 0;
	serviceRunning = false;
	await diagnostics.load(appliedSummary);
	assert(calls.some(call => call.endsWith('fakeip-port-summary.txt')));
	serviceRunning = true;
	missingGroupedSummary = true;
	const missingSummary = await diagnostics.load();
	calls.length = 0;
	await diagnostics.load(missingSummary);
	assert(!calls.some(call => call.endsWith('fakeip-port-summary.txt')));
	missingGroupedSummary = false;
	for (const bypass of [[], refreshed.bypass]) {
		const sections = diagnostics.renderSections({ ...refreshed, bypass });
		for (const section of Object.values(sections)) assertNoNullChildren(section);
		const overview = sections.overview.children[1].children.at(-1);
		assert(overview.children.every(item => item.children[0].attrs.class === 'asclash-diagnostics-label'));
	}
	const stopped = {
		...refreshed, serviceRunning: false, api: { state: 'error', detail: 'unreachable' },
		files: {
			...refreshed.files,
			'/opt/clash/settings': 'PROXY_MODE=mixed\nFORCE_DNS_REDIRECT=true',
			'/tmp/clash/asclash-list-diagnostics.txt': 'cycle|waiting|123|service-start'
		},
		dnsRedirect: { ok: true, code: 0, output: forcedDnsRules }
	};
	assert.equal(diagnostics.renderSections(stopped).overview.children[1].children[0].tag, 'ul');
	const overviewBadges = data => diagnostics.renderSections(data).overview.children[1].children.at(-1)
		.children.map(item => item.children[1]);
	const stoppedBadges = overviewBadges(stopped);
	assert.deepStrictEqual(stoppedBadges.map(badge => String(badge.children)),
		['Stopped', 'Not checked', 'Not checked', 'Service stopped', 'Not checked']);
	assert(stoppedBadges.every(badge => badge.attrs['data-tone'] !== 'ok'));
	assert.deepStrictEqual(overviewBadges({ ...stopped, serviceRunning: null })
		.map(badge => String(badge.children)), Array(5).fill('Not checked'));
	const runningBadges = overviewBadges({ ...stopped, serviceRunning: true });
	assert.strictEqual(String(runningBadges[1].children), 'Problem');
	assert.strictEqual(String(runningBadges[3].children), 'Redirect rules installed');
	assert.strictEqual(String(runningBadges[4].children), 'Check in progress');
	assert.strictEqual(runningBadges[4].attrs['data-tone'], 'pending');
	const unavailable = { ok: false, code: null, output: "", error: "RPC unavailable" };
	const partialRpc = { ...stopped, serviceRunning: true, nft: unavailable, rules: unavailable,
		route100: unavailable, route101: unavailable, tunLink: unavailable, dnsRedirect: unavailable };
	assert.deepStrictEqual(overviewBadges(partialRpc).slice(2, 4).map(badge => String(badge.children)),
		["Not checked", "Not checked"]);
	const absent = { ok: false, code: 1, output: "", error: "No such file or directory" };
	const diagnosed = { ...partialRpc, nft: absent, dnsRedirect: absent };
	assert.deepStrictEqual(overviewBadges(diagnosed).slice(2, 4).map(badge => String(badge.children)),
		["Mismatch", "Rules missing"]);
	const getClashRunning = new Function("callServiceList", utils.slice(utils.indexOf("async function getClashRunning("),
		utils.indexOf("async function waitForServiceStatus(")) + "\nreturn getClashRunning;")(async () => { throw Error("RPC unavailable"); });
	assert.strictEqual(await getClashRunning(), false);
	assert.strictEqual(await getClashRunning(null), null);
	const loadRecovery = new Function('callServiceList', 'fs', 'L', '_', utils.slice(utils.indexOf('async function getRecoveryStatus('),
		utils.indexOf('async function waitForServiceStatus(')) + '\nreturn { getRecoveryStatus, recoveryStatusLabel };');
	let monitorActive = false;
	let reads = 0;
	const recovery = loadRecovery(async name => {
		assert.equal(name, 'asclash-recovery');
		return { [name]: { instances: { timer: { running: monitorActive } } } };
	}, { read: async path => {
		assert.equal(path, '/tmp/asclash-recovery-status');
		reads++;
		return '42|dns-fallback|40|dns-fallback\n';
	} }, { resolveDefault: (promise, fallback) => promise.catch(() => fallback) }, key => key);
	assert.deepStrictEqual(await recovery.getRecoveryStatus(), { state: 'inactive' });
	assert.equal(reads, 0);
	monitorActive = true;
	const fallback = await recovery.getRecoveryStatus();
	assert.deepStrictEqual(fallback, { state: 'dns-fallback', checkedAt: 42, eventAt: 40, event: 'dns-fallback' });
	assert.equal(recovery.recoveryStatusLabel(fallback, true), 'Using dnsmasq fallback');
	assert.equal(recovery.recoveryStatusLabel({ state: 'monitoring', event: 'network-restored' }, false),
		'Interception released after failure');
	const { dnsCard: recoveryCard } = diagnostics.renderSections({ ...refreshed, recovery: fallback });
	const recoveryRows = recoveryCard.children[1].children.filter(node =>
		node.attrs?.class === 'asclash-diagnostics-row' &&
		node.children.some(child => child?.attrs?.class === 'asclash-diagnostics-recovery-time'));
	assert.equal(recoveryRows.length, 2);
	assert.match(String(recoveryRows[0].children.at(-1).children), /^Last recovery check: .+/);
	assert.equal(String(recoveryRows[1].children[0].children), 'Switched DNS to dnsmasq');
	assert.equal(recoveryRows[1].children.at(-1).tag, 'span');
	const bypassBadge = data => {
		const { dnsCard: card } = diagnostics.renderSections(data);
		const row = card.children[1].children.find(node => String(node?.children?.[0]) === 'DIRECT device bypass');
		return String(row.children[1].children);
	};
	const healthyBypass = { ...stopped, serviceRunning: true, bypass: [refreshed.bypass[0]] };
	assert.strictEqual(bypassBadge(healthyBypass), 'Active');
	assert.strictEqual(bypassBadge({ ...stopped, serviceRunning: true }), 'Not confirmed active');
	assert.strictEqual(bypassBadge({ ...healthyBypass, listener: false }), 'Not confirmed active');
	assert.strictEqual(bypassBadge(stopped), 'Service stopped');
	settings = 'WAN_DNS_ENABLED=true';
	const wanOnly = await diagnostics.load();
	assert.deepStrictEqual(wanOnly.bypass, []);
	assert.strictEqual(wanOnly.wanDns[1], '127.0.0.1:1053');
	settings = 'WAN_DNS_ENABLED=false';
	calls.length = 0;
	assert.strictEqual((await diagnostics.load()).wanDnsEnabled, false);
	assert(!calls.some(call => call.endsWith('device-bypass-status')));

	let previous = refreshed;
	for (const [mode, routes] of [
		['redirect_tproxy', ['route show table 101']],
		['redirect_tun', ['route show table 101', 'link show clash-tun']],
		['tproxy', ['route show table 100']],
		['tun', ['route show table 100', 'link show clash-tun']],
		['mixed', ['route show table 100', 'route show table 101', 'link show clash-tun']]
	]) {
		routingMode = mode;
		settings = 'PROXY_MODE=' + mode + '\nWAN_DNS_ENABLED=true';
		calls.length = 0;
		previous = await diagnostics.load(previous);
		assert.deepStrictEqual(calls.filter(call => /^\/sbin\/ip (route|link) /.test(call)).map(call => call.slice('/sbin/ip '.length)), routes);
		assert.strictEqual(String(overviewBadges(previous)[2].children), 'Consistent');
		assert(!calls.some(call => call.endsWith('list flowtables')));
	}

	routingMode = 'redirect_tproxy';
	settings = 'PROXY_MODE=redirect_tproxy\nWAN_DNS_ENABLED=true';
	calls.length = 0;
	previous = await diagnostics.load(previous);
	previous = await diagnostics.load(previous);
	const execCalls = calls.filter(call => call.includes(' '));
	assert.strictEqual(execCalls.length, 18); // Previously 20 for this fixture with forced DNS disabled.
	assert(!execCalls.some(call => /list flowtables|table 100|link show clash-tun|dns_redirect/.test(call)));
	assert.strictEqual(String(overviewBadges(previous)[3].children), 'Disabled');

	function findRawDetails(node) {
		if (node?.tag === 'details' && String(node.children[0].children) === 'Raw network details') return node;
		if (Array.isArray(node?.children)) return node.children.map(findRawDetails).find(Boolean);
	}
	calls.length = 0;
	const raw = findRawDetails(diagnostics.renderSections(previous).modeCard);
	assert(raw);
	assert.deepStrictEqual(calls, []);
	const details = await raw.diagnosticsContent();
	assert.deepStrictEqual(calls.sort(), [
		'/sbin/ip link show clash-tun',
		'/sbin/ip route show table 100',
		'/usr/sbin/nft -a list chain inet clash dns_redirect',
		'/usr/sbin/nft list flowtables'
	]);
	assert(details.some(node => node.children === 'mock flowtables'));
	assert(details.some(node => node.children === 'local default dev lo'));
	assert(details.some(node => node.children === forcedDnsRules));

	settings += '\nFORCE_DNS_REDIRECT=true';
	calls.length = 0;
	const dnsEnabled = await diagnostics.load(previous);
	assert.strictEqual(calls.filter(call => call.endsWith(' dns_redirect')).length, 1);
	assert.strictEqual(String(overviewBadges(dnsEnabled)[3].children), 'Redirect rules installed');
	fw4DnsRules = 'table inet fw4 {\nchain input {\n' +
		'iifname "br-guest" jump input_guest\n}\nchain input_guest {\n' +
		'jump reject_from_guest\n}\n}';
	const restrictedDns = await diagnostics.load(dnsEnabled);
	assert.strictEqual(String(overviewBadges(restrictedDns)[3].children), 'Check firewall input');
	fw4DnsRules = fw4DnsRules.replace('jump reject_from_guest',
		'udp dport 53 accept\ntcp dport 53 accept\njump reject_from_guest');
	const allowedDns = await diagnostics.load(dnsEnabled);
	assert.strictEqual(String(overviewBadges(allowedDns)[3].children), 'Redirect rules installed');
	for (const [issues, warnings] of [
		['managed-upstream-missing', ['The Mihomo DNS server is missing from dnsmasq.']],
		['competing-upstream\nsystem-resolver-enabled', [
			'Another global DNS upstream is configured',
			'dnsmasq can also use system DNS servers.'
		]]
	]) {
		dnsUpstreamStatus = issues;
		const status = await diagnostics.load(allowedDns);
		const rendered = JSON.stringify(diagnostics.renderSections(status));
		for (const warning of warnings) assert(rendered.includes(warning));
	}
	dnsUpstreamStatus = '';
	calls.length = 0;
	await findRawDetails(diagnostics.renderSections(dnsEnabled).modeCard).diagnosticsContent();
	assert(!calls.some(call => call.endsWith(' dns_redirect')));

	dnsRulesAvailable = false;
	const dnsUnavailable = await diagnostics.load(dnsEnabled);
	assert.strictEqual(String(overviewBadges(dnsUnavailable)[3].children), 'Not checked');
	console.log('Diagnostics polling, cached summaries and DIRECT counters passed.');
}
checkManualDiagnostics().then(checkPolling).catch(error => {
	console.error(error);
	process.exitCode = 1;
});

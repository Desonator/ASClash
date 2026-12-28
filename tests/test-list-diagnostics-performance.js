'use strict';
const fs = require('fs');
const path = require('path');
const assert = require('assert');
const source = fs.readFileSync(path.join(__dirname, '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/diagnostics.js'), 'utf8');
const utils = fs.readFileSync(path.join(__dirname, '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/utils.js'), 'utf8');
const proxyModeLabel = new Function('_', utils.slice(utils.indexOf('const proxyModeLabels'), utils.indexOf('function formatClashLogMessage')) + '\nreturn proxyModeLabel;')(key => key);
const encrypted = new Function('_', source.slice(source.indexOf('function encryptedDnsStatus('),
    source.indexOf('async function readForcedDnsRules(')) + '\nreturn encryptedDnsStatus;')(key => key);
const dot = { ok: true, output: 'tcp dport 853 counter packets 0 bytes 0 drop' };
assert.equal(encrypted('tcp', dot).warning, false);
assert.equal(encrypted('true', dot).warning, true);
assert.equal(encrypted('udp', { ok: false }).text, 'Not checked');
assert.equal(encrypted('udp', { ok: true, output: 'udp dport 853 counter packets 1 bytes 64 drop' }).warning, true);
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
const deferred = 'cycle|deferred|123|update\n';
assert.equal(lastResult(parse(deferred + 'subscription|dns|5|3')), 'Subscription DNS failures: 3 / 5 · Proxy IPs unchanged');
assert.equal(lastResult(parse(deferred + 'subscription|provider_errors|2|0')), 'Unreadable subscription files: 2 · Proxy IPs unchanged');
for (const counts of ['5|0', '5|6', '5|-1', '0|0', 'NaN|2'])
    assert.equal(lastResult(parse(deferred + 'subscription|dns|' + counts)), 'List refresh deferred');
assert.equal(lastResult(parse('cycle|failed|123|update\ntiming|firewall_nft_commit|110|1|0')), 'List update failed');
assert.equal(lastResult(parse('cycle|checking|123|update')), null);
const plan = new Function('_', source.slice(start, end) + '\nreturn firewallPlan;')(key => key);
const full = 'nft|full|live-shape-changed|2';
assert.deepEqual(plan(parse(complete + full)), ['Full rebuild · Active rules changed × 2']);
assert.deepEqual(plan(parse(complete + 'nft|sets|changed|1')), ['Sets only · Set contents changed']);
assert.deepEqual(plan(parse(complete + 'nft|deferred|low-memory|1')), ['Deferred · Low available memory']);
assert.deepEqual(plan(parse(complete + 'nft|full|secret.example|1')), ['Full rebuild · Unknown']);
assert.deepEqual(plan(parse(complete + 'nft|constructor|constructor|1')), []);
assert.deepEqual(plan(parse(complete + 'nft|full|no-live-table|-1')), []);
assert.deepEqual(plan(parse(complete)), []);
assert.equal(lastResult(parse(complete + full + '\ntiming|firewall_nft_commit|20|1|1')), 'Completed with warnings');
assert.equal(lastResult(parse(complete + 'nft|unchanged|identical|1\ntiming|grouped_nft_atomic|20|1|1')), 'Completed with warnings');
assert.equal(lastResult(parse('cycle|failed|123|update\n' + full)), 'List update failed');
for (const tail of ['20|1', '20|1|bad', '20|-1|0', '20|0|0', '20|1|2'])
    assert.equal(lastResult(parse(complete + 'timing|firewall_nft_commit|' + tail)), 'List check completed');
assert.equal(lastResult(parse(complete + 'timing|grouped_nft_atomic|20|1|0')), 'Firewall update applied');
assert.equal(lastResult(parse(complete + 'timing|firewall_nft_commit|20|2|1')), 'Completed with warnings');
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
	assert.match(source, /E\('section', \{ id: 'asclash-diag-lists', class: '[^']*asclash-diagnostics-card' \}, \[\s*slots\.listsCard, E\('div', \{ class: '[^']*asclash-diagnostics-list-actions' \}, \[checkLists\]\), listAlert\.element\s*\]\)/,
		'Rule-list check and its alert must live in the same card as the refreshed results');
	assert.match(source, /\.asclash-diagnostics-help > div\s*\{[^}]*border-inline-start:[^}]*var\(--asclash-help-border\)[^}]*background:\s*var\(--asclash-help-tint\)/,
		'Expanded FAQ uses the accent border and tint of the summary control');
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
			'target|wan|127.0.0.1:1053\nprobe|wan|tcp|answer|4\nprobe|wan|udp|truncated|1\nupstream|wan|healthy\ntarget|main|unavailable\ntarget|core|disabled' };
	};
	const read = async path => {
		requests.push(path);
		if (path.endsWith('.last')) return '1700000000|restart|startup|done|abc-123';
		if (path.endsWith('.status-abc-123')) return 'different-token|applied';
		return '';
	};
	const alert = { element: E('div', { role: 'status' }), show(message, tone) { this.element.tone = tone; } };
	const create = new Function('E', '_', 'command', 'read', 'card', 'statePill', 'detailsPane', 'compactDate', 'FILES', 'view_asclash_utils',
		source.slice(start, end) + '\nreturn { dnsProbeCard, applyDiagnosticsCard, dnsProbeStatus };');
	const blocks = create(E, value => Object.assign(new String(value), { format: (...args) => value.replace(/%[ds]/g, () => args.shift()) }),
		command, read, (title, body) => body, (state, label) => ({ state, label }), (title, load) => ({ load }),
		String, { listProgress: '/tmp/clash/asclash-list-progress' }, { createInlineAlert: () => alert });
	let reportTargets;
	const [, actions, status, result] = blocks.dnsProbeCard(true, targets => { reportTargets = targets; }).children;
	const [button] = actions.children;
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
	assert.match(JSON.stringify(transports[0]), /UDP.*1 ms.*Truncated UDP reply\. TCP answered\./);
	assert.equal(transports[0].children[1].attrs['data-state'], 'ok');
	assert.match(JSON.stringify(transports[1]), /TCP.*4 ms.*DNS query answered/);
	assert.equal(status.tone, 'warning', 'The unavailable main listener still warns');
	assert.equal(reportTargets.get('wan').probes[0].transport, 'TCP');
	const available = new Map(reportTargets);
	available.set('main', { address: 'disabled', probes: [] });
	assert.equal(blocks.dnsProbeStatus(available)[0], 'ok', 'A matching TCP answer completes the check');
	const cached = 'target|main|127.0.0.1:53\nprobe|main|udp|answer|1\nprobe|main|tcp|answer|1\ntarget|wan|disabled\ntarget|core|disabled';
	const tone = extra => blocks.dnsProbeStatus(parseManual.parseDNSDiagnostics(cached + '\n' + extra))[0];
	assert.equal(tone(''), 'warning');
	assert.equal(tone('upstream|main|inconclusive'), 'warning');
	assert.equal(tone('upstream|main|failed'), 'error');
	assert.equal(tone('upstream|main|healthy\nsaved|saved-5054|127.0.0.1:5054\nupstream|saved-5054|failed'), 'ok');
	assert.equal(tone('upstream|main|healthy\nsaved-limit|4'), 'ok');
	assert.equal(tone('upstream|main|healthy\ntarget|core|127.0.0.1:7874\nupstream|core|failed'), 'warning');
	for (const [udp, tcp] of [['truncated', 'no-reply'], ['truncated', 'rcode-2'], ['no-reply', 'answer'], ['answer', 'truncated']]) {
		available.set('wan', { address: '127.0.0.1:1053', health: 'healthy', probes: [
			{ transport: 'UDP', outcome: udp, ms: 1 }, { transport: 'TCP', outcome: tcp, ms: 4 }
		] });
		assert.equal(blocks.dnsProbeStatus(available)[0], 'warning', `UDP ${udp} / TCP ${tcp} must warn`);
	}
	malformed = true;
	await button.click();
	assert.equal(status.tone, 'error');
	assert.equal(reportTargets, null);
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
let forcedDnsRules = 'iifname "br-guest" udp dport 53 redirect to :53 comment "asclash-force-dns-udp"\n' +
	'iifname "br-guest" tcp dport 53 redirect to :53 comment "asclash-force-dns-tcp"';
let wanGuardRules = null;
let fw4DnsRules = '';
let dnsUpstreamStatus = '';
let clientRouteStatus = '', blockStatus = null;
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
		if (args.at(-1) === 'dns_wan_guard') {
			if (wanGuardRules == null) throw new Error('RPC unavailable');
			return { code: 0, stdout: wanGuardRules };
		}
		if (args.join(' ') === '-s -t list table inet fw4') return { code: 0, stdout: fw4DnsRules };
		if (args[0] === 'dns-upstream-status') return { code: 0, stdout: dnsUpstreamStatus };
		if (args[0] === 'fakeip-block-status') return { code: 0, stdout: blockStatus };
		if (args[0] === 'client-route-status') return { code: 0, stdout: clientRouteStatus };
		if (routingMode && file === '/sbin/ip') {
			if (args[0] === 'rule') return { code: 0, stdout: '1000: from all fwmark 0x1 lookup 100\n1001: from all fwmark 0x3 lookup 101' };
			if (args[0] === 'route') {
				const local = args[3] === '100' ? routingMode !== 'tun' : routingMode === 'redirect_tproxy';
				return { code: 0, stdout: local ? 'local default dev lo' : 'default dev clash-tun' };
			}
		}
		if (routingMode && args.join(' ') === 'list chains inet')
			return { code: 0, stdout: 'table inet clash {\nchain mangle {}\nchain proxy {}\nchain CLASH_MARK {}\n' + (blockStatus == null ? '' : 'chain fakeip_guard {}\n') + 'chain tcp_redirect_prerouting {}\nchain tcp_redirect_output {}\n}' };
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
function checkLastSuccessfulRefresh() {
	const update = new Function('_', 'FILES', source.slice(source.indexOf('function updateLastCheck('),
		source.indexOf('function patchDiagnosticsSection(')) + '\nreturn updateLastCheck;')(
		message => Object.assign(new String(message), { format: time => message.replace('%s', time) }), { settings: 'settings' });
	const element = { dataset: {} };
	const data = { files: { settings: null }, checkedAt: '12:34' };
	update(element, data, true);
	assert.equal(String(element.textContent), 'Not checked');
	assert.equal(element.dataset.state, 'warning');
	data.files.settings = '';
	update(element, data, true);
	assert.equal(element.textContent, 'Diagnostics refresh failed. Last successful check: 12:34');
	assert.equal(element.dataset.state, 'warning');
	update(element, { ...data, checkedAt: '12:35' }, false);
	assert.equal(element.textContent, 'Last successful check: 12:35');
	assert.equal(element.dataset.state, '');
}

async function checkPolling() {
	checkLastSuccessfulRefresh();
	failSettings = true;
	const incomplete = await diagnostics.load();
	assert.strictEqual(incomplete.files['/opt/clash/settings'], null);
	for (const section of Object.values(diagnostics.renderSections(incomplete))) assertNoNullChildren(section);
	failSettings = false;
	const initial = await diagnostics.load(incomplete);
	assert.equal(initial.recovery.state, 'monitoring');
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
	assert.equal(refreshed.recovery.state, 'monitoring');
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
		const overview = sections.overview.children[1].children.find(item => item.attrs?.class === 'asclash-diagnostics-overview');
		assert.deepStrictEqual(overview.children.map(item => item.attrs.href),
			['#asclash-diag-dns', '#asclash-diag-network', '#asclash-diag-lists', '#asclash-diag-events']);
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
	const summary = data => diagnostics.renderSections(data).summary;
	const item = (data, target) => summary(data).items.find(entry => entry.target === target);
	const stoppedSummary = summary(stopped);
	assert.strictEqual(String(stoppedSummary.service), 'Service stopped');
	assert.strictEqual(String(stoppedSummary.api), 'Not checked');
	assert(stoppedSummary.issues.includes('network'), 'A stopped service must be visible in the problem filter');
	assert(stoppedSummary.items.every(entry => entry.tone !== 'ok' || entry.target === 'events'));
	assert.strictEqual(String(summary({ ...stopped, serviceRunning: null }).service), 'Not checked');
	const running = { ...stopped, serviceRunning: true };
	assert.strictEqual(String(summary(running).api), 'Problem');
	const runtime = data => diagnostics.renderSections(data).overview.children[1].children
		.find(row => row.attrs?.class === 'asclash-diagnostics-runtime').children;
	for (const [data, expected] of [
		[stopped, ['warning', 'unknown']],
		[{ ...stopped, serviceRunning: null }, ['unknown', 'unknown']],
		[running, ['ok', 'error']],
		[{ ...running, api: { state: 'warning' } }, ['ok', 'warning']],
		[{ ...running, api: { state: 'ok' } }, ['ok', 'ok']]
	]) {
		assert.deepStrictEqual(runtime(data).map(row => [String(row.children[0]), row.children[1].attrs['data-tone']]),
			[['ASClash status', expected[0]], ['Mihomo API', expected[1]]]);
	}
	assert.strictEqual(String(summary(running).forceDns), 'Redirect rules installed');
	assert.strictEqual(String(item(running, 'lists').label), 'Waiting for provider files');
	assert.strictEqual(item(running, 'lists').tone, 'pending');
	const unavailable = { ok: false, code: null, output: "", error: "RPC unavailable" };
	const partialRpc = { ...stopped, serviceRunning: true, nft: unavailable, rules: unavailable,
		route100: unavailable, route101: unavailable, tunLink: unavailable, dnsRedirect: unavailable };
	assert.strictEqual(String(item(partialRpc, 'network').label), 'Not checked');
	assert.strictEqual(String(summary(partialRpc).forceDns), 'Not checked');
	const absent = { ok: false, code: 1, output: "", error: "No such file or directory" };
	const diagnosed = { ...partialRpc, nft: absent, dnsRedirect: absent };
	assert.strictEqual(String(item(diagnosed, 'network').label), 'Mismatch');
	assert.strictEqual(String(summary(diagnosed).forceDns), 'Rules missing');
	const getClashRunning = new Function("callServiceList", utils.slice(utils.indexOf("async function getClashRunning("),
		utils.indexOf("async function waitForServiceStatus(")) + "\nreturn getClashRunning;")(async () => { throw Error("RPC unavailable"); });
	assert.strictEqual(await getClashRunning(), false);
	assert.strictEqual(await getClashRunning(null), null);
	const loadRecovery = new Function('callServiceList', 'fs', 'L', '_', 'Date', utils.slice(utils.indexOf('async function getRecoveryStatus('),
		utils.indexOf('async function waitForServiceStatus(')) + '\nreturn { getRecoveryStatus, recoveryStatusLabel };');
	let monitorActive = false;
	let reads = 0;
	let now = 102;
	let recoveryReport = '42|dns-fallback|40|dns-fallback\n';
	const recovery = loadRecovery(async name => {
		assert.equal(name, 'asclash-recovery');
		return { [name]: { instances: { timer: { running: monitorActive } } } };
	}, { read: async path => {
		assert.equal(path, '/tmp/asclash-recovery-status');
		reads++;
		return recoveryReport;
	} }, { resolveDefault: (promise, fallback) => promise.catch(() => fallback) }, key => key, { now: () => now * 1000 });
	assert.deepStrictEqual(await recovery.getRecoveryStatus(), { state: 'inactive' });
	assert.equal(reads, 0);
	monitorActive = true;
	const fallback = await recovery.getRecoveryStatus();
	assert.deepStrictEqual(fallback, { state: 'dns-fallback', checkedAt: 42, eventAt: 40, event: 'dns-fallback' });
	assert.equal(recovery.recoveryStatusLabel(fallback, true), 'Using dnsmasq fallback');
	recoveryReport = '42|waiting-wan|40|dns-fallback\n';
	now = 42 + 180;
	assert.strictEqual((await recovery.getRecoveryStatus()).state, 'waiting-wan');
	now++;
	const staleRecovery = await recovery.getRecoveryStatus();
	assert.deepStrictEqual(staleRecovery, { state: 'stale', checkedAt: 42, eventAt: 40, event: 'dns-fallback' });
	assert.equal(recovery.recoveryStatusLabel(staleRecovery, true), 'Recovery status is stale');
	assert.match(String(item({ ...refreshed, recovery: staleRecovery }, 'events').detail), /^Last recovery check: .+/);
	now = 3600;
	recoveryReport = '3590|retry-delay|3210|wan-retry|300\n';
	const waiting = await recovery.getRecoveryStatus();
	assert.equal(waiting.retryAt, 3890);
	assert.equal(recovery.recoveryStatusLabel(waiting, false), 'DNS startup retry pending');
	assert.match(String(item({ ...refreshed, recovery: waiting }, 'events').detail), /^Next startup attempt from .+/);
	for (const invalid of ['', 'NaN', '-1', '301', '1.5']) {
		recoveryReport = '3590|retry-delay|||' + invalid;
		assert.equal((await recovery.getRecoveryStatus()).state, 'unknown');
	}
	recoveryReport = '3661|waiting-wan||\n';
	assert.deepStrictEqual(await recovery.getRecoveryStatus(), { state: 'unknown' });
	recoveryReport = '';
	assert.deepStrictEqual(await recovery.getRecoveryStatus(), { state: 'unknown' });
	assert.equal(recovery.recoveryStatusLabel({ state: 'monitoring', event: 'network-restored' }, false),
		'Interception released after failure');
	const recoveryData = { ...refreshed, recovery: fallback };
	assert.match(String(item(recoveryData, 'events').detail), /^Last recovery check: .+/);
	const recoveryRow = diagnostics.renderSections(recoveryData).events.children.find(event =>
		String(event.children[0].children) === 'Last recovery action').children[1];
	assert.equal(String(recoveryRow.children[0].children), 'Switched DNS to dnsmasq');
	assert.equal(recoveryRow.children[1].attrs.class, 'asclash-diagnostics-recovery-time');
	assert.equal(String(diagnostics.renderSections(recoveryData, null,
		{ operation: 'restart', result: 'done', time: 1700000000 }).events.children[0].children[0].children),
		'Last configuration application');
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
		assert.strictEqual(String(item(previous, 'network').label), 'Consistent');
		assert(!calls.some(call => call.endsWith('list flowtables')));
	}

	routingMode = 'redirect_tproxy';
	settings = 'PROXY_MODE=redirect_tproxy\nWAN_DNS_ENABLED=true';
	clientRouteStatus = 'mark3|conflict\nblocked|7\n192.168.8.123';
	const conflicted = await diagnostics.load(previous);
	assert.strictEqual(item(conflicted, 'network').tone, 'error');
	assert.strictEqual(String(item(conflicted, 'network').label), 'Routing conflict');
	assert(summary(conflicted).issues.includes('network'));
	clientRouteStatus = 'mark3|ok\nblocked|7';
	const guarded = await diagnostics.load(conflicted, true);
	assert.strictEqual(item(guarded, 'network').tone, 'ok');
	assert(!summary(guarded).issues.includes('network'));
	blockStatus = 'blocked|10\nblocked-lan|3\nblocked-router|7';
	const baseline = await diagnostics.load(guarded);
	assert.strictEqual(item(baseline, 'network').tone, 'ok');
	assert(summary(baseline).routeDetails.join().includes('from LAN: 3, from router: 7'));
	blockStatus = 'blocked|12\nblocked-lan|5\nblocked-router|7';
	const increased = await diagnostics.load(baseline);
	assert.strictEqual(item(increased, 'network').tone, 'warning');
	assert(summary(increased).routeDetails.join().includes('previous check: 2'));
	const stable = await diagnostics.load(increased);
	assert.strictEqual(item(stable, 'network').tone, 'ok');
	blockStatus = 'blocked|14\nblocked-lan|1\nblocked-router|13';
	const reset = await diagnostics.load(stable);
	assert.strictEqual(reset.blocks.delta, null);
	assert.strictEqual(item(reset, 'network').tone, 'ok');
	blockStatus = 'blocked|15\nblocked-lan|1';
	assert.strictEqual((await diagnostics.load(reset)).blocks, null);
	blockStatus = null;
	clientRouteStatus = 'mark3|ok\nblocked|0';
	previous = await diagnostics.load(guarded, true);
	assert.strictEqual(item(previous, 'network').tone, 'ok');
	const markData = { ...previous, markChain: { ok: true, output: [
		'counter packets 4 bytes 280 return comment "asclash-external-policy"',
		'counter packets 8 bytes 560 return comment "asclash-external-policy"',
		'counter packets 0 bytes 0 meta mark set 1 comment "asclash-full-tcp"',
		'counter packets 0 bytes 0 meta mark set 3 comment "asclash-full-udp"'
	].join('\n') } };
	assert.strictEqual(item(markData, 'network').tone, 'warning');
	assert(summary(markData).routeDetails.join().includes('external routing policies: 12'));
	markData.markChain.output = markData.markChain.output.replace('packets 0', 'packets 1');
	assert.strictEqual(item(markData, 'network').tone, 'ok');
	assert(summary({ ...previous, clientRoute: null }).routeDetails.join().includes('Not checked'));
	assert.strictEqual(summary({ ...conflicted, serviceRunning: false }).routeDetails.length, 0);
	calls.length = 0;
	previous = await diagnostics.load(previous);
	previous = await diagnostics.load(previous);
	const execCalls = calls.filter(call => call.includes(' '));
	assert(!execCalls.some(call => call.endsWith('client-route-status')));
	assert.strictEqual(execCalls.length, 18); // Previously 20 for this fixture with forced DNS disabled.
	assert(!execCalls.some(call => /list flowtables|table 100|link show clash-tun|dns_redirect/.test(call)));
	assert.strictEqual(String(summary(previous).forceDns), 'Disabled');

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
	assert.strictEqual(String(summary(dnsEnabled).forceDns), 'Redirect rules installed');
	fw4DnsRules = 'table inet fw4 {\nchain input {\n' +
		'iifname "br-guest" jump input_guest\n}\nchain input_guest {\n' +
		'jump reject_from_guest\n}\n}';
	const restrictedDns = await diagnostics.load(dnsEnabled);
	assert.strictEqual(String(summary(restrictedDns).forceDns), 'Check firewall input');
	fw4DnsRules = fw4DnsRules.replace('jump reject_from_guest',
		'udp dport 53 accept\ntcp dport 53 accept\njump reject_from_guest');
	const allowedDns = await diagnostics.load(dnsEnabled);
	assert.strictEqual(String(summary(allowedDns).forceDns), 'Redirect rules installed');
	const explicitDnsRules = forcedDnsRules;
	forcedDnsRules = 'jump dns_wan_guard # handle 1\n' + forcedDnsRules.replaceAll('iifname "br-guest" ', '');
	fw4DnsRules = 'table inet fw4 {\nchain input {\niifname "wan" jump input_wan\n}\n' +
		'chain input_wan {\njump reject_from_wan\n}\n}';
	const udpGuard = 'iifname "wan" meta nfproto ipv4 udp dport 53 counter packets 7 bytes 370 accept comment "asclash-force-dns-wan"';
	const tcpGuard = udpGuard.replace('udp dport', 'tcp dport');
	wanGuardRules = udpGuard;
	assert.strictEqual(String(summary(await diagnostics.load(dnsEnabled)).forceDns), 'Check firewall input');
	wanGuardRules += '\n' + tcpGuard;
	const guardedDns = await diagnostics.load(dnsEnabled);
	assert.strictEqual(String(summary(guardedDns).forceDns), 'Redirect rules installed');
	assert(JSON.stringify(diagnostics.renderSections(guardedDns)).includes('Excluded interfaces: 14'));
	fw4DnsRules = fw4DnsRules.replace('iifname "wan"', 'iifname { "wan", "br-guest" }');
	assert.strictEqual(String(summary(await diagnostics.load(dnsEnabled)).forceDns), 'Check firewall input');
	wanGuardRules = null;
	assert.strictEqual(String(summary(await diagnostics.load(dnsEnabled)).forceDns), 'Not checked');
	forcedDnsRules = explicitDnsRules;
	fw4DnsRules = '';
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
	assert.strictEqual(String(summary(dnsUnavailable).forceDns), 'Not checked');

	const format = new Function('_', 'compactDate', source.slice(start, end) + '\nreturn formatDiagnosticsReport;')(
		message => Object.assign(new String(message), { format: (...args) => message.replace(/%[ds]/g, () => args.shift()) }),
		time => time ? String(time) : '');
	const privateValue = 'https://private.example/subscription?token=private-token';
	const routeReport = format(summary(conflicted), '4.9.1.2');
	assert(routeReport.includes('Routing conflict') && routeReport.includes('unexpected route: 7'));
	assert(!routeReport.includes('192.168.8.123'));
	const safeReport = format(summary({ ...recoveryData, api: { state: 'error', detail: privateValue } }), '4.9.1.1',
		{ kind: 'Mihomo', version: privateValue }, { result: 'done', operation: 'reload', time: 1700000000, token: privateValue },
		new Map([['main', { address: '192.168.1.100', probes: [{ transport: 'UDP', outcome: 'answer', ms: 7 }] }],
			['core', { address: '127.0.0.1:7874', probes: [{ transport: 'TCP', outcome: privateValue, ms: 11 }] }]]),
		'New LAN packets marked for interception: 3');
	for (const expected of ['4.9.1.1', 'Mihomo accepted the reload', 'DNS query answered 7 ms', 'Switched DNS to dnsmasq', 'interception: 3'])
		assert(safeReport.includes(expected));
	for (const excluded of [privateValue, 'private-token', '192.168.1.100', '127.0.0.1:7874'])
		assert(!safeReport.includes(excluded));
	console.log('Diagnostics polling, cached summaries and DIRECT counters passed.');
}

async function checkTrafficAndClipboard() {
	const trafficUtils = new Function(utils.slice(utils.indexOf('function interceptionCounters('), utils.indexOf('function createInlineAlert(')) +
		'\nreturn { interceptionCounters, observedTrafficScope };')();
	const sample = new Function('command', 'waitForProbeSample', 'view_asclash_utils', '_',
		source.slice(source.indexOf('async function sampleLanTraffic('), source.indexOf('function formatGroupedSkipReason(')) +
		'\nreturn sampleLanTraffic;');
	const counters = (handle, core, direct) => ({ ok: true, output: `chain traffic_observation { # handle ${handle}\n` +
		`counter packets ${core} bytes 20 comment "asclash-observed-core"\n` +
		`counter packets ${direct} bytes 20 comment "asclash-observed-direct"\n` });
	const text = message => Object.assign(new String(message), { format: (...args) => message.replace(/%d/g, () => args.shift()) });
	for (const [after, tone, message] of [
		[counters(5, 8, 9), 'success', /interception: 2.*interception: 2/],
		[counters(5, 6, 7), 'warning', /No new LAN connections/],
		[counters(9, 8, 9), 'warning', /changed or became unavailable/]
	]) {
		const replies = [counters(5, 6, 7), after];
		const order = [];
		const test = sample(async (command, args) => {
			assert.strictEqual(command, '/usr/sbin/nft');
			assert.strictEqual(args.at(-1), 'traffic_observation');
			order.push('read');
			return replies.shift();
		}, async () => { order.push('wait'); }, trafficUtils, text);
		const [actualTone, actualMessage] = await test(() => order.push('prompt'));
		assert.strictEqual(actualTone, tone);
		assert.match(String(actualMessage), message);
		assert.deepStrictEqual(order, ['read', 'prompt', 'wait', 'read']);
	}
	const copy = new Function('navigator', 'document', source.slice(source.indexOf('async function copyDiagnosticsReport('), end) +
		'\nreturn copyDiagnosticsReport;');
	const field = { hidden: true, focus() {}, select() { this.selected = true; } };
	let copied;
	assert(await copy({ clipboard: { writeText: async value => { copied = value; } } }, {})('report', field));
	assert.strictEqual(copied, 'report');
	assert(field.hidden);
	assert(await copy({}, { execCommand: action => field.selected && action === 'copy' })('HTTP report', field));
	assert.strictEqual(field.value, 'HTTP report');
	assert.strictEqual(await copy({ clipboard: { writeText: async () => { throw Error('Permission denied'); } } },
		{ execCommand: () => false })('manual report', field), false);
	assert.strictEqual(field.value, 'manual report');
	assert(!field.hidden);
	assert.match(source, /E\('textarea', \{ class: 'asclash-diagnostics-report', readonly: '', hidden: ''/);
	assert.match(source, /\.asclash-diagnostics-report\[hidden\]\s*\{[^}]*\bdisplay\s*:\s*none\b/,
		'The LuCI theme can set display on textarea and override the browser default for hidden');

	const menu = JSON.parse(fs.readFileSync(path.join(__dirname, '../luci-app-asclash/rootfs/usr/share/luci/menu.d/luci-app-asclash.json')));
	const route = menu['admin/services/asclash/diagnostics'];
	assert.equal(route.action.path, 'asclash/diagnostics');
	assert.deepStrictEqual(route.depends.fs, { '/opt/clash/.luci-diagnostics-disabled': 'absent' });
	const settings = fs.readFileSync(path.join(__dirname, '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/settings.js'), 'utf8');
	assert.match(settings, /bindInstantPreference\(diagnosticsToggle, 'diagnostics-tab'/);
}

checkManualDiagnostics().then(checkPolling).then(checkTrafficAndClipboard).catch(error => {
	console.error(error);
	process.exitCode = 1;
});

function extractFunction(name, ...args) {
    const pos = source.indexOf('function ' + name + '(');
    return new Function(...args, source.slice(pos, source.indexOf('\n}', pos) + 2) + '\nreturn ' + name);
}
const stageLabel = extractFunction('performanceStageLabel', '_')(key => key);
for (const stage of ['grouped_cidr_intersect', 'grouped_nft_render', 'firewall_config', 'provider_extract_ipcidr'])
    assert.equal(stageLabel(stage + '_go'), stageLabel(stage + '_helper'));
const parserStatus = extractFunction('configParserStatus', '_', 'E', 'statePill')(key => key, (_, attrs, children) => children, tone => tone);
assert.equal(parserStatus('helper||')[0][1], 'ok');
assert.deepStrictEqual(parserStatus('go||'), parserStatus('helper||'));

const maintenanceParser = new Function(source.slice(source.indexOf('function parseMaintenance('),
    source.indexOf('function maintenanceCard(')) + 'return parseMaintenance;')();
assert.equal(maintenanceParser('safe|temporary|1|cache'), null);
assert.equal(maintenanceParser('bad|config|0|name\nresult|123|0|0'), null);
const maintenanceData = maintenanceParser('review|kernel|0|bin/.kernel-install.ABC123\nsafe|template|90|config.yaml.apk-new\nresult|123|18|1');
assert.deepEqual(maintenanceData.files.map(file => file.safe), [false, true]);
assert.equal(maintenanceData.failed, true);
assert.equal(maintenanceData.removed, 18);

assert.deepEqual(maintenanceData.history, []); // Report from before the upgrade.
const event = 'migrate|1730000000|2048|0|1|0|0|0|1';
const snapshot = maintenanceParser(['usage|core|128', 'last|' + event,
    'event|scan|1730000001|0|0|0|0|0|0|1', 'event|' + event, 'result|1730000001|0|0'].join('\n'));
assert.equal(snapshot.latest.migrate.removed, 2048);
assert.equal(snapshot.removed, 0);
assert.equal(snapshot.usage.core, 131072);
assert.equal(snapshot.history[0].action, 'scan');
assert.equal(snapshot.history[1].templates, 1);
for (const bad of ['usage|core|-1', 'usage|__proto__|1', 'event|unknown|1|0|0|0|0|0|0|0',
    'usage|ui|0\nusage|ui|1', Array(13).fill('event|' + event).join('\n')])
    assert.equal(maintenanceParser(bad + '\nresult|123|0|0'), null);

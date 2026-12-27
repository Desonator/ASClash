'use strict';

const fs = require('fs');
const path = require('path');
const assert = require('node:assert/strict');

const sourcePath = path.join(__dirname, '..', 'luci-app-asclash', 'rootfs', 'www', 'luci-static', 'resources', 'view', 'asclash', 'kernel.js');
const source = fs.readFileSync(sourcePath, 'utf8');
const trafficUtils = fs.readFileSync(path.join(path.dirname(sourcePath), 'utils.js'), 'utf8');
const { interceptionCounters, observedTrafficScope, accumulateTrafficScope, trafficPollInterval } = new Function(
	trafficUtils.slice(trafficUtils.indexOf('function interceptionCounters('), trafficUtils.indexOf('function createInlineAlert(')) +
	source.slice(source.indexOf('const TRAFFIC_WARMUP_MS'), source.indexOf('async function updateRuntimeBadges(')) +
	'\nreturn { interceptionCounters, observedTrafficScope, accumulateTrafficScope, trafficPollInterval };')();
const traffic = (core, direct, chain = 7) => interceptionCounters(
	'chain traffic_observation { # handle ' + chain + '\n' +
	'counter packets ' + core + ' bytes 100 comment "asclash-observed-core" # handle 8\n' +
	'counter packets ' + direct + ' bytes 100 comment "asclash-observed-direct" # handle 9\n}');
const baseline = traffic(4, 7);
assert.deepEqual(baseline, { chain: '7', core: 4, direct: 7 });
assert.equal(observedTrafficScope(baseline, traffic(6, 7)), 'all');
assert.equal(observedTrafficScope(baseline, traffic(6, 8)), 'selective');
assert.equal(observedTrafficScope(baseline, traffic(4, 8)), 'direct');
assert.equal(observedTrafficScope(baseline, traffic(4, 7)), 'idle');
assert.equal(observedTrafficScope(baseline, traffic(1, 7)), 'unknown');
assert.equal(observedTrafficScope(baseline, traffic(6, 8, 10)), 'unknown');
assert.equal(observedTrafficScope(baseline, interceptionCounters('')), 'unknown');
assert.equal(accumulateTrafficScope('idle', 'direct'), 'direct');
assert.equal(accumulateTrafficScope('direct', 'idle'), 'direct');
assert.equal(accumulateTrafficScope('direct', 'all'), 'selective');
assert.equal(accumulateTrafficScope('all', 'direct'), 'selective');
assert.equal(accumulateTrafficScope('selective', 'all'), 'selective');
assert.equal(accumulateTrafficScope('selective', 'unknown'), 'sampling');
assert.equal(trafficPollInterval('sampling'), 2500);
assert.equal(trafficPollInterval('idle'), 5000);
assert.equal(trafficPollInterval('selective'), 10000);
assert.equal(trafficPollInterval('unavailable'), 15000);
const start = source.indexOf('async function installKernel(');
const end = source.indexOf('\nfunction createKernelManagementSection', start);
if (start < 0 || end < 0) throw new Error('Could not locate installKernel');
const factory = new Function('fs', 'L', 'ui', 'E', '_', 'view_asclash_utils',
	`const REPO_PATTERN = /.+/;
${source.slice(start, end)}\nreturn installKernel;`);

const identitySource = fs.readFileSync(path.join(path.dirname(sourcePath), 'coreidentity.js'), 'utf8');
const statusFactory = new Function('fs', 'L', '_', 'baseclass', identitySource);

async function checkKernelIdentity() {
	let reply = { installed: true, detected: true, kind: 'prizrak', version: 'v1.19.34-r4', repo: 'legiz-ru/Prizrak-Core' };
	const status = statusFactory({
		exec: async (command, args) => {
			assert.equal(command, '/opt/clash/bin/asclash-api');
			assert.deepEqual(args, ['core-identity']);
			return { code: 0, stdout: JSON.stringify(reply) };
		}
	}, {}, value => value, { extend: methods => methods }).installedStatus;
	assert.deepEqual(await status(), reply);
	reply = { installed: true, detected: true, kind: '', version: 'v1.2.3', repo: '' };
	assert.deepEqual(await status(), { installed: true, detected: true, kind: null, version: 'v1.2.3', repo: null });
	reply = { installed: false };
	assert.deepEqual(await status(), { installed: false, version: null });
}

async function runInstall(state, loseStartResponse) {
	let token;
	const calls = [];
	const fsMock = {
		exec: async (command, args) => {
			calls.push([command, ...args]);
			token = args[1];
			if (loseStartResponse) throw new Error('RPC connection lost');
			return { code: 0 };
		},
		read: async statusPath => {
			assert.equal(statusPath, '/tmp/asclash-kernel-install.status-' + token);
			return [state, token, 'start'].join('|');
		}
	};
	const installKernel = factory(fsMock, { resolveDefault: (value, fallback) => value.catch(() => fallback) },
		{ addNotification: () => {} }, (...args) => args, value => ({ format: () => value }));
	await installKernel('https://github.com/MetaCubeX/mihomo/releases/download/v1/mihomo.gz', 'MetaCubeX/mihomo');
	assert.equal(calls.length, 1);
	assert.equal(calls[0][0], '/opt/clash/bin/asclash-kernel-install');
}

async function checkRestartButton() {
	let running = true;
	let finish;
	const calls = [];
	const elements = await openKernelSection({
		latestRelease: async () => null,
		getServiceState: () => running,
		runClashServiceAction: async (action, show) => {
			calls.push(action);
			show('Pending', 'pending');
			if (action === 'stop') await new Promise(resolve => { finish = resolve; });
			running = action !== 'stop';
			show('Done', 'success');
			return running;
		}
	});
	const toggle = elements.get('Start Service');
	const restart = elements.get('Restart Service');
	assert.equal(toggle.textContent, 'Stop Service');
	assert.equal(toggle.attributes['data-action'], 'stop');
	const stopping = toggle.click();
	assert.equal(toggle.disabled, true);
	assert.equal(restart.disabled, true);
	assert.deepEqual(elements.get('service alerts'), { text: 'Pending', tone: 'pending' });
	await restart.click();
	assert.deepEqual(calls, ['stop']);
	finish();
	await stopping;
	assert.equal(toggle.textContent, 'Start Service');
	assert.equal(toggle.attributes['data-action'], 'start');
	await toggle.click();
	assert.equal(toggle.textContent, 'Stop Service');
	await restart.click();
	assert.deepEqual(calls, ['stop', 'start', 'restart']);
	assert.deepEqual(elements.get('service alerts'), { text: 'Done', tone: 'success' });
	assert.equal(restart.disabled, false);
	assert.equal(toggle.disabled, false);
}

async function checkDraftOnSourceSwitch() {
	let editor;
	let pendingToken = 'candidate-a';
	let storedYaml = 'mode: rule\n';
	const revision = 'a'.repeat(64);
	const repo = 'MetaCubeX/mihomo';
	const buttons = new Map();
	const jobs = [];
	const createElement = (tag, attributes, label) => {
		const element = { style: {}, value: '', click: attributes?.click, append() {},
			addEventListener() {}, classList: { toggle() {} } };
		if (tag === 'textarea') editor = element;
		if (tag === 'button') buttons.set(label, element);
		return element;
	};
	const fsMock = {
		exec: async (_command, args) => {
			if (args[0] === 'pending') return { code: 0, stdout: `${pendingToken}|${repo}|false` };
			assert.deepEqual(args, ['editor', pendingToken]);
			return { code: 0, stdout: revision + '\n' + storedYaml };
		}
	};
	const makePanel = new Function('fs', 'E', '_', 'view_asclash_utils', 'runKernelJob', 'PAUSED_REPO',
		source.slice(source.indexOf('function createKernelCandidatePanel('), end) +
		'\nreturn createKernelCandidatePanel();');
	const translate = value => value.includes('%s') ? { format: text => value.replace('%s', text) } : value;
	const panel = makePanel(fsMock, createElement, translate,
		{ isLightTheme: () => true, createInlineAlert: () => ({ element: createElement('div', {}), show() {} }),
		  writeFile: async () => {}, discardStagedConfig: async () => {} },
		async (_token, args) => { jobs.push(args); return 'checked'; }, 'paused/repo');
	const check = buttons.get('Save and check draft');
	const activate = buttons.get('Switch kernel and configuration');

	await panel.refresh(repo);
	editor.value = 'mode: global\n';
	await panel.refresh('other/repo');
	await panel.refresh(repo);
	assert.equal(editor.value, 'mode: global\n');
	await check.click();
	assert.equal(jobs[0][2], pendingToken);
	assert.equal(jobs[0][4], revision);
	assert.equal(activate.disabled, false);
	await panel.refresh('other/repo');
	await panel.refresh(repo);
	assert.equal(activate.disabled, false);
	assert.equal(editor.value, 'mode: global\n');

	pendingToken = 'candidate-b';
	storedYaml = 'mode: direct\n';
	await panel.refresh(repo);
	assert.equal(editor.value, storedYaml);
	assert.equal(activate.disabled, true);
}

const officialRepo = 'MetaCubeX/mihomo';
const alternativeRepo = 'legiz-ru/Prizrak-Core';

async function openKernelSection({ latestRelease, detectArchitecture = async () => 'arm64', installKernel,
	installedStatus = async () => ({ installed: false }), readRepository = async () => officialRepo,
	getServiceState, runClashServiceAction }) {
	const elements = new Map();
	const createElement = (tag, attributes = {}, children) => {
		const element = {
			setAttribute(name, value) { attributes[name] = value; },
			tag, attributes, style: {}, isConnected: !!getServiceState, value: '', textContent: children,
			children: Array.isArray(children) ? children : children === undefined ? [] : [children],
			append(...items) { this.children.push(...items); },
			appendChild(item) { this.children.push(item); },
			replaceChildren(...items) { this.children = items; },
			addEventListener(event, handler) { this[event] = handler; }
		};
		if (tag === 'select') elements.set('source', element);
		if (typeof children === 'string') elements.set(children, element);
		return element;
	};
	const dependencies = {
		E: createElement,
		_: value => value.includes('%s') ? { format: text => value.replace('%s', text) } : value,
		view_asclash_utils: {
			isLightTheme: () => true,
			createInlineAlert: () => {
				const element = {};
				const key = !elements.has('service alerts') ? 'service alerts'
					: !elements.has('kernel install alert') ? 'kernel install alert' : 'release source alert';
				const notice = key !== 'service alerts';
				if (notice) element.hidden = true;
				elements.set(key, element);
				return { element, show: (text, tone) => {
					Object.assign(element, { text, tone });
					if (notice) element.hidden = !text;
				} };
			},
			getClashRunning: async () => getServiceState?.() ?? null,
			runClashServiceAction,
			detectMihomoArchitecture: detectArchitecture,
			findMihomoReleaseAsset: release => release?.compatible ? { browser_download_url: release.url } : null
		},
		coreIdentity: { coreIcon: () => '', coreName: kind => kind },
		createKernelCandidatePanel: onApplied => {
			elements.set('candidate applied', onApplied);
			return { panel: {}, refresh: async () => {} };
		},
		document: { hidden: false },
		window: { confirm: () => true },
		updateRuntimeBadges: async () => ({ serviceRunning: getServiceState() }),
		setTimeout: () => {}, setInterval: () => {},
		OFFICIAL_REPO: officialRepo, PRIZRAK_REPO: alternativeRepo, PAUSED_REPO: 'paused/repo', REPO_PATTERN: /\//,
		installedStatus,
		latestRelease,
		installKernel,
		readRepository,
		saveRepository: async () => {},
		ui: { addNotification() {} }
	};
	const makeSection = new Function(...Object.keys(dependencies),
		"'use strict';\n" +
		source.slice(source.indexOf('function normalizeVersion('), source.indexOf('const { interceptionCounters,')) +
		source.slice(end, source.lastIndexOf('return L.Class.extend(')) + '\nreturn createKernelManagementSection;');
	elements.set('kernel layout', makeSection(...Object.values(dependencies))());
	await new Promise(setImmediate);
	return elements;
}

async function checkServiceAndKernelLayout() {
	let running = false;
	let installResult = 'pending';
	let finishInstall;
	const serviceActions = [];
	const elements = await openKernelSection({
		getServiceState: () => running,
		latestRelease: async repo => ({ repo, version: 'v1', compatible: true, url: 'https://example.test/core.gz' }),
		installKernel: async () => {
			if (installResult === 'error') throw new Error('Validation failed');
			if (installResult === 'delayed') return new Promise(resolve => { finishInstall = resolve; });
			return installResult;
		},
		runClashServiceAction: async action => {
			serviceActions.push(action);
			return (running = action !== 'stop');
		}
	});
	const { kernelSection: kernel, serviceControls: [badges, actions], serviceAlert } = elements.get('kernel layout');
	assert.equal(elements.has('Clash Service'), false);
	assert.equal(badges.children.length, 2);
	assert.ok(badges.children.every(badge => badge.tag === 'span'));
	const [serviceBadge, trafficBadge] = badges.children;
	const [[heading, kernelBadge], kernelActions] = kernel.children[0].children.map(group => group.children);
	assert.equal(heading.textContent, 'Installed kernel');
	assert.equal(kernelBadge.tag, 'span');
	assert.equal(trafficBadge.textContent, 'Checking traffic interception…');
	assert.match(trafficBadge.attributes.style, /color:var\(--asc-muted\);/);
	assert.equal(trafficBadge.attributes.style, serviceBadge.attributes.style);
	assert.equal(trafficBadge.attributes.style, kernelBadge.attributes.style);
	assert.deepEqual(actions.children, [elements.get('Restart Service'), elements.get('Start Service')]);
	assert.equal(serviceAlert, elements.get('service alerts'));
	assert.equal(kernel.children[1], elements.get('Checking kernel status...'));
	const updates = kernel.children[2];
	assert.equal(updates.children[0], elements.get('Checking latest version…'));
	const disclosure = updates.children[2];
	assert.equal(disclosure.tag, 'details');
	assert.equal(Object.hasOwn(disclosure.attributes, 'open'), false);
	assert.equal(disclosure.children[0].textContent, 'Source for the next download');
	assert.equal(disclosure.children[1].children[0].children[0].textContent, officialRepo);
	assert.equal(disclosure.children[1].children[1].children[0], elements.get('source'));
	const download = elements.get('Download Latest Kernel');
	assert.deepEqual(kernelActions, [elements.get('Refresh Status')]);
	assert.equal(updates.children[1].children[0], download);
	assert.equal(updates.children[3], elements.get('kernel install alert'));
	await download.click();
	assert.equal(elements.get('kernel install alert').text, '');
	installResult = 'error';
	await download.click();
	assert.equal(elements.get('kernel install alert').tone, 'error');
	assert.equal(running, false);
	installResult = 'delayed';
	const installing = download.click();
	await new Promise(setImmediate);
	assert.equal(elements.get('Restart Service').disabled, true);
	assert.equal(elements.get('Start Service').disabled, true);
	assert.match(elements.get('kernel install alert').text, /restart automatically/);
	finishInstall('done');
	await installing;
	assert.equal(elements.get('kernel install alert').tone, 'warning');
	assert.deepEqual(serviceActions, []);
	assert.equal(running, false);
	assert.equal(elements.get('Start Service').disabled, false);
	await elements.get('Start Service').click();
	assert.equal(elements.get('kernel install alert').text, '');
	installResult = 'done';
	await download.click();
	assert.deepEqual(serviceActions, ['start']);
	assert.equal(elements.get('kernel install alert').tone, 'success');
	assert.match(elements.get('kernel install alert').text, /startup was confirmed/);
	const toggle = actions.children[1];
	assert.equal(toggle.textContent, 'Stop Service');
	await toggle.click();
	assert.equal(toggle.textContent, 'Start Service');
	await elements.get('candidate applied')();
	assert.match(elements.get('kernel install alert').text, /Start the Clash service/);
	assert.deepEqual(serviceActions, ['start', 'stop']);
}

async function checkUnavailableKernelStatus() {
	const start = source.indexOf('async function updateRuntimeBadges(');
	const end = source.indexOf('async function installKernel(', start);
	const build = new Function('fs', '_', 'view_asclash_utils', 'trafficPollInterval', 'interceptionCounters',
		source.slice(start, end) + '\nreturn updateRuntimeBadges;');
	const badge = () => ({ style: {}, dataset: {} });
	for (const [code, expected, message] of [
		[1, false, 'Kernel process is stopped'],
		[null, null, 'Kernel process status unavailable']
	]) {
		const service = badge(), kernel = badge(), traffic = badge();
		const update = build({ exec: async () => ({ code }) }, text => text,
			{ getClashRunning: async () => null }, () => 30000, () => null);
		assert.equal((await update(service, kernel, traffic, { checkedAt: Date.now() })).kernelRunning, expected);
		assert.equal(service.textContent, 'Service status unavailable');
		assert.equal(kernel.textContent, message);
		assert.equal(traffic.style.color, code === 1 ? 'var(--asc-error)' : 'var(--asc-muted)');
	}
}

async function checkInstalledKernelIndependentOfUpdates() {
	let selectSource, finishRelease;
	const pendingSource = new Promise(resolve => { selectSource = resolve; });
	const pendingRelease = new Promise(resolve => { finishRelease = resolve; });
	let installed = { installed: true, kind: 'Prizrak-Core', version: 'v1.19.35-r1', repo: alternativeRepo };
	let releaseCalls = 0;
	const elements = await openKernelSection({
		readRepository: () => pendingSource,
		installedStatus: async () => installed,
		latestRelease: async () => {
			if (++releaseCalls === 1) return pendingRelease;
			throw new Error('GitHub unavailable');
		}
	});
	const local = elements.get('Checking kernel status...');
	const remote = elements.get('Checking latest version…');
	const localRows = local.children;
	assert.match(JSON.stringify(localRows), /Installed.*Prizrak-Core.*v1\.19\.35-r1.*arm64/);
	assert.equal(releaseCalls, 0);
	selectSource(alternativeRepo);
	await new Promise(setImmediate);
	assert.equal(releaseCalls, 1);
	assert.equal(local.children, localRows);
	assert.equal(remote.textContent, 'Checking latest version…');
	finishRelease({ repo: alternativeRepo, version: 'v1.19.35-r1', compatible: true, url: 'https://example.test/core.gz' });
	await new Promise(setImmediate);
	assert.match(JSON.stringify(remote.children), /Kernel is up to date/);
	assert.doesNotMatch(JSON.stringify(remote.children), /Latest Available/);
	assert.equal(local.children, localRows);

	await elements.get('Refresh Status').click();
	assert.match(JSON.stringify(remote.children), /Failed to check latest version/);
	assert.equal(local.children, localRows);
	installed = { installed: false };
	await elements.get('Refresh Status').click();
	assert.match(JSON.stringify(local.children), /Not Installed.*arm64/);
	assert.doesNotMatch(JSON.stringify(local.children), /v1\.19\.35-r1/);
}

async function checkStaleReleaseRefresh() {
	let finishOld;
	const oldRelease = new Promise(resolve => { finishOld = resolve; });
	let installedChecks = 0;
	const elements = await openKernelSection({
		installedStatus: async () => {
			installedChecks++;
			return { installed: true, kind: 'Prizrak-Core', version: 'v1.19.34-r4' };
		},
		latestRelease: repo => repo === officialRepo ? oldRelease : Promise.resolve({ repo, compatible: true, version: 'v2' })
	});
	const status = elements.get('Checking kernel status...');
	const release = elements.get('Checking latest version…');
	assert.match(JSON.stringify(status.children), /Installed.*Prizrak-Core.*v1\.19\.34-r4.*arm64/);
	assert.doesNotMatch(JSON.stringify(status.children), /Latest Available|up to date/);
	elements.get('source').value = 'prizrak';
	await elements.get('Save release source').click();
	const kernel = elements.get('kernel layout').kernelSection;
	assert.equal(kernel.children[2].children[2].children[1].children[0].children[0].textContent, alternativeRepo);
	const download = elements.get('Download Latest Kernel');
	assert.match(JSON.stringify(release.children), /Latest Available: v2/);
	assert.equal(installedChecks, 1);
	assert.equal(download.disabled, false);

	finishOld({ repo: officialRepo, version: 'old-version', compatible: true });
	await new Promise(setImmediate);
	assert.match(JSON.stringify(release.children), /Latest Available: v2/);
	assert.doesNotMatch(JSON.stringify(release.children), /old-version/);
	assert.equal(download.disabled, false);
}

async function checkDownloadOnSourceSwitch() {
	let finishArchitecture;
	const slowDetection = new Promise(resolve => { finishArchitecture = resolve; });
	let delayDetection = false;
	const installed = [];
	const elements = await openKernelSection({
		latestRelease: async repo => ({ repo, compatible: true, url: 'https://github.com/' + repo + '/releases/download/v1/core.gz' }),
		detectArchitecture: () => {
			if (!delayDetection) return Promise.resolve('arm64');
			delayDetection = false;
			return slowDetection;
		},
		installKernel: async (url, repo) => { installed.push({ url, repo }); }
	});
	const download = elements.get('Download Latest Kernel');
	assert.equal(download.disabled, false);
	elements.get('source').value = 'prizrak';
	elements.get('source').change();
	assert.equal(download.disabled, true, 'unsaved repo must block installation');
	await download.click();
	assert.deepEqual(installed, []);
	elements.get('Cancel source change').click();
	assert.equal(download.disabled, false);
	delayDetection = true;
	const job = download.click();
	elements.get('source').value = 'prizrak';
	await elements.get('Save release source').click();
	assert.equal(download.disabled, true);
	assert.equal(download.textContent, 'Downloading...');
	assert.equal(elements.get('source').disabled, true);
	elements.get('source').value = 'official';
	await download.click();
	finishArchitecture('arm64');
	await job;
	assert.deepEqual(installed, [{
		url: 'https://github.com/' + officialRepo + '/releases/download/v1/core.gz',
		repo: officialRepo
	}]);
	assert.equal(download.disabled, false);
}

async function checkRepositorySave() {
	const calls = [];
	let reply = { code: 0 };
	const save = new Function('fs', '_', 'REPO_PATTERN',
		source.slice(source.indexOf('async function saveRepository('), source.indexOf('function normalizeVersion(')) +
		'\nreturn saveRepository;')({
		exec: async (...args) => { calls.push(args); return reply; }
	}, value => value, /^[\w.-]+\/[\w.-]+$/);
	await save(officialRepo);
	assert.deepEqual(calls, [['/opt/clash/bin/asclash-kernel-install', ['set-repository', officialRepo]]]);
	reply = { code: 1, stderr: 'settings unavailable\n' };
	await assert.rejects(save(alternativeRepo), /settings unavailable/);
}

(async () => {
	await checkKernelIdentity();
	await checkDraftOnSourceSwitch();
	await checkInstalledKernelIndependentOfUpdates();
	await checkStaleReleaseRefresh();
	await checkDownloadOnSourceSwitch();
	await checkRepositorySave();
	const utilsSource = fs.readFileSync(path.join(path.dirname(sourcePath), 'utils.js'), 'utf8');
	const selector = utilsSource.slice(utilsSource.indexOf('async function detectMihomoArchitecture()'),
		utilsSource.indexOf('return L.Class.extend('));
	let arch = 'aarch64_cortex-a53';
	let packageResult = { code: 3, stdout: '' };
	const { detectMihomoArchitecture, findMihomoReleaseAsset, checkASClashPackageUpdate } =
		new Function('fs', 'L', '_', selector + '\nreturn { detectMihomoArchitecture, findMihomoReleaseAsset, checkASClashPackageUpdate };')(
			{ read: async () => arch ? `DISTRIB_ARCH='${arch}'\n` : '', exec: async () => packageResult },
			{ resolveDefault: (result, fallback) => result.catch(() => fallback) }, value => value);
	assert.equal(await detectMihomoArchitecture(), 'arm64');
	arch = 'x86_64';
	assert.equal(await detectMihomoArchitecture(), 'amd64-v1');
	arch = 'mipsel_24kc';
	assert.equal(await detectMihomoArchitecture(), null);
	arch = 'mips_24kc';
	assert.equal(await detectMihomoArchitecture(), null);
	arch = 'arm_cortex-a7_neon-vfpv4';
	assert.equal(await detectMihomoArchitecture(), 'armv7');
	arch = 'unknown_board';
	assert.equal(await detectMihomoArchitecture(), null);
	arch = '';
	assert.equal(await detectMihomoArchitecture(), null);
	const release = (repo, version, ...names) => ({
		repo, version, assets: names.map(name => ({
			name, browser_download_url: `https://github.com/${repo}/releases/download/${version}/${name}`
		}))
	});
	const official = release('MetaCubeX/mihomo', 'v1.19.34',
		'mihomo-linux-amd64-v2-v1.19.34.gz', 'mihomo-linux-amd64-v1-v1.19.34.gz', 'mihomo-linux-arm64-v1.19.34.gz');
	const prizrak = release('legiz-ru/Prizrak-Core', 'v1.19.34-r4',
		'prizrak-core-linux-arm64-v1.19.34-r4.gz', 'prizrak-core-linux-mips-hardfloat-v1.19.34-r4.gz');
	assert.equal(findMihomoReleaseAsset(official, 'arm64'), official.assets[2]);
	assert.equal(findMihomoReleaseAsset(official, 'amd64-v1'), official.assets[1]);
	assert.equal(findMihomoReleaseAsset(official, null), null);
	assert.equal(findMihomoReleaseAsset(prizrak, 'arm64'), prizrak.assets[0]);
	assert.equal(findMihomoReleaseAsset(prizrak, 'mipsle-softfloat'), null);
	assert.equal(findMihomoReleaseAsset({...official, assets: [official.assets[0]]}, 'amd64-v1'), null);
	assert.equal(findMihomoReleaseAsset({...official, assets: [{...official.assets[2], browser_download_url: 'https://example.invalid/core.gz'}]}, 'arm64'), null);
	assert.equal(await checkASClashPackageUpdate(), null);
	packageResult = { code: 0, stdout: '4.8.6.1\n' };
	assert.equal(await checkASClashPackageUpdate(), '4.8.6.1');
	packageResult = { code: 1, stdout: '' };
	await assert.rejects(checkASClashPackageUpdate());
	await runInstall('done', false);
	await runInstall('done', true);
	await assert.rejects(runInstall('failed', false), /Kernel installation failed/);
	await checkRestartButton();
	await checkServiceAndKernelLayout();
	await checkUnavailableKernelStatus();

	console.log('Kernel install status and lost RPC response tests passed.');
})().catch(e => { console.error(e); process.exitCode = 1; });

'use strict';

const fs = require('fs');
const path = require('path');
const assert = require('node:assert/strict');

const sourcePath = path.join(__dirname, '..', 'luci-app-asclash', 'rootfs', 'www', 'luci-static', 'resources', 'view', 'asclash', 'kernel.js');
const source = fs.readFileSync(sourcePath, 'utf8');
const { interceptionCounters, observedTrafficScope, accumulateTrafficScope, trafficPollInterval } = new Function(source.slice(
	source.indexOf('function interceptionCounters('), source.indexOf('async function updateRuntimeBadges(')) +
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
	const start = source.indexOf("restartButton.addEventListener('click', async function()");
	const end = source.indexOf('\n\treturn container;', start);
	assert.ok(start >= 0 && end > start);
	const bind = new Function('restartButton', 'view_asclash_utils', 'ui', 'E', '_', 'refresh',
		source.slice(start, end));
	const cases = [
		{ restarted: false, running: true, phase: 'applied', tone: 'warning', checks: 0 },
		{ restarted: true, running: true, phase: 'deferred', tone: 'warning', checks: 1 },
		{ restarted: true, running: true, phase: 'failed', tone: 'warning', checks: 1 },
		{ restarted: true, running: true, phase: null, tone: 'warning', checks: 1 },
		{ restarted: true, running: false, phase: 'applied', tone: 'warning', checks: 1 },
		{ restarted: true, running: true, phase: 'applied', tone: 'info', checks: 1 }
	];
	for (const test of cases) {
		const notifications = [];
		let runningChecks = 0;
		let refreshes = 0;
		const button = { disabled: false, addEventListener(_event, handler) { this.click = handler; } };
		bind(button, {
			restartCoreWithLists: async timeout => {
				assert.equal(timeout, 90000);
				assert.equal(button.disabled, true);
				return { restarted: test.restarted, progress: test.phase ? { phase: test.phase } : null };
			},
			getClashRunning: async () => {
				runningChecks++;
				return test.running;
			}
		}, { addNotification(_title, text, tone) { notifications.push({ text, tone }); } },
		(_tag, text) => text, text => text, async () => { refreshes++; });
		await button.click();
		assert.equal(notifications.at(-1).tone, test.tone);
		assert.equal(notifications.some(({ text }) => text === 'Clash service restarted successfully.'), test.tone === 'info');
		assert.equal(runningChecks, test.checks);
		assert.equal(refreshes, test.tone === 'info' ? 1 : 0);
		assert.equal(button.disabled, false);
	}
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
		{ isLightTheme: () => true, writeFile: async () => {}, discardStagedConfig: async () => {} },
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
	installedStatus = async () => ({ installed: false }) }) {
	const elements = new Map();
	const createElement = (tag, _attributes, children) => {
		const element = {
			style: {}, isConnected: false, value: '', textContent: children,
			children: Array.isArray(children) ? children : [children],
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
			detectMihomoArchitecture: detectArchitecture,
			findMihomoReleaseAsset: release => release?.compatible ? { browser_download_url: release.url } : null
		},
		coreIdentity: { coreIcon: () => '', coreName: kind => kind },
		createKernelCandidatePanel: () => ({ panel: {}, refresh: async () => {} }),
		setTimeout: () => {}, setInterval: () => {},
		OFFICIAL_REPO: officialRepo, PRIZRAK_REPO: alternativeRepo, PAUSED_REPO: 'paused/repo', REPO_PATTERN: /\//,
		installedStatus,
		latestRelease,
		installKernel,
		readRepository: async () => officialRepo,
		saveRepository: async () => {},
		ui: { addNotification() {} }
	};
	const makeSection = new Function(...Object.keys(dependencies),
		source.slice(end, source.lastIndexOf('return L.Class.extend(')) + '\nreturn createKernelManagementSection;');
	makeSection(...Object.values(dependencies))({ append() {} });
	await new Promise(setImmediate);
	return elements;
}

async function checkStaleReleaseRefresh() {
	let finishOld;
	const oldRelease = new Promise(resolve => { finishOld = resolve; });
	const elements = await openKernelSection({
		installedStatus: async () => ({ installed: true, kind: 'Prizrak-Core', version: 'v1.19.34-r4' }),
		latestRelease: repo => repo === officialRepo ? oldRelease : Promise.resolve({ repo, compatible: false })
	});
	const status = elements.get('Checking kernel status...');
	assert.match(JSON.stringify(status.children), /Installed.*Prizrak-Core.*v1\.19\.34-r4.*arm64/);
	assert.doesNotMatch(JSON.stringify(status.children), /Latest Available|up to date/);
	elements.get('source').value = 'prizrak';
	await elements.get('Save release source').click();
	const download = elements.get('Download Latest Kernel');
	assert.match(JSON.stringify(status.children), /No compatible kernel binary/);
	assert.equal(download.disabled, true);

	finishOld({ repo: officialRepo, version: 'old-version', compatible: true });
	await new Promise(setImmediate);
	assert.match(JSON.stringify(status.children), /No compatible kernel binary/);
	assert.equal(download.disabled, true);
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
	delayDetection = true;
	const job = download.click();
	elements.get('source').value = 'prizrak';
	await elements.get('Save release source').click();
	assert.equal(download.disabled, true);
	assert.equal(download.textContent, 'Downloading...');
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
	assert.equal(await detectMihomoArchitecture(), 'mipsle-softfloat');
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

	console.log('Kernel install status and lost RPC response tests passed.');
})().catch(e => { console.error(e); process.exitCode = 1; });

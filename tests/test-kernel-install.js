'use strict';

const fs = require('fs');
const path = require('path');
const assert = require('node:assert/strict');

const sourcePath = path.join(__dirname, '..', 'luci-app-asclash', 'rootfs', 'www', 'luci-static', 'resources', 'view', 'asclash', 'kernel.js');
const source = fs.readFileSync(sourcePath, 'utf8');
const start = source.indexOf('async function installKernel(url) {');
const end = source.indexOf('\nasync function readRepository', start);
if (start < 0 || end < 0) throw new Error('Could not locate installKernel');
const factory = new Function('fs', 'L', 'ui', 'E', '_', 'view_asclash_utils', `${source.slice(start, end)}\nreturn installKernel;`);

async function runInstall(verifyFails) {
	const files = new Map([['/opt/clash/bin/clash', 'old-kernel']]);
	let running = true;
	const calls = [];
	const fsMock = {
		stat: async file => files.has(file) ? { size: files.get(file).length } : null,
		exec: async (command, args) => {
			calls.push([command, ...args]);
			if (command === 'curl') return { code: 0, stderr: '' };
			if (command === 'gzip') { files.set(args[1].replace(/\.gz$/, ''), 'new-kernel'); return { code: 0, stderr: '' }; }
			if (command === '/bin/mkdir') {
				if (files.has(args[0])) return { code: 1, stderr: 'lock exists' };
				files.set(args[0], 'lock');
				return { code: 0, stderr: '' };
			}
			if (command === 'chmod') return { code: 0, stderr: '' };
			if (command === '/etc/init.d/clash' && args[0] === 'stop') { running = false; return { code: 0, stderr: '' }; }
			if (command === '/bin/mv') {
				const [src, dst] = args.slice(1);
				if (!files.has(src)) return { code: 1, stderr: 'missing source' };
				files.set(dst, files.get(src)); files.delete(src);
				return { code: 0, stderr: '' };
			}
			if (command === '/bin/rm') { for (const file of args.slice(1)) files.delete(file); return { code: 0, stderr: '' }; }
			if (command === '/opt/clash/bin/clash' && args[0] === '-v')
				return { code: verifyFails ? 1 : 0, stderr: verifyFails ? 'bad kernel' : '' };
			return { code: 0, stderr: '' };
		}
	};
	const utils = {
		getClashRunning: async () => running,
		waitForServiceStatus: async (_fn, target) => running === target,
		execDetached: async command => { calls.push(['detached', command]); if (command.endsWith('clash start')) running = true; return { code: 0 }; }
	};
	const notices = [];
	const installKernel = factory(fsMock, { resolveDefault: async (value, fallback) => value || fallback }, { addNotification: (...args) => notices.push(args) }, (...args) => args, value => value, utils);
	let error = null;
	try { await installKernel('https://example.invalid/core.gz'); }
	catch (e) { error = e; }
	return { files, running, calls, notices, error };
}

(async () => {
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
	const success = await runInstall(false);
	if (success.error || success.files.get('/opt/clash/bin/clash') !== 'new-kernel' || success.running)
		throw new Error(`Successful kernel installation had unexpected state: error=${success.error && success.error.message}, binary=${success.files.get('/opt/clash/bin/clash')}, running=${success.running}`);
	if (success.files.has('/tmp/mihomo-kernel-install.lock'))
		throw new Error('Successful kernel installation left its concurrency lock behind');
	if ([...success.files.keys()].some(file => file.includes('.backup-')))
		throw new Error('Successful kernel installation left the old binary backup behind');

	const failed = await runInstall(true);
	if (!failed.error || failed.files.get('/opt/clash/bin/clash') !== 'old-kernel' || !failed.running)
		throw new Error('Failed verification did not restore the previous binary and running service');
	if (failed.files.has('/tmp/mihomo-kernel-install.lock'))
		throw new Error('Failed kernel installation left its concurrency lock behind');
	if ([...failed.files.keys()].some(file => file.includes('.backup-')))
		throw new Error('Rollback left a stale backup despite a successful restore');

	console.log('Kernel install rollback tests passed.');
})().catch(e => { console.error(e); process.exitCode = 1; });

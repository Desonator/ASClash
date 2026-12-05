'use strict';
'require baseclass';
'require fs';

const OFFICIAL_REPO = 'MetaCubeX/mihomo';
const PRIZRAK_REPO = 'legiz-ru/Prizrak-Core';
const REPO_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const KERNEL_ORIGIN_PATH = '/opt/clash/bin/kernel-origin.json';

function identifyKernel(output, repo) {
	const lines = String(output || '').trim().split(/\r?\n/);
	if (lines.some(line => /^meow(?:-rs| meta)?\s+v?\d/i.test(line.trim()))) return 'meow';
	if (lines.some(line => /^prizrak(?:-core)?(?:\s|$)/i.test(line.trim()))) return 'prizrak';
	if (lines.some(line => /^mihomo(?:\s|$)/i.test(line.trim()))) {
		if (repo?.toLowerCase() === PRIZRAK_REPO.toLowerCase()) return 'prizrak';
		return repo?.toLowerCase() === OFFICIAL_REPO.toLowerCase() ? 'mihomo' : repo ? 'custom' : 'mihomo-compatible';
	}
	return null;
}

async function kernelFingerprint(path) {
	const result = await fs.exec('/usr/bin/md5sum', [path]);
	const match = String(result.stdout || '').match(/^([a-f0-9]{32})\s/i);
	return result.code === 0 && match ? match[1] : null;
}

async function installedStatus() {
	const path = '/opt/clash/bin/clash';
	const stat = await L.resolveDefault(fs.stat(path), null);
	if (!stat) return { installed: false, version: null };
	try {
		const result = await fs.exec(path, ['-v']);
		if (result.code !== 0) throw new Error('Version check failed');
		const output = [result.stdout, result.stderr].filter(Boolean).join('\n').trim();
		let repo = null;
		try {
			const metadata = JSON.parse(await fs.read(KERNEL_ORIGIN_PATH));
			if (REPO_PATTERN.test(metadata.repo || '') && /^[a-f0-9]{32}$/i.test(metadata.fingerprint || '') &&
			    metadata.fingerprint === await kernelFingerprint(path))
				repo = metadata.repo;
		} catch (_e) {}
		const kind = identifyKernel(output, repo);
		const match = output.match(/v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?/i);
		return { installed: true, version: match?.[0] || output.split('\n')[0].slice(0, 90) || _('Unknown'), kind, repo, detected: true };
	} catch (e) {}
	return { installed: true, version: _('Installed (%dMB)').format(Math.round(stat.size / 1024 / 1024)) };
}

async function readRepository() {
	const settings = await L.resolveDefault(fs.read('/opt/clash/settings'), '');
	const match = settings.match(/^MIHOMO_RELEASE_REPO=(.+)$/m);
	return match && REPO_PATTERN.test(match[1].trim()) ? match[1].trim() : OFFICIAL_REPO;
}

function coreName(kind) {
	const names = {
		mihomo: 'Mihomo',
		prizrak: 'Prizrak-Core',
		meow: 'meow-rs',
		custom: _('Custom Mihomo build'),
		'mihomo-compatible': _('Mihomo-compatible (origin unknown)')
	};
	return names[kind] || _('Unknown');
}

return baseclass.extend({
	OFFICIAL_REPO, PRIZRAK_REPO, REPO_PATTERN,
	installedStatus, readRepository, coreName
});
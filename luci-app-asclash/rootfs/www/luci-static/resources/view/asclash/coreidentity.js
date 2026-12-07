'use strict';
'require baseclass';
'require fs';

const OFFICIAL_REPO = 'MetaCubeX/mihomo';
const PRIZRAK_REPO = 'legiz-ru/Prizrak-Core';
const REPO_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
async function installedStatus() {
	try {
		const result = await fs.exec('/opt/clash/bin/asclash-api', ['core-identity']);
		if (result.code === 0) {
			const status = JSON.parse(result.stdout);
			if (status.installed === false) return { installed: false, version: null };
			if (status.installed === true && status.detected)
				return {
					installed: true, version: status.version || _('Unknown'),
					kind: status.kind || null, repo: status.repo || null, detected: true
				};
			if (status.installed === true && Number.isFinite(status.size))
				return { installed: true, version: _('Installed (%dMB)').format(Math.round(status.size / 1024 / 1024)) };
		}
	} catch (_e) {}
	const stat = await L.resolveDefault(fs.stat('/opt/clash/bin/clash'), null);
	return stat
		? { installed: true, version: _('Installed (%dMB)').format(Math.round(stat.size / 1024 / 1024)) }
		: { installed: false, version: null };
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

function coreIcon(kind) {
	if (kind === 'mihomo') {
		return E('img', {
			src: (L.env.resource || '/luci-static/resources') + '/view/asclash/mihomo.jpeg',
			alt: '', width: 17, height: 17, style: 'border-radius:3px;vertical-align:middle;'
		});
	}
	const icons = { prizrak: '👻', meow: '🐾' };
	return E('span', { 'aria-hidden': 'true' }, icons[kind] || '⚙️');
}

return baseclass.extend({
	OFFICIAL_REPO, PRIZRAK_REPO, REPO_PATTERN,
	installedStatus, readRepository, coreName, coreIcon
});
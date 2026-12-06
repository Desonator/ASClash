'use strict';
'require view';
'require fs';
'require ui';
'require view.asclash.utils';

'require view.asclash.coreidentity as coreIdentity';

const { OFFICIAL_REPO, PRIZRAK_REPO, REPO_PATTERN, readRepository, installedStatus } = coreIdentity;

function isRussianUi() {
	const lang = String((L.env && L.env.lang) || document.documentElement.lang || navigator.language || '').toLowerCase();
	return lang.startsWith('ru') || _('Mihomo Kernel Management') === 'Управление ядром Mihomo';
}

function localized(english, russian) {
	return isRussianUi() ? russian : _(english);
}

async function latestRelease(repo) {
	if (!REPO_PATTERN.test(repo)) throw new Error(_('Invalid GitHub repository. Use owner/repository format.'));
	const response = await fetch(`https://api.github.com/repos/${repo}/releases/latest`, {
		headers: { 'Accept': 'application/vnd.github+json' }
	});
	if (!response.ok) throw new Error(_('HTTP %d: %s').format(response.status, response.statusText));
	const data = await response.json();
	if (data.prerelease) throw new Error(_('Latest release is a pre-release'));
	return { version: data.tag_name, assets: data.assets || [], repo };
}

async function saveRepository(repo) {
	if (!REPO_PATTERN.test(repo)) throw new Error(_('Invalid GitHub repository. Use owner/repository format.'));
	const current = await L.resolveDefault(fs.read('/opt/clash/settings'), '');
	const lines = current.split(/\r?\n/).filter(line => !/^MIHOMO_RELEASE_REPO=/.test(line));
	lines.push(`MIHOMO_RELEASE_REPO=${repo}`);
	await fs.write('/opt/clash/settings', lines.filter((line, index, all) => line || index < all.length - 1).join('\n') + '\n');
}

function normalizeVersion(value) {
	const match = String(value || '').trim().match(/v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/);
	return match ? match[1] : String(value || '').trim().replace(/^v/i, '');
}

async function updateRuntimeBadgesLegacy(serviceBadge, kernelBadge) {
	const badgeStyle = 'display:inline-block;padding:4px 10px;border-radius:3px;font-size:12px;font-weight:bold;text-transform:uppercase;color:#fff;margin:0;';
	serviceBadge.textContent = localized('Checking...', 'Проверка...');
	kernelBadge.textContent = localized('Checking...', 'Проверка...');
	serviceBadge.style.cssText = badgeStyle + 'background-color:#777;';
	kernelBadge.style.cssText = badgeStyle + 'background-color:#777;';
	const kernelExecutable = '/opt/clash/bin/clash';
	const findKernelProcess = `for exe in /proc/[0-9]*/exe; do [ "$(readlink "$exe" 2>/dev/null)" = "${kernelExecutable}" ] && exit 0; done; exit 1`;
	const [serviceRunning, kernelResult] = await Promise.all([
		view_asclash_utils.getClashRunning(),
		fs.exec('/bin/sh', ['-c', findKernelProcess]).catch(() => ({ code: 1 }))
	]);
	serviceBadge.textContent = serviceRunning ? localized('Service is running', 'Служба запущена') : localized('Service is stopped', 'Служба остановлена');
	serviceBadge.style.backgroundColor = serviceRunning ? '#5cb85c' : '#d9534f';
	const kernelRunning = kernelResult.code === 0;
	kernelBadge.textContent = kernelRunning ? localized('Kernel process is running', 'Ядро запущено') : localized('Kernel process is stopped', 'Ядро остановлено');
	kernelBadge.style.backgroundColor = kernelRunning ? '#5cb85c' : '#d9534f';
	return { serviceRunning: !!serviceRunning, kernelRunning };
}

function interceptionCounters(text) {
	const chain = /\bchain traffic_observation\s*\{\s*# handle (\d+)/.exec(text)?.[1];
	const counters = {};
	for (const line of text.split('\n')) {
		const match = /\bcounter packets (\d+) bytes \d+\s+comment "asclash-observed-(core|direct)"/.exec(line);
		if (match) counters[match[2]] = Number(match[1]);
	}
	return chain && Number.isSafeInteger(counters.core) && Number.isSafeInteger(counters.direct)
		? { chain, ...counters } : null;
}

function observedTrafficScope(previous, current) {
	if (!previous || !current || previous.chain !== current.chain ||
	    current.core < previous.core || current.direct < previous.direct)
		return 'unknown';
	const core = current.core > previous.core;
	const direct = current.direct > previous.direct;
	return core ? (direct ? 'selective' : 'all') : direct ? 'direct' : 'idle';
}

const TRAFFIC_WARMUP_MS = 2500;

function accumulateTrafficScope(previousScope, sampleScope) {
	if (sampleScope === 'unknown') return 'sampling';
	if (sampleScope === 'idle') return previousScope;
	if (sampleScope === 'selective' ||
	    (previousScope === 'direct' && sampleScope === 'all') ||
	    (previousScope === 'all' && sampleScope === 'direct'))
		return 'selective';
	return previousScope === 'selective' ? previousScope : sampleScope;
}

function trafficPollInterval(scope) {
	if (scope === 'sampling') return TRAFFIC_WARMUP_MS;
	if (scope === 'idle') return 5000;
	return scope === 'unavailable' ? 15000 : 10000;
}

async function updateRuntimeBadges(serviceBadge, kernelBadge, trafficBadge, observation) {
	const badgeStyle = 'display:inline-block;padding:3px 8px;border-radius:3px;font-size:12px;font-weight:600;color:#fff;margin:0;';
	if (!serviceBadge.dataset.initialized) {
		serviceBadge.textContent = localized('Checking...', 'Проверка...');
		kernelBadge.textContent = localized('Checking...', 'Проверка...');
		serviceBadge.style.cssText = badgeStyle + 'background-color:#777;';
		kernelBadge.style.cssText = badgeStyle + 'background-color:#777;';
	}
	const kernelExecutable = '/opt/clash/bin/clash';
	const findKernelProcess = `for exe in /proc/[0-9]*/exe; do
		[ "$(readlink "$exe" 2>/dev/null)" = "${kernelExecutable}" ] || continue
		proc=\${exe%/exe}
		IFS= read -r stat < "$proc/stat" || continue
		set -- \${stat##*) }
		shift 19 || continue
		[ -n "$1" ] || continue
		printf '%s:%s\\n' "$proc" "$1"
		exit 0
	done; exit 1`;
	const now = Date.now();
	const sampleDue = now - observation.checkedAt >= trafficPollInterval(observation.scope);
	const [serviceRunning, kernelResult, firewall] = await Promise.all([
		view_asclash_utils.getClashRunning(),
		fs.exec('/bin/sh', ['-c', findKernelProcess]).catch(() => ({ code: null })),
		sampleDue ? fs.exec('/usr/sbin/nft', ['-a', 'list', 'chain', 'inet', 'clash', 'traffic_observation']).catch(() => null) : null
	]);
	const kernelRunning = kernelResult.code === 0;
	const runtime = kernelRunning || kernelResult.code === 1
		? JSON.stringify([serviceRunning, kernelRunning, kernelResult.stdout?.trim()])
		: null;
	if (runtime !== null && runtime !== observation.runtime) {
		Object.assign(observation, { runtime, previous: null, scope: 'sampling', accumulated: 'idle', checkedAt: 0 });
	}
	const serviceText = serviceRunning ? localized('Service is running', 'Служба запущена') : localized('Service is stopped', 'Служба остановлена');
	const kernelText = kernelRunning ? localized('Kernel process is running', 'Ядро запущено') : localized('Kernel process is stopped', 'Ядро остановлено');
	if (serviceBadge.textContent !== serviceText) serviceBadge.textContent = serviceText;
	if (kernelBadge.textContent !== kernelText) kernelBadge.textContent = kernelText;
	serviceBadge.style.backgroundColor = serviceRunning ? '#5cb85c' : '#d9534f';
	kernelBadge.style.backgroundColor = kernelRunning ? '#5cb85c' : '#d9534f';
	if (sampleDue) {
		const counters = firewall?.code === 0 ? interceptionCounters(firewall.stdout || '') : null;
		if (counters) {
			const sample = observedTrafficScope(observation.previous, counters);
			const scope = accumulateTrafficScope(observation.accumulated, sample);
			observation.accumulated = scope === 'sampling' ? 'idle' : scope;
			observation.scope = scope;
			observation.previous = counters;
		} else {
			observation.scope = 'unavailable';
		}
		observation.checkedAt = now;
	}
	let scope = observation.scope;
	if (kernelResult.code === 1)
		scope = scope === 'all' || scope === 'selective' ? 'coreUnavailable' : 'none';
	else if (!kernelRunning)
		scope = 'unknown';
	const trafficStates = {
		all: [_('Interception observed'), '#345b85'],
		selective: [_('Selective interception'), '#654990'],
		direct: [_('Bypass observed'), '#176b63'],
		idle: [_('Waiting for LAN traffic'), '#626a74'],
		none: [_('Core unavailable'), '#a33140'],
		coreUnavailable: [_('Marked, core down'), '#b42336'],
		sampling: [_('Sampling traffic'), '#626a74'],
		unavailable: [_('Counters unavailable'), '#805300'],
		unknown: [_('Interception unchecked'), '#626a74']
	};
	const [trafficText, trafficColor] = trafficStates[scope];
	if (trafficBadge.textContent !== trafficText) trafficBadge.textContent = trafficText;
	trafficBadge.style.cssText = badgeStyle + 'background-color:' + trafficColor + ';';
	serviceBadge.dataset.initialized = 'true';
	kernelBadge.dataset.initialized = 'true';
	return { serviceRunning: !!serviceRunning, kernelRunning };
}

async function installKernel(url, sourceRepo) {
	const token = Date.now() + '-' + Math.random().toString(36).slice(2);
	const helper = '/opt/clash/bin/asclash-kernel-install';
	const statusPath = '/tmp/asclash-kernel-install.status';

	let start;
	try {
		start = await fs.exec(helper, ['start', token, sourceRepo, url]);
	} catch (_e) {
		// The router may have accepted the job before the RPC connection was lost.
	}
	if (start && start.code !== 0)
		throw new Error((start.stderr || '').trim() || _('Could not start kernel installation.'));

	let accepted = false;
	for (let attempt = 0; attempt < 420; attempt++) {
		const status = await L.resolveDefault(fs.read(statusPath), '');
		const [state, job, detail] = status.trim().split('|');
		if (job === token) {
			accepted = true;
			if (state === 'done') {
				ui.addNotification(null, E('p', _('Kernel installed successfully.')), 'info');
				return;
			}
			if (state === 'failed')
				throw new Error(_('Kernel installation failed. Stage: %s. Check the system log.').format(detail));
		}
		if (!accepted && attempt >= 10)
			throw new Error(_('Could not confirm that the router accepted the kernel installation.'));
		await new Promise(resolve => setTimeout(resolve, 2000));
	}
	throw new Error(_('Kernel installation status is unavailable. Check the system log before retrying.'));
}

function createKernelManagementSection(runtimeBadges) {
	const light = view_asclash_utils.isLightTheme();
	const text = light ? '#1f2937' : '#d1d5db';
	const muted = light ? '#4b5563' : '#9ca3af';
	const card = light ? '#f9f9f9' : 'rgba(255,255,255,0.04)';
	const border = light ? '#ddd' : '#444';
	const container = E('section', {
		'class': 'cbi-section',
		style: `margin:0 0 12px;padding:6px 12px 12px;border:1px solid ${border};border-radius:6px;background:${card};`
	});
	const serviceBadge = E('span', { 'aria-live': 'polite' }, localized('Checking...', 'Проверка...'));
	const kernelBadge = E('span', { 'aria-live': 'polite' }, localized('Checking...', 'Проверка...'));
	const trafficBadge = E('span', {
		'aria-live': 'polite',
		title: _('Open a new IPv4 connection from a LAN device to collect a sample. Selective interception requires observing both marked traffic and bypass. Firewall marks do not confirm delivery to Mihomo.')
	}, _('Checking traffic interception…'));
	container.appendChild(E('h3', { style: 'margin:0;' }, _('Mihomo Kernel Management')));
	runtimeBadges.append(serviceBadge, kernelBadge, trafficBadge);
	container.appendChild(E('div', { 'class': 'cbi-section-descr' }, _('Download and manage the Mihomo (Clash Meta) kernel binary.')));
	const sourceSelect = E('select', { 'class': 'cbi-input-select' }, [
		E('option', { value: 'official' }, localized('Official Mihomo', 'Официальный Mihomo')),
		E('option', { value: 'prizrak' }, _('Prizrak-Core')),
		E('option', { value: 'custom' }, localized('Custom GitHub release', 'Свой релиз GitHub'))
	]);
	const repoInput = E('input', { type: 'text', class: 'cbi-input-text', placeholder: 'owner/repository', style: 'flex:0 1 14rem;min-width:0;max-width:100%;' });
	const saveButton = E('button', { class: 'btn' }, localized('Save release source', 'Сохранить источник'));
	const status = E('div', { style: `margin:8px 0 0;padding-top:8px;border-top:1px solid ${border};color:${text};` });
	const statusContent = E('div', {}, localized('Checking kernel status...', 'Проверка состояния ядра...'));
	const downloadButton = E('button', { class: 'btn' }, _('Download Latest Kernel'));
	const refreshButton = E('button', { class: 'btn' }, _('Refresh Status'));
	const restartButton = E('button', { class: 'btn' }, localized('Restart Service', 'Перезапустить службу'));
	const actions = E('div', { style: 'margin:10px 0 0;display:flex;justify-content:center;flex-wrap:wrap;gap:8px;' }, [downloadButton, refreshButton, restartButton]);
	const notice = E('div', { style: `margin: 12px 0 6px; padding: 8px 12px; background: ${light ? '#fff3cd' : 'rgba(255,193,7,0.12)'}; border-left: 4px solid #ffc107; border-radius: 4px; font-size: 12px; color: ${light ? '#856404' : '#fcd34d'};` }, localized(
		'Restart Clash service after installing or updating the kernel',
		'Перезапустите службу Clash после установки или обновления ядра'
	));
	status.appendChild(statusContent);
	container.appendChild(E('div', { style: 'display:flex; align-items:center; gap:8px; flex-wrap:wrap; margin:12px 0;' }, [
		E('label', { class: 'cbi-value-title', style: 'width:auto;' }, localized('Source for the next download', 'Источник для следующей загрузки')), sourceSelect, repoInput, saveButton
	]));
	container.insertBefore(status, container.lastChild);
	container.append(notice, actions);

	const observation = { checkedAt: 0, previous: null, scope: 'unknown' };
	let badgesUpdating = false;
	let trafficWarmupTimer;
	async function refreshRuntimeState() {
		if (badgesUpdating || !container.isConnected || document.hidden) return;
		badgesUpdating = true;
		try {
			await updateRuntimeBadges(serviceBadge, kernelBadge, trafficBadge, observation);
		} finally {
			badgesUpdating = false;
			clearTimeout(trafficWarmupTimer);
			if (observation.scope === 'sampling')
				trafficWarmupTimer = setTimeout(refreshRuntimeState, TRAFFIC_WARMUP_MS);
		}
	}
	setTimeout(refreshRuntimeState, 0);
	const badgePollTimer = setInterval(() => {
		if (!container.isConnected) {
			clearInterval(badgePollTimer);
			clearTimeout(trafficWarmupTimer);
			return;
		}
		if (!document.hidden) refreshRuntimeState();
	}, 5000);

	let repo = OFFICIAL_REPO;
	async function refresh() {
		refreshRuntimeState();
		downloadButton.disabled = true;
		downloadButton.textContent = _('Checking...');
		try {
			const [installed, arch, release] = await Promise.all([installedStatus(), view_asclash_utils.detectMihomoArchitecture(), latestRelease(repo).catch(() => null)]);
			const separator = () => E('span', { 'aria-hidden': 'true', style: 'opacity:.55' }, '·');
			const row = items => E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;gap:2px 8px;margin:4px 0;' }, items);
			const icons = { prizrak: '👻', meow: '🐾' };
			const coreIcon = installed.kind === 'mihomo'
				? E('img', {
					src: (L.env.resource || '/luci-static/resources') + '/view/asclash/mihomo.jpeg',
					alt: '', width: 17, height: 17, style: 'border-radius:3px;vertical-align:middle;'
				})
				: E('span', { 'aria-hidden': 'true' }, icons[installed.kind] || '⚙️');
			const installState = E('strong', {}, installed.installed ? `✅ ${_('Installed')}` : `❌ ${_('Not Installed')}`);
			const rows = [
				row(installed.installed ? [
					E('strong', { title: localized('Kernel', 'Ядро') }, [coreIcon, ' ', coreIdentity.coreName(installed.kind)]),
					separator(), installState
				] : [installState]),
				row([
					...(installed.installed ? [`📦 ${_('Version')}: ${installed.version}`, separator()] : []),
					`🏗️ ${_('System Architecture')}: ${arch || _('Unknown')}`
				])
			];
			if (view_asclash_utils.findMihomoReleaseAsset(release, arch)) {
				const upToDate = installed.repo?.toLowerCase() === release.repo.toLowerCase() &&
					normalizeVersion(installed.version) === normalizeVersion(release.version);
				rows.push(row([
					`🚀 ${_('Latest Available')}: ${release.version}`,
					...(upToDate ? [separator(), `✨ ${_('Kernel is up to date')}`] : [])
				]));
				downloadButton.textContent = installed.installed ? (upToDate ? _('Reinstall Kernel') : _('Download Update')) : _('Download Latest Kernel');
				downloadButton.disabled = false;
			} else {
				rows.push(E('div', { style: 'margin-top:5px;color:#dc3545' },
					release ? _('No compatible kernel binary in the latest release.') : _('Failed to check latest version')));
				downloadButton.textContent = _('Download Latest Kernel');
			}
			statusContent.replaceChildren(...rows);
		} catch (e) {
			statusContent.textContent = _('Failed to check kernel status: %s').format(e.message);
			downloadButton.textContent = _('Download Latest Kernel');
		}
	}
	readRepository().then(value => {
		repo = value;
		const normalizedRepo = repo.toLowerCase();
		const source = normalizedRepo === OFFICIAL_REPO.toLowerCase() ? 'official'
			: normalizedRepo === PRIZRAK_REPO.toLowerCase() ? 'prizrak' : 'custom';
		sourceSelect.value = source;
		repoInput.value = source === 'custom' ? repo : '';
		repoInput.style.display = source === 'custom' ? '' : 'none';
		refresh();
	}).catch(refresh);
	sourceSelect.addEventListener('change', () => { repoInput.style.display = sourceSelect.value === 'custom' ? '' : 'none'; });
	saveButton.addEventListener('click', async () => {
		const nextRepo = sourceSelect.value === 'official' ? OFFICIAL_REPO
			: sourceSelect.value === 'prizrak' ? PRIZRAK_REPO : repoInput.value.trim();
		if (!REPO_PATTERN.test(nextRepo)) {
			ui.addNotification(null, E('p', _('Enter a GitHub repository as owner/repository.')), 'error');
			return;
		}
		saveButton.disabled = true;
		try {
			await saveRepository(nextRepo);
			repo = nextRepo;
			ui.addNotification(null, E('p', _('Release source saved: %s').format(repo)), 'success');
			await refresh();
		} catch (e) {
			ui.addNotification(null, E('p', _('Failed to save release source: %s').format(e.message)), 'error');
		} finally { saveButton.disabled = false; }
	});
	downloadButton.addEventListener('click', async () => {
		downloadButton.disabled = true;
		downloadButton.textContent = _('Downloading...');
		try {
			const arch = await view_asclash_utils.detectMihomoArchitecture();
			const release = await latestRelease(repo);
			const asset = view_asclash_utils.findMihomoReleaseAsset(release, arch);
			if (!asset) throw new Error(_('No compatible binary found for architecture %s in %s').format(arch, repo));
			await installKernel(asset.browser_download_url, release.repo);
		} catch (e) {
			ui.addNotification(null, E('p', _('Download failed: %s').format(e.message)), 'error');
		} finally { await refresh(); }
	});
	refreshButton.addEventListener('click', () => refresh());
	restartButton.addEventListener('click', async function() {
		this.disabled = true;
		try {
			const progressBefore = await view_asclash_utils.getListProgress();
			await view_asclash_utils.execDetached('/etc/init.d/clash restart');
			ui.addNotification(null, E('p', _('Clash is restarting. Firewall lists are reused when the policy matches, or rebuilt when needed.')), 'info');
			view_asclash_utils.monitorListProgress(progressBefore);
			const [restarted, progress] = await Promise.all([
				view_asclash_utils.waitForServiceStatus(view_asclash_utils.getClashRunning, true),
				view_asclash_utils.waitForListProgress(progressBefore, 90000)
			]);
			if (!restarted) {
				ui.addNotification(null, E('p', localized(
					'Service is still restarting — it may take longer on a slow connection. Reload the page in a moment to check its status.',
					'Служба ещё перезапускается. Подождите немного и обновите страницу, чтобы проверить её состояние.'
				)), 'warning');
				return;
			}
			if (!progress) {
				ui.addNotification(null, E('p', _('The service restarted, but list application could not be confirmed yet. Check Diagnostics and the system log.')), 'warning');
				return;
			}
			if (progress.phase === 'failed') return;
			ui.addNotification(null, E('p', localized('Clash service restarted successfully.', 'Служба успешно перезапущена.')), 'info');
			await refresh();
		} catch (e) {
			ui.addNotification(null, E('p', _('Failed to restart Clash service: %s').format(e.message)), 'error');
		} finally {
			this.disabled = false;
		}
	});
	return container;
}

return L.Class.extend({ createKernelManagementSection: createKernelManagementSection });

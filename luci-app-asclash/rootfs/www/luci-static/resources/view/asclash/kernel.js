'use strict';
'require view';
'require fs';
'require ui';
'require view.asclash.utils';

'require view.asclash.coreidentity as coreIdentity';

const { OFFICIAL_REPO, PRIZRAK_REPO, REPO_PATTERN, readRepository, installedStatus } = coreIdentity;

const PAUSED_REPO = 'meow-rs/meow-rs';

async function latestRelease(repo) {
	if (!REPO_PATTERN.test(repo)) throw new Error(_('Invalid GitHub repository. Use owner/repository format.'));
	if (repo.toLowerCase() === PAUSED_REPO) return null;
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
	const result = await fs.exec('/opt/clash/bin/asclash-kernel-install', ['set-repository', repo]);
	if (result.code !== 0) throw new Error((result.stderr || '').trim() || _('unknown error'));
}

function normalizeVersion(value) {
	const match = String(value || '').trim().match(/v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/);
	return match ? match[1] : String(value || '').trim().replace(/^v/i, '');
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
		serviceBadge.textContent = _('Checking...');
		kernelBadge.textContent = _('Checking...');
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
		view_asclash_utils.getClashRunning(null),
		fs.exec('/bin/sh', ['-c', findKernelProcess]).catch(() => ({ code: null })),
		sampleDue ? fs.exec('/usr/sbin/nft', ['-a', 'list', 'chain', 'inet', 'clash', 'traffic_observation']).catch(() => null) : null
	]);
	const kernelRunning = kernelResult.code === 0 ? true : kernelResult.code === 1 ? false : null;
	const runtime = kernelRunning !== null
		? JSON.stringify([serviceRunning, kernelRunning, kernelResult.stdout?.trim()])
		: null;
	if (runtime !== null && runtime !== observation.runtime) {
		Object.assign(observation, { runtime, previous: null, scope: 'sampling', accumulated: 'idle', checkedAt: 0 });
	}
	const serviceText = serviceRunning === null ? _('Service status unavailable') : serviceRunning ? _('Service is running') : _('Service is stopped');
	const kernelText = kernelRunning === null ? _('Kernel process status unavailable') : kernelRunning ? _('Kernel process is running') : _('Kernel process is stopped');
	if (serviceBadge.textContent !== serviceText) serviceBadge.textContent = serviceText;
	if (kernelBadge.textContent !== kernelText) kernelBadge.textContent = kernelText;
	serviceBadge.style.backgroundColor = serviceRunning === null ? '#626a74' : serviceRunning ? '#237044' : '#a8333c';
	kernelBadge.style.backgroundColor = kernelRunning === null ? '#626a74' : kernelRunning ? '#237044' : '#a8333c';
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
	return { serviceRunning, kernelRunning };
}

async function installKernel(url, sourceRepo) {
	const token = Date.now() + '-' + Math.random().toString(36).slice(2);
	return runKernelJob(token, ['start', token, sourceRepo, url]);
}

async function runKernelJob(token, args) {
	const helper = '/opt/clash/bin/asclash-kernel-install';
	const statusPath = '/tmp/asclash-kernel-install.status-' + token;

	let start;
	try {
		start = await fs.exec(helper, args);
	} catch (_e) {
		// The router may have accepted the job before the RPC connection was lost.
	}
	if (start && start.code !== 0)
		throw view_asclash_utils.configOperationError(start, _('Could not start kernel installation.'));

	let accepted = false;
	for (let attempt = 0; attempt < 420; attempt++) {
		const status = await L.resolveDefault(fs.read(statusPath), '');
		const [state, job, detail] = status.trim().split('|');
		if (job === token) {
			accepted = true;
			if (['done', 'pending', 'checked'].includes(state)) return state;
			if (state === 'failed') {
				if (detail === 'source-active')
					throw new Error(_('Activate the local configuration before applying a kernel candidate.'));
				if (detail === 'source-busy')
					throw new Error(_('Another source configuration operation is running. Please wait and try again.'));
				if (detail === 'config-changed')
					throw new Error(_('The working YAML changed. Download your draft, load the current configuration, and reapply your edits.'));
				if (detail === 'validation' && args[0] !== 'start')
					throw new Error(_('The candidate rejected this YAML. Check the system log.'));
				const stages = {
					"download": _('downloading the core'),
					"binary": _('checking the core binary'),
					"validation": _('validating the configuration'),
					"staging": _('preparing temporary files'),
					"backup": _('backing up the current files'),
					"metadata": _('saving the release information'),
					"stop": _('stopping the service'),
					"config-busy": _('waiting for another configuration operation'),
					"install": _('installing the new core'),
					"start": _('starting the service'),
					"rollback": _('restoring the previous core or configuration'),
				};
				throw new Error(_('Kernel installation failed. Stage: %s. Check the system log.').format(Object.hasOwn(stages, detail) ? stages[detail] : _('Unknown')));
			}
		}
		if (!accepted && attempt >= 10)
			throw new Error(_('Could not confirm that the router accepted the kernel installation.'));
		await new Promise(resolve => setTimeout(resolve, 2000));
	}
	throw new Error(_('Kernel installation status is unavailable. Check the system log before retrying.'));
}

function createKernelCandidatePanel(onApplied) {
	const helper = '/opt/clash/bin/asclash-kernel-install';
	const currentPath = '/opt/clash/config.yaml';
	const backupPath = '/opt/clash/.kernel-last-config.yaml';
	const status = E('div', { role: 'status', hidden: '',
		style: 'margin-top:10px;padding:8px 12px;border-inline-start:4px solid;border-radius:4px;text-align:center;overflow-wrap:anywhere;' });
	const light = view_asclash_utils.isLightTheme();
	const tones = {
		pending: ['rgba(127,127,127,.13)', 'inherit', '#888'],
		success: ['rgba(25,135,84,.14)', light ? '#145232' : '#9ee5bb', '#198754'],
		error: ['rgba(220,53,69,.13)', light ? '#842029' : '#ffc0c7', '#dc3545']
	};
	function showStatus(message, tone = 'pending') {
		const [background, color, accent] = tones[tone];
		status.style.background = background;
		status.style.color = color;
		status.style.borderInlineStartColor = accent;
		status.textContent = message;
		status.hidden = !message;
	}
	const editor = E('textarea', { class: 'cbi-input-text', spellcheck: 'false',
		'aria-label': _('Configuration draft for the candidate kernel'), style: 'display:block;width:100%;min-width:0;max-width:100%;box-sizing:border-box;min-height:16rem;resize:vertical;overflow:auto;font-family:monospace;' });
	const downloadYaml = (data, filename) => {
		const url = URL.createObjectURL(new Blob([data], { type: 'application/yaml' }));
		const link = E('a', { href: url, download: filename });
		document.body.appendChild(link);
		link.click();
		link.remove();
		setTimeout(() => URL.revokeObjectURL(url), 1000);
	};
	const download = (label, path, filename) => E('button', { type: 'button', class: 'btn', click: async () => {
		try {
			downloadYaml(await fs.read(path), filename);
		} catch (_error) {
			showStatus(_('Could not download the configuration backup.'), 'error');
		}
	} }, label);
	const backup = download(_('Download last working configuration'), backupPath, 'asclash-last-working.yaml');
	const current = download(_('Download current configuration'), currentPath, 'asclash-current.yaml');
	const heading = E('strong', { style: 'flex:1 1 18rem;min-width:0;overflow-wrap:anywhere;' });
	const downloads = E('div', { style: 'display:flex;flex-wrap:wrap;justify-content:flex-end;gap:8px;' }, [current, backup]);
	const header = E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;' },
		[heading, downloads]);
	const editorBlock = E('div', { style: 'display:grid;grid-template-columns:minmax(0,1fr);min-width:0;gap:8px;margin-top:8px;' }, [
		E('div', {}, _('The current configuration did not pass validation with the candidate. Edit a draft below and check it before switching.')),
		editor
	]);
	const actions = E('div', { style: 'display:flex;flex-wrap:wrap;justify-content:center;gap:8px;margin-top:12px;' });
	const panel = E('div', { style: 'margin-top:10px;padding:10px;border:1px solid rgba(127,127,127,.35);border-radius:4px;' },
		[header, editorBlock, actions, status]);
	panel.hidden = true;
	let candidate = '', pending = '', selected = '', savedDraft = '', savedRevision = '', baseRevision = '';
	function parseSnapshot(stdout) {
		const separator = stdout.indexOf('\n');
		if (separator < 0) return { revision: '', yaml: '' };
		return { revision: stdout.slice(0, separator), yaml: stdout.slice(separator + 1) };
	}
	async function readSnapshot() {
		const result = await fs.exec(helper, ['snapshot']);
		const snapshot = parseSnapshot(result.stdout || '');
		if (result.code !== 0 || !/^[0-9a-f]{64}$/.test(snapshot.revision))
			throw new Error(_('Could not read the current configuration revisions.'));
		return snapshot;
	}
	let busy = false, verified = null, refreshRevision = 0;
	const exportDraft = E('button', { type: 'button', class: 'btn', click: () => {
		downloadYaml(candidate ? editor.value : savedDraft, 'asclash-kernel-draft.yaml');
	} }, _('Download kernel draft'));
	const discard = E('button', { type: 'button', class: 'btn', click: async () => {
		if (busy || !pending || !window.confirm(_('Discard the downloaded kernel and its draft? Download the draft first if you want to keep it.')))
			return;
		busy = true;
		editor.disabled = true;
		updateButtons();
		try {
			const result = await fs.exec(helper, ['discard', pending]);
			if (result.code !== 0) throw new Error();
			await refresh(selected);
			ui.addNotification(null, E('p', _('Prepared kernel update discarded.')), 'info');
		} catch (_error) {
			showStatus(_('Could not discard the prepared update. Refresh the status and retry.'), 'error');
		} finally {
			busy = false;
			editor.disabled = false;
			updateButtons();
		}
	} }, _('Discard prepared update'));
	downloads.append(exportDraft, discard);
	const run = action => async () => {
		const yaml = editor.value;
		if (busy || !candidate || !baseRevision || !yaml.trim() || (action === 'activate' && yaml !== verified)) return;
		const jobCandidate = candidate;
		const jobRevision = baseRevision;
		busy = true;
		editor.disabled = true;
		updateButtons();
		const token = Date.now() + '-' + Math.random().toString(36).slice(2);
		const stage = currentPath + '.tmp-kernel-' + token;
		showStatus(action === 'check' ? _('Checking the draft with the candidate kernel…') : _('Switching kernel and configuration…'));
		if (action === 'check') verified = null;
		try {
			await view_asclash_utils.writeFile(stage, yaml);
			const state = await runKernelJob(token, [action, token, jobCandidate, stage, jobRevision]);
			if (state === 'checked' && candidate === jobCandidate) {
				verified = yaml;
				showStatus(_('Draft saved and validated. You can now switch kernels.'), 'success');
			} else if (state === 'done') {
				await onApplied();
			}
		} catch (error) {
			showStatus(error.message || String(error), 'error');
		} finally {
			await view_asclash_utils.discardStagedConfig(stage);
			busy = false;
			editor.disabled = false;
			updateButtons();
		}
	};
	const check = E('button', { type: 'button', class: 'btn', click: run('check') }, _('Save and check draft'));
	const activate = E('button', { type: 'button', class: 'btn', click: run('activate') }, _('Switch kernel and configuration'));
	const loadCurrent = E('button', { type: 'button', class: 'btn', click: async () => {
		if (busy || !candidate ||
		    !window.confirm(_('Replace the draft in this editor with the current configuration?'))) return;
		busy = true;
		editor.disabled = true;
		updateButtons();
		const token = candidate;
		try {
			const snapshot = await readSnapshot();
			if (candidate !== token) return;
			editor.value = snapshot.yaml;
			baseRevision = snapshot.revision;
			verified = null;
			showStatus('');
		} catch (error) {
			showStatus(error.message || String(error), 'error');
		} finally {
			busy = false;
			editor.disabled = false;
			updateButtons();
		}
	} }, _('Load current configuration'));
	actions.append(loadCurrent, check, activate);
	function updateButtons() {
		discard.disabled = busy || !pending;
		exportDraft.disabled = busy || !(candidate ? editor.value : savedDraft).trim();
		loadCurrent.disabled = busy || !candidate;
		check.disabled = busy || !baseRevision || !editor.value.trim();
		const ready = Boolean(baseRevision) && verified !== null && editor.value === verified;
		activate.disabled = busy || !ready;
		check.classList.toggle('cbi-button-action', !ready && !check.disabled);
		activate.classList.toggle('cbi-button-action', ready && !activate.disabled);
	}
	editor.addEventListener('input', updateButtons);
	async function refresh(selectedRepo) {
		selected = selectedRepo;
		const revision = ++refreshRevision;
		const result = await fs.exec(helper, ['pending']);
		if (revision !== refreshRevision || result.code !== 0) return;
		const [pendingToken, pendingRepo, hasBackup] = result.stdout.trim().split('|');
		const normalizedRepo = pendingRepo?.toLowerCase();
		const repo = normalizedRepo !== PAUSED_REPO && normalizedRepo === selectedRepo.toLowerCase() ? pendingRepo : '';
		const token = repo ? pendingToken : '';
		panel.hidden = !pendingToken;
		panel.style.display = pendingToken ? '' : 'none';
		editorBlock.style.display = token ? '' : 'none';
		actions.style.display = token ? '' : 'none';
		current.style.display = token ? '' : 'none';
		backup.style.display = token && hasBackup === 'true' ? '' : 'none';
		if (pending !== pendingToken) {
			const draft = pendingToken ? await fs.exec(helper, ['editor', pendingToken]) : null;
			if (revision !== refreshRevision) return;
			if (draft && draft.code !== 0) return;
			pending = pendingToken;
			({ revision: savedRevision, yaml: savedDraft } = parseSnapshot(draft?.stdout || ''));
			candidate = '';
			verified = null;
			baseRevision = '';
			showStatus('');
		}
		if (pendingToken)
			heading.textContent = token ? _('Kernel downloaded · configuration required (%s)').format(repo) :
				_('Prepared kernel update (%s)').format(pendingRepo);
		if (token && candidate !== token) {
			const snapshot = savedRevision ? { revision: savedRevision, yaml: savedDraft } : await readSnapshot();
			if (revision !== refreshRevision) return;
			editor.value = snapshot.yaml;
			if (/^[0-9a-f]{64}$/.test(snapshot.revision)) {
				baseRevision = snapshot.revision;
			} else {
				showStatus(_('Download your saved draft and load the current configuration before applying edits.'), 'error');
			}
			candidate = token;
		}
		updateButtons();
	}
	return { panel, refresh };
}

function createKernelManagementSection() {
	const light = view_asclash_utils.isLightTheme();
	const text = light ? '#1f2937' : '#d1d5db';
	const card = light ? '#f9f9f9' : 'rgba(255,255,255,0.04)';
	const border = light ? '#ddd' : '#444';
	const panelStyle = `min-width:0;margin:0 0 12px;padding:10px 12px;border:1px solid ${border};border-radius:6px;background:${card};color:${text};`;
	const rowStyle = 'display:flex;align-items:center;flex-wrap:wrap;gap:8px;';
	const buttonStyle = 'max-width:100%;white-space:normal;text-align:center;';
	const container = E('div');
	const serviceBadge = E('span', { 'aria-live': 'polite' }, _('Checking...'));
	const kernelBadge = E('span', { 'aria-live': 'polite' }, _('Checking...'));
	const trafficBadge = E('span', {
		'aria-live': 'polite',
		title: _('Open a new IPv4 connection from a LAN device to collect a sample. Selective interception requires observing both marked traffic and bypass. Firewall marks do not confirm delivery to Mihomo.')
	}, _('Checking traffic interception…'));
	const sourceSelect = E('select', { class: 'cbi-input-select', 'aria-label': _('Source for the next download'),
		style: 'max-width:100%;min-width:0;' }, [
		E('option', { value: 'official' }, _('Official Mihomo')),
		E('option', { value: 'prizrak' }, _('Prizrak-Core')),
		E('option', { value: 'custom' }, _('Custom GitHub release'))
	]);
	const repoInput = E('input', { type: 'text', class: 'cbi-input-text', placeholder: _('owner/repository'), style: 'flex:0 1 14rem;min-width:0;max-width:100%;' });
	const saveButton = E('button', { type: 'button', class: 'btn', style: buttonStyle }, _('Save release source'));
	const installedContent = E('div', {}, _('Checking kernel status...'));
	const releaseContent = E('div', { role: 'status' }, _('Checking latest version…'));
	const downloadButton = E('button', { type: 'button', class: 'btn', style: buttonStyle, disabled: '' }, _('Download Latest Kernel'));
	const refreshButton = E('button', { type: 'button', class: 'btn', style: buttonStyle }, _('Refresh Status'));
	const restartButton = E('button', { type: 'button', class: 'btn', style: buttonStyle }, _('Restart Service'));
	const startStopButton = E('button', { type: 'button', class: 'btn', style: buttonStyle, disabled: '' }, _('Start Service'));
	const serviceAlert = view_asclash_utils.createInlineAlert(light);
	const kernelNotice = view_asclash_utils.createInlineAlert(light);
	const candidatePanel = createKernelCandidatePanel(async () => {
		await updateKernelNotice();
		return refreshKernel();
	});

	const currentSource = E('code', { style: 'display:block;margin:0 0 8px;white-space:normal;overflow-wrap:anywhere;' });
	const releaseSource = E('details', {
		style: `margin-top:10px;min-width:0;border:1px solid ${border};border-radius:6px;background:rgba(127,127,127,.06);`
	}, [
		E('summary', { style: 'padding:8px 10px;cursor:pointer;font-weight:600;overflow-wrap:anywhere;' }, _('Source for the next download')),
		E('div', { style: `padding:8px 10px;border-top:1px solid ${border};` }, [
			currentSource,
			E('div', { style: rowStyle }, [sourceSelect, repoInput, saveButton])
		])
	]);
	container.append(
		E('section', { class: 'cbi-section', style: panelStyle }, [
			E('div', { style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,360px),1fr));align-items:center;gap:8px 14px;' }, [
				E('div', { style: rowStyle + 'min-width:0;' }, [
					E('h3', { style: 'margin:0 2px 0 0;' }, _('Clash Service')),
					serviceBadge, kernelBadge, trafficBadge
				]),
				E('div', { class: 'asclash-service-actions', style: rowStyle + 'min-width:0;' }, [restartButton, startStopButton])
			]),
			serviceAlert.element
		]),
		E('section', { class: 'cbi-section', style: panelStyle }, [
			E('h3', { style: 'margin:0 0 8px;' }, _('Installed kernel')),
			installedContent,
			E('div', { style: `margin-top:10px;padding-top:10px;border-top:1px solid ${border};min-width:0;` }, [
				releaseContent,
				releaseSource,
				E('div', { style: rowStyle + 'justify-content:center;text-align:center;margin-top:10px;' }, [downloadButton, refreshButton]),
				kernelNotice.element, candidatePanel.panel
			])
		]),
		E('style', {}, '.asclash-service-actions{justify-content:flex-end}@media(max-width:760px){.asclash-service-actions{justify-content:flex-start}}')
	);

	const observation = { checkedAt: 0, previous: null, scope: 'unknown' };
	let badgesUpdating = false;
	let trafficWarmupTimer;
	let serviceRunning = null;
	let serviceBusy = false;
	let serviceRevision = 0;
	let downloading = false;
	let kernelStartRequired = false;
	function syncServiceButtons() {
		startStopButton.textContent = serviceRunning === true ? _('Stop Service') : _('Start Service');
		startStopButton.disabled = serviceBusy || downloading || serviceRunning === null;
		restartButton.disabled = serviceBusy || downloading;
	}
	function clearKernelStartHint(running) {
		if (running === true && kernelStartRequired) {
			kernelStartRequired = false;
			kernelNotice.show('');
		}
	}
	async function refreshRuntimeState() {
		if (badgesUpdating || !container.isConnected || document.hidden) return;
		badgesUpdating = true;
		const revision = serviceRevision;
		try {
			const state = await updateRuntimeBadges(serviceBadge, kernelBadge, trafficBadge, observation);
			if (!serviceBusy && revision === serviceRevision) {
				clearKernelStartHint(state.serviceRunning);
				if (serviceRunning !== null && state.serviceRunning !== null && serviceRunning !== state.serviceRunning)
					serviceAlert.show('');
				serviceRunning = state.serviceRunning;
				syncServiceButtons();
			}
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
	let refreshRevision = 0;
	let installedRevision = 0;
	let confirmedKernel = null;
	const separator = () => E('span', { 'aria-hidden': 'true', style: 'opacity:.55' }, '·');
	const row = items => E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;gap:2px 8px;margin:4px 0;' }, items);

	async function refreshInstalledKernel() {
		const revision = ++installedRevision;
		try {
			const [installed, arch] = await Promise.all([
				installedStatus(), view_asclash_utils.detectMihomoArchitecture()
			]);
			const current = { ...installed, arch };
			if (revision !== installedRevision) return current;
			if (!confirmedKernel || confirmedKernel.installed !== current.installed ||
			    confirmedKernel.kind !== current.kind || confirmedKernel.version !== current.version ||
			    confirmedKernel.arch !== current.arch) {
				const installState = E('strong', {}, installed.installed ? `✅ ${_('Installed')}` : `❌ ${_('Not Installed')}`);
				installedContent.replaceChildren(row(installed.installed ? [
					installState, separator(),
					E('strong', { title: _('Kernel') }, [coreIdentity.coreIcon(installed.kind), ' ', coreIdentity.coreName(installed.kind)])
				] : [installState]), row([
					...(installed.installed ? [`📦 ${_('Version')}: ${installed.version}`, separator()] : []),
					`🏗️ ${_('System Architecture')}: ${arch || _('Unknown')}`
				]));
			}
			confirmedKernel = current;
			return current;
		} catch (e) {
			if (revision === installedRevision && !confirmedKernel)
				installedContent.textContent = _('Failed to check kernel status: %s').format(e.message);
			return null;
		}
	}

	let installedCheck = refreshInstalledKernel();
	function refreshKernel() {
		installedCheck = refreshInstalledKernel();
		return refresh();
	}
	async function updateKernelNotice() {
		const revision = serviceRevision;
		const running = await view_asclash_utils.getClashRunning(null);
		if (!serviceBusy && revision === serviceRevision && running !== null) {
			serviceRunning = running;
			syncServiceButtons();
		}
		kernelStartRequired = running === false;
		if (kernelStartRequired)
			kernelNotice.show(_('Kernel installed. Start the Clash service to use it.'), 'warning');
		else if (running === true)
			kernelNotice.show(_('Kernel installed. Clash startup was confirmed.'), 'success');
		else
			kernelNotice.show(_('Kernel installed. Could not confirm the Clash service status.'), 'warning');
	}

	async function refresh() {
		const revision = ++refreshRevision;
		const selectedRepo = repo;
		refreshRuntimeState();
		candidatePanel.refresh(selectedRepo).catch(() => {});
		downloadButton.disabled = true;
		if (!downloading) downloadButton.textContent = _('Checking...');
		releaseContent.textContent = _('Checking latest version…');
		try {
			const [installed, release] = await Promise.all([
				installedCheck, latestRelease(selectedRepo).catch(() => null)
			]);
			if (revision !== refreshRevision) return;
			if (installed && view_asclash_utils.findMihomoReleaseAsset(release, installed.arch)) {
				const upToDate = installed.repo?.toLowerCase() === release.repo.toLowerCase() &&
					normalizeVersion(installed.version) === normalizeVersion(release.version);
				releaseContent.replaceChildren(row([
					`🚀 ${_('Latest Available')}: ${release.version}`,
					...(upToDate ? [separator(), `✨ ${_('Kernel is up to date')}`] : [])
				]));
				if (!downloading) {
					downloadButton.textContent = installed.installed ? (upToDate ? _('Reinstall Kernel') : _('Download Update')) : _('Download Latest Kernel');
					downloadButton.disabled = false;
				}
			} else {
				releaseContent.replaceChildren(E('div', { style: 'margin-top:5px;color:#dc3545' },
					selectedRepo.toLowerCase() === PAUSED_REPO ? _('Meow-rs downloads are paused. Select and save another source.')
						: release && installed ? _('No compatible kernel binary in the latest release.') : _('Failed to check latest version')));
				if (!downloading) downloadButton.textContent = _('Download Latest Kernel');
			}
		} catch (e) {
			if (revision !== refreshRevision) return;
			releaseContent.textContent = _('Failed to check latest version');
			if (!downloading) downloadButton.textContent = _('Download Latest Kernel');
		}
	}
	readRepository().then(value => {
		repo = value;
		currentSource.textContent = repo;
		const normalizedRepo = repo.toLowerCase();
		const source = normalizedRepo === OFFICIAL_REPO.toLowerCase() || normalizedRepo === PAUSED_REPO ? 'official'
			: normalizedRepo === PRIZRAK_REPO.toLowerCase() ? 'prizrak' : 'custom';
		sourceSelect.value = source;
		repoInput.value = source === 'custom' ? repo : '';
		repoInput.style.display = source === 'custom' ? '' : 'none';
		refresh();
	}).catch(() => {
		currentSource.textContent = repo;
		return refresh();
	});
	sourceSelect.addEventListener('change', () => { repoInput.style.display = sourceSelect.value === 'custom' ? '' : 'none'; });
	saveButton.addEventListener('click', async () => {
		const nextRepo = sourceSelect.value === 'official' ? OFFICIAL_REPO
			: sourceSelect.value === 'prizrak' ? PRIZRAK_REPO : repoInput.value.trim();
		if (nextRepo.toLowerCase() === PAUSED_REPO) {
			ui.addNotification(null, E('p', _('Meow-rs downloads are paused. Select and save another source.')), 'warning');
			return;
		}
		if (!REPO_PATTERN.test(nextRepo)) {
			ui.addNotification(null, E('p', _('Enter a GitHub repository as owner/repository.')), 'error');
			return;
		}
		saveButton.disabled = true;
		try {
			await saveRepository(nextRepo);
			repo = nextRepo;
			currentSource.textContent = repo;
			ui.addNotification(null, E('p', _('Release source saved: %s').format(repo)), 'success');
			await refresh();
		} catch (e) {
			ui.addNotification(null, E('p', _('Failed to save release source: %s').format(e.message)), 'error');
		} finally { saveButton.disabled = false; }
	});
	downloadButton.addEventListener('click', async () => {
		if (downloading || serviceBusy) return;
		const selectedRepo = repo;
		downloading = true;
		kernelStartRequired = false;
		syncServiceButtons();
		downloadButton.disabled = true;
		downloadButton.textContent = _('Downloading...');
		kernelNotice.show(_('Checking the selected release…'));
		try {
			const arch = await view_asclash_utils.detectMihomoArchitecture();
			const release = await latestRelease(selectedRepo);
			const asset = view_asclash_utils.findMihomoReleaseAsset(release, arch);
			if (!asset) throw new Error(_('No compatible binary found for architecture %s in %s').format(arch, selectedRepo));
			kernelNotice.show(_('Installing the kernel. A running Clash service will restart automatically…'));
			if (await installKernel(asset.browser_download_url, release.repo) === 'done')
				await updateKernelNotice();
			else
				kernelNotice.show('');
		} catch (e) {
			kernelNotice.show(_('Download failed: %s').format(e.message), 'error');
		} finally {
			downloading = false;
			syncServiceButtons();
			await refreshKernel();
		}
	});
	refreshButton.addEventListener('click', refreshKernel);
	async function changeService(action) {
		if (serviceBusy || downloading) return;
		serviceRevision++;
		serviceBusy = true;
		syncServiceButtons();
		try {
			const result = await view_asclash_utils.runClashServiceAction(action, serviceAlert.show);
			serviceRunning = result ?? await view_asclash_utils.getClashRunning(null);
			clearKernelStartHint(serviceRunning);
		} finally {
			serviceRevision++;
			serviceBusy = false;
			syncServiceButtons();
			refreshRuntimeState();
		}
	}
	restartButton.addEventListener('click', () => changeService('restart'));
	startStopButton.addEventListener('click', () => {
		if (serviceRunning !== null) return changeService(serviceRunning ? 'stop' : 'start');
	});
	return container;
}

return L.Class.extend({ createKernelManagementSection: createKernelManagementSection });

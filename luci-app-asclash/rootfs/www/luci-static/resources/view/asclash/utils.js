'use strict';
'require fs';
'require rpc';
'require ui';

const RPC_TIMEOUT_SEC = 60;
const SERVICE_POLL_TIMEOUT_MS = 60000;
const SERVICE_POLL_INTERVAL_MS = 500;
const WRITE_CHUNK_SIZE = 8000;
const WRITE_INLINE_MAX = 32768;
const MAX_CLASH_TEST_ERROR_LEN = 8000;
const LIST_PROGRESS_PATH = '/tmp/clash/asclash-list-progress';
// The package build replaces this value with PKG_VERSION.
const ASCLASH_VERSION = '4.9.0.0';

function unescapeLogString(s) {
    return String(s)
        .replace(/\\n/g, '\n')
        .replace(/\\r/g, '\r')
        .replace(/\\t/g, '\t')
        .replace(/\\"/g, '"')
        .replace(/\\\\/g, '\\');
}

function stripClashLogPrefix(line) {
    return String(line)
        .replace(/^time="[^"]+"\s+level=\w+\s+/, '')
        .replace(/^ERRO\[[^\]]+\]\s*/, '')
        .replace(/^WARN\[[^\]]+\]\s*/, '')
        .trim();
}

function formatClashTestError(stdout, stderr) {
    const raw = [stderr, stdout]
        .filter(function(s) { return s && String(s).trim(); })
        .join('\n')
        .trim();
    if (!raw) return '';

    const lines = [];
    const seen = new Set();

    function addLine(line) {
        if (line == null) return;
        line = String(line).replace(/\r/g, '').trim();
        if (!line || seen.has(line)) return;
        seen.add(line);
        lines.push(line);
    }

    function addBlock(text) {
        unescapeLogString(text).split('\n').forEach(function(l) {
            l = l.trim();
            if (l) addLine(l);
        });
    }

    let m;
    const msgRe = /msg="((?:\\.|[^"\\])*)"/g;
    while ((m = msgRe.exec(raw)) !== null) {
        addBlock(m[1]);
    }

    raw.split('\n').forEach(function(line) {
        const t = line.trim();
        if (!t || /level=(info|debug)\b/i.test(t)) return;

        const erro = t.match(/^ERRO\[[^\]]+\]\s*(.+)$/);
        if (erro) {
            addLine(erro[1]);
            return;
        }

        if (/^time="[^"]+"\s+level=(fatal|error)\b/i.test(t) && !/msg="/.test(t)) {
            addLine(stripClashLogPrefix(t));
            return;
        }

        if (/^(Error:|Parse config error:|panic:)/i.test(t)) {
            addLine(t);
            return;
        }
        if (/^Profile Check Failed/i.test(t)) {
            addLine(t);
            return;
        }
        if (/^yaml:/i.test(t) || /^line \d+:/i.test(t)) {
            addLine(t);
            return;
        }
        if (/configuration file .+ test failed/i.test(t)) {
            addLine(t);
            return;
        }
    });

    let out = lines.join('\n');
    if (!out) {
        out = raw.split('\n')
            .map(stripClashLogPrefix)
            .filter(function(l) { return l && !/level=(info|debug)\b/i.test(l); })
            .join('\n');
    }

    if (out.length > MAX_CLASH_TEST_ERROR_LEN) {
        out = out.slice(0, MAX_CLASH_TEST_ERROR_LEN) + '\n…';
    }
    return out;
}

const proxyModeLabels = Object.freeze({
    tproxy: 'TPROXY',
    mixed: 'TPROXY + TUN',
    redirect_tproxy: 'Redirect + TPROXY',
    redirect_tun: 'Redirect + TUN',
    tun: 'TUN'
});

function proxyModeLabel(mode) {
    return Object.hasOwn(proxyModeLabels, mode) ? proxyModeLabels[mode] : _('Unknown');
}

function formatClashLogMessage(raw) {
    if (raw == null) return '';
    const m = String(raw).trim();
    if (!m) return '';

    const nested = m.match(/^time="[^"]+"\s+level=\w+\s+msg="((?:\\.|[^"\\])*)"$/);
    if (nested) {
        return unescapeLogString(nested[1]);
    }

    const msgOnly = m.match(/^msg="((?:\\.|[^"\\])*)"$/);
    if (msgOnly) {
        return unescapeLogString(msgOnly[1]);
    }

    if (/^(?:DEBUG: )?(?:Firewall policy applied:|Policy routing verified:|Missing policy (?:rule|route):)/.test(m)) {
        return m.replace(/\bmode=(tproxy|mixed|redirect_tproxy|redirect_tun|tun)(?=\s|$)/,
            (_, mode) => 'mode=' + proxyModeLabel(mode));
    }
    return m.replace(/^((?:DEBUG: )?Proxy mode: )MIXED(?: \(TCP via TPROXY port \d+, UDP via clash-tun\))?$/,
        '$1' + proxyModeLabel('mixed'));
}

const clashLogSources = Object.freeze([
    'clash', 'clash-rules', 'clash-hotplug', 'asclash-config-save', 'asclash-config-source',
    'asclash-kernel-install', 'asclash-update', 'asclash-fw4'
]);
const clashLogTag = new RegExp('^(' + clashLogSources.join('|') + ')(?:\\[(?:\\d+|\\$)\\])?:$');

function parseClashLogEntry(line) {
    const entry = /\b\w+\.(\w+)\s+(\S+)/.exec(line);
    const tag = entry && clashLogTag.exec(entry[2]);
    if (!tag) return null;
    const source = tag[1];
    let level = entry[1].toLowerCase();
    let message = line.slice(entry.index + entry[0].length).trim();
    if (source === 'clash') {
        const structured = /^time="[^"]+"\s+level=(warning|warn|error|fatal|panic|info|debug|trace)(?=\s|$)/i.exec(message);
        const consolePrefix = /^(WARN|ERRO|FATA|PANI|INFO|DEBU|TRAC)\[[^\]]+\]\s+/.exec(message);
        if (structured) level = structured[1].toLowerCase();
        else if (consolePrefix) {
            level = { WARN: 'warning', ERRO: 'error', FATA: 'fatal', PANI: 'panic', INFO: 'info', DEBU: 'debug', TRAC: 'trace' }[consolePrefix[1]];
            message = message.slice(consolePrefix[0].length);
        }
    }
    return { source, level, message };
}

function isClashLogError(level) {
    return /^(err|error|crit|alert|emerg|fatal|panic)$/.test(level);
}

function isClashLogWarning(level) {
    return /^warn(?:ing)?$/.test(level);
}

const callServiceList = rpc.declare({
    object: 'service',
    method: 'list',
    params: ['name'],
    expect: { '': {} }
});

function bumpRpcTimeout() {
    try {
        if (typeof L !== 'undefined' && L.env &&
            (!(L.env.rpctimeout > 0) || L.env.rpctimeout < RPC_TIMEOUT_SEC)) {
            L.env.rpctimeout = RPC_TIMEOUT_SEC;
        }
    } catch (e) {}
}

function shellQuote(s) {
    return '\'' + String(s).replace(/'/g, "'\\''") + '\'';
}

function encodeBase64Utf8(str) {
    const bytes = new TextEncoder().encode(str);
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
}

async function writeFile(path, content) {
    if (content.length <= WRITE_INLINE_MAX) {
        return fs.write(path, content);
    }

    const tmpB64 = '/tmp/mihomo-write-' + Date.now() + '-' + Math.random().toString(36).slice(2) + '.b64';
    const b64 = encodeBase64Utf8(content);

    try {
        for (let offset = 0; offset < b64.length; offset += WRITE_CHUNK_SIZE) {
            const chunk = b64.slice(offset, offset + WRITE_CHUNK_SIZE);
            const op = offset === 0 ? '>' : '>>';
            const res = await fs.exec('/bin/sh', ['-c',
                'printf %s ' + shellQuote(chunk) + ' ' + op + ' ' + shellQuote(tmpB64)
            ]);
            if (res.code !== 0)
                throw new Error((res.stderr || res.stdout || '').trim() || _('Could not write the temporary file.'));
        }

        const res = await fs.exec('/bin/sh', ['-c',
            'base64 -d ' + shellQuote(tmpB64) + ' > ' + shellQuote(path)
        ]);
        if (res.code !== 0)
            throw new Error((res.stderr || res.stdout || '').trim() || _('Could not save the decoded file.'));
    } finally {
        await removeFile(tmpB64);
    }
}

async function removeFile(path) {
    try {
        await fs.exec('/bin/rm', ['-f', path]);
    } catch (_e) {}
}

const CONFIG_SAVE_HELPER = '/opt/clash/bin/asclash-config-save';

// Workers also emit these literals for shell callers and older UI packages.
function configOperationError(reply, fallback) {
    const details = String(reply?.stderr || '').trim();
    if (details === 'Another ASClash operation is running') {
        const error = new Error(_('ASClash is busy. Wait for the current operation to finish and try again.'));
        error.code = 'ASCLASH_BUSY';
        return error;
    }
    if (details === 'Another source configuration operation is running') {
        const error = new Error(_('Another source configuration operation is running. Please wait and try again.'));
        error.code = 'ASCLASH_BUSY';
        return error;
    }
    return new Error(details || fallback);
}

async function configRevision() {
    const result = await fs.exec(CONFIG_SAVE_HELPER, ['config-revision']);
    const revision = (result.stdout || '').trim();
    if (result.code !== 0 || !/^(?:missing|[a-f0-9]{64})$/.test(revision))
        throw configOperationError(result, _('Could not read the current configuration revisions.'));
    return revision;
}

async function configRevisions() {
    const result = await fs.exec(CONFIG_SAVE_HELPER, ['snapshot']);
    const revisions = String(result.stdout || '').trim().split('|');
    if (result.code !== 0 || revisions.length !== 2 ||
        revisions.some(value => !/^(?:missing|[a-f0-9]{64})$/.test(value)))
        throw configOperationError(result, _('Could not read the current configuration revisions.'));
    return { settings: revisions[0], config: revisions[1] };
}

async function commitConfigFile(action, tempPath, revision) {
    const result = await fs.exec(CONFIG_SAVE_HELPER, [action, tempPath, revision]);
    if (result.code !== 0)
        throw configOperationError(result, _('Could not save the configuration file.'));
    return result.stdout.trim();
}

async function writeConfigFileChecked(path, content, revision) {
    const tempPath = path + '.tmp-' + Date.now() + '-' + Math.random().toString(36).slice(2);
    try {
        await writeFile(tempPath, content);
        const action = path === '/opt/clash/settings' ? 'commit-settings' : 'commit-manual-config';
        return await commitConfigFile(action, tempPath, revision);
    } finally {
        await removeFile(tempPath);
    }
}

async function saveSettingsPair(content, configPath, revisions) {
    const token = Date.now() + '-' + Math.random().toString(36).slice(2);
    const settingsPath = '/opt/clash/settings.tmp-' + token;
    try {
        await writeFile(settingsPath, content);
    } catch (e) {
        await removeFile(settingsPath);
        if (configPath) await removeFile(configPath);
        throw e;
    }
    let response;
    try {
        response = await fs.exec(CONFIG_SAVE_HELPER, ['save-pair', token, settingsPath, configPath || '-',
            revisions.settings, revisions.config]);
    } catch (_e) {
        // The router may already own the staged files.
    }
    const acknowledged = String(response?.stdout || '').trim() === 'started';
    if (!acknowledged && response?.code != null && response.code !== 0) {
        await removeFile(settingsPath);
        if (configPath) await removeFile(configPath);
        throw configOperationError(response, _('Could not start saving settings.'));
    }
    for (let attempt = 0; attempt < 20; attempt++) {
        const status = await L.resolveDefault(fs.read('/tmp/asclash-config-save.status-' + token), '');
        const [job, state] = status.trim().split('|');
        if (job === token) {
            if (state === 'done') return;
            if (state === 'conflict') throw new Error(_('Settings or configuration changed. Reload the page and retry.'));
            if (state === 'source-busy') throw new Error(_('Another source configuration operation is running. Please wait and try again.'));
            if (state === 'source-active') throw new Error(_('Activate the local configuration before disabling URL downloads.'));
            if (state === 'rollback-failed') throw new Error(_('Could not restore the previous configuration. Check the system log.'));
            if (state === 'failed') throw new Error(_('Could not save settings. The previous configuration was retained.'));
        }
        await new Promise(resolve => setTimeout(resolve, 500));
    }
    throw new Error(_('The result of saving settings is unknown. Reload the page to check before retrying.'));
}

async function stageValidatedConfig(content, scope = 'core') {
    const tempPath = '/opt/clash/config.yaml.tmp-' + Date.now() + '-' + Math.random().toString(36).slice(2);
    let phase = _('Writing a temporary configuration file');
    try {
        await writeFile(tempPath, content);
        const prepared = await fs.exec(CONFIG_SAVE_HELPER, ['source', 'profile-prepare', tempPath]);
        if (prepared.code !== 0) throw new Error(String(prepared.stderr || '').trim() || _('Configuration source operation failed'));
        // The restart worker validates the same staged file it will activate.
        // A separate dry test here would download uncached providers twice.
        if (scope === 'restart-worker') return { ok: true, path: tempPath };
        phase = _('Validating the configuration with the core');
        const result = await fs.exec(CONFIG_SAVE_HELPER, ['validate-config', tempPath, scope]);
        if (result.code !== 0) {
            const detail = result.code === 21
                ? _('Choose another port for dns.listen. Port 1053 is reserved for WAN/DIRECT DNS. The previous configuration was retained.')
                : formatClashTestError(result.stdout, result.stderr);
            await removeFile(tempPath);
            return { ok: false, detail: detail || _('unknown error') };
        }
        return { ok: true, path: tempPath };
    } catch (e) {
        await removeFile(tempPath);
        return { ok: false, detail: phase + ': ' + (e.message || String(e)) };
    }
}

async function commitStagedConfig(tempPath, revision) {
    return commitConfigFile('commit-manual-config', tempPath, revision);
}

async function discardStagedConfig(tempPath) {
    if (tempPath) await removeFile(tempPath);
}

function execDetached(script) {
    const quoted = '\'' + script.replace(/'/g, "'\\''") + '\'';
    const wrapped = 'if command -v setsid >/dev/null 2>&1; then setsid /bin/sh -c ' + quoted +
        '; else /bin/sh -c ' + quoted + '; fi >/dev/null 2>&1 </dev/null &';
    return fs.exec('/bin/sh', ['-c', wrapped]);
}

async function getClashRunning(fallback = false) {
    try {
        const instances = (await callServiceList('clash'))['clash']?.instances;
        return Object.values(instances || {})[0]?.running || false;
    } catch (e) {
        return fallback;
    }
}

async function getRecoveryStatus() {
    try {
        const services = await callServiceList('asclash-recovery');
        if (services?.['asclash-recovery']?.instances?.timer?.running !== true)
            return { state: 'inactive' };
        const raw = await L.resolveDefault(fs.read('/tmp/asclash-recovery-status'), '');
        const [timestamp, state, eventAt, event, delay] = raw.trim().split('|');
        const checkedAt = Number(timestamp);
        const age = Math.floor(Date.now() / 1000) - checkedAt;
        if (!Number.isSafeInteger(checkedAt) || checkedAt <= 0 || age < -60 ||
            !['monitoring', 'waiting-wan', 'retry-delay', 'dns-fallback', 'error'].includes(state))
            return { state: 'unknown' };
        if (state === 'retry-delay' && (!/^\d+$/.test(delay) || Number(delay) < 1 || Number(delay) > 300))
            return { state: 'unknown' };
        // The watchdog normally checks once a minute. Allow time for a held service lock.
        return { state: age > 180 ? 'stale' : state,
            checkedAt, eventAt: Number(eventAt) || 0, event,
            ...(state === 'retry-delay' && age <= 180 ? { retryAt: checkedAt + Number(delay) } : {}) };
    } catch (_error) {
        return { state: 'unknown' };
    }
}

function recoveryStatusLabel(status, serviceRunning) {
    const labels = {
        inactive: _('Recovery monitor inactive'),
        unknown: _('Recovery status unavailable'),
        stale: _('Recovery status is stale'),
        monitoring: _('Recovery monitoring active'),
        'waiting-wan': _('Waiting for WAN'),
        'retry-delay': _('DNS startup retry pending'),
        'dns-fallback': _('Using dnsmasq fallback'),
        error: _('Recovery check failed')
    };
    if (status.state === 'monitoring' && serviceRunning === false && status.event === 'network-restored')
        return _('Interception released after failure');
    return labels[status.state];
}

async function waitForServiceStatus(getStatusFn, targetStatus, timeoutMs) {
    const deadline = Date.now() + (timeoutMs || SERVICE_POLL_TIMEOUT_MS);
    while (Date.now() < deadline) {
        if (await getStatusFn() === targetStatus) {
            return true;
        }
        await new Promise(function(resolve) {
            setTimeout(resolve, SERVICE_POLL_INTERVAL_MS);
        });
    }
    return false;
}

async function updateListsAfterReload(timeoutMs, onProgress) {
    const token = Date.now() + '-' + Math.random().toString(36).slice(2);
    const launch = await execDetached('/opt/clash/bin/clash-rules update ' + token);
    if (launch.code !== 0)
        return { phase: 'failed' };
    return waitForRequestedListUpdate(token, Date.now() + timeoutMs, onProgress);
}

async function waitForRequestedListUpdate(token, deadline, onProgress) {
    while (Date.now() < deadline) {
        const status = await L.resolveDefault(fs.read(LIST_PROGRESS_PATH + '.status-' + token), '');
        const [job, phase, detail] = status.trim().split('|');
        if (job === token) {
            if (phase === 'applied' && (detail === 'updated' || detail === 'unchanged'))
                return { phase, detail };
            if (['applied', 'failed', 'deferred'].includes(phase)) return { phase };
            onProgress?.(phase);
        }
        await new Promise(resolve => setTimeout(resolve, 750));
    }
    return null;
}

async function waitForServiceJob(token, deadline, onProgress) {
    while (Date.now() < deadline) {
        const status = await L.resolveDefault(fs.read('/tmp/asclash-config-save.status-' + token), '');
        const [job, phase, lastPhase] = status.trim().split('|');
        if (job === token) {
            if (phase === 'done') return true;
            if (phase === 'failed') {
                if (lastPhase) onProgress(lastPhase);
                return false;
            }
            onProgress(phase);
        }
        await new Promise(resolve => setTimeout(resolve, 750));
    }
    return false;
}

async function applyStagedConfigWithRestart(tempPath, revision, timeoutMs) {
    const token = Date.now() + '-' + Math.random().toString(36).slice(2);
    const launch = await L.resolveDefault(fs.exec(CONFIG_SAVE_HELPER,
        ['apply-config-restart', token, tempPath, revision]), null);
    if (launch && launch.code !== 0) {
        await discardStagedConfig(tempPath);
        return { state: launch.code === 75 ? 'source-busy' : 'failed' };
    }
    // A lost RPC reply is not proof the worker failed to start. Do not
    // remove its input or retry while the result is still unknown.
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        const status = await L.resolveDefault(fs.read('/tmp/asclash-config-save.status-' + token), '');
        const [job, state, next, listMode] = status.trim().split('|');
        if (job === token && state && state !== 'queued') {
            if (state === 'done' && /^[a-f0-9]{64}$/.test(next || '')) {
                return {
                    state,
                    revision: next,
                    waitForLists: listMode === 'none' ? null : onProgress => waitForRequestedListUpdate(token, deadline, onProgress)
                };
            }
            return { state: state === 'done' ? 'unknown' : state };
        }
        await new Promise(resolve => setTimeout(resolve, 750));
    }
    return { state: 'unknown' };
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

function createInlineAlert(light) {
    const label = E('span');
    const explanation = E('div', { hidden: '', style: 'margin-top:2px;' });
    const progress = E('progress', { max: 100, 'aria-label': _('Service operation progress'),
        style: 'flex:1 1 6rem;min-width:0;max-width:100%;height:8px;' });
    const progressLabel = E('span', { style: 'font-variant-numeric:tabular-nums;' });
    const progressLine = E('div', { style: 'display:none;align-items:center;flex-wrap:wrap;gap:4px 8px;margin-top:6px;' },
        [progress, progressLabel]);
    const element = E('div', { role: 'status', 'aria-atomic': 'true', hidden: '',
        style: 'box-sizing:border-box;margin:8px 0;padding:8px 12px;border-inline-start:4px solid;border-radius:4px;line-height:1.45;text-align:start;overflow-wrap:anywhere;white-space:pre-wrap;' },
        [label, explanation, progressLine]);
    const colors = {
        pending: ['rgba(127,127,127,.13)', 'inherit', '#888'],
        success: ['rgba(25,135,84,.16)', light ? '#145232' : '#9ee5bb', '#198754'],
        warning: ['rgba(255,193,7,.13)', light ? '#856404' : '#fcd34d', '#ffc107'],
        error: ['rgba(220,53,69,.13)', light ? '#842029' : '#ffb5be', '#dc3545']
    };
    let dismiss;
    return { element, show(message, tone = 'pending', { detail = '', completed, total } = {}) {
        const [background, color, borderInlineStartColor] = colors[tone];
        Object.assign(element.style, { background, color, borderInlineStartColor });
        element.dataset.tone = tone;
        element.ariaLive = tone === 'error' ? 'assertive' : 'polite';
        label.textContent = message;
        label.style.fontWeight = detail || total ? '700' : 'inherit';
        explanation.textContent = detail;
        explanation.hidden = !detail;
        element.hidden = !message;
        clearTimeout(dismiss);
        if (tone === 'success' && message && !detail && !total && element.isConnected)
            dismiss = setTimeout(() => { element.hidden = true; }, 6000);
        progressLine.style.display = message && total ? 'flex' : 'none';
        if (total) {
            const percent = Math.round(completed * 100 / total);
            progress.value = percent;
            progress.style.accentColor = tone === 'success' ? '#198754' : light ? '#1765ad' : '#80c4ff';
            progressLabel.textContent = percent + '% · ' + _('%s of %s stages confirmed').format(completed, total);
        }
    } };
}

function createOperationProgress(show, confirmations, total = confirmations.length + 1) {
    let lastStage, lastDetail, completed = 0;
    const report = (stage, detail, confirmed = 0) => {
        if (stage === lastStage && detail === lastDetail && completed >= confirmed) return;
        lastStage = stage;
        lastDetail = detail;
        completed = Math.max(completed, confirmed);
        show(stage, 'pending', { detail, completed, total });
    };
    return {
        report,
        firewall(phase, confirmed, applying = confirmed) {
            if (phase === 'building')
                report(_('Preparing firewall lists'), _('Checking provider data and the active firewall policy.'), confirmed);
            else if (phase === 'applying')
                report(_('Applying firewall lists'), _('Submitting a rules batch to nftables.'), applying);
        },
        showIncomplete(message, tone = 'warning') {
            const detail = completed ? _('Last confirmed stage: %s').format(confirmations[completed - 1]) : _('No stage has been confirmed yet.');
            show(message, tone, { detail });
        },
        showSuccess(message, confirmedTotal = total) {
            show(message, 'success', { completed: confirmedTotal, total: confirmedTotal });
        }
    };
}

async function runClashServiceAction(action, show, timeoutMs = 90000) {
    const messages = {
        start: [_('Clash is starting…'), _('Preparing the configuration, firewall and DNS.'), _('Could not confirm that Clash started. Check the system log.')],
        stop: [_('Clash is stopping…'), _('Restoring DNS and removing interception rules.'), _('Could not confirm that Clash stopped. Check the system log.')],
        restart: [_('Clash is restarting…'), _('Firewall lists are reused when the policy matches, or rebuilt when needed.'),
            _('The Clash restart could not be confirmed. Check the system log.') ]
    };
    const [executing, executionDetail, unconfirmed] = messages[action];
    const stopping = action === 'stop';
    const confirmations = [_('The router accepted the command')];
    if (!stopping)
        confirmations.push(_('Clash configuration and initial firewall are ready'),
            _('Clash data listeners and routing were verified'));
    confirmations.push(_('The service operation finished'));
    if (!stopping)
        confirmations.push(_('OpenWrt confirmed that Clash is running'),
            _('Firewall lists were prepared for nftables'), _('The firewall list check completed'));
    const serviceProgress = {
        queued: [_('Command accepted'), _('Waiting for OpenWrt to start the service operation.'), 1],
        executing: [executing, executionDetail, 1],
        'runtime-checks': [_('Checking Clash data listeners and routing'), '', 2],
        'dns-checks': [_('Checking startup DNS'), _('Completing DNS setup for the active configuration.'), 3],
        verifying: [_('Verifying service state'), _('OpenWrt finished the operation and is checking the Clash process.'), stopping ? 2 : 4]
    };
    const { report, firewall, showIncomplete, showSuccess } = createOperationProgress(show, confirmations);
    report(_('Sending command'), _('Waiting for the router to acknowledge the service command.'));
    try {
        const token = Date.now() + '-' + Math.random().toString(36).slice(2);
        const args = action === 'restart' ? ['restart-service', token, 'lists'] : ['service-job', token, action];
        // A disconnected RPC can still have dispatched the worker.
        const launch = await L.resolveDefault(fs.exec(CONFIG_SAVE_HELPER, args), null);
        if (launch && launch.code !== 0) throw configOperationError(launch, unconfirmed);
        if (launch?.code === 0) report(...serviceProgress.queued);
        const deadline = Date.now() + timeoutMs;
        if (!await waitForServiceJob(token, deadline, phase => {
            if (Object.hasOwn(serviceProgress, phase)) report(...serviceProgress[phase]);
        })) {
            showIncomplete(unconfirmed);
            return null;
        }
        let progress;
        if (!stopping) {
            report(_('Waiting for the firewall check'), _('Clash is running. Waiting for the result of the post-start list check.'), 5);
            progress = await waitForRequestedListUpdate(token, deadline, phase => firewall(phase, 5, 6));
        }
        if (progress?.phase === 'applied')
            report(_('Confirming Clash readiness'), _('The firewall list check completed. Checking that Clash is still running.'), 7);
        const running = await getClashRunning(null);
        if (running !== !stopping) {
            showIncomplete(unconfirmed);
            return null;
        }
        if (!running)
            showSuccess(_('Service is stopped'));
        else if (progress?.phase === 'applied') {
            const result = {
                updated: _('Clash is running. Firewall lists were updated after startup.'),
                unchanged: _('Clash is running. Active firewall lists were already up to date.')
            };
            showSuccess(result[progress.detail] || _('Clash is running. Firewall lists are ready.'));
        } else if (progress?.phase === 'deferred')
            showIncomplete(_('Clash is running. Firewall list application was deferred.'));
        else if (progress?.phase === 'failed')
            showIncomplete(_('Clash is running, but firewall list application failed. Check Diagnostics and the system log.'));
        else
            showIncomplete(_('The service started, but list application could not be confirmed yet. Check Diagnostics and the system log.'));
        return running;
    } catch (error) {
        showIncomplete(_('Could not change the Clash service state: %s').format(error.message || String(error)), 'error');
        return null;
    }
}

async function detectMihomoArchitecture() {
    const release = await L.resolveDefault(fs.read('/etc/openwrt_release'), '');
    const arch = (release.match(/^DISTRIB_ARCH=['"]?([a-z0-9_-]+)['"]?[ \t\r]*$/m) || [])[1];
    if (!arch) return null;
    if (arch === 'x86_64') return 'amd64-v1';
    if (/^aarch64(?:_|$)/.test(arch)) return 'arm64';
    if (/^i386(?:_|$)/.test(arch)) return '386';
    if (/^riscv64(?:_|$)/.test(arch)) return 'riscv64';
    if (/^loongarch64(?:_|$)/.test(arch)) return 'loong64';
    if (/^arm_(?:cortex-a|armv7)/.test(arch)) return 'armv7';
    if (/^arm_(?:arm1176|armv6)/.test(arch)) return 'armv6';
    if (/^arm_(?:arm9|armv5|xscale|fa526)/.test(arch)) return 'armv5';
    if (/^mips64el(?:_|$)/.test(arch)) return 'mips64le';
    if (/^mips64(?:_|$)/.test(arch)) return 'mips64';
    if (/^mips(?:el)?_/.test(arch))
        return (arch.startsWith('mipsel_') ? 'mipsle-' : 'mips-') + (arch.includes('hardfloat') ? 'hardfloat' : 'softfloat');
    return null;
}

function findMihomoReleaseAsset(release, arch) {
    if (!arch || !release || !Array.isArray(release.assets) ||
        !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(release.repo || '') ||
        !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(release.version || '')) return null;
    const repo = release.repo.toLowerCase();
    if (repo === 'meow-rs/meow-rs') {
        const target = { arm64: 'aarch64', 'amd64-v1': 'x86_64' }[arch];
        if (!target || release.version !== 'v0.30.0') return null;
        const name = `meow-${release.version}-${target}-unknown-linux-musl.tar.gz`;
        const url = `https://github.com/${repo}/releases/download/${release.version}/${name}`;
        const matches = release.assets.filter(asset => asset?.name === name && asset.browser_download_url === url);
        return matches.length === 1 ? matches[0] : null;
    }
    const project = repo.split('/')[1];
    const official = repo === 'metacubex/mihomo';
    const candidates = arch === 'amd64-v1' ? [arch, 'amd64-compatible'] : [arch];
    for (const candidate of candidates) {
        const suffix = `-linux-${candidate}-${release.version}.gz`;
        const matches = release.assets.filter(asset => typeof asset?.name === 'string' &&
            asset.name.endsWith(suffix) && !asset.name.toLowerCase().includes('compressed') &&
            typeof asset.browser_download_url === 'string' &&
            asset.browser_download_url.toLowerCase() ===
                `https://github.com/${repo}/releases/download/${release.version}/${asset.name}`.toLowerCase());
        for (const prefix of [...new Set([project, 'mihomo'])]) {
            const exact = matches.filter(asset => asset.name === prefix + suffix);
            if (exact.length) return exact.length === 1 ? exact[0] : null;
        }
        if (!official && matches.length === 1) return matches[0];
    }
    return null;
}

async function checkASClashPackageUpdate() {
    const result = await fs.exec('/opt/clash/bin/asclash-update', ['check']);
    const version = String(result.stdout || '').trim();
    if (result.code === 4) return 'legacy';
    if (result.code === 3) return null;
    if (result.code !== 0 || !/^\d+\.\d+\.\d+(?:\.\d+)?$/.test(version))
        throw new Error(_('Could not check for ASClash updates.'));
    return version;
}

// Only static view selectors belong here. Keep LuCI controls outside ASClash untouched.
function viewStyles(root, card, light) {
    const toggle = root + ' input[type=checkbox]:is(.asclash-settings-fields input,.asclash-switch):not(:where([id^="iface_"]))';
    return `
        ${root} {
            --asc-font:system-ui,"Segoe UI",sans-serif;
            --asc-caption-size:13px;
            --asc-control-size:14px;
            --asc-control:500 var(--asc-control-size)/1.4 var(--asc-font);
            --asc-title:600 clamp(20px,2vw,24px)/1.35 var(--asc-font);
            --asc-heading:600 16px/1.4 var(--asc-font);
            --asc-heading-ink:${light ? '#185984' : '#b0d9fa'};
            --asc-heading-rgb:${light ? '33,119,187' : '127,193,246'};
            --asc-band:linear-gradient(90deg,rgba(var(--asc-heading-rgb),.12),rgba(var(--asc-heading-rgb),.045) 55%,transparent);
            --asc-edge:3px solid rgba(var(--asc-heading-rgb),.83);
            --asc-rule:linear-gradient(90deg,rgba(var(--asc-heading-rgb),.62),rgba(var(--asc-heading-rgb),.07));
            --asc-section:600 15px/1.35 var(--asc-font);
            --asc-label:600 var(--asc-caption-size)/1.4 var(--asc-font);
            --asc-body:400 14px/1.5 var(--asc-font);
            --asc-surface:${light ? '#fff' : '#27292b'};
            --asc-border:${light ? '#e0e7ed' : '#414549'};
            --asc-text:${light ? '#1d3043' : '#eff5ff'};
            --asc-muted:${light ? '#536779' : '#b1c2d7'};
            --asc-bg:${light ? '#f3f6f9' : '#1e2022'};
            --asc-accent:${light ? '#17669e' : '#8dcbff'};
            --asc-selected:${light ? '#e8f3fa' : '#263a46'};
            --asc-primary:#18688e;
            --asc-radius:8px;
            --asc-gap:8px;
            --asc-ok:${light ? '#087251' : '#5ee1ba'};
            --asc-warn:${light ? '#864b00' : '#ffca78'};
            --asc-error:${light ? '#b3263c' : '#ff929d'};
            --asc-purple:${light ? '#6844ac' : '#c3aaff'};
            box-sizing:border-box;padding:clamp(12px,2vw,24px);
            position:relative;isolation:isolate;background:transparent;color:var(--asc-text);
            font:var(--asc-body);min-width:0;overflow-wrap:anywhere;
        }
        @media (max-width:600px) {
            ${root} { --asc-section:600 14px/1.4 var(--asc-font); }
        }
        ${root} .ace_editor:not(.ace_dark) .ace_comment { color:#446659; }
        /* Only the backing layer fades. Sticky controls and dialogs stay opaque. */
        ${root}::before {
            content:'';position:absolute;inset:0;z-index:-1;pointer-events:none;
            background:linear-gradient(155deg,${light ? '#fff,#f9fafb' : '#292c2e,#252627'});
            --fade:clamp(12px,2vw,24px);
            mask-image:linear-gradient(90deg,transparent,black var(--fade),black calc(100% - var(--fade)),transparent),
                linear-gradient(transparent,black var(--fade),black calc(100% - var(--fade)),transparent);
            mask-composite:intersect;
        }
        ${root} footer { color:var(--asc-muted);container:asc-footer / inline-size; }
        @container asc-footer (max-width:390px) {
            ${root} footer > span:first-child { flex-basis:100%; }
            ${root} footer > span:nth-child(2) { display:none; }
        }
        ${root} footer a { color:var(--asc-accent);text-underline-offset:2px; }
        ${root} ${card} {
            box-sizing:border-box;min-width:0;margin:0 0 20px;padding:0;
            border:0;border-radius:0;box-shadow:none;
            background:transparent;color:var(--asc-text);text-align:start;
        }
        ${root} :is(.asclash-config-apply,#asclash-settings-apply) {
            background:var(--asc-surface);
        }
        ${root} :is(.asclash-service-actions,.asclash-kernel-actions,.asclash-log-actions,
            .asclash-diagnostics-actions,.asclash-config-service,.asclash-config-buttons,.asclash-settings-actions) > button.btn {
            align-self:stretch;
        }
        ${root} button.btn.asc-expand {
            display:inline-grid;place-items:center;padding:0;flex:none;width:34px;min-height:34px;
            color:var(--asc-accent);background:transparent;border-color:transparent;
        }
        ${root} :is(button,a,summary,input,select,textarea,[tabindex]):focus-visible {
            outline:2px solid var(--asc-accent);outline-offset:2px;
        }
        @media(max-width:700px) {
            ${root} ${card} { margin-bottom:14px; }
            ${root} button.btn.asc-expand { width:44px;min-height:44px; }
            ${root} :is(input:not([type=checkbox],[type=radio],.ace_text-input),select,textarea:not(.ace_text-input)) {
                font-size:16px !important;
            }
        }
        ${root} button.asc-expand:hover { border-color:var(--asc-accent); }
        ${root} .asc-expand::before {
            content:'';width:19px;height:19px;background:currentColor;
            mask:center/contain no-repeat url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' stroke='black' stroke-width='2' stroke-linecap='round' fill='none'%3E%3Cpath d='M4 9V4h5m6 0h5v5m0 6v5h-5m-6 0H4v-5'/%3E%3C/svg%3E");
        }
        ${root} .asc-collapse::before {
            mask-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' stroke='black' stroke-width='2' stroke-linecap='round' fill='none'%3E%3Cpath d='M4 4l16 16M4 20L20 4'/%3E%3C/svg%3E");
        }
        ${root} dialog.asc-screen[open] {
            position:fixed;inset:0;box-sizing:border-box;display:flex;flex-direction:column;
            width:100%;max-width:none;height:100vh;height:100dvh;max-height:none;margin:0;
            background:var(--asc-surface);color:var(--asc-text);border:0;overflow:auto;
            padding:max(4px,env(safe-area-inset-top)) max(6px,env(safe-area-inset-right))
                max(6px,env(safe-area-inset-bottom)) max(6px,env(safe-area-inset-left));
        }
        body:has(dialog.asc-screen[open]) { overflow:hidden; }
        ${root} .asc-screen-toolbar { display:flex;align-items:center;gap:5px;flex-wrap:wrap;padding-bottom:4px; }
        ${root} .asc-screen-toolbar strong { margin-inline-end:auto;font:var(--asc-section); }
        ${root} .asc-screen-actions { display:flex;gap:var(--asc-gap); }
        ${root} .asc-screen-toolbar .asc-collapse { order:1; }
        ${root} .asc-screen :is(pre,#editor) { flex:1 1 0;min-height:70px;height:auto;max-height:none;resize:none; }
        @container (max-width:800px) {
            ${root} button.btn.asc-expand { width:44px;min-height:44px; }
            ${root} .asc-screen-actions { flex-basis:100%;order:2; }
            ${root} .asc-screen-actions .btn { flex:1; }
        }
        ${root} .asc-help {
            display:inline-grid;place-items:center;flex:none;box-sizing:border-box;
            height:32px;width:32px;padding:0;margin:0;border:0;border-radius:50%;
            background:transparent;color:var(--asc-accent);cursor:pointer;box-shadow:none;
        }
        ${root} .asc-help::before {
            content:'';width:19px;height:19px;background:currentColor;
            mask:center/contain no-repeat url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='2' stroke-linecap='round'%3E%3Ccircle cx='12' cy='12' r='9'/%3E%3Cpath d='M9 9a3 3 0 1 1 4.5 2.6Q12 12.4 12 14M12 17h.01'/%3E%3C/svg%3E");
        }
        ${root} :is(.asc-help:hover,.asc-help[aria-expanded=true],details[open] > summary > .asc-help) {
            background:color-mix(in srgb,var(--asc-accent) 13%,transparent);
        }
        ${root} .asc-help:focus-visible { outline:2px solid var(--asc-accent); }
        ${root} [role=status][data-tone]::before { font-weight:700;margin-inline-end:7px; }
        ${root} [role=status][data-tone=error]::before { content:'⊗'; }
        ${root} [role=status][data-tone=warning]::before { content:'⚠︎'; }
        ${root} [role=status][data-tone=success]::before { content:'✓'; }
        ${root} [role=status][data-tone] { font:var(--asc-body);border-radius:7px; }
        ${root} .btn {
            box-sizing:border-box;min-width:0;max-width:100%;min-height:34px;height:auto;padding:5px 10px;
            border:1px solid var(--asc-border);border-radius:var(--asc-radius);background:var(--asc-surface);color:var(--asc-text);
            font:var(--asc-control);white-space:normal;word-break:normal;overflow-wrap:normal;hyphens:manual;
            text-align:center;text-shadow:none;box-shadow:none;cursor:pointer;
        }
        ${root} :is(button,summary,select,a):focus-visible { outline:2px solid var(--asc-accent);outline-offset:2px; }
        ${root} select { min-width:0;max-width:100%;font:var(--asc-control); }
        ${root} .asc-subhead {
            display:flex;align-items:center;gap:8px;font:var(--asc-section);color:var(--asc-heading-ink);
            margin:16px 0 6px;padding:7px 10px;background:var(--asc-band);border-inline-start:var(--asc-edge);
        }
        ${root} .asc-fold {
            min-width:0;margin:8px 0;border:1px solid var(--asc-border);border-radius:var(--asc-radius);
            background:var(--asc-surface);
        }
        ${root} .asc-fold[open] { border-color:var(--asc-border);border-color:color-mix(in srgb,var(--asc-accent) 25%,var(--asc-border)); }
        ${root} .asc-fold > summary > .asc-fold-info {
            margin-inline-start:auto;color:var(--asc-muted);text-align:end;min-width:0;
            font:400 var(--asc-caption-size)/1.45 var(--asc-font);
        }
        ${root} .asc-fold > summary:has(.asc-fold-info)::after { margin-inline-start:5px; }
        ${root} .asc-fold > .asc-fold-body { min-width:0;padding:12px 16px; }
        ${root} .asc-fold > summary > svg { flex:none;width:18px;height:18px;color:var(--asc-accent); }
        @media(max-width:640px) {
            ${root} .asc-fold > summary:has(.asc-fold-info) {
                display:grid;grid-template-columns:18px minmax(0,1fr) 12px;gap:3px 9px;
            }
            ${root} .asc-fold > summary > .asc-fold-info { grid-area:2/2;margin:0;text-align:start; }
            ${root} .asc-fold > summary:has(.asc-fold-info)::after { grid-area:1/3/3/4;margin:0; }
        }
        ${root} .asc-fold-trigger {
            width:100%;min-width:0;height:auto;text-align:start;white-space:normal;text-shadow:none;
            border:1px solid var(--asc-border);border-radius:var(--asc-radius);background:var(--asc-surface);box-shadow:none;
        }
        ${root} .asc-fold-trigger, ${root} .asc-fold > summary {
            display:flex;align-items:center;gap:10px;min-height:52px;box-sizing:border-box;
            padding:10px 14px;cursor:pointer;list-style:none;color:var(--asc-heading-ink);font:var(--asc-section);
        }
        ${root} .asc-fold > summary { border-radius:inherit; }
        ${root} .asc-fold > summary::-webkit-details-marker { display:none; }
        ${root} .asc-fold-trigger::after, ${root} .asc-fold > summary::after {
            content:'';width:7px;height:7px;flex:none;border:solid currentColor;border-width:0 1.5px 1.5px 0;
            margin-inline-start:auto;transform:rotate(-45deg);
        }
        ${root} .asc-fold-trigger[aria-expanded=true]::after, ${root} .asc-fold[open] > summary::after { transform:rotate(45deg); }
        ${root} .asc-fold-trigger[aria-expanded=true], ${root} .asc-fold[open] > summary {
            color:var(--asc-accent);background:var(--asc-band);box-shadow:inset 3px 0 var(--asc-accent);
        }
        ${root} .asc-fold[open] > summary {
            border-radius:var(--asc-radius) var(--asc-radius) 0 0;border-bottom:1px solid var(--asc-border);
        }
        ${root} .asc-fold-trigger:hover, ${root} .asc-fold > summary:hover { color:var(--asc-accent); }
        ${root} .btn:enabled:hover { border-color:var(--asc-accent); }
        ${root} .btn:is([data-action=stop],[data-action=clear],[data-action=remove]) {
            --asc-action:var(--asc-error);
        }
        ${root} .btn:is([data-action=start],[data-action=add],[data-action=resume]) {
            --asc-action:var(--asc-ok);
        }
        ${root} .btn:is([data-action=restart],[data-action=pause]) {
            --asc-action:var(--asc-warn);
        }
        ${root} .btn:is([data-action=refresh],[data-action=save]) { --asc-action:var(--asc-accent); }
        ${root} button.btn[data-action] {
            color:var(--asc-action);background-color:var(--asc-surface);
            background-color:color-mix(in srgb,var(--asc-action) 7%,var(--asc-surface));
            border-color:color-mix(in srgb,var(--asc-action) 25%,var(--asc-surface));
        }
        ${root} button.btn[data-action]:enabled:hover {
            background-color:color-mix(in srgb,var(--asc-action) 14%,var(--asc-surface));
            border-color:var(--asc-action);
        }
        ${root} button.btn:is(.asc-primary,[data-action=activate-remote],[data-action=activate-local]) {
            color:white;background:var(--asc-primary);border-color:transparent;
        }
        ${root} :is(button,summary,a):focus-visible { outline:2px solid var(--asc-accent);outline-offset:2px; }
        ${root} .btn:disabled, ${toggle}:disabled { opacity:.55;cursor:default; }
        ${root} .btn:focus-visible, ${toggle}:focus-visible { outline:2px solid var(--asc-accent);outline-offset:2px; }
        ${toggle} {
            appearance:none;cursor:pointer;flex:none;box-sizing:border-box;vertical-align:middle;
            width:34px;height:20px;margin:0;padding:0;border:none;border-radius:20px;box-shadow:none;
            background:#76879e;--asc-knob:10px;
            background-image:radial-gradient(circle at var(--asc-knob) 50%,white 6.5px,transparent 7.5px)!important;
        }
        ${toggle}:checked { background-color:#2865e5;--asc-knob:24px; }
        ${toggle}::before, ${toggle}::after { content:none!important; }
        @media (prefers-reduced-motion:no-preference) {
            ${root} :is(.btn,.asc-help) { transition:background-color .15s,border-color .15s; }
            ${root} :is(details[open] > summary + *,[role=status][data-tone]:not([hidden])) { animation:asc-reveal .15s ease-out; }
            @keyframes asc-reveal { from { opacity:.45; } to { opacity:1; } }
            ${toggle} { transition:background-color .15s; }
        }
        @container (max-width:800px) {
            ${root} .asc-help { width:44px;height:44px; }
            ${root} .btn { min-height:44px;padding:8px; }
        }
    `;
}

function createExpandButton(title, getArea, resize, actions = [], tools = null) {
    const button = E('button', {
        type: 'button', class: 'btn asc-expand', title: _('Full screen'),
        'aria-label': _('Full screen'), 'aria-haspopup': 'dialog', click: expand
    });

    function expand() {
        const area = getArea();
        const root = area.closest('.asclash-config, .asclash-log');
        const exit = E('button', {
            type: 'button', class: 'btn asc-expand asc-collapse',
            title: _('Exit full screen'), 'aria-label': _('Exit full screen'),
            click: closeScreen
        });
        const toolbar = E('div', { class: 'asc-screen-toolbar' }, [
            E('strong', {}, title), exit
        ]);
        const controls = E('div', { class: 'asc-screen-actions' });
        if (actions.length) toolbar.appendChild(controls);
        const dialog = E('dialog', { class: 'asc-screen', 'aria-label': title }, [toolbar]);
        root.appendChild(dialog);
        const viewport = window.visualViewport;
        const fit = () => {
            if (viewport) {
                dialog.style.height = viewport.height + 'px';
                dialog.style.top = viewport.offsetTop + 'px';
            }
            resize?.();
        };
        const atEnd = () => area.tagName === 'PRE' && area.scrollHeight - area.clientHeight - area.scrollTop <= 2;
        const follow = atEnd();
        const move = (node, parent) => {
            const marker = document.createComment('asclash');
            node.before(marker);
            const top = node.scrollTop;
            parent.appendChild(node);
            node.scrollTop = top;
            return () => {
                const current = node.scrollTop;
                marker.replaceWith(node);
                node.scrollTop = current;
            };
        };
        dialog.showModal();
        const restore = actions.map(action => move(action, controls));
        if (tools) restore.push(move(tools, dialog));
        restore.push(move(area, dialog));
        viewport?.addEventListener('resize', fit);
        viewport?.addEventListener('scroll', fit);
        window.addEventListener('resize', fit);
        fit();
        if (follow) area.scrollTop = area.scrollHeight;
        const observer = new MutationObserver(() => {
            if (!dialog.isConnected) cleanup();
        });
        observer.observe(document.body, { childList: true, subtree: true });
        function closeScreen() {
            const bottom = atEnd();
            cleanup();
            if (bottom) area.scrollTop = area.scrollHeight;
        }
        function cleanup() {
            observer.disconnect();
            viewport?.removeEventListener('resize', fit);
            viewport?.removeEventListener('scroll', fit);
            window.removeEventListener('resize', fit);
            restore.forEach(fn => fn());
            if (dialog.open) dialog.close();
            dialog.remove();
            if (button.isConnected) {
                resize?.();
                button.focus({ preventScroll: true });
            }
        }
        dialog.addEventListener('cancel', event => { event.preventDefault(); closeScreen(); });
        dialog.addEventListener('keydown', event => {
            if (event.key === 'Escape' && !event.isComposing && !dialog.querySelector('dialog[open]')) {
                event.preventDefault();
                closeScreen();
            }
        }, true);
    }
    return button;
}

function createVersionFooter() {
    const separator = () => E('span', { 'aria-hidden': 'true' }, '·');
    const author = (url, label) => E('a', { href: url, target: '_blank', rel: 'noopener' }, label);
    return E('footer', {
        style: 'margin-top:12px;padding:8px 0;border-top:1px solid rgba(127,127,127,.22);font-size:var(--asc-caption-size);display:flex;flex-wrap:wrap;justify-content:center;text-align:center;gap:4px 8px;'
    }, [
        E('span', {}, 'ASClash v' + ASCLASH_VERSION),
        separator(),
        E('span', {}, ['Modified by ', author('https://github.com/Desonator/ASClash', 'Desonator')]),
        separator(),
        E('span', {}, ['by ', author('https://zerolab.net/', 'ZeroChaos')])
    ]);
}

function createFaq(id, content, topic) {
    const hint = topic ? _('FAQ') + ' · ' + topic : _('FAQ');
    const light = this.isLightTheme();
    const accent = light ? '#5b368f' : '#d8baff';
    const border = light ? '#8b63bb' : '#a57cd4';
    const tint = light ? 'rgba(91,54,143,.07)' : 'rgba(203,166,255,.08)';
    const panel = E('div', {
        id,
        style: 'font-size:13px;line-height:1.4;margin:8px 0;padding:10px 12px;border:1px solid rgba(127,127,127,.35);' +
            'border-inline-start:3px solid ' + border + ';border-radius:4px;background:' + tint +
            ';overflow-wrap:anywhere;--asclash-faq-accent:' + accent + ';'
    }, content);
    panel.hidden = true;
    const button = E('button', {
        type: 'button', 'aria-expanded': 'false', 'aria-controls': id,
        class: 'asc-help', title: hint, 'aria-label': hint,
        click: () => {
            panel.hidden = !panel.hidden;
            button.setAttribute('aria-expanded', String(!panel.hidden));
        }
    });
    return { button, panel };
}

function githubSubnetListKey(value) {
    const match = /^https:\/\/(github\.com|raw\.githubusercontent\.com|cdn\.jsdelivr\.net)\/([^?#\s]+)$/.exec(value);
    if (!match) return null;
    try {
        const [, host, path] = match;
        const parts = decodeURIComponent(path).split('/');
        if (host === 'cdn.jsdelivr.net') {
            if (parts[0] !== 'gh' || parts.length < 4) return null;
            parts.shift();
            const ref = parts[1].indexOf('@');
            if (ref >= 0) parts.splice(1, 1, parts[1].slice(0, ref), parts[1].slice(ref + 1));
        } else if (host === 'github.com') {
            if (parts.length < 5 || !['blob', 'raw'].includes(parts[2])) return null;
            parts.splice(2, 1);
        }
        if (parts.length < 4 || parts.some(part => !part || part === '.' || part === '..')) return null;
        return 'https://raw.githubusercontent.com/' + parts.join('/');
    } catch (_error) {
        return null;
    }
}

function yamlScalar(value) {
    const text = String(value || '').trim().replace(/\s+#.*$/, '').replace(/,$/, '').trim();
    if ((text.startsWith('"') && text.endsWith('"')) || (text.startsWith("'") && text.endsWith("'")))
        return text.slice(1, -1);
    return text;
}

function detectFakeIpWhitelistMode(configContent) {
    let inDns = false;
    let propertyIndent = null;
    const dns = {};

    for (const line of configContent.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        if (!/^\s/.test(line)) {
            if (inDns) break;
            inDns = /^dns:\s*(?:#.*)?$/.test(line);
            continue;
        }
        if (!inDns) continue;
        const indent = line.length - line.trimStart().length;
        if (propertyIndent === null) propertyIndent = indent;
        if (indent !== propertyIndent) continue;
        const property = trimmed.match(/^(enable|enhanced-mode|fake-ip-filter-mode):\s*(.*)$/);
        if (property) dns[property[1]] = yamlScalar(property[2]).toLowerCase();
    }

    return dns.enable === 'true' && dns['enhanced-mode'] === 'fake-ip' &&
        ['blacklist', 'whitelist', 'rule'].includes(dns['fake-ip-filter-mode']);
}

function extractSmartGroupNames(configContent) {
    const lines = String(configContent || '').split(/\r?\n/);
    const smartAnchors = new Set();
    const typeField = /(?:^|[,{])\s*(?:type|"type"|'type')\s*:\s*("[^"]*"|'[^']*'|[^,}#]+)/;
    const readType = text => yamlScalar(text.match(typeField)?.[1]);

    for (let i = 0; i < lines.length; i++) {
        if (/^\s*#/.test(lines[i])) continue;
        const anchor = lines[i].match(/&([A-Za-z0-9_-]+)/);
        if (!anchor) continue;
        let isSmart = readType(lines[i]) === 'smart';
        const baseIndent = (lines[i].match(/^\s*/) || [''])[0].length;
        for (let j = i + 1; !isSmart && j < lines.length; j++) {
            const next = lines[j];
            if (!next.trim() || /^\s*#/.test(next)) continue;
            const indent = (next.match(/^\s*/) || [''])[0].length;
            if (indent <= baseIndent) break;
            if (readType(next) === 'smart') isSmart = true;
        }
        if (isSmart) smartAnchors.add(anchor[1]);
    }

    const names = new Set();
    let inGroups = false;
    let groupIndent = null;
    let current = null;

    function finishGroup() {
        if (current?.name && (current.type ? current.type === 'smart' : current.smartMerge))
            names.add(current.name);
        current = null;
    }

    function inspectGroupFields(text) {
        if (!current) return;
        const nameMatch = text.match(/(?:^|[,{])\s*name\s*:\s*("[^"]*"|'[^']*'|[^,}#]+)/i);
        if (nameMatch && !current.name) current.name = yamlScalar(nameMatch[1]);
        current.type ||= readType(text);
        const merge = text.match(/(?:^|[,{])\s*<<\s*:\s*(\[[^\]]*\]|\*[A-Za-z0-9_-]+)/);
        const aliases = (merge?.[1] || '').matchAll(/\*([A-Za-z0-9_-]+)/g);
        for (const alias of aliases) {
            if (smartAnchors.has(alias[1])) current.smartMerge = true;
        }
    }

    for (const line of lines) {
        if (/^(?:proxy-groups|"proxy-groups"|'proxy-groups')\s*:\s*(?:#.*)?$/.test(line)) {
            inGroups = true;
            groupIndent = null;
            continue;
        }
        if (inGroups && /^[^\s#-][^:]*:/.test(line)) {
            finishGroup();
            inGroups = false;
            continue;
        }
        if (!inGroups || /^\s*#/.test(line) || !line.trim()) continue;

        const item = line.match(/^(\s*)-\s*(.*)$/);
        if (item) {
            const indent = item[1].length;
            if (groupIndent == null) groupIndent = indent;
            if (indent === groupIndent) {
                finishGroup();
                current = { name: '', type: '', smartMerge: false };
                inspectGroupFields(item[2]);
                continue;
            }
        }
        if (current) inspectGroupFields(line.trim());
    }
    finishGroup();
    return Array.from(names);
}

let aceLoading;
async function yamlEditor(node, content, readOnly) {
    const base = '/luci-static/resources/view/asclash/ace/';
    if (!window.ace) {
        if (!aceLoading) aceLoading = new Promise((resolve, reject) => {
            const script = document.createElement('script');
            script.src = base + 'ace.js';
            script.onload = resolve;
            script.onerror = () => { aceLoading = null; reject(new Error(_('Could not load YAML editor. Reload the page.'))); };
            document.head.appendChild(script);
        });
        await aceLoading;
    }
    ace.config.set('basePath', base);
    const instance = ace.edit(node);
    instance.setTheme(this.isLightTheme() ? 'ace/theme/textmate' : 'ace/theme/tomorrow_night_bright');
    instance.session.setMode('ace/mode/yaml');
    instance.setValue(content, -1);
    instance.session.getUndoManager().reset();
    instance.setReadOnly(readOnly);
    instance.setOptions({ fontSize: '14px', showPrintMargin: false, wrap: true });
    return instance;
}

return L.Class.extend({
    yamlEditor,
    yamlScalar,
    detectFakeIpWhitelistMode,
    extractSmartGroupNames,
    githubSubnetListKey,
    viewStyles,
    createExpandButton,
    createVersionFooter: createVersionFooter,
    createFaq,
    proxyModeLabel,
    detectMihomoArchitecture,
    findMihomoReleaseAsset,
    checkASClashPackageUpdate,
    ASCLASH_VERSION: ASCLASH_VERSION,
    bumpRpcTimeout: bumpRpcTimeout,
    execDetached: execDetached,
    writeFile: writeFile,
    configRevision: configRevision,
    configRevisions: configRevisions,
    configOperationError: configOperationError,
    writeConfigFileChecked: writeConfigFileChecked,
    saveSettingsPair: saveSettingsPair,
    stageValidatedConfig: stageValidatedConfig,
    commitStagedConfig: commitStagedConfig,
    discardStagedConfig: discardStagedConfig,
    formatClashTestError: formatClashTestError,
    formatClashLogMessage: formatClashLogMessage,
    clashLogSources,
    parseClashLogEntry,
    isClashLogError,
    isClashLogWarning,
    getClashRunning: getClashRunning,
    getRecoveryStatus,
    recoveryStatusLabel,
    waitForServiceStatus: waitForServiceStatus,
    updateListsAfterReload: updateListsAfterReload,
    applyStagedConfigWithRestart: applyStagedConfigWithRestart,
    interceptionCounters,
    observedTrafficScope,
    createInlineAlert: createInlineAlert,
    createOperationProgress: createOperationProgress,
    runClashServiceAction: runClashServiceAction,
    SERVICE_POLL_TIMEOUT_MS: SERVICE_POLL_TIMEOUT_MS,

    isLightTheme: function() {
        const root = document.documentElement;
        for (const element of [document.body, root]) {
            const theme = element.dataset.bsTheme || element.dataset.theme;
            if (theme === 'dark' || theme === 'light') return theme === 'light';
        }
        for (const element of [document.body, root]) {
            const background = window.getComputedStyle(element).backgroundColor;
            const channels = background.match(/[\d.]+/g);
            if (channels && channels.length >= 3 && Number(channels[3] ?? 1) > 0.5)
                return (0.299 * Number(channels[0]) + 0.587 * Number(channels[1]) + 0.114 * Number(channels[2])) > 127.5;
        }
        return !(window.matchMedia?.('(prefers-color-scheme: dark)').matches);
    }
});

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
    tproxy: 'Tproxy (TCP + UDP)',
    mixed: 'Tproxy (TCP) + Tun (UDP)',
    redirect_tproxy: 'Redir (TCP) + Tproxy (UDP)',
    redirect_tun: 'Redir (TCP) + Tun (UDP)',
    tun: 'Tun (TCP + UDP)'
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
            const detail = formatClashTestError(result.stdout, result.stderr);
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

async function getListProgress() {
    try {
        return String(await L.resolveDefault(fs.read(LIST_PROGRESS_PATH), '')).trim();
    } catch (_e) {
        return '';
    }
}

async function waitForListProgress(previous, timeoutMs, operationPrefix = "") {
    const baseline = String(previous || '').trim();
    const deadline = Date.now() + (timeoutMs || 75000);
    while (Date.now() < deadline) {
        const current = await getListProgress();
        if (current && current !== baseline) {
            const fields = current.split('|');
            const operation = fields[0] || '';
            const phase = fields[1] || '';
            if (operation.startsWith(operationPrefix) && (phase === 'applied' || phase === 'failed' || phase === 'deferred'))
                return { operation, phase };
        }
        await new Promise(resolve => setTimeout(resolve, 750));
    }
    return null;
}

async function updateListsAfterReload(timeoutMs) {
    const token = Date.now() + '-' + Math.random().toString(36).slice(2);
    const launch = await execDetached('/opt/clash/bin/clash-rules update ' + token);
    if (launch.code !== 0)
        return { phase: 'failed' };
    return waitForRequestedListUpdate(token, Date.now() + timeoutMs);
}

async function waitForRequestedListUpdate(token, deadline) {
    while (Date.now() < deadline) {
        const status = await L.resolveDefault(fs.read(LIST_PROGRESS_PATH + '.status-' + token), '');
        const [job, phase] = status.trim().split('|');
        if (job === token && ['applied', 'failed', 'deferred'].includes(phase))
            return { phase };
        await new Promise(resolve => setTimeout(resolve, 750));
    }
    return null;
}

async function restartCoreWithLists(timeoutMs) {
    const token = Date.now() + '-' + Math.random().toString(36).slice(2);
    const launch = await L.resolveDefault(fs.exec(CONFIG_SAVE_HELPER, ['restart-service', token, 'lists']), null);
    if (launch && launch.code !== 0)
        return { restarted: false };

    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        const status = await L.resolveDefault(fs.read('/tmp/asclash-config-save.status-' + token), '');
        if (status.trim() === token + '|done')
            return { restarted: true, progress: await waitForRequestedListUpdate(token, deadline) };
        if (status.trim() === token + '|failed')
            break;
        await new Promise(resolve => setTimeout(resolve, 750));
    }
    return { restarted: false };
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
                    waitForLists: listMode === 'none' ? null : () => waitForRequestedListUpdate(token, deadline)
                };
            }
            return { state: state === 'done' ? 'unknown' : state };
        }
        await new Promise(resolve => setTimeout(resolve, 750));
    }
    return { state: 'unknown' };
}

async function watchListProgress(previous, onProgress, timeoutMs) {
    const deadline = Date.now() + (timeoutMs || 120000);
    const baseline = String(previous || '').trim();
    let last = baseline;
    let lastOperation = '';
    let lastPhase = '';
    let quietUntil = 0;

    while (Date.now() < deadline) {
        const current = await getListProgress();
        if (current && current !== last && current !== baseline) {
            const fields = current.split('|');
            const operation = fields[0] || '';
            const phase = fields[1] || '';
            if (operation !== lastOperation || phase !== lastPhase) {
                lastOperation = operation;
                lastPhase = phase;
                if (typeof onProgress === 'function') onProgress({ operation, phase });
            }
            quietUntil = phase === 'applied' || phase === 'failed' || phase === 'deferred' ? Date.now() + 70000 : 0;
            last = current;
        }

        // A service-started callback may refresh provider-derived lists several
        // seconds after the core is running. Keep watching briefly after a
        // completed phase so LuCI can report that follow-up operation too.
        if (quietUntil && Date.now() >= quietUntil) break;
        await new Promise(resolve => setTimeout(resolve, 1000));
    }

    return last;
}

function notifyListProgress(progress) {
    if (!progress) return;
    if (progress.phase === 'building' || progress.phase === 'applying') return;

    if (progress.phase === 'applied' && String(progress.operation || '').startsWith('start-'))
        return;

    const message = progress.phase === 'failed'
        ? _('List generation or firewall application failed. Check Diagnostics and the system log.')
        : progress.phase === 'deferred'
            ? _('Firewall is not active; provider-derived firewall lists will be refreshed when Clash starts.')
        : progress.phase === 'applied' && String(progress.operation || '').startsWith('post-start-')
            ? _('Post-start provider refresh completed: firewall lists were updated after the core started. The earlier cached-list application was part of the same startup.')
            : progress.phase === 'applied' ? _('Generated lists and firewall rules were applied successfully.') : null;
    if (message)
        ui.addNotification(null, E('p', message), progress.phase === 'failed' ? 'error' : progress.phase === 'applied' ? 'success' : 'info');
}

function monitorListProgress(previous) {
    return watchListProgress(previous, notifyListProgress, 120000)
        .catch(e => console.warn('Failed to monitor list progress:', e));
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
    if (result.code === 3) return null;
    if (result.code !== 0 || !/^\d+\.\d+\.\d+(?:\.\d+)?$/.test(version))
        throw new Error(_('Could not check for ASClash updates.'));
    return version;
}

function createVersionFooter() {
    const separator = () => E('span', { 'aria-hidden': 'true' }, '·');
    const author = (url, label) => E('a', { href: url, target: '_blank', rel: 'noopener' }, label);
    return E('footer', {
        style: 'margin-top:20px;padding:10px 0;border-top:1px solid rgba(127,127,127,.22);font-size:12px;display:flex;flex-wrap:wrap;justify-content:center;gap:4px 8px;'
    }, [
        E('span', {}, 'ASClash v' + ASCLASH_VERSION),
        separator(),
        E('span', {}, ['Modified by ', author('https://github.com/Desonator/ASClash', 'Desonator')]),
        separator(),
        E('span', {}, ['by ', author('https://zerolab.net/', 'ZeroChaos')])
    ]);
}

function createFaq(id, content) {
    const light = this.isLightTheme();
    const accent = light ? '#5b368f' : '#d8baff';
    const border = light ? '#8b63bb' : '#a57cd4';
    const tint = light ? 'rgba(91,54,143,.07)' : 'rgba(203,166,255,.08)';
    const marker = E('span', { 'aria-hidden': 'true' }, '▸');
    const panel = E('div', {
        id,
        style: 'font-size:13px;line-height:1.4;margin:8px 0;padding:10px 12px;border:1px solid rgba(127,127,127,.35);' +
            'border-inline-start:3px solid ' + border + ';border-radius:4px;background:' + tint +
            ';overflow-wrap:anywhere;--asclash-faq-accent:' + accent + ';'
    }, content);
    panel.hidden = true;
    const button = E('button', {
        type: 'button', 'aria-expanded': 'false', 'aria-controls': id,
        style: 'font-size:13px;line-height:1.4;display:inline-flex;align-items:center;gap:6px;padding:4px 8px;border:1px solid ' +
            border + ';border-radius:4px;background:' + tint + ';color:' + accent + ';font-weight:600;white-space:nowrap;cursor:pointer;',
        click: () => {
            panel.hidden = !panel.hidden;
            button.setAttribute('aria-expanded', String(!panel.hidden));
            marker.textContent = panel.hidden ? '▸' : '▾';
        }
    }, [marker, E('span', {}, _('FAQ'))]);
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

return L.Class.extend({
    githubSubnetListKey,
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
    getClashRunning: getClashRunning,
    waitForServiceStatus: waitForServiceStatus,
    getListProgress: getListProgress,
    waitForListProgress: waitForListProgress,
    updateListsAfterReload: updateListsAfterReload,
    restartCoreWithLists: restartCoreWithLists,
    applyStagedConfigWithRestart: applyStagedConfigWithRestart,
    watchListProgress: watchListProgress,
    monitorListProgress: monitorListProgress,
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

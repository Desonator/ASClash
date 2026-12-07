'use strict';
'require view';
'require fs';
'require view.asclash.coreidentity as coreIdentity';
'require ui';
'require view.asclash.utils';

let startStopButton = null;
let restartButton = null;
let editor = null;
let configApplyButtons = [];
let configApplyInProgress = false;

view_asclash_utils.bumpRpcTimeout();

const getServiceStatus = function() {
    return view_asclash_utils.getClashRunning();
};

async function dispatchServiceActions(actions) {
    const script = actions.map(function(action) {
        return '/etc/init.d/clash ' + action;
    }).join('; ');
    try {
        await view_asclash_utils.execDetached(script);
    } catch (e) {
        console.warn('Failed to dispatch clash service action:', e.message);
    }
}

function notifyRestartPending() {
    ui.addNotification(null, E('p',
        _('Service is still restarting — it may take longer on a slow connection. Reload the page in a moment to check its status.')
    ), 'warning');
}

function watchListProgress(previous) {
	view_asclash_utils.monitorListProgress(previous);
}

async function toggleService() {
    if (startStopButton) startStopButton.disabled = true;
    try {
        const running = await getServiceStatus();
        const target = !running;
        const progressBefore = target ? await view_asclash_utils.getListProgress() : '';
        if (running) {
            const result = await fs.exec('/etc/init.d/clash', ['stop']);
            if (result.code !== 0)
                throw new Error((result.stderr || result.stdout || '').trim() || 'exit ' + result.code);
        } else {
            await dispatchServiceActions(['start', 'enable']);
            ui.addNotification(null, E('p', _('Clash is starting. Cached or currently available lists are applied first; provider-backed lists may be refreshed after the core starts.')), 'info');
            watchListProgress(progressBefore);
        }

        if (await view_asclash_utils.waitForServiceStatus(getServiceStatus, target)) {
            if (target) {
                const progress = await view_asclash_utils.waitForListProgress(progressBefore, 90000);
                if (!progress)
                    ui.addNotification(null, E('p', _('The service started, but list application could not be confirmed yet. Check Diagnostics and the system log.')), 'warning');
                if (startStopButton) startStopButton.textContent = _('Stop Service');
            } else {
                if (startStopButton) startStopButton.textContent = _('Start Service');
                const result = await fs.exec('/etc/init.d/clash', ['disable']);
                if (result.code !== 0)
                    throw new Error((result.stderr || result.stdout || '').trim() || 'exit ' + result.code);
            }
        } else {
            if (!target)
                throw new Error(_('Clash is still running after the stop request.'));
            notifyRestartPending();
        }
    } catch (e) {
        ui.addNotification(null, E('p', _('Could not change the Clash service state: %s').format(e.message)), 'error');
    } finally {
        if (startStopButton) startStopButton.disabled = false;
    }
}

async function restartService() {
    if (restartButton) restartButton.disabled = true;
    if (startStopButton) startStopButton.disabled = true;
    try {
        const wasRunning = await getServiceStatus();
        const progressBefore = await view_asclash_utils.getListProgress();
        await view_asclash_utils.execDetached('/etc/init.d/clash restart');
        ui.addNotification(null, E('p', _('Clash is restarting. Firewall lists are reused when the policy matches, or rebuilt when needed.')), 'info');
        watchListProgress(progressBefore);

        if (wasRunning && !await view_asclash_utils.waitForServiceStatus(getServiceStatus, false, 15000)) {
            notifyRestartPending();
            return;
        }
        const running = await view_asclash_utils.waitForServiceStatus(getServiceStatus, true, 90000);
        if (!running) {
            notifyRestartPending();
            return;
        }

        if (startStopButton) startStopButton.textContent = _('Stop Service');
        ui.addNotification(null, E('p', _('Clash service restarted successfully.')), 'info');
    } catch (e) {
        ui.addNotification(null, E('p', _('Failed to restart Clash service: %s').format(e.message)), 'error');
    } finally {
        if (restartButton) restartButton.disabled = false;
        if (startStopButton) startStopButton.disabled = false;
    }
}

function parseYamlValue(yaml, key) {
    const escapedKey = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`^\\s*${escapedKey}\\s*:\\s*(["\']?)([^#\\r\\n]+?)\\1\\s*(?:#.*)?$`, 'm');
    const m = yaml.match(re);
    return m ? m[2].trim() : null;
}

async function getConfigValidatorInfo() {
    const [installed, selectedRepo] = await Promise.all([
        coreIdentity.installedStatus(),
        coreIdentity.readRepository()
    ]);
    const expectedKind = selectedRepo.toLowerCase() === coreIdentity.OFFICIAL_REPO.toLowerCase() ? 'mihomo'
        : selectedRepo.toLowerCase() === coreIdentity.PRIZRAK_REPO.toLowerCase() ? 'prizrak' : null;
    const sourceMismatch = installed.repo
        ? installed.repo.toLowerCase() !== selectedRepo.toLowerCase()
        : expectedKind && ['prizrak', 'meow'].includes(installed.kind) && installed.kind !== expectedKind;
    return {
        selectedRepo,
        installedName: coreIdentity.coreName(installed.kind),
        installedVersion: installed.version,
        sourceMismatch,
        detected: installed.detected
    };
}

function normalizeHostPortFromAddr(addr, fallbackHost, fallbackPort) {
    if (!addr) return { host: fallbackHost, port: fallbackPort };
    const cleaned = addr.replace(/["']/g, '').trim();
    const hostPort = cleaned.replace(/^\[|\]$/g, '');
    const lastColon = hostPort.lastIndexOf(':');
    let host = fallbackHost, port = fallbackPort;
    if (lastColon !== -1) {
        host = hostPort.slice(0, lastColon);
        port = hostPort.slice(lastColon + 1);
    }
    if (host === '0.0.0.0' || host === '::' || host === '') {
        host = fallbackHost;
    }
    return { host, port };
}

function computeUiPath(externalUiName, externalUi) {
    if (externalUiName) {
        const name = externalUiName.replace(/(^\/+|\/+$)/g, '');
        return `/${name}/`;
    }
    if (externalUi && !/[\/\\\.]/.test(externalUi)) {
        const name = externalUi.trim();
        return `/${name}/`;
    }
    return '/ui/';
}

async function openDashboard() {
    try {
        if (!(await getServiceStatus())) {
            ui.addNotification(null, E('p', _('Service is not running.')), 'error');
            return;
        }

        const config = await fs.read('/opt/clash/config.yaml');
        const ec = parseYamlValue(config, 'external-controller');
        const ecTls = parseYamlValue(config, 'external-controller-tls');
        const secret = parseYamlValue(config, 'secret');
        const externalUi = parseYamlValue(config, 'external-ui');
        const externalUiName = parseYamlValue(config, 'external-ui-name');

        const baseHost = window.location.hostname;
        const basePort = '9090';
        const useTls = !!ecTls;

        const { host, port } = normalizeHostPortFromAddr(useTls ? ecTls : ec, baseHost, basePort);
        const scheme = useTls ? 'https:' : 'http:';
        const uiPath = computeUiPath(externalUiName, externalUi);

        const qp = new URLSearchParams();
        if (secret) qp.set('secret', secret);
        qp.set('hostname', host);
        qp.set('port', port);
        // Keep the Mihomo secret in the URL fragment: fragments are not sent
        // in HTTP requests or Referer headers. The bundled Zashboard accepts
        // bootstrap parameters from either the query string or hash query.
        const url = `${scheme}//${host}:${port}${uiPath}#?${qp.toString()}`;

        const newWindow = window.open(url, '_blank');
        if (!newWindow) {
            ui.addNotification(null, E('p', _('Popup was blocked. Please allow popups for this site.')), 'warning');
        }
    } catch (error) {
        console.error(_('Error opening dashboard:'), error);
        ui.addNotification(null, E('p', _('Failed to open dashboard: %s').format(error.message)), 'error');
    }
}

function loadScript(src) {
    return new Promise((resolve, reject) => {
        const script = document.createElement('script');
        script.src = src;
        script.onload = resolve;
        script.onerror = reject;
        document.head.appendChild(script);
    });
}

async function initializeAceEditor(content) {
    await loadScript('/luci-static/resources/view/asclash/ace/ace.js');
    ace.config.set('basePath', '/luci-static/resources/view/asclash/ace/');
    editor = ace.edit("editor");
    editor.setTheme(view_asclash_utils.isLightTheme() ? 'ace/theme/textmate' : 'ace/theme/tomorrow_night_bright');
    editor.session.setMode("ace/mode/yaml");
    editor.setValue(content);
    editor.clearSelection();
    editor.setOptions({
        fontSize: "12px",
        showPrintMargin: false,
        wrap: true
    });
}

function createConfigSourcePanel(state, validatorInfo, canSwitch) {
    const profile = state.profile || {};
    const helper = '/opt/clash/bin/asclash-config-save';
    const feedback = E('p', { role: 'status' });
    const fields = {};
    const rows = [
        ['url', _('Configuration source URL'), 'password', 'https://…'],
        ['hours', _('Update interval in hours (0 for manual)'), 'number', '0'],
        ['core', _('Core override'), 'text', validatorInfo.installedName || _('Unknown')],
        ['version', _('Core version override'), 'text', validatorInfo.installedVersion || _('Unknown')],
        ['hwid', _('Custom HWID'), 'password', _('Automatic')],
        ['userAgent', _('User-Agent'), 'text', 'ASClash/{version} ({core})'],
        ['deviceOS', _('Device OS'), 'text', 'OpenWrt'],
        ['osVersion', _('OS version'), 'text', _('Automatic')],
        ['model', _('Device model'), 'text', _('Automatic')]
    ].map(([key, title, type, placeholder]) => {
        const field = fields[key] = E('input', {
            type, id: 'asclash-source-' + key, value: profile[key] ?? '',
            placeholder, autocomplete: 'off', class: 'cbi-input-text',
            ...(key === 'hours' ? { min: 0, max: 168, step: 1 } : {})
        });
        return E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;margin:8px 0;align-items:center;' }, [
            E('label', { for: field.id, style: 'min-width:225px;' }, title), field
        ]);
    });
    const hwid = E('input', { type: 'checkbox' });
    hwid.checked = !!profile.sendHWID;
    const providerHwid = E('input', { type: 'checkbox' });
    providerHwid.checked = !!profile.providerHWID;
    let busy = false;
    const buttons = [];
    const run = action => async () => {
        if (busy || (action !== 'check' && !canSwitch())) return;
        busy = true;
        buttons.forEach(button => { button.disabled = true; });
        feedback.textContent = _('Checking...');
        let stage;
        try {
            const token = Date.now() + '-' + Math.random().toString(36).slice(2);
            const args = ['source', 'start', token, action];
            if (action !== 'manual') {
                const values = Object.fromEntries(Object.entries(fields).map(([key, field]) => [key, field.value.trim()]));
                values.hours = Number(values.hours || 0);
                if (!Number.isInteger(values.hours)) throw new Error(_('Invalid update interval'));
                values.sendHWID = hwid.checked;
                values.providerHWID = providerHwid.checked;
                stage = '/opt/clash/settings.tmp-source-' + token;
                await view_asclash_utils.writeFile(stage, JSON.stringify(values));
                args.push(stage);
            }
            let result;
            try {
                result = await fs.exec(helper, args);
            } catch (_error) {
                // A dropped LuCI connection does not tell us whether the worker started.
            }
            if (result && result.code !== 0)
                throw new Error(String(result.stderr || '').trim() || _('Configuration source operation failed'));
            stage = null;
            let done = false;
            for (let attempt = 0; attempt < 90; attempt++) {
                const status = await L.resolveDefault(fs.read('/tmp/asclash-config-source.status'), '');
                const [job, outcome] = status.trim().split('|');
                if (job === token && outcome !== 'queued') {
                    if (outcome !== 'done') throw new Error(outcome || _('Configuration source operation failed'));
                    done = true;
                    break;
                }
                await new Promise(resolve => setTimeout(resolve, 1000));
            }
            if (!done) throw new Error(_('Configuration source result is unknown. Reload the page to check.'));
            if (action !== 'check') {
                window.location.reload();
                return;
            }
            feedback.textContent = _('Source configuration passed validation.');
        } catch (e) {
            feedback.textContent = e.message || String(e);
        } finally {
            if (stage) await view_asclash_utils.discardStagedConfig(stage);
            busy = false;
            buttons.forEach(button => { button.disabled = false; });
        }
    };
    buttons.push(E('button', { type: 'button', class: 'btn', click: run('check') }, _('Check source')));
    buttons.push(E('button', { type: 'button', class: 'btn', click: run('remote') }, _('Apply source configuration')));
    if (state.mode === 'remote')
        buttons.push(E('button', { type: 'button', class: 'btn', click: run('manual') }, _('Switch to manual configuration')));
    return E('details', { class: 'cbi-section', open: state.mode === 'remote' ? '' : null }, [
        E('summary', {}, _('Configuration source')),
        E('p', {}, state.mode === 'remote' ? _('Source configuration is active') : _('Manual configuration is active')),
        ...(state.updated ? [E('p', {}, _('Last successful source update: %s').format(new Date(state.updated * 1000).toLocaleString()))] : []),
        ...rows,
        E('label', {}, [hwid, ' ', _('Send HWID with source requests')]),
        E('div', {}, [E('label', {}, [providerHwid, ' ', _('Add HWID to HTTP providers without custom headers')])]),
        E('div', { style: 'display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;' }, buttons),
        feedback
    ]);
}

return view.extend({
    load: function() {
        return Promise.all([
            L.resolveDefault(fs.read('/opt/clash/config.yaml'), ''),
            fs.exec('/opt/clash/bin/asclash-config-save', ['source', 'status']).then(result => {
                if (result.code !== 0) throw new Error('Could not load configuration source state');
                return JSON.parse(result.stdout);
            })
        ]);
    },
    render: async function([config, sourceState]) {
        const remoteActive = sourceState.mode === 'remote';
        let editorBaseConfig = config;
        const editStatus = E('span', { role: 'status', class: 'cbi-section-descr' });
        const updateEditStatus = () => {
            editStatus.textContent = editor.getValue().trim() !== editorBaseConfig.trim() ? _('Unsaved changes') : '';
        };
        const running = await getServiceStatus();
        const validatorInfo = await getConfigValidatorInfo();
        const validatorNoticeContent = [
            E('div', {}, [
                E('strong', {}, _('Validator core') + ': '),
                validatorInfo.detected
                    ? `${validatorInfo.installedName}${validatorInfo.installedVersion ? ' ' + validatorInfo.installedVersion : ''}`
                    : _('Unknown')
            ]),
            E('div', { 'style': 'margin-top: 3px;' }, [
                E('strong', {}, _('Source for the next download') + ': '),
                validatorInfo.selectedRepo
            ]),
        ];
        if (validatorInfo.sourceMismatch) {
            validatorNoticeContent.push(E('div', { 'style': 'margin-top: 4px; color: #b07800; font-weight: 600;' },
                _('Installed core differs from the selected update source. Configuration validation uses the installed core.')
            ));
        }
        const validatorNotice = E('div', {
            'class': 'cbi-section-descr',
            'style': 'margin: 8px 0 14px; padding: 9px 12px; border-left: 3px solid ' + (validatorInfo.sourceMismatch ? '#e0a800' : '#1684d6') + '; background: rgba(127,127,127,0.08);'
        }, validatorNoticeContent);

        const validateAndStageConfig = async function(scope) {
            if (remoteActive) return null;
            const value = editor.getValue().trim() + '\n';
            let previousConfig, previousRevision;
            try {
                previousRevision = (await view_asclash_utils.configRevisions()).config;
                previousConfig = await fs.read('/opt/clash/config.yaml');
                if (previousConfig !== editorBaseConfig)
                    throw new Error(_('The configuration changed after this page was opened. Reload the page before saving.'));
            } catch (e) {
                throw new Error(_('Unable to save contents: %s').format('reading current config: ' + (e.message || String(e))));
            }

            const staged = await view_asclash_utils.stageValidatedConfig(value, scope);
            if (!staged.ok) {
                ui.addNotification(null, E('div', {}, [
                    E('p', _('Configuration test failed — service not reloaded. Please fix the errors below:')),
                    E('pre', {
                        'style': 'margin: 6px 0 0; padding: 0 0 0 10px; font-size: 11px; line-height: 1.45; font-family: monospace; white-space: pre-wrap; word-break: break-word; max-height: 280px; overflow: auto; background: none; border: 0; border-left: 2px solid rgba(0,0,0,0.18);'
                    }, staged.detail || _('unknown error'))
                ]), 'error');
                return null;
            }

            return { value, previousConfig, previousRevision, stagedPath: staged.path };
        };

        const saveAndRestartCore = async function() {
            if (configApplyInProgress) return;
            configApplyInProgress = true;
            configApplyButtons.forEach(button => { if (button) button.disabled = true; });
            let phase = 'staging and validating configuration';
            let stagedConfig = null;
            try {
                stagedConfig = await validateAndStageConfig('full');
                if (stagedConfig === null) return;

                phase = 'reading firewall-list progress';
                const progressBefore = await view_asclash_utils.getListProgress();

                phase = 'committing configuration';
                await view_asclash_utils.commitStagedConfig(stagedConfig.stagedPath, stagedConfig.previousRevision);
                editorBaseConfig = stagedConfig.value;
                updateEditStatus();
                ui.addNotification(null, E('p', _('Configuration saved successfully.')), 'info');
                phase = 'dispatching service reload';
                await view_asclash_utils.execDetached('/etc/init.d/clash reload');

                ui.addNotification(null, E('p', _('Clash is restarting. Firewall lists are reused when the policy matches, or rebuilt when needed.')), 'info');
                watchListProgress(progressBefore);

                const [serviceRunning, progress] = await Promise.all([
                    view_asclash_utils.waitForServiceStatus(getServiceStatus, true),
                    view_asclash_utils.waitForListProgress(progressBefore, 90000)
                ]);
                if (serviceRunning && progress && progress.phase === 'applied') {
                    ui.addNotification(null, E('p', _('Service reloaded successfully.')), 'info');
                    if (startStopButton) startStopButton.textContent = _('Stop Service');
                } else if (!serviceRunning) {
                    notifyRestartPending();
                } else {
                    ui.addNotification(null, E('p', _('The service restarted, but list application could not be confirmed yet. Check Diagnostics and the system log.')), 'warning');
                }
            } catch(e) {
                if (stagedConfig && stagedConfig.stagedPath)
                    await view_asclash_utils.discardStagedConfig(stagedConfig.stagedPath);
                ui.addNotification(null, E('p', _('Unable to save contents: %s').format(phase + ': ' + (e.message || String(e)))), 'error');
            } finally {
                configApplyInProgress = false;
                configApplyButtons.forEach(button => { if (button) button.disabled = false; });
            }
        };

        const saveAndReloadConfig = async function() {
            if (configApplyInProgress) return;
            configApplyInProgress = true;
            configApplyButtons.forEach(button => { if (button) button.disabled = true; });
            let phase = 'checking service status';
            let staged = null;
            const notifyUnknownReload = () => ui.addNotification(null, E('p',
                _('Could not confirm the reload outcome. The new config remains saved. Restart Clash to synchronize the running core.')), 'warning');
            try {
                if (!(await getServiceStatus())) {
                    ui.addNotification(null, E('p',
                        _('Service is not running — config reload requires a running Mihomo instance. Use "Save & Restart core" instead.')
                    ), 'warning');
                    return;
                }

                staged = await validateAndStageConfig();
                if (staged === null) return;
                phase = 'committing configuration';
                const newRevision = await view_asclash_utils.commitStagedConfig(staged.stagedPath, staged.previousRevision);
                editorBaseConfig = staged.value;
                updateEditStatus();

                // The helper reads the secret from config.yaml into a mode-600
                // tmpfs curl config and refuses non-loopback controller addresses.
                phase = 'reloading config through Mihomo API';
                let res;
                try {
                    res = await fs.exec('/opt/clash/bin/asclash-reload', [newRevision]);
                } catch (_e) {
                    notifyUnknownReload();
                    return;
                }
                const responseLines = String(res.stdout || '').split(/\r?\n/);
                const httpCode = (responseLines.pop() || '').trim();
                const responseBody = responseLines.join('\n').trim();

                if (res.code === 12) {
                    ui.addNotification(null, E('p', _('Settings or configuration changed. Reload the page and retry.')), 'warning');
                    return;
                }
                const reloadAcceptedByHttp = httpCode === '204' || httpCode === '200';
                const reloadRejected = /^4\d\d$/.test(httpCode) ||
                    (!httpCode && [1, 2, 3, 4, 5].includes(res.code));
                if (!reloadAcceptedByHttp && !reloadRejected) {
                    notifyUnknownReload();
                    return;
                }

                if (!reloadAcceptedByHttp) {
                    let rollbackMessage = '';
                    try {
                        await view_asclash_utils.writeConfigFileChecked('/opt/clash/config.yaml', staged.previousConfig, newRevision);
                        editorBaseConfig = staged.previousConfig;
                        updateEditStatus();
                        rollbackMessage = _('The previous configuration was restored on disk.');
                    } catch (rollbackError) {
                        rollbackMessage = _('The previous configuration could not be restored: %s').format(rollbackError.message || String(rollbackError));
                    }
                    let detail = [res.stderr, responseBody].filter(Boolean).join('\n').trim();
                    if (res.code === 4)
                        detail += ' ' + _('The API controller must use a loopback address for safe local reload.');
                    else if (res.code === 5)
                        detail += ' ' + _('The configured API secret contains unsupported line breaks.');
                    else if (res.code === 10 && /Protocol\s+"?https"?\s+not\s+supported/i.test(detail))
                        detail += ' ' + _('(Hint: the system curl has no HTTPS support. Install curl-ssl.)');
                    ui.addNotification(null, E('p',
                        _('Config reload failed (HTTP %s). %s %s Try "Save & Restart core" for a full restart.')
                        .format(httpCode || 'n/a', detail, rollbackMessage)
                    ), 'error');
                    return;
                }
                ui.addNotification(null, E('p', _('Configuration saved successfully.')), 'info');

                const progressBefore = await view_asclash_utils.getListProgress();
                try {
                    await view_asclash_utils.execDetached('/opt/clash/bin/clash-rules update');
                    ui.addNotification(null, E('p', _('Config reloaded; checking and updating generated firewall lists…')), 'info');
                    watchListProgress(progressBefore);
                } catch (err) {
                    ui.addNotification(null, E('p',
                        _('Config reloaded, but updating subscription IP cache failed: %s').format((err && err.message) || String(err))
                    ), 'warning');
                }

                ui.addNotification(null, E('p',
                    _('Config reloaded via Mihomo API — active connections preserved.')
                ), 'info');

                await view_asclash_utils.waitForServiceStatus(
                    getServiceStatus, true, 5000
                );
            } catch(e) {
                if (staged && staged.stagedPath)
                    await view_asclash_utils.discardStagedConfig(staged.stagedPath);
                ui.addNotification(null, E('p',
                    _('Config reload error: %s. Try "Save & Restart core" for a full restart.').format(phase + ': ' + (e.message || String(e)))
                ), 'error');
            } finally {
                configApplyInProgress = false;
                configApplyButtons.forEach(button => { if (button) button.disabled = false; });
            }
        };

        configApplyButtons[0] = E('button', {
            type: 'button',
            class: 'btn',
            click: saveAndReloadConfig,
            title: _('Reloads YAML via the Mihomo API and then checks the generated firewall lists. Use Save & Restart core for changes to listeners, TUN, Fake-IP filter mode or the interception mode.')
        }, _('Save & Reload config'));
        configApplyButtons[1] = E('button', {
            type: 'button',
            class: 'btn',
            click: saveAndRestartCore,
            title: _('Restarts Mihomo and reconciles the firewall policy. Active connections must reconnect.')
        }, _('Save & Restart core'));

        const faq = view_asclash_utils.createFaq('asclash-config-faq',
            E('p', { style: 'margin:0;' }, _('Both actions validate the YAML with the installed core before saving. Reloading uses the Mihomo API and keeps active connections. Restart the core after changing listeners, TUN or the interception mode; active connections will reconnect.')));
        const view = E([
            E('div', {
                'style': 'margin: 0 0 8px; display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px;'
            }, [
                E('h2', { 'style': 'margin:0;' }, _('Clash Configuration')),
                E('div', {
                    'style': 'margin-left:auto;display:flex;justify-content:flex-end;align-items:center;flex-wrap:wrap;column-gap:8px;row-gap:6px;'
                }, [
                    E('button', {
                        'class': 'btn',
                        'click': openDashboard,
                        'style': 'margin:0 8px 0 0;'
                    }, _('Open Dashboard')),
                    (restartButton = E('button', {
                        'class': 'btn',
                        'click': restartService,
                        'style': 'margin:0 8px 0 0;'
                    }, _('Restart Service'))),
                    (startStopButton = E('button', {
                        'class': 'btn',
                        'click': toggleService,
                        'style': 'margin:0;'
                    }, running ? _('Stop Service') : _('Start Service'))),
                    faq.button
                ])
            ]),
            faq.panel,
            createConfigSourcePanel(sourceState, validatorInfo, () => {
                if (configApplyInProgress) return false;
                if (remoteActive || editor.getValue().trim() === editorBaseConfig.trim()) return true;
                ui.addNotification(null, E('p', _('Save manual changes before switching configuration source.')), 'warning');
                return false;
            }),
            E('section', { class: 'cbi-section', hidden: remoteActive ? '' : null, style: 'min-width:0;padding:10px;border:1px solid rgba(127,127,127,.35);border-radius:6px;' }, [
                validatorNotice,
                E('div', { id: 'editor', style: 'width:100%;height:clamp(280px,62vh,900px);' }),
                E('div', { style: 'display:flex;align-items:center;justify-content:center;flex-wrap:wrap;gap:8px;margin-top:10px;' }, [
                    ...configApplyButtons
                ]),
                E('div', { style: 'margin-top:4px;text-align:center;' }, [editStatus])
            ]),
            view_asclash_utils.createVersionFooter()
        ]);

        if (!remoteActive)
            initializeAceEditor(config).then(() => editor.session.on('change', updateEditStatus));

        return view;
    },
    handleSave: null,
    handleSaveApply: null,
    handleReset: null
});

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
    const line = yaml.match(new RegExp(`^${escapedKey}[\\t ]*:[\\t ]*([^\\r\\n]*)`, 'm'));
    if (!line) return null;
    const value = line[1];
    const single = /^'((?:[^']|'')*)'[\t ]*(?:#.*)?$/.exec(value);
    if (single) return single[1].replace(/''/g, "'");
    const double = /^("(?:[^"\\]|\\.)*")[\t ]*(?:#.*)?$/.exec(value);
    if (double) {
        try { return JSON.parse(double[1]); } catch (_error) { return null; }
    }
    return value.replace(/(?:^|[\t ])#.*$/, '').trim();
}

function dashboardUrl(config, routerHost, launchUrl, managedDirectory) {
    if (launchUrl && !managedDirectory) {
        const url = new URL(launchUrl);
        if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password)
            throw new Error(_('The dashboard launch URL must use HTTP or HTTPS.'));
        return url.href;
    }

    if (!parseYamlValue(config, 'external-ui'))
        throw new Error(_('The dashboard is disabled in the active configuration.'));

    const listeners = [
        ['https:', parseYamlValue(config, 'external-controller-tls')],
        ['http:', parseYamlValue(config, 'external-controller')]
    ];
    for (const [scheme, address] of listeners) {
        if (!address) continue;
        const match = /^(\[[^\]]+\]|[^:]*):(\d+)$/.exec(address);
        if (!match || Number(match[2]) < 1 || Number(match[2]) > 65535) continue;
        const host = ['', '0.0.0.0', '[::]'].includes(match[1]) ? routerHost : match[1];
        const url = new URL(scheme + '//' + host + ':' + match[2] + '/ui/');
        if (/^(?:localhost\.?|127\.|\[::1\]|\[::ffff:7f[0-9a-f]{2}:)/i.test(url.hostname)) continue;
        // Mihomo mounts external-ui at /ui/. external-ui-name selects a directory on disk.
        if (managedDirectory) {
            url.pathname += managedDirectory + '/';
            url.hash = '/proxies?managedBy=asclash';
        }
        return url.href;
    }
    throw new Error(_('The active controller has no browser-accessible HTTP or HTTPS listener.'));
}

const DASHBOARD_LAUNCH_URL = '/opt/clash/.luci-dashboard-url';

async function dashboardAction(action) {
    const result = await fs.exec('/opt/clash/bin/asclash-dashboard', [action]);
    if (result.code !== 0)
        throw new Error((result.stderr || '').trim() || _('Dashboard operation failed.'));
    const directory = (result.stdout || '').trim();
    return /^asclash-zashboard-v\d+\.\d+\.\d+$/.test(directory) ? directory : '';
}

function configureDashboard() {
    const input = E('input', { type: 'url', class: 'cbi-input-text', autocomplete: 'off', style: 'width:100%;' });
    const status = E('p', { role: 'status' });
    function action(label, operation) {
        return E('button', { type: 'button', class: 'btn', disabled: '', click: async () => {
            save.disabled = fork.disabled = true;
            status.textContent = _('Updating dashboard selection…');
            try {
                await operation();
                ui.hideModal();
            } catch (error) {
                status.textContent = error.message;
            } finally {
                save.disabled = fork.disabled = false;
            }
        } }, label);
    }

    const save = action(_('Use core dashboard or custom URL'), async () => {
        const value = input.value.trim();
        if (value) dashboardUrl('', '', value);
        await fs.write(DASHBOARD_LAUNCH_URL, value + '\n', 0o600);
        await dashboardAction('default');
    });
    const fork = action(_('Use Desonator Zashboard'), async () => {
        const config = await fs.read('/opt/clash/config.yaml');
        dashboardUrl(config, window.location.hostname);
        await dashboardAction('fork');
    });

    ui.showModal(_('Dashboard settings'), [
        E('p', {}, _('Leave the launch URL empty to open the dashboard served by the active core. This setting does not change the dashboard archive URL.')),
        E('label', {}, [E('span', {}, _('Dashboard launch URL')), input]),
        E('p', {}, _('Selecting Desonator Zashboard installs the verified release next to the current dashboard.')),
        status,
        E('div', { class: 'right' }, [
            E('button', { type: 'button', class: 'btn', click: ui.hideModal }, _('Cancel')),
            ' ', save, ' ', fork
        ])
    ]);
    Promise.all([readDashboardLaunchUrl(), dashboardAction('status')]).then(([value, selected]) => {
        input.value = value;
        if (selected) status.textContent = _('Desonator Zashboard is selected.');
        save.disabled = fork.disabled = false;
    }).catch(error => { status.textContent = error.message; });
}

async function readDashboardLaunchUrl() {
    try {
        return (await fs.read(DASHBOARD_LAUNCH_URL)).trim();
    } catch (error) {
        if (error.name === 'NotFoundError') return '';
        throw error;
    }
}

const DASHBOARD_LAUNCH_PARAM = 'asclash-dashboard';

function dashboardLaunchPage(href) {
    const url = new URL(href);
    url.search = '';
    url.searchParams.set(DASHBOARD_LAUNCH_PARAM, '1');
    url.hash = '';
    return url.href;
}

async function openDashboard(status) {
    try {
        const [launchUrl, managedDirectory] = await Promise.all([
            readDashboardLaunchUrl(), dashboardAction('status').catch(() => '')
        ]);
        const config = launchUrl && !managedDirectory ? '' : await fs.read('/opt/clash/config.yaml');
        window.location.replace(dashboardUrl(config, window.location.hostname, launchUrl, managedDirectory));
    } catch (error) {
        status.textContent = _('Failed to open dashboard: %s').format(error.message);
        status.setAttribute('role', 'alert');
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

async function initializeAceEditor(content, readOnly) {
    await loadScript('/luci-static/resources/view/asclash/ace/ace.js');
    ace.config.set('basePath', '/luci-static/resources/view/asclash/ace/');
    editor = ace.edit("editor");
    editor.setTheme(view_asclash_utils.isLightTheme() ? 'ace/theme/textmate' : 'ace/theme/tomorrow_night_bright');
    editor.session.setMode("ace/mode/yaml");
    editor.setValue(content);
    editor.setReadOnly(readOnly);
    editor.clearSelection();
    editor.setOptions({
        fontSize: "12px",
        showPrintMargin: false,
        wrap: true
    });
}

function createSubscriptionProfileCard(cardStyle, urlEnabled) {
    const descriptionStyle = 'font-size:.9em;line-height:1.45;overflow-wrap:anywhere;';
    const helper = '/opt/clash/bin/asclash-config-save';
    const fields = {};
    let loaded = false;
    let busy = false;
    const summary = E('span', { class: 'cbi-section-descr', style: 'margin:0;font-size:.88em;font-weight:400;overflow-wrap:anywhere;' });
    let detected = {};
    const feedback = E('div', { role: 'status', style: descriptionStyle });
    const profileFields = rows => E('div', {
        style: 'min-width:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,210px),1fr));gap:10px 14px;'
    }, rows.map(([key, title, header]) => {
        const input = fields[key] = E('input', { id: 'subscription-profile-' + key,
            type: key === 'hwid' ? 'password' : 'text', class: 'cbi-input-text',
            autocomplete: 'off', disabled: '', style: 'width:100%;box-sizing:border-box;' });
        return E('div', { style: 'min-width:0;' }, [
            E('label', { for: input.id, style: 'display:block;margin-bottom:4px;' }, header ? [
                title + ' ', E('span', { class: 'cbi-section-descr', style: 'margin:0;font-size:.9em;white-space:nowrap;' }, '(' + header + ')')
            ] : title), input
        ]);
    }));
    const grid = profileFields([
        ['userAgent', _('User-Agent')],
        ['hwid', _('Custom HWID'), 'x-hwid'],
        ['deviceOS', _('Device OS'), 'x-device-os'],
        ['osVersion', _('OS version'), 'x-ver-os'],
        ['model', _('Device model'), 'x-device-model']
    ]);
    const advanced = E('details', {
        style: 'margin-top:12px;border:1px solid var(--border-color-medium,rgba(127,127,127,.35));border-radius:4px;'
    }, [
        E('summary', {
            style: 'cursor:pointer;padding:8px 10px;font-weight:600;background:rgba(127,127,127,.08);'
        }, _('Advanced profile parameters')),
        E('div', { style: 'padding:8px 10px 10px;border-top:1px solid var(--border-color-medium,rgba(127,127,127,.35));' }, [
            E('p', { class: 'cbi-section-descr', style: 'margin:0 0 8px;' },
                _('Overrides the values of {core} and {version} in the User-Agent or subscription URL. Blank fields use the installed core.')),
            profileFields([
                ['core', _('Core override')],
                ['version', _('Core version override')]
            ])
        ])
    ]);
    const send = fields.sendHWID = E('input', { type: 'checkbox', disabled: '' });
    const providers = fields.providerHWID = E('input', { type: 'checkbox', disabled: '' });
    const buttons = [];
    function fill(profile) {
        summary.textContent = [
            profile.userAgent || detected.userAgent || _('Automatic'),
            profile.model || detected.model || _('Automatic'),
            ...(urlEnabled ? [profile.sendHWID ? _('Source HWID on') : _('Source HWID off')] : [])
        ].join(' · ');
        for (const [key, element] of Object.entries(fields)) {
            if (element.type === 'checkbox') element.checked = Boolean(profile[key]);
            else element.value = profile[key] || '';
        }
    }
    function syncDisabled() {
        [...Object.values(fields), ...buttons].forEach(element => { element.disabled = busy || !loaded; });
    }
    async function save(reset) {
        if (busy || !loaded) return;
        busy = true;
        syncDisabled();
        const stage = '/opt/clash/settings.tmp-subscription-' + Date.now() + '-' + Math.random().toString(36).slice(2);
        try {
            const values = reset ? {} : Object.fromEntries(Object.entries(fields).map(([key, element]) =>
                [key, element.type === 'checkbox' ? element.checked : element.value.trim()]));
            await view_asclash_utils.writeFile(stage, JSON.stringify(values));
            let saveError;
            try {
                const reply = await fs.exec(helper, ['source', 'profile-save', stage]);
                if (reply.code != null && reply.code !== 0)
                    saveError = String(reply.stderr || '').trim();
            } catch (e) {
                saveError = e.message;
            }
            const result = await fs.exec(helper, ['source', 'profile']);
            const saved = JSON.parse(result.stdout).profile;
            const matches = Object.entries(fields).every(([key, element]) =>
                element.type === 'checkbox'
                    ? Boolean(saved[key]) === Boolean(values[key])
                    : (saved[key] || '') === (values[key] || ''));
            if (!matches)
                throw new Error(saveError || _('Configuration source operation failed'));
            fill(saved);
            feedback.textContent = _('Profile saved. It will be used the next time configuration is applied or downloaded.');
        } catch (e) {
            feedback.textContent = e.message || String(e);
        } finally {
            await view_asclash_utils.discardStagedConfig(stage);
            busy = false;
            syncDisabled();
        }
    }
    buttons.push(E('button', { type: 'button', class: 'btn', disabled: '', click: () => save(false) }, _('Save device profile')));
    buttons.push(E('button', { type: 'button', class: 'btn', disabled: '', click: () => save(true) }, _('Restore profile defaults')));
    fs.exec(helper, ['source', 'profile']).then(reply => {
        if (reply.code !== 0) throw new Error(_('Could not load subscription profile'));
        const { profile, automatic } = JSON.parse(reply.stdout);
        detected = automatic;
        fill(profile);
        for (const [key, element] of Object.entries(fields)) {
            if (element.type !== 'checkbox') element.placeholder = key === 'hwid' ? _('Automatic') : (automatic[key] || _('Automatic'));
        }
        loaded = true;
        syncDisabled();
    }).catch(e => { feedback.textContent = e.message || String(e); });

    const faq = view_asclash_utils.createFaq('asclash-subscription-faq', E('div', {}, [
        E('p', { style: 'margin:0 0 7px;' }, _("The device profile is shared by the URL downloader and eligible HTTP proxy providers in both configuration modes.")),
        E('p', { style: 'margin:0 0 7px;' }, _("For URL downloads, User-Agent is always sent. Enable Send HWID with source requests to also send x-hwid, x-device-os, x-ver-os and x-device-model. The provider toggle adds these headers to HTTP proxy providers without their own headers when the configuration is prepared.")),
        E('p', { style: 'margin:0 0 7px;' }, _("Blank fields use automatic values. In Advanced parameters, core and version substitute {core} and {version} in the User-Agent or URL. Remnawave does not receive separate core or version headers.")),
        E('p', { style: 'margin:0 0 7px;' }, _("Remnawave example: use mihomo/{version} as User-Agent, AX6S as the device model, and enable HWID for URL downloads. Put a rule matching the mihomo/ prefix and x-device-model = AX6S above the generic Mihomo rule, and select the AX6S template.")),
        E('p', { style: 'margin:0 0 7px;' }, _("If this same router is already registered through a proxy provider, you can keep its existing HWID when migrating it to the URL source. Remnawave v3 accepts 10–64 characters using Latin letters, digits, = and -. If the limit is reached, ask the subscription administrator to release the old registration or add a device slot.")),
        E('div', { style: 'display:flex;flex-wrap:wrap;gap:4px 12px;' }, [
            E('a', { href: 'https://docs.rw/features/hwid-device-limit/', target: '_blank', rel: 'noopener noreferrer' }, _('Remnawave HWID documentation')),
            E('a', { href: 'https://docs.rw/learn-en/routing-rules/', target: '_blank', rel: 'noopener noreferrer' }, _('Remnawave response rules'))
        ])
    ]));
    const marker = E('span', { 'aria-hidden': 'true' }, '▸');
    const body = E('div', { id: 'asclash-subscription-fields', style: 'margin-top:8px;' }, [
        grid,
        E('div', { style: 'display:grid;gap:6px;margin:10px 0;' + descriptionStyle }, [
            ...(urlEnabled ? [E('label', {}, [send, ' ', _('Send HWID with source requests')])] : []),
            E('label', {}, [providers, ' ', _('Add HWID to HTTP providers without custom headers')])
        ]),
        advanced,
        E('div', { style: 'display:flex;justify-content:center;flex-wrap:wrap;gap:8px;margin:10px 0 8px;' }, buttons),
        feedback
    ]);
    body.hidden = true;
    const toggle = E('button', {
        type: 'button', 'aria-controls': body.id, 'aria-expanded': 'false',
        style: 'display:flex;align-items:center;gap:6px;min-width:0;padding:2px 0;line-height:1.35;border:0;background:transparent;color:inherit;text-align:start;white-space:normal;cursor:pointer;',
        click: () => {
            body.hidden = !body.hidden;
            toggle.setAttribute('aria-expanded', String(!body.hidden));
            marker.textContent = body.hidden ? '▸' : '▾';
        }
    }, [
        marker,
        E('span', { style: 'display:flex;align-items:center;flex-wrap:wrap;gap:3px 8px;min-width:0;' }, [
            E('strong', {}, '🔑 ' + _('Subscription device profile')),
            E('span', { 'aria-hidden': 'true', style: 'flex:0 0 2px;height:1.05em;border-radius:2px;background:currentColor;opacity:.38;' }),
            summary
        ])
    ]);
    return E('section', { id: 'asclash-subscription-profile', style: cardStyle }, [
        E('div', { style: 'display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:8px;' }, [
            toggle, faq.button
        ]),
        faq.panel,
        body
    ]);
}

function createConfigSourcePanel(state, pickMode, readManual, hasRemoteDraft, canApply, manualSaved, remoteSaved, copyRemote, additionalLocalButtons, isPreviewActive, previewControls) {
    const profile = state.draft || state.profile || {};
    const light = view_asclash_utils.isLightTheme();
    const helper = '/opt/clash/bin/asclash-config-save';
    const downloadStatus = E('div', {
        role: 'status', hidden: '',
        style: 'box-sizing:border-box;padding:8px 10px;border-inline-start:4px solid;border-radius:4px;line-height:1.45;overflow-wrap:anywhere;'
    });
    const downloadStyles = {
        pending: ['rgba(127,127,127,.13)', 'inherit', '#888'],
        success: ['rgba(25,135,84,.16)', light ? '#145232' : '#9ee5bb', '#198754'],
        error: ['rgba(255,193,7,.13)', light ? '#856404' : '#fcd34d', '#ffc107']
    };
    function showDownloadStatus(tone) {
        const [background, color, accent] = downloadStyles[tone];
        downloadStatus.style.background = background;
        downloadStatus.style.color = color;
        downloadStatus.style.borderInlineStartColor = accent;
        downloadStatus.hidden = false;
    }
    const activationStatus = E('div', { role: 'status', hidden: '', class: 'asclash-apply-status' });
    const editorStatus = E('div', { role: 'status', hidden: '', class: 'asclash-apply-status' });
    const previewStatus = E('div', { hidden: '', class: 'asclash-apply-status asclash-preview-status', 'data-tone': 'warning' }, previewControls);
    function showEditorStatus(message, tone) {
        editorStatus.textContent = message;
        editorStatus.dataset.tone = tone;
        editorStatus.hidden = !message;
    }
    const fields = {};
    const rows = [
        ['url', _('Configuration source URL'), 'password', 'https://…'],
        ['hours', _('Update interval in hours'), 'number', '24'],
        ['dailyAt', _('Time on the router'), 'time', '']
    ].map(([key, title, type, placeholder]) => {
        const field = fields[key] = E('input', {
            type, id: 'asclash-source-' + key, value: profile[key] ?? '',
            placeholder, autocomplete: 'off', class: 'cbi-input-text',
            style: 'box-sizing:border-box;width:100%;min-width:0;',
            ...(key === 'hours' ? { min: 1, max: 168, step: 1 } : {})
        });
        return E('div', { style: 'display:grid;gap:4px;min-width:0;flex:' +
            (key === 'url' ? '1 1 16rem;' : key === 'hours' ? '0 1 15rem;' : '0 1 10rem;') }, [
            E('label', { for: field.id }, title), field
        ]);
    });
    const scheduleMode = E('select', { id: 'asclash-source-schedule', class: 'cbi-input-select', style: 'width:100%;min-width:0;' }, [
        E('option', { value: 'manual' }, _('Manual update')),
        E('option', { value: 'interval' }, _('At an interval')),
        E('option', { value: 'daily' }, _('Daily at router time'))
    ]);
    scheduleMode.value = profile.dailyAt ? 'daily' : Number(profile.hours) > 0 ? 'interval' : 'manual';
    if (!fields.hours.value || Number(fields.hours.value) === 0) fields.hours.value = '24';
    const openedAt = state.routerTime?.match(/^\d{4}-\d{2}-\d{2} (\d{2}:\d{2})(?: |$)/)?.[1];
    const routerClock = E('span', { class: 'cbi-section-descr', style: 'margin:0 0 6px;' },
        openedAt ? _('Time when this page opened: %s').format(openedAt) : '');
    function updateScheduleFields() {
        rows[1].style.display = scheduleMode.value === 'interval' ? 'grid' : 'none';
        rows[2].style.display = scheduleMode.value === 'daily' ? 'grid' : 'none';
        routerClock.style.display = scheduleMode.value === 'daily' && openedAt ? '' : 'none';
    }
    scheduleMode.addEventListener('change', updateScheduleFields);
    updateScheduleFields();
    const urlEnabled = state.urlEnabled === true || state.mode === 'remote';
    let mode = urlEnabled ? state.mode : 'manual';
    const modeButtons = [
        ['manual', _('Local configuration')],
        ['remote', _('Configuration from URL')]
    ].map(([value, label]) => E('button', { type: 'button', class: 'btn', click: () => {
        if (busy || mode === value) return;
        mode = value;
        showMode();
    } }, label));
    let busy = false;
    const run = action => async () => {
        if (busy || !canApply(action)) return;
        const feedback = action === 'remote-download' ? downloadStatus
            : (action === 'remote' || action === 'schedule' ? activationStatus : editorStatus);
        busy = true;
        updateControls();
        feedback.textContent = action === 'remote-download' ? _('Downloading and checking the URL configuration…')
            : action === 'schedule' ? _('Saving the update schedule…')
            : (action === 'manual-save' ? _('Checking and saving the local draft…')
                : _('Checking and applying the selected configuration…'));
        if (action === 'remote-download') showDownloadStatus('pending');
        else {
            feedback.dataset.tone = 'pending';
            feedback.hidden = false;
        }
        let stage, manualContent;
        try {
            const token = Date.now() + '-' + Math.random().toString(36).slice(2);
            const args = ['source', 'start', token, action];
            if (action === 'manual' || action === 'manual-save') {
                stage = '/opt/clash/settings.tmp-source-' + token;
                manualContent = readManual();
                await view_asclash_utils.writeFile(stage, manualContent);
                args.push(stage);
            } else {
                const values = Object.fromEntries(Object.entries(fields).map(([key, field]) => [key, field.value.trim()]));
                values.hours = scheduleMode.value === 'interval' ? Number(values.hours) : 0;
                values.dailyAt = scheduleMode.value === 'daily' ? values.dailyAt : '';
                if (scheduleMode.value === 'interval' && (!Number.isInteger(values.hours) || values.hours < 1 || values.hours > 168))
                    throw new Error(_('Invalid update interval'));
                if (scheduleMode.value === 'daily' && !/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/.test(values.dailyAt))
                    throw new Error(_('Enter a valid daily update time.'));
                stage = '/opt/clash/settings.tmp-source-' + token;
                await view_asclash_utils.writeFile(stage, JSON.stringify(values));
                args.push(stage);
            }
            let result;
            try {
                for (let attempt = 0; attempt < 3; attempt++) {
                    result = await fs.exec(helper, args);
                    if (result.code !== 75) break;
                    if (attempt < 2) await new Promise(resolve => setTimeout(resolve, 300));
                }
            } catch (_error) {
                // A dropped LuCI connection does not tell us whether the worker started.
            }
            if (result && result.code === 75)
                throw new Error(_('Another source configuration operation is running. Please wait and try again.'));
            // rpcd can return the launch acknowledgement alongside a nonzero exit.
            // Once acknowledged, only this job's status file determines its outcome.
            const acknowledged = String(result?.stdout || '').trim() === 'started';
            if (!acknowledged && result?.code != null && result.code !== 0)
                throw new Error(String(result.stderr || result.stdout || '').trim() || _('Could not start the configuration source worker (exit %s).').format(result.code));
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
            if (action === 'manual' || action === 'remote') {
                feedback.dataset.tone = 'success';
                feedback.textContent = _('Configuration applied. Refreshing status…');
                window.location.reload();
                return;
            }
            if (action === 'manual-save') manualSaved(manualContent);
            if (action === 'remote-download') await remoteSaved();
            feedback.textContent = action === 'remote-download' ? _('Configuration downloaded and validated. The preview is ready to review.')
                : action === 'schedule' ? _('Update schedule saved.')
                : _('Configuration saved. The running service has not changed.');
            if (action === 'remote-download') showDownloadStatus('success');
            else feedback.dataset.tone = 'success';
        } catch (e) {
            const detail = e.message || String(e);
            const http = /^source HTTP (\d+)$/.exec(detail);
            feedback.textContent = http ? _('The subscription server returned HTTP %s.').format(http[1])
                : {
                    'source apply failed; previous configuration restored': _('Application failed. The previous configuration was restored.'),
                    'source request timed out': _('The subscription server did not respond in time.'),
                    'source request failed': _('Could not connect to the subscription server.'),
                    'source rejected by core or firewall validation': _('The YAML did not pass core or firewall validation.'),
                    'invalid HTTPS source': _('Enter a valid HTTPS subscription URL.'),
                    'configuration URL downloads are disabled': _('URL configuration downloads are disabled.'),
                    'activate this URL before saving its schedule': _('Activate this URL before saving its schedule.'),
                    'could not update the schedule; previous schedule restored': _('Could not update the schedule. The previous schedule was restored.'),
                    'configuration is active; could not update its schedule': _('The configuration is active, but its schedule could not be updated.'),
                    'download the URL configuration before activating it': _('Download the configuration from this URL before activating it.')
                }[detail] || detail;
            if (action === 'remote-download') showDownloadStatus('error');
            else feedback.dataset.tone = 'warning';
        } finally {
            if (stage) await view_asclash_utils.discardStagedConfig(stage);
            busy = false;
            updateControls();
        }
    };
    const download = E('button', { type: 'button', class: 'btn', click: run('remote-download') }, _('Download from URL'));
    const save = E('button', { type: 'button', class: 'btn', click: run('manual-save') }, _('Save local draft'));
    const activateLocal = E('button', { type: 'button', class: 'btn', click: run('manual') }, _('Make configuration active'));
    const activateRemote = E('button', { type: 'button', class: 'btn', click: run('remote') }, _('Make configuration active'));
    const saveSchedule = E('button', { type: 'button', class: 'btn', click: run('schedule') }, _('Save update schedule'));
    const copy = E('button', { type: 'button', class: 'btn', click: () => {
        if (busy || !copyRemote(fields.url.value.trim())) return;
        mode = 'manual';
        showMode();
        showEditorStatus(_('YAML copied to the local editor. Save or activate it after editing.'), 'success');
    } }, _('Copy to local editor'));

    function updateControls() {
        const preview = isPreviewActive();
        additionalLocalButtons.forEach(button => { button.disabled = busy || configApplyInProgress || preview; });
        previewStatus.hidden = !preview;
        const remote = mode === 'remote';
        const url = fields.url.value.trim();
        const ready = !remote || hasRemoteDraft(url);
        modeButtons.forEach(button => { button.disabled = busy || configApplyInProgress; });
        Object.values(fields).forEach(field => { field.disabled = busy; });
        download.classList.toggle('cbi-button-action', remote && !ready);
        activateRemote.classList.toggle('cbi-button-action', remote && ready);
        activateLocal.classList.toggle('cbi-button-action', additionalLocalButtons.length === 0);
        additionalLocalButtons[0]?.classList.add('cbi-button-action');
        download.disabled = busy || !url;
        scheduleMode.disabled = busy;
        saveSchedule.style.display = state.mode === 'remote' ? '' : 'none';
        saveSchedule.disabled = busy || !url || state.profile?.url !== url;
        save.disabled = busy || configApplyInProgress || preview || !ready;
        activateLocal.disabled = busy || configApplyInProgress || preview;
        activateRemote.disabled = busy || !ready;
        copy.disabled = busy || (!ready && !(state.mode === 'remote' && state.profile?.url === url));
    }
    function updateVisibility() {
        const remote = mode === 'remote';
        remoteFields.style.display = urlEnabled && remote ? 'grid' : 'none';
        modeButtons.forEach((button, index) => {
            const selected = index === (remote ? 1 : 0);
            button.setAttribute('aria-pressed', String(selected));
            button.style.fontWeight = selected ? '700' : '';
            button.style.borderBottom = selected ? '2px solid currentColor' : '';
        });
        remoteActions.style.display = urlEnabled && remote ? '' : 'none';
        localActions.style.display = remote ? 'none' : '';
    }
    function showMode() {
        updateVisibility();
        pickMode(mode);
        updateControls();
    }
    const sourceRowStyle = 'display:flex;flex-wrap:wrap;gap:8px 12px;align-items:flex-end;min-width:0;';
    const remoteFields = E('div', { style: 'gap:10px;margin-top:8px;min-width:0;' }, [
        E('div', { style: sourceRowStyle }, [rows[0], download]),
        downloadStatus,
        E('div', { style: 'display:grid;gap:6px;min-width:0;padding-top:10px;border-top:1px solid rgba(127,127,127,.3);' }, [
            E('div', { style: sourceRowStyle }, [
                E('div', { style: 'display:grid;gap:4px;min-width:0;flex:0 1 17rem;' }, [
                    E('label', { for: scheduleMode.id }, _('Update schedule')), scheduleMode
                ]),
                ...rows.slice(1),
                routerClock,
                saveSchedule
            ])
        ])
    ]);
    const remoteActions = E('div', { style: 'text-align:center;' }, [
        E('div', { style: 'display:flex;justify-content:center;gap:8px;flex-wrap:wrap;' }, [copy, activateRemote]),
        activationStatus
    ]);
    const localActions = E('div', { style: 'text-align:center;' }, [
        E('div', { style: 'display:flex;justify-content:center;gap:8px;flex-wrap:wrap;' }, [...(urlEnabled && additionalLocalButtons.length === 0 ? [save, activateLocal] : additionalLocalButtons)]),
        previewStatus, editorStatus
    ]);
    fields.url.addEventListener('input', updateControls);
    updateVisibility();
    updateControls();
    const faq = view_asclash_utils.createFaq('asclash-source-faq', E('div', {}, urlEnabled ? [
        E('p', { style: 'margin:0 0 7px;' }, _("The active source is shown in the header. Selecting Local or From URL changes the editor view. Only Make active switches the running configuration.")),
        E('p', { style: 'margin:0 0 7px;' }, _("Download from URL fetches and validates a fresh YAML without applying it. The preview is read-only. Copy it to the local editor if you want to make changes.")),
        E('p', { style: 'margin:0 0 7px;' }, _("Save draft keeps local changes for later. Make active validates and applies the selected configuration and restarts Clash if it is running. If application fails, ASClash restores the previous YAML.")),
        E('p', { style: 'margin:0 0 7px;' }, _("Scheduled updates run only while the URL source is active. Manual mode removes its cron job. Daily mode uses the router time and catches up after the scheduled time if the router was offline.")),
    ] : [
        E('p', { style: 'margin:0;' }, _('Save and reload to apply rule changes without restarting Clash. For changes to listeners, TUN or interception, save and restart the core.'))
    ]));
    const remoteActive = state.mode === 'remote';
    const activeMode = remoteActive ? _('Source configuration is active') : _('Manual configuration is active');
    const badgeColors = remoteActive
        ? (light ? 'background:#f4dfea;color:#61344b;' : 'background:#59354a;color:#ffe0ef;')
        : (light ? 'background:#e9edf8;color:#354469;border:1px solid #a5b1d1;'
            : 'background:#2c354e;color:#e3eaff;border:1px solid #627298;');
    const cardStyle = 'box-sizing:border-box;min-width:0;margin:10px 0;padding:10px 12px;border:1px solid rgba(127,127,127,.35);border-radius:6px;background:' +
        (light ? '#f9f9f9' : 'rgba(255,255,255,.05)') + ';';

    const attempt = state.lastAttempt;
    const attemptMessages = {
        checking: _('Checking the URL source…'),
        unchanged: _('Configuration is unchanged.'),
        updated: _('New configuration saved.'),
        'download-failed': _('Could not download the configuration from the URL source.'),
        'validation-failed': _('The downloaded configuration failed validation.'),
        failed: _('Could not finish the scheduled configuration update. Check the system log.')
    };
    const attemptTone = attempt?.result === 'checking' ? 'pending'
        : ['unchanged', 'updated'].includes(attempt?.result) ? 'success' : 'warning';
    const body = E('div', { id: 'asclash-source-fields' }, [
        ...(remoteActive && state.updated ? [E('p', { class: 'cbi-section-descr', style: 'margin:6px 0;' },
            _('Last successful URL check or activation: %s').format(new Date(state.updated * 1000).toLocaleString()))] : []),
        ...(remoteActive && attempt && attemptMessages[attempt.result] ? [E('div', {
            role: 'status', class: 'asclash-apply-status', 'data-tone': attemptTone
        }, [
            E('strong', {}, _('Last scheduled check: %s').format(new Date(attempt.started * 1000).toLocaleString())),
            E('div', {}, attemptMessages[attempt.result])
        ])] : []),
        ...(urlEnabled ? [E('div', { role: 'group', 'aria-label': _('Configuration to edit'),
            style: 'display:flex;flex-wrap:wrap;gap:8px;margin-top:8px;' }, modeButtons)] : []),
        remoteFields,
        ...(state.profileVisible !== false ? [createSubscriptionProfileCard(cardStyle + 'margin:12px 0 0;', urlEnabled)] : [])
    ]);
    body.hidden = !urlEnabled;
    const sourceMarker = E('span', { 'aria-hidden': 'true' }, urlEnabled ? '▾' : '▸');
    const toggle = E('button', {
        type: 'button', 'aria-controls': body.id, 'aria-expanded': String(urlEnabled),
        style: 'display:flex;flex-wrap:wrap;align-items:center;min-width:0;gap:6px 10px;padding:2px 0;border:0;background:transparent;color:inherit;text-align:start;white-space:normal;cursor:pointer;',
        click: () => {
            body.hidden = !body.hidden;
            toggle.setAttribute('aria-expanded', String(!body.hidden));
            sourceMarker.textContent = body.hidden ? '▸' : '▾';
        }
    }, [
        sourceMarker,
        E('strong', { style: 'font-size:1.1rem;line-height:1.35;font-weight:600;' }, _('Configuration source')),
        E('span', { 'aria-hidden': 'true', style: 'width:2px;height:1.15em;border-radius:2px;background:currentColor;opacity:.38;' }),
        E('strong', { style: 'padding:3px 8px;border-radius:4px;' + badgeColors }, activeMode)
    ]);
    const heading = urlEnabled || state.profileVisible !== false ? toggle
        : E('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;gap:6px 10px;' }, Array.from(toggle.children).slice(1));
    const source = E('section', { class: 'cbi-section', style: cardStyle }, [
        E('div', { style: 'display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:8px;' }, [heading, faq.button]),
        faq.panel,
        body
    ]);
    const actions = E('div', { style: 'margin:10px 0;' }, [remoteActions, localActions]);
    return { source, actions, updateControls, showEditorStatus };
}

function compareFakeIPEntries(current, proposed) {
    // Match duplicate entries by occurrence and compare the order of common rows.
    function indexEntries(entries) {
        const counts = new Map();
        return new Map(entries.map(entry => {
            const count = (counts.get(entry) || 0) + 1;
            counts.set(entry, count);
            return [JSON.stringify([entry, count]), entry];
        }));
    }
    const before = indexEntries(current);
    const after = indexEntries(proposed);
    const commonBefore = [...before.keys()].filter(key => after.has(key));
    const commonAfter = [...after.keys()].filter(key => before.has(key));
    return {
        added: [...after].filter(([key]) => !before.has(key)).map(([, entry]) => entry),
        removed: [...before].filter(([key]) => !after.has(key)).map(([, entry]) => entry),
        reordered: commonAfter.filter((key, index) => key !== commonBefore[index]).map(key => after.get(key))
    };
}

function replaceFakeIPPreviewFields(yaml, report) {
    const newline = yaml.includes('\r\n') ? '\r\n' : '\n';
    const lines = yaml.split(/\r?\n/);
    const dns = lines.findIndex(line => /^dns:\s*(?:#.*)?$/.test(line));
    if (dns < 0) return null;
    const significant = line => line.trim() && !line.trimStart().startsWith('#');
    let end = dns + 1;
    while (end < lines.length && (!significant(lines[end]) || /^ /.test(lines[end]))) end++;
    const first = lines.slice(dns + 1, end).find(significant);
    if (first?.trimStart().startsWith('-')) return null;
    const indent = first?.match(/^ +/)?.[0] || '  ';
    const fields = [];
    const keyPattern = /^(fake-ip-filter-mode|fake-ip-filter)\s*:/;
    for (let i = dns + 1; i < end; i++) {
        const line = lines[i];
        if (!line.startsWith(indent) || line[indent.length] === ' ') continue;
        const field = line.slice(indent.length);
        if (/^(?:<<\s*:|['"](?:fake-ip-filter(?:-mode)?|<<)['"]\s*:)/.test(field)) return null;
        if (keyPattern.test(field)) fields.push(i);
    }
    const keys = fields.map(i => lines[i].slice(indent.length).match(keyPattern)[1]);
    if (new Set(keys).size !== keys.length) return null;

    const begin = indent + '# ASCLASH:FAKE-IP-FILTER-BEGIN (generated by ASClash)';
    const finish = indent + '# ASCLASH:FAKE-IP-FILTER-END';
    const remove = new Set();
    for (const index of fields) {
        remove.add(index);
        let cursor = index + 1;
        while (cursor < end) {
            const line = lines[cursor];
            if (significant(line) && !(line.startsWith(indent + ' ') || line.startsWith(indent + '- '))) break;
            cursor++;
        }
        while (cursor > index + 1 && !significant(lines[cursor - 1])) cursor--;
        for (let i = index + 1; i < cursor; i++) remove.add(i);
    }
    for (let i = dns + 1; i < end; i++) {
        if (lines[i] === begin || lines[i] === finish) remove.add(i);
    }
    const insertAt = fields[0] ?? dns + 1;
    const generated = [
        begin,
        indent + 'fake-ip-filter-mode: ' + report.mode,
        indent + (report.entries.length ? 'fake-ip-filter:' : 'fake-ip-filter: []'),
        ...report.entries.map(entry => indent + '  - ' + JSON.stringify(entry)),
        finish
    ];
    return {
        yaml: [...lines.slice(0, insertAt).filter((_line, i) => !remove.has(i)),
            ...generated, ...lines.slice(insertAt).filter((_line, i) => !remove.has(i + insertAt))].join(newline),
        row: insertAt - [...remove].filter(i => i < insertAt).length
    };
}

return view.extend({
    load: async function() {
        if (new URLSearchParams(window.location.search).get(DASHBOARD_LAUNCH_PARAM) === '1') return null;
        const [config, sourceState, profilePreference, fakeIPAssistant, fakeIPCaptureRest] = await Promise.all([
            L.resolveDefault(fs.read('/opt/clash/config.yaml'), ''),
            fs.exec('/opt/clash/bin/asclash-config-save', ['source', 'status']).then(result => {
                if (result.code !== 0) throw new Error('Could not load configuration source state');
                return JSON.parse(result.stdout);
            }),
            L.resolveDefault(fs.read('/opt/clash/.luci-subscription-profile'), ''),
            L.resolveDefault(fs.read('/opt/clash/.luci-fakeip-assistant'), ''),
            L.resolveDefault(fs.read('/opt/clash/.luci-fakeip-capture-rest'), '')
        ]);
        sourceState.profileVisible = profilePreference.trim() !== 'false';
        sourceState.fakeIPAssistant = fakeIPAssistant.trim() === 'true';
        sourceState.fakeIPCaptureRest = fakeIPCaptureRest.trim() === 'true';
        if (!sourceState.urlEnabled && sourceState.mode !== 'remote')
            return [config, sourceState, null, null];
        const [manual, remoteDraft] = await Promise.all([
            L.resolveDefault(fs.exec('/opt/clash/bin/asclash-config-save', ['source', 'manual-draft']).then(result =>
                result.code === 0 ? result.stdout : null), null),
            L.resolveDefault(fs.read('/opt/clash/.config-source-url-draft.json').then(JSON.parse), null)
        ]);
        return [config, sourceState, manual, remoteDraft];
    },
    render: async function(data) {
        if (data === null) {
            const status = E('p', { role: 'status' }, _('Opening dashboard…'));
            openDashboard(status);
            return E('div', [E('h2', {}, _('Open Dashboard')), status]);
        }
        const [config, sourceState, manual, remoteDraft] = data;
        editor = null;
        configApplyButtons = [];
        let fakeIPBase = null, fakeIPRevision = 0;
        const remoteActive = sourceState.mode === 'remote';
        const urlEnabled = sourceState.urlEnabled === true || remoteActive;
        if (!urlEnabled) {
            manual = null;
            remoteDraft = null;
        }
        let editorBaseConfig = config;
        let editorMode = sourceState.mode;
        let manualBuffer = manual ?? (remoteActive ? null : config);
        if (remoteDraft) sourceState.draft = remoteDraft;
        const editStatus = E('span', { role: 'status', class: 'cbi-section-descr' });
        editStatus.hidden = remoteActive;
        let initialManual = manualBuffer ?? '';
        const updateEditStatus = saved => {
            if (saved !== undefined) initialManual = saved;
            editStatus.textContent = editor.getValue().trim() !== initialManual.trim() ? _('Unsaved changes') : '';
            updateEditorTitle();
        };
        const [running, installed] = await Promise.all([getServiceStatus(), coreIdentity.installedStatus()]);
        const kernelLabel = installed.installed
            ? [coreIdentity.coreName(installed.kind), installed.version].filter(Boolean).join(' ')
            : _('Not Installed');

        const validateAndStageConfig = async function(scope) {
            if (remoteActive || editorMode !== 'manual') return null;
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
            if (!staged.ok)
                throw new Error(_('Configuration validation failed: %s').format(staged.detail || _('unknown error')));

            const preparedValue = await fs.read(staged.path);
            return { value: preparedValue, previousConfig, previousRevision, stagedPath: staged.path, prepared: preparedValue !== value };
        };

        const saveAndRestartCore = async function() {
            if (configApplyInProgress) return;
            if (fakeIPBase !== null) return;
            configApplyInProgress = true;
            configApplyButtons.forEach(button => { if (button) button.disabled = true; });
            sourcePanel.updateControls();
            sourcePanel.showEditorStatus(_('Checking the configuration and preparing to restart Clash…'), 'pending');
            let phase = 'staging and validating configuration';
            let stagedConfig = null;
            try {
                stagedConfig = await validateAndStageConfig('full');
                if (stagedConfig === null) return;

                phase = 'reading firewall-list progress';
                const progressBefore = await view_asclash_utils.getListProgress();

                phase = 'committing configuration';
                await view_asclash_utils.commitStagedConfig(stagedConfig.stagedPath, stagedConfig.previousRevision);
                if (stagedConfig.prepared) editor.setValue(stagedConfig.value, -1);
                editorBaseConfig = stagedConfig.value;
                updateEditStatus(editorBaseConfig);
                phase = 'dispatching service reload';
                await view_asclash_utils.execDetached('/etc/init.d/clash reload');

                sourcePanel.showEditorStatus(_('Clash is restarting. Firewall lists are reused when the policy matches, or rebuilt when needed.'), 'pending');

                const [serviceRunning, progress] = await Promise.all([
                    view_asclash_utils.waitForServiceStatus(getServiceStatus, true),
                    view_asclash_utils.waitForListProgress(progressBefore, 90000, 'post-start-')
                ]);
                const runningAfterUpdate = serviceRunning && await getServiceStatus();
                if (runningAfterUpdate && progress?.phase === 'applied') {
                    sourcePanel.showEditorStatus(_('Configuration applied. Clash is running and firewall lists are up to date.'), 'success');
                    if (startStopButton) startStopButton.textContent = _('Stop Service');
                } else if (!runningAfterUpdate) {
                    sourcePanel.showEditorStatus(_('The Clash restart could not be confirmed. Check the system log.'), 'warning');
                } else if (progress?.phase === 'failed') {
                    sourcePanel.showEditorStatus(_('Clash restarted, but firewall list application failed. Check Diagnostics and the system log.'), 'warning');
                } else {
                    sourcePanel.showEditorStatus(_('The service restarted, but list application could not be confirmed yet. Check Diagnostics and the system log.'), 'warning');
                }
            } catch(e) {
                if (stagedConfig && stagedConfig.stagedPath)
                    await view_asclash_utils.discardStagedConfig(stagedConfig.stagedPath);
                sourcePanel.showEditorStatus(_('Unable to save contents: %s').format(phase + ': ' + (e.message || String(e))), 'warning');
            } finally {
                configApplyInProgress = false;
                configApplyButtons.forEach(button => { if (button) button.disabled = false; });
                sourcePanel.updateControls();
            }
        };

        const saveAndReloadConfig = async function() {
            if (configApplyInProgress) return;
            if (fakeIPBase !== null) return;
            configApplyInProgress = true;
            configApplyButtons.forEach(button => { if (button) button.disabled = true; });
            sourcePanel.updateControls();
            sourcePanel.showEditorStatus(_('Checking and reloading the configuration…'), 'pending');
            let phase = 'checking service status';
            let staged = null;
            const notifyUnknownReload = () => {
                const message = _('Could not confirm the reload outcome. The new config remains saved. Restart Clash to synchronize the running core.');
                sourcePanel.showEditorStatus(message, 'warning');
            };
            try {
                if (!(await getServiceStatus())) {
                    sourcePanel.showEditorStatus(_('Service is not running — config reload requires a running Mihomo instance. Use "Save & Restart core" instead.'), 'warning');
                    return;
                }

                staged = await validateAndStageConfig();
                if (staged === null) return;
                phase = 'committing configuration';
                const newRevision = await view_asclash_utils.commitStagedConfig(staged.stagedPath, staged.previousRevision);
                if (staged.prepared) editor.setValue(staged.value, -1);
                editorBaseConfig = staged.value;
                updateEditStatus(editorBaseConfig);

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
                    sourcePanel.showEditorStatus(_('Settings or configuration changed. Reload the page and retry.'), 'warning');
                    return;
                }
                const reloadAcceptedByHttp = httpCode === '204' || httpCode === '200';
                const reloadRejected = /^4\d\d$/.test(httpCode) ||
                    (!httpCode && [1, 2, 3, 4, 5, 13].includes(res.code));
                if (!reloadAcceptedByHttp && !reloadRejected) {
                    notifyUnknownReload();
                    return;
                }

                if (!reloadAcceptedByHttp) {
                    let rollbackMessage = '';
                    try {
                        await view_asclash_utils.writeConfigFileChecked('/opt/clash/config.yaml', staged.previousConfig, newRevision);
                        editorBaseConfig = staged.previousConfig;
                        updateEditStatus(editorBaseConfig);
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
                    sourcePanel.showEditorStatus(
                        _('Config reload failed (HTTP %s). %s %s Try "Save & Restart core" for a full restart.')
                            .format(httpCode || 'n/a', detail, rollbackMessage), 'warning');
                    return;
                }

                sourcePanel.showEditorStatus(_('Config reloaded; checking and updating generated firewall lists…'), 'pending');
                try {
                    const progressBefore = await view_asclash_utils.getListProgress();
                    await view_asclash_utils.execDetached('/opt/clash/bin/clash-rules update');
                    const progress = await view_asclash_utils.waitForListProgress(progressBefore, 90000, 'update-');
                    if (progress?.phase === 'applied' && await getServiceStatus()) {
                        sourcePanel.showEditorStatus(_('Configuration applied. Clash is running, active connections were preserved, and firewall lists are up to date.'), 'success');
                    } else if (progress?.phase === 'applied') {
                        sourcePanel.showEditorStatus(_('Firewall lists were applied, but Clash could not be confirmed running. Check the system log.'), 'warning');
                    } else if (progress?.phase === 'failed') {
                        sourcePanel.showEditorStatus(_('Configuration reloaded, but firewall list application failed. Check Diagnostics and the system log.'), 'warning');
                    } else {
                        sourcePanel.showEditorStatus(_('Configuration reloaded. Firewall list application could not be confirmed yet.'), 'warning');
                    }
                } catch (err) {
                    sourcePanel.showEditorStatus(_('Config reloaded, but updating subscription IP cache failed: %s').format((err && err.message) || String(err)), 'warning');
                }
            } catch(e) {
                if (staged && staged.stagedPath)
                    await view_asclash_utils.discardStagedConfig(staged.stagedPath);
                sourcePanel.showEditorStatus(_('Config reload error: %s. Try "Save & Restart core" for a full restart.').format(phase + ': ' + (e.message || String(e))), 'warning');
            } finally {
                configApplyInProgress = false;
                configApplyButtons.forEach(button => { if (button) button.disabled = false; });
                sourcePanel.updateControls();
            }
        };

        if (installed.kind !== 'meow') configApplyButtons.push(E('button', {
            type: 'button',
            class: 'btn',
            click: saveAndReloadConfig,
            title: _('Reloads YAML via the Mihomo API and then checks the generated firewall lists. Use Save & Restart core for changes to listeners, TUN, Fake-IP filter mode or the interception mode.')
        }, _('Save and reload without restarting')));
        configApplyButtons.push(E('button', {
            type: 'button',
            class: 'btn',
            click: saveAndRestartCore,
            title: _('Restarts Mihomo and reconciles the firewall policy. Active connections must reconnect.')
        }, _('Save & Restart core')));

        const additionalLocalButtons = !remoteActive && (manual === null || manual === config) ? configApplyButtons : [];
        const noticeStyle = 'margin:0 0 10px;padding:8px 10px;border-inline-start:3px solid #1684d6;' +
            'border-radius:4px;background:rgba(127,127,127,.08);line-height:1.45;';
        const remoteNotice = E('div', { class: 'cbi-section-descr', style: noticeStyle },
            _('URL configuration preview (read-only). Copy it to the local editor to make changes.'));
        const localNotice = E('div', { class: 'cbi-section-descr', style: noticeStyle }, additionalLocalButtons.length ? [
            ...(installed.kind === 'meow' ? [] : [E('div', {}, [
                E('strong', {}, _('Save and reload without restarting')), ' — ',
                _('Use for changes to rules and groups while keeping active connections.')
            ])]),
            E('div', { style: 'margin-top:4px;' }, [
                E('strong', {}, _('Save & Restart core')), ' — ',
                _('Use after changing listeners, TUN or interception. Active connections must reconnect.')
            ])
        ] : _('Save a draft to keep your changes for later, or make the local configuration active to apply it.'));
        remoteNotice.hidden = !remoteActive;
        localNotice.hidden = remoteActive;
        const editorTitle = E('h3', { class: 'asclash-editor-title', style: 'margin:0;font-size:1.05em;text-align:left;' });
        function updateEditorTitle() {
            if (editorMode === 'remote') {
                editorTitle.textContent = _('URL configuration preview');
                if (remoteDraft?.downloaded) {
                    const date = new Date(remoteDraft.downloaded * 1000).toLocaleString();
                    editorTitle.textContent += ' · ' + date;
                }
            } else {
                const modified = (editor?.getValue() ?? manualBuffer ?? '').trim() !== initialManual.trim();
                editorTitle.textContent = modified || remoteActive || (manual !== null && manual !== config)
                    ? _('Local draft') : _('Local configuration');
            }
        }
        let fakeIPPreviewYAML;
        const fakeIPPreviewCache = new Map();
        async function requestFakeIPPreview(yaml, mode, captureRest) {
            if (yaml !== fakeIPPreviewYAML) {
                fakeIPPreviewYAML = yaml;
                fakeIPPreviewCache.clear();
            }
            const key = mode + ':' + captureRest;
            if (fakeIPPreviewCache.has(key)) return fakeIPPreviewCache.get(key);

            const stage = '/opt/clash/config.yaml.tmp-fakeip-' + Date.now() + '-' + Math.random().toString(36).slice(2);
            const request = (async () => {
                try {
                    await view_asclash_utils.writeFile(stage, yaml);
                    const reply = await fs.exec('/opt/clash/bin/asclash-config-save', [
                        'preview-fakeip-filter', stage, mode, String(captureRest)
                    ]);
                    if (reply.code !== 0) throw new Error();
                    return JSON.parse(reply.stdout);
                } finally {
                    await view_asclash_utils.discardStagedConfig(stage);
                }
            })();
            fakeIPPreviewCache.set(key, request);
            try {
                return await request;
            } catch (error) {
                if (fakeIPPreviewCache.get(key) === request) fakeIPPreviewCache.delete(key);
                throw error;
            }
        }
        const fakeIPPreview = E('button', { type: 'button', class: 'btn', click: showFakeIPPreview }, _('Preview Fake-IP filter'));
        const fakeIPMode = E('select', { class: 'cbi-input-select', 'aria-label': _('Fake-IP filter mode') }, [
            E('option', { value: 'whitelist' }, 'Whitelist'),
            E('option', { value: 'rule' }, 'Rule')
        ]);
        fakeIPMode.value = sourceState.fakeIPCaptureRest ||
            /^\s*fake-ip-filter-mode:\s*['"]?rule\b/m.test(manualBuffer ?? '') ? 'rule' : 'whitelist';
        const fakeIPFeedback = E('div', { class: 'asclash-fakeip-feedback', role: 'status' });
        const fakeIPChanges = E('div');
        const fakeIPIssues = E('div', { class: 'asclash-fakeip-issues' });
        const fakeIPNotice = E('div', { class: 'asclash-fakeip-notice', hidden: '' },
            [fakeIPFeedback, fakeIPChanges, fakeIPIssues]);
        const fakeIPPrompt = E('div', { role: 'status' });
        const fakeIPKeep = E('button', { type: 'button', class: 'btn cbi-button-action', hidden: '', click: () => finishFakeIPPreview(true) }, _('Accept into draft'));
        const fakeIPCancel = E('button', { type: 'button', class: 'btn', click: () => finishFakeIPPreview(false) }, _('Cancel preview'));
        const fakeIPControls = [
            E('strong', {}, _('Fake-IP filter preview')),
            fakeIPPrompt,
            E('div', { class: 'asclash-preview-buttons' }, [fakeIPKeep, fakeIPCancel])
        ];
        const reasonLabels = {
            'connection-rule': _('This rule cannot be represented in the DNS filter. It is evaluated for the connection.'),
            'classical-domain-only': _('Only domain matches from this classical provider are used at DNS time.'),
            'whitelist-direct-priority': _('DIRECT precedence is preserved by the core after interception.'),
            'selective-proxy-fallback': _('The routing rules send unmatched traffic to the core. Enable the reverse policy in Rule to preserve that fallback.'),
            'direct-deferred': _('An earlier connection rule may take precedence. The domain receives Fake-IP so Mihomo can decide.')
        };
        function finishFakeIPPreview(keep) {
            fakeIPRevision++;
            if (fakeIPBase !== null) {
                if (!keep) editor.setValue(fakeIPBase, -1);
                fakeIPBase = null;
                sourcePanel.updateControls();
                sourcePanel.showEditorStatus(keep
                    ? _('Filter added to the draft. Save the configuration to use it.')
                    : _('Preview canceled. The previous draft was restored.'), 'success');
                editor.setReadOnly(false);
                updateEditStatus();
            }
            fakeIPKeep.hidden = true;
            fakeIPNotice.hidden = true;
            fakeIPPreview.disabled = false;
            fakeIPMode.disabled = false;
        }
        async function showFakeIPPreview() {
            if (!editor || editorMode !== 'manual' || configApplyInProgress) return;
            const revision = ++fakeIPRevision;
            const shown = editor.getValue();
            const yaml = fakeIPBase ?? shown;
            const mode = fakeIPMode.value;
            fakeIPMode.disabled = true;
            fakeIPPreview.disabled = true;
            fakeIPKeep.hidden = true;
            fakeIPNotice.hidden = false;
            fakeIPChanges.replaceChildren();
            fakeIPIssues.replaceChildren();
            fakeIPFeedback.textContent = _('Loading…');
            fakeIPPrompt.textContent = _('Preparing the selected filter…');
            try {
                const report = await requestFakeIPPreview(yaml, mode, mode === 'rule' && sourceState.fakeIPCaptureRest);
                if (revision !== fakeIPRevision || editorMode !== 'manual' || editor.getValue() !== shown) return;
                const preview = replaceFakeIPPreviewFields(yaml, report);
                if (!preview) {
                    fakeIPFeedback.textContent = _('The inline preview requires an editable block-style DNS section.');
                    return;
                }
                fakeIPBase = yaml;
                sourcePanel.showEditorStatus('', 'pending');
                sourcePanel.updateControls();
                editor.setReadOnly(true);
                editor.setValue(preview.yaml, -1);
                editor.gotoLine(preview.row + 1, 0, true);
                fakeIPKeep.hidden = !report.complete;
                const diff = compareFakeIPEntries(report.currentEntries || [], report.entries);
                const modeChanged = report.currentMode !== report.mode;
                const changeList = (label, entries) => entries.length ? E('div', {}, [
                    E('strong', {}, label),
                    E('ul', {}, entries.map(entry => E('li', {}, E('code', {}, entry))))
                ]) : null;
                if (modeChanged || diff.added.length || diff.removed.length || diff.reordered.length) {
                    fakeIPChanges.replaceChildren(E('details', { class: 'asclash-fakeip-details' }, [
                        E('summary', {}, _('Filter changes · Added: %d · Removed: %d · Reordered: %d')
                            .format(diff.added.length, diff.removed.length, diff.reordered.length)),
                        E('div', { class: 'asclash-fakeip-scroll asclash-fakeip-groups' }, [
                            modeChanged ? E('p', {}, _('Filter mode: %s → %s').format(report.currentMode || '—', report.mode)) : null,
                            changeList(_('Added entries'), diff.added),
                            changeList(_('Removed entries'), diff.removed),
                            changeList(_('Reordered entries'), diff.reordered)
                        ].filter(Boolean))
                    ]));
                } else {
                    fakeIPChanges.textContent = _('The proposed filter matches the current draft.');
                }
                if (report.firewallRules) fakeIPIssues.appendChild(E('p', { class: 'asclash-fakeip-count' },
                    _('IPv4 rules handled by ASClash firewall: %d').format(report.firewallRules)));
                if (report.issues.length) fakeIPIssues.appendChild(E('details', { class: 'asclash-fakeip-details' }, [
                    E('summary', {}, _('Rule notes (%d)').format(report.issues.length)),
                    E('div', { class: 'asclash-fakeip-scroll' }, E('ul', { class: 'asclash-fakeip-rule-list' }, report.issues.map(issue =>
                        E('li', {}, [
                            E('div', {}, [_('Rule %d').format(issue.rule) + ' · ', E('code', {}, issue.text)]),
                            E('div', { class: 'asclash-fakeip-reason' }, reasonLabels[issue.reason] || issue.reason)
                        ]))))
                ]));
                fakeIPFeedback.textContent = '';
                fakeIPPrompt.textContent = report.complete
                    ? _('Review the changes below. Accept the filter to edit and save it, or cancel to restore your previous draft.')
                    : _('This filter is incomplete. Review the rule notes or cancel to restore your draft.');
            } catch (_error) {
                if (revision === fakeIPRevision) {
                    const message = _('Could not generate the Fake-IP filter preview.');
                    fakeIPFeedback.textContent = fakeIPBase === null ? message : '';
                    fakeIPPrompt.textContent = message;
                }
            } finally {
                if (revision === fakeIPRevision) {
                    fakeIPPreview.disabled = false;
                    fakeIPMode.disabled = false;
                }
            }
        }
        fakeIPMode.addEventListener('change', () => { if (fakeIPBase !== null) showFakeIPPreview(); });
        const fakeIPActions = E('div', { class: 'asclash-editor-actions' }, [fakeIPPreview, fakeIPMode]);
        fakeIPActions.hidden = !sourceState.fakeIPAssistant || editorMode !== 'manual';
        const editorSection = E('section', { class: 'cbi-section', style: 'min-width:0;padding:10px;border:1px solid rgba(127,127,127,.35);border-radius:6px;' }, [
            E('style', {}, `
                .asclash-editor-header {
                    display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;
                    gap:6px 12px;margin-bottom:8px;
                }
                .asclash-editor-title { min-width:0;overflow-wrap:anywhere; }
                .asclash-editor-actions { margin-inline-start:auto;min-width:0; }
                .asclash-editor-actions:not([hidden]) { display:flex;flex-wrap:wrap;justify-content:flex-end;align-items:center;gap:4px 6px; }
                .asclash-editor-actions .btn { max-width:100%;white-space:normal; }
                .asclash-apply-status {
                    margin-top:8px;padding:8px 10px;border-inline-start:4px solid #888;
                    border-radius:4px;background:rgba(127,127,127,.13);text-align:left;white-space:pre-wrap;overflow-wrap:anywhere;
                }
                .asclash-apply-status[data-tone=success] { border-color:#198754;background:rgba(25,135,84,.16); }
                .asclash-apply-status[data-tone=warning] { border-color:#ffc107;background:rgba(255,193,7,.13); }
                .asclash-preview-status:not([hidden]) { display:grid;gap:6px; }
                .asclash-preview-buttons { display:flex;flex-wrap:wrap;gap:6px 8px;align-items:center; }


                .asclash-fakeip-notice {
                    padding:10px;margin-bottom:10px;min-width:0;
                    border:1px solid rgba(127,127,127,.35);border-radius:4px;
                }
                .asclash-fakeip-notice:not([hidden]), .asclash-fakeip-issues { display:grid;gap:8px; }
                .asclash-fakeip-notice > :empty { display:none; }
                .asclash-fakeip-feedback, .asclash-fakeip-count { line-height:1.45; }
                .asclash-fakeip-notice .asclash-fakeip-count { margin:0;padding:0 2px; }
                .asclash-fakeip-details {
                    margin:0;min-width:0;border:1px solid rgba(127,127,127,.30);border-radius:4px;
                }
                .asclash-fakeip-details > summary {
                    margin:0;padding:7px 9px;cursor:pointer;line-height:1.4;overflow-wrap:anywhere;
                }
                .asclash-fakeip-details[open] > summary { border-bottom:1px solid rgba(127,127,127,.30); }
                .asclash-fakeip-scroll {
                    max-height:12rem;overflow:auto;scrollbar-gutter:stable;min-width:0;box-sizing:border-box;
                    padding:8px 10px;line-height:1.45;overflow-wrap:anywhere;
                }
                .asclash-fakeip-groups { display:grid;gap:10px; }
                .asclash-fakeip-groups ul, .asclash-fakeip-scroll .asclash-fakeip-rule-list {
                    margin:4px 0 0;padding:0;list-style:none;
                }
                .asclash-fakeip-scroll li { margin:0;color:inherit; }
                .asclash-fakeip-groups li + li { margin-top:3px; }
                .asclash-fakeip-rule-list li + li {
                    margin-top:6px;padding-top:6px;border-top:1px solid rgba(127,127,127,.22);
                }
                .asclash-fakeip-scroll code { white-space:normal;overflow-wrap:anywhere; }
                .asclash-fakeip-reason { margin-top:2px; }

            `),
            E('div', { class: 'asclash-editor-header' }, [editorTitle, fakeIPActions]),
            localNotice, remoteNotice, fakeIPNotice,
            E('div', { id: 'editor', style: 'width:100%;height:clamp(280px,62vh,900px);' }),
            E('div', { style: 'margin-top:4px;' }, [editStatus])
        ]);
        function pickMode(mode) {
            if (mode !== editorMode) finishFakeIPPreview(false);
            if (editorMode === 'manual' && editor && manualBuffer !== null) manualBuffer = editor.getValue();
            editorMode = mode;
            fakeIPActions.hidden = !sourceState.fakeIPAssistant || mode !== 'manual';
            const remote = mode === 'remote';
            editStatus.hidden = remote;
            editorSection.hidden = remote ? !remoteActive && !remoteDraft : manualBuffer === null;
            remoteNotice.hidden = !remote;
            localNotice.hidden = remote;
            if (editor) {
                editor.setReadOnly(remote);
                editor.setValue(remote ? (remoteDraft?.yaml ?? config) : (manualBuffer ?? ''), -1);
                if (!editorSection.hidden) editor.resize();
            }
            updateEditorTitle();
        }
        updateEditorTitle();
        const sourcePanel = createConfigSourcePanel(sourceState, pickMode, () => editor.getValue(),
                url => !!remoteDraft?.yaml && remoteDraft.url === url, action => {
                if (configApplyInProgress) return false;
                if (action === 'manual' || action === 'manual-save') return editor && manualBuffer !== null && fakeIPBase === null;
                if (action === 'remote' && manualBuffer !== null &&
                    manualBuffer.trim() !== initialManual.trim()) {
                    ui.addNotification(null, E('p', _('Save manual changes before switching configuration source.')), 'warning');
                    return false;
                }
                return true;
            }, updateEditStatus, async () => {
                const draft = JSON.parse(await fs.read('/opt/clash/.config-source-url-draft.json'));
                if (!draft.yaml) throw new Error(_('Could not load configuration preview'));
                remoteDraft = draft;
                sourceState.draft = draft;
                editorSection.hidden = false;
                remoteNotice.hidden = false;
                localNotice.hidden = true;
                if (editor) {
                    editor.setReadOnly(true);
                    editor.setValue(draft.yaml, -1);
                    editor.resize();
                }
                updateEditorTitle();
            }, url => {
                const yaml = remoteDraft?.url === url ? remoteDraft.yaml :
                    (remoteActive && sourceState.profile?.url === url ? config : '');
                if (!yaml || !editor) return false;
                if (manualBuffer?.trim() && manualBuffer.trim() !== yaml.trim() &&
                    !window.confirm(_('Replace the contents of the local editor with the URL configuration?'))) return false;
                manualBuffer = yaml;
                return true;
            }, additionalLocalButtons, () => fakeIPBase !== null, fakeIPControls);
        const view = E([
            E('div', {
                'style': 'margin: 0 0 8px; display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px;'
            }, [
                E('div', { style: 'display:flex;align-items:center;gap:10px;' }, [
                    E('h2', { style: 'margin:0;' }, _('Clash Configuration')),
                    E('span', { 'aria-hidden': 'true', style: 'width:2px;height:1.1em;background:currentColor;opacity:.38;border-radius:2px;' }),
                    E('span', { role: 'img', 'aria-label': kernelLabel, title: kernelLabel }, [coreIdentity.coreIcon(installed.kind)])
                ]),
                E('div', {
                    'style': 'margin-left:auto;display:flex;justify-content:flex-end;align-items:center;flex-wrap:wrap;column-gap:8px;row-gap:6px;'
                }, [
                    E('a', {
                        class: 'btn',
                        href: dashboardLaunchPage(window.location.href),
                        target: '_blank',
                        rel: 'noopener',
                        style: 'margin:0 8px 0 0;'
                    }, _('Open Dashboard')),
                    E('button', { type: 'button', class: 'btn', click: configureDashboard }, _('Dashboard settings')),
                    (restartButton = E('button', {
                        'class': 'btn',
                        'click': restartService,
                        'style': 'margin:0 8px 0 0;'
                    }, _('Restart Service'))),
                    (startStopButton = E('button', {
                        'class': 'btn',
                        'click': toggleService,
                        'style': 'margin:0;'
                    }, running ? _('Stop Service') : _('Start Service')))
                ])
            ]),
            sourcePanel.source,
            sourcePanel.actions,
            editorSection,
            view_asclash_utils.createVersionFooter()
        ]);

        const initializeMode = editorMode;
        initializeAceEditor(initializeMode === 'remote' ? (remoteDraft?.yaml ?? config) : (manualBuffer ?? ''), initializeMode === 'remote').then(() => {
            if (editorMode !== initializeMode || (editorMode === 'remote' && remoteDraft)) {
                editor.setReadOnly(editorMode === 'remote');
                editor.setValue(editorMode === 'remote' ? (remoteDraft?.yaml ?? config) : (manualBuffer ?? ''), -1);
            }
            editor.session.on('change', () => { if (editorMode === 'manual') updateEditStatus(); });
        });

        return view;
    },
    handleSave: null,
    handleSaveApply: null,
    handleReset: null
});

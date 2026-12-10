'use strict';
'require baseclass';
'require fs';
'require rpc';
'require ui';

function dashboardUrl(config, routerHost, launchUrl, managedDirectory) {
    if (launchUrl && !managedDirectory) {
        const url = new URL(launchUrl);
        if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password)
            throw new Error(_('The dashboard launch URL must use HTTP or HTTPS.'));
        return url.href;
    }

    if (!config.enabled)
        throw new Error(_('The dashboard is disabled in the active configuration.'));

    const listeners = [
        ['https:', config.tls],
        ['http:', config.controller]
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

async function dashboardAction(action, execFile = fs.exec, args = []) {
    const result = await execFile('/opt/clash/bin/asclash-dashboard', [action, ...args]);
    if (result.code !== 0)
        throw new Error((result.stderr || '').trim() || _('Dashboard operation failed.'));
    const directory = (result.stdout || '').trim();
    if (action === 'removable') return directory === 'yes';
    if (action === 'controllers') {
        const config = JSON.parse(directory);
        if (typeof config?.enabled !== 'boolean' || typeof config.tls !== 'string' || typeof config.controller !== 'string')
            throw new Error(_('Dashboard operation failed.'));
        return config;
    }
    if (action === 'preferences') {
        const preference = JSON.parse(directory);
        if (typeof preference?.url !== 'string' || typeof preference.directory !== 'string' ||
            (preference.directory && !/^asclash-zashboard-v\d+\.\d+\.\d+$/.test(preference.directory)))
            throw new Error(_('Dashboard operation failed.'));
        return preference;
    }
}

function dashboardSettings(descriptionStyle, borderColor) {
    let storedUrl = '';
    let draft = false;
    const input = E('input', {
        id: 'asclash-dashboard-launch-url', type: 'url', class: 'cbi-input-text',
        autocomplete: 'off', placeholder: 'https://panel.example/', disabled: '',
        style: 'width:100%;min-width:0;box-sizing:border-box;'
    });
    input.addEventListener('input', () => { draft = input.value !== storedUrl; });
    const selection = E('strong');
    const feedback = E('div', { role: 'status', hidden: '' });
    let loaded = false;
    let busy = false;
    let refreshPending = false;

    function showFeedback(message, failed = false) {
        feedback.hidden = !message;
        feedback.textContent = message;
        feedback.className = message ? 'alert-message ' + (failed ? 'warning' : 'info') : '';
    }

    function setSelection(fork, url) {
        selection.textContent = fork ? _('Desonator Zashboard') :
            url ? _('Custom dashboard URL') : _('Core dashboard');
    }

    function setBusy(value) {
        busy = value;
        input.disabled = save.disabled = fork.disabled = remove.disabled = value || !loaded;
    }

    function action(label, operation) {
        return E('button', { type: 'button', class: 'btn cbi-button', disabled: '', click: async () => {
            if (busy || !loaded) return;
            setBusy(true);
            showFeedback(_('Updating dashboard selection…'));
            try {
                showFeedback(await operation() || _('Dashboard selection saved.'));
            } catch (error) {
                showFeedback(error.message, true);
            } finally {
                setBusy(false);
                if (refreshPending) await load();
            }
        } }, label);
    }

    const save = action(_('Use this dashboard'), async () => {
        const value = input.value.trim();
        if (value) dashboardUrl(null, '', value);
        await dashboardAction('select', fs.exec, ['url:' + value]);
        input.value = value;
        storedUrl = value;
        draft = false;
        setSelection(false, value);
        await refreshRemoval();
    });
    const fork = action(_('Use Desonator Zashboard'), async () => {
        const config = await dashboardAction('controllers');
        dashboardUrl(config, window.location.hostname);
        await dashboardAction('fork');
        setSelection(true);
        remove.hidden = true;
    });
    const remove = action(_('Remove downloaded Zashboard'), async () => {
        await dashboardAction('remove');
        await refreshRemoval();
        return _('Downloaded Zashboard removed.');
    });
    remove.hidden = true;

    async function refreshRemoval() {
        remove.hidden = !await dashboardAction('removable').catch(() => false);
    }

    const row = 'display:flex;align-items:center;flex-wrap:wrap;gap:8px 12px;';
    const content = E('div', { style: 'display:grid;gap:10px;min-width:0;' }, [
        E('div', { style: descriptionStyle }, [_('Active dashboard'), ' · ', selection]),
        E('div', { style: row }, [
            E('div', { style: 'flex:1 1 16rem;min-width:0;' }, [
                E('label', { for: input.id }, _('Dashboard launch URL')),
                input,
                E('div', { style: descriptionStyle }, _('Leave the URL empty to use the dashboard served by the core.'))
            ]),
            save
        ]),
        E('div', { style: row + 'border-top:1px solid ' + borderColor + ';padding-top:10px;' }, [
            E('div', { style: 'flex:1 1 16rem;min-width:0;' }, [
                E('strong', {}, _('Desonator Zashboard')),
                E('div', { style: descriptionStyle }, _('Installs the verified build alongside the current dashboard.'))
            ]),
            E('div', { style: row }, [fork, remove])
        ]),
        feedback
    ]);

    async function load() {
        if (busy) {
            refreshPending = true;
            return;
        }
        refreshPending = false;
        setBusy(true);
        showFeedback(_('Loading dashboard settings…'));
        try {
            const { url, directory } = await dashboardAction('preferences');
            if (!draft) input.value = url;
            storedUrl = url;
            draft = input.value !== storedUrl;
            setSelection(directory, url);
            loaded = true;
            showFeedback('');
            if (directory || url) remove.hidden = true;
            else await refreshRemoval();
        } catch (error) {
            showFeedback(error.message, true);
        } finally {
            setBusy(false);
            if (refreshPending) await load();
        }
    }

    return { content, load };
}

// LuCI batches ordinary file calls with the page's animation frames. The
// opener becomes hidden when the dashboard tab takes focus.
const launchExec = rpc.declare({ object: 'file', method: 'exec', params: ['command', 'params'], nobatch: true });

async function openDashboard() {
    const tab = window.open('', '_blank');
    if (!tab) {
        ui.addNotification(null, E('p', _('Popup was blocked. Please allow popups for this site.')), 'warning');
        return;
    }

    const screen = tab.document;
    tab.opener = null;
    screen.title = _('Open Dashboard');
    screen.documentElement.style.colorScheme = 'light dark';
    screen.head.appendChild(E('meta', { name: 'viewport', content: 'width=device-width, initial-scale=1' }));
    const status = E('p', { role: 'status', style: 'margin:0;overflow-wrap:anywhere;' }, _('Opening dashboard…'));
    screen.body.style.cssText = 'margin:0;padding:24px;box-sizing:border-box;font:16px/1.5 system-ui,sans-serif;';
    screen.body.appendChild(E('main', { style: 'max-width:42rem;margin:10vh auto 0;' }, [status]));

    try {
        const { url: launchUrl, directory: managedDirectory } = await dashboardAction('preferences', launchExec);
        const config = launchUrl && !managedDirectory ? null : await dashboardAction('controllers', launchExec);
        if (!tab.closed)
            tab.location.replace(dashboardUrl(config, window.location.hostname, launchUrl, managedDirectory));
    } catch (error) {
        status.textContent = _('Failed to open dashboard: %s').format(error.message);
        status.setAttribute('role', 'alert');
    }
}

return baseclass.extend({
    openDashboard, dashboardSettings
});

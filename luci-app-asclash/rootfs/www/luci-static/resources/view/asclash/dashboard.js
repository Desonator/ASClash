'use strict';
'require baseclass';
'require fs';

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

function dashboardSettings(descriptionStyle, borderColor) {
    const input = E('input', {
        id: 'asclash-dashboard-launch-url', type: 'url', class: 'cbi-input-text',
        autocomplete: 'off', placeholder: 'https://panel.example/', disabled: '',
        style: 'width:100%;min-width:0;box-sizing:border-box;'
    });
    const selection = E('strong');
    const feedback = E('div', { role: 'status', hidden: '' });
    let loaded = false;
    let busy = false;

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
        input.disabled = save.disabled = fork.disabled = value || !loaded;
    }

    function action(label, operation) {
        return E('button', { type: 'button', class: 'btn cbi-button', disabled: '', click: async () => {
            if (busy || !loaded) return;
            setBusy(true);
            showFeedback(_('Updating dashboard selection…'));
            try {
                await operation();
                showFeedback(_('Dashboard selection saved.'));
            } catch (error) {
                showFeedback(error.message, true);
            } finally {
                setBusy(false);
            }
        } }, label);
    }

    const save = action(_('Use this dashboard'), async () => {
        const value = input.value.trim();
        if (value) dashboardUrl('', '', value);
        await fs.write(DASHBOARD_LAUNCH_URL, value + '\n', 0o600);
        await dashboardAction('default');
        input.value = value;
        setSelection(false, value);
    });
    const fork = action(_('Use Desonator Zashboard'), async () => {
        const config = await fs.read('/opt/clash/config.yaml');
        dashboardUrl(config, window.location.hostname);
        await dashboardAction('fork');
        setSelection(true);
    });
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
            fork
        ]),
        feedback
    ]);

    async function load() {
        if (busy || loaded) return;
        setBusy(true);
        showFeedback(_('Loading dashboard settings…'));
        try {
            const [url, selected] = await Promise.all([readDashboardLaunchUrl(), dashboardAction('status')]);
            input.value = url;
            setSelection(selected, url);
            loaded = true;
            showFeedback('');
        } catch (error) {
            showFeedback(error.message, true);
        } finally {
            setBusy(false);
        }
    }

    return { content, load };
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

return baseclass.extend({
    DASHBOARD_LAUNCH_PARAM, dashboardLaunchPage, openDashboard, dashboardSettings
});

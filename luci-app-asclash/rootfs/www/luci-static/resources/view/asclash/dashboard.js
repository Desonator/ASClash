'use strict';
'require baseclass';
'require fs';
'require ui';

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

return baseclass.extend({
    DASHBOARD_LAUNCH_PARAM, dashboardLaunchPage, openDashboard, configureDashboard
});

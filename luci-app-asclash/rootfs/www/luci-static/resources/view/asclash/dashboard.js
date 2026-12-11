'use strict';
'require baseclass';
'require rpc';
'require ui';

function dashboardUrl(config, routerHost) {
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
        let url;
        try {
            url = new URL(scheme + '//' + host + ':' + match[2] + '/ui/');
        } catch {
            continue;
        }
        if (/^(?:localhost\.?|127\.|\[::1\]|\[::ffff:7f[0-9a-f]{2}:)/i.test(url.hostname)) continue;
        return url.href;
    }
    throw new Error(_('The active controller has no browser-accessible HTTP or HTTPS listener.'));
}

// LuCI batches ordinary file calls with the page's animation frames. The
// opener becomes hidden when the dashboard tab takes focus.
const launchExec = rpc.declare({ object: 'file', method: 'exec', params: ['command', 'params'], nobatch: true });

async function readDashboardControllers() {
    const result = await launchExec('/opt/clash/bin/asclash-dashboard', ['controllers']);
    if (result.code !== 0)
        throw new Error((result.stderr || '').trim() || _('Dashboard operation failed.'));
    const config = JSON.parse(result.stdout);
    if (typeof config?.enabled !== 'boolean' || typeof config.tls !== 'string' || typeof config.controller !== 'string')
        throw new Error(_('Dashboard operation failed.'));
    return config;
}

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
        const config = await readDashboardControllers();
        if (!tab.closed)
            tab.location.replace(dashboardUrl(config, window.location.hostname));
    } catch (error) {
        status.textContent = _('Failed to open dashboard: %s').format(error.message);
        status.setAttribute('role', 'alert');
    }
}

return baseclass.extend({
    openDashboard
});

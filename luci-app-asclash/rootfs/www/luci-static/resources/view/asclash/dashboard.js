'use strict';
'require baseclass';
'require rpc';
'require ui';

// https://fetch.spec.whatwg.org/#port-blocking
const blockedDashboardPorts = new Set([
    0, 1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95,
    101, 102, 103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179,
    389, 427, 465, 512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601,
    636, 989, 990, 993, 995, 1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566,
    6665, 6666, 6667, 6668, 6669, 6679, 6697, 10080
]);

function dashboardUrl(config, routerHost, browser = globalThis.navigator) {
    if (!config.enabled)
        throw new Error(_('The dashboard is disabled in the active configuration.'));

    const listeners = [
        ['https:', config.tls],
        ['http:', config.controller]
    ];
    for (const [scheme, address] of listeners) {
        if (!address) continue;
        const match = /^(\[[^\]]+\]|[^:]*):(\d+)$/.exec(address);
        if (!match) continue;
        const port = Number(match[2]);
        const allowsPort4190 = port === 4190 && (
            browser?.userAgentData?.brands?.some(({ brand }) => brand === 'Chromium') ||
            /\b(?:Chrome|Chromium)\//.test(browser?.userAgent ?? '')
        );
        if (port > 65535 || (blockedDashboardPorts.has(port) && !allowsPort4190)) continue;
        const host = ['', '0.0.0.0', '[::]'].includes(match[1]) ? routerHost : match[1];
        let url;
        try {
            url = new URL(scheme + '//' + host + ':' + port + '/ui/');
        } catch {
            continue;
        }
        if (/^(?:localhost\.?$|127(?:\.\d{1,3}){3}$|\[::1\]$|\[::ffff:7f[0-9a-f]{2}:)/i.test(url.hostname)) continue;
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

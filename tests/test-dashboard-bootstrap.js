'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const views = path.join(__dirname, '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash');
const config = fs.readFileSync(path.join(views, 'config.js'), 'utf8');
const dashboard = fs.readFileSync(path.join(views, 'dashboard.js'), 'utf8');
const settings = fs.readFileSync(path.join(views, 'settings.js'), 'utf8');
const start = dashboard.indexOf('const blockedDashboardPorts');
const end = dashboard.indexOf('// LuCI batches', start);
const dashboardUrl = new Function('_', dashboard.slice(start, end) + '\nreturn dashboardUrl;')(value => value);

const configFor = (controller = '', tls = '') => ({ enabled: true, controller, tls });
assert.equal(dashboardUrl(configFor('0.0.0.0:9191'), 'router.lan'), 'http://router.lan:9191/ui/');
assert.equal(dashboardUrl(configFor('', '[::]:9443'), '[fd00::1]'), 'https://[fd00::1]:9443/ui/');
assert.equal(dashboardUrl(configFor('[fd00::a]:8080'), 'router.lan'),
    'http://[fd00::a]:8080/ui/');
assert.equal(dashboardUrl(configFor(':9191', '[::1]:9443'), 'router.lan'), 'http://router.lan:9191/ui/');
assert.equal(dashboardUrl(configFor(':9191', '[fe80::1%br-lan]:9443'), 'router.lan'), 'http://router.lan:9191/ui/');
assert.throws(() => dashboardUrl(configFor('', '[fe80::1%br-lan]:9443'), 'router.lan'), /browser-accessible/);
assert.equal(dashboardUrl(configFor(':9090', ':6667'), 'router.lan'), 'http://router.lan:9090/ui/');
assert.equal(dashboardUrl(configFor(':9090', ':06667'), 'router.lan'), 'http://router.lan:9090/ui/');
assert.throws(() => dashboardUrl(configFor(':6000', ':6667'), 'router.lan'), /browser-accessible/);
const chromium = { userAgentData: { brands: [{ brand: 'Chromium' }] } };
const chrome = { userAgent: 'Mozilla/5.0 Chrome/140.0.0.0 Safari/537.36' };
const firefox = { userAgent: 'Mozilla/5.0 Firefox/141.0' };
for (const browser of [chromium, chrome]) {
    assert.equal(dashboardUrl(configFor(':9090', ':4190'), 'router.lan', browser),
        'https://router.lan:4190/ui/');
    assert.equal(dashboardUrl(configFor(':9090', ':6667'), 'router.lan', browser),
        'http://router.lan:9090/ui/');
}
assert.equal(dashboardUrl(configFor(':9090', ':4190'), 'router.lan', firefox),
    'http://router.lan:9090/ui/');
assert.throws(() => dashboardUrl(configFor('', ':4190'), 'router.lan', firefox), /browser-accessible/);
assert.equal(dashboardUrl(configFor('localhost-router.lan:9090'), 'router.lan'),
    'http://localhost-router.lan:9090/ui/');
assert.equal(dashboardUrl(configFor('127.example.lan:9090'), 'router.lan'), 'http://127.example.lan:9090/ui/');
for (const listener of ['localhost:9090', 'LOCALHOST.:9090', '127.0.0.2:9090', '[::1]:9090',
    '[::ffff:127.0.0.2]:9090', '/tmp/mihomo.sock', '', ':70000']) {
    assert.throws(() => dashboardUrl(configFor(listener), 'router.lan'), /browser-accessible/);
}
assert.throws(() => dashboardUrl({ enabled: false, controller: ':9090' }, 'router.lan'), /disabled/);
async function testDashboardLauncher() {
    const functionEnd = dashboard.indexOf('return baseclass.extend(', end);
    const navigations = [];
    const warnings = [];
    const E = (tag, attributes, content) => ({
        tag, attributes, content, setAttribute(key, value) { this.attributes[key] = value; }
    });
    const screen = {
        documentElement: { style: {} },
        head: { appendChild() {} },
        body: { style: {}, appendChild(main) { this.main = main; } }
    };
    const tab = { document: screen, opener: {}, location: { replace: url => navigations.push(url) } };
    const window = { open: () => tab, location: { hostname: 'router.lan' } };
    let reply = { code: 0, stdout: JSON.stringify(configFor(':9191')) };
    const rpc = { declare({ object, method, nobatch }) {
        assert.equal(object, 'file');
        assert.equal(method, 'exec');
        assert.equal(nobatch, true);
        return async (command, args) => {
            assert.equal(tab.opener, null);
            assert.equal(screen.body.main.content[0].content, 'Opening dashboard…');
            assert.equal(command, '/opt/clash/bin/asclash-dashboard');
            assert.deepEqual(args, ['controllers']);
            return reply;
        };
    } };
    const translate = value => value.includes('%s') ? { format: arg => value.replace('%s', arg) } : value;
    const openDashboard = new Function('window', 'rpc', 'ui', 'E', '_',
        dashboard.slice(start, functionEnd) + '\nreturn openDashboard;')(
        window, rpc, { addNotification: (...args) => warnings.push(args) }, E, translate);
    assert.match(config, /click: dashboard\.openDashboard/);
    assert.doesNotMatch(config, /DASHBOARD_LAUNCH_PARAM/);
    await openDashboard();
    assert.deepEqual(navigations, ['http://router.lan:9191/ui/']);

    reply = { code: 0, stdout: JSON.stringify({ enabled: false, controller: ':9191', tls: '' }) };
    await openDashboard();
    let status = screen.body.main.content[0];
    assert.equal(status.attributes.role, 'alert');
    assert.match(status.textContent, /disabled/);

    reply = { code: 1, stderr: 'read failure' };
    await openDashboard();
    status = screen.body.main.content[0];
    assert.equal(status.attributes.role, 'alert');
    assert.match(status.textContent, /read failure/);
    assert.equal(navigations.length, 1);

    window.open = () => null;
    await openDashboard();
    assert.equal(warnings[0][2], 'warning');
}

assert.doesNotMatch(settings, /Dashboard settings|dashboard\.dashboardSettings/);
testDashboardLauncher().catch(error => { console.error(error); process.exitCode = 1; });

async function testConfigurationRenderEntry() {
    const afterInitialization = new Error('Reached service status check');
    const createView = new Function('view', 'view_asclash_utils', 'coreIdentity', 'dashboard', 'E', '_', config);
    const view = createView({ extend: methods => methods }, {
        bumpRpcTimeout() {},
        isLightTheme: () => true,
        createInlineAlert: () => ({ element: {} }),
        getClashRunning() { throw afterInitialization; }
    }, {}, {}, (tag, attributes, children) => ({ tag, attributes, children }), value => value);
    await assert.rejects(view.render(['mode: rule', { mode: 'manual', urlEnabled: false }, null, null]),
        err => err === afterInitialization);
}

testConfigurationRenderEntry().catch(error => { console.error(error); process.exitCode = 1; });

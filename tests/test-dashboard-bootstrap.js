'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const views = path.join(__dirname, '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash');
const config = fs.readFileSync(path.join(views, 'config.js'), 'utf8');
const dashboard = fs.readFileSync(path.join(views, 'dashboard.js'), 'utf8');
const settings = fs.readFileSync(path.join(views, 'settings.js'), 'utf8');
const start = dashboard.indexOf('function parseYamlValue(');
const end = dashboard.indexOf('async function openDashboard(', start);
const dashboardUrl = new Function('_', dashboard.slice(start, end) + '\nreturn dashboardUrl;')(value => value);

const configFor = (...lines) => ['external-ui: ./ui', ...lines].join('\n');
assert.equal(dashboardUrl(configFor('external-controller: 0.0.0.0:9191', 'secret: private',
    'external-ui-url: https://example.com/archive.zip'), 'router.lan'), 'http://router.lan:9191/ui/');
assert.equal(dashboardUrl(configFor('external-controller-tls: "[::]:9443"',
    'external-ui-name: "named panel"'), '[fd00::1]'), 'https://[fd00::1]:9443/ui/');
assert.equal(dashboardUrl(configFor('external-controller: "[fd00::a]:8080"'), 'router.lan'),
    'http://[fd00::a]:8080/ui/');
assert.equal(dashboardUrl(configFor('external-controller-tls: "[::1]:9443"',
    'external-controller: :9191'), 'router.lan'), 'http://router.lan:9191/ui/');
for (const listener of ['external-controller: 127.0.0.2:9090',
    'external-controller: "[::1]:9090"', 'external-controller-unix: /tmp/mihomo.sock', '',
    'external-controller: :70000']) {
    assert.throws(() => dashboardUrl(configFor(listener), 'router.lan'), /browser-accessible/);
}
assert.throws(() => dashboardUrl('external-controller: :9090', 'router.lan'), /disabled/);
assert.equal(dashboardUrl('', 'router.lan', 'https://panel.example/named/#/main'),
    'https://panel.example/named/#/main');
assert.throws(() => dashboardUrl('', 'router.lan', 'javascript:alert(1)'), /HTTP or HTTPS/);
console.log('Dashboard URL and controller reachability tests passed.');
const managed = new URL(dashboardUrl(configFor('external-controller: :9191', 'secret: private'),
    'router.lan', 'https://other.example/dashboard/', 'asclash-zashboard-v3.30.31'));
assert.equal(managed.href, 'http://router.lan:9191/ui/asclash-zashboard-v3.30.31/#/proxies?managedBy=asclash');
assert.equal(dashboardUrl(configFor('external-controller: :9191'), 'router.lan',
    'https://other.example/dashboard/'), 'https://other.example/dashboard/');

async function testDashboardLauncher() {
    const functionEnd = dashboard.indexOf('return baseclass.extend(', end);
    const readCalls = [];
    const navigations = [];
    const status = { setAttribute(key, value) { this[key] = value; } };
    const window = {
        location: { hostname: 'router.lan', replace: url => navigations.push(url) }
    };
    const mockFs = {
        async read(path) {
            readCalls.push(path);
            if (path.endsWith('.luci-dashboard-url'))
                throw Object.assign(new Error('missing'), { name: 'NotFoundError' });
            return configFor('external-controller: :9191');
        },
        async exec() { return { code: 0, stdout: 'asclash-zashboard-v3.30.31\n' }; }
    };
    const translate = value => ({ format: arg => value.replace('%s', arg) });
    const { dashboardLaunchPage, openDashboard } = new Function('window', 'fs', '_',
        dashboard.slice(start, functionEnd) + '\nreturn { dashboardLaunchPage, openDashboard };')(window, mockFs, translate);
    assert.equal(dashboardLaunchPage('https://router.lan/cgi-bin/luci/config?unused=1#editor'),
        'https://router.lan/cgi-bin/luci/config?asclash-dashboard=1');
    assert.deepEqual(readCalls, []);
    assert.match(config, /href: dashboard\.dashboardLaunchPage\(window\.location\.href\),\s*target: '_blank',\s*rel: 'noopener'/);
    await openDashboard(status);
    assert.deepEqual(readCalls, ['/opt/clash/.luci-dashboard-url', '/opt/clash/config.yaml']);
    assert.deepEqual(navigations, [managed.href]);
    mockFs.read = async () => { throw new Error('read failure'); };
    await openDashboard(status);
    assert.equal(status.role, 'alert');
    assert.match(status.textContent, /read failure/);
    assert.equal(navigations.length, 1);
}

assert.doesNotMatch(config, /dashboard\.dashboardSettings/);
assert.match(settings, /dashboard\.dashboardSettings[\s\S]*settingsDisclosure\(_\('Additional Settings'\)/);
testDashboardLauncher().catch(error => { console.error(error); process.exitCode = 1; });

async function testConfigurationRenderEntry() {
    const afterInitialization = new Error('Reached service status check');
    const createView = new Function('view', 'view_asclash_utils', 'coreIdentity', 'dashboard', 'E', '_', config);
    const view = createView({ extend: methods => methods }, {
        bumpRpcTimeout() {},
        getClashRunning() { throw afterInitialization; }
    }, {}, {
        openDashboard(status) { status.launchStarted = true; }
    }, (tag, attributes, children) => ({ tag, attributes, children }), value => value);
    await assert.rejects(view.render(['mode: rule', { mode: 'manual', urlEnabled: false }, null, null]),
        err => err === afterInitialization);
    const launcher = await view.render(null);
    assert.equal(launcher.attributes[1].launchStarted, true);
}

testConfigurationRenderEntry().catch(error => { console.error(error); process.exitCode = 1; });

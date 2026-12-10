'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const views = path.join(__dirname, '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash');
const config = fs.readFileSync(path.join(views, 'config.js'), 'utf8');
const dashboard = fs.readFileSync(path.join(views, 'dashboard.js'), 'utf8');
const settings = fs.readFileSync(path.join(views, 'settings.js'), 'utf8');
const start = dashboard.indexOf('function dashboardUrl(');
const end = dashboard.indexOf('async function dashboardAction(', start);
const dashboardUrl = new Function('_', dashboard.slice(start, end) + '\nreturn dashboardUrl;')(value => value);

const configFor = (controller = '', tls = '') => ({ enabled: true, controller, tls });
assert.equal(dashboardUrl(configFor('0.0.0.0:9191'), 'router.lan'), 'http://router.lan:9191/ui/');
assert.equal(dashboardUrl(configFor('', '[::]:9443'), '[fd00::1]'), 'https://[fd00::1]:9443/ui/');
assert.equal(dashboardUrl(configFor('[fd00::a]:8080'), 'router.lan'),
    'http://[fd00::a]:8080/ui/');
assert.equal(dashboardUrl(configFor(':9191', '[::1]:9443'), 'router.lan'), 'http://router.lan:9191/ui/');
for (const listener of ['127.0.0.2:9090', '[::1]:9090', '/tmp/mihomo.sock', '', ':70000']) {
    assert.throws(() => dashboardUrl(configFor(listener), 'router.lan'), /browser-accessible/);
}
assert.throws(() => dashboardUrl({ enabled: false, controller: ':9090' }, 'router.lan'), /disabled/);
assert.equal(dashboardUrl('', 'router.lan', 'https://panel.example/named/#/main'),
    'https://panel.example/named/#/main');
assert.throws(() => dashboardUrl('', 'router.lan', 'javascript:alert(1)'), /HTTP or HTTPS/);
console.log('Dashboard URL and controller reachability tests passed.');
const managed = new URL(dashboardUrl(configFor(':9191'),
    'router.lan', 'https://other.example/dashboard/', 'asclash-zashboard-v3.30.31'));
assert.equal(managed.href, 'http://router.lan:9191/ui/asclash-zashboard-v3.30.31/#/proxies?managedBy=asclash');
assert.equal(dashboardUrl(configFor(':9191'), 'router.lan',
    'https://other.example/dashboard/'), 'https://other.example/dashboard/');

async function testDashboardLauncher() {
    const functionEnd = dashboard.indexOf('return baseclass.extend(', end);
    const actions = [];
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
    const window = {
        open: () => tab,
        location: { hostname: 'router.lan' }
    };
    let readError;
    let storedUrl = '';
    let fork = 'asclash-zashboard-v3.30.31';
    const rpc = { declare({ object, method, nobatch }) {
        assert.equal(object, 'file');
        assert.equal(method, 'exec');
        assert.equal(nobatch, true);
        return async (path, args) => {
            assert.equal(tab.opener, null);
            assert.equal(screen.body.main.content[0].content, 'Opening dashboard…');
            assert.equal(path, '/opt/clash/bin/asclash-dashboard');
            actions.push(...args);
            if (args[0] === 'preferences')
                return { code: 0, stdout: JSON.stringify({ url: storedUrl, directory: fork }) };
            assert.deepEqual(args, ['controllers']);
            if (readError) return { code: 1, stderr: readError.message };
            return { code: 0, stdout: JSON.stringify(configFor(':9191')) };
        };
    } };
    const translate = value => value.includes('%s') ? { format: arg => value.replace('%s', arg) } : value;
    const openDashboard = new Function('window', 'rpc', 'ui', 'E', '_',
        dashboard.slice(start, functionEnd) + '\nreturn openDashboard;')(
        window, rpc, { addNotification: (...args) => warnings.push(args) }, E, translate);
    assert.match(config, /click: dashboard\.openDashboard/);
    assert.doesNotMatch(config, /DASHBOARD_LAUNCH_PARAM/);
    await openDashboard();
    assert.deepEqual(actions, ['preferences', 'controllers']);
    assert.deepEqual(navigations, [managed.href]);

    fork = '';
    storedUrl = 'https://other.example/dashboard/';
    await openDashboard();
    assert.equal(navigations[1], storedUrl);
    assert.deepEqual(actions, ['preferences', 'controllers', 'preferences']);

    storedUrl = '';
    readError = new Error('read failure');
    await openDashboard();
    const status = screen.body.main.content[0];
    assert.equal(status.attributes.role, 'alert');
    assert.match(status.textContent, /read failure/);
    assert.equal(navigations.length, 2);

    window.open = () => null;
    await openDashboard();
    assert.equal(warnings[0][2], 'warning');
}

assert.doesNotMatch(config, /dashboard\.dashboardSettings/);
assert.match(settings, /dashboard\.dashboardSettings[\s\S]*settingsDisclosure\(_\('Additional Settings'\)/);
testDashboardLauncher().catch(error => { console.error(error); process.exitCode = 1; });

async function testDashboardSettingsRefresh() {
    const nodes = [];
    const E = (tag, options, children) => {
        const node = { tag, options, children, addEventListener(name, fn) { this[name] = fn; } };
        nodes.push(node);
        return node;
    };
    let url = '';
    let directory = '';
    const fs = { async exec(_path, [action, value]) {
        if (action === 'preferences')
            return { code: 0, stdout: JSON.stringify({ url, directory }) };
        if (action === 'removable') return { code: 0, stdout: 'yes' };
        assert.equal(action, 'select');
        url = value.slice('url:'.length);
        directory = '';
        return { code: 0 };
    } };
    const create = new Function('fs', 'E', '_',
        dashboard.slice(start, dashboard.indexOf('// LuCI batches')) + '\nreturn dashboardSettings;');
    const panel = create(fs, E, value => value)('', '');
    const input = nodes.find(node => node.tag === 'input');
    const selection = nodes.find(node => node.tag === 'strong' && !node.options);
    const save = nodes.find(node => node.children === 'Use this dashboard');
    const remove = nodes.find(node => node.children === 'Remove downloaded Zashboard');
    await panel.load();
    assert.equal(selection.textContent, 'Core dashboard');
    assert.equal(remove.hidden, false);

    url = 'https://changed.example/';
    await panel.load();
    assert.equal(input.value, url);
    assert.equal(selection.textContent, 'Custom dashboard URL');
    assert.equal(remove.hidden, true);

    input.value = 'https://unsaved.example/';
    input.input();
    url = '';
    directory = 'asclash-zashboard-v3.30.31';
    await panel.load();
    assert.equal(selection.textContent, 'Desonator Zashboard');
    assert.equal(input.value, 'https://unsaved.example/');
    await save.options.click();
    assert.equal(url, 'https://unsaved.example/');
    url = '';
    await panel.load();
    assert.equal(input.value, '');
    assert.equal(selection.textContent, 'Core dashboard');
    assert.equal(remove.hidden, false);
}

testDashboardSettingsRefresh().catch(error => { console.error(error); process.exitCode = 1; });

function testDashboardSettingsDisclosure() {
    const details = [];
    const settingsDisclosure = () => {
        const node = { style: {}, addEventListener(name, handler) { this[name] = handler; } };
        details.push(node);
        return node;
    };
    let loads = 0;
    const start = settings.indexOf('    const panel = dashboard.dashboardSettings(');
    const end = settings.indexOf('    return { dns, advanced };', start);
    new Function('dashboard', 'cardDescStyle', 'PANEL_BORDER', 'settingsDisclosure', 'cardHeaderStyle',
        'settingsContainer', '_', settings.slice(start, end))(
        { dashboardSettings: () => ({ load: () => loads++ }) }, '', '', settingsDisclosure, '',
        { appendChild() {} }, value => value);
    const [panel, advanced] = details;
    panel.open = true;
    panel.toggle();
    assert.equal(loads, 0);
    advanced.open = true;
    advanced.toggle();
    assert.equal(loads, 1);
    advanced.open = false;
    advanced.toggle();
    advanced.open = true;
    advanced.toggle();
    assert.equal(loads, 2);
}

testDashboardSettingsDisclosure();

async function testConfigurationRenderEntry() {
    const afterInitialization = new Error('Reached service status check');
    const createView = new Function('view', 'view_asclash_utils', 'coreIdentity', 'dashboard', 'E', '_', config);
    const view = createView({ extend: methods => methods }, {
        bumpRpcTimeout() {},
        getClashRunning() { throw afterInitialization; }
    }, {}, {}, (tag, attributes, children) => ({ tag, attributes, children }), value => value);
    await assert.rejects(view.render(['mode: rule', { mode: 'manual', urlEnabled: false }, null, null]),
        err => err === afterInitialization);
}

testConfigurationRenderEntry().catch(error => { console.error(error); process.exitCode = 1; });

'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const config = fs.readFileSync(path.join(__dirname, '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/config.js'), 'utf8');
const start = config.indexOf('function parseYamlValue(');
const end = config.indexOf('async function openDashboard(', start);
const dashboardUrl = new Function('_', config.slice(start, end) + '\nreturn dashboardUrl;')(value => value);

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

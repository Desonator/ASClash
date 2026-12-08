'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const config = fs.readFileSync(path.join(__dirname, '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/config.js'), 'utf8');
const start = config.indexOf('function parseYamlValue(');
const end = config.indexOf('function openDashboard(', start);
const dashboardUrl = new Function('_', config.slice(start, end) + '\nreturn dashboardUrl;')(value => value);

const url = new URL(dashboardUrl([
    'external-controller: 0.0.0.0:9090',
    "secret: 'test#secret & it''s' # comment",
].join('\n'), '192.168.1.1'));
assert.equal(url.origin, 'http://192.168.1.1:9090');
assert.equal(url.pathname, '/ui/');
assert.equal(url.search, '');
assert.ok(url.hash.startsWith('#/proxies?'));
const query = new URLSearchParams(url.hash.split('?')[1]);
assert.equal(query.get('hostname'), '192.168.1.1');
assert.equal(query.get('port'), '9090');
assert.equal(query.get('protocol'), 'http');
assert.equal(query.get('secret'), "test#secret & it's");

const tls = new URL(dashboardUrl('external-controller-tls: "[::]:9443"\nproxy-providers:\n  secret: nested', '[fd00::1]'));
assert.equal(tls.origin, 'https://[fd00::1]:9443');
assert.equal(new URLSearchParams(tls.hash.split('?')[1]).has('secret'), false);
console.log('Dashboard bootstrap route, controller address and fragment credentials passed.');

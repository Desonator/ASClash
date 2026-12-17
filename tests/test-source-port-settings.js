'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname,
    '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/settings.js'), 'utf8');
const utilsSource = fs.readFileSync(path.join(__dirname,
    '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/utils.js'), 'utf8');
const utils = new Function('L', 'rpc', 'E', '_', utilsSource)(
    { Class: { extend: value => value } }, { declare() {} }, E, value => value);
const slice = (from, to) => source.slice(source.indexOf(from), source.indexOf(to));
function E(tag, attrs, content) {
    const node = {
        tag, attrs: { ...attrs }, style: {}, dataset: {}, value: '', children: Array.isArray(content) ? content : [content],
        addEventListener(name, callback) { this.attrs[name] = callback; },
        setAttribute(name, value) { this.attrs[name] = value; },
        removeAttribute(name) { delete this.attrs[name]; },
        replaceChildren(...items) { this.children = items; },
        focus() { this.focused = true; }
    };
    if (tag === 'select')
        node.value = node.children.find(option => 'selected' in option.attrs)?.attrs.value || '';
    return node;
}
const translate = s => s.includes('%s') ? { format: arg => s.replace('%s', arg) } : s;
const create = new Function('E', '_', 'settingsFaq', 'settingsDisclosure', 'readSettingsSnapshot', 'view_asclash_utils',
    `const PANEL_BORDER_ITEM = '#444', PANEL_ITEM_BG = '#222', PANEL_TEXT = '#ddd', SETTINGS_SUBHEADING_STYLE = '';
    const PANEL_BORDER = '#666';
    const settingsCardStyle = () => 'margin:10px;';
    ${slice('function normalizeDirectSourcePorts', 'async function loadSettings')}
    ${slice('function uniqueGithubSubnetLists', 'function createBypassDisclosure')}
    ${slice('function createBypassDisclosure', 'function updateDiagnosticsMenu')}
    return { createDirectSourcePortsSection, createBypassDisclosure, createDirectSubnetsSection };`);
const faq = (id, heading, details) => E('section', { id }, [heading, details]);
const disclosure = (title, content) => E('details', { title }, content);
const controls = create(E, translate, faq, disclosure);
function find(node, predicate) {
    if (typeof node !== 'object' || node === null) return undefined;
    if (predicate(node)) return node;
    return node.children.map(child => find(child, predicate)).find(Boolean);
}
const view = controls.createDirectSourcePortsSection('tcp:6881');
const network = E('section', { id: 'subnet-card' }, 'Subnets');
const github = E('section', { id: 'github-card' }, 'GitHub subnet list');
const combined = controls.createBypassDisclosure({ cards: [network, github] }, view);
assert.equal(combined.attrs.title, 'Traffic that bypasses the core');
assert.deepEqual(combined.children[0].children.filter(node => node.tag !== 'hr'), [network, github, view.element]);
const input = find(view.element, node => node.tag === 'input');
const protocol = find(view.element, node => node.attrs['aria-label'] === 'Source port protocol');
const add = find(view.element, node => node.tag === 'button' && node.children[0] === 'Add source ports');

assert.deepEqual(view.getPorts(), ['tcp:6881']);
assert.ok(find(view.element, node => node.attrs.id === 'direct-source-ports-faq'));
assert.ok(view.element.children.findIndex(node => node.attrs.role === 'list') <
    view.element.children.findIndex(node => node.children.includes(input)));
assert.ok(find(view.element, node => node.tag === 'code' && node.children[0] === '6881 (TCP)'));
protocol.value = 'udp';
input.value = '6881, 65535 53';
add.attrs.click();
assert.deepEqual(view.getPorts(), ['udp:53', 'both:6881', 'udp:65535']);
assert.ok(find(view.element, node => node.tag === 'code' && node.children[0] === '6881'));
const chipEdit = find(view.element, node => node.attrs['aria-label'] === 'Edit protocol for source port 6881');
chipEdit.attrs.click();
assert.equal(input.value, '6881');
assert.equal(input.readOnly, true);
assert.equal(protocol.value, 'both');
protocol.value = 'tcp';
add.attrs.click();
assert.equal(input.readOnly, false);
assert.deepEqual(view.getPorts(), ['udp:53', 'tcp:6881', 'udp:65535']);
find(view.element, node => node.attrs['aria-label'] === 'Remove source port 53').attrs.click();
assert.deepEqual(view.getPorts(), ['tcp:6881', 'udp:65535']);
input.value = '65536';
assert.equal(view.getPorts(), null);
assert.equal(input.attrs['aria-invalid'], 'true');
protocol.value = 'udp';
input.value = '1';
input.attrs.keydown({ key: 'Enter', preventDefault() {} });
assert.deepEqual(view.getPorts(), ['udp:1', 'tcp:6881', 'udp:65535']);
assert.equal(input.attrs['aria-invalid'], undefined);
console.log('Source-port controls support adding, editing, merging and removing rules without silently accepting invalid ports.');

async function testDirectSources() {
    const raw = 'https://raw.githubusercontent.com/example/lists/main/ipv4.txt';
    const alias = 'https://github.com/example/lists/blob/main/ipv4.txt';
    const cdn = 'https://cdn.jsdelivr.net/gh/example/lists@main/%69pv4.txt';
    const other = 'https://raw.githubusercontent.com/example/lists/main/extra.txt';
    const existing = [raw, alias, cdn].join(' ');
    let written;
    const direct = create(E, translate, faq, disclosure,
        async () => ({ content: 'DIRECT_SUBNETS_URL=' + existing + '\n', revisions: { settings: 'initial' } }),
        { ...utils, isLightTheme: () => true, async writeConfigFileChecked(_path, data) { written = data; return 'saved'; } }
    ).createDirectSubnetsSection('', existing, { revision: 'initial' });
    const addSource = find(direct.cards[1], node => node.tag === 'button' && node.children[0] === 'Add');
    const rows = find(direct.cards[1], node => node.attrs.class === 'asclash-subnet-source-rows');
    assert.equal(direct.requestedUrl(), raw);
    assert.equal(rows.children.length, 1);
    direct.url.value = cdn;
    direct.url.attrs.input();
    assert.equal(addSource.disabled, true);
    direct.url.value = 'https://github.com/example/lists/blob/main/%2e%2e/ipv4.txt';
    direct.url.attrs.input();
    assert.equal(addSource.disabled, true);
    direct.url.value = other;
    direct.url.attrs.input();
    assert.equal(addSource.disabled, false);
    await addSource.attrs.click();
    assert.ok(find(direct.cards[1], node => node.dataset?.tone === 'success'));
    assert.equal(written, 'DIRECT_SUBNETS_URL=' + raw + ' ' + other + '\n');
    assert.equal(rows.children.length, 2);

    direct.saved(alias + ' ' + raw);
    assert.equal(direct.requestedUrl(), alias);
    find(rows, node => node.attrs['aria-label'] === 'Remove').attrs.click();
    assert.equal(direct.requestedUrl(), '');
    assert.equal(rows.children.length, 0);
    console.log('DIRECT source controls deduplicate aliases, preserve the first configured link and save distinct files.');
}

testDirectSources().catch(error => {
    console.error(error);
    process.exitCode = 1;
});

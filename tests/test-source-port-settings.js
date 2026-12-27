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
        tag, attrs: { ...attrs }, style: { setProperty(name, value) { this[name] = value; } },
        dataset: {}, value: '', children: Array.isArray(content) ? content : [content],
        addEventListener(name, callback) { this.attrs[name] = callback; },
        setAttribute(name, value) { this.attrs[name] = value; },
        removeAttribute(name) { delete this.attrs[name]; },
        appendChild(child) { this.children.push(child); },
        replaceChildren(...items) { this.children = items; },
        focus() { this.focused = true; },
        getBoundingClientRect() { return { top: this.top ?? 0 }; },
        scrollIntoView() { this.scrolled = true; }
    };
    if (tag === 'select')
        node.value = node.children.find(option => 'selected' in option.attrs)?.attrs.value || '';
    return node;
}
const translate = s => s.includes('%s') ? { format: arg => s.replace('%s', arg) } : s;
const create = new Function('E', '_', 'settingsFaq', 'readSettingsSnapshot', 'view_asclash_utils',
    'IntersectionObserver', 'document', 'getComputedStyle', 'ResizeObserver', 'window',
    `const requestAnimationFrame = callback => window.mount = callback;
    const MutationObserver = class { observe() {} disconnect() {} };
    const PANEL_BORDER_ITEM = '#444', PANEL_ITEM_BG = '#222', PANEL_TEXT = '#ddd', SETTINGS_SUBHEADING_STYLE = '';
    const PANEL_BORDER = '#666', PANEL_MUTED_TEXT = '#999', SETTINGS_DESCRIPTION_STYLE = '';
    ${source.match(/const DEFAULT_DIRECT_SUBNETS = .*;/)[0]}
    const settingsCardStyle = () => 'margin:10px;';
    ${slice('function normalizeDhcpIPv4', 'async function getPermanentDhcpDevices')}
    ${slice('function normalizeDirectSourcePorts', 'async function loadSettings')}
    ${slice('function settingsIcon', 'function uniqueGithubSubnetLists')}
    ${slice('function uniqueGithubSubnetLists', 'function updateDiagnosticsMenu')}
    ${slice('function bindInstantPreference', 'function updateInterfaceCheckboxes')}
    return { createDirectSourcePortsSection, createDirectSubnetsSection, renderSettingsLayout, renderQuicPolicyStatus,
        revealSettingsField, createAdditionalSettings };`);
const faq = (id, heading, details) => E('section', { id }, [heading, details]);
let resizeHeader;
const win = { addEventListener(name, fn) { this[name] = fn; }, removeEventListener(name) { delete this[name]; } };
const header = { offsetHeight: 42 };
const headerStyle = { position: 'sticky', top: '0px' };
class ResizeObserver {
    constructor(callback) { resizeHeader = callback; }
    observe() {}
    disconnect() {}
}
const controls = create(E, translate, faq, undefined, { ...utils, isLightTheme: () => false }, undefined,
    { createElementNS: (_, name) => E(name), querySelector() { return header; } },
    () => headerStyle, ResizeObserver, win);
function find(node, predicate) {
    if (typeof node !== 'object' || node === null) return undefined;
    if (predicate(node)) return node;
    return node.children.map(child => find(child, predicate)).find(Boolean);
}
const view = controls.createDirectSourcePortsSection('tcp:6881');
const network = E('section', { id: 'subnet-card' }, 'Subnets');
const github = E('section', { id: 'github-card' }, 'GitHub subnet list');
const devices = E('section', { id: 'devices-card' }, 'Devices');
const apply = E('div', { id: 'save-and-restart' });
const footer = E('footer');
const page = controls.renderSettingsLayout([
    { key: 'bypass', title: 'Traffic that bypasses the core', content: [devices, network, github, view.element] },
    { key: 'apply', title: 'Saving and restarting', content: [apply] }
], footer);
const [layout, applyGroup, pageFooter] = page.children;
const [navigation, bypassGroup] = layout.children;
const shortcut = navigation.children[0];
assert.equal(navigation.children.length, 1, 'Sticky actions need no shortcut');
assert.equal(shortcut.attrs['aria-controls'], 'asclash-settings-bypass');
assert.equal(shortcut.attrs['aria-current'], 'location');
page.isConnected = true;
navigation.offsetHeight = 60;
applyGroup.offsetHeight = 85;
win.mount();
assert.equal(page.style['--as-nav'], '60px');
assert.equal(page.style['--as-bottom'], '85px');
assert.equal(page.style['--as-top'], '42px');
header.offsetHeight = 74;
headerStyle.position = 'fixed';
resizeHeader();
assert.equal(page.style['--as-top'], '74px');
headerStyle.position = 'static';
resizeHeader();
assert.equal(page.style['--as-top'], '0px');
assert.equal(bypassGroup.tag, 'section');
assert.equal(bypassGroup.hidden, false);
assert.deepEqual(bypassGroup.children[1].children, [devices, network, github, view.element]);
assert.equal(applyGroup.tag, 'section', 'Save and restart must always be visible');
assert.equal(applyGroup.children[1], apply);
assert.equal(pageFooter, footer);
const draftPortInput = view.input;
shortcut.attrs.click();
assert.equal(bypassGroup.scrolled, true);
assert.equal(shortcut.attrs['aria-current'], 'location');
const multiple = controls.renderSettingsLayout([
    { key: 'interception', title: 'Traffic', content: [view.element] },
    { key: 'dns', title: 'DNS', content: [] },
    { key: 'apply', title: 'Actions', content: [apply] }
], footer);
const [nav, first, second] = multiple.children[0].children;
assert.equal(first.hidden, false);
assert.equal(second.hidden, true);
draftPortInput.value = '65535';
nav.children[1].attrs.click();
assert.equal(first.hidden, true);
assert.equal(second.hidden, false);
assert.equal(nav.children[1].attrs['aria-current'], 'location');
assert.equal(nav.children[0].attrs['aria-current'], undefined);
draftPortInput.closest = () => first;
first.dispatchEvent = event => first.attrs[event.type]();
controls.revealSettingsField(draftPortInput);
assert.equal(first.hidden, false);
assert.equal(second.hidden, true);
assert.equal(draftPortInput.focused, true);
assert.equal(draftPortInput.value, '65535');
draftPortInput.value = '';
const quic = E('div');
quic.replaceChildren = (...children) => { quic.children = children; };
controls.renderQuicPolicyStatus(quic, true, false);
assert.equal(quic.dataset.tone, 'warning');
assert.deepEqual(quic.children.map(child => child.children[0]),
    ['Saved QUIC policy: QUIC blocked', 'Last firewall check: QUIC allowed', 'Restart required']);
controls.renderQuicPolicyStatus(quic, true, null);
assert.equal(quic.dataset.tone, 'info');
assert.deepEqual(quic.children.map(child => child.children[0]),
    ['Saved QUIC policy: QUIC blocked', 'Last firewall check: Not checked']);
controls.renderQuicPolicyStatus(quic, true, true);
assert.deepEqual(quic.children.map(node => node.textContent || node.children.join('')), ['Saved and active: QUIC blocked']);
assert.deepEqual(utils.extractSmartGroupNames(`
templates:
  smart: &smart { type: smart }
proxy-groups:
  - name: Inline
    type: smart
  - { name: Alias, <<: *smart }
  - { name: Explicit override, <<: *smart, type: select }
  - name: Fallback
    type: smart-fallback
  - name: Comment
    type: select # type: smart
mode: rule
rules:
  - { name: Unrelated, type: smart }
`), ['Inline', 'Alias']);
for (const groups of [null, [], ['Inline']]) {
    const { dns, preferences, quicStatus } = controls.createAdditionalSettings(
        false, false, false, true, false, 1053, false, null, true, true, false, false, groups);
    const smartWeights = find(preferences, node => node.attrs.id === 'show_smart_weights');
    assert.equal(smartWeights.checked, true, 'Keep the saved Smart weights preference even when no Smart group is available');
    assert.equal(smartWeights.disabled, !groups?.length);
    assert.equal(typeof smartWeights.attrs.change === 'function', !!groups?.length);
    const quicCard = dns.children.find(card => find(card, node => node.attrs.id === 'block_quic'));
    assert.ok(quicCard.children.includes(quicStatus), 'QUIC policy feedback belongs inside the QUIC card');
    assert.match(quicCard.attrs.style, /border:1px solid.*background:/, 'DNS options retain their card surfaces');
}
const initialPorts = view.entries();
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
input.value = '65536';
assert.equal(view.getPorts(), null);
view.restore(initialPorts);
assert.equal(input.value, '');
assert.equal(input.attrs['aria-invalid'], undefined);
assert.deepEqual(view.entries(), ['tcp:6881']);
console.log('Source-port controls support adding, editing, merging and removing rules without silently accepting invalid ports.');

async function testDirectSources() {
    const raw = 'https://raw.githubusercontent.com/example/lists/main/ipv4.txt';
    const alias = 'https://github.com/example/lists/blob/main/ipv4.txt';
    const cdn = 'https://cdn.jsdelivr.net/gh/example/lists@main/%69pv4.txt';
    const other = 'https://raw.githubusercontent.com/example/lists/main/extra.txt';
    const existing = [raw, alias, cdn].join(' ');
    let written;
    const direct = create(E, translate, faq,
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

    const savedManual = direct.entries();
    direct.input.value = '203.0.113.0/24';
    assert.equal(direct.hasDraft(), true);
    assert.ok(direct.getSubnets().includes('203.0.113.0/24'));
    direct.restore(savedManual);
    assert.deepEqual(direct.entries(), savedManual);
    assert.equal(direct.requestedUrl(), raw + ' ' + other, 'Discard retains instantly saved GitHub additions');
    assert.equal(direct.hasDraft(), false);
    direct.saved(alias + ' ' + raw);
    assert.equal(direct.requestedUrl(), alias);
    find(rows, node => node.attrs['aria-label'] === 'Remove').attrs.click();
    assert.equal(direct.requestedUrl(), '');
    assert.equal(rows.children.length, 0);
    assert.ok(direct.hasDraft());
    direct.restore(savedManual);
    assert.equal(direct.requestedUrl(), alias);
    console.log('DIRECT source controls deduplicate aliases, preserve the first configured link and save distinct files.');
}

testDirectSources().catch(error => {
    console.error(error);
    process.exitCode = 1;
});

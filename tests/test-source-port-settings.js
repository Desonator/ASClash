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
        tag, id: attrs?.id, attrs: { ...attrs }, style: { setProperty(name, value) { this[name] = value; } },
        dataset: {}, value: '', children: Array.isArray(content) ? content : [content],
        addEventListener(name, callback) { this.attrs[name] = callback; },
        dispatchEvent(event) { this.attrs[event.type]?.(event); },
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
    `const PANEL_BORDER_ITEM = '#444', PANEL_ITEM_BG = '#222', PANEL_TEXT = '#ddd', SETTINGS_SUBHEADING_STYLE = '';
    const PANEL_BORDER = '#666', PANEL_MUTED_TEXT = '#999', SETTINGS_DESCRIPTION_STYLE = '';
    ${slice('function normalizeDirectSourcePorts', 'async function loadSettings')}
    ${slice('function settingsControl', 'function createFlowOffloadControls')}
    ${slice('function settingsChanged', 'function settingsCardStyle')}
    ${slice('function renderSettingsLayout', 'function uniqueGithubSubnetLists')}
    ${slice('function uniqueGithubSubnetLists', 'function updateDiagnosticsMenu')}
    ${slice('function bindInstantPreference', 'function updateInterfaceCheckboxes')}
    return { createDirectSourcePortsSection, createDirectSubnetsSection, renderSettingsLayout, renderQuicPolicyStatus,
        revealSettingsField, createAdditionalSettings };`);
const faq = (id, heading, details) => E('section', { id }, [heading, details]);
let observed, changeVisibility, resizeTarget, resizeHeader, scroll;
const win = {
    addEventListener(name, callback) { assert.equal(name, 'scroll'); scroll = callback; },
    removeEventListener() { scroll = null; }
};
const header = { offsetHeight: 42 };
const headerStyle = { position: 'sticky', top: '0px' };
class IntersectionObserver {
    constructor(callback) { changeVisibility = callback; }
    observe(marker) { observed = marker; }
}
class ResizeObserver {
    constructor(callback) { resizeHeader = callback; }
    observe(target) { resizeTarget = target; }
    disconnect() { resizeTarget = null; }
}
const controls = create(E, translate, faq, undefined, { ...utils, isLightTheme: () => false }, IntersectionObserver,
    { querySelector(selector) { assert.equal(selector, 'body > header'); return header; } },
    element => element === header ? headerStyle : { scrollMarginTop: '106px' }, ResizeObserver, win);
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
    { key: 'bypass', title: 'Traffic that bypasses the core', description: 'Device, subnet and port rules',
        selected: () => ['Source ports: ' + view.countPorts()], content: [devices, network, github, view.element] },
    { key: 'apply', title: 'Saving and restarting', content: [apply] }
], footer, () => {});
const [marker, navigation, bypassGroup, applyGroup, pageFooter] = page.children;
const shortcut = navigation.children[0].children[0];
assert.deepEqual(shortcut.children.map(option => option.attrs.value), ['', 'bypass', 'apply']);
assert.equal(observed, marker);
assert.ok(Object.hasOwn(navigation.attrs, 'hidden'));
marker.isConnected = true;
page.isConnected = true;
applyGroup.top = 400;
changeVisibility([{ isIntersecting: false, boundingClientRect: { top: -15 }, rootBounds: { top: 0 } }]);
assert.equal(navigation.hidden, false, 'Quick access appears when the marker scrolls above the viewport');
assert.equal(page.style['--asclash-settings-sticky-top'], '42px', 'Quick access sits below the sticky LuCI header');
assert.equal(resizeTarget, header);
assert.equal(shortcut.value, 'bypass', 'The quick menu shows the visible category');
applyGroup.top = 100;
scroll();
assert.equal(shortcut.value, 'apply', 'Scrolling updates the current category');
header.offsetHeight = 74;
headerStyle.position = 'fixed';
resizeHeader();
assert.equal(page.style['--asclash-settings-sticky-top'], '74px', 'The offset follows the header height');
headerStyle.position = 'static';
resizeHeader();
assert.equal(page.style['--asclash-settings-sticky-top'], '0px', 'A scrolling header needs no reserved space');
changeVisibility([{ isIntersecting: true }]);
assert.equal(navigation.hidden, true, 'Quick access hides at the start of the page');
assert.equal(resizeTarget, null);
assert.equal(scroll, null);
assert.equal(bypassGroup.tag, 'details');
assert.ok(!bypassGroup.open && !Object.hasOwn(bypassGroup.attrs, 'open'));
assert.ok(find(bypassGroup.children[1], node => node.children[0] === 'Device, subnet and port rules'));
assert.deepEqual(bypassGroup.children[1].children.slice(1), [devices, network, github, view.element]);
assert.equal(applyGroup.tag, 'section', 'Save and restart must always be visible');
assert.equal(applyGroup.children[1], apply);
assert.equal(pageFooter, footer);
const summaryPortInput = view.input;
const closedSummary = bypassGroup.children[0];
summaryPortInput.value = '65535';
bypassGroup.attrs.toggle();
assert.equal(summaryPortInput.value, '65535', 'Summary reads must leave the draft intact');
assert.deepEqual(view.draft(), ['tcp:6881', 'both:65535']);
assert.equal(closedSummary.children[1].textContent, 'Source ports: 1');
summaryPortInput.value = '';
shortcut.value = 'bypass';
shortcut.attrs.change();
assert.equal(bypassGroup.open, true);
assert.equal(bypassGroup.scrolled, true);
assert.equal(bypassGroup.focused, true);
assert.equal(shortcut.value, 'bypass');
bypassGroup.open = false;
summaryPortInput.closest = () => bypassGroup;
controls.revealSettingsField(summaryPortInput);
assert.equal(bypassGroup.open, true);
assert.equal(summaryPortInput.focused, true);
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
assert.deepEqual(quic.children.map(child => child.children[0]),
    ['Saved QUIC policy: QUIC blocked', 'Firewall matches saved settings']);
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
    assert.equal(preferences.attrs.class, 'asclash-settings-rows');
    assert.ok(find(dns, node => node.tag === 'label' && node.attrs.for === 'block_quic' &&
        node.attrs.class === 'asclash-settings-control'), 'QUIC uses the same checkbox alignment as other options');
    const quicCard = dns.children.find(card => find(card, node => node.attrs.id === 'block_quic'));
    assert.ok(quicCard.children.includes(quicStatus), 'QUIC policy feedback belongs inside the QUIC card');
}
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

function checkSettingsDraft() {
    const createDraft = new Function('E', '_', 'readNetworkDraft', 'directSubnetsSection', 'directSourcePortsSection',
        slice('        const readDraft =', '        const modeRadios =') +
        '\nreturn { draftNotice, readDraft, updateDraftStatus, accept: snapshot => { savedDraft = snapshot; } };');
    const network = { blockQuic: true, selectedDirectDevices: [] };
    let ports = [], unsavedSources = false;
    const monitor = createDraft(E, translate, () => network, {
        draft: () => [], hasUnsavedSources: () => unsavedSources
    }, { draft: () => ports });
    function checkHidden(expected) {
        monitor.updateDraftStatus();
        assert.equal(monitor.draftNotice.hidden, expected);
    }
    checkHidden(true);
    network.blockQuic = false;
    checkHidden(false);
    network.blockQuic = true;
    checkHidden(true);
    ports = ['tcp:443'];
    checkHidden(false);
    const submitted = monitor.readDraft();
    checkHidden(false); // A failed apply does not replace the saved snapshot.
    network.blockQuic = false;
    monitor.accept(submitted);
    checkHidden(false); // Edits made while a save is running are still pending.
    network.blockQuic = true;
    checkHidden(true);
    unsavedSources = true;
    checkHidden(false);
}

checkSettingsDraft();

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
    assert.equal(direct.hasUnsavedSources(), false);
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
    assert.equal(direct.hasUnsavedSources(), false, 'Adding the link persists it separately from Save Settings');

    direct.saved(alias + ' ' + raw);
    assert.equal(direct.requestedUrl(), alias);
    find(rows, node => node.attrs['aria-label'] === 'Remove').attrs.click();
    assert.equal(direct.requestedUrl(), '');
    assert.equal(rows.children.length, 0);
    assert.equal(direct.hasUnsavedSources(), true, 'Removing a link is staged for Save Settings');
    direct.saved('');
    assert.equal(direct.hasUnsavedSources(), false);
    console.log('DIRECT source controls deduplicate aliases, preserve the first configured link and save distinct files.');
}

testDirectSources().catch(error => {
    console.error(error);
    process.exitCode = 1;
});

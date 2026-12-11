'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname,
    '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/settings.js'), 'utf8');
const slice = (from, to) => source.slice(source.indexOf(from), source.indexOf(to));
function E(tag, attrs, content) {
    const node = {
        tag, attrs: { ...attrs }, style: {}, value: '', children: Array.isArray(content) ? content : [content],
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
const create = new Function('E', '_', 'settingsFaq', 'settingsDisclosure',
    `const PANEL_BORDER_ITEM = '#444', PANEL_ITEM_BG = '#222', PANEL_TEXT = '#ddd', SETTINGS_SUBHEADING_STYLE = '';
    const PANEL_BORDER = '#666';
    const settingsCardStyle = () => 'margin:10px;';
    ${slice('function normalizeDirectSourcePorts', 'async function loadSettings')}
    ${slice('function bypassCardStyle', 'function createDirectSubnetsSection')}
    ${slice('function createBypassDisclosure', 'function updateDiagnosticsMenu')}
    return { createDirectSourcePortsSection, createBypassDisclosure };`)(E, translate,
    (id, heading, details) => E('section', { id }, [heading, details]),
    (title, content) => E('details', { title }, content));
function find(node, predicate) {
    if (typeof node !== 'object' || node === null) return undefined;
    if (predicate(node)) return node;
    return node.children.map(child => find(child, predicate)).find(Boolean);
}
const view = create.createDirectSourcePortsSection('tcp:6881');
const network = E('section', { id: 'subnet-card' }, 'Subnets');
const github = E('section', { id: 'github-card' }, 'GitHub subnet list');
const combined = create.createBypassDisclosure({ cards: [network, github] }, view);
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

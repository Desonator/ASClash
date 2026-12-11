'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname,
    '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/settings.js'), 'utf8');
const slice = (from, to) => source.slice(source.indexOf(from), source.indexOf(to));
function E(tag, attrs, content) {
    const node = {
        tag, attrs: { ...attrs }, value: '', children: Array.isArray(content) ? content : [content],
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
const create = new Function('E', '_', 'settingsDisclosure',
    slice('function normalizeDirectSourcePorts', 'async function loadSettings') +
    slice('function createDirectSourcePortsSection', 'function createDirectSubnetsSection') +
    'return createDirectSourcePortsSection;')(E, translate, (title, children) => E('section', { title }, children));
function find(node, predicate) {
    if (typeof node !== 'object' || node === null) return undefined;
    if (predicate(node)) return node;
    return node.children.map(child => find(child, predicate)).find(Boolean);
}
const view = create('tcp:6881');
const input = find(view.element, node => node.tag === 'input');
const protocol = find(view.element, node => node.attrs['aria-label'] === 'Protocol for new source ports');
const add = find(view.element, node => node.tag === 'button' && node.children[0] === 'Add source ports');

assert.deepEqual(view.getPorts(), ['tcp:6881']);
protocol.value = 'udp';
input.value = '6881, 65535 53';
add.attrs.click();
assert.deepEqual(view.getPorts(), ['udp:53', 'both:6881', 'udp:65535']);
const rowSelect = find(view.element, node => node.attrs['aria-label'] === 'Protocol for source port 6881');
rowSelect.attrs.change({ target: { value: 'tcp' } });
assert.deepEqual(view.getPorts(), ['udp:53', 'tcp:6881', 'udp:65535']);
find(view.element, node => node.attrs['aria-label'] === 'Remove source port 53').attrs.click();
assert.deepEqual(view.getPorts(), ['tcp:6881', 'udp:65535']);
input.value = '65536';
assert.equal(view.getPorts(), null);
assert.equal(input.attrs['aria-invalid'], 'true');
input.value = '1';
input.attrs.keydown({ key: 'Enter', preventDefault() {} });
assert.deepEqual(view.getPorts(), ['udp:1', 'tcp:6881', 'udp:65535']);
assert.equal(input.attrs['aria-invalid'], undefined);
console.log('Source-port controls support adding, editing, merging and removing rules without silently accepting invalid ports.');

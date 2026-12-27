'use strict';

const fs = require('node:fs');
const assert = require('node:assert/strict');
const path = require('node:path');
const file = path.join(__dirname, '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/config.js');
const source = fs.readFileSync(file, 'utf8');
const diff = new Function(source.slice(source.indexOf('function yamlChanges('),
    source.indexOf('function renderYamlChanges(')) + '\nreturn yamlChanges;')();

function verify(before, after) {
    const delta = diff(before, after);
    const { left, right, groups } = delta;
    let pos = 0;
    const rebuilt = [];
    for (const { x, y, u, v } of groups) {
        assert(x >= pos && u >= x && v >= y);
        for (const line of left.slice(pos, x)) rebuilt.push(line);
        for (const line of right.slice(y, v)) rebuilt.push(line);
        pos = u;
    }
    assert.deepEqual(rebuilt.concat(left.slice(pos)), right);
    return delta;
}
assert.equal(verify('a\r\nb', 'a\nb').groups.length, 0);
assert.equal(verify('', 'a').added, 1);
assert.equal(verify('a', '').removed, 1);
assert.equal(verify('a\nold\nb\nc\nd', 'a\nnew\nb\nc').groups.length, 2);
verify('x\nx\nb\nx', 'x\nb\nx\nx');
verify('a\nb\nc', 'c\na\nb');
verify('a\n', 'a');
verify('mode: rule\n# keep', 'mode: global\n# keep\nrouting-mark: 2');
verify('repeat\n'.repeat(60001), 'other\n'.repeat(60001));
console.log('YAML preview diff reconstruction passed.');

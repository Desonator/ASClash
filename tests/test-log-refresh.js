'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname,
    '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/log.js'), 'utf8');
const prefix = 'Tue Dec  8 21:13:06 2026 daemon.info ';
const rule = prefix + 'clash-rules[$]: Firewall policy applied';
const currentRule = prefix + 'clash-rules[123]: Firewall policy applied';
const quotedTag = prefix + 'dnsmasq[321]: daemon.err clash[321]: Quoted message';
let error = false;
let statError = false;
let reads = 0;
let extra = [];
let callback;
let register;
let removed;
let feedback;
let output;
const view = vm.runInNewContext(`
    (function () {
        ${source}
    })()
`, {
    view: { extend: value => value },
    fs: {
        async stat(file) { if (statError) throw Error('RPC unavailable'); return { path: file }; },
        async exec_direct() {
            reads++;
            if (error) throw Error('RPC unavailable');
            return [rule, currentRule, quotedTag, ...extra, ...Array.from({ length: 420 }, (_, i) =>
                prefix + 'dnsmasq[321]: Unrelated warning mentioning clash ' + i)].join('\n');
        }
    },
    L: { resolveDefault(promise, fallback) { return promise.catch(() => fallback); } },
    poll: { add(fn) { callback = fn; }, remove(fn) { removed = fn; } },
    setTimeout(fn) { register = fn; },
    queueMicrotask,
    document: { hidden: false },
    view_asclash_utils: { formatClashLogMessage: message => message, createVersionFooter: () => ({}) },
    _: message => ({ toString: () => message, format: value => message.replace('%s', value) }),
    E(tag, attrs, children) {
        const node = { isConnected: true, attrs, children, textContent: '', scrollHeight: 500, clientHeight: 100, scrollTop: 0, addEventListener() {} };
        if (tag === 'select') node.value = children[0].attrs.value;
        if (tag === 'pre') output = node;
        if (attrs.role === 'status') feedback = node;
        return node;
    }
});

(async () => {
    const root = view.render(await view.load());
    assert.equal(callback, undefined);
    register();
    await callback();
    assert.equal(output.textContent.match(/Firewall policy applied/g)?.length, 2);
    assert.ok(output.textContent.includes('[clash-rules]'));
    assert(!output.textContent.includes('Quoted message'));
    error = true;
    await callback();
    assert.match(feedback.textContent, /RPC unavailable/);
    error = false;
    await callback();
    assert.equal(feedback.textContent, '');
    assert.equal(output.textContent.match(/Firewall policy applied/g)?.length, 2);
    root.isConnected = false;
    await callback();
    assert.equal(removed, callback);
    assert.equal(reads, 3);
    statError = true;
    view.render(await view.load());
    register();
    await callback();
    assert.match(feedback.textContent, /logread/);
    assert.equal(reads, 3);
    statError = false;
    await callback();
    assert.equal(feedback.textContent, '');
    assert.equal(reads, 4);
    assert.match(output.textContent, /Firewall policy applied/);
    assert.equal(output.scrollTop, 500);
    output.scrollTop = 42;
    extra.push(prefix + 'clash[123]: New entry');
    await callback();
    assert.match(output.textContent, /New entry/);
    assert.equal(output.scrollTop, 42);
    output.scrollTop = 400;
    extra.push(prefix + 'clash[123]: Latest entry');
    await callback();
    assert.equal(output.scrollTop, 500);
    const parse = vm.runInNewContext(source.slice(0, source.indexOf('return view.extend(')) + '\nlatestClashLogLines');
    const history = parse(Array.from({ length: 405 }, (_, i) => prefix + 'clash[123]: message ' + i).join('\n'));
    assert.equal(history.length, 400);
    assert.ok(history[0].endsWith('message 5'));
    assert.ok(history.at(-1).endsWith('message 404'));
    const processLine = vm.runInNewContext(source.slice(0, source.indexOf('return view.extend(')) + '\nprocessLogLine', {
        view_asclash_utils: { formatClashLogMessage: message => message }
    });
    assert.equal(processLine(prefix + 'clash[123]: Config changed: level=error').level, 'info');
    assert.equal(processLine(prefix + 'clash[123]: time="2026-12-08T21:13:06Z" level=error msg="test"').level, 'error');
    assert.equal(processLine(prefix.replace('daemon.info', 'daemon.err') + 'clash-rules[123]: Provider failed, expected level=info').level, 'err');
    console.log('Log tags, bounded matching history and RPC recovery passed.');
})().catch(err => {
    console.error(err);
    process.exitCode = 1;
});

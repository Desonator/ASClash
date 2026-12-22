'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname,
    '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/log.js'), 'utf8');
const utils = fs.readFileSync(path.join(__dirname,
    '../luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/utils.js'), 'utf8');
const logUtils = vm.runInNewContext(utils.slice(utils.indexOf('function unescapeLogString'), utils.indexOf('function stripClashLogPrefix')) +
    utils.slice(utils.indexOf('const proxyModeLabels'), utils.indexOf('const callServiceList')) +
    utils.slice(utils.indexOf('function viewStyles('), utils.indexOf('function createVersionFooter(')) +
    '\n({ viewStyles, createExpandButton, clashLogSources, parseClashLogEntry, isClashLogError, isClashLogWarning, formatClashLogMessage })',
    { _: message => message, E: (tag, attrs) => ({ tag, attrs }) });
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
let output, search, count, state, pause, copy, copied;
const filters = [];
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
    navigator: { clipboard: { writeText: async text => { copied = text; } } },
    view_asclash_utils: { ...logUtils, isLightTheme: () => true, createVersionFooter: () => ({}) },
    _: message => ({ toString: () => message, format: (...values) => message.replace(/%[sd]/g, () => values.shift()) }),
    E(tag, attrs, children) {
        const node = { isConnected: true, attrs, children, textContent: '', scrollHeight: 500, clientHeight: 100, scrollTop: 0,
            value: '', setAttribute(key, value) { this.attrs[key] = value; },
            replaceChildren(...nodes) {
                const text = item => Array.isArray(item) ? item.map(text).join('') :
                    typeof item === 'string' ? item : text(item?.children || '');
                this.textContent = text(nodes);
            },
            addEventListener(name, fn) { this[name] = fn; } };
        if (tag === 'select') {
            node.value = children[0].attrs.value;
            filters.push(node);
        }
        if (tag === 'input') search = node;
        if (tag === 'button' && attrs['aria-pressed']) pause = node;
        if (tag === 'button' && attrs.disabled) copy = node;
        if (attrs.class === 'asclash-log-state') state = node;
        if (attrs.class === 'asclash-log-count') count = node;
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
    assert.equal(state.attrs['data-state'], 'error');
    assert.match(output.textContent, /Firewall policy applied/);
    error = false;
    await callback();
    assert.equal(state.attrs['data-state'], 'live');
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
    const [sourceFilter, levelFilter] = filters.slice(-2);
    for (const tag of ['asclash-config-save', 'asclash-config-source', 'asclash-update', 'asclash-kernel-install', 'asclash-fw4']) {
        assert.ok(sourceFilter.children.some(option => option.attrs.value === tag));
        extra.push(prefix.replace('daemon.info', 'daemon.err') + tag + '[23]: Failed operation');
    }
    extra.push(prefix + 'clash[123]: WARN[0000] Core warning');
    extra.push(prefix + 'clash[123]: TRAC[0000] Core trace');
    extra.push(prefix + 'asclash-unknown[23]: Lookalike source');
    await callback();
    assert.match(output.textContent, /\[WARNING\] Core warning/);
    assert.doesNotMatch(output.textContent, /Core trace|Lookalike source/);
    levelFilter.value = 'warnings';
    levelFilter.change();
    assert.match(output.textContent, /Core warning/);
    assert.doesNotMatch(output.textContent, /Failed operation|Firewall policy applied/);
    levelFilter.value = 'error';
    levelFilter.change();
    assert.match(output.textContent, /\[asclash-fw4\] \[ERR\]/);
    assert.doesNotMatch(output.textContent, /Core warning|Firewall policy applied/);
    sourceFilter.value = 'asclash-config-source';
    sourceFilter.change();
    assert.match(output.textContent, /\[asclash-config-source\] \[ERR\]/);
    assert.doesNotMatch(output.textContent, /asclash-fw4/);
    pause.attrs.click();
    assert.equal(pause.attrs['data-action'], 'resume');
    assert.equal(state.attrs['data-state'], 'paused');
    const beforeSearch = reads;
    search.value = '  ASCLASH-CONFIG-SOURCE ';
    search.input();
    assert.match(output.textContent, /asclash-config-source/);
    assert.match(count.textContent, /^Showing 1 of /);
    await copy.attrs.click();
    assert.equal(copied, output.textContent);
    search.value = '.*';
    search.input();
    assert.equal(copy.disabled, true);
    assert.match(count.textContent, /^Showing 0 of /);
    search.value = '';
    search.input();
    assert.equal(copy.disabled, false);
    await callback();
    assert.equal(reads, beforeSearch);
    pause.attrs.click();
    assert.equal(pause.attrs['data-action'], 'pause');
    assert.equal(state.attrs['data-state'], 'live');
    assert.equal(reads, beforeSearch + 1);
    const parse = vm.runInNewContext(source.slice(0, source.indexOf('return view.extend(')) + '\nlatestClashLogLines',
        { view_asclash_utils: logUtils });
    const history = parse(Array.from({ length: 405 }, (_, i) => prefix + 'clash[123]: message ' + i).join('\n'));
    assert.equal(history.length, 400);
    assert.ok(history[0].endsWith('message 5'));
    assert.ok(history.at(-1).endsWith('message 404'));
    const processLine = vm.runInNewContext(source.slice(0, source.indexOf('return view.extend(')) + '\nprocessLogLine', {
        view_asclash_utils: logUtils
    });
    assert.equal(processLine(prefix + 'clash[123]: Config changed: level=error').level, 'info');
    assert.equal(processLine(prefix + 'clash[123]: time="2026-12-08T21:13:06Z" level=error msg="test"').level, 'error');
    assert.equal(processLine(prefix.replace('daemon.info', 'daemon.err') + 'clash-rules[123]: Provider failed, expected level=info').level, 'err');
    console.log('Log tags, bounded matching history and RPC recovery passed.');
})().catch(err => {
    console.error(err);
    process.exitCode = 1;
});

const fs = require('fs');
const path = require('path');
const assert = require('assert');
const vm = require('vm');

const root = path.resolve(__dirname, '..');
const kernel = fs.readFileSync(path.join(root, 'luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/kernel.js'), 'utf8');
const status = fs.readFileSync(path.join(root, 'luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/status.js'), 'utf8');
const utilsSource = fs.readFileSync(path.join(root, 'luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/utils.js'), 'utf8');

// A previous confirmation must never dismiss a later failure.
{
    let timer;
    const alert = vm.runInNewContext(
        utilsSource.slice(utilsSource.indexOf('function createInlineAlert('), utilsSource.indexOf('function createOperationProgress(')) +
        '\ncreateInlineAlert(true)', {
            E: () => ({ style: {}, dataset: {}, isConnected: true }),
            _: text => text,
            setTimeout(fn) { timer = fn; return fn; },
            clearTimeout(id) { if (timer === id) timer = undefined; }
        });
    alert.show('Copied', 'success');
    timer();
    assert.strictEqual(alert.element.hidden, true);
    alert.show('Saved', 'success');
    assert.strictEqual(alert.element.ariaLive, 'polite');
    alert.show('Failed', 'error');
    assert.strictEqual(alert.element.ariaLive, 'assertive');
    assert.strictEqual(timer, undefined);
    assert.strictEqual(alert.element.hidden, false);
    alert.show('Completed', 'success', { detail: 'Review the result' });
    assert.strictEqual(timer, undefined);
}

// Simulate rebuilding the two provider cards while the DIRECT card updates in place.
function checkListDisclosureState() {
    const start = status.indexOf('const expandedLists =');
    const end = status.indexOf('let whitelistStats =', start);
    assert(start >= 0 && end > start);
    const bind = vm.runInNewContext(status.slice(start, end) + '\ncombineFaqWithHeading', {
        _: text => text
    });

    function renderCard(id, grouped = false) {
        const targets = grouped ? [{}, {}] : [{}];
        const attrs = {};
        let click, collapsed;
        const metric = {
            setAttribute(key, value) { attrs[key] = value; },
            addEventListener(type, handler) {
                assert.equal(type, 'click');
                click = handler;
            }
        };
        bind({
            id,
            classList: { toggle(key, state) {
                assert.equal(key, 'asc-folded');
                collapsed = state;
            } },
            querySelector: selector => selector === '.asclash-metric' ? metric : null,
            querySelectorAll: selector => selector.includes('.asclash-table-wrap') ? targets : []
        });
        return {
            toggle() { click(); },
            check(open) {
                assert.equal(collapsed, !open);
                assert.equal(attrs['aria-expanded'], String(open));
                assert.equal(metric.title, open ? 'Hide entries' : 'Show entries');
                assert.equal(attrs['aria-controls'], targets.map(node => node.id).join(' '));
                assert(targets.every(node => node.id.startsWith(id + '-')));
                assert.equal(new Set(targets.map(node => node.id)).size, targets.length);
            }
        };
    }

    const direct = renderCard('direct');
    let plain = renderCard('plain');
    let grouped = renderCard('grouped', true);
    for (const card of [direct, plain, grouped]) card.check(false);
    direct.toggle();
    grouped.toggle();
    plain.check(false);
    plain = renderCard('plain');
    grouped = renderCard('grouped', true);
    direct.check(true);
    grouped.check(true);
    plain.check(false);
    plain.toggle();
    grouped.toggle();
    renderCard('plain').check(true);
    renderCard('grouped', true).check(false);
    direct.check(true);
}
checkListDisclosureState();

const compareVersions = vm.runInNewContext(
    status.slice(status.indexOf('function compareASClashVersions('), status.indexOf('function createASClashUpdateSection(')) +
    '\ncompareASClashVersions'
);
assert.equal(compareVersions('4.8.6.4', '4.8.6.4~rc1'), 1);
assert.equal(compareVersions('4.8.6.4', '4.8.6.4_rc1'), 1);
assert.equal(compareVersions('4.8.6.4_rc1', '4.8.6.4~rc1'), 0);
assert.equal(compareVersions('4.8.6.3', '4.8.6.4~rc1'), -1);
assert.equal(compareVersions('4.8.6.4-rc-2', '4.8.6.4~rc1'), 1);
assert.equal(compareVersions('4.8.6.4', 'v4.8.6.4'), 0);

const kernelSection = kernel.slice(kernel.indexOf('function createKernelManagementSection('));
assert(!kernelSection.includes('window.location.reload()'), 'Kernel runtime badge polling must not reload the page');
assert(kernelSection.includes('updateRuntimeBadges(serviceBadge, kernelBadge, trafficBadge, observation)'), 'Kernel runtime badges must refresh independently');
assert(!kernelSection.includes('getRecoveryStatus('), 'Recovery monitoring is shown and polled on Diagnostics');

assert(status.includes('firewallContainer.replaceChildren(...buildFirewallSections())'), 'Firewall summaries must refresh their cards in place');
assert(status.includes('}, 30000);'), 'Firewall status polling should use a modest 30-second interval');
assert(status.includes('.asclash-table-wrap { overflow:visible; border-radius:4px; }'), 'Firewall tables must expand to fit all entries');
assert.match(status, /@container as-status \(max-width:640px\)[\s\S]*?\.asclash-status \.asclash-grouped-mobile \{ display:grid/,
    'Narrow cards must override the desktop rule hiding grouped providers');
assert(!status.includes('max-height:280px'), 'Firewall tables must not be clipped to a fixed height');
assert(!status.includes('position:sticky; top:0; z-index:1'), 'Table headers must not stick while the full page scrolls');

const mode = vm.runInNewContext(`
    ${utilsSource.slice(utilsSource.indexOf('function yamlScalar('), utilsSource.indexOf('function extractSmartGroupNames('))}
    detectFakeIpWhitelistMode;
`);
assert(mode(`dns:
  enable: true
# A commented setting at column zero is still a comment.
  enhanced-mode: fake-ip
  fake-ip-filter-mode: whitelist
rules:
  - MATCH,DIRECT`), 'Top-level comments inside DNS must not hide firewall tables');
assert(mode(`dns: # router DNS
  enable: true
  enhanced-mode: "fake-ip"
  fake-ip-filter-mode: 'rule' # selective fake IP`));
assert(mode('dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter-mode: blacklist'));
assert(!mode('dns:\n  enable: true\n  enhanced-mode: fake-ip'));
assert(!mode('dns:\n  enable: true\n  enhanced-mode: redir-host\n  fake-ip-filter-mode: blacklist'));
assert(!mode(`dns:
  enable: false
  enhanced-mode: fake-ip
  fake-ip-filter-mode: whitelist
  nested:
    enable: true`));
assert(!mode(`dns:
  enable: true
other:
  enhanced-mode: fake-ip
  fake-ip-filter-mode: whitelist`));
assert(!mode(''));

async function simulatePackageUpdate(initialPhase, initialCheckFailure = false, legacy = false) {
    let phase = initialPhase;
    let redraws = 0;
    const timers = [];
    let poll;
    let readCount = 0;
    let response;
    let checkFailure = initialCheckFailure;
    const clicks = [];
    const progressEvents = [];
    const starts = [];
    const createOperationProgress = new Function('_', utilsSource.slice(utilsSource.indexOf('function createOperationProgress('),
        utilsSource.indexOf('async function runClashServiceAction(')) + '\nreturn createOperationProgress;')(
        value => value.includes('%s') ? { format: text => value.replace('%s', text) } : value);
    const renderUpdateSection = vm.runInNewContext(`
        ${status.slice(status.indexOf('function createASClashUpdateSection('), status.indexOf('function createSmartWeightsSection('))}
        createASClashUpdateSection
    `, {
        document: { hidden: false },
        window: { location: { reload() { redraws++; } } },
        fs: {
            async exec(path, [command, version]) {
                assert.equal(path, '/opt/clash/bin/asclash-update');
                if (command === 'status') {
                    readCount++;
                    return { code: 0, stdout: await (response ?? phase) };
                }
                assert.equal(command, 'start');
                assert.equal(version, '4.8.6.2', 'Start must use exactly the offered release version');
                starts.push(version);
                phase = 'queued|' + version;
                return { code: 0, stdout: 'started' };
            }
        },
        view_asclash_utils: {
            ASCLASH_VERSION: '4.8.6.1',
            isLightTheme: () => true,
            createInlineAlert: () => ({ element: {}, show: (message, tone, data) => progressEvents.push({ message, tone, ...data }) }),
            createOperationProgress,
            async checkASClashPackageUpdate() {
                if (legacy) return 'legacy';
                if (checkFailure) throw Error('Release check unavailable');
                return '4.8.6.2';
            }
        },
        compareASClashVersions: (a, b) => a.localeCompare(b),
        _: (label) => ({ format: () => label }),
        E: (tag, attrs, children = []) => ({
            tag, attrs, children, isConnected: true, style: { display: attrs.style?.includes('display:none') ? 'none' : '' },
            addEventListener(event, callback) { if (event === "click") clicks.push(callback); },
            appendChild(child) { this.children.push(child); },
            setAttribute() {}
        }),
        setTimeout: (callback) => timers.push(callback),
        setInterval: (callback) => { poll = callback; return 1; },
        clearInterval() { poll = null; }
    });
    const badges = {}, serviceAlert = {}, restartButton = {}, toggleButton = {};
    const actions = { children: [restartButton, toggleButton], prepend(child) { this.children.unshift(child); } };
    const [header, , alert] = renderUpdateSection([badges, actions], serviceAlert).children;
    assert.equal(header.children[0].children, 'ASClash v4.8.6.1');
    assert.equal(header.children[1].tag, 'span');
    const [, , updateButton] = header.children;
    assert.deepEqual(Array.from(header.children.slice(3, 5)), [badges, actions]);
    assert.equal(header.children[5].attrs.class, 'asclash-version-help');
    assert.equal(header.children[1].attrs.tabindex, '0');
    const [checkButton] = actions.children;
    assert.deepEqual(actions.children, [checkButton, restartButton, toggleButton]);
    assert.match(checkButton.attrs.class, /\bcbi-button-action\b/);
    assert.equal(alert, serviceAlert);
    await timers.shift()();
    if (legacy) {
        assert.equal(header.children[1].textContent, 'ⓘ');
        assert.equal(updateButton.style.display, 'none');
        assert.equal(checkButton.style.display, 'none');
        assert.deepEqual(starts, []);
    }
    return {
        async retryFailedCheck() {
            assert.equal(checkButton.style.display, '');
            assert.equal(checkButton.disabled, false);
            assert.equal(updateButton.style.display, 'none');
            checkFailure = false;
            await clicks[0]();
            assert.equal(checkButton.style.display, 'none');
            assert.equal(updateButton.style.display, '');
        },
        async complete() {
            phase = 'verifying|4.8.6.2';
            await poll();
            assert.equal(progressEvents.at(-1).completed, 2);
            phase = 'installing|4.8.6.2';
            await poll();
            assert.equal(progressEvents.at(-1).completed, 3);
            assert.equal(progressEvents.at(-1).tone, 'pending');
            phase = 'done|4.8.6.2';
            await poll();
            if (poll) await poll();
            assert.equal(progressEvents.at(-1).completed, 4);
            assert.equal(progressEvents.at(-1).tone, 'success');
        },
        async failAndRetry(reason = 'failed', tone = 'error') {
            phase = reason + '|4.8.6.2';
            if (poll) await poll();
            assert.equal(poll, null);
            assert.equal(progressEvents.at(-1).tone, tone);
            assert.equal(checkButton.disabled, false);
            assert.equal(checkButton.style.display, '');
            assert.equal(updateButton.style.display, 'none');
            await clicks[0]();
            await clicks[1]();
            assert.deepEqual(starts, ['4.8.6.2']);
            assert.equal(typeof poll, "function", "Retry must rearm the polling interval");
        },
        async checkSlowRead() {
            let resolve;
            response = new Promise(done => { resolve = done; });
            const start = readCount;
            const pending = poll();
            const concurrent = poll();
            assert.equal(readCount - start, 1, "A slow status RPC must not overlap a second poll");
            resolve(phase);
            await Promise.all([pending, concurrent]);
            response = null;
        },
        flushReloads() {
            timers.splice(0).forEach((callback) => callback());
            return redraws;
        }
    };
}

const cidrReadHelper = status.slice(status.indexOf('function readStatusCidrFile('), status.indexOf('return view.extend('));
assert.strictEqual(vm.runInNewContext(cidrReadHelper + '\nformatEntryCount("21217")'), '21\u202f217');

async function checkCidrReadFailure() {
    let result = 'updated';
    const read = vm.runInNewContext(cidrReadHelper + '\nreadStatusCidrFile', {
        fs: { async read() {
            if (result instanceof Error) throw result;
            return result;
        } }
    });
    assert.equal(await read('summary', 'cached'), 'updated');
    result = new Error('RPC unavailable');
    assert.equal(await read('summary', 'cached'), 'cached');
    result.name = 'NotFoundError';
    assert.equal(await read('summary', 'cached'), '');
}

async function checkConfigReadFailure(isWhitelistMode) {
    let callback;
    let redraws = 0;
    let unavailable = true;
    let cidrReads = 0;
    const start = status.indexOf("        let statusRefreshRunning = false;");
    const end = status.indexOf("        return root;", start);
    vm.runInNewContext(cidrReadHelper + status.slice(start, end), {
        root: { isConnected: true },
        document: { hidden: false },
        configContent: "mode: rule",
        directStatus: null,
        isWhitelistMode,
        whitelistSummary: '', groupedSummary: '',
        rulesetPath: "/",
        FAKEIP_WHITELIST_SUMMARY_FILENAME: "plain",
        GROUPED_FAKEIP_SUMMARY_FILENAME: "grouped",
        fs: { async read(file) {
            if (file === '/opt/clash/settings') throw Error('settings unavailable');
            if (file !== "/opt/clash/config.yaml") {
                assert(['/plain', '/grouped'].includes(file), `CIDR summaries must be the only CIDR reads: ${file}`);
                cidrReads++;
                return "";
            }
            if (unavailable) throw Error("RPC unavailable");
            return "mode: direct";
        } },
        L: { resolveDefault(promise, fallback) { return promise.catch(() => fallback); } },
        window: { location: { reload() { redraws++; } } },
        setInterval(fn) { callback = fn; return 1; },
        clearInterval() {}
    });
    await callback();
    assert.equal(redraws, 0, "A failed config read must not reload the status view");
    unavailable = false;
    await callback();
    assert.equal(redraws, 1, "A confirmed config change must still refresh the view");
    assert.equal(cidrReads, isWhitelistMode ? 4 : 0, "Only visible CIDR cards should poll summaries");
}

async function checkDirectSourceAliases() {
    const raw = 'https://raw.githubusercontent.com/example/lists/main/direct.txt';
    const alias = 'https://github.com/example/lists/blob/main/direct.txt';
    const missing = 'https://raw.githubusercontent.com/example/lists/main/missing.txt';
    const other = 'https://raw.githubusercontent.com/example/lists/main/other.txt';
    const initialSources = [alias, missing, raw, other].join(' ');
    const reorderedSources = [other, missing, raw, alias].join(' ');
    let missingUpdated = '0';
    const utils = new Function('L', 'rpc', utilsSource)({ Class: { extend: value => value } }, { declare() {} });
    const browserFs = {
        async stat() { return { inode: 1, size: 50, mtime: 1, ctime: 1 }; },
        async read(file) {
            return file === '/opt/clash/settings' ? 'DIRECT_SUBNETS_URL=' + initialSources : '';
        },
        async exec(_command, args) {
            assert.deepStrictEqual(args.slice(0, 2), ['direct-subnets-status', 'sources']);
            const stats = { [raw]: '7|200', [alias]: '7|200', [missing]: '0|' + missingUpdated, [other]: '5|100' };
            const rows = (args[2] ?? reorderedSources).split(' ').map(source => stats[source]);
            return { code: 0, stdout: ['11|' + missingUpdated, ...rows].join('\n') + '\n' };
        }
    };
    const view = new Function('view', 'view_asclash_utils', 'L', 'fs', status)(
        { extend: value => value }, { ...utils, bumpRpcTimeout() {} },
        { resolveDefault: (promise, fallback) => promise.catch(() => fallback) }, browserFs
    );
    const data = await view.load();
    assert.strictEqual(data.directStatus.total, '11');
    assert.deepStrictEqual(data.directStatus.rows, [{ source: alias, count: '7' }, { source: other, count: '5' }]);
    missingUpdated = '-1';
    assert.deepStrictEqual((await view.load()).directStatus, data.directStatus,
        'A signed timestamp from an unusable source must not hide valid sibling rows');
}

async function checkDirectStatusPolling() {
    const source = 'https://raw.githubusercontent.com/example/lists/main/direct.txt';
    let callback, reads = 0, rebuilds = 0, firewallRebuilds = 0, inode = 1, count = '7', unavailable = false;
    let configUnavailable = false;
    let statError = null;
    let responseOverride;
    let settings = 'DIRECT_SUBNETS_URL=' + source;
    const makeCard = (count, open) => {
        const nodes = {
            '.asclash-faq': { open },
            '.asclash-direct-total': { textContent: count },
            tbody: { rows: [{ source, count }], replaceChildren(...rows) { this.rows = rows; } }
        };
        return { querySelector(selector) { return nodes[selector]; } };
    };
    let card = makeCard(count, true);
    const originalCard = card;
    const originalFaq = card.querySelector('.asclash-faq');
    const context = {
        root: { isConnected: true },
        document: { hidden: false },
        configContent: 'mode: rule',
        isWhitelistMode: false,
        directStatus: { sources: source, revision: '1:50:1:1', total: '7', rows: [{ source, count }] },
        fs: {
            async read(file) {
                if (file === '/opt/clash/settings') return settings;
                if (configUnavailable) throw Error('config read failed');
                return 'mode: rule';
            },
            async stat() {
                if (statError) throw Object.assign(new Error('stat failed'), { name: statError });
                return { inode, size: 50, mtime: 1, ctime: 1 };
            },
            async exec() {
                reads++;
                if (unavailable) throw Error('RPC unavailable');
                if (responseOverride) return responseOverride;
                return { code: 0, stdout: count + '|200\n' + count + '|200\n' };
            }
        },
        L: { resolveDefault(promise, fallback) { return promise.catch(() => fallback); } },
        view_asclash_utils: { githubSubnetListKey: value => value },
        window: { location: { reload() { assert.fail('DIRECT refresh must not reload the page'); } } },
        directContainer: {
            get firstElementChild() { return card; },
            querySelector(selector) { return card?.querySelector(selector) ?? null; },
            appendChild(next) { card = next; rebuilds++; },
            replaceChildren(next = null) { card = next; rebuilds++; }
        },
        buildDirectStatusCard() { return context.directStatus.rows.length ? makeCard(context.directStatus.total, false) : null; },
        buildDirectStatusRows() { return context.directStatus.rows; },
        firewallContainer: { querySelectorAll() { return []; }, replaceChildren() { firewallRebuilds++; } },
        buildFirewallSections() { return []; },
        setInterval(fn) { callback = fn; return 1; },
        clearInterval() {}
    };
    const start = status.indexOf('        let statusRefreshRunning = false;');
    vm.runInNewContext(cidrReadHelper + status.slice(start, status.indexOf('        return root;', start)), context);
    await callback();
    assert.strictEqual(reads, 0, 'Unchanged cache must not be decoded again');
    inode++;
    count = '9';
    unavailable = true;
    await callback();
    assert.strictEqual(context.directStatus.total, '7');
    assert.strictEqual(rebuilds, 0);
    unavailable = false;
    await callback();
    assert.strictEqual(reads, 2, 'An unsuccessful query must be retried');
    assert.strictEqual(context.directStatus.total, '9');
    assert.strictEqual(firewallRebuilds, 0, 'DIRECT changes must leave other firewall cards in place');
    assert.strictEqual(card, originalCard, 'Updating DIRECT counts must leave the existing card in place');
    assert.strictEqual(card.querySelector('.asclash-faq'), originalFaq, 'Refresh must preserve the actual FAQ node');
    assert.strictEqual(originalFaq.open, true);
    assert.strictEqual(card.querySelector('.asclash-direct-total').textContent, '9');
    assert.strictEqual(card.querySelector('tbody').rows[0].count, '9');
    assert.strictEqual(rebuilds, 0);
    inode++;
    count = '10';
    configUnavailable = true;
    await callback();
    assert.strictEqual(context.directStatus.total, '10', 'DIRECT status must refresh when only the config read fails');
    assert.strictEqual(rebuilds, 0);
    inode++;
    const previous = context.directStatus;
    count = '11';
    for (const stdout of ['11|200\n', '11|200\ninvalid\n', '11|200\n11|200\n5|200\n', undefined]) {
        responseOverride = { code: 0, stdout };
        await callback();
        assert.strictEqual(context.directStatus, previous, 'An invalid status response must not replace or revalidate the displayed data');
        assert.strictEqual(card.querySelector('tbody').rows[0].count, '10');
    }
    responseOverride = null;
    await callback();
    assert.strictEqual(context.directStatus.total, '11', 'Retry must accept a complete response for the same revision');
    settings = 'DIRECT_SUBNETS_URL=';
    await callback();
    assert.strictEqual(context.directStatus.rows.length, 0, 'Removing all sources removes the status card');
    assert.strictEqual(card, null);
    assert.strictEqual(rebuilds, 1);
    settings = 'DIRECT_SUBNETS_URL=' + source;
    statError = 'NotFoundError';
    const readsBeforeMissing = reads;
    await callback();
    await callback();
    assert.strictEqual(reads, readsBeforeMissing, 'Confirmed absence must not trigger a status command');
    assert.strictEqual(card, null);
    statError = null;
    await callback();
    assert.strictEqual(card.querySelector('.asclash-direct-total').textContent, '11');
    assert.strictEqual(rebuilds, 2);
    statError = 'PermissionError';
    count = '12';
    await callback();
    assert.strictEqual(card.querySelector('.asclash-direct-total').textContent, '12', 'Other stat failures still use the status command');
    statError = 'NotFoundError';
    const readsBeforeDeletion = reads;
    await callback();
    assert.strictEqual(card, null, 'A deleted cache removes previously displayed counts');
    assert.strictEqual(reads, readsBeforeDeletion);
    assert.strictEqual(firewallRebuilds, 0);
}

(async () => {
    await simulatePackageUpdate('idle|', false, true);
    const checkError = await simulatePackageUpdate('idle|', true);
    await checkError.retryFailedCheck();
    const stale = await simulatePackageUpdate('done|4.8.6.2');
    assert.strictEqual(stale.flushReloads(), 0, 'An old completion must not reload a newly opened view');
    const active = await simulatePackageUpdate('verifying|4.8.6.2');
    await active.complete();
    assert.strictEqual(active.flushReloads(), 1, 'Observing an active update permits exactly one reload');
    const retry = await simulatePackageUpdate('installing|4.8.6.2');
    await retry.checkSlowRead();
    await retry.failAndRetry();
    await retry.complete();
    const interrupted = await simulatePackageUpdate('interrupted|4.8.6.2');
    await interrupted.failAndRetry('interrupted', 'warning');
    const badChecksum = await simulatePackageUpdate('verifying|4.8.6.2');
    await badChecksum.failAndRetry('integrity-failed');
    for (const phase of ['space-failed', 'config-failed', 'backup-failed', 'state-changed', 'return-unavailable', 'rolled-back', 'rollback-failed']) {
        const recovery = await simulatePackageUpdate('rolling-back|4.8.6.2');
        await recovery.failAndRetry(phase, phase === 'rolled-back' ? 'warning' : 'error');
        assert.equal(recovery.flushReloads(), 0);
    }
    assert.equal(retry.flushReloads(), 1);
    await checkCidrReadFailure();
    await checkConfigReadFailure(false);
    await checkConfigReadFailure(true);
    await checkDirectStatusPolling();
    await checkDirectSourceAliases();
    console.log('Status page targeted refresh, package update retry and RPC isolation passed');
})().catch((error) => {
    console.error(error);
    process.exitCode = 1;
});

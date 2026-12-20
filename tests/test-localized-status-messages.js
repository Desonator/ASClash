'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const packageDir = path.resolve(__dirname, '../luci-app-asclash');
const rootfs = path.join(packageDir, 'rootfs');
const views = path.join(rootfs, 'www/luci-static/resources/view/asclash');
const read = name => fs.readFileSync(path.join(views, name + '.js'), 'utf8');

function catalog(language) {
    const text = fs.readFileSync(path.join(packageDir, 'po', language, 'asclash.po'), 'utf8');
    return new Map([...text.matchAll(/^msgid ("(?:\\.|[^"\\])*")\r?\nmsgstr ("(?:\\.|[^"\\])*")/gm)]
        .map(([, id, translation]) => [JSON.parse(id), JSON.parse(translation)]));
}

function slice(name, start, end) {
    const text = read(name);
    const a = text.indexOf(start);
    const b = text.indexOf(end, a + start.length);
    assert.ok(a >= 0 && b > a, start);
    return text.slice(a, b);
}

function format(...args) {
    let n = 0;
    return this.replace(/%[sd]/g, () => String(args[n++]));
}

async function checkLanguage(language, script) {
    const data = catalog(language);
    const translate = key => {
        const message = data.get(key);
        assert.ok(message, language + ': ' + key);
        return Object.assign(new String(message), { format });
    };
    const pattern = new RegExp(script, 'u');
    const localized = x => assert.match(String(x), pattern);
    // The Settings view receives this exit from both fresh and older workers.
    let snapshot = { code: 1, stderr: 'Another ASClash operation is running\n' };
    const revisions = new Function('fs', 'CONFIG_SAVE_HELPER', '_',
        slice('utils', 'function configOperationError(', 'async function commitConfigFile(') +
        '\nreturn configRevisions;')({ exec: async () => snapshot }, '/worker', translate);
    const failure = await revisions().catch(error => error);
    assert.equal(failure.code, 'ASCLASH_BUSY');
    localized(failure.message);
    assert.doesNotMatch(failure.message, /Another ASClash/);
    snapshot = { code: 1, stderr: 'Permission denied' };
    await assert.rejects(revisions(), error => !error.code && error.message === 'Permission denied');
    snapshot = { code: 0, stdout: 'missing|' + 'a'.repeat(64) };
    assert.deepEqual(await revisions(), { settings: 'missing', config: 'a'.repeat(64) });

    const load = new Function('readSettingsSnapshot', 'loadSettings', '_',
        slice('settings', 'async function loadSettingsForm(', 'function normalizeDhcpIPv4(') +
        '\nreturn loadSettingsForm;')(async () => { throw failure; },
        () => assert.fail('Busy snapshots must not load a partial settings form'), translate);
    assert.deepEqual(await load(), { busy: true });

    const flatten = n => !n || typeof n !== 'object' ? String(n || '') :
        n instanceof String ? String(n) : (Array.isArray(n.content) ? n.content.map(flatten).join(' ') : flatten(n.content));
    const element = (tag, attrs, content) => ({ tag, attrs, content,
        addEventListener: function(type, listener) { this[type] = listener; } });
    for (const light of [true, false]) {
        const busy = new Function('E', '_', 'view_asclash_utils',
            slice('settings', 'function renderSettingsBusy(', 'return view.extend({') +
            '\nreturn renderSettingsBusy;')(element, translate, { isLightTheme: () => light });
        let retries = 0;
        const card = busy(() => retries++);
        assert.equal(card.attrs.class, 'asclash-operation-wait');
        assert.match(card.attrs.style, light ? /#806017/ : /#f1cb70/);
        assert.equal(card.content[0].attrs.role, 'status');
        assert.equal(card.content[1].tag, 'button');
        localized(flatten(card));
        assert.doesNotMatch(flatten(card), /Another ASClash operation is running/);
        card.content[1].click();
        assert.equal(retries, 1);
        assert.equal(card.content[1].disabled, true);
    }

    const sourceError = new Function('_',
        slice('config', 'function localizeConfigSourceError(', '    const download = E(') +
        '\nreturn localizeConfigSourceError;')(translate);

    localized(sourceError('DNS loop: Mihomo uses the main dnsmasq, which forwards queries back to Mihomo.'));
    localized(sourceError('source apply failed (Clash restart failed); previous configuration restored'));
    const partialRollback = String(sourceError('source apply failed (Clash restart failed); previous YAML restored, but Clash could not restart'));
    localized(partialRollback);
    assert.notEqual(partialRollback, String(sourceError('source apply failed; previous configuration restored')));
    localized(sourceError('not enough available RAM to validate this configuration safely; current configuration was retained'));
    assert.match(String(sourceError('source HTTP 403')), /HTTP 403/);
    assert.equal(sourceError('constructor'), 'constructor');

    const performanceLabel = new Function('_',
        slice('diagnostics', 'function performanceStageLabel(', 'function parseListDiagnostics(') +
        '\nreturn performanceStageLabel;')(translate);
    const rules = fs.readFileSync(path.join(rootfs, 'opt/clash/bin/clash-rules'), 'utf8');
    const stages = new Set([...rules.matchAll(/\bprofile_run\s+([a-z][a-z0-9_]*)\s/g)].map(m => m[1]));
    assert.ok(stages.size > 25);
    for (const stage of stages) {
        // Existing translations may use an invariant acronym such as Tproxy,
        // but the stage should never appear as an untranslated protocol key.
        assert.notEqual(String(performanceLabel(stage)), stage);
    }
    for (const stage of ['firewall_nft_commit', 'grouped_provider_read', 'provider_cache_read'])
        localized(performanceLabel(stage));

    const kernelJob = new Function('fs', 'L', '_',
        slice('kernel', 'async function runKernelJob(', 'function createKernelCandidatePanel(') +
        '\nreturn runKernelJob;')({
        exec: async () => ({ code: 0 }),
        read: async () => 'failed|test-token|backup'
    }, { resolveDefault: x => x }, translate);
    await assert.rejects(kernelJob('test-token', ['start']), error => {
        localized(error.message);
        assert.ok(!/\bbackup\b/.test(error.message));
        return true;
    });
}

(async () => {
    await checkLanguage('ru', '\\p{Script=Cyrillic}');
    await checkLanguage('zh-cn', '\\p{Script=Han}');
    console.log('Localized busy, source, installer, and diagnostics status checks passed.');
})().catch(error => {
    console.error(error);
    process.exitCode = 1;
});

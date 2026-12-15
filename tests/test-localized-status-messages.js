'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const rootfs = path.resolve(__dirname, '../luci-app-asclash/rootfs');
const views = path.join(rootfs, 'www/luci-static/resources/view/asclash');
const read = name => fs.readFileSync(path.join(views, name + '.js'), 'utf8');

function catalog(language) {
    const text = fs.readFileSync(path.join(rootfs, 'po', language, 'asclash.po'), 'utf8');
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
    console.log('Localized source, installer, and diagnostics status checks passed.');
})().catch(error => {
    console.error(error);
    process.exitCode = 1;
});

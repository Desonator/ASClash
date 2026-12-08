'use strict';

const fs = require('fs');
const path = require('path');

const configPath = path.join(__dirname, '..', 'luci-app-asclash', 'rootfs', 'www', 'luci-static', 'resources', 'view', 'asclash', 'config.js');
const utilsPath = path.join(__dirname, '..', 'luci-app-asclash', 'rootfs', 'www', 'luci-static', 'resources', 'view', 'asclash', 'utils.js');
const config = fs.readFileSync(configPath, 'utf8');
const utils = fs.readFileSync(utilsPath, 'utf8');
const assert = require('node:assert/strict');

for (const operation of ['saveAndRestartCore', 'saveAndReloadConfig']) {
    const start = config.indexOf(`const ${operation} = async function()`);
    if (start < 0) throw new Error(`Missing ${operation}`);
    const next = config.indexOf('\n        const ', start + 1);
    const body = config.slice(start, next < 0 ? config.length : next);
    if (!body.includes('if (configApplyInProgress) return;'))
        throw new Error(`${operation} does not reject concurrent apply attempts`);
    if (!body.includes('configApplyInProgress = false;'))
        throw new Error(`${operation} does not release the apply lock`);
    if (!body.includes('configApplyButtons.forEach(button => { if (button) button.disabled = true; })'))
        throw new Error(`${operation} does not disable both apply controls`);
}

if (!utils.includes("let phase = 'writing temporary config';") ||
    !utils.includes("phase = 'running core config test';") ||
    !utils.includes('detail: phase +'))
    throw new Error('Staging errors do not identify whether writing or core validation failed');

async function checkReload(reply, expectedDisk, firewallPhase = 'applied', expectedTone = 'warning') {
    let disk = 'old';
    const revisions = [];
    const statuses = [];
    const reloadStart = config.indexOf('const saveAndReloadConfig =');
    const reloadEnd = config.indexOf('\n        };', reloadStart) + '\n        };'.length;
    const reload = new Function('fs', 'view_asclash_utils', 'validateAndStageConfig', 'getServiceStatus', 'ui', 'E', '_', 'statuses',
        `let configApplyInProgress = false; const configApplyButtons = []; let editorBaseConfig = 'old'; const fakeIPBase = null; const sourcePanel = { updateControls() {}, showEditorStatus(_message, tone) { statuses.push(tone); } };
        const updateEditStatus = () => {};
        ${config.slice(reloadStart, reloadEnd)}
        return saveAndReloadConfig;`)(
        { exec: reply },
        {
            commitStagedConfig: async (_path, revision) => { revisions.push(revision); disk = 'new'; return 'new-revision'; },
            writeConfigFileChecked: async (_path, previous, revision) => { revisions.push(revision); disk = previous; },
            discardStagedConfig: async () => {},
            getListProgress: async () => 'before',
            execDetached: async () => {},
            waitForListProgress: async () => ({ phase: firewallPhase })
        },
        async () => ({ value: 'new', previousConfig: 'old', previousRevision: 'old-revision', stagedPath: '/staged' }),
        async () => true,
        { addNotification() { assert.fail('Unexpected global notification'); } }, () => {}, value => ({ format: () => value }), statuses);
    await reload();
    assert.equal(statuses[0], 'pending');
    assert.equal(statuses.at(-1), expectedTone);
    assert.equal(disk, expectedDisk);
    assert.deepEqual(revisions, expectedDisk === 'old' ? ['old-revision', 'new-revision'] : ['old-revision']);
}

async function checkSavePairReply(reply) {
    let token;
    let cleaned = false;
    const save = new Function('fs', 'L', 'writeFile', 'removeFile', '_',
        utils.slice(utils.indexOf('const CONFIG_SAVE_HELPER'), utils.indexOf('async function stageValidatedConfig')) +
        '\nreturn saveSettingsPair;')(
        {
            exec: async (_path, args) => { token = args[1]; return reply(); },
            read: async () => token + '|done'
        },
        { resolveDefault: (promise, fallback) => promise.catch(() => fallback) },
        async () => {}, async () => { cleaned = true; }, text => text);
    await save('settings', '/staged', { settings: 'old-settings', config: 'old-config' });
    assert.equal(cleaned, false);
}

async function checkSettingsReadFailure() {
    const settings = fs.readFileSync(path.join(path.dirname(configPath), 'settings.js'), 'utf8');
    let staged = false;
    const save = new Function('fs', 'view_asclash_utils', 'ui', 'E', '_',
        settings.slice(settings.indexOf('async function saveSettings('), settings.indexOf('// SECTION: System detection')) +
        '\nreturn saveSettings;')(
        { read: async path => {
            if (path.endsWith('config.yaml')) throw new Error('RPC read failed');
            return 'previous settings';
        } },
        { configRevisions: async () => ({ settings: 'previous-settings', config: 'previous-config' }),
            stageValidatedConfig: async () => { staged = true; } },
        { addNotification() {} }, () => {}, value => ({ format: () => value }));

    assert.equal(await save('explicit', 'mixed', 'system', false, false, false, false, false, false,
        [], false, '', '', 'MetaCubeX/mihomo', undefined, false), false);
    assert.equal(staged, false);
}

(async () => {
    await checkReload(async () => { throw new Error('RPC reply lost'); }, 'new');
    await checkReload(async () => ({ code: 10, stdout: '\n000' }), 'new');
    await checkReload(async () => ({ code: 0, stdout: '\n500' }), 'new');
    await checkReload(async () => ({ code: 0, stdout: '\n400' }), 'old');
    await checkReload(async () => ({ code: 12, stdout: '' }), 'new');
    await checkReload(async () => ({ code: 0, stdout: '\n204' }), 'new', 'applied', 'success');
    await checkReload(async () => ({ code: 0, stdout: '\n204' }), 'new', 'failed', 'warning');
    await checkSavePairReply(() => { throw new Error('RPC disconnected after dispatch'); });
    await checkSavePairReply(() => ({ code: 1, stdout: 'started\n' }));
    await checkSettingsReadFailure();
    console.log('Config staging, reload rejection and lost RPC response checks passed');
})().catch(error => { console.error(error); process.exitCode = 1; });

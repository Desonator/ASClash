'use strict';

const fs = require('fs');
const path = require('path');

const configPath = path.join(__dirname, '..', 'luci-app-asclash', 'rootfs', 'www', 'luci-static', 'resources', 'view', 'asclash', 'config.js');
const utilsPath = path.join(__dirname, '..', 'luci-app-asclash', 'rootfs', 'www', 'luci-static', 'resources', 'view', 'asclash', 'utils.js');
const config = fs.readFileSync(configPath, 'utf8');
const utils = fs.readFileSync(utilsPath, 'utf8');
const assert = require('node:assert/strict');
const serviceActionGuard = config.slice(config.indexOf('let serviceActionInProgress ='), config.indexOf('const getServiceStatus ='));

for (const operation of ['saveAndRestartCore', 'saveAndReloadConfig']) {
    const start = config.indexOf(`const ${operation} = async function()`);
    if (start < 0) throw new Error(`Missing ${operation}`);
    const next = config.indexOf('\n        const ', start + 1);
    const body = config.slice(start, next < 0 ? config.length : next);
    if (!body.includes('if (serviceActionInProgress) return;'))
        throw new Error(`${operation} does not reject concurrent apply attempts`);
    if (!body.includes('setServiceActionInProgress(false);'))
        throw new Error(`${operation} does not release the apply lock`);
    if (!body.includes('setServiceActionInProgress(true);'))
        throw new Error(`${operation} does not acquire the service action lock`);
}

if (!utils.includes("let phase = 'writing temporary config';") ||
    !utils.includes("phase = 'running core config test';") ||
    !utils.includes('detail: phase +'))
    throw new Error('Staging errors do not identify whether writing or core validation failed');

async function checkReload(reply, expectedDisk, firewallPhase = 'applied', expectedTone = 'warning', policyCode = 0) {
    let disk = 'old';
    let discarded = false;
    const revisions = [];
    const statuses = [];
    const reloadStart = config.indexOf('const saveAndReloadConfig =');
    const reloadEnd = config.indexOf('\n        };', reloadStart) + '\n        };'.length;
    const reload = new Function('fs', 'view_asclash_utils', 'validateAndStageConfig', 'getServiceStatus', 'ui', 'E', '_', 'statuses',
        `${serviceActionGuard}
        const startStopButton = null, restartButton = null;
        let editorBaseConfig = 'old', editorBaseRevision = 'old-revision'; const fakeIPBase = null; const sourcePanel = { showEditorStatus(_message, tone) { statuses.push(tone); } };
        const updateEditStatus = () => {};
        ${config.slice(reloadStart, reloadEnd)}
        return saveAndReloadConfig;`)(
        { exec: async (path, args) => {
            if (path.endsWith('/asclash-config-save')) {
                assert.deepEqual(args, ['check-reload-policy', '/staged']);
                return { code: policyCode };
            }
            return reply();
        } },
        {
            commitStagedConfig: async (_path, revision) => { revisions.push(revision); disk = 'new'; return 'new-revision'; },
            writeConfigFileChecked: async (_path, previous, revision) => { revisions.push(revision); disk = previous; },
            discardStagedConfig: async () => { discarded = true; },
            updateListsAfterReload: async () => ({ phase: firewallPhase })
        },
        async () => ({ value: 'new', previousConfig: 'old', previousRevision: 'old-revision', stagedPath: '/staged' }),
        async () => true,
        { addNotification() { assert.fail('Unexpected global notification'); } }, () => {}, value => ({ format: () => value }), statuses);
    await reload();
    assert.equal(statuses[0], 'pending');
    assert.equal(statuses.at(-1), expectedTone);
    assert.equal(disk, expectedDisk);
    const expectedRevisions = expectedDisk === 'old' ? ['old-revision', 'new-revision'] : ['old-revision'];
    assert.deepEqual(revisions, policyCode === 0 ? expectedRevisions : []);
    if (policyCode !== 0)
        assert.equal(discarded, true);
}

async function checkRequestedListUpdate() {
    const start = utils.indexOf('async function updateListsAfterReload(');
    const end = utils.indexOf('async function restartCoreWithLists(', start);
    const createUpdater = new Function('execDetached', 'fs', 'L', 'setTimeout', `
        const LIST_PROGRESS_PATH = '/tmp/clash/asclash-list-progress';
        ${utils.slice(start, end)}
        return updateListsAfterReload;
    `);
    const launchFailed = createUpdater(async () => ({ code: 1 }), {
        read: () => assert.fail('Polled after a failed launch')
    });
    assert.deepEqual(await launchFailed(90000), { phase: 'failed' });

    let token;
    let reads = 0;
    const update = createUpdater(async command => {
        const match = /^\/opt\/clash\/bin\/clash-rules update ([a-z0-9-]+)$/.exec(command);
        assert.ok(match);
        token = match[1];
        return { code: 0 };
    }, {
        read: async statusPath => {
            assert.equal(statusPath, '/tmp/clash/asclash-list-progress.status-' + token);
            return ++reads === 1 ? 'other-update|applied' : token + '|deferred';
        }
    }, { resolveDefault: promise => promise }, resolve => resolve());
    assert.deepEqual(await update(90000), { phase: 'deferred' });
    assert.equal(reads, 2);
}

async function checkFastManualRestart() {
    const start = config.indexOf('async function restartService()');
    const end = config.indexOf('function loadScript(', start);
    assert.ok(start >= 0 && end > start);
    const createRestart = new Function('view_asclash_utils', 'getServiceStatus', 'ui', 'E', '_',
        'startStopButton', 'restartButton', serviceActionGuard + config.slice(start, end) + '\nreturn restartService;');
    const notifications = [];
    const startStopButton = { disabled: false, textContent: 'Stop Service' };
    const restartButton = { disabled: false };
    let pid = 101;
    let statusChecks = 0;
    const restart = createRestart({
        restartCoreWithLists: async timeout => {
            assert.equal(timeout, 90000);
            assert.equal(startStopButton.disabled, true);
            assert.equal(restartButton.disabled, true);
            pid = 202;
            return { restarted: true, progress: { phase: 'applied' } };
        }
    }, async () => {
        statusChecks++;
        assert.equal(pid, 202);
        return true;
    }, { addNotification(_title, text) { notifications.push(text); } }, (_tag, text) => text,
    text => text, startStopButton, restartButton);
    await restart();
    assert.equal(statusChecks, 1);
    assert.equal(notifications.at(-1), 'Clash service restarted successfully.');
    assert.equal(startStopButton.textContent, 'Stop Service');
    assert.equal(startStopButton.disabled, false);
    assert.equal(restartButton.disabled, false);
}

async function checkManualActionsAreExclusive() {
    const start = config.indexOf('let serviceActionInProgress =');
    const end = config.indexOf('function loadScript(', start);
    const editorStart = config.indexOf('const saveAndRestartCore =');
    const editorEnd = config.indexOf("if (installed.kind !== 'meow') configApplyButtons.push", editorStart);
    const sourceStart = config.indexOf('const run = action => async () =>');
    const sourceEnd = config.indexOf('const download =', sourceStart);
    const createActions = new Function('fs', 'view_asclash_utils', 'ui', 'E', '_', 'startStopButton', 'restartButton',
        'validateAndStageConfig', 'editorButtons', 'L', 'setTimeout', 'window', `
        ${config.slice(start, end)}
        const fakeIPBase = null, sourcePanel = { showEditorStatus() {} };
        updateConfigControls = () => { editorButtons.disabled = serviceActionInProgress; };
        ${config.slice(editorStart, editorEnd)}
        let busy = false;
        const fields = {}, scheduleMode = { value: 'never' };
        const activationStatus = { dataset: {} }, editorStatus = { dataset: {} };
        const canApply = () => true, readManual = () => 'mode: rule', updateControls = updateConfigControls;
        const helper = '/opt/clash/bin/asclash-config-save';
        ${config.slice(sourceStart, sourceEnd)}
        return { toggleService, restartService, saveAndRestartCore, saveAndReloadConfig,
            activateLocal: run('manual'), activateRemote: run('remote') };
    `);
    for (const { first, firstCommand, running, slowResult } of [
        { first: 'toggleService', firstCommand: 'start', running: false },
        { first: 'toggleService', firstCommand: 'stop', running: true },
        { first: 'restartService', firstCommand: 'restart', running: true },
        { first: 'saveAndRestartCore', firstCommand: 'stage-full', running: true },
        { first: 'saveAndReloadConfig', firstCommand: 'stage-reload', running: true },
        { first: 'activateLocal', firstCommand: 'manual', running: true },
        { first: 'activateRemote', firstCommand: 'remote', running: true },
        { first: 'activateRemote', firstCommand: 'remote', running: true, slowResult: 'done' },
        { first: 'activateRemote', firstCommand: 'remote', running: true, slowResult: 'unknown' }
    ]) {
        const calls = [];
        let markDispatched;
        let finish;
        const dispatched = new Promise(resolve => { markDispatched = resolve; });
        const pending = new Promise(resolve => { finish = resolve; });
        const dispatch = async command => {
            calls.push(command);
            markDispatched();
            await pending;
            throw new Error('Injected service action failure');
        };
        const startStopButton = { disabled: false };
        const restartButton = { disabled: false };
        const editorButtons = { disabled: false };
        let sourceWrites = 0;
        let sourceToken;
        let statusReads = 0;
        let jobStatusReads = 0;
        let reloads = 0;
        const actions = createActions({ read: async path => {
            assert.equal(path, '/tmp/asclash-config-source.status-' + sourceToken);
            statusReads++;
            return sourceToken + '|queued';
        }, exec: async (_path, args) => {
            if (args[0] === 'source') {
                if (slowResult) {
                    if (args[1] === 'start') {
                        sourceToken = args[2];
                        calls.push(args[3]);
                        return { code: 0, stdout: 'started' };
                    }
                    assert.deepEqual(args, ['source', 'job-status', sourceToken]);
                    jobStatusReads++;
                    if (jobStatusReads === 1) throw new Error('Transient RPC failure');
                    if (jobStatusReads === 2) return { code: 0, stdout: sourceToken + '|queued' };
                    markDispatched();
                    await pending;
                    return { code: 0, stdout: sourceToken + '|' + slowResult };
                }
                await dispatch(args[3]).catch(error => assert.equal(error.message, 'Injected service action failure'));
                return { code: 1, stderr: 'Injected worker failure' };
            }
            return dispatch(args[0]);
        } }, {
            getClashRunning: async () => running,
            getListProgress: async () => '',
            writeFile: async () => { sourceWrites++; },
            discardStagedConfig: async () => {},
            restartCoreWithLists: () => dispatch('restart')
        }, { addNotification() {} }, (_tag, text) => text,
        text => text.includes('%s') ? { format: value => text.replace('%s', value) } : text,
        startStopButton, restartButton, scope => dispatch(scope === 'full' ? 'stage-full' : 'stage-reload'), editorButtons,
        { resolveDefault: (promise, fallback) => promise.catch(() => fallback) }, resolve => resolve(),
        { location: { reload() { reloads++; } } });

        const firstAction = actions[first]();
        await dispatched;
        const competing = Object.values(actions).map(action => action());
        try {
            assert.equal(startStopButton.disabled, true);
            assert.equal(restartButton.disabled, true);
            assert.equal(editorButtons.disabled, true);
            assert.deepEqual(calls, [firstCommand]);
        } finally {
            finish();
            await Promise.all([firstAction, ...competing]);
        }
        assert.deepEqual(calls, [firstCommand]);
        assert.equal(sourceWrites, first === 'activateLocal' || first === 'activateRemote' ? 1 : 0);
        assert.equal(statusReads, slowResult ? 90 : 0);
        assert.equal(jobStatusReads, slowResult ? 3 : 0);
        assert.equal(reloads, slowResult === 'done' ? 1 : 0);
        assert.equal(startStopButton.disabled, false);
        assert.equal(restartButton.disabled, false);
        assert.equal(editorButtons.disabled, false);
    }
}

async function checkStartBeforeEnable() {
    const start = config.indexOf('async function runServiceAction(');
    const end = config.indexOf('async function restartService()', start);
    assert.ok(start >= 0 && end > start);
    const createToggle = new Function('fs', 'view_asclash_utils', 'getServiceStatus', 'ui', 'E', '_',
        'startStopButton', 'restartButton', serviceActionGuard + config.slice(start, end) + '\nreturn toggleService;');
    for (const { startCode, running, enableCode, expected, tone } of [
        { startCode: 1, expected: ['start'], tone: 'error' },
        { startCode: 0, running: false, expected: ['start', 'wait'], tone: 'warning' },
        { startCode: 0, running: true, enableCode: 0, expected: ['start', 'wait', 'enable'], tone: 'info' },
        { startCode: 0, running: true, enableCode: 1, expected: ['start', 'wait', 'enable'], tone: 'error' }
    ]) {
        const calls = [];
        const tones = [];
        const button = { disabled: false, textContent: 'Start Service' };
        const toggle = createToggle({
            exec: async (path, [action]) => {
                assert.equal(path, '/etc/init.d/clash');
                calls.push(action);
                return { code: action === 'start' ? startCode : enableCode };
            }
        }, {
            getListProgress: async () => '',
            monitorListProgress() {},
            waitForServiceStatus: async (_read, target) => {
                assert.equal(target, true);
                calls.push('wait');
                return running;
            },
            waitForListProgress: async () => ({ phase: 'applied' })
        }, async () => false,
        { addNotification(_title, _message, tone) { tones.push(tone); } }, (_tag, text) => text,
        text => text.includes('%s') ? { format: value => text.replace('%s', value) } : text, button, null);
        await toggle();
        assert.deepEqual(calls, expected);
        assert.equal(tones.at(-1), tone);
        assert.equal(button.disabled, false);
        assert.equal(button.textContent, running ? 'Stop Service' : 'Start Service');
    }
}

async function checkStopRequiresKnownStatus() {
    const start = config.indexOf('const getServiceStatus =');
    const end = config.indexOf('async function restartService()', start);
    const pollStart = utils.indexOf('async function getClashRunning(');
    const pollEnd = utils.indexOf('async function getListProgress(', pollStart);
    const createToggle = new Function('fs', 'callServiceList', 'ui', 'E', '_', 'startStopButton', 'restartButton', 'Date', 'setTimeout', `
        const SERVICE_POLL_TIMEOUT_MS = 1000, SERVICE_POLL_INTERVAL_MS = 500;
        ${utils.slice(pollStart, pollEnd)}
        const view_asclash_utils = { getClashRunning, waitForServiceStatus };
        ${serviceActionGuard}
        ${config.slice(start, end)}
        return toggleService;
    `);
    for (const { samples, expected, tone } of [
        { samples: [null], expected: [], tone: 'error' },
        { samples: [true, null, true], expected: ['stop'], tone: 'error' },
        { samples: [true, null, false], expected: ['stop', 'disable'], tone: undefined }
    ]) {
        let now = 0;
        let reads = 0;
        const calls = [];
        const tones = [];
        const button = { disabled: false, textContent: 'Stop Service' };
        const toggle = createToggle({
            exec: async (_path, [action]) => {
                calls.push(action);
                return { code: 0 };
            }
        }, async () => {
            const running = samples[reads++];
            assert.notEqual(running, undefined);
            if (running === null)
                throw new Error('Transient ubus failure');
            return running ? { clash: { instances: { instance: { running } } } } : {};
        }, { addNotification(_title, _message, tone) { tones.push(tone); } },
        (_tag, text) => text, text => text.includes('%s') ? { format: value => text.replace('%s', value) } : text,
        button, null, { now: () => now }, (resolve, delay) => { now += delay; resolve(); });
        await toggle();
        assert.deepEqual(calls, expected);
        assert.equal(reads, samples.length);
        assert.equal(tones.at(-1), tone);
        assert.equal(button.textContent, expected.includes('disable') ? 'Start Service' : 'Stop Service');
        assert.equal(button.disabled, false);
    }
}

async function checkRequestedRestart() {
    const start = utils.indexOf('async function waitForRequestedListUpdate(');
    const end = utils.indexOf('async function watchListProgress(', start);
    const createRestart = new Function('fs', 'L', 'setTimeout', `
        const CONFIG_SAVE_HELPER = '/opt/clash/bin/asclash-config-save';
        const LIST_PROGRESS_PATH = '/tmp/clash/asclash-list-progress';
        ${utils.slice(start, end)}
        return restartCoreWithLists;
    `);
    const resolveDefault = { resolveDefault: (promise, fallback) => promise.catch(() => fallback) };
    const rejected = createRestart({
        exec: async () => ({ code: 1 }),
        read: () => assert.fail('Polled after a rejected restart')
    }, resolveDefault);
    assert.deepEqual(await rejected(90000), { restarted: false });

    let token;
    let restartReads = 0;
    let listReads = 0;
    const restart = createRestart({
        exec: async (_path, args) => {
            token = args[1];
            assert.deepEqual(args, ['restart-service', token, 'lists']);
            throw new Error('Lost RPC reply after dispatch');
        },
        read: async path => {
            if (path === '/tmp/asclash-config-save.status-' + token)
                return ++restartReads === 1 ? 'other|done' : token + '|done';
            assert.equal(path, '/tmp/clash/asclash-list-progress.status-' + token);
            return ++listReads === 1 ? 'other|applied' : token + '|failed';
        }
    }, resolveDefault, resolve => resolve());
    assert.deepEqual(await restart(90000), { restarted: true, progress: { phase: 'failed' } });
    assert.equal(restartReads, 2);
    assert.equal(listReads, 2);

    const editorStart = config.indexOf('const saveAndRestartCore =');
    const editorEnd = config.indexOf('const saveAndReloadConfig =', editorStart);
    const tones = [];
    const saveAndRestart = new Function('view_asclash_utils', 'validateAndStageConfig', 'sourcePanel', 'getServiceStatus', '_', `
        ${serviceActionGuard}
        let editorBaseConfig, editorBaseRevision;
        const fakeIPBase = null, startStopButton = null, restartButton = null;
        const updateEditStatus = () => {};
        ${config.slice(editorStart, editorEnd)}
        return saveAndRestartCore;
    `)({
        commitStagedConfig: async () => 'committed',
        restartCoreWithLists: rejected
    }, async () => ({ stagedPath: '/staged', value: 'new YAML' }),
    { updateControls() {}, showEditorStatus(_message, tone) { tones.push(tone); } },
    async () => assert.fail('Existing service state cannot confirm a rejected restart'), value => value);
    await saveAndRestart();
    assert.equal(tones.at(-1), 'warning');
}

async function checkRetargetedEditor() {
    const start = config.indexOf('const validateAndStageConfig =');
    const end = config.indexOf('const saveAndRestartCore =', start);
    const validate = new Function('fs', 'view_asclash_utils', '_', `
        const editor = { getValue: () => 'new YAML' };
        const remoteActive = false, editorMode = 'manual';
        const editorBaseConfig = 'same YAML', editorBaseRevision = 'old-target';
        ${config.slice(start, end)}
        return validateAndStageConfig;
    `)(
        { read: async () => 'same YAML' },
        { configRevisions: async () => ({ config: 'new-target' }), stageValidatedConfig: () => assert.fail('Staged stale edit') },
        value => value.includes('%s') ? { format: message => value.replace('%s', message) } : value);
    await assert.rejects(validate(), /configuration changed after this page was opened/);
}

async function checkSavePairReply(reply) {
    let token;
    let cleaned = false;
    const save = new Function('fs', 'L', 'writeFile', 'removeFile', '_',
        utils.slice(utils.indexOf('const CONFIG_SAVE_HELPER'), utils.indexOf('async function stageValidatedConfig')) +
        '\nreturn saveSettingsPair;')(
        {
            exec: async (_path, args) => { token = args[1]; return reply(); },
            read: async path => {
                assert.equal(path, '/tmp/asclash-config-save.status-' + token);
                return token + '|done';
            }
        },
        { resolveDefault: (promise, fallback) => promise.catch(() => fallback) },
        async () => {}, async () => { cleaned = true; }, text => text);
    await save('settings', '/staged', { settings: 'old-settings', config: 'old-config' });
    assert.equal(cleaned, false);
}

function createSettingsForm(read, helpers, notifications = []) {
    const settings = fs.readFileSync(path.join(path.dirname(configPath), 'settings.js'), 'utf8');
    return new Function('fs', 'view_asclash_utils', 'ui', 'E', '_',
        'transformProxyMode', 'normalizeDhcpIPv4', 'removeLegacyDeviceDirectRules',
        settings.slice(settings.indexOf('const DEFAULT_DIRECT_SUBNETS'), settings.indexOf('function normalizeDhcpIPv4(')) +
        settings.slice(settings.indexOf('async function saveSettings('), settings.indexOf('// SECTION: System detection')) +
        '\nreturn { loadSettingsForm, saveSettings };')(
        { read }, helpers, { addNotification: (_target, message) => notifications.push(message) },
        (_tag, attrs, text) => text ?? attrs,
        value => value.includes('%s') ? { format: text => value.replace('%s', text) } : value,
        yaml => yaml, ip => ip, yaml => yaml);
}

const settingsArgs = ['explicit', 'mixed', 'system', false, false, false, false, false,
    [], false, '', '', undefined, false, false, '', ''];

async function checkSettingsReadFailure() {
    let staged = false;
    let readConfig = false;
    const { saveSettings } = createSettingsForm(path => {
        if (path.endsWith('config.yaml')) {
            readConfig = true;
            throw new Error('RPC read failed');
        }
        return 'previous settings';
    }, {
        configRevisions: async () => ({ settings: 'previous-settings', config: 'previous-config' }),
        stageValidatedConfig: async () => { staged = true; }
    });

    assert.equal(await saveSettings(...settingsArgs, 'previous-settings'), false);
    assert.equal(readConfig, true);
    assert.equal(staged, false);
}

async function checkSettingsKeepsCurrentReleaseSource() {
    for (const repositoryLine of ['MIHOMO_RELEASE_REPO=legiz-ru/Prizrak-Core\n', '']) {
        let written;
        const revisions = { settings: 'current-settings', config: 'current-config' };
        const { saveSettings } = createSettingsForm(async path => path.endsWith('config.yaml') ? 'mode: rule\n' : repositoryLine, {
            configRevisions: async () => revisions,
            saveSettingsPair: async (content, configStage, expected) => {
                assert.equal(configStage, null);
                assert.equal(expected, revisions);
                written = content;
            }
        });
        const args = settingsArgs.slice();
        args[12] = ['192.168.1.110'];
        assert.equal((await saveSettings(...args, revisions.settings)).changed, true);
        assert.equal(written.split('\n').filter(line => line.startsWith('MIHOMO_RELEASE_REPO='))
            .map(line => line + '\n').join(''), repositoryLine);
        assert.match(written, /^DEVICE_BYPASS_IPS=192\.168\.1\.110$/m);
    }
}

async function checkSettingsFormSnapshot() {
    let content = 'PROXY_MODE=mixed\n';
    let revision = 'first';
    let failRead = false;
    let afterRead;
    const notifications = [];
    const { loadSettingsForm, saveSettings } = createSettingsForm(async path => {
        if (path.endsWith('config.yaml')) return 'mode: rule\n';
        if (failRead) throw new Error('RPC read failed');
        const snapshot = content;
        afterRead?.();
        return snapshot;
    }, {
        configRevisions: async () => ({ settings: revision, config: 'current-config' }),
        saveSettingsPair: async (payload, _stage, expected) => {
            assert.equal(expected.settings, revision);
            content = payload;
            revision = 'saved';
        }
    }, notifications);

    const form = await loadSettingsForm();
    assert.equal(form.settings.proxyMode, 'mixed');
    assert.equal(form.settingsRevision, 'first');

    content = 'PROXY_MODE=tun\n';
    revision = 'second';
    assert.equal(await saveSettings(...settingsArgs, form.settingsRevision), false);
    assert.equal(content, 'PROXY_MODE=tun\n');
    assert.match(notifications.at(-1), /Reload the page/);

    failRead = true;
    assert.deepEqual(await loadSettingsForm(), { error: 'RPC read failed' });
    failRead = false;
    afterRead = () => { revision = 'third'; };
    assert.match((await loadSettingsForm()).error, /Reload the page/);
    afterRead = null;
    const refreshed = await loadSettingsForm();
    const saved = await saveSettings(...settingsArgs, refreshed.settingsRevision);
    assert.equal(saved.settingsRevision, 'saved');
    assert.equal((await saveSettings(...settingsArgs, saved.settingsRevision)).changed, false);
}

(async () => {
    await checkReload(async () => { throw new Error('RPC reply lost'); }, 'new');
    await checkReload(async () => ({ code: 10, stdout: '\n000' }), 'new');
    await checkReload(async () => ({ code: 0, stdout: '\n500' }), 'new');
    await checkReload(async () => ({ code: 0, stdout: '\n400' }), 'old');
    await checkReload(async () => ({ code: 12, stdout: '' }), 'new');
    await checkReload(async () => ({ code: 0, stdout: '\n204' }), 'new', 'applied', 'success');
    await checkReload(async () => ({ code: 0, stdout: '\n204' }), 'new', 'failed', 'warning');
    await checkReload(async () => assert.fail('Reloaded a changed Fake-IP policy'), 'old', 'applied', 'warning', 3);
    await checkRequestedListUpdate();
    await checkRequestedRestart();
    await checkFastManualRestart();
    await checkManualActionsAreExclusive();
    await checkStartBeforeEnable();
    await checkStopRequiresKnownStatus();
    await checkSavePairReply(() => { throw new Error('RPC disconnected after dispatch'); });
    await checkSavePairReply(() => ({ code: 1, stdout: 'started\n' }));
    await checkSettingsReadFailure();
    await checkSettingsKeepsCurrentReleaseSource();
    await checkSettingsFormSnapshot();
    await checkRetargetedEditor();
    console.log('Config staging, reload rejection and lost RPC response checks passed');
})().catch(error => { console.error(error); process.exitCode = 1; });

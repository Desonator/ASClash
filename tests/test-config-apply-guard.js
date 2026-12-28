'use strict';

const fs = require('fs');
const path = require('path');

const configPath = path.join(__dirname, '..', 'luci-app-asclash', 'rootfs', 'www', 'luci-static', 'resources', 'view', 'asclash', 'config.js');
const utilsPath = path.join(__dirname, '..', 'luci-app-asclash', 'rootfs', 'www', 'luci-static', 'resources', 'view', 'asclash', 'utils.js');
const config = fs.readFileSync(configPath, 'utf8');
const utils = fs.readFileSync(utilsPath, 'utf8');
const assert = require('node:assert/strict');
const dnsLoopWarning = config.match(/const dnsLoopWarning = .*?;/)[0];
// First apply can start with an empty editor and no config on disk.
assert.ok(config.includes("previousRevision === 'missing' ? '' : await fs.read('/opt/clash/config.yaml')"));
assert.ok(config.includes('previousRevision !== editorBaseRevision || previousConfig !== editorBaseConfig'));
const serviceActionGuard = config.slice(config.indexOf('let serviceActionInProgress ='), config.indexOf('const getServiceStatus ='));
const operationProgressSource = utils.slice(utils.indexOf('function createOperationProgress('), utils.indexOf('async function runClashServiceAction('));
const translate = value => value.includes('%s') ? { format: (...args) => value.replace(/%s/g, () => args.shift()) } : value;
const createOperationProgress = new Function('_', operationProgressSource + '\nreturn createOperationProgress;')(translate);

function checkSourceStartsCollapsed() {
    const start = config.indexOf('function createConfigSourcePanel(');
    const end = config.indexOf('function compareFakeIPEntries(', start);
    const element = (tag, attrs, content) => ({
        tag, attrs, id: attrs.id, style: {}, value: attrs.value ?? '', hidden: Object.hasOwn(attrs, 'hidden'),
        children: Array.isArray(content) ? content : [content],
        classList: { toggle() {}, add() {} },
        addEventListener() {},
        setAttribute(key, value) { this.attrs[key] = value; }
    });
    const makePanel = new Function('E', '_', 'view_asclash_utils', 'createSubscriptionProfileCard',
        'serviceActionInProgress', config.slice(start, end) + '\nreturn createConfigSourcePanel;')(
        element, translate, {
            isLightTheme: () => false,
            createInlineAlert: () => ({ element: element('div', {}), show() {} }),
            createFaq: () => ({ button: element('button', {}), panel: element('div', {}) })
        },
        () => element('section', { id: 'asclash-subscription-profile' }), false);
    for (const state of [
        { mode: 'manual', urlEnabled: false },
        { mode: 'manual', urlEnabled: true },
        { mode: 'remote', urlEnabled: true, profile: { url: 'https://example.com/config.yaml' } },
        { mode: 'remote', urlEnabled: false, profileVisible: false },
        { mode: 'manual', urlEnabled: false, profileVisible: false }
    ]) {
        const panel = makePanel(state, () => assert.fail('Expanding the source must not switch the editor'),
            () => '', () => false, () => false, () => {}, () => {}, () => false, [], () => false, []);
        const [header] = panel.source.children;
        const body = panel.source.children.at(-1);
        const [opener] = header.children;
        const switcher = panel.source.children.find(child => child.attrs.class === 'asclash-source-switch');
        assert.equal(Boolean(switcher), state.urlEnabled || state.mode === 'remote');
        if (switcher) {
            assert.deepEqual(switcher.children.map(button => button.attrs['aria-pressed']),
                state.mode === 'remote' ? ['false', 'true'] : ['true', 'false']);
        }
        assert.match(panel.actions.attrs.class, /asclash-config-apply/);
        assert.equal(body.hidden, true, 'Source settings start collapsed for every source');
        assert.ok(JSON.stringify(header).includes(state.mode === 'remote' ? 'Source configuration is active' : 'Manual configuration is active'));
        assert.ok(panel.actions.children.some(action => action.style.display !== 'none'), 'Actions remain available while folded');
        if (state.mode === 'manual' && !state.urlEnabled && state.profileVisible === false) {
            assert.equal(opener.tag, 'div');
            continue;
        }
        assert.equal(opener.attrs['aria-expanded'], 'false');
        opener.attrs.click();
        assert.equal(body.hidden, false);
        assert.equal(opener.attrs['aria-expanded'], 'true');
        opener.attrs.click();
        assert.equal(body.hidden, true);
    }
}

checkSourceStartsCollapsed();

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

if (!utils.includes("let phase = _('Writing a temporary configuration file');") ||
    !utils.includes("phase = _('Validating the configuration with the core');") ||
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
        let editorBaseConfig = 'old', editorBaseRevision = 'old-revision'; const fakeIPBase = null; const sourcePanel = { showEditorStatus(message, tone, data) { statuses.push({ message, tone, ...data }); } };
        const updateEditStatus = () => {};
        ${dnsLoopWarning}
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
            createOperationProgress,
            commitStagedConfig: async (_path, revision) => { revisions.push(revision); disk = 'new'; return 'new-revision'; },
            writeConfigFileChecked: async (_path, previous, revision) => { revisions.push(revision); disk = previous; },
            discardStagedConfig: async () => { discarded = true; },
            updateListsAfterReload: async (_timeout, onProgress) => {
                onProgress('building');
                onProgress('applying');
                assert.ok(statuses.every(status => status.tone === 'pending' && status.completed < status.total));
                return { phase: firewallPhase };
            }
        },
        async () => ({ value: 'new', previousConfig: 'old', previousRevision: 'old-revision', stagedPath: '/staged' }),
        async () => true,
        { addNotification() { assert.fail('Unexpected global notification'); } }, () => {}, translate, statuses);
    await reload();
    assert.equal(statuses[0].tone, 'pending');
    assert.equal(statuses[0].completed, 0);
    const final = statuses.at(-1);
    assert.equal(final.tone, expectedTone);
    if (expectedTone === 'success') {
        assert.equal(final.completed, 7);
        assert.equal(final.total, 7);
        assert.ok(statuses.some(status => status.message === 'Applying firewall lists'));
    } else {
        assert.equal(final.total, undefined);
        assert.match(final.detail, /Last confirmed stage/);
    }
    assert.equal(disk, expectedDisk);
    if (policyCode === 25) assert.match(final.message, /DNS listener.*Restart core.*draft/);
    const expectedRevisions = expectedDisk === 'old' ? ['old-revision', 'new-revision'] : ['old-revision'];
    assert.deepEqual(revisions, policyCode === 0 ? expectedRevisions : []);
    if (policyCode !== 0)
        assert.equal(discarded, true);
}

async function checkRestartLoopAlert() {
    let state = 'dns-loop';
    const start = config.indexOf('const dnsLoopWarning =');
    const end = config.indexOf('\n        const saveAndReloadConfig', start);
    const alerts = [];
    const action = new Function('view_asclash_utils', '_', 'sourcePanel', 'validateAndStageConfig', 'fakeIPBase', 'serviceActionInProgress', 'setServiceActionInProgress',
        config.slice(start, end) + '\nreturn saveAndRestartCore;')(
        { createOperationProgress, applyStagedConfigWithRestart: async () => ({ state }) },
        x => x,
        { showEditorStatus(message, tone) { alerts.push({ message, tone }); } },
        async () => ({ stagedPath: '/staged', previousRevision: 'old' }),
        null, false, () => {});
    await action();
    assert.equal(alerts.at(-1).tone, 'warning');
    assert.match(alerts.at(-1).message, /main dnsmasq.*dns\.nameserver.*1053/);
    state = 'dns-port-conflict';
    await action();
    assert.match(alerts.at(-1).message, /another port for dns\.listen.*1053/);
}

async function checkRequestedListUpdate() {
    const start = utils.indexOf('async function updateListsAfterReload(');
    const end = utils.indexOf('async function waitForServiceJob(', start);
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
    const statuses = ['other-update|building', 'building', 'applying', 'deferred'];
    const update = createUpdater(async command => {
        const match = /^\/opt\/clash\/bin\/clash-rules update ([a-z0-9-]+)$/.exec(command);
        assert.ok(match);
        token = match[1];
        return { code: 0 };
    }, {
        read: async statusPath => {
            assert.equal(statusPath, '/tmp/clash/asclash-list-progress.status-' + token);
            const status = statuses[reads++];
            return status.includes('|') ? status : token + '|' + status;
        }
    }, { resolveDefault: promise => promise }, resolve => resolve());
    const stages = [];
    assert.deepEqual(await update(90000, phase => stages.push(phase)), { phase: 'deferred' });
    assert.deepEqual(stages, ['building', 'applying']);
    assert.equal(reads, statuses.length);
}

async function checkFastManualRestart() {
    const start = config.indexOf('async function runServiceAction(');
    const end = config.indexOf('async function initializeAceEditor(', start);
    assert.ok(start >= 0 && end > start);
    const createRestart = new Function('view_asclash_utils', 'getServiceStatus', 'serviceAlert', '_',
        'startStopButton', 'restartButton', serviceActionGuard + config.slice(start, end) + '\nreturn restartService;');
    const startStopButton = { setAttribute(k, v) { this[k] = v; }, disabled: false, textContent: 'Stop Service' };
    const restartButton = { disabled: false };
    const restart = createRestart({
        runClashServiceAction: async action => {
            assert.equal(action, 'restart');
            assert.equal(startStopButton.disabled, true);
            assert.equal(restartButton.disabled, true);
            return true;
        }
    }, () => assert.fail('Re-read already confirmed state'), { show() {} },
    text => text, startStopButton, restartButton);
    await restart();
    assert.equal(startStopButton.textContent, 'Stop Service');
    assert.equal(startStopButton.disabled, false);
    assert.equal(restartButton.disabled, false);
}

async function checkManualActionsAreExclusive() {
    const start = config.indexOf('let serviceActionInProgress =');
    const end = config.indexOf('async function initializeAceEditor(', start);
    const editorStart = config.indexOf('const dnsLoopWarning =');
    const editorEnd = config.indexOf("if (installed.kind !== 'meow') configApplyButtons.push", editorStart);
    const sourceStart = config.indexOf('const run = action => async () =>');
    const sourceEnd = config.indexOf('const download =', sourceStart);
    const createActions = new Function('fs', 'view_asclash_utils', 'ui', 'E', '_', 'startStopButton', 'restartButton',
        'validateAndStageConfig', 'editorButtons', 'L', 'setTimeout', 'window', 'editorFeedback', `
        ${config.slice(start, end)}
        const serviceAlert = { show() {} };
        const fakeIPBase = null, sourcePanel = { showEditorStatus() {} };
        updateConfigControls = () => { editorButtons.disabled = serviceActionInProgress; };
        ${config.slice(editorStart, editorEnd)}
        let busy = false;
        const fields = {}, scheduleMode = { value: 'never' };
        const showEditorStatus = (message, tone) => editorFeedback.push({ message, tone });
        const activationAlert = { show: showEditorStatus }, scheduleAlert = activationAlert, downloadAlert = activationAlert;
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
        { first: 'saveAndRestartCore', firstCommand: 'stage-restart-worker', running: true },
        { first: 'saveAndReloadConfig', firstCommand: 'stage-reload', running: true },
        { first: 'activateLocal', firstCommand: 'manual', running: true },
        { first: 'activateRemote', firstCommand: 'remote', running: true },
        { first: 'activateRemote', firstCommand: 'remote', running: true, slowResult: 'done' },
        { first: 'activateRemote', firstCommand: 'remote', running: true, slowResult: 'lost' },
        { first: 'activateRemote', firstCommand: 'remote', running: true, slowResult: 'active-schedule' },
        { first: 'activateRemote', firstCommand: 'remote', running: true, slowResult: 'active-draft' },
        { first: 'activateRemote', firstCommand: 'remote', running: true, slowResult: 'active-both' },
        { first: 'activateRemote', firstCommand: 'remote', running: true, slowResult: 'unknown' }
    ]) {
        const calls = [];
        const editorFeedback = [];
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
        const startStopButton = { disabled: false, setAttribute(k, v) { this[k] = v; } };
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
                    if (slowResult === 'lost') return { code: 1 };
                    return { code: 0, stdout: sourceToken + '|' + slowResult };
                }
                await dispatch(args[3]).catch(error => assert.equal(error.message, 'Injected service action failure'));
                return { code: 1, stderr: 'Injected worker failure' };
            }
            assert.fail('Unexpected worker invocation: ' + args);
        } }, {
            getClashRunning: async () => running,
            createOperationProgress,
            writeFile: async () => { sourceWrites++; },
            discardStagedConfig: async () => {},
            runClashServiceAction: action => dispatch(action).catch(() => null)
        }, { addNotification() {} }, (_tag, text) => text,
        text => text.includes('%s') ? { format: value => text.replace('%s', value) } : text,
        startStopButton, restartButton, scope => dispatch(scope === 'restart-worker' ? 'stage-restart-worker' : 'stage-reload'), editorButtons,
        { resolveDefault: (promise, fallback) => promise.catch(() => fallback) }, resolve => resolve(),
        { location: { reload() { reloads++; } }, sessionStorage: {
            setItem(key, value) { assert.equal(key, 'asclash-activation'); assert.equal(value, slowResult); }
        } }, editorFeedback);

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
        if (first === 'activateLocal')
            assert.deepEqual(editorFeedback.map(event => event.tone), ['pending', 'warning']);
        if (first === 'activateRemote' && slowResult === 'done')
            assert.deepEqual(editorFeedback.map(event => event.tone), ['pending', 'pending', 'pending', 'success']);
        assert.equal(sourceWrites, first === 'activateLocal' || first === 'activateRemote' ? 1 : 0);
        assert.equal(statusReads, slowResult ? 90 : 0);
        assert.equal(jobStatusReads, slowResult === 'lost' ? 12 : slowResult ? 3 : 0);
        if (slowResult?.startsWith('active-')) assert.equal(editorFeedback.at(-1).tone, 'warning');
        assert.equal(reloads, slowResult === 'done' || slowResult?.startsWith('active-') ? 1 : 0);
        assert.equal(startStopButton.disabled, false);
        assert.equal(restartButton.disabled, false);
        assert.equal(editorButtons.disabled, false);
    }
}

async function checkServiceStateTransaction() {
    const start = config.indexOf('async function runServiceAction(');
    const end = config.indexOf('async function restartService()', start);
    assert.ok(start >= 0 && end > start);
    const createToggle = new Function('view_asclash_utils', 'getServiceStatus', 'serviceAlert', '_',
        'startStopButton', 'restartButton', serviceActionGuard + config.slice(start, end) + '\nreturn toggleService;');
    for (const { running, result, after, label, tone } of [
        { running: null, label: 'Start Service', tone: 'warning' },
        { running: false, result: null, after: false, label: 'Start Service' },
        { running: false, result: null, after: true, label: 'Stop Service' },
        { running: false, result: true, label: 'Stop Service' },
        { running: true, result: false, label: 'Start Service' },
        { running: true, result: null, after: null, label: 'Stop Service' }
    ]) {
        const calls = [];
        const tones = [];
        const button = { setAttribute(k, v) { this[k] = v; }, 'data-action': running ? 'stop' : 'start',
            disabled: false, textContent: running ? 'Stop Service' : 'Start Service' };
        let reads = 0;
        const toggle = createToggle({
            runClashServiceAction: async action => {
                calls.push(action);
                return result;
            }
        }, async fallback => {
            assert.equal(fallback, null);
            return reads++ === 0 ? running : after;
        },
        { show(_message, tone) { tones.push(tone); } }, text => text, button, null);
        await toggle();
        assert.deepEqual(calls, running === null ? [] : [running ? 'stop' : 'start']);
        assert.equal(tones.at(-1), tone);
        assert.equal(button.disabled, false);
        assert.equal(button.textContent, label);
        assert.equal(button['data-action'], label === 'Stop Service' ? 'stop' : 'start');
    }
}

async function checkSourceOperationProgress() {
    const start = config.indexOf('const run = action => async () =>');
    const end = config.indexOf('const download =', start);
    const createRun = new Function('fs', 'view_asclash_utils', '_', 'L', 'setTimeout', 'alerts', 'remoteSaved', `
        let busy = false;
        const serviceActionInProgress = false, canApply = () => true, updateControls = () => {};
        const fields = { url: { value: 'https://example.org/config.yaml' }, dailyAt: { value: '07:30' } };
        const scheduleMode = { value: 'daily' };
        const helper = '/opt/clash/bin/asclash-config-save';
        const [downloadAlert, scheduleAlert, activationAlert] = alerts;
        const setServiceActionInProgress = () => {};
        ${config.slice(start, end)}
        return run;
    `);
    for (const [action, replies, counts, outcome, lastConfirmed] of [
        ['remote-download', ['queued|fetching', 'queued|downloaded', 'queued|validated', 'done|validated'],
            [0, 1, 1, 2, 3, 4], 'done'],
        ['schedule', ['done'], [0, 1, 2], 'done'],
        ['remote-download', ['Rejected YAML|downloaded'],
            [0, 1, 2], 'Rejected YAML', 'The YAML download finished'],
        ['remote', ['queued|draft-loaded', 'queued|validated', 'queued|restarting',
            'Activation failed|rolling-back'], [0, 1, 2, 3, 3, 3],
            'Activation failed', 'The YAML passed core and firewall validation']
    ]) {
        const events = { 'remote-download': [], schedule: [], remote: [] };
        const alerts = Object.values(events).map(list => ({ show: (message, tone, options) => list.push({ message, tone, options }) }));
        let token, statusReads = 0, previews = 0;
        const run = createRun({
            async exec(_path, args) {
                assert.deepEqual(args.slice(0, 2), ['source', 'start']);
                token = args[2];
                assert.equal(args[3], action);
                return { code: 0, stdout: 'started' };
            },
            async read() {
                statusReads++;
                return statusReads === 1 ? 'stale-token|done' : token + '|' + replies[statusReads - 2];
            }
        }, {
            createOperationProgress,
            async writeFile(_path, data) { assert.equal(JSON.parse(data).dailyAt, '07:30'); }
        }, message => message.includes('%s') ? { format: value => message.replace('%s', value) } : message,
        { resolveDefault: (promise, fallback) => promise.catch(() => fallback) }, resolve => resolve(), alerts,
        async () => { previews++; });

        await run(action)();
        assert.equal(statusReads, replies.length + 1);
        assert.equal(previews, action === 'remote-download' && outcome === 'done' ? 1 : 0);
        const result = events[action].at(-1);
        assert.ok(Object.entries(events).every(([area, list]) => area === action || list.length === 0));
        assert.deepEqual(events[action].filter(event => event.options.total).map(event => event.options.completed), counts);
        if (outcome === 'done') {
            assert.equal(result.tone, 'success');
            assert.equal(result.options.completed, result.options.total);
        } else {
            assert.equal(result.tone, action === 'remote' ? 'warning' : 'error');
            assert.equal(result.message, outcome);
            assert.equal(result.options.detail, 'Last confirmed stage: ' + lastConfirmed);
        }
    }
}

function checkInlineAlert() {
    const start = utils.indexOf('function createInlineAlert(');
    const end = utils.indexOf('async function runClashServiceAction(', start);
    const createAlert = new Function('E', '_', utils.slice(start, end) + '\nreturn createInlineAlert;')(
        (tag, attrs = {}, children = []) => ({
            tag, attrs, children, hidden: Object.hasOwn(attrs, 'hidden'), style: {}, dataset: {}
        }), message => message.includes('%s') ? {
            format: (...values) => message.replace(/%s/g, () => values.shift())
        } : message);
    const light = createAlert(true);
    const dark = createAlert(false);
    const [label, explanation, progressLine] = light.element.children;
    const [progress, caption] = progressLine.children;
    assert.equal(light.element.attrs.role, 'status');
    assert.equal(light.element.attrs['aria-atomic'], 'true');
    assert.equal(progress.tag, 'progress');
    assert.equal(progress.attrs.max, 100);
    assert.equal(progress.attrs['aria-label'], 'Service operation progress');
    assert.equal(light.element.hidden, true);
    light.show('Checking firewall lists…');
    assert.equal(light.element.hidden, false);
    assert.equal(light.element.dataset.tone, 'pending');
    assert.equal(progressLine.style.display, 'none');
    light.show('Sending command', 'pending', { detail: 'Waiting for the router.', completed: 0, total: 6 });
    assert.equal(progressLine.style.display, 'flex');
    assert.equal(progress.value, 0);
    assert.equal(caption.textContent, '0% · 0 of 6 stages confirmed');
    assert.equal(label.style.fontWeight, '700');
    assert.equal(explanation.textContent, 'Waiting for the router.');
    assert.equal(explanation.hidden, false);
    light.show('Lists applied.', 'success', { completed: 6, total: 6 });
    dark.show('Lists applied.', 'success');
    assert.notEqual(light.element.style.color, dark.element.style.color);
    assert.equal(light.element.dataset.tone, 'success');
    assert.equal(label.textContent, 'Lists applied.');
    assert.equal(progress.value, 100);
    assert.equal(caption.textContent, '100% · 6 of 6 stages confirmed');
    assert.equal(explanation.hidden, true);
    light.show('Lists deferred.', 'warning', { detail: 'Last confirmed stage: Clash is running' });
    assert.equal(progressLine.style.display, 'none');
    assert.equal(label.textContent, 'Lists deferred.');
    assert.equal(explanation.textContent, 'Last confirmed stage: Clash is running');
    light.show('');
    assert.equal(light.element.hidden, true);
    assert.equal(label.textContent, '');
}

async function checkServiceActionAlerts() {
    const readStart = utils.indexOf('async function waitForRequestedListUpdate(');
    const alertStart = utils.indexOf('async function runClashServiceAction(');
    const createAction = new Function('fs', 'L', '_', 'getClashRunning', 'configOperationError', 'setTimeout', 'Date', `
        const CONFIG_SAVE_HELPER = '/opt/clash/bin/asclash-config-save';
        const LIST_PROGRESS_PATH = '/tmp/clash/asclash-list-progress';
        ${utils.slice(readStart, utils.indexOf('async function applyStagedConfigWithRestart(', readStart))}
        ${operationProgressSource}
        ${utils.slice(alertStart, utils.indexOf('async function detectMihomoArchitecture(', alertStart))}
        return runClashServiceAction;
    `);
    for (const [action, jobStatus, phase, procd, expected, pendingCounts, tone, finalMessage, lastStage] of [
        ['stop', 'done', null, false, false, [0, 2], 'success', /Service is stopped/],
        ['stop', 'done', null, true, null, [0, 2], 'warning', /stopped/, 'The service operation finished'],
        ['stop', 'failed|verifying', null, true, null, [0, 2], 'warning', /stopped/, 'The service operation finished'],
        ['start', 'done', 'applied', true, true, [0, 5, 7], 'success', /lists are ready/],
        ['start', 'done', 'applied|other', true, true, [0, 5, 7], 'success', /lists are ready/],
        ['start', 'done', 'applied|unchanged', true, true, [0, 5, 7], 'success', /already up to date/],
        ['start', 'done', 'applied|updated', false, null, [0, 5, 7], 'warning', /started/, 'The firewall list check completed'],
        ['start', 'done', 'deferred|updated', true, true, [0, 5], 'warning', /was deferred/, 'OpenWrt confirmed that Clash is running'],
        ['start', 'done', 'missing', true, true, [0, 5], 'warning', /list application could not be confirmed/, 'OpenWrt confirmed that Clash is running'],
        ['restart', 'done', 'failed', true, true, [0, 5], 'warning', /application failed/, 'OpenWrt confirmed that Clash is running'],
        ['restart', 'failed', null, true, null, [0], 'warning', /restart could not be confirmed/],
        ['restart', 'failed|dns-checks', null, true, null, [0, 3], 'warning', /restart could not be confirmed/, 'Clash data listeners and routing were verified'],
        ['start', 'busy', null, false, null, [0], 'error', /Busy/]
    ]) {
        const alerts = [];
        let token, jobReads = 0, listReads = 0, now = 0;
        const run = createAction({
            exec: async (path, args) => {
                assert.equal(path, '/opt/clash/bin/asclash-config-save');
                token = args[1];
                assert.deepEqual(args, action === 'restart' ? ['restart-service', token, 'lists'] :
                    ['service-job', token, action]);
                if (jobStatus === 'busy') return { code: 75, stderr: 'Busy' };
                throw new Error('RPC response lost after dispatch');
            },
            read: async path => {
                if (path === '/tmp/asclash-config-save.status-' + token) {
                    assert.notEqual(jobStatus, 'busy', 'Polled after a rejected action');
                    if (++jobReads === 1) return 'other|done';
                    if (action === 'stop' && jobReads === 2) return token + '|verifying';
                    return token + '|' + jobStatus;
                }
                assert.ok(phase, 'Unexpected list status read');
                assert.equal(path, '/tmp/clash/asclash-list-progress.status-' + token);
                assert.equal(alerts.at(-1).message, 'Waiting for the firewall check');
                return ++listReads === 1 || phase === 'missing' ? 'other|applied' : token + '|' + phase;
            }
        }, { resolveDefault: (promise, fallback) => promise.catch(() => fallback) },
        message => message.includes('%s') ? { format: value => message.replace('%s', value) } : message,
        async fallback => { assert.equal(fallback, null); return procd; },
        launch => new Error(launch.stderr), resolve => { now += 1000; resolve(); }, { now: () => now });
        assert.equal(await run(action, (message, tone, progress) => alerts.push({ message, tone, ...progress }), 2500), expected);
        const total = action === 'stop' ? 3 : 8;
        const pending = alerts.slice(0, -1);
        assert.deepEqual(pending.map(alert => alert.completed), pendingCounts);
        assert.ok(pending.every(alert => alert.tone === 'pending' && alert.total === total && alert.detail));
        const final = alerts.at(-1);
        assert.equal(final.tone, tone);
        assert.match(final.message, finalMessage);
        if (tone === 'success') {
            assert.equal(final.completed, total);
            assert.equal(final.total, total);
        } else {
            assert.equal(final.total, undefined);
            assert.equal(final.detail, lastStage ? 'Last confirmed stage: ' + lastStage : 'No stage has been confirmed yet.');
        }
        assert.equal(jobReads, jobStatus === 'busy' ? 0 : action === 'stop' ? 3 : 2);
        assert.equal(listReads, phase ? 2 : 0);
    }

    const alerts = [];
    const servicePhases = ['queued', 'other|verifying', 'executing', 'executing', 'runtime-checks', 'dns-checks', 'verifying', 'done'];
    const firewallPhases = ['other|applying', 'building', 'building', 'applying', 'building', 'applying', 'applied|updated'];
    let token, now = 0;
    const run = createAction({
        exec: async (_path, args) => {
            token = args[1];
            return { code: 0 };
        },
        read: async path => {
            const phases = path === '/tmp/asclash-config-save.status-' + token ? servicePhases : firewallPhases;
            const phase = phases.shift() || '';
            return phase.startsWith('other|') ? phase : token + '|' + phase;
        }
    }, { resolveDefault: (promise, fallback) => promise.catch(() => fallback) },
    message => message, async () => true,
    () => assert.fail('Valid dispatch rejected'), resolve => { now += 1000; resolve(); }, { now: () => now });
    assert.equal(await run('restart', (message, tone, { completed, detail }) => alerts.push([message, tone, completed, detail]), 20000), true);
    assert.deepEqual(servicePhases, []);
    assert.deepEqual(firewallPhases, []);
    assert.deepEqual(alerts, [
        ['Sending command', 'pending', 0, 'Waiting for the router to acknowledge the service command.'],
        ['Command accepted', 'pending', 1, 'Waiting for OpenWrt to start the service operation.'],
        ['Clash is restarting…', 'pending', 1, 'Firewall lists are reused when the policy matches, or rebuilt when needed.'],
        ['Checking Clash data listeners and routing', 'pending', 2, ''],
        ['Checking startup DNS', 'pending', 3, 'Completing DNS setup for the active configuration.'],
        ['Verifying service state', 'pending', 4, 'OpenWrt finished the operation and is checking the Clash process.'],
        ['Waiting for the firewall check', 'pending', 5, 'Clash is running. Waiting for the result of the post-start list check.'],
        ['Preparing firewall lists', 'pending', 5, 'Checking provider data and the active firewall policy.'],
        ['Applying firewall lists', 'pending', 6, 'Submitting a rules batch to nftables.'],
        ['Preparing firewall lists', 'pending', 6, 'Checking provider data and the active firewall policy.'],
        ['Applying firewall lists', 'pending', 6, 'Submitting a rules batch to nftables.'],
        ['Confirming Clash readiness', 'pending', 7, 'The firewall list check completed. Checking that Clash is still running.'],
        ['Clash is running. Firewall lists were updated after startup.', 'success', 8, undefined]
    ]);
}

async function checkRequestedApply() {
    const resolveDefault = { resolveDefault: (promise, fallback) => promise.catch(() => fallback) };
    let token;
    const applyStart = utils.indexOf('async function applyStagedConfigWithRestart(');
    const applyEnd = utils.indexOf('function createInlineAlert(', applyStart);
    const createApply = new Function('fs', 'L', 'discardStagedConfig', 'waitForRequestedListUpdate', 'setTimeout',
        `const CONFIG_SAVE_HELPER = '/opt/clash/bin/asclash-config-save'; ${utils.slice(applyStart, applyEnd)}
        return applyStagedConfigWithRestart;`);
    let removed = '';
    const busy = createApply({
        exec: async () => ({ code: 75 }),
        read: () => assert.fail('Polled for a rejected launch')
    }, resolveDefault, async file => { removed = file; });
    assert.deepEqual(await busy('/stage', 'old', 1000), { state: 'source-busy' });
    assert.equal(removed, '/stage');

    const nextRevision = 'a'.repeat(64);
    let reads = 0;
    const apply = createApply({
        exec: async (_path, args) => {
            token = args[1];
            assert.deepEqual(args, ['apply-config-restart', token, '/stage', 'old']);
            throw new Error('Lost apply reply');
        },
        read: async file => {
            assert.equal(file, '/tmp/asclash-config-save.status-' + token);
            return ++reads === 1 ? 'other|done' : token + '|done|' + nextRevision;
        }
    }, resolveDefault, () => assert.fail('Removed a job input after lost RPC'),
    async (job, _deadline, onProgress) => {
        assert.equal(job, token);
        onProgress('building');
        return { phase: 'applied' };
    }, resolve => resolve());
    const ready = await apply('/stage', 'old', 1000);
    assert.equal(ready.state, 'done');
    assert.equal(ready.revision, nextRevision);
    const reported = [];
    assert.deepEqual(await ready.waitForLists(phase => reported.push(phase)), { phase: 'applied' });
    assert.deepEqual(reported, ['building']);

    const noLists = createApply({
        exec: async (_path, args) => { token = args[1]; return { code: 0 }; },
        read: async () => token + '|done|' + nextRevision + '|none'
    }, resolveDefault, () => assert.fail('Unexpected cleanup'),
    () => assert.fail('General interception should not wait for generated lists'), resolve => resolve());
    assert.deepEqual(await noLists('/stage', 'old', 1000),
        { state: 'done', revision: nextRevision, waitForLists: null });

    const editorStart = config.indexOf('const dnsLoopWarning =');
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
        createOperationProgress,
        commitStagedConfig: () => assert.fail('The browser must not write active YAML before restart'),
        applyStagedConfigWithRestart: async (...args) => {
            assert.deepEqual(args, ['/staged', 'old-revision', 90000]);
            return { state: 'rolled-back' };
        }
    }, async () => ({ stagedPath: '/staged', previousRevision: 'old-revision', value: 'new YAML' }),
    { updateControls() {}, showEditorStatus(_message, tone) { tones.push(tone); } },
    async () => assert.fail('Existing service state cannot confirm a rejected restart'), value => value);
    await saveAndRestart();
    assert.equal(tones.at(-1), 'warning');

    async function checkEditorOrder(selective, completion) {
        const events = [];
        let resolved, began;
        const waitingForLists = new Promise(resolve => { began = resolve; });
        const listResult = new Promise(resolve => { resolved = resolve; });
        const action = new Function('view_asclash_utils', 'validateAndStageConfig', 'sourcePanel', 'getServiceStatus', '_', `
            ${serviceActionGuard}
            let editorBaseConfig, editorBaseRevision;
            const fakeIPBase = null, startStopButton = null, restartButton = null;
            const updateEditStatus = () => {};
            ${config.slice(editorStart, editorEnd)}
            return saveAndRestartCore;
        `)({
            createOperationProgress,
            applyStagedConfigWithRestart: async () => ({
                state: 'done', revision: nextRevision,
                waitForLists: selective ? onProgress => {
                    onProgress('building');
                    onProgress('applying');
                    began();
                    return listResult;
                } : null
            })
        }, async () => ({ stagedPath: '/staged', previousRevision: 'old', value: 'new YAML' }), {
            updateControls() {},
            showEditorStatus(message, tone, data) { events.push({ message, tone, ...data }); }
        }, async () => true, value => value);

        const task = action();
        if (selective) {
            await waitingForLists;
            assert.ok(events.every(e => e.tone === 'pending' && e.completed < e.total));
            assert.equal(events.at(-1).message, 'Applying firewall lists');
            resolved(completion);
        }
        await task;
        const final = events.at(-1);
        assert.equal(events.filter(event => event.tone !== 'pending').length, 1);
        if (!selective || completion?.phase === 'applied') {
            assert.equal(final.tone, 'success');
            assert.equal(final.completed, selective ? 4 : 3);
            assert.equal(final.total, final.completed);
            assert.match(final.message, /Configuration applied.*Clash is running/);
            if (!selective) assert.doesNotMatch(final.message, /lists/i);
        } else {
            assert.equal(final.tone, 'warning');
            assert.equal(final.total, undefined);
            assert.match(final.detail, /Last confirmed stage.*Clash restarted/);
        }
    }
    await checkEditorOrder(false);
    await checkEditorOrder(true, { phase: 'applied' });
    await checkEditorOrder(true, { phase: 'failed' });
    await checkEditorOrder(true, { phase: 'deferred' });
    await checkEditorOrder(true, null);
}

function checkEditorStatus() {
    const start = config.indexOf('function updateEditorTitle()');
    const end = config.indexOf('let fakeIPPreviewYAML', start);
    const renderStatus = new Function('_', 'editorMode', 'remoteActive', 'remoteDraft', 'editorBaseConfig',
        'initialManual', 'manualBuffer', 'editor', `
        const selectedUrl = 'https://example.org/list';
        const editorTitle = {}, editStatus = {}, remoteNotice = {};
        ${config.slice(start, end)}
        updateEditorTitle();
        return [editorTitle.textContent, editStatus.hidden ? null : editStatus.textContent];
    `);
    const describe = (mode, remoteActive, remoteDraft, initial, edited) => renderStatus(text => text,
        mode, remoteActive, remoteDraft, 'active YAML', initial, initial, edited === undefined ? null : { getValue: () => edited });
    assert.deepEqual(describe('manual', false, null, 'active YAML'), ['Local configuration', null]);
    assert.deepEqual(describe('manual', false, null, 'active YAML', 'edited YAML'), ['Local draft', 'Unsaved changes']);
    assert.deepEqual(describe('manual', false, null, 'saved YAML'), ['Local draft', 'Saved draft · not applied']);
    assert.deepEqual(describe('manual', true, null, 'active YAML'), ['Local draft', 'Saved draft · not applied']);
    assert.deepEqual(describe('remote', true, null, 'saved YAML'), ['Active URL configuration', null]);
    assert.deepEqual(describe('remote', true, { url: 'https://example.org/list', yaml: 'new URL YAML' }, 'saved YAML'), ['URL configuration preview', null]);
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
    const text = '\r\n# user comment\r\nx-fork: |+\r\n  value  \r\n\r\n';
    const exact = new Function('fs', 'view_asclash_utils', 'editor', `
        const remoteActive = false, editorMode = 'manual';
        const editorBaseConfig = 'old', editorBaseRevision = 'previous';
        ${config.slice(start, end)}
        return validateAndStageConfig;
    `)({ read: async path => path === 'stage' ? text : 'old' }, {
        configRevisions: async () => ({ config: 'previous' }),
        stageValidatedConfig: async value => {
            assert.equal(value, text);
            return { ok: true, path: 'stage' };
        }
    }, { getValue: () => text });
    assert.equal((await exact()).prepared, false);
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

function createSettingsForm(read, helpers, separate = false) {
    const settings = fs.readFileSync(path.join(path.dirname(configPath), 'settings.js'), 'utf8');
    return new Function('fs', 'view_asclash_utils', '_',
        'transformProxyMode', 'normalizeDhcpIPv4', 'removeLegacyDeviceDirectRules', 'SEPARATE_RUNTIME',
        settings.slice(settings.indexOf('const DEFAULT_DIRECT_SUBNETS'), settings.indexOf('function normalizeDhcpIPv4(')) +
        settings.slice(settings.indexOf('async function saveSettings('), settings.indexOf('// SECTION: System detection')) +
        '\nreturn { loadSettingsForm, saveSettings };')(
        { read }, helpers,
        value => value.includes('%s') ? { format: text => value.replace('%s', text) } : value,
        yaml => separate ? assert.fail('rewrote source mode') : yaml,
        new Function(settings.slice(settings.indexOf('function normalizeDhcpIPv4('),
            settings.indexOf('async function getPermanentDhcpDevices(')) + '\nreturn normalizeDhcpIPv4;')(),
        yaml => separate ? assert.fail('rewrote source DIRECT rules') : yaml, separate);
}

const settingsArgs = ['explicit', 'mixed', 'system', false, false, false, false, false,
    [], false, '', '', undefined, false, false, '', ''];

async function checkSeparateRuntime() {
    for (const mode of ['tun', 'mixed', 'tproxy', 'redirect_tun', 'redirect_tproxy']) {
        let saved = false;
        const { saveSettings } = createSettingsForm(async path =>
            path.endsWith('config.yaml') ? '# retain\nrules: []\n' : '', {
            configRevisions: async () => ({ settings: 'before', config: 'raw' }),
            saveSettingsPair: async (text, staged) => {
                assert.ok(text.includes('PROXY_MODE=' + mode + '\n'));
                assert.equal(staged, null);
                saved = true;
            }
        }, true);
        const args = settingsArgs.slice();
        args[1] = mode;
        args[12] = [];
        assert.equal((await saveSettings(...args, 'before')).needsRestart, true);
        assert.ok(saved);
    }
}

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

async function checkDirectSourcePortSettings() {
    let content = 'PROXY_MODE=mixed\nDIRECT_SOURCE_PORTS=both:6881\n';
    let revision = 'first';
    let writes = 0;
    const { loadSettingsForm, saveSettings } = createSettingsForm(async path =>
        path.endsWith('config.yaml') ? 'mode: rule\n' : content, {
        configRevisions: async () => ({ settings: revision, config: 'same-config' }),
        saveSettingsPair: async (payload, stage) => {
            assert.equal(stage, null);
            content = payload;
            revision = 'written-' + ++writes;
        }
    });
    assert.equal((await loadSettingsForm()).settings.directSourcePorts, 'both:6881');
    assert.equal(await saveSettings(...settingsArgs, revision, ['tcp:0']), false);
    assert.equal(writes, 0);
    assert.equal((await saveSettings(...settingsArgs, revision, ['udp:6881', 'tcp:6881', 'udp:7'])).needsRestart, true);
    assert.match(content, /^DIRECT_SOURCE_PORTS=udp:7,both:6881$/m);
    assert.equal((await saveSettings(...settingsArgs, revision, ['both:6881', 'udp:7'])).changed, false);
    assert.equal((await saveSettings(...settingsArgs, revision, [])).needsRestart, true);
    assert.doesNotMatch(content, /^DIRECT_SOURCE_PORTS=/m);
    const dnsArgs = [...settingsArgs];
    const before = content;
    assert.equal(await saveSettings(...dnsArgs, revision, [], null, '192.0.2.4/24'), false);
    assert.equal(content, before);
    for (const mode of ['true', 'tcp', 'udp', 'false']) {
        dnsArgs[14] = mode;
        assert.equal((await saveSettings(...dnsArgs, revision, [], null, '192.0.2.4, 192.0.2.4')).needsRestart, true);
        const { settings } = await loadSettingsForm();
        assert.equal(settings.blockEncryptedDns, mode);
        assert.equal(settings.encryptedDnsExemptIps, '192.0.2.4');
        assert.doesNotMatch(content, /^DEVICE_BYPASS_IPS=192/m);
    }
    assert.equal((await saveSettings(...dnsArgs, revision, [])).needsRestart, true);
    assert.doesNotMatch(content, /^ENCRYPTED_DNS_EXEMPT_IPS=/m);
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
    });

    const form = await loadSettingsForm();
    assert.equal(form.settings.proxyMode, 'mixed');
    assert.equal(form.settingsRevision, 'first');

    content = 'PROXY_MODE=tun\n';
    revision = 'second';
    assert.equal(await saveSettings(...settingsArgs, form.settingsRevision, null, message => notifications.push(message)), false);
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
    await checkReload(async () => ({ code: 11, stdout: '' }), 'old');
    await checkReload(async () => ({ code: 14, stdout: '' }), 'old');
    await checkReload(async () => ({ code: 12, stdout: '' }), 'new');
    await checkReload(async () => ({ code: 0, stdout: '\n204' }), 'new', 'applied', 'success');
    await checkReload(async () => ({ code: 0, stdout: '\n204' }), 'new', 'failed', 'warning');
    await checkReload(async () => assert.fail('Reloaded a changed Fake-IP policy'), 'old', 'applied', 'warning', 3);
    await checkReload(async () => assert.fail('Reloaded a changed DNS listener'), 'old', 'applied', 'warning', 25);
    await checkReload(async () => assert.fail('Reloaded a DNS loop'), 'old', 'applied', 'warning', 24);
    await checkRestartLoopAlert();
    await checkRequestedListUpdate();
    await checkRequestedApply();
    await checkFastManualRestart();
    await checkManualActionsAreExclusive();
    await checkSourceOperationProgress();
    await checkServiceStateTransaction();
    checkInlineAlert();
    await checkServiceActionAlerts();
    await checkSavePairReply(() => { throw new Error('RPC disconnected after dispatch'); });
    await checkSavePairReply(() => ({ code: 1, stdout: 'started\n' }));
    await checkSeparateRuntime();
    await checkSettingsReadFailure();
    await checkSettingsKeepsCurrentReleaseSource();
    await checkSettingsFormSnapshot();
    await checkDirectSourcePortSettings();
    checkEditorStatus();
    await checkRetargetedEditor();
    console.log('Config staging, reload rejection and lost RPC response checks passed');
})().catch(error => { console.error(error); process.exitCode = 1; });

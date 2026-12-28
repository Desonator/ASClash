'use strict';

const fs = require('fs');
const path = require('path');
const assert = require('node:assert/strict');
const sourcePath = path.join(__dirname, '..', 'luci-app-asclash', 'rootfs', 'www', 'luci-static', 'resources', 'view', 'asclash', 'settings.js');
const source = fs.readFileSync(sourcePath, 'utf8');
const transform = new Function('_', source.slice(source.indexOf('function updateRedirectListener('),
    source.indexOf('async function detectCurrentProxyMode(')) + '\nreturn transformProxyMode;')(value => value);
const redirectConfig = 'mode: rule\nredir-port: 8893\ntproxy-port: 7894\nrules:\n  - MATCH,DIRECT';
const viaTun = transform(redirectConfig, 'redirect_tun', 'gvisor');
const viaTproxy = transform(viaTun, 'redirect_tproxy', 'system');
if (!/^redir-port: 8893$/m.test(viaTun) || !/^  stack: gvisor$/m.test(viaTun) ||
    /^tproxy-port:/m.test(viaTun) || !/^tproxy-port: 7894$/m.test(viaTproxy) ||
    /^tun:/m.test(viaTproxy) || (viaTproxy.match(/^redir-port:/gm) || []).length !== 1 ||
    !viaTproxy.includes('  - MATCH,DIRECT') || (viaTproxy.match(/name: asclash-redir/g) || []).length !== 1)
    throw new Error('REDIRECT config transformation mismatch');
const withListeners = 'allow-lan: false\nlisteners:\n  - name: user-inbound\n    type: socks\n    port: 10808\nrules:\n  - MATCH,DIRECT\n';
const configured = transform(withListeners, 'redirect_tun', 'system');
if (!configured.includes('allow-lan: false') || !configured.includes('  # ASCLASH:TCP-REDIRECT-BEGIN\n  - name: asclash-redir') ||
    !configured.includes('  # ASCLASH:TCP-REDIRECT-END\n  - name: user-inbound'))
    throw new Error('Existing listeners or managed markers were changed');
const switched = transform(configured, 'mixed', 'system');
if (switched.includes('ASCLASH:TCP-REDIRECT') || !switched.includes('  - name: user-inbound'))
    throw new Error('Managed listener was not removed cleanly');
const addedListener = '  # Added after enabling REDIRECT\n  - name: late-inbound\n    type: socks\n    port: 10809';
const withLateListener = viaTun.replace('# ASCLASH:TCP-REDIRECT-END',
    '# ASCLASH:TCP-REDIRECT-END\n' + addedListener);
for (const input of [withLateListener, transform(withLateListener, 'redirect_tproxy', 'system')]) {
    const withoutRedirect = transform(input, 'mixed', 'system');
    if (!withoutRedirect.includes('listeners:\n' + addedListener) ||
        (withoutRedirect.match(/^listeners:/gm) || []).length !== 1 ||
        /ASCLASH:TCP-REDIRECT|name: asclash-redir/.test(withoutRedirect))
        throw new Error('Listener added under the generated heading was not preserved');
}
if (/^listeners:/m.test(transform(viaTun, 'mixed', 'system')))
    throw new Error('Unused generated listeners heading was not removed');
for (const mode of ['tproxy', 'mixed', 'redirect_tproxy', 'redirect_tun', 'tun']) {
    const first = transform(redirectConfig.replaceAll('\n', '\r\n'), mode, 'system');
    const repeated = transform(first, mode, 'system');
    if (repeated !== first ||
        (repeated.match(/^# Proxy Mode:/gm) || []).length !== 1 ||
        (repeated.match(/^# ASCLASH:PROXY-MODE-BEGIN\r?$/gm) || []).length !== 1 ||
        (repeated.match(/^# ASCLASH:PROXY-MODE-END\r?$/gm) || []).length !== 1 ||
        !repeated.includes('# ASCLASH:PROXY-MODE-END\r\nredir-port: 8893'))
        throw new Error(`Invalid managed proxy-mode markers for ${mode}`);
}
const start = source.indexOf('function normalizeDhcpIPv4(');
const end = source.indexOf('\nfunction interfacesForMode', start);
if (start < 0 || end < 0) throw new Error('Could not locate device-direct helpers');

const mockUci = {
	load: async () => {},
	sections: () => [
		{ ip: '192.168.1.110', mac: 'AA:BB:CC:DD:EE:FF', name: 'phone' },
		{ ip: '192.168.1.111', mac: 'AA:BB:CC:DD:EE:00', name: 'disabled', ignore: '1' },
		{ ip: '999.1.1.1', mac: 'AA:BB:CC:DD:EE:01', name: 'invalid' }
	]
};
const helpers = new Function('_', 'uci', `${source.slice(start, end)}\nreturn { removeLegacyDeviceDirectRules, getPermanentDhcpDevices };`)(value => value, mockUci);
const manual = '  - SRC-IP-CIDR,192.168.1.110/32,DIRECT # user rule';
const config = ['mode: global', 'rules:', '  # ASCLASH:DEVICE-DIRECT-BEGIN',
    '  # Generated from permanent DHCP reservations; packets enter Mihomo and use its DIRECT rule.',
    '  - SRC-IP-CIDR,192.168.1.111/32,DIRECT # ASCLASH:DEVICE-DIRECT',
    manual, '  # ASCLASH:DEVICE-DIRECT-END', '  - MATCH,Proxy', ''].join('\r\n');
const cleaned = helpers.removeLegacyDeviceDirectRules(config);
const expected = ['mode: global', 'rules:', manual, '  - MATCH,Proxy', ''].join('\r\n');
if (cleaned !== expected || helpers.removeLegacyDeviceDirectRules(cleaned) !== expected)
    throw new Error('Legacy cleanup changed manual rules or line endings');
if (!source.includes("settings.deviceBypassIPs || []"))
    throw new Error('Device selection must use ASClash settings');

function checkUnavailableInterfaceSelection() {
    const checkboxes = [];
    const labels = new Map();
    const createElement = (tag, attrs, children) => {
        const node = { ...attrs, style: {}, appendChild() {}, addEventListener() {} };
        if (tag === 'input' && attrs.type === 'checkbox') checkboxes.push(node);
        if (tag === 'label') labels.set(attrs.for, children[1]);
        if (tag === 'span') node.textContent = children;
        return node;
    };
    const ui = { E: createElement, _: value => value.includes('%s') ? { format: name => value.replace('%s', name) } : value };
    for (const token of ['SETTINGS_HEADING_STYLE', 'SETTINGS_DESCRIPTION_STYLE', 'PANEL_BORDER', 'PANEL_CARD_BG',
        'PANEL_TEXT', 'PANEL_BORDER_ITEM', 'PANEL_ITEM_BG', 'PANEL_AUTO_BG', 'PANEL_CHK_BG'])
        ui[token] = '';
    const { createInterfaceEntry, createInterfaceSelector } = new Function(...Object.keys(ui),
        source.slice(source.indexOf('function createInterfaceEntry('), source.indexOf('async function detectLanBridge(')) +
        source.slice(source.indexOf('function createInterfaceSelector('), source.indexOf('function settingsFaq(')) +
        '\nreturn { createInterfaceEntry, createInterfaceSelector };')(...Object.values(ui));
    const available = ['br-lan', 'wan'].map(createInterfaceEntry);
    const settings = { includedInterfaces: ['br-lan', 'wg_backup'], excludedInterfaces: ['wan', 'wan_backup'] };
    for (const [mode, selected] of [['explicit', settings.includedInterfaces], ['exclude', settings.excludedInterfaces]]) {
        checkboxes.length = 0;
        createInterfaceSelector(available, selected, { ...settings, mode });
        assert.deepEqual(checkboxes.map(box => box.value).sort(), ['br-lan', 'wan', 'wan_backup', 'wg_backup']);
        assert.deepEqual(checkboxes.filter(box => box.checked).map(box => box.value).sort(), [...selected].sort());
        const missing = mode === 'explicit' ? 'wg_backup' : 'wan_backup';
        assert.equal(labels.get('iface_' + missing).textContent, missing + ' (currently unavailable)');
        const checkbox = checkboxes.find(box => box.value === missing);
        assert.ok(!checkbox.disabled);
        checkbox.checked = false;
        assert.deepEqual(checkboxes.filter(box => box.checked).map(box => box.value), [selected[0]]);
    }
    checkboxes.length = 0;
    const many = Array.from({ length: 256 }, (_, i) => createInterfaceEntry('eth0.' + i));
    createInterfaceSelector([...available, ...many, many[0]], ['br-lan', 'eth0.255'], {
        ...settings, mode: 'explicit', autoDetectLan: true, detectedLan: 'br-lan'
    });
    assert.equal(checkboxes.length, 260);
    assert.deepEqual(checkboxes.filter(box => box.checked).map(box => box.value), ['br-lan', 'eth0.255']);
    assert.deepEqual(checkboxes.filter(box => box.disabled).map(box => box.value), ['br-lan']);
}

checkUnavailableInterfaceSelection();

function checkRapidInterfaceModeSwitch() {
    const radios = ['explicit', 'exclude'].map(value => ({
        value, addEventListener(_name, handler) { this.change = handler; }
    }));
    const boxes = ['br-lan', 'wan-backup'].map(value => ({
        value, checked: false,
        nextElementSibling: { style: {}, querySelector: () => null, appendChild() {} }
    }));
    const captions = { h3: {}, '.cbi-section-descr': {} };
    const containers = { 'auto-detect-lan-container': { style: {} }, 'auto-detect-wan-container': { style: {} } };
    const autoDetect = { '#auto_detect_lan': { checked: true }, '#auto_detect_wan': { checked: false } };
    const settings = { includedInterfaces: ['br-lan'], excludedInterfaces: ['wan-backup'], detectedWan: 'wan' };
    const statuses = [];
    const dependencies = {
        document: { getElementById: id => containers[id] },
        modeSelector: { querySelectorAll: () => radios },
        interfaceSelector: { querySelectorAll: () => boxes, querySelector: key => captions[key] },
        autoDetectOptions: { querySelector: key => autoDetect[key] },
        settings, detectedLanBridge: '', detectedWanInterface: 'wan',
        updateCurrentStatus: (mode, lan, wan, selected) => statuses.push({ mode, lan, wan, selected }),
        _: value => value, PANEL_BORDER_ITEM: '', PANEL_AUTO_BG: '', PANEL_CHK_BG: '', PANEL_ITEM_BG: '', PANEL_TEXT: ''
    };
    const section = (start, end) => source.slice(source.indexOf(start), source.indexOf(end, source.indexOf(start)));
    new Function(...Object.keys(dependencies),
        section('function interfacesForMode(', 'async function saveSettings(') +
        section('function setAutomaticInterface(', 'function settingsFaq(') +
        section('function updateInterfaceCheckboxes(', 'return view.extend(') +
        section('        const modeRadios =', '        let restartPending ='))(...Object.values(dependencies));

    radios[0].change();
    assert.deepEqual(boxes.filter(box => box.checked).map(box => box.value), ['br-lan']);
    radios[1].change();
    assert.deepEqual(boxes.filter(box => box.checked).map(box => box.value), ['wan-backup']);
    assert.deepEqual(statuses.at(-1), { mode: 'exclude', lan: true, wan: false, selected: ['wan-backup'] });
    assert.equal(containers['auto-detect-wan-container'].style.display, 'block');
}

checkRapidInterfaceModeSwitch();

async function checkSettingsRestart() {
    const scope = (start, end) => source.slice(source.indexOf(start), source.indexOf(end, source.indexOf(start)));
    const alerts = [];
    const checked = [{ value: 'wan' }];
    const saveFeedback = [];
    const observed = [];
    let result = null;
    let liveReject = false;
    let ipv4Only = true;
    const mocks = {
        fs: {
            exec: async (command, args) => {
                assert.equal(command, '/usr/sbin/nft');
                assert.deepEqual(args, ['list', 'chain', 'inet', 'clash', 'CLASH_MARK']);
                const rule = ipv4Only ? 'udp dport 443 reject with icmp port-unreachable' : 'udp dport 443 reject';
                return { code: 0, stdout: 'chain CLASH_MARK {\n' + (liveReject ? '\t' + rule + '\n' : '') + '}' };
            }
        },
        L: { resolveDefault: (promise, fallback) => promise.catch(() => fallback) },
        setTimeout: resolve => resolve(),
        _: value => value.includes('%s') ? { format: detail => value.replace('%s', detail) } : value,
        E: (_tag, attrs) => attrs,
        updateDraft() { assert.equal(mocks.saveButton.disabled, false); },
        saveButton: { disabled: false },
        serviceAlert: { show: (text, tone) => alerts.push({ text, tone }) },
        view_asclash_utils: { runClashServiceAction: async (action, show) => {
            assert.equal(action, 'restart');
            assert.equal(mocks.saveButton.disabled, true);
            show(result === true ? 'Firewall lists are ready' : 'Restart unconfirmed', result === true ? 'success' : 'warning');
            return result;
        } },
        showSaveFeedback: () => saveFeedback.push('updated'),
        recordActiveQuic: blocked => observed.push(blocked),
        detectLanBridge: async () => 'br-lan', detectWanInterface: async () => 'wan',
        modeSelector: { querySelector: () => ({ value: 'exclude' }) },
        autoDetectOptions: { querySelector: () => ({ checked: false }) },
        interfaceSelector: { querySelectorAll: selector => {
            assert.equal(selector, 'input[type="checkbox"]:checked');
            return checked;
        } },
        updateCurrentStatus: (_mode, _lan, _wan, selected) => { assert.deepEqual(selected, ['wan-backup']); }
    };
    const { restart, quicPolicyNeedsRestart, isPending } = new Function(...Object.keys(mocks),
        scope('async function quicPolicyNeedsRestart(', '// SECTION: Network interface helpers') +
        'let restartPending = true, detectedLanBridge, detectedWanInterface; const settings = { blockQuic: false };\n' +
        scope('        const restartButton =', '        const buttonContainer =') +
        '\nreturn { restart: restartButton, quicPolicyNeedsRestart, isPending: () => restartPending };')(...Object.values(mocks));

    assert.equal(await quicPolicyNeedsRestart(false), false);
    assert.equal(await quicPolicyNeedsRestart(true), true);
    liveReject = true;
    assert.equal(await quicPolicyNeedsRestart(false), true);
    assert.equal(await quicPolicyNeedsRestart(true), false);
    ipv4Only = false;
    assert.equal(await quicPolicyNeedsRestart(true), false);
    ipv4Only = true;
    liveReject = false;

    await restart.click();
    assert.equal(isPending(), true);
    assert.deepEqual(saveFeedback, []);
    assert.equal(alerts.at(-1).tone, 'warning');

    result = true;
    liveReject = true;
    await restart.click();
    assert.equal(isPending(), true);
    assert.deepEqual(saveFeedback, ['updated']);
    liveReject = false;
    checked[0].value = 'wan-backup';
    await restart.click();
    assert.equal(isPending(), false);
    assert.deepEqual(saveFeedback, ['updated', 'updated']);
    assert.deepEqual(observed, [true, false]);
    assert.deepEqual(checked, [{ value: 'wan-backup' }]);
    assert.equal(alerts.at(-1).tone, 'success');
    assert.equal(mocks.saveButton.disabled, false);
}

function checkInterfaceClearPlacement() {
	const start = source.indexOf('        const clearButton =');
	const end = source.indexOf('        function updateCurrentStatus(', start);
	const entries = [
		{ checked: true, parentElement: { hidden: false } },
		{ checked: true, disabled: true },
		{ checked: true, parentElement: { hidden: true } }
	];
	let refreshed = false;
	const selector = {
		dispatchEvent(event) { refreshed = event.type === 'asclash-settings-summary-change'; },
		querySelectorAll(query) {
			assert.equal(query, 'input[type="checkbox"]:checked');
			return entries.filter(entry => entry.checked);
		},
		appendChild(child) { this.clear = child; }
	};
	const makeButtons = new Function('E', '_', 'interfaceSelector', 'saveButton', 'saveAlert', 'serviceAlert',
		`const PANEL_BORDER_ITEM = 'default', PANEL_ITEM_BG = 'background', PANEL_TEXT = 'text';
		${source.slice(start, end)}
		return buttonContainer;`);
	const actions = makeButtons((tag, attrs, children) => ({ tag, attrs, children }), text => text,
		selector, { children: 'Save Settings' }, { element: {} }, { element: {} });
	assert.equal(selector.clear.attrs.class, 'asclash-settings-actions');
	assert.equal(selector.clear.children.children, 'Clear All Interfaces');
	assert.deepEqual(actions.children.find(child => child.attrs.class === 'asclash-settings-actions')
		.children.map(button => button.children), ['Save Settings', 'Restart Service']);
	selector.clear.children.attrs.click();
	assert.deepEqual(entries.map(entry => entry.checked), [false, true, true]);
	assert.ok(refreshed);
}

async function checkFlowOffloadControls() {
    const utils = fs.readFileSync(path.join(path.dirname(sourcePath), 'utils.js'), 'utf8');
    const translate = key => key.includes('%s') ? { format: (...args) => key.replace(/%s/g, () => args.shift()) } : key;
    const createOperationProgress = new Function('_',
        utils.slice(utils.indexOf('function createOperationProgress('), utils.indexOf('async function runClashServiceAction(')) +
        '\nreturn createOperationProgress;')(translate);
    const events = [], calls = [], elements = new Map();
    let configured = 'software', trial = '', remaining = 40, poll;
    const start = source.indexOf('function createFlowOffloadControls(');
    const end = source.indexOf('function createProxyModeSection(', start);
    const create = new Function('E', '_', 'fs', 'view_asclash_utils', 'settingsFaq', 'setTimeout', 'clearTimeout', `
        const SETTINGS_DESCRIPTION_STYLE = '', SETTINGS_SUBHEADING_STYLE = '',
            PANEL_BORDER = '', PANEL_STATUS_BG = '', PANEL_TEXT = '', PANEL_CARD_BG = '';
        ${source.slice(source.indexOf('function settingsCardStyle('), source.indexOf('function settingsDisclosure('))}
        ${source.slice(start, end)}
        return createFlowOffloadControls();
    `);
    create((tag, attrs, children) => {
        const node = { tag, attrs, children, style: {}, isConnected: true, addEventListener(event, callback) { this[event] = callback; } };
        if (typeof children === 'string') elements.set(children, node);
        if (tag === 'select') elements.set('mode', node);
        return node;
    }, translate, { async exec(_path, args) {
        calls.push(args);
        if (args[0] === 'status') return { code: 0, stdout: `configured|${configured}\nactive|${configured}\ntrial|${trial}\nremaining|${remaining}` };
        if (args[0] === 'apply') { configured = args[1]; trial = 'ready'; }
        return { code: 0 };
    } }, {
        isLightTheme: () => true,
        createInlineAlert: () => ({ element: {}, show: (message, tone, data) => events.push({ message, tone, ...data }) }),
        createOperationProgress
    }, () => ({}), callback => { poll = callback; return 1; }, () => {});
    await new Promise(setImmediate);
    const mode = elements.get('mode');
    assert.deepEqual(mode.children.map(option => option.attrs.value), ['off', 'software', 'hardware']);
    assert.equal(mode.value, 'software');
    mode.value = 'hardware';
    mode.change();
    await elements.get('Test and apply').attrs.click();
    assert.deepEqual(calls.at(-2), ['apply', 'hardware']);
    assert.equal(mode.disabled, true);
    assert.deepEqual(events.at(-1), {
        message: 'Awaiting confirmation', tone: 'pending',
        detail: 'Time left to confirm: 40 s. The previous settings are restored if you do not confirm.',
        completed: 1, total: 2
    });
    remaining = 39;
    poll();
    await new Promise(setImmediate);
    assert.match(events.at(-1).detail, /39 s/);
    assert.equal(events.at(-1).completed, 1);
    const keep = elements.get('Keep settings');
    await keep.attrs.click();
    assert.deepEqual(calls.at(-2), ['confirm']);
    assert.equal(keep.style.display, 'none');
    assert.equal(events.at(-1).message, 'Saving the confirmed firewall settings…');
    assert.equal(events.at(-1).completed, 1);
    trial = 'applied';
    poll();
    await new Promise(setImmediate);
    assert.equal(events.at(-1).tone, 'success');
    assert.equal(events.at(-1).completed, 2);
    assert.equal(mode.disabled, false);

    mode.value = 'software';
    mode.change();
    remaining = '';
    await elements.get('Test and apply').attrs.click();
    assert.match(events.at(-1).detail, /within 45 seconds/);
    trial = 'rolling-back';
    poll();
    await new Promise(setImmediate);
    assert.equal(mode.disabled, true);
    assert.equal(events.at(-1).message, 'Restoring the previous firewall settings…');
    trial = 'reverted';
    configured = 'hardware';
    poll();
    await new Promise(setImmediate);
    assert.equal(events.at(-1).tone, 'warning');
    assert.equal(events.at(-1).detail, 'Last confirmed stage: The firewall passed validation and was reloaded');
    assert.equal(mode.value, 'hardware');
}

(async () => {
	checkInterfaceClearPlacement();
	await checkSettingsRestart();
	await checkFlowOffloadControls();
	const devices = await helpers.getPermanentDhcpDevices();
	if (devices.length !== 1 || devices[0].ip !== '192.168.1.110')
		throw new Error('DHCP host parsing included an ignored or invalid reservation');
	console.log('Managed DIRECT rule editing and DHCP reservation tests passed.');
})().catch(e => { console.error(e); process.exitCode = 1; });

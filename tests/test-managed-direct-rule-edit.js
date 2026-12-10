'use strict';

const fs = require('fs');
const path = require('path');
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
const end = source.indexOf('\nasync function loadInterfacesByMode', start);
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
if (!source.includes("settings.deviceBypassIPs || []") || !source.includes("preservedBypassKeys.push(`DEVICE_BYPASS_IPS="))
    throw new Error('Device selection must use ASClash settings');

(async () => {
	const devices = await helpers.getPermanentDhcpDevices();
	if (devices.length !== 1 || devices[0].ip !== '192.168.1.110')
		throw new Error('DHCP host parsing included an ignored or invalid reservation');
	console.log('Managed DIRECT rule editing and DHCP reservation tests passed.');
})().catch(e => { console.error(e); process.exitCode = 1; });

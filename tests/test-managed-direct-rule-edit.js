'use strict';

const fs = require('fs');
const path = require('path');
const sourcePath = path.join(__dirname, '..', 'luci-app-asclash', 'rootfs', 'www', 'luci-static', 'resources', 'view', 'asclash', 'settings.js');
const source = fs.readFileSync(sourcePath, 'utf8');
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

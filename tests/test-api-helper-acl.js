'use strict';

const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const acl = JSON.parse(fs.readFileSync(path.join(root, 'luci-app-asclash', 'rootfs', 'usr', 'share', 'rpcd', 'acl.d', 'luci-app-asclash.json'), 'utf8'))['luci-app-asclash'];
const readFiles = acl.read.file || {};
const writeFiles = acl.write.file || {};
const apiSource = fs.readFileSync(path.join(root, 'luci-app-asclash', 'rootfs', 'opt', 'clash', 'bin', 'asclash-api'), 'utf8');
const makefile = fs.readFileSync(path.join(root, 'luci-app-asclash', 'Makefile'), 'utf8');
const updateAclPath = '/opt/clash/bin/asclash-update';
const offloadAclPath = '/opt/clash/bin/asclash-offload';
const dashboardAclPath = '/opt/clash/bin/asclash-dashboard';

if (!readFiles['/opt/clash/bin/asclash-api']?.includes('exec'))
	throw new Error('Read-only API helper is not executable for diagnostics');
if (readFiles['/opt/clash/bin/asclash-reload'])
	throw new Error('Mutating reload helper is exposed to the read ACL');
if (!writeFiles['/opt/clash/bin/asclash-reload']?.includes('exec'))
	throw new Error('Config reload helper is not restricted to the write ACL');
if (readFiles[updateAclPath])
	throw new Error('Package updater is exposed to the read ACL');
if (!writeFiles[updateAclPath]?.includes('exec'))
	throw new Error('Package updater is not executable from LuCI');
if (!readFiles['/tmp/asclash-update.status']?.includes('read'))
	throw new Error('Package updater status is not readable from LuCI');
if (!makefile.includes('./rootfs/opt/clash/bin/asclash-reload'))
	throw new Error('Config reload helper is not included in the package');
if (!makefile.includes('./rootfs/opt/clash/bin/asclash-update'))
	throw new Error('Package updater is not included in the package');
if (readFiles[offloadAclPath] || readFiles[offloadAclPath + ' apply *'] || readFiles[offloadAclPath + ' confirm'])
	throw new Error('Mutating flow offload actions are exposed to the read ACL');
if (!readFiles[offloadAclPath + ' status']?.includes('exec') ||
    !writeFiles[offloadAclPath + ' apply *']?.includes('exec') ||
    !writeFiles[offloadAclPath + ' confirm']?.includes('exec'))
	throw new Error('Flow offload status or write actions have incorrect ACLs');
if (!readFiles[dashboardAclPath + ' controllers']?.includes('exec') ||
    Object.keys(readFiles).some(key => key.startsWith(dashboardAclPath) && key !== dashboardAclPath + ' controllers') ||
    Object.keys(writeFiles).some(key => key.startsWith(dashboardAclPath)))
	throw new Error('The dashboard helper must expose only read-only controller settings');
if (!readFiles['/tmp/asclash-config-source.status-*']?.includes('read') || readFiles['/tmp/asclash-config-source.status'])
	throw new Error('Source job results must be readable at token-specific paths');
for (const report of ['/tmp/asclash-config-apply.last', '/tmp/clash/asclash-startup-diagnostics.txt', '/tmp/asclash-recovery-status']) {
	if (!readFiles[report]?.includes('read') || writeFiles[report])
		throw new Error('Diagnostic report must be read-only: ' + report);
}
for (const report of ['/opt/clash/lst/fakeip-whitelist-summary.txt', '/opt/clash/lst/fakeip-port-summary.txt']) {
	if (!readFiles[report]?.includes('read'))
		throw new Error('LuCI must be able to read generated CIDR statistics: ' + report);
}
if (Object.keys(writeFiles).some(key => key.startsWith('/opt/clash/lst/')) ||
    readFiles['/opt/clash/lst/*.txt'] || readFiles['/opt/clash/lst/fakeip-whitelist-ipcidr.txt'])
	throw new Error('The generated Fake-IP list must not be exposed through the LuCI file ACL');
if (/reload-config|update-(?:proxy|rule)-provider|providers-(?:proxies|rules)/.test(apiSource))
	throw new Error('Read-scope API helper contains a mutating endpoint');

console.log('API helper ACL separation tests passed.');

const maintenance = '/opt/clash/bin/asclash-maintenance';
if (readFiles[maintenance] || writeFiles[maintenance] || readFiles[maintenance + ' cleanup'] ||
    !readFiles[maintenance + ' scan']?.includes('exec') || !writeFiles[maintenance + ' cleanup']?.includes('exec') ||
    !readFiles['/tmp/asclash-maintenance.last']?.includes('read') || !makefile.includes('./rootfs' + maintenance))
    throw Error('Maintenance must separate read-only reporting from cleanup');

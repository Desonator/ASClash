const fs = require('fs');
const path = require('path');
const assert = require('assert');
const vm = require('vm');

const root = path.resolve(__dirname, '..');
const kernel = fs.readFileSync(path.join(root, 'luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/kernel.js'), 'utf8');
const status = fs.readFileSync(path.join(root, 'luci-app-asclash/rootfs/www/luci-static/resources/view/asclash/status.js'), 'utf8');

const kernelSection = kernel.slice(kernel.indexOf('function createKernelManagementSection(runtimeBadges)'));
assert(!kernelSection.includes('window.location.reload()'), 'Kernel runtime badge polling must not reload the page');
assert(kernelSection.includes('await updateRuntimeBadges(serviceBadge, kernelBadge, trafficBadge, observation)'), 'Kernel runtime badges must refresh independently');

assert(status.includes('firewallContainer.replaceChildren(...buildFirewallSections())'), 'Firewall summaries must refresh their cards in place');
assert(status.includes('if (current[0] !== configContent)'), 'Full reload should be reserved for actual config changes');
assert(status.includes('}, 30000);'), 'Firewall status polling should use a modest 30-second interval');
assert(status.includes('.asclash-table-wrap { overflow:visible; border-radius:4px; }'), 'Firewall tables must expand to fit all entries');
assert(!status.includes('max-height:280px'), 'Firewall tables must not be clipped to a fixed height');
assert(!status.includes('position:sticky; top:0; z-index:1'), 'Table headers must not stick while the full page scrolls');

const mode = vm.runInNewContext(`
    ${status.slice(status.indexOf('function yamlScalar('), status.indexOf('function extractSmartGroupNames('))}
    ${status.slice(status.indexOf('function detectFakeIpWhitelistMode('), status.indexOf('return view.extend('))}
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

console.log('Status page targeted refresh tests passed.');

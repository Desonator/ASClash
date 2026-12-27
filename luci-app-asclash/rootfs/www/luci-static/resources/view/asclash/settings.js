'use strict';
'require view';
'require fs';
'require rpc';
'require ui';
'require network';
'require uci';
'require view.asclash.utils';

view_asclash_utils.bumpRpcTimeout();

async function quicPolicyNeedsRestart(blockQuic, reportPolicy) {
    const result = await L.resolveDefault(fs.exec('/usr/sbin/nft',
        ['list', 'chain', 'inet', 'clash', 'CLASH_MARK']), null);
    const rejected = result?.code === 0 && /\bchain CLASH_MARK\s*\{/.test(result.stdout || '')
        ? /^\s*(?:meta nfproto ipv4 )?udp dport 443 reject(?: with icmp port-unreachable)?\s*$/m.test(result.stdout) : null;
    reportPolicy?.(rejected);
    return rejected !== null && rejected !== blockQuic;
}

// =============================================================================
// SECTION: Network interface helpers
// =============================================================================

async function getNetworkInterfaces() {
    const result = [];
    const seenInterfaces = new Set();

    try {
        const sysNetResult = await fs.exec('ls', ['/sys/class/net/']);
        if (sysNetResult.code === 0 && sysNetResult.stdout) {
            const sysNetInterfaces = sysNetResult.stdout.trim().split('\n');
            sysNetInterfaces.forEach(function(name) {
                name = name.trim();
                if (name && !seenInterfaces.has(name) && name !== 'lo') {
                    seenInterfaces.add(name);
                    result.push(createInterfaceEntry(name));
                }
            });
        }
    } catch (e) {
        console.error('Failed to read /sys/class/net:', e);
    }

    try {
        const ipResult = await fs.exec('ip', ['link', 'show']);
        if (ipResult.code === 0 && ipResult.stdout) {
            const lines = ipResult.stdout.split('\n');
            lines.forEach(function(line) {
                const match = line.match(/^\d+:\s+([^:@]+)/);
                if (match && match[1] && match[1] !== 'lo') {
                    const name = match[1];
                    if (!seenInterfaces.has(name)) {
                        seenInterfaces.add(name);
                        result.push(createInterfaceEntry(name));
                    }
                }
            });
        }
    } catch (e) {
        console.error('Failed to execute ip link:', e);
    }

    try {
        const bridgeResult = await fs.exec('brctl', ['show']);
        if (bridgeResult.code === 0 && bridgeResult.stdout) {
            const lines = bridgeResult.stdout.split('\n');
            lines.forEach(function(line) {
                const match = line.match(/^([^\s]+)\s/);
                if (match && match[1] && match[1] !== 'bridge') {
                    const name = match[1];
                    if (!seenInterfaces.has(name)) {
                        seenInterfaces.add(name);
                        result.push(createInterfaceEntry(name));
                    }
                }
            });
        }
    } catch (e) {
    }

    try {
        const interfaces = await network.getDevices();
        interfaces.forEach(function(iface) {
            if (iface.getName() && iface.getName() !== 'lo') {
                const name = iface.getName();
                if (!seenInterfaces.has(name)) {
                    seenInterfaces.add(name);
                    result.push(createInterfaceEntry(name));
                }
            }
        });
    } catch (e) {
        console.warn('LuCI network API not available:', e.message);
    }

    try {
        const networks = await network.getNetworks();
        networks.forEach(function(net) {
            const device = net.getL3Device();
            if (device && device.getName() && device.getName() !== 'lo') {
                const name = device.getName();
                if (!seenInterfaces.has(name)) {
                    seenInterfaces.add(name);
                    result.push(createInterfaceEntry(name));
                }
            }
        });
    } catch (e) {
        console.warn('LuCI network.getNetworks() not available:', e.message);
    }

    if (result.length === 0) {
        console.warn('No network interfaces found on this system');
    } else {
        console.log(`Found ${result.length} network interfaces:`, result.map(i => i.name).join(', '));
    }

    const filteredResult = result.filter(iface => iface.name !== 'clash-tun');

    const categoryOrder = ['wan', 'ethernet', 'wifi', 'usb', 'vpn', 'virtual', 'other'];
    return filteredResult.sort((a, b) => {
        const catA = categoryOrder.indexOf(a.category);
        const catB = categoryOrder.indexOf(b.category);
        if (catA !== catB) return catA - catB;
        return a.name.localeCompare(b.name);
    });
}

function createInterfaceEntry(name) {
    let category = 'other';

    if (name.match(/\.\d+$/)) {
        category = 'ethernet';
    } else if (name.match(/^(br-|bridge)/)) {
        category = 'ethernet';
    } else if (name.match(/^(eth|lan|switch|bond|team)/)) {
        category = 'ethernet';
    } else if (name.match(/^(wlan|wifi|ath|phy|ra|mt|rtl|iwl)/)) {
        category = 'wifi';
    } else if (name.match(/^(wan|ppp|modem|3g|4g|5g|lte|gsm|cdma|hsdpa|hsupa|umts)/)) {
        category = 'wan';
    } else if (name.match(/^(tun|tap|vpn|wg|nord|express|surf|pia|ovpn|openvpn|l2tp|pptp|sstp|ikev2|ipsec)/)) {
        category = 'vpn';
    } else if (name.match(/^(usb|rndis|cdc|ecm|ncm|qmi|rmnet|mbim)/)) {
        category = 'usb';
    } else if (name.match(/^(veth|macvlan|ipvlan|dummy|vrf|vcan|vxcan)/)) {
        category = 'virtual';
    }
    return {
        name: name,
        description: name,
        category: category
    };
}

// =============================================================================
const SEPARATE_RUNTIME = false;

// SECTION: config.yaml transformations
// These functions perform text-based mutations of the YAML config.  They rely
// on heuristic line scanning (not a full YAML parser) and are sensitive to
// indentation and key placement.  The expected config.yaml format is the one
// produced by Mihomo / generated by this app.
// =============================================================================

function updateRedirectListener(lines, enabled) {
    const begin = '# ASCLASH:TCP-REDIRECT-BEGIN';
    const end = '# ASCLASH:TCP-REDIRECT-END';
    const key = /^(?:listeners|"listeners"|'listeners')\s*:/;
    const starts = lines.flatMap((line, index) => line.trim() === begin ? [index] : []);
    const ends = lines.flatMap((line, index) => line.trim() === end ? [index] : []);
    if (starts.length !== ends.length || starts.length > 1 || starts[0] > ends[0])
        throw new Error(_('The ASClash REDIRECT listener markers are invalid.'));
    if (starts.length) {
        const start = starts[0];
        const endIndex = ends[0];
        const generatedHeader = lines.slice(start + 1, endIndex).find(line => key.test(line));
        const next = lines.slice(endIndex + 1).find(line => line.trim() && !line.trimStart().startsWith('#'));
        // A user may have appended entries to the generated list after the end marker.
        const keepHeader = generatedHeader && /^\s*-(?:\s|$)/.test(next ?? '');
        lines.splice(start, endIndex - start + 1, ...(keepHeader ? [generatedHeader] : []));
    }
    if (!enabled) return;

    const headers = lines.flatMap((line, index) => key.test(line) ? [index] : []);
    if (headers.length > 1)
        throw new Error(_('ASClash REDIRECT requires a single block-style listeners list.'));
    const entry = ['- name: asclash-redir', '  type: redir', '  listen: 0.0.0.0', '  port: 17893'];
    if (!headers.length) {
        const documentEnd = lines.findIndex(line => /^\.\.\.(?:\s|$)/.test(line));
        const index = documentEnd === -1 ? lines.length : documentEnd;
        lines.splice(index, 0, begin, 'listeners:', ...entry.map(line => '  ' + line), end);
        return;
    }

    const header = headers[0];
    const headerValue = lines[header].replace(key, '').trim();
    if (!/^(?:\[\s*\]\s*)?(?:#.*)?$/.test(headerValue))
        throw new Error(_('ASClash REDIRECT requires a single block-style listeners list.'));
    const next = lines.slice(header + 1).find(line => line.trim() && !line.trimStart().startsWith('#'));
    const firstItem = next?.match(/^(\s*)-\s/);
    if (next && /^\s/.test(next) && !firstItem)
        throw new Error(_('ASClash REDIRECT requires a single block-style listeners list.'));
    const indent = firstItem?.[1] ?? '  ';
    if (headerValue.startsWith('['))
        lines[header] = lines[header].replace(/\s*\[\s*\]\s*/, ' ');
    lines.splice(header + 1, 0, ...[begin, ...entry, end].map(line => indent + line));
}

function transformProxyMode(content, proxyMode, tunStack) {
    const newline = content.includes('\r\n') ? '\r\n' : '\n';
    const lines = content.split(/\r?\n/);
    updateRedirectListener(lines, false);
    let newLines = [];
    let inTunSection = false;
    let tunIndentLevel = 0;
    const useRedirect = proxyMode === 'redirect_tun' || proxyMode === 'redirect_tproxy';

    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();

        if (/^#\s*Proxy\s+Mode:/i.test(line) || /^# ASCLASH:PROXY-MODE-(?:BEGIN|END)\s*$/.test(line)) continue;

        if (trimmed === '' && i + 1 < lines.length && lines[i + 1].trim() === '') {
            continue;
        }

        if (trimmed === '' && i + 1 < lines.length) {
            const nextLine = lines[i + 1].trim();
            if (nextLine.match(/^#\s*Proxy\s+Mode:/i) ||
                nextLine.match(/^tproxy-port/) ||
                nextLine.match(/^tun:/)) {
                continue;
            }
        }

        if (/^tproxy-port:/.test(line)) {
            continue;
        }

        if (trimmed.match(/^tun:/)) {
            inTunSection = true;
            tunIndentLevel = line.search(/\S/);
            continue;
        }

        if (inTunSection) {
            const currentIndent = line.search(/\S/);
            if (trimmed === '' || currentIndent > tunIndentLevel) {
                continue;
            } else {
                inTunSection = false;
            }
        }

        newLines.push(line);
    }

    let insertIndex = 0;
    for (let i = 0; i < newLines.length; i++) {
        if (newLines[i].trim().match(/^mode:/)) {
            insertIndex = i + 1;
            break;
        }
    }

    const normalizedTunStack = ['system', 'gvisor', 'mixed', 'mips'].includes(tunStack) ? tunStack : 'system';
    let configToInsert = [];
    switch (proxyMode) {
        case 'redirect_tproxy':
            configToInsert = ['# Proxy Mode: TCP REDIRECT + UDP TPROXY', 'tproxy-port: 7894'];
            break;
        case 'tproxy':
            configToInsert = [
                '# Proxy Mode: TPROXY',
                'tproxy-port: 7894'
            ];
            break;
        case 'redirect_tun':
        case 'tun':
            configToInsert = [
                useRedirect ? '# Proxy Mode: TCP REDIRECT + UDP TUN' : '# Proxy Mode: TUN',
                'tun:',
                '  enable: true',
                '  device: clash-tun',
                `  stack: ${normalizedTunStack}`,
                '  auto-route: false',
                '  auto-redirect: false',
                '  auto-detect-interface: false'
            ];
            break;
        case 'mixed':
            configToInsert = [
                '# Proxy Mode: Tproxy (TCP) + Tun (UDP)',
                'tproxy-port: 7894',
                'tun:',
                '  enable: true',
                '  device: clash-tun',
                `  stack: ${normalizedTunStack}`,
                '  auto-route: false',
                '  auto-redirect: false',
                '  auto-detect-interface: false'
            ];
            break;
    }

    if (configToInsert.length)
        newLines.splice(insertIndex, 0, '# ASCLASH:PROXY-MODE-BEGIN', ...configToInsert, '# ASCLASH:PROXY-MODE-END');
    updateRedirectListener(newLines, useRedirect);
    return newLines.join(newline);
}

async function detectCurrentProxyMode() {
    try {
        const configContent = await L.resolveDefault(fs.read('/opt/clash/config.yaml'), '');
        if (!configContent) return 'tproxy';

        const lines = configContent.split('\n');
        let hasTproxy = false;
        let hasTun = false;

        for (const line of lines) {
            const trimmed = line.trim();
            if (trimmed.match(/^tproxy-port:/) && !trimmed.startsWith('#')) {
                hasTproxy = true;
            }
            if (trimmed.match(/^tun:/)) {
                const tunIndex = lines.indexOf(line);
                for (let i = tunIndex + 1; i < Math.min(tunIndex + 10, lines.length); i++) {
                    const nextLine = lines[i].trim();
                    if (nextLine.match(/^enable:\s*true/)) {
                        hasTun = true;
                        break;
                    }
                    if (nextLine.match(/^[a-zA-Z]/) && !nextLine.startsWith('#')) {
                        break;
                    }
                }
            }
        }

        if (hasTproxy && hasTun) return 'mixed';
        if (hasTun) return 'tun';
        if (hasTproxy) return 'tproxy';
        return 'tproxy';
    } catch (e) {
        console.error('Failed to detect proxy mode:', e);
        return 'tproxy';
    }
}

// =============================================================================
// SECTION: Settings persistence — read/write /opt/clash/settings
// =============================================================================

const DEFAULT_DIRECT_SUBNETS = '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,100.64.0.0/10';

function normalizeDirectSourcePorts(entries) {
    const merged = new Map();
    const bits = { tcp: 1, udp: 2, both: 3 };
    for (const entry of entries) {
        const match = /^(tcp|udp|both):([1-9][0-9]{0,4})$/.exec(entry);
        if (!match || Number(match[2]) > 65535) return null;
        const port = Number(match[2]);
        merged.set(port, (merged.get(port) || 0) | bits[match[1]]);
    }
    return [...merged.keys()].sort((a, b) => a - b)
        .map(port => ['', 'tcp', 'udp', 'both'][merged.get(port)] + ':' + port);
}

async function loadSettings(content) {
    try {
        content ??= await L.resolveDefault(fs.read('/opt/clash/settings'), '');
        const settings = {
            mode: 'exclude',
            proxyMode: '',
            tunStack: 'system',
            autoDetectLan: true,
            autoDetectWan: true,
            blockQuic: true,
            forceDnsRedirect: false,
            blockEncryptedDns: 'false',
            encryptedDnsExemptIps: '',
            directSubnets: DEFAULT_DIRECT_SUBNETS,
            directSubnetsUrl: '',
            directSourcePorts: '',
            useTmpfsRules: true,
            showSmartWeights: false,
            detectedLan: '',
            detectedWan: '',
            includedInterfaces: [],
            excludedInterfaces: [],
            enableHwid: false,
            hwidUserAgent: 'ASClash',
            deviceBypassIPs: [],
            hwidDeviceOS: 'OpenWrt'
        };

        content.split('\n').forEach(line => {
            const eqIdx = line.indexOf('=');
            if (eqIdx === -1) return;
            const key = line.slice(0, eqIdx).trim();
            const value = line.slice(eqIdx + 1).trim();
            if (!key) return;
            switch(key) {
                case 'INTERFACE_MODE': settings.mode = value; break;
                case 'PROXY_MODE': settings.proxyMode = value; break;
                case 'TUN_STACK': settings.tunStack = value || 'system'; break;
                case 'AUTO_DETECT_LAN': settings.autoDetectLan = value === 'true'; break;
                case 'AUTO_DETECT_WAN': settings.autoDetectWan = value === 'true'; break;
                case 'BLOCK_QUIC': settings.blockQuic = value === 'true'; break;
                case 'FORCE_DNS_REDIRECT': settings.forceDnsRedirect = value === 'true'; break;
                case 'BLOCK_ENCRYPTED_DNS': settings.blockEncryptedDns = ['true', 'tcp', 'udp'].includes(value) ? value : 'false'; break;
                case 'ENCRYPTED_DNS_EXEMPT_IPS': settings.encryptedDnsExemptIps = value; break;
                case 'DIRECT_SUBNETS': settings.directSubnets = value; break;
                case 'DIRECT_SUBNETS_URL': settings.directSubnetsUrl = value; break;
                case 'DIRECT_SOURCE_PORTS': settings.directSourcePorts = value; break;
                case 'WAN_DNS_ENABLED': settings.wanDnsEnabled = value === 'true'; break;
                case 'DEVICE_BYPASS_DNS_PORT':
                    if (/^[1-9][0-9]{0,4}$/.test(value) && Number(value) > 53 && Number(value) <= 65535)
                        settings.wanDnsPort = value;
                    break;
                case 'USE_TMPFS_RULES': settings.useTmpfsRules = value === 'true'; break;
                case 'SHOW_SMART_WEIGHTS': settings.showSmartWeights = value === 'true'; break;
                case 'DETECTED_LAN': settings.detectedLan = value; break;
                case 'DETECTED_WAN': settings.detectedWan = value; break;
                case 'INCLUDED_INTERFACES':
                    settings.includedInterfaces = value ? value.split(',').map(i => i.trim()) : [];
                    break;
                case 'EXCLUDED_INTERFACES':
                    settings.excludedInterfaces = value ? value.split(',').map(i => i.trim()) : [];
                    break;
                case 'ENABLE_HWID':
                    settings.enableHwid = value === 'true';
                    break;
                case 'HWID_USER_AGENT':
                    settings.hwidUserAgent = value;
                    break;
                case 'HWID_DEVICE_OS':
                    settings.hwidDeviceOS = value;
                    break;
                case 'DEVICE_BYPASS_IPS':
                    settings.deviceBypassIPs = [...new Set(value.split(',').map(normalizeDhcpIPv4).filter(Boolean))];
                    break;
            }
        });

        return settings;
    } catch (e) {
        return {
            mode: 'exclude',
            proxyMode: '',
            tunStack: 'system',
            autoDetectLan: true,
            autoDetectWan: true,
            blockQuic: true,
            forceDnsRedirect: false,
            blockEncryptedDns: 'false',
            encryptedDnsExemptIps: '',
            directSubnets: DEFAULT_DIRECT_SUBNETS,
            directSubnetsUrl: '',
            directSourcePorts: '',
            useTmpfsRules: true,
            showSmartWeights: false,
            detectedLan: '',
            detectedWan: '',
            includedInterfaces: [],
            excludedInterfaces: [],
            enableHwid: false,
            hwidUserAgent: 'ASClash',
            deviceBypassIPs: [],
            hwidDeviceOS: 'OpenWrt'
        };
    }
}

async function readSettingsSnapshot(revisions = null) {
    revisions ??= await view_asclash_utils.configRevisions();
    const content = revisions.settings === 'missing' ? '' : await fs.read('/opt/clash/settings');
    const current = await view_asclash_utils.configRevisions();
    if (current.settings !== revisions.settings)
        throw new Error(_('Settings or configuration changed. Reload the page and retry.'));
    return { content, revisions: current };
}

async function loadSettingsForm() {
    try {
        const { content, revisions } = await readSettingsSnapshot();
        return { settings: await loadSettings(content), settingsRevision: revisions.settings };
    } catch (error) {
        if (error?.code === 'ASCLASH_BUSY') return { busy: true };
        return { error: error?.message || _('Could not read the current configuration revisions.') };
    }
}

function normalizeDhcpIPv4(value) {
    const parts = String(value || '').trim().split('.');
    if (parts.length !== 4 || parts.some(part => !/^\d{1,3}$/.test(part) || Number(part) > 255))
        return null;
    return parts.map(part => String(Number(part))).join('.');
}

async function getPermanentDhcpDevices() {
    await uci.load('dhcp');
    const byIp = new Map();
    for (const host of uci.sections('dhcp', 'host') || []) {
        if (host.ignore === '1' || host.ignore === 'true') continue;
        const ip = normalizeDhcpIPv4(host.ip);
        const macs = (Array.isArray(host.mac) ? host.mac : [host.mac])
            .map(mac => String(mac || '').trim().toLowerCase())
            .filter(mac => /^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac));
        if (!ip || !macs.length) continue;

        const item = byIp.get(ip) || { ip, name: '', macs: [] };
        item.name = item.name || String(host.name || '').trim();
        item.macs = [...new Set(item.macs.concat(macs))];
        byIp.set(ip, item);
    }
    return [...byIp.values()].sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }));
}

function removeLegacyDeviceDirectRules(config) {
    const text = String(config || '');
    const newline = text.includes('\r\n') ? '\r\n' : '\n';
    return text.split(/\r?\n/).filter(line => {
        if (/^\s*# ASCLASH:DEVICE-DIRECT-(BEGIN|END)\s*$/.test(line)) return false;
        if (/^\s*# Generated from permanent DHCP reservations; packets enter Mihomo and use its DIRECT rule\.\s*$/.test(line)) return false;
        return !/^\s*-\s*SRC-IP-CIDR\s*,\s*[^,\s]+\s*,\s*DIRECT\s*# ASCLASH:DEVICE-DIRECT\s*$/i.test(line);
    }).join(newline);
}

function createDeviceDirectSection(dhcpDevices, existingIPs, dhcpAvailable) {
    const container = E('section', {
        'class': 'cbi-section',
        'style': 'margin:12px 0;padding:12px;border:1px solid ' + PANEL_BORDER + ';border-radius:5px;background:' + PANEL_CARD_BG + ';color:' + PANEL_TEXT + ';'
    });
    const light = view_asclash_utils.isLightTheme();
    container.appendChild(E('div', { style: SETTINGS_LABEL_STYLE }, _('Direct routing for reserved DHCP devices')));
    container.appendChild(E('div', {
        style: 'margin:8px 0;padding:8px 10px;border:1px solid rgba(22,132,214,.34);border-inline-start:3px solid #1684d6;border-radius:4px;' +
            (light ? 'background:rgba(22,132,214,.07);' : 'background:rgba(22,132,214,.12);') + SETTINGS_DESCRIPTION_STYLE
    }, _('Selected devices on the detected LAN bypass Mihomo and use a separate DNS listener. If the listener is unavailable, the regular network policy applies.')));

    if (!dhcpAvailable) {
        container.appendChild(E('p', { 'style': 'color:#b42336;margin:0;' },
            _('Could not read DHCP reservations. Existing managed rules will be preserved; device selection is unavailable.')));
        return { element: container, getSelectedDevices: function() { return null; } };
    }

    const byIp = new Map(dhcpDevices.map(device => [device.ip, device]));
    const devices = dhcpDevices.slice();
    devices.sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }));
    const staleIPs = existingIPs.filter(ip => !byIp.has(ip));
    if (staleIPs.length) {
        container.appendChild(E('p', { 'style': 'color:#b7791f;margin:0 0 8px;' },
            _('These generated rules have no matching permanent DHCP reservation and will be removed when settings are saved: %s').format(staleIPs.join(', '))));
    }

    const selectedDevices = new Map();
    let restore;
    if (!devices.length) {
        container.appendChild(E('p', { 'style': 'margin:0;' }, _('No permanent IPv4 DHCP reservations with MAC addresses were found.')));
    } else {
        const deviceByIP = new Map(devices.map(device => [device.ip, device]));
        for (const ip of existingIPs) {
            const device = deviceByIP.get(ip);
            if (device) selectedDevices.set(ip, device);
        }

        const deviceSearch = devices.length > 8 ? E('input', { type: 'search', class: 'asc-find',
            placeholder: _('Find a device'), 'aria-label': _('Find a device') }) : null;
        if (deviceSearch) {
            deviceSearch.addEventListener('input', renderDeviceOptions);
            container.appendChild(deviceSearch);
        }
        const deviceSelect = E('select', {
            'class': 'cbi-input-select',
            'style': 'min-width:min(100%,16rem);max-width:100%;'
        });
        const selectedList = E('div', {
            'style': 'display:flex;flex-wrap:wrap;gap:6px;margin-top:8px;'
        });
        const addButton = E('button', {
            'data-action': 'add',
            'class': 'btn',
            'type': 'button',
            'click': function() {
                const device = deviceByIP.get(deviceSelect.value);
                if (!device || selectedDevices.has(device.ip)) return;
                selectedDevices.set(device.ip, device);
                renderDeviceOptions();
                renderSelectedDevices();
            }
        }, _('Add device'));

        function renderDeviceOptions() {
            const options = [E('option', { 'value': '' }, _('Select a device…'))];
            for (const device of devices) {
                if (selectedDevices.has(device.ip)) continue;
                const label = device.name ? `${device.name} — ${device.ip}` : device.ip;
                if (deviceSearch && !label.toLowerCase().includes(deviceSearch.value.trim().toLowerCase())) continue;
                options.push(E('option', { 'value': device.ip }, label));
            }
            deviceSelect.replaceChildren(...options);
            addButton.disabled = options.length === 1;
        }

        function renderSelectedDevices() {
            const rows = [...selectedDevices.values()].map(device => {
                const removeButton = E('button', {
                    'data-action': 'remove',
                    'class': 'btn',
                    'type': 'button',
                    'title': _('Remove'),
                    'aria-label': _('Remove') + ' ' + device.ip,
                    'click': function() {
                        selectedDevices.delete(device.ip);
                        renderDeviceOptions();
                        renderSelectedDevices();
                    }
                }, '×');
                return E('div', { class: 'asclash-bypass-chip asclash-device-chip' }, [
                    E('span', {}, [
                        E('strong', {}, device.name || _('Unnamed device')),
                        E('small', {}, device.ip + ' · ' + device.macs.join(', '))
                    ]),
                    removeButton
                ]);
            });
            if (!rows.length) rows.push(E('small', { 'style': 'color:' + PANEL_MUTED_TEXT + ';' }, _('No devices selected.')));
            selectedList.replaceChildren(...(selectedDevices.size ? [E('strong', { class:'asc-device-count', role:'status' }, _('Selected devices: %d').format(selectedDevices.size))] : []), ...rows);
        }

        restore = devices => {
            selectedDevices.clear();
            for (const device of devices) selectedDevices.set(device.ip, device);
            renderDeviceOptions();
            renderSelectedDevices();
        };
        renderDeviceOptions();
        renderSelectedDevices();
        container.appendChild(E('div', { 'style': 'display:flex;align-items:center;gap:8px;flex-wrap:wrap;' }, [deviceSelect, addButton]));
        container.appendChild(selectedList);
    }

    return {
        element: container, restore,
        getSelectedDevices: function() {
            return [...selectedDevices.values()];
        }
    };
}

function interfacesForMode(mode, settings, autoDetectEnabled) {
    const manualList = mode === 'explicit' ? settings.includedInterfaces : settings.excludedInterfaces;
    const detectedInterface = mode === 'explicit' ? settings.detectedLan : settings.detectedWan;
    return autoDetectEnabled && detectedInterface && !manualList.includes(detectedInterface)
        ? [...manualList, detectedInterface] : manualList;
}

async function saveSettings(mode, proxyMode, tunStack, autoDetectLan, autoDetectWan, blockQuic, forceDnsRedirect, useTmpfsRules, interfaces, enableHwid, hwidUserAgent, hwidDeviceOS, managedDirectIPs, wanDnsEnabled, blockEncryptedDns, directSubnets, directSubnetsUrl, settingsRevision, directSourcePorts = null, reportError, encryptedDnsExemptIps = '') {
    try {
        const current = await view_asclash_utils.configRevisions();
        if (current.settings !== settingsRevision)
            throw new Error(_('Settings or configuration changed. Reload the page and retry.'));
        const { content: previousSettings, revisions } = await readSettingsSnapshot(current);
        if (!['false', 'true', 'tcp', 'udp'].includes(String(blockEncryptedDns)))
            throw new Error(_('Invalid encrypted DNS policy.'));
        const exemptIps = [...new Set(encryptedDnsExemptIps.split(/[,\s]+/).filter(Boolean))];
        if (exemptIps.some(ip => normalizeDhcpIPv4(ip) !== ip))
            throw new Error(_('Enter individual IPv4 addresses separated by commas.'));
        const portRows = directSourcePorts === null ? null : normalizeDirectSourcePorts(directSourcePorts);
        if (directSourcePorts !== null && portRows === null)
            throw new Error(_('Enter source ports from 1 to 65535.'));
        const [lan, wan] = await Promise.all([
            autoDetectLan ? detectLanBridge() : null,
            autoDetectWan ? detectWanInterface() : null
        ]);
        const detectedLan = lan || '';
        const detectedWan = wan || '';

        let cleanInterfaces = interfaces.slice();

        if (mode === 'explicit' && autoDetectLan && detectedLan) {
            cleanInterfaces = cleanInterfaces.filter(iface => iface !== detectedLan);
        } else if (mode === 'exclude' && autoDetectWan && detectedWan) {
            cleanInterfaces = cleanInterfaces.filter(iface => iface !== detectedWan);
        }

        const includedInterfaces = mode === 'explicit' ? cleanInterfaces : [];
        const excludedInterfaces = mode === 'exclude' ? cleanInterfaces : [];

        let settingsContent = `INTERFACE_MODE=${mode}
PROXY_MODE=${proxyMode}
TUN_STACK=${tunStack}
AUTO_DETECT_LAN=${autoDetectLan}
AUTO_DETECT_WAN=${autoDetectWan}
BLOCK_QUIC=${blockQuic}
FORCE_DNS_REDIRECT=${forceDnsRedirect}
BLOCK_ENCRYPTED_DNS=${blockEncryptedDns}
DIRECT_SUBNETS=${directSubnets}
DIRECT_SUBNETS_URL=${directSubnetsUrl}
WAN_DNS_ENABLED=${wanDnsEnabled}
USE_TMPFS_RULES=${useTmpfsRules}
DETECTED_LAN=${detectedLan}
DETECTED_WAN=${detectedWan}
INCLUDED_INTERFACES=${includedInterfaces.join(',')}
EXCLUDED_INTERFACES=${excludedInterfaces.join(',')}
ENABLE_HWID=${enableHwid}
HWID_USER_AGENT=${hwidUserAgent}
HWID_DEVICE_OS=${hwidDeviceOS}
`;

        const preservedSettings = previousSettings.split(/\r?\n/).filter(line =>
            /^(?:CONFIG_SOURCE_URL_ENABLED|SHOW_SMART_WEIGHTS|MIHOMO_RELEASE_REPO|DEVICE_BYPASS_DNS_(?:PORT|UPSTREAM))=/.test(line) ||
            (!Array.isArray(managedDirectIPs) && /^DEVICE_BYPASS_IPS=/.test(line)));
        if (Array.isArray(managedDirectIPs)) {
            const addresses = [...new Set(managedDirectIPs.map(normalizeDhcpIPv4).filter(Boolean))];
            preservedSettings.push(`DEVICE_BYPASS_IPS=${addresses.join(',')}`);
        }
        if (exemptIps.length) preservedSettings.push(`ENCRYPTED_DNS_EXEMPT_IPS=${exemptIps.join(',')}`);
        if (portRows === null) {
            preservedSettings.push(...previousSettings.split(/\r?\n/).filter(line => /^DIRECT_SOURCE_PORTS=/.test(line)));
        } else if (portRows.length) {
            preservedSettings.push(`DIRECT_SOURCE_PORTS=${portRows.join(',')}`);
        }
        if (preservedSettings.length) settingsContent += preservedSettings.join('\n') + '\n';
        const configContent = await fs.read('/opt/clash/config.yaml');
        if (!configContent.trim()) throw new Error(_('The current configuration is empty.'));
        let updatedConfig = SEPARATE_RUNTIME ? configContent : transformProxyMode(configContent, proxyMode, tunStack);

        if (!SEPARATE_RUNTIME && Array.isArray(managedDirectIPs)) {
            updatedConfig = removeLegacyDeviceDirectRules(updatedConfig);
        }

        if (settingsContent === previousSettings && updatedConfig === configContent) {
            return { changed: false, needsRestart: false };
        }

        let configPath = null;
        if (updatedConfig !== configContent) {
            const configStage = await view_asclash_utils.stageValidatedConfig(updatedConfig);
            if (!configStage.ok) {
                reportError?.(_('Updated Clash configuration failed validation; settings were not saved.') +
                    '\n' + (configStage.detail || _('unknown error')));
                return false;
            }
            configPath = configStage.path;
        }
        await view_asclash_utils.saveSettingsPair(settingsContent, configPath, revisions);
        // Only adopt a revision that still represents the payload we saved.
        const saved = await readSettingsSnapshot().catch(() => null);
        const runtimeKeys = /^(?:INTERFACE_MODE|PROXY_MODE|TUN_STACK|AUTO_DETECT_LAN|AUTO_DETECT_WAN|BLOCK_QUIC|FORCE_DNS_REDIRECT|BLOCK_ENCRYPTED_DNS|ENCRYPTED_DNS_EXEMPT_IPS|DIRECT_SUBNETS(?:_URL)?|DIRECT_SOURCE_PORTS|WAN_DNS_ENABLED|USE_TMPFS_RULES|DETECTED_LAN|DETECTED_WAN|INCLUDED_INTERFACES|EXCLUDED_INTERFACES|ENABLE_HWID|HWID_USER_AGENT|HWID_DEVICE_OS|DEVICE_BYPASS_IPS)=/;
        const runtimeValues = content => content.split(/\r?\n/).map(line => line.trim())
            .filter(line => runtimeKeys.test(line)).sort().join('\n');
        return {
            changed: true,
            settingsRevision: saved?.content === settingsContent ? saved.revisions.settings : settingsRevision,
            interfaceSettings: { includedInterfaces, excludedInterfaces, detectedLan, detectedWan },
            needsRestart: updatedConfig !== configContent || runtimeValues(previousSettings) !== runtimeValues(settingsContent)
        };
    } catch (e) {
        reportError?.(_('Failed to save settings: %s').format(e.message));
        return false;
    }
}

// =============================================================================
// SECTION: System detection — LAN/WAN interfaces and CPU architecture
// =============================================================================

async function detectLanBridge() {
    try {
        try {
            const networks = await network.getNetworks();
            for (const net of networks) {
                if (net.getName() === 'lan') {
                    const device = net.getL3Device();
                    if (device && device.getName() && device.isUp()) {
                        return device.getName();
                    }
                }
            }
        } catch (e) {
            console.warn('UCI network detection failed, using fallback:', e.message);
        }

        try {
            const ipResult = await fs.exec('ip', ['addr', 'show']);
            if (ipResult.code === 0 && ipResult.stdout) {
                const lines = ipResult.stdout.split('\n');
                let currentInterface = '';

                for (const line of lines) {
                    const ifaceMatch = line.match(/^\d+:\s+([^:@]+):/);
                    if (ifaceMatch) {
                        currentInterface = ifaceMatch[1];
                        continue;
                    }

                    const ipMatch = line.match(/inet\s+(\d+\.\d+\.\d+\.\d+)/);
                    if (ipMatch && currentInterface && currentInterface !== 'lo') {
                        const ip = ipMatch[1];
                        if (ip.match(/^192\.168\.|^10\.|^172\.(1[6-9]|2[0-9]|3[01])\./)) {
                            if (currentInterface.match(/^(br-|bridge)/) ||
                                currentInterface === 'lan') {
                                return currentInterface;
                            }
                        }
                    }
                }
            }
        } catch (e) {
            console.error('Failed to detect LAN bridge via ip command:', e);
        }

        return null;
    } catch (e) {
        console.error(_('Failed to detect LAN bridge:'), e);
        return null;
    }
}

async function detectWanInterface() {
    try {
        try {
            const networks = await network.getNetworks();
            for (const net of networks) {
                if (net.getName() === 'wan' || net.getName() === 'wan6') {
                    const device = net.getL3Device();
                    if (device && device.getName()) {
                        return device.getName();
                    }
                }
            }
        } catch (e) {
            console.warn('UCI WAN detection failed, using fallback:', e.message);
        }

        try {
            const routeContent = await L.resolveDefault(fs.read('/proc/net/route'), '');
            const lines = routeContent.split('\n');
            for (const line of lines) {
                const fields = line.split('\t');
                if (fields[1] === '00000000' && fields[0] !== 'Iface') {
                    return fields[0];
                }
            }
        } catch (e) {
            console.error(_('Failed to read route table:'), e);
        }

        return null;
    } catch (e) {
        console.error(_('Failed to detect WAN interface:'), e);
        return null;
    }
}

// =============================================================================
// SECTION: UI component builders
// =============================================================================

let PANEL_TEXT = '#1f2937';
const SETTINGS_HEADING_STYLE = 'font-size:15px;line-height:1.35;font-weight:600;';
const SETTINGS_SUBHEADING_STYLE = 'font:var(--asc-label);color:var(--asc-text);';
const SETTINGS_DESCRIPTION_STYLE = 'font:var(--asc-body);';
const SETTINGS_LABEL_STYLE = SETTINGS_SUBHEADING_STYLE;
let PANEL_MUTED_TEXT = '#4b5563';
let PANEL_INPUT_STYLE = 'background: #fff; color: #1f2937; border-color: #93c5fd;';
let PANEL_CARD_BG = '#f9f9f9';
let PANEL_ITEM_BG = 'white';
let PANEL_BORDER = '#ddd';
let PANEL_BORDER_ITEM = '#ccc';
let PANEL_STATUS_BG = '#f8f9fa';
let PANEL_STATUS_GREEN = '#e8f5e8';
let PANEL_STATUS_TEXT_GREEN = '#155724';

function createModeSelector(currentMode) {
    const explanation = E('div', { id: 'asclash-settings-interface-info', class: 'cbi-section-descr' });
    const options = [
        ['exclude', _('Exclude'), _('Process traffic from all interfaces except the selected ones.')],
        ['explicit', _('Explicit'), _('Process traffic only from the selected interfaces.')]
    ];
    const labels = options.map(([value, title, note]) => {
        const radio = E('input', {
            type: 'radio', id: 'mode_' + value, name: 'interface_mode', value,
            'aria-describedby': 'asclash-settings-interface-info'
        });
        radio.checked = currentMode === value;
        if (radio.checked) explanation.textContent = note;
        radio.addEventListener('change', () => { explanation.textContent = note; });
        return E('label', { for: radio.id }, [radio, title]);
    });
    return E('div', {}, [E('div', { class: 'asclash-settings-interface-options' }, labels), explanation]);
}

function createFlowOffloadControls(filterMode = null) {
    const helper = '/opt/clash/bin/asclash-offload';
    const modes = { off: _('Disabled'), software: _('Software'), hardware: _('Hardware') };
    const states = {
        checking: ['pending', _('Checking and reloading the firewall…')],
        ready: ['warning', _('Check connectivity and confirm within 45 seconds. The previous settings are restored if you do not confirm.')],
        committing: ['pending', _('Saving the confirmed firewall settings…')],
        'rolling-back': ['pending', _('Restoring the previous firewall settings…')],
        reverted: ['warning', _('Confirmation expired. Previous settings restored.')],
        busy: ['warning', _('Save or discard pending firewall edits before applying flow offload.')],
        failed: ['error', _('Flow offload could not be applied. Previous settings retained or restored.')],
        restore_failed: ['error', _('Firewall reload failed during rollback. Check the system log.')],
        applied: ['success', _('Flow offload settings saved.')]
    };
    const pendingStates = ['ready', 'checking', 'committing', 'rolling-back'];
    const preview = E('span', { role: 'status', style: SETTINGS_DESCRIPTION_STYLE +
        'margin-inline-start:auto;padding:3px 8px;border:1px solid ' + PANEL_BORDER +
        ';border-radius:4px;background:' + PANEL_STATUS_BG + ';color:' + PANEL_TEXT + ';overflow-wrap:anywhere;'
    }, _('Not checked'));
    const result = view_asclash_utils.createInlineAlert(view_asclash_utils.isLightTheme());
    const newProgress = () => view_asclash_utils.createOperationProgress(result.show, [
        _('The firewall passed validation and was reloaded')
    ]);
    let progress = newProgress();
    const mode = E('select', { id: 'asclash-flow-offload', class: 'cbi-input-select', 'aria-labelledby': 'asclash-flow-offload-title' },
        Object.keys(modes).map(key => E('option', { value: key }, modes[key])));
    let timer, busy = false, confirming = false, retryUntil = 0, syncSelection = true, status;
    const check = E('button', { type: 'button', class: 'btn', click: () => action('check', mode.value) }, _('Check support'));
    const apply = E('button', { type: 'button', class: 'btn', click: () => action('apply', mode.value) }, _('Test and apply'));
    const confirm = E('button', { type: 'button', class: 'btn', style: 'display:none;', click: () => action('confirm') }, _('Keep settings'));
    const panel = E('section', { class: 'cbi-section', style: settingsCardStyle() }, [
        settingsFaq('flow-offload-faq',
            E('h4', { id: 'asclash-flow-offload-title', style: SETTINGS_SUBHEADING_STYLE + 'margin:0;' }, _('Flow offload')),
            E('div', {}, [
                E('p', {}, _('Flow offload accelerates forwarded traffic and changes the router-wide OpenWrt firewall setting. In ASClash, enable it only when using Fake-IP with an explicit fake-ip-filter-mode: blacklist, whitelist, or rule. In other modes, including Fake-IP without an explicit filter mode, choose Disabled so acceleration does not bypass ASClash interception rules.')),
                E('p', {}, _('Flow offload reduces CPU work for established forwarded connections. Software offload uses the Linux fast path. Hardware offload can use the router’s network hardware, where supported.')),
                E('p', {}, _('An already offloaded connection can keep using the previous path after firewall rules change. Reconnect the client application to test the new rules.')),
                E('p', {}, _('Check support validates the firewall and tests a flowtable without applying it. To confirm hardware acceleration, observe a forwarded connection after enabling it.')),
                E('p', {}, _('The selector starts at the mode configured in OpenWrt. After testing a new mode, confirm it within 45 seconds to save it.'))
            ])),
        E('div', { class: 'cbi-section-descr', style: SETTINGS_DESCRIPTION_STYLE }, _('Offload affects all devices. Check Fake-IP compatibility before enabling it.')),
        E('div', { class:'asclash-settings-note asc-compatibility', 'data-tone': filterMode === null ? 'unknown' : filterMode ? 'info' : 'warning' },
            filterMode === null ? _('Configuration unavailable. Offload compatibility was not checked.') :
                filterMode ? _('Fake-IP and an explicit filter mode detected. Check firewall support separately.') :
                    _('Could not confirm the Fake-IP filter mode. Offload may bypass interception.')),
        E('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;align-items:center' }, [mode, check, apply, confirm, preview]),
        result.element
    ]);

    function setPreview(text) {
        preview.textContent = text;
        preview.style.color = status && status.configured === status.active && mode.value === status.configured && !pendingStates.includes(status.trial) ? 'var(--asc-ok)' : PANEL_TEXT;
    }

    function updateStatus() {
        if (!status) return;
        const { configured, active, trial } = status;
        if (trial === 'ready' && !confirming)
            setPreview(_('Awaiting confirmation'));
        else if (pendingStates.includes(trial))
            setPreview(_('Checking…'));
        else if (mode.value !== configured)
            setPreview(_('Unsaved changes'));
        else if (configured !== active)
            setPreview(_('Configured: %s · Active in firewall: %s').format(
                modes[configured] || _('Unknown'), modes[active] || _('Unknown')));
        else
            setPreview(_('Configured: %s').format(modes[configured] || _('Unknown')));
    }

    function setControls(trial) {
        const pending = pendingStates.includes(trial);
        mode.disabled = pending || !status;
        check.disabled = pending || busy || !status;
        apply.disabled = pending || busy || !status;
        confirm.disabled = busy;
        confirm.style.display = trial === 'ready' && !confirming ? '' : 'none';
    }

    async function refresh(showTrial = true) {
        clearTimeout(timer);
        try {
            const response = await fs.exec(helper, ['status']);
            if (response.code !== 0) throw new Error();
            const fields = Object.fromEntries(response.stdout.trim().split('\n').map(line => line.split('|', 2)));
            if (!Object.hasOwn(modes, fields.configured)) throw new Error();
            if (syncSelection)
                mode.value = fields.configured;
            status = fields;
            updateStatus();
            if (showTrial && Object.hasOwn(states, fields.trial)) {
                const [tone, message] = states[fields.trial];
                if (fields.trial === 'ready') {
                    const seconds = fields.remaining ? Number(fields.remaining) : NaN;
                    const detail = Number.isInteger(seconds) && seconds >= 0 && seconds <= 45
                        ? _('Time left to confirm: %s s. The previous settings are restored if you do not confirm.').format(seconds)
                        : message;
                    if (confirming) progress.report(states.committing[1], '', 1);
                    else progress.report(_('Awaiting confirmation'), detail, 1);
                } else if (fields.trial === 'committing') progress.report(message, '', 1);
                else if (tone === 'pending') progress.report(message);
                else if (fields.trial === 'applied') progress.showSuccess(message);
                else progress.showIncomplete(message, tone);
            }
            setControls(fields.trial);
            if (pendingStates.includes(fields.trial)) {
                if (!retryUntil) retryUntil = Date.now() + 60000;
                timer = setTimeout(() => { if (panel.isConnected) refresh(); }, 1000);
            } else {
                confirming = false;
                retryUntil = 0;
            }
        } catch (_error) {
            status = null;
            status = null;
            setPreview(_('Could not read flow offload status.'));
            const retry = Date.now() < retryUntil;
            setControls(retry ? 'checking' : null);
            if (retry) timer = setTimeout(() => { if (panel.isConnected) refresh(); }, 1000);
        }
    }

    async function action(command, value) {
        if (busy) return;
        busy = true;
        let accepted = false;
        if (command === 'check') result.show(_('Checking…'));
        else if (command === 'apply') {
            progress = newProgress();
            progress.report(states.checking[1]);
        } else {
            progress.report(states.committing[1], '', 1);
        }
        if (command === 'apply') {
            syncSelection = true;
            retryUntil = Date.now() + 60000;
        }
        check.disabled = apply.disabled = confirm.disabled = true;
        try {
            const response = await fs.exec(helper, value ? [command, value] : [command]);
            if (response.code !== 0) throw new Error();
            accepted = true;
            if (command === 'confirm') confirming = true;
            if (command === 'check') {
                result.show(_('Firewall precheck passed. Hardware acceleration is confirmed only on a forwarded connection.'), 'success');
                return;
            }
        } catch (_error) {
            if (command === 'check')
                result.show(_('Firewall precheck failed or the selected mode is unavailable.'), 'error');
            else
                progress.showIncomplete(_('Could not complete the action. Check the current firewall state.'), 'error');
        } finally {
            busy = false;
            if (command === 'check') setControls();
            else await refresh(accepted);
        }
    }

    mode.addEventListener('change', () => {
        syncSelection = false;
        result.show('');
        updateStatus();
        setControls();
    });
    setControls();
    refresh();
    return panel;
}

function createProxyModeSection(currentProxyMode) {
    const container = E('section', { class: 'cbi-section', style: settingsCardStyle() });


    container.appendChild(E('div', { class: 'cbi-section-descr', style: SETTINGS_DESCRIPTION_STYLE },
        _("Choose how TCP and UDP are sent to Mihomo. The selected mode applies to traffic that matches the ASClash interception rules.")));

    const light = view_asclash_utils.isLightTheme();
    const modes = [
        { id: 'tproxy', description: _("Use Tproxy for both protocols when you want transparent interception without a virtual interface."), color: light ? '#155ba5' : '#8cc4ff' },
        { id: 'mixed', description: _("Keep TCP on Tproxy and use the selected Tun stack for UDP. Useful when UDP works better through Tun on your setup."), color: light ? '#8a460e' : '#ffbd83' },
        { id: 'redirect_tproxy', description: _("Redirect TCP to the router listener and use Tproxy for UDP. Useful when you prefer Redir for TCP and want to avoid a virtual interface."), color: light ? '#5b398d' : '#cdb1ff' },
        { id: 'redirect_tun', description: _("Redirect TCP to the router listener and use the selected Tun stack for UDP. Useful when Redir suits TCP and UDP works better through Tun."), color: light ? '#126c67' : '#7bddd2' },
        { id: 'tun', description: _("Use the same Tun interface and stack for both protocols when you want to handle TCP and UDP without Tproxy."), color: light ? '#24663a' : '#a4dfae' }
    ].map(mode => ({ ...mode, label: view_asclash_utils.proxyModeLabel(mode.id) }));
    container.prepend(settingsFaq('proxy-mode-faq',
        E('h3', { style: SETTINGS_HEADING_STYLE + 'margin:0;' }, [settingsIcon('interception'), _('Proxy Mode')]),
        E('div', {}, [
            E('p', { style: 'margin:0 0 10px;' }, _('Tproxy keeps the original destination for Mihomo. Redir redirects TCP to a listener on the router. Tun sends the selected traffic through clash-tun and uses the configured Tun stack.')),
            E('p', { style: 'margin:0 0 10px;' }, _('When testing calls or games, compare UDP paths while keeping TCP and the proxy node fixed. For downloads, compare TCP paths while keeping UDP fixed. Check that the application traffic is intercepted. Latency and throughput also depend on the router, the Tun stack, and the proxy node.')),
            E('dl', { style: 'margin:0;display:grid;gap:8px;' },
                modes.map(mode => E('div', {
                    style: 'padding-top:8px;border-top:1px solid ' + PANEL_BORDER + ';'
                }, [E('dt', { style: 'display:inline;color:' + mode.color + ';font-weight:600;' }, mode.label),
                    ' — ',
                    E('dd', { style: 'display:inline;margin:0;' }, mode.description)])))
        ])));
    const fieldContainer = E('div', { style: 'margin:10px 0;' });
    const select = E('select', {
        class: 'cbi-input-select',
        id: 'proxy-mode-select',
        'aria-describedby': 'proxy-mode-hint',
        style: 'width:100%;max-width:28rem;'
    }, modes.map(mode => E('option', { value: mode.id }, mode.label)));
    const hint = E('div', {
        id: 'proxy-mode-hint',
        style: SETTINGS_DESCRIPTION_STYLE + 'margin-top:8px;padding:10px;border-left:3px solid transparent;border-radius:3px;background:' + PANEL_CARD_BG + ';color:' + PANEL_TEXT + ';'
    });

    const routes = {
        tproxy: ['TPROXY', 'TPROXY', 'TPROXY'],
        tun: ['TUN', 'TUN', 'TUN'],
        mixed: ['TPROXY + TUN', 'TPROXY', 'TUN'],
        redirect_tproxy: ['Redirect + TPROXY', 'REDIRECT', 'TPROXY'],
        redirect_tun: ['Redirect + TUN', 'REDIRECT', 'TUN']
    };
    const tcp = E('span');
    const udp = E('span');
    const ids = Object.keys(routes);
    const buttons = ids.map(id => E('button', {
        type: 'button', 'aria-describedby': 'proxy-mode-hint',
        click: () => {
            select.value = id;
            select.dispatchEvent(new Event('change', { bubbles: true }));
        }
    }, routes[id][0]));
    const endpoint = (icon, name) => E('span', { class: 'asclash-settings-route-node' }, [settingsIcon(icon), name]);
    function updateHint() {
        const mode = modes.find(item => item.id === select.value) || modes[0];
        buttons.forEach((button, i) => button.setAttribute('aria-pressed', String(ids[i] === mode.id)));
        tcp.textContent = 'TCP → ' + routes[mode.id][1];
        udp.textContent = 'UDP → ' + routes[mode.id][2];
        hint.textContent = mode.description;
    }
    select.hidden = true;
    fieldContainer.appendChild(E('div', { class: 'asclash-settings-saved-mode' }));
    fieldContainer.appendChild(select);
    fieldContainer.appendChild(E('div', { class: 'asclash-settings-modes', role: 'group', 'aria-label': _('Proxy Mode') }, buttons));
    fieldContainer.appendChild(E('div', { class: 'asclash-settings-route', 'aria-live': 'polite' }, [
        endpoint('client', _('Clients')), E('div', {}, [tcp, udp]), endpoint('core', 'Mihomo')
    ]));
    fieldContainer.appendChild(hint);
    container.appendChild(fieldContainer);
    select.value = Object.hasOwn(routes, currentProxyMode) ? currentProxyMode : 'tproxy';
    updateHint();
    select.addEventListener('change', updateHint);

    return container;
}

function createTunStackSection(currentTunStack) {
    const container = E('div', {
        'id': 'tun-stack-container',
        'class': 'cbi-section asclash-settings-subsection'
    });

    container.appendChild(E('h4', { style: SETTINGS_SUBHEADING_STYLE + 'margin:0;' }, _('TUN Stack')));
    container.appendChild(E('div', { 'class': 'cbi-section-descr', 'style': SETTINGS_DESCRIPTION_STYLE },
        _('Choose Mihomo TUN stack. `system` uses the kernel; `gvisor` uses a userspace stack; `mixed` combines them; `mips` uses Mihomo’s own stack.')
    ));

    const select = E('select', {
        'class': 'cbi-input-select',
        'id': 'tun-stack-select'
    }, [
        E('option', { 'value': 'system' }, 'system'),
        E('option', { 'value': 'gvisor' }, 'gvisor'),
        E('option', { 'value': 'mixed' }, 'mixed'),
        E('option', { 'value': 'mips' }, 'mips')
    ]);

    const hint = E('div', {
        'id': 'tun-stack-hint',
        'style': SETTINGS_DESCRIPTION_STYLE + 'margin-top: 8px; padding: 8px; background: ' + PANEL_CARD_BG + '; border-left: 3px solid #777; border-radius: 3px; color: ' + PANEL_TEXT + ';'
    });

    function updateHint() {
        const value = select.value;
        if (value === 'system') {
            hint.textContent = _('system: kernel network stack. If TCP in TUN fails on your device, try gvisor.');
            hint.style.borderLeftColor = '#0066cc';
        } else if (value === 'gvisor') {
            hint.textContent = _('gvisor: userspace stack, usually most compatible across routers.');
            hint.style.borderLeftColor = '#28a745';
        } else if (value === 'mixed') {
            hint.textContent = _('mixed: hybrid stack mode supported by some Mihomo builds.');
            hint.style.borderLeftColor = '#ff9900';
        } else {
            hint.textContent = _('mips: Mihomo userspace network stack; check support in your core build.');
            hint.style.borderLeftColor = '#28a745';
        }
    }

    const effectiveStack = ['system', 'gvisor', 'mixed', 'mips'].includes(currentTunStack) ? currentTunStack : 'system';
    setTimeout(() => {
        select.value = effectiveStack;
        updateHint();
    }, 0);
    select.addEventListener('change', updateHint);

    container.appendChild(E('div', { 'style': 'margin: 10px 0;' }, [select, hint]));
    return container;
}

function createAutoDetectOptions(currentMode, autoDetectLan, autoDetectWan) {
    const container = E('div', {
        'id': 'auto-detect-container',
        'class': 'cbi-section'
    });


    function detection(type, title, enabled, visible) {
        const id = 'auto_detect_' + type;
        const input = E('input', { type: 'checkbox', id, class: 'asclash-switch' });
        input.checked = enabled;
        const info = E('span', { id: type + '-detection-info', class: 'asclash-detection-info' });
        const row = E('div', { id: 'auto-detect-' + type + '-container', style: visible ? '' : 'display:none' }, [
            E('label', { for: id, class: 'asclash-detection' }, [E('span', {}, title), info, input])
        ]);
        container.appendChild(row);
    }
    detection('lan', _('Automatically detect LAN bridge interface'), autoDetectLan, currentMode === 'explicit');
    detection('wan', _('Automatically detect WAN interface'), autoDetectWan, currentMode === 'exclude');

    return container;
}

function createInterfaceSelector(interfaces, selectedInterfaces, settings) {
    const currentMode = settings.mode;
    const container = E('div', {
        'id': 'interface-selector',
        'class': 'cbi-section'
    });

    const title = currentMode === 'explicit'
        ? _('Select interfaces to process')
        : _('Select interfaces to exclude');

    container.appendChild(E('h3', { style: 'font-size:13px;font-weight:600;margin:0 0 8px;' }, title));

    const groupedInterfaces = Object.create(null);
    const categoryNames = {
        'wan': _('WAN Interfaces'),
        'ethernet': _('Ethernet Interfaces'),
        'wifi': _('WiFi Interfaces'),
        'usb': _('USB Interfaces'),
        'vpn': _('VPN Interfaces'),
        'virtual': _('Virtual Interfaces'),
        'other': _('Other Interfaces')
    };

    const entries = new Map(interfaces.map(iface => [iface.name, iface]));
    for (const name of [...settings.includedInterfaces, ...settings.excludedInterfaces]) {
        if (entries.has(name)) continue;
        const entry = createInterfaceEntry(name);
        entry.description = _('%s (currently unavailable)').format(name);
        entries.set(name, entry);
    }

    entries.forEach(function(iface) {
        if (!groupedInterfaces[iface.category]) {
            groupedInterfaces[iface.category] = [];
        }
        groupedInterfaces[iface.category].push(iface);
    });

    const mainContainer = E('div', { class: 'asclash-iface-groups' });
    const autoDetectEnabled = currentMode === 'explicit' ? settings.autoDetectLan : settings.autoDetectWan;
    const detectedInterface = autoDetectEnabled
        ? (currentMode === 'explicit' ? settings.detectedLan : settings.detectedWan)
        : null;

    const selected = new Set(selectedInterfaces);
    Object.keys(groupedInterfaces).forEach(function(category) {
        if (groupedInterfaces[category].length === 0) return;

        const titleId = 'asclash-ifaces-' + category;
        const groupContainer = E('div', { class: 'asclash-iface-group', role: 'group', 'aria-labelledby': titleId });
        const groupTitle = E('h4', { id: titleId }, categoryNames[category] || category);
        groupContainer.appendChild(groupTitle);
        const interfaceGrid = E('div', { class: 'asclash-iface-grid' });
        groupedInterfaces[category].forEach(iface => {
            const id = 'iface_' + iface.name;
            const checkbox = E('input', { type: 'checkbox', id, value: iface.name });
            const label = E('label', { for: id }, [
                E('span', { class: 'asclash-iface-check', 'aria-hidden': 'true' }, '✓'),
                E('span', {}, iface.description)
            ]);
            checkbox.checked = selected.has(iface.name);
            setAutomaticInterface(checkbox, label, iface.name === detectedInterface);
            interfaceGrid.appendChild(E('div', { class: 'asclash-iface-tile' }, [checkbox, label]));
        });
        groupContainer.appendChild(interfaceGrid);
        mainContainer.appendChild(groupContainer);
    });

    if (entries.size) {
        const search = E('input', {
            type: 'search', class: 'asclash-iface-search', autocomplete: 'off',
            placeholder: _('Find an interface'), 'aria-label': _('Find an interface')
        });
        const result = E('small', { role: 'status' });
        const only = E('button', { class: 'btn', type: 'button', 'aria-pressed': 'false', click: () => {
            only.setAttribute('aria-pressed', String(only.getAttribute('aria-pressed') !== 'true'));
            filter();
        } }, _('Selected only'));
        function filter() {
            const query = search.value.trim().toLowerCase();
            let visible = 0;
            for (const group of mainContainer.children) {
                let count = 0;
                const boxes = group.querySelectorAll('input');
                const heading = group.querySelector('h4');
                const name = heading.dataset.name || (heading.dataset.name = heading.textContent);
                heading.textContent = name + ' · ' + Array.from(boxes).filter(box => box.checked).length + '/' + boxes.length;
                for (const box of boxes) {
                    const match = box.value.toLowerCase().includes(query) && (only.getAttribute('aria-pressed') !== 'true' || box.checked);
                    box.parentElement.hidden = !match;
                    if (match) count++;
                }
                group.hidden = count === 0;
                visible += count;
            }
            result.textContent = visible < entries.size ? visible + ' / ' + entries.size : '';
        }
        search.hidden = entries.size <= 12;
        search.addEventListener('input', filter);
        container.appendChild(E('div', { class: 'asclash-settings-actions asclash-iface-filter' }, [search, only, result]));
    }
    container.appendChild(mainContainer);
    return container;
}

function setAutomaticInterface(checkbox, label, automatic) {
    checkbox.disabled = Boolean(automatic);
    label.querySelector?.('.auto-indicator')?.remove();
    if (automatic) {
        checkbox.checked = true;
        label.appendChild(E('span', { class: 'auto-indicator' }, _('AUTO')));
    }
}

function settingsFaq(id, heading, content) {
    const { button, panel } = view_asclash_utils.createFaq(id, content, typeof heading === 'string' ? heading : heading.textContent);
    return E('div', { style: 'min-width:0;margin-bottom:4px;' }, [
        E('div', { style: 'display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:8px;' }, [heading, button]),
        panel
    ]);
}

function settingsCardStyle() {
    return 'box-sizing:border-box;min-width:0;margin:10px 0;padding:10px 12px;border:1px solid ' +
        PANEL_BORDER + ';border-radius:6px;background:' + PANEL_CARD_BG + ';';
}

function settingsDisclosure(title, children, titleStyle = SETTINGS_HEADING_STYLE) {
    return E('details', { class: 'asclash-settings-disclosure', style: settingsCardStyle() }, [
        E('summary', { style: titleStyle }, [
            E('span', {}, title),
            E('span', { class: 'asclash-settings-chevron', 'aria-hidden': 'true' })
        ]),
        ...children
    ]);
}

function settingsIcon(name) {
    const paths = {
        interfaces: 'M8 3h8v6H8zM12 9v4M5 17v-4h14v4M2 17h6v5H2zM16 17h6v5h-6z',
        interception: 'M3 6h17l-4-4m4 4-4 4M21 18H4l4-4m-4 4 4 4',
        dns: 'M12 2 3 6v6q0 6 9 10 9-4 9-10V6z M8 12l3 3 5-6',
        bypass: 'M4 21V4L1 7m3-3 3 3M4 16Q17 16 17 4m-3 3 3-3 3 3M4 20h17',
        performance: 'M3 18a10 10 0 1 1 18 0zM12 15l5-6M6 13h1m4-6h1',
        preferences: 'M3 6h5m4 0h9M3 17h10m4 0h4M8 6a2 2 0 1 0 4 0 2 2 0 1 0-4 0M13 17a2 2 0 1 0 4 0 2 2 0 1 0-4 0',
        client: 'M3 4h18v13H3zM8 21h8m-4 0v-4',
        core: 'M12 2 3 7v10l9 5 9-5V7zM3 7l9 5 9-5m-9 5v10'
    };
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    const path = document.createElementNS(svg.namespaceURI, 'path');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('viewBox', '0 0 24 24');
    path.setAttribute('d', paths[name]);
    svg.appendChild(path);
    return svg;
}

function renderSettingsLayout(sections, footer) {
    const prefix = 'asclash-settings-';
    const panels = sections.map(({ key, title, content }) => {
        const id = prefix + key;
        const attrs = { id, class: 'asclash-settings-group', tabindex: '-1', 'aria-labelledby': id + '-title' };
        const heading = E('h2', { id: id + '-title', class: 'asclash-settings-group-title' }, title);
        if (key === 'apply') return E('section', attrs, [heading, ...content]);
        return E('section', { ...attrs, 'data-category': key }, [
            heading, E('div', { class: 'asclash-settings-group-content' }, content)
        ]);
    });
    const categories = panels.slice(0, -1);
    const links = sections.slice(0, -1).map(({ key, title, short }, index) =>
        E('button', {
            type: 'button', 'aria-label': title, 'aria-controls': prefix + key,
            click: () => {
                activate(index);
                categories[index].scrollIntoView({ block: 'start' });
            }
        }, [settingsIcon(key), ...(key === 'preferences' ? [E('span', { class:'asc-wide-label' }, _('Advanced settings')), E('span', { class:'asc-short-label' }, short)] : [E('span', {}, short || title)])]));
    const navigation = E('nav', { class: 'asclash-settings-nav', 'aria-label': _('Settings sections') }, links);
    const page = E('div', { class: 'asclash-settings-page' }, [
        E('div', { class: 'asc-settings-layout' }, [navigation, ...categories]),
        panels[panels.length - 1], footer
    ]);
    function activate(index) {
        page.dataset.section = sections[index].key;
        categories.forEach((panel, i) => {
            panel.hidden = i !== index;
            if (i === index) links[i].setAttribute('aria-current', 'location');
            else links[i].removeAttribute('aria-current');
        });
    }
    categories.forEach((panel, index) => panel.addEventListener('asclash-reveal', () => activate(index)));
    const header = document.querySelector('body > header, .main > header, .main-right > header, #maincontent > header');
    function measure() {
        let offset = 0;
        if (header) {
            const { position, top } = getComputedStyle(header);
            if (position === 'fixed' || position === 'sticky')
                offset = header.offsetHeight + Math.max(0, parseFloat(top) || 0);
        }
        page.style.setProperty('--as-top', offset + 'px');
        page.style.setProperty('--as-nav', navigation.offsetHeight + 'px');
        page.style.setProperty('--as-bottom', panels[panels.length - 1].offsetHeight + 'px');
    }
    activate(0);
    const resize = typeof ResizeObserver === 'function' ? new ResizeObserver(measure) : null;
    if (header) resize?.observe(header);
    resize?.observe(navigation);
    resize?.observe(panels[panels.length - 1]);
    window.addEventListener('resize', measure);
    function dispose() {
        cleanup.disconnect();
        resize?.disconnect();
        window.removeEventListener('resize', measure);
    }
    const cleanup = new MutationObserver(() => { if (!page.isConnected) dispose(); });
    requestAnimationFrame(() => {
        if (!page.isConnected) return dispose();
        measure();
        for (let parent = page.parentElement; parent; parent = parent.parentElement)
            cleanup.observe(parent, { childList: true });
    });
    return page;
}

function revealSettingsField(field) {
    const group = field.closest('[data-category]');
    if (group?.hidden) group.dispatchEvent(new Event('asclash-reveal'));
    const fold = field.closest('details.asc-fold');
    if (fold) fold.open = true;
    field.focus();
    field.scrollIntoView?.({ block: 'center' });
}

function renderQuicPolicyStatus(container, saved, active) {
    const policyLabel = blocked => blocked ? _('QUIC blocked') : _('QUIC allowed');
    const rows = active === saved ? [E('span', {}, _('Saved and active: %s').format(policyLabel(active)))] : [
        E('span', {}, _('Saved QUIC policy: %s').format(policyLabel(saved))),
        E('span', {}, _('Last firewall check: %s').format(active === null ? _('Not checked') : policyLabel(active)))
    ];
    const mismatch = active !== null && active !== saved;
    container.dataset.tone = mismatch ? 'warning' : 'info';
    if (mismatch)
        rows.push(E('strong', { 'data-state': 'warning' }, _('Restart required')));
    container.replaceChildren(...rows);
}

function uniqueGithubSubnetLists(value) {
    const { githubSubnetListKey } = view_asclash_utils;
    const seen = new Set();
    return value.split(/\s+/).filter(Boolean).filter(source => {
        const key = githubSubnetListKey(source) ?? source;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
    });
}

function isValidDirectSubnet(entry) {
    const [address, bits, ...rest] = entry.split('/');
    return rest.length === 0 && !!normalizeDhcpIPv4(address) && /^(?:[1-9]|[12][0-9]|3[0-2])$/.test(bits);
}

function bypassCardStyle() {
    return settingsCardStyle() + 'display:grid;gap:8px;margin:0;background:' + PANEL_ITEM_BG + ';';
}

function bypassChipList() {
    return E('div', { role: 'list', style: 'flex-wrap:wrap;gap:6px;min-width:0;' });
}

function bypassChip(content, removeLabel, remove) {
    return E('div', {
        role: 'listitem',
        class: 'asclash-bypass-chip'
    }, [
        content,
        E('button', {
            type: 'button', class: 'btn', 'data-action': 'remove', 'aria-label': removeLabel,
            click: remove
        }, '×')
    ]);
}

function createDirectSourcePortsSection(savedValue) {
    const saved = savedValue ? savedValue.split(',') : [];
    let rows = normalizeDirectSourcePorts(saved) ?? saved;
    let editingPort = null;
    const protocolNames = { tcp: 'TCP', udp: 'UDP', both: _('TCP and UDP') };
    const list = bypassChipList();
    const empty = E('div', { class: 'cbi-section-descr' }, _('No source-port bypass rules.'));
    const message = E('div', { id: 'asclash-direct-ports-error', 'aria-live': 'polite', class: 'cbi-section-descr', hidden: '' });
    const input = E('input', {
        type: 'text', class: 'cbi-input-text', placeholder: '6881, 6882',
        'aria-label': _('Source ports'), 'aria-describedby': 'asclash-direct-ports-error',
        style: 'flex:1 1 12rem;min-width:0;max-width:24rem;'
    });
    const protocol = E('select', { class: 'cbi-input-select', 'aria-label': _('Source port protocol'), style: 'max-width:100%;' },
        Object.entries(protocolNames).map(([key, name]) =>
            E('option', { value: key, ...(key === 'both' ? { selected: '' } : {}) }, name)));
    const add = E('button', { type: 'button', class: 'btn', 'data-action': 'add', click: addPending }, _('Add source ports'));
    const cancel = E('button', { type: 'button', class: 'btn', hidden: '', click: () => {
        resetInput();
        input.focus();
    } }, _('Cancel'));

    function setError() {
        message.textContent = _('Enter source ports from 1 to 65535.');
        message.hidden = false;
        input.setAttribute('aria-invalid', 'true');
    }
    function clearError() {
        message.textContent = '';
        message.hidden = true;
        input.removeAttribute('aria-invalid');
    }
    function resetInput() {
        editingPort = null;
        input.readOnly = false;
        input.value = '';
        add.textContent = _('Add source ports');
        add.setAttribute('data-action', 'add');
        cancel.hidden = true;
        clearError();
    }
    function renderRows() {
        list.replaceChildren(...rows.map((row, index) => {
            const [type, port] = row.split(':');
            const valid = normalizeDirectSourcePorts([row]) !== null;
            const label = valid ? port + (type === 'both' ? '' : ' (' + protocolNames[type] + ')') : row;
            const value = valid ? E('button', {
                type: 'button', 'aria-label': _('Edit protocol for source port %s').format(port),
                title: _('Edit protocol for source port %s').format(port),
                style: 'background:none;border:0;padding:0;margin:0;min-width:0;color:inherit;cursor:pointer;',
                click: () => {
                    editingPort = port;
                    input.value = port;
                    input.readOnly = true;
                    protocol.value = type;
                    add.textContent = _('Apply protocol');
                    add.setAttribute('data-action', 'save');
                    cancel.hidden = false;
                    clearError();
                    protocol.focus();
                }
            }, E('code', {}, label)) : E('code', { style: 'overflow-wrap:anywhere;min-width:0;' }, label);
            return bypassChip(value, _('Remove source port %s').format(valid ? port : row), () => {
                rows.splice(index, 1);
                if (editingPort === port) resetInput();
                else clearError();
                renderRows();
                input.focus();
            });
        }));
        list.style.display = rows.length ? 'flex' : 'none';
        empty.hidden = rows.length !== 0;
    }
    function addPending() {
        const ports = input.value.split(/[\s,]+/).filter(Boolean);
        const previous = editingPort === null ? rows : rows.filter(row => row.split(':')[1] !== editingPort);
        const normalized = normalizeDirectSourcePorts([...previous, ...ports.map(port => protocol.value + ':' + port)]);
        if (normalized === null) {
            setError();
            input.focus();
            return false;
        }
        rows = normalized;
        clearError();
        if (ports.length) {
            resetInput();
            renderRows();
        }
        return true;
    }
    input.addEventListener('input', clearError);
    input.addEventListener('keydown', event => {
        if (event.key !== 'Enter') return;
        event.preventDefault();
        addPending();
    });
    renderRows();
    return {
        element: E('section', { style: bypassCardStyle() }, [
            settingsFaq('direct-source-ports-faq',
                E('h4', { style: SETTINGS_SUBHEADING_STYLE + 'margin:0;' }, _('Source ports')),
                E('div', {}, [
                    E('p', {}, _('Bypass the core for LAN IPv4 traffic from these ports in any DNS mode. Fake-IP destinations still go through the core. Save settings and restart Clash to apply.')),
                    E('p', {}, _('The source port belongs to the device sending the packet. A connection to port 6881 does not match unless its source port is also 6881. Select TCP, UDP, or both; select a port card to change its protocol.')),
                    E('p', {}, _('Torrent example: if the client sends DHT or µTP from UDP port 6881, add 6881 (UDP). Outgoing TCP connections can use other local ports, so this does not bypass all torrent traffic.'))
                ])),
            list, empty,
            E('div', { style: 'display:flex;align-items:center;flex-wrap:wrap;gap:8px;min-width:0;' }, [input, protocol, add, cancel]),
            message
        ]),
        input,
        entries() { return rows.slice(); },
        restore(savedRows) {
            rows = savedRows.slice();
            resetInput();
            renderRows();
        },
        countPorts() { return rows.length; },
        getPorts() { return addPending() ? rows.slice() : null; }
    };
}

function createDirectSubnetsSection(value, savedUrl, settingsBaseline) {
    let subnets = [...new Set(value.split(/[\s,]+/).filter(Boolean))];
    const list = bypassChipList();
    const empty = E('div', { class: 'cbi-section-descr' }, _('No manual subnets added.'));
    const message = E('div', { id: 'asclash-direct-subnets-message', class: 'cbi-section-descr', 'aria-live': 'polite' });
    const input = E('input', {
        type: 'text', class: 'cbi-input-text', id: 'asclash-direct-subnets',
        'aria-label': _('IPv4 subnet in CIDR notation'),
        'aria-describedby': 'asclash-direct-subnets-help asclash-direct-subnets-message',
        autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false',
        placeholder: '192.0.2.0/24',
        style: 'flex:1 1 14rem;min-width:0;max-width:24rem;'
    });
    function renderSubnets() {
        list.replaceChildren(...subnets.map(entry => bypassChip(
            E('code', { 'data-default':String(DEFAULT_DIRECT_SUBNETS.split(',').includes(entry)), style: 'overflow-wrap:anywhere;min-width:0;' }, entry),
            _('Remove subnet %s').format(entry),
            () => {
                subnets = subnets.filter(subnet => subnet !== entry);
                renderSubnets();
                input.focus();
            }
        )));
        list.style.display = subnets.length ? 'flex' : 'none';
        empty.hidden = subnets.length !== 0;
    }

    function clearInputError() {
        input.removeAttribute('aria-invalid');
        message.textContent = '';
        message.hidden = true;
    }

    function addPending() {
        const entries = input.value.split(/[\s,]+/).filter(Boolean);
        if (entries.some(entry => !isValidDirectSubnet(entry))) {
            input.setAttribute('aria-invalid', 'true');
            message.textContent = _('Enter valid IPv4 subnets with prefix lengths from 1 to 32.');
            message.hidden = false;
            input.focus();
            return false;
        }
        if (entries.length) {
            subnets = [...new Set([...subnets, ...entries])];
            input.value = '';
            renderSubnets();
        }
        clearInputError();
        return true;
    }

    const add = E('button', { type: 'button', class: 'btn', 'data-action': 'add', click: addPending }, _('Add subnet'));
    input.addEventListener('keydown', event => {
        if (event.key !== 'Enter') return;
        event.preventDefault();
        addPending();
    });
    input.addEventListener('input', clearInputError);
    const reset = E('button', {
        type: 'button', class: 'btn', click: () => {
            subnets = DEFAULT_DIRECT_SUBNETS.split(',');
            input.value = '';
            clearInputError();
            renderSubnets();
        }
    }, _('Restore default subnets'));
    clearInputError();
    renderSubnets();
    const url = E('input', {
        id: 'asclash-direct-subnets-url', type: 'url', class: 'cbi-input-text',
        placeholder: 'https://github.com/…/list.txt',
        style: 'flex:1 1 20rem;min-width:0;max-width:100%;'
    });
    const cacheAlert = view_asclash_utils.createInlineAlert(view_asclash_utils.isLightTheme());
    const sourceRows = E('div', { class: 'asclash-subnet-source-rows' });
    const downloadTarget = 'asclash-direct-subnet-download';
    const downloadFrame = E('iframe', { name: downloadTarget, hidden: '', title: _('Download subnet list') });
    downloadFrame.addEventListener('load', () => {
        const response = downloadFrame.contentDocument?.body?.textContent.trim();
        if (response) cacheAlert.show(_('Could not download the cached subnet list. Update the source and retry.'), 'error');
    });
    const addSource = E('button', { 'data-action': 'add', type: 'button', class: 'btn', click: saveSource }, _('Add'));
    let currentUrl = savedUrl;
    let sources = uniqueGithubSubnetLists(savedUrl);

    function requestedUrl() {
        return sources.join(' ');
    }

    function updateButton() {
        const { githubSubnetListKey } = view_asclash_utils;
        const key = githubSubnetListKey(url.value.trim());
        addSource.disabled = url.disabled || !key || sources.length >= 4 ||
            sources.some(source => githubSubnetListKey(source) === key);
    }

    function renderSources() {
        sourceRows.replaceChildren(...sources.map(source => {
            return E('div', { style: 'min-width:0;padding:4px 7px;border:1px solid ' + PANEL_BORDER_ITEM + ';border-radius:4px;' }, [
                E('div', { style: 'display:flex;align-items:center;justify-content:space-between;gap:8px;min-width:0;' }, [
                    E('code', { style: 'overflow-wrap:anywhere;min-width:0;' }, source),
                    E('div', { style: 'display:flex;align-items:center;gap:5px;flex:none;' }, [
                    E('button', {
                        type: 'button', class: 'btn', 'aria-label': _('Download subnet list'), title: _('Download subnet list'),
                        style: 'display:inline-grid;place-items:center;width:24px;height:24px;padding:0;margin:0;line-height:1;',
                        click: () => {
                            const form = E('form', { method: 'post', action: L.env.cgi_base + '/asclash-direct-export', target: downloadTarget, hidden: '' }, [
                                E('input', { type: 'hidden', name: 'sessionid', value: rpc.getSessionID() }),
                                E('input', { type: 'hidden', name: 'source', value: source })
                            ]);
                            document.body.appendChild(form);
                            form.submit();
                            form.remove();
                        }
                    }, '⇩'),
                    E('button', {
                        type: 'button', class: 'btn', 'aria-label': _('Update GitHub list'), title: _('Update GitHub list'),
                        style: 'display:inline-grid;place-items:center;width:24px;height:24px;padding:0;margin:0;line-height:1;',
                        click: async () => {
                            if (url.disabled) return;
                            url.disabled = true;
                            updateButton();
                            cacheAlert.show(_('Updating GitHub subnet list…'));
                            try {
                                const result = await fs.exec('/opt/clash/bin/clash-rules', ['refresh-direct-subnets', 'source', source]);
                                if (result.code !== 0) {
                                    const detail = (result.stderr || '').trim();
                                    throw new Error(detail.includes('domain/geosite MRS')
                                        ? _('This MRS file contains domains (geosite). Use an IP-CIDR or geoip list.') : detail);
                                }
                                cacheAlert.show(_('GitHub subnet list is ready.'), 'success');
                            } catch (error) {
                                cacheAlert.show(_('Could not update the GitHub subnet list. The previous list remains in use.'), 'error',
                                    { detail: error.message || '' });
                            } finally {
                                url.disabled = false;
                                updateButton();
                                url.dispatchEvent(new Event('asclash-settings-summary-change', { bubbles: true }));
                            }
                        }
                    }, '↻'),
                    E('button', {
                        type: 'button', class: 'btn', 'data-action': 'remove', 'aria-label': _('Remove'), title: _('Remove'),
                        style: 'display:inline-grid;place-items:center;flex:none;width:24px;height:24px;padding:0;margin:0;min-height:0;line-height:1;',
                        click: () => {
                            if (url.disabled) return;
                            sources = sources.filter(item => item !== source);
                            renderSources();
                            updateButton();
                            cacheAlert.show(_('Restart Clash service after saving changes'), 'warning');
                            url.focus();
                        }
                    }, '×')
                    ])
                ])
            ]);
        }));
    }

    async function saveSource() {
        if (addSource.disabled) return;
        const pending = url.value.trim();
        const requested = [...sources, pending].join(' ');
        url.disabled = true;
        updateButton();
        cacheAlert.show(_('Saving the GitHub subnet link…'));
        try {
            const path = '/opt/clash/settings';
            const { content: settings, revisions } = await readSettingsSnapshot();
            if (revisions.settings !== settingsBaseline.revision)
                throw new Error(_('Settings or configuration changed. Reload the page and retry.'));
            const lines = settings.split(/\r?\n/);
            const sourcesKey = 'DIRECT_SUBNETS_URL=';
            const saved = (lines.filter(line => line.startsWith(sourcesKey)).at(-1) || '').slice(sourcesKey.length).trim();
            if (saved !== currentUrl)
                throw new Error(_('Settings or configuration changed. Reload the page and retry.'));
            const retained = lines.filter(line => !line.startsWith(sourcesKey)).join('\n');
            const separator = retained && !retained.endsWith('\n') ? '\n' : '';
            settingsBaseline.revision = await view_asclash_utils.writeConfigFileChecked(path,
                retained + separator + sourcesKey + requested + '\n', revisions.settings);
            currentUrl = requested;
            sources = requested.split(' ');
            url.value = '';
            cacheAlert.show(_('GitHub subnet link saved.'), 'success');
            renderSources();
        } catch (error) {
            cacheAlert.show(_('Could not save the GitHub subnet link.'), 'error', { detail: error.message || '' });
        } finally {
            url.disabled = false;
            updateButton();
            url.dispatchEvent?.(new Event('asclash-settings-summary-change', { bubbles: true }));
        }
    }
    url.addEventListener('input', updateButton);
    url.addEventListener('keydown', event => {
        if (event.key !== 'Enter') return;
        event.preventDefault();
        saveSource();
    });
    updateButton();
    renderSources();
    const subnetCardStyle = bypassCardStyle();
    const manualCard = E('section', { style: subnetCardStyle }, [
        settingsFaq('direct-subnets-faq',
            E('h4', { style: SETTINGS_SUBHEADING_STYLE + 'margin:0;' }, _('Subnets')),
            E('div', { id: 'asclash-direct-subnets-help' }, [
                E('p', {}, _('Add IPv4 subnets in CIDR notation. These destinations bypass Mihomo before the CIDR and Fake-IP rules.')),
                E('p', {}, _('The default entries are service networks: private LAN subnets, link-local addresses and carrier-grade NAT. Removing them may send local or provider resources through the core and make them unreachable. Restore the defaults if needed.')),
                E('p', {}, _('An added subnet sends all traffic to its addresses outside the core, including traffic you may have intended to proxy. Add only the ranges you want to bypass.'))
            ])),
        list, empty,
        E('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0;' }, [input, add]),
        message,
        reset
    ]);
    reset.style.justifySelf = 'start';
    const githubCard = E('section', { style: subnetCardStyle }, [
        settingsFaq('direct-subnets-source-faq',
            E('label', { for: url.id, style: SETTINGS_SUBHEADING_STYLE + 'margin:0;' }, _('GitHub subnet list')),
            E('div', {}, [
                E('p', {}, _('You can add up to four lists. Add links one at a time. Each source has its own cached copy, and shared subnets remain active while any selected source contains them.')),
                E('p', {}, _('Supports IPv4 CIDR text, YAML payload lists and IP-CIDR MRS. ASClash reads MRS directly and skips IPv6 prefixes.')),
                E('p', {}, _('Imported subnets also bypass Mihomo when they overlap interception lists. A subnet that overlaps the Fake-IP range rejects the update and keeps the previous list.'))
            ])),
        E('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-width:0;' }, [url, addSource]),
        E('div', { class: 'cbi-section-descr' }, _('Add a link, then use the refresh button next to that source to download it.')),
        sourceRows, cacheAlert.element, downloadFrame
    ]);
    return {
        cards: [manualCard, githubCard], input, url, requestedUrl,
        entries() { return subnets.slice(); },
        hasDraft() {
            return !!input.value.trim() || !!url.value.trim() ||
                requestedUrl() !== uniqueGithubSubnetLists(currentUrl).join(' ');
        },
        restore(savedSubnets) {
            subnets = savedSubnets.slice();
            input.value = '';
            clearInputError();
            renderSubnets();
            this.saved(currentUrl);
        },
        countSubnets() { return subnets.length; },
        getSubnets() {
            return addPending() ? subnets.slice() : null;
        },
        saved(value) {
            currentUrl = value;
            sources = uniqueGithubSubnetLists(value);
            url.value = '';
            cacheAlert.show('');
            updateButton();
            renderSources();
        }
    };
}

function updateDiagnosticsMenu(visible) {
    ui.menu.flushCache();
    const path = new URL(L.url('admin', 'services', 'asclash', 'diagnostics'), window.location.href).pathname;
    for (const link of document.querySelectorAll('a[href]')) {
        if (new URL(link.href, window.location.href).pathname === path)
            (link.closest('li') || link).hidden = !visible;
    }
}

function bindInstantPreference(control, action, errorText, afterSave) {
    const feedback = E('div', { role: 'status' });
    let saved = control.checked;
    let feedbackTimer;
    control.addEventListener('change', async () => {
        clearTimeout(feedbackTimer);
        feedback.removeAttribute('style');
        const requested = control.checked;
        control.disabled = true;
        feedback.textContent = _('Saving settings…');
        try {
            const reply = await fs.exec('/opt/clash/bin/asclash-config-save', [action, String(requested)]);
            if (String(reply.stdout || '').trim() !== String(requested)) {
                const code = String(reply.stderr || '').trim();
                const message = code === 'source-busy' ? _('Another source configuration operation is running. Please wait and try again.')
                    : code === 'source-active' ? _('Activate the local configuration before disabling URL downloads.') : errorText;
                throw new Error(message);
            }
            saved = requested;
            const light = view_asclash_utils.isLightTheme();
            feedback.style.cssText = 'margin-top:8px;padding:8px 12px;border-inline-start:4px solid #198754;' +
                'border-radius:4px;background:rgba(25,135,84,.14);color:' + (light ? '#145232' : '#9ee5bb') + ';';
            feedback.textContent = _('Settings saved.');
            afterSave?.(requested, feedback);
            feedbackTimer = setTimeout(() => {
                feedback.textContent = '';
                feedback.removeAttribute('style');
            }, 3000);
        } catch (error) {
            control.checked = saved;
            feedback.removeAttribute('style');
            feedback.textContent = error.message || errorText;
        } finally {
            control.disabled = false;
            control.dispatchEvent(new Event('asclash-settings-summary-change', { bubbles: true }));
        }
    });
    return feedback;
}

function createAdditionalSettings(blockQuic, forceDnsRedirect, useTmpfsRules, showSmartWeights, wanDnsEnabled, wanDnsPort, blockEncryptedDns, sourceState, diagnosticsVisible, profileVisible, fakeIPAssistant, fakeIPCaptureRest, smartGroupNames, encryptedDnsExemptIps = '') {
    const dns = E('div', { class: 'asclash-settings-fields' });
    const settingsContainer = E('div', { class: 'asclash-settings-fields' });

    const cardStyle = 'display:flex;flex-direction:column;gap:4px;box-sizing:border-box;min-width:0;overflow-wrap:anywhere;padding:8px 10px;border:1px solid ' + PANEL_BORDER + ';border-radius:4px;background:' + PANEL_ITEM_BG + ';';
    const cardHeaderStyle = 'display:flex;align-items:center;gap:8px;min-width:0;margin:0;';
    const cardDescStyle = SETTINGS_DESCRIPTION_STYLE + 'color:' + PANEL_MUTED_TEXT + ';';

    const wanDnsCheckbox = E('input', { type: 'checkbox', id: 'wan_dns_enabled' });
    wanDnsCheckbox.checked = !!wanDnsEnabled;

    const wanDnsHelp = E('div', { style: cardDescStyle },
        E('code', '- udp://127.0.0.1:' + (wanDnsPort || '1053')));
    wanDnsHelp.hidden = !wanDnsCheckbox.checked;
    wanDnsCheckbox.addEventListener('change', () => { wanDnsHelp.hidden = !wanDnsCheckbox.checked; });
    const wanDnsRow = E('div', { style: cardStyle }, [
        settingsFaq('wan-dns-faq',
            E('label', { for: 'wan_dns_enabled', style: cardHeaderStyle }, [
                wanDnsCheckbox, E('span', {}, _('DNS via WAN'))
            ]),
            E('div', {}, [
                E('p', {}, _('Shares the DNS listener used by DIRECT devices and exposes it on loopback. To use it in the core, add the following line to the desired DNS resolver list in config.yaml.')),
                E('p', {}, _('The listener sends queries to WAN DNS servers. Adding it alongside other resolvers allows Mihomo to use it according to that resolver list and its DNS policy. Use Test WAN DNS in Diagnostics to check that the listener answers.'))
            ])),
        wanDnsHelp
    ]);

    const blockQuicCheckbox = E('input', {
        'type': 'checkbox',
        'id': 'block_quic'
    });

    const blockQuicLabel = E('label', { for: 'block_quic', style: cardHeaderStyle }, [
        blockQuicCheckbox,
        E('span', {}, _('Block QUIC traffic (UDP port 443)'))
    ]);

    const forceDnsCheckbox = E('input', {
        'type': 'checkbox',
        'id': 'force_dns_redirect'
    });
    const forceDnsRow = E('div', { style: cardStyle }, [
        settingsFaq('force-dns-faq',
            E('label', { for: 'force_dns_redirect', style: cardHeaderStyle }, [
                forceDnsCheckbox,
                E('span', _('Force client DNS through the router (TCP/UDP 53)'))
            ]),
            _('Redirects client DNS from ASClash-processed interfaces to the router resolver (dnsmasq must listen on port 53). Router-originated requests, WAN ingress and excluded interfaces are not intercepted. Selected DHCP devices in bypass mode use the separate DNS listener. New port-53 flows take precedence over later firewall redirects. This redirect applies only to port 53.'))
    ]);
    dns.appendChild(forceDnsRow);
    const encryptedPolicy = E('select', { id: 'block_encrypted_dns', style: 'max-width:100%' }, [
        E('option', { value: 'false' }, _('Disabled')),
        E('option', { value: 'tcp' }, 'DoT (TCP/853)'),
        E('option', { value: 'udp' }, 'DoQ (UDP/853)'),
        E('option', { value: 'true' }, 'DoT + DoQ (TCP/UDP 853)')
    ]);
    encryptedPolicy.value = String(blockEncryptedDns || false);
    const exceptions = E('input', { type: 'text', id: 'encrypted_dns_exempt_ips',
        style: 'width:100%;box-sizing:border-box', placeholder: '192.168.1.10, 192.168.1.20' });
    exceptions.value = encryptedDnsExemptIps;
    const encryptedDetails = E('div', {}, [
        E('p', { role: 'status', class: 'asclash-settings-note' }, _('Blocking port 853 can interrupt Private DNS and VPN connections.')),
        E('label', { for: exceptions.id }, _('Exempt IPv4 addresses (port 853 only)')),
        exceptions,
        E('div', { style: cardDescStyle }, _('Separate addresses with commas. Reserve each IP in DHCP. Proxy rules still apply.'))
    ]);
    const openDns = E('div', { style: cardDescStyle }, _('Port 853 is open to Private DNS and VPN clients.'));
    const syncEncrypted = () => {
        encryptedDetails.hidden = encryptedPolicy.value === 'false';
        openDns.hidden = !encryptedDetails.hidden;
    };
    encryptedPolicy.addEventListener('change', syncEncrypted);
    syncEncrypted();
    dns.appendChild(E('div', { style: cardStyle }, [
        settingsFaq('encrypted-dns-faq',
            E('label', { for: 'block_encrypted_dns', style: cardHeaderStyle }, [
                E('span', {}, _('Encrypted DNS blocking (port 853)'))
            ]),
            E('div', {}, [
                E('p', {}, _('Blocks external IPv4 DoT and DoQ on port 853 for clients on the detected LAN bridge, including its Wi-Fi clients. Devices selected for direct access and the router itself are exempt.')),
                E('p', {}, _('Use with forced DNS to route ordinary DNS to the router. Clients with a strict Private DNS provider may lose DNS access until they change their settings. This option does not block DoH or IPv6.'))
            ])),
        encryptedPolicy, openDns, encryptedDetails
    ]));
    dns.appendChild(wanDnsRow);
    dns.appendChild(E('h3', { class: 'asc-subhead' }, _('Connection control')));
    const quicStatus = E('div', { class: 'asclash-settings-note asclash-settings-policy', role: 'status' });
    dns.appendChild(E('div', { style: cardStyle }, [
        blockQuicLabel,
        E('div', { style: cardDescStyle },
            _('When enabled, blocks QUIC traffic on UDP port 443. This can improve proxy effectiveness for some services like YouTube.')),
        quicStatus
    ]));

    const tmpfsCheckbox = E('input', {
        'type': 'checkbox',
        'id': 'use_tmpfs_rules'
    });

    const tmpfsLabel = E('label', {
        'for': 'use_tmpfs_rules',
        'style': cardStyle
    }, [
        E('span', { 'style': cardHeaderStyle }, [
            tmpfsCheckbox,
            E('span', _('Store rules and proxy providers in RAM (tmpfs)'))
        ]),
        E('span', { 'style': cardDescStyle },
            _('When enabled, rulesets and proxy-providers directories are placed on tmpfs to extend the lifespan of the NAND chip (at the cost of using RAM). Disable to keep them on persistent storage.'))
    ]);

    const storage = E('div', { class: 'asclash-settings-fields' }, tmpfsLabel);

    const smartWeightsCheckbox = E('input', {
        'type': 'checkbox',
        'id': 'show_smart_weights'
    });
    const smartWeightsLabel = E('label', {
        'for': 'show_smart_weights',
        'style': cardStyle
    }, [
        E('span', { 'style': cardHeaderStyle }, [
            smartWeightsCheckbox,
            E('span', _('Show Smart group weights'))
        ]),
        E('span', { 'style': cardDescStyle }, smartGroupNames === null
            ? _('Could not read the configuration to detect Smart groups.')
            : smartGroupNames.length === 0
                ? _('Smart group is disabled in the configuration: no proxy group with type: smart was found.')
                : _('The core must support proxy groups with type: smart. If unsupported, this widget will be hidden on the Status page.'))
    ]);
    smartWeightsCheckbox.checked = showSmartWeights;
    smartWeightsCheckbox.disabled = !smartGroupNames?.length;
    if (!smartWeightsCheckbox.disabled)
        smartWeightsLabel.appendChild(bindInstantPreference(smartWeightsCheckbox, 'smart-weights', _('Could not save Smart group weights visibility.')));
    settingsContainer.appendChild(E('h3', { class:'asc-subhead' }, _('Display')));
    settingsContainer.appendChild(smartWeightsLabel);
    const diagnosticsToggle = E('input', { type: 'checkbox', id: 'show_diagnostics_tab' });
    diagnosticsToggle.checked = diagnosticsVisible !== false;
    diagnosticsToggle.disabled = diagnosticsVisible === null;
    const diagnosticsFeedback = bindInstantPreference(diagnosticsToggle, 'diagnostics-tab',
        _('Could not change the Diagnostics tab visibility.'), (visible, feedback) => {
            updateDiagnosticsMenu(visible);
            if (visible) feedback.append(' ', E('a', { href: L.url('admin', 'services', 'asclash', 'diagnostics') }, _('Open Diagnostics')));
        });
    settingsContainer.appendChild(E('div', { style: cardStyle }, [
        E('label', { for: diagnosticsToggle.id, style: cardHeaderStyle }, [
            diagnosticsToggle, E('span', {}, _('Show the Diagnostics tab'))
        ]),
        E('div', { style: cardDescStyle },
            _('Shows checks for the core, firewall, DNS and device bypass. Applies immediately. The menu updates on the next page load without restarting Clash.')),
        diagnosticsFeedback
    ]));
    settingsContainer.appendChild(E('h3', { class:'asc-subhead' }, _('Subscriptions')));

    setTimeout(() => {
        blockQuicCheckbox.checked = blockQuic;
        forceDnsCheckbox.checked = forceDnsRedirect;
        tmpfsCheckbox.checked = useTmpfsRules;
    }, 0);

    const sourceToggle = E('input', { type: 'checkbox', id: 'config_source_url_enabled' });
    sourceToggle.checked = sourceState?.urlEnabled === true || sourceState?.mode === 'remote';
    sourceToggle.disabled = !sourceState || sourceState.mode === 'remote';
    const sourceFeedback = bindInstantPreference(sourceToggle, 'source-url-enabled',
        _('Could not save the URL download setting.'), (enabled, feedback) => {
            if (enabled) feedback.append(' ', E('a', { href: L.url('admin', 'services', 'asclash', 'config') }, _('Open Configuration')));
        });
    const light = view_asclash_utils.isLightTheme();
    settingsContainer.appendChild(E('div', { style: cardStyle }, [
        E('label', { for: sourceToggle.id, style: cardHeaderStyle }, [
            sourceToggle, E('span', {}, _('Download configuration from a URL'))
        ]),
        E('div', { style: cardDescStyle },
            _('Adds a URL source to the configuration tab. Enable it only if you need to use a remote subscription.')),
        E('div', { style: 'margin-top:5px;padding:8px 10px;border:1px solid rgba(22,132,214,.34);border-inline-start:3px solid #1684d6;border-radius:4px;' +
            (light ? 'background:rgba(22,132,214,.07);' : 'background:rgba(22,132,214,.12);') + SETTINGS_DESCRIPTION_STYLE }, [
            E('p', { style: 'margin:0 0 6px;' }, _('Use a trusted HTTPS subscription only if you intend to use its rules and proxy servers on this router. A downloaded configuration can change DNS, traffic routing and listeners. Review the YAML before activating it.')),
            E('p', { style: 'margin:0;' }, _('Scheduled updates can replace the active URL configuration. Select Manual update to review each download before applying it. To disable downloads, first make the local configuration active.'))
        ]),
        E('div', { style: cardDescStyle }, sourceState?.mode === 'remote'
            ? _('Activate the local configuration before disabling URL downloads.')
            : ''),
        sourceFeedback
    ]));
    const profileToggle = E('input', { type: 'checkbox', id: 'show_subscription_profile' });
    profileToggle.checked = profileVisible;
    const profileFeedback = bindInstantPreference(profileToggle, 'subscription-profile',
        _('Could not save subscription device profile visibility.'));
    settingsContainer.appendChild(E('div', { style: cardStyle }, [
        E('label', { for: profileToggle.id, style: cardHeaderStyle }, [
            profileToggle, E('span', {}, _('Show the subscription device profile'))
        ]),
        E('div', { style: cardDescStyle },
            _('Shows the device profile in Configuration. Hiding it keeps your saved profile and subscription headers. Applies immediately without restarting Clash.')),
        profileFeedback
    ]));
    const assistant = E('input', { type: 'checkbox', id: 'fakeip-assistant' });
    assistant.checked = fakeIPAssistant;
    const captureRest = E('input', { type: 'checkbox', id: 'fakeip-capture-rest' });
    captureRest.checked = fakeIPCaptureRest;
    const saveError = _('Could not save the Fake-IP assistant settings.');
    assistant.setAttribute('aria-controls', 'asclash-fakeip-strategy');
    const strategy = E('div', { id: 'asclash-fakeip-strategy', class: 'asclash-dependent' }, [
        E('label', { for: captureRest.id, style: cardHeaderStyle }, [
            captureRest, E('span', {}, _('Route remaining domains through Mihomo (rule preview)'))
        ]),
        E('div', { style: cardDescStyle },
            _('An add-on for the Fake-IP assistant. It changes the proposed DNS filter only when you preview rule mode in the local editor. This switch does not change the active configuration.')),
        E('details', { class: 'asclash-option-help' }, [
            E('summary', {}, _('How the rule preview works')),
            E('div', { style: cardDescStyle },
                _('The assistant proposes real-ip for eligible DIRECT domains and ends the filter with MATCH,fake-ip instead of MATCH,real-ip. Domains that did not match an earlier filter entry get a Fake-IP. Their connections reach Mihomo, which still chooses the route using rules.')),
            E('div', { style: cardDescStyle },
                _('In Configuration, preview the Fake-IP filter in rule mode, accept the result into the draft, then save the configuration. Restart the core if you change the Fake-IP interception mode.')),
            E('div', { style: cardDescStyle },
                _('This option does not change IPv4 address interception. In selective mode, connections to real IPv4 addresses can still reach Mihomo through CIDR or AND rules, even without a DNS lookup. Manual and GitHub-imported subnets under Traffic that bypasses the core take precedence.'))
        ])
    ]);
    strategy.hidden = !assistant.checked;
    settingsContainer.appendChild(E('h3', { class:'asc-subhead' }, _('Editor assistants')));
    const assistantFeedback = bindInstantPreference(assistant, 'fakeip-assistant', saveError, enabled => { strategy.hidden = !enabled; });
    const strategyFeedback = bindInstantPreference(captureRest, 'fakeip-capture-rest', saveError);
    settingsContainer.appendChild(E('div', { style: cardStyle }, [
        E('label', { for: assistant.id, style: cardHeaderStyle }, [
            assistant, E('span', {}, _('Fake-IP filter assistant'))
        ]),
        E('div', { style: cardDescStyle },
            _('Enables preview of a proposed domain filter for whitelist or rule in the local editor. You can review it before accepting it into the draft. Enabling the assistant does not change the running configuration.')),
        strategy,
        assistantFeedback,
        strategyFeedback
    ]));
    return { dns, storage, preferences: settingsContainer, quicStatus };
}

function updateInterfaceCheckboxes(selector, mode, settings, autoDetectEnabled) {
    const detectedInterface = mode === 'explicit' ? settings.detectedLan : settings.detectedWan;
    const selected = interfacesForMode(mode, settings, autoDetectEnabled);
    const names = new Set(selected);
    selector.querySelectorAll('input[type="checkbox"]').forEach(checkbox => {
        checkbox.checked = names.has(checkbox.value);
        const label = checkbox.nextElementSibling;
        const automatic = autoDetectEnabled && checkbox.value === detectedInterface;
        setAutomaticInterface(checkbox, label, automatic);
    });
    return selected;
}

function renderSettingsBusy(reload = () => window.location.reload()) {
    const light = view_asclash_utils.isLightTheme();
    const accent = light ? '#806017' : '#f1cb70';
    const tint = light ? 'rgba(141,102,20,.07)' : 'rgba(241,203,112,.08)';
    const retry = E('button', { type: 'button', class: 'cbi-button cbi-button-action' }, _('Check again'));
    retry.addEventListener('click', () => {
        retry.disabled = true;
        retry.textContent = _('Checking…');
        reload();
    });

    return E('section', {
        class: 'asclash-operation-wait',
        style: 'margin:16px 0;padding:16px;border:1px solid rgba(127,127,127,.35);border-inline-start:4px solid ' +
            accent + ';border-radius:6px;background:' + tint +
            ';display:flex;flex-wrap:wrap;gap:12px 20px;align-items:center;justify-content:space-between;'
    }, [
        E('div', { role: 'status', style: 'display:flex;align-items:flex-start;gap:12px;flex:1 1 320px;min-width:0;' }, [
            E('span', {
                'aria-hidden': 'true',
                style: 'display:inline-flex;align-items:center;justify-content:center;min-width:32px;height:32px;border-radius:50%;' +
                    'background:' + tint + ';color:' + accent + ';font-size:20px;'
            }, '◷'),
            E('div', { style: 'min-width:0;line-height:1.5;' }, [
                E('h3', { style: 'margin:0 0 4px;font-size:1.05em;color:inherit;' }, _('ASClash is finishing another operation')),
                E('p', { style: 'margin:0;overflow-wrap:anywhere;' },
                    _('Settings are temporarily unavailable. Wait a moment and check again. Opening this page did not change any settings.'))
            ])
        ]),
        retry
    ]);
}

return view.extend({
    load: function() {
        return Promise.all([
            getNetworkInterfaces(),
            loadSettingsForm(),
            L.resolveDefault(fs.exec('/opt/clash/bin/asclash-config-save', ['source', 'status']).then(reply =>
                reply.stdout ? JSON.parse(reply.stdout) : null), null),
            L.resolveDefault(fs.exec('/opt/clash/bin/asclash-config-save', ['diagnostics-tab']).then(reply => {
                const state = String(reply.stdout || '').trim();
                return state === 'true' ? true : state === 'false' ? false : null;
            }), null),
            L.resolveDefault(fs.read('/opt/clash/.luci-smart-weights'), ''),
            L.resolveDefault(fs.read('/opt/clash/.luci-subscription-profile'), ''),
            L.resolveDefault(fs.read('/opt/clash/.luci-fakeip-assistant'), ''),
            L.resolveDefault(fs.read('/opt/clash/.luci-fakeip-capture-rest'), ''),
            L.resolveDefault(fs.read('/opt/clash/config.yaml').then(text => ({
                smartGroupNames: view_asclash_utils.extractSmartGroupNames(text),
                filterMode: view_asclash_utils.detectFakeIpWhitelistMode(text)
            })), null)
        ]);
    },

    render: async function(data) {
        const [interfaces, form, sourceState, diagnosticsVisible, smartWeightsPreference = '', profilePreference = '', fakeIPAssistant = '', fakeIPCaptureRest = '', configInfo = null] = data;
        const smartGroupNames = configInfo?.smartGroupNames ?? null;
        if (form.busy) return renderSettingsBusy();
        if (form.error) return E('div', { class: 'alert-message error', role: 'alert' }, form.error);
        const { settings, settingsRevision } = form;
        const settingsBaseline = { revision: settingsRevision };

        const light = view_asclash_utils.isLightTheme();
        if (!light) {
            PANEL_TEXT = 'inherit';
            PANEL_MUTED_TEXT = '#acbdd3';
            PANEL_INPUT_STYLE = 'color: inherit; border-color: rgba(255,255,255,0.25);';
            PANEL_CARD_BG = 'rgba(255,255,255,0.05)';
            PANEL_ITEM_BG = 'rgba(255,255,255,0.04)';
            PANEL_BORDER = 'rgba(255,255,255,0.15)';
            PANEL_BORDER_ITEM = 'rgba(255,255,255,0.1)';
            PANEL_STATUS_BG = 'rgba(0,102,204,0.08)';
            PANEL_STATUS_GREEN = 'rgba(40,167,69,0.1)';
            PANEL_STATUS_TEXT_GREEN = '#75b798';
        }

        const [lan, wan, currentProxyMode, dhcpDevices] = await Promise.all([
            L.resolveDefault(detectLanBridge(), null),
            L.resolveDefault(detectWanInterface(), null),
            settings.proxyMode || detectCurrentProxyMode(),
            getPermanentDhcpDevices().catch(error => {
                console.warn('Failed to read static DHCP reservations:', error.message || error);
                return null;
            })
        ]);
        let detectedLanBridge = lan || settings.detectedLan;
        let detectedWanInterface = wan || settings.detectedWan;
        settings.detectedLan = detectedLanBridge;
        settings.detectedWan = detectedWanInterface;
        const selectedInterfaces = interfacesForMode(settings.mode, settings,
            settings.mode === 'explicit' ? settings.autoDetectLan : settings.autoDetectWan);
        const modeSelector = createModeSelector(settings.mode);
        const proxyModeSection = createProxyModeSection(currentProxyMode);
        const tunStackSection = createTunStackSection(settings.tunStack || 'system');
        tunStackSection.style.display = ['tun', 'mixed', 'redirect_tun'].includes(currentProxyMode) ? 'block' : 'none';

        const proxyModeSelectForTun = proxyModeSection.querySelector('#proxy-mode-select');

        function updateTunStackVisibility() {
            const mode = proxyModeSelectForTun ? proxyModeSelectForTun.value : 'tproxy';
            tunStackSection.style.display = ['tun', 'mixed', 'redirect_tun'].includes(mode) ? 'block' : 'none';
        }
        if (proxyModeSelectForTun) {
            proxyModeSelectForTun.addEventListener('change', updateTunStackVisibility);
        }

        const autoDetectOptions = createAutoDetectOptions(settings.mode, settings.autoDetectLan, settings.autoDetectWan);
        const interfaceSelector = createInterfaceSelector(interfaces, selectedInterfaces, settings);
        autoDetectOptions.addEventListener('change', event => {
            const lan = event.target.id === 'auto_detect_lan';
            const name = lan ? settings.detectedLan : settings.detectedWan;
            if (!name) return;
            const box = document.getElementById('iface_' + name);
            if (!box || !interfaceSelector.contains(box)) return;
            box.checked = event.target.checked;
            setAutomaticInterface(box, box.nextElementSibling, event.target.checked);
        });
        const additionalSettings = createAdditionalSettings(
            settings.blockQuic,
            settings.forceDnsRedirect,
            settings.useTmpfsRules,
            smartWeightsPreference.trim() ? smartWeightsPreference.trim() === 'true' : settings.showSmartWeights,
            settings.wanDnsEnabled,
            settings.wanDnsPort,
            settings.blockEncryptedDns,
            sourceState,
            diagnosticsVisible,
            profilePreference.trim() !== 'false',
            fakeIPAssistant.trim() === 'true',
            fakeIPCaptureRest.trim() === 'true',
            smartGroupNames,
            settings.encryptedDnsExemptIps
        );
        const directSubnetsSection = createDirectSubnetsSection(settings.directSubnets, settings.directSubnetsUrl, settingsBaseline);
        const directSourcePortsSection = createDirectSourcePortsSection(settings.directSourcePorts);
        const deviceDirectSection = createDeviceDirectSection(
            dhcpDevices ?? [],
            settings.deviceBypassIPs || [],
            dhcpDevices !== null
        );
        const modeRadios = modeSelector.querySelectorAll('input[name="interface_mode"]');
        modeRadios.forEach(radio => {
            radio.addEventListener('change', function() {
                const newMode = this.value;
                const lanContainer = document.getElementById('auto-detect-lan-container');
                const wanContainer = document.getElementById('auto-detect-wan-container');

                if (newMode === 'explicit') {
                    lanContainer.style.display = 'block';
                    wanContainer.style.display = 'none';

                    const title = interfaceSelector.querySelector('h3');
                    title.textContent = _('Select interfaces to process');
                } else {
                    lanContainer.style.display = 'none';
                    wanContainer.style.display = 'block';

                    const title = interfaceSelector.querySelector('h3');
                    title.textContent = _('Select interfaces to exclude');
                }

                const autoLan = autoDetectOptions.querySelector('#auto_detect_lan').checked;
                const autoWan = autoDetectOptions.querySelector('#auto_detect_wan').checked;
                const selected = updateInterfaceCheckboxes(interfaceSelector, newMode, settings, newMode === 'explicit' ? autoLan : autoWan);
                updateCurrentStatus(newMode, autoLan, autoWan, selected, detectedLanBridge, detectedWanInterface);
            });
        });

        let activeQuic = null;
        const recordActiveQuic = active => {
            activeQuic = active;
            renderQuicPolicyStatus(additionalSettings.quicStatus, settings.blockQuic, activeQuic);
        };
        let restartPending = await quicPolicyNeedsRestart(settings.blockQuic, recordActiveQuic);
        const saveAlert = view_asclash_utils.createInlineAlert(light);
        const serviceAlert = view_asclash_utils.createInlineAlert(light);
        const showSaveError = message => saveAlert.show(message, 'error');
        function showSaveFeedback(message) {
            saveAlert.show(restartPending ? _('Settings saved. Restart the Clash service to apply changes.') : message,
                restartPending ? 'warning' : 'success');
        }
        if (restartPending) showSaveFeedback('');
        const saveButton = E('button', {
            'class': 'btn asclash-settings-action-button',
            'click': async function() {
                if (saveButton.disabled || restartButton.disabled) return;
                saveButton.disabled = true;
                restartButton.disabled = true;
                saveButton.textContent = _('Saving settings…');
                saveAlert.show(_('Saving settings…'));
                serviceAlert.show('');
                try {
                    const mode = modeSelector.querySelector('input[name="interface_mode"]:checked').value;
                    const proxyModeSelect = document.getElementById('proxy-mode-select');
                    const savedProxyMode = proxyModeSelect ? proxyModeSelect.value : 'tproxy';
                    const tunStackSelect = document.getElementById('tun-stack-select');
                    const savedTunStack = tunStackSelect ? tunStackSelect.value : 'system';
                    const autoDetectLan = autoDetectOptions.querySelector('#auto_detect_lan').checked;
                    const autoDetectWan = autoDetectOptions.querySelector('#auto_detect_wan').checked;
                    const { dns, storage } = additionalSettings;
                    const blockQuic = dns.querySelector('#block_quic').checked;
                    const forceDnsRedirect = dns.querySelector('#force_dns_redirect').checked;
                    const useTmpfsRules = storage.querySelector('#use_tmpfs_rules')?.checked ?? true;
                    const wanDnsEnabled = dns.querySelector('#wan_dns_enabled').checked;
                    const blockEncryptedDns = dns.querySelector('#block_encrypted_dns').value;
                    const settingsRevision = settingsBaseline.revision;
                    const selected = Array.from(interfaceSelector.querySelectorAll('input[type="checkbox"]:checked'), checkbox => checkbox.value);
                    const selectedDirectDevices = deviceDirectSection.getSelectedDevices();

                    if (directSubnetsSection.url.disabled || directSubnetsSection.url.value.trim()) {
                        showSaveError(directSubnetsSection.url.disabled
                            ? _('Wait for the GitHub list operation to finish.')
                            : _('Add the GitHub link or clear the field before saving.'));
                        revealSettingsField(directSubnetsSection.url);
                        return;
                    }
                    const subnetsInput = directSubnetsSection.input;
                    const directSubnetsUrl = directSubnetsSection.requestedUrl();
                    const directSources = directSubnetsUrl.split(/\s+/).filter(Boolean);
                    if (directSources.length > 4 || !directSources.every(view_asclash_utils.githubSubnetListKey)) {
                        showSaveError(_('Enter a public GitHub file URL.'));
                        revealSettingsField(directSubnetsSection.url);
                        return;
                    }
                    const directSourcePorts = directSourcePortsSection.getPorts();
                    if (directSourcePorts === null) {
                        showSaveError(_('Enter source ports from 1 to 65535.'));
                        revealSettingsField(directSourcePortsSection.input);
                        return;
                    }
                    const directSubnets = directSubnetsSection.getSubnets();
                    if (directSubnets === null || directSubnets.some(entry => !isValidDirectSubnet(entry))) {
                        showSaveError(_('Enter valid IPv4 subnets with prefix lengths from 1 to 32.'));
                        revealSettingsField(subnetsInput);
                        return;
                    }

                    page.querySelectorAll('[data-category]').forEach(group => { group.inert = true; });
                    let managedDirectIPs = null;
                    if (Array.isArray(selectedDirectDevices)) {
                        try {
                            const currentReservations = await getPermanentDhcpDevices();
                            const currentByIP = new Map(currentReservations.map(device => [device.ip, device]));
                            const reservationChanged = selectedDirectDevices.some(device => {
                                const current = currentByIP.get(device.ip);
                                if (!current) return true;
                                const originalMacs = device.macs.slice().sort().join(',');
                                const currentMacs = current.macs.slice().sort().join(',');
                                return originalMacs !== currentMacs;
                            });
                            if (reservationChanged) {
                                showSaveError(_('DHCP reservations changed while this page was open. Reload the page and select the device again.'));
                                return;
                            }
                            managedDirectIPs = selectedDirectDevices.map(device => device.ip);
                        } catch (e) {
                            showSaveError(_('Could not re-check DHCP reservations; settings were not saved.'));
                            return;
                        }
                    }

                    const success = await saveSettings(
                        mode,
                        savedProxyMode,
                        savedTunStack,
                        autoDetectLan,
                        autoDetectWan,
                        blockQuic,
                        forceDnsRedirect,
                        useTmpfsRules,
                        selected,
                        settings.enableHwid,
                        settings.hwidUserAgent,
                        settings.hwidDeviceOS,
                        managedDirectIPs,
                        wanDnsEnabled,
                        blockEncryptedDns,
                        directSubnets.join(','),
                        directSubnetsUrl,
                        settingsRevision,
                        directSourcePorts,
                        showSaveError,
                        dns.querySelector('#encrypted_dns_exempt_ips').value
                    );

                    if (success) {
                        if (success.settingsRevision) settingsBaseline.revision = success.settingsRevision;
                        Object.assign(settings, success.interfaceSettings);
                        if (success.interfaceSettings) {
                            detectedLanBridge = settings.detectedLan;
                            detectedWanInterface = settings.detectedWan;
                            updateInterfaceCheckboxes(interfaceSelector, mode, settings,
                                mode === 'explicit' ? autoDetectLan : autoDetectWan);
                        }
                        settings.blockQuic = blockQuic;
                        renderQuicPolicyStatus(additionalSettings.quicStatus, settings.blockQuic, activeQuic);
                        restartPending ||= success.needsRestart;
                        showSaveFeedback(success.changed ? _('Settings saved.') : _('No settings or configuration changes to save.'));
                        directSubnetsSection.saved(directSubnetsUrl);
                        rememberSaved();
                        directSubnetsSection.input.dispatchEvent(new Event('asclash-settings-summary-change', { bubbles: true }));
                        if (modeSelector.querySelector('input[name="interface_mode"]:checked').value === mode)
                            updateCurrentStatus(mode, autoDetectLan, autoDetectWan, selected, detectedLanBridge, detectedWanInterface);
                    }
                } catch (e) {
                    showSaveError(_('Failed to save settings: %s').format(e.message));
                } finally {
                    saveButton.disabled = false;
                    restartButton.disabled = false;
                    page.querySelectorAll('[data-category]').forEach(group => { group.inert = false; });
                    updateDraft();
                    saveButton.textContent = _('Save Settings');
                }
            }
        }, _('Save Settings'));

        const clearButton = E('button', {
            'data-action': 'clear',
            'type': 'button',
            'class': 'btn',
            'style': 'max-width:100%;white-space:normal;',
            'click': function() {
                const checkboxes = interfaceSelector.querySelectorAll('input[type="checkbox"]:checked');
                checkboxes.forEach(cb => {
                    if (!cb.disabled && !cb.parentElement.hidden) cb.checked = false;
                });
                interfaceSelector.dispatchEvent(new Event('asclash-settings-summary-change', { bubbles: true }));
            }
        }, _('Clear All Interfaces'));
        interfaceSelector.appendChild(E('div', { class: 'asclash-settings-actions', style: 'margin-top:8px;' }, clearButton));

        const restartButton = E('button', {
            'data-action': 'restart',
            'class': 'btn asclash-settings-action-button',
            'click': async function() {
                if (restartButton.disabled || saveButton.disabled) return;
                restartButton.disabled = true;
                saveButton.disabled = true;
                try {
                    const running = await view_asclash_utils.runClashServiceAction('restart', serviceAlert.show);
                    if (running !== true) return;
                    if (await quicPolicyNeedsRestart(settings.blockQuic, recordActiveQuic)) {
                        restartPending = true;
                        showSaveFeedback('');
                        return;
                    }
                    if (restartPending) {
                        restartPending = false;
                        showSaveFeedback('');
                    }

                    try {
                        detectedLanBridge = await detectLanBridge();
                        detectedWanInterface = await detectWanInterface();
                    } catch (e) {
                        console.error(_('Failed to re-detect interfaces:'), e);
                    }

                    const currentMode = modeSelector.querySelector('input[name="interface_mode"]:checked').value;
                    const currentAutoDetectLan = autoDetectOptions.querySelector('#auto_detect_lan').checked;
                    const currentAutoDetectWan = autoDetectOptions.querySelector('#auto_detect_wan').checked;
                    const selected = Array.from(interfaceSelector.querySelectorAll('input[type="checkbox"]:checked'), checkbox => checkbox.value);
                    updateCurrentStatus(currentMode, currentAutoDetectLan, currentAutoDetectWan, selected, detectedLanBridge, detectedWanInterface);
                } catch (e) {
                    serviceAlert.show(_('Failed to restart Clash service: %s').format(e.message), 'error');
                } finally {
                    restartButton.disabled = false;
                    saveButton.disabled = false;
                    updateDraft();
                }
            }
        }, _('Restart Service'));

        const buttonContainer = E('div', { class: 'asclash-settings-fields' }, [
            E('p', { class: 'asclash-settings-explanation' },
                _('Save network settings before restarting. The alerts show when a restart is needed.')),
            E('div', { class: 'asclash-settings-actions' }, [saveButton, restartButton]),
            saveAlert.element, serviceAlert.element
        ]);

        function updateCurrentStatus(mode, autoDetectLan, autoDetectWan, manualInterfaces, detectedLan, detectedWan) {
            const statusElement = document.getElementById('current-status');
            const lanDetectionInfo = document.getElementById('lan-detection-info');
            const wanDetectionInfo = document.getElementById('wan-detection-info');

            if (statusElement) {
                let statusLines = [];

                if (mode === 'explicit') {
                    statusLines.push(_('Mode: Explicit (process only selected)'));

                    if (autoDetectLan && detectedLan) {
                        statusLines.push(_('Auto-detected LAN: %s ✓').format(detectedLan));
                    }

                    const manualOnly = manualInterfaces.filter(iface => !autoDetectLan || iface !== detectedLan);
                    if (manualOnly.length > 0) {
                        statusLines.push(_('Manual selection: %s').format(manualOnly.join(', ')));
                    }

                    if (!autoDetectLan && manualInterfaces.length === 0) {
                        statusLines.push(_('No interfaces configured'));
                    }
                } else {
                    statusLines.push(_('Mode: Exclude (process all except selected)'));

                    if (autoDetectWan && detectedWan) {
                        statusLines.push(_('Auto-detected WAN: %s ✓').format(detectedWan));
                    }

                    const manualOnly = manualInterfaces.filter(iface => !autoDetectWan || iface !== detectedWan);
                    if (manualOnly.length > 0) {
                        statusLines.push(_('Manual exclusions: %s').format(manualOnly.join(', ')));
                    }
                    if (!autoDetectWan && manualInterfaces.length === 0) {
                        statusLines.push(_('No exclusions configured'));
                    }
                }

                statusElement.replaceChildren(...statusLines.map(line => E('span', {}, line)));
            }

            if (lanDetectionInfo)
                lanDetectionInfo.textContent = (detectedLan
                    ? _('Available LAN bridge: %s').format(detectedLan) : _('No LAN bridge detected'));
            if (wanDetectionInfo)
                wanDetectionInfo.textContent = (detectedWan
                    ? _('Available WAN interface: %s').format(detectedWan) : _('No WAN interface detected'));
        }

        const statusSection = E('div', { class: 'asclash-iface-summary' },
            E('span', { id: 'current-status' }));

        function refreshInterfaceSummary() {
            interfaceSelector.querySelector('.asclash-iface-search')?.dispatchEvent(new Event('input'));
            updateCurrentStatus(modeSelector.querySelector('input:checked').value,
                autoDetectOptions.querySelector('#auto_detect_lan').checked,
                autoDetectOptions.querySelector('#auto_detect_wan').checked,
                Array.from(interfaceSelector.querySelectorAll('input:checked'), box => box.value),
                detectedLanBridge, detectedWanInterface);
        }
        setTimeout(refreshInterfaceSummary, 0);

        proxyModeSection.appendChild(tunStackSection);
        const interfaceSection = E('section', { class: 'cbi-section asclash-ifaces', style: settingsCardStyle() }, [
            settingsFaq('interfaces-faq',
                E('h3', { style: SETTINGS_HEADING_STYLE + 'margin:0;' }, [settingsIcon('interfaces'), _('Interfaces')]),
                E('div', {}, [
                    E('p', {}, _('In Exclude mode, ASClash processes eligible interfaces except the selected ones. Enable automatic WAN detection if the uplink name can change.')),
                    E('p', {}, _('In Explicit mode, ASClash processes only the selected interfaces. Automatic LAN detection adds the detected bridge. Select guest networks separately if they also need proxy processing.'))
                ])),
            statusSection,
            settingsDisclosure(_('Interface Processing Mode'), [modeSelector, autoDetectOptions, interfaceSelector], SETTINGS_LABEL_STYLE)
        ]);
        interfaceSection.addEventListener('change', refreshInterfaceSummary);
        interfaceSection.addEventListener('asclash-settings-summary-change', refreshInterfaceSummary);
        const offloadPanel = createFlowOffloadControls(configInfo?.filterMode);
        const style = E('style', {}, view_asclash_utils.viewStyles('.asclash-settings-page', '.asclash-settings-group', light) + `
                .asclash-subnet-source-rows { display:grid;gap:6px;min-width:0; }
                .asclash-subnet-source-rows:empty { display:none; }
                .asclash-settings-page input, .asclash-settings-page select,
                .asclash-settings-page button { box-sizing:border-box;max-width:100%; }
                .asclash-settings-page input:is([type=checkbox],[type=radio]) { width:auto;flex:none; }
                .asclash-settings-page label input[type=checkbox] { margin-inline-end:4px; }
                .asclash-settings-page button { white-space:normal;overflow-wrap:anywhere; }
                .asclash-settings-page [hidden] { display:none !important; }
                .asclash-settings-page {
                    --as-card:var(--asc-surface);
                    --as-text:var(--asc-text);
                    --as-muted:var(--asc-muted);
                    --as-line:var(--asc-border);
                    --as-bg:var(--asc-bg);
                    --as-accent:var(--asc-accent);
                    --as-green:var(--asc-ok);
                    min-width:0;overflow-wrap:anywhere;container:as-settings / inline-size;
                    color:var(--as-text);font:var(--asc-body);
                }
                .asclash-settings-page :is(button,select,input,summary) {
                    scroll-margin-block:calc(var(--as-top,0px) + var(--as-nav,64px) + 12px) calc(var(--as-bottom,80px) + 12px);
                }
                .asclash-settings-page :focus-visible { outline:2px solid var(--as-accent);outline-offset:2px; }
                .asclash-settings-page :is(.asclash-settings-route-node,.asclash-settings-nav,h3) svg {
                    width:17px;height:17px;flex:none;fill:none;stroke:currentColor;
                    stroke-linecap:round;stroke-linejoin:round;stroke-width:1.8;
                }
                .asclash-settings-nav,.asclash-settings-modes {
                    display:flex;align-items:stretch;gap:4px;padding:5px;border-radius:10px;
                    background:var(--as-bg);margin-block:7px;
                }
                .asclash-settings-nav {
                    position:sticky;top:var(--as-top,0px);z-index:5;
                    border:0;box-shadow:none;border-radius:7px;
                }
                .asclash-settings-page :is(.asclash-settings-nav,.asclash-settings-modes) button {
                    flex:1 1 auto;min-width:0;min-height:36px;padding:6px 5px;display:flex;align-items:center;
                    justify-content:center;gap:8px;color:var(--as-muted);background:transparent;
                    font:var(--asc-control);font-weight:600;border:1px solid transparent;border-radius:9px;cursor:pointer;
                }
                .asclash-settings-page :is(.asclash-settings-nav,.asclash-settings-modes) button:is([aria-current],[aria-pressed=true],:hover) {
                    color:var(--as-accent);background:var(--as-card);border-color:var(--as-line);box-shadow:0 2px 4px #132c4a08;
                }
                .asc-settings-layout { display:contents; }
                .asclash-settings-page :is(.asclash-settings-nav,.asclash-settings-modes) button:is([aria-current],[aria-pressed=true]) {
                    background:var(--as-card);color:var(--as-accent);border-color:var(--as-line);
                    font-weight:600;box-shadow:0 1px 3px #132c4a10;
                }
                .asclash-settings-page [data-category=preferences] .asclash-settings-note {
                    border-inline-start:3px solid var(--as-accent);padding:8px 12px;background:var(--asc-selected);
                    color:var(--as-text);
                }
                @container as-settings (min-width:940px) {
                    .asclash-settings-page .asclash-settings-nav button { flex:none;padding-inline:16px; }
                }
                .asclash-settings-page .asclash-settings-nav {
                    background:var(--as-card);border-bottom:1px solid var(--as-line);border-radius:0;
                }
                .asclash-settings-page .asclash-settings-nav button[aria-current] {
                    color:var(--as-accent);background:var(--asc-selected);border-color:transparent;
                    border-radius:5px;box-shadow:inset 0 -2px var(--as-accent);
                }
                .asclash-settings-page .asclash-settings-modes button[aria-pressed=true] {
                    background:var(--asc-selected);border-color:var(--as-accent);
                }
                .asclash-settings-page .asc-settings-description { margin:0 0 12px;color:var(--as-muted); }
                .asclash-settings-page h3 svg { margin-inline-end:8px;vertical-align:middle;color:var(--as-accent); }
                .asclash-settings-page #current-status {
                    display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,235px),1fr));gap:6px 18px;
                }
                .asclash-settings-page .asclash-settings-group {
                    padding:0;
                    scroll-margin-top:calc(var(--as-top,0px) + var(--as-nav,64px) + 10px);
                }
                .asclash-settings-page .asclash-settings-group[hidden] { display:none!important; }
                .asclash-settings-page .asclash-settings-group-title {
                    margin:12px 0 10px;padding:7px 11px;border:0;color:var(--asc-heading-ink);
                    background:var(--asc-band);border-inline-start:var(--asc-edge);border-radius:2px;
                    font:var(--asc-heading);text-align:start;letter-spacing:normal;text-transform:none;
                }
                .asclash-bypass-chip { padding-inline-start:10px; }
                .asclash-bypass-chip code { padding:0;background:none;border:0;color:inherit;font:var(--asc-caption-size)/1.4 ui-monospace,monospace; }
                .asclash-settings-page .asclash-bypass-chip button.btn {
                    flex:none;display:grid;place-items:center;width:28px;min-height:28px;margin:0;padding:0;
                    border:0;box-shadow:none;font:16px/1 system-ui;
                }
                .asclash-settings-group-content { display:grid;min-width:0;padding:0 0 4px; }

                .asclash-settings-group-content > :is(section,.cbi-section,.asclash-settings-subsection),
                .asclash-settings-group-content .asclash-settings-fields > :is(div,label),
                .asclash-settings-group-content .asclash-settings-disclosure {
                    min-width:0;margin:0!important;padding:8px 0!important;border:0!important;
                    border-top:1px solid var(--as-line)!important;border-radius:0!important;
                    background:transparent!important;box-shadow:none!important;
                }
                .asclash-settings-group-content > :is(section,.cbi-section,.asclash-settings-subsection):first-child {
                    border-top:0!important;
                }
                .asclash-settings-group-content > :is(section,.cbi-section,.asclash-settings-subsection) + :is(section,.cbi-section,.asclash-settings-subsection) {
                    border-image:var(--asc-rule) 1!important;
                }
                .asclash-settings-page .asclash-settings-fields { display:grid;gap:0;min-width:0; }
                .asclash-settings-page .asclash-settings-fields label:has(input[type=checkbox]) > span:has(input),
                .asclash-settings-page .asclash-settings-fields label:has(> input[type=checkbox]) {
                    font:var(--asc-label);color:var(--asc-text);cursor:pointer;min-height:36px;
                }
                .asclash-settings-page .asclash-settings-group-content h4:not(.asclash-iface-group h4) {
                    font:var(--asc-label);color:var(--asc-text);letter-spacing:normal;text-transform:none;
                }
                .asclash-settings-page .asclash-dependent {
                    margin:6px 0 0 12px;padding:5px 10px 8px;border-inline-start:2px solid var(--asc-accent);
                    border-radius:0 8px 8px 0;background:color-mix(in srgb,var(--asc-accent) 7%,transparent);
                }
                .asclash-settings-page .asclash-option-help > summary {
                    cursor:pointer;color:var(--asc-accent);font:var(--asc-label);padding:5px 0;
                }
                .asclash-option-help > div + div { margin-top:6px; }
                @container (max-width:800px) {
                    .asclash-settings-page .asclash-dependent { margin-inline-start:4px; }
                    .asclash-settings-page .asclash-settings-fields label:has(input[type=checkbox]) > span:has(input),
                    .asclash-settings-page .asclash-settings-fields label:has(> input[type=checkbox]) { min-height:44px; }
                    .asclash-settings-page .asclash-option-help > summary { padding:12px 0; }
                }
                .asclash-settings-page .asclash-settings-fields input[type=checkbox]:not([id^="iface_"]) { order:2;margin:0 0 0 auto; }
                .asclash-settings-page input:disabled { opacity:.55;cursor:default; }
                .asclash-settings-page .asclash-subnet-source-rows .btn { width:34px!important;min-height:34px!important; }
                .asclash-settings-page :is(select,input[type=text],input[type=url]) {
                    min-height:36px;font:var(--asc-control);border:1px solid var(--as-line);background:var(--as-card);color:var(--as-text);border-radius:8px;
                }
                .asclash-settings-page .cbi-section-descr { font-size:var(--asc-caption-size);color:var(--as-muted); }
                .asclash-settings-page .asclash-settings-explanation,#asclash-settings-apply > h2 {
                    position:absolute;clip-path:inset(50%);width:1px;height:1px;overflow:hidden;margin:0;padding:0;
                }
                .asclash-settings-interface-options {
                    display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:4px;
                    margin:8px 0 6px;padding:4px;background:var(--as-bg);border-radius:10px;
                }
                .asclash-settings-interface-options label {
                    min-height:34px;display:flex;align-items:center;justify-content:center;gap:6px;
                    margin:0;cursor:pointer;font:var(--asc-control);font-weight:600;border-radius:9px;
                }
                .asclash-settings-interface-options label:has(:checked) {
                    background:var(--as-card);color:var(--as-accent);box-shadow:0 1px 4px #132c4a14;
                }
                .asclash-iface-summary { margin:4px 0 8px;overflow-wrap:anywhere; }
                .asclash-settings-interface-options label { position:relative;text-align:center;min-width:0;padding:3px;box-sizing:border-box; }
                .asclash-settings-interface-options input,
                .asclash-iface-tile input[type=checkbox] {
                    position:absolute;inset:0;width:100%;height:100%;margin:0;opacity:0;cursor:pointer;z-index:1;
                }
                .asclash-settings-interface-options label:has(:focus-visible),
                .asclash-iface-tile input:focus-visible + label { outline:2px solid var(--as-accent);outline-offset:2px; }
                .asclash-settings-page #asclash-settings-interface-info { font-size:var(--asc-caption-size);color:var(--as-muted); }
                .asclash-settings-page .asclash-detection {
                    display:flex;align-items:center;flex-wrap:wrap;gap:5px 10px;min-height:36px;
                    cursor:pointer;font-weight:600;margin:0;
                }
                #auto-detect-container .asclash-detection input.asclash-switch { order:2;margin:0 0 0 auto; }
                .asclash-detection-info { font-size:var(--asc-caption-size);color:var(--as-muted);font-weight:500; }
                .asclash-detection:has(:checked) .asclash-detection-info { color:var(--as-green); }
                .asclash-settings-page .asclash-iface-filter { justify-content:flex-start;margin-bottom:8px; }
                .asclash-settings-page input.asclash-iface-search {
                    flex:1 1 220px;min-width:0;max-width:360px;padding:6px 10px;min-height:36px;border-radius:8px;
                    border:1px solid var(--as-line);background:var(--as-bg);color:var(--as-text);font:inherit;
                }
                .asclash-iface-groups { display:grid;gap:8px;min-width:0; }
                .asclash-iface-group {
                    min-width:0;display:grid;grid-template-columns:minmax(145px,17%) minmax(0,1fr);gap:10px;
                    padding:7px 10px;border-radius:10px;background:var(--as-bg);
                }
                .asclash-iface-group h4 {
                    font:var(--asc-label);color:var(--as-text);margin:0;
                    padding:7px 8px 0 0;border-inline-end:1px solid var(--as-line);
                }
                .asclash-iface-grid {
                    display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,124px),1fr));
                    gap:6px;min-width:0;
                }
                #interface-selector > .asclash-settings-actions:not(.asclash-iface-filter) { justify-content:center; }
                .asclash-iface-tile { position:relative;display:flex;min-width:0;max-width:100%; }
                .asclash-settings-page .asclash-iface-tile label, .asclash-settings-page .asclash-bypass-chip {
                    display:inline-flex;align-items:center;box-sizing:border-box;max-width:100%;min-width:0;
                    min-height:36px;border-radius:8px;gap:6px;background:var(--as-bg);color:var(--as-text);
                    font:var(--asc-control);overflow-wrap:anywhere;margin:0;
                }
                .asclash-settings-page .asclash-iface-tile label {
                    width:100%;justify-content:center;text-align:center;padding:5px 7px;cursor:pointer;
                    background:var(--as-card);
                }
                .asclash-iface-check { display:none;font-weight:700; }
                .asclash-iface-tile input:checked + label .asclash-iface-check { display:inline; }
                .asclash-settings-page .asclash-iface-tile input:checked + label,
                .asclash-settings-page .asclash-bypass-chip { background:${light ? '#e9f1ff' : '#223955'};color:var(--as-accent); }
                .asclash-settings-page .asclash-iface-tile input:disabled + label {
                    background:${light ? '#dcf6ec' : '#163f3c'};color:var(--as-green);cursor:default;
                }
                .asclash-iface-tile input:disabled { cursor:default; }
                .asclash-iface-tile:hover input:enabled + label { box-shadow:inset 0 0 0 1px var(--as-accent); }
                .asclash-iface-tile .auto-indicator {
                    flex:none;padding:2px 5px;border-radius:5px;background:rgba(13,180,131,.15);
                    font-size:var(--asc-caption-size);line-height:1.25;font-weight:700;
                }
                .asc-device-count { flex-basis:100%;font:var(--asc-label); }
                .asclash-settings-nav .asc-short-label { display:none; }
                .asclash-device-chip { max-width:100%;overflow-wrap:anywhere; }
                .asclash-device-chip > span { display:grid;min-width:0;padding-block:4px; }
                .asclash-device-chip small { color:var(--as-muted);font-size:var(--asc-caption-size); }
                @container as-settings (max-width:800px) {
                    .asclash-settings-interface-options label { min-height:44px; }
                    .asclash-settings-page input.asclash-iface-search { min-height:44px;font-size:16px; }
                    .asclash-iface-group { grid-template-columns:minmax(0,1fr);gap:7px;padding:8px; }
                    .asclash-iface-group h4 { padding:0;border-inline-end:0; }
                    .asclash-iface-grid { grid-template-columns:repeat(auto-fill,minmax(min(100%,118px),1fr)); }
                    .asclash-settings-page .asclash-iface-tile label { min-height:44px; }
                    .asclash-detection-info { order:3;flex-basis:100%; }
                    .asclash-detection > span:first-child { flex:1; }
                }
                .asclash-settings-page #current-status { color:var(--as-muted);font-size:var(--asc-caption-size); }
                #asclash-settings-interception :is(#auto-detect-container,#interface-selector) {
                    padding:0;margin:10px 0 0;background:none;border:0;box-shadow:none;
                }
                .asclash-settings-page .asc-fold > div { padding:10px 12px; }
                .asclash-settings-page .asc-fold svg { width:18px;height:18px;color:var(--asc-accent); }
                .asclash-settings-page .asc-count { font:var(--asc-control);color:var(--asc-accent); }
                .asclash-settings-page .asclash-bypass-chip:has([data-default=false]) { color:var(--asc-ok);background:var(--asc-surface); }
                .asclash-settings-page .asc-compatibility[data-tone=warning] { border-color:var(--asc-warn);color:var(--asc-warn); }
                .asclash-settings-page[data-section=preferences] #asclash-settings-apply:has([data-idle=true]) { position:static; }
                .asclash-settings-page[data-section=preferences] #asclash-settings-apply:has([data-idle=true]) .btn { flex:none;background:transparent;color:var(--asc-muted); }
                .asclash-settings-page .asclash-settings-route { max-width:740px;margin-inline:auto; }
                .asclash-settings-saved-mode { color:var(--as-muted);font-size:var(--asc-caption-size); }
                .asclash-settings-route {
                    display:flex;justify-content:center;align-items:center;gap:10px;padding:11px;
                    border-block:1px solid var(--as-line);
                }
                .asclash-settings-route-node { display:grid;justify-items:center;gap:4px;font-size:var(--asc-caption-size);font-weight:600; }
                .asclash-settings-route-node svg { color:var(--as-accent); }
                .asclash-settings-route > div { width:60%;display:grid;gap:12px;font:600 13px/1.35 monospace;color:var(--as-accent); }
                .asclash-settings-route > div span { display:flex;align-items:center;gap:8px; }
                .asclash-settings-route > div span:last-child { color:var(--as-green); }
                .asclash-settings-route > div span::before,.asclash-settings-route > div span::after { content:'';flex:1;height:1px;background:currentColor;opacity:.6; }
                .asclash-settings-page #proxy-mode-hint { color:var(--as-muted)!important;padding:4px 0!important;border:none!important;background:none!important; }
                #asclash-settings-apply {
                    position:sticky;bottom:0;z-index:6;box-shadow:none;border-top:1px solid var(--as-line);
                    padding:6px 12px calc(6px + env(safe-area-inset-bottom,0px));border-radius:0;
                    max-height:40vh;overflow:auto;
                }
                .asclash-settings-actions,.asclash-settings-policy { display:flex;align-items:center;flex-wrap:wrap;gap:6px 10px;min-width:0; }
                .asclash-settings-actions { justify-content:flex-end; }
                #asclash-settings-apply .asclash-settings-actions { justify-content:center; }
                @container as-settings (min-width:801px) {
                    #asclash-settings-apply .asclash-settings-actions {
                        display:flex;justify-content:flex-end;
                    }
                }
                .asclash-settings-page .asc-find { box-sizing:border-box;width:100%;padding:6px 10px;margin:0 0 7px;min-height:34px;color:var(--as-text);background:var(--as-card);border:1px solid var(--as-line);border-radius:8px; }
                .asc-settings-heading { display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-bottom:14px; }
                .asc-settings-heading h2 { font:var(--asc-title);color:inherit;border:0;margin:0;padding:0;background:none; }
                .asc-settings-heading .asc-find { flex:1 1 220px;max-width:24rem;min-width:0;margin:0; }
                .asc-results,.asc-review { max-height:28dvh;overflow:auto;margin-bottom:6px; }
                .asc-results .btn { display:block;width:100%;text-align:start; }
                .asc-found { outline:2px solid var(--as-accent);outline-offset:2px; }
                .asc-review > div { display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:5px 0;border-bottom:1px solid var(--as-line); }
                .asc-review > div span { flex:1 1 110px;overflow-wrap:anywhere; }
                .asclash-iface-filter .btn[aria-pressed=true] { color:white;background:var(--asc-primary); }
                @container as-settings (max-width:800px) {
                    .asclash-settings-page .asc-find { min-height:44px;font-size:16px; }
                }
                .asclash-settings-draft { background:none;border:0;padding:3px;cursor:pointer;margin-right:auto;color:var(--as-muted);font-size:var(--asc-caption-size); }
                .asclash-settings-draft[data-dirty=true] { color:${light ? '#965500' : '#ffc16a'}; }
                .asclash-settings-page .asclash-settings-action-button {
                    border:1px solid var(--as-line);background:var(--as-card);color:var(--as-text);padding:5px 10px;
                }
                .asclash-settings-page .asclash-settings-action-button:first-of-type {
                    color:white;background:var(--asc-primary);border-color:transparent;text-shadow:none;
                }

                @container as-settings (max-width:800px) {
                    .asclash-settings-page .asclash-bypass-chip button.btn { width:36px;min-height:36px; }
                    .asclash-settings-draft { flex-basis:100%;text-align:center; }
                    .asclash-settings-nav .asc-wide-label { display:none; }
                    .asclash-settings-nav .asc-short-label { display:inline; }
                    .asclash-settings-page .asclash-subnet-source-rows .btn { width:44px!important;min-height:44px!important; }
                    .asclash-settings-page .asclash-bypass-chip button.btn { width:44px;min-height:44px; }
                    .asclash-settings-page .asclash-settings-nav button { min-width:44px;flex:1 1 auto;flex-direction:column;gap:3px;padding:6px 1px; }

                    .asclash-settings-group-content { padding:0 0 4px; }

                    .asclash-settings-nav { gap:1px;padding:3px; }
                    .asclash-settings-page .btn { min-height:44px; }
                    .asclash-settings-page :is(select,input[type=text],input[type=url]) { min-height:44px;font-size:16px; }
                }
                @container as-settings (max-width:640px) {
                    .asclash-settings-modes { flex-wrap:wrap; }
                    .asclash-settings-page .asclash-settings-modes button { flex:1 1 28%;min-height:44px; }
                    .asclash-settings-page .asclash-settings-modes button:nth-child(n+4) { flex-basis:45%; }
                    .asclash-settings-route { gap:5px;padding:12px 5px; }
                    .asclash-settings-route-node,.asclash-settings-route > div { font-size:var(--asc-caption-size); }
                    .asclash-settings-route > div span { gap:3px; }
                    #asclash-settings-apply:has([data-idle=true]) .asclash-settings-draft { display:none; }
                    #asclash-settings-apply:has([data-idle=true]) button[data-action=restart] { background:transparent;color:var(--asc-text); }
                    #asclash-settings-apply { padding-inline:7px;max-height:42dvh;overflow:auto; }
                    #asclash-settings-apply .asclash-settings-actions { gap:5px; }
                    #asclash-settings-apply .btn { flex:1;padding:6px; }
                }
                .asclash-settings-note {
                    margin:4px 0 0;padding:6px 9px;border-radius:4px;
                    border-inline-start:3px solid ${light ? '#1765ad' : '#80c4ff'};
                    background:${PANEL_STATUS_BG};color:inherit;
                }
                .asclash-settings-note[data-tone=warning] {
                    border-inline-start-color:#ffc107;background:rgba(255,193,7,.13);
                    color:${light ? '#795000' : '#ffd078'};
                }
                .asclash-settings-subsection {
                    border-top:1px solid ${PANEL_BORDER}; margin:12px 0 0; padding-top:10px;
                }
                .asclash-settings-group-content > .asclash-settings-subsection { border-top:0;padding-top:0; }
                .asclash-settings-disclosure > summary {
                    display:flex; align-items:center; justify-content:space-between; gap:12px;
                    list-style:none; cursor:pointer;
                }
                .asclash-settings-disclosure > summary::-webkit-details-marker { display:none; }
                .asclash-settings-chevron {
                    width:7px; height:7px; flex:none; margin-inline:4px;
                    border:solid currentColor; border-width:0 1.5px 1.5px 0;
                    transform:rotate(-45deg);
                }
                .asclash-settings-disclosure[open] > summary > .asclash-settings-chevron {
                    transform:rotate(45deg);
                }
            `);
        const bypassPanels = [
            [_('Devices'), 'client', deviceDirectSection.element],
            [_('Subnets'), 'interfaces', directSubnetsSection.cards[0]],
            [_('GitHub sources'), 'core', directSubnetsSection.cards[1]],
            [_('Client ports'), 'interception', directSourcePortsSection.element]
        ].map(([title, icon, node], i) => {
            const count = E('span', { class:'asc-count' });
            const panel = E('details', { class:'asc-fold' }, [
                E('summary', {}, [settingsIcon(icon), title, count]), node
            ]);
            if (i === 3) node.prepend(E('p', { class:'asc-settings-description' },
                _('The source port belongs to the client, not the destination server.')));
            panel.open = i < 2;
            return panel;
        });
        const page = renderSettingsLayout([
            { key: 'interception', short: _('Traffic'), title: _('Traffic interception'),
                content: [proxyModeSection, interfaceSection] },
            { key: 'dns', short: 'DNS', title: _('DNS and QUIC'),
                content: [E('p', { class: 'asc-settings-description' }, _('Choose how LAN devices resolve names and whether to restrict QUIC.')), E('h3', { class: 'asc-subhead' }, _('DNS handling')), additionalSettings.dns] },
            { key: 'bypass', short: _('Bypass'), title: _('Traffic that bypasses the core'),
                content: [E('p', { class: 'asc-settings-description' }, _('Select devices, networks or source ports for direct connections.')), ...bypassPanels] },
            { key: 'performance', short: _('Resources'), title: _('Performance'),
                content: [E('p', { class: 'asc-settings-description' }, _('Configure flow offloading and storage for core files.')), offloadPanel, additionalSettings.storage] },
            { key: 'preferences', short: _('More'), title: _('Advanced settings'),
                content: [
                    E('p', { class: 'asclash-settings-note' }, _('Applies immediately. No service restart is needed.')),
                    additionalSettings.preferences
                ] },
            { key: 'apply', title: _('Saving and restarting'), content: [buttonContainer] }
        ], view_asclash_utils.createVersionFooter());

        const finder = E('input', { type: 'search', class: 'asc-find', placeholder: _('Search settings'),
            'aria-label': _('Search settings'), autocomplete: 'off' });
        const hits = E('div', { class: 'asc-results', hidden: '' });
        const heading = E('div', { class: 'asc-settings-heading' }, [E('h2', {}, _('Settings')), finder]);
        page.querySelector('.asc-settings-layout').before(heading, hits);
        function searchSettings() {
            const query = finder.value.trim().toLowerCase();
            hits.hidden = !query;
            hits.replaceChildren();
            if (!query) return;
            for (const group of page.querySelectorAll('[data-category]')) {
                const heading = group.querySelector('h2').textContent;
                for (const node of group.querySelectorAll('h2,h3,h4,label,summary,.asclash-settings-modes button')) {
                    const text = node.textContent.trim().replace(/\s+/g, ' ');
                    const pos = text.toLowerCase().indexOf(query);
                    if (pos < 0 || node.closest('.asclash-iface-tile') || !text) continue;
                    const start = Math.max(0, pos - 36);
                    hits.appendChild(E('button', { type: 'button', class: 'btn', click: () => {
                        group.dispatchEvent(new Event('asclash-reveal'));
                        for (let el = node.parentElement; el && el !== group; el = el.parentElement)
                            if (el.tagName === 'DETAILS') el.open = true;
                        finder.value = '';
                        hits.hidden = true;
                        const target = node.getClientRects().length ? node : group;
                        target.scrollIntoView({ block: 'center' });
                        target.setAttribute('tabindex', '-1');
                        target.focus({ preventScroll: true });
                        target.classList.add('asc-found');
                        setTimeout(() => target.classList.remove('asc-found'), 2100);
                    } }, [heading + ' · ' + (start ? '…' : '') + text.slice(start, pos),
                        E('mark', {}, text.slice(pos, pos + query.length)), text.slice(pos + query.length, pos + query.length + 60)]));
                }
            }
            if (!hits.childElementCount) hits.textContent = _('No matches');
        }
        finder.addEventListener('input', searchSettings);
        finder.addEventListener('keydown', event => {
            if (event.key === 'Enter') { event.preventDefault(); hits.querySelector('button')?.click(); }
        });
        // Only fields committed by Save belong to the draft. Preferences, GitHub
        // additions and the offload trial have their own commit boundaries.
        const fields = [proxyModeSection, interfaceSection, additionalSettings.dns, additionalSettings.storage]
            .flatMap(root => Array.from(root.querySelectorAll('input[type=checkbox], input[type=radio], select, #encrypted_dns_exempt_ips')));
        const values = () => fields.map(field => field.tagName === 'SELECT' || field.type === 'text' ? field.value : field.checked);
        const snapshot = () => ({
            controls: values(),
            devices: deviceDirectSection.getSelectedDevices(),
            nets: directSubnetsSection.entries(),
            ports: directSourcePortsSection.entries()
        });
        const draftText = E('span', { role: 'button', class: 'asclash-settings-draft', 'aria-expanded': 'false' });
        const discard = E('button', { 'data-action': 'remove', class: 'btn', type: 'button', hidden: '', click: discardDraft }, _('Discard draft'));
        const actions = buttonContainer.querySelector('.asclash-settings-actions');
        actions.prepend(draftText);
        actions.appendChild(discard);
        const review = E('div', { class: 'asc-review', hidden: '' });
        buttonContainer.prepend(review);
        function changes(current) {
            const list = [];
            const add = (label, before, after, revert) => list.push({ label, before, after, revert });
            const onOff = v => v ? _('Enabled') : _('Disabled');
            fields.forEach((field, i) => {
                const before = baseline.controls[i], after = current.controls[i];
                if (before === after || field.type === 'radio' && !after) return;
                const label = field.labels?.[0]?.querySelector('span:last-child')?.textContent.trim() ||
                    field.labels?.[0]?.textContent.trim() || field.id || field.name;
                const reset = () => {
                    if (field.tagName === 'SELECT' || field.type === 'text') field.value = before;
                    else field.checked = before;
                    field.dispatchEvent(new Event('change', { bubbles: true }));
                };
                if (field.type === 'radio') {
                    const old = fields.find((other, j) => other.name === field.name && baseline.controls[j]);
                    add(_('Interface Processing Mode'), old?.value, field.value);
                } else if (field.tagName === 'SELECT') {
                    const name = v => Array.from(field.options).find(opt => opt.value === v)?.textContent || v;
                    add(field === proxyModeSelectForTun ? _('Traffic interception') : label, name(before), name(after), reset);
                } else if (field.type === 'text') {
                    add(label, before || '—', after || '—', reset);
                } else add(field.id.startsWith('iface_') ? field.value : label.slice(0, 95), onOff(before), onOff(after),
                    field.disabled || field.id.startsWith('auto_detect_') ? null : reset);
            });
            for (const [key, title, section] of [['devices', _('Devices'), deviceDirectSection],
                ['nets', _('Subnets'), directSubnetsSection], ['ports', _('Source ports'), directSourcePortsSection]]) {
                const fmt = data => (data || []).map(item => item.ip || item).join(', ') || '—';
                if (fmt(baseline[key]) !== fmt(current[key]))
                    add(title, fmt(baseline[key]), fmt(current[key]), (key === 'nets' && directSubnetsSection.hasDraft() || key === 'ports' && section.input.value) ? null : () => section.restore(baseline[key]));
            }
            if (directSubnetsSection.hasDraft()) add(_('GitHub subnet list') + ' / ' + _('Subnets'), '—', _('Pending input'));
            if (directSourcePortsSection.input.value.trim()) add(_('Source ports'), '—', directSourcePortsSection.input.value);
            return list;
        }
        draftText.addEventListener('keydown', event => {
            if (['Enter', ' '].includes(event.key)) { event.preventDefault(); draftText.click(); }
        });
        draftText.addEventListener('click', () => {
            if (discard.hidden) return;
            review.hidden = !review.hidden;
            updateDraft();
        });
        let baseline, savedKey;
        function rememberSaved() {
            baseline = snapshot();
            savedKey = JSON.stringify(baseline);
            const label = view_asclash_utils.proxyModeLabel(proxyModeSelectForTun.value);
            proxyModeSection.querySelector('.asclash-settings-saved-mode').textContent = _('Saved mode: %s').format(label);
            updateDraft();
        }
        function updateDraft() {
            if (!baseline) return;
            const current = snapshot();
            proxyModeSection.querySelector('.asclash-settings-saved-mode').hidden =
                current.controls[fields.indexOf(proxyModeSelectForTun)] === baseline.controls[fields.indexOf(proxyModeSelectForTun)];
            const counts = [current.devices.length, current.nets.length,
                uniqueGithubSubnetLists(directSubnetsSection.requestedUrl()).length, current.ports.length];
            bypassPanels.forEach((panel,i) => { panel.querySelector('.asc-count').textContent = String(counts[i]); });
            const dirty = JSON.stringify(current) !== savedKey ||
                directSubnetsSection.hasDraft() || !!directSourcePortsSection.input.value.trim();
            discard.hidden = !dirty;
            saveButton.hidden = !dirty && !saveButton.disabled;
            discard.disabled = saveButton.disabled || directSubnetsSection.url.disabled;
            draftText.dataset.dirty = String(dirty);
            draftText.dataset.idle = String(!dirty && !restartPending);
            const items = dirty ? changes(current) : [];
            draftText.tabIndex = dirty ? 0 : -1;
            draftText.setAttribute('aria-disabled', String(!dirty));
            if (!dirty) review.hidden = true;
            draftText.setAttribute('aria-expanded', String(!review.hidden));
            if (review.hidden) review.replaceChildren();
            else review.replaceChildren(...items.map(item => E('div', {}, [
                E('strong', {}, item.label || '—'), E('span', {}, [String(item.before), ' → ', String(item.after)]),
                ...(item.revert ? [E('button', { type: 'button', class: 'btn', ...(discard.disabled ? { disabled: '' } : {}),
                    click: () => {
                        if (saveButton.disabled || directSubnetsSection.url.disabled) return;
                        item.revert(); updateDraft();
                    } }, _('Undo change'))] : [])
            ])));
            const message = dirty ? _('Unsaved changes') + ' · ' + items.length + (review.hidden ? ' ▴' : ' ▾') : restartPending ? _('Restart required') : _('No pending changes');
            if (draftText.textContent !== message) draftText.textContent = message;
        }
        function discardDraft() {
            if (!baseline || saveButton.disabled || directSubnetsSection.url.disabled) return;
            const search = interfaceSelector.querySelector('.asclash-iface-search');
            interfaceSelector.querySelector('.asclash-iface-filter button')?.setAttribute('aria-pressed', 'false');
            if (search) {
                search.value = '';
                search.dispatchEvent(new Event('input'));
            }
            fields.forEach((field, i) => {
                if (field.tagName === 'SELECT' || field.type === 'text') field.value = baseline.controls[i];
                else field.checked = baseline.controls[i];
            });
            modeSelector.querySelector('input:checked').dispatchEvent(new Event('change', { bubbles: true }));
            // Mode changes repopulate interface checkboxes from the persisted configuration.
            fields.forEach((field, i) => {
                if (interfaceSelector.contains(field) && field.checked !== baseline.controls[i]) {
                    field.checked = baseline.controls[i];
                    field.dispatchEvent(new Event('change', { bubbles: true }));
                }
            });
            for (const field of fields)
                if (field.tagName === 'SELECT') field.dispatchEvent(new Event('change', { bubbles: true }));
            deviceDirectSection.restore?.(baseline.devices);
            directSourcePortsSection.restore(baseline.ports);
            directSubnetsSection.restore(baseline.nets);
            if (restartPending) showSaveFeedback('');
            else saveAlert.show('');

            updateDraft();
            saveButton.focus();
        }
        for (const name of ['input', 'change', 'click', 'asclash-settings-summary-change'])
            page.addEventListener(name, updateDraft);
        // Initial controls are populated by the section constructors on the next tick.
        setTimeout(rememberSaved, 0);
        return E([style, page]);
    },

    handleSave: null,
    handleSaveApply: null,
    handleReset: null
});

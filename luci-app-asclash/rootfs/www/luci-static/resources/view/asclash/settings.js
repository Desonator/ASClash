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
        ? /^\s*udp dport 443 reject\s*$/m.test(result.stdout) : null;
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
    let icon = '🔗';

    if (name.match(/\.\d+$/)) {
        category = 'ethernet';
        icon = '🏷️';
    } else if (name.match(/^(br-|bridge)/)) {
        category = 'ethernet';
        icon = '🔀';
    } else if (name.match(/^(eth|lan|switch|bond|team)/)) {
        category = 'ethernet';
        icon = '🌐';
    } else if (name.match(/^(wlan|wifi|ath|phy|ra|mt|rtl|iwl)/)) {
        category = 'wifi';
        icon = '📶';
    } else if (name.match(/^(wan|ppp|modem|3g|4g|5g|lte|gsm|cdma|hsdpa|hsupa|umts)/)) {
        category = 'wan';
        icon = '🌍';
    } else if (name.match(/^(tun|tap|vpn|wg|nord|express|surf|pia|ovpn|openvpn|l2tp|pptp|sstp|ikev2|ipsec)/)) {
        category = 'vpn';
        icon = '🔐';
    } else if (name.match(/^(usb|rndis|cdc|ecm|ncm|qmi|rmnet|mbim)/)) {
        category = 'usb';
        icon = '🔌';
    } else if (name.match(/^(veth|macvlan|ipvlan|dummy|vrf|vcan|vxcan)/)) {
        category = 'virtual';
        icon = '💭';
    }
    return {
        name: name,
        description: name,
        category: category,
        icon: icon
    };
}

// =============================================================================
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
            blockEncryptedDns: false,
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
                case 'BLOCK_ENCRYPTED_DNS': settings.blockEncryptedDns = value === 'true'; break;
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
            blockEncryptedDns: false,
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
    const container = E('section', { class: 'asclash-settings-row' });
    const light = view_asclash_utils.isLightTheme();
    container.appendChild(E('h4', { style: SETTINGS_SUBHEADING_STYLE + 'margin:0;' }, _('Direct routing for reserved DHCP devices')));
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
    if (!devices.length) {
        container.appendChild(E('p', { 'style': 'margin:0;' }, _('No permanent IPv4 DHCP reservations with MAC addresses were found.')));
    } else {
        const deviceByIP = new Map(devices.map(device => [device.ip, device]));
        for (const ip of existingIPs) {
            const device = deviceByIP.get(ip);
            if (device) selectedDevices.set(ip, device);
        }

        const deviceSelect = E('select', {
            'class': 'cbi-input-select',
            'style': 'min-width:min(100%,16rem);max-width:100%;'
        });
        const selectedList = E('div', {
            'style': 'display:flex;flex-wrap:wrap;gap:6px;margin-top:8px;'
        });
        const addButton = E('button', {
            'class': 'btn',
            'type': 'button',
            'click': function() {
                const device = deviceByIP.get(deviceSelect.value);
                if (!device || selectedDevices.has(device.ip)) return;
                selectedDevices.set(device.ip, device);
                renderDeviceOptions();
                renderSelectedDevices();
                settingsChanged(container);
            }
        }, _('Add device'));

        function renderDeviceOptions() {
            const options = [E('option', { 'value': '' }, _('Select a device…'))];
            for (const device of devices) {
                if (selectedDevices.has(device.ip)) continue;
                const label = device.name ? `${device.name} — ${device.ip}` : device.ip;
                options.push(E('option', { 'value': device.ip }, label));
            }
            deviceSelect.replaceChildren(...options);
            addButton.disabled = options.length === 1;
        }

        function renderSelectedDevices() {
            const rows = [...selectedDevices.values()].map(device => {
                const removeButton = E('button', {
                    'class': 'btn',
                    'type': 'button',
                    'title': _('Remove'),
                    'aria-label': _('Remove'),
                    'style': 'padding:2px 7px;margin-left:8px;line-height:18px;',
                    'click': function() {
                        selectedDevices.delete(device.ip);
                        renderDeviceOptions();
                        renderSelectedDevices();
                        settingsChanged(container);
                    }
                }, '×');
                return E('div', {
                    'style': 'display:flex;align-items:center;padding:5px 8px;border:1px solid ' + PANEL_BORDER_ITEM + ';border-radius:4px;background:' + PANEL_ITEM_BG + ';color:' + PANEL_TEXT + ';'
                }, [
                    E('span', {}, [
                        E('strong', {}, device.name || _('Unnamed device')),
                        E('small', { 'style': 'margin-left:6px;' }, `${device.ip} · ${device.macs.join(', ')}`)
                    ]),
                    removeButton
                ]);
            });
            if (!rows.length) rows.push(E('small', { 'style': 'color:' + PANEL_MUTED_TEXT + ';' }, _('No devices selected.')));
            selectedList.replaceChildren(...rows);
        }

        renderDeviceOptions();
        renderSelectedDevices();
        container.appendChild(E('div', { 'style': 'display:flex;align-items:center;gap:8px;flex-wrap:wrap;' }, [deviceSelect, addButton]));
        container.appendChild(selectedList);
    }

    return {
        element: container,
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

async function saveSettings(mode, proxyMode, tunStack, autoDetectLan, autoDetectWan, blockQuic, forceDnsRedirect, useTmpfsRules, interfaces, enableHwid, hwidUserAgent, hwidDeviceOS, managedDirectIPs, wanDnsEnabled, blockEncryptedDns, directSubnets, directSubnetsUrl, settingsRevision, directSourcePorts = null, reportError) {
    try {
        const current = await view_asclash_utils.configRevisions();
        if (current.settings !== settingsRevision)
            throw new Error(_('Settings or configuration changed. Reload the page and retry.'));
        const { content: previousSettings, revisions } = await readSettingsSnapshot(current);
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
        if (portRows === null) {
            preservedSettings.push(...previousSettings.split(/\r?\n/).filter(line => /^DIRECT_SOURCE_PORTS=/.test(line)));
        } else if (portRows.length) {
            preservedSettings.push(`DIRECT_SOURCE_PORTS=${portRows.join(',')}`);
        }
        if (preservedSettings.length) settingsContent += preservedSettings.join('\n') + '\n';
        const configContent = await fs.read('/opt/clash/config.yaml');
        if (!configContent.trim()) throw new Error(_('The current configuration is empty.'));
        let updatedConfig = transformProxyMode(configContent, proxyMode, tunStack);

        if (Array.isArray(managedDirectIPs)) {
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
        const runtimeKeys = /^(?:INTERFACE_MODE|PROXY_MODE|TUN_STACK|AUTO_DETECT_LAN|AUTO_DETECT_WAN|BLOCK_QUIC|FORCE_DNS_REDIRECT|BLOCK_ENCRYPTED_DNS|DIRECT_SUBNETS(?:_URL)?|DIRECT_SOURCE_PORTS|WAN_DNS_ENABLED|USE_TMPFS_RULES|DETECTED_LAN|DETECTED_WAN|INCLUDED_INTERFACES|EXCLUDED_INTERFACES|ENABLE_HWID|HWID_USER_AGENT|HWID_DEVICE_OS|DEVICE_BYPASS_IPS)=/;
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
const SETTINGS_HEADING_STYLE = 'font-size:1.1rem;line-height:1.35;font-weight:600;';
const SETTINGS_SUBHEADING_STYLE = 'font-size:0.95rem;line-height:1.35;font-weight:600;';
const SETTINGS_DESCRIPTION_STYLE = 'font-size:13px;line-height:1.4;';
const SETTINGS_LABEL_STYLE = SETTINGS_DESCRIPTION_STYLE + 'font-weight:400;';
let PANEL_MUTED_TEXT = '#4b5563';
let PANEL_INPUT_STYLE = 'background: #fff; color: #1f2937; border-color: #93c5fd;';
let PANEL_CARD_BG = '#f9f9f9';
let PANEL_ITEM_BG = 'white';
let PANEL_SEL_BG = '#f0f8ff';
let PANEL_AUTO_BG = '#f8fff8';
let PANEL_CHK_BG = '#e6f3ff';
let PANEL_BORDER = '#ddd';
let PANEL_BORDER_ITEM = '#ccc';
let PANEL_STATUS_BG = '#f8f9fa';
let PANEL_STATUS_GREEN = '#e8f5e8';
let PANEL_STATUS_TEXT_GREEN = '#155724';

function createModeSelector(currentMode) {
    const container = E('div');
    const modeContainer = E('div', { style: 'margin:10px 0;' });

    const excludeRadio = E('input', {
        'type': 'radio', 'id': 'mode_exclude', 'name': 'interface_mode', 'value': 'exclude'
    });

    const excludeLabel = E('label', {
        'for': 'mode_exclude',
        'style': 'display: block; padding: 12px; border: 2px solid ' + PANEL_BORDER + '; border-radius: 6px; margin-bottom: 10px; cursor: pointer; background: ' + PANEL_ITEM_BG + '; color: ' + PANEL_TEXT + ';'
    }, [
        E('div', { 'style': 'display: flex; align-items: flex-start; gap: 10px;' }, [
            excludeRadio,
            E('div', {}, [
                E('strong', { 'style': 'display: block; margin-bottom: 5px;' },
                    '⭕ ' + _('Exclude Mode (Universal approach)')),
                E('div', { 'style': SETTINGS_DESCRIPTION_STYLE + 'color:' + PANEL_MUTED_TEXT + ';' },
                    _('Process traffic from ALL interfaces except selected ones. Automatically detects and excludes WAN. Recommended for most users.'))
            ])
        ])
    ]);

    const explicitRadio = E('input', {
        'type': 'radio', 'id': 'mode_explicit', 'name': 'interface_mode', 'value': 'explicit'
    });

    const explicitLabel = E('label', {
        'for': 'mode_explicit',
        'style': 'display: block; padding: 12px; border: 2px solid ' + PANEL_BORDER + '; border-radius: 6px; cursor: pointer; background: ' + PANEL_ITEM_BG + '; color: ' + PANEL_TEXT + ';'
    }, [
        E('div', { 'style': 'display: flex; align-items: flex-start; gap: 10px;' }, [
            explicitRadio,
            E('div', {}, [
                E('strong', { 'style': 'display: block; margin-bottom: 5px;' },
                    '🎯 ' + _('Explicit Mode (Precise control)')),
                E('div', { 'style': SETTINGS_DESCRIPTION_STYLE + 'color:' + PANEL_MUTED_TEXT + ';' },
                    _('Process traffic ONLY from selected interfaces. More secure but requires manual configuration. Recommended for advanced users.'))
            ])
        ])
    ]);

    explicitRadio.checked = currentMode === 'explicit';
    excludeRadio.checked = !explicitRadio.checked;
    updateLabels();

    function updateLabels() {
        if (excludeRadio.checked) {
            excludeLabel.style.borderColor = '#0066cc';
            excludeLabel.style.backgroundColor = PANEL_SEL_BG;
            excludeLabel.style.color = PANEL_TEXT;
            explicitLabel.style.borderColor = PANEL_BORDER;
            explicitLabel.style.backgroundColor = PANEL_ITEM_BG;
            explicitLabel.style.color = PANEL_TEXT;
        } else if (explicitRadio.checked) {
            explicitLabel.style.borderColor = '#0066cc';
            explicitLabel.style.backgroundColor = PANEL_SEL_BG;
            explicitLabel.style.color = PANEL_TEXT;
            excludeLabel.style.borderColor = PANEL_BORDER;
            excludeLabel.style.backgroundColor = PANEL_ITEM_BG;
            excludeLabel.style.color = PANEL_TEXT;
        }
    }

    excludeRadio.addEventListener('change', updateLabels);
    explicitRadio.addEventListener('change', updateLabels);

    modeContainer.appendChild(excludeLabel);
    modeContainer.appendChild(explicitLabel);
    container.appendChild(modeContainer);

    return container;
}

function createFlowOffloadControls(reportSummary) {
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
                E('p', {}, _('Flow offload reduces CPU work for established forwarded connections. Software offload uses the Linux fast path. Hardware offload can use the router’s network hardware, where supported.')),
                E('p', {}, _('An already offloaded connection can keep using the previous path after firewall rules change. Reconnect the client application to test the new rules.')),
                E('p', {}, _('Check support validates the firewall and tests a flowtable without applying it. To confirm hardware acceleration, observe a forwarded connection after enabling it.')),
                E('p', {}, _('The selector starts at the mode configured in OpenWrt. After testing a new mode, confirm it within 45 seconds to save it.'))
            ])),
        E('div', { class: 'cbi-section-descr', style: SETTINGS_DESCRIPTION_STYLE }, _('Flow offload accelerates forwarded traffic and changes the router-wide OpenWrt firewall setting. In ASClash, enable it only when using Fake-IP with an explicit fake-ip-filter-mode: blacklist, whitelist, or rule. In other modes, including Fake-IP without an explicit filter mode, choose Disabled so acceleration does not bypass ASClash interception rules.')),
        E('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;align-items:center' }, [mode, check, apply, confirm, preview]),
        result.element
    ]);

    function setPreview(text) {
        preview.textContent = text;
        reportSummary?.(text);
        settingsChanged(panel);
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
    const container = E('section', { class: 'asclash-settings-row' });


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
        E('h3', { style: SETTINGS_HEADING_STYLE + 'margin:0;' }, _('Proxy Mode')),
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

    function updateHint() {
        const mode = modes.find(item => item.id === select.value) || modes[0];
        hint.style.borderLeftColor = mode.color;
        hint.textContent = mode.description;
    }

    fieldContainer.appendChild(select);

    fieldContainer.appendChild(hint);
    container.appendChild(fieldContainer);

    select.value = currentProxyMode || 'tproxy';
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
    select.value = effectiveStack;
    updateHint();
    select.addEventListener('change', updateHint);

    container.appendChild(E('div', { 'style': 'margin: 10px 0;' }, [select, hint]));
    return container;
}

function createAutoDetectOptions(currentMode, autoDetectLan, autoDetectWan) {
    const container = E('div', {
        'id': 'auto-detect-container',
        'class': 'cbi-section'
    });

    container.appendChild(E('h3', { style: SETTINGS_HEADING_STYLE }, _('Automatic Interface Detection')));

    const optionsContainer = E('div', { style: 'display:grid;grid-template-columns:minmax(0,1fr);gap:10px;' });
    const detectionHintStyle = 'padding:6px 10px;background:' + PANEL_STATUS_GREEN +
        ';color:' + PANEL_STATUS_TEXT_GREEN + ';border-left:3px solid #28a745;border-radius:3px;font-size:12px;';

    const lanContainer = E('div', {
        'id': 'auto-detect-lan-container',
        'style': currentMode === 'exclude' ? 'display: none;' : 'display: block;'
    });

    const autoDetectLanCheckbox = E('input', {
        'type': 'checkbox',
        'id': 'auto_detect_lan'
    });

    const autoDetectLanLabel = E('label', {
        'for': 'auto_detect_lan',
        'style': 'display: flex; align-items: center; gap: 8px; padding: 10px; border: 1px solid ' + PANEL_BORDER + '; border-radius: 4px; background: ' + PANEL_CARD_BG + '; color: ' + PANEL_TEXT + '; cursor: pointer;'
    }, [
        autoDetectLanCheckbox,
        E('span', '🔍 ' + _('Automatically detect LAN bridge interface'))
    ]);

    lanContainer.appendChild(autoDetectLanLabel);
    lanContainer.appendChild(E('div', { id: 'lan-detection-info', style: detectionHintStyle }));
    lanContainer.appendChild(E('div', { 'class': 'cbi-section-descr', 'style': SETTINGS_DESCRIPTION_STYLE + 'margin-top:5px;' },
        _('When enabled, automatically finds the main LAN bridge. Disable to manually select specific interfaces.')));

    const wanContainer = E('div', {
        'id': 'auto-detect-wan-container',
        'style': currentMode === 'explicit' ? 'display: none;' : 'display: block;'
    });

    const autoDetectWanCheckbox = E('input', {
        'type': 'checkbox',
        'id': 'auto_detect_wan'
    });

    const autoDetectWanLabel = E('label', {
        'for': 'auto_detect_wan',
        'style': 'display: flex; align-items: center; gap: 8px; padding: 10px; border: 1px solid ' + PANEL_BORDER + '; border-radius: 4px; background: ' + PANEL_CARD_BG + '; color: ' + PANEL_TEXT + '; cursor: pointer;'
    }, [
        autoDetectWanCheckbox,
        E('span', '🔍 ' + _('Automatically detect WAN interface'))
    ]);

    wanContainer.appendChild(autoDetectWanLabel);
    wanContainer.appendChild(E('div', { id: 'wan-detection-info', style: detectionHintStyle }));
    wanContainer.appendChild(E('div', { 'class': 'cbi-section-descr', 'style': SETTINGS_DESCRIPTION_STYLE + 'margin-top:5px;' },
        _('When enabled, automatically detects and excludes WAN interface. Disable to manually select interfaces to exclude.')));

    optionsContainer.appendChild(lanContainer);
    optionsContainer.appendChild(wanContainer);
    container.appendChild(optionsContainer);

    autoDetectLanCheckbox.checked = autoDetectLan;
    autoDetectWanCheckbox.checked = autoDetectWan;

    async function handleAutoDetectChange(isChecked, type) {
        if (isChecked) return;

        try {
            const settings = await loadSettings();
            const detectedInterfaceName = (type === 'lan') ? settings.detectedLan : settings.detectedWan;

            if (detectedInterfaceName) {
                const checkbox = document.getElementById('iface_' + detectedInterfaceName);
                if (checkbox && checkbox.checked) {
                    checkbox.checked = false;
                    const label = checkbox.nextElementSibling;
                    label.style.borderColor = PANEL_BORDER_ITEM;
                    label.style.backgroundColor = PANEL_ITEM_BG;
                    label.style.color = PANEL_TEXT;

                    const autoIndicator = label.querySelector('.auto-indicator');
                    if (autoIndicator) {
                        autoIndicator.remove();
                    }
                    settingsChanged(checkbox);
                }
            }
        } catch (e) {
            console.error(`Failed to uncheck detected ${type} interface:`, e);
        }
    }

    autoDetectLanCheckbox.addEventListener('change', function() {
        handleAutoDetectChange(this.checked, 'lan');
    });

    autoDetectWanCheckbox.addEventListener('change', function() {
        handleAutoDetectChange(this.checked, 'wan');
    });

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

    const description = currentMode === 'explicit'
        ? _('Traffic from these interfaces will be processed by the proxy.')
        : _('Traffic from these interfaces will bypass the proxy (direct routing).');

    container.appendChild(E('h3', { style: SETTINGS_HEADING_STYLE }, title));
    container.appendChild(E('div', { 'class': 'cbi-section-descr', 'style': SETTINGS_DESCRIPTION_STYLE }, description));

    const groupedInterfaces = {};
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

    const mainContainer = E('div', { 'style': 'margin: 15px 0;' });

    function updateLabelStyle(checkbox, label, ifaceName, detectedInterface) {
        const isAutoDetected = ifaceName === detectedInterface;
        if (isAutoDetected) {
            label.style.borderColor = '#28a745';
            label.style.backgroundColor = PANEL_AUTO_BG;
            label.style.color = PANEL_TEXT;
        } else if (checkbox.checked) {
            label.style.borderColor = '#0066cc';
            label.style.backgroundColor = PANEL_CHK_BG;
            label.style.color = PANEL_TEXT;
        } else {
            label.style.borderColor = PANEL_BORDER_ITEM;
            label.style.backgroundColor = PANEL_ITEM_BG;
            label.style.color = PANEL_TEXT;
        }
    }

    const autoDetectEnabled = currentMode === 'explicit' ? settings.autoDetectLan : settings.autoDetectWan;
    const detectedInterface = autoDetectEnabled
        ? (currentMode === 'explicit' ? settings.detectedLan : settings.detectedWan)
        : null;

    Object.keys(groupedInterfaces).forEach(function(category) {
        if (groupedInterfaces[category].length === 0) return;

        const groupContainer = E('div', {
            'class': 'cbi-section',
            'style': 'margin-bottom: 5px; border: 1px solid ' + PANEL_BORDER + '; border-radius: 4px; padding: 0 8px 8px 8px; background-color: ' + PANEL_CARD_BG + '; color: ' + PANEL_TEXT + ';'
        });

        const groupTitle = E('h4', {
            'style': 'color: ' + PANEL_TEXT + '; font-size: 13px;'
        }, categoryNames[category] || category);

        groupContainer.appendChild(groupTitle);

        const interfaceGrid = E('div', {
            'style': 'display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,160px),1fr));gap:6px;'
        });
        groupedInterfaces[category].forEach(function(iface) {
            const isChecked = selectedInterfaces.includes(iface.name);

            const checkbox = E('input', {
                'type': 'checkbox',
                'id': 'iface_' + iface.name,
                'value': iface.name,
                'style': 'position: absolute; left: 6px; top: 50%; transform: translateY(-50%); z-index: 2; margin: 0; vertical-align: middle;'
            });

            const label = E('label', {
                'for': 'iface_' + iface.name,
                'style': 'display: flex; align-items: center; padding: 6px 6px 6px 24px; border: 1px solid ' + PANEL_BORDER_ITEM + '; border-radius: 3px; cursor: pointer; background-color: ' + PANEL_ITEM_BG + '; color: ' + PANEL_TEXT + '; transition: all 0.15s ease; font-size: 13px; min-height: 32px; position: relative; line-height: 1.2;'
            }, [
                E('span', { 'style': 'margin-right: 6px; font-size: 14px; flex-shrink: 0;' }, iface.icon),
                E('span', { 'style': 'font-weight: 500; flex-grow: 1;' }, iface.description)
            ]);

            const wrapper = E('div', { 'style': 'position: relative;' }, [checkbox, label]);

            checkbox.checked = isChecked;
            updateLabelStyle(checkbox, label, iface.name, detectedInterface);

            if (iface.name === detectedInterface) {
                const autoIndicator = E('span', {
                    'class': 'auto-indicator',
                    'style': 'margin-left: 4px; font-size: 10px; color: #28a745; font-weight: bold;'
                }, '● ' + _('AUTO'));
                label.appendChild(autoIndicator);
            }

            checkbox.addEventListener('change', function() {
                updateLabelStyle(this, label, iface.name, detectedInterface);
            });

            label.addEventListener('mouseover', function() {
                if (iface.name === detectedInterface) {
                    this.style.backgroundColor = PANEL_AUTO_BG;
                } else if (!checkbox.checked) {
                    this.style.borderColor = '#0066cc';
                    this.style.backgroundColor = PANEL_SEL_BG;
                }
            });

            label.addEventListener('mouseout', function() {
                updateLabelStyle(checkbox, label, iface.name, detectedInterface);
            });

            interfaceGrid.appendChild(wrapper);
        });

        groupContainer.appendChild(interfaceGrid);
        mainContainer.appendChild(groupContainer);
    });

    container.appendChild(mainContainer);
    return container;
}

function settingsFaq(id, heading, content) {
    const { button, panel } = view_asclash_utils.createFaq(id, content);
    return E('div', { style: 'min-width:0;margin-bottom:4px;' }, [
        E('div', { style: 'display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:8px;' }, [heading, button]),
        panel
    ]);
}

function settingsChanged(element) {
    element.dispatchEvent(new Event('asclash-settings-summary-change', { bubbles: true }));
}

function settingsCardStyle() {
    return 'box-sizing:border-box;min-width:0;margin:10px 0;padding:10px 12px;border:1px solid ' +
        PANEL_BORDER + ';border-radius:6px;background:' + PANEL_CARD_BG + ';';
}

function settingsDisclosure(title, children, titleStyle = SETTINGS_HEADING_STYLE) {
    return E('details', { class: 'asclash-settings-disclosure' }, [
        E('summary', { style: titleStyle }, [
            E('span', {}, title),
            E('span', { class: 'asclash-settings-chevron', 'aria-hidden': 'true' })
        ]),
        ...children
    ]);
}

function renderSettingsLayout(sections, footer, updateDraftStatus) {
    const prefix = 'asclash-settings-';
    const panels = sections.map(({ key, title, description, selected, content }) => {
        const id = prefix + key;
        const attrs = { id, class: 'asclash-settings-group', tabindex: '-1', 'aria-labelledby': id + '-title' };
        if (!selected)
            return E('section', attrs, [E('h2', { id: id + '-title' }, title), ...content]);

        const choices = E('span', { class: 'asclash-settings-summary-values' });
        const summary = E('summary', { class: 'asclash-settings-group-summary' }, [
            E('span', { id: id + '-title', class: 'asclash-settings-group-title' }, title),
            choices
        ]);
        const group = E('details', attrs, [summary, E('div', { class: 'asclash-settings-group-content' }, [
            E('p', { class: 'asclash-settings-explanation' }, description), ...content
        ])]);
        const update = () => { choices.textContent = selected().join(' · '); };
        group.addEventListener('toggle', update);
        group.addEventListener('change', update);
        group.addEventListener('asclash-settings-summary-change', update);
        update();
        return group;
    });
    const shortcut = E('select', { class: 'cbi-input-select', 'aria-label': _('Settings sections') }, [
        E('option', { value: '' }, _('Settings sections')),
        ...sections.map(({ key, title }) => E('option', { value: key }, title))
    ]);
    shortcut.addEventListener('change', () => {
        const index = sections.findIndex(section => section.key === shortcut.value);
        if (index < 0) return;
        const panel = panels[index];
        if (sections[index].selected) panel.open = true;
        panel.focus({ preventScroll: true });
        panel.scrollIntoView({ block: 'start' });
    });
    const marker = E('div', { class: 'asclash-settings-scroll-start', 'aria-hidden': 'true' });
    const navigation = E('nav', { class: 'asclash-settings-nav', hidden: '' },
        E('div', { class: 'asclash-settings-nav-surface' }, shortcut));
    const page = E('div', { class: 'asclash-settings-page' }, [marker, navigation, ...panels, footer]);
    page.addEventListener('input', updateDraftStatus);
    page.addEventListener('change', updateDraftStatus);
    page.addEventListener('asclash-settings-summary-change', updateDraftStatus);
    if (typeof IntersectionObserver === 'function') {
        const header = document.querySelector('body > header');
        const updateCurrentSection = () => {
            if (!page.isConnected) {
                window.removeEventListener('scroll', updateCurrentSection, true);
                return;
            }
            const edge = parseFloat(getComputedStyle(panels[0]).scrollMarginTop) + 1;
            const current = panels.findLastIndex(panel => panel.getBoundingClientRect().top <= edge);
            shortcut.value = sections[Math.max(0, current)]?.key || '';
        };
        const updateTop = () => {
            if (header) {
                const { position, top } = getComputedStyle(header);
                const offset = position === 'fixed' || position === 'sticky'
                    ? header.offsetHeight + Math.max(0, parseFloat(top) || 0) : 0;
                page.style.setProperty('--asclash-settings-sticky-top', offset + 'px');
            }
            if (!navigation.hidden) updateCurrentSection();
        };
        const headerResize = header && typeof ResizeObserver === 'function' ? new ResizeObserver(updateTop) : null;
        const observer = new IntersectionObserver(([entry]) => {
            headerResize?.disconnect();
            window.removeEventListener('scroll', updateCurrentSection, true);
            if (!marker.isConnected) {
                observer.disconnect();
                return;
            }
            navigation.hidden = entry.isIntersecting || entry.boundingClientRect.top >= (entry.rootBounds?.top ?? 0);
            if (!navigation.hidden) {
                updateTop();
                headerResize?.observe(header);
                window.addEventListener('scroll', updateCurrentSection, { capture: true, passive: true });
            }
        });
        observer.observe(marker);
    }
    return page;
}

function revealSettingsField(field) {
    const group = field.closest('details.asclash-settings-group');
    if (group) group.open = true;
    field.focus();
}

function renderQuicPolicyStatus(container, saved, active) {
    const policyLabel = blocked => blocked ? _('QUIC blocked') : _('QUIC allowed');
    const rows = [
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

function bypassChipList() {
    return E('div', { role: 'list', style: 'flex-wrap:wrap;gap:6px;min-width:0;' });
}

function bypassChip(content, removeLabel, remove) {
    return E('div', {
        role: 'listitem',
        style: 'display:inline-flex;align-items:center;gap:6px;max-width:100%;min-width:0;padding:4px 7px;border:1px solid ' +
            PANEL_BORDER_ITEM + ';border-radius:4px;background:' + PANEL_ITEM_BG + ';color:' + PANEL_TEXT + ';'
    }, [
        content,
        E('button', {
            type: 'button', class: 'btn', 'aria-label': removeLabel,
            style: 'display:inline-grid;place-items:center;flex:none;box-sizing:border-box;width:20px;height:20px;' +
                'min-width:0;min-height:0;padding:0;margin:0;font-size:12px;line-height:1;',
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
    const add = E('button', { type: 'button', class: 'btn', click: addPending }, _('Add source ports'));
    const cancel = E('button', { type: 'button', class: 'btn', hidden: '', click: () => {
        resetInput();
        settingsChanged(input);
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
                settingsChanged(input);
                input.focus();
            });
        }));
        list.style.display = rows.length ? 'flex' : 'none';
        empty.hidden = rows.length !== 0;
    }
    function pendingPorts() {
        const ports = input.value.split(/[\s,]+/).filter(Boolean);
        const previous = editingPort === null ? rows : rows.filter(row => row.split(':')[1] !== editingPort);
        return normalizeDirectSourcePorts([...previous, ...ports.map(port => protocol.value + ':' + port)]);
    }
    function addPending(event) {
        const normalized = pendingPorts();
        if (normalized === null) {
            setError();
            input.focus();
            return false;
        }
        rows = normalized;
        clearError();
        if (/[^\s,]/.test(input.value)) {
            resetInput();
            renderRows();
            if (event) settingsChanged(input);
        }
        return true;
    }
    input.addEventListener('input', clearError);
    input.addEventListener('keydown', event => {
        if (event.key !== 'Enter') return;
        event.preventDefault();
        addPending(event);
    });
    renderRows();
    return {
        element: E('section', { class: 'asclash-settings-row' }, [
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
        draft() { return pendingPorts() ?? [rows, input.value.trim(), input.value.trim() ? protocol.value : '']; },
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
            E('code', { style: 'overflow-wrap:anywhere;min-width:0;' }, entry),
            _('Remove subnet %s').format(entry),
            () => {
                subnets = subnets.filter(subnet => subnet !== entry);
                renderSubnets();
                settingsChanged(input);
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

    function addPending(event) {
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
            if (event) settingsChanged(input);
        }
        clearInputError();
        return true;
    }

    const add = E('button', { type: 'button', class: 'btn', click: addPending }, _('Add subnet'));
    input.addEventListener('keydown', event => {
        if (event.key !== 'Enter') return;
        event.preventDefault();
        addPending(event);
    });
    input.addEventListener('input', clearInputError);
    const reset = E('button', {
        type: 'button', class: 'btn', click: () => {
            subnets = DEFAULT_DIRECT_SUBNETS.split(',');
            input.value = '';
            clearInputError();
            renderSubnets();
            settingsChanged(input);
        }
    }, _('Restore default subnets'));
    clearInputError();
    renderSubnets();
    const url = E('input', {
        id: 'asclash-direct-subnets-url', type: 'url', class: 'cbi-input-text',
        placeholder: 'https://github.com/owner/repo/blob/main/direct-subnets.txt',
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
    const addSource = E('button', { type: 'button', class: 'btn', click: saveSource }, _('Add'));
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
                            }
                        }
                    }, '↻'),
                    E('button', {
                        type: 'button', class: 'btn', 'aria-label': _('Remove'), title: _('Remove'),
                        style: 'display:inline-grid;place-items:center;flex:none;width:24px;height:24px;padding:0;margin:0;min-height:0;line-height:1;',
                        click: () => {
                            if (url.disabled) return;
                            sources = sources.filter(item => item !== source);
                            renderSources();
                            updateButton();
                            settingsChanged(url);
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
            settingsChanged(url);
        } catch (error) {
            cacheAlert.show(_('Could not save the GitHub subnet link.'), 'error', { detail: error.message || '' });
        } finally {
            url.disabled = false;
            updateButton();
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
    const manualCard = E('section', { class: 'asclash-settings-row' }, [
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
    const githubCard = E('section', { class: 'asclash-settings-row' }, [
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
        draft() { return [subnets, input.value.trim()]; },
        hasUnsavedSources() { return requestedUrl() !== uniqueGithubSubnetLists(currentUrl).join(' '); },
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

function createAdditionalSettings(blockQuic, forceDnsRedirect, useTmpfsRules, showSmartWeights, wanDnsEnabled, wanDnsPort, blockEncryptedDns, sourceState, diagnosticsVisible, profileVisible, fakeIPAssistant, fakeIPCaptureRest, smartGroupNames) {
    const dns = E('div', { class: 'asclash-settings-rows' });
    const settingsContainer = E('div', { class: 'asclash-settings-rows' });

    const row = { class: 'asclash-settings-row' };
    const cardHeaderStyle = 'display:flex;align-items:center;gap:8px;min-width:0;margin:0;';
    const cardDescStyle = SETTINGS_DESCRIPTION_STYLE + 'color:var(--text-color-medium,' + PANEL_MUTED_TEXT + ');';

    const wanDnsCheckbox = E('input', { type: 'checkbox', id: 'wan_dns_enabled' });
    wanDnsCheckbox.checked = !!wanDnsEnabled;

    const wanDnsHelp = E('div', { style: cardDescStyle },
        E('code', '- udp://127.0.0.1:' + (wanDnsPort || '1053')));
    wanDnsHelp.hidden = !wanDnsCheckbox.checked;
    wanDnsCheckbox.addEventListener('change', () => { wanDnsHelp.hidden = !wanDnsCheckbox.checked; });
    const wanDnsRow = E('div', row, [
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
    const forceDnsRow = E('div', row, [
        settingsFaq('force-dns-faq',
            E('label', { for: 'force_dns_redirect', style: cardHeaderStyle }, [
                forceDnsCheckbox,
                E('span', {}, _('Force client DNS through the router (TCP/UDP 53)'))
            ]),
            _('Redirects client DNS from ASClash-processed interfaces to the router resolver (dnsmasq must listen on port 53). Router-originated requests, WAN ingress and excluded interfaces are not intercepted. Selected DHCP devices in bypass mode use the separate DNS listener. New port-53 flows take precedence over later firewall redirects. This redirect applies only to port 53.'))
    ]);
    dns.appendChild(forceDnsRow);
    const blockEncryptedDnsCheckbox = E('input', { type: 'checkbox', id: 'block_encrypted_dns' });
    dns.appendChild(E('div', row, [
        settingsFaq('encrypted-dns-faq',
            E('label', { for: 'block_encrypted_dns', style: cardHeaderStyle }, [
                blockEncryptedDnsCheckbox,
                E('span', {}, _('Block DoT and DoQ (TCP/UDP 853)'))
            ]),
            E('div', {}, [
                E('p', {}, _('Blocks external IPv4 DoT and DoQ on port 853 for clients on the detected LAN bridge, including its Wi-Fi clients. Devices selected for direct access and the router itself are exempt.')),
                E('p', {}, _('Use with forced DNS to route ordinary DNS to the router. Clients with a strict Private DNS provider may lose DNS access until they change their settings. This option does not block DoH or IPv6.'))
            ])),
        E('div', { style: cardDescStyle }, _('Blocks external encrypted DNS on port 853 for IPv4 LAN clients. Devices in Direct access are exempt.'))
    ]));
    dns.appendChild(wanDnsRow);
    const quicStatus = E('div', { class: 'asclash-settings-note asclash-settings-policy', role: 'status' });
    dns.appendChild(E('div', row, [
        blockQuicLabel,
        E('div', { style: cardDescStyle },
            _('When enabled, blocks QUIC traffic on UDP port 443. This can improve proxy effectiveness for some services like YouTube.')),
        quicStatus
    ]));

    const tmpfsCheckbox = E('input', {
        'type': 'checkbox',
        'id': 'use_tmpfs_rules'
    });

    const storage = E('div', row, [
        E('label', { for: 'use_tmpfs_rules', style: cardHeaderStyle }, [
            tmpfsCheckbox,
            E('span', {}, _('Store rules and proxy providers in RAM (tmpfs)'))
        ]),
        E('span', { 'style': cardDescStyle },
            _('When enabled, rulesets and proxy-providers directories are placed on tmpfs to extend the lifespan of the NAND chip (at the cost of using RAM). Disable to keep them on persistent storage.'))
    ]);

    const smartWeightsCheckbox = E('input', {
        'type': 'checkbox',
        'id': 'show_smart_weights'
    });
    const smartWeightsRow = E('div', row, [
        E('label', { for: 'show_smart_weights', style: cardHeaderStyle }, [
            smartWeightsCheckbox,
            E('span', {}, _('Show Smart group weights'))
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
        smartWeightsRow.appendChild(bindInstantPreference(smartWeightsCheckbox, 'smart-weights', _('Could not save Smart group weights visibility.')));
    settingsContainer.appendChild(smartWeightsRow);

    blockQuicCheckbox.checked = blockQuic;
    forceDnsCheckbox.checked = forceDnsRedirect;
    blockEncryptedDnsCheckbox.checked = blockEncryptedDns;
    tmpfsCheckbox.checked = useTmpfsRules;

    const sourceToggle = E('input', { type: 'checkbox', id: 'config_source_url_enabled' });
    sourceToggle.checked = sourceState?.urlEnabled === true || sourceState?.mode === 'remote';
    sourceToggle.disabled = !sourceState || sourceState.mode === 'remote';
    const sourceFeedback = bindInstantPreference(sourceToggle, 'source-url-enabled',
        _('Could not save the URL download setting.'), (enabled, feedback) => {
            if (enabled) feedback.append(' ', E('a', { href: L.url('admin', 'services', 'asclash', 'config') }, _('Open Configuration')));
        });
    const light = view_asclash_utils.isLightTheme();
    settingsContainer.appendChild(E('div', row, [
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
        ...(sourceState?.mode === 'remote' ? [E('div', { style: cardDescStyle },
            _('Activate the local configuration before disabling URL downloads.'))] : []),
        sourceFeedback
    ]));
    const profileToggle = E('input', { type: 'checkbox', id: 'show_subscription_profile' });
    profileToggle.checked = profileVisible;
    const profileFeedback = bindInstantPreference(profileToggle, 'subscription-profile',
        _('Could not save subscription device profile visibility.'));
    settingsContainer.appendChild(E('div', row, [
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
    const strategy = E('div', { style: 'margin-top:10px;padding-top:10px;border-top:1px solid ' + PANEL_BORDER + ';' }, [
        E('label', { for: captureRest.id, style: cardHeaderStyle }, [
            captureRest, E('span', {}, _('Route remaining domains through Mihomo (rule preview)'))
        ]),
        E('div', { style: cardDescStyle },
            _('An add-on for the Fake-IP assistant. It changes the proposed DNS filter only when you preview rule mode in the local editor. This switch does not change the active configuration.')),
        E('div', { style: cardDescStyle },
            _('The assistant proposes real-ip for eligible DIRECT domains and ends the filter with MATCH,fake-ip instead of MATCH,real-ip. Domains that did not match an earlier filter entry get a Fake-IP. Their connections reach Mihomo, which still chooses the route using rules.')),
        E('div', { style: cardDescStyle },
            _('In Configuration, preview the Fake-IP filter in rule mode, accept the result into the draft, then save the configuration. Restart the core if you change the Fake-IP interception mode.')),
        E('div', { style: cardDescStyle },
            _('This option does not change IPv4 address interception. In selective mode, connections to real IPv4 addresses can still reach Mihomo through CIDR or AND rules, even without a DNS lookup. Manual and GitHub-imported subnets under Traffic that bypasses the core take precedence.'))
    ]);
    strategy.hidden = !assistant.checked;
    const assistantFeedback = bindInstantPreference(assistant, 'fakeip-assistant', saveError, enabled => { strategy.hidden = !enabled; });
    const strategyFeedback = bindInstantPreference(captureRest, 'fakeip-capture-rest', saveError);
    settingsContainer.appendChild(E('div', row, [
        E('label', { for: assistant.id, style: cardHeaderStyle }, [
            assistant, E('span', {}, _('Fake-IP filter assistant'))
        ]),
        E('div', { style: cardDescStyle },
            _('Enables preview of a proposed domain filter for whitelist or rule in the local editor. You can review it before accepting it into the draft. Enabling the assistant does not change the running configuration.')),
        strategy,
        assistantFeedback,
        strategyFeedback
    ]));
    const diagnosticsToggle = E('input', { type: 'checkbox', id: 'show_diagnostics_tab' });
    diagnosticsToggle.checked = diagnosticsVisible !== false;
    diagnosticsToggle.disabled = diagnosticsVisible === null;
    const diagnosticsFeedback = bindInstantPreference(diagnosticsToggle, 'diagnostics-tab',
        _('Could not change the Diagnostics tab visibility.'), (visible, feedback) => {
            updateDiagnosticsMenu(visible);
            if (visible) feedback.append(' ', E('a', { href: L.url('admin', 'services', 'asclash', 'diagnostics') }, _('Open Diagnostics')));
        });
    settingsContainer.appendChild(E('div', row, [
        E('label', { for: diagnosticsToggle.id, style: cardHeaderStyle }, [
            diagnosticsToggle, E('span', {}, _('Show the Diagnostics tab'))
        ]),
        E('div', { style: cardDescStyle },
            _('Shows checks for the core, firewall, DNS and device bypass. Applies immediately. The menu updates on the next page load without restarting Clash.')),
        diagnosticsFeedback
    ]));
    return { dns, storage, preferences: settingsContainer, quicStatus };
}

function updateInterfaceCheckboxes(selector, mode, settings, autoDetectEnabled) {
    const detectedInterface = mode === 'explicit' ? settings.detectedLan : settings.detectedWan;
    const selected = interfacesForMode(mode, settings, autoDetectEnabled);
    selector.querySelectorAll('input[type="checkbox"]').forEach(checkbox => {
        checkbox.checked = selected.includes(checkbox.value);
        const label = checkbox.nextElementSibling;
        const automatic = autoDetectEnabled && checkbox.value === detectedInterface;
        label.style.borderColor = automatic ? '#28a745' : checkbox.checked ? '#0066cc' : PANEL_BORDER_ITEM;
        label.style.backgroundColor = automatic ? PANEL_AUTO_BG : checkbox.checked ? PANEL_CHK_BG : PANEL_ITEM_BG;
        label.style.color = PANEL_TEXT;
        label.querySelector('.auto-indicator')?.remove();
        if (automatic) {
            label.appendChild(E('span', {
                'class': 'auto-indicator',
                'style': 'margin-left: 4px; font-size: 10px; color: #28a745; font-weight: bold;'
            }, '● ' + _('AUTO')));
        }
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
            L.resolveDefault(fs.read('/opt/clash/config.yaml').then(view_asclash_utils.extractSmartGroupNames), null)
        ]);
    },

    render: async function(data) {
        const [interfaces, form, sourceState, diagnosticsVisible, smartWeightsPreference = '', profilePreference = '', fakeIPAssistant = '', fakeIPCaptureRest = '', smartGroupNames = null] = data;
        if (form.busy) return renderSettingsBusy();
        if (form.error) return E('div', { class: 'alert-message error', role: 'alert' }, form.error);
        const { settings, settingsRevision } = form;
        const settingsBaseline = { revision: settingsRevision };

        const light = view_asclash_utils.isLightTheme();
        if (!light) {
            PANEL_TEXT = 'inherit';
            PANEL_MUTED_TEXT = 'rgba(255,255,255,0.55)';
            PANEL_INPUT_STYLE = 'color: inherit; border-color: rgba(255,255,255,0.25);';
            PANEL_CARD_BG = 'rgba(255,255,255,0.05)';
            PANEL_ITEM_BG = 'rgba(255,255,255,0.04)';
            PANEL_SEL_BG = 'rgba(0,102,204,0.2)';
            PANEL_AUTO_BG = 'rgba(40,167,69,0.15)';
            PANEL_CHK_BG = 'rgba(0,102,204,0.25)';
            PANEL_BORDER = 'rgba(255,255,255,0.15)';
            PANEL_BORDER_ITEM = 'rgba(255,255,255,0.1)';
            PANEL_STATUS_BG = 'rgba(0,102,204,0.08)';
            PANEL_STATUS_GREEN = 'rgba(40,167,69,0.1)';
            PANEL_STATUS_TEXT_GREEN = '#75b798';
        }

        const selectedInterfaces = interfacesForMode(settings.mode, settings,
            settings.mode === 'explicit' ? settings.autoDetectLan : settings.autoDetectWan);
        const [lan, wan, currentProxyMode, dhcpDevices] = await Promise.all([
            L.resolveDefault(detectLanBridge(), null),
            L.resolveDefault(detectWanInterface(), null),
            settings.proxyMode || detectCurrentProxyMode(),
            getPermanentDhcpDevices().catch(error => {
                console.warn('Failed to read static DHCP reservations:', error.message || error);
                return null;
            })
        ]);
        let detectedLanBridge = lan;
        let detectedWanInterface = wan;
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
            smartGroupNames
        );
        const directSubnetsSection = createDirectSubnetsSection(settings.directSubnets, settings.directSubnetsUrl, settingsBaseline);
        const directSourcePortsSection = createDirectSourcePortsSection(settings.directSourcePorts);
        const deviceDirectSection = createDeviceDirectSection(
            dhcpDevices ?? [],
            settings.deviceBypassIPs || [],
            dhcpDevices !== null
        );
        const readSelectedInterfaces = () => Array.from(interfaceSelector.querySelectorAll('input[type="checkbox"]:checked'), checkbox => checkbox.value);
        const { dns, storage } = additionalSettings;
        const readNetworkDraft = () => ({
            mode: modeSelector.querySelector('input[name="interface_mode"]:checked').value,
            savedProxyMode: proxyModeSelectForTun?.value ?? 'tproxy',
            savedTunStack: tunStackSection.querySelector('#tun-stack-select')?.value ?? 'system',
            autoDetectLan: autoDetectOptions.querySelector('#auto_detect_lan').checked,
            autoDetectWan: autoDetectOptions.querySelector('#auto_detect_wan').checked,
            blockQuic: dns.querySelector('#block_quic').checked,
            forceDnsRedirect: dns.querySelector('#force_dns_redirect').checked,
            useTmpfsRules: storage.querySelector('#use_tmpfs_rules').checked,
            wanDnsEnabled: dns.querySelector('#wan_dns_enabled').checked,
            blockEncryptedDns: dns.querySelector('#block_encrypted_dns').checked,
            selected: readSelectedInterfaces(),
            selectedDirectDevices: deviceDirectSection.getSelectedDevices()
        });
        const readDraft = ({ selectedDirectDevices, ...network } = readNetworkDraft()) => JSON.stringify([
            network, selectedDirectDevices?.map(device => device.ip).sort(),
            directSubnetsSection.draft(), directSourcePortsSection.draft()
        ]);
        let savedDraft = readDraft();
        const draftNotice = E('span', { class: 'asclash-settings-draft', role: 'status', hidden: '' }, _('Unsaved changes'));
        const updateDraftStatus = () => {
            draftNotice.hidden = readDraft() === savedDraft && !directSubnetsSection.hasUnsavedSources();
        };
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
                    const desc = interfaceSelector.querySelector('.cbi-section-descr');
                    title.textContent = _('Select interfaces to process');
                    desc.textContent = _('Traffic from these interfaces will be processed by the proxy.');
                } else {
                    lanContainer.style.display = 'none';
                    wanContainer.style.display = 'block';

                    const title = interfaceSelector.querySelector('h3');
                    const desc = interfaceSelector.querySelector('.cbi-section-descr');
                    title.textContent = _('Select interfaces to exclude');
                    desc.textContent = _('Traffic from these interfaces will bypass the proxy (direct routing).');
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
                    const network = readNetworkDraft();
                    const { mode, savedProxyMode, savedTunStack, autoDetectLan, autoDetectWan, blockQuic, forceDnsRedirect,
                        useTmpfsRules, wanDnsEnabled, blockEncryptedDns, selected, selectedDirectDevices } = network;
                    const settingsRevision = settingsBaseline.revision;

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
                    const submittedDraft = readDraft(network);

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
                        showSaveError
                    );

                    if (success) {
                        savedDraft = submittedDraft;
                        if (success.settingsRevision) settingsBaseline.revision = success.settingsRevision;
                        Object.assign(settings, success.interfaceSettings);
                        settings.blockQuic = blockQuic;
                        renderQuicPolicyStatus(additionalSettings.quicStatus, settings.blockQuic, activeQuic);
                        restartPending ||= success.needsRestart;
                        showSaveFeedback(success.changed ? _('Settings saved.') : _('No settings or configuration changes to save.'));
                        directSubnetsSection.saved(directSubnetsUrl);
                        settingsChanged(directSubnetsSection.input);
                        if (modeSelector.querySelector('input[name="interface_mode"]:checked').value === mode)
                            updateCurrentStatus(mode, autoDetectLan, autoDetectWan, selected, detectedLanBridge, detectedWanInterface);
                    }
                } catch (e) {
                    showSaveError(_('Failed to save settings: %s').format(e.message));
                } finally {
                    updateDraftStatus();
                    saveButton.disabled = false;
                    restartButton.disabled = false;
                    saveButton.textContent = _('Save Settings');
                }
            }
        }, _('Save Settings'));

        const clearButton = E('button', {
            'type': 'button',
            'class': 'btn',
            'style': 'max-width:100%;white-space:normal;',
            'click': function() {
                const checkboxes = interfaceSelector.querySelectorAll('input[type="checkbox"]:checked');
                checkboxes.forEach(function(cb) {
                    cb.checked = false;
                    const label = cb.nextElementSibling;
                    if (label.querySelector('.auto-indicator')) return;
                    label.style.borderColor = PANEL_BORDER_ITEM;
                    label.style.backgroundColor = PANEL_ITEM_BG;
                    label.style.color = PANEL_TEXT;
                });
                settingsChanged(interfaceSelector);
            }
        }, _('Clear All Interfaces'));
        interfaceSelector.appendChild(E('div', { class: 'asclash-settings-actions', style: 'margin-top:8px;' }, clearButton));

        const restartButton = E('button', {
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
                    const selected = readSelectedInterfaces();
                    updateCurrentStatus(currentMode, currentAutoDetectLan, currentAutoDetectWan, selected, detectedLanBridge, detectedWanInterface);
                } catch (e) {
                    serviceAlert.show(_('Failed to restart Clash service: %s').format(e.message), 'error');
                } finally {
                    restartButton.disabled = false;
                    saveButton.disabled = false;
                }
            }
        }, _('Restart Service'));

        const buttonContainer = E('div', { class: 'asclash-settings-fields' }, [
            E('p', { class: 'asclash-settings-explanation' },
                _('Save network settings before restarting. The alerts show when a restart is needed.')),
            E('div', { class: 'asclash-settings-actions' }, [draftNotice, saveButton, restartButton]),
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

                    const manualOnly = manualInterfaces.filter(iface => iface !== detectedLan);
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

                    const manualOnly = manualInterfaces.filter(iface => iface !== detectedWan);
                    if (manualOnly.length > 0) {
                        statusLines.push(_('Manual exclusions: %s').format(manualOnly.join(', ')));
                    }
                    if (!autoDetectWan && manualInterfaces.length === 0) {
                        statusLines.push(_('No exclusions configured'));
                    }
                }

                statusElement.innerHTML = '';
                statusLines.forEach((line, index) => {
                    if (index > 0) {
                        statusElement.appendChild(E('br'));
                    }
                    statusElement.appendChild(document.createTextNode(line));
                });
            }

            if (lanDetectionInfo)
                lanDetectionInfo.textContent = '💡 ' + (detectedLan
                    ? _('Available LAN bridge: %s').format(detectedLan) : _('No LAN bridge detected'));
            if (wanDetectionInfo)
                wanDetectionInfo.textContent = '💡 ' + (detectedWan
                    ? _('Available WAN interface: %s').format(detectedWan) : _('No WAN interface detected'));
        }

        const statusSection = E('div', {
            'class': 'cbi-section',
            'style': 'margin:8px 0;padding:0;border:1px solid ' + PANEL_BORDER + ';border-radius:5px;overflow:hidden;font-size:12px;'
        }, [
            E('div', {
                'style': 'padding: 8px 12px; background: ' + PANEL_STATUS_BG + '; border-left: 4px solid #0066cc;'
            }, [
                E('span', { 'style': 'color: #0066cc;' }, '📋 '),
                E('span', {
                    'id': 'current-status',
                    'style': 'color: #0066cc; font-weight: bold;'
                })
            ])
        ]);

        setTimeout(() => {
            updateCurrentStatus(settings.mode, settings.autoDetectLan, settings.autoDetectWan, selectedInterfaces, detectedLanBridge, detectedWanInterface);
        }, 100);

        proxyModeSection.appendChild(tunStackSection);
        const interfaceSection = E('section', { class: 'asclash-settings-row' }, [
            settingsFaq('interfaces-faq',
                E('h3', { style: SETTINGS_HEADING_STYLE + 'margin:0;' }, _('Interfaces')),
                E('div', {}, [
                    E('p', {}, _('In Exclude mode, ASClash processes eligible interfaces except the selected ones. Enable automatic WAN detection if the uplink name can change.')),
                    E('p', {}, _('In Explicit mode, ASClash processes only the selected interfaces. Automatic LAN detection adds the detected bridge. Select guest networks separately if they also need proxy processing.'))
                ])),
            E('div', { class: 'cbi-section-descr', style: SETTINGS_DESCRIPTION_STYLE }, _('Choose how to handle network interfaces for proxy processing.')),
            statusSection,
            settingsDisclosure(_('Interface Processing Mode'), [modeSelector, autoDetectOptions, interfaceSelector], SETTINGS_LABEL_STYLE)
        ]);
        let offloadSummary = _('Not checked');
        const offloadPanel = createFlowOffloadControls(text => { offloadSummary = text; });
        const view = E([
            E('style', {}, `
                .asclash-subnet-source-rows { display:grid;gap:6px;min-width:0; }
                .asclash-subnet-source-rows:empty { display:none; }
                .asclash-settings-page {
                    min-width:0;color:${PANEL_TEXT};overflow-wrap:anywhere;
                    --asclash-settings-border:var(--border-color-medium,${PANEL_BORDER});
                    --asclash-settings-divider:var(--border-color-low,${PANEL_BORDER_ITEM});
                    --asclash-settings-muted:var(--text-color-medium,${PANEL_MUTED_TEXT});
                }
                .asclash-settings-page input, .asclash-settings-page select,
                .asclash-settings-page button { box-sizing:border-box;max-width:100%; }
                .asclash-settings-page input:is([type=checkbox],[type=radio]) { width:auto;flex:none; }
                .asclash-settings-page button { white-space:normal;overflow-wrap:anywhere; }
                .asclash-settings-page [hidden] { display:none !important; }
                .asclash-settings-scroll-start { height:1px; }
                .asclash-settings-nav { position:sticky;top:var(--asclash-settings-sticky-top, 0px);height:0;z-index:5; }
                .asclash-settings-nav-surface {
                    position:absolute;inset:0 0 auto;display:flex;justify-content:center;padding:6px;
                    border:1px solid var(--asclash-settings-border);border-radius:6px;
                    background:${light ? 'rgba(250,250,250,.96)' : 'rgba(36,36,36,.96)'};
                    background:color-mix(in srgb,var(--background-color-high,${light ? '#fafafa' : '#242424'}) 95%,transparent);
                    backdrop-filter:blur(8px);
                }
                .asclash-settings-nav select { min-width:0;max-width:100%; }
                .asclash-settings-group {
                    display:grid;gap:8px;min-width:0;padding:12px;border:1px solid var(--asclash-settings-border);
                    border-radius:6px;background:var(--background-color-high,${PANEL_CARD_BG});
                    scroll-margin-top:calc(var(--asclash-settings-sticky-top, 0px) + 4rem);
                    margin:0 0 12px;
                }
                .asclash-settings-group > h2 { margin:0;font-size:1.18rem;line-height:1.35; }
                details.asclash-settings-group { display:block;padding:0; }
                .asclash-settings-group-summary {
                    position:relative;display:grid;gap:5px;padding:12px 34px 12px 12px;
                    list-style:none;cursor:pointer;border-radius:6px;
                }
                .asclash-settings-group-summary::-webkit-details-marker { display:none; }
                .asclash-settings-group-summary::after {
                    content:'';position:absolute;inset-inline-end:14px;top:17px;width:8px;height:8px;
                    border:solid currentColor;border-width:0 1.5px 1.5px 0;transform:rotate(-45deg);
                }
                .asclash-settings-group[open] > summary::after { transform:rotate(45deg); }
                .asclash-settings-group-summary:hover { background:var(--background-color-medium,${PANEL_SEL_BG}); }
                .asclash-settings-group-summary:focus-visible {
                    outline:2px solid var(--primary-color-high,currentColor);outline-offset:-2px;
                }
                .asclash-settings-group-title { font-size:1.18rem;line-height:1.35;font-weight:600; }
                .asclash-settings-group-content {
                    display:grid;gap:8px;min-width:0;padding:10px 12px;border-top:1px solid var(--asclash-settings-border);
                }
                .asclash-settings-group:not([open]) > .asclash-settings-group-content { display:none; }
                .asclash-settings-group-content > .cbi-section { margin:0 !important;min-width:0; }
                .asclash-settings-summary-values { color:var(--asclash-settings-muted);font-size:13px; }
                .asclash-settings-fields { display:grid;gap:8px;min-width:0; }
                .asclash-settings-rows { display:grid;min-width:0; }
                .asclash-settings-row {
                    display:grid;gap:5px;min-width:0;margin:0;padding:9px 0;
                    border-bottom:1px solid var(--asclash-settings-divider);
                }
                .asclash-settings-row:last-child { border-bottom:0; }
                .asclash-settings-explanation { margin:0;color:var(--asclash-settings-muted); }
                .asclash-settings-actions, .asclash-settings-policy {
                    display:flex;align-items:center;flex-wrap:wrap;gap:6px 10px;min-width:0;
                }
                .asclash-settings-actions { justify-content:center; }
                .asclash-settings-draft {
                    font-weight:600;color:${light ? '#795000' : '#ffd078'};
                }
                .asclash-settings-page .asclash-settings-action-button {
                    border:1px solid currentColor;
                    color:var(--primary-color-high,${light ? '#1765ad' : '#80c4ff'});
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
                    list-style:none; cursor:pointer;padding:6px 0;font-weight:600;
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
            `),
            renderSettingsLayout([
                { key: 'interception', title: _('Traffic interception'),
                    description: _('Choose how TCP and UDP reach Mihomo and which interfaces ASClash processes.'),
                    selected: () => {
                        const names = readSelectedInterfaces();
                        return [
                            view_asclash_utils.proxyModeLabel(proxyModeSelectForTun?.value || currentProxyMode),
                            (modeSelector.querySelector('input[name="interface_mode"]:checked')?.value || settings.mode) === 'explicit'
                                ? _('Selected interfaces only') : _('All except excluded interfaces'),
                            names.length > 0 ? names.slice(0, 2).join(', ') + (names.length > 2 ? ' +' + (names.length - 2) : '') : ''
                        ].filter(Boolean);
                    },
                    content: [proxyModeSection, interfaceSection] },
                { key: 'dns', title: _('DNS and QUIC'),
                    description: _('Choose how the router handles client DNS and QUIC traffic.'),
                    selected: () => [
                        dns.querySelector('#force_dns_redirect').checked ? _('Forced DNS on') : _('Forced DNS off'),
                        dns.querySelector('#wan_dns_enabled').checked ? _('WAN DNS on') : _('WAN DNS off'),
                        dns.querySelector('#block_encrypted_dns').checked ? _('DoT and DoQ blocked') : _('DoT and DoQ allowed'),
                        dns.querySelector('#block_quic').checked ? _('QUIC blocked') : _('QUIC allowed')
                    ],
                    content: [additionalSettings.dns] },
                { key: 'bypass', title: _('Traffic that bypasses the core'),
                    description: _('Select devices, destination subnets and source ports that bypass Mihomo.'),
                    selected: () => {
                        const devices = deviceDirectSection.getSelectedDevices();
                        return [
                            devices ? _('Devices: %d').format(devices.length) : _('Device selection unavailable'),
                            _('Subnets: %d').format(directSubnetsSection.countSubnets()),
                            _('GitHub sources: %d').format(directSubnetsSection.requestedUrl().split(/\s+/).filter(Boolean).length),
                            _('Source ports: %d').format(directSourcePortsSection.countPorts())
                        ];
                    },
                    content: [deviceDirectSection.element, ...directSubnetsSection.cards, directSourcePortsSection.element] },
                { key: 'performance', title: _('Performance'),
                    description: _('Configure flow offload and where rule and provider files are stored.'),
                    selected: () => [_('Flow offload'), offloadSummary, storage.querySelector('#use_tmpfs_rules').checked
                        ? _('Lists stored in RAM') : _('Lists stored on disk')],
                    content: [offloadPanel, storage] },
                { key: 'preferences', title: _('Interface and assistants'),
                    description: _('Choose which LuCI tools, helpers and configuration options are visible.'),
                    selected: () => [
                        diagnosticsVisible === null ? _('Diagnostics visibility unavailable')
                            : additionalSettings.preferences.querySelector('#show_diagnostics_tab').checked ? _('Diagnostics shown') : _('Diagnostics hidden'),
                        additionalSettings.preferences.querySelector('#fakeip-assistant').checked
                            ? _('Fake-IP assistant on') : _('Fake-IP assistant off')
                    ],
                    content: [
                        E('p', { class: 'asclash-settings-note' }, _('Applies immediately. No service restart is needed.')),
                        additionalSettings.preferences
                    ] },
                { key: 'apply', title: _('Saving and restarting'), content: [buttonContainer] }
            ], view_asclash_utils.createVersionFooter(), updateDraftStatus)
        ]);

        return view;
    },

    handleSave: null,
    handleSaveApply: null,
    handleReset: null
});

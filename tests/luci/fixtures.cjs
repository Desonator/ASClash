// Executed inside a fresh browser document with no access to router RPC.
module.exports = async function mount({ name, source, utils, kernel, dict }) {
    function E(tag, attrs, content) {
        if (Array.isArray(tag)) {
            content = tag;
            tag = null;
        } else if (attrs instanceof Node || Array.isArray(attrs) || typeof attrs === 'string') {
            content = attrs;
            attrs = {};
        }
        const el = tag ? document.createElement(tag) : document.createDocumentFragment();
        for (let [k, v] of Object.entries(attrs || {}))
            if (typeof v === 'function') el.addEventListener(k, v);
            else if (v != null) el.setAttribute(k, v);
        for (let c of [content].flat(Infinity)) if (c != null) el.append(c);
        return el;
    }
    String.prototype.format = function (...args) {
        return this.replace(/%[ds]/g, () => args.shift());
    };
    const L = {
            Class: { extend: (x) => x },
            resolveDefault: (x, y) => Promise.resolve(x).catch(() => y),
            url: () => ''
        },
        rpc = { declare: () => () => {} },
        _ = (s) => dict[s] || s;
    const u = new Function('L', 'rpc', 'E', '_', utils)(L, rpc, E, _);
    u.bumpRpcTimeout = () => {};
    const main = document.querySelector('main');
    Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: { writeText: async (text) => (window.copied = text) }
    });
    function load(mocks, code = source) {
        return new Function(...Object.keys(mocks), code)(...Object.values(mocks));
    }
    if (name === 'status') {
        window.running = true;
        let count = 0;
        Object.assign(u, {
            getClashRunning: async () => running,
            runClashServiceAction: async (a, show) => {
                running = a !== 'stop';
                show(a, 'success');
                return running;
            },
            detectMihomoArchitecture: async () => 'arm64',
            findMihomoReleaseAsset: () => ({}),
            checkASClashPackageUpdate: async () => u.ASCLASH_VERSION
        });
        window.fetch = async () => ({ ok: true, json: async () => ({ tag_name: 'v1.19.35', assets: [] }) });
        const fs = {
            exec: async (path, args) => ({
                code: path === '/bin/sh' && !running ? 1 : 0,
                stdout:
                    args[0] === 'version' ? '{"version":"v1.19.35"}\n200' :
                    args[0] === 'source' ? '{"mode":"manual"}' :
                    window.candidate && args[0] === 'pending' ? 'test|MetaCubeX/mihomo|true' :
                    window.candidate && args[0] === 'editor' ? 'a'.repeat(64) + '\nmode: rule\n' :
                    path === '/usr/sbin/nft'
                        ? 'chain traffic_observation { # handle 1\ncounter packets ' +
                          ++count +
                          ' bytes 2345 comment "asclash-observed-core"\ncounter packets ' +
                          count +
                          ' bytes 678 comment "asclash-observed-direct"\n}'
                        : args[0] === 'weights'
                          ? JSON.stringify({
                                weights: {
                                    'Amsterdam · NL': 94.8,
                                    'Frankfurt · DE': 82,
                                    'Stockholm · SE': 67.7,
                                    'London · UK': 52,
                                    'Madrid · ES': 24,
                                    'Warsaw · PL': null
                                }
                            }) + '\n200'
                          : path.endsWith('asclash-update')
                            ? 'idle'
                            : path === '/bin/sh'
                              ? '100:200'
                              : ''
            })
        };
        const coreIdentity = {
            OFFICIAL_REPO: 'MetaCubeX/mihomo',
            PRIZRAK_REPO: 'legiz-ru/Prizrak-Core',
            REPO_PATTERN: /.+/,
            coreName: () => 'Mihomo',
            coreIcon: () => '',
            installedStatus: async () => ({
                installed: true,
                kind: 'mihomo',
                version: window.installedVersion || 'v1.19.35',
                repo: 'MetaCubeX/mihomo'
            }),
            readRepository: async () => 'MetaCubeX/mihomo'
        };
        const mocks = { L, E, _, dashboard: { openDashboard: () => { window.panelOpened = true; } }, view: { extend: (x) => x }, view_asclash_utils: u, rpc, fs, coreIdentity };
        mocks.view_asclash_kernel = load(mocks, kernel);
        const api = load(mocks);
        window.data = {
            proxyMode: 'redirect_tproxy',
            isWhitelistMode: true,
            whitelistSummary: 'entries|1204\nprovider|Streaming|1098\nprovider|Video|106',
            groupedSummary:
                'Telegram|tcp|443, 8443|13|test|13\nTelegram|udp|10000-20000|13|test|13\nMedia|*|443|7|test2|7',
            directStatus: { total: '432', rows: [{ source: 'example/video.txt', count: '432' }] },
            configContent: '',
            smartGroupNames: ['Auto'],
            showSmartWeights: true
        };
        window.render = () => main.replaceChildren(api.render(data));
        render();
    }
    if (name === 'settings') {
        // Replace only the network and save boundaries. Keep the real draft, DOM and validation.
        const mocks = {
            L,
            E,
            _,
            view: { extend: (x) => x },
            view_asclash_utils: u,
            rpc,
            fs: { exec: async () => ({ code: 0, stdout: '' }) },
            uci: {
                load: async () => {},
                sections: () => [{ ip: '192.168.1.12', mac: '10:11:12:13:14:15', name: 'TV' }]
            }
        };
        const api = load(
            mocks,
            source.replace(
                'return view.extend({',
                `
detectLanBridge=async()=> 'br-lan'; detectWanInterface=async()=> 'wan';
saveSettings = async (...args) => {
    if (window.fail) {
        args.at(-1)('Conflict');
        return false;
    }
    return {changed: true, needsRestart: true};
};
window.iface=createInterfaceEntry;
return view.extend({`
            )
        );
        const settings = {
            mode: 'exclude',
            autoDetectLan: true,
            autoDetectWan: true,
            detectedLan: 'br-lan',
            detectedWan: 'wan',
            includedInterfaces: [],
            excludedInterfaces: ['lo'],
            proxyMode: 'redirect_tproxy',
            tunStack: 'system',
            blockQuic: false,
            forceDnsRedirect: true,
            useTmpfsRules: true,
            wanDnsEnabled: true,
            wanDnsPort: '1053',
            directSubnets: '192.0.2.0/24',
            directSubnetsUrl: 'https://raw.githubusercontent.com/example/lists/main/ipv4.txt',
            deviceBypassIPs: ['192.168.1.12'],
            directSourcePorts: 'udp:6881'
        };
        main.append(
            await api.render([
                [
                    'br-lan',
                    'br-guest',
                    'wan',
                    'lo',
                    'eth0',
                    'lan1',
                    'lan2',
                    'wg0',
                    'pppoe-wan',
                    'wg-long-name-12',
                    ...Array.from({ length: 128 }, (_, i) => 'eth0.' + i)
                ].map(window.iface),
                { settings, settingsRevision: 'r1' },
                {},
                true,
                '',
                '',
                '',
                '',
                []
            ])
        );
    }
    if (name === 'config') {
        window.stages = {};
        window.previewCalls = 0;
        window.running = true;
        Object.assign(u, {
            writeFile: async (path, yaml) => { window.stages[path] = yaml; },
            discardStagedConfig: async path => { delete window.stages[path]; },
            getClashRunning: async () => running,
            runClashServiceAction: async (a) => (running = a !== 'stop')
        });
        const mocks = {
            L,
            E,
            _,
            view: { extend: (x) => x },
            view_asclash_utils: u,
            coreIdentity: {
                coreName: () => 'Mihomo',
                coreIcon: () => E('span', {}, '◈'),
                installedStatus: async () => ({ installed: true, kind: 'mihomo', version: 'v1.19.35' })
            },
            dashboard: { openDashboard: () => {} },
            fs: {
                read: async path => window.stages[path],
                exec: async (file, args) => {
                    if (args[0] === 'preview-yaml') {
                        window.previewCalls++;
                        if (window.failPreview) return { code: 1 };
                        if (window.pausePreview) await new Promise(resolve => { window.finishPreview = resolve; });
                        window.previewMode = args[2];
                        window.stages[args[1]] += '\nrouting-mark: 2\n';
                        return { code: 0 };
                    }
                    return { code: 0,
                    stdout: JSON.stringify({
                        mode: 'whitelist',
                        currentMode: 'blacklist',
                        entries: ['+.example.org'],
                        complete: true,
                        issues: [],
                        profile: {},
                        automatic: { model: 'Redmi AX6S' }
                    }) };
                }
            }
        };
        const api = load(mocks);
        window.yaml =
            '# ASClash · AX6S\nmode: rule\nlog-level: info\nipv6: false\n\ndns:\n  enable: true\n  listen: 127.0.0.1:7874\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/16\n  nameserver:\n    - https://dns.example/dns-query\n\ntun:\n  enable: true\n  device: clash-tun\n  auto-route: false\n  auto-redirect: false\n  auto-detect-interface: false\n\nrules:\n  - DOMAIN-SUFFIX,example.org,DIRECT\n  - MATCH,PROXY\n';
        const state = {
            mode: 'manual',
            urlEnabled: true,
            profileVisible: true,
            fakeIPAssistant: true,
            routerTime: '2026-12-21 12:00',
            profile: { url: 'https://example.org/list' }
        };
        const remote = { yaml: 'mode: global\n', url: state.profile.url, hours: 24 };
        main.append(await api.render([yaml, state, null, remote, 'test']));
    }
    if (name === 'log') {
        const messages = [
            'clash[34]: Configuration loaded',
            'clash-rules[42]: Firewall policy applied',
            'clash[34]: WARN[0000] DNS upstream timeout',
            'clash-hotplug[63]: Interface wan is up',
            'clash[34]: DNS listening on 127.0.0.1:7874',
            'asclash-fw4[54]: Unable to read rule set',
            'clash-rules[42]: Updated 128 routes',
            'clash[34]: Ready'
        ];
        window.rows = Array.from(
            { length: 80 },
            (_, i) =>
                'Tue Dec  8 21:' +
                String(10 + Math.floor(i / 60)).padStart(2, '0') +
                ':' +
                String(i % 60).padStart(2, '0') +
                ' 2026 daemon.' +
                (i % 8 === 5 ? 'err' : 'info') +
                ' ' +
                messages[i % 8]
        );
        rows[3] += 'x'.repeat(450);
        window.reads = 0;
        const mocks = {
            L,
            E,
            _,
            view: { extend: (x) => x },
            view_asclash_utils: u,
            poll: { add: (f) => (window.refresh = f), remove: () => {} },
            fs: {
                exec_direct: async () => {
                    reads++;
                    if (window.fail) throw Error('RPC unavailable');
                    return rows.join('\n');
                }
            }
        };
        const api = load(mocks);
        main.append(api.render('/sbin/logread'));
    }
    if (name === 'diagnostics') {
        const auto = 'migrate|1729999100|2048|0|1|0|0|0|1';
        const disk = 'usage|core|59000\nusage|ui|5200\nusage|library|1800\nusage|other|18\n';
        const history = disk + 'last|' + auto + '\nevent|' + auto + '\n';
        window.maintenanceCalls = [];
        window.fail = false;
        const mockFs = {
            async read(file) {
                if (file.endsWith('/asclash-list-diagnostics.txt')) return window.listReport || 'cycle|complete|1730000000|update\nnft|full|live-shape-changed|2\ntiming|firewall_nft_commit|30|2|0';
                if (file === '/tmp/asclash-maintenance.last')
                    return history + 'review|config|901|.config-upgrade-conflict.ABC123\nresult|1730000000|0|0';
                if (file.endsWith('/settings')) {
                    if (window.fail) throw Error('RPC unavailable');
                    return 'PROXY_MODE=mixed\nBLOCK_ENCRYPTED_DNS=true\nDEVICE_BYPASS_IPS=192.168.1.111\nWAN_DNS_ENABLED=true';
                }
                return '';
            },
            async exec(file, args) {
                let stdout = '';
                if (file.endsWith('/asclash-operations')) {
                    if (args.join(' ') !== 'status') throw new Error('Read-only diagnostics expected');
                    return { code: 0, stdout: 'binary=present\nruntime=different\norigin=MetaCubeX/mihomo\nselected=legiz-ru/Prizrak-Core\nmode=remote\nschedule=mismatch\nfailed=1730000000' };
                }
                if (file.endsWith('/asclash-maintenance')) {
                    window.maintenanceCalls.push(args[0]);
                    return { code: 0, stdout: history + (args[0] === 'scan'
                        ? 'safe|obsolete|900|lst/mrs_cache/v1_ipcidr_0123456789abcdef0123456789abcdef.txt\nresult|1730000001|0|0'
                        : 'last|cleanup|1730000002|900|0|0|1|0|0|0\nevent|cleanup|1730000002|900|0|0|1|0|0|0\nresult|1730000002|900|0') };
                }
                if (file === '/sbin/ip')
                    stdout =
                        args[0] === 'rule'
                            ? '1000: from all fwmark 0x1 lookup 100\n1001: from all fwmark 0x3 lookup 101'
                            : args[3] === '100'
                              ? 'local default dev lo'
                              : 'default dev clash-tun';
                if (args.join(' ') === 'list chain inet clash encrypted_dns_block')
                    stdout = 'tcp dport 853 counter packets 3 bytes 180 drop\nct original proto-dst 853 counter packets 5 bytes 300 drop\nudp dport 853 counter packets 0 bytes 0 drop';
                if (args.join(' ') === 'list chains inet')
                    stdout = 'table inet clash {\nchain mangle {}\nchain proxy {}\nchain CLASH_MARK {}\nchain fakeip_guard {}\n}';
                if (args[0] === 'version') stdout = '{}\n200';
                if (args[0] === 'client-route-status' || args[0] === 'fakeip-block-status') {
                    const lan = window.lanBlocked || 3;
                    stdout = (window.routeConflict ? 'mark1|ok\nmark3|conflict\n' : 'mark1|ok\nmark3|ok\n') +
                        'blocked|' + (lan + 7) + '\nblocked-lan|' + lan + '\nblocked-router|7';
                }
                if (args[0] === 'dns-diagnostics')
                    stdout =
                        'target|main|127.0.0.1:53\nprobe|main|udp|truncated|1\nprobe|main|tcp|answer|4\nupstream|main|healthy\ntarget|core|unavailable\ntarget|wan|disabled';
                if (args[0] === 'device-bypass-status') stdout = 'listener|active\ndirect\ndns';
                return { code: 0, stdout };
            }
        };
        Object.assign(u, {
            getClashRunning: async () => true,
            getRecoveryStatus: async () => window.recoveryReport || ({ state: 'stale', checkedAt: Date.now() / 1000 - 3600 })
        });
        const mocks = {
            L,
            E,
            _,
            view: { extend: (x) => x },
            view_asclash_utils: u,
            coreIdentity: {
                coreName: () => 'Mihomo',
                installedStatus: async () => ({ detected: true, kind: 'mihomo', version: 'v1.19.35' })
            },
            fs: mockFs
        };
        const api = load(mocks);
        main.append(api.render(await api.load()));
    }
};

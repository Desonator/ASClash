'use strict';
'require view';
'require fs';
'require view.asclash.utils';
'require view.asclash.kernel';
'require view.asclash.dashboard as dashboard';

view_asclash_utils.bumpRpcTimeout();

const rulesetPath = '/opt/clash/lst/';
const FAKEIP_WHITELIST_SUMMARY_FILENAME = 'fakeip-whitelist-summary.txt';
const GROUPED_FAKEIP_SUMMARY_FILENAME = 'fakeip-port-summary.txt';

const { yamlScalar, extractSmartGroupNames } = view_asclash_utils;

function encodeApiPathSegment(value) {
	return encodeURIComponent(value).replace(/[!'()*]/g, ch => '%' + ch.charCodeAt(0).toString(16).toUpperCase());
}

async function requestSmartGroupWeights(groupName) {
	const result = await fs.exec('/opt/clash/bin/asclash-api', ['weights', encodeApiPathSegment(groupName)]);
    const output = String(result.stdout || '');
    const statusMatch = output.match(/\n(\d{3})\s*$/);
    const httpStatus = statusMatch ? Number(statusMatch[1]) : 0;
    const responseBody = statusMatch ? output.slice(0, statusMatch.index) : output;
    if (httpStatus === 404 || httpStatus === 501) {
        const error = new Error(_('Smart weights are not supported by this Mihomo core.'));
        error.unsupported = true;
        throw error;
    }
    if (result.code !== 0 || httpStatus < 200 || httpStatus >= 300) {
        const helperErrors = {
            3: _('Smart API controller is not configured.'),
            4: _('Mihomo API controller must be bound to loopback.'),
            5: _('The configured API secret contains unsupported line breaks.')
        };
        const error = new Error(helperErrors[result.code] || (result.stderr || '').trim() || _('Smart weights API request failed.'));
        throw error;
    }
    try {
        return JSON.parse(responseBody || '{}');
    } catch (e) {
        throw new Error(_('Smart weights API returned invalid JSON.'));
    }
}

function uniqueSmartWeightRows(payload) {
    let rows = payload && payload.weights;
    if (!Array.isArray(rows) && rows && typeof rows === 'object') {
        rows = Object.entries(rows).map(([name, value]) =>
            value && typeof value === 'object' ? { Name: name, ...value } : { Name: name, Weight: value }
        );
    }
    if (!Array.isArray(rows)) rows = [];

    const unique = new Map();
    for (const row of rows) {
        const name = String((row && (row.Name || row.name || row.Proxy || row.proxy)) || '').trim();
        if (!name) continue;
        const weight = row.Weight != null ? row.Weight : row.weight;
        const previous = unique.get(name);
        if (!previous || (Number(weight) > Number(previous.weight))) {
            unique.set(name, {
                name,
                rank: String(row.Rank || row.rank || ''),
                weight: weight == null ? '' : String(weight)
            });
        }
    }
    return Array.from(unique.values()).sort((a, b) => {
        const weightA = Number(a.weight);
        const weightB = Number(b.weight);
        const validA = Number.isFinite(weightA);
        const validB = Number.isFinite(weightB);

        // Keep rows with an unknown weight at the bottom; otherwise sort by
        // the current numeric weight from highest to lowest.
        if (validA !== validB) return validA ? -1 : 1;
        if (validA && weightA !== weightB) return weightB - weightA;
        return a.name.localeCompare(b.name);
    });
}

const ISO_3166_ALPHA2 = new Set(('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW').split(' '));

function formatSmartServerName(value) {
    const name = String(value || '').trim();
    if (!name) return name;
    const match = name.match(/^([A-Za-z]{2})(?=\s|$)/);
    if (!match) return name;
    const country = match[1].toUpperCase();
    if (!ISO_3166_ALPHA2.has(country)) return name;
    const flagBase = String.fromCodePoint(...Array.from(country, letter => 0x1F1E6 + letter.charCodeAt(0) - 65));
    const flag = `${flagBase}\uFE0F`;
    const remainder = name.slice(match[1].length).split(flagBase).join('').replace(/\s{2,}/g, ' ').trim();
    return remainder ? `${flag} ${remainder}` : flag;
}

function getSmartWeightColor(value) {
    if (value == null || value === '' || !Number.isFinite(Number(value))) return '#8a8a8a';
    const weight = Math.max(0, Math.min(100, Number(value)));
    const red = [220, 53, 69];
    const yellow = [255, 193, 7];
    const green = [40, 167, 69];
    const start = weight <= 50 ? red : yellow;
    const end = weight <= 50 ? yellow : green;
    const ratio = weight <= 50 ? weight / 50 : (weight - 50) / 50;
    const rgb = start.map((channel, index) => Math.round(channel + (end[index] - channel) * ratio));
    return `rgb(${rgb.join(', ')})`;
}

function formatSmartWeight(value) {
    if (value == null || value === '') return '—';
    const weight = Number(value);
    if (!Number.isFinite(weight)) return '—';
    return String(Number(weight.toFixed(2)));
}

function getWhitelistSummaryData(summary) {
    const total = Number(((summary || '').match(/^entries\|(\d+)$/m) || [ '', '0' ])[1]) || 0;
    const providers = (summary || '').split('\n')
        .filter(line => line.startsWith('provider|'))
        .map(line => {
            const [, provider, count] = line.split('|');
            return { provider: provider || '', count: count || '0' };
        })
        .filter(row => row.provider);

    return { total, providers };
}

function compareASClashVersions(left, right) {
    const parse = value => {
        const match = String(value || '').match(/^v?(\d+(?:\.\d+){1,3})(?:[~_-]rc-?(\d+))?$/i);
        return match ? { parts: match[1].split('.').map(Number), rc: match[2] === undefined ? Infinity : Number(match[2]) } : null;
    };
    const a = parse(left);
    const b = parse(right);
    if (!a || !b) return 0;
    const count = Math.max(a.parts.length, b.parts.length);
    for (let i = 0; i < count; i++) {
        const av = a.parts[i] || 0;
        const bv = b.parts[i] || 0;
        if (av !== bv) return av > bv ? 1 : -1;
    }
    return a.rc === b.rc ? 0 : a.rc > b.rc ? 1 : -1;
}

function createASClashUpdateSection([serviceBadges, serviceActions], serviceAlert) {
    const currentVersion = view_asclash_utils.ASCLASH_VERSION;
    const updateHelper = '/opt/clash/bin/asclash-update';
    const busyPhases = ['queued', 'downloading', 'verifying', 'installing'];
    const section = E('div', { class: 'asclash-service' });
    const status = E('span', {
        class: 'asclash-version-status', role: 'status', tabindex: '0', 'aria-live': 'polite'
    });
    const checkButton = E('button', { 'class': 'btn cbi-button-action', 'style': 'margin:0;display:none;max-width:100%;white-space:normal;' }, _('Check for updates'));
    const updateButton = E('button', { 'class': 'btn cbi-button-action', 'style': 'margin:0;display:none;' }, _('Update ASClash'));
    const updateAlert = view_asclash_utils.createInlineAlert(view_asclash_utils.isLightTheme());
    const newProgress = () => view_asclash_utils.createOperationProgress(updateAlert.show, [
        _('The router accepted the command'), _('The ASClash package was downloaded'),
        _('The ASClash package checksum was verified')
    ]);
    let progress = newProgress();
    let availableVersion = null;
    let pollTimer = null;
    let pollInProgress = false;
    const stopPolling = () => {
        if (pollTimer !== null) clearInterval(pollTimer);
        pollTimer = null;
    };
    let reloadScheduled = false;
    let updateObserved = false;

    const help = E('span', { class: 'asclash-version-help', 'aria-hidden': 'true' });
    const symbols = { legacy: 'ⓘ', ok: '✓', attention: '!', available: '↑', pending: '…' };
    const setStatus = (tone, message) => {
        status.setAttribute('data-tone', tone);
        status.textContent = symbols[tone];
        help.textContent = message;
        status.title = 'ASClash · ' + message;
        status.setAttribute('aria-label', message);
    };
    setStatus('pending', _('Checking for ASClash updates…'));

    const showAction = (button, visible) => { button.style.display = visible ? '' : 'none'; };

    async function checkForUpdate() {
        availableVersion = null;
        checkButton.disabled = true;
        updateButton.disabled = true;
        showAction(checkButton, false);
        showAction(updateButton, false);
        setStatus('pending', _('Checking for ASClash updates…'));
        try {
            const latest = await view_asclash_utils.checkASClashPackageUpdate();
            if (latest === 'legacy') {
                setStatus('legacy', _('ASClash 4.9.1.5 is the final Go release for mipsel_24kc. Rust releases do not support this architecture.'));
                return;
            }
            if (!latest) {
                setStatus('attention', _('No compatible ASClash package in the latest release.'));
                showAction(checkButton, true);
                return;
            }
            if (compareASClashVersions(latest, currentVersion) > 0) {
                availableVersion = latest;
                setStatus('available', _('ASClash update available: v%s').format(latest));
                showAction(updateButton, true);
                updateButton.disabled = false;
            } else {
                setStatus('ok', _('ASClash is up to date.'));
            }
        } catch (_error) {
            setStatus('attention', _('Could not check for ASClash updates.'));
            showAction(checkButton, true);
        } finally {
            checkButton.disabled = false;
        }
    }

    async function pollUpdateStatus() {
        if (!section.isConnected) {
            stopPolling();
            return;
        }
        if (document.hidden || pollInProgress) return;
        pollInProgress = true;
        try {
            const result = await fs.exec(updateHelper, ['status']);
            if (result.code !== 0) return;
            const state = String(result.stdout || '').trim().split('|');
            if (!section.isConnected) {
                stopPolling();
                return;
            }
            const phase = state[0] || 'idle';
            const version = state[1] || '';
            if (busyPhases.includes(phase)) {
                updateObserved = true;
                const [message, confirmed] = phase === 'installing' ? [_('Installing ASClash update…'), 3]
                    : phase === 'verifying' ? [_('Verifying ASClash package checksum…'), 2]
                    : [_('Downloading ASClash package…'), 1];
                setStatus('pending', message);
                progress.report(message, '', confirmed);
                showAction(checkButton, false);
                showAction(updateButton, false);
                checkButton.disabled = true;
                updateButton.disabled = true;
            } else if (phase === 'done') {
                // A completed worker leaves its status behind across page loads.
                if (!updateObserved) return phase;
                const needsReload = compareASClashVersions(version, currentVersion) > 0;
                if (needsReload)
                    setStatus('ok', _('ASClash updated to v%s. Reloading page…').format(version));
                else
                    setStatus('ok', _('ASClash is up to date.'));
                progress.showSuccess(needsReload ? _('ASClash updated to v%s. Reloading page…').format(version) : _('ASClash is up to date.'));
                showAction(checkButton, false);
                showAction(updateButton, false);
                checkButton.disabled = true;
                updateButton.disabled = true;
                if (!reloadScheduled && needsReload) {
                    reloadScheduled = true;
                    setTimeout(() => window.location.reload(), 1800);
                }
                stopPolling();
            } else if (['failed', 'interrupted', 'integrity-failed'].includes(phase)) {
                const message = phase === 'interrupted' ? _('ASClash update was interrupted. Check the system log and retry.')
                    : phase === 'integrity-failed' ? _('ASClash package checksum verification failed. The package was not installed.')
                    : _('ASClash update failed. Check the system log.');
                setStatus('attention', message);
                progress.showIncomplete(message, phase === 'interrupted' ? 'warning' : 'error');
                showAction(checkButton, true);
                showAction(updateButton, false);
                checkButton.disabled = false;
                stopPolling();
            } else if (phase !== 'idle' && phase !== '') {
                setStatus('pending', _('Another ASClash update is already in progress.'));
                showAction(checkButton, false);
                showAction(updateButton, false);
            }
            return phase;
        } catch (_error) {
            // rpcd reloads during package installation; keep polling until it returns.
        } finally {
            pollInProgress = false;
        }
    }

    async function startUpdate() {
        const version = availableVersion;
        if (!version) return;
        availableVersion = null;
        progress = newProgress();
        progress.report(_('Starting ASClash update…'));
        checkButton.disabled = true;
        updateButton.disabled = true;
        setStatus('pending', _('Starting ASClash update…'));
        showAction(checkButton, false);
        showAction(updateButton, false);
        try {
            const result = await fs.exec(updateHelper, ['start', version]);
            if (result.code !== 0 || !['running', 'started'].includes(String(result.stdout || '').trim()))
                throw new Error(result.stderr || _('ASClash update failed. Check the system log.'));
            updateObserved = true;
            if (pollTimer === null) pollTimer = setInterval(pollUpdateStatus, 1500);
            await pollUpdateStatus();
        } catch (_error) {
            setStatus('attention', _('ASClash update failed. Check the system log.'));
            progress.showIncomplete(_('ASClash update failed. Check the system log.'), 'error');
            checkButton.disabled = false;
            showAction(checkButton, true);
            showAction(updateButton, false);
        }
    }

    checkButton.addEventListener('click', checkForUpdate);
    updateButton.addEventListener('click', startUpdate);
    serviceActions.prepend(checkButton);
    section.appendChild(E('div', { class: 'asclash-service-head' }, [
        E('h2', { 'style': 'margin:0;' }, 'ASClash v' + currentVersion),
        status,
        updateButton,
        serviceBadges,
        serviceActions,
        help
    ]));
    section.appendChild(updateAlert.element);
    section.appendChild(serviceAlert);

    setTimeout(async () => {
        const phase = await pollUpdateStatus();
        if (busyPhases.includes(phase)) {
            checkButton.disabled = true;
            updateButton.disabled = true;
            if (pollTimer === null) pollTimer = setInterval(pollUpdateStatus, 1500);
        } else if (!['failed', 'interrupted', 'integrity-failed'].includes(phase)) {
            await checkForUpdate();
        }
    }, 0);

    return section;
}

function createSmartWeightsSection(smartGroupNames, configContent, showSmartWeights = false) {
    const section = E('div', { class: 'asclash-smart' });
    const body = E('div', { 'style': 'margin-top: 4px;' });
    const refreshButton = E('button', {
        'data-action': 'refresh',
        'class': 'btn',
        'style': 'margin-left: auto;'
    }, _('Refresh Smart weights'));

    section.appendChild(E('div', { class: 'asclash-smart-head' }, [
        E('h3', {}, _('Smart group weights')),
        refreshButton
    ]));
    section.appendChild(body);

    if (!showSmartWeights) {
        section.style.display = 'none';
        return section;
    }

    if (smartGroupNames === null) {
        refreshButton.disabled = true;
        body.appendChild(E('p', { 'class': 'cbi-section-descr' }, _('Could not read the configuration to detect Smart groups.')));
        return section;
    }

    if (smartGroupNames.length === 0) {
        section.style.display = 'none';
        refreshButton.disabled = true;
        body.appendChild(E('div', {
            'class': 'cbi-section-descr',
            'style': 'padding: 10px 12px; border: 1px dashed rgba(127,127,127,0.45); border-radius: 4px; text-align: center;'
        }, _('Smart group is disabled in the configuration: no proxy group with type: smart was found.')));
        return section;
    }

    let refreshInProgress = false;
    let hasLoaded = false;
    let lastResults = [];
    let pollTimer = null;

    function renderResults(results) {
        body.replaceChildren();
        for (const result of results) {
            const groupBlock = E('div', { class: 'asclash-smart-group' });
            groupBlock.appendChild(E('h4', {}, _('Smart group: %s').format(result.groupName)));

            if (result.stale) groupBlock.appendChild(E('small', {}, _('Previous reading')));
            if (result.error) {
                groupBlock.appendChild(E('p', { 'class': 'cbi-section-descr' }, _('Could not load Smart weights: %s').format(result.error)));
            } else if (result.rows.length === 0) {
                groupBlock.appendChild(E('p', { 'class': 'cbi-section-descr' }, _('No Smart weight data is available for this group yet.')));
            } else {
                const rows = result.rows.map(row => {
                    const weight = Number.isFinite(Number(row.weight)) ? Math.max(0, Math.min(100, Number(row.weight))) : 0;
                    return E('div', {
                        class: 'asclash-smart-node',
                        ...(row.weight !== '' && Number.isFinite(Number(row.weight)) && Number(row.weight) === Number(result.rows[0].weight)
                            ? { 'data-leading': 'true', title: _('Highest weight') } : {}),
                        style: '--weight:' + weight + '%;--weight-color:' + getSmartWeightColor(row.weight)
                    }, [
                        E('span', { 'style': 'font-weight:600;min-width:0;overflow-wrap:anywhere;font-family:system-ui, -apple-system, "Segoe UI", "Apple Color Emoji", "Segoe UI Emoji", "Noto Color Emoji", sans-serif;font-variant-emoji:emoji;' }, formatSmartServerName(row.name)),
                        E('strong', {}, formatSmartWeight(row.weight))
                    ]);
                });
                groupBlock.appendChild(E('div', { 'class': 'asclash-smart-nodes' }, rows));
            }
            body.appendChild(groupBlock);
        }
    }

    async function refresh(manual = false) {
        if (refreshInProgress || !section.isConnected) return;
        refreshInProgress = true;
        if (manual) {
            refreshButton.disabled = true;
            refreshButton.textContent = _('Loading...');
        }
        if (!hasLoaded) body.replaceChildren(E('p', { 'class': 'cbi-section-descr' }, _('Loading Smart weights...')));

        const results = [];
        for (const groupName of smartGroupNames) {
            try {
                const payload = await requestSmartGroupWeights(groupName);
                results.push({ groupName, rows: uniqueSmartWeightRows(payload), error: '' });
            } catch (e) {
                const previous = lastResults.find(result => result.groupName === groupName);
                results.push(previous && !previous.error
                    ? { ...previous, stale: true }
                    : { groupName, rows: [], error: e.message || _('Smart weights API request failed.'), unsupported: !!e.unsupported });
            }
        }

        if (results.length && results.every(result => result.unsupported)) {
            section.style.display = 'none';
            if (pollTimer) clearInterval(pollTimer);
            refreshInProgress = false;
            return;
        }

        lastResults = results;
        renderResults(results);
        if (results.some(result => !result.error && !result.stale))
            body.appendChild(E('small', { class: 'asc-weight-time' }, _('Updated at %s').format(new Date().toLocaleTimeString())));
        hasLoaded = true;

        if (manual) {
            refreshButton.textContent = _('Refresh Smart weights');
            refreshButton.disabled = false;
        }
        refreshInProgress = false;
    }

    refreshButton.addEventListener('click', () => refresh(true));
    setTimeout(() => refresh(), 100);
    pollTimer = setInterval(() => {
        if (!section.isConnected) {
            clearInterval(pollTimer);
            return;
        }
        if (!document.hidden) refresh();
    }, 30000);
    return section;
}

function detectFakeIpWhitelistMode(configContent) {
    let inDns = false;
    let propertyIndent = null;
    const dns = {};

    for (const line of configContent.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        if (!/^\s/.test(line)) {
            if (inDns) break;
            inDns = /^dns:\s*(?:#.*)?$/.test(line);
            continue;
        }
        if (!inDns) continue;
        const indent = line.length - line.trimStart().length;
        if (propertyIndent === null) propertyIndent = indent;
        if (indent !== propertyIndent) continue;
        const property = trimmed.match(/^(enable|enhanced-mode|fake-ip-filter-mode):\s*(.*)$/);
        if (property) dns[property[1]] = yamlScalar(property[2]).toLowerCase();
    }

    return dns.enable === 'true' && dns['enhanced-mode'] === 'fake-ip' &&
        ['blacklist', 'whitelist', 'rule'].includes(dns['fake-ip-filter-mode']);
}

function readStatusCidrFile(path, fallback) {
    return fs.read(path).catch(error => error?.name === 'NotFoundError' ? '' : fallback);
}

async function readDirectStatus(settingsContent, previous = null) {
    if (settingsContent === null) return previous;
    const sources = (settingsContent.match(/^DIRECT_SUBNETS_URL=.*$/gm) || []).at(-1)?.slice('DIRECT_SUBNETS_URL='.length).trim() || '';
    const empty = { sources, revision: null, total: '0', rows: [] };
    if (!sources) return empty;
    let stat;
    try {
        stat = await fs.stat('/opt/clash/direct-subnets-cache.json');
    } catch (error) {
        if (error?.name === 'NotFoundError') return empty;
    }
    const revision = stat ? [stat.inode, stat.size, stat.mtime, stat.ctime].join(':') : null;
    if (revision !== null && sources === previous?.sources && revision === previous.revision) return previous;
    const result = await L.resolveDefault(fs.exec('/opt/clash/bin/clash-rules', ['direct-subnets-status', 'sources', sources]), null);
    if (result?.code !== 0 || typeof result.stdout !== 'string') return previous;
    const sourceList = sources.split(/\s+/);
    const [summary, ...sourceStats] = result.stdout.trim().split(/\r?\n/)
        .map(line => /^(\d+)\|(-?\d+)$/.exec(line));
    if (!summary || sourceStats.length !== sourceList.length || sourceStats.some(stat => !stat)) return previous;
    const seen = new Set();
    const rows = sourceList.flatMap((source, index) => {
        const [, count, updated] = sourceStats[index];
        if (Number(updated) <= 0) return [];
        const key = view_asclash_utils.githubSubnetListKey(source) ?? source;
        if (seen.has(key)) return [];
        seen.add(key);
        return [{ source, count }];
    });
    return { sources, revision, total: summary[1], rows };
}

function formatEntryCount(value) {
    return String(value).replace(/\B(?=(\d{3})+(?!\d))/g, '\u202f');
}

return view.extend({
    load: async function() {
        const config = L.resolveDefault(fs.read('/opt/clash/config.yaml'), '');
        const whitelistMode = config.then(detectFakeIpWhitelistMode);
        const [isWhitelistMode, configContent, settingsContent, smartWeightsPreference, cidrData] = await Promise.all([
            whitelistMode,
            config,
            L.resolveDefault(fs.read('/opt/clash/settings'), ''),
            L.resolveDefault(fs.read('/opt/clash/.luci-smart-weights'), ''),
            whitelistMode.then(enabled => enabled ? Promise.all([
                L.resolveDefault(fs.read(`${rulesetPath}${FAKEIP_WHITELIST_SUMMARY_FILENAME}`), ''),
                L.resolveDefault(fs.read(`${rulesetPath}${GROUPED_FAKEIP_SUMMARY_FILENAME}`), '')
            ]) : [])
        ]);
        const [whitelistSummary = '', groupedSummary = ''] = cidrData;
        return {
            isWhitelistMode,
            proxyMode: settingsContent.match(/^PROXY_MODE=(\S+)/m)?.[1],
            directStatus: await readDirectStatus(settingsContent),
            whitelistSummary,
            groupedSummary,
            configContent,
            showSmartWeights: smartWeightsPreference.trim()
                ? smartWeightsPreference.trim() === 'true'
                : /^SHOW_SMART_WEIGHTS=true[ \t\r]*$/m.test(settingsContent),
            smartGroupNames: configContent ? extractSmartGroupNames(configContent) : null
        };
    },

    render: function(data) {
        let directStatus = data?.directStatus;
        let { isWhitelistMode, whitelistSummary, groupedSummary, configContent, smartGroupNames, showSmartWeights = false } = data || {
            isWhitelistMode: false, whitelistSummary: '', groupedSummary: '', configContent: '', smartGroupNames: null, showSmartWeights: false
        };

        const _light = view_asclash_utils.isLightTheme();
        const style = E('style', {}, view_asclash_utils.viewStyles('.asclash-status', ':is(.asclash-service,.asclash-kernel,.asclash-smart,.asclash-firewall-card)', _light) + `
            .asclash-status {
                --st-card:var(--asc-surface);
                --st-ink:var(--asc-text);
                --st-sub:var(--asc-muted);
                --st-edge:var(--asc-border);
                --st-bg:var(--asc-bg);
                --st-blue:var(--asc-accent);
                --st-green:var(--asc-ok);
                --st-purple:var(--asc-purple);
                --st-red:var(--asc-error);
                color:var(--st-ink);
                min-width:0;container:as-status / inline-size;
            }
            .asclash-status :is(h2,h3,h4) {
                color:inherit;font:var(--asc-section);letter-spacing:normal;
                margin:0;border:0;padding:0;background:none;
            }
            .asclash-status h2 { font:var(--asc-title); }
            .asclash-status :is(select,input[type=text]) {
                min-height:36px;min-width:0;max-width:100%;box-sizing:border-box;
                border:1px solid var(--st-edge);border-radius:9px;padding:5px 10px;
                color:var(--st-ink);background:var(--st-card);text-shadow:none;box-shadow:none;
                font:var(--asc-control);white-space:normal;overflow-wrap:anywhere;
            }
            .asclash-status :focus-visible { outline:2px solid var(--st-blue);outline-offset:2px; }
            .asclash-status .asc-kernel-download .btn,
            .asclash-status .asclash-service-head > .btn {
                background:var(--asc-primary);color:white;border-color:transparent;
            }
            .asclash-status .asclash-service-head,.asclash-status .asclash-smart-head,
            .asclash-status .asclash-card-heading { display:flex;align-items:center;gap:9px;flex-wrap:wrap;min-width:0; }
            .asclash-status .asclash-service-head h2,
            .asclash-status .asclash-kernel h3,.asclash-status .asclash-smart-head h3,
            .asclash-status .asclash-card-heading h3 { display:flex;align-items:center;gap:8px; }
            .asclash-status .asclash-symbol {
                width:18px;height:18px;flex:none;display:grid;place-items:center;color:var(--asc-muted);
            }
            .asclash-status .asclash-symbol svg {
                width:18px;height:18px;stroke:currentColor;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;
            }
            .asclash-status .asclash-smart .asclash-symbol,
            #asclash-grouped-status .asclash-symbol { color:var(--st-purple); }
            #asclash-direct-status .asclash-symbol { color:var(--st-green); }
            .asclash-status .asclash-version-status {
                display:inline-grid;place-items:center;min-width:27px;height:27px;cursor:help;
                border-radius:50%;font-size:13px;font-weight:700;background:var(--st-bg);color:var(--st-sub);
            }
            .asclash-status .asclash-version-status[data-tone=available] { color:var(--st-blue); }
            .asclash-status .asclash-version-status[data-tone=ok] { color:var(--st-green); }
            .asclash-status .asclash-version-status[data-tone=attention] { color:var(--st-red); }
            .asclash-status .asclash-service-head:has(.asclash-version-status:is(:focus,:hover)) .asclash-version-help { display:block; }
            .asclash-status .asclash-version-help { display:none;flex-basis:100%;color:var(--st-sub); }
            .asclash-status .asclash-service-actions,.asclash-status .asclash-smart-head .btn { margin-inline-start:auto; }
            .asclash-status .asclash-badges { margin-inline-start:6px; }
            .asclash-status .asclash-badge {
                display:inline-flex;align-items:center;gap:6px;font-size:var(--asc-caption-size);font-weight:600;
                border-radius:20px;padding:4px 9px;line-height:1.4;
                background:var(--asc-bg);background:color-mix(in srgb,currentColor 11%,var(--asc-surface));
            }
            .asclash-status .asclash-badge::before { content:'';width:6px;height:6px;border-radius:50%;background:currentColor;flex:none; }
            .asclash-status .asclash-smart-group {
                padding:6px 10px;border-radius:9px;background:var(--st-bg);margin-top:9px;
            }
            .asclash-status .asc-runtime-row {
                display:flex;flex-wrap:wrap;gap:6px 12px;align-items:center;justify-content:space-between;
                min-height:44px;padding:8px 0;box-sizing:border-box;border-bottom:1px solid var(--asc-border);
            }
            .asc-runtime-row > span:first-child { color:var(--asc-muted); }
            .asc-runtime-row > span:last-child { font-weight:500;margin-inline-start:auto; }
            .asc-summary { margin-bottom:20px;min-width:0; }
            .asclash-status .asc-summary h3 {
                display:flex;gap:8px;align-items:center;min-height:48px;
            }
            .asclash-status .asclash-kernel > div:first-child { margin-bottom:0!important; }
            .asclash-status .asclash-kernel > div:has(> .asclash-release) { margin-top:0!important; }
            .asclash-status .asclash-service-actions .asc-open-panel { background:var(--asc-primary);color:white; }
            .asclash-status .asclash-service-actions { gap:var(--asc-gap); }
            .asclash-status .asclash-source { margin-top:8px;border-radius:10px;border:1px solid var(--st-edge);min-width:0; }
            .asclash-status .asclash-source > summary { padding:8px 12px;cursor:pointer;color:var(--st-blue);font-weight:600; }
            .asclash-status .asclash-source code { color:var(--st-sub);background:none; }
            .asclash-status .asclash-smart-group h4 { margin-bottom:6px;font-size:13px; }
            .asclash-status .asclash-smart-nodes { display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,246px),1fr));gap:8px; }
            .asclash-status .asclash-smart-node {
                display:flex;align-items:center;justify-content:space-between;gap:8px;background:var(--st-card);
                padding:8px 10px 10px;position:relative;overflow:hidden;border-radius:8px;font-size:var(--asc-caption-size);
            }
            .asclash-status .asclash-smart-node[data-leading=true] { box-shadow:inset 0 0 0 1px var(--weight-color); }
            .asclash-status .asc-weight-time { color:var(--st-sub);font-size:var(--asc-caption-size); }
            .asclash-status .asc-folded :is(.asclash-table-wrap,.asclash-grouped-mobile) { display:none!important; }
            .asclash-status .asclash-smart-node strong { font-variant-numeric:tabular-nums;flex:none; }
            .asclash-status .asclash-smart-node::after {
                content:'';position:absolute;bottom:0;left:0;height:3px;width:var(--weight);background:var(--weight-color);
            }
            .asclash-status .asclash-card-heading { flex:1 1 0; }
            .asclash-status .asclash-faq { margin:0 0 8px; }
            .asclash-status .asclash-faq summary { display:flex;align-items:center;gap:8px;cursor:pointer;list-style:none; }
            .asclash-status .asclash-faq summary::-webkit-details-marker,
            .asclash-status .asclash-faq summary::before { display:none; }
            .asclash-status .asclash-faq-label { margin-inline-start:auto; }
            .asclash-status .asclash-faq-content { margin-top:10px;padding:6px 10px;border-radius:10px;background:var(--st-bg); }
            .asclash-status .asclash-metric {
                display:flex;align-items:center;justify-content:space-between;gap:12px;
                box-sizing:border-box;width:100%;min-height:52px;height:auto;cursor:pointer;
                border:0;box-shadow:none;font:inherit;color:inherit;text-align:start;white-space:normal;text-shadow:none;
                padding:6px 4px;border-radius:6px;background:none;margin:0 0 6px;
            }
            .asclash-status .asclash-metric[aria-expanded=false] { margin-bottom:0; }
            .asclash-status .asclash-metric:hover { box-shadow:inset 0 0 0 1px var(--st-blue); }
            .asclash-status .asclash-metric > strong { margin-inline-end:auto; }
            .asclash-status .asclash-metric::after {
                content:'';width:7px;height:7px;flex:none;border:solid var(--st-blue);border-width:0 2px 2px 0;
                transform:rotate(45deg) translate(-1px,-1px);
            }
            .asclash-status .asclash-metric[aria-expanded=true]::after { transform:rotate(225deg) translate(-1px,-1px); }
            @container (max-width:800px) {
                .asclash-status .asclash-metric { min-height:44px;gap:9px; }
            }
            .asclash-status .asclash-metric > span:last-child { flex:none;white-space:nowrap;font-size:21px;color:var(--asc-text);font-weight:600;font-variant-numeric:tabular-nums; }
            .asclash-status .asclash-table-wrap { overflow:visible; border-radius:4px; }
            .asclash-status .asclash-data-table { width:100%;table-layout:fixed;margin:0;border-collapse:collapse; }
            .asclash-status .asclash-data-table :is(th,td) {
                background:transparent;color:var(--st-ink);padding:5px 10px;border-bottom:1px solid var(--st-edge);
                overflow-wrap:anywhere;font-variant-numeric:tabular-nums;white-space:normal;
            }
            .asclash-status .asclash-data-table th { color:var(--st-sub);font-weight:600;font-size:var(--asc-caption-size); }
            .asclash-status .asclash-data-table tbody tr:last-child td { border-bottom:0; }
            .asclash-status .asclash-grouped-mobile { display:none; }
            .asclash-status .asc-service-menu { display:none; }
            .asclash-status .asc-kernel-download:not(:empty) { margin-top:8px;text-align:center; }
            .asclash-status .asc-reinstall { margin-inline-start:auto; }
            .asclash-status .asclash-source code { color:var(--asc-muted); }
            .asclash-status .asclash-source select { color:var(--asc-text);background:var(--asc-bg); }
            .asclash-status .asclash-smart-node[data-leading=true] strong::before {content:'★ ';color:var(--asc-ok);}
            .asclash-status .asc-applied { margin-bottom:20px; }
            .asclash-status .asc-applied > h3 { display:flex;align-items:center;gap:8px; }
            .asclash-status .asc-api-result { font:var(--asc-label);padding:3px 9px;border-radius:20px;color:var(--asc-muted);background:var(--st-bg); }
            .asclash-status .asc-api-result[data-ok=true] { color:var(--asc-ok);background:rgba(24,163,123,.13); }
            .asclash-status .asclash-version-status[data-tone=ok] { background:rgba(24,163,123,.13); }
            .asclash-status .asclash-source.asc-fold { margin:8px 0 0; }
            .asclash-status .asclash-service-head {
                padding-bottom:10px;border-bottom:1px solid;border-image:var(--asc-rule) 1;margin-bottom:10px;
            }
            .asclash-status :is(.asc-summary h3,.asc-applied > h3,.asclash-smart-head,.asclash-kernel > div:first-child) {
                box-sizing:border-box;background:var(--asc-band);border-inline-start:var(--asc-edge);
                padding:7px 5px 7px 11px;border-radius:2px;margin:0;
            }
            .asclash-status :is(.asc-applied > h3,.asclash-smart-head) { margin-bottom:10px; }
            .asclash-status :is(.asc-summary h3,.asc-applied > h3,.asclash-smart-head h3,.asclash-kernel h3) {
                font:var(--asc-heading);color:var(--asc-heading-ink);text-transform:none;letter-spacing:normal;
            }
            .asclash-status .asclash-card-heading h3 { font:var(--asc-section); }
            .asclash-status .asclash-smart-group h4 {
                font:var(--asc-section);padding-bottom:5px;border-bottom:1px solid;border-image:var(--asc-rule) 1;
            }
            @container as-status (min-width:920px) {
                .asc-runtime:not(:has(.asc-candidate:not([hidden]))) {
                    display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:32px;
                }

            }
            @container as-status (min-width:760px) {
                .asc-applied { display:flex;flex-wrap:wrap;gap:12px; }
                .asc-applied > div { display:contents; }
                .asc-applied .asclash-firewall-card { flex:1 1 230px;display:flex;flex-direction:column; }
                .asc-applied .asc-folded .asclash-metric { margin-top:auto; }
                .asc-applied > h3,.asc-applied .asclash-firewall-card:not(.asc-folded),
                .asc-applied .asclash-firewall-card:has(details[open]) { flex-basis:100%; }
            }
            .asclash-status .asc-applied:not(:has(.asclash-firewall-card)) { display:none; }
            .asclash-status .asc-applied .asclash-firewall-card { margin:0 0 10px;padding:12px 14px;border:0;border-radius:8px;background:var(--asc-bg); }
            @container as-status (max-width:800px) {
                .asclash-status .asclash-service-head { gap:5px 8px; }
                .asclash-status .asclash-service-head h2 { font-size:20px; }
                .asclash-status button.asc-service-menu { display:inline-flex;justify-content:center;align-items:center;flex:1 0 100%;min-height:44px; }
                .asclash-status .asc-service-menu[aria-expanded=false] + .asclash-service-actions:has([data-action=stop]) { display:none !important; }
                .asclash-status .asclash-badges,.asclash-status .asclash-service-actions,
                .asclash-status .asclash-kernel-actions { flex-basis:100%;margin-inline-start:0; }
                .asclash-status :is(.asclash-service-actions,.asclash-kernel-actions) .btn { flex:1 1 110px; }
                .asclash-status .asclash-faq-label { min-height:44px;box-sizing:border-box; }
                .asclash-status :is(select,input[type=text]) { min-height:44px;font-size:16px; }

                .asclash-status .asclash-smart-head .btn { margin:0;flex:1 1 150px; }

                .asclash-status .asclash-source > summary { padding-block:11px; }
                .asclash-status :is(.asc-reinstall,.asc-kernel-download .btn) { width:100%; }
            }
            @container as-status (max-width:640px) {
                .asclash-status .asclash-data-table { display:block !important; width:100% !important; min-width:0 !important; table-layout:auto !important; }
                table.asclash-data-table thead { display:none !important; }
                table.asclash-data-table tbody { display:grid !important; gap:6px; }
                table.asclash-data-table tbody tr { display:grid !important; grid-template-columns:minmax(0,1fr) auto; gap:4px 8px; padding:8px; border:1px solid var(--st-edge); border-radius:9px; }
                table.asclash-data-table tbody td { display:block !important; min-width:0; padding:0 !important; border:0 !important; text-align:left !important; overflow-wrap:anywhere; }
                table.asclash-data-table tbody td::before { content:attr(data-label); display:block; margin-bottom:2px; font-size:var(--asc-caption-size); line-height:1.4; opacity:.7; }
                table.asclash-data-table:not(.asclash-grouped-table) tbody td:nth-child(1) { grid-column:1; grid-row:1; }
                table.asclash-data-table:not(.asclash-grouped-table) tbody td:nth-child(2) { grid-column:2; grid-row:1; text-align:right !important; }
                .asclash-status table.asclash-grouped-table { display:none !important; }
                .asclash-status .asclash-grouped-mobile { display:grid;gap:8px; }
                .asclash-grouped-provider { padding:8px; border:1px solid var(--st-edge); border-radius:9px; }
                .asclash-grouped-provider-heading { display:flex; justify-content:space-between; align-items:center; gap:12px; margin-bottom:5px; font-weight:600; }
                .asclash-grouped-condition { display:grid; grid-template-columns:6em minmax(0,1fr); gap:8px; padding:3px 0; border-top:1px solid rgba(127,127,127,.14); }
                .asclash-grouped-condition-network { font-weight:600; text-transform:uppercase; }
                .asclash-grouped-condition-ports { overflow-wrap:anywhere; }

            }
        `);

        function addSymbol(heading, pathData) {
            const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            const path = document.createElementNS(svg.namespaceURI, 'path');
            svg.setAttribute('viewBox', '0 0 24 24');
            path.setAttribute('d', pathData);
            svg.appendChild(path);
            heading.prepend(E('span', { class: 'asclash-symbol', 'aria-hidden': 'true' }, svg));
        }

        const listSymbols = {
            'asclash-direct-status': 'M4 21V4L1 7m3-3 3 3M4 16Q17 16 17 4m-3 3 3-3 3 3M4 20h17',
            'asclash-whitelist-status': 'M9 6h12M9 12h12M9 18h12M3 6h1m-1 6h1m-1 6h1',
            'asclash-grouped-status': 'M3 3h6v6H3zM15 15h6v6h-6zM3 15h6v6H3zM6 9v6m0-3h12v3'
        };

        const expandedLists = new Set();
        function combineFaqWithHeading(card) {
            const toggle = card.querySelector('.asclash-metric');
            const targets = card.querySelectorAll('.asclash-table-wrap, .asclash-grouped-mobile');
            toggle.setAttribute('aria-controls', Array.from(targets, (node, i) => {
                node.id = card.id + '-entries-' + i;
                return node.id;
            }).join(' '));
            function sync() {
                const open = expandedLists.has(card.id);
                card.classList.toggle('asc-folded', !open);
                toggle.setAttribute('aria-expanded', String(open));
                toggle.title = open ? _('Hide entries') : _('Show entries');
            }
            toggle.addEventListener('click', () => {
                if (expandedLists.has(card.id)) expandedLists.delete(card.id);
                else expandedLists.add(card.id);
                sync();
            });
            sync();
            const heading = card.querySelector('.asclash-card-heading');
            const faq = card.querySelector('.asclash-faq');
            const summary = faq && faq.querySelector('summary');
            if (!heading || !faq || !summary) return;

            addSymbol(heading.querySelector('h3'), listSymbols[card.id]);
            const hint = _('FAQ') + ' · ' + heading.querySelector('h3').textContent;
            summary.replaceChildren(heading, E('span', { 'class': 'asclash-faq-label asc-help', role: 'img', title: hint, 'aria-label': hint }));
            card.insertBefore(faq, card.firstChild);
        }

        let whitelistStats = isWhitelistMode ? getWhitelistSummaryData(whitelistSummary) : null;
        function buildFirewallSections() {
        const whitelistSections = [];
        if (isWhitelistMode) {
            const whitelistRows = whitelistStats.providers.map(row => {
                return E('tr', {}, [
                    E('td', { 'data-label': _('Provider') }, row.provider),
                    E('td', { 'data-label': _('CIDR entries'), 'style': 'text-align: right;' }, row.count)
                ]);
            });

            const whitelistBlock = E('div', {
                id: 'asclash-whitelist-status', 'class': 'asclash-firewall-card'
            }, [
                E('div', { class: 'asclash-card-heading' }, [
                    E('h3', {}, _('IP-CIDR list without conditions'))
                ]),
                E('details', { 'class': 'asclash-faq' }, [
                    E('summary', {}, _('FAQ')),
                    E('div', { 'class': 'asclash-faq-content' }, [
                        E('p', {}, _('The table reports CIDR entries by provider. Its counts describe the list contents; packet counters and network checks are available in Diagnostics.')),
                        E('p', { 'class': 'cbi-section-descr', 'style': 'margin-bottom: 10px;' },
                            _('In Fake-IP blacklist, whitelist and rule modes, ASClash sends a connection to Mihomo if its destination matches an active CIDR interception rule, even if DNS returned a real IP. For grouped AND rules, the transport and destination port conditions must also match when specified. Mihomo then decides how to route the connection. Subnets that bypass the core take precedence.')
                        ),
                        E('p', { 'class': 'cbi-section-descr', 'style': 'margin-bottom: 10px;' },
                            _('This block is generated automatically from IP-CIDR entries in providers referenced by non-DIRECT rules. It is refreshed on service start and every clash-rules update (every 30 minutes) only when the configuration or provider data changes.')
                        )
                    ])
                ]),
                E('button', { type: 'button', class: 'asclash-metric' }, [
                    E('strong', {}, _('Total IP-CIDR entries')),
                    E('span', {}, formatEntryCount(String(whitelistStats.total)))
                ]),
                E('div', { 'class': 'asclash-table-wrap' }, [E('table', { 'class': 'table asclash-data-table' }, [
                    E('colgroup', {}, [E('col', { 'style': 'width: 70%;' }), E('col', { 'style': 'width: 30%;' })]),
                    E('thead', {}, [E('tr', {}, [E('th', { 'style': 'text-align: left;' }, _('Provider')), E('th', { 'style': 'text-align: right;' }, _('CIDR entries'))])]),
                    E('tbody', {}, whitelistRows.length ? whitelistRows : [E('tr', {}, [E('td', { 'colspan': 2 }, whitelistStats.total > 0
                        ? (_('IP-CIDR entries exist, but provider statistics are unavailable.'))
                        : (_('No data available.')))])])
                ])])
            ]);

            combineFaqWithHeading(whitelistBlock);

            whitelistSections.push(whitelistBlock);

            const groupedSummaryData = (groupedSummary || '').split('\n').filter(Boolean).reduce((data, line) => {
                const [providerValue, networkValue, portsValue, providerCountValue, setValue, setCountValue] = line.split('|');
                const providerCount = parseInt(providerCountValue, 10) || 0;
                const setCount = parseInt(setCountValue, 10) || parseInt(providerCountValue, 10) || 0;
                const setKey = setValue || `${providerValue}|${networkValue}|${portsValue}`;
                if (!data.setTotals.has(setKey))
                    data.setTotals.set(setKey, setCount);
                const providers = String(providerValue || '').split(/\s*&\s*|,\s*/).map(name => name.trim()).filter(Boolean);
                providers.forEach(provider => {
                    if (!data.providers.has(provider))
                        data.providers.set(provider, { conditions: new Map(), count: 0 });
                    const row = data.providers.get(provider);
                    row.count = Math.max(row.count, providerCount);
                    const network = String(networkValue || '*').trim().toLowerCase();
                    const networkLabel = network === '*' ? 'TCP + UDP' : network.toUpperCase();
                    let ports = String(portsValue || '').trim();
                    const networkPrefix = new RegExp('^' + network.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + ':\\s*', 'i');
                    ports = ports.replace(networkPrefix, '');
                    const conditionKey = `${network}|${ports}`;
                    row.conditions.set(conditionKey, { network: networkLabel, ports });
                });
                return data;
            }, { providers: new Map(), setTotals: new Map() });
            const groupedProviderData = Array.from(groupedSummaryData.providers.entries()).sort((a, b) => a[0].localeCompare(b[0])).map(([provider, row]) => ({
                provider,
                count: row.count,
                conditions: Array.from(row.conditions.values()).sort((a, b) => a.network.localeCompare(b.network) || a.ports.localeCompare(b.ports))
            }));
            const groupedRows = [];
            groupedProviderData.forEach(({ provider, count, conditions }) => {
                const networkCounts = new Map();
                conditions.forEach(condition => networkCounts.set(condition.network, (networkCounts.get(condition.network) || 0) + 1));
                const seenNetworks = new Set();
                conditions.forEach((condition, index) => {
                    const cells = [];
                    if (index === 0)
                        cells.push(E('td', { 'rowspan': String(conditions.length), 'data-label': _('Provider'), 'style': 'text-align:left;vertical-align:middle;word-break:break-word;' }, provider));
                    if (!seenNetworks.has(condition.network)) {
                        cells.push(E('td', { 'rowspan': String(networkCounts.get(condition.network)), 'data-label': _('Network'), 'style': 'text-align:left;vertical-align:middle;font-weight:600;text-transform:uppercase;' }, condition.network));
                        seenNetworks.add(condition.network);
                    }
                    cells.push(E('td', { 'data-label': _('Destination ports'), 'style': 'text-align:left;word-break:break-word;' }, condition.ports || _('All ports')));
                    if (index === 0)
                        cells.push(E('td', { 'rowspan': String(conditions.length), 'data-label': _('CIDR entries'), 'style': 'text-align:right;vertical-align:middle;' }, String(count)));
                    groupedRows.push(E('tr', {}, cells));
                });
            });
            const groupedMobileRows = groupedProviderData.length ? groupedProviderData.map(({ provider, count, conditions }) => E('div', { 'class': 'asclash-grouped-provider' }, [
                E('div', { 'class': 'asclash-grouped-provider-heading' }, [
                    E('span', { 'style': 'min-width:0;overflow-wrap:anywhere;' }, provider),
                    E('span', { 'style': 'flex:none;font-variant-numeric:tabular-nums;' }, String(count))
                ]),
                ...conditions.map(condition => E('div', { 'class': 'asclash-grouped-condition' }, [
                    E('span', { 'class': 'asclash-grouped-condition-network' }, condition.network),
                    E('span', { 'class': 'asclash-grouped-condition-ports' }, condition.ports || _('All ports'))
                ]))
            ])) : [E('div', {}, _('No grouped rules found.'))];
            const groupedTotal = Array.from(groupedSummaryData.setTotals.values()).reduce((sum, value) => sum + value, 0);
            const groupedBlock = E('div', { id: 'asclash-grouped-status', 'class': 'asclash-firewall-card' }, [
                E('div', { class: 'asclash-card-heading' }, [
                    E('h3', {}, _('IP-CIDR list with AND conditions'))
                ]),
                E('details', { 'class': 'asclash-faq' }, [
                    E('summary', {}, _('FAQ')),
                    E('div', { 'class': 'asclash-faq-content' }, [
                        E('p', {}, _('Grouped rules match a destination CIDR and at least one additional condition. With NETWORK only, all destination ports of the selected protocol match. With DST-PORT only, the specified ports match both TCP and UDP. When both are specified, both must match.')),
                        E('p', {}, _('In Fake-IP blacklist, whitelist and rule modes, ASClash sends a connection to Mihomo if its destination matches an active CIDR interception rule, even if DNS returned a real IP. For grouped AND rules, the transport and destination port conditions must also match when specified. Mihomo then decides how to route the connection. Subnets that bypass the core take precedence.')),
                        E('p', { 'class': 'cbi-section-descr' }, _('A packet must match the destination subnet and every condition shown in the row. A row may specify a transport, destination ports, or both.')),
                        E('p', { 'class': 'cbi-section-descr' }, _('This block is generated from IP-CIDR entries in AND rules, specified directly or through providers referenced by non-DIRECT rules. Entries are loaded into separate nftables IPv4 sets; port ranges and transport are preserved instead of expanding into IP/port pairs. It is refreshed on service start and every clash-rules update (every 30 minutes) only when the configuration, rules or provider data changes.'))
                    ])
                ]),
                E('button', { type: 'button', class: 'asclash-metric' }, [
                    E('strong', {}, _('Total IP-CIDR entries')),
                    E('span', {}, formatEntryCount(String(groupedTotal)))
                ]),
                E('div', { 'class': 'asclash-table-wrap' }, [E('table', { 'class': 'table asclash-data-table asclash-grouped-table' }, [
                    E('colgroup', {}, [E('col', { 'style': 'width: 24%;' }), E('col', { 'style': 'width: 12%;' }), E('col', { 'style': 'width: 44%;' }), E('col', { 'style': 'width: 20%;' })]),
                    E('thead', {}, [E('tr', {}, [E('th', { 'style': 'text-align: left;' }, _('Provider')), E('th', { 'style': 'text-align: left;' }, _('Network')), E('th', { 'style': 'text-align: left;' }, _('Destination ports')), E('th', { 'style': 'text-align: right;' }, _('CIDR entries'))])]),
                    E('tbody', {}, groupedRows.length ? groupedRows : [E('tr', {}, [E('td', { 'colspan': 4 }, _('No grouped rules found.'))])])
                ])]),
                E('div', { 'class': 'asclash-grouped-mobile' }, groupedMobileRows)
            ]);
            combineFaqWithHeading(groupedBlock);
            whitelistSections.push(groupedBlock);

        }
        return whitelistSections;
        }

        function buildDirectStatusRows() {
            const countLabel = _('CIDR entries');
            return directStatus.rows.map(({ source, count }) => {
                const filename = source.split('/').at(-1);
                return E('tr', {}, [
                    E('td', { title: source, style: 'overflow-wrap:anywhere;' }, filename.replace(/\.[^.]+$/, '') || filename),
                    E('td', { 'data-label': countLabel, style: 'text-align:right;' }, count)
                ]);
            });
        }

        function buildDirectStatusCard() {
            if (!directStatus?.rows.length) return null;
            const githubBlock = E('div', { id: 'asclash-direct-status', class: 'asclash-firewall-card' }, [
                E('div', { class: 'asclash-card-heading' }, [
                    E('h3', {}, _('Subnets that bypass the core'))
                ]),
                E('details', { class: 'asclash-faq' }, [
                    E('summary', {}, _('FAQ')),
                    E('div', { class: 'asclash-faq-content' }, [
                        E('p', {}, _('Imported subnets also bypass Mihomo when they overlap interception lists. A subnet that overlaps the Fake-IP range rejects the update and keeps the previous list.'))
                    ])
                ]),
                E('button', { type: 'button', class: 'asclash-metric' }, [
                    E('strong', {}, _('Unique CIDR entries')),
                    E('span', { class: 'asclash-direct-total' }, formatEntryCount(directStatus.total))
                ]),
                E('div', { class: 'asclash-table-wrap' }, [
                    E('table', { class: 'table asclash-data-table' }, [
                        E('thead', {}, [E('tr', {}, [
                            E('th', { style: 'text-align:left;' }, _('Provider')),
                            E('th', { style: 'text-align:right;' }, _('CIDR entries'))
                        ])]),
                        E('tbody', {}, buildDirectStatusRows())
                    ])
                ])
            ]);
            combineFaqWithHeading(githubBlock);
            return githubBlock;
        }

        const directCard = buildDirectStatusCard();
        const directContainer = E('div', {}, directCard ? [directCard] : []);
        const firewallContainer = E('div', {}, buildFirewallSections());
        const sourceLabel = E('span', { class: 'asc-source-mode' }, _('Checking...'));
        const apiLabel = E('span', { class: 'asc-api-result' }, _('Not checked'));
        let apiRequest = 0;
        async function updateApi(running) {
            const ticket = ++apiRequest;
            apiLabel.dataset.ok = 'false';
            apiLabel.textContent = _('Not checked');
            if (!running) return;
            try {
                const result = await fs.exec('/opt/clash/bin/asclash-api', ['version']);
                if (ticket !== apiRequest || result.code !== 0) return;
                const reply = result.stdout.match(/^([\s\S]+)\n2\d\d\s*$/);
                if (reply && JSON.parse(reply[1])) {
                    apiLabel.dataset.ok = 'true';
                    apiLabel.textContent = _('API reachable');
                }
            } catch (_) { /* Failed or incomplete probes remain unconfirmed. */ }
        }
        fs.exec('/opt/clash/bin/asclash-config-save', ['source', 'status']).then(result => {
            const mode = result.code === 0 ? JSON.parse(result.stdout).mode : null;
            sourceLabel.textContent = mode === 'remote' ? _('Configuration from URL') :
                mode === 'manual' ? _('Local configuration') : _('Unknown');
        }).catch(() => { sourceLabel.textContent = _('Unknown'); });

        const { kernelSection, serviceControls, serviceAlert } = view_asclash_kernel.createKernelManagementSection(updateApi);
        const traffic = serviceControls[0].lastElementChild;
        const service = createASClashUpdateSection(serviceControls, serviceAlert);
        const field = (label, value) => E('div', { class: 'asc-runtime-row' }, [E('span', {}, label), value]);
        const summary = E('section', { class: 'asc-summary' }, [
            E('h3', {}, _('Clash Service')),
            field(_('LAN traffic'), traffic),
            field(_('Traffic interception'), E('span', {}, view_asclash_utils.proxyModeLabel(data?.proxyMode))),
            field(_('Configuration source'), sourceLabel), field(_('Mihomo API'), apiLabel)
        ]);
        const root = E('div', { class: 'asclash-status' }, [
            style,
            service,
            E('div', { class: 'asc-runtime' }, [summary, kernelSection]),
            E('div', { class: 'asc-applied' }, [
                E('h3', {}, _('Applied lists')), directContainer, firewallContainer
            ]),
            createSmartWeightsSection(smartGroupNames, configContent, showSmartWeights),
            view_asclash_utils.createVersionFooter()
        ]);

        const actions = root.querySelector('.asclash-service-actions');
        const menu = E('button', { class: 'btn asc-service-menu', type: 'button', 'aria-expanded': 'false',
            click: () => menu.setAttribute('aria-expanded', String(menu.getAttribute('aria-expanded') !== 'true'))
        }, _('Service actions'));
        actions.id = 'asc-service-controls';
        menu.setAttribute('aria-controls', actions.id);
        actions.before(menu);
        actions.prepend(E('button', { type: 'button', class: 'btn asc-open-panel', click: dashboard.openDashboard }, _('Open Dashboard')));
        addSymbol(root.querySelector('.asc-applied > h3'), 'M9 5h12M9 12h12M9 19h12M3 5h1M3 12h1M3 19h1');
        addSymbol(summary.querySelector('h3'), 'M2 12h5l3-8 4 16 3-8h5');
        addSymbol(root.querySelector('.asclash-service-head h2'), 'M12 2 2 7l10 5 10-5zM2 12l10 5 10-5M2 17l10 5 10-5');
        addSymbol(kernelSection.querySelector('h3'), 'M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3');
        addSymbol(root.querySelector('.asclash-smart-head h3'), 'M3 18v-5m6 5V6m6 12V9m6 9V3M2 21h20');

        // Provider-derived summaries can be regenerated shortly after Mihomo
        // starts because rule-provider files live in tmpfs. Refresh this view
        // when their persisted summaries or config actually change.
        let statusRefreshRunning = false;
        let statusRefreshTimer;
        statusRefreshTimer = setInterval(async function() {
            if (!root.isConnected) {
                clearInterval(statusRefreshTimer);
                return;
            }
            if (document.hidden || statusRefreshRunning) return;
            statusRefreshRunning = true;
            try {
                const current = await Promise.all([
                    L.resolveDefault(fs.read('/opt/clash/config.yaml'), null),
                    ...(isWhitelistMode ? [
                        readStatusCidrFile(`${rulesetPath}${FAKEIP_WHITELIST_SUMMARY_FILENAME}`, whitelistSummary),
                        readStatusCidrFile(`${rulesetPath}${GROUPED_FAKEIP_SUMMARY_FILENAME}`, groupedSummary)
                    ] : []),
                    L.resolveDefault(fs.read('/opt/clash/settings'), null)
                ]);
                if (!root.isConnected) return;
                if (current[0] !== null && current[0] !== configContent) {
                    clearInterval(statusRefreshTimer);
                    window.location.reload();
                    return;
                }

                const nextDirect = await readDirectStatus(current.at(-1), directStatus);
                if (!root.isConnected) return;
                const directChanged = nextDirect?.total !== directStatus?.total ||
                    JSON.stringify(nextDirect?.rows) !== JSON.stringify(directStatus?.rows);
                directStatus = nextDirect;

                let whitelistChanged = false;
                if (isWhitelistMode && current[0] !== null) {
                    whitelistChanged = current[1] !== whitelistSummary || current[2] !== groupedSummary;
                    if (whitelistChanged) {
                        if (current[1] !== whitelistSummary)
                            whitelistStats = getWhitelistSummaryData(current[1]);
                        [, whitelistSummary, groupedSummary] = current;
                    }
                }

                if (directChanged) {
                    const card = directContainer.firstElementChild;
                    if (!directStatus?.rows.length) {
                        directContainer.replaceChildren();
                    } else if (card) {
                        card.querySelector('.asclash-direct-total').textContent = formatEntryCount(directStatus.total);
                        card.querySelector('tbody').replaceChildren(...buildDirectStatusRows());
                    } else {
                        directContainer.appendChild(buildDirectStatusCard());
                    }
                }

                if (whitelistChanged) {
                    const expandedCards = new Set(Array.from(firewallContainer.querySelectorAll('.asclash-firewall-card'))
                        .filter(card => card.querySelector('.asclash-faq')?.open).map(card => card.id));
                    firewallContainer.replaceChildren(...buildFirewallSections());
                    firewallContainer.querySelectorAll('.asclash-firewall-card').forEach(card => {
                        const details = card.querySelector('.asclash-faq');
                        if (details) details.open = expandedCards.has(card.id);
                    });
                }
            } finally {
                statusRefreshRunning = false;
            }
        }, 30000);

        return root;
    },

    handleSaveApply: null,
    handleSave: null,
    handleReset: null
});

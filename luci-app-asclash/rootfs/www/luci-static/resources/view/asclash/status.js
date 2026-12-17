'use strict';
'require view';
'require fs';
'require view.asclash.utils';
'require view.asclash.kernel';

view_asclash_utils.bumpRpcTimeout();

const rulesetPath = '/opt/clash/lst/';
const FAKEIP_WHITELIST_SUMMARY_FILENAME = 'fakeip-whitelist-summary.txt';
const FAKEIP_WHITELIST_FILENAME = 'fakeip-whitelist-ipcidr.txt';
const GROUPED_FAKEIP_SUMMARY_FILENAME = 'fakeip-port-summary.txt';

function yamlScalar(value) {
    const text = String(value || '').trim().replace(/\s+#.*$/, '').replace(/,$/, '').trim();
    if ((text.startsWith('"') && text.endsWith('"')) || (text.startsWith("'") && text.endsWith("'")))
        return text.slice(1, -1);
    return text;
}

function extractSmartGroupNames(configContent) {
    const lines = String(configContent || '').split(/\r?\n/);
    const smartAnchors = new Set();

    for (let i = 0; i < lines.length; i++) {
        const anchor = lines[i].match(/&([A-Za-z0-9_-]+)/);
        if (!anchor) continue;
        let isSmart = /\btype\s*:\s*["']?smart\b/i.test(lines[i]);
        const baseIndent = (lines[i].match(/^\s*/) || [''])[0].length;
        for (let j = i + 1; !isSmart && j < lines.length; j++) {
            const next = lines[j];
            if (!next.trim() || /^\s*#/.test(next)) continue;
            const indent = (next.match(/^\s*/) || [''])[0].length;
            if (indent <= baseIndent) break;
            if (/\btype\s*:\s*["']?smart\b/i.test(next)) isSmart = true;
        }
        if (isSmart) smartAnchors.add(anchor[1]);
    }

    const names = new Set();
    let inGroups = false;
    let groupIndent = null;
    let current = null;

    function finishGroup() {
        if (current && current.smart && current.name) names.add(current.name);
        current = null;
    }

    function inspectGroupFields(text) {
        if (!current) return;
        const nameMatch = text.match(/(?:^|[,{])\s*name\s*:\s*("[^"]*"|'[^']*'|[^,}#]+)/i);
        if (nameMatch && !current.name) current.name = yamlScalar(nameMatch[1]);
        if (/\btype\s*:\s*["']?smart\b/i.test(text)) current.smart = true;
        const aliases = text.matchAll(/\*([A-Za-z0-9_-]+)/g);
        for (const alias of aliases) {
            if (smartAnchors.has(alias[1])) current.smart = true;
        }
    }

    for (const line of lines) {
        if (/^proxy-groups\s*:\s*(?:#.*)?$/.test(line)) {
            inGroups = true;
            groupIndent = null;
            continue;
        }
        if (inGroups && /^[^\s#][^:]*:\s*(?:#.*)?$/.test(line)) {
            finishGroup();
            inGroups = false;
            continue;
        }
        if (!inGroups || /^\s*#/.test(line) || !line.trim()) continue;

        const item = line.match(/^(\s*)-\s*(.*)$/);
        if (item) {
            const indent = item[1].length;
            if (groupIndent == null) groupIndent = indent;
            if (indent === groupIndent) {
                finishGroup();
                current = { name: '', smart: false };
                inspectGroupFields(item[2]);
                continue;
            }
        }
        if (current) inspectGroupFields(line.trim());
    }
    finishGroup();
    return Array.from(names);
}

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

function getWhitelistSummaryData(summary, whitelistFile) {
    const summaryCount = Number(((summary || '').match(/^entries\|(\d+)$/m) || [ '', '0' ])[1]) || 0;
    let providers = (summary || '').split('\n')
        .filter(line => line.startsWith('provider|'))
        .map(line => {
            const [, provider, count] = line.split('|');
            return { provider: provider || '', count: count || '0' };
        })
        .filter(row => row.provider);

    let inAutoBlock = false;
    let hasAutoBegin = false;
    let hasAutoEnd = false;
    let autoCount = 0;
    let sourceNames = [];
    const text = String(whitelistFile || '');
    for (let start = 0, end; start < text.length; start = end + 1) {
        end = text.indexOf('\n', start);
        if (end === -1) end = text.length;
        const line = text.slice(start, text[end - 1] === '\r' ? end - 1 : end);
        if (/^#[\s]*AUTO-BEGIN/.test(line)) { hasAutoBegin = inAutoBlock = true; continue; }
        if (/^#[\s]*AUTO-END/.test(line)) { hasAutoEnd = true; inAutoBlock = false; continue; }
        if (!inAutoBlock) continue;
        const sourceMatch = line.match(/^#[\s]*Sources\s*\([^)]*\):\s*(.+)$/i);
        if (sourceMatch && !/\(none/i.test(sourceMatch[1]))
            sourceNames = sourceMatch[1].trim().split(/[\s,]+/).filter(Boolean);
        const value = line.trim();
        if (/^(?:\d{1,3}\.){3}\d{1,3}(?:\/(?:\d|[12]\d|3[0-2]))?$/.test(value))
            autoCount++;
    }

    const fallback = hasAutoBegin && hasAutoEnd && autoCount !== summaryCount;
    if (fallback)
        providers = sourceNames.map(provider => ({ provider, count: '—' }));
    else if (providers.length === 0 && sourceNames.length > 0)
        providers = sourceNames.map(provider => ({ provider, count: '—' }));

    return { total: fallback ? autoCount : summaryCount, providers, fallback };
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
    const statusFile = '/tmp/asclash-update.status';
    const section = E('div', { 'class': 'cbi-section', 'style': 'margin:8px 0 12px;padding:0;' });
    const status = E('span', {
        'role': 'img', 'aria-live': 'polite', 'style': 'display:inline-block;font-size:16px;line-height:1;'
    });
    const checkButton = E('button', { 'class': 'btn cbi-button-action', 'style': 'margin:0;display:none;max-width:100%;white-space:normal;' }, _('Check for updates'));
    const updateButton = E('button', { 'class': 'btn cbi-button-action', 'style': 'margin:0;display:none;' }, _('Update ASClash'));
    const updateAlert = view_asclash_utils.createInlineAlert(view_asclash_utils.isLightTheme());
    const newProgress = () => view_asclash_utils.createOperationProgress(updateAlert.show, [
        _('The router accepted the command'), _('The ASClash package was downloaded')
    ]);
    let progress = newProgress();
    let updateAvailable = false;
    let pollTimer = null;
    let pollInProgress = false;
    const stopPolling = () => {
        if (pollTimer !== null) clearInterval(pollTimer);
        pollTimer = null;
    };
    let reloadScheduled = false;
    let updateObserved = false;

    const setStatus = (icon, message) => {
        status.textContent = icon;
        status.title = message;
        status.setAttribute('aria-label', message);
    };
    setStatus('🔎', _('Checking for ASClash updates…'));

    const showAction = (button, visible) => { button.style.display = visible ? '' : 'none'; };

    async function checkForUpdate() {
        checkButton.disabled = true;
        updateButton.disabled = true;
        showAction(checkButton, false);
        showAction(updateButton, false);
        setStatus('🔎', _('Checking for ASClash updates…'));
        try {
            const latest = await view_asclash_utils.checkASClashPackageUpdate();
            if (!latest) {
                updateAvailable = false;
                setStatus('🚫', _('No compatible ASClash package in the latest release.'));
                showAction(checkButton, true);
                return;
            }
            updateAvailable = compareASClashVersions(latest, currentVersion) > 0;
            if (updateAvailable) {
                setStatus('⬆️', _('ASClash update available: v%s').format(latest));
                showAction(updateButton, true);
                updateButton.disabled = false;
            } else {
                setStatus('✅', _('ASClash is up to date.'));
            }
        } catch (_error) {
            updateAvailable = false;
            setStatus('⚠️', _('Could not check for ASClash updates.'));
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
            const state = String(await fs.read(statusFile)).trim().split('|');
            if (!section.isConnected) {
                stopPolling();
                return;
            }
            const phase = state[0] || 'idle';
            const version = state[1] || '';
            if (phase === 'queued' || phase === 'downloading') {
                updateObserved = true;
                setStatus('📥', _('Downloading ASClash package…'));
                progress.report(_('Downloading ASClash package…'), '', 1);
                showAction(checkButton, false);
                showAction(updateButton, false);
                checkButton.disabled = true;
                updateButton.disabled = true;
            } else if (phase === 'installing') {
                updateObserved = true;
                setStatus('🛠️', _('Installing ASClash update…'));
                progress.report(_('Installing ASClash update…'), '', 2);
                showAction(checkButton, false);
                showAction(updateButton, false);
                checkButton.disabled = true;
                updateButton.disabled = true;
            } else if (phase === 'done') {
                // A completed worker leaves its status behind across page loads.
                if (!updateObserved) return phase;
                const needsReload = compareASClashVersions(version, currentVersion) > 0;
                if (needsReload)
                    setStatus('🎉', _('ASClash updated to v%s. Reloading page…').format(version));
                else
                    setStatus('✅', _('ASClash is up to date.'));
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
            } else if (phase === 'failed') {
                setStatus('❌', _('ASClash update failed. Check the system log.'));
                progress.showIncomplete(_('ASClash update failed. Check the system log.'), 'error');
                showAction(checkButton, true);
                showAction(updateButton, false);
                checkButton.disabled = false;
                stopPolling();
            } else if (phase !== 'idle' && phase !== '') {
                setStatus('⏳', _('Another ASClash update is already in progress.'));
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
        if (!updateAvailable) return;
        progress = newProgress();
        progress.report(_('Starting ASClash update…'));
        checkButton.disabled = true;
        updateButton.disabled = true;
        setStatus('⏳', _('Starting ASClash update…'));
        showAction(checkButton, false);
        showAction(updateButton, false);
        try {
            const result = await fs.exec('/opt/clash/bin/asclash-update', ['start']);
            if (result.code !== 0) throw new Error(result.stderr || _('ASClash update failed. Check the system log.'));
            updateObserved = true;
            if (pollTimer === null) pollTimer = setInterval(pollUpdateStatus, 1500);
            await pollUpdateStatus();
        } catch (_error) {
            setStatus('❌', _('ASClash update failed. Check the system log.'));
            progress.showIncomplete(_('ASClash update failed. Check the system log.'), 'error');
            checkButton.disabled = false;
            showAction(checkButton, true);
            showAction(updateButton, false);
        }
    }

    checkButton.addEventListener('click', checkForUpdate);
    updateButton.addEventListener('click', startUpdate);
    serviceActions.prepend(checkButton);
    section.appendChild(E('div', { 'style': 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;' }, [
        E('h2', { 'style': 'margin:0;' }, 'ASClash v' + currentVersion),
        status,
        updateButton,
        serviceBadges,
        serviceActions
    ]));
    section.appendChild(updateAlert.element);
    section.appendChild(serviceAlert);

    setTimeout(async () => {
        const phase = await pollUpdateStatus();
        if (['queued', 'downloading', 'installing'].includes(phase)) {
            checkButton.disabled = true;
            updateButton.disabled = true;
            if (pollTimer === null) pollTimer = setInterval(pollUpdateStatus, 1500);
        } else {
            checkForUpdate();
        }
    }, 0);

    return section;
}

function createSmartWeightsSection(smartGroupNames, configContent, showSmartWeights = false) {
    const isLight = view_asclash_utils.isLightTheme();
    const sectionStyle = isLight
        ? 'padding:10px 15px;border:1px solid #cbd5e1;border-radius:5px;background:#f5f7fa;margin:15px 0;'
        : 'padding:10px 15px;border:1px solid rgba(148,163,184,.34);border-radius:5px;background:rgba(148,163,184,.055);margin:15px 0;';
    const neutralAccent = isLight ? '#64748b' : '#aab6c5';
    const section = E('div', { 'style': sectionStyle });
    const body = E('div', { 'style': 'margin-top: 4px;' });
    const refreshButton = E('button', {
        'class': 'btn',
        'style': 'margin-left: auto;'
    }, _('Refresh Smart weights'));

    section.appendChild(E('div', { 'style': 'display: flex; align-items: center; gap: 6px; flex-wrap: wrap;' }, [
        E('span', {
            'style': 'display: inline-block; background: #64748b; color: white; padding: 2px 8px; border-radius: 3px; font-size: 14px; line-height: 18px; font-weight: bold; white-space: nowrap;'
        }, 'SMART'),
        E('h3', { 'style': `margin:0;color:${neutralAccent};font-size:14px;line-height:18px;` }, _('Smart group weights')),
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
    const groupPanelStyle = isLight
        ? 'margin:10px 0;padding:10px 12px;background:rgba(255,255,255,.72);border:1px solid rgba(80,100,125,.22);border-left:3px solid #94a3b8;border-radius:5px;'
        : 'margin:10px 0;padding:10px 12px;background:rgba(10,14,20,.22);border:1px solid rgba(160,180,205,.18);border-left:3px solid #94a3b8;border-radius:5px;';

    function renderResults(results) {
        body.replaceChildren();
        for (const result of results) {
            const groupBlock = E('div', { 'style': groupPanelStyle });
            groupBlock.appendChild(E('h4', {
                'style': 'margin:0 0 8px;padding:0 0 7px;color:inherit;font-size:14px;line-height:18px;border-bottom:1px solid rgba(127,127,127,.22);'
            }, _('Smart group: %s').format(result.groupName)));

            if (result.error) {
                groupBlock.appendChild(E('p', { 'class': 'cbi-section-descr' }, _('Could not load Smart weights: %s').format(result.error)));
            } else if (result.rows.length === 0) {
                groupBlock.appendChild(E('p', { 'class': 'cbi-section-descr' }, _('No Smart weight data is available for this group yet.')));
            } else {
                const rows = result.rows.map(row => {
                    const color = getSmartWeightColor(row.weight);
                    return E('div', {
                        'style': `display:flex;align-items:center;justify-content:space-between;gap:8px;margin:1px 0;padding:7px 10px;min-height:36px;font-size:12px;line-height:16px;background:rgba(255,255,255,0.045);border:1px solid ${color};border-left:4px solid ${color};border-radius:4px;`
                    }, [
                        E('span', { 'style': 'font-weight:600;min-width:0;overflow-wrap:anywhere;font-family:system-ui, -apple-system, "Segoe UI", "Apple Color Emoji", "Segoe UI Emoji", "Noto Color Emoji", sans-serif;font-variant-emoji:emoji;' }, formatSmartServerName(row.name)),
                        E('strong', { 'style': `flex:none;color:${color};font-size:12px;font-variant-numeric:tabular-nums;` }, formatSmartWeight(row.weight))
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
                    ? previous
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
                L.resolveDefault(fs.read(`${rulesetPath}${GROUPED_FAKEIP_SUMMARY_FILENAME}`), ''),
                L.resolveDefault(fs.read(`${rulesetPath}${FAKEIP_WHITELIST_FILENAME}`), null),
                L.resolveDefault(fs.read('/opt/clash/lst/mrs_cache/.whitelist_src_digest'), '')
            ]) : [])
        ]);
        const [whitelistSummary = '', groupedSummary = '', whitelistFile = '',
            whitelistSourceDigest = ''] = cidrData;
        return {
            isWhitelistMode,
            directStatus: await readDirectStatus(settingsContent),
            whitelistSummary,
            groupedSummary,
            configContent,
            whitelistFile,
            whitelistSourceDigest,
            showSmartWeights: smartWeightsPreference.trim()
                ? smartWeightsPreference.trim() === 'true'
                : /^SHOW_SMART_WEIGHTS=true[ \t\r]*$/m.test(settingsContent),
            smartGroupNames: configContent ? extractSmartGroupNames(configContent) : null
        };
    },

    render: function(data) {
        let directStatus = data?.directStatus;
        let { isWhitelistMode, whitelistSummary, groupedSummary, configContent, whitelistFile, smartGroupNames, showSmartWeights = false,
            whitelistSourceDigest = '' } = data || {
            isWhitelistMode: false, whitelistSummary: '', groupedSummary: '', configContent: '', whitelistFile: '', smartGroupNames: null, showSmartWeights: false,
            whitelistSourceDigest: ''
        };

        const _light = view_asclash_utils.isLightTheme();
        const whitelistCardStyle = _light
            ? 'padding: 10px 15px; border: 2px solid #0066cc; border-radius: 5px; background-color: #f0f8ff; margin: 15px 0;'
            : 'padding: 10px 15px; border: 2px solid #0066cc; border-radius: 5px; background-color: rgba(0,102,204,0.1); margin: 15px 0;';

        const innerPanelStyle = _light
            ? 'background:#fff;border:1px solid #d6dce5;border-radius:5px;padding:8px 12px;margin-top:8px;'
            : 'background:rgba(15,18,23,0.42);border:1px solid rgba(190,205,225,0.16);border-radius:5px;padding:8px 12px;margin-top:8px;';

        const style = E('style', {}, `
            .asclash-service-actions { margin-inline-start:auto; }
            @media (max-width:760px) { .asclash-service-actions { margin-inline-start:0; } }
            .asclash-smart-nodes { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:3px; }
            @media (max-width:640px) { .asclash-smart-nodes { grid-template-columns:repeat(2,minmax(0,1fr)); } }
            @media (max-width:340px) { .asclash-smart-nodes { grid-template-columns:minmax(0,1fr); } }
            .cbi-section-title::before { content: '▶'; display: inline-block; margin-right: 10px; font-size: 0.8em; transition: transform 0.2s ease-in-out; }
            .cbi-section-title.active::before { transform: rotate(90deg); }
            .asclash-firewall-card { display:block; }
            .asclash-card-heading { display:flex; align-items:center; gap:6px; flex:1 1 auto; min-width:0; margin:0 !important; }
            .asclash-faq { margin:0 0 8px; }
            .asclash-faq summary { display:flex; align-items:center; gap:8px; cursor:pointer; list-style:none; }
            .asclash-faq summary::-webkit-details-marker { display:none; }
            .asclash-faq summary::before { display:none; }
            .asclash-faq-label { display:inline-flex; align-items:center; gap:6px; margin-left:auto; padding:4px 8px; border:1px solid rgba(127,127,127,.35); border-radius:4px; background:rgba(127,127,127,.08); color:inherit; font-weight:600; white-space:nowrap; }
            .asclash-faq-label::before { content:'▸'; }
            .asclash-faq[open] .asclash-faq-label::before { content:'▾'; }
            .asclash-faq-content { margin-top:8px; padding:10px 12px; border:1px solid rgba(127,127,127,.35); border-radius:4px; background:rgba(127,127,127,.08); }
            .asclash-metric { display:flex; align-items:center; justify-content:space-between; gap:12px; padding:7px 10px; border-radius:4px; background:rgba(127,127,127,.10); }
            .asclash-metric > span:last-child { margin-left:auto; font-size:1.1em; font-weight:700; font-variant-numeric:tabular-nums; }
            .asclash-table-wrap { overflow:visible; border-radius:4px; }
            .asclash-data-table { width:100%; table-layout:fixed; margin:0; }
            .asclash-data-table thead th { background:var(--background-color, #252a31); }
            .asclash-data-table th, .asclash-data-table td { padding:4px 7px; border-bottom:1px solid rgba(127,127,127,.18); }
            .asclash-data-table tbody tr:last-child td { border-bottom:0; }
            .asclash-grouped-mobile { display:none; }
            @media (max-width:640px) {
                .asclash-card-heading h3 { font-size:1em; }
                .asclash-table-wrap { max-height:none; overflow:visible; padding:6px !important; }
                table.asclash-data-table { display:block !important; width:100% !important; min-width:0 !important; table-layout:auto !important; }
                table.asclash-data-table thead { display:none !important; }
                table.asclash-data-table tbody { display:grid !important; gap:6px; }
                table.asclash-data-table tbody tr { display:grid !important; grid-template-columns:minmax(0,1fr) auto; gap:5px 10px; padding:8px; border:1px solid rgba(127,127,127,.25); border-radius:4px; background:rgba(127,127,127,.08); }
                table.asclash-data-table tbody td { display:block !important; min-width:0; padding:0 !important; border:0 !important; text-align:left !important; overflow-wrap:anywhere; }
                table.asclash-data-table tbody td::before { content:attr(data-label); display:block; margin-bottom:2px; font-size:10px; line-height:12px; opacity:.7; }
                table.asclash-data-table:not(.asclash-grouped-table) tbody td:nth-child(1) { grid-column:1; grid-row:1; }
                table.asclash-data-table:not(.asclash-grouped-table) tbody td:nth-child(2) { grid-column:2; grid-row:1; text-align:right !important; }
                table.asclash-data-table.asclash-grouped-table tbody td:nth-child(1) { grid-column:1; grid-row:1; }
                table.asclash-data-table.asclash-grouped-table tbody td:nth-child(4) { grid-column:2; grid-row:1; text-align:right !important; }
                table.asclash-data-table.asclash-grouped-table tbody td:nth-child(2) { grid-column:1 / -1; grid-row:2; }
                table.asclash-data-table.asclash-grouped-table tbody td:nth-child(3) { grid-column:1 / -1; grid-row:3; }
                table.asclash-grouped-table { display:none !important; }
                .asclash-grouped-mobile { display:grid; gap:6px; }
                .asclash-grouped-provider { padding:8px; border:1px solid rgba(127,127,127,.25); border-radius:4px; background:rgba(127,127,127,.08); }
                .asclash-grouped-provider-heading { display:flex; justify-content:space-between; align-items:center; gap:12px; margin-bottom:5px; font-weight:600; }
                .asclash-grouped-condition { display:grid; grid-template-columns:54px minmax(0,1fr); gap:8px; padding:3px 0; border-top:1px solid rgba(127,127,127,.14); }
                .asclash-grouped-condition-network { font-weight:600; text-transform:uppercase; }
                .asclash-grouped-condition-ports { overflow-wrap:anywhere; }
                .asclash-faq summary { flex-wrap:wrap; }
            }
        `);

        function combineFaqWithHeading(card) {
            const heading = card.querySelector('.asclash-card-heading');
            const faq = card.querySelector('.asclash-faq');
            const summary = faq && faq.querySelector('summary');
            if (!heading || !faq || !summary) return;

            summary.replaceChildren(heading, E('span', { 'class': 'asclash-faq-label' }, _('FAQ')));
            card.insertBefore(faq, card.firstChild);
        }

        let whitelistStats = isWhitelistMode ? getWhitelistSummaryData(whitelistSummary, whitelistFile) : null;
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
                id: 'asclash-whitelist-status', 'class': 'asclash-firewall-card',
                'style': whitelistCardStyle
            }, [
                E('div', { 'class': 'asclash-card-heading', 'style': 'display: flex; align-items: center; margin-bottom: 8px;' }, [
                    E('span', {
                        'style': 'display: inline-block; background: #0066cc; color: white; padding: 2px 8px; border-radius: 3px; font-size: 11px; font-weight: bold; margin-right: 10px; white-space: nowrap;'
                    }, _('FIREWALL')),
                    E('h3', { 'style': 'margin: 0; color: #0066cc;' },
                        _('IP-CIDR list without conditions'))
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
                E('div', { 'class': 'asclash-metric', 'style': innerPanelStyle }, [
                    E('strong', {}, _('Total IP-CIDR entries')),
                    E('span', {}, String(whitelistStats.total))
                ]),
                ...(whitelistStats.fallback ? [E('p', { 'class': 'cbi-section-descr asclash-card-warning', 'style': 'color: #d9822b;' },
                    _('Summary statistics were stale; total was recovered from the generated AUTO block.'))] : []),
                E('div', { 'class': 'asclash-table-wrap', 'style': innerPanelStyle }, [E('table', { 'class': 'table asclash-data-table' }, [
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
            const groupedBlock = E('div', { id: 'asclash-grouped-status', 'class': 'asclash-firewall-card', 'style': whitelistCardStyle }, [
                E('div', { 'class': 'asclash-card-heading', 'style': 'display: flex; align-items: center; margin-bottom: 8px;' }, [
                    E('span', { 'style': 'display: inline-block; background: #0066cc; color: white; padding: 2px 8px; border-radius: 3px; font-size: 11px; font-weight: bold; margin-right: 10px;' }, _('FIREWALL')),
                    E('h3', { 'style': 'margin: 0; color: #0066cc;' }, _('IP-CIDR list with AND conditions'))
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
                E('div', { 'class': 'asclash-metric', 'style': innerPanelStyle }, [
                    E('strong', {}, _('Total IP-CIDR entries')),
                    E('span', {}, String(groupedTotal))
                ]),
                E('div', { 'class': 'asclash-table-wrap', 'style': innerPanelStyle }, [E('table', { 'class': 'table asclash-data-table asclash-grouped-table' }, [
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
            const githubBlock = E('div', { id: 'asclash-direct-status', class: 'asclash-firewall-card', style: whitelistCardStyle }, [
                E('div', { class: 'asclash-card-heading', style: 'display:flex;align-items:center;margin-bottom:8px;' }, [
                    E('span', { style: 'display:inline-block;background:#0066cc;color:white;padding:2px 8px;border-radius:3px;font-size:11px;font-weight:bold;margin-right:10px;white-space:nowrap;' }, _('FIREWALL')),
                    E('h3', { style: 'margin:0;color:#0066cc;' }, _('Subnets that bypass the core'))
                ]),
                E('details', { class: 'asclash-faq' }, [
                    E('summary', {}, _('FAQ')),
                    E('div', { class: 'asclash-faq-content' }, [
                        E('p', {}, _('Imported subnets also bypass Mihomo when they overlap interception lists. A subnet that overlaps the Fake-IP range rejects the update and keeps the previous list.'))
                    ])
                ]),
                E('div', { class: 'asclash-metric', style: innerPanelStyle }, [
                    E('strong', {}, _('Unique CIDR entries')),
                    E('span', { class: 'asclash-direct-total' }, directStatus.total)
                ]),
                E('div', { class: 'asclash-table-wrap', style: innerPanelStyle }, [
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
        const { kernelSection, serviceControls, serviceAlert } = view_asclash_kernel.createKernelManagementSection();
        const root = E('div', {}, [
            style,
            createASClashUpdateSection(serviceControls, serviceAlert),
            kernelSection,
            createSmartWeightsSection(smartGroupNames, configContent, showSmartWeights),
            directContainer,
            firewallContainer,
            view_asclash_utils.createVersionFooter()
        ]);

        // Provider-derived summaries can be regenerated shortly after Mihomo
        // starts because rule-provider files live in tmpfs. Refresh this view
        // when their persisted summaries/digests or config actually change.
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
                        readStatusCidrFile(`${rulesetPath}${GROUPED_FAKEIP_SUMMARY_FILENAME}`, groupedSummary),
                        readStatusCidrFile('/opt/clash/lst/mrs_cache/.whitelist_src_digest', whitelistSourceDigest)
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
                    let currentWhitelistFile = whitelistFile;
                    if (current[3] !== whitelistSourceDigest || whitelistFile === null)
                        currentWhitelistFile = await readStatusCidrFile(`${rulesetPath}${FAKEIP_WHITELIST_FILENAME}`, null);
                    if (!root.isConnected) return;
                    if (currentWhitelistFile === null) {
                        currentWhitelistFile = whitelistFile;
                        current[3] = whitelistSourceDigest;
                    }
                    whitelistChanged = current[1] !== whitelistSummary || current[2] !== groupedSummary ||
                        currentWhitelistFile !== whitelistFile || current[3] !== whitelistSourceDigest;
                    if (whitelistChanged) {
                        if (current[1] !== whitelistSummary || currentWhitelistFile !== whitelistFile)
                            whitelistStats = getWhitelistSummaryData(current[1], currentWhitelistFile);
                        [, whitelistSummary, groupedSummary, whitelistSourceDigest] = current;
                        whitelistFile = currentWhitelistFile;
                    }
                }

                if (directChanged) {
                    const card = directContainer.firstElementChild;
                    if (!directStatus?.rows.length) {
                        directContainer.replaceChildren();
                    } else if (card) {
                        card.querySelector('.asclash-direct-total').textContent = directStatus.total;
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

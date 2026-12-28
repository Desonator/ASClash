'use strict';
'require view';
'require poll';
'require fs';
'require view.asclash.utils';

let loggerPath = null;
const MAX_LOG_LINES = 400;

function extractLogTime(line) {
    const bracket = line.match(/\[(\d{4}-\d{2}-\d{2}\s+([\d:]+))\]/);
    if (bracket) return bracket[2] || bracket[1];
    const classic = line.match(/\b(\d{2}:\d{2}:\d{2})\b/);
    return classic ? classic[1] : '??:??:??';
}

function daemonMarker(daemon) {
    if (daemon === 'clash') return '🔵';
    if (daemon === 'clash-rules') return '🟢';
    if (daemon === 'clash-hotplug') return '🟠';
    return '⚪';
}

function formatLogEntry(time, level, daemon, rawMessage) {
    const message = view_asclash_utils.formatClashLogMessage(rawMessage);
    if (!message) return null;
    return ['[' + time + '] ', daemonMarker(daemon) + ' ', '[' + daemon + '] ', '[' + level.toUpperCase() + '] ', message];
}

function processLogLine(line) {
    if (!line || !line.trim()) return null;

    const entry = view_asclash_utils.parseClashLogEntry(line);
    if (!entry) return null;

    const fields = formatLogEntry(extractLogTime(line), entry.level, entry.source, entry.message);
    return fields && { level: entry.level, source: entry.source, fields, text: fields.join('') };
}

function latestClashLogLines(text) {
    const lines = [];
    for (let end = text.length; end > 0 && lines.length < MAX_LOG_LINES;) {
        const start = text.lastIndexOf('\n', end - 1);
        const line = text.slice(start + 1, end);
        if (view_asclash_utils.parseClashLogEntry(line)) lines.push(line);
        end = start;
    }
    return lines.reverse();
}

async function findLoggerPath() {
    const [regular, alternate] = await Promise.all([
        L.resolveDefault(fs.stat('/sbin/logread'), null),
        L.resolveDefault(fs.stat('/usr/sbin/logread'), null)
    ]);
    return regular?.path || alternate?.path || null;
}

return view.extend({
    load: findLoggerPath,

    render: function (loggerPath) {
        const light = view_asclash_utils.isLightTheme();
        const output = E('pre', { tabindex: '0', 'aria-label': _('Log') });
        const feedback = E('span', { role: 'status' });
        const state = E('span', { class: 'asclash-log-state', 'aria-live': 'polite' }, _('Loading…'));
        const count = E('span', { class: 'asclash-log-count' });
        const search = E('input', { type: 'search', placeholder:_('Search loaded entries'), autocomplete: 'off', spellcheck: 'false' });
        const source = E('select', { class: 'cbi-input-select', 'aria-label': _('Log source') }, [
            E('option', { value: '' }, _('All sources')),
            ...view_asclash_utils.clashLogSources.map(name => E('option', { value: name }, name))
        ]);
        const level = E('select', { class: 'cbi-input-select', 'aria-label': _('Log level') }, [
            E('option', { value: 'normal' }, _('Normal')),
            E('option', { value: 'warning' }, _('Warnings and errors')),
            E('option', { value: 'warnings' }, _('Warnings')),
            E('option', { value: 'error' }, _('Errors only')),
            E('option', { value: 'all' }, _('All levels'))
        ]);
        let rows = [], paused = false, previous, loading = false, readFailed = false, visibleText = '';
        function updateState() {
            state.setAttribute('data-state', paused ? 'paused' : readFailed ? 'error' : previous === undefined ? 'loading' : 'live');
            state.textContent = paused ? _('Log paused') : readFailed ? _('Log unavailable') :
                previous === undefined ? _('Loading…') : _('Live updates');
        }

        let autoFollow = true, renderedQuery = '', unread = 0;
        const jump = E('button', { class: 'btn', type: 'button', click: () => {
            output.scrollTop = output.scrollHeight;
            unread = 0;
            jump.textContent = _('Jump to latest');
        } }, _('Jump to latest'));
        const followToggle = E('button', { class: 'btn', type: 'button', role: 'switch', 'aria-checked': 'true', click: () => {
            autoFollow = !autoFollow;
            followToggle.setAttribute('aria-checked', String(autoFollow));
            if (autoFollow) jump.click();
        } }, _('Follow log'));
        const quick = ['all', 'warnings', 'error'].map(value => E('button', {
            class: 'btn', type: 'button', click: () => { level.value = value; renderRows(true); }
        }));
        const shortcuts = E('div', { class: 'asc-log-shortcuts' }, [...quick, followToggle, jump]);
        const atEnd = () => output.scrollHeight - output.clientHeight - output.scrollTop <= 2;
        output.addEventListener('scroll', () => {
            if (atEnd()) {
                unread = 0;
                jump.textContent = _('Jump to latest');
            }
        });
        const toggleFilters = E('button', { type: 'button', class: 'btn asc-log-options',
            'aria-expanded': 'false', 'aria-controls': 'asc-log-source asc-log-level',
            click: () => toggleFilters.setAttribute('aria-expanded', String(toggleFilters.getAttribute('aria-expanded') !== 'true'))
        }, _('Filters'));
        function renderRows(follow, incoming = false) {
            toggleFilters.textContent = [_('Filters'), source.value, level.value !== 'normal' && level.selectedOptions?.[0]?.textContent].filter(Boolean).join(' · ');
            const query = search.value.trim().toLowerCase();
            const matches = rows.filter(row => {
                if (source.value && source.value !== row.source) return false;
                if (query && !row.text.toLowerCase().includes(query)) return false;
                return true;
            });
            const errors = matches.filter(row => view_asclash_utils.isClashLogError(row.level)).length;
            const warnings = matches.filter(row => view_asclash_utils.isClashLogWarning(row.level)).length;
            const labels = [_('All'), _('Warnings'), _('Errors')];
            quick.forEach((btn, i) => {
                btn.textContent = labels[i] + ' · ' + [matches.length, warnings, errors][i];
                btn.setAttribute('aria-pressed', String(level.value === ['all', 'warnings', 'error'][i]));
            });
            const filtered = matches.filter(row => {
                if (level.value === 'normal') return row.level !== 'debug' && row.level !== 'trace';
                if (level.value === 'all') return true;
                if (level.value === 'warnings') return view_asclash_utils.isClashLogWarning(row.level);
                return view_asclash_utils.isClashLogError(row.level) ||
                    level.value === 'warning' && view_asclash_utils.isClashLogWarning(row.level);
            });
            count.textContent = _('Showing %d of %d entries').format(filtered.length, rows.length);
            const last = visibleText.slice(visibleText.lastIndexOf('\n') + 1);
            if (!incoming || autoFollow && follow || !filtered.length) unread = 0;
            else {
                let anchor = filtered.length - 1;
                while (anchor >= 0 && filtered[anchor].text !== last) anchor--;
                unread = Math.min(filtered.length, unread + filtered.length - anchor - 1);
            }
            jump.textContent = unread ? _('New entries') + ' · ' + unread + ' ↓' : _('Jump to latest');
            visibleText = filtered.map(row => row.text).join('\n');
            const displayText = visibleText || (previous === undefined ? _('Loading…') :
                rows.length ? _('No matching log entries.') : _('The log is empty.'));
            if (output.textContent !== displayText || renderedQuery !== query) {
                renderedQuery = query;
                const scrollTop = output.scrollTop;
                if (filtered.length) {
                    output.replaceChildren(...filtered.map((row, index) => {
                        const tone = view_asclash_utils.isClashLogError(row.level) ? 'error' :
                            view_asclash_utils.isClashLogWarning(row.level) ? 'warning' : 'normal';
                        // Preserve the exact text for copying and for queries crossing column boundaries.
                        const highlight = text => {
                            if (!query) return text;
                            const parts = [], lower = text.toLowerCase();
                            let from = 0, pos;
                            while ((pos = lower.indexOf(query, from)) >= 0) {
                                parts.push(text.slice(from, pos), E('mark', {}, text.slice(pos, pos + query.length)));
                                from = pos + query.length;
                            }
                            parts.push(text.slice(from));
                            return parts;
                        };
                        const fields = row.fields;
                        const split = !query || fields.some(text => text.toLowerCase().includes(query));
                        const line = split ? E('span', { class: 'asc-log-line' }, fields.map((text, i) =>
                            E('span', { class: ['time', 'marker', 'source', 'severity', 'message'][i] }, highlight(text))
                        )) : E('span', {}, highlight(row.text));
                        const one = E('button', { type: 'button', title: _('Copy entry'), 'aria-label': _('Copy entry'),
                            click: () => copyText(row.text) });
                        return E('span', { 'data-tone': tone }, [index ? '\n' : '', one, line]);
                    }));
                } else {
                    output.textContent = displayText;
                }
                output.scrollTop = autoFollow && follow && !paused ? output.scrollHeight : scrollTop;
            }
            copy.disabled = !visibleText;
        }
        const pause = E('button', { 'data-action': 'pause', type: 'button', class: 'btn', 'aria-pressed': 'false', click: () => {
            paused = !paused;
            updateState();
            pause.textContent = paused ? _('Resume log') : _('Pause log');
            pause.setAttribute('aria-pressed', String(paused));
            pause.setAttribute('data-action', paused ? 'resume' : 'pause');
            if (!paused) refresh();
        } }, _('Pause log'));
        async function copyText(text) {
            try {
                if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(text);
                else {
                    const buffer = E('textarea', { style: 'position:fixed;opacity:0;inset:0;pointer-events:none;' });
                    const focused = document.activeElement;
                    buffer.value = text;
                    (output.closest('dialog') || root).appendChild(buffer);
                    try {
                        buffer.select();
                        if (!document.execCommand('copy')) throw new Error();
                    } finally {
                        buffer.remove();
                        focused?.focus({ preventScroll: true });
                    }
                }
                feedback.textContent = _('Log copied.');
            } catch (_error) {
                feedback.textContent = _('Could not copy the log.');
            }
        }
        const copy = E('button', { 'data-log-action': 'copy', type: 'button', class: 'btn', disabled: true,
            click: () => copyText(visibleText) }, _('Copy visible log'));
        search.addEventListener('input', () => renderRows(true));
        source.addEventListener('change', () => renderRows(true));
        level.addEventListener('change', () => renderRows(true));

        const root = E('div', { class: 'cbi-map asclash-log' }, [
            E('style', {}, view_asclash_utils.viewStyles('.asclash-log', '.asclash-log-card', light) + `
                .asclash-log {
                    --log-card:var(--asc-surface);
                    --log-ink:var(--asc-text);
                    --log-muted:var(--asc-muted);
                    --log-edge:var(--asc-border);
                    --log-bg:var(--asc-bg);
                    --log-accent:var(--asc-accent);
                    --log-ok:var(--asc-ok);
                    --log-warn:var(--asc-warn);
                    --log-error:var(--asc-error);
                    container:as-log / inline-size; min-width:0; overflow-wrap:anywhere;
                    font:var(--asc-body); color:var(--log-ink);
                }
                .asclash-log-head, .asclash-log-title, .asclash-log-actions, .asclash-log-meta {
                    display:flex; flex-wrap:wrap; gap:8px 12px; align-items:center;
                }
                .asclash-log-head, .asclash-log-meta { justify-content:space-between; }
                .asclash-log .asclash-log-head {
                    padding-bottom:12px;border-bottom:1px solid;border-image:var(--asc-rule) 1;
                }
                .asclash-log-title h2 {
                    display:flex; align-items:center; gap:10px; margin:0; padding:0; color:var(--log-ink);
                    font:var(--asc-title);
                }
                .asclash-log-title h2::before {
                    content:""; width:21px; height:21px; background:var(--log-accent);
                    mask:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='black' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Crect x='2' y='4' width='20' height='16' rx='3'/%3E%3Cpath d='M6 9l3 3-3 3m6 0h5'/%3E%3C/svg%3E") center/contain no-repeat;
                }
                .asclash-log-state {
                    display:inline-flex; align-items:center; gap:6px; padding:4px 9px; border-radius:14px;
                    font-size:var(--asc-caption-size); font-weight:600; color:var(--log-muted); background:var(--log-bg);
                }
                .asclash-log-state::before { content:""; width:7px; height:7px; border-radius:50%; background:currentColor; }
                .asclash-log-state[data-state=live] { color:var(--log-ok); background:rgba(12,176,130,.11); }
                .asclash-log-state[data-state=paused] { color:var(--log-warn); background:rgba(224,146,21,.13); }
                .asclash-log-state[data-state=error] { color:var(--log-error); background:rgba(229,64,92,.11); }
                .asclash-log-filters select.cbi-input-select, .asclash-log-filters input[type=search] {
                    box-sizing:border-box; max-width:100%; min-width:0; min-height:36px; padding:5px 10px;
                    border-radius:10px; border:1px solid var(--log-edge); background-color:var(--log-card);
                    color:var(--log-ink); font:var(--asc-body); margin:0; box-shadow:none;
                }
                .asclash-log :is(button,input,select,pre):focus-visible { outline:2px solid var(--log-accent); outline-offset:2px; }
                .asclash-log-filters { display:grid; grid-template-columns:1.3fr 1fr 1fr; gap:7px 10px; }
                .asclash-log-filters label {
                    display:grid; gap:3px; min-width:0; margin:0; color:var(--log-muted); font:var(--asc-label);
                }
                .asclash-log-filters select.cbi-input-select, .asclash-log-filters input[type=search] {
                    width:100%; height:32px; color-scheme:${light ? 'light' : 'dark'};
                }
                .asclash-log-filters select.cbi-input-select { padding-inline-end:26px; text-overflow:ellipsis; }
                .asclash-log-meta { margin:7px 0 5px; font-size:var(--asc-caption-size); color:var(--log-muted); }
                .asclash-log-meta [role=status] { color:var(--log-accent); }
                .asclash-log-meta [role=status]:empty { display:none; }
                .asclash-log pre > [data-tone] {
                    display:grid;grid-template-columns:minmax(0,1fr) 34px;align-items:start;
                    padding:4px 0;border-bottom:1px solid var(--log-edge);white-space:normal;
                }
                .asclash-log pre > [data-tone] > span { white-space:pre-wrap;min-width:0;grid-area:1/1;font:inherit; }
                .asclash-log .asc-log-line {
                    display:grid;grid-template-columns:11ch 18ch 10ch minmax(0,1fr);gap:4px;
                }
                .asc-log-line .source { color:var(--log-accent); }
                .asc-log-line .time { color:var(--log-muted); }
                .asc-log-line .marker:not(:has(mark)) { display:none; }
                .asc-log-line .severity { font-weight:600; }
                .asclash-log [data-tone=normal] .severity { color:var(--log-accent); }
                .asc-log-line .message { color:var(--log-ink); }
                @container as-log (max-width:740px) {
                    .asclash-log .asc-log-line { grid-template-columns:11ch minmax(0,1fr) auto; }
                    .asc-log-line .message { grid-column:1/-1; }
                }
                .asclash-log [data-tone=error] { color:var(--log-error); }
                .asclash-log [data-tone=warning] { color:var(--log-warn); }
                .asc-log-shortcuts { display:flex;gap:4px;flex-wrap:wrap;margin:8px 0;padding:6px 0;border-top:1px solid;border-image:var(--asc-rule) 1; }
                .asclash-log .asc-log-shortcuts .btn { padding:5px 8px;flex:auto;background:transparent;border-color:transparent; }
                .asclash-log .asc-log-shortcuts .btn:is([aria-pressed=true],[aria-checked=true]) {
                    background:var(--asc-selected);color:var(--log-accent);box-shadow:inset 0 -2px currentColor;
                }
                @container as-log (min-width:801px) {
                    .asclash-log .asc-log-shortcuts .btn { flex:none;padding-inline:12px; }
                    .asclash-log .asc-log-shortcuts [role=switch] { margin-inline-start:auto; }
                }
                @container (max-width:480px) { .asclash-log .asc-log-shortcuts .btn { padding:4px; } }
                .asclash-log pre button { grid-area:1/2;width:32px;height:26px;vertical-align:middle;cursor:pointer;background:none;border:0;color:var(--log-muted);padding:0; }
                .asclash-log pre button:hover { color:var(--log-accent);background:var(--asc-band); }
                .asclash-log :is(pre button,[data-log-action=copy],[data-action=pause],[data-action=resume],.asc-log-options)::before {
                    content:'';display:inline-block;vertical-align:middle;width:15px;height:15px;background:currentColor;
                    mask:var(--log-icon) center/contain no-repeat;
                }
                .asclash-log :is([data-log-action=copy],[data-action=pause],[data-action=resume],.asc-log-options)::before { margin-inline-end:6px; }
                .asclash-log :is(pre button,[data-log-action=copy]) { --log-icon:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Cpath stroke='black' stroke-width='1.7' fill='none' d='M6 6h8v8H6zM3 10H2V2h8v1'/%3E%3C/svg%3E"); }
                .asclash-log [data-action=pause] { --log-icon:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Cpath stroke='black' stroke-width='1.7' fill='none' d='M5 2v12M11 2v12'/%3E%3C/svg%3E"); }
                .asclash-log [data-action=resume] { --log-icon:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Cpath stroke='black' stroke-width='1.7' fill='none' d='M4 2l9 6-9 6z'/%3E%3C/svg%3E"); }
                .asclash-log .asc-log-options { --log-icon:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Cpath stroke='black' stroke-width='1.7' fill='none' d='M1 3h14M3 8h10M6 13h4'/%3E%3C/svg%3E"); }
                .asclash-log pre mark { background:#ffe086;color:#162239; }
                .asclash-log pre {
                    box-sizing:border-box; width:100%; height:clamp(280px,60vh,900px); overflow:auto;
                    white-space:pre-wrap; overflow-wrap:anywhere; word-break:normal; margin:0; padding:0;
                    border:0;border-top:1px solid var(--log-edge);border-radius:0;background:transparent;
                    color:var(--log-ink); font:400 12px/1.45 ui-monospace,Consolas,monospace; text-align:left;
                }
                @container as-log (max-width:800px) {
                    .asclash-log pre > [data-tone] { grid-template-columns:minmax(0,1fr) 44px; }
                    .asclash-log pre button { width:44px;height:44px; }
                    .asclash-log-filters { grid-template-columns:repeat(2,minmax(0,1fr)); }
                    .asclash-log-filters label:first-child { grid-column:1/-1; }
                    .asclash-log-actions { flex:1 1 100%;gap:6px; }
                    .asclash-log-actions button.btn { flex:1 1 40%; min-height:44px; }
                }
                .asclash-log-filters .asc-log-options { display:none; }
                @container as-log (max-width:540px) {
                    .asclash-log .asclash-log-title {
                        display:grid;grid-template-columns:minmax(0,1fr) auto;gap:3px 8px;flex:1 1 100%;
                    }
                    .asclash-log-title .asc-expand { grid-area:1/2/3/3; }
                    .asclash-log-title .asclash-log-state { justify-self:start; }
                    .asclash-log .asclash-log-head { gap:6px;padding-bottom:6px; }
                    .asclash-log-filters { align-items:end; }
                    .asclash-log-filters label:first-child { grid-column:1;font-size:0;gap:0;line-height:0; }
                    .asclash-log-filters label:first-child input { line-height:1.3; }
                    .asclash-log-filters label:not(:first-child) { grid-column:1/-1; }
                    .asclash-log pre > [data-tone] { padding:5px 0 5px 7px;border-inline-start:2px solid var(--log-edge); }
                    .asclash-log pre > [data-tone=warning] { border-inline-start-color:var(--log-warn); }
                    .asclash-log pre > [data-tone=error] { border-inline-start-color:var(--log-error); }
                    .asclash-log-filters .asc-log-options { display:block;min-height:44px;white-space:normal;overflow-wrap:anywhere; }
                    .asclash-log-filters .asc-log-options[aria-expanded=false] ~ label { display:none; }
                    .asclash-log-filters { grid-template-columns:minmax(0,1fr) minmax(96px,40%);gap:6px; }
                    .asclash-log-filters select.cbi-input-select, .asclash-log-filters input[type=search] { font-size:16px; height:44px; }
                    .asclash-log pre { padding:0; line-height:1.5; }
                }
            `),
            E('section', { class: 'asclash-log-card asclash-log-head' }, [
                E('div', { class: 'asclash-log-title' }, [E('h2', {}, _('Log')), state,
                    view_asclash_utils.createExpandButton(_('Log'), () => output, null, [pause, copy], shortcuts)]),
                E('div', { class: 'asclash-log-actions' }, [pause, copy])
            ]),
            E('section', { class: 'asclash-log-card' }, [
                E('div', { class: 'asclash-log-filters' }, [
                    E('label', {}, [_('Search loaded entries'), search]),
                    toggleFilters,
                    E('label', { id: 'asc-log-source' }, [_('Log source'), source]),
                    E('label', { id: 'asc-log-level' }, [_('Log level'), level])
                ]),
                E('div', { class: 'asclash-log-meta' }, [count, feedback]),
                shortcuts, output
            ]),
            view_asclash_utils.createVersionFooter()
        ]);
        async function refresh() {
            if (!root.isConnected) {
                // Remove after LuCI finishes iterating over the poll queue.
                queueMicrotask(() => poll.remove(refresh));
                return;
            }
            if (document.hidden || paused || loading) return;
            loading = true;
            try {
                if (!loggerPath) {
                    loggerPath = await findLoggerPath();
                    if (paused || document.hidden || !root.isConnected) return;
                    if (!loggerPath) throw new Error('logread');
                }
                const result = await fs.exec_direct(loggerPath, ['-e', 'clash']);
                if (paused || document.hidden || !root.isConnected) return;
                if (readFailed) {
                    feedback.textContent = '';
                    readFailed = false;
                    updateState();
                }
                const lines = latestClashLogLines(result || '');
                const latest = lines.join('\n');
                if (latest === previous) return;
                const follow = previous === undefined || output.scrollHeight - output.clientHeight - output.scrollTop <= 2;
                previous = latest;
                updateState();
                rows = lines.map(processLogLine).filter(row => row?.text);
                renderRows(follow, true);
            } catch (error) {
                if (paused || document.hidden || !root.isConnected) return;
                readFailed = true;
                updateState();
                feedback.textContent = _('Error reading logs: %s').format(error.message);
            } finally {
                loading = false;
            }
        }
        renderRows(false);
        // LuCI attaches the rendered view before the next browser task.
        setTimeout(() => {
            if (root.isConnected) poll.add(refresh);
        }, 0);
        return root;
    },

    handleSaveApply: null,
    handleSave: null,
    handleReset: null,
});

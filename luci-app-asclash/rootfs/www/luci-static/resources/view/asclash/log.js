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
    return '[' + time + '] ' + daemonMarker(daemon) + ' [' + daemon + '] [' + level.toUpperCase() + '] ' + message;
}

function processLogLine(line) {
    if (!line || !line.trim()) return null;

    const entry = view_asclash_utils.parseClashLogEntry(line);
    if (!entry) return null;

    return { level: entry.level, source: entry.source,
        text: formatLogEntry(extractLogTime(line), entry.level, entry.source, entry.message) };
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
        const search = E('input', { type: 'search', autocomplete: 'off', spellcheck: 'false' });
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
                btn.setAttribute('data-active', String(level.value === ['all', 'warnings', 'error'][i]));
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
                        const parts = [];
                        const lower = row.text.toLowerCase();
                        let from = 0, pos;
                        while (query && (pos = lower.indexOf(query, from)) >= 0) {
                            parts.push(row.text.slice(from, pos), E('mark', {}, row.text.slice(pos, pos + query.length)));
                            from = pos + query.length;
                        }
                        parts.push(row.text.slice(from));
                        const line = E('span', {}, parts);
                        const one = E('button', { type: 'button', title: _('Copy entry'), 'aria-label': _('Copy entry'),
                            click: () => copyText(row.text, line) });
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
        async function copyText(text, target) {
            try {
                if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(text);
                else {
                    const selection = window.getSelection();
                    const range = document.createRange();
                    range.selectNodeContents(target);
                    selection.removeAllRanges();
                    selection.addRange(range);
                    if (!document.execCommand('copy')) throw new Error();
                    selection.removeAllRanges();
                }
                feedback.textContent = _('Log copied.');
            } catch (_error) {
                feedback.textContent = _('Could not copy the log.');
            }
        }
        const copy = E('button', { type: 'button', class: 'btn', disabled: true,
            click: () => copyText(visibleText, output) }, _('Copy visible log'));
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
                    font:14px/1.45 system-ui,sans-serif; color:var(--log-ink);
                }
                .asclash-log-head, .asclash-log-title, .asclash-log-actions, .asclash-log-meta {
                    display:flex; flex-wrap:wrap; gap:8px 12px; align-items:center;
                }
                .asclash-log-head, .asclash-log-meta { justify-content:space-between; }
                .asclash-log-title h2 {
                    display:flex; align-items:center; gap:10px; margin:0; padding:0; color:var(--log-ink);
                    font:var(--asc-title);
                }
                .asclash-log-title h2::before {
                    content:">_"; display:grid; place-items:center; width:28px; height:28px;
                    font:700 13px monospace; border-radius:10px; color:var(--log-accent); background:var(--log-bg);
                }
                .asclash-log-state {
                    display:inline-flex; align-items:center; gap:6px; padding:4px 9px; border-radius:14px;
                    font-size:12px; font-weight:600; color:var(--log-muted); background:var(--log-bg);
                }
                .asclash-log-state::before { content:""; width:7px; height:7px; border-radius:50%; background:currentColor; }
                .asclash-log-state[data-state=live] { color:var(--log-ok); background:rgba(12,176,130,.11); }
                .asclash-log-state[data-state=paused] { color:var(--log-warn); background:rgba(224,146,21,.13); }
                .asclash-log-state[data-state=error] { color:var(--log-error); background:rgba(229,64,92,.11); }
                .asclash-log-filters select.cbi-input-select, .asclash-log-filters input[type=search] {
                    box-sizing:border-box; max-width:100%; min-width:0; min-height:36px; padding:5px 10px;
                    border-radius:10px; border:1px solid var(--log-edge); background-color:var(--log-card);
                    color:var(--log-ink); font:14px/1.45 system-ui,sans-serif; margin:0; box-shadow:none;
                }
                .asclash-log :is(button,input,select,pre):focus-visible { outline:2px solid var(--log-accent); outline-offset:2px; }
                .asclash-log-filters { display:grid; grid-template-columns:1.3fr 1fr 1fr; gap:7px 10px; }
                .asclash-log-filters label {
                    display:grid; gap:3px; min-width:0; margin:0; color:var(--log-muted); font:600 12px/1.4 system-ui,sans-serif;
                }
                .asclash-log-filters select.cbi-input-select, .asclash-log-filters input[type=search] {
                    width:100%; height:32px; color-scheme:${light ? 'light' : 'dark'};
                }
                .asclash-log-filters select.cbi-input-select { padding-inline-end:26px; text-overflow:ellipsis; }
                .asclash-log-meta { margin:7px 0 5px; font-size:12px; color:var(--log-muted); }
                .asclash-log-meta [role=status] { color:var(--log-accent); }
                .asclash-log-meta [role=status]:empty { display:none; }
                .asclash-log [data-tone=error] { color:var(--log-error); }
                .asclash-log [data-tone=warning] { color:var(--log-warn); }
                .asc-log-shortcuts { display:flex;gap:4px;flex-wrap:wrap;margin:0 0 6px; }
                .asclash-log .asc-log-shortcuts .btn { font-size:12px;padding:4px 7px;flex:auto; }
                .asc-log-shortcuts .btn:is([data-active=true],[aria-checked=true]) { background:var(--log-accent);color:var(--log-card); }
                @container (max-width:480px) { .asclash-log .asc-log-shortcuts .btn { padding:4px; } }
                .asclash-log pre button { display:inline-block;width:20px;height:18px;vertical-align:middle;cursor:pointer;background:none;border:0;color:inherit;padding:0; }
                .asclash-log pre button::before { content:'⧉'; }
                .asclash-log pre mark { background:#ffe086;color:#162239; }
                .asclash-log pre {
                    box-sizing:border-box; width:100%; height:clamp(280px,60vh,900px); overflow:auto;
                    white-space:pre-wrap; overflow-wrap:anywhere; word-break:normal; margin:0; padding:10px 12px;
                    border:1px solid var(--log-edge); border-radius:10px; background:var(--log-bg);
                    color:var(--log-ink); font:13px/1.5 ui-monospace,Consolas,monospace; text-align:left;
                }
                @container as-log (max-width:800px) {
                    .asclash-log-filters { grid-template-columns:repeat(2,minmax(0,1fr)); }
                    .asclash-log-filters label:first-child { grid-column:1/-1; }
                    .asclash-log-actions { flex:1 1 100%;gap:6px; }
                    .asclash-log-actions button.btn { flex:1 1 40%; min-height:44px; font-size:13px; }
                }
                .asclash-log-filters .asc-log-options { display:none; }
                @container as-log (max-width:540px) {
                    .asclash-log-filters .asc-log-options { display:block;min-height:44px;white-space:normal;overflow-wrap:anywhere; }
                    .asclash-log-filters .asc-log-options[aria-expanded=false] ~ label { display:none; }
                        .asclash-log-filters { grid-template-columns:minmax(0,1fr); }
                    .asclash-log-filters select.cbi-input-select, .asclash-log-filters input[type=search] { font-size:16px; height:44px; }
                    .asclash-log pre { padding:10px; font-size:12px; line-height:1.6; }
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

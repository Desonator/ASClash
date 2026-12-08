'use strict';
'require view';
'require poll';
'require fs';
'require view.asclash.utils';

let loggerPath = null;
const MAX_LOG_LINES = 400;

const SYSLOG_ENTRY = /\b\w+\.(\w+)\s+(\S+)/;
const CLASH_TAG = /^(clash(?:-rules|-hotplug)?)(?:\[(?:\d+|\$)\])?:$/;

function matchClashLogLine(line) {
    const entry = SYSLOG_ENTRY.exec(line);
    if (!entry) return null;
    const tag = CLASH_TAG.exec(entry[2]);
    return tag ? { level: entry[1], source: tag[1], message: line.slice(entry.index + entry[0].length).trim() } : null;
}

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

    const entry = matchClashLogLine(line);
    if (!entry) return null;

    const level = entry.message.match(/^time="[^"]+"\s+level=(warning|warn|error|fatal|panic|info|debug)(?=\s|$)/i)?.[1] || entry.level;
    return { level: level.toLowerCase(), source: entry.source,
        text: formatLogEntry(extractLogTime(line), level, entry.source, entry.message) };
}

function latestClashLogLines(text) {
    const lines = [];
    for (let end = text.length; end > 0 && lines.length < MAX_LOG_LINES;) {
        const start = text.lastIndexOf('\n', end - 1);
        const line = text.slice(start + 1, end);
        if (matchClashLogLine(line)) lines.push(line);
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
        const output = E('pre', {
            tabindex: '0',
            style: 'box-sizing:border-box;width:100%;height:clamp(280px,64vh,900px);overflow:auto;' +
                'white-space:pre-wrap;overflow-wrap:anywhere;margin:0;padding:10px;border:1px solid rgba(127,127,127,.35);border-radius:5px;'
        });
        const feedback = E('span', { role: 'status', class: 'cbi-section-descr' });
        const source = E('select', { class: 'cbi-input-select', 'aria-label': _('Log source') }, [
            E('option', { value: '' }, _('All sources')),
            ...['clash', 'clash-rules', 'clash-hotplug'].map(name => E('option', { value: name }, name))
        ]);
        const level = E('select', { class: 'cbi-input-select', 'aria-label': _('Log level') }, [
            E('option', { value: 'normal' }, _('Normal')),
            E('option', { value: 'warning' }, _('Warnings and errors')),
            E('option', { value: 'error' }, _('Errors only')),
            E('option', { value: 'all' }, _('All levels'))
        ]);
        const errors = /^(err|error|crit|alert|emerg|fatal|panic)$/;
        let rows = [], paused = false, previous, loading = false, readFailed = false, visibleText = '';
        function renderRows(follow) {
            visibleText = rows.filter(row => {
                if (source.value && source.value !== row.source) return false;
                if (level.value === 'normal') return row.level !== 'debug';
                if (level.value === 'all') return true;
                return errors.test(row.level) || level.value === 'warning' && /^warn(?:ing)?$/.test(row.level);
            })
                .map(row => row.text).join('\n');
            const displayText = visibleText || _('No matching log entries.');
            if (output.textContent !== displayText) {
                const scrollTop = output.scrollTop;
                output.textContent = displayText;
                output.scrollTop = follow && !paused ? output.scrollHeight : scrollTop;
            }
            copy.disabled = !visibleText;
        }
        const pause = E('button', { type: 'button', class: 'btn', 'aria-pressed': 'false', click: () => {
            paused = !paused;
            pause.textContent = paused ? _('Resume log') : _('Pause log');
            pause.setAttribute('aria-pressed', String(paused));
            if (!paused) refresh();
        } }, _('Pause log'));
        const copy = E('button', { type: 'button', class: 'btn', disabled: true, click: async () => {
            try {
                if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(visibleText);
                else {
                    const selection = window.getSelection();
                    const range = document.createRange();
                    range.selectNodeContents(output);
                    selection.removeAllRanges();
                    selection.addRange(range);
                    if (!document.execCommand('copy')) throw new Error();
                    selection.removeAllRanges();
                }
                feedback.textContent = _('Log copied.');
            } catch (_error) {
                feedback.textContent = _('Could not copy the log.');
            }
        } }, _('Copy visible log'));
        source.addEventListener('change', () => renderRows(true));
        level.addEventListener('change', () => renderRows(true));

        const root = E('div', { class: 'cbi-map' }, [
            E('section', { class: 'cbi-section', style: 'min-width:0;padding:10px;border:1px solid rgba(127,127,127,.35);border-radius:6px;' }, [
                E('h2', { style: 'margin:0 0 8px;' }, _('Log')),
                E('div', { style: 'display:flex;align-items:center;flex-wrap:wrap;gap:6px;margin-bottom:8px;' }, [source, level, pause, copy, feedback]),
                output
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
                }
                const lines = latestClashLogLines(result || '');
                const latest = lines.join('\n');
                if (latest === previous) return;
                const follow = previous === undefined || output.scrollHeight - output.clientHeight - output.scrollTop <= 2;
                previous = latest;
                rows = lines.map(processLogLine).filter(row => row?.text);
                renderRows(follow);
            } catch (error) {
                if (paused || document.hidden || !root.isConnected) return;
                readFailed = true;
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

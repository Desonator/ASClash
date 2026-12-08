import { execFile } from 'node:child_process';
import { mkdir, writeFile } from 'node:fs/promises';
import { promisify } from 'node:util';
import { setTimeout as delay } from 'node:timers/promises';

const exec = promisify(execFile);
const [server, mode, path, output, udpRate = '5M', probeUrl] = process.argv.slice(2);
const modes = ['tproxy', 'tun', 'mixed', 'redirect_tproxy', 'redirect_tun'];
const paths = ['bypass', 'direct', 'proxy'];

if (!server || !modes.includes(mode) || !paths.includes(path) || !output) {
    console.error('Usage: node tools/benchmark-network.mjs SERVER MODE PATH NEW_OUTPUT_DIR [UDP_RATE] [HTTP_PROBE_URL]');
    console.error('MODE: ' + modes.join(', ') + ' | PATH: ' + paths.join(', '));
    process.exit(2);
}

async function probeLatency(durationMs) {
    const samples = [];
    let failures = 0;
    const until = Date.now() + durationMs;
    while (Date.now() < until) {
        try {
            const { stdout } = await exec('curl', [
                '--disable', '--noproxy', '*', '--silent', '--fail', '--max-time', '3',
                '--output', process.platform === 'win32' ? 'NUL' : '/dev/null',
                '--write-out', '%{time_starttransfer}', '--', probeUrl
            ], { timeout: 4000 });
            samples.push(Number(stdout) * 1000);
        } catch {
            failures++;
        }
        await delay(250);
    }
    const sorted = samples.slice().sort((a, b) => a - b);
    const percentile = fraction => sorted[Math.ceil(sorted.length * fraction) - 1] ?? null;
    return { samplesMs: samples, failures, p50Ms: percentile(0.5), p95Ms: percentile(0.95) };
}

async function measure(name, options) {
    console.log(name);
    try {
        const { stdout } = await exec('iperf3', ['-c', server, '-J', '-t', '12', ...options], { timeout: 25000 });
        const raw = JSON.parse(stdout);
        await writeFile(output + '/' + name + '.json', stdout);
        if (raw.error) return { error: raw.error };
        const received = raw.end.sum_received ?? raw.end.sum;
        return {
            mbps: received.bits_per_second / 1e6,
            jitterMs: received.jitter_ms,
            lossPercent: received.lost_percent
        };
    } catch (error) {
        return { error: error.message, stdout: error.stdout, stderr: error.stderr };
    }
}

await exec('iperf3', ['--version']);
if (probeUrl) await exec('curl', ['--version']);
await mkdir(output);

const report = { timestamp: new Date().toISOString(), server, mode, path, udpRate, tests: {} };
if (probeUrl) report.idleLatency = await probeLatency(10000);

for (const [direction, flags] of [['upload', []], ['download', ['-R']]]) {
    report.tests['tcp-' + direction] = await measure('tcp-' + direction, flags);
    const multi = measure('tcp-multi-' + direction, [...flags, '-P', '4']);
    if (probeUrl) {
        await delay(1000);
        report[direction + 'Latency'] = await probeLatency(9000);
    }
    report.tests['tcp-multi-' + direction] = await multi;
    report.tests['udp-' + direction] = await measure('udp-' + direction, [...flags, '-u', '-b', udpRate]);
}
await writeFile(output + '/summary.json', JSON.stringify(report, null, 2) + '\n');
console.table(report.tests);
if (Object.values(report.tests).some(result => result.error) ||
    [report.idleLatency, report.uploadLatency, report.downloadLatency].some(result => result && !result.samplesMs.length))
    process.exitCode = 1;

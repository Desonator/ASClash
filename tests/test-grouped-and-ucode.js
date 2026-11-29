#!/usr/bin/env node
'use strict';

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const root = path.resolve(__dirname, '..');
const modulePath = path.join(root, 'luci-app-asclash', 'experimental', 'grouped-and.uc');
const shadowPath = path.join(root, 'luci-app-asclash', 'experimental', 'grouped-and-shadow.sh');
const shadowArtifactsPath = path.join(root, 'luci-app-asclash', 'experimental', 'grouped-and-shadow-artifacts.sh');
const exportPath = path.join(root, 'luci-app-asclash', 'experimental', 'grouped-and-export.sh');
const pipelinePath = path.join(root, 'luci-app-asclash', 'experimental', 'grouped-and-pipeline.sh');
const shellResolverHarnessPath = path.join(__dirname, 'helpers', 'grouped-and-shell-resolver.sh');
const shellProviderHarnessPath = path.join(__dirname, 'helpers', 'grouped-and-shell-provider-parser.sh');
const shellNestedHarnessPath = path.join(__dirname, 'helpers', 'grouped-and-shell-nested.sh');
const nestedFixturePath = path.join(__dirname, 'fixtures', 'grouped-and-nested-provider.yaml');
const groupedGeneratorHarnessPath = path.join(__dirname, 'helpers', 'run-grouped-generator-fixture.sh');
const shellPath = path.join(root, 'luci-app-asclash', 'rootfs', 'opt', 'clash', 'bin', 'clash-rules');
const fixturePath = path.join(__dirname, 'fixtures', 'grouped-and-ucode.json');
const fixture = JSON.parse(fs.readFileSync(fixturePath, 'utf8'));
const defaultInput = fixture.input;
const baselinePath = path.join(__dirname, 'fixtures', 'grouped-and-shell-baseline.json');
const shellBaseline = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
const ucodeWsl = process.env.UCODE_WSL_BIN;

assert.strictEqual(fixture.contract_version, 1, 'Input fixture must declare its JSON contract version');
assert.ok(Array.isArray(defaultInput.rules), 'rules must be an array of YAML-decoded rule strings');
assert.ok(defaultInput.rules.every(rule => typeof rule === 'string'), 'each rule must be a string');
assert.ok(defaultInput.nft && Array.isArray(defaultInput.nft.sets) && Array.isArray(defaultInput.nft.groups),
    'nft must contain sets and groups arrays');

function toWslPath(value) {
    return value.replace(/^([A-Za-z]):/, (_, drive) => `/mnt/${drive.toLowerCase()}`).replace(/\\/g, '/');
}

function shellQuote(value) {
    return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

function invokeUcode(args) {
    let command;
    if (process.platform === 'win32' && ucodeWsl) {
        const linuxArgs = args.map(arg => String(arg).replace(/([A-Za-z]:\\[^\s]*)/g, toWslPath));
        command = 'wsl.exe';
        args = ['bash', '-lc', `${shellQuote(ucodeWsl)} ${linuxArgs.map(shellQuote).join(' ')}`];
    }
    else {
        command = process.env.UCODE_BIN || 'ucode';
    }

    const result = spawnSync(command, args, { encoding: 'utf8' });
    assert.strictEqual(result.error, undefined, `Could not run Ucode: ${result.error || ''}. Set UCODE_BIN or UCODE_WSL_BIN.`);
    assert.strictEqual(result.status, 0, `Ucode failed (${result.status}):\n${result.stderr}`);
    return result.stdout;
}

function runUcode(input) {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'asclash-ucode-'));
    const inputPath = path.join(tempDir, 'input.json');
    fs.writeFileSync(inputPath, JSON.stringify(input));
    const output = invokeUcode(['-S', '-F', `ASCLASH_INPUT=${inputPath}`, '-D', 'ASCLASH_OUTPUT=full', modulePath]);
    fs.rmSync(tempDir, { recursive: true, force: true });
    return JSON.parse(output);
}

function runShadow(input, shellBatch) {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'asclash-shadow-test-'));
    const inputPath = path.join(tempDir, 'input.json');
    const shellPath = path.join(tempDir, 'shell-candidate.nft');
    fs.writeFileSync(inputPath, JSON.stringify(input));
    fs.writeFileSync(shellPath, shellBatch);

    let command, args, env;
    if (process.platform === 'win32' && ucodeWsl) {
        const values = [ucodeWsl, toWslPath(modulePath), toWslPath(shadowPath), toWslPath(inputPath), toWslPath(shellPath)];
        command = 'wsl.exe';
        args = ['bash', '-lc', `UCODE_BIN=${shellQuote(values[0])} UCODE_MODULE=${shellQuote(values[1])} sh ${values.slice(2).map(shellQuote).join(' ')}`];
        env = process.env;
    }
    else {
        command = '/bin/sh';
        args = [shadowPath, inputPath, shellPath];
        env = { ...process.env, UCODE_BIN: process.env.UCODE_BIN || 'ucode', UCODE_MODULE: modulePath };
    }

    try {
        return spawnSync(command, args, { encoding: 'utf8', env });
    }
    finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
    }
}

function runShadowArtifacts(metadataPath, groupDir, shellBatch, tcpMark = '0x80', udpMark = '0x81') {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'asclash-shadow-artifacts-test-'));
    const shellPath = path.join(tempDir, 'shell-candidate.nft');
    fs.writeFileSync(shellPath, shellBatch);

    let command, args, env;
    if (process.platform === 'win32' && ucodeWsl) {
        const values = [ucodeWsl, toWslPath(modulePath), toWslPath(metadataPath), toWslPath(groupDir),
            tcpMark, udpMark, toWslPath(shellPath), toWslPath(shadowArtifactsPath)];
        command = 'wsl.exe';
        args = ['bash', '-lc', `UCODE_BIN=${shellQuote(values[0])} UCODE_MODULE=${shellQuote(values[1])} sh ${shellQuote(values[7])} ${values.slice(2, 7).map(shellQuote).join(' ')}`];
        env = process.env;
    }
    else {
        command = process.platform === 'win32' ? (process.env.SH_BIN || 'sh') : '/bin/sh';
        args = [shadowArtifactsPath, metadataPath, groupDir, tcpMark, udpMark, shellPath];
        env = { ...process.env, UCODE_BIN: process.env.UCODE_BIN || 'ucode', UCODE_MODULE: modulePath };
    }

    try {
        return spawnSync(command, args, { encoding: 'utf8', env });
    }
    finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
    }
}

function runExport(metadataPath, groupDir, tcpMark = '0x80', udpMark = '0x81') {
    let command, args;
    if (process.platform === 'win32' && ucodeWsl) {
        command = 'wsl.exe';
        args = ['-e', 'sh', toWslPath(exportPath), toWslPath(metadataPath), toWslPath(groupDir), tcpMark, udpMark];
    }
    else {
        command = process.platform === 'win32' ? (process.env.SH_BIN || 'sh') : '/bin/sh';
        args = [exportPath, metadataPath, groupDir, tcpMark, udpMark];
    }
    return spawnSync(command, args, { encoding: 'utf8' });
}

function runPipeline(snapshotPath) {
    if (process.platform === 'win32' && ucodeWsl) {
        const values = [ucodeWsl, toWslPath(modulePath), toWslPath(pipelinePath), toWslPath(snapshotPath)];
        return spawnSync('wsl.exe', ['bash', '-lc', `UCODE_BIN=${shellQuote(values[0])} UCODE_MODULE=${shellQuote(values[1])} sh ${shellQuote(values[2])} ${shellQuote(values[3])} 0x80 0x81`], { encoding: 'utf8' });
    }
    return spawnSync(process.platform === 'win32' ? (process.env.SH_BIN || 'sh') : '/bin/sh',
        [pipelinePath, snapshotPath, '0x80', '0x81'],
        { encoding: 'utf8', env: { ...process.env, UCODE_BIN: process.env.UCODE_BIN || 'ucode', UCODE_MODULE: modulePath } });
}

function buildNftInputFromResolver(groups, tcpMark, udpMark) {
    const sets = new Map();
    const nftGroups = [];
    for (const group of groups) {
        const cidrs = [...new Set(group.cidrs)].sort();
        const content = cidrs.map(cidr => `${cidr}\n`).join('');
        const key = `set_${crypto.createHash('md5').update(content).digest('hex')}`;
        sets.set(key, { key, cidrs });
        nftGroups.push({ key, network: group.network, ports: group.ports, action: group.action });
    }
    return {
        tcp_mark: tcpMark,
        udp_mark: udpMark,
        sets: [...sets.values()].sort((a, b) => a.key < b.key ? -1 : a.key > b.key ? 1 : 0),
        groups: nftGroups.sort((a, b) => {
            const left = `${a.key}|${a.network}|${a.ports}|${a.action}`;
            const right = `${b.key}|${b.network}|${b.ports}|${b.action}`;
            return left < right ? -1 : left > right ? 1 : 0;
        })
    };
}

function runProductionGroupedGenerator(shellRules, failGroupSort = false) {
    const providerDir = path.join(__dirname, 'fixtures', 'grouped-and-provider-files');
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'asclash-production-grouped-'));
    const rulesPath = path.join(tempDir, 'rules.txt');
    const manifestPath = path.join(tempDir, 'providers.txt');
    const runtimeDir = path.join(tempDir, 'runtime');
    const manifest = [
        'proxy-ip|classical|file|proxy-ip.yaml',
        'first|classical|file|first.yaml',
        'second|ipcidr|file|second.txt',
        'empty-provider|ipcidr|file|empty.txt'
    ].join('\n') + '\n';
    fs.writeFileSync(rulesPath, shellRules.join('\n') + '\n');
    fs.writeFileSync(manifestPath, manifest);

    let command, args;
    if (process.platform === 'win32' && ucodeWsl) {
        command = 'wsl.exe';
        args = ['-e', 'sh', toWslPath(groupedGeneratorHarnessPath), toWslPath(shellPath), toWslPath(providerDir),
            toWslPath(rulesPath), toWslPath(manifestPath), toWslPath(tempDir)];
    }
    else {
        command = process.platform === 'win32' ? (process.env.SH_BIN || 'sh') : '/bin/sh';
        args = [groupedGeneratorHarnessPath, shellPath, providerDir, rulesPath, manifestPath, tempDir];
    }
    try {
        const env = { ...process.env };
        if (failGroupSort && process.platform === 'win32' && ucodeWsl) {
            args = ['-e', 'env', 'TEST_FAIL_GROUP_SORT=1', ...args.slice(1)];
        }
        else if (failGroupSort) env.TEST_FAIL_GROUP_SORT = '1';
        const result = spawnSync(command, args, { encoding: 'utf8', env });
        assert.strictEqual(result.error, undefined, `Could not run production grouped generator: ${result.error || ''}`);
        if (failGroupSort) {
            assert.notStrictEqual(result.status, 0, 'Failed group sorting must fail generation');
            assert.ok(!fs.existsSync(path.join(runtimeDir, 'fakeip_port_groups.digest')), 'Failed sorting must not publish a digest');
            assert.ok(!fs.existsSync(path.join(runtimeDir, 'fakeip_port_groups.nft')), 'Failed sorting must not create a candidate batch');
            return { cleanup: () => fs.rmSync(tempDir, { recursive: true, force: true }) };
        }
        assert.strictEqual(result.status, 0, `Production grouped generator failed (${result.status}):\n${result.stderr}`);
        return {
            tempDir,
            runtimeDir,
            metadataPath: path.join(runtimeDir, 'fakeip_port_groups'),
            batchPath: path.join(runtimeDir, 'fakeip_port_groups.nft'),
            cleanup: () => fs.rmSync(tempDir, { recursive: true, force: true })
        };
    }
    catch (error) {
        fs.rmSync(tempDir, { recursive: true, force: true });
        throw error;
    }
}

function normalizeNftBatch(batch) {
    const sets = new Map();
    const rules = [];
    for (const line of batch.trimEnd().split(/\r?\n/)) {
        let match = line.match(/^add set inet clash (\S+) \{/);
        if (match) {
            sets.set(match[1], []);
            continue;
        }
        match = line.match(/^add element inet clash (\S+) \{ (.*) \}$/);
        if (match) {
            sets.get(match[1]).push(...match[2].split(', '));
            continue;
        }
        if (line.startsWith('add rule ')) rules.push(line);
    }
    const normalizedSets = [...sets.entries()].map(([name, cidrs]) => [name, [...new Set(cidrs)].sort()]);
    const normalizedRules = rules.map(line => line.replace(/@([^ ]+)/, (_, name) => `@{${[...new Set(sets.get(name) || [])].sort().join(',')}}`)).sort();
    return { sets: normalizedSets.map(([, cidrs]) => cidrs.join(',' )).sort(), rules: normalizedRules };
}

function runShellParser(rules) {
    const source = fs.readFileSync(shellPath, 'utf8').replace(/\r\n?/g, '\n');
    const parser = source.match(/^extract_grouped_port_rules\(\) \{([\s\S]*?)^\}/m);
    const awkMatch = parser && parser[1].match(/ '([\s\S]*?)' "\$CONFIG_FILE"/);
    assert.ok(awkMatch, 'Could not extract extract_grouped_port_rules AWK body');

    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'asclash-shell-diff-'));
    const awkPath = path.join(tempDir, 'grouped-parser.awk');
    const configPath = path.join(tempDir, 'config.yaml');
    const diagnosticsPath = path.join(tempDir, 'diagnostics.txt');
    fs.writeFileSync(awkPath, awkMatch[1]);
    fs.writeFileSync(configPath, `rules:\n${rules.map(rule => `  - ${rule}`).join('\n')}\n`);

    let command, args;
    if (process.platform === 'win32' && process.env.UCODE_WSL_BIN) {
        command = 'wsl.exe';
        args = [
            '-e', 'awk', '-v', `diagnostics=${toWslPath(diagnosticsPath)}`,
            '-f', toWslPath(awkPath), toWslPath(configPath)
        ];
    }
    else {
        command = process.env.AWK_BIN || 'awk';
        args = ['-v', `diagnostics=${diagnosticsPath}`, '-f', awkPath, configPath];
    }
    const result = spawnSync(command, args, { encoding: 'utf8' });
    assert.strictEqual(result.error, undefined, `Could not run shell baseline AWK: ${result.error || ''}`);
    assert.strictEqual(result.status, 0, `Shell parser baseline failed (${result.status}):\n${result.stderr}`);
    fs.rmSync(tempDir, { recursive: true, force: true });
    return result.stdout.trimEnd() == '' ? [] : result.stdout.trimEnd().split(/\r?\n/);
}

function runShellResolver(records, providers, autoCidrs) {
    const source = fs.readFileSync(shellPath, 'utf8').replace(/\r\n?/g, '\n');
    const extract = name => {
        const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const match = source.match(new RegExp(`^${escaped}\\(\\) \\{[\\s\\S]*?^\\}`, 'm'));
        assert.ok(match, `Could not extract production shell function ${name}`);
        return match[0];
    };

    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'asclash-resolver-diff-'));
    const providerDir = path.join(tempDir, 'providers');
    fs.mkdirSync(providerDir);
    const recordsPath = path.join(tempDir, 'records.txt');
    const autoPath = path.join(tempDir, 'auto.txt');
    const scriptPath = path.join(tempDir, 'resolver.sh');
    fs.writeFileSync(recordsPath, records.map(record => {
        const operands = record.operands.map(operand => `${operand.type}:${operand.value}`).join(';');
        return `${operands}|${record.network}|${record.ports}|${record.action}`;
    }).join('\n') + '\n');
    for (const [name, cidrs] of Object.entries(providers))
        fs.writeFileSync(path.join(providerDir, `${name}.txt`), cidrs.join('\n') + (cidrs.length ? '\n' : ''));
    fs.writeFileSync(autoPath, autoCidrs.join('\n') + (autoCidrs.length ? '\n' : ''));
    const helperFunctions = `${extract('filter_valid_provider_entries')}\n${extract('intersect_ipv4_cidr_files')}\n`;
    fs.writeFileSync(scriptPath, `${helperFunctions}\n${fs.readFileSync(shellResolverHarnessPath, 'utf8')}`);

    let command, args;
    if (process.platform === 'win32' && ucodeWsl) {
        command = 'wsl.exe';
        args = ['-e', 'sh', toWslPath(scriptPath), toWslPath(recordsPath), toWslPath(providerDir), toWslPath(autoPath), toWslPath(tempDir)];
    }
    else {
        command = process.platform === 'win32' ? (process.env.SH_BIN || 'sh') : '/bin/sh';
        args = [scriptPath, recordsPath, providerDir, autoPath, tempDir];
    }
    try {
        const result = spawnSync(command, args, { encoding: 'utf8' });
        assert.strictEqual(result.error, undefined, `Could not run production shell resolver helpers: ${result.error || ''}`);
        assert.strictEqual(result.status, 0, `Production shell resolver helpers failed (${result.status}):\n${result.stderr}`);
        return result.stdout.trimEnd() == '' ? [] : result.stdout.trimEnd().split(/\r?\n/).map(line => {
            const [network, ports, action, cidr] = line.split('|');
            return { network, ports, action, cidr };
        });
    }
    finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
    }
}

function normalizeResolverGroups(groups) {
    return groups.map(group => ({
        network: group.network,
        ports: group.ports,
        action: group.action,
        cidrs: [...group.cidrs].sort()
    })).sort((a, b) => `${a.network}|${a.ports}|${a.action}`.localeCompare(`${b.network}|${b.ports}|${b.action}`));
}

function runShellProviderParser() {
    const source = fs.readFileSync(shellPath, 'utf8').replace(/\r\n?/g, '\n');
    const extract = name => {
        const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const match = source.match(new RegExp(`^${escaped}\\(\\) \\{[\\s\\S]*?^\\}`, 'm'));
        assert.ok(match, `Could not extract production shell function ${name}`);
        return match[0];
    };
    const providerDir = path.join(__dirname, 'fixtures', 'grouped-and-provider-files');
    const manifest = [
        'proxy-ip|classical|proxy-ip.yaml',
        'first|classical|first.yaml',
        'second|ipcidr|second.txt',
        'empty-provider|ipcidr|empty.txt'
    ].join('\n') + '\n';
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'asclash-provider-parse-'));
    const manifestPath = path.join(tempDir, 'manifest.txt');
    const scriptPath = path.join(tempDir, 'provider-parser.sh');
    fs.writeFileSync(manifestPath, manifest);
    fs.writeFileSync(scriptPath,
        `${extract('extract_ipv4_cidr_from_rule_provider_file')}\n` +
        `${extract('filter_valid_provider_entries')}\n` +
        fs.readFileSync(shellProviderHarnessPath, 'utf8'));

    let command, args;
    if (process.platform === 'win32' && ucodeWsl) {
        command = 'wsl.exe';
        args = ['-e', 'sh', toWslPath(scriptPath), toWslPath(manifestPath), toWslPath(providerDir)];
    }
    else {
        command = process.platform === 'win32' ? (process.env.SH_BIN || 'sh') : '/bin/sh';
        args = [scriptPath, manifestPath, providerDir];
    }
    try {
        const result = spawnSync(command, args, { encoding: 'utf8' });
        assert.strictEqual(result.error, undefined, `Could not run production provider parsers: ${result.error || ''}`);
        assert.strictEqual(result.status, 0, `Production provider parsers failed (${result.status}):\n${result.stderr}`);
        const providers = { 'proxy-ip': [], first: [], second: [], 'empty-provider': [] };
        for (const line of result.stdout.trimEnd().split(/\r?\n/)) {
            if (!line) continue;
            const separator = line.indexOf('|');
            const name = line.slice(0, separator);
            const cidr = line.slice(separator + 1);
            assert.ok(Object.hasOwn(providers, name), `Unexpected provider emitted by shell parser: ${name}`);
            providers[name].push(cidr);
        }
        return providers;
    }
    finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
    }
}

const syntaxDir = fs.mkdtempSync(path.join(os.tmpdir(), 'asclash-ucode-compile-'));
const compileInput = path.join(syntaxDir, 'input.json');
const compileOutput = path.join(syntaxDir, 'grouped-and.uc');
fs.writeFileSync(compileInput, JSON.stringify(defaultInput));
invokeUcode(['-c', '-S', '-F', `ASCLASH_INPUT=${compileInput}`, '-D', 'ASCLASH_OUTPUT=full', '-o', compileOutput, modulePath]);
assert.ok(fs.statSync(compileOutput).size > 0, 'Ucode bytecode compile must create output');
fs.rmSync(syntaxDir, { recursive: true, force: true });

const result = runUcode(defaultInput);
const parsedProviderFiles = runShellProviderParser();
assert.deepEqual(parsedProviderFiles, {
    'proxy-ip': ['203.0.113.0/24'],
    first: ['10.2.0.0/24', '10.2.1.0/24'],
    second: ['10.2.0.128/25', '10.2.1.128/25', '10.2.2.0/24'],
    'empty-provider': []
}, 'Production classical/ipcidr parsing must normalize raw provider fixtures as expected');
const rawProviderInput = JSON.parse(JSON.stringify(defaultInput));
rawProviderInput.provider_cidrs = parsedProviderFiles;
const rawProviderResult = runUcode(rawProviderInput);
const shuffledCidrs = Array.from({ length: 256 }, (_, index) => `10.${255 - index}.0.0/16`);
const orderingInput = { rules: ['AND,((RULE-SET,ordering),(NETWORK,tcp),(DST-PORT,443)),Proxy'],
    provider_cidrs: { ordering: [...shuffledCidrs, shuffledCidrs[42]] }, auto_cidrs: [], nft: { sets: [], groups: [] } };
assert.deepStrictEqual(runUcode(orderingInput).resolver.groups[0].cidrs, [...new Set(shuffledCidrs)].sort(),
    'Resolver must sort and deduplicate reverse-ordered provider CIDRs');
const nestedRules = fs.readFileSync(nestedFixturePath, 'utf8').split(/\r?\n/).filter(line => line.includes('AND,'));
const nestedInput = { rules: [], provider_cidrs: {}, auto_cidrs: ['192.0.2.0/24'],
    nested_provider_rules: { fixture: nestedRules }, nft: { sets: [], groups: [] } };
const nestedUcode = runUcode(nestedInput).nested_resolver;
let nestedCommand, nestedArgs;
if (process.platform === 'win32' && ucodeWsl) {
    nestedCommand = 'wsl.exe';
    nestedArgs = ['-e', 'sh', toWslPath(shellNestedHarnessPath), toWslPath(shellPath), toWslPath(nestedFixturePath)];
} else {
    nestedCommand = process.platform === 'win32' ? (process.env.SH_BIN || 'sh') : '/bin/sh';
    nestedArgs = [shellNestedHarnessPath, shellPath, nestedFixturePath];
}
const nestedShell = spawnSync(nestedCommand, nestedArgs, { encoding: 'utf8' });
assert.strictEqual(nestedShell.error, undefined, `Could not run production nested parser: ${nestedShell.error || ''}`);
assert.strictEqual(nestedShell.status, 0, `Production nested parser failed: ${nestedShell.stderr}`);
const nestedShellRows = [...new Set(nestedShell.stdout.trim().split(/\r?\n/).filter(Boolean).map(row => {
    const [cidr, network, ports] = row.split('|');
    return `${network}|${ports}|proxy|${cidr}`;
}).filter(row => !row.endsWith('|192.0.2.0/24')))].sort();
const nestedUcodeRows = nestedUcode.groups.flatMap(group => group.cidrs.map(cidr =>
    `${group.network}|${group.ports}|${group.action}|${cidr}`)).sort();
assert.deepStrictEqual(nestedUcodeRows, nestedShellRows, 'Nested Ucode groups must match production shell extraction and AUTO filtering');
assert.strictEqual(nestedUcode.diagnostics.error, null);
assert.ok(nestedUcode.diagnostics.parser_skipped >= 1, 'Unsupported nested matcher must be rejected');
assert.deepStrictEqual(runUcode({ ...nestedInput, nested_provider_rules: [] }).nested_resolver.diagnostics.error,
    'invalid-nested-providers');
const sameConditionInput = { ...nestedInput,
    rules: ['AND,((IP-CIDR,198.51.100.0/24),(NETWORK,udp),(DST-PORT,50000-50100)),Proxy'] };
const sameCondition = runUcode(sameConditionInput);
assert.deepStrictEqual(sameCondition.resolver.groups[0].cidrs, ['198.51.100.0/24'],
    'Top-level condition must remain separate from a matching nested condition');
assert.deepStrictEqual(sameCondition.nested_resolver.groups.find(group => group.network === 'udp').cidrs,
    ['203.0.113.0/24'], 'Nested condition must not absorb a top-level CIDR');
const invalidNestedInput = { ...nestedInput, nested_provider_rules: { broken: 'not-an-array' } };
assert.strictEqual(runUcode(invalidNestedInput).nested_resolver.diagnostics.error,
    'invalid-nested-provider-rules');
const liveShellRecords = runShellParser(defaultInput.rules);
assert.deepEqual(liveShellRecords, shellBaseline.accepted.map(record => record.line),
    'Frozen shell parser snapshot must still match extract_grouped_port_rules()');
assert.deepEqual(result.parser.records, [
    {
        operands: [{ type: 'IP-CIDR', value: '10.1.0.0/16' }],
        network: 'tcp', ports: '443', action: 'VPN'
    },
    {
        operands: [{ type: 'RULE-SET', value: 'proxy-ip' }],
        network: '*', ports: '80-443', action: 'VPN'
    },
    {
        operands: [
            { type: 'RULE-SET', value: 'first' },
            { type: 'RULE-SET', value: 'second' },
            { type: 'IP-CIDR', value: '10.2.0.0/16' }
        ],
        network: 'udp', ports: '53', action: 'VPN'
    },
    {
        operands: [{ type: 'IP-CIDR', value: '10.0.0.0/24' }],
        network: 'tcp', ports: '9443', action: 'VPN'
    },
    {
        operands: [{ type: 'IP-CIDR', value: '10.0.0.0/16' }],
        network: 'tcp', ports: '9443', action: 'VPN'
    },
    {
        operands: [{ type: 'RULE-SET', value: 'empty-provider' }],
        network: 'tcp', ports: '9444', action: 'VPN'
    },
    {
        operands: [{ type: 'RULE-SET', value: 'missing-provider' }],
        network: 'tcp', ports: '9445', action: 'VPN'
    },
    {
        operands: [{ type: 'IP-CIDR', value: 'not-a-cidr' }],
        network: 'tcp', ports: '9446', action: 'VPN'
    }
]);
assert.deepEqual(result.parser.records.map(record => {
    const operands = record.operands.map(operand => `${operand.type}:${operand.value}`).join(';');
    return `${operands}|${record.network}|${record.ports}|${record.action}`;
}), [
    'IP-CIDR:10.1.0.0/16|tcp|443|VPN',
    'RULE-SET:proxy-ip|*|80-443|VPN',
    'RULE-SET:first;RULE-SET:second;IP-CIDR:10.2.0.0/16|udp|53|VPN',
    'IP-CIDR:10.0.0.0/24|tcp|9443|VPN',
    'IP-CIDR:10.0.0.0/16|tcp|9443|VPN',
    'RULE-SET:empty-provider|tcp|9444|VPN',
    'RULE-SET:missing-provider|tcp|9445|VPN',
    'IP-CIDR:not-a-cidr|tcp|9446|VPN'
]);
assert.deepEqual(result.parser.diagnostics, {
    accepted: 8,
    skipped: [
        { reason: 'unsupported-condition-domain', count: 1, sample: defaultInput.rules[3] },
        { reason: 'unsupported-condition-src-ip-cidr', count: 2, sample: defaultInput.rules[4] },
        { reason: 'unsupported-condition-process-name', count: 1, sample: defaultInput.rules[6] },
        { reason: 'no-supported-ip-cidr-operand', count: 1, sample: defaultInput.rules[7] },
        { reason: 'unsupported-or-multiple-network', count: 1, sample: defaultInput.rules[8] },
        { reason: 'missing-or-multiple-dst-port', count: 2, sample: defaultInput.rules[9] },
        { reason: 'invalid-dst-port', count: 1, sample: defaultInput.rules[11] },
        { reason: 'excluded-action-DIRECT', count: 1, sample: defaultInput.rules[12] },
        { reason: 'malformed-rule-or-missing-action', count: 1, sample: defaultInput.rules[13] }
    ]
});

assert.deepEqual(result.resolver, {
    groups: [
        {
            network: 'tcp', ports: '443', action: 'proxy',
            cidrs: ['10.1.0.0/16'], sources: ['IP-CIDR:10.1.0.0/16']
        },
        {
            network: '*', ports: '80-443', action: 'proxy',
            cidrs: ['203.0.113.0/24'], sources: ['RULE-SET:proxy-ip']
        },
        {
            network: 'udp', ports: '53', action: 'proxy',
            cidrs: ['10.2.0.128/25', '10.2.1.128/25'],
            sources: ['IP-CIDR:10.2.0.0/16', 'RULE-SET:first', 'RULE-SET:second']
        },
        {
            network: 'tcp', ports: '9443', action: 'proxy',
            cidrs: ['10.0.0.0/16'], sources: ['IP-CIDR:10.0.0.0/16']
        }
    ],
    diagnostics: {
        resolved: 4,
        skipped: [
            { reason: 'covered-by-auto', count: 1, sample: 'IP-CIDR:10.0.0.0/24' },
            { reason: 'empty-provider', count: 1, sample: 'RULE-SET:empty-provider' },
            { reason: 'missing-provider', count: 1, sample: 'RULE-SET:missing-provider' },
            { reason: 'invalid-inline-cidr', count: 1, sample: 'IP-CIDR:not-a-cidr' }
        ],
        error: null
    }
});

const invalidProviders = JSON.parse(JSON.stringify(defaultInput));
invalidProviders.provider_cidrs = [];
const invalidProviderResult = runUcode(invalidProviders).resolver;
assert.deepEqual(invalidProviderResult, {
    groups: [],
    diagnostics: { resolved: 0, skipped: [], error: 'invalid-provider-cidrs' }
});

const invalidAuto = JSON.parse(JSON.stringify(defaultInput));
invalidAuto.auto_cidrs[0] = 'not-a-cidr';
const invalidAutoResult = runUcode(invalidAuto).resolver;
assert.deepEqual(invalidAutoResult, {
    groups: [],
    diagnostics: { resolved: 0, skipped: [], error: 'invalid-auto-cidr' }
});

function parseShellRecord(line) {
    const [operandSpec, network, ports, action] = line.split('|');
    return {
        operands: operandSpec.split(';').map(value => {
            const separator = value.indexOf(':');
            return { type: value.slice(0, separator), value: value.slice(separator + 1) };
        }),
        network,
        ports,
        action
    };
}

// The baseline is a frozen output snapshot from extract_grouped_port_rules()
// in v4.8.5.11. Compare rules where both parsers intentionally agree, and
// assert that known strictness differences stay visible and classified.
const commonRecords = shellBaseline.accepted.filter(record => record.ucodeEquivalent).map(record => ({
    ruleIndex: record.ruleIndex,
    value: parseShellRecord(record.line)
}));
assert.deepEqual(commonRecords.map(record => record.value), result.parser.records,
    'Ucode output must match the shell baseline for the shared supported subset');

const shellResolverRows = runShellResolver(rawProviderResult.parser.records, parsedProviderFiles, defaultInput.auto_cidrs);
const shellResolverGroups = new Map();
for (const row of shellResolverRows) {
    const key = `${row.network}|${row.ports}|${row.action}`;
    if (!shellResolverGroups.has(key)) shellResolverGroups.set(key, { network: row.network, ports: row.ports, action: row.action, cidrs: [] });
    shellResolverGroups.get(key).cidrs.push(row.cidr);
}
const shellResolvedRows = [...shellResolverGroups.values()].flatMap(group =>
    group.cidrs.map(cidr => `${group.network}|${group.ports}|${group.action}|${cidr}`)).sort();
const ucodeResolvedRows = rawProviderResult.resolver.groups.flatMap(group =>
    group.cidrs.map(cidr => `${group.network}|${group.ports}|${group.action}|${cidr}`)).sort();
const shellOnlyResolverRows = shellResolvedRows.filter(row => !ucodeResolvedRows.includes(row));
const ucodeOnlyResolverRows = ucodeResolvedRows.filter(row => !shellResolvedRows.includes(row));
assert.deepEqual(shellOnlyResolverRows, [], 'Shell resolver must not emit CIDRs absent from Ucode');
assert.deepEqual(ucodeOnlyResolverRows, [], 'Production shell resolver must preserve the full CIDR intersection');

const commonShellRules = shellBaseline.accepted.filter(record => record.ucodeEquivalent).map(record => record.line);
const failedSortGeneration = runProductionGroupedGenerator(commonShellRules, true);
failedSortGeneration.cleanup();
const generatedShell = runProductionGroupedGenerator(commonShellRules);
try {
    const shellBatch = fs.readFileSync(generatedShell.batchPath, 'utf8');
    const shellMetadata = fs.readFileSync(generatedShell.metadataPath, 'utf8');
    for (const name of fs.readdirSync(generatedShell.runtimeDir).filter(name => /^fakeip_port_group_set_.*\.cidr$/.test(name))) {
        const cidrs = fs.readFileSync(path.join(generatedShell.runtimeDir, name), 'utf8').trim().split('\n');
        assert.deepStrictEqual(cidrs, [...new Set(cidrs)].sort(), 'Generated set must be sorted and deduplicated');
    }
    const shellSetFiles = fs.readdirSync(generatedShell.runtimeDir)
        .filter(name => name.endsWith('.cidr'))
        .map(name => `${name}: ${fs.readFileSync(path.join(generatedShell.runtimeDir, name), 'utf8').replace(/\n/g, ',')}`)
        .join('\n');
    assert.ok(shellBatch.length > 0, 'Production grouped generator must create a shell candidate batch');
    const exportedShell = runExport(generatedShell.metadataPath, generatedShell.runtimeDir);
    assert.strictEqual(exportedShell.error, undefined, `Could not export production artifacts: ${exportedShell.error || ''}`);
    assert.strictEqual(exportedShell.status, 0, `Could not export production artifacts: ${exportedShell.stderr}`);
    const exportedRendererInput = JSON.parse(exportedShell.stdout);
    const shellArtifactRender = runUcode(exportedRendererInput).generator;
    assert.strictEqual(shellArtifactRender.error, null, 'Production shell artifacts must be accepted by the Ucode renderer');
    assert.strictEqual(shellArtifactRender.batch, shellBatch,
        `Ucode renderer must byte-match the candidate generated by production shell functions\nMetadata:\n${shellMetadata}\nSet files:\n${shellSetFiles}\nShell batch:\n${shellBatch}`);

    const ucodeEndToEndInput = JSON.parse(JSON.stringify(rawProviderInput));
    ucodeEndToEndInput.nft = buildNftInputFromResolver(rawProviderResult.resolver.groups, '0x80', '0x81');
    const ucodeEndToEndBatch = runUcode(ucodeEndToEndInput).generator.batch;
    const shellNormalizedBatch = normalizeNftBatch(shellBatch);
    const ucodeNormalizedBatch = normalizeNftBatch(ucodeEndToEndBatch);
    assert.deepEqual(shellNormalizedBatch, ucodeNormalizedBatch,
        'Ucode resolver and renderer must match the complete production shell candidate semantically');
    assert.strictEqual(ucodeEndToEndBatch, shellBatch,
        'Ucode candidate must byte-match the production shell batch for the shared rules');
    assert.ok(shellMetadata.includes('|udp|53|proxy\n'), 'Production metadata must contain the provider intersection group');
    fs.copyFileSync(generatedShell.metadataPath, path.join(generatedShell.runtimeDir, 'metadata'));
    fs.copyFileSync(generatedShell.batchPath, path.join(generatedShell.runtimeDir, 'batch'));
    fs.writeFileSync(path.join(generatedShell.runtimeDir, 'digest'), 'fixture-digest\n');
    fs.writeFileSync(path.join(generatedShell.runtimeDir, 'applied-digest'), 'fixture-digest\n');
    fs.writeFileSync(path.join(generatedShell.runtimeDir, 'batch-checksum'), `${crypto.createHash('md5').update(shellBatch).digest('hex')}\n`);
    const pipelineInput = JSON.parse(JSON.stringify(rawProviderInput));
    pipelineInput.rules = pipelineInput.rules.filter(rule => !/empty-provider|missing-provider|not-a-cidr/.test(rule));
    fs.writeFileSync(path.join(generatedShell.runtimeDir, 'input.json'), JSON.stringify(pipelineInput));
    const pipeline = runPipeline(generatedShell.runtimeDir);
    assert.strictEqual(pipeline.error, undefined, `Pipeline failed to launch: ${pipeline.error || ''}`);
    assert.strictEqual(pipeline.status, 0, `Full parser/resolver/renderer pipeline must match shell: ${pipeline.stderr}`);
    const changedInput = JSON.parse(JSON.stringify(pipelineInput));
    changedInput.rules = [];
    fs.writeFileSync(path.join(generatedShell.runtimeDir, 'input.json'), JSON.stringify(changedInput));
    const changedPipeline = runPipeline(generatedShell.runtimeDir);
    assert.strictEqual(changedPipeline.error, undefined, `Changed-input pipeline failed to launch: ${changedPipeline.error || ''}`);
    assert.strictEqual(changedPipeline.status, 2, 'Pipeline must reject an empty resolver result');
    changedInput.rules = pipelineInput.rules.slice(0, 1);
    fs.writeFileSync(path.join(generatedShell.runtimeDir, 'input.json'), JSON.stringify(changedInput));
    const mismatchPipeline = runPipeline(generatedShell.runtimeDir);
    assert.strictEqual(mismatchPipeline.error, undefined, `Mismatch pipeline failed to launch: ${mismatchPipeline.error || ''}`);
    assert.strictEqual(mismatchPipeline.status, 1, 'Pipeline must report a nonempty, different candidate');
    const missingInput = JSON.parse(JSON.stringify(pipelineInput));
    delete missingInput.provider_cidrs.first;
    fs.writeFileSync(path.join(generatedShell.runtimeDir, 'input.json'), JSON.stringify(missingInput));
    const missingPipeline = runPipeline(generatedShell.runtimeDir);
    assert.strictEqual(missingPipeline.error, undefined, `Missing-provider pipeline failed to launch: ${missingPipeline.error || ''}`);
    assert.strictEqual(missingPipeline.status, 2, 'Pipeline must reject unresolved provider input');
    fs.writeFileSync(path.join(generatedShell.runtimeDir, 'input.json'), JSON.stringify(pipelineInput));
    fs.writeFileSync(path.join(generatedShell.runtimeDir, 'applied-digest'), 'wrong-digest\n');
    const invalidPipeline = runPipeline(generatedShell.runtimeDir);
    assert.strictEqual(invalidPipeline.error, undefined, `Invalid pipeline failed to launch: ${invalidPipeline.error || ''}`);
    assert.strictEqual(invalidPipeline.status, 2, 'Pipeline must reject inconsistent artifacts');
}
finally {
    generatedShell.cleanup();
}

const differencesByReason = new Map();
for (const difference of shellBaseline.intentional_differences) {
    const indexes = differencesByReason.get(difference.ucodeReason) || [];
    indexes.push(difference.ruleIndex);
    differencesByReason.set(difference.ucodeReason, indexes);
}
for (const [reason, indexes] of differencesByReason) {
    const skip = result.parser.diagnostics.skipped.find(item => item.reason === reason);
    assert.ok(skip, `Ucode must report shell differences as ${reason}`);
    assert.strictEqual(skip.count, indexes.length, `Unexpected count for shell difference ${reason}`);
    assert.strictEqual(skip.sample, defaultInput.rules[indexes[0]],
        `Unexpected first diagnostic sample for shell difference ${reason}`);
}

const setName = 'fp_0123456789ab';
const expectedLines = [
    `add set inet clash ${setName} { type ipv4_addr; flags interval; auto-merge; }`,
    `add element inet clash ${setName} { 10.0.0.0/24, 10.0.1.0/24 }`,
    `add rule inet clash CLASH_MARK ip daddr @${setName} tcp dport 443 counter meta mark set 0x80`,
    `add rule inet clash CLASH_MARK ip daddr @${setName} udp dport 50000-50100 counter meta mark set 0x81`,
    `add rule inet clash CLASH_MARK ip daddr @${setName} tcp dport { 80,443 } counter reject`,
    `add rule inet clash CLASH_MARK ip daddr @${setName} udp dport { 80,443 } counter reject`
];
assert.deepEqual(result.generator.lines, expectedLines);
assert.strictEqual(result.generator.batch, `${expectedLines.join('\n')}\n`);
assert.strictEqual(result.generator.error, null);

const artifactFixtureDir = path.join(__dirname, 'fixtures', 'grouped-and-shell-artifacts');
const exportedArtifacts = runExport(
    path.join(artifactFixtureDir, 'metadata.txt'),
    path.join(artifactFixtureDir, 'groups')
);
assert.strictEqual(exportedArtifacts.error, undefined, `Could not run shell artifact exporter: ${exportedArtifacts.error || ''}`);
assert.strictEqual(exportedArtifacts.status, 0, `Shell artifact export failed: ${exportedArtifacts.stderr}`);
const exportedInput = JSON.parse(exportedArtifacts.stdout);
assert.deepEqual(exportedInput, {
    rules: [], provider_cidrs: {}, auto_cidrs: [],
    nft: {
        tcp_mark: '0x80', udp_mark: '0x81',
        sets: [{ key: 'set_e0c1c11a2d347fda0c71c2b33b0e5671', cidrs: ['10.0.0.0/24', '10.0.1.0/24'] }],
        groups: [
            { key: 'set_e0c1c11a2d347fda0c71c2b33b0e5671', network: 'tcp', ports: '443', action: 'proxy' },
            { key: 'set_e0c1c11a2d347fda0c71c2b33b0e5671', network: 'udp', ports: '50000-50100', action: 'proxy' },
            { key: 'set_e0c1c11a2d347fda0c71c2b33b0e5671', network: '*', ports: '80,443', action: 'reject' }
        ]
    }
}, 'Shell artifacts must export to the normalized Ucode renderer contract');
const artifactShellBatch = fs.readFileSync(path.join(artifactFixtureDir, 'shell-candidate.nft'), 'utf8');
const artifactShadow = runShadow(exportedInput, artifactShellBatch);
assert.strictEqual(artifactShadow.error, undefined, `Could not run artifact shadow comparison: ${artifactShadow.error || ''}`);
assert.strictEqual(artifactShadow.status, 0, `Exported production-shaped artifacts must render identically: ${artifactShadow.stderr}`);
const artifactPipelineShadow = runShadowArtifacts(
    path.join(artifactFixtureDir, 'metadata.txt'),
    path.join(artifactFixtureDir, 'groups'),
    artifactShellBatch
);
assert.strictEqual(artifactPipelineShadow.error, undefined,
    `Could not run combined artifact shadow adapter: ${artifactPipelineShadow.error || ''}`);
assert.strictEqual(artifactPipelineShadow.status, 0,
    `Combined exporter/comparator adapter must match production-shaped artifacts: ${artifactPipelineShadow.stderr}`);
const artifactPipelineMismatch = runShadowArtifacts(
    path.join(artifactFixtureDir, 'metadata.txt'),
    path.join(artifactFixtureDir, 'groups'),
    `${artifactShellBatch}# changed shell candidate\n`
);
assert.strictEqual(artifactPipelineMismatch.error, undefined,
    `Could not run combined artifact mismatch check: ${artifactPipelineMismatch.error || ''}`);
assert.strictEqual(artifactPipelineMismatch.status, 1,
    'Combined artifact adapter must return mismatch when candidate differs');
const verboseMismatch = runShadow(defaultInput,
    `${artifactShellBatch}${Array.from({ length: 400 }, (_, index) => `# extra-${index}\n`).join('')}`);
assert.strictEqual(verboseMismatch.error, undefined, `Could not run bounded diff check: ${verboseMismatch.error || ''}`);
assert.strictEqual(verboseMismatch.status, 1, 'Large mismatch must still return the mismatch exit code');
assert.ok(verboseMismatch.stderr.split(/\r?\n/).length <= 85,
    'Mismatch diagnostics must stay bounded instead of flooding the router SSH session');
assert.match(verboseMismatch.stderr, /diff output limited to 80 lines/,
    'Large mismatch diagnostics must state that diff output was capped');

const invalidArtifactsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'asclash-export-invalid-'));
const invalidMetadataPath = path.join(invalidArtifactsDir, 'metadata.txt');
fs.writeFileSync(invalidMetadataPath, 'set_e0c1c11a2d347fda0c71c2b33b0e5671|tcp|443; delete table inet clash|proxy\n');
try {
    const invalidExport = runExport(invalidMetadataPath, path.join(artifactFixtureDir, 'groups'));
    assert.strictEqual(invalidExport.error, undefined, `Could not run invalid artifact check: ${invalidExport.error || ''}`);
    assert.strictEqual(invalidExport.status, 2, 'Unsafe metadata must be rejected');
    assert.strictEqual(invalidExport.stdout, '', 'Invalid artifacts must not produce partial JSON');
    const invalidPipeline = runShadowArtifacts(invalidMetadataPath, path.join(artifactFixtureDir, 'groups'), '');
    assert.strictEqual(invalidPipeline.error, undefined, `Could not run invalid adapter check: ${invalidPipeline.error || ''}`);
    assert.strictEqual(invalidPipeline.status, 2, 'Combined artifact adapter must fail closed on invalid metadata');
    const key = 'set_e0c1c11a2d347fda0c71c2b33b0e5671';
    const cidrPath = path.join(invalidArtifactsDir, `fakeip_port_group_${key}.cidr`);
    fs.writeFileSync(invalidMetadataPath, `${key}|tcp|443|proxy\n`);
    fs.writeFileSync(cidrPath, '10.0.0.0/24\n10.0.1.0/24');
    const noFinalNewline = runExport(invalidMetadataPath, invalidArtifactsDir);
    assert.strictEqual(noFinalNewline.status, 0, noFinalNewline.stderr);
    assert.deepStrictEqual(JSON.parse(noFinalNewline.stdout).nft.sets[0].cidrs, ['10.0.0.0/24', '10.0.1.0/24']);
    fs.writeFileSync(cidrPath, '10.0.0.0/24\n"unsafe"\n');
    const invalidCidrExport = runExport(invalidMetadataPath, invalidArtifactsDir);
    assert.strictEqual(invalidCidrExport.status, 2, 'Unsafe set rows must be rejected');
    assert.strictEqual(invalidCidrExport.stdout, '', 'Unsafe set rows must not produce partial JSON');
}
finally {
    fs.rmSync(invalidArtifactsDir, { recursive: true, force: true });
}

const shellCandidate = `${expectedLines.join('\n')}\n`;
const matchingShadow = runShadow(defaultInput, shellCandidate);
assert.strictEqual(matchingShadow.error, undefined, `Could not run shadow adapter: ${matchingShadow.error || ''}`);
assert.strictEqual(matchingShadow.status, 0, `Matching shadow candidate failed: ${matchingShadow.stderr}`);
assert.match(matchingShadow.stdout, /shadow: identical/);

const mismatchingShadow = runShadow(defaultInput, `${shellCandidate}# shell-only difference\n`);
assert.strictEqual(mismatchingShadow.error, undefined, `Could not run shadow adapter: ${mismatchingShadow.error || ''}`);
assert.strictEqual(mismatchingShadow.status, 1, 'A candidate difference must fail the shadow comparison');
assert.match(mismatchingShadow.stderr, /shadow: mismatch/);

const invalidShadowInput = JSON.parse(JSON.stringify(defaultInput));
invalidShadowInput.nft.groups[0].ports = '443; delete table inet clash';
const failedShadow = runShadow(invalidShadowInput, '');
assert.strictEqual(failedShadow.error, undefined, `Could not run shadow adapter: ${failedShadow.error || ''}`);
assert.strictEqual(failedShadow.status, 2, 'Ucode renderer errors must abort the shadow comparison');
assert.match(failedShadow.stderr, /invalid-ports/);

const unsafePorts = JSON.parse(JSON.stringify(defaultInput));
unsafePorts.nft.groups[0].ports = '443; delete table inet clash';
const rejected = runUcode(unsafePorts).generator;
assert.strictEqual(rejected.error, 'invalid-ports');
assert.deepEqual(rejected.lines, [], 'Invalid nft input must not produce a partial batch');

const unsafeCidr = JSON.parse(JSON.stringify(defaultInput));
unsafeCidr.nft.sets[0].cidrs[0] = '10.0.0.0/24; delete table inet clash';
const rejectedCidr = runUcode(unsafeCidr).generator;
assert.strictEqual(rejectedCidr.error, 'invalid-cidr-in-set_0123456789abcdef0123456789abcdef');
assert.deepEqual(rejectedCidr.lines, [], 'Invalid CIDR input must not produce a partial batch');
for (const value of ['256.0.0.1/24', '10.0.0.1/33', '10.0.0.1/', '10.0.0.1/24\n', '10.0.0.1/24\0junk', '']) {
    unsafeCidr.nft.sets[0].cidrs[0] = value;
    assert.strictEqual(runUcode(unsafeCidr).generator.error, rejectedCidr.error, `Invalid CIDR accepted: ${JSON.stringify(value)}`);
}

const bareAddress = JSON.parse(JSON.stringify(defaultInput));
bareAddress.nft.sets[0].cidrs = ['198.51.100.17', '0.0.0.0/0', '255.255.255.255/32', '001.002.003.004/032'];
bareAddress.nft.groups = [];
const bareAddressResult = runUcode(bareAddress).generator;
assert.strictEqual(bareAddressResult.error, null, 'A bare IPv4 provider entry is a valid /32 address');
assert.ok(bareAddressResult.lines.some(line => line.includes(bareAddress.nft.sets[0].cidrs.join(', '))));

const largeSet = JSON.parse(JSON.stringify(defaultInput));
largeSet.nft.sets[0].cidrs = Array.from({ length: 501 }, (_, i) => `198.18.${Math.floor(i / 256)}.${i % 256}/32`);
largeSet.nft.groups = [];
const chunked = runUcode(largeSet).generator;
const elementLines = chunked.lines.filter(line => line.startsWith('add element '));
assert.strictEqual(elementLines.length, 2, 'Large sets must be emitted in bounded nft element batches');
assert.strictEqual(elementLines[0].slice(elementLines[0].indexOf('{') + 1, -1).split(',').length, 500);
assert.strictEqual(elementLines[1].slice(elementLines[1].indexOf('{') + 1, -1).split(',').length, 1);

console.log('Experimental Ucode parser, resolver, production generator, renderer, and shadow comparison tests passed.');

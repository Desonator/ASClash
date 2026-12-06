'use strict';

const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const views = path.join(root, 'luci-app-asclash', 'rootfs', 'www', 'luci-static', 'resources', 'view', 'asclash');
function listViewSources(directory) {
	return fs.readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
		const fullPath = path.join(directory, entry.name);
		if (entry.isDirectory())
			return entry.name === 'ace' ? [] : listViewSources(fullPath);
		return entry.isFile() && entry.name.endsWith('.js') ? [fullPath] : [];
	});
}
const files = listViewSources(views);

function unescapeLiteral(value) {
	return value.replace(/\\([\\'"`])/g, '$1').replace(/\\n/g, '\n').replace(/\\t/g, '\t');
}

function readCatalog(language) {
	const file = path.join(root, 'luci-app-asclash', 'rootfs', 'po', language, 'asclash.po');
	const messages = new Set();
	const catalog = fs.readFileSync(file, 'utf8');
	for (const [, id, value] of catalog.matchAll(/^msgid ("(?:\\.|[^"\\])*")\r?\nmsgstr ("(?:\\.|[^"\\])*")/gm)) {
		const key = JSON.parse(id);
		if (key && JSON.parse(value).trim()) messages.add(key);
	}
	return messages;
}

const sourceKeys = new Set();
const callPatterns = [
	/(?:_|localized)\(\s*'((?:\\.|[^'\\])*)'/g,
	/(?:_|localized)\(\s*"((?:\\.|[^"\\])*)"/g
];
for (const file of files) {
	const source = fs.readFileSync(file, 'utf8');
	for (const pattern of callPatterns) {
		for (const match of source.matchAll(pattern)) {
			const key = unescapeLiteral(match[1]);
			if (key) sourceKeys.add(key);
		}
	}
}

const russian = readCatalog('ru');
const missing = [...sourceKeys].filter(key => !russian.has(key)).sort();
if (missing.length) {
	console.error(`Missing or empty Russian translations (${missing.length}):\n  ${missing.join('\n  ')}`);
	process.exit(1);
}
console.log(`Localization parity passed (${sourceKeys.size} English UI keys with Russian translations).`);

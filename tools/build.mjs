// Builds the package that goes to the Chrome Web Store: dist/offline-authenticator-<version>.zip.
//
//   node tools/build.mjs
//
// The archive holds the extension/ folder and nothing else, with every file stored under the same
// name and in the same order, and with fixed timestamps, so that the same commit always builds the
// same archive: the SHA-256 printed at the end can be compared with the one on the release page.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SOURCE = path.join(ROOT, 'extension');
const manifest = JSON.parse(fs.readFileSync(path.join(SOURCE, 'manifest.json'), 'utf8'));
const outDir = path.join(ROOT, 'dist');
const outFile = path.join(outDir, `offline-authenticator-v${manifest.version}.zip`);

// Everything the extension loads, and nothing else.
const files = [
  'manifest.json', manifest.action.default_popup, 'manage.html', 'popup.js', 'manage.js', 'styles.css',
  'totp.js', 'vault.js', 'store.js', 'ui.js', 'page.js', 'common-passwords.js',
  ...Object.values(manifest.icons),
  ...fs.readdirSync(path.join(SOURCE, '_locales')).sort().map((locale) => `_locales/${locale}/messages.json`),
];
for (const file of files) {
  if (!fs.existsSync(path.join(SOURCE, file))) throw new Error('missing file: ' + file);
}
const listed = [...new Set(files)].sort();
const present = [];
const walk = (dir) => {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const file = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(file);
    else if (entry.name !== '.DS_Store') present.push(path.relative(SOURCE, file));
  }
};
walk(SOURCE);
const extra = present.filter((file) => !listed.includes(file));
if (extra.length) throw new Error('files in extension/ that the build does not know: ' + extra.join(', '));

// A small ZIP writer: entries are stored uncompressed, which keeps the build free of dependencies.
const crcTable = new Uint32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
const crc32 = (data) => {
  let crc = 0xffffffff;
  for (const byte of data) crc = crcTable[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
};
const dosTime = (new Date(1980, 0, 1, 0, 0, 0));

function entry(name, data) {
  const nameBytes = Buffer.from(name, 'utf8');
  const crc = crc32(data);
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);          // version needed
  local.writeUInt16LE(0, 6);           // flags
  local.writeUInt16LE(0, 8);           // method: stored
  local.writeUInt16LE(dosTime.getSeconds() >> 1 | (dosTime.getMinutes() << 5) | (dosTime.getHours() << 11), 10);
  local.writeUInt16LE(dosTime.getDate() | (dosTime.getMonth() + 1 << 5) | (dosTime.getFullYear() - 1980 << 9), 12);
  local.writeUInt32LE(crc, 14);
  local.writeUInt32LE(data.length, 18);
  local.writeUInt32LE(data.length, 22);
  local.writeUInt16LE(nameBytes.length, 26);
  local.writeUInt16LE(0, 28);
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE(20, 4);
  central.writeUInt16LE(20, 6);
  central.writeUInt16LE(0, 8);
  central.writeUInt16LE(0, 10);
  central.writeUInt16LE(local.readUInt16LE(10), 12);
  central.writeUInt16LE(local.readUInt16LE(12), 14);
  central.writeUInt32LE(crc, 16);
  central.writeUInt32LE(data.length, 20);
  central.writeUInt32LE(data.length, 24);
  central.writeUInt16LE(nameBytes.length, 28);
  central.writeUInt32LE(0, 42);        // offset of the local header, filled in below
  return { nameBytes, local, central, data };
}

const entries = listed.map((name) => entry(name, fs.readFileSync(path.join(SOURCE, name))));
const parts = [];
let offset = 0;
for (const item of entries) {
  item.central.writeUInt32LE(offset, 42);
  parts.push(item.local, item.nameBytes, item.data);
  offset += item.local.length + item.nameBytes.length + item.data.length;
}
const centralStart = offset;
let centralSize = 0;
for (const item of entries) {
  parts.push(item.central, item.nameBytes);
  centralSize += item.central.length + item.nameBytes.length;
}
const end = Buffer.alloc(22);
end.writeUInt32LE(0x06054b50, 0);
end.writeUInt16LE(entries.length, 8);
end.writeUInt16LE(entries.length, 10);
end.writeUInt32LE(centralSize, 12);
end.writeUInt32LE(centralStart, 16);
parts.push(end);

const archive = Buffer.concat(parts);
fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(outFile, archive);
const sum = crypto.createHash('sha256').update(archive).digest('hex');
fs.writeFileSync(outFile + '.sha256', `${sum}  ${path.basename(outFile)}\n`);
console.log(`${path.relative(ROOT, outFile)}  ${(archive.length / 1024).toFixed(0)} KB  ${entries.length} files`);
console.log(`sha256 ${sum}`);

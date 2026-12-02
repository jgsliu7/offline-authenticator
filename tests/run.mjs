// Runs every test suite in order and prints one summary line per suite.
//
//   node tests/run.mjs              everything
//   node tests/run.mjs pages vault  only the suites named on the command line
//
// The exit code is 1 when any suite fails. The browser suites need Google Chrome; see README.md.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PYTHON = process.env.PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
const browserNeeded = ['pages', 'extension'];

const suites = [
  ['static', ['node', 'tests/static.test.mjs'], 'the rules that can be checked by reading the code'],
  ['totp', ['node', 'tests/totp.test.mjs'], 'codes and Base32 against public test vectors'],
  ['vault', ['node', 'tests/vault.test.mjs'], 'encryption, with Node\'s own crypto as the referee'],
  ['interop', ['node', 'tests/interop.test.mjs'], 'the extension and the recovery tool read the same files'],
  ['pages', ['node', 'tests/pages.test.mjs'], 'the interface, with the extension APIs stubbed'],
  ['extension', ['node', 'tests/extension.test.mjs'], 'the extension installed in a real Chrome'],
  ['recover', [PYTHON, '-W', 'error', '-m', 'unittest', 'tools.test_recover'], 'the recovery tool'],
];

const wanted = process.argv.slice(2);
const chosen = wanted.length ? suites.filter(([name]) => wanted.includes(name)) : suites;
if (wanted.some((name) => !suites.some(([suite]) => suite === name))) {
  console.error('unknown suite. Choose from: ' + suites.map(([name]) => name).join(', '));
  process.exit(2);
}

if (!wanted.length || wanted.some((name) => browserNeeded.includes(name))) {
  if (!fs.existsSync(process.env.CHROME || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome') && !process.env.CHROME && process.platform === 'darwin') {
    console.error('Google Chrome was not found. Set CHROME to its executable to run the browser suites.');
    process.exit(2);
  }
}

const failed = [];
const started = Date.now();
for (const [name, command, description] of chosen) {
  process.stdout.write(`\n== ${name}: ${description}\n`);
  const done = spawnSync(command[0], command.slice(1), { cwd: ROOT, encoding: 'utf8' });
  const output = (done.stdout || '') + (done.stderr || '');
  const lines = output.trim().split('\n');
  const summary = lines.find((line) => /ALL PASSED|^OK$/.test(line)) || lines.find((line) => /FAILED|FAILED \(|^Ran \d+ tests/.test(line)) || '';
  if (done.status === 0 && summary) {
    console.log(summary);
  } else {
    failed.push(name);
    // What did not pass, wherever in the run it happened. A tail of the output would hide an early
    // failure of a long suite behind the lines that came after it.
    const rest = output.split('\n').filter((line) => !/^PASS {2}/.test(line));
    console.log(rest.slice(0, 200).join('\n') + (rest.length > 200 ? `\n... ${rest.length - 200} more lines` : '') || `exit code ${done.status} ${done.error || ''}`);
  }
}
console.log(`\n${failed.length ? 'FAILED: ' + failed.join(', ') : 'All ' + chosen.length + ' suites passed'}  (${((Date.now() - started) / 1000).toFixed(0)} s)`);
process.exit(failed.length ? 1 : 0);

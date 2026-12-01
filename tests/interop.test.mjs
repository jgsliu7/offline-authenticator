// The extension and the recovery tool read and write the same files.
//
// tools/recover.py was written from docs/FORMAT.md alone, without looking at the extension, so this
// is a real test of the specification: whatever one of them writes, the other must read back.
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { spawnSync } from 'node:child_process';
import { EXT, ROOT, tmpDir } from './harness.mjs';
import { check, finish, guard } from './check.mjs';
import { SEED10, SEED20, SEED32, SEED_HALF20 } from './samples.mjs';
import { VECTOR, vectorEnvelope } from './vector.mjs';

for (const file of ['totp.js', 'vault.js']) vm.runInThisContext(fs.readFileSync(path.join(EXT, file), 'utf8'));
const V = globalThis.MFA_VAULT;
const T = globalThis.MFA_TOTP;

const PYTHON = process.env.PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
const TOOL = path.join(ROOT, 'tools', 'recover.py');
const PASSWORD = 'orchid lantern river stone';

// Runs the recovery tool. Returns { code, out, err }.
function recover(args, { stdin = '', cwd } = {}) {
  const done = spawnSync(PYTHON, ['-I', TOOL, ...args], { input: stdin, encoding: 'utf8', cwd });
  if (done.error) throw done.error;
  return { code: done.status, out: done.stdout, err: done.stderr };
}

// What the extension holds for an account, with the defaults filled in the way the tool reports them.
function asReported(account) {
  const split = T.splitName(account.name);
  const out = {
    id: account.id, name: account.name, secret: account.secret,
    issuer: account.issuer === undefined ? split.issuer : account.issuer,
    account: account.account === undefined ? split.account : account.account,
    algorithm: account.algorithm || 'SHA-1', digits: account.digits || 6, period: account.period || 30,
  };
  for (const key of ['added']) if (account[key] !== undefined) out[key] = account[key];
  return out;
}
const reported = (accounts) => accounts.map(asReported);
const sameSet = (a, b) => JSON.stringify(a) === JSON.stringify(b);

const work = tmpDir('offline-authenticator-interop-');
const file = (name) => path.join(work, name);
const write = (name, text) => { const target = file(name); fs.writeFileSync(target, text); return target; };
const read = (target) => fs.readFileSync(target, 'utf8');

await guard('interop', async () => {
  // ------------------------------------------------------------------ the tool runs at all
  const usage = recover(['--help']);
  check('the recovery tool starts with only the standard library', usage.code === 0 && /show/.test(usage.out) && /create/.test(usage.out), usage.err.slice(0, 300));

  // ------------------------------------------------------------------ the published vector
  const vectorFile = write('vector.json', JSON.stringify(vectorEnvelope()));
  const shown = recover(['show', vectorFile, '--password-stdin', '--json'], { stdin: VECTOR.password + '\n' });
  check('the tool opens the published vector', shown.code === 0, shown.err.slice(0, 300));
  check('and reports the published account', sameSet(JSON.parse(shown.out), reported(JSON.parse(VECTOR.plaintext).accounts)));

  // ------------------------------------------------------------------ what the extension seals, the tool opens
  const ours = [
    { id: 'a1', name: 'GitHub:alice', secret: SEED20, added: '2026-12-01 10:00:00' },
    { id: 'b2', name: 'OnlyName', secret: SEED10, digits: 8, period: 60, algorithm: 'SHA-512' },
    { id: 'c3', name: 'ACME Co:bob@example.com', secret: SEED32, issuer: 'ACME Co', account: 'bob@example.com' },
    { id: 'd4', name: 'Short:x', secret: SEED_HALF20 },
  ];
  const key = await V.deriveKey(PASSWORD, V.fromBase64(vectorEnvelope().kdf.salt), VECTOR.iterations);
  const sealed = await V.seal(key, { accounts: ours }, { salt: V.fromBase64(vectorEnvelope().kdf.salt), iterations: VECTOR.iterations });
  const oursFile = write('ours.json', V.serialize(sealed.envelope));
  const oursShown = recover(['show', oursFile, '--password-stdin', '--json'], { stdin: PASSWORD + '\n' });
  check('the tool opens a file the extension sealed', oursShown.code === 0, oursShown.err.slice(0, 300));
  check('with the same accounts', sameSet(JSON.parse(oursShown.out), reported(ours)));

  const randomSalt = V.randomBytes(16);
  const defaultSealed = await V.seal(await V.deriveKey(PASSWORD, randomSalt, V.RECOMMENDED_ITERATIONS), { accounts: ours }, { salt: randomSalt });
  const defaultFile = write('default.json', V.serialize(defaultSealed.envelope));
  check('the tool opens a vault with the default iteration count', recover(['show', defaultFile, '--password-stdin'], { stdin: PASSWORD + '\n' }).code === 0);

  const codes = recover(['show', oursFile, '--password-stdin', '--codes'], { stdin: PASSWORD + '\n' });
  const printed = [...codes.out.matchAll(/code (\d+)/g)].map((match) => match[1]);
  const started = Date.now();
  check('the tool prints a code for every account', printed.length === ours.length, codes.out);
  for (const [index, account] of ours.entries()) {
    const options = { digits: account.digits, period: account.period, algorithm: account.algorithm };
    // The tool used the time while it ran; allow the periods around that moment.
    const candidates = new Set([started - 40000, started, started + 40000].map((now) => T.counter(now, options.period || 30)));
    let agrees = false;
    for (const counter of candidates) if ((await T.hotp(T.decodeBase32(account.secret), counter, options.digits || 6, options.algorithm || 'SHA-1')) === printed[index]) agrees = true;
    check(`tool and extension compute the same code for ${account.name}`, agrees, printed[index]);
  }

  // ------------------------------------------------------------------ what the tool writes, the extension opens
  const source = [
    { name: 'Pasted:first', secret: SEED32.toLowerCase(), issuer: 'Pasted' },
    { name: 'Second:x', secret: ' jbsw y3dp ehpk 3pxp ', digits: 7, algorithm: 'SHA-256' },
    { name: 'Third', secret: SEED_HALF20 },
  ];
  const sourceFile = write('accounts.json', JSON.stringify(source));
  const theirFile = file('theirs.json');
  const created = recover(['create', theirFile, '--accounts', sourceFile, '--password-stdin', '--iterations', '1000000'], { stdin: PASSWORD + '\n' });
  check('the tool creates a vault', created.code === 0 && fs.existsSync(theirFile), created.err.slice(0, 300));
  const theirEnvelope = V.parseText(read(theirFile));
  check('with a header the extension accepts', (await V.inspectEnvelope(theirEnvelope), true));
  const opened = await V.open(await V.deriveKey(PASSWORD, V.fromBase64(theirEnvelope.kdf.salt), theirEnvelope.kdf.iterations), theirEnvelope);
  check('the extension opens a file the tool created', opened.payload.accounts.length === 3);
  check('the ids the tool makes satisfy the format', opened.payload.accounts.every((account) => /^[A-Za-z0-9_-]{1,64}$/.test(account.id)));
  check('the secret is canonical even though the source was padded with spaces', opened.payload.accounts.map((account) => account.secret).join() === [SEED32, SEED10, SEED_HALF20].join());
  const theirsShown = recover(['show', theirFile, '--password-stdin', '--json'], { stdin: PASSWORD + '\n' });
  check('both read the same accounts from that file', sameSet(JSON.parse(theirsShown.out), reported(opened.payload.accounts)));
  check('the parameters of an account survive the round trip', opened.payload.accounts[1].algorithm === 'SHA-256' && opened.payload.accounts[1].digits === 7);

  // A file whose numbers are written in another notation is read the same way by both.
  const looseText = read(theirFile).replace(/"version":\s*1\b/, '"version": 1.0').replace(/"iterations":\s*1000000\b/, '"iterations": 1e6');
  const looseFile = write('loose.json', looseText);
  check('the notation of numbers does not matter to the tool', looseText !== read(theirFile) && recover(['show', looseFile, '--password-stdin', '--json'], { stdin: PASSWORD + '\n' }).code === 0);
  check('nor to the extension', sameSet((await V.open(await V.deriveKey(PASSWORD, V.fromBase64(theirEnvelope.kdf.salt), theirEnvelope.kdf.iterations), V.parseText(looseText))).payload.accounts, opened.payload.accounts));

  // ------------------------------------------------------------------ they refuse the same files
  const before = recover(['show', oursFile, '--password-stdin'], { stdin: 'wrong password\n' });
  check('a wrong password: exit code 3, one line, nothing revealed', before.code === 3 && before.err.trim().split('\n').length === 1 && !before.out && !before.err.includes('wrong password'));

  const tampered = JSON.parse(read(oursFile));
  const bytes = Buffer.from(tampered.data, 'base64');
  bytes[10] ^= 0x80;
  tampered.data = bytes.toString('base64');
  const tamperedFile = write('tampered.json', JSON.stringify(tampered));
  const after = recover(['show', tamperedFile, '--password-stdin'], { stdin: PASSWORD + '\n' });
  check('a changed ciphertext: exit code 3', after.code === 3 && !after.out);

  const header = JSON.parse(read(oursFile));
  header.kdf.iterations += 1;
  const headerFile = write('header.json', JSON.stringify(header));
  check('a changed header: exit code 3', recover(['show', headerFile, '--password-stdin'], { stdin: PASSWORD + '\n' }).code === 3);

  const hugeStarted = Date.now();
  const huge = JSON.parse(read(oursFile));
  huge.kdf.iterations = 10 ** 12;
  const hugeFile = write('huge.json', JSON.stringify(huge));
  const refused = recover(['show', hugeFile, '--password-stdin'], { stdin: PASSWORD + '\n' });
  check('an absurd iteration count is refused before any work is done', refused.code === 2 && Date.now() - hugeStarted < 5000, refused.err.trim());

  const other = JSON.parse(read(oursFile));
  other.format = 'some-other-tool';
  const otherFile = write('other.json', JSON.stringify(other));
  check('another format: exit code 2', recover(['show', otherFile, '--password-stdin'], { stdin: PASSWORD + '\n' }).code === 2);
  check('a missing file: exit code 2', recover(['show', file('no-such-file.json'), '--password-stdin'], { stdin: PASSWORD + '\n' }).code === 2);

  // A valid encryption of content that breaks the rules.
  const { nodeEncrypt } = await import('./referee.mjs');
  const salt = Buffer.from(V.fromBase64(vectorEnvelope().kdf.salt));
  const iv = Buffer.from(V.fromBase64(vectorEnvelope().cipher.iv));
  const forged = nodeEncrypt(PASSWORD, JSON.stringify({ accounts: [{ id: 'a1', name: 'x', secret: SEED20 + 'B' }] }), { salt, iv, iterations: VECTOR.iterations });
  const forgedFile = write('forged.json', JSON.stringify(forged));
  check('a decrypted payload that breaks the rules: exit code 4', recover(['show', forgedFile, '--password-stdin'], { stdin: PASSWORD + '\n' }).code === 4);

  // ------------------------------------------------------------------ create refuses bad input without writing
  const bad = write('bad.json', JSON.stringify([{ name: 'x', secret: 'ABC' }]));
  const never = file('never.json');
  const rejected = recover(['create', never, '--accounts', bad, '--password-stdin'], { stdin: PASSWORD + '\n' });
  check('create refuses an invalid account and writes nothing', rejected.code !== 0 && !fs.existsSync(never));

  // ------------------------------------------------------------------ nothing private in what the tool prints on failure
  for (const result of [before, after, refused, rejected]) {
    check('the error output of the tool names no secret, password or account', ![SEED10, SEED20, SEED32, PASSWORD, 'alice'].some((private_) => result.err.includes(private_) || result.out.includes(private_)));
  }
});

fs.rmSync(work, { recursive: true, force: true });
finish('interop');

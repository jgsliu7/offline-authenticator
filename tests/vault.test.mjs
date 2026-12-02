// The vault: key derivation, encryption and validation. No browser needed.
//
// Node's own crypto library is the referee: what the extension encrypts, Node must be able to
// decrypt, and the other way round. The vectors come from docs/FORMAT.md.
import crypto from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { EXT } from './harness.mjs';
import { check, finish, guard } from './check.mjs';
import { nodeDecrypt, nodeEncrypt } from './referee.mjs';
import { VECTOR } from './vector.mjs';
import { SEED10, SEED20, SEED32 } from './samples.mjs';

for (const file of ['totp.js', 'vault.js', 'store.js']) vm.runInThisContext(fs.readFileSync(path.join(EXT, file), 'utf8'));
const V = globalThis.MFA_VAULT;

const SALT = Buffer.from(VECTOR.saltHex, 'hex');
const IV = Buffer.from(VECTOR.ivHex, 'hex');
const VECTOR_PASSWORD = VECTOR.password;
const VECTOR_KEY = VECTOR.keyHex;
const VECTOR_PLAINTEXT = VECTOR.plaintext;
const vectorEnvelope = () => ({
  format: 'offline-authenticator-vault',
  version: 1,
  kdf: { name: 'PBKDF2', hash: 'SHA-256', salt: SALT.toString('base64'), iterations: VECTOR.iterations },
  cipher: { name: 'AES-GCM', iv: IV.toString('base64') },
  data: VECTOR.data,
});

const clone = (value) => JSON.parse(JSON.stringify(value));
const same = (a, b) => isDeepStrictEqual(JSON.parse(JSON.stringify(a)), JSON.parse(JSON.stringify(b)));
const account = (extra) => Object.assign({ id: 'a1', name: 'GitHub:alice', secret: SEED20 }, extra);
const codeOf = (promise) => promise.then(() => 'OK', (e) => e.code || String(e));

await guard('vault', async () => {
  // ---- key derivation and the known-answer vector
  check('PBKDF2 key matches the vector (ASCII password)', Buffer.from(await V.deriveKey(VECTOR_PASSWORD, SALT, 1000000)).toString('hex') === VECTOR_KEY);
  check('PBKDF2 key matches the vector (non-ASCII password)', Buffer.from(await V.deriveKey(VECTOR.otherPassword, SALT, 1000000)).toString('hex') === VECTOR.otherKeyHex);

  const key = await V.deriveKey(VECTOR_PASSWORD, SALT, 1000000);
  const opened = await V.open(key, vectorEnvelope());
  check('the vector decrypts to the published payload', same(opened.payload, JSON.parse(VECTOR_PLAINTEXT)));
  check('the iteration count is reported', opened.iterations === 1000000);

  // ---- Base64 strictness
  check('canonical base64 is accepted', V.fromBase64('AAECAwQFBgcICQoLDA0ODw==').length === 16);
  for (const [label, text] of [['missing padding', 'AAECAwQFBgcICQoLDA0ODw'], ['the url-safe alphabet', 'AB+_=='],
    ['whitespace', 'AAECAwQFBgcICQoLDA0ODw==\n'], ['non-zero padding bits', 'AB=='], ['not base64 at all', '***'], ['empty', ''], ['a number', 7]]) {
    check('base64 is refused: ' + label, V.fromBase64(text) === null);
  }

  // ---- sealing, verified by Node
  const payload = { accounts: [account(), account({ id: 'b2', name: 'OnlyName', secret: SEED10, digits: 8, period: 60, algorithm: 'SHA-512' })] };
  const { envelope, salt, iterations } = await V.seal(key, payload, { salt: SALT, iterations: 1000000 });
  check('seal keeps the salt and iteration count it was given', salt === SALT && iterations === 1000000);
  check('Node decrypts what the extension sealed', same(JSON.parse(nodeDecrypt(VECTOR_PASSWORD, envelope)), payload));
  const second = await V.seal(key, payload, { salt: SALT, iterations: 1000000 });
  check('every sealing uses a fresh IV', second.envelope.cipher.iv !== envelope.cipher.iv && second.envelope.data !== envelope.data);
  const round = await V.open(key, V.parseText(V.serialize(envelope)));
  check('serialized text parses and opens to the same accounts', same(round.payload, payload));

  // ---- Node's encryption, verified by the extension
  const fromNode = nodeEncrypt(VECTOR_PASSWORD, JSON.stringify(payload), { salt: SALT, iv: IV, iterations: 1000000 });
  check('the extension opens what Node sealed', same((await V.open(key, fromNode)).payload, payload));

  // ---- default parameters
  const fresh = await V.seal(key, payload);
  check('a new vault uses the recommended iteration count and a random 16-byte salt', fresh.envelope.kdf.iterations === V.RECOMMENDED_ITERATIONS && V.fromBase64(fresh.envelope.kdf.salt).length === 16);
  const other = await V.seal(key, payload);
  check('two new vaults get different salts', fresh.envelope.kdf.salt !== other.envelope.kdf.salt);

  // ---- tampering
  const flipped = clone(envelope);
  const bytes = Buffer.from(flipped.data, 'base64');
  bytes[3] ^= 0x01;
  flipped.data = bytes.toString('base64');
  check('a changed byte in the ciphertext is refused as a wrong password', (await codeOf(V.open(key, flipped))) === 'BAD_PASSWORD');
  for (const [label, mutate] of [
    ['format', (e) => { e.format = 'something-else'; }],
    ['version', (e) => { e.version = 2; }],
    ['version as a string', (e) => { e.version = '1'; }],
    ['kdf name', (e) => { e.kdf.name = 'scrypt'; }],
    ['kdf hash', (e) => { e.kdf.hash = 'SHA-512'; }],
    ['cipher name', (e) => { e.cipher.name = 'AES-CBC'; }],
  ]) {
    const bad = clone(envelope);
    mutate(bad);
    check('another ' + label + ' is refused as unsupported', (await codeOf(V.open(key, bad))) === 'UNSUPPORTED');
  }
  for (const [label, mutate] of [
    ['iteration count in the header', (e) => { e.kdf.iterations = 1000001; }],
    ['salt in the header', (e) => { e.kdf.salt = Buffer.alloc(16, 9).toString('base64'); }],
    ['IV in the header', (e) => { e.cipher.iv = Buffer.alloc(12, 9).toString('base64'); }],
  ]) {
    const bad = clone(envelope);
    mutate(bad);
    // The header is authenticated, so even a change that would produce a different key fails as
    // "wrong password or altered" rather than being silently accepted.
    check('a changed ' + label + ' makes decryption fail', ['BAD_PASSWORD'].includes(await codeOf(V.open(key, bad))));
  }
  // To prove the header itself is authenticated (not just that the key changed), seal with a fixed
  // header, then alter the header while keeping the matching key.
  {
    const sealed = await V.seal(key, payload, { salt: SALT, iterations: 1000000 });
    const tampered = clone(sealed.envelope);
    tampered.kdf.iterations = 1000001;
    const keyForTampered = await V.deriveKey(VECTOR_PASSWORD, SALT, 1000001);
    check('the header is authenticated even when the attacker holds a matching key', (await codeOf(V.open(keyForTampered, tampered))) === 'BAD_PASSWORD');
  }

  // ---- malformed files: refused before any slow work
  const quick = async (label, bad, expected) => {
    const started = process.hrtime.bigint();
    const code = await codeOf(V.open(key, bad));
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    check(label + ' is refused as ' + expected, code === expected);
    check(label + ' is refused without deriving a key', ms < 300, ms.toFixed(1) + ' ms');
  };
  for (const [label, value] of [['far too many iterations', 10 ** 12], ['too few iterations', 999999], ['one iteration', 1], ['a negative count', -5], ['a fraction', 1000000.5], ['a string', '1000000'], ['null', null]]) {
    const bad = clone(envelope);
    bad.kdf.iterations = value;
    await quick('an iteration count that is ' + label, bad, 'MALFORMED');
  }
  const variant = (label, mutate) => { const bad = clone(envelope); mutate(bad); return [label, bad]; };
  const malformed = [
    variant('a salt of the wrong length', (e) => { e.kdf.salt = Buffer.alloc(8).toString('base64'); }),
    variant('an IV of the wrong length', (e) => { e.cipher.iv = Buffer.alloc(16).toString('base64'); }),
    variant('data too short to hold ciphertext and a tag', (e) => { e.data = Buffer.alloc(10).toString('base64'); }),
    variant('data above the size limit', (e) => { e.data = crypto.randomBytes(1048577).toString('base64'); }),
    variant('a missing field', (e) => { delete e.cipher.iv; }),
    variant('a salt that is not a string', (e) => { e.kdf.salt = 123; }),
    ['an array instead of an object', [1, 2, 3]],
    ['null', null],
    ['a string', 'offline-authenticator-vault'],
  ];
  for (const [label, bad] of malformed) await quick(label, bad, 'MALFORMED');
  const outcome = (fn) => { try { fn(); return 'OK'; } catch (e) { return e.code || String(e); } };
  check('text that is not JSON is malformed', outcome(() => V.parseText('hello')) === 'MALFORMED');
    check('text above the size limit is malformed', outcome(() => V.parseText(' '.repeat(4 * 1048576 + 2))) === 'MALFORMED');

  // ---- decrypted content that is not valid
  const corrupt = async (label, plaintext) => {
    const forged = nodeEncrypt(VECTOR_PASSWORD, plaintext, { salt: SALT, iv: IV, iterations: 1000000 });
    check('valid encryption of ' + label + ' is refused as corrupt', (await codeOf(V.open(key, forged))) === 'CORRUPT');
  };
  await corrupt('text that is not JSON', 'hello there');
  await corrupt('invalid UTF-8', Buffer.from([0xff, 0xfe, 0xfd]).toString('latin1'));
  await corrupt('JSON without accounts', '{"nothing":true}');
  await corrupt('an account that is not an object', '{"accounts":["x"]}');
  await corrupt('an account without a name', '{"accounts":[{"id":"a1","secret":"' + SEED20 + '"}]}');
  await corrupt('a name that is only spaces', JSON.stringify({ accounts: [account({ name: '   ' })] }));
  await corrupt('a name that is too long', JSON.stringify({ accounts: [account({ name: 'x'.repeat(81) })] }));
  await corrupt('a name with a leading space', JSON.stringify({ accounts: [account({ name: ' x' })] }));
  await corrupt('an id with the wrong characters', JSON.stringify({ accounts: [account({ id: 'a b' })] }));
  await corrupt('two accounts with the same id', JSON.stringify({ accounts: [account(), account()] }));
  await corrupt('a secret that is too short', JSON.stringify({ accounts: [account({ secret: 'GEZDGNBVGY3TQOJ' })] }));
  await corrupt('a secret outside the alphabet', JSON.stringify({ accounts: [account({ secret: 'GEZDGNBVGY3TQOJ1' })] }));
  await corrupt('a secret that is not canonical', JSON.stringify({ accounts: [account({ secret: 'GEZDGNBVGY3TQOJQQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ' })] }));
  await corrupt('digits out of range', JSON.stringify({ accounts: [account({ digits: 5 })] }));
  await corrupt('digits far out of range', JSON.stringify({ accounts: [account({ digits: 99999 })] }));
  await corrupt('period out of range', JSON.stringify({ accounts: [account({ period: 301 })] }));
  await corrupt('digits as a string', JSON.stringify({ accounts: [account({ digits: '6' })] }));
  await corrupt('an unknown algorithm', JSON.stringify({ accounts: [account({ algorithm: 'MD5' })] }));
  await corrupt('an issuer that is too long', JSON.stringify({ accounts: [account({ issuer: 'x'.repeat(65) })] }));
  await corrupt('too many accounts', JSON.stringify({ accounts: Array.from({ length: 1001 }, (_, i) => account({ id: 'id' + i })) }));

  // seal() validates too, so nothing invalid is ever written
  check('seal refuses an invalid account', (await codeOf(V.seal(key, { accounts: [account({ digits: 99999 })] }))) === 'CORRUPT');
  check('seal refuses an iteration count out of range', (await codeOf(V.seal(key, payload, { salt: SALT, iterations: 5 }))) === 'MALFORMED');
  check('seal refuses a salt of the wrong length', (await codeOf(V.seal(key, payload, { salt: new Uint8Array(8), iterations: 1000000 }))) === 'MALFORMED');

  // normalizeAccount keeps only known fields and drops empty optional ones
  const normalized = V.normalizeAccount(account({ issuer: '', added: '2026-12-01 10:00:00', extra: 'ignored' }));
  check('normalizeAccount keeps only the fields of the format', JSON.stringify(Object.keys(normalized)) === JSON.stringify(['id', 'name', 'secret', 'added']));

  // numbers are judged by value (docs/FORMAT.md section 1)
  const wholeValued = clone(envelope);
  wholeValued.version = 1.0;
  wholeValued.kdf.iterations = 1000000.0;
  check('a version and an iteration count written as whole-valued floats are accepted', same((await V.open(key, wholeValued)).payload, payload));
  const integralText = nodeEncrypt(VECTOR.password, JSON.stringify(payload), { salt: SALT, iv: IV, iterations: 1000000, header: { version: 1e0, kdf: { name: 'PBKDF2', hash: 'SHA-256', salt: SALT.toString('base64'), iterations: 1e6 } } });
  check('the AAD uses the decimal integer even when the file writes an exponent', same((await V.open(key, integralText)).payload, payload));
  for (const [label, value] of [['the string "1"', '1'], ['true', true], ['1.5', 1.5], ['null', null]]) {
    check('a version of ' + label + ' is refused as unsupported', (await codeOf(V.open(key, Object.assign(clone(envelope), { version: value })))) === 'UNSUPPORTED');
  }
  for (const [label, value] of [['a float that is not whole', 1000000.5], ['a string', '1000000'], ['true', true]]) {
    check('an iteration count of ' + label + ' is refused as malformed', (await codeOf(V.open(key, Object.assign(clone(envelope), { kdf: Object.assign({}, envelope.kdf, { iterations: value }) })))) === 'MALFORMED');
  }

  // optional text fields: null and "" are the same as absent
  const sparse = V.normalizeAccount(account({ issuer: null, account: '', added: null }));
  check('null and "" in issuer, account and added mean "not set"', JSON.stringify(Object.keys(sparse)) === JSON.stringify(['id', 'name', 'secret']));
  check('a stored name with surrounding whitespace is corrupt', (await codeOf(Promise.resolve().then(() => V.normalizeAccount(account({ name: 'GitHub:alice ' }))))) === 'CORRUPT');
  for (const field of ['id', 'name', 'secret']) {
    const broken = {};
    Object.assign(broken, account(), { [field]: null });
    check('null is not allowed for ' + field, outcome(() => V.normalizeAccount(broken)) === 'CORRUPT');
  }
  check('a whole-valued float is accepted for digits and period', V.normalizeAccount(account({ digits: 6.0, period: 30.0 })).digits === 6);

  // ---- otpauth links
  const link = 'otpauth://totp/ACME%20Co:alice@example.com?secret=' + SEED20 + '&issuer=ACME%20Co';
  check('an otpauth link is parsed', JSON.stringify(V.parseOtpauth(link)) === JSON.stringify({ data: { name: 'ACME Co:alice@example.com', secret: SEED20, issuer: 'ACME Co', account: 'alice@example.com' } }));
  check('otpauth parameters are kept', JSON.stringify(V.parseOtpauth('otpauth://totp/BigCo:bob?secret=' + SEED32 + '&algorithm=SHA256&digits=8&period=60'))
    === JSON.stringify({ data: { name: 'BigCo:bob', secret: SEED32, issuer: 'BigCo', account: 'bob', algorithm: 'SHA-256', digits: 8, period: 60 } }));
  check('an otpauth link without a colon in the label has no account part', JSON.stringify(V.parseOtpauth('otpauth://totp/JustAName?secret=' + SEED10))
    === JSON.stringify({ data: { name: 'JustAName', secret: SEED10 } }));
  check('the issuer parameter wins over the label', V.parseOtpauth('otpauth://totp/wrong:alice?secret=' + SEED10 + '&issuer=Right').data.issuer === 'Right');
  check('a secret in lower case and with padding is normalised', V.parseOtpauth('otpauth://totp/x?secret=' + SEED10.toLowerCase() + '==').data.secret === SEED10);
  check('a hotp link is refused', V.parseOtpauth('otpauth://hotp/x?secret=' + SEED10).error === 'importHotpUnsupported');
  check('a link without a secret is refused', V.parseOtpauth('otpauth://totp/x').error === 'importBadSecret');
  check('a link with a secret that is too short is refused', V.parseOtpauth('otpauth://totp/x?secret=ABC').error === 'importBadSecret');
  check('a link with an unknown algorithm is refused', V.parseOtpauth('otpauth://totp/x?secret=' + SEED10 + '&algorithm=MD5').error === 'importBadAlgorithm');
  check('a link with too many digits is refused', V.parseOtpauth('otpauth://totp/x?secret=' + SEED10 + '&digits=99').error === 'importBadParameters');
  check('a link with a period that is too short is refused', V.parseOtpauth('otpauth://totp/x?secret=' + SEED10 + '&period=1').error === 'importBadParameters');
  check('a link with a non-numeric period is refused', V.parseOtpauth('otpauth://totp/x?secret=' + SEED10 + '&period=abc').error === 'importBadParameters');
  check('a link without any name is refused', V.parseOtpauth('otpauth://totp/?secret=' + SEED10).error === 'importBadLink');
  check('something that is not otpauth is refused', V.parseOtpauth('https://example.com/?secret=' + SEED10).error === 'importBadLink');
  check('garbage is refused', V.parseOtpauth('nonsense').error === 'importBadLink');
  check('otpauth data passes account validation', (() => { try { V.normalizeAccount(Object.assign({ id: 'x' }, V.parseOtpauth(link).data)); return true; } catch (e) { return false; } })());
  check('a label with spaces around it is trimmed', V.parseOtpauth('otpauth://totp/%20GitHub%3Aalice%20?secret=' + SEED10).data.name === 'GitHub:alice');
  check('a label that is too long is refused as a name problem, not as a corrupt file', V.parseOtpauth('otpauth://totp/' + 'x'.repeat(81) + '?secret=' + SEED10).error === 'nameInvalid');
  check('a label with a line break or a direction mark is refused as such', V.parseOtpauth('otpauth://totp/a%0Ab?secret=' + SEED10).error === 'nameHasControlChars'
    && V.parseOtpauth('otpauth://totp/%E2%80%AEevil?secret=' + SEED10).error === 'nameHasControlChars');
  check('an issuer derived from the label is held to the issuer rule', V.parseOtpauth('otpauth://totp/' + 'y'.repeat(65) + ':bob?secret=' + SEED10).error === 'nameInvalid');
  check('an issuer parameter is held to the same rules', V.parseOtpauth('otpauth://totp/x?secret=' + SEED10 + '&issuer=' + 'y'.repeat(65)).error === 'nameInvalid'
    && V.parseOtpauth('otpauth://totp/x?secret=' + SEED10 + '&issuer=a%09b').error === 'nameHasControlChars');

  // ---- the plaintext list of version 1.x
  const legacy = [
    '// 本机的 MFA 账号，明文保存。',
    'window.MFA_ACCOUNTS = [',
    '  { "name": "GitHub:alice", "secret": "' + SEED20 + '", "added": "2024-01-01 00:00:00" },',
    '  // a commented-out line that must be ignored: { "name": "x", "secret": "y" },',
    '  { "name": "OnlyName", "secret": "' + SEED10 + '" },',
    '];',
    '',
  ].join('\n');
  check('an old accounts.js is parsed, comments and trailing comma included', JSON.stringify(V.parseLegacyAccounts(legacy)) === JSON.stringify([
    { name: 'GitHub:alice', secret: SEED20, added: '2024-01-01 00:00:00' }, { name: 'OnlyName', secret: SEED10 },
  ]));
  check('a plain JSON array is parsed', V.parseLegacyAccounts(JSON.stringify([{ name: 'x:y', secret: SEED10 }])).length === 1);
  check('a JSON object holding an array is parsed', V.parseLegacyAccounts('{"accounts":[{"name":"x:y","secret":"' + SEED10 + '"}]}').length === 1);
  check('a list with a comment line before the array is parsed', V.parseLegacyAccounts('// c\n[{"name":"x","secret":"' + SEED10 + '"}]').length === 1);
  check('text without a list is malformed', outcome(() => V.parseLegacyAccounts('nothing here')) === 'MALFORMED');
  check('a broken list is malformed', outcome(() => V.parseLegacyAccounts('[{name: x}]')) === 'MALFORMED');
  check('a name that contains brackets and a comment marker survives', V.parseLegacyAccounts('[{"name":"a[1] // b","secret":"' + SEED10 + '"}]')[0].name === 'a[1] // b');

  // ---- the store: two pages, one vault
  // Outside a browser the store keeps its two areas in memory, which is enough to follow its rules.
  {
    const S = globalThis.MFA_STORE;
    const salt = V.randomBytes(16);
    const key = await V.deriveKey(VECTOR_PASSWORD, salt, 1000000);
    const alice = account({ id: 'a1' });
    const bob = account({ id: 'a2', name: 'GitLab:bob', secret: SEED10 });
    const carol = account({ id: 'a3', name: 'Other:carol', secret: SEED32 });
    const first = await S.storeAccounts(key, [alice], salt, 1000000);
    const stored = JSON.parse(JSON.stringify(await S.getVault()));   // as Chrome would hand it back
    check('what the store wrote is read back and opens with the key', stored.data === first.data && (await V.open(key, stored)).payload.accounts.length === 1);
    const second = await S.writeAccounts(key, stored, [alice, bob]);
    check('a write keeps the key, the salt and the iteration count, and gets a fresh IV',
      second.kdf.salt === stored.kdf.salt && second.kdf.iterations === stored.kdf.iterations && second.cipher.iv !== stored.cipher.iv
      && (await V.open(key, await S.getVault())).payload.accounts.length === 2);
    check('a page recognises its own write, as Chrome hands it back, and not the one before', S.wasWrittenHere(JSON.parse(JSON.stringify(second))) && !S.wasWrittenHere(stored));
    // Another page stores an account of its own before this page writes again.
    const elsewhere = await S.storeAccounts(key, [alice, carol], salt, 1000000);
    const refused = await S.writeAccounts(key, second, [alice, bob]).then(() => null, (e) => e.message);
    check('a write based on a vault that another page has replaced is refused, and that page\'s accounts stay',
      refused === 'the vault was changed elsewhere' && (await S.getVault()).data === elsewhere.data);
    check('with the current vault as the basis, the same write goes through',
      (await V.open(key, await S.writeAccounts(key, elsewhere, [alice, carol, bob]))).payload.accounts.length === 3);
    // A password change builds a vault of its own; it takes the current vault as its basis as well.
    const basis = await S.getVault();   // what the page read before it started
    const third = await S.storeAccounts(key, [alice, carol], salt, 1000000);   // another page writes first
    const refusedChange = await S.createVault(VECTOR_PASSWORD, [bob], basis).then(() => null, (e) => e.message);
    check('a new vault based on one that another page has replaced is refused, and that page\'s accounts stay',
      refusedChange === S.CHANGED_MESSAGE && (await S.getVault()).data === third.data);
    const replaced = await S.createVault(VECTOR_PASSWORD, [alice, carol, bob], third);
    check('with the current vault as the basis, the new vault is written',
      S.wasWrittenHere(JSON.parse(JSON.stringify(replaced.vault))) && (await V.open(replaced.key, await S.getVault())).payload.accounts.length === 3);
    // Unlocking a vault of an older iteration count upgrades it in one go, and checks first.
    const OLD = 1000000;
    const oldSalt = V.randomBytes(16);
    const oldKey = await V.deriveKey(VECTOR_PASSWORD, oldSalt, OLD);
    const old = await S.storeAccounts(oldKey, [alice, bob], oldSalt, OLD);
    const opened = await S.afterUnlock(VECTOR_PASSWORD, oldKey, old, (await V.open(oldKey, old)).payload);
    check('a vault with an old iteration count is unlocked and upgraded at once',
      opened.vault.kdf.iterations === V.RECOMMENDED_ITERATIONS && opened.vault.kdf.salt === old.kdf.salt
      && (await V.open(opened.key, await S.getVault())).payload.accounts.length === 2 && S.wasWrittenHere(await S.getVault()));
    const stale = await S.afterUnlock(VECTOR_PASSWORD, oldKey, old, { accounts: [alice] }).then(() => null, (e) => e.message);
    check('unlocking on the basis of a vault that another page has replaced is refused', stale === S.CHANGED_MESSAGE && (await S.getVault()).data === opened.vault.data);
    // Another page writes while the new key is being derived: the check right before the write refuses.
    const old2 = await S.storeAccounts(oldKey, [alice], oldSalt, OLD);
    const realDerive = V.deriveKey;
    const during = await (async () => {
      V.deriveKey = async (...args) => { await S.storeAccounts(key, [alice, carol], salt, 1000000); return realDerive(...args); };
      try {
        return await S.afterUnlock(VECTOR_PASSWORD, oldKey, old2, { accounts: [alice] }).then(() => null, (e) => e.message);
      } finally {
        V.deriveKey = realDerive;
      }
    })();
    check('a write made by another page during the derivation is not written over', during === S.CHANGED_MESSAGE && (await V.open(key, await S.getVault())).payload.accounts.length === 2);
    // Without a master password: the secret and the vault it opens arrive together, and leave together.
    check('before any of this there is no secret beside the vault', (await S.getDeviceSecret()) === null);
    const made = await S.createDeviceVault([alice, carol], await S.getVault());
    const secret = await S.getDeviceSecret();
    check('creating a vault without a master password writes the secret beside it, and both in one write',
      typeof secret === 'string' && secret.length === 44 && (await V.open(made.key, await S.getVault())).payload.accounts.length === 2
      && S.wasWrittenHere(await S.getVault()));
    check('the key is kept in the session, marked as coming from the secret',
      (await S.unlockSource(await S.getVault())) === 'device' && Buffer.from(await S.peekUnlockedKey(await S.getVault(), { lockPolicy: 'untilExit' })).equals(Buffer.from(made.key)));
    check('the page opens it again with the secret, with no password',
      Buffer.from((await S.unlockWithDevice(await S.getVault())).key).equals(Buffer.from(made.key)));
    check('a password does not open it, and the master-password source is not claimed',
      (await S.unlock(VECTOR_PASSWORD, await S.getVault()).then(() => 'opened', (e) => e.code)) === 'BAD_PASSWORD');
    // On the basis of a vault another page has replaced: refused, and no secret is left behind.
    const basis2 = await S.getVault();
    const fourth = await S.writeAccounts(made.key, basis2, [alice]);
    const refusedDevice = await S.createDeviceVault([bob], basis2).then(() => null, (e) => e.message);
    check('a refused write leaves no secret that opens nothing', refusedDevice === S.CHANGED_MESSAGE && (await S.getDeviceSecret()) === secret && (await S.getVault()).data === fourth.data);
    // Setting a master password: the vault first, then the secret goes.
    const withPassword = await S.createVault(VECTOR_PASSWORD, [alice, bob], fourth);
    await S.forgetDeviceSecret();
    check('with a master password the key is kept as coming from the password, and the secret is gone',
      (await S.unlockSource(await S.getVault())) === 'password' && (await S.getDeviceSecret()) === null
      && (await V.open(withPassword.key, await S.getVault())).payload.accounts.length === 2);
    check('a leftover secret beside a password-protected vault does not open it, and does not pass for the mode',
      (await S.unlockWithDevice(await S.getVault())) === null && (await S.unlockSource(await S.getVault())) === 'password');

    // The lock policy is for a key that comes from a master password. The key of a vault without one
    // is kept under every policy: the stored policy may be left over from a time with a password.
    await S.createDeviceVault([alice, carol], await S.getVault());
    const itsVault = await S.getVault();
    const peekLater = async (envelope, prefs) => {
      const realNow = Date.now;
      Date.now = () => realNow() + 16 * 60 * 1000;   // sixteen idle minutes
      try {
        return await S.peekUnlockedKey(envelope, prefs);
      } finally {
        Date.now = realNow;
      }
    };
    check('without a master password the key is kept after fifteen idle minutes, whatever the stored policy',
      (await peekLater(itsVault, { lockPolicy: 'idle15' })) !== null && (await peekLater(itsVault, { lockPolicy: 'always' })) !== null);
    // A password again, and the step that removes the secret never runs, as when the extension is
    // reloaded in between: the secret is left beside a vault it cannot open.
    const withPasswordAgain = await S.createVault(VECTOR_PASSWORD, [alice, bob], itsVault);
    const leftover = await S.getDeviceSecret();
    check('a secret left beside a password-protected vault, by a change that stopped halfway, opens nothing and is not the mode',
      typeof leftover === 'string' && (await S.unlockWithDevice(await S.getVault())) === null && (await S.unlockSource(await S.getVault())) === 'password');
    check('the policy holds for the password\'s key all the same: after fifteen idle minutes it is gone',
      (await peekLater(await S.getVault(), { lockPolicy: 'idle15' })) === null);
    await S.afterUnlock(VECTOR_PASSWORD, withPasswordAgain.key, await S.getVault(), (await V.open(withPasswordAgain.key, await S.getVault())).payload);
    // It is not taken away, not even now that the password has opened the vault: between such a
    // check and the removal another page may have made a vault without a password again, whose
    // secret the removal would then take.
    check('unlocking with the password leaves the leftover secret where it is, and it still decides nothing',
      (await S.getDeviceSecret()) === leftover && (await S.unlockSource(await S.getVault())) === 'password'
      && (await S.peekUnlockedKey(await S.getVault(), { lockPolicy: 'untilExit' })) !== null);
    // The next change of mode replaces it: a vault without a password brings a secret of its own.
    await S.createDeviceVault([alice], await S.getVault());
    const newest = await S.getDeviceSecret();
    check('removing the password again replaces the leftover secret with one that opens the new vault',
      newest !== leftover && typeof newest === 'string' && (await S.unlockWithDevice(await S.getVault())) !== null
      && (await S.unlockSource(await S.getVault())) === 'device');
    // Under the every-time policy nothing that could unlock stays in the session area, the key of
    // the time without a password included.
    const beforeThePassword = await S.getVault();
    await S.setPrefs({ lockPolicy: 'always' });
    check('without a master password the key is in the session area under the every-time policy as well',
      (await S.peekUnlockedKey(beforeThePassword, { lockPolicy: 'always' })) !== null);
    await S.createVault(VECTOR_PASSWORD, [alice, bob], beforeThePassword);
    check('setting a password under the every-time policy takes the key of the time without one out of the session area',
      (await S.peekUnlockedKey(beforeThePassword, { lockPolicy: 'untilExit' })) === null);
    await S.setPrefs({ lockPolicy: 'untilExit' });
  }

  // ---- names: no line breaks, no control characters, no marks that change the writing direction
  for (const [field, bad] of [['name', 'GitHub\nalice'], ['name', 'a\u0000b'], ['name', '\u202eevil'], ['name', 'GitHub\u2066alice'], ['name', 'Pay\u200bPal'], ['issuer', 'a\u200eb'], ['account', 'a\u061cb'],
    ['issuer', 'Git\u0001Hub'], ['account', 'al\tice'], ['added', '2026\u007f']]) {
    const input = account();
    input[field] = bad;
    check(`${field} holding ${JSON.stringify(bad)} is refused as corrupt`, outcome(() => V.normalizeAccount(input)) === 'CORRUPT');
  }
  check('a name with spaces, a colon and non-Latin letters is fine', (() => { try { V.normalizeAccount(account({ name: '示例服务 alice:bob' })); return true; } catch (e) { return false; } })());
  check('hasControlCharacters sees the direction mark, and not ordinary text', V.hasControlCharacters('a\u202eb') && !V.hasControlCharacters('alice:bob 示例服务'));

  // ---- identifiers
  check('a new id has the allowed shape', /^[0-9a-f]{16}$/.test(V.newId()));
  check('two ids differ', V.newId() !== V.newId());
});

finish('vault');

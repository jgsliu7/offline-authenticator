// TOTP and Base32 against public test vectors (RFC 4648, RFC 4226, RFC 6238). No browser needed.
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { EXT } from './harness.mjs';
import { check, finish, guard } from './check.mjs';
import { SEED10, SEED20, SEED32 } from './samples.mjs';

vm.runInThisContext(fs.readFileSync(path.join(EXT, 'totp.js'), 'utf8'));
const T = globalThis.MFA_TOTP;


const hex = (bytes) => Buffer.from(bytes).toString('hex');

await guard('totp', async () => {
  // RFC 4648 section 10
  for (const [text, expected] of [['', ''], ['f', 'MY'], ['fo', 'MZXQ'], ['foo', 'MZXW6'], ['foob', 'MZXW6YQ'], ['fooba', 'MZXW6YTB'], ['foobar', 'MZXW6YTBOI']]) {
    check('base32 encodes ' + JSON.stringify(text), T.encodeBase32(new TextEncoder().encode(text)) === expected);
    check('base32 decodes ' + JSON.stringify(expected), hex(T.decodeBase32(expected)) === hex(new TextEncoder().encode(text)));
  }
  check('base32 decoding ignores padding, spaces and case', hex(T.decodeBase32('gezd gnbv gy3t qojq gezd gnbv gy3t qojq')) === hex(T.decodeBase32(SEED20))
    && hex(T.decodeBase32(SEED20.slice(0, 16) + '==')) === hex(T.decodeBase32(SEED20.slice(0, 16))));
  let threw = false;
  try { T.decodeBase32('ABC1'); } catch (e) { threw = true; }
  check('base32 decoding rejects characters outside the alphabet', threw);

  // canonical secrets (docs/FORMAT.md, "The secret")
  check('a secret in lower case with spaces is normalised', T.normalizeSecret('jbsw y3dp ehpk 3pxp') === SEED10);
  check('a 20-character secret is canonical: its spare bits are zero', T.isCanonicalSecret(T.encodeBase32(new Uint8Array(12).fill(7))));
  // Lengths that are not multiples of 8 are canonical when the spare bits are zero: 11 bytes give 18 characters.
  check('an 18-character secret is canonical', T.encodeBase32(new Uint8Array(11)).length === 18 && T.isCanonicalSecret(T.encodeBase32(new Uint8Array(11))));
  // the length limits apply to the canonical form
  const longest = T.encodeBase32(new Uint8Array(80));   // 128 characters
  check('a 33-character secret whose last character is empty normalises to 32', T.normalizeSecret(longest.slice(0, 32) + 'A') === longest.slice(0, 32));
  check('a 129-character text that normalises to 128 is accepted', T.normalizeSecret(longest + 'A') === longest);
  check('a 129th character that carries only spare bits is dropped', T.normalizeSecret(longest + 'B') === longest);
  check('a 130-character text is refused', T.normalizeSecret(longest + 'AB') === null);
  // 17 characters can never be canonical: they hold 10 bytes and nothing else, which encode to 16 characters.
  check('a 17-character secret normalises to 16 characters', T.normalizeSecret('GEZDGNBVGY3TQOJQA') === 'GEZDGNBVGY3TQOJQ');
  check('a secret whose last character carries spare bits is not canonical', !T.isCanonicalSecret('GEZDGNBVGY3TQOJQQ'));
  check('normalising drops the spare bits', T.normalizeSecret('GEZDGNBVGY3TQOJQQ') === 'GEZDGNBVGY3TQOJQ');
  check('15 characters are too short to be secret', T.normalizeSecret('GEZDGNBVGY3TQOJ') === null);
  check('only a to z are folded to upper case, as the recovery tool folds them',
    T.normalizeSecret(SEED10.toLowerCase()) === SEED10 && T.normalizeSecret('\u0131BSWY3DPEHPK3PXP') === null
    && T.normalizeSecret('\u017fEZDGNBVGY3TQOJQGEZQ') === null);
  check('129 characters are too long to be a secret', T.normalizeSecret(SEED32 + SEED32 + SEED32 + SEED32.slice(0, 1)) === null);
  check('a 128-character secret is accepted', longest.length === 128 && T.normalizeSecret(longest) === longest);

  // RFC 4226 / RFC 6238, HMAC-SHA1
  for (const [time, code] of [[59, '287082'], [1111111109, '081804'], [1111111111, '050471'], [1234567890, '005924'], [2000000000, '279037'], [20000000000, '353130']]) {
    check(`totp SHA-1 at ${time}`, (await T.totp(SEED20, time * 1000)) === code);
  }
  // RFC 6238, HMAC-SHA256 (the table gives 8 digits)
  for (const [time, code] of [[59, '46119246'], [1111111109, '68084774'], [1111111111, '67062674'], [1234567890, '91819424'], [2000000000, '90698825'], [20000000000, '77737706']]) {
    check(`totp SHA-256, 8 digits at ${time}`, (await T.totp(SEED32, time * 1000, { algorithm: 'SHA-256', digits: 8 })) === code);
  }
  // RFC 6238, HMAC-SHA512 (the seed is 64 bytes of "1234567890"; the table gives 8 digits)
  const SEED64 = T.encodeBase32(new TextEncoder().encode('1234567890'.repeat(6) + '1234'));
  for (const [time, code] of [[59, '90693936'], [1111111109, '25091201'], [1111111111, '99943326'], [1234567890, '93441116'], [2000000000, '38618901'], [20000000000, '47863826']]) {
    check(`totp SHA-512, 8 digits at ${time}`, (await T.totp(SEED64, time * 1000, { algorithm: 'SHA-512', digits: 8 })) === code);
  }
  check('period and digits are honoured', (await T.totp(SEED20, 59 * 1000, { period: 60, digits: 7 })).length === 7);

  // The HMAC keys are cached per account id, so a stale entry must be forgettable.
  const now = 1700000000000;
  const first = await T.totp(SEED20, now, {}, 'same-id');
  const stale = await T.totp(SEED10, now, {}, 'same-id');
  check('without clearing, a cached key is reused for the same id', stale === first);
  T.clearKeys();
  check('after clearing, the new secret is used', (await T.totp(SEED10, now, {}, 'same-id')) === (await T.totp(SEED10, now)));

  check('"Issuer:account" is split at the first colon', JSON.stringify(T.splitName('ACME Co:alice:x')) === JSON.stringify({ issuer: 'ACME Co', account: 'alice:x' }));
  check('a full-width colon splits as well', T.splitName('示例服务：1000').issuer === '示例服务');
  check('a name without a colon has no issuer', JSON.stringify(T.splitName('OnlyName')) === JSON.stringify({ issuer: '', account: 'OnlyName' }));
});

finish('totp');

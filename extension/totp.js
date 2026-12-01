// TOTP / HOTP (RFC 6238 / RFC 4226) and Base32, using only the browser's WebCrypto.
(function () {
  'use strict';

  const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

  // Decodes Base32 without padding. Throws Error('BASE32') on any character outside the alphabet.
  // Leftover bits of the last incomplete group (fewer than five) are dropped.
  // Only the letters a to z are folded to upper case. String.toUpperCase() would also turn
  // "ı" into I and "ſ" into S, which the recovery tool does not: the two must agree on a secret.
  const upper = (text) => text.replace(/[a-z]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) - 32));

  function decodeBase32(text) {
    const clean = upper(String(text).replace(/[\s=-]/g, ''));
    let bits = 0;
    let value = 0;
    const out = [];
    for (const ch of clean) {
      const digit = ALPHABET.indexOf(ch);
      if (digit < 0) throw new Error('BASE32');
      value = (value << 5) | digit;
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        out.push((value >>> bits) & 0xff);
        value &= (1 << bits) - 1;
      }
    }
    return Uint8Array.from(out);
  }

  // Encodes Base32 without padding, zero-filling the unused bits of the last character.
  function encodeBase32(bytes) {
    let out = '';
    let bits = 0;
    let value = 0;
    for (const b of bytes) {
      value = (value << 8) | b;
      bits += 8;
      while (bits >= 5) {
        bits -= 5;
        out += ALPHABET[(value >>> bits) & 31];
      }
      value &= (1 << bits) - 1;
    }
    if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
    return out;
  }

  // The canonical form of a secret (docs/FORMAT.md, "The secret"), or null if the text cannot be one.
  // Accepts lower case, spaces and "=" padding, and drops a last character that carries no data.
  // The length limits apply to the result: a 33-character text whose last character is empty
  // normalises to 32 characters.
  function normalizeSecret(text) {
    const clean = upper(String(text == null ? '' : text).replace(/[\s=-]/g, ''));
    if (clean.length < 16 || clean.length > 129 || !/^[A-Z2-7]+$/.test(clean)) return null;
    const canonical = encodeBase32(decodeBase32(clean));
    return canonical.length >= 16 && canonical.length <= 128 ? canonical : null;
  }

  // True when a stored secret is canonical: decoding and encoding it again gives the same string.
  function isCanonicalSecret(secret) {
    return typeof secret === 'string' && normalizeSecret(secret) === secret;
  }

  // Importing an HMAC key is cheap, but the list re-computes every account once per period, so keep
  // the keys for the lifetime of the page. They are keyed by account id, never by secret material.
  const keys = new Map();
  function hmacKey(bytes, hash, keyId) {
    const importIt = () => crypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash }, false, ['sign']);
    if (!keyId) return importIt();
    const id = keyId + '|' + hash;
    if (!keys.has(id)) {
      const pending = importIt().catch((e) => {
        keys.delete(id);
        throw e;
      });
      keys.set(id, pending);
    }
    return keys.get(id);
  }

  async function hotp(secretBytes, counter, digits, hash, keyId) {
    const key = await hmacKey(secretBytes, hash, keyId);
    const msg = new Uint8Array(8);
    for (let i = 7; i >= 0; i--) {
      msg[i] = counter % 256;
      counter = Math.floor(counter / 256);
    }
    const digest = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
    const offset = digest[digest.length - 1] & 0x0f;
    const bin = ((digest[offset] & 0x7f) << 24) | (digest[offset + 1] << 16) |
      (digest[offset + 2] << 8) | digest[offset + 3];
    return String(bin % 10 ** digits).padStart(digits, '0');
  }

  function counter(nowMs, period) {
    return Math.floor(nowMs / 1000 / period);
  }

  // options: { period, digits, algorithm }; keyId: the account id, so the HMAC key can be cached.
  async function totp(secret, nowMs, options, keyId) {
    const opts = options || {};
    const period = opts.period || 30;
    const digits = opts.digits || 6;
    const hash = opts.algorithm || 'SHA-1';
    return hotp(decodeBase32(secret), counter(nowMs, period), digits, hash, keyId);
  }

  // Splits "Issuer:account" (ASCII or full-width colon) into its two parts.
  function splitName(name) {
    const m = String(name || '').match(/^([^:：]+)[:：](.*)$/);
    return m ? { issuer: m[1], account: m[2] } : { issuer: '', account: String(name || '') };
  }

  // Forgets the cached HMAC keys, for example after the vault was replaced.
  function clearKeys() {
    keys.clear();
  }

  globalThis.MFA_TOTP = {
    decodeBase32, encodeBase32, normalizeSecret, isCanonicalSecret, hotp, totp, counter, splitName, clearKeys,
  };
})();

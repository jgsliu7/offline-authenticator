// The encrypted vault: key derivation, encryption, and strict validation of everything that is read.
// The format is specified in docs/FORMAT.md. Only the browser's WebCrypto is used.
(function () {
  'use strict';

  const FORMAT = 'offline-authenticator-vault';
  const VERSION = 1;
  const MIN_ITERATIONS = 1000000;
  const MAX_ITERATIONS = 10000000;
  const RECOMMENDED_ITERATIONS = 3100000;
  const MAX_DATA_BYTES = 1048576;
  const MAX_ACCOUNTS = 1000;
  const ALGORITHMS = ['SHA-1', 'SHA-256', 'SHA-512'];

  // VaultError.code is one of:
  //   UNSUPPORTED   another format or version
  //   MALFORMED     not a well-formed vault; refused before any expensive work
  //   BAD_PASSWORD  decryption failed: wrong password, or the file was altered
  //   CORRUPT       decrypted fine, but the contents are not valid
  class VaultError extends Error {
    constructor(code) {
      super(code);
      this.name = 'VaultError';
      this.code = code;
    }
  }

  const fail = (code) => {
    throw new VaultError(code);
  };

  const encoder = new TextEncoder();
  const decoder = new TextDecoder('utf-8', { fatal: true });

  function toBase64(bytes) {
    let text = '';
    for (let i = 0; i < bytes.length; i++) text += String.fromCharCode(bytes[i]);
    return btoa(text);
  }

  // Strict Base64: standard alphabet, padded, and canonical (encoding the bytes again gives the same
  // text). Returns null for anything else.
  function fromBase64(text) {
    if (typeof text !== 'string' || text.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(text)) return null;
    let binary;
    try {
      binary = atob(text);
    } catch (e) {
      return null;
    }
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return toBase64(bytes) === text ? bytes : null;
  }

  function randomBytes(count) {
    return crypto.getRandomValues(new Uint8Array(count));
  }

  function newId() {
    return Array.from(randomBytes(8), (b) => b.toString(16).padStart(2, '0')).join('');
  }

  function isInteger(value) {
    return typeof value === 'number' && Number.isInteger(value);
  }

  // Lengths are counted in Unicode code points, as Python's len() counts them.
  function length(text) {
    return Array.from(text).length;
  }

  function aadText(envelope) {
    return [envelope.format, envelope.version, envelope.kdf.name, envelope.kdf.hash, envelope.kdf.salt,
      envelope.kdf.iterations, envelope.cipher.name, envelope.cipher.iv].join('\n');
  }

  // Checks the envelope field by field and returns the decoded bytes. There is no cryptography here,
  // so a hostile file is refused before it can make the reader do any expensive work.
  function inspectEnvelope(envelope) {
    if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) fail('MALFORMED');
    if (envelope.format !== FORMAT || envelope.version !== VERSION) fail('UNSUPPORTED');
    const { kdf, cipher } = envelope;
    if (!kdf || typeof kdf !== 'object' || !cipher || typeof cipher !== 'object') fail('MALFORMED');
    if (kdf.name !== 'PBKDF2' || kdf.hash !== 'SHA-256' || cipher.name !== 'AES-GCM') fail('UNSUPPORTED');
    const salt = fromBase64(kdf.salt);
    if (!salt || salt.length !== 16) fail('MALFORMED');
    if (!isInteger(kdf.iterations) || kdf.iterations < MIN_ITERATIONS || kdf.iterations > MAX_ITERATIONS) fail('MALFORMED');
    const iv = fromBase64(cipher.iv);
    if (!iv || iv.length !== 12) fail('MALFORMED');
    const data = fromBase64(envelope.data);
    if (!data || data.length < 17 || data.length > MAX_DATA_BYTES) fail('MALFORMED');
    return { salt, iterations: kdf.iterations, iv, data, aad: encoder.encode(aadText(envelope)) };
  }

  function importAesKey(bytes) {
    return crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
  }

  // 32 bytes from the master password. The password is normalised to NFC first, so that the same
  // password typed on different systems derives the same key.
  async function deriveKey(password, salt, iterations) {
    const material = await crypto.subtle.importKey('raw', encoder.encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, material, 256));
  }

  // Line breaks, other control characters, zero-width characters and the marks that change the
  // writing direction have no place in a name: an imported file could use them to pass one
  // issuer off as another ("Pay\u200bPal" is not PayPal).
  // eslint-disable-next-line no-control-regex -- matching control characters is the point
  const CONTROL = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069]/;

  function hasControlCharacters(text) {
    return CONTROL.test(String(text));
  }

  // Validates one account and returns a copy that contains only the fields of docs/FORMAT.md
  // section 4. Optional fields keep their defaults unspecified (absent).
  function normalizeAccount(input) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) fail('CORRUPT');
    if (typeof input.id !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(input.id)) fail('CORRUPT');
    if (typeof input.name !== 'string' || !input.name || input.name !== input.name.trim() || length(input.name) > 80 || CONTROL.test(input.name)) fail('CORRUPT');
    if (!MFA_TOTP.isCanonicalSecret(input.secret)) fail('CORRUPT');
    const out = { id: input.id, name: input.name, secret: input.secret };
    for (const [field, max] of [['issuer', 64], ['account', 128], ['added', 32]]) {
      const value = input[field];
      if (value === undefined || value === null || value === '') continue;
      if (typeof value !== 'string' || length(value) > max || CONTROL.test(value)) fail('CORRUPT');
      out[field] = value;
    }
    if (input.algorithm !== undefined) {
      if (!ALGORITHMS.includes(input.algorithm)) fail('CORRUPT');
      out.algorithm = input.algorithm;
    }
    for (const [field, min, max] of [['digits', 6, 10], ['period', 5, 300]]) {
      const value = input[field];
      if (value === undefined) continue;
      if (!isInteger(value) || value < min || value > max) fail('CORRUPT');
      out[field] = value;
    }
    return out;
  }

  // Validates a decrypted payload, or one that is about to be written, and returns a copy that
  // holds nothing but validated accounts.
  function validatePayload(payload) {
    if (!payload || typeof payload !== 'object' || Array.isArray(payload) || !Array.isArray(payload.accounts)) fail('CORRUPT');
    if (payload.accounts.length > MAX_ACCOUNTS) fail('CORRUPT');
    const ids = new Set();
    const accounts = payload.accounts.map((item) => {
      const account = normalizeAccount(item);
      if (ids.has(account.id)) fail('CORRUPT');
      ids.add(account.id);
      return account;
    });
    return { accounts };
  }

  // Encrypts a payload. options.salt and options.iterations must be the ones the key was derived
  // with; when omitted, a fresh salt and the recommended count are used. The IV is always fresh.
  async function seal(keyBytes, payload, options) {
    const opts = options || {};
    const salt = opts.salt || randomBytes(16);
    const iterations = opts.iterations || RECOMMENDED_ITERATIONS;
    if (salt.length !== 16 || !isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) fail('MALFORMED');
    const iv = randomBytes(12);
    const envelope = {
      format: FORMAT,
      version: VERSION,
      kdf: { name: 'PBKDF2', hash: 'SHA-256', salt: toBase64(salt), iterations },
      cipher: { name: 'AES-GCM', iv: toBase64(iv) },
      data: '',
    };
    const plain = encoder.encode(JSON.stringify(validatePayload(payload)));
    const sealed = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: encoder.encode(aadText(envelope)), tagLength: 128 },
      await importAesKey(keyBytes), plain,
    );
    envelope.data = toBase64(new Uint8Array(sealed));
    inspectEnvelope(envelope);   // what was just written must be readable
    return { envelope, salt, iterations };
  }

  // Decrypts and validates. BAD_PASSWORD covers both a wrong password and any change to the file;
  // the reader does not try to tell those apart.
  async function open(keyBytes, envelope) {
    const parts = inspectEnvelope(envelope);
    let plain;
    try {
      plain = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: parts.iv, additionalData: parts.aad, tagLength: 128 },
        await importAesKey(keyBytes), parts.data,
      );
    } catch (e) {
      fail('BAD_PASSWORD');
    }
    let payload;
    try {
      payload = JSON.parse(decoder.decode(plain));
    } catch (e) {
      fail('CORRUPT');
    }
    return { payload: validatePayload(payload), iterations: parts.iterations };
  }

  function parseText(text) {
    if (typeof text !== 'string' || text.length > 4 * MAX_DATA_BYTES) fail('MALFORMED');
    try {
      return JSON.parse(text);
    } catch (e) {
      fail('MALFORMED');
    }
  }

  function serialize(envelope) {
    return JSON.stringify(envelope, null, 2) + '\n';
  }

  // otpauth://totp/Issuer:account?secret=...&issuer=...&algorithm=...&digits=...&period=...
  // Returns { data } with the account fields the URI provides (no id yet), or { error } with a
  // message key.
  function parseOtpauth(text) {
    let url;
    try {
      url = new URL(String(text).trim());
    } catch (e) {
      return { error: 'importBadLink' };
    }
    if (url.protocol !== 'otpauth:') return { error: 'importBadLink' };
    const type = (url.host || '').toLowerCase();
    if (type === 'hotp') return { error: 'importHotpUnsupported' };
    if (type !== 'totp') return { error: 'importBadLink' };
    const secret = MFA_TOTP.normalizeSecret(url.searchParams.get('secret'));
    if (!secret) return { error: 'importBadSecret' };
    const algorithms = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };
    const algorithmName = (url.searchParams.get('algorithm') || 'SHA1').toUpperCase().replace('-', '');
    if (!algorithms[algorithmName]) return { error: 'importBadAlgorithm' };
    const number = (name, min, max) => {
      const raw = url.searchParams.get(name);
      if (raw === null || raw === '') return undefined;
      const value = Number(raw);
      return Number.isInteger(value) && value >= min && value <= max ? value : null;   // null: out of range
    };
    const digits = number('digits', 6, 10);
    const period = number('period', 5, 300);
    if (digits === null || period === null) return { error: 'importBadParameters' };
    let label;
    try {
      label = decodeURIComponent(url.pathname.replace(/^\/+/, '')).trim();   // as a typed name would be
    } catch (e) {
      return { error: 'importBadLink' };
    }
    const givenIssuer = (url.searchParams.get('issuer') || '').trim();
    const issuer = givenIssuer || MFA_TOTP.splitName(label).issuer;
    if (!label && !issuer) return { error: 'importBadLink' };
    // The name rules apply here too, so that a bad link gets the same message as a bad typed name.
    if (length(label) > 80 || length(issuer) > 64) return { error: 'nameInvalid' };
    if (CONTROL.test(label) || CONTROL.test(issuer)) return { error: 'nameHasControlChars' };
    const data = { name: label || issuer, secret };
    if (issuer) data.issuer = issuer;
    if (label && MFA_TOTP.splitName(label).account !== label) data.account = MFA_TOTP.splitName(label).account;
    if (algorithmName !== 'SHA1') data.algorithm = algorithms[algorithmName];
    if (digits !== undefined) data.digits = digits;
    if (period !== undefined) data.period = period;
    return { data };
  }

  // The plaintext list of a version 1.x "accounts.js" (`window.MFA_ACCOUNTS = [ ... ];` with `//`
  // comments), or a plain JSON array of the same objects. Returns the raw list; the caller validates
  // each entry.
  function parseLegacyAccounts(text) {
    const source = String(text);
    const start = source.indexOf('[');
    const end = source.lastIndexOf(']');
    if (start < 0 || end <= start) fail('MALFORMED');
    const lines = source.slice(start, end + 1).split('\n').filter((line) => !line.trim().startsWith('//'));
    let list;
    try {
      list = JSON.parse(lines.join('\n'));
    } catch (e) {
      // the old files end the last entry with a comma before "]"
      try {
        list = JSON.parse(lines.join('\n').replace(/,\s*([\]}])/g, '$1'));
      } catch (e2) {
        fail('MALFORMED');
      }
    }
    if (!Array.isArray(list)) fail('MALFORMED');
    return list;
  }

  globalThis.MFA_VAULT = {
    FORMAT, VERSION, VaultError, MIN_ITERATIONS, MAX_ITERATIONS, RECOMMENDED_ITERATIONS, MAX_ACCOUNTS,
    toBase64, fromBase64, randomBytes, newId, inspectEnvelope, deriveKey, seal, open,
    parseText, serialize, validatePayload, normalizeAccount, hasControlCharacters, parseOtpauth, parseLegacyAccounts,
  };
})();

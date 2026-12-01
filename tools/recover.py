#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 The offline-authenticator contributors. Licensed under the Apache
# License, Version 2.0; see the LICENSE file in the repository, or https://www.apache.org/licenses/LICENSE-2.0
"""Read and create encrypted vault files of the offline authenticator without the extension.

This is an independent, pure standard-library implementation of ``docs/FORMAT.md``
(Python 3.9+).  AES and GCM are implemented here from scratch because the standard
library has no AES-GCM; PBKDF2-HMAC-SHA256 comes from ``hashlib`` (with a pure-Python
fallback that is correct but far too slow for the recommended iteration count: it exists
for builds without ``hashlib.pbkdf2_hmac``, which are rare).  Everything is checked against the test vectors in ``test_recover.py``.

Usage::

    recover.py show <vault.json> [--password-stdin] [--codes] [--secrets] [--json]
    recover.py create <out.json> --accounts <accounts.json> [--password-stdin]
                      [--iterations N] [--force]

Exit codes::

    0  success
    2  usage error, unreadable file, unsupported format/version, malformed header
    3  wrong password or corrupted file (GCM authentication failed)
    4  decrypted successfully but the payload violates section 4 of the spec
    1  unexpected internal error (a bug in this tool; set RECOVER_DEBUG=1 for a traceback)

The password is read with getpass unless ``--password-stdin`` is given, in which case
one line is read from standard input.  It is normalized to NFC and encoded as UTF-8
before use.  Nothing here ever prints the password, the derived key or key bytes.
``show`` does every cheap structural check on the file before it asks for the password,
so a malformed file never costs a PBKDF2 run.  ``create`` does not replace an existing file
unless ``--force`` is given, and refuses a master password under 8 characters, as the
extension does.
"""

import argparse
import base64
import binascii
import getpass
import hashlib
import hmac
import json
import locale
import os
import re
import secrets
import struct
import sys
import tempfile
import time
import unicodedata

# ---------------------------------------------------------------------------
# Constants from the spec
# ---------------------------------------------------------------------------

FORMAT_NAME = 'offline-authenticator-vault'
VERSION = 1
KDF_NAME = 'PBKDF2'
KDF_HASH = 'SHA-256'
CIPHER_NAME = 'AES-GCM'

SALT_LEN = 16          # kdf.salt decodes to exactly 16 bytes
IV_LEN = 12            # cipher.iv decodes to exactly 12 bytes (96 bits)
KEY_LEN = 32           # AES-256
TAG_LEN = 16           # 128-bit GCM tag
MIN_ITERATIONS = 1_000_000
MAX_ITERATIONS = 10_000_000
DEFAULT_ITERATIONS = 3_100_000
MIN_DATA_LEN = TAG_LEN + 1          # ciphertext (>= 0 bytes) || tag
MAX_DATA_LEN = 1_048_576
MAX_ACCOUNTS = 1000
MAX_INPUT_BYTES = 4 * 1_048_576     # the largest file that is read at all
MIN_PASSWORD_CHARS = 8
# Combining Diacritical Marks Extended: still being filled in by new Unicode versions, which do not
# all normalise such text alike. A password is better off without them.
_UNSETTLED_MARKS = re.compile(r'[\U00001ab0-\U00001aff]')

ALGORITHMS = ('SHA-1', 'SHA-256', 'SHA-512')
_HASHES = {'SHA-1': hashlib.sha1, 'SHA-256': hashlib.sha256, 'SHA-512': hashlib.sha512}

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_BAD_PASSWORD = 3
EXIT_BAD_PAYLOAD = 4

B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
_B32_VALUES = {c: i for i, c in enumerate(B32_ALPHABET)}
_B32_RE = re.compile(r'[A-Z2-7]+')
_B64_RE = re.compile(r'[A-Za-z0-9+/]*={0,2}')
_ID_RE = re.compile(r'[A-Za-z0-9_-]{1,64}')
# Whitespace as JavaScript's ``\s`` defines it, U+FEFF included, so that the two implementations
# trim and strip the same characters.
_JS_WS = '\u0009-\u000d\u0020\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff'
_WS_RE = re.compile('[' + _JS_WS + ']+')
_TRIM_RE = re.compile('^(?:[' + _JS_WS + ']+)|(?:[' + _JS_WS + ']+)$')
# Control characters and the marks that change the writing direction have no place in a name:
# an imported file could use one to pass an issuer off as another.
_CONTROL_RE = re.compile('[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069]')
_UPPER = str.maketrans('abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ')
_MISSING = object()


class VaultError(Exception):
    """An error with a defined exit code.  The message never contains secrets."""

    exit_code = EXIT_USAGE


class UsageError(VaultError):
    exit_code = EXIT_USAGE


class FormatError(VaultError):
    """The file is not a vault this tool can read (checked before any expensive work)."""

    exit_code = EXIT_USAGE


class DecryptError(VaultError):
    """GCM authentication failed: wrong password or corrupted file; we cannot tell."""

    exit_code = EXIT_BAD_PASSWORD


class PayloadError(VaultError):
    """Decrypted fine, but the payload violates section 4."""

    exit_code = EXIT_BAD_PAYLOAD


# ---------------------------------------------------------------------------
# AES (FIPS-197).  Only the forward cipher is needed: GCM uses it for both
# encryption and decryption.
# ---------------------------------------------------------------------------

def _xtime(a):
    """Multiply by x in GF(2^8) modulo the AES polynomial x^8+x^4+x^3+x+1."""
    a <<= 1
    if a & 0x100:
        return (a ^ 0x11b) & 0xff
    return a


def _build_sbox():
    """Compute the AES S-box: multiplicative inverse in GF(2^8) followed by the affine map."""
    # 3 is a generator of GF(2^8)* for the AES polynomial: exp[i] = 3**i.
    exp = [0] * 255
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x ^= _xtime(x)                      # x *= 3
    sbox = [0] * 256
    for v in range(256):
        b = exp[(255 - log[v]) % 255] if v else 0
        r = (b ^ ((b << 1) | (b >> 7)) ^ ((b << 2) | (b >> 6))
             ^ ((b << 3) | (b >> 5)) ^ ((b << 4) | (b >> 4)))
        sbox[v] = (r & 0xff) ^ 0x63
    return sbox


SBOX = _build_sbox()


def _ror32(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xffffffff


# T-tables: SubBytes + MixColumns for one byte, as a 32-bit column (row 0 in the MSB).
_T0 = [(_xtime(s) << 24) | (s << 16) | (s << 8) | (s ^ _xtime(s)) for s in SBOX]
_T1 = [_ror32(t, 8) for t in _T0]
_T2 = [_ror32(t, 16) for t in _T0]
_T3 = [_ror32(t, 24) for t in _T0]
_T = (_T0, _T1, _T2, _T3)

# SubBytes alone, byte of a word at position t (0 = most significant) staying at row t.
_S = tuple(tuple(SBOX[x] << (24 - 8 * t) for x in range(256)) for t in range(4))


def _subword(t):
    return ((SBOX[t >> 24] << 24) | (SBOX[(t >> 16) & 255] << 16)
            | (SBOX[(t >> 8) & 255] << 8) | SBOX[t & 255])


def _key_expansion(key, rounds):
    """FIPS-197 section 5.2.  Returns ``rounds + 1`` round keys, each a list of 4 words."""
    nk = len(key) // 4
    w = list(struct.unpack('>%dI' % nk, key))
    rcon = 1
    for i in range(nk, 4 * (rounds + 1)):
        t = w[i - 1]
        if i % nk == 0:
            t = _subword(((t << 8) & 0xffffffff) | (t >> 24))   # SubWord(RotWord(t))
            t ^= rcon << 24
            rcon = _xtime(rcon)
        elif nk > 6 and i % nk == 4:
            t = _subword(t)
        w.append(w[i - nk] ^ t)
    return [w[4 * r:4 * r + 4] for r in range(rounds + 1)]


class AES:
    """AES-128/192/256 block encryption, pure Python, table-driven."""

    def __init__(self, key):
        key = bytes(key)
        if len(key) not in (16, 24, 32):
            raise ValueError('AES key must be 16, 24 or 32 bytes')
        self.rounds = len(key) // 4 + 6
        words = _key_expansion(key, self.rounds)
        self._rk0 = words[0]
        self._rk = words[1:self.rounds]          # round keys of the middle rounds
        self._last = _S
        self._rk_last = words[self.rounds]

    def encrypt(self, block):
        """Encrypt one 16-byte block."""
        if len(block) != 16:
            raise ValueError('AES block must be 16 bytes')
        rk0 = self._rk0
        w0, w1, w2, w3 = struct.unpack('>4I', block)
        w0 ^= rk0[0]
        w1 ^= rk0[1]
        w2 ^= rk0[2]
        w3 ^= rk0[3]
        t0, t1, t2, t3 = _T
        for k0, k1, k2, k3 in self._rk:
            # State column c after ShiftRows reads row r from column (c + r) mod 4.
            n0 = t0[w0 >> 24] ^ t1[(w1 >> 16) & 255] ^ t2[(w2 >> 8) & 255] ^ t3[w3 & 255] ^ k0
            n1 = t0[w1 >> 24] ^ t1[(w2 >> 16) & 255] ^ t2[(w3 >> 8) & 255] ^ t3[w0 & 255] ^ k1
            n2 = t0[w2 >> 24] ^ t1[(w3 >> 16) & 255] ^ t2[(w0 >> 8) & 255] ^ t3[w1 & 255] ^ k2
            n3 = t0[w3 >> 24] ^ t1[(w0 >> 16) & 255] ^ t2[(w1 >> 8) & 255] ^ t3[w2 & 255] ^ k3
            w0, w1, w2, w3 = n0, n1, n2, n3
        f0, f1, f2, f3 = self._last
        l = self._rk_last
        o0 = f0[w0 >> 24] ^ f1[(w1 >> 16) & 255] ^ f2[(w2 >> 8) & 255] ^ f3[w3 & 255] ^ l[0]
        o1 = f0[w1 >> 24] ^ f1[(w2 >> 16) & 255] ^ f2[(w3 >> 8) & 255] ^ f3[w0 & 255] ^ l[1]
        o2 = f0[w2 >> 24] ^ f1[(w3 >> 16) & 255] ^ f2[(w0 >> 8) & 255] ^ f3[w1 & 255] ^ l[2]
        o3 = f0[w3 >> 24] ^ f1[(w0 >> 16) & 255] ^ f2[(w1 >> 8) & 255] ^ f3[w2 & 255] ^ l[3]
        return struct.pack('>4I', o0, o1, o2, o3)


# ---------------------------------------------------------------------------
# GCM (NIST SP 800-38D), 96-bit IV, 128-bit tag
# ---------------------------------------------------------------------------

_R = 0xe1 << 120          # 1 + x + x^2 + x^7, the reduction constant of GHASH


def _gf_mult(x, y):
    """Multiply two 128-bit blocks in GF(2^128) as SP 800-38D algorithm 6.1 defines it.

    Bit ``x_i`` of the specification is bit ``127 - i`` of the integer (the leftmost
    bit of the block is the coefficient of x^0), so multiplying by ``x`` is a right
    shift with the reduction constant XORed in when the low bit falls off.
    """
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ (_R if v & 1 else 0)
    return z


def _ghash_tables(h):
    """Tables for multiplying a block by ``h``: 16 byte positions x 256 byte values."""
    basis = [_gf_mult(1 << p, h) for p in range(128)]
    tables = []
    for k in range(16):
        t = [0] * 256
        for b in range(1, 256):
            low = b & -b
            t[b] = t[b ^ low] ^ basis[8 * k + low.bit_length() - 1]
        tables.append(t)
    return tables


class GCM:
    """AES-GCM with a fixed key.  ``iv`` must be 12 bytes for every call."""

    def __init__(self, key):
        self._aes = AES(key)
        self._h = int.from_bytes(self._aes.encrypt(b'\x00' * 16), 'big')
        self._m = _ghash_tables(self._h)

    def _ghash(self, aad, ct):
        y = 0
        m = self._m
        m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15 = m
        data = (aad + b'\x00' * (-len(aad) % 16)
                + ct + b'\x00' * (-len(ct) % 16)
                + struct.pack('>QQ', 8 * len(aad), 8 * len(ct)))
        view = memoryview(data)
        for i in range(0, len(data), 16):
            v = y ^ int.from_bytes(view[i:i + 16], 'big')
            y = (m0[v & 255] ^ m1[(v >> 8) & 255] ^ m2[(v >> 16) & 255] ^ m3[(v >> 24) & 255]
                 ^ m4[(v >> 32) & 255] ^ m5[(v >> 40) & 255] ^ m6[(v >> 48) & 255]
                 ^ m7[(v >> 56) & 255] ^ m8[(v >> 64) & 255] ^ m9[(v >> 72) & 255]
                 ^ m10[(v >> 80) & 255] ^ m11[(v >> 88) & 255] ^ m12[(v >> 96) & 255]
                 ^ m13[(v >> 104) & 255] ^ m14[(v >> 112) & 255] ^ m15[(v >> 120) & 255])
        return y

    def _ctr(self, j0, data):
        """GCTR with counter starting at inc32(J0): XOR ``data`` with the keystream."""
        encrypt = self._aes.encrypt
        prefix = j0[:12]
        ctr = int.from_bytes(j0[12:], 'big')
        out = bytearray()
        for i in range(0, len(data), 16):
            ctr = (ctr + 1) & 0xffffffff
            ks = encrypt(prefix + ctr.to_bytes(4, 'big'))
            n = len(data) - i
            if n > 16:
                n = 16
            out += (int.from_bytes(data[i:i + n], 'big')
                    ^ int.from_bytes(ks[:n], 'big')).to_bytes(n, 'big')
        return bytes(out)

    @staticmethod
    def _check_iv(iv):
        if len(iv) != 12:
            raise ValueError('GCM IV must be 12 bytes')

    def encrypt(self, iv, plaintext, aad):
        """Return ``ciphertext || tag``."""
        self._check_iv(iv)
        j0 = iv + b'\x00\x00\x00\x01'
        ct = self._ctr(j0, plaintext)
        s = self._ghash(aad, ct)
        tag = int.from_bytes(self._aes.encrypt(j0), 'big') ^ s
        return ct + tag.to_bytes(16, 'big')

    def decrypt(self, iv, data, aad):
        """Verify ``data = ciphertext || tag`` and return the plaintext, or raise DecryptError.

        The plaintext is only produced after the tag has been verified.
        """
        self._check_iv(iv)
        if len(data) < 16:
            raise DecryptError('GCM authentication failed')
        ct, tag = data[:-16], data[-16:]
        j0 = iv + b'\x00\x00\x00\x01'
        s = self._ghash(aad, ct)
        expected = (int.from_bytes(self._aes.encrypt(j0), 'big') ^ s).to_bytes(16, 'big')
        if not hmac.compare_digest(expected, tag):
            raise DecryptError('GCM authentication failed')
        return self._ctr(j0, ct)


# ---------------------------------------------------------------------------
# PBKDF2-HMAC-SHA256
# ---------------------------------------------------------------------------

def _pbkdf2_fallback(password, salt, iterations, dklen, hashmod=hashlib.sha256):
    """Pure-Python PBKDF2 (RFC 8018 section 5.2) for builds without hashlib.pbkdf2_hmac."""
    hlen = hashmod().digest_size
    if len(password) > hashmod().block_size:
        password = hashmod(password).digest()
    password = password.ljust(hashmod().block_size, b'\x00')
    inner0 = hashmod(bytes(b ^ 0x36 for b in password))
    outer0 = hashmod(bytes(b ^ 0x5c for b in password))

    def prf(msg):
        inner = inner0.copy()
        inner.update(msg)
        outer = outer0.copy()
        outer.update(inner.digest())
        return outer.digest()

    out = bytearray()
    for i in range(1, -(-dklen // hlen) + 1):
        u = prf(salt + struct.pack('>I', i))
        t = int.from_bytes(u, 'big')
        for _ in range(iterations - 1):
            u = prf(u)
            t ^= int.from_bytes(u, 'big')
        out += t.to_bytes(hlen, 'big')
    return bytes(out[:dklen])


def pbkdf2_hmac_sha256(password, salt, iterations, dklen=KEY_LEN):
    """PBKDF2-HMAC-SHA256; the C implementation from hashlib when available."""
    if iterations < 1:
        raise ValueError('iterations must be positive')
    func = getattr(hashlib, 'pbkdf2_hmac', None)
    if func is not None:
        return func('sha256', password, salt, iterations, dklen)
    return _pbkdf2_fallback(password, salt, iterations, dklen)


def prepare_password(password):
    """NFC-normalize a password string and encode it as UTF-8 (section 2)."""
    return unicodedata.normalize('NFC', password).encode('utf-8')


def derive_key(password_bytes, salt, iterations):
    return pbkdf2_hmac_sha256(password_bytes, salt, iterations, KEY_LEN)


# ---------------------------------------------------------------------------
# Encodings
# ---------------------------------------------------------------------------

def decode_canonical_base64(value, what):
    """Strict RFC 4648 section 4: padded, standard alphabet, no whitespace, re-encodes identically."""
    if (not isinstance(value, str) or len(value) % 4 != 0
            or _B64_RE.fullmatch(value) is None):
        raise FormatError(f'{what} is not canonical base64')
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise FormatError(f'{what} is not canonical base64') from None
    if base64.b64encode(raw).decode('ascii') != value:
        raise FormatError(f'{what} is not canonical base64')
    return raw


def base32_decode(s):
    """Decode unpadded Base32 (RFC 4648 section 6); leftover bits shorter than a byte are dropped."""
    out = bytearray()
    acc = 0
    nbits = 0
    values = _B32_VALUES
    for ch in s:
        acc = (acc << 5) | values[ch]
        nbits += 5
        if nbits >= 8:
            nbits -= 8
            out.append((acc >> nbits) & 0xff)
    return bytes(out)


def base32_encode(data):
    """Encode bytes as unpadded Base32; the final partial group is padded with zero bits."""
    out = []
    acc = 0
    nbits = 0
    for byte in data:
        acc = (acc << 8) | byte
        nbits += 8
        while nbits >= 5:
            nbits -= 5
            out.append(B32_ALPHABET[(acc >> nbits) & 31])
    if nbits:
        out.append(B32_ALPHABET[(acc << (5 - nbits)) & 31])
    return ''.join(out)


def is_canonical_secret(secret):
    """Section 4, "The secret": 16-128 chars of A-Z 2-7 that decode and re-encode identically."""
    if (not isinstance(secret, str) or not 16 <= len(secret) <= 128
            or _B32_RE.fullmatch(secret) is None):
        return False
    return base32_encode(base32_decode(secret)) == secret


def canonicalize_secret(raw, where, error):
    """Writer side: accept what a user may have pasted and produce the canonical form.

    Lower-case letters, whitespace and ``=`` padding are tolerated.  Leftover bits in the
    last character that are not part of a byte are dropped, so the result always decodes
    and re-encodes identically; its length (16 to 128) is what the spec constrains.
    """
    if not isinstance(raw, str):
        raise error(f'{where}: secret must be a string')
    s = _WS_RE.sub('', raw).translate(_UPPER).replace('=', '').replace('-', '')
    if _B32_RE.fullmatch(s) is None:
        raise error(f'{where}: secret is not valid Base32 (letters A-Z and digits 2-7 only)')
    canonical = base32_encode(base32_decode(s))
    if not 16 <= len(canonical) <= 128:
        raise error(f'{where}: secret has an invalid length (16 to 128 characters once normalised)')
    return canonical


# ---------------------------------------------------------------------------
# TOTP (section 7)
# ---------------------------------------------------------------------------

def totp(secret, algorithm='SHA-1', digits=6, period=30, now=None):
    """Current code for a canonical Base32 secret; ``now`` is unix time in seconds."""
    if now is None:
        now = time.time()
    counter = int(now // period)
    mac = hmac.new(base32_decode(secret), counter.to_bytes(8, 'big'), _HASHES[algorithm]).digest()
    offset = mac[-1] & 0x0f
    value = ((mac[offset] & 0x7f) << 24 | mac[offset + 1] << 16
             | mac[offset + 2] << 8 | mac[offset + 3])
    return str(value % 10 ** digits).zfill(digits)


# ---------------------------------------------------------------------------
# Payload validation (section 4)
# ---------------------------------------------------------------------------

def _derive_issuer_account(name):
    """Split ``name`` at the first ASCII or full-width colon."""
    positions = [p for p in (name.find(':'), name.find('：')) if p > 0]   # a leading colon is no separator, as in the extension
    if not positions:
        return '', name
    p = min(positions)
    return name[:p], name[p + 1:]


def _new_id(seen):
    while True:
        candidate = secrets.token_hex(4)
        if candidate not in seen:
            return candidate


def is_json_integer(value):
    """A JSON number whose value is a whole number.

    JSON has one number type, so ``1``, ``1.0`` and ``1e0`` are the same value and are all accepted.
    Booleans are not numbers here, although Python says otherwise, and neither are strings.
    """
    return type(value) is int or (type(value) is float and value.is_integer())


def _int_field(entry, key, low, high, default, where, error):
    if key not in entry:
        return default
    value = entry[key]
    if not is_json_integer(value) or not low <= value <= high:
        raise error(f'{where}: {key} is invalid (an integer from {low} to {high})')
    return int(value)


def _control_character(value, where, field, error, for_writer):
    """A control character or an invisible mark in a text field. A writer refuses it. A reader keeps
    it and says so: a backup that holds one must still be readable, and the characters are shown
    escaped, so that they cannot pass one issuer off as another on the terminal either."""
    if not _CONTROL_RE.search(value):
        return
    if for_writer:
        raise error(f'{where}: {field} contains a control character')
    sys.stderr.write(f'Warning: {where}: {field} holds a control character or an invisible mark; it is shown escaped.\n')


def _lone_surrogate(value, where, field, error, for_writer):
    if for_writer and any('\ud800' <= ch <= '\udfff' for ch in value):
        raise error(f'{where}: {field} holds a broken character (a lone surrogate)')


def visible(text):
    """Control characters and invisible marks as their code points, so that they can be seen."""
    return _CONTROL_RE.sub(lambda m: '\\u%04x' % ord(m.group(0)) if ord(m.group(0)) > 0xff else '\\x%02x' % ord(m.group(0)), text)


def normalize_account(entry, idx, seen_ids, error, for_writer=False):
    """Validate one account entry and return it with section-4 fields only.

    ``error`` is the exception class raised on invalid input (PayloadError when reading
    a vault, UsageError when reading the user's accounts file).  Optional fields get
    their defaults; ``issuer`` and ``account`` are derived from ``name`` when absent.
    For the writer a missing ``id`` is generated and the secret is canonicalized; a
    reader must reject anything non-canonical.
    """
    where = f'Account {idx}'
    if not isinstance(entry, dict):
        raise error(f'{where} is not a JSON object')
    out = {}

    account_id = entry.get('id')
    if account_id is None and for_writer:
        account_id = _new_id(seen_ids)
    if not isinstance(account_id, str) or _ID_RE.fullmatch(account_id) is None:
        raise error(f'{where}: id is invalid (1 to 64 characters, A-Z a-z 0-9 - _)')
    if account_id in seen_ids:
        raise error(f'{where}: the id is used by an earlier account')
    seen_ids.add(account_id)
    out['id'] = account_id

    name = entry.get('name')
    if not isinstance(name, str):
        raise error(f'{where}: name is missing or not a string')
    stripped = _TRIM_RE.sub('', name)
    if stripped != name and not for_writer:
        # The format wants stored names without surrounding whitespace. A recovery tool trims
        # instead of refusing, but says so.
        sys.stderr.write(f'Warning: {where} has surrounding whitespace in its name, which the format does not allow; it is used trimmed.\n')
    name = stripped
    if not 1 <= len(name) <= 80:
        raise error(f'{where}: name has an invalid length (1 to 80 characters once trimmed)')
    _control_character(name, where, 'name', error, for_writer)
    _lone_surrogate(name, where, 'name', error, for_writer)
    out['name'] = name

    secret = entry.get('secret')
    if for_writer:
        out['secret'] = canonicalize_secret(secret, where, error)
    else:
        if not is_canonical_secret(secret):
            raise error(f'{where}: secret is not canonical Base32')
        out['secret'] = secret

    default_issuer, default_account = _derive_issuer_account(name)
    issuer = entry.get('issuer', _MISSING)
    if issuer is _MISSING or issuer is None or issuer == '':
        issuer = default_issuer
    elif not isinstance(issuer, str) or len(issuer) > 64:
        raise error(f'{where}: issuer is invalid (a string of at most 64 characters)')
    else:
        _control_character(issuer, where, 'issuer', error, for_writer)
        _lone_surrogate(issuer, where, 'issuer', error, for_writer)
    out['issuer'] = issuer
    account = entry.get('account', _MISSING)
    if account is _MISSING or account is None or account == '':
        account = default_account
    elif not isinstance(account, str) or len(account) > 128:
        raise error(f'{where}: account is invalid (a string of at most 128 characters)')
    else:
        _control_character(account, where, 'account', error, for_writer)
        _lone_surrogate(account, where, 'account', error, for_writer)
    out['account'] = account

    algorithm = entry.get('algorithm', 'SHA-1')
    if algorithm not in ALGORITHMS:
        raise error(f'{where}: algorithm is invalid (SHA-1, SHA-256 or SHA-512 only)')
    out['algorithm'] = algorithm
    out['digits'] = _int_field(entry, 'digits', 6, 10, 6, where, error)
    out['period'] = _int_field(entry, 'period', 5, 300, 30, where, error)

    added = entry.get('added', _MISSING)
    if added is not _MISSING and added is not None and added != '':
        if not isinstance(added, str) or len(added) > 32:
            raise error(f'{where}: added is invalid (a string of at most 32 characters)')
        _control_character(added, where, 'added', error, for_writer)
        _lone_surrogate(added, where, 'added', error, for_writer)
        out['added'] = added
    return out


def _reject_constant(name):
    raise ValueError('non-finite JSON number')


def loads_strict(text):
    """json.loads, but rejecting NaN/Infinity, which are not JSON."""
    return json.loads(text, parse_constant=_reject_constant)


def validate_payload(plaintext):
    """Validate decrypted plaintext against section 4; return the normalized accounts."""
    try:
        text = plaintext.decode('utf-8')
    except UnicodeDecodeError:
        raise PayloadError('The decrypted content is not UTF-8 text') from None
    try:
        obj = loads_strict(text)
    except (ValueError, RecursionError):
        raise PayloadError('The decrypted content is not valid JSON') from None
    accounts = validate_accounts_container(obj, PayloadError)
    seen = set()
    return [normalize_account(e, i, seen, PayloadError) for i, e in enumerate(accounts, 1)]


def validate_accounts_container(obj, error):
    """``obj`` is ``{"accounts": [...]}``; return the list after the cheap container checks."""
    if not isinstance(obj, dict) or not isinstance(obj.get('accounts'), list):
        raise error('The content must be a JSON object with an accounts array')
    accounts = obj['accounts']
    if len(accounts) > MAX_ACCOUNTS:
        raise error(f'More than {MAX_ACCOUNTS} accounts')
    return accounts


# ---------------------------------------------------------------------------
# Vault file
# ---------------------------------------------------------------------------

def header_aad(format_name, version, kdf_name, kdf_hash, kdf_salt, kdf_iterations,
               cipher_name, cipher_iv):
    """Section 3: the eight header values, each as it appears in the JSON, joined by LF."""
    parts = (format_name, str(version), kdf_name, kdf_hash, kdf_salt,
             str(kdf_iterations), cipher_name, cipher_iv)
    return '\n'.join(parts).encode('utf-8')


def parse_vault(raw):
    """Section 5 steps 1-7: every cheap structural check, before any expensive work."""
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise FormatError('The file is not UTF-8 text') from None
    try:
        obj = loads_strict(text)
    except (ValueError, RecursionError):
        raise FormatError('The file is not valid JSON') from None
    if not isinstance(obj, dict):
        raise FormatError('The file is not a JSON object')

    # 2. format and version
    if obj.get('format') != FORMAT_NAME:
        raise FormatError('Unknown format (not offline-authenticator-vault)')
    version = obj.get('version')
    if not is_json_integer(version) or int(version) != VERSION:
        raise FormatError('Unsupported version (only 1 is supported)')
    version = int(version)

    # 3. kdf name and hash
    kdf = obj.get('kdf')
    if not isinstance(kdf, dict) or kdf.get('name') != KDF_NAME or kdf.get('hash') != KDF_HASH:
        raise FormatError('Unsupported kdf (only PBKDF2 / SHA-256)')

    # 4. salt
    salt = decode_canonical_base64(kdf.get('salt'), 'kdf.salt')
    if len(salt) != SALT_LEN:
        raise FormatError(f'kdf.salt has the wrong length (expected {SALT_LEN} bytes)')

    # 5. iterations
    iterations = kdf.get('iterations')
    if not is_json_integer(iterations) or not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise FormatError(f'kdf.iterations is out of range (expected an integer from {MIN_ITERATIONS:,} to {MAX_ITERATIONS:,})')
    iterations = int(iterations)

    # 6. cipher
    cipher = obj.get('cipher')
    if not isinstance(cipher, dict) or cipher.get('name') != CIPHER_NAME:
        raise FormatError('Unsupported cipher (only AES-GCM)')
    iv = decode_canonical_base64(cipher.get('iv'), 'cipher.iv')
    if len(iv) != IV_LEN:
        raise FormatError(f'cipher.iv has the wrong length (expected {IV_LEN} bytes)')

    # 7. data
    data = decode_canonical_base64(obj.get('data'), 'data')
    if not MIN_DATA_LEN <= len(data) <= MAX_DATA_LEN:
        raise FormatError(f'data has the wrong length (expected {MIN_DATA_LEN} to {MAX_DATA_LEN:,} bytes once decoded)')

    aad = header_aad(obj['format'], version, kdf['name'], kdf['hash'], kdf['salt'],
                     iterations, cipher['name'], cipher['iv'])
    return {'salt': salt, 'iterations': iterations, 'iv': iv, 'data': data, 'aad': aad}


BAD_PASSWORD_MESSAGE = 'Wrong password, or the file is damaged'


def unlock_vault(header, password_bytes):
    """Derive the key, authenticate-and-decrypt, then validate the payload.

    A failed authentication is always reported with the same message: a wrong password
    and a corrupted file are indistinguishable, and nothing about the payload is revealed.
    """
    key = derive_key(password_bytes, header['salt'], header['iterations'])
    try:
        plaintext = GCM(key).decrypt(header['iv'], header['data'], header['aad'])
    except DecryptError:
        raise DecryptError(BAD_PASSWORD_MESSAGE) from None
    return validate_payload(plaintext)


def open_vault(raw, password_bytes):
    return unlock_vault(parse_vault(raw), password_bytes)


def build_vault(accounts, password_bytes, iterations=DEFAULT_ITERATIONS, salt=None, iv=None):
    """Serialize ``accounts`` (already normalized) into the vault file text."""
    if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise UsageError(f'The iteration count is out of range (expected {MIN_ITERATIONS:,} to {MAX_ITERATIONS:,})')
    if len(accounts) > MAX_ACCOUNTS:
        raise UsageError(f'More than {MAX_ACCOUNTS} accounts')
    salt = secrets.token_bytes(SALT_LEN) if salt is None else salt
    iv = secrets.token_bytes(IV_LEN) if iv is None else iv
    kdf_salt = base64.b64encode(salt).decode('ascii')
    cipher_iv = base64.b64encode(iv).decode('ascii')
    aad = header_aad(FORMAT_NAME, VERSION, KDF_NAME, KDF_HASH, kdf_salt, iterations,
                     CIPHER_NAME, cipher_iv)
    plaintext = json.dumps({'accounts': accounts}, ensure_ascii=False,
                           separators=(',', ':')).encode('utf-8')
    key = derive_key(password_bytes, salt, iterations)
    data = GCM(key).encrypt(iv, plaintext, aad)
    vault = {
        'format': FORMAT_NAME,
        'version': VERSION,
        'kdf': {'name': KDF_NAME, 'hash': KDF_HASH, 'salt': kdf_salt, 'iterations': iterations},
        'cipher': {'name': CIPHER_NAME, 'iv': cipher_iv},
        'data': base64.b64encode(data).decode('ascii'),
    }
    return json.dumps(vault, ensure_ascii=False, separators=(',', ':')) + '\n'


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def _read_file(path):
    try:
        with open(path, 'rb') as f:
            data = f.read(MAX_INPUT_BYTES + 1)
    except OSError as e:
        raise UsageError(f'Cannot read {path}: {e.strerror or type(e).__name__}') from None
    if len(data) > MAX_INPUT_BYTES:
        raise UsageError(f'{path} is larger than {MAX_INPUT_BYTES // 1_048_576} MB')
    return data


def _count(n, singular):
    return f'{n} {singular}' if n == 1 else f'{n} {singular}s'


def _write_file(path, text, force=False):
    """Write via a temporary file and rename, so a failure never leaves a truncated vault.

    An existing file is not replaced unless ``force`` is set: a backup must not be lost by a slip.
    """
    if not force and os.path.exists(path):
        raise UsageError(f'{path} exists already; pass --force to replace it')
    directory, name = os.path.split(path)
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(dir=directory or '.', prefix=name + '.tmp.')   # 0o600, and a name of its own
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())   # on disk, not only in the cache, before the file replaces anything
        os.replace(tmp, path)
    except UnicodeEncodeError:
        _discard(tmp)
        raise UsageError(f'Cannot write {path}: the text holds a broken character') from None
    except OSError as e:
        _discard(tmp)
        raise UsageError(f'Cannot write {path}: {e.strerror or type(e).__name__}') from None


def _discard(tmp):
    if tmp is not None:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def read_password(from_stdin, confirm=False):
    """Return the NFC-normalized UTF-8 password from stdin (one line) or getpass."""
    if from_stdin:
        try:
            sys.stdin.reconfigure(encoding='utf-8')
        except (AttributeError, ValueError, OSError):
            pass
        try:
            line = sys.stdin.readline()
        except UnicodeDecodeError:
            raise UsageError('Standard input is not UTF-8 text') from None
        if line == '':
            raise UsageError('No password on standard input')
        if line.endswith('\n'):
            line = line[:-1]
            if line.endswith('\r'):
                line = line[:-1]
        password = line
    else:
        _utf8_terminal()
        try:
            password = getpass.getpass('Master password: ')
            if confirm:
                again = getpass.getpass('Once more: ')
        except (EOFError, KeyboardInterrupt):
            sys.stderr.write('\n')
            raise UsageError('No password entered') from None
        except UnicodeDecodeError:
            raise UsageError('The password could not be read as UTF-8 text; use --password-stdin') from None
        if confirm and password != again:
            raise UsageError('The two passwords differ')
    if confirm and len(password) < MIN_PASSWORD_CHARS:
        raise UsageError(f'The master password must have at least {MIN_PASSWORD_CHARS} characters')
    if confirm and _UNSETTLED_MARKS.search(password):
        raise UsageError('The master password holds a mark from a Unicode block that is still being filled in; '
                         'browsers and this tool may not agree on its normal form. Use ordinary letters.')
    return prepare_password(password)


def _utf8_terminal():
    """Make the terminal decode what is typed as UTF-8, whatever the locale says. Under Python 3.9
    with a non-UTF-8 locale, getpass() would decode the password in that locale: silently into
    another password, or into a UnicodeDecodeError."""
    for name in ('C.UTF-8', 'en_US.UTF-8', 'UTF-8'):
        try:
            locale.setlocale(locale.LC_CTYPE, name)
            return
        except locale.Error:
            continue


def load_accounts_file(path):
    """Read the user's accounts JSON: an array, or an object with an ``accounts`` array."""
    raw = _read_file(path)
    if raw.startswith(b'\xef\xbb\xbf'):          # tolerate a BOM in a hand-written file
        raw = raw[3:]
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise UsageError(f'{path} is not UTF-8 text') from None
    try:
        obj = loads_strict(text)
    except (ValueError, RecursionError):
        raise UsageError(f'{path} is not valid JSON') from None
    if isinstance(obj, dict):
        accounts = validate_accounts_container(obj, UsageError)
    elif isinstance(obj, list):
        accounts = obj
        if len(accounts) > MAX_ACCOUNTS:
            raise UsageError(f'More than {MAX_ACCOUNTS} accounts')
    else:
        raise UsageError(f'{path} must be a JSON array, or an object holding an accounts array')
    seen = set()
    return [normalize_account(e, i, seen, UsageError, for_writer=True)
            for i, e in enumerate(accounts, 1)]


def _warn_secrets():
    sys.stderr.write('Warning: the output that follows contains authenticator seeds (shared secrets). '
                     'Anyone who sees it can generate your codes. Do not paste it into a chat, a ticket or a log.\n')


def _display_name(account):
    if account['issuer']:
        return f"{visible(account['issuer'])}: {visible(account['account'])}"
    return visible(account['account'])


def cmd_show(args):
    header = parse_vault(_read_file(args.vault))      # cheap checks first, then ask for the password
    password = read_password(args.password_stdin)
    accounts = unlock_vault(header, password)
    if args.json:
        _warn_secrets()
        sys.stdout.write(json.dumps(accounts, ensure_ascii=False, indent=2) + '\n')
        return EXIT_OK
    lines = [_count(len(accounts), 'account') if accounts else 'The file holds no accounts']
    now = int(time.time())
    if args.secrets:
        _warn_secrets()
    for i, account in enumerate(accounts, 1):
        parts = [f'{i}. {_display_name(account)}']
        if args.codes:
            parts.append('code ' + totp(account['secret'], account['algorithm'],
                                           account['digits'], account['period'], now))
        if args.secrets:
            parts.append('seed ' + account['secret'])
        lines.append('  ' + '  |  '.join(parts))
    sys.stdout.write('\n'.join(lines) + '\n')
    return EXIT_OK


def cmd_create(args):
    # Before anything costs a password: the file that must not be replaced.
    if not args.force and os.path.exists(args.out):
        raise UsageError(f'{args.out} exists already; pass --force to replace it')
    accounts = load_accounts_file(args.accounts)
    if not MIN_ITERATIONS <= args.iterations <= MAX_ITERATIONS:
        raise UsageError(f'The iteration count is out of range (expected {MIN_ITERATIONS:,} to {MAX_ITERATIONS:,})')
    password = read_password(args.password_stdin, confirm=True)
    text = build_vault(accounts, password, args.iterations)
    _write_file(args.out, text, args.force)
    sys.stdout.write(f'Wrote {args.out}: {_count(len(accounts), "account")}, {args.iterations:,} iterations\n')
    return EXIT_OK


def build_parser():
    parser = argparse.ArgumentParser(
        prog='recover.py',
        description='Read or create encrypted backup files of Offline Authenticator without the extension '
                    '(see docs/FORMAT.md).',
        epilog='The password is asked for without echo, or read from the first line of standard input with '
               '--password-stdin; it is never given as an argument. Exit codes: 0 success; 2 usage error, '
               'unreadable file, unsupported format or malformed header; 3 wrong password or damaged file; '
               '4 the contents are not valid; 1 internal error (set RECOVER_DEBUG=1 for a traceback).',
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest='command', required=True, metavar='{show,create}')

    p_show = sub.add_parser('show', help='list the accounts in a backup file')
    p_show.add_argument('vault', help='the backup file (vault.json)')
    p_show.add_argument('--password-stdin', action='store_true', help='read the password from the first line of standard input')
    p_show.add_argument('--codes', action='store_true', help='also show the current codes')
    p_show.add_argument('--secrets', action='store_true', help='also show the seeds')
    p_show.add_argument('--json', action='store_true', help='print the accounts as a JSON array, seeds included')
    p_show.set_defaults(func=cmd_show)

    p_create = sub.add_parser('create', help='create a backup file from a JSON list of accounts')
    p_create.add_argument('out', help='the backup file to write')
    p_create.add_argument('--accounts', required=True, help='a JSON array, or an object holding an accounts array')
    p_create.add_argument('--password-stdin', action='store_true', help='read the password from the first line of standard input')
    p_create.add_argument('--iterations', type=int, default=DEFAULT_ITERATIONS,
                          help=f'PBKDF2 iteration count ({MIN_ITERATIONS:,} to {MAX_ITERATIONS:,}; '
                               f'default {DEFAULT_ITERATIONS:,})')
    p_create.add_argument('--force', action='store_true', help='replace the output file if it exists')
    p_create.set_defaults(func=cmd_create)
    return parser


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):          # UTF-8 regardless of the locale
        try:
            stream.reconfigure(encoding='utf-8', errors='backslashreplace')
        except (AttributeError, ValueError, OSError):
            pass
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except VaultError as e:
        sys.stderr.write(f'recover.py: {e}\n')
        return e.exit_code
    except KeyboardInterrupt:
        sys.stderr.write('\n')
        return 130
    except Exception as e:  # noqa: BLE001 - never dump a traceback from a tool that handles secrets
        if os.environ.get('RECOVER_DEBUG'):
            raise
        sys.stderr.write(f'recover.py: internal error ({type(e).__name__}); stopped.\n')
        return 1


if __name__ == '__main__':
    sys.exit(main())

# -*- coding: utf-8 -*-
"""Tests for ``tools/recover.py``.

Run from the repository root::

    python3 -m unittest tools.test_recover

Only the standard library is used.  Every password and secret below is either a test
vector from ``docs/FORMAT.md`` section 6 or made up for these tests.
"""

import base64
import contextlib
import hashlib
import hmac
import io
import json
import os
import random
import re
import secrets
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unicodedata
import unittest
from unittest import mock

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

import recover as R  # noqa: E402

RECOVER_PY = os.path.join(TOOLS_DIR, 'recover.py')
HEX = bytes.fromhex

# ---------------------------------------------------------------------------
# Test vectors from docs/FORMAT.md section 6
# ---------------------------------------------------------------------------

SPEC_PASSWORD = 'correct horse battery staple'
SPEC_SALT = HEX('000102030405060708090a0b0c0d0e0f')
SPEC_SALT_B64 = 'AAECAwQFBgcICQoLDA0ODw=='
SPEC_IV = HEX('101112131415161718191a1b')
SPEC_IV_B64 = 'EBESExQVFhcYGRob'
SPEC_ITERATIONS = 1_000_000
SPEC_KEY = HEX('203fa71df7621c4855d3087a8187165d6d47525d148bb6462b87ced1ca4ed4b2')
SPEC_AAD = (
    'offline-authenticator-vault\n'
    '1\n'
    'PBKDF2\n'
    'SHA-256\n'
    'AAECAwQFBgcICQoLDA0ODw==\n'
    '1000000\n'
    'AES-GCM\n'
    'EBESExQVFhcYGRob'
).encode('utf-8')
SPEC_ACCOUNT = {
    'id': '4f2a9c1e',
    'name': 'ACME Co:alice@example.com',
    'secret': 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
    'issuer': 'ACME Co',
    'account': 'alice@example.com',
    'algorithm': 'SHA-1',
    'digits': 6,
    'period': 30,
    'added': '2026-12-01 10:00:00',
}
SPEC_PLAINTEXT = (
    '{"accounts":[{"id":"4f2a9c1e","name":"ACME Co:alice@example.com",'
    '"secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","issuer":"ACME Co",'
    '"account":"alice@example.com","algorithm":"SHA-1","digits":6,"period":30,'
    '"added":"2026-12-01 10:00:00"}]}'
).encode('utf-8')
SPEC_DATA_B64 = (
    'UTwZO7Ec9LEcH2iSsc9O1AF2X4g6K/75g7r9zXUR9KqcyToRdwM0v1WFRV1dMqiI9Kt0Wx210vONGUpPugX'
    'EIQjfs4qa9HxWKhGIqn1yc9V1l7kkIuhrFk1IUqydzm5IaK3GJfpm5ICp0ieAUgcpqDbCHEmrKCazwGVQjp'
    'VMvwe8EMjdXj7H8i4rjHMzpQbSI134CQzPG0c3LpBcIrtNuztvO5P5iDKCixW9qETLI7kTKkzNpZo5GGI8pDu'
    'uR5brr7V9TDqIsnYbVg3jNooUQg+9VbFkvY7mgOHsOXldQmP+mFW2SITb1t2S0DGgEfi1CpKk5Lq6ksha'
)
SPEC_DATA = base64.b64decode(SPEC_DATA_B64)

SPEC62_PASSWORD = '密码正确·马蹄·电池·订书钉'
SPEC62_KEY = HEX('3338c7ba340df52b20cff94ff1ac88c650efa3beb7d9d27948cac27baea4d477')

SECRET_20 = SPEC_ACCOUNT['secret']            # 32 characters -> 20 bytes
SECRET_12 = 'GEZDGNBVGY3TQOJQGEZA'            # 20 characters -> 12 bytes; canonical although 20 % 8 != 0
TOTP_VECTORS = [(59, '287082'), (1111111109, '081804'), (1234567890, '005924'),
                (2000000000, '279037'), (20000000000, '353130')]

# A made-up, already normalized account list used by the round-trip tests.
TEST_PASSWORD = 'p@ssw0rd 测试'
EXAMPLE_ACCOUNTS = [
    dict(SPEC_ACCOUNT),
    {
        'id': 'custom-id_1',
        'name': '示例公司：bob',
        'secret': 'JBSWY3DPEHPK3PXP',
        'issuer': '示例公司',
        'account': 'bob',
        'algorithm': 'SHA-256',
        'digits': 8,
        'period': 60,
    },
    {
        'id': 'c0ffee00',
        'name': 'nohost',
        'secret': SECRET_12,
        'issuer': '',
        'account': 'nohost',
        'algorithm': 'SHA-1',
        'digits': 6,
        'period': 30,
    },
]


def b64(raw):
    return base64.b64encode(raw).decode('ascii')


def payload_bytes(accounts):
    return json.dumps({'accounts': accounts}, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def make_vault_bytes(plaintext, password=SPEC_PASSWORD, iterations=SPEC_ITERATIONS,
                     salt=SPEC_SALT, iv=SPEC_IV):
    """Encrypt ``plaintext`` into a vault file exactly as the spec describes (deterministic)."""
    salt_b64, iv_b64 = b64(salt), b64(iv)
    aad = R.header_aad(R.FORMAT_NAME, R.VERSION, R.KDF_NAME, R.KDF_HASH, salt_b64, iterations,
                       R.CIPHER_NAME, iv_b64)
    key = R.derive_key(R.prepare_password(password), salt, iterations)
    vault = {
        'format': R.FORMAT_NAME,
        'version': R.VERSION,
        'kdf': {'name': R.KDF_NAME, 'hash': R.KDF_HASH, 'salt': salt_b64, 'iterations': iterations},
        'cipher': {'name': R.CIPHER_NAME, 'iv': iv_b64},
        'data': b64(R.GCM(key).encrypt(iv, plaintext, aad)),
    }
    return json.dumps(vault).encode('utf-8')


def spec_vault_bytes():
    """The envelope of test vector 6.1 as file bytes."""
    return json.dumps({
        'format': 'offline-authenticator-vault', 'version': 1,
        'kdf': {'name': 'PBKDF2', 'hash': 'SHA-256', 'salt': SPEC_SALT_B64, 'iterations': SPEC_ITERATIONS},
        'cipher': {'name': 'AES-GCM', 'iv': SPEC_IV_B64},
        'data': SPEC_DATA_B64,
    }).encode('utf-8')


def valid_account(**overrides):
    account = dict(SPEC_ACCOUNT)
    account.update(overrides)
    return account


def without(account, *keys):
    account = dict(account)
    for key in keys:
        del account[key]
    return account


def set_path(obj, path, value):
    """Deep copy ``obj`` and set ``obj[path[0]][path[1]]... = value``."""
    obj = json.loads(json.dumps(obj))
    node = obj
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    return obj


def without_path(obj, path):
    """Deep copy ``obj`` and delete ``obj[path[0]][path[1]]...``."""
    obj = json.loads(json.dumps(obj))
    node = obj
    for key in path[:-1]:
        node = node[key]
    del node[path[-1]]
    return obj


def flip(data, pos=0, bit=0x01):
    data = bytearray(data)
    data[pos] ^= bit
    return bytes(data)


def run_cli(*args, stdin=''):
    env = dict(os.environ, PYTHONIOENCODING='utf-8')
    proc = subprocess.run([sys.executable, RECOVER_PY, *args], input=stdin.encode('utf-8'),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    return proc.returncode, proc.stdout.decode('utf-8'), proc.stderr.decode('utf-8')


def read_json(path):
    with open(path, 'rb') as f:
        return json.loads(f.read().decode('utf-8'))


def totp_reference(secret_b32, algorithm, digits, period, now):
    """Independent TOTP built on stdlib base64.b32decode + hmac (RFC 4226 dynamic truncation)."""
    key = base64.b32decode(secret_b32 + '=' * (-len(secret_b32) % 8))
    digestmod = {'SHA-1': hashlib.sha1, 'SHA-256': hashlib.sha256, 'SHA-512': hashlib.sha512}[algorithm]
    mac = hmac.new(key, struct.pack('>Q', int(now // period)), digestmod).digest()
    offset = mac[-1] & 0x0f
    value = ((mac[offset] & 0x7f) << 24 | mac[offset + 1] << 16
             | mac[offset + 2] << 8 | mac[offset + 3])
    return str(value % 10 ** digits).zfill(digits)


# ---------------------------------------------------------------------------
# AES (FIPS-197)
# ---------------------------------------------------------------------------

FIPS197_PT = HEX('00112233445566778899aabbccddeeff')   # Appendix C, same for all key sizes
FIPS197_VECTORS = [
    (128, '000102030405060708090a0b0c0d0e0f', '69c4e0d86a7b0430d8cdb78070b4c55a'),
    (192, '000102030405060708090a0b0c0d0e0f1011121314151617', 'dda97ca4864cdfe06eaf70a0ec0d7191'),
    (256, '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
     '8ea2b7ca516745bfeafc49904b496089'),
]


def naive_aes_encrypt(key, block):
    """A line-by-line transcription of FIPS-197, used as an independent reference."""
    sbox, xtime = R.SBOX, R._xtime

    def gmul(a, b):
        result = 0
        while b:
            if b & 1:
                result ^= a
            a = xtime(a)
            b >>= 1
        return result

    nk = len(key) // 4
    nr = nk + 6
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        temp = list(words[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [sbox[b] for b in temp]
            temp[0] ^= rcon
            rcon = xtime(rcon)
        elif nk > 6 and i % nk == 4:
            temp = [sbox[b] for b in temp]
        words.append([words[i - nk][j] ^ temp[j] for j in range(4)])

    state = [[block[r + 4 * c] for c in range(4)] for r in range(4)]

    def add_round_key(rnd):
        for c in range(4):
            for r in range(4):
                state[r][c] ^= words[4 * rnd + c][r]

    def sub_bytes_shift_rows():
        for r in range(4):
            for c in range(4):
                state[r][c] = sbox[state[r][c]]
        for r in range(1, 4):
            state[r] = state[r][r:] + state[r][:r]

    add_round_key(0)
    for rnd in range(1, nr):
        sub_bytes_shift_rows()
        for c in range(4):
            a = [state[r][c] for r in range(4)]
            state[0][c] = gmul(a[0], 2) ^ gmul(a[1], 3) ^ a[2] ^ a[3]
            state[1][c] = a[0] ^ gmul(a[1], 2) ^ gmul(a[2], 3) ^ a[3]
            state[2][c] = a[0] ^ a[1] ^ gmul(a[2], 2) ^ gmul(a[3], 3)
            state[3][c] = gmul(a[0], 3) ^ a[1] ^ a[2] ^ gmul(a[3], 2)
        add_round_key(rnd)
    sub_bytes_shift_rows()
    add_round_key(nr)
    return bytes(state[r][c] for c in range(4) for r in range(4))


class TestAES(unittest.TestCase):
    def test_fips197_appendix_c_vectors(self):
        for bits, key, ciphertext in FIPS197_VECTORS:
            with self.subTest(bits=bits):
                self.assertEqual(R.AES(HEX(key)).encrypt(FIPS197_PT), HEX(ciphertext))

    def test_fips197_appendix_b(self):
        aes = R.AES(HEX('2b7e151628aed2a6abf7158809cf4f3c'))
        self.assertEqual(aes.encrypt(HEX('3243f6a8885a308d313198a2e0370734')),
                         HEX('3925841d02dc09fbdc118597196a0b32'))

    def test_sbox_known_values(self):
        for value, expected in ((0x00, 0x63), (0x01, 0x7c), (0x53, 0xed), (0xff, 0x16), (0x9a, 0xb8)):
            self.assertEqual(R.SBOX[value], expected, hex(value))
        self.assertEqual(sorted(R.SBOX), list(range(256)))          # it is a permutation

    def test_matches_naive_transcription_on_random_blocks(self):
        rng = random.Random(197)
        for key_len in (16, 24, 32):
            key = bytes(rng.randrange(256) for _ in range(key_len))
            aes = R.AES(key)
            for _ in range(4):
                block = bytes(rng.randrange(256) for _ in range(16))
                self.assertEqual(aes.encrypt(block), naive_aes_encrypt(key, block))

    def test_rejects_bad_sizes(self):
        with self.assertRaises(ValueError):
            R.AES(b'too short')
        with self.assertRaises(ValueError):
            R.AES(b'0' * 32).encrypt(b'short')


# ---------------------------------------------------------------------------
# GCM: the published McGrew-Viega / NIST vectors with a 96-bit IV
# ---------------------------------------------------------------------------

K128 = 'feffe9928665731c6d6a8f9467308308'
K256 = K128 * 2
IV = 'cafebabefacedbaddecaf888'
AAD = 'feedfacedeadbeeffeedfacedeadbeefabaddad2'
P64 = ('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72'
       '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255')
P60 = ('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72'
       '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39')

GCM_VECTORS = [
    # name, key, plaintext, iv, aad, ciphertext, tag
    ('TC1', '00' * 16, '', '00' * 12, '', '', '58e2fccefa7e3061367f1d57a4e7455a'),
    ('TC2', '00' * 16, '00' * 16, '00' * 12, '',
     '0388dace60b6a392f328c2b971b2fe78', 'ab6e47d42cec13bdf53a67b21257bddf'),
    ('TC3', K128, P64, IV, '',
     '42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e'
     '21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985',
     '4d5c2af327cd64a62cf35abd2ba6fab4'),
    ('TC4', K128, P60, IV, AAD,
     '42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e'
     '21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091',
     '5bc94fbc3221a5db94fae95ae7121a47'),
    ('TC13', '00' * 32, '', '00' * 12, '', '', '530f8afbc74536b9a963b4f1c4cb738b'),
    ('TC14', '00' * 32, '00' * 16, '00' * 12, '',
     'cea7403d4d606b6e074ec5d3baf39d18', 'd0d1c8a799996bf0265b98b5d48ab919'),
    ('TC15', K256, P64, IV, '',
     '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1a'
     'a8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad',
     'b094dac5d93471bdec1a502270e3cc6c'),
    ('TC16', K256, P60, IV, AAD,
     '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1a'
     'a8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662',
     '76fc6ece0f4e1768cddf8853bb2d551b'),
]


class TestGCM(unittest.TestCase):
    def test_published_vectors(self):
        for name, key, pt, iv, aad, ct, tag in GCM_VECTORS:
            with self.subTest(vector=name):
                gcm = R.GCM(HEX(key))
                self.assertEqual(gcm.encrypt(HEX(iv), HEX(pt), HEX(aad)), HEX(ct + tag))
                self.assertEqual(gcm.decrypt(HEX(iv), HEX(ct + tag), HEX(aad)), HEX(pt))

    def test_at_least_two_vectors_with_aad(self):
        with_aad = [v[0] for v in GCM_VECTORS if v[4]]
        self.assertGreaterEqual(len(with_aad), 2)

    def test_ghash_reference_value(self):
        # TC2: H = AES_K(0) and GHASH_H(A empty, C = 0388dace...) = V, both published values.
        gcm = R.GCM(bytes(16))
        self.assertEqual('%032x' % gcm._h, '66e94bd4ef8a2c3b884cfa59ca342b2e')
        self.assertEqual('%032x' % gcm._ghash(b'', HEX('0388dace60b6a392f328c2b971b2fe78')),
                         'f38cbb1ad69223dcc3457ae5b6b0f885')

    def test_round_trip_various_lengths(self):
        gcm = R.GCM(secrets.token_bytes(32))
        for pt_len in (0, 1, 15, 16, 17, 31, 32, 33, 100, 1000):
            for aad_len in (0, 1, 16, 17, 100):
                pt = secrets.token_bytes(pt_len)
                aad = secrets.token_bytes(aad_len)
                iv = secrets.token_bytes(12)
                data = gcm.encrypt(iv, pt, aad)
                self.assertEqual(len(data), pt_len + 16)
                self.assertEqual(gcm.decrypt(iv, data, aad), pt)

    def test_tampering_is_detected(self):
        key, iv = secrets.token_bytes(32), secrets.token_bytes(12)
        aad = b'authenticated header'
        data = R.GCM(key).encrypt(iv, b'secret plaintext' * 3, aad)
        cases = []
        for pos in (0, 15, 16, len(data) - 17):
            cases.append(('ciphertext byte %d' % pos, flip(data, pos), aad, iv))
        for pos in (len(data) - 16, len(data) - 1):
            cases.append(('tag byte %d' % pos, flip(data, pos, 0x80), aad, iv))
        cases.append(('aad', data, b'authenticated headeR', iv))
        cases.append(('iv', data, aad, flip(iv, 11)))
        for label, tampered_data, tampered_aad, tampered_iv in cases:
            with self.subTest(tamper=label):
                with self.assertRaises(R.DecryptError):
                    R.GCM(key).decrypt(tampered_iv, tampered_data, tampered_aad)

    def test_rejects_wrong_iv_length_and_short_data(self):
        gcm = R.GCM(bytes(32))
        with self.assertRaises(ValueError):
            gcm.encrypt(b'short-iv', b'', b'')
        with self.assertRaises(R.DecryptError):
            gcm.decrypt(b'\0' * 12, b'too short', b'')


# ---------------------------------------------------------------------------
# PBKDF2-HMAC-SHA256
# ---------------------------------------------------------------------------

class TestPBKDF2(unittest.TestCase):
    def test_spec_61_key(self):
        self.assertEqual(R.pbkdf2_hmac_sha256(SPEC_PASSWORD.encode('utf-8'), SPEC_SALT, SPEC_ITERATIONS),
                         SPEC_KEY)

    def test_spec_61_key_pure_python_fallback(self):
        self.assertEqual(R._pbkdf2_fallback(SPEC_PASSWORD.encode('utf-8'), SPEC_SALT, SPEC_ITERATIONS, 32),
                         SPEC_KEY)

    def test_spec_62_non_ascii_password(self):
        self.assertEqual(unicodedata.normalize('NFC', SPEC62_PASSWORD), SPEC62_PASSWORD)
        password = R.prepare_password(SPEC62_PASSWORD)
        self.assertEqual(R.pbkdf2_hmac_sha256(password, SPEC_SALT, SPEC_ITERATIONS), SPEC62_KEY)
        self.assertEqual(R._pbkdf2_fallback(password, SPEC_SALT, SPEC_ITERATIONS, 32), SPEC62_KEY)

    def test_password_is_nfc_normalized_before_use(self):
        # Made-up password with precomposed characters; its decomposed form must give the same key.
        nfc = 'caf\u00e9-\u00c5ngstr\u00f6m-\u5bc6\u7801'
        nfd = unicodedata.normalize('NFD', nfc)
        self.assertNotEqual(nfd, nfc)
        self.assertEqual(R.prepare_password(nfd), nfc.encode('utf-8'))
        salt = bytes(range(16))
        self.assertEqual(R.derive_key(R.prepare_password(nfd), salt, 1_000_000),
                         R.derive_key(R.prepare_password(nfc), salt, 1_000_000))

    def test_pure_python_path_when_hashlib_lacks_pbkdf2(self):
        # Builds without OpenSSL's PBKDF2 fall back to the Python implementation.
        with mock.patch.object(R.hashlib, 'pbkdf2_hmac', None):
            self.assertEqual(R.pbkdf2_hmac_sha256(SPEC_PASSWORD.encode('utf-8'), SPEC_SALT, SPEC_ITERATIONS),
                             SPEC_KEY)
            self.assertEqual(R.open_vault(spec_vault_bytes(), R.prepare_password(SPEC_PASSWORD)), [SPEC_ACCOUNT])

    def test_fallback_matches_hashlib(self):
        rng = random.Random(1)
        cases = [
            (b'password', b'salt', 1, 32),
            (b'password', b'salt', 2, 32),
            (b'password', b'salt', 4096, 20),                                   # dkLen < one block
            (b'passwordPASSWORDpassword', b'saltSALTsaltSALTsaltSALTsaltSALTsalt', 4096, 40),
            (b'', b'', 100, 32),
            (bytes(rng.randrange(256) for _ in range(100)), b'salt', 100, 32),   # key longer than block size
            ('密码'.encode('utf-8'), bytes(rng.randrange(256) for _ in range(16)), 1000, 64),
        ]
        for password, salt, iterations, dklen in cases:
            with self.subTest(iterations=iterations, dklen=dklen):
                self.assertEqual(R._pbkdf2_fallback(password, salt, iterations, dklen),
                                 hashlib.pbkdf2_hmac('sha256', password, salt, iterations, dklen))


# ---------------------------------------------------------------------------
# TOTP
# ---------------------------------------------------------------------------

class TestTOTP(unittest.TestCase):
    def test_spec_63_vectors(self):
        for now, code in TOTP_VECTORS:
            with self.subTest(now=now):
                self.assertEqual(R.totp(SECRET_20, 'SHA-1', 6, 30, now), code)

    def test_matches_reference_for_other_parameters(self):
        rng = random.Random(63)
        for secret in (SECRET_20, SECRET_12, 'JBSWY3DPEHPK3PXP'):
            for algorithm in R.ALGORITHMS:
                for digits in (6, 7, 8, 9, 10):
                    period = rng.choice((5, 30, 60, 300))
                    now = rng.randrange(0, 4_000_000_000) * 7
                    self.assertEqual(R.totp(secret, algorithm, digits, period, now),
                                     totp_reference(secret, algorithm, digits, period, now))

    def test_default_uses_current_time(self):
        now = time.time()
        self.assertIn(R.totp(SECRET_20),
                      {totp_reference(SECRET_20, 'SHA-1', 6, 30, t) for t in (now - 1, now, now + 1)})


# ---------------------------------------------------------------------------
# Encodings
# ---------------------------------------------------------------------------

class TestBase64(unittest.TestCase):
    def test_accepts_canonical(self):
        self.assertEqual(R.decode_canonical_base64(SPEC_SALT_B64, 'x'), SPEC_SALT)
        self.assertEqual(R.decode_canonical_base64(SPEC_IV_B64, 'x'), SPEC_IV)
        self.assertEqual(R.decode_canonical_base64('AA==', 'x'), b'\x00')
        self.assertEqual(R.decode_canonical_base64('AAA=', 'x'), b'\x00\x00')
        self.assertEqual(R.decode_canonical_base64('AAAA', 'x'), b'\x00\x00\x00')
        self.assertEqual(R.decode_canonical_base64('/+8=', 'x'), b'\xff\xef')

    def test_rejects_non_canonical(self):
        bad = [
            'AAECAwQFBgcICQoLDA0ODw',            # no padding
            'AAECAwQFBgcICQoLDA0ODw===',         # too much padding
            'AAECAwQFBgcICQoLDA0ODw==\n',        # line break
            'AAECAwQFBgcICQoLDA0ODw==\r\n',
            ' AAECAwQFBgcICQoLDA0ODw==',         # leading whitespace
            'AAECAwQFBgcICQoLDA0ODw== ',         # trailing whitespace
            'AAECAwQFBgcICQoLDA0O Dw==',         # whitespace inside
            'AAECAwQFBgcICQoLDA0ODw==AAAA',      # data after padding
            '=AAECAwQFBgcICQoLDA0ODw',           # padding first
            'AAECAwQFBgcICQoLDA0OD-_8=',         # URL-safe alphabet
            'AAECAwQFBgcICQoLDA0OD+_8=',
            'data:;base64,AAECAwQFBgcICQoLDA0ODw==',
            'AAB=',                              # unused bits of the last character are not zero
            'AB==',
            'AAECAwQFBgcICQoLDA0ODw==\x00',
        ]
        for value in bad:
            with self.subTest(value=value):
                with self.assertRaises(R.FormatError):
                    R.decode_canonical_base64(value, 'x')

    def test_rejects_non_strings(self):
        for value in (None, 12, b'AAECAwQFBgcICQoLDA0ODw==', ['AAEC']):
            with self.subTest(value=value):
                with self.assertRaises(R.FormatError):
                    R.decode_canonical_base64(value, 'x')


class TestBase32Secret(unittest.TestCase):
    def test_matches_rfc4648_vectors(self):
        for raw, encoded in ((b'f', 'MY'), (b'fo', 'MZXQ'), (b'foo', 'MZXW6'), (b'foob', 'MZXW6YQ'),
                             (b'fooba', 'MZXW6YTB'), (b'foobar', 'MZXW6YTBOI')):
            self.assertEqual(R.base32_encode(raw), encoded)
            self.assertEqual(R.base32_decode(encoded), raw)

    def test_matches_stdlib_for_every_length(self):
        for n in range(0, 65):
            data = bytes((i * 7 + 3) & 0xff for i in range(n))
            encoded = R.base32_encode(data)
            self.assertEqual(encoded, base64.b32encode(data).decode('ascii').rstrip('='))
            self.assertEqual(R.base32_decode(encoded), data)

    def test_spec_secret_decodes_to_20_bytes(self):
        self.assertEqual(R.base32_decode(SECRET_20), b'12345678901234567890')
        self.assertEqual(R.base32_encode(b'12345678901234567890'), SECRET_20)

    def test_writer_accepts_dashes_padding_and_lower_case(self):
        # What a user may paste: lower case, whitespace, "=" or "-" padding, as the extension takes it.
        self.assertEqual(R.canonicalize_secret(' ' + SECRET_20.lower() + '====', 'x', ValueError), SECRET_20)
        self.assertEqual(R.canonicalize_secret('-' + SECRET_20 + '-', 'x', ValueError), SECRET_20)
        self.assertEqual(R.canonicalize_secret('\ufeff' + SECRET_20 + '\u3000', 'x', ValueError), SECRET_20)

    def test_canonical_multiples_of_eight(self):
        for secret in (SECRET_20, 'JBSWY3DPEHPK3PXP', 'GEZDGNBVGY3TQOJQ', 'A' * 16, 'Z' * 128):
            self.assertTrue(R.is_canonical_secret(secret), secret)

    def test_canonical_when_length_is_not_multiple_of_eight(self):
        # The unused bits of the last character are zero.  20 characters = 12 bytes.
        self.assertEqual(len(SECRET_12) % 8, 4)
        self.assertEqual(R.base32_decode(SECRET_12), b'123456789012')
        for secret in ('GEZDGNBVGY3TQOJQGEZA', 'GEZDGNBVGY3TQOJQGEZQ'):
            self.assertTrue(R.is_canonical_secret(secret), secret)
            self.assertEqual(R.base32_encode(R.base32_decode(secret)), secret)

    def test_canonical_rule_for_every_length(self):
        # "Decoding and encoding again gives the identical string" is the definition.  For
        # lengths congruent to 1, 3 or 6 modulo 8 the bit count leaves a partial byte that
        # re-encoding always drops, so no secret of such a length is canonical, whatever
        # its bits; for every other length the secret is canonical exactly when the bits of
        # the last character that are not part of a byte are zero.
        rng = random.Random(32)
        possible_non_multiples = 0
        for length in range(16, 129):
            secret = R.base32_encode(bytes(rng.randrange(256) for _ in range(length + 1)))[:length]
            last = R._B32_VALUES[secret[-1]]
            unused = (5 * length) % 8               # bits that are not part of a byte
            kept = (last >> unused) << unused       # same data bits, unused bits of the last char zero
            canonical = secret[:-1] + R.B32_ALPHABET[kept]
            with self.subTest(length=length):
                self.assertEqual(len(canonical), length)
                if unused == 0:
                    self.assertTrue(R.is_canonical_secret(canonical), canonical)
                elif length % 8 in (1, 3, 6):
                    self.assertFalse(R.is_canonical_secret(canonical), canonical)
                    self.assertEqual(len(R.base32_encode(R.base32_decode(canonical))), length - 1)
                else:
                    possible_non_multiples += 1
                    self.assertTrue(R.is_canonical_secret(canonical), canonical)
                    self.assertEqual(R.base32_encode(R.base32_decode(canonical)), canonical)
                    for bits in range(1, 1 << unused):
                        bad = secret[:-1] + R.B32_ALPHABET[kept | bits]
                        self.assertFalse(R.is_canonical_secret(bad), bad)
        self.assertEqual(possible_non_multiples, 56)   # 14 full cycles of 8 x remainders {2, 4, 5, 7}

    def test_non_canonical_when_unused_bits_are_not_zero(self):
        for secret in ('GEZDGNBVGY3TQOJQGEZD', 'GEZDGNBVGY3TQOJQGEZI', 'GEZDGNBVGY3TQOJQGEZR'):
            self.assertFalse(R.is_canonical_secret(secret), secret)
        # Same key bytes, different last character: only the zero-padded one is canonical.
        self.assertEqual(R.base32_decode('GEZDGNBVGY3TQOJQGEZA'), R.base32_decode('GEZDGNBVGY3TQOJQGEZD'))

    def test_rejects_wrong_alphabet_length_padding_or_case(self):
        bad = [
            'gezdgnbvgy3tqojqgezdgnbvgy3tqojq',        # lower case
            SECRET_20 + '=',                             # padding
            SECRET_20[:-1] + '1',                        # 1 is not in the alphabet
            SECRET_20[:-1] + '0',
            SECRET_20[:-1] + '8',
            SECRET_20[:-1] + '9',
            SECRET_20[:-1] + '=',
            'GEZDGNBVGY3TQOJ',                          # 15 characters
            'A' * 8,
            'A' * 15,
            'A' * 129,
            'GEZDGNBV GY3TQOJQGEZDGNBVGY3TQOJQ',       # whitespace
        ]
        for secret in bad:
            with self.subTest(secret=secret):
                self.assertFalse(R.is_canonical_secret(secret))
        for secret in (None, 123, b'GEZDGNBVGY3TQOJQ', ''):
            with self.subTest(secret=secret):
                self.assertFalse(R.is_canonical_secret(secret))

    def test_canonicalize_secret_for_writer(self):
        cases = [
            ('gezdgnbvgy3tqojqgezdgnbvgy3tqojq', SECRET_20),
            (SECRET_20 + '====', SECRET_20),
            ('GEZDGNBV GY3TQOJQ GEZDGNBV GY3TQOJQ', SECRET_20),
            ('  GEZDGNBVGY3TQOJQ\nGEZDGNBVGY3TQOJQ  ', SECRET_20),
            ('GEZDGNBVGY3TQOJQGEZQ', 'GEZDGNBVGY3TQOJQGEZQ'),      # already canonical, 20 chars
            ('GEZDGNBVGY3TQOJQGEZD', 'GEZDGNBVGY3TQOJQGEZA'),      # unused bits set: dropped
            ('GEZDGNBVGY3TQOJQGEZR', 'GEZDGNBVGY3TQOJQGEZQ'),
            (SECRET_20 + 'Q', SECRET_20),          # a 33rd character carrying no data bit disappears
            ('A' * 129, 'A' * 128),                # the length limit applies to the canonical result
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(R.canonicalize_secret(raw, 'x', ValueError), expected)
        self.assertTrue(all(R.is_canonical_secret(c[1]) for c in cases))

    def test_canonicalize_secret_rejects_garbage(self):
        for raw in (None, 123, '', 'A', 'A' * 15, 'A' * 130, 'A' * 136, SECRET_20[:-1] + '1',
                    'not a secret!', '   ', '=' * 4, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJ0'):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    R.canonicalize_secret(raw, 'x', ValueError)


# ---------------------------------------------------------------------------
# Payload validation (section 4)
# ---------------------------------------------------------------------------

class TestPayloadValidation(unittest.TestCase):
    def test_accepts_spec_payload(self):
        self.assertEqual(R.validate_payload(SPEC_PLAINTEXT), [SPEC_ACCOUNT])

    def test_minimal_entry_gets_defaults_and_derived_issuer_account(self):
        accounts = R.validate_payload(payload_bytes([{'id': 'a1', 'name': 'ACME Co:alice', 'secret': SECRET_20}]))
        self.assertEqual(accounts, [{
            'id': 'a1', 'name': 'ACME Co:alice', 'secret': SECRET_20, 'issuer': 'ACME Co',
            'account': 'alice', 'algorithm': 'SHA-1', 'digits': 6, 'period': 30,
        }])
        self.assertEqual(list(accounts[0]),
                         ['id', 'name', 'secret', 'issuer', 'account', 'algorithm', 'digits', 'period'])

    def test_accepts_empty_accounts_and_boundary_values(self):
        self.assertEqual(R.validate_payload(payload_bytes([])), [])
        account = valid_account(id='a' * 64, name='n' * 80, issuer='i' * 64, account='a' * 128,
                                added='d' * 32, digits=10, period=300)
        self.assertEqual(R.validate_payload(payload_bytes([account])), [account])
        account = valid_account(digits=6, period=5, algorithm='SHA-512')
        self.assertEqual(R.validate_payload(payload_bytes([account])), [account])
        self.assertEqual(len(R.validate_payload(payload_bytes(
            [valid_account(id='id%d' % i) for i in range(1000)]))), 1000)

    def test_lengths_counted_in_code_points(self):
        account = valid_account(name='汉' * 80, issuer='汉' * 64, account='汉' * 128, added='汉' * 32)
        self.assertEqual(R.validate_payload(payload_bytes([account])), [account])
        with self.assertRaises(R.PayloadError):
            R.validate_payload(payload_bytes([valid_account(name='汉' * 81)]))

    def test_issuer_account_derivation(self):
        def derive(name):
            return R.validate_payload(payload_bytes([{'id': 'a', 'name': name, 'secret': SECRET_20}]))[0]
        self.assertEqual((derive('ACME Co:alice')['issuer'], derive('ACME Co:alice')['account']), ('ACME Co', 'alice'))
        self.assertEqual((derive('ACME Co：alice')['issuer'], derive('ACME Co：alice')['account']), ('ACME Co', 'alice'))
        self.assertEqual((derive('bob')['issuer'], derive('bob')['account']), ('', 'bob'))
        self.assertEqual((derive('a：b:c')['issuer'], derive('a：b:c')['account']), ('a', 'b:c'))
        self.assertEqual((derive(':alice')['issuer'], derive(':alice')['account']), ('', ':alice'))   # as the extension splits it
        explicit = R.validate_payload(payload_bytes([{'id': 'a', 'name': 'x:y', 'secret': SECRET_20, 'issuer': 'I'}]))[0]
        self.assertEqual((explicit['issuer'], explicit['account']), ('I', 'y'))

    def test_name_is_trimmed_with_a_warning(self):
        # The format wants stored names without surrounding whitespace. A recovery tool trims
        # instead of refusing, and says so on stderr.
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            account = R.validate_payload(payload_bytes([{'id': 'a', 'name': '  bob \t', 'secret': SECRET_20}]))[0]
        self.assertEqual(account['name'], 'bob')
        self.assertIn('surrounding whitespace', stderr.getvalue())

    def test_whitespace_is_what_javascript_trim_removes(self):
        # U+FEFF is whitespace to JavaScript's trim(), and so to the extension; Python's strip()
        # says otherwise. The tool follows the extension.
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            account = R.validate_payload(payload_bytes([{'id': 'a', 'name': '\ufeffbob', 'secret': SECRET_20}]))[0]
        self.assertEqual(account['name'], 'bob')
        self.assertIn('surrounding whitespace', stderr.getvalue())
        written = R.normalize_account({'id': 'a', 'name': '\ufeffbob', 'secret': SECRET_20}, 1, set(),
                                      R.UsageError, for_writer=True)
        self.assertEqual(written['name'], 'bob')

    def test_control_characters_are_refused_by_the_writer_and_flagged_by_the_reader(self):
        # Line breaks, control characters and the marks that change the writing direction would
        # let an imported file pass one issuer off as another. A writer refuses them. A reader keeps
        # them and says so: a backup that holds one must still be readable.
        for field in ('name', 'issuer', 'account', 'added'):
            for bad in ('a\nb', 'a\x00b', 'a\tb', '\u202eb', 'a\u2066b', 'a\x7fb', 'a\x85b', 'a\u200bb', 'a\u061cb'):
                with self.subTest(field=field, bad=repr(bad)):
                    entry = valid_account(**{field: bad})
                    stderr = io.StringIO()
                    with contextlib.redirect_stderr(stderr):
                        kept = R.validate_payload(payload_bytes([entry]))[0]
                    self.assertEqual(kept[field], bad)
                    self.assertIn(field + ' holds a control character', stderr.getvalue())
                    with self.assertRaises(R.UsageError):
                        R.normalize_account(dict(entry, id='a1'), 1, set(), R.UsageError, for_writer=True)
        self.assertEqual(R.visible('a\x1b[31mb\u202ec'), 'a\\x1b[31mb\\u202ec')
        kept = R.validate_payload(payload_bytes([valid_account(name='\u793a\u4f8b\u670d\u52a1 alice:bob')]))[0]['name']
        self.assertEqual(kept, '\u793a\u4f8b\u670d\u52a1 alice:bob')

    def test_null_or_empty_optional_text_means_not_set(self):
        # Section 4: for issuer, account and added, null and "" are the same as an absent field.
        for field in ('issuer', 'account', 'added'):
            for value in (None, ''):
                with self.subTest(field=field, value=value):
                    account = R.validate_payload(payload_bytes([{'id': 'a', 'name': 'Svc:bob', 'secret': SECRET_20,
                                                                field: value}]))[0]
                    if field == 'added':
                        self.assertNotIn('added', account)
                    else:
                        self.assertEqual(account[field], {'issuer': 'Svc', 'account': 'bob'}[field])

    def test_whole_valued_floats_are_the_same_numbers(self):
        # JSON has one number type: 1.0 is 1, and the AAD is built from the decimal integer.
        for version, iterations in ((1.0, 1000000), (1, 1000000.0), (1e0, 1e6)):
            with self.subTest(version=version, iterations=iterations):
                obj = json.loads(spec_vault_bytes().decode('utf-8'))
                obj['version'] = version
                obj['kdf']['iterations'] = iterations
                header = R.parse_vault(json.dumps(obj).encode('utf-8'))
                self.assertEqual((header['iterations'], R.VERSION), (1000000, 1))
                self.assertIn('\n1\nPBKDF2\n', header['aad'].decode('utf-8'))
                self.assertIn('\n1000000\nAES-GCM\n', header['aad'].decode('utf-8'))
        for bad in (True, '1', 1.5):
            with self.subTest(bad=bad):
                with self.assertRaises(R.FormatError):
                    R.parse_vault(json.dumps(set_path(json.loads(spec_vault_bytes().decode('utf-8')), ('version',), bad)).encode('utf-8'))

    def test_unknown_fields_are_dropped(self):
        account = valid_account(extra='ignored', note={'a': 1})
        out = R.validate_payload(payload_bytes([account]))[0]
        self.assertNotIn('extra', out)
        self.assertNotIn('note', out)
        obj = {'accounts': [valid_account()], 'future': 1}
        self.assertEqual(R.validate_payload(json.dumps(obj).encode('utf-8')), [SPEC_ACCOUNT])

    def test_rejects_bad_secret(self):
        for secret in ('GEZDGNBVGY3TQOJQGEZD', SECRET_20.lower(), SECRET_20 + '=', 'GEZDGNBVGY3TQOJ',
                       'A' * 129, '', None, 42):
            with self.subTest(secret=secret):
                with self.assertRaises(R.PayloadError):
                    R.validate_payload(payload_bytes([valid_account(secret=secret)]))

    def test_rejects_bad_digits_and_period(self):
        # 6.0 and 30.0 are whole numbers, so they are accepted; see test_whole_valued_floats_are_the_same_numbers
        for field, values in (('digits', (5, 999, 0, -1, 11, '6', 6.5, True, None)),
                              ('period', (4, 301, 0, '30', 30.5, False, None))):
            for value in values:
                with self.subTest(field=field, value=value):
                    with self.assertRaises(R.PayloadError):
                        R.validate_payload(payload_bytes([valid_account(**{field: value})]))

    def test_rejects_bad_algorithm(self):
        for algorithm in ('SHA1', 'sha1', 'SHA-1 ', '', None, 1, 'MD5'):
            with self.subTest(algorithm=algorithm):
                with self.assertRaises(R.PayloadError):
                    R.validate_payload(payload_bytes([valid_account(algorithm=algorithm)]))

    def test_rejects_bad_id(self):
        for account_id in ('', 'has space', 'a' * 65, 'bad/char', 'bad.char', '中文', None, 42):
            with self.subTest(id=account_id):
                with self.assertRaises(R.PayloadError):
                    R.validate_payload(payload_bytes([valid_account(id=account_id)]))
        with self.assertRaises(R.PayloadError):
            R.validate_payload(payload_bytes([without(valid_account(), 'id')]))

    def test_rejects_duplicate_id(self):
        first = valid_account(id='same')
        with self.assertRaises(R.PayloadError):
            R.validate_payload(payload_bytes([first, valid_account(id='same', name='other')]))

    def test_rejects_bad_name(self):
        for name in ('', '   ', 'x' * 81, None, 42):
            with self.subTest(name=name):
                with self.assertRaises(R.PayloadError):
                    R.validate_payload(payload_bytes([valid_account(name=name)]))
        with self.assertRaises(R.PayloadError):
            R.validate_payload(payload_bytes([without(valid_account(), 'name')]))

    def test_rejects_bad_issuer_account_added(self):
        for field, limit in (('issuer', 64), ('account', 128), ('added', 32)):
            for value in ('x' * (limit + 1), 42):
                with self.subTest(field=field, value=value):
                    with self.assertRaises(R.PayloadError):
                        R.validate_payload(payload_bytes([valid_account(**{field: value})]))
            self.assertEqual(R.validate_payload(payload_bytes([valid_account(**{field: 'x' * limit})]))[0][field],
                             'x' * limit)

    def test_rejects_malformed_container(self):
        bad_payloads = [
            b'', b'null', b'[]', b'"text"', b'42', b'{}', b'{"accounts": null}', b'{"accounts": {}}',
            b'{"accounts": "x"}', b'{"accounts": [1]}', b'{"accounts": ["x"]}', b'{"accounts": [null]}',
            b'{"accounts": [{}]}', b'not json', b'\xff\xfe', b'{"accounts": [], }',
            b'{"accounts": [], "x": NaN}',
        ]
        for raw in bad_payloads:
            with self.subTest(raw=raw):
                with self.assertRaises(R.PayloadError):
                    R.validate_payload(raw)
        with self.assertRaises(R.PayloadError):
            R.validate_payload(payload_bytes([valid_account(id='id%d' % i) for i in range(1001)]))

    def test_error_messages_name_the_field_but_not_the_value(self):
        with self.assertRaises(R.PayloadError) as ctx:
            R.validate_payload(payload_bytes([valid_account(secret='GEZDGNBVGY3TQOJQGEZD')]))
        self.assertIn('secret', str(ctx.exception))
        self.assertNotIn('GEZDGNBVGY3TQOJQGEZD', str(ctx.exception))
        with self.assertRaises(R.PayloadError) as ctx:
            R.validate_payload(payload_bytes([SPEC_ACCOUNT, valid_account(id='other', name='alice' * 20)]))
        self.assertIn('2', str(ctx.exception))                    # the position of the bad entry
        self.assertIn('name', str(ctx.exception))
        self.assertNotIn('alice', str(ctx.exception))


# ---------------------------------------------------------------------------
# Vault file: section 5 ordering, exit codes, tampering
# ---------------------------------------------------------------------------

class TestVaultFile(unittest.TestCase):
    password = R.prepare_password(SPEC_PASSWORD)

    def open(self, raw, password=None):
        return R.open_vault(raw, self.password if password is None else password)

    def test_spec_61_full_vector(self):
        raw = spec_vault_bytes()
        header = R.parse_vault(raw)
        self.assertEqual(header['aad'], SPEC_AAD)
        self.assertEqual(header['salt'], SPEC_SALT)
        self.assertEqual(header['iv'], SPEC_IV)
        self.assertEqual(header['iterations'], SPEC_ITERATIONS)
        self.assertEqual(R.derive_key(self.password, SPEC_SALT, SPEC_ITERATIONS), SPEC_KEY)
        self.assertEqual(R.GCM(SPEC_KEY).encrypt(SPEC_IV, SPEC_PLAINTEXT, SPEC_AAD), SPEC_DATA)
        self.assertEqual(R.GCM(SPEC_KEY).decrypt(SPEC_IV, SPEC_DATA, SPEC_AAD), SPEC_PLAINTEXT)
        self.assertEqual(self.open(raw), [SPEC_ACCOUNT])
        # data is ciphertext || 16-byte tag
        self.assertEqual(len(SPEC_DATA), len(SPEC_PLAINTEXT) + 16)

    def test_cheap_checks_run_before_pbkdf2(self):
        good = json.loads(make_vault_bytes(SPEC_PLAINTEXT))
        cases = [
            (('kdf', 'iterations'), 1),
            (('kdf', 'iterations'), 999_999),
            (('kdf', 'iterations'), 10_000_001),
            (('kdf', 'iterations'), 10 ** 12),
            (('kdf', 'iterations'), '3100000'),
            (('kdf', 'iterations'), True),
            (('kdf', 'iterations'), None),
            (('kdf', 'salt'), b64(b'\x01' * 15)),
            (('kdf', 'salt'), b64(b'\x01' * 17)),
            (('kdf', 'salt'), 'not base64!'),
            (('kdf', 'salt'), 'AAECAwQFBgcICQoLDA0ODw'),
            (('kdf', 'salt'), 'AAECAwQFBgcICQoLDA0OD-_8='),
            (('kdf', 'salt'), 'data:;base64,AAECAwQFBgcICQoLDA0ODw=='),
            (('kdf', 'salt'), 123),
            (('kdf', 'name'), 'scrypt'),
            (('kdf', 'hash'), 'SHA-512'),
            (('cipher', 'iv'), b64(b'\x02' * 11)),
            (('cipher', 'iv'), b64(b'\x02' * 16)),
            (('cipher', 'iv'), '!!!!'),
            (('cipher', 'name'), 'AES-CBC'),
            (('format',), 'offline-authenticator-vault-2'),
            (('format',), ''),
            (('version',), 2),
            (('version',), '1'),
            (('version',), True),
            (('version',), 0),
            (('data',), b64(b'\x00' * 16)),
            (('data',), b64(b'\x00' * 1_048_577)),
            (('data',), ''),
            (('data',), b64(b'\x00' * 17).rstrip('=')),
        ]
        self.assertEqual(R.FormatError.exit_code, 2)
        for path, value in cases:
            with self.subTest(field='.'.join(path), value=value if not isinstance(value, str) else value[:24]):
                raw = json.dumps(set_path(good, path, value)).encode('utf-8')
                with mock.patch.object(R, 'derive_key', side_effect=AssertionError('PBKDF2 ran')):
                    with self.assertRaises(R.FormatError):
                        self.open(raw)
        for path in (('kdf',), ('cipher',), ('data',), ('format',), ('version',)):
            with self.subTest(missing='.'.join(path)):
                raw = json.dumps(without_path(good, path)).encode('utf-8')
                with self.assertRaises(R.FormatError):
                    self.open(raw)
        for path in (('kdf',), ('cipher',)):
            with self.subTest(not_an_object='.'.join(path)):
                raw = json.dumps(set_path(good, path, [1, 2])).encode('utf-8')
                with self.assertRaises(R.FormatError):
                    self.open(raw)

    def test_malformed_file(self):
        good = make_vault_bytes(SPEC_PLAINTEXT)
        cases = [
            b'', b'\xff\xfe\x00', b'not json', b'[]', b'null', b'42', b'"x"', b'{}',
            b'{"format": "offline-authenticator-vault"}',
            b'{"format": "offline-authenticator-vault", "version": 1, "kdf": NaN}',
            b'\xef\xbb\xbf' + good,                       # byte order mark
            good + b'garbage',
        ]
        for raw in cases:
            with self.subTest(raw=raw[:50]):
                with self.assertRaises(R.FormatError):
                    self.open(raw)

    def test_boundary_iterations_are_accepted(self):
        for iterations in (1_000_000, 10_000_000):
            with self.subTest(iterations=iterations):
                raw = make_vault_bytes(SPEC_PLAINTEXT, iterations=iterations)
                self.assertEqual(self.open(raw), [SPEC_ACCOUNT])

    def test_wrong_password(self):
        with self.assertRaises(R.DecryptError) as ctx:
            self.open(make_vault_bytes(SPEC_PLAINTEXT), password=b'wrong password')
        self.assertEqual(str(ctx.exception), 'Wrong password, or the file is damaged')
        self.assertEqual(R.DecryptError.exit_code, 3)

    def test_ciphertext_or_tag_tampered(self):
        for pos in (0, 15, 16, len(SPEC_DATA) - 17, len(SPEC_DATA) - 16, len(SPEC_DATA) - 1):
            with self.subTest(pos=pos):
                raw = make_vault_bytes(SPEC_PLAINTEXT)
                raw = json.dumps(set_path(json.loads(raw), ('data',), b64(flip(SPEC_DATA, pos)))).encode('utf-8')
                with self.assertRaises(R.DecryptError):
                    self.open(raw)

    def test_header_tampered_inside_valid_range(self):
        cases = [
            ('iterations', lambda v: v['kdf'].__setitem__('iterations', 1_000_001)),
            ('salt', lambda v: v['kdf'].__setitem__('salt', b64(flip(SPEC_SALT, 0)))),
            ('iv', lambda v: v['cipher'].__setitem__('iv', b64(flip(SPEC_IV, 0)))),
        ]
        for label, mutate in cases:
            with self.subTest(header=label):
                vault = json.loads(make_vault_bytes(SPEC_PLAINTEXT))
                mutate(vault)
                with self.assertRaises(R.DecryptError):
                    self.open(json.dumps(vault).encode('utf-8'))

    def test_unknown_envelope_fields_ignored(self):
        vault = json.loads(make_vault_bytes(SPEC_PLAINTEXT))
        vault['note'] = 'hello'
        vault['kdf']['extra'] = 1
        self.assertEqual(self.open(json.dumps(vault).encode('utf-8')), [SPEC_ACCOUNT])

    def test_invalid_payload_exit_4(self):
        self.assertEqual(R.PayloadError.exit_code, 4)
        cases = [
            ('secret not canonical', [valid_account(secret='GEZDGNBVGY3TQOJQGEZD')]),
            ('digits 999', [valid_account(digits=999)]),
            ('digits 5', [valid_account(digits=5)]),
            ('period 0', [valid_account(period=0)]),
            ('algorithm unknown', [valid_account(algorithm='SHA1')]),
            ('id duplicate', [valid_account(id='dup'), valid_account(id='dup', name='other')]),
            ('id missing', [without(valid_account(), 'id')]),
            ('name missing', [without(valid_account(), 'name')]),
            ('entry not an object', [42]),
            ('accounts missing', None),
            ('plaintext not json', b'\x00\x01\x02'),
        ]
        for label, accounts in cases:
            with self.subTest(case=label):
                if accounts is None:
                    plaintext = b'{"nope": []}'
                elif isinstance(accounts, bytes):
                    plaintext = accounts
                else:
                    plaintext = payload_bytes(accounts)
                with self.assertRaises(R.PayloadError):
                    self.open(make_vault_bytes(plaintext))

    def test_invalid_payload_message_does_not_leak(self):
        bad = valid_account(secret='GEZDGNBVGY3TQOJQGEZD', name='alice-secret-name')
        with self.assertRaises(R.PayloadError) as ctx:
            self.open(make_vault_bytes(payload_bytes([bad])))
        message = str(ctx.exception)
        self.assertIn('secret', message)
        self.assertNotIn('GEZDGNBVGY3TQOJQGEZD', message)
        self.assertNotIn('alice', message)

    def test_non_multiple_of_eight_secret_is_accepted(self):
        accounts = [valid_account(id='a20', secret=SECRET_12)]
        out = self.open(make_vault_bytes(payload_bytes(accounts)))
        self.assertEqual(out[0]['secret'], SECRET_12)
        self.assertEqual(len(R.base32_decode(out[0]['secret'])), 12)
        # The same key bytes with the unused bits set are a corrupted file.
        bad = make_vault_bytes(payload_bytes([valid_account(id='a20', secret='GEZDGNBVGY3TQOJQGEZD')]))
        with self.assertRaises(R.PayloadError):
            self.open(bad)

    def test_build_vault_round_trip(self):
        text = R.build_vault(EXAMPLE_ACCOUNTS, self.password, SPEC_ITERATIONS, salt=SPEC_SALT, iv=SPEC_IV)
        self.assertEqual(self.open(text.encode('utf-8')), EXAMPLE_ACCOUNTS)
        vault = json.loads(text)
        self.assertEqual(list(vault), ['format', 'version', 'kdf', 'cipher', 'data'])
        self.assertEqual(vault['format'], R.FORMAT_NAME)
        self.assertEqual(vault['version'], 1)
        self.assertEqual(vault['kdf'], {'name': 'PBKDF2', 'hash': 'SHA-256', 'salt': SPEC_SALT_B64,
                                        'iterations': SPEC_ITERATIONS})
        self.assertEqual(vault['cipher'], {'name': 'AES-GCM', 'iv': SPEC_IV_B64})
        self.assertEqual(R.parse_vault(text.encode('utf-8'))['aad'], SPEC_AAD)
        self.assertEqual(R.parse_vault(text.encode('utf-8'))['data'], R.GCM(SPEC_KEY).encrypt(
            SPEC_IV, payload_bytes(EXAMPLE_ACCOUNTS), SPEC_AAD))

    def test_build_vault_uses_fresh_random_salt_and_iv(self):
        a = json.loads(R.build_vault(EXAMPLE_ACCOUNTS, self.password, SPEC_ITERATIONS))
        b = json.loads(R.build_vault(EXAMPLE_ACCOUNTS, self.password, SPEC_ITERATIONS))
        self.assertEqual((len(base64.b64decode(a['kdf']['salt'])), len(base64.b64decode(a['cipher']['iv']))), (16, 12))
        self.assertNotEqual(a['kdf']['salt'], b['kdf']['salt'])
        self.assertNotEqual(a['cipher']['iv'], b['cipher']['iv'])
        self.assertNotEqual(a['data'], b['data'])
        self.assertEqual(R.DEFAULT_ITERATIONS, 3_100_000)
        self.assertEqual(self.open(R.build_vault(EXAMPLE_ACCOUNTS, self.password, SPEC_ITERATIONS).encode('utf-8')),
                         EXAMPLE_ACCOUNTS)

    def test_build_vault_validates_iterations_and_accounts(self):
        for iterations in (999_999, 10_000_001, 0):
            with self.subTest(iterations=iterations):
                with self.assertRaises(R.UsageError):
                    R.build_vault(EXAMPLE_ACCOUNTS, self.password, iterations)
        with self.assertRaises(R.UsageError):
            R.build_vault([valid_account(id='x')] * 1001, self.password, SPEC_ITERATIONS)


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

class TestCLI(unittest.TestCase):
    """Runs ``recover.py`` in a subprocess and checks the command-line contract."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='recover-test-')
        cls.vault = os.path.join(cls.tmp, 'vault.json')
        cls.accounts_json = os.path.join(cls.tmp, 'accounts.json')
        with open(cls.accounts_json, 'w', encoding='utf-8') as f:
            json.dump(EXAMPLE_ACCOUNTS, f, ensure_ascii=False)
        code, out, err = run_cli('create', cls.vault, '--accounts', cls.accounts_json,
                                 '--password-stdin', '--iterations', '1000000',
                                 stdin=TEST_PASSWORD + '\n')
        if code != 0:
            raise AssertionError('create failed: %s %s' % (out, err))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def path(self, name):
        return os.path.join(self.tmp, name)

    def show(self, *args, password=TEST_PASSWORD, vault=None):
        return run_cli('show', vault or self.vault, '--password-stdin', *args, stdin=password + '\n')

    def create(self, accounts, name='created.json', password=TEST_PASSWORD, iterations=None,
               *extra, raw=None):
        """Run ``create`` on a fresh accounts file; return ((code, out, err), output_path)."""
        accounts_path = self.path(name + '.accounts.json')
        with open(accounts_path, 'wb') as f:
            f.write(raw if raw is not None else json.dumps(accounts, ensure_ascii=False).encode('utf-8'))
        out_path = self.path(name)
        iterations_args = () if iterations is None else ('--iterations', str(iterations))
        result = run_cli('create', out_path, '--accounts', accounts_path, '--password-stdin',
                         *iterations_args, *extra, stdin=password + '\n')
        return result, out_path

    # -- show -----------------------------------------------------------------

    def test_create_then_show_json_round_trip(self):
        code, out, err = self.show('--json')
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), EXAMPLE_ACCOUNTS)

    def test_show_default_lists_names_without_secrets(self):
        code, out, err = self.show()
        self.assertEqual(code, 0, err)
        self.assertIn('3 accounts', out)
        self.assertIn('ACME Co: alice@example.com', out)
        self.assertIn('示例公司: bob', out)
        self.assertIn('nohost', out)
        self.assertNotIn('GEZDGNBVGY3TQOJQ', out)
        self.assertNotIn('JBSWY3DPEHPK3PXP', out)
        self.assertNotIn(TEST_PASSWORD, out + err)
        self.assertNotIn('code ', out)
        self.assertNotIn('Warning', err)

    def test_show_codes(self):
        code, out, err = self.show('--codes')
        self.assertEqual(code, 0, err)
        now = time.time()
        for account in EXAMPLE_ACCOUNTS:
            label = '%s: %s' % (account['issuer'], account['account']) if account['issuer'] else account['account']
            line = next(l for l in out.splitlines() if label in l)
            shown = re.search(r'code (\d+)', line).group(1)
            acceptable = {totp_reference(account['secret'], account['algorithm'], account['digits'],
                                         account['period'], t) for t in (now - 1, now, now + 1)}
            self.assertIn(shown, acceptable, label)
        self.assertNotIn('GEZDGNBVGY3TQOJQ', out)

    def test_show_secrets_prints_warning_on_stderr(self):
        code, out, err = self.show('--secrets')
        self.assertEqual(code, 0, err)
        self.assertEqual(len(err.strip().splitlines()), 1)
        self.assertIn('Warning', err)
        self.assertIn('seed ' + SECRET_20, out)
        self.assertIn('seed ' + SECRET_12, out)
        self.assertNotIn(TEST_PASSWORD, out + err)

    def test_show_json_includes_secrets_and_warns_on_stderr(self):
        code, out, err = self.show('--json')
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), EXAMPLE_ACCOUNTS)
        self.assertIn('Warning', err)
        self.assertEqual(json.loads(out)[2]['secret'], SECRET_12)

    def test_show_spec_61_vector_file(self):
        vault = self.path('spec61.json')
        with open(vault, 'wb') as f:
            f.write(spec_vault_bytes())
        code, out, err = run_cli('show', vault, '--password-stdin', '--json', stdin=SPEC_PASSWORD + '\n')
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), [SPEC_ACCOUNT])

    def test_password_stdin_strips_line_ending_only(self):
        password = 'pw with  spaces\tand\ttabs'
        (code, out, err), created = self.create(EXAMPLE_ACCOUNTS, name='spaces.json', password=password,
                                                iterations=1000000)
        self.assertEqual(code, 0, err)
        for line_ending in ('\n', '\r\n'):
            code, out, err = run_cli('show', created, '--password-stdin', stdin=password + line_ending)
            self.assertEqual(code, 0, err)
            self.assertIn('3 accounts', out)

    def test_create_does_not_replace_an_existing_file_unless_forced(self):
        (code, out, err), created = self.create(EXAMPLE_ACCOUNTS, name='keep.json', iterations=1000000)
        self.assertEqual(code, 0, err)
        with open(created, 'rb') as f:
            before = f.read()
        (code, out, err), _ = self.create(EXAMPLE_ACCOUNTS[:1], name='keep.json', iterations=1000000)
        self.assertEqual(code, 2, out + err)
        self.assertIn('exists already', err)
        self.assertIn('--force', err)
        with open(created, 'rb') as f:
            self.assertEqual(f.read(), before)
        self.assertFalse([name for name in os.listdir(self.tmp) if '.tmp.' in name])
        (code, out, err), _ = self.create(EXAMPLE_ACCOUNTS[:1], 'keep.json', TEST_PASSWORD, 1000000, '--force')
        self.assertEqual(code, 0, err)
        code, out, err = self.show(vault=created)
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r'(?m)^1 account\r?$')

    def test_create_refuses_a_short_master_password(self):
        (code, out, err), _ = self.create(EXAMPLE_ACCOUNTS, 'short.json', 'short', 1000000)
        self.assertEqual(code, 2, out + err)
        self.assertIn('at least 8 characters', err)
        # Reading takes any password: a short one is simply wrong, which is exit 3.
        code, out, err = run_cli('show', self.vault, '--password-stdin', stdin='x\n')
        self.assertEqual(code, 3, err)

    def test_show_refuses_a_file_that_is_too_large(self):
        big = self.path('big.json')
        with open(big, 'wb') as f:
            f.write(b' ' * (R.MAX_INPUT_BYTES + 1))
        code, out, err = run_cli('show', big, '--password-stdin', stdin='x\n')
        self.assertEqual(code, 2, err)
        self.assertIn('larger than', err)

    def test_deeply_nested_json_is_refused_not_a_crash(self):
        deep = self.path('deep.json')
        with open(deep, 'w', encoding='utf-8') as f:
            f.write('[' * 100000 + ']' * 100000)
        code, out, err = run_cli('show', deep, '--password-stdin', stdin='x\n')
        self.assertEqual(code, 2, out + err)
        self.assertNotIn('internal error', err)

    def test_show_reads_a_file_whose_name_holds_a_control_character(self):
        # A file written before the rule existed must still open: warned about, and escaped on screen.
        raw = dict(valid_account(), name='Svc\x1b[31mEvil:alice', issuer=None, account=None)   # shown by its name
        vault = self.path('legacy.json')
        with open(vault, 'w', encoding='utf-8') as f:
            f.write(R.build_vault([raw], R.prepare_password(TEST_PASSWORD), 1000000))
        code, out, err = run_cli('show', vault, '--password-stdin', stdin=TEST_PASSWORD + '\n')
        self.assertEqual(code, 0, err)
        self.assertIn('Warning: Account 1: name holds a control character', err)
        self.assertIn('Svc\\x1b[31mEvil: alice', out)
        self.assertNotIn('\x1b', out)

    def test_create_refuses_a_broken_character_and_an_unsettled_mark(self):
        accounts = self.path('broken.accounts.json')
        with open(accounts, 'w', encoding='utf-8') as f:
            f.write(json.dumps([dict(valid_account(), name='a\ud800b')]))
        code, out, err = run_cli('create', self.path('broken.json'), '--accounts', accounts, '--password-stdin',
                                 '--iterations', '1000000', stdin=TEST_PASSWORD + '\n')
        self.assertEqual(code, 2, out + err)
        self.assertIn('broken character', err)
        with open(accounts, 'w', encoding='utf-8') as f:
            f.write(json.dumps(EXAMPLE_ACCOUNTS))
        code, out, err = run_cli('create', self.path('marks.json'), '--accounts', accounts, '--password-stdin',
                                 '--iterations', '1000000', stdin=TEST_PASSWORD + ' \U00001ac0\n')
        self.assertEqual(code, 2, out + err)
        self.assertIn('still being filled in', err)

    def test_create_checks_the_output_file_before_asking_for_a_password(self):
        (code, out, err), created = self.create(EXAMPLE_ACCOUNTS, 'taken.json', TEST_PASSWORD, 1000000)
        self.assertEqual(code, 0, err)
        code, out, err = run_cli('create', created, '--accounts', self.accounts_json, '--password-stdin', stdin='')
        self.assertEqual(code, 2, out + err)
        self.assertIn('exists already', err)   # and not: no password on standard input

    def test_create_into_a_missing_directory_is_a_usage_error(self):
        out_path = self.path('no/such/dir/new.json')
        code, out, err = run_cli('create', out_path, '--accounts', self.accounts_json, '--password-stdin',
                                 '--iterations', '1000000', stdin=TEST_PASSWORD + '\n')
        self.assertEqual(code, 2, out + err)
        self.assertIn('Cannot write', err)
        self.assertNotIn('internal error', err)

    def test_output_file_is_private_and_leaves_no_temporary_file(self):
        (code, out, err), created = self.create(EXAMPLE_ACCOUNTS, 'private.json', TEST_PASSWORD, 1000000)
        self.assertEqual(code, 0, err)
        if os.name == 'posix':
            self.assertEqual(stat.S_IMODE(os.stat(created).st_mode), 0o600)
        self.assertFalse([name for name in os.listdir(self.tmp) if '.tmp.' in name])

    # -- exit codes -----------------------------------------------------------

    def test_show_exit_codes(self):
        good = read_json(self.vault)
        good['kdf']['iterations'] = 1_000_000
        target = self.path('target.json')

        def run_modified(modify, password=TEST_PASSWORD):
            vault = json.loads(json.dumps(good))
            modify(vault)
            with open(target, 'w', encoding='utf-8') as f:
                json.dump(vault, f)
            return self.show(vault=target, password=password)

        cases = [
            ('wrong password', lambda v: None, 'wrong password', 3),
            ('ciphertext byte flipped', lambda v: v.__setitem__(
                'data', b64(flip(base64.b64decode(v['data']), 0))), TEST_PASSWORD, 3),
            ('tag byte flipped', lambda v: v.__setitem__(
                'data', b64(flip(base64.b64decode(v['data']), -1))), TEST_PASSWORD, 3),
            ('header: iterations changed', lambda v: v['kdf'].__setitem__('iterations', 1_000_001), TEST_PASSWORD, 3),
            ('header: salt changed', lambda v: v['kdf'].__setitem__(
                'salt', b64(flip(base64.b64decode(v['kdf']['salt']), 0))), TEST_PASSWORD, 3),
            ('header: iv changed', lambda v: v['cipher'].__setitem__(
                'iv', b64(flip(base64.b64decode(v['cipher']['iv']), 0))), TEST_PASSWORD, 3),
            ('iterations 1', lambda v: v['kdf'].__setitem__('iterations', 1), TEST_PASSWORD, 2),
            ('iterations 10^12', lambda v: v['kdf'].__setitem__('iterations', 10 ** 12), TEST_PASSWORD, 2),
            ('iterations as string', lambda v: v['kdf'].__setitem__('iterations', '1000000'), TEST_PASSWORD, 2),
            ('salt wrong length', lambda v: v['kdf'].__setitem__('salt', b64(b'\x01' * 15)), TEST_PASSWORD, 2),
            ('iv wrong length', lambda v: v['cipher'].__setitem__('iv', b64(b'\x02' * 16)), TEST_PASSWORD, 2),
            ('unknown format', lambda v: v.__setitem__('format', 'something-else'), TEST_PASSWORD, 2),
            ('unknown version', lambda v: v.__setitem__('version', 2), TEST_PASSWORD, 2),
            ('version as string', lambda v: v.__setitem__('version', '1'), TEST_PASSWORD, 2),
            ('unknown kdf', lambda v: v['kdf'].__setitem__('name', 'scrypt'), TEST_PASSWORD, 2),
            ('non-canonical base64', lambda v: v.__setitem__(
                'data', base64.b64decode(v['data']).hex()), TEST_PASSWORD, 2),
        ]
        for label, modify, password, expected in cases:
            with self.subTest(case=label):
                code, out, err = run_modified(modify, password)
                self.assertEqual(code, expected, err)
                self.assertEqual(out, '')
                self.assertNotIn(TEST_PASSWORD, err)
                self.assertNotIn(password, err)
                if expected == 3:
                    # Exit 3 says "wrong password or corrupted file" and nothing more specific.
                    self.assertEqual(err.strip(), 'recover.py: Wrong password, or the file is damaged')

    def test_show_usage_errors_exit_2(self):
        code, out, err = run_cli('show', self.path('does-not-exist.json'), '--password-stdin', stdin='x\n')
        self.assertEqual(code, 2, err)
        self.assertEqual(out, '')
        code, out, err = run_cli('show', self.vault, '--password-stdin', stdin='')
        self.assertEqual(code, 2, err)
        self.assertIn('password', err)
        code, out, err = run_cli('show', self.vault, '--bogus-flag', '--password-stdin', stdin='x\n')
        self.assertEqual(code, 2, err)
        code, out, err = run_cli()
        self.assertEqual(code, 2, err)
        code, out, err = run_cli('nonsense')
        self.assertEqual(code, 2, err)
        code, out, err = run_cli('show', self.accounts_json, '--password-stdin', stdin='x\n')
        self.assertEqual(code, 2, err)        # a JSON array, not a vault

    def test_invalid_payload_exit_4(self):
        target = self.path('bad-payload.json')
        cases = [
            ('secret not canonical', [valid_account(secret='GEZDGNBVGY3TQOJQGEZD', name='alice-one')]),
            ('digits 999', [valid_account(digits=999, name='alice-two')]),
            ('period 0', [valid_account(period=0, name='alice-three')]),
            ('duplicate id', [valid_account(name='alice-four'), valid_account(name='alice-five')]),
        ]
        for label, accounts in cases:
            with self.subTest(case=label):
                with open(target, 'wb') as f:
                    f.write(make_vault_bytes(payload_bytes(accounts), password=TEST_PASSWORD))
                code, out, err = self.show(vault=target)
                self.assertEqual(code, 4, err)
                self.assertEqual(out, '')
                self.assertNotIn(TEST_PASSWORD, err)
                for account in accounts:
                    self.assertNotIn(account['name'], err)
                    self.assertNotIn(account['secret'], err)

    # -- create ---------------------------------------------------------------

    def test_create_default_iterations(self):
        (code, out, err), created = self.create(EXAMPLE_ACCOUNTS, name='default.json')
        self.assertEqual(code, 0, err)
        self.assertEqual(read_json(created)['kdf']['iterations'], 3_100_000)
        self.assertNotIn(TEST_PASSWORD, out + err)
        self.assertNotIn(SECRET_20, out + err)

    def test_create_generates_ids_normalizes_and_fills_defaults(self):
        accounts = [
            {'name': '  ACME Co:alice@example.com  ', 'secret': 'gezd gnbv gy3t tqoj qgez dgnb vgy3 tqoj q'},
            {'name': 'nohost', 'secret': 'GEZDGNBVGY3TQOJQGEZD', 'digits': 8, 'period': 60},
            {'id': 'fixed', 'name': 'bob', 'secret': SECRET_20, 'issuer': 'I', 'account': 'a',
             'algorithm': 'SHA-512', 'added': 'today'},
        ]
        (code, out, err), created = self.create(accounts, name='normalized.json', iterations=1000000)
        self.assertEqual(code, 0, err)
        code, out, err = run_cli('show', created, '--password-stdin', '--json', stdin=TEST_PASSWORD + '\n')
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        # The first input is 33 characters whose last one carries no data bit: it disappears.
        self.assertEqual([a['secret'] for a in result],
                         ['GEZDGNBVGY3TTQOJQGEZDGNBVGY3TQOJ', 'GEZDGNBVGY3TQOJQGEZA', SECRET_20])
        self.assertEqual(result[0]['name'], 'ACME Co:alice@example.com')
        self.assertEqual((result[0]['issuer'], result[0]['account']), ('ACME Co', 'alice@example.com'))
        self.assertEqual((result[0]['algorithm'], result[0]['digits'], result[0]['period']), ('SHA-1', 6, 30))
        self.assertEqual((result[1]['issuer'], result[1]['account'], result[1]['digits'], result[1]['period']),
                         ('', 'nohost', 8, 60))
        self.assertEqual(result[2], {'id': 'fixed', 'name': 'bob', 'secret': SECRET_20, 'issuer': 'I',
                                     'account': 'a', 'algorithm': 'SHA-512', 'digits': 6, 'period': 30,
                                     'added': 'today'})
        for account in result[:2]:
            self.assertRegex(account['id'], r'^[0-9a-f]{8}$')
        self.assertNotEqual(result[0]['id'], result[1]['id'])

    def test_create_accepts_object_with_accounts_array_and_fresh_randomness(self):
        raw = json.dumps({'accounts': EXAMPLE_ACCOUNTS}).encode('utf-8')
        (code, out, err), first = self.create(None, name='object.json', iterations=1000000, raw=raw)
        self.assertEqual(code, 0, err)
        (code, out, err), second = self.create(None, name='object2.json', iterations=1000000, raw=raw)
        self.assertEqual(code, 0, err)
        a = read_json(first)
        b = read_json(second)
        self.assertNotEqual((a['kdf']['salt'], a['cipher']['iv']), (b['kdf']['salt'], b['cipher']['iv']))
        code, out, err = run_cli('show', first, '--password-stdin', '--json', stdin=TEST_PASSWORD + '\n')
        self.assertEqual(json.loads(out), EXAMPLE_ACCOUNTS)

    def test_create_rejects_invalid_input_without_writing(self):
        cases = [
            ('secret not base32', [{'name': 'a', 'secret': 'not a secret!'}]),
            ('secret too short', [{'name': 'a', 'secret': 'GEZDGNBVGY3TQOJ'}]),
            ('digits 999', [{'name': 'a', 'secret': SECRET_20, 'digits': 999}]),
            ('period 0', [{'name': 'a', 'secret': SECRET_20, 'period': 0}]),
            ('algorithm unknown', [{'name': 'a', 'secret': SECRET_20, 'algorithm': 'MD5'}]),
            ('duplicate id', [{'id': 'x', 'name': 'a', 'secret': SECRET_20},
                              {'id': 'x', 'name': 'b', 'secret': SECRET_20}]),
            ('bad id', [{'id': 'bad id', 'name': 'a', 'secret': SECRET_20}]),
            ('name missing', [{'secret': SECRET_20}]),
            ('name too long', [{'name': 'n' * 81, 'secret': SECRET_20}]),
            ('issuer too long', [{'name': 'a', 'secret': SECRET_20, 'issuer': 'i' * 65}]),
            ('entry not an object', [42]),
            ('object without accounts', None),
            ('not json', b'{nope'),
            ('empty file', b''),
        ]
        for label, accounts in cases:
            with self.subTest(case=label):
                raw = None
                if accounts is None:
                    raw = b'{"nope": []}'
                elif isinstance(accounts, bytes):
                    raw = accounts
                (code, out, err), created = self.create(accounts, name='rejected.json', iterations=1000000,
                                                        raw=raw)
                self.assertEqual(code, 2, err)
                self.assertFalse(os.path.exists(created))
        too_many = [{'id': 'id%d' % i, 'name': 'n', 'secret': SECRET_20} for i in range(1001)]
        (code, out, err), created = self.create(too_many, name='rejected.json', iterations=1000000)
        self.assertEqual(code, 2, err)
        self.assertFalse(os.path.exists(created))

    def test_create_rejects_bad_iterations_and_empty_password(self):
        for iterations in ('999999', '10000001', '0', '-1', 'abc'):
            with self.subTest(iterations=iterations):
                (code, out, err), created = self.create(EXAMPLE_ACCOUNTS, name='iters.json',
                                                        iterations=iterations)
                self.assertEqual(code, 2, err)
                self.assertFalse(os.path.exists(created))
        (code, out, err), created = self.create(EXAMPLE_ACCOUNTS, name='empty.json', password='',
                                                iterations=1000000)
        self.assertEqual(code, 2, err)
        self.assertFalse(os.path.exists(created))
        self.assertNotIn(TEST_PASSWORD, err)


if __name__ == '__main__':
    unittest.main()

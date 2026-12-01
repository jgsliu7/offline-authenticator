# Vault file format, version 1

Status: stable. Implemented by `extension/vault.js`, verified against `tools/recover.py` and the
test vectors in this document.

A **vault file** is what the extension stores in `chrome.storage.local` and what it writes when the
user exports a backup. It contains every account, encrypted with a password the user chooses (the
master password). Nothing in the file is plaintext: account names and secrets are all inside `data`.

The goals of this document are precise enough that an independent implementation can read and write
the format. If you change the format, change this document and the test vectors in the same commit.

## 1. Envelope

A vault is a UTF-8 JSON object:

```json
{
  "format": "offline-authenticator-vault",
  "version": 1,
  "kdf": { "name": "PBKDF2", "hash": "SHA-256", "salt": "<base64>", "iterations": 3100000 },
  "cipher": { "name": "AES-GCM", "iv": "<base64>" },
  "data": "<base64>"
}
```

| Field | Meaning |
| --- | --- |
| `format` | Always `offline-authenticator-vault`. Distinguishes this format from anything else. |
| `version` | `1`. Bumped only for changes that old readers must refuse. |
| `kdf.salt` | 16 random bytes, base64-encoded. One per vault. Fresh salt for every new vault. |
| `kdf.iterations` | PBKDF2 iteration count. An integer from 1,000,000 to 10,000,000 inclusive. 3,100,000 is what the extension writes. |
| `cipher.iv` | 12 random bytes, base64-encoded. **Fresh for every encryption.** Never reuse an IV with the same key. |
| `data` | base64 of `ciphertext || tag`, where `tag` is the 16-byte GCM authentication tag. |

Base64 is the standard alphabet (`A-Z a-z 0-9 + /`) with `=` padding, as in RFC 4648 section 4.
Readers accept it only in canonical form: no whitespace, no line breaks, no URL-safe alphabet, no data-URL prefix.

Numbers are judged by value. `version` and `kdf.iterations` must be JSON numbers whose value is a whole
number: `1`, `1.0` and `1e0` are the same number and are all accepted, while the strings `"1"` and
`"1000000"`, `true`, and fractions are not. Files written by the extension always use plain integers.

Unknown fields anywhere in the envelope or the payload are ignored. They are not covered by the
integrity check, so a reader must never act on them.

## 2. Key derivation

The AES key is 32 bytes derived from a secret: the master password, or, for a vault without one,
the random secret the extension keeps beside it (in `chrome.storage.local` under `device`, as
base64; the file is the same either way):

- Normalize the password to Unicode **NFC**, then encode it as UTF-8.
- `key = PBKDF2-HMAC-SHA256(password, salt, iterations, dkLen = 32)`.

`salt` is the decoded value of `kdf.salt` and `iterations` is `kdf.iterations`.

NFC is defined by the Unicode version the software was built with, and the versions do not all
agree on characters added in recent years. For every character assigned up to Unicode 15.1 the
result is the same everywhere. The extension therefore refuses a master password that holds a
character from the block that is still being filled in with combining marks (U+1AB0 to U+1AFF),
and the recovery tool does the same when it creates a file: such a password could open the vault
in one piece of software and not in another.

## 3. Encryption

- Cipher: AES-256-GCM (NIST SP 800-38D), 128-bit tag, no padding, IV length 96 bits.
- IV: the decoded value of `cipher.iv`.
- Additional authenticated data (AAD): the UTF-8 bytes of the following eight values, in this order,
  each the value after JSON decoding in its canonical form (the Base64 strings as stored, the numbers
  as decimal integers without fraction or exponent), joined by a single line feed (U+000A) and with
  **no trailing line feed**:

  ```
  format
  version
  kdf.name
  kdf.hash
  kdf.salt
  kdf.iterations
  cipher.name
  cipher.iv
  ```

  Because the header is authenticated, changing any of these fields, even by one character, makes
  decryption fail.

- Plaintext: the payload of section 4, serialized as compact UTF-8 JSON.
- `data` is `ciphertext || tag`.

## 4. Payload

The plaintext is a JSON object with one required field:

```json
{
  "accounts": [
    {
      "id": "4f2a9c1e",
      "name": "ACME Co:alice@example.com",
      "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
      "issuer": "ACME Co",
      "account": "alice@example.com",
      "algorithm": "SHA-1",
      "digits": 6,
      "period": 30,
      "added": "2026-12-01 10:00:00"
    }
  ]
}
```

`accounts` is an array with at most 1000 entries. Each entry:

| Field | Required | Rules | Default |
| --- | --- | --- | --- |
| `id` | yes | String of 1 to 64 characters from `A-Z a-z 0-9 - _`. Unique inside the payload. | — |
| `name` | yes | String of 1 to 80 characters, without leading or trailing whitespace. Shown to the user. Conventionally `Issuer:account`. | — |
| `secret` | yes | The TOTP shared secret, see below. | — |
| `issuer` | no | String of up to 64 characters. Shown as the grey label above the account. | derived from `name` |
| `account` | no | String of up to 128 characters. Shown in bold. | derived from `name` |
| `algorithm` | no | One of `SHA-1`, `SHA-256`, `SHA-512`. | `SHA-1` |
| `digits` | no | Integer from 6 to 10. | `6` |
| `period` | no | Integer from 5 to 300, in seconds. | `30` |
| `added` | no | Free text of up to 32 characters, usually the date the account was added. | — |

`issuer`, `account` and `added` are the optional text fields: for them, `null` and `""` mean the same
as an absent field. For `id`, `name` and `secret`, `null` is invalid.

When `issuer` and `account` are not set, the reader splits `name` at the first colon (ASCII `:` or
full-width `：`): the part before it is the issuer, the part after it is the account. A `name`
without a colon, or with one at its very start, is shown with an empty issuer and the whole
`name` as the account.

A writer trims a name before storing it. A reader rejects a stored name with surrounding whitespace
as a corrupted file. A recovery tool may trim it instead, but must say so. Whitespace here is what
JavaScript's `String.prototype.trim()` removes (the set of its `\s`, which includes U+FEFF); the two
implementations in this repository trim exactly that set.

None of the text fields (`name`, `issuer`, `account`, `added`) may contain a control character
(U+0000 to U+001F, U+007F to U+009F, U+061C), a zero-width character (U+200B to U+200F, U+2060 to
U+2065) or a mark that changes the writing direction (U+202A to U+202E, U+2066 to U+2069). A writer refuses such text. The extension rejects a file that holds it as corrupted: there is no
reason for a name to contain these, and an imported file could use one to pass an issuer off as
another. A recovery tool may read the file instead, but must say so, and show the characters
escaped.

### The secret

- Base32 as in RFC 4648 section 6, upper-case letters `A-Z` and digits `2-7`, **without padding**.
- 16 to 128 characters. These limits apply to the canonical form defined next.
- Canonical: decoding it and encoding the bytes again gives back the identical string. Which lengths
  allow that follows from the arithmetic. Five bits per character against eight per byte leave no
  room for a last character that carries no data, so a length that leaves a remainder of 1, 3 or 6
  when divided by 8 (17, 19, 22, 25, 27, 30, … characters) can never be canonical. Every other length
  can be, provided the unused bits of its last character are zero. Secrets of 20 or 26 characters are
  common and perfectly valid.
- A writer produces canonical secrets: decode whatever the user pasted, which drops a last character
  that carries no data as well as leftover bits shorter than five, then encode again. Before decoding
  it removes whitespace (the set defined in section 4), `=` and `-`, and the letters `a` to `z` are
  accepted as their upper-case forms. Nothing else is folded to upper case. The limits of 16 to 128 characters apply to the result, so a 129-character input whose
  last character carries no data is a 128-character secret.
- A reader rejects a non-canonical secret as a corrupted file. A recovery tool may show it but must
  warn.

## 5. Validation: what a reader must reject

Check all of the following **before** doing any expensive work, so that a hostile file cannot freeze
the reader:

1. The text is valid UTF-8 and parses to a JSON object.
2. `format` is `offline-authenticator-vault` and `version` is `1`. Anything else is an unsupported
   format or version, which is a different error from a wrong password.
3. `kdf.name` is `PBKDF2` and `kdf.hash` is `SHA-256`.
4. `kdf.salt` is canonical base64 decoding to exactly 16 bytes.
5. `kdf.iterations` is a whole number (see section 1) from 1,000,000 to 10,000,000.
6. `cipher.name` is `AES-GCM` and `cipher.iv` is canonical base64 decoding to exactly 12 bytes.
7. `data` is canonical base64 decoding to between 17 and 1,048,576 bytes.

Both implementations in this repository also refuse to read more than 4 MiB of a file at all.

Then derive the key and decrypt. A failed authentication check is reported as "wrong password or
corrupted file"; the reader does not try to tell those apart and does not reveal anything about the
payload. After decryption the payload must validate against section 4; otherwise the file is reported
as corrupted.

Decryption output must never be logged, and error messages must never contain the password, the key,
or any part of the payload.

## 6. Test vectors

These use the smallest iteration count the format accepts, so that tests run quickly. The envelope of
6.1 is a valid vault file whose password is printed here, so never store anything real in it.

### 6.1 ASCII password

- Password: `correct horse battery staple`
- Salt: hex `000102030405060708090a0b0c0d0e0f` (base64 `AAECAwQFBgcICQoLDA0ODw==`)
- IV: hex `101112131415161718191a1b` (base64 `EBESExQVFhcYGRob`)
- Iterations: `1000000`
- Key (32 bytes, hex): `203fa71df7621c4855d3087a8187165d6d47525d148bb6462b87ced1ca4ed4b2`
- AAD (line feeds shown as real line breaks):

  ```
  offline-authenticator-vault
  1
  PBKDF2
  SHA-256
  AAECAwQFBgcICQoLDA0ODw==
  1000000
  AES-GCM
  EBESExQVFhcYGRob
  ```

- Plaintext, exactly this string:

  ```
  {"accounts":[{"id":"4f2a9c1e","name":"ACME Co:alice@example.com","secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","issuer":"ACME Co","account":"alice@example.com","algorithm":"SHA-1","digits":6,"period":30,"added":"2026-12-01 10:00:00"}]}
  ```

- `data` (base64 of ciphertext followed by the 16-byte tag):

  ```
  UTwZO7Ec9LEcH2iSsc9O1AF2X4g6K/75g7r9zXUR9KqcyToRdwM0v1WFRV1dMqiI9Kt0Wx210vONGUpPugXEIQjfs4qa9HxWKhGIqn1yc9V1l7kkIuhrFk1IUqydzm5IaK3GJfpm5ICp0ieAUgcpqDbCHEmrKCazwGVQjpVMvwe8EMjdXj7H8i4rjHMzpQbSI134CQzPG0c3LpBcIrtNuztvO5P5iDKCixW9qETLI7kTKkzNpZo5GGI8pDuuR5brr7V9TDqIsnYbVg3jNooUQg+9VbFkvY7mgOHsOXldQmP+mFW2SITb1t2S0DGgEfi1CpKk5Lq6ksha
  ```

### 6.2 Non-ASCII password

Same salt and iteration count, password `密码正确·马蹄·电池·订书钉` (already in NFC).
Key (hex): `3338c7ba340df52b20cff94ff1ac88c650efa3beb7d9d27948cac27baea4d477`.

### 6.3 TOTP

With secret `GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ` (20 bytes), SHA-1, 30 seconds, 6 digits, the code at
unix time 59 is `287082`, at 1111111109 is `081804`, at 1234567890 is `005924`, at 2000000000 is
`279037` and at 20000000000 is `353130` (RFC 4226 / RFC 6238 vectors).

## 7. Computing a code

For an account with `period` `p`, `digits` `d` and hash `h`:

1. `counter = floor(unix_time_seconds / p)`, encoded as 8 bytes big-endian.
2. `mac = HMAC-h(key = decoded secret bytes, message = counter)`.
3. `offset = mac[last byte] & 0x0f`.
4. `value = (mac[offset] & 0x7f) << 24 | mac[offset+1] << 16 | mac[offset+2] << 8 | mac[offset+3]`.
5. `code = value mod 10^d`, written with leading zeros to `d` digits.

## 8. Import formats

Besides vault files, the importer accepts two plaintext sources. They are read once, validated, and
then stored encrypted. The extension never writes either format.

### 8.1 Legacy `accounts.js` (version 1.x of the extension)

A text whose relevant part is a JSON array of account objects. It comes in two shapes:

- The old file: `window.MFA_ACCOUNTS = [ ... ];`, possibly preceded or interleaved with lines whose
  trimmed form starts with `//`.
- A plain JSON array of the same objects.

To parse: take the text from the first `[` to the last `]`, drop lines whose trimmed form starts with
`//`, remove any comma that is directly before a closing `]` or `}`, then parse as JSON. Each object
needs `name` and `secret`; `issuer`, `account`, `period`, `digits`, `algorithm` and `added` are
optional and mean the same as in section 4. An object without `id` gets one assigned on import.

### 8.2 `otpauth://` URIs

One per line, blanks ignored. Only this shape is accepted:

```
otpauth://totp/<label>?secret=<secret>[&issuer=<issuer>][&algorithm=<algorithm>][&digits=<digits>][&period=<period>]
```

- `<label>` is percent-encoded and conventionally `Issuer:account`; the part before the first colon is
  the issuer unless the `issuer` parameter says otherwise. It is trimmed after decoding, and the
  rules for `name` in section 4 apply to it, as the rules for `issuer` do to the `issuer` parameter.
- `<algorithm>` is `SHA1` (the default), `SHA256` or `SHA512`, mapped to `SHA-1`, `SHA-256`, `SHA-512`.
- `hotp` URIs are not supported and are rejected.

## 9. Security parameters and upgrades

- PBKDF2-HMAC-SHA256 with at least 3,100,000 iterations takes about 190 ms on a 2024 Apple Silicon
  laptop. OWASP recommends at least 600,000 for this hash and that one derivation stay under one
  second on the target device.
- The extension re-encrypts with the recommended count when it opens a vault whose count is lower but
  still inside the accepted range. It never lowers the count.
- Raising the minimum accepted count, or adding a second KDF, requires a new `version` so that old
  readers refuse the file instead of misreading it.

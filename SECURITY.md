# Security policy

## Scope

This repository, the extension in `extension/` and the recovery tool in `tools/`. The extension
holds the seeds that generate your second factor, so anything that exposes a seed, weakens the
encryption, or lets a web page or another extension get at a code is in scope. Cosmetic issues are
not.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private reporting: the **Report a vulnerability**
button under **Security** in this repository. You can also email the maintainer; find the address
on their profile.

The maintainer aims to answer within **72 hours**, and to fix within **30 days** anything that is
being exploited or that exposes seeds. If a fix takes longer, you will be told why and when to
expect it. You are welcome to test against your own installation and your own data.

## What is protected, and what is not

The extension encrypts every seed and account name with AES-256-GCM, under a 256-bit key derived
from the master password with PBKDF2-HMAC-SHA256 (3.1 million iterations; a file's header is
authenticated, so it cannot be lowered). See [docs/FORMAT.md](docs/FORMAT.md).

**It protects the copies on disk.** The browser profile, its backups, a copied folder, a backup
file that is sent to the wrong person: none of them contains anything that can be read without the
master password. The key that decrypts the vault is kept only in Chrome's session storage, which
lives in memory and is cleared when the browser exits, when the extension is reloaded or updated,
and when the extension is disabled.

**It does not protect against:**

- someone who can use your browser while the vault is unlocked. With the default lock policy that
  is as long as the browser runs; the manage page lets you choose to lock after 15 idle minutes or
  every time. Lock your screen when you leave.
- malware already running as you on the same device. It can read memory, take screenshots and watch
  the clipboard once the vault is unlocked.
- other browser extensions you install. They cannot read this extension's storage, but one with
  debugging privileges can attach to its pages. Install few.
- clipboard managers, and clipboard histories that sync to the cloud. A code you copied stays
  there until something else is copied.
- hibernation files and crash dumps, which may contain memory.
- a weak master password. The extension refuses passwords under 8 characters and the ten thousand
  most common ones. The real defence is the cost of the key derivation and the strength of your
  password: use a long phrase.
- the fundamental point that keeping the second factor in the browser you log in from keeps both
  factors in one place. Use a separate device for accounts where that matters.

## How the extension is built

- The content security policy is `script-src 'self'; object-src 'self'; connect-src 'none'`. The
  extension cannot make a network request, even by mistake.
- One permission, `storage`. No content scripts, no host permissions, no background worker, no
  remote code, no third-party libraries.
- Every piece of text is added to the page with `textContent` or `createElement`; the lint rules
  reject `innerHTML`. The extension never writes to the console.
- Everything read from a file is validated before any expensive work: the format, the version, the
  key derivation parameters, the size, and every field of every account after decryption.
- Seeing a seed, replacing the account list and exporting a backup each ask for the master password
  again.
- The tests check that no plaintext secret ever reaches the browser profile, and that Node's own
  crypto and an independently written Python tool agree with the extension byte for byte.

## Known limitations

- PBKDF2 is not memory-hard. Argon2id would resist specialised hardware better, but the browser's
  WebCrypto does not offer it, and using it would mean adding a third-party library. The iteration
  count is five times OWASP's recommendation.
- A removed value may linger in Chrome's storage files until Chrome compacts them. A backup made
  before the extension was encrypted keeps whatever it captured.
- So far the extension has been tested automatically only: on macOS and on Linux, with recent
  versions of Chrome. It has not been tested on Windows, and it has not had an independent security
  audit. See [CONTRIBUTING.md](CONTRIBUTING.md) for how to help with both.

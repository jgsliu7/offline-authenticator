# Security policy

## Scope

This repository, the extension in `extension/` and the recovery tool in `tools/`. The extension
holds the seeds that generate your second factor, so anything that exposes a seed, weakens the
encryption, or lets a web page or another extension get at a code is in scope. Cosmetic issues are
not.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private reporting: the **Report a vulnerability**
button under **Security and policy** in this repository. The maintainer's profile lists no e-mail
address, so this is the one private channel, and it is read.

The maintainer aims to answer within **72 hours**, and to fix within **30 days** anything that is
being exploited or that exposes seeds. If a fix takes longer, you will be told why and when to
expect it. You are welcome to test against your own installation and your own data.

## What is protected, and what is not

The extension encrypts every secret key (the seed of an authenticator account) and every account
name with AES-256-GCM, under a 256-bit key derived from the master password with PBKDF2-HMAC-SHA256
(3.1 million iterations; a file's header is authenticated, so it cannot be lowered). See
[docs/FORMAT.md](docs/FORMAT.md).

**It protects the copies on disk.** The browser profile, its backups, a copied folder, a backup
file that is sent to the wrong person: none of them contains anything that can be read without the
master password. The key that decrypts the vault lives in Chrome's session storage, which is memory
only (or, under the strictest lock policy, in the open page alone). It is cleared when the browser
exits, when the extension is reloaded, updated or disabled, and at every lock.

**It does not protect against:**

- someone who can use your browser while the vault is unlocked. With the default lock policy that
  is as long as the browser runs; the manage page lets you choose to lock after 15 idle minutes or
  every time. Locking, with the lock button or with `Ctrl+L` / `Cmd+L`, takes effect in every page
  of the extension that is open. Lock your screen when you leave.
- malware already running as you on the same device. It can read memory, take screenshots and watch
  the clipboard once the vault is unlocked.
- other browser extensions you install. They cannot read this extension's storage, but one with
  debugging privileges can attach to its pages. Install few.
- clipboard managers, and clipboard histories that sync to the cloud. A code you copied stays
  there until something else is copied, but it expires with its period, thirty seconds usually. A secret copied from
  the edit screen does not expire: that screen says so, and it is the only place where the extension
  puts a secret on the clipboard.
- hibernation files and crash dumps, which may contain memory.
- a weak master password. The extension refuses passwords under 8 characters, and those on a list of
  ten thousand common passwords, also when they are disguised with digits, symbols or full-width
  letters. It also refuses a password with a mark from a Unicode block that is still being filled
  in: such a password might not normalise the same in every software, and then a backup opens in
  one place and not in another. The real defence is the cost of the key derivation and the strength of your password:
  use a long phrase.
- the fundamental point that keeping the second factor in the browser you log in from keeps both
  factors in one place. Use a separate device for accounts where that matters.

## How the extension is built

- The content security policy is `default-src 'none'; script-src 'self'; style-src 'self';
  connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`. Nothing can be loaded
  from anywhere but the extension itself, in any way, even by mistake. The `extension` test suite
  checks that both a `fetch` and an image load are blocked.
- One permission, `storage`. No content scripts, no host permissions, no background worker, no
  remote code, no third-party libraries.
- Every piece of text is added to the page with `textContent` or `createElement`; the lint rules
  reject `innerHTML`. The extension never writes to the console.
- Everything read from a file is validated before any expensive work: the format, the version, the
  key derivation parameters, the size, and every field of every account after decryption. A name
  may not contain a line break, a control character, a zero-width character or a mark that changes
  the writing direction, so that an imported file cannot pass one issuer off as another.
- Seeing a secret, replacing the account list and exporting a backup each ask for the master
  password again. Deleting everything takes a typed word, not two clicks.
- When two pages write at once, a write is refused if another page changed the vault in the
  meantime. Nothing is overwritten silently.
- The tests check that no plaintext secret is ever written to the extension's storage, that a lock
  made in one page reaches a page that is open (for every lock policy), and that Node's own crypto
  and an independently written Python tool agree with the extension byte for byte.

## Known limitations

- PBKDF2 is not memory-hard. Argon2id would resist specialised hardware better, but the browser's
  WebCrypto does not offer it, and using it would mean adding a third-party library. The iteration
  count is five times OWASP's recommendation.
- A removed value may linger in Chrome's storage files until Chrome compacts them. After a password
  change, the previous ciphertext can stay there for a while, and it still opens with the previous
  password. A backup made before the extension was encrypted keeps whatever it captured.
- The suites run on every push, on macOS, Linux and Windows, against the Chrome of the GitHub
  Actions runners. Nothing has been tried by hand with a screen reader, in high-contrast mode, in
  Edge or another Chromium browser, or on a slow machine. The code has been read by independent
  automated reviewers; one of them checked the cryptographic implementation against the test
  vectors of the standards and against a reference written for the purpose. It has not been
  audited by a security professional. See [CONTRIBUTING.md](CONTRIBUTING.md) for how to help.

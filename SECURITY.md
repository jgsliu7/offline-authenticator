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
name with AES-256-GCM under a 256-bit key (PBKDF2-HMAC-SHA256, 3.1 million iterations; a file's
header is authenticated, so it cannot be lowered). Where that key comes from is the user's choice,
and it decides what is protected. See [docs/FORMAT.md](docs/FORMAT.md).

| | Without a master password (the default) | With a master password |
| --- | --- | --- |
| The key is derived from | a random secret the extension keeps beside the vault, in its own storage | the master password |
| The vault file on its own | reads as noise | reads as noise |
| The whole browser profile, its backups, a copied folder | **can be read** | cannot be read without the password, with one exception (see below) |
| Someone who can use your browser | can see the codes | can see the codes while unlocked |
| Malware running as you | can read everything | can read everything once unlocked |
| Losing the secret | nothing to forget; the vault is gone with the profile | a forgotten password means the accounts are lost without a backup |

So the default protects against one thing: the vault file, or a backup file, leaking on its own.
What protects the whole by default is your computer's login, the same as for every other file in
your profile. The master password is there for anyone who wants the right-hand column, and the manage
page says so when it offers it. That column has one exception: Chrome does not erase what the
extension removes, so for a while after a master password is set its storage files may still hold
the vault and the secret from the time before, and those two together can be read without any
password. See Known limitations. Backup files are always sealed with a password, the master
password or one chosen for the file.

The key that decrypts the vault lives in Chrome's session storage, which is memory only (or, under
the strictest lock policy, in the open page alone). It is cleared when the browser exits, when the
extension is reloaded, updated or disabled, and, with a master password, at every lock.

**It does not protect against:**

- someone who can use your browser. Without a master password the codes are there for anyone who
  opens the popup; with one, the vault is unlocked under the lock policy: by default as long as the
  browser runs, and the manage page lets you choose to lock after 15 idle minutes or every time. Locking, with the lock button or with `Ctrl+L` / `Cmd+L`, takes effect in every page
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
- a weak master password, if you set one. The extension refuses passwords under 8 characters, and those on a list of
  ten thousand common passwords, also when digits, symbols or full-width letters are added to them
  or scattered among their letters. It does not catch everything near the list: a common password
  with a letter added is another word. It also refuses a password with a mark from a Unicode block that is still being filled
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
- With a master password, seeing a secret and replacing the account list ask for it again.
  Exporting a backup always asks for a password: the master password, or one chosen for the file. Deleting everything takes a typed word, not two clicks.
- When two pages write at once, a write is refused if another page changed the vault in the
  meantime. Nothing is overwritten silently.
- The tests check that no plaintext secret is ever written to the extension's storage, that a lock
  made in one page reaches a page that is open (for every lock policy), that a backup file is sealed
  with a password and holds nothing that opens the vault on this device, and that Node's own crypto
  and an independently written Python tool agree with the extension byte for byte.

## Known limitations

- PBKDF2 is not memory-hard. Argon2id would resist specialised hardware better, but the browser's
  WebCrypto does not offer it, and using it would mean adding a third-party library. The iteration
  count is five times OWASP's recommendation.
- A removed value may linger in Chrome's storage files until Chrome compacts them, and when that
  happens is not in the extension's hands. After a password change, the previous ciphertext can
  stay there for a while, and it still opens with the previous password. After a master password is
  set, the vault and the secret from the time without one can stay there for a while, and those can
  be read without any password. After a password is removed, the previous ciphertext can stay there
  for a while as well, and still opens with that password. The same holds for what a reset
  removed. The right-hand column of the table is therefore true of what is stored from then on,
  not of what the browser has not yet dropped. A backup made before the extension was encrypted
  keeps whatever it captured.
- The suites run on every push, on macOS, Linux and Windows, against the Chrome of the GitHub
  Actions runners. Nothing has been tried by hand with a screen reader, in high-contrast mode, in
  Edge or another Chromium browser, or on a slow machine. The code has been read by independent
  automated reviewers; one of them checked the cryptographic implementation against the test
  vectors of the standards and against a reference written for the purpose. It has not been
  audited by a security professional. See [CONTRIBUTING.md](CONTRIBUTING.md) for how to help.

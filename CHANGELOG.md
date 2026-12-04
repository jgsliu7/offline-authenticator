# Changelog

Notable changes to Offline Authenticator. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
the versioning [Semantic Versioning](https://semver.org/).

## [2.2.1] - 2026-12-04

### Changed

- **A new address for the project**: `github.com/jgsliu7/offline-authenticator-for-chrome`. The links
  in the manage page (source code, privacy policy, backup format) follow it. The old address still
  redirects to the new one.

[2.2.1]: https://github.com/jgsliu7/offline-authenticator-for-chrome/releases/tag/v2.2.1

## [2.2.0] - 2026-12-03

### Changed

- **A name that says the browser it is for.** In the browser and in the Web Store the extension is
  called *Offline Authenticator for Google Chrome™* now, in Chinese 离线验证器（适用于 Google Chrome™）.
  The name it shows in its own window, and the icon, stay as they were.

[2.2.0]: https://github.com/jgsliu7/offline-authenticator-for-chrome/releases/tag/v2.2.0

## [2.1.0] - 2026-12-02

### Changed

- **No master password by default.** The first run is one screen: read what is stored, and agree.
  The vault is sealed with a key from a random secret the extension keeps beside it, which makes the
  file on its own unreadable and leaves the computer's login as the protection. The master password
  is an option in the manage page, with an explanation of what it adds; it can be set, changed and
  removed there, and brings the lock button and the lock policies with it. A vault made by 2.0.0
  keeps its master password.
- A backup file is always sealed with a password: the master password when there is one, otherwise
  one chosen for the file when exporting.

[2.1.0]: https://github.com/jgsliu7/offline-authenticator-for-chrome/releases/tag/v2.1.0

## [2.0.0] - 2026-12-01

First open-source release, and a new beginning: version 1.x stored seeds in plain text, this one
encrypts them.

### Added

- A vault encrypted with AES-256-GCM under a master password (PBKDF2-HMAC-SHA256, 3.1 million
  iterations). [Format specification](docs/FORMAT.md).
- Weak and common master passwords are refused, also when disguised with digits, symbols or
  full-width letters.
- A first-run flow: disclosure and consent, choosing the master password (weak and common passwords
  are refused), and choosing when to ask for it again.
- Lock policies: until the browser exits, after 15 idle minutes, or every time. A lock button and
  `Ctrl+L` / `Cmd+L`, in the popup and the manage page alike, which lock every window of the
  extension that is open. (`AltGr+L` is a letter on some keyboards, and is left alone.)
- Encrypted backups, and import of backups, of version 1.x `accounts.js` files and of `otpauth://`
  links. The list holds at most 1,000 accounts.
- Names may hold any letter, but no line breaks, control characters or invisible marks: an imported
  file could use those to pass one issuer off as another.
- Changing the master password, and resetting the extension.
- Seeing a secret and its `otpauth://` link, after asking for the master password again.
- Deleting everything takes a typed word, not two clicks.
- Interface in English and Chinese.
- `tools/recover.py`, which reads and creates backup files with nothing but Python. It reads a
  backup whose names hold such characters, with a warning, and shows them escaped.
- A content security policy of `default-src 'none'`: nothing loads from anywhere but the extension
  itself, in any way.
- Keyboard operation and screen-reader support throughout: the code of every account is part of
  what is read aloud.

### Removed

- The `downloads` and `clipboardWrite` permissions. The extension now asks for `storage` only.
- Exporting accounts in plain text.

[2.0.0]: https://github.com/jgsliu7/offline-authenticator-for-chrome/releases/tag/v2.0.0

# Changelog

Notable changes to Offline Authenticator. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
the versioning [Semantic Versioning](https://semver.org/).

## [2.0.0] - 2026-12-01

First open-source release, and a new beginning: version 1.x stored seeds in plain text, this one
encrypts them.

### Added

- A vault encrypted with AES-256-GCM under a master password (PBKDF2-HMAC-SHA256, 3.1 million
  iterations). [Format specification](docs/FORMAT.md).
- A first-run flow: disclosure and consent, choosing the master password (weak and common passwords
  are refused), and choosing when to ask for it again.
- Lock policies: until the browser exits, after 15 idle minutes, or every time. A lock button and
  `Ctrl+L` / `Cmd+L`.
- Encrypted backups, and import of backups, of version 1.x `accounts.js` files and of `otpauth://`
  links.
- Changing the master password, and resetting the extension.
- Seeing a seed and its `otpauth://` link, after asking for the master password again.
- Interface in English and Chinese.
- `tools/recover.py`, which reads and creates backup files with nothing but Python.
- A content security policy of `connect-src 'none'`: the extension cannot connect to anything.
- Keyboard operation and screen-reader labels throughout.

### Removed

- The `downloads` and `clipboardWrite` permissions. The extension now asks for `storage` only.
- Exporting accounts in plain text.

[2.0.0]: https://github.com/jgsliu7/offline-authenticator/releases/tag/v2.0.0

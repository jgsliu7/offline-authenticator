[![CI](https://github.com/jgsliu7/offline-authenticator-for-chrome/actions/workflows/ci.yml/badge.svg)](https://github.com/jgsliu7/offline-authenticator-for-chrome/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

# Offline Authenticator for Google Chrome™

Offline Authenticator is a free, open-source two-factor authenticator (2FA / MFA) for Chrome and
Edge. It sits in your browser toolbar and shows the same TOTP codes as Google Authenticator does on
a phone: click an account, and the code is on the clipboard. Sealed on disk, with no password to
set up. Fully offline: no account, no sync, no network access, one permission.

[中文说明](README.zh-CN.md)

![The popup with three accounts](docs/screenshots/popup.png)

## Why this one

Most authenticator extensions do more than you need and ask for more than they should. This one
does one thing and can be read in an afternoon:

- **Sealed on disk, simply.** Seeds and account names are sealed with AES-256-GCM. By default the
  key comes from a random secret the extension keeps beside them, so the vault file on its own
  reads as noise; what protects the whole is your computer's login. For more, a master password
  is an option in the settings: the key is then derived from it (PBKDF2-HMAC-SHA256, 3.1 million
  iterations), and nothing that could decrypt the vault is ever written to disk. The [security
  policy](SECURITY.md) says exactly what each protects against.
- **Cannot connect to the network.** The content security policy allows nothing but the extension's
  own scripts and styles, so the browser itself blocks every request, of any kind. This is enforced,
  not promised.
- **One permission.** `storage`, to keep the encrypted vault. No host permissions, no content
  scripts, no background worker. Installing it shows no permission warning.
- **No dependencies.** About 2,200 lines of plain JavaScript built on the browser's own WebCrypto.
  No build step, no bundler, no third-party code in the extension.
- **You are not locked in.** The backup format is [documented](docs/FORMAT.md) down to the byte, and
  a [standalone Python tool](tools/recover.py) reads backups without the extension.

## Install

### From the Chrome Web Store

Not published there yet. Until it is, load it unpacked.

### Load it unpacked

1. Download the [latest release](../../releases) and unzip it, or clone this repository.
2. Open `chrome://extensions` and switch on **Developer mode**.
3. Click **Load unpacked** and choose the folder: the one you unzipped the release into, or the
   `extension` folder of a clone.
4. Pin **Offline Authenticator for Google Chrome™** to the toolbar with the puzzle-piece menu.

This works in Chrome, Edge (`edge://extensions`) and other Chromium browsers, and not in Firefox or
Safari. Developer mode has to stay on; Chrome then reminds you of it at every start, which you can
dismiss. The folder must stay where it is: the extension's identity follows from the folder, so a
copy in another place starts empty.

**Moving on to the store version, or to another computer.** Export an encrypted backup first (see
below), then import it in the new copy. An unpacked copy and the store version are two different
extensions to Chrome, with separate storage.

**Uninstalling** deletes everything the extension stored, with no way back except a backup you
exported. Backups stay where you put them.

## Use

**First start.** Read what the extension stores and agree. That is all; there is no password to
choose. If you want one, the manage page has *Master password*: it explains what it adds, and once
it is set you choose when the extension asks for it. If you forget a master password, nothing can
recover your accounts without a backup, so export one.

**Add an account.** Click **Add account** and paste the secret (also called the seed), the string
of letters and digits that the service shows under its QR code. You can also paste a whole `otpauth://` link, which fills in
the name, the number of digits and the period for you. Names may hold any letter of any language,
but no line breaks or invisible characters: an imported file could use those to pass one issuer off
as another. The list holds at most 1,000 accounts.

**Copy a code.** Click the row. Type in the filter box to narrow the list; `↑` and `↓` move through
it, `Enter` copies, `Esc` clears the filter. With a master password, `Ctrl+L` (or `Cmd+L`) locks
at once, in the popup and in the manage page alike.

**Edit an account.** Click the pencil on its row to rename it, to see its secret and its
`otpauth://` link, or to delete it. With a master password, seeing a secret asks for it again: a
secret does not expire like a code does, and neither does what you copy from that screen. A
deletion can be undone for a few seconds.

**Backups, import and settings.** The sliders button in the toolbar opens the manage page in a tab:

- *Encrypted backup* downloads one file with every account, sealed with a password: the master
  password when there is one, otherwise one you choose for the file. Keep one somewhere safe. It is the only way back if the device fails, and the way to move
  accounts to another computer.
- *Import* reads a backup file, the `accounts.js` of version 1.x (it sits in the folder of that old
  extension), or `otpauth://` links pasted one per line. You can add to your list or replace it; replacing asks for the master password when there is one.
- *Master password* (set one, change it or remove it), *Lock* (the lock policy, with a master
  password only) and *Reset*, which deletes every account once you have typed a word to confirm.

### Reading a backup without the extension

```sh
python3 tools/recover.py show backup.json                 # lists the accounts, by name
python3 tools/recover.py show backup.json --codes         # with the current codes
python3 tools/recover.py show backup.json --secrets       # with the seeds
python3 tools/recover.py create new.json --accounts accounts.json   # make a backup from JSON
```

`accounts.json` is a JSON array of objects with `name` and `secret`; `id`, `issuer`, `account`,
`digits`, `period` and `algorithm` are optional. `create` does not replace a file that exists unless
you pass `--force`.

The tool needs Python 3.9 or newer and nothing else. It includes its own AES-GCM.

## Security in brief

By default the extension protects one thing: the vault file, or a backup file, leaking on its own.
The rest is protected by your computer's login, as every file in your profile is. A master
password, if you set one, also protects the copies of your seeds (the secret keys) that sit on disk:
the browser profile, backups of it, a folder that is copied or sent by mistake. One exception: for
some time after the password is set, the browser may still keep the files from the time before it,
and those can be read. Neither protects against someone who can use your browser, or against
malware already running as you. See
[SECURITY.md](SECURITY.md) for the full model, and [PRIVACY.md](PRIVACY.md) for what the extension
does with your data, which is: keep it on your device.

## Development

You need Node 22 or newer (the browser tests use its built-in `WebSocket`), Python 3.9 or newer,
and Google Chrome.

```sh
npm ci
npm test            # all suites, about two minutes
npm run lint
npm run build       # dist/offline-authenticator-<version>.zip for the Web Store
```

CI runs the same suites on macOS, Linux and Windows. The store screenshots are composed by
`tools/compose_screenshots.py`, which needs Pillow (`python3 -m pip install Pillow`); nothing else does.

| Suite | What it checks |
| --- | --- |
| `static` | The rules you can check by reading: one permission, no network, complete translations, no unsafe page building, nothing extra in the folder |
| `totp` | Codes and Base32 against the vectors of RFC 4226, RFC 6238 and RFC 4648 |
| `vault` | Key derivation and encryption, with Node's own crypto as an independent referee; tampered and malformed files are refused; a page cannot write over another page's change |
| `interop` | The extension and the recovery tool read each other's files and refuse the same ones |
| `pages` | The interface, page by page, in Chinese and in English |
| `extension` | The extension installed in a real Chrome: storage, the policy, localization, a lock reaching every open page, locking across restarts, export and import with real files, and that no plaintext ever reaches the disk |
| `recover` | The recovery tool |

The browser suites start their own headless Chrome with a temporary profile; they never touch the
browser you are using. Run one suite with `node tests/run.mjs pages`. Set `CHROME` if Chrome is not
in the usual place.

The layout: `extension/` is what ships, `tools/` holds the recovery tool and the build script,
`tests/` the suites, `docs/` the [backup format](docs/FORMAT.md) and the
[architecture](docs/ARCHITECTURE.md). Contributions are welcome; [CONTRIBUTING.md](CONTRIBUTING.md)
has the few rules there are.

Found a security problem? Please report it privately: [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE). The list of common passwords comes from
[SecLists](https://github.com/danielmiessler/SecLists), see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
The privacy policy also has a [Chinese version](PRIVACY.zh-CN.md).

Google Chrome is a trademark of Google LLC. Use of this trademark is subject to Google Permissions.

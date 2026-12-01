# Offline Authenticator

Two-factor codes in your browser toolbar, encrypted with a master password. Fully offline: no
account, no sync, no network access, one permission.

[中文说明](README.zh-CN.md)

![The popup with three accounts](docs/screenshots/popup.png)

## Why this one

Most authenticator extensions do more than you need and ask for more than they should. This one
does one thing and can be read in an afternoon:

- **Encrypted at rest.** Seeds and account names are sealed with AES-256-GCM under a key derived
  from your master password (PBKDF2-HMAC-SHA256, 3.1 million iterations). Nothing that could
  decrypt them is ever written to disk.
- **Cannot connect to the network.** The content security policy sets `connect-src` to `'none'`, so
  the browser itself blocks every request. This is enforced, not promised.
- **One permission.** `storage`, to keep the encrypted vault. No host permissions, no content
  scripts, no background worker. Installing it shows no permission warning.
- **No dependencies.** About 2,000 lines of plain JavaScript built on the browser's own WebCrypto.
  No build step, no bundler, no third-party code in the extension.
- **You are not locked in.** The backup format is [documented](docs/FORMAT.md) down to the byte, and
  a [standalone Python tool](tools/recover.py) reads backups without the extension.

## Install

### From the Chrome Web Store

Pending review. Until then, install it unpacked:

### Load it unpacked

1. Download and unpack the [latest release](../../releases), or clone this repository.
2. Open `chrome://extensions` and switch on **Developer mode**.
3. Click **Load unpacked** and choose the `extension` folder.
4. Pin **Offline Authenticator** to the toolbar with the puzzle-piece menu.

This works in Chrome, Edge (`edge://extensions`) and other Chromium browsers. Developer mode has
to stay on, and the folder must stay where it is.

## Use

**First start.** Read what the extension stores, choose a master password, and pick when it should
ask for that password again. You can change that choice later. If you forget the master password,
nothing can recover your accounts without a backup, so export one.

**Add an account.** Click **Add account** and paste the seed, the string of letters and digits that
the service shows under its QR code. You can also paste a whole `otpauth://` link, which fills in
the name, the number of digits and the period for you.

**Copy a code.** Click the row. Type in the filter box to narrow the list; `↑` and `↓` move through
it, `Enter` copies, `Esc` clears the filter. `Ctrl+L` (or `Cmd+L`) locks at once, from any screen.

**Edit an account.** Click the pencil on its row to rename it, to see its seed and its
`otpauth://` link, or to delete it. Seeing a seed asks for the master password again: a code expires
in thirty seconds, a seed does not. A deletion can be undone for a few seconds.

**Backups, import and settings.** The sliders button in the toolbar opens the manage page in a tab:

- *Encrypted backup* downloads one file with every account, sealed with your master password.
  Keep one somewhere safe. It is the only way back if the device fails, and the way to move
  accounts to another computer.
- *Import* reads a backup file, the `accounts.js` of version 1.x, or `otpauth://` links pasted one
  per line. You can add to your list or replace it; replacing asks for the master password.
- *Change master password*, *Lock* (the lock policy) and *Reset*, which deletes everything.

### Reading a backup without the extension

```sh
python3 tools/recover.py show backup.json                 # lists the accounts
python3 tools/recover.py show backup.json --codes         # with the current codes
python3 tools/recover.py show backup.json --secrets       # with the seeds
python3 tools/recover.py create new.json --accounts accounts.json   # make a backup from JSON
```

The tool needs Python 3.9 or newer and nothing else. It includes its own AES-GCM.

## Security in brief

The encryption protects the copies of your seeds that sit on disk: the browser profile, backups of
it, a folder that is copied or sent by mistake. It does not protect against someone who can use
your browser while it is unlocked, or against malware already running as you. See
[SECURITY.md](SECURITY.md) for the full model, and [PRIVACY.md](PRIVACY.md) for what the extension
does with your data, which is: keep it on your device.

## Development

You need Node 20 or newer, Python 3.9 or newer, and Google Chrome.

```sh
npm ci
npm test            # all suites, about two minutes
npm run lint
npm run build       # dist/offline-authenticator-<version>.zip for the Web Store
```

| Suite | What it checks |
| --- | --- |
| `static` | The rules you can check by reading: one permission, no network, complete translations, no unsafe page building, nothing extra in the folder |
| `totp` | Codes and Base32 against the vectors of RFC 4226, RFC 6238 and RFC 4648 |
| `vault` | Key derivation and encryption, with Node's own crypto as an independent referee; tampered and malformed files are refused; a page cannot write over another page's change |
| `interop` | The extension and the recovery tool read each other's files and refuse the same ones |
| `pages` | The interface, page by page, in Chinese and in English |
| `extension` | The extension installed in a real Chrome: storage, the policy, localization, locking across restarts, export and import with real files, and that no plaintext ever reaches the disk |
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

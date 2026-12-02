# Architecture

A short map for anyone who wants to change something. About 2,200 lines of JavaScript in total.

## Pages

| Page | Opened | For |
| --- | --- | --- |
| `popup.html` (`popup.js`) | the toolbar icon | everyday use: unlock, copy a code, add or edit an account |
| `manage.html` (`manage.js`) | in a tab, from the popup's sliders button | backup, import, the master password (set, change, remove), the lock policy (with a master password), reset |

There is no background worker. Everything happens in a page while it is open, which is why the
extension needs neither the `alarms` permission nor a service worker. The manage page lives in a tab
because file pickers and downloads need a page that stays open when the focus moves.

## Scripts

Both pages load these, in this order:

| File | Does | Depends on |
| --- | --- | --- |
| `common-passwords.js` | Generated data: the ten thousand most common passwords | — |
| `totp.js` | Base32, HOTP and TOTP. HMAC keys are cached per account id | WebCrypto |
| `vault.js` | The [format](FORMAT.md): validation, key derivation, sealing and opening, parsing `otpauth://` links and the old `accounts.js` | WebCrypto, `totp.js` |
| `store.js` | Storage, lock state, and the operations that combine them | `vault.js` |
| `ui.js` | Translations, the `h()` builder for page elements, the clipboard, the master-password rules, the form that asks for that password, labels and icons | `chrome.i18n` |
| `page.js` | What both pages do alike: reading storage on `boot()`, locking, following a lock or a policy change made in the other page, the idle check, the shortcut, the page's language. A page is created with its three views and gets the page's state back | `store.js`, `ui.js` |

`vault.js` and `totp.js` do not touch the page or Chrome's APIs, so the Node test suites can load
them directly. `page.js` is the reason the locking logic exists once: it was written in both pages
at first, and the two copies drifted.

## Data

`chrome.storage.local`, on disk:

| Key | Value |
| --- | --- |
| `vault` | the envelope of [FORMAT.md](FORMAT.md): every account, encrypted |
| `prefs` | `lockPolicy`, plus `backupAt` and `backupHintDismissed` once set |
| `device` | only without a master password: a random secret, base64, from which the vault's key is derived |

`chrome.storage.session`, in memory only, cleared when the browser exits or the extension is
reloaded, updated or disabled:

| Key | Value |
| --- | --- |
| `key` | the 32-byte key, base64. Chrome's session area holds only serialisable values, so this is the key itself, not a `CryptoKey` object |
| `stamp` | `salt|iterations` of the vault the key belongs to. Changes when the password changes |
| `active` | when the user was last active, for the idle policy |
| `source` | where the key came from: `device` for the secret kept beside the vault, `password` for the master password |
| `locked` | a fresh random value at every lock, so that a page gets an event even when there was no key to remove |

Outside an extension, for instance when a page is opened as a plain file in the tests, both areas
are maps in memory.

## Locking

Every page starts with `boot()`:

1. No vault: the first-run flow, which is one screen.
2. A key is in the session area, its stamp matches the vault and the lock policy allows it: open
   the vault with it.
3. Otherwise, when there is no master password: derive the key from the secret kept beside the
   vault, and keep it in the session area.
4. Otherwise: ask for the master password.

`state.device` says which of the two it is. It follows where the key came from: `MFA_STORE.unlockSource()`
reads it from the session, and a key the page derives itself comes from the secret when that opens
the vault. The presence of the secret in storage decides nothing by itself, since it may be a
leftover of a change under way. Without a master password there is nothing to lock, since nothing
is known only to the user, and the lock controls are not shown. The first run creates such a vault;
the manage page turns it into a password-protected one, and back.

The two passages are written so that the secret beside the vault either opens it or is gone.
Removing the password derives and checks first, then writes the secret and the vault it opens as
one change, so that a page waking on it sees both or neither, and a refused write leaves no secret
that opens nothing. Setting a password has to be two changes, the password-protected vault first
and the secret removed after, because the new vault must be stored before the secret is dropped. The
second follows the first within milliseconds. In between, another page can write the list, which
keeps the key, or reset, which removes both. Every change of mode takes a key derivation, hundreds
of milliseconds, and a form for the vault it changes: one that was started earlier is refused by its
check against the vault, or else makes a vault of the same kind, and one started later lands after
the second. A page that wakes between the two asks for the password, which is right.

The extension can also be reloaded between the two, and what is left then is a password-protected
vault with a secret beside it that opens nothing. It is left where it is, and that is a decision,
not an oversight. Nothing follows from such a secret: which mode a page is in comes from the session
(`MFA_STORE.unlockSource()`), and the lock policy is applied to a key that came from a password
(`MFA_STORE.peekUnlockedKey()`). Taking it away later could not be made safe. Chrome's storage has
no removal conditioned on a read: between the check and the removal another page may have removed
the master password again, which writes a vault and its secret as one change, and the removal then
takes that secret and leaves a vault that nothing opens. So the secret goes with the next change
of mode, which replaces it, or with a reset. Meanwhile it costs one derivation that comes to
nothing on a page that opens without a key.

A page does not watch the secret in storage. It is written in the same change as the vault it
opens, and a secret left behind, or taken away, opens nothing that was not open before, so its
coming and going call for no rebuild. A page ignores its own writes of the vault.

| Policy | When the key is kept |
| --- | --- |
| `untilExit` (default) | in the session area until the browser exits or the extension is reloaded |
| `idle15` | the same, and only if the user was active in the last 15 minutes. Opening the popup, and any key pressed or click in either page, counts as activity; a page that is open re-checks every 30 seconds |
| `always` | never in the session area. The page keeps it in a variable for as long as it is open, and asks again next time |

The policies are for a key that came from a master password. The key of a vault without one is kept
in the session area under every policy, whatever is stored: the store goes by the key's source, not
by the policy alone. A policy left over from a time with a password is not shown while there is
none, and takes effect again when a password is set.

Under `always` a page reuses the key it holds when it rebuilds itself; under the other two policies
it never does, and takes the key from the session area each time. That is what makes a lock reach a
page that is open: the key is gone from the session area, so the rebuilt page finds none. Under
`always` there is no key to remove, so `MFA_STORE.lock()` also writes the `locked` stamp, and a page
that sees it drops its own key before it rebuilds.

Unlocking derives the key, opens the vault (which proves the password), and then `afterUnlock`
stores the key if the policy allows it and, if the file's iteration count is below the recommended
one, re-encrypts with the higher count right away. The policy is read again right before the key is
stored, because it may have been changed in the other page while the key was being derived.
`createVault()`, which sets or changes a password, keeps the key by the same rule: under `always`
nothing stays in the session area, so setting a password takes the key of the time without one out
of memory.

Locking removes the three session values, writes the `locked` stamp and drops the page's copy of the
key. The other page, if open, notices through `chrome.storage.onChanged` and rebuilds itself in its
locked state. The 30-second check of an open page calls the same `lockNow()`, so that an idle
timeout leaves no key behind either. A page that is open under `always` is not rebuilt by that
check, or whatever the user was typing would be wiped every thirty seconds.

## Rebuilding the page

The pages do not update elements in place. Every change goes through `boot()` again, which reads
storage and shows the state that follows from it. A message such as "Added GitHub:alice" or an
"Undo" button travels in `afterRender` and is shown once the new page is up.

A page must not rebuild in response to its own writes, or that message would be wiped at once.
`MFA_STORE.wasWrittenHere()` and `MFA_STORE.wasUnlockedHere()` tell a page's own writes from other
pages'. They compare field by field, because Chrome hands stored objects back with their keys
sorted, so comparing serialised text would never match. A page's record of its own unlock ends with
the next lock, here or elsewhere: otherwise the same key, stored again by the other page, would be
taken for its own and ignored, and the page would stay locked.

A change of the preferences does not rebuild anything; both pages only read them again, so that the
lock policy chosen in one page is the one the other page's 30-second check goes by.

The other way round, a page must not write over another page's write. `chrome.storage` has no
compare-and-set, so `MFA_STORE.assertCurrent()` does the next best thing: it reads storage and
refuses unless the vault there is still the one the page read. `writeAccounts()` (adding, renaming,
deleting, importing) and `createVault()` (a password change) call it right before they write, after
the slow part. The popup then reports that the change could not be saved and rebuilds from storage;
the manage page shows what happened and leaves the list it had, so that importing can be retried.

What remains, at least, is the moment between that read and the write: a few milliseconds, which
takes two pages writing at once. Two pages writing the list in that moment leave the later one, and
what the earlier one added is lost. A reset met by a write of the list is undone in a vault with a
master password; in a vault without one it leaves a list that nothing opens, so the page asks for a
password and none does. A backup is the way back from each.

## Rules the code lives by

- Text goes into the page with `textContent` or `createElement`. Never `innerHTML`; the linter
  refuses it.
- Nothing is written to the console.
- Everything read from storage or from a file is validated by `vault.js` before any slow work. A name,
  an issuer or an account never holds a line break, a control character, a zero-width character or a
  mark that changes the writing direction: an imported file could use one to pass an issuer off as
  another.
- The content security policy is `default-src 'none'; script-src 'self'; style-src 'self';
  connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`. Nothing loads from
  anywhere but the extension itself, in any way: not scripts, styles, images, frames or forms. Colours
  are therefore set through the style object, never through a style attribute.
- Every string the interface shows is in both catalogs under `_locales/`.
- Randomness comes from `crypto.getRandomValues` only.

## Decisions and their reasons

**PBKDF2, not Argon2id.** WebCrypto offers PBKDF2 and no memory-hard function, and the extension has
no third-party code. To make up for it the iteration count is 3.1 million, about five times OWASP's
recommendation, and common passwords are refused.

**A fixed iteration count, not one calibrated per device.** A fixed value behaves the same
everywhere, which is what a documented format shared with an independent tool needs. It takes about
190 ms on an Apple Silicon Mac; a slow machine stays under a second. The count is stored in every
file, so it can be raised later without breaking old backups, and the extension upgrades a file it
meets with a lower count.

**No master password by default.** It is what every authenticator that does not sync does, and
the first run is one screen instead of three. More to the point, a password that a user does not
understand is a password they forget, and a forgotten master password loses every account. The
vault is still sealed, with a key from a random secret kept beside it, so the file on its own is
noise; the [security policy](../SECURITY.md) says in so many words that this leaves a copied
profile readable, and names the computer's login as the protection. The master password is offered
in the manage page, with an explanation of what it adds, for those who want more.

**"Until the browser exits" as the default lock policy.** It is one password per browser session,
which is what makes the extension pleasant enough to use daily; a password typed many times a day
is a password people make short. The alternatives are one click away in the manage page, seeing a
seed always asks again, and the documentation is explicit that an unlocked browser shows its codes.

**No clipboard permission.** Every copy is a click, and a click is all Chrome needs to let a page
write to the clipboard. The `extension` test suite proves it.

**No download permission.** Exporting happens in the manage page, a normal tab, where the browser's
own download works, which the `extension` suite checks. The popup is the wrong place for it: it
closes as soon as the focus moves, and a file dialog moves the focus.

**One password for the vault and for backups.** A separate backup password would be one more thing
to forget, while the backup is sealed with the same key derivation as the vault, so it is no easier
to crack.

**No export in plain text, but a recovery tool.** The worry with encryption is being locked out of
your own data. The answer is not a plain export that leaks; it is a format anyone can implement,
documented and tested, with a tool that needs nothing but Python.

## Tests

`tests/harness.mjs` opens the pages in two ways: as plain files with a small stub standing in for
the extension APIs (`pages` suite), and as a real extension installed through Chrome's DevTools pipe
(`extension` suite). Every test browser starts on a port of its own, which Chrome picks, so that two
runs, or a run and the browser you are using, never meet. `tests/referee.mjs` encrypts and decrypts with Node's own crypto, written from
the specification alone, and referees the `vault` suite. The recovery tool was written from the
specification alone as well; the `interop` suite makes the two implementations read each other's
files.

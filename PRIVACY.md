# Privacy policy

*Applies to Offline Authenticator, the browser extension in this repository. Last changed on
2026-12-01. [中文版](PRIVACY.zh-CN.md)*

## The short version

The extension never sends anything anywhere. It cannot: the browser blocks every network request
from it. Your data stays on your device, encrypted.

## What the extension stores

- The secret keys (the seeds) of your authenticator accounts and the names you give them, encrypted,
  in the extension's local storage on your device. The key comes from your master password if you
  set one, otherwise from a random secret the extension keeps in the same storage.
- Your settings: the lock policy, and whether you have exported a backup.
- While the vault is unlocked, the key that decrypts it, in the browser's memory only. It is gone
  when the browser exits or the extension is reloaded, disabled or updated.

The secret keys are "authentication information" in the sense of the Chrome Web Store User Data Policy,
and a name is "personally identifiable information" when you put an e-mail address or a user name in
it. The extension handles both on your device only.

## What the extension does not do

- It does not transmit, sell or share any data. Nothing leaves your device.
- It does not use analytics, telemetry, crash reporting or advertising.
- It does not read your browsing history, the pages you visit, or what you type anywhere else.
- It has no account, no sign-in and no server.
- It does not store data outside the extension's own storage.

## The one permission

`storage`, to keep the encrypted vault and the settings. The extension does not request access to
any website.

## Exports

When you export a backup, a file encrypted with a password (the master password, or one you choose
for the file) is saved to your downloads folder. It is yours: the extension has no say in where it goes after that. The file contains every
secret key, so keep it as carefully as the extension itself.

## Uninstalling

Removing the extension from the browser deletes everything it stored. Backups you exported, and
copies of browser data in backups made by your system, are not affected.

## Limited Use

The use of information received from Google APIs will adhere to the
[Chrome Web Store User Data Policy](https://developer.chrome.com/docs/webstore/program-policies/policies), including the
Limited Use requirements. As matters stand the extension receives no information from any Google
API and calls none.

## Changes

If this policy changes, the new version is published in this repository with a new version of the
extension; the changelog and the store listing say what changed, and the change only reaches your
browser when the store delivers that version.

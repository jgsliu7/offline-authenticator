# Web Store listing

Everything the [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole)
asks for, in the order of its tabs. English first; the Chinese listing says the same in Chinese. The
lengths in brackets are the dashboard's limits.

## Before the first submission

These need the publisher's own Google account, so they cannot be done from the repository:

- Register as a developer and pay the one-time registration fee. The account needs 2-Step
  Verification turned on.
- Wait for the account to be verified; this can take a few days.
- Make sure this repository is public: the listing links to it, and reviewers follow the links.

## Package

Upload the package that the release of the same version built
(`offline-authenticator-<version>.zip`, with a `.sha256` next to it), not a zip made by hand: the
release is what the tests ran on. After uploading, the dashboard shows the permissions the package
asks for. There must be exactly one, `storage`.

## Store listing

**Language.** English (default), then add Chinese (Simplified) with `extension/_locales/zh_CN` as
the source of the translated texts.

**Name.** Taken from the manifest: `Offline Authenticator for Google Chrome™`, in Chinese
`离线验证器（适用于 Google Chrome™）`. The store's [branding
guidelines](https://developer.chrome.com/docs/webstore/branding) allow a Google trademark in a name
only as a reference of this form, with the ™ symbol, and ask for the attribution that ends both
descriptions below.

**Short description.** Taken from the manifest (132 characters at most):

> Free, open-source 2FA / MFA authenticator for your toolbar. TOTP codes, encrypted, fully offline, no account.

> 免费开源的两步验证码工具（2FA / MFA），生成 TOTP 动态口令。加密保存，完全离线，不用账号。

**Category.** Productivity.

**Detailed description.** Up to 16,000 characters:

```text
Offline Authenticator is a free, open-source two-factor authenticator (2FA / MFA) for your browser. It keeps your TOTP codes in the toolbar. Click a row, and the code is on your clipboard.

SEALED ON YOUR COMPUTER
Your secret keys (the seeds) and account names are sealed with AES-256-GCM, and there is no password to set up: the file on its own reads as noise, and your computer's login protects the rest. Want more? A master password is one option away: the key is then derived from it, and, once the browser has dropped the files from before, a copy of your browser's files cannot be read without it.

CANNOT CONNECT TO THE NETWORK
Not "we do not connect": the extension cannot. Its content security policy allows nothing but its own scripts and styles, and the browser enforces it. There is no account, no sync, no analytics, no telemetry and no advertising.

ONE PERMISSION
It asks for "storage" only, to keep the encrypted vault and your settings. It has no access to any website, no content scripts and no background worker.

GETTING STARTED
1. Read what the extension stores, and agree. That is the whole setup.
2. Add an account: paste the secret key (the seed) that the service shows under its QR code, or the whole otpauth:// link.
3. Optional: set a master password in the settings, and choose when it is asked for.

FEATURES
- One click copies the code. Type to filter the list; the arrow keys and Enter work too.
- With a master password, lock at once with the lock button or Ctrl+L (Cmd+L on a Mac). It locks every window of the extension that is open.
- Encrypted backup: one file with every account, sealed with a password.
- Import from a backup file or from otpauth:// links. The file format is documented, and a small Python tool in the repository reads backups without the extension.
- Deleting everything takes a typed word, not two clicks.
- Set, change or remove the master password at any time.
- English and Chinese interface. Light and dark appearance.
- Built to work with the keyboard and with screen readers.

WHAT IT DOES NOT PROTECT AGAINST
Someone who can use your browser can see your codes. Lock your screen when you step away. With a master password, the vault can be locked as well, and you choose when it asks again. Keeping the second factor in the browser you log in from puts both factors in one place: use a separate device for accounts where that matters.

FREE AND OPEN SOURCE
Free, and about 2,200 lines of plain JavaScript with no dependencies, under the Apache License 2.0. Read the code, the backup format and the security policy: https://github.com/jgsliu7/offline-authenticator-for-chrome

Google Chrome is a trademark of Google LLC. Use of this trademark is subject to Google Permissions.
```

The Chinese listing:

```text
离线验证器是一个免费开源的两步验证码工具（2FA / MFA），把 TOTP 动态口令放在浏览器工具栏里。点一下账号，验证码就复制好了。

在本机加密保存
密钥和账号名用 AES-256-GCM 加密，不用设密码：单独的文件只是乱码，其余的由你电脑的登录保护。想更稳妥，可以加一个主密码：密钥改由它派生，等浏览器清掉之前的旧文件后，文件的副本没有它就读不出来。

无法连接网络
不是「不联网」，而是「连不了」：扩展的内容安全策略禁止一切网络请求，由浏览器强制执行。没有账号，没有同步，没有统计、遥测和广告。

只有一个权限
只申请 storage，用来保存加密后的保险库和设置。不访问任何网站，没有内容脚本，也没有后台进程。

开始使用
1. 先看扩展保存什么，点同意，设置就完成了。
2. 添加账号：粘贴服务二维码下面的密钥，或者整条 otpauth:// 链接。
3. 可选：在设置里加一个主密码，并选什么时候询问它。

功能
- 点一下即复制。输入可以筛选，方向键和回车也能用。
- 设了主密码时，点锁形按钮或按 Ctrl+L（Mac 上是 Cmd+L）立刻锁定，会锁定扩展所有打开的窗口。
- 加密备份：一个文件包含全部账号，用密码加密。
- 从备份文件或 otpauth:// 链接导入。文件格式有文档，仓库里还有一个 Python 小工具，不装扩展也能读备份。
- 随时设置、修改或去掉主密码。
- 中英文界面，跟随系统显示浅色或深色。
- 按键盘和读屏软件的使用习惯设计。
- 全部删除要输入一个词确认，不是点两下。

它防不住什么
能用你这个浏览器的人就看得到验证码。离开时请锁屏。设了主密码的话，还可以锁定保险库，并自己选择什么时候再问密码。把第二重验证放在登录用的浏览器里，等于两重验证放在一处：在意的账号请用另一台设备。

免费开源
免费使用，约两千行纯 JavaScript，零依赖，Apache License 2.0。代码、备份格式和安全说明都可以看：https://github.com/jgsliu7/offline-authenticator-for-chrome

Google Chrome 是 Google LLC 的商标，使用该商标须遵循 Google Permissions。
```

**Icon.** Taken from the manifest (`extension/icons/icon-128.png`).

**Screenshots.** At least one, at most five, 1280×800 or 640×400. They are in `docs/store/`, in
this order:

| # | English | Chinese | Shows |
| --- | --- | --- | --- |
| 1 | `store-1-codes.png` | `store-1-codes-zh.png` | the list of codes |
| 2 | `store-2-setup.png` | `store-2-setup-zh.png` | the one screen of the first run |
| 3 | `store-3-backup.png` | `store-3-backup-zh.png` | the manage page, and an import preview |
| 4 | `store-4-password.png` | `store-4-password-zh.png` | the manage page offering a master password, and the locked popup |
| 5 | `store-5-dark.png` | `store-5-dark.png` | the dark appearance (English only) |

They show the sample accounts of the tests and no real seed. To make them again:
`node tests/screenshots.mjs`, the same with `--dark`, then `python3 tools/compose_screenshots.py`.

**Small promo tile** (440×280, shown on the store's front page for featured extensions):
`docs/store/store-tile.png`. It cannot be localised. The marquee tile (1400×560) is not made.

**Homepage URL.** `https://github.com/jgsliu7/offline-authenticator-for-chrome`

**Support URL.** `https://github.com/jgsliu7/offline-authenticator-for-chrome/issues`

## Privacy practices

**Single purpose.**

> Shows the two-factor codes (time-based one-time passwords) that the user adds, so that a code can be copied in one click.

**Permission justification.**

> `storage`: keeps the encrypted list of accounts and the settings on the user's device. The extension has no server, so this is its only storage.

**Remote code.** No, I am not using remote code.

**Data usage.** The policy asks for this even when nothing leaves the device, so tick:

- *Authentication information.* The seeds of the user's authenticator accounts.
- *Personally identifiable information.* The names the user gives the accounts, which may contain
  an email address or a user name.

None of it is sold, transferred or used for anything but the extension's one purpose, and none of it
leaves the device. The three certifications are ticked accordingly.

**Privacy policy URL.** `https://github.com/jgsliu7/offline-authenticator-for-chrome/blob/main/PRIVACY.md`; for
the Chinese listing,
`https://github.com/jgsliu7/offline-authenticator-for-chrome/blob/main/PRIVACY.zh-CN.md`. They must stay in
step with the boxes ticked above.

## Test instructions

Reviewers see the consent screen first and cannot guess a valid secret. The dashboard has a field
for this; paste:

> Click **Agree and continue**. Click **+ Add account** and paste the public test secret
> `JBSWY3DPEHPK3PXP` into the Secret field, with any name. Click a row to copy its code. The
> sliders button in the top right opens the manage page, where backup, import, the optional master
> password, the lock policy and reset are. There is no network traffic and no account.

## Distribution

Visibility: public. Every region where two-factor codes are used, which is everywhere; no region
needs to be excluded. No prerequisites: the extension is for signed-out users as well.

## After the review

- Put the store link into the "From the Chrome Web Store" section of `README.md` and
  `README.zh-CN.md`, and remove the "Not published there yet" sentence.
- Every later version follows [RELEASING.md](RELEASING.md).

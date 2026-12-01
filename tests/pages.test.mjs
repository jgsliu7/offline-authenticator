// The popup and the manage page, opened as plain files with the extension APIs stubbed. Everything
// stays in memory, so every page starts without a vault.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { launch, openFile, tmpDir, byTestid as id, exists, visible, text, texts, count, EXT } from './harness.mjs';
import { check, finish, guard } from './check.mjs';
import { SEED10, SEED20, SEED32, MASTER } from './samples.mjs';

vm.runInThisContext(fs.readFileSync(path.join(EXT, 'totp.js'), 'utf8'));
const T = globalThis.MFA_TOTP;

const ROW = id('row');
const CODE = id('code');
const pause = (page, ms) => page.run(`new Promise((resolve) => setTimeout(resolve, ${ms}))`);

// Stands in for the clipboard so the tests can see what would have been written.
const stubClipboard = (page) => page.run("Object.defineProperty(navigator.clipboard, 'writeText', { configurable: true, value: async (value) => { window.__copied = value; } }); true");
const copied = (page) => page.run('window.__copied');
const WRONG = '主密码不对。';
const shownCode = (page) => page.run(`document.querySelector(${JSON.stringify(ROW + ':not([hidden]) ' + CODE)}).textContent.replace(/ /g, '')`);
const saysWrongPassword = (page) => page.until(`[...document.querySelectorAll(${JSON.stringify(id('error'))})].some((el) => el.textContent === ${JSON.stringify(WRONG)})`);

async function setUp(page, { password = MASTER, lock = 'untilExit' } = {}) {
  await page.until(exists(id('setup-continue')));
  await page.click(id('setup-continue'));
  await page.until(exists(id('pw1')));
  await page.type(id('pw1'), password);
  await page.type(id('pw2'), password);
  await page.click(id('setup-continue'));
  await page.until(exists(id('setup-finish')));
  if (lock !== 'untilExit') await page.click(id('lock-' + lock));
  await page.click(id('setup-finish'));
  await page.until(exists(id('search')) + ' || ' + exists(id('unlock-input')));
  // Under the every-time policy a fresh page starts locked, so the wizard is followed by the prompt.
  if (await page.run(exists(id('unlock-input')))) {
    await page.type(id('unlock-input'), password);
    await page.click(id('unlock'));
    await page.until(exists(id('search')));
  }
}

async function addAccount(page, name, secret) {
  await page.click(id('add-open'));
  await page.until(exists(id('secret')));
  if (name !== null) await page.type(id('name'), name);
  await page.type(id('secret'), secret);
  await page.click(id('save'));
  await page.until(exists(id('search')));
}

// Waits until the n-th row shows a code, then checks it is the right one. A period can roll over
// between reading and checking, so a mismatch is retried.
async function codeIsRight(page, nth, secret, options, pattern = '\\d{3} \\d{3}') {
  for (let attempt = 0; attempt < 4; attempt++) {
    await page.until(`/^${pattern}$/.test(document.querySelectorAll(${JSON.stringify(CODE)})[${nth}].textContent)`);
    const snap = await page.run(`({ now: Date.now(), shown: document.querySelectorAll(${JSON.stringify(CODE)})[${nth}].textContent.replace(/ /g, '') })`);
    if ((await T.totp(secret, snap.now, options)) === snap.shown) return true;
    await pause(page, 400);
  }
  return false;
}

async function unlockWith(page, password) {
  // After a wrong try the button stays disabled for a moment, to slow down guessing.
  await page.until(`!document.querySelector(${JSON.stringify(id('unlock'))}).disabled`);
  await page.type(id('unlock-input'), password);
  await page.click(id('unlock'));
}

let browser;
const profile = tmpDir('offline-authenticator-pages-');
const downloads = path.join(profile, '..', 'offline-authenticator-pages-downloads-' + path.basename(profile).slice(-6));
fs.mkdirSync(downloads, { recursive: true });
// Only this suite's own downloads count, and they are reported, never removed: whatever else
// appears in the folder while the tests run belongs to the person at the keyboard.
const OURS = /^offline-authenticator-backup-.*\.json$/;
const realDownloads = path.join(os.homedir(), 'Downloads');
const listRealDownloads = () => (fs.existsSync(realDownloads) ? fs.readdirSync(realDownloads) : []);
const realBefore = new Set(listRealDownloads().filter((name) => OURS.test(name)));
await guard('pages', async () => {
  browser = await launch({ profile, downloads });

  // ------------------------------------------------------------------ first-time setup
  const page = await openFile(browser, 'popup.html');
  await page.until(exists(id('setup-continue')));
  const consent = await page.run(text(id('view')));
  check('first run shows the disclosure before anything else', /加密保存在这台设备上/.test(consent) && /无法连接网络/.test(consent) && /不需要登录/.test(consent) && (await page.run(count(id('pw1')))) === 0);
  check('the page is in Chinese', (await page.run('document.documentElement.lang')) === 'zh-CN');
  await page.click(id('setup-continue'));
  await page.until(exists(id('pw1')));
  check('the first password field has the focus', (await page.run('document.activeElement.dataset.testid')) === 'pw1');
  check('password fields do not spell-check or auto-complete', (await page.run('[...document.querySelectorAll("input[type=password]")].every((el) => el.getAttribute("autocomplete") === "off" && el.getAttribute("spellcheck") === "false")')));

  await page.type(id('pw1'), 'short');
  await page.type(id('pw2'), 'short');
  await page.click(id('setup-continue'));
  check('a password under 8 characters is refused', (await page.run(text(id('error')))) === '至少要 8 个字符。' && (await page.run(exists(id('setup-finish')))) === false);
  await page.type(id('pw1'), 'password1');
  await page.type(id('pw2'), 'password1');
  await page.click(id('setup-continue'));
  check('a common password is refused', (await page.run(text(id('error')))) === '这个密码在常见密码表里，换一个吧。');
  for (const disguised of ['Password1!', 'password123!', 'ＰＡＳＳＷＯＲＤ', ' password ', '12345678', 'passw0rd', 'TrustNo1']) {
    await page.type(id('pw1'), disguised);
    await page.type(id('pw2'), disguised);
    await page.click(id('setup-continue'));
    check(`a common password in disguise is refused: ${disguised}`, (await page.run(text(id('error')))) === '这个密码在常见密码表里，换一个吧。' && (await page.run(exists(id('setup-finish')))) === false);
  }
  await page.type(id('pw1'), '\u{1ab0}' + MASTER);
  await page.type(id('pw2'), '\u{1ab0}' + MASTER);
  await page.click(id('setup-continue'));
  check('a mark from a Unicode block that is still being filled in is refused', (await page.run(text(id('error')))) === '密码里有 Unicode 中还在扩充的字符区的字符，换用普通的字母吧。');
  await page.type(id('pw1'), MASTER);
  await page.type(id('pw2'), MASTER + 'x');
  await page.click(id('setup-continue'));
  check('two different passwords are refused', (await page.run(text(id('error')))) === '两次输入的不一样。');
  await page.type(id('pw2'), MASTER);
  await page.click(id('setup-continue'));
  await page.until(exists(id('setup-finish')));
  check('a good password leads to the lock policy step', (await page.run(count('[name=lock]'))) === 3 && (await page.run('(document.querySelector("[name=lock]:checked") || {}).value')) === 'untilExit');
  await page.click(id('lock-idle15'));
  await page.click(id('setup-finish'));
  await page.until(exists(id('search')));
  check('setup ends in the list, with a note that the password is set', (await page.run(text(id('status')))).startsWith('主密码已设置'));
  check('the empty list says how to add an account', (await page.run(text(id('empty')))) === '还没有账号。点下面的按钮添加。' && (await page.run(count(ROW))) === 0);

  // ------------------------------------------------------------------ adding accounts
  await page.click(id('add-open'));
  await page.until(exists(id('secret')));
  check('the add form puts the focus on the secret, ready for a paste', (await page.run('document.activeElement.dataset.testid')) === 'secret');
  await page.type(id('secret'), 'not a secret!');
  await page.click(id('save'));
  check('text that cannot be a secret is refused', (await page.run(text(id('error')))) === '这不是密钥：只能有字母 A 到 Z 和数字 2 到 7。');
  await page.type(id('secret'), SEED10.slice(0, 15));
  await page.click(id('save'));
  check('a secret under 16 characters is refused', (await page.run(text(id('error')))) === '密钥的长度是 16 到 128 个字符。');
  await page.type(id('secret'), SEED10.toLowerCase());
  await page.click(id('save'));
  check('a secret without a name is refused', (await page.run(text(id('error')))) === '给这个账号起个名字。');
  await page.type(id('name'), 'GitHub:alice');
  await page.click(id('save'));
  await page.until(exists(ROW));
  check('a secret in lower case is added', (await page.run(count(ROW))) === 1 && (await page.run(text('.issuer'))) === 'GitHub' && (await page.run(text('.account'))) === 'alice');
  check('the row shows the right code', await codeIsRight(page, 0, SEED10));
  check('the footer confirms the add', (await page.run(text(id('status')))) === '已添加 GitHub alice');
  check('the row is a keyboard-operable button with a spoken label', (await page.run(`(() => { const r = document.querySelector(${JSON.stringify(ROW)}); return r.getAttribute('role') === 'button' && r.tabIndex === 0 && /^GitHub alice，验证码 \\d{3} \\d{3}，复制。$/.test(r.getAttribute('aria-label')); })()`)));   // the code itself is in the label, so a screen reader reads it

  await addAccount(page, null, 'otpauth://totp/ACME%20Co:bob@example.com?secret=' + SEED20 + '&issuer=ACME%20Co');
  check('an otpauth link fills in issuer and account', (await page.run(count(ROW))) === 2 && (await page.run(texts('.issuer'))).join('|') === 'GitHub|ACME Co' && (await page.run(texts('.account'))).join('|') === 'alice|bob@example.com');
  check('the otpauth row shows the right code', await codeIsRight(page, 1, SEED20));

  await addAccount(page, 'BigCo:carol', 'otpauth://totp/ignored:label?secret=' + SEED32 + '&algorithm=SHA256&digits=8&period=60');
  check('a typed name wins, the parameters of the link are kept', (await page.run(count(ROW))) === 3 && (await page.run(texts('.issuer')))[2] === 'BigCo' && (await page.run(texts('.account')))[2] === 'carol');
  check('an 8-digit code is shown in two halves and is the right one', await codeIsRight(page, 2, SEED32, { algorithm: 'SHA-256', digits: 8, period: 60 }, '\\d{4} \\d{4}'));

  await page.click(id('add-open'));
  await page.until(exists(id('secret')));
  await page.type(id('name'), 'Again:alice');
  await page.type(id('secret'), 'jbsw y3dp ehpk 3pxp');
  await page.click(id('save'));
  check('a secret that is already listed is refused, spacing and case aside', (await page.run(text(id('error')))) === '这个密钥已经在列表里了。');
  await page.type(id('secret'), 'otpauth://hotp/x?secret=' + SEED10);
  await page.click(id('save'));
  check('a hotp link is refused with a reason', (await page.run(text(id('error')))) === '不支持按次数计数的验证码（hotp）。');
  for (const [link, message] of [
    ['otpauth://totp/' + 'x'.repeat(90) + '?secret=' + SEED10, '名称的长度是 1 到 80 个字符。'],
    ['otpauth://totp/Evil%0Aalice?secret=' + SEED10, '名称里不能有换行或控制字符。'],
    ['otpauth://totp/Evil:alice?secret=' + SEED10 + '&issuer=%E2%80%AEevil', '名称里不能有换行或控制字符。'],
  ]) {
    await page.type(id('secret'), link);
    await page.click(id('save'));
    check(`a link whose name breaks the name rules is refused with a reason: ${message}`, (await page.run(text(id('error')))) === message && (await page.run(exists(id('search')))) === false);
  }
  await page.click(id('back'));
  await page.until(exists(id('search')));

  // ------------------------------------------------------------------ the list
  await stubClipboard(page);
  await page.type(id('search'), 'carol');
  check('typing filters the list', (await page.run(count(ROW + ':not([hidden])'))) === 1);
  await page.press('Enter');
  check('Enter copies the code of the selected row', (await copied(page)) === (await shownCode(page)));
  await page.type(id('search'), 'zzz');
  check('no match shows a hint and keeps the add button', (await page.run(count(ROW + ':not([hidden])'))) === 0 && (await page.run(exists(id('empty'))) && (await page.run(visible(id('add-open'))))));
  await page.press('Escape');
  check('Escape clears the filter', (await page.run(count(ROW + ':not([hidden])'))) === 3);
  await page.press('ArrowDown');
  await page.press('ArrowDown');
  check('ArrowDown twice selects the third row', (await page.run(`[...document.querySelectorAll(${JSON.stringify(ROW)})].findIndex((r) => r.classList.contains('selected'))`)) === 2);
  await page.press('ArrowUp');
  check('ArrowUp goes back to the second row', (await page.run(`[...document.querySelectorAll(${JSON.stringify(ROW)})].findIndex((r) => r.classList.contains('selected'))`)) === 1);

  // ------------------------------------------------------------------ edit, secret, delete, undo
  await page.click(id('edit'), 0);
  await page.until(exists(id('rename')));
  check('the edit form shows the account', (await page.run(`document.querySelector(${JSON.stringify(id('name'))}).value`)) === 'GitHub:alice');
  await page.type(id('name'), 'GitLab:alice');
  await page.click(id('rename'));
  await page.until(exists(id('search')));
  check('renaming is saved and confirmed', (await page.run(texts('.issuer')))[0] === 'GitLab' && (await page.run(text(id('status')))) === '已改名为 GitLab:alice');

  await page.click(id('edit'), 0);
  await page.until(exists(id('reveal')));
  check('the secret is not shown before the master password is given', (await page.run(exists(id('secret-value')))) === false && (await page.run(`document.querySelector(${JSON.stringify(id('view'))}).textContent.includes(${JSON.stringify(SEED10)})`)) === false);
  await page.click(id('reveal'));
  await page.until(exists(id('reveal-password')));
  await page.type(id('reveal-password'), 'wrong password');
  await page.click(id('reveal-verify'));
  await saysWrongPassword(page);
  check('a wrong master password does not reveal the secret', (await page.run(exists(id('secret-value')))) === false);
  check('the password field is emptied after a failed try', (await page.run(`document.querySelector(${JSON.stringify(id('reveal-password'))}).value`)) === '');
  await page.type(id('reveal-password'), MASTER);
  await page.click(id('reveal-verify'));
  await page.until(exists(id('secret-value')));
  check('the right master password reveals the secret and an otpauth link', (await page.run(text(id('secret-value')))) === SEED10 && (await page.run(text(id('otpauth')))) === 'otpauth://totp/GitLab%3Aalice?secret=' + SEED10 + '&issuer=GitLab');

  await page.click(id('delete'));
  check('the first click on Delete only arms it', (await page.run(`document.querySelector(${JSON.stringify(id('delete'))}).dataset.armed`)) === 'true' && (await page.run(text(id('delete')))) === '再点一次确认删除');
  await page.click(id('delete'));
  await page.until(`${count(ROW)} === 2`);
  check('the second click deletes, with an Undo button', (await page.run(text(id('status')))) === '已删除 GitLab alice' && (await page.run(exists(id('undo')))));
  check('after a deletion the focus is on the Undo button, where a keyboard user finds it at once', (await page.run('document.activeElement.dataset.testid')) === 'undo');
  await page.click(id('undo'));
  await page.until(`${count(ROW)} === 3`);
  await page.run(`document.querySelectorAll(${JSON.stringify(ROW)})[0].querySelector(${JSON.stringify(id('edit'))}).focus()`);
  await page.press('Enter');
  check('Enter on the edit button opens the edit view; it does not copy', (await page.run(exists(id('rename')))) && (await page.run(exists(id('secret-value')))) === false);
  await page.click(id('back'));
  await page.until(exists(id('search')));
  await page.run(`document.querySelectorAll(${JSON.stringify(ROW)})[0].focus()`);
  await page.press('ArrowDown');
  check('the arrow keys move through the rows once one of them has the focus',
    (await page.run('document.activeElement.dataset.testid')) === 'row'
    && (await page.run('document.activeElement.dataset.id')) === (await page.run(`document.querySelectorAll(${JSON.stringify(ROW)})[1].dataset.id`)));
  check('Undo puts the account back', (await page.run(texts('.account'))).join('|') === 'alice|bob@example.com|carol');

  check('after three accounts a backup is suggested once', await page.run(visible(id('backup-hint'))));
  await page.click(id('backup-dismiss'));
  await pause(page, 200);
  check('the backup hint can be dismissed', (await page.run(exists(id('backup-hint')))) === false);

  // ------------------------------------------------------------------ locking
  await page.click(id('lock'));
  await page.until(exists(id('unlock-input')));
  check('the lock button locks the vault and hides every account', (await page.run(count(ROW))) === 0 && (await page.run(`document.body.textContent.includes('carol')`)) === false);
  await unlockWith(page, 'wrong password');
  await saysWrongPassword(page);
  check('a wrong master password is refused', (await page.run(exists(id('unlock-input')))) && (await page.run(count(ROW))) === 0);
  check('the password field is emptied after a failed try', (await page.run(`document.querySelector(${JSON.stringify(id('unlock-input'))}).value`) === ''));
  await unlockWith(page, MASTER);
  await page.until(exists(ROW));
  check('the right master password unlocks the vault', (await page.run(count(ROW))) === 3);

  // The shortcut locks from any view, not only while the filter box has the focus.
  await page.click(id('add-open'));
  await page.until(exists(id('secret')));
  await page.press('L', 2);   // Ctrl+L
  await page.until(exists(id('unlock-input')));
  check('Ctrl+L locks from inside a form', (await page.run(exists(id('save')))) === false && (await page.run(count(ROW))) === 0);
  await unlockWith(page, MASTER);
  await page.until(exists(ROW));
  check('the vault unlocks again afterwards', (await page.run(count(ROW))) === 3);
  await page.press('L', 3);   // Ctrl+Alt+L is what AltGr+L arrives as on Windows and Linux: "ł" on a Polish keyboard
  await pause(page, 400);
  check('AltGr+L does not lock the vault', (await page.run(count(ROW))) === 3 && (await page.run(exists(id('unlock-input')))) === false);

  // ------------------------------------------------------------------ reset
  await page.click(id('lock'));
  await page.until(exists(id('unlock-input')));
  await page.click(id('reset-start'));
  await page.until(exists(id('reset-word')));
  const confirmDisabled = () => page.run(`document.querySelector(${JSON.stringify(id('reset-confirm'))}).disabled`);
  check('resetting asks for a typed word first, and the button is disabled until then',
    (await confirmDisabled()) && (await page.run(exists(id('setup-continue')))) === false);
  await page.type(id('reset-word'), '删');
  check('the wrong word keeps the button disabled', (await confirmDisabled()));
  await page.type(id('reset-word'), '删除');
  await page.until(`!document.querySelector(${JSON.stringify(id('reset-confirm'))}).disabled`);
  await page.press('Enter');   // in the word field, as a keyboard user would
  await page.until(exists(id('setup-continue')));
  check('resetting returns to the first screen with nothing left', (await page.run(count(ROW))) === 0 && (await page.run(exists(id('setup-consent')))));

  // ------------------------------------------------------------------ the lock policies
  const always = await openFile(browser, 'popup.html');
  await setUp(always, { lock: 'always' });
  // The password was just typed twice to set it, so the vault opens right away; it asks again next time.
  check('with the every-time policy the vault opens right after setup, without asking again',
    (await always.run(exists(id('search')))) && (await always.run(count(ROW))) === 0 && (await always.run(exists(id('unlock-input')))) === false);
  await addAccount(always, 'GitHub:alice', SEED10);
  check('with the every-time policy the vault stays unlocked while the popup is open', (await always.run(count(ROW))) === 1);
  await always.click(id('lock'));
  await always.until(exists(id('unlock-input')));
  await unlockWith(always, MASTER);
  await always.until(exists(ROW));
  check('with the every-time policy the master password is asked for again after locking', (await always.run(count(ROW))) === 1);
  await always.close();

  check('no exception was thrown in the popup', page.exceptions().length === 0, page.exceptions());

  // ------------------------------------------------------------------ English
  const english = await openFile(browser, 'popup.html', { locale: 'en' });
  await english.until(exists(id('setup-continue')));
  check('the English interface is complete', (await english.run(text(id('view')))).startsWith('Before you start') && (await english.run('document.documentElement.lang')) === 'en');
  await setUp(english);
  await addAccount(english, 'GitHub:alice', SEED10);
  check('the English interface works end to end', (await english.run(count(ROW))) === 1 && (await english.run(text(id('status')))) === 'Added GitHub alice');
  await english.click(id('edit'), 0);
  await english.until(exists(id('reveal')));
  check('English text is shown in the edit form', (await english.run(`document.querySelector(${JSON.stringify(id('view'))}).textContent.includes('Show secret')`)));
  check('no exception was thrown in the English popup', english.exceptions().length === 0, english.exceptions());
  await english.close();

  // ------------------------------------------------------------------ a long list inside Chrome's popup limit
  // Chrome shows a popup at most 600px high. With many accounts the list alone must scroll, and
  // the footer, with its Undo button, must stay in view.
  const many = await openFile(browser, 'popup.html');
  await setUp(many);
  const secretFor = (i) => 'AAAAAAAA' + String.fromCharCode(66 + i) + 'BAAAAAA';   // 16 Base32 letters, a valid seed
  for (let i = 0; i < 12; i++) await addAccount(many, 'Service' + i + ':user', secretFor(i));
  await many.send('Emulation.setDeviceMetricsOverride', { width: 368, height: 600, deviceScaleFactor: 1, mobile: false });
  await many.run('window.scrollTo(0, 0)');
  const geometry = await many.run(`(() => { const list = document.querySelector(${JSON.stringify(id('list'))}); const footer = document.querySelector('footer').getBoundingClientRect();
    return { page: document.documentElement.scrollHeight, footerBottom: footer.bottom, listScrolls: list.scrollHeight > list.clientHeight, rows: document.querySelectorAll(${JSON.stringify(ROW)}).length }; })()`);
  check('with twelve accounts the popup fits in 600px: the list scrolls and the footer stays in view',
    geometry.page <= 600 && geometry.footerBottom <= 600 && geometry.listScrolls && geometry.rows === 12, geometry);
  await many.send('Emulation.clearDeviceMetricsOverride');
  // The list holds at most a thousand accounts; the thousand-and-first is refused with a reason.
  const secretAt = (i) => 'AAAAAA' + String.fromCharCode(65 + Math.floor(i / 676) % 26) + 'AAA' + String.fromCharCode(65 + Math.floor(i / 26) % 26) + 'AAA' + String.fromCharCode(65 + (i % 26)) + 'A';
  const thousand = Array.from({ length: 1000 }, (_, i) => ({ id: 'a' + String(i).padStart(15, '0'), name: 'Service' + i + ':user', secret: secretAt(i) }));
  await many.run(`(async () => { const vault = await MFA_STORE.getVault(); const key = await MFA_STORE.unlockedKey(vault, await MFA_STORE.getPrefs());
    const accounts = ${JSON.stringify(thousand)}.map((account) => MFA_VAULT.normalizeAccount(account));
    return !!(await MFA_STORE.writeAccounts(key, vault, accounts)); })()`);
  await many.click(id('lock'));   // storage in this suite is memory only, so the page is rebuilt by locking and unlocking
  await many.until(exists(id('unlock-input')));
  await unlockWith(many, MASTER);
  await many.until(`${count(ROW)} === 1000`);
  await many.click(id('add-open'));
  await many.until(exists(id('secret')));
  await many.type(id('name'), 'Service1000:user');
  await many.type(id('secret'), 'MFRGGZDFMZTWQ2LK');
  await many.click(id('save'));
  check('the thousand-and-first account is refused with a reason', (await many.run(text(id('error')))) === '最多只能保存 1000 个账号。' && (await many.run(exists(id('secret')))));
  await many.click(id('back'));
  await many.until(exists(id('search')));
  await many.close();

  // ------------------------------------------------------------------ the manage page without an extension
  const manage = await openFile(browser, 'manage.html', { width: 680 });
  await manage.until(exists(id('view') + ' h2'));
  check('the manage page explains that setup happens in the popup', (await manage.run(text(id('view')))).includes('请点一下工具栏里的扩展图标'));
  check('no exception was thrown in the manage page', manage.exceptions().length === 0, manage.exceptions());
  await manage.close();
  await page.close();

  // ------------------------------------------------------------------ the manage page with a vault (storage emulated)
  const seeder = await openFile(browser, 'popup.html', { seed: {} });
  await setUp(seeder);
  await addAccount(seeder, 'GitHub:alice', SEED10);
  const seed = { local: await seeder.run('chrome.storage.local.get(null)'), session: await seeder.run('chrome.storage.session.get(null)') };
  await seeder.close();
  const full = await openFile(browser, 'manage.html', { width: 680, seed });
  await full.until(exists(id('export-start')));
  check('the manage page sets the language and the title of its document', (await full.run('document.documentElement.lang + "|" + document.title')) === 'zh-CN|离线验证器');
  await full.press('L', 2);   // Ctrl+L
  await full.until(exists(id('unlock-input')));
  check('Ctrl+L locks the manage page as well', (await full.run(count('h2'))) === 1);
  await full.type(id('unlock-input'), 'wrong password');
  await full.click(id('unlock'));
  await full.until(`${text(id('error'))} === '主密码不对。'`);
  check('after a wrong password the manage page too makes the next try wait', (await full.run(`document.querySelector(${JSON.stringify(id('unlock'))}).disabled`)));
  await full.until(`!document.querySelector(${JSON.stringify(id('unlock'))}).disabled`);
  await unlockWith(full, MASTER);
  await full.until(exists(id('export-start')));
  await full.click(id('export-start'));
  await full.until(exists(id('export-password')));
  await full.type(id('export-password'), MASTER);
  await full.click(id('export-confirm'));
  await full.until(`${text(id('status'))} !== ''`);
  check('after an export the focus is on the line that says so', (await full.run('document.activeElement.dataset.testid')) === 'status');
  const letter = (n) => String.fromCharCode(65 + (n % 26));
  const letters = (i) => 'AAAAAA' + letter(Math.floor(i / 676)) + 'AAA' + letter(Math.floor(i / 26)) + 'AAA' + letter(i) + 'A';   // 16 letters A-Z: a valid, distinct seed
  const tooMany = Array.from({ length: 1001 }, (_, i) => 'otpauth://totp/Service' + i + ':user?secret=' + letters(i)).join('\n');
  await full.run(`document.querySelectorAll(${JSON.stringify(id('status'))})[0].blur()`);
  await full.type(id('import-text'), tooMany);
  await full.click(id('import-parse'));
  await full.until(`${texts(id('error'))}.includes('最多只能保存 1000 个账号。')`);   // each section has its own error line
  check('a list that would grow past a thousand accounts is refused with a reason, not as a damaged file', (await full.run(exists(id('import-summary')))) === false);
  await new Promise((resolve) => setTimeout(resolve, 1500));   // a download lands a moment after the click
  const leaked = listRealDownloads().filter((name) => OURS.test(name) && !realBefore.has(name));
  check('no backup was downloaded into the real Downloads folder', leaked.length === 0, leaked);
  check('the export of this suite landed in the folder of the test browser', fs.readdirSync(downloads).some((name) => OURS.test(name)));
  check('no exception was thrown in the manage page with a vault', full.exceptions().length === 0, full.exceptions());
  await full.close();
});

if (browser) {
  await browser.kill();
  fs.rmSync(profile, { recursive: true, force: true });
  fs.rmSync(downloads, { recursive: true, force: true });
}
finish('pages');

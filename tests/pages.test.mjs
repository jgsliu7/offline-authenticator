// The popup and the manage page, opened as plain files with the extension APIs stubbed.
//
// Every page is opened with the storage emulated from a snapshot, so that a second page can be shown
// the data a first one created: the storage does not deliver change events here, so a page that must
// see another page's change is opened again from a fresh snapshot.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { launch, openFile, tmpDir, byTestid as id, exists, visible, hidden, text, texts, count, EXT } from './harness.mjs';
import { check, finish, guard } from './check.mjs';
import { nodeDecrypt } from './referee.mjs';
import { SEED10, SEED20, SEED32, MASTER } from './samples.mjs';

vm.runInThisContext(fs.readFileSync(path.join(EXT, 'totp.js'), 'utf8'));
const T = globalThis.MFA_TOTP;

const ROW = id('row');
const CODE = id('code');
const pause = (page, ms) => page.run(`new Promise((resolve) => setTimeout(resolve, ${ms}))`);
const SETTLED = exists(id('search')) + ' || ' + exists(id('unlock-input')) + ' || ' + exists(id('setup-continue'));
const MANAGE_SETTLED = exists(id('export-start')) + ' || ' + exists(id('unlock-input')) + ' || ' + exists(id('view') + ' h2');

// Stands in for the clipboard so the tests can see what would have been written.
const stubClipboard = (page) => page.run("Object.defineProperty(navigator.clipboard, 'writeText', { configurable: true, value: async (value) => { window.__copied = value; } }); true");
const copied = (page) => page.run('window.__copied');
const WRONG = '主密码不对。';
const shownCode = (page) => page.run(`document.querySelector(${JSON.stringify(ROW + ':not([hidden]) ' + CODE)}).textContent.replace(/ /g, '')`);
const saysWrongPassword = (page) => page.until(`[...document.querySelectorAll(${JSON.stringify(id('error'))})].some((el) => el.textContent === ${JSON.stringify(WRONG)})`);
const hasLockButton = (page) => page.run(exists(id('lock')));

// What a page holds, for opening the next page on the same data.
const snapshot = async (page) => ({ local: await page.run('chrome.storage.local.get(null)'), session: await page.run('chrome.storage.session.get(null)') });
const openPopup = async (seed, locale = 'zh_CN') => {
  const page = await openFile(browser, 'popup.html', { locale, seed });
  await page.until(SETTLED);
  return page;
};
const openManage = async (seed, locale = 'zh_CN') => {
  const page = await openFile(browser, 'manage.html', { locale, width: 680, seed });
  await page.until(MANAGE_SETTLED);
  return page;
};
// Agrees to the disclosure, which is all the first run asks for.
async function agree(page) {
  await page.until(exists(id('setup-continue')));
  await page.click(id('setup-continue'));
  await page.until(exists(id('search')));
}
// Sets a master password on the manage page, where it is an option.
async function setMasterPassword(manage, password) {
  await manage.until(exists(id('password-set')));
  await manage.type(id('new-password'), password);
  await manage.type(id('repeat-password'), password);
  await manage.click(id('password-set'));
  await manage.until(exists(id('lock-untilExit')));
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
let completed = false;   // the suite ran to its end, which the checks after the guard want to know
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

  // ------------------------------------------------------------------ first run: one screen, no password
  let page = await openPopup({});
  await page.until(exists(id('setup-continue')));
  const consent = await page.run(text(id('view')));
  check('first run shows the disclosure before anything else', /电脑登录保护/.test(consent) && /无法连接网络/.test(consent) && /不需要登录/.test(consent) && /主密码/.test(consent));
  check('the page is in Chinese', (await page.run('document.documentElement.lang')) === 'zh-CN');
  await page.click(id('setup-continue'));
  await page.until(exists(id('search')));
  check('agreeing is all it takes: no password is asked for', (await page.run(count('input[type=password]'))) === 0 && (await page.run(exists(id('setup-continue')))) === false);
  check('setup ends in the list with a note', (await page.run(text(id('status')))).startsWith('准备好了') && (await page.run(text(id('empty')))) === '还没有账号。点下面的按钮添加。');
  check('without a master password there is nothing to lock: no lock button', (await hasLockButton(page)) === false);
  check('the vault is kept with a random secret beside it, and the key is in the session',
    typeof (await page.run('MFA_STORE.getDeviceSecret()')) === 'string'
    && (await page.run('(async () => !!(await MFA_STORE.peekUnlockedKey(await MFA_STORE.getVault(), { lockPolicy: "untilExit" })))()')));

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
  check('the secret is not shown before it is asked for', (await page.run(exists(id('secret-value')))) === false);
  await page.click(id('reveal'));
  await page.until(exists(id('secret-value')));
  check('without a master password the secret is shown at once, with its link', (await page.run(text(id('secret-value')))) === SEED10
    && (await page.run(text(id('otpauth')))) === 'otpauth://totp/GitLab%3Aalice?secret=' + SEED10 + '&issuer=GitLab' && (await page.run(hidden(id('reveal-password')))));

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

  // ------------------------------------------------------------------ the manage page without a master password
  let manage = await openManage(await snapshot(page));
  await manage.until(exists(id('export-start')));
  check('the manage page sets the language and the title of its document', (await manage.run('document.documentElement.lang + "|" + document.title')) === 'zh-CN|离线验证器');
  check('without a master password there is no lock section and no lock button, and a form to set one',
    (await manage.run(count('[data-testid^="lock-"]'))) === 0 && (await hasLockButton(manage)) === false && (await manage.run(exists(id('password-set')))));
  await manage.press('L', 2);   // Ctrl+L
  await pause(manage, 400);
  check('with nothing to lock, the shortcut does nothing', (await manage.run(exists(id('export-start')))) && (await manage.run(exists(id('unlock-input')))) === false);
  check('setting a password is offered with the reason spelled out', (await manage.run(text(id('view')))).includes('不设主密码时，验证码只受你的电脑登录保护'));
  await manage.press('L', 3);   // AltGr+L
  await pause(manage, 200);
  check('AltGr+L does nothing either', (await manage.run(exists(id('export-start')))));

  // Export without a master password: a password for the file.
  await manage.click(id('export-start'));
  await manage.until(exists(id('export-password')));
  check('a backup asks for a password for the file', (await manage.run(exists(id('export-repeat')))) && (await manage.run(text(id('export-form')))).includes('这个备份的密码'));
  await manage.type(id('export-password'), 'short');
  await manage.click(id('export-confirm'));
  await manage.until(`${texts(id('error'))}.includes('至少要 8 个字符。')`);
  check('a short backup password is refused', (await manage.run(hidden(id('export-start')))));
  await manage.type(id('export-password'), MASTER);
  await manage.type(id('export-repeat'), MASTER + 'x');
  await manage.click(id('export-confirm'));
  await manage.until(`${texts(id('error'))}.includes('两次输入的不一样。')`);
  await manage.type(id('export-password'), MASTER);   // both fields are emptied after a refused try
  await manage.type(id('export-repeat'), MASTER);
  await manage.click(id('export-confirm'));
  await manage.until(`${text(id('status'))} !== ''`);
  check('after an export the focus is on the line that says so', (await manage.run('document.activeElement.dataset.testid')) === 'status');
  let exported;
  for (let i = 0; i < 40 && !exported; i++) {   // the file lands a moment after the click
    exported = fs.readdirSync(downloads).find((name) => OURS.test(name));
    if (!exported) await new Promise((resolve) => setTimeout(resolve, 150));
  }
  const exportedAccounts = exported ? JSON.parse(nodeDecrypt(MASTER, JSON.parse(fs.readFileSync(path.join(downloads, exported), 'utf8')))).accounts : null;
  check('the backup is sealed with the password chosen for it, and holds every account',
    exportedAccounts && exportedAccounts.map((a) => a.secret).join() === [SEED10, SEED20, SEED32].join());

  // Import: replacing needs no password when there is none.
  await manage.run(`document.querySelectorAll(${JSON.stringify(id('status'))})[0].blur()`);
  await manage.type(id('import-text'), 'otpauth://totp/Pasted:dan?secret=MFRGGZDFMZTWQ2LK');
  await manage.click(id('import-parse'));
  await manage.until(exists(id('import-summary')));
  await manage.click(id('import-replace'));
  check('replacing the list asks for no password when there is none', (await manage.run(hidden(id('import-replace-password'))))
    && (await manage.run('document.querySelectorAll(".choices")[0].querySelectorAll("small")[1].textContent')) === '删掉现在列表里的账号。');
  const letter = (n) => String.fromCharCode(65 + (n % 26));
  const letters = (i) => 'AAAAAA' + letter(Math.floor(i / 676)) + 'AAA' + letter(Math.floor(i / 26)) + 'AAA' + letter(i) + 'A';   // 16 letters A-Z: a valid, distinct seed
  const tooMany = Array.from({ length: 1001 }, (_, i) => 'otpauth://totp/Service' + i + ':user?secret=' + letters(i)).join('\n');
  await manage.type(id('import-text'), tooMany);
  await manage.click(id('import-parse'));
  await manage.until(`${texts(id('error'))}.includes('最多只能保存 1000 个账号。')`);   // each section has its own error line
  check('a list that would grow past a thousand accounts is refused with a reason, not as a damaged file',
    (await manage.run(texts(id('error')))).includes('最多只能保存 1000 个账号。') && (await manage.run(text(id('import-summary')))) === '将添加 1 个账号。');   // the earlier preview is left as it was

  // ------------------------------------------------------------------ setting a master password
  await manage.run(`document.querySelector(${JSON.stringify(id('export-start'))}).scrollIntoView()`);
  const refusePassword = async (value, message) => {
    await manage.type(id('new-password'), value);
    await manage.type(id('repeat-password'), value);
    await manage.click(id('password-set'));
    check(`refused as a master password: ${message} (${value})`, (await manage.run(texts(id('error')))).includes(message) && (await manage.run(exists(id('password-set')))));
  };
  await refusePassword('short', '至少要 8 个字符。');
  await refusePassword('password1', '这个密码在常见密码表里，换一个吧。');
  // The last two are a number with symbols added: its letters are nothing, so it is compared as
  // its digits too.
  for (const disguised of ['Password1!', 'password123!', 'ＰＡＳＳＷＯＲＤ', ' password ', '12345678', 'passw0rd', 'TrustNo1', '12345678!', '1234567890!@#$']) {
    await refusePassword(disguised, '这个密码在常见密码表里，换一个吧。');
  }
  await refusePassword('\u{1ab0}' + MASTER, '密码里有 Unicode 中还在扩充的字符区的字符，换用普通的字母吧。');
  await manage.type(id('new-password'), MASTER);
  await manage.type(id('repeat-password'), MASTER + 'x');
  await manage.click(id('password-set'));
  await manage.until(`${texts(id('error'))}.includes('两次输入的不一样。')`);
  check('two different passwords are refused', (await manage.run(exists(id('password-set')))));
  await manage.type(id('repeat-password'), MASTER);
  await manage.click(id('password-set'));
  await manage.until(exists(id('lock-untilExit')));
  check('setting a master password brings the lock controls and says so',
    (await hasLockButton(manage)) && (await manage.run(text(id('notice')))) === '主密码已设置，以后都会问它。'
    && (await manage.run('document.querySelector(".choice input:checked").value')) === 'untilExit');
  check('the random secret beside the vault is gone, and the accounts are all still there',
    (await manage.run('MFA_STORE.getDeviceSecret()')) === null
    && (await manage.run('(async () => { const vault = await MFA_STORE.getVault(); const key = await MFA_STORE.unlockedKey(vault, await MFA_STORE.getPrefs()); return (await MFA_VAULT.open(key, vault)).payload.accounts.length; })()')) === 3);
  const protectedState = await snapshot(manage);
  await manage.close();

  // ------------------------------------------------------------------ with a master password
  page = await openPopup(protectedState);
  check('the popup now has a lock button', (await hasLockButton(page)));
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
  await page.click(id('back'));
  await page.until(exists(id('search')));

  // ------------------------------------------------------------------ locking
  await page.click(id('lock'));
  await page.until(exists(id('unlock-input')));
  check('the lock button locks the vault and hides every account', (await page.run(count(ROW))) === 0 && (await page.run(`document.body.textContent.includes('carol')`)) === false);
  await unlockWith(page, 'wrong password');
  await saysWrongPassword(page);
  check('a wrong master password is refused', (await page.run(exists(id('unlock-input')))) && (await page.run(count(ROW))) === 0);
  check('the password field is emptied after a failed try', (await page.run(`document.querySelector(${JSON.stringify(id('unlock-input'))}).value`)) === '');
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

  // ------------------------------------------------------------------ the manage page with a master password
  manage = await openManage(await snapshot(page));
  await manage.until(exists(id('export-start')));
  check('with a master password the manage page has the lock controls and a form to change it', (await hasLockButton(manage)) && (await manage.run(exists(id('password-save')))) && (await manage.run(exists(id('password-remove')))) && (await manage.run(exists(id('password-set'))) === false));
  await manage.press('L', 2);   // Ctrl+L
  await manage.until(exists(id('unlock-input')));
  check('Ctrl+L locks the manage page as well', (await manage.run(count('h2'))) === 1);
  await manage.type(id('unlock-input'), 'wrong password');
  await manage.click(id('unlock'));
  await manage.until(`${text(id('error'))} === '主密码不对。'`);
  check('after a wrong password the manage page too makes the next try wait', (await manage.run(`document.querySelector(${JSON.stringify(id('unlock'))}).disabled`)));
  await manage.until(`!document.querySelector(${JSON.stringify(id('unlock'))}).disabled`);
  await unlockWith(manage, MASTER);
  await manage.until(exists(id('export-start')));
  await manage.click(id('export-start'));
  await manage.until(exists(id('export-password')));
  check('with a master password the backup is sealed with it, after asking for it: no second field', (await manage.run(exists(id('export-repeat')))) === false && (await manage.run(text(id('export-form')))).includes('主密码'));
  await manage.type(id('export-password'), MASTER);
  await manage.click(id('export-confirm'));
  await manage.until(`${text(id('status'))} !== ''`);
  await manage.run(`document.querySelectorAll(${JSON.stringify(id('status'))})[0].blur()`);

  // The lock policy: "every time" locks each new popup at once.
  await manage.click(id('lock-always'));
  await manage.until(exists(id('unlock-input')));
  const alwaysState = await snapshot(manage);
  const always = await openPopup(alwaysState);
  check('with the every-time policy a new popup starts locked', (await always.run(exists(id('unlock-input')))) && (await always.run(count(ROW))) === 0);
  await unlockWith(always, MASTER);
  await always.until(exists(ROW));
  check('and the master password opens it', (await always.run(count(ROW))) === 3);
  await always.click(id('lock'));
  await always.until(exists(id('unlock-input')));
  check('with the every-time policy the master password is asked for again after locking', (await always.run(count(ROW))) === 0);
  await always.close();

  // Back to the default policy, then: removing the master password asks for it.
  await unlockWith(manage, MASTER);
  await manage.until(exists(id('password-remove')));
  await manage.click(id('lock-untilExit'));
  await manage.until(`${texts(id('status'))}[3] === '已保存。'`);
  await manage.type(id('remove-password'), 'wrong password');
  await manage.click(id('password-remove'));
  await manage.until(`${texts(id('error'))}.includes('主密码不对。')`);
  check('a wrong password cannot remove the master password', (await manage.run(exists(id('password-remove')))));
  await manage.type(id('remove-password'), MASTER);
  await manage.click(id('password-remove'));
  await manage.until(exists(id('password-set')));
  check('removing the master password takes the lock controls away and says what protects the codes now',
    (await hasLockButton(manage)) === false && (await manage.run(count('[data-testid^="lock-"]'))) === 0
    && (await manage.run(text(id('notice')))) === '主密码已去掉，验证码只受你的电脑登录保护。' && typeof (await manage.run('MFA_STORE.getDeviceSecret()')) === 'string');
  const openState = await snapshot(manage);
  await manage.close();
  page = await openPopup(openState);
  check('after removing the master password the popup has no lock button, and shows a secret at once',
    (await hasLockButton(page)) === false && (await page.run(count(ROW))) === 3);
  await page.click(id('edit'), 0);
  await page.until(exists(id('reveal')));
  await page.click(id('reveal'));
  await page.until(exists(id('secret-value')));
  check('the secret is shown without a password again', (await page.run(text(id('secret-value')))) === SEED10 && (await page.run(hidden(id('reveal-password')))));
  await page.click(id('back'));
  await page.until(exists(id('search')));

  // ------------------------------------------------------------------ reset, from the lock screen of a vault with a master password
  manage = await openManage(await snapshot(page));
  await setMasterPassword(manage, MASTER);
  page = await openPopup(await snapshot(manage));
  await manage.close();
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
  check('resetting returns to the first screen with nothing left, the secret beside the vault included',
    (await page.run(count(ROW))) === 0 && (await page.run(exists(id('setup-consent'))))
    && JSON.stringify(await page.run('(async () => [await MFA_STORE.getVault(), await MFA_STORE.getDeviceSecret()])()')) === '[null,null]');

  // ------------------------------------------------------------------ English
  const english = await openPopup({}, 'en');
  await english.until(exists(id('setup-continue')));
  check('the English interface is complete', (await english.run(text(id('view')))).startsWith('Before you start') && (await english.run('document.documentElement.lang')) === 'en');
  await agree(english);
  await addAccount(english, 'GitHub:alice', SEED10);
  check('the English interface works end to end', (await english.run(count(ROW))) === 1 && (await english.run(text(id('status')))) === 'Added GitHub alice');
  await english.click(id('edit'), 0);
  await english.until(exists(id('reveal')));
  check('English text is shown in the edit form', (await english.run(`document.querySelector(${JSON.stringify(id('view'))}).textContent.includes('Show secret')`)));
  check('no exception was thrown in the English popup', english.exceptions().length === 0, english.exceptions());
  await english.close();
  const englishManage = await openManage({}, 'en');
  check('the English manage page says that setup happens in the popup', (await englishManage.run(text(id('view')))).includes('Click the extension icon in the toolbar'));
  check('no exception was thrown in the English manage page', englishManage.exceptions().length === 0, englishManage.exceptions());
  await englishManage.close();

  // ------------------------------------------------------------------ a long list inside Chrome's popup limit
  // Chrome shows a popup at most 600px high. With many accounts the list alone must scroll, and
  // the footer, with its Undo button, must stay in view. The accounts are written through a first
  // page and the list is opened on them: a page cannot be rebuilt here, as storage sends no events.
  const seeder = await openPopup({});
  await agree(seeder);
  const secretFor = (i) => 'AAAAAAAA' + String.fromCharCode(66 + i) + 'BAAAAAA';   // 16 Base32 letters, a valid seed
  for (let i = 0; i < 12; i++) await addAccount(seeder, 'Service' + i + ':user', secretFor(i));
  const many = await openPopup(await snapshot(seeder));
  await many.until(`${count(ROW)} === 12`);
  await many.send('Emulation.setDeviceMetricsOverride', { width: 368, height: 600, deviceScaleFactor: 1, mobile: false });
  await many.run('window.scrollTo(0, 0)');
  const geometry = await many.run(`(() => { const list = document.querySelector(${JSON.stringify(id('list'))}); const footer = document.querySelector('footer').getBoundingClientRect();
    return { page: document.documentElement.scrollHeight, footerBottom: footer.bottom, listScrolls: list.scrollHeight > list.clientHeight, rows: document.querySelectorAll(${JSON.stringify(ROW)}).length }; })()`);
  check('with twelve accounts the popup fits in 600px: the list scrolls and the footer stays in view',
    geometry.page <= 600 && geometry.footerBottom <= 600 && geometry.listScrolls && geometry.rows === 12, geometry);
  await many.send('Emulation.clearDeviceMetricsOverride');
  await many.close();
  // The list holds at most a thousand accounts; the thousand-and-first is refused with a reason.
  const secretAt = (i) => 'AAAAAA' + letter(Math.floor(i / 676)) + 'AAA' + letter(Math.floor(i / 26)) + 'AAA' + letter(i) + 'A';
  const thousand = Array.from({ length: 1000 }, (_, i) => ({ id: 'a' + String(i).padStart(15, '0'), name: 'Service' + i + ':user', secret: secretAt(i) }));
  await seeder.run(`(async () => { const vault = await MFA_STORE.getVault(); const key = await MFA_STORE.unlockedKey(vault, await MFA_STORE.getPrefs());
    const accounts = ${JSON.stringify(thousand)}.map((account) => MFA_VAULT.normalizeAccount(account));
    return !!(await MFA_STORE.writeAccounts(key, vault, accounts)); })()`);
  const full = await openPopup(await snapshot(seeder));
  await full.until(`${count(ROW)} === 1000`);
  await seeder.close();
  await full.click(id('add-open'));
  await full.until(exists(id('secret')));
  await full.type(id('name'), 'Service1000:user');
  await full.type(id('secret'), 'MFRGGZDFMZTWQ2LK');
  await full.click(id('save'));
  check('the thousand-and-first account is refused with a reason', (await full.run(text(id('error')))) === '最多只能保存 1000 个账号。' && (await full.run(exists(id('secret')))));
  await full.click(id('back'));
  await full.until(exists(id('search')));
  check('no exception was thrown in the long lists', full.exceptions().length === 0, full.exceptions());
  await full.close();

  // ------------------------------------------------------------------ the manage page without a vault
  const bare = await openManage({});
  check('the manage page explains that setup happens in the popup', (await bare.run(text(id('view')))).includes('请点一下工具栏里的扩展图标'));
  check('no exception was thrown in the manage page without a vault', bare.exceptions().length === 0, bare.exceptions());
  await bare.close();
  await page.close();

  // ------------------------------------------------------------------ replacing the list, clicked through to the end
  // A page can hide the password field and still ask for the password when the button is pressed.
  const replacer = await openManage(openState);
  await replacer.type(id('import-text'), 'otpauth://totp/Pasted:dan?secret=MFRGGZDFMZTWQ2LK');
  await replacer.click(id('import-parse'));
  await replacer.until(exists(id('import-summary')));
  await replacer.click(id('import-replace'));
  await replacer.click(id('import-confirm'));
  await replacer.until(`${texts(id('status'))}[1] === '已导入 1 个账号。'`);
  check('without a master password, replacing the list goes through with no password asked',
    (await replacer.run('(async () => { const vault = await MFA_STORE.getVault(); const key = await MFA_STORE.unlockedKey(vault, await MFA_STORE.getPrefs()); return (await MFA_VAULT.open(key, vault)).payload.accounts.map((a) => a.secret).join(); })()')) === 'MFRGGZDFMZTWQ2LK'
    && (await replacer.run(hidden(id('import-replace-password')))) === true);
  await replacer.close();
  completed = true;
});

// Outside the guard, so that a harness error in the suite cannot skip them: this is the check for
// the run that went wrong.
await new Promise((resolve) => setTimeout(resolve, 1500));   // a download lands a moment after the click
const leaked = listRealDownloads().filter((name) => OURS.test(name) && !realBefore.has(name));
check('no backup was downloaded into the real Downloads folder', leaked.length === 0, leaked);
if (completed) check('the export of this suite landed in the folder of the test browser', fs.readdirSync(downloads).some((name) => OURS.test(name)));

if (browser) {
  await browser.kill();
  fs.rmSync(profile, { recursive: true, force: true });
  fs.rmSync(downloads, { recursive: true, force: true });
}
finish('pages');

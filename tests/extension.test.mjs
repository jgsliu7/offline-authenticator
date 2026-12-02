// The extension installed for real in a test browser, through Chrome's DevTools pipe.
//
// This is where things are proved that a plain page cannot show: Chrome accepts the manifest, the
// content security policy blocks all network access, nothing decryptable reaches the disk, the vault
// stays unlocked across popups but not across browser restarts or extension reloads, copying works
// without a clipboard permission, and export and import work with real files.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { launchPipe, tmpDir, byTestid as id, exists, visible, hidden, text, texts, count, EXT, ROOT, sleep } from './harness.mjs';
import { check, finish, guard } from './check.mjs';
import { SEED10, SEED20, SEED32, SEED_URI, SEED_HALF20, SEED10X2, MASTER } from './samples.mjs';
import crypto from 'node:crypto';
import { nodeDecrypt, nodeEncrypt } from './referee.mjs';

// The interface follows the language of the browser, which differs between machines, so the
// expected texts are taken from the catalog the browser actually uses.
const catalogs = Object.fromEntries(['en', 'zh_CN'].map((locale) => [locale, JSON.parse(fs.readFileSync(path.join(EXT, '_locales', locale, 'messages.json'), 'utf8'))]));
const sayIn = (catalog, key, ...subs) => subs.reduce((s, value, index) => s.split('$' + (index + 1)).join(String(value)), catalog[key].message);
let say = () => { throw new Error('say() used before the language was known'); };
const ROW = id('row');
const NEW_MASTER = 'another long passphrase 42';
// What a change that stopped between its two steps leaves beside a password-protected vault: a
// secret that opens nothing. Made up for the test.
const LEFTOVER = Buffer.alloc(32, 0x5a).toString('base64');

const work = tmpDir('offline-authenticator-extension-');
const profile = path.join(work, 'profile');
const downloads = path.join(work, 'downloads');
fs.mkdirSync(profile, { recursive: true });
fs.mkdirSync(downloads, { recursive: true });
const realDownloads = path.join(os.homedir(), 'Downloads');
const listRealDownloads = () => (fs.existsSync(realDownloads) ? fs.readdirSync(realDownloads) : []);
// Only this suite's own downloads count, and they are reported, never removed: whatever else
// appears in the folder while the tests run belongs to the person at the keyboard.
const OURS = /^offline-authenticator-backup-.*\.json$/;
const realBefore = new Set(listRealDownloads().filter((name) => OURS.test(name)));

// Strings that exist in plaintext only inside the vault: sample secrets and account names.
const PRIVATE = [SEED10, SEED20, SEED32, SEED_URI, SEED_HALF20, SEED10X2, 'alice@example.com', 'bob@example.com'];

// Returns the files of the browser profile that contain any of the private strings.
async function foundOnDisk(extra = []) {
  await sleep(1500);   // give Chrome time to write
  const hits = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const file = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(file);
      else if (entry.isFile()) {
        let data;
        try {
          data = fs.readFileSync(file);
        } catch (e) {
          continue;   // locked or already gone
        }
        const haystack = data.toString('latin1');
        for (const needle of [...PRIVATE, ...extra]) if (needle && haystack.includes(needle)) hits.push(path.relative(profile, file));
      }
    }
  };
  walk(profile);
  return hits;
}

const opens = (envelope, password) => {
  try {
    return JSON.parse(nodeDecrypt(password, envelope)).accounts;
  } catch (e) {
    return null;
  }
};

// Agreeing to the disclosure is the whole first run.
async function setUp(page) {
  await page.until(exists(id('setup-continue')));
  await page.click(id('setup-continue'));
  await page.until(exists(id('search')));
}

async function addAccount(page, name, secret) {
  const before = await page.run(count(ROW));
  await page.click(id('add-open'));
  await page.until(exists(id('secret')));
  if (name !== null) await page.type(id('name'), name);
  await page.type(id('secret'), secret);
  await page.click(id('save'));
  await page.until(exists(id('search')));
  await page.until(`${count(ROW)} === ${before + 1}`);
}

// The page decides what to show after a few storage reads, so give it a moment to settle.
const settled = async (page) => {
  try {
    await page.until(exists(id('unlock-input')) + ' || ' + exists(ROW) + ' || ' + exists(id('search')) + ' || ' + exists(id('setup-continue')) + ' || ' + exists('h2'));
  } catch (e) {
    throw new Error('the page did not settle: ' + (await page.run('location.href')) + ' | ' + (await page.run('document.title')) + ' | ' + (await page.run('document.body && document.body.innerText.slice(0, 80)')), { cause: e });
  }
};

async function unlockWith(page, password) {
  await page.until(`${exists(id('unlock'))} && !document.querySelector(${JSON.stringify(id('unlock'))}).disabled`);
  await page.type(id('unlock-input'), password);
  await page.click(id('unlock'));
}

// Sections of the manage page in display order; each has one status line.
const EXPORT = 0;
const IMPORT = 1;
const statusOf = (page, section) => page.run(`${texts(id('status'))}[${section}]`);
// Unlocks the page if it is locked; a page that is open already may well be unlocked.
const ensureUnlocked = async (page, password) => {
  if (await page.run(exists(id('unlock-input')))) await unlockWith(page, password);
};
const storedVault = (page) => page.run("chrome.storage.local.get('vault').then((r) => r.vault)");
const storedAccounts = async (page, password) => opens(await storedVault(page), password);
// For a vault without a master password, the password is the random secret kept beside it.
const storedDevice = (page) => page.run("chrome.storage.local.get('device').then((r) => r.device)");
const deviceAccounts = async (page) => opens(await storedVault(page), await storedDevice(page));

async function downloadedBackup() {
  for (let i = 0; i < 100; i++) {
    const name = fs.readdirSync(downloads).find((file) => /^offline-authenticator-backup-.*\.json$/.test(file));
    if (name) return path.join(downloads, name);
    await sleep(150);
  }
  throw new Error('no backup was downloaded');
}

let browser;
let popupId;
const pageUrl = () => 'chrome-extension://' + popupId + '/popup.html';
const manageUrl = () => 'chrome-extension://' + popupId + '/manage.html';

await guard('extension', async () => {
  browser = await launchPipe({ profile, downloads });
  popupId = await browser.loadUnpacked(EXT);
  let popup = await browser.open(pageUrl());
  await settled(popup);

  // ------------------------------------------------------------------ manifest, policy, localization
  check('Chrome accepts the manifest and the extension runs', (await popup.run('location.protocol')) === 'chrome-extension:');
  const language = await popup.run('chrome.i18n.getUILanguage()');
  const catalog = catalogs[language.startsWith('zh') ? 'zh_CN' : 'en'];
  say = (key, ...subs) => sayIn(catalog, key, ...subs);
  const manifest = await popup.run('chrome.runtime.getManifest()');
  check('the extension asks for exactly one permission', JSON.stringify(manifest.permissions) === '["storage"]', manifest.permissions);
  check('the network is blocked by the content security policy', (await popup.run("fetch('https://example.com').then(() => 'allowed', (e) => 'blocked')")) === 'blocked');
  // Not only connections from scripts: nothing may be loaded from anywhere, in any way.
  const loaded = await popup.run(`new Promise((resolve) => {
    const timer = setTimeout(() => resolve('nothing reported'), 3000);
    document.addEventListener('securitypolicyviolation', (e) => { clearTimeout(timer); resolve(e.effectiveDirective); }, { once: true });
    new Image().src = 'https://example.com/offline-authenticator-test.png';
  })`);
  check('an image from the network is blocked as well, and reported as a violation', loaded === 'img-src', loaded);
  check('the name comes from the catalog in the browser\'s language', manifest.name === say('extName') && (await popup.run("chrome.i18n.getMessage('extName')")) === say('extName'));
  check('the first run shows the disclosure and asks for consent', (await popup.run(exists(id('setup-consent')))) && say('consentBody').length > 0);
  check('nothing private is on disk before anything was entered', (await foundOnDisk()).length === 0);

  // ------------------------------------------------------------------ setup and adding accounts
  await setUp(popup);
  check('setup creates a vault with the recommended iteration count', (await popup.run("chrome.storage.local.get('vault').then((r) => !!r.vault && r.vault.format === 'offline-authenticator-vault' && r.vault.kdf.iterations === 3100000)")));
  await addAccount(popup, 'GitHub:alice', SEED10);
  await addAccount(popup, null, 'otpauth://totp/ACME%20Co:bob@example.com?secret=' + SEED20 + '&issuer=ACME%20Co');
  await addAccount(popup, 'BigCo:carol', 'otpauth://totp/ignored:label?secret=' + SEED32 + '&algorithm=SHA256&digits=8&period=60');
  await popup.until('/^\\d{3} \\d{3}$/.test(document.querySelectorAll("[data-testid=code]")[0].textContent)');

  const session = await popup.run('chrome.storage.session.get(null)');
  check('while unlocked, the key is in the memory area', typeof session.key === 'string' && session.key.length === 44);
  const device = await storedDevice(popup);
  check('without a master password, the vault is opened by the random secret beside it and by no password',
    typeof device === 'string' && device.length === 44 && (await deviceAccounts(popup)).length === 3 && (await storedAccounts(popup, MASTER)) === null);
  check('and there is nothing to lock: the popup has no lock button', (await popup.run(exists(id('lock')))) === false);
  check('no plaintext secret or account name is anywhere in the browser profile', (await foundOnDisk()).length === 0, await foundOnDisk());
  check('the unlocked key is not written to disk', (await foundOnDisk([session.key])).length === 0);

  // Without a master password there is no password to ask for: the secret shows at once.
  await popup.click(id('edit'), 0);
  await popup.until(exists(id('reveal')));
  await popup.click(id('reveal'));
  await popup.until(exists(id('secret-value')));
  check('without a master password, showing a secret asks for nothing', (await popup.run(hidden(id('reveal-form')))) && (await popup.run(text(id('secret-value')))) === SEED10);
  await popup.click(id('back'));
  await popup.until(exists(id('search')));

  // ------------------------------------------------------------------ copying without a clipboard permission
  await browser.grant('chrome-extension://' + popupId, ['clipboardReadWrite']);   // so that the test can read the clipboard back
  // The code of the row as shown before the click and after it: the click copies what was shown
  // at that moment, and the period may turn in between. The clipboard is read until it holds one
  // of the two: it settles a moment after the write, and holds whatever was copied last until then.
  const shownCode = () => popup.run('document.querySelectorAll("[data-testid=code]")[0].textContent');
  const before = await shownCode();
  await popup.click(ROW, 0);
  await popup.until(`${text(id('status'))}.startsWith(${JSON.stringify(catalog.copied.message.split('$1')[0].trim())})`);
  let copied = '';
  let after = before;
  for (let i = 0; i < 20; i++) {
    copied = await popup.run('navigator.clipboard.readText()');
    after = await shownCode();
    if (copied === before.replace(/ /g, '') || copied === after.replace(/ /g, '')) break;
    await sleep(100);
  }
  check('clicking a row copies the code without the clipboardWrite permission', /^\d{6}$/.test(copied)
    && (copied === before.replace(/ /g, '') || copied === after.replace(/ /g, '')), { copied, before, after });

  // ------------------------------------------------------------------ the buttons that open the manage page
  // They need no "tabs" permission: chrome.tabs.create is open to every extension.
  const manageTabs = async () => (await browser.connection.send('Target.getTargets')).result.targetInfos
    .filter((info) => info.url.endsWith('/manage.html')).map((info) => info.targetId);
  const closeTabs = async (ids) => { for (const targetId of ids) await browser.connection.send('Target.closeTarget', { targetId }); };
  const waitOpened = async () => { for (let i = 0; i < 40 && !(await manageTabs()).length; i++) await sleep(150); return manageTabs(); };
  await popup.click(id('backup-now'));   // the hint that comes with the third account
  const fromHint = await waitOpened();
  check('the Back up button of the hint opens the manage page in a tab', fromHint.length === 1, fromHint);
  await closeTabs(fromHint);
  await popup.close();
  popup = await browser.open(pageUrl());
  await settled(popup);
  await popup.click(id('manage'));
  const fromButton = await waitOpened();
  check('the sliders button opens the manage page in a tab', fromButton.length === 1, fromButton);
  await closeTabs(fromButton);

  // ------------------------------------------------------------------ the vault stays unlocked across popups
  await popup.close();
  popup = await browser.open(pageUrl());
  await settled(popup);
  check('a new popup opens unlocked: the key is still in memory', (await popup.run(count(ROW))) === 3 && (await popup.run(exists(id('unlock-input')))) === false);
  await popup.close();

  // ------------------------------------------------------------------ the manage page: export
  let manage = await browser.open(manageUrl());
  await settled(manage);
  await manage.until(exists(id('export-start')));
  check('the manage page opens unlocked and shows its sections, with no lock section and no lock button',
    (await manage.run(texts('h2'))).join('|') === ['exportSectionTitle', 'importSectionTitle', 'passwordSectionTitle', 'resetSectionTitle', 'aboutTitle'].map((key) => say(key)).join('|')
    && (await manage.run(exists(id('lock')))) === false && (await manage.run(exists(id('password-set')))));
  await manage.click(id('export-start'));
  await manage.until(visible(id('export-form')));
  check('a backup asks for a password for the file', (await manage.run(visible(id('export-repeat')))) && (await manage.run(exists(id('export-password')))));
  await manage.type(id('export-password'), 'short');
  await manage.type(id('export-repeat'), 'short');
  await manage.click(id('export-confirm'));
  await manage.until(`${text(id('export-form'))}.includes(${JSON.stringify(say('passwordTooShort'))})`);
  check('a weak backup password is refused, and downloads nothing', (await manage.run(visible(id('export-form')))) && fs.readdirSync(downloads).length === 0);
  await manage.type(id('export-password'), NEW_MASTER);
  await manage.type(id('export-repeat'), NEW_MASTER + 'x');
  await manage.click(id('export-confirm'));
  await manage.until(`${text(id('export-form'))}.includes(${JSON.stringify(say('passwordMismatch'))})`);
  await manage.type(id('export-password'), NEW_MASTER);
  await manage.type(id('export-repeat'), NEW_MASTER);
  await manage.click(id('export-confirm'));
  const backupPath = await downloadedBackup();
  const backup = JSON.parse(fs.readFileSync(backupPath, 'utf8'));
  check('export downloads a vault file and says so', backup.format === 'offline-authenticator-vault' && (await statusOf(manage, EXPORT)) === say('exportedOne', 3));
  const backedUp = opens(backup, NEW_MASTER);
  check('the backup opens with the password chosen for it, and with nothing else', backedUp && backedUp.map((a) => a.secret).join() === [SEED10, SEED20, SEED32].join() && opens(backup, MASTER) === null && opens(backup, device) === null);
  check('the backup has a salt of its own', backup.kdf.salt !== (await storedVault(manage)).kdf.salt);
  check('the backup file holds no plaintext', PRIVATE.every((needle) => !fs.readFileSync(backupPath, 'utf8').includes(needle)));

  await manage.files(id('import-file'), [path.join(ROOT, 'tests', 'fixtures', 'accounts.v1.js')]);
  await manage.until(visible(id('import-summary')));
  check('an old accounts.js is read: one account to add, one already listed', (await manage.run(text(id('import-summary')))) === say('importPreviewSomeNew', 1, 1));
  check('the file picker is a label that controls the hidden input, and names the chosen file',
    (await manage.run('document.querySelector(".file-button").control === document.querySelector("[data-testid=import-file]")'))
    && (await manage.run(text(id('import-file-name')))) === 'accounts.v1.js');
  await manage.click(id('import-confirm'));
  // Chrome hands stored objects back with their keys sorted; the page must still recognise its own write.
  await manage.until(`${texts(id('status'))}[1] !== ''`);
  const afterLegacy = await deviceAccounts(manage);
  const imported = afterLegacy.find((a) => a.name === 'Fixture:old-version');
  check('the account from the old file is stored, its secret made canonical', afterLegacy.length === 4 && imported && imported.secret === SEED_URI && typeof imported.id === 'string');
  check('the import is confirmed, and the page was not rebuilt by its own write', (await statusOf(manage, IMPORT)) === say('importedOne', 1) && (await manage.run(exists(id('export-start')))));

  await manage.type(id('import-text'), fs.readFileSync(path.join(ROOT, 'tests', 'fixtures', 'otpauth.txt'), 'utf8'));
  await manage.click(id('import-parse'));
  await manage.until(visible(id('import-summary')));
  check('two pasted otpauth links are recognised', (await manage.run(text(id('import-summary')))) === say('importPreview', 2));
  await manage.click(id('import-confirm'));
  await manage.until(`${texts(id('status'))}[1] === ${JSON.stringify(say('importedOne', 2))}`);
  const afterLinks = await deviceAccounts(manage);
  const second = afterLinks.find((a) => a.name === 'Pasted:second');
  check('otpauth parameters survive the import', afterLinks.length === 6 && second && second.digits === 8 && second.period === 60 && second.algorithm === 'SHA-256');

  await manage.files(id('import-file'), [backupPath]);
  await manage.until(exists(id('import-password')));
  await manage.type(id('import-password'), 'wrong');
  await manage.click(id('import-decrypt'));
  await manage.until(`${text(id('import-review'))}.includes(${JSON.stringify(say('wrongPassword'))})`);
  check('a backup file needs its own password: no preview, no change', (await manage.run(exists(id('import-summary')))) === false
    && (await statusOf(manage, IMPORT)) === '' && (await deviceAccounts(manage)).length === 6);
  await manage.type(id('import-password'), NEW_MASTER);
  await manage.click(id('import-decrypt'));
  await manage.until(exists(id('import-nothing')));
  check('a backup whose accounts are all listed adds nothing', (await manage.run(text(id('import-nothing')))) === say('importNothingNew', 3));
  check('nothing private reached the disk through importing either', (await foundOnDisk()).length === 0);

  // ------------------------------------------------------------------ replace, which needs no password while there is none
  // Someone deletes an account by mistake and restores the backup. Afterwards the list must be
  // exactly what the backup holds, not only the part that was missing.
  popup = await browser.open(pageUrl());
  await popup.until(`${count(ROW)} === 6`);
  await popup.click(id('edit'), 0);
  await popup.until(exists(id('delete')));
  await popup.click(id('delete'));
  await popup.click(id('delete'));
  await popup.until(`${count(ROW)} === 5`);
  await popup.close();
  await manage.close();
  manage = await browser.open(manageUrl());
  await settled(manage);
  await manage.until(exists(id('export-start')));
  check('an account deleted in the popup is gone from the vault a manage page opened afterwards sees', (await deviceAccounts(manage)).length === 5);

  await manage.files(id('import-file'), [backupPath]);
  await manage.until(exists(id('import-password')));
  await manage.type(id('import-password'), NEW_MASTER);
  await manage.click(id('import-decrypt'));
  await manage.until(visible(id('import-summary')));
  check('the backup is read: one account is missing, two are listed', (await manage.run(text(id('import-summary')))) === say('importPreviewSomeNew', 1, 2));
  await manage.click(id('import-replace'));
  await sleep(200);
  check('replacing asks for no master password, there being none', (await manage.run(hidden(id('import-replace-password')))));
  await manage.click(id('import-confirm'));
  await manage.until(`${texts(id('status'))}[1] === ${JSON.stringify(say('importedOne', 3))}`);
  const replaced = await deviceAccounts(manage);
  check('replacing makes the list exactly the backup', replaced.length === 3 && replaced.every((a) => [SEED10, SEED20, SEED32].includes(a.secret)));
  fs.rmSync(backupPath);

  // ------------------------------------------------------------------ setting a master password
  await manage.type(id('new-password'), 'password1');
  await manage.type(id('repeat-password'), 'password1');
  await manage.click(id('password-set'));
  await manage.until(`${text(id('view'))}.includes(${JSON.stringify(say('passwordTooCommon'))})`);
  check('a weak master password is refused', (await manage.run(exists(id('password-set')))) && (await storedDevice(manage)) === device);
  await manage.type(id('new-password'), MASTER);
  await manage.type(id('repeat-password'), MASTER + 'x');
  await manage.click(id('password-set'));
  await manage.until(`${text(id('view'))}.includes(${JSON.stringify(say('passwordMismatch'))})`);
  await manage.type(id('new-password'), MASTER);
  await manage.type(id('repeat-password'), MASTER);
  await manage.click(id('password-set'));
  await manage.until(exists(id('lock-untilExit')));
  check('setting a master password brings the lock controls, and keeps every account',
    (await manage.run(texts('h2'))).join('|') === ['exportSectionTitle', 'importSectionTitle', 'passwordSectionTitle', 'lockSectionTitle', 'resetSectionTitle', 'aboutTitle'].map((key) => say(key)).join('|')
    && (await manage.run(text(id('notice')))) === say('passwordSetDone') && (await storedAccounts(manage, MASTER)).length === 3 && (await storedDevice(manage)) === undefined);
  popup = await browser.open(pageUrl());
  await settled(popup);
  check('a popup opened afterwards has the lock button', (await popup.run(exists(id('lock')))) && (await popup.run(count(ROW))) === 3);
  // With a master password the secret asks for it again, and a wrong one does not do.
  const firstSecret = (await storedAccounts(popup, MASTER))[0].secret;
  await popup.click(id('edit'), 0);
  await popup.until(exists(id('reveal')));
  await popup.click(id('reveal'));
  await popup.until(visible(id('reveal-form')));
  check('with a master password, showing a secret asks for it first', (await popup.run(exists(id('secret-value')))) === false);
  await popup.type(id('reveal-password'), 'not the master password');
  await popup.click(id('reveal-verify'));
  await popup.until(`${text(id('reveal-form') + ' [role="alert"]')} === ${JSON.stringify(say('wrongPassword'))}`);
  check('a wrong password does not show it', (await popup.run(exists(id('secret-value')))) === false);
  await popup.type(id('reveal-password'), MASTER);
  await popup.click(id('reveal-verify'));
  await popup.until(exists(id('secret-value')));
  check('the master password shows it', (await popup.run(text(id('secret-value')))) === firstSecret);
  await popup.click(id('back'));
  await popup.until(exists(id('search')));
  await popup.close();

  await manage.type(id('current-password'), 'wrong password');
  await manage.type(id('new-password'), NEW_MASTER);
  await manage.type(id('repeat-password'), NEW_MASTER);
  await manage.click(id('password-save'));
  await manage.until(`document.body.textContent.includes(${JSON.stringify(say('wrongPassword'))})`);
  check('a wrong current password is refused', (await storedAccounts(manage, MASTER)).length === 3);
  await manage.type(id('new-password'), 'password1');
  await manage.type(id('repeat-password'), 'password1');
  await manage.click(id('password-save'));
  await manage.until(`document.body.textContent.includes(${JSON.stringify(say('passwordTooCommon'))})`);
  check('a common new password is refused', (await storedAccounts(manage, MASTER)).length === 3);
  await manage.type(id('new-password'), NEW_MASTER);
  await manage.type(id('repeat-password'), NEW_MASTER + 'x');
  await manage.click(id('password-save'));
  await manage.until(`document.body.textContent.includes(${JSON.stringify(say('passwordMismatch'))})`);
  await manage.type(id('repeat-password'), NEW_MASTER);
  await manage.type(id('current-password'), MASTER);
  await manage.click(id('password-save'));
  await manage.until(`${texts(id('status'))}[2] === ${JSON.stringify(say('passwordChanged'))}`);
  check('after the change the vault opens with the new password only', (await storedAccounts(manage, NEW_MASTER)).length === 3 && (await storedAccounts(manage, MASTER)) === null);
  check('the password fields are emptied afterwards', (await manage.run(`[...document.querySelectorAll('form input[type=password]')].every((el) => el.value === '')`)));

  // ------------------------------------------------------------------ lock policies
  await manage.click(id('lock-idle15'));
  await manage.until(`${texts(id('status'))}[3] === ${JSON.stringify(say('lockSaved'))}`);
  check('the lock policy is saved', (await manage.run("chrome.storage.local.get('prefs').then((r) => r.prefs.lockPolicy)")) === 'idle15');
  await manage.click(id('lock-always'));
  await manage.until(exists(id('unlock-input')));
  check('choosing every time locks the vault at once', (await manage.run(count('h2'))) === 1);
  await unlockWith(manage, NEW_MASTER);
  await manage.until(exists(id('export-start')));
  await manage.close();
  popup = await browser.open(pageUrl());
  await settled(popup);
  check('with the every-time policy each new popup starts locked', (await popup.run(exists(id('unlock-input')))) && (await popup.run(count(ROW))) === 0);
  await unlockWith(popup, NEW_MASTER);
  await popup.until(exists(ROW));
  check('the master password unlocks it', (await popup.run(count(ROW))) === 3);
  await popup.close();

  // ------------------------------------------------------------------ a browser restart and an extension reload
  manage = await browser.open(manageUrl());
  await settled(manage);
  await unlockWith(manage, NEW_MASTER);
  await manage.until(exists(id('export-start')));
  await manage.click(id('lock-untilExit'));
  await manage.until(`${texts(id('status'))}[3] === ${JSON.stringify(say('lockSaved'))}`);
  await manage.close();
  await browser.kill();
  browser = await launchPipe({ profile, downloads });
  check('the extension keeps its id across restarts', (await browser.loadUnpacked(EXT)) === popupId);
  popup = await browser.open(pageUrl());
  await settled(popup);
  check('after a browser restart the vault is locked', (await popup.run(exists(id('unlock-input')))) && (await popup.run(count(ROW))) === 0);
  await unlockWith(popup, MASTER);
  await popup.until(`${text(id('error'))} === ${JSON.stringify(say('wrongPassword'))}`);
  check('the old master password does not work after the change', (await popup.run(exists(id('unlock-input')))) && (await popup.run(count(ROW))) === 0);
  await unlockWith(popup, NEW_MASTER);
  await popup.until(exists(ROW));
  check('the new master password works and the accounts survived the restart', (await popup.run(count(ROW))) === 3);
  // Reloading the extension clears the memory area as well. An extension that was installed over
  // the DevTools pipe is dropped by Chrome when it reloads itself, so that cannot be shown here;
  // the browser restart above exercises the same clearing.

  // ------------------------------------------------------------------ the idle policy
  // The key stays in memory under this policy; what locks the vault is that nothing happened for
  // fifteen minutes.
  await popup.run("chrome.storage.local.get('prefs').then((r) => chrome.storage.local.set({ prefs: Object.assign(r.prefs, { lockPolicy: 'idle15' }) }))");
  await popup.close();
  popup = await browser.open(pageUrl());
  await settled(popup);
  check('under the idle policy a popup opens unlocked while the user is active', (await popup.run(count(ROW))) === 3);
  await popup.run('chrome.storage.session.set({ active: Date.now() - 16 * 60 * 1000 })');
  await popup.close();
  popup = await browser.open(pageUrl());
  await settled(popup);
  check('after fifteen idle minutes it asks for the password again', (await popup.run(exists(id('unlock-input')))) && (await popup.run(count(ROW))) === 0);
  await unlockWith(popup, NEW_MASTER);
  await popup.until(exists(ROW));
  check('unlocking counts as activity again', (await popup.run('chrome.storage.session.get("active").then((r) => Date.now() - r.active < 60000)')));

  // A secret left beside a password-protected vault, by a change that stopped between its two
  // steps, decides nothing: the idle policy still locks, and the password opens the vault as usual.
  // It is left where it is: taking it away later could remove the secret of a newer vault.
  await popup.run(`chrome.storage.local.set({ device: ${JSON.stringify(LEFTOVER)} })`);
  await popup.run('chrome.storage.session.set({ active: Date.now() - 16 * 60 * 1000 })');
  await popup.close();
  popup = await browser.open(pageUrl());
  await settled(popup);
  check('a secret left beside a password-protected vault does not keep it unlocked under the idle policy',
    (await popup.run(exists(id('unlock-input')))) && (await popup.run(count(ROW))) === 0);
  await unlockWith(popup, NEW_MASTER);
  await popup.until(exists(ROW));
  check('and the password opens the vault as usual, the secret left where it is', (await popup.run(count(ROW))) === 3 && (await storedDevice(popup)) === LEFTOVER);
  // ------------------------------------------------------------------ a lock reaches every open page
  // Pages are kept open from here on: closing and reopening proves nothing about them.
  manage = await browser.open(manageUrl());
  await settled(manage);
  await ensureUnlocked(manage, NEW_MASTER);
  await manage.until(exists(id('export-start')));
  await manage.click(id('lock-untilExit'));
  await manage.until(`${texts(id('status'))}[3] === ${JSON.stringify(say('lockSaved'))}`);
  // A popup opened under this policy, so that its idea of the policy has to change later.
  await popup.close();
  popup = await browser.open(pageUrl());
  await settled(popup);
  await ensureUnlocked(popup, NEW_MASTER);
  await popup.until(exists(ROW));
  await popup.click(id('lock'));
  await manage.until(exists(id('unlock-input')));
  check('locking in the popup locks the manage page that is open', (await manage.run(count('h2'))) === 1);
  await ensureUnlocked(manage, NEW_MASTER);
  await manage.until(exists(id('export-start')));
  await popup.until(exists(ROW));
  check('unlocking in the manage page unlocks the popup that is open', (await popup.run(count(ROW))) === 3);
  await manage.click(id('lock'));
  await popup.until(exists(id('unlock-input')));
  check('locking in the manage page locks the popup that is open', (await popup.run(count(ROW))) === 0);

  // Idle time locks a page that stays open, and takes the key out of the session area.
  await ensureUnlocked(popup, NEW_MASTER);
  await popup.until(exists(ROW));
  await manage.click(id('lock-idle15'));
  await manage.until(`${texts(id('status'))}[3] === ${JSON.stringify(say('lockSaved'))}`);
  await manage.run('chrome.storage.session.set({ active: Date.now() - 16 * 60 * 1000 })');
  await popup.until(exists(id('unlock-input')), { timeout: 40000 });   // the pages look every thirty seconds
  await manage.until(exists(id('unlock-input')), { timeout: 40000 });
  check('after fifteen idle minutes the popup that is open locks, and the key is gone from memory',
    (await popup.run(count(ROW))) === 0 && (await popup.run('chrome.storage.session.get("key")')).key === undefined);
  check('and so does the manage page that is open', (await manage.run(count('h2'))) === 1);
  // The popup was opened under another policy: it followed the change made in the manage page.

  // Under "every time" the key never enters the session area, so another page learns of a lock
  // through the lock stamp; and this page is not rebuilt every thirty seconds.
  await ensureUnlocked(manage, NEW_MASTER);
  await manage.until(exists(id('export-start')));
  await manage.click(id('lock-always'));
  await manage.until(exists(id('unlock-input')));
  await ensureUnlocked(manage, NEW_MASTER);
  await manage.until(exists(id('export-start')));
  check('under the every-time policy nothing that could unlock is in the session area',
    JSON.stringify(Object.keys(await manage.run('chrome.storage.session.get(null)'))) === JSON.stringify(['locked']));
  await manage.click(id('export-start'));
  await manage.until(visible(id('export-form')));
  await manage.type(id('export-password'), 'half typed');
  await manage.until('performance.now() > 31000', { timeout: 45000 });   // the page looks every thirty seconds since it loaded
  check('under the every-time policy the manage page is not rebuilt while the user is typing',
    (await manage.run(`document.querySelector(${JSON.stringify(id('export-password'))}).value`)) === 'half typed' && (await manage.run(visible(id('export-form')))));
  await ensureUnlocked(popup, NEW_MASTER);
  await popup.until(exists(ROW));
  await popup.click(id('lock'));
  await manage.until(exists(id('unlock-input')));
  check('under the every-time policy, locking the popup locks the manage page that is open', (await manage.run(count('h2'))) === 1);
  await ensureUnlocked(manage, NEW_MASTER);
  await manage.until(exists(id('export-start')));
  await manage.click(id('lock-untilExit'));
  await manage.until(`${texts(id('status'))}[3] === ${JSON.stringify(say('lockSaved'))}`);
  check('leaving the every-time policy keeps the page unlocked and puts its key into the session area',
    (await manage.run(exists(id('export-start')))) && typeof (await manage.run('chrome.storage.session.get("key")')).key === 'string');
  await manage.close();

  // ------------------------------------------------------------------ reset
  // The popup is the one that was unlocked after the idle test.
  await popup.until(exists(ROW));
  await popup.click(id('lock'));
  await popup.until(exists(id('unlock-input')));
  await popup.click(id('reset-start'));
  await popup.until(exists(id('reset-word')));
  check('resetting waits for the typed word: the button is disabled until then',
    (await popup.run(`document.querySelector(${JSON.stringify(id('reset-confirm'))}).disabled`)) && (await popup.run(exists(id('setup-consent')))) === false);
  await popup.type(id('reset-word'), say('resetWord').toLowerCase() + 'x');
  check('a wrong word keeps it disabled', (await popup.run(`document.querySelector(${JSON.stringify(id('reset-confirm'))}).disabled`)));
  await popup.type(id('reset-word'), say('resetWord').toLowerCase());
  await popup.until(`!document.querySelector(${JSON.stringify(id('reset-confirm'))}).disabled`);
  await popup.click(id('reset-confirm'));
  await popup.until(exists(id('setup-consent')));
  const left = await popup.run("(async () => ({ local: await chrome.storage.local.get(null), session: await chrome.storage.session.get(null) }))()");
  check('resetting removes the vault and the key', left.local.vault === undefined && left.session.key === undefined);
  await popup.close();

  manage = await browser.open(manageUrl());
  await settled(manage);
  check('before setup the manage page says so', (await manage.run(text(id('view')))).includes(say('manageNotSetUp')));
  await manage.close();

  // ------------------------------------------------------------------ the first run, clicked three times
  // Agreeing is the whole first run. Three clicks, at once, 120 ms later (the key is being derived)
  // and 260 ms later (the list is being built), as a held Enter key repeats: one vault must come of it.
  popup = await browser.open(pageUrl());
  await settled(popup);
  await popup.until(exists(id('setup-continue')));
  await popup.run(`(() => { const b = document.querySelector(${JSON.stringify(id('setup-continue'))}); b.click();
    setTimeout(() => b.click(), 120); setTimeout(() => b.click(), 260); })()`);
  await popup.until(exists(id('search')));
  const firstSalt = (await storedVault(popup)).kdf.salt;
  await sleep(900);   // long enough for a second creation, had there been one
  check('agreeing three times over creates one vault, without a master password',
    (await popup.run("chrome.storage.local.get(null).then((r) => typeof r.vault === 'object' && typeof r.device === 'string' && r.vault.kdf.iterations === 3100000)"))
    && (await storedVault(popup)).kdf.salt === firstSalt
    && (await popup.run(exists(id('lock')))) === false && typeof (await popup.run('chrome.storage.session.get("key").then((r) => r.key)')) === 'string');
  await addAccount(popup, 'GitHub:alice', SEED10);

  // ------------------------------------------------------------------ without a master password, across a restart
  // The session area is memory and starts empty; the secret beside the vault opens it again.
  await popup.close();
  await browser.kill();
  browser = await launchPipe({ profile, downloads });
  check('the extension keeps its id', (await browser.loadUnpacked(EXT)) === popupId);
  popup = await browser.open(pageUrl());
  await settled(popup);
  await popup.until(exists(id('search')));
  check('a vault without a master password opens again after a browser restart, with no password and no lock button',
    (await popup.run(count(ROW))) === 1 && (await popup.run(exists(id('unlock-input')))) === false && (await popup.run(exists(id('lock')))) === false);
  check('and the key is back in the session, marked as coming from the secret', (await popup.run('chrome.storage.session.get(null).then((r) => typeof r.key === "string" && r.source === "device")')));

  // ------------------------------------------------------------------ the mode follows the other page
  // Both pages open; the master password is set and removed in the manage page.
  manage = await browser.open(manageUrl());
  await settled(manage);
  await manage.until(exists(id('password-set')));
  await manage.type(id('new-password'), MASTER);
  await manage.type(id('repeat-password'), MASTER);
  await manage.click(id('password-set'));
  await popup.until(exists(id('lock')));
  check('setting a master password in the manage page gives the open popup its lock button', (await popup.run(count(ROW))) === 1);
  check('and the manage page says what was done', (await manage.run(text(id('notice')))) === say('passwordSetDone') && (await manage.run(exists(id('password-remove')))));
  // The password is removed under the every-time policy, and set again. Without a master password
  // the key is in the session area whatever the policy says; setting the password must take it out,
  // or the key of the time without one stays in memory for the rest of the browser session.
  await manage.click(id('lock-always'));
  await manage.until(exists(id('unlock-input')));
  await unlockWith(manage, MASTER);
  await manage.until(exists(id('password-remove')));
  await manage.type(id('remove-password'), MASTER);
  await manage.click(id('password-remove'));
  // Under the every-time policy the popup is locked already, so its lock button is no sign of
  // anything: the manage page says when the removal is done.
  await manage.until(exists(id('password-set')));
  await popup.until(exists(ROW));
  check('removing it in the manage page takes the lock button away from the open popup, accounts intact',
    (await popup.run(count(ROW))) === 1 && (await manage.run(text(id('notice')))) === say('passwordRemoveDone') && (await manage.run(exists(id('password-set')))),
    { popup: await popup.run('document.body.innerText.slice(0, 160)'), manage: await manage.run('document.body.innerText.slice(0, 300)'),
      session: await manage.run('chrome.storage.session.get(null)'), prefs: await manage.run('chrome.storage.local.get("prefs").then((r) => r.prefs)') });
  check('without a master password the key is in the session area under the every-time policy as well',
    typeof (await manage.run('chrome.storage.session.get("key").then((r) => r.key)')) === 'string', await manage.run('chrome.storage.session.get(null)'));
  await manage.type(id('new-password'), MASTER);
  await manage.type(id('repeat-password'), MASTER);
  await manage.click(id('password-set'));
  // Under this policy the page that set the password keeps its key for as long as it is open, as it
  // does after a password change; a popup opened before asks for the password.
  await popup.until(exists(id('unlock-input')));
  await manage.until(exists(id('password-remove')));
  const leftInSession = await manage.run('chrome.storage.session.get(["key", "stamp", "source"])');
  check('setting a password under the every-time policy takes the key of the time without one out of the session area',
    leftInSession.key === undefined && leftInSession.stamp === undefined && leftInSession.source === undefined);
  // Back to the policy by default and to no password, for the sections that follow.
  await manage.click(id('lock-untilExit'));
  await manage.until(`${texts(id('status'))}[3] === ${JSON.stringify(say('lockSaved'))}`);
  await manage.type(id('remove-password'), MASTER);
  await manage.click(id('password-remove'));
  await manage.until(exists(id('password-set')));
  await popup.close();

  // ------------------------------------------------------------------ the manage page resets a vault without a master password
  await manage.click(id('reset-start'));
  await manage.until(exists(id('reset-word')));
  await manage.type(id('reset-word'), say('resetWord').toLowerCase());
  await manage.click(id('reset-confirm'));
  await manage.until(`${text(id('view'))}.includes(${JSON.stringify(say('manageNotSetUp'))})`);
  check('the manage page resets it too, once the word is typed: vault and secret both gone',
    JSON.stringify(await manage.run("chrome.storage.local.get(['vault', 'device'])")) === '{}');
  await manage.close();

  // ------------------------------------------------------------------ a vault of an older iteration count
  // Vaults of earlier builds carry a lower count and a master password; unlocking one must upgrade
  // it in the same step. It replaces the vault, so it runs after everything else.
  {
    popup = await browser.open(pageUrl());
    await settled(popup);
    const accounts = [
      { id: 'f' + '0'.repeat(15), name: 'Old:one', secret: SEED10 }, { id: 'f' + '1'.repeat(15), name: 'Old:two', secret: SEED20 }];
    const envelope = nodeEncrypt(NEW_MASTER, JSON.stringify({ accounts }), { salt: crypto.randomBytes(16), iv: crypto.randomBytes(12), iterations: 1000000 });
    await popup.run(`chrome.storage.local.set({ vault: ${JSON.stringify(envelope)} })`);
    await popup.close();
    popup = await browser.open(pageUrl());
    await settled(popup);
    check('a vault with a master password asks for it: no secret beside it to open it', (await popup.run(exists(id('unlock-input')))) && (await storedDevice(popup)) === undefined);
    await unlockWith(popup, NEW_MASTER);
    await popup.until(exists(ROW));
    check('a vault with an older iteration count unlocks at the first try and is upgraded',
      (await popup.run(count(ROW))) === 2 && (await storedVault(popup)).kdf.iterations === 3100000);
    check('nothing private reached the disk through the upgrade either', (await foundOnDisk()).length === 0);
    await popup.close();
  }
});

// Outside the guard: a harness error in the suite must not skip them. They are what tells a run
// that went wrong from one that leaked.
const leaked = listRealDownloads().filter((name) => OURS.test(name) && !realBefore.has(name));
check('no backup was downloaded into the real Downloads folder', leaked.length === 0, leaked);
if (browser) {
  check('no exception was thrown in the extension pages', browser.connection.events.filter((event) => event.method === 'Runtime.exceptionThrown').length === 0,
    browser.connection.events.filter((event) => event.method === 'Runtime.exceptionThrown').map((event) => (event.params.exceptionDetails.exception || {}).description));
  await browser.kill();
}
fs.rmSync(work, { recursive: true, force: true });
finish('extension');

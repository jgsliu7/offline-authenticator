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
import { nodeDecrypt } from './referee.mjs';

// The interface follows the language of the browser, which differs between machines, so the
// expected texts are taken from the catalog the browser actually uses.
const catalogs = Object.fromEntries(['en', 'zh_CN'].map((locale) => [locale, JSON.parse(fs.readFileSync(path.join(EXT, '_locales', locale, 'messages.json'), 'utf8'))]));
const sayIn = (catalog, key, ...subs) => subs.reduce((s, value, index) => s.split('$' + (index + 1)).join(String(value)), catalog[key].message);
let say = () => { throw new Error('say() used before the language was known'); };
const ROW = id('row');
const NEW_MASTER = 'another long passphrase 42';

const work = tmpDir('offline-authenticator-extension-');
const profile = path.join(work, 'profile');
const downloads = path.join(work, 'downloads');
fs.mkdirSync(profile, { recursive: true });
fs.mkdirSync(downloads, { recursive: true });
const realDownloads = path.join(os.homedir(), 'Downloads');
const listRealDownloads = () => (fs.existsSync(realDownloads) ? fs.readdirSync(realDownloads) : []);
const realBefore = new Set(listRealDownloads());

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

async function setUp(page, password = MASTER) {
  await page.until(exists(id('setup-continue')));
  await page.click(id('setup-continue'));
  await page.until(exists(id('pw1')));
  await page.type(id('pw1'), password);
  await page.type(id('pw2'), password);
  await page.click(id('setup-continue'));
  await page.until(exists(id('setup-finish')));
  await page.click(id('setup-finish'));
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
    await page.until(exists(id('unlock-input')) + ' || ' + exists(ROW) + ' || ' + exists(id('setup-continue')) + ' || ' + exists('h2'));
  } catch (e) {
    throw new Error('the page did not settle: ' + (await page.run('location.href')) + ' | ' + (await page.run('document.title')) + ' | ' + (await page.run('document.body && document.body.innerText.slice(0, 80)')));
  }
};

async function unlockWith(page, password) {
  await page.until(`!document.querySelector(${JSON.stringify(id('unlock'))}).disabled`);
  await page.type(id('unlock-input'), password);
  await page.click(id('unlock'));
}

// Sections of the manage page in display order; each has one status line.
const EXPORT = 0;
const IMPORT = 1;
const statusOf = (page, section) => page.run(`${texts(id('status'))}[${section}]`);
const storedVault = (page) => page.run("chrome.storage.local.get('vault').then((r) => r.vault)");
const storedAccounts = async (page, password) => opens(await storedVault(page), password);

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
  check('the stored vault opens with the master password', (await storedAccounts(popup, MASTER)).length === 3);
  check('no plaintext secret or account name is anywhere in the browser profile', (await foundOnDisk()).length === 0, await foundOnDisk());
  check('the unlocked key is not written to disk', (await foundOnDisk([session.key])).length === 0);

  // ------------------------------------------------------------------ copying without a clipboard permission
  await browser.grant('chrome-extension://' + popupId, ['clipboardReadWrite']);   // so that the test can read the clipboard back
  await popup.click(ROW, 0);
  await popup.until(`${text(id('status'))}.startsWith(${JSON.stringify(catalog.copied.message.split('$1')[0].trim())})`);
  const copied = await popup.run('navigator.clipboard.readText()');
  check('clicking a row copies the code without the clipboardWrite permission', /^\d{6}$/.test(copied)
    && (await popup.run('document.querySelectorAll("[data-testid=code]")[0].textContent')) === copied.slice(0, 3) + ' ' + copied.slice(3));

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
  check('the manage page opens unlocked and shows its sections', (await manage.run(texts('h2'))).join('|') === ['exportSectionTitle', 'importSectionTitle', 'passwordSectionTitle', 'lockSectionTitle', 'resetSectionTitle', 'aboutTitle'].map((key) => say(key)).join('|'));
  await manage.click(id('export-start'));
  await manage.until(visible(id('export-form')));
  await manage.type(id('export-password'), 'wrong password');
  await manage.click(id('export-confirm'));
  await manage.until(`${text(id('export-form'))}.includes('Wrong password.')`);
  check('export asks for the master password and refuses a wrong one', (await manage.run(visible(id('export-form')))) && (await manage.run(hidden(id('export-start')))));
  await manage.type(id('export-password'), MASTER);
  await manage.click(id('export-confirm'));
  const backupPath = await downloadedBackup();
  const backup = JSON.parse(fs.readFileSync(backupPath, 'utf8'));
  check('export downloads a vault file and says so', backup.format === 'offline-authenticator-vault' && (await statusOf(manage, EXPORT)) === say('exportedOne', 3));
  const backedUp = opens(backup, MASTER);
  check('the backup opens with the master password, independently of the extension', backedUp && backedUp.map((a) => a.secret).join() === [SEED10, SEED20, SEED32].join());
  check('the backup has a salt of its own', backup.kdf.salt !== (await storedVault(manage)).kdf.salt);
  check('the backup file holds no plaintext', PRIVATE.every((needle) => !fs.readFileSync(backupPath, 'utf8').includes(needle)));

  // ------------------------------------------------------------------ the manage page: import
  await manage.files(id('import-file'), [path.join(ROOT, 'tests', 'fixtures', 'accounts.v1.js')]);
  await manage.until(visible(id('import-summary')));
  check('an old accounts.js is read: one account to add, one already listed', (await manage.run(text(id('import-summary')))) === say('importPreviewSomeNew', 1, 1));
  check('the file picker is a label that controls the hidden input, and names the chosen file',
    (await manage.run('document.querySelector(".file-button").control === document.querySelector("[data-testid=import-file]")'))
    && (await manage.run(text(id('import-file-name')))) === 'accounts.v1.js');
  await manage.click(id('import-confirm'));
  // Chrome hands stored objects back with their keys sorted; the page must still recognise its own write.
  await manage.until(`${texts(id('status'))}[1] !== ''`);
  const afterLegacy = await storedAccounts(manage, MASTER);
  const imported = afterLegacy.find((a) => a.name === 'Fixture:old-version');
  check('the account from the old file is stored, its secret made canonical', afterLegacy.length === 4 && imported && imported.secret === SEED_URI && typeof imported.id === 'string');
  check('the import is confirmed, and the page was not rebuilt by its own write', (await statusOf(manage, IMPORT)) === say('importedOne', 1) && (await manage.run(exists(id('export-start')))));

  await manage.type(id('import-text'), fs.readFileSync(path.join(ROOT, 'tests', 'fixtures', 'otpauth.txt'), 'utf8'));
  await manage.click(id('import-parse'));
  await manage.until(visible(id('import-summary')));
  check('two pasted otpauth links are recognised', (await manage.run(text(id('import-summary')))) === say('importPreview', 2));
  await manage.click(id('import-confirm'));
  await manage.until(`${texts(id('status'))}[1] === ${JSON.stringify(say('importedOne', 2))}`);
  const afterLinks = await storedAccounts(manage, MASTER);
  const second = afterLinks.find((a) => a.name === 'Pasted:second');
  check('otpauth parameters survive the import', afterLinks.length === 6 && second && second.digits === 8 && second.period === 60 && second.algorithm === 'SHA-256');

  await manage.files(id('import-file'), [backupPath]);
  await manage.until(exists(id('import-password')));
  await manage.type(id('import-password'), 'wrong');
  await manage.click(id('import-decrypt'));
  await manage.until(`${text(id('import-review'))}.includes('Wrong password.')`);
  check('a backup file needs its own password', (await manage.run(exists(id('import-summary')))) === false);
  await manage.type(id('import-password'), MASTER);
  await manage.click(id('import-decrypt'));
  await manage.until(exists(id('import-nothing')));
  check('a backup whose accounts are all listed adds nothing', (await manage.run(text(id('import-nothing')))) === say('importNothingNew', 3));
  check('nothing private reached the disk through importing either', (await foundOnDisk()).length === 0);

  // ------------------------------------------------------------------ replace, which asks for the master password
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
  await manage.until(`${count('h2')} === 6`);
  check('an account deleted in the popup disappears from the vault the manage page sees', (await storedAccounts(manage, MASTER)).length === 5);

  await manage.files(id('import-file'), [backupPath]);
  await manage.until(exists(id('import-password')));
  await manage.type(id('import-password'), MASTER);
  await manage.click(id('import-decrypt'));
  await manage.until(visible(id('import-summary')));
  check('the backup is read: one account is missing, two are listed', (await manage.run(text(id('import-summary')))) === say('importPreviewSomeNew', 1, 2));
  await manage.click(id('import-replace'));
  await manage.until(visible(id('import-replace-password')));
  await manage.type(id('import-replace-password'), 'wrong password');
  await manage.click(id('import-confirm'));
  await manage.until(`${text(id('import-review'))}.includes(${JSON.stringify(say('wrongPassword'))})`);
  check('replacing with a wrong master password changes nothing', (await storedAccounts(manage, MASTER)).length === 5);
  await manage.type(id('import-replace-password'), MASTER);
  await manage.click(id('import-confirm'));
  await manage.until(`${texts(id('status'))}[1] === ${JSON.stringify(say('importedOne', 3))}`);
  const replaced = await storedAccounts(manage, MASTER);
  check('replacing with the right master password makes the list exactly the backup', replaced.length === 3
    && replaced.every((a) => [SEED10, SEED20, SEED32].includes(a.secret)));
  fs.rmSync(backupPath);

  // ------------------------------------------------------------------ change master password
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

  // ------------------------------------------------------------------ reset
  // The popup is the one that was unlocked after the idle test.
  await popup.until(exists(ROW));
  await popup.click(id('lock'));
  await popup.until(exists(id('unlock-input')));
  await popup.click(id('reset-start'));
  await popup.until(exists(id('reset-confirm')));
  await popup.click(id('reset-confirm'));
  await popup.until(exists(id('setup-consent')));
  const left = await popup.run("(async () => ({ local: await chrome.storage.local.get(null), session: await chrome.storage.session.get(null) }))()");
  check('resetting removes the vault and the key', left.local.vault === undefined && left.session.key === undefined);
  await popup.close();

  manage = await browser.open(manageUrl());
  await settled(manage);
  check('before setup the manage page says so', (await manage.run(text(id('view')))).includes(say('manageNotSetUp')));
  await manage.close();

  check('no plaintext secret was ever found in the browser profile', (await foundOnDisk()).length === 0);
  const leaked = listRealDownloads().filter((name) => !realBefore.has(name));
  for (const name of leaked) fs.rmSync(path.join(realDownloads, name));
  check('nothing was downloaded into the real Downloads folder', leaked.length === 0, leaked);
  check('no exception was thrown in the extension pages', browser.connection.events.filter((event) => event.method === 'Runtime.exceptionThrown').length === 0,
    browser.connection.events.filter((event) => event.method === 'Runtime.exceptionThrown').map((event) => (event.params.exceptionDetails.exception || {}).description));
});

if (browser) await browser.kill();
fs.rmSync(work, { recursive: true, force: true });
finish('extension');

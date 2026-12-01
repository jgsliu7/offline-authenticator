// Takes screenshots of every screen, for the README and the Web Store listing.
//
//   node tests/screenshots.mjs [--dark] [--out DIR]
//
// The screens are taken as plain pages with the extension APIs stubbed, so that both languages can be
// captured: English files have no suffix, Chinese ones end in -zh. The pages share no storage, so
// every page after the first is opened on a snapshot of what the one before holds. Every screenshot
// shows the sample accounts of the tests and is twice the CSS size.
import fs from 'node:fs';
import path from 'node:path';
import { launch, openFile, tmpDir, byTestid as id, exists, count, ROOT } from './harness.mjs';
import { SEED10, SEED20, SEED32, MASTER } from './samples.mjs';

const argument = (name) => { const index = process.argv.indexOf(name); return index > 0 ? process.argv[index + 1] : undefined; };
const dark = process.argv.includes('--dark');
const out = path.resolve(argument('--out') || path.join(ROOT, 'docs', 'screenshots', 'raw'));
fs.mkdirSync(out, { recursive: true });
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const file = (base, suffix) => path.join(out, (dark ? 'dark-' : '') + base + suffix + '.png');
const settle = async (page) => {   // codes are in, and the transient notes are gone
  await page.until('/^\\d{3}( \\d{3})+$/.test(document.querySelector("[data-testid=code]").textContent)');
  await pause(5200);
};
const snapshot = async (page) => ({ local: await page.run('chrome.storage.local.get(null)'), session: await page.run('chrome.storage.session.get(null)') });
const SETTLED = exists(id('search')) + ' || ' + exists(id('unlock-input')) + ' || ' + exists(id('setup-continue'));
const openPopup = async (browser, locale, seed) => {
  const page = await openFile(browser, 'popup.html', { locale, seed });
  await page.scheme(dark ? 'dark' : 'light');
  await page.until(SETTLED);
  return page;
};
// Where the cards of the manage page are, from the top of the page. In document coordinates:
// focusing the import summary scrolls the page down to it.
const cards = (page) => page.run('[...document.querySelectorAll(".card")]'
  + '.map((card) => { const box = card.getBoundingClientRect(); return { y: Math.floor(box.top + window.scrollY), height: Math.ceil(box.height) }; })');

async function add(page, accountName, secret) {
  await page.click(id('add-open'));
  await page.until(exists(id('secret')));
  await page.type(id('name'), accountName);
  await page.type(id('secret'), secret);
  await page.click(id('save'));
  await page.until(exists(id('search')));
  await page.until(`${count(id('row'))} >= 1`);
}

const fill = (page) => add(page, 'GitHub:alice', SEED10)
  .then(() => add(page, 'ACME Co:bob@example.com', 'otpauth://totp/ACME%20Co:bob@example.com?secret=' + SEED20 + '&issuer=ACME%20Co'))
  .then(() => add(page, 'BigCo:carol', 'otpauth://totp/ignored:label?secret=' + SEED32 + '&algorithm=SHA256&digits=8&period=60'));

for (const [locale, suffix] of [['en', ''], ['zh_CN', '-zh']]) {
  const profile = tmpDir('offline-authenticator-shots-');
  const browser = await launch({ profile });
  try {
    // ---------------------------------------------------------------- the popup, without a master password
    const popup = await openPopup(browser, locale, {});
    await popup.until(exists(id('setup-continue')));
    await popup.screenshot(file('setup-1-consent', suffix), 368);
    await popup.click(id('setup-continue'));
    await popup.until(exists(id('search')));
    await fill(popup);
    await settle(popup);
    await popup.screenshot(file('popup-list', suffix), 368);
    await popup.type(id('search'), 'gi');
    await pause(300);
    await popup.screenshot(file('popup-filter', suffix), 368);
    await popup.press('Escape');
    await popup.click(id('edit'), 0);
    await popup.until(exists(id('reveal')));
    await popup.screenshot(file('popup-edit', suffix), 368);
    await popup.click(id('reveal'));
    await popup.until(exists(id('secret-value')));
    await pause(1600);
    await popup.screenshot(file('popup-secret', suffix), 368);
    await popup.click(id('back'));
    await popup.until(exists(id('search')));
    await popup.click(id('add-open'));
    await popup.until(exists(id('secret')));
    await popup.type(id('secret'), 'not a secret');
    await popup.click(id('save'));
    await pause(300);
    await popup.screenshot(file('popup-add', suffix), 368);
    await popup.click(id('back'));
    await popup.until(exists(id('search')));

    // ---------------------------------------------------------------- the manage page, and a master password
    const manage = await openFile(browser, 'manage.html', { locale, width: 680, seed: await snapshot(popup) });
    await manage.scheme(dark ? 'dark' : 'light');
    await manage.until(exists(id('export-start')));
    let layout = await cards(manage);
    await manage.screenshot(file('manage-top', suffix), 680, { y: 0, height: layout[1].y + layout[1].height + 12 });   // header and the first two cards
    await manage.type(id('import-text'), fs.readFileSync(path.join(ROOT, 'tests', 'fixtures', 'otpauth.txt'), 'utf8'));
    await manage.click(id('import-parse'));
    await manage.until(exists(id('import-summary')));
    layout = await cards(manage);
    await manage.screenshot(file('manage-import-card', suffix), 680, { y: layout[1].y - 8, height: layout[1].height + 16 });   // the import card alone
    // The card that offers a master password, in the form that offers it.
    await manage.run(`document.querySelector(${JSON.stringify(id('password-set'))}).scrollIntoView({ block: 'center' })`);
    layout = await cards(manage);
    await manage.screenshot(file('manage-password', suffix), 680, { y: layout[2].y - 8, height: layout[2].height + 16 });
    await manage.type(id('new-password'), MASTER);
    await manage.type(id('repeat-password'), MASTER);
    await manage.click(id('password-set'));
    await manage.until(exists(id('lock-always')));
    await manage.click(id('lock-always'));
    await manage.until(exists(id('unlock-input')));
    const lockedState = await snapshot(manage);
    await manage.close();
    await popup.close();

    // ---------------------------------------------------------------- the popup, locked by a master password
    const locked = await openPopup(browser, locale, lockedState);
    await locked.until(exists(id('unlock-input')));
    await locked.screenshot(file('popup-locked', suffix), 368);
    await locked.close();
  } finally {
    await browser.kill();
    fs.rmSync(profile, { recursive: true, force: true });
  }
}
console.log('screenshots written to ' + out);

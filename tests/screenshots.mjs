// Takes screenshots of every screen, for the README and the Web Store listing.
//
//   node tests/screenshots.mjs [--dark] [--out DIR]
//
// The screens are taken as plain pages with the extension APIs stubbed, so that both languages can be
// captured: English files have no suffix, Chinese ones end in -zh. The manage page only shows its
// sections once a vault exists, so it is opened with the storage seeded from the popup. Every
// screenshot shows the sample accounts of the tests and is twice the CSS size.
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
// Where the cards of the manage page are, from the top of the page.
const cards = (page) => page.run('[...document.querySelectorAll(".card")]'
  // In document coordinates: focusing the import summary scrolls the page down to it.
  + '.map((card) => { const box = card.getBoundingClientRect(); return { y: Math.floor(box.top + window.scrollY), height: Math.ceil(box.height) }; })');

async function setUp(page, suffix, shots = true) {
  await page.until(exists(id('setup-continue')));
  if (shots) await page.screenshot(file('setup-1-consent', suffix), 368);
  await page.click(id('setup-continue'));
  await page.until(exists(id('pw1')));
  if (shots) await page.screenshot(file('setup-2-password', suffix), 368);
  await page.type(id('pw1'), MASTER);
  await page.type(id('pw2'), MASTER);
  await page.click(id('setup-continue'));
  await page.until(exists(id('setup-finish')));
  if (shots) await page.screenshot(file('setup-3-lock', suffix), 368);
  await page.click(id('setup-finish'));
  await page.until(exists(id('search')));
}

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

async function popupScreens(page, suffix) {
  await page.scheme(dark ? 'dark' : 'light');
  await setUp(page, suffix);
  await fill(page);
  await settle(page);
  await page.screenshot(file('popup-list', suffix), 368);
  await page.type(id('search'), 'gi');
  await pause(300);
  await page.screenshot(file('popup-filter', suffix), 368);
  await page.press('Escape');
  await page.click(id('edit'), 0);
  await page.until(exists(id('reveal')));
  await page.screenshot(file('popup-edit', suffix), 368);
  await page.click(id('reveal'));
  await page.until(exists(id('reveal-password')));
  await page.type(id('reveal-password'), MASTER);
  await page.click(id('reveal-verify'));
  await page.until(exists(id('secret-value')));
  await pause(1600);
  await page.screenshot(file('popup-secret', suffix), 368);
  await page.click(id('back'));
  await page.until(exists(id('search')));
  await page.click(id('add-open'));
  await page.until(exists(id('secret')));
  await page.type(id('secret'), 'not a secret');
  await page.click(id('save'));
  await pause(300);
  await page.screenshot(file('popup-add', suffix), 368);
  await page.click(id('back'));
  await page.until(exists(id('search')));
  await page.click(id('lock'));
  await page.until(exists(id('unlock-input')));
  await page.screenshot(file('popup-locked', suffix), 368);
}

// ------------------------------------------------------------------ the popup, in both languages
const profile = tmpDir('offline-authenticator-shots-');
let browser = await launch({ profile });
try {
  for (const [locale, suffix] of [['en', ''], ['zh_CN', '-zh']]) {
    const page = await openFile(browser, 'popup.html', { locale });
    await popupScreens(page, suffix);
    await page.close();
  }
} finally {
  await browser.kill();
  fs.rmSync(profile, { recursive: true, force: true });
}

// ------------------------------------------------------------------ the manage page
browser = await launch({ profile: tmpDir('offline-authenticator-shots-manage-') });
try {
  for (const [locale, suffix] of [['en', ''], ['zh_CN', '-zh']]) {
    const popup = await openFile(browser, 'popup.html', { locale, seed: {} });   // with storage emulated
    await setUp(popup, suffix, false);
    await fill(popup);
    const seed = { local: await popup.run('chrome.storage.local.get(null)'), session: await popup.run('chrome.storage.session.get(null)') };
    await popup.close();
    const manage = await openFile(browser, 'manage.html', { locale, width: 680, seed });
    await manage.scheme(dark ? 'dark' : 'light');
    await manage.until(exists(id('export-start')));
    let layout = await cards(manage);
    await manage.screenshot(file('manage-top', suffix), 680, { y: 0, height: layout[1].y + layout[1].height + 12 });   // header and the first two cards
    await manage.click(id('export-start'));
    await manage.until(exists(id('export-password')));
    await manage.screenshot(file('manage-export', suffix), 680);
    await manage.type(id('import-text'), fs.readFileSync(path.join(ROOT, 'tests', 'fixtures', 'otpauth.txt'), 'utf8'));
    await manage.click(id('import-parse'));
    await manage.until(exists(id('import-summary')));
    await manage.screenshot(file('manage-import', suffix), 680);
    layout = await cards(manage);
    await manage.screenshot(file('manage-import-card', suffix), 680, { y: layout[1].y - 8, height: layout[1].height + 16 });   // the import card alone
    await manage.close();
  }
} finally {
  await browser.kill();
  fs.rmSync(browser.profile, { recursive: true, force: true });
}
console.log('screenshots written to ' + out);

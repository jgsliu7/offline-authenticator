// Rules that can be checked by reading the code, without running it: the permissions, the offline
// guarantee, complete translations, no unsafe ways of building the page, and nothing in the
// extension folder that does not belong there.
import fs from 'node:fs';
import path from 'node:path';
import { EXT, ROOT } from './harness.mjs';
import { check, finish, guard } from './check.mjs';
import { VECTOR } from './vector.mjs';

const read = (file) => fs.readFileSync(path.join(ROOT, file), 'utf8');
const manifest = JSON.parse(read('extension/manifest.json'));
const locales = fs.readdirSync(path.join(EXT, '_locales')).sort();
const catalogs = Object.fromEntries(locales.map((locale) => [locale, JSON.parse(read(`extension/_locales/${locale}/messages.json`))]));
const scripts = fs.readdirSync(EXT).filter((name) => name.endsWith('.js') && name !== 'common-passwords.js');
const pages = fs.readdirSync(EXT).filter((name) => name.endsWith('.html'));
const source = scripts.map((name) => read('extension/' + name)).join('\n');
const all = Object.values(catalogs).map((catalog) => Object.keys(catalog).sort().join(','));

await guard('static', async () => {
  // ------------------------------------------------------------------ manifest
  check('the manifest is version 3 and has a version number', manifest.manifest_version === 3 && /^\d+\.\d+\.\d+$/.test(manifest.version));
  check('the extension asks for the storage permission and nothing else', JSON.stringify(manifest.permissions) === '["storage"]', manifest.permissions);
  const csp = (manifest.content_security_policy || {}).extension_pages || '';
  // Compared in full: a looser policy, or one directive added, must not pass unnoticed. Nothing may
  // load from anywhere, connect anywhere, post a form, or be based anywhere but the extension itself.
  check('the content security policy allows only the extension\'s own scripts and styles, and nothing from anywhere else',
    csp === "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'", csp);
  check('no background worker, content script or host permission is declared', !manifest.background && !manifest.content_scripts && !manifest.host_permissions && !manifest.optional_host_permissions);
  check('the oldest supported Chrome has the session storage area', manifest.minimum_chrome_version === '102');
  check('the popup and every icon exist', fs.existsSync(path.join(EXT, manifest.action.default_popup))
    && Object.values(manifest.icons).every((icon) => fs.existsSync(path.join(EXT, icon))));
  for (const key of ['name', 'description']) {
    const name = (manifest[key] || '').match(/^__MSG_(.+)__$/);
    check(`the ${key} comes from the catalogs`, !!name && locales.every((locale) => catalogs[locale][name[1]]));
  }
  check('the name fits the Web Store limit in every language', locales.every((locale) => catalogs[locale].extName.message.length <= 45 && catalogs[locale].extDescription.message.length <= 132));
  check('the default locale is one of the catalogs', locales.includes(manifest.default_locale) && locales.length >= 2);

  // ------------------------------------------------------------------ translations
  check('every language defines exactly the same messages', all.every((list) => list === all[0]), locales);
  const placeholders = (text) => (text.match(/\$\d/g) || []).sort().join();
  for (const [locale, catalog] of Object.entries(catalogs)) {
    const reference = catalogs[manifest.default_locale];
    check(`${locale}: every message has text`, Object.values(catalog).every((entry) => entry.message && entry.message.trim()));
    check(`${locale}: every message uses the same placeholders as ${manifest.default_locale}`,
      Object.keys(reference).every((key) => placeholders(reference[key].message) === placeholders(catalog[key].message)));
  }

  // Keys that the code passes to t() one way or another.
  const used = new Set();
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const file = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(file);
      else if (entry.name.endsWith('.js') && entry.name !== 'common-passwords.js') {
        const code = fs.readFileSync(file, 'utf8').replace(/^\s*\/\/.*$/gm, '');   // comments are not code
        const calls = [...code.matchAll(/(?<![A-Za-z0-9_$.])t\(/g)].map((match) => match.index + 2);
        for (const start of calls) {   // the literals inside every t( ... ) call
          let depth = 1;
          let end = start;
          for (; end < code.length && depth > 0; end++) {
            if (code[end] === '(') depth += 1;
            if (code[end] === ')') depth -= 1;
          }
          for (const literal of code.slice(start, end).matchAll(/'([A-Za-z0-9]+_)'|'([A-Za-z0-9_]+)'/g)) used.add(literal[1] || literal[2]);
        }
        // keys reached through a table or a ternary elsewhere
        for (const literal of code.matchAll(/'((?:vault|import|password)[A-Z][A-Za-z0-9]*|errorGeneric)'/g)) used.add(literal[1]);
      }
    }
  };
  walk(EXT);
  const defined = new Set(Object.keys(catalogs[manifest.default_locale]));
  const unknown = [...used].filter((key) => !defined.has(key) && !/^(lockName_|lockDesc_)$/.test(key));
  check('every message key the code asks for is defined', unknown.length === 0, unknown);
  const families = ['lockName_', 'lockDesc_'].flatMap((prefix) => ['untilExit', 'idle15', 'always'].map((policy) => prefix + policy));
  const unused = [...defined].filter((key) => !used.has(key) && !families.includes(key) && !['extName', 'extDescription'].includes(key));
  check('every defined message is used', unused.length === 0, unused);
  for (const policy of ['untilExit', 'idle15', 'always']) {
    check(`lock policy "${policy}" has a name and a description in every language`, locales.every((locale) => catalogs[locale]['lockName_' + policy] && catalogs[locale]['lockDesc_' + policy]));
  }

  // ------------------------------------------------------------------ the offline promise and safe page building
  const banned = ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function', 'fetch(', 'XMLHttpRequest',
    'WebSocket', 'EventSource', 'sendBeacon', 'setAccessLevel', 'console.', 'postMessage', 'localStorage', 'indexedDB', 'document.cookie',
    'createObjectURL', 'srcdoc', 'javascript:'];
  const lines = source.split('\n');
  for (const word of banned) {
    const hits = lines.map((line, index) => (line.includes(word) ? index + 1 : 0)).filter(Boolean);
    // the two allowed uses: downloading the backup file, and the words in a comment
    const real = hits.filter((number) => !/^\s*\/\//.test(lines[number - 1]) && !(word === 'createObjectURL' && /URL\.createObjectURL\(new Blob\(\[text\]/.test(lines[number - 1])));
    check(`the code never uses ${word}`, real.length === 0, real);
  }
  const urls = [...source.matchAll(/https?:\/\/[^\s'"]+/g)].map((match) => match[0]);
  const namespaces = ['http://www.w3.org/2000/svg'];   // required in every SVG document, never requested
  check('the only web addresses in the code are the project\'s own pages and XML namespaces',
    urls.every((url) => url.startsWith('https://github.com/jgsliu7/offline-authenticator-for-chrome') || namespaces.includes(url)), urls);
  for (const page of pages) {
    const html = read('extension/' + page);
    check(`${page} has no inline script, style or event handler`, !/<script(?![^>]*\ssrc=)[^>]*>/i.test(html) && !/\son[a-z]+\s*=/i.test(html) && !/\sstyle\s*=/i.test(html) && !/<style/i.test(html));
    for (const [, target] of html.matchAll(/(?:src|href)="([^"]+)"/g)) {
      check(`${page} refers to a file that exists: ${target}`, fs.existsSync(path.join(EXT, target)));
    }
  }
  const declared = [...new Set(['manifest.json', ...pages, manifest.action.default_popup, ...Object.values(manifest.icons),
    ...pages.flatMap((page) => [...read('extension/' + page).matchAll(/(?:src|href)="([^"]+)"/g)].map((match) => match[1])),
    ...locales.map((locale) => `_locales/${locale}/messages.json`)])];
  const present = [];
  const list = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const file = path.join(dir, entry.name);
      if (entry.isDirectory()) list(file);
      else present.push(path.relative(EXT, file).split(path.sep).join('/'));   // written with slashes, as `declared` is
    }
  };
  list(EXT);
  check('the extension folder holds nothing but the files the extension uses',
    present.every((file) => declared.includes(file)) && declared.every((file) => present.includes(file)),
    present.filter((file) => !declared.includes(file)));

  // A rule for an id that no element carries is dead. The filter box lost its margins that way.
  const stylesheet = read('extension/styles.css').replace(/\/\*[\s\S]*?\*\//g, '');
  const idsInCss = [...new Set([...stylesheet.matchAll(/#([A-Za-z][\w-]*)/g)].map((match) => match[1]).filter((name) => !/^[\da-f]+$/i.test(name)))];
  const idsInCode = new Set([...scripts, ...pages].flatMap((name) => [...read('extension/' + name).matchAll(/\bid[=:]\s*['"]([\w-]+)['"]/g)].map((match) => match[1])));
  check('every id the stylesheet styles is given to an element by the code', idsInCss.every((name) => idsInCode.has(name)), idsInCss.filter((name) => !idsInCode.has(name)));

  // Setting a master password is two steps, and the second is safe only because it follows the
  // first at once: in between another page must not get to make a vault that needs the secret
  // (docs/ARCHITECTURE.md, under Locking).
  const between = read('extension/manage.js').match(/await MFA_STORE\.createVault\(chosen, state\.accounts, state\.vault\);\n([\s\S]*?)await MFA_STORE\.forgetDeviceSecret\(\);/);
  check('nothing is awaited between writing the password-protected vault and removing the secret beside it',
    !!between && !/\bawait\b/.test(between[1]), between ? between[1] : 'the two steps are no longer next to each other');

  // ------------------------------------------------------------------ the common-password list
  const listSource = read('extension/common-passwords.js');
  const entries = (listSource.match(/globalThis\.COMMON_PASSWORDS = (".*");\n$/) || [])[1];
  const words = entries ? JSON.parse(entries).split('\n') : [];
  check('the common-password list is loaded as data, has about ten thousand entries, and the first ones are the obvious ones',
    words.length > 9000 && words.slice(0, 2).every((word) => ['123456', 'password', '12345678', 'qwerty', '123456789', '12345'].includes(word)) && words.every((word) => word === word.toLowerCase()));
  check('no sample secret of the tests is in the common-password list', !['JBSWY3DPEHPK3PXP', 'GEZDGNBVGY3TQOJQ'].some((secret) => words.includes(secret.toLowerCase())));

  // ------------------------------------------------------------------ the specification and the repository
  const format = read('docs/FORMAT.md');
  check('the specification shows the reference vector the tests use', format.includes(VECTOR.data) && format.includes(VECTOR.ivHex) && format.includes(VECTOR.keyHex)
    && format.includes(VECTOR.plaintext) && format.includes(VECTOR.otherKeyHex));
  check('the license is Apache 2.0', /^(\n|\r\n)?\s*Apache License\s+Version 2\.0/.test(read('LICENSE')) && read('LICENSE').length > 10000);
  for (const file of ['README.md', 'README.zh-CN.md', 'SECURITY.md', 'PRIVACY.md', 'PRIVACY.zh-CN.md', 'CONTRIBUTING.md', 'CHANGELOG.md',
    'THIRD_PARTY_NOTICES.md', 'CODE_OF_CONDUCT.md', 'SUPPORT.md', 'docs/STORE_LISTING.md', 'docs/RELEASING.md']) {
    check(`${file} exists and is not a stub`, fs.existsSync(path.join(ROOT, file)) && read(file).trim().length > 300);
  }
  const tests = fs.readdirSync(path.join(ROOT, 'tests')).filter((name) => name.endsWith('.mjs'));
  check('no test reads an account list from the extension folder',
    !tests.some((name) => /extension['"]?\s*,\s*['"]accounts\.js|extension\/accounts\.js/.test(read('tests/' + name))));
});

finish('static');

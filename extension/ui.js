// Small helpers shared by the popup and the manage page: building the interface, translations,
// the clipboard, the rules for master passwords, and the pieces of the interface both pages have.
(function () {
  'use strict';

  const realI18n = typeof chrome !== 'undefined' && !!chrome.i18n && typeof chrome.i18n.getMessage === 'function';

  // t('key') or t('key', sub1, sub2): the translated string, with $1, $2 ... replaced.
  function t(key, ...subs) {
    if (!realI18n) return key;
    return chrome.i18n.getMessage(key, subs.length ? subs : undefined) || key;
  }

  // The language the interface is shown in: Chinese for the Chinese locales the catalogs cover,
  // English for everything else. The page's language and the links must go by this, not by the
  // browser's own locale, which may be French while the interface falls back to English.
  function language() {
    const ui = (realI18n && chrome.i18n.getUILanguage && chrome.i18n.getUILanguage()) || 'en';
    return /^zh([-_](cn|sg|hans))?$/i.test(ui) ? 'zh-CN' : 'en';
  }

  // h('div', { class: 'row', title: 'x', onclick: fn }, child, 'text', ...)
  // Attributes that are undefined, null or false are skipped; `true` sets the attribute to an empty
  // value. Text is always added as text, never parsed as HTML.
  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [name, value] of Object.entries(attrs)) {
        if (value === undefined || value === null || value === false) continue;
        if (name === 'class') el.className = value;
        else if (name === 'text') el.textContent = value;
        else if (name === 'dataset') Object.assign(el.dataset, value);
        else if (name.startsWith('on') && typeof value === 'function') el.addEventListener(name.slice(2).toLowerCase(), value);
        else if (value === true) el.setAttribute(name, '');
        else el.setAttribute(name, String(value));
      }
    }
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      el.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return el;
  }

  // ---------------------------------------------------------------- messages to the user

  // Says something to a screen reader. Both pages have an element with id "live" for this.
  function announce(text) {
    document.getElementById('live').textContent = text;
  }

  function errorBox() {
    return h('p', { class: 'err', role: 'alert', 'data-testid': 'error' });
  }

  // An error box announces itself (it has role="alert"), so nothing is repeated in the live region.
  function showError(box, message, focus) {
    box.textContent = message;
    if (focus) focus.focus();
  }

  // The message for an exception thrown by the vault or store module.
  function failureMessage(e) {
    const keys = { UNSUPPORTED: 'vaultUnsupported', MALFORMED: 'vaultMalformed', BAD_PASSWORD: 'vaultDamaged', CORRUPT: 'vaultCorrupt' };
    if (e && e.message === MFA_STORE.CHANGED_MESSAGE) return t('vaultChangedElsewhere');
    return t(keys[e && e.code] || 'errorGeneric');
  }

  // A labelled input.
  function field(labelText, control) {
    return h('label', { class: 'field' }, h('span', { text: labelText }), control);
  }

  function passwordInput(testId) {
    return h('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', 'data-testid': testId });
  }

  // The form that asks for the master password; both pages use it. One try at a time: the button is
  // disabled while the key is derived, and after a wrong password the next try waits a moment.
  // `vault()` gives the vault to open; `onUnlocked` gets what the store returned once it opened.
  function unlockForm({ vault, onUnlocked, extra }) {
    const input = passwordInput('unlock-input');
    const error = errorBox();
    const button = h('button', { type: 'submit', class: 'primary', 'data-testid': 'unlock' }, t('unlock'));
    let failures = 0;
    let waiting = false;
    const submit = async () => {
      if (waiting || !input.value) return;
      const password = input.value;
      input.value = '';
      button.disabled = true;
      try {
        const envelope = vault();   // read once: another page may change it while the key is derived
        const { key, payload } = await MFA_STORE.unlock(password, envelope);
        const opened = await MFA_STORE.afterUnlock(password, key, envelope, payload);
        failures = 0;
        await onUnlocked(opened);
      } catch (e) {
        const wrong = e instanceof MFA_VAULT.VaultError && e.code === 'BAD_PASSWORD';
        showError(error, t(wrong ? 'wrongPassword' : failureMessage(e)), input);
        if (wrong) {
          // Slows down someone typing guesses at the keyboard. Real protection is the cost of the
          // key derivation and the strength of the password.
          failures += 1;
          waiting = true;
          await new Promise((resolve) => setTimeout(resolve, Math.min(500 * 2 ** (failures - 1), 5000)));
          waiting = false;
        }
      }
      button.disabled = false;
    };
    return h('form', { class: 'stack', onsubmit: (e) => { e.preventDefault(); submit(); } },
      field(t('masterPasswordLabel'), input), error, button, extra || null);
  }

  // Ctrl+L (Cmd+L on a Mac) locks from any view. Matched by physical key, as browsers match their
  // own shortcuts, so that it works on every keyboard layout. Only without Alt: on Windows and
  // Linux AltGr arrives as Ctrl+Alt, and a Polish keyboard types "ł" with AltGr+L.
  // `applies` says whether there is anything to lock: where there is not, the key is left to the
  // browser, so that Ctrl+L still focuses the address bar of a manage tab.
  function lockOnShortcut(lock, applies = () => true) {
    document.addEventListener('keydown', (e) => {
      if (!(e.metaKey || e.ctrlKey) || e.altKey || !(e.code === 'KeyL' || e.key.toLowerCase() === 'l') || !applies()) return;
      e.preventDefault();
      lock();
    });
  }

  // Deleting everything takes a typed word, not two clicks: the control sits on a screen that anyone
  // can walk up to, and there is no way back without a backup. The word differs per language.
  function resetControl(startClass, startLabel, onConfirm) {
    const word = t('resetWord');
    const typed = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', 'data-testid': 'reset-word' });
    const matches = () => typed.value.trim().toLowerCase() === word.toLowerCase();
    const confirm = h('button', {
      type: 'submit', class: 'danger', 'data-testid': 'reset-confirm', disabled: true,
      onclick: (e) => { if (!matches()) e.preventDefault(); },
    }, t('resetConfirm'));
    typed.addEventListener('input', () => { confirm.disabled = !matches(); });
    const form = h('form', {
      class: 'stack', hidden: true, 'data-testid': 'reset-form',
      onsubmit: (e) => {
        e.preventDefault();
        if (matches()) onConfirm();
      },
    }, h('p', { class: 'note', text: t('resetWarning') }), field(t('resetTypePrompt'), typed), confirm);
    const start = h('button', {
      type: 'button', class: startClass, 'data-testid': 'reset-start',
      onclick: () => {
        start.hidden = true;
        form.hidden = false;
        typed.focus();
      },
    }, startLabel);
    return h('div', { class: 'reset' }, start, form);
  }

  // ---------------------------------------------------------------- clipboard

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (e) {
      // no clipboard permission or the window lost focus: fall back to the old way
    }
    const field = document.createElement('textarea');
    field.value = text;
    field.style.position = 'fixed';
    field.style.opacity = '0';
    document.body.append(field);
    field.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (e) {
      // the browser refused: the caller tells the user to copy by hand
    }
    field.remove();
    return ok;
  }

  // ---------------------------------------------------------------- master password rules

  let common = null;
  function isCommonPassword(password) {
    if (!common) common = new Set(String(globalThis.COMMON_PASSWORDS || '').split('\n'));
    // Compared three times, all lower case and in a normal form: as typed, which catches "12345678"
    // and "passw0rd"; as its letters only, which makes "Password1!", "password 123" and full-width
    // letters all the common password "password"; and as its letters and digits, which makes
    // "12345678!" the common password "12345678", its letters being nothing to compare. A common
    // password with a letter added is on no list, and is not caught.
    const typed = password.normalize('NFKC').toLowerCase();
    const letters = typed.replace(/\P{L}/gu, '');
    const characters = typed.replace(/[^\p{L}\p{N}]/gu, '');
    return common.has(typed) || (letters.length > 0 && common.has(letters)) || (characters.length > 0 && common.has(characters));
  }

  const MIN_PASSWORD_LENGTH = 8;
  const MAX_PASSWORD_LENGTH = 256;

  // A message key when the text cannot be a master password, otherwise null. The last rule keeps
  // out a Unicode block that is still being filled in with combining marks: browsers and other
  // software do not all normalise its characters alike, and a password must normalise the same
  // everywhere, or a backup opens in one place and not the other.
  function passwordProblem(password) {
    const length = Array.from(password).length;
    if (length < MIN_PASSWORD_LENGTH) return 'passwordTooShort';
    if (length > MAX_PASSWORD_LENGTH) return 'passwordTooLong';
    if (isCommonPassword(password)) return 'passwordTooCommon';
    if (/[\u{1ab0}-\u{1aff}]/u.test(password)) return 'passwordUnusualMarks';
    return null;
  }

  // ---------------------------------------------------------------- accounts

  // 6 digits are shown as "123 456"; other lengths are split in the middle (8 -> "1234 5678").
  function formatCode(code) {
    const n = code.length;
    if (n % 3 === 0) return code.replace(/(\d{3})(?=\d)/g, '$1 ');
    if (n % 2 === 0) return code.slice(0, n / 2) + ' ' + code.slice(n / 2);
    return code.slice(0, n - 4) + ' ' + code.slice(n - 4);
  }

  function accountOptions(account) {
    return { period: account.period || 30, digits: account.digits || 6, algorithm: account.algorithm || 'SHA-1' };
  }

  // What to show for an account: the issuer (small, grey) and the account name (bold).
  function accountLabels(account) {
    const split = MFA_TOTP.splitName(account.name);
    return {
      issuer: account.issuer !== undefined ? account.issuer : split.issuer,
      account: account.account !== undefined ? account.account : split.account,
    };
  }

  function accountTitle(account) {
    const { issuer, account: name } = accountLabels(account);
    return [issuer, name].filter(Boolean).join(' ') || account.name;
  }

  // A link other authenticators can scan or paste.
  function otpauthLink(account) {
    const params = new URLSearchParams({ secret: account.secret });
    const { issuer } = accountLabels(account);
    if (issuer) params.set('issuer', issuer);
    const options = accountOptions(account);
    if (options.digits !== 6) params.set('digits', String(options.digits));
    if (options.period !== 30) params.set('period', String(options.period));
    if (options.algorithm !== 'SHA-1') params.set('algorithm', options.algorithm.replace('-', ''));
    return 'otpauth://totp/' + encodeURIComponent(account.name) + '?' + params.toString();
  }

  function pad2(n) {
    return String(n).padStart(2, '0');
  }

  // Local time, for the "added on" note: 2026-12-01 10:00:00
  function nowText() {
    const d = new Date();
    return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' ' +
      pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  // ---------------------------------------------------------------- colours

  const PALETTE = [
    ['#e3ecfd', '#2457c5'], ['#e6f6ec', '#187545'], ['#fdeee3', '#ad4f17'],
    ['#f1e8fb', '#6d3db0'], ['#e4f3f8', '#1c6c8a'], ['#fde9ef', '#b02a5b'],
  ];
  const DARK_PALETTE = [
    ['#283a5c', '#b9ccf5'], ['#1f3d2b', '#a6dcbd'], ['#4a2c1c', '#f3c4a6'],
    ['#362a52', '#d2bdf0'], ['#1d3b45', '#b3dbe8'], ['#48212f', '#f2bcd0'],
  ];

  function hash(text) {
    let value = 0;
    for (const ch of text) value = (value * 31 + ch.codePointAt(0)) >>> 0;
    return value;
  }

  function badgeColors(issuer) {
    const palette = globalThis.matchMedia && globalThis.matchMedia('(prefers-color-scheme: dark)').matches
      ? DARK_PALETTE : PALETTE;
    return palette[hash(issuer) % palette.length];
  }

  // The round badge with the first letter of the issuer. The colours are set through the style
  // object, not a style attribute: the content security policy has no room for inline styles.
  function badge(issuer) {
    const [background, color] = badgeColors(issuer);
    const el = h('div', { class: 'badge', 'aria-hidden': 'true' }, (Array.from(issuer.trim())[0] || '?').toUpperCase());
    el.style.background = background;
    el.style.color = color;
    return el;
  }

  // ---------------------------------------------------------------- pages

  const SOURCE = 'https://github.com/jgsliu7/offline-authenticator-for-chrome';
  const PRIVACY = language() === 'zh-CN' ? 'PRIVACY.zh-CN.md' : 'PRIVACY.md';
  const LINKS = {
    source: SOURCE,
    privacy: SOURCE + '/blob/main/' + PRIVACY,
    format: SOURCE + '/blob/main/docs/FORMAT.md',
  };

  function openManagePage() {
    const url = typeof chrome !== 'undefined' && chrome.runtime ? chrome.runtime.getURL('manage.html') : 'manage.html';
    if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.create) return chrome.tabs.create({ url });
    globalThis.open(url, '_blank');
    return Promise.resolve();
  }

  function version() {
    return (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.getManifest) ? chrome.runtime.getManifest().version : '';
  }

  // ---------------------------------------------------------------- icons

  // Line icons drawn with static SVG. They carry no text and take the current colour.
  const ICONS = {
    lock: '<rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
    sliders: '<path d="M4 7h16M4 12h16M4 17h16"/><circle cx="9" cy="7" r="2" fill="currentColor" stroke="none"/><circle cx="15" cy="12" r="2" fill="currentColor" stroke="none"/><circle cx="7" cy="17" r="2" fill="currentColor" stroke="none"/>',
    pencil: '<path d="M4 20l4-1L19 8a2 2 0 0 0-3-3L5 16z"/>',
  };

  function icon(name) {
    const svg = new DOMParser().parseFromString(
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (ICONS[name] || '') + '</svg>',
      'image/svg+xml',
    ).documentElement;
    return document.importNode(svg, true);
  }

  globalThis.MFA_UI = {
    t, language, h, announce, errorBox, showError, failureMessage, field, passwordInput, unlockForm, resetControl, lockOnShortcut,
    copyText, passwordProblem, formatCode,
    accountOptions, accountLabels, accountTitle, otpauthLink, nowText, badge, openManagePage, version,
    LINKS, icon,
  };
})();

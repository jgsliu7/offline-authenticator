// Small helpers shared by the popup and the manage page: building the interface, translations,
// the clipboard, and the rules for master passwords.
(function () {
  'use strict';

  const realI18n = typeof chrome !== 'undefined' && !!chrome.i18n && typeof chrome.i18n.getMessage === 'function';

  // t('key') or t('key', sub1, sub2): the translated string, with $1, $2 ... replaced.
  function t(key, ...subs) {
    if (!realI18n) return key;
    return chrome.i18n.getMessage(key, subs.length ? subs : undefined) || key;
  }

  function language() {
    return (realI18n && chrome.i18n.getUILanguage && chrome.i18n.getUILanguage()) || 'en';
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

  function clear(el) {
    el.replaceChildren();
    return el;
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
      ok = false;
    }
    field.remove();
    return ok;
  }

  // ---------------------------------------------------------------- master password rules

  let common = null;
  function isCommonPassword(password) {
    if (!common) common = new Set(String(globalThis.COMMON_PASSWORDS || '').split('\n'));
    return common.has(password.normalize('NFC').toLowerCase());
  }

  const MIN_PASSWORD_LENGTH = 8;
  const MAX_PASSWORD_LENGTH = 256;

  // A message key when the text cannot be a master password, otherwise null.
  function passwordProblem(password) {
    const length = Array.from(password).length;
    if (length < MIN_PASSWORD_LENGTH) return 'passwordTooShort';
    if (length > MAX_PASSWORD_LENGTH) return 'passwordTooLong';
    if (isCommonPassword(password)) return 'passwordTooCommon';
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
    ['#e3ecfd', '#2457c5'], ['#e6f6ec', '#1a7f4b'], ['#fdeee3', '#b4531b'],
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

  // The round badge with the first letter of the issuer.
  function badge(issuer) {
    const [background, color] = badgeColors(issuer);
    return h('div', {
      class: 'badge',
      'aria-hidden': 'true',
      style: 'background:' + background + ';color:' + color,
    }, (Array.from(issuer.trim())[0] || '?').toUpperCase());
  }

  // ---------------------------------------------------------------- pages

  const LINKS = {
    source: 'https://github.com/jgsliu7/offline-authenticator',
    privacy: 'https://github.com/jgsliu7/offline-authenticator/blob/main/PRIVACY.md',
    format: 'https://github.com/jgsliu7/offline-authenticator/blob/main/docs/FORMAT.md',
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
    t, language, h, clear, copyText, passwordProblem, MIN_PASSWORD_LENGTH, formatCode,
    accountOptions, accountLabels, accountTitle, otpauthLink, nowText, badge, openManagePage, version,
    LINKS, icon,
  };
})();

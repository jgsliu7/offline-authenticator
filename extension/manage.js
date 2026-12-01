// The manage page, opened in a tab from the popup: export, import, master password, lock policy, reset.
// It lives in a tab rather than in the popup because file pickers and downloads need a page that
// stays open.
(function () {
  'use strict';

  const UI = MFA_UI;
  const { t, h, announce, errorBox, showError, failureMessage, field, passwordInput } = UI;
  const view = document.getElementById('view');
  document.documentElement.lang = UI.language();

  const MAX_IMPORT_BYTES = 4 * 1024 * 1024;
  const state = { prefs: null, vault: null, key: null, keyStamp: null, accounts: [] };
  let generation = 0;

  // ------------------------------------------------------------ small helpers

  function render(...children) {
    view.replaceChildren(h('div', { class: 'page' }, children));
  }

  // A line that reports what just happened in one section.
  function statusLine() {
    const el = h('p', { class: 'status-line', role: 'status', 'data-testid': 'status' });
    return {
      el,
      set: (text, kind) => {
        el.textContent = text;
        el.className = 'status-line ' + (kind || '');
        announce(text);
      },
    };
  }

  function choice(input, title, description) {
    return h('label', { class: 'choice' }, input, h('span', {}, h('strong', { text: title }), h('small', { text: description })));
  }

  function section(title, intro, ...body) {
    return h('section', { class: 'card' }, h('h2', { text: title }), intro ? h('p', { class: 'note', text: intro }) : null, ...body);
  }

  function dayStamp() {
    return UI.nowText().slice(0, 10);
  }

  // Saves a text file through the browser's own download, so that no download permission is needed.
  function download(filename, text) {
    const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
    const link = h('a', { href: url, download: filename });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }

  async function persist() {
    state.vault = await MFA_STORE.writeAccounts(state.key, state.vault, state.accounts);
  }

  // ------------------------------------------------------------ starting up

  async function boot() {
    const current = ++generation;
    state.accounts = [];
    state.prefs = await MFA_STORE.getPrefs();
    const vault = await MFA_STORE.getVault();
    if (current !== generation) return;
    if (!vault) {
      state.vault = null;
      state.key = null;
      return render(header(), section(t('manageNotSetUpTitle'), t('manageNotSetUp')));
    }
    state.vault = vault;
    // Under the every-time policy the key is kept in this page only, for as long as the tab is open.
    // Under the other policies the session area is the one place the key lives, so a lock made
    // anywhere, the popup included, or the idle time running out, is honoured here too.
    const own = state.prefs.lockPolicy === 'always' && state.key && state.keyStamp === MFA_STORE.stampOf(vault);
    let key = own ? state.key : null;
    if (!key) key = await MFA_STORE.unlockedKey(vault, state.prefs);
    if (current !== generation) return;
    if (!key) {
      state.key = null;
      return render(header(), lockedCard());
    }
    try {
      state.accounts = (await MFA_VAULT.open(key, vault)).payload.accounts;
    } catch (e) {
      state.key = null;
      return render(header(), lockedCard());
    }
    if (current !== generation) return;
    state.key = key;
    state.keyStamp = MFA_STORE.stampOf(vault);
    render(header(), exportSection(), importSection(), passwordSection(), lockSection(), resetSection(), aboutSection());
  }

  MFA_STORE.onChanged(async (changes, area) => {
    if (area === 'local' && changes[MFA_STORE.KEYS.prefs]) {
      // The lock policy may have been chosen in the other page. Nothing to rebuild for, but the
      // timers and the next boot must follow the policy that is in force now.
      state.prefs = await MFA_STORE.getPrefs();
    }
    if (area === 'local' && changes[MFA_STORE.KEYS.vault]) {
      if (MFA_STORE.wasWrittenHere(changes[MFA_STORE.KEYS.vault].newValue)) return;
      boot();
    } else if (area === 'session' && changes[MFA_STORE.KEYS.locked]) {
      // Locked in another page. Under "always" this page held the only other copy of the key.
      if (MFA_STORE.wasLockedHere(changes)) return;
      state.key = null;
      boot();
    } else if (area === 'session' && changes[MFA_STORE.KEYS.key] && changes[MFA_STORE.KEYS.key].newValue
      && MFA_STORE.wasUnlockedHere(changes)) {
      return;   // this page's own unlock
    } else if (area === 'session' && (changes[MFA_STORE.KEYS.key] || changes[MFA_STORE.KEYS.stamp])) {
      boot();
    }
  });

  // Locks at once, as the popup does: the key leaves the session area and this page.
  async function lockNow() {
    if (!state.key) return;
    state.key = null;
    await MFA_STORE.lock();
    await boot();
  }

  // This page can stay open in a tab for hours. Notice when the lock policy has locked the vault, and
  // then lock properly, so that no key is left in the session area. Under "always" there is nothing
  // to look for, and a rebuild every thirty seconds would wipe whatever the user is typing.
  setInterval(async () => {
    if (state.prefs.lockPolicy !== 'always' && state.key && !(await MFA_STORE.peekUnlockedKey(state.vault, state.prefs))) await lockNow();
  }, 30000);
  const active = () => { if (state.key) MFA_STORE.touch(); };
  document.addEventListener('keydown', active);
  document.addEventListener('pointerdown', active);

  function header() {
    return h('header', {},
      h('h1', { text: t('manageTitle') }),
      h('div', { class: 'tools' },
        UI.version() ? h('span', { class: 'version', text: 'v' + UI.version() }) : null,
        h('button', {
          type: 'button', class: 'icon', 'data-testid': 'lock', title: t('lockNow'), 'aria-label': t('lockNow'),
          onclick: () => lockNow(),
        }, UI.icon('lock'))));
  }

  function lockedCard() {
    const input = passwordInput('unlock-input');
    const error = errorBox();
    const submit = async () => {
      if (!input.value) return;
      const password = input.value;
      input.value = '';
      try {
        const { key, payload } = await MFA_STORE.unlock(password, state.vault);
        const opened = await MFA_STORE.afterUnlock(password, key, state.vault, payload);
        state.vault = opened.vault;
        state.key = opened.key;
        state.keyStamp = MFA_STORE.stampOf(opened.vault);
        await boot();
      } catch (e) {
        const wrong = e instanceof MFA_VAULT.VaultError && e.code === 'BAD_PASSWORD';
        showError(error, t(wrong ? 'wrongPassword' : failureMessage(e)), input);
      }
    };
    return section(t('manageLockedTitle'), t('manageLockedIntro'),
      h('form', { class: 'stack', onsubmit: (e) => { e.preventDefault(); submit(); } },
        field(t('masterPasswordLabel'), input), error,
        h('button', { type: 'submit', class: 'primary', 'data-testid': 'unlock' }, t('unlock'))));
  }

  // ------------------------------------------------------------ export

  function exportSection() {
    const status = statusLine();
    const password = passwordInput('export-password');
    const error = errorBox();
    const start = h('button', {
      type: 'button', class: 'primary', 'data-testid': 'export-start',
      onclick: () => {
        start.hidden = true;
        form.hidden = false;
        password.focus();
      },
    }, t('exportButton'));
    const form = h('form', {
      class: 'stack', hidden: true, 'data-testid': 'export-form',
      onsubmit: async (e) => {
        e.preventDefault();
        const given = password.value;
        password.value = '';
        if (!(await MFA_STORE.verifyPassword(given, state.vault))) return showError(error, t('wrongPassword'), password);
        // The master password is asked for again because a backup holds every seed. The backup gets
        // a fresh salt, so it is not a copy of what is stored on this device.
        try {
          const salt = MFA_VAULT.randomBytes(16);
          const key = await MFA_VAULT.deriveKey(given, salt, MFA_VAULT.RECOMMENDED_ITERATIONS);
          const { envelope } = await MFA_VAULT.seal(key, { accounts: state.accounts }, { salt, iterations: MFA_VAULT.RECOMMENDED_ITERATIONS });
          download('offline-authenticator-backup-' + dayStamp() + '.json', MFA_VAULT.serialize(envelope));
        } catch (err) {
          return showError(error, failureMessage(err), password);
        }
        form.hidden = true;
        start.hidden = false;
        status.set(t('exportedOne', state.accounts.length), 'ok');
        state.prefs = await MFA_STORE.setPrefs({ backupAt: UI.nowText() });
      },
    }, field(t('masterPasswordLabel'), password), error,
    h('button', { type: 'submit', class: 'primary', 'data-testid': 'export-confirm' }, t('exportConfirm')));
    return section(t('exportSectionTitle'), t('exportSectionIntro'), start, form, status.el);
  }

  // ------------------------------------------------------------ import

  // Reads the plaintext lists the importer accepts (docs/FORMAT.md section 8), or returns null when
  // the text is none of them.
  function readLegacy(text) {
    let list;
    try {
      list = MFA_VAULT.parseLegacyAccounts(text);
    } catch (e) {
      return null;
    }
    if (!list.length || list.some((item) => !item || typeof item !== 'object' || Array.isArray(item))) return null;
    return list.map((item, index) => {
      try {
        return MFA_VAULT.normalizeAccount({
          id: typeof item.id === 'string' ? item.id : MFA_VAULT.newId(),
          name: String(item.name == null ? '' : item.name).trim(),
          secret: MFA_TOTP.normalizeSecret(item.secret) || item.secret,
          issuer: item.issuer,
          account: item.account,
          period: item.period,
          digits: item.digits,
          algorithm: item.algorithm,
          added: typeof item.added === 'string' ? item.added.slice(0, 32) : undefined,
        });
      } catch (e) {
        throw new Error(t('importBadEntry', index + 1), { cause: e });
      }
    });
  }

  function readOtpauth(text) {
    const lines = text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    if (!lines.length || !lines.every((line) => /^otpauth:\/\//i.test(line))) return null;
    const accounts = [];
    for (const [index, line] of lines.entries()) {
      const parsed = MFA_VAULT.parseOtpauth(line);
      if (parsed.error) throw new Error(t(parsed.error) + ' (' + t('importLine', index + 1) + ')');
      try {
        accounts.push(MFA_VAULT.normalizeAccount(Object.assign({ id: MFA_VAULT.newId(), added: UI.nowText() }, parsed.data)));
      } catch (e) {
        throw new Error(t(failureMessage(e)) + ' (' + t('importLine', index + 1) + ')', { cause: e });   // a label that is too long, for instance
      }
    }
    return accounts;
  }

  function importSection() {
    const error = errorBox();
    const status = statusLine();
    const review = h('div', { class: 'review', 'data-testid': 'import-review', hidden: true });
    const paste = h('textarea', {
      rows: '4', spellcheck: 'false', placeholder: t('importPastePlaceholder'), 'aria-label': t('importPasteLabel'),
      'data-testid': 'import-text',
    });
    const chosenName = h('span', { class: 'note', 'data-testid': 'import-file-name', hidden: true });
    const file = h('input', {
      type: 'file', accept: '.json,.js,.txt,application/json,text/plain', 'aria-label': t('importFileLabel'),
      'data-testid': 'import-file',
    });
    file.addEventListener('change', async () => {
      const chosen = file.files && file.files[0];
      file.value = '';   // so that picking the same file again fires the event again
      if (!chosen) return;
      chosenName.textContent = chosen.name;
      chosenName.hidden = false;
      announce(chosen.name);
      if (chosen.size > MAX_IMPORT_BYTES) return showError(error, t('importTooLarge'));
      try {
        handle(await chosen.text());
      } catch (err) {
        showError(error, failureMessage(err));
      }
    });

    // Asks for the password of a vault file, then shows the preview. The file is checked first:
    // one that cannot be read must not cost a password prompt.
    function askVaultPassword(envelope) {
      try {
        MFA_VAULT.inspectEnvelope(envelope);
      } catch (e) {
        return showError(error, failureMessage(e));
      }
      const password = passwordInput('import-password');
      const box = errorBox();
      review.hidden = false;
      review.replaceChildren(h('p', { class: 'note', text: t('importNeedsPassword') }),
        h('form', {
          class: 'stack',
          onsubmit: async (e) => {
            e.preventDefault();
            const given = password.value;
            password.value = '';
            try {
              preview((await MFA_STORE.unlock(given, envelope)).payload.accounts);
            } catch (err) {
              const wrong = err instanceof MFA_VAULT.VaultError && err.code === 'BAD_PASSWORD';
              showError(box, t(wrong ? 'wrongPassword' : failureMessage(err)), password);
            }
          },
        }, field(t('masterPasswordLabel'), password), box,
        h('button', { type: 'submit', class: 'primary', 'data-testid': 'import-decrypt' }, t('unlock'))));
      password.focus();
    }

    // Shows what a source holds and lets the user merge it into the list or replace the list with it.
    function preview(list) {
      // The same secret twice inside one source is one account.
      const incoming = [];
      const seen = new Set();
      for (const item of list) {
        if (seen.has(item.secret)) continue;
        seen.add(item.secret);
        incoming.push(item);
      }
      const known = new Set(state.accounts.map((item) => item.secret));
      const fresh = incoming.filter((item) => !known.has(item.secret));
      const duplicates = incoming.length - fresh.length;
      // An id that is taken already gets a new one.
      const taken = new Set(state.accounts.map((item) => item.id));
      for (const item of incoming) {
        if (taken.has(item.id)) item.id = MFA_VAULT.newId();
        taken.add(item.id);
      }
      if (!fresh.length) {
        review.hidden = false;
        const note = h('p', { class: 'note', 'data-testid': 'import-nothing', tabindex: '-1', text: t('importNothingNew', incoming.length) });
        review.replaceChildren(note);
        return note.focus();   // the result appears below the fold: move the focus, so it is read
      }
      const box = errorBox();
      const merge = h('input', { type: 'radio', name: 'import-mode', value: 'merge', checked: true, 'data-testid': 'import-merge' });
      const replace = h('input', { type: 'radio', name: 'import-mode', value: 'replace', 'data-testid': 'import-replace' });
      const replacePassword = passwordInput('import-replace-password');
      const replaceField = h('div', { class: 'stack', hidden: true }, field(t('masterPasswordLabel'), replacePassword));
      const sync = () => { replaceField.hidden = !replace.checked; };
      merge.addEventListener('change', sync);
      replace.addEventListener('change', sync);
      const summary = h('p', { 'data-testid': 'import-summary', tabindex: '-1', text: duplicates ? t('importPreviewSomeNew', fresh.length, duplicates) : t('importPreview', fresh.length) });
      review.hidden = false;
      review.replaceChildren(
        summary,
        h('div', { class: 'choices', role: 'radiogroup', 'aria-label': t('importChoicesLabel') },
          choice(merge, t('importMerge'), t('importMergeDesc')),
          choice(replace, t('importReplace'), t('importReplaceDesc'))),
        replaceField, box,
        h('button', {
          type: 'button', class: 'primary', 'data-testid': 'import-confirm',
          onclick: async () => {
            // Replacing throws the current accounts away, so it asks for the master password.
            if (replace.checked) {
              const given = replacePassword.value;
              replacePassword.value = '';
              if (!(await MFA_STORE.verifyPassword(given, state.vault))) return showError(box, t('wrongPassword'), replacePassword);
            }
            // Merging adds what is new; replacing makes the list exactly what the source holds.
            const before = state.accounts;
            const merged = replace.checked ? incoming : before.concat(fresh);
            state.accounts = merged;
            try {
              await persist();
            } catch (err) {
              state.accounts = before;   // nothing was stored, so the page goes back to the list it has
              return showError(box, failureMessage(err));
            }
            review.hidden = true;
            review.replaceChildren();
            paste.value = '';   // what was pasted is in the vault now; the page should not keep a plaintext copy
            status.set(t('importedOne', replace.checked ? incoming.length : merged.length - before.length), 'ok');
          },
        }, t('importConfirm')));
      summary.focus();
    }

    function handle(text) {
      error.textContent = '';
      status.set('');
      let value = null;
      try {
        value = MFA_VAULT.parseText(text);
      } catch (e) {
        // not JSON: maybe a legacy list or otpauth links
      }
      if (value && typeof value === 'object' && !Array.isArray(value) && value.format !== undefined) {
        if (value.format !== MFA_VAULT.FORMAT) return showError(error, t('vaultUnsupported'));
        return askVaultPassword(value);
      }
      let accounts = null;
      let problem = null;
      try {
        accounts = readLegacy(text);
        if (!accounts) accounts = readOtpauth(text);
      } catch (e) {
        problem = e.message;
      }
      if (problem) return showError(error, problem);
      if (!accounts) return showError(error, t('importUnrecognized'));
      preview(accounts);
    }

    return section(t('importSectionTitle'), t('importSectionIntro'),
      h('div', { class: 'row-actions' }, h('label', { class: 'file-button' }, file, t('importFileLabel')), chosenName),
      paste, error,
      h('div', { class: 'row-actions' },
        h('button', { type: 'button', 'data-testid': 'import-parse', onclick: () => handle(paste.value) }, t('importParseButton'))),
      review, status.el);
  }

  // ------------------------------------------------------------ master password

  function passwordSection() {
    const current = passwordInput('current-password');
    const next = passwordInput('new-password');
    const repeat = passwordInput('repeat-password');
    const error = errorBox();
    const status = statusLine();
    return section(t('passwordSectionTitle'), null,
      h('form', {
        class: 'stack',
        onsubmit: async (e) => {
          e.preventDefault();
          status.set('');
          error.textContent = '';
          const chosen = next.value;
          const problem = UI.passwordProblem(chosen);
          if (problem) return showError(error, t(problem), next);
          if (chosen !== repeat.value) return showError(error, t('passwordMismatch'), repeat);
          const given = current.value;
          current.value = '';
          next.value = '';
          repeat.value = '';
          if (!(await MFA_STORE.verifyPassword(given, state.vault))) return showError(error, t('wrongPassword'), current);
          // A new salt as well, so that nothing of the old key survives. The vault is checked first:
          // an account added in the popup while the new password was being typed must not be lost.
          try {
            const { vault, key } = await MFA_STORE.createVault(chosen, state.accounts, state.vault);
            state.vault = vault;
            state.key = key;
            state.keyStamp = MFA_STORE.stampOf(vault);
            status.set(t('passwordChanged'), 'ok');
          } catch (err) {
            showError(error, failureMessage(err));
          }
        },
      },
      field(t('currentPasswordLabel'), current),
      field(t('newPasswordLabel'), next),
      field(t('repeatPasswordLabel'), repeat),
      h('p', { class: 'note', text: t('passwordHint') }),
      error,
      h('button', { type: 'submit', class: 'primary', 'data-testid': 'password-save' }, t('passwordChangeButton'))),
      status.el);
  }

  // ------------------------------------------------------------ lock policy

  function lockSection() {
    const status = statusLine();
    const apply = async (policy) => {
      if (policy === state.prefs.lockPolicy) return;
      const was = state.prefs.lockPolicy;
      state.prefs = await MFA_STORE.setPrefs({ lockPolicy: policy });
      if (policy === 'always') {
        // Forget the key that is in memory right away, in this page and in the others.
        state.key = null;
        await MFA_STORE.lock();
        await boot();
        return;
      }
      if (was === 'always' && state.key) {
        // The key this page kept for itself now belongs in the session area, with the others.
        await MFA_STORE.rememberUnlock(state.key, state.vault);
      }
      status.set(t('lockSaved'), 'ok');
    };
    const radios = MFA_STORE.LOCK_POLICIES.map((policy) => choice(
      h('input', {
        type: 'radio', name: 'lock', value: policy, 'data-testid': 'lock-' + policy,
        ...(policy === state.prefs.lockPolicy ? { checked: true } : {}),
        onchange: () => apply(policy),
      }),
      t('lockName_' + policy), t('lockDesc_' + policy),
    ));
    return section(t('lockSectionTitle'), t('lockSectionIntro'),
      h('div', { class: 'choices', role: 'radiogroup', 'aria-label': t('lockChoicesLabel') }, radios), status.el);
  }

  // ------------------------------------------------------------ reset

  function resetSection() {
    return section(t('resetSectionTitle'), null,
      UI.resetControl('danger', t('resetEverything'), async () => {
        await MFA_STORE.resetVault();
        await boot();
      }));
  }

  // ------------------------------------------------------------ about

  function aboutSection() {
    const link = (label, url) => h('a', { href: url, target: '_blank', rel: 'noopener' }, label);
    return section(t('aboutTitle'), t('aboutIntro'),
      h('ul', { class: 'links' },
        h('li', {}, link(t('sourceLink'), UI.LINKS.source)),
        h('li', {}, link(t('privacyLink'), UI.LINKS.privacy)),
        h('li', {}, link(t('formatLink'), UI.LINKS.format)),
        h('li', {}, link(t('recoverLink'), UI.LINKS.source + '/blob/main/tools/recover.py'))));
  }

  boot();
})();

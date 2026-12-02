// The manage page, opened in a tab from the popup: export, import, master password, lock policy, reset.
// It lives in a tab rather than in the popup because file pickers and downloads need a page that
// stays open.
(function () {
  'use strict';

  const UI = MFA_UI;
  const { t, h, announce, errorBox, showError, failureMessage, field, passwordInput } = UI;
  const view = document.getElementById('view');

  const MAX_IMPORT_BYTES = 4 * 1024 * 1024;

  // ------------------------------------------------------------ small helpers

  function render(...children) {
    view.replaceChildren(h('div', { class: 'page' }, children));
  }

  // A line that reports what just happened in one section.
  function statusLine() {
    const el = h('p', { class: 'status-line', role: 'status', tabindex: '-1', 'data-testid': 'status' });
    return {
      el,
      // The line sits where the user was not looking, or the page scrolled on: bring the focus to it,
      // and with the focus the view.
      focus: () => el.focus(),
      set: (text, kind) => {
        el.textContent = text;
        el.className = 'status-line ' + (kind || '');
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

  // The page's lock state, and how it follows the rest of the extension, live in page.js. This
  // file only says what to show in each of the three states.
  // A write refused because another page changed the vault is followed at once by the rebuild that
  // the other page's write calls for, which would wipe the message. So it travels to the next page.
  let notice = null;   // { text, kind }
  const noticed = () => {
    const message = notice;
    notice = null;
    return message ? h('p', { class: 'status-line ' + (message.kind || ''), role: 'status', 'data-testid': 'notice', text: message.text }) : null;
  };

  // One submission at a time: the button is disabled while a key is derived, so that a double
  // click cannot write twice or download twice.
  function once(button, work) {
    return async (e) => {
      e.preventDefault();
      if (button.disabled) return;
      button.disabled = true;
      try {
        await work();
      } finally {
        button.disabled = false;
      }
    };
  }
  const page = MFA_PAGE.create({
    setup: () => render(header(), section(t('manageNotSetUpTitle'), t('manageNotSetUp'))),
    locked: () => render(header(), lockedCard()),
    unlocked: () => render(header(), noticed(), exportSection(), importSection(), passwordSection(), state.device ? null : lockSection(), resetSection(), aboutSection()),
  });
  const state = page.state;
  const { boot } = page;

  function header() {
    return h('header', {},
      h('h1', { text: t('manageTitle') }),
      h('div', { class: 'tools' },
        UI.version() ? h('span', { class: 'version', text: 'v' + UI.version() }) : null,
        state.key && !state.device ? h('button', {
          type: 'button', class: 'icon', 'data-testid': 'lock', title: t('lockNow'), 'aria-label': t('lockNow'),
          onclick: () => page.lockNow(),
        }, UI.icon('lock')) : null));
  }

  function lockedCard() {
    const form = UI.unlockForm({ vault: () => state.vault, onUnlocked: page.admit });
    setTimeout(() => form.querySelector('[data-testid="unlock-input"]').focus(), 0);   // once it is on the page
    return section(t('manageLockedTitle'), t('manageLockedIntro'), form);
  }

  // ------------------------------------------------------------ export

  function exportSection() {
    const status = statusLine();
    const password = passwordInput('export-password');
    const repeat = passwordInput('export-repeat');
    const error = errorBox();
    const start = h('button', {
      type: 'button', class: 'primary', 'data-testid': 'export-start',
      onclick: () => {
        start.hidden = true;
        form.hidden = false;
        error.textContent = '';   // what went wrong last time is not what is on screen now
        password.focus();
      },
    }, t('exportButton'));
    // A backup holds every secret, so it is never written in a form anyone can read. With a master
    // password it is sealed with that, after asking for it again. Without one, the user chooses a
    // password for this file. Either way the file gets a fresh salt, so it is not a copy of what is
    // stored on this device.
    const confirm = h('button', { type: 'submit', class: 'primary', 'data-testid': 'export-confirm' }, t('exportConfirm'));
    const form = h('form', {
      class: 'stack', hidden: true, 'data-testid': 'export-form',
      onsubmit: once(confirm, async () => {
        error.textContent = '';
        const given = password.value;
        const again = repeat.value;
        password.value = '';
        repeat.value = '';
        if (state.device) {
          const problem = UI.passwordProblem(given);
          if (problem) return showError(error, t(problem), password);
          if (given !== again) return showError(error, t('passwordMismatch'), repeat);
        } else if (!(await MFA_STORE.verifyPassword(given, state.vault))) {
          return showError(error, t('wrongPassword'), password);
        }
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
        status.focus();
        state.prefs = await MFA_STORE.setPrefs({ backupAt: UI.nowText() });
      }),
    }, state.device ? h('p', { class: 'note', text: t('exportBackupPasswordIntro') }) : null,
    field(t(state.device ? 'exportBackupPasswordLabel' : 'masterPasswordLabel'), password),
    state.device ? field(t('repeatPasswordLabel'), repeat) : null,
    error, confirm);
    return section(t('exportSectionTitle'), t(state.device ? 'exportSectionIntroDevice' : 'exportSectionIntro'), start, form, status.el);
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
      if (incoming.length > MFA_VAULT.MAX_ACCOUNTS || state.accounts.length + fresh.length > MFA_VAULT.MAX_ACCOUNTS) {
        return showError(error, t('tooManyAccounts', MFA_VAULT.MAX_ACCOUNTS));
      }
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
      const sync = () => { replaceField.hidden = !replace.checked || state.device; };
      merge.addEventListener('change', sync);
      replace.addEventListener('change', sync);
      const summary = h('p', { 'data-testid': 'import-summary', tabindex: '-1', text: duplicates ? t('importPreviewSomeNew', fresh.length, duplicates) : t('importPreview', fresh.length) });
      review.hidden = false;
      review.replaceChildren(
        summary,
        h('div', { class: 'choices', role: 'radiogroup', 'aria-label': t('importChoicesLabel') },
          choice(merge, t('importMerge'), t('importMergeDesc')),
          choice(replace, t('importReplace'), t(state.device ? 'importReplaceDescDevice' : 'importReplaceDesc'))),
        replaceField, box,
        h('button', {
          type: 'button', class: 'primary', 'data-testid': 'import-confirm',
          onclick: async () => {
            // Replacing throws the current accounts away, so it asks for the master password, when there is one.
            if (replace.checked && !state.device) {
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
              if (err && err.message === MFA_STORE.CHANGED_MESSAGE) notice = { text: failureMessage(err), kind: 'err' };
              return showError(box, failureMessage(err));
            }
            review.hidden = true;
            review.replaceChildren();
            paste.value = '';   // what was pasted is in the vault now; the page should not keep a plaintext copy
            status.set(t('importedOne', replace.checked ? incoming.length : merged.length - before.length), 'ok');
            status.focus();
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
    const status = statusLine();
    if (state.device) {
      const next = passwordInput('new-password');
      const repeat = passwordInput('repeat-password');
      const error = errorBox();
      const setButton = h('button', { type: 'submit', class: 'primary', 'data-testid': 'password-set' }, t('passwordSetButton'));
      return section(t('passwordSectionTitle'), t('passwordSetIntro'),
        h('form', {
          class: 'stack',
          onsubmit: once(setButton, async () => {
            status.set('');
            error.textContent = '';
            const chosen = next.value;
            const problem = UI.passwordProblem(chosen);
            if (problem) return showError(error, t(problem), next);
            if (chosen !== repeat.value) return showError(error, t('passwordMismatch'), repeat);
            next.value = '';
            repeat.value = '';
            // The password-protected vault is written first and the secret beside it removed after,
            // so that the two never disagree in the order that would lock the user out. Nothing may
            // be awaited from one to the other: the removal is safe only because it follows the
            // write at once, before another page can make a vault that needs the secret
            // (docs/ARCHITECTURE.md, under Locking). The static suite checks this.
            try {
              const { vault, key } = await MFA_STORE.createVault(chosen, state.accounts, state.vault);
              state.vault = vault;
              state.key = key;
              state.keyStamp = MFA_STORE.stampOf(vault);
              await MFA_STORE.forgetDeviceSecret();
              notice = { text: t('passwordSetDone'), kind: 'ok' };
            } catch (err) {
              notice = { text: failureMessage(err), kind: 'err' };
            }
            await boot();   // from now on there are lock controls, and a password to ask for
          }),
        },
        field(t('newPasswordLabel'), next),
        field(t('repeatPasswordLabel'), repeat),
        h('p', { class: 'note', text: t('passwordHint') }),
        error,
        setButton),
        status.el);
    }
    const current = passwordInput('current-password');
    const next = passwordInput('new-password');
    const repeat = passwordInput('repeat-password');
    const error = errorBox();
    const removePassword = passwordInput('remove-password');
    const removeError = errorBox();
    const saveButton = h('button', { type: 'submit', class: 'primary', 'data-testid': 'password-save' }, t('passwordChangeButton'));
    const removeButton = h('button', { type: 'submit', class: 'danger', 'data-testid': 'password-remove' }, t('passwordRemoveButton'));
    return section(t('passwordSectionTitle'), t('passwordModeIntro'),
      h('form', {
        class: 'stack',
        onsubmit: once(saveButton, async () => {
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
        }),
      },
      field(t('currentPasswordLabel'), current),
      field(t('newPasswordLabel'), next),
      field(t('repeatPasswordLabel'), repeat),
      h('p', { class: 'note', text: t('passwordHint') }),
      error,
      saveButton),
      // Removing the password asks for it: it is what stands between a stranger and the codes.
      h('form', {
        class: 'stack', 'data-testid': 'password-remove-form',
        onsubmit: once(removeButton, async () => {
          removeError.textContent = '';
          const given = removePassword.value;
          removePassword.value = '';
          if (!(await MFA_STORE.verifyPassword(given, state.vault))) return showError(removeError, t('wrongPassword'), removePassword);
          try {
            const made = await MFA_STORE.createDeviceVault(state.accounts, state.vault);
            state.vault = made.vault;
            state.key = made.key;
            state.keyStamp = MFA_STORE.stampOf(made.vault);
            notice = { text: t('passwordRemoveDone'), kind: 'ok' };
          } catch (err) {
            notice = { text: failureMessage(err), kind: 'err' };
          }
          await boot();   // from now on the codes are protected by the computer's login only
        }),
      },
      h('p', { class: 'note', text: t('passwordRemoveIntro') }),
      field(t('currentPasswordLabel'), removePassword), removeError,
      removeButton),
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

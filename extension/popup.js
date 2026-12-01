// The popup: set a master password, unlock, and copy codes.
(function () {
  'use strict';

  const UI = MFA_UI;
  const { t, h, announce, errorBox, showError, failureMessage, field } = UI;
  const view = document.getElementById('view');
  document.documentElement.lang = UI.language();

  const RING = 2 * Math.PI * 8;
  const PERIOD = 30;                 // the countdown ring in the header

  const state = { prefs: null, vault: null, key: null, keyStamp: null, accounts: [], generation: 0 };
  let rows = [];                     // the rows on screen, in display order
  let selected = 0;                  // which of the visible rows is selected
  let searchEl = null;
  let emptyEl = null;
  let clockEl = null;
  let clockRing = null;
  let clockLabel = null;
  let footerText = null;
  let footerActions = null;
  let statusTimer = 0;
  let tickTimer = 0;
  let afterRender = null;            // a status message to show once the list has been rebuilt
  let draft = {};                    // answers collected during first-time setup

  // ------------------------------------------------------------ small helpers

  const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  function show(node) {
    clearInterval(tickTimer);
    view.replaceChildren(node);
  }

  function backLink(onBack) {
    return h('button', { type: 'button', class: 'link back', 'data-testid': 'back', onclick: onBack }, '← ' + t('back'));
  }

  // Locks at once: the key leaves the memory area and this page, and the page asks for the password.
  async function lockNow() {
    if (!state.key) return;
    state.key = null;
    await MFA_STORE.lock();
    await boot();
  }

  function lockButton() {
    return h('button', {
      type: 'button', class: 'icon', 'data-testid': 'lock', title: t('lockNow'), 'aria-label': t('lockNow'),
      onclick: () => lockNow(),
    }, UI.icon('lock'));
  }

  function manageButton() {
    return h('button', {
      type: 'button', class: 'icon', 'data-testid': 'manage', title: t('manageTitle'), 'aria-label': t('manageTitle'),
      onclick: () => UI.openManagePage(),
    }, UI.icon('sliders'));
  }

  // ------------------------------------------------------------ starting up

  async function boot() {
    const generation = ++state.generation;
    const pending = afterRender;
    afterRender = null;
    MFA_TOTP.clearKeys();
    state.accounts = [];
    rows = [];
    state.prefs = await MFA_STORE.getPrefs();
    const vault = await MFA_STORE.getVault();
    if (generation !== state.generation) return;
    if (!vault) {
      state.vault = null;
      state.key = null;
      return showSetup(0);
    }
    state.vault = vault;
    // Under the every-time policy the key is kept in this page only, for as long as it is open.
    // Under the other policies the session area is the one place the key lives, so a lock made
    // anywhere, the manage page included, or the idle time running out, is honoured here too.
    const own = state.prefs.lockPolicy === 'always' && state.key && state.keyStamp === MFA_STORE.stampOf(vault);
    let key = own ? state.key : null;
    if (!key) key = await MFA_STORE.unlockedKey(vault, state.prefs);
    if (generation !== state.generation) return;
    if (!key) {
      state.key = null;
      return showLocked();
    }
    try {
      state.accounts = (await MFA_VAULT.open(key, vault)).payload.accounts;
    } catch (e) {
      state.key = null;
      return showLocked();
    }
    if (generation !== state.generation) return;
    state.key = key;
    state.keyStamp = MFA_STORE.stampOf(vault);
    showList(pending);
  }

  // Rebuilds when another page changed something: the manage page imported accounts, or the vault
  // was locked. The page's own writes are recognised and skipped, because it already follows them
  // up itself.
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

  // A popup can stay open for a long time. Notice when the lock policy has locked the vault, and
  // then lock properly, so that no key is left in the session area.
  setInterval(async () => {
    if (state.prefs.lockPolicy !== 'always' && state.key && !(await MFA_STORE.peekUnlockedKey(state.vault, state.prefs))) await lockNow();
  }, 30000);

  // Ctrl+L (Cmd+L on a Mac) locks from any view, not only from the filter box. Anything the user
  // types or clicks counts as activity for the idle lock policy.
  const active = () => { if (state.key) MFA_STORE.touch(); };
  document.addEventListener('keydown', (e) => {
    // Matched by physical key, as browsers match their own shortcuts, so that it works on every
    // keyboard layout.
    if ((e.metaKey || e.ctrlKey) && (e.code === 'KeyL' || e.key.toLowerCase() === 'l')) {
      e.preventDefault();
      lockNow();
      return;
    }
    active();
  });
  document.addEventListener('pointerdown', active);

  // ------------------------------------------------------------ first-time setup

  function showSetup(step) {
    state.key = null;
    state.accounts = [];
    if (step === 0) return show(consentCard());
    if (step === 1) return passwordCard();
    lockCard();
  }

  function consentCard() {
    return h('section', { class: 'card', 'data-testid': 'setup-consent' },
      h('h1', { text: t('setupTitle') }),
      h('p', { text: t('consentBody') }),
      h('ul', { class: 'points' },
        h('li', { text: t('consentPoint1') }),
        h('li', { text: t('consentPoint2') }),
        h('li', { text: t('consentPoint3') })),
      h('div', { class: 'row-actions' },
        h('button', {
          type: 'button', class: 'primary', 'data-testid': 'setup-continue',
          onclick: () => { draft = {}; showSetup(1); },
        }, t('consentAccept')),
        h('a', { class: 'link', href: UI.LINKS.privacy, target: '_blank', rel: 'noopener' }, t('privacyLink'))));
  }

  function passwordCard() {
    const first = h('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', 'data-testid': 'pw1' });
    const second = h('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', 'data-testid': 'pw2' });
    const error = errorBox();
    const submit = () => {
      error.textContent = '';
      const problem = UI.passwordProblem(first.value);
      if (problem) return showError(error, t(problem), first);
      if (first.value !== second.value) return showError(error, t('passwordMismatch'), second);
      draft.password = first.value;
      first.value = '';
      second.value = '';
      showSetup(2);
    };
    show(h('form', { class: 'card', onsubmit: (e) => { e.preventDefault(); submit(); } },
      h('h1', { text: t('setupPasswordTitle') }),
      field(t('newPasswordLabel'), first),
      field(t('repeatPasswordLabel'), second),
      h('p', { class: 'note', text: t('passwordHint') }),
      error,
      h('button', { type: 'submit', class: 'primary', 'data-testid': 'setup-continue' }, t('continue'))));
    first.focus();
  }

  function lockCard() {
    const chosen = draft.lockPolicy || MFA_STORE.LOCK_POLICIES[0];
    const choices = MFA_STORE.LOCK_POLICIES.map((policy) => h('label', { class: 'choice' },
      h('input', {
        type: 'radio', name: 'lock', value: policy, 'data-testid': 'lock-' + policy,
        ...(policy === chosen ? { checked: true } : {}),
        onchange: () => { draft.lockPolicy = policy; },
      }),
      h('span', {}, h('strong', { text: t('lockName_' + policy) }), h('small', { text: t('lockDesc_' + policy) }))));
    show(h('form', { class: 'card', onsubmit: (e) => { e.preventDefault(); finishSetup(); } },
      h('h1', { text: t('setupLockTitle') }),
      h('p', { class: 'note', text: t('setupLockIntro') }),
      h('div', { class: 'choices', role: 'radiogroup', 'aria-label': t('lockChoicesLabel') }, choices),
      h('button', { type: 'submit', class: 'primary', 'data-testid': 'setup-finish' }, t('finish'))));
  }

  // Creates the vault and ends the first-run flow. A second click on Finish while the key is being
  // derived must not start this again: the first call has taken the answers, so the second one
  // would write the default policy over the one that was chosen.
  let finishing = false;
  async function finishSetup() {
    if (finishing) return;
    finishing = true;
    const chosen = draft.lockPolicy || MFA_STORE.LOCK_POLICIES[0];
    const password = draft.password;
    try {
      const prefs = await MFA_STORE.setPrefs({ lockPolicy: chosen });
      const { vault, key } = await MFA_STORE.createVault(password, []);
      state.prefs = prefs;
      state.vault = vault;
      state.key = key;
      state.keyStamp = MFA_STORE.stampOf(vault);
      draft = {};
      afterRender = { text: t('setupDone'), kind: 'ok' };
    } catch (e) {
      announce(failureMessage(e));
      return showSetup(2);
    } finally {
      finishing = false;
    }
    await boot();
  }

  // ------------------------------------------------------------ locked

  function showLocked() {
    state.key = null;
    state.accounts = [];
    const input = h('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', 'data-testid': 'unlock-input' });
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
        const { key, payload } = await MFA_STORE.unlock(password, state.vault);
        const opened = await MFA_STORE.afterUnlock(password, key, state.vault, payload);
        failures = 0;
        state.vault = opened.vault;
        state.key = opened.key;
        state.keyStamp = MFA_STORE.stampOf(opened.vault);
        await boot();
      } catch (e) {
        const wrongPassword = e instanceof MFA_VAULT.VaultError && e.code === 'BAD_PASSWORD';
        showError(error, t(wrongPassword ? 'wrongPassword' : failureMessage(e)), input);
        if (wrongPassword) {
          // Slows down someone typing guesses at the keyboard. Real protection is the cost of the
          // key derivation and the strength of the password.
          failures += 1;
          waiting = true;
          await delay(Math.min(500 * 2 ** (failures - 1), 5000));
          waiting = false;
        }
      }
      button.disabled = false;
    };

    show(h('form', { class: 'card', onsubmit: (e) => { e.preventDefault(); submit(); } },
      h('h1', { text: t('unlockTitle') }),
      field(t('masterPasswordLabel'), input),
      error,
      button,
      // "Forgot the master password?" leads to resetting, which takes a typed word (see UI.resetControl).
      UI.resetControl('link more', t('resetStart'), async () => {
        await MFA_STORE.resetVault();
        await boot();
      })));
    input.focus();
  }

  // ------------------------------------------------------------ the list

  function showList(pending) {
    searchEl = h('input', {
      id: 'search', type: 'text', placeholder: t('searchPlaceholder'), autocomplete: 'off', spellcheck: 'false',
      'aria-label': t('searchLabel'), 'data-testid': 'search',
    });
    emptyEl = h('div', { class: 'empty', 'data-testid': 'empty' });
    clockLabel = h('span', { 'data-testid': 'clock', text: PERIOD });
    clockRing = h('circle', { class: 'clock-fg', cx: '10', cy: '10', r: '8' });
    clockEl = h('div', { class: 'clock', title: t('clockTitle') }, clockLabel,
      h('svg', { viewBox: '0 0 20 20', width: '20', height: '20', 'aria-hidden': 'true' },
        h('circle', { class: 'clock-bg', cx: '10', cy: '10', r: '8' }), clockRing));
    const list = h('div', { class: 'list', 'data-testid': 'list' });
    footerText = h('span', { class: 'status', 'data-testid': 'status', text: t('hintClick') });
    footerActions = h('span', { class: 'actions' });
    const addOpen = h('div', {
      class: 'add-row', role: 'button', tabindex: '0', 'data-testid': 'add-open',
      onclick: () => showAdd(), onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); showAdd(); } },
    }, '+ ' + t('addAccount'));

    show(h('div', { class: 'popup' },
      h('header', {}, h('h1', { text: t('extShortName') }), h('div', { class: 'tools' }, lockButton(), manageButton())),
      searchEl, list, backupHint(), h('footer', {}, footerText, footerActions)));

    rows = state.accounts.map((account) => buildRow(account));
    for (const row of rows) list.append(row.el);
    list.append(emptyEl, addOpen);

    searchEl.addEventListener('input', () => { selected = 0; renderList(); });
    searchEl.addEventListener('keydown', onSearchKey);
    searchEl.focus();

    if (pending && pending.select && rows.some((row) => row.account.id === pending.select)) searchEl.value = '';
    renderList();
    if (pending && pending.select) {
      const row = rows.find((item) => item.account.id === pending.select);
      if (row) {
        select(row);
        row.el.scrollIntoView({ block: 'nearest' });
      }
    }
    void fillAll();
    if (pending) say(pending.text, pending.kind, pending.action);

    clearInterval(tickTimer);
    lastElapsed = -1;   // the clock starts with this list, not with the one before
    tickTimer = setInterval(tick, 250);
  }

  function buildRow(account) {
    const { issuer, account: name } = UI.accountLabels(account);
    const title = UI.accountTitle(account);
    const badge = UI.badge(issuer);
    const letter = badge.textContent;
    const code = h('code', { class: 'code', 'data-testid': 'code', text: '······' });
    const edit = h('button', {
      type: 'button', class: 'icon', tabindex: '-1', 'data-testid': 'edit', title: t('editAccount'),
      'aria-label': t('editAccountNamed', title),
      onclick: (e) => { e.stopPropagation(); showEdit(account.id); },
    }, UI.icon('pencil'));
    const row = { account, title, code, edit, badge, letter, counter: null, value: null };
    row.haystack = (issuer + ' ' + name + ' ' + account.name).toLowerCase();
    row.el = h('div', {
      class: 'row', role: 'button', tabindex: '-1', 'data-testid': 'row', 'data-id': account.id,
      'aria-label': t('copyCodeFor', title),   // replaced with the code itself once it is known
      onclick: () => copyRow(row),
      onkeydown: (e) => onRowKey(e, row),
      onmouseenter: () => select(row),
    }, badge,
    h('div', { class: 'who' },
      issuer ? h('div', { class: 'issuer', text: issuer }) : null,
      h('div', { class: 'account', text: name, title })),
    code, edit);
    return row;
  }

  function visible() {
    return rows.filter((row) => !row.el.hidden);
  }

  function renderList() {
    const query = searchEl.value.trim().toLowerCase();
    for (const row of rows) row.el.hidden = query !== '' && !row.haystack.includes(query);
    const shown = visible();
    emptyEl.hidden = shown.length > 0;
    emptyEl.textContent = t(rows.length ? 'noMatch' : 'noAccounts');
    if (shown.length) select(shown[Math.min(selected, shown.length - 1)]);
    else selected = 0;
  }

  function select(row) {
    const shown = visible();
    const index = shown.indexOf(row);
    if (index < 0) return;
    selected = index;
    for (const other of rows) {
      const on = other === row;
      other.el.classList.toggle('selected', on);
      other.el.tabIndex = on ? 0 : -1;
      other.edit.tabIndex = on ? 0 : -1;
    }
  }

  // Enter or Space on a row copies, as a click does. The arrow keys move through the visible rows,
  // with the focus, as they do from the filter box.
  function onRowKey(e, row) {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      return copyRow(row);
    }
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const shown = visible();
      const next = shown[(shown.indexOf(row) + (e.key === 'ArrowDown' ? 1 : -1) + shown.length) % shown.length];
      if (!next) return;
      select(next);
      next.el.focus();
      next.el.scrollIntoView({ block: 'nearest' });
    }
  }

  function onSearchKey(e) {
    const shown = visible();
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (!shown.length) return;
      const step = e.key === 'ArrowDown' ? 1 : -1;
      const next = shown[(selected + step + shown.length) % shown.length];
      select(next);
      next.el.scrollIntoView({ block: 'nearest' });
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (shown.length) copyRow(shown[Math.min(selected, shown.length - 1)]);
    } else if (e.key === 'Escape') {
      if (searchEl.value) {
        e.preventDefault();
        searchEl.value = '';
        selected = 0;
        renderList();
      } else {
        window.close();
      }
    }
  }

  // Computes the code of one row for the moment `now`, shows it, and puts it into the row's spoken
  // label, so that a screen reader reads the code, not only the offer to copy it.
  async function updateRow(row, now) {
    const options = UI.accountOptions(row.account);
    row.counter = MFA_TOTP.counter(now, options.period);
    try {
      row.value = await MFA_TOTP.totp(row.account.secret, now, options, row.account.id);
      row.code.textContent = UI.formatCode(row.value);
      row.code.classList.remove('invalid');
      row.el.setAttribute('aria-label', t('copyCodeSpoken', row.title, UI.formatCode(row.value)));
    } catch (e) {
      row.value = null;
      row.code.textContent = t('codeInvalid');
      row.code.classList.add('invalid');
      row.el.setAttribute('aria-label', t('copyCodeInvalidSpoken', row.title));
    }
  }

  async function fillAll(now) {
    const moment = now || Date.now();
    for (const row of rows) await updateRow(row, moment);
  }

  // Once a second: the countdown, and new codes when the period rolls over.
  let busy = false;
  let lastElapsed = -1;
  async function tick() {
    if (busy) return;
    busy = true;
    try {
      const now = Date.now();
      const elapsed = Math.floor(now / 1000) % PERIOD;
      if (elapsed === lastElapsed) return;
      lastElapsed = elapsed;
      clockLabel.textContent = String(PERIOD - elapsed);
      clockRing.style.strokeDashoffset = String(RING * (elapsed / PERIOD));
      clockEl.classList.toggle('low', PERIOD - elapsed <= 5);
      for (const row of rows) {
        if (row.counter !== MFA_TOTP.counter(now, UI.accountOptions(row.account).period)) await updateRow(row, now);
      }
    } finally {
      busy = false;
    }
  }

  async function copyRow(row) {
    if (!row.value) return say(t('codeInvalid'), 'err');
    const ok = await UI.copyText(row.value);
    if (!ok) return say(t('copyFailed'), 'err');
    say(t('copied', row.value, row.title), 'ok');
    row.el.classList.add('copied');
    row.badge.textContent = '✓';
    setTimeout(() => {
      row.el.classList.remove('copied');
      row.badge.textContent = row.letter;
    }, 900);
  }

  // Shows a message in the footer, optionally with one button such as "Undo".
  function say(text, kind, action) {
    if (!footerText) return announce(text);
    clearTimeout(statusTimer);
    footerText.textContent = text;
    footerText.className = 'status ' + (kind || '');
    footerActions.replaceChildren();
    if (action) {
      const button = h('button', {
        type: 'button', class: 'link', 'data-testid': 'undo',
        onclick: async (e) => {
          e.currentTarget.disabled = true;
          await action.run();
        },
      }, t(action.label));
      footerActions.append(button);
      button.focus();   // the button lives for a few seconds only; a keyboard user must find it at once
    }
    announce(text);
    statusTimer = setTimeout(resetStatus, kind === 'err' ? 8000 : 5000);
  }

  function resetStatus() {
    if (!footerText) return;
    // The Undo button goes away with its message; the focus must not go with it.
    if (searchEl && footerActions.contains(document.activeElement)) searchEl.focus();
    footerText.textContent = t('hintClick');
    footerText.className = 'status';
    footerActions.replaceChildren();
  }

  // After the third account, suggest a backup once.
  function backupHint() {
    if (state.accounts.length < 3 || state.prefs.backupAt || state.prefs.backupHintDismissed) return null;
    return h('div', { class: 'hint', 'data-testid': 'backup-hint' },
      h('span', { text: t('backupHint') }),
      h('button', {
        type: 'button', class: 'link', 'data-testid': 'backup-now',
        onclick: () => { UI.openManagePage(); window.close(); },
      }, t('backupNow')),
      h('button', {
        type: 'button', class: 'icon', 'data-testid': 'backup-dismiss', title: t('dismiss'), 'aria-label': t('dismiss'),
        onclick: async (e) => {
          e.currentTarget.parentElement.remove();
          state.prefs = await MFA_STORE.setPrefs({ backupHintDismissed: true });
        },
      }, '×'));
  }

  // ------------------------------------------------------------ saving

  async function persist() {
    state.vault = await MFA_STORE.writeAccounts(state.key, state.vault, state.accounts);
  }

  async function persistAndReload() {
    try {
      await persist();
    } catch (e) {
      afterRender = { text: t('saveFailed'), kind: 'err' };
    }
    await boot();
  }

  // ------------------------------------------------------------ add

  // Reads the add form. Returns the account fields, or null after explaining what is wrong.
  function accountFromForm(typedName, rawSecret, error, nameInput, secretInput) {
    const typed = typedName.trim();
    const raw = rawSecret.trim();
    if (/^otpauth:\/\//i.test(raw)) {
      const parsed = MFA_VAULT.parseOtpauth(raw);
      if (parsed.error) return showError(error, t(parsed.error), secretInput);
      const data = typed ? { name: typed, secret: parsed.data.secret } : parsed.data;
      for (const key of ['algorithm', 'digits', 'period']) {
        if (parsed.data[key] !== undefined) data[key] = parsed.data[key];
      }
      if (typed && !nameOrError(typed, error, nameInput)) return null;
      return data;
    }
    if (!raw) return showError(error, t('secretMissing'), secretInput);
    const clean = raw.replace(/[\s=-]/g, '');
    if (!/^[A-Za-z2-7]+$/.test(clean)) return showError(error, t('secretInvalid'), secretInput);
    if (clean.length < 16 || clean.length > 128) return showError(error, t('secretLength'), secretInput);
    if (!typed) return showError(error, t('nameRequired'), nameInput);
    if (!nameOrError(typed, error, nameInput)) return null;
    return { name: typed, secret: MFA_TOTP.normalizeSecret(raw) };
  }

  // The name of a new or renamed account: not too long, and free of line breaks and control characters.
  // Shows the problem and returns false when there is one.
  function nameOrError(typed, error, nameInput) {
    if (Array.from(typed).length > 80) return showError(error, t('nameInvalid'), nameInput) || false;
    if (MFA_VAULT.hasControlCharacters(typed)) return showError(error, t('nameHasControlChars'), nameInput) || false;
    return true;
  }

  function showAdd() {
    const name = h('input', {
      type: 'text', autocomplete: 'off', spellcheck: 'false',
      placeholder: t('namePlaceholder'), 'aria-label': t('nameLabel'), 'data-testid': 'name',
    });
    const secret = h('textarea', {
      rows: '3', spellcheck: 'false', placeholder: t('secretPlaceholder'), 'aria-label': t('secretLabel'),
      'data-testid': 'secret',
    });
    const error = errorBox();
    const submit = async () => {
      error.textContent = '';
      const data = accountFromForm(name.value, secret.value, error, name, secret);
      if (!data) return;
      if (state.accounts.some((item) => item.secret === data.secret)) return showError(error, t('secretDuplicate'), secret);
      let account;
      try {
        account = MFA_VAULT.normalizeAccount(Object.assign({ id: MFA_VAULT.newId(), added: UI.nowText() }, data));
      } catch (e) {
        return showError(error, failureMessage(e), name);   // a name from an otpauth link that is too long
      }
      state.accounts.push(account);
      afterRender = { text: t('addedOne', UI.accountTitle(account)), kind: 'ok', select: account.id };
      await persistAndReload();
    };
    show(h('form', { class: 'card', onsubmit: (e) => { e.preventDefault(); submit(); } },
      backLink(() => showList()), h('h1', { text: t('addAccount') }),
      field(t('nameLabel'), name), field(t('secretLabel'), secret), error,
      h('div', { class: 'row-actions' }, h('button', { type: 'submit', class: 'primary', 'data-testid': 'save' }, t('save')))));
    secret.focus();
  }

  // ------------------------------------------------------------ edit

  function showEdit(id) {
    const account = state.accounts.find((item) => item.id === id);
    if (!account) return showList();

    const name = h('input', { type: 'text', value: account.name, 'aria-label': t('nameLabel'), 'data-testid': 'name' });
    const error = errorBox();
    const rename = async () => {
      error.textContent = '';
      const value = name.value.trim();
      if (!value) return showError(error, t('nameInvalid'), name);
      if (!nameOrError(value, error, name)) return;
      const renamed = MFA_VAULT.normalizeAccount(Object.assign({}, account, { name: value, issuer: undefined, account: undefined }));
      state.accounts = state.accounts.map((item) => (item.id === id ? renamed : item));
      afterRender = { text: t('renamedOne', value), kind: 'ok', select: id };
      await persistAndReload();
    };

    // Showing a secret needs the master password again: codes expire in seconds, a secret does not.
    const revealPassword = h('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', 'aria-label': t('masterPasswordLabel'), 'data-testid': 'reveal-password' });
    const revealError = errorBox();
    const shown = h('div', { class: 'secret', 'data-testid': 'secret-box', hidden: true });
    const revealForm = h('form', {
      class: 'reveal', 'data-testid': 'reveal-form', hidden: true,
      onsubmit: async (e) => {
        e.preventDefault();
        const password = revealPassword.value;
        revealPassword.value = '';
        if (!(await MFA_STORE.verifyPassword(password, state.vault))) return showError(revealError, t('wrongPassword'), revealPassword);
        revealForm.hidden = true;
        shown.hidden = false;
        shown.replaceChildren(
          copyable(account.secret, 'secret-value', t('copySecret')),
          copyable(UI.otpauthLink(account), 'otpauth', t('copyLink')),
          h('p', { class: 'note', text: t('revealClipboardNote') }));
      },
    }, field(t('masterPasswordLabel'), revealPassword), revealError,
    h('button', { type: 'submit', 'data-testid': 'reveal-verify' }, t('verify')));
    const reveal = h('button', {
      type: 'button', class: 'primary', 'data-testid': 'reveal',
      onclick: () => { reveal.hidden = true; revealForm.hidden = false; revealPassword.focus(); },
    }, t('reveal'));

    // A line of text with a button that copies it.
    function copyable(text, testId, label) {
      const button = h('button', { type: 'button', class: 'small', 'data-testid': 'copy-' + testId }, label);
      button.addEventListener('click', async () => {
        const ok = await UI.copyText(text);
        button.textContent = t(ok ? 'copiedShort' : 'copyFailed');
        setTimeout(() => { button.textContent = label; }, 1500);
      });
      return h('div', { class: 'secret-line' }, h('code', { 'data-testid': testId, text }), button);
    }

    const remove = h('button', { type: 'button', class: 'danger', 'data-testid': 'delete' });
    let armed = false;
    let disarm = 0;
    const labelDelete = () => { remove.textContent = t(armed ? 'deleteConfirm' : 'deleteAccount'); };
    labelDelete();
    remove.addEventListener('click', async () => {
      if (!armed) {
        armed = true;
        remove.dataset.armed = 'true';
        labelDelete();
        disarm = setTimeout(() => { armed = false; delete remove.dataset.armed; labelDelete(); }, 4000);
        return;
      }
      clearTimeout(disarm);
      const index = state.accounts.findIndex((item) => item.id === id);
      if (index < 0) return;
      const [removed] = state.accounts.splice(index, 1);
      afterRender = {
        text: t('deletedOne', UI.accountTitle(removed)), kind: '',
        // Undo puts the account back where it was
        action: {
          label: t('undo'),
          run: async () => {
            state.accounts.splice(Math.min(index, state.accounts.length), 0, removed);
            await persistAndReload();
          },
        },
      };
      await persistAndReload();
    });

    const { issuer, account: name2 } = UI.accountLabels(account);
    show(h('div', { class: 'card' },
      backLink(() => showList()), h('h1', { text: t('editTitle') }),
      h('div', { class: 'who heading' }, UI.badge(issuer),
        h('div', {}, issuer ? h('div', { class: 'issuer', text: issuer }) : null, h('div', { class: 'account', text: name2 }))),
      h('form', { class: 'stack', onsubmit: (e) => { e.preventDefault(); rename(); } },
        field(t('nameLabel'), name), error,
        h('div', { class: 'row-actions' }, h('button', { type: 'submit', class: 'primary', 'data-testid': 'rename' }, t('rename')))),
      h('h2', { text: t('secretSection') }),
      h('p', { class: 'note', text: t('revealIntro') }),
      reveal, revealForm, shown,
      h('div', { class: 'row-actions top' }, remove)));
    name.focus();
  }

  // ------------------------------------------------------------ go

  boot();
})();

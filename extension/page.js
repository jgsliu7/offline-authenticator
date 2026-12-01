// What the popup and the manage page share: the lock state of one page, how it follows the rest of
// the extension, and the checks that keep it honest. It lives in one place because it was written
// twice once, and the two copies drifted: one page's timer lacked a guard the other had.
//
// A page is created with its three views and gets the page's state back:
//
//   const page = MFA_PAGE.create({ setup, locked, unlocked });
//   const state = page.state;
//
// setup(): there is no vault yet. locked(): the master password is needed. unlocked(pending): the
// accounts are in state.accounts; `pending` is what the page asked to show after its own rebuild.
(function () {
  'use strict';

  function create({ setup, locked, unlocked }) {
    const state = { prefs: null, vault: null, key: null, keyStamp: null, accounts: [] };
    let generation = 0;

    // Reads storage and the policy, and shows what follows from them.
    async function boot(pending) {
      const current = ++generation;
      MFA_TOTP.clearKeys();
      const prefs = await MFA_STORE.getPrefs();
      const vault = await MFA_STORE.getVault();
      if (current !== generation) return;
      if (!vault) {
        Object.assign(state, { prefs, vault: null, key: null, accounts: [] });
        return setup();
      }
      // Under the every-time policy the key is kept in this page only, for as long as it is open.
      // Under the other policies the session area is the one place the key lives, so a lock made
      // anywhere, in the other page included, or the idle time running out, is honoured here too.
      const own = prefs.lockPolicy === 'always' && state.key && state.keyStamp === MFA_STORE.stampOf(vault);
      let key = own ? state.key : null;
      if (!key) key = await MFA_STORE.unlockedKey(vault, prefs);
      if (current !== generation) return;
      let accounts = null;
      if (key) {
        try {
          accounts = (await MFA_VAULT.open(key, vault)).payload.accounts;
        } catch (e) {
          accounts = null;
        }
      }
      if (current !== generation) return;
      // The state changes here, all of it at once. Until then the page still holds the vault and the
      // accounts it had, which is what a write made in the meantime must be checked against: with a
      // fresh vault beside an empty list, a password change would store the empty list.
      if (!accounts) {
        Object.assign(state, { prefs, vault, key: null, accounts: [] });
        return locked();
      }
      Object.assign(state, { prefs, vault, key, keyStamp: MFA_STORE.stampOf(vault), accounts });
      return unlocked(pending);
    }

    // What follows a password that opened the vault: the page keeps the key, and the vault too when
    // the iteration count was brought up to date, and shows the unlocked view.
    async function admit(opened) {
      state.vault = opened.vault;
      state.key = opened.key;
      state.keyStamp = MFA_STORE.stampOf(opened.vault);
      await boot();
    }

    // Locks at once: the key leaves the session area and this page, and the page asks for the password.
    async function lockNow() {
      if (!state.key) return;
      state.key = null;
      await MFA_STORE.lock();
      await boot();
    }

    // Rebuilds when another page changed something: the vault, the lock, or the lock policy. The
    // page's own writes are recognised and skipped, because it already follows them up itself.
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

    // A page can stay open for a long time. Notice when the lock policy has locked the vault, and
    // then lock properly, so that no key is left in the session area. Under "always" there is
    // nothing to look for, and a rebuild every thirty seconds would wipe whatever the user is typing.
    setInterval(async () => {
      if (state.prefs.lockPolicy !== 'always' && state.key && !(await MFA_STORE.peekUnlockedKey(state.vault, state.prefs))) await lockNow();
    }, 30000);

    // Anything the user types or clicks counts as activity for the idle policy.
    const active = () => { if (state.key) MFA_STORE.touch(); };
    document.addEventListener('keydown', active);
    document.addEventListener('pointerdown', active);
    MFA_UI.lockOnShortcut(lockNow);

    document.documentElement.lang = MFA_UI.language();
    document.title = MFA_UI.t('extName');

    return { state, boot, admit, lockNow };
  }

  globalThis.MFA_PAGE = { create };
})();

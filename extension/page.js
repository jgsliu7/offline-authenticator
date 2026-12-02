// What the popup and the manage page share: the lock state of one page, how it follows the rest of
// the extension, and the checks that keep it honest. It lives in one place because it was written
// twice once, and the two copies drifted: one page's timer lacked a guard the other had.
//
// A page is created with its three views and gets the page's state back. `state.device` tells the
// views whether there is a master password: with one, there are lock controls and the views that
// ask for it; without one, there are none.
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

    // Reads storage, and shows what follows from it. `state.device` is true for a user without a
    // master password: the vault was opened with the secret kept beside it. There is then nothing to
    // lock, because there is nothing only the user knows, and the lock controls are not shown.
    async function boot(pending) {
      const current = ++generation;
      MFA_TOTP.clearKeys();
      const prefs = await MFA_STORE.getPrefs();
      let vault = await MFA_STORE.getVault();
      const device = await MFA_STORE.getDeviceSecret();
      if (current !== generation) return;
      if (!vault) {
        Object.assign(state, { prefs, vault: null, key: null, keyStamp: null, accounts: [], device: false });
        return setup();
      }
      // Under the every-time policy the key is kept in this page only, for as long as it is open.
      // Under the other policies the session area is the one place the key lives, so a lock made
      // anywhere, in the other page included, or the idle time running out, is honoured here too.
      // The store applies the policy to a key that came from a master password, and to no other:
      // a vault without one has nothing to lock, whatever policy is stored.
      const own = prefs.lockPolicy === 'always' && state.key && state.keyStamp === MFA_STORE.stampOf(vault);
      let key = own ? state.key : null;
      if (!key) key = await MFA_STORE.unlockedKey(vault, prefs);
      // The mode follows where the key came from, not what lies beside the vault: the secret there
      // may be a leftover of a change under way. A key in the session says where it came from.
      let byDevice = false;
      if (key) {
        byDevice = (await MFA_STORE.unlockSource(vault)) === 'device';
      } else if (device) {
        let opened;
        try {
          opened = await MFA_STORE.unlockWithDevice(vault);
        } catch (e) {
          // Another page changed the vault while the key was being derived. That change is about
          // to rebuild this page; showing the password form in between would be wrong.
          if (e && e.message === MFA_STORE.CHANGED_MESSAGE) return;
          throw e;
        }
        if (opened) {
          key = opened.key;
          vault = opened.vault;   // the iteration count may have been brought up to date
          byDevice = true;
        }
      }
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
        Object.assign(state, { prefs, vault, key: null, keyStamp: null, accounts: [], device: false });
        return locked();
      }
      Object.assign(state, { prefs, vault, key, keyStamp: MFA_STORE.stampOf(vault), accounts, device: byDevice });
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
    // Nothing to lock without a master password.
    async function lockNow() {
      if (!state.key || state.device) return;
      state.key = null;
      await MFA_STORE.lock();
      await boot();
    }

    // Rebuilds when another page changed something: the vault, the lock, or the lock policy. The
    // page's own writes are recognised and skipped, because it already follows them up itself.
    // The secret beside the vault is not watched. It is written in the same change as the vault it
    // opens, and a secret left behind, or taken away, opens nothing that was not open before: which
    // of the two it is shows in where the key comes from. So its coming and going call for no rebuild.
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
      if (!state.device && state.prefs.lockPolicy !== 'always' && state.key && !(await MFA_STORE.peekUnlockedKey(state.vault, state.prefs))) await lockNow();
    }, 30000);

    // Anything the user types or clicks counts as activity for the idle policy.
    const active = () => { if (state.key) MFA_STORE.touch(); };
    document.addEventListener('keydown', active);
    document.addEventListener('pointerdown', active);
    MFA_UI.lockOnShortcut(lockNow, () => !state.device);

    document.documentElement.lang = MFA_UI.language();
    document.title = MFA_UI.t('extName');

    return { state, boot, admit, lockNow };
  }

  globalThis.MFA_PAGE = { create };
})();

// Where things are kept, and for how long the vault stays unlocked.
//
//   chrome.storage.local    on disk, survives restarts   the encrypted vault, the preferences, and,
//                                                     for a user without a master password, the
//                                                     random secret that opens the vault
//   chrome.storage.session  in memory only               the derived key, only while unlocked
//
// The session area is cleared by Chrome when the browser exits and when the extension is reloaded,
// updated or disabled. Nothing that could decrypt the vault is ever written to disk.
//
// Outside an extension (for example when popup.html is opened as a plain page in tests) both areas
// are kept in memory instead.
(function () {
  'use strict';

  const KEYS = { vault: 'vault', prefs: 'prefs', key: 'key', stamp: 'stamp', active: 'active', locked: 'locked', device: 'device' };
  const LOCK_POLICIES = ['untilExit', 'idle15', 'always'];
  const DEFAULT_LOCK_POLICY = 'untilExit';
  const IDLE_MS = 15 * 60 * 1000;

  const real = typeof chrome !== 'undefined' && !!chrome.storage &&
    !!chrome.storage.local && !!chrome.storage.session;

  const memory = { local: new Map(), session: new Map() };
  function memoryArea(name) {
    const map = memory[name];
    const clone = (value) => (value === undefined ? undefined : JSON.parse(JSON.stringify(value)));
    return {
      get: async (keys) => {
        const out = {};
        for (const key of [].concat(keys)) if (map.has(key)) out[key] = clone(map.get(key));
        return out;
      },
      set: async (items) => {
        for (const [key, value] of Object.entries(items)) map.set(key, clone(value));
      },
      remove: async (keys) => {
        for (const key of [].concat(keys)) map.delete(key);
      },
    };
  }

  const local = real ? chrome.storage.local : memoryArea('local');
  const session = real ? chrome.storage.session : memoryArea('session');

  // ---------------------------------------------------------------- preferences and vault

  async function getPrefs() {
    const stored = (await local.get(KEYS.prefs))[KEYS.prefs];
    const prefs = Object.assign({}, { lockPolicy: DEFAULT_LOCK_POLICY }, stored && typeof stored === 'object' ? stored : {});
    if (!LOCK_POLICIES.includes(prefs.lockPolicy)) prefs.lockPolicy = DEFAULT_LOCK_POLICY;
    return prefs;
  }

  async function setPrefs(patch) {
    const prefs = Object.assign(await getPrefs(), patch);
    await local.set({ [KEYS.prefs]: prefs });
    return prefs;
  }

  async function getVault() {
    return (await local.get(KEYS.vault))[KEYS.vault] || null;
  }

  // Every write goes through here, so this is the one place that remembers what this page last
  // stored. Pages use it to tell their own writes from changes made elsewhere.
  let lastWritten = null;

  async function setVault(envelope) {
    lastWritten = envelope;
    await local.set({ [KEYS.vault]: envelope });
  }

  // True when two envelopes are the same file. Chrome hands stored objects back with their keys
  // sorted, so they are compared field by field.
  function sameVault(a, b) {
    return !!a && !!b && a.data === b.data && a.cipher.iv === b.cipher.iv && a.kdf.salt === b.kdf.salt && a.kdf.iterations === b.kdf.iterations;
  }

  function wasWrittenHere(envelope) {
    return sameVault(lastWritten, envelope);
  }

  function removeVault() {
    return local.remove([KEYS.vault, KEYS.device]);
  }

  // Encrypts the accounts with `keyBytes`, `salt` and `iterations`, stores the result and returns the
  // new envelope. The IV is fresh every time.
  async function storeAccounts(keyBytes, accounts, salt, iterations) {
    const { envelope } = await MFA_VAULT.seal(keyBytes, { accounts }, { salt, iterations });
    await setVault(envelope);
    return envelope;
  }

  // Throws unless storage still holds `envelope`, the vault the page read. Chrome's storage has no
  // compare-and-set, so this is the next best thing: it narrows the window in which two pages could
  // write over each other, and lose an account, to the moment between this read and the write.
  const CHANGED_MESSAGE = 'the vault was changed elsewhere';

  async function assertCurrent(envelope) {
    if (!sameVault(await getVault(), envelope)) throw new Error(CHANGED_MESSAGE);
  }

  // Re-encrypts with the same key, salt and iteration count as `envelope`. Nothing is written when
  // another page has stored something else in the meantime; the caller reports the failure.
  async function writeAccounts(keyBytes, envelope, accounts) {
    await assertCurrent(envelope);
    return storeAccounts(keyBytes, accounts, MFA_VAULT.fromBase64(envelope.kdf.salt), envelope.kdf.iterations);
  }

  // ---------------------------------------------------------------- unlock state

  // Identifies the key a vault needs: it changes with the salt, the iteration count or the password.
  function stampOf(envelope) {
    return envelope.kdf.salt + '|' + envelope.kdf.iterations;
  }

  async function readSession() {
    const stored = await session.get([KEYS.key, KEYS.stamp, KEYS.active]);
    return {
      key: typeof stored[KEYS.key] === 'string' ? stored[KEYS.key] : null,
      stamp: stored[KEYS.stamp] || null,
      active: stored[KEYS.active] || 0,
    };
  }

  // Keeps the derived key in memory so the user is not asked again. Never called for the "always"
  // policy. The key is stored as base64 because the session area only holds serialisable values.
  // Like setVault above: the page remembers what it stored so that it can recognise the change
  // notification as its own.
  let lastUnlock = null;

  function rememberUnlock(keyBytes, envelope) {
    lastUnlock = { [KEYS.key]: MFA_VAULT.toBase64(keyBytes), [KEYS.stamp]: stampOf(envelope) };
    return session.set({ ...lastUnlock, [KEYS.active]: Date.now() });
  }

  // True when a session change carries the key and stamp this page itself stored.
  function wasUnlockedHere(changes) {
    return !!lastUnlock && changes[KEYS.key].newValue === lastUnlock[KEYS.key] && changes[KEYS.stamp].newValue === lastUnlock[KEYS.stamp];
  }

  function forgetUnlock() {
    return session.remove([KEYS.key, KEYS.stamp, KEYS.active]);
  }

  function touch() {
    return session.set({ [KEYS.active]: Date.now() });
  }

  // The unlocked key, if there is one in memory that the lock policy still allows. Does not count as
  // activity, so a timer may call it.
  async function peekUnlockedKey(envelope, prefs) {
    if (!envelope) return null;
    const state = await readSession();
    if (!state.key || state.stamp !== stampOf(envelope)) return null;
    if (prefs.lockPolicy === 'always') return null;
    if (prefs.lockPolicy === 'idle15' && Date.now() - state.active > IDLE_MS) return null;
    const bytes = MFA_VAULT.fromBase64(state.key);
    return bytes && bytes.length === 32 ? bytes : null;
  }

  // Same, and records that the user is active now.
  async function unlockedKey(envelope, prefs) {
    const key = await peekUnlockedKey(envelope, prefs);
    if (key) await touch();
    return key;
  }

  // ---------------------------------------------------------------- unlocking, locking, creating

  // Derives the key for a password and checks it against the vault. Throws VaultError.
  async function unlock(password, envelope) {
    const parts = MFA_VAULT.inspectEnvelope(envelope);   // refuses a bad file before any slow work
    const key = await MFA_VAULT.deriveKey(password, parts.salt, parts.iterations);
    const { payload } = await MFA_VAULT.open(key, envelope);
    return { key, payload };
  }

  // True when the password unlocks the vault. Used to ask again before something sensitive.
  async function verifyPassword(password, envelope) {
    try {
      await unlock(password, envelope);
      return true;
    } catch (e) {
      return false;
    }
  }

  // To call once a password has unlocked the vault. Remembers the key unless the policy is "always"
  // (`keepAlways` is for a vault without a master password, where there is no policy), and brings
  // an old iteration count up to the recommended one. Returns the current envelope and key.
  async function afterUnlock(password, keyBytes, envelope, payload, keepAlways = false) {
    // Another page may have changed the vault while this page was deriving the key. Nothing below
    // may then touch storage: the upgrade would write an old list over a new one.
    await assertCurrent(envelope);
    let vault = envelope;
    let key = keyBytes;
    if (envelope.kdf.iterations < MFA_VAULT.RECOMMENDED_ITERATIONS) {
      const salt = MFA_VAULT.fromBase64(envelope.kdf.salt);
      key = await MFA_VAULT.deriveKey(password, salt, MFA_VAULT.RECOMMENDED_ITERATIONS);
      await assertCurrent(envelope);   // and again right before the write, after the slow part
      vault = await storeAccounts(key, payload.accounts, salt, MFA_VAULT.RECOMMENDED_ITERATIONS);
    }
    if (keepAlways) await rememberUnlock(key, vault);
    else await keepIfAllowed(key, vault);
    return { vault, key };
  }

  // The policy is read again here, right before the key is kept: it may have been set to "always"
  // in another page while this page was deriving the key.
  async function keepIfAllowed(key, vault) {
    if ((await getPrefs()).lockPolicy !== 'always') await rememberUnlock(key, vault);
  }

  // Under every policy but "always", removing the key tells the other pages through the change
  // event. Under "always" there is no key to remove, so every lock also writes a stamp, and a page
  // that sees it drops the key it holds.
  let lastLock = null;

  async function lock() {
    const stamp = MFA_VAULT.newId();   // fresh at every lock; two locks never share one
    lastLock = stamp;
    lastUnlock = null;
    await session.set({ [KEYS.locked]: stamp });
    await forgetUnlock();
  }

  function wasLockedHere(changes) {
    return lastLock !== null && !!changes[KEYS.locked] && changes[KEYS.locked].newValue === lastLock;
  }

  // Creates a vault holding `accounts`, encrypted with a master password and a fresh salt, stores it
  // and returns { vault, key }. Used for first setup (with no accounts) and for a password change.
  // `expected`, when given, is the vault the accounts were read from: it is checked right before
  // the write, after the slow derivation, so that a change made in another page meanwhile is not
  // written over.
  async function createVault(password, accounts, expected, keepAlways = false) {
    const salt = MFA_VAULT.randomBytes(16);
    const key = await MFA_VAULT.deriveKey(password, salt, MFA_VAULT.RECOMMENDED_ITERATIONS);
    if (expected) await assertCurrent(expected);
    const vault = await storeAccounts(key, accounts, salt, MFA_VAULT.RECOMMENDED_ITERATIONS);
    if (keepAlways) await rememberUnlock(key, vault);
    else await keepIfAllowed(key, vault);
    return { vault, key };
  }

  async function resetVault() {
    await lock();
    await removeVault();
  }

  // ---------------------------------------------------------------- without a master password

  // A user who set no master password has a random secret instead, kept beside the vault in the same
  // storage. It keeps a copy of the vault alone from being readable. It keeps out nobody who has the
  // extension's storage, which is the whole browser profile: the interface says so, and names the
  // computer's login as the protection. The master password is there for those who want more.

  async function getDeviceSecret() {
    const stored = (await local.get(KEYS.device))[KEYS.device];
    return typeof stored === 'string' && stored ? stored : null;
  }

  // Opens the vault with that secret and keeps the key. Returns { vault, key }, or null when there
  // is no secret or it does not open this vault: a master password is set, or is being set.
  async function unlockWithDevice(envelope) {
    const secret = await getDeviceSecret();
    if (!secret) return null;
    try {
      const { key, payload } = await unlock(secret, envelope);
      return await afterUnlock(secret, key, envelope, payload, true);
    } catch (e) {
      return null;
    }
  }

  // Creates a vault for a user without a master password. The secret is written first and the vault
  // it opens after it, so that the two never disagree in the order that would lock the user out:
  // with a secret that does not open the vault, the page asks for a master password instead.
  async function createDeviceVault(accounts, expected) {
    const secret = MFA_VAULT.toBase64(MFA_VAULT.randomBytes(32));
    await local.set({ [KEYS.device]: secret });
    return createVault(secret, accounts, expected, true);
  }

  // For a user who sets a master password. The password-protected vault is written before this.
  function forgetDeviceSecret() {
    return local.remove(KEYS.device);
  }

  // Reports changes made by other pages of the extension, such as the manage page importing accounts
  // or the popup locking the vault.
  function onChanged(listener) {
    if (real && chrome.storage.onChanged) {
      chrome.storage.onChanged.addListener((changes, area) => {
        // A lock, here or in another page, ends this page's own unlock. Otherwise the next key
        // stored, even the very same one by another page, would be taken for this page's and
        // ignored, and the page would stay locked.
        if (area === 'session' && (changes[KEYS.locked] || (changes[KEYS.key] && !changes[KEYS.key].newValue))) lastUnlock = null;
        listener(changes, area);
      });
    }
  }

  globalThis.MFA_STORE = {
    isExtension: real,
    KEYS,
    LOCK_POLICIES,
    CHANGED_MESSAGE,
    getDeviceSecret, unlockWithDevice, createDeviceVault, forgetDeviceSecret,
    getPrefs, setPrefs, getVault, setVault, wasWrittenHere, assertCurrent, removeVault, writeAccounts, storeAccounts,
    stampOf, peekUnlockedKey, unlockedKey, rememberUnlock, wasUnlockedHere, wasLockedHere, unlock, verifyPassword, afterUnlock, lock, touch,
    createVault, resetVault, onChanged,
  };
})();

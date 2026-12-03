// Shared helpers for the browser tests.
//
// Two ways to open the extension's pages:
//   - as plain files over file://, with a small stub standing in for the extension APIs. The pages
//     then keep their storage in memory. Good for interface tests.
//   - as a real unpacked extension, through Chrome's DevTools pipe. That exercises chrome.storage,
//     the manifest, the content security policy and localization for real.
//
// Every run gets its own browser profile in a temporary directory, so the tests never touch the
// Chrome you are using.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const EXT = path.join(ROOT, 'extension');

const DEFAULT_CHROME = {
  darwin: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  linux: '/usr/bin/google-chrome',
  win32: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
};

export const CHROME = process.env.CHROME || DEFAULT_CHROME[process.platform] || 'google-chrome';
export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
export const tmpDir = (prefix) => fs.mkdtempSync(path.join(os.tmpdir(), prefix));
// Removes the folder of a test browser. Its helper processes may write into the folder for a moment
// after it has quit, and a removal that meets one of them fails, so it is tried again for a few
// seconds. A folder that is still in use then is left where it is, in the temporary folder where it
// does no harm: failing here would cost the suite the results it has gathered.
export async function removeDir(folder) {
  const giveUpAt = Date.now() + 5000;
  for (;;) {
    try {
      fs.rmSync(folder, { recursive: true, force: true });
      return;
    } catch (error) {
      if (!['ENOTEMPTY', 'EBUSY', 'EPERM', 'EACCES'].includes(error.code)) throw error;
      if (Date.now() > giveUpAt) {
        console.log('Left in the temporary folder, still in use: ' + folder);
        return;
      }
      await sleep(200);
    }
  }
}

// ---------------------------------------------------------------- DevTools protocol plumbing

// One connection to the browser, over a WebSocket or over the pipe. Messages for a specific page
// carry its session id.
class Connection {
  constructor(write, close) {
    this.write = write;
    this.close = close;
    this.nextId = 0;
    this.pending = new Map();
    this.events = [];
  }

  handle(message) {
    if (message.id && this.pending.has(message.id)) {
      this.pending.get(message.id)(message);
      this.pending.delete(message.id);
    } else if (message.method) {
      this.events.push(message);
    }
  }

  send(method, params = {}, sessionId) {
    const id = ++this.nextId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error('timeout: ' + method));
      }, 120000);
      this.pending.set(id, (message) => {
        clearTimeout(timer);
        resolve(message);
      });
      this.write(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    });
  }
}

export async function webSocketConnection(url) {
  const socket = new WebSocket(url);
  const connection = new Connection((text) => socket.send(text), () => socket.close());
  await new Promise((resolve, reject) => {
    socket.onerror = () => reject(new Error('cannot connect to the test browser'));
    socket.onopen = resolve;
  });
  socket.onmessage = (event) => connection.handle(JSON.parse(event.data));
  return connection;
}

const KEYS = {
  Enter: ['Enter', 13], Escape: ['Escape', 27], Tab: ['Tab', 9], Space: [' ', 32],
  ArrowDown: ['ArrowDown', 40], ArrowUp: ['ArrowUp', 38], Backspace: ['Backspace', 8],
};
// One page.
export class Page {
  // ownsConnection: the connection exists only for this page (a page-level WebSocket), so closing
  // the page closes it. Over the pipe the connection is shared and must stay open.
  constructor(connection, sessionId, targetId, ownsConnection = false) {
    this.connection = connection;
    this.sessionId = sessionId;
    this.targetId = targetId;
    this.ownsConnection = ownsConnection;
  }

  send(method, params = {}) {
    return this.connection.send(method, params, this.sessionId);
  }

  // Evaluates an expression and returns its value. A promise is awaited. An exception in the page
  // is rethrown here, so a test fails instead of hanging.
  async run(expression) {
    const reply = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    const { exceptionDetails, result } = reply.result || {};
    if (exceptionDetails) {
      const detail = exceptionDetails.exception || {};
      throw new Error('page exception: ' + (detail.description || exceptionDetails.text || JSON.stringify(exceptionDetails)));
    }
    return result ? result.value : undefined;
  }

  // Polls an expression until it is truthy.
  async until(expression, { timeout = 8000, interval = 80 } = {}) {
    const deadline = Date.now() + timeout;
    let last;
    while (Date.now() < deadline) {
      last = await this.run(expression);
      if (last) return last;
      await sleep(interval);
    }
    throw new Error('timed out waiting for: ' + expression + ' (last value: ' + JSON.stringify(last) + ')');
  }

  async untilGone(expression, options) {
    return this.until('!(' + expression + ')', options);
  }

  // The centre of an element, after scrolling it into view.
  async center(selector, nth = 0) {
    return this.run(`(() => { const el = document.querySelectorAll(${JSON.stringify(selector)})[${nth}]; if (!el) return null;
      el.scrollIntoView({ block: 'nearest' });
      const box = el.getBoundingClientRect(); return { x: box.left + box.width / 2, y: box.top + box.height / 2 }; })()`);
  }

  // The centre of an element, after scrolling it into view, confirmed against what the page shows
  // at that spot. A message appearing above the element moves it down, and a point taken a moment
  // earlier would click beside it, so the point is taken again until the element is really there.
  async aim(selector, nth = 0) {
    for (let attempt = 0; attempt < 20; attempt++) {
      const point = await this.center(selector, nth);
      if (!point) throw new Error('not found: ' + selector + ' #' + nth);
      const onTarget = await this.run(`(() => { const el = document.querySelectorAll(${JSON.stringify(selector)})[${nth}];
        if (!el) return false; const at = document.elementFromPoint(${point.x}, ${point.y}); return at === el || (at !== null && el.contains(at)); })()`);
      if (onTarget) return point;
    }
    throw new Error('cannot be reached by a click: ' + selector + ' #' + nth);
  }

  async clickAt(x, y) {
    await this.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y });
    await this.send('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1 });
    await this.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: 1 });
  }

  async click(selector, nth = 0) {
    const point = await this.aim(selector, nth);
    await this.clickAt(point.x, point.y);
    await sleep(120);
  }

  // Clicks an element and types into it, replacing what was there.
  async type(selector, text, nth = 0) {
    const point = await this.aim(selector, nth);
    await this.clickAt(point.x, point.y);
    await this.send('Runtime.evaluate', { expression: `document.querySelectorAll(${JSON.stringify(selector)})[${nth}].select()` });
    await this.send('Input.insertText', { text });
    await sleep(80);
  }

  // A named key ('Enter', 'ArrowDown', ...) or one letter ('L'). A letter arrives as a real
  // keyboard would send it: the character in `key`, the physical key in `code`.
  async press(key, modifiers = 0) {
    const letter = /^[A-Z]$/.test(key);
    const [name, vk] = KEYS[key] || [letter ? key.toLowerCase() : key, key.toUpperCase().charCodeAt(0)];
    const code = letter ? 'Key' + key : (name === ' ' ? 'Space' : name);
    const event = { key: name, code, windowsVirtualKeyCode: vk, modifiers };
    // Enter carries its character, as it does from a keyboard: that is what makes a form submit.
    const text = name === 'Enter' ? { text: '\r', unmodifiedText: '\r' } : {};
    await this.send('Input.dispatchKeyEvent', { type: 'keyDown', ...event, ...text });
    await this.send('Input.dispatchKeyEvent', { type: 'keyUp', ...event });
    await sleep(120);
  }

  // Puts files into a file input, as if the user had picked them.
  async files(selector, paths) {
    await this.send('DOM.enable');
    const document = await this.send('DOM.getDocument', { depth: 0 });
    if (!document.result) throw new Error('DOM.getDocument failed: ' + JSON.stringify(document).slice(0, 300));
    const found = await this.send('DOM.querySelector', { nodeId: document.result.root.nodeId, selector });
    await this.send('DOM.setFileInputFiles', { nodeId: found.result.nodeId, files: paths });
    await sleep(200);
  }

  // A PNG of the page, twice the size: the whole page, or a band of it given as { y, height } in
  // CSS pixels.
  async screenshot(file, width = 368, band = null) {
    const height = await this.run('Math.ceil(document.documentElement.getBoundingClientRect().height)');
    const { y, height: size } = band || { y: 0, height };
    const shot = await this.send('Page.captureScreenshot', {
      format: 'png', captureBeyondViewport: true, clip: { x: 0, y, width, height: size, scale: 2 },
    });
    fs.writeFileSync(file, Buffer.from(shot.result.data, 'base64'));
    return file;
  }

  // Light or dark, whatever the system says.
  scheme(mode) {
    return this.send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: mode }] });
  }

  exceptions() {
    return this.connection.events
      .filter((event) => event.sessionId === this.sessionId && event.method === 'Runtime.exceptionThrown')
      .map((event) => (event.params.exceptionDetails.exception || {}).description || event.params.exceptionDetails.text);
  }

  async close() {
    await this.connection.send('Target.closeTarget', { targetId: this.targetId }).catch(() => {});
    if (this.ownsConnection) this.connection.close();
  }
}

// Makes the browser save downloads into `downloads` instead of the user's Downloads folder. Must be
// written before the browser starts: it is read from the profile's Preferences.
function downloadFolder(profile, downloads) {
  fs.mkdirSync(path.join(profile, 'Default'), { recursive: true });
  fs.writeFileSync(path.join(profile, 'Default', 'Preferences'), JSON.stringify({
    download: { default_directory: downloads, prompt_for_download: false, directory_upgrade: true },
    savefile: { default_directory: downloads, prompt_for_save_as: false },
  }));
}

// ---------------------------------------------------------------- browser over the DevTools port

// Port 0 lets Chrome pick a free port; the number is then read from the file it writes into the
// profile folder. A fixed port would attach the tests to whatever browser happens to hold it.
// `downloads`, when given, is where the browser puts what the pages download.
export async function launch({ profile, width = 400, height = 760, downloads } = {}) {
  if (downloads) downloadFolder(profile, downloads);
  const chrome = spawn(CHROME, ['--headless=new', `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check',
    '--disable-gpu', '--remote-debugging-port=0', `--window-size=${width},${height}`, 'about:blank'], { stdio: ['ignore', 'ignore', 'ignore'] });
  const browser = { chrome, port: 0, profile };
  // Up to a minute. Two or three seconds are enough on a quiet machine; a runner that is busy at
  // the moment has taken more than twenty.
  let version = null;
  for (let i = 0; i < 240 && !version; i++) {
    try {
      browser.port = Number(fs.readFileSync(path.join(profile, 'DevToolsActivePort'), 'utf8').split('\n')[0]) || 0;
      if (browser.port) version = await (await fetch(`http://127.0.0.1:${browser.port}/json/version`)).json();
    } catch (e) {
      // not written yet
    }
    if (!version) await sleep(250);
  }
  if (!version) {
    chrome.kill();
    throw new Error('the test browser did not start');
  }
  browser.version = version.Browser;
  browser.kill = async () => {
    chrome.kill();
    await sleep(600);
  };
  return browser;
}

// Script evaluated in every page before its own scripts. It stands in for the extension APIs that
// the pages use when they are not running as an extension. Storage is left out, so the pages keep
// everything in memory, unless `seed` is given: then chrome.storage is emulated with those initial
// values, which is how a second page can be shown the data a first one created. Change events
// are never delivered, because there is nothing to deliver them.
export function stub(locale = 'zh_CN', seed = null) {
  const messages = JSON.parse(fs.readFileSync(path.join(EXT, '_locales', locale, 'messages.json'), 'utf8'));
  const version = JSON.parse(fs.readFileSync(path.join(EXT, 'manifest.json'), 'utf8')).version;
  const storage = seed ? `
    const area = (initial) => {
      const map = new Map(Object.entries(initial || {}).map(([key, value]) => [key, structuredClone(value)]));
      return {
        get: async (keys) => {
          const out = {};
          for (const key of keys === null ? [...map.keys()] : [].concat(keys)) if (map.has(key)) out[key] = structuredClone(map.get(key));
          return out;
        },
        set: async (items) => { for (const [key, value] of Object.entries(items)) map.set(key, structuredClone(value)); },
        remove: async (keys) => { for (const key of [].concat(keys)) map.delete(key); },
        clear: async () => { map.clear(); },
      };
    };
    chrome.storage = Object.assign(chrome.storage || {}, {
      local: area(${JSON.stringify(seed.local || {})}),
      session: area(${JSON.stringify(seed.session || {})}),
      onChanged: { addListener() {}, removeListener() {} },
    });` : '';
  return `(() => {
    const messages = ${JSON.stringify(messages)};
    globalThis.chrome = {
      i18n: {
        getUILanguage: () => ${JSON.stringify(locale.replace('_', '-'))},
        getMessage(name, substitutions) {
          const entry = messages[name];
          if (!entry) return '';
          let text = entry.message;
          if (substitutions) [].concat(substitutions).forEach((value, index) => { text = text.split('$' + (index + 1)).join(String(value)); });
          return text;
        },
      },
      runtime: { getManifest: () => ({ version: ${JSON.stringify(version)} }), getURL: (name) => new URL(name, location.href).href },
    };${storage}
  })();`;
}

// Opens a page over file:// with the stub in place, and returns it once it has loaded.
export async function openFile(browser, name, { locale = 'zh_CN', width = 368, seed = null } = {}) {
  const target = await (await fetch(`http://127.0.0.1:${browser.port}/json/new?about:blank`, { method: 'PUT' })).json();
  const connection = await webSocketConnection(target.webSocketDebuggerUrl);
  const page = new Page(connection, undefined, target.id, true);
  await page.send('Page.enable');
  await page.send('Runtime.enable');
  await page.send('Emulation.setFocusEmulationEnabled', { enabled: true });
  if (locale) await page.send('Page.addScriptToEvaluateOnNewDocument', { source: stub(locale, seed) });
  await page.send('Page.navigate', { url: pathToFileURL(path.join(EXT, name)).href });
  await page.until('document.readyState === "complete"');
  page.width = width;
  return page;
}

export const byTestid = (id) => `[data-testid="${id}"]`;

// Expressions for Page.until / Page.run.
export const exists = (selector) => '!!document.querySelector(' + JSON.stringify(selector) + ')';
export const gone = (selector) => '!' + exists(selector);
export const visible = (selector) => exists(selector) + ' && !document.querySelector(' + JSON.stringify(selector) + ').closest("[hidden]") && document.querySelector(' + JSON.stringify(selector) + ').getClientRects().length > 0';
export const hidden = (selector) => '!(' + visible(selector) + ')';
// Inside quotes, so that `${text(x)}.includes(...)`.waits for the text and is not always true.
export const text = (selector) => '((document.querySelector(' + JSON.stringify(selector) + ') || {}).textContent || "")';
export const texts = (selector) => '[...document.querySelectorAll(' + JSON.stringify(selector) + ')].map((el) => el.textContent)';
export const count = (selector) => 'document.querySelectorAll(' + JSON.stringify(selector) + ').length';

// ---------------------------------------------------------------- browser over the pipe

// A browser started with --remote-debugging-pipe. Over this connection an unpacked extension can be
// installed with Extensions.loadUnpacked; branded Chrome refuses the old --load-extension switch.
// `downloads` makes the browser save downloads into that folder instead of the user's.
export async function launchPipe({ profile, width = 400, height = 760, downloads, locale } = {}) {
  if (locale) {   // the language of the browser interface, which the extension follows
    fs.mkdirSync(path.join(profile, 'Default'), { recursive: true });
    const file = path.join(profile, 'Local State');
    const state = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : {};
    state.intl = Object.assign({}, state.intl, { app_locale: locale });
    fs.writeFileSync(file, JSON.stringify(state));
  }
  if (downloads) downloadFolder(profile, downloads);
  const chrome = spawn(CHROME, ['--headless=new', `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check',
    '--disable-gpu', '--lang=en-US', '--enable-unsafe-extension-debugging', '--remote-debugging-pipe', `--window-size=${width},${height}`, 'about:blank'],
  { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'] });

  const connection = new Connection((text) => chrome.stdio[3].write(text + '\0'), () => {});
  let buffered = Buffer.alloc(0);
  chrome.stdio[4].on('data', (chunk) => {
    buffered = Buffer.concat([buffered, chunk]);
    let index;
    while ((index = buffered.indexOf(0)) !== -1) {   // messages are separated by a zero byte
      const text = buffered.subarray(0, index).toString('utf8');
      buffered = buffered.subarray(index + 1);
      if (text) connection.handle(JSON.parse(text));
    }
  });

  const browser = { chrome, profile, connection };
  for (let i = 0; i < 80; i++) {
    const reply = await Promise.race([connection.send('Browser.getVersion'), sleep(2000).then(() => null)]);
    if (reply && reply.result) {
      browser.version = reply.result.product;
      break;
    }
  }
  if (!browser.version) {
    chrome.kill();
    throw new Error('the test browser did not start');
  }
  browser.kill = async () => {
    chrome.kill();
    await sleep(600);
  };
  // Installs an unpacked extension and returns its id. Throws when Chrome rejects the manifest.
  browser.loadUnpacked = async (directory) => {
    const reply = await connection.send('Extensions.loadUnpacked', { path: directory });
    if (reply.error) throw new Error('Chrome refused the extension: ' + reply.error.message);
    return reply.result.id;
  };
  browser.open = async (url) => {
    const target = await connection.send('Target.createTarget', { url });
    const attach = await connection.send('Target.attachToTarget', { targetId: target.result.targetId, flatten: true });
    const page = new Page(connection, attach.result.sessionId, target.result.targetId);
    await page.send('Runtime.enable');
    await page.send('Page.enable');
    await page.send('Emulation.setFocusEmulationEnabled', { enabled: true });
    await page.until('document.readyState === "complete"');
    return page;
  };
  browser.grant = (origin, permissions) => connection.send('Browser.grantPermissions', { origin, permissions });
  return browser;
}

// The options page (INT-11.40; story E7-S7f): frame extension-extension-options. It reads the background's
// state (`options.status`: a fresh `check` and `status`, and Larsal's version from the hello, INT-01.42) when it
// opens and on each `{"notice":"state"}`, and holds a "page" port while open (INT-11.8). It holds the status it
// shows and no entry data. The five switches live in storage.local `options` (INT-11 "What the extension
// stores"); Disconnect sends `disconnect` (options.disconnect), after which the background deletes the
// identification key on the reply or on error 8.
//
// Words (INT-11.22): every text and accessible name is a message of _locales/en/messages.json, set with
// textContent or the aria-label only; Larsal's version, the connection's name and the vaults' names are data,
// set the same way. A vault name inside a message goes in isolated, without its direction controls (the popup's
// helper, state.js isolated(), R4-3).

import { target } from '../target.js';
import { failure, isolated, vaultNames } from '../popup/state.js';

globalThis.browser ??= chrome;

const BUILD = target(browser.runtime.getManifest());
const OPEN = 'app.larsal.desktop://open'; // D-INT11-1 (a)
const SHORTCUTS = 'chrome://extensions/shortcuts'; // MI11-95: Chromium builds only
// INT-11.40: the switches' defaults, as the locked frame draws them.
const DEFAULTS = { menu: true, load: false, save: true, update: true, passkeys: true };
const $ = (id) => document.getElementById(id);
const say = (id, ...subs) => browser.i18n.getMessage(id, subs);
const VERSION = browser.runtime.getManifest().version;

/** The state reply of the background (INT-11.10), as the popup reads it. */
async function read() {
  return browser.runtime.sendMessage({ route: 'options.status' }).catch(() => ({ reach: 'not-reachable' }));
}

let shownVault = ''; // the shown vault's name, for MI11-104

/**
 * A list of names as the browser's language joins them ("Work and Family"), each name isolated (R4-3): by parts, so
 * the engine's own wrapping of a name, which differs between engines, never stays.
 */
function names(list) {
  return new Intl.ListFormat(browser.i18n.getUILanguage(), { type: 'conjunction' }).formatToParts(list)
    .map((p) => (p.type === 'element' ? isolated(p.value) : p.value)).join('');
}

async function refresh() {
  const s = await read();
  const ok = s?.reach === 'ok';
  const vaults = Array.isArray(s?.status?.vaults) ? s.status.vaults : [];
  const shown = vaults.find((v) => v?.shown) ?? vaults[0];
  shownVault = String(shown?.name ?? '');
  const held = Array.isArray(s?.check?.vaults) ? s.check.vaults : [];
  const connection = (held.find((v) => v?.name === shown?.name) ?? held[0])?.connection;
  // MI11-86 with Larsal's version from the hello and the connection's name from `check`; else MI11-88.
  const connected = ok && typeof connection === 'string';
  $('status').textContent = connected ? say('MI11_86', String(s.app ?? ''), connection) : say('MI11_88');
  $('connected').hidden = !connected;
  // MI11-89: the open vaults, then the locked ones; a part with no vault is left out. The template is split on its
  // join before the names go in (R2-2), so a vault name that holds " · " stays whole.
  const { unlocked, locked } = vaultNames(ok ? s.status : null);
  const [open, shut] = say('MI11_89', '\uE000', '\uE000').split(' · ');
  const part = (half, list) => (list.length ? half.split('\uE000').join(names(list)) : '');
  $('vaults').textContent = !ok ? '' : !vaults.length ? say('MI11_64') : [part(open, unlocked), part(shut, locked)].filter(Boolean).join(' · ');
}

/** The switches from storage.local `options` (INT-11.40). */
async function switches() {
  const kept = await browser.storage.local.get('options').catch(() => ({}));
  const options = { ...DEFAULTS, ...(kept.options && typeof kept.options === 'object' ? kept.options : {}) };
  for (const b of document.querySelectorAll('[data-option]')) b.ariaChecked = String(options[b.dataset.option] === true);
  return options;
}

/** The keys `commands.getAll()` reports for the three commands (INT-11.41). */
async function keys() {
  const commands = await browser.commands.getAll().catch(() => []);
  for (const el of document.querySelectorAll('[data-command]')) {
    el.textContent = commands.find((c) => c.name === el.dataset.command)?.shortcut ?? '';
    el.hidden = !el.textContent;
  }
}

/** Every fixed text and accessible name, from its message (INT-11.22). */
function words() {
  document.title = say('MI11_100_a');
  for (const el of document.querySelectorAll('[data-msg]')) el.textContent = say(el.dataset.msg);
  for (const el of document.querySelectorAll('[data-label]')) el.setAttribute('aria-label', say(el.dataset.label));
  $('title').textContent = say('MI11_84', BUILD.name);
  $('version').textContent = say('MI11_85', VERSION);
  $('passkeys').textContent = say('MI11_94', BUILD.name);
  $('shortcuts').hidden = BUILD.safari; // other builds leave the row out
}

words();
for (const b of document.querySelectorAll('[data-option]')) {
  b.addEventListener('click', async () => {
    const options = await switches();
    options[b.dataset.option] = !options[b.dataset.option];
    await browser.storage.local.set({ options });
    switches();
  });
}
document.querySelector('.open').addEventListener('click', () => browser.tabs.create({ url: OPEN }).catch(() => {}));
$('shortcuts-open').addEventListener('click', () => browser.tabs.create({ url: SHORTCUTS }).catch(() => {}));
$('disconnect').addEventListener('click', async () => {
  const reply = await browser.runtime.sendMessage({ route: 'options.disconnect' }).catch(() => ({ error: 'not-reachable' }));
  // INT-11.40: the reply and error 8 need no words (the key is deleted); error 1 is MI11-104 with the shown
  // vault's name, or MI11-64 with no vault; any other error, INT-11.22's words; not reachable shows in Status.
  const f = reply?.error === 8 ? null : reply?.error === 1 ? (shownVault ? 'MI11_104' : 'MI11_64') : failure(reply);
  const words = f && f !== 'again' ? say(f, isolated(shownVault)) : '';
  $('disconnect-failed').textContent = words;
  $('disconnect-failed').hidden = !words;
  refresh();
});
browser.runtime.onMessage.addListener((message, sender) => {
  if (sender?.id === browser.runtime.id && !sender.tab && message?.notice === 'state') refresh();
});
browser.runtime.connect({ name: 'page' }); // INT-11.8: the background paces hellos while it is open
switches().then(() => {
  void document.body.offsetWidth; // the first state is drawn before transitions start (options.css .live)
  document.body.classList.add('live');
});
keys();
refresh();

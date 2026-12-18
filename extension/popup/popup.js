// The toolbar popup (INT-11.23 to INT-11.30; stories E7-S7d and E7-S7f): not reachable, first connection,
// vault locked, the no-vault line, and once a vault is open the matches, entry, search and generator frames.
//
// The popup reads the state from the background (`popup.status`) and draws the one frame `choose` gives
// (state.js). It reads again on each `{"notice":"state"}` from the background (INT-11.8's pace while Larsal
// answers 44 or 45, and Larsal's notices, INT-11.10), after each of its own requests is answered, and when a
// session ended, so the frame changes without a reload. It holds a "page" port while open.
//
// Once the frame is "ready", `view` (state.js) picks INT-11.23's last four rows from what the user did. What the
// popup holds (INT-11 "Parts"): the active tab's URL and host; the summaries it shows; the codes it shows; one
// entry's fields after its entry frame opened or a first Copy click (`held`); the generated value while shown.
// It drops each when another takes its place, when the frame changes, and everything when it closes. Copy
// writes only inside a trusted click while its user activation lasts (INT-11.15, copy()).
//
// Words (INT-11.22): every text and accessible name is a message of _locales/en/messages.json, set with
// textContent or the aria-label only; Larsal's data (vault names, titles, user names, codes, hosts, the pairing
// words, Larsal's version) is set the same way, never as markup. A vault name or a title inside a message goes in
// isolated, without its direction controls (state.js isolated(), R4-3).

import { target } from '../target.js';
import { choose, coded, countdown, entries, failure, isolated, letter, quality, runs, spaced, strength, view } from './state.js';

globalThis.browser ??= chrome;

// INT-11 "Minimum browser versions": the build's browser and its minimum version, from its own manifest.
const { name: BROWSER, minimum: MINIMUM } = target(browser.runtime.getManifest());
const OPEN = 'app.larsal.desktop://open'; // D-INT11-1 (a)
const PAUSE = 300; // INT-11.29: the search waits this long after the last key (ms)
const MASK = '•'.repeat(18); // a hidden password: the locked frame's dots, the same for every value
// The generator's chips (INT-11.30, INT-01.34): FEA-02's classes, shown by sample characters, not words.
const CHIPS = { upper: 'A–Z', lower: 'a–z', digits: '0–9', special: '!@#$', extended: 'Äéß' };
const $ = (id) => document.getElementById(id);
const say = (id, ...subs) => browser.i18n.getMessage(id, subs);

/** One request to the background (INT-11.12); a refused or failed message reads as not reachable. */
function send(route, fields = {}) {
  return browser.runtime.sendMessage({ ...fields, route }).catch(() => ({ error: 'not-reachable' }));
}

/** The active tab the popup acts for (INT-11.13): its URL when it is an http or https page, and its host. */
async function active() {
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true }).catch(() => []);
  try {
    const url = new URL(tab?.url ?? '');
    return /^https?:$/.test(url.protocol) ? { url: url.href, host: url.host } : null;
  } catch {
    return null;
  }
}

let pairing = false; // this popup's `connect` waits for its reply
let unlockRefused = false; // Larsal answered `unlock` with error 1 (INT-11.26)
let reading = null; // the state read in flight
let stale = false; // a notice came during it: read once more

// E7-S7f: what the ready frame shows and holds.
const ui = { entry: null, text: '', tab: 'entries' }; // the user's picks: INT-11.23's last four rows
let page = null; // the active tab: {url, host}, or null on a page that is not http or https
let shown = {}; // the summaries shown: matches, recent, results (INT-02.20: no secret)
const codes = new Map(); // "vault/id" → {code, period, deadline, asking}: the codes shown
let held = null; // one entry's fields from logins.get: {key, entry}
let revealed = false; // Show password (MI11-38) shows `held`'s one password
let generated = null; // the generator's value: {value, bits}
let armed = null; // the Copy button whose value was just asked for: it says MI11-18 until clicked again
let loads = 0; // the newest matches read; an older reply is dropped
let searches = 0; // the newest search
let gens = 0; // the newest generated value
let opened = 0; // the entry frame's number: leave() moves it, and an older logins.get reply is dropped (R4-2)
let searching = null; // the search's timer (INT-11.29)
let want = null; // E7-S7g: the view an in-page frame or a key command asked for (INT-11.31, INT-11.41)

/** The state reply of the background, with `last_app_version` (INT-11.24's MI11-04). */
async function read() {
  const [state, kept] = await Promise.all([
    send('popup.status'),
    browser.storage.local.get('last_app_version').catch(() => ({})),
  ]);
  return { ...state, last: kept.last_app_version };
}

/** Reads the state and draws its frame; a read asked for during another one runs after it. */
function refresh() {
  if (reading) {
    stale = true;
    return reading;
  }
  reading = read()
    .then(draw)
    .finally(() => {
      reading = null;
      if (stale) {
        stale = false;
        refresh();
      }
    });
  return reading;
}

function show(frame) {
  for (const el of document.querySelectorAll('[data-frame]')) el.hidden = el.dataset.frame !== frame;
  document.body.dataset.shown = frame;
}

function draw(state) {
  const view = choose(state);
  if (state.covered) $('covered').hidden = false; // INT-11.18: the background says so once; it stays while this popup is open
  want = state.view ?? want;
  if (view.frame === 'again') return void refresh();
  if (view.frame !== 'locked') unlockRefused = false;
  const was = document.body.dataset.shown;
  if (view.frame !== 'ready') drop();
  show(view.frame);
  if (view.frame === 'not-reachable') notReachable(view, state.last);
  else if (view.frame === 'locked') locked(view);
  else if (view.frame === 'first-connection') firstConnection(view);
  else if (view.frame === 'ready') ready(view, was !== 'ready');
}

/** INT-11.24, and INT-11.5's MI11-60 when the browser is too old. */
function notReachable(view, last) {
  $('reach-text').textContent = view.tooOld ? say('MI11_60', BROWSER, MINIMUM) : say('MI11_02');
  $('checks').hidden = $('reach-buttons').hidden = Boolean(view.tooOld);
  if (view.tooOld) return;
  view.marks.forEach((mark, i) => {
    $(`mark-${i}`).className = `ph-fill mark ${mark}`;
    $(`mark-${i}`).dataset.mark = mark;
  });
  $('hint-0').textContent = typeof last === 'string' && last ? say('MI11_04', last) : say('MI11_04_b', BROWSER);
  $('check-2').textContent = say('MI11_07', BROWSER);
}

/**
 * INT-11.26: the shown vault's name; the other open vaults, a line with no action (D-INT11-3). Each name goes into
 * its message isolated (R4-3), as everywhere below.
 */
function locked(view) {
  $('locked-title').textContent = say('MI11_15', isolated(view.vault));
  $('others').hidden = !view.others.length;
  $('others-text').textContent = say('MI11_20', view.others.map(isolated).join(', '));
  $('unlock-refused').hidden = !unlockRefused;
  $('unlock-refused').textContent = say('MI11_103', isolated(view.vault));
}

/**
 * INT-11.25: the words of the session the `connect` goes on, and one `connect` while none waits;
 * after Larsal's Deny, MI11-61 with Try Again in place of a new one.
 */
function firstConnection(view) {
  $('connect-title').textContent = say('MI11_11', BROWSER);
  const spans = $('words').children;
  for (let i = 0; i < spans.length; i++) spans[i].textContent = view.words[i] ?? '';
  $('refused').hidden = !view.refused;
  $('waiting').hidden = view.refused;
  if (!view.refused && !view.connecting && !pairing) connect();
}

async function connect() {
  pairing = true;
  const reply = send('popup.connect');
  refresh(); // after the connect in the background's order: MI11-13 in place of MI11-61 at once
  await reply;
  pairing = false;
  refresh();
}

// ---- The ready frame (E7-S7f) ----

/**
 * Everything the ready frame holds goes: the entry frame's fields, its summaries, codes and the generated value, from
 * the page as from memory (R4-1: emptied, not only hidden; the next ready frame draws them again).
 */
function drop() {
  leave();
  for (const id of ['found', 'recent', 'codes', 'results', 'generated']) clear($(id));
  Object.assign(ui, { entry: null, text: '', tab: 'entries' });
  $('text').value = '';
  shown = {};
  codes.clear();
  generated = null;
  clearTimeout(searching);
  loads++; // C2R4-1: a reply still on its way after a lock draws nothing
}

/**
 * The entry frame goes (MI11-35, R4-1): every field it filled is emptied in the page, the shown password first,
 * not only hidden; the held entry goes with them, and a logins.get reply still on its way is dropped (R4-2).
 */
function leave() {
  clear($('password'));
  for (const id of ['username', 'otp-code', 'otp-secs', 'passkey-text', 'entry-title', 'entry-host', 'entry-logo']) {
    $(id).textContent = '';
  }
  delete $('otp').dataset.code; // ticks() fills only a part that names its code
  ui.entry = held = null;
  revealed = false;
  opened++;
  disarm();
}

/** The vault's name in the header, the search field and Lock; the frame's data is read when it first shows. */
function ready(view, first) {
  $('vault').textContent = view.vault;
  $('lock').setAttribute('aria-label', say('MI11_22', isolated(view.vault)));
  $('text').placeholder = say('MI11_23', isolated(view.vault));
  shown.vault = view.vault;
  if (want === 'generator') ui.tab = 'gen';
  pick();
  if (want === 'search') $('text').focus();
  want = null;
  if (first) load();
}

/** Shows INT-11.23's row for what the user picked, with its header and tab. */
function pick() {
  const v = view(ui);
  document.body.dataset.readyView = v; // not data-view: that names the views themselves
  for (const el of document.querySelectorAll('[data-view]')) el.hidden = el.dataset.view !== v;
  $('head').hidden = v === 'entry';
  $('search').hidden = v === 'entry' || v === 'generator';
  $('clear').hidden = !ui.text;
  const tab = v === 'generator' ? 'gen' : v === 'matches' ? ui.tab : 'entries';
  for (const b of $('tabs').children) b.ariaCurrent = b.dataset.tab === tab ? 'page' : null;
  fail(null);
  if (v === 'matches') drawMatches();
  else if (v === 'search') drawResults();
  else if (v === 'entry') drawEntry();
  else if (v === 'generator') drawGenerator();
}

/** INT-11.33: a failed request's words in one line under the header; null hides it. */
function fail(words) {
  for (const el of document.querySelectorAll('.failed')) {
    el.textContent = words ?? '';
    el.hidden = !words;
  }
}

/** A reply that failed: the state is read again (its frame follows) or its words show; true when it failed. */
function problem(reply) {
  const f = failure(reply);
  if (f === 'again') refresh();
  else if (f) fail(say(f));
  return f !== null;
}

const key = (e) => `${e.vault}/${e.id}`;

/** INT-11.27: the page's matches (logins.find), their codes (code.get) and the recent entries (logins.recent). */
async function load() {
  const mine = ++loads;
  page = await active();
  const [found, recent] = await Promise.all([
    page ? send('popup.matches', { url: page.url }) : { entries: [] },
    send('popup.recent'),
  ]);
  if (mine !== loads) return;
  // logins.find's error 15 is "no match": MI11-72 in place of the section, not an error line.
  if (found?.error !== 15 && problem(found)) return;
  if (problem(recent)) return;
  shown.matches = entries(found);
  shown.recent = entries(recent);
  for (const e of coded(shown.matches)) code(e);
  if (view(ui) === 'matches') drawMatches();
}

/** INT-11.27: the header, the matches with Fill and Copy password, the code sections, the recent entries. */
function drawMatches() {
  const found = shown.matches;
  const host = page?.host ?? '';
  const codesOnly = ui.tab === 'codes';
  $('sub').textContent = found && page ? (found.length === 1 ? say('MI11_21_b', host) : say('MI11_21', host, String(found.length))) : '';
  $('for').textContent = say('MI11_24', host);
  $('for-part').hidden = codesOnly || !found?.length;
  $('none').hidden = codesOnly || !page || !found || found.length > 0;
  $('none').textContent = say('MI11_72', host);
  list($('found'), found ?? [], (e, i) => [fillButton(i === 0, e), copyButton('password', e)], 0);
  clear($('codes'));
  for (const e of coded(found ?? [])) $('codes').appendChild(codeSection(e));
  $('recent-part').hidden = codesOnly || !shown.recent?.length;
  list($('recent'), shown.recent ?? [], (e) => [copyButton('password', e)], -1);
}

function clear(el) {
  while (el.firstChild) el.firstChild.remove();
}

/** Fills `el` with one row per summary; `tools(e, i)` gives each row's buttons; row `on` is marked. */
function list(el, summaries, tools, on) {
  clear(el);
  summaries.forEach((e, i) => {
    const row = clone('row');
    tile(row.querySelector('.logo'), e.title);
    row.querySelector('b').textContent = String(e.title ?? '');
    row.querySelector('small').textContent = String(e.username ?? '');
    row.querySelector('.who').addEventListener('click', () => openEntry(e));
    if (i === on) row.classList.add('on');
    for (const t of tools(e, i)) row.appendChild(t);
    el.appendChild(row);
  });
}

/** A copy of template `id`'s element, its words set. */
function clone(id) {
  const el = $(id).content.firstElementChild.cloneNode(true);
  words(el);
  return el;
}

/** Option A's letter tile for an entry with no brand mark (Larsal sends no icon, INT-02.20). */
function tile(el, title) {
  const [hue, first] = letter(title);
  el.style.setProperty('--h', String(hue));
  el.textContent = first;
}

function fillButton(primary, e) {
  const b = clone('fill'); // Fill (MI11-25)
  if (primary) b.classList.add('primary');
  b.addEventListener('click', (event) => fill(event, e, 'sign-in'));
  return b;
}

/**
 * Fill, Fill sign-in and Fill code (INT-11.13; E7-S7g): the background asks Larsal for entry `e` and fills the page;
 * no value passes through here. The popup closes once it is done. A page with no field for it has no words of its own
 * in INT-11.22, so MI11-71 shows.
 */
async function fill(event, e, what) {
  if (!event.isTrusted) return;
  const reply = await send('popup.fill', { vault: e.vault, id: e.id, what });
  if (problem(reply)) return;
  if (reply.filled) window.close();
  else fail(say('MI11_71'));
}

function copyButton(kind, e) {
  const b = clone(kind === 'username' ? 'copy-username' : 'copy-password');
  b.addEventListener('click', (event) => copyFrom(event, b, kind, e));
  return b;
}

/** MI11-27's section for one entry: its title, its code, the code's bar, Fill code and Copy code. */
function codeSection(e) {
  const part = clone('code');
  part.querySelector('.xsec').textContent = say('MI11_27', isolated(e.title));
  part.dataset.code = key(e);
  const b = part.querySelector('.copy');
  b.addEventListener('click', (event) => copyFrom(event, b, 'code', e));
  part.querySelector('.fill').addEventListener('click', (event) => fill(event, e, 'code'));
  ticks(part);
  return part;
}

/** code.get for entry `e` (INT-02.23): its code with the period's deadline; renewed when it runs out. */
async function code(e) {
  const k = key(e);
  const had = codes.get(k);
  if (had?.asking) return;
  codes.set(k, { ...had, asking: true });
  const reply = await send('popup.code', { url: page?.url, vault: e.vault, id: e.id });
  if (codes.get(k)?.asking !== true) return; // dropped meanwhile
  if (failure(reply)) {
    codes.delete(k);
    if (ui.entry && key(ui.entry) === k) drawEntry(); // the entry frame shows logins.get's code instead
    else problem(reply);
    return;
  }
  const period = Number(reply.period) || 30;
  codes.set(k, { code: String(reply.code ?? ''), period, deadline: Date.now() + (Number(reply.remaining) || 0) * 1000 });
  ticks(document);
}

/** The codes' text, bars and seconds now (MI11-39); a code that ran out is asked for again. */
function ticks(root) {
  const now = Date.now();
  for (const part of root.querySelectorAll('[data-code]')) {
    const c = codes.get(part.dataset.code);
    const left = c?.code ? countdown(c.deadline, c.period, now) : null;
    if (c?.code) part.querySelector('.code, .big').textContent = spaced(c.code);
    const bar = part.querySelector('.tick i');
    if (bar) bar.style.transform = `scaleX(${left ? left.share : 0})`;
    const secs = part.querySelector('.secs');
    if (secs) secs.textContent = left ? say('MI11_39', String(left.left)) : '';
    if (left && left.left === 0 && !c.asking) {
      const e = [...(shown.matches ?? []), ...(ui.entry ? [ui.entry] : [])].find((x) => key(x) === part.dataset.code);
      if (e) code(e);
    }
  }
}

/** INT-11.28: the entry frame for summary `e`; its fields come from logins.get, asked now. */
function openEntry(e) {
  ui.entry = e;
  if (codes.get(key(e))?.deadline <= Date.now()) {
    codes.delete(key(e)); // C2R4-4: a code of an ended period never shows again, nor logins.get's copy of it
    held = null;
  }
  if (held?.key !== key(e)) held = null;
  revealed = false;
  pick();
  if (!held) fetchEntry(e).then(() => ui.entry === e && drawEntry());
  if (e.code === true && e.access === 'allowed' && !codes.get(key(e))?.code) code(e);
}

/**
 * logins.get for one entry (INT-02.21): its fields become the one entry the popup holds, unless Back, a tab change
 * or drop() came while Larsal answered (R4-2): then the reply is dropped.
 */
async function fetchEntry(e) {
  const mine = opened;
  const reply = await send('popup.get', { url: page?.url, vault: e.vault, id: e.id });
  if (mine !== opened) return null;
  if (problem(reply)) return null;
  const got = Array.isArray(reply.entries) ? reply.entries.find((x) => x && key(x) === key(e)) : null;
  if (!got) return void fail(say('MI11_66'));
  held = { key: key(e), entry: got };
  return held;
}

function drawEntry() {
  const e = ui.entry;
  if (!e) return;
  const mine = held?.key === key(e) ? held.entry : null;
  tile($('entry-logo'), e.title);
  $('entry-title').textContent = String(e.title ?? '');
  $('entry-host').textContent = page?.host ?? '';
  $('username').textContent = String(mine?.username ?? e.username ?? '');
  paint($('password'), revealed && mine ? String(mine.password ?? '') : null);
  $('show').ariaPressed = String(revealed);
  $('show').firstElementChild.className = `ph ${revealed ? 'ph-eye-slash' : 'ph-eye'}`;
  $('otp').hidden = $('fill-code').hidden = e.code !== true;
  $('otp').dataset.code = key(e);
  ticks($('otp').parentElement);
  if (!codes.get(key(e))?.code) $('otp-code').textContent = mine?.code ? spaced(mine.code) : '';
  $('passkey').hidden = e.passkey !== true;
  $('passkey-text').textContent = `${page?.host ?? ''} · ${String(e.username ?? '')}`;
}

/** A password or generated value in `el`: each digit and symbol in its own coloured span; null: the mask. */
function paint(el, value) {
  clear(el);
  for (const [kind, text] of value === null ? [['', MASK]] : runs(value)) {
    const span = document.createElement('span');
    if (kind) span.className = kind;
    span.textContent = text;
    el.appendChild(span);
  }
}

/** INT-11.29: the results of `logins.search` for the field's text. */
async function search() {
  const mine = ++searches;
  const reply = await send('popup.search', { text: ui.text });
  if (mine !== searches || !ui.text) return;
  if (problem(reply)) return;
  shown.results = entries(reply);
  if (view(ui) === 'search') drawResults();
}

function drawResults() {
  const found = shown.results;
  const n = found?.length ?? 0;
  const vault = isolated(shown.vault);
  $('sub').textContent = found ? (n === 1 ? say('MI11_41_b', vault) : say('MI11_41', String(n), vault)) : '';
  list($('results'), found ?? [], (e) => [copyButton('username', e), copyButton('password', e)], 0);
  $('outside').textContent = say('MI11_43', page?.host ?? '');
  $('outside').hidden = !page || !n;
}

/** INT-11.30: the generator; a value is asked for when the frame shows without one. */
function drawGenerator() {
  $('sub').textContent = say('MI11_33');
  const phrase = $('kind-passphrase').ariaPressed === 'true';
  $('password-options').hidden = phrase;
  $('length-value').textContent = $('length').value;
  for (const b of $('sets').children) b.textContent = CHIPS[b.dataset.class];
  const marks = say('MI11_100_m');
  const at = marks.search(/(?: \S)+$/); // the look-alike characters close the label: data, not words
  $('lookalike-text').textContent = at < 0 ? marks : marks.slice(0, at);
  $('lookalike-marks').textContent = at < 0 ? '' : marks.slice(at + 1);
  paint($('generated'), generated ? generated.value : '');
  $('strength').hidden = !generated;
  if (generated) {
    const line = say('MI11_45', say(quality(generated.bits)), String(generated.bits));
    const cut = line.indexOf(' · ');
    $('quality').textContent = line.slice(0, cut);
    $('quality').dataset.quality = quality(generated.bits);
    $('bits').textContent = line.slice(cut + 3);
    $('quality-bar').style.width = `${strength(generated.bits)}%`;
  } else if (!gens) {
    generate();
  }
}

/** password.generate (INT-01.34): a password with the chips' options, or a passphrase with Larsal's settings. */
async function generate() {
  const mine = ++gens;
  generated = null; // the old value goes as a new one is asked for
  const phrase = $('kind-passphrase').ariaPressed === 'true';
  const classes = [...$('sets').children].filter((b) => b.ariaPressed === 'true').map((b) => b.dataset.class);
  const options = { length: Number($('length').value), classes, exclude_lookalike: $('lookalike-box').ariaChecked === 'true' };
  const reply = await send('popup.generate', phrase ? { kind: 'passphrase' } : { kind: 'password', options });
  if (mine !== gens) return;
  if (!problem(reply)) generated = { value: String(reply.value ?? ''), bits: Math.max(0, Math.floor(Number(reply.bits) || 0)) };
  if (view(ui) === 'generator') drawGenerator();
}

/** The value Copy writes for `kind` of entry `e` when the popup already holds it, else undefined. */
function heldValue(kind, e) {
  if (kind === 'generated') return generated?.value;
  if (kind === 'code' && codes.get(key(e))?.code) return codes.get(key(e)).code;
  const mine = held?.key === key(e) ? held.entry : null;
  return mine && typeof mine[kind] === 'string' ? mine[kind] : undefined;
}

/**
 * Copy (INT-11.15): with the value held, it is written in this click; else Larsal is asked (logins.get), the
 * button turns to MI11-18, and the next click writes it.
 */
async function copyFrom(event, button, kind, e) {
  const value = heldValue(kind, e);
  if (value !== undefined) {
    copy(event, value);
    disarm();
    return;
  }
  if (kind === 'generated' || !e || !event.isTrusted || armed === button) return;
  disarm();
  armed = button;
  const got = await fetchEntry(e);
  if (armed !== button) return;
  if (!got) return void disarm();
  button.classList.add('armed');
  button.setAttribute('aria-label', say('MI11_18'));
  button.querySelector('.again').textContent = say('MI11_18');
}

function disarm() {
  if (armed) {
    armed.classList.remove('armed');
    armed.setAttribute('aria-label', say(armed.dataset.label));
    armed.querySelector('.again').textContent = '';
  }
  armed = null;
}

/** The one way to the clipboard: only inside a trusted click while its user activation lasts (INT-11.15). */
function copy(event, value) {
  if (!event?.isTrusted || !navigator.userActivation?.isActive || typeof value !== 'string' || !value) return false;
  navigator.clipboard.writeText(value).catch(() => {});
  return true;
}

/** Every fixed text and accessible name under `root`, from its message (INT-11.22). */
function words(root = document) {
  if (root === document) document.title = say('MI11_101_a');
  const all = (q) => [...(root.matches?.(q) ? [root] : []), ...root.querySelectorAll(q)]; // a template's own element too
  for (const el of all('[data-msg]')) el.textContent = say(el.dataset.msg);
  for (const el of all('[data-label]')) el.setAttribute('aria-label', say(el.dataset.label));
}

words();
// INT-11.3, INT-11.23 (E7-S7j): MI11-62 above the matches frame while the user has taken the host permissions back
// (Firefox allows it at any time); only a `false` from permissions.contains shows it, so no other frame changes.
const HOSTS = { origins: browser.runtime.getManifest().host_permissions ?? [] }; // INT-11.3's two
async function hosts() {
  let all;
  try {
    all = await browser.permissions?.contains?.(HOSTS);
  } catch {
    all = undefined;
  }
  $('hosts').textContent = say('MI11_62', BROWSER);
  $('hosts').hidden = all !== false;
}
hosts();
$('try').addEventListener('click', () => refresh()); // MI11-09: a new hello now
$('again').addEventListener('click', () => connect());
$('cancel').addEventListener('click', () => {
  // INT-11.25: the background ends the session and says hello again (port route only); the popup closes.
  send('popup.cancel');
  window.close();
});
$('unlock').addEventListener('click', async () => {
  // B8: `unlock` and nothing else; Larsal shows its own unlock panel.
  const reply = await send('popup.unlock');
  unlockRefused = reply?.error === 1;
  refresh();
});
for (const open of document.querySelectorAll('.open')) {
  // MI11-10, MI11-36, D-INT11-1 (a): Larsal's one URL, which only brings Larsal to the front; the browser asks first.
  open.addEventListener('click', () => browser.tabs.create({ url: OPEN }).catch(() => {}));
}
$('lock').addEventListener('click', async () => {
  // MI11-22, INT-01.35: Larsal locks the shown vault; its notice and this read show the locked frame.
  const reply = await send('popup.lock');
  if (!problem(reply)) refresh();
});
$('text').addEventListener('input', () => {
  // INT-11.29: a reply to the text before this key is never drawn (R2-4: the newest search is a new one).
  ui.text = $('text').value;
  clearTimeout(searching);
  shown.results = null;
  searches++;
  pick();
  if (ui.text) searching = setTimeout(search, PAUSE);
});
$('clear').addEventListener('click', () => {
  // MI11-44: the field empties; the matches frame shows again.
  $('text').value = ui.text = '';
  shown.results = null;
  searches++;
  pick();
  $('text').focus();
});
$('back').addEventListener('click', () => {
  // MI11-35: the entry's fields go.
  leave();
  pick();
});
$('show').addEventListener('click', async () => {
  // MI11-38: shows the one value asked for, and hides it again on the next click.
  if (!revealed && held?.key !== key(ui.entry) && !(await fetchEntry(ui.entry))) return;
  revealed = !revealed;
  drawEntry();
});
$('fill-entry').addEventListener('click', (event) => ui.entry && fill(event, ui.entry, 'sign-in'));
$('fill-code').addEventListener('click', (event) => ui.entry && fill(event, ui.entry, 'code'));
for (const b of document.querySelectorAll('[data-view] .copy')) {
  // The entry frame's and the generator's Copy buttons: the value is held (logins.get or password.generate).
  b.addEventListener('click', (event) => copyFrom(event, b, b.dataset.copy === 'generated' ? 'generated' : b.dataset.copy, ui.entry));
}
for (const b of $('tabs').children) {
  b.addEventListener('click', () => {
    if (b.dataset.tab === 'settings') return void browser.runtime.openOptionsPage().catch(() => {}); // MI11-34
    Object.assign(ui, { entry: null, text: '', tab: b.dataset.tab });
    $('text').value = '';
    leave();
    pick();
  });
}
$('kind-password').addEventListener('click', () => kind(false));
$('kind-passphrase').addEventListener('click', () => kind(true));
function kind(phrase) {
  $('kind-password').ariaPressed = String(!phrase);
  $('kind-passphrase').ariaPressed = String(phrase);
  generate();
  drawGenerator();
}
$('regenerate').addEventListener('click', () => {
  generate();
  drawGenerator();
});
$('length').addEventListener('input', () => {
  $('length-value').textContent = $('length').value;
});
$('length').addEventListener('change', () => generate());
for (const b of $('sets').children) {
  b.addEventListener('click', () => {
    const on = [...$('sets').children].filter((x) => x.ariaPressed === 'true');
    if (b.ariaPressed === 'true' && on.length === 1) return; // INT-01.34: classes is never empty
    b.ariaPressed = String(b.ariaPressed !== 'true');
    generate();
  });
}
$('lookalike').addEventListener('click', () => {
  $('lookalike-box').ariaChecked = String($('lookalike-box').ariaChecked !== 'true');
  generate();
});
setInterval(() => ticks(document), 250);
// INT-11.15: the popup drops every secret when it closes (its page goes with them).
addEventListener('pagehide', drop);
browser.runtime.onMessage.addListener((message, sender) => {
  // Only this extension's background (no tab) tells the popup to read the state again.
  if (sender?.id === browser.runtime.id && !sender.tab && message?.notice === 'state') refresh();
});
browser.runtime.connect({ name: 'page' }); // INT-11.8: the background paces hellos while it is open
refresh();

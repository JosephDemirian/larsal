// What Larsal's in-page frames share (INT-11.17 to INT-11.19, INT-11.22, INT-11.33; story E7-S7g): their token and
// requests, their words, their size, and the frame's own part of the checks before a click counts.
//
// A frame page is the one place of a web page where an entry's text shows: it runs in the extension's own origin, in
// an iframe inside a closed shadow root, so the page can neither read it nor find it. It talks only to the background
// (`runtime.sendMessage`), never to the page it lies on, and drops all it holds when it closes.

import { failure, isolated, letter } from '../popup/state.js';
import { target } from '../target.js';

globalThis.browser ??= chrome;

export const $ = (id) => document.getElementById(id);
export const say = (id, ...subs) => browser.i18n.getMessage(id, subs);
/** MI11-99: the browser's name, from the build's own manifest. */
export const toolbar = () => say('MI11_99', target(browser.runtime.getManifest()).name);

const token = location.hash.slice(1); // INT-11.19: in the URL's fragment, which only this page and the background see

/** One request of this frame; undefined when the background refuses it (INT-11.11, INT-11.19). */
export function send(route, fields = {}) {
  return browser.runtime.sendMessage({ ...fields, route, token }).catch(() => undefined);
}

/** The frame's height, told to its host after each change (no page script sees the message). */
let height = 0;
let drawn = 0; // when the frame last got another height
function tell() {
  if ($('frame').offsetHeight === height) return;
  drawn = performance.now();
  send('frame.size', { height: (height = $('frame').offsetHeight) });
}
export function fit() {
  tell();
  document.fonts.ready.then(tell);
}

/** INT-11.22's words in an in-page frame for error `n`; `vault`: the shown vault's name, null when none is open. */
export function words(n, vault) {
  if (n === 1) return vault ? say('MI11_105', isolated(vault)) : say('MI11_64');
  if (n === 8) return toolbar();
  const id = failure({ error: n });
  return say(id === 'again' ? 'MI11_01' : id); // 44, 45 and no host
}

/** INT-11.33: a failed request's words in one line under the header; null takes them away. */
export function fail(text) {
  $('failed').textContent = text ?? '';
  $('failed').hidden = !text;
  fit();
}

/** Option A's letter tile for an entry (Larsal sends no icon, INT-02.20). */
export function tile(el, title) {
  const [hue, first] = letter(title);
  el.style.setProperty('--h', String(hue));
  el.textContent = first;
}

// INT-11.18 looks at the page around the frame; the frame looks at itself (Intersection Observer v2: `isVisible` is
// true only while nothing lies over it and no effect of the page changes how it draws, overlays that take no pointer
// events and popovers in closed shadow roots among them). Once it was seen whole, the first report that it is not ends
// its clicks at once and closes it, but for a tab that just went to the background, which closes it anyway (INT-11.35)
// and learns so a few ms after that report. A browser without version 2 (Safari, Firefox) leaves `isVisible` out, and
// shows no frame (R3-2, content/host.js).
const SETTLE = 500; // ms: a click aimed at what lay here before the frame came never picks (double click, Toth)
const LATE = 150; // ms: the observer's reports come at least 100 ms apart (its `delay`), and then one drawn picture later
let seen = 0; // since when the frame is seen whole; 0: it is not, and no click counts
function look(entry) {
  if (entry.isVisible ?? entry.isIntersecting) seen ||= performance.now();
  else if (seen) {
    seen = 0;
    setTimeout(() => document.visibilityState === 'visible' && send('frame.close', { doubt: true }), 100);
  }
}
const watch = new IntersectionObserver((entries) => entries.forEach(look), { trackVisibility: true, delay: 100 });
watch.observe($('frame'));

// R2-3, against a window or a page that goes from over the frame between two clicks (DoubleClickjacking, Yibelo
// 2024-25): a click counts only after a gesture in the frame, a move of the pointer inside it or a key press in it,
// since the frame was seen whole and since its window last lost or got the focus or was hidden or shown; and the
// settle starts again then too. A press in the frame focuses its window: that focus is the user's own. A pointer that
// left the frame comes back with no gesture, wherever it comes in.
let calm = 0; // when the frame's window last lost or got the focus, or was hidden or shown
let moved = 0; // when the user last moved the pointer inside the frame or pressed a key in it
let from = null; // where on the screen the pointer was in the frame: a move is a new place
let pressed = false; // a press of the user's in the frame, until the task after it ends
const anew = () => (calm = performance.now());
addEventListener('pointerdown', (event) => {
  if (event.isTrusted) pressed = true;
}, true);
for (const type of ['pointerup', 'pointercancel']) {
  addEventListener(type, (event) => {
    if (event.isTrusted) setTimeout(() => (pressed = false));
  }, true);
}
addEventListener('pointermove', (event) => {
  if (!event.isTrusted) return;
  const at = `${event.screenX},${event.screenY}`;
  if (from !== null && at !== from) moved = performance.now();
  from = at;
}, true);
addEventListener('pointerout', (event) => {
  if (!event.isTrusted || event.relatedTarget) return;
  moved = 0; // it left the frame
  from = null;
}, true);
addEventListener('keydown', (event) => {
  if (event.isTrusted) moved = performance.now();
}, true);
addEventListener('blur', anew);
addEventListener('focus', () => pressed || anew());
document.addEventListener('visibilitychange', anew);

/**
 * Whether a click, or a key press on a button, counts here: trusted, after a gesture of the user in the frame, on a
 * frame the user could see for half a second, and still can when the observer has reported what came over it just
 * before the click. A frame that was never seen whole, though it had a second for it, is hidden from its start: a
 * click on it closes it as INT-11.18's doubt.
 */
export async function counts(event) {
  watch.takeRecords().forEach(look);
  const since = seen && Math.max(seen, calm);
  if (event.isTrusted && !seen && performance.now() - drawn > 2 * SETTLE) send('frame.close', { doubt: true });
  if (!event.isTrusted || !since || moved <= since || performance.now() - since < SETTLE) return false;
  await new Promise((done) => setTimeout(done, LATE));
  return seen && Math.max(seen, calm) === since;
}

/** The point of the frame a click names; a key press on a button gives the button's middle. Asked inside the event. */
export function point(event) {
  if (event.detail > 0) return { x: event.clientX, y: event.clientY };
  const r = event.currentTarget.getBoundingClientRect();
  return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
}

addEventListener('keydown', (event) => {
  if (event.isTrusted && event.key === 'Escape') send('frame.close'); // INT-11.35
});
for (const el of document.querySelectorAll('[data-msg]')) el.textContent = say(el.dataset.msg);
for (const el of document.querySelectorAll('[data-label]')) el.setAttribute('aria-label', say(el.dataset.label));

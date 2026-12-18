"""Tests of the popup and the options page, Chrome build (stories E7-S7d and E7-S7f; INT-11.22 to INT-11.30,
INT-11.40).

Run as test_extension.py says (the same two test programs), then:

    python3 -I extension/test/test_popup.py

PopupWithLarsal opens the real popup (`action.openPopup` from the service worker, through DevTools) in the
pinned test browser, headless, through driver.py, over the test Larsal and larsal-bridge, and reads which frame
it draws, and (E7-S7f) the matches, entry, search and generator frames, Copy, Show, the 256-character search,
the background's heap once the popup closes, and the options page over it. PopupParity draws E7-S7d's three
frames, E7-S7f's four views and the options page from fed demo states (the test package's "fed-*" seams) and
compares each, light and dark, with the same frame of design/option-a/mockup.html rendered in the same
Chrome: every part's colours and font (BUILD-AND-VERIFY.md item 3), its box within 2 pt (item 4), pixel by
pixel (item 5: YIQ threshold 0.1, over 3 % fails), and the controls' names and tab order (item 7). The images and the
table go to $LARSAL_PARITY_DIR when set, else to the run's temporary folder. No window, no network beyond
127.0.0.1, nothing outside /tmp but that folder, no pasteboard: every copy goes to test_extension's copy
recorder (AGENTS.md rules 5, 7, 10, 11).
"""

import base64
import json
import os
import shutil
import signal
import sys
import tempfile
import time
import unittest
import urllib.parse

sys.dont_write_bytecode = True  # no __pycache__ in the tree
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]
import build  # noqa: E402
import driver  # noqa: E402
import test_extension as ext  # noqa: E402
build = driver.engine_build(build)  # E7-S7j (ruling (8)): the engine's build, as test_extension's
# E7-S7j: the engine's build names itself and its minimum in its messages (target.js); the checks name Chrome's.
ENGINE_WORDS = {"Chrome": driver.ENGINE_NAME, "133": build.manifest("chrome").get("browser_specific_settings", {}).get(
    "gecko", {}).get("strict_min_version", "133")}

ROOT = os.path.dirname(os.path.dirname(HERE))
MOCKUP = os.path.join(ROOT, "design", "option-a")
POPUP = "popup/popup.html"
# E7-S7j: the reference frames are Chrome's; the build names the browser it runs in (target.js). In each engine's run,
# a line of the frame that is a message naming the browser is drawn with the engine's name before it is measured.
with open(os.path.join(ROOT, "extension", "_locales", "en", "messages.json")) as words:
    BROWSER_LINES = [m["message"].replace("$BROWSER$", "Chrome") for m in json.load(words).values()
                     if list(m.get("placeholders", {})) == ["browser"]]
ENGINE_FRAME = """(() => {
  const lines = new Set(%s), walk = document.createTreeWalker(document.querySelector('#parity-frame'), NodeFilter.SHOW_TEXT);
  const found = [];
  for (let t = walk.nextNode(); t; t = walk.nextNode())
    if (lines.has(t.data.trim()) || lines.has(t.parentElement.textContent.trim())) found.push(t);
  for (const t of found) t.data = t.data.replace('Chrome', %s);
  return found.length;
})()""" % (json.dumps(BROWSER_LINES), json.dumps(driver.ENGINE_NAME))
# The test package's popup takes its state from window.fed when set, and window.redraw() reads it again.
ext.SEAMS["fed-state"] = ("popup/popup.js", "async function read() {\n",
                          "globalThis.redraw = () => refresh(); // %s\nasync function read() {\n"
                          "  if (globalThis.fed) return { ...globalThis.fed }; // %s\n" % (ext.SEAM, ext.SEAM))
# E7-S7f: with window.fed.replies set, each of the popup's requests gets the reply fed for its route (error 12 when
# none is; a function's promise when the reply is one, R2-4), and window.asked records [route, fields];
# window.fed.page stands for the active tab.
ext.SEAMS["fed-replies"] = ("popup/popup.js", "function send(route, fields = {}) {\n",
                            "function send(route, fields = {}) {\n  if (globalThis.fed?.replies) { // %s\n"
                            "    (globalThis.asked ??= []).push([route, fields]);\n"
                            "    const fed = globalThis.fed.replies[route];\n"
                            "    if (typeof fed === 'function') return fed(fields);\n"
                            "    return Promise.resolve(structuredClone(fed ?? { error: 12 }));\n"
                            "  }\n" % ext.SEAM)
ext.SEAMS["fed-page"] = ("popup/popup.js", "async function active() {\n",
                         "async function active() {\n  if (globalThis.fed?.page !== undefined) return globalThis.fed.page;"
                         " // %s\n" % ext.SEAM)
# The options page the same way: window.fed is its state reply, with `version` and `commands` for the header and
# the Shortcuts rows; window.redraw() reads them again.
ext.SEAMS["fed-options"] = ("options/options.js", "const VERSION = browser.runtime.getManifest().version;\n",
                            "let VERSION = browser.runtime.getManifest().version;\nglobalThis.redraw = () => { VERSION ="
                            " globalThis.fed?.version ?? VERSION; words(); keys(); switches(); return refresh(); }; // %s\n"
                            % ext.SEAM)
ext.SEAMS["fed-options-read"] = ("options/options.js", "async function read() {\n",
                                 "async function read() {\n  if (globalThis.fed) return { ...globalThis.fed }; // %s\n"
                                 % ext.SEAM)
ext.SEAMS["fed-commands"] = ("options/options.js", "  const commands = await browser.commands.getAll().catch(() => []);\n",
                             "  const commands = globalThis.fed?.commands ?? (await browser.commands.getAll().catch(() => [])); "
                             "// %s\n" % ext.SEAM)
FED_SEAMS = ("fed-state", "fed-replies", "fed-page")
OPTIONS_SEAMS = ("fed-options", "fed-options-read", "fed-commands")
# Every [data-msg] text, every [data-label] name and the title against chrome.i18n (INT-11.22).
FROM_MESSAGES = """(() => {
  const wrong = [];
  for (const el of document.querySelectorAll('[data-msg]')) {
    const want = chrome.i18n.getMessage(el.dataset.msg);
    if (!want || el.textContent !== want) wrong.push([el.dataset.msg, el.textContent]);
  }
  for (const el of document.querySelectorAll('[data-label]')) {
    const want = chrome.i18n.getMessage(el.dataset.label);
    if (!want || el.getAttribute('aria-label') !== want) wrong.push([el.dataset.label, el.getAttribute('aria-label')]);
  }
  if (document.title !== chrome.i18n.getMessage('MI11_101_a')) wrong.push(['title', document.title]);
  return wrong;
})()"""
# The visible texts of the shown frame, in order (hidden parts left out).
SHOWN_TEXT = """(() => {
  const frame = document.querySelector('[data-frame]:not([hidden])');
  const out = [];
  const walk = (el) => {
    if (el.hidden) return;
    for (const n of el.childNodes) {
      if (n.nodeType === 3 && n.data.trim()) out.push(n.data.trim());
      else if (n.nodeType === 1) walk(n);
    }
  };
  if (frame) walk(frame);
  return out;
})()"""
# Records the plaintext of every box the background seals (DevTools, in the service worker).
RECORD_BOXES = """(() => {
  globalThis.sealed = [];
  const real = SubtleCrypto.prototype.encrypt;
  crypto.subtle.encrypt = function (algorithm, key, data) {
    try { sealed.push(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(data))); } catch {}
    return real.call(this, algorithm, key, data);
  };
  return 1;
})()"""
# R2-4 (C1-9): the background's state notices ({"notice": "state"}) go nowhere until the test puts the real
# sendMessage back (globalThis.realSend); true once they are held back.
MUTE_NOTICES = """(() => {
  globalThis.realSend = chrome.runtime.sendMessage;
  chrome.runtime.sendMessage = function (message, ...rest) {
    return message?.notice === 'state' ? Promise.resolve() : realSend.call(this, message, ...rest);
  };
  return chrome.runtime.sendMessage !== realSend && browser.runtime === chrome.runtime;
})()"""
# Pixelmatch's colour delta (YIQ, threshold 0.1) over two PNGs; also a diff image (changed pixels red).
COMPARE = """(async () => {
  const load = (src) => new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = reject;
    img.src = src;
  });
  const [a, b] = await Promise.all([load(%(a)s), load(%(b)s)]);
  const w = Math.max(a.width, b.width), h = Math.max(a.height, b.height);
  const pixels = (img) => {
    const c = new OffscreenCanvas(w, h), g = c.getContext('2d');
    g.fillStyle = '#ff00ff';
    g.fillRect(0, 0, w, h);
    g.drawImage(img, 0, 0);
    return g.getImageData(0, 0, w, h).data;
  };
  const p = pixels(a), q = pixels(b);
  const out = new OffscreenCanvas(w, h), g = out.getContext('2d'), d = g.createImageData(w, h);
  const y = (r, g, b) => r * 0.29889531 + g * 0.58662247 + b * 0.11448223;
  const i_ = (r, g, b) => r * 0.59597799 - g * 0.2741761 - b * 0.32180189;
  const q_ = (r, g, b) => r * 0.21147017 - g * 0.52261711 + b * 0.31114694;
  const max = 35215 * 0.1 * 0.1;
  let changed = 0;
  for (let k = 0; k < p.length; k += 4) {
    const [r1, g1, b1] = [p[k], p[k + 1], p[k + 2]], [r2, g2, b2] = [q[k], q[k + 1], q[k + 2]];
    const dy = y(r1, g1, b1) - y(r2, g2, b2), di = i_(r1, g1, b1) - i_(r2, g2, b2), dq = q_(r1, g1, b1) - q_(r2, g2, b2);
    const delta = 0.5053 * dy * dy + 0.299 * di * di + 0.1957 * dq * dq;
    const grey = 255 + (y(r1, g1, b1) - 255) * 0.1;
    if (delta > max) {
      changed++;
      d.data.set([255, 0, 0, 255], k);
    } else {
      d.data.set([grey, grey, grey, 255], k);
    }
  }
  g.putImageData(d, 0, 0);
  const blob = await out.convertToBlob({ type: 'image/png' });
  const bytes = new Uint8Array(await blob.arrayBuffer());
  let bin = '';
  for (let k = 0; k < bytes.length; k += 32768) bin += String.fromCharCode(...bytes.subarray(k, k + 32768));
  return { a: [a.width, a.height], b: [b.width, b.height], changed, total: w * h, diff: btoa(bin) };
})()"""
# BUILD-AND-VERIFY.md items 3 and 4: every part the frame draws, with its colours and its box relative to the
# panel. Each text run (its own box, so wrappers do not matter) with its colour and font; each button (.btn)
# with its fill, corners and each edge; each icon by its glyph, with its colour and font; each other painted box
# (a fill or a visible edge: tiles, the checks' box and its rules, the word chips) in order, with its fill,
# corners, shadow and each edge. Texts and buttons are keyed by their words, so the two pages match word for word
# (R4-3: without the isolates the popup puts around a vault name or a title in a message: format characters only).
SPEC = """((root, panel, origin) => {
  const o = origin.getBoundingClientRect();
  const box = (r) => [r.x - o.x, r.y - o.y, r.width, r.height].map((v) => Math.round(v * 10) / 10);
  const clear = (c) => c === 'transparent' || /^rgba\\(.*,\\s*0\\)$/.test(c);
  const font = (s) => s.fontFamily.split(',')[0].replace(/['"]/g, '').trim();
  const edges = (s) => ['Top', 'Right', 'Bottom', 'Left'].map((side) => parseFloat(s['border' + side + 'Width'])
    ? s['border' + side + 'Width'] + ' ' + s['border' + side + 'Style'] + ' ' + s['border' + side + 'Color'] : '');
  const out = { panel: { style: [getComputedStyle(panel).backgroundColor] } }, seen = {};
  const words = (t) => t.replace(/[\\u2068\\u2069]/g, '').trim();
  const put = (key, rect, style) => {
    seen[key] = (seen[key] || 0) + 1;
    out[seen[key] > 1 ? key + ' #' + seen[key] : key] = { box: box(rect), style };
  };
  for (const e of root.querySelectorAll('*')) {
    if (!e.getClientRects().length) continue;
    const s = getComputedStyle(e);
    for (const n of e.childNodes) {
      if (n.nodeType !== 3 || !n.data.trim()) continue;
      const r = document.createRange();
      r.setStart(n, n.data.search(/\\S/));
      r.setEnd(n, n.data.trimEnd().length);
      put('text ' + words(n.data), r.getBoundingClientRect(), [s.color, font(s), s.fontSize, s.fontWeight]);
    }
    const glyph = getComputedStyle(e, '::before').content;
    const painted = !clear(s.backgroundColor) || edges(s).some((x, i) => x && !clear(x.split(' ').slice(2).join(' ')));
    if (e.classList.contains('btn')) {
      put('btn ' + words(e.textContent), e.getBoundingClientRect(), [s.backgroundColor, s.borderRadius, ...edges(s)]);
    } else if (glyph && glyph !== 'none' && glyph !== 'normal') {
      put('icon ' + glyph, e.getBoundingClientRect(), [s.color, font(s), s.fontSize]);
    } else if (painted) {
      put('box', e.getBoundingClientRect(), [s.backgroundColor, s.borderRadius, s.boxShadow, ...edges(s)]);
    }
  }
  return out;
})(%s)"""
GEOMETRY = 2  # BUILD-AND-VERIFY.md item 4: within 2 pt in position and size (1 px = 1 pt at scale 1)
# BUILD-AND-VERIFY.md item 7: the frame's controls in tab order (no positive tabindex: document order), each with
# its accessible name and the message it comes from, and where it is.
CONTROLS = """(() => {
  const root = document.querySelector('[data-frame]:not([hidden])');
  return [...root.querySelectorAll('*')].filter((e) => e.getClientRects().length && e.tabIndex >= 0 && !e.disabled)
    .map((e) => {
      const id = e.dataset.msg || e.querySelector('[data-msg]')?.dataset.msg || null;
      const r = e.getBoundingClientRect();
      return { name: e.getAttribute('aria-label') || e.textContent.trim(), message: id && chrome.i18n.getMessage(id),
               tabindex: e.tabIndex, at: [Math.round(r.top), Math.round(r.left)] };
    });
})()"""
# Records what the popup asks for after this point, and stubs each way out, so nothing opens (D-INT11-1).
WATCH = """(() => {
  window.asked = [];
  const watch = (owner, name, label) => {
    const stub = (...args) => { asked.push([label, ...args]); return Promise.resolve({}); };
    owner[name] = stub;
    return owner[name] === stub;
  };
  return [watch(chrome.tabs, 'create', 'tabs.create'), watch(chrome.tabs, 'update', 'tabs.update'),
          watch(chrome.windows, 'create', 'windows.create'), watch(chrome.runtime, 'sendMessage', 'sendMessage'),
          watch(chrome.runtime, 'connect', 'connect'), watch(window, 'open', 'window.open')].every(Boolean) ? 1 : 0;
})()"""
# Demo states for the three locked frames (design/option-a/mockup.js, EXT.offline, EXT.pairing, EXT.locked).
VAULT = {"name": "Personal", "state": "unlocked", "shown": True}
FED = {
    "extension-popup-app-not-reachable": ("Popup · Larsal not reachable", {"reach": 44, "last": "1.0"}),
    "extension-popup-first-connection": ("Popup · first connection", {
        "reach": "ok", "status": {"vaults": [VAULT]}, "check": {"error": 8},
        "words": ["harbor", "quill", "ember", "forty-two"], "connecting": True}),
    "extension-popup-vault-locked": ("Popup · vault locked", {
        "reach": "ok", "check": {"error": 8}, "status": {"vaults": [
            dict(VAULT, state="locked"), {"name": "Work", "state": "locked"}, {"name": "Family", "state": "unlocked"}]}}),
}
# In the open popup: the frames it draws from now on, the notices it gets, and a mark that a reload would lose.
WATCH_FRAMES = """(() => {
  window.marker = 'same document';
  window.shownLog = [];
  window.notices = 0;
  new MutationObserver(() => shownLog.push(document.body.dataset.shown))
    .observe(document.body, { attributes: true, attributeFilter: ['data-shown'] });
  chrome.runtime.onMessage.addListener((m) => { if (m && m.notice === 'state') notices++; });
  return 1;
})()"""
# From the service worker: a content script in the site's tab sends the popup a state notice (another sender).
NOTICE_FROM_A_PAGE = """(async () => {
  const [tab] = await chrome.tabs.query({ url: 'https://site-a.test/*' });
  const [got] = await chrome.scripting.executeScript({ target: { tabId: tab.id },
    func: () => chrome.runtime.sendMessage({ notice: 'state' }).then(() => 'sent', (e) => 'sent: ' + e.message) });
  return got.result;
})()"""
NOTICE_FROM_THE_BACKGROUND = "chrome.runtime.sendMessage({ notice: 'state' }).then(() => 'sent', () => 'sent')"

# E7-S7f's frames. Brand marks: Larsal's summaries carry no icon (INT-02.20), so the popup draws Option A's own
# letter tile where the mockup draws a brand's mark (mockup.js logo()): each logo is compared by its box only
# (item 4), its inside is left out of item 3, and its box is masked in item 5's pixel count. SPEC_READY is SPEC
# with that one rule.
SPEC_READY = SPEC.replace(
    "    if (!e.getClientRects().length) continue;\n",
    "    if (!e.getClientRects().length) continue;\n"
    "    if (e.closest('.logo')) { if (e.classList.contains('logo')) put('logo', e.getBoundingClientRect(), ['logo']);"
    " continue; }\n")
assert SPEC_READY != SPEC
COMPARE_MASKED = COMPARE.replace(
    "    g.drawImage(img, 0, 0);\n",
    "    g.drawImage(img, 0, 0);\n    for (const [x, y, mw, mh] of %(masks)s) g.fillRect(x * %(scale)s, y * %(scale)s,"
    " mw * %(scale)s, mh * %(scale)s);\n")
assert COMPARE_MASKED != COMPARE
# Item 7 for both pages: each control (in tab order: document order, no positive tabindex) with its accessible
# name (aria-label, else its label's text, else its text), the message it comes from (data-label or data-msg, on
# it or inside it), and where it is. `data`: a control whose name is Larsal's data (a row's title, INT-11.27) or
# the chips' sample characters (INT-11.30), with no message.
CONTROLS_IN = """((root) => [...root.querySelectorAll('*')]
  .filter((e) => e.getClientRects().length && e.tabIndex >= 0 && !e.disabled && !e.closest('[hidden]'))
  .map((e) => {
    const id = e.dataset.label || e.dataset.msg || e.labels?.[0]?.dataset.msg || e.querySelector('[data-msg]')?.dataset.msg
      || null;
    const r = e.getBoundingClientRect();
    return { name: e.getAttribute('aria-label') || (e.labels?.length ? e.labels[0].textContent.trim() : '')
                   || e.textContent.replace(/\\s+/g, ' ').trim(),
             message: id && chrome.i18n.getMessage(id), tabindex: e.tabIndex, id: e.id,
             box: [r.top, r.left, r.bottom].map(Math.round), data: Boolean(e.closest('.who, .sets')),
             row: e.classList.contains('who') };
  }))(%s)"""
# What the mockup's frame shows that the popup is fed: the code, the generated value, the header's line and
# each row's title and user name.
MOCKUP_DATA = """((x) => ({
  code: (x.querySelector('.code, .big') || {}).textContent || fmtCode(code('github', step())),
  generated: (x.querySelector('.gen .out .pw') || {}).textContent || null,
  sub: (x.querySelector('.xh small') || {}).textContent || null,
  rows: [...x.querySelectorAll('.xr')].filter((r) => r.querySelector('b'))
    .map((r) => [r.querySelector('b').textContent, (r.querySelector('small') || {}).textContent || ''])
}))(document.querySelector('#parity-frame .xp'))"""
# Each brand mark's (logo's) box, relative to the panel: masked in item 5.
LOGOS = """((x) => [...x.querySelectorAll('.logo')].filter((l) => l.getClientRects().length).map((l) => {
  const a = l.getBoundingClientRect(), o = x.getBoundingClientRect();
  return [a.x - o.x, a.y - o.y, a.width, a.height]; }))(%s)"""
# The level of each heading a page shows, in document order (the lead's design check of 2026-12-08: no level skipped).
HEADINGS = ("[...document.querySelectorAll('h1, h2, h3, h4, h5, h6')].filter((h) => h.getClientRects().length)"
            ".map((h) => Number(h.tagName[1]))")
# R2-5: each frame's and the options page's heading levels: the title h1 (E7-S7d's frames and the entry: the frame's
# title; matches, search and generator: the header's vault name), each section h2 (For ‹host›, a code, Recently used;
# All entries; the generator's title; the options page's four groups).
LEVELS = {"extension-popup-app-not-reachable": [1], "extension-popup-first-connection": [1],
          "extension-popup-vault-locked": [1], "extension-popup-matches-for-this-site": [1, 2, 2, 2],
          "extension-popup-entry": [1], "extension-popup-search-everything": [1, 2], "extension-popup-generator": [1, 2],
          "extension-extension-options": [1, 2, 2, 2, 2]}
# The names of the dialogs in a page (role=dialog), in order.
DIALOGS = "[...document.querySelectorAll(%s)].map((e) => e.getAttribute('aria-label'))"
T0 = 1_800_000_010_000  # ms: a whole second 10 s into a 30-second period, so a code has 20 s left
VAULT_ID = "cGVyc29uYWwtdmF1bHQtaWQ"
READY = {"reach": "ok", "app": "1.0", "status": {"vaults": [VAULT]},
         "check": {"vaults": [{"id": VAULT_ID, "name": "Personal", "connection": "Chrome on MacBook"}]}}


def summary(n, title, username, code=False, passkey=False, access="allowed"):
    return {"vault": VAULT_ID, "id": "%032x" % n, "title": title, "username": username, "group": "Personal",
            "group_id": "%032x" % 99, "code": code, "passkey": passkey, "skip_submit": False, "access": access}


# The demo entries of mockup.js's popup frames (GitHub, the work bot, Google); the search results and the codes
# are read from the mockup page itself.
GITHUB = summary(1, "GitHub", "alex-dev", code=True, passkey=True)
BOT = summary(2, "GitHub (work bot)", "morgan-labs-ci")
GOOGLE = summary(3, "Google", "alex.morgan@gmail.com", code=True)
# R4-1: every node the entry frame fills with the entry's data (drawEntry), by id.
ENTRY_FIELDS = ("entry-logo", "entry-title", "entry-host", "username", "password", "otp-code", "otp-secs", "passkey-text")
FRAMES = {  # frame: (the mockup's title, the popup's view)
    "extension-popup-matches-for-this-site": ("Popup · matches for this site", "matches"),
    "extension-popup-entry": ("Popup · entry", "entry"),
    "extension-popup-search-everything": ("Popup · search everything", "search"),
    "extension-popup-generator": ("Popup · generator", "generator"),
}
# C2R4-3 (a): every store of the extension's origin, as text (a key that cannot be exported is an empty object).
STORES = """(async () => {
  const out = [await chrome.storage.local.get(null), await chrome.storage.session.get(null)];
  for (const { name } of await indexedDB.databases()) {
    const db = await new Promise((r, f) => { const q = indexedDB.open(name); q.onsuccess = () => r(q.result); q.onerror = f; });
    for (const store of db.objectStoreNames) {
      const all = (get) => new Promise((r, f) => { const q = db.transaction(store).objectStore(store)[get](); q.onsuccess = () => r(q.result); q.onerror = f; });
      out.push(name, store, await all('getAllKeys'), await all('getAll'));
    }
    db.close();
  }
  for (const key of await caches.keys()) for (const r of await (await caches.open(key)).matchAll()) out.push(key, r.url, await r.text());
  if (globalThis.localStorage) out.push({ ...localStorage }, { ...sessionStorage }, document.cookie);
  return JSON.stringify(out);
})()"""
# INT-11.15's copy in a test: a trusted click is the driver's own mouse events (Input.dispatchMouseEvent); the
# copy recorder (test_extension's seam "copy-recorder") keeps each write instead of the system pasteboard.
CENTER = """(() => { const r = document.querySelector(%s).getBoundingClientRect();
  return [r.x + r.width / 2, r.y + r.height / 2]; })()"""


def trusted_click(page, selector):
    """A click the browser makes as the user's own (isTrusted, with user activation): mouse events at the centre
    of `selector`'s element, through DevTools."""
    x, y = page.eval(CENTER % json.dumps(selector))
    for kind in ("mousePressed", "mouseReleased"):
        page.mouse(kind, x, y)


def heap_text(worker):
    """The service worker's heap after a full garbage collection, as DevTools' snapshot text (every live string)."""
    text = worker.chrome.heap_text(worker)
    if '"strings"' not in text:
        raise AssertionError("no heap snapshot came back")
    return text


def in_reading_order(controls):
    """Item 7's tab order for frames with rows: each control comes after the one before it, top to bottom, and
    left to right within a line (boxes that share any height); `box` is [top, left, bottom]."""
    for a, b in zip(controls, controls[1:]):
        (at, al, ab), (bt, bl, bb) = a["box"], b["box"]
        if bb <= at or (bt < ab and at < bb and bl < al):
            return False
    return True


# The options frame's demo state (mockup.js EXT.options): Larsal 1.0, "Chrome on MacBook", Personal open, Work and
# Family locked; the three shortcuts as commands.getAll() would report them. R2-1 (C1-1, INT-01.42): the extension's
# own version is not Larsal's, so a page that put the extension's version in MI11-86 fails; it is 0.1, the mockup's
# 1.0 in another order, so its header line (MI11-85) keeps the mockup's glyphs and box (options_header).
OPTIONS_FED = {
    "reach": "ok", "app": "1.0", "version": "0.1",
    "status": {"vaults": [VAULT, {"name": "Work", "state": "locked"}, {"name": "Family", "state": "locked"}]},
    "check": {"vaults": [{"id": VAULT_ID, "name": "Personal", "connection": "Chrome on MacBook"}]},
    "commands": [{"name": "_execute_action", "shortcut": "⌥⇧A"}, {"name": "fill-best-match", "shortcut": "⌥⇧F"},
                 {"name": "generate-password", "shortcut": "⌥⇧G"}]}
OPTIONS = "options/options.html"
EXTENSION_VERSION = "0.0.9"  # R2-1: PopupWithLarsal's test copy says this; the test Larsal says 0.1.0


def options_header(theirs, say):
    """R2-1: the mockup's options frame's parts with the header line (MI11-85) the page draws for OPTIONS_FED's
    extension version in place of the mockup's 1.0 (items 3 and 4 match parts by their words); `say(name, *subs)`
    is the page's i18n. Larsal's version, the one MI11-86 shows, stays the mockup's 1.0."""
    old, new = ("text " + say("MI11_85", v) for v in ("1.0", OPTIONS_FED["version"]))
    if old not in theirs:
        raise AssertionError("the mockup's options frame has no %r" % old)
    return {new if k == old else k: v for k, v in theirs.items()}


def vaults_fed(vaults):
    """OPTIONS_FED with the vaults [(name, state)] in its state reply, the first one shown and checked (MI11-89)."""
    status = {"vaults": [dict({"name": n, "state": s}, **({"shown": True} if not i else {}))
                         for i, (n, s) in enumerate(vaults)]}
    check = {"vaults": [dict(OPTIONS_FED["check"]["vaults"][0], name=vaults[0][0])]}
    return dict(OPTIONS_FED, status=status, check=check)


# R4-3: a vault name or a title as a message shows it: isolated in U+2068 and U+2069 (state.js isolated()); BARE takes
# the isolates out again, for the mockup's plain words.
ISO = "\u2068{}\u2069".format
BARE = lambda s: s.replace("\u2068", "").replace("\u2069", "")  # noqa: E731

# R3-4 (C1R2-4): vault names holding String.replace's patterns, and the Vaults line that shows each one exactly.
DOLLARS = ([("Pay$& · $'Vault", "unlocked"), ("$1", "locked"), ("$$", "locked"), ("$`", "locked")],
           ISO("Pay$& · $'Vault") + " unlocked · " + ", ".join(map(ISO, ("$1", "$$"))) + ", and " + ISO("$`") + " locked")
# R4-3 (C1R3-1, C2R3-3, P-9): a name holding U+202E (an override), one holding a stray U+2069 (it would close the
# wrapper early) and one holding an unmatched U+2067 (an isolate that would run to the end of its line), each with
# the copy its messages show; and right-to-left names, which the isolates keep in their list's order.
BIDI = (("\u202eevil", "evil"), ("x\u2069\u202eevil", "xevil"), ("x\u2067evil", "xevil"))
RTL = ("\u05d0\u05d1\u05d2", "\u05d3\u05d4\u05d5", "\u05d6\u05d7\u05d8")
STAND_IN = "\ue000"  # a private-use character no message holds: it stands for a name in a message
# R4-3: whether an element's line reads in order: its units in logical order, and as they show (left to right, line
# by line). A unit is each letter, digit or sign, or each run of right-to-left letters (it reads right to left
# inside); spaces and format characters are left out. A line that reads in order shows its units as they come.
ORDER = """((el) => {
  const units = [];
  const rtl = /[\\u0590-\\u08ff\\ufb1d-\\ufdff\\ufe70-\\ufefc]/;
  const skip = /^[\\s\\u200e\\u200f\\u061c\\u202a-\\u202e\\u2066-\\u2069]+$/;
  const walk = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
  for (let n = walk.nextNode(); n; n = walk.nextNode()) {
    for (let i = 0, j; i < n.data.length; i = j) {
      j = i + 1;
      if (rtl.test(n.data[i])) while (j < n.data.length && rtl.test(n.data[j])) j++;
      const text = n.data.slice(i, j);
      if (skip.test(text)) continue;
      const r = document.createRange();
      r.setStart(n, i);
      r.setEnd(n, j);
      const b = r.getBoundingClientRect();
      if (b.width) units.push({ text, top: b.top, left: b.left });
    }
  }
  const lines = [];
  for (const u of units) if (!lines.some((t) => Math.abs(t - u.top) < 4)) lines.push(u.top);
  lines.sort((a, b) => a - b);
  const line = (u) => lines.findIndex((t) => Math.abs(t - u.top) < 4);
  const shown = [...units].sort((a, b) => line(a) - line(b) || a.left - b.left);
  return [units.map((u) => u.text).join(' '), shown.map((u) => u.text).join(' ')];
})(%s)"""
# R4-3, R4-5: the options page's Disconnect with Larsal's reply %s (options.disconnect answered so; any other request
# goes on as before), then its words: #disconnect-failed's text, '' while it is hidden.
DISCONNECT = """(async () => {
  const was = browser.runtime.sendMessage;
  browser.runtime.sendMessage = (m, ...rest) => (m && m.route === 'options.disconnect' ? Promise.resolve(%s)
    : was.call(browser.runtime, m, ...rest));
  document.getElementById('disconnect').click();
  await new Promise((r) => setTimeout(r, 100));
  browser.runtime.sendMessage = was;
  const el = document.getElementById('disconnect-failed');
  return el.hidden ? '' : el.textContent;
})()"""
# R4-5: Disconnect's cases: [the options page's fed state, Larsal's answer, the words (message, the vault's name in it)
# or None for none].
DISCONNECTS = [(vaults_fed([("Personal", "unlocked"), ("Work", "locked")]), {"error": 1}, ("MI11_104", ISO("Personal"))),
               (dict(OPTIONS_FED, status={"vaults": []}, check={"vaults": []}), {"error": 1}, ("MI11_64", "")),
               (OPTIONS_FED, {"error": 6}, ("MI11_65", "")), (OPTIONS_FED, {"error": 12}, ("MI11_71", "")),
               (OPTIONS_FED, {"type": "disconnect"}, None), (OPTIONS_FED, {"error": 8}, None), (OPTIONS_FED, {"error": 4}, None)]
# R4-7: what a long name does in the shown frame: the page's sideways scroll [scrollWidth, clientWidth]; whether the
# first `n` characters of element `el`'s text lie inside the panel's width; and where element `title`'s text shows
# its end (its box, cut by each element around it that clips it) against element `button`'s left edge.
LONG = """((el, n, title, button) => {
  const panel = document.querySelector('.xp').getBoundingClientRect();
  const out = { scroll: [document.scrollingElement.scrollWidth, document.scrollingElement.clientWidth] };
  if (el) {
    const r = document.createRange();
    r.setStart(el.firstChild, 0);
    r.setEnd(el.firstChild, n);
    const b = r.getBoundingClientRect();
    out.inside = [r.toString(), b.left >= panel.left - 0.5 && b.right <= panel.right + 0.5];
  }
  if (title) {
    const r = document.createRange();
    r.selectNodeContents(title);
    let right = r.getBoundingClientRect().right;
    for (let a = title; a; a = a.parentElement) {
      if (getComputedStyle(a).overflowX !== 'visible') right = Math.min(right, a.getBoundingClientRect().right);
    }
    out.ends = [Math.round(right), Math.round(button.getBoundingClientRect().left)];
  }
  return out;
})(%s)"""


# (b) Larsal's data that looks like markup: each must show as its own text, never become an element or run.
MARKUP = {"title": "<img src=x id=injected-title onerror=\"window.ran=1\">",
          "username": "<script id=injected-user>window.ran=1</script>",
          "host": "\"q\" 'r' <b id=injected-host>&amp;",
          "vault": "<i id=injected-vault>V</i>",
          "value": "<b id=injected-value>\"1'</b>",
          "code": "<u id=injected-code>",
          "connection": "\"<em id=injected-connection>\"",
          "version": "<s id=injected-version>",
          "extension": "<s id=injected-extension>"}
INJECTED = "[...document.querySelectorAll('[id^=injected]')].length + (window.ran ? 100 : 0)"


RUN = {}


def setUpModule():
    RUN["start"] = time.time()


def tearDownModule():
    # LD-276: no keychain write by a PID of the run; no late crash report, menu bar item or location registration.
    driver.check_run_end(RUN["start"])


def open_popup(chrome, extension_id, shown=None, timeout=10):
    """Opens the toolbar popup as a click would (action.openPopup, from the service worker) and attaches to
    it; with `shown`, waits until it draws that frame."""
    url = "chrome-extension://%s/%s" % (extension_id, POPUP)
    worker = chrome.worker(extension_id)
    # A worker that answers may not have its extension API yet (seen once: "chrome is not defined").
    ext.wait_for(lambda: worker.eval("typeof chrome") == "object", timeout)
    got = worker.eval("chrome.action.openPopup().then(() => 'opened', (e) => String(e))")
    if got != "opened":
        raise AssertionError("action.openPopup: %s" % got)
    target = ext.wait_for(lambda: chrome.target_url(url), timeout)
    if not target:
        raise AssertionError("no popup target")
    popup = chrome.attach(target)
    popup.send("Page.enable")
    if shown:
        wait_shown(popup, shown, timeout)
    return popup


def wait_shown(popup, frame, timeout=10):
    got = ext.wait_for(lambda: popup.eval("document.body.dataset.shown || ''") == frame, timeout)
    if not got:
        raise AssertionError("the popup shows %r, not %r" % (popup.eval("document.body.dataset.shown || ''"), frame))


def popup_gone(chrome, extension_id):
    url = "chrome-extension://%s/%s" % (extension_id, POPUP)
    return chrome.target_url(url) is None


def message(page, name, *subs):
    subs = [ENGINE_WORDS.get(s, s) for s in subs]  # E7-S7j: in Firefox, Firefox and 140.0
    return page.eval("chrome.i18n.getMessage(%s, %s)" % (json.dumps(name), json.dumps(list(subs))))


def read_lines(page, *selectors):
    """R4-3: each element's [text, units in logical order, units as they show] (ORDER)."""
    return [[page.eval("document.querySelector(%s).textContent" % json.dumps(s))]
            + page.eval(ORDER % ("document.querySelector(%s)" % json.dumps(s))) for s in selectors]


class PopupWithLarsal(unittest.TestCase):
    """One headless Chrome with the development package; the popup over the test Larsal, in steps."""

    @classmethod
    def setUpClass(cls):
        for program in (ext.BRIDGE, ext.LARSAL):
            if not os.access(program, os.X_OK):
                raise AssertionError("missing %s: build it first (see test_extension.py)" % program)
        cls.folder = driver.run_root("larsal-popup-")  # round 4 (C1R3-06): a run root of this driver process
        cls.home = driver.check_test_home(os.path.join(cls.folder, "home"))
        cls.instance = os.path.join(cls.folder, "i")
        os.makedirs(cls.home)
        os.makedirs(cls.instance, 0o700)
        cls.pkg = ext.test_package(cls.folder, "short-wait", test_page=False)  # E7-S7f: the real options page
        # R2-1 (C1-1): this test copy says it is the extension's version EXTENSION_VERSION, not Larsal's (the test
        # Larsal's hello says its crate's 0.1.0, as build.py's manifest does), so test_17 sees which of the two
        # the options page shows in MI11-86 (INT-01.42).
        with open(os.path.join(cls.pkg, "manifest.json")) as f:
            manifest = json.load(f)
        with open(os.path.join(cls.pkg, "manifest.json"), "w") as f:
            json.dump(dict(manifest, version=EXTENSION_VERSION), f)
        cls.bridge_pids = os.path.join(cls.folder, "bridge-pids")
        cls.quick_pids = os.path.join(cls.folder, "quick-pids")
        cls.proxy_pids = os.path.join(cls.folder, "proxy-pids")  # test_extension.PROXY, and the larsal-bridge it starts
        cls.proxied_pids = os.path.join(cls.folder, "proxied-pids")
        cls.plan_file = os.path.join(cls.folder, "proxy-plan")
        cls.proxy_log_file = os.path.join(cls.folder, "proxy-log")
        cls.relay = ext.write_script(cls.home, "relay.sh", 'echo $$ >> "%s"\nLARSAL_TEST_INSTANCE_DIR="%s" exec "%s" "$@"\n'
                                     % (cls.bridge_pids, cls.instance, ext.BRIDGE))
        cls.quick = ext.write_script(cls.home, "quick.sh", 'echo $$ >> "%s"\nexit 0\n' % cls.quick_pids)
        cls.larsal = cls.popup = None
        cls.sites = driver.TestSites(cls.folder)
        cls.site = cls.sites.url("site-a.test", "/")
        cls.chrome = None
        try:
            cls.chrome = driver.Chrome(sites=cls.sites, home=cls.home)
            ext.setup_host(cls.home, cls.quick)  # first no Larsal at all: a host that exits at once
            cls.id = cls.chrome.load_extension(cls.pkg)
            cls.chrome.open(cls.site)  # a tab, as when the user clicks the toolbar icon on a page
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        problems = []
        if cls.larsal:
            cls.larsal.stop()
        for pid in cls.host_pids() + ext.pid_log(cls.quick_pids):
            driver.RUN_PIDS.add(pid)  # for the after-run keychain check (LD-276)
        if cls.chrome:
            try:
                cls.chrome.close()  # fails on a guard hit, a focus change or a changed owner file
            except driver.DriverError as e:
                problems.append(str(e))
        cls.sites.close()
        shutil.rmtree(cls.folder, ignore_errors=True)
        if problems:
            raise AssertionError("; ".join(problems))

    def tearDown(self):
        outside = ext.outside_loopback(self.chrome.pids() + self.host_pids())
        if outside:
            self.chrome._kill()  # Chrome's PID, the one the driver started
            self.fail("STOP: a process of the run reached beyond loopback: %s" % outside)

    @classmethod
    def host_pids(cls):
        return (ext.pid_log(cls.bridge_pids) + ext.pid_log(cls.proxy_pids) + ext.pid_log(cls.proxied_pids))

    def start_larsal(self, enabled=True):
        with open(os.path.join(self.instance, "settings.json"), "w") as f:
            json.dump({"browser.enabled": enabled}, f)  # S-BRW-01 in the test settings file
        type(self).larsal = ext.Larsal(self.instance, self.site, self.home)
        return self.larsal

    def stop_larsal(self):
        self.larsal.stop()
        type(self).larsal = None

    def show(self, frame=None):
        type(self).popup = open_popup(self.chrome, self.id, frame)
        return self.popup

    def marks(self):
        return self.popup.eval("[0, 1, 2].map((i) => document.getElementById('mark-' + i).dataset.mark)")

    def click(self, element):
        self.popup.eval("document.getElementById(%s).click(); 1" % json.dumps(element), gesture=True)

    def test_01_with_no_host_the_popup_shows_not_reachable_with_the_first_check_failed(self):
        # INT-11.23, INT-11.24: no host (it exits at once) → not reachable, marks failed, unknown, unknown;
        # no hello was ever answered, so the first hint is MI11-04 b.
        self.assertEqual(self.id, build.DEV_ID)
        popup = self.show("not-reachable")
        self.assertEqual(self.marks(), ["failed", "unknown", "unknown"])
        self.assertEqual(popup.eval("document.getElementById('hint-0').textContent"),
                         message(popup, "MI11_04_b", "Chrome"))
        self.assertEqual(popup.eval(SHOWN_TEXT), [
            message(popup, "MI11_01"), message(popup, "MI11_02"), message(popup, "MI11_03"),
            message(popup, "MI11_04_b", "Chrome"), message(popup, "MI11_05"), message(popup, "MI11_06"),
            message(popup, "MI11_07", "Chrome"), message(popup, "MI11_08"), message(popup, "MI11_09"),
            message(popup, "MI11_10")])
        self.assertEqual(popup.eval(FROM_MESSAGES), [])

    def test_02_with_larsal_not_running_the_marks_change_on_try_again(self):
        # INT-11.24: Try Again (MI11-09) says hello now: larsal-bridge answers 44 → done, failed, unknown;
        # then Larsal with Browser Integration off answers 45 → done, done, failed.
        ext.setup_host(self.home, self.relay)
        self.popup.eval("window.marker = 'same document'; 1")
        self.click("try")
        self.assertTrue(ext.wait_for(lambda: self.marks() == ["done", "failed", "unknown"], 10), self.marks())
        self.start_larsal(enabled=False)
        self.click("try")
        self.assertTrue(ext.wait_for(lambda: self.marks() == ["done", "done", "failed"], 10), self.marks())
        self.assertEqual(self.popup.eval("window.marker"), "same document")
        self.stop_larsal()

    def test_03_once_larsal_starts_the_open_popup_changes_frame_without_a_reload(self):
        # INT-11.8, INT-11.24 last line: the open popup holds its "page" port, the background says hello each
        # second while Larsal answers 44, and the popup changes frame once Larsal is reached: the first
        # connection (check gives 8). The same document: no reload.
        self.click("try")
        self.assertTrue(ext.wait_for(lambda: self.marks() == ["done", "failed", "unknown"], 10), self.marks())
        larsal = self.start_larsal()
        wait_shown(self.popup, "first-connection", 10)
        self.assertEqual(self.popup.eval("window.marker"), "same document")
        larsal.wait(r"^question \d+ connect ")  # the frame sends `connect` when it shows (INT-11.25)

    def test_04_the_first_connection_shows_larsals_words_until_its_dialog_is_answered(self):
        # INT-11.25, INT-11.39: the popup's four words are the ones Larsal's dialog shows; MI11-13 while it is
        # open; the frame stays until Larsal's dialog (the test seam) is answered, then INT-11.23's next frame.
        question = self.larsal.wait(r"^question (\d+) connect (.+)$")
        words = self.popup.eval("[...document.getElementById('words').children].map((s) => s.textContent)")
        self.assertEqual(words, question.group(2).split()[-4:])  # "Check that the extension shows: w1 w2 w3 w4"
        self.assertEqual(len(words), 4)
        self.assertEqual(self.popup.eval(SHOWN_TEXT), [
            message(self.popup, "MI11_11", "Chrome"), message(self.popup, "MI11_12"), *words,
            message(self.popup, "MI11_13"), message(self.popup, "MI11_14")])
        time.sleep(ext.SHORT_WAIT + 1)  # past the wait: a connect waits for the user (T21)
        self.assertEqual(self.popup.eval("document.body.dataset.shown"), "first-connection")
        self.assertEqual(len([line for line in self.larsal.lines if line.startswith("question ")]), 1)
        self.larsal.say("allow %s Chrome on Test Mac" % question.group(1))
        wait_shown(self.popup, "ready", 10)

    def test_05_the_locked_frame_sends_unlock_and_nothing_else(self):
        # INT-11.26, B8: Larsal's notice makes the popup read again (the vault locked); the button sends
        # `unlock` with no field at all. The test Larsal keeps S-BRW-10 on, so the `unlock` waits for its unlock
        # panel (INT-02.11; since 1fe0781): the frame stays, with no MI11-103, until Larsal says the vault is open,
        # then the frame changes. MI11-103 for error 1 (S-BRW-10 off) is PopupParity's
        # test_unlocks_error_1_shows_mi11_103.
        self.larsal.say("lock")
        wait_shown(self.popup, "locked", 10)
        self.assertEqual(self.popup.eval(SHOWN_TEXT), [
            message(self.popup, "MI11_15", ISO("demo-vault")), message(self.popup, "MI11_16"), message(self.popup, "MI11_19")])
        worker = self.chrome.worker(self.id)
        worker.eval(RECORD_BOXES)
        try:
            mark = self.larsal.mark()
            self.click("unlock")
            self.larsal.wait(r"^request unlock ", mark)
            time.sleep(1)
            self.assertEqual(self.popup.eval("[document.body.dataset.shown, document.getElementById('unlock-refused')"
                                             ".hidden]"), ["locked", True])
            # R2-4 (C1-9): the background's notices are held back from here on, so the frame can change only by
            # the popup's own read again once `unlock` is answered (INT-11.26): check, then status.
            self.assertTrue(worker.eval(MUTE_NOTICES))
            self.larsal.say("unlock")
            self.larsal.wait(r"^reply unlock ok$", mark)
            wait_shown(self.popup, "ready", 10)
            sealed = worker.eval("globalThis.sealed")
        finally:
            worker.eval("delete crypto.subtle.encrypt; if (globalThis.realSend) chrome.runtime.sendMessage = realSend;"
                        " delete globalThis.realSend; 1")
        self.assertEqual(sealed[0], {"type": "unlock", "req": sealed[0]["req"]})  # no field: no password
        self.assertEqual([s["type"] for s in sealed[1:3]], ["check", "status"])  # then INT-11.26's read again
        self.assertNotIn("unlock", [s["type"] for s in sealed[1:]])
        requests = [line.split()[1] for line in self.larsal.since(mark) if line.startswith("request ")]
        self.assertEqual(requests[0], "unlock")
        self.assertEqual(requests.count("unlock"), 1)

    def test_06_cancel_closes_the_popup_and_the_next_one_asks_once_on_a_new_session(self):
        # INT-11.25: a new Larsal (no connection: check gives 8); Cancel closes the popup and ends the session
        # (a new hello replaces it); the next popup sends one new connect, with new words.
        self.popup.eval("window.close(); 1")
        self.assertTrue(ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5))
        self.stop_larsal()
        larsal = self.start_larsal()
        self.show("first-connection")
        first = larsal.wait(r"^question (\d+) connect (.+)$")
        sessions = larsal.mark()
        self.click("cancel")
        self.assertTrue(ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5))
        larsal.wait(r"^reply connect error 6$", sessions)  # the hello replaced the session: Deny (INT-01.20)
        mark = larsal.mark()
        self.show("first-connection")
        second = larsal.wait(r"^question (\d+) connect (.+)$", mark)
        self.assertNotEqual(second.group(2), first.group(2))
        words = self.popup.eval("[...document.getElementById('words').children].map((s) => s.textContent)")
        self.assertEqual(words, second.group(2).split()[-4:])
        time.sleep(1)
        self.assertEqual(len([line for line in larsal.since(mark) if line.startswith("question ")]), 1)
        type(self).question = second  # still open: test_07 answers it

    def test_07_larsals_deny_shows_mi11_61_with_try_again(self):
        # INT-11.25: error 6 → MI11-61 with Try Again in place of a new connect; Try Again asks once more.
        question = self.question
        mark = self.larsal.mark()
        self.larsal.say("deny %s" % question.group(1))
        self.assertTrue(ext.wait_for(lambda: self.popup.eval("!document.getElementById('refused').hidden"), 10))
        self.assertEqual(self.popup.eval(SHOWN_TEXT), [
            message(self.popup, "MI11_11", "Chrome"), message(self.popup, "MI11_12"),
            *question.group(2).split()[-4:], message(self.popup, "MI11_61"), message(self.popup, "MI11_09"),
            message(self.popup, "MI11_14")])
        time.sleep(1)
        self.assertEqual([line for line in self.larsal.since(mark) if line.startswith("question ")], [])
        self.click("again")
        again = self.larsal.wait(r"^question (\d+) connect ", mark)
        self.assertTrue(ext.wait_for(lambda: self.popup.eval("document.getElementById('refused').hidden"), 10))
        self.larsal.say("allow %s Chrome on Test Mac" % again.group(1))
        wait_shown(self.popup, "ready", 10)
        self.assertEqual(self.popup.eval(FROM_MESSAGES), [])

    def requests_since(self, mark):
        return [line.split()[1] for line in self.larsal.since(mark) if line.startswith("request ")]

    def test_08_only_the_backgrounds_notice_makes_the_popup_read_again(self):
        # The popup takes a state notice only from this extension's background (sender.id is the extension's,
        # no tab): one a content script sends changes nothing; the background's makes it read check and status.
        worker = self.chrome.worker(self.id)
        mark = self.larsal.mark()
        self.assertTrue(worker.eval(NOTICE_FROM_A_PAGE).startswith("sent"))
        time.sleep(1.5)
        self.assertEqual(self.requests_since(mark), [])
        self.assertEqual(worker.eval(NOTICE_FROM_THE_BACKGROUND), "sent")
        self.larsal.wait(r"^reply status ok$", mark)
        self.assertEqual(self.requests_since(mark), ["check", "status"])

    def plan(self, *steps):
        with open(self.plan_file + ".new", "w") as f:
            json.dump(list(steps), f)
        os.replace(self.plan_file + ".new", self.plan_file)

    def proxy_log(self):
        try:
            with open(self.proxy_log_file) as f:
                return f.read().splitlines()
        except FileNotFoundError:
            return []

    def test_09_after_a_plain_4_the_open_popup_comes_back_by_itself(self):
        # INT-11.10, INT-11.8: Chrome's host is now test_extension's PROXY (larsal-bridge behind a relay). A plain
        # 4 to the open popup's own check shows not reachable; the background's new hello then reaches Larsal and
        # tells the pages, so the same popup draws the ready frame again with no click: one notice when the state
        # reads found Larsal not reachable, one when they found it again (both ways).
        program = driver.inside(self.home, "proxy.py")
        with open(program, "w") as f:
            f.write(ext.PROXY)
        ext.setup_host(self.home, ext.write_script(
            self.home, "proxy.sh", 'echo $$ >> "%s"\nLARSAL_TEST_INSTANCE_DIR="%s" exec "%s" -B -I %s "$@"\n' % (
                self.proxy_pids, self.instance, sys.executable, " ".join('"%s"' % p for p in (
                    program, self.plan_file, self.proxy_log_file, self.proxied_pids, ext.BRIDGE)))))
        mark = self.larsal.mark()
        os.kill(ext.pid_log(self.bridge_pids)[-1], signal.SIGTERM)  # the port closes; the reconnect reaches PROXY
        self.larsal.wait(r"^reply status ok$", mark)
        self.assertEqual(self.proxy_log(), ["hello pass", "box pass", "box pass"])  # hello, check, status
        wait_shown(self.popup, "ready", 5)
        self.assertEqual(self.popup.eval(WATCH_FRAMES), 1)
        self.plan(4)
        seen = len(self.proxy_log())
        self.assertEqual(self.chrome.worker(self.id).eval(NOTICE_FROM_THE_BACKGROUND), "sent")
        self.assertTrue(ext.wait_for(lambda: "not-reachable" in self.popup.eval("window.shownLog"), 10),
                        self.popup.eval("window.shownLog"))
        wait_shown(self.popup, "ready", 10)
        time.sleep(1.5)
        log = self.popup.eval("window.shownLog")
        self.assertEqual(log[log.index("not-reachable"):][-1], "ready")
        self.assertEqual(self.popup.eval("document.body.dataset.shown"), "ready")
        self.assertEqual(self.popup.eval("window.marker"), "same document")
        self.assertEqual(self.popup.eval("window.notices"), 3)  # the test's, then the background's two
        self.assertEqual(self.proxy_log()[seen:seen + 2], ["box 4", "hello pass"])

    def test_10_a_second_unlock_while_one_waits_sends_nothing(self):
        # INT-11.26, INT-01.44: at most one `unlock` waits, as for `connect`. PROXY holds the unlock's box for
        # 6 seconds, then Larsal's unlock panel keeps it (S-BRW-10 on); eight clicks meanwhile send one unlock,
        # three more while the panel waits send none, and check and status still answer; once Larsal says the
        # vault is open, its one reply reaches every click.
        mark = self.larsal.mark()
        self.larsal.say("lock")
        wait_shown(self.popup, "locked", 10)
        self.larsal.wait(r"^reply status ok$", mark)
        worker = self.chrome.worker(self.id)
        worker.eval(RECORD_BOXES)
        try:
            time.sleep(0.5)
            mark = self.larsal.mark()
            self.plan(["late", 6, "pass"])
            for _ in range(8):
                self.click("unlock")
            time.sleep(1)
            start = time.monotonic()
            got = self.popup.eval("chrome.runtime.sendMessage({ route: 'popup.status' })")
            self.assertLess(time.monotonic() - start, 4)  # not queued behind waiting unlocks
            self.assertEqual((got["reach"], got["status"]["vaults"][0]["state"]), ("ok", "locked"))
            self.assertEqual(self.requests_since(mark), ["check", "status"])  # the unlock is still held
            self.larsal.wait(r"^request unlock ", mark, timeout=15)
            for _ in range(3):
                self.click("unlock")
            time.sleep(1)
            self.larsal.say("unlock")
            self.larsal.wait(r"^reply unlock ok$", mark, timeout=15)
            wait_shown(self.popup, "ready", 10)
            sealed = worker.eval("globalThis.sealed")
        finally:
            worker.eval("delete crypto.subtle.encrypt; 1")
        self.assertEqual([s["type"] for s in sealed].count("unlock"), 1)
        self.assertEqual(self.requests_since(mark).count("unlock"), 1)

    def test_11_f536_an_unlock_the_session_ends_lets_the_next_click_send_one(self):
        # F-536, INT-11.26: an `unlock` that waits (Larsal's unlock panel) when the session ends (the host exits,
        # the port closes) is rejected; the popup reads the state again on a new session (still locked) and the
        # next Unlock sends a new `unlock` at once: the one-at-a-time guard does not keep the ended one.
        mark = self.larsal.mark()
        self.larsal.say("lock")
        wait_shown(self.popup, "locked", 10)
        self.larsal.wait(r"^reply status ok$", mark)
        mark = self.larsal.mark()
        self.click("unlock")
        self.larsal.wait(r"^request unlock ", mark)
        os.kill(ext.pid_log(self.proxy_pids)[-1], signal.SIGTERM)  # the host this test's Chrome started
        self.larsal.wait(r"^reply unlock error \d+$", mark, timeout=15)  # its panel closes with the session
        again = self.larsal.mark()
        self.larsal.wait(r"^reply status ok$", again, timeout=15)  # the popup read the state again
        wait_shown(self.popup, "locked", 10)
        self.assertEqual(self.requests_since(again).count("unlock"), 0)
        self.click("unlock")
        self.larsal.wait(r"^request unlock ", again, timeout=10)
        self.assertEqual(self.requests_since(again).count("unlock"), 1)
        self.larsal.say("unlock")
        self.larsal.wait(r"^reply unlock ok$", again)
        wait_shown(self.popup, "ready", 10)

    def test_12_f537_the_state_reply_has_these_keys_and_no_other(self):
        # F-537, INT-11.10: popup.status (and options.status) replies {reach, app, check, status, connecting,
        # refused} once connected; nothing of the session (no sid, no key) goes to a page.
        for route in ("popup.status", "options.status"):
            got = self.popup.eval("chrome.runtime.sendMessage({ route: %s })" % json.dumps(route))
            self.assertEqual(sorted(got), ["app", "check", "connecting", "reach", "refused", "status"], route)
            self.assertEqual((got["reach"], got["connecting"], got["refused"]), ("ok", False, False))

    def open_entry(self, popup):
        """Opens the demo entry's frame from the matches and answers Larsal's site access prompt (INT-02.18):
        logins.get gives the popup the entry's fields."""
        mark = self.larsal.mark()
        popup.eval("document.querySelector('#found .who').click(); 1")
        asked = self.larsal.wait(r"^question (\d+) access (\d+)$", mark)
        self.larsal.say("grant %s %s" % (asked.group(1), asked.group(2)))
        self.larsal.wait(r"^reply logins\.get ok$", mark)
        self.assertTrue(ext.wait_for(lambda: popup.eval("document.getElementById('username').textContent") == "demo",
                                     10), popup.eval(SHOWN_TEXT))

    def ready_popup(self):
        """A new popup on the site's tab, its matches read."""
        self.popup.eval("window.close(); 1")
        ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)
        popup = self.show("ready")
        self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelectorAll('#found .xr').length") == 1, 10),
                        popup.eval(SHOWN_TEXT))
        return popup

    def test_13_matches_entry_show_and_copy_over_larsal(self):
        # INT-11.27, INT-11.28, INT-11.15 over the test Larsal: the popup is for the active tab; it asks logins.find
        # with the page's URL as url and top_url, and logins.recent; the demo entry matches. Its title opens the
        # entry frame, which asks logins.get for it (Larsal's site access prompt, granted): the user name shows,
        # the password is masked; Show shows the one value and hides it again; a trusted click on Copy password
        # writes it once, inside the click (the copy recorder, never the pasteboard).
        mark = self.larsal.mark()
        popup = self.ready_popup()
        host = urllib.parse.urlsplit(self.site).netloc
        self.assertEqual(popup.eval("[...document.querySelectorAll('#found .who')].map((b) => [b.querySelector('b')"
                                    ".textContent, b.querySelector('small').textContent])"), [["Site A demo", "demo"]])
        self.assertEqual(popup.eval("document.getElementById('sub').textContent"), message(popup, "MI11_21_b", host))
        self.assertIn("request logins.find url=%s top_url=%s " % (self.site, self.site), "\n".join(self.larsal.since(mark)))
        self.assertIn("logins.recent", self.requests_since(mark))
        self.open_entry(popup)
        password = lambda: popup.eval("document.getElementById('password').textContent")  # noqa: E731
        self.assertEqual(password(), "•" * 18)
        self.assertNotIn("demo-site-a-password", popup.eval("document.documentElement.textContent"))  # C2R4-3 (c)
        popup.eval("document.getElementById('show').click(); 1")
        self.assertTrue(ext.wait_for(lambda: password() == "demo-site-a-password", 5))
        self.assertIn("demo-site-a-password", popup.eval("document.documentElement.textContent"))  # the search sees it
        popup.eval("document.getElementById('show').click(); 1")
        self.assertTrue(ext.wait_for(lambda: password() == "•" * 18, 5))
        self.assertNotIn("demo-site-a-password", popup.eval("document.documentElement.textContent"))  # C2R4-3 (c)
        popup.eval("globalThis.copied = []; 1")
        trusted_click(popup, "[data-view=entry] [data-copy=password]")
        popup.eval("document.querySelector('[data-view=entry] [data-copy=password]').click(); 1", gesture=True)
        popup.eval("new Promise((r) => setTimeout(() => { document.querySelector('[data-view=entry] [data-copy=username]')"
                   ".click(); r(1); }, 50))", gesture=True)
        trusted_click(popup, "[data-view=entry] [data-copy=username]")
        time.sleep(0.5)
        self.assertEqual(popup.eval("globalThis.copied"), [
            {"value": "demo-site-a-password", "active": True, "click": True},
            {"value": "demo", "active": True, "click": True}])
        self.assertEqual(popup.eval(FROM_MESSAGES), [])

    def test_14_c_a_300_character_search_sends_256(self):
        # (c), INT-11.29, INT-01.33: the field takes 256 characters (maxlength), and the module sends at most 256
        # whatever the popup asks (lookup.js clip); one logins.search per pause of 300 ms, not one per key.
        popup = self.popup
        worker = self.chrome.worker(self.id)
        worker.eval(RECORD_BOXES)
        searched = lambda: [s["text"] for s in worker.eval("globalThis.sealed") if s["type"] == "logins.search"]  # noqa
        try:
            popup.eval("document.getElementById('back').click(); document.getElementById('text').focus(); 1")
            for key in "Site":
                popup.send("Input.insertText", {"text": key})
            self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelectorAll('#results .xr').length") == 1, 10))
            self.assertEqual(searched(), ["Site"])
            self.assertEqual(popup.eval("[document.getElementById('sub').textContent, document.querySelector("
                                        "'#results .who b').textContent]"), [message(popup, "MI11_41_b", ISO("demo-vault")),
                                                                             "Site A demo"])
            popup.eval("document.getElementById('clear').click(); 1")
            popup.send("Input.insertText", {"text": "a" * 300})
            self.assertEqual(popup.eval("document.getElementById('text').value.length"), 256)
            self.assertTrue(ext.wait_for(lambda: len(searched()) == 2, 10))
            self.assertEqual(searched()[1], "a" * 256)
            got = popup.eval("chrome.runtime.sendMessage({ route: 'popup.search', text: 'b'.repeat(300) })")
            self.assertEqual(searched()[2], "b" * 256)
            self.assertEqual(got.get("entries"), [], got)  # Larsal answered it: 256 is within INT-01.33
            self.assertEqual([len(t) for t in searched()], [4, 256, 256])
        finally:
            worker.eval("delete crypto.subtle.encrypt; 1")
            popup.eval("document.getElementById('clear').click(); 1")

    def test_15_e_once_the_popup_closes_the_background_holds_no_secret(self):
        # (e), INT-11.15: the entry's password went through the background (logins.get) to the popup, which showed
        # it; once the popup closes, a full heap snapshot of the service worker (after a full garbage collection)
        # holds no copy of it. Control: a string the test keeps in the worker is found in such a snapshot, and once
        # dropped is not.
        worker = self.chrome.worker(self.id)
        probe = "probe-%d-%d" % (os.getpid(), int(time.time()))
        worker.eval("globalThis.probe = [%s].join('-'); 1" % ", ".join(json.dumps(p) for p in probe.split("-")))
        self.assertIn(probe, heap_text(worker))
        worker.eval("delete globalThis.probe; 1")
        popup = self.ready_popup()
        self.open_entry(popup)
        popup.eval("document.getElementById('show').click(); 1")
        self.assertTrue(ext.wait_for(lambda: popup.eval("document.getElementById('password').textContent")
                                     == "demo-site-a-password", 5))
        popup.eval("window.close(); 1")
        self.assertTrue(ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5))
        time.sleep(1)
        text = heap_text(worker)
        self.assertNotIn(probe, text)
        self.assertNotIn("demo-site-a-password", text)
        self.show("ready")

    def test_16_the_generator_shows_mi11_71_for_larsals_error_12(self):
        # INT-11.30, INT-11.22: the Generator tab asks password.generate; the test Larsal (larsal-browser at the
        # base) answers error 12, which shows MI11-71 in one line under the header, and no value.
        mark = self.larsal.mark()
        self.popup.eval("document.querySelector('[data-tab=gen]').click(); 1")
        self.larsal.wait(r"^reply password\.generate error 12$", mark)
        self.assertTrue(ext.wait_for(lambda: self.popup.eval("!document.getElementById('failed').hidden"), 5))
        self.assertEqual(self.popup.eval("[document.getElementById('failed').textContent, "
                                         "document.getElementById('generated').textContent]"),
                         [message(self.popup, "MI11_71"), ""])
        self.popup.eval("document.querySelector('[data-tab=entries]').click(); 1")

    def test_17_f_the_options_page_says_connected_to_larsal_and_its_version(self):
        # (f), INT-11.40: the options page reads options.status: "Connected to Larsal ‹version› as “‹name›”"
        # (MI11-86) with Larsal's version from the hello and this connection's name, Connected (MI11-87), the
        # vaults (MI11-89), the header (MI11-84, MI11-85 with the extension's version), every word a message.
        got = self.popup.eval("chrome.runtime.sendMessage({ route: 'options.status' })")
        page = self.chrome.open("chrome-extension://%s/%s" % (self.id, OPTIONS))
        try:
            # R2-1: Larsal's version (test_larsal's crate version, as its hello says) and the extension's (this test
            # copy's manifest) differ here, so the line shows which one it took: Larsal's.
            version = page.eval("chrome.runtime.getManifest().version")
            self.assertEqual((got["app"], version), ("0.1.0", EXTENSION_VERSION))
            status = message(page, "MI11_86", got["app"], "Chrome on Test Mac")
            self.assertTrue(ext.wait_for(lambda: page.eval("document.getElementById('status').textContent") == status,
                                         10), page.eval("document.getElementById('status').textContent"))
            self.assertEqual(page.eval("['title', 'version', 'vaults'].map((id) => document.getElementById(id)"
                                       ".textContent)"), [message(page, "MI11_84", "Chrome"),
                                                          message(page, "MI11_85", version),
                                                          message(page, "MI11_89", ISO("demo-vault"), "").split(" · ")[0]])
            self.assertFalse(page.eval("document.getElementById('connected').hidden"))
            self.assertEqual(page.eval(FROM_MESSAGES.replace("MI11_101_a", "MI11_100_a")), [])
        finally:
            page.close()

    def test_18_c2r4_3_no_store_holds_the_password_the_popup_handled(self):
        # C2R4-3 (a), INT-11.15: after Show and Copy in the entry frame, and once the popup closed, no store of the
        # extension holds the password, the user name or the title: storage.local and storage.session, each IndexedDB
        # store, the caches, localStorage and the cookies, read in an extension page. Control: the same search finds a
        # value the test puts into storage.session.
        if popup_gone(self.chrome, self.id):
            self.show("ready")
        popup = self.ready_popup()
        self.open_entry(popup)
        popup.eval("document.getElementById('show').click(); 1")
        self.assertTrue(ext.wait_for(lambda: popup.eval("document.getElementById('password').textContent")
                                     == "demo-site-a-password", 5))
        trusted_click(popup, "[data-view=entry] [data-copy=password]")
        time.sleep(0.5)
        while_open = self.chrome.worker(self.id).eval(STORES)
        popup.eval("window.close(); 1")
        self.assertTrue(ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5))
        page = self.chrome.open("chrome-extension://%s/%s" % (self.id, OPTIONS))
        try:
            for held in (while_open, page.eval(STORES)):
                self.assertIn("last_app_version", held)  # the search read the stores
                for secret in ("demo-site-a-password", "Site A demo", '"demo"'):
                    self.assertNotIn(secret, held)
            page.eval("chrome.storage.session.set({ probe: 'demo-site-a-password' }).then(() => 1)")
            self.assertIn("demo-site-a-password", page.eval(STORES))
        finally:
            page.eval("chrome.storage.session.remove('probe').then(() => 1)")
            page.close()


class PopupParity(unittest.TestCase):
    """The three frames from demo states, light and dark, against design/option-a/mockup.html (no host)."""

    @classmethod
    def setUpClass(cls):
        cls.folder = driver.run_root("larsal-parity-")  # round 4 (C1R3-06): a run root of this driver process
        cls.addClassCleanup(shutil.rmtree, cls.folder, True)
        cls.out = os.environ.get("LARSAL_PARITY_DIR") or os.path.join(cls.folder, "parity")
        os.makedirs(cls.out, exist_ok=True)
        cls.home = driver.check_test_home(os.path.join(cls.folder, "home"))
        os.makedirs(cls.home)
        pkg = ext.test_package(cls.folder, *FED_SEAMS, *OPTIONS_SEAMS, test_page=False)
        sites = os.path.join(cls.folder, "sites")
        os.makedirs(sites)
        os.symlink(MOCKUP, os.path.join(sites, "site-a.test"))  # the mockup over the demo https server
        cls.sites = driver.TestSites(cls.folder, root=sites)
        cls.addClassCleanup(cls.sites.close)
        cls.chrome = driver.Chrome(sites=cls.sites, home=cls.home)
        cls.addClassCleanup(cls.chrome.close)  # fails on a guard hit, a focus change or a changed owner file
        cls.id = cls.chrome.load_extension(pkg)
        cls.tab = cls.chrome.open("about:blank", 1600, 1000)
        cls.rows = []

    @classmethod
    def tearDownClass(cls):
        rows = ["| Frame | Theme | Popup (px) | Mockup (px) | Changed pixels | % | Parts with equal tokens (item 3) "
                "| Largest box offset, pt (item 4) | Controls in tab order (item 7) | Result |",
                "|---|---|---|---|---|---|---|---|---|---|"]
        rows += ["| %s | %s | %s | %s | %d of %d | %.3f | %s | %s | %s | %s |" % r for r in cls.rows]
        with open(os.path.join(cls.out, "PARITY.md"), "w") as f:
            f.write("# Popup and options parity, E7-S7d and E7-S7f\n\nThe popup and the options page drawn from demo "
                    "states in headless Chrome, against the same "
                    "frame of design/option-a/mockup.html in the same Chrome (BUILD-AND-VERIFY.md items 3, 4, 5 and 7). "
                    "Item 5: pixelmatch's YIQ delta, threshold 0.1, anti-aliasing counted; over 3 %% fails. Item 3: "
                    "every part the frame draws (each text run, button, icon, and painted box such as the tile, the "
                    "checks' box and its rules, and the word chips) with its colours, edges, corners and font, "
                    "matched by its words or its order. Item 4: each part's box relative to the panel within 2 pt. "
                    "Item 7: each control's accessible name (DOM and Chrome's accessibility tree) is its message, "
                    "tab order runs top to bottom as in the mockup; known difference: MI11-20 (\"Other vaults\") is "
                    "a line with no action, not a control (D-INT11-3).\n\n"
                    "E7-S7f's frames (matches, entry, search, generator, options) are drawn from fed replies with "
                    "the mockup's own data (its codes at the frozen time ?t=%d, its search results, its generated "
                    "value), the popup's clock frozen at the same time. Known differences: each brand mark (the "
                    "mockup's logos) is Option A's letter tile, as Larsal sends no icon (INT-02.20): its box is "
                    "compared (item 4), its inside is not (item 3), and its box is masked in item 5 (the masked "
                    "pixels are counted as equal); each row's title is a button that opens the entry frame "
                    "(INT-11.27), so it is a control the mockup does not have (item 7: its name is its data).\n\n"
                    % T0 + "\n".join(rows) + "\n")
            f.write("\nThis run's engine: headless %s (%s=%s).\n" % (driver.ENGINE_NAME, driver.ENGINE_VARIABLE, driver.ENGINE))
        with open(os.path.join(cls.out, "PARITY.md")) as f:  # E7-S7j (C1-8): its words name the run's browser for Chrome
            text = f.read()
        with open(os.path.join(cls.out, "PARITY.md"), "w") as f:
            f.write(text.replace("Chrome", driver.ENGINE_NAME))

    def tearDown(self):
        self.assertEqual(ext.outside_loopback(self.chrome.pids()), [])

    def popup(self, state, dark):
        popup = open_popup(self.chrome, self.id)
        popup.color_scheme("dark" if dark else "light")
        popup.eval("document.fonts.ready.then(() => 1)")
        popup.eval("window.fed = %s; window.redraw()" % json.dumps(state))
        return popup

    def shot(self, session, selector, path, height=None):
        session.eval("document.fonts.ready.then(() => 1)")
        time.sleep(0.3)
        box = session.eval("(() => { const r = document.querySelector(%s).getBoundingClientRect();"
                           " return [r.x + scrollX, r.y + scrollY, r.width, r.height]; })()" % json.dumps(selector))
        if height:  # only the part the mockup's browser window shows
            box[3] = min(box[3], height)
        data = session.capture(box[0], box[1], box[2], box[3])  # PNG in base64
        with open(path, "wb") as f:
            f.write(base64.b64decode(data))
        return "data:image/png;base64," + data

    def mockup(self, title, dark, at=None):
        self.tab.navigate(self.sites.url("site-a.test", "/mockup.html?only=extension%s%s" % (
            "&t=%d" % at if at else "", "&theme=dark" if dark else "")))
        found = self.tab.eval("(() => { const f = [...document.querySelectorAll('figure.frame')].find((e) => "
                              "e.querySelector('figcaption b').textContent === %s); if (!f) return null;"
                              " f.id = 'parity-frame'; f.scrollIntoView(); return 1; })()" % json.dumps(title))
        self.assertEqual(found, 1, title)
        self.assertEqual(self.tab.eval("getComputedStyle(document.querySelector('#parity-frame .zoom'))"
                                       ".getPropertyValue('--z').trim()"), "1")
        return "#parity-frame .xp"

    def compare(self, frame, dark):
        title, state = FED[frame]
        theme = "dark" if dark else "light"
        popup = self.popup(state, dark)
        try:
            wait_shown(popup, {"extension-popup-app-not-reachable": "not-reachable",
                               "extension-popup-first-connection": "first-connection",
                               "extension-popup-vault-locked": "locked"}[frame])
            a = self.shot(popup, ".xp", os.path.join(self.out, "%s-%s-popup.png" % (frame, theme)))
            mine = popup.eval(SPEC % "document.querySelector('[data-frame]:not([hidden])'), document.body, "
                                     "document.querySelector('.xp')")
            controls = popup.eval(CONTROLS)
            ax = popup.ax_tree()
            levels = popup.eval(HEADINGS)
            label, line = message(popup, "MI11_101_a"), message(popup, "MI11_20", "Work, Family")  # FED's other vaults
        finally:
            popup.eval("window.close(); 1")
            ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)
        where = self.mockup(title, dark)  # the screenshot's resize redraws the board: read the parts first
        self.tab.eval(ENGINE_FRAME)  # E7-S7j: the build's own browser name
        theirs = self.tab.eval(SPEC % ", ".join(["document.querySelector('#parity-frame .xp')"] * 3))
        buttons = self.tab.eval("[...document.querySelectorAll('#parity-frame .xp button')].map((b) => b.textContent.trim())")
        b = self.shot(self.tab, where, os.path.join(self.out, "%s-%s-mockup.png" % (frame, theme)))
        got = self.tab.eval(COMPARE % {"a": json.dumps(a), "b": json.dumps(b)}, timeout=60)
        with open(os.path.join(self.out, "%s-%s-diff.png" % (frame, theme)), "wb") as f:
            f.write(base64.b64decode(got["diff"]))
        share = 100 * got["changed"] / got["total"]
        # Item 3: the same parts with the same colours and fonts; item 4: each box within 2 pt.
        tokens = [k for k in theirs if k in mine and mine[k]["style"] == theirs[k]["style"]]
        off = {k: max(abs(p - q) for p, q in zip(mine[k]["box"], theirs[k]["box"]))
               for k in theirs if k in mine and "box" in theirs[k]}
        far = sorted(k for k, d in off.items() if d > GEOMETRY)
        # Item 7: each control's name is its message; tab order is the frame's order, top to bottom, left to right,
        # and the mockup's controls in its order, but for MI11-20, a line with no action until E7-S7f (D-INT11-3).
        names = [c["name"] for c in controls]
        named = [n["name"]["value"] for n in ax if not n.get("ignored") and n.get("role", {}).get("value") == "button"]
        dialog = [n["name"]["value"] for n in ax if not n.get("ignored") and n.get("role", {}).get("value") == "dialog"]
        access = ([c for c in controls if c["name"] != c["message"] or c["tabindex"] != 0] == []
                  and [c["at"] for c in controls] == sorted(c["at"] for c in controls)
                  and names == [t for t in buttons if t != line] and sorted(named) == sorted(names)
                  and dialog == [label])
        ok = (share <= 3 and got["a"] == got["b"] and len(tokens) == len(theirs) and set(mine) == set(theirs)
              and not far and access)
        self.rows.append((frame, theme, "%d×%d" % tuple(got["a"]), "%d×%d" % tuple(got["b"]), got["changed"],
                          got["total"], share, "%d equal of %d" % (len(tokens), len(theirs)),
                          "%.1f" % max(off.values(), default=0), ", ".join(names) or "none",
                          "PASS" if ok else "FAIL"))
        self.assertEqual(sorted(mine), sorted(theirs), "%s %s: parts" % (frame, theme))
        self.assertEqual({k: mine[k]["style"] for k in theirs}, {k: theirs[k]["style"] for k in theirs},
                         "%s %s: tokens" % (frame, theme))
        self.assertEqual(far, [], "%s %s: geometry over %d pt: %s" % (frame, theme, GEOMETRY, {
            k: (mine[k]["box"], theirs[k]["box"]) for k in far}))
        self.assertEqual([(c["name"], c["tabindex"]) for c in controls], [(c["message"], 0) for c in controls])
        self.assertEqual([c["at"] for c in controls], sorted(c["at"] for c in controls), "tab order")
        self.assertEqual(names, [t for t in buttons if t != line], "%s %s: the mockup's controls" % (frame, theme))
        self.assertEqual(sorted(named), sorted(names), "accessible buttons")
        self.assertEqual(dialog, [label])
        self.assertEqual(got["a"], got["b"], "%s %s: sizes" % (frame, theme))
        self.assertLessEqual(share, 3, "%s %s" % (frame, theme))
        self.headings(levels, LEVELS[frame], "%s %s" % (frame, theme))

    def test_not_reachable_light(self):
        self.compare("extension-popup-app-not-reachable", False)

    def test_not_reachable_dark(self):
        self.compare("extension-popup-app-not-reachable", True)

    def test_first_connection_light(self):
        self.compare("extension-popup-first-connection", False)

    def test_first_connection_dark(self):
        self.compare("extension-popup-first-connection", True)

    def test_vault_locked_light(self):
        self.compare("extension-popup-vault-locked", False)

    def test_vault_locked_dark(self):
        self.compare("extension-popup-vault-locked", True)

    def test_open_larsal_asks_for_larsals_url_and_nothing_else(self):
        # D-INT11-1 (a), MI11-10: in the not-reachable frame and the no-vault line, Open Larsal opens Larsal's one
        # URL with tabs.create and does nothing else. Every way out is stubbed first, so nothing opens.
        for state, frame in (({"reach": 44}, "not-reachable"),
                             ({"reach": "ok", "status": {"vaults": []}, "check": {"error": 8}}, "no-vault")):
            popup = self.popup(state, False)
            try:
                wait_shown(popup, frame)
                self.assertEqual(popup.eval(WATCH), 1, "a stub did not take: nothing is clicked")
                popup.eval("document.querySelector('[data-frame=%s] [data-msg=MI11_10]').click(); 1"
                           % json.dumps(frame), gesture=True)
                time.sleep(0.5)
                self.assertEqual(popup.eval("window.asked"), [["tabs.create", {"url": "app.larsal.desktop://open"}]])
            finally:
                popup.eval("window.close(); 1")
                ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)

    def test_other_states_draw_their_messages(self):
        # INT-11.5 (MI11-60, no checks, no buttons), INT-11.23 (MI11-64 with Open Larsal), INT-11.24 (45),
        # INT-11.25 (MI11-61 after a Deny kept by the background), INT-11.26 (MI11-20 only with other vaults).
        cases = [
            ({"reach": "too-old"}, "not-reachable", ["MI11_01", ("MI11_60", "Chrome", "133")]),
            ({"reach": "ok", "status": {"vaults": []}, "check": {"error": 8}}, "no-vault", ["MI11_64", "MI11_10"]),
            (dict(FED["extension-popup-first-connection"][1], connecting=False, refused=True), "first-connection",
             [("MI11_11", "Chrome"), "MI11_12", "harbor", "quill", "ember", "forty-two", "MI11_61", "MI11_09", "MI11_14"]),
            ({"reach": "ok", "check": {"error": 1}, "status": {"vaults": [dict(VAULT, state="locked")]}}, "locked",
             [("MI11_15", ISO("Personal")), "MI11_16", "MI11_19"]),
        ]
        for state, frame, texts in cases:
            popup = self.popup(state, False)
            try:
                wait_shown(popup, frame)
                want = [t if t in ("harbor", "quill", "ember", "forty-two") else
                        message(popup, *(t if isinstance(t, tuple) else (t,))) for t in texts]
                self.assertEqual(popup.eval(SHOWN_TEXT), want, frame)
                self.assertEqual(popup.eval(FROM_MESSAGES), [])
            finally:
                popup.eval("window.close(); 1")
                ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)
        popup = self.popup({"reach": 45}, False)
        try:
            self.assertEqual(popup.eval("[0, 1, 2].map((i) => document.getElementById('mark-' + i).dataset.mark)"),
                             ["done", "done", "failed"])
        finally:
            popup.eval("window.close(); 1")

    # ---- E7-S7f: the ready frame's four views and the options page ----

    def rings(self, page, root):
        """F-535: each control under `root` focused as from the keyboard: its name, whether it matches
        :focus-visible, and its ring (outline style, width, colour, offset) and corners."""
        for kind in ("keyDown", "keyUp"):  # the keyboard was used last, so a focus shows its ring
            page.send("Input.dispatchKeyEvent", {"type": kind, "key": "Shift", "code": "ShiftLeft", "windowsVirtualKeyCode": 16})
        return page.eval("""((root) => [...root.querySelectorAll('*')]
          .filter((e) => e.getClientRects().length && e.tabIndex >= 0 && !e.disabled && !e.closest('[hidden]'))
          .map((e) => {
            e.focus({ preventScroll: true });
            const s = getComputedStyle(e);
            const out = [e.getAttribute('aria-label') || e.textContent.replace(/\\s+/g, ' ').trim(), e.matches(':focus-visible'),
                         s.outlineStyle, s.outlineWidth, s.outlineColor, s.outlineOffset, s.borderTopLeftRadius];
            e.blur();
            return out;
          }))(%s)""" % root)

    def headings(self, levels, want, what):
        """R2-5 (C1-6, the lead's ruling): screen readers move by heading level, so no level is skipped counting from
        the top of the page: the first heading is h1 (the shown frame's or the page's title) and none is more than
        one level below the one before; and the page shows the levels `want` (its sections are h2)."""
        self.assertTrue(levels, "%s: no heading" % what)
        self.assertEqual(levels[0], 1, "%s: headings %s" % (what, levels))
        self.assertTrue(all(b <= a + 1 for a, b in zip(levels, levels[1:])), "%s: headings %s" % (what, levels))
        self.assertEqual(levels, want, "%s: headings" % what)

    def same_rings(self, mine, theirs, what):
        """F-535: every control with a counterpart of the same name in the mockup draws the mockup's ring."""
        theirs = {r[0]: r[1:] for r in theirs}
        pairs = [(r[0], r[1:], theirs[BARE(r[0])]) for r in mine if BARE(r[0]) in theirs]  # R4-3: Lock ‹vault›'s isolates
        self.assertTrue(pairs, "%s: no control to focus" % what)
        self.assertEqual([(n, a) for n, a, _ in pairs], [(n, b) for n, _, b in pairs], "%s: focus ring" % what)
        self.assertTrue(all(a[0] for _, a, _ in pairs), "%s: :focus-visible" % what)
        return len(pairs)

    @staticmethod
    def ready_state(data, page=None):
        """The ready frame's fed state with the mockup's own data: GitHub and the work bot match github.com, Google
        was used recently, the code and the generated value are the mockup's (its clock frozen at T0, 20 s of the
        code's 30 left), and the search finds the mockup's rows."""
        code = "".join((data.get("code") or "").split())  # the mockup's thin space goes
        found = [summary(10 + i, t, u) for i, (t, u) in enumerate(data.get("rows") or [])]
        return dict(READY, page=page or {"url": "https://github.com/login", "host": "github.com"}, replies={
            "popup.matches": {"entries": [GITHUB, BOT]},
            "popup.recent": {"entries": [GOOGLE]},
            "popup.code": {"code": code, "period": 30, "remaining": 20},
            "popup.get": {"entries": [dict(GITHUB, password="Qz8!vK3@rN6#tW1$", code=code)]},
            "popup.search": {"entries": found},
            "popup.generate": {"value": data.get("generated") or "", "bits": 126},
        })

    def go(self, popup, view, rows=0, generated=None):
        """Opens `view` in the ready frame as the user does (a row's title, the search field, the Generator tab)
        and waits until its data shows."""
        if view == "entry":
            popup.eval("document.querySelector('#found .who').click(); 1")
            done = ("document.getElementById('username').textContent !== '' && "
                    "document.getElementById('otp-code').textContent !== ''")
        elif view == "search":
            popup.eval("(() => { const t = document.getElementById('text'); t.value = 'ne';"
                       " t.dispatchEvent(new Event('input')); return 1; })()")
            done = "document.querySelectorAll('#results .xr').length === %d" % rows
        elif view == "generator":
            popup.eval("document.querySelector('[data-tab=gen]').click(); 1")
            done = "document.getElementById('generated').textContent === %s" % json.dumps(generated)
        else:
            done = ("document.querySelectorAll('#found .xr').length === 2 && document.querySelectorAll('#recent .xr')"
                    ".length === 1 && (document.querySelector('#codes .code') || {}).textContent > ''")
        self.assertTrue(ext.wait_for(lambda: popup.eval(done), 10), "%s: %s" % (view, popup.eval(SHOWN_TEXT)))
        self.assertEqual(popup.eval("document.body.dataset.readyView"), view)

    def compare_ready(self, frame, dark):
        # E7-S7f: one view of the ready frame from fed replies with the mockup's data, against the mockup's frame,
        # items 3, 4, 5 and 7 as compare(), with the brand marks as INT-02.20 has them (PARITY.md), and F-535's
        # focused state.
        title, view = FRAMES[frame]
        theme = "dark" if dark else "light"
        where = self.mockup(title, dark, at=T0)
        x = "document.querySelector('#parity-frame .xp')"
        data = self.tab.eval(MOCKUP_DATA)
        theirs = self.tab.eval(SPEC_READY % ", ".join([x] * 3))
        their_controls = self.tab.eval(CONTROLS_IN % x)
        their_logos = self.tab.eval(LOGOS % x)
        their_dialogs = self.tab.eval(DIALOGS % json.dumps("#parity-frame .xp, #parity-frame .xp [role=dialog]"))
        their_rings = self.rings(self.tab, x)  # before the shot: its resize redraws the board
        b = self.shot(self.tab, where, os.path.join(self.out, "%s-%s-mockup.png" % (frame, theme)))
        popup = open_popup(self.chrome, self.id)
        try:
            popup.color_scheme(theme)
            popup.eval("document.fonts.ready.then(() => 1)")
            popup.eval("Date.now = () => %d; 1" % T0)  # the mockup's ?t=: the same code and seconds left
            popup.eval("window.fed = %s; window.redraw()" % json.dumps(self.ready_state(data)))
            wait_shown(popup, "ready")
            self.go(popup, "matches")
            if view != "matches":
                self.go(popup, view, len(data["rows"]), data["generated"])
            a = self.shot(popup, ".xp", os.path.join(self.out, "%s-%s-popup.png" % (frame, theme)))
            root = "document.querySelector('[data-frame]:not([hidden])')"
            mine = popup.eval(SPEC_READY % (root + ", document.body, document.querySelector('.xp')"))
            controls = popup.eval(CONTROLS_IN % root)
            logos = popup.eval(LOGOS % "document.querySelector('.xp')")
            ax = popup.ax_tree()
            wrong = popup.eval(FROM_MESSAGES)
            subs = {"lock": message(popup, "MI11_22", ISO("Personal"))}  # MI11-22 names the vault (R4-3: isolated)
            rings = self.rings(popup, root)
            levels = popup.eval(HEADINGS)
        finally:
            popup.eval("window.close(); 1")
            ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)
        got = self.tab.eval(COMPARE_MASKED % {"a": json.dumps(a), "b": json.dumps(b),
                                              "masks": json.dumps(logos + their_logos), "scale": 1}, timeout=60)
        self.record(frame, theme, got, mine, theirs, controls, their_controls, ax, their_dialogs, subs, wrong)
        self.assertEqual(len(logos), len(their_logos), "%s %s: brand marks" % (frame, theme))
        self.same_rings(rings, their_rings, "%s %s" % (frame, theme))
        self.headings(levels, LEVELS[frame], "%s %s" % (frame, theme))

    def record(self, frame, theme, got, mine, theirs, controls, their_controls, ax, their_dialogs, subs, wrong):
        """Items 3, 4, 5 and 7 for an E7-S7f frame: the table's row, then each check."""
        with open(os.path.join(self.out, "%s-%s-diff.png" % (frame, theme)), "wb") as f:
            f.write(base64.b64decode(got["diff"]))
        share = 100 * got["changed"] / got["total"]
        tokens = [k for k in theirs if k in mine and mine[k]["style"] == theirs[k]["style"]]
        off = {k: max(abs(p - q) for p, q in zip(mine[k]["box"], theirs[k]["box"]))
               for k in theirs if k in mine and "box" in theirs[k]}
        far = sorted(k for k, d in off.items() if d > GEOMETRY)
        # Item 7: each control's name is its message (a row's title and the chips: their data); the mockup's
        # controls in its order (a row's title is a control only here; a control the mockup leaves unnamed has its
        # message here); top to bottom, left to right; each name in Chrome's accessibility tree; the dialogs.
        named = [c for c in controls if not c["row"]]
        names, want = [c["name"] for c in named], [c["name"] for c in their_controls]
        same = len(names) == len(want) and all(t in ("", BARE(n)) for n, t in zip(names, want))
        unnamed = [(c["name"], c["message"] or subs.get(c["id"])) for c in controls
                   if not c["data"] and (c["name"] != (c["message"] or subs.get(c["id"])) or c["tabindex"] != 0)]
        exposed = {BARE(n.get("name", {}).get("value") or "") for n in ax if not n.get("ignored")}
        hidden = [n for n in names if BARE(n) not in exposed]
        dialogs = [n["name"]["value"] for n in ax if not n.get("ignored") and n.get("role", {}).get("value") == "dialog"]
        order = in_reading_order(controls)
        access = same and not unnamed and not hidden and order and sorted(dialogs) == sorted(their_dialogs)
        ok = (share <= 3 and got["a"] == got["b"] and len(tokens) == len(theirs) and set(mine) == set(theirs)
              and not far and access and not wrong)
        self.rows.append((frame, theme, "%d×%d" % tuple(got["a"]), "%d×%d" % tuple(got["b"]), got["changed"],
                          got["total"], share, "%d equal of %d" % (len(tokens), len(theirs)),
                          "%.1f" % max(off.values(), default=0), ", ".join(names) or "none",
                          "PASS" if ok else "FAIL"))
        self.assertEqual(sorted(mine), sorted(theirs), "%s %s: parts" % (frame, theme))
        self.assertEqual({k: mine[k]["style"] for k in theirs}, {k: theirs[k]["style"] for k in theirs},
                         "%s %s: tokens" % (frame, theme))
        self.assertEqual(far, [], "%s %s: geometry over %d pt: %s" % (frame, theme, GEOMETRY, {
            k: (mine[k]["box"], theirs[k]["box"]) for k in far}))
        self.assertEqual(wrong, [], "%s %s: words" % (frame, theme))
        self.assertEqual(unnamed, [], "%s %s: names" % (frame, theme))
        self.assertTrue(same, "%s %s: the mockup's controls: %s against %s" % (frame, theme, names, want))
        self.assertTrue(order, "%s %s: tab order %s" % (frame, theme, [(c["name"], c["box"]) for c in controls]))
        self.assertEqual(hidden, [], "%s %s: names not in the accessibility tree" % (frame, theme))
        self.assertEqual(sorted(dialogs), sorted(their_dialogs), "%s %s: dialogs" % (frame, theme))
        self.assertEqual(got["a"], got["b"], "%s %s: sizes" % (frame, theme))
        self.assertLessEqual(share, 3, "%s %s" % (frame, theme))

    def test_matches_for_this_site_light(self):
        self.compare_ready("extension-popup-matches-for-this-site", False)

    def test_matches_for_this_site_dark(self):
        self.compare_ready("extension-popup-matches-for-this-site", True)

    def test_entry_light(self):
        self.compare_ready("extension-popup-entry", False)

    def test_entry_dark(self):
        self.compare_ready("extension-popup-entry", True)

    def test_search_everything_light(self):
        self.compare_ready("extension-popup-search-everything", False)

    def test_search_everything_dark(self):
        self.compare_ready("extension-popup-search-everything", True)

    def test_generator_light(self):
        self.compare_ready("extension-popup-generator", False)

    def test_generator_dark(self):
        self.compare_ready("extension-popup-generator", True)

    def compare_options(self, dark):
        # E7-S7f, INT-11.40: the options page from a fed state reply against the mockup's options frame.
        frame, theme = "extension-extension-options", "dark" if dark else "light"
        self.mockup("Extension options", dark)
        self.tab.eval(ENGINE_FRAME)  # E7-S7j: the build's own browser name
        x = "document.querySelector('#parity-frame .xopts')"
        theirs = self.tab.eval(SPEC % ("%s, %s.closest('.bpage'), %s" % (x, x, x)))
        their_controls = self.tab.eval(CONTROLS_IN % x)
        their_rings = self.rings(self.tab, x)
        # The mockup's browser window shows the page's top part (its page scrolls): item 5 compares that part, items
        # 3, 4 and 7 the whole page.
        seen = self.tab.eval("(() => { const r = %s.getBoundingClientRect(), p = %s.closest('.bpage')"
                             ".getBoundingClientRect(); return Math.floor(Math.min(r.bottom, p.bottom) - r.top); })()" % (x, x))
        b = self.shot(self.tab, "#parity-frame .xopts", os.path.join(self.out, "%s-%s-mockup.png" % (frame, theme)),
                      seen)
        page = self.chrome.open("chrome-extension://%s/%s" % (self.id, OPTIONS), 1600, 1000)
        try:
            page.color_scheme(theme)
            page.eval("document.fonts.ready.then(() => 1)")
            page.eval("window.fed = %s; window.redraw()" % json.dumps(OPTIONS_FED))
            # R2-1: MI11-86 names Larsal's version (the hello's app), not the extension's (OPTIONS_FED's version).
            status = message(page, "MI11_86", OPTIONS_FED["app"], "Chrome on MacBook")
            self.assertTrue(ext.wait_for(lambda: page.eval("document.getElementById('status').textContent") == status, 10),
                            page.eval("document.getElementById('status').textContent"))
            theirs = options_header(theirs, lambda *subs: message(page, *subs))
            a = self.shot(page, ".xopts", os.path.join(self.out, "%s-%s-page.png" % (frame, theme)), seen)
            root = "document.querySelector('.xopts')"
            mine = page.eval(SPEC % ("%s, document.body, %s" % (root, root)))
            controls = page.eval(CONTROLS_IN % root)
            ax = page.ax_tree()
            wrong = page.eval(FROM_MESSAGES.replace("MI11_101_a", "MI11_100_a"))
            rings = self.rings(page, root)
            levels = page.eval(HEADINGS)
        finally:
            page.close()
        got = self.tab.eval(COMPARE % {"a": json.dumps(a), "b": json.dumps(b)}, timeout=60)
        self.record(frame, theme, got, mine, theirs, controls, their_controls, ax, [], {}, wrong)
        self.same_rings(rings, their_rings, "%s %s" % (frame, theme))
        self.headings(levels, LEVELS[frame], "%s %s" % (frame, theme))

    def test_extension_options_light(self):
        self.compare_options(False)

    def test_extension_options_dark(self):
        self.compare_options(True)

    def options(self, fed, status=None):
        """The options page from the fed state `fed` once its Status line is `status` (by default MI11-86 for the
        fed app and connection): its Vaults and header lines and its heading levels."""
        page = self.chrome.open("chrome-extension://%s/%s" % (self.id, OPTIONS))
        try:
            page.eval("new Promise((r) => setTimeout(r, 300))")  # the page's own first read (no Larsal) ends first
            page.eval("window.fed = %s; window.redraw()" % json.dumps(fed))
            status = status or message(page, "MI11_86", fed["app"], fed["check"]["vaults"][0]["connection"])
            line = lambda: page.eval("document.getElementById('status').textContent")  # noqa: E731
            self.assertTrue(ext.wait_for(lambda: line() == status, 10), line())
            return page.eval("['vaults', 'version'].map((id) => document.getElementById(id).textContent)"
                             ".concat([%s])" % HEADINGS)
        finally:
            page.close()

    def test_r2_1_the_options_page_shows_larsals_version_not_the_extensions(self):
        # R2-1 (C1-1; Checker 1's probe test_zz_c1_options_shows_larsals_version_not_the_extensions), INT-01.42,
        # INT-11.40: MI11-86's version is Larsal's (the hello's app), MI11-85's the extension's.
        got = self.options(dict(OPTIONS_FED, app="9.8.7", version="1.0"), "Connected to Larsal 9.8.7 as “Chrome on MacBook”")
        self.assertEqual(got[1], "Version 1.0 · works with Larsal on this Mac")

    def test_r2_2_the_vaults_line_takes_vault_names_holding_its_join(self):
        # R2-2 (C1-2), MI11-89: the line's template is split on its join (" · ") before the names go in, so a vault
        # name holding the join stays whole: Checker 1's three cases (an open name, a locked name, both locked).
        for vaults, want in (([("Home · Old", "unlocked"), ("Work", "locked")],
                              ISO("Home · Old") + " unlocked · " + ISO("Work") + " locked"),
                             ([("Personal", "unlocked"), ("A · B", "locked")],
                              ISO("Personal") + " unlocked · " + ISO("A · B") + " locked"),
                             ([("Personal", "locked"), ("A · B", "locked")], ISO("Personal") + " and " + ISO("A · B") + " locked")):
            self.assertEqual(self.options(vaults_fed(vaults))[0], want, vaults)

    def test_r3_4_the_vaults_line_shows_names_holding_replacement_patterns_exactly(self):
        # R3-4 (C1R2-4; Checker 1's probe test_zz_r2_2_vault_names), MI11-89: the names go in by split and join, never
        # by String.replace, whose patterns ($&, $', $1, $$, $`) would rewrite them.
        vaults, want = DOLLARS
        self.assertEqual(self.options(vaults_fed(vaults))[0], want)

    def test_r2_4_back_drops_the_held_entry(self):
        # R2-4 (C1-4), MI11-35: Back drops the entry the entry frame held (logins.get's fields), so the matches
        # frame's Copy password for that entry asks Larsal again (MI11-18) and writes nothing in its first click.
        data = {"code": "123456", "generated": "Kq7-mW2!pZ9", "rows": []}
        popup = self.popup(self.ready_state(data), False)
        row = "#found .xr:first-child .copy"
        try:
            wait_shown(popup, "ready")
            self.go(popup, "matches")
            self.go(popup, "entry")
            self.assertEqual(popup.eval("document.getElementById('entry-title').textContent"), "GitHub")
            popup.eval("document.getElementById('back').click(); 1")
            self.assertEqual(popup.eval("document.body.dataset.readyView"), "matches")
            popup.eval("globalThis.copied = []; window.asked = []; 1")
            trusted_click(popup, row)
            self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelector(%s).classList.contains('armed')"
                                                            % json.dumps(row)), 10))
            self.assertEqual(popup.eval("globalThis.copied"), [])
            self.assertEqual([a[0] for a in popup.eval("window.asked")], ["popup.get"])
        finally:
            popup.eval("window.close(); 1")
            ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)

    def test_r3_3_a_tab_change_drops_the_held_entry(self):
        # R3-3 (C1R2-2), popup.js's own words (what it holds goes "when the frame changes"): a tab change drops the
        # entry the entry frame held (logins.get's fields), as Back does (R2-4). Reopening the same entry asks Larsal
        # again (logins.get), and so does the matches frame's Copy password, which writes nothing in its first click.
        data = {"code": "123456", "generated": "Kq7-mW2!pZ9", "rows": []}
        popup = self.popup(self.ready_state(data), False)
        tab = "document.querySelector('[data-tab=%s]').click(); 1"
        row = "#found .xr:first-child .copy"
        try:
            wait_shown(popup, "ready")
            self.go(popup, "matches")
            self.go(popup, "entry")
            popup.eval(tab % "codes")
            popup.eval(tab % "entries")
            popup.eval("window.asked = []; 1")
            self.go(popup, "entry")
            self.assertEqual([a[0] for a in popup.eval("window.asked")], ["popup.get"])
            self.go(popup, "generator", generated=data["generated"])
            popup.eval(tab % "entries")
            self.assertEqual(popup.eval("document.body.dataset.readyView"), "matches")
            popup.eval("globalThis.copied = []; window.asked = []; 1")
            trusted_click(popup, row)
            self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelector(%s).classList.contains('armed')"
                                                            % json.dumps(row)), 10))
            self.assertEqual(popup.eval("globalThis.copied"), [])
            self.assertEqual([a[0] for a in popup.eval("window.asked")], ["popup.get"])
        finally:
            popup.eval("window.close(); 1")
            ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)

    def test_r4_1_the_entrys_fields_go_with_its_frame(self):
        # R4-1 (C2R3-1; Checker 2's probe test_b4), MI11-35, popup.js's own words: when the popup leaves the entry
        # frame (Back, a tab change, the locked frame), every node the frame filled is emptied in the page, the shown
        # password first. After Show and each way out, #password's text and every other field's text are empty and
        # the password is in no text of the page (its text, not its markup: paint() writes a value as runs of spans).
        pw = "Qz8!vK3@rN6#tW1$"
        fields = "[%s].map((id) => document.getElementById(id).textContent)" % ", ".join(map(json.dumps, ENTRY_FIELDS))
        empty = [""] * len(ENTRY_FIELDS)
        locked = {"reach": "ok", "check": {"error": 8}, "status": {"vaults": [dict(VAULT, state="locked")]}}
        for path, out, frame in (("Back", "document.getElementById('back').click(); 1", "ready"),
                                 ("the Codes tab", "document.querySelector('[data-tab=codes]').click(); 1", "ready"),
                                 ("the locked frame", "window.fed = %s; window.redraw(); 1" % json.dumps(locked), "locked")):
            popup = self.popup(self.ready_state({"code": "123456", "generated": "x", "rows": []}), False)
            try:
                wait_shown(popup, "ready")
                self.go(popup, "matches")
                self.go(popup, "entry")
                popup.eval("document.getElementById('show').click(); 1")
                self.assertTrue(ext.wait_for(lambda: popup.eval("document.getElementById('password').textContent") == pw, 5))
                self.assertTrue(ext.wait_for(lambda: all(popup.eval(fields)), 5), (path, popup.eval(fields)))
                self.assertIn(pw, popup.eval("document.documentElement.textContent"))
                popup.eval(out)
                wait_shown(popup, frame)
                self.assertEqual(popup.eval(fields), empty, path)
                self.assertNotIn(pw, popup.eval("document.documentElement.textContent"), path)
                time.sleep(0.6)  # ticks() runs every 250 ms: it fills no field of the frame that went
                self.assertEqual(popup.eval(fields), empty, path)
            finally:
                popup.eval("window.close(); 1")
                ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)

    def test_r4_1_the_locked_frame_leaves_no_code_or_generated_value_in_the_page(self):
        # R4-1's rule for the rest of the ready frame, drop()'s own words ("everything the ready frame holds goes: ...
        # its summaries, codes and the generated value"): when the frame goes (here the vault locks), the matches
        # frame's code sections and the generator's value are emptied in the page, not only hidden, and ticks() fills
        # nothing after. The halves of the code (spaced() puts a thin space between them) and the value are read in
        # the page's text.
        gen, halves = "Kp4#vQ9!mZ2@xR7$", ("907", "315")
        locked = {"reach": "ok", "check": {"error": 8}, "status": {"vaults": [dict(VAULT, state="locked")]}}
        popup = self.popup(self.ready_state({"code": "907315", "generated": gen, "rows": []}), False)
        try:
            wait_shown(popup, "ready")
            self.go(popup, "matches")
            self.go(popup, "generator", generated=gen)
            text = popup.eval("document.documentElement.textContent")
            self.assertTrue(gen in text and all(h in text for h in halves))
            popup.eval("window.fed = %s; window.redraw(); 1" % json.dumps(locked))
            wait_shown(popup, "locked")
            for _ in range(2):
                text = popup.eval("document.documentElement.textContent")
                self.assertEqual([gen in text] + [h in text for h in halves], [False, False, False])
                time.sleep(0.6)  # ticks() runs every 250 ms
        finally:
            popup.eval("window.close(); 1")
            ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)

    def test_r4_2_a_late_get_reply_never_refills_the_held_entry(self):
        # R4-2 (C2R3-2; Checker 2's probes test_a1 and test_a2), R2-4's and R3-3's rule: fetchEntry() reads the entry
        # frame's number before Larsal answers and drops the reply when Back, a tab change or drop() moved it. With
        # popup.get's reply held back, Back (or Codes then Entries) comes before it, after opening the entry or after
        # a row's first Copy password click. Once it comes nothing is held: the matches frame's next Copy password
        # arms on its first click (MI11-18), writes nothing and asks Larsal again.
        row = "#found .xr:first-child .copy"
        tab = "document.querySelector('[data-tab=%s]').click(); 1"
        back, codes = ["document.getElementById('back').click(); 1"], [tab % "codes", tab % "entries"]
        for path, start, steps in (("the entry, then Back", "entry", back),
                                   ("the entry, then Codes and Entries", "entry", codes),
                                   ("a first Copy click, then Codes and Entries", "copy", codes)):
            popup = self.popup(self.ready_state({"code": "123456", "generated": "x", "rows": []}), False)
            try:
                wait_shown(popup, "ready")
                self.go(popup, "matches")
                popup.eval("(() => { globalThis.late = []; const was = globalThis.plain = window.fed.replies['popup.get'];"
                           " window.fed.replies['popup.get'] = () => new Promise((r) => late.push(() => r("
                           "structuredClone(was)))); return 1; })()")
                if start == "entry":
                    popup.eval("document.querySelector('#found .who').click(); 1")
                else:
                    trusted_click(popup, row)
                self.assertTrue(ext.wait_for(lambda: popup.eval("late.length") == 1, 5), path)
                for step in steps:
                    popup.eval(step)
                self.assertEqual(popup.eval("document.body.dataset.readyView"), "matches", path)
                popup.eval("(async () => { late[0](); await new Promise((r) => setTimeout(r, 200)); return 1; })()")
                popup.eval("window.fed.replies['popup.get'] = plain; globalThis.copied = []; window.asked = []; 1")
                trusted_click(popup, row)
                self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelector(%s).classList.contains('armed')"
                                                                % json.dumps(row)), 10), path)
                self.assertEqual(popup.eval("globalThis.copied"), [], path)
                self.assertEqual([a[0] for a in popup.eval("window.asked")], ["popup.get"], path)
            finally:
                popup.eval("window.close(); 1")
                ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)

    def r4_3_locked(self, shown, others):
        """R4-3: the locked frame for vault `shown` and the locked vaults `others`, with MI11-103 after Unlock's error
        1: read_lines of MI11-15's, MI11-20's and MI11-103's lines, and those three messages with STAND_IN."""
        vaults = [dict(VAULT, name=shown, state="locked")] + [{"name": n, "state": "locked"} for n in others]
        popup = self.popup({"reach": "ok", "check": {"error": 8}, "status": {"vaults": vaults},
                            "replies": {"popup.unlock": {"error": 1}}}, False)
        try:
            wait_shown(popup, "locked")
            popup.eval("document.getElementById('unlock').click(); 1", gesture=True)
            self.assertTrue(ext.wait_for(lambda: popup.eval("!document.getElementById('unlock-refused').hidden"), 5))
            return (read_lines(popup, "#locked-title", "#others-text", "#unlock-refused"),
                    [message(popup, k, STAND_IN) for k in ("MI11_15", "MI11_20", "MI11_103")])
        finally:
            popup.eval("window.close(); 1")
            ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)

    def r4_3_options(self, fed, reply=None):
        """R4-3, R4-5: the options page from the fed state `fed` once its Vaults line shows: read_lines of that line
        (and of Disconnect's words when there are any), Disconnect's words for Larsal's `reply` (DISCONNECT; '' with
        no reply), and the messages Disconnect may show (STAND_IN for the vault's name)."""
        page = self.chrome.open("chrome-extension://%s/%s" % (self.id, OPTIONS))
        try:
            page.eval("new Promise((r) => setTimeout(r, 300))")  # the page's own first read (no Larsal) ends first
            page.eval("window.fed = %s; window.redraw()" % json.dumps(fed))
            self.assertTrue(ext.wait_for(lambda: page.eval("document.getElementById('vaults').textContent") != "", 10))
            words = "" if reply is None else page.eval(DISCONNECT % json.dumps(reply))
            return (read_lines(page, "#vaults", *(["#disconnect-failed"] if words else [])), words,
                    {k: message(page, k, STAND_IN) for k in ("MI11_104", "MI11_64", "MI11_65", "MI11_71")})
        finally:
            page.close()

    def test_r4_3_direction_controls_in_names_never_reorder_a_message(self):
        # R4-3 (C1R3-1, C2R3-3, P-9), INT-11.22: before a vault name or an entry title goes into a message, its copy
        # loses the direction controls U+202A to U+202E and U+2066 to U+2069 and is wrapped in U+2068 and U+2069 (one
        # helper for both pages); the stored name never changes (the header shows it as Larsal sent it). For a name
        # holding U+202E, a stray U+2069 or an unmatched U+2067 (BIDI): the locked frame's MI11-15, MI11-20 and
        # MI11-103, the ready frame's MI11-22 and MI11-23 (names, not lines), MI11-27 and MI11-41, and the options
        # page's MI11-89 and MI11-104 are each the message with the cleaned copy isolated, and each line reads in
        # order (ORDER). Right-to-left names in a list keep its order (the isolates' work: without them two such names
        # and the comma between them run as one right-to-left run, the second name first).
        for name, clean in BIDI:
            got, say = self.r4_3_locked(name, [name, "Work"])
            self.assertEqual([g[0] for g in got], [say[0].replace(STAND_IN, ISO(clean)),
                                                   say[1].replace(STAND_IN, ISO(clean) + ", " + ISO("Work")),
                                                   say[2].replace(STAND_IN, ISO(clean))], repr(name))
            self.assertEqual([g[2] for g in got], [g[1] for g in got], repr(name))
            e = summary(1, name, "alex-dev", code=True)
            state = self.ready_state({"code": "123456", "generated": "x", "rows": []})
            state["status"] = {"vaults": [dict(VAULT, name=name)]}
            state["replies"].update({"popup.matches": {"entries": [e]}, "popup.search": {"entries": [e, BOT]}})
            popup = self.popup(state, False)
            try:
                wait_shown(popup, "ready")
                self.assertTrue(ext.wait_for(lambda: popup.eval("(document.querySelector('#codes .xsec') || {})"
                                                                ".textContent > ''"), 10))
                names = popup.eval("[document.getElementById('vault').textContent, document.getElementById('lock')"
                                   ".getAttribute('aria-label'), document.getElementById('text').placeholder]")
                code = read_lines(popup, "#codes .xsec")
                popup.eval("(() => { const t = document.getElementById('text'); t.value = 'x';"
                           " t.dispatchEvent(new Event('input')); return 1; })()")
                self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelectorAll('#results .xr').length") == 2, 10))
                sub = read_lines(popup, "#sub")
                want = [name, message(popup, "MI11_22", ISO(clean)), message(popup, "MI11_23", ISO(clean)),
                        message(popup, "MI11_27", ISO(clean)), message(popup, "MI11_41", "2", ISO(clean))]
            finally:
                popup.eval("window.close(); 1")
                ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)
            self.assertEqual(names + [code[0][0], sub[0][0]], want, repr(name))
            self.assertEqual([code[0][2], sub[0][2]], [code[0][1], sub[0][1]], repr(name))
            got, words, say = self.r4_3_options(vaults_fed([(name, "unlocked"), (name, "locked"), ("Work", "locked")]),
                                                {"error": 1})
            want = [ISO(clean) + " unlocked · " + ISO(clean) + " and " + ISO("Work") + " locked",
                    say["MI11_104"].replace(STAND_IN, ISO(clean))]
            self.assertEqual([g[0] for g in got], want, repr(name))
            self.assertEqual(words, want[1], repr(name))
            self.assertEqual([g[2] for g in got], [g[1] for g in got], repr(name))
        a, b, c = RTL
        got, say = self.r4_3_locked("Personal", [a, b])
        self.assertEqual(got[1][0], say[1].replace(STAND_IN, ISO(a) + ", " + ISO(b)))
        self.assertEqual(got[1][2], got[1][1])
        got, _, _ = self.r4_3_options(vaults_fed([("Personal", "unlocked"), (a, "locked"), (b, "locked"), (c, "locked")]))
        self.assertEqual(got[0][0], "%s unlocked · %s, %s, and %s locked" % tuple(map(ISO, ("Personal", a, b, c))))
        self.assertEqual(got[0][2], got[0][1])

    def test_r4_5_disconnect_shows_the_words_for_each_answer(self):
        # R4-5 (C2R3-6), INT-11.40, options.js's Disconnect: Larsal's error 1 shows MI11-104 with the shown vault's
        # name (isolated, R4-3), or MI11-64 with no vault; any other error INT-11.22's words for it (MI11-65 for 6,
        # MI11-71 for 12); the reply, error 8 and an error that reads the state again (4) show none.
        for fed, reply, want in DISCONNECTS:
            got, words, say = self.r4_3_options(fed, reply)
            self.assertEqual(words, say[want[0]].replace(STAND_IN, want[1]) if want else "", reply)

    def test_r4_6_vaults_named_with_dollar_signs_show_as_named(self):
        # R4-6 (C2R3-8; Checker 2's probe test_c2): getMessage puts each datum in once and never reads it again, so
        # the vaults named "$$", "$1" and "$&" show as named in MI11-15, MI11-20 and MI11-103, here as in WKWebView
        # (test_safari.py's test of this name, over its stand-in getMessage).
        got, say = self.r4_3_locked("$$", ["$1", "$&"])
        self.assertEqual([g[0] for g in got], [say[0].replace(STAND_IN, ISO("$$")),
                                               say[1].replace(STAND_IN, ISO("$1") + ", " + ISO("$&")),
                                               say[2].replace(STAND_IN, ISO("$$"))])

    def test_r4_7_long_names_stay_inside_the_popup(self):
        # R4-7 (C2R3-9; Checker 2's probe test_d1 and its 2,000-character names, spaced and unbroken), CSS only: the
        # page never scrolls sideways; in the locked frame MI11-20's line wraps inside the popup's width, so "Other
        # vaults:" lies inside the panel, and so does MI11-15's whole line; a header's title (the entry's, and the
        # vault's name over the matches) shows its end before the header's Open in Larsal, never under it.
        q = lambda s: "document.querySelector(%s)" % json.dumps(s)  # noqa: E731
        for what, text in (("spaced", ("Lorem ipsum dolor sit amet " * 80)[:2000]), ("unbroken", "W" * 2000)):
            vaults = [dict(VAULT, name=text, state="locked"), {"name": text, "state": "locked"}]
            popup = self.popup({"reach": "ok", "check": {"error": 8}, "status": {"vaults": vaults}}, False)
            try:
                wait_shown(popup, "locked")
                start = message(popup, "MI11_20", STAND_IN).split(STAND_IN)[0].strip()
                others = popup.eval(LONG % ("%s, %d, null, null" % (q("#others-text"), len(start))))
                line = popup.eval(LONG % ("%s, %s.textContent.length, null, null" % (q("#locked-title"), q("#locked-title"))))
            finally:
                popup.eval("window.close(); 1")
                ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)
            e = summary(1, text, text, code=True, passkey=True)
            state = self.ready_state({"code": "123456", "generated": "x", "rows": []})
            state["status"] = {"vaults": [dict(VAULT, name=text)]}
            state["replies"]["popup.matches"] = {"entries": [e, BOT]}
            state["replies"]["popup.get"] = {"entries": [dict(e, password="Qz8!vK3@rN6#tW1$", code="123456")]}
            popup = self.popup(state, False)
            try:
                wait_shown(popup, "ready")
                self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelectorAll('#found .xr').length") == 2, 10))
                head = popup.eval(LONG % ("null, 0, %s, %s" % (q("#vault"), q("#head .open"))))
                popup.eval("document.querySelector('#found .who').click(); 1")
                self.assertTrue(ext.wait_for(lambda: popup.eval("document.getElementById('username').textContent") != "", 10))
                entry = popup.eval(LONG % ("null, 0, %s, %s" % (q("#entry-title"), q("[data-view=entry] .xh .open"))))
            finally:
                popup.eval("window.close(); 1")
                ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)
            for where, got in (("locked", others), ("locked title", line), ("matches", head), ("entry", entry)):
                self.assertLessEqual(got["scroll"][0], got["scroll"][1], "%s %s: sideways scroll" % (what, where))
            self.assertEqual(others["inside"], [start, True], what)
            self.assertTrue(line["inside"][1], "%s: MI11-15's line leaves the panel" % what)
            for where, got in (("matches", head), ("entry", entry)):
                self.assertLessEqual(got["ends"][0], got["ends"][1], "%s %s: the title runs under Open in Larsal" % (what, where))

    def test_r2_4_a_late_search_reply_is_never_drawn_under_new_text(self):
        # R2-4 (C1-7), INT-11.29: each key makes the newest search a new one, so the reply to the text before it
        # (here still on its way when the next key comes) is never drawn under the new text; the new text's is.
        data = {"code": "123456", "generated": "Kq7-mW2!pZ9", "rows": [["GitHub", "alex-dev"]]}
        popup = self.popup(self.ready_state(data), False)
        results = "[document.querySelectorAll('#results .xr').length, document.getElementById('sub').textContent]"
        typed = "(() => { const t = document.getElementById('text'); t.value = %s; t.dispatchEvent(new Event('input'));" \
                " return 1; })()"
        try:
            wait_shown(popup, "ready")
            self.go(popup, "matches")
            popup.eval("globalThis.late = []; window.fed.replies['popup.search'] = (f) => new Promise((r) => "
                       "late.push([f.text, () => r({ entries: [%s] })])); 1" % json.dumps(GITHUB))
            popup.eval(typed % json.dumps("Sit"))
            self.assertTrue(ext.wait_for(lambda: popup.eval("late.length") == 1, 5))
            got = popup.eval("(async () => { %s; late[0][1](); await new Promise((r) => setTimeout(r, 0));"
                             " return [late.map((l) => l[0]), %s]; })()" % (typed % json.dumps("Site"), results))
            self.assertEqual(got, [["Sit"], [0, ""]])
            self.assertTrue(ext.wait_for(lambda: popup.eval("late.length") == 2, 5))
            popup.eval("late[1][1](); 1")
            self.assertTrue(ext.wait_for(lambda: popup.eval(results)[0] == 1, 5), popup.eval(results))
            self.assertEqual(popup.eval("late.map((l) => l[0])"), ["Sit", "Site"])
            self.assertEqual(popup.eval(results)[1], message(popup, "MI11_41_b", ISO("Personal")))
        finally:
            popup.eval("window.close(); 1")
            ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)

    def test_r2_5_no_heading_level_is_skipped_in_any_frame_or_the_options_page(self):
        # R2-5 (C1-6, the lead's ruling of 2026-12-08): counting from the top of the page no heading level is
        # skipped: each frame's title is h1 and its section titles h2 (LEVELS), the no-vault line has none, and the
        # options page's title is h1 and its four groups h2. The parity tests check the same light and dark, and
        # SafariParity in WKWebView.
        seen = {}
        for frame, shown in (("extension-popup-app-not-reachable", "not-reachable"),
                             ("extension-popup-first-connection", "first-connection"),
                             ("extension-popup-vault-locked", "locked"), ("no-vault", "no-vault")):
            state = FED[frame][1] if frame in FED else {"reach": "ok", "status": {"vaults": []}, "check": {"error": 8}}
            popup = self.popup(state, False)
            try:
                wait_shown(popup, shown)
                seen[frame] = popup.eval(HEADINGS)
            finally:
                popup.eval("window.close(); 1")
                ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)
        for frame, (title, view) in FRAMES.items():
            self.mockup(title, False, at=T0)
            data = self.tab.eval(MOCKUP_DATA)
            popup = open_popup(self.chrome, self.id)
            try:
                popup.eval("Date.now = () => %d; 1" % T0)
                popup.eval("window.fed = %s; window.redraw()" % json.dumps(self.ready_state(data)))
                wait_shown(popup, "ready")
                self.go(popup, "matches")
                if view != "matches":
                    self.go(popup, view, len(data["rows"]), data["generated"])
                seen[frame] = popup.eval(HEADINGS)
            finally:
                popup.eval("window.close(); 1")
                ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)
        seen["extension-extension-options"] = self.options(OPTIONS_FED)[2]
        self.assertEqual(seen.pop("no-vault"), [])
        self.assertEqual(sorted(seen), sorted(LEVELS))
        for frame, levels in seen.items():
            self.headings(levels, LEVELS[frame], frame)

    def test_f535_the_first_frames_focus_ring_is_the_mockups(self):
        # F-535: E7-S7d's three frames, light and dark: a keyboard-focused control (36 px buttons included) draws
        # the mockup's ring and corners (6 px), as `.xp :focus-visible` weighs as much as the mockup's rule.
        counted = 0
        for frame, shown in (("extension-popup-app-not-reachable", "not-reachable"),
                             ("extension-popup-first-connection", "first-connection"),
                             ("extension-popup-vault-locked", "locked")):
            title, state = FED[frame]
            for dark in (False, True):
                popup = self.popup(state, dark)
                try:
                    wait_shown(popup, shown)
                    mine = self.rings(popup, "document.querySelector('[data-frame]:not([hidden])')")
                finally:
                    popup.eval("window.close(); 1")
                    ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)
                self.mockup(title, dark)
                counted += self.same_rings(mine, self.rings(self.tab, "document.querySelector('#parity-frame .xp')"),
                                           "%s %s" % (frame, dark))
        self.assertEqual(counted, 8)  # Try Again, Open Larsal, Cancel, Unlock in Larsal: light and dark

    def test_b_larsals_data_shows_as_text_in_every_frame(self):
        # (b), INT-11.22: a title that is an HTML tag, a user name with a script tag, a host with quotes, and the
        # vault's name, code, value, connection and version as markup show as their own text in every frame and
        # the options page: no element is made from them and nothing runs.
        m = MARKUP
        e = summary(1, m["title"], m["username"], code=True, passkey=True)
        half = -(-len(m["code"]) // 2)
        code = m["code"][:half] + "\u2009" + m["code"][half:]
        state = dict(READY, status={"vaults": [dict(VAULT, name=m["vault"])]},
                     page={"url": "https://github.com/login", "host": m["host"]}, replies={
                         "popup.matches": {"entries": [e]}, "popup.recent": {"entries": [e]},
                         "popup.code": {"code": m["code"], "period": 30, "remaining": 20},
                         "popup.get": {"entries": [dict(e, password=m["value"])]},
                         "popup.search": {"entries": [e]}, "popup.generate": {"value": m["value"], "bits": 50}})
        text = lambda page, el: page.eval("document.querySelector(%s).textContent" % json.dumps(el))  # noqa: E731
        popup = self.popup(state, False)
        try:
            wait_shown(popup, "ready")
            self.assertTrue(ext.wait_for(lambda: text(popup, "#codes .code") == code, 10), popup.eval(SHOWN_TEXT))
            self.assertEqual([text(popup, s) for s in ("#vault", "#sub", "#for", "#found .who b", "#found .who small",
                                                        "#codes .xsec", "#recent .who b")],
                             [m["vault"], message(popup, "MI11_21_b", m["host"]), message(popup, "MI11_24", m["host"]),
                              m["title"], m["username"], message(popup, "MI11_27", ISO(m["title"])), m["title"]])
            self.assertEqual(popup.eval("document.getElementById('text').placeholder"), message(popup, "MI11_23", ISO(m["vault"])))
            self.assertEqual(popup.eval(INJECTED), 0)
            popup.eval("document.querySelector('#found .who').click(); 1")
            self.assertTrue(ext.wait_for(lambda: text(popup, "#username") == m["username"], 10))
            popup.eval("document.getElementById('show').click(); 1")
            self.assertTrue(ext.wait_for(lambda: text(popup, "#password") == m["value"], 10))
            self.assertEqual([text(popup, s) for s in ("#entry-title", "#entry-host", "#otp-code", "#passkey-text")],
                             [m["title"], m["host"], code, "%s · %s" % (m["host"], m["username"])])
            self.assertEqual(popup.eval(INJECTED), 0)
            popup.eval("document.getElementById('back').click(); 1")
            popup.eval("(() => { const t = document.getElementById('text'); t.value = 'x';"
                       " t.dispatchEvent(new Event('input')); return 1; })()")
            self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelectorAll('#results .xr').length") == 1, 10))
            self.assertEqual([text(popup, s) for s in ("#results .who b", "#results .who small", "#outside")],
                             [m["title"], m["username"], message(popup, "MI11_43", m["host"])])
            popup.eval("document.querySelector('[data-tab=gen]').click(); 1")
            self.assertTrue(ext.wait_for(lambda: text(popup, "#generated") == m["value"], 10))
            self.assertEqual(popup.eval(INJECTED), 0)
            locked = {"reach": "ok", "check": {"error": 8}, "status": {"vaults": [
                dict(VAULT, name=m["vault"], state="locked"), {"name": m["title"], "state": "locked"}]}}
            popup.eval("window.fed = %s; window.redraw()" % json.dumps(locked))
            wait_shown(popup, "locked")
            self.assertEqual([text(popup, "#locked-title"), text(popup, "#others-text")],
                             [message(popup, "MI11_15", ISO(m["vault"])), message(popup, "MI11_20", ISO(m["title"]))])
            first = dict(FED["extension-popup-first-connection"][1], words=[m["title"], m["username"], m["code"], m["value"]])
            popup.eval("window.fed = %s; window.redraw()" % json.dumps(first))
            wait_shown(popup, "first-connection")
            self.assertEqual(popup.eval("[...document.getElementById('words').children].map((s) => s.textContent)"),
                             [m["title"], m["username"], m["code"], m["value"]])
            self.assertEqual(popup.eval(INJECTED), 0)
        finally:
            popup.eval("window.close(); 1")
            ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)
        page = self.chrome.open("chrome-extension://%s/%s" % (self.id, OPTIONS))
        try:
            # R2-1: Larsal's version (the hello's app) and the extension's are two different texts.
            fed = dict(OPTIONS_FED, version=m["extension"], app=m["version"],
                       status={"vaults": [dict(VAULT, name=m["vault"]), {"name": m["title"], "state": "locked"}]},
                       check={"vaults": [{"id": VAULT_ID, "name": m["vault"], "connection": m["connection"]}]})
            page.eval("window.fed = %s; window.redraw()" % json.dumps(fed))
            status = message(page, "MI11_86", m["version"], m["connection"])
            self.assertTrue(ext.wait_for(lambda: text(page, "#status") == status, 10), text(page, "#status"))
            self.assertEqual(text(page, "#version"), message(page, "MI11_85", m["extension"]))
            self.assertIn(m["vault"], text(page, "#vaults"))
            self.assertIn(m["title"], text(page, "#vaults"))
            self.assertEqual(page.eval(INJECTED), 0)
        finally:
            page.close()

    def test_d_copy_writes_once_in_a_trusted_click_and_never_otherwise(self):
        # (d), INT-11.15: Copy writes only inside a trusted click while its user activation lasts. The copy
        # recorder (never the pasteboard) keeps each write: the value, navigator.userActivation.isActive, and
        # whether it ran inside a trusted click's dispatch. A row's first click asks Larsal (logins.get) and turns
        # the button to MI11-18; the next trusted click writes once. A script's click (with a user gesture), a key
        # event the page sends, and a timer's click write nothing.
        data = {"code": "123456", "generated": "Kq7-mW2!pZ9", "rows": []}
        popup = self.popup(self.ready_state(data), False)
        pw = "Qz8!vK3@rN6#tW1$"
        row = "#found .xr:first-child .copy"
        try:
            wait_shown(popup, "ready")
            self.go(popup, "matches")
            popup.eval("globalThis.copied = []; window.asked = []; 1")
            trusted_click(popup, row)
            self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelector(%s).classList.contains('armed')"
                                                            % json.dumps(row)), 10))
            self.assertEqual(popup.eval("globalThis.copied"), [])
            self.assertEqual(popup.eval("document.querySelector(%s).getAttribute('aria-label')" % json.dumps(row)),
                             message(popup, "MI11_18"))
            self.assertEqual([a[0] for a in popup.eval("window.asked")], ["popup.get"])
            trusted_click(popup, row)
            self.assertTrue(ext.wait_for(lambda: len(popup.eval("globalThis.copied")) == 1, 5))
            self.assertEqual(popup.eval("globalThis.copied"), [{"value": pw, "active": True, "click": True}])
            self.assertEqual(popup.eval("document.querySelector(%s).getAttribute('aria-label')" % json.dumps(row)),
                             message(popup, "MI11_26"))
            for selector in (row, "#recent .copy"):
                popup.eval("document.querySelector(%s).click(); 1" % json.dumps(selector), gesture=True)
            popup.eval("(() => { const b = document.querySelector(%s); b.focus(); for (const type of ['keydown', "
                       "'keypress', 'keyup']) for (const key of ['Enter', ' ']) b.dispatchEvent(new KeyboardEvent(type, "
                       "{ key, code: key === ' ' ? 'Space' : key, bubbles: true, cancelable: true })); return 1; })()"
                       % json.dumps(row), gesture=True)
            popup.eval("new Promise((r) => setTimeout(() => { document.querySelector(%s).click(); r(1); }, 50))"
                       % json.dumps(row), gesture=True)
            time.sleep(0.5)
            self.assertEqual(len(popup.eval("globalThis.copied")), 1)
            # The generator's value is held: each of its two Copy buttons writes it once in a trusted click.
            self.go(popup, "generator", generated=data["generated"])
            for selector in ("[data-view=generator] .out .copy", "[data-view=generator] .gf .copy"):
                trusted_click(popup, selector)
                popup.eval("document.querySelector(%s).click(); 1" % json.dumps(selector), gesture=True)
            time.sleep(0.3)
            self.assertEqual(popup.eval("globalThis.copied")[1:], [{"value": data["generated"], "active": True,
                                                                     "click": True}] * 2)
        finally:
            popup.eval("window.close(); 1")
            ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)

    def test_d_show_reveals_one_value_and_hides_it_again(self):
        # INT-11.28, MI11-38: the entry frame masks the password; Show reveals the one value logins.get gave and
        # the next click hides it again (the mask is the same for every value).
        data = {"code": "123456", "generated": "x", "rows": []}
        popup = self.popup(self.ready_state(data), False)
        try:
            wait_shown(popup, "ready")
            self.go(popup, "matches")
            self.go(popup, "entry")
            shown = lambda: popup.eval("[document.getElementById('password').textContent, "  # noqa: E731
                                       "document.getElementById('show').getAttribute('aria-pressed')]")
            self.assertEqual(shown(), ["•" * 18, "false"])
            popup.eval("document.getElementById('show').click(); 1")
            self.assertTrue(ext.wait_for(lambda: shown() == ["Qz8!vK3@rN6#tW1$", "true"], 5), shown())
            self.assertIn("Qz8!vK3@rN6#tW1$", popup.eval("document.documentElement.textContent"))
            popup.eval("document.getElementById('show').click(); 1")
            self.assertTrue(ext.wait_for(lambda: shown() == ["•" * 18, "false"], 5), shown())
            # R4-1 (C2R3-1): the page's text, not its markup: paint() writes a value as runs of spans, so the markup
            # never holds it as one string, even while it shows (the line above).
            self.assertNotIn("Qz8!vK3@rN6#tW1$", popup.eval("document.documentElement.textContent"))
        finally:
            popup.eval("window.close(); 1")
            ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)

    def test_unlocks_error_1_shows_mi11_103(self):
        # INT-11.26: Larsal's error 1 to `unlock` (S-BRW-10 off: no unlock panel) shows MI11-103 in one line. The
        # test Larsal keeps S-BRW-10 on (its unlock panel), so the reply is fed (see test_05).
        title, state = FED["extension-popup-vault-locked"]
        popup = self.popup(dict(state, replies={"popup.unlock": {"error": 1}}), False)
        try:
            wait_shown(popup, "locked")
            popup.eval("document.getElementById('unlock').click(); 1", gesture=True)
            self.assertTrue(ext.wait_for(lambda: popup.eval("!document.getElementById('unlock-refused').hidden"), 5))
            self.assertEqual(popup.eval("document.getElementById('unlock-refused').textContent"),
                             message(popup, "MI11_103", ISO("Personal")))
            self.assertEqual(popup.eval("window.asked"), [["popup.unlock", {}]])
        finally:
            popup.eval("window.close(); 1")
            ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)

    def test_f539_a_read_that_ends_ended_changes_nothing(self):
        # F-539 (C1 X01, C2 S2): a state read that ends "ended" (the session ended during it) draws nothing: the
        # shown frame stays as it is, not one node or attribute changes, until a read gives a state.
        title, state = FED["extension-popup-vault-locked"]
        popup = self.popup(state, False)
        try:
            wait_shown(popup, "locked")
            popup.eval("window.changes = 0; window.watch = new MutationObserver((l) => { changes += l.length; }); watch"
                       ".observe(document.documentElement, { attributes: true, childList: true, subtree: true, "
                       "characterData: true }); 1")
            # Fifty reads end "ended" (no request in between: each read is fed), then the locked state again; the
            # records are taken at the fiftieth, before any later read draws.
            popup.eval("window.reads = 0; window.fed = { get reach() { if (++reads === 50) { window.seen = ["
                       "changes + watch.takeRecords().length, document.body.dataset.shown]; window.fed = %s; } "
                       "return 'ended'; } }; window.redraw(); 1" % json.dumps(state))
            self.assertTrue(ext.wait_for(lambda: popup.eval("window.seen") is not None, 5))
            self.assertEqual(popup.eval("window.seen"), [0, "locked"])
            self.assertGreaterEqual(popup.eval("window.reads"), 50)
        finally:
            popup.eval("window.close(); 1")
            ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)

    def test_f539_mi11_20_shows_no_hover(self):
        # F-539 (C1 X06): MI11-20 ("Other vaults") is a line with no action (D-INT11-3): under the mouse it draws
        # as it does without it, light and dark.
        title, state = FED["extension-popup-vault-locked"]
        look = "(() => { const s = getComputedStyle(document.getElementById('others')); return [s.backgroundColor, s.color, " \
               "s.borderTopColor, s.cursor, s.boxShadow]; })()"
        for dark in (False, True):
            popup = self.popup(state, dark)
            try:
                wait_shown(popup, "locked")
                before = popup.eval(look)
                # The mouse over it, then over Unlock in Larsal (a control: the mouse does reach the popup).
                over = lambda el: popup.hover(*popup.eval(CENTER % json.dumps(el)))  # noqa: E731
                hovered = "[...document.querySelectorAll(':hover')].map((e) => e.id).filter(Boolean)"
                over("#others")
                time.sleep(0.3)
                self.assertNotIn("others", popup.eval(hovered))
                self.assertEqual(popup.eval(look), before, "dark" if dark else "light")
                over("#unlock")
                self.assertTrue(ext.wait_for(lambda: "unlock" in popup.eval(hovered), 5), popup.eval(hovered))
                over("#others")
                self.assertTrue(ext.wait_for(lambda: "unlock" not in popup.eval(hovered), 5))
                self.assertEqual(popup.eval(look), before, "dark" if dark else "light")
            finally:
                popup.eval("window.close(); 1")
                ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)

    LOCKED = {"reach": "ok", "check": {"error": 8}, "status": {"vaults": [dict(VAULT, state="locked")]}}
    LISTS = "['found', 'recent', 'results', 'codes'].map((id) => document.getElementById(id).textContent)"

    def test_c2r4_1_a_reply_after_the_lock_puts_no_title_back(self):
        # C2R4-1, R4-2's rule for the matches and the recent entries: the popup opens on a page whose one match has no
        # code; popup.matches and popup.recent are held back; the vault locks and the locked frame shows; then the
        # replies come: the page's lists stay empty.
        state = self.ready_state({"code": "123456", "generated": "x", "rows": []})
        popup = open_popup(self.chrome, self.id)
        try:
            popup.eval("(() => { window.late = []; window.fed = %s; for (const [k, v] of [['popup.matches', [%s]], "
                       "['popup.recent', [%s]]]) fed.replies[k] = () => new Promise((r) => late.push(() => r({ entries: v })));"
                       " window.redraw(); return 1; })()" % (json.dumps(state), json.dumps(BOT), json.dumps(GOOGLE)))
            wait_shown(popup, "ready")
            self.assertTrue(ext.wait_for(lambda: popup.eval("late.length") >= 1, 5))
            popup.eval("window.fed = %s; window.redraw(); 1" % json.dumps(self.LOCKED))
            wait_shown(popup, "locked")
            for _ in range(2):  # the second held reply is asked for only after the first came, if at all
                popup.eval("(async () => { while (late.length) late.shift()(); await new Promise((r) => setTimeout(r, 200));"
                           " return 1; })()")
            self.assertEqual(popup.eval(self.LISTS), [""] * 4)
        finally:
            popup.eval("window.close(); 1")
            ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)

    def test_c2r4_3_titles_and_user_names_leave_the_page_on_lock(self):
        # C2R4-3 (b), drop()'s own words ("its summaries"): with the matches, the recent entries and the search's
        # results drawn, the lock empties each list in the page, not only its frame's look.
        data = {"code": "907315", "generated": "x", "rows": [["GitHub", "alex-dev"], ["Netlify", "alex"]]}
        popup = self.popup(self.ready_state(data), False)
        try:
            wait_shown(popup, "ready")
            self.go(popup, "matches")
            self.go(popup, "search", 2)
            self.assertTrue(all(popup.eval(self.LISTS)), popup.eval(self.LISTS))
            popup.eval("window.fed = %s; window.redraw(); 1" % json.dumps(self.LOCKED))
            wait_shown(popup, "locked")
            self.assertEqual(popup.eval(self.LISTS), [""] * 4)
            text = popup.eval("document.documentElement.textContent")
            self.assertEqual([t for t in ("GitHub", "alex-dev", "morgan-labs-ci", "alex.morgan", "Netlify") if t in text], [])
        finally:
            popup.eval("window.close(); 1")
            ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)

    def test_c2r4_2_a_long_host_shows_its_end_beside_the_headers_buttons(self):
        # C2R4-2: a page's host of 60 characters, and one of 212, in each line of the popup that names it: the matches
        # header, "For ‹host›", "No entry for ‹host›", the entry's header, the search's "do not match ‹host›". Every
        # character lies inside the panel, the header's before its buttons, so the real domain (the end) shows.
        ends = """((id, before) => {
          const el = document.getElementById(id) ?? document.querySelector(id);
          const r = document.createRange(), panel = document.querySelector('.xp').getBoundingClientRect();
          r.selectNodeContents(el);
          const edge = before ? document.querySelector(before).getBoundingClientRect().left : panel.right;
          return { text: el.textContent, over: [...r.getClientRects()].filter((b) => b.right > edge + .5).length,
                   wide: [document.documentElement.scrollWidth, document.querySelector('.xp').scrollWidth] };
        })(%s, %s)"""
        for host in ("accounts.google.com.signin.session7f3a9c2e.example.evil.test", "a" * 60 + "." + "b" * 60 + "." + "c" * 60 + ".evil.test"):
            state = self.ready_state({"code": "123456", "generated": "x", "rows": [["GitHub", "alex-dev"]]},
                                     {"url": "https://%s/login" % host, "host": host})
            none = dict(state, replies=dict(state["replies"], **{"popup.matches": {"error": 15}}))
            popup = self.popup(state, False)
            try:
                wait_shown(popup, "ready")
                self.go(popup, "matches")
                seen = [("sub", popup.eval(ends % ('"sub"', '"#head .open"'))), ("for", popup.eval(ends % ('"#for-part .xsec"', "null")))]
                self.go(popup, "entry")
                seen.append(("entry", popup.eval(ends % ('"entry-host"', '"[data-view=entry] .xh .open"'))))
                popup.eval("document.getElementById('back').click(); 1")
                self.go(popup, "search", 1)
                seen.append(("search", popup.eval(ends % ('".help.outside"', "null"))))
            finally:
                popup.eval("window.close(); 1")
                ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)
            popup = self.popup(none, False)
            try:
                wait_shown(popup, "ready")
                self.assertTrue(ext.wait_for(lambda: not popup.eval("document.getElementById('none').hidden"), 5))
                seen.append(("none", popup.eval(ends % ('"none"', "null"))))
            finally:
                popup.eval("window.close(); 1")
                ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)
            for where, got in seen:
                self.assertIn(host, got["text"], where)
                self.assertEqual((got["over"], max(got["wide"])), (0, 360), (where, len(host), got["wide"]))

    def test_c2r4_4_a_code_that_ended_never_shows_again(self):
        # C2R4-4 (probe h3): an entry opened from the search shows its code; Back, and a first click on its Copy password,
        # which holds logins.get's answer; its period ends; opened again, while Larsal's new code is on its way, the old
        # one is nowhere in the popup, neither code.get's nor logins.get's copy of it (so Copy code has nothing old to
        # write); then the new one shows.
        state = self.ready_state({"code": "111222", "generated": "x", "rows": []})
        state["replies"]["popup.search"] = {"entries": [GITHUB]}
        state["replies"]["popup.matches"] = {"error": 15}
        popup = self.popup(state, False)
        shown = "document.getElementById('otp-code').textContent.replace(/\\D/g, '')"
        try:
            wait_shown(popup, "ready")
            self.go(popup, "search", 1)
            popup.eval("document.querySelector('#results .who').click(); 1")
            self.assertTrue(ext.wait_for(lambda: popup.eval(shown) == "111222", 5))
            popup.eval("document.getElementById('back').click(); 1")
            trusted_click(popup, "#results [data-copy=password]")
            self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelectorAll('#results .armed').length") == 1, 5))
            popup.eval("(() => { const now = Date.now; Date.now = () => now.call(Date) + 60000; globalThis.late = []; "
                       "for (const route of ['popup.code', 'popup.get']) window.fed.replies[route] = "
                       "() => new Promise((r) => late.push([route, r])); return 1; })()")
            popup.eval("document.querySelector('#results .who').click(); 1")
            self.assertTrue(ext.wait_for(lambda: popup.eval("late.length") == 2, 5))
            for _ in range(3):  # ticks() draws every 250 ms
                self.assertEqual(popup.eval(shown), "")
                time.sleep(0.3)
            self.assertNotIn("111222", popup.eval("document.documentElement.textContent").replace("\u2009", ""))
            new = {"popup.code": {"code": "333444", "period": 30, "remaining": 20},
                   "popup.get": {"entries": [dict(GITHUB, password="x", code="333444")]}}
            popup.eval("for (const [route, reply] of late) reply((%s)[route]); 1" % json.dumps(new))
            self.assertTrue(ext.wait_for(lambda: popup.eval(shown) == "333444", 5))
        finally:
            popup.eval("window.close(); 1")
            ext.wait_for(lambda: popup_gone(self.chrome, self.id), 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)

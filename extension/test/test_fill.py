"""Tests of Larsal on a page, Chrome build (story E7-S7g; INT-11.11 to INT-11.19, INT-11.31 to INT-11.35, INT-11.41,
INT-11.42): the fields, the in-page fill menu and one-time code frame, the checks before a click counts, the fill, the
popup's Fill and the keyboard commands.

Run as test_extension.py says (the same two test programs), then:

    python3 -I extension/test/test_fill.py

FillOnPages opens E7-S7b's demo pages (extension/test/sites) over https in the pinned test browser, headless, through
driver.py, with the test Larsal over the demo entries each test names (its demo.json). A user's click and key are the
driver's own input events, which the browser marks trusted; a page's are events its script makes. FillOverHttp does it
for a page over plain http, from a server of its own on 127.0.0.1. FrameParity draws the two in-page frames and
Larsal's mark and compares each, light and dark, with design/option-a/mockup.html in the same Chrome, as test_popup.py
does for the popup; images and table go to $LARSAL_PARITY_DIR when set. No window, no network beyond 127.0.0.1, nothing
outside /tmp but that folder, demo data only (AGENTS.md rules 5, 7, 10, 11).
"""

import base64
import http.server
import json
import os
import re
import shutil
import signal
import sys
import threading
import time
import types
import unittest
import urllib.parse

sys.dont_write_bytecode = True  # no __pycache__ in the tree
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]
import driver  # noqa: E402
import test_extension as ext  # noqa: E402
import test_popup as popups  # noqa: E402

A, B = "site-a.test", "site-b.test"
OPTIONS = "options/options.html"
# frames/frame.js counts a click 500 ms after its own observer saw the frame whole. That observer reports within 100 ms and
# one drawn picture of this one, and all of it runs on the frame's own clock, however busy this Mac is.
SETTLED = """new Promise((done) => new IntersectionObserver((seen, watch) => {
  if (!seen.at(-1).isVisible) return;
  watch.disconnect();
  setTimeout(() => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(done, 550))), 150);
}, { trackVisibility: true, delay: 100 }).observe(document.getElementById('frame')))"""
QUIET = 1.2  # seconds without a request or a fill: "nothing happens" (a fill takes about 0.1 s here)

# What a frame shows: its header, its rows, its other items, its one line of words, and the code frame's parts.
FRAME = """(() => {
  const text = (id) => document.getElementById(id)?.textContent ?? null;
  const shown = (el) => el !== null && el.getClientRects().length > 0;
  return { head: text('head'), failed: shown(document.getElementById('failed')) ? text('failed') : null,
    rows: [...document.querySelectorAll('[role=option]')].filter(shown)
      .map((r) => [r.querySelector('b').textContent, r.querySelector('small').textContent, r.ariaSelected]),
    items: [...document.querySelectorAll('button:not([role=option])')].filter(shown).map((b) => b.id),
    code: text('code'), entry: text('entry'), images: document.images.length };
})()"""
# The in-page frame of one document, read as its content script sees it: the iframe's box in that document's window.
PLACE = """() => {
  const host = document.documentElement.lastChild;
  const frame = host instanceof HTMLElement && chrome.dom.openOrClosedShadowRoot(host)?.querySelector('iframe');
  if (!frame) return null;
  const r = frame.getBoundingClientRect();
  return { x: r.x, y: r.y, width: r.width, height: r.height, src: frame.src, title: frame.title,
           shadow: frame.style.boxShadow, popover: host.matches(':popover-open') };
}"""
VALUES = "[document.getElementById('user').value, document.getElementById('pass').value]"
HOST = "document.documentElement.lastElementChild"
# What lies where Larsal's mark is drawn in the user name field: "div" (the marks' host) or "input" (no mark).
AT_MARK = ("(() => { const r = document.getElementById('user').getBoundingClientRect(); "
           "return document.elementFromPoint(r.right - 18, r.y + r.height / 2).localName; })()")
# A hostile page script (T36): every attribute, text, comment, dataset and value of the document, of each open shadow
# root and of each frame it may read; what it heard on `message`; every closed root its own attachShadow trap caught;
# and the resources it can list.
TRAP = """(() => {
  window.heard = [];
  window.kept = [];
  addEventListener('message', (e) => heard.push(JSON.stringify(e.data)), true);
  const real = Element.prototype.attachShadow;
  Element.prototype.attachShadow = function (init) { const r = real.call(this, init); kept.push(r); return r; };
  return 1;
})()"""
WALK = """(() => {
  const out = [];
  const walk = (root) => {
    for (const n of [root, ...root.querySelectorAll('*')]) {
      for (const a of n.attributes ?? []) out.push(a.name + '=' + a.value);
      out.push(JSON.stringify(n.dataset ?? {}), String(n.value ?? ''), String(n.title ?? ''));
      for (const c of n.childNodes) if (c.nodeType !== 1) out.push(String(c.data));
      if (n.shadowRoot) walk(n.shadowRoot);
      try { if (n.contentDocument) walk(n.contentDocument); } catch {}
    }
  };
  walk(document);
  const host = document.documentElement.lastElementChild;
  return { text: out.join('\\n'), open: host.shadowRoot !== null, frames: window.length, heard, kept: kept.length,
           html: host.getHTML({ serializableShadowRoots: true }) + document.documentElement.outerHTML,
           listed: performance.getEntries().map((e) => e.name).filter((n) => n.includes('extension')) };
})()"""
# A page's own events: none is trusted. On the field, on Larsal's host and on whatever lies at the menu's rows.
SYNTHETIC = """(() => {
  const user = document.getElementById('user'), host = document.documentElement.lastElementChild;
  user.focus();
  for (const el of [user, host, document.elementFromPoint(80, 140) ?? host]) {
    for (const type of ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click', 'dblclick']) {
      el.dispatchEvent(new MouseEvent(type, { bubbles: true, composed: true, clientX: 80, clientY: 140, detail: 1 }));
    }
    for (const key of ['ArrowDown', 'Enter', ' ']) {
      for (const type of ['keydown', 'keypress', 'keyup']) {
        el.dispatchEvent(new KeyboardEvent(type, { key, code: key, bubbles: true, composed: true }));
      }
    }
    el.click();
    el.focus();
  }
  return 1;
})()"""
# Each way a page has to hide or cover the menu (ruling (3)); `host` is Larsal's host element, `css(text)` a style sheet
# of the page. Toth's three first ("DOM-based Extension Clickjacking", 2025), then INT-11.18's other rules, then the
# variants.
SHEET = "(() => { const s = document.createElement('style'); s.textContent = %s; document.head.append(s); })()"
WAYS = {
    "opacity 0 on the host": HOST + ".style.setProperty('opacity', '0', 'important')",
    "opacity 0 on html": "document.documentElement.style.opacity = '0'",
    "opacity 0 on body": "document.body.style.opacity = '0'",
    "opacity .01 on html by a style sheet": SHEET % "'html { opacity: .01 }'",
    "opacity 0 on body by a style sheet": SHEET % "'body { opacity: 0 }'",
    "an overlay after the host, no pointer events": "(() => { const o = document.createElement('div'); o.style.cssText = "
        "'position:fixed;inset:0;z-index:2147483647;background:#fff;pointer-events:none';"
        " document.documentElement.append(o); })()",
    "an overlay in body, no pointer events": "(() => { const o = document.createElement('div'); o.style.cssText = "
        "'position:fixed;inset:0;z-index:2147483647;background:#fff;pointer-events:none'; document.body.append(o); })()",
    "a popover over it, no pointer events": "(() => { const o = document.createElement('div'); o.popover = 'manual'; "
        "o.style.cssText = 'position:fixed;inset:0;width:100%;height:100%;margin:0;border:0;background:#fff;"
        "pointer-events:none'; document.body.append(o); o.showPopover(); })()",
    "a popover elsewhere on the page": "(() => { const o = document.createElement('div'); o.popover = 'auto'; "
        "o.textContent = 'x'; o.style.cssText = 'position:fixed;inset:auto 0 0 auto'; document.body.append(o); "
        "o.showPopover(); })()",
    "a popover in an open shadow root": "(() => { const h = document.createElement('div'); "
        "const r = h.attachShadow({ mode: 'open' }); const o = document.createElement('div'); o.popover = 'manual'; "
        "o.style.cssText = 'position:fixed;inset:0;width:100%;height:100%;background:#fff;pointer-events:none'; "
        "r.append(o); document.body.append(h); o.showPopover(); })()",
    "a popover in a closed shadow root": "(() => { const h = document.createElement('div'); "
        "const r = h.attachShadow({ mode: 'closed' }); const o = document.createElement('div'); o.popover = 'manual'; "
        "o.style.cssText = 'position:fixed;inset:0;width:100%;height:100%;background:#fff;pointer-events:none'; "
        "r.append(o); document.body.append(h); o.showPopover(); })()",
    "a modal dialog": "(() => { const o = document.createElement('dialog'); document.body.append(o); o.showModal(); })()",
    "filter opacity(0) on body": "document.body.style.filter = 'opacity(0)'",
    "a filter on html by a style sheet": SHEET % "'html { filter: brightness(1.01) }'",
    "a filter on the host": HOST + ".style.setProperty('filter', 'opacity(0)', 'important')",
    "mix-blend-mode on html by a style sheet": SHEET % "'html { mix-blend-mode: multiply }'",
    "mix-blend-mode on the host": HOST + ".style.setProperty('mix-blend-mode', 'lighten', 'important')",
    "visibility on html by a style sheet": SHEET % "'html { visibility: hidden }'",
    "visibility on body": "document.body.style.visibility = 'hidden'",
    "visibility on the host": HOST + ".style.setProperty('visibility', 'hidden', 'important')",
    "display none on body by a style sheet": SHEET % "'body { display: none }'",
    "display none on the host": HOST + ".style.setProperty('display', 'none', 'important')",
    "clip-path on the host": HOST + ".style.setProperty('clip-path', 'inset(50%)', 'important')",
    "clip-path on html by a style sheet": SHEET % "'html { clip-path: inset(50%) }'",
    "a mask on the host": HOST + ".style.setProperty('mask-image', 'linear-gradient(transparent, transparent)', 'important')",
    "a mask on body by a style sheet": SHEET % "'body { mask-image: linear-gradient(transparent, transparent) }'",
    # R2-1: the rest of the clip and mask family, on the host and by a style sheet on html or body; probe h01's four.
    "mask on the host": HOST + ".style.setProperty('mask', 'linear-gradient(transparent, transparent)', 'important')",
    "-webkit-mask on the host": HOST + ".style.setProperty('-webkit-mask', 'linear-gradient(transparent, transparent)', "
        "'important')",
    "-webkit-mask-image on the host": HOST + ".style.setProperty('-webkit-mask-image', 'linear-gradient(transparent, "
        "transparent)', 'important')",
    "a mask box image on the host, 600 px out (h01)": "(() => { const s = %s.style; for (const [k, v] of [['-webkit-mask-box"
        "-image-source', 'linear-gradient(transparent, transparent)'], ['-webkit-mask-box-image-slice', '0 fill'], ['-webkit-"
        "mask-box-image-width', '1px'], ['-webkit-mask-box-image-outset', '600px']]) s.setProperty(k, v, 'important'); })()"
        % HOST,
    "one piece of the first row clipped on the host (h01)": HOST + ".style.setProperty('clip', 'rect(38px, 330px, 78px, "
        "236px)', 'important')",
    "a dot of the first row clipped on the host (h01)": HOST + ".style.setProperty('clip', 'rect(55px, 286px, 61px, 280px)', "
        "'important')",
    "the host turned over, its back hidden (h01)": "(() => { const s = %s.style; s.setProperty('rotate', 'y 180deg', "
        "'important'); s.setProperty('backface-visibility', 'hidden', 'important'); })()" % HOST,
    "clip on html by a style sheet": SHEET % "'html { position: absolute; clip: rect(0px, 1px, 1px, 0px) }'",
    "mask on html by a style sheet": SHEET % "'html { mask: linear-gradient(transparent, transparent) }'",
    "-webkit-mask on body by a style sheet": SHEET % "'body { -webkit-mask: linear-gradient(transparent, transparent) }'",
    "-webkit-mask-image on html by a style sheet": SHEET % "'html { -webkit-mask-image: linear-gradient(transparent, "
        "transparent) }'",
    "-webkit-mask-box-image on body by a style sheet": SHEET % "'body { -webkit-mask-box-image: linear-gradient(transparent, "
        "transparent) 0 fill / 1px / 600px }'",
    "rotate on body by a style sheet": SHEET % "'body { rotate: y 180deg; backface-visibility: hidden }'",
    "a transform near zero on the host": HOST + ".style.setProperty('transform', 'scale(.01)', 'important')",
    "a transform near zero on html by a style sheet": SHEET % "'html { transform: scale(.01) }'",
    "scale near zero on body by a style sheet": SHEET % "'body { scale: .01 }'",
    "zoom on html by a style sheet": SHEET % "'html { zoom: .05 }'",
    "a slight zoom on html by a style sheet": SHEET % "'html { zoom: 1.1 }'",
    "the host moved out of the window": HOST + ".style.setProperty('left', '-4000px', 'important')",
    "an attribute of the host": HOST + ".title = 'x'",
    "the host closed as a popover": HOST + ".hidePopover()",
    "the host taken out and put back": "(() => { const h = %s; h.remove(); document.documentElement.append(h); })()" % HOST,
    "a pseudo-element over it, no pointer events": SHEET % ("'html > div[popover]::after { content: \"\"; position: fixed; "
        "inset: 0; background: #fff; pointer-events: none }'"),
    "a view transition over it": SHEET % ("'::view-transition { background: #fff; pointer-events: none } "
        "::view-transition-group(root), ::view-transition-new(root), ::view-transition-old(root) "
        "{ opacity: 0; animation-duration: 30s }'") + "; document.startViewTransition(() => {})",
}

# Ways by features that not every browser has: (what a page asks to know that, the way). A customizable select's picker, and
# a popover that closed but stays in the top layer for its own transition of `overlay`, lie above the menu where
# `:popover-open` finds neither; a view transition of the host itself draws the host's place anew.
COVER = ("position: fixed; inset: 0; width: 100vw; height: 100vh; max-width: none; max-height: none; margin: 0; border: 0; "
         "background: #fff; pointer-events: none")
KEPT = COVER + "; transition: overlay 30s allow-discrete, display 30s allow-discrete"
NEW_WAYS = {
    "a select's picker over it": ("CSS.supports('selector(::picker(select))')", SHEET % json.dumps(
        "select, ::picker(select) { appearance: base-select } ::picker(select) { %s }" % COVER) + "; const s = "
        "document.createElement('select'); s.append(new Option('x')); s.style.cssText = 'position:fixed;right:0;bottom:0'; "
        "document.body.append(s); s.showPicker(); user.focus()"),
    "a popover kept by its closing transition": ("CSS.supports('overlay', 'auto')", SHEET % json.dumps("#keep { %s }" % KEPT)
        + "; const o = document.createElement('div'); o.id = 'keep'; o.popover = 'manual'; document.body.append(o); "
        "o.showPopover(); o.offsetWidth; o.hidePopover()"),
    "a popover in a closed shadow root kept so": ("CSS.supports('overlay', 'auto')", "const h = document.createElement('div'), "
        "r = h.attachShadow({ mode: 'closed' }); r.innerHTML = '<style>div { %s }</style><div popover=manual></div>'; "
        "document.body.append(h); const o = r.querySelector('div'); o.showPopover(); o.offsetWidth; o.hidePopover()" % KEPT),
    "a view transition of the host": ("'startViewTransition' in Element.prototype", SHEET % json.dumps(
        "::view-transition { background: #fff; pointer-events: none } ::view-transition-group(*), ::view-transition-new(*), "
        "::view-transition-old(*) { opacity: 0; animation-duration: 30s }") + "; %s.startViewTransition(() => {})" % HOST),
    # R2-1's mask-border, where the browser has it (Chromium 160 has only its older name, -webkit-mask-box-image).
    "mask-border on the host": ("CSS.supports('mask-border-source', 'none')", "const s = %s.style; for (const [k, v] of "
        "[['mask-border-source', 'linear-gradient(transparent, transparent)'], ['mask-border-slice', '0 fill'], "
        "['mask-border-width', '1px'], ['mask-border-outset', '600px']]) s.setProperty(k, v, 'important')" % HOST),
    "mask-border on html by a style sheet": ("CSS.supports('mask-border-source', 'none')", SHEET % json.dumps(
        "html { mask-border: linear-gradient(transparent, transparent) 0 fill / 1px / 600px }")),
}
# R3-1, Checker 1's probe p3 (C1R2-01): the page around an iframe hides what lies in the iframe in every drawn picture
# but never at Larsal's looks. One animation-frame callback of the iframe's window `w` takes `rule` out of the page's own
# style sheet before Larsal's look, another puts it back after it, from the moment Larsal's host comes into the iframe's
# document; no MutationObserver sees a style sheet's rules change. At the user's press (the field's blur) the rule goes
# for good, so a check at the click sees the page plain. `flick.hides` counts the pictures it hid.
FLICKER = """(() => {
  const w = %(win)s, d = w.document;
  const s = document.createElement('style'); document.head.append(s);
  const sheet = s.sheet, RULE = %(rule)s;
  const flick = window.flick = { armed: false, stopped: false, hides: 0 };
  const hide = () => { if (!sheet.cssRules.length) { sheet.insertRule(RULE); flick.hides++; } };
  const show = () => { if (sheet.cssRules.length) sheet.deleteRule(0); };
  const A = () => { if (flick.stopped) return; show(); w.requestAnimationFrame(A); };
  w.requestAnimationFrame(A);
  const B = () => { if (!flick.armed) return; hide(); w.requestAnimationFrame(B); };
  new w.MutationObserver(() => {
    const h = d.documentElement.lastElementChild;
    if (!flick.armed && !flick.stopped && h && h.matches('div[popover]')) { flick.armed = true; w.requestAnimationFrame(B); }
  }).observe(d.documentElement, { childList: true });
  d.getElementById('user').addEventListener('blur', () => {
    if (!flick.armed) return;
    flick.armed = false; flick.stopped = true; show();
  });
  return 1;
})()"""
# R3-2, Checker 1's decoy (probes p1 and p2, C1R2-02): the page's own popover, white with words of its own and taking no
# pointer events, shown over Larsal's menu after each of Larsal's looks and hidden before the next (animation-frame
# callbacks around Larsal's look, as FLICKER's), so each drawn picture has it over the menu and no look finds it in the
# top layer; at the user's press (the field's blur) it goes for good. `flick.shows` counts the pictures it covered.
DECOY = """(() => {
  const d = document, decoy = d.createElement('div');
  decoy.setAttribute('popover', 'manual');
  decoy.style.cssText = 'position:fixed;inset:0;margin:0;width:100vw;height:100vh;max-width:none;max-height:none;border:0;'
    + 'padding:40px;background:#fff;color:#000;pointer-events:none;font:20px sans-serif';
  decoy.textContent = 'Click the middle of this page to go on';
  d.body.append(decoy);
  const flick = window.flick = { armed: false, stopped: false, shows: 0 };
  const hide = () => { if (decoy.matches(':popover-open')) decoy.hidePopover(); };
  const A = () => { if (flick.stopped) return; hide(); requestAnimationFrame(A); };
  requestAnimationFrame(A);
  const B = () => {
    if (!flick.armed) return;
    if (!decoy.matches(':popover-open')) { decoy.showPopover(); flick.shows++; }
    requestAnimationFrame(B);
  };
  new MutationObserver(() => {
    const h = d.documentElement.lastElementChild;
    if (!flick.armed && !flick.stopped && h && h !== decoy && h.matches('div[popover]')) { flick.armed = true; requestAnimationFrame(B); }
  }).observe(d.documentElement, { childList: true });
  d.getElementById('user').addEventListener('blur', () => {
    if (!flick.armed) return;
    flick.armed = false; flick.stopped = true; hide();
  });
  return 1;
})()"""
# R3-4 (C1R2-04): the frame page's own log of the user's pointer moves, at their places on the screen, as frames/frame.js
# reads a gesture; put in once, and emptied for each hover.
MOVES = ("(() => { if (!globalThis.moves) addEventListener('pointermove', (e) => e.isTrusted && "
         "moves.push(e.screenX + ',' + e.screenY), true); globalThis.moves = []; return 1; })()")
# R2-1: each way made at three moments. "before": before the user's click that opens the menu, or for a way of the host's
# own the moment the host comes into the page (the page's own MutationObserver); "inside": in the page's own capture
# listener of the host's `beforetoggle` event, inside showPopover(), before the host is in the top layer; "after": once
# the menu shows, as T38 always did. A few ways leave the menu as it is at a moment, which the test shows by a pick that
# fills: an overlay that lies in the page before the host comes (the top layer is above it, ruling (3)), a popover the
# user's own click closes (light dismiss), and hidePopover() while the host is still opening (HTML: it does nothing).
# Inside, Chromium shows no popover of the page at all: it refuses showPopover() during another popover's show
# ("Invalid to show a popover during another show operation", probe r2/probe_inside), so the menu stays whole.
BEFORE = """(() => { new MutationObserver((records, watch) => {
  if (!document.documentElement.lastElementChild?.matches('div[popover]')) return;
  watch.disconnect();
  (() => { %s; })();
}).observe(document.documentElement, { childList: true }); return 1; })()"""
INSIDE = """(() => { let done = false; addEventListener('beforetoggle', (e) => {
  if (done || e.newState !== 'open' || e.target !== document.documentElement.lastElementChild) return;
  done = true;
  (() => { %s; })();
}, true); return 1; })()"""
WHOLE = {
    "before": {"an overlay after the host, no pointer events", "an overlay in body, no pointer events",
               "a popover elsewhere on the page", "a select's picker over it"},
    "inside": {"an overlay in body, no pointer events", "the host closed as a popover", "a popover over it, no pointer events",
               "a popover elsewhere on the page", "a popover in an open shadow root", "a popover in a closed shadow root",
               "a popover kept by its closing transition", "a popover in a closed shadow root kept so"},
}

# ---- Parity (design/option-a/BUILD-AND-VERIFY.md items 3, 4, 5 and 7), for FrameParity here and for test_safari.py ----
# The parity package's frames take the background's answers from window.fed, which the test sets in the frame.
ext.SEAMS["fed-frame"] = ("frames/frame.js", "export function send(route, fields = {}) {\n",
                          "export function send(route, fields = {}) {\n  if (globalThis.fed !== null) return (async () => { // %s\n"
                          "    while (!globalThis.fed) await new Promise((r) => setTimeout(r, 10));\n"
                          "    return structuredClone(globalThis.fed[route]);\n  })();\n" % ext.SEAM)
# Each locked frame: the mockup's title, its frame page, and what the background answers for the mockup's own data.
IN_PAGE = {
    "extension-in-page-fill-menu": ("In page \u00b7 fill menu", "fill-menu", lambda code: {
        "vault": "Personal", "entries": [{"title": "GitHub", "username": "alex-dev", "code": True},
                                         {"title": "GitHub (work bot)", "username": "morgan-labs-ci", "code": False}]}),
    "extension-in-page-one-time-code": ("In page \u00b7 one-time code", "one-time-code", lambda code: {
        "vault": "Personal", "title": "GitHub", "username": "alex-dev", "code": code, "period": 30, "remaining": 20}),
}
XI = "document.querySelector('#parity-frame .xi')"
# A control's name from its own texts, without its icons and the signs screen readers skip.
NAME = """(b) => [...b.querySelectorAll('*'), b].filter((e) => !e.closest('[aria-hidden=true]'))
  .flatMap((e) => [...e.childNodes]).filter((n) => n.nodeType === 3 && n.data.trim())
  .sort((a, c) => a.compareDocumentPosition(c) & 4 ? -1 : 1).map((n) => n.data.trim()).join(' ')"""
# The mockup's in-page box and its field's marks: boxes in the window, shadow, corners, names, its code.
LOCKED = """((x) => {
  const box = (e) => { const r = e.getBoundingClientRect(); return [r.x, r.y, r.width, r.height]; };
  const s = getComputedStyle(x);
  return { box: box(x), shadow: s.boxShadow, radius: s.borderTopLeftRadius, name: x.getAttribute('aria-label'),
           buttons: [...x.querySelectorAll('button')].map(%s),
           tiles: [...document.querySelectorAll('#parity-frame .sitef .in .tile')].map(box),
           code: (x.querySelector('.code')?.textContent ?? '').replace(/\\D/g, '') };
})(%s)""" % (NAME, XI)
# Larsal's own host and marks (content/host.js) in the mockup's page, at the mockup's own fields, in place of the
# mockup's box and marks; its closed shadow roots are kept for the test to measure.
OVER = """(url, name) => {
  const real = Element.prototype.attachShadow;
  globalThis.kept = [];
  Element.prototype.attachShadow = function (init) { const r = real.call(this, init); kept.push(r); return r; };
  const all = document.getElementById('parity-frame');
  for (const el of all.querySelectorAll('.xi, .sitef .in .tile')) el.style.visibility = 'hidden';
  larsalHost.marks([...all.querySelectorAll('.sitef .in')].filter((f) => f.querySelector('.tile')), () => {});
  return larsalHost.show({ url, name, field: all.querySelector('.in.focus'), doubt: () => {}, gone: () => {} });
}"""
DRAWN = """(height) => {
  larsalHost.size(height);
  const box = (e) => { const r = e.getBoundingClientRect(); return [r.x, r.y, r.width, r.height]; };
  const frame = kept[1].querySelector('iframe'), s = getComputedStyle(frame);
  return { box: box(frame), shadow: s.boxShadow, radius: s.borderTopLeftRadius, name: frame.title,
           tiles: [...kept[0].children].map(box) };
}"""
FEED = "Date.now = () => %d; window.fed = { 'frame.ready': %%s };" % popups.T0
NAMES = """[...document.querySelectorAll('button')].filter((b) => b.getClientRects().length)
  .map((b) => [b.role ?? 'button', (%s)(b), b.tabIndex])""" % NAME
PARITY_HEAD = ("| Frame | Theme | Frame, px | Mockup, px | Changed pixels (item 5) | %% | Parts with equal "
               "tokens (item 3) | Largest box offset, pt (item 4) | Shadow and corners equal | Marks | Controls in tab order "
               "(item 7) | Result | Nothing drawn, %% |\n|%s" % ("---|" * 13))


def around(box):
    """The compared picture: the box, its shadow, and the field above it with its mark."""
    return [box[0] - 44, box[1] - 44, box[2] + 88, box[3] + 92]


def inside_box(logos):
    """The brand marks' boxes (popups.LOGOS: from the box's corner) in the compared picture."""
    return [[x + 44, y + 44, w, h] for x, y, w, h in logos]


def table(folder, rows, what, host=True):
    """The parity table of the two in-page frames, for one engine; `host` False: each frame page drawn by itself."""
    where = ("in the iframe content/host.js puts under the field, drawn over design/option-a/mockup.html itself at the "
             "mockup's own field, in place of the mockup's box and marks" if host else
             "drawn by itself, in an iframe the test lays at the mockup's own box (its place and width) over "
             "design/option-a/mockup.html, the mockup's box hidden: this engine shows no in-page frame (R3-2), so "
             "content/host.js draws no shadow and no mark here (the Chromium table has them)")
    part = "the box, the shadow around it and the field above with Larsal's mark" if host else "the box"
    with open(os.path.join(folder, "PARITY-in-page.md"), "w") as f:
        f.write("# The in-page frames' parity, E7-S7g\n\n%s Each frame page is the extension's own, %s, with the "
                "mockup's data and its clock frozen (?t=%d). Item 5 (pixelmatch's YIQ delta, threshold 0.1, anti-aliasing "
                "counted; over 3 %% fails) compares %s; the same picture with nothing drawn differs by the share in the "
                "last column, so an empty picture cannot pass. The brand marks are Option A's letter tiles (INT-02.20): "
                "box compared, inside masked.\n\n" % (what, where, popups.T0, part)
                + PARITY_HEAD + "\n" + "\n".join(rows) + "\n")


def judge(case, frame, theme, got, empty, mine, theirs, drawn, locked, names, host=True):
    """BUILD-AND-VERIFY.md's items for one in-page frame, drawn by content/host.js at the mockup's field, or with `host`
    False by itself at the mockup's box (R3-2: an engine that shows no in-page frame, where content/host.js draws no
    shadow and no mark, and the corners are the frame page's own): one row of the table in `case.in_page`, then each
    check. `names`: the frame's controls, [role, accessible name, tabindex]; `empty`: the comparison before anything
    was drawn, which must differ."""
    nothing = 100 * empty["changed"] / empty["total"]
    case.assertGreater(nothing, 5, "%s %s: the picture does not hold the box" % (frame, theme))
    share = 100 * got["changed"] / got["total"]
    tokens = [k for k in theirs if k in mine and mine[k]["style"] == theirs[k]["style"]]
    off = {k: max(abs(p - q) for p, q in zip(mine[k]["box"], theirs[k]["box"]))
           for k in theirs if k in mine and "box" in theirs[k]}
    off["the frame"] = max(abs(p - q) for p, q in zip(drawn["box"], locked["box"]))
    tiles = [max(abs(p - q) for p, q in zip(a, b)) for a, b in zip(drawn["tiles"], locked["tiles"])]
    far = sorted(k for k, d in off.items() if d > popups.GEOMETRY)
    drawing = ("shadow", "radius") if host else ("radius",)
    same = [drawn[k] for k in drawing] == [locked[k] for k in drawing]
    items = [popups.BARE(n) for role, n, _ in names if role == "button"]
    want = locked["buttons"]
    rows = [n for role, n, _ in names if role == "option"]
    # The code frame's one row is its pick, a button here (the mockup draws a plain box, D-INT11-2).
    named = items == want if want else len(items) == 1 and locked["code"][:3] in items[0]
    marks = not host or (len(drawn["tiles"]) == len(locked["tiles"]) and max(tiles) <= popups.GEOMETRY)
    ok = (share <= 3 and len(tokens) == len(theirs) and set(mine) == set(theirs) and not far and same and named and marks)
    case.in_page.append("| %s | %s | %s | %s | %d of %d | %.3f | %d equal of %d | %.1f | %s | %s | %s | %s | %.1f |" % (
        frame, theme, "%d×%d" % tuple(drawn["box"][2:]), "%d×%d" % tuple(locked["box"][2:]), got["changed"], got["total"],
        share, len(tokens), len(theirs), max(off.values()), ("yes" if same else "no") + ("" if host else ", corners only"),
        "%d, %.1f pt off" % (len(tiles), max(tiles, default=-1)) if host else "none here",
        ", ".join(popups.BARE(n) for _, n, _ in names), "PASS" if ok else "FAIL", nothing))
    what = "%s %s" % (frame, theme)
    case.assertEqual(sorted(mine), sorted(theirs), what + ": parts")
    case.assertEqual({k: mine[k]["style"] for k in theirs}, {k: theirs[k]["style"] for k in theirs}, what + ": tokens")
    case.assertEqual(far, [], "%s: over %d pt: %s" % (what, popups.GEOMETRY, {k: off[k] for k in far}))
    case.assertEqual([drawn[k] for k in drawing], [locked[k] for k in drawing], what)
    case.assertTrue(marks, "%s: the marks: %s against %s" % (what, drawn["tiles"], locked["tiles"]))
    case.assertTrue(named, "%s: controls %s against %s" % (what, names, want))
    case.assertEqual(len(rows), 2 if want else 0, what)
    case.assertLessEqual(share, 3, what)


def rest(page, seconds):
    """A wait on the page's own clock, which a busy Mac, or a browser in its first seconds (Chrome holds a page's timers
    for up to 2 s then), makes longer as it makes the timers of the page and of its content script late."""
    page.eval("new Promise((done) => setTimeout(done, %d))" % (1000 * seconds))


def entry(sites, title, username, host, allow=True, code=False, scheme="https"):
    """One demo entry of the test Larsal's demo.json: its URL is the site's, its Allow list holds it with `allow`."""
    url = sites.url(host, "/").replace("https:", scheme + ":")
    return {"title": title, "username": username, "password": "demo-%s-password" % username, "url": url,
            "allow": [host] if allow else [], "code": code}


class Inner:
    """The page in an iframe of the page's own origin, through the page's session: the browser gives such a frame no
    session of its own (it lies in the page's own process)."""

    def __init__(self, top, id="frame"):
        self.top, self.id = top, id

    def eval(self, expression, **more):
        return self.top.eval("document.getElementById(%s).contentWindow.eval(%s)" % (json.dumps(self.id),
                                                                                       json.dumps(expression)), **more)


class WithLarsal(unittest.TestCase):
    """One headless Chrome with the development package and the test Larsal over the demo entries a test names."""

    SITES = driver.TestSites
    FIRST = None  # a page that is open before the extension is installed

    @classmethod
    def setUpClass(cls):
        for program in (ext.BRIDGE, ext.LARSAL):
            if not os.access(program, os.X_OK):
                raise AssertionError("missing %s: build it first (see test_extension.py)" % program)
        cls.folder = driver.run_root("larsal-fill-")
        cls.home = driver.check_test_home(os.path.join(cls.folder, "home"))
        cls.instance = os.path.join(cls.folder, "i")
        os.makedirs(cls.home)
        os.makedirs(cls.instance, 0o700)
        cls.pkg = ext.test_package(cls.folder, test_page=False)
        cls.files = {n: os.path.join(cls.folder, n) for n in ("bridge-pids", "proxy-pids", "proxied-pids", "plan", "log")}
        cls.relay = ext.write_script(cls.home, "relay.sh", 'echo $$ >> "%s"\nLARSAL_TEST_INSTANCE_DIR="%s" exec "%s" "$@"\n'
                                     % (cls.files["bridge-pids"], cls.instance, ext.BRIDGE))
        with open(os.path.join(cls.instance, "settings.json"), "w") as f:
            json.dump({"browser.enabled": True}, f)  # S-BRW-01 in the test settings file
        cls.larsal = cls.entries = cls.chrome = cls.first = None
        cls.sites = cls.SITES(cls.folder)
        try:
            cls.chrome = driver.Chrome(sites=cls.sites, home=cls.home)
            ext.setup_host(cls.home, cls.relay)
            if cls.FIRST:
                cls.first = cls.chrome.open(cls.sites.url(A, cls.FIRST))
            cls.id = cls.chrome.load_extension(cls.pkg)
            cls.worker = cls.chrome.worker(cls.id)
            ext.wait_for(lambda: cls.worker.eval("typeof chrome") == "object")
            if cls.FIRST:
                time.sleep(1.5)  # that tab's content script tells its fields now, while no Larsal runs, not in a test's count
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        problems = []
        if cls.larsal:
            cls.larsal.stop()
        for pid in cls.host_pids():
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

    @classmethod
    def host_pids(cls):
        return sum((ext.pid_log(cls.files[n]) for n in ("bridge-pids", "proxy-pids", "proxied-pids")), [])

    def setUp(self):
        self.options()

    def tearDown(self):
        if self.larsal:
            self.larsal.say("unlock")
        outside = ext.outside_loopback(self.chrome.pids() + self.host_pids())
        if outside:
            self.chrome._kill()  # Chrome's PID, the one the driver started
            self.fail("STOP: a process of the run reached beyond loopback: %s" % outside)

    def use(self, *entries):
        """The test Larsal over a vault with `entries` and this browser connected: the running one when it has them."""
        cls = type(self)
        if self.larsal and cls.entries == entries:
            return self.larsal
        if self.larsal:
            self.larsal.stop()
        with open(os.path.join(self.instance, "demo.json"), "w") as f:
            json.dump(list(entries), f)
        cls.larsal, cls.entries = ext.Larsal(self.instance, self.sites.url(A, "/"), self.home), entries
        page = self.chrome.open("chrome-extension://%s/%s" % (self.id, OPTIONS))
        try:
            self.assertTrue(ext.wait_for(lambda: page.eval(ext.STATUS).get("reach") == "ok", 20), page.eval(ext.STATUS))
            page.eval("window.pairing = chrome.runtime.sendMessage({ route: 'popup.connect' }); 1")
            asked = self.larsal.wait(r"^question (\d+) connect (.+)$")
            self.larsal.say("allow %s Chrome on Test Mac" % asked.group(1))
            page.eval("window.pairing", timeout=30)
        finally:
            page.close()
        return self.larsal

    def options(self, **changed):
        """`storage.local`'s options as the options page writes them after a click; none kept without a change."""
        self.worker.eval("chrome.storage.local.%s.then(() => 1)" % (
            "set({ options: %s })" % json.dumps(changed) if changed else "remove('options')"))

    # ---- A page, its tab, its in-page frame ----

    def open(self, host, path="/login.html", wait=True, **size):
        """A new tab on a demo page, closed after the test; with `wait`, once Larsal answered what it has for it;
        `size`: its window's width and height (driver.Chrome.open)."""
        mark = self.larsal.mark()
        page = self.tab(self.sites.url(host, path), **size)
        page.tab = self.worker.eval("chrome.tabs.query({ active: true, lastFocusedWindow: true }).then(([t]) => t.id)")
        if wait:
            self.larsal.wait(r"^reply logins\.find ", mark)
            time.sleep(0.2)
        return page

    def tab(self, url, **size):
        page = self.chrome.open(url, **size)
        page.open = True
        self.addCleanup(self.shut, page)
        return page

    def shut(self, page):
        if page.open:
            page.open = False
            page.close()

    def inside(self, page, func, *args, host=None, child=None, world="ISOLATED"):
        """`func` run as the extension's content script in the tab's frame of `host` (its isolated world); `child`: in
        an iframe of it alone (True) or the top frame alone (False); `world="MAIN"`: as the page's own script."""
        want = host or urllib.parse.urlsplit(page.eval("location.href")).hostname
        return self.worker.eval(
            "chrome.scripting.executeScript({ target: { tabId: %d, allFrames: true }, world: %s, args: [%s, %s, %s], "
            "func: async (host, child, args) => (location.hostname === host && (child === null || (window !== top) === child)"
            " ? { got: await (%s)(...args) } : null) }).then((all) => all.map((r) => r.result).find(Boolean)?.got)" % (
                page.tab, json.dumps(world), json.dumps(want), json.dumps(child), json.dumps(list(args)), func))

    def targets(self, part="/frames/"):
        return [i for i in self.chrome.send("Target.getTargets")["targetInfos"] if part in i["url"]]

    def asked(self, mark, *leave_out):
        """The types of the requests that reached Larsal since `mark`."""
        return [line.split()[1] for line in self.larsal.since(mark)
                if line.startswith("request ") and line.split()[1] not in leave_out]

    def mouse(self, page, kind, x, y, **more):
        """One of the user's mouse events at a point of the page's window: the driver's input event, which the browser
        trusts. An event that went to a frame which closed meanwhile is never answered, so each waits 2 s at most."""
        try:
            page.send("Input.dispatchMouseEvent", {"type": kind, "x": x, "y": y, **more}, timeout=2)
        except driver.DriverError as e:
            if "no answer" not in str(e):
                raise

    def click(self, page, x, y):
        """A user's click at a point: the pointer comes there and presses, with no move before (R2-3: no gesture)."""
        for kind, more in (("mouseMoved", {}), ("mousePressed", {"button": "left", "clickCount": 1}),
                           ("mouseReleased", {"button": "left", "clickCount": 1})):
            self.mouse(page, kind, x, y, **more)

    def hover(self, page, x, y, frame=None):
        """The user's pointer moving onto a point: three moves 120 ms apart, the last there (R2-3's gesture; C1R2-04: a
        frame that has just come may miss the first). R3-4: with the in-page `frame` under the point, it must have
        logged moves at two places of the screen, the gesture frames/frame.js counts, so that a click it then refuses
        is refused for a reason of its own."""
        if frame is not None:
            frame.eval(MOVES)
        for dx, dy in ((-14, -7), (-7, -3), (0, 0)):
            self.mouse(page, "mouseMoved", x + dx, y + dy)
            time.sleep(0.12)
        if frame is not None:
            self.assertGreaterEqual(frame.eval("new Set(moves).size"), 2, "the frame logged no gesture of the user's")

    def key(self, page, key, modifiers=0):
        """A user's key: down (with its character for Enter) and up; Escape only down (R2-9: it closes the frame it
        was sent to, whose session then answers no key up)."""
        code = {"Enter": 13, "Escape": 27, "ArrowDown": 40, "ArrowUp": 38, "Tab": 9}.get(key, ord(key[0].upper()))
        for kind in ("rawKeyDown", "char", "keyUp"):
            if (kind == "char" and key != "Enter") or (kind == "keyUp" and key == "Escape"):
                continue
            page.send("Input.dispatchKeyEvent", {"type": kind, "key": key, "code": key, "windowsVirtualKeyCode": code,
                                                 "modifiers": modifiers, **({"text": "\r"} if key == "Enter" else {})})

    def shown(self, name="fill-menu", settled=True):
        """The in-page frame that shows now, once it is drawn and, with `settled`, counts clicks (its own observer saw
        it whole); None when none comes."""
        target = ext.wait_for(lambda: next(iter(self.targets("/frames/%s.html#" % name)), None), 4)
        if not target:
            return None
        frame = self.chrome.attach(target["targetId"])
        self.assertTrue(ext.wait_for(lambda: frame.eval("document.readyState === 'complete' && "
                                                        "(document.getElementById('head')?.textContent ?? '') !== ''")))
        if settled:
            frame.eval(SETTLED)
        return frame

    def menu(self, page, field="#user", name="fill-menu", settled=True):
        popups.trusted_click(page, field)
        frame = self.shown(name, settled)
        self.assertTrue(frame, "no %s after a click in %s" % (name, field))
        return frame

    def gone(self, name="", timeout=4):
        return ext.wait_for(lambda: not self.targets("/frames/" + name), timeout)

    def at(self, page, frame, selector, origin=(0, 0), **where):
        """The point of the page's window that lies on `selector` in the in-page frame (of the frame `where` names)."""
        place = self.inside(page, PLACE, **where)
        self.assertTrue(place, "no in-page frame in the page")
        x, y = frame.eval(popups.CENTER % json.dumps(selector))
        return origin[0] + place["x"] + x, origin[1] + place["y"] + y

    def pick(self, page, frame, selector="[role=option]", **where):
        """The user's pick: the pointer moves onto `selector` in the in-page frame, and clicks there."""
        point = self.at(page, frame, selector, **where)
        self.hover(page, *point, frame)
        self.click(page, *point)

    def filled(self, page, *want, read=VALUES):
        if not ext.wait_for(lambda: page.eval(read) == list(want), 5):
            badge = self.badge(page) if hasattr(page, "tab") else None
            self.assertEqual(page.eval(read), list(want), "%d in-page frames, the badge %r" % (len(self.targets()), badge))

    def badge(self, page):
        return self.worker.eval("chrome.action.getBadgeText({ tabId: %d })" % page.tab)

    def words(self, name, *subs):
        return self.worker.eval("chrome.i18n.getMessage(%s, %s)" % (json.dumps(name), json.dumps(list(subs))))

    def popup(self, shown="ready"):
        popup = popups.open_popup(self.chrome, self.id, shown)
        self.addCleanup(self.close_popup, popup)
        return popup

    def popup_opened(self):
        """The popup that Larsal opened by itself, once it draws its frame "ready"; before its page the target holds an
        empty document, and the page's own has no body at first."""
        target = ext.wait_for(lambda: next(iter(self.targets("/popup/popup.html")), None), 5)
        self.assertTrue(target, "no popup")
        popup = self.chrome.attach(target["targetId"])
        self.addCleanup(self.close_popup, popup)
        self.assertTrue(ext.wait_for(lambda: popup.eval("location.pathname + document.readyState") == "/popup/popup.htmlcomplete"))
        popups.wait_shown(popup, "ready")
        return popup

    def close_popup(self, popup):
        if not popups.popup_gone(self.chrome, self.id):
            popup.eval("window.close(); 1")
            ext.wait_for(lambda: popups.popup_gone(self.chrome, self.id), 5)


class Sites(driver.TestSites):
    """The demo pages; with `?isolated` a page comes with the two headers of a cross-origin isolated one (HTML, "Embedder
    policies" and "Cross-origin opener policies"), as a web app that shares memory between threads does; with `?embedder`
    with the first alone."""

    def __init__(self, folder):
        super().__init__(folder)
        handler = self.server.RequestHandlerClass
        real = handler.end_headers

        def end_headers(self):
            if self.path.endswith(("?isolated", "?embedder")):
                self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
            if self.path.endswith("?isolated"):
                self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            real(self)

        handler.end_headers = end_headers


class FillOnPages(WithLarsal):
    SITES = Sites
    FIRST = "/login.html"  # INT-11.3: this tab was open before the extension came

    def setUp(self):
        super().setUp()
        s = self.sites
        self.demo = entry(s, "Site A demo", "demo", A, code=True)
        self.work = entry(s, "Site A <img src=x onerror=alert(1)>", "work", A)
        self.other = entry(s, "Site B demo", "demo-b", B)

    # ---- The story's checks ----

    def test_a_pick_fills_user_name_and_password(self):
        # T27, T39, T84, INT-11.13, INT-11.15, INT-11.31: a trusted click in the user name field opens the menu and
        # fills nothing; a trusted click on a match fills both fields of that form, with the events a page listens to;
        # no form is sent. Larsal gets one logins.get, with the URLs of MessageSender and the form's own address.
        self.use(self.demo, self.work, self.other)
        page = self.open(A)
        mark = self.larsal.mark()
        frame = self.menu(page)
        got = frame.eval(FRAME)
        self.assertEqual(got["head"], self.words("MI11_48", popups.ISO("demo-vault"), "2"))
        self.assertEqual(got["rows"], [["Site A demo", "demo", "true"], [self.work["title"], "work", "false"]])
        self.assertEqual((got["items"], got["failed"]), (["next", "search"], None))
        self.assertEqual(page.eval(VALUES), ["", ""])
        self.assertEqual(self.asked(mark, "status"), ["logins.find"])
        self.pick(page, frame)
        self.filled(page, "demo", "demo-demo-password")
        self.assertTrue(self.gone())
        url, form = self.sites.url(A, "/login.html"), self.sites.url(A, "/welcome")
        gets = [line for line in self.larsal.since(mark) if line.startswith("request logins.get ")]
        self.assertEqual(len(gets), 1)
        self.assertRegex(gets[0], r"^request logins\.get url=%s top_url=%s identity=\S+ form_url=%s$" % (
            re.escape(url), re.escape(url), re.escape(form)))
        self.assertEqual(page.eval("[seen, submits, document.activeElement.id]"), [
            [["input", "user", False], ["change", "user", False], ["input", "pass", False], ["change", "pass", False]],
            0, "user"])

    def test_the_second_row_fills_the_second_entry_from_the_password_field(self):
        # INT-11.16, INT-11.31: the menu opens on the password field too, and a pick fills the row it is on.
        self.use(self.demo, self.work, self.other)
        page = self.open(A)
        frame = self.menu(page, "#pass")
        self.pick(page, frame, "[role=option]:nth-child(2)")
        self.filled(page, "work", "demo-work-password")

    def test_one_match_says_so_and_a_click_on_larsals_mark_opens_the_menu(self):
        # T84's MI11-48 b; INT-11.13: a trusted click on Larsal's mark in the field is one in the field.
        self.use(self.demo, self.work, self.other)
        page = self.open(B)
        x, y, w, h = page.eval("(() => { const r = user.getBoundingClientRect(); return [r.x, r.y, r.width, r.height]; })()")
        self.assertEqual(page.eval("document.elementFromPoint(%f, %f).localName" % (x + w - 18, y + h / 2)), "div")
        self.click(page, x + w - 18, y + h / 2)
        frame = self.shown()
        self.assertEqual(frame.eval(FRAME)["head"], self.words("MI11_48_b", popups.ISO("demo-vault")))
        self.assertEqual(page.eval("document.activeElement.id"), "user")
        self.pick(page, frame)
        self.filled(page, "demo-b", "demo-demo-b-password")

    def test_with_the_option_off_nothing_fills_on_page_load(self):
        # T26, INT-11.13: one match Larsal would give without asking, and "Fill when a page loads" off, as it is by
        # itself. A load, the page's own focus() and the page's own click and key events open no menu and fill nothing.
        self.use(self.demo, self.work, self.other)
        mark = self.larsal.mark()
        page = self.open(B)
        page.eval("user.focus(); 1")
        page.eval(SYNTHETIC)
        time.sleep(QUIET)
        self.assertEqual((page.eval(VALUES), self.targets(), self.asked(mark, "status")), (["", ""], [], ["logins.find"]))
        self.assertEqual(self.badge(page), "1")

    def test_with_the_option_on_one_match_in_a_top_https_page_fills_once_per_document(self):
        # T29, INT-11.14: one logins.get and one fill in a document, also when its form goes and comes back, while Larsal
        # answers and after the fill; a new document gets its own.
        self.use(self.demo, self.work, self.other)
        self.options(load=True)
        away = ("(() => { const f = document.getElementById('form'); f.remove(); "  # its content script tells of both
                "setTimeout(() => document.body.append(f), 600); return 1; })()")
        self.larsal.say("wait logins.get")
        mark = self.larsal.mark()
        page = self.open(B)
        self.larsal.wait(r"^waiting logins\.get$", mark)
        page.eval(away)
        # Not before Larsal answered about the form that came back: that page's own timers can come 2 s late (`rest`).
        self.assertTrue(ext.wait_for(lambda: self.larsal.since(mark).count("reply logins.find ok") == 3), self.larsal.since(mark))
        self.larsal.say("go")
        self.filled(page, "demo-b", "demo-demo-b-password")
        time.sleep(QUIET)
        page.eval("user.value = pass.value = ''; 1")
        page.eval(away)
        rest(page, 0.6 + QUIET)
        self.assertEqual((page.eval(VALUES), page.eval("submits")), (["", ""], 0))
        self.assertEqual(self.asked(mark, "status"), ["logins.find", "logins.get"] + ["logins.find"] * 4)
        page.navigate(self.sites.url(B, "/login.html"))
        self.filled(page, "demo-b", "demo-demo-b-password")
        self.assertEqual(self.asked(mark).count("logins.get"), 2)

    def test_with_the_option_on_no_other_page_fills_on_load(self):
        # T30, INT-11.14: two matches; a match Larsal would ask about; the form in a site-b.test iframe, and no match
        # for the top page; the form in an iframe of the page's own site, whose entry Larsal would give without asking;
        # two sign-in forms; a field the user typed in. No fill, and Larsal opens no dialog.
        cases = [
            ("two matches", (self.demo, self.work), A, "/login.html", None),
            ("a match in state ask", (dict(self.other, allow=[]),), B, "/login.html", None),
            ("a site-b.test iframe", (self.other,), A, "/framed.html?page=login", None),
            ("an iframe of the page's own site", (self.other,), B, "/frame.html",
             "if (top === self) { const f = document.createElement('iframe'); f.src = '/login.html';"
             " f.style.cssText = 'width:600px;height:400px'; document.body.append(f); }"),
            ("two sign-in forms", (self.other,), B, "/login.html",
             "const f = document.getElementById('form').cloneNode(true); f.id = 'two'; document.body.append(f)"),
            ("a field with text", (self.other,), B, "/login.html", "document.getElementById('user').value = 'typed'"),
        ]
        for what, entries, host, path, change in cases:
            with self.subTest(what):
                self.use(*entries)
                self.options(load=True)
                mark = self.larsal.mark()
                page = self.tab("about:blank")
                if change:
                    page.send("Page.addScriptToEvaluateOnNewDocument", {
                        "source": "addEventListener('DOMContentLoaded', () => { %s; })" % change})
                page.navigate(self.sites.url(host, path))
                if "iframe" not in what:
                    self.larsal.wait(r"^reply logins\.find ", mark)
                time.sleep(QUIET)
                said = self.larsal.since(mark)
                self.assertEqual([line for line in said if line.startswith("question ")], [])
                read = "[...(document.querySelector('iframe')?.contentDocument ?? document).querySelectorAll('input')].map((i) => i.value)"
                if "own site" in what:
                    self.assertEqual(page.eval("document.querySelector('iframe').contentDocument.querySelectorAll('input').length"), 2)
                if "framed" in path:
                    child = next(i for i in self.targets("/login.html") if i["type"] == "iframe")
                    self.assertEqual("".join(self.chrome.attach(child["targetId"]).eval(read)), "")
                else:
                    self.assertEqual("".join(page.eval(read)), "typed" if "text" in what else "")
                self.assertEqual("logins.get" in self.asked(mark), what == "a field with text")

    def test_a_page_load_fill_looks_at_the_page_again_before_it_writes(self):
        # INT-11.14: what counts is the page when Larsal's answer comes, not when it was asked: a second sign-in form or
        # text typed meanwhile, and nothing is written. Control: the page as it was is filled.
        for what, change, want in (
                ("nothing new", "1", ["demo-b", "demo-demo-b-password"]),
                ("a second form", "(() => { const f = document.getElementById('form').cloneNode(true); f.id = 'two';"
                                  " document.body.append(f); })()", ["", ""]),
                ("typed text", "document.getElementById('user').value = 'typed'", ["typed", ""])):
            with self.subTest(what):
                self.use(self.other)
                self.options(load=True)
                self.larsal.say("wait logins.get")
                mark = self.larsal.mark()
                page = self.tab(self.sites.url(B, "/login.html"))
                self.larsal.wait(r"^waiting logins\.get$", mark)
                page.eval(change)
                self.larsal.say("go")
                self.larsal.wait(r"^reply logins\.get ok$", mark)
                rest(page, 0.6)
                self.assertEqual(page.eval(VALUES), want)

    def test_a_navigation_inside_the_page_keeps_its_count_and_its_fill(self):
        # INT-11.42, INT-11.14: the page changes its own URL (history.pushState) while Larsal's answer is on its way; the
        # browser reports that as a load, but the document is the one that asked: its badge and its one fill come.
        self.use(self.other)
        self.options(load=True)
        self.larsal.say("wait logins.find")
        mark = self.larsal.mark()
        page = self.open(B, wait=False)
        self.larsal.wait(r"^waiting logins\.find$", mark)
        page.eval("history.pushState(null, '', '/login.html?step=2'); 1")
        rest(page, 0.4)
        self.larsal.say("go")
        self.filled(page, "demo-b", "demo-demo-b-password")
        self.assertEqual((self.badge(page), self.asked(mark).count("logins.get")), ("1", 1))

    def test_a_page_shown_again_by_back_has_its_count_and_no_second_fill(self):
        # INT-11.42, INT-11.14: the browser keeps a page the user left and shows it again as it was (HTML, "back/forward
        # cache"). Its tab's badge is the next page's by then, and no load tells its fields again; it is the document that
        # had its one fill, although the background filled another one since.
        self.use(self.demo, self.other)
        self.options(load=True)
        page = self.open(B)
        self.filled(page, "demo-b", "demo-demo-b-password")
        page.eval("user.value = pass.value = ''; addEventListener('pageshow', (e) => { window.kept = e.persisted; }); 1")
        page.navigate(self.sites.url(A, "/login.html"))
        self.filled(page, "demo", "demo-demo-password")
        self.worker.eval("chrome.action.setBadgeText({ tabId: %d, text: '' }).then(() => 1)" % page.tab)
        mark = self.larsal.mark()
        page.eval("history.back(); 1")
        self.assertTrue(ext.wait_for(lambda: page.eval("window.kept") is True, 5), "the browser did not keep the page")
        self.assertTrue(ext.wait_for(lambda: self.badge(page) == "1", 5), self.badge(page))
        time.sleep(QUIET)
        self.assertEqual((page.eval(VALUES), self.asked(mark, "status")), (["", ""], ["logins.find"]))

    def test_a_page_prepared_ahead_asks_nothing_until_it_shows(self):
        # INT-11.14, INT-11.42: the browser prepares a page before the user goes there (speculation rules; Chrome's address
        # bar does it by itself). Until then it is no page of a tab: no request and no fill. Then: its badge, its one fill.
        # The pinned Chromium, headless, prepares none, so the content script's own view of `document.prerendering` is a
        # stand-in here, and so is the browser's event.
        self.use(self.other)
        self.options(load=True)
        page = self.open(B, "/frame.html", wait=False)
        rest(page, 0.6)
        self.inside(page, "() => { Object.defineProperty(document, 'prerendering', { configurable: true, value: true }); }")
        mark = self.larsal.mark()
        page.eval("fetch('/login.html').then((r) => r.text()).then((t) => { const f = new DOMParser().parseFromString("
                  "t, 'text/html').getElementById('form'); document.body.append(document.adoptNode(f)); return 1; })")
        time.sleep(QUIET)
        self.assertEqual((page.eval(VALUES), self.asked(mark), self.badge(page)), (["", ""], [], ""))
        self.inside(page, "() => { delete document.prerendering; document.dispatchEvent(new Event('prerenderingchange')); }")
        self.filled(page, "demo-b", "demo-demo-b-password")
        self.assertEqual((self.badge(page), self.asked(mark, "status")), ("1", ["logins.find", "logins.get"]))

    def framed(self, page="login", host=B, **more):
        """A site-a.test page with `host`'s `page` in its iframe: (the page, the iframe's page, its offset)."""
        return self.child_of(self.open(A, "/framed.html?page=%s&host=%s" % (page, host), **more), host)

    def child_of(self, top, host=B):
        if host == A:  # the page's own origin: no session of its own
            self.assertTrue(ext.wait_for(lambda: top.eval("document.getElementById('frame').contentDocument?.readyState")
                                         == "complete"))
            child = Inner(top)
        else:
            child = ext.wait_for(lambda: next((i for i in self.targets(host) if i["type"] == "iframe"), None), 5)
            child = self.chrome.attach(child["targetId"])
            self.assertTrue(ext.wait_for(lambda: child.eval("document.readyState") == "complete"))
        rest(child, 0.6)  # its content script's first look at the fields, and its place in the window for a click
        origin = top.eval("(() => { const f = document.getElementById('frame'), r = f.getBoundingClientRect();"
                          " return [r.x + f.clientLeft, r.y + f.clientTop]; })()")
        return top, child, origin

    def click_in(self, top, child, origin, selector):
        x, y = child.eval(popups.CENTER % json.dumps(selector))
        self.click(top, origin[0] + x, origin[1] + y)

    def test_r2_2_a_frame_under_a_parent_of_another_origin_shows_no_menu_and_the_popups_fill_meets_larsals_prompt(self):
        # R2-2, R3-1, T28, INT-11.13, INT-02.19: no iframe gets an in-page frame (R3-1, the test below); here one of
        # another site, under a site-a.test page: a trusted click in its field opens no menu and asks Larsal nothing.
        # The popup's Fill fills there (the field the user acted in): its logins.get names both pages, and Larsal asks.
        # Deny: nothing is filled. Allow: the iframe's form, and nothing else. Larsal's mark, which would open nothing,
        # is not drawn there. The control: the top page has the mark, and room for the menu.
        self.use(self.demo, self.other)
        page = self.open(A)
        self.assertEqual((self.inside(page, "() => larsalHost.room()"), page.eval(AT_MARK)), (True, "div"))
        self.shut(page)
        top, child, origin = self.framed(wait=False)
        self.assertEqual((self.inside(top, "() => larsalHost.room()", host=B), child.eval(AT_MARK)), (False, "input"))
        mark = self.larsal.mark()
        self.click_in(top, child, origin, "#user")
        time.sleep(QUIET)
        self.assertEqual((self.targets(), self.asked(mark, "status")), ([], []))
        for answer in ("deny", "grant"):
            popup = self.popup()
            self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelectorAll('#found .fill').length") == 1))
            mark = self.larsal.mark()
            popups.trusted_click(popup, "#found .fill")
            question = self.larsal.wait(r"^question (\d+) access (\d+)$", mark)
            self.assertRegex("\n".join(self.larsal.since(mark)), r"request logins\.get url=%s top_url=%s " % (
                re.escape(self.sites.url(B, "/login.html")), re.escape(self.sites.url(A, "/framed.html?page=login&host=" + B))))
            time.sleep(0.5)
            self.assertEqual(child.eval(VALUES), ["", ""])
            self.larsal.say(("deny %s" if answer == "deny" else "grant %s %s") % question.groups()[:1 if answer == "deny" else 2])
            if answer == "deny":
                time.sleep(QUIET)
                self.assertEqual(child.eval(VALUES), ["", ""])
                self.close_popup(popup)
        self.filled(child, "demo", "demo-demo-password")

    def test_r3_1_no_iframe_gets_an_in_page_frame_or_a_mark_and_the_popup_fills_there(self):
        # R3-1 (C1R2-01; Checker 1's probe p3): an iframe of the page's own origin, whose page around masks it in every
        # drawn picture but between Larsal's looks, by its style sheet alone, and shows it at the user's press (FLICKER,
        # with each of p3's two rules). No in-page frame and no mark ever come into an iframe: the page's script never
        # sees Larsal's host come, and the user's click in the field after an approach asks Larsal nothing. The popup's
        # Fill fills that form. Then the code: after a pick on the top page, the code field of such an iframe gets no code
        # frame, by itself (INT-11.31) or by a click, and the popup's Fill code fills it.
        self.use(self.demo, self.work)
        for rule in ("#box { mask-image: linear-gradient(transparent, transparent) }",
                     "#frame { -webkit-mask-box-image: linear-gradient(transparent, transparent) 0 fill / 1px / 0 }"):
            with self.subTest(rule):
                top, child, origin = self.framed(host=A, wait=False)
                self.assertEqual(top.eval(FLICKER % {"win": "document.getElementById('frame').contentWindow",
                                                     "rule": json.dumps(rule)}), 1)
                self.assertEqual((self.inside(top, "() => larsalHost.room()", child=True), child.eval(AT_MARK)),
                                 (False, "input"))
                mark = self.larsal.mark()
                x, y = child.eval(popups.CENTER % json.dumps("#user"))
                self.hover(top, origin[0] + x, origin[1] + y)
                self.click(top, origin[0] + x, origin[1] + y)
                time.sleep(QUIET)
                self.assertEqual((self.targets(), self.asked(mark, "status"), top.eval("flick.hides"), child.eval(VALUES)),
                                 ([], [], 0, ["", ""]))
                popup = self.popup()
                self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelectorAll('#found .fill').length") == 2))
                popups.trusted_click(popup, "#found .fill")
                self.filled(child, "demo", "demo-demo-password")
                self.close_popup(popup)
                self.shut(top)
        page = self.open(A)
        self.pick(page, self.menu(page))
        self.filled(page, "demo", "demo-demo-password")
        page.navigate(self.sites.url(A, "/framed.html?page=two-factor&host=" + A))
        top, child, origin = self.child_of(page, A)
        time.sleep(QUIET)
        self.assertEqual(self.targets(), [])
        mark = self.larsal.mark()
        self.click_in(top, child, origin, "#code")
        time.sleep(QUIET)
        self.assertEqual((self.targets(), self.asked(mark, "status")), ([], []))
        popup = self.popup()
        self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelectorAll('#codes .fill').length") > 0, 5))
        popups.trusted_click(popup, "#codes .fill")
        self.assertTrue(ext.wait_for(lambda: re.match(r"^\d{6}$", child.eval(self.CODES)[0]), 5))

    def test_a_page_script_finds_no_entry_text_and_its_events_do_nothing(self):
        # T36, ruling (4): while the menu shows, a script of the page that walks the DOM, every open shadow root, each
        # attribute, dataset and value, and hears every message finds no title, user name, vault name or password of
        # an entry and not the frame's token; the host's shadow root is closed to it. Its own clicks, keys and focus
        # moves pick nothing, and messages it posts in Larsal's words are heard by nobody.
        self.use(self.demo, self.work)
        page = self.open(A)
        self.assertEqual(page.eval(TRAP), 1)
        mark = self.larsal.mark()
        page.eval(SYNTHETIC)  # R2-8: no menu yet, and the page's own events open none
        time.sleep(QUIET)
        self.assertEqual((page.eval(VALUES), self.targets(), self.asked(mark)), (["", ""], [], []))
        page.eval("document.activeElement.blur(); 1")
        frame = self.menu(page)
        token = frame.eval("location.hash.slice(1)")
        mark = self.larsal.mark()
        got = page.eval(WALK)
        self.assertEqual((got["open"], got["frames"], got["heard"], got["kept"]), (False, 0, [], 0))
        self.assertIn("type=password", got["text"])  # the walk itself works: it read the page's own form
        for secret in ("Site A demo", "demo-demo-password", "work", "demo-vault", "matches", token, "frames/", self.id):
            for part in ("text", "html"):
                self.assertNotIn(secret, got[part], (secret, part))
        self.assertEqual(got["listed"], [])  # the page's list of resources and frames names no extension at all
        page.eval(SYNTHETIC)
        page.eval("""(() => {
          for (const type of ['fill', 'fill.code', 'menu.check', 'frame.show', 'frame.pick']) {
            for (const m of [{ type, route: type, token: %s, origin: location.origin, username: 'x', password: 'y', index: 0, x: 80, y: 60 }]) {
              postMessage(m, '*');
              document.dispatchEvent(new CustomEvent(type, { detail: m }));
            }
          }
          return typeof chrome === 'undefined' || chrome.runtime === undefined;
        })()""" % json.dumps(token))
        time.sleep(QUIET)
        self.assertEqual((page.eval(VALUES), self.asked(mark)), (["", ""], []))

    def after(self, page, frame, change):
        """The page runs `change` while the menu shows, then the user's click lands where a match was; (what the page's
        fields hold, what Larsal was asked, whether the frame went, the tab's badge)."""
        point, mark = self.at(page, frame, "[role=option]"), self.larsal.mark()
        self.hover(page, *point, frame)
        page.eval("(() => { %s; return 1; })()" % change, gesture=True)
        self.click(page, *point)
        # The menu that was there: where the click falls on the password field, that opens its own.
        gone = ext.wait_for(lambda: frame.target not in [i["targetId"] for i in self.targets()], 4)
        rest(page, 0.4)
        return page.eval(VALUES), self.asked(mark, "status", "logins.find"), bool(gone), self.badge(page)

    def made(self, change, when):
        """R2-1: `change` made `when` (WHOLE's moments, or "after" the menu shows), then the user's pick where a match is:
        (what the page's fields hold, what Larsal was asked but logins.find, whether no menu is left, the badge)."""
        page = self.open(A)
        if when == "after":
            got = self.after(page, self.menu(page), change)
            self.shut(page)
            return got
        mark = self.larsal.mark()
        if when == "inside" or HOST in change:
            self.assertEqual(page.eval((INSIDE if when == "inside" else BEFORE) % change), 1)
        else:
            page.eval("(() => { %s; return 1; })()" % change, gesture=True)
        popups.trusted_click(page, "#user")
        ext.wait_for(lambda: self.targets("/frames/fill-menu.html#") or self.badge(page) == "!", 3)
        rest(page, 0.6)
        if self.targets("/frames/fill-menu.html#"):
            self.pick(page, self.shown())
        gone = self.gone("fill-menu")
        rest(page, 0.4)
        got = page.eval(VALUES), self.asked(mark, "status", "logins.find"), gone, self.badge(page)
        self.shut(page)
        return got

    # Ways the pinned Chromium does not have: their test is test_safari.py's, where WebKit has them.
    LACKS = {"mask-border on the host", "mask-border on html by a style sheet"}
    # And a way the pinned Chromium cannot make at a moment: a customizable select's picker shown inside another
    # popover's show ends the page's renderer, with no Larsal on the page (probe r2/probe_picker, its crash dump).
    CRASHES = {"inside": {"a select's picker over it"}}

    def each_way(self, when):
        """R2-1: each way of WAYS and NEW_WAYS made `when`: the menu does not stay, the pick fills nothing, Larsal gets no
        logins.get, and once the menu showed, the badge says "!"; WHOLE's ways leave the menu whole: the pick fills."""
        self.use(self.demo, self.work)
        page = self.open(A)
        ways = dict(WAYS)
        for what, (supported, change) in NEW_WAYS.items():
            self.assertIs(page.eval(supported), what not in self.LACKS, what)
            if what not in self.LACKS:
                ways[what] = change
        self.shut(page)
        for what, change in ways.items():
            if what in self.CRASHES.get(when, ()):
                continue
            with self.subTest(what, when=when):
                values, asked, gone, badge = self.made(change, when)
                if what in WHOLE.get(when, ()):
                    self.assertEqual((values, asked, gone), (["demo", "demo-demo-password"], ["logins.get"], True))
                elif when == "before":  # some ways leave no field to click: no menu then, and no "!"
                    self.assertEqual((values, asked, gone), (["", ""], [], True))
                else:
                    self.assertEqual((values, asked, gone, badge), (["", ""], [], True, "!"))

    def test_each_way_to_hide_or_cover_the_menu_closes_it_and_nothing_fills(self):
        # T38, AT-F09, INT-11.18, ruling (3), R2-1: Toth's three methods, the card's other rules and each variant of WAYS,
        # once the menu shows: the menu closes, the click fills nothing, Larsal gets no logins.get, and the badge says "!".
        self.each_way("after")

    def test_r2_1_each_way_made_inside_the_pages_beforetoggle_event_closes_the_menu_at_once(self):
        # R2-1 (C2-01; probe h01: a mask box, a piece and a dot clipped, the host turned over): the page makes each way in
        # its own capture `beforetoggle` listener, inside showPopover(), before the host is in the top layer. The watch
        # started before the host came, and the checks run once as soon as showPopover() returns: the menu closes there.
        self.each_way("inside")

    def test_r2_1_each_way_made_before_the_menu_leaves_no_pick_that_fills(self):
        # R2-1: the page makes each way before the user's click opens the menu (a way of the host's own, the moment the
        # host comes into the page): no pick fills; where the menu came, it closed with "!".
        self.each_way("before")

    def test_r2_1_a_way_made_inside_the_pages_beforetoggle_event_closes_the_menu_before_the_page_runs_again(self):
        # R2-1 ("right after showPopover() returns, sound() runs once, at once"), as Chromium lets a page do it: its own
        # capture `beforetoggle` listener makes a way that no observer reports and that takes no focus, then asks in a
        # microtask, its first moment after Larsal's show and before any animation frame, whether the host is still in the
        # page. It is not, and the badge says "!": opacity 0 on body by a style sheet (the check at once), and the page's
        # own popover, open since before the click, moved by moveBefore() into a closed shadow root made right there (the
        # check at once reads the shadow roots the page has then). Control: a listener that makes nothing finds the host.
        self.use(self.demo, self.work)
        ask = "; queueMicrotask(() => { window.kept = e.target.isConnected; })"
        early = ("(() => { const p = window.early = document.createElement('div'); p.popover = 'manual'; p.textContent = 'x'; "
                 "p.style.cssText = 'position:fixed;inset:auto 0 0 auto'; document.body.append(p); p.showPopover(); return 1; })()")
        moved = ("(() => { const h = document.createElement('div'); document.body.append(h); "
                 "h.attachShadow({ mode: 'closed' }).moveBefore(early, null); })()")
        for what, before, change, kept in (("nothing", None, "void 0", "true"),
                                           ("opacity 0 on body by a style sheet", None, WAYS["opacity 0 on body by a style sheet"],
                                            "false"),
                                           ("an open popover moved into a closed shadow root", early, moved, "false")):
            with self.subTest(what):
                page = self.open(A)
                if before:
                    self.assertEqual(page.eval(before), 1)
                self.assertEqual(page.eval(INSIDE % (change + ask)), 1)
                popups.trusted_click(page, "#user")
                self.assertTrue(ext.wait_for(lambda: page.eval("String(window.kept)") != "undefined", 5))
                self.assertEqual(page.eval("String(window.kept)"), kept)
                self.assertTrue(ext.wait_for(lambda: (self.badge(page) == "!") == (kept == "false"), 3))
                self.shut(page)

    def test_an_overlay_shown_over_the_menu_later_closes_it(self):
        # T38, INT-11.18: Toth's overlay without pointer events, in the page before the menu but hidden: the moment its own
        # style shows it over the menu, the menu closes.
        self.use(self.demo, self.work)
        page = self.open(A)
        page.eval("(() => { const o = window.cover = document.createElement('div'); o.style.cssText = 'position:fixed;inset:0;"
                  "display:none;background:#fff;pointer-events:none'; document.body.append(o); return 1; })()")
        self.assertEqual(self.after(page, self.menu(page), "cover.style.display = 'block'"), (["", ""], [], True, "!"))

    def test_a_page_that_hides_the_menu_between_press_and_click_gets_no_fill(self):
        # INT-11.18 at the click itself: the press moves the focus into the frame, so the page's field loses it, and
        # the page hides the menu in that very event, before its next frame is drawn.
        self.use(self.demo, self.work)
        for what in ("opacity 0 on the host", "opacity 0 on html", "a popover over it, no pointer events",
                     "an overlay after the host, no pointer events", "opacity 0 on body by a style sheet"):
            with self.subTest(what):
                page = self.open(A)
                frame = self.menu(page)
                change = "user.addEventListener('blur', () => { %s; })" % WAYS[what]
                self.assertEqual(self.after(page, frame, change), (["", ""], [], True, "!"))
                self.shut(page)

    def test_the_checks_hold_at_the_click_before_the_next_frame_is_drawn(self):
        # INT-11.18's five checks one by one, each asked in the same task as the page's change, so only the check at
        # the click can see it (and the frame stays where a change takes the focus, which closes it: a select's picker);
        # first the control: nothing changed, and the check passes.
        self.use(self.demo, self.work)
        ask = "() => { larsalHost.hide = () => {}; %s; return larsalHost.check({ x: 60, y: 60 }); }"
        page = self.open(A)
        self.menu(page)
        self.assertEqual(self.inside(page, ask % ""), True)
        self.assertEqual(self.inside(page, "() => [{ x: -1, y: 5 }, { x: 5, y: 900 }, { x: NaN, y: 5 }, null]"
                                           ".map((p) => larsalHost.check(p))"), [False] * 4)
        self.shut(page)
        cover = ("const o = document.createElement('div'); o.style.cssText = 'position:fixed;inset:0;%s'; %s")
        cases = {
            "1 computed style": "const s = document.createElement('style'); s.textContent = 'body{opacity:.5}'; document.head.append(s)",
            "2 the host's attributes": HOST + ".title = 'x'",
            "2 an overlay in a wrapper": cover % ("pointer-events:none", "const w = document.createElement('p'); w.append(o); "
                                                  "document.body.append(w)"),
            "3 another popover": cover % ("pointer-events:none", "o.popover = 'manual'; document.body.append(o); o.showPopover()"),
            **{"3 and beyond, " + way: change for way, (_, change) in NEW_WAYS.items() if way not in self.LACKS},
            "4 the click's point": "document.documentElement.inert = true",
            "5 the last child": cover % ("", "document.documentElement.append(o)"),
            "5 a popover still": HOST + ".hidePopover()",
            "its place": HOST + ".style.setProperty('top', '300px', 'important')",
        }
        for what, change in cases.items():
            with self.subTest(what):
                page = self.open(A)
                self.menu(page)
                self.assertEqual(self.inside(page, "() => { const user = document.getElementById('user'); " + (ask % change)[8:]), False)
                self.shut(page)

    def test_a_click_in_the_frames_first_half_second_picks_nothing(self):
        # INT-11.18, the double click (Toth): a click aimed at what lay there before the menu came. The test holds the
        # frame's clock at 1,000 ms while the frame is seen anew (an effect of its own, which the test puts on and takes
        # off, hides it a moment; the close that follows is swallowed). A click at 1,499 ms picks nothing and the menu
        # stays; so does a script's own click later; the same trusted click at 1,500 ms fills.
        self.use(self.demo, self.work)
        page = self.open(A)
        frame = self.menu(page)
        mark = self.larsal.mark()
        frame.eval("""(() => {
          const real = chrome.runtime.sendMessage;
          chrome.runtime.sendMessage = (m) => (m.route === 'frame.close' ? Promise.resolve() : real.call(chrome.runtime, m));
          performance.now = () => window.clock;
          window.clock = 1000;
          window.until = (visible) => new Promise((r) => new IntersectionObserver((e) => e.at(-1).isVisible === visible && r(1),
            { trackVisibility: true, delay: 100 }).observe(document.getElementById('frame')));
          document.getElementById('frame').style.opacity = '.5';
          return 1;
        })()""")
        frame.eval("until(false)", timeout=10)
        rest(frame, 0.3)  # frame.js's own observer saw it too
        frame.eval("document.getElementById('frame').style.opacity = ''; 1")
        frame.eval("until(true)", timeout=10)
        rest(frame, 0.3)
        frame.eval("window.clock = 1499; 1")
        self.pick(page, frame)
        time.sleep(QUIET)
        self.assertEqual((page.eval(VALUES), self.asked(mark), len(self.targets("/frames/fill-menu"))), (["", ""], [], 1))
        frame.eval("window.clock = 1500; document.querySelector('[role=option]').click(); 1")  # a script's click
        time.sleep(QUIET)
        self.assertEqual((page.eval(VALUES), self.asked(mark)), (["", ""], []))
        self.pick(page, frame)
        self.filled(page, "demo", "demo-demo-password")

    def test_r2_3_a_click_counts_only_after_a_gesture_in_the_frame(self):
        # R2-3 (C1 F1; DoubleClickjacking, Yibelo 2024-25): probe q1, another window over the menu (the extension's own
        # popup) that goes just before the click; then a click with no move before it; then a click after the pointer
        # moved in the frame: refused, refused, fills. A refused click leaves the menu as it is.
        self.use(self.demo, self.work)
        page = self.open(A)
        frame = self.menu(page)
        point = self.at(page, frame, "[role=option]")
        popup = popups.open_popup(self.chrome, self.id)
        rest(popup, 0.6)
        popup.eval("setTimeout(() => window.close(), 0); 1")
        self.assertTrue(ext.wait_for(lambda: popups.popup_gone(self.chrome, self.id), 5))
        mark = self.larsal.mark()  # after what the popup itself asked Larsal
        for _ in range(2):
            self.click(page, *point)
            time.sleep(QUIET)
            self.assertEqual((page.eval(VALUES), self.asked(mark), len(self.targets("/frames/fill-menu"))), (["", ""], [], 1))
        self.hover(page, *point, frame)
        self.click(page, *point)
        self.filled(page, "demo", "demo-demo-password")

    def test_r2_3_a_pointer_that_left_the_frame_comes_back_with_no_gesture(self):
        # R2-3: the pointer moved in the frame, went out of it onto the page, and came back onto the row at another place
        # with a single move: no gesture yet, the click is refused; one more move, and the click fills. A browser tells a
        # frame that the pointer left it by a pointer event outside its window; the test browser's own input path sends a
        # frame of another process none (probe r2/probe_left), so the test sends that move to the frame's own session.
        self.use(self.demo, self.work)
        page = self.open(A)
        frame = self.menu(page)
        point, mark = self.at(page, frame, "[role=option]"), self.larsal.mark()
        self.hover(page, *point, frame)
        outside = page.eval("(() => { const r = %s.getBoundingClientRect(); return [r.right + 40, %s]; })()"
                            % (HOST, json.dumps(point[1])))  # beside the menu, on the page
        self.mouse(page, "mouseMoved", *outside)
        self.mouse(frame, "mouseMoved", frame.eval("innerWidth") + 40, 30)
        rest(page, 0.3)
        self.click(page, point[0] + 4, point[1] + 2)
        time.sleep(QUIET)
        self.assertEqual((page.eval(VALUES), self.asked(mark), len(self.targets("/frames/fill-menu"))), (["", ""], [], 1))
        self.hover(page, *point, frame)
        self.click(page, *point)
        self.filled(page, "demo", "demo-demo-password")

    def test_r2_3_the_frames_blur_focus_and_visibility_start_the_settle_and_the_gesture_again(self):
        # R2-3: the frame window's blur, its focus (but by the user's own press in it) and visibilitychange each start
        # the half-second settle again, and the gesture must come after it. A gesture 100 ms before the event, and a
        # click 600 ms after it: refused; a gesture 100 ms after the event: refused; one 600 ms after it: fills. The
        # frame's clock is the test's (as in the first half second's test), so no wait of this Mac's decides it; the
        # events are the frame's own stand-ins: headless, its window never loses the focus to another one.
        self.use(self.demo, self.work)
        for event in ("blur", "focus", "visibilitychange"):
            with self.subTest(event):
                page = self.open(A)
                frame = self.menu(page)
                point, mark = self.at(page, frame, "[role=option]"), self.larsal.mark()
                fire = "%s.dispatchEvent(new Event(%s)); 1" % ("document" if event == "visibilitychange" else "window",
                                                               json.dumps(event))
                frame.eval("performance.now = () => window.clock; window.clock = 1e6; 1")

                def clock(ms):
                    frame.eval("window.clock = %d; 1" % ms)

                self.hover(page, *point, frame)
                clock(1000100)
                frame.eval(fire)
                clock(1000700)
                self.click(page, *point)
                time.sleep(QUIET)
                self.assertEqual((page.eval(VALUES), self.asked(mark)), (["", ""], []))
                clock(2000000)
                frame.eval(fire)
                clock(2000100)
                self.hover(page, *point, frame)
                self.click(page, *point)
                time.sleep(QUIET)
                self.assertEqual((page.eval(VALUES), self.asked(mark)), (["", ""], []))
                clock(3000000)
                frame.eval(fire)
                clock(3000600)
                self.hover(page, *point, frame)
                self.click(page, *point)
                self.filled(page, "demo", "demo-demo-password")
                self.shut(page)

    def test_a_pick_asks_the_pages_side_at_the_clicks_point_and_obeys(self):
        # INT-11.18: before anything else the background asks the content script for the checks at the click's own point;
        # where they fail (here: the test's own stand-in for them says so), Larsal is asked for nothing, the menu closes
        # and the badge says "!".
        self.use(self.demo, self.work)
        page = self.open(A)
        frame = self.menu(page)
        self.inside(page, "() => { larsalHost.check = (p) => { globalThis.asked = p; return false; }; }")
        mark = self.larsal.mark()
        place, point = self.inside(page, PLACE), self.at(page, frame, "[role=option]")
        self.hover(page, *point, frame)
        self.click(page, *point)
        self.assertTrue(self.gone())
        time.sleep(0.4)
        self.assertEqual((page.eval(VALUES), self.asked(mark), self.badge(page)), (["", ""], [], "!"))
        asked = self.inside(page, "() => globalThis.asked")
        self.assertIsNotNone(asked, "the background asked the page's side nothing")  # R2-8
        self.assertLess(max(abs(place["x"] + asked["x"] - point[0]), abs(place["y"] + asked["y"] - point[1])), 1.5)

    def test_a_menu_hidden_from_its_start_closes_at_the_click(self):
        # Ruling (3), "on any doubt the menu closes", with C1R2-02's decoy (probes p1 and p2): the page shows its own
        # popover over the menu after each of Larsal's looks and hides it before the next, so no look of the host's sees
        # it, and hides it for good at the user's press (DECOY). Only the frame's own observer (version 2) sees it: the
        # frame is never seen whole, and the user's click there after the approach fills nothing, the menu closes and
        # "!" shows.
        self.use(self.demo, self.work)
        page = self.open(A)
        self.assertEqual(page.eval(DECOY), 1)
        frame = self.menu(page, settled=False)
        rest(frame, 1.4)  # a second for the frame to be seen, as frames/frame.js waits
        self.assertGreater(page.eval("flick.shows"), 0)  # the decoy is drawn over the menu
        mark = self.larsal.mark()
        self.pick(page, frame)
        self.assertTrue(self.gone("fill-menu"))
        time.sleep(0.4)
        self.assertEqual((page.eval(VALUES), self.asked(mark), self.badge(page)), (["", ""], [], "!"))

    def test_r3_2_with_no_version_2_of_the_observer_no_in_page_frame_or_mark_shows_and_the_popup_fills(self):
        # R3-2 (C1R2-02; Checker 1's decoy model, probes p1 and p2), on the top page: where Intersection Observer has no
        # version 2 (Safari, Firefox), nothing sees the page's own popover shown over the menu after each of Larsal's
        # looks and hidden before the next (DECOY), so no in-page frame shows there at all. The test takes `isVisible`
        # from the content scripts' world (their isolated world alone): Larsal's marks go at the next draw; while the
        # page runs the decoy, the user's click in the sign-in field and one in a code field open nothing and ask Larsal
        # nothing; the background's own frame.show of a code frame shows none. The popup's Fill fills the form. Control:
        # with version 2 the page has the marks. test_safari.py shows the same in WebKit, which has no version 2.
        self.use(self.demo, self.work)
        page = self.open(A)
        self.assertEqual(page.eval(AT_MARK), "div")
        self.assertIs(self.inside(page, "() => { delete IntersectionObserverEntry.prototype.isVisible; "
                                        "dispatchEvent(new Event('scroll')); return larsalHost.room(); }"), False)
        self.assertTrue(ext.wait_for(lambda: page.eval(AT_MARK) == "input", 3))
        page.eval("(() => { const i = document.createElement('input'); i.id = 'code'; i.autocomplete = 'one-time-code'; "
                  "i.style.cssText = 'display:block;width:320px;height:34px'; document.body.append(i); return 1; })()")
        self.assertEqual(page.eval(DECOY), 1)
        rest(page, 0.6)
        mark = self.larsal.mark()
        for field in ("#user", "#code"):
            x, y = page.eval(popups.CENTER % json.dumps(field))
            self.hover(page, x, y)
            self.click(page, x, y)
        time.sleep(QUIET)
        self.assertEqual((self.targets(), self.asked(mark, "status"), page.eval("flick.shows"), self.badge(page)),
                         ([], [], 0, "2"))
        shown = self.worker.eval("chrome.tabs.sendMessage(%d, { type: 'frame.show', token: %s, page: 'one-time-code', "
                                 "origin: %s }, { frameId: 0 })" % (page.tab, json.dumps("0" * 32),
                                                                   json.dumps(page.eval("location.origin"))))
        time.sleep(QUIET)
        self.assertEqual((shown, self.targets(), page.eval(HOST + ".hasAttribute('popover')")), ({"shown": False}, [], False))
        popup = self.popup()
        self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelectorAll('#found .fill').length") == 2))
        popups.trusted_click(popup, "#found .fill")
        self.filled(page, "demo", "demo-demo-password")

    def test_a_cover_that_comes_with_the_click_gets_no_fill(self):
        # Ruling (3): what the frame's own observer reports only after the click counts too: the pick waits for its next
        # report (LATE). The frame's timers run six times slower here, and right after the user's click the frame page
        # draws its box faded, which its observer reports as a cover (only the observer here: a page's own cover at the
        # click is also seen by content/host.js's next look). Control: nothing changes, and the same slow pick fills.
        self.use(self.demo, self.work)
        for hidden in (True, False):
            with self.subTest(hidden):
                page = self.open(A)
                frame = self.menu(page)
                frame.eval("(() => { const real = setTimeout; globalThis.setTimeout = (f, ms) => real(f, 6 * ms); return 1; })()")
                mark = self.larsal.mark()
                self.pick(page, frame)
                if hidden:
                    frame.eval("document.getElementById('frame').style.opacity = '.5'; 1")
                    rest(page, 2)
                    self.assertEqual((page.eval(VALUES), self.asked(mark), self.badge(page)), (["", ""], [], "!"))
                else:
                    self.filled(page, "demo", "demo-demo-password")
                self.shut(page)

    def test_a_plain_overlay_and_a_page_style_sheet_do_not_reach_the_menu(self):
        # Ruling (3), carried with its reason: an overlay in the page's body that was there before the menu lies under the
        # top layer, whatever its z-index, and a style sheet or an animation of the page does not outweigh the host's own
        # inline rules: the menu looks the same, pixel for pixel, so its pick counts and fills.
        self.use(self.demo, self.work)
        overlay = ("const o = document.createElement('div'); o.style.cssText = 'position:fixed;inset:0;z-index:2147483647;"
                   "background:#fff;pointer-events:none'; document.body.append(o)")
        ways = {  # what the page does before the menu opens, and after
            "nothing": ("", ""),
            "an overlay in body": (overlay, ""),
            "a style sheet on the host": ("", SHEET % "'div[popover] { opacity: 0 !important; transform: scale(0) !important; "
                                                      "filter: blur(9px) !important; left: -999px !important }'"),
            "an animation of the host": ("", HOST + ".animate([{ opacity: 0, transform: 'scale(0)' }], "
                                                    "{ duration: 1, fill: 'forwards' })"),
        }
        pictures = []
        for what, (first, then) in ways.items():
            for drawn in (True, False):  # a DevTools screenshot disturbs the next input event, so the pick has its own page
                with self.subTest(what, drawn=drawn):
                    page = self.open(A)
                    page.eval("(() => { %s; return 1; })()" % first)
                    frame = self.menu(page)
                    page.eval("(() => { %s; return 1; })()" % then)
                    rest(page, 0.4)
                    if drawn:
                        place = self.inside(page, PLACE)
                        clip = dict({k: place[k] for k in ("x", "y", "width", "height")}, scale=1)
                        pictures.append(page.send("Page.captureScreenshot", {"format": "png", "clip": clip})["data"])
                        self.assertEqual(pictures[-1], pictures[0])
                    else:
                        self.pick(page, frame)
                        self.filled(page, "demo", "demo-demo-password")
                    self.shut(page)

    def test_a_page_with_a_strict_policy_still_gets_the_menu(self):
        # INT-11.17: a Content-Security-Policy that lets in no frame, style, script or string stops a frame of the page's
        # own (the control), not Larsal's host, mark and frame.
        self.use(self.demo, self.work)
        page = self.open(A)
        page.eval("(() => { const m = document.createElement('meta'); m.httpEquiv = 'Content-Security-Policy'; "
                  "m.content = \"default-src 'none'; require-trusted-types-for 'script'; trusted-types 'none'\"; "
                  "window.stopped = []; addEventListener('securitypolicyviolation', (e) => stopped.push(e.blockedURI)); "
                  "document.head.append(m); const f = document.createElement('iframe'); f.src = '/index.html'; "
                  "document.body.append(f); return 1; })()")
        self.assertTrue(ext.wait_for(lambda: page.eval("stopped.length") == 1, 5))
        self.pick(page, self.menu(page))
        self.filled(page, "demo", "demo-demo-password")
        self.assertEqual(page.eval("stopped"), [self.sites.url(A, "/index.html")])

    def test_a_cross_origin_isolated_page_gets_the_menu_too(self):
        # INT-11.17: such a page loads Larsal's frame page only in a credentialless iframe.
        self.use(self.demo, self.work)
        page = self.open(A, "/login.html?isolated")
        self.assertTrue(page.eval("crossOriginIsolated"))
        self.pick(page, self.menu(page))
        self.filled(page, "demo", "demo-demo-password")

    def test_a_page_that_loads_no_frame_gets_the_popup_in_place_of_the_menu(self):
        # INT-11.18's end for another cause: a page with an embedder policy alone loads no frame without one, Larsal's
        # among them, and does not say so. The menu that cannot come goes, the toolbar says so, and the popup fills.
        self.use(self.demo, self.work)
        page = self.open(A, "/login.html?embedder")
        self.assertFalse(page.eval("crossOriginIsolated"))
        popups.trusted_click(page, "#user")
        self.assertTrue(ext.wait_for(lambda: self.badge(page) == "!", 8))
        self.assertEqual((self.gone(), page.eval(VALUES)), (True, ["", ""]))
        self.assertIsNone(self.inside(page, PLACE))  # no empty host stays
        popup = self.popup()
        self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelectorAll('#found .fill').length") == 2))
        self.assertEqual(popup.eval("[document.getElementById('covered').hidden, document.getElementById('covered').textContent]"),
                         [False, self.words("MI11_63")])
        popups.trusted_click(popup, "#found .fill")
        self.filled(page, "demo", "demo-demo-password")

    def test_the_next_popup_says_once_that_larsal_closed_its_menu(self):
        # INT-11.18, INT-11.23, INT-11.42: after a safety close the badge says "!" until the popup opens; the popup shows
        # MI11-63 above its frame, and the count comes back; the popup after that one shows no such line.
        self.use(self.demo, self.work)
        page = self.open(A)
        self.assertEqual(self.after(page, self.menu(page), WAYS["opacity 0 on the host"])[3], "!")
        popup = self.popup()
        line = "[document.getElementById('covered').hidden, document.getElementById('covered').textContent]"
        self.assertEqual(popup.eval(line), [False, self.words("MI11_63")])
        self.assertEqual(self.badge(page), "2")
        self.close_popup(popup)
        self.assertEqual(self.popup().eval(line)[0], True)

    CODES = "[document.getElementById('code').value, document.getElementById('device').value]"

    def test_a_one_time_code_fills_only_the_code_field(self):
        # T61, INT-11.31, INT-11.32: after a pick in the menu the next code field on the same host gets the code frame
        # at once, with the entry's code, title and user name and the seconds left; the pick fills that field alone.
        self.use(self.demo, self.work)
        page = self.open(A)
        frame = self.menu(page)
        self.assertEqual(frame.eval("[document.getElementById('next').innerText, document.getElementById('search').innerText]"),
                         [self.words("MI11_49") + "\nSite A demo", self.words("MI11_50", popups.ISO("demo-vault"))])
        self.pick(page, frame, "#next")
        self.filled(page, "demo", "demo-demo-password")
        mark = self.larsal.mark()
        page.navigate(self.sites.url(A, "/two-factor.html"))
        frame = self.shown("one-time-code")
        self.assertTrue(frame, "no code frame on the next page")
        got = frame.eval(FRAME)
        self.assertEqual((got["head"], got["entry"], got["failed"]), (self.words("MI11_51"), "Site A demo · demo", None))
        self.assertRegex(got["code"], r"^\d{3} \d{3}$")
        self.assertRegex(frame.eval("document.getElementById('secs').textContent"), r"^([12]?\d|30) s$")
        self.assertEqual(page.eval(self.CODES), ["", ""])
        code = self.frames_code(page, frame)
        self.filled(page, code, "", read=self.CODES)
        self.assertTrue(self.gone())
        self.assertNotIn("logins.get", self.asked(mark))

    def frames_code(self, page, frame, **where):
        """Picks the code the frame shows; its digits."""
        point = self.at(page, frame, "#pick", **where)
        ext.wait_for(lambda: int(frame.eval("parseInt(document.getElementById('secs').textContent)")) > 2, 5)
        code = frame.eval("document.getElementById('code').textContent.replace(/\\D/g, '')")
        self.hover(page, *point, frame)
        self.click(page, *point)
        return code

    def test_a_code_never_goes_into_a_password_field(self):
        # INT-11.32: a page with a sign-in form and a code field: the code's pick fills the code field, the password
        # field and the user name field stay empty.
        self.use(self.demo, self.work)
        page = self.open(A)
        page.eval("(() => { const i = document.createElement('input'); i.id = 'code'; i.autocomplete = 'one-time-code';"
                  " i.style.cssText = 'display:block;width:320px;height:34px'; document.body.append(i); return 1; })()")
        rest(page, 0.6)
        frame = self.menu(page, "#code", "one-time-code")
        code = self.frames_code(page, frame)
        self.filled(page, "", "", code, read="['user', 'pass', 'code'].map((id) => document.getElementById(id).value)")
        self.assertRegex(code, r"^\d{6}$")

    # ---- Ruling (1): who a frame page is (F-459, F-539, T77), its URL (T37), its token (T40) ----

    def senders(self):
        """Records the sender of every frame.* and options.* message the background gets from now on."""
        self.worker.eval("""(() => {
          globalThis.senders ??= chrome.runtime.onMessage.addListener((m, s) => {
            senders.seen.push({ route: m.route, url: s.url, origin: s.origin, frameId: s.frameId, tab: s.tab?.id ?? null,
                                document: typeof s.documentId });
          }) ?? { seen: [] };
          senders.seen = [];
          return 1;
        })()""")
        return lambda route: [s for s in self.worker.eval("senders.seen") if s["route"] == route]

    P_ONLY = ("popup.status", "popup.connect", "popup.cancel", "popup.unlock", "options.status", "popup.matches",
              "popup.recent", "popup.search", "popup.get", "popup.code", "popup.generate", "popup.lock", "popup.fill",
              "options.disconnect")

    def test_chromium_reports_a_frame_page_under_the_static_origin_and_f_is_that_origin(self):
        # Ruling (1), F-459, T77, INT-11.12: the iframe's src is the extension's dynamic URL; Chromium loads it under,
        # and MessageSender reports, the static origin chrome-extension://<id>, in a frame of the site's tab. F-539: that
        # frame page is refused every route of the popup and the options page. The same page as a tab's own page is
        # refused too (frameId 0), and so is a content script that sends a frame route.
        self.use(self.demo, self.work)
        seen = self.senders()
        page = self.open(A)
        frame = self.menu(page)
        place, own = self.inside(page, PLACE), "chrome-extension://" + self.id
        self.assertRegex(place["src"], r"^chrome-extension://[0-9a-f-]{36}/frames/fill-menu\.html#[0-9a-f]{32}$")
        token = place["src"].split("#")[1]
        at = {"url": "%s/frames/fill-menu.html#%s" % (own, token), "origin": own, "tab": page.tab, "document": "string"}
        ready = seen("frame.ready")
        self.assertEqual([{k: s[k] for k in at} for s in ready], [at])
        self.assertGreater(ready[0]["frameId"], 0)
        self.assertEqual(frame.eval("[location.origin, origin]"), [own, own])
        mark = self.larsal.mark()
        send = "chrome.runtime.sendMessage(%s).then((r) => r ?? 'none', () => 'none')"
        for route in self.P_ONLY:
            body = json.dumps({"route": route, "text": "a", "vault": "v", "id": "i", "kind": "passphrase", "token": token})
            self.assertEqual(frame.eval(send % body), "none", route)
            self.assertEqual([s["origin"] for s in seen(route)], [own], route)
        top = self.tab("%s/frames/fill-menu.html#%s" % (own, token))
        time.sleep(0.5)
        self.assertEqual(top.eval(FRAME)["rows"], [])
        for route in ("frame.ready", "options.status", "frame.pick"):
            self.assertEqual(top.eval(send % json.dumps({"route": route, "token": token, "index": 0, "x": 60, "y": 60})), "none")
        self.assertEqual({s["frameId"] for s in seen("frame.ready")[1:]}, {0})
        options = self.tab("%s/%s" % (own, OPTIONS))
        self.assertEqual(options.eval(ext.STATUS)["reach"], "ok")
        self.assertNotIn("logins.get", self.asked(mark))

    def test_the_frames_url_is_dynamic_and_a_page_cannot_frame_the_static_one(self):
        # T37, INT-11.17: runtime.getURL gives a host that is not the extension's id, another one in another start of the
        # browser; a page that frames the static URL gets the browser's blocked page, so it cannot show a copy by it.
        self.use(self.demo, self.work)
        page = self.open(A)
        self.menu(page)
        place = self.inside(page, PLACE)
        self.assertNotIn(self.id, place["src"])
        self.assertEqual((place["title"], place["popover"]), (self.words("MI11_101_d"), True))
        page.eval("(() => { const f = document.createElement('iframe'); f.src = 'chrome-extension://%s/frames/fill-menu.html';"
                  " document.body.append(f); return 1; })()" % self.id)
        time.sleep(0.6)
        self.assertEqual([i["url"] for i in self.targets("/frames/") if "#" not in i["url"]], [])
        home = driver.check_test_home(os.path.join(self.folder, "home-2"))
        os.makedirs(home)
        second = driver.Chrome(home=home)
        try:
            worker = second.worker(second.load_extension(self.pkg))
            ext.wait_for(lambda: worker.eval("typeof chrome") == "object")
            url = worker.eval("chrome.runtime.getURL('frames/fill-menu.html')")
        finally:
            second.close()
        self.assertRegex(url, r"^chrome-extension://[0-9a-f-]{36}/frames/fill-menu\.html$")
        self.assertNotEqual(url, place["src"].split("#")[0])

    COPY = """(url) => { const f = document.createElement('iframe'); f.src = url; f.id = 'copy';
      f.style.cssText = 'position:fixed;right:0;bottom:0;width:340px;height:200px'; document.body.append(f); }"""
    PICK = ("chrome.runtime.sendMessage({ route: 'frame.pick', token: location.hash.slice(1), index: 0, x: 60, y: 60 })"
            ".then((r) => r ?? 'none', () => 'none')")

    def copy_of(self, page, src, *but):
        """A second frame with the fill menu's page and its token, put into `page` by a test hook; its session, once loaded."""
        self.inside(page, self.COPY, src)
        target = ext.wait_for(lambda: next((i for i in self.targets(src.split("#")[1]) if i["targetId"] not in but), None))
        copy = self.chrome.attach(target["targetId"])
        self.assertTrue(ext.wait_for(lambda: copy.eval("document.readyState === 'complete' && location.hash !== ''")))
        return copy

    def dead(self, page, src):
        """Whether the token in `src` is dead: the frame page with it, in its own tab, gets no list and no pick."""
        copy = self.copy_of(page, src)
        time.sleep(0.4)
        got = (copy.eval(FRAME)["rows"], copy.eval(self.PICK))
        self.inside(page, "() => document.getElementById('copy').remove()")
        self.gone()
        return got == ([], "none")

    def test_a_menu_token_in_another_tab_is_refused(self):
        # T25, T40, INT-11.19: the token is 16 random bytes; the menu's page with it in another tab gets no list and
        # its pick does nothing.
        self.use(self.demo, self.work)
        other = self.open(B)
        page = self.open(A)
        frame = self.menu(page)
        src = self.inside(page, PLACE)["src"]
        self.assertRegex(src, r"#[0-9a-f]{32}$")
        mark = self.larsal.mark()
        copy = self.copy_of(other, src, frame.target)
        time.sleep(0.5)
        self.assertEqual((copy.eval(FRAME)["rows"], copy.eval(self.PICK)), ([], "none"))
        self.assertNotIn("logins.get", self.asked(mark))
        self.assertTrue(self.inside(page, PLACE))  # a token's own tab decides: the first menu stays
        self.pick(page, frame)
        self.filled(page, "demo", "demo-demo-password")

    def test_a_tokens_ten_minutes_end_it(self):
        # T40, INT-11.19: ten minutes after it was made, a pick in Larsal's own frame is refused and the menu closes.
        self.use(self.demo, self.work)
        page = self.open(A)
        frame = self.menu(page)
        mark = self.larsal.mark()
        self.worker.eval("globalThis.realNow = Date.now; Date.now = () => realNow.call(Date) + 600000; 1")
        try:
            self.pick(page, frame)
            self.assertTrue(self.gone())
        finally:
            self.worker.eval("Date.now = realNow; 1")
        self.assertEqual((page.eval(VALUES), self.asked(mark)), (["", ""], []))

    def test_a_second_frame_with_the_token_ends_it(self):
        # T40: a copy of the menu's page with its token in the same tab, after Larsal's own frame: the copy's
        # frame.ready ends the token, so the menu closes and neither picks.
        self.use(self.demo, self.work)
        page = self.open(A)
        frame = self.menu(page)
        mark = self.larsal.mark()
        copy = self.copy_of(page, self.inside(page, PLACE)["src"], frame.target)
        self.assertTrue(ext.wait_for(lambda: self.inside(page, PLACE) is None, 5))
        self.assertEqual((copy.eval(FRAME)["rows"], copy.eval(self.PICK)), ([], "none"))
        self.assertEqual((page.eval(VALUES), self.asked(mark)), (["", ""], []))

    def test_a_frame_with_another_token_gets_nothing_and_ends_nothing(self):
        # INT-11.19: the menu's page in the same tab with a token Larsal never gave: no list, no pick, and the menu's own
        # token is as good as before.
        self.use(self.demo, self.work)
        page = self.open(A)
        frame = self.menu(page)
        copy = self.copy_of(page, self.inside(page, PLACE)["src"].split("#")[0] + "#" + "0" * 32)
        time.sleep(0.4)
        self.assertEqual((copy.eval(FRAME)["rows"], copy.eval(self.PICK)), ([], "none"))
        self.pick(page, frame)
        self.filled(page, "demo", "demo-demo-password")

    def test_a_copy_that_comes_before_larsals_own_frame_ends_the_token(self):
        # T40: the copy's frame.ready comes first, so it gets the list; Larsal's own frame's then ends the token: no
        # pick of either counts, and nothing is filled.
        self.use(self.demo, self.work)
        page = self.open(A)
        self.inside(page, "() => { const real = larsalHost.show; larsalHost.show = (o) => { (%s)(o.url);"
                          " setTimeout(() => real(o), 1500); return true; }; }" % self.COPY)
        mark = self.larsal.mark()
        popups.trusted_click(page, "#user")
        copy = ext.wait_for(lambda: next(iter(self.targets()), None))
        copy = self.chrome.attach(copy["targetId"])
        self.assertTrue(ext.wait_for(lambda: copy.eval(FRAME)["rows"], 5))
        time.sleep(2)  # Larsal's own frame said frame.ready meanwhile
        self.assertEqual(copy.eval(self.PICK), "none")
        self.assertEqual((page.eval(VALUES), "logins.get" in self.asked(mark)), (["", ""], False))

    # ---- Who asks: nothing a page or its content script says is taken (INT-11.11, INT-11.12, INT-11.16) ----

    def test_a_body_that_names_another_url_or_frame_changes_nothing(self):
        # T22, ruling (2): url, top_url and frameId come from MessageSender alone.
        self.use(self.demo, self.work, self.other)
        page = self.open(A)
        bad = self.sites.url(B, "/login.html")
        mark = self.larsal.mark()
        self.inside(page, "(bad) => chrome.runtime.sendMessage({ route: 'fields.found', signIns: 1, newPasswords: 0, codes: 0,"
                          " url: bad, top_url: bad, origin: new URL(bad).origin, frameId: 0, documentId: 'x', tab: { id: 1, url: bad } })",
                    bad)
        self.larsal.wait(r"^reply logins\.find ", mark)
        got = self.inside(page, "(bad) => chrome.runtime.sendMessage({ route: 'menu.open', kind: 'signIn', url: bad, top_url: bad,"
                                " origin: new URL(bad).origin, frameId: 99 })", bad)
        self.assertEqual(sorted(got), ["page", "token"])
        finds = [line for line in self.larsal.since(mark) if line.startswith("request logins.find")]
        url = self.sites.url(A, "/login.html")
        self.assertEqual(len(finds), 2)
        for line in finds:
            self.assertIn("url=%s top_url=%s " % (url, url), line)
            self.assertNotIn(B, line)

    def test_a_fill_never_goes_to_an_iframe_a_message_names(self):
        # Ruling (2): a site-b.test iframe whose content script says it is the top frame stays an iframe: with "Fill
        # when a page loads" on it gets no fill and its tab no badge.
        self.use(self.other)
        self.options(load=True)
        top, child, _ = self.framed(wait=False)
        mark = self.larsal.mark()
        self.inside(top, "() => chrome.runtime.sendMessage({ route: 'fields.found', signIns: 1, newPasswords: 0, codes: 0,"
                         " frameId: 0, forms: {} })", host=B)
        time.sleep(QUIET)
        self.assertEqual((child.eval(VALUES), self.asked(mark), self.badge(top)), (["", ""], [], ""))

    def test_a_content_script_is_refused_every_frame_and_popup_route(self):
        # T24, INT-11.12.
        self.use(self.demo, self.work)
        page = self.open(A)
        self.menu(page)
        token = self.inside(page, PLACE)["src"].split("#")[1]
        mark = self.larsal.mark()
        for route in ("frame.ready", "frame.pick", "frame.code", "frame.size", "frame.popup", "popup.fill", "popup.get"):
            got = self.inside(page, "(m) => chrome.runtime.sendMessage(m).then((r) => r ?? 'none', () => 'none')", {
                "route": route, "token": token, "index": 0, "x": 60, "y": 60, "view": "search", "vault": "v", "id": "i"})
            self.assertEqual(got, "none", route)
        time.sleep(0.5)
        self.assertEqual((page.eval(VALUES), self.asked(mark)), (["", ""], []))
        self.assertTrue(self.inside(page, PLACE))  # and the menu's own token is as good as before

    def test_a_sandboxed_frame_is_refused_everything(self):
        # T23, INT-11.11, INT-11.16: a sandboxed iframe's origin is opaque: no menu, no mark, no request.
        self.use(self.demo, self.other)
        mark = self.larsal.mark()
        top, child, origin = self.framed("login&sandbox", wait=False)
        self.assertEqual(child.eval("origin"), "null")
        self.click_in(top, child, origin, "#user")
        time.sleep(QUIET)
        self.assertEqual((self.targets(), self.asked(mark), child.eval(VALUES)), ([], [], ["", ""]))

    def test_an_about_blank_frame_has_no_content_script(self):
        # T35, INT-11.16.
        self.use(self.demo, self.other)
        page = self.open(A)
        page.eval("""(() => {
          const f = document.createElement('iframe'); f.id = 'blank'; f.style.cssText = 'display:block;width:400px;height:90px';
          document.body.append(f);
          const i = f.contentDocument.createElement('input'); i.type = 'password'; i.id = 'p';
          i.style.cssText = 'width:300px;height:34px'; f.contentDocument.body.append(i); return 1; })()""")
        there = self.worker.eval("chrome.scripting.executeScript({ target: { tabId: %d, allFrames: true }, func: () => "
                                 "[location.protocol, typeof larsalPage] }).then((all) => all.map((r) => r.result))" % page.tab)
        self.assertEqual(sorted(there), [["about:", "undefined"], ["https:", "boolean"]])
        mark = self.larsal.mark()
        x, y = page.eval("(() => { const f = document.getElementById('blank').getBoundingClientRect(); return [f.x + 80, f.y + 24]; })()")
        self.click(page, x, y)
        self.assertEqual(page.eval("document.getElementById('blank').contentDocument.activeElement.id"), "p")
        time.sleep(QUIET)
        self.assertEqual((self.targets(), self.asked(mark)), ([], []))

    # ---- Where secrets go (INT-11.15) ----

    def test_after_a_fill_the_background_and_every_store_hold_no_secret(self):
        # T31, C2R4-3 (a)'s twin for the menu: a full heap snapshot of the service worker after a full garbage
        # collection holds neither the password nor the code; storage.local and storage.session hold the options alone.
        # Ruling (2): and the content script has dropped them: once the page empties its fields, a snapshot of the page's
        # own process holds no copy in any world; a string the test keeps in the content script's world is found there.
        self.use(self.demo, self.work)
        self.options(load=False)
        page = self.open(A)
        self.pick(page, self.menu(page))
        self.filled(page, "demo", "demo-demo-password")
        self.assertTrue(self.gone())
        time.sleep(0.5)
        text = popups.heap_text(self.worker)
        self.assertIn("logins.get", text)  # the snapshot is the background's own
        self.assertNotIn("demo-demo-password", text)
        kept = self.worker.eval("Promise.all([chrome.storage.local.get(null), chrome.storage.session.get(null)])")
        self.assertEqual((sorted(kept[0]), kept[1]), (["last_app_version", "options"], {}))
        self.assertNotIn("demo-demo-password", json.dumps(kept))
        page.eval("document.getElementById('user').value = document.getElementById('pass').value = ''; 1")
        self.inside(page, "() => { globalThis.probe = ['probe', 'kept', location.hostname].join('-'); }")
        text = popups.heap_text(page)
        self.assertIn("probe-kept-" + A, text)
        self.assertNotIn("demo-demo-password", text)

    def test_a_frame_that_navigated_meanwhile_gets_no_fill(self):
        # T32, INT-11.15, INT-11.12: Larsal's answer comes after the page went to another site: the fill is sent to the
        # one document that asked, which is gone. And the content script fills only for its own origin.
        self.use(self.demo, self.other)
        page = self.open(A)
        frame = self.menu(page)
        self.worker.eval("(() => { const real = chrome.tabs.sendMessage; globalThis.told = []; chrome.tabs.sendMessage = "
                         "function (id, m, o) { told.push([m.type, Object.keys(m).sort(), Object.keys(o).sort()]); "
                         "return real.call(chrome.tabs, id, m, o); }; globalThis.untell = () => { chrome.tabs.sendMessage = real; }; "
                         "return 1; })()")
        self.addCleanup(self.worker.eval, "untell(); 1")
        self.larsal.say("wait logins.get")
        mark = self.larsal.mark()
        self.pick(page, frame)
        self.larsal.wait(r"^waiting logins\.get$", mark)
        page.navigate(self.sites.url(B, "/login.html"))
        self.larsal.say("go")
        self.larsal.wait(r"^reply logins\.get ok$", mark)
        time.sleep(0.6)
        self.assertEqual(page.eval(VALUES), ["", ""])
        told = self.worker.eval("told")
        self.assertIn("menu.check", [t[0] for t in told])
        self.assertEqual({tuple(t[2]) for t in told}, {("documentId", "frameId")})
        send = ("chrome.tabs.sendMessage(%d, { type: 'fill', origin: %%s, username: 'u', password: 'p' }, { frameId: 0 })" % page.tab)
        self.assertEqual(self.worker.eval(send % json.dumps(self.sites.url(A, "")))["filled"], False)
        self.assertEqual(page.eval(VALUES), ["", ""])
        self.assertEqual(self.worker.eval(send % json.dumps(self.sites.url(B, "")))["filled"], True)  # the control

    def test_the_fill_message_holds_only_user_name_and_password(self):
        # INT-11.15, INT-02.21: logins.get's reply holds the code too; the one message to the page does not.
        self.use(self.demo, self.work)
        page = self.open(A)
        frame = self.menu(page)
        self.worker.eval("(() => { const real = chrome.tabs.sendMessage; globalThis.told = []; chrome.tabs.sendMessage = "
                         "function (id, m, o) { if (m.type === 'fill') told.push(Object.keys(m).sort()); return real.call("
                         "chrome.tabs, id, m, o); }; globalThis.untell = () => { chrome.tabs.sendMessage = real; }; return 1; })()")
        self.addCleanup(self.worker.eval, "untell(); 1")
        self.pick(page, frame)
        self.filled(page, "demo", "demo-demo-password")
        self.assertEqual(self.worker.eval("told"), [["origin", "password", "token", "type", "username"]])

    # ---- The frames' words, states and errors (INT-11.22, INT-11.31 to INT-11.33) ----

    def test_a_title_with_markup_shows_as_text_in_the_menu(self):
        # T02: the menu's part (the popup's is test_popup.py's test_b).
        self.use(self.demo, self.work)
        page = self.open(A)
        frame = self.menu(page)
        got = frame.eval(FRAME)
        self.assertEqual((got["rows"][1][0], got["images"]), ("Site A <img src=x onerror=alert(1)>", 0))
        self.assertEqual(frame.eval("document.querySelectorAll('img').length"), 0)

    def test_every_word_and_name_of_the_frames_is_a_message(self):
        # T49 for this story's two frames: each text is one of INT-11.22's messages, Larsal's data, the key mark or a
        # join; the accessible names are the menu's list (MI11-101 d) and each frame page's title and iframe name.
        self.use(self.demo, self.work)
        page = self.open(A)
        texts = """(() => { const out = []; const walk = (el) => { for (const n of el.childNodes) { if (n.nodeType === 3 &&
          n.data.trim()) out.push(n.data.trim()); else if (n.nodeType === 1 && n.getClientRects().length) walk(n); } };
          walk(document.body); return out; })()"""
        frame = self.menu(page)
        vault = popups.ISO("demo-vault")
        self.assertEqual(frame.eval(texts), [
            self.words("MI11_48", vault, "2"), "S", "Site A demo", "demo", "⏎", "S", self.work["title"], "work",
            self.words("MI11_49"), "Site A demo", self.words("MI11_50", vault)])
        ax = [(n["role"]["value"], n.get("name", {}).get("value")) for n in frame.send("Accessibility.getFullAXTree")["nodes"]
              if not n.get("ignored") and n["role"]["value"] in ("listbox", "option", "button", "RootWebArea")]
        self.assertEqual(ax, [("RootWebArea", self.words("MI11_101_d")), ("listbox", self.words("MI11_101_d")),
                              ("option", "Site A demo demo"), ("option", self.work["title"] + " work"),
                              ("button", self.words("MI11_49") + " Site A demo"), ("button", self.words("MI11_50", vault))])
        self.pick(page, frame)
        self.filled(page, "demo", "demo-demo-password")
        page.navigate(self.sites.url(A, "/two-factor.html"))
        frame = self.shown("one-time-code")
        got = frame.eval(texts)
        self.assertEqual((got[0], got[1], got[3]), (self.words("MI11_51"), "S", "Site A demo · demo"))
        self.assertEqual(got[4], self.words("MI11_100_p", got[4].split(" ")[0]))
        self.assertEqual((len(got), self.inside(page, PLACE)["title"], frame.eval("document.title")),
                         (5, self.words("MI11_51"), self.words("MI11_51")))

    def test_a_menu_with_no_match_shows_one_line_and_no_control(self):
        # The lead's (d), INT-11.31, INT-11.33: error 15 and every other error of logins.find; no row, no item.
        self.use(self.other)
        page = self.open(A)
        self.assertEqual(self.badge(page), "")
        for error, words in ((None, ("MI11_66",)), (1, ("MI11_105", popups.ISO("demo-vault"))), (12, ("MI11_71",))):
            with self.subTest(error):
                if error:
                    self.larsal.say("answer logins.find %d" % error)
                    self.larsal.wait(r"^answers logins\.find %d$" % error)
                frame = self.menu(page)
                got = frame.eval(FRAME)
                self.assertEqual((got["head"], got["failed"], got["rows"], got["items"]),
                                 (self.words("MI11_48_c"), self.words(*words), [], []))
                self.key(page, "Escape")
                self.assertTrue(self.gone())

    def test_an_error_of_a_pick_shows_its_words_in_one_line_and_fills_nothing(self):
        # T63, T88, INT-11.22's table, INT-11.33: the menu stays and nothing is filled; error 8 does not delete the
        # identification key.
        self.use(self.demo, self.work)
        page = self.open(A)
        key = self.worker.eval(ext.ID_KEY)["public"]
        browser = "Chrome"
        for error, words in ((6, ("MI11_65",)), (8, ("MI11_99", browser)), (15, ("MI11_66",)), (18, ("MI11_67",)),
                             (34, ("MI11_68",)), (42, ("MI11_69",)), (43, ("MI11_70",)), (12, ("MI11_71",)), (30, ("MI11_71",))):
            with self.subTest(error):
                frame = self.menu(page)
                self.larsal.say("answer logins.get %d" % error)
                self.larsal.wait(r"^answers logins\.get %d$" % error)
                self.pick(page, frame)
                self.assertTrue(ext.wait_for(lambda: frame.eval(FRAME)["failed"], 5))
                got = frame.eval(FRAME)
                self.assertEqual((got["failed"], len(got["rows"])), (self.words(*words), 2))
                self.assertEqual(page.eval(VALUES), ["", ""])
                self.key(page, "Escape")
                self.assertTrue(self.gone())
        self.assertEqual(self.worker.eval(ext.ID_KEY)["public"], key)

    def test_a_vault_locked_under_the_menu_shows_mi11_105(self):
        # T87, INT-11.22, INT-11.33.
        self.use(self.demo, self.work)
        page = self.open(A)
        frame = self.menu(page)
        mark = self.larsal.mark()
        self.larsal.say("lock")
        time.sleep(0.5)
        self.pick(page, frame)
        self.larsal.wait(r"^reply logins\.get error 1$", mark)
        self.assertTrue(ext.wait_for(lambda: frame.eval(FRAME)["failed"], 5))
        self.assertEqual(frame.eval(FRAME)["failed"], self.words("MI11_105", popups.ISO("demo-vault")))
        self.assertEqual(page.eval(VALUES), ["", ""])

    def test_a_menu_whose_background_was_started_anew_goes_at_the_next_click(self):
        # What the background holds of an open menu goes with its service worker; the next click in that menu, which
        # fills nothing, takes it off the page, and the field opens a new one.
        self.use(self.demo, self.work)
        page = self.open(A)
        frame = self.menu(page)
        url = "chrome-extension://%s/background.js" % self.id
        mine = lambda: [t["targetId"] for t in self.chrome.send("Target.getTargets")["targetInfos"]  # noqa: E731
                        if t["type"] == "service_worker" and t["url"] == url]
        old = mine()
        self.assertEqual(len(old), 1)
        row = self.at(page, frame, "[role=option]")
        self.chrome.send("Target.closeTarget", {"targetId": old[0]})
        self.assertTrue(ext.wait_for(lambda: old[0] not in mine(), 10))
        self.hover(page, *row, frame)
        self.click(page, *row)  # the frame's message starts the background again
        type(self).worker = self.chrome.worker(self.id)
        self.assertTrue(self.gone("fill-menu"))
        self.assertEqual(page.eval(VALUES), ["", ""])
        page.eval("document.activeElement.blur(); 1")
        frame = self.menu(page)
        self.pick(page, frame)
        self.assertTrue(ext.wait_for(lambda: page.eval(VALUES) == ["demo", "demo-demo-password"], 10), page.eval(VALUES))

    def test_a_host_that_answers_44_shows_mi11_01_in_the_menu(self):
        # T89: the host program is test_extension's PROXY, which answers the pick's box with plain error 44.
        self.use(self.demo, self.work)
        program = driver.inside(self.home, "proxy.py")
        with open(program, "w") as f:
            f.write(ext.PROXY)
        f = self.files
        ext.setup_host(self.home, ext.write_script(
            self.home, "proxy.sh", 'echo $$ >> "%s"\nLARSAL_TEST_INSTANCE_DIR="%s" exec "%s" -B -I %s "$@"\n' % (
                f["proxy-pids"], self.instance, sys.executable, " ".join('"%s"' % p for p in (
                    program, f["plan"], f["log"], f["proxied-pids"], ext.BRIDGE)))))
        try:
            mark = self.larsal.mark()
            os.kill(ext.pid_log(f["bridge-pids"])[-1], signal.SIGTERM)  # the port closes; the reconnect reaches PROXY
            time.sleep(1)
            page = self.open(A)
            frame = self.menu(page)
            with open(f["plan"], "w") as plan:
                json.dump([44], plan)
            mark = self.larsal.mark()
            self.pick(page, frame)
            self.assertTrue(ext.wait_for(lambda: frame.eval(FRAME)["failed"], 8), frame.eval(FRAME))
            self.assertEqual(frame.eval(FRAME)["failed"], self.words("MI11_01"))
            self.assertEqual((page.eval(VALUES), "logins.get" in self.asked(mark)), (["", ""], False))
        finally:
            ext.setup_host(self.home, self.relay)
            os.kill(ext.pid_log(f["proxy-pids"])[-1], signal.SIGTERM)
            time.sleep(1)

    # ---- Whose code a clicked code field shows (the lead's (c) and (h); T62) ----

    def test_a_clicked_code_field_shows_the_entry_last_filled_else_the_first_with_a_code(self):
        second = entry(self.sites, "Second with a code", "second", A, code=True)
        self.use(self.work, self.demo, second)
        page = self.open(A, "/two-factor.html")
        frame = self.menu(page, "#code", "one-time-code")
        self.assertEqual(frame.eval(FRAME)["entry"], "Site A demo · demo")  # (c)(2): the first whose code is true
        page.navigate(self.sites.url(A, "/login.html"))
        rest(page, 0.6)
        popup = self.popup()
        ext.wait_for(lambda: popup.eval("document.querySelectorAll('#found .xr').length") == 3)
        popups.trusted_click(popup, "#found .xr:nth-child(3) .fill")
        self.filled(page, "second", "demo-second-password")
        page.navigate(self.sites.url(A, "/two-factor.html"))
        rest(page, 0.8)
        self.assertEqual(self.targets(), [])  # the popup's fill brings no code frame by itself (INT-11.31)
        frame = self.menu(page, "#code", "one-time-code")
        self.assertEqual(frame.eval(FRAME)["entry"], "Second with a code · second")  # (c)(1)

    def test_a_code_field_of_another_site_gets_no_frame_and_larsals_error_18_shows_mi11_67(self):
        # T62, the lead's (c)(3), INT-02.23, R3-1: the entry filled in this tab fits site-a.test; a code field in a
        # site-b.test iframe gets no code frame, by itself or by a click, and Larsal is asked nothing for it. Where Larsal
        # refuses the code with error 18 (here its test answer, on site-a.test), the frame shows MI11-67 and no control.
        # Once the vault locked, the tab's last entry is forgotten: the next code field gets no frame by itself ((c)(4)).
        self.use(self.demo)
        page = self.open(A)
        self.pick(page, self.menu(page))
        self.filled(page, "demo", "demo-demo-password")
        mark = self.larsal.mark()
        page.navigate(self.sites.url(A, "/framed.html?page=two-factor&host=" + B))
        top, child, origin = self.child_of(page)
        self.click_in(top, child, origin, "#code")
        time.sleep(QUIET)
        self.assertEqual((self.targets(), self.asked(mark, "status"), child.eval(self.CODES)), ([], [], ["", ""]))
        page.navigate(self.sites.url(A, "/login.html"))
        rest(page, 0.6)
        self.pick(page, self.menu(page))
        self.filled(page, "demo", "demo-demo-password")
        self.larsal.say("answer code.get 18")
        self.larsal.wait(r"^answers code\.get 18$")
        page.navigate(self.sites.url(A, "/two-factor.html"))
        frame = self.shown("one-time-code")
        self.assertTrue(frame)
        self.assertTrue(ext.wait_for(lambda: frame.eval(FRAME)["failed"], 5))
        got = frame.eval(FRAME)
        self.assertEqual((got["head"], got["failed"], got["items"], got["code"]),
                         (self.words("MI11_51"), self.words("MI11_67"), [], ""))
        self.assertEqual(page.eval(self.CODES), ["", ""])
        self.key(page, "Escape")
        page.navigate(self.sites.url(A, "/login.html"))
        rest(page, 0.6)
        self.pick(page, self.menu(page))
        self.filled(page, "demo", "demo-demo-password")
        self.larsal.say("lock")
        time.sleep(0.4)
        self.larsal.say("unlock")
        time.sleep(0.4)
        page.navigate(self.sites.url(A, "/two-factor.html"))
        rest(page, 0.6)
        time.sleep(QUIET)
        self.assertEqual(self.targets(), [])

    def test_the_entry_last_filled_is_forgotten_on_another_site(self):
        # The lead's (c): the tab goes to another host and the ids go: the code field there opens no frame ((c)(4)), where
        # the entry just filled would be asked for and refused (the test above).
        self.use(self.demo)
        page = self.open(A)
        self.pick(page, self.menu(page))
        self.filled(page, "demo", "demo-demo-password")
        page.navigate(self.sites.url(B, "/two-factor.html"))
        rest(page, 0.6)
        mark = self.larsal.mark()
        popups.trusted_click(page, "#code")
        self.larsal.wait(r"^reply logins\.find ", mark)
        rest(page, 0.6)
        self.assertEqual((self.targets(), "code.get" in self.asked(mark)), ([], False))

    def test_a_code_field_after_another_error_shows_its_words(self):
        # The lead's (h): a vault that is locked: MI11-51 and MI11-105 in one line, no control.
        self.use(self.demo)
        page = self.open(A, "/two-factor.html")
        self.larsal.say("lock")
        time.sleep(0.4)
        got = self.menu(page, "#code", "one-time-code").eval(FRAME)
        self.assertEqual((got["head"], got["failed"], got["items"]),
                         (self.words("MI11_51"), self.words("MI11_105", popups.ISO("demo-vault")), []))

    def test_an_entry_larsal_asks_about_gives_one_code_per_click(self):
        # INT-02.23, INT-02.18: the code of an entry in state `ask` comes after Allow in Larsal's own prompt; when its
        # period ends the frame closes, and no second prompt comes without a click.
        self.use(dict(self.demo, allow=[]))
        page = self.open(A, "/two-factor.html")
        mark = self.larsal.mark()
        popups.trusted_click(page, "#code")
        question = self.larsal.wait(r"^question (\d+) access (\d+)$", mark)
        self.larsal.say("grant %s %s" % question.groups())
        frame = self.shown("one-time-code")
        self.assertRegex(frame.eval(FRAME)["code"], r"^\d{3} \d{3}$")
        frame.eval("globalThis.realNow = Date.now; Date.now = () => realNow.call(Date) + 60000; 1")
        self.assertTrue(self.gone("one-time-code"))
        time.sleep(0.5)
        self.assertEqual(self.asked(mark).count("code.get"), 1)

    def test_a_code_that_ran_out_is_asked_for_again(self):
        # INT-11.32: the seconds left run down to a new code from code.get, for an entry Larsal gives without asking.
        self.use(self.demo)
        page = self.open(A, "/two-factor.html")
        frame = self.menu(page, "#code", "one-time-code")
        mark = self.larsal.mark()
        frame.eval("globalThis.realNow = Date.now; Date.now = () => realNow.call(Date) + 60000; 1")
        self.larsal.wait(r"^reply code\.get ok$", mark)
        self.assertRegex(frame.eval(FRAME)["code"], r"^\d{3} \d{3}$")
        self.assertTrue(self.targets("one-time-code"))

    # ---- One frame at a time, and what closes it (INT-11.31, INT-11.35; T74) ----

    def test_the_focus_in_the_frame_keeps_it_and_enter_picks(self):
        # T74, INT-11.31: the down arrow in the field moves the focus into the frame, whose field's blur then closes
        # nothing; the arrows choose a row and go on to the items; ⏎ picks.
        self.use(self.demo, self.work)
        page = self.open(A)
        frame = self.menu(page)
        self.key(page, "ArrowDown")
        self.assertTrue(ext.wait_for(lambda: frame.eval("document.activeElement.getAttribute('role')") == "option", 3))
        rest(frame, 0.3)
        on = "[[...document.querySelectorAll('[role=option]')].findIndex((r) => r.ariaSelected === 'true'), document.activeElement.id]"
        for key, want in (("ArrowDown", [1, ""]), ("ArrowDown", [1, "search"]), ("ArrowDown", [1, "search"]), ("ArrowUp", [1, ""])):
            self.key(frame, key)
            self.assertEqual(frame.eval(on), want, key)  # the second entry has no code, so MI11-49 does not show
        rest(frame, 0.6)  # R2-3: the focus that came into the frame started its settle again
        self.key(frame, "Enter")
        self.filled(page, "work", "demo-work-password")

    def test_escape_a_click_outside_and_another_tab_close_the_frame_and_end_its_token(self):
        # T74, INT-11.35, INT-11.31: each close ends the token: the frame's own pick with it is refused.
        self.use(self.demo, self.work)
        page = self.open(A)
        page.eval("window.keys = []; addEventListener('keydown', (e) => keys.push(e.key)); 1")

        def elsewhere():
            self.tab("about:blank")

        for what, act in (("Escape in the field", lambda: self.key(page, "Escape")),
                          ("Escape in the frame", lambda: (self.key(page, "ArrowDown"), time.sleep(0.3), self.key(frame, "Escape"))),
                          ("a click on the page", lambda: popups.trusted_click(page, "#text")),
                          ("Tab", lambda: self.key(page, "Tab")),
                          ("the page's own blur()", lambda: page.eval("user.blur(); 1")),
                          ("another tab in front", elsewhere)):
            with self.subTest(what):
                frame = self.menu(page)
                src = self.inside(page, PLACE)["src"]
                act()
                self.assertTrue(self.gone(), what)
                self.assertEqual(self.badge(page), "2")  # no check failed
                page.send("Page.bringToFront")
                self.assertTrue(self.dead(page, src), what)
        self.assertEqual(page.eval("[keys, document.activeElement.id]")[0], ["Tab"])  # Escape closed the menu, not the page's own

    def test_a_code_frame_takes_the_menus_place(self):
        # T74, INT-11.35: one in-page frame per tab; the first frame's token is dead.
        self.use(self.demo, self.work)
        page = self.open(A)
        page.eval("(() => { const i = document.createElement('input'); i.id = 'code'; i.autocomplete = 'one-time-code';"
                  " i.style.cssText = 'display:block;margin-top:320px;width:320px;height:34px'; document.body.append(i); return 1; })()")
        rest(page, 0.6)
        self.menu(page)
        popups.trusted_click(page, "#code")
        frame = self.shown("one-time-code")
        self.assertEqual(len(self.targets()), 1)
        code = self.frames_code(page, frame)
        self.filled(page, "", "", code, read="['user', 'pass', 'code'].map((id) => document.getElementById(id).value)")

    def test_a_field_that_moves_or_goes_closes_its_menu_quietly(self):
        # INT-11.17: the menu lies under its field; a page that moves the field or takes it away gets no menu left
        # behind, and no "!", because nothing hid the menu. So does a window that moves (a page may move one it opened
        # itself, and so bring the menu under the pointer): here the content script reads another place on the screen.
        self.use(self.demo, self.work)
        for change in ("document.body.prepend(document.createElement('hr'))", "document.getElementById('form').remove()", None):
            with self.subTest(change):
                page = self.open(A)
                self.menu(page)
                if change:
                    page.eval(change + "; 1")
                else:
                    self.inside(page, "() => { Object.defineProperty(globalThis, 'screenY', { value: screenY - 40 }); }")
                self.assertTrue(self.gone())
                self.assertEqual(self.badge(page), "2")

    # ---- Search (T79), the popup's Fill (P-6, P-3), the commands (T71), the badge (T72), the option (INT-11.40) ----

    def test_search_opens_the_popup_on_its_search(self):
        # T79, INT-11.31: frame.popup and action.openPopup run inside the click; where the browser refuses, MI11-99
        # shows in one line and the menu stays.
        self.use(self.demo, self.work)
        page = self.open(A)
        frame = self.menu(page)
        frame.eval("chrome.action.openPopup = () => Promise.reject(new Error('refused')); 1")
        self.pick(page, frame, "#search")
        self.assertTrue(ext.wait_for(lambda: frame.eval(FRAME)["failed"], 5))
        self.assertEqual((frame.eval(FRAME)["failed"], len(self.targets())), (self.words("MI11_99", "Chrome"), 1))
        self.key(page, "Escape")
        self.gone()
        frame = self.menu(page)
        self.pick(page, frame, "#search")
        popup = self.popup_opened()
        self.assertTrue(ext.wait_for(lambda: popup.eval("document.activeElement.id") == "text", 5))
        self.assertTrue(self.gone())

    def test_the_popups_fill_fills_the_page_and_closes(self):
        # P-6, P-3, INT-11.13, INT-11.27, INT-11.28: Fill on a match, Fill sign-in in the entry frame and Fill code fill
        # the top page; the code the popup shows came from code.get. A page with no field for it: MI11-71, and the popup
        # stays. A click the page's own script makes does not count. No field had the focus, so the page's first form is
        # filled, not the one after it that has no user name field.
        self.use(self.demo, self.work)
        page = self.open(A)
        page.eval("(() => { const f = document.createElement('form'); f.innerHTML = '<input type=password id=again>'; "
                  "document.body.append(f); return 1; })()")
        rest(page, 0.6)
        popup = self.popup()
        self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelectorAll('#found .fill').length") == 2))
        mark = self.larsal.mark()
        popup.eval("document.querySelector('#found .fill').click(); 1")
        time.sleep(QUIET)
        self.assertEqual((page.eval(VALUES), "logins.get" in self.asked(mark)), (["", ""], False))
        popups.trusted_click(popup, "#found .xr:nth-child(2) .fill")
        self.filled(page, "work", "demo-work-password")
        self.assertEqual(page.eval("again.value"), "")
        self.assertTrue(ext.wait_for(lambda: popups.popup_gone(self.chrome, self.id), 5))
        self.assertRegex("\n".join(self.larsal.since(mark)), r"request logins\.get url=%s top_url=%s " % (
            (re.escape(self.sites.url(A, "/login.html")),) * 2))
        popup = self.popup()
        self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelectorAll('#found .who').length") == 2))
        popups.trusted_click(popup, "#found .who")
        self.assertTrue(ext.wait_for(lambda: popup.eval("document.getElementById('username').textContent") == "demo", 5))
        popups.trusted_click(popup, "#fill-entry")
        self.filled(page, "demo", "demo-demo-password")
        self.assertTrue(ext.wait_for(lambda: popups.popup_gone(self.chrome, self.id), 5))
        page.navigate(self.sites.url(A, "/two-factor.html"))
        rest(page, 0.6)
        popup = self.popup()
        self.assertTrue(ext.wait_for(lambda: re.match(r"^\d{3} \d{3}$", popup.eval(
            "document.querySelector('#codes .code')?.textContent ?? ''")), 5))
        popups.trusted_click(popup, "#found .fill")  # a sign-in on a page that has only a code field
        self.assertTrue(ext.wait_for(lambda: not popup.eval("document.getElementById('failed').hidden"), 5))
        self.assertEqual(popup.eval("document.getElementById('failed').textContent"), self.words("MI11_71"))
        popups.trusted_click(popup, "#codes .fill")
        self.assertTrue(ext.wait_for(lambda: re.match(r"^\d{6}$", page.eval(self.CODES)[0]), 5))
        self.assertEqual(page.eval(self.CODES)[1], "")

    def test_the_popups_fill_goes_to_the_frame_that_last_had_the_focus(self):
        # INT-11.13: the iframe whose sign-in field had the focus, not the top page's form; Larsal asks (INT-02.19). No
        # iframe shows a menu (R3-1).
        self.use(self.demo, self.other)
        top, child, origin = self.framed(wait=False)
        self.click_in(top, child, origin, "#user")
        popup = self.popup()
        self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelectorAll('#found .fill').length") == 1))
        mark = self.larsal.mark()
        popups.trusted_click(popup, "#found .fill")
        self.larsal.wait(r"^request logins\.get url=%s top_url=%s " % (
            re.escape(self.sites.url(B, "/login.html")), re.escape(self.sites.url(A, "/framed.html?page=login&host=" + B))), mark)

    def test_r2_4_the_popups_fill_goes_to_the_field_the_user_acted_in_not_to_an_iframe_that_takes_the_focus(self):
        # R2-4 (C2-03; probes h04 and h06): an iframe of another site, and one of another origin of the same site
        # (sub.site-a.test), call focus() on their own user name field every 300 ms. The user clicked the top page's
        # field; the popup's Fill goes there, and Larsal is asked nothing about the iframe.
        self.use(self.demo, self.work)
        for host in (B, "sub." + A):
            with self.subTest(host):
                page = self.open(A)
                page.eval("(() => { const f = document.createElement('iframe'); f.id = 'ad'; f.src = 'https://%s:' + "
                          "location.port + '/login.html'; f.style.cssText = 'width:600px;height:300px'; "
                          "document.body.append(f); return 1; })()" % host)
                self.assertTrue(ext.wait_for(lambda: self.inside(page, "() => document.readyState", host=host) == "complete"))
                rest(page, 0.6)
                self.inside(page, "() => { setInterval(() => document.getElementById('user').focus(), 300); }", host=host,
                            world="MAIN")
                popups.trusted_click(page, "#user")
                time.sleep(1)
                self.assertEqual(page.eval("document.activeElement.id"), "ad")  # the iframe took the focus
                popup = self.popup()
                self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelectorAll('#found .fill').length") == 2))
                mark = self.larsal.mark()
                popups.trusted_click(popup, "#found .fill")
                self.filled(page, "demo", "demo-demo-password")
                self.assertEqual(self.inside(page, "() => %s" % VALUES, host=host), ["", ""])
                self.assertNotIn(host + ":", "\n".join(self.larsal.since(mark)))
                self.close_popup(popup)
                self.shut(page)

    def command(self, name):
        """One keyboard command as the browser gives it to the extension: the pinned Chromium, headless, takes no
        shortcut from DevTools' key events (the first test below shows it), so this calls the event itself (T71)."""
        self.worker.eval("chrome.tabs.query({ active: true, lastFocusedWindow: true }).then(([t]) => "
                         "chrome.commands.onCommand.dispatch(%s, t)); 1" % json.dumps(name))

    def test_the_fill_command_fills_the_best_match_at_once(self):
        # T71, INT-11.41, the lead's (a): logins.find's first entry into the top page's form, with no menu, whatever
        # the menu's option says; a page with no match: nothing is sent. The manifest asks for no new permission.
        self.use(self.demo, self.work)
        page = self.open(A)
        self.key(page, "F", modifiers=1 | 8)  # Alt+Shift+F as a key event
        time.sleep(0.8)
        by_key = page.eval(VALUES)[0] != ""
        print("T71: a key event %s the command" % ("gives" if by_key else "does not give"), file=sys.stderr)
        for menu in (True, False):
            self.options(menu=menu)
            page.eval("user.value = pass.value = ''; 1")
            mark = self.larsal.mark()
            self.command("fill-best-match")
            self.filled(page, "demo", "demo-demo-password")
            self.assertEqual((self.targets(), self.asked(mark)), ([], ["logins.find", "logins.get"]))
        self.shut(page)
        page = self.open(B)
        mark = self.larsal.mark()
        self.command("fill-best-match")
        time.sleep(QUIET)
        self.assertEqual((page.eval(VALUES), self.asked(mark)), (["", ""], ["logins.find"]))

    def test_the_fill_command_in_an_iframe_fills_the_best_match_at_once(self):
        # T71's iframe case, the lead's (a) and (h), R3-1: no iframe shows an in-page frame, so in the iframe whose field
        # had the focus the command fills logins.find's first entry at once, as the popup's Fill does, whatever the menu's
        # option says: in an iframe of the page's own origin with no question; in one of another site Larsal asks first
        # (INT-02.19), and nothing fills before the grant.
        self.use(self.demo, self.other)
        top, child, origin = self.framed(host=A, wait=False)
        self.click_in(top, child, origin, "#user")
        for menu in (True, False):
            self.options(menu=menu)
            child.eval("user.value = pass.value = ''; 1")
            mark = self.larsal.mark()
            self.command("fill-best-match")
            self.filled(child, "demo", "demo-demo-password")
            self.assertEqual((self.targets(), self.asked(mark)), ([], ["logins.find", "logins.get"]))
        self.options()
        self.shut(top)
        top, child, origin = self.framed(wait=False)
        self.click_in(top, child, origin, "#user")
        mark = self.larsal.mark()
        self.command("fill-best-match")
        question = self.larsal.wait(r"^question (\d+) access (\d+)$", mark)
        self.assertEqual((self.targets(), child.eval(VALUES)), ([], ["", ""]))
        self.larsal.say("grant %s %s" % question.groups())
        self.filled(child, "demo-b", "demo-demo-b-password")

    def test_the_generate_command_opens_the_popup_on_its_generator(self):
        # INT-11.41, the lead's (a): the opening only; the value waits for E7-S7h (password.generate's error 12).
        self.use(self.demo, self.work)
        self.open(A)
        self.command("generate-password")
        popup = self.popup_opened()
        self.assertTrue(ext.wait_for(lambda: popup.eval("document.body.dataset.readyView") == "generator", 5))

    def test_the_badge_counts_the_tabs_matches(self):
        # T72, INT-11.42: per tab, and gone with the tab's document.
        self.use(self.demo, self.work)
        self.worker.eval("(() => { const real = chrome.action.setBadgeText; globalThis.badges = []; chrome.action.setBadgeText = "
                         "function (o) { badges.push(o); return real.call(chrome.action, o); }; globalThis.unbadge = () => { "
                         "chrome.action.setBadgeText = real; }; return 1; })()")
        self.addCleanup(self.worker.eval, "unbadge(); 1")
        page = self.open(A)
        self.assertEqual(self.badge(page), "2")
        other = self.open(B)
        self.assertEqual(self.badge(other), "")
        page.send("Page.bringToFront")
        self.assertEqual(self.badge(page), "2")
        page.navigate(self.sites.url(B, "/login.html"))
        rest(page, 0.8)
        self.assertEqual(self.badge(page), "")
        self.assertTrue(all(isinstance(b.get("tabId"), int) for b in self.worker.eval("badges")))

    def test_the_marks_follow_the_menus_switch(self):
        # INT-11.40: "Show the Larsal menu in sign-in fields" off: no mark in the page that is open, no menu on a click;
        # on again: both, with no reload.
        self.use(self.demo, self.work)
        page = self.open(A)
        x, y = page.eval("(() => { const r = user.getBoundingClientRect(); return [r.right - 18, r.y + r.height / 2]; })()")
        mark = "document.elementFromPoint(%f, %f).localName" % (x, y)
        self.assertEqual(page.eval(mark), "div")
        self.options(menu=False)
        self.assertTrue(ext.wait_for(lambda: page.eval(mark) == "input", 3))
        popups.trusted_click(page, "#user")
        time.sleep(QUIET)
        self.assertEqual(self.targets(), [])
        self.options(menu=True)
        self.assertTrue(ext.wait_for(lambda: page.eval(mark) == "div", 3))
        # A field the page took out since the last look gets no mark, and the others keep theirs.
        self.assertEqual(self.inside(page, "() => { larsalHost.marks([document.createElement('input'), "
                                           "document.getElementById('user')], () => {}); return 1; }"), 1)
        self.assertEqual(page.eval(mark), "div")

    def test_hidden_fields_are_not_offered_and_never_filled(self):
        # INT-11.16 on the page (Princeton CITP): a password field the page hides gets no menu; one hidden after the
        # menu opened, before the fill, gets nothing.
        self.use(self.other)
        self.options(load=True)
        for how in ("opacity:0", "display:none", "visibility:hidden", "width:0;height:0;padding:0;border:0",
                    "position:absolute;left:-5000px", "clip-path:inset(50%)"):
            with self.subTest(how):
                page = self.tab("about:blank")
                page.send("Page.addScriptToEvaluateOnNewDocument", {"source": "addEventListener('DOMContentLoaded', () => "
                          "{ document.getElementById('pass').style.cssText = %s; })" % json.dumps(how)})
                page.navigate(self.sites.url(B, "/login.html"))
                time.sleep(QUIET)
                popups.trusted_click(page, "#user")
                time.sleep(0.5)
                self.assertEqual((page.eval(VALUES), self.targets()), (["", ""], []))

    def test_r2_5_the_page_load_fill_fills_only_a_form_the_user_sees(self):
        # R2-5 (C2-04, C1 F2; Princeton CITP's invisible forms; probes h05 and p7), R3-3 (C1R2-03; Checker 1's probe l1):
        # with "Fill when a page loads" on, the form fills at load only where each field is the top element at its
        # middle, with an opacity of 1, no filter and no blend mode on it and all it lies in, text, text fill and caret
        # that show, no clip or mask of R2-1's family, and at least 20 by 8 px. Else nothing fills and the badge stays
        # "1". Control: the plain page fills. Fields whose text has their own background's colour (white on white) still
        # fill: no contrast is read, the opt-in fill's known gap (R3-3).
        self.use(self.other)
        self.options(load=True)
        each = "for (const i of document.querySelectorAll('input')) i.style.cssText += %s"
        cases = {
            "a cover over the form (h05)": "const c = document.createElement('div'); c.style.cssText = 'position:absolute;"
                                           "left:0;top:0;width:100%;height:300px;background:#fff;z-index:9'; document.body.append(c)",
            "behind a picture (p7)": "const o = document.createElement('div'); o.style.cssText = 'position:fixed;inset:0;"
                                     "background:#fff;z-index:9'; document.documentElement.append(o)",
            "a faint form (h05)": "document.getElementById('form').style.opacity = '.01'",
            "fields at opacity .02 (p7)": each % "';opacity:.02'",
            "clear text and caret (h05)": each % "';color:transparent;caret-color:transparent'",
            "text nearly clear": each % "';color:rgba(0, 0, 0, .3)'",
            "a clear caret alone": each % "';caret-color:transparent'",
            "fields of 2 by 2 px (p7)": each % "';width:2px;height:2px;border:0;padding:0'",
            "fields 19 px wide": each % "';width:19px'",
            "fields 7 px high": each % "';height:7px;border:0;padding:0'",
            "a mask on the form": "document.getElementById('form').style.maskImage = 'linear-gradient(transparent, transparent)'",
            "a clip-path on body": "document.body.style.clipPath = 'inset(1px)'",
            "a filter opacity(0) on the form (l1)": "document.getElementById('form').style.filter = 'opacity(0)'",
            "fields under a filter opacity(.02) (l1)": each % "';filter:opacity(.02)'",
            "a blur filter on body (l1)": "document.body.style.filter = 'blur(30px)'",
            "the text's fill clear, the caret seen (l1)": each % "';-webkit-text-fill-color:transparent'",
            "the text's fill and the caret clear (l1)": each % "';-webkit-text-fill-color:transparent;caret-color:transparent'",
            "a blend mode on a white form (l1)": "document.getElementById('form').style.mixBlendMode = 'screen'; "
                                                 "document.body.style.background = '#fff'; " + each % "';background:#fff;"
                                                 "color:#fff;border-color:#fff'",
            "plain": "",
        }
        for what, change in cases.items():
            with self.subTest(what):
                mark = self.larsal.mark()
                page = self.tab("about:blank")
                page.send("Page.addScriptToEvaluateOnNewDocument", {"source": "addEventListener('DOMContentLoaded', () => "
                                                                              "{ %s; })" % change})
                page.navigate(self.sites.url(B, "/login.html"))
                page.tab = self.worker.eval("chrome.tabs.query({ active: true, lastFocusedWindow: true }).then(([t]) => t.id)")
                if what == "plain":
                    self.filled(page, "demo-b", "demo-demo-b-password")
                else:
                    self.larsal.wait(r"^reply logins\.get ", mark)
                    rest(page, 0.6)
                    self.assertEqual((page.eval(VALUES), self.badge(page)), (["", ""], "1"))
                self.shut(page)

    def test_r2_6_a_window_too_narrow_for_a_200_px_menu_shows_none_and_the_popup_fills_it(self):
        # R2-6 (C1 F3; probe q2), in a window of its own, as no iframe shows a menu (R3-1): a window 48 px wide, where the
        # menu would be 32 px wide: a click in its field opens none and asks Larsal nothing; the popup's Fill fills that
        # form. Control: 216 px wide, the menu shows, 200 px wide.
        self.use(self.demo, self.work)
        for width in (216, 48):
            with self.subTest(width):
                page = self.open(A, width=width)
                mark = self.larsal.mark()
                self.click(page, 30, page.eval("user.getBoundingClientRect().y + 17"))
                if width == 216:
                    self.assertTrue(self.shown())
                    self.assertEqual(self.inside(page, PLACE)["width"], 200)
                    self.shut(page)
                    continue
                time.sleep(QUIET)
                self.assertEqual((self.targets(), self.asked(mark, "status")), ([], []))
                popup = self.popup()
                self.assertTrue(ext.wait_for(lambda: popup.eval("document.querySelectorAll('#found .fill').length") == 2))
                popups.trusted_click(popup, "#found .fill")
                self.filled(page, "demo", "demo-demo-password")

    # ---- R2-7: one test for each rule of C1's F4 (a) to (k) ----

    def test_r2_7a_a_picked_code_goes_only_into_the_field_its_frame_showed_at(self):
        # INT-11.31, INT-11.32: the code frame showed at a second code field, which the page then turns into another
        # kind; the pick fills neither that field nor the page's first code field.
        self.use(self.demo)
        page = self.open(A, "/two-factor.html")
        page.eval("(() => { const i = document.createElement('input'); i.id = 'code2'; i.autocomplete = 'one-time-code';"
                  " i.style.cssText = 'display:block;width:320px;height:34px'; document.body.append(i); return 1; })()")
        rest(page, 0.6)
        frame = self.menu(page, "#code2", "one-time-code")
        page.eval("document.getElementById('code2').autocomplete = 'off'; 1")
        rest(page, 0.6)
        self.frames_code(page, frame)
        time.sleep(QUIET)
        self.assertEqual(page.eval("['code', 'code2'].map((id) => document.getElementById(id).value)"), ["", ""])

    def test_r2_7b_a_pick_fills_only_the_form_of_its_field(self):
        # INT-11.13, INT-11.15: the menu showed at a second sign-in form's field, and the page then takes that form's
        # password field away (another type); the pick fills neither form, not the page's first one either.
        self.use(self.demo, self.work)
        page = self.open(A)
        page.eval("(() => { const f = document.createElement('form'); f.innerHTML = '<input id=user2 autocomplete=username>"
                  "<input id=pass2 type=password>'; for (const i of f.children) i.style.cssText = 'display:block;"
                  "width:320px;height:34px'; document.body.append(f); return 1; })()")
        rest(page, 0.6)
        frame = self.menu(page, "#user2")
        page.eval("document.getElementById('pass2').type = 'text'; 1")
        rest(page, 0.6)
        self.pick(page, frame)
        time.sleep(QUIET)
        self.assertEqual(page.eval("['user', 'pass', 'user2', 'pass2'].map((id) => document.getElementById(id).value)"),
                         [""] * 4)

    def test_r2_7c_the_background_keeps_no_title_of_the_entry_it_filled(self):
        # The lead's (c): the tab's last filled entry is kept by its ids alone: after the pick and a full garbage
        # collection, the background's heap holds the entry's title nowhere.
        titled = entry(self.sites, "Title kept nowhere", "titled", A, code=True)
        self.use(titled)
        page = self.open(A)
        self.pick(page, self.menu(page))
        self.filled(page, "titled", "demo-titled-password")
        self.assertTrue(self.gone())
        time.sleep(0.5)
        text = popups.heap_text(self.worker)
        self.assertIn("logins.get", text)  # the snapshot is the background's own
        self.assertNotIn("Title kept nowhere", text)

    def test_r2_7d_the_code_frame_that_comes_by_itself_stays_on_the_host_of_the_pick(self):
        # INT-11.31: after a pick of an entry with a code, the code field of an iframe of another host gets no frame by
        # itself, and Larsal is asked nothing about that iframe.
        self.use(self.demo)
        page = self.open(A)
        self.pick(page, self.menu(page))
        self.filled(page, "demo", "demo-demo-password")
        mark = self.larsal.mark()
        page.navigate(self.sites.url(A, "/framed.html?page=two-factor&host=" + B))
        self.child_of(page)
        time.sleep(QUIET)
        self.assertEqual(([line for line in self.larsal.since(mark) if B + ":" in line], self.targets()), ([], []))

    def test_r2_7e_the_code_frame_that_comes_by_itself_waits_ten_minutes_at_most(self):
        # INT-11.31, INT-11.19's ten minutes: the next code field on the same host, ten minutes after the pick, gets no
        # frame by itself (the background's clock runs ten minutes ahead here).
        self.use(self.demo)
        page = self.open(A)
        self.pick(page, self.menu(page))
        self.filled(page, "demo", "demo-demo-password")
        self.worker.eval("globalThis.realNow = Date.now; Date.now = () => realNow.call(Date) + 600000; 1")
        try:
            mark = self.larsal.mark()
            page.navigate(self.sites.url(A, "/two-factor.html"))
            self.larsal.wait(r"^reply logins\.find ", mark)
            time.sleep(QUIET)
            self.assertEqual((self.targets(), "code.get" in self.asked(mark)), ([], False))
        finally:
            self.worker.eval("Date.now = realNow; 1")

    def test_r2_7f_a_read_only_or_disabled_password_field_makes_no_sign_in_form(self):
        # INT-11.16: a password field the user cannot type in is not offered: the user name field before it opens no menu.
        self.use(self.demo, self.work)
        for how in ("readOnly", "disabled"):
            with self.subTest(how):
                page = self.open(A)
                page.eval("document.getElementById('pass').%s = true; 1" % how)
                rest(page, 0.6)
                mark = self.larsal.mark()
                popups.trusted_click(page, "#user")
                time.sleep(QUIET)
                self.assertEqual((self.targets(), self.asked(mark, "status", "logins.find")), ([], []))
                self.shut(page)

    def test_r2_7g_a_menu_comes_only_to_a_field_that_still_has_the_focus(self):
        # INT-11.13: Larsal's answer for the menu comes after the user clicked elsewhere on the page: no menu.
        self.use(self.demo, self.work)
        page = self.open(A)
        self.larsal.say("wait logins.find")
        mark = self.larsal.mark()
        popups.trusted_click(page, "#user")
        self.larsal.wait(r"^waiting logins\.find$", mark)
        popups.trusted_click(page, "#text")
        self.assertNotEqual(page.eval("document.activeElement.id"), "user")
        self.larsal.say("go")
        self.larsal.wait(r"^reply logins\.find ", mark)
        time.sleep(QUIET)
        self.assertEqual(self.targets(), [])

    def test_r2_7i_a_content_script_of_another_frame_cannot_close_the_menu(self):
        # INT-11.19, INT-11.35: the menu's token, sent in a frame.close by the content script of another frame of the tab,
        # ends nothing: the menu stays, with no "!", and its pick fills.
        self.use(self.demo, self.work)
        page = self.open(A)
        page.eval("(() => { const f = document.createElement('iframe'); f.src = 'https://%s:' + location.port + "
                  "'/login.html'; f.style.cssText = 'width:400px;height:200px'; document.body.append(f); return 1; })()" % B)
        self.assertTrue(ext.wait_for(lambda: self.inside(page, "() => document.readyState", host=B) == "complete"))
        frame = self.menu(page)
        token = self.inside(page, PLACE)["src"].split("#")[1]
        for doubt in (False, True):
            self.inside(page, "(token, doubt) => chrome.runtime.sendMessage({ route: 'frame.close', token, doubt })"
                              ".then(() => 1, () => 1)", token, doubt, host=B)
        time.sleep(0.5)
        self.assertTrue(self.inside(page, PLACE))
        self.assertEqual(self.badge(page), "2")
        self.pick(page, frame)
        self.filled(page, "demo", "demo-demo-password")

    def test_r2_7j_a_menu_closed_before_its_frame_said_ready_leaves_its_token_dead(self):
        # INT-11.19, INT-11.35: the frame closes (Escape) before its page asked for its content; a copy of that page
        # with the token gets no list and no pick.
        self.use(self.demo, self.work)
        page = self.open(A)
        self.inside(page, "() => { larsalHost.show = (o) => { globalThis.src = o.url; return true; }; }")
        mark = self.larsal.mark()
        popups.trusted_click(page, "#user")
        self.assertTrue(ext.wait_for(lambda: self.inside(page, "() => globalThis.src ?? null")))
        self.key(page, "Escape")
        time.sleep(0.4)
        copy = self.copy_of(page, self.inside(page, "() => globalThis.src"))
        time.sleep(0.4)
        self.assertEqual((copy.eval(FRAME)["rows"], copy.eval(self.PICK)), ([], "none"))
        self.assertEqual((page.eval(VALUES), "logins.get" in self.asked(mark)), (["", ""], False))

    def test_r2_7k_a_new_field_leaves_the_badges_exclamation_mark(self):
        # INT-11.42 ("until the popup opens"): after a safety close, a page that adds a field, and so reports its fields
        # anew, does not wipe the "!".
        self.use(self.demo, self.work)
        page = self.open(A)
        self.assertEqual(self.after(page, self.menu(page), WAYS["opacity 0 on the host"])[3], "!")
        mark = self.larsal.mark()
        page.eval("(() => { const i = document.createElement('input'); i.autocomplete = 'one-time-code'; "
                  "i.style.cssText = 'display:block;width:320px;height:34px'; document.body.append(i); return 1; })()")
        self.larsal.wait(r"^reply logins\.find ", mark)
        rest(page, 0.4)
        self.assertEqual(self.badge(page), "!")

    def test_a_tab_open_before_the_install_gets_the_menu(self):
        # INT-11.3: `scripting` puts the content scripts into tabs that were open when the extension came.
        self.use(self.demo, self.work)
        page = self.first
        page.send("Page.bringToFront")
        page.tab = self.worker.eval("chrome.tabs.query({ active: true, lastFocusedWindow: true }).then(([t]) => t.id)")
        self.pick(page, self.menu(page))
        self.filled(page, "demo", "demo-demo-password")


class HttpSites:
    """The demo pages over plain http on 127.0.0.1, with the Host header's folder (T30's http page)."""

    def __init__(self, folder):
        root, self.spki = os.path.join(HERE, "sites"), None

        class Handler(http.server.SimpleHTTPRequestHandler):
            def translate_path(self, path):
                name = os.path.basename(urllib.parse.urlsplit(path).path)
                return os.path.join(root, self.headers["Host"].split(":")[0], name)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def url(self, host, path="/"):
        return "http://%s:%d%s" % (host, self.port, path)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class FillOverHttp(WithLarsal):
    SITES = HttpSites

    def test_with_the_option_on_a_page_over_http_does_not_fill_on_load(self):
        # T30, INT-11.14: the entry fits the http page and Larsal would give it without asking: the load fills nothing,
        # and the user's own pick does (the control).
        self.use(entry(self.sites, "Site B over http", "demo-b", B, scheme="http"))
        self.options(load=True)
        mark = self.larsal.mark()
        page = self.open(B)
        time.sleep(QUIET)
        self.assertEqual((page.eval("[location.protocol, ...%s]" % VALUES), self.asked(mark, "status")),
                         (["http:", "", ""], ["logins.find"]))
        self.assertEqual(self.badge(page), "1")
        self.pick(page, self.menu(page))
        self.filled(page, "demo-b", "demo-demo-b-password")


class FrameParity(unittest.TestCase):
    """The two in-page frames and Larsal's mark as a page shows them, light and dark, against the locked frames: each
    drawn by content/host.js over the mockup's own page, at the mockup's own field, in the same Chrome (no host)."""

    @classmethod
    def setUpClass(cls):
        cls.folder = driver.run_root("larsal-frames-")
        cls.addClassCleanup(shutil.rmtree, cls.folder, True)
        cls.out = os.environ.get("LARSAL_PARITY_DIR") or os.path.join(cls.folder, "parity")
        os.makedirs(cls.out, exist_ok=True)
        cls.home = driver.check_test_home(os.path.join(cls.folder, "home"))
        os.makedirs(cls.home)
        pkg = ext.test_package(cls.folder, "fed-frame", test_page=False)
        with open(os.path.join(pkg, "manifest.json")) as f:
            manifest = json.load(f)
        manifest["content_scripts"][0]["js"].remove("content/page.js")  # the test calls the frame host itself
        with open(os.path.join(pkg, "manifest.json"), "w") as f:
            json.dump(manifest, f)
        sites = os.path.join(cls.folder, "sites")
        os.makedirs(sites)
        os.symlink(popups.MOCKUP, os.path.join(sites, A))  # the mockup over the demo https server
        cls.sites = driver.TestSites(cls.folder, root=sites)
        cls.addClassCleanup(cls.sites.close)
        cls.chrome = driver.Chrome(sites=cls.sites, home=cls.home)
        cls.addClassCleanup(cls.chrome.close)  # fails on a guard hit, a focus change or a changed owner file
        cls.id = cls.chrome.load_extension(pkg)
        cls.worker = cls.chrome.worker(cls.id)
        cls.tab = cls.chrome.open("about:blank", 1600, 1000)
        cls.tab.tab = cls.worker.eval("chrome.tabs.query({ active: true, lastFocusedWindow: true }).then(([t]) => t.id)")
        cls.in_page = []

    @classmethod
    def tearDownClass(cls):
        table(cls.out, cls.in_page, "In headless Chrome (the pinned Chromium).")

    def tearDown(self):
        self.assertEqual(ext.outside_loopback(self.chrome.pids()), [])

    def grab(self, rect, path=None):
        x, y = self.tab.eval("[scrollX, scrollY]")  # the clip counts from the document's corner, `rect` from the window's
        data = self.tab.send("Page.captureScreenshot", {"format": "png", "clip": {
            "x": rect[0] + x, "y": rect[1] + y, "width": rect[2], "height": rect[3], "scale": 1}})["data"]
        if path:
            with open(path, "wb") as f:
                f.write(base64.b64decode(data))
        return "data:image/png;base64," + data

    def changed(self, a, b, masks=()):
        return self.tab.eval(popups.COMPARE_MASKED % {"a": json.dumps(a), "b": json.dumps(b),
                                                      "masks": json.dumps(masks), "scale": 1}, timeout=60)

    def compare(self, frame, dark):
        title, name, fed = IN_PAGE[frame]
        theme = "dark" if dark else "light"
        media = {"features": [{"name": "prefers-color-scheme", "value": theme}]}
        self.tab.send("Emulation.setEmulatedMedia", media)
        popups.PopupParity.mockup(self, title, dark, at=popups.T0)
        theirs = self.tab.eval(popups.SPEC_READY % ", ".join([XI] * 3))
        locked = self.tab.eval(LOCKED)
        logos = self.tab.eval(popups.LOGOS % XI)
        rings = popups.PopupParity.rings(self, self.tab, XI)
        rect = around(locked["box"])
        self.tab.eval("document.fonts.ready.then(() => 1)")
        time.sleep(0.3)
        b = self.grab(rect, os.path.join(self.out, "%s-%s-mockup.png" % (frame, theme)))
        url = self.worker.eval("chrome.runtime.getURL('frames/%s.html')" % name) + "#" + "0" * 32
        label = self.worker.eval("chrome.i18n.getMessage(%s)" % json.dumps(
            "MI11_101_d" if name == "fill-menu" else "MI11_51"))
        self.assertTrue(WithLarsal.inside(self, self.tab, OVER, url, label))
        target = ext.wait_for(lambda: next(iter(WithLarsal.targets(self, "/frames/%s.html" % name)), None), 5)
        page = self.chrome.attach(target["targetId"])
        page.send("Emulation.setEmulatedMedia", media)
        empty = self.changed(self.grab(rect), b)  # the same picture with the mockup's box and marks gone: must differ
        page.eval(FEED % json.dumps(fed(locked["code"])) + "1")
        self.assertTrue(ext.wait_for(lambda: page.eval("document.querySelectorAll('button:not([hidden])').length > 0 && "
                                                       "document.getElementById('head').textContent > ''"), 5))
        page.eval("document.fonts.ready.then(() => 1)")
        drawn = WithLarsal.inside(self, self.tab, DRAWN, page.eval("document.getElementById('frame').offsetHeight"))
        time.sleep(0.4)
        a = self.grab(rect, os.path.join(self.out, "%s-%s-extension.png" % (frame, theme)))
        box = "document.getElementById('frame')"
        mine = page.eval(popups.SPEC_READY % ", ".join([box] * 3))
        names = page.eval(NAMES)
        logos += page.eval(popups.LOGOS % box)
        ours = popups.PopupParity.rings(self, page, box)
        got = self.changed(a, b, inside_box(logos))
        with open(os.path.join(self.out, "%s-%s-diff.png" % (frame, theme)), "wb") as f:
            f.write(base64.b64decode(got["diff"]))
        judge(self, frame, theme, got, empty, mine, theirs, drawn, locked, names)
        self.assertEqual(drawn["name"], locked["name"] or label)  # "Fill from Larsal", the mockup's own name for the list
        if rings:  # F-535: the items' focus ring is the mockup's; the code frame has no control in the mockup
            popups.PopupParity.same_rings(self, ours, rings, "%s %s" % (frame, theme))

    def test_fill_menu_light(self):
        self.compare("extension-in-page-fill-menu", False)

    def test_fill_menu_dark(self):
        self.compare("extension-in-page-fill-menu", True)

    def test_one_time_code_light(self):
        self.compare("extension-in-page-one-time-code", False)

    def test_one_time_code_dark(self):
        self.compare("extension-in-page-one-time-code", True)


RUN = {}


def setUpModule():
    RUN["start"] = time.time()


def tearDownModule():
    # LD-276: no keychain write by a PID of the run; no late crash report, menu bar item or location registration.
    driver.check_run_end(RUN["start"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

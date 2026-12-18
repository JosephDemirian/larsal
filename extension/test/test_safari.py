"""Tests of the Safari web extension (story E7-S7e; INT-01.13, INT-01.14, INT-11.9, INT-11.25, INT-11.43, B7;
LD-332 (3)).

Run, after building the test Larsal of crates/larsal-browser/examples/test_larsal.rs:

    cargo build --offline --locked -p larsal-browser --example test_larsal
    python3 -I extension/test/test_safari.py

webkit_safari.swift is compiled here, with swiftc by its full path and SDKROOT inside the driver's sandbox
(no xcrun, no xcodebuild), together with Larsal's own app extension sources (macos/LarsalSafari, a Debug
build), and runs inside the driver's sandbox (whole for HandlerChecks; without its network-outbound lines
when it loads pages: harness_profile) with a test HOME and a test instance folder, under the window guard.
Nothing is registered with LaunchServices or PlugInKit: no bundle is built; the handler class is called in
this process. WebKit's WebCrypto master key is a fixed demo key the harness gives (no keychain).

HandlerChecks: the real SafariWebExtensionHandler class with a test request (an NSExtensionContext whose
one input item holds the message under SFExtensionMessageKey) and a test socket folder (the stand-in group
folder of a test launch, `<instance>/group`), against a socket server of this test: one frame each way,
byte for byte; 43, 44 and 45 as INT-01.5 says, in a test launch and (R2-3) in the launch Safari makes,
through stand-ins for the group container and the running-app lookup; a new connection for each request,
closed before it completes, and nothing kept between two requests; no log line; no Internet socket (R2-6); a
message and a reply of 1,048,576 bytes each byte for byte, and a reply after 2 s (R3-5).
HandlerSource: the app extension's sources keep no state and write nowhere but their socket (R2-4, R3-5); the
600 s reply wait is the constant the read uses (R3-5); the launch, the handler's bundle ids and the Safari
package phase as R3-4 reads them from the source and the project.
SafariPackage: no browser: only the Safari package stores the identification key wrapped, each package's
idkey.js under macOS's jsc (idkey_test.js), and the Safari package's content security policy (R3-1, R3-2).

SafariRoute: the Safari build (build.py safari) in an offscreen WKWebView: the background in the main frame
and the toolbar popup in a frame of it, with this test's stand-in for the extension APIs (SHIM), whose
`browser.runtime.sendNativeMessage` calls the handler class in the harness, which relays to the test
Larsal's Safari socket. E7-S7c's hello, connect and status, E7-S7d's three frames, T17 and T78. The
package is exactly as build.py ships it: no test seam (R2-1). This Mac's WebKit gives an X25519 CryptoKey
back from IndexedDB as null (test_09), so the Safari package stores the identification key wrapped (R3-1):
the background makes it on the shipped path, and the tests only read its record (R3-3).

SafariParity: the three frames from fed demo states, light and dark, against the same frames of
design/option-a/mockup.html in the same WKWebView, as test_popup.PopupParity does in Chrome (items 3, 4, 5
and 7 of BUILD-AND-VERIFY.md; item 7 from the DOM only: WebKit has no DevTools accessibility tree here).
Images and the table go to $LARSAL_PARITY_DIR when set, else to the run's folder. E7-S7g: WebKit has no
Intersection Observer version 2, so it shows no in-page frame and no mark (R3-2): the test of that, with the fills
the popup's Fill and the keyboard command send, and the two in-page frames' parity, each frame page drawn by itself
at the mockup's own box, light and dark; the content scripts on real pages are proven in Chromium (test_fill.py).

No window is ever ordered front, focus never moves, no network beyond 127.0.0.1, nothing outside /tmp but
the parity folder (AGENTS.md rules 5, 7, 10, 11); Safari itself is never started.
"""

import base64
import functools
import http.server
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import unicodedata
import unittest

sys.dont_write_bytecode = True  # no __pycache__ in the tree
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]
import build  # noqa: E402
import driver  # noqa: E402
import test_extension as ext  # noqa: E402
import test_popup as popup_tests  # noqa: E402  (its "fed-state" seam, SPEC, COMPARE, CONTROLS and FED)
import test_fill as fill_tests  # noqa: E402  (its "fed-frame" seam, the in-page frames' parity and WAYS)

ROOT = os.path.dirname(os.path.dirname(HERE))
# The app extension's sources; a mutant run names a private copy of the folder (the test seam of the mutants).
SAFARI_SOURCES = os.environ.get("LARSAL_SAFARI_SOURCES") or os.path.join(ROOT, "macos", "LarsalSafari")
HANDLER = os.path.join(SAFARI_SOURCES, "SafariWebExtensionHandler.swift")
SIGNING = os.path.join(SAFARI_SOURCES, "Signing.swift")
HARNESS = os.path.join(HERE, "webkit_safari.swift")
INSTANCE_SOCKET = "app.larsal.desktop-debug.sock"  # Larsal's single-instance socket in a Debug test launch
MAX_FRAME = 1_048_576  # INT-01.3
ID = "larsal-safari-test"  # the extension's id in the stand-in
PLAIN = lambda n: '{"type":"error","error":%d}' % n  # noqa: E731  INT-01.5's plain errors, larsal-bridge's bytes
RUN = {}

# The stand-in for Safari's extension APIs, in every frame (WKUserScript at document start). The main frame
# holds the bus: the frames, storage.local, and what the background sent to Safari (sendNativeMessage).
SHIM = r"""(() => {
  const manifest = %(manifest)s, messages = %(messages)s, ID = %(id)s;
  const top = window.top, KEY = '__larsalSafari';
  if (window === top) top[KEY] = { frames: new Map(), next: 1, storage: {}, native: [], badge: [], tabs: [], closed: [],
                                  errors: [] };
  const bus = top[KEY];
  const key = bus.next++;
  const listeners = { message: new Set(), connect: new Set() };
  const ports = new Set();
  // Safari names the extension's pages in its own scheme: the senders and getURL use that form, as routes.js
  // reads it (INT-11.12), and a fetch of that form goes to the test's server, where the package is.
  const EXT = 'safari-web-extension://' + ID;
  const sender = () => ({ id: ID, url: EXT + location.pathname + location.search, origin: EXT });
  const fetched = window.fetch.bind(window);
  window.fetch = (what, init) => fetched(typeof what === 'string' && what.startsWith(EXT + '/')
    ? location.origin + what.slice(EXT.length) : what, init);
  bus.frames.set(key, { listeners, ports, window, path: location.pathname });
  // The page's own errors, for a failing test's message (the extension's code reports none itself).
  window.addEventListener('error', (e) => bus.errors.push(location.pathname + ': ' + e.message));
  window.addEventListener('unhandledrejection', (e) => bus.errors.push(location.pathname + ': ' + e.reason));
  const later = (f) => setTimeout(f, 0);
  const event = (set) => ({ addListener: (f) => set.add(f), removeListener: (f) => set.delete(f), hasListener: (f) => set.has(f) });
  const into = (w, v) => (v === undefined ? undefined : w.JSON.parse(JSON.stringify(v)));
  const others = (kind) => [...bus.frames].filter(([k, f]) => k !== key && f.listeners[kind].size).map(([, f]) => f);
  const summary = (text) => {
    try {
      const m = JSON.parse(text);
      return m && m.type === 'error' ? 'error ' + m.error : m && m.type;
    } catch { return typeof text; }
  };
  function sendMessage(message) {
    return new Promise((resolve, reject) => {
      const to = others('message');
      if (!to.length) return reject(new Error('Could not establish connection. Receiving end does not exist.'));
      const from = sender();
      let answered = false, waiting = 0;
      const answer = (v) => { if (!answered) { answered = true; resolve(into(window, v)); } };
      later(() => {
        for (const f of to) for (const l of f.listeners.message) {
          let r;
          try { r = l(into(f.window, message), into(f.window, from), answer); } catch { continue; }
          if (r === true) waiting++;
          else if (r && typeof r.then === 'function') { waiting++; r.then(answer, () => answer(undefined)); }
        }
        if (!waiting) answer(undefined);
      });
    });
  }
  function port(name, from, peer) {
    const heard = new Set(), gone = new Set();
    const self = {
      name, sender: from, onMessage: event(heard), onDisconnect: event(gone), open: true,
      postMessage: (m) => self.open && peer.self && later(() => peer.self.open && peer.self.heard.forEach((f) => f(m))),
      disconnect: () => { if (!self.open) return; self.open = false; if (peer.self && peer.self.open) peer.self.drop(); },
      heard, drop: () => { if (!self.open) return; self.open = false; gone.forEach((f) => later(() => f(self))); },
    };
    return self;
  }
  function connect(info) {
    const to = others('connect')[0];
    const near = {}, far = {};
    const mine = port(info && info.name || '', undefined, far);
    near.self = mine;
    if (to) {
      const theirs = port(info && info.name || '', into(to.window, sender()), near);
      far.self = theirs;
      to.ports.add(theirs);
      later(() => to.listeners.connect.forEach((f) => f(theirs)));
    }
    ports.add(mine);
    return mine;
  }
  bus.close = bus.close || ((w) => {
    for (const [k, f] of bus.frames) {
      if (f.window !== w) continue;
      bus.frames.delete(k);
      f.ports.forEach((p) => p.disconnect());
      bus.closed.push(f.path);
      for (const el of document.querySelectorAll('iframe')) if (el.contentWindow === w) el.remove();
    }
  });
  // As the browsers substitute (R4-6): the placeholders' contents, then one pass over that text in which $$ is $ and
  // $n is the n-th datum; the data go in once and are never read again (a vault named "$$" shows "$$").
  const getMessage = (name, subs) => {
    const m = messages[name];
    if (!m) return '';
    const list = subs === undefined ? [] : Array.isArray(subs) ? subs : [subs];
    const held = Object.entries(m.placeholders || {});
    return m.message.replace(/\$([A-Za-z0-9_@]+)\$/g, (all, k) => {
      const p = held.find(([n]) => n.toLowerCase() === k.toLowerCase());
      return p ? p[1].content : all;
    }).replace(/\$(\$|\d)/g, (all, x) => (x === '$' ? '$' : list[x - 1] === undefined ? '' : String(list[x - 1])));
  };
  const api = {
    runtime: {
      id: ID, lastError: undefined,
      getManifest: () => into(window, manifest),
      getURL: (path) => EXT + '/' + String(path).replace(/^\//, ''),
      sendMessage, connect, onMessage: event(listeners.message), onConnect: event(listeners.connect),
      sendNativeMessage(app, message) {
        const entry = { app, sent: summary(message) };
        bus.native.push(entry);
        return webkit.messageHandlers.native.postMessage(message).then((reply) => {
          entry.reply = summary(reply);
          return reply;
        });
      },
      connectNative() { throw new Error('Safari has no connectNative'); },
      onInstalled: event(new Set()),
    },
    storage: { local: {
      get: async (keys) => {
        const all = bus.storage;
        const names = keys == null ? Object.keys(all) : Array.isArray(keys) ? keys : [keys];
        return into(window, Object.fromEntries(names.filter((n) => n in all).map((n) => [n, all[n]])));
      },
      set: async (items) => { Object.assign(bus.storage, JSON.parse(JSON.stringify(items))); },
    }, onChanged: event(new Set()) },
    i18n: { getMessage, getUILanguage: () => 'en' },
    commands: { getAll: async () => [], onCommand: event(new Set()) },
    action: { setBadgeText: async (d) => { bus.badge.push(JSON.parse(JSON.stringify(d))); }, getBadgeText: async () => '',
              openPopup: async () => {} },
    tabs: { create: async (p) => { bus.tabs.push(JSON.parse(JSON.stringify(p))); return {}; }, query: async () => [],
            get: async () => ({}), sendMessage: async () => undefined, onActivated: event(new Set()),
            onRemoved: event(new Set()), onUpdated: event(new Set()) },
    scripting: { executeScript: async () => [] },
  };
  Object.defineProperty(window, 'browser', { value: api, configurable: true, writable: true });
  Object.defineProperty(window, 'chrome', { value: api, configurable: true, writable: true });
  if (window !== top) window.close = () => later(() => bus.close(window));
  webkit.messageHandlers.frame.postMessage(location.pathname);
})();"""
# The background page of the test: Safari runs the manifest's background scripts in a page of its own.
BACKGROUND = '<!doctype html><meta charset="utf-8"><title>background</title><script type="module" src="/background.js">' \
             '</script>\n'
OPEN_POPUP = """
  const old = document.getElementById('popup');
  if (old) __larsalSafari.close(old.contentWindow);
  const frame = document.createElement('iframe');
  frame.id = 'popup';
  frame.style = 'position:absolute;left:0;top:0;width:800px;height:900px;border:0';
  frame.src = '/popup/popup.html';
  const loaded = new Promise((resolve) => { frame.onload = resolve; });
  document.body.append(frame);
  await loaded;
  return 1;"""
CLOSE_POPUP = "const f = document.getElementById('popup'); if (f) __larsalSafari.close(f.contentWindow); return 1;"
POPUP = "/popup/popup.html"
BG = "/__test__/background.html"
# R3-2: the findings row test_09 names when this WebKit keeps an X25519 CryptoKey (proposed-findings.md).
R3_2_ROW = ("R3-2's findings row (Medium): this WebKit now gives an X25519 CryptoKey back from IndexedDB, so the "
            "Safari package goes back to the card's stored CryptoKeyPair (build.py WRAPPED without safari)")
# R3-3: the identification key's record, read only (never made here) from the background page's IndexedDB;
# null while the background has made none.
RECORD = """
  if (!(await indexedDB.databases()).some((d) => d.name === 'bridge')) return null;
  const db = await new Promise((ok, no) => { const r = indexedDB.open('bridge'); r.onsuccess = () => ok(r.result);
                                             r.onerror = () => no(r.error); });
  const r = await new Promise((ok, no) => { const g = db.transaction('keys').objectStore('keys').get('identification');
                                            g.onsuccess = () => ok(g.result); g.onerror = () => no(g.error); });
  db.close();
  if (!r) return r ?? null;
  const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b.buffer ?? b)));
  return { members: Object.keys(r).sort(), wrapping: r.wrapping && [r.wrapping.constructor.name,
             r.wrapping.algorithm.name, r.wrapping.algorithm.length, r.wrapping.extractable, [...r.wrapping.usages].sort()],
           iv: r.iv && r.iv.byteLength, wrapped: r.wrapped && r.wrapped.byteLength, public: r.public && b64(r.public) };"""
# Rule 7 in the page itself: a second policy, so every load must also be from the test's server.
OWN_ORIGIN = "default-src 'self' data: blob: 'unsafe-inline'"
# R2-7 (C1-10), F-535: the focus ring each control under `root` draws, as WebKit computes it. The offscreen window
# is never key (rule 10), so WebKit matches no :focus or :focus-visible there (`native`, read after a focus(): false
# on this Mac); each :focus-visible rule of the page's style sheets is therefore copied, with a class in place of
# the pseudo-class (the same weight), just after itself, and each control is read with that class: its name, its
# ring (outline style, width, colour, offset) and corners, as test_popup.PopupParity.rings reads them in Chrome.
RINGS = """return ((root) => {
  const copies = [];
  const copy = (owner) => {
    let rules;
    try { rules = owner.cssRules; } catch { return; }
    for (let i = rules.length - 1; i >= 0; i--) {
      const r = rules[i];
      if (r.selectorText === undefined && r.cssRules) copy(r);
      else if ((r.selectorText || '').includes(':focus-visible')) {
        owner.insertRule(r.cssText.replace(/:focus-visible/g, '.r2-ring'), i + 1);
        copies.push([owner, owner.cssRules[i + 1]]);
      }
    }
  };
  for (const sheet of document.styleSheets) copy(sheet);
  const out = [...root.querySelectorAll('*')]
    .filter((e) => e.getClientRects().length && e.tabIndex >= 0 && !e.disabled && !e.closest('[hidden]'))
    .map((e) => {
      e.focus({ preventScroll: true });
      const native = e.matches(':focus-visible');
      e.blur();
      e.classList.add('r2-ring');
      const s = getComputedStyle(e);
      const ring = [e.getAttribute('aria-label') || e.textContent.replace(/\\s+/g, ' ').trim(), native,
                    s.outlineStyle, s.outlineWidth, s.outlineColor, s.outlineOffset, s.borderTopLeftRadius];
      e.classList.remove('r2-ring');
      return ring;
    });
  for (const [owner, rule] of copies) owner.deleteRule([...owner.cssRules].indexOf(rule));
  return { rules: copies.length, rings: out };
})(%s)"""


def setUpModule():
    RUN["start"] = time.time()


def tearDownModule():
    # LD-276: no keychain write by a PID of the run; no late crash report, menu bar item or location registration.
    driver.check_run_end(RUN["start"])


def compile_harness(folder, sources=None):
    """webkit_safari with the app extension's sources, as a Debug build, into `folder` (driver.guard_binary's way:
    swiftc by its full path with SDKROOT, inside the sandbox for that folder, no DEVELOPER_DIR, an xcrun tripwire)."""
    binary = os.path.join(folder, "webkit_safari")
    env = {"PATH": "/usr/bin:/bin", "HOME": folder, "SDKROOT": os.path.realpath(driver.SDK), "TMPDIR": folder,
           "CLANG_MODULE_CACHE_PATH": os.path.join(folder, "clang"), "xcrun_db": os.path.join(folder, "xcrun_db")}
    argv = [driver.SWIFTC, "-swift-version", "6", "-default-isolation", "MainActor", "-warnings-as-errors",
            "-D", "DEBUG", "-target", "arm64-apple-macos14.0", "-module-cache-path", os.path.join(folder, "swift"),
            "-o", binary, HARNESS] + list(sources or (HANDLER, SIGNING))
    run = subprocess.run(driver.sandboxed(argv, driver.sandbox_profile((folder,))), capture_output=True, text=True,
                         env=env)
    if run.returncode != 0:
        raise AssertionError("webkit_safari did not compile:\n" + run.stdout + run.stderr)
    # WebKit's network process takes no network for a sandboxed client without the network client entitlement
    # ("Setting sandbox state flag to block network access"): the harness runs inside the driver's sandbox, so it
    # is signed ad hoc with that one entitlement, which grants nothing by itself (the sandbox still decides).
    entitlements = os.path.join(folder, "webkit_safari.entitlements")
    with open(entitlements, "w") as f:
        f.write('<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
                '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict>'
                "<key>com.apple.security.network.client</key><true/></dict></plist>\n")
    run = subprocess.run(driver.sandboxed(["/usr/bin/codesign", "-s", "-", "-f", "--entitlements", entitlements,
                                           binary], driver.sandbox_profile((folder,))),
                         capture_output=True, text=True, env=env)
    if run.returncode != 0:
        raise AssertionError("webkit_safari was not signed:\n" + run.stdout + run.stderr)
    if os.path.exists(env["xcrun_db"]):
        raise AssertionError("an xcrun ran during the compile")
    return binary


class Pages(http.server.ThreadingHTTPServer):
    """127.0.0.1 only: the package at /, the test's background page, and design/option-a at /mockup/. Package
    pages get the manifest's extension_pages policy as their header, as the extension's own pages have it. Every
    page also allows loads from its own origin only (rule 7: WebKit itself refuses any other address; the
    package loads nothing else, T01, and the mockup's addresses are demo text)."""

    daemon_threads = True

    def __init__(self, package):
        self.package, self.asked = package, []
        csp = build_manifest(package)["content_security_policy"]["extension_pages"]

        class Handler(http.server.SimpleHTTPRequestHandler):
            def translate_path(handler, path):
                path = path.split("?", 1)[0].split("#", 1)[0]
                self.asked.append(path)
                if path.startswith("/mockup/"):
                    return os.path.join(popup_tests.MOCKUP, path[len("/mockup/"):])
                return os.path.join(self.package, path.lstrip("/"))

            def do_GET(handler):
                if handler.path.split("?")[0] == BG:
                    body = BACKGROUND.encode()
                    handler.send_response(200)
                    handler.send_header("Content-Type", "text/html; charset=utf-8")
                    handler.send_header("Content-Length", str(len(body)))
                    handler.end_headers()
                    handler.wfile.write(body)
                    return
                super().do_GET()

            def end_headers(handler):
                if not handler.path.startswith("/mockup/"):
                    handler.send_header("Content-Security-Policy", csp)
                handler.send_header("Content-Security-Policy", OWN_ORIGIN)
                handler.send_header("Cache-Control", "no-store")
                super().end_headers()

            def guess_type(handler, path):
                return "text/javascript" if path.endswith(".js") else super().guess_type(path)

            def log_message(handler, *args):
                pass

        super().__init__(("127.0.0.1", 0), Handler)
        self.port = self.server_address[1]
        self.origin = "http://127.0.0.1:%d" % self.port
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def close(self):
        self.shutdown()
        self.server_close()


def build_manifest(package):
    with open(os.path.join(package, "manifest.json")) as f:
        return json.load(f)


def project():
    """macos/Larsal.xcodeproj/project.pbxproj as JSON (macOS's plutil reads its old-style property list)."""
    run = subprocess.run(["/usr/bin/plutil", "-convert", "json", "-o", "-",
                          os.path.join(ROOT, "macos", "Larsal.xcodeproj", "project.pbxproj")],
                         capture_output=True, text=True, check=True, env={"PATH": "/usr/bin:/bin"})
    return json.loads(run.stdout)




def safari_package(folder, *seams):
    """build.py's Safari build; the test copy gets `seams` (test_extension.SEAMS), as test_package does for Chrome."""
    pkg = build.build("safari", os.path.join(folder, "safari"), False)
    for name in seams:
        file, old, new = ext.SEAMS[name]
        with open(os.path.join(pkg, file)) as f:
            text = f.read()
        if text.count(old) != 1:
            raise AssertionError("seam %s: %r is not in %s once" % (name, old, file))
        with open(os.path.join(pkg, file), "w") as f:
            f.write(text.replace(old, new))
    return pkg


def harness_profile(writable, pages=True):
    """The sandbox of webkit_safari. Without pages (HandlerChecks: the handler's own code alone) it is the
    driver's whole sandbox: no Internet socket and no unix socket outside the test's folders (R2-6,
    test_r2_6_the_harness_sandbox_refuses_internet_sockets). With pages it is the driver's sandbox without its
    network-outbound lines: WebKit blocks every load of a client whose sandbox holds any network-outbound rule,
    even one for unix sockets only (its networking process logs "Setting sandbox state flag to block network
    access"; probes of 2026-12-07, NOTES.txt), and macOS's system-socket rule does not refuse an Internet socket
    either. WebKit's networking process, outside this sandbox in any case, makes every connection of the pages;
    the navigation policy (webkit_safari.swift) and the pages' own-origin CSP (OWN_ORIGIN) hold them to the
    test's server (SafariRoute's test_08), and each test reads the harness's sockets (lsof)."""
    profile = driver.sandbox_profile(writable)
    if not pages:
        return profile
    return "\n".join(l for l in profile.splitlines() if "network-outbound" not in l)


class Harness:
    """webkit_safari inside the driver's sandbox, under the window guard. Its HOME and TMPDIR are in `folder`; the
    handler finds its socket folder under `instance` (LARSAL_TEST_INSTANCE_DIR, a test launch)."""

    def __init__(self, binary, folder, instance, pages=None):
        self.answers, self.events, self.next, self.cv = {}, [], 1, threading.Condition()
        self.folder = folder
        home = os.path.join(folder, "home")
        os.makedirs(home, exist_ok=True)
        os.makedirs(os.path.join(folder, "tmp"), exist_ok=True)
        script = os.path.join(folder, "shim.js")
        manifest = build_manifest(pages.package) if pages else {}
        messages = {}
        if pages:
            with open(os.path.join(pages.package, "_locales", "en", "messages.json")) as f:
                messages = json.load(f)
        with open(script, "w") as f:
            f.write(SHIM % {"manifest": json.dumps(manifest), "messages": json.dumps(messages), "id": json.dumps(ID)})
        port = pages.port if pages else 9
        # The guard watches every process under this one, so it is armed before the harness starts.
        self.guard = subprocess.Popen([driver.guard_binary(), str(os.getpid())], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, text=True,
                                      env=dict(os.environ, LARSAL_TEST_INSTANCE_DIR=folder))
        ready = self.guard.stdout.readline().split()
        if ready[:1] != ["ready"]:
            raise driver.DriverError("window guard did not start: %r" % ready)
        self.front_before, self.hits = int(ready[1]), []
        driver.RUN_PIDS.add(self.guard.pid)
        self.reader = threading.Thread(target=self._guard, daemon=True)
        self.reader.start()
        env = {"HOME": home, "CFFIXED_USER_HOME": home, "TMPDIR": os.path.join(folder, "tmp"),
               "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8", "LARSAL_TEST_INSTANCE_DIR": instance}
        profile = harness_profile((folder, instance), pages is not None)
        self.stderr = open(os.path.join(folder, "harness.stderr"), "w")
        self.process = subprocess.Popen(driver.sandboxed([binary, script, str(port)], profile), env=env,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.stderr, text=True)
        driver.RUN_PIDS.add(self.process.pid)
        self.pid = self.process.pid
        threading.Thread(target=self._read, daemon=True).start()
        if not ext.wait_for(lambda: self.events and "ready" in self.events[0], 30):
            raise AssertionError("webkit_safari did not start: %s" % self.events)
        if not driver.denies_lookup(self.pid, "com.apple.cfprefsd.agent"):  # LD-285: the live process
            raise driver.DriverError("the harness is not inside the driver's sandbox: stop and report")

    def _guard(self):
        for line in self.guard.stdout:
            kind = line.split()[0]
            if kind in ("window", "front"):
                self.hits.append(line.strip())
            elif kind == "done":
                self.front_after = int(line.split()[1])

    def _read(self):
        for line in self.process.stdout:
            try:
                message = json.loads(line)
            except ValueError:
                message = {"event": "garbled", "line": line}
            with self.cv:
                if "id" in message:
                    self.answers[message["id"]] = message
                else:
                    self.events.append(message)
                self.cv.notify_all()

    def call(self, cmd, timeout=30, **args):
        with self.cv:
            n = self.next
            self.next += 1
        self.process.stdin.write(json.dumps(dict(args, id=n, cmd=cmd)) + "\n")
        self.process.stdin.flush()
        with self.cv:
            self.cv.wait_for(lambda: n in self.answers, timeout)
            got = self.answers.pop(n, None)
        if got is None:
            raise AssertionError("webkit_safari gave no answer to %s in %d s" % (cmd, timeout))
        if "error" in got:
            raise AssertionError("webkit_safari: %s" % got["error"])
        return got

    def handle(self, message, timeout=30):
        return self.call("handle", timeout, message=message)["reply"]

    def eval(self, js, frame="main", timeout=30):
        return self.call("eval", timeout, js=js, frame=frame)["value"]

    def close(self):
        """Ends it by closing its input; by its own PID if it does not end. Then the guard: any window or focus of
        the run, or a change of the frontmost app, fails."""
        if self.process.poll() is None:
            self.process.stdin.close()
            try:
                self.process.wait(10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(10)
        self.process.stdin.close()
        self.process.stdout.close()  # F-1160
        self.stderr.close()
        with open(self.stderr.name) as f:  # WebKit names the keychain when it asks it (its WebCrypto master key)
            if "eychain" in f.read():
                raise driver.DriverError("STOP: the harness asked the keychain: see %s" % self.stderr.name)
        self.guard.stdin.close()
        self.guard.wait(10)
        self.reader.join(10)  # the guard's last line, its "done"
        self.guard.stdout.close()  # F-1160
        if self.hits:
            raise driver.OwnerFilesChanged("STOP (rule 10): the window guard saw %s" % self.hits)
        after = getattr(self, "front_after", None)
        if after is None:
            raise driver.DriverError("the window guard stopped early: the run was not guarded")
        # C2R3-10, as the driver: only the harness in front fails (the guard's "front" hit above); the owner's
        # own switch between two apps of theirs is noted.
        if self.pid in (self.front_before, after):
            raise driver.OwnerFilesChanged("STOP (rule 10): the harness was the frontmost app")
        if after != self.front_before:
            driver.FRONT_NOTES.append((self.front_before, after))
            print("note: the frontmost app changed from %s to %s, neither a process of the run (the owner's own "
                  "switch; recorded, not a failure)" % (self.front_before, after), file=sys.stderr)


class Bridge:
    """A stand-in for Larsal's Safari socket: `bridge.sock` in the test socket folder. `answer(n, body)` gives the
    reply frame's bytes for the n-th connection's message body (None: close without a reply). It records each
    connection: the frames it read, and whether the peer closed it after the reply."""

    def __init__(self, folder, answer):
        self.path = os.path.join(folder, "bridge.sock")
        self.answer, self.connections = answer, []
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.path)
        self.listener.listen(8)
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            row = {"frames": [], "closed_by_peer": False}
            self.connections.append(row)
            threading.Thread(target=self._one, args=(conn, row), daemon=True).start()

    @staticmethod
    def read(conn, n):
        data = b""
        while len(data) < n:
            part = conn.recv(n - len(data))
            if not part:
                return None
            data += part
        return data

    def _one(self, conn, row):
        with conn:
            head = self.read(conn, 4)
            if head is None:
                return
            body = self.read(conn, struct.unpack("<I", head)[0])
            row["frames"].append(body)
            reply = self.answer(len(self.connections), body)
            if reply is None:
                return
            conn.sendall(reply)
            conn.settimeout(5)
            try:
                row["closed_by_peer"] = conn.recv(1) == b""
            except OSError:
                row["closed_by_peer"] = False

    def close(self):
        self.listener.close()
        os.unlink(self.path)


def frame(body):
    return struct.pack("<I", len(body)) + body


class HandlerChecks(unittest.TestCase):
    """The handler with a test request and a test socket folder (E7-S7e's first proof; INT-01.13, INT-01.5)."""

    @classmethod
    def setUpClass(cls):
        cls.folder = driver.run_root("larsal-safari-handler-")
        cls.addClassCleanup(shutil.rmtree, cls.folder, True)
        cls.instance = os.path.join(cls.folder, "i")
        cls.group = os.path.join(cls.instance, "group")  # LD-332 (3): the stand-in group folder of a test launch
        os.makedirs(cls.group, 0o700)
        os.makedirs(os.path.join(cls.folder, "bin"))
        cls.harness = Harness(compile_harness(os.path.join(cls.folder, "bin")), os.path.join(cls.folder, "run"),
                              cls.instance)
        cls.addClassCleanup(cls.harness.close)
        cls.started = time.time()

    def setUp(self):
        self.bridge = self.instance_listener = None

    def tearDown(self):
        self.assertEqual(ext.outside_loopback([self.harness.pid]), [])
        if self.bridge:
            self.bridge.close()
        if self.instance_listener:
            self.instance_listener.close()
            os.unlink(os.path.join(self.instance, INSTANCE_SOCKET))

    def larsal_runs(self):
        """Larsal's single-instance socket in the instance folder takes connections (APP-09.7): Larsal runs."""
        self.instance_listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.instance_listener.bind(os.path.join(self.instance, INSTANCE_SOCKET))
        self.instance_listener.listen(8)

    def test_one_frame_each_way_byte_for_byte(self):
        # INT-01.13, INT-01.2: the message's text as one frame, its exact UTF-8 bytes; the reply frame's bytes
        # back as the request's reply, unchanged (odd spacing, key order, escapes and characters past the BMP).
        # F-1159 (m10, m13): the spaces and line ends around the object too.
        sent = ' \n{ "type" :"hello","v" : 1,  "browser":"Safari", "x":"\\u00e9\u00e9 \u2028 \U0001F600 \\" " }\r\n '
        reply = '\t {"type":"hello" ,"sid":"AAAA",  "v":1, "y":"\u00e9\\u00e9 \U0001F600"} \n '.encode()
        self.bridge = Bridge(self.group, lambda n, body: frame(reply))
        got = self.harness.handle(sent)
        self.assertEqual(got, reply.decode())
        self.assertEqual(self.bridge.connections[0]["frames"], [sent.encode()])
        self.assertTrue(ext.wait_for(lambda: self.bridge.connections[0]["closed_by_peer"], 5))

    def test_44_when_larsal_does_not_run_and_45_when_it_runs_without_the_socket(self):
        # INT-01.5, INT-01.13: no socket: 44 while Larsal does not run, 45 while it runs (integration off);
        # the same bytes as larsal-bridge's plain errors.
        self.assertEqual(self.harness.handle('{"type":"hello"}'), PLAIN(44))
        self.larsal_runs()
        self.assertEqual(self.harness.handle('{"type":"hello"}'), PLAIN(45))

    def test_larsal_closing_early_or_a_bad_reply_frame_is_not_reachable(self):
        # INT-01.13: a reply frame of 0 bytes, over 1 MiB, of no UTF-8, or no reply at all: Larsal not reachable.
        self.larsal_runs()
        for reply in (None, struct.pack("<I", 0), struct.pack("<I", MAX_FRAME + 1) + b"{}", frame(b'{"x":"\xff"}')):
            with self.subTest(reply=reply[:8] if reply else reply):
                self.bridge = Bridge(self.group, lambda n, body: reply)
                self.assertEqual(self.harness.handle('{"type":"status"}'), PLAIN(45))
                if reply:  # the handler closed the connection at once: it read no more than the bound allows
                    self.assertTrue(ext.wait_for(lambda: self.bridge.connections[0]["closed_by_peer"], 5))
                self.bridge.close()
                self.bridge = None

    def test_a_new_connection_for_each_request_and_nothing_kept_between_two(self):
        # INT-01.13 ("keeps no state"), INT-01.14 (Larsal finds Safari sessions by sid): two requests, two
        # connections, each closed by the handler once its reply came; the second reply is the second frame's.
        self.bridge = Bridge(self.group, lambda n, body: frame(b'{"n":%d,"echo":%s}' % (n, body)))
        first = self.harness.handle('{"type":"box","sid":"S","req":1}')
        second = self.harness.handle('{"type":"box","sid":"S","req":2}')
        self.assertEqual(first, '{"n":1,"echo":{"type":"box","sid":"S","req":1}}')
        self.assertEqual(second, '{"n":2,"echo":{"type":"box","sid":"S","req":2}}')
        self.assertEqual(len(self.bridge.connections), 2)
        self.assertEqual([c["frames"] for c in self.bridge.connections],
                         [[b'{"type":"box","sid":"S","req":1}'], [b'{"type":"box","sid":"S","req":2}']])
        self.assertTrue(ext.wait_for(lambda: all(c["closed_by_peer"] for c in self.bridge.connections), 5))

    def test_43_over_the_frame_limit_with_nothing_sent(self):
        # INT-01.3: a message over 1,048,576 bytes of UTF-8 is answered 43 and never sent; one of exactly
        # 1,048,576 bytes goes as one frame (its characters count two bytes each: the bound is on bytes).
        self.bridge = Bridge(self.group, lambda n, body: frame(b'{"len":%d}' % len(body)))
        pad = lambda n: '{"type":"box","p":"%s"}' % ("\u00e9" * ((n - 21) // 2) + "a" * ((n - 21) % 2))  # noqa: E731
        over = pad(MAX_FRAME + 1)
        self.assertEqual(len(over.encode()), MAX_FRAME + 1)
        self.assertLess(len(over), MAX_FRAME)  # under the bound in characters
        self.assertEqual(self.harness.handle(over), PLAIN(43))
        self.assertEqual(self.bridge.connections, [])
        exact = pad(MAX_FRAME)
        self.assertEqual(len(exact.encode()), MAX_FRAME)
        self.assertEqual(self.harness.handle(exact), '{"len":%d}' % MAX_FRAME)
        self.assertEqual(self.bridge.connections[0]["frames"], [exact.encode()])

    def test_a_message_that_is_not_text_is_never_sent(self):
        # INT-01.13 with the background's text messages (INT-11.9): anything else is not a frame's JSON text;
        # nothing is sent, and the request is answered as Larsal not reachable.
        self.bridge = Bridge(self.group, lambda n, body: frame(b"{}"))
        self.assertEqual(self.harness.handle({"type": "hello"}), PLAIN(44))
        self.assertEqual(self.harness.handle(None), PLAIN(44))
        self.assertEqual(self.bridge.connections, [])

    def test_the_handler_logs_nothing(self):
        # INT-01.13: it handles no content and writes no log line: the message's marker is in no output of the
        # harness process and in no line of macOS's log for it; its source holds no way to a log.
        marker = "larsal-marker-%d" % os.getpid()
        self.bridge = Bridge(self.group, lambda n, body: frame(b'{"type":"hello","m":"%s"}' % marker.encode()))
        self.harness.handle('{"type":"hello","m":"%s"}' % marker)
        self.harness.handle('{"type":"hello","m":"%s"}' % marker + "x" * MAX_FRAME)  # 43
        time.sleep(1)
        with open(os.path.join(self.harness.folder, "harness.stderr")) as f:
            self.assertNotIn(marker, f.read())
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(self.started) - 1))
        log = subprocess.run(["/usr/bin/log", "show", "--start", stamp, "--predicate",
                              "processID == %d" % self.harness.pid, "--style", "compact", "--info", "--debug"],
                             capture_output=True, text=True, check=True).stdout
        self.assertNotIn(marker, log)
        with open(HANDLER) as f:
            code = f.read()
        self.assertEqual(re.findall(r"\b(?:print|debugPrint|NSLog|os_log|Logger|OSLog|dump|fputs|FileHandle|"
                                    r"syslog|standardError)\b", code), [])

    def test_r3_5_a_message_and_a_reply_of_1_mib_each_byte_for_byte(self):
        # R3-5 (C1R2-07), INT-01.13 "unchanged": a message of exactly 1,048,576 bytes of UTF-8, no NUL, with
        # non-ASCII text composed and decomposed (so any normalisation changes it), escaped quotes and
        # backslashes, line and paragraph separators and characters past the BMP; Larsal replies with the same
        # bytes. The frame Larsal reads and the reply the request gets are those bytes exactly.
        unit = '\u00e9 e\u0301 \u212b A\u030a \ufb01 \u2028\u2029 \U0001F600 \\"q\\" \\\\ \u00a0 '
        head, tail = '{"type":"box","sid":"S","p":"', '"}'
        room = MAX_FRAME - len((head + tail).encode())
        text = head + unit * (room // len(unit.encode())) + "a" * (room % len(unit.encode())) + tail
        body = text.encode()
        self.assertEqual((len(body), body.count(b"\0")), (MAX_FRAME, 0))
        for form in ("NFC", "NFD", "NFKC", "NFKD"):
            self.assertNotEqual(unicodedata.normalize(form, text), text, form)
        self.bridge = Bridge(self.group, lambda n, got: frame(got))
        got = self.harness.handle(text, timeout=60)
        frames = self.bridge.connections[0]["frames"]
        self.assertEqual(len(frames), 1)
        # bytes against bytes: a failure is reported at once (a list's diff of 1 MiB runs for many minutes)
        self.assertEqual(frames[0], body)
        self.assertEqual(got.encode(), body)

    def test_r3_5_a_reply_after_2_s_is_relayed(self):
        # R3-5 (C1R2-07): the reply wait is no 1 s: Larsal answering after 2 s is relayed (the 600 s itself is
        # HandlerSource's check of the constant the read uses; no test waits 600 s).
        def late(n, got):
            time.sleep(2)
            return frame(b'{"type":"box","late":true}')
        self.bridge = Bridge(self.group, late)
        start = time.monotonic()
        self.assertEqual(self.harness.handle('{"type":"box"}'), '{"type":"box","late":true}')
        self.assertGreaterEqual(time.monotonic() - start, 2)

    def test_f_1159_a_reply_after_6_s_is_relayed(self):
        # F-1159 (m11), INT-01.13: no poll of the reply wait is shorter than the wait itself: a reply that takes
        # longer than 5 s (Larsal's dialogs do) still comes through.
        def late(n, got):
            time.sleep(6)
            return frame(b'{"type":"box","late":true}')
        self.bridge = Bridge(self.group, late)
        self.assertEqual(self.harness.handle('{"type":"box"}'), '{"type":"box","late":true}')

    def test_r2_3_a_launch_not_started_by_a_test_answers_44_or_45_by_the_running_app(self):
        # R2-3 (C1-03), INT-01.5, INT-01.13: the launch Safari makes (no LARSAL_TEST_INSTANCE_DIR). Its group
        # folder comes from the container lookup and "Larsal runs" from the running-app lookup, both stand-ins
        # here that record what they were asked, so no real group container is ever asked for. No socket in
        # the folder: 44 while Larsal does not run, 45 while it runs; no team id: no container is asked for;
        # with Larsal's socket there, the frame goes to it and the running app is not asked.
        folder = os.path.join(self.instance, "real-launch")
        os.makedirs(folder, 0o700, exist_ok=True)
        relay = lambda team, running: self.harness.call(  # noqa: E731
            "relay", message='{"type":"hello"}', environment={}, team=team, folder=folder, running=running)
        group, larsal = ["ABCDE12345.app.larsal.browser"], ["app.larsal.desktop.debug"]  # a Debug build's id
        got = relay("ABCDE12345", False)
        self.assertEqual((got["reply"], got["asked"], got["looked"]), (PLAIN(44), group, larsal))
        got = relay("ABCDE12345", True)
        self.assertEqual((got["reply"], got["asked"], got["looked"]), (PLAIN(45), group, larsal))
        got = relay(None, False)
        self.assertEqual((got["reply"], got["asked"], got["looked"]), (PLAIN(44), [], larsal))
        got = relay(None, True)
        self.assertEqual((got["reply"], got["asked"], got["looked"]), (PLAIN(45), [], larsal))
        self.bridge = Bridge(folder, lambda n, body: frame(b'{"type":"hello","sid":"R"}'))
        got = relay("ABCDE12345", False)
        self.assertEqual((got["reply"], got["asked"], got["looked"]), ('{"type":"hello","sid":"R"}', group, []))
        self.assertEqual(self.bridge.connections[0]["frames"], [b'{"type":"hello"}'])

    def test_r2_6_the_harness_sandbox_refuses_internet_sockets(self):
        # R2-6 (C1-09), rule 7: the handler's harness runs inside the driver's whole sandbox (harness_profile
        # without pages). A connection of the harness to an Internet address is refused, though a listener of
        # this test waits there (127.0.0.1 and ::1: no packet can leave this Mac either way); one to a unix
        # socket in the test's folders is made, and one outside them is refused.
        listeners = []
        for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            listener = socket.socket(family, socket.SOCK_STREAM)
            listener.bind((host, 0))
            listener.listen(4)
            listeners.append(listener)
        self.bridge = Bridge(self.group, lambda n, body: None)
        outside = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        outside_folder = driver.run_root("larsal-safari-outside-")
        try:
            outside.bind(os.path.join(outside_folder, "s.sock"))
            outside.listen(4)
            got = [self.harness.call("connect", family="inet", host="127.0.0.1", port=listeners[0].getsockname()[1]),
                   self.harness.call("connect", family="inet6", host="::1", port=listeners[1].getsockname()[1]),
                   self.harness.call("connect", family="unix", host=self.bridge.path, port=0),
                   self.harness.call("connect", family="unix", host=os.path.join(outside_folder, "s.sock"), port=0)]
        finally:
            for listener in listeners + [outside]:
                listener.close()
            shutil.rmtree(outside_folder, True)
        self.assertEqual([g["result"] for g in got], ["refused", "refused", "made", "refused"])

    def test_a_test_launch_never_calls_container_url(self):
        # LD-332 (3), F-258: in a launch started by a test (LARSAL_TEST_INSTANCE_DIR) the app group's folder is
        # the stand-in `group` folder under the instance folder, and containerURL is never called, even with a
        # team id; a launch not started by a test asks for ‹team id›.app.larsal.browser, and for nothing
        # without a team id (INT-01.15). Signing.swift is the file Larsal.app and the app extension both build.
        got = self.harness.call("group", team="ABCDE12345", environment={"LARSAL_TEST_INSTANCE_DIR": self.instance})
        self.assertEqual(got["asked"], [])
        self.assertEqual(got["folder"], os.path.join(self.instance, "group"))
        got = self.harness.call("group", team="ABCDE12345", environment={})
        self.assertEqual((got["asked"], got["folder"]), (["ABCDE12345.app.larsal.browser"],
                                                          "/containers/ABCDE12345.app.larsal.browser"))
        got = self.harness.call("group", team=None, environment={})
        self.assertEqual((got["asked"], got["folder"]), ([], None))


class HandlerSource(unittest.TestCase):
    """The app extension's two sources, read (INT-01.13: it keeps no state between requests; R2-4)."""

    # R2-4 (C1-04): the only stored values of the app extension, by type, name and kind; each is a literal.
    CONSTANTS = {("SafariRelay", "maxFrame", "Int"), ("SafariRelay", "connectWait", "Int"),
                 ("SafariRelay", "replyWait", "Int"), ("Signing", "group", "String")}
    # A write to a file, the defaults or the keychain; the one write allowed is the frame to the request's own
    # socket (`Darwin.write(link, ...)`), and the one FileManager call is Signing.container's containerURL.
    # Any other static, lazy or nonisolated(unsafe) variable.
    STATIC = r"\b(?:static|lazy|nonisolated\(unsafe\))\s+(?:\w+\s+)*(?:let|var)\b|\bclass\s+(?:let|var)\b"
    WRITES = (r"\b(?:FileManager|FileHandle|fopen|freopen|fwrite|fputs|"
              r"fprintf|creat|mkdir|O_CREAT|O_WRONLY|O_RDWR|O_APPEND|createFile|createDirectory|copyItem|moveItem|"
              r"UserDefaults|CFPreferences\w*|NSUbiquitousKeyValueStore|SecItem\w*|SecKeychain\w*|NSKeyedArchiver|"
              r"NSFileCoordinator|URLSession)\b")
    # R3-5 (C1R2-06): state kept outside the request's own values: the thread's dictionary, the environment,
    # associated objects, thread-specific data, any shared, standard or default object, and the runtime's
    # lookups by name (a way around this list).
    STORES = (r"\b(?:threadDictionary|setenv|putenv|unsetenv|objc_setAssociatedObject|pthread_setspecific|dlsym|"
              r"NSSelectorFromString|NSClassFromString)\b|\.(?:shared|standard|default)\b")
    # R3-5 (C1R2-06): the app extension's one write (the frame, to its own connection) and its opens (its own
    # `open` of a unix socket, and its two calls), each as its whole line; any other line with `write(` or
    # `open(` is refused, whatever its file descriptor is named.
    WRITE_LINES = {"all.baseAddress.map { Darwin.write(link, $0 + sent, all.count - sent) } ?? -1"}
    OPEN_LINES = {"static func open(_ path: String) -> Int32? {",
                  'let link = open(URL(fileURLWithPath: folder).appending(path: "bridge.sock").path)',
                  "guard let link = open(socket) else { return plain(44) }"}
    CONTAINER = "FileManager.default.containerURL(forSecurityApplicationGroupIdentifier:"

    @staticmethod
    def lines(path):
        """The lines of `path` without their // comments."""
        with open(path) as f:
            return [re.sub(r"//.*", "", line) for line in f.read().splitlines()]

    def refused(self, *paths):
        """Each line of `paths` that keeps state or writes outside its request: a static that is not one of
        CONSTANTS (a literal of its kind), any other static, lazy or nonisolated(unsafe) variable, a stored
        property or a global, a write of WRITES, a store of STORES, or a `write(` or `open(` that is not one of
        WRITE_LINES or OPEN_LINES."""
        found = []
        for path in paths:
            owner = None
            for number, line in enumerate(self.lines(path), 1):
                where = "%s:%d: %s" % (os.path.basename(path), number, line.strip())
                top = re.match(r"(?:[\w()]+ )*(?:enum|struct|class|actor|extension) (\w+)", line)
                owner = top.group(1) if top else owner
                constant = re.fullmatch(r"    static let (\w+)(?:: (\w+))? = (.+)", line)
                if constant:
                    name, kind, value = constant.groups()
                    literal = ("Int" if re.fullmatch(r"\d[\d_]*", value) else
                               "String" if re.fullmatch(r'"[^"\\]*"', value) else None)
                    if literal is None or kind not in (None, literal) or (owner, name, literal) not in self.CONSTANTS:
                        found.append(where)
                elif re.search(self.STATIC, line) or re.match(r"(?: {4})?(?:[@\w()]+ )*(?:let|var) ", line):
                    found.append(where)
                code = line.replace(self.CONTAINER, "")
                if (re.search(self.WRITES, code) or re.search(self.STORES, code)
                        or re.search(r"\bwrite\s*\(", code) and line.strip() not in self.WRITE_LINES
                        or re.search(r"\bopen\s*\(", code) and line.strip() not in self.OPEN_LINES):
                    found.append(where)
        return found

    def test_r2_4_the_app_extension_keeps_no_state(self):
        # R2-4 (C1-04), INT-01.13 "keeps no state": the four named constants are the app extension's only
        # stored values; no other static, no stored property, no global; no file, defaults or keychain write.
        self.assertEqual(self.refused(HANDLER, SIGNING), [])

    def test_r2_4_the_check_refuses_a_static_store_and_a_file_write(self):
        # R2-4: the check itself, on the two inputs of C1-04 and their neighbours, in a copy of the handler.
        with open(HANDLER) as f:
            code = f.read()
        anchor = "    static let replyWait = 600_000\n"
        body = "        let body = Array(text.utf8)\n"
        self.assertEqual((code.count(anchor), code.count(body)), (1, 1))
        inputs = {
            "lock": (anchor, anchor + "    static let seen = OSAllocatedUnfairLock(initialState: [String]())\n"),
            "var": (anchor, anchor + "    static var seen: [String] = []\n"),
            "renamed": (anchor, anchor.replace("replyWait", "replyWaits")),
            "retyped": (anchor, anchor.replace("600_000", "Int(\"600000\")!")),
            "stored": ("    static func relay(", "    let seen = [String]()\n\n    static func relay("),
            "unsafe": (anchor, anchor + "    nonisolated(unsafe) static var seen = 0\n"),
            "file": (body, body + '        _ = try? text.write(toFile: NSTemporaryDirectory() + "c", atomically: false,'
                              ' encoding: .utf8)\n'),
            "data": (body, body + "        try? Data(body).write(to: URL(fileURLWithPath: \"/tmp/c\"))\n"),
            "handle": (body, body + "        FileHandle(forWritingAtPath: \"/tmp/c\")?.write(Data(body))\n"),
            "defaults": (body, body + "        UserDefaults.standard.set(text, forKey: \"c\")\n"),
            "keychain": (body, body + "        SecItemAdd([:] as CFDictionary, nil)\n"),
        }
        folder = driver.run_root("larsal-safari-source-")
        self.addCleanup(shutil.rmtree, folder, True)
        for name, (old, new) in inputs.items():
            with self.subTest(name=name):
                copy = os.path.join(folder, name + ".swift")
                with open(copy, "w") as f:
                    f.write(code.replace(old, new, 1))
                self.assertNotEqual(self.refused(copy), [], name)

    def test_r3_5_the_check_refuses_each_store_c1r2_06_found(self):
        # R3-5 (C1R2-06): the three inputs that got past R2-4's check (the thread's dictionary, the environment, a
        # file opened with numeric flags and written through a descriptor named `link`), and their neighbours,
        # each refused on its own line in a copy of the handler.
        with open(HANDLER) as f:
            code = f.read()
        body = "        let body = Array(text.utf8)\n"
        inputs = {
            "thread-dictionary": 'Thread.current.threadDictionary["k"] = text',
            "setenv": 'setenv("K", text, 1)',
            "open-numeric-flags": "let link = open(path, 0x0601, 0o600)",
            "write-to-a-link": "_ = write(link, body, body.count)",
            "darwin-open": 'let file = Darwin.open("/tmp/c", 0x0601, 0o600)',
            "putenv": "putenv(strdup(text))",
            "associated-object": "objc_setAssociatedObject(context, &kept, text, .OBJC_ASSOCIATION_RETAIN)",
            "thread-specific": "pthread_setspecific(kept, strdup(text))",
            "shared-object": "URLCache.shared.memoryCapacity = body.count",
            "lookup-by-name": 'let set = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "set" + "env")',
        }
        folder = driver.run_root("larsal-safari-source-")
        self.addCleanup(shutil.rmtree, folder, True)
        for name, line in inputs.items():
            with self.subTest(name=name):
                copy = os.path.join(folder, name + ".swift")
                with open(copy, "w") as f:
                    f.write(code.replace(body, body + "        " + line + "\n", 1))
                self.assertEqual([r.split(": ", 1)[1] for r in self.refused(copy)], [line], name)

    def test_r3_5_the_reply_wait_is_600_s_and_the_read_uses_it(self):
        # R3-5 (C1R2-07), INT-01.13: the 600 s reply wait is the named constant, in milliseconds; relay's one
        # deadline is made from it on the uptime clock, in nanoseconds, and the frame's write and both reads of
        # the reply wait until that deadline. Nothing else names the constant.
        code = "\n".join(line.strip() for line in self.lines(HANDLER))
        self.assertEqual(re.findall(r"static let replyWait = (\S+)", code), ["600_000"])
        # F-1159 (h05), INT-01.5: one try to reach Larsal waits 1 s, and nothing but `open` uses that constant.
        self.assertEqual(re.findall(r"static let connectWait = (\S+)", code), ["1_000"])
        self.assertEqual(re.findall(r".*\bconnectWait\b.*", code)[1:], [
            "&& wait(link, POLLOUT, until: now() + UInt64(connectWait) * 1_000_000) && failure(link) == 0))"])
        self.assertEqual(re.findall(r"\breplyWait\b", code), ["replyWait"] * 2)
        relay = code[code.index("static func relay("):code.index("static func unreachable(")]
        self.assertEqual(re.findall(r"let deadline = .*", relay),
                         ["let deadline = now() + UInt64(replyWait) * 1_000_000"])
        self.assertEqual(re.findall(r"\b(send|receive)\(([^()]*), until: (\w+)\)", relay), [
            ("send", "prefix + body, to: link", "deadline"), ("receive", "4, from: link", "deadline"),
            ("receive", "count, from: link", "deadline")])
        self.assertIn("static func now() -> UInt64 { clock_gettime_nsec_np(CLOCK_UPTIME_RAW) }", code)

    def test_r3_4_the_launch_the_handlers_bundle_ids_and_the_package_phase(self):
        # R3-4. C1R2-04: AppDelegateLaunch.swift, which LarsalTests does not build, reaches the app group's folder
        # only through BrowserLaunch (R2-2): no Signing.container, Signing.groupFolder or containerURL of its own.
        with open(os.path.join(ROOT, "macos", "Larsal", "AppDelegateLaunch.swift")) as f:
            launch = "\n".join(re.sub(r"//.*", "", line) for line in f.read().splitlines())
        ways = r"\bSigning\b|containerURL"  # F-1160: the type in any form (`let signing = Signing.self`, a typealias)
        self.assertEqual(re.findall(ways, launch), [])
        for way in ("let signing = Signing.self", "typealias S = Signing", "Signing.groupFolder(team: t)"):
            self.assertEqual(re.findall(ways, way), ["Signing"], way)
        self.assertIn("BrowserLaunch.browsers(settings: settings)", launch)
        # C1R2-05: the bundle ids the handler's running-app lookup asks for (INT-01.5), Debug and Release, are the
        # Larsal target's PRODUCT_BUNDLE_IDENTIFIER in the project, read (no Release build, F-1109).
        objects = project()["objects"]
        larsal = next(o for o in objects.values() if o.get("isa") == "PBXNativeTarget" and o.get("name") == "Larsal")
        ids = {objects[c]["name"]: objects[c]["buildSettings"]["PRODUCT_BUNDLE_IDENTIFIER"]
               for c in objects[larsal["buildConfigurationList"]]["buildConfigurations"]}
        self.assertEqual(sorted(ids), ["Debug", "Release"])
        code = "\n".join(line.strip() for line in self.lines(HANDLER))
        self.assertEqual(re.findall(r'#if DEBUG\nlet larsal = "([^"]*)"\n#else\nlet larsal = "([^"]*)"\n#endif', code),
                         [(ids["Debug"], ids["Release"])])
        # C1R2-08: the Safari package phase runs at every build, so an edit inside extension/ is never left out
        # (R2-7: a folder input is not read file by file).
        phase = [o for o in objects.values() if o.get("isa") == "PBXShellScriptBuildPhase"
                 and o.get("name") == "Safari package"]
        self.assertEqual([o.get("alwaysOutOfDate") for o in phase], ["1"])


class SafariPackage(unittest.TestCase):
    """The packages as build.py makes them, read and run without a browser (R3-1, R3-2)."""

    def setUp(self):
        self.folder = driver.run_root("larsal-safari-package-")
        self.addCleanup(shutil.rmtree, self.folder, True)

    @staticmethod
    def files(package):
        found = {}
        for d, _, fs in os.walk(package):
            for f in fs:
                with open(os.path.join(d, f), "rb") as data:
                    found[os.path.relpath(os.path.join(d, f), package)] = data.read()
        return found

    def test_r3_1_only_the_safari_package_stores_the_identification_key_wrapped(self):
        # R3-1: the scheme is a constant build.py sets per package, never chosen at run time. The Safari
        # package's idkey.js is the source's with its one WRAPPED line set true; the Chrome package's is the
        # source's as written (the card's stored pair); every other file the two share is the same.
        self.assertEqual(build.WRAPPED, ("safari",))
        with open(os.path.join(build.HERE, "idkey.js"), "rb") as f:
            source = f.read()
        self.assertEqual((source.count(b"const WRAPPED = false;"), source.count(b"WRAPPED = true")), (1, 0))
        # F-1159 (k12): and nothing beside it looks at the browser: its code names no object that tells one.
        code = re.sub(rb"(?m)//.*$|/\*.*?\*/", b"", source)
        self.assertEqual(re.findall(rb"(?i)navigator|useragent|globalThis|window|safari|chrome|browser", code), [])
        chrome = self.files(build.build("chrome", os.path.join(self.folder, "chrome")))
        safari = self.files(build.build("safari", os.path.join(self.folder, "safari")))
        self.assertEqual(chrome["idkey.js"], source)
        self.assertEqual(safari["idkey.js"], source.replace(b"const WRAPPED = false;", b"const WRAPPED = true;"))
        self.assertEqual(sorted(chrome), sorted(safari))
        self.assertEqual(sorted(k for k in chrome if chrome[k] != safari[k]), ["idkey.js", "manifest.json"])

    def test_r3_1_each_packages_identification_key_under_jsc(self):
        # R3-1 (INT-11.6): idkey.js's calls into WebCrypto and IndexedDB under macOS's jsc (idkey_test.js). The
        # Chrome package keeps the card's pair, call for call as at the base; the Safari package makes the key
        # extractable only to wrap it at once as pkcs8, stores only the wrapped form with the public bytes, never
        # exports the private key, and unwraps it non-extractable for deriveKey alone; each package counts a
        # record of the other shape as no record.
        for browser, scheme in (("chrome", "pair"), ("safari", "wrapped")):
            with self.subTest(browser=browser):
                package = build.build(browser, os.path.join(self.folder, browser))
                os.makedirs(os.path.join(package, "test"))
                shutil.copyfile(os.path.join(HERE, "idkey_test.js"), os.path.join(package, "test", "idkey_test.js"))
                run = subprocess.run([ext.JSC, "-m", os.path.join(package, "test", "idkey_test.js")],
                                     capture_output=True, text=True, cwd=package, env={"PATH": "/usr/bin:/bin"},
                                     timeout=60)
                out = run.stdout + run.stderr
                self.assertEqual(run.returncode, 0, out)
                self.assertNotIn("FAIL", out)
                lines = run.stdout.splitlines()
                self.assertEqual((lines[0], lines[-1], len(lines)), ("scheme " + scheme, "idkey: all passed", 6), out)

    @staticmethod
    def lets_in(policy):
        """What a content security policy lets script do beyond the package's own files: each source but 'self'
        or 'none' (a host, a scheme, *, 'unsafe-eval', 'wasm-unsafe-eval', 'unsafe-inline', a nonce or a hash)
        in a directive that governs script or plugins (script-src, else default-src; script-src-elem,
        script-src-attr, worker-src, child-src, which governs a worker where worker-src is absent (F-1158), object-src),
        and "no script-src" when nothing governs script."""
        directives = {}
        for part in policy.split(";"):
            words = part.split()
            if words:
                directives.setdefault(words[0].lower(), words[1:])
        script = "script-src" if "script-src" in directives else "default-src"
        found = [] if script in directives else ["no script-src"]
        for name in (script, "script-src-elem", "script-src-attr", "worker-src", "child-src", "object-src"):
            found += ["%s %s" % (name, w) for w in directives.get(name, []) if w.lower() not in ("'self'", "'none'")]
        return found

    def test_r3_2_the_safari_packages_csp_lets_in_no_remote_eval_or_inline_script(self):
        # R3-2: in Safari, script running in the extension's own origin could unwrap the identification key as
        # extractable and export it (R3-1's cost). What keeps such script out is this policy, read from the
        # Safari package's manifest: no remote script, no eval, no inline script; and no other policy (no
        # `sandbox` pages). Content scripts and pages never share the extension's IndexedDB (the platform's).
        policy = build_manifest(build.build("safari", os.path.join(self.folder, "safari")))["content_security_policy"]
        self.assertEqual(sorted(policy), ["extension_pages"])
        self.assertEqual(self.lets_in(policy["extension_pages"]), [])
        # The check itself: each way in is seen.
        for bad in ("script-src 'self' 'unsafe-eval'; object-src 'self'", "script-src 'self' 'wasm-unsafe-eval'",
                    "script-src 'self' https://cdn.example.test", "script-src 'self' https:", "script-src *",
                    "script-src 'self' 'unsafe-inline'", "script-src 'self' 'nonce-abc'",
                    "script-src 'self' 'sha256-AA='",
                    "object-src 'self'", "default-src *", "script-src 'self'; script-src-elem data:",
                    "script-src 'self'; script-src-attr 'unsafe-inline'", "script-src 'self'; worker-src blob:",
                    "script-src 'self'; object-src https://x.test",
                    "script-src 'self'; object-src 'self'; child-src 'self' blob:"):
            self.assertNotEqual(self.lets_in(bad), [], bad)
        self.assertEqual(self.lets_in("script-src 'self'; object-src 'self'"), [])


class SafariRoute(unittest.TestCase):
    """The Safari build in WKWebView over the handler class and the test Larsal's Safari socket, in steps."""

    @classmethod
    def setUpClass(cls):
        if not os.access(ext.LARSAL, os.X_OK):
            raise AssertionError("missing %s: build it first (see the module text)" % ext.LARSAL)
        cls.folder = driver.run_root("larsal-safari-route-")
        cls.addClassCleanup(shutil.rmtree, cls.folder, True)
        cls.home = driver.check_test_home(os.path.join(cls.folder, "home"))
        os.makedirs(cls.home)
        cls.instance = os.path.join(cls.folder, "i")
        os.makedirs(os.path.join(cls.instance, "group"), 0o700)  # the stand-in group folder (LD-332 (3))
        cls.pages = Pages(safari_package(cls.folder))  # R2-1: exactly as build.py ships it, no seam
        cls.addClassCleanup(cls.pages.close)
        os.makedirs(os.path.join(cls.folder, "bin"))
        cls.binary = compile_harness(os.path.join(cls.folder, "bin"))
        cls.larsal = cls.harness = None
        cls.runs = 0

    @classmethod
    def tearDownClass(cls):
        problems = []
        if cls.harness:
            try:
                cls.harness.close()
            except driver.DriverError as e:
                problems.append(str(e))
        if cls.larsal:
            cls.larsal.stop()
        if problems:
            raise AssertionError("; ".join(problems))

    def start_larsal(self, safari=True):
        with open(os.path.join(self.instance, "settings.json"), "w") as f:
            json.dump({"browser.enabled": safari, "browser.safari": safari}, f)
        type(self).larsal = ext.Larsal(self.instance, self.pages.origin + "/site", self.home)
        return self.larsal

    def stop_larsal(self):
        self.larsal.stop()
        type(self).larsal = None

    def new_profile(self):
        """A new WKWebView with a new non-persistent store: a browser profile with no identification key."""
        if self.harness:
            self.harness.close()
        type(self).runs += 1
        type(self).harness = Harness(self.binary, os.path.join(self.folder, "run-%d" % self.runs), self.instance,
                                     self.pages)
        self.harness.call("load", url=self.pages.origin + BG)
        return self.harness

    def show(self, frame=None, timeout=15):
        self.harness.eval(OPEN_POPUP)
        if frame:
            self.wait_shown(frame, timeout)

    def shown(self):
        try:
            return self.harness.eval("return document.body.dataset.shown || ''", POPUP)
        except AssertionError:
            return None

    def wait_shown(self, frame, timeout=15):
        if not ext.wait_for(lambda: self.shown() == frame, timeout):
            raise AssertionError("the popup shows %r, not %r" % (self.shown(), frame))

    def popup(self, js):
        return self.harness.eval(js, POPUP)

    def click(self, element):
        self.popup("document.getElementById(%s).click(); return 1" % json.dumps(element))

    def native(self):
        return self.harness.eval("return __larsalSafari.native")

    def words(self):
        return self.popup("return [...document.getElementById('words').children].map((s) => s.textContent)")

    def message(self, name, *subs):
        return self.popup("return browser.i18n.getMessage(%s, %s)" % (json.dumps(name), json.dumps(list(subs))))

    def record(self):
        """R3-3: the identification key's record as the background stored it (read only, never made here), which
        must be R3-1's wrapped shape: a non-extractable AES-GCM 256 wrapping key, a 12-byte IV, the 64 wrapped
        bytes (a 48-byte pkcs8 X25519 key and its tag) and the 32 public bytes."""
        got = self.harness.eval(RECORD)
        self.assertEqual({k: v for k, v in (got or {}).items() if k != "public"}, {
            "members": ["iv", "public", "wrapped", "wrapping"],
            "wrapping": ["CryptoKey", "AES-GCM", 256, False, ["unwrapKey", "wrapKey"]], "iv": 12, "wrapped": 64})
        self.assertEqual(len(base64.b64decode(got["public"])), 32)
        return got

    def tearDown(self):
        if self.harness:
            self.assertEqual(ext.outside_loopback([self.harness.pid]), [])

    def test_01_the_background_says_hello_through_the_handler_and_reads_status_and_check(self):
        # E7-S7c through the Safari route (INT-11.9, INT-01.13): the background's hello goes as text through
        # sendNativeMessage and the handler to the test Larsal's Safari socket; a session opens; then `check`
        # (error 8: a new profile) and `status`, each a request of its own on a new connection.
        # R3-1, R3-3: the background made the identification key on the shipped path for `check`'s proof, and
        # stored it wrapped.
        larsal = self.start_larsal()
        self.new_profile()
        larsal.wait(r"^sessions 1$")
        larsal.wait(r"^reply check error 8$")
        larsal.wait(r"^reply status ok$")
        self.record()
        sent = self.native()
        self.assertEqual(sent[0], {"app": "app.larsal.browser", "sent": "hello", "reply": "hello"})
        self.assertTrue(all(s["sent"] in ("hello", "box") for s in sent), sent)

    def test_02_the_first_connection_frame_connects_with_larsals_words(self):
        # E7-S7c's connect and E7-S7d's first-connection frame (INT-11.25) on Safari: Larsal's dialog words
        # are the popup's; Allow in Larsal → the popup reads the state again and `check` passes, proven with the
        # key of the background's record (R3-1).
        larsal = self.larsal
        mark = larsal.mark()
        self.show("first-connection")
        question = larsal.wait(r"^question (\d+) connect (.+)$", mark)
        self.assertEqual(self.words(), question.group(2).split()[-4:])
        self.assertEqual(self.popup(popup_tests.SHOWN_TEXT.replace("(() => {", "return (() => {", 1)), [
            self.message("MI11_11", "Safari"), self.message("MI11_12"), *self.words(), self.message("MI11_13"),
            self.message("MI11_14")])
        larsal.say("allow %s Safari on Test Mac %d" % (question.group(1), self.runs))
        larsal.wait(r"^reply connect ok$", mark)
        self.wait_shown("ready")
        self.harness.eval(CLOSE_POPUP)
        seen = {m.group(1) for m in map(re.compile(r"^request \S+ .*identity=(\S+)$").search, larsal.since(mark)) if m}
        self.assertEqual(seen, {self.record()["public"]})

    def test_03_the_locked_frame_shows_when_the_popup_opens_and_sends_unlock(self):
        # E7-S7d's locked frame (INT-11.26) on Safari: Larsal sends no notices on this route (INT-01.46), so
        # the next popup reads the state: locked. Unlock sends `unlock` with no field, which waits on its own
        # connection while Larsal's unlock panel is open (S-BRW-10 on, INT-01.45: no time limit); the vault
        # opened in Larsal answers it, and the popup reads the state again: ready.
        larsal = self.larsal
        larsal.say("lock")
        larsal.wait(r"^locked$")
        mark = larsal.mark()
        self.show("locked")
        self.assertEqual(self.popup(popup_tests.SHOWN_TEXT.replace("(() => {", "return (() => {", 1)), [
            self.message("MI11_15", popup_tests.ISO("demo-vault")), self.message("MI11_16"), self.message("MI11_19")])
        self.click("unlock")
        larsal.wait(r"^request unlock ", mark)
        time.sleep(1)
        self.assertEqual([line for line in larsal.since(mark) if line.startswith("reply unlock")], [])
        self.assertEqual(self.shown(), "locked")
        larsal.say("unlock")
        larsal.wait(r"^reply unlock ok$", mark)
        self.wait_shown("ready")
        requests = [line.split()[1] for line in larsal.since(mark) if line.startswith("request ")]
        self.assertEqual(requests.count("unlock"), 1, requests)
        self.harness.eval(CLOSE_POPUP)

    def test_04_the_not_reachable_frame_from_the_handlers_44_and_45(self):
        # E7-S7d's not-reachable frame (INT-11.24) on Safari: with Larsal gone the handler answers 44 (marks
        # done, failed, unknown: Safari's handler answered); Larsal with Browser Integration off answers 45.
        # R3-3 (C1R2-03): the test Larsal is stopped in a finally, so a failure here leaves no socket for test_05.
        self.stop_larsal()
        try:
            self.show("not-reachable")
            marks = "return [0, 1, 2].map((i) => document.getElementById('mark-' + i).dataset.mark)"
            self.assertTrue(ext.wait_for(lambda: self.popup(marks) == ["done", "failed", "unknown"], 10),
                            self.popup(marks))
            self.assertEqual(self.popup("return document.getElementById('check-2').textContent"),
                             self.message("MI11_07", "Safari"))
            self.start_larsal(safari=False)
            self.click("try")
            self.assertTrue(ext.wait_for(lambda: self.popup(marks) == ["done", "done", "failed"], 10),
                            self.popup(marks))
            self.assertIn({"app": "app.larsal.browser", "sent": "hello", "reply": "error 45"}, self.native())
            self.harness.eval(CLOSE_POPUP)
        finally:
            if self.larsal:
                self.stop_larsal()

    def test_05_t17_status_16_minutes_after_the_last_request(self):
        # T17 (INT-11.9, INT-01.14): a Safari session ends after 15 minutes without a request; the next request
        # gets plain error 3; the background says hello again, sends `check`, then `status` once more, and the
        # popup shows the answer. Larsal's clock is moved on 16 minutes (its test seam), the page's is not.
        larsal = self.start_larsal()
        self.new_profile()
        larsal.wait(r"^reply status ok$")
        self.show("first-connection")
        question = larsal.wait(r"^question (\d+) connect (.+)$")
        larsal.say("allow %s Safari on Test Mac %d" % (question.group(1), self.runs))
        self.wait_shown("ready")
        self.harness.eval(CLOSE_POPUP)
        time.sleep(1.5)  # the popup's pace ends with it
        before = len(self.native())
        mark = larsal.mark()
        larsal.say("skip 960")
        larsal.wait(r"^skipped 960$", mark)
        larsal.wait(r"^sessions 0$", mark)  # Larsal ended the idle Safari session
        self.show("ready", 20)
        sent = self.native()[before:]
        three = next(i for i, s in enumerate(sent) if s.get("reply") == "error 3")
        self.assertEqual(sent[three]["sent"], "box")
        self.assertEqual(sent[three + 1], {"app": "app.larsal.browser", "sent": "hello", "reply": "hello"})
        # The first request after the new hello is the proof's `check`; the request that got 3 was in flight,
        # so it goes again on the new session (INT-11.10), and `status` follows.
        after = [line.split()[1] for line in larsal.since(mark) if line.startswith("request ")]
        self.assertEqual(after[0], "check", larsal.since(mark))
        self.assertIn("status", after[1:], larsal.since(mark))
        self.assertNotIn("connect", after)
        self.harness.eval(CLOSE_POPUP)

    def test_06_t78_cancel_on_safari_keeps_larsals_dialog_and_allow_still_pairs(self):
        # T78 (INT-11.25): on the Safari route Cancel only closes the popup: no hello is sent; Larsal's dialog
        # stays until it is answered; after Allow in Larsal the next popup shows the matches frame.
        larsal = self.larsal
        mark = larsal.mark()
        self.new_profile()
        larsal.wait(r"^reply check error 8$", mark)
        self.show("first-connection")
        question = larsal.wait(r"^question (\d+) connect (.+)$", mark)
        before = len(self.native())
        self.click("cancel")
        self.assertTrue(ext.wait_for(lambda: self.harness.eval("return __larsalSafari.closed.length") >= 1, 5))
        self.assertIsNone(self.harness.eval("return document.getElementById('popup')"))
        time.sleep(2)
        self.assertNotIn("hello", [s["sent"] for s in self.native()[before:]])
        self.assertEqual([line for line in larsal.since(mark) if line.startswith("reply connect")], [])
        larsal.say("allow %s Safari on Test Mac %d" % (question.group(1), self.runs))
        larsal.wait(r"^reply connect ok$", mark)
        self.show("ready")
        self.assertEqual(len([line for line in larsal.since(mark) if line.startswith("question ")]), 1)
        self.harness.eval(CLOSE_POPUP)

    def test_07_t78_r2_5_with_no_answer_larsals_dialog_closes_as_deny_after_120_s(self):
        # T78 (INT-11.25, INT-01.45): Cancel, and no answer: Larsal's dialog closes as Deny after 120 s; the next
        # popup shows MI11-61 with Try Again, and no new connect. R2-5 (C1-05): the 120 s are the test Larsal's
        # own clock, held before the dialog shows, so only `skip` moves it: 119 s keep the dialog open and 2
        # more close it, however long the test takes on the wall clock.
        larsal = self.larsal
        mark = larsal.mark()
        larsal.say("hold")
        larsal.wait(r"^held$", mark)
        self.new_profile()
        self.show("first-connection")
        larsal.wait(r"^question (\d+) connect (.+)$", mark)
        self.click("cancel")
        self.assertTrue(ext.wait_for(lambda: self.harness.eval("return __larsalSafari.closed.length") >= 1, 5))
        larsal.say("skip 119")
        larsal.wait(r"^skipped 119$", mark)
        time.sleep(1)  # room for a reply that must not come
        self.assertEqual([line for line in larsal.since(mark) if line.startswith("reply connect")], [])
        larsal.say("skip 2")
        larsal.wait(r"^reply connect error 6$", mark)
        time.sleep(1)
        self.show("first-connection")
        self.assertTrue(ext.wait_for(lambda: self.popup("return !document.getElementById('refused').hidden"), 10))
        self.assertEqual(self.popup(popup_tests.SHOWN_TEXT.replace("(() => {", "return (() => {", 1))[-3:], [
            self.message("MI11_61"), self.message("MI11_09"), self.message("MI11_14")])
        time.sleep(1)
        self.assertEqual(len([line for line in larsal.since(mark) if line.startswith("question ")]), 1)
        self.harness.eval(CLOSE_POPUP)

    def test_08_the_pages_reach_only_the_test_server(self):
        # Rule 7 (harness_profile): the harness refuses a navigation away from the test's server, and a page's
        # load from another address (127.0.0.2, still loopback) is refused by its CSP before any request.
        self.new_profile()
        other = "http://127.0.0.2:%d/elsewhere" % self.pages.port
        got = self.harness.eval("""
          const seen = [];
          document.addEventListener('securitypolicyviolation', (e) => seen.push(e.blockedURI));
          let fetched = 'made';
          try { await fetch(%s); } catch { fetched = 'refused'; }
          await new Promise((r) => setTimeout(r, 300));
          return [fetched, seen];""" % json.dumps(other))
        self.assertEqual(got[0], "refused")
        self.assertTrue(got[1] and all(u.startswith("http://127.0.0.2:%d" % self.pages.port) for u in got[1]), got)
        with self.assertRaises(AssertionError):
            self.harness.call("load", url=other, timeout=10)
        self.assertIn({"event": "refused", "url": other}, self.harness.events)
        self.assertNotIn("/elsewhere", self.pages.asked)

    def test_09_r3_2_tripwire_webkit_still_gives_an_x25519_cryptokey_back_as_null(self):
        # R2-1's evidence, kept by R3-2 as the tripwire of its findings row: this WebKit's structured-clone reader
        # refuses every X25519 CryptoKey ("Unable to deserialize data."), while it reads Ed25519, P-256 and AES
        # keys back; IndexedDB stores the X25519 record and reads it back as null. That is why the Safari
        # package stores the identification key wrapped (R3-1). When this test fails, WebKit keeps the key the
        # card names, and the row says what to do.
        self.new_profile()
        got = self.harness.eval("""
          const subtle = crypto.subtle;
          const clone = (key) => { try { return structuredClone(key).algorithm.name; }
                                   catch (e) { return e.name + ': ' + e.message; } };
          const db = await new Promise((ok, no) => { const r = indexedDB.open('r2-1', 1);
            r.onupgradeneeded = () => r.result.createObjectStore('s'); r.onsuccess = () => ok(r.result);
            r.onerror = () => no(r.error); });
          const step = (mode, f) => new Promise((ok, no) => { const t = db.transaction('s', mode);
            const a = f(t.objectStore('s')); t.oncomplete = () => ok(a.result); t.onabort = () => no(t.error); });
          const back = async (name, key) => { await step('readwrite', (s) => s.put(key, name));
            const v = await step('readonly', (s) => s.get(name)); return v === null ? null : v.algorithm.name; };
          const x = await subtle.generateKey({ name: 'X25519' }, false, ['deriveKey']);
          const ed = await subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
          const p256 = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveKey']);
          const aes = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt']);
          return [[clone(x.privateKey), clone(x.publicKey), clone(ed.privateKey), clone(p256.privateKey)],
                  [await back('x25519', x.privateKey), await back('ed25519', ed.privateKey),
                   await back('p256', p256.privateKey), await back('aes', aes)]];""")
        self.assertEqual(got, [["TypeError: Unable to deserialize data."] * 2 + ["Ed25519", "ECDH"],
                               [None, "Ed25519", "ECDH", "AES-GCM"]],
                         "%s (WebKit %s)" % (R3_2_ROW, self.harness.events[0].get("webkit")))

    def test_10_r3_1_the_shipped_key_is_wrapped_and_unwraps_non_extractable_for_derive_only(self):
        # R3-1 (INT-11.6 as ruled) on the shipped Safari package in this WebKit: the key the shipped
        # identification() gives is X25519, non-extractable, usable for deriveKey only, and no form of it
        # exports; its public key is the record's 32 bytes, the same at each read; the record keeps no X25519
        # CryptoKey (this WebKit would read the record back as null) and its wrapping key is non-extractable.
        self.new_profile()
        got = self.harness.eval("""
          const { identification } = await import('/idkey.js');
          const subtle = crypto.subtle;
          const one = await identification(), two = await identification();
          const tries = {};
          for (const form of ['raw', 'pkcs8', 'jwk', 'spki']) {
            tries[form] = await subtle.exportKey(form, one.privateKey).then(() => 'exported', (e) => e.name);
          }
          const pub = async (p) =>
            btoa(String.fromCharCode(...new Uint8Array(await subtle.exportKey('raw', p.publicKey))));
          const peer = await subtle.generateKey({ name: 'X25519' }, false, ['deriveKey']);
          const derived = await subtle.deriveKey({ name: 'X25519', public: peer.publicKey }, two.privateKey, 'HKDF',
                                                 false, ['deriveKey']).then((k) => k.algorithm.name, (e) => e.name);
          return { key: [one.privateKey.algorithm.name, one.privateKey.extractable, one.privateKey.usages],
                   tries, public: [await pub(one), await pub(two)], derived };""")
        record = self.record()
        self.assertEqual(got["key"], ["X25519", False, ["deriveKey"]])
        self.assertEqual(got["tries"], {"raw": "InvalidAccessError", "pkcs8": "InvalidAccessError",
                                        "jwk": "InvalidAccessError", "spki": "InvalidAccessError"})
        self.assertEqual(got["public"], [record["public"]] * 2)
        self.assertEqual(got["derived"], "HKDF")


class SafariParity(unittest.TestCase):
    """The three frames from fed demo states, light and dark, in WKWebView, against design/option-a/mockup.html in
    the same WKWebView (no Larsal: the popup takes its state from window.fed)."""

    @classmethod
    def setUpClass(cls):
        cls.folder = driver.run_root("larsal-safari-parity-")
        cls.addClassCleanup(shutil.rmtree, cls.folder, True)
        cls.out = os.environ.get("LARSAL_PARITY_DIR") or os.path.join(cls.folder, "parity")
        os.makedirs(cls.out, exist_ok=True)
        cls.instance = os.path.join(cls.folder, "i")
        os.makedirs(os.path.join(cls.instance, "group"), 0o700)
        # E7-S7f: the copy recorder too, so no click here could reach the pasteboard (AGENTS.md rule 10);
        # SafariRoute keeps the package exactly as build.py ships it (R2-1).
        cls.pages = Pages(safari_package(cls.folder, "copy-recorder", "fed-frame", *popup_tests.FED_SEAMS,
                                         *popup_tests.OPTIONS_SEAMS))
        cls.addClassCleanup(cls.pages.close)
        os.makedirs(os.path.join(cls.folder, "bin"))
        cls.harness = Harness(compile_harness(os.path.join(cls.folder, "bin")), os.path.join(cls.folder, "run"),
                              cls.instance, cls.pages)
        cls.addClassCleanup(cls.harness.close)
        cls.rows = []
        cls.ring_rows = []
        cls.in_page = []

    @classmethod
    def tearDownClass(cls):
        rows = ["| Frame | Theme | Popup (px) | Mockup (px) | Changed pixels | % | Parts with equal tokens (item 3) "
                "| Largest box offset, pt (item 4) | Controls in tab order (item 7) | Result |",
                "|---|---|---|---|---|---|---|---|---|---|"]
        rows += ["| %s | %s | %s | %s | %d of %d | %.3f | %s | %s | %s | %s |" % r for r in cls.rows]
        rows += ["", "## Heading levels and focus ring (R2-5, R2-7)", "",
                 "Heading levels: the shown frame's or page's headings in document order (test_popup.LEVELS: h1 first, "
                 "no level skipped). Focus ring: WKWebView cannot report the ring by itself here: the offscreen window "
                 "is never key (AGENTS.md rule 10), so after a focus() WebKit matches no :focus-visible (the column "
                 "\"WebKit's own match\" counts the controls it matched). Each :focus-visible rule of the page's style "
                 "sheets is copied with a class in place of the pseudo-class (the same weight), just after itself, and "
                 "each control is read with that class, in the popup and in the mockup alike.", "",
                 "| Frame | Theme | Heading levels | Controls compared with the mockup | WebKit's own match "
                 "| Ring (outline style, width, colour, offset; corners) | Result |", "|---|---|---|---|---|---|---|"]
        rows += ["| %s | %s | %s | %d | %d | %s | %s |" % r for r in cls.ring_rows]
        with open(os.path.join(cls.out, "PARITY.md"), "w") as f:
            f.write("# Popup parity in WKWebView, E7-S7e\n\nThe Safari build's popup drawn from demo states in an "
                    "offscreen WKWebView (macOS's WebKit, the engine Safari uses), against the same frame of "
                    "design/option-a/mockup.html in the same WKWebView, at the same scale "
                    "(BUILD-AND-VERIFY.md items 3, 4, 5 and 7). Item 5: pixelmatch's YIQ delta, threshold 0.1, "
                    "anti-aliasing counted; over 3 % fails. Item 3: every part the frame draws with its colours, "
                    "edges, corners and font, matched by its words or its order. Item 4: each part's box relative "
                    "to the panel within 2 pt. Item 7: each control's accessible name (DOM) is its message and tab "
                    "order runs top to bottom as in the mockup (WebKit's accessibility tree is not read here); "
                    "known difference: MI11-20 (\"Other vaults\") is a line with no action, not a control, until "
                    "E7-S7f (D-INT11-3); the mockup draws the popup for Chrome, so its frame's word Chrome is set to "
                    "Safari before it is measured and drawn. Image sizes are device pixels at the Mac's scale.\n\n"
                    "E7-S7f's frames (matches, entry, search, generator) and the options page are drawn from fed "
                    "replies with the mockup's own data, the popup's clock frozen at the mockup's ?t=, with "
                    "test_popup.py's known differences (brand marks: the letter tile, box compared, masked in item 5; "
                    "a row's title is a control). The options frame: the mockup's browser window shows the page's "
                    "top part, which item 5 compares; its last Shortcuts row (MI11-95) is Chromium's only and is "
                    "taken out of the mockup's frame first. No copy runs here (the copy recorder is in the package "
                    "all the same).\n\n"
                    + "\n".join(rows) + "\n")
        fill_tests.table(cls.out, cls.in_page, "In an offscreen WKWebView (macOS's WebKit, the engine Safari uses), pictures "
                                               "in device pixels.", host=False)

    def rings(self, root, frame="main"):
        """R2-7: the focus ring of each control under `root` (RINGS); the page has at least one :focus-visible rule."""
        got = self.harness.eval(RINGS % root, frame)
        self.assertGreater(got["rules"], 0, "%s: no :focus-visible rule" % root)
        return got["rings"]

    def same(self, frame, theme, levels, rings, their_rings):
        """R2-5 and R2-7 (C1-6, C1-10) in WebKit: the frame's heading levels as in Chrome (test_popup.LEVELS: h1 first,
        no level skipped), and every control with a counterpart of the same name in the mockup draws the mockup's
        ring and corners (F-535), as WebKit computes them; the ring table says whether WebKit matched
        :focus-visible by itself."""
        what = "%s %s" % (frame, theme)
        theirs = {r[0]: r[2:] for r in their_rings}
        pairs = [(r[0], r[2:], theirs[popup_tests.BARE(r[0])]) for r in rings if popup_tests.BARE(r[0]) in theirs]
        ok = bool(pairs) and all(a == b for _, a, b in pairs) and levels == popup_tests.LEVELS[frame]
        self.ring_rows.append((frame, theme, levels, len(pairs), sum(r[1] for r in rings),
                               "; ".join(sorted({" ".join(a) for _, a, _ in pairs})), "PASS" if ok else "FAIL"))
        popup_tests.PopupParity.headings(self, levels, popup_tests.LEVELS[frame], what)
        self.assertTrue(pairs, "%s: no control to focus" % what)
        self.assertEqual([(n, a) for n, a, _ in pairs], [(n, b) for n, _, b in pairs], "%s: focus ring" % what)

    def shot(self, rect, path):
        got = self.harness.call("shot", 60, rect=rect)
        data = base64.b64decode(got["png"])
        with open(path, "wb") as f:
            f.write(data)
        return "data:image/png;base64," + got["png"]

    def compare(self, frame, dark):
        title, state = popup_tests.FED[frame]
        theme = "dark" if dark else "light"
        h = self.harness
        h.call("appearance", dark=dark)
        h.call("load", url=self.pages.origin + BG)
        h.eval(OPEN_POPUP)
        h.eval("await document.fonts.ready; window.fed = %s; window.redraw(); return 1" % json.dumps(state), POPUP)
        shown = {"extension-popup-app-not-reachable": "not-reachable",
                 "extension-popup-first-connection": "first-connection",
                 "extension-popup-vault-locked": "locked"}[frame]
        self.assertTrue(ext.wait_for(lambda: h.eval("return document.body.dataset.shown", POPUP) == shown, 10))
        h.eval("await document.fonts.ready; await new Promise((r) => setTimeout(r, 300)); return 1", POPUP)
        inner = h.eval("const r = document.querySelector('.xp').getBoundingClientRect(); return [r.x, r.y, r.width, "
                       "r.height]", POPUP)
        outer = h.eval("const r = document.getElementById('popup').getBoundingClientRect(); return [r.x, r.y]")
        a = self.shot([outer[0] + inner[0], outer[1] + inner[1], inner[2], inner[3]],
                      os.path.join(self.out, "%s-%s-popup.png" % (frame, theme)))
        mine = h.eval("return " + popup_tests.SPEC % "document.querySelector('[data-frame]:not([hidden])'), "
                      "document.body, document.querySelector('.xp')", POPUP)
        controls = h.eval("return " + popup_tests.CONTROLS, POPUP)
        line = h.eval("return chrome.i18n.getMessage('MI11_20', ['Work, Family'])", POPUP)
        dialog = h.eval("const x = document.querySelector('.xp'); return [x.getAttribute('role'), "
                        "x.getAttribute('aria-label'), chrome.i18n.getMessage('MI11_101_a')]", POPUP)
        levels = h.eval("return " + popup_tests.HEADINGS, POPUP)
        rings = self.rings("document.querySelector('[data-frame]:not([hidden])')", POPUP)
        h.call("load", url=self.pages.origin + "/mockup/mockup.html?only=extension%s" % ("&theme=dark" if dark else ""))
        h.eval("await document.fonts.ready; return 1")
        found = h.eval("const f = [...document.querySelectorAll('figure.frame')].find((e) => "
                       "e.querySelector('figcaption b').textContent === %s); if (!f) return null;"
                       " f.id = 'parity-frame'; f.scrollIntoView(); return 1" % json.dumps(title))
        self.assertEqual(found, 1, title)
        # The mockup draws the popup for Chrome; the Safari build's words name Safari (MI11-07, MI11-11 with the
        # browser's name), so the mockup's frame says Safari too before it is measured and drawn.
        h.eval("const w = document.createTreeWalker(document.querySelector('#parity-frame .xp'), "
               "NodeFilter.SHOW_TEXT); for (let n = w.nextNode(); n; n = w.nextNode()) "
               "n.nodeValue = n.nodeValue.replace(/\\bChrome\\b/g, 'Safari'); return 1")
        self.assertEqual(h.eval("return getComputedStyle(document.querySelector('#parity-frame .zoom'))"
                                ".getPropertyValue('--z').trim()"), "1")
        h.eval("await new Promise((r) => setTimeout(r, 300)); return 1")
        theirs = h.eval("return " + popup_tests.SPEC % ", ".join(["document.querySelector('#parity-frame .xp')"] * 3))
        buttons = h.eval("return [...document.querySelectorAll('#parity-frame .xp button')].map((b) => "
                         "b.textContent.trim())")
        box = h.eval("const r = document.querySelector('#parity-frame .xp').getBoundingClientRect(); "
                     "return [r.x, r.y, r.width, r.height]")
        b = self.shot(box, os.path.join(self.out, "%s-%s-mockup.png" % (frame, theme)))
        their_rings = self.rings("document.querySelector('#parity-frame .xp')")
        got = h.eval("return " + popup_tests.COMPARE % {"a": json.dumps(a), "b": json.dumps(b)}, timeout=120)
        with open(os.path.join(self.out, "%s-%s-diff.png" % (frame, theme)), "wb") as f:
            f.write(base64.b64decode(got["diff"]))
        share = 100 * got["changed"] / got["total"]
        tokens = [k for k in theirs if k in mine and mine[k]["style"] == theirs[k]["style"]]
        off = {k: max(abs(p - q) for p, q in zip(mine[k]["box"], theirs[k]["box"]))
               for k in theirs if k in mine and "box" in theirs[k]}
        far = sorted(k for k, d in off.items() if d > popup_tests.GEOMETRY)
        names = [c["name"] for c in controls]
        access = ([c for c in controls if c["name"] != c["message"] or c["tabindex"] != 0] == []
                  and [c["at"] for c in controls] == sorted(c["at"] for c in controls)
                  and names == [t for t in buttons if t != line] and dialog[0] == "dialog" and dialog[1] == dialog[2])
        ok = (share <= 3 and got["a"] == got["b"] and len(tokens) == len(theirs) and set(mine) == set(theirs)
              and not far and access)
        self.rows.append((frame, theme, "%d×%d" % tuple(got["a"]), "%d×%d" % tuple(got["b"]), got["changed"],
                          got["total"], share, "%d equal of %d" % (len(tokens), len(theirs)),
                          "%.1f" % max(off.values(), default=0), ", ".join(names) or "none",
                          "PASS" if ok else "FAIL"))
        self.assertEqual(sorted(mine), sorted(theirs), "%s %s: parts" % (frame, theme))
        self.assertEqual({k: mine[k]["style"] for k in theirs}, {k: theirs[k]["style"] for k in theirs},
                         "%s %s: tokens" % (frame, theme))
        self.assertEqual(far, [], "%s %s: geometry over %d pt: %s" % (frame, theme, popup_tests.GEOMETRY, {
            k: (mine[k]["box"], theirs[k]["box"]) for k in far}))
        self.assertEqual([(c["name"], c["tabindex"]) for c in controls], [(c["message"], 0) for c in controls])
        self.assertEqual([c["at"] for c in controls], sorted(c["at"] for c in controls), "tab order")
        self.assertEqual(names, [t for t in buttons if t != line], "%s %s: the mockup's controls" % (frame, theme))
        self.assertEqual(dialog[:2], ["dialog", dialog[2]], "the popup is one dialog named MI11-101 a")
        self.assertEqual(got["a"], got["b"], "%s %s: sizes" % (frame, theme))
        self.assertLessEqual(share, 3, "%s %s" % (frame, theme))
        self.same(frame, theme, levels, rings, their_rings)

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

    # ---- E7-S7f: the ready frame's four views and the options page in WKWebView ----

    def mockup_frame(self, title, dark, at=None, words=(("Chrome", "Safari"),)):
        """Loads the mockup's frame `title` (its clock frozen at `at`), its words for the Safari build."""
        h = self.harness
        h.call("load", url=self.pages.origin + "/mockup/mockup.html?only=extension%s%s" % (
            "&t=%d" % at if at else "", "&theme=dark" if dark else ""))
        h.eval("await document.fonts.ready; return 1")
        found = h.eval("const f = [...document.querySelectorAll('figure.frame')].find((e) => "
                       "e.querySelector('figcaption b').textContent === %s); if (!f) return null;"
                       " f.id = 'parity-frame'; f.scrollIntoView(); return 1" % json.dumps(title))
        self.assertEqual(found, 1, title)
        for old, new in words:
            h.eval("const w = document.createTreeWalker(document.getElementById('parity-frame'), NodeFilter.SHOW_TEXT);"
                   " for (let n = w.nextNode(); n; n = w.nextNode()) n.nodeValue = n.nodeValue.replace(/\\b%s\\b/g, %s);"
                   " return 1" % (old, json.dumps(new)))
        self.assertEqual(h.eval("return getComputedStyle(document.querySelector('#parity-frame .zoom'))"
                                ".getPropertyValue('--z').trim()"), "1")
        h.eval("await new Promise((r) => setTimeout(r, 300)); return 1")

    def check(self, frame, theme, got, mine, theirs, controls, their_controls, wrong, subs):
        """Items 3, 4, 5 and 7 (DOM names; WebKit's accessibility tree is not read here) for an E7-S7f frame."""
        with open(os.path.join(self.out, "%s-%s-diff.png" % (frame, theme)), "wb") as f:
            f.write(base64.b64decode(got["diff"]))
        share = 100 * got["changed"] / got["total"]
        tokens = [k for k in theirs if k in mine and mine[k]["style"] == theirs[k]["style"]]
        off = {k: max(abs(p - q) for p, q in zip(mine[k]["box"], theirs[k]["box"]))
               for k in theirs if k in mine and "box" in theirs[k]}
        far = sorted(k for k, d in off.items() if d > popup_tests.GEOMETRY)
        names = [c["name"] for c in controls if not c["row"]]
        want = [c["name"] for c in their_controls]
        same = len(names) == len(want) and all(t in ("", popup_tests.BARE(n)) for n, t in zip(names, want))
        unnamed = [(c["name"], c["message"] or subs.get(c["id"])) for c in controls
                   if not c["data"] and (c["name"] != (c["message"] or subs.get(c["id"])) or c["tabindex"] != 0)]
        order = popup_tests.in_reading_order(controls)
        ok = (share <= 3 and got["a"] == got["b"] and len(tokens) == len(theirs) and set(mine) == set(theirs)
              and not far and same and not unnamed and order and not wrong)
        self.rows.append((frame, theme, "%d×%d" % tuple(got["a"]), "%d×%d" % tuple(got["b"]), got["changed"],
                          got["total"], share, "%d equal of %d" % (len(tokens), len(theirs)),
                          "%.1f" % max(off.values(), default=0), ", ".join(names) or "none",
                          "PASS" if ok else "FAIL"))
        self.assertEqual(sorted(mine), sorted(theirs), "%s %s: parts" % (frame, theme))
        self.assertEqual({k: mine[k]["style"] for k in theirs}, {k: theirs[k]["style"] for k in theirs},
                         "%s %s: tokens" % (frame, theme))
        self.assertEqual(far, [], "%s %s: geometry over %d pt: %s" % (frame, theme, popup_tests.GEOMETRY, {
            k: (mine[k]["box"], theirs[k]["box"]) for k in far}))
        self.assertEqual(wrong, [], "%s %s: words" % (frame, theme))
        self.assertEqual(unnamed, [], "%s %s: names" % (frame, theme))
        self.assertTrue(same, "%s %s: the mockup's controls: %s against %s" % (frame, theme, names, want))
        self.assertTrue(order, "%s %s: tab order" % (frame, theme))
        self.assertEqual(got["a"], got["b"], "%s %s: sizes" % (frame, theme))
        self.assertLessEqual(share, 3, "%s %s" % (frame, theme))

    def compare_ready(self, frame, dark):
        # E7-S7f: as test_popup.PopupParity.compare_ready, in WKWebView: the mockup's frame first (its data feeds
        # the popup), then the popup's view from fed replies, its clock frozen at the mockup's ?t=.
        title, view = popup_tests.FRAMES[frame]
        theme = "dark" if dark else "light"
        h = self.harness
        h.call("appearance", dark=dark)
        self.mockup_frame(title, dark, at=popup_tests.T0)
        x = "document.querySelector('#parity-frame .xp')"
        data = h.eval("return " + popup_tests.MOCKUP_DATA)
        theirs = h.eval("return " + popup_tests.SPEC_READY % ", ".join([x] * 3))
        their_controls = h.eval("return " + popup_tests.CONTROLS_IN % x)
        their_logos = h.eval("return " + popup_tests.LOGOS % x)
        box = h.eval("const r = %s.getBoundingClientRect(); return [r.x, r.y, r.width, r.height]" % x)
        b = self.shot(box, os.path.join(self.out, "%s-%s-mockup.png" % (frame, theme)))
        their_rings = self.rings(x)
        h.call("load", url=self.pages.origin + BG)
        h.eval(OPEN_POPUP)
        state = popup_tests.PopupParity.ready_state(data)
        h.eval("Date.now = () => %d; await document.fonts.ready; window.fed = %s; window.redraw(); return 1"
               % (popup_tests.T0, json.dumps(state)), POPUP)
        self.assertTrue(ext.wait_for(lambda: h.eval("return document.body.dataset.shown", POPUP) == "ready", 10))
        go = {"entry": "document.querySelector('#found .who').click()",
              "search": "const t = document.getElementById('text'); t.value = 'ne'; t.dispatchEvent(new Event('input'))",
              "generator": "document.querySelector('[data-tab=gen]').click()"}
        done = {"matches": "document.querySelectorAll('#found .xr').length === 2 && document.querySelectorAll("
                           "'#recent .xr').length === 1 && (document.querySelector('#codes .code') || {}).textContent > ''",
                "entry": "document.getElementById('username').textContent !== '' && "
                         "document.getElementById('otp-code').textContent !== ''",
                "search": "document.querySelectorAll('#results .xr').length === %d" % len(data["rows"]),
                "generator": "document.getElementById('generated').textContent === %s" % json.dumps(data["generated"])}
        self.assertTrue(ext.wait_for(lambda: h.eval("return " + done["matches"], POPUP), 10))
        if view in go:
            h.eval(go[view] + "; return 1", POPUP)
            self.assertTrue(ext.wait_for(lambda: h.eval("return " + done[view], POPUP), 10), view)
        h.eval("await document.fonts.ready; await new Promise((r) => setTimeout(r, 300)); return 1", POPUP)
        inner = h.eval("const r = document.querySelector('.xp').getBoundingClientRect(); return [r.x, r.y, r.width, "
                       "r.height]", POPUP)
        outer = h.eval("const r = document.getElementById('popup').getBoundingClientRect(); return [r.x, r.y]")
        a = self.shot([outer[0] + inner[0], outer[1] + inner[1], inner[2], inner[3]],
                      os.path.join(self.out, "%s-%s-popup.png" % (frame, theme)))
        root = "document.querySelector('[data-frame]:not([hidden])')"
        mine = h.eval("return " + popup_tests.SPEC_READY % (root + ", document.body, document.querySelector('.xp')"), POPUP)
        controls = h.eval("return " + popup_tests.CONTROLS_IN % root, POPUP)
        logos = h.eval("return " + popup_tests.LOGOS % "document.querySelector('.xp')", POPUP)
        wrong = h.eval("return " + popup_tests.FROM_MESSAGES, POPUP)
        subs = {"lock": h.eval("return chrome.i18n.getMessage('MI11_22', %s)" % json.dumps([popup_tests.ISO("Personal")]),
                               POPUP)}  # R4-3: the vault's name isolated
        levels = h.eval("return " + popup_tests.HEADINGS, POPUP)
        rings = self.rings(root, POPUP)
        scale = h.eval("return devicePixelRatio")
        got = h.eval("return " + popup_tests.COMPARE_MASKED % {"a": json.dumps(a), "b": json.dumps(b), "scale": scale,
                                                                "masks": json.dumps(logos + their_logos)}, timeout=120)
        self.assertEqual(len(logos), len(their_logos), "%s %s: brand marks" % (frame, theme))
        self.check(frame, theme, got, mine, theirs, controls, their_controls, wrong, subs)
        self.same(frame, theme, levels, rings, their_rings)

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
        # E7-S7f, INT-11.40: the Safari build's options page against the mockup's options frame. The mockup draws it
        # for Chrome: its word Chrome is Safari here, and its last Shortcuts row (MI11-95, chrome://extensions/
        # shortcuts) is Chromium's only, so it is taken out of the mockup's frame before it is measured and drawn.
        frame, theme = "extension-extension-options", "dark" if dark else "light"
        h = self.harness
        h.call("appearance", dark=dark)
        self.mockup_frame("Extension options", dark)
        h.eval("[...document.querySelectorAll('#parity-frame .srow')].find((r) => r.textContent.includes("
               "'://extensions/shortcuts')).remove(); await new Promise((r) => setTimeout(r, 300)); return 1")
        x = "document.querySelector('#parity-frame .xopts')"
        theirs = h.eval("return " + popup_tests.SPEC % ("%s, %s.closest('.bpage'), %s" % (x, x, x)))
        their_controls = h.eval("return " + popup_tests.CONTROLS_IN % x)
        box = h.eval("const r = %s.getBoundingClientRect(), p = %s.closest('.bpage').getBoundingClientRect(); "
                     "return [r.x, r.y, r.width, Math.floor(Math.min(r.bottom, p.bottom) - r.top)]" % (x, x))
        b = self.shot(box, os.path.join(self.out, "%s-%s-mockup.png" % (frame, theme)))
        their_rings = self.rings(x)
        h.call("load", url=self.pages.origin + "/" + popup_tests.OPTIONS)
        fed = dict(popup_tests.OPTIONS_FED, check={"vaults": [{"id": popup_tests.VAULT_ID, "name": "Personal",
                                                               "connection": "Safari on MacBook"}]})
        h.eval("await document.fonts.ready; window.fed = %s; await window.redraw(); return 1" % json.dumps(fed))
        say = lambda name, *subs: h.eval("return chrome.i18n.getMessage(%s, %s)"  # noqa: E731
                                         % (json.dumps(name), json.dumps(subs)))
        # R2-1: MI11-86 names Larsal's version (the hello's app), not the extension's (OPTIONS_FED's version).
        status = say("MI11_86", popup_tests.OPTIONS_FED["app"], "Safari on MacBook")
        self.assertTrue(ext.wait_for(lambda: h.eval("return document.getElementById('status').textContent") == status, 10))
        theirs = popup_tests.options_header(theirs, say)
        h.eval("await new Promise((r) => setTimeout(r, 300)); return 1")
        mine_box = h.eval("const r = document.querySelector('.xopts').getBoundingClientRect(); "
                          "return [r.x, r.y, r.width, %d]" % box[3])
        a = self.shot(mine_box, os.path.join(self.out, "%s-%s-page.png" % (frame, theme)))
        root = "document.querySelector('.xopts')"
        mine = h.eval("return " + popup_tests.SPEC % ("%s, document.body, %s" % (root, root)))
        controls = h.eval("return " + popup_tests.CONTROLS_IN % root)
        wrong = h.eval("return " + popup_tests.FROM_MESSAGES.replace("MI11_101_a", "MI11_100_a"))
        levels = h.eval("return " + popup_tests.HEADINGS)
        rings = self.rings(root)
        got = h.eval("return " + popup_tests.COMPARE % {"a": json.dumps(a), "b": json.dumps(b)}, timeout=120)
        self.check(frame, theme, got, mine, theirs, controls, their_controls, wrong, {})
        self.same(frame, theme, levels, rings, their_rings)

    def test_extension_options_light(self):
        self.compare_options(False)

    def test_extension_options_dark(self):
        self.compare_options(True)

    # ---- E7-S7g: no in-page frame in WebKit (R3-2), and the in-page frames' parity ----

    def host_scripts(self):
        """The package's own field and host scripts, for the page that the test's next `eval` runs in."""
        text = ""
        for name in ("content/fields.js", "content/host.js"):
            with open(os.path.join(self.pages.package, name)) as f:
                text += f.read() + "\n"
        return text + "globalThis.larsalHost = larsalHost;\n"

    def compare_in_page(self, frame, dark):
        # R3-2: WebKit shows no in-page frame (the test below), so the parity here is the frame page's own, drawn by
        # itself: in an iframe the test lays at the mockup's own box, its place and its width, over the mockup's page
        # with the mockup's box hidden (test_fill.judge with host False: content/host.js's shadow and marks are drawn in
        # Chromium alone, test_fill.FrameParity).
        title, name, fed = fill_tests.IN_PAGE[frame]
        theme, path, box = "dark" if dark else "light", "/frames/%s.html" % name, "document.getElementById('frame')"
        h = self.harness
        h.call("appearance", dark=dark)
        self.mockup_frame(title, dark, at=popup_tests.T0, words=())
        theirs = h.eval("return " + popup_tests.SPEC_READY % ", ".join([fill_tests.XI] * 3))
        locked = h.eval("return " + fill_tests.LOCKED)
        logos = h.eval("return " + popup_tests.LOGOS % fill_tests.XI)
        their_rings = self.rings(fill_tests.XI)
        rect, scale = locked["box"], h.eval("return devicePixelRatio")
        b = self.shot(rect, os.path.join(self.out, "%s-%s-mockup.png" % (frame, theme)))
        self.assertEqual(h.eval("%s.style.visibility = 'hidden'; const f = window.own = document.createElement('iframe'); "
                                "f.style.cssText = 'position:fixed;left:%fpx;top:%fpx;width:%fpx;height:0;border:0;"
                                "color-scheme:light dark'; f.src = %s; document.body.append(f); return 1" % (
                                    fill_tests.XI, rect[0], rect[1], rect[2], json.dumps(path + "#" + "0" * 32))), 1)

        def there():
            try:
                return h.eval("return document.readyState === 'complete'", path)
            except AssertionError:
                return False  # the frame page has not started
        self.assertTrue(ext.wait_for(there, 10))
        compare = lambda a, masks: h.eval("return " + popup_tests.COMPARE_MASKED % {  # noqa: E731
            "a": json.dumps(a), "b": json.dumps(b), "scale": scale, "masks": json.dumps(masks)}, timeout=120)
        empty = compare(self.shot(rect, os.path.join(self.folder, "empty.png")), [])
        h.eval(fill_tests.FEED % json.dumps(fed(locked["code"])) + "return 1", path)
        self.assertTrue(ext.wait_for(lambda: h.eval(
            "return document.querySelectorAll('button:not([hidden])').length > 0 && "
            "document.getElementById('head').textContent > ''", path), 10))
        height = h.eval("await document.fonts.ready; return document.getElementById('frame').offsetHeight", path)
        drawn = h.eval("own.style.height = '%dpx'; const r = own.getBoundingClientRect(); "
                       "return { box: [r.x, r.y, r.width, r.height], tiles: [] }" % height)
        drawn["radius"] = h.eval("return getComputedStyle(%s).borderTopLeftRadius" % box, path)
        h.eval("await new Promise((r) => setTimeout(r, 400)); return 1")
        a = self.shot(rect, os.path.join(self.out, "%s-%s-extension.png" % (frame, theme)))
        mine = h.eval("return " + popup_tests.SPEC_READY % ", ".join([box] * 3), path)
        names = h.eval("return " + fill_tests.NAMES, path)
        rings = {r[0]: r[2:] for r in self.rings(box, path)}
        got = compare(a, logos + h.eval("return " + popup_tests.LOGOS % box, path))
        with open(os.path.join(self.out, "%s-%s-diff.png" % (frame, theme)), "wb") as f:
            f.write(base64.b64decode(got["diff"]))
        fill_tests.judge(self, frame, theme, got, empty, mine, theirs, drawn, locked, names, host=False)
        self.assertEqual({r[0]: {popup_tests.BARE(k): v for k, v in rings.items()}.get(r[0]) for r in their_rings},
                         {r[0]: r[2:] for r in their_rings}, "%s %s: focus ring" % (frame, theme))

    def test_in_page_fill_menu_light(self):
        self.compare_in_page("extension-in-page-fill-menu", False)

    def test_in_page_fill_menu_dark(self):
        self.compare_in_page("extension-in-page-fill-menu", True)

    def test_in_page_one_time_code_light(self):
        self.compare_in_page("extension-in-page-one-time-code", False)

    def test_in_page_one_time_code_dark(self):
        self.compare_in_page("extension-in-page-one-time-code", True)

    def test_r3_2_webkit_shows_no_in_page_frame_or_mark_and_the_backgrounds_fill_fills(self):
        # R3-2 (C1R2-02): WebKit has no Intersection Observer version 2 (`isVisible`), so content/host.js shows no
        # in-page frame there, on the top page and in an iframe of the page's own origin alike: `room` is false and
        # `show` puts nothing in the page. page.js on a page with a sign-in form and a code field, the background's
        # stand-in saying the menu's option is on: no mark comes (no shadow root is made), the background's frame.show of
        # a code frame shows none, and the fill and the code fill that the popup's Fill and the keyboard command send
        # fill the page (their background part is engine-free and proven in Chromium, test_fill.py). Control: with a
        # stand-in for version 2, the same scripts show the menu on the top page.
        h = self.harness
        h.call("load", url="about:blank")
        with open(os.path.join(self.pages.package, "content/page.js")) as f:
            scripts = self.host_scripts() + f.read()
        got = h.eval("""
          const bus = top.__larsalSafari, heard = [];
          bus.frames.set(-1, { window, ports: new Set(), path: '/background', listeners: { connect: new Set(), message: new Set([
            (m, sender, reply) => { heard.push(m.route); if (m.route !== 'fields.found') return false; reply({ menu: true }); return true; },
          ]) } });
          let shadows = 0;
          const attach = Element.prototype.attachShadow;
          Element.prototype.attachShadow = function (init) { shadows++; return attach.call(this, init); };
          document.body.innerHTML = '<form><input id=user autocomplete=username><input id=pass type=password></form>'
            + '<input id=code autocomplete=one-time-code>';
          for (const el of document.querySelectorAll('input')) el.style.cssText = 'display:block;width:300px;height:32px';
          %s
          await new Promise((r) => setTimeout(r, 800));
          const show = (host, field) => host.show({ url: 'about:blank', name: 'x', field, doubt: () => {}, gone: () => {} });
          const f = document.createElement('iframe');
          await new Promise((r) => { f.onload = r; f.srcdoc = '<input id=user style="width:300px;height:32px">'; document.body.append(f); });
          const w = f.contentWindow;
          if (!w.browser) w.browser = {};
          const s = w.document.createElement('script'); s.textContent = %s; w.document.head.append(s);
          const me = [...bus.frames].find(([k, x]) => k !== -1 && x.window === window)[1];
          const ask = (m) => new Promise((done) => {
            let waits = false;
            for (const l of me.listeners.message) waits = l(m, { id: browser.runtime.id }, done) === true || waits;
            if (!waits) setTimeout(() => done('none'), 100);
          });
          const origin = location.origin, last = () => document.documentElement.lastElementChild.localName;
          const before = [larsalHost.room(), show(larsalHost, document.getElementById('user')), w.larsalHost.room(),
                          show(w.larsalHost, w.document.getElementById('user')), heard.includes('fields.found'), shadows, last()];
          const code = await ask({ type: 'frame.show', token: '0'.repeat(32), page: 'one-time-code', origin });
          const filled = [await ask({ type: 'fill', origin, username: 'u', password: 'p' }),
                          await ask({ type: 'fill.code', origin, code: '123456' })];
          const values = ['user', 'pass', 'code'].map((id) => document.getElementById(id).value);
          const after = [shadows, last()];
          Object.defineProperty(IntersectionObserverEntry.prototype, 'isVisible', { get: () => true, configurable: true });
          const control = [larsalHost.room(), show(larsalHost, document.getElementById('user')),
                           document.documentElement.lastElementChild.matches('div[popover]')];
          larsalHost.hide();
          return { before, code, filled, values, after, control };""" % (scripts, json.dumps(self.host_scripts())))
        self.assertEqual(got, {"before": [False, False, False, False, True, 0, "body"], "code": {"shown": False},
                               "filled": [{"filled": True, "codes": 1}, {"filled": True, "codes": 1}],
                               "values": ["u", "p", "123456"], "after": [0, "body"], "control": [True, True, True]})

    def test_r2_7h_the_content_script_takes_no_message_from_a_sender_in_a_tab(self):
        # C1's F4 (h), INT-11.12: page.js takes a message only from the extension's own background, so a sender in a
        # tab (a page of the extension in a tab, where the browser names that tab) fills nothing; the background's own
        # fill is taken (the control). The stand-in gives page.js the sender as the test names it: Chromium names no
        # tab for a message sent to a tab, so there the rule has nothing to tell apart (proposed-findings.md).
        h = self.harness
        h.call("load", url="about:blank")
        with open(os.path.join(self.pages.package, "content/page.js")) as f:
            scripts = self.host_scripts() + f.read()
        got = h.eval("""
          for (const [id, type] of [['user', 'text'], ['pass', 'password']]) {
            const el = document.createElement('input');
            Object.assign(el, { id, type });
            el.style.cssText = 'display:block;width:300px;height:32px';
            document.body.append(el);
          }
          %s
          const me = [...top.__larsalSafari.frames.values()].find((f) => f.window === window);
          const fill = { type: 'fill', origin: location.origin, username: 'u', password: 'p' };
          const ask = (sender) => new Promise((done) => {
            let waits = false;
            for (const l of me.listeners.message) waits = l(fill, sender, done) === true || waits;
            if (!waits) setTimeout(() => done('none'), 100);
          });
          const values = () => ['user', 'pass'].map((id) => document.getElementById(id).value);
          const tab = await ask({ id: browser.runtime.id, tab: { id: 1 }, url: browser.runtime.getURL('options/options.html') });
          const before = values();
          return [tab, before, await ask({ id: browser.runtime.id }), values()];""" % scripts)
        self.assertEqual(got, ["none", ["", ""], {"filled": True, "codes": 0}, ["u", "p"]])

    def test_r3_4_the_vaults_line_shows_names_holding_replacement_patterns_exactly(self):
        # R3-4 (C1R2-4; Checker 1's probe test_zz_w_r2_2_vault_names), MI11-89, as test_popup.py's test of this name:
        # in WebKit too the names go in by split and join, never by String.replace.
        vaults, want = popup_tests.DOLLARS
        h = self.harness
        h.call("load", url=self.pages.origin + "/" + popup_tests.OPTIONS)
        h.eval("await document.fonts.ready; window.fed = %s; await window.redraw(); return 1"
               % json.dumps(popup_tests.vaults_fed(vaults)))
        line = lambda: h.eval("return document.getElementById('vaults').textContent")  # noqa: E731
        self.assertTrue(ext.wait_for(lambda: line() == want, 10), line())

    def r4_3_popup(self, state, shown):
        """R4-3, R4-6: the popup from the fed state `state` (the background's page reloaded first), once it shows the
        frame `shown`."""
        h = self.harness
        h.call("load", url=self.pages.origin + BG)
        h.eval(OPEN_POPUP)
        h.eval("await document.fonts.ready; window.fed = %s; window.redraw(); return 1" % json.dumps(state), POPUP)
        self.assertTrue(ext.wait_for(lambda: h.eval("return document.body.dataset.shown || ''", POPUP) == shown, 10))

    def r4_3_options(self, fed, reply=None):
        """R4-3, R4-5, as test_popup.PopupParity.r4_3_options: the options page from the fed state `fed`; its Vaults
        line (and Disconnect's words, when there are any) as read_lines gives them, Disconnect's words for `reply`,
        and the messages Disconnect may show (STAND_IN for the vault's name)."""
        h = self.harness
        h.call("load", url=self.pages.origin + "/" + popup_tests.OPTIONS)
        h.eval("await document.fonts.ready; window.fed = %s; await window.redraw(); return 1" % json.dumps(fed))
        self.assertTrue(ext.wait_for(lambda: h.eval("return document.getElementById('vaults').textContent") != "", 10))
        words = "" if reply is None else h.eval("return " + popup_tests.DISCONNECT % json.dumps(reply))
        return (self.r4_3_lines("main", "#vaults", *(["#disconnect-failed"] if words else [])), words,
                {k: self.r4_3_say("main", k, popup_tests.STAND_IN) for k in ("MI11_104", "MI11_64", "MI11_65", "MI11_71")})

    def r4_3_lines(self, frame, *selectors):
        """R4-3: test_popup.read_lines in WKWebView: each element's [text, units in logical order, units as shown]."""
        return [self.harness.eval("return [document.querySelector(%s).textContent].concat(%s)" % (
            json.dumps(s), popup_tests.ORDER % ("document.querySelector(%s)" % json.dumps(s))), frame) for s in selectors]

    def r4_3_say(self, frame, name, *subs):
        return self.harness.eval("return chrome.i18n.getMessage(%s, %s)" % (json.dumps(name), json.dumps(subs)), frame)

    def test_r4_3_direction_controls_in_names_never_reorder_a_message(self):
        # R4-3 (C1R3-1, C2R3-3, P-9), INT-11.22, in WKWebView, as test_popup.py's test of this name: for a name holding
        # U+202E, a stray U+2069 or an unmatched U+2067, each message that carries a vault name or a title (MI11-15,
        # MI11-20, MI11-103; MI11-22 and MI11-23, names only; MI11-27, MI11-41; the options page's MI11-89 and
        # MI11-104) is the message with the name's cleaned copy isolated, and each line reads in order (ORDER);
        # right-to-left names in a list keep its order.
        h, iso = self.harness, popup_tests.ISO
        h.call("appearance", dark=False)
        for name, clean in popup_tests.BIDI:
            vaults = [dict(popup_tests.VAULT, name=name, state="locked"), {"name": name, "state": "locked"},
                      {"name": "Work", "state": "locked"}]
            self.r4_3_popup({"reach": "ok", "check": {"error": 8}, "status": {"vaults": vaults},
                             "replies": {"popup.unlock": {"error": 1}}}, "locked")
            h.eval("document.getElementById('unlock').click(); return 1", POPUP)
            self.assertTrue(ext.wait_for(lambda: h.eval("return !document.getElementById('unlock-refused').hidden",
                                                        POPUP), 5))
            got = self.r4_3_lines(POPUP, "#locked-title", "#others-text", "#unlock-refused")
            self.assertEqual([g[0] for g in got], [self.r4_3_say(POPUP, "MI11_15", iso(clean)),
                                                   self.r4_3_say(POPUP, "MI11_20", iso(clean) + ", " + iso("Work")),
                                                   self.r4_3_say(POPUP, "MI11_103", iso(clean))], repr(name))
            self.assertEqual([g[2] for g in got], [g[1] for g in got], repr(name))
            e = popup_tests.summary(1, name, "alex-dev", code=True)
            state = popup_tests.PopupParity.ready_state({"code": "123456", "generated": "x", "rows": []})
            state["status"] = {"vaults": [dict(popup_tests.VAULT, name=name)]}
            state["replies"].update({"popup.matches": {"entries": [e]}, "popup.search": {"entries": [e, popup_tests.BOT]}})
            self.r4_3_popup(state, "ready")
            self.assertTrue(ext.wait_for(lambda: h.eval("return (document.querySelector('#codes .xsec') || {})"
                                                        ".textContent > ''", POPUP), 10))
            names = h.eval("return [document.getElementById('vault').textContent, document.getElementById('lock')"
                           ".getAttribute('aria-label'), document.getElementById('text').placeholder]", POPUP)
            code = self.r4_3_lines(POPUP, "#codes .xsec")
            h.eval("const t = document.getElementById('text'); t.value = 'x'; t.dispatchEvent(new Event('input')); return 1",
                   POPUP)
            self.assertTrue(ext.wait_for(lambda: h.eval("return document.querySelectorAll('#results .xr').length", POPUP)
                                         == 2, 10))
            sub = self.r4_3_lines(POPUP, "#sub")
            self.assertEqual(names + [code[0][0], sub[0][0]], [
                name, self.r4_3_say(POPUP, "MI11_22", iso(clean)), self.r4_3_say(POPUP, "MI11_23", iso(clean)),
                self.r4_3_say(POPUP, "MI11_27", iso(clean)), self.r4_3_say(POPUP, "MI11_41", "2", iso(clean))], repr(name))
            self.assertEqual([code[0][2], sub[0][2]], [code[0][1], sub[0][1]], repr(name))
            got, words, _ = self.r4_3_options(popup_tests.vaults_fed([(name, "unlocked"), (name, "locked"), ("Work", "locked")]),
                                              {"error": 1})
            want = [iso(clean) + " unlocked · " + iso(clean) + " and " + iso("Work") + " locked",
                    self.r4_3_say("main", "MI11_104", iso(clean))]
            self.assertEqual([g[0] for g in got], want, repr(name))
            self.assertEqual(words, want[1], repr(name))
            self.assertEqual([g[2] for g in got], [g[1] for g in got], repr(name))
        a, b, c = popup_tests.RTL
        self.r4_3_popup({"reach": "ok", "check": {"error": 8}, "status": {"vaults": [
            dict(popup_tests.VAULT, state="locked"), {"name": a, "state": "locked"}, {"name": b, "state": "locked"}]}},
            "locked")
        got = self.r4_3_lines(POPUP, "#others-text")
        self.assertEqual(got[0][0], self.r4_3_say(POPUP, "MI11_20", iso(a) + ", " + iso(b)))
        self.assertEqual(got[0][2], got[0][1])
        got, _, _ = self.r4_3_options(popup_tests.vaults_fed([("Personal", "unlocked"), (a, "locked"), (b, "locked"),
                                                               (c, "locked")]))
        self.assertEqual(got[0][0], "%s unlocked · %s, %s, and %s locked" % tuple(map(iso, ("Personal", a, b, c))))
        self.assertEqual(got[0][2], got[0][1])

    def test_r4_5_disconnect_shows_the_words_for_each_answer(self):
        # R4-5 (C2R3-6), INT-11.40, in WKWebView, as test_popup.py's test of this name (test_popup.DISCONNECTS).
        self.harness.call("appearance", dark=False)
        for fed, reply, want in popup_tests.DISCONNECTS:
            got, words, say = self.r4_3_options(fed, reply)
            self.assertEqual(words, say[want[0]].replace(popup_tests.STAND_IN, want[1]) if want else "", reply)

    def test_r4_6_vaults_named_with_dollar_signs_show_as_named(self):
        # R4-6 (C2R3-8): the stand-in getMessage substitutes as the browsers do (SHIM: $$ in the message's own text is
        # $, each datum goes in once, unchanged), so the vaults named "$$", "$1" and "$&" show as named in MI11-15,
        # MI11-20 and MI11-103 here, as in Chrome (test_popup.py's test of this name). The expected lines are the
        # messages with STAND_IN, the names put in here.
        h, iso, stand_in = self.harness, popup_tests.ISO, popup_tests.STAND_IN
        h.call("appearance", dark=False)
        self.r4_3_popup({"reach": "ok", "check": {"error": 8}, "replies": {"popup.unlock": {"error": 1}}, "status": {
            "vaults": [dict(popup_tests.VAULT, name="$$", state="locked"), {"name": "$1", "state": "locked"},
                       {"name": "$&", "state": "locked"}]}}, "locked")
        h.eval("document.getElementById('unlock').click(); return 1", POPUP)
        self.assertTrue(ext.wait_for(lambda: h.eval("return !document.getElementById('unlock-refused').hidden", POPUP), 5))
        got = self.r4_3_lines(POPUP, "#locked-title", "#others-text", "#unlock-refused")
        say = [self.r4_3_say(POPUP, k, stand_in) for k in ("MI11_15", "MI11_20", "MI11_103")]
        self.assertEqual([g[0] for g in got], [say[0].replace(stand_in, iso("$$")),
                                               say[1].replace(stand_in, iso("$1") + ", " + iso("$&")),
                                               say[2].replace(stand_in, iso("$$"))])


if __name__ == "__main__":
    unittest.main(verbosity=2)

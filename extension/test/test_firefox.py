"""Firefox's own checks (story E7-S7j: INT-11.2, INT-11.3, INT-01.8, INT-01.9; the brief's rulings (1) to (7)).

Run, after building Larsal's two test programs (see test_extension.py):

    LARSAL_TEST_ENGINE=firefox python3 -I extension/test/test_firefox.py

The same parameter runs the suites of E7-S7c to E7-S7f in Firefox (ruling (8)):

    LARSAL_TEST_ENGINE=firefox python3 -I extension/test/test_extension.py
    LARSAL_TEST_ENGINE=firefox python3 -I extension/test/test_popup.py

The package checks need only Python. The browser checks start the pinned Firefox 162.0 through driver.py's Firefox
mode: headless, in the driver's sandbox and window guard, a throwaway profile and a test HOME under /tmp, the demo
sites on 127.0.0.1 only (AGENTS.md rules 5, 7, 10, 11).
"""

import json
import os
import re
import shutil
import signal
import socket
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True  # no __pycache__ in the tree
HERE = os.path.dirname(os.path.abspath(__file__))
EXTENSION = os.path.dirname(HERE)
ROOT = os.path.dirname(EXTENSION)
os.environ.setdefault("LARSAL_TEST_ENGINE", "firefox")  # this file's checks are Firefox's
sys.path[:0] = [HERE, EXTENSION]
import build  # noqa: E402
import driver  # noqa: E402
import test_extension as ext  # noqa: E402
import test_popup as pop  # noqa: E402

if driver.ENGINE != "firefox":
    raise SystemExit("test_firefox.py runs only with %s=firefox" % driver.ENGINE_VARIABLE)

SETUP_RS = os.path.join(ROOT, "crates", "larsal-browser", "src", "setup.rs")
# INT-11.2's Firefox column: the gecko member, and no Chrome-only member (`minimum_chrome_version`, `key`); the
# rest is Chrome's manifest as it is (the brief: `service_worker` and `use_dynamic_url` stay).
GECKO = {"id": build.FIREFOX_ID, "strict_min_version": "140.0", "data_collection_permissions": {"required": ["none"]}}
CHROME_ONLY = ("minimum_chrome_version", "key")
LONGEST = 1000  # characters: a line this long is a minifier's (the longest written line is under 400)
HOSTS = ["http://*/*", "https://*/*"]  # INT-11.3's host permissions
IDLE = "extensions.background.idle.timeout"  # Firefox's background timeout pref (ms; default 30000, at least 100)


def machine_made(name, data):
    """Each mark of a minified or generated file in one package file (INT-11.2: none in a package, so Mozilla's
    add-on site needs no source upload): its name, a bundler's or generator's mark, or a minifier's long line."""
    found = []
    if re.search(r"\.min\.|\.map$|(^|/)(bundle|chunk|vendor)[.\-]|package(-lock)?\.json$", name):
        found.append("name")
    if name.endswith(ext.BINARY):
        return found
    text = data.decode("utf-8")
    if re.search(r"sourceMappingURL|@generated|__webpack|parcelRequire|\bdefine\.amd\b", text):
        found.append("mark")
    if name.endswith((".js", ".css", ".html")) and max(map(len, text.splitlines()), default=0) > LONGEST:
        found.append("long line")
    return found


class FirefoxPackage(unittest.TestCase):
    """T03 for Firefox (INT-11.2) and the package's files; Python only."""

    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="larsal-ff-build-", dir="/tmp")
        self.addCleanup(shutil.rmtree, self.folder, True)

    def test_t03_the_firefox_manifest_is_int_11_2s_firefox_column(self):
        chrome = build.manifest("chrome")
        for dev in (False, True):  # a development build is the store build: Firefox's id is the gecko id, no key
            m = build.manifest("firefox", dev)
            self.assertEqual(m["browser_specific_settings"], {"gecko": GECKO})
            self.assertEqual([k for k in CHROME_ONLY if k in m], [])
            self.assertEqual({k: v for k, v in m.items() if k != "browser_specific_settings"},
                             {k: v for k, v in chrome.items() if k not in CHROME_ONLY})
            # Firefox runs `scripts` as an event page; the service worker member stays (one source tree).
            self.assertEqual(m["background"], {"service_worker": "background.js", "type": "module",
                                               "scripts": ["background.js"]})
            self.assertEqual(m["web_accessible_resources"][0]["use_dynamic_url"], True)
        out = build.build("firefox", os.path.join(self.folder, "firefox"))
        with open(os.path.join(out, "manifest.json")) as f:
            self.assertEqual(json.load(f), build.manifest("firefox"))

    def test_the_gecko_id_is_larsals_add_on_id_in_setup_rs(self):
        # INT-01.9: Larsal's Firefox file allows ADDON_ID only; the package's gecko id must be that id.
        with open(SETUP_RS) as f:
            found = re.findall(r'^pub const ADDON_ID: &str = "([^"]*)";$', f.read(), re.M)
        self.assertEqual(found, [build.FIREFOX_ID])
        self.assertEqual(build.manifest("firefox")["browser_specific_settings"]["gecko"]["id"], found[0])

    def test_every_file_of_the_firefox_package_is_its_source_copied_as_is(self):
        out = build.build("firefox", os.path.join(self.folder, "firefox"))
        files = sorted(os.path.relpath(os.path.join(d, f), out) for d, _, fs in os.walk(out) for f in fs)
        self.assertEqual(files, sorted(build.FILES + build.LICENCES + ("manifest.json", "words.txt")))
        for name in files:
            with open(os.path.join(out, name), "rb") as f:
                data = f.read()
            if name == "manifest.json":  # build.py's output, as it writes it
                self.assertEqual(data, (json.dumps(build.manifest("firefox"), indent=2) + "\n").encode())
            elif name == "words.txt":
                self.assertEqual(data, build.words().encode("ascii"))
            else:
                with open(os.path.join(EXTENSION, name), "rb") as f:
                    self.assertEqual(data, f.read(), name)  # copied as written: no bundler, no minifier
            self.assertEqual(machine_made(name, data), [], name)

    def test_the_search_for_machine_made_files_sees_each_mark(self):
        for name, data in (("popup/x.min.js", b"x"), ("background.js.map", b"{}"), ("bundle.js", b"x"),
                           ("a.js", b"//# sourceMappingURL=a.js.map\n"), ("a.js", b"// @generated\n"),
                           ("a.css", b"a{}" * 400), ("a.js", b"var __webpack_require__;"), ("package.json", b"{}")):
            self.assertNotEqual(machine_made(name, data), [], name)
        self.assertEqual(machine_made("popup/popup.js", b"const a = 1;\n" * 50), [])


class FirefoxRun(unittest.TestCase):
    """Rulings (1) to (3) on one Firefox with the demo sites: the DevTools socket, the run's CA, no bypass."""

    @classmethod
    def setUpClass(cls):
        cls.folder = driver.run_root("larsal-ff-")
        cls.addClassCleanup(shutil.rmtree, cls.folder, True)
        cls.home = driver.check_test_home(os.path.join(cls.folder, "home"))
        os.makedirs(cls.home)
        cls.sites = driver.TestSites(cls.folder)
        cls.addClassCleanup(cls.sites.close)
        cls.checked, check = [], driver.Firefox.check_devtools_server  # C1-5: what the start's own check was given
        with mock.patch.object(driver.Firefox, "check_devtools_server", lambda ff, s: cls.checked.append(s) or check(ff, s)):
            cls.firefox = driver.Firefox(sites=cls.sites, home=cls.home)
        cls.addClassCleanup(cls.firefox.close)  # fails on a guard hit, a focus change, a changed owner file, a lookup

    def tearDown(self):
        self.assertEqual(ext.outside_loopback(self.firefox.pids()), [])

    def test_r2_the_devtools_socket_admits_only_the_driver(self):
        ff = self.firefox
        folder = os.path.dirname(ff.socket)
        self.assertEqual(folder, os.path.realpath(ff.folder))  # ruling (2): <run folder>/devtools.sock
        self.assertEqual(os.stat(folder).st_mode & 0o777, 0o700)  # the run's own folder, this user's only
        self.assertFalse(os.path.lexists(ff.socket))  # removed once the driver connected
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as other, self.assertRaises(OSError):
            other.connect(ff.socket)
        # No process of the run may connect to it either (the sandbox), and Firefox listens on nothing else.
        self.assertIn('(deny network-outbound (remote unix-socket (literal "%s")))' % ff.socket, ff.sandbox)
        self.assertEqual(driver.listening_ip(ff.pids()), [])
        # Firefox's own DevTools server: one listener, on the run's path; one connection, the driver's (each start
        # checks it too, Firefox._start).
        self.assertEqual(ff.devtools_server(), {"listeners": [ff.socket], "connections": 1})
        self.assertEqual(self.checked, [{"listeners": [ff.socket], "connections": 1}])  # the start asked once

    def load_error(self, tab, url, timeout=30):
        """Loads `url` in `tab` and returns the error page's code (about:certerror's own, getFailedCertSecurityInfo),
        or None when it loaded. The tab keeps the failed URL as its address; the error page is its documentURI."""
        ff = self.firefox
        url = tab.load(url)
        deadline, last = time.monotonic() + timeout, None
        while time.monotonic() < deadline:
            try:
                form = ff.rdp.request(tab.descriptor, "getTarget")["frame"]
                if form.get("url") == url:
                    page, state, code = ff.evaluate(form["consoleActor"], "[document.documentURI, document.readyState, "
                                                    "document.documentURI.startsWith('about:certerror') ? "
                                                    "document.getFailedCertSecurityInfo().errorCodeString : null]", 5)
                    if code or (page == url and state == "complete"):
                        tab.form = form
                        return code
                last = form.get("url")
            except driver.DriverError as e:  # the tab between two processes (tabDestroyed), then its new document
                last = str(e)
            time.sleep(0.2)
        raise AssertionError("%s neither loaded nor failed (%s)" % (url, last))

    def test_r3_the_run_ca_is_trusted_only_in_this_profile_and_no_certificate_error_is_bypassed(self):
        ff = self.firefox
        site = self.sites.url("site-a.test", "/")
        tab = ff.open(site)
        self.addCleanup(tab.close)
        self.assertEqual(tab.eval("location.href"), site)  # the run's CA, trusted in the profile
        trust = ff.chrome_eval("""(async () => {
  const db = Cc['@mozilla.org/security/x509certdb;1'].getService(Ci.nsIX509CertDB);
  const ours = (await db.getCerts()).filter((c) => c.commonName === 'Larsal test run CA');
  const overrides = Cc['@mozilla.org/security/certoverride;1'].getService(Ci.nsICertOverrideService).getOverrides();
  return { ours: ours.map((c) => db.isCertTrusted(c, Ci.nsIX509Cert.CA_CERT, Ci.nsIX509CertDB.TRUSTED_SSL)),
           overrides: overrides.length, enterprise: Services.prefs.getBoolPref('security.enterprise_roots.enabled'),
           osclientcerts: Services.prefs.getBoolPref('security.osclientcerts.autoload') };
})()""")
        self.assertEqual(trust, {"ours": [True], "overrides": 0, "enterprise": False, "osclientcerts": False})
        self.assertTrue(os.path.isfile(os.path.join(ff.profile, "cert9.db")))  # the profile's own store
        # A certificate error shows Firefox's error page: the leaf names no IP address.
        self.assertEqual(self.load_error(tab, "https://127.0.0.1:%d/" % self.sites.port), "SSL_ERROR_BAD_CERT_DOMAIN")
        # With the CA's trust taken back, the demo site is an unknown issuer: the trust is the profile's entry only.
        ff.chrome_eval("""(async () => {
  const db = Cc['@mozilla.org/security/x509certdb;1'].getService(Ci.nsIX509CertDB);
  for (const c of (await db.getCerts()).filter((c) => c.commonName === 'Larsal test run CA')) db.setCertTrust(c, Ci.nsIX509Cert.CA_CERT, 0);
  Cc['@mozilla.org/security/certoverride;1'].getService(Ci.nsICertOverrideService).clearAllOverrides();
  Services.obs.notifyObservers(null, 'net:cancel-all-connections');
  return 1;
})()""")
        try:
            self.assertEqual(self.load_error(tab, self.sites.url("site-b.test", "/")), "SEC_ERROR_UNKNOWN_ISSUER")
        finally:
            ff.trust(self.sites.ca_der)
        self.assertIsNone(self.load_error(tab, self.sites.url("sub.site-a.test", "/")))  # a name this tab never loaded


class FirefoxNetwork(unittest.TestCase):
    """Ruling (1): a run's lookups and connects stay on the three test names on loopback (Firefox's own network log
    and the kernel's sandbox rows, read at close)."""

    def test_r1_a_run_looks_up_and_connects_to_the_test_names_on_loopback_only(self):
        folder = driver.run_root("larsal-ff-net-")
        self.addCleanup(shutil.rmtree, folder, True)
        home = driver.check_test_home(os.path.join(folder, "home"))
        os.makedirs(home)
        sites = driver.TestSites(folder)
        self.addCleanup(sites.close)
        ff = driver.Firefox(sites=sites, home=home)
        try:
            tab = ff.open(sites.url("site-a.test", "/"))
            self.assertEqual(tab.eval("document.readyState"), "complete")
            time.sleep(35)  # past the first update and settings timers of a start (about 30 s, ruling (1))
        finally:
            ff.close()  # fails on a lookup or connect beyond the test names, or a refused connect
        self.assertIn(("socket", "site-a.test"), ff.network)  # the log saw the demo site: it does log
        self.assertEqual(driver.outside_names(ff.network), [])
        self.assertEqual([d for d in ff.denials if d[2].startswith("network")], [])
        self.assertEqual([d for d in ff.denials if any(d[3].startswith(p) for p in driver.FIREFOX_OWNER_PATHS[1:5])], [])


class FirefoxNativeHost(unittest.TestCase):
    """Ruling (5), INT-01.8, INT-01.9: Larsal's own setup code writes Firefox's file under the test HOME's
    Mozilla/NativeMessagingHosts, allowing Larsal's add-on id only; an add-on with another id gets no port."""

    @classmethod
    def setUpClass(cls):
        for program in (ext.BRIDGE, ext.LARSAL):
            if not os.access(program, os.X_OK):
                raise AssertionError("missing %s: build it first (see test_extension.py)" % program)
        cls.folder = driver.run_root("larsal-ff-host-")
        cls.addClassCleanup(shutil.rmtree, cls.folder, True)
        cls.home = driver.check_test_home(os.path.join(cls.folder, "home"))
        os.makedirs(cls.home)
        cls.instance = os.path.join(cls.folder, "i")
        os.makedirs(cls.instance, 0o700)
        cls.pids = os.path.join(cls.folder, "bridge-pids")
        cls.relay = ext.write_script(cls.home, "relay.sh", 'echo $$ >> "%s"\nLARSAL_TEST_INSTANCE_DIR="%s" exec "%s" "$@"\n'
                                     % (cls.pids, cls.instance, ext.BRIDGE))
        cls.firefox = driver.Firefox(home=cls.home)
        cls.addClassCleanup(cls.firefox.close)
        cls.addClassCleanup(lambda: driver.RUN_PIDS.update(ext.pid_log(cls.pids)))

    def test_r5_larsals_firefox_file_allows_only_larsals_add_on_and_another_id_gets_no_port(self):
        ext.setup_host(self.home, self.relay)  # INT-01.8: Larsal's setup code, the Firefox add-on id
        with open(os.path.join(self.home, driver.FIREFOX_NATIVE_HOSTS, "app.larsal.browser.json")) as f:
            written = json.load(f)
        self.assertEqual({k: v for k, v in written.items() if k != "description"},
                         {"name": "app.larsal.browser", "path": self.relay, "type": "stdio",
                          "allowed_extensions": [build.FIREFOX_ID]})  # no allowed_origins
        ours = self.firefox.load_extension(ext.test_package(os.path.join(self.folder, "ours")))
        self.assertEqual(ours, build.FIREFOX_ID)
        page = self.firefox.open("chrome-extension://%s/options/options.html" % ours)
        self.addCleanup(page.close)
        self.assertEqual(page.eval(ext.STATUS), {"reach": 44})  # its port reached larsal-bridge: Larsal not running
        self.assertEqual(len(ext.pid_log(self.pids)), 1)
        # The same package under another gecko id: Firefox refuses its connectNative (allowed_extensions).
        other = ext.test_package(os.path.join(self.folder, "other"))
        with open(os.path.join(other, "manifest.json")) as f:
            manifest = json.load(f)
        manifest["browser_specific_settings"]["gecko"]["id"] = "other@larsal.invalid"
        with open(os.path.join(other, "manifest.json"), "w") as f:
            json.dump(manifest, f)
        theirs = self.firefox.load_extension(other)
        page = self.firefox.open("chrome-extension://%s/options/options.html" % theirs)
        self.addCleanup(page.close)
        self.assertEqual(page.eval(ext.STATUS), {"reach": "not-reachable"})
        time.sleep(1.5)
        self.assertEqual(len(ext.pid_log(self.pids)), 1)  # no host started for it


class FirefoxHostPermissions(unittest.TestCase):
    """Ruling (6), T75's first half (INT-11.3, INT-11.23): with the host permissions taken back in the test profile,
    the popup shows MI11-62 above the matches frame, and every other frame is drawn as before."""

    @classmethod
    def setUpClass(cls):
        cls.folder = driver.run_root("larsal-ff-hosts-")
        cls.addClassCleanup(shutil.rmtree, cls.folder, True)
        cls.home = driver.check_test_home(os.path.join(cls.folder, "home"))
        os.makedirs(cls.home)
        pkg = ext.test_package(cls.folder, *pop.FED_SEAMS, test_page=False)
        cls.firefox = driver.Firefox(home=cls.home)
        cls.addClassCleanup(cls.firefox.close)
        cls.id = cls.firefox.load_extension(pkg)

    def permissions(self, act):
        """`act` ("remove" or "add") the host permissions, as about:addons does, and the add-on's origins after."""
        return self.firefox.chrome_eval("""(async () => {
  const { ExtensionPermissions } = ChromeUtils.importESModule('resource://gre/modules/ExtensionPermissions.sys.mjs');
  const policy = WebExtensionPolicy.getByID(%s);
  await ExtensionPermissions.%s(policy.id, { permissions: [], origins: %s, data_collection: [] }, policy.extension);
  return policy.allowedOrigins.patterns.map((p) => p.pattern).filter((p) => !p.startsWith('moz-extension:'));
})()""" % (json.dumps(self.id), act, json.dumps(HOSTS)))

    def draw(self, state, frame):
        """The popup drawn from `state`: MI11-62's line, and every other shown element's own text."""
        popup = pop.open_popup(self.firefox, self.id)
        try:
            popup.eval("window.fed = %s; window.redraw()" % json.dumps(state))
            pop.wait_shown(popup, frame)
            time.sleep(0.5)
            return popup.eval("""(() => {
  const line = document.getElementById('hosts');
  const others = [...document.querySelectorAll('body *')].filter((e) => e !== line && e.checkVisibility())
    .map((e) => [e.tagName, e.id, [...e.childNodes].filter((n) => n.nodeType === 3).map((n) => n.data).join('')]);
  return { shown: line.checkVisibility(), text: line.textContent, before: line.nextElementSibling?.id ?? null,
           inside: line.parentElement.dataset.view ?? null, others };
})()""")
        finally:
            popup.close()
            ext.wait_for(lambda: pop.popup_gone(self.firefox, self.id), 5)

    def test_r6_with_the_host_permissions_taken_back_the_popup_shows_mi11_62_and_nothing_else_changes(self):
        ready = pop.PopupParity.ready_state({"rows": []})
        frames = [(ready, "ready")] + [(state, {"extension-popup-app-not-reachable": "not-reachable",
                                                "extension-popup-first-connection": "first-connection",
                                                "extension-popup-vault-locked": "locked"}[name])
                                       for name, (_, state) in sorted(pop.FED.items())]
        self.assertEqual(sorted(self.permissions("add")), HOSTS)  # granted at install
        granted = [self.draw(state, frame) for state, frame in frames]
        self.assertEqual([g["shown"] for g in granted], [False] * len(frames))
        try:
            self.assertEqual(self.permissions("remove"), [])
            taken = [self.draw(state, frame) for state, frame in frames]
        finally:
            self.assertEqual(sorted(self.permissions("add")), HOSTS)
        mi11_62 = "Larsal fills this page only from here. To see Larsal's menu in the page, allow the Larsal " \
                  "extension on all sites in Firefox's extension settings."
        self.assertEqual((taken[0]["shown"], taken[0]["text"], taken[0]["inside"], taken[0]["before"]),
                         (True, mi11_62, "matches", "for-part"))  # above the matches frame (INT-11.23)
        self.assertEqual([t["shown"] for t in taken[1:]], [False] * (len(frames) - 1))
        self.assertEqual([t["others"] for t in taken], [g["others"] for g in granted])  # every other part the same
        self.assertEqual(self.draw(ready, "ready")["shown"], False)  # given back: gone again


class FirefoxEventPage(unittest.TestCase):
    """Ruling (7): Firefox runs the background as an event page and stops it after its idle time
    (extensions.background.idle.timeout, 30 s by default) unless a native port is open. With Larsal's port open
    the page and its port survive the idle time, at the default and with the pref shortened; with no port the
    page stops, and the request that wakes it is answered only after a new port and a new hello. No add-on
    DevTools watcher is used here (one would keep the page from its idle stop)."""

    @classmethod
    def setUpClass(cls):
        for program in (ext.BRIDGE, ext.LARSAL):
            if not os.access(program, os.X_OK):
                raise AssertionError("missing %s: build it first (see test_extension.py)" % program)
        cls.folder = driver.run_root("larsal-ff-idle-")
        cls.addClassCleanup(shutil.rmtree, cls.folder, True)
        cls.home = driver.check_test_home(os.path.join(cls.folder, "home"))
        os.makedirs(cls.home)
        cls.instance = os.path.join(cls.folder, "i")
        os.makedirs(cls.instance, 0o700)
        cls.proxy_pids, cls.proxied_pids, cls.quick_pids = (os.path.join(cls.folder, n) for n in (
            "proxy-pids", "proxied-pids", "quick-pids"))
        cls.plan_file, cls.proxy_log_file = os.path.join(cls.folder, "plan"), os.path.join(cls.folder, "proxy-log")
        program = driver.inside(cls.home, "proxy.py")
        with open(program, "w") as f:
            f.write(ext.PROXY)  # larsal-bridge behind a relay that logs each frame from Firefox ("hello pass")
        cls.proxy = ext.write_script(cls.home, "proxy.sh", 'echo $$ >> "%s"\nLARSAL_TEST_INSTANCE_DIR="%s" exec "%s" -B -I %s '
                                     '"$@"\n' % (cls.proxy_pids, cls.instance, sys.executable, " ".join(
                                         '"%s"' % p for p in (program, cls.plan_file, cls.proxy_log_file,
                                                              cls.proxied_pids, ext.BRIDGE))))
        cls.quick = ext.write_script(cls.home, "quick.sh", 'echo $$ >> "%s"\nexit 0\n' % cls.quick_pids)
        with open(os.path.join(cls.instance, "settings.json"), "w") as f:
            json.dump({"browser.enabled": True}, f)
        cls.larsal = ext.Larsal(cls.instance, "https://site-a.test/", cls.home)
        cls.addClassCleanup(cls.larsal.stop)
        cls.firefox = driver.Firefox(home=cls.home)
        cls.addClassCleanup(cls.firefox.close)
        cls.addClassCleanup(lambda: driver.RUN_PIDS.update(
            ext.pid_log(cls.proxy_pids) + ext.pid_log(cls.proxied_pids) + ext.pid_log(cls.quick_pids)))

    def start(self, host):
        ext.setup_host(self.home, host)
        self.id = self.firefox.load_extension(ext.test_package(tempfile.mkdtemp(dir=self.folder)))
        self.addCleanup(self.firefox.remove_extension, self.id)
        self.page = self.firefox.open("chrome-extension://%s/options/options.html" % self.id)
        self.addCleanup(self.page.close)
        # Firefox's own record of the background page: started, idle resets and why, suspended, stopped.
        self.firefox.chrome_eval("""(() => {
  const e = WebExtensionPolicy.getByID(%s).extension;
  globalThis.larsalSeen = [];
  for (const name of ['background-script-started', 'background-script-reset-idle', 'background-script-suspend',
                      'background-script-suspend-ignored', 'background-script-suspend-canceled',
                      'shutdown-background-script'])
    e.on(name, (_, data) => globalThis.larsalSeen.push(name + (data?.reason ? ' ' + data.reason : '')));
  return 1;
})()""" % json.dumps(self.id))

    def background(self):
        return self.firefox.chrome_eval("""(() => {
  const e = WebExtensionPolicy.getByID(%s).extension;
  const { ExtensionParent } = ChromeUtils.importESModule('resource://gre/modules/ExtensionParent.sys.mjs');
  return { state: e.backgroundState, devtools: ExtensionParent.DebugUtils.hasDevToolsAttached(e.id),
           timeout: Services.prefs.getIntPref('%s', 30000), seen: globalThis.larsalSeen };
})()""" % (json.dumps(self.id), IDLE))

    def idle(self, ms):
        if ms is None:
            self.firefox.chrome_eval("Services.prefs.clearUserPref('%s'), 1" % IDLE)
        else:
            self.firefox.chrome_eval("Services.prefs.setIntPref('%s', %d), 1" % (IDLE, ms))

    def status(self):
        return self.page.eval(ext.STATUS, timeout=90)

    def proxy_log(self):
        try:
            with open(self.proxy_log_file) as f:
                return f.read().splitlines()
        except FileNotFoundError:
            return []

    def test_r7_with_larsals_port_open_the_page_and_its_port_survive_the_idle_time(self):
        self.idle(None)
        before = len(self.proxy_log())  # the class's log: the other test's frames stay in it
        self.start(self.proxy)
        self.assertEqual(self.status()["reach"], "ok")
        self.assertEqual(self.proxy_log()[before:].count("hello pass"), 1)
        ports = ext.pid_log(self.proxy_pids)
        self.status()  # an event for the background: its idle time starts again
        seen, log = len(self.background()["seen"]), len(self.proxy_log())
        time.sleep(35)  # past Firefox's default 30 s
        got = self.background()
        self.assertEqual((got["state"], got["devtools"], got["timeout"]), ("running", False, 30000))
        self.assertIn("background-script-reset-idle nativeapp", got["seen"][seen:])  # the time ran out; the port held it
        self.assertEqual([s for s in got["seen"][seen:] if s.startswith(("background-script-suspend", "shutdown"))], [])
        self.assertEqual(self.status()["reach"], "ok")
        self.assertEqual(ext.pid_log(self.proxy_pids), ports)  # the same port
        self.assertNotIn("hello pass", self.proxy_log()[log:])  # the same session: no new hello

    def stopped(self, timeout):
        return ext.wait_for(lambda: self.background()["state"] == "stopped", timeout, 0.5)

    def assert_stopped_since(self, seen):
        got = self.background()
        self.assertIn("background-script-suspend", got["seen"][seen:])
        self.assertIn("shutdown-background-script", got["seen"][seen:])
        # The stopped page held no port: no host process of the run is still alive.
        self.assertEqual([p for p in ext.pid_log(self.proxy_pids) + ext.pid_log(self.quick_pids) if driver._alive(p)],
                         [])

    def assert_new_port_and_hello(self, kill=False):
        """A request to the stopped page, or its host's exit (kill), leaves the page on a new port whose first frame
        is its one hello, and the next request is answered there. Returns Firefox's record of the page since."""
        ports, log, seen = len(ext.pid_log(self.proxy_pids)), len(self.proxy_log()), len(self.background()["seen"])
        if kill:
            self.kill_host()
            self.assertTrue(ext.wait_for(lambda: len(ext.pid_log(self.proxy_pids)) > ports, 10))  # at once again
        self.assertEqual(self.status()["reach"], "ok")
        new = self.proxy_log()[log:]
        self.assertEqual(new[:1], ["hello pass"])  # the new port's first frame: no box of an older session on it
        self.assertEqual(new.count("hello pass"), 1)
        self.assertEqual(len(ext.pid_log(self.proxy_pids)), ports + 1)  # a new port
        return self.background()["seen"][seen:]

    def kill_host(self):
        pid = ext.pid_log(self.proxy_pids)[-1]
        os.kill(pid, signal.SIGTERM)  # our run's host process, by its PID
        self.assertTrue(ext.wait_for(lambda: not driver._alive(pid), 10))

    def test_r7_after_an_idle_stop_the_waking_request_is_answered_only_after_a_new_port_and_hello(self):
        self.idle(None)
        self.start(self.quick)  # no host: the port closes at once, its reconnect too, so no port stays open
        self.assertTrue(ext.wait_for(lambda: len(ext.pid_log(self.quick_pids)) >= 2, 10))
        seen = len(self.background()["seen"])
        self.assertEqual(self.status(), {"reach": "not-reachable"})  # an event: the idle time starts again
        self.assertTrue(self.stopped(45), self.background())  # Firefox's default 30 s ran out with no port open
        self.assert_stopped_since(seen)
        # The pref at 1 s, set while the page is stopped: a timer already running keeps its time
        # (ext-backgroundPage.js, IdleManager.resetTimer), the next start's timer takes the pref.
        self.idle(1000)
        ext.setup_host(self.home, self.proxy)
        self.assertIn("background-script-started", self.assert_new_port_and_hello())  # the wake
        seen = len(self.background()["seen"])
        time.sleep(3.5)  # the 1 s ran out three times; the open port held the page each time
        got = self.background()
        self.assertEqual((got["state"], got["timeout"]), ("running", 1000))
        self.assertGreaterEqual(got["seen"][seen:].count("background-script-reset-idle nativeapp"), 2, got["seen"])
        # Its host exits: the page connects again at once, and says hello on the new port before any request.
        self.assertNotIn("background-script-started", self.assert_new_port_and_hello(kill=True))
        # Its host exits with no host to come back (the reconnect's exits at once): the page stops within the 1 s.
        ext.setup_host(self.home, self.quick)
        seen = len(self.background()["seen"])
        self.kill_host()
        self.assertTrue(self.stopped(10), self.background())
        self.assert_stopped_since(seen)
        ext.setup_host(self.home, self.proxy)
        self.assertIn("background-script-started", self.assert_new_port_and_hello())  # the wake
        self.idle(None)


if __name__ == "__main__":
    unittest.main(verbosity=2)

//! INT-02's cases on the vault side (stories E7-S2 and E7-S4), with
//! INT-03's cases that run "through `logins.find`" (T71 to T76, T86) and
//! INT-01's T59 and T55 (`lock`).
//! No browser and no socket: requests go straight to [`VaultSide`] over a
//! demo set of vaults; dialogs are answered by a scripted answerer thread
//! through [`Prompts`]; a fake clock drives the dialog times. The demo
//! vault V is the card's: groups Web, Hidden (hidden), Laptop (restricted
//! to `laptop`) and the recycle bin, entries E1 to E10. Demo data only.

use larsal_browser::{
    Answer, Changed, Live, MAX_QUEUE, MAX_SECRET, MAX_TITLE, MAX_USES, MAX_WAITING, OpenVault,
    Options, Prompts, Question, Request, Row, SharedHandler, State, VaultSide, Vaults, entry_id,
    last_use, names, pairing_words, read_entry_id, record_use, valid_name, vault_id,
};
use larsal_crypto::base64::{self, Form};
use larsal_crypto::secret::SecretString;
use larsal_model::json::{self, Map, Value};
use larsal_model::{CustomDataItem, CustomIcon, Entry, Field, Group, Icon, Time, Uuid, Vault};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const K1: [u8; 32] = [1; 32];
const K2: [u8; 32] = [2; 32];
const K3: [u8; 32] = [3; 32];
const APP: [u8; 32] = [0xA0; 32];
const CLIENT: [u8; 32] = [0xC0; 32];
/// 2026-10-28T09:12:00Z.
const T: i64 = 1_793_178_720;
/// The association prefix, stored encoded (AGENTS.md rule 1).
const PREFIX: [u8; 13] = [
    0x4B, 0x50, 0x58, 0x43, 0x5F, 0x42, 0x52, 0x4F, 0x57, 0x53, 0x45, 0x52, 0x5F,
];
/// The site access item's key, stored encoded.
const SITE: [u8; 26] = [
    0x4B, 0x65, 0x65, 0x50, 0x61, 0x73, 0x73, 0x58, 0x43, 0x2D, 0x42, 0x72, 0x6F, 0x77, 0x73, 0x65,
    0x72, 0x20, 0x53, 0x65, 0x74, 0x74, 0x69, 0x6E, 0x67, 0x73,
];

fn prefix() -> String {
    String::from_utf8(PREFIX.to_vec()).unwrap()
}

fn site_key() -> String {
    String::from_utf8(SITE.to_vec()).unwrap()
}

fn time(secs: i64) -> Time {
    Time::from_unix(secs).unwrap()
}

fn item(key: &str, value: &str) -> CustomDataItem {
    CustomDataItem {
        key: key.into(),
        value: larsal_crypto::secret::SecretString::new(value.into()),
        last_modified: None,
        unknown: Vec::new(),
    }
}

fn set(e: &mut Entry, name: &str, value: &str) {
    e.set_field(
        name.into(),
        Field {
            value: SecretString::new(value.into()),
            protected: name == "Password",
        },
    );
}

fn id(n: u8) -> Uuid {
    Uuid([n; 16])
}

fn entry(n: u8, title: &str, user: &str, pass: &str, url: &str) -> Entry {
    let mut e = Entry::new(id(n), time(T - 86_400 * 30));
    set(&mut e, "Title", title);
    set(&mut e, "UserName", user);
    set(&mut e, "Password", pass);
    set(&mut e, "URL", url);
    e
}

fn group(n: u8, name: &str) -> Group {
    Group::new(Uuid([0x80 | n; 16]), name.into(), time(T - 86_400 * 30))
}

fn flag(data: &mut larsal_model::CustomData, key: &str, value: &str) {
    data.items.push(item(key, value));
}

fn associate(v: &mut Vault, name: &str, key: &[u8; 32]) {
    let b = base64::encode(Form::Padded, key);
    flag(&mut v.meta.custom_data, &format!("{}{name}", prefix()), &b);
    flag(
        &mut v.meta.custom_data,
        &format!("_CREATED_{name}"),
        "2026-10-24T08:11:00Z",
    );
}

/// Demo vault V of INT-02's test cases.
fn vault_v() -> Vault {
    let mut root = group(0, "V");
    let mut web = group(1, "Web");
    let mut e1 = entry(
        1,
        "Example Mail",
        "alex",
        "demo-mail-pass",
        "https://mail.example.com/login",
    );
    set(&mut e1, "TimeOtp-Secret-Base32", "JBSWY3DPEHPK3PXP");
    web.entries.push(e1);
    web.entries.push(entry(
        2,
        "Example (work)",
        "work-bot",
        "demo-mail-pass-2",
        "https://example.com",
    ));
    let mut e3 = entry(3, "Hidden one", "", "x3", "https://example.com");
    flag(&mut e3.custom_data, "BrowserHideEntry", "true");
    web.entries.push(e3);
    let mut e4 = entry(4, "Expired one", "", "x4", "https://example.com");
    e4.times.expires = true;
    e4.times.expiry = time(T - 86_400);
    web.entries.push(e4);
    let mut e5 = entry(5, "Router", "admin", "x5", "http://192.168.1.1");
    flag(&mut e5.custom_data, "BrowserOnlyHttpAuth", "true");
    web.entries.push(e5);
    let mut e6 = entry(6, "Shop", "", "x6", "https://shop.example.org");
    set(&mut e6, "KPH: pin", "1234");
    flag(&mut e6.custom_data, "BrowserSkipAutoSubmit", "true");
    web.entries.push(e6);
    web.entries.push(entry(
        7,
        "Ref user",
        &format!("{{REF:U@I:{}}}", entry_id(id(1))),
        "demo-net-pass",
        "https://example.net",
    ));
    let mut hidden = group(2, "Hidden");
    flag(&mut hidden.custom_data, "BrowserHideEntry", "true");
    hidden
        .entries
        .push(entry(8, "E8", "", "x8", "https://example.com"));
    let mut laptop = group(3, "Laptop");
    flag(&mut laptop.custom_data, "BrowserRestrictKey", "laptop");
    laptop
        .entries
        .push(entry(9, "E9", "", "x9", "https://example.com"));
    let mut bin = group(4, "Recycle Bin");
    bin.entries
        .push(entry(10, "E10", "", "x10", "https://example.com"));
    let bin_id = bin.uuid;
    root.groups = vec![web, hidden, laptop, bin];
    let mut v = Vault::new(root, time(T - 86_400 * 30));
    v.meta.name = "Access demo".into();
    v.meta.recycle_bin = Some(bin_id);
    associate(&mut v, "demo", &K1);
    associate(&mut v, "laptop", &K2);
    v
}

/// Demo vault W: `demo` = K1; E11 `https://example.com`.
fn vault_w() -> Vault {
    let mut root = group(9, "W");
    root.entries
        .push(entry(11, "E11", "w", "x11", "https://example.com"));
    let mut v = Vault::new(root, time(T - 86_400 * 30));
    associate(&mut v, "demo", &K1);
    v
}

struct Slot {
    id: u64,
    name: String,
    shown: bool,
    unlocked: bool,
    vault: Vault,
    changes: Vec<Changed>,
}

/// Larsal's open vaults for the tests, with a fake clock.
struct Demo {
    slots: Mutex<Vec<Slot>>,
    options: Mutex<Options>,
    now: AtomicU64,
    notes: Mutex<Vec<String>>,
    /// `Vaults::with` visits so far, the visit at whose start W locks
    /// (0: never; E7-S2's C2-01) and the visit at whose start E11 leaves W,
    /// W staying unlocked (0: never; E7-S2's C2-02).
    visits: AtomicUsize,
    lock_w_at: AtomicUsize,
    drop_e11_at: AtomicUsize,
    /// The vaults `lock` locked (INT-01.35) and the icons asked for
    /// (INT-02.24), in order.
    locked: Mutex<Vec<u64>>,
    icons: Mutex<Vec<(u64, Uuid)>>,
    /// The threads that called `list`, in order.
    listers: Mutex<Vec<std::thread::ThreadId>>,
}

impl Vaults for Demo {
    fn list(&self) -> Vec<OpenVault> {
        self.listers
            .lock()
            .unwrap()
            .push(std::thread::current().id());
        self.slots
            .lock()
            .unwrap()
            .iter()
            .map(|s| OpenVault {
                id: s.id,
                name: s.name.clone(),
                shown: s.shown,
                unlocked: s.unlocked,
            })
            .collect()
    }
    fn with(&self, id: u64, f: &mut dyn FnMut(&mut Vault, &str) -> Changed) -> bool {
        let mut slots = self.slots.lock().unwrap();
        let visit = self.visits.fetch_add(1, Ordering::SeqCst) + 1;
        if visit == self.lock_w_at.load(Ordering::SeqCst) {
            slots[1].unlocked = false;
        }
        if visit == self.drop_e11_at.load(Ordering::SeqCst) {
            let mut stack = vec![&mut slots[1].vault.root];
            while let Some(g) = stack.pop() {
                g.entries.retain(|e| e.uuid != self::id(11));
                stack.extend(g.groups.iter_mut());
            }
        }
        let Some(s) = slots.iter_mut().find(|s| s.id == id && s.unlocked) else {
            return false;
        };
        let c = f(&mut s.vault, "/tmp/demo");
        s.changes.push(c);
        true
    }
    fn options(&self) -> Options {
        *self.options.lock().unwrap()
    }
    fn now(&self) -> Time {
        time(i64::try_from(self.now.load(Ordering::SeqCst)).unwrap())
    }
    fn computer(&self) -> String {
        "Test Mac".into()
    }
    fn notify(&self, text: &str) {
        self.notes.lock().unwrap().push(text.into());
    }
    fn lock(&self, id: u64) {
        let mut slots = self.slots.lock().unwrap();
        if let Some(s) = slots.iter_mut().find(|s| s.id == id) {
            s.unlocked = false;
        }
        self.locked.lock().unwrap().push(id);
    }
    fn fetch_icon(&self, id: u64, entry: Uuid) {
        self.icons.lock().unwrap().push((id, entry));
    }
}

/// The vault side with V shown and unlocked and W locked, a dialog line
/// on a fake clock, and how many times the dialog on screen changed.
struct Fixture {
    demo: Arc<Demo>,
    prompts: Arc<Prompts>,
    side: VaultSide,
    added: Arc<AtomicU64>,
    shows: Arc<AtomicUsize>,
}

impl Fixture {
    fn new() -> Self {
        let demo = Arc::new(Demo {
            slots: Mutex::new(vec![
                Slot {
                    id: 1,
                    name: "access-demo".into(),
                    shown: true,
                    unlocked: true,
                    vault: vault_v(),
                    changes: Vec::new(),
                },
                Slot {
                    id: 2,
                    name: "second-demo".into(),
                    shown: false,
                    unlocked: false,
                    vault: vault_w(),
                    changes: Vec::new(),
                },
            ]),
            options: Mutex::new(Options::default()),
            now: AtomicU64::new(u64::try_from(T).unwrap()),
            notes: Mutex::default(),
            visits: AtomicUsize::new(0),
            lock_w_at: AtomicUsize::new(0),
            drop_e11_at: AtomicUsize::new(0),
            locked: Mutex::default(),
            icons: Mutex::default(),
            listers: Mutex::default(),
        });
        let added = Arc::new(AtomicU64::new(0));
        let start = Instant::now();
        let clock_added = added.clone();
        let shows = Arc::new(AtomicUsize::new(0));
        let counted = shows.clone();
        let prompts = Arc::new(Prompts::new(
            Arc::new(move || start + Duration::from_secs(clock_added.load(Ordering::SeqCst))),
            Box::new(move || {
                counted.fetch_add(1, Ordering::SeqCst);
            }),
        ));
        let side = VaultSide::new(demo.clone(), prompts.clone());
        Self {
            demo,
            prompts,
            side,
            added,
            shows,
        }
    }

    fn options(&self, f: impl FnOnce(&mut Options)) {
        f(&mut self.demo.options.lock().unwrap());
    }

    fn unlock_w(&self) {
        self.demo.slots.lock().unwrap()[1].unlocked = true;
    }

    fn lock_v(&self) {
        self.demo.slots.lock().unwrap()[0].unlocked = false;
    }

    fn v<R>(&self, f: impl FnOnce(&mut Vault) -> R) -> R {
        f(&mut self.demo.slots.lock().unwrap()[0].vault)
    }

    fn changes(&self) -> Vec<Changed> {
        self.demo.slots.lock().unwrap()[0].changes.clone()
    }

    fn e<R>(&self, n: u8, f: impl FnOnce(&mut Entry) -> R) -> R {
        self.v(|v| {
            let mut stack = vec![&mut v.root];
            while let Some(g) = stack.pop() {
                if let Some(e) = g.entries.iter_mut().find(|e| e.uuid == id(n)) {
                    return f(e);
                }
                stack.extend(g.groups.iter_mut());
            }
            panic!("no entry {n}");
        })
    }

    fn vid(&self, slot: usize) -> String {
        vault_id(&self.demo.slots.lock().unwrap()[slot].vault)
    }

    /// A request of `kind` with `fields` from session `live`, proven with
    /// `key`.
    fn send(
        &self,
        live: &Live,
        key: Option<&[u8; 32]>,
        kind: &str,
        fields: &str,
    ) -> Result<Map, u8> {
        let text = format!(
            r#"{{"type":"{kind}","req":7{}{fields}}}"#,
            if fields.is_empty() { "" } else { "," }
        );
        // As the channel reads it: `password` into a wiping type (LD-308 (6)).
        let Ok((Value::Object(content), secrets)) =
            json::from_slice_secret(text.as_bytes(), &["password"])
        else {
            panic!("bad test request {text}");
        };
        let request = Request {
            kind,
            content: &content,
            secrets: &secrets,
            browser: "Firefox",
            identity: key,
            session: live,
            keys: (&APP, &CLIENT),
        };
        self.side.handle(&request)
    }

    fn k1(&self, kind: &str, fields: &str) -> Result<Map, u8> {
        self.send(&Live::default(), Some(&K1), kind, fields)
    }

    fn find(&self, url: &str) -> Result<Vec<Map>, u8> {
        self.k1(
            "logins.find",
            &format!(r#""url":"{url}","top_url":"{url}""#),
        )
        .map(|m| list(&m))
    }

    fn ids(&self, ns: &[u8]) -> String {
        let vid = self.vid(0);
        let ids: Vec<String> = ns
            .iter()
            .map(|n| format!(r#"{{"vault":"{vid}","id":"{}"}}"#, entry_id(id(*n))))
            .collect();
        format!(r#""ids":[{}]"#, ids.join(","))
    }

    fn get(&self, ns: &[u8], page: &str) -> Result<Vec<Map>, u8> {
        self.k1(
            "logins.get",
            &format!(r#"{},"url":"{page}","top_url":"{page}""#, self.ids(ns)),
        )
        .map(|m| list(&m))
    }

    /// Answers the next dialog with what `answer` makes of its question,
    /// on a thread of its own, the way the screen does.
    fn answer(
        &self,
        answer: impl FnOnce(&Question) -> Answer + Send + 'static,
    ) -> std::thread::JoinHandle<Question> {
        let prompts = self.prompts.clone();
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some((n, q)) = prompts.current() {
                    assert!(prompts.answer(n, answer(&q)));
                    return q;
                }
                assert!(Instant::now() < deadline, "no dialog came");
                std::thread::sleep(Duration::from_millis(2));
            }
        })
    }
}

fn list(m: &Map) -> Vec<Map> {
    m["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e.as_object().unwrap().clone())
        .collect()
}

fn titles(entries: &[Map]) -> Vec<String> {
    entries
        .iter()
        .map(|e| e["title"].as_str().unwrap().to_owned())
        .collect()
}

fn s<'a>(m: &'a Map, key: &str) -> &'a str {
    m[key].as_str().unwrap()
}

fn allow_all(q: &Question) -> Answer {
    let Question::Access(a) = q else {
        panic!("not a site access prompt")
    };
    Answer::Allow {
        checked: vec![true; a.rows.len()],
        remember: false,
    }
}

fn site_item(f: &Fixture, n: u8) -> Option<String> {
    f.e(n, |e| e.custom_data.get(&site_key()).map(str::to_owned))
}

/// After 10 s, moves the fake clock past every dialog time, so a dialog
/// that never closes fails its test instead of hanging it.
struct Watchdog {
    done: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<bool>,
}

impl Watchdog {
    fn new(f: &Fixture) -> Self {
        let done = Arc::new(AtomicBool::new(false));
        let (stop, added) = (done.clone(), f.added.clone());
        let thread = std::thread::spawn(move || {
            for _ in 0..1_000 {
                if stop.load(Ordering::SeqCst) {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            added.fetch_add(3_600, Ordering::SeqCst);
            true
        });
        Self { done, thread }
    }

    /// `true` when the clock had to move.
    fn fired(self) -> bool {
        self.done.store(true, Ordering::SeqCst);
        self.thread.join().unwrap()
    }
}

fn set_site(f: &Fixture, n: u8, text: &str) {
    f.e(n, |e| e.custom_data.items.push(item(&site_key(), text)));
}

// ---------------------------------------------------------------------------
// Associations (INT-02.1 to INT-02.8).

#[test]
fn t01_t07_int02_1_4_connect_dialog_names_the_vault_and_writes_the_association_on_connect() {
    let f = Fixture::new();
    let screen = f.answer(|_| Answer::Connect("Chrome on Test".into()));
    let reply = f.send(&Live::default(), Some(&K3), "connect", "").unwrap();
    let Question::Connect(q) = screen.join().unwrap() else {
        panic!("not the Connect dialog")
    };
    // T07: the default name and the vault's name; the four words (INT-02.5).
    // V-5: the whole text, with its warning sentence.
    assert_eq!(q.name, "Firefox on Test Mac");
    assert_eq!(
        q.text,
        "A Larsal extension asks to connect to “Access demo”. Name it so you know it later. Only allow it if you just installed the extension."
    );
    assert_eq!(
        q.words,
        format!(
            "Check that the extension shows: {}",
            pairing_words(&APP, &CLIENT, &K3)
        )
    );
    assert_eq!(s(&reply, "name"), "Chrome on Test");
    assert_eq!(s(&reply, "vault"), f.vid(0));
    f.v(|v| {
        let cd = &v.meta.custom_data;
        let key = base64::encode(Form::Padded, &K3);
        assert_eq!(
            cd.get(&format!("{}Chrome on Test", prefix())),
            Some(key.as_str())
        );
        assert_eq!(
            cd.get("_CREATED_Chrome on Test"),
            Some("2026-10-28T09:12:00Z")
        );
    });
    assert!(f.changes().contains(&Changed::Data));
}

#[test]
fn t05_int02_3_a_stored_key_is_answered_at_once_without_a_dialog() {
    let f = Fixture::new();
    let reply = f.k1("connect", "").unwrap();
    assert_eq!(
        (s(&reply, "name"), s(&reply, "vault")),
        ("demo", f.vid(0).as_str())
    );
    assert_eq!(f.shows.load(Ordering::SeqCst), 0);
}

#[test]
fn t04_int02_3_connect_on_a_locked_vault_gets_1_and_no_dialog() {
    let f = Fixture::new();
    f.lock_v();
    assert_eq!(f.send(&Live::default(), Some(&K3), "connect", ""), Err(1));
    // No proven key: error 8 (T06's proof fails in the channel first).
    assert_eq!(f.send(&Live::default(), None, "connect", ""), Err(8));
    assert_eq!(f.shows.load(Ordering::SeqCst), 0);
}

#[test]
fn t03_int02_2_the_default_name_skips_taken_and_invalid_names() {
    let f = Fixture::new();
    f.v(|v| associate(v, "Firefox on Test Mac", &K2));
    let screen = f.answer(|_| Answer::Deny { remember: false });
    let _ = f.send(&Live::default(), Some(&K3), "connect", r#""name":"demo""#);
    let Question::Connect(q) = screen.join().unwrap() else {
        panic!()
    };
    // `demo` is taken, so is "Firefox on Test Mac": the next free one.
    assert_eq!(q.name, "Firefox 2");
    assert!(larsal_browser::valid_name("   ").is_none());
    assert!(larsal_browser::valid_name(&"a".repeat(65)).is_none());
    assert!(larsal_browser::valid_name("a\u{7}").is_none());
    assert_eq!(
        larsal_browser::valid_name("  Firefox on Mac "),
        Some("Firefox on Mac")
    );
}

#[test]
fn int02_2_connect_never_overwrites_a_taken_name() {
    let f = Fixture::new();
    let screen = f.answer(|_| Answer::Connect("demo".into()));
    assert_eq!(f.send(&Live::default(), Some(&K3), "connect", ""), Err(6));
    screen.join().unwrap();
    f.v(|v| assert_eq!(names(v, &K1), ["demo"]));
    f.v(|v| assert!(names(v, &K3).is_empty()));
}

#[test]
fn t12_int02_6_deny_gives_6_and_writes_nothing() {
    let f = Fixture::new();
    let before = f.v(|v| v.meta.custom_data.items.len());
    let screen = f.answer(|_| Answer::Deny { remember: false });
    assert_eq!(f.send(&Live::default(), Some(&K3), "connect", ""), Err(6));
    screen.join().unwrap();
    assert_eq!(f.v(|v| v.meta.custom_data.items.len()), before);
    assert!(!f.changes().contains(&Changed::Data));
}

#[test]
fn t08_int02_4_connect_dialog_ends_as_deny_after_120_seconds() {
    let f = Fixture::new();
    let prompts = f.prompts.clone();
    let added = f.added.clone();
    let timer = std::thread::spawn(move || {
        while prompts.current().is_none() {
            std::thread::sleep(Duration::from_millis(2));
        }
        added.fetch_add(119, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(100));
        assert!(prompts.current().is_some(), "closed before 120 s");
        added.fetch_add(1, Ordering::SeqCst);
    });
    assert_eq!(f.send(&Live::default(), Some(&K3), "connect", ""), Err(6));
    timer.join().unwrap();
    assert!(f.prompts.current().is_none());
    assert!(!f.changes().contains(&Changed::Data));
}

#[test]
fn t09_sr16_a_lock_closes_the_connect_dialog_and_writes_nothing() {
    let f = Fixture::new();
    let demo = f.demo.clone();
    let prompts = f.prompts.clone();
    let locker = std::thread::spawn(move || {
        while prompts.current().is_none() {
            std::thread::sleep(Duration::from_millis(2));
        }
        demo.slots.lock().unwrap()[0].unlocked = false;
    });
    let watchdog = Watchdog::new(&f);
    assert_eq!(f.send(&Live::default(), Some(&K3), "connect", ""), Err(6));
    locker.join().unwrap();
    assert!(!watchdog.fired(), "the dialog stayed open after the lock");
    assert!(f.prompts.current().is_none());
    assert!(!f.changes().contains(&Changed::Data));
}

#[test]
fn t31_int01_45_a_session_that_ends_closes_its_dialog_and_stores_nothing() {
    let f = Fixture::new();
    let live = Arc::new(Live::default());
    let ender = live.clone();
    let prompts = f.prompts.clone();
    let end = std::thread::spawn(move || {
        while prompts.current().is_none() {
            std::thread::sleep(Duration::from_millis(2));
        }
        ender.end();
    });
    let watchdog = Watchdog::new(&f);
    // The reply is dropped by the channel (Work::finish) once the session
    // ended; the vault side writes nothing.
    assert!(f.send(&live, Some(&K3), "connect", "").is_err());
    end.join().unwrap();
    assert!(
        !watchdog.fired(),
        "the dialog stayed open after the session ended"
    );
    assert!(f.prompts.current().is_none());
    assert!(!f.changes().contains(&Changed::Data));
}

#[test]
fn t10_int02_5_pairing_words_of_the_int01_demo_keys() {
    let hex = |h: &str| -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    };
    let a = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let c = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let i = hex("8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f");
    // INT-01.50's current A, C and I: T10's digest and words as
    // proposed-cards.md gives them (the card's e5c612d6… and "suspense
    // bagginess crucial mongoose" are of earlier demo keys). Both computed
    // outside Larsal with the shipped word list.
    let d = larsal_crypto::hash::sha256(&[b"browser-bridge pairing v1", &a, &c, &i]);
    assert_eq!(
        d.expose()[..],
        hex("476bfcadf98c726d495cce25e223594fbe660319e0c7fee7b7523636a7411f7e")
    );
    assert_eq!(
        pairing_words(&a, &c, &i),
        "nutshell speech regretful pretense"
    );
    // The order is Larsal's key, then the client's (INT-02.5).
    assert_ne!(pairing_words(&c, &a, &i), pairing_words(&a, &c, &i));
}

#[test]
fn t13_t14_int02_7_check_lists_every_unlocked_vault_holding_the_key() {
    let f = Fixture::new();
    f.unlock_w();
    let reply = f.k1("check", "").unwrap();
    let vaults = reply["vaults"].as_array().unwrap();
    assert_eq!(vaults.len(), 2);
    for v in vaults {
        assert_eq!(v.as_object().unwrap()["connection"].as_str(), Some("demo"));
    }
    assert_eq!(f.send(&Live::default(), Some(&K3), "check", ""), Err(8));
}

#[test]
fn t86_int01_30_disconnect_removes_the_items_and_names_the_locked_vaults() {
    let f = Fixture::new();
    f.v(|v| {
        flag(
            &mut v.meta.custom_data,
            "_LAST_USED_demo",
            "2026-10-28T09:12:00Z",
        )
    });
    let reply = f.k1("disconnect", "").unwrap();
    assert_eq!(reply["unchanged"], Value::from(vec!["second-demo"]));
    f.v(|v| {
        let cd = &v.meta.custom_data;
        for k in [
            format!("{}demo", prefix()),
            "_CREATED_demo".into(),
            "_LAST_USED_demo".into(),
        ] {
            assert!(cd.get(&k).is_none(), "{k} stayed");
        }
        assert!(cd.get(&format!("{}laptop", prefix())).is_some());
    });
    // INT-02.8: the session's next request gets error 8.
    assert_eq!(f.find("https://example.com/"), Err(8));
}

#[test]
fn t15_int02_8_disconnect_in_vault_settings_removes_last_used_too() {
    let mut v = vault_v();
    flag(
        &mut v.meta.custom_data,
        "_LAST_USED_laptop",
        "2026-10-28T09:12:00Z",
    );
    assert_eq!(
        larsal_core::settings::remove_associations(&mut v, &["laptop"], time(T)),
        1
    );
    assert!(v.meta.custom_data.get("_LAST_USED_laptop").is_none());
    assert!(names(&v, &K2).is_empty());
}

// ---------------------------------------------------------------------------
// Which vaults and entries (INT-02.10 to INT-02.14).

#[test]
fn t18_t19_int02_10_one_vault_unless_search_all() {
    let f = Fixture::new();
    f.unlock_w();
    let only_v = f.find("https://example.com/").unwrap();
    assert_eq!(titles(&only_v), ["Example (work)"]);
    f.options(|o| o.search_all = true);
    let both = f.find("https://example.com/").unwrap();
    assert_eq!(titles(&both), ["Example (work)", "E11"]);
    assert_eq!(s(&both[1], "vault"), f.vid(1));
}

#[test]
fn int02_10_no_unlocked_vault_gives_1_and_an_unknown_key_gives_8() {
    let f = Fixture::new();
    assert_eq!(
        f.send(
            &Live::default(),
            Some(&K3),
            "logins.find",
            r#""url":"https://example.com/""#
        ),
        Err(8)
    );
    assert_eq!(
        f.send(
            &Live::default(),
            None,
            "logins.find",
            r#""url":"https://example.com/""#
        ),
        Err(8)
    );
    f.lock_v();
    assert_eq!(f.find("https://example.com/"), Err(1));
}

#[test]
fn t23_t24_int02_12_13_only_e2_reaches_example_com() {
    let f = Fixture::new();
    // E1 is below the page host, E3 hidden, E4 expired, E8 in a hidden
    // group, E9 restricted to `laptop`, E10 in the recycle bin.
    assert_eq!(
        titles(&f.find("https://example.com/login").unwrap()),
        ["Example (work)"]
    );
}

#[test]
fn t25_int02_13_a_restricted_group_reaches_its_browser() {
    let f = Fixture::new();
    let found = f
        .send(
            &Live::default(),
            Some(&K2),
            "logins.find",
            r#""url":"https://example.com/login","top_url":"https://example.com/login""#,
        )
        .unwrap();
    assert_eq!(titles(&list(&found)), ["Example (work)", "E9"]);
}

#[test]
fn t26_int02_13_expired_entries_with_s_brw_13() {
    let f = Fixture::new();
    f.options(|o| o.allow_expired = true);
    let found = f.find("https://example.com/login").unwrap();
    assert_eq!(titles(&found), ["Example (work)", "Expired one"]);
    assert_eq!(found[1]["expired"], Value::Bool(true));
    assert!(!found[0].contains_key("expired"));
}

#[test]
fn t27_t28_t29_int02_13_14_http_sign_in_options() {
    let f = Fixture::new();
    let page = r#""url":"http://192.168.1.1/","top_url":"http://192.168.1.1/""#;
    assert_eq!(f.k1("logins.find", page), Err(15));
    let found = f
        .k1("logins.find", &format!(r#"{page},"http_auth":true"#))
        .unwrap();
    let found = list(&found);
    assert_eq!(titles(&found), ["Router"]);
    assert_eq!(s(&found[0], "access"), "ask");
    // T29: the group decides when it has the key.
    f.v(|v| {
        flag(
            &mut v.root.groups[0].custom_data,
            "BrowserOnlyHttpAuth",
            "false",
        )
    });
    assert_eq!(
        titles(&list(&f.k1("logins.find", page).unwrap())),
        ["Router"]
    );
}

#[test]
fn t30_int02_14_skip_submit_from_the_group() {
    let f = Fixture::new();
    f.v(|v| {
        flag(
            &mut v.root.groups[0].custom_data,
            "BrowserSkipAutoSubmit",
            "true",
        )
    });
    let found = f.find("https://example.com/").unwrap();
    assert_eq!(found[0]["skip_submit"], Value::Bool(true));
}

#[test]
fn int02_12_the_template_group_is_never_offered() {
    let f = Fixture::new();
    f.v(|v| v.meta.entry_templates_group = Some(v.root.groups[0].uuid));
    assert_eq!(f.find("https://example.com/"), Err(15));
}

// ---------------------------------------------------------------------------
// INT-03 through logins.find (LD-322 (7), SI-03's bridge half).

fn matcher_vault(f: &Fixture, entries: Vec<(u8, &str, Vec<&str>)>) {
    f.v(|v| {
        let web = &mut v.root.groups[0];
        web.entries.clear();
        for (n, main, extra) in entries {
            let mut e = entry(n, &format!("R{n}"), "", "p", main);
            for (i, x) in extra.iter().enumerate() {
                set(
                    &mut e,
                    &if i == 0 {
                        "KP2A_URL".into()
                    } else {
                        format!("KP2A_URL_{i}")
                    },
                    x,
                );
            }
            web.entries.push(e);
        }
    });
}

#[test]
fn t71_int03_1_a_page_app_cannot_match_gets_14() {
    let f = Fixture::new();
    assert_eq!(f.find("chrome://settings"), Err(14));
    assert_eq!(f.k1("logins.find", ""), Err(14));
    assert_eq!(
        f.k1(
            "logins.find",
            r#""url":"https://example.com/","top_url":"chrome://newtab""#
        ),
        Err(14)
    );
}

#[test]
fn t72_t73_int03_14_15_ranks_and_best_only() {
    let f = Fixture::new();
    matcher_vault(
        &f,
        vec![
            (21, "https://example.com/login", vec![]),
            (22, "https://example.com", vec![]),
            (23, "https://example.com/other", vec![]),
            (24, "https://example.com/login?x=1", vec![]),
        ],
    );
    let page = "https://example.com/login?x=1";
    assert_eq!(titles(&f.find(page).unwrap()), ["R24", "R21", "R22", "R23"]);
    f.options(|o| o.best_only = true);
    assert_eq!(titles(&f.find(page).unwrap()), ["R24"]);
}

#[test]
fn t74_t75_int03_14_page_and_form_ranks() {
    let f = Fixture::new();
    matcher_vault(
        &f,
        vec![
            (26, "https://example.com", vec![]),
            (25, "https://mail.example.com", vec![]),
        ],
    );
    assert_eq!(
        titles(&f.find("https://mail.example.com/").unwrap()),
        ["R25", "R26"]
    );
    matcher_vault(
        &f,
        vec![
            (28, "https://example.com/other", vec![]),
            (27, "https://example.com/session", vec![]),
        ],
    );
    let found = f
        .k1(
            "logins.find",
            r#""url":"https://www.example.com/login","top_url":"https://www.example.com/login","form_url":"https://example.com/session""#,
        )
        .unwrap();
    assert_eq!(titles(&list(&found)), ["R27", "R28"]);
}

#[test]
fn t76_int03_16_equal_ranks_keep_tree_order() {
    let f = Fixture::new();
    f.v(|v| {
        v.root.groups[0].entries.clear();
        v.root.groups[1].custom_data.items.clear();
        v.root.groups[1].entries = vec![entry(31, "G1 entry", "", "p", "https://example.com")];
        v.root.groups[2].custom_data.items.clear();
        v.root.groups[2].entries = vec![entry(32, "G2 entry", "", "p", "https://example.com")];
    });
    assert_eq!(
        titles(&f.find("https://example.com/").unwrap()),
        ["G1 entry", "G2 entry"]
    );
}

#[test]
fn t86_at_f05_lookalike_pages_get_15() {
    let f = Fixture::new();
    matcher_vault(&f, vec![(33, "https://bank.example.com", vec![])]);
    for page in [
        "https://bank.example.com.evil.example/",
        "https://xn--bnk-6cd.example.com/",
        "https://evil-bank.example.com/",
        "http://bank.example.com/",
        "https://bank.example.com:8443/",
    ] {
        assert_eq!(f.find(page), Err(15), "{page}");
    }
    assert!(f.find("https://bank.example.com/").is_ok());
}

// ---------------------------------------------------------------------------
// Site access (INT-02.15 to INT-02.19).

#[test]
fn t34_t36_int02_16_allowed_hosts_compare_in_ascii_form() {
    let f = Fixture::new();
    set_site(&f, 2, r#"{"Allow":["Example.COM"],"Deny":[]}"#);
    let got = f.get(&[2], "https://example.com/").unwrap();
    assert_eq!(s(&got[0], "password"), "demo-mail-pass-2");
    assert_eq!(f.shows.load(Ordering::SeqCst), 0);
    // T36: a Unicode host in Allow fits its Punycode page.
    f.e(2, |e| set(e, "URL", "https://bücher.example"));
    f.e(2, |e| e.custom_data.items.clear());
    set_site(&f, 2, r#"{"Allow":["bücher.example"],"Deny":[]}"#);
    let got = f.get(&[2], "https://xn--bcher-kva.example/").unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(f.shows.load(Ordering::SeqCst), 0);
}

#[test]
fn t35_t37_int02_16_remember_replaces_a_broken_item_with_the_card_form() {
    let f = Fixture::new();
    set_site(&f, 2, "{not json");
    let modified = f.e(2, |e| e.times.last_modification);
    let screen = f.answer(|_| Answer::Allow {
        checked: vec![true],
        remember: true,
    });
    assert_eq!(f.get(&[2], "https://example.com/").unwrap().len(), 1);
    screen.join().unwrap();
    assert_eq!(
        site_item(&f, 2).as_deref(),
        Some(r#"{"Allow":["example.com"],"Deny":[],"Realm":""}"#)
    );
    assert_ne!(f.e(2, |e| e.times.last_modification), modified);
    assert!(f.e(2, |e| e.history.is_empty()));
    // Now allowed: no dialog next time.
    let shows = f.shows.load(Ordering::SeqCst);
    assert_eq!(f.get(&[2], "https://example.com/").unwrap().len(), 1);
    assert_eq!(f.shows.load(Ordering::SeqCst), shows);
}

#[test]
fn t38_int02_17_a_denied_page_host_hides_the_entry() {
    let f = Fixture::new();
    set_site(&f, 2, r#"{"Allow":[],"Deny":["example.com"]}"#);
    assert_eq!(f.find("https://example.com/"), Err(15));
}

#[test]
fn ld322_7_int02_17_a_denied_form_host_hides_the_entry() {
    let f = Fixture::new();
    set_site(
        &f,
        2,
        r#"{"Allow":["example.com"],"Deny":["login.example.com"]}"#,
    );
    let page = r#""url":"https://example.com/","top_url":"https://example.com/","form_url":"https://login.example.com/x""#;
    assert_eq!(f.k1("logins.find", page), Err(15));
    assert_eq!(
        f.k1("logins.get", &format!("{},{page}", f.ids(&[2]))),
        Err(15)
    );
    // Without the form URL the entry is allowed.
    assert_eq!(
        s(&f.find("https://example.com/").unwrap()[0], "access"),
        "allowed"
    );
}

#[test]
fn t39_int02_17_a_form_host_not_in_allow_asks() {
    let f = Fixture::new();
    set_site(&f, 2, r#"{"Allow":["example.com"],"Deny":[]}"#);
    let screen = f.answer(allow_all);
    let got = f
        .k1(
            "logins.get",
            &format!(r#"{},"url":"https://example.com/","top_url":"https://example.com/","form_url":"https://login.example.com/x""#, f.ids(&[2])),
        )
        .unwrap();
    assert_eq!(list(&got).len(), 1);
    let Question::Access(q) = screen.join().unwrap() else {
        panic!()
    };
    assert_eq!(q.remember.as_deref(), Some("Remember for example.com"));
}

#[test]
fn t40_t72_int02_17_31_never_ask_gives_at_once_and_notifies_once_in_10_minutes() {
    let f = Fixture::new();
    f.options(|o| o.never_ask = true);
    assert_eq!(f.get(&[2], "https://example.com/").unwrap().len(), 1);
    assert_eq!(f.shows.load(Ordering::SeqCst), 0);
    f.demo.now.fetch_add(60, Ordering::SeqCst);
    f.get(&[2], "https://example.com/").unwrap();
    f.demo.now.fetch_add(11 * 60, Ordering::SeqCst);
    f.get(&[2], "https://example.com/").unwrap();
    let notes = f.demo.notes.lock().unwrap().clone();
    assert_eq!(notes, ["Firefox filled a sign-in on example.com."; 2]);
    for n in &notes {
        assert!(!n.contains("Example (work)") && !n.contains("work-bot"));
    }
}

#[test]
fn t41_t42_int02_17_http_sign_in_asks_unless_s_brw_17() {
    let f = Fixture::new();
    set_site(&f, 5, r#"{"Allow":["192.168.1.1"],"Deny":[]}"#);
    let page = r#""url":"http://192.168.1.1/","top_url":"http://192.168.1.1/","http_auth":true"#;
    let screen = f.answer(allow_all);
    assert!(
        f.k1("logins.get", &format!("{},{page}", f.ids(&[5])))
            .is_ok()
    );
    let Question::Access(q) = screen.join().unwrap() else {
        panic!()
    };
    assert_eq!(q.remember, None, "no Remember for HTTP sign-in");
    f.options(|o| o.skip_http_ask = true);
    let shows = f.shows.load(Ordering::SeqCst);
    assert!(
        f.k1("logins.get", &format!("{},{page}", f.ids(&[5])))
            .is_ok()
    );
    assert_eq!(f.shows.load(Ordering::SeqCst), shows);
}

#[test]
fn t43_int02_18_remember_allows_the_checked_and_denies_the_unchecked() {
    let f = Fixture::new();
    f.v(|v| {
        let mut b = entry(12, "Example (copy)", "copy", "x12", "https://example.com");
        b.uuid = id(12);
        v.root.groups[0].entries.push(b);
    });
    let screen = f.answer(|q| {
        let Question::Access(a) = q else { panic!() };
        assert_eq!(a.rows.len(), 2);
        Answer::Allow {
            checked: vec![true, false],
            remember: true,
        }
    });
    let got = f.get(&[2, 12], "https://example.com/").unwrap();
    screen.join().unwrap();
    assert_eq!(titles(&got), ["Example (work)"]);
    assert!(
        site_item(&f, 2)
            .unwrap()
            .starts_with(r#"{"Allow":["example.com"]"#)
    );
    assert!(
        site_item(&f, 12)
            .unwrap()
            .contains(r#""Deny":["example.com"]"#)
    );
}

#[test]
fn t44_int02_18_deny_with_remember_denies_every_row() {
    let f = Fixture::new();
    let screen = f.answer(|_| Answer::Deny { remember: true });
    assert_eq!(f.get(&[2], "https://example.com/"), Err(6));
    screen.join().unwrap();
    assert!(
        site_item(&f, 2)
            .unwrap()
            .contains(r#""Deny":["example.com"]"#)
    );
    assert_eq!(f.find("https://example.com/"), Err(15));
}

#[test]
fn t45_int02_18_rows_show_resolved_titles_and_user_names() {
    let f = Fixture::new();
    let screen = f.answer(|_| Answer::Deny { remember: false });
    let _ = f.get(&[7], "https://example.net/");
    let Question::Access(q) = screen.join().unwrap() else {
        panic!()
    };
    assert_eq!(
        (q.rows[0].title.as_str(), q.rows[0].username.as_str()),
        ("Ref user", "alex")
    );
    assert_eq!(q.title, "Firefox asks for a sign-in on example.net");
}

#[test]
fn t33_int02_15_a_prompt_ends_as_deny_after_60_seconds_and_remembers_nothing() {
    let f = Fixture::new();
    let prompts = f.prompts.clone();
    let added = f.added.clone();
    let timer = std::thread::spawn(move || {
        while prompts.current().is_none() {
            std::thread::sleep(Duration::from_millis(2));
        }
        added.fetch_add(60, Ordering::SeqCst);
    });
    assert_eq!(f.get(&[2], "https://example.com/"), Err(6));
    timer.join().unwrap();
    assert_eq!(site_item(&f, 2), None);
}

#[test]
fn sr16_a_lock_closes_the_site_access_prompt_and_gives_nothing() {
    let f = Fixture::new();
    let demo = f.demo.clone();
    let prompts = f.prompts.clone();
    let locker = std::thread::spawn(move || {
        while prompts.current().is_none() {
            std::thread::sleep(Duration::from_millis(2));
        }
        demo.slots.lock().unwrap()[0].unlocked = false;
    });
    let watchdog = Watchdog::new(&f);
    assert_eq!(f.get(&[2], "https://example.com/"), Err(6));
    locker.join().unwrap();
    assert!(!watchdog.fired(), "the dialog stayed open after the lock");
    assert!(f.prompts.current().is_none());
}

#[test]
fn t31_int02_15_two_sessions_get_one_prompt_after_the_other() {
    let f = Arc::new(Fixture::new());
    let second = {
        let f = f.clone();
        std::thread::spawn(move || {
            while f.prompts.current().is_none() {
                std::thread::sleep(Duration::from_millis(2));
            }
            f.get(&[2], "https://example.com/")
        })
    };
    let screen = {
        let prompts = f.prompts.clone();
        std::thread::spawn(move || {
            let mut answered = 0;
            let mut last = None;
            while answered < 2 {
                if let Some((n, q)) = prompts.current()
                    && last != Some(n)
                {
                    // Only one dialog is ever on screen; each one is new.
                    last = Some(n);
                    std::thread::sleep(Duration::from_millis(30));
                    assert!(prompts.answer(n, allow_all(&q)));
                    answered += 1;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        })
    };
    assert_eq!(f.get(&[2], "https://example.com/").unwrap().len(), 1);
    assert_eq!(second.join().unwrap().unwrap().len(), 1);
    screen.join().unwrap();
    // Shown twice and closed twice.
    assert_eq!(f.shows.load(Ordering::SeqCst), 4);
}

#[test]
fn t32_int02_15_the_17th_waiting_request_gets_42() {
    let f = Arc::new(Fixture::new());
    let sessions: Vec<Arc<Live>> = (0..=MAX_QUEUE).map(|_| Arc::new(Live::default())).collect();
    let mut waiting = Vec::new();
    for live in sessions.iter().take(MAX_QUEUE + 1) {
        let (f, live) = (f.clone(), live.clone());
        waiting.push(std::thread::spawn(move || {
            let ids = f.ids(&[2]);
            f.send(
                &live,
                Some(&K1),
                "logins.get",
                &format!(r#"{ids},"url":"https://example.com/","top_url":"https://example.com/""#),
            )
        }));
        std::thread::sleep(Duration::from_millis(5));
    }
    // One shows and 16 wait; the 18th gets 42 at once (a late one that
    // waits instead ends after 2 s with 6).
    let late_live = Arc::new(Live::default());
    let ender = late_live.clone();
    let watchdog = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(2));
        ender.end();
    });
    let late = f.send(
        &late_live,
        Some(&K1),
        "logins.get",
        &format!(
            r#"{},"url":"https://example.com/","top_url":"https://example.com/""#,
            f.ids(&[2])
        ),
    );
    assert_eq!(late, Err(42));
    watchdog.join().unwrap();
    for live in &sessions {
        live.end();
    }
    for w in waiting {
        assert!(w.join().unwrap().is_err());
    }
}

#[test]
fn t59_int01_44_a_session_has_at_most_4_requests_waiting() {
    let f = Fixture::new();
    let live = Live::default();
    let held: Vec<_> = (0..4).map(|_| live.wait().unwrap()).collect();
    assert_eq!(
        f.send(
            &live,
            Some(&K1),
            "logins.get",
            &format!(
                r#"{},"url":"https://example.com/","top_url":"https://example.com/""#,
                f.ids(&[2])
            )
        ),
        Err(42)
    );
    drop(held);
    let again: Vec<_> = (0..4).map(|_| live.wait()).collect();
    assert!(again.iter().all(Option::is_some));
}

#[test]
fn t46_at_f06_int02_19_a_frame_of_another_site_always_asks_without_remember() {
    let f = Fixture::new();
    set_site(&f, 2, r#"{"Allow":["example.com"],"Deny":[]}"#);
    f.options(|o| o.never_ask = true);
    let screen = f.answer(|_| Answer::Allow {
        checked: vec![true],
        remember: true,
    });
    let got = f.k1(
        "logins.get",
        &format!(
            r#"{},"url":"https://example.com/login","top_url":"https://other.example.org/""#,
            f.ids(&[2])
        ),
    );
    assert!(got.is_ok());
    let Question::Access(q) = screen.join().unwrap() else {
        panic!()
    };
    assert_eq!(q.remember, None);
    assert_eq!(
        q.line.as_deref(),
        Some("This sign-in form is inside a frame from example.com on other.example.org.")
    );
    // Remember is ignored: the item is unchanged.
    assert_eq!(
        site_item(&f, 2).as_deref(),
        Some(r#"{"Allow":["example.com"],"Deny":[]}"#)
    );
    // logins.find marks it ask too.
    let found = f
        .k1(
            "logins.find",
            r#""url":"https://example.com/login","top_url":"https://other.example.org/""#,
        )
        .unwrap();
    assert_eq!(s(&list(&found)[0], "access"), "ask");
}

#[test]
fn t47_int02_19_a_form_to_another_site_asks_and_remembers_nothing() {
    let f = Fixture::new();
    f.options(|o| o.never_ask = true);
    let screen = f.answer(|_| Answer::Allow {
        checked: vec![true],
        remember: true,
    });
    let got = f.k1(
        "logins.get",
        &format!(r#"{},"url":"https://example.com/","top_url":"https://example.com/","form_url":"https://collector.example.org/post""#, f.ids(&[2])),
    );
    assert!(got.is_ok());
    let Question::Access(q) = screen.join().unwrap() else {
        panic!()
    };
    assert_eq!(
        q.line.as_deref(),
        Some("This form sends what you type to collector.example.org.")
    );
    assert_eq!(site_item(&f, 2), None);
}

#[test]
fn t75_int02_19_hosts_without_a_registrable_domain_compare_whole() {
    let f = Fixture::new();
    set_site(&f, 5, r#"{"Allow":["192.168.1.1"],"Deny":[]}"#);
    f.options(|o| o.skip_http_ask = true);
    let screen = f.answer(allow_all);
    let got = f.k1(
        "logins.get",
        &format!(
            r#"{},"url":"http://192.168.1.1/","top_url":"http://192.168.1.2/","http_auth":true"#,
            f.ids(&[5])
        ),
    );
    assert!(got.is_ok());
    let Question::Access(q) = screen.join().unwrap() else {
        panic!()
    };
    assert!(
        q.line
            .unwrap()
            .starts_with("This sign-in form is inside a frame")
    );
    assert_eq!(q.remember, None);
}

// ---------------------------------------------------------------------------
// Summaries and full entries (INT-02.20 to INT-02.23).

#[test]
fn t48_int02_20_summaries_carry_no_secret() {
    let f = Fixture::new();
    let reply = f
        .k1(
            "logins.find",
            r#""url":"https://shop.example.org/","top_url":"https://shop.example.org/""#,
        )
        .unwrap();
    let e6 = &list(&reply)[0];
    assert_eq!(s(e6, "title"), "Shop");
    assert_eq!(s(e6, "username"), "");
    assert_eq!(e6["code"], Value::Bool(false));
    assert_eq!(e6["skip_submit"], Value::Bool(true));
    assert_eq!(s(e6, "access"), "ask");
    assert_eq!(s(e6, "group"), "Web");
    // R04-1 (E7-S5): the group's id, 32 lowercase hex digits.
    assert_eq!(s(e6, "group_id"), entry_id(Uuid([0x81; 16])));
    assert_eq!(read_entry_id(s(e6, "id")), Some(id(6)));
    let text = json::to_string(&Value::Object(reply));
    assert!(!text.contains("password") && !text.contains("x6") && !text.contains("1234"));
}

/// INT-02 T76 (review R3-10, E7-S5): with `rp_id`, `passkey` is true only
/// for an entry whose passkey has that RP ID exactly; an RP ID the page may
/// not use makes it false everywhere; without `rp_id`, any passkey counts.
#[test]
fn t76_int02_20_passkey_flag_follows_rp_id() {
    let f = Fixture::new();
    f.e(2, |e| set(e, "KPEX_PASSKEY_RELYING_PARTY", "example.com"));
    f.e(1, |e| {
        set(e, "KPEX_PASSKEY_RELYING_PARTY", "login.example.com")
    });
    let flags = |rp: Option<&str>| {
        let rp = rp.map_or_else(String::new, |rp| format!(r#","rp_id":"{rp}""#));
        let reply = f
            .k1(
                "logins.find",
                &format!(
                    r#""url":"https://mail.example.com/login","top_url":"https://mail.example.com/login"{rp}"#
                ),
            )
            .unwrap();
        let mut out: Vec<(String, bool)> = list(&reply)
            .iter()
            .map(|e| (s(e, "title").to_owned(), e["passkey"] == Value::Bool(true)))
            .collect();
        out.sort();
        out
    };
    let with = flags(Some("example.com"));
    assert!(with.contains(&("Example (work)".into(), true)), "{with:?}");
    assert!(with.contains(&("Example Mail".into(), false)), "{with:?}");
    let without = flags(None);
    assert!(
        without.contains(&("Example (work)".into(), true)),
        "{without:?}"
    );
    assert!(
        without.contains(&("Example Mail".into(), true)),
        "{without:?}"
    );
    for bad in ["evil.example", "com", "login.example.com"] {
        let all = flags(Some(bad));
        assert!(all.iter().all(|(_, p)| !p), "{bad}: {all:?}");
    }
}

#[test]
fn r02_2_a_user_name_that_reads_a_password_is_sent_empty_with_hidden_value() {
    let f = Fixture::new();
    f.e(7, |e| {
        set(e, "UserName", &format!("{{REF:P@I:{}}}", entry_id(id(1))))
    });
    let found = f.find("https://example.net/").unwrap();
    assert_eq!(s(&found[0], "username"), "");
    assert_eq!(found[0]["hidden_value"], Value::Bool(true));
    f.e(7, |e| set(e, "UserName", "{PASSWORD}"));
    let found = f.find("https://example.net/").unwrap();
    assert_eq!(found[0]["hidden_value"], Value::Bool(true));
    let text = json::to_string(&Value::Array(
        found.into_iter().map(Value::Object).collect(),
    ));
    assert!(!text.contains("demo-mail-pass") && !text.contains("demo-net-pass"));
    // A title holding {TOTP} never sends the code.
    f.e(7, |e| {
        set(e, "Title", "{TOTP}");
        set(e, "TimeOtp-Secret-Base32", "JBSWY3DPEHPK3PXP");
    });
    let found = f.find("https://example.net/").unwrap();
    assert_eq!(s(&found[0], "title"), "");
}

#[test]
fn t49_int02_20_best_only_keeps_the_best_group() {
    let f = Fixture::new();
    f.v(|v| {
        v.root.groups[0]
            .entries
            .push(entry(13, "E12", "", "p", "https://example.com/login"))
    });
    f.options(|o| o.best_only = true);
    assert_eq!(
        titles(&f.find("https://example.com/login").unwrap()),
        ["E12"]
    );
}

#[test]
fn int02_20_at_most_200_summaries() {
    let f = Fixture::new();
    f.v(|v| {
        for n in 0..250u32 {
            let mut e = entry(0, "many", "", "p", "https://example.com");
            e.uuid = Uuid(
                [n.to_be_bytes(), [0x77; 4], [0x77; 4], [1; 4]]
                    .concat()
                    .try_into()
                    .unwrap(),
            );
            v.root.groups[0].entries.push(e);
        }
    });
    assert_eq!(f.find("https://example.com/").unwrap().len(), 200);
}

#[test]
fn t50_int02_21_extra_fields_with_s_brw_18() {
    let f = Fixture::new();
    set_site(&f, 6, r#"{"Allow":["shop.example.org"],"Deny":[]}"#);
    let got = f.get(&[6], "https://shop.example.org/").unwrap();
    assert_eq!(
        json::to_string(&got[0]["fields"]),
        r#"[{"name":"pin","value":"1234"}]"#
    );
    assert_eq!(got[0]["skip_submit"], Value::Bool(true));
    f.options(|o| o.extra_fields = false);
    assert!(!f.get(&[6], "https://shop.example.org/").unwrap()[0].contains_key("fields"));
}

#[test]
fn t16_t51_int02_9_21_get_gives_password_and_code_and_records_last_use() {
    let f = Fixture::new();
    set_site(&f, 1, r#"{"Allow":["mail.example.com"],"Deny":[]}"#);
    let modified = f.e(1, |e| e.times.last_modification);
    let got = f.get(&[1], "https://mail.example.com/login").unwrap();
    assert_eq!(s(&got[0], "password"), "demo-mail-pass");
    let expected = f.e(1, |e| larsal_core::totp::code_for(e, time(T)).unwrap());
    assert_eq!(s(&got[0], "code"), expected.expose());
    // INT-02.9: a view-state change only.
    assert_eq!(
        f.v(|v| v.meta.custom_data.get("_LAST_USED_demo").map(str::to_owned))
            .as_deref(),
        Some("2026-10-28T09:12:00Z")
    );
    assert_eq!(
        f.e(1, |e| last_use(e, &["demo".into()])).as_deref(),
        Some("2026-10-28T09:12:00Z")
    );
    assert_eq!(f.e(1, |e| e.times.last_modification), modified);
    assert!(f.e(1, |e| e.history.is_empty()));
    assert_eq!(f.changes().last(), Some(&Changed::View));
    assert!(!f.changes().contains(&Changed::Data));
}

#[test]
fn t52_int02_21_a_hidden_entry_is_never_given() {
    let f = Fixture::new();
    f.options(|o| o.never_ask = true);
    assert_eq!(f.get(&[8], "https://example.com/"), Err(15));
    assert_eq!(f.get(&[10], "https://example.com/"), Err(15));
}

#[test]
fn int02_21_ids_must_be_1_to_20_well_formed_pairs() {
    let f = Fixture::new();
    let page = r#""url":"https://example.com/","top_url":"https://example.com/""#;
    assert_eq!(f.k1("logins.get", page), Err(18));
    assert_eq!(f.k1("logins.get", &format!(r#""ids":[],{page}"#)), Err(18));
    assert_eq!(
        f.k1(
            "logins.get",
            &format!(r#""ids":[{{"vault":"x","id":"ZZ"}}],{page}"#)
        ),
        Err(18)
    );
    assert_eq!(
        f.k1("logins.get", &format!(r#"{},{page}"#, f.ids(&[2; 21]))),
        Err(43)
    );
    // An unknown vault or entry is left out: nothing fit, error 15.
    let unknown = format!(
        r#""ids":[{{"vault":"x","id":"{}"}}],{page}"#,
        entry_id(id(2))
    );
    assert_eq!(f.k1("logins.get", &unknown), Err(15));
}

#[test]
fn t17_int02_9_recent_gives_the_newest_uses_first() {
    let f = Fixture::new();
    f.options(|o| o.never_ask = true);
    f.get(&[1], "https://mail.example.com/login").unwrap();
    f.demo.now.fetch_add(1, Ordering::SeqCst);
    f.get(&[6], "https://shop.example.org/").unwrap();
    let recent = list(&f.k1("logins.recent", "").unwrap());
    assert_eq!(titles(&recent), ["Shop", "Example Mail"]);
    assert!(!json::to_string(&Value::Object(recent[0].clone())).contains("password"));
}

#[test]
fn t53_r02_1_int02_22_search_is_one_plain_term_over_title_user_and_host() {
    let f = Fixture::new();
    let found = list(
        &f.k1(
            "logins.search",
            r#""text":"SHOP","url":"https://example.com/""#,
        )
        .unwrap(),
    );
    assert_eq!(titles(&found), ["Shop"]);
    assert_eq!(s(&found[0], "access"), "ask");
    // Host part, user name part.
    assert_eq!(
        titles(&list(
            &f.k1("logins.search", r#""text":"mail.example""#).unwrap()
        )),
        ["Example Mail"]
    );
    assert_eq!(
        titles(&list(
            &f.k1("logins.search", r#""text":"work-bot""#).unwrap()
        )),
        ["Example (work)"]
    );
    // R02-1: no query syntax, no passwords, no custom fields.
    for probe in [
        "pw:demo-mail-pass",
        "*pw:^demo",
        "attribute:1234",
        "demo-mail-pass",
        "1234",
    ] {
        let reply = f
            .k1("logins.search", &format!(r#""text":"{probe}""#))
            .unwrap();
        assert!(list(&reply).is_empty(), "{probe}");
    }
    // A password stored without protection is still never searched.
    f.e(2, |e| {
        e.set_field(
            "Password".into(),
            Field {
                value: SecretString::new("plain-demo-secret".into()),
                protected: false,
            },
        );
    });
    assert!(list(&f.k1("logins.search", r#""text":"plain-demo""#).unwrap()).is_empty());
    // Hidden, restricted, recycle bin and expired entries never show.
    let all = titles(&list(&f.k1("logins.search", r#""text":"e""#).unwrap()));
    for gone in ["Hidden one", "E8", "E9", "E10", "Expired one"] {
        assert!(!all.iter().any(|t| t == gone), "{gone}");
    }
}

#[test]
fn t54_int02_22_an_outside_fill_always_asks_and_remember_makes_it_fit() {
    let f = Fixture::new();
    f.options(|o| o.never_ask = true);
    let screen = f.answer(|_| Answer::Allow {
        checked: vec![true],
        remember: true,
    });
    assert_eq!(f.get(&[6], "https://example.com/").unwrap().len(), 1);
    screen.join().unwrap();
    assert!(
        site_item(&f, 6)
            .unwrap()
            .starts_with(r#"{"Allow":["example.com"]"#)
    );
    assert!(titles(&f.find("https://example.com/").unwrap()).contains(&"Shop".to_owned()));
}

#[test]
fn t55_t56_int02_23_code_get_asks_and_gives_the_code_only_where_the_entry_fits() {
    let f = Fixture::new();
    let vid = f.vid(0);
    let ask = |page: &str| {
        f.k1(
            "code.get",
            &format!(
                r#""vault":"{vid}","id":"{}","url":"{page}","top_url":"{page}""#,
                entry_id(id(1))
            ),
        )
    };
    // T56: E1 does not fit: 18, no prompt.
    let watchdog = Watchdog::new(&f);
    assert_eq!(ask("https://example.org/"), Err(18));
    assert!(!watchdog.fired());
    assert_eq!(f.shows.load(Ordering::SeqCst), 0);
    let screen = f.answer(allow_all);
    let reply = ask("https://mail.example.com/").unwrap();
    screen.join().unwrap();
    let expected = f.e(1, |e| larsal_core::totp::code_for(e, time(T)).unwrap());
    assert_eq!(s(&reply, "code"), expected.expose());
    assert_eq!(reply["period"].as_u64(), Some(30));
    assert!((1..=30).contains(&reply["remaining"].as_u64().unwrap()));
    // No valid settings: 15, before any prompt.
    f.e(1, |e| {
        e.remove_field("TimeOtp-Secret-Base32");
    });
    let shows = f.shows.load(Ordering::SeqCst);
    assert_eq!(ask("https://mail.example.com/"), Err(15));
    assert_eq!(f.shows.load(Ordering::SeqCst), shows);
    assert_eq!(
        f.k1("code.get", r#""url":"https://mail.example.com/""#),
        Err(18)
    );
}

#[test]
fn status_names_vaults_and_gives_ids_only_to_a_holder() {
    let f = Fixture::new();
    let reply = f.k1("status", "").unwrap();
    let v = reply["vaults"].as_array().unwrap();
    let v0 = v[0].as_object().unwrap();
    assert_eq!(
        (s(v0, "name"), s(v0, "state"), s(v0, "connection")),
        ("access-demo", "unlocked", "demo")
    );
    assert_eq!(s(v0, "id"), f.vid(0));
    assert_eq!(s(v[1].as_object().unwrap(), "state"), "locked");
    let stranger = f.send(&Live::default(), Some(&K3), "status", "").unwrap();
    assert!(
        !stranger["vaults"].as_array().unwrap()[0]
            .as_object()
            .unwrap()
            .contains_key("id")
    );
}

#[test]
fn later_requests_check_the_association_then_answer_12() {
    let f = Fixture::new();
    assert_eq!(f.k1("password.generate", ""), Err(12));
    assert_eq!(
        f.send(&Live::default(), Some(&K3), "password.generate", ""),
        Err(8)
    );
}

#[test]
fn site_access_state_of_int02_17() {
    let lists = |allow: &[&str], deny: &[&str]| {
        let mut e = Entry::new(id(1), time(T));
        let text = format!(
            r#"{{"Allow":{},"Deny":{}}}"#,
            json::to_string(&Value::from(allow.to_vec())),
            json::to_string(&Value::from(deny.to_vec()))
        );
        e.custom_data.items.push(item(&site_key(), &text));
        larsal_browser::Lists::of(&e)
    };
    // A host in both lists counts as denied (INT-02.16).
    assert_eq!(
        State::of(&lists(&["a.example"], &["a.example"]), "a.example", None),
        State::Denied
    );
    assert_eq!(
        State::of(&lists(&["a.example"], &[]), "a.example", None),
        State::Allowed
    );
    assert_eq!(
        State::of(&lists(&["a.example"], &[]), "a.example", Some("b.example")),
        State::Ask
    );
    assert_eq!(
        State::of(
            &lists(&["a.example"], &["b.example"]),
            "a.example",
            Some("b.example")
        ),
        State::Denied
    );
}

// ---------------------------------------------------------------------------
// E7-S2 round 2: Checker 1's findings F-272 to F-281.

/// A password field stored without protection, as a file made elsewhere
/// may hold it.
fn plain_password(e: &mut Entry, value: &str) {
    e.set_field(
        "Password".into(),
        Field {
            value: SecretString::new(value.into()),
            protected: false,
        },
    );
}

#[test]
fn f272_r02_2_a_password_stored_plain_with_protect_password_off_never_reaches_a_summary() {
    let f = Fixture::new();
    f.v(|v| v.meta.memory_protection.password = false);
    f.e(1, |e| plain_password(e, "demo-secret-pass-1"));
    for user in [
        "{PASSWORD}".to_owned(),
        "{S:Password}".to_owned(),
        format!("{{REF:P@I:{}}}", entry_id(id(1))),
    ] {
        f.e(7, |e| {
            plain_password(e, "demo-secret-pass");
            set(e, "UserName", &user);
        });
        let found = f.find("https://example.net/").unwrap();
        assert_eq!(s(&found[0], "username"), "", "{user}");
        assert_eq!(found[0]["hidden_value"], Value::Bool(true), "{user}");
        let text = json::to_string(&Value::Array(
            found.into_iter().map(Value::Object).collect(),
        ));
        assert!(!text.contains("demo-secret-pass"), "{user}: {text}");
    }
}

/// `{"0":"","1":"",…}` of about 1,000,000 bytes, as a shared or merged vault
/// may bring it, with `n00` to `n19` used at 00:00:00 to 00:00:19.
fn hostile_last_use() -> String {
    let mut text = String::from("{");
    for n in 0..20 {
        text.push_str(&format!(r#""n{n:02}":"2026-01-01T00:00:{n:02}Z","#));
    }
    let mut n = 0u32;
    while text.len() < 1_000_000 {
        text.push_str(&format!(r#""{n}":"","#));
        n += 1;
    }
    text.pop();
    text.push('}');
    assert!(text.len() < 1_048_576);
    text
}

#[test]
fn f273_int02_9_a_hostile_last_use_item_is_cut_in_one_sort() {
    let mut v = vault_v();
    let e1 = v.root.groups[0]
        .entries
        .iter_mut()
        .find(|e| e.uuid == id(1))
        .unwrap();
    e1.custom_data
        .items
        .push(item("BrowserLastUse", &hostile_last_use()));
    let start = Instant::now();
    record_use(&mut v, id(1), &["demo".into()], time(T));
    let took = start.elapsed();
    assert!(took < Duration::from_secs(1), "took {took:?}");
    let e1 = v.root.groups[0]
        .entries
        .iter()
        .find(|e| e.uuid == id(1))
        .unwrap();
    let Ok(Value::Object(kept)) = json::from_str(e1.custom_data.get("BrowserLastUse").unwrap())
    else {
        panic!()
    };
    let mut want: Vec<String> = (5..20).map(|n| format!("n{n:02}")).collect();
    want.push("demo".into());
    want.sort();
    assert_eq!(kept.keys().cloned().collect::<Vec<_>>(), want);
}

#[test]
fn f279_4_int02_9_a_17th_name_drops_the_oldest() {
    let mut v = vault_v();
    for n in 0..MAX_USES {
        let at = i64::try_from(n).unwrap();
        record_use(&mut v, id(1), &[format!("b{n:02}")], time(T + at));
    }
    let names = |v: &Vault| {
        let e1 = &v.root.groups[0].entries[0];
        let Ok(Value::Object(m)) = json::from_str(e1.custom_data.get("BrowserLastUse").unwrap())
        else {
            panic!()
        };
        m.keys().cloned().collect::<Vec<_>>()
    };
    assert_eq!(names(&v).len(), 16);
    record_use(&mut v, id(1), &["a17".into()], time(T + 100));
    let after = names(&v);
    assert_eq!(after.len(), 16);
    assert!(after.contains(&"a17".to_owned()) && !after.contains(&"b00".to_owned()));
    assert!(after.contains(&"b01".to_owned()));
}

/// E12: a copy of E2 whose Allow holds `example.com`.
fn allowed_copy(f: &Fixture) {
    f.v(|v| {
        v.root.groups[0].entries.push(entry(
            12,
            "Example (copy)",
            "copy",
            "x12",
            "https://example.com",
        ));
    });
    set_site(f, 12, r#"{"Allow":["example.com"],"Deny":[]}"#);
}

#[test]
fn f274_1_f275_int02_18_21_an_ask_entry_beside_an_allowed_one_asks_in_order() {
    let f = Fixture::new();
    allowed_copy(&f);
    let screen = f.answer(|q| {
        let Question::Access(a) = q else { panic!() };
        // Only the entry in state ask is a row; the allowed one is given
        // without it (INT-02.18).
        assert_eq!(a.rows.len(), 1);
        assert_eq!(a.rows[0].title, "Example (work)");
        allow_all(q)
    });
    let got = f.get(&[2, 12], "https://example.com/").unwrap();
    screen.join().unwrap();
    // INT-02.21: in the order asked.
    assert_eq!(titles(&got), ["Example (work)", "Example (copy)"]);
    let got = {
        let screen = f.answer(allow_all);
        let got = f.get(&[12, 2], "https://example.com/").unwrap();
        screen.join().unwrap();
        got
    };
    assert_eq!(titles(&got), ["Example (copy)", "Example (work)"]);
}

#[test]
fn f274_2_int02_17_never_ask_still_asks_for_http_sign_in() {
    let f = Fixture::new();
    f.options(|o| o.never_ask = true);
    let screen = f.answer(allow_all);
    let got = f.k1(
        "logins.get",
        &format!(
            r#"{},"url":"http://192.168.1.1/","top_url":"http://192.168.1.1/","http_auth":true"#,
            f.ids(&[5])
        ),
    );
    assert!(got.is_ok());
    let Question::Access(q) = screen.join().unwrap() else {
        panic!()
    };
    assert_eq!(q.rows.len(), 1);
    assert_eq!(q.remember, None);
}

#[test]
fn f274_3_int02_21_22_an_expired_entry_is_never_an_outside_fill() {
    let f = Fixture::new();
    let watchdog = Watchdog::new(&f);
    assert_eq!(f.get(&[4], "https://shop.example.org/"), Err(15));
    assert!(!watchdog.fired(), "a prompt showed for the expired entry");
    assert_eq!(f.shows.load(Ordering::SeqCst), 0);
}

#[test]
fn f276_int01_30_a_page_request_without_top_url_gets_14() {
    let f = Fixture::new();
    set_site(&f, 1, r#"{"Allow":["mail.example.com"],"Deny":[]}"#);
    let page = r#""url":"https://mail.example.com/login""#;
    assert_eq!(f.k1("logins.find", page), Err(14));
    assert_eq!(
        f.k1("logins.get", &format!("{},{page}", f.ids(&[1]))),
        Err(14)
    );
    let vid = f.vid(0);
    assert_eq!(
        f.k1(
            "code.get",
            &format!(r#""vault":"{vid}","id":"{}",{page}"#, entry_id(id(1)))
        ),
        Err(14)
    );
    assert_eq!(f.shows.load(Ordering::SeqCst), 0);
    // With it, the same requests are answered.
    let both =
        r#""url":"https://mail.example.com/login","top_url":"https://mail.example.com/login""#;
    assert!(
        f.k1("logins.get", &format!("{},{both}", f.ids(&[1])))
            .is_ok()
    );
}

/// Eight distinct patterns over `text`, each replacing `q` with `r`: every
/// resolution of it compiles eight patterns, about 17.5 of COPY_BUDGET's 100
/// million meter units (refs.rs COMPILE_UNITS; measured), while each
/// compile is cheap in time.
fn costly(lead: &str, text: &str) -> String {
    let mut out = lead.to_owned();
    for n in 0..8 {
        out.push_str(&format!("{{T-REPLACE-RX:/{text}/q|{n}/r/}}"));
    }
    out
}

#[test]
fn f277_ld326_1_one_work_meter_bounds_the_whole_logins_get() {
    // E2 asks. Its additional URL (always resolved, INT-03.2) costs about
    // 17.5 at each of the two looks before the prompt (35), its title and
    // user name 17.5 each for the prompt's row (70) and again for the reply
    // (87.5, then 105): in one meter of 100 the reply's user name and
    // password run out; with a meter per step (picks 35, rows 35, reply
    // 52.5) none would, nor with any one step on a meter of its own.
    let f = Fixture::new();
    f.e(2, |e| {
        set(e, "KP2A_URL", &costly("https://example.com/", ""));
        set(e, "Title", &costly("T", "q"));
        set(e, "UserName", &costly("U", "q"));
        set(e, "Password", &costly("P", "q"));
    });
    let screen = f.answer(allow_all);
    let got = f.get(&[2], "https://example.com/").unwrap();
    screen.join().unwrap();
    assert_eq!(s(&got[0], "title"), "Trrrrrrrr");
    assert_ne!(s(&got[0], "username"), "Urrrrrrrr");
    assert_ne!(s(&got[0], "password"), "Prrrrrrrr");
}

#[test]
fn f279_2_int02_19_a_frame_of_the_same_site_on_another_host_is_not_another_site() {
    let f = Fixture::new();
    f.v(|v| {
        v.root.groups[0]
            .entries
            .push(entry(12, "Login", "l", "x12", "https://login.example.com"));
    });
    let screen = f.answer(allow_all);
    let got = f.k1(
        "logins.get",
        &format!(
            r#"{},"url":"https://login.example.com/","top_url":"https://www.example.com/""#,
            f.ids(&[12])
        ),
    );
    assert!(got.is_ok());
    let Question::Access(q) = screen.join().unwrap() else {
        panic!()
    };
    assert_eq!(q.line, None);
    assert_eq!(
        q.remember.as_deref(),
        Some("Remember for login.example.com")
    );
}

#[test]
fn f279_3_int02_2_a_name_of_64_characters_is_valid() {
    let n64 = "é".repeat(64);
    assert_eq!(valid_name(&n64), Some(n64.as_str()));
    assert_eq!(valid_name(&"é".repeat(65)), None);
}

// ---------------------------------------------------------------------------
// E7-S2 round 3: Verify's V-1 (with C1-02 = C2-03 and C2-06).

fn protect(e: &mut Entry, name: &str, value: &str) {
    e.set_field(
        name.into(),
        Field {
            value: SecretString::new(value.into()),
            protected: true,
        },
    );
}

/// Entry `n` through `logins.find` and through the site access prompt of
/// `logins.get` (answered Deny) on `page`: its summary and its row. Neither
/// holds `secret`, nor does anything else the prompt hands the screen.
fn summary_and_row(f: &Fixture, n: u8, page: &str, secret: &str) -> (Map, Row) {
    let summary = f
        .find(page)
        .unwrap()
        .into_iter()
        .find(|m| s(m, "id") == entry_id(id(n)))
        .unwrap();
    let screen = f.answer(|_| Answer::Deny { remember: false });
    assert_eq!(f.get(&[n], page), Err(6));
    let Question::Access(q) = screen.join().unwrap() else {
        panic!("not the site access prompt")
    };
    let text = format!("{q:?} {}", json::to_string(&Value::Object(summary.clone())));
    assert!(!text.contains(secret), "{secret}: {text}");
    (summary, q.rows[0].clone())
}

/// What a summary and a row show for the title and the user name, each
/// with its hidden mark.
fn shown(summary: &Map, row: &Row) -> [(String, bool); 4] {
    let hidden = summary.get("hidden_value") == Some(&Value::Bool(true));
    [
        (s(summary, "title").to_owned(), hidden),
        (s(summary, "username").to_owned(), hidden),
        (row.title.clone(), row.title_hidden),
        (row.username.clone(), row.username_hidden),
    ]
}

fn t(text: &str, hidden: bool) -> (String, bool) {
    (text.to_owned(), hidden)
}

/// V-1 (Verify's probe, named): a UserName stored as a protected field is
/// hidden in the summary (R02-2) and in the prompt's row (INT-02.18): empty,
/// with its mark; the title beside it shows.
#[test]
fn v1_int02_18_a_protected_user_name_is_hidden_in_the_summary_and_in_the_prompt_rows() {
    let f = Fixture::new();
    f.e(2, |e| protect(e, "UserName", "demo-protected-user"));
    let (summary, row) = summary_and_row(&f, 2, "https://example.com/", "demo-protected-user");
    assert_eq!(
        shown(&summary, &row),
        [
            t("Example (work)", true),
            t("", true),
            t("Example (work)", false),
            t("", true)
        ]
    );
    assert_eq!((row.host.as_str(), row.icon), ("example.com", 0));
}

/// V-1: a Title stored as a protected field, and a Title, UserName or URL
/// that only the vault's flags protect (MOD-01.7, LD-207), are hidden in the
/// summary and in the prompt's row, and never searched (R02-1).
#[test]
fn v1_int02_18_r02_1_a_protected_title_and_the_vault_flags_hide_the_value() {
    let search = |f: &Fixture, term: &str| {
        titles(&list(
            &f.k1("logins.search", &format!(r#""text":"{term}""#))
                .unwrap(),
        ))
    };
    // The field's own flag.
    let f = Fixture::new();
    f.e(2, |e| protect(e, "Title", "demo-protected-title"));
    let (summary, row) = summary_and_row(&f, 2, "https://example.com/", "demo-protected-title");
    let title_hidden = [
        t("", true),
        t("work-bot", true),
        t("", true),
        t("work-bot", false),
    ];
    assert_eq!(shown(&summary, &row), title_hidden);
    assert!(search(&f, "demo-protected").is_empty());
    // The vault's Title flag; the field stored plain.
    let f = Fixture::new();
    f.v(|v| v.meta.memory_protection.title = true);
    let (summary, row) = summary_and_row(&f, 2, "https://example.com/", "Example (work)");
    assert_eq!(shown(&summary, &row), title_hidden);
    assert!(search(&f, "(work)").is_empty());
    assert_eq!(search(&f, "work-bot"), [""]);
    // The vault's UserName flag.
    let f = Fixture::new();
    f.v(|v| v.meta.memory_protection.user_name = true);
    let (summary, row) = summary_and_row(&f, 2, "https://example.com/", "work-bot");
    assert_eq!(
        shown(&summary, &row),
        [
            t("Example (work)", true),
            t("", true),
            t("Example (work)", false),
            t("", true)
        ]
    );
    assert!(search(&f, "work-bot").is_empty());
    // The vault's URL flag: no host for the logo, and no host searched.
    let f = Fixture::new();
    f.v(|v| v.meta.memory_protection.url = true);
    let (_, row) = summary_and_row(&f, 2, "https://example.com/", "https://example.com");
    assert_eq!(row.host, "");
    assert!(search(&f, "mail.example").is_empty());
}

/// V-1, C2-06: a title or user name whose placeholder reads a protected
/// value is hidden in the summary and in the prompt's row: a reference to a
/// protected user name (the field's own flag, then only the vault's flag),
/// the entry's password, and a title found by another entry's password.
#[test]
fn v1_c2_06_int02_18_a_reference_to_a_protected_value_is_hidden_in_the_prompt_rows() {
    let e1 = entry_id(id(1));
    for (field, value, secret) in [
        ("UserName", format!("{{REF:U@I:{e1}}}"), "demo-hidden-user"),
        ("Title", format!("{{REF:U@I:{e1}}}"), "alex"),
        ("Title", "{PASSWORD}".to_owned(), "demo-net-pass"),
        (
            "Title",
            "{REF:T@P:demo-mail-pass-2}".to_owned(),
            "Example (work)",
        ),
    ] {
        let f = Fixture::new();
        match secret {
            "demo-hidden-user" => f.e(1, |e| protect(e, "UserName", secret)),
            "alex" => f.v(|v| v.meta.memory_protection.user_name = true),
            _ => {}
        }
        f.e(7, |e| set(e, field, &value));
        let (summary, row) = summary_and_row(&f, 7, "https://example.net/", secret);
        let [title, username, row_title, row_username] = shown(&summary, &row);
        let (hidden, row_hidden) = if field == "Title" {
            (title, row_title)
        } else {
            (username, row_username)
        };
        assert_eq!(hidden, t("", true), "{value}");
        assert_eq!(row_hidden, t("", true), "{value}");
        assert_eq!(row.host, "example.net", "{value}");
    }
}

// ---------------------------------------------------------------------------
// E7-S4: `unlock` (INT-02.11), `lock` (INT-01.35), saving and updating
// sign-ins and groups (INT-02.24 to INT-02.27).

/// Entries in vault `slot`, the recycle bin's too.
fn entry_count(f: &Fixture, slot: usize) -> usize {
    let slots = f.demo.slots.lock().unwrap();
    let mut stack = vec![&slots[slot].vault.root];
    let mut n = 0;
    while let Some(g) = stack.pop() {
        n += g.entries.len();
        stack.extend(g.groups.iter());
    }
    n
}

/// What `see` makes of entry `uuid` of vault `slot`, wherever it is.
fn look<R>(f: &Fixture, slot: usize, uuid: Uuid, see: impl FnOnce(&Entry) -> R) -> Option<R> {
    let slots = f.demo.slots.lock().unwrap();
    let mut stack = vec![&slots[slot].vault.root];
    while let Some(g) = stack.pop() {
        if let Some(e) = g.entries.iter().find(|e| e.uuid == uuid) {
            return Some(see(e));
        }
        stack.extend(g.groups.iter());
    }
    None
}

/// The groups of vault `slot` named `name`, in no fixed order.
fn groups_named(f: &Fixture, slot: usize, name: &str) -> Vec<(Uuid, Icon)> {
    let slots = f.demo.slots.lock().unwrap();
    let mut stack = vec![&slots[slot].vault.root];
    let mut out = Vec::new();
    while let Some(g) = stack.pop() {
        if g.name == name {
            out.push((g.uuid, g.icon));
        }
        stack.extend(g.groups.iter());
    }
    out
}

fn data_changes(f: &Fixture) -> usize {
    f.changes().iter().filter(|c| **c == Changed::Data).count()
}

/// Waits (at most 10 s) for a dialog on the line; its number and question.
fn dialog(prompts: &Prompts) -> (u64, Question) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(shown) = prompts.current() {
            return shown;
        }
        assert!(Instant::now() < deadline, "no dialog came");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// `request` while, once a dialog shows, the fake clock moves `secs`.
fn after_secs<R>(f: &Fixture, secs: u64, request: impl FnOnce() -> R) -> R {
    let (prompts, added) = (f.prompts.clone(), f.added.clone());
    let timer = std::thread::spawn(move || {
        dialog(&prompts);
        added.fetch_add(secs, Ordering::SeqCst);
    });
    let out = request();
    timer.join().unwrap();
    out
}

/// `request` while, once a dialog shows, vault V locks.
fn after_lock<R>(f: &Fixture, request: impl FnOnce() -> R) -> R {
    let (prompts, demo) = (f.prompts.clone(), f.demo.clone());
    let locker = std::thread::spawn(move || {
        dialog(&prompts);
        demo.slots.lock().unwrap()[0].unlocked = false;
    });
    let out = request();
    locker.join().unwrap();
    out
}

const SAVE: &str =
    r#""url":"https://new.example.com/signup?token=abc#x","username":"u1","password":"p1""#;

fn update_fields(f: &Fixture, n: u8, page: &str, user: &str, pass: &str) -> String {
    format!(
        r#""url":"{page}","vault":"{}","id":"{}","username":"{user}","password":"{pass}""#,
        f.vid(0),
        entry_id(id(n))
    )
}

fn is_group_id(text: &str) -> bool {
    text.len() == 32
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// T20 INT-02.11: with V locked and S-BRW-10 on, `unlock` shows the unlock
/// panel for V with MI02-04, and answers once V unlocked: V's vault id.
/// The panel closes when the vault unlocks by any way.
#[test]
fn t20_int02_11_unlock_shows_the_panel_and_answers_with_the_vault_id() {
    let f = Fixture::new();
    f.lock_v();
    let (prompts, demo) = (f.prompts.clone(), f.demo.clone());
    let screen = std::thread::spawn(move || {
        let (_, q) = dialog(&prompts);
        demo.slots.lock().unwrap()[0].unlocked = true;
        q
    });
    let reply = f.k1("unlock", "").unwrap();
    let q = screen.join().unwrap();
    assert_eq!(
        q,
        Question::Unlock(larsal_browser::Unlock {
            vault: 1,
            purpose: "Firefox asks to use this vault.".into(),
        })
    );
    assert_eq!(s(&reply, "vault"), f.vid(0));
    assert!(f.prompts.current().is_none());
    // The panel's own Unlock answers Yes once the vault is open.
    f.lock_v();
    let (prompts, demo) = (f.prompts.clone(), f.demo.clone());
    let screen = std::thread::spawn(move || {
        let (n, _) = dialog(&prompts);
        demo.slots.lock().unwrap()[0].unlocked = true;
        prompts.answer(n, Answer::Yes);
    });
    let reply = f.k1("unlock", "").unwrap();
    screen.join().unwrap();
    assert_eq!(s(&reply, "vault"), f.vid(0));
}

/// T21 INT-02.11 (E7-S2's C1-05): with S-BRW-10 off a locked shown vault
/// gets error 1 at once and no panel (C211lock); an unlocked one is
/// answered at once, also with S-BRW-10 off, and the reply holds the vault
/// id only when the vault stores the session's proven key (C211id): no
/// association is needed.
#[test]
fn t21_int02_11_unlock_with_s_brw_10_off_gets_1_and_the_vault_id_only_with_the_key() {
    let f = Arc::new(Fixture::new());
    f.options(|o| o.ask_unlock = false);
    f.lock_v();
    let watchdog = Watchdog::new(&f);
    assert_eq!(k1_in_time(&f, "unlock", ""), Err(1));
    assert!(!watchdog.fired());
    assert_eq!(
        f.shows.load(Ordering::SeqCst),
        0,
        "a panel with S-BRW-10 off"
    );
    f.demo.slots.lock().unwrap()[0].unlocked = true;
    assert_eq!(s(&k1_in_time(&f, "unlock", "").unwrap(), "vault"), f.vid(0));
    for key in [Some(&K3), None] {
        let reply = f.send(&Live::default(), key, "unlock", "").unwrap();
        assert_eq!(reply, Map::new(), "{key:?}: a vault id without the key");
    }
    assert_eq!(f.shows.load(Ordering::SeqCst), 0);
}

/// INT-02.11: the panel answers a session whose key V does not store too,
/// without the vault id (no association needed).
#[test]
fn int02_11_an_unlock_through_the_panel_needs_no_association() {
    let f = Fixture::new();
    f.lock_v();
    let (prompts, demo) = (f.prompts.clone(), f.demo.clone());
    let screen = std::thread::spawn(move || {
        dialog(&prompts);
        demo.slots.lock().unwrap()[0].unlocked = true;
    });
    let reply = f.send(&Live::default(), Some(&K3), "unlock", "").unwrap();
    screen.join().unwrap();
    assert_eq!(reply, Map::new());
}

/// `kind` with `fields` from K1's session, bounded as T63 is (F-1068): a
/// request that should end without a dialog fails its test within 10 s
/// when it waits on one instead, never hangs it.
fn k1_in_time(f: &Arc<Fixture>, kind: &str, fields: &str) -> Result<Map, u8> {
    let (f, kind, fields) = (f.clone(), kind.to_owned(), fields.to_owned());
    ended(std::thread::spawn(move || f.k1(&kind, &fields)))
}

/// The result of request thread `h`, which must end within 10 s: a request
/// left waiting on a panel that has no time limit fails the test, never
/// hangs it.
fn ended<T>(h: std::thread::JoinHandle<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !h.is_finished() {
        assert!(
            Instant::now() < deadline,
            "the request still waits after 10 s"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    h.join().unwrap()
}

/// The session of [`two_unlocks`], its two requests and the panel's id.
type Unlocks = (
    Arc<Live>,
    [std::thread::JoinHandle<Result<Map, u8>>; 2],
    u64,
);

/// How many of `live`'s requests wait ([`MAX_WAITING`] at most, INT-01.44).
fn waiting(live: &Live) -> usize {
    let mut taken = Vec::new();
    while let Some(w) = live.wait() {
        taken.push(w);
    }
    MAX_WAITING - taken.len()
}

/// Two `unlock` requests of one session while V is locked: the first shows
/// the panel; returns once the second waits for it too.
fn two_unlocks(f: &Arc<Fixture>) -> Unlocks {
    f.lock_v();
    let live = Arc::new(Live::default());
    let send = |f: &Arc<Fixture>, live: &Arc<Live>| {
        let (f, live) = (f.clone(), live.clone());
        std::thread::spawn(move || f.send(&live, Some(&K1), "unlock", ""))
    };
    let first = send(f, &live);
    let (n, _) = dialog(&f.prompts);
    let second = send(f, &live);
    // The second request's first step reads the open vaults; from there to
    // waiting for the panel it takes no lock but the panel's own.
    let me = second.thread().id();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !f.demo.listers.lock().unwrap().contains(&me) || waiting(&live) < 2 {
        assert!(Instant::now() < deadline, "the second unlock never started");
        std::thread::sleep(Duration::from_millis(2));
    }
    // From its wait to the panel's lock it does nothing that waits.
    std::thread::sleep(Duration::from_millis(50));
    (live, [first, second], n)
}

/// T22 INT-02.11: two `unlock` requests while V is locked get one panel;
/// Cancel gives both error 6.
#[test]
fn t22_int02_11_two_unlocks_share_one_panel_and_cancel_gives_both_6() {
    let f = Arc::new(Fixture::new());
    let (_live, [first, second], n) = two_unlocks(&f);
    assert!(f.prompts.answer(n, Answer::Deny { remember: false }));
    assert_eq!(ended(first), Err(6));
    assert_eq!(ended(second), Err(6));
    // One panel, shown and closed once.
    assert_eq!(f.shows.load(Ordering::SeqCst), 2);
}

/// INT-02.11: the second `unlock` gets the same answer as the first when
/// the vault unlocks: both get V's vault id.
#[test]
fn int02_11_a_second_unlock_gets_the_same_vault_id() {
    let f = Arc::new(Fixture::new());
    let (_live, [first, second], _) = two_unlocks(&f);
    f.demo.slots.lock().unwrap()[0].unlocked = true;
    assert_eq!(s(&ended(first).unwrap(), "vault"), f.vid(0));
    assert_eq!(s(&ended(second).unwrap(), "vault"), f.vid(0));
    assert_eq!(f.shows.load(Ordering::SeqCst), 2);
}

/// INT-02.11, INT-01.45, APP-06.27: the panel has no time limit (no
/// timer: an hour on the fake clock leaves it on screen); a lock of
/// everything closes it as a cancel, and every waiting `unlock` gets
/// error 6.
#[test]
fn int02_11_the_panel_has_no_time_limit_and_a_lock_of_everything_cancels_it() {
    let f = Arc::new(Fixture::new());
    let (_live, [first, second], n) = two_unlocks(&f);
    f.added.fetch_add(3_600, Ordering::SeqCst);
    // A timer would close it within one of the line's 25 ms looks.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        f.prompts.current().map(|c| c.0),
        Some(n),
        "the panel closed by time"
    );
    f.prompts.cancel_unlock();
    assert_eq!(ended(first), Err(6));
    assert_eq!(ended(second), Err(6));
    assert!(f.prompts.current().is_none());
}

/// APP-06.27: a lock of everything closes only the unlock panel; a site
/// access prompt on screen stays.
#[test]
fn app06_27_a_lock_of_everything_leaves_other_dialogs() {
    let f = Fixture::new();
    let prompts = f.prompts.clone();
    let screen = std::thread::spawn(move || {
        let (n, _) = dialog(&prompts);
        prompts.cancel_unlock();
        std::thread::sleep(Duration::from_millis(50));
        let still = prompts.current().map(|c| c.0) == Some(n);
        prompts.answer(n, Answer::Deny { remember: false });
        still
    });
    assert_eq!(f.get(&[2], "https://example.com/"), Err(6));
    assert!(
        screen.join().unwrap(),
        "cancel_unlock closed a site access prompt"
    );
}

/// T55 INT-01.35 (lead ruling 8): `lock` locks the shown vault as an
/// automatic trigger and answers `{}`; another unlocked vault stays
/// unlocked. It is an "Assoc." request (INT-01.30): without a usable vault
/// error 8 or 1, and nothing locks. A locked shown vault with S-BRW-14 on
/// and W usable: success, nothing more locks.
#[test]
fn t55_int01_35_lock_locks_the_shown_vault_only_and_answers_empty() {
    let f = Fixture::new();
    f.unlock_w();
    assert_eq!(
        f.send(&Live::default(), Some(&K3), "lock", ""),
        Err(8),
        "no association"
    );
    assert!(f.demo.locked.lock().unwrap().is_empty());
    assert_eq!(f.k1("lock", "").unwrap(), Map::new());
    assert_eq!(*f.demo.locked.lock().unwrap(), [1]);
    let states: Vec<bool> = f.demo.list().iter().map(|v| v.unlocked).collect();
    assert_eq!(states, [false, true], "V locked, W unlocked");
    assert_eq!(f.k1("lock", ""), Err(1), "the shown vault is locked");
    f.options(|o| o.search_all = true);
    assert_eq!(f.k1("lock", "").unwrap(), Map::new());
    assert_eq!(*f.demo.locked.lock().unwrap(), [1], "W locked");
}

/// T57 INT-02.24, INT-02.26: `logins.save` makes the entry in the default
/// group "Browser Sign-ins", made under the root with icon 1 without a
/// question; title P, URL without query, fragment and user info, icon 1;
/// a data change. A second save uses that group; a given title is trimmed.
#[test]
fn t57_int02_24_save_makes_the_default_group_and_keeps_the_url_without_query() {
    let f = Fixture::new();
    let before = entry_count(&f, 0);
    let fields = r#""url":"https://alex:pw@new.example.com/signup?token=abc#x","username":"u1","password":"p1""#;
    let reply = f.k1("logins.save", fields).unwrap();
    assert_eq!(f.shows.load(Ordering::SeqCst), 0, "a question");
    let entry = reply["entry"].as_object().unwrap();
    assert_eq!(s(entry, "vault"), f.vid(0));
    assert!(is_group_id(s(entry, "id")), "{}", s(entry, "id"));
    let new = read_entry_id(s(entry, "id")).unwrap();
    assert_eq!(entry_count(&f, 0), before + 1);
    let group = groups_named(&f, 0, "Browser Sign-ins");
    assert_eq!(group.len(), 1);
    assert_eq!(group[0].1, Icon::Standard(1));
    f.v(|v| {
        let g = v.root.groups.iter().find(|g| g.name == "Browser Sign-ins");
        let e = g
            .and_then(|g| g.entries.iter().find(|e| e.uuid == new))
            .unwrap();
        assert_eq!(e.value("Title"), "new.example.com");
        assert_eq!(e.value("UserName"), "u1");
        assert_eq!(e.value("Password"), "p1");
        assert_eq!(e.value("URL"), "https://new.example.com/signup");
        assert_eq!(e.icon, Icon::Standard(1));
        assert!(e.field("Password").unwrap().protected);
    });
    assert!(data_changes(&f) >= 1);
    let reply = f
        .k1(
            "logins.save",
            r#""url":"https://new.example.com/","username":"u2","password":"p2","title":"  Mine  ""#,
        )
        .unwrap();
    let second = read_entry_id(s(reply["entry"].as_object().unwrap(), "id")).unwrap();
    assert_eq!(groups_named(&f, 0, "Browser Sign-ins").len(), 1);
    assert_eq!(
        look(&f, 0, second, |e| e.value("Title").to_owned()).unwrap(),
        "Mine"
    );
}

/// INT-02.24: the given group when it names a group of the vault outside
/// the recycle bin; the recycle bin or an unknown group: the default group.
#[test]
fn int02_24_save_uses_the_given_group_outside_the_recycle_bin() {
    let f = Fixture::new();
    let web = entry_id(Uuid([0x81; 16]));
    let bin = entry_id(Uuid([0x84; 16]));
    let saved = |group: &str| {
        let reply = f
            .k1("logins.save", &format!(r#"{SAVE},"group":"{group}""#))
            .unwrap();
        read_entry_id(s(reply["entry"].as_object().unwrap(), "id")).unwrap()
    };
    let in_web = saved(&web);
    f.v(|v| assert!(v.root.groups[0].entries.iter().any(|e| e.uuid == in_web)));
    assert!(groups_named(&f, 0, "Browser Sign-ins").is_empty());
    for other in [bin, entry_id(Uuid([0x99; 16]))] {
        let e = saved(&other);
        let (g, _) = groups_named(&f, 0, "Browser Sign-ins")[0];
        f.v(|v| {
            let sign_ins = v.root.groups.iter().find(|x| x.uuid == g).unwrap();
            assert!(sign_ins.entries.iter().any(|x| x.uuid == e), "{other}");
        });
    }
}

/// T58 INT-02.24: a user name or password that MOD-08.28's test refuses (a
/// placeholder or a reference) gets error 34; nothing is added.
#[test]
fn t58_int02_24_a_placeholder_or_reference_gets_34_and_nothing_is_added() {
    let f = Fixture::new();
    let before = entry_count(&f, 0);
    let reference = format!("{{REF:P@I:{}}}", entry_id(id(2)).to_uppercase());
    for (user, pass) in [
        ("u1", "{PASSWORD}"),
        ("{USERNAME}", "p1"),
        ("u1", reference.as_str()),
    ] {
        let fields =
            format!(r#""url":"https://new.example.com/","username":"{user}","password":"{pass}""#);
        assert_eq!(f.k1("logins.save", &fields), Err(34), "{user} {pass}");
    }
    assert_eq!(entry_count(&f, 0), before);
    assert_eq!(data_changes(&f), 0);
    assert!(groups_named(&f, 0, "Browser Sign-ins").is_empty());
}

/// T59 INT-02.24, INT-02.27: with S-BRW-14 on and V and W usable, the vault
/// picker MI02-09 lists both by name, V selected; Cancel gives error 1 and
/// adds nothing; Save Here saves in the vault chosen.
#[test]
fn t59_int02_27_the_vault_picker_cancel_gives_1_and_save_here_saves_there() {
    let f = Fixture::new();
    f.unlock_w();
    f.options(|o| o.search_all = true);
    let before = (entry_count(&f, 0), entry_count(&f, 1));
    let screen = f.answer(|_| Answer::Deny { remember: false });
    assert_eq!(f.k1("logins.save", SAVE), Err(1));
    let Question::Pick(q) = screen.join().unwrap() else {
        panic!("not the vault picker")
    };
    assert_eq!(q.title, "Save the sign-in in which vault?");
    assert_eq!(
        q.vaults,
        [(1, "Access demo".to_owned()), (2, "second-demo".to_owned())]
    );
    assert_eq!(q.vault, 1, "the shown vault selected");
    assert_eq!((entry_count(&f, 0), entry_count(&f, 1)), before);
    let screen = f.answer(|_| Answer::Vault(2));
    let reply = f.k1("logins.save", SAVE).unwrap();
    screen.join().unwrap();
    assert_eq!(s(reply["entry"].as_object().unwrap(), "vault"), f.vid(1));
    assert_eq!(
        (entry_count(&f, 0), entry_count(&f, 1)),
        (before.0, before.1 + 1)
    );
}

/// INT-02.15, INT-02.27: the picker's 60 s and a lock end it with error 6;
/// nothing is added.
#[test]
fn int02_27_the_picker_ends_with_6_after_60_seconds_or_a_lock() {
    let f = Fixture::new();
    f.unlock_w();
    f.options(|o| o.search_all = true);
    let before = entry_count(&f, 0) + entry_count(&f, 1);
    assert_eq!(after_secs(&f, 60, || f.k1("logins.save", SAVE)), Err(6));
    assert_eq!(after_lock(&f, || f.k1("logins.save", SAVE)), Err(6));
    assert_eq!(entry_count(&f, 0) + entry_count(&f, 1), before);
}

/// T74 INT-02.24: a password or user name over 65,536 bytes, or a title
/// over 1,024 characters, gets error 43 and nothing is added; at the
/// limits the sign-in is saved.
#[test]
fn t74_int02_24_a_password_of_65537_bytes_gets_43() {
    let f = Fixture::new();
    let before = entry_count(&f, 0);
    let save = |user: &str, pass: &str, title: &str| {
        f.k1(
            "logins.save",
            &format!(
                r#""url":"https://new.example.com/","username":"{user}","password":"{pass}","title":"{title}""#
            ),
        )
    };
    let (long, at) = ("a".repeat(MAX_SECRET + 1), "a".repeat(MAX_SECRET));
    assert_eq!(save("u1", &long, "t"), Err(43));
    assert_eq!(save(&long, "p1", "t"), Err(43));
    assert_eq!(save("u1", "p1", &"\u{e9}".repeat(MAX_TITLE + 1)), Err(43));
    assert_eq!(entry_count(&f, 0), before);
    assert!(save(&at, &at, &"\u{e9}".repeat(MAX_TITLE)).is_ok());
    assert_eq!(entry_count(&f, 0), before + 1);
}

/// INT-02.24 (MOD-06, SN-02): `icon` true fetches the website icon only
/// while website icon downloads are on.
#[test]
fn int02_24_the_icon_is_fetched_only_with_website_icon_downloads_on() {
    let f = Fixture::new();
    f.k1("logins.save", &format!(r#"{SAVE},"icon":true"#))
        .unwrap();
    assert!(f.demo.icons.lock().unwrap().is_empty(), "downloads off");
    f.options(|o| o.icons = true);
    f.k1("logins.save", &format!(r#"{SAVE},"icon":false"#))
        .unwrap();
    f.k1("logins.save", SAVE).unwrap();
    assert!(f.demo.icons.lock().unwrap().is_empty(), "icon not asked");
    let reply = f
        .k1("logins.save", &format!(r#"{SAVE},"icon":true"#))
        .unwrap();
    let new = read_entry_id(s(reply["entry"].as_object().unwrap(), "id")).unwrap();
    assert_eq!(*f.demo.icons.lock().unwrap(), [(1, new)]);
}

/// T60 INT-02.25: `logins.update` of E2 asks MI02-07 (no password in it);
/// Update changes the password as a normal edit with one history item and
/// answers `updated` true; the same values again: `updated` false, no
/// question.
#[test]
fn t60_int02_25_update_asks_mi02_07_and_adds_a_history_item() {
    let f = Fixture::new();
    set_site(&f, 2, r#"{"Allow":["example.com"],"Deny":[]}"#);
    let history = f.e(2, |e| e.history.len());
    let fields = update_fields(&f, 2, "https://example.com/", "work-bot", "new-pass");
    let screen = f.answer(|_| Answer::Yes);
    let reply = f.k1("logins.update", &fields).unwrap();
    let Question::Update(q) = screen.join().unwrap() else {
        panic!("not MI02-07")
    };
    assert_eq!(
        q.text,
        "Update the sign-in \u{201C}Example (work)\u{201D} for example.com with what Firefox sent?"
    );
    assert!(!q.hidden);
    let said = format!("{q:?}");
    assert!(!said.contains("new-pass") && !said.contains("demo-mail-pass-2"));
    assert_eq!(reply["updated"].as_bool(), Some(true));
    f.e(2, |e| {
        assert_eq!(e.value("Password"), "new-pass");
        assert_eq!(e.history.len(), history + 1);
        assert_eq!(
            e.history.last().unwrap().value("Password"),
            "demo-mail-pass-2"
        );
    });
    assert_eq!(data_changes(&f), 1);
    let shows = f.shows.load(Ordering::SeqCst);
    let reply = f.k1("logins.update", &fields).unwrap();
    assert_eq!(reply["updated"].as_bool(), Some(false));
    assert_eq!(f.shows.load(Ordering::SeqCst), shows);
}

/// INT-02.25: Not Now, the 60 s and a lock give error 6 and change nothing.
#[test]
fn int02_25_not_now_the_time_and_a_lock_give_6() {
    let f = Fixture::new();
    let fields = update_fields(&f, 2, "https://example.com/", "work-bot", "new-pass");
    let screen = f.answer(|_| Answer::Deny { remember: false });
    assert_eq!(f.k1("logins.update", &fields), Err(6), "Not Now");
    screen.join().unwrap();
    assert_eq!(
        after_secs(&f, 60, || f.k1("logins.update", &fields)),
        Err(6)
    );
    assert_eq!(after_lock(&f, || f.k1("logins.update", &fields)), Err(6));
    f.demo.slots.lock().unwrap()[0].unlocked = true;
    assert_eq!(
        f.e(2, |e| e.value("Password").to_owned()),
        "demo-mail-pass-2"
    );
    assert_eq!(data_changes(&f), 0);
}

/// INT-02.25, INT-02.18 (lead ruling 5): MI02-07 shows a protected title
/// as the mask, never the value: a title `{PASSWORD}`.
#[test]
fn int02_25_mi02_07_masks_a_protected_title() {
    let f = Fixture::new();
    f.e(2, |e| set(e, "Title", "{PASSWORD}"));
    let fields = update_fields(&f, 2, "https://example.com/", "work-bot", "new-pass");
    let screen = f.answer(|_| Answer::Deny { remember: false });
    assert_eq!(f.k1("logins.update", &fields), Err(6));
    let Question::Update(q) = screen.join().unwrap() else {
        panic!("not MI02-07")
    };
    assert_eq!(
        q.text,
        "Update the sign-in \u{201C}\u{25CF}\u{25CF}\u{25CF}\u{25CF}\u{25CF}\u{25CF}\u{201D} for example.com with what Firefox sent?"
    );
    assert!(q.hidden);
    assert!(!format!("{q:?}").contains("demo-mail-pass-2"));
}

/// T61 INT-02.25: an entry not kept for the page (E6 on example.com, a
/// hidden one, one in the recycle bin, a denied one) or an unknown id gets
/// error 18 with no question; no entry is added.
#[test]
fn t61_int02_25_an_entry_not_kept_for_the_page_or_an_unknown_id_gets_18() {
    let f = Arc::new(Fixture::new());
    let before = entry_count(&f, 0);
    set_site(&f, 2, r#"{"Allow":[],"Deny":["example.com"]}"#);
    for n in [6, 3, 10, 2, 99] {
        let fields = update_fields(&f, n, "https://example.com/", "u", "new-pass");
        assert_eq!(k1_in_time(&f, "logins.update", &fields), Err(18), "E{n}");
    }
    assert_eq!(f.shows.load(Ordering::SeqCst), 0);
    assert_eq!(entry_count(&f, 0), before);
    assert_eq!(data_changes(&f), 0);
}

fn add_web(f: &Fixture, e: Entry) {
    f.v(|v| v.root.groups[0].entries.push(e));
}

fn password_ref(n: u8) -> String {
    format!("{{REF:P@I:{}}}", entry_id(id(n)).to_uppercase())
}

/// T62 INT-02.25: E13's password references E2's: Update changes E2's
/// password; E13 stays as it is.
#[test]
fn t62_int02_25_a_password_reference_updates_the_entry_that_holds_the_value() {
    let f = Fixture::new();
    add_web(
        &f,
        entry(
            13,
            "E13",
            "work-bot",
            &password_ref(2),
            "https://example.com",
        ),
    );
    let history = f.e(2, |e| e.history.len());
    let screen = f.answer(|_| Answer::Yes);
    let fields = update_fields(&f, 13, "https://example.com/", "work-bot", "x2");
    let reply = f.k1("logins.update", &fields).unwrap();
    let Question::Update(q) = screen.join().unwrap() else {
        panic!("not MI02-07")
    };
    assert!(q.text.contains("\u{201C}E13\u{201D}"), "{}", q.text);
    assert_eq!(reply["updated"].as_bool(), Some(true));
    f.e(2, |e| {
        assert_eq!(e.value("Password"), "x2");
        assert_eq!(e.history.len(), history + 1);
    });
    f.e(13, |e| {
        assert_eq!(e.value("Password"), password_ref(2));
        assert!(e.history.is_empty());
    });
}

/// `logins.update` of `n` on its own thread: its answer within 10 s.
fn update_in_time(f: &Arc<Fixture>, n: u8) -> Result<Map, u8> {
    let fields = update_fields(f, n, "https://example.com/", "u", "x2");
    let f = f.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f.k1("logins.update", &fields));
    });
    rx.recv_timeout(Duration::from_secs(10))
        .expect("the update never ended")
}

/// T63 INT-02.25: a reference to no entry or a loop of references gets
/// error 18 within 10 steps, without hanging; a chain of 10 steps is
/// followed and one of 11 is not.
#[test]
fn t63_int02_25_a_reference_to_nothing_or_a_loop_gets_18_without_hanging() {
    let f = Arc::new(Fixture::new());
    let zero = "{REF:P@I:00000000000000000000000000000000}";
    add_web(&f, entry(13, "E13", "", zero, "https://example.com"));
    assert_eq!(update_in_time(&f, 13), Err(18));
    add_web(
        &f,
        entry(14, "E14", "", &password_ref(15), "https://example.com"),
    );
    add_web(
        &f,
        entry(15, "E15", "", &password_ref(14), "https://other.example"),
    );
    assert_eq!(update_in_time(&f, 14), Err(18), "a loop");
    // E20 -> E21 -> ... -> E30 holds the value: 10 steps.
    for n in 20..30 {
        add_web(
            &f,
            entry(
                n,
                "Chain",
                "",
                &password_ref(n + 1),
                "https://other.example",
            ),
        );
    }
    add_web(
        &f,
        entry(30, "End", "", "end-pass", "https://other.example"),
    );
    f.e(20, |e| set(e, "URL", "https://example.com"));
    f.options(|o| o.update_silently = true);
    assert_eq!(
        update_in_time(&f, 20).map(|r| r["updated"].clone()),
        Ok(Value::Bool(true))
    );
    assert_eq!(f.e(30, |e| e.value("Password").to_owned()), "x2");
    // One step more: 11.
    f.e(30, |e| set(e, "Password", &password_ref(31)));
    add_web(
        &f,
        entry(31, "Far", "", "far-pass", "https://other.example"),
    );
    assert_eq!(update_in_time(&f, 20), Err(18), "11 steps");
    assert_eq!(f.e(31, |e| e.value("Password").to_owned()), "far-pass");
}

/// INT-02.25: a user name that is a reference stays: Update changes only
/// the password, and a request that differs only in the user name changes
/// nothing.
#[test]
fn int02_25_a_user_name_that_is_a_reference_is_kept() {
    let f = Fixture::new();
    let reference = format!("{{REF:U@I:{}}}", entry_id(id(1)));
    let screen = f.answer(|_| Answer::Yes);
    let fields = update_fields(&f, 7, "https://example.net/", "someone", "new-net");
    let reply = f.k1("logins.update", &fields).unwrap();
    screen.join().unwrap();
    assert_eq!(reply["updated"].as_bool(), Some(true));
    f.e(7, |e| {
        assert_eq!(e.value("UserName"), reference);
        assert_eq!(e.value("Password"), "new-net");
    });
    let fields = update_fields(&f, 7, "https://example.net/", "another", "new-net");
    let reply = f.k1("logins.update", &fields).unwrap();
    assert_eq!(reply["updated"].as_bool(), Some(false));
}

/// INT-02.25: the values are checked as for a save: error 34; INT-02.24's
/// limits: error 43. No question either way.
#[test]
fn int02_25_update_checks_the_values_as_a_save_does() {
    let f = Arc::new(Fixture::new());
    let fields = update_fields(&f, 2, "https://example.com/", "work-bot", "{PASSWORD}");
    assert_eq!(k1_in_time(&f, "logins.update", &fields), Err(34));
    let long = "a".repeat(MAX_SECRET + 1);
    let fields = update_fields(&f, 2, "https://example.com/", "work-bot", &long);
    assert_eq!(k1_in_time(&f, "logins.update", &fields), Err(43));
    assert_eq!(f.shows.load(Ordering::SeqCst), 0);
}

/// T64 INT-02.25: with S-BRW-16 on, Update without a question. Bounded
/// as T63 is: a question nobody answers would wait on the fake clock for
/// ever, so the update must end (it ends at once).
#[test]
fn t64_int02_25_s_brw_16_updates_without_a_question() {
    let f = Arc::new(Fixture::new());
    f.options(|o| o.update_silently = true);
    let reply = update_in_time(&f, 2).unwrap();
    assert_eq!(reply["updated"].as_bool(), Some(true));
    assert_eq!(f.shows.load(Ordering::SeqCst), 0);
    assert_eq!(f.e(2, |e| e.value("Password").to_owned()), "x2");
    assert_eq!(f.e(2, |e| e.history.len()), 1);
}

/// T65 INT-02.26: `groups.list`: the tree of the shown vault, each group's
/// id (32 lowercase hex digits), name and children in stored order,
/// without the recycle bin; with `vault`, that usable vault's.
#[test]
fn t65_int02_26_groups_list_gives_the_tree_without_the_recycle_bin() {
    let f = Fixture::new();
    let reply = f.k1("groups.list", "").unwrap();
    let node = |n: u8, name: &str| {
        format!(
            r#"{{"children":[],"id":"{}","name":"{name}"}}"#,
            entry_id(Uuid([0x80 | n; 16]))
        )
    };
    let expected = format!(
        r#"[{{"children":[{},{},{}],"id":"{}","name":"V"}}]"#,
        node(1, "Web"),
        node(2, "Hidden"),
        node(3, "Laptop"),
        entry_id(Uuid([0x80; 16]))
    );
    assert_eq!(json::to_string(&reply["groups"]), expected);
    assert!(is_group_id(&entry_id(Uuid([0x81; 16]))));
    f.unlock_w();
    f.options(|o| o.search_all = true);
    let reply = f
        .k1("groups.list", &format!(r#""vault":"{}""#, f.vid(1)))
        .unwrap();
    assert_eq!(
        json::to_string(&reply["groups"]),
        format!(
            r#"[{{"children":[],"id":"{}","name":"W"}}]"#,
            entry_id(Uuid([0x89; 16]))
        )
    );
}

/// T66 INT-02.26: `groups.create` `Web/New/Deep` asks MI02-08; Create
/// makes New and Deep under Web, each with `BrowserHideEntry` = `false`, a
/// data change; the reply names Deep. An existing path is answered without
/// a question; Cancel gives 6 and makes nothing; an empty level gets 18.
#[test]
fn t66_int02_26_groups_create_asks_mi02_08_and_makes_each_missing_level() {
    let f = Arc::new(Fixture::new());
    let screen = f.answer(|_| Answer::Yes);
    let reply = f.k1("groups.create", r#""path":"Web/New/Deep""#).unwrap();
    let Question::Group(q) = screen.join().unwrap() else {
        panic!("not MI02-08")
    };
    assert_eq!(
        q.text,
        "Firefox wants to make the group \u{201C}Web/New/Deep\u{201D} in \u{201C}Access demo\u{201D}."
    );
    let group = reply["group"].as_object().unwrap();
    assert_eq!(s(group, "name"), "Deep");
    assert!(is_group_id(s(group, "id")));
    f.v(|v| {
        let new = v.root.groups[0]
            .groups
            .iter()
            .find(|g| g.name == "New")
            .unwrap();
        let deep = new.groups.iter().find(|g| g.name == "Deep").unwrap();
        assert_eq!(entry_id(deep.uuid), s(group, "id"));
        for g in [new, deep] {
            assert_eq!(g.custom_data.get("BrowserHideEntry"), Some("false"));
        }
    });
    assert_eq!(data_changes(&f), 1);
    let shows = f.shows.load(Ordering::SeqCst);
    for path in ["Web/New/Deep", "/Web/New/Deep/"] {
        let again = k1_in_time(&f, "groups.create", &format!(r#""path":"{path}""#)).unwrap();
        assert_eq!(again, reply, "{path}");
    }
    assert_eq!(
        f.shows.load(Ordering::SeqCst),
        shows,
        "a question for a path that exists"
    );
    let screen = f.answer(|_| Answer::Deny { remember: false });
    assert_eq!(f.k1("groups.create", r#""path":"Web/Other""#), Err(6));
    screen.join().unwrap();
    assert!(groups_named(&f, 0, "Other").is_empty());
    assert_eq!(
        k1_in_time(&f, "groups.create", r#""path":"Web//x""#),
        Err(18)
    );
    assert_eq!(data_changes(&f), 1);
}

/// INT-02.15, INT-02.26: MI02-08's 60 s and a lock give 6, nothing made.
#[test]
fn int02_26_the_group_question_ends_with_6_after_60_seconds_or_a_lock() {
    let f = Fixture::new();
    let create = || f.k1("groups.create", r#""path":"Web/Other""#);
    assert_eq!(after_secs(&f, 60, create), Err(6));
    assert_eq!(after_lock(&f, create), Err(6));
    assert!(groups_named(&f, 0, "Other").is_empty());
}

/// INT-02.15 (lead ruling 5): E7-S4's dialogs join the one line: an update
/// question waits while a group question shows, and shows once it closes.
#[test]
fn int02_15_e7s4_dialogs_wait_their_turn() {
    let f = Arc::new(Fixture::new());
    let first = {
        let f = f.clone();
        std::thread::spawn(move || f.k1("groups.create", r#""path":"Web/New""#))
    };
    let (n, q) = dialog(&f.prompts);
    assert!(matches!(q, Question::Group(_)));
    let second = {
        let f = f.clone();
        let fields = update_fields(&f, 2, "https://example.com/", "work-bot", "new-pass");
        std::thread::spawn(move || f.k1("logins.update", &fields))
    };
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        f.prompts.current().map(|c| c.0),
        Some(n),
        "a second dialog at once"
    );
    assert!(f.prompts.answer(n, Answer::Yes));
    assert!(first.join().unwrap().is_ok());
    let (m, q) = dialog(&f.prompts);
    assert_ne!(m, n);
    assert!(matches!(q, Question::Update(_)));
    assert!(f.prompts.answer(m, Answer::Yes));
    assert!(second.join().unwrap().is_ok());
}

// ---------------------------------------------------------------------------
// E7-S2's carried items (LD-620; lead ruling 2).

/// `logins.get` for E2 in V, E11 in W and `more` from V on example.com,
/// with S-BRW-14 on and, at the start of the 7th `Vaults::with` visit
/// (between the prompt turn's picks and its rows), W locking, or with
/// `drop_e11` E11 leaving W while W stays unlocked. Any dialog that shows
/// is answered Allow for every row. The result and the dialogs shown.
fn get_while_w_changes(f: &Fixture, more: &[u8], drop_e11: bool) -> (Result<Vec<Map>, u8>, usize) {
    f.unlock_w();
    f.options(|o| o.search_all = true);
    f.demo.visits.store(0, Ordering::SeqCst);
    if drop_e11 {
        f.demo.drop_e11_at.store(7, Ordering::SeqCst);
    } else {
        f.demo.lock_w_at.store(7, Ordering::SeqCst);
    }
    let (v0, v1) = (f.vid(0), f.vid(1));
    let mut ids = vec![
        format!(r#"{{"vault":"{v0}","id":"{}"}}"#, entry_id(id(2))),
        format!(r#"{{"vault":"{v1}","id":"{}"}}"#, entry_id(id(11))),
    ];
    ids.extend(
        more.iter()
            .map(|n| format!(r#"{{"vault":"{v0}","id":"{}"}}"#, entry_id(id(*n)))),
    );
    let fields = format!(
        r#""ids":[{}],"url":"https://example.com/","top_url":"https://example.com/""#,
        ids.join(",")
    );
    let stop = Arc::new(AtomicBool::new(false));
    let (prompts, done) = (f.prompts.clone(), stop.clone());
    let screen = std::thread::spawn(move || {
        let mut shown = 0;
        while !done.load(Ordering::SeqCst) {
            if let Some((n, q)) = prompts.current() {
                shown += 1;
                prompts.answer(n, allow_all(&q));
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        shown
    });
    let got = f.k1("logins.get", &fields).map(|m| list(&m));
    stop.store(true, Ordering::SeqCst);
    let shown = screen.join().unwrap();
    assert_eq!(
        f.demo.list()[1].unlocked,
        drop_e11,
        "W did not lock at the 7th visit, or locked"
    );
    assert!(
        f.demo.visits.load(Ordering::SeqCst) >= 7,
        "the 7th visit never came"
    );
    (got, shown)
}

/// E7-S2's C2-01 (Checker 2's probe C2-P1, kills C275nn): when W locks
/// between the prompt turn's picks and its rows, the rows come short, the
/// turn gives no prompt (NotNeeded), and the entries in state ask are never
/// given: E2 is not in the reply.
#[test]
fn c2_p1_rows_short_at_the_prompt_turn_never_gives_an_ask_entry() {
    let f = Fixture::new();
    let (got, shown) = get_while_w_changes(&f, &[], false);
    assert_eq!(shown, 0, "a prompt with rows missing");
    assert_eq!(got, Err(6), "an entry in state ask was given");
}

/// E7-S2's C2-02: a missing middle row (E11's, gone from W between the
/// prompt turn's picks and its rows, between E2 and E1 of V) gives no
/// prompt, so no checkbox lines up with another entry, and no entry is
/// given. W stays unlocked: a lock is caught by the line's own check of
/// the vaults before the dialog shows, so only a row missing from an
/// unlocked vault reaches the `rows.len() == asked.len()` guard.
#[test]
fn c2_02_int02_18_a_missing_middle_row_gives_no_prompt_and_nothing() {
    let f = Fixture::new();
    let (got, shown) = get_while_w_changes(&f, &[1], true);
    assert_eq!(shown, 0, "a prompt with E11's row missing");
    assert_eq!(got, Err(6));
}

/// E7-S2's C2-05: a short `checked` list counts as unchecked for the rows
/// it leaves out, at both of decide's lines: the remembered marks (E12
/// gets Deny, not Allow) and the entries given (only E2).
#[test]
fn c2_05_int02_18_rows_past_a_short_checked_list_count_as_unchecked() {
    let f = Fixture::new();
    add_web(
        &f,
        entry(12, "Example (copy)", "copy", "x12", "https://example.com"),
    );
    let screen = f.answer(|q| {
        let Question::Access(a) = q else { panic!() };
        assert_eq!(a.rows.len(), 2);
        Answer::Allow {
            checked: vec![true],
            remember: true,
        }
    });
    let got = f.get(&[2, 12], "https://example.com/").unwrap();
    screen.join().unwrap();
    assert_eq!(titles(&got), ["Example (work)"]);
    let copy = site_item(&f, 12).unwrap();
    assert!(copy.contains(r#""Allow":[]"#), "{copy}");
    assert!(copy.contains(r#""Deny":["example.com"]"#), "{copy}");
}

/// E7-S2's VM-V1-rows-custom-icon: a prompt row of an entry with a custom
/// icon carries icon -1 and the custom icon's name, for the logo.
#[test]
fn v1_int02_18_a_row_of_an_entry_with_a_custom_icon_names_it() {
    let f = Fixture::new();
    let icon = Uuid([0x5A; 16]);
    f.v(|v| {
        v.meta.custom_icons.push(CustomIcon {
            uuid: icon,
            name: "Demo logo".into(),
            last_modified: None,
            data: vec![0x89, b'P', b'N', b'G'],
            unknown: Vec::new(),
        });
    });
    f.e(2, |e| e.icon = Icon::Custom(icon));
    let screen = f.answer(|_| Answer::Deny { remember: false });
    assert_eq!(f.get(&[2], "https://example.com/"), Err(6));
    let Question::Access(q) = screen.join().unwrap() else {
        panic!()
    };
    assert_eq!(
        (q.rows[0].icon, q.rows[0].custom_icon.as_deref()),
        (-1, Some("Demo logo"))
    );
}

/// E7-S2's C1-03 (C277code): `code.get` runs on one work meter, its first
/// picks too. A value resolves at most 8 placeholders (D-08-3), and each
/// `{T-REPLACE-RX:/q/…}` costs one pattern compile, about 2.19 of the
/// meter's 100 (refs.rs COMPILE_UNITS): 17.5 a value. E1 asks; its two
/// additional URLs (always resolved, INT-03.2) cost 35 at each of the three
/// looks before its row (the first picks, decide's, the prompt turn's), its
/// user name 17.5 in the row: on one meter the name runs out (122.5); with
/// a meter of its own for the first picks it would not (87.5). (Round 1
/// measured it: a name of 9 placeholders or more is cut whatever the URL
/// costs, so the cost is in the number of values, not their length.)
#[test]
fn c1_03_ld326_1_code_get_runs_on_one_work_meter() {
    let f = Fixture::new();
    f.e(1, |e| {
        set(e, "KP2A_URL", &costly("https://mail.example.com/", "q"));
        set(e, "KP2A_URL_1", &costly("https://mail.example.com/", "q"));
        set(e, "Title", "T");
        set(e, "UserName", &costly("U", "q"));
    });
    let screen = f.answer(allow_all);
    let vid = f.vid(0);
    let reply = f
        .k1(
            "code.get",
            &format!(
                r#""vault":"{vid}","id":"{}","url":"https://mail.example.com/","top_url":"https://mail.example.com/""#,
                entry_id(id(1))
            ),
        )
        .unwrap();
    let Question::Access(q) = screen.join().unwrap() else {
        panic!()
    };
    assert!(reply.contains_key("code"));
    assert_ne!(q.rows[0].username, "Urrrrrrrr");
}

// ---------------------------------------------------------------------------
// E7-S4 round 2: the lead's rulings on the Checkers' findings (C2-01 to
// C2-05, F-03 to F-05).

/// `unlock` from session `live`, proven with K1, on a thread of its own.
fn unlock_from(f: &Arc<Fixture>, live: &Arc<Live>) -> std::thread::JoinHandle<Result<Map, u8>> {
    let (f, live) = (f.clone(), live.clone());
    std::thread::spawn(move || f.send(&live, Some(&K1), "unlock", ""))
}

/// Waits until `live` has `n` requests waiting for the user, then a little
/// more: from its wait to the line or the panel it takes no lock that
/// waits.
fn waits(live: &Live, n: usize) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while waiting(live) < n {
        assert!(Instant::now() < deadline, "the request never waited");
        std::thread::sleep(Duration::from_millis(2));
    }
    std::thread::sleep(Duration::from_millis(200));
}

/// The dialog on screen a quiet while after a lock of everything (a panel
/// the line still shows comes within one of its 25 ms looks); it is
/// denied, so its request ends.
fn shown_after(f: &Fixture) -> Option<Question> {
    std::thread::sleep(Duration::from_millis(300));
    let now = f.prompts.current();
    if let Some((n, _)) = &now {
        f.prompts.answer(*n, Answer::Deny { remember: false });
    }
    now.map(|c| c.1)
}

/// The user shows vault W in the window.
fn show_w(f: &Fixture) {
    let mut slots = f.demo.slots.lock().unwrap();
    slots[0].shown = false;
    slots[1].shown = true;
}

/// C2-01 (INT-02.11, APP-06.27; Checker 2's c2_p1): V's panel shows; the
/// user shows W (locked); a second session's `unlock` for W waits in the
/// line; a lock of everything: both get error 6 and no panel shows.
#[test]
fn c2_01_int02_11_an_unlock_waiting_in_the_line_gets_6_after_a_lock_of_everything() {
    let f = Arc::new(Fixture::new());
    f.lock_v();
    let first = unlock_from(&f, &Arc::new(Live::default()));
    let (_, q) = dialog(&f.prompts);
    assert!(
        matches!(q, Question::Unlock(ref u) if u.vault == 1),
        "{q:?}"
    );
    show_w(&f);
    let l2 = Arc::new(Live::default());
    let second = unlock_from(&f, &l2);
    waits(&l2, 1);
    f.prompts.cancel_unlock();
    assert_eq!(ended(first), Err(6));
    let after = shown_after(&f);
    assert!(
        after.is_none(),
        "a panel after the lock of everything: {after:?}"
    );
    assert_eq!(ended(second), Err(6));
}

/// C2-01 (Checker 2's c2_p1b): S-BRW-14 on, V shown and locked, W
/// unlocked: a site access prompt for W's E11 shows; an `unlock` waits
/// behind it; a lock of everything (W locks, the line hears it): the
/// `unlock` gets error 6 and no panel shows.
#[test]
fn c2_01_int02_11_an_unlock_behind_an_access_prompt_gets_6_after_a_lock_of_everything() {
    let f = Arc::new(Fixture::new());
    f.options(|o| o.search_all = true);
    f.lock_v();
    f.unlock_w();
    let fields = format!(
        r#""ids":[{{"vault":"{}","id":"{}"}}],"url":"https://example.com/","top_url":"https://example.com/""#,
        f.vid(1),
        entry_id(id(11))
    );
    let get = {
        let f = f.clone();
        std::thread::spawn(move || f.k1("logins.get", &fields))
    };
    let (_, q) = dialog(&f.prompts);
    assert!(matches!(q, Question::Access(_)), "{q:?}");
    let l2 = Arc::new(Live::default());
    let unlock = unlock_from(&f, &l2);
    waits(&l2, 1);
    f.demo.slots.lock().unwrap()[1].unlocked = false;
    f.prompts.cancel_unlock();
    assert!(ended(get).is_err());
    let after = shown_after(&f);
    assert!(
        after.is_none(),
        "a panel after the lock of everything: {after:?}"
    );
    assert_eq!(ended(unlock), Err(6));
}

/// C2-02 (INT-02.11; Checker 2's c2_p1c): after V's panel is cancelled,
/// an `unlock` that comes while W's panel shows joins W's panel: one
/// panel for W, and its Cancel gives both error 6.
#[test]
fn c2_02_int02_11_an_unlock_while_a_later_round_shows_joins_its_panel() {
    let f = Arc::new(Fixture::new());
    f.lock_v();
    let first = unlock_from(&f, &Arc::new(Live::default()));
    let (n1, _) = dialog(&f.prompts);
    show_w(&f);
    let l2 = Arc::new(Live::default());
    let second = unlock_from(&f, &l2);
    waits(&l2, 1);
    assert!(f.prompts.answer(n1, Answer::Deny { remember: false }));
    assert_eq!(ended(first), Err(6));
    let deadline = Instant::now() + Duration::from_secs(10);
    let n2 = loop {
        if let Some((n, Question::Unlock(u))) = f.prompts.current()
            && u.vault == 2
        {
            break n;
        }
        assert!(Instant::now() < deadline, "W's panel never showed");
        std::thread::sleep(Duration::from_millis(2));
    };
    let l3 = Arc::new(Live::default());
    let third = unlock_from(&f, &l3);
    waits(&l3, 1);
    assert!(f.prompts.answer(n2, Answer::Deny { remember: false }));
    assert_eq!(ended(second), Err(6));
    let after = shown_after(&f);
    assert!(after.is_none(), "a second panel for W: {after:?}");
    assert_eq!(ended(third), Err(6));
}

/// C2-04 (INT-02.11): Rust checks the vault again after the panel's Yes:
/// a Yes while V stays locked gets error 6 and no vault id.
#[test]
fn c2_04_int02_11_a_yes_while_the_vault_stays_locked_gets_6() {
    let f = Fixture::new();
    f.lock_v();
    let screen = f.answer(|_| Answer::Yes);
    assert_eq!(f.k1("unlock", ""), Err(6));
    assert!(matches!(screen.join().unwrap(), Question::Unlock(_)));
}

/// C2-05 (INT-02.25, F-04's B2): a password reference into the recycle bin
/// gets error 18, without a question; nothing changes.
#[test]
fn c2_05_int02_25_a_reference_into_the_recycle_bin_gets_18_and_changes_nothing() {
    let f = Arc::new(Fixture::new());
    let into_bin = password_ref(10);
    add_web(&f, entry(13, "E13", "", &into_bin, "https://example.com"));
    assert_eq!(update_in_time(&f, 13), Err(18));
    assert_eq!(f.shows.load(Ordering::SeqCst), 0, "a question");
    assert_eq!(f.e(10, |e| e.value("Password").to_owned()), "x10");
    assert_eq!(f.e(13, |e| e.value("Password").to_owned()), into_bin);
    assert_eq!(data_changes(&f), 0);
}

/// Groups of vault V below its root.
fn group_count(f: &Fixture) -> usize {
    let slots = f.demo.slots.lock().unwrap();
    let mut stack: Vec<&Group> = slots[0].vault.root.groups.iter().collect();
    let mut n = 0;
    while let Some(g) = stack.pop() {
        n += 1;
        stack.extend(g.groups.iter());
    }
    n
}

/// F-03 (INT-01.40 row 17, INT-02.26; Checker 1's c1p17): a path of 505
/// levels, one past LD-106's 504, cannot be made: error 17 at once, no
/// MI02-08, no group made, no change to save.
#[test]
fn f_03_int01_40_a_group_path_that_cannot_be_made_gets_17_without_a_question() {
    let f = Fixture::new();
    let before = group_count(&f);
    let path = vec!["L"; 505].join("/");
    // A Create that asks anyway is answered Create, so the test ends.
    let stop = Arc::new(AtomicBool::new(false));
    let screen = {
        let (prompts, stop) = (f.prompts.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                if let Some((n, _)) = prompts.current() {
                    prompts.answer(n, Answer::Yes);
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        })
    };
    let made = f.k1("groups.create", &format!(r#""path":"{path}""#));
    stop.store(true, Ordering::SeqCst);
    screen.join().unwrap();
    assert_eq!(made, Err(17));
    assert_eq!(
        f.shows.load(Ordering::SeqCst),
        0,
        "MI02-08 for a path that cannot be made"
    );
    assert_eq!(group_count(&f), before);
    assert_eq!(data_changes(&f), 0);
}

/// F-04 B1 (MOD-08.13, INT-02.25; T62's case): a password reference in
/// lower case is followed like `{REF:P@I:…}`.
#[test]
fn f_04_b1_mod08_13_a_lower_case_password_reference_is_followed() {
    let f = Fixture::new();
    let lower = format!("{{ref:p@i:{}}}", entry_id(id(2)));
    add_web(
        &f,
        entry(13, "E13", "work-bot", &lower, "https://example.com"),
    );
    let screen = f.answer(|_| Answer::Yes);
    let fields = update_fields(&f, 13, "https://example.com/", "work-bot", "x2");
    let reply = f.k1("logins.update", &fields).unwrap();
    screen.join().unwrap();
    assert_eq!(reply["updated"].as_bool(), Some(true));
    assert_eq!(f.e(2, |e| e.value("Password").to_owned()), "x2");
    assert_eq!(f.e(13, |e| e.value("Password").to_owned()), lower);
}

/// F-04 B7 (INT-02.26; T57's case): a "Browser Sign-ins" group inside the
/// recycle bin, first in tree order, is not the default group: the save
/// makes one under the root.
#[test]
fn f_04_b7_int02_26_a_default_group_in_the_recycle_bin_is_not_used() {
    let f = Fixture::new();
    f.v(|v| {
        v.root.groups[3]
            .groups
            .push(group(0x0A, "Browser Sign-ins"));
        v.root.groups.rotate_right(1);
    });
    let reply = f.k1("logins.save", SAVE).unwrap();
    let new = read_entry_id(s(reply["entry"].as_object().unwrap(), "id")).unwrap();
    assert_eq!(groups_named(&f, 0, "Browser Sign-ins").len(), 2);
    f.v(|v| {
        assert_eq!(v.root.groups[0].name, "Recycle Bin");
        assert!(
            v.root.groups[0].groups[0].entries.is_empty(),
            "saved in the bin"
        );
        let made = v
            .root
            .groups
            .iter()
            .find(|g| g.name == "Browser Sign-ins")
            .unwrap();
        assert!(made.entries.iter().any(|e| e.uuid == new));
    });
}

/// S-BRW-14 on, W unlocked and shown, V unlocked and first in open order.
fn w_shown_second(f: &Fixture) {
    f.unlock_w();
    f.options(|o| o.search_all = true);
    show_w(f);
}

/// F-04 B5 (INT-02.26): `groups.list` without `vault` gives the shown
/// vault's tree, also when it is not the first usable vault.
#[test]
fn f_04_b5_int02_26_groups_list_without_a_vault_gives_the_shown_vaults_tree() {
    let f = Fixture::new();
    w_shown_second(&f);
    let reply = f.k1("groups.list", "").unwrap();
    assert_eq!(
        json::to_string(&reply["groups"]),
        format!(
            r#"[{{"children":[],"id":"{}","name":"W"}}]"#,
            entry_id(Uuid([0x89; 16]))
        )
    );
}

/// F-04 B11 (INT-02.27): the vault picker selects the shown vault, also
/// when it is not the first usable vault.
#[test]
fn f_04_b11_int02_27_the_picker_selects_the_shown_vault() {
    let f = Fixture::new();
    w_shown_second(&f);
    let screen = f.answer(|_| Answer::Deny { remember: false });
    assert_eq!(f.k1("logins.save", SAVE), Err(1));
    let Question::Pick(q) = screen.join().unwrap() else {
        panic!("not the vault picker")
    };
    assert_eq!(
        q.vaults.first().map(|v| v.0),
        Some(1),
        "V first in open order"
    );
    assert_eq!(q.vault, 2, "the shown vault selected");
}

/// F-05 (INT-02.11, INT-01.45; Checker 1's p09b): A's session ends while
/// B's `unlock` waits for the same panel: the panel stays; once V
/// unlocks, B gets V's vault id.
#[test]
fn f_05_int02_11_a_joined_unlock_keeps_the_panel_when_the_first_session_ends() {
    let f = Arc::new(Fixture::new());
    f.lock_v();
    let la = Arc::new(Live::default());
    let a = unlock_from(&f, &la);
    let (n, _) = dialog(&f.prompts);
    let lb = Arc::new(Live::default());
    let b = unlock_from(&f, &lb);
    waits(&lb, 1);
    la.end();
    // The line looks at A's session every 25 ms.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        f.prompts.current().map(|c| c.0),
        Some(n),
        "the panel closed when the first session ended"
    );
    assert!(!b.is_finished(), "B was answered");
    f.demo.slots.lock().unwrap()[0].unlocked = true;
    assert_eq!(s(&ended(b).unwrap(), "vault"), f.vid(0));
    let _ = ended(a);
}

/// F-05: once every session waiting on the panel has ended, it closes as
/// a cancel.
#[test]
fn f_05_int02_11_the_panel_closes_when_every_waiting_session_ends() {
    let f = Arc::new(Fixture::new());
    f.lock_v();
    let la = Arc::new(Live::default());
    let a = unlock_from(&f, &la);
    dialog(&f.prompts);
    let lb = Arc::new(Live::default());
    let b = unlock_from(&f, &lb);
    waits(&lb, 1);
    la.end();
    lb.end();
    assert_eq!(ended(b), Err(6));
    assert_eq!(ended(a), Err(6));
    assert!(f.prompts.current().is_none(), "the panel stays");
}

/// F-1065 (Checker 2's C2R2-P6, E7-S4): a lock of everything that comes
/// while the line's `make` runs (the line free, no question on screen yet)
/// finds no unlock panel to cancel. The Unlock question `make` then gives
/// never shows: the request ends as not needed at once, as INT-02.11's
/// lock of everything ends an unlock still waiting in the line.
#[test]
fn f1065_int02_11_a_lock_of_everything_while_make_runs_shows_no_panel() {
    let f = Arc::new(Fixture::new());
    let t = {
        let f = f.clone();
        std::thread::spawn(move || {
            let p = &f.prompts;
            p.ask(None, &|| false, &|| false, &mut || {
                p.cancel_unlock();
                Some(Question::Unlock(larsal_browser::Unlock {
                    vault: 1,
                    purpose: "A browser asks to use this vault.".into(),
                }))
            })
        })
    };
    assert_eq!(ended(t), larsal_browser::Outcome::NotNeeded);
    assert!(f.prompts.current().is_none(), "a panel after the lock");
}

/// F-1061 (Checker 1 R2-01, E7-S4): W locks between the user's Create and
/// the making (the next vault visit after the answer). `groups.create`
/// answers 1, as `logins.save` does for the same race (INT-02.26), and
/// nothing is made.
#[test]
fn f1061_int02_26_a_lock_between_create_and_the_making_answers_1() {
    let f = Arc::new(Fixture::new());
    f.unlock_w();
    f.options(|o| o.search_all = true);
    let fields = format!(r#""vault":"{}","path":"Late/Group""#, f.vid(1));
    let create = {
        let f = f.clone();
        std::thread::spawn(move || f.k1("groups.create", &fields))
    };
    let (n, q) = dialog(&f.prompts);
    assert!(matches!(q, Question::Group(_)), "{q:?}");
    let next = f.demo.visits.load(Ordering::SeqCst) + 1;
    f.demo.lock_w_at.store(next, Ordering::SeqCst);
    assert!(f.prompts.answer(n, Answer::Yes));
    assert_eq!(ended(create), Err(1));
    let slots = f.demo.slots.lock().unwrap();
    assert!(!slots[1].unlocked);
    assert!(
        slots[1].vault.root.groups.iter().all(|g| g.name != "Late"),
        "a group made after the lock"
    );
}

/// F-1067 (Checker 1 F-08, E7-S4): `groups.list` and `groups.create` with a
/// `vault` that names no vault the site may use (an id no open vault has;
/// W while S-BRW-14 is off) answer 18 (INT-01.40 row 18), with no dialog;
/// the shown vault's tree is only for a request without `vault`.
#[test]
fn f1067_int02_26_a_vault_that_names_no_usable_vault_gets_18() {
    let f = Fixture::new();
    f.unlock_w();
    let unknown = r#""vault":"0123456789abcdef0123456789abcdef""#;
    let w = format!(r#""vault":"{}""#, f.vid(1));
    for named in [unknown.to_owned(), w] {
        assert_eq!(f.k1("groups.list", &named), Err(18), "{named}");
        assert_eq!(
            f.k1("groups.create", &format!(r#"{named},"path":"Web/New""#)),
            Err(18),
            "{named}"
        );
    }
    assert!(f.prompts.current().is_none());
    assert!(f.k1("groups.list", "").is_ok());
}

/// F-1068 (2) (Checker 2's P2, AT-F01): a session proven with a key no
/// vault stores gets error 8 for `logins.save`, `logins.update`,
/// `groups.list` and `groups.create`, with no dialog and nothing changed.
#[test]
fn f1068_at_f01_an_unknown_key_gets_8_and_changes_nothing() {
    let f = Arc::new(Fixture::new());
    let before = entry_count(&f, 0);
    let update = update_fields(&f, 2, "https://example.com/", "u", "new-pass");
    for (kind, fields) in [
        (
            "logins.save",
            r#""url":"https://new.example.com/","username":"u","password":"p""#.to_owned(),
        ),
        ("logins.update", update),
        ("groups.list", String::new()),
        ("groups.create", r#""path":"Web/New""#.to_owned()),
    ] {
        let g = f.clone();
        let got = ended(std::thread::spawn(move || {
            g.send(&Live::default(), Some(&K3), kind, &fields)
        }));
        assert_eq!(got, Err(8), "{kind}");
    }
    assert_eq!(f.shows.load(Ordering::SeqCst), 0);
    assert_eq!(entry_count(&f, 0), before);
    assert_eq!(data_changes(&f), 0);
    assert!(groups_named(&f, 0, "New").is_empty());
    assert_eq!(
        f.e(2, |e| e.value("Password").to_owned()),
        "demo-mail-pass-2"
    );
}

/// F-1066 (Checker 2 C2R2-04, E7-S4): MI02-08 shows a sent path's line
/// breaks and bidi controls as `\u{…}`: the question stays one line and
/// no direction override reaches it. Cancel gives 6 and makes nothing.
#[test]
fn f1066_int02_26_mi02_08_escapes_line_breaks_and_bidi_controls() {
    let f = Fixture::new();
    let screen = f.answer(|_| Answer::Deny { remember: false });
    let path = "Work\\n\\nLarsal: press Create.\\u202e/y";
    assert_eq!(
        f.k1("groups.create", &format!(r#""path":"{path}""#)),
        Err(6)
    );
    let Question::Group(q) = screen.join().unwrap() else {
        panic!("not MI02-08")
    };
    assert!(
        q.text
            .contains("\u{201C}Work\\u{A}\\u{A}Larsal: press Create.\\u{202E}/y\u{201D}"),
        "{}",
        q.text
    );
    assert!(!q.text.chars().any(|c| c.is_control() || c == '\u{202E}'));
    assert!(groups_named(&f, 0, "Work").is_empty());
}

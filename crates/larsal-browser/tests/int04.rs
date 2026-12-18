//! INT-04's cases on the vault side (story E7-S5): `passkey.create` and
//! `passkey.get` through [`VaultSide`], as INT-01's test client sends them.
//! No browser and no socket: requests go straight to the vault side over the
//! card's demo vaults V (password `demo-pass`) and W (`demo-pass-w`); a
//! scripted answerer thread answers the dialogs through [`Prompts`] as the
//! screen does; a fake clock drives the dialog times; a key hook fixes and
//! counts the key pairs and signatures (INT-04, Test cases). The password
//! check here is the test double's: Larsal's own check (APP-06.31) is
//! larsal-ffi's and larsal-format's, tested there. Demo data only.

use larsal_browser::{
    Answer, Bridge, Changed, Live, OpenVault, Options, Prompts, Question, Request, Route,
    SharedHandler, Typed, VaultSide, Vaults, Verified, entry_id, vault_id,
};
use larsal_crypto::base64::{self, Form};
use larsal_crypto::bridge::{self, Secret};
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_crypto::sign::PasskeyKey;
use larsal_crypto::sign::passkey_hook;
use larsal_model::json::{self, Map, Value};
use larsal_model::{CustomDataItem, Entry, Field, Group, Time, Uuid, Vault};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

const KEY: [u8; 32] = [1; 32];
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

const K1: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFO0mBiERh5J1d0+Z\nGtQqZRub8OxZ2f2ES/PiR8GdzBmhRANCAAS6B148QyqG2wZnYQS6trlr6Z5GLMH8\nQrizCy9u7t9LQw48eo88I5vZRshTQUzcJGCcuQ5FKOfhfj447uQxVgK7\n-----END PRIVATE KEY-----\n";
const K2: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJz4DANKB5wE/aun9YNvMxcb01J08p7XHSBBA11G5GlI\n-----END PRIVATE KEY-----\n";
const C1: &str = "oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3uLm6u7y9vr8";
const C2: &str = "wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t8";
const K1_SEC1: &str = "04BA075E3C432A86DB06676104BAB6B96BE99E462CC1FC42B8B30B2F6EEEDF4B430E3C7A8F3C239BD946C853414CDC24609CB90E4528E7E17E3E38EEE4315602BB";

const RP: &str = "KPEX_PASSKEY_RELYING_PARTY";
const CRED: &str = "KPEX_PASSKEY_CREDENTIAL_ID";
const HANDLE: &str = "KPEX_PASSKEY_USER_HANDLE";
const PEM: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
const BE: &str = "KPEX_PASSKEY_FLAG_BE";
const BS: &str = "KPEX_PASSKEY_FLAG_BS";

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn time(secs: i64) -> Time {
    Time::from_unix(secs).unwrap()
}

fn item(key: &str, value: &str) -> CustomDataItem {
    CustomDataItem {
        key: key.into(),
        value: SecretString::new(value.into()),
        last_modified: None,
        unknown: Vec::new(),
    }
}

fn set(e: &mut Entry, name: &str, value: &str, protected: bool) {
    e.set_field(
        name.into(),
        Field {
            value: SecretString::new(value.into()),
            protected,
        },
    );
}

fn id(n: u8) -> Uuid {
    Uuid([n; 16])
}

fn gid(n: u8) -> Uuid {
    Uuid([0x80 | n; 16])
}

fn group(n: u8, name: &str) -> Group {
    Group::new(gid(n), name.into(), time(T - 86_400 * 30))
}

fn entry(n: u8, title: &str, user: &str, pass: &str, url: &str) -> Entry {
    let mut e = Entry::new(id(n), time(T - 86_400 * 30));
    set(&mut e, "Title", title, false);
    set(&mut e, "UserName", user, false);
    set(&mut e, "Password", pass, true);
    set(&mut e, "URL", url, false);
    e
}

#[allow(clippy::too_many_arguments)]
fn passkey(
    e: &mut Entry,
    rp: &str,
    user: &str,
    cred: &str,
    handle: &str,
    key: &str,
    flags: Option<(&str, &str)>,
) {
    set(e, RP, rp, false);
    set(e, "KPEX_PASSKEY_USERNAME", user, false);
    set(e, CRED, cred, true);
    set(e, HANDLE, handle, true);
    set(e, PEM, key, true);
    if let Some((be, bs)) = flags {
        set(e, BE, be, false);
        set(e, BS, bs, false);
    }
    e.set_tags(vec!["Passkey".into()]);
}

fn associate(v: &mut Vault, name: &str, key: &[u8; 32]) {
    let b = base64::encode(Form::Padded, key);
    let prefix = String::from_utf8(PREFIX.to_vec()).unwrap();
    v.meta
        .custom_data
        .items
        .push(item(&format!("{prefix}{name}"), &b));
}

/// Demo vault V of INT-04's test cases: Root with P1 and L1, Work with P2,
/// and a recycle bin.
fn vault_v() -> Vault {
    let mut root = group(0, "Root");
    let mut p1 = entry(1, "Example (Passkey)", "alice", "", "https://example.com");
    passkey(
        &mut p1,
        "example.com",
        "alice",
        C1,
        "ZGVtby11c2VyLTE",
        K1,
        Some(("1", "1")),
    );
    root.entries.push(p1);
    root.entries.push(entry(
        2,
        "Login only",
        "",
        "pw-demo",
        "https://login.example.com",
    ));
    let mut work = group(1, "Work");
    let mut p2 = entry(3, "Shop (Passkey)", "bob", "", "https://shop.example");
    passkey(
        &mut p2,
        "shop.example",
        "bob",
        C2,
        "ZGVtby11c2VyLTI",
        K2,
        None,
    );
    work.entries.push(p2);
    let bin = group(4, "Recycle Bin");
    let bin_id = bin.uuid;
    root.groups = vec![work, bin];
    let mut v = Vault::new(root, time(T - 86_400 * 30));
    v.meta.name = "V".into();
    v.meta.recycle_bin = Some(bin_id);
    associate(&mut v, "demo", &KEY);
    v
}

/// Demo vault W: its root holds no entry.
fn vault_w() -> Vault {
    let root = Group::new(Uuid([0x90; 16]), "Root".into(), time(T - 86_400 * 30));
    let mut v = Vault::new(root, time(T - 86_400 * 30));
    v.meta.name = "W".into();
    associate(&mut v, "demo", &KEY);
    v
}

struct Slot {
    id: u64,
    shown: bool,
    unlocked: bool,
    vault: Vault,
    /// The password the double's check takes; empty: none (a key file only).
    password: String,
    /// MOD-12.10: the credentials changed and were not saved.
    changed: bool,
    changes: Vec<Changed>,
}

/// What the double saw, in order (INT-04.57's merge test).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seen {
    WithVerify(usize),
    Held(usize),
    Stored(usize),
    Merged,
}

type Hook = Box<dyn FnMut(&Arc<Demo>) + Send>;

/// A change to the open vaults while a dialog shows.
type Change = Box<dyn FnMut(&mut Vec<Slot>) + Send>;

/// A change to V before a request.
type Setup = Box<dyn Fn(&mut Vault)>;

/// Larsal's open vaults for the tests.
struct Demo {
    me: OnceLock<Weak<Demo>>,
    slots: Mutex<Vec<Slot>>,
    options: Mutex<Options>,
    kdf: AtomicUsize,
    /// Calls of `can_verify`: a request that reaches it takes its place in
    /// the line next, with no step between (INT-04.40 step 5, then 6).
    checks: AtomicUsize,
    visits: AtomicUsize,
    seen: Mutex<Vec<Seen>>,
    /// Runs in [`Vaults::held`].
    hook: Mutex<Option<Hook>>,
    /// Runs on every verify, before the check: the test changes V while
    /// the panel shows (INT-04.57's runs).
    on_verify: Mutex<Option<Change>>,
    /// The next verify's security key problem (APP-06 T72): Larsal's line
    /// for it, given once instead of a check; no KDF runs.
    problem: Mutex<Option<String>>,
    /// A merge thread: it tried the vault and found it held, or applied.
    tried: (Mutex<bool>, Condvar),
}

impl Demo {
    fn arc(&self) -> Arc<Demo> {
        self.me.get().unwrap().upgrade().unwrap()
    }

    /// A merge on vault `id` from another thread, as MOD-11's would: it
    /// waits for the vault like any change does. Signals once it found the
    /// vault held, or applied.
    fn merge(
        self: &Arc<Self>,
        id: u64,
        f: impl FnOnce(&mut Vault) + Send + 'static,
    ) -> std::thread::JoinHandle<()> {
        let demo = Arc::clone(self);
        std::thread::spawn(move || {
            let mut slots = match demo.slots.try_lock() {
                Ok(slots) => slots,
                Err(_) => {
                    *demo.tried.0.lock().unwrap() = true;
                    demo.tried.1.notify_all();
                    demo.slots.lock().unwrap()
                }
            };
            let s = slots.iter_mut().find(|s| s.id == id).unwrap();
            f(&mut s.vault);
            demo.seen.lock().unwrap().push(Seen::Merged);
            drop(slots);
            *demo.tried.0.lock().unwrap() = true;
            demo.tried.1.notify_all();
        })
    }

    fn wait_tried(&self) {
        let mut tried = self.tried.0.lock().unwrap();
        while !*tried {
            tried = self.tried.1.wait(tried).unwrap();
        }
    }
}

impl Vaults for Demo {
    fn list(&self) -> Vec<OpenVault> {
        self.slots
            .lock()
            .unwrap()
            .iter()
            .map(|s| OpenVault {
                id: s.id,
                name: format!("vault-{}", s.id),
                shown: s.shown,
                unlocked: s.unlocked,
            })
            .collect()
    }
    fn with(&self, id: u64, f: &mut dyn FnMut(&mut Vault, &str) -> Changed) -> bool {
        let mut slots = self.slots.lock().unwrap();
        let visit = self.visits.fetch_add(1, Ordering::SeqCst) + 1;
        let Some(s) = slots.iter_mut().find(|s| s.id == id && s.unlocked) else {
            return false;
        };
        let c = f(&mut s.vault, "/tmp/demo");
        if c == Changed::Data {
            self.seen.lock().unwrap().push(Seen::Stored(visit));
        }
        s.changes.push(c);
        true
    }
    fn with_verify(&self, id: u64, f: &mut dyn FnMut(&mut Vault, &str, bool) -> Changed) -> bool {
        let mut slots = self.slots.lock().unwrap();
        let visit = self.visits.fetch_add(1, Ordering::SeqCst) + 1;
        self.seen.lock().unwrap().push(Seen::WithVerify(visit));
        let Some(s) = slots.iter_mut().find(|s| s.id == id && s.unlocked) else {
            return false;
        };
        let ready = !s.password.is_empty() && !s.changed;
        let c = f(&mut s.vault, "/tmp/demo", ready);
        if c == Changed::Data {
            self.seen.lock().unwrap().push(Seen::Stored(visit));
        }
        s.changes.push(c);
        true
    }
    fn options(&self) -> Options {
        *self.options.lock().unwrap()
    }
    fn now(&self) -> Time {
        time(T)
    }
    fn computer(&self) -> String {
        "Test Mac".into()
    }
    fn notify(&self, _: &str) {}
    fn lock(&self, id: u64) {
        let mut slots = self.slots.lock().unwrap();
        if let Some(s) = slots.iter_mut().find(|s| s.id == id) {
            s.unlocked = false;
        }
    }
    fn fetch_icon(&self, _: u64, _: Uuid) {}
    fn can_verify(&self, id: u64) -> bool {
        self.checks.fetch_add(1, Ordering::SeqCst);
        self.slots
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.id == id && s.unlocked && !s.password.is_empty() && !s.changed)
    }
    fn verify(&self, id: u64, password: &SecretString) -> Verified {
        let mut slots = self.slots.lock().unwrap();
        if let Some(f) = self.on_verify.lock().unwrap().as_mut() {
            f(&mut slots);
        }
        let Some(s) = slots.iter().find(|s| s.id == id && s.unlocked) else {
            return Verified::Cannot;
        };
        if s.password.is_empty() || s.changed {
            return Verified::Cannot;
        }
        if let Some(line) = self.problem.lock().unwrap().take() {
            return Verified::Problem(line);
        }
        self.kdf.fetch_add(1, Ordering::SeqCst);
        if password.expose() == s.password {
            Verified::Match
        } else {
            Verified::Wrong
        }
    }
    fn held(&self, _id: u64) {
        let visit = self.visits.load(Ordering::SeqCst);
        self.seen.lock().unwrap().push(Seen::Held(visit));
        let hook = self.hook.lock().unwrap().take();
        if let Some(mut hook) = hook {
            hook(&self.arc());
        }
    }
}

/// The key hook: fixed keys and credential ids, and counts (INT-04, Test
/// cases: "A hook counts the key pairs made and the signatures computed").
/// It is larsal-crypto's test-only `passkey_hook` (feature
/// `test-passkey-keys`, lead ruling (3)), one per process, so the fixtures
/// that set it run one at a time ([`Turn`]).
#[derive(Default)]
struct Keys {
    made: AtomicUsize,
    signed: AtomicUsize,
    key: Mutex<Option<String>>,
    id: Mutex<Option<[u8; 32]>>,
    log: Arc<Mutex<Vec<String>>>,
}

impl passkey_hook::Hook for Keys {
    fn make(&self) -> Option<String> {
        self.made.fetch_add(1, Ordering::SeqCst);
        self.log.lock().unwrap().push("make".into());
        self.key.lock().unwrap().clone()
    }
    fn credential_id(&self) -> Option<[u8; 32]> {
        *self.id.lock().unwrap()
    }
    fn sign(&self) {
        self.signed.fetch_add(1, Ordering::SeqCst);
        self.log.lock().unwrap().push("sign".into());
    }
}

/// One fixture at a time holds the key hook: taken in [`Fixture::new`],
/// given back (and the hook removed) when the fixture drops, a failed test
/// included.
struct Turn;

static TURN: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

impl Turn {
    fn take(keys: Arc<Keys>) -> Self {
        let mut busy = TURN
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *busy {
            busy = TURN
                .1
                .wait(busy)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *busy = true;
        passkey_hook::set(Some(keys));
        Self
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        passkey_hook::set(None);
        *TURN
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = false;
        TURN.1.notify_one();
    }
}

struct Fixture {
    demo: Arc<Demo>,
    prompts: Arc<Prompts>,
    side: VaultSide,
    keys: Arc<Keys>,
    added: Arc<AtomicU64>,
    /// How often the line asked the screen to read again.
    reads: Arc<AtomicUsize>,
    live: Live,
    /// Last, so it drops after everything else the test held.
    _turn: Turn,
}

impl Fixture {
    /// V shown and unlocked; W open but locked.
    fn new() -> Self {
        let demo = Arc::new(Demo {
            me: OnceLock::new(),
            slots: Mutex::new(vec![
                Slot {
                    id: 1,
                    shown: true,
                    unlocked: true,
                    vault: vault_v(),
                    password: "demo-pass".into(),
                    changed: false,
                    changes: Vec::new(),
                },
                Slot {
                    id: 2,
                    shown: false,
                    unlocked: false,
                    vault: vault_w(),
                    password: "demo-pass-w".into(),
                    changed: false,
                    changes: Vec::new(),
                },
            ]),
            options: Mutex::new(Options::default()),
            kdf: AtomicUsize::new(0),
            checks: AtomicUsize::new(0),
            visits: AtomicUsize::new(0),
            seen: Mutex::default(),
            hook: Mutex::default(),
            on_verify: Mutex::default(),
            problem: Mutex::default(),
            tried: (Mutex::new(false), Condvar::new()),
        });
        demo.me.set(Arc::downgrade(&demo)).ok();
        let added = Arc::new(AtomicU64::new(0));
        let start = Instant::now();
        let clock_added = added.clone();
        let reads = Arc::new(AtomicUsize::new(0));
        let read = reads.clone();
        let prompts = Arc::new(Prompts::new(
            Arc::new(move || start + Duration::from_secs(clock_added.load(Ordering::SeqCst))),
            Box::new(move || {
                read.fetch_add(1, Ordering::SeqCst);
            }),
        ));
        let keys = Arc::new(Keys::default());
        let turn = Turn::take(keys.clone());
        let side = VaultSide::new(demo.clone(), prompts.clone());
        Self {
            demo,
            prompts,
            side,
            keys,
            added,
            reads,
            live: Live::default(),
            _turn: turn,
        }
    }

    fn options(&self, f: impl FnOnce(&mut Options)) {
        f(&mut self.demo.options.lock().unwrap());
    }

    fn slot<R>(&self, n: usize, f: impl FnOnce(&mut Slot) -> R) -> R {
        f(&mut self.demo.slots.lock().unwrap()[n])
    }

    fn v<R>(&self, f: impl FnOnce(&mut Vault) -> R) -> R {
        self.slot(0, |s| f(&mut s.vault))
    }

    fn e<R>(&self, n: u8, f: impl FnOnce(&mut Entry) -> R) -> R {
        self.v(|v| find(v, id(n)).map(f).unwrap())
    }

    fn vid(&self, n: usize) -> String {
        self.slot(n, |s| vault_id(&s.vault))
    }

    fn unlock_w(&self) {
        self.slot(1, |s| s.unlocked = true);
    }

    fn key(&self, pem: &str) {
        *self.keys.key.lock().unwrap() = Some(pem.into());
    }

    fn cred_id(&self, id: [u8; 32]) {
        *self.keys.id.lock().unwrap() = Some(id);
    }

    fn made(&self) -> usize {
        self.keys.made.load(Ordering::SeqCst)
    }

    fn signed(&self) -> usize {
        self.keys.signed.load(Ordering::SeqCst)
    }

    fn send_on(&self, live: &Live, kind: &str, content: &Map) -> Result<Map, u8> {
        let mut content = content.clone();
        content.insert("type".into(), kind.into());
        content.insert("req".into(), 7u64.into());
        let text = json::to_string(&Value::Object(content));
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
            identity: Some(&KEY),
            session: live,
            keys: (&APP, &CLIENT),
        };
        self.side.handle(&request)
    }

    fn create(&self, content: &Map) -> Result<Map, u8> {
        self.send_on(&self.live, "passkey.create", content)
    }

    fn get(&self, content: &Map) -> Result<Map, u8> {
        self.send_on(&self.live, "passkey.get", content)
    }

    fn place(&self, slot: usize, member: &str, value: &str) -> Value {
        obj(&format!(
            r#"{{"vault":"{}","{member}":"{value}"}}"#,
            self.vid(slot)
        ))
    }

    /// A1 with `entry` P1.
    fn a1(&self) -> Map {
        let mut a = a1();
        a.insert("entry".into(), self.place(0, "id", &entry_id(id(1))));
        a
    }

    /// The answerer: `script` answers each new dialog, or leaves it open
    /// (`None`). Every dialog it saw is logged, in order.
    fn screen(
        &self,
        mut script: impl FnMut(&Question) -> Option<Answer> + Send + 'static,
    ) -> Screen {
        let prompts = self.prompts.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let halt = stop.clone();
        let log = self.keys.log.clone();
        let thread = std::thread::spawn(move || {
            let mut seen: Vec<(u64, Question)> = Vec::new();
            while !halt.load(Ordering::SeqCst) {
                // The verify panel while Rust checks takes no answer.
                if let Some((n, q)) = prompts.current()
                    && kind(&q) != "busy"
                    && !seen.iter().any(|(m, p)| *m == n && *p == q)
                {
                    log.lock().unwrap().push(kind(&q).into());
                    seen.push((n, q.clone()));
                    if let Some(a) = script(&q) {
                        prompts.answer(n, a);
                    }
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            seen.into_iter().map(|(_, q)| q).collect()
        });
        Screen { stop, thread }
    }

    /// The default answerer: Create at the group question, the vault's own
    /// password in the verify panel; nothing else by itself.
    fn confirm(&self) -> Screen {
        self.screen(confirm)
    }

    fn log(&self) -> Vec<String> {
        self.keys.log.lock().unwrap().clone()
    }

    /// Moves the fake clock.
    fn wait(&self, secs: u64) {
        self.added.fetch_add(secs, Ordering::SeqCst);
    }

    /// Waits (real time, bounded) until the dialog on screen is `kind`.
    fn until_shown(&self, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.prompts.current().is_none_or(|(_, q)| kind(&q) != what) {
            assert!(Instant::now() < deadline, "no {what} came");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

struct Screen {
    stop: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<Vec<Question>>,
}

impl Screen {
    fn done(self) -> Vec<Question> {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.join().unwrap()
    }
}

fn kind(q: &Question) -> &'static str {
    match q {
        Question::Notice(_) => "notice",
        Question::Overwrite(_) => "overwrite",
        Question::Group(_) => "group",
        Question::Pick(_) => "pick",
        Question::Verify(v) if v.busy => "busy",
        Question::Verify(_) => "verify",
        _ => "other",
    }
}

fn password(q: &Question) -> Option<Answer> {
    let Question::Verify(v) = q else { return None };
    let pass = match v.vault {
        1 => "demo-pass",
        2 => "demo-pass-w",
        _ => "",
    };
    Some(Answer::Password(Typed::new(SecretString::from(pass))))
}

fn confirm(q: &Question) -> Option<Answer> {
    match q {
        Question::Group(_) => Some(Answer::Yes),
        Question::Verify(_) => password(q),
        _ => None,
    }
}

fn typed(text: &str) -> Answer {
    Answer::Password(Typed::new(SecretString::from(text)))
}

fn find(v: &mut Vault, id: Uuid) -> Option<&mut Entry> {
    let mut stack = vec![&mut v.root];
    while let Some(g) = stack.pop() {
        if let Some(i) = g.entries.iter().position(|e| e.uuid == id) {
            return g.entries.get_mut(i);
        }
        stack.extend(g.groups.iter_mut());
    }
    None
}

fn group_of(v: &Vault, id: Uuid) -> Option<Uuid> {
    let mut stack = vec![&v.root];
    while let Some(g) = stack.pop() {
        if g.entries.iter().any(|e| e.uuid == id) {
            return Some(g.uuid);
        }
        stack.extend(g.groups.iter());
    }
    None
}

fn move_entry(v: &mut Vault, id: Uuid, to: Uuid) {
    let mut taken = None;
    let mut stack = vec![&mut v.root];
    while let Some(g) = stack.pop() {
        if let Some(i) = g.entries.iter().position(|e| e.uuid == id) {
            taken = Some(g.entries.remove(i));
            break;
        }
        stack.extend(g.groups.iter_mut());
    }
    let e = taken.unwrap();
    let mut stack = vec![&mut v.root];
    while let Some(g) = stack.pop() {
        if g.uuid == to {
            g.entries.push(e);
            return;
        }
        stack.extend(g.groups.iter_mut());
    }
    panic!("no group");
}

fn group_mut(v: &mut Vault, id: Uuid) -> &mut Group {
    let mut stack = vec![&mut v.root];
    while let Some(g) = stack.pop() {
        if g.uuid == id {
            return g;
        }
        stack.extend(g.groups.iter_mut());
    }
    panic!("no group");
}

fn all_entries(v: &Vault) -> Vec<Uuid> {
    let mut out = Vec::new();
    let mut stack = vec![&v.root];
    while let Some(g) = stack.pop() {
        out.extend(g.entries.iter().map(|e| e.uuid));
        stack.extend(g.groups.iter());
    }
    out
}

fn obj(text: &str) -> Value {
    json::from_str(text).unwrap()
}

/// Request R1 (register) of the card, target {}.
fn r1() -> Map {
    let Value::Object(m) = obj(
        r#"{"origin":"https://example.com","target":{},"public_key":{
        "challenge":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        "rp":{"id":"example.com","name":"Example"},
        "user":{"id":"ZGVtby11c2VyLTM","name":"carol"},
        "pubKeyCredParams":[{"type":"public-key","alg":-7}],
        "excludeCredentials":[],"timeout":60000}}"#,
    ) else {
        unreachable!()
    };
    m
}

/// Request A1 (get) of the card, without `entry`.
fn a1() -> Map {
    let Value::Object(m) = obj(&format!(
        r#"{{"origin":"https://example.com","public_key":{{
        "challenge":"EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8","rpId":"example.com",
        "allowCredentials":[{{"id":"{C1}","type":"public-key","transports":["internal"]}}],
        "userVerification":"required","timeout":60000}}}}"#
    )) else {
        unreachable!()
    };
    m
}

fn pk(m: &mut Map) -> &mut Map {
    match m.get_mut("public_key") {
        Some(Value::Object(p)) => p,
        _ => panic!("no public_key"),
    }
}

fn with_pk(mut m: Map, key: &str, value: Value) -> Map {
    pk(&mut m).insert(key.into(), value);
    m
}

fn with(mut m: Map, key: &str, value: Value) -> Map {
    m.insert(key.into(), value);
    m
}

fn without_pk(mut m: Map, key: &str) -> Map {
    pk(&mut m).remove(key);
    m
}

/// The code inside `response`, if any.
fn code(reply: &Result<Map, u8>) -> Option<u64> {
    reply
        .as_ref()
        .ok()?
        .get("response")?
        .get("errorCode")?
        .as_u64()
}

fn credential(reply: &Result<Map, u8>) -> &Map {
    let response = reply.as_ref().unwrap().get("response").unwrap();
    assert!(
        response.get("errorCode").is_none(),
        "an error: {response:?}"
    );
    response.as_object().unwrap()
}

fn member<'a>(c: &'a Map, path: &[&str]) -> &'a Value {
    let mut v = c.get(path[0]).unwrap();
    for p in &path[1..] {
        v = v.get(p).unwrap();
    }
    v
}

fn bytes(c: &Map, path: &[&str]) -> Vec<u8> {
    base64::decode(Form::Url, member(c, path).as_str().unwrap()).unwrap()
}

/// The authenticator data's flags byte.
fn flags(c: &Map) -> u8 {
    bytes(c, &["response", "authenticatorData"])[32]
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

    fn fired(self) -> bool {
        self.done.store(true, Ordering::SeqCst);
        self.thread.join().unwrap()
    }
}

/// The new entry of a registration in vault `slot` (one not in the demo).
fn new_entry(f: &Fixture, slot: usize, before: &[Uuid]) -> (Uuid, Uuid) {
    f.slot(slot, |s| {
        let id = all_entries(&s.vault)
            .into_iter()
            .find(|e| !before.contains(e))
            .expect("a new entry");
        (id, group_of(&s.vault, id).unwrap())
    })
}

// ---------------------------------------------------------------------------
// Step (b): request checks and errors, before any prompt.

#[test]
fn t15_t17_int04_9_origin_gate_boxed_25() {
    let f = Fixture::new();
    for origin in ["http://example.com", "https://example.com/path", ""] {
        assert_eq!(
            f.get(&with(f.a1(), "origin", origin.into())),
            Err(25),
            "{origin}"
        );
    }
    assert_eq!(
        f.create(&with(r1(), "origin", "http://example.com".into())),
        Err(25)
    );
    assert_eq!(f.made() + f.signed(), 0);
}

/// Bytes from tools that are not Larsal's code (lead ruling (4), R2-8):
/// the RP ID hash of localhost, E7-S5 run 2's proof/r2/independent/rp_hashes.sh
/// (/usr/bin/openssl and Python's hashlib; rp_hashes.out).
#[test]
fn t16_int04_9_localhost_with_s_brw_19() {
    let f = Fixture::new();
    f.v(|v| {
        let mut p3 = entry(5, "Local (Passkey)", "dev", "", "http://localhost:8080");
        passkey(
            &mut p3,
            "localhost",
            "dev",
            "AQID",
            "ZGV2",
            K1,
            Some(("1", "1")),
        );
        v.root.entries.push(p3);
    });
    let a = without_pk(
        with(f.a1(), "origin", "http://localhost:8080".into()),
        "rpId",
    );
    let a = with_pk(a, "allowCredentials", obj("[]"));
    let a = with(a, "entry", f.place(0, "id", &entry_id(id(5))));
    assert_eq!(f.get(&a), Err(25), "S-BRW-19 off");
    f.options(|o| o.passkeys_localhost = true);
    let screen = f.confirm();
    let reply = f.get(&a);
    screen.done();
    let c = credential(&reply);
    assert_eq!(
        &bytes(c, &["response", "authenticatorData"])[..32],
        &hex("49960DE5880E8C687434170F6476605B8FE4AEB9A28632C7995CF3BA831D9763")[..]
    );
}

/// Bytes from tools that are not Larsal's code (lead ruling (4), R2-8):
/// the RP ID hash of xn--bcher-kva.example, E7-S5 run 2's proof/r2/independent/rp_hashes.sh
/// (/usr/bin/openssl and Python's hashlib; rp_hashes.out).
#[test]
fn t18_t19_int04_10_effective_domain() {
    let f = Fixture::new();
    let a = without_pk(with(f.a1(), "origin", "https://127.0.0.1".into()), "rpId");
    assert_eq!(code(&f.get(&a)), Some(27));
    // T19: a punycode host is accepted as the RP ID.
    let screen = f.confirm();
    let reply = f.create(&without_pk(
        with(r1(), "origin", "https://xn--bcher-kva.example".into()),
        "rp",
    ));
    screen.done();
    let c = credential(&reply);
    let data = bytes(c, &["response", "authenticatorData"]);
    assert_eq!(
        data[..32],
        hex("970CA6B73EAF2630A6B8D6AA59F106433BBE80B15E3F9D427AF4363E5BCE4436")[..]
    );
}

/// Bytes from tools that are not Larsal's code (lead ruling (4), R2-8):
/// the RP ID hash of example.com, E7-S5 run 1's proof/independent/webauthn_bytes.py
/// and openssl_checks.sh, and E7-S5 run 2's proof/r2/independent/rp_hashes.sh
/// (/usr/bin/openssl and Python's hashlib; rp_hashes.out).
#[test]
fn t20_int04_11_parent_rp_id_signs() {
    let f = Fixture::new();
    let screen = f.confirm();
    let reply = f.get(&with(f.a1(), "origin", "https://www.example.com".into()));
    screen.done();
    let c = credential(&reply);
    assert_eq!(
        bytes(c, &["response", "authenticatorData"])[..32],
        hex("A379A6F6EEAFB9A55E378C118034E2751E682FAB9F2D30AB13D2125586CE1947")[..]
    );
}

/// Bytes from tools that are not Larsal's code (lead ruling (4), R2-8):
/// the RP ID hash of example.com, E7-S5 run 1's proof/independent/webauthn_bytes.py
/// and openssl_checks.sh, and E7-S5 run 2's proof/r2/independent/rp_hashes.sh
/// (/usr/bin/openssl and Python's hashlib; rp_hashes.out).
#[test]
fn t21_t22_t23_int04_11_rp_id_rules() {
    let f = Fixture::new();
    for rp in ["com", "another.com", "example.com."] {
        let r = with_pk(
            r1(),
            "rp",
            obj(&format!(r#"{{"id":"{rp}","name":"Example"}}"#)),
        );
        assert_eq!(code(&f.create(&r)), Some(28), "{rp}");
    }
    let r = with_pk(
        with(r1(), "origin", "https://demo.github.io".into()),
        "rp",
        obj(r#"{"id":"github.io","name":"Demo"}"#),
    );
    assert_eq!(code(&f.create(&r)), Some(28), "a public suffix");
    let screen = f.confirm();
    let r = with_pk(
        with(r1(), "origin", "https://app.demo.github.io".into()),
        "rp",
        obj(r#"{"id":"demo.github.io","name":"Demo"}"#),
    );
    let reply = f.create(&r);
    // T23: the lower-case form is used and stored.
    let before = f.v(|v| all_entries(v));
    let r = with_pk(r1(), "rp", obj(r#"{"id":"Example.COM","name":"Example"}"#));
    let upper = f.create(&r);
    screen.done();
    credential(&reply);
    let c = credential(&upper);
    assert_eq!(
        bytes(c, &["response", "authenticatorData"])[..32],
        hex("A379A6F6EEAFB9A55E378C118034E2751E682FAB9F2D30AB13D2125586CE1947")[..]
    );
    let (made, _) = new_entry(&f, 0, &before);
    assert_eq!(
        f.v(|v| find(v, made).unwrap().value(RP).to_owned()),
        "example.com"
    );
}

#[test]
fn t24_t25_int04_12_challenge() {
    let f = Fixture::new();
    let short = with_pk(r1(), "challenge", "AAECAwQFBgcICQo".into());
    assert_eq!(code(&f.create(&short)), Some(32));
    assert!(f.prompts.current().is_none());
    let a = with_pk(f.a1(), "challenge", "abc\"def0123456789".into());
    assert_eq!(code(&f.get(&a)), Some(32));
    let screen = f.confirm();
    let ok = f.create(&with_pk(r1(), "challenge", "AAECAwQFBgcICQoL".into()));
    screen.done();
    credential(&ok);
}

#[test]
fn t26_int04_13_user_id() {
    let f = Fixture::new();
    let user = |b64: &str| {
        with_pk(
            r1(),
            "user",
            obj(&format!(r#"{{"id":"{b64}","name":"carol"}}"#)),
        )
    };
    assert_eq!(code(&f.create(&user(""))), Some(33));
    let b65 = base64::encode(Form::Url, &[7u8; 65]);
    assert_eq!(code(&f.create(&user(&b65))), Some(33));
    assert_eq!(code(&f.create(&user("ab=c"))), Some(33));
    let screen = f.confirm();
    let ok = f.create(&user(&base64::encode(Form::Url, &[7u8; 64])));
    screen.done();
    credential(&ok);
}

/// Bytes from tools that are not Larsal's code (lead ruling (4), R2-8),
/// scripts and output in E7-S5 run 1's proof/independent/: webauthn_bytes.py
/// (Python standard library: the RS256 COSE key's head, tail and length,
/// 272 where the card says 271).
#[test]
fn t27_t28_int04_14_algorithms() {
    let f = Fixture::new();
    let params = |p: &str| with_pk(r1(), "pubKeyCredParams", obj(p));
    assert_eq!(
        code(&f.create(&params(r#"[{"type":"public-key","alg":-35}]"#))),
        Some(29)
    );
    let screen = f.confirm();
    let es = f.create(&params("[]"));
    let ed = f.create(&params(
        r#"[{"type":"private-key","alg":-7},{"type":"public-key","alg":-8}]"#,
    ));
    let rs = f.create(&params(
        r#"[{"type":"public-key","alg":-257},{"type":"public-key","alg":-7}]"#,
    ));
    screen.done();
    assert_eq!(
        member(credential(&es), &["response", "publicKeyAlgorithm"]).as_i64(),
        Some(-7)
    );
    let ed = credential(&ed);
    assert_eq!(
        member(ed, &["response", "publicKeyAlgorithm"]).as_i64(),
        Some(-8)
    );
    assert_eq!(bytes(ed, &["response", "authenticatorData"]).len(), 87 + 42);
    let rs = credential(&rs);
    assert_eq!(
        member(rs, &["response", "publicKeyAlgorithm"]).as_i64(),
        Some(-257)
    );
    // The card says 271 (card error, proposed-cards.md): INT-04.35's bytes are 272.
    let data = bytes(rs, &["response", "authenticatorData"]);
    assert_eq!(data.len(), 87 + 272);
    assert_eq!(
        bytes(rs, &["response", "attestationObject"])[28..31],
        [0x59, 0x01, 0x67]
    );
    assert_eq!(bytes(rs, &["response", "publicKey"]).len(), 294);
}

/// R2-3 (C1-03, lead ruling (12)): an RS256 registration makes its key pair
/// only after the verify panel passed, and only one: a Cancel in the panel
/// makes none (Checker 1's mutant CM5, a key pair made before the panel);
/// a pass makes exactly one, after the panel (CM8, a key pair made twice).
#[test]
fn r2_3_rs256_key_pair_only_after_the_panel_and_once() {
    let f = Fixture::new();
    let r = with_pk(
        r1(),
        "pubKeyCredParams",
        obj(r#"[{"type":"public-key","alg":-257}]"#),
    );
    let screen = f.screen(|q| match q {
        Question::Group(_) => Some(Answer::Yes),
        Question::Verify(_) => Some(Answer::Deny { remember: false }),
        _ => None,
    });
    assert_eq!(code(&f.create(&r)), Some(22));
    screen.done();
    assert_eq!(f.made(), 0, "no key pair without the pass");
    let log = f.log().len();
    let screen = f.confirm();
    let reply = f.create(&r);
    screen.done();
    assert_eq!(
        member(credential(&reply), &["response", "publicKeyAlgorithm"]).as_i64(),
        Some(-257)
    );
    assert_eq!(f.made(), 1, "one key pair");
    assert_eq!(
        f.log()[log..],
        ["group", "verify", "make"],
        "after the panel"
    );
}

/// R2-3: a sign-in with an RS256 passkey: a Cancel in the panel signs
/// nothing; a pass signs once, after the panel (Checker 1's mutant CM6, a
/// signature made twice), flags `1D`, and the 256-byte signature verifies
/// as `rsa-sha2-256` (PKCS#1 v1.5 with SHA-256, RS256's scheme) with the
/// modulus of the registration's COSE key (INT-04.35), through larsal-crypto
/// ssh.rs's `verify`.
/// Bytes from tools that are not Larsal's code (lead ruling (4), R2-8):
/// the RS256 COSE key's head `A4 01 03 03 39 01 00 20 59 01 00` and the
/// flags `1D`, E7-S5 run 1's proof/independent/webauthn_bytes.py (COSE RS256
/// head, flags T56). The signature itself is checked with larsal-crypto's
/// `ssh::verify` (the vendored rsa crate), not by a tool outside the
/// workspace.
#[test]
fn r2_3_rs256_sign_in_signs_once_after_the_panel() {
    let f = Fixture::new();
    let r = with_pk(
        r1(),
        "pubKeyCredParams",
        obj(r#"[{"type":"public-key","alg":-257}]"#),
    );
    let before = f.v(|v| all_entries(v));
    let screen = f.confirm();
    let made = f.create(&r);
    screen.done();
    let made = credential(&made);
    let new_id = member(made, &["id"]).as_str().unwrap().to_owned();
    let cose = bytes(made, &["response", "authenticatorData"])[87..].to_vec();
    assert_eq!(cose[..11], hex("A4010303390100205901 00")[..]);
    let (entry, _) = new_entry(&f, 0, &before);
    let a = with(
        with_pk(
            f.a1(),
            "allowCredentials",
            obj(&format!(r#"[{{"id":"{new_id}","type":"public-key"}}]"#)),
        ),
        "entry",
        f.place(0, "id", &entry_id(entry)),
    );
    let screen =
        f.screen(|q| matches!(q, Question::Verify(_)).then_some(Answer::Deny { remember: false }));
    assert_eq!(code(&f.get(&a)), Some(22));
    screen.done();
    assert_eq!(f.signed(), 0, "no signature without the pass");
    let log = f.log().len();
    let screen = f.confirm();
    let reply = f.get(&a);
    screen.done();
    let c = credential(&reply);
    assert_eq!(flags(c), 0x1D);
    assert_eq!(member(c, &["id"]).as_str(), Some(new_id.as_str()));
    assert_eq!(f.signed(), 1, "one signature");
    assert_eq!(f.log()[log..], ["verify", "sign"], "after the panel");
    let signature = bytes(c, &["response", "signature"]);
    assert_eq!(signature.len(), 256);
    let mut message = bytes(c, &["response", "authenticatorData"]);
    message.extend_from_slice(
        larsal_crypto::hash::sha256(&[&bytes(c, &["response", "clientDataJSON"])]).expose(),
    );
    let ssh = |out: &mut Vec<u8>, b: &[u8]| {
        out.extend(u32::try_from(b.len()).unwrap().to_be_bytes());
        out.extend(b);
    };
    let mut public = Vec::new();
    ssh(&mut public, b"ssh-rsa");
    ssh(&mut public, &cose[cose.len() - 3..]);
    let mut n = vec![0];
    n.extend(&cose[11..11 + 256]);
    ssh(&mut public, &n);
    let mut sig = Vec::new();
    ssh(&mut sig, b"rsa-sha2-256");
    ssh(&mut sig, &signature);
    assert_eq!(
        larsal_crypto::ssh::verify(&public, &message, &sig),
        Some(true)
    );
    message[32] ^= 1;
    assert_eq!(
        larsal_crypto::ssh::verify(&public, &message, &sig),
        Some(false)
    );
}

/// Bytes from tools that are not Larsal's code (lead ruling (4), R2-8):
/// the attestation object's head with `fmt` none, E7-S5 run 1's proof/independent/
/// webauthn_bytes.py (T46 attestation object head).
#[test]
fn t29_t30_t80_int04_15_16_attestation_and_attachment() {
    let f = Fixture::new();
    let usb = with_pk(
        r1(),
        "authenticatorSelection",
        obj(r#"{"authenticatorAttachment":"usb"}"#),
    );
    assert_eq!(code(&f.create(&usb)), Some(30));
    let screen = f.confirm();
    let direct = f.create(&with_pk(r1(), "attestation", "direct".into()));
    let cross = f.create(&with_pk(
        r1(),
        "authenticatorSelection",
        obj(r#"{"authenticatorAttachment":"cross-platform"}"#),
    ));
    screen.done();
    let att = bytes(credential(&direct), &["response", "attestationObject"]);
    assert_eq!(att[..19], hex("A363666D74646E6F6E656761747453746D74A0")[..]);
    assert_eq!(
        member(credential(&cross), &["authenticatorAttachment"]).as_str(),
        Some("cross-platform")
    );
    assert_eq!(
        member(credential(&direct), &["authenticatorAttachment"]).as_str(),
        Some("platform")
    );
}

/// Bytes from tools that are not Larsal's code (lead ruling (4), R2-8),
/// scripts and output in E7-S5 run 1's proof/independent/: webauthn_bytes.py
/// (the registration flags `5D` of T31, T52 and T55, no extension data).
#[test]
fn t32_t52_t55_int04_17_extensions() {
    let f = Fixture::new();
    f.key(K1);
    let screen = f.confirm();
    let both = f.create(&with_pk(
        r1(),
        "extensions",
        obj(r#"{"credProps":true,"devicePubKey":true}"#),
    ));
    let uvm = f.create(&with_pk(r1(), "extensions", obj(r#"{"uvm":true}"#)));
    let mixed = f.create(&with_pk(
        r1(),
        "extensions",
        obj(r#"{"credProps":true,"uvm":false}"#),
    ));
    screen.done();
    for (reply, results) in [
        (&both, r#"{"credProps":{"rk":true}}"#),
        (&uvm, "{}"),
        (&mixed, r#"{"credProps":{"rk":true}}"#),
    ] {
        let c = credential(reply);
        assert_eq!(
            json::to_string(member(c, &["response", "clientExtensionResults"])),
            results
        );
        assert_eq!(flags(c), 0x5D);
        assert_eq!(bytes(c, &["response", "authenticatorData"]).len(), 164);
    }
}

#[test]
fn t59_int04_40_locked_vault_boxed_1() {
    let f = Fixture::new();
    f.slot(0, |s| s.unlocked = false);
    assert_eq!(f.get(&f.a1()), Err(1));
    assert_eq!(f.create(&r1()), Err(1));
    assert!(f.prompts.current().is_none());
}

#[test]
fn t60_t61_t62_int04_41_candidates() {
    let f = Fixture::new();
    // T60: P1 in the recycle bin; then back, with Root hidden.
    f.v(|v| move_entry(v, id(1), gid(4)));
    assert_eq!(f.get(&f.a1()), Err(18));
    f.v(|v| {
        move_entry(v, id(1), gid(0));
        v.root
            .custom_data
            .items
            .push(item("BrowserHideEntry", "true"));
    });
    assert_eq!(f.get(&f.a1()), Err(18));
    f.v(|v| v.root.custom_data.items.clear());
    // T62: P1's RP is not www.example.com.
    let a = with_pk(
        with(f.a1(), "origin", "https://www.example.com".into()),
        "rpId",
        "www.example.com".into(),
    );
    assert_eq!(f.get(&a), Err(18));
    // T61: expired.
    f.e(1, |e| {
        e.times.expires = true;
        e.times.expiry = time(T - 86_400);
    });
    assert_eq!(f.get(&f.a1()), Err(18));
    assert_eq!(f.demo.kdf.load(Ordering::SeqCst), 0, "no verify panel");
    f.options(|o| o.allow_expired = true);
    let screen = f.confirm();
    let signed = f.get(&f.a1());
    screen.done();
    credential(&signed);
    f.options(|o| o.allow_expired = false);
    let screen = f.screen(|q| matches!(q, Question::Notice(_)).then_some(Answer::Yes));
    let r = with_pk(
        r1(),
        "excludeCredentials",
        obj(&format!(r#"[{{"id":"{C1}","type":"public-key"}}]"#)),
    );
    let reply = f.create(&r);
    let shown = screen.done();
    assert_eq!(code(&reply), Some(21));
    assert_eq!(shown.iter().map(kind).collect::<Vec<_>>(), ["notice"]);
}

#[test]
fn t63_int04_42_allowed_list() {
    let f = Fixture::new();
    let screen = f.confirm();
    let empty = f.get(&with_pk(f.a1(), "allowCredentials", obj("[]")));
    screen.done();
    credential(&empty);
    let hybrid = with_pk(
        f.a1(),
        "allowCredentials",
        obj(&format!(
            r#"[{{"id":"{C1}","type":"public-key","transports":["hybrid"]}}]"#
        )),
    );
    let kdf = f.demo.kdf.load(Ordering::SeqCst);
    assert_eq!(f.get(&hybrid), Err(15));
    assert_eq!(f.demo.kdf.load(Ordering::SeqCst), kdf, "no verify panel");
    // An allowed list that does not name P1's id: 15.
    let other = with_pk(
        f.a1(),
        "allowCredentials",
        obj(&format!(r#"[{{"id":"{C2}","type":"public-key"}}]"#)),
    );
    assert_eq!(f.get(&other), Err(15));
    // No list and no user handle field: 15.
    f.e(1, |e| e.remove_field(HANDLE));
    assert_eq!(f.get(&without_pk(f.a1(), "allowCredentials")), Err(15));
}

#[test]
fn t64_at_f08_int04_42_other_site() {
    let f = Fixture::new();
    let evil = with(f.a1(), "origin", "https://evil.example".into());
    assert_eq!(code(&f.get(&evil)), Some(28));
    let evil = without_pk(evil, "rpId");
    assert_eq!(f.get(&evil), Err(18));
    assert_eq!(f.signed(), 0);
    assert_eq!(f.demo.kdf.load(Ordering::SeqCst), 0);
}

#[test]
fn t79_int04_54_empty_options_boxed_24() {
    let f = Fixture::new();
    assert_eq!(f.get(&with(f.a1(), "public_key", obj("{}"))), Err(24));
    assert_eq!(f.create(&with(r1(), "public_key", obj("[]"))), Err(24));
    let mut none = r1();
    none.remove("public_key");
    assert_eq!(f.create(&none), Err(24));
}

#[test]
fn t88_int04_20_42_malformed_target_and_entry_boxed_18() {
    let f = Fixture::new();
    let v = f.vid(0);
    let p1 = entry_id(id(1));
    let work = entry_id(gid(1));
    let mut none = r1();
    none.remove("target");
    let before = f.v(|v| all_entries(v));
    let targets = [
        r#""P1""#.to_owned(),
        "[]".to_owned(),
        format!(r#"{{"id":"{p1}"}}"#),
        format!(r#"{{"group":"{work}"}}"#),
        format!(r#"{{"vault":"{v}","id":"XYZ"}}"#),
        format!(r#"{{"vault":"{v}","id":5}}"#),
        format!(r#"{{"vault":"{v}","group":"Work"}}"#),
        format!(r#"{{"vault":"{v}","group":["Web"]}}"#),
        r#"{"vault":7}"#.to_owned(),
        r#"{"vault":""}"#.to_owned(),
        format!(r#"{{"vault":"{v}","id":"{p1}","group":"{work}"}}"#),
        format!(r#"{{"vault":"{v}","id":"{}"}}"#, entry_id(id(2))),
    ];
    assert_eq!(f.create(&none), Err(18));
    for t in &targets {
        assert_eq!(f.create(&with(r1(), "target", obj(t))), Err(18), "{t}");
    }
    let mut a = a1();
    assert_eq!(f.get(&a), Err(18), "no entry");
    for e in [
        r#""P1""#.to_owned(),
        format!(r#"{{"id":"{p1}"}}"#),
        format!(r#"{{"vault":"{v}","id":5}}"#),
        format!(r#"{{"vault":"{v}","id":"{}"}}"#, entry_id(id(9))),
    ] {
        a.insert("entry".into(), obj(&e));
        assert_eq!(f.get(&a), Err(18), "{e}");
    }
    assert!(f.prompts.current().is_none());
    assert_eq!(f.v(|v| all_entries(v)), before);
    assert_eq!(f.made() + f.signed(), 0);
}

#[test]
fn t95_int04_20_target_entry_page_checks() {
    let f = Fixture::new();
    let r = with(
        with_pk(r1(), "rp", obj(r#"{"id":"example.com","name":"Example"}"#)),
        "origin",
        "https://login.example.com".into(),
    );
    let r = with(r, "target", f.place(0, "id", &entry_id(id(2))));
    let runs: [Setup; 5] = [
        Box::new(|v| move_entry(v, id(2), gid(4))),
        Box::new(|v| {
            find(v, id(2))
                .unwrap()
                .custom_data
                .items
                .push(item("BrowserHideEntry", "true"))
        }),
        Box::new(|v| {
            v.root
                .custom_data
                .items
                .push(item("BrowserRestrictKey", "other"))
        }),
        Box::new(|v| {
            find(v, id(2))
                .unwrap()
                .custom_data
                .items
                .push(item("BrowserOnlyHttpAuth", "true"))
        }),
        Box::new(|v| {
            let e = find(v, id(2)).unwrap();
            e.times.expires = true;
            e.times.expiry = time(T - 86_400);
        }),
    ];
    for (n, run) in runs.iter().enumerate() {
        f.slot(0, |s| s.vault = vault_v());
        f.v(|v| run(v));
        assert_eq!(f.create(&r), Err(18), "run {n}");
    }
    assert!(f.log().is_empty(), "no prompt: {:?}", f.log());
    assert_eq!(f.made(), 0);
}

#[test]
fn t96_int04_42_chosen_entry_page_checks() {
    let f = Fixture::new();
    f.v(|v| {
        v.root
            .custom_data
            .items
            .push(item("BrowserRestrictKey", "other"))
    });
    assert_eq!(f.get(&f.a1()), Err(18));
    f.v(|v| v.root.custom_data.items.clear());
    f.e(1, |e| {
        e.custom_data
            .items
            .push(item("BrowserOnlyHttpAuth", "true"))
    });
    assert_eq!(f.get(&f.a1()), Err(18));
    assert_eq!(f.signed(), 0);
    assert!(f.log().is_empty());
}

#[test]
fn t97_int04_20_24_target_group_checks() {
    let f = Fixture::new();
    let fresh = || {
        let mut v = vault_v();
        let mut old = group(5, "Old");
        old.entries.clear();
        group_mut(&mut v, gid(4)).groups.push(old);
        v.root.groups.push(group(6, "Templates"));
        v.meta.entry_templates_group = Some(gid(6));
        let mut secret = group(7, "Secret");
        secret
            .custom_data
            .items
            .push(item("BrowserHideEntry", "true"));
        v.root.groups.push(secret);
        let mut laptop = group(8, "Laptop");
        laptop
            .custom_data
            .items
            .push(item("BrowserRestrictKey", "other"));
        v.root.groups.push(laptop);
        v
    };
    f.slot(0, |s| s.vault = fresh());
    for g in [gid(4), gid(5), gid(6), gid(7), gid(8), gid(0x3F)] {
        let r = with(r1(), "target", f.place(0, "group", &entry_id(g)));
        assert_eq!(f.create(&r), Err(18), "{g:?}");
    }
    let mut hidden = group(9, "Browser Passkeys");
    hidden
        .custom_data
        .items
        .push(item("BrowserHideEntry", "true"));
    f.v(|v| v.root.groups.push(hidden));
    assert_eq!(f.create(&r1()), Err(18), "a hidden default group");
    f.slot(0, |s| s.vault = fresh());
    f.v(|v| {
        v.root
            .custom_data
            .items
            .push(item("BrowserRestrictKey", "other"))
    });
    assert_eq!(
        f.create(&r1()),
        Err(18),
        "the root's key for a missing default group"
    );
    assert!(f.log().is_empty());
    assert_eq!(f.made(), 0);
}

#[test]
fn t103_int04_41_42_rp_must_match() {
    let f = Fixture::new();
    f.v(|v| {
        let mut p5 = entry(6, "Mail (Passkey)", "", "", "https://mail.example.com");
        passkey(
            &mut p5,
            "mail.example.com",
            "",
            "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8",
            "ZGVtby11c2VyLTU",
            K1,
            Some(("1", "1")),
        );
        v.root.entries.push(p5);
    });
    let a = with(
        with_pk(
            with(f.a1(), "origin", "https://mail.example.com".into()),
            "allowCredentials",
            obj("[]"),
        ),
        "entry",
        f.place(0, "id", &entry_id(id(6))),
    );
    assert_eq!(f.get(&a), Err(18));
    let screen = f.confirm();
    let reply = f.get(&with_pk(a, "rpId", "mail.example.com".into()));
    screen.done();
    credential(&reply);
}

// ---------------------------------------------------------------------------
// Step (c): the line, the prompts and the verification.

/// Bytes from tools that are not Larsal's code (lead ruling (4), R2-8),
/// scripts and output in E7-S5 run 1's proof/independent/: webauthn_bytes.py
/// (T46's authenticator data and attestation object, T47's SPKI, T50's
/// client data) and openssl_checks.sh (/usr/bin/openssl: K1's SPKI, the RP
/// ID hash).
#[test]
fn t46_t47_t50_t53_t58_int04_27_30_32_37_39_registration_bytes() {
    let f = Fixture::new();
    f.key(K1);
    let mut cid = [0u8; 32];
    for (i, b) in cid.iter_mut().enumerate() {
        *b = 0xA0 + u8::try_from(i).unwrap();
    }
    f.cred_id(cid);
    let screen = f.confirm();
    let reply = f.create(&r1());
    screen.done();
    let c = credential(&reply);
    let auth = bytes(c, &["response", "authenticatorData"]);
    let mut want = hex(
        "A379A6F6EEAFB9A55E378C118034E2751E682FAB9F2D30AB13D2125586CE1947 5D 00000000 758D4080A28344BABC658D039D852732 0020",
    );
    want.extend(cid);
    want.extend(hex("A5010203262001215820 BA075E3C432A86DB06676104BAB6B96BE99E462CC1FC42B8B30B2F6EEEDF4B43 225820 0E3C7A8F3C239BD946C853414CDC24609CB90E4528E7E17E3E38EEE4315602BB"));
    assert_eq!(auth, want);
    assert_eq!(auth.len(), 164);
    let att = bytes(c, &["response", "attestationObject"]);
    assert_eq!(att.len(), 194);
    assert_eq!(
        att[..30],
        hex("A363666D74646E6F6E656761747453746D74A068617574684461746158A4")[..]
    );
    assert_eq!(att[30..], auth[..]);
    assert!(
        member(c, &["response", "attestationObject"])
            .as_str()
            .unwrap()
            .starts_with("o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVik")
    );
    assert_eq!(
        member(c, &["response", "publicKey"]).as_str(),
        Some(
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEugdePEMqhtsGZ2EEura5a-meRizB_EK4swsvbu7fS0MOPHqPPCOb2UbIU0FM3CRgnLkORSjn4X4-OO7kMVYCuw"
        )
    );
    assert_eq!(member(c, &["id"]).as_str(), Some(C1));
    assert_eq!(member(c, &["type"]).as_str(), Some("public-key"));
    // T50: the client data.
    assert_eq!(
        bytes(c, &["response", "clientDataJSON"]),
        br#"{"type":"webauthn.create","challenge":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","origin":"https://example.com","crossOrigin":false}"#
    );
    // T58: no padding or standard alphabet in any binary member.
    let text = json::to_string(&Value::Object(c.clone()));
    assert!(!text.contains('=') && !text.contains('+'));
}

/// Bytes from tools that are not Larsal's code (lead ruling (4), R2-8):
/// the COSE key's x label and header `21 58 20`, E7-S5 run 1's proof/independent/
/// webauthn_bytes.py (COSE ES256 head).
#[test]
fn t44_int04_25_leading_zero_x_keeps_32_bytes() {
    let f = Fixture::new();
    // A scalar whose public x starts with 00, found as sign.rs's T44 does.
    let pem = (1u32..)
        .map(|i| {
            let mut der = hex(
                "3041 020100 3013 06072A8648CE3D0201 06082A8648CE3D030107 0427 3025 020101 0420",
            );
            der.extend([0u8; 28]);
            der.extend(i.to_be_bytes());
            format!(
                "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                base64::encode(Form::Padded, &der)
            )
        })
        .find(|pem| PasskeyKey::from_pem(pem).unwrap().cose_public().unwrap()[10] == 0)
        .unwrap();
    f.key(&pem);
    let screen = f.confirm();
    let reply = f.create(&r1());
    screen.done();
    let auth = bytes(credential(&reply), &["response", "authenticatorData"]);
    assert_eq!(auth.len(), 164);
    assert_eq!(auth[87 + 7..87 + 11], [0x21, 0x58, 0x20, 0x00]);
}

#[test]
fn t45_int04_26_credential_ids() {
    let f = Fixture::new();
    let screen = f.confirm();
    let ids: Vec<String> = (0..3)
        .map(|_| {
            member(credential(&f.create(&r1())), &["id"])
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    screen.done();
    assert!(
        ids.iter()
            .all(|i| i.len() == 43 && base64::decode(Form::Url, i).unwrap().len() == 32)
    );
    assert!(ids[0] != ids[1] && ids[1] != ids[2] && ids[0] != ids[2]);
}

/// Bytes from tools that are not Larsal's code (lead ruling (4), R2-8),
/// scripts and output in E7-S5 run 1's proof/independent/: webauthn_bytes.py
/// (T31's flags `5D`).
#[test]
fn t01_t13_t31_t42_int04_1_7_new_entry_and_group_question() {
    let f = Fixture::new();
    let before = f.v(|v| all_entries(v));
    let screen = f.screen(|q| {
        if let Question::Verify(v) = q {
            assert_eq!(
                v.purpose,
                "Firefox wants to save a passkey for example.com in \u{201C}V\u{201D}."
            );
        }
        confirm(q)
    });
    let reply = f.create(&with_pk(
        r1(),
        "authenticatorSelection",
        obj(r#"{"userVerification":"discouraged"}"#),
    ));
    let shown = screen.done();
    assert_eq!(
        shown.iter().map(kind).collect::<Vec<_>>(),
        ["group", "verify"]
    );
    let Question::Group(g) = &shown[0] else {
        panic!()
    };
    assert_eq!(
        g.text,
        "Firefox wants to make the group \u{201C}Browser Passkeys\u{201D} in \u{201C}V\u{201D}."
    );
    assert_eq!(flags(credential(&reply)), 0x5D);
    let (made, home) = new_entry(&f, 0, &before);
    f.v(|v| {
        let g = v.root.groups.iter().find(|g| g.uuid == home).unwrap();
        assert_eq!(g.name, "Browser Passkeys");
        assert_eq!(g.custom_data.get("BrowserHideEntry"), Some("false"));
        assert_eq!(g.icon, larsal_model::Icon::Standard(13));
        assert_eq!(
            v.root
                .groups
                .iter()
                .filter(|g| g.name == "Browser Passkeys")
                .count(),
            1
        );
    });
    f.v(|v| {
        let e = find(v, made).unwrap();
        assert_eq!(e.value("Title"), "Example (Passkey)");
        assert_eq!(e.value("UserName"), "carol");
        assert_eq!(e.value("URL"), "https://example.com");
        assert_eq!(e.value("Password"), "");
        assert_eq!(e.icon, larsal_model::Icon::Standard(13));
        assert_eq!(e.tags(), ["Passkey"]);
        assert!(e.history.is_empty());
        assert_eq!(e.value(RP), "example.com");
        assert_eq!(e.value(HANDLE), "ZGVtby11c2VyLTM");
        assert_eq!((e.value(BE), e.value(BS)), ("1", "1"));
        // T01: the seven fields; the three secret ones protected.
        for (n, p) in [
            (CRED, true),
            (HANDLE, true),
            (PEM, true),
            (RP, false),
            ("KPEX_PASSKEY_USERNAME", false),
            (BE, false),
            (BS, false),
        ] {
            assert_eq!(e.field(n).unwrap().protected, p, "{n}");
        }
        assert_eq!(
            e.fields()
                .filter(|(n, _)| n.starts_with("KPEX_PASSKEY"))
                .count(),
            7
        );
        assert!(PasskeyKey::from_pem(e.value(PEM)).is_ok());
    });
    // Second run (T42 first half): target the group Work, no question.
    let before = f.v(|v| all_entries(v));
    let screen = f.confirm();
    let reply = f.create(&with(
        r1(),
        "target",
        f.place(0, "group", &entry_id(gid(1))),
    ));
    let shown = screen.done();
    credential(&reply);
    assert_eq!(shown.iter().map(kind).collect::<Vec<_>>(), ["verify"]);
    assert_eq!(new_entry(&f, 0, &before).1, gid(1));
}

#[test]
fn t12_int04_7_blank_rp_name_uses_the_rp_id() {
    let f = Fixture::new();
    let before = f.v(|v| all_entries(v));
    let screen = f.confirm();
    let reply = f.create(&with_pk(
        r1(),
        "rp",
        obj(r#"{"id":"example.com","name":"  "}"#),
    ));
    screen.done();
    credential(&reply);
    let (made, _) = new_entry(&f, 0, &before);
    f.v(|v| {
        assert_eq!(
            find(v, made).unwrap().value("Title"),
            "example.com (Passkey)"
        )
    });
}

#[test]
fn t10_t11_t40_t86_int04_6_overwrite_question() {
    let f = Fixture::new();
    f.key(K2);
    let r = with(
        with_pk(
            r1(),
            "user",
            obj(r#"{"id":"ZGVtby11c2VyLTE","name":"alice"}"#),
        ),
        "target",
        f.place(0, "id", &entry_id(id(1))),
    );
    f.e(1, |e| {
        set(e, "KPEX_PASSKEY_GENERATED_USER_ID", "Zm9yZWlnbi1pZA", true)
    });
    // T40: Cancel at MI04-01.
    let before = f.v(|v| find(v, id(1)).unwrap().duplicate(true));
    let screen = f.screen(|q| {
        matches!(q, Question::Overwrite(_)).then_some(Answer::Deny { remember: false })
    });
    let reply = f.create(&r);
    let shown = screen.done();
    assert_eq!(code(&reply), Some(22));
    assert_eq!(shown.iter().map(kind).collect::<Vec<_>>(), ["overwrite"]);
    let Question::Overwrite(q) = &shown[0] else {
        panic!()
    };
    assert_eq!(
        q.text,
        "Example (Passkey) - alice already has a passkey. Replace it with the new one?"
    );
    f.v(|v| assert!(find(v, id(1)).unwrap().same_as(&before)));
    // T10, T86: Replace, then the panel; the key only after Confirm.
    let screen = f.screen(|q| match q {
        Question::Overwrite(_) => Some(Answer::Yes),
        _ => confirm(q),
    });
    let reply = f.create(&r);
    screen.done();
    let c = credential(&reply);
    assert_eq!(f.log(), ["overwrite", "overwrite", "verify", "make"]);
    f.v(|v| {
        let e = find(v, id(1)).unwrap();
        assert!(e.field("KPEX_PASSKEY_GENERATED_USER_ID").is_none());
        assert_eq!(e.value(CRED), member(c, &["id"]).as_str().unwrap());
        assert_eq!(e.value(PEM), K2.trim_end().to_owned() + "\n");
        assert_eq!(e.value("Title"), "Example (Passkey)");
        assert_eq!(e.history.len(), 1, "one edit session");
        assert_eq!(e.tags(), ["Passkey"]);
    });
    // T11: a later sign-in answers with the new id, not the foreign one.
    let new_id = member(c, &["id"]).as_str().unwrap().to_owned();
    let a = with_pk(
        f.a1(),
        "allowCredentials",
        obj(&format!(r#"[{{"id":"{new_id}","type":"public-key"}}]"#)),
    );
    let screen = f.confirm();
    let reply = f.get(&a);
    screen.done();
    assert_eq!(
        member(credential(&reply), &["id"]).as_str(),
        Some(new_id.as_str())
    );
}

trait Same {
    fn same_as(&self, other: &Entry) -> bool;
}

impl Same for Entry {
    fn same_as(&self, other: &Entry) -> bool {
        let fields = |e: &Entry| {
            e.fields()
                .map(|(n, f)| (n.to_owned(), f.value.expose().to_owned()))
                .collect::<Vec<_>>()
        };
        fields(self) == fields(other) && self.history.len() == other.history.len()
    }
}

#[test]
fn t41_int04_23_login_entry_keeps_its_password() {
    let f = Fixture::new();
    let r = with(
        with(r1(), "origin", "https://login.example.com".into()),
        "target",
        f.place(0, "id", &entry_id(id(2))),
    );
    let screen = f.confirm();
    let reply = f.create(&r);
    let shown = screen.done();
    credential(&reply);
    assert_eq!(shown.iter().map(kind).collect::<Vec<_>>(), ["verify"]);
    f.e(2, |e| {
        assert_eq!(e.value(RP), "example.com");
        assert_eq!(e.value("Title"), "Login only");
        assert_eq!(e.value("URL"), "https://login.example.com");
        assert_eq!(e.value("Password"), "pw-demo");
        assert_eq!(e.tags(), ["Passkey"]);
    });
}

#[test]
fn t43_int04_24_cancel_at_the_group_question() {
    let f = Fixture::new();
    let before = f.v(|v| all_entries(v));
    let screen = f.screen(|q| match q {
        Question::Group(_) => Some(Answer::Deny { remember: false }),
        _ => confirm(q),
    });
    let reply = f.create(&r1());
    screen.done();
    credential(&reply);
    let (_, home) = new_entry(&f, 0, &before);
    f.v(|v| {
        let g = v.root.groups.iter().find(|g| g.uuid == home).unwrap();
        assert_eq!(g.name, "Browser Sign-ins");
        assert!(v.root.groups.iter().all(|g| g.name != "Browser Passkeys"));
    });
    // A hidden "Browser Sign-ins": 22 at once, no panel, nothing made.
    f.slot(0, |s| s.vault = vault_v());
    let mut hidden = group(9, "Browser Sign-ins");
    hidden
        .custom_data
        .items
        .push(item("BrowserHideEntry", "true"));
    f.v(|v| v.root.groups.push(hidden));
    let made = f.made();
    let screen =
        f.screen(|q| matches!(q, Question::Group(_)).then_some(Answer::Deny { remember: false }));
    let reply = f.create(&r1());
    let shown = screen.done();
    assert_eq!(code(&reply), Some(22));
    assert_eq!(shown.iter().map(kind).collect::<Vec<_>>(), ["group"]);
    assert_eq!(f.made(), made);
    assert_eq!(f.v(|v| all_entries(v)).len(), 3);
}

#[test]
fn t36_t82_t87_int04_20_vault_choice() {
    let f = Fixture::new();
    f.unlock_w();
    f.options(|o| o.search_all = true);
    // T36: Cancel in the picker: boxed 1, no verify panel.
    let screen =
        f.screen(|q| matches!(q, Question::Pick(_)).then_some(Answer::Deny { remember: false }));
    let reply = f.create(&r1());
    let shown = screen.done();
    assert_eq!(reply, Err(1));
    let Question::Pick(p) = &shown[0] else {
        panic!()
    };
    assert_eq!(p.title, "Save the passkey in which vault?");
    assert_eq!(p.vaults.iter().map(|v| v.0).collect::<Vec<_>>(), [1, 2]);
    assert_eq!(shown.len(), 1);
    // T87: target W by its vault id: W's password only.
    let target = obj(&format!(r#"{{"vault":"{}"}}"#, f.vid(1)));
    let tries = Arc::new(AtomicUsize::new(0));
    let t = tries.clone();
    let screen = f.screen(move |q| match q {
        Question::Verify(v) => {
            assert_eq!(v.vault, 2);
            if t.fetch_add(1, Ordering::SeqCst) == 0 {
                assert_eq!(
                    v.purpose,
                    "Firefox wants to save a passkey for example.com in \u{201C}W\u{201D}."
                );
                Some(typed("demo-pass"))
            } else {
                assert_eq!(
                    v.error.as_deref(),
                    Some("Wrong password, key file or security key. Check them and try again.")
                );
                Some(typed("demo-pass-w"))
            }
        }
        Question::Group(_) => Some(Answer::Yes),
        _ => None,
    });
    let reply = f.create(&with(r1(), "target", target));
    let shown = screen.done();
    credential(&reply);
    // V's password (the shown vault's) is wrong for W; W's passes.
    assert_eq!(
        tries.load(Ordering::SeqCst),
        2,
        "V's password checked against W"
    );
    assert!(shown.iter().all(|q| !matches!(q, Question::Pick(_))));
    assert_eq!(f.slot(1, |s| all_entries(&s.vault).len()), 1);
    assert_eq!(f.slot(0, |s| all_entries(&s.vault).len()), 3);
    // An unknown vault id: 18.
    let bad = with(r1(), "target", obj(r#"{"vault":"AAAAAAAAAAAAAAAAAAAAAA"}"#));
    assert_eq!(f.create(&bad), Err(18));
    // S-BRW-14 off: W is not usable.
    f.options(|o| o.search_all = false);
    assert_eq!(
        f.create(&with(
            r1(),
            "target",
            obj(&format!(r#"{{"vault":"{}"}}"#, f.vid(1)))
        )),
        Err(18)
    );
}

#[test]
fn t82_int04_20_vault_without_the_key_is_no_choice() {
    let f = Fixture::new();
    f.unlock_w();
    f.slot(1, |s| s.vault.meta.custom_data.items.clear());
    f.options(|o| o.search_all = true);
    let screen = f.confirm();
    let reply = f.create(&r1());
    let shown = screen.done();
    credential(&reply);
    assert!(shown.iter().all(|q| !matches!(q, Question::Pick(_))));
    assert!(f.slot(1, |s| all_entries(&s.vault).is_empty()));
}

#[test]
fn t37_t89_int04_21_exclude_notice() {
    let f = Fixture::new();
    let r = with_pk(
        r1(),
        "excludeCredentials",
        obj(&format!(r#"[{{"id":"{C1}","type":"public-key"}}]"#)),
    );
    let screen = f.screen(|q| matches!(q, Question::Notice(_)).then_some(Answer::Yes));
    let reply = f.create(&r);
    let shown = screen.done();
    assert_eq!(code(&reply), Some(21));
    let Question::Notice(n) = &shown[0] else {
        panic!()
    };
    assert_eq!(
        n.text,
        "A passkey for this site and account is already in your vault."
    );
    assert_eq!(shown.len(), 1, "no verify panel");
    // T89: closed, out of time, locked: 22, never 21.
    let screen =
        f.screen(|q| matches!(q, Question::Notice(_)).then_some(Answer::Deny { remember: false }));
    assert_eq!(code(&f.create(&r)), Some(22));
    screen.done();
    let dog = Watchdog::new(&f);
    let runner = {
        let f2 = &f;
        std::thread::scope(|s| {
            let h = s.spawn(|| f2.create(&r));
            f2.until_shown("notice");
            f2.wait(59);
            std::thread::sleep(Duration::from_millis(50));
            assert!(f2.prompts.current().is_some(), "still open at 59 s");
            f2.wait(1);
            h.join().unwrap()
        })
    };
    assert_eq!(code(&runner), Some(22));
    let locked = std::thread::scope(|s| {
        let h = s.spawn(|| f.create(&r));
        f.until_shown("notice");
        f.slot(0, |s| s.unlocked = false);
        h.join().unwrap()
    });
    assert!(!dog.fired());
    assert_eq!(code(&locked), Some(22));
    assert_eq!(f.made(), 0);
    assert_eq!(f.slot(0, |s| all_entries(&s.vault).len()), 3);
}

#[test]
fn t33_t39_int04_18_23_verify_panel_cancel_close_and_time() {
    let f = Fixture::new();
    let screen = f.screen(|q| {
        matches!(q, Question::Group(_))
            .then_some(Answer::Yes)
            .or_else(|| {
                matches!(q, Question::Verify(_)).then_some(Answer::Deny { remember: false })
            })
    });
    assert_eq!(code(&f.create(&r1())), Some(22));
    screen.done();
    for (timeout, secs) in [(Some(60_000), 60u64), (None, 300), (Some(5_000_000), 600)] {
        let r = match timeout {
            Some(t) => with_pk(r1(), "timeout", Value::from(t as u64)),
            None => without_pk(r1(), "timeout"),
        };
        let screen = f.screen(|q| matches!(q, Question::Group(_)).then_some(Answer::Yes));
        let reply = std::thread::scope(|s| {
            let h = s.spawn(|| f.create(&r));
            f.until_shown("verify");
            f.wait(secs - 1);
            std::thread::sleep(Duration::from_millis(50));
            assert!(
                matches!(f.prompts.current(), Some((_, Question::Verify(_)))),
                "open at {}",
                secs - 1
            );
            f.wait(1);
            h.join().unwrap()
        });
        screen.done();
        assert_eq!(code(&reply), Some(22), "{timeout:?}");
    }
    assert_eq!(f.made(), 0);
    // APP-06 T69: a panel closed by Cancel or its time ran no KDF.
    assert_eq!(f.demo.kdf.load(Ordering::SeqCst), 0);
    assert_eq!(f.slot(0, |s| all_entries(&s.vault).len()), 3);
}

#[test]
fn t92_int04_18_one_limit_for_the_whole_turn() {
    let f = Fixture::new();
    let r = with(
        with_pk(
            r1(),
            "user",
            obj(r#"{"id":"ZGVtby11c2VyLTE","name":"alice"}"#),
        ),
        "target",
        f.place(0, "id", &entry_id(id(1))),
    );
    let screen = f.screen(|_| None);
    let reply = std::thread::scope(|s| {
        let h = s.spawn(|| f.create(&r));
        f.until_shown("overwrite");
        f.wait(40);
        let (n, _) = f.prompts.current().unwrap();
        f.prompts.answer(n, Answer::Yes);
        f.until_shown("verify");
        f.wait(19);
        std::thread::sleep(Duration::from_millis(50));
        assert!(matches!(
            f.prompts.current(),
            Some((_, Question::Verify(_)))
        ));
        f.wait(1);
        h.join().unwrap()
    });
    screen.done();
    assert_eq!(code(&reply), Some(22));
    assert_eq!(f.made(), 0);
}

#[test]
fn t49_int04_29_one_turn_four_wait_fifth_busy_and_lock() {
    let f = Fixture::new();
    let screen = f.screen(|_| None);
    let replies = std::thread::scope(|s| {
        let first = s.spawn(|| f.get(&f.a1()));
        f.until_shown("verify");
        let waiting: Vec<_> = (0..3).map(|_| s.spawn(|| f.get(&f.a1()))).collect();
        // Waits until the three passed step 5; each takes its place in the
        // line (MAX_WAITING per session: 4 with the first) right after it.
        let deadline = Instant::now() + Duration::from_secs(10);
        while f.demo.checks.load(Ordering::SeqCst) < 4 {
            assert!(Instant::now() < deadline, "the three never came");
            std::thread::sleep(Duration::from_millis(1));
        }
        let fifth = f.get(&f.a1());
        assert_eq!(fifth, Err(42));
        assert_eq!(f.signed(), 0);
        f.slot(0, |s| s.unlocked = false);
        let mut all = vec![first.join().unwrap()];
        all.extend(waiting.into_iter().map(|h| h.join().unwrap()));
        all
    });
    let shown = screen.done();
    assert_eq!(
        shown.len(),
        1,
        "one panel: the others waited without a prompt"
    );
    for r in &replies {
        assert_eq!(code(r), Some(22));
    }
    assert_eq!(f.signed(), 0);
}

#[test]
fn t85_int04_56_wrong_password_then_right() {
    let f = Fixture::new();
    let tries = Arc::new(AtomicUsize::new(0));
    let t = tries.clone();
    let screen = f.screen(move |q| {
        let Question::Verify(v) = q else { return None };
        match t.fetch_add(1, Ordering::SeqCst) {
            0 => {
                assert_eq!(
                    v.purpose,
                    "Firefox wants to sign in to example.com with a passkey from \u{201C}V\u{201D}."
                );
                assert_eq!(v.error, None);
                Some(typed(""))
            }
            1 => {
                assert_eq!(
                    v.error.as_deref(),
                    Some("Enter the password for this vault.")
                );
                Some(typed("wrong"))
            }
            _ => {
                assert_eq!(
                    v.error.as_deref(),
                    Some("Wrong password, key file or security key. Check them and try again.")
                );
                Some(typed("demo-pass"))
            }
        }
    });
    let reply = f.get(&f.a1());
    screen.done();
    credential(&reply);
    assert_eq!(
        f.demo.kdf.load(Ordering::SeqCst),
        2,
        "one check per Confirm, none for the empty field"
    );
    assert_eq!(f.signed(), 1);
}

#[test]
fn mutant_yes_never_verifies() {
    // Ruling (2): only Rust's check of a typed password verifies; an answer
    // that only says "verified" (as an FFI call could) does not.
    let f = Fixture::new();
    let screen =
        f.screen(|q| matches!(q, Question::Verify(_) | Question::Group(_)).then_some(Answer::Yes));
    assert_eq!(code(&f.create(&r1())), Some(22));
    let screen2 = {
        screen.done();
        f.screen(|q| matches!(q, Question::Verify(_)).then_some(Answer::Yes))
    };
    assert_eq!(code(&f.get(&f.a1())), Some(22));
    screen2.done();
    assert_eq!(f.made() + f.signed(), 0);
}

#[test]
fn mutant_each_request_verifies_anew() {
    // Ruling (2): a pass is used up by one request; the next asks again.
    let f = Fixture::new();
    let screen = f.confirm();
    for _ in 0..2 {
        credential(&f.get(&f.a1()));
    }
    let shown = screen.done();
    assert_eq!(
        shown
            .iter()
            .filter(|q| matches!(q, Question::Verify(_)))
            .count(),
        2
    );
    assert_eq!(f.demo.kdf.load(Ordering::SeqCst), 2);
}

#[test]
fn t98_t84_int04_56_step_3_no_way_to_verify() {
    let f = Fixture::new();
    f.slot(0, |s| s.password.clear());
    let p1 = f.place(0, "id", &entry_id(id(1)));
    let exclude = obj(&format!(r#"[{{"id":"{C1}","type":"public-key"}}]"#));
    // T84 first run: 23 at once.
    assert_eq!(code(&f.get(&f.a1())), Some(23));
    // T98.
    let screen = f.screen(|q| matches!(q, Question::Notice(_)).then_some(Answer::Yes));
    assert_eq!(code(&f.create(&with(r1(), "target", p1.clone()))), Some(23));
    assert_eq!(code(&f.create(&r1())), Some(23));
    assert_eq!(
        code(&f.create(&with_pk(r1(), "excludeCredentials", exclude.clone()))),
        Some(21)
    );
    let named = obj(&format!(r#"{{"vault":"{}"}}"#, f.vid(0)));
    assert_eq!(
        code(&f.create(&with(
            with_pk(r1(), "excludeCredentials", exclude.clone()),
            "target",
            named
        ))),
        Some(23)
    );
    assert_eq!(
        code(&f.create(&with(
            with_pk(r1(), "excludeCredentials", exclude),
            "target",
            p1
        ))),
        Some(23)
    );
    let shown = screen.done();
    assert_eq!(shown.iter().map(kind).collect::<Vec<_>>(), ["notice"]);
    assert_eq!(f.made() + f.signed(), 0);
    assert_eq!(f.v(|v| v.root.groups.len()), 2, "no group made");
}

#[test]
fn t99_int04_56_changed_credentials_until_saved() {
    let f = Fixture::new();
    f.slot(0, |s| {
        s.password = "demo-pass-2".into();
        s.changed = true;
    });
    assert_eq!(code(&f.get(&f.a1())), Some(23));
    assert!(f.log().is_empty());
    f.slot(0, |s| s.changed = false);
    let tries = Arc::new(AtomicUsize::new(0));
    let t = tries.clone();
    let screen = f.screen(move |q| {
        matches!(q, Question::Verify(_)).then(|| {
            if t.fetch_add(1, Ordering::SeqCst) == 0 {
                typed("demo-pass")
            } else {
                typed("demo-pass-2")
            }
        })
    });
    let reply = f.get(&f.a1());
    screen.done();
    credential(&reply);
}

#[test]
fn t100_int04_29_checks_answer_at_once_while_a_prompt_shows() {
    let f = Fixture::new();
    let r = with(
        with_pk(
            r1(),
            "user",
            obj(r#"{"id":"ZGVtby11c2VyLTE","name":"alice"}"#),
        ),
        "target",
        f.place(0, "id", &entry_id(id(1))),
    );
    std::thread::scope(|s| {
        let first = s.spawn(|| f.create(&r));
        f.until_shown("overwrite");
        let mut none = r1();
        none.remove("public_key");
        assert_eq!(f.create(&none), Err(24));
        let evil = with_pk(r1(), "rp", obj(r#"{"id":"evil.example","name":"E"}"#));
        assert_eq!(code(&f.create(&evil)), Some(28));
        assert_eq!(
            f.create(&with(
                r1(),
                "target",
                obj(&format!(r#"{{"vault":"{}","id":"XYZ"}}"#, f.vid(0)))
            )),
            Err(18)
        );
        assert_eq!(
            code(&f.get(&with_pk(f.a1(), "rpId", "evil.example".into()))),
            Some(28)
        );
        assert_eq!(
            f.get(&with(f.a1(), "entry", f.place(0, "id", &entry_id(id(9))))),
            Err(18)
        );
        assert!(matches!(
            f.prompts.current(),
            Some((_, Question::Overwrite(_)))
        ));
        let (n, _) = f.prompts.current().unwrap();
        f.prompts.answer(n, Answer::Deny { remember: false });
        assert_eq!(code(&first.join().unwrap()), Some(22));
    });
    assert_eq!(f.made() + f.signed(), 0);
}

// ---------------------------------------------------------------------------
// Step (d): INT-04.57, the checks again after the prompts.

/// A registration of R1 (or the given request) whose verify panel waits
/// while `change` changes V, then is confirmed.
fn changed_while_shown(
    f: &Fixture,
    r: &Map,
    change: impl FnMut(&mut Vec<Slot>) + Send + 'static,
) -> Result<Map, u8> {
    *f.demo.on_verify.lock().unwrap() = Some(Box::new(change));
    let screen = f.screen(|q| match q {
        Question::Overwrite(_) | Question::Group(_) => Some(Answer::Yes),
        _ => password(q),
    });
    let reply = f.create(r);
    screen.done();
    *f.demo.on_verify.lock().unwrap() = None;
    reply
}

#[test]
fn t101_int04_57_registration_checks_again() {
    let f = Fixture::new();
    let fresh = || {
        let mut v = vault_v();
        let mut hidden = group(2, "Hidden");
        hidden
            .custom_data
            .items
            .push(item("BrowserHideEntry", "true"));
        v.root.groups.push(hidden);
        v
    };
    let p1 = with(
        with_pk(
            r1(),
            "user",
            obj(r#"{"id":"ZGVtby11c2VyLTE","name":"alice"}"#),
        ),
        "target",
        f.place(0, "id", &entry_id(id(1))),
    );
    let runs: Vec<(&str, Change, Result<(), u8>)> = vec![
        (
            "a",
            Box::new(|s: &mut Vec<Slot>| move_entry(&mut s[0].vault, id(1), gid(4))),
            Err(18),
        ),
        (
            "b",
            Box::new(|s: &mut Vec<Slot>| {
                let v = &mut s[0].vault;
                v.root.entries.retain(|e| e.uuid != id(1));
            }),
            Err(18),
        ),
        (
            "c",
            Box::new(|s: &mut Vec<Slot>| move_entry(&mut s[0].vault, id(1), gid(2))),
            Err(18),
        ),
        (
            "d",
            Box::new(|s: &mut Vec<Slot>| {
                s[0].password = "demo-pass-2".into();
                s[0].changed = true;
            }),
            Ok(()),
        ),
    ];
    for (name, change, want) in runs {
        f.slot(0, |s| {
            s.vault = fresh();
            s.password = "demo-pass".into();
            s.changed = false;
        });
        let made = f.made();
        let mut change = Some(change);
        let reply = changed_while_shown(&f, &p1, move |s| {
            if let Some(mut c) = change.take() {
                c(s);
            }
        });
        match want {
            Err(c) => assert_eq!(reply, Err(c), "({name})"),
            Ok(()) => assert_eq!(code(&reply), Some(23), "({name})"),
        }
        assert_eq!(f.made(), made, "({name}) no key pair");
    }
    let reset = |f: &Fixture| {
        f.slot(0, |s| {
            s.vault = fresh();
            s.password = "demo-pass".into();
            s.changed = false;
        });
    };
    // (e) Work into the recycle bin while the panel shows.
    reset(&f);
    let work = with(r1(), "target", f.place(0, "group", &entry_id(gid(1))));
    let mut once = true;
    let reply = changed_while_shown(&f, &work, move |s| {
        if std::mem::take(&mut once) {
            let v = &mut s[0].vault;
            let i = v.root.groups.iter().position(|g| g.uuid == gid(1)).unwrap();
            let w = v.root.groups.remove(i);
            group_mut(v, gid(4)).groups.push(w);
        }
    });
    assert_eq!(reply, Err(18), "(e)");
    // (f) Root's key for a missing default group.
    reset(&f);
    let mut once = true;
    let reply = changed_while_shown(&f, &r1(), move |s| {
        if std::mem::take(&mut once) {
            s[0].vault
                .root
                .custom_data
                .items
                .push(item("BrowserRestrictKey", "other"));
        }
    });
    assert_eq!(reply, Err(18), "(f)");
    assert!(f.v(|v| v.root.groups.iter().all(|g| g.name != "Browser Passkeys")));
    // (g) control: P1 moved into Work still gets the passkey.
    reset(&f);
    let mut once = true;
    let reply = changed_while_shown(&f, &p1, move |s| {
        if std::mem::take(&mut once) {
            move_entry(&mut s[0].vault, id(1), gid(1));
        }
    });
    let c = credential(&reply);
    f.e(1, |e| {
        assert_eq!(e.value(CRED), member(c, &["id"]).as_str().unwrap())
    });
    // (i) an excluded id that arrives meanwhile: 22, no notice.
    reset(&f);
    let r = with_pk(
        r1(),
        "excludeCredentials",
        obj(r#"[{"id":"bmV3LWlk","type":"public-key"}]"#),
    );
    let mut once = true;
    let log = f.log().len();
    let reply = changed_while_shown(&f, &r, move |s| {
        if std::mem::take(&mut once) {
            let e = find(&mut s[0].vault, id(1)).unwrap();
            set(e, CRED, "bmV3LWlk", true);
        }
    });
    assert_eq!(code(&reply), Some(22), "(i)");
    assert!(!f.log()[log..].contains(&"notice".to_owned()));
    // (j) the target L1 gains a passkey meanwhile: 22, no question.
    reset(&f);
    let l1 = with(
        with(r1(), "origin", "https://login.example.com".into()),
        "target",
        f.place(0, "id", &entry_id(id(2))),
    );
    let mut once = true;
    let reply = changed_while_shown(&f, &l1, move |s| {
        if std::mem::take(&mut once) {
            let e = find(&mut s[0].vault, id(2)).unwrap();
            set(e, RP, "example.com", false);
        }
    });
    assert_eq!(code(&reply), Some(22), "(j)");
    // (k) ruling (5): MI04-01 named P1's passkey C1; while the panel shows,
    // P1 gets another passkey: 22, no question, nothing made; the passkey
    // that came meanwhile stays.
    reset(&f);
    let made = f.made();
    let mut once = true;
    let reply = changed_while_shown(&f, &p1, move |s| {
        if std::mem::take(&mut once) {
            let e = find(&mut s[0].vault, id(1)).unwrap();
            set(e, CRED, C2, true);
        }
    });
    assert_eq!(code(&reply), Some(22), "(k)");
    assert_eq!(f.made(), made, "(k) no key pair");
    f.e(1, |e| assert_eq!(e.value(CRED), C2, "(k)"));
}

/// R2-1 (C1-01, ruling (5)'s "or none"): MI04-01 named P1's passkey C1 and
/// Replace was answered; while the panel shows, a merge brings P1 without
/// any passkey field. INT-04.57 step 7: 22, no key pair, nothing stored,
/// and no prompt after the panel. R2-1a: P1 deleted meanwhile ends 18 at
/// step 3 (as T101 (b)).
#[test]
fn r2_1_int04_57_the_passkey_mi04_01_named_is_gone_ends_22() {
    let f = Fixture::new();
    let p1 = with(
        with_pk(
            r1(),
            "user",
            obj(r#"{"id":"ZGVtby11c2VyLTE","name":"alice"}"#),
        ),
        "target",
        f.place(0, "id", &entry_id(id(1))),
    );
    let mut once = true;
    let reply = changed_while_shown(&f, &p1, move |s| {
        if std::mem::take(&mut once) {
            let e = find(&mut s[0].vault, id(1)).unwrap();
            let names: Vec<String> = e
                .fields()
                .map(|(n, _)| n.to_string())
                .filter(|n| n.starts_with("KPEX_PASSKEY_"))
                .collect();
            for n in names {
                e.remove_field(&n);
            }
        }
    });
    assert_eq!(code(&reply), Some(22));
    assert_eq!(f.made(), 0, "no key pair");
    assert!(
        !f.slot(0, |s| s.changes.contains(&Changed::Data)),
        "nothing stored"
    );
    f.e(1, |e| {
        assert!(e.fields().all(|(n, _)| !n.starts_with("KPEX_PASSKEY_")));
    });
    assert_eq!(
        f.log(),
        ["overwrite", "verify"],
        "no prompt after the panel"
    );
    // R2-1a: the entry deleted meanwhile: 18 at step 3.
    f.slot(0, |s| s.vault = vault_v());
    let mut once = true;
    let reply = changed_while_shown(&f, &p1, move |s| {
        if std::mem::take(&mut once) {
            s[0].vault.root.entries.retain(|e| e.uuid != id(1));
        }
    });
    assert_eq!(reply, Err(18), "R2-1a");
    assert_eq!(f.made(), 0);
}

/// R2-5a (C1-05): "Browser Passkeys" was there at step 8, so no group
/// question showed; while the panel shows it is deleted. INT-04.19 step 10:
/// 18, nothing made or stored, and no "Browser Passkeys" made without the
/// question. The same for the target's own group (Work) deleted.
#[test]
fn r2_5_int04_57_the_target_group_gone_ends_18() {
    let f = Fixture::new();
    for (name, r) in [
        ("default", r1()),
        (
            "given",
            with(r1(), "target", f.place(0, "group", &entry_id(gid(1)))),
        ),
    ] {
        f.slot(0, |s| {
            s.vault = vault_v();
            s.changes.clear();
        });
        f.v(|v| v.root.groups.push(group(12, "Browser Passkeys")));
        let gone = if name == "default" { gid(12) } else { gid(1) };
        let log = f.log().len();
        let mut once = true;
        let reply = changed_while_shown(&f, &r, move |s| {
            if std::mem::take(&mut once) {
                s[0].vault.root.groups.retain(|g| g.uuid != gone);
            }
        });
        assert_eq!(reply, Err(18), "({name})");
        assert_eq!(f.made(), 0, "({name}) no key pair");
        assert!(
            !f.slot(0, |s| s.changes.contains(&Changed::Data)),
            "({name}) nothing stored"
        );
        assert_eq!(f.log()[log..], ["verify"], "({name}) no group question");
        assert!(
            f.v(|v| v
                .root
                .groups
                .iter()
                .all(|g| g.uuid != gone && (name == "given" || g.name != "Browser Passkeys"))),
            "({name}) no group made without the question"
        );
    }
}

/// Bytes from tools that are not Larsal's code (lead ruling (4), R2-8):
/// the flags `1D`, E7-S5 run 1's proof/independent/webauthn_bytes.py (flags T56).
#[test]
fn t102_int04_57_sign_in_checks_again() {
    let f = Fixture::new();
    let fresh = || {
        let mut v = vault_v();
        let mut hidden = group(2, "Hidden");
        hidden
            .custom_data
            .items
            .push(item("BrowserHideEntry", "true"));
        v.root.groups.push(hidden);
        v
    };
    let site = String::from_utf8(SITE.to_vec()).unwrap();
    let runs: Vec<(&str, Change)> = vec![
        (
            "a",
            Box::new(|s: &mut Vec<Slot>| move_entry(&mut s[0].vault, id(1), gid(4))),
        ),
        (
            "b",
            Box::new(|s: &mut Vec<Slot>| s[0].vault.root.entries.retain(|e| e.uuid != id(1))),
        ),
        (
            "c",
            Box::new(|s: &mut Vec<Slot>| move_entry(&mut s[0].vault, id(1), gid(2))),
        ),
        (
            "d",
            Box::new(move |s: &mut Vec<Slot>| {
                let e = find(&mut s[0].vault, id(1)).unwrap();
                e.custom_data.items.push(item(
                    &site,
                    r#"{"Allow":[],"Deny":["example.com"],"Realm":""}"#,
                ));
            }),
        ),
    ];
    for (name, change) in runs {
        f.slot(0, |s| s.vault = fresh());
        let mut change = Some(change);
        *f.demo.on_verify.lock().unwrap() = Some(Box::new(move |s| {
            if let Some(mut c) = change.take() {
                c(s);
            }
        }));
        let screen = f.screen(password);
        let reply = f.get(&f.a1());
        screen.done();
        assert_eq!(reply, Err(18), "({name})");
    }
    f.slot(0, |s| s.vault = fresh());
    let mut once = true;
    *f.demo.on_verify.lock().unwrap() = Some(Box::new(move |s| {
        if std::mem::take(&mut once) {
            s[0].password = "demo-pass-2".into();
            s[0].changed = true;
        }
    }));
    let screen = f.screen(password);
    let reply = f.get(&f.a1());
    screen.done();
    assert_eq!(code(&reply), Some(23), "(e)");
    assert_eq!(f.signed(), 0);
    f.slot(0, |s| {
        s.vault = fresh();
        s.password = "demo-pass".into();
        s.changed = false;
    });
    let mut once = true;
    *f.demo.on_verify.lock().unwrap() = Some(Box::new(move |s| {
        if std::mem::take(&mut once) {
            move_entry(&mut s[0].vault, id(1), gid(1));
        }
    }));
    let screen = f.screen(password);
    let reply = f.get(&f.a1());
    screen.done();
    assert_eq!(flags(credential(&reply)), 0x1D, "(f)");
}

/// INT-04.57's one step (lead ruling (7)): a merge that comes between the
/// checks and the store waits for the vault, and lands after the store.
/// No wall clock: the merge thread says when it found the vault held.
#[test]
fn int04_57_a_merge_between_the_checks_and_the_store_lands_after_it() {
    for get in [false, true] {
        let f = Fixture::new();
        *f.demo.hook.lock().unwrap() = Some(Box::new(|demo: &Arc<Demo>| {
            let _merge = demo.merge(1, |v| move_entry(v, id(1), gid(4)));
            demo.wait_tried();
        }));
        let screen = f.confirm();
        let target = with(
            with_pk(
                r1(),
                "user",
                obj(r#"{"id":"ZGVtby11c2VyLTE","name":"alice"}"#),
            ),
            "target",
            f.place(0, "id", &entry_id(id(1))),
        );
        let screen = {
            let s = screen;
            if !get {
                let s2 = f.screen(|q| match q {
                    Question::Overwrite(_) => Some(Answer::Yes),
                    _ => confirm(q),
                });
                s.done();
                s2
            } else {
                s
            }
        };
        let reply = if get {
            f.get(&f.a1())
        } else {
            f.create(&target)
        };
        screen.done();
        credential(&reply);
        // The merge thread ends once it applied.
        let deadline = Instant::now() + Duration::from_secs(10);
        while !f.demo.seen.lock().unwrap().contains(&Seen::Merged) {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        let seen = f.demo.seen.lock().unwrap().clone();
        let tail: Vec<Seen> = seen
            .iter()
            .skip_while(|s| !matches!(s, Seen::WithVerify(_)))
            .cloned()
            .collect();
        let Some(Seen::WithVerify(n)) = tail.first().cloned() else {
            panic!("{seen:?}")
        };
        if get {
            assert_eq!(
                tail,
                [Seen::WithVerify(n), Seen::Held(n), Seen::Merged],
                "get: {seen:?}"
            );
        } else {
            assert_eq!(
                tail,
                [
                    Seen::WithVerify(n),
                    Seen::Held(n),
                    Seen::Stored(n),
                    Seen::Merged
                ],
                "create: {seen:?}"
            );
        }
        f.v(|v| assert_eq!(group_of(v, id(1)), Some(gid(4)), "the merge landed after"));
    }
}

// ---------------------------------------------------------------------------
// Step (e): flags.

/// Bytes from tools that are not Larsal's code (lead ruling (4), R2-8),
/// scripts and output in E7-S5 run 1's proof/independent/: rfc6979_p256.py
/// (T56's exact signature, RFC 6979 section 3.2 with plain integers, checked
/// first on its appendix A.2.5), openssl_checks.sh (/usr/bin/openssl
/// verifies T56's signature with P1's public key; T56's client data hash)
/// and webauthn_bytes.py (T56's authenticator data; the flag bytes of T08,
/// T09, T90 and T94).
#[test]
fn t08_t09_t56_t90_t94_int04_5_33_sign_in_flags() {
    let f = Fixture::new();
    let run = |f: &Fixture, be: Option<&str>, bs: Option<&str>| {
        f.e(1, |e| {
            e.remove_field(BE);
            e.remove_field(BS);
            if let Some(be) = be {
                set(e, BE, be, false);
            }
            if let Some(bs) = bs {
                set(e, BS, bs, false);
            }
        });
        let screen = f.confirm();
        let reply = f.get(&f.a1());
        screen.done();
        reply
    };
    let signed = f.signed();
    let c = run(&f, Some("1"), Some("1"));
    let c = credential(&c);
    // T56.
    assert_eq!(
        member(c, &["response", "authenticatorData"]).as_str(),
        Some("o3mm9u6vuaVeN4wRgDTidR5oL6ufLTCrE9ISVYbOGUcdAAAAAA")
    );
    assert_eq!(
        member(c, &["response", "signature"]).as_str(),
        Some(
            "MEQCIEJXDTD3P2Q3NGqVofE4S7Mk3TQc217Xx5adalAkVglnAiAMDI9UMy4iWgQ8FPZa77GYsDxDb3ZErWslQaxqcJzT4A"
        )
    );
    assert_eq!(
        member(c, &["response", "userHandle"]).as_str(),
        Some("ZGVtby11c2VyLTE")
    );
    assert_eq!(member(c, &["id"]).as_str(), Some(C1));
    assert_eq!(
        member(c, &["authenticatorAttachment"]).as_str(),
        Some("platform")
    );
    let mut message = bytes(c, &["response", "authenticatorData"]);
    message.extend_from_slice(
        larsal_crypto::hash::sha256(&[&bytes(c, &["response", "clientDataJSON"])]).expose(),
    );
    assert_eq!(
        larsal_crypto::sign::p256_verify(
            &hex(K1_SEC1),
            &message,
            &bytes(c, &["response", "signature"])
        ),
        Ok(())
    );
    assert_eq!(
        flags(credential(&run(&f, Some("true"), Some("0")))),
        0x0D,
        "T09"
    );
    assert_eq!(
        flags(credential(&run(&f, Some("TRUE"), Some("")))),
        0x05,
        "T94 run 1"
    );
    assert_eq!(
        flags(credential(&run(&f, Some("1"), None))),
        0x0D,
        "T94 run 2"
    );
    assert_eq!(flags(credential(&run(&f, None, None))), 0x05, "T08");
    let before = f.signed();
    assert_eq!(code(&run(&f, None, Some("1"))), Some(31), "T94 run 3");
    assert_eq!(code(&run(&f, Some("0"), Some("1"))), Some(31), "T90");
    assert_eq!(f.signed(), before, "no signature for BS without BE");
    assert!(f.signed() > signed);
}

/// Bytes from tools that are not Larsal's code (lead ruling (4), R2-8),
/// scripts and output in E7-S5 run 1's proof/independent/: webauthn_bytes.py
/// (T08's flags `05`; T51's RP ID hash of shop.example) and
/// openssl_checks.sh (the same hash).
#[test]
fn t08_t51_int04_5_31_p2_with_no_flag_fields_signs_05() {
    let f = Fixture::new();
    let a = with(
        with_pk(
            with_pk(
                with(a1(), "origin", "https://shop.example".into()),
                "rpId",
                "shop.example".into(),
            ),
            "allowCredentials",
            obj(&format!(r#"[{{"id":"{C2}","type":"public-key"}}]"#)),
        ),
        "entry",
        f.place(0, "id", &entry_id(id(3))),
    );
    let screen = f.confirm();
    let reply = f.get(&a);
    screen.done();
    let c = credential(&reply);
    assert_eq!(flags(c), 0x05);
    let data = bytes(c, &["response", "authenticatorData"]);
    assert_eq!(
        data[..32],
        hex("0F59463C606C5B0E5D3DA81F36E3F7C175AC230C60E75C2144CE3B752247607C")[..32]
    );
    let mut message = data.clone();
    message.extend_from_slice(
        larsal_crypto::hash::sha256(&[&bytes(c, &["response", "clientDataJSON"])]).expose(),
    );
    let public = hex("B96352AB8BAA1DAEB327A6D3FB83658F5F9A8E9E23E40F1D5241818F0665C079");
    assert_eq!(
        larsal_crypto::sign::ed25519_verify(
            &public,
            &message,
            &bytes(c, &["response", "signature"])
        ),
        Ok(())
    );
}

/// Bytes from tools that are not Larsal's code (lead ruling (4), R2-8):
/// the flags `1D`, E7-S5 run 1's proof/independent/webauthn_bytes.py (flags T56).
#[test]
fn t03_t05_int04_3_stored_key_forms() {
    let f = Fixture::new();
    let one_line = K1.lines().collect::<String>();
    f.e(1, |e| set(e, PEM, &one_line, true));
    let screen = f.confirm();
    let reply = f.get(&f.a1());
    screen.done();
    assert_eq!(flags(credential(&reply)), 0x1D);
    // T05: a P-384 key: 31.
    let mut der = hex("304E 020100 3010 06072A8648CE3D0201 06052B81040022 0437 3035 020101 0430");
    der.extend([7u8; 48]);
    let p384 = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::encode(Form::Padded, &der)
    );
    f.e(1, |e| set(e, PEM, &p384, true));
    let screen = f.confirm();
    let reply = f.get(&f.a1());
    screen.done();
    assert_eq!(code(&reply), Some(31));
}

#[test]
fn t06_int04_4_generated_user_id_wins() {
    let f = Fixture::new();
    f.e(1, |e| {
        set(e, "KPEX_PASSKEY_GENERATED_USER_ID", "Zm9yZWlnbi1pZA", true)
    });
    let a = with_pk(
        f.a1(),
        "allowCredentials",
        obj(r#"[{"id":"Zm9yZWlnbi1pZA","type":"public-key"}]"#),
    );
    let screen = f.confirm();
    let reply = f.get(&a);
    screen.done();
    assert_eq!(
        member(credential(&reply), &["id"]).as_str(),
        Some("Zm9yZWlnbi1pZA")
    );
    assert_eq!(f.get(&f.a1()), Err(15), "C1 no longer answers");
}

#[test]
fn t65_int04_44_no_change_on_use() {
    let f = Fixture::new();
    let before = f.v(|v| find(v, id(1)).unwrap().duplicate(true));
    let screen = f.confirm();
    credential(&f.get(&f.a1()));
    screen.done();
    f.v(|v| {
        let e = find(v, id(1)).unwrap();
        assert!(e.same_as(&before));
        assert_eq!(e.times.last_modification, before.times.last_modification);
        assert!(e.custom_data.get("BrowserLastUse").is_some());
    });
    assert!(!f.slot(0, |s| s.changes.contains(&Changed::Data)));
    assert!(f.slot(0, |s| s.changes.contains(&Changed::View)));
}

/// T104 (INT-04.5, INT-04.33, FEA-08.47): a passkey that FEA-08.47's
/// import wrote signs with BE and BS set (`1D`), and its signature
/// verifies with P1's public key. Bytes from tools that are not Larsal's
/// code (lead ruling (4), R2-8): E7-S5 run 1's
/// proof/independent/webauthn_bytes.py (the flags `1D`, H = C1, K = K1's
/// DER).
#[test]
fn t104_fea08_47_imported_passkey_signs_1d() {
    use larsal_core::import::{Context, bitwarden};
    let f = Fixture::new();
    f.v(|v| v.root.entries.retain(|e| e.uuid != id(1)));
    let h = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
    let k = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFO0mBiERh5J1d0-ZGtQqZRub8OxZ2f2ES_PiR8GdzBmhRANCAAS6B148QyqG2wZnYQS6trlr6Z5GLMH8QrizCy9u7t9LQw48eo88I5vZRshTQUzcJGCcuQ5FKOfhfj447uQxVgK7";
    let export = format!(
        r#"{{"folders":[],"items":[{{"name":"Example","login":{{"username":"alice","uris":[{{"uri":"https://example.com"}}],"fido2Credentials":[{{"credentialId":"{h}","keyValue":"{k}","rpId":"example.com","userName":"alice","userHandle":"ZGVtby11c2VyLTE"}}]}}}}]}}"#
    );
    let cancel = AtomicBool::new(false);
    let imported = bitwarden::read(
        export.as_bytes(),
        None,
        &Context::new(time(T), &larsal_core::time::Utc, &cancel),
    )
    .unwrap();
    let e = imported.vault.root.entries[0].duplicate(true);
    assert_eq!(e.value(CRED), C1);
    for n in [BE, BS] {
        assert_eq!(e.value(n), "1", "{n}");
        assert!(!e.field(n).unwrap().protected, "{n}");
    }
    let imported_id = e.uuid;
    f.v(|v| v.root.entries.push(e));
    let a = with(a1(), "entry", f.place(0, "id", &entry_id(imported_id)));
    let screen = f.confirm();
    let reply = f.get(&a);
    screen.done();
    let c = credential(&reply);
    assert_eq!(flags(c), 0x1D);
    let mut message = bytes(c, &["response", "authenticatorData"]);
    message.extend_from_slice(
        larsal_crypto::hash::sha256(&[&bytes(c, &["response", "clientDataJSON"])]).expose(),
    );
    assert_eq!(
        larsal_crypto::sign::p256_verify(
            &hex(K1_SEC1),
            &message,
            &bytes(c, &["response", "signature"])
        ),
        Ok(())
    );
}

/// APP-06.31 (D-INT04-17 (1)): while Rust checks the typed password the
/// verify panel stays on screen, busy, without its error line, and takes
/// no answer; a wrong password brings it back with M06-06; the end of the
/// request closes it and the screen reads again.
/// Bytes from tools that are not Larsal's code (lead ruling (4), R2-8):
/// the flags `1D`, E7-S5 run 1's proof/independent/webauthn_bytes.py (flags T56).
#[test]
fn app06_31_the_verify_panel_stays_busy_while_rust_checks() {
    let f = Fixture::new();
    let prompts = f.prompts.clone();
    let checks = Arc::new(Mutex::new(Vec::new()));
    let log = checks.clone();
    *f.demo.on_verify.lock().unwrap() = Some(Box::new(move |_| {
        let (n, q) = prompts
            .current()
            .expect("the panel stays while Rust checks");
        let Question::Verify(v) = q else {
            panic!("not the verify panel")
        };
        let taken = prompts.answer(n, Answer::Deny { remember: false });
        log.lock().unwrap().push((v.busy, v.error, taken));
    }));
    let mut tries = vec![typed("wrong"), typed("demo-pass")].into_iter();
    let screen = f.screen(move |q| {
        matches!(q, Question::Verify(_))
            .then(|| tries.next())
            .flatten()
    });
    let reply = f.get(&f.a1());
    let shown = screen.done();
    *f.demo.on_verify.lock().unwrap() = None;
    assert_eq!(flags(credential(&reply)), 0x1D);
    assert_eq!(
        *checks.lock().unwrap(),
        [(true, None, false), (true, None, false)],
        "busy twice, no answer taken"
    );
    let errors: Vec<Option<String>> = shown
        .into_iter()
        .map(|q| match q {
            Question::Verify(v) => v.error,
            _ => panic!("only the verify panel"),
        })
        .collect();
    assert_eq!(
        errors,
        [
            None,
            Some("Wrong password, key file or security key. Check them and try again.".into())
        ]
    );
    assert!(f.prompts.current().is_none());
    // The screen read again for each question, each busy state and the
    // end, with no closed panel between (two asks, two answers, the end).
    assert_eq!(f.reads.load(Ordering::SeqCst), 5);
}

// ---------------------------------------------------------------------------
// Ruling (1)'s rows built in round 1's second part: INT-01 T76 and INT-04
// T14, T34, T35, T91 and T93.

/// The base64 the channel's wire members use (INT-01.20).
fn wire(bytes: &[u8]) -> String {
    base64::encode(Form::Padded, bytes)
}

/// INT-01's test client without the socket: hello, the proof and sealed
/// boxes through [`Bridge`], with larsal-crypto's channel functions, as
/// `tests/int01.rs`'s client speaks them over Larsal's sockets.
struct Channel {
    side: Bridge,
    sid: String,
    key: [u8; 32],
    app: [u8; 32],
    request: SecretBytes,
    reply: SecretBytes,
    nonce: u64,
}

impl Channel {
    fn take(side: &mut Bridge, message: &str) -> Value {
        let reply = side
            .take(1, Route::Port, message.as_bytes(), Instant::now())
            .expect("a reply");
        json::from_slice(&reply).unwrap()
    }

    fn hello(handler: Arc<dyn SharedHandler>) -> Self {
        let mut side = Bridge::shared("test", handler);
        let client = Secret::generate().unwrap();
        let key = client.public();
        let hello = Self::take(
            &mut side,
            &format!(
                r#"{{"type":"hello","versions":[1],"key":"{}","browser":"Firefox"}}"#,
                wire(&key)
            ),
        );
        let app: [u8; 32] =
            base64::decode(Form::Padded, hello.get("key").unwrap().as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
        let z = client.agree(&app).unwrap();
        Self {
            sid: hello.get("sid").unwrap().as_str().unwrap().to_owned(),
            request: bridge::request_key(&z, &key, &app).unwrap(),
            reply: bridge::reply_key(&z, &key, &app).unwrap(),
            side,
            key,
            app,
            nonce: 0,
        }
    }

    fn next(&mut self) -> [u8; 12] {
        self.nonce += 1;
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&self.nonce.to_be_bytes());
        n
    }

    /// `content` sealed with `nonce`; the opened reply.
    fn sealed(&mut self, content: &str, nonce: [u8; 12]) -> Value {
        let sealed = bridge::seal(&self.request, &nonce, content.as_bytes()).unwrap();
        let message = format!(
            r#"{{"type":"box","sid":"{}","nonce":"{}","box":"{}"}}"#,
            self.sid,
            wire(&nonce),
            wire(&sealed)
        );
        let reply = Self::take(&mut self.side, &message);
        assert_eq!(
            reply.get("type").and_then(Value::as_str),
            Some("box"),
            "{reply:?}"
        );
        let sealed =
            base64::decode(Form::Padded, reply.get("box").unwrap().as_str().unwrap()).unwrap();
        json::from_slice(bridge::open(&self.reply, &nonce, &sealed).unwrap().expose()).unwrap()
    }

    /// A request of `kind` with `content`, sealed with a fresh nonce.
    fn ask(&mut self, kind: &str, content: &Map) -> Value {
        let mut content = content.clone();
        content.insert("type".into(), kind.into());
        content.insert("req".into(), 9u64.into());
        let nonce = self.next();
        self.sealed(&json::to_string(&Value::Object(content)), nonce)
    }

    /// INT-01.28: proves `id` on this session.
    fn prove(&mut self, id: &Secret) {
        let nonce = self.next();
        let z = id.agree(&self.app).unwrap();
        let key = bridge::proof_key(&z, &self.key, &self.app, &id.public()).unwrap();
        let proof = bridge::seal(&key, &nonce, &self.key).unwrap();
        let reply = self.sealed(
            &format!(
                r#"{{"type":"check","req":5,"id_key":"{}","proof":"{}"}}"#,
                wire(&id.public()),
                wire(&proof)
            ),
            nonce,
        );
        assert!(reply.get("error").is_none(), "{reply:?}");
    }
}

fn error_of(reply: &Value) -> Option<u64> {
    reply.get("error").and_then(Value::as_u64)
}

/// INT-01 T76 (INT-01.32): `passkey.create` and `passkey.get` through the
/// channel, as INT-01's test client sends them, on a session proven for
/// V; the reference's action names get 12, options under `publicKey` count
/// as missing (24), and `groupName` is no `target` (18).
#[test]
fn int01_t76_passkey_requests_through_the_channel() {
    let f = Fixture::new();
    let id = Secret::generate().unwrap();
    f.v(|v| associate(v, "t76", &id.public()));
    let handler: Arc<dyn SharedHandler> =
        Arc::new(VaultSide::new(f.demo.clone(), f.prompts.clone()));
    let mut c = Channel::hello(handler);
    c.prove(&id);
    let screen = f.confirm();
    let made = c.ask("passkey.create", &r1());
    let got = c.ask("passkey.get", &f.a1());
    let shown = screen.done();
    assert_eq!(
        shown.iter().filter(|q| kind(q) == "verify").count(),
        2,
        "the verify panel for each"
    );
    for (reply, member_name) in [(&made, "publicKey"), (&got, "signature")] {
        assert_eq!(error_of(reply), None, "{reply:?}");
        let response = reply.get("response").and_then(Value::as_object).unwrap();
        assert!(response.get("errorCode").is_none(), "{response:?}");
        assert!(
            member(response, &["response", member_name])
                .as_str()
                .is_some(),
            "{member_name}"
        );
    }
    for kind in ["passkeys-register", "passkeys-get"] {
        assert_eq!(error_of(&c.ask(kind, &r1())), Some(12), "{kind}");
    }
    let mut under = r1();
    let options = under.remove("public_key").unwrap();
    under.insert("publicKey".into(), options);
    assert_eq!(error_of(&c.ask("passkey.create", &under)), Some(24));
    let mut named = r1();
    named.remove("target");
    named.insert("groupName".into(), "Web".into());
    assert_eq!(error_of(&c.ask("passkey.create", &named)), Some(18));
    assert_eq!((f.made(), f.signed()), (1, 1));
}

/// The titles `logins.find` offers on `url` (INT-02.20), with the
/// `passkey` flag of each.
fn offered(f: &Fixture, url: &str) -> Vec<(String, bool)> {
    let mut c = Map::new();
    c.insert("url".into(), url.into());
    c.insert("top_url".into(), url.into());
    let Ok(reply) = f.send_on(&f.live, "logins.find", &c) else {
        return Vec::new();
    };
    reply
        .get("entries")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|e| {
            (
                e.get("title").and_then(Value::as_str).unwrap().to_owned(),
                e.get("passkey") == Some(&Value::Bool(true)),
            )
        })
        .collect()
}

/// INT-04 T14 (INT-04.8): the RP field joins the entry's URLs for login
/// matching: P1 with its URL cleared is still offered on the page, and not
/// without its RP field.
#[test]
fn t14_int04_8_the_rp_field_offers_the_entry_for_password_fill() {
    let f = Fixture::new();
    let p1 = ("Example (Passkey)".to_owned(), true);
    f.e(1, |e| set(e, "URL", "", false));
    assert!(offered(&f, "https://example.com/login").contains(&p1));
    f.e(1, |e| e.remove_field(RP));
    let titles = offered(&f, "https://example.com/login");
    assert!(!titles.iter().any(|(t, _)| *t == p1.0), "{titles:?}");
}

/// INT-04 T34 (INT-04.19): an RP ID the origin may not use gets 28 before
/// any prompt, with two vaults to choose from.
#[test]
fn t34_int04_19_rp_id_refused_before_the_vault_picker() {
    let f = Fixture::new();
    f.unlock_w();
    f.options(|o| o.search_all = true);
    let screen = f.screen(|_| None);
    let reply = f.create(&with_pk(
        r1(),
        "rp",
        obj(r#"{"id":"another.com","name":"Example"}"#),
    ));
    let shown = screen.done();
    assert_eq!(code(&reply), Some(28));
    assert_eq!(
        shown.iter().map(kind).collect::<Vec<_>>(),
        Vec::<&str>::new()
    );
    assert_eq!(f.made() + f.signed(), 0);
}

/// INT-04 T35 (INT-04.19): without `excludeCredentials` the passkey is
/// stored and the reply is the normal one.
#[test]
fn t35_int04_19_no_exclude_list_is_stored() {
    let f = Fixture::new();
    let before = f.v(|v| all_entries(v));
    let screen = f.confirm();
    let reply = f.create(&without_pk(r1(), "excludeCredentials"));
    screen.done();
    let c = credential(&reply);
    let (made, _) = new_entry(&f, 0, &before);
    f.v(|v| {
        assert_eq!(
            find(v, made).unwrap().value(CRED),
            member(c, &["id"]).as_str().unwrap()
        );
    });
}

/// INT-04 T91 (INT-04.41, INT-04.20, INT-02.13): a remembered deny for the
/// site on P1: 18 for the sign-in and for the save into P1, before any
/// prompt; P1 unchanged.
#[test]
fn t91_int04_41_20_remembered_deny_boxed_18() {
    let f = Fixture::new();
    let site = String::from_utf8(SITE.to_vec()).unwrap();
    f.e(1, |e| {
        e.custom_data.items.push(item(
            &site,
            r#"{"Allow":[],"Deny":["example.com"],"Realm":""}"#,
        ));
    });
    let before = f.v(|v| find(v, id(1)).unwrap().duplicate(true));
    let screen = f.screen(|_| None);
    assert_eq!(f.get(&f.a1()), Err(18));
    let r = with(
        with_pk(
            r1(),
            "user",
            obj(r#"{"id":"ZGVtby11c2VyLTE","name":"alice"}"#),
        ),
        "target",
        f.place(0, "id", &entry_id(id(1))),
    );
    assert_eq!(f.create(&r), Err(18));
    let shown = screen.done();
    assert_eq!(
        shown.iter().map(kind).collect::<Vec<_>>(),
        Vec::<&str>::new()
    );
    f.v(|v| assert!(find(v, id(1)).unwrap().same_as(&before)));
    assert_eq!(f.made() + f.signed(), 0);
}

/// INT-04 T93 (INT-04.42, INT-04.8): P4, made at `login.example.com` for
/// the RP ID `example.com`, is offered and signs on the parent and on a
/// sibling through its RP field; at port 8443 neither, until that URL is
/// one of P4's additional URLs.
#[test]
fn t93_int04_42_8_the_rp_field_fits_parent_and_sibling_not_another_port() {
    let f = Fixture::new();
    f.v(|v| {
        let mut p4 = entry(7, "Login (Passkey)", "", "", "https://login.example.com");
        passkey(
            &mut p4,
            "example.com",
            "",
            "4OHi4-Tl5ufo6err7O3u7_Dx8vP09fb3-Pn6-_z9_v8",
            "ZGVtby11c2VyLTQ",
            K1,
            Some(("1", "1")),
        );
        v.root.entries.push(p4);
    });
    let p4 = ("Login (Passkey)".to_owned(), true);
    let sign = |origin: &str| {
        let a = with(
            with_pk(
                with(f.a1(), "origin", origin.into()),
                "allowCredentials",
                obj("[]"),
            ),
            "entry",
            f.place(0, "id", &entry_id(id(7))),
        );
        let screen = f.confirm();
        let reply = f.get(&a);
        (reply, screen.done().len())
    };
    for origin in ["https://example.com", "https://mail.example.com"] {
        assert!(offered(&f, &format!("{origin}/")).contains(&p4), "{origin}");
        let (reply, _) = sign(origin);
        assert_eq!(
            member(credential(&reply), &["id"]).as_str(),
            Some("4OHi4-Tl5ufo6err7O3u7_Dx8vP09fb3-Pn6-_z9_v8"),
            "{origin}"
        );
    }
    let port = "https://example.com:8443";
    let titles = offered(&f, &format!("{port}/"));
    assert!(!titles.iter().any(|(t, _)| *t == p4.0), "{titles:?}");
    assert_eq!(sign(port), (Err(18), 0), "no verify panel");
    f.e(7, |e| set(e, "KP2A_URL", port, false));
    assert!(offered(&f, &format!("{port}/")).contains(&p4));
    let (reply, _) = sign(port);
    credential(&reply);
}

/// APP-06 T72 (APP-06.31, INT-04.56 step 2) at the panel: the security
/// key is gone at the first Confirm. The panel stays, its line is Rust's
/// M06-17 (larsal-ffi's `for_open_error`; larsal-format's
/// `app06_t72_hardware_key_challenged_with_the_kdf_seed` shows no KDF runs
/// then), the request waits for a new try in the same turn, and the next
/// Confirm with the key back passes: one signature, one KDF run.
#[test]
fn app06_t72_a_security_key_problem_keeps_the_panel_for_a_new_try() {
    let f = Fixture::new();
    let gone = "Your security key is not connected. Plug it in, then try again.";
    *f.demo.problem.lock().unwrap() = Some(gone.into());
    let tries = Arc::new(AtomicUsize::new(0));
    let t = tries.clone();
    let screen = f.screen(move |q| {
        let Question::Verify(v) = q else { return None };
        match t.fetch_add(1, Ordering::SeqCst) {
            0 => {
                assert_eq!(v.error, None);
                Some(typed("demo-pass"))
            }
            _ => {
                assert_eq!(v.error.as_deref(), Some(gone));
                Some(typed("demo-pass"))
            }
        }
    });
    let reply = f.get(&f.a1());
    screen.done();
    credential(&reply);
    assert_eq!(tries.load(Ordering::SeqCst), 2);
    assert_eq!(
        f.demo.kdf.load(Ordering::SeqCst),
        1,
        "no KDF for the problem"
    );
    assert_eq!(f.signed(), 1);
}

// ---------------------------------------------------------------------------
// E7-S5 round 3 (the lead's rulings of 2026-12-07)

/// R3-2 (INT-04.28, F-C1R2-02): a request's turn names itself on the line
/// from its start, between two of its prompts and until its end, and its
/// end reads the screen again, also when its last prompt already closed
/// (MI04-02's OK), so Larsal gives back its earlier state once, after the
/// request's last prompt. A turn that showed no prompt ends without a read:
/// it never raised anything.
#[test]
fn r3_2_int04_28_a_turns_end_reads_the_screen_again_once() {
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = reads.clone();
    let prompts = Prompts::new(
        Arc::new(Instant::now),
        Box::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
        }),
    );
    let ask = |text: &str| larsal_browser::Ask {
        vault: 1,
        text: text.into(),
        hidden: false,
    };
    let overwrite = Question::Overwrite(ask(
        "Example - alice already has a passkey. Replace it with the new one?",
    ));
    let notice = Question::Notice(ask(
        "A passkey for this site and account is already in your vault.",
    ));
    let no = &|| false;
    std::thread::scope(|scope| {
        // The screen answers each prompt as it shows, in order.
        let screen = scope.spawn(|| {
            let deadline = Instant::now() + Duration::from_secs(10);
            for kind in ["overwrite", "notice"] {
                let id = loop {
                    match prompts.current() {
                        Some((id, Question::Overwrite(_))) if kind == "overwrite" => break id,
                        Some((id, Question::Notice(_))) if kind == "notice" => break id,
                        _ => assert!(Instant::now() < deadline, "{kind} never showed"),
                    }
                    std::thread::yield_now();
                };
                assert!(prompts.answer(id, Answer::Yes));
            }
        });
        let mut turn = prompts.turn(Duration::from_secs(60), no, no).unwrap();
        let id = prompts
            .turn_id()
            .expect("the turn names itself from its start");
        assert_eq!(
            turn.ask(None, no, no, overwrite),
            larsal_browser::Outcome::Answered(Answer::Yes)
        );
        assert_eq!(prompts.current(), None, "between two prompts");
        assert_eq!(
            prompts.turn_id(),
            Some(id),
            "the turn holds between two prompts"
        );
        assert_eq!(
            turn.ask(None, no, no, notice),
            larsal_browser::Outcome::Answered(Answer::Yes)
        );
        assert_eq!(prompts.current(), None, "MI04-02 closed with its OK");
        let before = reads.load(Ordering::SeqCst);
        drop(turn);
        assert_eq!(
            reads.load(Ordering::SeqCst),
            before + 1,
            "the turn's end reads the screen again, once"
        );
        assert_eq!(prompts.turn_id(), None, "no turn after its end");
        screen.join().unwrap();
    });
    let quiet = prompts.turn(Duration::from_secs(60), no, no).unwrap();
    let before = reads.load(Ordering::SeqCst);
    drop(quiet);
    assert_eq!(reads.load(Ordering::SeqCst), before, "no prompt, no read");
}

/// E24-S5 (INT-04.E24.15, INT-04.E24.18; lead ruling (6)): a demo passkey
/// another provider registered, imported through the exchange core into V,
/// answers a `passkey.get` for E7-S7b's demo page site-a.test with that
/// page's challenge (extension/test/sites/site-a.test/passkey.html) over
/// E7-S5's route, and the assertion verifies with the public key the other
/// provider registered; the signature counter is zero and the authenticator
/// data starts with SHA-256 of the RP ID (R2-15). It imports through
/// larsal-core's Reader, not the Swift custody (LarsalTests
/// r21ExactIdAndHandle covers that path). The in-page path through the
/// extension is E7-S7i's (carried).
#[test]
fn e24_18_r2_15_exchanged_passkey_signs_in_on_the_demo_page_with_the_original_key() {
    use larsal_core::exchange::{Part, Reader, Review, Target, VERSION};
    use larsal_crypto::sign::PasskeyAlg;
    let f = Fixture::new();
    let page = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../extension/test/sites/site-a.test/passkey.html"
    ))
    .unwrap();
    let challenge = page
        .split("data-challenge=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap()
        .to_owned();
    // The other provider's registration: its key, credential id and handle.
    let theirs = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
    let pem = theirs.to_pem().unwrap();
    let body: String = pem
        .expose()
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let der = base64::decode(Form::Padded, &body).unwrap();
    let cred = [0x5Au8; 20];
    let handle = b"site-a demo user";
    let mut r = Reader::new(VERSION).unwrap();
    r.open().unwrap();
    r.passkey("site-a.test", "dana", "Dana Demo").unwrap();
    r.bytes(Part::CredentialId, &cred).unwrap();
    r.bytes(Part::UserHandle, handle).unwrap();
    r.bytes(Part::Key, &der).unwrap();
    r.close().unwrap();
    let staged = r.finish().unwrap();
    let entry = f.v(|v| {
        let review = staged.review(v, time(T)).unwrap();
        assert_eq!(
            review,
            Review {
                new: 1,
                duplicates: 0,
                others: 0,
                unsupported: 0,
                held: 0
            }
        );
        let done = staged.commit(v, Target::Imported, review, time(T)).unwrap();
        done.entries[0]
    });
    let id = base64::encode(Form::Url, &cred);
    let Value::Object(mut request) = obj(&format!(
        r#"{{"origin":"https://site-a.test","public_key":{{
        "challenge":"{challenge}","rpId":"site-a.test",
        "allowCredentials":[{{"id":"{id}","type":"public-key"}}],
        "userVerification":"required","timeout":60000}}}}"#
    )) else {
        unreachable!()
    };
    // The entry the extension's list gave for the page (E7-S5).
    request.insert("entry".into(), f.place(0, "id", &entry_id(entry)));
    let screen = f.confirm();
    let reply = f.get(&request);
    screen.done();
    let c = credential(&reply);
    assert_eq!(member(c, &["id"]).as_str(), Some(id.as_str()));
    assert_eq!(bytes(c, &["response", "userHandle"]), handle.to_vec());
    let data = bytes(c, &["response", "authenticatorData"]);
    // R2-15: the authenticator data starts with SHA-256 of the RP ID.
    assert_eq!(
        &data[..32],
        larsal_crypto::hash::sha256(&[b"site-a.test"]).expose(),
        "R2-15: rpIdHash"
    );
    assert_eq!(&data[33..37], &[0, 0, 0, 0], "the counter is zero");
    let client = bytes(c, &["response", "clientDataJSON"]);
    let client = String::from_utf8(client.clone()).unwrap();
    assert!(
        client.contains(&format!("\"challenge\":\"{challenge}\"")),
        "{client}"
    );
    assert!(
        client.contains("\"origin\":\"https://site-a.test\""),
        "{client}"
    );
    let mut message = data.clone();
    message.extend_from_slice(
        larsal_crypto::hash::sha256(&[&bytes(c, &["response", "clientDataJSON"])]).expose(),
    );
    // The original relying party's public key: the SEC1 point at the end of
    // the SPKI the other provider registered.
    let spki = theirs.spki().unwrap();
    let point = &spki[spki.len() - 65..];
    assert_eq!(
        larsal_crypto::sign::p256_verify(point, &message, &bytes(c, &["response", "signature"])),
        Ok(())
    );
}

// ---------------------------------------------------------------------------
// Lead ruling R4-1 (MOD-08.28, MOD-08's note "References can exfiltrate"):
// no text from a site or another provider becomes a live reference in an
// entry. Checker 2's round 3 probes t5-r1-import and t5-r1-base, adopted
// (builds/e24s5/r3/c2): the vault V holds "Login only" with the password
// "pw-demo"; no fill may send it to the passkey's site.

/// Allows every access question (Checker 2's `c2_allow`).
fn r41_allow(q: &Question) -> Option<Answer> {
    match q {
        Question::Access(a) => Some(Answer::Allow {
            checked: vec![true; a.rows.len()],
            remember: false,
        }),
        _ => confirm(q),
    }
}

/// The user name the browser gets for a sign-in on `site` from entry `id`:
/// `logins.find`, then `logins.get` with the question allowed (Checker 2's
/// `c2_sign_in`).
fn r41_sign_in(f: &Fixture, site: &str, id: Uuid) -> String {
    let url = format!(r#""url":"https://{site}/","top_url":"https://{site}/""#);
    let Value::Object(find) = obj(&format!("{{{url}}}")) else {
        unreachable!()
    };
    let _ = f.send_on(&f.live, "logins.find", &find);
    let Value::Object(get) = obj(&format!(
        r#"{{"ids":[{{"vault":"{}","id":"{}"}}],{url}}}"#,
        f.vid(0),
        entry_id(id)
    )) else {
        unreachable!()
    };
    let screen = f.screen(r41_allow);
    let got = f.send_on(&f.live, "logins.get", &get);
    screen.done();
    got.unwrap()["entries"].as_array().unwrap()[0]
        .as_object()
        .unwrap()["username"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// One passkey of `site` for `user`, imported and committed as the
/// exchange does (Checker 2's `c2_import`); its review counts `held`.
fn r41_import(f: &Fixture, site: &str, user: &str, held: u32) -> Uuid {
    use larsal_core::exchange::{Part, Reader, Target, VERSION};
    use larsal_crypto::sign::PasskeyAlg;
    let pem = PasskeyKey::generate(PasskeyAlg::Es256)
        .unwrap()
        .to_pem()
        .unwrap();
    let body: String = pem
        .expose()
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let der = base64::decode(Form::Padded, &body).unwrap();
    let mut r = Reader::new(VERSION).unwrap();
    r.open().unwrap();
    r.passkey(site, user, "Dana Demo").unwrap();
    r.bytes(Part::CredentialId, &[0x5A; 20]).unwrap();
    r.bytes(Part::UserHandle, b"demo user").unwrap();
    r.bytes(Part::Key, &der).unwrap();
    r.close().unwrap();
    let staged = r.finish().unwrap();
    f.v(|v| {
        let review = staged.review(v, time(T)).unwrap();
        assert_eq!(review.held, held, "{user}: the review counts it");
        let done = staged.commit(v, Target::Imported, review, time(T)).unwrap();
        done.entries[0]
    })
}

/// R4-1 (a), t5-r1-import: an account name from another provider that the
/// browser save guard refuses stays in the passkey's own field; the entry's
/// user name is empty, so `logins.get` sends no other entry's value. A
/// plain name is the control.
#[test]
fn r4_1_a_an_imported_account_name_never_sends_another_entrys_password() {
    let f = Fixture::new();
    let id = r41_import(&f, "site-a.test", "dana", 0);
    assert_eq!(r41_sign_in(&f, "site-a.test", id), "dana", "control");
    for (site, name) in [
        ("site-b.test", "{REF:P@T:Login only}"),
        ("site-c.test", "{REF:P@I:02020202020202020202020202020202}"),
        ("site-d.test", "{S:KPEX_PASSKEY_PRIVATE_KEY_PEM}"),
    ] {
        let id = r41_import(&f, site, name, 1);
        let got = r41_sign_in(&f, site, id);
        assert_ne!(got, "pw-demo", "{site} receives the password of Login only");
        assert_eq!(got, "", "{name}: the entry's user name stays empty");
        f.v(|v| {
            let e = find(v, id).unwrap();
            assert_eq!(e.value("UserName"), "");
            assert_eq!(e.value("KPEX_PASSKEY_USERNAME"), name, "kept exactly");
        });
    }
}

/// R4-1 (b), t5-r1-base: `passkey.create` with a user name the guard
/// refuses gets error 34 before any question, as `logins.save` gives a
/// login with one: no key pair is made and nothing is saved.
#[test]
fn r4_1_b_a_pages_account_name_the_guard_refuses_gets_34_and_nothing_saved() {
    let f = Fixture::new();
    let before = f.v(|v| all_entries(v));
    for name in [
        "{REF:P@T:Login only}",
        "{S:KPEX_PASSKEY_PRIVATE_KEY_PEM}",
        "{USERNAME}",
        "carol {REF:P@T:Login only}",
    ] {
        let screen = f.confirm();
        let reply = f.create(&with_pk(
            r1(),
            "user",
            obj(&format!(r#"{{"id":"ZGVtby11c2VyLTM","name":"{name}"}}"#)),
        ));
        let seen = screen.done();
        assert_eq!(reply.map(|_| ()), Err(34), "{name}");
        assert!(seen.is_empty(), "{name}: before any question");
    }
    assert_eq!(f.v(|v| all_entries(v)), before, "nothing saved");
    assert_eq!(f.made(), 0, "no key pair made");
}

/// R4-1 (b): a site name (`rp.name`) the guard refuses gives the title with
/// the RP ID in its place (INT-04.7's form); the sign-in still works.
#[test]
fn r4_1_b_a_site_name_the_guard_refuses_gives_the_rp_id_title() {
    let f = Fixture::new();
    let before = f.v(|v| all_entries(v));
    let screen = f.confirm();
    let reply = f.create(&with_pk(
        r1(),
        "rp",
        obj(r#"{"id":"example.com","name":"{REF:P@T:Login only}"}"#),
    ));
    screen.done();
    credential(&reply);
    let (made, _) = new_entry(&f, 0, &before);
    f.v(|v| {
        let e = find(v, made).unwrap();
        assert_eq!(e.value("Title"), "example.com (Passkey)");
        assert_eq!(e.value("UserName"), "carol");
    });
}

// ---------------------------------------------------------------------------
// Lead ruling R5-1 (C1R4-1): a `.passkey` file's relying party is asked
// `rp_ok` (INT-04.47), as the exchange import asks it. Checker 1's round 4
// probe (builds/e24s5/r4/c1/tools/probe_r41.rs.txt), adopted: at round 4's
// head a file whose `relyingParty` is a reference to "Login only"'s
// password was stored as it came, and `logins.find` offered the imported
// passkey on a page whose host is that password (the matcher resolves the
// relying party field, INT-04.8). Here that password is a dotted host (demo
// data).

/// A `.passkey` file (INT-04.49's six members) with `relying_party` and a
/// fresh ES256 key (Checker 1's `c1r4_file`).
fn r51_file(relying_party: &str) -> Vec<u8> {
    use larsal_crypto::sign::PasskeyAlg;
    r62_file(
        relying_party,
        &PasskeyKey::generate(PasskeyAlg::Es256).unwrap(),
    )
}

/// [`r51_file`] with `key` (R6-2).
fn r62_file(relying_party: &str, key: &PasskeyKey) -> Vec<u8> {
    let pem = key.to_pem().unwrap();
    let pem_json = pem.expose().replace('\n', "\\n");
    format!(
        "{{\"relyingParty\":\"{relying_party}\",\"url\":\"\",\"username\":\"dana\",\"credentialId\":\"AAECAwQFBgcICQoLDA0ODw\",\"userHandle\":\"ZGVtbw\",\"privateKey\":\"{pem_json}\"}}"
    )
    .into_bytes()
}

/// The Import button into V's root (INT-04.47, INT-04.48): the file is read,
/// and placed only when it reads (Checker 1's `c1r4_place`).
fn r51_import(f: &Fixture, file: &[u8]) -> Result<Uuid, larsal_core::import::passkey::Problem> {
    use larsal_core::import::passkey::{Place, place, read};
    let file = read(file)?;
    Ok(f.v(|v| {
        let root = v.root.uuid;
        place(v, &file, Place::New(root), time(T)).unwrap()
    }))
}

/// R5-1 (d): the file is refused (MI04-23 naming `relyingParty`), the vault
/// is unchanged, and `logins.find` on the secret's host offers nothing. A
/// plain relying party is the control: imported, and offered on its own
/// host only.
#[test]
fn r5_1_a_files_relying_party_reference_is_refused_and_never_offered() {
    use larsal_core::import::passkey::Problem;
    let f = Fixture::new();
    f.e(2, |e| set(e, "Password", "secret-oracle.example", true));
    let reference = "{REF:P@T:Login only}";
    assert!(
        f.v(|v| larsal_core::refs::browser_refuses(v, reference, time(T))),
        "the save guard refuses this relying party"
    );
    let before = f.v(|v| v.duplicate());
    assert_eq!(
        r51_import(&f, &r51_file(reference)),
        Err(Problem::Missing("relyingParty".into()))
    );
    assert!(f.v(|v| *v == before), "the vault is unchanged");
    for url in [
        "https://secret-oracle.example/login",
        "https://secret-oracle.example/",
    ] {
        let offered = offered(&f, url);
        assert!(offered.is_empty(), "{url}: {offered:?}");
    }
    let id = r51_import(&f, &r51_file("plain-file.example")).unwrap();
    f.v(|v| assert_eq!(find(v, id).unwrap().value(RP), "plain-file.example"));
    let mine = ("plain-file.example (Passkey)".to_owned(), true);
    assert!(
        offered(&f, "https://plain-file.example/login").contains(&mine),
        "control: offered on its own host"
    );
    assert!(
        offered(&f, "https://secret-oracle.example/login").is_empty(),
        "control: not on the secret's host"
    );
}

// ---------------------------------------------------------------------------
// Lead ruling R6-2 (C1R5-2): an RP ID that came in capitals from a
// `.passkey` file or from another provider's JSON export is stored with its
// ASCII letters lowered, as the exchange import stores one (R3-4), so
// `passkey.get`, which lowers the request's RP ID (INT-04.11), finds it.
// Before, such a passkey imported and never signed.

/// `passkey.get` on https://example.com (the card's A1) for entry `entry`
/// and the stored credential id `cred`: answered, its authenticator data
/// starts with SHA-256 of "example.com", and the signature verifies with
/// `key`'s public key.
fn r62_signs(f: &Fixture, entry: Uuid, cred: &str, key: &PasskeyKey) {
    let allow = obj(&format!(r#"[{{"id":"{cred}","type":"public-key"}}]"#));
    let mut request = with_pk(a1(), "allowCredentials", allow);
    request.insert("entry".into(), f.place(0, "id", &entry_id(entry)));
    let screen = f.confirm();
    let reply = f.get(&request);
    screen.done();
    let c = credential(&reply);
    assert_eq!(member(c, &["id"]).as_str(), Some(cred));
    let data = bytes(c, &["response", "authenticatorData"]);
    assert_eq!(
        &data[..32],
        larsal_crypto::hash::sha256(&[b"example.com"]).expose(),
        "rpIdHash"
    );
    let mut message = data.clone();
    message.extend_from_slice(
        larsal_crypto::hash::sha256(&[&bytes(c, &["response", "clientDataJSON"])]).expose(),
    );
    let spki = key.spki().unwrap();
    assert_eq!(
        larsal_crypto::sign::p256_verify(
            &spki[spki.len() - 65..],
            &message,
            &bytes(c, &["response", "signature"])
        ),
        Ok(())
    );
}

/// R6-2 (INT-04.47, FEA-08.47): a passkey whose RP ID came as EXAMPLE.COM
/// from a `.passkey` file, and one that came as Example.COM in another
/// provider's JSON export, sign on example.com with the key the file or the
/// export carried (before, `passkey.get` answered with an error), and are
/// stored as example.com.
#[test]
fn r6_2_an_rp_id_in_capitals_from_each_reader_signs_on_example_com() {
    use larsal_core::import::{Context, bitwarden, into_group};
    use larsal_crypto::sign::PasskeyAlg;
    static NO_CANCEL: AtomicBool = AtomicBool::new(false);
    let f = Fixture::new();
    let key = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
    let id = r51_import(&f, &r62_file("EXAMPLE.COM", &key)).unwrap();
    r62_signs(&f, id, "AAECAwQFBgcICQoLDA0ODw", &key);
    f.v(|v| assert_eq!(find(v, id).unwrap().value(RP), "example.com"));
    let key = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
    let pem = key.to_pem().unwrap();
    let body: String = pem
        .expose()
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let der = base64::decode(Form::Padded, &body).unwrap();
    let json = format!(
        r#"{{"folders":[],"items":[{{"name":"Caps provider","login":{{"fido2Credentials":[
            {{"credentialId":"101112131415161718191a1b1c1d1e1f","keyValue":"{}","rpId":"Example.COM","userName":"dana","userHandle":"ZGVtbw"}}]}}}}]}}"#,
        base64::encode(Form::Url, &der)
    );
    let ctx = Context::new(time(T), &larsal_core::time::Utc, &NO_CANCEL);
    let imported = bitwarden::read(json.as_bytes(), None, &ctx).unwrap();
    let id = f.v(|v| {
        let root = v.root.uuid;
        into_group(v, root, imported, time(T)).unwrap();
        v.root
            .all_entries()
            .find(|e| e.value("Title") == "Caps provider")
            .unwrap()
            .uuid
    });
    let cred: Vec<u8> = (0x10..0x20).collect();
    r62_signs(&f, id, &base64::encode(Form::Url, &cred), &key);
    f.v(|v| assert_eq!(find(v, id).unwrap().value(RP), "example.com"));
}

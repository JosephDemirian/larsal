//! E18-S3: a family's shared vault on Macs against Larsal's own server in
//! process (strict), each Mac through its own test proxy, which can answer
//! a request in the server's place (a server that takes anything). Members
//! 2 to 6 join with an `add` whose consent and invite id the test makes for
//! that member's own account (the lead's ruling (2): test code only, until
//! E18-S4's invite). An epoch moves by hand ([`next_epoch`]): the product's
//! rotate and remove steps are E18-S5's. Each test names its card row.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::account::{AccountFail, Keep};
use crate::client::Reply;
use crate::share::{self, Refused, ShareFail, Unlock};
use crate::state::{Shared, State as SyncState};
use crate::sync::{Message, Report, hash};
use crate::test_server::Scratch;
use larsal_crypto::kdf::{Argon2Type, Host, KdfParams};
use larsal_crypto::wrap_record::{self, WrapRecord};
use larsal_crypto::{pq, random};
use larsal_format::keyfile::read_key_file;
use larsal_format::keys::Credentials;
use larsal_format::limits::Limits;
use larsal_model::{Argon2Kind, Field, Kdf, Time, Vault};
use larsal_proto::account::UPLOAD_SIGNATURE;
use larsal_proto::limits::MAX_WRAPS_REPLY;
use larsal_proto::share::{self as wire, Named};
use larsal_proto::wrap::to_json;

/// The name of each member's file of V.
const FILE: &str = "V.larsalvault";

/// A whole reply a member's proxy gives in the server's place for
/// (method, path), each once.
type Queue = Arc<Mutex<Vec<(String, String, Response)>>>;

/// A Mac's power. A test lets it go once so many durable steps are done (a
/// device store write, the vault's file, the state file, the groups file, a
/// request under `/v1/groups` or `/v1/vaults` the server took): from then on
/// nothing gets through, so the disk, the device store and the server hold
/// what a stop at that point leaves.
struct Power(Mutex<usize>);

impl Default for Power {
    fn default() -> Self {
        Self(Mutex::new(usize::MAX))
    }
}

impl Power {
    fn on(&self) -> bool {
        *self.0.lock().unwrap() > 0
    }

    /// One durable step is done.
    fn spend(&self) {
        *self.0.lock().unwrap() -= 1;
    }

    fn set(&self, steps: usize) {
        *self.0.lock().unwrap() = steps;
    }
}

/// One member's device store: it notes each call in the log its proxy
/// also notes each request in (SHR-01 T19's order, T17's vault-key reads).
struct Noted {
    items: Memory,
    log: Arc<Mutex<Vec<String>>>,
    power: Arc<Power>,
    /// Asked at each read until it says it did its part.
    on_get: Mutex<Option<Box<dyn Fn() -> bool + Send>>>,
}

impl Noted {
    /// `write` as a durable step: one whose end never comes fails.
    fn durable(&self, write: impl FnOnce() -> Result<(), AccountFail>) -> Result<(), AccountFail> {
        if !self.power.on() {
            return Err(AccountFail::Store);
        }
        write()?;
        self.power.spend();
        if self.power.on() {
            Ok(())
        } else {
            Err(AccountFail::Store)
        }
    }
}

impl Keep for Noted {
    fn put(&self, label: &str, secret: &SecretBytes) -> Result<(), AccountFail> {
        self.log.lock().unwrap().push(format!("put {label}"));
        self.durable(|| self.items.put(label, secret))
    }

    fn get(&self, label: &str) -> Option<SecretBytes> {
        self.log.lock().unwrap().push(format!("get {label}"));
        self.on_get.lock().unwrap().take_if(|f| f());
        self.items.get(label)
    }

    fn remove(&self, label: &str) -> Result<(), AccountFail> {
        self.log.lock().unwrap().push(format!("remove {label}"));
        self.durable(|| self.items.remove(label))
    }
}

/// The app's side of a run, as its session is: V's lock, with the SHA-256 of
/// the file's bytes this unlock last opened or wrote, and whether V is busy.
#[derive(Default)]
struct Open {
    proven: Mutex<Option<[u8; 32]>>,
    busy: std::sync::atomic::AtomicBool,
    power: Arc<Power>,
    /// Runs once, right before a run takes V's lock.
    before: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl share::Local for Open {
    fn step(&self, step: &mut dyn FnMut(Option<[u8; 32]>) -> Option<[u8; 32]>) {
        if self.busy.load(std::sync::atomic::Ordering::SeqCst) || !self.power.on() {
            return;
        }
        let first = self.before.lock().unwrap().take();
        if let Some(f) = first {
            f();
        }
        let mut proven = self.proven.lock().unwrap();
        if let Some(sha) = step(*proven) {
            *proven = Some(sha);
            self.power.spend();
        }
    }
}

impl Open {
    /// The app changes V at `file` and saves it, under V's lock, with the key
    /// that opens it.
    fn edit(&self, file: &str, key: &SecretBytes, f: impl FnOnce(&mut Vault)) {
        let mut proven = self.proven.lock().unwrap();
        let mut v = share::open(&std::fs::read(file).unwrap(), key).unwrap();
        f(&mut v);
        let bytes = share::seal(&mut v, key).unwrap();
        larsal_core::storage::write_export(Path::new(file), &bytes).unwrap();
        *proven = Some(hash(&bytes));
    }
}

/// What runs once when a request of this method for a vault reaches the
/// proxy, before the server sees it.
type Hook = Arc<Mutex<Option<(&'static str, Box<dyn FnOnce() + Send>)>>>;

/// What a Mac's groups file and state file hold.
struct Disk {
    g: Group,
    pins: Pins,
    sh: Shared,
}

/// One member's Mac: its client through its own proxy, its pins, its group
/// and its shared vault V, its device store, folder and clock.
struct Mem {
    id: AccountId,
    c: Server<DeviceKey>,
    pins: Pins,
    g: Group,
    sh: Shared,
    proxy: Scripted,
    queue: Queue,
    on_vault: Hook,
    power: Arc<Power>,
    keep: Noted,
    open: Arc<Open>,
    clock: Arc<TestClock>,
    dir: Scratch,
    kit: Kit,
    /// The owner part of this account's labels ([`share::owner`]).
    owner: [u8; 32],
}

impl Mem {
    fn keys(&self) -> &AccountKeys {
        &self.c.account.as_ref().unwrap().1
    }

    fn me(&self) -> (&AccountId, &AccountKeys) {
        (&self.id, self.keys())
    }

    fn gid(&self) -> Id {
        self.g.state.group_id
    }

    fn vid(&self) -> Id {
        self.sh.link.vault_id
    }

    /// The proxy answers the next `method path` with `reply`.
    fn serve(&self, method: &str, path: &str, reply: Response) {
        self.queue
            .lock()
            .unwrap()
            .push((method.into(), path.into(), reply));
    }

    /// The device store label of V's key of epoch `e` on this Mac.
    fn label(&self, e: u64) -> String {
        share::key_label(&self.c.base, &self.owner, &self.gid(), &self.vid(), e)
    }

    /// V's key of epoch `e` on this Mac, read past the store's log.
    fn key(&self, e: u64) -> Option<SecretBytes> {
        self.keep.items.get(&self.label(e))
    }

    /// The requests this Mac sent with `method` to `path`.
    fn count(&self, method: &str, path: &str) -> usize {
        self.proxy
            .requests()
            .iter()
            .filter(|r| r.method == method && r.path == path)
            .count()
    }

    /// The requests this Mac sent to a path under `prefix`.
    fn under(&self, prefix: &str) -> usize {
        self.proxy
            .requests()
            .iter()
            .filter(|r| r.path.starts_with(prefix))
            .count()
    }

    /// One run of V (SYN-03.5 with SHR-03.10 to SHR-03.12).
    fn run(&mut self) -> Report {
        self.try_run().unwrap()
    }

    fn try_run(&mut self) -> Result<Report, Refused> {
        share::run(
            &mut self.c,
            &mut self.g,
            &mut self.pins,
            &mut self.sh,
            &self.keep,
            &*self.open,
            &*self.clock,
        )
    }

    fn file(&self) -> Vec<u8> {
        std::fs::read(&self.sh.link.file).unwrap()
    }

    /// The key this Mac holds that opens V's file, read past the store's log.
    fn opener(&self) -> SecretBytes {
        let file = self.file();
        (1..=256)
            .rev()
            .filter_map(|e| self.key(e))
            .find(|k| share::open(&file, k).is_some())
            .unwrap()
    }

    /// V's titles on this Mac.
    fn titles(&self) -> Vec<String> {
        titles_of(&share::open(&self.file(), &self.opener()).unwrap())
    }

    /// This Mac's state file: V's link and the account blob copy.
    fn state(&mut self) -> SyncState {
        let mut st = SyncState::default();
        st.shared.push(self.sh.clone());
        st.keep_blob(self.c.blob_copy(&self.keep).unwrap());
        st
    }

    /// The app starts again and the user unlocks V with the account
    /// password: the key opens the file (SHR-01.8), and this unlock opened
    /// those bytes.
    fn unlock(&mut self) {
        let st = self.state();
        let got = share::unlock_key(&self.keep, &st, &self.sh.link.file, &password()).unwrap();
        let file = self.file();
        assert!(share::open(&file, &got.key).is_some(), "V does not open");
        *self.open.proven.lock().unwrap() = Some(hash(&file));
    }

    fn disk(&self) -> Disk {
        Disk {
            g: self.g.clone(),
            pins: self.pins.clone(),
            sh: self.sh.clone(),
        }
    }

    /// The caller of a run writes its two files, each a durable step: the
    /// groups file, then the state file, or the other way round.
    fn write_down(&self, disk: &mut Disk, state_first: bool) {
        for state in [state_first, !state_first] {
            if !self.power.on() {
                return;
            }
            if state {
                disk.sh = self.sh.clone();
            } else {
                (disk.g, disk.pins) = (self.g.clone(), self.pins.clone());
            }
            self.power.spend();
        }
    }

    /// The app starts again from what the disk holds; when V's file is there
    /// the user unlocks it ([`Mem::unlock`]).
    fn restart(&mut self, disk: &Disk) {
        self.power.set(usize::MAX);
        (self.g, self.pins, self.sh) = (disk.g.clone(), disk.pins.clone(), disk.sh.clone());
        *self.open.proven.lock().unwrap() = None;
        if Path::new(&self.sh.link.file).exists() {
            self.unlock();
        }
    }

    /// The app saves an entry `title` in V once, when `when` says: right
    /// before a run takes V's lock, or when a request for V of that method
    /// is on its way.
    fn edit_later(&self, when: Option<&'static str>, title: &'static str) {
        let (open, file, key) = (self.open.clone(), self.sh.link.file.clone(), self.opener());
        let save = Box::new(move || open.edit(&file, &key, |v| add_titled(v, title)));
        match when {
            None => *self.open.before.lock().unwrap() = Some(save),
            Some(method) => *self.on_vault.lock().unwrap() = Some((method, save)),
        }
    }
}

/// A new account with its keys on the server (SYN-06), on a new Mac.
fn member(net: &Net, tag: &str) -> Mem {
    net.later();
    let queue: Queue = Arc::default();
    let log: Arc<Mutex<Vec<String>>> = Arc::default();
    let on_vault: Hook = Arc::default();
    let power: Arc<Power> = Arc::default();
    let (q, l, h) = (queue.clone(), log.clone(), on_vault.clone());
    let (before, after) = (power.clone(), power.clone());
    let proxy = Scripted::losing(
        &net.app,
        move |r: &Request| {
            l.lock().unwrap().push(format!("{} {}", r.method, r.path));
            if !before.on() {
                return Some(Response::new(503, b""));
            }
            if r.path.starts_with(routes::VAULTS) {
                let f = h.lock().unwrap().take_if(|(m, _)| *m == r.method);
                if let Some((_, f)) = f {
                    f();
                }
            }
            let mut q = q.lock().unwrap();
            let at = q
                .iter()
                .position(|(m, p, _)| *m == r.method && *p == r.path)?;
            Some(q.remove(at).2)
        },
        move |r, head| {
            let stored = r.method != "GET"
                && [routes::GROUPS, routes::VAULTS]
                    .iter()
                    .any(|p| r.path.starts_with(p))
                && head.starts_with(b"HTTP/1.1 2");
            if stored {
                after.spend();
            }
            stored && !after.on()
        },
    );
    let mut c = Server::new(&proxy.address(), proxy.pin).unwrap();
    c.sign_for_port(net.app.port);
    let keep = Noted {
        items: Memory::default(),
        log,
        power: power.clone(),
        on_get: Mutex::default(),
    };
    let id = c
        .sign_up(DeviceKey::test_seam().unwrap())
        .unwrap()
        .account_id;
    let kit = c.sign_up_account(&id, &password(), &keep).unwrap();
    let dir = scratch(tag);
    std::fs::create_dir_all(&dir.0).unwrap();
    let zero = Id::from_bytes([0; 16]);
    let sh = share::link_for(&c.base, &id, &zero, &zero, &dir.0.join(FILE));
    let g = Group::new(&c.base, zero);
    let open = Arc::new(Open {
        power: power.clone(),
        ..Open::default()
    });
    let owner = share::owner(&c.account.as_ref().unwrap().1);
    Mem {
        id,
        c,
        pins: Pins::default(),
        g,
        sh,
        proxy,
        queue,
        on_vault,
        power,
        keep,
        open,
        clock: TestClock::at(1_000_000),
        dir,
        kit,
        owner,
    }
}

/// SHR-01.4 steps 1 and 2 for `a`: V's link, `F_1` in the device store, V's
/// file, and V unlocked.
fn begun(a: &mut Mem) {
    let path = a.sh.link.file.clone();
    a.sh = share::plan(&a.c, Path::new(&path)).unwrap();
    a.g = Group::new(&a.c.base, a.sh.group);
    share::begin(&a.c, &a.keep, &mut a.sh, "Family").unwrap();
    a.unlock();
}

/// SHR-01.4 for `a`: steps 1 and 2 ([`begun`]), then its run: G's `create`,
/// version 1, `F_1` wrapped to `a`'s own account.
fn make(a: &mut Mem) {
    begun(a);
    synced(&a.run());
}

/// `by` adds `who` with `role` (ruling (2)); `n` makes the invite id.
fn add(by: &mut Mem, who: &Mem, role: Role, n: u8) {
    let (id, keys) = (who.id, who.keys());
    by.c.append(&mut by.g, &mut by.pins, &|s, me| {
        Some(add_k(s, me, &id, keys, role, n))
    })
    .unwrap();
}

fn append_m(m: &mut Mem, make: &dyn Fn(&State, &AccountId) -> Entry) -> u64 {
    m.c.append(&mut m.g, &mut m.pins, &|s, me| Some(make(s, me)))
        .unwrap()
}

/// SHR-02.10: `m` takes the one group the server lists for it and links
/// its first vault (no version accepted yet).
fn join(m: &mut Mem) {
    let (mut taken, not_taken) = m.c.take_groups(&[], &mut m.pins).unwrap();
    assert_eq!((taken.len(), not_taken), (1, 0));
    m.g = taken.remove(0);
    let v = *m.g.state.vaults.keys().next().unwrap();
    let g = m.g.state.group_id;
    m.sh = share::link_for(&m.c.base, &m.id, &g, &v, &m.dir.0.join(FILE));
}

/// Family G1 of `n` people (1 to 6): A makes G and V and runs; A adds the
/// others as Members and runs (`F_1` wrapped to each); each other member
/// takes G1 and runs once (version 1 opened).
fn fam(net: &Net, n: usize) -> Vec<Mem> {
    let mut ms: Vec<Mem> = (0..n).map(|i| member(net, &format!("e18s3-{i}"))).collect();
    let (a, rest) = ms.split_first_mut().unwrap();
    make(a);
    for (i, m) in rest.iter().enumerate() {
        add(a, m, Role::Member, u8::try_from(i + 1).unwrap());
    }
    if !rest.is_empty() {
        synced(&a.run());
    }
    for m in rest.iter_mut() {
        join(m);
        synced(&m.run());
    }
    ms
}

fn two(ms: &mut [Mem]) -> (&mut Mem, &mut Mem) {
    let (a, rest) = ms.split_first_mut().unwrap();
    (a, &mut rest[0])
}

fn three(ms: &mut [Mem]) -> (&mut Mem, &mut Mem, &mut Mem) {
    let (a, rest) = ms.split_first_mut().unwrap();
    let (b, rest) = rest.split_first_mut().unwrap();
    (a, b, &mut rest[0])
}

/// `by`, an Organizer, moves V to its next epoch by hand: draws the key
/// from larsal-crypto, keeps it, and appends a `rotate` of V (or, with
/// `who`, a `remove` of `who`) carrying its key check (SHR-01.5, SHR-01.6).
/// The key.
fn next_epoch(by: &mut Mem, who: Option<AccountId>) -> SecretBytes {
    let (g, v) = (by.gid(), by.vid());
    let e = by.g.state.vaults[&v].epoch() + 1;
    let key = random::bytes(32).unwrap();
    by.keep.items.put(&by.label(e), &key).unwrap();
    let check = wire::key_check(&g, &v, e, &key).unwrap();
    append_m(by, &|s, me| {
        let mut x = match who {
            Some(who) => draft(s, me, Action::Remove).about(who),
            None => {
                let mut x = draft(s, me, Action::Rotate).entry();
                x.vault_id = Some(v);
                x
            }
        };
        x.keys = vec![KeyCheck { vault_id: v, check }];
        x
    });
    key
}

fn synced(r: &Report) {
    assert!(
        matches!(r.status, Some(crate::sync::Status::Synced(_))) && r.messages.is_empty(),
        "{r:?}"
    );
}

fn refused_with(r: &Report, m: Message) {
    assert_eq!(r.status, Some(crate::sync::Status::Error), "{r:?}");
    assert!(r.messages.contains(&m), "{r:?}");
}

fn vpath(v: &Id) -> String {
    format!("{}/{v}", routes::VAULTS)
}

fn wraps_path(g: &Id) -> String {
    format!("{}/{g}/wraps", routes::GROUPS)
}

fn wpath(g: &Id, v: &Id, e: u64, m: &AccountId) -> String {
    format!("{}/{g}/vaults/{v}/wraps/{e}/{m}", routes::GROUPS)
}

fn json_reply(body: &[u8]) -> Response {
    Response::new(200, body).with("content-type", "application/json")
}

/// The statuses the server gave this Mac's `method path` requests.
fn replies(m: &Mem, method: &str, path: &str) -> Vec<u16> {
    m.proxy
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(q, _)| q.method == method && q.path == path)
        .map(|(_, raw)| {
            std::str::from_utf8(&raw[..raw.len().min(12)])
                .ok()
                .and_then(|s| s.split(' ').nth(1))
                .and_then(|s| s.parse().ok())
                .unwrap_or(0)
        })
        .collect()
}

fn now_time() -> Time {
    Time::from_unix(i64::try_from(now_seconds()).unwrap()).unwrap()
}

fn host() -> Host {
    Host {
        physical_memory: 8 << 30,
        logical_processors: 1,
        argon2_record: None,
        aes_record: None,
    }
}

/// An entry titled `title` added to `v`'s root group.
fn add_titled(v: &mut Vault, title: &str) {
    let root = v.root.uuid;
    let mut e = larsal_core::edit::new_entry(v, root, false).unwrap();
    e.set_field(
        "Title".into(),
        Field {
            value: SecretString::new(title.to_owned()),
            protected: false,
        },
    );
    larsal_core::edit::add_entry(v, root, e, now_time()).unwrap();
}

fn titles_of(v: &Vault) -> Vec<String> {
    let mut t: Vec<String> = v
        .root
        .all_entries()
        .filter_map(|e| e.field("Title"))
        .map(|f| f.value.expose().to_owned())
        .collect();
    t.sort();
    t
}

/// `m` changes its file of V as the app saves it: opened and saved with
/// the key that opens it.
fn edit_with(m: &Mem, f: impl FnOnce(&mut Vault)) {
    m.open.edit(&m.sh.link.file, &m.opener(), f);
}

fn edit(m: &Mem, title: &str) {
    edit_with(m, |v| add_titled(v, title));
}

/// A version of V as a server serves it: `body` as version `version`, with
/// `signature` (raw) under `signer` and SHR-03.10's `named` headers.
fn signed_reply(
    signer: &AccountId,
    version: u64,
    body: &[u8],
    signature: &[u8],
    named: &Named,
) -> Response {
    Response::new(200, body)
        .with("content-type", "application/octet-stream")
        .with("etag", &routes::etag(version))
        .with("upload-signer", &signer.to_string())
        .with("upload-signature", &base64::encode(Form::Url, signature))
        .with("upload-epoch", &named.epoch.to_string())
        .with("upload-list-head", &wire::head_value(&named.head))
}

/// [`signed_reply`] signed by `by` over SHR-03.10's field list.
fn version_reply(
    by: (&AccountId, &AccountKeys),
    v: &Id,
    version: u64,
    body: &[u8],
    named: &Named,
) -> Response {
    let message = wire::upload_message(v, version, &hash(body), named).unwrap();
    let signature = pq::composite_sign(by.1.identity_private_key(), &message).unwrap();
    signed_reply(by.0, version, body, &signature, named)
}

/// A shared PUT of V by `m`, signed with `signature` (base64url) as given.
fn put_raw(m: &mut Mem, v: &Id, body: &[u8], base: u64, named: &Named, signature: &str) -> Reply {
    let tag = routes::etag(base);
    let epoch = named.epoch.to_string();
    let head = wire::head_value(&named.head);
    let headers = [
        ("if-match", tag.as_str()),
        ("upload-epoch", epoch.as_str()),
        ("upload-list-head", head.as_str()),
        (UPLOAD_SIGNATURE, signature),
    ];
    m.c.call(Method::Put(body), &vpath(v), &headers, LIMIT)
        .unwrap()
}

/// `assert` that `bytes`' header names SHR-01.2's floor exactly.
fn assert_floor(bytes: &[u8]) {
    let h = larsal_format::header::read_header(bytes, &Limits::DEFAULT).unwrap();
    assert!(
        matches!(
            h.kdf,
            KdfParams::Argon2 {
                kind: Argon2Type::Id,
                version: 0x13,
                iterations: 1,
                memory_kib: 1024,
                lanes: 1,
                ..
            }
        ),
        "{:?}",
        h.kdf
    );
    assert!(share::at_floor(bytes));
}

// --- SHR-01.4, SHR-01.1, SHR-01.2 ------------------------------------------

/// SHR-01 T19 (making a shared vault) with T01, T02's first save, CRY-05
/// T18's shared upload and LD-671: A makes G and V. `F_1` went into the
/// device store before the `create` was sent (A's log of its store and its
/// proxy), the one vault key drawn; the server holds the `create` (seq 1)
/// naming V with `F_1`'s key check, V at version 1 with SHR-03.10's headers
/// (epoch 1, head (1, h1), A's composite signature of 3,373 bytes, sent as
/// 4,498 base64url characters in a request head under 32 KiB) and a wrap
/// of `F_1` for A's own account that opens to `F_1`. V's file opens with
/// `F_1` alone as its key-file part (FMT-04.5), not with `F_1` plus a
/// password (`WrongKey`), and its header names SHR-01.2's floor. B, a
/// reader, verified the upload and opened V.
#[test]
fn shr01_t19_t01_t02_cry05_t18_a_new_shared_vault() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    let f1 = a.key(1).unwrap();
    let log = a.keep.log.lock().unwrap().clone();
    let kept = log
        .iter()
        .position(|l| *l == format!("put {}", a.label(1)))
        .unwrap();
    let sent = log
        .iter()
        .position(|l| *l == format!("POST {}", routes::GROUPS))
        .unwrap();
    assert!(kept < sent, "{log:?}");
    let drawn = log
        .iter()
        .filter(|l| l.starts_with("put ") && l.contains(" vault "))
        .count();
    assert_eq!(drawn, 1);
    let r = a.c.call(Method::Get, &path_of(&g, 1), &[], LIMIT).unwrap();
    let create = read_entries(&r.body).unwrap().entries.remove(0).unwrap();
    assert_eq!(
        (create.seq, create.action, create.vault_id),
        (1, Action::Create, Some(v))
    );
    let check = wire::key_check(&g, &v, 1, &f1).unwrap();
    assert_eq!(create.keys, vec![KeyCheck { vault_id: v, check }]);
    let r = a.c.get(&v, 0).unwrap();
    assert_eq!((r.status, r.version, r.epoch), (200, Some(1), Some(1)));
    assert_eq!(r.head, Some((1, a.g.state.hash_at(1).unwrap())));
    assert_eq!(r.signer, Some(a.id));
    assert_eq!(r.signature.as_ref().map(Vec::len), Some(3_373));
    let puts: Vec<Request> = a
        .proxy
        .requests()
        .into_iter()
        .filter(|q| q.method == "PUT" && q.path == vpath(&v))
        .collect();
    assert_eq!(puts.len(), 1);
    let q = &puts[0];
    assert_eq!(q.header(UPLOAD_SIGNATURE).map(str::len), Some(4_498));
    assert_eq!(
        (q.header("if-none-match"), q.header("upload-epoch")),
        (Some("*"), Some("1"))
    );
    let head_len = q.raw.len() - q.body.len();
    assert!(head_len < 32 * 1024, "{head_len}");
    let wraps = a.c.wraps(&g).unwrap();
    assert_eq!(wraps.len(), 1);
    let w = wraps[0].as_ref().unwrap();
    assert_eq!((w.vault_id, w.epoch), (v, 1));
    let opened = share::open_wrap(&a.g.state, a.me(), &v, 1, w.wrap.as_ref().unwrap()).unwrap();
    assert_eq!(opened.expose(), f1.expose());
    // T01: the key-file part alone opens V's file; with a password, no.
    let file = a.file();
    let kf = read_key_file(std::io::Cursor::new(f1.expose()), &Limits::DEFAULT).unwrap();
    let open = |password: Option<&SecretString>| {
        let credentials = Credentials {
            password,
            key_file: Some(&kf),
            hardware_key: None,
        };
        larsal_format::open(
            &file,
            &credentials,
            &mut host(),
            &Limits::DEFAULT,
            None,
            larsal_platform::macos::unix_time,
        )
    };
    assert!(matches!(open(None), Ok(larsal_format::Opened::Vault(_))));
    let any = SecretString::new("demo-any-password".to_owned());
    assert!(matches!(
        open(Some(&any)),
        Err(larsal_format::Error::WrongKey)
    ));
    // T02: the first save is at the floor.
    assert_floor(&file);
    // CRY-05 T18: B verified A's upload and opened V.
    assert_eq!((b.sh.link.highest, b.sh.epoch), (1, 1));
    assert_eq!(b.titles(), a.titles());
}

/// SHR-01 T19's stops: A stops after step 3 (the `create` is in, the PUT of
/// version 1 finds no server) and starts again: its groups file and state
/// file read back, V opens with the account password, and its next run
/// uploads V as version 1 (that try stops after step 4 too: the wrap's PUT
/// gets a 500 in the server's place, so the run is Offline, R3-7); the run
/// after that wraps `F_1`. No
/// second key is drawn and no second group made: one vault key in the device
/// store, the same bytes, and the version and the wrap open with it. (Every
/// other stop: `making`'s tests.)
#[test]
fn shr01_t19_a_stop_after_step_3_or_4_draws_no_second_key() {
    let net = Net::new();
    let mut a = member(&net, "e18s3-stop");
    begun(&mut a);
    let (g, v) = (a.sh.group, a.vid());
    a.serve("PUT", &vpath(&v), Response::new(503, b""));
    assert_eq!(a.run().status, Some(crate::sync::Status::Offline));
    let (gfile, sfile) = (a.dir.0.join("groups.json"), a.dir.0.join("state.json"));
    let (group, shared) = (a.g.clone(), a.sh.clone());
    Groups {
        groups: vec![group.clone()],
        pins: a.pins.clone(),
    }
    .save(&gfile)
    .unwrap();
    a.state().save(&sfile).unwrap();
    assert_eq!(a.c.get(&v, 0).unwrap().status, 404, "no version yet");
    a.g = Groups::load(&gfile).unwrap().groups.remove(0);
    a.sh = SyncState::load(&sfile).unwrap().shared.remove(0);
    assert_eq!((&a.g, &a.sh), (&group, &shared));
    a.unlock();
    let f1 = a.key(1).unwrap();
    a.serve("PUT", &wpath(&g, &v, 1, &a.id), Response::new(500, b""));
    assert_eq!(a.run().status, Some(crate::sync::Status::Offline));
    let r = a.c.get(&v, 0).unwrap();
    assert_eq!((r.status, r.version), (200, Some(1)));
    assert!(share::open(&r.body, &f1).is_some());
    assert!(a.c.wraps(&g).unwrap().is_empty(), "the wrap's PUT failed");
    synced(&a.run());
    let wraps = a.c.wraps(&g).unwrap();
    let w = wraps[0].as_ref().unwrap().wrap.as_ref().unwrap();
    let opened = share::open_wrap(&a.g.state, a.me(), &v, 1, w).unwrap();
    assert_eq!(opened.expose(), f1.expose());
    assert_eq!(vault_keys(&a), [a.label(1)]);
    assert_eq!(a.c.groups().unwrap().len(), 1);
}

/// The labels of the vault keys in `m`'s device store.
fn vault_keys(m: &Mem) -> Vec<String> {
    let items = m.keep.items.0.lock().unwrap();
    items
        .keys()
        .filter(|l| l.contains(" vault "))
        .cloned()
        .collect()
}

/// V is made, once (SHR-01.4): of `a`'s `families` groups and as many vault
/// keys drawn, V's are one each; version 1 is there, as `a`'s file is, opens
/// with `F_1`, and the one wrap gives `F_1`.
fn made_once(a: &mut Mem, families: usize) {
    let (g, v) = (a.gid(), a.vid());
    assert_eq!(a.c.groups().unwrap().len(), families, "groups");
    let keys = vault_keys(a);
    assert_eq!(keys.len(), families, "vault keys drawn: {keys:?}");
    assert!(keys.contains(&a.label(1)));
    let f1 = a.key(1).unwrap();
    let r = a.c.get(&v, 0).unwrap();
    assert_eq!((r.status, r.version), (200, Some(1)));
    assert!(share::open(&r.body, &f1).is_some());
    assert!(r.body == a.file(), "the file is not version 1");
    let sha = Some(hash(&r.body));
    let link = &a.sh.link;
    assert_eq!((Some(link.local_sha), link.saved_sha), (sha, sha));
    assert_eq!((Some(link.server_sha), link.highest), (sha, 1));
    assert_eq!((a.sh.epoch, a.sh.head.0), (1, 1));
    let wraps = a.c.wraps(&g).unwrap();
    assert_eq!(wraps.len(), 1);
    let w = wraps[0].as_ref().unwrap().wrap.as_ref().unwrap();
    let opened = share::open_wrap(&a.g.state, a.me(), &v, 1, w).unwrap();
    assert_eq!(opened.expose(), f1.expose());
}

/// What a run may not move in `m` when it refuses a version: V's file, its
/// titles and its link.
fn kept(m: &Mem) -> (Vec<u8>, Vec<String>, Shared) {
    (m.file(), m.titles(), m.sh.clone())
}

/// `m`, given `reply` for V by a server that takes anything, refuses it with
/// `MSG-GROUP-BAD-VERSION` alone, keeps all it holds ([`kept`]), uploads
/// nothing and keeps G in use.
fn refuses(m: &mut Mem, what: &str, reply: Response) {
    let v = m.vid();
    let (before, puts) = (kept(m), m.count("PUT", &vpath(&v)));
    m.serve("GET", &vpath(&v), reply);
    let r = m.run();
    assert!(m.queue.lock().unwrap().is_empty(), "{what}: not asked for");
    assert_eq!(r.status, Some(crate::sync::Status::Error), "{what}: {r:?}");
    assert_eq!(r.messages, [Message::GroupBadVersion], "{what}");
    assert!(kept(m) == before, "{what}: something moved");
    assert_eq!(m.count("PUT", &vpath(&v)), puts, "{what}: an upload");
    assert_eq!(m.g.status, Status::InUse, "{what}");
}

/// V as `m` holds it plus an entry `title`, keyed by `key`.
fn with_entry(m: &Mem, key: &SecretBytes, title: &str) -> Vec<u8> {
    let mut v = share::open(&m.file(), &m.opener()).unwrap();
    add_titled(&mut v, title);
    share::seal(&mut v, key).unwrap()
}

/// `m`'s next read of the list finds no new entry, whatever the server has.
fn hide_entries(m: &Mem) {
    let h = m.g.state.head();
    let path = path_of(&m.gid(), h.0 + 1);
    m.serve("GET", &path, json_reply(&entries_reply(&[], h)));
}

/// SHR-01 T02's second case: a merge result is saved at the floor. A copy
/// whose header says Argon2id 64 MiB (opened through larsal-format
/// directly: the test seam past SHR-01.3) is the merge's target, as a
/// downloaded version is (SYN-03.5 step 3); `seal` writes it at Argon2id,
/// M = 1,048,576 bytes, 1 iteration, 1 lane, version 0x13, and asks
/// nothing (no cost question, so no M07-33).
#[test]
fn shr01_t02_a_merge_result_is_saved_at_the_floor() {
    let key = random::bytes(32).unwrap();
    let mut v = larsal_core::settings::new_vault("Family", now_time(), 1).unwrap();
    add_titled(&mut v, "mine");
    let first = share::seal(&mut v, &key).unwrap();
    assert_floor(&first);
    let mut copy = share::open(&first, &key).unwrap();
    add_titled(&mut copy, "the copy's");
    copy.encryption.kdf = Kdf::Argon2 {
        kind: Argon2Kind::Id,
        iterations: 2,
        memory_kib: 64 * 1024,
        lanes: 1,
    };
    let kf = read_key_file(std::io::Cursor::new(key.expose()), &Limits::DEFAULT).unwrap();
    let credentials = Credentials {
        password: None,
        key_file: Some(&kf),
        hardware_key: None,
    };
    let clock = larsal_platform::macos::unix_time;
    let saved = larsal_format::save(
        &copy,
        &credentials,
        None,
        &mut host(),
        &Limits::DEFAULT,
        None,
        clock,
    );
    let Ok(larsal_format::Saved::File(f)) = saved else {
        panic!("the copy did not save");
    };
    assert!(!share::at_floor(&f.bytes));
    let opened = larsal_format::open(
        &f.bytes,
        &credentials,
        &mut host(),
        &Limits::DEFAULT,
        None,
        clock,
    );
    let Ok(larsal_format::Opened::Vault(o)) = opened else {
        panic!("the copy did not open");
    };
    let mut target = o.vault;
    assert_ne!(target.encryption.kdf, share::FLOOR);
    let options = larsal_core::merge::Options::new(larsal_core::merge::Kind::ServerSync);
    larsal_core::merge::merge(&mut target, &v, &options, now_time()).unwrap();
    let bytes = share::seal(&mut target, &key).unwrap();
    assert_floor(&bytes);
    let back = share::open(&bytes, &key).unwrap();
    assert_eq!(titles_of(&back), ["mine", "the copy's"]);
}

/// SHR-01 T03 (SHR-01.3): a version signed by B whose header names
/// Argon2id with 4 GiB, and one whose header names AES-KDF, each served to
/// A by a server that takes anything (each passes SHR-03.12's steps):
/// `MSG-GROUP-BAD-VERSION` both times, nothing taken, and the KDF seam
/// counts no run (the header is read before any key work); the same with
/// V's key of epoch 1 taken from A's device store and A's wraps reply
/// served empty, so the key is not back when the version comes
/// (SHR-01.13's order: the KDF check before the key, so such a version is
/// never waited for).
#[test]
fn shr01_t03_other_kdf_settings_are_refused_before_any_kdf_runs() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let v = a.vid();
    let body = a.file();
    let h = larsal_format::header::read_header(&body, &Limits::DEFAULT).unwrap();
    let KdfParams::Argon2 {
        kind,
        version,
        iterations,
        lanes,
        salt,
        ..
    } = h.kdf.clone()
    else {
        panic!("not Argon2");
    };
    let big = KdfParams::Argon2 {
        kind,
        version,
        iterations,
        memory_kib: 4 << 20,
        lanes,
        salt,
    };
    let aes = KdfParams::AesKdf {
        rounds: 60_000,
        seed: vec![7; 32],
    };
    for kdf in [big, aes] {
        let mut bytes = larsal_format::header::write_header(
            h.minor,
            h.cipher,
            h.compression,
            &h.master_seed,
            &h.iv,
            &kdf,
            &h.public_custom_data,
        )
        .unwrap();
        bytes.extend_from_slice(&body[h.len..]);
        assert!(!share::at_floor(&bytes));
        let named = Named {
            group: a.gid(),
            epoch: 1,
            head: a.g.state.head(),
        };
        a.serve(
            "GET",
            &vpath(&v),
            version_reply(b.me(), &v, 2, &bytes, &named),
        );
        let before = share::probe::kdf_runs();
        refused_with(&a.run(), Message::GroupBadVersion);
        assert_eq!(share::probe::kdf_runs(), before, "a KDF ran");
        assert_eq!(a.sh.link.highest, 1);
        // SHR-01.13's order: SHR-01.3's check comes before the key is taken,
        // so a Mac that holds no key of the version's epoch refuses it all
        // the same and never waits for a key to open it.
        let f1 = a.key(1).unwrap();
        a.keep.remove(&a.label(1)).unwrap();
        let empty = wire::wraps_reply(&[]);
        a.serve("GET", &wraps_path(&a.gid()), json_reply(&empty));
        a.serve(
            "GET",
            &vpath(&v),
            version_reply(b.me(), &v, 2, &bytes, &named),
        );
        refused_with(&a.run(), Message::GroupBadVersion);
        assert!(a.key(1).is_none(), "the key came back before the check");
        a.keep.put(&a.label(1), &f1).unwrap();
        assert_eq!(share::probe::kdf_runs(), before, "a KDF ran");
        assert_eq!(a.sh.link.highest, 1);
    }
}

// --- SHR-01.9, SHR-01.10, SHR-01.11 ------------------------------------------

/// A family list made on this Mac only, with real key checks: A's create
/// naming V with `F_1`'s check, A's adds of B and C as Members, A's rotate
/// of V with `F_2`'s check. The people, the state and `F_2`.
fn local_keys() -> (Vec<(AccountId, AccountKeys)>, State, SecretBytes) {
    let people: Vec<(AccountId, AccountKeys)> = (1..=3u8)
        .map(|n| (AccountId::from_bytes([n; 16]), AccountKeys::new().unwrap()))
        .collect();
    let g = Id::from_bytes([0x61; 16]);
    let (f1, f2) = (random::bytes(32).unwrap(), random::bytes(32).unwrap());
    let (a, ka) = &people[0];
    let mut s = State::new(g);
    let mut e = create_k(g, a, ka, V, 1);
    let check = wire::key_check(&g, &V, 1, &f1).unwrap();
    e.keys = vec![KeyCheck { vault_id: V, check }];
    s.accept(&sign(e, ka).unwrap(), &Family).unwrap();
    for (n, (id, k)) in people.iter().enumerate().skip(1) {
        let e = add_k(&s, a, id, k, Role::Member, u8::try_from(n).unwrap());
        s.accept(&sign(e, ka).unwrap(), &Family).unwrap();
    }
    let mut e = draft(&s, a, Action::Rotate).entry();
    e.vault_id = Some(V);
    let check = wire::key_check(&g, &V, 2, &f2).unwrap();
    e.keys = vec![KeyCheck { vault_id: V, check }];
    s.accept(&sign(e, ka).unwrap(), &Family).unwrap();
    (people, s, f2)
}

/// SHR-01 T06, T07 and T08 and T23's step 1, on this Mac's own list: a
/// valid wrap of `F_2` for B signed by A opens only with the info B builds
/// for V, epoch 2 and B (another vault, epoch 1, epoch 3 or C's account
/// id: `WrapInvalid` from larsal-crypto and nothing from `open_wrap`); a
/// wrap sealed to B under A's id with a key the list does not hold for A
/// (a server's), one signed by C (a Member, then removed), one whose suite
/// is not the hybrid one, and one of A's holding 32 random bytes in place
/// of `F_2` (it passes larsal-crypto's open, so step 5, the key check,
/// refuses it) open to nothing.
#[test]
fn shr01_t06_t07_t08_t23_a_wrap_opens_only_as_the_list_says() {
    let (people, s, f2) = local_keys();
    let [(a, ka), (b, kb), (c, kc)] = &people[..] else {
        panic!("three people");
    };
    let g = s.group_id;
    let wrap = |by: &AccountId, with: &AccountKeys, info: &[u8], key: &[u8]| -> WrapRecord {
        wrap_record::make(
            kb.kem_public_key(),
            info,
            key,
            *by.as_bytes(),
            with.identity_private_key(),
        )
        .unwrap()
    };
    let info = wire::wrap_info(&g, &V, 2, b).unwrap();
    let good = wrap(a, ka, &info, f2.expose());
    let elsewhere = Id::from_bytes([0x77; 16]);
    for (vault, epoch, me, keys) in [
        (elsewhere, 2, b, kb),
        (V, 1, b, kb),
        (V, 3, b, kb),
        (V, 2, c, kc),
    ] {
        let expected = wire::wrap_info(&g, &vault, epoch, me).unwrap();
        let got = wrap_record::open(&good, ka.identity_public_key(), &expected, kb.kem_seed());
        assert_eq!(got.err(), Some(larsal_crypto::Error::WrapInvalid));
        assert!(share::open_wrap(&s, (me, keys), &vault, epoch, &good).is_none());
    }
    let got = share::open_wrap(&s, (b, kb), &V, 2, &good).unwrap();
    assert_eq!(got.expose(), f2.expose());
    // T07: a server's own key under A's id; C's signature, before and
    // after C's removal.
    let server = AccountKeys::new().unwrap();
    let forged = wrap(a, &server, &info, f2.expose());
    assert!(share::open_wrap(&s, (b, kb), &V, 2, &forged).is_none());
    let by_c = wrap(c, kc, &info, f2.expose());
    assert!(share::open_wrap(&s, (b, kb), &V, 2, &by_c).is_none());
    let mut out = s.clone();
    let mut e = draft(&out, a, Action::Remove).about(*c);
    e.keys = vec![KeyCheck {
        vault_id: V,
        check: [3; HASH],
    }];
    out.accept(&sign(e, ka).unwrap(), &Family).unwrap();
    assert!(share::open_wrap(&out, (b, kb), &V, 2, &by_c).is_none());
    // T23 step 1: another suite, with everything else right: A signed the
    // record over the suite it names.
    let mut classical = good.clone();
    classical.suite = [0x20, 1, 3];
    let [kem, kdf, aead] = classical.suite.map(u16::to_be_bytes);
    let signed = larsal_crypto::sign::field_list(&[
        b"sync-wrap-v1",
        &kem,
        &kdf,
        &aead,
        &classical.enc,
        &classical.ct,
        &classical.info,
        &classical.signer,
    ])
    .unwrap();
    classical.signature = pq::composite_sign(ka.identity_private_key(), &signed).unwrap();
    assert!(share::open_wrap(&s, (b, kb), &V, 2, &classical).is_none());
    // T08: refused at step 5 only.
    let junk = random::bytes(32).unwrap();
    let t08 = wrap(a, ka, &info, junk.expose());
    assert!(wrap_record::open(&t08, ka.identity_public_key(), &info, kb.kem_seed()).is_ok());
    assert!(share::open_wrap(&s, (b, kb), &V, 2, &t08).is_none());
}

/// SHR-01 T07 on a Mac: A's removal of C moved V to epoch 2 and A has not
/// run since (no wrap of `F_2` exists); a server that takes anything gives
/// B two wraps of epoch 2: one it sealed to B itself, signed under A's id
/// with a key the list does not hold for A, and one signed by C after C's
/// removal. B's run, given each alone and then both in one reply, refuses
/// it (`MSG-GROUP-BAD-KEY`), deletes it on the server (one DELETE a run,
/// 204) and keeps no key of epoch 2.
#[test]
fn shr01_t07_wraps_a_server_made_are_refused_and_not_kept() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let (a, b, c) = three(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    let _f2 = next_epoch(a, Some(c.id));
    let fake = random::bytes(32).unwrap();
    let info = wire::wrap_info(&g, &v, 2, &b.id).unwrap();
    let server = AccountKeys::new().unwrap();
    let to = b.keys().kem_public_key().to_vec();
    let forged = wrap_record::make(
        &to,
        &info,
        fake.expose(),
        *a.id.as_bytes(),
        server.identity_private_key(),
    )
    .unwrap();
    let by_c = wrap_record::make(
        &to,
        &info,
        fake.expose(),
        *c.id.as_bytes(),
        c.keys().identity_private_key(),
    )
    .unwrap();
    let (forged, by_c) = ((v, 2, to_json(&forged)), (v, 2, to_json(&by_c)));
    for (n, items) in [vec![forged.clone()], vec![by_c.clone()], vec![forged, by_c]]
        .iter()
        .enumerate()
    {
        b.serve(
            "GET",
            &wraps_path(&g),
            json_reply(&wire::wraps_reply(items)),
        );
        let r = b.run();
        assert!(
            matches!(r.status, Some(crate::sync::Status::Synced(_))),
            "{r:?}"
        );
        assert_eq!(r.messages, [Message::GroupBadKey]);
        let deleted = replies(b, "DELETE", &wpath(&g, &v, 2, &b.id));
        assert_eq!(deleted, vec![204; n + 1]);
        assert!(b.key(2).is_none(), "nothing kept");
    }
}

/// SHR-01 T09 (SHR-01.11): A adds B and stops before any wrap (A runs no
/// more); D, the family's other Organizer, runs: it reads `wraps/missing`
/// (B, V, epoch 1) and wraps `F_1` to B, signed by D; B opens V.
#[test]
fn shr01_t09_another_organizer_heals_a_missing_wrap() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let mut b = member(&net, "e18s3-t09-b");
    let (a, d) = two(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    let d_id = d.id;
    append_m(a, &|s, me| role_u(s, me, d_id, Role::Organizer));
    add(a, &b, Role::Member, 7);
    synced(&d.run());
    assert_eq!(d.count("GET", &format!("{}/missing", wraps_path(&g))), 1);
    assert_eq!(replies(d, "PUT", &wpath(&g, &v, 1, &b.id)), [204]);
    join(&mut b);
    synced(&b.run());
    assert_eq!(b.titles(), a.titles());
    let wraps = b.c.wraps(&g).unwrap();
    let w = wraps[0].as_ref().unwrap().wrap.as_ref().unwrap();
    assert_eq!(w.signer, *d_id.as_bytes());
}

/// SHR-01 T21 (SHR-01.10, SHR-01.11): A adds C and has not run since; a
/// server gives C two wraps of `F_1`: one signed by B (a Member: step 3)
/// and T08's (signed by A, 32 random bytes in place of `F_1`: step 5).
/// C's runs, given each alone, refuse it (`MSG-GROUP-BAD-KEY`, then
/// `MSG-GROUP-WAITING-KEY` for V's version), sending `DELETE
/// …/wraps/1/<C's id>` (204) for each; A's `wraps/missing` lists C; A's
/// run wraps `F_1` to C; C's next run opens V.
#[test]
fn shr01_t21_a_bad_wrap_heals() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let mut c = member(&net, "e18s3-t21-c");
    let (a, b) = two(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    add(a, &c, Role::Member, 7);
    join(&mut c);
    let info = wire::wrap_info(&g, &v, 1, &c.id).unwrap();
    let f1 = a.key(1).unwrap();
    let to = c.keys().kem_public_key().to_vec();
    let by_b = wrap_record::make(
        &to,
        &info,
        f1.expose(),
        *b.id.as_bytes(),
        b.keys().identity_private_key(),
    )
    .unwrap();
    let junk = random::bytes(32).unwrap();
    let t08 = wrap_record::make(
        &to,
        &info,
        junk.expose(),
        *a.id.as_bytes(),
        a.keys().identity_private_key(),
    )
    .unwrap();
    for w in [&by_b, &t08] {
        let body = wire::wraps_reply(&[(v, 1, to_json(w))]);
        c.serve("GET", &wraps_path(&g), json_reply(&body));
        let r = c.run();
        assert_eq!(
            r.messages,
            [Message::GroupBadKey, Message::GroupWaitingKey],
            "{r:?}"
        );
    }
    assert_eq!(replies(&c, "DELETE", &wpath(&g, &v, 1, &c.id)), [204, 204]);
    assert!(c.key(1).is_none());
    let missing = a.c.missing(&g).unwrap();
    assert!(
        missing
            .iter()
            .any(|m| (m.member_id, m.vault_id, m.epoch) == (c.id, v, 1))
    );
    synced(&a.run());
    synced(&c.run());
    assert_eq!(c.titles(), a.titles());
}

/// SHR-01 T23 (SHR-01.17) and LD-674 (a): A adds B and has not run since;
/// a server gives B A's hybrid wrap of `F_1` and, for the same vault and
/// epoch, a classical wrap of another key (suite [32, 1, 3], a 32-byte
/// enc, an Ed25519 signature by A's Ed25519 half alone). B opens the
/// hybrid wrap (its key check matches; V opens with it); the classical
/// record does not read as a hybrid one, so step 1 refuses it
/// (`MSG-GROUP-BAD-KEY`) and B deletes it (204). The server refuses the
/// classical record's PUT with 400, and so a record of the hybrid sizes
/// with another suite; nothing is stored.
#[test]
fn shr01_t23_ld674_a_classical_wrap_is_refused_and_deleted() {
    let net = Net::new();
    let mut ms = fam(&net, 1);
    let mut b = member(&net, "e18s3-t23-b");
    let a = &mut ms[0];
    let (g, v) = (a.gid(), a.vid());
    add(a, &b, Role::Member, 1);
    join(&mut b);
    let f1 = a.key(1).unwrap();
    let info = wire::wrap_info(&g, &v, 1, &b.id).unwrap();
    let hybrid = wrap_record::make(
        b.keys().kem_public_key(),
        &info,
        f1.expose(),
        *a.id.as_bytes(),
        a.keys().identity_private_key(),
    )
    .unwrap();
    let other = random::bytes(32).unwrap();
    let mut ct = other.expose().to_vec();
    ct.extend_from_slice(&[0; 16]);
    let enc = vec![9; 32];
    let signed: Vec<u8> = [&enc[..], &ct, &info, a.id.as_bytes()].concat();
    let half = SecretBytes::new(a.keys().identity_private_key().expose()[32..].to_vec());
    let classical = WrapRecord {
        suite: [0x20, 1, 3],
        enc,
        ct,
        info: info.clone(),
        signer: *a.id.as_bytes(),
        signature: ed25519_sign(&half, &signed).unwrap().to_vec(),
    };
    let body = wire::wraps_reply(&[(v, 1, to_json(&hybrid)), (v, 1, to_json(&classical))]);
    b.serve("GET", &wraps_path(&g), json_reply(&body));
    let r = b.run();
    assert!(
        matches!(r.status, Some(crate::sync::Status::Synced(_))),
        "{r:?}"
    );
    assert_eq!(r.messages, [Message::GroupBadKey]);
    assert_eq!(b.key(1).unwrap().expose(), f1.expose());
    assert_eq!(replies(&b, "DELETE", &wpath(&g, &v, 1, &b.id)), [204]);
    assert_eq!(b.titles(), a.titles());
    let mut odd = hybrid.clone();
    odd.suite = [0x20, 1, 3];
    for record in [&classical, &odd] {
        let r =
            a.c.call(
                Method::Put(&to_json(record)),
                &wpath(&g, &v, 1, &b.id),
                &[("content-type", "application/json")],
                LIMIT,
            )
            .unwrap();
        assert_eq!(r.status, 400);
    }
    assert!(b.c.wraps(&g).unwrap().is_empty(), "nothing stored");
}

/// SHR-01.17's 4 MiB limit on `GET …/wraps` in the client (the lead's
/// launch row (8)): a reply of exactly 4 MiB is read; one byte more is
/// refused whole (`Fail::Protocol`), and a run given it ends in an error.
#[test]
fn shr01_17_a_wraps_reply_over_4_mib_is_refused() {
    let net = Net::new();
    let mut ms = fam(&net, 1);
    let a = &mut ms[0];
    let g = a.gid();
    let mut body = wire::wraps_reply(&[]);
    let end = body.pop().unwrap();
    body.resize(MAX_WRAPS_REPLY - 1, b' ');
    body.push(end);
    assert_eq!(body.len(), 4 << 20);
    a.serve("GET", &wraps_path(&g), json_reply(&body));
    assert_eq!(a.c.wraps(&g).unwrap().len(), 0);
    body.insert(body.len() - 1, b' ');
    a.serve("GET", &wraps_path(&g), json_reply(&body));
    assert_eq!(a.c.wraps(&g).err(), Some(Fail::Protocol));
    a.serve("GET", &wraps_path(&g), json_reply(&body));
    refused_with(&a.run(), Message::Error);
}

/// SHR-01.12's four wrap routes at the HTTP layer of Larsal's server: each
/// answers 401 without a session (SYN-01.5); a method its path does not
/// take gets 405; a path whose epoch is 0, starts with 0 or is not a
/// decimal names no route (404); a PUT whose body is not a wrap record gets
/// 400; B's DELETE of its own wrap at an epoch over SQLite's integers gets
/// 204 (R3-8). B's wraps are the same after all of them.
#[test]
fn shr01_12_the_wrap_routes_at_the_http_layer() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    let one = wpath(&g, &v, 1, &b.id);
    let wraps = wraps_path(&g);
    let missing = format!("{wraps}/missing");
    let held = b.c.call(Method::Get, &wraps, &[], LIMIT).unwrap().body;
    for (method, path) in [
        (Method::Put(b"{}"), &one),
        (Method::Delete, &one),
        (Method::Get, &wraps),
        (Method::Get, &missing),
    ] {
        assert_eq!(
            a.c.send(method, path, &[], LIMIT).unwrap().status,
            401,
            "{path}"
        );
    }
    for (method, path) in [
        (Method::Get, &one),
        (Method::Post(b"{}"), &one),
        (Method::Put(b"{}"), &wraps),
        (Method::Delete, &missing),
    ] {
        assert_eq!(
            a.c.call(method, path, &[], LIMIT).unwrap().status,
            405,
            "{path}"
        );
    }
    for e in ["0", "01", "x", "-1"] {
        let bad = format!("{}/{g}/vaults/{v}/wraps/{e}/{}", routes::GROUPS, b.id);
        let r = a.c.call(Method::Put(b"{}"), &bad, &[], LIMIT).unwrap();
        assert_eq!(r.status, 404, "{bad}");
    }
    let r =
        a.c.call(Method::Put(b"not a wrap"), &one, &[], LIMIT)
            .unwrap();
    assert_eq!(r.status, 400);
    // R3-8: B's DELETE of its own wrap at an epoch no row can hold (2^63 to
    // 2^64 - 1) is one of a wrap that is not there: 204, never a 500.
    for e in [1 << 63, u64::MAX] {
        let path = wpath(&g, &v, e, &b.id);
        let r = b.c.call(Method::Delete, &path, &[], LIMIT).unwrap();
        assert_eq!(r.status, 204, "{e}");
    }
    assert_eq!(
        b.c.call(Method::Get, &wraps, &[], LIMIT).unwrap().body,
        held
    );
}

/// SHR-03.11 step 1 and SHR-04.5 on Larsal's server: once A's removal of C
/// is stored, C's GET of V gets 403, and so does C's PUT of V, signed by C
/// over SHR-03.10's field list with the head and epoch C last knew; V stays
/// at version 1.
#[test]
fn shr03_11_shr04_5_a_former_member_gets_403_for_v() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let (a, _, c) = three(&mut ms);
    let v = a.vid();
    let body = c.file();
    let named = Named {
        group: c.gid(),
        epoch: 1,
        head: c.g.state.head(),
    };
    let _f2 = next_epoch(a, Some(c.id));
    assert_eq!(c.c.get(&v, 0).unwrap().status, 403);
    let message = wire::upload_message(&v, 2, &hash(&body), &named).unwrap();
    let signature = pq::composite_sign(c.keys().identity_private_key(), &message).unwrap();
    let encoded = base64::encode(Form::Url, &signature);
    assert_eq!(put_raw(c, &v, &body, 1, &named, &encoded).status, 403);
    assert_eq!(a.c.get(&v, 0).unwrap().version, Some(1));
}

// --- SHR-03.10 to SHR-03.12, SHR-01.13, SHR-01.14 ----------------------------

/// SHR-03 T10 (story check: two members edit at once and both changes
/// survive) with SHR-03 T25's first part: B and C edit V and save at once.
/// B uploads first, and A takes B's version 2; C's Mac, shown an old view
/// (a 304 in the server's place), uploads over version 1 and gets 412; its
/// next try reads the list and its keys first, then takes B's version,
/// merges (SYN-03's merge) and uploads. A, B and C then hold both edits;
/// each version's headers verified on each Mac that took it, and the
/// stored newest version's signature verifies with its signer's key from
/// the list.
#[test]
fn shr03_t10_t25_both_edits_survive_a_412() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let (a, b, c) = three(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    edit(b, "B's edit");
    edit(c, "C's edit");
    synced(&b.run());
    synced(&a.run());
    assert_eq!(a.sh.link.highest, 2, "A took B's version");
    c.serve("GET", &vpath(&v), Response::new(304, b""));
    synced(&c.run());
    assert_eq!(replies(c, "PUT", &vpath(&v)), [412, 200]);
    assert_eq!(c.clock.waits().len(), 1);
    let sent: Vec<String> = c
        .proxy
        .requests()
        .iter()
        .map(|r| format!("{} {}", r.method, r.path))
        .collect();
    let put = format!("PUT {}", vpath(&v));
    let at: Vec<usize> = (0..sent.len()).filter(|i| sent[*i] == put).collect();
    let between = &sent[at[0] + 1..at[1]];
    let entries = format!("GET {}/{g}/entries/", routes::GROUPS);
    assert!(
        between.iter().any(|l| l.starts_with(&entries)),
        "{between:?}"
    );
    assert!(
        between.contains(&format!("GET {}", wraps_path(&g))),
        "{between:?}"
    );
    for m in [&mut *a, &mut *b] {
        synced(&m.run());
    }
    for m in [&*a, &*b, &*c] {
        let t = m.titles();
        assert!(
            t.contains(&"B's edit".to_owned()) && t.contains(&"C's edit".to_owned()),
            "{t:?}"
        );
    }
    let r = a.c.get(&v, 0).unwrap();
    let (signer, signature) = (r.signer.unwrap(), r.signature.unwrap());
    let named = Named {
        group: g,
        epoch: r.epoch.unwrap(),
        head: r.head.unwrap(),
    };
    let message = wire::upload_message(&v, r.version.unwrap(), &hash(&r.body), &named).unwrap();
    let key = &a.g.state.members[&signer].identity_key;
    assert!(pq::composite_verify(key, &message, &signature).is_ok());
}

/// SHR-03 T11 (story check: an upload signed by a key not in the list is
/// refused by every client, even when a server accepts it): the server
/// refuses B's PUT signed with a key the list does not hold for B (403,
/// nothing stored); a server that takes such a version and serves it as
/// version 2, signed by an account in no entry or under B's id with that
/// other key, gets it refused by A, B and C (`MSG-GROUP-BAD-VERSION`);
/// nothing is merged (file, titles and highest version unchanged).
#[test]
fn shr03_t11_a_version_signed_by_a_key_in_no_entry_is_refused_everywhere() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let v = ms[0].vid();
    let other = AccountKeys::new().unwrap();
    let x = AccountId::from_bytes([0x58; 16]);
    let f1 = ms[0].key(1).unwrap();
    let mut book = share::open(&ms[0].file(), &f1).unwrap();
    add_titled(&mut book, "the server's");
    let body = share::seal(&mut book, &f1).unwrap();
    {
        let b = &mut ms[1];
        let named = Named {
            group: b.gid(),
            epoch: 1,
            head: b.g.state.head(),
        };
        let message = wire::upload_message(&v, 2, &hash(&body), &named).unwrap();
        let signature = pq::composite_sign(other.identity_private_key(), &message).unwrap();
        let r = put_raw(
            b,
            &v,
            &body,
            1,
            &named,
            &base64::encode(Form::Url, &signature),
        );
        assert_eq!(r.status, 403);
        assert_eq!(b.c.get(&v, 0).unwrap().version, Some(1), "nothing stored");
    }
    let b_id = ms[1].id;
    for signer in [x, b_id] {
        for m in &mut ms {
            let named = Named {
                group: m.gid(),
                epoch: 1,
                head: m.g.state.head(),
            };
            m.serve(
                "GET",
                &vpath(&v),
                version_reply((&signer, &other), &v, 2, &body, &named),
            );
            let before = (m.file(), m.titles(), m.sh.link.highest);
            refused_with(&m.run(), Message::GroupBadVersion);
            assert_eq!((m.file(), m.titles(), m.sh.link.highest), before);
        }
    }
}

/// SHR-01 T15, T14, T13 and T12 in one family's life (SHR-01.13,
/// SHR-01.14). T15: A's version 2 at epoch 1 holds the newer
/// `MasterKeyChanged`; A rotates V (epoch 2, no new version); B, whose
/// file is keyed by `F_1`, edits and runs: it takes version 2 (opened with
/// `F_1`), merges, and uploads keyed by `F_2` (version 3 opens with `F_2`
/// alone, not with `F_1`; no `MSG-SYNC-OLD-KEY`).
/// T13: a version signed by A at epoch 2 whose bytes are a vault under
/// another key is refused by C (`MSG-GROUP-BAD-VERSION`, nothing merged).
/// T12: A rotates V (epoch 3), edits and uploads; B, offline, edits; B's
/// wraps of epoch 3 are not there yet (the wraps reply in the server's
/// place holds none): no merge, no upload, `MSG-GROUP-WAITING-KEY`; B's
/// next run opens version 4 with `F_3`, merges and uploads.
#[test]
fn shr01_t12_t13_t14_t15_epochs_on_a_mac() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let (a, b, c) = three(&mut ms);
    let v = a.vid();
    let f1 = a.key(1).unwrap();
    let later = Time::from_unix(i64::try_from(now_seconds()).unwrap() + 86_400).unwrap();
    edit_with(a, |book| {
        add_titled(book, "A at epoch 1");
        book.meta.master_key_changed = later;
    });
    synced(&a.run());
    let f2 = next_epoch(a, None);
    synced(&a.run());
    assert_eq!(a.c.get(&v, 0).unwrap().version, Some(2), "no new version");
    // T15 and T14.
    assert_eq!(b.sh.epoch, 1);
    edit(b, "B under F_1");
    let r = b.run();
    synced(&r);
    assert!(!r.messages.contains(&Message::OldKey));
    let got = b.c.get(&v, 0).unwrap();
    assert_eq!((got.version, got.epoch), (Some(3), Some(2)));
    assert!(share::open(&got.body, &f2).is_some());
    assert!(share::open(&got.body, &f1).is_none());
    assert_eq!(b.sh.epoch, 2);
    // T13.
    let other = random::bytes(32).unwrap();
    let mut book = larsal_core::settings::new_vault("Family", now_time(), 1).unwrap();
    let body = share::seal(&mut book, &other).unwrap();
    let named = Named {
        group: a.gid(),
        epoch: 2,
        head: a.g.state.head(),
    };
    c.serve(
        "GET",
        &vpath(&v),
        version_reply(a.me(), &v, 4, &body, &named),
    );
    let before = (c.file(), c.titles(), c.sh.link.highest);
    refused_with(&c.run(), Message::GroupBadVersion);
    assert_eq!((c.file(), c.titles(), c.sh.link.highest), before);
    synced(&c.run());
    // T12.
    let f3 = next_epoch(a, None);
    edit(a, "A at epoch 3");
    synced(&a.run());
    edit(b, "B offline");
    let empty = wire::wraps_reply(&[]);
    b.serve("GET", &wraps_path(&b.gid()), json_reply(&empty));
    let puts = b.count("PUT", &vpath(&v));
    let before = (b.file(), b.sh.link.highest);
    refused_with(&b.run(), Message::GroupWaitingKey);
    assert_eq!(b.count("PUT", &vpath(&v)), puts, "no upload");
    assert_eq!((b.file(), b.sh.link.highest), before, "no merge");
    synced(&b.run());
    let t = b.titles();
    for want in ["A at epoch 1", "B under F_1", "A at epoch 3", "B offline"] {
        assert!(t.contains(&want.to_owned()), "{t:?}");
    }
    let got = b.c.get(&v, 0).unwrap();
    assert_eq!(got.epoch, Some(3));
    assert!(share::open(&got.body, &f3).is_some());
}

/// SHR-03 T13 (SHR-03.11): B's head is seq 3 while the server's is 4 (a
/// server hides entry 4 from B's first read): B's upload naming head 3
/// gets 412; its next try reads entry 4, signs again on head 4, and that
/// upload is stored naming head 4.
#[test]
fn shr03_t13_a_stale_head_gets_412_then_is_signed_again() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let (a, b, c) = three(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    let c_id = c.id;
    append_m(a, &|s, me| role_u(s, me, c_id, Role::Organizer));
    let h3 = b.g.state.hash_at(3).unwrap();
    edit(b, "B's edit");
    b.serve(
        "GET",
        &path_of(&g, 4),
        json_reply(&entries_reply(&[], (3, h3))),
    );
    synced(&b.run());
    let heads: Vec<String> = b
        .proxy
        .requests()
        .iter()
        .filter(|q| q.method == "PUT" && q.path == vpath(&v))
        .map(|q| q.header("upload-list-head").unwrap().to_owned())
        .collect();
    let head4 = a.g.state.head();
    assert_eq!(
        heads,
        [wire::head_value(&(3, h3)), wire::head_value(&head4)]
    );
    assert_eq!(replies(b, "PUT", &vpath(&v)), [412, 200]);
    let r = b.c.get(&v, 0).unwrap();
    assert_eq!((r.version, r.head), (Some(2), Some(head4)));
}

/// SHR-03 T15, T28 and T14 (SHR-03.12 steps 6 and 4): A's rotate at seq 4
/// moved V to epoch 2; A's version 2 names head 4, version 3 head 5 (C
/// made an Organizer at seq 5); B took both. A version signed by A at
/// epoch 1 naming head 3 (T15: the epoch goes down) and one at epoch 2
/// naming head 4 (T28: the head goes down), each with a higher version
/// number, are refused at step 6. After A removes C at seq 6, a version
/// signed by C naming head 5 at epoch 2 (T14) is refused at step 4 by A
/// and by B. Each time `MSG-GROUP-BAD-VERSION`, nothing merged.
#[test]
fn shr03_t14_t15_t28_steps_4_and_6() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let (a, b, c) = three(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    let c_id = c.id;
    let _f2 = next_epoch(a, None);
    edit(a, "A at head 4");
    synced(&a.run());
    synced(&b.run());
    append_m(a, &|s, me| role_u(s, me, c_id, Role::Organizer));
    edit(a, "A at head 5");
    synced(&a.run());
    synced(&b.run());
    assert_eq!((b.sh.epoch, b.sh.head.0, b.sh.link.highest), (2, 5, 3));
    let body = b.file();
    for (epoch, seq) in [(1, 3), (2, 4)] {
        let named = Named {
            group: g,
            epoch,
            head: (seq, b.g.state.hash_at(seq).unwrap()),
        };
        b.serve(
            "GET",
            &vpath(&v),
            version_reply(a.me(), &v, 4, &body, &named),
        );
        let before = (b.file(), b.sh.link.highest);
        refused_with(&b.run(), Message::GroupBadVersion);
        assert_eq!((b.file(), b.sh.link.highest), before);
    }
    let _f3 = next_epoch(a, Some(c_id));
    let named = Named {
        group: g,
        epoch: 2,
        head: (5, a.g.state.hash_at(5).unwrap()),
    };
    let reply = version_reply(c.me(), &v, 4, &body, &named);
    for m in [&mut *a, &mut *b] {
        m.serve("GET", &vpath(&v), reply.clone());
        let before = (m.file(), m.sh.link.highest);
        refused_with(&m.run(), Message::GroupBadVersion);
        assert_eq!((m.file(), m.sh.link.highest), before);
    }
}

/// SHR-03 T16 (SHR-03.10's label): B's PUT of V signed over SYN-01.7's
/// personal field list (`sync-upload-v1`) gets 403, nothing stored, and A,
/// served that version, refuses it (`MSG-GROUP-BAD-VERSION`); B's PUT of
/// its own personal vault signed over the shared field list gets 403,
/// nothing stored, and B's own check of such a personal version fails
/// (SYN-03.11).
#[test]
fn shr03_t16_a_signature_with_the_other_label_is_refused() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    let body = b.file();
    let named = Named {
        group: g,
        epoch: 1,
        head: b.g.state.head(),
    };
    let personal = larsal_proto::account::upload_message(&v, 2, &hash(&body)).unwrap();
    let signature = pq::composite_sign(b.keys().identity_private_key(), &personal).unwrap();
    let encoded = base64::encode(Form::Url, &signature);
    assert_eq!(put_raw(b, &v, &body, 1, &named, &encoded).status, 403);
    assert_eq!(b.c.get(&v, 0).unwrap().version, Some(1));
    a.serve(
        "GET",
        &vpath(&v),
        signed_reply(&b.id, 2, &body, &signature, &named),
    );
    refused_with(&a.run(), Message::GroupBadVersion);
    let p = Id::from_bytes([0x50; 16]);
    assert_eq!(b.c.put(&p, b"demo personal 1", None).unwrap().status, 201);
    let second = b"demo personal 2";
    let shared = wire::upload_message(&p, 2, &hash(second), &named).unwrap();
    let signature = pq::composite_sign(b.keys().identity_private_key(), &shared).unwrap();
    let encoded = base64::encode(Form::Url, &signature);
    let headers = [("if-match", "\"1\""), (UPLOAD_SIGNATURE, encoded.as_str())];
    let r =
        b.c.call(Method::Put(second), &vpath(&p), &headers, LIMIT)
            .unwrap();
    assert_eq!(r.status, 403);
    let mut served = b.c.get(&p, 0).unwrap();
    assert_eq!(served.version, Some(1));
    served.body = second.to_vec();
    served.version = Some(2);
    served.signature = Some(signature);
    assert!(!b.c.signed_by_account(&p, 2, &hash(second), &served));
}

/// SHR-03 T25 (SHR-03.1, family roles): B (a Member) signs `add D` and
/// `rotate V`: the server answers 403 to each and stores nothing, and A's
/// and C's Macs, given each by a server that takes anything, refuse it
/// (`MSG-GROUP-BAD-LIST`, step 6). A's `rotate V` is taken by the server
/// and by B's and C's Macs. (B's version taken everywhere: SHR-03 T10's
/// test.)
#[test]
fn shr03_t25_family_roles() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let d = member(&net, "e18s3-t25-d");
    let (a, b, c) = three(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    for unsigned in [
        add_k(&b.g.state, &b.id, &d.id, d.keys(), Role::Member, 9),
        rotate_v(&b.g.state, &b.id, v, 2),
    ] {
        let e = sign(unsigned, b.keys()).unwrap();
        let r =
            b.c.call(
                Method::Post(&entry_body(&e)),
                &append_path(&g),
                &[("if-match", "\"3\"")],
                LIMIT,
            )
            .unwrap();
        assert_eq!(r.status, 403);
        for m in [&mut *a, &mut *c] {
            m.serve(
                "GET",
                &path_of(&g, 4),
                json_reply(&reply_of(&[&e], head_of(&e))),
            );
            let x = refused(m.c.update(&mut m.g, &mut m.pins));
            assert_eq!((x.message, x.step), (GroupMessage::BadList, Some(Step(6))));
            assert_eq!(m.c.update(&mut m.g, &mut m.pins).unwrap(), Updated::Done);
            assert_eq!(m.g.state.seq(), 3);
        }
    }
    let _f2 = next_epoch(a, None);
    for m in [&mut *b, &mut *c] {
        assert_eq!(m.c.update(&mut m.g, &mut m.pins).unwrap(), Updated::Done);
        assert_eq!(m.g.state.vaults[&v].epoch(), 2);
    }
}

/// SHR-03 T09 and SHR-02 T15 (story check: a 7th member is refused): in a
/// family of six with Organizers A and D, A's Mac refuses its own `add` of
/// a seventh account and its `role` making B a third Organizer before any
/// request (no POST); the server refuses each with 403 and stores nothing;
/// a server that takes each anyway gets it refused by B's and C's Macs at
/// SHR-02.6 step 7 (`MSG-GROUP-BAD-LIST`), their lists unchanged.
#[test]
fn shr03_t09_shr02_t15_a_seventh_person_and_a_third_organizer_are_refused() {
    let net = Net::new();
    let mut ms = fam(&net, 6);
    let h = member(&net, "e18s3-t09-h");
    let (a, rest) = ms.split_first_mut().unwrap();
    let g = a.gid();
    let (b_id, d_id) = (rest[0].id, rest[2].id);
    append_m(a, &|s, me| role_u(s, me, d_id, Role::Organizer));
    for m in rest.iter_mut().take(2) {
        assert_eq!(m.c.update(&mut m.g, &mut m.pins).unwrap(), Updated::Done);
    }
    let made = [
        add_k(&a.g.state, &a.id, &h.id, h.keys(), Role::Member, 9),
        role_u(&a.g.state, &a.id, b_id, Role::Organizer),
    ];
    for unsigned in made {
        let posts = a.count("POST", &append_path(&g));
        let u = unsigned.clone();
        let mine =
            a.c.append(&mut a.g, &mut a.pins, &move |_, _| Some(u.clone()));
        assert_eq!(mine, Err(Fail::Key));
        assert_eq!(a.count("POST", &append_path(&g)), posts, "no request");
        let e = sign(unsigned, a.keys()).unwrap();
        let r =
            a.c.call(
                Method::Post(&entry_body(&e)),
                &append_path(&g),
                &[("if-match", "\"7\"")],
                LIMIT,
            )
            .unwrap();
        assert_eq!(r.status, 403);
        for m in rest.iter_mut().take(2) {
            let held = m.g.state.clone();
            m.serve(
                "GET",
                &path_of(&g, 8),
                json_reply(&reply_of(&[&e], head_of(&e))),
            );
            let x = refused(m.c.update(&mut m.g, &mut m.pins));
            assert_eq!((x.message, x.step), (GroupMessage::BadList, Some(Step(7))));
            assert_eq!(m.g.state, held);
            assert_eq!(m.c.update(&mut m.g, &mut m.pins).unwrap(), Updated::Done);
            assert_eq!(m.g.state.seq(), 7);
        }
    }
}

/// m42 lead row 15 on a Mac (SHR-02 T15, SHR-02.6 step 7): a list at seq
/// 256 (A's create, adds of B and C, then rotates) takes no entry 257:
/// `check_reply` refuses it with `MSG-GROUP-BAD-LIST` at step 7.
#[test]
fn shr02_t15_row15_an_entry_at_seq_257_is_a_bad_list_on_a_mac() {
    let (people, mut s) = local_family();
    let (a, ka) = &people[0];
    while s.seq() < 256 {
        let e = sign(rotate_u(&s, a, 2), ka).unwrap();
        s.accept(&e, &Family).unwrap();
    }
    let e = sign(rotate_u(&s, a, 2), ka).unwrap();
    let pins = groups_file(&people, s.clone()).pins;
    let x = check_reply(&s, &pins, &reply_of(&[&e], head_of(&e)))
        .err()
        .unwrap();
    assert_eq!(
        (x.message, x.seq, x.step),
        (GroupMessage::BadList, Some(257), Some(Step(7)))
    );
}

// --- SHR-02.9, SHR-02.12, SHR-02.13 on a shared vault ------------------------

/// SHR-02 T29 (SHR-02.12, SHR-03.12, AT-L22): A and B at head (5, h5),
/// entry 5 A's removal of C; A uploads an honest version. A server that
/// serves it to B with `Upload-List-Head` (5, another hash), then with
/// (4, B's hash of 4), then serves a version signed by C (removed at 5)
/// naming (4, another hash), gets `MSG-GROUP-BAD-VERSION` each time (the
/// first two at step 2: had the signature verified, step 3 would have
/// said fork), never `MSG-GROUP-FORK`; G1 stays in use; the honest version
/// is then taken.
#[test]
fn shr02_t29_an_edited_head_is_a_bad_version_never_a_fork() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let (a, b, c) = three(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    let c_id = c.id;
    let _f2 = next_epoch(a, None);
    let _f3 = next_epoch(a, Some(c_id));
    edit(a, "A's honest edit");
    synced(&a.run());
    let honest = a.c.get(&v, 0).unwrap();
    assert_eq!(honest.head, Some(a.g.state.head()));
    assert_eq!(b.c.update(&mut b.g, &mut b.pins).unwrap(), Updated::Done);
    let other = [0x0e; HASH];
    let h4 = b.g.state.hash_at(4).unwrap();
    let signature = honest.signature.clone().unwrap();
    let signer = honest.signer.unwrap();
    for head in [(5, other), (4, h4)] {
        let named = Named {
            group: g,
            epoch: 3,
            head,
        };
        b.serve(
            "GET",
            &vpath(&v),
            signed_reply(&signer, 2, &honest.body, &signature, &named),
        );
        let r = b.run();
        refused_with(&r, Message::GroupBadVersion);
        assert!(!r.messages.contains(&Message::GroupFork));
        assert_eq!(b.g.status, Status::InUse);
    }
    let named = Named {
        group: g,
        epoch: 1,
        head: (4, other),
    };
    b.serve(
        "GET",
        &vpath(&v),
        version_reply(c.me(), &v, 2, &honest.body, &named),
    );
    let r = b.run();
    refused_with(&r, Message::GroupBadVersion);
    assert!(!r.messages.contains(&Message::GroupFork));
    assert_eq!(b.g.status, Status::InUse);
    synced(&b.run());
    assert!(b.titles().contains(&"A's honest edit".to_owned()));
}

/// SHR-02 T12 (D-SHR02-1 (a)) and the rest of SHR-02 T06 as far as this
/// story's unlock reaches: Organizers A and C, Member B, head 4. A's entry
/// 5 is stored and B reads it; C's Mac, on its own branch (C's entry 5 on
/// head 4, never stored), uploads V naming (5, hash of C's entry 5), and a
/// server serves that version to B: `MSG-GROUP-FORK`, nothing merged, G1
/// in Error, and B sends no further request for G1 (a second run sends
/// none); V still unlocks with B's account password and opens on B.
#[test]
fn shr02_t12_t06_an_upload_from_another_branch_is_a_fork_and_v_still_opens() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let (a, b, c) = three(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    let c_id = c.id;
    append_m(a, &|s, me| role_u(s, me, c_id, Role::Organizer));
    assert_eq!(c.c.update(&mut c.g, &mut c.pins).unwrap(), Updated::Done);
    let theirs = sign(rotate_v(&c.g.state, &c.id, v, 8), c.keys()).unwrap();
    append_m(a, &|s, me| rotate_v(s, me, v, 9));
    synced(&b.run());
    assert_eq!(b.g.state.seq(), 5);
    let named = Named {
        group: g,
        epoch: 2,
        head: head_of(&theirs),
    };
    b.serve(
        "GET",
        &vpath(&v),
        version_reply(c.me(), &v, 2, &b.file(), &named),
    );
    let titles = b.titles();
    refused_with(&b.run(), Message::GroupFork);
    assert_eq!(b.g.status, Status::Error);
    assert_eq!(b.titles(), titles);
    let prefix = format!("{}/{g}", routes::GROUPS);
    let asked = b.under(&prefix);
    refused_with(&b.run(), Message::GroupFork);
    assert_eq!(b.under(&prefix), asked, "no further request for G1");
    b.unlock();
}

/// SHR-02 T13 (SHR-02.12): B at seq 4; A's version names seq 6 (A's two
/// rotates). A server serves the version but answers `entries/5` with head
/// 4 (twice: the run's read and step 2's): `MSG-GROUP-BAD-VERSION`, B's
/// list unchanged, G1 still in use, and B's wrap of epoch 3 (above its
/// list) left for later; once the server serves entries 5 and 6, B's next
/// run takes the version.
#[test]
fn shr02_t13_a_head_the_server_will_not_give_then_does() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let (a, b, c) = three(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    let c_id = c.id;
    append_m(a, &|s, me| role_u(s, me, c_id, Role::Organizer));
    synced(&b.run());
    let _f2 = next_epoch(a, None);
    let _f3 = next_epoch(a, None);
    edit(a, "A at head 6");
    synced(&a.run());
    let h4 = b.g.state.hash_at(4).unwrap();
    let held = b.g.state.clone();
    for _ in 0..2 {
        b.serve(
            "GET",
            &path_of(&g, 5),
            json_reply(&entries_reply(&[], (4, h4))),
        );
    }
    refused_with(&b.run(), Message::GroupBadVersion);
    assert_eq!((&b.g.state, b.g.status), (&held, Status::InUse));
    assert_eq!(b.count("DELETE", &wpath(&g, &v, 3, &b.id)), 0);
    synced(&b.run());
    assert_eq!(b.sh.link.highest, 2);
    assert!(b.titles().contains(&"A at head 6".to_owned()));
}

/// SHR-02 T05's last clause through the shared vault's upload (E18-S2
/// Checker 1's table): B has seen seq 6 (A's role changes of C keep V at
/// epoch 1, so B could upload) and holds an edit of V; a server answers
/// with head 4: `MSG-GROUP-ROLLBACK`, B's list unchanged, and no upload to
/// V (no PUT). The next honest run uploads it.
#[test]
fn shr02_t05_a_rollback_sends_no_upload() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let (a, b, c) = three(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    let c_id = c.id;
    for role in [Role::Organizer, Role::Member, Role::Organizer] {
        append_m(a, &|s, me| role_u(s, me, c_id, role));
    }
    synced(&b.run());
    assert_eq!(b.g.state.seq(), 6);
    edit(b, "B's edit");
    let h4 = b.g.state.hash_at(4).unwrap();
    let held = b.g.state.clone();
    b.serve(
        "GET",
        &path_of(&g, 7),
        json_reply(&entries_reply(&[], (4, h4))),
    );
    refused_with(&b.run(), Message::GroupRollback);
    assert_eq!(b.g.state, held);
    assert_eq!(b.count("PUT", &vpath(&v)), 0);
    synced(&b.run());
    assert_eq!(replies(b, "PUT", &vpath(&v)), [200]);
}

/// SHR-02 T25's Rust part (D-SHR02-1 (b); the members pages are E18-S7's):
/// A signed entry 6 (A's removal of C); a server holds it back from B for
/// two runs (head 5 in its place): each of B's runs ends synced with no
/// message, B's list stays at 5 while A's is at 6, so their list codes
/// differ (SHR-02.13's compare).
#[test]
fn shr02_t25_entries_held_back_show_only_in_the_list_code() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let (a, b, c) = three(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    let c_id = c.id;
    append_m(a, &|s, me| rotate_v(s, me, v, 4));
    append_m(a, &|s, me| rotate_v(s, me, v, 5));
    synced(&b.run());
    append_m(a, &|s, me| remove_v(s, me, c_id, v, 6));
    let h5 = b.g.state.hash_at(5).unwrap();
    for _ in 0..2 {
        b.serve(
            "GET",
            &path_of(&g, 6),
            json_reply(&entries_reply(&[], (5, h5))),
        );
        synced(&b.run());
    }
    assert_eq!((a.g.state.seq(), b.g.state.seq()), (6, 5));
    let code = |s: &State| list_code(&g, s.seq(), &s.head().1).unwrap();
    assert_ne!(code(&a.g.state), code(&b.g.state));
}

// --- SHR-01.8, SHR-01.16, SHR-01.7 ------------------------------------------

/// SHR-01 T17 (story check: the account password, checked on the Mac,
/// before any vault key is taken; D-SHR01-1): with V linked on B,
/// `unlock_key` given a wrong account password says `WrongPassword`
/// (APP-06's wrong-key words in the app); a blob copy of another version
/// says `NeedsUpdate`; a blob copy of another server, whose secrets this Mac
/// holds too, or of another account of this one opens nothing of this
/// vault (`Missing`), and a file no link names is `Missing`: none of them
/// reads a key of V from the device store (its log). With the right password
/// it reads `F_1` once, and V's file opens with it.
#[test]
fn shr01_t17_the_account_password_opens_the_blob_copy_first() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let b = &mut ms[1];
    let st = b.state();
    let b = &*b;
    let file = b.sh.link.file.as_str();
    let reads = |b: &Mem| {
        b.keep
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("get ") && l.contains(" vault "))
            .count()
    };
    let before = reads(b);
    let unlock = |st: &SyncState, file: &str, password: &SecretString| {
        share::unlock_key(&b.keep, st, file, password)
    };
    let wrong = SecretString::new("demo-wrong-pw".to_owned());
    assert_eq!(unlock(&st, file, &wrong).err(), Some(Unlock::WrongPassword));
    let mut newer = st.clone();
    newer.blobs[0].blob[1] ^= 0xff;
    assert_eq!(
        unlock(&newer, file, &password()).err(),
        Some(Unlock::NeedsUpdate)
    );
    let mut elsewhere = st.clone();
    elsewhere.blobs[0].server = "https://127.0.0.1:9".into();
    let label = |server: &str| crate::account::secrets_label(server, &b.id);
    let secrets = b.keep.items.get(&label(&b.c.base)).unwrap();
    let there = label(&elsewhere.blobs[0].server);
    b.keep.items.put(&there, &secrets).unwrap();
    let mut another = st.clone();
    another.blobs[0].account = AccountId::from_bytes([7; 16]);
    for st in [&elsewhere, &another] {
        assert_eq!(unlock(st, file, &password()).err(), Some(Unlock::Missing));
    }
    assert_eq!(
        unlock(&st, "/none.larsalvault", &password()).err(),
        Some(Unlock::Missing)
    );
    assert_eq!(reads(b), before, "no key of V read");
    let key = unlock(&st, file, &password()).unwrap().key;
    assert_eq!(reads(b), before + 1);
    assert_eq!(key.expose(), b.key(1).unwrap().expose());
    assert!(share::open(&b.file(), &key).is_some());
}

/// SHR-01.16: a shared vault linked but not yet taken (epoch 0, head 0,
/// as `link_for` makes it) and an account blob copy read back from the
/// state file as written.
#[test]
fn shr01_16_a_linked_shared_vault_reads_back() {
    let dir = scratch("e18s3-state");
    std::fs::create_dir_all(&dir.0).unwrap();
    let g = Id::from_bytes([0x61; 16]);
    let mut st = SyncState::default();
    st.shared.push(share::link_for(
        "https://127.0.0.1:9",
        &AccountId::from_bytes([1; 16]),
        &g,
        &V,
        &dir.0.join(FILE),
    ));
    st.keep_blob(crate::state::Blob {
        server: "https://127.0.0.1:9".into(),
        account: AccountId::from_bytes([1; 16]),
        blob: vec![0, 1, 2, 3],
    });
    let path = dir.0.join("state.json");
    st.save(&path).unwrap();
    assert_eq!(SyncState::load(&path).unwrap(), st);
}

/// SHR-01 T16, the lead's ruling (8) and F-705's last part, with T20: a
/// full family run: six people (A made G and V, five adds), B and C edit
/// at once (C's PUT gets 412, then merges), A rotates V (epoch 2) and
/// removes F (epoch 3), D edits and uploads at epoch 3, every Mac syncs
/// twice, F's run says `MSG-SYNC-GONE`, and E deletes a wrap that fails its
/// key check (so all four wrap routes ran). Then no `F_e` of any epoch, no
/// private value of any account (`S_acct`, the identity private key and
/// each half, the receiving seed, the blob's plaintext), no KEM shared
/// secret of a wrap sent and no account password, in LD-426's five forms or
/// as the SHA-256 of one in five forms (`F_e`, each receiving seed and each
/// wrap's shared secret also in 16-byte halves: CRY-05 T27's log search
/// through the wrap routes, as E25-S6's T29), is in any request or reply through the
/// six proxies, any file of the server's data folder, any member's folder
/// (V's files), any state or groups file, or any line of the server's log:
/// the server never holds `F` (SHR-01.7). T20: B's state file names G1,
/// epoch 3 and B's account blob copy, and reads back the same.
#[test]
fn shr01_t16_ruling8_f705_t20_no_key_in_any_stored_byte_after_a_family_run() {
    let net = Net::new();
    let mut ms = fam(&net, 6);
    let (g, v) = (ms[0].gid(), ms[0].vid());
    let f1 = ms[0].key(1).unwrap();
    edit(&ms[1], "B's edit");
    edit(&ms[2], "C's edit");
    synced(&ms[1].run());
    ms[2].serve("GET", &vpath(&v), Response::new(304, b""));
    synced(&ms[2].run());
    assert_eq!(replies(&ms[2], "PUT", &vpath(&v)), [412, 200]);
    let f_id = ms[5].id;
    let f2 = next_epoch(&mut ms[0], None);
    synced(&ms[0].run());
    let f3 = next_epoch(&mut ms[0], Some(f_id));
    synced(&ms[0].run());
    edit(&ms[3], "D at epoch 3");
    for _ in 0..2 {
        for m in ms.iter_mut().take(5) {
            synced(&m.run());
        }
    }
    assert_eq!(ms[5].run().messages, [Message::Gone]);
    // T08's wrap for E (A's, 32 random bytes in place of F_3): E's run
    // deletes it, so every wrap route ran.
    let (e_id, e_kem) = (ms[4].id, ms[4].keys().kem_public_key().to_vec());
    let info = wire::wrap_info(&g, &v, 3, &e_id).unwrap();
    let junk = random::bytes(32).unwrap();
    let a_signs = ms[0].keys().identity_private_key();
    let t08 = wrap_record::make(&e_kem, &info, junk.expose(), *ms[0].id.as_bytes(), a_signs);
    let body = wire::wraps_reply(&[(v, 3, to_json(&t08.unwrap()))]);
    ms[4].serve("GET", &wraps_path(&g), json_reply(&body));
    assert_eq!(ms[4].run().messages, [Message::GroupBadKey]);
    for m in ms.iter().take(5) {
        let t = m.titles();
        for want in ["B's edit", "C's edit", "D at epoch 3"] {
            assert!(t.contains(&want.to_owned()), "{t:?}");
        }
        assert_eq!(m.sh.epoch, 3);
    }
    let folder = scratch("e18s3-zk");
    std::fs::create_dir_all(&folder.0).unwrap();
    for (i, m) in ms.iter_mut().enumerate() {
        let st = m.state();
        st.save(&folder.0.join(format!("state-{i}.json"))).unwrap();
        let file = Groups {
            groups: vec![m.g.clone()],
            pins: m.pins.clone(),
        };
        file.save(&folder.0.join(format!("groups-{i}.json")))
            .unwrap();
    }
    // T20.
    let b_state = folder.0.join("state-1.json");
    let text = String::from_utf8(std::fs::read(&b_state).unwrap()).unwrap();
    assert!(
        text.contains(&g.to_string()) && text.contains("\"epoch\": 3"),
        "{text}"
    );
    let back = SyncState::load(&b_state).unwrap();
    assert_eq!((back.shared[0].group, back.shared[0].epoch), (g, 3));
    assert_eq!(back.blobs_of(&ms[1].c.base, &ms[1].id).count(), 1);
    // Ruling (8).
    let names = ["A", "B", "C", "D", "E", "F"];
    let mut values: Vec<(String, Vec<u8>)> = Vec::new();
    for (e, f) in [(1, &f1), (2, &f2), (3, &f3)] {
        let f = f.expose();
        values.push((format!("F_{e}"), f.to_vec()));
        values.push((format!("F_{e}'s first half"), f[..16].to_vec()));
        values.push((format!("F_{e}'s second half"), f[16..].to_vec()));
    }
    for (name, m) in names.iter().zip(&ms) {
        values.extend(secrets(name, m.keys()));
        let seed = m.keys().kem_seed().expose();
        values.push((
            format!("{name}'s receiving seed, first half"),
            seed[..16].to_vec(),
        ));
        values.push((
            format!("{name}'s receiving seed, second half"),
            seed[16..].to_vec(),
        ));
    }
    // The KEM shared secret of each wrap sent to the server, whole and in
    // 16-byte halves (CRY-05 T27 through the wrap routes, as E25-S6's T29).
    let mut sent = 0;
    for m in &ms {
        for (q, _) in m.proxy.seen.lock().unwrap().iter() {
            if q.method != "PUT" || !q.path.contains("/wraps/") {
                continue;
            }
            let to = q.path.rsplit('/').next().unwrap_or_default();
            let reader = ms.iter().find(|r| r.id.to_string() == to).unwrap();
            let w = larsal_proto::wrap::read(&q.body).unwrap();
            let s = pq::kem_shared_secret(reader.keys().kem_seed(), &w.enc).unwrap();
            let s = s.expose();
            values.push((format!("wrap {sent}'s KEM shared secret"), s.to_vec()));
            values.push((
                format!("wrap {sent}'s KEM shared secret, first half"),
                s[..16].to_vec(),
            ));
            values.push((
                format!("wrap {sent}'s KEM shared secret, second half"),
                s[16..].to_vec(),
            ));
            sent += 1;
        }
    }
    // At least the five other readers at epochs 1 and 2 and four at epoch 3.
    assert!(sent >= 14, "{sent} wraps sent");
    values.push(("the account password".into(), PASSWORD.as_bytes().to_vec()));
    let needles = needles(&values);
    let mut places: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, m) in names.iter().zip(&ms) {
        for (i, (q, reply)) in m.proxy.seen.lock().unwrap().iter().enumerate() {
            places.push((format!("{name}'s request {i}"), q.raw.clone()));
            places.push((format!("{name}'s reply {i}"), reply.clone()));
        }
        for (p, bytes) in files(&m.dir.0) {
            places.push((p.display().to_string(), bytes));
        }
    }
    let stored = files(&net.app._data.0);
    let server_files = stored.len();
    for (p, bytes) in stored.into_iter().chain(files(&folder.0)) {
        places.push((p.display().to_string(), bytes));
    }
    // SYN-01.13's lines: method, route name, status, size, time.
    let log = net.app.seams.requests().0;
    for route in ["wrap_put", "wrap_delete", "wraps", "wraps_missing"] {
        let ran = log.iter().any(|l| l.split(' ').nth(1) == Some(route));
        assert!(ran, "{route} ran");
    }
    for (i, line) in log.iter().enumerate() {
        places.push((format!("server log line {i}"), line.as_bytes().to_vec()));
    }
    let mut found = Vec::new();
    for (place, bytes) in &places {
        for (name, n) in &needles {
            if has(bytes, n) {
                found.push(format!("{name} in {place}"));
            }
        }
    }
    let searched: usize = places.iter().map(|(_, b)| b.len()).sum();
    eprintln!(
        "ruling (8): {} values (3 keys F_e and their halves, 6 accounts' private values, \
         {sent} wraps' KEM shared secrets and their halves, the password), {} needles \
         (5 forms, and SHA-256 in 5 forms), {} places \
         ({server_files} server files, {} server log lines, the rest proxied requests \
         and replies, members' files, state and groups files), {searched} bytes: {} found",
        values.len(),
        needles.len(),
        places.len(),
        log.len(),
        found.len()
    );
    assert!(found.is_empty(), "{found:?}");
}

// --- m42 lead row 14 (d) -------------------------------------------------------

/// m42 lead row 14 (d) (2): after A's `create` names V and before V's
/// first version, another account's personal `If-None-Match: *` PUT on V's
/// id gets 412 (no account can take that id) and A's own personal PUT on
/// it (no shared headers) gets 400; A's run then stores version 1, which
/// the other account cannot read (404).
#[test]
fn row14_d2_a_personal_put_cannot_take_a_group_vault_id() {
    let net = Net::new();
    let mut a = member(&net, "e18s3-row14-a");
    let mut x = member(&net, "e18s3-row14-x");
    begun(&mut a);
    let v = a.vid();
    a.serve("PUT", &vpath(&v), Response::new(503, b""));
    assert_eq!(a.run().status, Some(crate::sync::Status::Offline));
    assert_eq!(x.c.put(&v, b"demo personal", None).unwrap().status, 412);
    assert_eq!(a.c.put(&v, b"demo personal", None).unwrap().status, 400);
    synced(&a.run());
    let r = a.c.get(&v, 0).unwrap();
    assert_eq!((r.status, r.version, r.signer), (200, Some(1), Some(a.id)));
    assert_eq!(x.c.get(&v, 0).unwrap().status, 404);
}

/// m42 lead row 14 (d) (1) (SHR-02.9 and SHR-02.11's gate): B's Mac holds
/// a pin of C's account on other keys, so G1 is Blocked on B: B's run with
/// an edit of V ends `MSG-GROUP-BAD-LIST`, sends no PUT and no wrap, and
/// the edit stays in B's file.
#[test]
fn row14_d1_a_blocked_group_uploads_nothing() {
    let net = Net::new();
    let mut ms = fam(&net, 3);
    let (_a, b, c) = three(&mut ms);
    let v = b.vid();
    let other = AccountKeys::new().unwrap();
    let pin = (
        other.identity_public_key().to_vec(),
        other.kem_public_key().to_vec(),
    );
    b.pins.0.insert(c.id, pin);
    edit(b, "B's edit");
    refused_with(&b.run(), Message::GroupBadList);
    assert_eq!(b.g.status, Status::Blocked);
    assert_eq!(b.count("PUT", &vpath(&v)), 0);
    assert!(b.titles().contains(&"B's edit".to_owned()));
}

/// SHR-02 T09's wrap part (m42 lead row 14 (b)): a server makes G9 with its
/// own `create` and an `add A` signed by its key, and offers a wrap of a key
/// of G9's vault to A's receiving key. A's Mac does not take G9 (E18-S2's
/// `shr02_t09_an_injected_group_is_never_taken`), so neither that nor A's
/// next run of V asks for G9's wraps: the one request naming G9 is the read
/// of its entries, the offered wraps reply is never fetched, and no request
/// names G9's vault: no upload, wrap or entry for G9.
#[test]
fn shr02_t09_an_injected_groups_wrap_is_never_asked_for() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let x = mac(&net);
    let a = &mut ms[0];
    let v = a.vid();
    let fake = AccountKeys::new().unwrap();
    let (g9, v9) = (Id::from_bytes([0x99; 16]), Id::from_bytes([0x98; 16]));
    let mut s = State::new(g9);
    let create = signed(create_k(g9, &x.id, x.keys(), v9, 9), &x);
    s.accept(&create, &Family).unwrap();
    let add = signed(add_k(&s, &x.id, &a.id, &fake, Role::Member, 1), &x);
    let info = wire::wrap_info(&g9, &v9, 1, &a.id).unwrap();
    let key = random::bytes(32).unwrap();
    let signer = x.keys().identity_private_key();
    let w = wrap_record::make(
        a.keys().kem_public_key(),
        &info,
        key.expose(),
        *x.id.as_bytes(),
        signer,
    );
    let item = GroupItem {
        id: g9,
        kind: Kind::Family,
        seq: 2,
    };
    a.serve("GET", routes::GROUPS, json_reply(&group_list(&[item])));
    let entries = reply_of(&[&create, &add], head_of(&add));
    a.serve("GET", &path_of(&g9, 1), json_reply(&entries));
    let offered = wire::wraps_reply(&[(v9, 1, to_json(&w.unwrap()))]);
    a.serve("GET", &wraps_path(&g9), json_reply(&offered));
    let (taken, not_taken) =
        a.c.take_groups(std::slice::from_ref(&a.g), &mut a.pins)
            .unwrap();
    assert!(taken.is_empty());
    assert_eq!(not_taken_line(not_taken), "groups not taken: 1");
    let puts = a.count("PUT", &vpath(&v));
    edit(a, "A's edit");
    synced(&a.run());
    assert_eq!(a.count("PUT", &vpath(&v)), puts + 1);
    let (g9s, v9s) = (g9.to_string(), v9.to_string());
    let named: Vec<String> = a
        .proxy
        .requests()
        .iter()
        .filter(|r| r.path.contains(&g9s) || r.path.contains(&v9s))
        .map(|r| format!("{} {}", r.method, r.path))
        .collect();
    assert_eq!(named, [format!("GET {}", path_of(&g9, 1))]);
    let queue = a.queue.lock().unwrap();
    let left = queue
        .iter()
        .filter(|(_, p, _)| *p == wraps_path(&g9))
        .count();
    assert_eq!(left, 1, "G9's wraps were never asked for");
}

// --- Single checks no other test fails without ---------------------------------

/// SHR-01.10 step 2 alone: a wrap A signed that holds the right key `F_2`
/// but whose info names epoch 1 opens to nothing at epoch 2 (step 5's key
/// check would pass).
#[test]
fn shr01_10_step_2_the_right_key_under_other_info_is_refused() {
    let (people, s, f2) = local_keys();
    let [(a, ka), (b, kb), _] = &people[..] else {
        panic!("three people");
    };
    let info = wire::wrap_info(&s.group_id, &V, 1, b).unwrap();
    let w = wrap_record::make(
        kb.kem_public_key(),
        &info,
        f2.expose(),
        *a.as_bytes(),
        ka.identity_private_key(),
    )
    .unwrap();
    assert!(share::open_wrap(&s, (b, kb), &V, 2, &w).is_none());
}

/// SHR-03.12 step 1: A's honest version 2 served without one of its four
/// headers, each in turn, is refused (`MSG-GROUP-BAD-VERSION`), nothing
/// merged; served whole it is taken.
#[test]
fn shr03_12_step_1_a_version_without_one_of_its_headers_is_refused() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let v = a.vid();
    edit(a, "A's second");
    synced(&a.run());
    let r = a.c.get(&v, 0).unwrap();
    let headers = [
        ("upload-signer", a.id.to_string()),
        (
            "upload-signature",
            base64::encode(Form::Url, r.signature.as_ref().unwrap()),
        ),
        ("upload-epoch", r.epoch.unwrap().to_string()),
        ("upload-list-head", wire::head_value(&r.head.unwrap())),
    ];
    for left_out in 0..headers.len() {
        let mut reply = Response::new(200, &r.body)
            .with("content-type", "application/octet-stream")
            .with("etag", &routes::etag(2));
        for (i, (name, value)) in headers.iter().enumerate() {
            if i != left_out {
                reply = reply.with(name, value);
            }
        }
        b.serve("GET", &vpath(&v), reply);
        let before = (b.file(), b.sh.link.highest);
        refused_with(&b.run(), Message::GroupBadVersion);
        assert_eq!((b.file(), b.sh.link.highest), before);
    }
    synced(&b.run());
    assert!(b.titles().contains(&"A's second".to_owned()));
}

/// SHR-03.12 step 5: A's rotate moved V to epoch 2 and B has taken no
/// version of it yet, so step 6 has nothing to compare; a version signed by
/// A that names the head of the rotate and epoch 1 is refused
/// (`MSG-GROUP-BAD-VERSION`), though B holds `F_1` and it opens with it.
#[test]
fn shr03_12_step_5_an_epoch_the_named_head_does_not_have_is_refused() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    let _f2 = next_epoch(a, None);
    let named = Named {
        group: g,
        epoch: 1,
        head: a.g.state.head(),
    };
    let body = b.file();
    b.serve(
        "GET",
        &vpath(&v),
        version_reply(a.me(), &v, 2, &body, &named),
    );
    let before = (b.file(), b.sh.link.highest);
    refused_with(&b.run(), Message::GroupBadVersion);
    assert_eq!((b.file(), b.sh.link.highest), before);
}

/// SHR-03.12 step 7 (SYN-03.7): B took A's version 3; A's own honest
/// version 2 served again (same epoch and head, its signature good) and a
/// version 3 with other bytes signed by A are each refused
/// (`MSG-GROUP-BAD-VERSION`), nothing merged or uploaded.
#[test]
fn shr03_12_step_7_an_older_version_or_other_bytes_are_refused() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    edit(a, "A's second");
    synced(&a.run());
    let old = a.c.get(&v, 0).unwrap();
    edit(a, "A's third");
    synced(&a.run());
    synced(&b.run());
    assert_eq!(b.sh.link.highest, 3);
    let named = Named {
        group: g,
        epoch: 1,
        head: a.g.state.head(),
    };
    let again = signed_reply(&a.id, 2, &old.body, old.signature.as_ref().unwrap(), &named);
    let other = version_reply(a.me(), &v, 3, &old.body, &named);
    for reply in [again, other] {
        b.serve("GET", &vpath(&v), reply);
        let before = (b.file(), b.sh.link.highest);
        refused_with(&b.run(), Message::GroupBadVersion);
        assert_eq!((b.file(), b.sh.link.highest), before);
    }
    assert_eq!(b.count("PUT", &vpath(&v)), 0);
}

mod checks;
mod guards;
mod lists;
mod making;
mod owner;
mod stops;
mod unlock;
mod wraps;

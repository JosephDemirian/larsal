//! The page, the Mac and the demo vault of [`super`]'s tests.
//!
//! [`Web`] does what a page of E20-S10 part 2 does with larsal-web's
//! operations: the requests of WEB-04.3 to WEB-04.6 in their order, at most
//! three `PUT`s for each save. A test says what happens to the next ones on
//! their way ([`Way`], [`Read`]); the rest go to Larsal's server. [`Desk`] is the
//! Mac: this crate's sync run over larsal-core's merge between larsal-format's
//! open and save, as larsal-ffi's session joins them.

use super::*;

/// 2026-10-25T12:00:00Z. The demo vaults were last changed a day before.
pub const NOW: u64 = 1_792_929_600;
pub const DAY: u64 = 86_400;

pub const MASTER: &str = "demo-web-pass-1";
/// The key-file part's 32 bytes.
const PART: [u8; 32] = [0x5c; 32];

/// The groups: the bin has another name, and an ordinary one has its name.
pub const ROOT: u8 = 1;
pub const WORK: u8 = 2;
pub const BIN: u8 = 3;
pub const NAMESAKE: u8 = 4;
pub const IN_BIN: u8 = 5;

/// An entry with every kind of stored value.
pub const FULL: u8 = 0x10;
pub const A: u8 = 0x11;
pub const B: u8 = 0x12;
/// A line break in its title, CR LF in its notes.
pub const LINES: u8 = 0x13;
pub const BINNED: u8 = 0x14;
/// [`REFERS`] holds a reference to it.
pub const KEY: u8 = 0x15;
pub const REFERS: u8 = 0x16;

/// What no reply may hold: FULL's password and its protected note.
pub const OLD: &str = "demo-old-pass-9";
pub const HIDDEN_NOTE: &str = "demo protected note";

pub fn id(n: u8) -> Uuid {
    Uuid([n; 16])
}

/// The id as the operations take and give it.
pub fn text(n: u8) -> String {
    hex(&[n; 16])
}

pub fn at(seconds: u64) -> Time {
    Time::from_unix(i64::try_from(seconds).unwrap()).unwrap()
}

pub fn field(value: &str, protected: bool) -> Field {
    Field {
        value: SecretString::from(value),
        protected,
    }
}

pub fn entry(n: u8, fields: &[(&str, &str, bool)]) -> Entry {
    let mut e = Entry::new(id(n), at(NOW - DAY));
    for (name, value, protected) in fields {
        e.set_field((*name).to_owned(), field(value, *protected));
    }
    e
}

pub fn group(n: u8, name: &str, entries: Vec<Entry>) -> Group {
    let mut g = Group::new(id(n), name.to_owned(), at(NOW - DAY));
    g.entries = entries;
    g
}

/// Demo vault D of WEB-04.
pub fn demo() -> Vault {
    let plain = |n: u8, title: &str| {
        let pass = format!("demo-{title}-pass");
        let fields = [("Title", title, false), ("Password", &pass, true)];
        entry(n, &fields)
    };
    let mut full = entry(
        FULL,
        &[
            ("Title", "Full", false),
            ("UserName", "demo-user", false),
            ("Password", OLD, true),
            ("URL", "https://full.example", false),
            ("Notes", HIDDEN_NOTE, true),
            ("Account", "demo account 42", false),
            ("_EXEC_CMD", "1", false),
            ("otp", "otpauth://totp/Demo?secret=GEZDGNBVGY3TQOJQ", true),
            ("KPEX_PASSKEY_PRIVATE_KEY_PEM", "demo passkey", true),
        ],
    );
    full.set_tags(vec!["one".into(), "two".into()]);
    full.icon = Icon::Standard(12);
    full.foreground_color = "#102030".into();
    full.attachments.push(Attachment {
        name: "demo.txt".into(),
        data: Arc::new(SecretBytes::new(b"demo file".to_vec())),
    });
    let mut older = full.duplicate(false);
    older.set_field("Password".into(), field("demo-older-pass-8", true));
    older.times.last_modification = at(NOW - 2 * DAY);
    full.history.push(older);
    let mut lines = plain(LINES, "line");
    lines.set_field("Title".into(), field("one\r\ntwo", false));
    lines.set_field("Notes".into(), field("first\r\nsecond", false));
    let mut refers = plain(REFERS, "refers");
    let reference = format!("{{REF:P@I:{}}}", text(KEY).to_uppercase());
    refers.set_field("Password".into(), field(&reference, true));

    let top = vec![
        plain(A, "a"),
        plain(B, "b"),
        lines,
        plain(KEY, "key"),
        refers,
    ];
    let mut root = group(ROOT, "Demo", top);
    let mut work = group(WORK, "Work", vec![full]);
    work.icon = Icon::Standard(1);
    let mut bin = group(BIN, "Old Things", vec![plain(BINNED, "binned")]);
    bin.groups.push(group(IN_BIN, "In the bin", Vec::new()));
    let namesake = group(NAMESAKE, "Recycle Bin", Vec::new());
    root.groups = vec![work, bin, namesake];
    let mut v = Vault::new(root, at(NOW - DAY));
    v.meta.recycle_bin = Some(id(BIN));
    v.meta.default_user_name = "demo-default".into();
    v.encryption.kdf = Kdf::AesKdf { rounds: 1 };
    v
}

/// The live entry `n` and its group.
pub fn found(v: &Vault, n: u8) -> Option<(&Entry, Uuid)> {
    let groups = v.root.subtree().into_iter();
    groups.fold(None, |out, g| {
        out.or_else(|| Some((g.entries.iter().find(|e| e.uuid == id(n))?, g.uuid)))
    })
}

pub fn held(v: &Vault, n: u8) -> &Entry {
    found(v, n).unwrap().0
}

/// What the field `name` of entry `n` holds.
pub fn value<'v>(v: &'v Vault, n: u8, name: &str) -> &'v str {
    held(v, n).value(name)
}

/// How many key derivations this thread has run since the last call.
pub fn derived() -> usize {
    payload::probe::take().kdf
}

/// The vault's credentials on a device.
pub struct Keys {
    password: SecretString,
    part: KeyFileKey,
}

impl Keys {
    pub fn new(password: &str) -> Self {
        Self {
            password: SecretString::from(password),
            part: read_key_file(std::io::Cursor::new(PART), &limits()).unwrap(),
        }
    }

    fn credentials(&self) -> Credentials<'_> {
        Credentials {
            password: Some(&self.password),
            key_file: Some(&self.part),
            hardware_key: None,
        }
    }

    /// The file of `v`, which has its version then.
    pub fn save(&self, v: &mut Vault) -> Vec<u8> {
        let mut host = web_host(1 << 30);
        let clock = || Duration::from_secs(NOW);
        let keys = self.credentials();
        match larsal_format::save(v, &keys, None, &mut host, &limits(), None, clock) {
            Ok(Saved::File(file)) => {
                v.read_version = Some(file.version);
                file.bytes
            }
            Ok(Saved::Ask(_)) => panic!("a demo vault asks nothing"),
            Err(e) => panic!("the demo vault does not save: {e:?}"),
        }
    }

    /// The vault of `file`; `None` under other credentials.
    pub fn open(&self, file: &[u8]) -> Option<Vault> {
        let mut host = web_host(1 << 30);
        let clock = || Duration::from_secs(NOW);
        let keys = self.credentials();
        match larsal_format::open(file, &keys, &mut host, &limits(), None, clock) {
            Ok(Opened::Vault(opened)) => Some(opened.vault),
            Err(larsal_format::Error::WrongKey) => None,
            Ok(Opened::Ask(_)) => panic!("a demo vault asks nothing"),
            Err(e) => panic!("the demo file does not open: {e:?}"),
        }
    }
}

/// SYN-03.7's values of `v`.
fn measured(v: &Vault) -> Measures {
    Measures {
        newest: guard::newest(v, v.read_version),
        version: v.read_version.unwrap(),
        kdf: v.encryption.kdf,
    }
}

/// The vault open on the Mac, with the bytes of its last save there.
pub struct OpenHere {
    pub keys: Keys,
    held: Mutex<(Vault, Vec<u8>)>,
    /// The Mac's clock, in seconds.
    now: Cell<u64>,
}

impl Local for OpenHere {
    fn read(&self) -> Option<Result<(Vec<u8>, Measures), Unproven>> {
        let held = self.held.lock().unwrap();
        Some(Ok((held.1.clone(), measured(&held.0))))
    }

    fn merge(&self, server: &[u8], _version: u64) -> Merge {
        let Some(mut copy) = self.keys.open(server) else {
            return Merge::WrongKey;
        };
        let mut held = self.held.lock().unwrap();
        if copy.root.uuid != held.0.root.uuid {
            return Merge::OtherVault;
        }
        let of_copy = measured(&copy);
        let options = Options::new(Kind::ServerSync);
        let merged = merge::merge(&mut copy, &held.0, &options, at(self.now.get())).unwrap();
        let saved = self.keys.save(&mut copy);
        let result = measured(&copy);
        *held = (copy, saved.clone());
        Merge::Done {
            copy: of_copy,
            result,
            changed: !merged.changes.is_empty(),
            saved,
        }
    }
}

/// The Mac: E's client, its link to the vault, and the vault open.
pub struct Desk {
    pub e: Mac,
    pub link: Link,
    pub open: OpenHere,
}

impl Desk {
    /// A change at `now` of this Mac's clock, saved on this Mac.
    pub fn change(&self, now: u64, f: impl FnOnce(&mut Vault, Time)) {
        self.open.now.set(now);
        let mut held = self.open.held.lock().unwrap();
        f(&mut held.0, at(now));
        held.1 = self.open.keys.save(&mut held.0);
    }

    pub fn sets(&self, now: u64, n: u8, name: &str, value: &str) {
        self.change(now, |v, now| {
            let to = field(value, name == "Password");
            let set = |e: &mut Entry| {
                e.set_field(name.to_owned(), to);
            };
            assert!(edit::edit_entry(v, id(n), now, set).unwrap());
        });
    }

    pub fn deletes(&self, now: u64, n: u8) {
        self.change(now, |v, now| {
            let skip = |_, _| References::Skip;
            let done = recycle::delete_entries(v, &[id(n)], now, skip).unwrap();
            assert_eq!(done.skipped, 0);
        });
    }

    /// Gone for good, also from outside the bin: first there, then out of it.
    pub fn erases(&self, now: u64, n: u8) {
        self.deletes(now, n);
        self.deletes(now, n);
    }

    pub fn moves(&self, now: u64, n: u8, to: u8) {
        self.change(now, |v, now| {
            assert_eq!(edit::move_entries(v, &[id(n)], id(to), now), Ok(1));
        });
    }

    /// One run of the Mac's sync, which ends well: what it shows.
    pub fn syncs(&mut self) -> Vec<Message> {
        let clock = TestClock::default();
        let r = run(&mut self.e.c, &mut self.link, &self.open, &clock);
        assert!(
            matches!(r.status, Some(crate::sync::Status::Synced(_))),
            "{r:?}"
        );
        r.messages
    }

    /// A copy of the vault as it is open on this Mac.
    pub fn vault(&self) -> Vault {
        self.open.held.lock().unwrap().0.duplicate()
    }
}

/// A vault on the server with one Mac and one browser of its account.
pub struct Site {
    pub w: World,
    _web: Scratch,
    pub p: Passkey,
    pub mac: Desk,
    pub vault: VaultId,
}

impl Site {
    pub fn new(mut vault: Vault) -> Self {
        let (w, web) = web_world(Scripted::proxy);
        let mut e = w.e();
        let p = lets_in(&w, &mut e, None).0.unwrap();
        let keys = Keys::new(MASTER);
        let file = keys.save(&mut vault);
        let of = VaultId::from_bytes([0x58; 16]);
        assert_eq!(first_upload(&mut e.c, &of, &file), Ok(1));
        let part = SecretBytes::new(PART.to_vec());
        e.c.put_keypart(&of, &part).unwrap();
        let link = Link {
            root: vault.root.uuid,
            highest: 1,
            server_sha: hash(&file),
            local_sha: hash(&file),
            seen: measured(&vault),
            ..link(&e.c, of)
        };
        let open = OpenHere {
            keys,
            held: Mutex::new((vault, file)),
            now: Cell::new(NOW),
        };
        Self {
            w,
            _web: web,
            p,
            mac: Desk { e, link, open },
            vault: of,
        }
    }

    /// The server's copy: its version, its file, and the vault the Mac reads
    /// in it.
    pub fn stored(&mut self) -> (u64, Vec<u8>, Vault) {
        let r = self.mac.e.c.get(&self.vault, 0).unwrap();
        assert_eq!(r.status, 200);
        let vault = self.mac.open.keys.open(&r.body).unwrap();
        (r.version.unwrap(), r.body, vault)
    }

    /// `file` as `version` of this vault, as a reply gives it, signed by the
    /// account, or by `key`.
    pub fn signed(&self, version: u64, file: &[u8], key: Option<&AccountKeys>) -> Served {
        let (account, keys) = self.mac.e.c.usable().unwrap();
        let message = upload_message(&self.vault, version, &hash(file)).unwrap();
        let key = key.unwrap_or(keys).identity_private_key();
        let signature = pq::composite_sign(key, &message).unwrap();
        [
            file.to_vec(),
            routes::etag(version).into_bytes(),
            base64::encode(Form::Url, &signature).into_bytes(),
            account.to_string().into_bytes(),
        ]
    }

    /// The server takes `file` as its next version, whatever it holds: a
    /// server that went back and counts on.
    pub fn takes(&mut self, file: &[u8]) {
        let (version, ..) = self.stored();
        let r = self.mac.e.c.put(&self.vault, file, Some(version)).unwrap();
        assert_eq!(r.status, 200);
    }
}

/// A server's copy as `vault_update` takes it: the file, its `ETag`,
/// `Upload-Signature` and `Upload-Signer`.
pub type Served = [Vec<u8>; 4];

/// What happens to one `PUT` on its way, in place of the server's own answer.
pub enum Way {
    /// The server stores it; no answer reaches the page (T09's proxies A, B).
    Lost,
    /// It waits on its way; no answer reaches the page (T09's proxy C).
    Held,
    /// The `PUT`s that wait go on first, then this one.
    Last,
    /// The server stores it, and the page reads this answer: its status, its
    /// `ETag` and its body.
    Says(u16, &'static str, &'static [u8]),
    /// It reaches no server, and the page reads this status.
    Refused(u16),
}

/// What one read gives in place of the server's answer.
pub enum Read {
    NoAnswer,
    Gives(Served),
}

/// How one `PUT` ended for the page (WEB-04.4 to WEB-04.6).
#[derive(Debug, PartialEq, Eq)]
pub enum Put {
    Stored,
    Conflict,
    Unclear,
}

/// A page of the browser with the vault open.
pub struct Web {
    http: Server<DeviceKey>,
    auth: String,
    pub s: Session,
    vault: VaultId,
    /// The version the page holds, as `If-None-Match` and `If-Match` name it.
    pub etag: String,
    /// The SHA-256 of its file, as the replies of `vault_open` and
    /// `vault_update` name it, for E19-S2's `Version-Hash`; after a save, of
    /// the file the page sent.
    pub hash: String,
    /// An earlier try has an open end: the next save reads first (WEB-04.6).
    pub open_end: bool,
    /// What the last read said of the server's copy (WEB-04.5 step 4).
    pub lost: bool,
    pub ways: VecDeque<Way>,
    pub reads: VecDeque<Read>,
    /// The `PUT`s that wait: the file, its signature, its `If-Match`.
    waiting: Vec<[Vec<u8>; 3]>,
    /// How many `PUT`s and reads the page has sent.
    pub puts: usize,
    pub gets: usize,
    /// The browser's clock, in seconds.
    pub now: u64,
    /// The id that the last `change_make` named.
    pub entry: String,
    /// Every reply a script of the page could read.
    pub replies: Vec<Vec<u8>>,
}

impl Web {
    /// A new visit of `site`'s browser: signed in, and the vault open.
    pub fn opens(site: &Site) -> Self {
        let http = site.w.client();
        let auth = signed_in(&http, &site.p);
        let mut web = Self {
            http,
            auth,
            s: Session::default(),
            vault: site.vault,
            etag: String::new(),
            hash: String::new(),
            open_end: false,
            lost: false,
            ways: VecDeque::new(),
            reads: VecDeque::new(),
            waiting: Vec::new(),
            puts: 0,
            gets: 0,
            now: NOW,
            entry: String::new(),
            replies: Vec::new(),
        };
        let (account, keys) = site.mac.e.c.usable().unwrap();
        let copy = |secret: &SecretBytes| SecretBytes::new(secret.expose().to_vec());
        web.s.account = Some(Account {
            id: *account,
            identity_public: keys.identity_public_key().to_vec(),
            kem_seed: copy(keys.kem_seed()),
            identity: copy(keys.identity_private_key()),
        });
        let now = web.server();
        assert_eq!(web.unlocks(&now, MASTER), Ok(()));
        web
    }

    fn call(&self, method: Method<'_>, tail: &str, more: &[(&str, &str)]) -> Answer {
        let path = format!("{}/{}{tail}", routes::VAULTS, self.vault);
        let mut headers = vec![("authorization", self.auth.as_str())];
        headers.extend_from_slice(more);
        let a = self.http.send_alone(method, &path, &headers, 1 << 26);
        a.unwrap()
    }

    /// The server's copy, whatever the page holds.
    pub fn server(&self) -> Served {
        copy_of(self.call(Method::Get, "", &[]))
    }

    /// `vault_open` of `copy` (WEB-01.9).
    pub fn unlocks(&mut self, copy: &Served, password: &str) -> Result<(), Status> {
        let [file, etag, line, signer] = copy;
        let wrap = self.call(Method::Get, "/keypart", &[]).body;
        let id = self.vault.to_string();
        let parts = [id.as_bytes(), etag, file, line, signer, &wrap];
        let parts = [&parts[..], &[password.as_bytes()]].concat();
        let opened = vault_open(&mut self.s, &field_list(&parts).unwrap())?.unwrap();
        let opened = json::from_slice(opened.expose()).unwrap();
        self.hash = opened["hash"].as_str().unwrap().to_owned();
        assert_eq!(
            self.hash,
            hex(&crate::sync::hash(file)),
            "the bytes it opened"
        );
        self.etag = String::from_utf8(etag.clone()).unwrap();
        (self.open_end, self.lost) = (false, false);
        Ok(())
    }

    fn clock(&self) -> Duration {
        Duration::from_secs(self.now)
    }

    /// The reply of one operation, which a script could read.
    fn reply(&mut self, reply: OpReply) -> Result<Vec<u8>, String> {
        let reply = reply.map_err(|status| format!("{status:?}"))?;
        let reply = reply.map_or_else(Vec::new, |r| r.expose().to_vec());
        self.replies.push(reply.clone());
        Ok(reply)
    }

    fn json(&mut self, reply: OpReply) -> Result<Value, String> {
        Ok(json::from_slice(&self.reply(reply)?).unwrap())
    }

    /// WEB-04.3's read, and the newer copy taken in (WEB-04.5). The page goes on
    /// after `Ok`; the error says why it does not.
    pub fn read(&mut self) -> Result<(), String> {
        self.gets += 1;
        let copy = match self.reads.pop_front() {
            Some(Read::NoAnswer) => return Err("no answer".into()),
            Some(Read::Gives(copy)) => copy,
            None => {
                let a = self.call(Method::Get, "", &[("if-none-match", &self.etag)]);
                match a.status {
                    304 => return Ok(()),
                    200 => copy_of(a),
                    status => return Err(status.to_string()),
                }
            }
        };
        let input = field_list(&copy.each_ref().map(|part| &part[..])).unwrap();
        let now = self.clock();
        let given = vault_update(&mut self.s, &input, now);
        let given = self.json(given)?;
        self.lost = given["lost"].as_bool().unwrap();
        self.hash = given["hash"].as_str().unwrap().to_owned();
        // A newer copy is taken in, and the same one is the copy held already.
        assert_eq!(
            self.hash,
            hex(&crate::sync::hash(&copy[0])),
            "the bytes held"
        );
        let etag = String::from_utf8(copy[1].clone()).unwrap();
        if etag != self.etag {
            (self.etag, self.open_end) = (etag, false);
        }
        Ok(())
    }

    /// Edit: the read, then the editor's text.
    pub fn edits(&mut self, n: u8) -> Result<Value, String> {
        self.read()?;
        let draft = entry_draft(&mut self.s, &input(&[&text(n)]));
        self.json(draft)
    }

    /// New Entry: the editor's user name.
    pub fn news(&mut self) -> String {
        let draft = new_draft(&mut self.s, &[]);
        let draft = self.json(draft).unwrap();
        draft["username"].as_str().unwrap().to_owned()
    }

    /// Delete: the read, then what `delete_ask` says.
    pub fn asks(&mut self, n: u8) -> Result<String, String> {
        self.read()?;
        self.asks_again(n)
    }

    /// `delete_ask` with no read, as after `ask`.
    pub fn asks_again(&mut self, n: u8) -> Result<String, String> {
        let said = delete_ask(&mut self.s, &input(&[&text(n)]));
        Ok(self.json(said)?.to_string())
    }

    /// `change_make`: its `result`, and the message the save would end with.
    pub fn make(&mut self, change: &[&str]) -> Result<(String, String), String> {
        let now = self.clock();
        let made = change_make(&mut self.s, &input(change), now);
        let made = self.json(made)?;
        let said = |name: &str| made.get(name).and_then(Value::as_str).unwrap_or_default();
        let (result, message) = (said("result").to_owned(), said("message").to_owned());
        self.entry = said("entry").to_owned();
        Ok((result, message))
    }

    /// `change_seal`, its `PUT`, and `change_done` after its 200.
    pub fn put(&mut self) -> Result<Put, String> {
        let sealed = change_seal(&mut self.s, &[]);
        let sealed = self.reply(sealed)?;
        let [file, line, tag, hash] = fields::<4>(&sealed).unwrap().map(<[u8]>::to_vec);
        assert_eq!(tag, self.etag.as_bytes(), "the version it replaces");
        assert_eq!(
            hash,
            self.hash.as_bytes(),
            "the bytes of the version it replaces"
        );
        let sent = [file, line, tag];
        self.puts += 1;
        let way = self.ways.pop_front();
        let (status, etag, body) = match way {
            Some(Way::Held) => {
                self.waiting.push(sent);
                self.open_end = true;
                return Ok(Put::Unclear);
            }
            Some(Way::Refused(status)) => (status, String::new(), Vec::new()),
            Some(Way::Last) => {
                self.releases();
                self.sends(&sent)
            }
            None => self.sends(&sent),
            Some(Way::Lost) => {
                assert_eq!(self.sends(&sent).0, 200);
                self.open_end = true;
                return Ok(Put::Unclear);
            }
            Some(Way::Says(status, etag, body)) => {
                assert_eq!(self.sends(&sent).0, 200);
                (status, etag.to_owned(), body.to_vec())
            }
        };
        let version = routes::etag_version(&self.etag).unwrap() + 1;
        let names = |v: &VaultVersion| v.version == version;
        match status {
            200 if etag == routes::etag(version)
                && VaultVersion::read(&body).as_ref().is_ok_and(names) =>
            {
                let done = change_done(&mut self.s, &input(&[&etag]));
                self.reply(done)?;
                (self.etag, self.open_end, self.lost) = (etag, false, false);
                self.hash = hex(&crate::sync::hash(&sent[0]));
                Ok(Put::Stored)
            }
            412 => Ok(Put::Conflict),
            200 | 500.. => {
                self.open_end = true;
                Ok(Put::Unclear)
            }
            status => Err(status.to_string()),
        }
    }

    fn sends(&self, [file, line, etag]: &[Vec<u8>; 3]) -> (u16, String, Vec<u8>) {
        let of = |bytes| std::str::from_utf8(bytes).unwrap();
        let headers = [("if-match", of(etag)), ("upload-signature", of(line))];
        let a = self.call(Method::Put(file), "", &headers);
        let etag = a.header("etag").unwrap_or_default().to_owned();
        (a.status, etag, a.body)
    }

    /// The `PUT`s that wait go on to the server: its answers, which no page
    /// reads.
    pub fn releases(&mut self) -> Vec<u16> {
        let waiting = std::mem::take(&mut self.waiting);
        waiting.iter().map(|sent| self.sends(sent).0).collect()
    }

    /// A save (WEB-04.4 to WEB-04.6): `change` made and sent, after a 412 or
    /// an answer that is not clear read and made again, three `PUT`s at most.
    /// The message it ends with, or why it did not end as saved.
    pub fn save(&mut self, change: &[&str]) -> Result<String, String> {
        if self.open_end {
            self.read()?;
        }
        let mut last = Put::Stored;
        for n in 1..=3 {
            if n > 1 {
                self.read()?;
            }
            let (result, message) = self.make(change)?;
            match &result[..] {
                "same" => return Ok(message),
                "made" => {}
                _ => return Err(result),
            }
            last = self.put()?;
            if last == Put::Stored {
                return Ok(message);
            }
        }
        Err(format!("{last:?}"))
    }

    pub fn edit(&mut self, n: u8, typed: &[&str]) -> Result<String, String> {
        let of = text(n);
        self.save(&[&["edit", &of][..], typed].concat())
    }

    /// A new entry with this title and nothing else typed but `typed`, into
    /// `group`: its page sends all six.
    pub fn add(&mut self, group: u8, title: &str, typed: &[&str]) -> Result<String, String> {
        let mut pairs = vec!["new", "", "Title", title];
        let group = text(group);
        pairs[1] = &group;
        pairs.extend_from_slice(typed);
        for name in ["UserName", "Password", "URL", "Notes", "Tags"] {
            if !typed.iter().step_by(2).any(|n| *n == name) {
                pairs.extend([
                    name,
                    if name == "UserName" {
                        "demo-default"
                    } else {
                        ""
                    },
                ]);
            }
        }
        self.save(&pairs)
    }

    pub fn delete(&mut self, n: u8) -> Result<String, String> {
        self.save(&["delete", &text(n)])
    }

    /// The open vault in the page.
    pub fn vault(&self) -> &Vault {
        &self.s.vault.as_ref().unwrap().opened.vault
    }
}

fn copy_of(a: Answer) -> Served {
    assert_eq!(a.status, 200);
    let header = |name| a.header(name).unwrap().as_bytes().to_vec();
    let [etag, line, signer] = ["etag", "upload-signature", "upload-signer"].map(header);
    [a.body, etag, line, signer]
}

fn input(parts: &[&str]) -> Vec<u8> {
    let parts: Vec<&[u8]> = parts.iter().map(|p| p.as_bytes()).collect();
    field_list(&parts).unwrap()
}

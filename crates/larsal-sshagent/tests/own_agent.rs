//! E9-S2 and E24-S3a: keys from entries, the lock, and Larsal's own agent,
//! the only place Larsal serves its keys from (LD-385), against `ssh-add`,
//! `ssh-keygen -Y`, `ssh -G` and `ssh` to a loopback `sshd` pointed at
//! Larsal's socket, `openssl`, a decoy agent, and demo keys made by
//! `ssh-keygen` or New SSH Key. Never the user's own agent (see `common`).
//! Test names carry the case IDs of spec INT-06 (T-numbers, E24-S numbers),
//! of plan AT-KEY-12, or the rule.

mod common;

use common::*;
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_crypto::ssh::{NewKeyKind, new_key};
use larsal_model::{Attachment, Entry, Field, Group, Time, Uuid, Vault};
use larsal_sshagent::messages::Names;
use larsal_sshagent::{
    AgentKey, Asker, Decision, EntryKey, Error, Keyring, Kind, Options, OwnAgent, QUESTION_TIME,
    Question, SETTINGS_NAME, Session, Settings, Source, SshKey, has_ssh_key, key_path,
    new_key_files, unlock_plan,
};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- helpers

/// A scripted question. A key that asks first takes the next scripted
/// answer: `Some(true)` Allow Once, `Some(false)` Deny, `None` never answers
/// and, once cancelled, says Allow Once (a late answer Larsal must ignore).
/// E24-S3b: an ordinary key's first use asks too; those questions are kept
/// apart in `ordinary` and answered at once with `ordinary_answer` (Allow
/// Once unless a test sets it), so the scripted answers stay the ask-first
/// key's.
struct Script {
    answers: Mutex<VecDeque<Option<bool>>>,
    asked: Mutex<Vec<(Question, Instant)>>,
    ordinary: Mutex<Vec<Question>>,
    ordinary_answer: Mutex<Decision>,
    cancelled: Mutex<Vec<(u64, Instant)>>,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            answers: Mutex::default(),
            asked: Mutex::default(),
            ordinary: Mutex::default(),
            ordinary_answer: Mutex::new(Decision::AllowOnce),
            cancelled: Mutex::default(),
        }
    }
}

impl Script {
    fn answer(&self, a: Option<bool>) {
        self.answers.lock().unwrap().push_back(a);
    }
    fn asked(&self) -> Vec<Question> {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .map(|(q, _)| q.clone())
            .collect()
    }
    fn ordinary(&self) -> Vec<Question> {
        self.ordinary.lock().unwrap().clone()
    }
    fn wait_asked(&self, n: usize) {
        let t0 = Instant::now();
        while self.asked.lock().unwrap().len() < n {
            assert!(t0.elapsed() < Duration::from_secs(10), "no question");
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Asker for Script {
    fn ask(&self, q: &Question) -> Decision {
        if !q.asks_first {
            self.ordinary.lock().unwrap().push(q.clone());
            return *self.ordinary_answer.lock().unwrap();
        }
        self.asked.lock().unwrap().push((q.clone(), Instant::now()));
        let next = self
            .answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Some(false));
        match next {
            Some(true) => Decision::AllowOnce,
            Some(false) => Decision::Deny,
            None => {
                let t0 = Instant::now();
                while !self
                    .cancelled
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(i, _)| *i == q.id)
                    && t0.elapsed() < Duration::from_secs(30)
                {
                    thread::sleep(Duration::from_millis(5));
                }
                Decision::AllowOnce
            }
        }
    }
    fn cancel(&self, id: u64) {
        self.cancelled.lock().unwrap().push((id, Instant::now()));
    }
}

/// Larsal's own agent in its own /tmp folder, with a scripted question.
struct Larsal {
    dir: Dir,
    agent: Option<OwnAgent>,
    keyring: Arc<Keyring>,
    asker: Arc<Script>,
    sock: PathBuf,
}

/// Larsal's agent for a test; each request's deadline is `question_time`.
/// Only tests of a deadline pass a short one. The others pass the
/// product's [`QUESTION_TIME`]: the agent reads the program on the
/// connection again for each request, after the answer and before release
/// (INT-06.E24.09), and with the whole program running at once on a busy
/// Mac one such read took about a second, enough to lose a race against a
/// five-second deadline (E24-S3b round 2, ruling (H)).
fn app(question_time: Duration) -> Larsal {
    let dir = Dir::new("o");
    let keyring = Arc::new(Keyring::new());
    let asker = Arc::new(Script::default());
    let options = Options {
        socket: dir.join("Larsal/agent.sock"),
        question_time,
        relay: None,
    };
    let sock = options.socket.clone();
    let agent = OwnAgent::start(options, Arc::clone(&keyring), asker.clone()).unwrap();
    Larsal {
        dir,
        agent: Some(agent),
        keyring,
        asker,
        sock,
    }
}

impl Larsal {
    /// A tool from /usr/bin talking to Larsal's socket.
    fn tool(&self, name: &str) -> std::process::Command {
        let mut cmd = tool(name, &self.dir.0);
        cmd.env("SSH_AUTH_SOCK", &self.sock);
        cmd
    }

    /// `ssh-add -l` through Larsal's socket: the comments in order.
    fn listed(&self) -> Vec<String> {
        let out = self.tool("ssh-add").arg("-l").output().unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .filter(|l| {
                l.split(' ')
                    .nth(1)
                    .is_some_and(|f| f.starts_with("SHA256:"))
            })
            .filter_map(|l| l.split(' ').nth(2).map(str::to_owned))
            .collect()
    }

    fn client(&self) -> Client {
        Client::at(&self.sock)
    }
}

/// One raw connection.
struct Client(UnixStream);

impl Client {
    fn at(path: &Path) -> Self {
        let s = UnixStream::connect(path).unwrap();
        s.set_read_timeout(Some(REPLY_WAIT)).unwrap();
        Self(s)
    }
    /// Sends one message body, returns the reply body.
    fn call(&mut self, body: &[u8]) -> Vec<u8> {
        self.0
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        self.0.write_all(body).unwrap();
        read_msg(&mut self.0)
    }
    /// True when Larsal closed the connection (EOF or reset) and sent
    /// nothing; a read that only ran out of time is not a close.
    fn closed(&mut self) -> bool {
        let mut b = [0u8; 1];
        loop {
            match self.0.read(&mut b) {
                Ok(n) => return n == 0,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
            }
        }
    }
}

/// A whole message of `len` zero bytes (type 0, which no agent knows),
/// length first.
fn zeros(len: u32) -> Vec<u8> {
    let mut message = len.to_be_bytes().to_vec();
    message.resize(4 + len as usize, 0);
    message
}

fn sign_request(blob: &[u8], data: &[u8]) -> Vec<u8> {
    [&[13u8][..], &s(blob), &s(data), &0u32.to_be_bytes()].concat()
}

fn session(id: u64, name: &str) -> Session {
    Session {
        id,
        name: name.into(),
    }
}

fn blob(file: &str) -> Vec<u8> {
    keys().key(file).public_blob().to_vec()
}

fn att(name: &str, bytes: Vec<u8>) -> Attachment {
    Attachment {
        name: name.into(),
        data: Arc::new(SecretBytes::new(bytes)),
    }
}

fn settings_att(s: &Settings) -> Attachment {
    att(
        std::str::from_utf8(&SETTINGS_NAME).unwrap(),
        s.write().unwrap(),
    )
}

/// Settings: allow, add on unlock, key in attachment `name`.
fn s_att(name: &str) -> Settings {
    Settings {
        allow: true,
        add_at_open: true,
        source: Source::Attachment,
        attachment_name: name.into(),
        ..Settings::default()
    }
}

fn entry(n: u8, title: &str, user: &str, password: &str, atts: Vec<Attachment>) -> Entry {
    let mut e = Entry::new(Uuid([n; 16]), Time(0));
    for (k, v) in [("Title", title), ("UserName", user), ("Password", password)] {
        e.set_field(
            k.into(),
            Field {
                value: SecretString::new(v.into()),
                protected: k == "Password",
            },
        );
    }
    e.attachments = atts;
    e
}

/// A vault: `entries` in the root, `binned` in the recycle bin.
fn vault(entries: Vec<Entry>, binned: Vec<Entry>) -> Vault {
    let mut root = Group::new(Uuid([100; 16]), "Root".into(), Time(0));
    root.entries = entries;
    let mut bin = Group::new(Uuid([101; 16]), "Bin".into(), Time(0));
    bin.entries = binned;
    root.groups.push(bin);
    let mut v = Vault::new(root, Time(0));
    v.meta.recycle_bin = Some(Uuid([101; 16]));
    v
}

fn e_of(v: &Vault, n: u8) -> &Entry {
    v.root
        .all_entries()
        .find(|e| e.uuid == Uuid([n; 16]))
        .unwrap()
}

/// Reads, unlocks and loads entry `n` of `v` by hand (INT-06.27).
fn load(k: &Keyring, sess: &Session, v: &Vault, n: u8) -> Result<(), Error> {
    let e = e_of(v, n);
    let settings = Settings::of(e).unwrap().unwrap();
    let key = EntryKey::read(v, e, settings, Path::new("/tmp"))?;
    let unlocked = key.unlock(v, e, Path::new("/tmp"))?;
    k.load(sess, &key, unlocked)
}

fn plain_k1() -> Vec<u8> {
    K1.as_bytes().to_vec()
}

/// E1 "Server root · web-01": K1e as `id_ed25519`, password `PASS`.
fn e1(settings: Settings) -> Entry {
    entry(
        1,
        "Server root · web-01",
        "root",
        PASS,
        vec![
            att("id_ed25519", keys().bytes("k1e")),
            settings_att(&settings),
        ],
    )
}

fn no_env(_: &str) -> Option<OsString> {
    None
}

// ------------------------------------------------- keys from entries

#[test]
fn t09_entries_with_an_ssh_key() {
    let e1 = e1(s_att("id_ed25519"));
    let e5 = entry(
        5,
        "Binned",
        "",
        "",
        vec![att("k", keys().bytes("k2")), settings_att(&s_att("k"))],
    );
    let e6 = entry(
        6,
        "No settings",
        "",
        "",
        vec![att("id_ecdsa", keys().bytes("k2"))],
    );
    let off = entry(
        7,
        "Switch off",
        "",
        "",
        vec![settings_att(&Settings {
            allow: false,
            ..s_att("k")
        })],
    );
    let bad = entry(
        8,
        "T04",
        "",
        "",
        vec![att(
            std::str::from_utf8(&SETTINGS_NAME).unwrap(),
            b"<Settings/>".to_vec(),
        )],
    );
    let v = vault(vec![e1, e6, off, bad], vec![e5]);
    assert!(has_ssh_key(&v, e_of(&v, 1)).is_some());
    for n in [5, 6, 7, 8] {
        assert!(has_ssh_key(&v, e_of(&v, n)).is_none(), "E{n}");
    }
    assert_eq!(Settings::of(e_of(&v, 8)), Err(Error::SettingsUnreadable));
    assert_eq!(Error::SettingsUnreadable.id(), "MI06-24");
    // T04: no add for the unreadable settings either.
    let titles: Vec<String> = unlock_plan(&v, Path::new("/tmp"))
        .into_iter()
        .map(|s| s.title)
        .collect();
    assert_eq!(titles, ["Server root · web-01"]);
}

#[test]
fn t11_t12_t13_file_path_expansion() {
    let home = Path::new("/tmp/h");
    let vdir = Path::new("/tmp/v");
    let env = |n: &str| match n {
        "HOME" => Some(OsString::from("/tmp/h")),
        "LOOP" => Some(OsString::from("$LOOP")),
        _ => None,
    };
    assert_eq!(
        key_path("~/keys/k2", home, vdir, &env),
        Path::new("/tmp/h/keys/k2")
    );
    assert_eq!(
        key_path("$HOME/keys/k2", home, vdir, &env),
        Path::new("/tmp/h/keys/k2")
    );
    assert_eq!(key_path("$NOPE/k2", home, vdir, &env), Path::new("/k2"));
    // T12: one pass; text from an expansion is not expanded again.
    let t0 = Instant::now();
    assert_eq!(
        key_path("$LOOP/k", home, vdir, &env),
        Path::new("/tmp/v/$LOOP/k")
    );
    assert!(t0.elapsed() < Duration::from_millis(50));
    // ${NAME}, %NAME%, a lone $ and a digit after $ stay as written.
    assert_eq!(
        key_path("/a/${HOME}/%HOME%/$/$1x/$HOME_2", home, vdir, &env),
        Path::new("/a/${HOME}/%HOME%/$/$1x/")
    );
    // T13: a relative name comes from the vault's folder.
    assert_eq!(
        key_path("k2rel", home, vdir, &env),
        Path::new("/tmp/v/k2rel")
    );

    // The same through EntryKey::read_with, with real files.
    let d = Dir::new("t11");
    fs::create_dir_all(d.join("keys")).unwrap();
    fs::copy(keys().path("k2"), d.join("keys/k2")).unwrap();
    fs::copy(keys().path("k2"), d.join("k2rel")).unwrap();
    let file = |name: &str| Settings {
        allow: true,
        file_name: name.into(),
        ..Settings::default()
    };
    let e = entry(3, "File key", "", "", vec![]);
    let v = vault(vec![], vec![]);
    for stored in ["~/keys/k2", "k2rel"] {
        let k = EntryKey::read_with(&v, &e, file(stored), &d.0, &d.0, &no_env).unwrap();
        assert_eq!(k.key().type_label(), "ECDSA");
        assert_eq!(k.key().fingerprint(), keys().key("k2").fingerprint());
    }
    let err = EntryKey::read_with(&v, &e, file("$NOPE/k2"), &d.0, &d.0, &no_env).unwrap_err();
    assert_eq!(err, Error::CannotOpen { path: "/k2".into() });
    assert_eq!(
        err.message(&Names::default()),
        "Larsal can't open the key file /k2."
    );
}

#[test]
fn t14_t15_attachment_and_file_errors() {
    let d = Dir::new("t14");
    let with = |a: Attachment| {
        entry(
            1,
            "Server root · web-01",
            "",
            "",
            vec![a, settings_att(&s_att("k"))],
        )
    };
    let v = vault(vec![], vec![]);
    let read = |e: &Entry, s: Settings| EntryKey::read_with(&v, e, s, &d.0, &d.0, &no_env);
    let big = with(att("k", vec![b'a'; 1_048_577]));
    assert_eq!(read(&big, s_att("k")).unwrap_err(), Error::TooLarge);
    let empty = with(att("k", vec![]));
    assert_eq!(read(&empty, s_att("k")).unwrap_err(), Error::Empty);
    let folder = Settings {
        allow: true,
        file_name: d.0.to_str().unwrap().into(),
        ..Settings::default()
    };
    assert_eq!(read(&empty, folder).unwrap_err().id(), "MI06-07");
    let mut big_file = Settings::default();
    fs::write(d.join("big"), vec![b'a'; 1_048_577]).unwrap();
    big_file.file_name = "big".into();
    assert_eq!(read(&empty, big_file).unwrap_err(), Error::TooLarge);
    // T15: no attachment of that name; the settings attachment is never a key.
    let e = with(att("id_ed25519", keys().bytes("k1e")));
    let err = read(&e, s_att("id_missing")).unwrap_err();
    assert_eq!(err, Error::NoAttachment);
    let names = Names {
        title: "Server root · web-01",
        name: "id_missing",
        ..Names::default()
    };
    assert_eq!(
        err.message(&names),
        "“Server root · web-01” has no attachment named id_missing."
    );
    let own = std::str::from_utf8(&SETTINGS_NAME).unwrap();
    assert_eq!(read(&e, s_att(own)).unwrap_err(), Error::NoAttachment);
}

#[test]
fn t19_t39_unlock_adds_in_tree_order() {
    let app = app(QUESTION_TIME);
    let k = &app.keyring;
    // K1 with its comment removed, as `ssh-keygen -c -C ""` leaves it.
    let d = Dir::new("t39");
    fs::write(d.join("k1"), K1).unwrap();
    fs::set_permissions(d.join("k1"), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(run(
        tool("ssh-keygen", &d.0).args(["-q", "-c", "-C", "", "-f", "k1"])
    ));
    let e2 = entry(
        2,
        "Plain key",
        "alex",
        "",
        vec![
            att("id_plain", fs::read(d.join("k1")).unwrap()),
            settings_att(&s_att("id_plain")),
        ],
    );
    let e3 = entry(
        3,
        "File key",
        "",
        "",
        vec![settings_att(&Settings {
            allow: true,
            file_name: keys().path("k2").to_str().unwrap().into(),
            ..Settings::default()
        })],
    );
    let e4 = entry(
        4,
        "Old key",
        "",
        PASS,
        vec![
            att("id_rsa", keys().bytes("kp")),
            settings_att(&s_att("id_rsa")),
        ],
    );
    let e5 = entry(
        5,
        "Binned",
        "",
        "",
        vec![att("k", keys().bytes("k2")), settings_att(&s_att("k"))],
    );
    let v = vault(
        vec![
            e1(Settings {
                remove_at_close: true,
                ..s_att("id_ed25519")
            }),
            e2,
            e3,
            e4,
        ],
        vec![e5],
    );
    let refused = k.add_on_unlock(
        &session(1, "V"),
        &v,
        Path::new("/tmp"),
        &AtomicBool::new(false),
    );
    let titles: Vec<&str> = refused.iter().map(|r| r.title.as_str()).collect();
    assert_eq!(titles, ["Old key"]);
    assert_eq!(refused[0].error, Error::OldFormat);
    assert_eq!(
        app.listed(),
        ["alex@id_plain"],
        "one key: E1 and E2 hold the same K1; T19, the later add wins"
    );
    assert!(k.is_loaded(&blob("k1")));
}

#[test]
fn t23_password_reference_unlocks_the_key() {
    let k = Keyring::new();
    let mut e = e1(s_att("id_ed25519"));
    e.set_field(
        "Password".into(),
        Field {
            value: SecretString::new("{REF:P@T:Shared}".into()),
            protected: true,
        },
    );
    let shared = entry(9, "Shared", "", PASS, vec![]);
    let v = vault(vec![e, shared], vec![]);
    assert_eq!(load(&k, &session(1, "V"), &v, 1), Ok(()));
    assert!(k.is_loaded(&blob("k1")));
}

#[test]
fn t37_lifetime_0_refused_before_anything_is_sent() {
    let k = Keyring::new();
    let v = vault(
        vec![e1(Settings {
            use_lifetime: true,
            lifetime: 0,
            ..s_att("id_ed25519")
        })],
        vec![],
    );
    let err = load(&k, &session(1, "V"), &v, 1).unwrap_err();
    assert_eq!(
        err.message(&Names::default()),
        "The time limit must be at least 1 minute."
    );
    assert!(!k.is_loaded(&blob("k1")));
}

/// LD-207 on a vault in memory, where the vault's Title flag can be on
/// while the field's own flag is off (a saved file marks the field too):
/// either flag masks the plan's title and the key's, and the question names
/// the key by its comment; neither flag keeps the title.
#[test]
fn ld207_either_flag_masks_the_title_and_the_question_names_the_comment() {
    let mask = larsal_core::health::MASKED_TITLE;
    for (own, vault_flag, title, name) in [
        (true, false, mask, "demo@app"),
        (false, true, mask, "demo@app"),
        (false, false, "Server root · web-01", "Server root · web-01"),
    ] {
        let mut e = e1(s_att("id_ed25519"));
        let value = SecretString::new("Server root · web-01".into());
        e.set_field(
            "Title".into(),
            Field {
                value,
                protected: own,
            },
        );
        let mut v = vault(vec![e], vec![]);
        v.meta.memory_protection.title = vault_flag;
        let mut plan = unlock_plan(&v, Path::new("/tmp"));
        assert_eq!(plan.len(), 1);
        let step = plan.remove(0);
        assert_eq!(step.title, title, "{own} {vault_flag}");
        let key = step.key.unwrap();
        assert_eq!(key.title(), title);
        let unlocked = key.unlock(&v, e_of(&v, 1), Path::new("/tmp")).unwrap();
        assert_eq!(key.question_name(&unlocked), name);
    }
}

/// LD-213 (2), INT-06.8 on a vault in memory: a protected UserName (its
/// own flag or the vault's, LD-207) is left out of the fallback comment
/// with its `@`, asking first or not, as `ssh-add -l` lists Larsal's keys;
/// with neither flag the card's `alex@id_plain` stays.
#[test]
fn ld213_a_protected_user_name_never_reaches_a_key_comment() {
    let app = app(QUESTION_TIME);
    // K1 with its comment removed, as in T19.
    let d = Dir::new("ld213");
    fs::write(d.join("k1"), K1).unwrap();
    fs::set_permissions(d.join("k1"), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(run(
        tool("ssh-keygen", &d.0).args(["-q", "-c", "-C", "", "-f", "k1"])
    ));
    let bytes = fs::read(d.join("k1")).unwrap();
    // Session IDs are never reused (a locked one loads nothing).
    let mut id = 0;
    for (own, vault_flag, want) in [
        (true, false, "id_plain"),
        (false, true, "id_plain"),
        (false, false, "alex@id_plain"),
    ] {
        for confirm in [false, true] {
            let settings = Settings {
                confirm,
                remove_at_close: true,
                ..s_att("id_plain")
            };
            let mut e = entry(
                2,
                "Plain key",
                "",
                "",
                vec![att("id_plain", bytes.clone()), settings_att(&settings)],
            );
            e.set_field(
                "UserName".into(),
                Field {
                    value: pass("alex"),
                    protected: own,
                },
            );
            let mut v = vault(vec![e], vec![]);
            v.meta.memory_protection.user_name = vault_flag;
            id += 1;
            load(&app.keyring, &session(id, "V"), &v, 2).unwrap();
            let out = app.tool("ssh-add").arg("-l").output().unwrap();
            let out = String::from_utf8(out.stdout).unwrap();
            let comments: Vec<&str> = out.lines().filter_map(|l| l.split(' ').nth(2)).collect();
            assert_eq!(
                comments,
                [want],
                "own {own}, vault {vault_flag}, asks {confirm}"
            );
            app.keyring.lock(id);
        }
    }
}

// ------------------------------------------------- records and locks

/// T40 amended by LD-387: the key leaves Larsal's agent at the lock with
/// remove-on-lock off too; T41: another vault's key is refused until then.
#[test]
fn t40_t41_other_vault_refused_then_free_after_lock() {
    let k = Keyring::new();
    let v = vault(vec![e1(s_att("id_ed25519"))], vec![]);
    assert_eq!(load(&k, &session(1, "V"), &v, 1), Ok(()));
    let err = load(&k, &session(2, "W"), &v, 1).unwrap_err();
    assert_eq!(err, Error::OtherVault("V".into()));
    assert_eq!(
        err.message(&Names::default()),
        "This key is already loaded from another open vault, V. Lock that vault or remove the key there first."
    );
    k.lock(1);
    assert!(!k.is_loaded(&blob("k1")));
    assert_eq!(load(&k, &session(3, "V"), &v, 1), Ok(()));
}

/// AT-H01, R06-1 and E24-S15 (LD-387, INT-06.E24.15): the lock removes
/// every key of the vault from Larsal's agent at once, ordinary or asking
/// first, remove-on-lock on or off (T42 and T74 amended), within the
/// 1-second bound.
#[test]
fn t42_t74_e24_s15_lock_removes_every_key_at_once() {
    let app = app(QUESTION_TIME);
    let e3 = entry(
        3,
        "File key",
        "",
        "",
        vec![att("k2", keys().bytes("k2")), settings_att(&s_att("k2"))],
    );
    let e4 = entry(
        4,
        "Asks",
        "",
        "",
        vec![
            att("k384", keys().bytes("k384")),
            settings_att(&Settings {
                confirm: true,
                ..s_att("k384")
            }),
        ],
    );
    let v = vault(
        vec![
            e1(Settings {
                remove_at_close: true,
                ..s_att("id_ed25519")
            }),
            e3,
            e4,
        ],
        vec![],
    );
    let sess = session(1, "V");
    for n in [1, 3, 4] {
        load(&app.keyring, &sess, &v, n).unwrap();
    }
    assert_eq!(app.listed().len(), 3);
    let t0 = Instant::now();
    app.keyring.lock(1);
    let took = t0.elapsed();
    assert!(took < Duration::from_secs(1), "AT-H01: {took:?}");
    assert!(app.listed().is_empty(), "every key left");
    for f in ["k1", "k2", "k384"] {
        assert!(!app.keyring.is_loaded(&blob(f)), "{f}");
    }
}

/// INT-06.26: the turn-off empties Larsal's agent. Keys in other agents are
/// never touched: Larsal does not reach them (LD-385, the decoy test).
#[test]
fn t46_turn_off_empties_larsals_agent() {
    let app = app(QUESTION_TIME);
    let e3 = entry(
        3,
        "File key",
        "",
        "",
        vec![att("k2", keys().bytes("k2")), settings_att(&s_att("k2"))],
    );
    let v = vault(
        vec![
            e1(Settings {
                remove_at_close: true,
                ..s_att("id_ed25519")
            }),
            e3,
        ],
        vec![],
    );
    load(&app.keyring, &session(1, "V"), &v, 1).unwrap();
    load(&app.keyring, &session(1, "V"), &v, 3).unwrap();
    assert_eq!(app.listed().len(), 2);
    app.keyring.turn_off();
    assert!(app.listed().is_empty());
}

#[test]
fn t50_t71_lifetimes_end_in_larsals_agent() {
    let _timed = timed();
    let app = app(QUESTION_TIME);
    let lifetime = |s: Settings| Settings {
        use_lifetime: true,
        lifetime: 2,
        ..s
    };
    let e3 = entry(
        3,
        "File key",
        "",
        "",
        vec![
            att("k2", keys().bytes("k2")),
            settings_att(&lifetime(s_att("k2"))),
        ],
    );
    let v = vault(
        vec![
            e1(lifetime(Settings {
                confirm: true,
                ..s_att("id_ed25519")
            })),
            e3,
        ],
        vec![],
    );
    let sess = session(1, "V");
    assert_eq!(load(&app.keyring, &sess, &v, 1), Ok(()));
    assert_eq!(load(&app.keyring, &sess, &v, 3), Ok(()));
    assert_eq!(app.listed(), ["demo@app", "ecdsa@app"]);
    thread::sleep(Duration::from_secs(3));
    assert!(app.listed().is_empty(), "INT-06.35");
    assert!(!app.keyring.is_loaded(&blob("k1")));
    assert!(!app.keyring.is_loaded(&blob("k2")));
}

/// INT-06.28 amended by LD-390: Remove All Keys empties Larsal's agent,
/// and only it.
#[test]
fn t70_ld390_remove_all_empties_larsals_agent() {
    let app = app(QUESTION_TIME);
    let e3 = entry(
        3,
        "File key",
        "",
        "",
        vec![att("k2", keys().bytes("k2")), settings_att(&s_att("k2"))],
    );
    let v = vault(
        vec![
            e1(Settings {
                confirm: true,
                ..s_att("id_ed25519")
            }),
            e3,
        ],
        vec![],
    );
    load(&app.keyring, &session(1, "V"), &v, 1).unwrap();
    load(&app.keyring, &session(1, "V"), &v, 3).unwrap();
    app.keyring.remove_all();
    assert!(app.listed().is_empty());
    assert!(!app.keyring.is_loaded(&blob("k1")));
    assert!(!app.keyring.is_loaded(&blob("k2")));
}

// ------------------------------------------------- Larsal's own agent

/// R06-5: one key in two entries is held once, and the entry that asks
/// first wins in either order (signatures with it ask).
#[test]
fn t51_r06_5_asking_entry_wins_either_order() {
    let app = app(QUESTION_TIME);
    let asks = Settings {
        confirm: true,
        ..s_att("id_ed25519")
    };
    let e2 = entry(
        2,
        "Plain key",
        "alex",
        "",
        vec![att("k1", plain_k1()), settings_att(&s_att("k1"))],
    );
    // Tree order: E1 (asks) then E2; and E2 first in a second vault.
    let v = vault(vec![e1(asks.clone()), e2], vec![]);
    let refused = app.keyring.add_on_unlock(
        &session(1, "V"),
        &v,
        Path::new("/tmp"),
        &AtomicBool::new(false),
    );
    assert!(refused.is_empty(), "{refused:?}");
    assert_eq!(app.listed(), ["demo@app"], "one key, the asking entry's");
    let k1 = blob("k1");
    let sign = |answer: bool| {
        app.asker.answer(Some(answer));
        app.client().call(&sign_request(&k1, b"x"))[0]
    };
    // Loading E2 by hand: the asking entry still wins.
    assert_eq!(load(&app.keyring, &session(1, "V"), &v, 2), Ok(()));
    assert_eq!(sign(false), 5);
    assert_eq!(app.asker.asked().len(), 1, "it asked");
    app.keyring.lock(1);

    // E2 (does not ask) first by hand, then E1 (asks): the asking one replaces it.
    assert_eq!(load(&app.keyring, &session(2, "V"), &v, 2), Ok(()));
    assert_eq!(
        app.client().call(&sign_request(&k1, b"x"))[0],
        14,
        "E2's key signs without a question"
    );
    assert_eq!(app.asker.asked().len(), 1);
    assert_eq!(load(&app.keyring, &session(2, "V"), &v, 1), Ok(()));
    assert_eq!(sign(false), 5);
    assert_eq!(app.asker.asked().len(), 2, "now it asks");
}

#[test]
fn t52_socket_modes_and_what_is_in_the_way() {
    let app = app(QUESTION_TIME);
    let mode = |p: &Path| fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&app.sock), 0o600);
    assert_eq!(mode(app.sock.parent().unwrap()), 0o700);
    // A stale socket of the user is replaced; anything else stays and stops the start.
    let d = Dir::new("t52");
    let stale = d.join("Larsal/agent.sock");
    fs::create_dir_all(stale.parent().unwrap()).unwrap();
    drop(UnixListener::bind(&stale).unwrap());
    let opts = |socket: PathBuf| Options {
        socket,
        question_time: Duration::from_secs(1),
        relay: None,
    };
    let keyring = Arc::new(Keyring::new());
    let started = OwnAgent::start(
        opts(stale.clone()),
        keyring.clone(),
        Arc::new(Script::default()),
    );
    assert!(started.is_ok());
    started.unwrap().stop();
    assert!(!stale.exists(), "INT-06.32: the socket goes at stop");
    fs::write(&stale, b"keep").unwrap();
    assert!(
        OwnAgent::start(
            opts(stale.clone()),
            keyring.clone(),
            Arc::new(Script::default())
        )
        .is_err()
    );
    assert_eq!(fs::read(&stale).unwrap(), b"keep");
    // A link in the socket's place stays and stops the start, also one that
    // leads to a stale socket of the user: Larsal looks at the link itself.
    fs::remove_file(&stale).unwrap();
    let other = d.join("other.sock");
    drop(UnixListener::bind(&other).unwrap());
    std::os::unix::fs::symlink(&other, &stale).unwrap();
    let linked = OwnAgent::start(
        opts(stale.clone()),
        keyring.clone(),
        Arc::new(Script::default()),
    );
    assert_eq!(
        linked.err().map(|e| e.kind()),
        Some(ErrorKind::AlreadyExists)
    );
    assert!(fs::symlink_metadata(&stale).unwrap().is_symlink());
    let long = PathBuf::from(format!("/tmp/{}", "x".repeat(99)));
    assert!(OwnAgent::start(opts(long), keyring, Arc::new(Script::default())).is_err());
}

/// Starts Larsal's agent at `socket` with an empty keyring (questions never
/// answered).
fn start_at(socket: PathBuf) -> std::io::Result<OwnAgent> {
    let options = Options {
        socket,
        question_time: Duration::from_secs(1),
        relay: None,
    };
    OwnAgent::start(
        options,
        Arc::new(Keyring::new()),
        Arc::new(Script::default()),
    )
}

/// E24-S08 (INT-06.E24.08: "refuse ... symlink stale path"; Checker 1's gap
/// test, adopted): a link at the socket's name to a socket of the user is
/// refused, and the link stays.
#[test]
fn e24_s08_a_link_to_a_socket_of_the_user_is_refused_and_kept() {
    let d = Dir::new("t52");
    let other = d.join("other.sock");
    drop(UnixListener::bind(&other).unwrap());
    fs::create_dir_all(d.join("L")).unwrap();
    let link = d.join("L/agent.sock");
    std::os::unix::fs::symlink(&other, &link).unwrap();
    let kind = start_at(link.clone()).err().map(|e| e.kind());
    assert_eq!(kind, Some(ErrorKind::AlreadyExists));
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
}

/// E24-S08 (Checker 1's gap test, adopted): a linked socket folder is
/// refused, and nothing is made where it points.
#[test]
fn e24_s08_a_linked_folder_is_refused_and_its_target_stays_empty() {
    let d = Dir::new("t52");
    fs::create_dir_all(d.join("real")).unwrap();
    std::os::unix::fs::symlink(d.join("real"), d.join("L")).unwrap();
    let kind = start_at(d.join("L/agent.sock")).err().map(|e| e.kind());
    assert_eq!(kind, Some(ErrorKind::PermissionDenied));
    assert_eq!(fs::read_dir(d.join("real")).unwrap().count(), 0);
}

/// E24-S08 (INT-06.E24.08: "foreign owner"; Checker 1's gap test, adopted):
/// a folder of another user (root's /private/tmp) is refused, and nothing
/// is made there.
#[test]
fn e24_s08_a_folder_of_another_user_is_refused() {
    let path = PathBuf::from(format!("/private/tmp/e24s08-{}.sock", std::process::id()));
    let kind = start_at(path.clone()).err().map(|e| e.kind());
    assert_eq!(kind, Some(ErrorKind::PermissionDenied));
    assert!(fs::symlink_metadata(&path).is_err());
}

/// E24-S08 (INT-06.E24.08: "256 KiB maximum"; Checker 1's gap test,
/// adopted): a complete message one byte over is never read or answered;
/// the connection just ends. The same message at exactly 256 KiB is read
/// and answered 5.
#[test]
fn e24_s08_a_complete_message_over_256_kib_gets_no_reply() {
    let app = app(Duration::from_secs(1));
    let mut c = app.client();
    let _ = c.0.write_all(&zeros(262_145)); // the agent may end the connection first
    assert!(c.closed(), "a reply came");
    let mut c = app.client();
    c.0.write_all(&zeros(262_144)).unwrap();
    assert_eq!(read_msg(&mut c.0), [5]);
}

/// `ssh-keygen -Y sign` through Larsal's socket with only the public key.
fn keygen_sign(app: &Larsal, file: &str) -> bool {
    fs::write(app.dir.join("data"), b"demo data").unwrap();
    let _ = fs::remove_file(app.dir.join("data.sig"));
    fs::copy(
        keys().path(&format!("{file}.pub")),
        app.dir.join(&format!("{file}.pub")),
    )
    .unwrap();
    run(app.tool("ssh-keygen").args([
        "-Y",
        "sign",
        "-n",
        "file",
        "-f",
        &format!("{file}.pub"),
        "data",
    ]))
}

/// `ssh-keygen -Y verify` of `data.sig` against the public key.
fn keygen_verify(app: &Larsal, file: &str, who: &str) -> bool {
    let line = fs::read_to_string(keys().path(&format!("{file}.pub"))).unwrap();
    let mut parts = line.split(' ');
    fs::write(
        app.dir.join("signers"),
        format!(
            "{who} {} {}\n",
            parts.next().unwrap(),
            parts.next().unwrap()
        ),
    )
    .unwrap();
    let mut cmd = tool("ssh-keygen", &app.dir.0);
    cmd.args([
        "-Y", "verify", "-f", "signers", "-I", who, "-n", "file", "-s", "data.sig",
    ])
    .stdin(fs::File::open(app.dir.join("data")).unwrap());
    run(&mut cmd)
}

#[test]
fn t53_sign_asks_allow_signs_deny_fails() {
    let app = app(QUESTION_TIME);
    let v = vault(
        vec![e1(Settings {
            confirm: true,
            ..s_att("id_ed25519")
        })],
        vec![],
    );
    assert_eq!(load(&app.keyring, &session(1, "V"), &v, 1), Ok(()));
    app.asker.answer(Some(true));
    assert!(keygen_sign(&app, "k1"), "Allow Once signs");
    assert!(
        keygen_verify(&app, "k1", "demo@app"),
        "a valid Ed25519 signature"
    );
    app.asker.answer(Some(false));
    assert!(!keygen_sign(&app, "k1"), "Deny fails");
    let asked = app.asker.asked();
    assert_eq!(asked.len(), 2, "one question per signature");
    assert_eq!(asked[0].title, "Server root · web-01");
    assert_eq!(asked[0].comment, "demo@app");
    assert_eq!(asked[0].fingerprint, K1_FINGERPRINT);
    assert_eq!(asked[0].kind, Kind::Once, "the key asks before each use");
    assert_eq!(asked[0].program, "ssh-keygen", "the verified program");
    assert!(asked[0].path.ends_with("/ssh-keygen"), "{}", asked[0].path);
    assert_eq!(
        asked[0].purpose, "Unknown purpose",
        "namespace file is not git"
    );
    assert_eq!(asked[0].destination, "Unknown");
    assert_ne!(asked[0].id, asked[1].id);
}

/// T54 amended by E24-S3a (INT-06.E24.17): asking first works with every
/// key type Larsal's agent signs with. P-256 and RSA sign after Allow Once
/// and `ssh-keygen -Y verify` checks the signatures (RSA as rsa-sha2-512,
/// the hash `ssh-keygen -Y sign` asks for).
#[test]
fn t54_e24_s17_p256_and_rsa_sign_after_allow_once() {
    let app = app(QUESTION_TIME);
    let asks = |name: &str| Settings {
        confirm: true,
        ..s_att(name)
    };
    for (n, file, comment) in [(3u8, "k2", "ecdsa@app"), (4, "kr", "rsa@app")] {
        let e = entry(
            n,
            "Asks",
            "",
            "",
            vec![att(file, keys().bytes(file)), settings_att(&asks(file))],
        );
        let v = vault(vec![e], vec![]);
        assert_eq!(
            load(&app.keyring, &session(u64::from(n), "V"), &v, n),
            Ok(())
        );
        app.asker.answer(Some(true));
        assert!(keygen_sign(&app, file), "{file}: Allow Once signs");
        assert!(
            keygen_verify(&app, file, comment),
            "{file}: a valid signature"
        );
    }
    assert_eq!(app.asker.asked().len(), 2);
}

/// T55 amended by E24-S3a (INT-06.E24.18): an add through Larsal's socket
/// (`ssh-add` of a key file, plain, with a lifetime and with confirm) is
/// refused with no side effect: nothing is added and the list stays
/// Larsal's keys.
#[test]
fn t55_e24_s18_add_through_larsals_socket_is_refused() {
    let app = app(QUESTION_TIME);
    let v = vault(
        vec![e1(Settings {
            confirm: true,
            ..s_att("id_ed25519")
        })],
        vec![],
    );
    load(&app.keyring, &session(1, "V"), &v, 1).unwrap();
    assert_eq!(app.listed(), ["demo@app"]);
    let k384 = keys().path("k384");
    for extra in [&[][..], &["-t", "60"][..], &["-c"][..]] {
        assert!(
            !run(app.tool("ssh-add").args(extra).arg(&k384)),
            "{extra:?}: refused"
        );
    }
    assert_eq!(app.listed(), ["demo@app"]);
    assert!(!app.keyring.is_loaded(&blob("k384")));
    assert!(app.asker.asked().is_empty());
}

/// R06-3 and E24-S18 (LD-390): remove one and remove all through Larsal's
/// socket act on Larsal's keys only; lock and unlock get failure and change
/// nothing (the vault lock is Larsal's own).
#[test]
fn r06_3_e24_s18_remove_lock_and_unlock_on_larsals_socket() {
    let app = app(QUESTION_TIME);
    let e3 = entry(
        3,
        "File key",
        "",
        "",
        vec![att("k2", keys().bytes("k2")), settings_att(&s_att("k2"))],
    );
    let v = vault(
        vec![
            e1(Settings {
                confirm: true,
                ..s_att("id_ed25519")
            }),
            e3,
        ],
        vec![],
    );
    let sess = session(1, "V");
    load(&app.keyring, &sess, &v, 1).unwrap();
    load(&app.keyring, &sess, &v, 3).unwrap();
    fs::copy(keys().path("k1.pub"), app.dir.join("k1.pub")).unwrap();
    assert!(
        run(app.tool("ssh-add").args(["-d", "k1.pub"])),
        "18 removes Larsal's key"
    );
    assert_eq!(app.listed(), ["ecdsa@app"]);
    assert!(!app.keyring.is_loaded(&blob("k1")));
    assert!(
        !run(app.tool("ssh-add").args(["-d", "k1.pub"])),
        "18 for a key Larsal does not hold fails"
    );
    load(&app.keyring, &sess, &v, 1).unwrap();
    let mut c = app.client();
    assert_eq!(c.call(&[&[22u8][..], &s(b"pw")].concat()), [5]);
    assert_eq!(c.call(&[&[23u8][..], &s(b"pw")].concat()), [5]);
    let mut listed = app.listed();
    listed.sort();
    assert_eq!(listed, ["demo@app", "ecdsa@app"], "nothing changed");
    assert!(
        run(app.tool("ssh-add").arg("-D")),
        "19 empties Larsal's agent"
    );
    assert!(app.listed().is_empty());
}

/// A session binding for `id`, signed with the host key `host` (public
/// blob `host_key`), as `ssh` sends it after the key exchange.
fn binding(host: &AgentKey, host_key: &[u8], id: &[u8], forwarded: bool) -> Vec<u8> {
    // Flags 4: rsa-sha2-512 for an RSA host key; none for the others.
    let flags = if host_key.starts_with(&s(b"ssh-rsa")) {
        4
    } else {
        0
    };
    binding_flags(host, host_key, id, forwarded, flags)
}

/// [`binding`] with the signature's flags (2: rsa-sha2-256, 4:
/// rsa-sha2-512).
fn binding_flags(
    host: &AgentKey,
    host_key: &[u8],
    id: &[u8],
    forwarded: bool,
    flags: u32,
) -> Vec<u8> {
    let sig = host.sign(id, flags).unwrap();
    [
        &[27u8][..],
        &s(b"session-bind@openssh.com"),
        &s(host_key),
        &s(id),
        &s(&sig),
        &[u8::from(forwarded)],
    ]
    .concat()
}

/// A host key from a key file: the unlocked key and its public blob.
fn host_key(bytes: &[u8]) -> (AgentKey, Vec<u8>) {
    let key = SshKey::read(bytes).unwrap();
    (key.unlock(&pass("")).unwrap(), key.public_blob().to_vec())
}

/// T57, E24-S13 and C1-07 (INT-06.E24.13, INT-06.E24.18): a session binding
/// is checked by Larsal and kept on its connection, never passed on, for
/// host keys of each type `ssh` uses (Ed25519, ECDSA P-256, P-384, P-521,
/// RSA with rsa-sha2-256 and rsa-sha2-512); a changed signature byte is
/// refused. A binding proves the session, never a host name: the question
/// says the host key was checked and the hostname is unknown. On a
/// forwarded chain the program is the local relay, the request is asked
/// once with no grant offered, and a sign-in to the session bound for
/// forwarding is refused without a question.
#[test]
fn t57_e24_s13_session_binding_is_checked_and_never_names_a_host() {
    let d = Dir::new("t57");
    assert!(run(
        tool("ssh-keygen", &d.0).args(["-q", "-t", "ed25519", "-N", "", "-f", "kh"])
    ));
    let app = app(QUESTION_TIME);
    let v = vault(
        vec![e1(Settings {
            confirm: true,
            ..s_att("id_ed25519")
        })],
        vec![],
    );
    load(&app.keyring, &session(1, "V"), &v, 1).unwrap();
    let k1 = blob("k1");
    let hosts = [
        (host_key(&fs::read(d.join("kh")).unwrap()), 0u32),
        (host_key(&keys().bytes("k2")), 0),
        (host_key(&keys().bytes("k384")), 0),
        (host_key(&keys().bytes("k521")), 0),
        (host_key(&keys().bytes("kr")), 2),
        (host_key(&keys().bytes("kr")), 4),
    ];
    for (n, ((key, public), flags)) in hosts.iter().enumerate() {
        let id = format!("session-{n}");
        let mut c = app.client();
        let mut bad = binding_flags(key, public, id.as_bytes(), false, *flags);
        let at = bad.len() - 2;
        bad[at] ^= 1;
        assert_eq!(c.call(&bad), [5], "{n}: a changed signature byte");
        let good = binding_flags(key, public, id.as_bytes(), false, *flags);
        assert_eq!(c.call(&good), [6], "{n}: checked and kept");
        app.asker.answer(Some(false));
        let sign = sign_request(&k1, &userauth(id.as_bytes(), &k1, None));
        assert_eq!(c.call(&sign), [5], "{n}: Deny (Escape) is failure");
        let q = app.asker.asked().pop().unwrap();
        assert_eq!(q.kind, Kind::Once, "{n}");
        assert_eq!(q.purpose, "SSH authentication · checked session");
        assert_eq!(q.destination, "Host key checked · hostname unknown");
        assert!(!q.forwarded);
    }

    // A forwarded chain: hop 1 bound for forwarding, then hop 2's sign-in.
    let ((h1, p1), _) = &hosts[0];
    let ((h2, p2), _) = &hosts[1];
    let mut c = app.client();
    assert_eq!(c.call(&binding(h1, p1, b"hop-1", true)), [6]);
    let asked = app.asker.asked().len();
    let to_hop1 = sign_request(&k1, &userauth(b"hop-1", &k1, None));
    assert_eq!(
        c.call(&to_hop1),
        [5],
        "a sign-in to a session bound for forwarding"
    );
    assert_eq!(
        app.asker.asked().len(),
        asked,
        "is refused without a question"
    );
    assert_eq!(c.call(&binding(h2, p2, b"hop-2", false)), [6]);
    app.asker.answer(Some(true));
    let data = userauth(b"hop-2", &k1, Some(p2));
    let reply = c.call(&sign_request(&k1, &data));
    assert_eq!(reply[0], 14, "Allow Once signs");
    let sig = &reply[5..];
    assert_eq!(larsal_crypto::ssh::verify(&k1, &data, sig), Some(true));
    let q = app.asker.asked().pop().unwrap();
    assert_eq!(q.kind, Kind::Forwarded);
    assert!(q.forwarded && !q.until_lock);
    assert_eq!(q.heading(), "Allow this forwarded request?");
    assert_eq!(
        q.text(),
        format!(
            "{} is the local relay. The remote program is unknown.",
            q.program
        )
    );
    assert_eq!(q.purpose, "SSH authentication · checked host-key chain");
    assert_eq!(q.destination, "Unknown");
    // Nothing binds after a binding for authentication.
    assert_eq!(c.call(&binding(h1, p1, b"hop-3", false)), [5]);
}

/// The data `ssh` signs to sign in (RFC 4252 section 7): session ID, 50,
/// user, service, method, TRUE, algorithm, key; the host-bound form adds
/// the server's host key.
fn userauth(session: &[u8], key: &[u8], hostbound: Option<&[u8]>) -> Vec<u8> {
    let method: &[u8] = match hostbound {
        Some(_) => b"publickey-hostbound-v00@openssh.com",
        None => b"publickey",
    };
    [
        s(session),
        vec![50],
        s(b"root"),
        s(b"ssh-connection"),
        s(method),
        vec![1],
        s(b"ssh-ed25519"),
        s(key),
        hostbound.map(s).unwrap_or_default(),
    ]
    .concat()
}

/// E24-S12 (INT-06.E24.12; replaces LD-203 (2)): on a bound connection a
/// request is checked SSH authentication only when its whole payload is a
/// sign-in for that session (and, host-bound, that host key) with the key
/// being used. A sign-in to another session or host key is refused with no
/// question; any other data is an unknown purpose.
#[test]
fn t57_e24_s12_other_data_on_a_bound_session_is_unknown_or_refused() {
    let d = Dir::new("ld203");
    assert!(run(
        tool("ssh-keygen", &d.0).args(["-q", "-t", "ed25519", "-N", "", "-f", "kh"])
    ));
    let (kh_key, kh) = host_key(&fs::read(d.join("kh")).unwrap());
    let app = app(QUESTION_TIME);
    let v = vault(
        vec![e1(Settings {
            confirm: true,
            ..s_att("id_ed25519")
        })],
        vec![],
    );
    load(&app.keyring, &session(1, "V"), &v, 1).unwrap();
    let k1 = blob("k1");
    let mut c = app.client();
    assert_eq!(c.call(&binding(&kh_key, &kh, b"session-1", false)), [6]);
    let other_key = blob("k2");
    for data in [
        userauth(b"session-0", &k1, None),
        userauth(b"session-1", &k1, Some(&other_key)),
    ] {
        let before = app.asker.asked().len();
        assert_eq!(c.call(&sign_request(&k1, &data)), [5]);
        assert_eq!(app.asker.asked().len(), before, "no question: {data:?}");
    }
    for data in [
        b"some other data".to_vec(),
        userauth(b"session-1", &other_key, None),
        [userauth(b"session-1", &k1, None), vec![0]].concat(),
    ] {
        app.asker.answer(Some(false));
        assert_eq!(c.call(&sign_request(&k1, &data)), [5]);
        let q = app.asker.asked().pop().unwrap();
        assert_eq!(q.purpose, "Unknown purpose", "{data:?}");
        assert_eq!(q.destination, "Unknown");
    }
    for data in [
        userauth(b"session-1", &k1, None),
        userauth(b"session-1", &k1, Some(&kh)),
    ] {
        app.asker.answer(Some(false));
        assert_eq!(c.call(&sign_request(&k1, &data)), [5]);
        let q = app.asker.asked().pop().unwrap();
        assert_eq!(q.purpose, "SSH authentication · checked session");
    }
}

/// LD-203 (5): the passphrase resolves in Copy's context, so `{S:otp}`
/// gives nothing (LD-170 (4)) and the protected key is MI06-14.
#[test]
fn ld203_5_hidden_otp_field_as_passphrase_is_mi06_14() {
    let mut e = e1(s_att("id_ed25519"));
    for (name, value) in [("Password", "{S:otp}"), ("otp", PASS)] {
        e.set_field(
            name.into(),
            Field {
                value: SecretString::new(value.into()),
                protected: true,
            },
        );
    }
    let v = vault(vec![e], vec![]);
    let k = Keyring::new();
    let err = load(&k, &session(1, "V"), &v, 1).unwrap_err();
    assert_eq!(err, Error::NoPassphrase);
    assert_eq!(err.id(), "MI06-14");
}

/// T58 amended by E24-S19 (INT-06.E24.19): one question at a time; no
/// answer by the request's deadline is Deny and a late Allow is ignored. The
/// deadline counts from receipt: a request that waited behind another is
/// shown, if at all, with only what is left of its own time.
#[test]
fn t58_e24_s19_one_question_at_a_time_and_the_deadline_counts_from_receipt() {
    let _timed = timed();
    let time = Duration::from_secs(4);
    let app = app(time);
    let v = vault(
        vec![e1(Settings {
            confirm: true,
            ..s_att("id_ed25519")
        })],
        vec![],
    );
    load(&app.keyring, &session(1, "V"), &v, 1).unwrap();
    app.asker.answer(None);
    app.asker.answer(None);
    let t0 = Instant::now();
    let sock = app.sock.clone();
    let sign = move || {
        let sock = sock.clone();
        thread::spawn(move || Client::at(&sock).call(&sign_request(&blob("k1"), b"x")))
    };
    let first = sign();
    app.asker.wait_asked(1);
    let second = sign();
    for h in [first, second] {
        assert_eq!(
            h.join().unwrap(),
            [5],
            "no answer within the time is Deny, a late Allow is ignored"
        );
    }
    let asked = app.asker.asked.lock().unwrap().clone();
    let cancelled = app.asker.cancelled.lock().unwrap().clone();
    assert!(!asked.is_empty() && asked.len() <= 2, "{}", asked.len());
    assert_eq!(cancelled.len(), asked.len());
    assert_eq!(cancelled[0].0, asked[0].0.id);
    // What is left of the second deadline when it shows is checked in
    // server.rs (e24_s19_queuing_never_extends_the_deadline), which sees the
    // queue; here only bounds that no busy Mac can break.
    if let Some((_, at)) = asked.get(1) {
        assert!(
            *at >= cancelled[0].1,
            "the second question shows after the first ended"
        );
    }
    assert!(t0.elapsed() >= time);
}

#[test]
fn t59_lock_closes_the_open_question() {
    let app = app(Duration::from_secs(30));
    let v = vault(
        vec![e1(Settings {
            confirm: true,
            ..s_att("id_ed25519")
        })],
        vec![],
    );
    load(&app.keyring, &session(1, "V"), &v, 1).unwrap();
    app.asker.answer(None);
    let sock = app.sock.clone();
    let req = thread::spawn(move || Client::at(&sock).call(&sign_request(&blob("k1"), b"x")));
    app.asker.wait_asked(1);
    let t0 = Instant::now();
    app.keyring.lock(1);
    assert_eq!(req.join().unwrap(), [5]);
    assert!(t0.elapsed() < Duration::from_secs(1), "SR-16");
    let id = app.asker.asked()[0].id;
    assert_eq!(
        app.asker.cancelled.lock().unwrap()[0].0,
        id,
        "the dialog is told to close"
    );
    assert!(app.listed().is_empty());
}

#[test]
fn t72_setup_line_is_read_back_by_ssh() {
    let app = app(Duration::from_secs(1));
    let line = app.agent.as_ref().unwrap().setup_line();
    assert_eq!(line, format!("IdentityAgent \"{}\"", app.sock.display()));
    // A path with a space and a %, as ~/Library/Application Support has.
    let odd = PathBuf::from("/tmp/Larsal Support/50%/agent.sock");
    for (path, want) in [(app.sock.clone(), app.sock.clone()), (odd.clone(), odd)] {
        fs::write(
            app.dir.join("config"),
            format!("Host demo\n  {}\n", larsal_sshagent::setup_line(&path)),
        )
        .unwrap();
        let out = tool("ssh", &app.dir.0)
            .args(["-F", "config", "-G", "demo"])
            .output()
            .unwrap();
        let shown = String::from_utf8(out.stdout).unwrap();
        let got = shown
            .lines()
            .find_map(|l| l.strip_prefix("identityagent "))
            .unwrap();
        assert_eq!(Path::new(got.trim_matches('"')), want);
    }
}

#[test]
fn int06_32_stop_removes_the_socket_keys_stay_until_turned_off() {
    let mut app = app(Duration::from_secs(1));
    let v = vault(
        vec![e1(Settings {
            confirm: true,
            ..s_att("id_ed25519")
        })],
        vec![],
    );
    load(&app.keyring, &session(1, "V"), &v, 1).unwrap();
    app.agent.take().unwrap().stop();
    assert!(!app.sock.exists());
    assert!(app.keyring.is_loaded(&blob("k1")));
    app.keyring.turn_off();
    assert!(!app.keyring.is_loaded(&blob("k1")));
}

// ------------------------------------------------- hostile clients

/// Panics on Larsal's agent threads (named `larsal-agent…`) so far in this run
/// (LD-202 note): a dead client thread is otherwise only a closed socket.
fn agent_panics() -> usize {
    static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    static HOOK: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    HOOK.get_or_init(|| {
        let old = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if thread::current()
                .name()
                .is_some_and(|n| n.starts_with("larsal-agent"))
            {
                COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            old(info);
        }));
    });
    COUNT.load(std::sync::atomic::Ordering::SeqCst)
}

#[test]
fn hostile_clients_never_hang_or_panic() {
    let _timed = timed();
    let panics = agent_panics();
    let app = app(Duration::from_millis(200));
    let v = vault(
        vec![e1(Settings {
            confirm: true,
            ..s_att("id_ed25519")
        })],
        vec![],
    );
    load(&app.keyring, &session(1, "V"), &v, 1).unwrap();
    // Over 256 KiB, sent whole: closed with no reply. Every byte arrived, so
    // the close is the size rule, not the 2 s deadline; at exactly 256 KiB
    // the same message is read and answered 5.
    let mut c = app.client();
    let _ = c.0.write_all(&zeros(262_145)); // the agent may close first
    assert!(c.closed(), "262145: a reply came");
    assert_eq!(app.client().call(&zeros(262_144)[4..]), [5], "262144");
    // Zero length, and a length no message can have: closed.
    for len in [0, u32::MAX] {
        let mut c = app.client();
        c.0.write_all(&len.to_be_bytes()).unwrap();
        assert!(c.closed(), "{len}");
    }
    // A message that never completes: closed within the 2 s bound, which
    // counts from its first byte. A list answered first on the same
    // connection means Larsal has read the program on it (INT-06.E24.09),
    // so that read is not in the bound: on a busy Mac it took a second.
    let mut c = app.client();
    assert_eq!(c.call(&[11])[0], 12, "a list first");
    c.0.write_all(&[0, 0]).unwrap();
    let t0 = Instant::now();
    assert!(c.closed());
    let took = t0.elapsed();
    assert!(
        took > Duration::from_millis(1500) && took < Duration::from_secs(3),
        "{took:?}"
    );
    // Truncated and odd requests get 5.
    let k1 = blob("k1");
    let mut c = app.client();
    for body in [
        vec![13],
        [&[13u8][..], &s(&k1)].concat(),
        [&[13u8][..], &s(&k1), &s(b"d")].concat(),
        vec![18, 0, 0, 0, 9],
        vec![27],
        [&[27u8][..], &s(b"session-bind@openssh.com"), &s(b"x")].concat(),
        vec![99],
    ] {
        let reply = c.call(&body);
        assert_eq!(reply, [5], "{body:?}");
    }
    // Random messages of every type: a reply or a close, never a panic.
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for n in 0..400 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let len = 1 + (seed % 300) as usize;
        let mut body: Vec<u8> = (0..len).map(|i| (seed >> (i % 56)) as u8).collect();
        body[0] = (n % 30) as u8;
        if body[0] == 13 || body[0] == 19 {
            body[0] = 12; // a sign would wait for the question; 19 empties Larsal's agent
        }
        let mut c = app.client();
        c.0.write_all(&(len as u32).to_be_bytes()).unwrap();
        c.0.write_all(&body).unwrap();
        let mut head = [0u8; 4];
        let _ = c.0.read(&mut head);
    }
    assert!(
        app.listed().contains(&"demo@app".to_owned()),
        "still serving"
    );
    assert_eq!(
        agent_panics(),
        panics,
        "LD-202: no panic on Larsal's agent threads"
    );
}

#[test]
fn max_clients_one_more_is_closed_at_once() {
    let app = app(Duration::from_secs(1));
    let mut idle: Vec<Client> = (0..larsal_sshagent::MAX_CLIENTS)
        .map(|_| app.client())
        .collect();
    // Each idle client is admitted: it gets an answer, then stays connected.
    for c in &mut idle {
        assert_eq!(c.call(&[11]), [12, 0, 0, 0, 0]);
    }
    let mut first = Client::at(&app.sock);
    let t0 = Instant::now();
    assert!(first.closed(), "client 33 is closed");
    assert!(t0.elapsed() < Duration::from_secs(1));
    drop(idle);
    thread::sleep(Duration::from_millis(200));
    let mut again = app.client();
    assert_eq!(
        again.call(&[11])[0],
        12,
        "served again once the others left"
    );
}

// ------------------------------------------------- ssh end to end

/// A throwaway `sshd` on 127.0.0.1 (this user only, no PAM), stopped by
/// its PID on drop. It lets in only `authorized`, read from an absolute
/// path in this test's folder, never the account's `~/.ssh`. It starts no
/// shell and runs no rc file (lead ruling (G), C1-11): every session is
/// sshd's own `internal-sftp` (ForceCommand), and PermitUserRC is off.
/// A sign-in is proven by sshd's "Accepted publickey" line in its log and
/// by `ssh`'s exit ([`Sshd::sign_in`]). No penalties for refused sign-ins:
/// the tests refuse on purpose, and OpenSSH 9.8 and later would then turn
/// 127.0.0.1 away ("Not allowed at this time").
struct Sshd {
    child: std::process::Child,
    port: u16,
    host_key_line: String,
    /// Every host key's public line, `host_key_line` first.
    host_lines: Vec<String>,
    dir: Dir,
}

impl Sshd {
    fn start(authorized: &str) -> Self {
        Self::start_with(authorized, false)
    }

    /// With `every_type`, sshd also has ECDSA P-256, P-384, P-521 and RSA
    /// host keys (E24-S13, C1-07); `ssh -o HostKeyAlgorithms=` picks one.
    fn start_with(authorized: &str, every_type: bool) -> Self {
        let dir = Dir::new("sshd");
        assert!(run(
            tool("ssh-keygen", &dir.0).args(["-q", "-t", "ed25519", "-N", "", "-f", "hk"])
        ));
        let mut names = vec!["hk"];
        if every_type {
            for (name, kind, bits) in [
                ("hk256", "ecdsa", "256"),
                ("hk384", "ecdsa", "384"),
                ("hk521", "ecdsa", "521"),
                ("hkrsa", "rsa", "3072"),
            ] {
                assert!(run(tool("ssh-keygen", &dir.0)
                    .args(["-q", "-t", kind, "-b", bits, "-N", "", "-f", name])));
                names.push(name);
            }
        }
        fs::write(dir.join("authorized_keys"), authorized).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let d = dir.0.display();
        let host_keys: String = names.iter().map(|n| format!("HostKey {d}/{n}\n")).collect();
        let cfg = format!(
            "Port {port}\nListenAddress 127.0.0.1\n{host_keys}PidFile {d}/pid\nUsePAM no\n\
             StrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n\
             AuthorizedKeysFile {d}/authorized_keys\nPerSourcePenalties no\n\
             PermitUserRC no\nForceCommand internal-sftp\nSubsystem sftp internal-sftp\n"
        );
        eprintln!("sshd config:\n{cfg}");
        fs::write(dir.join("cfg"), cfg).unwrap();
        // Before any sshd serves: what sshd itself reads from the file
        // (`-T`, extended test mode, starts no server).
        let effective = std::process::Command::new("/usr/sbin/sshd")
            .env_clear()
            .arg("-T")
            .arg("-f")
            .arg(dir.join("cfg"))
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .unwrap();
        let effective = String::from_utf8_lossy(&effective.stdout);
        for want in [
            "PermitUserRC no".to_owned(),
            "ForceCommand internal-sftp".to_owned(),
            format!("AuthorizedKeysFile {d}/authorized_keys"),
        ] {
            assert!(
                effective.lines().any(|l| l.eq_ignore_ascii_case(&want)),
                "sshd -T: no {want:?}\n{effective}"
            );
        }
        let child = std::process::Command::new("/usr/sbin/sshd")
            .env_clear()
            .arg("-D")
            .arg("-E")
            .arg(dir.join("log"))
            .arg("-f")
            .arg(dir.join("cfg"))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let host_key_line = fs::read_to_string(dir.join("hk.pub")).unwrap();
        let host_lines = names
            .iter()
            .map(|n| fs::read_to_string(dir.join(&format!("{n}.pub"))).unwrap())
            .collect();
        // Built before the wait, so a failed start drops it and kills sshd
        // (F-132): a test run never leaves a process behind (rule 11).
        let sshd = Self {
            child,
            port,
            host_key_line,
            host_lines,
            dir,
        };
        let t0 = Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(t0.elapsed() < Duration::from_secs(5), "sshd did not start");
            thread::sleep(Duration::from_millis(20));
        }
        sshd
    }
}

impl Sshd {
    /// Lets in only `authorized` from now on (`sshd` reads the file at each
    /// sign-in).
    fn authorize(&self, authorized: &str) {
        fs::write(self.dir.join("authorized_keys"), authorized).unwrap();
    }

    /// The "Accepted publickey" lines sshd logged so far, one per sign-in
    /// it let in.
    fn accepted(&self) -> Vec<String> {
        fs::read_to_string(self.dir.join("log"))
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains("Accepted publickey for "))
            .map(str::to_owned)
            .collect()
    }

    /// One sign-in by `ssh` (a command with its options): it asks only for
    /// the `sftp` subsystem, with no input, so a session that starts ends at
    /// once. `Some(true)`: let in (`ssh` exits 0 and sshd logged one more
    /// "Accepted publickey" line, naming `fingerprint`); `Some(false)`:
    /// refused (`ssh` fails and sshd logged none); `None` for anything
    /// else. With `ssh`'s own messages and the new lines.
    fn sign_in(&self, mut ssh: std::process::Command, fingerprint: &str) -> (Option<bool>, String) {
        let before = self.accepted().len();
        let port = self.port.to_string();
        let out = ssh
            .args(["-n", "-T", "-p", &port, "-s", "127.0.0.1", "sftp"])
            .output()
            .unwrap();
        // sshd writes the line before the session starts, so it is there
        // once ssh exited 0; the wait only covers a slow disk.
        let t0 = Instant::now();
        let mut new = self.accepted().split_off(before);
        while out.status.success() && new.is_empty() && t0.elapsed() < Duration::from_secs(10) {
            thread::sleep(Duration::from_millis(20));
            new = self.accepted().split_off(before);
        }
        let got = match (out.status.success(), new.as_slice()) {
            (true, [line]) if line.contains(fingerprint) => Some(true),
            (false, []) => Some(false),
            _ => None,
        };
        // Each sign-in's proof in the test's output (--nocapture).
        eprintln!("sign-in: ssh exit {:?}; sshd: {new:?}", out.status.code());
        let log = format!(
            "ssh exit {:?}\n{}sshd: {new:?}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        (got, log)
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn t53_t57_ssh_signs_in_through_apps_socket() {
    let app = app(QUESTION_TIME);
    let v = vault(
        vec![e1(Settings {
            confirm: true,
            ..s_att("id_ed25519")
        })],
        vec![],
    );
    load(&app.keyring, &session(1, "V"), &v, 1).unwrap();
    let sshd = Sshd::start(&fs::read_to_string(keys().path("k1.pub")).unwrap());
    let mut key = sshd.host_key_line.split(' ');
    let (kind, b64) = (key.next().unwrap(), key.next().unwrap());
    // ssh's own file names the host by address; Larsal reads no such file.
    fs::write(
        app.dir.join("ssh_known"),
        format!("[127.0.0.1]:{} {kind} {b64}\n", sshd.port),
    )
    .unwrap();
    // LD-203 (6): a throwaway config and no identity files, so ssh never
    // reads the owner's ~/.ssh (it takes ~ from the user database, not HOME).
    fs::write(
        app.dir.join("ssh_config"),
        format!(
            "Host *\n  BatchMode yes\n  UserKnownHostsFile {d}/ssh_known\n  \
             GlobalKnownHostsFile /dev/null\n  IdentityAgent \"{sock}\"\n",
            d = app.dir.0.display(),
            sock = app.sock.display()
        ),
    )
    .unwrap();
    let ssh = || {
        let mut cmd = tool("ssh", &app.dir.0);
        cmd.args(["-F", "ssh_config", "-o", "IdentityFile=none"]);
        cmd
    };
    let port = sshd.port.to_string();
    let shown = ssh().args(["-G", "-p", &port, "127.0.0.1"]).output();
    let shown = String::from_utf8(shown.unwrap().stdout).unwrap();
    assert!(shown.lines().any(|l| l == "identityfile none"), "{shown}");
    assert!(!shown.contains(".ssh/"), "nothing from ~/.ssh: {shown}");
    let agent_line = format!("identityagent {}", app.sock.display());
    assert!(shown.lines().any(|l| l == agent_line), "{shown}");
    app.asker.answer(Some(true));
    let (got, log) = sshd.sign_in(ssh(), K1_FINGERPRINT);
    assert_eq!(
        got,
        Some(true),
        "Allow Once: ssh signs in with Larsal's key\n{log}"
    );
    let q = app.asker.asked().pop().unwrap();
    assert_eq!(
        q.purpose, "SSH authentication · checked session",
        "ssh sent a session binding Larsal checked"
    );
    assert_eq!(q.destination, "Host key checked · hostname unknown");
    assert_eq!(q.program, "ssh", "the verified program");
    assert!(!q.forwarded);
    assert_eq!(q.fingerprint, K1_FINGERPRINT);
    app.asker.answer(Some(false));
    let (got, log) = sshd.sign_in(ssh(), K1_FINGERPRINT);
    assert_eq!(got, Some(false), "Deny: no sign-in\n{log}");
    assert_eq!(app.asker.asked().len(), 2);
}

/// A relay between `ssh` and Larsal's socket that keeps every message
/// `ssh` sent (E24-S13 interop: the real session bindings and sign-ins of
/// a loopback `sshd`). One connection at a time; stopped on drop. Larsal
/// sees this test process as the program.
struct Relay {
    path: PathBuf,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    server: Option<thread::JoinHandle<()>>,
}

impl Relay {
    fn start(path: PathBuf, to: PathBuf) -> Self {
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (kept, end) = (Arc::clone(&sent), Arc::clone(&stop));
        let server = thread::spawn(move || {
            while !end.load(std::sync::atomic::Ordering::SeqCst) {
                let Ok((mut from, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = from.set_nonblocking(false);
                let mut larsal = Client::at(&to);
                loop {
                    let mut len = [0; 4];
                    if from.read_exact(&mut len).is_err() {
                        break;
                    }
                    let mut msg = vec![0; u32::from_be_bytes(len) as usize];
                    if from.read_exact(&mut msg).is_err() {
                        break;
                    }
                    kept.lock().unwrap().push(msg.clone());
                    let reply = larsal.call(&msg);
                    let framed = [&(reply.len() as u32).to_be_bytes()[..], &reply].concat();
                    if from.write_all(&framed).is_err() {
                        break;
                    }
                }
            }
        });
        Self {
            path,
            sent,
            stop,
            server: Some(server),
        }
    }

    /// The whole messages `ssh` sent so far that start with `head`.
    fn sent(&self, head: &[u8]) -> Vec<Vec<u8>> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.starts_with(head))
            .cloned()
            .collect()
    }

    fn bindings(&self) -> Vec<Vec<u8>> {
        self.sent(&[&[27u8][..], &s(b"session-bind@openssh.com")].concat())
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(server) = self.server.take() {
            let _ = server.join();
        }
    }
}

/// A session binding message's parts: host key, session ID, signature,
/// flag.
fn binding_parts(m: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>, u8) {
    let mut rest = &m[1..];
    assert_eq!(take(&mut rest), b"session-bind@openssh.com");
    let host = take(&mut rest);
    let id = take(&mut rest);
    let sig = take(&mut rest);
    assert_eq!(rest.len(), 1, "a flag and nothing after");
    (host, id, sig, rest[0])
}

fn binding_of(host: &[u8], id: &[u8], sig: &[u8], forwarded: u8) -> Vec<u8> {
    [
        &[27u8][..],
        &s(b"session-bind@openssh.com"),
        &s(host),
        &s(id),
        &s(sig),
        &[forwarded],
    ]
    .concat()
}

/// E24-S13 and C1-07 (INT-06.E24.13; interop, AT-KEY-11): `ssh` signs in
/// to a loopback `sshd` through a relay to Larsal's socket, twice for each
/// host key algorithm (Ed25519, ECDSA P-256, P-384, P-521, RSA with
/// rsa-sha2-256 and rsa-sha2-512). Each sign-in passes only because Larsal
/// checked its real binding: the first is approved Until Lock for SSH, and
/// a sign-in Larsal could not tie to a checked session would be an unknown
/// purpose, which that answer never signs. Replayed on new connections, a
/// real binding is success, with its flag set for forwarding success, with
/// the other sign-in's session ID failure, with one signature byte changed
/// failure. Then the chain a forwarded agent makes, from real bindings on
/// one connection (hop 1 bound for forwarding, hop 2's binding and its real
/// sign-in): asked once as a forwarded request although this program holds
/// an SSH grant, and signed. `ssh -A` itself is never used: sshd would make
/// its socket under the account's `~/.ssh`.
#[test]
fn e24_s13_c1_07_real_bindings_of_each_host_key_type_check_and_replay() {
    let app = app(QUESTION_TIME);
    *app.asker.ordinary_answer.lock().unwrap() = Decision::AllowUntilLock;
    let plain = entry(
        3,
        "Plain",
        "",
        "",
        vec![att("k1", plain_k1()), settings_att(&s_att("k1"))],
    );
    let v = vault(vec![plain], vec![]);
    load(&app.keyring, &session(1, "V"), &v, 3).unwrap();
    let relay_dir = Dir::new("t57");
    let relay = Relay::start(relay_dir.join("relay.sock"), app.sock.clone());
    let sshd = Sshd::start_with(&fs::read_to_string(keys().path("k1.pub")).unwrap(), true);
    let known: String = sshd
        .host_lines
        .iter()
        .map(|l| {
            let mut p = l.split(' ');
            format!(
                "[127.0.0.1]:{} {} {}\n",
                sshd.port,
                p.next().unwrap(),
                p.next().unwrap()
            )
        })
        .collect();
    fs::write(app.dir.join("ssh_known"), known).unwrap();
    fs::write(
        app.dir.join("ssh_config"),
        format!(
            "Host *\n  BatchMode yes\n  UserKnownHostsFile {d}/ssh_known\n  \
             GlobalKnownHostsFile /dev/null\n  IdentityAgent \"{sock}\"\n",
            d = app.dir.0.display(),
            sock = relay.path.display()
        ),
    )
    .unwrap();
    let mut chain = Vec::new();
    for alg in [
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "rsa-sha2-256",
        "rsa-sha2-512",
    ] {
        let before = relay.bindings().len();
        for _ in 0..2 {
            let mut ssh = tool("ssh", &app.dir.0);
            let pick = format!("HostKeyAlgorithms={alg}");
            ssh.args(["-F", "ssh_config", "-o", "IdentityFile=none", "-o", &pick]);
            let (got, log) = sshd.sign_in(ssh, K1_FINGERPRINT);
            assert_eq!(got, Some(true), "{alg}: signed in\n{log}");
        }
        let binds = relay.bindings().split_off(before);
        assert_eq!(binds.len(), 2, "{alg}: one binding per sign-in");
        let (host, id1, sig1, flag) = binding_parts(&binds[0]);
        let (_, id2, _, _) = binding_parts(&binds[1]);
        assert_eq!(flag, 0);
        assert_ne!(id1, id2);
        let kind = String::from_utf8(take(&mut &host[..])).unwrap();
        let want = if alg.starts_with("rsa") {
            "ssh-rsa"
        } else {
            alg
        };
        assert_eq!(kind, want, "the host key sshd used");
        let call = |m: &[u8]| app.client().call(m);
        assert_eq!(call(&binds[0]), [6], "{alg}: the real binding");
        assert_eq!(
            call(&binding_of(&host, &id1, &sig1, 1)),
            [6],
            "{alg}: forwarded"
        );
        assert_eq!(
            call(&binding_of(&host, &id2, &sig1, 0)),
            [5],
            "{alg}: another session's ID"
        );
        let mut bad = sig1.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert_eq!(
            call(&binding_of(&host, &id1, &bad, 0)),
            [5],
            "{alg}: tampered"
        );
        chain.push(binds);
    }
    let asked = app.asker.ordinary();
    assert_eq!(asked.len(), 1, "one question, then the grant");
    assert_eq!(asked[0].kind, Kind::Approval);
    assert_eq!(asked[0].purpose, "SSH authentication · checked session");
    assert_eq!(app.keyring.grants().len(), 1);

    // Two hops from real bindings on one connection.
    *app.asker.ordinary_answer.lock().unwrap() = Decision::AllowOnce;
    let (h1, id1, sig1, _) = binding_parts(&chain[0][0]);
    let hop2 = &chain[1][1];
    let (_, id2, _, _) = binding_parts(hop2);
    let signs = relay.sent(&[13]);
    let hop2_sign = signs
        .iter()
        .find(|m| m.windows(id2.len() + 4).any(|w| w == s(&id2)))
        .expect("hop 2's sign-in");
    let mut c = app.client();
    assert_eq!(
        c.call(&binding_of(&h1, &id1, &sig1, 1)),
        [6],
        "hop 1, for forwarding"
    );
    assert_eq!(c.call(hop2), [6], "hop 2");
    let reply = c.call(hop2_sign);
    assert_eq!(reply[0], 14, "asked once and signed");
    let mut rest = &hop2_sign[1..];
    let (key, data) = (take(&mut rest), take(&mut rest));
    assert_eq!(
        larsal_crypto::ssh::verify(&key, &data, &take(&mut &reply[1..])),
        Some(true)
    );
    let asked = app.asker.ordinary();
    assert_eq!(
        asked.len(),
        2,
        "the SSH grant does not cover a forwarded request"
    );
    let q = &asked[1];
    assert_eq!(q.kind, Kind::Forwarded);
    assert!(q.forwarded && !q.until_lock);
    assert_eq!(q.purpose, "SSH authentication · checked host-key chain");
    assert_eq!(q.destination, "Unknown");
}

// ------------------------------------------- real programs (E24-S09, E24-S10)

/// Data a git signature signs (SSHSIG, namespace git): a purpose that may
/// be remembered without a session binding.
fn git_data(n: u8) -> Vec<u8> {
    [
        b"SSHSIG".to_vec(),
        s(b"git"),
        s(b""),
        s(b"sha512"),
        s(&[n; 64]),
    ]
    .concat()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// One role of a real program for the tests below, run as a copy of this
/// test binary with only this test (`--exact`). It signs [`git_data`] with
/// the key `LARSAL_E24_KEY` on Larsal's socket `LARSAL_E24_SOCK` and prints
/// `reply <first byte>` for each answer:
/// - `twice`: on one connection, then on a new one;
/// - `hold`: once, then after a line on stdin again on the same connection;
/// - `exec`: twice on one connection, then execs this binary as
///   `after-exec` with that connection as its stdin;
/// - `after-exec`: on a new connection, then on the one it was given;
/// - `lend`: once, then starts the program `LARSAL_E24_OTHER` as `inherited`
///   with that connection as its stdin, and waits for it to end;
/// - `inherited`: twice on the connection it was given;
/// - `hold-new`: once, then after a line on stdin on a new connection.
#[test]
fn e24_s09_child_program_role() {
    let Ok(role) = std::env::var("LARSAL_E24_ROLE") else {
        return;
    };
    let sock = PathBuf::from(std::env::var("LARSAL_E24_SOCK").unwrap());
    let key = unhex(&std::env::var("LARSAL_E24_KEY").unwrap());
    let request = sign_request(&key, &git_data(1));
    let say = |c: &mut Client| {
        let reply = c.call(&request);
        println!("reply {}", reply[0]);
        std::io::stdout().flush().unwrap();
    };
    match role.as_str() {
        "twice" => {
            say(&mut Client::at(&sock));
            say(&mut Client::at(&sock));
        }
        "hold" => {
            let mut c = Client::at(&sock);
            say(&mut c);
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).unwrap();
            say(&mut c);
        }
        "exec" => {
            use std::os::unix::process::CommandExt;
            let mut c = Client::at(&sock);
            say(&mut c);
            say(&mut c);
            let err = std::process::Command::new(std::env::current_exe().unwrap())
                .args(std::env::args_os().skip(1))
                .env("LARSAL_E24_ROLE", "after-exec")
                .stdin(std::process::Stdio::from(std::os::fd::OwnedFd::from(c.0)))
                .exec();
            panic!("exec: {err}");
        }
        "after-exec" => {
            use std::os::fd::AsFd;
            let fd = std::io::stdin().as_fd().try_clone_to_owned().unwrap();
            let mut c = Client(UnixStream::from(fd));
            c.0.set_read_timeout(Some(REPLY_WAIT)).unwrap();
            say(&mut Client::at(&sock));
            say(&mut c);
        }
        "lend" => {
            let mut c = Client::at(&sock);
            say(&mut c);
            let lent = c.0.try_clone().unwrap();
            let status = std::process::Command::new(std::env::var("LARSAL_E24_OTHER").unwrap())
                .args(std::env::args_os().skip(1))
                .env("LARSAL_E24_ROLE", "inherited")
                .stdin(std::process::Stdio::from(std::os::fd::OwnedFd::from(lent)))
                .status()
                .unwrap();
            assert!(status.success());
        }
        "inherited" => {
            use std::os::fd::AsFd;
            let fd = std::io::stdin().as_fd().try_clone_to_owned().unwrap();
            let mut c = Client(UnixStream::from(fd));
            c.0.set_read_timeout(Some(REPLY_WAIT)).unwrap();
            say(&mut c);
            say(&mut c);
        }
        "hold-new" => {
            say(&mut Client::at(&sock));
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).unwrap();
            say(&mut Client::at(&sock));
        }
        other => panic!("role {other}"),
    }
}

/// A copy of this test binary at `dir/name`; with `identifier`, re-signed
/// ad hoc with that signing identifier: other code, so another code
/// directory hash.
fn program_copy(dir: &Path, name: &str, identifier: Option<&str>) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    let path = dir.join(name);
    fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
    if let Some(id) = identifier {
        let signed = std::process::Command::new("/usr/bin/codesign")
            .args(["--force", "-s", "-", "--identifier", id])
            .arg(&path)
            .output()
            .unwrap();
        assert!(signed.status.success(), "{signed:?}");
    }
    path
}

/// Starts `program` in `role` against `app`'s socket with key `key`, its
/// stdin and stdout piped.
fn start_program(program: &Path, role: &str, app: &Larsal, key: &[u8]) -> std::process::Child {
    std::process::Command::new(program)
        .args([
            "--exact",
            "e24_s09_child_program_role",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LARSAL_E24_ROLE", role)
        .env("LARSAL_E24_SOCK", &app.sock)
        .env("LARSAL_E24_KEY", hex(key))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap()
}

/// The reply on a line the program printed. The test harness of the copy
/// prints its `test e24_s09_child_program_role ... ` first, without a line
/// end, so the first reply shares that line.
fn reply_in(line: &str) -> Option<u8> {
    let at = line.find("reply ")?;
    Some(line[at + "reply ".len()..].trim_end().parse().unwrap())
}

/// The next reply `program` printed.
fn next_reply(out: &mut impl std::io::BufRead) -> u8 {
    loop {
        let mut line = String::new();
        assert!(out.read_line(&mut line).unwrap() > 0, "the program ended");
        if let Some(n) = reply_in(&line) {
            return n;
        }
    }
}

/// Every reply a program printed, once it ended.
fn replies(child: std::process::Child) -> Vec<u8> {
    let out = child.wait_with_output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(reply_in)
        .collect()
}

/// Larsal's agent with an ordinary key approved Until Lock at each
/// question, and the folder for program copies.
fn identity_app(tag: &str) -> (Larsal, Vec<u8>, PathBuf) {
    let app = app(QUESTION_TIME);
    *app.asker.ordinary_answer.lock().unwrap() = Decision::AllowUntilLock;
    let plain = entry(
        3,
        "Plain",
        "",
        "",
        vec![att("k1", plain_k1()), settings_att(&s_att("k1"))],
    );
    let v = vault(vec![plain], vec![]);
    load(&app.keyring, &session(1, "V"), &v, 3).unwrap();
    let root =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("e24s09-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    (app, blob("k1"), root)
}

/// E24-S09 and E24-S10 (INT-06.E24.09, INT-06.E24.10, AT-KEY-09): two real
/// programs with one name, copies of this test binary with different code
/// (one re-signed ad hoc with another identifier), are asked apart. Allow
/// Until Lock for the first covers its own reconnect without a question and
/// never the other, whose question names the same program with other code.
/// The first program started again, while its old grant is still held, is
/// a new instance and is asked again; once all ended, their grants are
/// gone.
#[test]
fn e24_s09_s10_two_programs_with_one_name_and_a_restart_are_asked_apart() {
    let (app, k1, root) = identity_app("names");
    let a = program_copy(&root.join("a"), "prog", None);
    let b = program_copy(&root.join("b"), "prog", Some("app.larsal.test.other"));
    assert_eq!(
        replies(start_program(&a, "twice", &app, &k1)),
        [14, 14],
        "asked once, then its reconnect signs under the grant"
    );
    assert_eq!(app.asker.ordinary().len(), 1);
    assert_eq!(replies(start_program(&b, "twice", &app, &k1)), [14, 14]);
    let asked = app.asker.ordinary();
    assert_eq!(asked.len(), 2, "the other code is asked anew");
    assert_eq!((&*asked[0].program, &*asked[1].program), ("prog", "prog"));
    assert_ne!(
        asked[0].code, asked[1].code,
        "the code hint tells them apart"
    );
    assert!(
        asked[1].code.starts_with(
            "Code: app.larsal.test.other · Not signed by a known developer (ad hoc) · code "
        ),
        "{}",
        asked[1].code
    );
    assert_eq!(asked[0].kind, Kind::Approval);
    assert!(asked[0].until_lock);
    // Started again while the first instance's grant is still held: same
    // name, same code, another instance.
    assert_eq!(replies(start_program(&a, "twice", &app, &k1)), [14, 14]);
    assert_eq!(
        app.asker.ordinary().len(),
        3,
        "a restarted program is asked again"
    );
    assert!(
        app.keyring.grants().is_empty(),
        "ended instances keep no grant"
    );
    let _ = fs::remove_dir_all(&root);
}

/// E24-S09 (INT-06.E24.09, AT-KEY-09): a program that execs keeps its
/// process ID but is a new instance. Its grant signed twice on its
/// connection; after the exec, while that grant is still held, the new
/// image's own connection is asked anew, and the connection it was given
/// signs nothing and asks nothing.
#[test]
fn e24_s09_an_exec_ends_the_grant_and_the_new_image_is_asked_again() {
    let (app, k1, root) = identity_app("exec");
    let p = program_copy(&root.join("x"), "prog", None);
    assert_eq!(
        replies(start_program(&p, "exec", &app, &k1)),
        [14, 14, 14, 5]
    );
    assert_eq!(
        app.asker.ordinary().len(),
        2,
        "asked before the exec and after"
    );
    let _ = fs::remove_dir_all(&root);
}

/// E24-S09 (INT-06.E24.09, AT-KEY-09): a running program whose binary is
/// replaced on disk (another ad hoc signed copy renamed over it) no longer
/// has a verified identity. Its next request on the same connection signs
/// nothing and asks nothing, and its grant is gone; the replaced program
/// is asked anew.
#[test]
fn e24_s09_a_binary_replaced_on_disk_ends_the_grant() {
    let (app, k1, root) = identity_app("replaced");
    let p = program_copy(&root.join("r"), "prog", None);
    let other = program_copy(&root.join("r2"), "prog", Some("app.larsal.test.replaced"));
    let mut child = start_program(&p, "hold", &app, &k1);
    let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
    assert_eq!(next_reply(&mut out), 14);
    assert_eq!(app.keyring.grants().len(), 1);
    fs::rename(&other, &p).unwrap();
    child.stdin.take().unwrap().write_all(b"go\n").unwrap();
    assert_eq!(next_reply(&mut out), 5, "the replaced code signs nothing");
    assert!(child.wait().unwrap().success());
    assert_eq!(app.asker.ordinary().len(), 1, "and asks nothing");
    assert!(app.keyring.grants().is_empty());
    assert_eq!(replies(start_program(&p, "twice", &app, &k1)), [14, 14]);
    let asked = app.asker.ordinary();
    assert_eq!(asked.len(), 2, "the new code is asked anew");
    assert!(asked[1].code.starts_with("Code: app.larsal.test.replaced "));
    let _ = fs::remove_dir_all(&root);
}

/// E24-S09 (INT-06.E24.09, AT-KEY-09, lead ruling (A); Checker 1's probe
/// `c1_probe_lent_connection_to_another_program`): an approved program A
/// hands its open connection to another program C (other code, another
/// process) and stays alive while C signs twice on it. macOS names C, the
/// last process to enter a call on the connection, so C signs nothing and
/// is asked nothing: one question, A's. With Allow Until Lock (the probe) C
/// never signs under A's grant; with Allow Once C is never shown to the
/// user as A.
#[test]
fn e24_s09_a_connection_lent_to_another_program_is_refused() {
    let (app, k1, root) = identity_app("lent");
    let a = program_copy(&root.join("a"), "prog", None);
    let c = program_copy(&root.join("c"), "prog", Some("app.larsal.test.borrower"));
    for (round, answer) in [Decision::AllowUntilLock, Decision::AllowOnce]
        .into_iter()
        .enumerate()
    {
        *app.asker.ordinary_answer.lock().unwrap() = answer;
        let lender = std::process::Command::new(&a)
            .args([
                "--exact",
                "e24_s09_child_program_role",
                "--nocapture",
                "--test-threads",
                "1",
            ])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LARSAL_E24_ROLE", "lend")
            .env("LARSAL_E24_SOCK", &app.sock)
            .env("LARSAL_E24_KEY", hex(&k1))
            .env("LARSAL_E24_OTHER", &c)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let out = lender.wait_with_output().unwrap();
        assert!(out.status.success(), "{answer:?}: A and C ended well");
        let got: Vec<u8> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(reply_in)
            .collect();
        assert_eq!(
            got,
            [14, 5, 5],
            "{answer:?}: A signs; C on A's connection never"
        );
        assert_eq!(
            app.asker.ordinary().len(),
            round + 1,
            "{answer:?}: only A was asked"
        );
    }
    let _ = fs::remove_dir_all(&root);
}

/// E24-S09 (INT-06.E24.09, lead rulings (1) and (B); Checker 1's probe
/// `c1_probe_replaced_then_new_connection`): a running program whose file
/// is replaced on disk by other signed code asks again on a new connection.
/// macOS's dynamic validity check fails for the running code, so it signs
/// nothing and is asked nothing: never shown as the code now on disk.
#[test]
fn e24_s09_a_replaced_binary_on_a_new_connection_signs_nothing() {
    let (app, k1, root) = identity_app("replnew");
    let p = program_copy(&root.join("r"), "prog", None);
    let other = program_copy(&root.join("r2"), "prog", Some("app.larsal.test.replaced"));
    let mut child = start_program(&p, "hold-new", &app, &k1);
    let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
    assert_eq!(next_reply(&mut out), 14);
    fs::rename(&other, &p).unwrap();
    child.stdin.take().unwrap().write_all(b"go\n").unwrap();
    assert_eq!(next_reply(&mut out), 5, "the replaced code signs nothing");
    assert!(child.wait().unwrap().success());
    assert_eq!(app.asker.ordinary().len(), 1, "and is asked nothing");
    let _ = fs::remove_dir_all(&root);
}

// ------------------- E24-S3b round 3: one connection, more than one process

/// What a role got next on `s`: `<who> reply <first byte>`, `<who> closed`
/// at the end of the connection, or `<who> open` when nothing came in time.
fn got(who: &str, s: &mut UnixStream) -> String {
    let mut len = [0u8; 4];
    match s.read_exact(&mut len) {
        Ok(()) => {
            let mut msg = vec![0; u32::from_be_bytes(len) as usize];
            s.read_exact(&mut msg).unwrap();
            format!("{who} reply {}", msg[0])
        }
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            ) =>
        {
            format!("{who} closed")
        }
        Err(_) => format!("{who} open"),
    }
}

/// The roles of the tests below (lead ruling R3-5, Checker 1's round 2
/// probes), each run as a copy of this test binary with only this test
/// (`--exact`), against Larsal's socket `LARSAL_E24_SOCK` with the key
/// `LARSAL_E24_KEY` and the folder `LARSAL_E24_FLAGS`, where a file marks a
/// step. Each prints what it got ([`got`]). A copy of a connection goes to
/// another process only as its stdin (never stdout, where the harness
/// prints: a send on the socket).
/// - `partial`: A signs, then starts `LARSAL_E24_OTHER` as `partial-c` with
///   its connection, waits for its mark, sends its next whole request
///   (whose first byte completes C's), waits for C to end (`A done`) and
///   reads on;
/// - `partial-c`: writes its own sign request one byte short, marks
///   `partial` and reads its reply;
/// - `spawn` and `sandwich`: A writes R1 and, once its question shows
///   (`asked1`), starts itself as `writer-b` with the connection, which
///   writes a whole R2 (`bwrote`) and stays; with `sandwich` A then writes
///   R3; A answers the question (`go1`), reads R1's reply and reads on (10
///   s), then lets B go (`bgo`);
/// - `exec`: A writes R1 and, once its question shows, execs this binary as
///   `after-exec` with the connection as its stdin, which answers the
///   question (`go1`) and reads R1's reply.
#[test]
fn e24_s09_holder_role() {
    use std::os::fd::{AsFd, OwnedFd};
    use std::process::{Command, Stdio};
    let Ok(role) = std::env::var("LARSAL_E24_HOLDER") else {
        return;
    };
    let sock = PathBuf::from(std::env::var("LARSAL_E24_SOCK").unwrap());
    let key = unhex(&std::env::var("LARSAL_E24_KEY").unwrap());
    let flags = PathBuf::from(std::env::var("LARSAL_E24_FLAGS").unwrap());
    let framed = |n: u8| {
        let body = sign_request(&key, &git_data(n));
        [&(body.len() as u32).to_be_bytes()[..], &body].concat()
    };
    let mark = |name: &str| fs::write(flags.join(name), b"").unwrap();
    let wait = |name: &str| {
        let t0 = Instant::now();
        while !flags.join(name).exists() {
            assert!(t0.elapsed() < Duration::from_secs(60), "no {name}");
            thread::sleep(Duration::from_millis(2));
        }
    };
    let given = || {
        let fd = std::io::stdin().as_fd().try_clone_to_owned().unwrap();
        let s = UnixStream::from(fd);
        s.set_read_timeout(Some(REPLY_WAIT)).unwrap();
        s
    };
    let start_as = |as_role: &str, program: &Path, s: &UnixStream, out: Stdio| {
        Command::new(program)
            .args(std::env::args_os().skip(1))
            .env("LARSAL_E24_HOLDER", as_role)
            .stdin(Stdio::from(OwnedFd::from(s.try_clone().unwrap())))
            .stdout(out)
            .spawn()
            .unwrap()
    };
    let say = |line: String| {
        println!("{line}");
        std::io::stdout().flush().unwrap();
    };
    let me = std::env::current_exe().unwrap();
    match role.as_str() {
        "partial" => {
            let mut c = Client::at(&sock);
            say(format!(
                "A reply {}",
                c.call(&sign_request(&key, &git_data(1)))[0]
            ));
            let other = PathBuf::from(std::env::var("LARSAL_E24_OTHER").unwrap());
            let mut borrower = start_as("partial-c", other.as_path(), &c.0, Stdio::inherit());
            wait("partial");
            c.0.write_all(&framed(3)).unwrap();
            assert!(borrower.wait().unwrap().success());
            say("A done".to_owned());
            // macOS refuses a new timeout (EINVAL) on a socket whose peer
            // shut it down; the read then ends at once.
            let _ = c.0.set_read_timeout(Some(Duration::from_secs(10)));
            say(got("A", &mut c.0));
        }
        "partial-c" => {
            let mut s = given();
            let msg = framed(9);
            s.write_all(&msg[..msg.len() - 1]).unwrap();
            mark("partial");
            say(got("C", &mut s));
        }
        "spawn" | "sandwich" => {
            let mut c = Client::at(&sock);
            c.0.write_all(&framed(1)).unwrap();
            wait("asked1");
            let mut b = start_as("writer-b", me.as_path(), &c.0, Stdio::null());
            wait("bwrote");
            if role == "sandwich" {
                c.0.write_all(&framed(3)).unwrap();
            }
            mark("go1");
            say(got("A R1", &mut c.0));
            // macOS refuses a new timeout (EINVAL) on a socket whose peer
            // shut it down; the read then ends at once.
            let _ = c.0.set_read_timeout(Some(Duration::from_secs(10)));
            say(got("A", &mut c.0));
            mark("bgo");
            assert!(b.wait().unwrap().success());
        }
        "writer-b" => {
            let mut s = given();
            s.write_all(&framed(2)).unwrap();
            mark("bwrote");
            wait("bgo");
        }
        "exec" => {
            use std::os::unix::process::CommandExt;
            let mut c = Client::at(&sock);
            c.0.write_all(&framed(1)).unwrap();
            wait("asked1");
            let err = Command::new(&me)
                .args(std::env::args_os().skip(1))
                .env("LARSAL_E24_HOLDER", "after-exec")
                .stdin(Stdio::from(OwnedFd::from(c.0)))
                .exec();
            panic!("exec: {err}");
        }
        "after-exec" => {
            let mut s = given();
            mark("go1");
            say(got("A R1 after exec", &mut s));
        }
        other => panic!("role {other}"),
    }
}

/// Runs `program` as [`e24_s09_holder_role`]'s `role` against `sock` with
/// `key`, the folder `flags` and, for `partial`, the other program `other`:
/// the lines that say what each process got, in order.
fn holder(
    program: &Path,
    role: &str,
    sock: &Path,
    key: &[u8],
    flags: &Path,
    other: Option<&Path>,
) -> Vec<String> {
    fs::create_dir_all(flags).unwrap();
    let mut cmd = std::process::Command::new(program);
    cmd.args([
        "--exact",
        "e24_s09_holder_role",
        "--nocapture",
        "--test-threads",
        "1",
    ])
    .env_clear()
    .env("PATH", "/usr/bin:/bin")
    .env("LARSAL_E24_HOLDER", role)
    .env("LARSAL_E24_SOCK", sock)
    .env("LARSAL_E24_KEY", hex(key))
    .env("LARSAL_E24_FLAGS", flags)
    .stdin(std::process::Stdio::null());
    if let Some(other) = other {
        cmd.env("LARSAL_E24_OTHER", other);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{role}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim_start_matches("test e24_s09_holder_role ... "))
        .filter(|l| {
            [" reply ", " closed", " open", " done"]
                .iter()
                .any(|w| l.contains(w))
        })
        .map(str::to_owned)
        .collect()
}

/// A question that marks each time it is asked in `flags` (`asked<n>`) and
/// answers Allow Until Lock once `go<n>` is there (50 s at most). Its
/// cancel is ignored, so the late answer of a withdrawn question is too.
struct Gate {
    flags: PathBuf,
    asked: Mutex<usize>,
}

impl Asker for Gate {
    fn ask(&self, _q: &Question) -> Decision {
        let n = {
            let mut asked = self.asked.lock().unwrap();
            *asked += 1;
            *asked
        };
        fs::write(self.flags.join(format!("asked{n}")), b"").unwrap();
        let go = self.flags.join(format!("go{n}"));
        let t0 = Instant::now();
        while !go.exists() && t0.elapsed() < Duration::from_secs(50) {
            thread::sleep(Duration::from_millis(2));
        }
        Decision::AllowUntilLock
    }
    fn cancel(&self, _id: u64) {}
}

/// Larsal's agent with key k1 (an ordinary key) and a [`Gate`] in `flags`;
/// returns the socket, the keyring and the gate.
fn gated(flags: &Path) -> (Dir, OwnAgent, PathBuf, Arc<Keyring>, Arc<Gate>) {
    fs::create_dir_all(flags).unwrap();
    let dir = Dir::new("o");
    let keyring = Arc::new(Keyring::new());
    let gate = Arc::new(Gate {
        flags: flags.to_path_buf(),
        asked: Mutex::new(0),
    });
    let options = Options {
        socket: dir.join("Larsal/agent.sock"),
        question_time: QUESTION_TIME,
        relay: None,
    };
    let sock = options.socket.clone();
    let agent = OwnAgent::start(options, Arc::clone(&keyring), gate.clone()).unwrap();
    let plain = entry(
        3,
        "Plain",
        "",
        "",
        vec![att("k1", plain_k1()), settings_att(&s_att("k1"))],
    );
    load(&keyring, &session(1, "V"), &vault(vec![plain], vec![]), 3).unwrap();
    (dir, agent, sock, keyring, gate)
}

/// E24-S09 (INT-06.E24.09, lead rulings R3-2, R3-3 and R3-5; Checker 1's
/// "partial" row): an approved program A (Allow Until Lock) hands its open
/// connection to C (other code, another process), which writes its own git
/// sign request one byte short and reads; A then sends its next whole
/// request, whose first byte completes C's. In round 2 C's request signed on
/// A's grant (5 of 5). Now the token read alone at C's first byte names C
/// (R3-2), and A's other bytes wait while C's request is in flight (R3-3):
/// C gets 5, A's request is never answered and the connection closes. One
/// question in all, A's. 5 times.
#[test]
fn e24_s09_a_message_completed_by_the_lender_is_refused() {
    let (app, k1, root) = identity_app("partial");
    let a = program_copy(&root.join("a"), "prog", None);
    let c = program_copy(&root.join("c"), "prog", Some("app.larsal.test.borrower"));
    for round in 0..5 {
        let before = app.asker.ordinary().len();
        let flags = root.join(format!("flags{round}"));
        assert_eq!(
            holder(&a, "partial", &app.sock, &k1, &flags, Some(&c)),
            ["A reply 14", "C reply 5", "A done", "A closed"],
            "round {round}"
        );
        assert_eq!(
            app.asker.ordinary().len(),
            before + 1,
            "round {round}: A's question only"
        );
        app.keyring.revoke_all();
    }
    let _ = fs::remove_dir_all(&root);
}

/// E24-S09 and E24-S19 (INT-06.E24.09, INT-06.E24.19, lead rulings R3-3 and
/// R3-5; Checker 1's "spawn-pending" and "spawn-sandwich" rows): A writes R1
/// and, while its question shows, another process of the same program (as a
/// fork is) writes a whole R2 on A's connection and stays; in the sandwich A
/// then writes R3. In round 2 B's R2 signed on A's grant (4 of 5). Now a
/// byte waits while R1 is in flight: R1 gets 5 and the connection closes;
/// R2 and R3 are never answered. One question: it is answered (the gate
/// answers about 2 to 6 ms after B's write) or withdrawn (when Larsal's 50
/// ms tick comes first); both end in R1 5 and a close. 5 times each.
#[test]
fn e24_s09_another_process_writing_while_the_question_shows_ends_the_connection() {
    let root =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("e24s09-{}-spawn", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let a = program_copy(&root.join("a"), "prog", None);
    for role in ["spawn", "sandwich"] {
        for round in 0..5 {
            let flags = root.join(format!("{role}{round}"));
            let (_dir, agent, sock, _keyring, gate) = gated(&flags);
            assert_eq!(
                holder(&a, role, &sock, &blob("k1"), &flags, None),
                ["A R1 reply 5", "A closed"],
                "{role} {round}"
            );
            assert_eq!(
                *gate.asked.lock().unwrap(),
                1,
                "{role} {round}: one question"
            );
            agent.stop();
        }
    }
    let _ = fs::remove_dir_all(&root);
}

/// E24-S09 (INT-06.E24.09, lead ruling R3-5; Checker 1's "exec-pending"
/// row): A writes R1 and, while its question shows, execs itself (the same
/// process id, another process id version); the new image answers the
/// question (Allow Until Lock) and reads. The read after the answer names
/// the new image: 5, one question. 5 times.
#[test]
fn e24_s09_an_exec_while_the_question_shows_signs_nothing() {
    let root =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("e24s09-{}-xpend", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let a = program_copy(&root.join("a"), "prog", None);
    for round in 0..5 {
        let flags = root.join(format!("exec{round}"));
        let (_dir, agent, sock, _keyring, gate) = gated(&flags);
        assert_eq!(
            holder(&a, "exec", &sock, &blob("k1"), &flags, None),
            ["A R1 after exec reply 5"],
            "round {round}"
        );
        assert_eq!(
            *gate.asked.lock().unwrap(),
            1,
            "round {round}: one question"
        );
        agent.stop();
    }
    let _ = fs::remove_dir_all(&root);
}

/// LD-209: OpenSSH stores K2s's private scalar in 31 bytes. Larsal reads the
/// key plain and with its passphrase, loads it into Larsal's own agent,
/// which lists it, and signs with it there (upstream ssh-key refused it:
/// MI06-10 for the plain key, MI06-15 for the protected one).
#[test]
fn ld209_a_p256_key_with_a_31_byte_scalar_reads_adds_and_signs() {
    use larsal_crypto::base64::{Form, decode};
    let body: String = K2S.lines().filter(|l| !l.starts_with("-----")).collect();
    let raw = decode(Form::Padded, body).unwrap();
    let public = decode(Form::Padded, K2S_PUBLIC.split(' ').nth(1).unwrap()).unwrap();
    // The private part: the curve point, then the scalar as an `mpint`.
    let point = s(&public[39..104]);
    let at = raw.windows(point.len()).rposition(|w| w == point).unwrap() + point.len();
    assert_eq!(
        raw[at..at + 4],
        31u32.to_be_bytes(),
        "the test key's scalar"
    );

    let read = |file: &str, password: &str| {
        let key = SshKey::read(&keys().bytes(file))?;
        assert_eq!(key.public_blob(), &public[..], "{file}");
        assert_eq!(key.fingerprint(), K2S_FINGERPRINT, "{file}");
        key.unlock(&pass(password)).map(|_| ())
    };
    assert_eq!(
        [read("k2s", ""), read("k2se", PASS)],
        [Ok(()), Ok(())],
        "plain, and with its passphrase"
    );

    // The plain key through an entry: Larsal's agent holds and lists it.
    let app = app(QUESTION_TIME);
    let plain = entry(
        2,
        "Short",
        "",
        "",
        vec![
            att("id_ecdsa", keys().bytes("k2s")),
            settings_att(&s_att("id_ecdsa")),
        ],
    );
    let v = vault(vec![plain], vec![]);
    assert_eq!(load(&app.keyring, &session(1, "V"), &v, 2), Ok(()));
    let out = app.tool("ssh-add").arg("-l").output().unwrap();
    let listed = String::from_utf8(out.stdout).unwrap();
    assert!(
        listed.contains(&format!("{K2S_FINGERPRINT} short@app (ECDSA)")),
        "{listed}"
    );
    app.keyring.lock(1);

    // The protected key through an entry, asking first: Larsal's agent signs.
    let protected = entry(
        3,
        "Short asks",
        "",
        PASS,
        vec![
            att("id_ecdsa", keys().bytes("k2se")),
            settings_att(&Settings {
                confirm: true,
                ..s_att("id_ecdsa")
            }),
        ],
    );
    let v = vault(vec![protected], vec![]);
    assert_eq!(load(&app.keyring, &session(2, "V"), &v, 3), Ok(()));
    app.asker.answer(Some(true));
    assert!(keygen_sign(&app, "k2s"), "Allow Once signs");
    assert!(
        keygen_verify(&app, "k2s", "short@app"),
        "a valid P-256 signature"
    );
}

// ------------------------------------------------- E24-S2: New SSH Key

/// INT-06.E24.06 with ruling (3): `ssh-keygen` reads the new private key
/// through a pipe, never a file. `-f /dev/stdin` is refused on this Mac (a
/// pipe reports mode 0660: "bad permissions"), so the key goes through a
/// named pipe (`mkfifo -m 600` in this test's own 0700 folder) that a writer
/// thread serves on each open: `ssh-keygen` opens it as it would a file
/// (several times for `-l`), and nothing on disk ever holds the key. Each
/// open gets a pipe of its own: once a reader is there, and before the key
/// goes out, a new named pipe takes the name, so that reader is the only one
/// its pipe ever has and it reads one whole key, then the end of file. A
/// pipe served again while its reader was still open took a second key, and
/// what a reader that stopped early left in it went to the next open, which
/// then began inside a key: `-l`'s open that reads the comment met that once
/// in 20 runs and printed "no comment" (E24-S3b round 2, ruling (H)).
/// Returns (the `/dev/stdin` refusal, the `-y` line, the `-l` line).
fn keygen_reads(private: &[u8]) -> (String, String, String) {
    let dir = Dir::new("w");
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).unwrap();
    // Never panics: a panic inside the scope below would wait for the writer.
    let keygen = |args: &[&str], input: Option<&[u8]>| {
        let mut cmd = tool("ssh-keygen", &dir.0);
        cmd.args(args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if input.is_some() {
            cmd.stdin(std::process::Stdio::piped());
        }
        let Ok(mut child) = cmd.spawn() else {
            return (false, String::new(), "ssh-keygen did not start".to_owned());
        };
        if let (Some(bytes), Some(mut stdin)) = (input, child.stdin.take()) {
            // A refusal can close the pipe before it is read.
            let _ = stdin.write_all(bytes);
        }
        let text = |b: &[u8]| String::from_utf8_lossy(b).trim_end().to_owned();
        match child.wait_with_output() {
            Ok(out) => (out.status.success(), text(&out.stdout), text(&out.stderr)),
            Err(e) => (false, String::new(), e.to_string()),
        }
    };
    let (piped, _, refused) = keygen(&["-y", "-f", "/dev/stdin"], Some(private));
    assert!(!piped && refused.contains("bad permissions"), "{refused}");
    let made = tool("mkfifo", &dir.0).args(["-m", "600", "k"]).status();
    assert!(made.unwrap().success());
    let fifo = dir.join("k");
    let stop = AtomicBool::new(false);
    let (y, l, (opens, fresh)) = thread::scope(|s| {
        let writer = s.spawn(|| {
            let (mut opens, mut fresh) = (0, true);
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                // Waits for a reader; a reader that stops early is fine.
                if let Ok(mut f) = fs::OpenOptions::new().write(true).open(&fifo) {
                    // The next open meets a new pipe, never this one.
                    let next = tool("mkfifo", &dir.0).args(["-m", "600", "n"]).status();
                    fresh &=
                        next.is_ok_and(|x| x.success()) && fs::rename(dir.join("n"), &fifo).is_ok();
                    let _ = f.write_all(private);
                    opens += 1;
                }
            }
            (opens, fresh)
        });
        let y = keygen(&["-y", "-f", "k"], None);
        let l = keygen(&["-l", "-f", "k"], None);
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        // The writer may wait in open(2) for a reader: an open for reading
        // and writing never waits, and lets it go round once more and stop.
        let release = fs::OpenOptions::new().read(true).write(true).open(&fifo);
        let opens = writer.join().unwrap();
        drop(release);
        (y, l, opens)
    });
    let meta = fs::symlink_metadata(&fifo).unwrap();
    let kept = (meta.file_type().is_fifo(), meta.len(), meta.mode() & 0o777);
    assert_eq!(kept, (true, 0, 0o600), "the named pipe, empty");
    fs::remove_file(&fifo).unwrap();
    assert!(
        fs::read_dir(&dir.0).unwrap().next().is_none(),
        "nothing else"
    );
    assert!(fresh, "a new named pipe for each open");
    assert!(y.0 && l.0, "{y:?} {l:?}");
    eprintln!("  named pipe k: {opens} opens served, each by a pipe of its own, then removed");
    let refused = refused.lines().last().unwrap_or_default().to_owned();
    (refused, y.1, l.1)
}

#[test]
fn e24_s06_ssh_keygen_reads_each_new_key_and_shows_what_larsal_shows() {
    for kind in NewKeyKind::ALL {
        let key = new_key(kind, "e24@demo").unwrap();
        eprintln!("E24-S06 {}", kind.label());
        eprintln!("  larsal: {} | {}", key.public_line(), key.fingerprint());
        let (refused, y, l) = keygen_reads(key.private().expose());
        eprintln!("  $ ssh-keygen -y -f /dev/stdin  (key piped): {refused}");
        eprintln!("  $ ssh-keygen -y -f k  (named pipe 0600, folder 0700): {y}");
        eprintln!("  $ ssh-keygen -l -f k: {l}");
        assert_eq!(y, key.public_line(), "{kind:?}: the same public key");
        let mut parts = l.split(' ');
        let bits = parts.next().unwrap();
        assert_eq!(parts.next(), Some(key.fingerprint()), "{kind:?}");
        assert_eq!(parts.next(), Some("e24@demo"), "{kind:?}");
        let (size, name) = match kind {
            NewKeyKind::Ed25519 => ("256", "(ED25519)"),
            NewKeyKind::EcdsaP256 => ("256", "(ECDSA)"),
            NewKeyKind::EcdsaP384 => ("384", "(ECDSA)"),
            NewKeyKind::EcdsaP521 => ("521", "(ECDSA)"),
            NewKeyKind::Rsa3072 => ("3072", "(RSA)"),
            NewKeyKind::Rsa4096 => ("4096", "(RSA)"),
        };
        assert_eq!((bits, parts.next()), (size, Some(name)), "{kind:?}");
    }
}

/// INT-06.E24.06: each new key, as New SSH Key adds it to an entry, goes to
/// Larsal's own agent (LD-385) through E9's path (INT-06.4 on the settings it wrote, the test
/// that offers "Load into SSH Agent"; then INT-06.27's read, unlock and
/// `Keyring::load`) and signs in to a loopback `sshd` that lets in only its
/// public line; with the agent empty, the same `ssh` is refused. No private
/// key file is written.
#[test]
fn e24_s06_each_new_key_signs_in_to_a_loopback_sshd_through_the_agent() {
    for kind in NewKeyKind::ALL {
        let key = new_key(kind, "e24@demo").unwrap();
        let (line, fingerprint) = (key.public_line().to_owned(), key.fingerprint().to_owned());
        let mut e = entry(9, "New key", "", "", vec![]);
        e.attachments = new_key_files(key)
            .into_iter()
            .map(|(name, data)| Attachment {
                name,
                data: Arc::new(data),
            })
            .collect();
        let v = vault(vec![e], vec![]);
        let app = app(QUESTION_TIME);
        let sshd = Sshd::start(&format!("{line}\n"));
        let dir = &app.dir;
        let mut host = sshd.host_key_line.split(' ');
        let (t, b64) = (host.next().unwrap(), host.next().unwrap());
        fs::write(
            dir.join("ssh_known"),
            format!("[127.0.0.1]:{} {t} {b64}\n", sshd.port),
        )
        .unwrap();
        // As t53_t57: a throwaway config, no identity files, never ~/.ssh.
        fs::write(
            dir.join("ssh_config"),
            format!(
                "Host *\n  BatchMode yes\n  UserKnownHostsFile {d}/ssh_known\n  \
                 GlobalKnownHostsFile /dev/null\n  IdentityAgent \"{sock}\"\n",
                d = dir.0.display(),
                sock = app.sock.display()
            ),
        )
        .unwrap();
        let ssh = || {
            let mut cmd = tool("ssh", &dir.0);
            cmd.args(["-F", "ssh_config", "-o", "IdentityFile=none"]);
            cmd
        };
        let (got, log) = sshd.sign_in(ssh(), &fingerprint);
        assert_eq!(
            got,
            Some(false),
            "{kind:?}: the agent is empty, no sign-in\n{log}"
        );
        assert!(
            has_ssh_key(&v, e_of(&v, 9)).is_some(),
            "{kind:?}: INT-06.4, the entry has an SSH key"
        );
        assert_eq!(
            load(&app.keyring, &session(1, "V"), &v, 9),
            Ok(()),
            "{kind:?}"
        );
        let listed = app.tool("ssh-add").arg("-l").output().unwrap();
        let listed = String::from_utf8(listed.stdout).unwrap();
        assert!(
            listed.contains(&format!("{fingerprint} e24@demo")),
            "{listed}"
        );
        let (got, log) = sshd.sign_in(ssh(), &fingerprint);
        assert_eq!(
            got,
            Some(true),
            "{kind:?}: ssh signs in through the agent\n{log}"
        );
        eprintln!("E24-S06 {}: signed in, {fingerprint}", kind.label());
        for d in [&dir.0] {
            for f in fs::read_dir(d).unwrap() {
                let bytes = fs::read(f.unwrap().path()).unwrap_or_default();
                assert!(
                    !String::from_utf8_lossy(&bytes).contains("PRIVATE KEY"),
                    "{kind:?}: a private key file"
                );
            }
        }
    }
}

// ------------------------------------------------- E24-S3a: one agent

/// A sign request with `flags`.
fn sign_request_flags(blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
    [&[13u8][..], &s(blob), &s(data), &flags.to_be_bytes()].concat()
}

/// Takes one SSH `string` off the front of `rest`.
fn take(rest: &mut &[u8]) -> Vec<u8> {
    let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
    let out = rest[4..4 + len].to_vec();
    *rest = &rest[4 + len..];
    out
}

/// The algorithm name and the signature of a sign response (14).
fn signature(reply: &[u8]) -> (String, Vec<u8>) {
    assert_eq!(reply[0], 14, "a signature");
    let mut rest = &reply[1..];
    let blob = take(&mut rest);
    let mut rest = &blob[..];
    let name = String::from_utf8(take(&mut rest)).unwrap();
    (name, take(&mut rest))
}

/// The public blob of a public key line.
fn line_blob(line: &str) -> Vec<u8> {
    use larsal_crypto::base64::{Form, decode};
    decode(Form::Padded, line.split(' ').nth(1).unwrap()).unwrap()
}

/// Every management message Larsal's agent refuses (INT-06.E24.18), with a
/// well-formed body: the adds (17, 25) carry an Ed25519 key, the smartcard
/// messages (20, 21, 26) name a library, lock and unlock (22, 23) carry a
/// password; then the `query` extension, an unknown one, an unknown message.
fn refused_messages() -> Vec<(u8, Vec<u8>)> {
    let key = [
        s(b"ssh-ed25519"),
        s(&[7; 32]),
        s(&[9; 64]),
        s(b"injected@elsewhere"),
    ]
    .concat();
    let lib = [s(b"/tmp/provider.dylib"), s(b"0000")].concat();
    let life = [&[1u8][..], &60u32.to_be_bytes()].concat();
    vec![
        (17, [&[17u8][..], &key].concat()),
        (25, [&[25u8][..], &key, &life].concat()),
        (20, [&[20u8][..], &lib].concat()),
        (21, [&[21u8][..], &lib].concat()),
        (26, [&[26u8][..], &lib, &life].concat()),
        (22, [&[22u8][..], &s(b"pw")].concat()),
        (23, [&[23u8][..], &s(b"pw")].concat()),
        (27, [&[27u8][..], &s(b"query")].concat()),
        (
            27,
            [&[27u8][..], &s(b"unknown@elsewhere"), &s(b"x")].concat(),
        ),
        (99, vec![99]),
    ]
}

/// E24-S18, AT-KEY-12 (INT-06.E24.18): against an isolated Larsal socket,
/// the adds, the smartcard add and remove, lock and unlock, the `query`
/// extension, an unknown extension and an unknown message get failure and
/// change nothing; remove one and remove all act on Larsal's loaded keys
/// only (a key Larsal does not hold: failure).
#[test]
fn e24_s18_at_key_12_management_messages_fail_with_no_side_effect() {
    let app = app(QUESTION_TIME);
    let e3 = entry(
        3,
        "File key",
        "",
        "",
        vec![att("k2", keys().bytes("k2")), settings_att(&s_att("k2"))],
    );
    let v = vault(
        vec![
            e1(Settings {
                confirm: true,
                ..s_att("id_ed25519")
            }),
            e3,
        ],
        vec![],
    );
    load(&app.keyring, &session(1, "V"), &v, 1).unwrap();
    load(&app.keyring, &session(1, "V"), &v, 3).unwrap();
    let mut c = app.client();
    let before = identities(&c.call(&[11]));
    assert_eq!(before.len(), 2);
    for (kind, body) in refused_messages() {
        assert_eq!(c.call(&body), [5], "message {kind}");
        assert_eq!(identities(&c.call(&[11])), before, "message {kind}");
    }
    assert!(app.asker.asked().is_empty());
    assert_eq!(c.call(&[&[18u8][..], &s(&unrelated_blob())].concat()), [5]);
    assert_eq!(identities(&c.call(&[11])), before);
    assert_eq!(c.call(&[&[18u8][..], &s(&blob("k2"))].concat()), [6]);
    assert!(!app.keyring.is_loaded(&blob("k2")));
    assert_eq!(c.call(&[19]), [6]);
    assert!(identities(&c.call(&[11])).is_empty());
    assert!(!app.keyring.is_loaded(&blob("k1")));
}

/// E24-S17, AT-KEY-12 (INT-06.E24.17, RFC 8332): through Larsal's socket an
/// RSA key signs with rsa-sha2-256 for flag 2 and rsa-sha2-512 for flag 4
/// only; no flag (SHA-1 `ssh-rsa`), both flags and unknown flags get
/// failure; the other types take no flag.
#[test]
fn e24_s17_at_key_12_rsa_flags_through_larsals_socket() {
    let app = app(QUESTION_TIME);
    let e = |n: u8, f: &str| {
        entry(
            n,
            f,
            "",
            "",
            vec![att(f, keys().bytes(f)), settings_att(&s_att(f))],
        )
    };
    let v = vault(vec![e(3, "kr"), e(4, "k2")], vec![]);
    load(&app.keyring, &session(1, "V"), &v, 3).unwrap();
    load(&app.keyring, &session(1, "V"), &v, 4).unwrap();
    let mut c = app.client();
    let (kr, k2) = (blob("kr"), blob("k2"));
    for (flags, name) in [(2, "rsa-sha2-256"), (4, "rsa-sha2-512")] {
        let (got, sig) = signature(&c.call(&sign_request_flags(&kr, b"x", flags)));
        assert_eq!((got.as_str(), sig.len()), (name, 384), "{flags}");
    }
    for flags in [0, 1, 6, 8, 10, 3, u32::MAX] {
        assert_eq!(
            c.call(&sign_request_flags(&kr, b"x", flags)),
            [5],
            "RSA {flags}"
        );
    }
    for flags in [1, 2, 4] {
        assert_eq!(
            c.call(&sign_request_flags(&k2, b"x", flags)),
            [5],
            "P-256 {flags}"
        );
    }
    assert_eq!(
        signature(&c.call(&sign_request(&k2, b"x"))).0,
        "ecdsa-sha2-nistp256"
    );
}

/// E24-S17 (INT-06.E24.17, INT-06.E24.29): a key on a security key is not
/// loaded until a reviewed backend exists (E24-S3d): the exact message, no
/// key held, no library loaded, and a sign request for it gets failure.
#[test]
fn e24_s17_a_security_key_needs_a_reviewed_backend() {
    let app = app(QUESTION_TIME);
    for (n, bytes) in [(5u8, sk_ed25519()), (6, sk_ecdsa())] {
        let e = entry(
            n,
            "Security key",
            "",
            "",
            vec![att("sk", bytes.clone()), settings_att(&s_att("sk"))],
        );
        let v = vault(vec![e], vec![]);
        let err = load(&app.keyring, &session(1, "V"), &v, n).unwrap_err();
        assert_eq!(err, Error::NeedsBackend);
        assert_eq!(
            err.message(&Names::default()),
            "Key type needs a reviewed signing backend"
        );
        let blob = SshKey::read(&bytes).unwrap().public_blob().to_vec();
        assert!(!app.keyring.is_loaded(&blob));
        assert_eq!(app.client().call(&sign_request(&blob, b"x")), [5]);
    }
    assert!(app.listed().is_empty());
}

/// E24-S08 and E24-S15 (INT-06.E24.08, INT-06.E24.15): once the vault
/// locks, Larsal's agent lists nothing and signs nothing, and asks nothing
/// (no question, nothing that would unlock); after a new unlock the asking
/// key asks again.
#[test]
fn e24_s08_s15_a_locked_vault_lists_nothing_signs_nothing_and_asks_nothing() {
    let app = app(QUESTION_TIME);
    let e3 = entry(
        3,
        "File key",
        "",
        "",
        vec![att("k2", keys().bytes("k2")), settings_att(&s_att("k2"))],
    );
    let v = vault(
        vec![
            e1(Settings {
                confirm: true,
                ..s_att("id_ed25519")
            }),
            e3,
        ],
        vec![],
    );
    load(&app.keyring, &session(1, "V"), &v, 1).unwrap();
    load(&app.keyring, &session(1, "V"), &v, 3).unwrap();
    assert_eq!(app.listed().len(), 2);
    app.keyring.lock(1);
    let mut c = app.client();
    assert!(identities(&c.call(&[11])).is_empty());
    for b in [blob("k1"), blob("k2")] {
        assert_eq!(c.call(&sign_request(&b, b"x")), [5]);
    }
    assert!(app.asker.asked().is_empty(), "no question while locked");
    load(&app.keyring, &session(2, "V"), &v, 1).unwrap();
    app.asker.answer(Some(true));
    assert_eq!(c.call(&sign_request(&blob("k1"), b"x"))[0], 14);
    assert_eq!(app.asker.asked().len(), 1, "a new unlock asks again");
}

/// The child process `e24_s07_s18_no_connection_reaches_another_agent`
/// starts.
const CHILD: &str = "e24_s07_s18_child_serves_every_key_with_a_decoy_as_ssh_auth_sock";

/// E24-S07, E24-S18 (INT-06.E24.07, INT-06.E24.18, LD-385): in a process
/// whose SSH_AUTH_SOCK is a decoy agent holding an unrelated key, Larsal's
/// agent serves an unlocked vault's ordinary and asking keys of every type
/// (list through `ssh-add`, sign, the refused messages, remove one, remove
/// all, the lock, the turn-off) and never connects to the decoy: nothing
/// forwarded, nothing added there, its key never listed, nothing of it
/// removed.
#[test]
fn e24_s07_s18_no_connection_reaches_another_agent() {
    let dir = Dir::new("o");
    let decoy = Decoy::start(&dir.join("decoy.sock"));
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &dir.0)
        .env("SSH_AUTH_SOCK", &decoy.path)
        .env("LARSAL_E24_CHILD_DIR", &dir.0)
        .args(["--exact", CHILD, "--include-ignored", "--test-threads", "1"])
        .arg("--nocapture")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    eprintln!("{text}");
    assert!(
        out.status.success() && text.contains("1 passed"),
        "the child run"
    );
    assert_eq!(decoy.connections(), 0, "nothing reached the decoy");
    assert!(decoy.messages().is_empty());
    let kept = identities(&call(&decoy.path, &[11]));
    assert_eq!(kept, [(unrelated_blob(), "unrelated@elsewhere".to_owned())]);
    assert_eq!(decoy.connections(), 1, "this test's own look");
}

#[test]
#[ignore = "run by e24_s07_s18_no_connection_reaches_another_agent in a child process"]
fn e24_s07_s18_child_serves_every_key_with_a_decoy_as_ssh_auth_sock() {
    let Some(dir) = std::env::var_os("LARSAL_E24_CHILD_DIR").map(PathBuf::from) else {
        return;
    };
    let decoy = dir.join("decoy.sock");
    assert_eq!(
        std::env::var_os("SSH_AUTH_SOCK"),
        Some(decoy.into_os_string())
    );
    let keyring = Arc::new(Keyring::new());
    let asker = Arc::new(Script::default());
    let sock = dir.join("Larsal/agent.sock");
    let options = Options {
        socket: sock.clone(),
        question_time: QUESTION_TIME,
        relay: None,
    };
    let agent = OwnAgent::start(options, Arc::clone(&keyring), asker.clone()).unwrap();
    // K1 asks first; one ordinary key of each other kind New SSH Key makes.
    let mut entries = vec![entry(
        1,
        "Asks",
        "",
        "",
        vec![
            att("k1", K1.as_bytes().to_vec()),
            settings_att(&Settings {
                confirm: true,
                ..s_att("k1")
            }),
        ],
    )];
    let mut keys_held = vec![(
        SshKey::read(K1.as_bytes()).unwrap().public_blob().to_vec(),
        0,
    )];
    for (n, kind) in [
        NewKeyKind::EcdsaP256,
        NewKeyKind::EcdsaP384,
        NewKeyKind::EcdsaP521,
        NewKeyKind::Rsa3072,
    ]
    .into_iter()
    .enumerate()
    {
        let key = new_key(kind, &format!("child{n}@demo")).unwrap();
        let flags = if kind == NewKeyKind::Rsa3072 { 2 } else { 0 };
        keys_held.push((line_blob(key.public_line()), flags));
        entries.push(entry(
            10 + n as u8,
            "Ordinary",
            "",
            "",
            vec![
                att("id", key.private().expose().to_vec()),
                settings_att(&s_att("id")),
            ],
        ));
    }
    let v = vault(entries, vec![]);
    let refused = keyring.add_on_unlock(&session(1, "V"), &v, &dir, &AtomicBool::new(false));
    assert!(refused.is_empty(), "{refused:?}");
    let listed = tool("ssh-add", &dir)
        .env("SSH_AUTH_SOCK", &sock)
        .arg("-l")
        .output()
        .unwrap();
    let listed = String::from_utf8(listed.stdout).unwrap();
    assert_eq!(listed.lines().count(), 5, "{listed}");
    assert!(
        !listed.contains(K2S_FINGERPRINT),
        "the decoy's key: {listed}"
    );
    let held = identities(&call(&sock, &[11]));
    assert_eq!(held.len(), 5);
    assert!(held.iter().all(|(b, _)| *b != unrelated_blob()));
    asker.answer(Some(true));
    for (blob, flags) in &keys_held {
        let reply = call(&sock, &sign_request_flags(blob, b"x", *flags));
        assert_eq!(reply[0], 14, "{flags}");
    }
    assert_eq!(asker.asked().len(), 1, "only the asking key asked");
    for (kind, body) in refused_messages() {
        assert_eq!(call(&sock, &body), [5], "message {kind}");
    }
    assert_eq!(identities(&call(&sock, &[11])).len(), 5);
    assert_eq!(
        call(&sock, &[&[18u8][..], &s(&keys_held[1].0)].concat()),
        [6]
    );
    assert_eq!(call(&sock, &[19]), [6]);
    assert!(identities(&call(&sock, &[11])).is_empty());
    keyring.add_on_unlock(&session(2, "V"), &v, &dir, &AtomicBool::new(false));
    assert_eq!(identities(&call(&sock, &[11])).len(), 5);
    keyring.lock(2);
    assert!(identities(&call(&sock, &[11])).is_empty());
    keyring.add_on_unlock(&session(3, "V"), &v, &dir, &AtomicBool::new(false));
    keyring.turn_off();
    assert!(identities(&call(&sock, &[11])).is_empty());
    agent.stop();
}

/// DER of an ECDSA signature, SEQUENCE { INTEGER r, INTEGER s }, from the
/// SSH form: two `mpint`s, already minimal two's complement.
fn der_ecdsa(ssh_sig: &[u8]) -> Vec<u8> {
    let mut rest = ssh_sig;
    let (r, s_) = (take(&mut rest), take(&mut rest));
    let int = |v: &[u8]| [&[2u8, v.len() as u8][..], v].concat();
    let body = [int(&r), int(&s_)].concat();
    let len = if body.len() < 128 {
        vec![body.len() as u8]
    } else {
        vec![0x81, body.len() as u8]
    };
    [&[0x30u8][..], &len, &body].concat()
}

/// `openssl dgst -<hash> -verify` of `sig` over `data` with `pem`.
fn openssl_verifies(dir: &Path, hash: &str, pem: &str, sig: &[u8], data: &[u8]) -> bool {
    fs::write(dir.join("v.pem"), pem).unwrap();
    fs::write(dir.join("v.sig"), sig).unwrap();
    fs::write(dir.join("v.data"), data).unwrap();
    let out = tool("openssl", dir)
        .args([
            "dgst",
            hash,
            "-verify",
            "v.pem",
            "-signature",
            "v.sig",
            "v.data",
        ])
        .output()
        .unwrap();
    out.status.success() && String::from_utf8_lossy(&out.stdout).contains("Verified OK")
}

/// E24-S17, AT-KEY-12 (INT-06.E24.17): one key of each type and size, made
/// by New SSH Key or imported from `ssh-keygen`, in Larsal's agent: each
/// signs in to a loopback `sshd` that lets in only that key, through
/// Larsal's socket (RSA once with rsa-sha2-256 and once with rsa-sha2-512),
/// with a decoy agent as `ssh`'s SSH_AUTH_SOCK that nobody reaches. A
/// signature through the same socket checks independently: `openssl`
/// against the public key `ssh-keygen -e` exports (ECDSA, RSA; a changed
/// byte fails), `ssh-keygen -Y verify` for Ed25519 (this Mac's LibreSSL
/// 3.3.6 has no Ed25519: `ssh-keygen -e` refuses the type).
#[test]
fn e24_s17_at_key_12_each_type_and_size_signs_in_and_checks_independently() {
    let app = app(QUESTION_TIME);
    let decoy = Decoy::start(&app.dir.join("decoy.sock"));
    let mut made: Vec<(String, Vec<u8>, String)> = Vec::new();
    for kind in NewKeyKind::ALL {
        let key = new_key(kind, "e24@demo").unwrap();
        let name = format!("new-{}", kind.label().replace(' ', "-"));
        made.push((
            name,
            key.private().expose().to_vec(),
            key.public_line().to_owned(),
        ));
    }
    for file in ["k1", "k2", "k384", "k521", "kr2", "kr"] {
        let line = fs::read_to_string(keys().path(&format!("{file}.pub"))).unwrap();
        made.push((
            format!("imported-{file}"),
            keys().bytes(file),
            line.trim_end().to_owned(),
        ));
    }
    let entries = made
        .iter()
        .enumerate()
        .map(|(n, (_, private, _))| {
            entry(
                20 + n as u8,
                "Key",
                "",
                "",
                vec![att("id", private.clone()), settings_att(&s_att("id"))],
            )
        })
        .collect();
    let v = vault(entries, vec![]);
    for n in 0..made.len() {
        load(&app.keyring, &session(1, "V"), &v, 20 + n as u8).unwrap();
    }
    assert_eq!(app.listed().len(), made.len());
    let sshd = Sshd::start(&format!("{}\n", made[0].2));
    let mut host = sshd.host_key_line.split(' ');
    let (t, b64) = (host.next().unwrap(), host.next().unwrap());
    fs::write(
        app.dir.join("ssh_known"),
        format!("[127.0.0.1]:{} {t} {b64}\n", sshd.port),
    )
    .unwrap();
    fs::write(
        app.dir.join("ssh_config"),
        format!(
            "Host *\n  BatchMode yes\n  UserKnownHostsFile {d}/ssh_known\n  \
             GlobalKnownHostsFile /dev/null\n  IdentityAgent \"{sock}\"\n  IdentitiesOnly yes\n",
            d = app.dir.0.display(),
            sock = app.sock.display()
        ),
    )
    .unwrap();
    // `ssh`'s own log (-v) comes back for the failure message.
    let ssh = |name: &str, algorithm: &str| {
        let mut cmd = tool("ssh", &app.dir.0);
        cmd.env("SSH_AUTH_SOCK", &decoy.path)
            .args(["-v", "-F", "ssh_config", "-i", &format!("{name}.pub")])
            .args(["-o", &format!("PubkeyAcceptedAlgorithms={algorithm}")]);
        cmd
    };
    let data = b"E24-S17 demo data".to_vec();
    for (name, private, line) in &made {
        fs::write(app.dir.join(&format!("{name}.pub")), format!("{line}\n")).unwrap();
        sshd.authorize(&format!("{line}\n"));
        let kind = line.split(' ').next().unwrap();
        let blob = line_blob(line);
        let fingerprint = SshKey::read(private).unwrap().fingerprint().to_owned();
        let (algorithms, flags): (&[&str], &[u32]) = match kind {
            "ssh-rsa" => (&["rsa-sha2-256", "rsa-sha2-512"], &[2, 4]),
            _ => (&[kind][..], &[0][..]),
        };
        for algorithm in algorithms {
            let (got, log) = sshd.sign_in(ssh(name, algorithm), &fingerprint);
            assert_eq!(got, Some(true), "{name} {algorithm}: no sign-in\n{log}");
        }
        sshd.authorize("");
        let (got, log) = sshd.sign_in(ssh(name, algorithms[0]), &fingerprint);
        assert_eq!(got, Some(false), "{name}: let in without its key\n{log}");
        let checked = if kind == "ssh-ed25519" {
            fs::write(app.dir.join("data"), &data).unwrap();
            let _ = fs::remove_file(app.dir.join("data.sig"));
            let signed = run(app.tool("ssh-keygen").args([
                "-Y",
                "sign",
                "-n",
                "file",
                "-f",
                &format!("{name}.pub"),
                "data",
            ]));
            fs::write(app.dir.join("signers"), format!("demo {line}\n")).unwrap();
            let mut verify = tool("ssh-keygen", &app.dir.0);
            verify
                .args(["-Y", "verify", "-f", "signers", "-I", "demo", "-n", "file"])
                .args(["-s", "data.sig"])
                .stdin(fs::File::open(app.dir.join("data")).unwrap());
            assert!(signed && run(&mut verify), "{name}: ssh-keygen -Y verify");
            "ssh-keygen -Y verify".to_owned()
        } else {
            let out = tool("ssh-keygen", &app.dir.0)
                .args(["-e", "-m", "PKCS8", "-f", &format!("{name}.pub")])
                .output()
                .unwrap();
            assert!(out.status.success(), "{name}: ssh-keygen -e");
            let pem = String::from_utf8(out.stdout).unwrap();
            for flag in flags {
                let reply = call(&app.sock, &sign_request_flags(&blob, &data, *flag));
                let (got, sig) = signature(&reply);
                let (sig, hash) = match got.as_str() {
                    "rsa-sha2-256" => (sig, "-sha256"),
                    "rsa-sha2-512" => (sig, "-sha512"),
                    "ecdsa-sha2-nistp256" => (der_ecdsa(&sig), "-sha256"),
                    "ecdsa-sha2-nistp384" => (der_ecdsa(&sig), "-sha384"),
                    "ecdsa-sha2-nistp521" => (der_ecdsa(&sig), "-sha512"),
                    other => panic!("{name}: {other}"),
                };
                assert!(
                    openssl_verifies(&app.dir.0, hash, &pem, &sig, &data),
                    "{name} {got}: openssl"
                );
                let mut changed = data.clone();
                changed[0] ^= 1;
                assert!(
                    !openssl_verifies(&app.dir.0, hash, &pem, &sig, &changed),
                    "{name} {got}: openssl accepts changed data"
                );
            }
            "openssl dgst -verify".to_owned()
        };
        eprintln!("E24-S17 {name} ({kind}): signed in with {algorithms:?}; checked by {checked}");
    }
    assert_eq!(decoy.connections(), 0, "ssh never used the decoy");
}

/// E24-S3c ruling R2: the signer class comes from a code requirement check
/// (`anchor apple`, a Developer ID), never from the signing identifier. A
/// look-alike, this test binary signed ad hoc as `com.apple.ssh-keygen`, is
/// "Not signed by a known developer (ad hoc)" and never called verified;
/// `/usr/bin/ssh-keygen` itself is an "Apple system program", verified.
/// The path is a hint line of its own, never part of the code line.
#[test]
fn r2_a_look_alike_signed_ad_hoc_as_com_apple_ssh_keygen_is_not_verified() {
    let (app, k1, root) = identity_app("r2");
    *app.asker.ordinary_answer.lock().unwrap() = Decision::AllowOnce;
    let fake = program_copy(&root.join("f"), "ssh-keygen", Some("com.apple.ssh-keygen"));
    let _ = replies(start_program(&fake, "twice", &app, &k1));
    let _ = keygen_sign(&app, "k1");
    let asked = app.asker.ordinary();
    assert_eq!(asked.len(), 3, "the look-alike twice, ssh-keygen once");
    let (fake_q, real_q) = (&asked[0], &asked[2]);
    assert_eq!(&*fake_q.program, "ssh-keygen");
    assert!(
        fake_q.code.starts_with(
            "Code: com.apple.ssh-keygen · Not signed by a known developer (ad hoc) · code "
        ),
        "{}",
        fake_q.code
    );
    assert!(!fake_q.verified);
    assert!(!fake_q.text().contains("verified"), "{}", fake_q.text());
    assert!(
        !fake_q.code.contains(&*fake_q.path),
        "the path is a hint line"
    );
    assert_eq!(&*real_q.program, "ssh-keygen");
    assert!(real_q.verified, "{}", real_q.code);
    assert!(
        real_q.code.starts_with("Verified code: com.apple.")
            && real_q.code.contains(" · Apple system program · code "),
        "{}",
        real_q.code
    );
    assert!(
        real_q.text().contains("verified local program"),
        "{}",
        real_q.text()
    );
    assert_ne!(fake_q.code, real_q.code);
    let _ = fs::remove_dir_all(&root);
}

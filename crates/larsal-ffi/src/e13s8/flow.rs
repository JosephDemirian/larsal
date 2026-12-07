//! E13-S8 (LD-340), ruling (1): run 1's client flows, in the child test
//! process. Larsal's server runs in process (`larsal_server_strict`: every
//! upload signed by the account's identity key) behind `Scripted::proxy`;
//! every client is larsal-sync's `Server`, pinned to the proxy and signing
//! for the server's own origin (`sign_for_port`, SYN-04.4); every device key
//! is `DeviceKey::test_seam()` and every device store a `Memory` or the
//! session's test map (LD-317 (2)).
//!
//! The Macs' sessions are larsal-ffi's: they open, unlock, edit (New SSH Key
//! too), save, key a vault with its part (`sync_put_vault`'s SYN-03.1 steps
//! 1 and 2), read the file that may go up (`sync_read`) and merge
//! (`merge_server`). A session's own client cannot sign in through the
//! proxy (its origin is the proxy's, and `sign_for_port` is reachable only
//! from sync.rs), so `sync_put_vault` is called on a server the session
//! added with no account: it keys the vault, takes field 12 away and saves,
//! and its upload stops before any request (no device). The harness's own
//! clients then upload, pass the part (`PUT`/`GET …/keypart`) and run
//! larsal-sync's `run` over the session (NOTES.txt).
//!
//! The child writes into the work folder: `needles.tsv`, `facts.tsv`,
//! `steps.tsv`, `flows.tsv`, `seen/` (every request and reply the proxy saw,
//! raw) and `snap/` (the server's whole data folder after each step).

use super::Needles;
use super::forms::{self, hex};
use crate::edit::{EditText, SshKeyKind};
use crate::session::{Session, UnlockResult};
use crate::test_dir::TempDir;
use crate::views::ListView;
use larsal_crypto::account::AccountKeys;
use larsal_crypto::kdf::{self, Verdict};
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_format::keyfile::read_key_file;
use larsal_format::keys::{Credentials, composite_key, password_part};
use larsal_format::limits::Limits;
use larsal_format::{Opened, Saved};
use larsal_model::{Argon2Kind, Attachment, Entry, Field, Group, Kdf, PublicItem, Uuid, Vault};
use larsal_platform::device_key::DeviceKey;
use larsal_sync::account::{AccountFail, Kit};
use larsal_sync::approval::Polled;
use larsal_sync::client::{Server, printed};
use larsal_sync::state::{Link, Measures, VaultId};
use larsal_sync::sync::{Local, Merge, Message, Status, Unproven, first_upload, run};
use larsal_sync::test_server::{Memory, Request, Scripted, TestClock, larsal_server_strict};
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::sync::Arc;

type Client = Server<DeviceKey>;

const DEMO: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testdata/option-a-personal.larsalvault"
);
const DEMO_PASSWORD: &str = "demo-pass-7";

/// 8 hex characters from larsal-crypto's random source.
fn hex8() -> String {
    let mut b = [0u8; 4];
    larsal_crypto::random::fill(&mut b).unwrap();
    hex(&b)
}

/// Ruling (2): a text needle, a word and 8 random hex characters.
fn word(w: &str) -> String {
    format!("{w}-{}", hex8())
}

fn uuid() -> Uuid {
    let mut b = [0u8; 16];
    larsal_crypto::random::fill(&mut b).unwrap();
    Uuid(b)
}

fn set(e: &mut Entry, name: &str, value: &str) {
    e.set_field(
        name.to_owned(),
        Field {
            value: SecretString::new(value.to_owned()),
            protected: name == "Password",
        },
    );
}

fn key_of(bytes: &[u8]) -> larsal_format::keyfile::KeyFileKey {
    read_key_file(std::io::Cursor::new(bytes.to_vec()), &Limits::DEFAULT).unwrap()
}

/// The test writer (`resaved_with`'s way): `from` opened under `read`,
/// changed, and saved under `write` (password, key file).
fn writer(
    from: &[u8],
    read: (&str, Option<&[u8]>),
    write: (&str, Option<&[u8]>),
    change: impl FnOnce(&mut Vault),
) -> Vec<u8> {
    let (rp, rk) = (SecretString::new(read.0.to_owned()), read.1.map(key_of));
    let (wp, wk) = (SecretString::new(write.0.to_owned()), write.1.map(key_of));
    let r = Credentials {
        password: Some(&rp),
        key_file: rk.as_ref(),
        hardware_key: None,
    };
    let w = Credentials {
        password: Some(&wp),
        key_file: wk.as_ref(),
        hardware_key: None,
    };
    let s = Session::new();
    let mut host = s.host.lock().unwrap();
    let mut approval = None;
    let mut v = loop {
        match larsal_format::open(
            from,
            &r,
            &mut host,
            &Limits::DEFAULT,
            approval.as_ref(),
            larsal_platform::macos::unix_time,
        )
        .unwrap()
        {
            Opened::Vault(o) => break o.vault,
            Opened::Ask(a) => approval = Some(a),
        }
    };
    change(&mut v);
    let mut approval = None;
    loop {
        match larsal_format::save(
            &v,
            &w,
            None,
            &mut host,
            &Limits::DEFAULT,
            approval.as_ref(),
            larsal_platform::macos::unix_time,
        )
        .unwrap()
        {
            Saved::File(f) => return f.bytes,
            Saved::Ask(a) => approval = Some(a),
        }
    }
}

/// Whether the vault file `bytes` opens with `password` and the key-file
/// part `part`.
fn opens(bytes: &[u8], password: &str, part: &[u8]) -> bool {
    let pw = SecretString::new(password.to_owned());
    let key = key_of(part);
    let c = Credentials {
        password: Some(&pw),
        key_file: Some(&key),
        hardware_key: None,
    };
    let s = Session::new();
    let mut host = s.host.lock().unwrap();
    let mut approval = None;
    loop {
        match larsal_format::open(
            bytes,
            &c,
            &mut host,
            &Limits::DEFAULT,
            approval.as_ref(),
            larsal_platform::macos::unix_time,
        ) {
            Ok(Opened::Vault(_)) => return true,
            Ok(Opened::Ask(a)) => approval = Some(a),
            Err(_) => return false,
        }
    }
}

/// Ruling (4): the lowest KDF cost there is (Argon2id, 1 pass, 8 KiB, 1 lane).
fn lowest(v: &mut Vault) {
    v.encryption.kdf = Kdf::Argon2 {
        kind: Argon2Kind::Id,
        iterations: 1,
        memory_kib: 8,
        lanes: 1,
    };
}

/// A Mac: a larsal-ffi session with its own settings folder.
struct Mac {
    s: Arc<Session>,
    dir: TempDir,
}

impl Mac {
    fn new(tag: &str) -> Self {
        let dir = TempDir::new(&format!("e13s8-{tag}"));
        let s = Session::new();
        s.settings()
            .use_folder(dir.join("settings").display().to_string());
        Self { s, dir }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn open(&self, path: &Path, password: &str, key: Option<&Path>) -> u64 {
        let v = self.s.open(path.display().to_string()).unwrap();
        self.unlock(v, password, key);
        v
    }

    fn unlock(&self, v: u64, password: &str, key: Option<&Path>) {
        let r = self
            .s
            .unlock(
                v,
                Some(password.to_owned()),
                key.map(|k| k.display().to_string()),
            )
            .unwrap();
        assert_eq!(r, UnlockResult::Unlocked);
    }

    fn save(&self, v: u64) {
        let st = self.s.save(v).unwrap();
        assert_eq!((st.changes, &st.failure), (0, &None), "{st:?}");
    }

    fn id_of(&self, v: u64, title: &str) -> String {
        self.s
            .list(v, ListView::All)
            .unwrap()
            .rows
            .into_iter()
            .find(|r| r.title == title)
            .unwrap()
            .id
    }

    fn rename(&self, v: u64, from: &str, to: &str) {
        self.s.begin_edit(v, self.id_of(v, from)).unwrap();
        self.s.set_text(v, EditText::Title, to.into()).unwrap();
        self.s.commit_edit(v).unwrap();
        self.save(v);
    }

    /// LD-264 (ruling R5): a master-password change as syn03_8_t13_ld264's
    /// KeyChange makes it (sync/tests.rs `Mac::change_password`): Vault
    /// Settings, the new password typed twice, a weak password confirmed,
    /// then saved. Returns whether the change itself said Done (C1R2-05:
    /// the `key_change_ran` fact is this result).
    fn change_password(&self, v: u64, password: &str) -> bool {
        let vs = crate::vault_settings::VaultSettings::new(self.s.clone(), v);
        vs.set_password(password.to_owned()).unwrap();
        vs.set_repeat(password.to_owned()).unwrap();
        let outcome = vs
            .change_password(vec![crate::wizard::Answer::WeakPassword])
            .unwrap();
        self.save(v);
        outcome == crate::wizard::Outcome::Done
    }

    /// The key-file part this unlock holds (the vault's `F`).
    fn part(&self, v: u64) -> Vec<u8> {
        let saver = self.s.with_edit_state(v, |e| e.saver.clone()).unwrap();
        let sv = saver.lock().unwrap();
        sv.key_file.as_ref().unwrap().key().expose().to_vec()
    }

    /// SYN-03.1 steps 1 and 2 by the session (`sync_put_vault` on a server
    /// added with no account: its upload stops before any request).
    fn keyed(&self, v: u64, address: &str) {
        let put = self.s.sync_put_vault(v, address.to_owned());
        assert!(put.is_err(), "{put:?}");
    }

    /// The file that may go up now (`Session::sync_read`).
    fn to_go(&self, v: u64) -> Vec<u8> {
        self.s.sync_read(v).unwrap().unwrap().0
    }

    fn link(&self, v: u64, address: &str, vault_id: VaultId, version: u64, bytes: &[u8]) -> Link {
        let (file, root, seen) = self
            .s
            .with_open(v, |vault, path, _| {
                Ok((
                    path.to_string_lossy().into_owned(),
                    vault.root.uuid,
                    crate::sync::measures(vault),
                ))
            })
            .unwrap();
        let sha = larsal_sync::sync::hash(bytes);
        Link {
            server: address.to_owned(),
            vault_id,
            file,
            bookmark: Vec::new(),
            root,
            highest: version,
            server_sha: sha,
            local_sha: sha,
            saved_sha: None,
            seen,
        }
    }
}

/// The open vault a run syncs: the session's `sync_read` and `merge_server`.
/// `first` runs once, before the first read (the other Mac's upload of the
/// 412 flow).
struct Open<'a> {
    s: &'a Session,
    v: u64,
    first: RefCell<Option<Box<dyn FnOnce() + 'a>>>,
}

impl<'a> Open<'a> {
    fn new(m: &'a Mac, v: u64) -> Self {
        Self {
            s: &m.s,
            v,
            first: RefCell::new(None),
        }
    }
}

impl Local for Open<'_> {
    fn read(&self) -> Option<Result<(Vec<u8>, Measures), Unproven>> {
        let first = self.first.borrow_mut().take();
        if let Some(f) = first {
            f();
        }
        self.s.sync_read(self.v)
    }

    fn merge(&self, server: &[u8], version: u64) -> Merge {
        self.s.merge_server(self.v, server, version)
    }
}

/// An approval code as E shows it, a text needle.
fn shown(n: &mut Needles, i: usize, c: &larsal_sync::approval::Approver) {
    n.text(&format!("approval {i}'s code as shown"), c.code().expose());
}

fn waiting<W, R>(p: Polled<W, R>) -> W {
    match p {
        Polled::Waiting(w) => w,
        Polled::Ready(_) => panic!("ready too soon"),
    }
}

fn ready<W, R>(p: Polled<W, R>) -> R {
    match p {
        Polled::Ready(r) => r,
        Polled::Waiting(_) => panic!("still waiting"),
    }
}

fn synced(r: &larsal_sync::sync::Report) {
    assert!(
        matches!(r.status, Some(Status::Synced(_))),
        "{:?} {:?}",
        r.status,
        r.messages
    );
}

/// The steps: a snapshot of the server's whole data folder after each, with
/// the number of requests the proxy had seen by then.
struct Steps<'a> {
    work: PathBuf,
    data: PathBuf,
    proxy: &'a Scripted,
    list: Vec<String>,
}

/// The proxy's snapshot of the open recovery challenge, until [`Steps::snap`]
/// puts it in its place in the order.
const OPEN_CHALLENGE: &str = "open-recovery-challenge";

impl Steps<'_> {
    fn snap(&mut self, label: &str) {
        let open = self.work.join("snap").join(OPEN_CHALLENGE);
        if open.exists() {
            let name = format!("{:02}-recovery-challenge-open", self.list.len());
            std::fs::rename(&open, self.work.join("snap").join(&name)).unwrap();
            let seen = self.proxy.seen.lock().unwrap().len();
            self.list
                .push(format!("{name}\t{}", seen.saturating_sub(1)));
        }
        let name = format!("{:02}-{label}", self.list.len());
        forms::snapshot(&self.data, &self.work.join("snap").join(&name));
        let seen = self.proxy.seen.lock().unwrap().len();
        self.list.push(format!("{name}\t{seen}"));
    }

    fn seen(&self) -> Vec<(Request, Vec<u8>)> {
        self.proxy.seen.lock().unwrap().clone()
    }
}

/// The value of `"key":"…"` in a flat JSON body.
fn json_value(body: &[u8], key: &str) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let at = text.find(&format!("\"{key}\":\""))? + key.len() + 4;
    let rest = text.get(at..)?;
    Some(rest[..rest.find('"')?].to_owned())
}

fn b64url(text: &str) -> Vec<u8> {
    larsal_crypto::base64::decode(larsal_crypto::base64::Form::Url, text).unwrap()
}

/// The private parts of an agent key's fields (INT-06.15's table: the type,
/// then the key's fields, each an SSH string or mpint).
fn ssh_private(fields: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let mut parts = Vec::new();
    let mut at = 0;
    while at + 4 <= fields.len() {
        let n = u32::from_be_bytes(fields[at..at + 4].try_into().unwrap()) as usize;
        parts.push(fields[at + 4..at + 4 + n].to_vec());
        at += 4 + n;
    }
    let trim = |b: &[u8]| {
        b.iter()
            .skip_while(|&&x| x == 0)
            .copied()
            .collect::<Vec<u8>>()
    };
    match parts[0].as_slice() {
        b"ssh-ed25519" => vec![
            ("Ed25519 private key", parts[2].clone()),
            ("Ed25519 seed", parts[2][..32].to_vec()),
        ],
        b"ssh-rsa" => vec![
            ("RSA d", trim(&parts[3])),
            ("RSA iqmp", trim(&parts[4])),
            ("RSA p", trim(&parts[5])),
            ("RSA q", trim(&parts[6])),
        ],
        t if t.starts_with(b"ecdsa-sha2-") => vec![("ECDSA d", trim(&parts[3]))],
        t => panic!("{}", String::from_utf8_lossy(t)),
    }
}

/// A P-256 private key in PKCS #8 PEM, as a passkey entry stores it, from
/// the 32-byte scalar `d`.
fn passkey_pem(d: &[u8]) -> String {
    let mut der =
        forms::unhex("308141020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420")
            .unwrap();
    der.extend_from_slice(d);
    let b64 = larsal_crypto::base64::encode(larsal_crypto::base64::Form::Padded, &der);
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        lines.join("\n")
    )
}

/// Every title and password of 6 bytes or more in `v`, history included
/// (LD-426's needles of SYN-03 T24 and CRY-05 T29).
fn titles_and_passwords(v: &Vault) -> Vec<String> {
    v.root
        .all_entries()
        .flat_map(|e| std::iter::once(e).chain(&e.history))
        .flat_map(|e| [e.value("Title").to_owned(), e.value("Password").to_owned()])
        .filter(|s| s.len() >= 6)
        .collect()
}

/// The vault keys of one uploaded file (FMT-04): `P`, `C`, `T`, `K_enc`, `K_mac`.
fn vault_keys(
    host: &mut larsal_crypto::kdf::Host,
    file: &[u8],
    password: &str,
    part: &[u8],
) -> [(&'static str, Vec<u8>); 5] {
    let header = larsal_format::header::read_header(file, &Limits::DEFAULT).unwrap();
    let p = password_part(&SecretString::new(password.to_owned()));
    let c = composite_key(Some(&p), Some(&SecretBytes::new(part.to_vec())), None);
    let t = match kdf::assess(&header.kdf, host, &Limits::DEFAULT.kdf, None).unwrap() {
        Verdict::Run(cleared) => kdf::derive(&c, &cleared).unwrap(),
        Verdict::Ask(_) => panic!("the lowest KDF cost asks"),
    };
    let seed = header.master_seed;
    let k_enc = larsal_crypto::hash::sha256(&[&seed[..], t.expose()]);
    let k_mac = larsal_crypto::hash::sha512(&[&seed[..], t.expose(), &[1]]);
    [
        ("P", p.expose().to_vec()),
        ("C", c.expose().to_vec()),
        ("T", t.expose().to_vec()),
        ("K_enc", k_enc.expose().to_vec()),
        ("K_mac", k_mac.expose().to_vec()),
    ]
}

/// What the derived needles need, kept as the flows reach it.
#[derive(Default)]
struct Derive {
    account: Option<[u8; 16]>,
    password: String,
    s_acct: Option<SecretBytes>,
    kem_seed: Option<SecretBytes>,
    /// Each approval's one-request seed, in order.
    seeds: Vec<SecretBytes>,
    /// Each vault: its id, master password and part.
    vaults: Vec<(String, String, Vec<u8>)>,
}

/// Ruling (1)'s flows. A step that does not end as its flow says stops the
/// flows (the child fails), but what was recorded up to it is still written
/// for the parent to search: a mutant's leak shows in the tables even when
/// it also breaks a flow.
pub(super) fn child(work: &Path) {
    let _ = std::fs::remove_dir_all(work);
    std::fs::create_dir_all(work.join("seen")).unwrap();
    let mut n = Needles::default();
    let mut flows: Vec<String> = Vec::new();
    let mut facts: Vec<String> = Vec::new();
    let mut d = Derive::default();
    let app = larsal_server_strict();
    // Ruling (3): the store while a challenge is open. The client takes each
    // challenge in the call that asks for it, so the proxy copies the data
    // folder as the recovery sign-in arrives, before the server has it.
    let open = work.join("snap").join(OPEN_CHALLENGE);
    let data = app._data.0.clone();
    let once = std::sync::atomic::AtomicBool::new(false);
    let proxy = Scripted::proxy_with(&app, move |q| {
        if q.method == "POST"
            && q.path == "/v1/recovery/signin"
            && !once.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            forms::snapshot(&data, &open);
        }
        None
    });
    let mut steps = Steps {
        work: work.to_path_buf(),
        data: app._data.0.clone(),
        proxy: &proxy,
        list: Vec::new(),
    };
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        flows_of_run_1(
            &app, &proxy, &mut n, &mut flows, &mut facts, &mut steps, &mut d,
        );
    }));
    if let Err(e) = &ran {
        let text = e
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| e.downcast_ref::<&str>().map(|t| (*t).to_owned()))
            .unwrap_or_default();
        facts.push(format!("child_failed\t{}", text.replace(['\t', '\n'], " ")));
    }
    let seen = steps.seen();
    let made = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        derived(&seen, &mut n, &d);
    }));
    if made.is_err() {
        facts.push("derived_failed\tsee child-stderr.txt".into());
    }
    for (i, (q, a)) in seen.iter().enumerate() {
        std::fs::write(work.join(format!("seen/{i:04}.req")), &q.raw).unwrap();
        std::fs::write(work.join(format!("seen/{i:04}.rep")), a).unwrap();
    }
    n.write(&work.join("needles.tsv"));
    std::fs::write(work.join("steps.tsv"), steps.list.join("\n") + "\n").unwrap();
    std::fs::write(work.join("facts.tsv"), facts.join("\n") + "\n").unwrap();
    std::fs::write(work.join("flows.tsv"), flows.join("\n") + "\n").unwrap();
    println!(
        "E13-S8 child: {} requests, {} snapshots, {} needles",
        seen.len(),
        steps.list.len(),
        n.0.len()
    );
    if let Err(e) = ran {
        std::panic::resume_unwind(e);
    }
}

#[allow(clippy::too_many_arguments)]
fn flows_of_run_1(
    app: &larsal_sync::test_server::LarsalServer,
    proxy: &Scripted,
    n: &mut Needles,
    flows: &mut Vec<String>,
    facts: &mut Vec<String>,
    steps: &mut Steps<'_>,
    d: &mut Derive,
) {
    let t0 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let server_time = Cell::new(t0);
    app.seams.set_clock(t0);
    // A minute on, on the server's clock (its rate limits' windows).
    let later = |seconds: u64| {
        server_time.set(server_time.get() + seconds);
        app.seams.set_clock(server_time.get());
    };
    let address = proxy.address();
    let client = || {
        let mut c = Client::new(&address, proxy.pin).unwrap();
        c.sign_for_port(app.port);
        c
    };
    steps.snap("start");

    // Sign-up with the Recovery Kit (SYN-04.2, SYN-06.1 to SYN-06.7).
    let account_password = word("account-password");
    n.text("the account password", &account_password);
    let pw = SecretString::new(account_password.clone());
    let mut e = client();
    assert!(e.health().unwrap());
    later(61);
    let made = e.sign_up(DeviceKey::test_seam().unwrap()).unwrap();
    let account = made.account_id;
    d.account = Some(*account.as_bytes());
    d.password.clone_from(&account_password);
    steps.snap("sign-up");
    let e_keep = Memory::default();
    let kit = e.sign_up_account(&account, &pw, &e_keep).unwrap();
    steps.snap("account-keys");
    let kit_text = kit.text();
    n.text("the Recovery Kit's whole text", kit_text.expose());
    let secret_line = kit_text
        .expose()
        .lines()
        .find(|l| l.starts_with("Secret: "))
        .unwrap()
        .to_owned();
    n.text("the kit's Secret line", &secret_line);
    let grouped = secret_line.trim_start_matches("Secret: ").to_owned();
    n.text("S_acct in base32, grouped", &grouped);
    n.text(
        "S_acct in base32, grouped, lower case",
        &grouped.to_lowercase(),
    );
    n.text("S_acct in base32, flat", &grouped.replace('-', ""));
    n.text(
        "S_acct in base32, flat, lower case",
        &grouped.replace('-', "").to_lowercase(),
    );
    let kept = e_keep
        .0
        .lock()
        .unwrap()
        .values()
        .find(|v| v.len() == 32 + 96)
        .map(|v| v.expose().to_vec())
        .unwrap();
    let s_acct = SecretBytes::new(kept[..32].to_vec());
    let keys = AccountKeys::from_blob(
        SecretBytes::new(kept[..32].to_vec()),
        &SecretBytes::new(kept[32..].to_vec()),
    )
    .unwrap();
    n.bin("S_acct", s_acct.expose());
    d.s_acct = Some(SecretBytes::new(s_acct.expose().to_vec()));
    d.kem_seed = Some(SecretBytes::new(keys.kem_seed().expose().to_vec()));
    let identity = keys.identity_private_key().expose().to_vec();
    n.bin("the identity private key", &identity);
    n.bin("its ML-DSA seed", &identity[..32]);
    n.bin("its Ed25519 seed", &identity[32..]);
    n.bin("the X-Wing receiving seed", keys.kem_seed().expose());
    n.bin("the blob's plaintext", keys.blob_plaintext().expose());
    let seed_r =
        larsal_crypto::wrap::hkdf_sha256(account.as_bytes(), &s_acct, b"sync-recovery-key-v1")
            .unwrap();
    n.bin("seed_R, the recovery seed", seed_r.expose());
    facts.push(format!("account\t{}", hex(account.as_bytes())));
    facts.push(format!("account_password\t{account_password}"));
    facts.push(format!("s_acct\t{}", hex(s_acct.expose())));
    flows.push("sign-up with the Recovery Kit\tsign_up, sign_up_account: kit given".into());

    // A new Mac by Recovery Kit (SYN-06.8, SYN-06.12), then a restart.
    later(61);
    let mut r = client();
    let read = Kit::read(&kit_text).unwrap();
    r.recover(&read, DeviceKey::test_seam().unwrap()).unwrap();
    steps.snap("recovery-sign-in");
    let r_keep = Memory::default();
    let wrong = word("wrong-account-password");
    n.text("a wrong account password typed at restore", &wrong);
    assert_eq!(
        r.restore(&read, &SecretString::new(wrong), &r_keep),
        Err(AccountFail::RestoreFailed)
    );
    r.restore(&read, &pw, &r_keep).unwrap();
    r.load_account(&account, &r_keep).unwrap();
    r.check_keys(&r_keep).unwrap();
    steps.snap("restored");
    flows.push(
        "new Mac by Recovery Kit\trecover; restore with a wrong password: RestoreFailed; restore; load_account; check_keys".into(),
    );

    // The vaults: V1 (the demo vault, its part drawn at the link) and V2
    // (its own key file), at the lowest KDF cost, with every text needle.
    let demo = std::fs::read(DEMO).unwrap();
    let em = Mac::new("e");
    let mp1 = word("master-password-one");
    let mp2 = word("master-password-two");
    n.text("V1's master password", &mp1);
    n.text("V2's master password", &mp2);
    n.fixture("the demo file's own master password", DEMO_PASSWORD);
    let field12 = word("field-12-public-name");
    n.text("V1's field 12 before the link", &field12);
    let texts: Vec<(&str, String)> = [
        "title",
        "user-name",
        "entry-password",
        "notes",
        "tag",
        "custom-field-name",
        "custom-field-value",
        "history-title",
        "history-password",
        "attachment-name",
        "attachment-bytes",
        "group-name",
    ]
    .into_iter()
    .map(|w| (w, word(w)))
    .collect();
    let t = |w: &str| texts.iter().find(|(k, _)| *k == w).unwrap().1.clone();
    let url = format!("https://{}.example/login", word("url"));
    let otp_seed = larsal_crypto::random::bytes(20).unwrap();
    let otp_b32 = forms::base32(otp_seed.expose());
    for (w, value) in &texts {
        n.text(&format!("V1's {w}"), value);
    }
    n.text("V1's URL", &url);
    n.text("V1's OTP seed in base32", &otp_b32);
    n.bin("V1's OTP seed", otp_seed.expose());
    let scalar = larsal_crypto::random::bytes(32).unwrap();
    let pem = passkey_pem(scalar.expose());
    let passkey: Vec<(&str, String)> = vec![
        ("Title", word("passkey-title")),
        ("KPEX_PASSKEY_PRIVATE_KEY_PEM", pem.clone()),
        ("KPEX_PASSKEY_CREDENTIAL_ID", word("credential-id")),
        (
            "KPEX_PASSKEY_RELYING_PARTY",
            format!("{}.example", word("relying-party")),
        ),
        ("KPEX_PASSKEY_USERNAME", word("passkey-user")),
        ("KPEX_PASSKEY_USER_HANDLE", word("user-handle")),
    ];
    for (name, value) in &passkey {
        if *name == "KPEX_PASSKEY_PRIVATE_KEY_PEM" {
            n.pem(&format!("the passkey's {name}"), value);
        } else {
            n.text(&format!("the passkey's {name}"), value);
        }
    }
    n.bin("the passkey's private scalar", scalar.expose());
    let mut demo_needles = Vec::new();
    let v1_file = writer(&demo, (DEMO_PASSWORD, None), (&mp1, None), |v| {
        demo_needles = titles_and_passwords(v);
        lowest(v);
        v.public_custom_data.clear();
        v.public_custom_data.push(PublicItem {
            kind: 0x18,
            name: b"NAME".to_vec(),
            value: field12.as_bytes().to_vec(),
        });
        let now = crate::views::now();
        let mut g = Group::new(uuid(), t("group-name"), now);
        let mut en = Entry::new(uuid(), now);
        set(&mut en, "Title", &t("history-title"));
        set(&mut en, "Password", &t("history-password"));
        let old = en.duplicate(false);
        set(&mut en, "Title", &t("title"));
        set(&mut en, "UserName", &t("user-name"));
        set(&mut en, "Password", &t("entry-password"));
        set(&mut en, "URL", &url);
        set(&mut en, "Notes", &t("notes"));
        set(&mut en, &t("custom-field-name"), &t("custom-field-value"));
        set(
            &mut en,
            "otp",
            &format!("otpauth://totp/demo?secret={otp_b32}&digits=6"),
        );
        en.set_tags(vec![t("tag")]);
        en.attachments.push(Attachment {
            name: t("attachment-name"),
            data: Arc::new(SecretBytes::new(t("attachment-bytes").into_bytes())),
        });
        en.history.push(old);
        g.entries.push(en);
        v.root.groups.push(g);
        let mut pk = Entry::new(uuid(), now);
        for (name, value) in &passkey {
            set(&mut pk, name, value);
        }
        v.root.entries.push(pk);
    });
    for (i, s) in demo_needles.iter().enumerate() {
        n.fixture(&format!("the demo vault's title or password {i}"), s);
    }
    assert!(larsal_format::integrity::has_public_data(
        &v1_file,
        &Limits::DEFAULT
    ));
    let p1 = em.file("Personal.larsalvault");
    std::fs::write(&p1, &v1_file).unwrap();
    let v1 = em.open(&p1, &mp1, None);

    // New SSH Key (E24-S2): every kind, one key an entry, in V1.
    let kinds = [
        (SshKeyKind::Ed25519, "ed25519"),
        (SshKeyKind::EcdsaP256, "ecdsa-p256"),
        (SshKeyKind::EcdsaP384, "ecdsa-p384"),
        (SshKeyKind::EcdsaP521, "ecdsa-p521"),
        (SshKeyKind::Rsa3072, "rsa-3072"),
        (SshKeyKind::Rsa4096, "rsa-4096"),
    ];
    for (kind, label) in kinds {
        let title = word(&format!("ssh-{label}-title"));
        let comment = word(&format!("ssh-{label}-comment"));
        n.text(&format!("the {label} entry's title"), &title);
        n.text(&format!("the {label} key's comment"), &comment);
        em.s.begin_new(v1, None).unwrap();
        em.s.set_text(v1, EditText::Title, title).unwrap();
        em.s.new_ssh_key(v1, kind, comment).unwrap();
    }
    em.save(v1);
    let (ssh, export) =
        em.s.with_vault(v1, |v| {
            let mut ssh = Vec::new();
            let mut export = None;
            for en in v.root.all_entries() {
                for a in &en.attachments {
                    if en.value("Title").starts_with("ssh-")
                        && a.name.starts_with("id_")
                        && !a.name.ends_with(".pub")
                    {
                        ssh.push((en.value("Title").to_owned(), a.data.expose().to_vec()));
                    }
                }
                if en.value("Title") == passkey[0].1 {
                    export = larsal_core::export::passkey::file(en).map(|f| f.expose().to_vec());
                }
            }
            Ok((ssh, export))
        })
        .unwrap();
    assert_eq!(ssh.len(), 6, "one key an entry");
    for (title, private) in &ssh {
        n.pem(
            &format!("{title}: the private key file"),
            std::str::from_utf8(private).unwrap(),
        );
        let key = larsal_crypto::ssh::OpenSshKey::parse(private)
            .unwrap()
            .agent_key(&SecretString::new(String::new()), 64)
            .unwrap();
        n.bin(
            &format!("{title}: the agent key fields"),
            key.fields().expose(),
        );
        for (what, value) in ssh_private(key.fields().expose()) {
            n.bin(&format!("{title}: {what}"), &value);
        }
    }
    n.text(
        "the passkey's export file",
        std::str::from_utf8(&export.unwrap()).unwrap(),
    );

    // V2: its own key file (FMT-18's 32 bytes are its part).
    let fk2 = larsal_crypto::random::bytes(32).unwrap();
    n.bin("V2's own key file, its part", fk2.expose());
    let v2_title = word("v2-title");
    let v2_password = word("v2-entry-password");
    n.text("V2's title", &v2_title);
    n.text("V2's entry password", &v2_password);
    let v2_file = writer(
        &demo,
        (DEMO_PASSWORD, None),
        (&mp2, Some(fk2.expose())),
        |v| {
            lowest(v);
            let mut en = Entry::new(uuid(), crate::views::now());
            set(&mut en, "Title", &v2_title);
            set(&mut en, "Password", &v2_password);
            v.root.entries.push(en);
        },
    );
    let p2 = em.file("Second.larsalvault");
    let k2 = em.file("second.larsalkey");
    std::fs::write(&p2, &v2_file).unwrap();
    std::fs::write(&k2, fk2.expose()).unwrap();
    let v2 = em.open(&p2, &mp2, Some(&k2));

    // E16-S7b's upload: the session keys each vault (V1 gets a new part and
    // loses field 12; V2 keeps its key file); E's client uploads the file
    // that may go up and passes its part through the server.
    em.s.sync_add_server(address.clone(), printed(&proxy.pin))
        .unwrap();
    em.keyed(v1, &address);
    em.keyed(v2, &address);
    let f1 = em.part(v1);
    assert_eq!(em.part(v2), fk2.expose());
    n.bin("V1's part F, drawn at the link", &f1);
    let k1 = em.file("personal-part.larsalkey");
    std::fs::write(&k1, &f1).unwrap();
    // LD-427: field 12 gone from the saved file (a fact the parent checks,
    // so a leak still goes on to the upload and shows in the tables).
    let local1 = std::fs::read(&p1).unwrap();
    facts.push(format!(
        "field12_gone_at_link\t{}",
        !larsal_format::integrity::has_public_data(&local1, &Limits::DEFAULT)
    ));
    let mut ids = [[0u8; 16]; 2];
    for id in &mut ids {
        larsal_crypto::random::fill(id).unwrap();
    }
    let (vid1, vid2) = (VaultId::from_bytes(ids[0]), VaultId::from_bytes(ids[1]));
    d.vaults.push((vid1.to_string(), mp1.clone(), f1.clone()));
    d.vaults
        .push((vid2.to_string(), mp2.clone(), fk2.expose().to_vec()));
    facts.push(format!("vault\t{vid1}\t{mp1}\t{}", hex(&f1)));
    facts.push(format!("vault\t{vid2}\t{mp2}\t{}", hex(fk2.expose())));
    for m in [&mp1, &mp2] {
        facts.push(format!("master_password\t{m}"));
    }
    facts.push(format!("master_password\t{DEMO_PASSWORD}"));
    let bytes1 = em.to_go(v1);
    let version = first_upload(&mut e, &vid1, &bytes1).unwrap();
    assert_eq!(version, 1);
    e.put_keypart(&vid1, &SecretBytes::new(f1.clone())).unwrap();
    let mut e_link = em.link(v1, &address, vid1, version, &bytes1);
    steps.snap("first-upload-with-keypart");
    let bytes2 = em.to_go(v2);
    assert_eq!(first_upload(&mut e, &vid2, &bytes2).unwrap(), 1);
    e.put_keypart(&vid2, &fk2).unwrap();
    steps.snap("second-upload-with-keypart");
    assert_eq!(e.list().unwrap().len(), 2);
    flows.push("E16-S7b's upload with its key-file part\tsync_put_vault keyed both (field 12 gone), first_upload, PUT keypart; GET vaults lists 2".into());
    let e_clock = TestClock::at(1_000_000);
    let e_local = Open::new(&em, v1);
    synced(&run(&mut e, &mut e_link, &e_local, &*e_clock));
    steps.snap("sync-e-1");

    // A new Mac by approval (SYN-06.11): 1, Codes match; N signs in and syncs.
    let clock = TestClock::at(0);
    later(61);
    let approver = e.approval_start(&*clock).unwrap();
    shown(n, 1, &approver);
    steps.snap("a1-created");
    let mut nc = client();
    let claimant = nc
        .approval_claim(&approver.code(), DeviceKey::test_seam().unwrap(), &*clock)
        .unwrap();
    let [code, _, seed] = claimant.test_secrets();
    n.code("approval 1's code", code.expose());
    n.bin("approval 1's one-request seed", seed.expose());
    d.seeds.push(seed);
    steps.snap("a1-claimed");
    let approver = waiting(approver.poll(&mut e, &*clock).unwrap());
    let n_side = ready(claimant.poll(&mut nc, &*clock).unwrap());
    let e_side = ready(approver.poll(&mut e, &*clock).unwrap());
    assert_eq!(e_side.code(), n_side.code());
    n.short("approval 1's compare code", &e_side.code());
    n.short(
        "approval 1's compare code, flat",
        &e_side.code().replace(' ', ""),
    );
    steps.snap("a1-compared");
    e_side.codes_match().seal(&mut e, &*clock).unwrap();
    steps.snap("a1-sealed");
    let mut sealed = ready(n_side.codes_match().poll(&mut nc, &*clock).unwrap());
    let n_keep = Memory::default();
    sealed.finish(&mut nc, &pw, &n_keep).unwrap();
    steps.snap("a1-ended");
    // N: the part through the server, the list, the download, the unlock.
    let nm = Mac::new("n");
    let part = nc.get_keypart(&vid1, &n_keep).unwrap();
    assert_eq!(part.expose(), f1.as_slice());
    let listed = nc.list().unwrap();
    assert_eq!(listed.len(), 2);
    let got = nc.get(&vid1, 0).unwrap();
    assert_eq!(got.status, 200);
    let np = nm.file("Personal.larsalvault");
    let nk = nm.file("part.larsalkey");
    std::fs::write(&np, &got.body).unwrap();
    std::fs::write(&nk, part.expose()).unwrap();
    let nv = nm.open(&np, &mp1, Some(&nk));
    nm.s.sync_add_server(address.clone(), printed(&proxy.pin))
        .unwrap();
    nm.keyed(nv, &address);
    let mut n_link = nm.link(nv, &address, vid1, got.version.unwrap(), &got.body);
    let n_clock = TestClock::at(2_000_000);
    let n_local = Open::new(&nm, nv);
    synced(&run(&mut nc, &mut n_link, &n_local, &*n_clock));
    steps.snap("sync-n-1");
    flows.push("new Mac by approval, Codes match\tclaim, commit, keys, reveal, both codes equal, seal, finish; N: GET keypart, GET vaults, GET vault, unlock with the part, run: Synced".into());

    // The 412: E's run reads only after N uploaded a change of its own.
    let e_title = word("e-edit-title");
    let n_title = word("n-edit-title");
    n.text("E's new title", &e_title);
    n.text("N's new title", &n_title);
    em.rename(v1, &t("title"), &e_title);
    let before = steps.seen().len();
    {
        let e_local = Open::new(&em, v1);
        let n_edit = || {
            nm.rename(nv, &passkey[0].1, &n_title);
            synced(&run(&mut nc, &mut n_link, &n_local, &*n_clock));
        };
        *e_local.first.borrow_mut() = Some(Box::new(n_edit));
        synced(&run(&mut e, &mut e_link, &e_local, &*e_clock));
    }
    let after = steps.seen();
    let statuses: Vec<String> = after[before..]
        .iter()
        .filter(|(q, _)| q.method == "PUT")
        .map(|(_, a)| String::from_utf8_lossy(&a[9..12]).into_owned())
        .collect();
    assert_eq!(
        statuses,
        ["200", "412", "200"],
        "N's PUT, E's 412, E's merge"
    );
    steps.snap("sync-412-merge");
    synced(&run(&mut nc, &mut n_link, &n_local, &*n_clock));
    steps.snap("sync-n-2");
    synced(&run(&mut e, &mut e_link, &e_local, &*e_clock));
    steps.snap("sync-e-2");
    let titles: Vec<String> =
        nm.s.list(nv, ListView::All)
            .unwrap()
            .rows
            .into_iter()
            .map(|r| r.title)
            .collect();
    assert!(titles.contains(&e_title) && titles.contains(&n_title));
    flows.push("sync with a 412 merge\tN uploads first; E's PUT 412, E merges and uploads; both Synced with both changes".into());

    // LD-264, SYN-03.8 (ruling R5): E16-S7b's master-password key change, as
    // syn03_8_t13_ld264 makes it, then synced: E passes the part through the
    // server again and E's run uploads the file under the new key.
    let mp1_new = word("master-password-one-new");
    n.text("V1's new master password (LD-264)", &mp1_new);
    let changed = em.change_password(v1, &mp1_new);
    facts.push(format!("key_change_ran\t{changed}"));
    let f1_new = em.part(v1);
    n.bin("V1's part F after the key change (LD-264)", &f1_new);
    std::fs::write(&k1, &f1_new).unwrap();
    d.vaults
        .push((vid1.to_string(), mp1_new.clone(), f1_new.clone()));
    facts.push(format!("vault\t{vid1}\t{mp1_new}\t{}", hex(&f1_new)));
    facts.push(format!("master_password\t{mp1_new}"));
    e.put_keypart(&vid1, &SecretBytes::new(f1_new.clone()))
        .unwrap();
    steps.snap("key-change-keypart");
    let before = steps.seen().len();
    synced(&run(&mut e, &mut e_link, &e_local, &*e_clock));
    let after = steps.seen();
    let put: Vec<&Vec<u8>> = after[before..]
        .iter()
        .filter(|(q, a)| q.method == "PUT" && a.starts_with(b"HTTP/1.1 200"))
        .map(|(q, _)| &q.body)
        .collect();
    assert_eq!(put.len(), 1, "one upload under the new key");
    assert!(opens(put[0], &mp1_new, &f1_new), "the new key opens it");
    assert!(!opens(put[0], &mp1, &f1), "the old key does not");
    steps.snap("key-change-synced");
    flows.push(format!(
        "LD-264 key change with sync\tVault Settings change_password (weak password confirmed), saved; PUT keypart again (the part {}); run: Synced, one PUT under the new key, which the old key no longer opens",
        if f1_new == f1 { "kept" } else { "new" }
    ));

    // 2: Codes differ.
    later(61);
    let approver = e.approval_start(&*clock).unwrap();
    shown(n, 2, &approver);
    steps.snap("a2-created");
    let mut n2 = client();
    let claimant = n2
        .approval_claim(&approver.code(), DeviceKey::test_seam().unwrap(), &*clock)
        .unwrap();
    let [code, _, seed] = claimant.test_secrets();
    n.code("approval 2's code", code.expose());
    n.bin("approval 2's one-request seed", seed.expose());
    d.seeds.push(seed);
    steps.snap("a2-claimed");
    let approver = waiting(approver.poll(&mut e, &*clock).unwrap());
    let n_side = ready(claimant.poll(&mut n2, &*clock).unwrap());
    let e_side = ready(approver.poll(&mut e, &*clock).unwrap());
    n.short("approval 2's compare code", &e_side.code());
    n.short(
        "approval 2's compare code, flat",
        &e_side.code().replace(' ', ""),
    );
    steps.snap("a2-compared");
    n_side.codes_differ(&mut n2);
    e_side.codes_differ(&mut e);
    steps.snap("a2-ended");
    flows.push(
        "new Mac by approval, Codes differ\tboth chose Codes differ: DELETE, nothing sealed".into(),
    );

    // 3: expiry on the server's clock.
    later(61);
    let approver = e.approval_start(&*clock).unwrap();
    shown(n, 3, &approver);
    steps.snap("a3-created");
    let mut n3 = client();
    let claimant = n3
        .approval_claim(&approver.code(), DeviceKey::test_seam().unwrap(), &*clock)
        .unwrap();
    let [code, _, seed] = claimant.test_secrets();
    n.code("approval 3's code", code.expose());
    n.bin("approval 3's one-request seed", seed.expose());
    d.seeds.push(seed);
    steps.snap("a3-claimed");
    later(901);
    assert_eq!(
        claimant.poll(&mut n3, &*clock).err(),
        Some(AccountFail::CodeFailed)
    );
    assert_eq!(
        approver.poll(&mut e, &*clock).err(),
        Some(AccountFail::CodeFailed)
    );
    steps.snap("a3-ended");
    flows.push(
        "new Mac by approval, expiry\t901 s on the server's clock: CodeFailed on both".into(),
    );

    // 4: N cancels.
    later(61);
    let approver = e.approval_start(&*clock).unwrap();
    shown(n, 4, &approver);
    steps.snap("a4-created");
    let mut n4 = client();
    let claimant = n4
        .approval_claim(&approver.code(), DeviceKey::test_seam().unwrap(), &*clock)
        .unwrap();
    let [code, _, seed] = claimant.test_secrets();
    n.code("approval 4's code", code.expose());
    n.bin("approval 4's one-request seed", seed.expose());
    d.seeds.push(seed);
    steps.snap("a4-claimed");
    claimant.cancel(&mut n4);
    steps.snap("a4-cancelled");
    assert!(approver.poll(&mut e, &*clock).is_err());
    steps.snap("a4-ended");
    flows.push("new Mac by approval, N cancels\tDELETE by N's code; E's poll fails".into());

    // LD-427: a field-12 copy written by a test writer: SAVE-FIRST, no PUT.
    let field12b = word("field-12-planted-copy");
    n.text("field 12 of the planted copy", &field12b);
    let now_file = std::fs::read(&p1).unwrap();
    let planted = writer(
        &now_file,
        (&mp1_new, Some(&f1_new)),
        (&mp1_new, Some(&f1_new)),
        |v| {
            v.public_custom_data.push(PublicItem {
                kind: 0x18,
                name: b"NAME".to_vec(),
                value: field12b.as_bytes().to_vec(),
            });
        },
    );
    assert!(larsal_format::integrity::has_public_data(
        &planted,
        &Limits::DEFAULT
    ));
    em.s.lock(v1).unwrap();
    std::fs::write(&p1, &planted).unwrap();
    em.unlock(v1, &mp1_new, Some(&k1));
    let before = steps.seen().len();
    let refused = run(&mut e, &mut e_link, &e_local, &*e_clock);
    assert_eq!(
        (refused.status, refused.messages.clone()),
        (Some(Status::Error), vec![Message::SaveFirst])
    );
    let after = steps.seen();
    assert!(after[before..].iter().all(|(q, _)| q.method != "PUT"));
    facts.push(format!("field12_refused_from\t{before}"));
    steps.snap("field-12-refused");
    flows.push(
        "LD-427, field 12\tgone at the link; a field-12 copy: MSG-SYNC-SAVE-FIRST, no PUT".into(),
    );

    assert!(e.health().unwrap());
    steps.snap("end");
}

/// The run's drawn secrets that come from the recording: A and K_wrap at the
/// blob's salt, each keypart wrap's and the seal's KEM shared secret, and
/// each uploaded file's P, C, T, K_enc and K_mac.
fn derived(seen: &[(Request, Vec<u8>)], n: &mut Needles, d: &Derive) {
    let s = Session::new();
    let mut host = s.host.lock().unwrap();
    let mut versions = 0;
    let mut wraps = 0;
    for (q, _) in seen {
        let path = q.path.split('?').next().unwrap_or("");
        if q.method == "PUT" && path == "/v1/account/keys" {
            let (Some(account), Some(s_acct)) = (d.account, d.s_acct.as_ref()) else {
                continue;
            };
            let blob = b64url(&json_value(&q.body, "blob").unwrap());
            let salt: [u8; 32] = blob[2..34].try_into().unwrap();
            let a = larsal_crypto::kdf::import_argon2id(
                &SecretBytes::new(d.password.as_bytes().to_vec()),
                &salt,
                3,
                64,
                4,
                32,
            )
            .unwrap();
            n.bin("A, the account password's Argon2id", a.expose());
            let pw = SecretString::new(d.password.clone());
            let k_wrap = larsal_crypto::wrap::account_key(&pw, &salt, s_acct, &account).unwrap();
            n.bin("K_wrap", k_wrap.expose());
        } else if q.method == "PUT" && path.ends_with("/keypart") {
            let Some(seed) = d.kem_seed.as_ref() else {
                continue;
            };
            let enc = b64url(&json_value(&q.body, "enc").unwrap());
            let shared = larsal_crypto::pq::kem_shared_secret(seed, &enc).unwrap();
            wraps += 1;
            n.bin(
                &format!("PUT {path} ({wraps}): its KEM shared secret"),
                shared.expose(),
            );
        } else if q.method == "POST" && path.ends_with("/seal") {
            let Some(seed) = d.seeds.first() else {
                continue;
            };
            let enc = b64url(&json_value(&q.body, "enc").unwrap());
            let shared = larsal_crypto::pq::kem_shared_secret(seed, &enc).unwrap();
            n.bin("approval 1's seal KEM shared secret", shared.expose());
        } else if q.method == "PUT" && path.starts_with("/v1/vaults/") {
            versions += 1;
            // The key this upload is under (LD-264: V1 has two, key 1 and
            // key 2).
            let keys: Vec<&(String, String, Vec<u8>)> = d
                .vaults
                .iter()
                .filter(|(id, _, _)| path.ends_with(id.as_str()))
                .collect();
            if keys.is_empty() {
                continue;
            }
            let Some((k, (_, mp, part))) = keys
                .iter()
                .enumerate()
                .find(|(_, (_, mp, part))| opens(&q.body, mp, part))
            else {
                panic!("upload {versions} ({path}) opens under no key of the run");
            };
            for (what, value) in vault_keys(&mut host, &q.body, mp, part) {
                n.bin(
                    &format!("{path} upload {versions}, key {}: {what}", k + 1),
                    &value,
                );
            }
        }
    }
}

//! E17-S3's drop (SYN-04.9 with SYN-06.8 and SYN-03.3; the lead's rulings
//! (4), (6) and (7)). Two servers whose addresses share a prefix,
//! `https://127.0.0.1:4443` and `https://127.0.0.1:44431`, with one account
//! id on both, so a delete by prefix would reach the second server's items.
//! The device store's test backend is a folder of files (one per item,
//! named by its label's hex; a device key as `key-<label>` holding its
//! public key), so a child process killed between the drop's steps leaves
//! it as a Mac would (the T26 kill pattern of larsal-ffi's sync tests).
// Rust rule 4 exempts tests; clippy.toml has no test switch for this lint.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::account::{AccountFail, kept};
use crate::state::{Account, Link, Measures, Server as Entry, part_label};
use larsal_core::retired::Record;
use larsal_crypto::account::AccountKeys;
use larsal_crypto::base64::{self, Form};
use larsal_crypto::secret::SecretBytes;
use larsal_model::{Argon2Kind, FileVersion, Kdf, Time, Uuid};
use larsal_proto::messages::{AccountId, DeviceId, VaultId};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const A: &str = "https://127.0.0.1:4443";
const B: &str = "https://127.0.0.1:44431";
const LABEL_A: &str = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
const LABEL_B: &str = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";

fn hex(value: &[u8]) -> String {
    value.iter().map(|b| format!("{b:02x}")).collect()
}

/// A value raw, as lower and upper hex, padded and URL base64.
fn encoded(value: &[u8]) -> Vec<Vec<u8>> {
    let hex = hex(value);
    vec![
        value.to_vec(),
        hex.to_uppercase().into_bytes(),
        hex.into_bytes(),
        base64::encode(Form::Padded, value).into_bytes(),
        base64::encode(Form::Url, value).into_bytes(),
    ]
}

fn has(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Every file under `dir`, with its bytes.
fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                dirs.push(p);
            } else {
                out.push((p.clone(), std::fs::read(&p).unwrap()));
            }
        }
    }
    out
}

/// A folder of this test's own under the test's temporary folder.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "larsal-e17s3-drop-{tag}-{}-{}",
            std::process::id(),
            random_tag()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn random_tag() -> String {
    hex(larsal_crypto::random::bytes(8).unwrap().expose())
}

/// The device store's test backend: one file per item.
struct Files(PathBuf);

impl Files {
    fn item(&self, label: &str) -> PathBuf {
        self.0.join(hex(label.as_bytes()))
    }

    fn key(&self, label: &str) -> PathBuf {
        self.0.join(format!("key-{label}"))
    }

    /// The device key's delete: only a key under `label` whose public key
    /// is `public`; none there is done.
    fn remove_key(&self, label: &str, public: &[u8; 65]) -> bool {
        match std::fs::read(self.key(label)) {
            Ok(held) if held == public => std::fs::remove_file(self.key(label)).is_ok(),
            Ok(_) => false,
            Err(_) => true,
        }
    }
}

impl Keep for Files {
    fn put(&self, label: &str, secret: &SecretBytes) -> Result<(), AccountFail> {
        std::fs::write(self.item(label), secret.expose()).map_err(|_| AccountFail::Store)
    }

    fn get(&self, label: &str) -> Option<SecretBytes> {
        std::fs::read(self.item(label)).ok().map(SecretBytes::new)
    }

    fn remove(&self, label: &str) -> Result<(), AccountFail> {
        match std::fs::remove_file(self.item(label)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(AccountFail::Store),
        }
    }
}

fn measures() -> Measures {
    Measures {
        newest: Time(1_000),
        version: FileVersion { major: 4, minor: 1 },
        kdf: Kdf::Argon2 {
            kind: Argon2Kind::Id,
            iterations: 2,
            memory_kib: 65_536,
            lanes: 2,
        },
    }
}

fn link(server: &str, vault: u8, file: &Path) -> Link {
    Link {
        server: server.to_owned(),
        vault_id: VaultId::from_bytes([vault; 16]),
        file: file.display().to_string(),
        bookmark: vec![vault],
        root: Uuid([vault; 16]),
        highest: 2,
        server_sha: [vault; 32],
        local_sha: [vault; 32],
        saved_sha: Some([vault; 32]),
        seen: measures(),
    }
}

fn public(first: u8) -> [u8; 65] {
    let mut p = [first; 65];
    p[0] = 4;
    p
}

/// What a test drops: the account's secrets on server A (each needle in
/// every form), and the control (server B's `S_acct`).
struct World {
    dir: Scratch,
    keep: Files,
    path: PathBuf,
    state: State,
    needles: Vec<(&'static str, Vec<Vec<u8>>)>,
    control: Vec<u8>,
    vaults: Vec<(PathBuf, Vec<u8>)>,
}

/// Two servers, A and B, with one account id; A with two links (one file
/// with a key-file part), B with one (with a part); a retired key; each
/// account's secrets, stop and device key in the store; the state saved.
fn world(tag: &str) -> World {
    let dir = Scratch::new(tag);
    let keep = Files(dir.0.join("keep"));
    std::fs::create_dir_all(&keep.0).unwrap();
    let vaults_dir = dir.0.join("vaults");
    std::fs::create_dir_all(&vaults_dir).unwrap();
    let account = AccountId::from_bytes([0x11; 16]);
    let (keys_a, keys_b) = (AccountKeys::new().unwrap(), AccountKeys::new().unwrap());
    let (item_a, item_b) = (kept(&keys_a), kept(&keys_b));
    let mut vaults = Vec::new();
    for (name, byte) in [("a1", 0xa1), ("a2", 0xa2), ("b3", 0xb3)] {
        let p = vaults_dir.join(format!("{name}.larsalvault"));
        let bytes = vec![byte; 4096];
        std::fs::write(&p, &bytes).unwrap();
        vaults.push((p, bytes));
    }
    for (server, item, label, key) in [(A, &item_a, LABEL_A, 0xaa), (B, &item_b, LABEL_B, 0xbb)] {
        keep.put(&secrets_label(server, &account), item).unwrap();
        keep.put(&stop_label(server, &account), &SecretBytes::new(vec![1]))
            .unwrap();
        std::fs::write(keep.key(label), public(key)).unwrap();
    }
    keep.put(
        &part_label(A, VaultId::from_bytes([0xa1; 16])),
        &SecretBytes::new(vec![0x33; 32]),
    )
    .unwrap();
    keep.put(
        &part_label(B, VaultId::from_bytes([0xb3; 16])),
        &SecretBytes::new(vec![0x44; 32]),
    )
    .unwrap();
    let entry = |address: &str, pin: u8, label: &str, key: u8| Entry {
        address: address.to_owned(),
        pin: [pin; 32],
        account: Some(Account {
            account,
            device: DeviceId::from_bytes([pin; 16]),
            label: label.to_owned(),
            public_key: public(key),
            kit_due: false,
        }),
    };
    let state = State {
        servers: vec![entry(A, 1, LABEL_A, 0xaa), entry(B, 2, LABEL_B, 0xbb)],
        links: vec![
            link(A, 0xa1, &vaults[0].0),
            link(A, 0xa2, &vaults[1].0),
            link(B, 0xb3, &vaults[2].0),
        ],
        parts: vec![
            Part {
                file: vaults[0].0.display().to_string(),
                root: Uuid([0xa1; 16]),
                label: part_label(A, VaultId::from_bytes([0xa1; 16])),
            },
            Part {
                file: vaults[2].0.display().to_string(),
                root: Uuid([0xb3; 16]),
                label: part_label(B, VaultId::from_bytes([0xb3; 16])),
            },
        ],
        retired: BTreeMap::from([(
            Uuid([0xa2; 16]),
            vec![Record {
                salt: [1; 32],
                digest: [2; 32],
                alone: Some([3; 32]),
                kdf: larsal_crypto::kdf::KdfParams::AesKdf {
                    rounds: 60_000,
                    seed: vec![4; 32],
                },
                v4: true,
            }],
        )]),
        dropping: Vec::new(),
        shared: Vec::new(),
        blobs: Vec::new(),
    };
    let path = dir.0.join("state").join("sync-state.json");
    state.save(&path).unwrap();
    let x = item_a.expose();
    let needles = vec![
        ("S_acct", encoded(&x[..32])),
        ("the identity key", encoded(&x[32..96])),
        ("the receiving seed", encoded(&x[96..])),
    ];
    let control = item_b.expose()[..32].to_vec();
    World {
        dir,
        keep,
        path,
        state,
        needles,
        control,
        vaults,
    }
}

impl World {
    /// The start's finish, with this world's state file and store.
    fn finish(&self, state: &mut State) -> bool {
        let path = self.path.clone();
        finish(
            state,
            &mut |s| s.save(&path).is_ok(),
            &self.keep,
            &|label, public| self.keep.remove_key(label, public),
        )
    }

    /// The lead's ruling (7): no form of a dropped secret in any file of
    /// the state folder or the store; the device key's label and public key
    /// in no state file; server B's `S_acct` still found (the control).
    fn nothing_left(&self) {
        let all = files(&self.dir.0);
        for (name, forms) in &self.needles {
            for form in forms {
                for (p, bytes) in &all {
                    assert!(!has(bytes, form), "{name} in {}", p.display());
                }
            }
        }
        let state_files = files(&self.dir.0.join("state"));
        assert!(!state_files.is_empty());
        for form in encoded(&public(0xaa)) {
            for (p, bytes) in &state_files {
                assert!(!has(bytes, &form), "the public key in {}", p.display());
                assert!(
                    !has(bytes, LABEL_A.as_bytes()),
                    "the label in {}",
                    p.display()
                );
            }
        }
        assert!(
            all.iter().any(|(_, b)| has(b, &self.control)),
            "the control"
        );
        assert!(!self.keep.key(LABEL_A).exists(), "A's device key");
        assert!(self.keep.key(LABEL_B).exists(), "B's device key");
    }

    /// What stays: the vault files byte for byte, both parts, B whole,
    /// A's address and pin, the retired record; A's account and links gone.
    fn the_rest_stays(&self, state: &State) {
        for (p, bytes) in &self.vaults {
            assert_eq!(&std::fs::read(p).unwrap(), bytes, "{}", p.display());
        }
        assert_eq!(state.parts, self.state.parts);
        assert_eq!(state.retired, self.state.retired);
        assert_eq!(state.server(B), self.state.server(B));
        let a = state.server(A).unwrap();
        assert_eq!((a.address.as_str(), a.pin), (A, [1; 32]));
        assert_eq!(a.account, None, "device is None");
        assert_eq!(state.links, [self.state.links[2].clone()]);
        assert!(state.dropping.is_empty());
        let account = AccountId::from_bytes([0x11; 16]);
        assert!(self.keep.get(&secrets_label(A, &account)).is_none());
        assert!(self.keep.get(&stop_label(A, &account)).is_none());
        for label in [secrets_label(B, &account), stop_label(B, &account)] {
            assert!(self.keep.get(&label).is_some(), "{label}");
        }
        for part in &self.state.parts {
            assert!(self.keep.get(&part.label).is_some(), "{}", part.label);
        }
        assert_eq!(State::load(&self.path).unwrap(), *state, "as saved");
    }
}

/// E17-S3, the lead's rulings (4), (6) and (7): the drop of server A takes
/// A's account entry, its links, its account's secrets and stop and its
/// device key, each by exact label; it keeps the vault files byte for byte,
/// every key-file part, A's address and pin, every part pointer and the
/// retired record, and gives the pointer of A's file that keeps a part (for
/// Save as key file). Server B, whose address A's is a prefix of, keeps
/// every item and its state.
#[test]
fn e17s3_the_drop_takes_this_servers_data_and_keeps_the_rest() {
    let w = world("plain");
    let mut state = State::load(&w.path).unwrap();
    let kept_parts = begin(&mut state, A);
    assert_eq!(kept_parts, [w.state.parts[0].clone()]);
    assert_eq!(state.dropping.len(), 1);
    assert_eq!(
        state.dropping[0].labels,
        [
            secrets_label(A, &AccountId::from_bytes([0x11; 16])),
            stop_label(A, &AccountId::from_bytes([0x11; 16]))
        ]
    );
    assert!(w.finish(&mut state));
    w.the_rest_stays(&state);
    w.nothing_left();
    // A drop with nothing recorded writes nothing.
    let before = std::fs::read(&w.path).unwrap();
    assert!(finish(&mut state, &mut |_| false, &w.keep, &|_, _| false));
    assert_eq!(std::fs::read(&w.path).unwrap(), before);
}

/// The lead's ruling (4)'s order: a removal that fails stops the drop with
/// its record kept, in the state file too; the next finish ends it. A
/// device key under the label whose public key is not the one the state
/// held is left alone (it is not this drop's).
#[test]
fn e17s3_a_failed_removal_keeps_the_record_for_the_next_start() {
    let w = world("failed");
    let mut state = State::load(&w.path).unwrap();
    begin(&mut state, A);
    let path = w.path.clone();
    assert!(!finish(
        &mut state,
        &mut |s| s.save(&path).is_ok(),
        &w.keep,
        &|_, _| false,
    ));
    let read = State::load(&w.path).unwrap();
    assert_eq!(read.dropping.len(), 1, "the record is kept");
    assert_eq!(read.server(A).unwrap().account, None);
    std::fs::write(w.keep.key(LABEL_A), public(0xcc)).unwrap();
    assert!(!w.keep.remove_key(LABEL_A, &public(0xaa)), "another key");
    std::fs::write(w.keep.key(LABEL_A), public(0xaa)).unwrap();
    let mut state = read;
    assert!(w.finish(&mut state));
    w.the_rest_stays(&state);
    w.nothing_left();
}

/// E17-S3 round 2, the lead's ruling R2 (C2-02, C1-05): the drop's first
/// write fails (the state's place is a folder, so nothing can be written
/// there): `finish` removes nothing from the device store (A's items and
/// device key stay), reports the drop as not done, and the state on disk
/// is as it was (A's account entry still there); the record stays in
/// memory, so the next contact runs the drop again and ends it.
#[test]
fn e17s3_r2_a_failed_first_write_removes_nothing() {
    let w = world("first-write");
    let before = std::fs::read(&w.path).unwrap();
    let mut state = State::load(&w.path).unwrap();
    begin(&mut state, A);
    let blocked = w.dir.0.join("blocked").join("sync-state.json");
    std::fs::create_dir_all(&blocked).unwrap();
    let mut saves = 0;
    assert!(!finish(
        &mut state,
        &mut |s| {
            saves += 1;
            s.save(&blocked).is_ok()
        },
        &w.keep,
        &|label, public| w.keep.remove_key(label, public),
    ));
    assert_eq!(saves, 1, "it stops at the first write");
    let account = AccountId::from_bytes([0x11; 16]);
    for label in [secrets_label(A, &account), stop_label(A, &account)] {
        assert!(w.keep.get(&label).is_some(), "{label} stays");
    }
    assert!(w.keep.key(LABEL_A).exists(), "A's device key stays");
    assert_eq!(std::fs::read(&w.path).unwrap(), before, "the state on disk");
    assert!(
        State::load(&w.path)
            .unwrap()
            .server(A)
            .unwrap()
            .account
            .is_some()
    );
    assert_eq!(state.dropping.len(), 1, "the record, for the next contact");
    assert!(w.finish(&mut state));
    w.the_rest_stays(&state);
    w.nothing_left();
}

/// E17-S3 round 2, the lead's ruling R2: the drop's last write (the
/// record's removal) fails after every removal was done: `finish` reports
/// the drop as not done and the record stays on disk, so the next start
/// (a state read again from the file) finishes it.
#[test]
fn e17s3_r2_a_failed_last_write_keeps_the_record_on_disk() {
    let w = world("last-write");
    let mut state = State::load(&w.path).unwrap();
    begin(&mut state, A);
    let blocked = w.dir.0.join("blocked").join("sync-state.json");
    std::fs::create_dir_all(&blocked).unwrap();
    let path = w.path.clone();
    let mut saves = 0;
    assert!(!finish(
        &mut state,
        &mut |s| {
            saves += 1;
            s.save(if saves == 1 { &path } else { &blocked }).is_ok()
        },
        &w.keep,
        &|label, public| w.keep.remove_key(label, public),
    ));
    assert_eq!(saves, 2);
    assert!(!w.keep.key(LABEL_A).exists(), "the removals were done");
    let read = State::load(&w.path).unwrap();
    assert_eq!(read.dropping.len(), 1, "the record on disk");
    assert_eq!(read.server(A).unwrap().account, None);
    let mut state = read;
    assert!(w.finish(&mut state));
    w.the_rest_stays(&state);
    w.nothing_left();
}

/// How long [`e17s3_drop_kill_child`] lives if nothing kills it.
const CHILD_LIFE: std::time::Duration = std::time::Duration::from_secs(10);

/// Stops the child at `at` when it is the `step` it was given: it marks
/// the folder and waits to be killed.
fn pause(dir: &Path, step: u8, at: u8) {
    if step == at {
        std::fs::write(dir.join("at"), [at]).unwrap();
        std::thread::sleep(CHILD_LIFE);
        std::process::exit(3);
    }
}

/// The store of the child: the `n`th removal (from 1) stops it first.
struct Stopping<'a> {
    files: &'a Files,
    dir: &'a Path,
    step: u8,
    calls: std::cell::Cell<u8>,
}

impl Keep for Stopping<'_> {
    fn put(&self, label: &str, secret: &SecretBytes) -> Result<(), AccountFail> {
        self.files.put(label, secret)
    }

    fn get(&self, label: &str) -> Option<SecretBytes> {
        self.files.get(label)
    }

    fn remove(&self, label: &str) -> Result<(), AccountFail> {
        self.calls.set(self.calls.get() + 1);
        // Step 1: the state written, nothing removed; step 4: one label
        // removed, the other not.
        pause(
            self.dir,
            self.step,
            if self.calls.get() == 1 { 1 } else { 4 },
        );
        self.files.remove(label)
    }
}

/// The child of the kill test: drops server A of the world in the folder it
/// is given and stops at the step it is given (1: after the state's first
/// write; 4: after one label; 2: after the labels, before the device key;
/// 3: after the device key, before the last write). With no folder, as
/// under a plain `--ignored`, it does nothing.
#[test]
#[ignore = "run by e17s3_a_kill_between_the_drops_steps_leaves_nothing_after_a_restart"]
fn e17s3_drop_kill_child() {
    let Some(arg) = std::env::var_os("LARSAL_E17S3_DROP") else {
        return;
    };
    let arg = arg.into_string().unwrap();
    let (dir, step) = arg.split_once('|').unwrap();
    let (dir, step) = (Path::new(dir), step.parse::<u8>().unwrap());
    let files = Files(dir.join("keep"));
    let path = dir.join("state").join("sync-state.json");
    let mut state = State::load(&path).unwrap();
    begin(&mut state, A);
    let writes = std::cell::Cell::new(0);
    let store = Stopping {
        files: &files,
        dir,
        step,
        calls: std::cell::Cell::new(0),
    };
    finish(
        &mut state,
        &mut |s| {
            writes.set(writes.get() + 1);
            if writes.get() == 2 {
                pause(dir, step, 3);
            }
            s.save(&path).is_ok()
        },
        &store,
        &|label, public| {
            pause(dir, step, 2);
            files.remove_key(label, public)
        },
    );
}

/// E17-S3, the lead's ruling (4)'s kill test (the T26 kill pattern): the
/// test's own child drops server A and is killed by its handle at each
/// point between the drop's steps. After the restart, which finishes the
/// recorded drop first, no dropped label is left, the search of ruling (7)
/// finds nothing, and the rest stays as after a drop that was not killed
/// (so the Mac can be added again: `e17s3_a_dropped_mac_is_added_again`).
#[test]
fn e17s3_a_kill_between_the_drops_steps_leaves_nothing_after_a_restart() {
    use std::process::{Child, Command, Stdio};
    /// Kills and reaps its child when dropped, also when the test panics.
    struct Killed(Child);
    impl Drop for Killed {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    for step in [1_u8, 4, 2, 3] {
        let w = world(&format!("kill{step}"));
        let child = Killed(
            Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "drop::tests::e17s3_drop_kill_child"])
                .env("LARSAL_E17S3_DROP", format!("{}|{step}", w.dir.0.display()))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let waited = std::time::Instant::now();
        while !std::fs::read(w.dir.0.join("at")).is_ok_and(|b| !b.is_empty()) {
            assert!(
                waited.elapsed() < CHILD_LIFE,
                "step {step}: the child never got there"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        drop(child);
        assert_eq!(std::fs::read(w.dir.0.join("at")).unwrap(), [step]);
        std::fs::remove_file(w.dir.0.join("at")).unwrap();
        let account = AccountId::from_bytes([0x11; 16]);
        let left = w.keep.get(&secrets_label(A, &account)).is_some();
        assert_eq!(left, step == 1, "step {step}: what the kill left");
        // The restart: the recorded drop is finished first.
        let mut state = State::load(&w.path).unwrap();
        assert_eq!(state.server(A).unwrap().account, None, "step {step}");
        assert_eq!(state.dropping.len(), 1, "step {step}");
        assert!(w.finish(&mut state), "step {step}");
        w.the_rest_stays(&state);
        w.nothing_left();
    }
}

/// E17-S3 end to end at the store's level, with Larsal's server in
/// process: N joins by approval; E revokes N; N's next call gets 401 and
/// its next sign-in 401, so N drops (the state and the map store of the
/// test seam, LD-317 (2)): no form of N's `S_acct`, identity key or
/// receiving seed is left in either, N's client forgets its keys, and N is
/// added again by approval and then, on another client, by Recovery Kit.
#[test]
fn e17s3_a_dropped_mac_is_added_again() {
    use crate::client::Server as Client;
    use crate::test_server::{Memory, TestClock, approve, larsal_server};
    use larsal_crypto::secret::SecretString;
    use larsal_platform::device_key::DeviceKey;
    let app = larsal_server();
    let t0 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let minute = std::cell::Cell::new(0);
    let later = || {
        minute.set(minute.get() + 1);
        app.seams.set_clock(t0 + 61 * minute.get());
    };
    later();
    let client = || Client::<DeviceKey>::new(&app.address(), app.pin).unwrap();
    let password = SecretString::new("demo-e17s3-pw".to_owned());
    let mut e = client();
    let made = e.sign_up(DeviceKey::test_seam().unwrap()).unwrap();
    let account = made.account_id;
    let kit = e
        .sign_up_account(&account, &password, &Memory::default())
        .unwrap();
    later();
    let mut n = client();
    let n_keep = Memory::default();
    let key = DeviceKey::test_seam().unwrap();
    let n_public = crate::client::Signer::public_key(&key).unwrap();
    let n_id = approve(&mut e, &mut n, key, &*TestClock::at(0), &password, &n_keep).unwrap();
    let address = n.address().to_owned();
    let label = secrets_label(&address, &account);
    let item = n_keep.get(&label).unwrap();
    let x = item.expose();
    let needles = [
        ("S_acct", encoded(&x[..32])),
        ("the identity key", encoded(&x[32..96])),
        ("the receiving seed", encoded(&x[96..])),
    ];
    drop(item);
    let dir = Scratch::new("again");
    let path = dir.0.join("sync-state.json");
    let vault = dir.0.join("n.larsalvault");
    std::fs::write(&vault, b"demo vault bytes").unwrap();
    let mut state = State {
        servers: vec![Entry {
            address: address.clone(),
            pin: app.pin,
            account: Some(Account {
                account,
                device: n_id,
                label: LABEL_A.to_owned(),
                public_key: n_public,
                kit_due: false,
            }),
        }],
        links: vec![link(&address, 0x5a, &vault)],
        ..State::default()
    };
    state.save(&path).unwrap();

    later();
    assert_eq!(e.revoke(&n_id), Ok(crate::client::Revoked::Done));
    assert!(n.list().is_err());
    assert!(n.must_drop());
    let removed = std::cell::RefCell::new(Vec::new());
    begin(&mut state, &address);
    assert!(finish(
        &mut state,
        &mut |s| s.save(&path).is_ok(),
        &n_keep,
        &|label, public| {
            removed.borrow_mut().push((label.to_owned(), *public));
            true
        },
    ));
    n.forget();
    assert_eq!(removed.into_inner(), [(LABEL_A.to_owned(), n_public)]);
    assert_eq!(n.account_id(), None);
    assert!(!n.signed_in());
    assert_eq!(std::fs::read(&vault).unwrap(), b"demo vault bytes");
    let stored: Vec<Vec<u8>> = n_keep
        .0
        .lock()
        .unwrap()
        .iter()
        .flat_map(|(l, v)| [l.as_bytes().to_vec(), v.expose().to_vec()])
        .collect();
    for (name, forms) in &needles {
        for form in forms {
            for (p, bytes) in files(&dir.0) {
                assert!(!has(&bytes, form), "{name} in {}", p.display());
            }
            for bytes in &stored {
                assert!(!has(bytes, form), "{name} in the store");
            }
        }
    }
    let saved = State::load(&path).unwrap();
    assert_eq!(saved.servers[0].account, None);
    assert!(saved.links.is_empty());

    // Added again by approval, with a new device key.
    later();
    let mut n = client();
    let again = Memory::default();
    approve(
        &mut e,
        &mut n,
        DeviceKey::test_seam().unwrap(),
        &*TestClock::at(0),
        &password,
        &again,
    )
    .unwrap();
    later();
    assert_eq!(n.devices().unwrap().len(), 2);

    // And by Recovery Kit, on another client.
    later();
    let mut k = client();
    k.recover(&kit, DeviceKey::test_seam().unwrap()).unwrap();
    k.restore(&kit, &password, &Memory::default()).unwrap();
    assert_eq!(k.account_id(), Some(account));
}

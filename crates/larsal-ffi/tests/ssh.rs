//! E9-S2 and E24-S3a wiring: the session's SSH agent work (spec INT-06)
//! through larsal-ffi's exports, on demo vaults made here, against Larsal's
//! own agent on a /tmp socket. Larsal is no
//! other agent's client (LD-385): the one test that names another agent
//! runs the session in a child process whose `SSH_AUTH_SOCK` is a decoy
//! agent, and counts the decoy's connections. Never the user's own agent.
//! Test names carry the rule.

#[path = "../../larsal-sshagent/tests/common/mod.rs"]
mod common;

use common::{Decoy, Dir, K1, PASS, identities, read_msg, run, s, timed, tool, unrelated_blob};
use larsal_crypto::kdf::Host;
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_ffi::edit::EditText;
use larsal_ffi::session::{Session, UnlockResult};
use larsal_ffi::ssh::{SshChoice, SshEvent, SshFailure, SshQuestionKind};
use larsal_format::keys::Credentials;
use larsal_format::limits::Limits;
use larsal_format::{Saved, save};
use larsal_hwkey::fido::SkKind;
use larsal_hwkey::fido_sim::{Authenticator, FidoSim, Touch};
use larsal_model::entry::Field;
use larsal_model::{Argon2Kind, Attachment, Encryption, Entry, Group, Kdf, Time, Uuid, Vault};
use larsal_sshagent::{SETTINGS_NAME, Settings, Source, SshKey};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const VAULT_PASS: &str = "demo-ssh-vault";
const E1: &str = "Server root · web-01";

/// K1e (K1 protected with `PASS`) and K2 (ECDSA P-256), made by
/// `ssh-keygen` in `dir`.
fn keys(dir: &Dir) -> (Vec<u8>, Vec<u8>) {
    std::fs::write(dir.join("k1e"), K1).unwrap();
    std::fs::set_permissions(dir.join("k1e"), PermissionsExt::from_mode(0o600)).unwrap();
    let keygen = |args: &[&str]| assert!(run(tool("ssh-keygen", &dir.0).args(args)), "{args:?}");
    keygen(&["-q", "-p", "-P", "", "-N", PASS, "-f", "k1e"]);
    keygen(&[
        "-q",
        "-t",
        "ecdsa",
        "-b",
        "256",
        "-N",
        "",
        "-C",
        "ecdsa@app",
        "-f",
        "k2",
    ]);
    (
        std::fs::read(dir.join("k1e")).unwrap(),
        std::fs::read(dir.join("k2")).unwrap(),
    )
}

fn blob(key: &[u8]) -> Vec<u8> {
    SshKey::read(key).unwrap().public_blob().to_vec()
}

fn att(name: &str, bytes: Vec<u8>) -> Attachment {
    Attachment {
        name: name.into(),
        data: Arc::new(SecretBytes::new(bytes)),
    }
}

/// An entry whose attachment `id_key` holds `key`, with `settings` (allow,
/// add on unlock, key in `id_key`, then `edit`) and `fields`.
fn ssh_entry(
    n: u8,
    title: &str,
    password: &str,
    key: Vec<u8>,
    edit: impl FnOnce(&mut Settings),
) -> Entry {
    let mut settings = Settings {
        allow: true,
        add_at_open: true,
        source: Source::Attachment,
        attachment_name: "id_key".into(),
        ..Settings::default()
    };
    edit(&mut settings);
    let mut e = Entry::new(Uuid([n; 16]), Time::from_unix(1_700_000_000).unwrap());
    for (name, value) in [
        ("Title", title),
        ("UserName", "root"),
        ("Password", password),
    ] {
        let field = Field {
            value: SecretString::new(value.to_owned()),
            protected: name == "Password",
        };
        e.set_field(name.to_owned(), field);
    }
    e.attachments = vec![
        att("id_key", key),
        att(
            std::str::from_utf8(&SETTINGS_NAME).unwrap(),
            settings.write().unwrap(),
        ),
    ];
    e
}

/// The vault file in `dir` (password `VAULT_PASS`, a fast KDF).
fn vault_file(dir: &Dir, entries: Vec<Entry>) -> String {
    vault_file_with(dir, entries, |_| {})
}

/// [`vault_file`] with `edit` applied to the vault first.
fn vault_file_with(dir: &Dir, entries: Vec<Entry>, edit: impl FnOnce(&mut Vault)) -> String {
    let now = Time::from_unix(1_700_000_000).unwrap();
    let mut root = Group::new(Uuid([0x01; 16]), "Demo".to_owned(), now);
    root.entries = entries;
    let mut vault = Vault::new(root, now);
    edit(&mut vault);
    vault.encryption = Encryption {
        kdf: Kdf::Argon2 {
            kind: Argon2Kind::Id,
            iterations: 2,
            memory_kib: 1024,
            lanes: 1,
        },
        ..Encryption::default()
    };
    let password = SecretString::new(VAULT_PASS.to_owned());
    let credentials = Credentials {
        password: Some(&password),
        key_file: None,
        hardware_key: None,
    };
    let mut host = Host {
        physical_memory: 8 << 30,
        logical_processors: 4,
        argon2_record: None,
        aes_record: None,
    };
    let Ok(Saved::File(saved)) = save(
        &vault,
        &credentials,
        None,
        &mut host,
        &Limits::DEFAULT,
        None,
        larsal_platform::macos::unix_time,
    ) else {
        panic!("save the demo vault");
    };
    let path = dir.join("ssh-demo.larsalvault");
    std::fs::write(&path, &saved.bytes).unwrap();
    path.to_string_lossy().into_owned()
}

/// A test session with the feature on: Larsal's own agent at
/// `dir/Larsal/agent.sock`.
fn session(dir: &Dir, question_time: Duration) -> Arc<Session> {
    session_with(dir, question_time, FidoSim::with(Vec::new()))
}

/// [`session`] with `sim` as the bus keys on a security key sign through
/// (E24-S3d; never a real device).
fn session_with(dir: &Dir, question_time: Duration, sim: FidoSim) -> Arc<Session> {
    let session = Session::new();
    session.set_ssh_options(dir.join("Larsal/agent.sock"), question_time);
    session.set_ssh_security_keys(sim);
    session.set_ssh_agent(true);
    session
}

fn unlock(session: &Session, path: &str) -> u64 {
    let id = session.open(path.to_owned()).unwrap();
    assert_eq!(
        session.unlock(id, Some(VAULT_PASS.into()), None),
        Ok(UnlockResult::Unlocked)
    );
    id
}

/// One request on an open connection to Larsal's socket.
fn call_on(stream: &mut UnixStream, body: &[u8]) -> Vec<u8> {
    stream
        .write_all(&u32::try_from(body.len()).unwrap().to_be_bytes())
        .unwrap();
    stream.write_all(body).unwrap();
    read_msg(stream)
}

fn sign_request(key: &[u8]) -> Vec<u8> {
    [&[13u8][..], &s(key), &s(b"demo data"), &0u32.to_be_bytes()].concat()
}

/// Sends a sign request for `key` on Larsal's socket from another thread.
fn sign_later(dir: &Dir, key: &[u8]) -> thread::JoinHandle<Vec<u8>> {
    let mut stream = UnixStream::connect(dir.join("Larsal/agent.sock")).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let body = sign_request(key);
    thread::spawn(move || call_on(&mut stream, &body))
}

/// The question once the window can read it.
fn question(session: &Session) -> larsal_ffi::ssh::SshQuestion {
    let t0 = Instant::now();
    loop {
        if let Some(q) = session.ssh_question() {
            return q;
        }
        assert!(t0.elapsed() < Duration::from_secs(10), "no question");
        thread::sleep(Duration::from_millis(10));
    }
}

/// The public blobs Larsal's own agent lists (request 11), in order.
fn own(dir: &Dir) -> Vec<Vec<u8>> {
    identities(&common::call(&dir.join("Larsal/agent.sock"), &[11]))
        .into_iter()
        .map(|(blob, _)| blob)
        .collect()
}

/// K1e protected again with 200 bcrypt rounds: its decryption takes long
/// enough to land a lock, a turn-off or a look inside it.
fn slow_key(dir: &Dir) -> Vec<u8> {
    let rounds = ["-q", "-p", "-P", PASS, "-N", PASS, "-a", "200", "-f", "k1e"];
    assert!(run(tool("ssh-keygen", &dir.0).args(rounds)));
    std::fs::read(dir.join("k1e")).unwrap()
}

/// How long this thread takes to decrypt `key` itself, asserted to be long
/// enough for the tests that land something inside Larsal's decryption.
fn decrypt_time(key: &[u8]) -> Duration {
    let t0 = Instant::now();
    SshKey::read(key)
        .unwrap()
        .unlock(&common::pass(PASS))
        .unwrap();
    let took = t0.elapsed();
    assert!(
        took > Duration::from_millis(600),
        "the key decrypts too fast to land anything inside: {took:?}"
    );
    took
}

#[test]
fn int06_22_unlock_loads_off_the_calling_thread_and_mi06_18_names_the_failures() {
    let _t = timed();
    let dir = Dir::new("f");
    keys(&dir);
    let slow = slow_key(&dir);
    let path = vault_file(
        &dir,
        vec![
            ssh_entry(1, E1, PASS, slow.clone(), |_| {}),
            ssh_entry(2, "Old key", "", b"not a key".to_vec(), |_| {}),
        ],
    );
    let session = session(&dir, Duration::from_secs(60));
    unlock(&session, &path);
    // The unlock returned while Larsal's own thread still decrypts the key
    // (over 600 ms, measured below; a busy Mac only makes it longer).
    let at_return = own(&dir);
    decrypt_time(&slow);
    session.ssh_settled();
    assert!(at_return.is_empty(), "the unlock waited for the key");
    assert_eq!(own(&dir), [blob(&slow)], "loaded off the calling thread");
    let failures = session.take_ssh_failures();
    assert_eq!(
        failures,
        [SshFailure {
            title: "Old key".into(),
            id: "MI06-10".into(),
            message: "id_key is not an SSH private key Larsal can read.".into(),
        }]
    );
    assert_eq!(
        session.take_banner().as_deref(),
        Some("Some SSH keys were not loaded: Old key.")
    );
}

#[test]
fn ld203_5_otp_field_as_key_passphrase_gives_mi06_14() {
    let _t = timed();
    let dir = Dir::new("o");
    let (k1e, _) = keys(&dir);
    let mut e = ssh_entry(1, E1, "{S:otp}", k1e, |_| {});
    e.set_field(
        "otp".into(),
        Field {
            value: SecretString::new("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP".into()),
            protected: true,
        },
    );
    let path = vault_file(&dir, vec![e]);
    let session = session(&dir, Duration::from_secs(60));
    unlock(&session, &path);
    session.ssh_settled();
    let failures = session.take_ssh_failures();
    assert_eq!(
        failures.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(),
        ["MI06-14"],
        "{failures:?}"
    );
    assert!(own(&dir).is_empty());
}

/// INT-06.24, E24-S15 (INT-06.E24.15, LD-387): the lock drops every key of
/// the vault, the one marked remove-on-lock and the one that is not; a
/// second lock finds nothing; the next unlock loads both again.
#[test]
fn int06_24_e24_s15_lock_removes_every_key_whatever_remove_on_lock() {
    let _t = timed();
    let dir = Dir::new("l");
    let (k1e, k2) = keys(&dir);
    let path = vault_file(
        &dir,
        vec![
            ssh_entry(1, E1, PASS, k1e.clone(), |s| s.remove_at_close = true),
            ssh_entry(2, "File key", "", k2.clone(), |_| {}),
        ],
    );
    let session = session(&dir, Duration::from_secs(60));
    let id = unlock(&session, &path);
    session.ssh_settled();
    assert_eq!(own(&dir), [blob(&k1e), blob(&k2)]);
    session.lock(id).unwrap();
    assert!(own(&dir).is_empty(), "LD-387: every key leaves at lock");
    session.lock(id).unwrap();
    assert!(own(&dir).is_empty());
    assert_eq!(
        session.unlock(id, Some(VAULT_PASS.into()), None),
        Ok(UnlockResult::Unlocked)
    );
    session.ssh_settled();
    assert_eq!(own(&dir), [blob(&k1e), blob(&k2)]);
}

#[test]
fn int06_24_close_and_lock_all_do_the_same() {
    let _t = timed();
    let dir = Dir::new("c");
    let (k1e, _) = keys(&dir);
    let path = vault_file(&dir, vec![ssh_entry(1, E1, PASS, k1e, |_| {})]);
    let session = session(&dir, Duration::from_secs(60));
    let id = unlock(&session, &path);
    session.ssh_settled();
    assert_eq!(own(&dir).len(), 1);
    session.close(id).unwrap();
    assert!(own(&dir).is_empty(), "close");
    unlock(&session, &path);
    session.ssh_settled();
    assert_eq!(own(&dir).len(), 1);
    session.lock_all();
    assert!(own(&dir).is_empty(), "lock all");
}

/// E24-S15 (INT-06.E24.15, LD-387): lock, lock-all and close drop the
/// vault's SSH keys before they wait for the session's state, so a save or
/// any slow work holding the state never delays the revocation. With the
/// state held, each of them has already emptied Larsal's agent and
/// refuses a signature while it still waits; it ends once the state is
/// free.
#[test]
fn e24_s15_ld387_the_lock_drops_ssh_keys_before_it_waits_for_the_vault() {
    let _t = timed();
    let dir = Dir::new("h");
    let (_, k2) = keys(&dir);
    let path = vault_file(&dir, vec![ssh_entry(2, "File key", "", k2.clone(), |_| {})]);
    let session = session(&dir, Duration::from_secs(60));
    let id = unlock(&session, &path);
    type Step = fn(&Session, u64);
    let steps: [(&str, Step); 3] = [
        ("lock", |s, id| s.lock(id).unwrap()),
        ("lock all", |s, _| s.lock_all()),
        ("close", |s, id| s.close(id).unwrap()),
    ];
    for (name, step) in steps {
        session.ssh_settled();
        assert_eq!(own(&dir), [blob(&k2)], "{name}: loaded");
        let held = session.hold_state_for_tests();
        let s = Arc::clone(&session);
        let lock = thread::spawn(move || step(&s, id));
        let t0 = Instant::now();
        while !own(&dir).is_empty() {
            assert!(
                t0.elapsed() < Duration::from_secs(10),
                "{name}: the key stayed while the lock waited for the state"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let refused = common::call(&dir.join("Larsal/agent.sock"), &sign_request(&blob(&k2)));
        assert!(!lock.is_finished(), "{name}: the lock did not wait");
        drop(held);
        lock.join().unwrap();
        assert_eq!(refused, [5], "{name}: a signature after the lock began");
        if name == "close" {
            assert!(session.vaults().is_empty());
        } else {
            assert!(session.vaults().iter().all(|v| v.locked), "{name}");
            assert_eq!(
                session.unlock(id, Some(VAULT_PASS.into()), None),
                Ok(UnlockResult::Unlocked)
            );
        }
    }
}

/// INT-06.25 with LD-387: quit locks every vault, so Larsal's agent is
/// empty before it stops; then its socket goes.
#[test]
fn int06_25_quit_removes_every_key_and_larsals_socket() {
    let _t = timed();
    let dir = Dir::new("q");
    let (k1e, k2) = keys(&dir);
    let path = vault_file(
        &dir,
        vec![
            ssh_entry(1, E1, PASS, k1e, |s| s.confirm = true),
            ssh_entry(2, "File key", "", k2, |_| {}),
        ],
    );
    let session = session(&dir, Duration::from_secs(60));
    unlock(&session, &path);
    session.ssh_settled();
    assert_eq!(own(&dir).len(), 2);
    // Quit as the window does it: lock every vault, then stop Larsal's agent.
    session.lock_all();
    assert!(own(&dir).is_empty());
    session.stop_ssh_agent();
    assert!(!dir.join("Larsal/agent.sock").exists());
}

/// INT-06.21: while the feature is off no socket is opened and no key is
/// loaded; turned on later, Larsal's agent holds nothing of that unlock.
#[test]
fn int06_21_feature_off_opens_no_socket_and_loads_nothing() {
    let _t = timed();
    let dir = Dir::new("n");
    let (k1e, _) = keys(&dir);
    let path = vault_file(&dir, vec![ssh_entry(1, E1, PASS, k1e, |_| {})]);
    let session = Session::new();
    session.set_ssh_options(dir.join("Larsal/agent.sock"), Duration::from_secs(60));
    session.set_ssh_security_keys(FidoSim::with(Vec::new()));
    session.set_ssh_agent(false);
    let id = unlock(&session, &path);
    session.ssh_settled();
    assert!(!dir.join("Larsal/agent.sock").exists());
    let info = session.ssh_agent_info();
    assert!(!info.running && info.error.is_none(), "{info:?}");
    session.set_ssh_agent(true);
    assert!(own(&dir).is_empty());
    session.lock(id).unwrap();
    session.stop_ssh_agent();
}

/// E24-S07 and E24-S15 (lead ruling (D), C1-04; Checker 1's probe turned
/// round): while Larsal's agent cannot start (a file in its socket's place),
/// an unlock decrypts and holds nothing; once a start succeeds, the vault's
/// keys load from its next unlock on.
#[test]
fn e24_s07_s15_an_unlock_while_the_agent_cannot_start_loads_nothing() {
    let _t = timed();
    let dir = Dir::new("n");
    let (_, k2) = keys(&dir);
    let path = vault_file(&dir, vec![ssh_entry(1, E1, "", k2.clone(), |_| {})]);
    std::fs::create_dir_all(dir.join("Larsal")).unwrap();
    std::fs::write(dir.join("Larsal/agent.sock"), b"in the way").unwrap();
    let session = session(&dir, Duration::from_secs(60));
    let info = session.ssh_agent_info();
    assert!(!info.running && info.error.is_some(), "{info:?}");
    let id = unlock(&session, &path);
    session.ssh_settled();
    assert_eq!(
        std::fs::read(dir.join("Larsal/agent.sock")).unwrap(),
        b"in the way"
    );
    std::fs::remove_file(dir.join("Larsal/agent.sock")).unwrap();
    session.set_ssh_agent(true);
    assert!(session.ssh_agent_info().running);
    assert!(
        own(&dir).is_empty(),
        "held since an unlock made while no agent ran"
    );
    session.lock(id).unwrap();
    assert_eq!(
        session.unlock(id, Some(VAULT_PASS.into()), None),
        Ok(UnlockResult::Unlocked)
    );
    session.ssh_settled();
    assert_eq!(own(&dir), [blob(&k2)], "the next unlock loads it");
    session.lock(id).unwrap();
    assert!(own(&dir).is_empty());
    session.stop_ssh_agent();
}

/// INT-06.26: turning the feature off empties Larsal's agent and closes its
/// socket; turned on again, it holds nothing until the next unlock.
#[test]
fn int06_26_turning_off_empties_larsals_agent_and_closes_its_socket() {
    let _t = timed();
    let dir = Dir::new("t");
    let (k1e, _) = keys(&dir);
    let path = vault_file(
        &dir,
        vec![ssh_entry(1, E1, PASS, k1e.clone(), |s| {
            s.remove_at_close = true
        })],
    );
    let session = session(&dir, Duration::from_secs(60));
    let info = session.ssh_agent_info();
    assert!(info.running && info.error.is_none(), "Ready: {info:?}");
    assert_eq!(
        info.setup_line,
        format!(
            "IdentityAgent \"{}\"",
            dir.join("Larsal/agent.sock").display()
        )
    );
    unlock(&session, &path);
    session.ssh_settled();
    assert_eq!(own(&dir), [blob(&k1e)]);
    session.set_ssh_agent(false);
    assert!(!dir.join("Larsal/agent.sock").exists());
    let off = session.ssh_agent_info();
    assert!(!off.running && off.setup_line == info.setup_line, "{off:?}");
    session.set_ssh_agent(true);
    assert!(own(&dir).is_empty(), "a key outlived the turn-off");
}

/// E1 asks before each use; Larsal's agent holds it once the vault unlocks.
fn asking(tag: &str, question_time: Duration) -> (Dir, Arc<Session>, u64, Vec<u8>) {
    let dir = Dir::new(tag);
    let (k1e, _) = keys(&dir);
    let path = vault_file(
        &dir,
        vec![ssh_entry(1, E1, PASS, k1e.clone(), |s| s.confirm = true)],
    );
    let session = session(&dir, question_time);
    let id = unlock(&session, &path);
    session.ssh_settled();
    assert_eq!(own(&dir), [blob(&k1e)], "INT-06.31: in Larsal's agent");
    (dir, session, id, blob(&k1e))
}

#[test]
fn int06_34_the_window_answers_allow_once_signs_and_deny_refuses() {
    let _t = timed();
    let (dir, session, _, key) = asking("a", Duration::from_secs(60));
    let reply = sign_later(&dir, &key);
    let q = question(&session);
    assert_eq!(q.heading, format!("Allow one use of {E1}?"));
    assert_eq!(q.text, "Ask before each use is on.");
    assert_eq!(q.kind, SshQuestionKind::Once);
    assert!(!q.until_lock);
    session.answer_ssh_question(q.id, SshChoice::AllowOnce, Some(VAULT_PASS.into()));
    assert_eq!(reply.join().unwrap()[0], 14, "a signature");
    assert_eq!(session.ssh_question(), None, "the dialog closes");
    let reply = sign_later(&dir, &key);
    let q = question(&session);
    session.answer_ssh_question(q.id, SshChoice::Deny, None);
    assert_eq!(reply.join().unwrap(), [5]);
    // A late or wrong answer is ignored.
    session.answer_ssh_question(q.id, SshChoice::AllowOnce, Some(VAULT_PASS.into()));
    assert_eq!(session.ssh_question(), None);
}

#[test]
fn int06_34_sr16_lock_closes_the_question_as_deny() {
    let _t = timed();
    let (dir, session, id, key) = asking("k", Duration::from_secs(60));
    let reply = sign_later(&dir, &key);
    question(&session);
    let t0 = Instant::now();
    session.lock(id).unwrap();
    assert_eq!(reply.join().unwrap(), [5]);
    assert!(t0.elapsed() < Duration::from_secs(1), "{:?}", t0.elapsed());
    assert_eq!(session.ssh_question(), None);
}

/// SR-16 then a turn-off and a turn-on: the new Larsal's agent asks again
/// after the lock ended the old agent's question (question ids rise across
/// agents, so the old cancel never ends a new question).
#[test]
fn int06_34_a_new_agent_asks_again_after_a_lock_ended_a_question() {
    let _t = timed();
    let (dir, session, id, key) = asking("r", Duration::from_secs(60));
    let reply = sign_later(&dir, &key);
    question(&session);
    session.lock(id).unwrap();
    assert_eq!(reply.join().unwrap(), [5]);
    session.set_ssh_agent(false);
    session.set_ssh_agent(true);
    assert_eq!(
        session.unlock(id, Some(VAULT_PASS.into()), None),
        Ok(UnlockResult::Unlocked)
    );
    session.ssh_settled();
    let reply = sign_later(&dir, &key);
    let q = question(&session);
    session.answer_ssh_question(q.id, SshChoice::AllowOnce, Some(VAULT_PASS.into()));
    assert_eq!(reply.join().unwrap()[0], 14, "a signature");
}

#[test]
fn int06_34_no_answer_within_the_question_time_is_deny() {
    let _t = timed();
    let (dir, session, _, key) = asking("w", Duration::from_secs(1));
    let reply = sign_later(&dir, &key);
    let q = question(&session);
    let t0 = Instant::now();
    assert_eq!(reply.join().unwrap(), [5]);
    assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
    assert_eq!(session.ssh_question(), None);
    session.answer_ssh_question(q.id, SshChoice::AllowOnce, Some(VAULT_PASS.into()));
    assert_eq!(session.ssh_question(), None);
}

/// AT-H01 and INT-06.31 while a key decrypts: the slow key (`edit` picks
/// its settings), and `end` (a lock or the turn-off) lands 300 ms after the
/// unlock, while Larsal decrypts it. The test then decrypts the same key
/// itself, which ends after Larsal's own decryption, and waits 0.5 s more
/// for a load that should not come.
fn end_while_decrypting(
    tag: &str,
    edit: impl FnOnce(&mut Settings),
    end: impl FnOnce(&Session, u64),
) -> (Dir, Arc<Session>) {
    let dir = Dir::new(tag);
    keys(&dir);
    let slow = slow_key(&dir);
    let path = vault_file(&dir, vec![ssh_entry(1, E1, PASS, slow.clone(), edit)]);
    let session = session(&dir, Duration::from_secs(60));
    let id = unlock(&session, &path);
    thread::sleep(Duration::from_millis(300));
    end(&session, id);
    decrypt_time(&slow);
    thread::sleep(Duration::from_millis(500));
    session.ssh_settled();
    (dir, session)
}

#[test]
fn int06_24_at_h01_a_lock_during_decryption_loads_nothing() {
    let _t = timed();
    let (dir, _session) = end_while_decrypting(
        "ds",
        |s| s.remove_at_close = true,
        |session, id| session.lock(id).unwrap(),
    );
    assert!(own(&dir).is_empty(), "AT-H01: loaded after the lock");
}

#[test]
fn int06_31_a_lock_during_decryption_adds_nothing_to_apps_agent() {
    let _t = timed();
    let (dir, _session) = end_while_decrypting(
        "do",
        |s| s.confirm = true,
        |session, id| session.lock(id).unwrap(),
    );
    assert!(own(&dir).is_empty(), "AT-C01: a key of a locked vault");
}

#[test]
fn int06_26_turning_off_during_decryption_adds_nothing() {
    let _t = timed();
    let (dir, session) =
        end_while_decrypting("dt", |_| {}, |session, _| session.set_ssh_agent(false));
    session.set_ssh_agent(true);
    assert!(own(&dir).is_empty(), "loaded after the turn-off");
}

/// LD-207: three entries whose Title is protected by its own flag (`own`)
/// or by the vault's flag (a saved vault marks the field too, so the flag
/// alone is tested on a vault in memory in larsal-sshagent): one whose key
/// attachment is missing (MI06-06), one that asks (`ask`, its key and
/// password; Larsal calls the key `name`), and one ordinary key. The
/// failure, MI06-18 and the question carry the mask, never a title; the
/// lock shows nothing.
fn protected_titles(tag: &str, own_flag: bool, edit_keys: impl FnOnce(&Dir)) {
    let mask = larsal_core::health::MASKED_TITLE;
    let dir = Dir::new(tag);
    keys(&dir);
    edit_keys(&dir);
    let k1e = std::fs::read(dir.join("k1e")).unwrap();
    let k2 = std::fs::read(dir.join("k2")).unwrap();
    let (ask, ask_pass, file, file_pass, name) = if own_flag {
        (k1e, PASS, k2, "", "demo@app".to_owned())
    } else {
        let name = SshKey::read(&k2).unwrap().fingerprint().to_owned();
        (k2, "", k1e, PASS, name)
    };
    let titled = |mut e: Entry, title: &str| {
        let value = SecretString::new(title.to_owned());
        e.set_field(
            "Title".into(),
            Field {
                value,
                protected: own_flag,
            },
        );
        e
    };
    let entries = vec![
        titled(
            ssh_entry(1, E1, "", b"x".to_vec(), |s| {
                s.attachment_name = "missing".into()
            }),
            "Secret bad title",
        ),
        titled(
            ssh_entry(2, E1, ask_pass, ask.clone(), |s| s.confirm = true),
            "Secret ask title",
        ),
        titled(
            ssh_entry(3, E1, file_pass, file.clone(), |_| {}),
            "Secret file title",
        ),
    ];
    let path = vault_file_with(&dir, entries, |v| {
        v.meta.memory_protection.title = !own_flag
    });
    let session = session(&dir, Duration::from_secs(60));
    let id = unlock(&session, &path);
    session.ssh_settled();
    let failures = session.take_ssh_failures();
    assert_eq!(
        failures,
        [SshFailure {
            title: mask.into(),
            id: "MI06-06".into(),
            message: format!("“{mask}” has no attachment named missing."),
        }]
    );
    let loaded = session.take_banner().unwrap_or_default();
    assert_eq!(loaded, format!("Some SSH keys were not loaded: {mask}."));
    assert_eq!(own(&dir), [blob(&ask), blob(&file)]);
    let reply = sign_later(&dir, &blob(&ask));
    let q = question(&session);
    assert_eq!(q.heading, format!("Allow one use of {name}?"));
    session.answer_ssh_question(q.id, SshChoice::Deny, None);
    assert_eq!(reply.join().unwrap(), [5]);
    session.lock(id).unwrap();
    session.ssh_settled();
    assert_eq!(session.take_banner(), None, "the lock has nothing to say");
    let seen = format!("{failures:?} {loaded} {q:?}");
    assert!(!seen.contains("Secret"), "{seen}");
}

#[test]
fn ld207_a_title_protected_by_its_own_flag_never_reaches_the_window() {
    let _t = timed();
    protected_titles("pf", true, |_| {});
}

#[test]
fn ld207_a_vault_saved_with_the_title_flag_never_shows_a_title() {
    let _t = timed();
    // K2 without a comment: the question names it by its fingerprint.
    protected_titles("pv", false, |dir| {
        let args = ["-q", "-c", "-C", "", "-P", "", "-f", "k2"];
        assert!(run(tool("ssh-keygen", &dir.0).args(args)));
    });
}

#[test]
fn mod13_8_a_forced_key_change_adds_no_key_until_the_key_is_changed() {
    let _t = timed();
    let dir = Dir::new("k");
    let (_, k2) = keys(&dir);
    let entries = vec![ssh_entry(2, "File key", "", k2.clone(), |_| {})];
    let path = vault_file_with(&dir, entries, |v| {
        v.meta.master_key_change_force_once = true;
    });
    let session = session(&dir, Duration::from_secs(60));
    let id = unlock(&session, &path);
    session.ssh_settled();
    assert!(own(&dir).is_empty(), "no key behind the forced prompt");
    // Change now (MOD-12.10), then the prompt ends: the held-back keys go.
    let vs = larsal_ffi::vault_settings::VaultSettings::new(Arc::clone(&session), id);
    vs.set_password("orchid-meteor-pine-quartz-41".into())
        .unwrap();
    vs.set_repeat("orchid-meteor-pine-quartz-41".into())
        .unwrap();
    assert_eq!(
        vs.change_password(vec![]).unwrap(),
        larsal_ffi::wizard::Outcome::Done
    );
    assert!(session.end_key_change(id).unwrap());
    session.ssh_settled();
    assert_eq!(own(&dir), [blob(&k2)]);
}

/// The child test `e24_s07_ld385_the_session_never_reaches_another_agent`
/// starts.
const CHILD: &str = "e24_s07_ld385_child_runs_the_session_with_a_decoy_as_ssh_auth_sock";

/// E24-S07 (INT-06.E24.07, LD-385) through the session: in a process whose
/// `SSH_AUTH_SOCK` is a decoy agent holding an unrelated key, the session
/// loads, lists, signs, asks, locks, unlocks, turns off and quits, and
/// never connects to the decoy: nothing added there, nothing removed there,
/// nothing forwarded there, its key never listed.
#[test]
fn e24_s07_ld385_the_session_never_reaches_another_agent() {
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
    let kept = identities(&common::call(&decoy.path, &[11]));
    assert_eq!(kept, [(unrelated_blob(), "unrelated@elsewhere".to_owned())]);
    assert_eq!(decoy.connections(), 1, "this test's own look");
}

#[test]
#[ignore = "run by e24_s07_ld385_the_session_never_reaches_another_agent in a child process"]
fn e24_s07_ld385_child_runs_the_session_with_a_decoy_as_ssh_auth_sock() {
    let Some(path) = std::env::var_os("LARSAL_E24_CHILD_DIR").map(PathBuf::from) else {
        return;
    };
    assert_eq!(
        std::env::var_os("SSH_AUTH_SOCK"),
        Some(path.join("decoy.sock").into_os_string())
    );
    // The parent's folder: the parent removes it, never this process.
    let dir = std::mem::ManuallyDrop::new(Dir(path));
    let (k1e, k2) = keys(&dir);
    let vault = vault_file(
        &dir,
        vec![
            ssh_entry(1, E1, PASS, k1e.clone(), |s| s.confirm = true),
            ssh_entry(2, "File key", "", k2.clone(), |_| {}),
        ],
    );
    let session = session(&dir, Duration::from_secs(10));
    let id = unlock(&session, &vault);
    session.ssh_settled();
    assert_eq!(own(&dir), [blob(&k1e), blob(&k2)]);
    let listed = tool("ssh-add", &dir.0)
        .env("SSH_AUTH_SOCK", dir.join("Larsal/agent.sock"))
        .arg("-L")
        .output()
        .unwrap();
    let listed = String::from_utf8(listed.stdout).unwrap();
    assert_eq!(listed.lines().count(), 2, "{listed}");
    assert!(!listed.contains("unrelated@elsewhere"), "{listed}");
    let sock = dir.join("Larsal/agent.sock");
    let reply = sign_later(&dir, &blob(&k2));
    let q = question(&session);
    session.answer_ssh_question(q.id, SshChoice::AllowOnce, Some(VAULT_PASS.into()));
    assert_eq!(reply.join().unwrap()[0], 14);
    let reply = sign_later(&dir, &blob(&k1e));
    let q = question(&session);
    session.answer_ssh_question(q.id, SshChoice::AllowOnce, Some(VAULT_PASS.into()));
    assert_eq!(reply.join().unwrap()[0], 14);
    // An add (17) is refused; remove-all (19) empties Larsal's agent only.
    let add = [&[17u8][..], &s(b"ssh-ed25519")].concat();
    assert_eq!(common::call(&sock, &add), [5]);
    assert_eq!(common::call(&sock, &[19]), [6]);
    assert!(own(&dir).is_empty());
    session.lock(id).unwrap();
    assert_eq!(
        session.unlock(id, Some(VAULT_PASS.into()), None),
        Ok(UnlockResult::Unlocked)
    );
    session.ssh_settled();
    assert_eq!(own(&dir).len(), 2);
    session.set_ssh_agent(false);
    session.set_ssh_agent(true);
    session.lock(id).unwrap();
    assert_eq!(
        session.unlock(id, Some(VAULT_PASS.into()), None),
        Ok(UnlockResult::Unlocked)
    );
    session.ssh_settled();
    assert_eq!(own(&dir).len(), 2);
    session.lock_all();
    assert!(own(&dir).is_empty());
    session.stop_ssh_agent();
}

/// A git SSHSIG payload (PROTOCOL.sshsig) signed with `key`.
fn git_request(key: &[u8], n: u8) -> Vec<u8> {
    let mut data = b"SSHSIG".to_vec();
    data.extend_from_slice(&s(b"git"));
    data.extend_from_slice(&s(b""));
    data.extend_from_slice(&s(b"sha512"));
    data.extend_from_slice(&s(&[n; 64]));
    [&[13u8][..], &s(key), &s(&data), &0u32.to_be_bytes()].concat()
}

fn git_later(dir: &Dir, key: &[u8], n: u8) -> thread::JoinHandle<Vec<u8>> {
    let mut stream = UnixStream::connect(dir.join("Larsal/agent.sock")).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let body = git_request(key, n);
    thread::spawn(move || call_on(&mut stream, &body))
}

/// E24-S11 (INT-06.E24.11): every Allow needs the vault password, checked
/// in Rust through the unlock's key derivation: a wrong one and none are
/// Deny and sign nothing, and a retry asks again; the right one signs that
/// request only, and a second answer to the same question is ignored.
#[test]
fn e24_s11_an_allow_needs_the_vault_password_checked_in_rust() {
    let _t = timed();
    let (dir, session, _, key) = asking("a", Duration::from_secs(60));
    let reply = sign_later(&dir, &key);
    let q = question(&session);
    assert!(!session.answer_ssh_question(q.id, SshChoice::AllowOnce, Some("wrong".into())));
    assert_eq!(reply.join().unwrap(), [5], "a wrong password signs nothing");
    let reply = sign_later(&dir, &key);
    let q = question(&session);
    assert!(!session.answer_ssh_question(q.id, SshChoice::AllowOnce, None));
    assert_eq!(reply.join().unwrap(), [5], "no password signs nothing");
    let reply = sign_later(&dir, &key);
    let q = question(&session);
    assert!(session.answer_ssh_question(q.id, SshChoice::AllowOnce, Some(VAULT_PASS.into())));
    assert!(
        !session.answer_ssh_question(q.id, SshChoice::AllowOnce, Some(VAULT_PASS.into())),
        "one answer per question"
    );
    assert_eq!(reply.join().unwrap()[0], 14);
    // Allow Until Lock is not offered for a key that asks first: Deny.
    let reply = sign_later(&dir, &key);
    let q = question(&session);
    assert!(!session.answer_ssh_question(q.id, SshChoice::AllowUntilLock, Some(VAULT_PASS.into())));
    assert_eq!(reply.join().unwrap(), [5]);
    assert!(session.ssh_grants().is_empty());
    // The password as typed into the window's field, kept in Rust only for
    // that question: the last value counts.
    let reply = sign_later(&dir, &key);
    let q = question(&session);
    session.ssh_password_typed(q.id, "wrong".into());
    session.ssh_password_typed(q.id, VAULT_PASS.into());
    assert!(session.answer_ssh_question(q.id, SshChoice::AllowOnce, None));
    assert_eq!(reply.join().unwrap()[0], 14);
    let reply = sign_later(&dir, &key);
    let q = question(&session);
    session.ssh_password_typed(q.id + 1, VAULT_PASS.into());
    assert!(
        !session.answer_ssh_question(q.id, SshChoice::AllowOnce, None),
        "another question's field"
    );
    assert_eq!(reply.join().unwrap(), [5]);
}

/// E24-S10 and E24-S16 through the session: Allow Until Lock for a git
/// signature lists one grant with public metadata; the next request of
/// this program signs without a question; Revoke ends it, and so do sleep,
/// a user switch and quit (each one checked); the lock ends it too.
#[test]
fn e24_s10_s16_grants_are_listed_revoked_and_ended_by_events() {
    let _t = timed();
    let dir = Dir::new("a");
    let (_, k2) = keys(&dir);
    let path = vault_file(&dir, vec![ssh_entry(2, "File key", "", k2.clone(), |_| {})]);
    let session = session(&dir, Duration::from_secs(60));
    let id = unlock(&session, &path);
    session.ssh_settled();
    let key = blob(&k2);
    let grant = |n: u8| {
        let reply = git_later(&dir, &key, n);
        let q = question(&session);
        assert_eq!((q.kind, q.until_lock), (SshQuestionKind::Approval, true));
        assert!(
            q.digest
                .as_deref()
                .is_some_and(|d| d.starts_with("SHA-512 "))
        );
        assert!(session.answer_ssh_question(
            q.id,
            SshChoice::AllowUntilLock,
            Some(VAULT_PASS.into())
        ));
        assert_eq!(reply.join().unwrap()[0], 14);
    };
    grant(1);
    let grants = session.ssh_grants();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].purpose, "Git signing");
    assert_eq!(grants[0].duration, "Until lock");
    assert!(grants[0].fingerprint.starts_with("SHA256:"));
    let seen = format!("{grants:?}");
    assert!(!seen.contains("BEGIN"), "{seen}");
    // Under the grant: no question.
    assert_eq!(git_later(&dir, &key, 2).join().unwrap()[0], 14);
    assert_eq!(session.ssh_question(), None);
    assert!(session.revoke_ssh_grant(grants[0].id));
    assert!(session.ssh_grants().is_empty(), "revoked");
    for event in [SshEvent::Sleep, SshEvent::UserSwitch, SshEvent::Quit] {
        grant(3);
        assert_eq!(session.ssh_grants().len(), 1);
        session.ssh_event(event);
        assert!(session.ssh_grants().is_empty(), "{event:?} ends it");
    }
    grant(4);
    session.lock(id).unwrap();
    assert!(session.ssh_grants().is_empty(), "the lock ends it");
}

/// E24-S16 (INT-06.E24.16, lead ruling (G)) through the session: Revoke All
/// while a question shows takes it off the screen with no answer (the
/// window's next read finds none, and the request gets Deny), and an Allow
/// with the right password that comes after it signs nothing.
#[test]
fn e24_s16_revoke_all_closes_the_shown_question_and_its_late_allow_signs_nothing() {
    let _t = timed();
    let dir = Dir::new("a");
    let (_, k2) = keys(&dir);
    let path = vault_file(&dir, vec![ssh_entry(2, "File key", "", k2.clone(), |_| {})]);
    let session = session(&dir, Duration::from_secs(60));
    unlock(&session, &path);
    session.ssh_settled();
    let reply = git_later(&dir, &blob(&k2), 1);
    let q = question(&session);
    session.revoke_all_ssh_grants();
    let t0 = Instant::now();
    while session.ssh_question().is_some() {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "still on the screen"
        );
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(reply.join().unwrap(), [5], "Deny");
    assert!(
        !session.answer_ssh_question(q.id, SshChoice::AllowOnce, Some(VAULT_PASS.into())),
        "a late Allow is ignored"
    );
    assert!(session.ssh_grants().is_empty());
}

/// E24-S16 (INT-06.E24.16) through the session: an edit of an approved
/// key's entry makes its loaded revision unusable at once: the next request
/// signs nothing and asks nothing, the key leaves Larsal's agent, its grant
/// ends, and the other entry's key stays. Once the vault locked and unlocked
/// again, the loaded revision is asked anew.
#[test]
fn e24_s16_an_edit_of_the_entry_ends_its_revision_and_grant() {
    let _t = timed();
    let dir = Dir::new("a");
    let (k1e, k2) = keys(&dir);
    let path = vault_file(
        &dir,
        vec![
            ssh_entry(1, E1, PASS, k1e.clone(), |s| s.confirm = true),
            ssh_entry(2, "File key", "", k2.clone(), |_| {}),
        ],
    );
    let session = session(&dir, Duration::from_secs(60));
    let id = unlock(&session, &path);
    session.ssh_settled();
    let key = blob(&k2);
    let reply = git_later(&dir, &key, 1);
    let q = question(&session);
    assert!(session.answer_ssh_question(q.id, SshChoice::AllowUntilLock, Some(VAULT_PASS.into())));
    assert_eq!(reply.join().unwrap()[0], 14);
    assert_eq!(session.ssh_grants().len(), 1);
    session.begin_edit(id, "02".repeat(16)).unwrap();
    session
        .set_text(id, EditText::Title, "File key (renamed)".into())
        .unwrap();
    session.commit_edit(id).unwrap();
    assert_eq!(
        own(&dir),
        [blob(&k1e)],
        "the edited key left; the other stays"
    );
    assert_eq!(
        git_later(&dir, &key, 2).join().unwrap(),
        [5],
        "the old revision signs nothing"
    );
    assert_eq!(session.ssh_question(), None, "and asks nothing");
    assert!(session.ssh_grants().is_empty(), "its grant ended");
    session.lock(id).unwrap();
    assert_eq!(
        session.unlock(id, Some(VAULT_PASS.into()), None),
        Ok(UnlockResult::Unlocked)
    );
    session.ssh_settled();
    let reply = git_later(&dir, &key, 3);
    let q = question(&session);
    assert_eq!(q.kind, SshQuestionKind::Approval, "asked anew");
    assert!(!session.answer_ssh_question(q.id, SshChoice::Deny, None));
    assert_eq!(reply.join().unwrap(), [5]);
}

/// E24-S3d (INT-06.E24.17, LD-389, ruling (3)): a demo key on a security key
/// (made through the simulated authenticator, saved as an openssh-key-v1 sk
/// private key) signs through larsal-ffi's FIDO client with the simulator
/// the test passes in: one request reaches the device, M06-35 shows while
/// it waits for the touch and ends with the wait, and with the device gone
/// the notice in frame git-error's layout tells M06-17's words (MI06-41).
/// The simulated user touches the key once M06-35 shows (event order, no
/// clock: round 2, R8).
#[test]
fn e24_s3d_an_sk_demo_key_signs_through_the_simulated_device() {
    let _t = timed();
    let dir = Dir::new("a");
    let mut a = Authenticator::new();
    a.touch = Touch::Never;
    let made = a.make(SkKind::Ed25519, "ssh:larsal-demo");
    let sim = FidoSim::real_time(vec![a]);
    let kind = b"sk-ssh-ed25519@openssh.com";
    let public = [s(kind), s(&made.public), s(made.application.as_bytes())].concat();
    let fields = [public.clone(), vec![0x01], s(&made.handle), s(b"")].concat();
    let file = common::hand_built(&public, &fields, "sk@demo");
    let path = vault_file(&dir, vec![ssh_entry(1, "Security key", "", file, |_| {})]);
    let session = session_with(&dir, Duration::from_secs(60), sim.clone());
    unlock(&session, &path);
    session.ssh_settled();
    assert_eq!(
        own(&dir),
        std::slice::from_ref(&public),
        "the sk key is in Larsal's agent"
    );
    let before = sim.requests();
    let reply = sign_later(&dir, &public);
    let q = question(&session);
    session.answer_ssh_question(q.id, SshChoice::AllowOnce, Some(VAULT_PASS.into()));
    while !larsal_ffi::hwkey::security_key_waits() {
        thread::sleep(Duration::from_millis(5));
    }
    sim.dev(0).touch = Touch::After(Duration::ZERO);
    let reply = reply.join().unwrap();
    assert_eq!(reply[0], 14, "a signature");
    assert!(
        reply[5..].starts_with(&s(kind)),
        "an sk-ssh-ed25519 signature"
    );
    assert!(
        !larsal_ffi::hwkey::security_key_waits(),
        "M06-35 ends with the wait"
    );
    assert_eq!(
        sim.requests(),
        before + 1,
        "one request reached the simulated device"
    );
    sim.pull_out(0);
    let reply = sign_later(&dir, &public);
    let q = question(&session);
    session.answer_ssh_question(q.id, SshChoice::AllowOnce, Some(VAULT_PASS.into()));
    assert_eq!(reply.join().unwrap(), [5], "no device: failure 5");
    let n = session.ssh_notice().expect("a notice");
    assert_eq!(n.kind, SshQuestionKind::GitError);
    assert_eq!(n.heading, "Signature could not be made");
    assert_eq!(
        n.text,
        "Your security key is not connected. Plug it in, then try again."
    );
    assert_eq!(
        sim.requests(),
        before + 1,
        "nothing reached a removed device"
    );
    session.stop_ssh_agent();
}

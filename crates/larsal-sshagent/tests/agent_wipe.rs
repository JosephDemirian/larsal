//! E24-S3a Checker 2 C2-F1, kept as a test (rule 4, INT-06.E24.15
//! "removed/wiped"): a key Larsal's agent loaded leaves no copy of a private
//! value in this process's writable memory once it left the agent: lock,
//! remove one (18), remove all (19), lifetime end, turn off. Each phase
//! first signs with every key through Larsal's socket (RSA with flag 2 and
//! flag 4; E24-S3b: each request is asked and allowed once), and the client
//! connection stays open while memory is searched, so the serving thread's
//! stack is live and searched too. The global allocator is the Mac app's
//! (larsal-ffi `lib.rs`, LD-133).
//!
//! Markers: 16 bytes from the middle of each private value (Ed25519 seed;
//! ECDSA d; RSA d, iqmp, p, q), in the agent form's big-endian order and
//! reversed (the rsa crate's little-endian limb order), each byte XOR a mask
//! so the search holds no copy itself. Worked out on a thread that has
//! ended. One test in this program, so nothing else runs beside it.

mod common;

use common::*;
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_model::{Attachment, Entry, Field, Group, Time, Uuid, Vault};
use larsal_platform::memory::{Zeroing, copies_in_memory};
use larsal_sshagent::{
    Asker, Decision, Keyring, Options, OwnAgent, Question, SETTINGS_NAME, Session, Settings,
    Source, SshKey,
};
use std::alloc::System;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

#[global_allocator]
static ALLOC: Zeroing<System> = Zeroing(System);

const MASK: u8 = 0x5a;

/// (file, entry password, is RSA)
const KEYS: [(&str, &str, bool); 6] = [
    ("k1e", PASS, false),
    ("k2", "", false),
    ("k384", "", false),
    ("k521", "", false),
    ("kr", "", true),
    ("kr2", "", true),
];

struct Yes;
impl Asker for Yes {
    fn ask(&self, _: &Question) -> Decision {
        Decision::AllowOnce
    }
    fn cancel(&self, _: u64) {}
}

fn take<'a>(rest: &mut &'a [u8]) -> &'a [u8] {
    let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
    let out = &rest[4..4 + len];
    *rest = &rest[4 + len..];
    out
}

fn strip(b: &[u8]) -> &[u8] {
    &b[b.iter().take_while(|x| **x == 0).count()..]
}

type Marks = Vec<(String, Vec<u8>)>;

/// The masked markers of the key in file `file`.
fn markers(file: &str, pass: &str) -> Marks {
    let bytes = keys().bytes(file);
    let (pass, name) = (pass.to_owned(), file.to_owned());
    std::thread::scope(|s| {
        s.spawn(move || {
            let key = SshKey::read(&bytes).unwrap();
            let agent = key.unlock(&SecretString::new(pass)).unwrap();
            let mut rest = agent.fields().expose();
            let kind = take(&mut rest).to_vec();
            let mut values: Vec<(&str, Vec<u8>)> = Vec::new();
            match kind.as_slice() {
                b"ssh-ed25519" => {
                    let _ = take(&mut rest);
                    values.push(("seed", take(&mut rest)[..32].to_vec()));
                }
                b"ssh-rsa" => {
                    let _ = (take(&mut rest), take(&mut rest));
                    for v in ["d", "iqmp", "p", "q"] {
                        values.push((v, strip(take(&mut rest)).to_vec()));
                    }
                }
                _ => {
                    let _ = (take(&mut rest), take(&mut rest));
                    values.push(("d", strip(take(&mut rest)).to_vec()));
                }
            }
            let mut out = Vec::new();
            for (v, value) in values {
                let mid = value.len() / 2 - 8;
                let be: Vec<u8> = value[mid..mid + 16].iter().map(|x| x ^ MASK).collect();
                let mut le = be.clone();
                le.reverse();
                out.push((format!("{name} {v} BE"), be));
                out.push((format!("{name} {v} LE"), le));
            }
            drop(agent);
            drop(key);
            out
        })
        .join()
        .unwrap()
    })
}

fn count(marks: &Marks) -> Vec<usize> {
    marks
        .iter()
        .map(|(_, m)| copies_in_memory(m, MASK))
        .collect()
}

fn att(name: &str, bytes: Vec<u8>) -> Attachment {
    Attachment {
        name: name.into(),
        data: Arc::new(SecretBytes::new(bytes)),
    }
}

fn entry(n: u8, file: &str, password: &str, lifetime: Option<i64>) -> Entry {
    let mut e = Entry::new(Uuid([n; 16]), Time(0));
    for (k, v) in [
        ("Title", file),
        ("UserName", "demo"),
        ("Password", password),
    ] {
        e.set_field(
            k.into(),
            Field {
                value: SecretString::new(v.into()),
                protected: k == "Password",
            },
        );
    }
    let settings = Settings {
        allow: true,
        add_at_open: true,
        source: Source::Attachment,
        attachment_name: "id".into(),
        use_lifetime: lifetime.is_some(),
        lifetime: lifetime.unwrap_or(600),
        ..Settings::default()
    };
    e.attachments = vec![
        att("id", keys().bytes(file)),
        att(
            std::str::from_utf8(&SETTINGS_NAME).unwrap(),
            settings.write().unwrap(),
        ),
    ];
    e
}

fn vault(entries: Vec<Entry>) -> Vault {
    let mut root = Group::new(Uuid([100; 16]), "Root".into(), Time(0));
    root.entries = entries;
    Vault::new(root, Time(0))
}

fn call(c: &mut UnixStream, body: &[u8]) -> Vec<u8> {
    c.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
    c.write_all(body).unwrap();
    read_msg(c)
}

fn sign(c: &mut UnixStream, blob: &[u8], flags: u32) -> Vec<u8> {
    call(
        c,
        &[
            &[13u8][..],
            &s(blob),
            &s(b"c2 probe data"),
            &flags.to_be_bytes(),
        ]
        .concat(),
    )
}

/// Signs with every key in `which` (RSA with flag 2, then flag 4).
fn sign_all(c: &mut UnixStream, which: &[usize], blobs: &[Vec<u8>]) {
    for &i in which {
        let flags: &[u32] = if KEYS[i].2 { &[2, 4] } else { &[0] };
        for &f in flags {
            let reply = sign(c, &blobs[i], f);
            assert_eq!(reply[0], 14, "{} flags {f}: a signature", KEYS[i].0);
        }
    }
}

/// The markers of the keys in `which`, with their counts, as rows.
fn rows(phase: &str, marks: &[Marks], which: &[usize]) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    for &i in which {
        for ((name, _), n) in marks[i].iter().zip(count(&marks[i])) {
            out.push((format!("{phase}: {name}"), n));
        }
    }
    out
}

fn settle() {
    // Lets the serving thread go back to its read; no result depends on it.
    std::thread::sleep(Duration::from_millis(300));
}

#[test]
fn e24_s15_c2_f1_no_private_copy_after_lock_remove_lifetime_or_turn_off() {
    let marks: Vec<Marks> = KEYS.iter().map(|(f, p, _)| markers(f, p)).collect();
    let blobs: Vec<Vec<u8>> = KEYS
        .iter()
        .map(|(f, _, _)| keys().key(f).public_blob().to_vec())
        .collect();
    let all: Vec<usize> = (0..KEYS.len()).collect();
    let mut report: Vec<String> = Vec::new();
    let mut bad: Vec<String> = Vec::new();
    let mut expect =
        |report: &mut Vec<String>, rows: Vec<(String, usize)>, want: &dyn Fn(&str) -> bool| {
            for (name, n) in rows {
                // A key still in the agent: some copy (its count is printed, the
                // agent's own held copy and the reader's are both fine). A key
                // gone, or a little-endian marker at any time: no copy at all.
                let ok = if want(&name) { n > 0 } else { n == 0 };
                let line = format!(
                    "ROW {name}: {n}{}",
                    if ok { "" } else { "  <-- UNEXPECTED" }
                );
                if !ok {
                    bad.push(line.clone());
                }
                report.push(line);
            }
        };
    expect(&mut report, rows("before load", &marks, &all), &|_| false);

    let dir = std::env::temp_dir().join(format!("c2w-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let keyring = Arc::new(Keyring::new());
    let options = Options {
        socket: dir.join("L/agent.sock"),
        question_time: Duration::from_secs(5),
        relay: None,
    };
    let sock = options.socket.clone();
    let agent = OwnAgent::start(options, Arc::clone(&keyring), Arc::new(Yes)).unwrap();
    let entries = |lifetime: Option<i64>| -> Vault {
        vault(
            KEYS.iter()
                .enumerate()
                .map(|(i, (f, p, _))| entry(i as u8 + 1, f, p, lifetime))
                .collect(),
        )
    };
    let stop = AtomicBool::new(false);
    let live_be = |name: &str| name.ends_with(" BE");

    // Phase 1: load, sign with all, lock.
    let v = entries(None);
    assert!(
        keyring
            .add_on_unlock(
                &Session {
                    id: 1,
                    name: "V1".into()
                },
                &v,
                Path::new("/tmp"),
                &stop
            )
            .is_empty()
    );
    expect(&mut report, rows("1 loaded", &marks, &all), &live_be);
    let mut c = UnixStream::connect(&sock).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    sign_all(&mut c, &all, &blobs);
    settle();
    expect(&mut report, rows("1 signed", &marks, &all), &live_be);
    keyring.lock(1);
    settle();
    expect(
        &mut report,
        rows("1 after lock (connection open)", &marks, &all),
        &|_| false,
    );

    // Phase 2: load again, sign, remove two keys by 18, then the rest by 19.
    assert!(
        keyring
            .add_on_unlock(
                &Session {
                    id: 2,
                    name: "V2".into()
                },
                &v,
                Path::new("/tmp"),
                &stop
            )
            .is_empty()
    );
    sign_all(&mut c, &all, &blobs);
    for i in [0usize, 4] {
        assert_eq!(call(&mut c, &[&[18u8][..], &s(&blobs[i])].concat()), [6]);
    }
    settle();
    expect(&mut report, rows("2 after 18", &marks, &[0, 4]), &|_| false);
    expect(
        &mut report,
        rows("2 not removed", &marks, &[1, 2, 3, 5]),
        &live_be,
    );
    assert_eq!(call(&mut c, &[19u8]), [6]);
    settle();
    expect(&mut report, rows("2 after 19", &marks, &all), &|_| false);

    // Phase 3: every key with a 1 s lifetime: sign at once, then wait
    // (polling, no bound asserted) until its lifetime ended.
    let short = entries(Some(1));
    assert!(
        keyring
            .add_on_unlock(
                &Session {
                    id: 3,
                    name: "V3".into()
                },
                &short,
                Path::new("/tmp"),
                &stop
            )
            .is_empty()
    );
    let signed_in_time = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        sign_all(&mut c, &all, &blobs)
    }))
    .is_ok();
    let t0 = Instant::now();
    while blobs.iter().any(|b| keyring.is_loaded(b)) && t0.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(50));
    }
    settle();
    report.push(format!(
        "ROW 3 signed within the lifetime: {signed_in_time}"
    ));
    expect(
        &mut report,
        rows("3 after lifetime end", &marks, &all),
        &|_| false,
    );

    // Phase 4: load, sign, turn off.
    assert!(
        keyring
            .add_on_unlock(
                &Session {
                    id: 4,
                    name: "V4".into()
                },
                &v,
                Path::new("/tmp"),
                &stop
            )
            .is_empty()
    );
    sign_all(&mut c, &all, &blobs);
    keyring.turn_off();
    settle();
    expect(
        &mut report,
        rows("4 after turn off (connection open)", &marks, &all),
        &|_| false,
    );

    drop(c);
    agent.stop();
    let _ = std::fs::remove_dir_all(&dir);
    drop(expect);
    println!("{}", report.join("\n"));
    assert!(bad.is_empty(), "unexpected counts:\n{}", bad.join("\n"));
}

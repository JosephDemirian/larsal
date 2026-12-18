//! E20-S10 part 1 (WEB-04.9, WEB-04.10): the order of the eight operations,
//! their statuses, the limits, what is kept and what a lock leaves. What a save
//! does beside a Mac is tested in larsal-sync (approval/tests/browser/edit.rs);
//! the same operations on vault.wasm run under `jsc` (tests/jsc/harness.js, mode
//! `edit`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::super::{Account, lock, vault_open, vault_tree};
use super::*;
use larsal_crypto::kdf::KdfParams;
use larsal_format::limits::Limits;
use larsal_format::{Opened, keyfile, payload};
use larsal_model::settings::{Argon2Kind, Kdf};
use larsal_model::{DeletedObject, Group};
use std::sync::LazyLock;

const NOW: u64 = 1_792_929_600;
const PASSWORD: &str = "demo-web-pass-1";
const KEY_PASSWORD: &str = "demo-stored-pass";

const ROOT: u8 = 1;
const BIN: u8 = 2;
const A: u8 = 0x11;
/// In the bin.
const GONE: u8 = 0x12;
/// [`REFERS`] refers to it.
const NAMED: u8 = 0x13;
const REFERS: u8 = 0x14;

const VAULT: VaultId = VaultId::from_bytes([7; 16]);

type Op = fn(&mut Session, &[u8]) -> Reply;

fn now() -> Duration {
    Duration::from_secs(NOW)
}

const OPS: [(&str, Op); 8] = [
    ("entry_draft", entry_draft),
    ("new_draft", new_draft),
    ("delete_ask", delete_ask),
    ("change_make", |s, i| change_make(s, i, now())),
    ("change_seal", change_seal),
    ("vault_update", |s, i| vault_update(s, i, now())),
    ("change_done", change_done),
    ("change_drop", change_drop),
];

fn of(n: u8) -> Uuid {
    Uuid([n; 16])
}

fn idtext(n: u8) -> String {
    hex(of(n))
}

fn entry(n: u8, fields: &[(&str, &str, bool)]) -> Entry {
    let mut e = Entry::new(of(n), seconds(Duration::from_secs(NOW - 86_400)));
    for (name, value, protected) in fields {
        let value = SecretString::from(*value);
        let protected = *protected;
        e.set_field((*name).into(), Field { value, protected });
    }
    e
}

pub fn demo() -> Vault {
    let day = seconds(Duration::from_secs(NOW - 86_400));
    let mut root = Group::new(of(ROOT), "Demo".into(), day);
    let mut bin = Group::new(of(BIN), "Old Things".into(), day);
    bin.entries.push(entry(GONE, &[("Title", "Gone", false)]));
    root.groups.push(bin);
    root.entries = vec![
        entry(
            A,
            &[
                ("Title", "A", false),
                ("UserName", "demo", false),
                ("Password", KEY_PASSWORD, true),
                ("Own field", "demo-own-value", true),
                ("otp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", true),
            ],
        ),
        entry(NAMED, &[("Title", "Named", false)]),
        entry(
            REFERS,
            &[
                ("Title", "Refers", false),
                ("Notes", "{REF:P@I:13131313131313131313131313131313}", false),
            ],
        ),
    ];
    let mut v = Vault::new(root, day);
    v.meta.recycle_bin = Some(of(BIN));
    v.meta.default_user_name = "demo-default".into();
    v.encryption.kdf = Kdf::AesKdf { rounds: 1 };
    v
}

/// The account's keys, made once: a composite key pair takes its time.
static KEYS: LazyLock<(Vec<u8>, SecretBytes)> = LazyLock::new(|| {
    let (private, public) = pq::identity_keypair().unwrap();
    (public, private)
});

fn account() -> Account {
    Account {
        id: larsal_proto::messages::AccountId::from_bytes([3; 16]),
        identity_public: KEYS.0.clone(),
        kem_seed: SecretBytes::new(vec![5; 32]),
        identity: SecretBytes::new(KEYS.1.expose().to_vec()),
    }
}

fn saved(v: &Vault, password: &str) -> Vec<u8> {
    let key_file = part();
    let password = SecretString::from(password);
    let with = Credentials {
        password: Some(&password),
        key_file: Some(&key_file),
        hardware_key: None,
    };
    let mut host = host::web_host(1 << 30);
    let saved = larsal_format::save(v, &with, None, &mut host, &host::limits(), None, now);
    match saved.unwrap() {
        Saved::File(file) => file.bytes,
        Saved::Ask(_) => panic!("a question"),
    }
}

fn part() -> keyfile::KeyFileKey {
    keyfile::read_key_file(std::io::Cursor::new([1; 32]), &Limits::DEFAULT).unwrap()
}

/// `file` as the server gives version `n` of the open vault.
fn served(n: u64, file: &[u8]) -> Vec<u8> {
    let sha = sha256(file).unwrap();
    let message = upload_message(&VAULT, n, &sha).unwrap();
    let line = base64::encode(Form::Url, &pq::composite_sign(&KEYS.1, &message).unwrap());
    let (tag, signer) = (etag(n), hex(Uuid([3; 16])));
    let parts = [file, tag.as_bytes(), line.as_bytes(), signer.as_bytes()];
    field_list(&parts).unwrap()
}

/// A session with `v` open as version 1, as `vault_open` leaves it.
pub fn session(v: &Vault) -> Session {
    let bytes = saved(v, PASSWORD);
    let (password, key_file) = (SecretString::from(PASSWORD), part());
    let with = Credentials {
        password: Some(&password),
        key_file: Some(&key_file),
        hardware_key: None,
    };
    let mut host = host::web_host(1 << 30);
    let opened = larsal_format::open(&bytes, &with, &mut host, &host::limits(), None, now);
    let Ok(Opened::Vault(mut opened)) = opened else {
        panic!("demo open failed")
    };
    // As `unsealed` does (MOD-12.17).
    larsal_core::settings::protect_all_passwords(&mut opened.vault);
    let mut s = Session {
        account: Some(account()),
        vault: Some(Open {
            opened,
            id: VAULT,
            version: 1,
            password,
            key_file,
            lost: false,
        }),
        ..Session::default()
    };
    let sha = sha256(&bytes).unwrap();
    s.change.taken(VAULT, ServerCopy { version: 1, sha });
    s
}

fn input(fields: &[&str]) -> Vec<u8> {
    let parts: Vec<&[u8]> = fields.iter().map(|f| f.as_bytes()).collect();
    field_list(&parts).unwrap()
}

fn said(reply: Reply) -> Result<String, Status> {
    reply.map(|r| {
        r.map_or_else(String::new, |r| {
            String::from_utf8(r.expose().to_vec()).unwrap()
        })
    })
}

/// The SHA-256 of `file` in 64 lowercase hex digits.
fn hexsha(file: &[u8]) -> String {
    sha256(file)
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `vault_update`'s reply for the copy `file`.
fn updated(file: &[u8], lost: bool) -> String {
    format!(r#"{{"hash":"{}","lost":{lost}}}"#, hexsha(file))
}

fn kept(s: &Session) -> Vec<&'static str> {
    s.change.kept().collect()
}

fn vault(s: &Session) -> &Vault {
    &s.vault.as_ref().unwrap().opened.vault
}

fn make(s: &mut Session, change: &[&str]) -> Result<String, Status> {
    said(change_make(s, &input(change), now()))
}

/// `change_make` and `change_seal` of an edit of A: the sealed file's fields.
fn sealed(s: &mut Session, notes: &str) -> Vec<Vec<u8>> {
    let a = idtext(A);
    said(entry_draft(s, &input(&[&a]))).unwrap();
    let made = make(s, &["edit", &a, "Notes", notes]).unwrap();
    assert!(made.contains(r#""result":"made""#), "{made}");
    let given = change_seal(s, &[]).unwrap().unwrap();
    every(given.expose())
        .unwrap()
        .iter()
        .map(|f| f.to_vec())
        .collect()
}

/// T12: with no open vault every operation is status 7 and keeps nothing; an
/// input one byte short is status 1 and changes nothing.
#[test]
fn web04_t12_every_operation_has_its_order_and_input() {
    let a = idtext(A);
    let file = saved(&demo(), PASSWORD);
    let good: [Vec<u8>; 8] = [
        input(&[&a]),
        Vec::new(),
        input(&[&a]),
        input(&["edit", &a, "Title", "x"]),
        Vec::new(),
        served(2, &file),
        input(&["\"2\""]),
        Vec::new(),
    ];
    for ((name, op), good) in OPS.iter().zip(&good) {
        let mut none = Session {
            account: Some(account()),
            ..Session::default()
        };
        assert_eq!(said(op(&mut none, good)), Err(Status::Other), "{name}");
        assert!(kept(&none).is_empty(), "{name}");

        let mut s = session(&demo());
        said(entry_draft(&mut s, &input(&[&a]))).unwrap();
        if *name == "change_done" {
            make(&mut s, &["edit", &a, "Title", "x"]).unwrap();
            change_seal(&mut s, &[]).unwrap();
        } else if *name == "change_seal" {
            make(&mut s, &["edit", &a, "Title", "x"]).unwrap();
        }
        let (before, held) = (vault(&s).duplicate(), kept(&s));
        let short = good.split_last().map_or(&b"\0"[..], |(_, short)| short);
        assert_eq!(said(op(&mut s, short)), Err(Status::Unreadable), "{name}");
        assert_eq!(kept(&s), held, "{name}");
        assert!(*vault(&s) == before, "{name}");
        assert!(op(&mut s, good).is_ok(), "{name}");
    }
    // What does not read inside the fields.
    let mut s = session(&demo());
    for bad in [&a[..31], &a.to_uppercase()[..], "x"] {
        for op in [entry_draft, delete_ask] {
            let bad = if bad == a { "11" } else { bad };
            assert_eq!(said(op(&mut s, &input(&[bad]))), Err(Status::Unreadable));
        }
    }
    said(entry_draft(&mut s, &input(&[&a]))).unwrap();
    for bad in [
        &["edit"][..],
        &["edits", &a],
        &["edit", "x"],
        &["edit", &a, "Title"],
        &["edit", &a, "Title", "x", "Title", "y"],
    ] {
        assert_eq!(make(&mut s, bad), Err(Status::Unreadable), "{bad:?}");
    }
    let bytes = [&b"edit"[..], a.as_bytes(), b"Title", b"\xff"];
    let bad = change_make(&mut s, &field_list(&bytes).unwrap(), now());
    assert_eq!(said(bad), Err(Status::Unreadable));
    assert_eq!(kept(&s), ["doing", "vaults"]);
}

/// T12: an order that is not WEB-04.9's is status 7 and changes nothing.
#[test]
fn web04_t12_any_other_order_is_status_7() {
    let (a, named, root) = (idtext(A), idtext(NAMED), idtext(ROOT));
    let edit = ["edit", &a[..], "Title", "x"];
    let mut s = session(&demo());
    let refused = |s: &mut Session, change: &[&str]| {
        let (before, held) = (vault(s).duplicate(), kept(s));
        assert_eq!(make(s, change), Err(Status::Other), "{change:?}");
        assert_eq!(kept(s), held, "{change:?}");
        assert!(*vault(s) == before);
    };
    // Nothing open, then the editor of another entry, of a new one, a question.
    refused(&mut s, &edit);
    refused(&mut s, &["new", &root]);
    refused(&mut s, &["delete", &a]);
    said(entry_draft(&mut s, &input(&[&named]))).unwrap();
    refused(&mut s, &edit);
    refused(&mut s, &["new", &root]);
    refused(&mut s, &["delete", &named]);
    said(new_draft(&mut s, &[])).unwrap();
    refused(&mut s, &edit);
    refused(&mut s, &["delete", &a]);
    said(delete_ask(&mut s, &input(&[&a]))).unwrap();
    refused(&mut s, &edit);
    refused(&mut s, &["new", &root]);
    refused(&mut s, &["delete", &named]);
    refused(&mut s, &["delete", &a, "Title", "x"]);

    // No copy to seal, one sealed already, and no 200 to take for it.
    for op in [change_seal, |s: &mut Session, _: &[u8]| {
        change_done(s, &input(&["\"2\""]))
    }] {
        assert_eq!(said(op(&mut s, &[])), Err(Status::Other));
    }
    said(entry_draft(&mut s, &input(&[&a]))).unwrap();
    make(&mut s, &edit).unwrap();
    assert_eq!(
        said(change_done(&mut s, &input(&["\"2\""]))),
        Err(Status::Other),
        "not sealed yet"
    );
    change_seal(&mut s, &[]).unwrap();
    assert_eq!(said(change_seal(&mut s, &[])), Err(Status::Other));
    // Any version but the next one, and a tag that names none.
    let before = vault(&s).duplicate();
    for tag in ["\"1\"", "\"3\""] {
        let done = said(change_done(&mut s, &input(&[tag])));
        assert_eq!(done, Err(Status::Other), "{tag}");
    }
    for tag in ["2", "W/\"2\"", "\"0\"", ""] {
        let done = said(change_done(&mut s, &input(&[tag])));
        assert_eq!(done, Err(Status::Unreadable), "{tag}");
    }
    assert!(*vault(&s) == before);
    assert_eq!(kept(&s), ["doing", "made", "vaults"]);
    assert_eq!(
        said(change_done(&mut s, &input(&["\"2\""]))),
        Ok(String::new())
    );
    assert_eq!(kept(&s), ["vaults"]);
    assert_eq!(
        said(change_done(&mut s, &input(&["\"2\""]))),
        Err(Status::Other)
    );

    // Without the account's key nothing is signed and no copy is taken in.
    said(entry_draft(&mut s, &input(&[&a]))).unwrap();
    make(&mut s, &["edit", &a, "Title", "y"]).unwrap();
    s.account = None;
    let file = saved(&demo(), PASSWORD);
    assert_eq!(said(change_seal(&mut s, &[])), Err(Status::Other));
    assert_eq!(
        said(vault_update(&mut s, &served(3, &file), now())),
        Err(Status::Other)
    );
}

/// T12, WEB-04.9: `change_make` takes WEB-04.1's six names as they are written
/// and no other; a delete of which nobody was asked, or for good of an entry
/// that others refer to, is not made.
#[test]
fn web04_t12_six_names_and_no_other() {
    let a = idtext(A);
    let mut s = session(&demo());
    said(entry_draft(&mut s, &input(&[&a]))).unwrap();
    for name in [
        "Own field",
        "otp",
        "_EXEC_CMD",
        "title",
        "Username",
        "tags",
        "",
        "Title ",
        "Attachment",
        "TOTP Seed",
        "Times",
    ] {
        let change = ["edit", &a, name, "x"];
        assert_eq!(make(&mut s, &change), Err(Status::Other), "{name}");
        let change = ["edit", &a, "Title", "x", name, "x"];
        assert_eq!(make(&mut s, &change), Err(Status::Other), "{name}");
    }
    for name in FIELDS {
        let made = make(&mut s, &["edit", &a, name, "x"]).unwrap();
        assert!(made.contains(r#""result":"made""#), "{name}: {made}");
    }
    let mut v = demo();
    v.meta.recycle_bin_enabled = false;
    let mut s = session(&v);
    let named = idtext(NAMED);
    assert_eq!(
        said(delete_ask(&mut s, &input(&[&named]))).unwrap(),
        r#"{"done":false,"forever":true,"referenced":true}"#
    );
    assert_eq!(make(&mut s, &["delete", &named]), Err(Status::Other));
    for n in [GONE, 0x77] {
        let draft = said(entry_draft(&mut s, &input(&[&idtext(n)])));
        assert_eq!(draft, Err(Status::Other), "{n:x}");
    }
    let asked = said(delete_ask(&mut s, &input(&[&idtext(0x77)])));
    assert_eq!(asked, Err(Status::Other));
}

/// T12, R7: a field one byte over MOD-01.9 is status 9 and nothing changes; the
/// editor goes on.
#[test]
fn web04_t12_a_field_over_its_limit_is_status_9() {
    let a = idtext(A);
    let mut s = session(&demo());
    said(entry_draft(&mut s, &input(&[&a]))).unwrap();
    let before = vault(&s).duplicate();
    let most = "x".repeat(48 << 20);
    let over = format!("{most}x");
    assert_eq!(
        make(&mut s, &["edit", &a, "Notes", &over]),
        Err(Status::TooLarge)
    );
    assert_eq!(kept(&s), ["doing", "vaults"]);
    assert!(*vault(&s) == before);
    assert!(make(&mut s, &["edit", &a, "Notes", &most]).is_ok());
}

/// WEB-04.5 step 2 and 3, WEB-04.9: a newer copy that asks for more memory than
/// the ceiling is status 4 and names the memory; under another password 2; for a
/// newer format 5; signed for another version 3; older than the one seen 8.
/// Nothing is taken in and no open end has ended.
#[test]
fn web04_t12_a_copy_that_does_not_open_changes_nothing() {
    let mut s = session(&demo());
    sealed(&mut s, "typed");
    let (before, held) = (vault(&s).duplicate(), kept(&s));
    let mut costly = demo();
    costly.encryption.kdf = Kdf::Argon2 {
        kind: Argon2Kind::Id,
        iterations: 1,
        memory_kib: 3 << 10,
        lanes: 1,
    };
    let file = saved(&demo(), PASSWORD);
    let mut newer = file.clone();
    newer[10] = 5;
    s.ceiling = 2 << 20;
    for (what, file, status, mib) in [
        (
            "costly",
            saved(&costly, PASSWORD),
            Status::TooCostly,
            Some(3),
        ),
        (
            "another password",
            saved(&demo(), "demo-other"),
            Status::WrongSecret,
            None,
        ),
        ("a newer format", newer, Status::NeedsUpdate, None),
        ("no vault file", b"x".to_vec(), Status::Unreadable, None),
    ] {
        let _ = payload::probe::take();
        assert_eq!(
            said(vault_update(&mut s, &served(2, &file), now())),
            Err(status),
            "{what}"
        );
        assert_eq!(s.refused_mib, mib, "{what}");
        assert_eq!(kept(&s), held, "{what}");
        assert!(*vault(&s) == before, "{what}");
        assert_eq!(
            payload::probe::take().kdf > 0,
            status == Status::WrongSecret,
            "{what}"
        );
    }
    let mut unsigned = served(2, &file);
    unsigned[file.len() + 9] = b'3'; // the digit of its `ETag`: two lengths and a quote stand before it
    for (copy, status) in [
        (unsigned, Status::BadSignature),
        (served(1, &file), Status::Older),
    ] {
        assert_eq!(said(vault_update(&mut s, &copy, now())), Err(status));
    }
    assert!(
        s.change.vaults[&VAULT].sealed.len() == 1,
        "the open end stays"
    );
    s.ratings.insert((of(A), seconds(now())), 0.0);
    let taken = said(vault_update(&mut s, &served(2, &file), now()));
    assert_eq!(taken.unwrap(), updated(&file, false));
    assert!(s.change.vaults[&VAULT].sealed.is_empty());
    assert!(s.ratings.is_empty(), "`is:weak` rates the copy anew");

    // A save's own key derivation has the same ceiling.
    s.vault.as_mut().unwrap().opened.vault.encryption.kdf = costly.encryption.kdf;
    let a = idtext(A);
    said(entry_draft(&mut s, &input(&[&a]))).unwrap();
    make(&mut s, &["edit", &a, "Title", "x"]).unwrap();
    assert_eq!(said(change_seal(&mut s, &[])), Err(Status::TooCostly));
    assert_eq!(s.refused_mib, Some(3));
    s.ceiling = 4 << 20;
    assert!(change_seal(&mut s, &[]).is_ok(), "the same call again");
    assert_eq!(s.refused_mib, None);
}

/// WEB-04.9's status 10: memory that the browser cannot give.
#[test]
fn web04_t12_no_room_is_status_10() {
    assert_eq!(room(1 << 20), Ok(()));
    assert_eq!(room(usize::MAX), Err(Status::NoRoom));
    assert_eq!(room(usize::MAX / 2), Err(Status::NoRoom));
}

/// What the room of a save is reckoned from: the document's size, never under
/// what larsal-format writes and not far over it, for each thing a vault can
/// hold many of, and its attachments.
#[test]
fn web04_t12_the_room_is_reckoned_from_the_document() {
    let day = seconds(now());
    let id = |n: u16| {
        let mut id = [0xa0; 16];
        id[..2].copy_from_slice(&n.to_be_bytes());
        Uuid(id)
    };
    let many = |more: &dyn Fn(&mut Entry)| {
        let mut v = demo();
        v.root.entries.extend((0..500).map(|n| {
            let mut e = entry(1, &[("Title", "Demo", false), ("Password", "pass-1", true)]);
            e.uuid = id(n);
            more(&mut e);
            e
        }));
        v
    };
    let text = |name: &str, text: &str, protected| {
        let (name, value) = (name.to_owned(), SecretString::from(text));
        move |e: &mut Entry| {
            let value = SecretString::from(value.expose());
            e.set_field(name.clone(), Field { value, protected });
        }
    };
    let (mut groups, mut gone) = (demo(), demo());
    for n in 0..500 {
        let g = Group::new(id(n), "Group".into(), day);
        groups.root.groups.push(g);
        gone.deleted_objects.push(DeletedObject {
            uuid: id(n),
            deleted_at: day,
            unknown: Vec::new(),
        });
    }
    for (what, v) in [
        ("the demo vault", demo()),
        ("small entries", many(&|_| {})),
        ("earlier versions", {
            many(&|e| (0..5).for_each(|_| e.history.push(e.duplicate(false))))
        }),
        ("fields", {
            many(&|e| (0..9).for_each(|n| text(&format!("field {n}"), "x", n % 2 == 0)(e)))
        }),
        (
            "tags",
            many(&|e| e.set_tags((0..9).map(|n| format!("tag {n}")).collect::<Vec<_>>())),
        ),
        ("letters", many(&text("Notes", &"a".repeat(5_000), false))),
        (
            "marks",
            many(&text("Notes", &"&<>\"\r".repeat(1_000), false)),
        ),
        (
            "protected text",
            many(&text("Own", &"a".repeat(5_000), true)),
        ),
        ("groups", groups),
        ("deleted objects", gone),
    ] {
        let key = SecretBytes::new(vec![7; 64]);
        let mut stream = larsal_crypto::stream::FieldStream::chacha20_from_stream_key(&key);
        let stamp = larsal_format::document::write::SaveStamp {
            padding_hex: "00".repeat(511),
            time: day,
        };
        let stream = stream.as_mut().unwrap();
        let written = larsal_format::document::write::write(&v, 1, stream, &stamp).unwrap();
        let (real, (reckoned, files)) = (written.xml().len(), weight(&v));
        // The document's head, and the padding item.
        let head = 5_000;
        assert!(
            real < reckoned + head,
            "{what}: {real} bytes, {reckoned} reckoned"
        );
        assert!(
            reckoned < real * 2,
            "{what}: {real} bytes, {reckoned} reckoned"
        );
        assert_eq!(files, 0);
    }

    let mut v = demo();
    let data = SecretBytes::new(vec![7; 5_000]).into();
    let name = "a.bin".into();
    let e = &mut v.root.entries[0];
    e.attachments.push(larsal_model::Attachment { name, data });
    e.history.push(e.duplicate(false));
    assert_eq!(weight(&v).1, 10_000);
}

/// R5, WEB-04.10: the one message that is signed is SYN-01.7's, over the open
/// vault's id, the version after its own and the file that was just made; each
/// file is under the vault's credentials with a fresh master seed, IV and salt.
#[test]
fn web04_t13_what_is_signed() {
    let mut s = session(&demo());
    let opened = &s.vault.as_ref().unwrap().opened.header;
    let random = |h: &larsal_format::header::Header| {
        let mut kdf = h.kdf.clone();
        let salt = match &mut kdf {
            KdfParams::AesKdf { seed: salt, .. } | KdfParams::Argon2 { salt, .. } => {
                std::mem::take(salt)
            }
        };
        (
            [h.master_seed.to_vec(), h.iv.clone(), salt],
            format!("{kdf:?}"),
        )
    };
    let (first, cost) = random(opened);
    let mut seen = first.to_vec();
    for notes in ["one", "two"] {
        let given = sealed(&mut s, notes);
        let [file, line, tag, _] = &given[..] else {
            panic!("{} fields", given.len())
        };
        assert_eq!(tag, b"\"1\"", "If-Match: what it replaces");
        let sha = sha256(file).unwrap();
        let message = upload_message(&VAULT, 2, &sha).unwrap();
        let signature = base64::decode(Form::Url, std::str::from_utf8(line).unwrap()).unwrap();
        assert_eq!((line.len(), signature.len()), (4_498, 3_373));
        pq::composite_verify(&KEYS.0, &message, &signature).unwrap();
        let header = larsal_format::header::read_header(file, &host::limits()).unwrap();
        let (values, same) = random(&header);
        assert_eq!(same, cost, "the vault's own key derivation");
        for (what, value) in ["master seed", "IV", "salt"].iter().zip(values) {
            assert!(value.iter().any(|b| *b != 0), "{what}");
            assert!(!seen.contains(&value), "a fresh {what}");
            seen.push(value);
        }
        assert_eq!(said(change_drop(&mut s, &[])), Ok(String::new()));
    }
    assert!(
        s.change.vaults[&VAULT].sealed.len() == 2,
        "a drop ends no open end"
    );
}

/// E19-S2's `Version-Hash`: `vault_update` names the SHA-256 of the file of
/// the copy it holds, `change_seal` that of the version it replaces, also
/// after a save of its own and when the copy is the one it holds already.
#[test]
fn web04_5_each_reply_names_the_bytes_of_its_version() {
    let mut s = session(&demo());
    let file = saved(&demo(), PASSWORD);
    let taken = said(vault_update(&mut s, &served(2, &file), now()));
    assert_eq!(taken.unwrap(), updated(&file, false));
    let first = sealed(&mut s, "one");
    assert_eq!(first[2..], [b"\"2\"".to_vec(), hexsha(&file).into_bytes()]);
    said(change_done(&mut s, &input(&["\"3\""]))).unwrap();
    let again = said(vault_update(&mut s, &served(3, &first[0]), now()));
    assert_eq!(again.unwrap(), updated(&first[0], false), "the same copy");
    let second = sealed(&mut s, "two");
    assert_eq!(
        second[2..],
        [b"\"3\"".to_vec(), hexsha(&first[0]).into_bytes()]
    );
}

/// WEB-04.2, WEB-04.10: no reply holds a protected field's text; the flags say
/// whether it has one. The default user name is the vault's setting.
#[test]
fn web04_2_a_draft_holds_no_protected_text() {
    let mut v = demo();
    v.meta.memory_protection.user_name = true;
    let value = SecretString::from("demo");
    let hidden = Field {
        value,
        protected: true,
    };
    v.root.entries[0].set_field("UserName".into(), hidden);
    let mut s = session(&v);
    let draft = said(entry_draft(&mut s, &input(&[&idtext(A)]))).unwrap();
    assert_eq!(
        draft,
        concat!(
            r#"{"fields":[{"filled":true,"name":"Title","protected":false,"text":"A"},"#,
            r#"{"filled":true,"name":"UserName","protected":true,"text":null},"#,
            r#"{"filled":false,"name":"URL","protected":false,"text":""},"#,
            r#"{"filled":false,"name":"Notes","protected":false,"text":""}],"#,
            r#""password":true,"tags":[]}"#
        )
    );
    let new = said(new_draft(&mut s, &[])).unwrap();
    assert_eq!(new, r#"{"username":"demo-default"}"#);
}

/// WEB-04.5 step 2, WEB-04.9: the highest version seen and its file stay until
/// the lock, also while another vault is open; an older copy, or the same
/// version with other bytes, is refused, and the same copy again changes
/// nothing.
#[test]
fn web04_5_the_highest_version_seen() {
    let mut s = session(&demo());
    let (major, minor) = (3, 1);
    s.vault.as_mut().unwrap().opened.vault.read_version = Some(FileVersion { major, minor });
    let given = sealed(&mut s, "one");
    said(change_done(&mut s, &input(&["\"2\""]))).unwrap();
    assert_eq!(vault(&s).read_version.unwrap().major, 4, "as it was saved");
    let mine = &given[0];
    let other = saved(&demo(), PASSWORD);
    let before = vault(&s).duplicate();
    for (n, file, end) in [
        (1, mine, Err(Status::Older)),
        (2, &other, Err(Status::Older)),
        (2, mine, Ok(updated(mine, false))),
    ] {
        assert_eq!(
            said(vault_update(&mut s, &served(n, file), now())),
            end,
            "{n}"
        );
        assert!(*vault(&s) == before);
    }
    let copy = |version, file: &[u8]| ServerCopy {
        version,
        sha: sha256(file).unwrap(),
    };
    assert_eq!(s.change.newer(&VAULT, &copy(3, &other)), Ok(true));
    let elsewhere = VaultId::from_bytes([8; 16]);
    assert_eq!(s.change.newer(&elsewhere, &copy(1, &other)), Ok(true));
    s.change.close();
    assert_eq!(s.change.newer(&VAULT, &copy(1, &other)), Err(Status::Older));
}

/// R2, R4: an editor, a question and their copy go when another opens, at the
/// drop and at the end; a lock leaves nothing at all.
#[test]
fn web04_t13_what_is_kept_and_for_how_long() {
    let a = idtext(A);
    let mut s = session(&demo());
    assert_eq!(kept(&s), ["vaults"]);
    sealed(&mut s, "typed");
    assert_eq!(kept(&s), ["doing", "made", "vaults"]);
    let opens: [(&str, Op, Vec<u8>); 3] = [
        ("entry_draft", entry_draft, input(&[&a])),
        ("new_draft", new_draft, Vec::new()),
        ("delete_ask", delete_ask, input(&[&a])),
    ];
    for (name, op, with) in opens {
        sealed(&mut s, "typed");
        said(op(&mut s, &with)).unwrap();
        assert_eq!(kept(&s), ["doing", "vaults"], "{name}");
        let tries = match &s.change.doing {
            Some(Doing::Edit(e)) => e.tries.len() + e.own.len(),
            _ => 0,
        };
        assert_eq!(tries, 0, "{name}");
    }
    sealed(&mut s, "typed");
    said(change_drop(&mut s, &[])).unwrap();
    assert_eq!(kept(&s), ["vaults"]);
    assert_eq!(s.change.vaults[&VAULT].sealed.len(), 5);

    sealed(&mut s, "typed");
    assert!(lock(&mut s, &[]).is_ok());
    assert!(kept(&s).is_empty());
    assert!(s.vault.is_none() && s.account.is_none());
    assert_eq!(said(vault_tree(&s, &[], now())), Err(Status::Other));
    assert_eq!(said(vault_open(&mut s, &[])), Err(Status::Other));

    let mut s = session(&demo());
    sealed(&mut s, "typed");
    assert_eq!(said(vault_open(&mut s, &[])), Err(Status::Unreadable));
    assert_eq!(kept(&s), ["vaults"], "another vault opens");
}

/// WEB-04.6: `same` ends the save only when no file sealed before may still be
/// stored and the server's copy has lost nothing.
#[test]
fn web04_6_nothing_to_send_is_the_end_only_without_an_open_end() {
    let a = idtext(A);
    let mut s = session(&demo());
    let same = |s: &mut Session| {
        said(entry_draft(s, &input(&[&a]))).unwrap();
        let made = make(s, &["edit", &a]).unwrap();
        assert!(made.contains("\"MSG-WEB-SAVED\""), "{made}");
        made.contains(r#""result":"same""#)
    };
    assert!(same(&mut s));
    assert_eq!(kept(&s), ["vaults"], "the editor is closed");
    s.vault.as_mut().unwrap().lost = true;
    assert!(!same(&mut s));
    assert_eq!(kept(&s), ["doing", "made", "vaults"]);
    change_seal(&mut s, &[]).unwrap();
    said(change_done(&mut s, &input(&["\"2\""]))).unwrap();
    assert!(same(&mut s), "the save gave it back");
    sealed(&mut s, "typed");
    assert!(!same(&mut s));
    let file = saved(&demo(), PASSWORD);
    said(vault_update(&mut s, &served(3, &file), now())).unwrap();
    assert!(same(&mut s), "a newer copy ends every open end");
}

/// WEB-04.5 step 4: what a copy has lost is back with the page's own file, which
/// was sealed after that copy came in.
#[test]
fn web04_5_the_pages_own_file_has_lost_nothing() {
    let mut s = session(&demo());
    sealed(&mut s, "newest");
    said(change_done(&mut s, &input(&["\"2\""]))).unwrap();
    let older = saved(&demo(), PASSWORD);
    let taken = said(vault_update(&mut s, &served(3, &older), now()));
    assert_eq!(taken.unwrap(), updated(&older, true));
    let mine = sealed(&mut s, "again").remove(0);
    let taken = said(vault_update(&mut s, &served(4, &mine), now()));
    assert_eq!(taken.unwrap(), updated(&mine, false));
}

/// WEB-04.5, WEB-04.6 and FMT-12.25: a save drops some characters, of a text just
/// typed and of one that another app wrote. The entry that the page's own file
/// brings back is still the page's own, and what a try typed can be taken back.
#[test]
fn web04_6_a_text_that_the_file_holds_shorter() {
    let a = idtext(A);
    let mut s = session(&demo());
    let open = &mut s.vault.as_mut().unwrap().opened.vault;
    let e = open.root.entries.iter_mut().find(|e| e.uuid == of(A));
    let value = SecretString::from("of another\u{80} app");
    let protected = false;
    e.unwrap()
        .set_field("Room".into(), Field { value, protected });
    said(entry_draft(&mut s, &input(&[&a]))).unwrap();
    let typed = [
        "edit",
        &a,
        "Notes",
        "ty\u{7f}ped",
        "Tags",
        "o\u{1}ne;one;two",
    ];
    make(&mut s, &typed).unwrap();
    let given = change_seal(&mut s, &[]).unwrap().unwrap();
    let file = every(given.expose()).unwrap()[0].to_vec();
    said(vault_update(&mut s, &served(2, &file), now())).unwrap();
    let held = |v: &Vault| {
        let (e, _) = find(v, of(A)).unwrap();
        ["Notes", "Room"]
            .map(|n| e.value(n).to_owned())
            .into_iter()
            .chain([e.tags().join(";")])
            .collect::<Vec<_>>()
    };
    assert_eq!(held(vault(&s)), ["typed", "of another app", "one;two"]);

    let made = make(&mut s, &["edit", &a, "UserName", "demo-2"]).unwrap();
    assert!(made.contains("\"MSG-WEB-SAVED\""), "{made}");
    let copy = &s.change.made.as_ref().unwrap().vault;
    assert_eq!(held(copy), ["", "of another app", ""]);
    // A protected text is stored as it was typed.
    make(&mut s, &["edit", &a, "Password", "pa\u{7f}ss"]).unwrap();
    let copy = &s.change.made.as_ref().unwrap().vault;
    assert_eq!(find(copy, of(A)).unwrap().0.value("Password"), "pa\u{7f}ss");
}

/// Checker 1, round 3 (C1-R3-3): F-272 hides every Password
/// (`view::is_protected`), but the writer protects a field by its own flag or
/// the vault's (document/write.rs). In a vault whose ProtectPassword is off, a
/// Password stored plain in the file and typed with a character a save drops:
/// the page's own file brings back the text the change sent, so a try that
/// leaves the Password out puts it back (WEB-04.6).
#[test]
fn c1_r3_a_plain_password_comes_back_from_the_pages_own_file() {
    let a = idtext(A);
    let mut v = demo();
    v.meta.memory_protection.password = false;
    let value = SecretString::from("old-plain-pass");
    let plain = Field {
        value,
        protected: false,
    };
    v.root.entries[0].set_field("Password".into(), plain);
    let mut s = session(&v);
    said(entry_draft(&mut s, &input(&[&a]))).unwrap();
    make(&mut s, &["edit", &a, "Password", "a\u{1}b"]).unwrap();
    let copy = &s.change.made.as_ref().unwrap().vault;
    let sent = find(copy, of(A)).unwrap().0.value("Password").to_owned();
    // The PUT's answer is lost; the next read is the page's own file.
    let file = every(change_seal(&mut s, &[]).unwrap().unwrap().expose()).unwrap()[0].to_vec();
    said(vault_update(&mut s, &served(2, &file), now())).unwrap();
    let back = find(vault(&s), of(A))
        .unwrap()
        .0
        .value("Password")
        .to_owned();
    assert_eq!(
        sent, back,
        "the page's own file brings back what the change sent"
    );
    // The user takes the new Password out again: it goes back.
    let made = make(&mut s, &["edit", &a]).unwrap();
    assert!(made.contains(r#""result":"made""#), "{made}");
    let copy = &s.change.made.as_ref().unwrap().vault;
    assert_eq!(
        find(copy, of(A)).unwrap().0.value("Password"),
        "old-plain-pass"
    );
}

/// Checker 1, round 4: the other half of the writer's rule. A Password that its
/// own flag protects, in a vault whose ProtectPassword is off, is stored as it
/// was typed, and the page's own file brings it back byte for byte.
#[test]
fn c1_r4_a_password_its_own_flag_protects_keeps_what_was_typed() {
    let a = idtext(A);
    let mut v = demo();
    v.meta.memory_protection.password = false;
    let mut s = session(&v);
    said(entry_draft(&mut s, &input(&[&a]))).unwrap();
    make(&mut s, &["edit", &a, "Password", "a\u{1}b"]).unwrap();
    let copy = &s.change.made.as_ref().unwrap().vault;
    assert_eq!(find(copy, of(A)).unwrap().0.value("Password"), "a\u{1}b");
    let file = every(change_seal(&mut s, &[]).unwrap().unwrap().expose()).unwrap()[0].to_vec();
    said(vault_update(&mut s, &served(2, &file), now())).unwrap();
    let back = find(vault(&s), of(A))
        .unwrap()
        .0
        .value("Password")
        .to_owned();
    assert_eq!(back, "a\u{1}b");
}

/// E4-S14b C4 (MOD-12.17): in a vault whose ProtectPassword is off, a new
/// entry's Password typed with a character a save drops is written protected,
/// ProtectPassword stays off, and the page's own file brings the Password back
/// byte for byte.
#[test]
fn mod12_17_a_new_password_comes_back_byte_for_byte() {
    let root = idtext(ROOT);
    let mut v = demo();
    v.meta.memory_protection.password = false;
    let mut s = session(&v);
    said(new_draft(&mut s, &[])).unwrap();
    let made = make(&mut s, &["new", &root, "Password", "a\u{1}b"]).unwrap();
    let id = made.split(r#""entry":""#).nth(1).unwrap()[..32].to_owned();
    let new = Id::parse(&id).map(|id| Uuid(*id.as_bytes())).unwrap();
    let file = every(change_seal(&mut s, &[]).unwrap().unwrap().expose()).unwrap()[0].to_vec();
    let (password, key_file) = (SecretString::from(PASSWORD), part());
    let with = Credentials {
        password: Some(&password),
        key_file: Some(&key_file),
        hardware_key: None,
    };
    let mut host = host::web_host(1 << 30);
    let opened = larsal_format::open(&file, &with, &mut host, &host::limits(), None, now);
    let Ok(Opened::Vault(opened)) = opened else {
        panic!("the page's file opens")
    };
    let f = find(&opened.vault, new)
        .unwrap()
        .0
        .field("Password")
        .unwrap();
    assert_eq!((f.value.expose(), f.protected), ("a\u{1}b", true));
    assert!(!opened.vault.meta.memory_protection.password);
    said(vault_update(&mut s, &served(2, &file), now())).unwrap();
    let (e, _) = find(vault(&s), new).unwrap();
    assert_eq!(e.value("Password"), "a\u{1}b", "from the page's own file");
}

/// MOD-01.5, rule 4: a typed title, user name or website loses its line breaks
/// as larsal-core's `screen_line` takes them, in one pass.
#[test]
fn web04_6_a_typed_line_is_screened_in_one_pass() {
    for text in [
        "",
        "one line",
        "a\r\nb",
        "a\rb\nc",
        "\r\r\n\n\r",
        "\n\r",
        "end\r",
        "\r\nstart",
        "wide \u{1F511}\r\n\u{e9}t\u{e9}\n",
    ] {
        assert_eq!(screened(text).expose(), edit::screen_line(text), "{text:?}");
    }
}

/// C1-F7, FMT-12.25: a text the save protects, by the field's own flag or by the
/// vault's protection of that field, is stored as it was typed, as the writer
/// and the Mac keep it; an unprotected one without the characters a save drops.
#[test]
fn web04_6_a_vault_that_protects_notes_keeps_what_was_typed() {
    let (a, root) = (idtext(A), idtext(ROOT));
    for (protects, want) in [(true, "a\u{1}b"), (false, "ab")] {
        let mut v = demo();
        v.meta.memory_protection.notes = protects;
        let mut s = session(&v);
        said(entry_draft(&mut s, &input(&[&a]))).unwrap();
        make(&mut s, &["edit", &a, "Notes", "a\u{1}b"]).unwrap();
        let copy = &s.change.made.as_ref().unwrap().vault;
        assert_eq!(find(copy, of(A)).unwrap().0.value("Notes"), want);
        said(new_draft(&mut s, &[])).unwrap();
        let made = make(&mut s, &["new", &root, "Notes", "a\u{1}b"]).unwrap();
        let id = made.split(r#""entry":""#).nth(1).unwrap()[..32].to_owned();
        let new = Id::parse(&id).map(|id| Uuid(*id.as_bytes())).unwrap();
        let copy = &s.change.made.as_ref().unwrap().vault;
        let (e, _) = find(copy, new).unwrap();
        assert_eq!(e.value("Notes"), want, "a new entry");
        // The page's own file brings the same text back.
        let file = every(change_seal(&mut s, &[]).unwrap().unwrap().expose()).unwrap()[0].to_vec();
        said(vault_update(&mut s, &served(2, &file), now())).unwrap();
        let (e, _) = find(vault(&s), new).unwrap();
        assert_eq!(e.value("Notes"), want, "from the file");
    }
}

/// C1-F8, R9: 4 means the key derivation's memory and nothing else, and only
/// then does it name that memory. An iteration count over larsal-crypto's limit
/// is a file the module does not read: status 1 (WEB-01.4), for a copy that
/// `vault_update` opens and for a save's own key derivation.
#[test]
fn web04_t12_status_4_is_the_memory_alone() {
    let argon2 = |iterations| Kdf::Argon2 {
        kind: Argon2Kind::Id,
        iterations,
        memory_kib: 1 << 10,
        lanes: 1,
    };
    let mut fits = demo();
    fits.encryption.kdf = argon2(1);
    let mut s = session(&demo());
    sealed(&mut s, "typed");
    let (before, held) = (vault(&s).duplicate(), kept(&s));
    s.ceiling = 2 << 20;
    for (what, file, status) in [
        (
            "another password",
            saved(&fits, "demo-other"),
            Status::WrongSecret,
        ),
        (
            "iterations",
            iterations(&saved(&fits, PASSWORD)),
            Status::Unreadable,
        ),
    ] {
        let given = said(vault_update(&mut s, &served(2, &file), now()));
        assert_eq!(given, Err(status), "{what}");
        assert_eq!(s.refused_mib, None, "{what}");
        assert_eq!(kept(&s), held, "{what}");
        assert!(*vault(&s) == before, "{what}");
    }
    s.vault.as_mut().unwrap().opened.vault.encryption.kdf = argon2(1_000_000_001);
    let a = idtext(A);
    said(entry_draft(&mut s, &input(&[&a]))).unwrap();
    make(&mut s, &["edit", &a, "Title", "x"]).unwrap();
    assert_eq!(said(change_seal(&mut s, &[])), Err(Status::Unreadable));
    assert_eq!(s.refused_mib, None);
}

/// `file`, an Argon2 vault file, with an iteration count one over larsal-crypto's
/// limit and the header hash that goes with it (the HMAC needs the key).
fn iterations(file: &[u8]) -> Vec<u8> {
    let len = larsal_format::header::read_header(file, &host::limits())
        .unwrap()
        .len;
    let mut out = file.to_vec();
    let entry = [5, 1, 0, 0, 0, b'I', 8, 0, 0, 0];
    let at = out[..len]
        .windows(entry.len())
        .position(|w| w == entry)
        .unwrap()
        + entry.len();
    out[at..at + 8].copy_from_slice(&1_000_000_001_u64.to_le_bytes());
    let sha = sha256(&out[..len]).unwrap();
    out[len..len + 32].copy_from_slice(&sha);
    out
}

/// WEB-04.5: an entry that another app moved since the question, which changes
/// its place and the time of the move alone, is asked about again.
#[test]
fn web04_5_a_delete_of_an_entry_that_moved() {
    let a = idtext(A);
    let mut s = session(&demo());
    said(delete_ask(&mut s, &input(&[&a]))).unwrap();
    let root = &mut s.vault.as_mut().unwrap().opened.vault.root;
    let at = root.entries.iter().position(|e| e.uuid == of(A)).unwrap();
    let mut e = root.entries.remove(at);
    e.times.location_changed = seconds(now());
    let mut work = Group::new(of(0x20), "Work".into(), seconds(now()));
    work.entries.push(e);
    root.groups.push(work);
    let made = make(&mut s, &["delete", &a]).unwrap();
    assert!(made.contains(r#""result":"ask""#), "{made}");
}

/// WEB-04.4 step 1: the time of a change is the clock's, or one second past the
/// entry's last change or move.
#[test]
fn web04_4_the_time_of_a_change() {
    let at = |n: u64| seconds(Duration::from_secs(n));
    let mut e = entry(A, &[]);
    assert_eq!(later(now(), &e), at(NOW));
    e.times.last_modification = at(NOW + 5);
    assert_eq!(later(now(), &e), at(NOW + 6));
    e.times.location_changed = at(NOW + 9);
    assert_eq!(later(now(), &e), at(NOW + 10));
    assert_eq!(past(Time(i64::MAX)), Time(i64::MAX));
}

/// WEB-04.5: an entry of the deleted objects, or one whose share's row says so,
/// is never made again.
#[test]
fn web04_5_a_deleted_id() {
    let mut v = demo();
    assert!(!deleted(&v, of(0x55)));
    v.deleted_objects.push(DeletedObject {
        uuid: of(0x55),
        deleted_at: seconds(now()),
        unknown: Vec::new(),
    });
    assert!(deleted(&v, of(0x55)));
    assert!(!deleted(&v, of(0x56)));
}

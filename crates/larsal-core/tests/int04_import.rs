//! INT-04's `.passkey` import (story E7-S5): T68 to T72 on the reader and
//! the placement (INT-04.47, INT-04.48). The files are written by the test
//! into `$TMPDIR/spec-int04/` and removed after. Demo data only: K1 is the
//! card's demo key.

use larsal_core::export;
use larsal_core::import::passkey::{IMPORTED, MAX_FILE, Place, Problem, place, read, read_file};
use larsal_crypto::secret::SecretString;
use larsal_model::{Entry, Field, Group, Icon, Time, Uuid, Vault};
use std::path::PathBuf;

const K1: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFO0mBiERh5J1d0+Z\nGtQqZRub8OxZ2f2ES/PiR8GdzBmhRANCAAS6B148QyqG2wZnYQS6trlr6Z5GLMH8\nQrizCy9u7t9LQw48eo88I5vZRshTQUzcJGCcuQ5FKOfhfj447uQxVgK7\n-----END PRIVATE KEY-----\n";
const C1: &str = "oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3uLm6u7y9vr8";
/// 2026-10-28T09:12:00Z.
const T: i64 = 1_793_178_720;

fn time() -> Time {
    Time::from_unix(T).unwrap()
}

/// A folder of the test's own under `$TMPDIR/spec-int04/`, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir()
            .join("spec-int04")
            .join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn set(e: &mut Entry, name: &str, value: &str, protected: bool) {
    e.set_field(
        name.into(),
        Field {
            value: SecretString::from(value),
            protected,
        },
    );
}

/// A copy of INT-04's V without P1: Root with L1, Work, and a bin.
fn vault() -> Vault {
    let t = Time::from_unix(T - 86_400 * 30).unwrap();
    let mut root = Group::new(Uuid([0x80; 16]), "Root".into(), t);
    let mut l1 = Entry::new(Uuid([2; 16]), t);
    set(&mut l1, "Title", "Login only", false);
    set(&mut l1, "UserName", "", false);
    set(&mut l1, "Password", "pw-demo", true);
    set(&mut l1, "URL", "https://login.example.com", false);
    root.entries.push(l1);
    let work = Group::new(Uuid([0x81; 16]), "Work".into(), t);
    let bin = Group::new(Uuid([0x84; 16]), "Recycle Bin".into(), t);
    let bin_id = bin.uuid;
    root.groups = vec![work, bin];
    let mut v = Vault::new(root, t);
    v.meta.recycle_bin = Some(bin_id);
    v
}

/// P1 of INT-04's V, as INT-04.49 exports it (T73's file).
fn p1_file() -> Vec<u8> {
    let mut p1 = Entry::new(Uuid([1; 16]), time());
    set(&mut p1, "Title", "Example (Passkey)", false);
    set(&mut p1, "UserName", "alice", false);
    set(&mut p1, "URL", "https://example.com", false);
    set(&mut p1, "KPEX_PASSKEY_RELYING_PARTY", "example.com", false);
    set(&mut p1, "KPEX_PASSKEY_USERNAME", "alice", false);
    set(&mut p1, "KPEX_PASSKEY_CREDENTIAL_ID", C1, true);
    set(&mut p1, "KPEX_PASSKEY_USER_HANDLE", "ZGVtby11c2VyLTE", true);
    set(&mut p1, "KPEX_PASSKEY_PRIVATE_KEY_PEM", K1, true);
    export::passkey::file(&p1).unwrap().expose().to_vec()
}

fn name(path: &std::path::Path) -> String {
    path.file_name().unwrap().to_string_lossy().into_owned()
}

#[test]
fn t68_int04_47_missing_members_in_the_card_order() {
    let d = Dir::new("t68");
    let a = d.file(
        "a.passkey",
        br#"{"relyingParty":"example.com","url":"https://example.com","username":"dan"}"#,
    );
    let problem = read_file(&a).unwrap_err();
    assert_eq!(
        problem,
        Problem::Missing("credentialId, userHandle, privateKey".into())
    );
    assert_eq!(
        problem.message(&name(&a)),
        "a.passkey is incomplete. Missing: credentialId, userHandle, privateKey"
    );
}

#[test]
fn t69_int04_47_malformed_key_and_no_data() {
    let d = Dir::new("t69");
    let file = String::from_utf8(p1_file()).unwrap();
    let spaced = file.replace(
        r#""privateKey": "-----BEGIN"#,
        r#""privateKey": " -----BEGIN"#,
    );
    // A leading space is trimmed (INT-04.47): the key still reads.
    assert!(read(spaced.as_bytes()).is_ok());
    let broken = file.replace(
        r#""privateKey": "-----BEGIN"#,
        r#""privateKey": "x-----BEGIN"#,
    );
    let b = d.file("b.passkey", broken.as_bytes());
    assert_eq!(read_file(&b).unwrap_err(), Problem::BadKey);
    assert_eq!(
        Problem::BadKey.message("b.passkey"),
        "b.passkey does not hold a usable private key."
    );
    let list = d.file("c.passkey", b"[]");
    assert_eq!(read_file(&list).unwrap_err(), Problem::NoData);
    assert_eq!(read(b"{}").unwrap_err(), Problem::NoData);
    assert_eq!(
        Problem::NoData.message("c.passkey"),
        "c.passkey has no passkey data."
    );
    // D-INT04-13: a key of the right frame that does not parse: MI04-24.
    let bad = file.replace("MIGHAgEAMBMG", "MIGHAgEAMBMH");
    assert_eq!(read(bad.as_bytes()).unwrap_err(), Problem::BadKey);
    // A member that is not text counts as empty text.
    let odd = file.replace(r#""username": "alice""#, r#""username": 5"#);
    assert_eq!(read(odd.as_bytes()).unwrap().username, "");
    // MI04-20.
    let gone = d.0.join("gone.passkey");
    assert_eq!(read_file(&gone).unwrap_err(), Problem::CannotOpen);
    assert_eq!(read_file(&d.0).unwrap_err(), Problem::CannotOpen);
    assert_eq!(
        Problem::CannotOpen.message("gone.passkey"),
        "Larsal can't read gone.passkey. Check that it exists and that you can open it."
    );
}

#[test]
fn t70_int04_47_two_mib_is_refused_before_it_is_read() {
    let d = Dir::new("t70");
    // Not JSON at all: the size check comes first, so MI04-21, not MI04-22.
    let big = d.file("big.passkey", &vec![b'x'; 2 << 20]);
    assert_eq!(read_file(&big).unwrap_err(), Problem::TooLarge);
    assert_eq!(
        Problem::TooLarge.message("big.passkey"),
        "big.passkey is too big to be a passkey file."
    );
    let edge = usize::try_from(MAX_FILE).unwrap();
    assert_eq!(read(&vec![b' '; edge + 1]).unwrap_err(), Problem::TooLarge);
    assert_eq!(read(&vec![b' '; edge]).unwrap_err(), Problem::NoData);
}

#[test]
fn t71_int04_48_new_entry_in_imported_passkeys() {
    let d = Dir::new("t71");
    let path = d.file("Example (Passkey).passkey", &p1_file());
    let file = read_file(&path).unwrap();
    assert_eq!(
        (file.relying_party.as_str(), file.username.as_str()),
        ("example.com", "alice")
    );
    let mut v = vault();
    let id = place(&mut v, &file, Place::Imported, time()).unwrap();
    let g = v.root.groups.iter().find(|g| g.name == IMPORTED).unwrap();
    assert_eq!(
        g.icon,
        Group::new(Uuid([0; 16]), String::new(), time()).icon,
        "default icon"
    );
    assert!(g.custom_data.items.is_empty(), "no options");
    let e = g.entries.iter().find(|e| e.uuid == id).unwrap();
    assert_eq!(e.value("Title"), "example.com (Passkey)");
    assert_eq!(e.value("UserName"), "alice");
    assert_eq!(e.value("URL"), "https://example.com");
    assert_eq!(e.icon, Icon::Standard(13));
    assert!(e.history.is_empty());
    assert_eq!(e.tags(), ["Passkey"]);
    for (n, value, protected) in [
        ("KPEX_PASSKEY_RELYING_PARTY", "example.com", false),
        ("KPEX_PASSKEY_USERNAME", "alice", false),
        ("KPEX_PASSKEY_CREDENTIAL_ID", C1, true),
        ("KPEX_PASSKEY_USER_HANDLE", "ZGVtby11c2VyLTE", true),
        ("KPEX_PASSKEY_PRIVATE_KEY_PEM", K1, true),
        ("KPEX_PASSKEY_FLAG_BE", "1", false),
        ("KPEX_PASSKEY_FLAG_BS", "1", false),
    ] {
        let f = e.field(n).unwrap();
        assert_eq!((f.value.expose(), f.protected), (value, protected), "{n}");
    }
    // A second import finds the group: still one.
    place(&mut v, &file, Place::Imported, time()).unwrap();
    assert_eq!(
        v.root.groups.iter().filter(|g| g.name == IMPORTED).count(),
        1
    );
    // MI04-17 in a chosen group.
    let id = place(&mut v, &file, Place::New(Uuid([0x81; 16])), time()).unwrap();
    assert!(v.root.groups[0].entries.iter().any(|e| e.uuid == id));
    // The recycle bin is no place for it.
    assert!(place(&mut v, &file, Place::New(Uuid([0x84; 16])), time()).is_err());
}

#[test]
fn t72_int04_48_into_l1_keeps_its_url() {
    let file = read(&p1_file()).unwrap();
    let mut v = vault();
    let l1 = Uuid([2; 16]);
    assert_eq!(place(&mut v, &file, Place::Entry(l1), time()).unwrap(), l1);
    let e = v.root.entries.iter().find(|e| e.uuid == l1).unwrap();
    assert_eq!(e.value("URL"), "https://login.example.com");
    assert_eq!(e.value("Title"), "Login only");
    assert_eq!(e.value("Password"), "pw-demo");
    assert_eq!(e.value("KPEX_PASSKEY_CREDENTIAL_ID"), C1);
    assert_eq!(
        (
            e.value("KPEX_PASSKEY_FLAG_BE"),
            e.value("KPEX_PASSKEY_FLAG_BS")
        ),
        ("1", "1")
    );
    assert_eq!(e.tags(), ["Passkey"]);
    assert_eq!(e.history.len(), 1, "one edit session");
}

/// INT-04 T73 (INT-04.49): P1's export is the card's 469-byte file, named
/// after its title; its backup flag fields stay out.
#[test]
fn t73_int04_49_p1_exports_the_cards_469_bytes() {
    let mut p1 = Entry::new(Uuid([1; 16]), time());
    set(&mut p1, "Title", "Example (Passkey)", false);
    set(&mut p1, "UserName", "alice", false);
    set(&mut p1, "URL", "https://example.com", false);
    set(&mut p1, "KPEX_PASSKEY_RELYING_PARTY", "example.com", false);
    set(&mut p1, "KPEX_PASSKEY_USERNAME", "alice", false);
    set(&mut p1, "KPEX_PASSKEY_CREDENTIAL_ID", C1, true);
    set(&mut p1, "KPEX_PASSKEY_USER_HANDLE", "ZGVtby11c2VyLTE", true);
    set(&mut p1, "KPEX_PASSKEY_PRIVATE_KEY_PEM", K1, true);
    set(&mut p1, "KPEX_PASSKEY_FLAG_BE", "1", false);
    set(&mut p1, "KPEX_PASSKEY_FLAG_BS", "1", false);
    let file = export::passkey::file(&p1).unwrap();
    let want = format!(
        "{{\n    \"credentialId\": \"{C1}\",\n    \"privateKey\": \"{}\",\n    \"relyingParty\": \"example.com\",\n    \"url\": \"https://example.com\",\n    \"userHandle\": \"ZGVtby11c2VyLTE\",\n    \"username\": \"alice\"\n}}\n",
        K1.replace('\n', "\\n")
    );
    assert_eq!(std::str::from_utf8(file.expose()).unwrap(), want);
    assert_eq!(file.expose().len(), 469);
    assert_eq!(export::passkey::file_name(&p1), "Example (Passkey).passkey");
}

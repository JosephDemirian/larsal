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
fn mod12_17_a_placed_passkey_has_a_protected_password() {
    // MOD-12.17 (E4-S14b C4): with ProtectPassword False the new entry's
    // Password still gets its own flag; ProtectPassword stays False.
    let file = read(&p1_file()).unwrap();
    let mut v = vault();
    v.meta.memory_protection.password = false;
    for at in [Place::Imported, Place::New(Uuid([0x81; 16]))] {
        let id = place(&mut v, &file, at, time()).unwrap();
        let e = v
            .root
            .groups
            .iter()
            .flat_map(|g| &g.entries)
            .find(|e| e.uuid == id)
            .unwrap();
        assert!(e.field("Password").unwrap().protected);
    }
    assert!(!v.meta.memory_protection.password);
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

/// P1's file with `member`'s text `from` replaced by `to`.
fn p1_with(member: &str, from: &str, to: &str) -> Vec<u8> {
    let file = String::from_utf8(p1_file()).unwrap();
    let old = format!("\"{member}\": \"{from}\"");
    assert!(file.contains(&old), "{old}");
    file.replace(&old, &format!("\"{member}\": \"{to}\""))
        .into_bytes()
}

/// Lead ruling R4-1 (c), (e) (MOD-08.28; Checker 2's R1 by the file): a
/// file's user name or URL that the browser save guard refuses never
/// becomes the new entry's user name or URL, where the fill, Auto-Type and
/// search resolve it; the passkey's user name field keeps the name exactly
/// (INT-04.48), and `account_held` tells the bridge to name the entry. A
/// relying party with a reference never reads (R5-1, below). A plain file
/// is the control.
#[test]
fn r4_1_c_a_files_reference_stays_in_the_passkeys_own_fields() {
    let plain = read(&p1_file()).unwrap();
    let mut v = vault();
    assert!(!plain.account_held(&v, time()));
    for (member, from, to) in [
        ("username", "alice", "{REF:P@T:Login only}"),
        ("username", "alice", "{S:KPEX_PASSKEY_PRIVATE_KEY_PEM}"),
        ("url", "https://example.com", "{REF:P@T:Login only}"),
        ("url", "https://example.com", "{PASSWORD}"),
    ] {
        let file = read(&p1_with(member, from, to)).unwrap();
        assert_eq!(
            file.account_held(&v, time()),
            member == "username",
            "{member} {to}"
        );
        let id = place(&mut v, &file, Place::Imported, time()).unwrap();
        let g = v.root.groups.iter().find(|g| g.name == IMPORTED).unwrap();
        let e = g.entries.iter().find(|e| e.uuid == id).unwrap();
        let (user, url) = match member {
            "username" => ("", "https://example.com"),
            _ => ("alice", ""),
        };
        assert_eq!(
            (e.value("UserName"), e.value("Title"), e.value("URL")),
            (user, "example.com (Passkey)", url),
            "{member} {to}"
        );
        if member == "username" {
            assert_eq!(e.value("KPEX_PASSKEY_USERNAME"), to, "kept exactly");
        }
        assert!(!e.value("UserName").contains('{') && !e.value("URL").contains('{'));
    }
    let id = place(&mut v, &plain, Place::Imported, time()).unwrap();
    let g = v.root.groups.iter().find(|g| g.name == IMPORTED).unwrap();
    let e = g.entries.iter().find(|e| e.uuid == id).unwrap();
    assert_eq!(
        (e.value("UserName"), e.value("URL")),
        ("alice", "https://example.com"),
        "control"
    );
}

/// Lead ruling R4-1 (c) (C1R3-4, amending E7-S5's ruling (12)): a key from a
/// file comes from outside, so it must be a key pair larsal-crypto proves.
/// Checker 2's C2-P1 key in a file (an RS256 modulus whose last byte is XOR
/// 2): it parses, it is no pair, MI04-24, nothing is read to place. The
/// same key unchanged is the control.
#[test]
fn r4_1_c_a_file_key_that_is_no_key_pair_is_refused() {
    use larsal_crypto::base64::{self, Form};
    use larsal_crypto::sign::{PasskeyAlg, PasskeyKey};
    let pem = PasskeyKey::generate(PasskeyAlg::Rs256)
        .unwrap()
        .to_pem()
        .unwrap();
    let body: String = pem
        .expose()
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let mut der = base64::decode(Form::Padded, &body).unwrap();
    // The modulus ends just before e = 65537 (02 03 01 00 01).
    let e = der
        .windows(5)
        .position(|w| w == [0x02, 0x03, 0x01, 0x00, 0x01])
        .unwrap();
    der[e - 1] ^= 2;
    let broken = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::encode(Form::Padded, &der)
    );
    assert!(PasskeyKey::from_pem(&broken).is_ok(), "it parses");
    let k1 = K1.replace('\n', "\\n");
    let good = p1_with("privateKey", &k1, &pem.expose().replace('\n', "\\n"));
    assert!(read(&good).is_ok(), "the RS256 key itself");
    let d = Dir::new("r41c");
    let path = d.file(
        "n.passkey",
        &p1_with("privateKey", &k1, &broken.replace('\n', "\\n")),
    );
    let problem = read_file(&path).unwrap_err();
    assert_eq!(problem, Problem::BadKey);
    assert_eq!(
        problem.message("n.passkey"),
        "n.passkey does not hold a usable private key."
    );
}

/// Lead ruling R5-1 (C1R4-1; INT-04.47, D-INT04-13): the file reader asks of
/// `relyingParty` the question the exchange import asks (`rp_ok`, a host
/// name as WebAuthn Level 3's RP ID is). One it refuses reads as missing:
/// MI04-23 names `relyingParty` in its list, in the card's order, and
/// nothing is read to place. A reference, an empty label, an IP address, a
/// port, an empty value and a value that is no text are refused; a demo
/// host name is taken.
#[test]
fn r5_1_int04_47_a_relying_party_that_is_no_rp_id_reads_as_missing() {
    for rp in [
        "{REF:P@T:Login only}",
        "a..b",
        "1.2.3.4",
        "example.com:443",
        "",
    ] {
        assert_eq!(
            read(&p1_with("relyingParty", "example.com", rp)).map(|f| f.relying_party),
            Err(Problem::Missing("relyingParty".into())),
            "{rp:?}"
        );
    }
    let file = String::from_utf8(p1_file()).unwrap();
    let number = file.replace(r#""relyingParty": "example.com""#, r#""relyingParty": 5"#);
    assert_eq!(
        read(number.as_bytes()).map(|f| f.relying_party),
        Err(Problem::Missing("relyingParty".into())),
        "not text"
    );
    let d = Dir::new("r51");
    let path = d.file(
        "r.passkey",
        br#"{"relyingParty":"{REF:P@T:Login only}","url":"https://example.com","username":"dan"}"#,
    );
    let problem = read_file(&path).unwrap_err();
    assert_eq!(
        problem.message(&name(&path)),
        "r.passkey is incomplete. Missing: relyingParty, credentialId, userHandle, privateKey"
    );
    let taken = read(&p1_with("relyingParty", "example.com", "site-a.test")).unwrap();
    assert_eq!(taken.relying_party, "site-a.test");
}

/// Lead ruling R6-2 (C1R5-2; INT-04.47), with Checker 1's round 5 probe P3
/// adopted: a relying party the reader takes comes with its ASCII letters
/// lowered, as the exchange import stores an RP ID, since passkey.get
/// compares it with the request's RP ID, lowered (larsal-browser int04
/// `r6_2_…` signs with one); the reader asks `rp_ok` of the decoded text
/// (a JSON escape hides no brace) and refuses its edges; a repeated member
/// is no data.
#[test]
fn r6_2_c1r5_p3_the_reader_lowers_the_rp_id_and_asks_rp_ok_of_the_decoded_text() {
    for (rp, taken) in [
        ("EXAMPLE.COM", Some("example.com")),
        ("Site-A.Test", Some("site-a.test")),
        ("xn--bcher-kva.example", Some("xn--bcher-kva.example")),
        ("localhost", Some("localhost")),
        (r"\u007bREF:P@T:Login only\u007d", None),
        ("example.com.", None),
        ("[::1]", None),
        ("site-a.test/path", None),
        (" site-a.test", None),
        ("site-a.test%2F", None),
        ("%USERPROFILE%", None),
    ] {
        let got = read(&p1_with("relyingParty", "example.com", rp)).map(|f| f.relying_party);
        let want = taken
            .map(str::to_owned)
            .ok_or(Problem::Missing("relyingParty".into()));
        assert_eq!(got, want, "{rp:?}");
    }
    let long = format!("{}.example", "a".repeat(250));
    assert!(read(&p1_with("relyingParty", "example.com", &long)).is_err());
    let file = String::from_utf8(p1_file()).unwrap();
    let dup = file.replacen(
        r#""relyingParty": "example.com""#,
        r#""relyingParty": "site-a.test", "relyingParty": "{REF:P@T:Login only}""#,
        1,
    );
    assert_eq!(
        read(dup.as_bytes()).map(|f| f.relying_party),
        Err(Problem::NoData)
    );
}

/// Lead ruling R6-4 (C1R5-3): `place` keeps its guard on the title as a
/// second gate behind `read` (R5-1), pinned here: a relying party that
/// `read` would refuse, set on a read file directly, never reaches the new
/// entry's title, which the fill, Auto-Type and search resolve (MOD-08.28).
#[test]
fn r6_4_place_keeps_a_refused_relying_party_out_of_the_title() {
    let mut file = read(&p1_file()).unwrap();
    let mut v = vault();
    for rp in ["{REF:P@T:Login only}", "{PASSWORD}"] {
        assert!(read(&p1_with("relyingParty", "example.com", rp)).is_err());
        file.relying_party = rp.to_owned();
        let id = place(&mut v, &file, Place::Imported, time()).unwrap();
        let g = v.root.groups.iter().find(|g| g.name == IMPORTED).unwrap();
        let e = g.entries.iter().find(|e| e.uuid == id).unwrap();
        assert_eq!(e.value("Title"), " (Passkey)", "{rp}");
    }
}

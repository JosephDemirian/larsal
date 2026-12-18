#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use larsal_crypto::kdf::Argon2Type;
use larsal_format::limits::Limit;
use larsal_model::{Entry, Field, Times};

fn encode(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        out.extend_from_slice(&u32::try_from(f.len()).unwrap().to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

#[test]
fn e20_s3_web01_4_fields_read_exactly() {
    let input = encode(&[b"ab", b"", b"xyz"]);
    assert_eq!(fields::<3>(&input).unwrap(), [&b"ab"[..], b"", b"xyz"]);
    // One byte short, one byte long, too few fields, too many.
    assert_eq!(
        fields::<3>(&input[..input.len() - 1]),
        Err(Status::Unreadable)
    );
    let mut long = input.clone();
    long.push(0);
    assert_eq!(fields::<3>(&long), Err(Status::Unreadable));
    assert_eq!(fields::<4>(&input), Err(Status::Unreadable));
    assert_eq!(fields::<2>(&input), Err(Status::Unreadable));
    assert_eq!(fields::<0>(&[]).unwrap().len(), 0);
    // A length past the end.
    assert_eq!(fields::<1>(&[0, 0, 0, 9, 1]), Err(Status::Unreadable));
    assert_eq!(
        fields::<1>(&[0xff, 0xff, 0xff, 0xff]),
        Err(Status::Unreadable)
    );
}

fn argon2(memory_kib: u64) -> KdfParams {
    KdfParams::Argon2 {
        kind: Argon2Type::Id,
        version: 0x13,
        iterations: 2,
        memory_kib,
        lanes: 8,
        salt: vec![0; 32],
    }
}

#[test]
fn e20_s3_web01_10_ceiling_and_reservation() {
    let ceiling = 256 << 20;
    assert_eq!(reserve(&argon2(65_536), ceiling), Ok(()));
    assert_eq!(reserve(&argon2(262_144), ceiling), Ok(()));
    // One KiB over, 512 MiB, 4 GiB: refused before any memory is taken.
    assert_eq!(reserve(&argon2(262_145), ceiling), Err(Status::TooCostly));
    assert_eq!(reserve(&argon2(524_288), ceiling), Err(Status::TooCostly));
    assert_eq!(reserve(&argon2(4 << 20), ceiling), Err(Status::TooCostly));
    assert_eq!(reserve(&argon2(u64::MAX), u64::MAX), Err(Status::TooCostly));
    // AES-KDF has no memory cost and is never refused.
    let aes = KdfParams::AesKdf {
        rounds: u64::MAX,
        seed: vec![0; 32],
    };
    assert_eq!(reserve(&aes, 0), Ok(()));
    // A reservation the allocator cannot give is status 4, not an abort.
    assert_eq!(
        reserve(&argon2(u64::MAX / 2048), u64::MAX),
        Err(Status::TooCostly)
    );
    assert_eq!(WEB_ARGON2_MAX_MEMORY, 256 << 20);
}

#[test]
fn e20_s3_web01_4_format_errors_map_to_statuses() {
    use larsal_format::Error as E;
    assert_eq!(format_status(E::WrongKey), Status::WrongSecret);
    assert_eq!(format_status(E::NoCredentials), Status::WrongSecret);
    assert_eq!(format_status(E::OldFormat), Status::NeedsUpdate);
    assert_eq!(format_status(E::Unsupported), Status::NeedsUpdate);
    // An iteration count over larsal-crypto's limit: a file the module does
    // not read (WEB-01.4's row of status 1); 4 is the memory alone (R9).
    assert_eq!(
        format_status(E::TooLarge(Limit::KdfCost)),
        Status::Unreadable
    );
    assert_eq!(
        format_status(E::TooLarge(Limit::TotalFile)),
        Status::Unreadable
    );
    assert_eq!(format_status(E::NotAVault), Status::Unreadable);
    assert_eq!(format_status(E::Corrupt), Status::Unreadable);
    assert_eq!(
        format_status(E::Io(std::io::ErrorKind::Other)),
        Status::Other
    );
    let codes = [
        Status::Unreadable,
        Status::WrongSecret,
        Status::BadSignature,
        Status::TooCostly,
        Status::NeedsUpdate,
        Status::SearchTooLong,
        Status::Other,
        Status::Older,
        Status::TooLarge,
        Status::NoRoom,
    ]
    .map(|s| s as i32);
    assert_eq!(codes, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
}

#[test]
fn e20_s3_web01_3_out_of_order_is_status_7() {
    let mut s = Session::default();
    assert_eq!(
        vault_open(&mut s, &encode(&[&b""[..]; 7])).err(),
        Some(Status::Other)
    );
    assert_eq!(
        vault_tree(&s, &[], Duration::ZERO).err(),
        Some(Status::Other)
    );
    assert!(lock(&mut s, &[]).unwrap().is_none());
    assert_eq!(lock(&mut s, b"x").err(), Some(Status::Unreadable));
}

fn entry(n: u8, title: &str, user: &str) -> Entry {
    let mut e = Entry::new(Uuid([n; 16]), Time::default());
    let field = |v: &str, protected| Field {
        value: SecretString::new(v.to_owned()),
        protected,
    };
    e.set_field("Title".into(), field(title, false));
    e.set_field("UserName".into(), field(user, false));
    e.set_field("Password".into(), field("demo-secret-pass", true));
    e
}

#[test]
fn e20_s3_web01_11_tree_lists_list_text_in_tree_order() {
    let now = Time::from_unix(1_800_000_000).unwrap();
    let mut root = Group::new(Uuid([1; 16]), "Root".into(), Time::default());
    let mut a = Group::new(Uuid([2; 16]), "A".into(), Time::default());
    let mut a1 = Group::new(Uuid([3; 16]), "A1".into(), Time::default());
    let mut b = Group::new(Uuid([4; 16]), "B".into(), Time::default());
    a1.icon = Icon::Custom(Uuid([9; 16]));
    b.icon = Icon::Standard(37);
    let mut e1 = entry(10, "One", "alice");
    e1.icon = Icon::Custom(Uuid([9; 16]));
    e1.times = Times {
        expires: true,
        expiry: Time::from_unix(1_700_000_000).unwrap(),
        ..Times::all(Time::default())
    };
    let mut e2 = entry(11, "Two", "bob");
    e2.set_field(
        "UserName".into(),
        Field {
            value: SecretString::new("hidden-user".into()),
            protected: true,
        },
    );
    e2.set_field(
        "otp".into(),
        Field {
            value: SecretString::new("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP".into()),
            protected: true,
        },
    );
    e2.times = Times {
        expires: true,
        expiry: Time::from_unix(1_900_000_000).unwrap(),
        ..Times::all(Time::default())
    };
    let e3 = entry(12, "Three", "carol");
    a1.entries.push(e3);
    a.groups.push(a1);
    a.entries.push(e2);
    root.entries.push(e1);
    root.groups.push(a);
    root.groups.push(b);
    let vault = larsal_model::Vault::new(root, Time::default());
    let json = tree_of(vault, now);
    assert_eq!(
        json,
        concat!(
            r#"{"bin":null,"entries":["#,
            r#"{"code":false,"expired":true,"group":"01010101010101010101010101010101","icon":0,"id":"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a","title":"One","username":"alice"},"#,
            r#"{"code":true,"expired":false,"group":"02020202020202020202020202020202","icon":0,"id":"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b","title":"Two","username":null},"#,
            r#"{"code":false,"expired":false,"group":"03030303030303030303030303030303","icon":0,"id":"0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c","title":"Three","username":"carol"}],"#,
            r#""groups":["#,
            r#"{"icon":48,"id":"01010101010101010101010101010101","name":"Root","parent":null},"#,
            r#"{"icon":48,"id":"02020202020202020202020202020202","name":"A","parent":"01010101010101010101010101010101"},"#,
            r#"{"icon":null,"id":"03030303030303030303030303030303","name":"A1","parent":"02020202020202020202020202020202"},"#,
            r#"{"icon":37,"id":"04040404040404040404040404040404","name":"B","parent":"01010101010101010101010101010101"}]}"#
        )
    );
    assert!(!json.contains("demo-secret-pass"));
    assert!(!json.contains("hidden-user"));
    assert!(!json.contains("JBSWY3DPEHPK3PXP"));
}

#[test]
fn e20_s3_web01_5_vault_protection_hides_titles_and_user_names() {
    let mut root = Group::new(Uuid([1; 16]), String::new(), Time::default());
    root.entries.push(entry(10, "Secret title", "secret-user"));
    let mut vault = larsal_model::Vault::new(root, Time::default());
    vault.meta.memory_protection.title = true;
    vault.meta.memory_protection.user_name = true;
    let json = tree_of(vault, Time::default());
    assert!(json.contains(r#""title":null"#), "{json}");
    assert!(json.contains(r#""username":null"#), "{json}");
    assert!(!json.contains("Secret title") && !json.contains("secret-user"));

    // A user name protected in the entry itself, with no vault protection.
    let mut root = Group::new(Uuid([1; 16]), String::new(), Time::default());
    let mut e = entry(11, "Shown title", "hidden-user");
    e.set_field(
        "UserName".into(),
        Field {
            value: SecretString::new("hidden-user".into()),
            protected: true,
        },
    );
    root.entries.push(e);
    let json = tree_of(
        larsal_model::Vault::new(root, Time::default()),
        Time::default(),
    );
    assert!(json.contains(r#""title":"Shown title""#), "{json}");
    assert!(
        json.contains(r#""username":null"#) && !json.contains("hidden-user"),
        "{json}"
    );
}

/// The tree of `vault` at `now`.
fn tree_of(vault: larsal_model::Vault, now: Time) -> String {
    let secs = u64::try_from(now.0 - 62_135_596_800).unwrap_or(0);
    tree(&vault, Duration::from_secs(secs))
}

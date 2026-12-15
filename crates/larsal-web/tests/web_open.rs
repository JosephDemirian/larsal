//! E20-S3, natively: `vault_open`'s order and statuses (WEB-01.9, WEB-01.10,
//! WEB-01 T09, T10) on demo uploads made here, and the fixtures of the `jsc`
//! run (scripts/web-jsc.sh): a demo account, demo vaults re-saved by
//! larsal-format with a key-file part, signed and wrapped as SYN-01.7 and
//! SYN-06.9 say, each with its native listing (walked here, not by
//! larsal-web) and the values that must never reach JavaScript (T26), and
//! (R2-1) one file for each random draw of larsal-format's read path.
//! E20-S7 adds the fixture of its sign-in operations, whose account is
//! tests/demo's, and the check of the signatures they made under `jsc`.
//! Demo data only.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use larsal_crypto::base64::{self, Form};
use larsal_crypto::cipher::{self, Cipher};
use larsal_crypto::kdf::{self, Host, KdfParams, SpeedRecord, Verdict};
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_crypto::{hash, pq, random, wrap_record};
use larsal_format::header::{Compression, write_header};
use larsal_format::integrity::{header_hmac, write_blocks};
use larsal_format::keyfile::read_key_file;
use larsal_format::keys::{Credentials, composite_key, final_keys, password_part};
use larsal_format::limits::Limits;
use larsal_format::{Opened, Saved};
use larsal_model::json::{Map, Value};
use larsal_model::settings::{Argon2Kind, Kdf};
use larsal_model::{Entry, Group, Icon, Time, Vault};
use larsal_proto::account::{AccountKeys as AccountKeysRecord, keypart_info, upload_message};
use larsal_proto::approval;
use larsal_proto::messages::{AccountId, Id, VaultId};
use larsal_proto::signin::web_recovery_verify;
use larsal_web::ops::{self, Account, Session, Status};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::time::Duration;

// R2-1: larsal-format's own test builders of documents (g, entry, s, idt).
#[path = "../../larsal-format/tests/write_common/mod.rs"]
mod write_common;

// E20-S7: the demo account of the sign-in operations.
#[path = "demo/mod.rs"]
mod signin;

/// The fixed time of every run, 2026-12-08T00:00:00Z.
const NOW_MS: f64 = 1_796_688_000_000.0;

fn clock() -> Duration {
    Duration::from_millis(NOW_MS as u64)
}

fn native_host() -> Host {
    Host {
        physical_memory: 16 << 30,
        logical_processors: 1,
        argon2_record: Some(SpeedRecord {
            count: 1,
            memory_kib: 65_536,
            lanes: 1,
            ms: 100,
        }),
        aes_record: Some(SpeedRecord {
            count: 1_000_000,
            memory_kib: 0,
            lanes: 1,
            ms: 100,
        }),
    }
}

fn hexs(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn encode(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        out.extend_from_slice(&u32::try_from(f.len()).unwrap().to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// A demo account: its id, identity key and receiving key.
struct DemoAccount {
    id: AccountId,
    identity: SecretBytes,
    identity_public: Vec<u8>,
    kem_seed: SecretBytes,
    kem_public: Vec<u8>,
}

impl DemoAccount {
    fn new() -> Self {
        let mut id = [0u8; 16];
        random::fill(&mut id).unwrap();
        let (identity, identity_public) = pq::identity_keypair().unwrap();
        let (kem_seed, kem_public) = pq::xwing_keypair().unwrap();
        Self {
            id: AccountId::from_bytes(id),
            identity,
            identity_public,
            kem_seed,
            kem_public,
        }
    }

    fn session(&self) -> Session {
        Session {
            account: Some(Account {
                id: self.id,
                identity_public: self.identity_public.clone(),
                kem_seed: SecretBytes::new(self.kem_seed.expose().to_vec()),
            }),
            ..Session::default()
        }
    }
}

/// One vault as the server serves it, with what the page passes.
struct Upload {
    vault_id: VaultId,
    etag: String,
    bytes: Vec<u8>,
    signature: String,
    signer: String,
    wrap: Vec<u8>,
    password: String,
}

impl Upload {
    fn input(&self) -> Vec<u8> {
        encode(&[
            self.vault_id.to_string().as_bytes(),
            self.etag.as_bytes(),
            &self.bytes,
            self.signature.as_bytes(),
            self.signer.as_bytes(),
            &self.wrap,
            self.password.as_bytes(),
        ])
    }
}

fn signature_line(identity: &SecretBytes, vault: &VaultId, version: u64, bytes: &[u8]) -> String {
    let sha: [u8; 32] = hash::sha256(&[bytes]).expose().try_into().unwrap();
    let message = upload_message(vault, version, &sha).unwrap();
    base64::encode(Form::Url, &pq::composite_sign(identity, &message).unwrap())
}

/// `vault` saved with `password` and a fresh key-file part under `kdf`,
/// signed as version 1 and its part wrapped, by `account`.
fn upload(account: &DemoAccount, vault: &mut Vault, password: &str, kdf: Kdf) -> Upload {
    vault.encryption.kdf = kdf;
    let part = random::bytes(32).unwrap();
    let key_file = read_key_file(Cursor::new(part.expose()), &Limits::DEFAULT).unwrap();
    let pw = SecretString::new(password.to_owned());
    let credentials = Credentials {
        password: Some(&pw),
        key_file: Some(&key_file),
        hardware_key: None,
    };
    let limits = Limits {
        kdf: larsal_web::host::limits().kdf,
        ..Limits::DEFAULT
    };
    let Ok(Saved::File(saved)) = larsal_format::save(
        vault,
        &credentials,
        None,
        &mut native_host(),
        &limits,
        None,
        clock,
    ) else {
        panic!("demo save failed");
    };
    signed(account, saved.bytes, &part, password)
}

/// `bytes`, opened with `password` and the key-file part `part`, signed as
/// version 1 and its part wrapped, by `account`.
fn signed(account: &DemoAccount, bytes: Vec<u8>, part: &SecretBytes, password: &str) -> Upload {
    let mut id = [0u8; 16];
    random::fill(&mut id).unwrap();
    let vault_id = VaultId::from_bytes(id);
    let info = keypart_info(&account.id, &vault_id).unwrap();
    let record = wrap_record::make(
        &account.kem_public,
        &info,
        part.expose(),
        *account.id.as_bytes(),
        &account.identity,
    )
    .unwrap();
    Upload {
        signature: signature_line(&account.identity, &vault_id, 1, &bytes),
        vault_id,
        etag: "\"1\"".into(),
        bytes,
        signer: account.id.to_string(),
        wrap: larsal_proto::wrap::to_json(&record),
        password: password.into(),
    }
}

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(name)
}

/// A demo vault of testdata/, opened natively.
fn demo(name: &str, password: &str) -> Vault {
    let bytes = std::fs::read(testdata(name)).unwrap();
    let pw = SecretString::new(password.to_owned());
    let credentials = Credentials {
        password: Some(&pw),
        key_file: None,
        hardware_key: None,
    };
    match larsal_format::open(
        &bytes,
        &credentials,
        &mut native_host(),
        &Limits::DEFAULT,
        None,
        clock,
    )
    .unwrap()
    {
        Opened::Vault(v) => v.vault,
        Opened::Ask(_) => panic!("ask"),
    }
}

fn argon2(memory_kib: u64, iterations: u64, lanes: u64) -> Kdf {
    Kdf::Argon2 {
        kind: Argon2Kind::Id,
        iterations,
        memory_kib,
        lanes,
    }
}

/// The small test vault of the native cases: one group, one entry.
fn small_vault() -> Vault {
    let mut root = Group::new(larsal_model::Uuid([1; 16]), "Small".into(), Time::default());
    let mut e = Entry::new(larsal_model::Uuid([2; 16]), Time::default());
    e.set_field(
        "Title".into(),
        larsal_model::Field {
            value: SecretString::new("Demo login".into()),
            protected: false,
        },
    );
    root.entries.push(e);
    let mut v = Vault::new(root, Time::default());
    v.meta.name = "Small demo".into();
    v
}

/// R2-1: a version 4 file of the document `xml` with `password` and the
/// key-file part `part`, put together from the card formulas with
/// larsal-format's public pieces, as format_common's `Demo` builder does
/// (AES-256, no gzip, AES-KDF with 1,000 rounds, ChaCha20 field stream).
/// larsal-format's save never writes the documents of [`draw_docs`]: its
/// model invariants refuse a zero id, a custom icon id twice and two
/// attachments of one name, so only files written by other apps reach the
/// reader's draws.
fn raw_file(xml: &str, password: &str, part: &SecretBytes) -> Vec<u8> {
    let params = KdfParams::AesKdf {
        rounds: 1_000,
        seed: vec![0x4B; 32],
    };
    let (seed, iv) = ([0x11u8; 32], [0x22u8; 16]);
    let header = write_header(
        1,
        Cipher::Aes256Cbc,
        Compression::None,
        &seed,
        &iv,
        &params,
        &[],
    )
    .unwrap();
    let pw = password_part(&SecretString::new(password.to_owned()));
    let composite = composite_key(Some(&pw), Some(part), None);
    let limits = Limits::DEFAULT;
    let Verdict::Run(cost) = kdf::assess(&params, &mut native_host(), &limits.kdf, None).unwrap()
    else {
        panic!("AES-KDF with 1,000 rounds needs no question");
    };
    let keys = final_keys(&seed, &kdf::derive(&composite, &cost).unwrap());
    // The inner header (FMT-09): stream id 3 (ChaCha20), its 64-byte key, end.
    let mut plain = Vec::new();
    for (id, data) in [
        (1u8, 3u32.to_le_bytes().to_vec()),
        (2, (0u8..64).collect()),
        (0, Vec::new()),
    ] {
        plain.push(id);
        plain.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
        plain.extend_from_slice(&data);
    }
    plain.extend_from_slice(xml.as_bytes());
    let ct = cipher::encrypt(Cipher::Aes256Cbc, &keys.cipher_key, &iv, &plain).unwrap();
    let mut file = header.clone();
    file.extend_from_slice(hash::sha256(&[&header]).expose());
    file.extend_from_slice(header_hmac(&keys.hmac_key, &header).expose());
    file.extend_from_slice(&write_blocks(&ct, &keys.hmac_key, 1 << 20).unwrap());
    file
}

/// R2-1: one document for each random draw of larsal-format's read path
/// (crates/larsal-format/src/document/read.rs at the base), and a control:
/// `(name, the draw's call site, the document)`. Each draw is one
/// `random` import call in wasm: 16 bytes for an id, 4 for a name.
fn draw_docs() -> Vec<(&'static str, &'static str, String)> {
    use write_common::{doc, entry, g, idt, s};
    let zero = larsal_format::document::encode::uuid_to_text(larsal_model::Uuid([0; 16]));
    let bin = |data: &str| format!("<Binary><Key>same.txt</Key><Value>{data}</Value></Binary>");
    let icon = |data: &str| format!("<Icon><UUID>{}</UUID><Data>{data}</Data></Icon>", idt(9));
    let title = s("Title", "Demo login");
    vec![
        (
            "draw-none",
            "none: one entry, one attachment",
            g(&entry(2, &(title.clone() + &bin("QUFB")))),
        ),
        (
            "draw-icon",
            "read.rs:1292 fresh_id: a custom icon id seen before (FMT-14.7)",
            doc(
                &format!(
                    "<CustomIcons>{}{}</CustomIcons>",
                    icon("QUFB"),
                    icon("QkJC")
                ),
                &format!(
                    "<Group><UUID>{}</UUID><Name>R</Name>{}</Group>",
                    idt(1),
                    entry(2, &title)
                ),
            ),
        ),
        (
            "draw-group",
            "read.rs:1499 fresh_id: a group with the zero id",
            g(&format!(
                "<Group><UUID>{zero}</UUID><Name>Z</Name>{}</Group>",
                entry(2, &title)
            )),
        ),
        (
            "draw-entry",
            "read.rs:1563 fresh_id: an entry with the zero id",
            g(&format!("<Entry><UUID>{zero}</UUID>{title}</Entry>")),
        ),
        (
            "draw-attachment",
            "read.rs:1937 random::bytes(4): two attachments of one name, other contents (FMT-13.13)",
            g(&entry(2, &(title + &bin("QUFB") + &bin("QkJC")))),
        ),
    ]
}

/// R2-1, natively: each draw file of [`draw_docs`] opens through
/// `ops::vault_open`, and the draw's value is in the vault (never the zero
/// id, and a renamed attachment); the control draws nothing.
#[test]
fn e20_s3_r2_1_read_path_draw_files_open_natively() {
    larsal_web::host::set_test_now_ms(NOW_MS);
    let account = DemoAccount::new();
    for (name, site, xml) in draw_docs() {
        let part = random::bytes(32).unwrap();
        let u = signed(
            &account,
            raw_file(&xml, "demo-web-pass-1", &part),
            &part,
            "demo-web-pass-1",
        );
        let mut s = account.session();
        assert_eq!(
            open_status(&mut s, &u.input()).as_deref(),
            Ok(""),
            "{name}: {site}"
        );
        let v = &s.vault.as_ref().unwrap().vault;
        let zero = larsal_model::Uuid([0; 16]);
        match name {
            "draw-icon" => {
                let ids: Vec<_> = v.meta.custom_icons.iter().map(|i| i.uuid).collect();
                assert!(
                    ids.len() == 2 && ids[0] != ids[1] && !ids.contains(&zero),
                    "{name}"
                );
            }
            "draw-group" => {
                let g = &v.root.groups[0];
                assert!(g.name == "Z" && g.uuid != zero, "{name}");
            }
            "draw-entry" => assert_ne!(v.root.entries[0].uuid, zero, "{name}"),
            _ => {
                let names: Vec<&str> = v.root.entries[0]
                    .attachments
                    .iter()
                    .map(|a| a.name.as_str())
                    .collect();
                if name == "draw-attachment" {
                    let (hex, rest) = names[1].split_at(8);
                    assert!(names[0] == "same.txt" && rest == "_same.txt", "{names:?}");
                    assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()) && hex != "00000000");
                } else {
                    assert_eq!(names, ["same.txt"]);
                }
            }
        }
    }
}

fn open_status(s: &mut Session, input: &[u8]) -> Result<String, Status> {
    ops::vault_open(s, input).map(|r| String::from_utf8(r.unwrap().expose().to_vec()).unwrap())
}

#[test]
fn e20_s3_web01_9_vault_open_order_and_statuses() {
    larsal_web::host::set_test_now_ms(NOW_MS);
    let account = DemoAccount::new();
    let other = DemoAccount::new();
    let good = upload(
        &account,
        &mut small_vault(),
        "demo-web-pass-1",
        argon2(1_024, 1, 1),
    );
    let mut s = account.session();

    // Opens; the tree lists its entry.
    assert_eq!(
        open_status(&mut s, &good.input()).as_deref(),
        Ok("Small demo")
    );
    let tree = ops::vault_tree(&s, &[], clock()).unwrap().unwrap();
    let tree = String::from_utf8(tree.expose().to_vec()).unwrap();
    assert!(tree.contains(r#""title":"Demo login""#), "{tree}");

    // A wrong master password: 2, and the vault before is dropped.
    let wrong = Upload {
        password: "demo-web-pass-2".into(),
        ..clone_upload(&good)
    };
    assert_eq!(
        open_status(&mut s, &wrong.input()),
        Err(Status::WrongSecret)
    );
    assert_eq!(ops::vault_tree(&s, &[], clock()).err(), Some(Status::Other));

    // Step 1: no signature, an empty signer, another signer, another key's
    // signature, a signature over another version or other bytes: 3.
    let unsigned = [
        Upload {
            signature: String::new(),
            ..clone_upload(&good)
        },
        Upload {
            signer: String::new(),
            ..clone_upload(&good)
        },
        Upload {
            signer: other.id.to_string(),
            ..clone_upload(&good)
        },
        Upload {
            signature: signature_line(&other.identity, &good.vault_id, 1, &good.bytes),
            ..clone_upload(&good)
        },
        Upload {
            etag: "\"2\"".into(),
            ..clone_upload(&good)
        },
        Upload {
            signature: signature_line(&account.identity, &good.vault_id, 1, b"other bytes"),
            ..clone_upload(&good)
        },
    ];
    for u in &unsigned {
        assert_eq!(open_status(&mut s, &u.input()), Err(Status::BadSignature));
    }
    // Step 2: a wrap made by another identity key, or for another vault: 3.
    let foreign = upload(
        &other,
        &mut small_vault(),
        "demo-web-pass-1",
        argon2(1_024, 1, 1),
    );
    assert_eq!(
        open_status(
            &mut s,
            &Upload {
                wrap: foreign.wrap.clone(),
                ..clone_upload(&good)
            }
            .input()
        ),
        Err(Status::BadSignature)
    );
    let second = upload(
        &account,
        &mut small_vault(),
        "demo-web-pass-1",
        argon2(1_024, 1, 1),
    );
    assert_eq!(
        open_status(
            &mut s,
            &Upload {
                wrap: second.wrap.clone(),
                ..clone_upload(&good)
            }
            .input()
        ),
        Err(Status::BadSignature)
    );
    // Fields that do not read: 1.
    assert_eq!(
        open_status(
            &mut s,
            &Upload {
                etag: "W/\"1\"".into(),
                ..clone_upload(&good)
            }
            .input()
        ),
        Err(Status::Unreadable)
    );
    let input = good.input();
    assert_eq!(
        open_status(&mut s, &input[..input.len() - 1]),
        Err(Status::Unreadable)
    );
    assert_eq!(
        open_status(
            &mut s,
            &Upload {
                wrap: b"{}".to_vec(),
                ..clone_upload(&good)
            }
            .input()
        ),
        Err(Status::Unreadable)
    );
    // Without an account (no account_unlock yet): 7.
    assert_eq!(
        open_status(&mut Session::default(), &good.input()),
        Err(Status::Other)
    );
    // And it still opens.
    assert_eq!(
        open_status(&mut s, &good.input()).as_deref(),
        Ok("Small demo")
    );
}

fn clone_upload(u: &Upload) -> Upload {
    Upload {
        vault_id: u.vault_id,
        etag: u.etag.clone(),
        bytes: u.bytes.clone(),
        signature: u.signature.clone(),
        signer: u.signer.clone(),
        wrap: u.wrap.clone(),
        password: u.password.clone(),
    }
}

#[test]
fn e20_s3_web01_10_ceiling_refuses_before_key_work() {
    larsal_web::host::set_test_now_ms(NOW_MS);
    let account = DemoAccount::new();
    let mut s = account.session();
    s.ceiling = 2 << 20;
    // 4 MiB over a 2 MiB ceiling: 4, with a wrong password too (no key work).
    let costly = upload(
        &account,
        &mut small_vault(),
        "demo-web-pass-1",
        argon2(4_096, 1, 1),
    );
    let wrong = Upload {
        password: "x".into(),
        ..clone_upload(&costly)
    };
    assert_eq!(open_status(&mut s, &costly.input()), Err(Status::TooCostly));
    assert_eq!(open_status(&mut s, &wrong.input()), Err(Status::TooCostly));
    // At the ceiling it opens; AES-KDF is never refused, even at ceiling 0.
    let at = upload(
        &account,
        &mut small_vault(),
        "demo-web-pass-1",
        argon2(2_048, 1, 1),
    );
    assert_eq!(
        open_status(&mut s, &at.input()).as_deref(),
        Ok("Small demo")
    );
    let aes = upload(
        &account,
        &mut small_vault(),
        "demo-web-pass-1",
        Kdf::AesKdf { rounds: 1_000 },
    );
    s.ceiling = 0;
    assert_eq!(
        open_status(&mut s, &aes.input()).as_deref(),
        Ok("Small demo")
    );
    // A lock drops the account and the vault, and the ceiling goes back.
    assert!(ops::lock(&mut s, &[]).unwrap().is_none());
    assert!(s.account.is_none() && s.vault.is_none());
    assert_eq!(s.ceiling, ops::WEB_ARGON2_MAX_MEMORY);
}

/// The listing of `vault` at `now`, walked here (recursively, not by
/// larsal-web): `[id, group, title, username, icon, code, expired]` per
/// live entry, groups first in pre-order.
fn native_listing(vault: &Vault, now: Time) -> Value {
    fn shown(v: &Vault, e: &Entry, name: &str) -> Value {
        match e.field(name) {
            None => Value::String(String::new()),
            Some(f) if f.protected || v.meta.memory_protection.for_field(name) => Value::Null,
            Some(f) => Value::String(f.value.expose().to_owned()),
        }
    }
    fn walk(
        v: &Vault,
        g: &Group,
        now: Time,
        groups: &mut Vec<Value>,
        entries: &mut Vec<Value>,
        parent: Value,
    ) {
        let id = ops::hex(g.uuid);
        groups.push(Value::Array(vec![
            id.clone().into(),
            g.name.clone().into(),
            parent,
        ]));
        for e in &g.entries {
            let code = e
                .fields()
                .any(|(n, _)| n == "otp" || n == "TOTP Seed" || n == "TimeOtp-Secret-Base32");
            let icon = match e.icon {
                Icon::Standard(n) => i64::from(n),
                Icon::Custom(_) => 0,
            };
            entries.push(Value::Array(vec![
                ops::hex(e.uuid).into(),
                id.clone().into(),
                shown(v, e, "Title"),
                shown(v, e, "UserName"),
                icon.into(),
                code.into(),
                (e.times.expires && e.times.expiry < now).into(),
            ]));
        }
        for c in &g.groups {
            walk(v, c, now, groups, entries, id.clone().into());
        }
    }
    let (mut groups, mut entries) = (Vec::new(), Vec::new());
    walk(
        vault,
        &vault.root,
        now,
        &mut groups,
        &mut entries,
        Value::Null,
    );
    let mut m = Map::new();
    m.insert("groups".into(), Value::Array(groups));
    m.insert("entries".into(), Value::Array(entries));
    Value::Object(m)
}

/// The values of `vault` that must never reach JavaScript through
/// `vault_open` or `vault_tree` (WEB-01.5, T26): every value of a field the
/// tree does not show (passwords, notes, URLs, custom fields, the passkey
/// fields of INT-04.1, one-time password fields), and every attachment's
/// bytes, in history too; each as stored, hex and base64. Short values (under
/// 8 bytes) are left out: they match by chance.
fn secrets(vault: &Vault) -> Vec<String> {
    fn entry(e: &Entry, out: &mut Vec<Vec<u8>>) {
        for (name, f) in e.fields() {
            if (name != "Title" && name != "UserName") || f.protected {
                out.push(f.value.expose().as_bytes().to_vec());
            }
        }
        for a in &e.attachments {
            out.push(a.data.expose().to_vec());
        }
        for h in &e.history {
            entry(h, out);
        }
    }
    fn group(g: &Group, out: &mut Vec<Vec<u8>>) {
        g.entries.iter().for_each(|e| entry(e, out));
        g.groups.iter().for_each(|c| group(c, out));
    }
    let mut raw = Vec::new();
    group(&vault.root, &mut raw);
    let mut out = Vec::new();
    // "raw:" is the bytes themselves (searched as bytes), "hex:" and "b64:"
    // their text forms (searched as text).
    for v in raw.into_iter().filter(|v| v.len() >= 8) {
        out.push(format!("raw:{}", hexs(&v)));
        out.push(format!("hex:{}", hexs(&v)));
        out.push(format!("b64:{}", base64::encode(Form::Padded, &v)));
    }
    out.sort();
    out.dedup();
    out
}

fn json_hex(bytes: &[u8]) -> Value {
    hexs(bytes).into()
}

fn write(dir: &Path, name: &str, bytes: &[u8]) {
    std::fs::write(dir.join(name), bytes).unwrap();
}

fn fixture(dir: &Path, name: &str, u: &Upload, listing: Value, secrets: Vec<String>) {
    write(dir, &format!("{name}.vault"), &u.bytes);
    let mut m = Map::new();
    m.insert("vault_id".into(), u.vault_id.to_string().into());
    m.insert("etag".into(), u.etag.clone().into());
    m.insert("signature".into(), u.signature.clone().into());
    m.insert("signer".into(), u.signer.clone().into());
    m.insert(
        "wrap".into(),
        String::from_utf8(u.wrap.clone()).unwrap().into(),
    );
    m.insert("password".into(), u.password.clone().into());
    m.insert("listing".into(), listing);
    m.insert(
        "secrets".into(),
        Value::Array(secrets.into_iter().map(Value::from).collect()),
    );
    write(
        dir,
        &format!("{name}.json"),
        larsal_model::json::to_string(&Value::Object(m)).as_bytes(),
    );
}

/// The `jsc` run's fixtures (scripts/web-jsc.sh), into `LARSAL_WEB_FIXTURES`;
/// with `LARSAL_WEB_SWEEP` set, also the Argon2 sweep's vaults (256 MiB,
/// 1 GiB, 4 GiB; LD-864). Ignored in every cargo test: it writes files.
#[test]
#[ignore = "writes the jsc fixtures; run by scripts/web-jsc.sh"]
fn e20_s3_jsc_fixtures() {
    let dir = PathBuf::from(std::env::var("LARSAL_WEB_FIXTURES").unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let account = DemoAccount::new();
    let mut m = Map::new();
    m.insert("id".into(), account.id.to_string().into());
    m.insert("identity_public".into(), json_hex(&account.identity_public));
    m.insert("kem_seed".into(), json_hex(account.kem_seed.expose()));
    m.insert("now_ms".into(), Value::from(NOW_MS as i64));
    write(
        dir.as_path(),
        "account.json",
        larsal_model::json::to_string(&Value::Object(m)).as_bytes(),
    );
    let now = Time::from_unix((NOW_MS / 1000.0) as i64).unwrap();
    let routine = argon2(65_536, 2, 4);
    for (name, file, password) in [
        ("personal", "option-a-personal.larsalvault", "demo-pass-7"),
        ("rich", "rich-v4.larsalvault", "demo-pass-5"),
    ] {
        let mut vault = demo(file, password);
        let u = upload(&account, &mut vault, password, routine);
        fixture(&dir, name, &u, native_listing(&vault, now), secrets(&vault));
    }
    // T10's vaults at the default ceiling (256 MiB): 256 MiB t=2 p=8 opens;
    // 512 MiB is refused; 64 MiB t=40 opens slowly; AES-KDF opens.
    let mut small = small_vault();
    for (name, kdf) in [
        ("t10-256m", argon2(262_144, 2, 8)),
        ("t10-512m", argon2(524_288, 1, 1)),
        ("t10-64m-t40", argon2(65_536, 40, 1)),
        ("t10-aes", Kdf::AesKdf { rounds: 100_000 }),
    ] {
        let u = upload(&account, &mut small, "demo-web-pass-1", kdf);
        fixture(&dir, name, &u, native_listing(&small, now), Vec::new());
    }
    // R2-1: the read path's draws (the harness's table of drawing exports
    // names each call site); no listing, since a drawn id differs per open.
    for (name, _, xml) in draw_docs() {
        let part = random::bytes(32).unwrap();
        let u = signed(
            &account,
            raw_file(&xml, "demo-web-pass-1", &part),
            &part,
            "demo-web-pass-1",
        );
        fixture(&dir, name, &u, Value::Null, Vec::new());
    }
    if std::env::var_os("LARSAL_WEB_SWEEP").is_some() {
        for (name, kib) in [("sweep-1g", 1_048_576u64), ("sweep-4g", 4_194_304)] {
            let u = upload(&account, &mut small, "demo-web-pass-1", argon2(kib, 1, 1));
            fixture(&dir, name, &u, native_listing(&small, now), Vec::new());
        }
    }
}

/// A compare as one side sees it: the keys and nonces it holds.
#[derive(Clone)]
struct Side {
    section: &'static str,
    seed: Vec<u8>,
    nonce_c: Vec<u8>,
    keys_r: Vec<u8>,
    nonce_r: Vec<u8>,
}

impl Side {
    fn keys_c(&self) -> Vec<u8> {
        let one_request = pq::xwing_public(&SecretBytes::new(self.seed.clone())).unwrap();
        approval::keys_c(&signin::passkey(self.section).1, &one_request).unwrap()
    }

    /// The six digits this side shows.
    fn shows(&self, ctx: &[u8]) -> String {
        let keys_c = self.keys_c();
        let code = approval::code(ctx, &self.keys_r, &keys_c, &self.nonce_r, &self.nonce_c);
        approval::shown(code.unwrap()).replace(' ', "")
    }
}

/// E20-S7's fixture (mode `signin`), into `LARSAL_WEB_FIXTURES`: signin.json,
/// what the server and the Mac give a page that adds a browser to the
/// account of tests/demo, and signin-vault, one of its vaults. The draws of
/// `compare_commit` are scripted (seed, then `n_C`), so the Mac's side is
/// played here: its answer, both screens' codes, and its seals.
#[test]
#[ignore = "writes the jsc fixtures; run by scripts/web-jsc.sh"]
fn e20_s7_jsc_fixtures() {
    let dir = PathBuf::from(std::env::var("LARSAL_WEB_FIXTURES").unwrap());
    let drawn = |n: usize| random::bytes(n).unwrap().expose().to_vec();
    // The ML-DSA half's seed is ACVP's keyGen tc=26: the harness knows its K
    // (CRY-05 T27c).
    let acvp = include_str!("../../larsal-crypto/tests/data/pq/mldsa65-acvp.txt");
    let line = acvp.lines().find(|l| l.starts_with("keygen tc=26 "));
    let ml_dsa = line.unwrap().split("seed=").nth(1).unwrap();
    let ml_dsa = signin::unhex(ml_dsa.split(' ').next().unwrap());
    let account = signin::Demo::of(
        signin::new_id(),
        &drawn(32),
        &[ml_dsa, drawn(32)].concat(),
        &drawn(32),
    );
    let keys = &account.keys;

    let holder = DemoAccount {
        id: account.id,
        identity: signin::copy(keys.identity_private_key()),
        identity_public: keys.identity_public_key().to_vec(),
        kem_seed: signin::copy(keys.kem_seed()),
        kem_public: keys.kem_public_key().to_vec(),
    };
    let now = Time::from_unix((NOW_MS / 1000.0) as i64).unwrap();
    let password = "demo-pass-7";
    let mut vault = demo("option-a-personal.larsalvault", password);
    let u = upload(&holder, &mut vault, password, argon2(65_536, 2, 4));
    let listing = native_listing(&vault, now);
    fixture(&dir, "signin-vault", &u, listing, secrets(&vault));

    // The compare: what N holds, and the Mac's true answer to its commitment.
    let (approval, registration) = (signin::new_id(), signin::new_id());
    let ctx = approval::ctx(&account.id, &approval).unwrap();
    let mut n = Side {
        section: "16.2",
        seed: drawn(32),
        nonce_c: drawn(32),
        keys_r: Vec::new(),
        nonce_r: Vec::new(),
    };
    let commitment = |n: &Side| approval::commitment(&ctx, &n.keys_c(), &n.nonce_c).unwrap();
    let (mac, answer) = account.answer(&approval, commitment(&n).expose());
    (n.keys_r, n.nonce_r) = (answer.keys, answer.nonce.to_vec());
    let compared = mac.check(&n.keys_c(), n.nonce_c.as_slice().try_into().unwrap());
    let code = compared.unwrap().code().replace(' ', "");
    assert_eq!(code, n.shows(&ctx), "one code for one exchange");

    let edit = |f: &dyn Fn(&mut Side)| {
        let mut side = n.clone();
        f(&mut side);
        side
    };
    let other = signin::Demo::new();
    let identity = other.keys.identity_public_key();
    let keys_r = |identity: &[u8], device| approval::keys_r(identity, device).unwrap();
    let own = keys.identity_public_key();
    let same = || n.clone();
    // What is swapped, what N holds, what the Mac holds.
    let compares = [
        ("nothing", same(), same()),
        (
            "the passkey's key before the Mac",
            same(),
            edit(&|s| s.section = "16.4"),
        ),
        (
            "the one-request key before the Mac",
            same(),
            edit(&|s| s.seed[0] ^= 1),
        ),
        ("n_C before the Mac", same(), edit(&|s| s.nonce_c[0] ^= 1)),
        (
            "the identity key before the browser",
            edit(&|s| s.keys_r = keys_r(identity, &signin::MAC_DEVICE)),
            same(),
        ),
        (
            "the Mac's device key before the browser",
            edit(&|s| s.keys_r = keys_r(own, &[5; 65])),
            same(),
        ),
        (
            "n_R before the browser",
            edit(&|s| s.nonce_r[31] ^= 1),
            same(),
        ),
        (
            "the passkey in the browser",
            edit(&|s| s.section = "16.4"),
            same(),
        ),
        (
            "the one-request key in the browser",
            edit(&|s| s.seed[31] ^= 1),
            same(),
        ),
        ("n_C in the browser", edit(&|s| s.nonce_c[31] ^= 1), same()),
    ];
    let compares = compares.map(|(what, n, mac)| {
        let (browser, mac) = (n.shows(&ctx), mac.shows(&ctx));
        assert_eq!(browser == mac, what == "nothing", "{what}");
        larsal_model::json!({
            "what": what,
            "section": n.section,
            "seed": hexs(&n.seed),
            "nonce_c": hexs(&n.nonce_c),
            "keys_r": hexs(&n.keys_r),
            "nonce_r": hexs(&n.nonce_r),
            "commit": hexs(commitment(&n).expose()),
            "keys_c": hexs(&n.keys_c()),
            "browser": browser,
            "mac": mac
        })
    });

    let (device, one_request) = approval::split_keys_c(&n.keys_c()).unwrap();
    let text = |json: Vec<u8>| Value::from(String::from_utf8(json).unwrap());
    let seals = signin::seals(&account, &approval, &device, &one_request)
        .into_iter()
        .map(|(what, json, status)| Value::Array(vec![what.into(), text(json), status.into()]));
    let seals: Vec<Value> = seals.collect();
    let records = signin::records(&account);
    let blob = AccountKeysRecord::read(&records[0].1).unwrap().blob;
    let records: Vec<Value> = records
        .into_iter()
        .map(|(what, json, [kit, seal])| {
            Value::Array(vec![what.into(), text(json), kit.into(), seal.into()])
        })
        .collect();

    // What no reply may hold (C6), in every form, and what the memory may
    // hold only while a value is kept, raw (T25).
    let mut hidden = account.secrets();
    hidden.push(("one-request key", n.seed.clone()));
    let leaks: Vec<Value> = hidden
        .iter()
        .flat_map(|(name, value)| signin::forms(value).into_iter().map(move |f| (name, f)))
        .map(|(name, (form, text))| {
            Value::Array(vec![format!("{name}, {form}").into(), json_hex(&text)])
        })
        .collect();
    let password = SecretString::from(signin::PASSWORD);
    let salt = blob[2..34].try_into().unwrap();
    let wrap_key = larsal_crypto::wrap::account_key(
        &password,
        salt,
        keys.account_secret(),
        account.id.as_bytes(),
    );
    let kit = account.kit();
    let (_, kit_secret) = kit.expose().split_once("Secret: ").unwrap();
    hidden.extend([
        ("account key", wrap_key.unwrap().expose().to_vec()),
        ("blob plaintext", keys.blob_plaintext().expose().to_vec()),
        (
            "kit's secret text",
            kit_secret.trim_end().as_bytes().to_vec(),
        ),
    ]);
    // Ed25519's expanded key (RFC 8032 section 5.1.5): the scalar's bytes
    // that clamping leaves, and the prefix.
    for (name, at) in [("identity key", 2), ("recovery key", 4)] {
        let expanded = hash::sha512(&[&hidden[at].1]);
        let (scalar, prefix) = expanded.expose().split_at(32);
        hidden.push((name, scalar[1..31].to_vec()));
        hidden.push((name, prefix.to_vec()));
    }
    let memory: Vec<Value> = hidden
        .iter()
        .map(|(name, value)| Value::Array(vec![(*name).into(), json_hex(value)]))
        .collect();

    let file = larsal_model::json!({
        "id": account.id.to_string(),
        "origin": signin::ORIGIN,
        "server": signin::SERVER,
        "kit": kit.expose(),
        "password": signin::PASSWORD,
        "nonce": json_hex(&drawn(32)),
        "approval": approval.to_string(),
        "registration": registration.to_string(),
        "compares": compares.to_vec(),
        "seals": seals,
        "records": records,
        "leaks": leaks,
        "memory": memory
    });
    let file = larsal_model::json::to_string(&file);
    write(&dir, "signin.json", file.as_bytes());
}

/// The native side of mode `signin` (the board's story; WEB-03 T14, CRY-05
/// T33): the recovery signature verifies with larsal-proto's check for a
/// browser, and the device approval with the account's identity key, both
/// made by vault.wasm; `signed.json` is the run's `SIGNED` line.
#[test]
#[ignore = "checks the jsc run's signatures; run by scripts/web-jsc.sh"]
fn e20_s7_jsc_signatures() {
    let dir = PathBuf::from(std::env::var("LARSAL_WEB_FIXTURES").unwrap());
    let read = |name: &str| {
        let bytes = std::fs::read(dir.join(name)).unwrap();
        larsal_model::json::from_slice(&bytes).unwrap()
    };
    let (fixture, signed) = (read("signin.json"), read("signed.json"));
    let text = |v: &Value, name: &str| v.get(name).unwrap().as_str().unwrap().to_owned();
    let id = |name: &str| Id::parse(&text(&fixture, name)).unwrap();
    let good = fixture.get("records").unwrap().as_array().unwrap()[0]
        .as_array()
        .unwrap();
    let record = AccountKeysRecord::read(good[1].as_str().unwrap().as_bytes()).unwrap();

    let origin = text(&fixture, "origin");
    let nonce: [u8; 32] = signin::unhex(&text(&fixture, "nonce")).try_into().unwrap();
    let recovery: [u8; 64] = signin::unhex(&text(&signed, "recovery"))
        .try_into()
        .unwrap();
    let key = &record.recovery_public_key;
    assert!(web_recovery_verify(
        key,
        &origin,
        &nonce,
        &id("id"),
        &recovery
    ));

    let device = signin::passkey("16.2").1;
    let message = approval::device_message(&id("id"), &device, &id("registration")).unwrap();
    let approval = signin::unhex(&text(&signed, "device"));
    assert_eq!(approval.len(), pq::SIGNATURE);
    assert_eq!(
        pq::composite_verify(&record.identity_public_key, &message, &approval),
        Ok(())
    );
    println!("e20_s7 both signatures of vault.wasm verify natively");
}

//! E20-S3, natively: `vault_open`'s order and statuses (WEB-01.9, WEB-01.10,
//! WEB-01 T09, T10) on demo uploads made here, and the fixtures of the `jsc`
//! run (scripts/web-jsc.sh): a demo account, demo vaults re-saved by
//! larsal-format with a key-file part, signed and wrapped as SYN-01.7 and
//! SYN-06.9 say, each with its native listing (walked here, not by
//! larsal-web) and the values that must never reach JavaScript (T26), and
//! (R2-1) one file for each random draw of larsal-format's read path.
//! E20-S7 adds the fixture of its sign-in operations, whose account is
//! tests/demo's, and the check of the signatures they made under `jsc`.
//! E20-S8b adds the fixture of its browse operations: calls on demo vaults,
//! FEA-01's S1 and S2 with the card's own queries among them, with the
//! replies the same operations give here. E20-S10 adds the fixture of one
//! visit that changes a vault (WEB-04), call by call, and the check of the
//! files vault.wasm made in it. Demo data only.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use larsal_core::health::{Ratings, zxcvbn_bits, zxcvbn_bits_in};
use larsal_core::search::{self, Options};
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
use larsal_model::{Entry, Field, Group, Icon, Time, Vault};
use larsal_proto::account::{AccountKeys as AccountKeysRecord, keypart_info, upload_message};
use larsal_proto::approval;
use larsal_proto::messages::{AccountId, Id, VaultId};
use larsal_proto::signin::web_recovery_verify;
use larsal_web::ops::{self, Account, Session, Status, browse, change};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::time::Duration;

// R2-1: larsal-format's own test builders of documents (g, entry, s, idt).
#[path = "../../larsal-format/tests/write_common/mod.rs"]
mod write_common;

// E20-S7: the demo account of the sign-in operations.
#[path = "demo/mod.rs"]
mod signin;

// E20-S8b: FEA-01's demo vaults and clock, and the browse pages' own vault.
#[path = "demo/browse.rs"]
mod browse_demo;
#[path = "../../larsal-core/tests/common/mod.rs"]
mod core_tests;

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
                identity: SecretBytes::new(self.identity.expose().to_vec()),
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

/// C1-F1, C1-F7: the document of a file another app wrote, which
/// larsal-format's save never writes: ProtectTitle and ProtectUserName on,
/// ProtectPassword off, and every value stored plain but one custom field's,
/// under its own flag (field stream key `key`, from byte 0). Its titles and
/// user names are hidden by the vault's flags alone, and its passwords by
/// F-272 (MOD-12.16) and, once vault_open reads the file, by their own flags
/// (MOD-12.17).
fn flags_doc(key: &[u8]) -> String {
    use write_common::{doc, enc, entry, idt, s};
    let flag =
        |name: &str, on: bool| format!("<{name}>{}</{name}>", if on { "True" } else { "False" });
    let meta = [
        flag("ProtectTitle", true),
        flag("ProtectUserName", true),
        flag("ProtectPassword", false),
        flag("ProtectURL", false),
        flag("ProtectNotes", false),
    ]
    .concat();
    let own = format!(
        "<String><Key>Answer</Key><Value Protected=\"True\">{}</Value></String>",
        enc(key, 0, b"demo-flag-answer")
    );
    // Every time given, so the native open and jsc's, each at its own
    // clock, read the same entry.
    let at = "2026-01-02T03:04:05Z";
    let times = format!(
        "<Times><CreationTime>{at}</CreationTime><LastModificationTime>{at}</LastModificationTime>\
         <LastAccessTime>{at}</LastAccessTime><ExpiryTime>{at}</ExpiryTime><Expires>False</Expires>\
         <UsageCount>0</UsageCount><LocationChanged>{at}</LocationChanged></Times>"
    );
    let first = [
        s("Title", "Flagged title"),
        s("UserName", "flagged-user"),
        s("Password", "demo-plain-pass"),
        s("URL", "https://flags.example"),
        s("Notes", "A plain note"),
        s("Shown", "a plain custom value"),
        own,
        times.clone(),
    ]
    .concat();
    let second = [
        s("Title", "Second flagged"),
        s("UserName", "second-user"),
        s("Password", "summer2019"),
        times.clone(),
    ]
    .concat();
    doc(
        &format!("<MemoryProtection>{meta}</MemoryProtection>"),
        &format!(
            "<Group><UUID>{}</UUID><Name>Flags</Name>{times}{}{}</Group>",
            idt(0x41),
            entry(0x42, &first),
            entry(0x43, &second)
        ),
    )
}

/// The forms of [`forms`] that `reply` holds: a `raw:` value as bytes, a
/// `hex:` or `b64:` one as text.
fn found_in(reply: &[u8], forms: &[String]) -> Vec<String> {
    forms
        .iter()
        .filter(|f| {
            let (kind, value) = f.split_at(4);
            let needle = match kind {
                "raw:" => signin::unhex(value),
                _ => value.as_bytes().to_vec(),
            };
            reply.windows(needle.len()).any(|w| w == needle)
        })
        .cloned()
        .collect()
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
        let v = &s.vault.as_ref().unwrap().opened.vault;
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

/// `vault_open`'s status, and the vault's name from its reply, whose hash is
/// the SHA-256 of the file in `input` (E19-S2's `Version-Hash`).
fn open_status(s: &mut Session, input: &[u8]) -> Result<String, Status> {
    let reply = ops::vault_open(s, input)?.unwrap();
    let reply = larsal_model::json::from_slice(reply.expose()).unwrap();
    let [_, _, file, ..] = ops::fields::<7>(input).unwrap();
    let sha = hash::sha256(&[file]);
    let want: String = sha.expose().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(reply["hash"].as_str(), Some(&want[..]));
    Ok(reply["name"].as_str().unwrap().to_owned())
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
    // 4 means the memory alone (R9), and names it only then: a wrong password
    // under the ceiling is 2, and an iteration count over larsal-crypto's limit
    // a file the module does not read (WEB-01.4's row of status 1).
    s.ceiling = 2 << 20;
    let fits = upload(
        &account,
        &mut small_vault(),
        "demo-web-pass-1",
        argon2(1_024, 1, 1),
    );
    let wrong = Upload {
        password: "x".into(),
        ..clone_upload(&fits)
    };
    let bytes = iterations(&fits.bytes);
    let many = Upload {
        signature: signature_line(&account.identity, &fits.vault_id, 1, &bytes),
        bytes,
        ..clone_upload(&fits)
    };
    for (u, status) in [(&wrong, Status::WrongSecret), (&many, Status::Unreadable)] {
        assert_eq!(open_status(&mut s, &u.input()), Err(status));
        assert_eq!(s.refused_mib, None, "{status:?}");
    }
    // A lock drops the account and the vault, and the ceiling goes back.
    assert!(ops::lock(&mut s, &[]).unwrap().is_none());
    assert!(s.account.is_none() && s.vault.is_none());
    assert_eq!(s.ceiling, ops::WEB_ARGON2_MAX_MEMORY);
}

/// MOD-12 T36's vault (E4-S14b C2): ProtectPassword False; each of `titles` an
/// entry (ids 31, 32, ...) whose Password, and its one history item's, has no
/// own flag.
fn t36_vault(titles: &[&str]) -> Vault {
    let entry = |n: u8, title: &str, password: &str| {
        let mut e = Entry::new(larsal_model::Uuid([n; 16]), Time::default());
        for (name, value) in [("Title", title), ("Password", password)] {
            let value = SecretString::from(value);
            e.set_field(
                name.into(),
                Field {
                    value,
                    protected: false,
                },
            );
        }
        e
    };
    let mut root = Group::new(
        larsal_model::Uuid([0x30; 16]),
        "T36".into(),
        Time::default(),
    );
    for (n, title) in (0x31..).zip(titles) {
        let mut e = entry(n, title, "demo-now");
        e.history.push(entry(n, title, "demo-old"));
        root.entries.push(e);
    }
    let mut v = Vault::new(root, Time::default());
    v.meta.memory_protection.password = false;
    v.encryption.kdf = Kdf::AesKdf { rounds: 1_000 };
    v
}

/// `vault` as another app writes it, with no read of Larsal's on the way:
/// [`WEB_PASSWORD`] and the key-file part `part`.
fn t36_file(vault: &Vault, part: &SecretBytes) -> Vec<u8> {
    let key_file = read_key_file(Cursor::new(part.expose()), &Limits::DEFAULT).unwrap();
    let pw = SecretString::from(WEB_PASSWORD);
    let credentials = Credentials {
        password: Some(&pw),
        key_file: Some(&key_file),
        hardware_key: None,
    };
    let saved = larsal_format::save(
        vault,
        &credentials,
        None,
        &mut native_host(),
        &Limits::DEFAULT,
        None,
        clock,
    );
    let Ok(Saved::File(saved)) = saved else {
        panic!("demo save failed")
    };
    saved.bytes
}

/// MOD-12 T36's check of a file the page sealed: every Password, in each entry
/// and history item, written protected (its own flag as read); ProtectPassword
/// as it was, False. The number of history items.
fn t36_protected(sealed: &[u8], part: &SecretBytes) -> usize {
    let key_file = read_key_file(Cursor::new(part.expose()), &Limits::DEFAULT).unwrap();
    let pw = SecretString::from(WEB_PASSWORD);
    let credentials = Credentials {
        password: Some(&pw),
        key_file: Some(&key_file),
        hardware_key: None,
    };
    let opened = larsal_format::open(
        sealed,
        &credentials,
        &mut native_host(),
        &Limits::DEFAULT,
        None,
        clock,
    );
    let Ok(Opened::Vault(opened)) = opened else {
        panic!("a sealed file opens")
    };
    let v = opened.vault;
    assert!(!v.meta.memory_protection.password, "ProtectPassword");
    let mut history = 0;
    for e in v.root.all_entries() {
        history += e.history.len();
        for x in std::iter::once(e).chain(&e.history) {
            let f = x.field("Password").unwrap();
            assert!(f.protected, "{} written plain", x.value("Title"));
        }
    }
    history
}

/// One edit of entry `n`'s notes and the page's file of it (WEB-04.4).
fn t36_sealed(s: &mut Session, n: u8) -> Vec<u8> {
    let id = ops::hex(larsal_model::Uuid([n; 16]));
    change::entry_draft(s, &encode(&[id.as_bytes()])).unwrap();
    let edit: [&[u8]; 4] = [b"edit", id.as_bytes(), b"Notes", b"one edit"];
    change::change_make(s, &encode(&edit), clock()).unwrap();
    let sealed = change::change_seal(s, &[]).unwrap().unwrap();
    parts(sealed.expose()).swap_remove(0)
}

/// MOD-12 T36 in the web vault (E4-S14b C2, MOD-12.17): `vault_open` of a file
/// whose ProtectPassword is False and whose Password, in the entry and its
/// history item, has no own flag; one edit; `change_seal`: the page's file
/// protects every Password, and ProtectPassword stays False.
#[test]
fn mod12_t36_the_web_seals_every_password_protected() {
    larsal_web::host::set_test_now_ms(NOW_MS);
    let account = DemoAccount::new();
    let part = random::bytes(32).unwrap();
    let file = t36_file(&t36_vault(&["Demo Mail"]), &part);
    let u = signed(&account, file, &part, WEB_PASSWORD);
    let mut s = account.session();
    ops::vault_open(&mut s, &u.input()).unwrap();
    let sealed = t36_sealed(&mut s, 0x31);
    assert!(
        t36_protected(&sealed, &part) >= 1,
        "the file's history item"
    );
}

/// T36 through `vault_update` (E4-S14b C2): the server's newer copy, written by
/// another app with one more entry whose Passwords have no own flag, comes in;
/// one edit of that entry; the page's file protects every Password.
#[test]
fn mod12_t36_a_server_copy_is_protected_too() {
    larsal_web::host::set_test_now_ms(NOW_MS);
    let account = DemoAccount::new();
    let part = random::bytes(32).unwrap();
    let file = t36_file(&t36_vault(&["Demo Mail"]), &part);
    let u = signed(&account, file, &part, WEB_PASSWORD);
    let mut s = account.session();
    ops::vault_open(&mut s, &u.input()).unwrap();
    let newer = t36_file(&t36_vault(&["Demo Mail", "Demo Shop"]), &part);
    let line = signature_line(&account.identity, &u.vault_id, 2, &newer);
    let copy: [&[u8]; 4] = [&newer, b"\"2\"", line.as_bytes(), u.signer.as_bytes()];
    change::vault_update(&mut s, &encode(&copy), clock()).unwrap();
    let sealed = t36_sealed(&mut s, 0x32);
    assert!(
        t36_protected(&sealed, &part) >= 2,
        "the file's history items"
    );
}

/// `file`, an Argon2 vault file, with an iteration count one over larsal-crypto's
/// limit and the header hash that goes with it (its HMAC needs the key).
fn iterations(file: &[u8]) -> Vec<u8> {
    let len = larsal_format::header::read_header(file, &Limits::DEFAULT)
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
    let sha = hash::sha256(&[&out[..len]]);
    out[len..len + 32].copy_from_slice(sha.expose());
    out
}

/// The listing of `vault` at `now`, walked here (recursively, not by
/// larsal-web): `[id, name, parent, icon]` per group in pre-order, and `[id,
/// group, title, username, icon, code, expired]` per live entry. A custom
/// icon is null for a group and 0 for an entry.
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
            match g.icon {
                Icon::Standard(n) => i64::from(n).into(),
                Icon::Custom(_) => Value::Null,
            },
        ]));
        for e in &g.entries {
            // The list row's clock mark, as larsal-ffi's has_totp sets it.
            let code = e.fields().any(|(n, f)| {
                n == "TOTP Settings"
                    || matches!(n, "otp" | "TimeOtp-Secret-Base32") && !f.value.is_empty()
            });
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
/// fields of INT-04.1, one-time password fields, a title or a user name that
/// its own flag or the vault's hides), and every attachment's bytes, in
/// history too; each as stored, hex and base64. Short values (under 8 bytes)
/// are left out: they match by chance.
fn secrets(vault: &Vault) -> Vec<String> {
    let flags = &vault.meta.memory_protection;
    forms(vault, &|name: &str, f: &Field| {
        !matches!(name, "Title" | "UserName") || f.protected || flags.for_field(name)
    })
}

/// What no reply but `entry_value`'s and `otp_code`'s may hold (WEB-01.5,
/// C7), by the rule written out here: every value that its own flag, the
/// vault's flag or F-272 (the Password always) hides, every one-time password
/// field, and every attachment's bytes, in history too; each as stored, hex
/// and base64, as [`secrets`].
fn withheld(vault: &Vault) -> Vec<String> {
    let flags = &vault.meta.memory_protection;
    forms(vault, &|name: &str, f: &Field| {
        f.protected
            || name == "Password"
            || flags.for_field(name)
            || name == "otp"
            || name.starts_with("TOTP ")
            || name.starts_with("TimeOtp-")
    })
}

/// The values of the fields `pick` takes and every attachment's bytes, in
/// history too, of 8 bytes and more, each as stored (`raw:`, searched as
/// bytes), hex and base64 (`hex:`, `b64:`, searched as text).
fn forms(vault: &Vault, pick: &dyn Fn(&str, &Field) -> bool) -> Vec<String> {
    fn entry(e: &Entry, pick: &dyn Fn(&str, &Field) -> bool, out: &mut Vec<Vec<u8>>) {
        for (name, f) in e.fields() {
            if pick(name, f) {
                out.push(f.value.expose().as_bytes().to_vec());
            }
        }
        for a in &e.attachments {
            out.push(a.data.expose().to_vec());
        }
        for h in &e.history {
            entry(h, pick, out);
        }
    }
    let mut raw = Vec::new();
    for e in vault.root.all_entries() {
        entry(e, pick, &mut raw);
    }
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
    m.insert("identity".into(), json_hex(account.identity.expose()));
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
    // draw-update: draw-entry's document as version 2 of draw-none's vault
    // (E20-S10's vault_update reads a file too).
    let part = random::bytes(32).unwrap();
    let mut first: Option<VaultId> = None;
    for (name, _, xml) in draw_docs() {
        let bytes = raw_file(&xml, "demo-web-pass-1", &part);
        let mut u = signed(&account, bytes, &part, "demo-web-pass-1");
        fixture(&dir, name, &u, Value::Null, Vec::new());
        let first = *first.get_or_insert(u.vault_id);
        if name == "draw-entry" {
            u.signature = signature_line(&account.identity, &first, 2, &u.bytes);
            u.etag = "\"2\"".into();
            fixture(&dir, "draw-update", &u, Value::Null, Vec::new());
        }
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

/// The account of `tests/demo`, as the owner of vaults.
fn holder(account: &signin::Demo) -> DemoAccount {
    let keys = &account.keys;
    DemoAccount {
        id: account.id,
        identity: signin::copy(keys.identity_private_key()),
        identity_public: keys.identity_public_key().to_vec(),
        kem_seed: signin::copy(keys.kem_seed()),
        kem_public: keys.kem_public_key().to_vec(),
    }
}

fn drawn(n: usize) -> Vec<u8> {
    random::bytes(n).unwrap().expose().to_vec()
}

/// A demo account whose ML-DSA half has the seed of ACVP's keyGen tc=26: the
/// harness knows its K (CRY-05 T27c).
fn known_account() -> signin::Demo {
    let acvp = include_str!("../../larsal-crypto/tests/data/pq/mldsa65-acvp.txt");
    let line = acvp.lines().find(|l| l.starts_with("keygen tc=26 "));
    let ml_dsa = line.unwrap().split("seed=").nth(1).unwrap();
    let ml_dsa = signin::unhex(ml_dsa.split(' ').next().unwrap());
    signin::Demo::of(
        signin::new_id(),
        &drawn(32),
        &[ml_dsa, drawn(32)].concat(),
        &drawn(32),
    )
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
    let account = known_account();
    let keys = &account.keys;

    let holder = holder(&account);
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
    // E20-S9: this browser's PRF output, and the blob the server has for it.
    let output = drawn(32);
    let (prf_blob, prf_key) = account.prf(&output, &signin::passkey("16.2").2);
    hidden.extend([("PRF output", output.clone()), ("PRF key", prf_key)]);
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

    // SYN-06 T23's account, whose secret is 32 bytes of 0x02.
    let t23 = signin::Demo::of(
        AccountId::from_bytes([3; 16]),
        &[2; 32],
        &drawn(64),
        &drawn(32),
    );
    let t23 = larsal_model::json!({
        "id": t23.id.to_string(),
        "kit": t23.kit().expose(),
        "record": text(t23.record().to_json())
    });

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
        "memory": memory,
        "prf": larsal_model::json!({"output": json_hex(&output), "blob": json_hex(&prf_blob)}),
        "t23": t23
    });
    let file = larsal_model::json::to_string(&file);
    write(&dir, "signin.json", file.as_bytes());
}

/// The native side of mode `signin` (the board's story; WEB-03 T14, CRY-05
/// T33): the recovery signature verifies with larsal-proto's check for a
/// browser, and the device approval with the account's identity key, both
/// made by vault.wasm; its PRF blob (E20-S9) opens to the kit's account
/// secret. `signed.json` is the run's `SIGNED` line.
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

    let output = fixture.get("prf").unwrap();
    let output = SecretBytes::new(signin::unhex(&text(output, "output")));
    let (credential, blob) = (
        signin::passkey("16.2").2,
        signin::unhex(&text(&signed, "blob")),
    );
    let secret = larsal_proto::prf::open(&output, &id("id"), &credential, &blob).unwrap();
    let kit = text(&fixture, "kit");
    let kit = larsal_proto::kit::read(&kit).unwrap();
    assert_eq!(secret.expose(), kit.secret.expose());
    println!("e20_s7 both signatures of vault.wasm verify natively, and its PRF blob opens");
}

/// The queries of card FEA-01's test cases on demo vault `given`.
fn fea01_queries(given: &str) -> Vec<String> {
    let card = include_str!("../../../spec/features/FEA-01-search.md");
    let mut out = Vec::new();
    for row in card.lines().filter(|l| l.starts_with("| T")) {
        // A `|` inside a cell is written `\|`.
        let row = row.replace("\\|", "\u{1}");
        let cells: Vec<&str> = row.split('|').map(str::trim).collect();
        if cells[2] == given {
            let when = cells[3].replace('\u{1}', "|");
            out.extend(when.split('`').skip(1).step_by(2).map(String::from));
        }
    }
    out
}

/// One call of a browse operation on the open vault of `s`, here, with the
/// zone the `jsc` run has (Europe/Berlin).
fn browse_call(s: &mut Session, op: &str, fields: &[&str], now: i64) -> ops::Reply {
    let fields: Vec<&[u8]> = fields.iter().map(|f| f.as_bytes()).collect();
    let (input, zone) = (encode(&fields), &core_tests::Berlin);
    let now = Duration::from_secs(u64::try_from(now).unwrap());
    match op {
        "vault_tree" => ops::vault_tree(s, &input, now),
        "vault_search" => browse::vault_search(s, &input, &|| now, zone),
        "entry_detail" => browse::entry_detail(s, &input, now),
        "entry_value" => browse::entry_value(s, &input, now, zone),
        "otp_code" => browse::otp_code(s, &input, now),
        _ => panic!("{op}"),
    }
}

/// E20-S8b's fixture (mode `browse`), into `LARSAL_WEB_FIXTURES`:
/// browse.json, an account that signs in by its kit, the calls of the browse
/// and entry pages with the status and the reply each operation gives here,
/// what no reply but a value's or a code's may hold in each vault (checked
/// here first), and FEA-05's estimates; browse-<name>, the vaults the calls
/// are made on.
#[test]
#[ignore = "writes the jsc fixtures; run by scripts/web-jsc.sh"]
fn e20_s8b_jsc_fixtures() {
    let dir = PathBuf::from(std::env::var("LARSAL_WEB_FIXTURES").unwrap());
    let account = signin::Demo::new();
    let holder = holder(&account);
    let unix = |t: Time| t.0 - Time::from_unix(0).unwrap().0;
    let listed_at = Time::from_unix((NOW_MS / 1000.0) as i64).unwrap();
    let (password, aes) = ("demo-web-pass-1", Kdf::AesKdf { rounds: 1_000 });

    // FEA-01's S1 and S2 (T12); the vault of T11, T15 and T26; 500 groups,
    // one in the other; and FEA-01.32's worst title, 40 letters and a `!`.
    let mut deep = small_vault();
    deep.root.entries[0].set_field("Title".into(), core_tests::field(&("a".repeat(40) + "!")));
    let mut nested = Group::new(
        larsal_model::Uuid([0xff; 16]),
        "500".into(),
        Time::default(),
    );
    nested
        .entries
        .push(core_tests::entry(0xfe, "At the bottom"));
    for n in (1u16..500).rev() {
        let mut id = [0xfd; 16];
        id[..2].copy_from_slice(&n.to_be_bytes());
        let mut g = Group::new(larsal_model::Uuid(id), n.to_string(), Time::default());
        g.groups.push(nested);
        nested = g;
    }
    deep.root.groups.push(nested);

    // C1-F1, C1-F7: a file another app wrote (flags_doc), as the reader gives
    // it: no title, user name or password has its own flag. On wasm the titles
    // and user names are hidden by the vault's flags, and the passwords by
    // F-272 and, once vault_open reads the file, by their own flags (MOD-12.17).
    let key: Vec<u8> = (0u8..64).collect();
    let xml = flags_doc(&key);
    let flags = write_common::read_with(&xml, &key, &[]);
    let p = &flags.meta.memory_protection;
    assert!(p.title && p.user_name && !p.password);
    for e in &flags.root.entries {
        for n in ["Title", "UserName", "Password"] {
            assert!(!e.field(n).unwrap().protected, "{n}");
        }
    }
    let part = random::bytes(32).unwrap();
    let flagged = signed(&holder, raw_file(&xml, password, &part), &part, password);

    // FEA-05's slowest passwords known (LD-137): 100 characters of l33t text.
    let mut slow = small_vault();
    for n in 0..6 {
        let l33t = "4@8([{<369!|170$5+7%2"
            .chars()
            .cycle()
            .skip(usize::from(n))
            .take(100);
        let mut e = core_tests::entry(0x10 + n, "Slow");
        e.set_field(
            "Password".into(),
            core_tests::field(&l33t.collect::<String>()),
        );
        slow.root.entries.push(e);
    }

    let mut vaults = [
        (
            "s1",
            core_tests::search::s1(),
            core_tests::search::now(),
            None,
        ),
        (
            "s2",
            core_tests::search::s2(),
            core_tests::search::now(),
            None,
        ),
        (
            "kept",
            browse_demo::vault(),
            Time::from_unix(browse_demo::NOW).unwrap(),
            None,
        ),
        ("deep", deep, listed_at, None),
        ("flags", flags, listed_at, Some(flagged)),
        ("slow", slow, listed_at, None),
    ];
    let (mut cases, mut held_back) = (Vec::new(), Map::new());
    for (name, vault, now, made) in &mut vaults {
        let u = made
            .take()
            .unwrap_or_else(|| upload(&holder, vault, password, aes));
        let listing = native_listing(vault, listed_at);
        fixture(&dir, &format!("browse-{name}"), &u, listing, secrets(vault));
        let hidden = withheld(vault);
        held_back.insert(
            (*name).into(),
            Value::Array(hidden.iter().cloned().map(Value::from).collect()),
        );
        let mut s = holder.session();
        ops::vault_open(&mut s, &u.input()).unwrap();

        let mut queries: Vec<String> = match *name {
            "s1" => fea01_queries("S1"),
            "s2" => fea01_queries("S2"),
            "kept" => [
                "*",
                "t:code",
                "tag:favorite",
                "pw:demo",
                "attr:key",
                "is:expired-2",
                "is:weak",
            ]
            .map(String::from)
            .to_vec(),
            "flags" => [
                "*",
                "t:flagged",
                "u:flagged",
                "pw:demo-plain",
                "n:plain",
                "is:weak",
            ]
            .map(String::from)
            .to_vec(),
            // C2-F6: the rating of the slowest passwords is a T25 case too.
            "slow" => ["is:weak", "*pw:^4@8"].map(String::from).to_vec(),
            _ => {
                // FEA-01.32's 100 levels of nesting, in every form
                // that nests, on both sides of the limit. Building them
                // recurses the deepest (T25).
                let forms = [
                    ("(", ")"),
                    ("(?:", ")+"),
                    ("(a|", ")"),
                    ("(a", "b)"),
                    ("[a[", "]]"),
                ];
                let nested = forms.iter().flat_map(|(open, close)| {
                    [47, 48, 49, 50, 97, 98, 99, 100, 101]
                        .map(|n| format!("*t:{}a{}", open.repeat(n), close.repeat(n)))
                });
                ["*", "g:500", "*t:(a+)+$"]
                    .map(String::from)
                    .into_iter()
                    .chain(nested)
                    .collect()
            }
        };
        if *name == "kept" {
            // E20-S8b's C1R2-F8, INT-04.55: no search reads a passkey field,
            // by its name neither: a field of the prefix and the foreign user
            // name ("carol-elsewhere"), here and on wasm.
            let foreign = std::str::from_utf8(&browse_demo::FOREIGN_USER).unwrap();
            let named = [
                "_KPEX_PASSKEY_RELYING_PARTY:example".to_owned(),
                format!("_{foreign}:elsewhere"),
            ];
            for q in &named {
                let got = browse_call(&mut s, "vault_search", &[q], unix(*now));
                let got = got.unwrap().unwrap();
                let none = r#"{"ids":[],"invalid":false,"more":false}"#;
                assert_eq!(std::str::from_utf8(got.expose()).unwrap(), none, "{q}");
            }
            queries.extend(named);
        }
        if matches!(*name, "s1" | "s2") {
            // The same ids as the core gives the Mac, with the web's settings
            // (WEB-01.12: from the root, case ignored).
            assert!(
                queries.len() > if *name == "s1" { 100 } else { 25 },
                "{}",
                queries.len()
            );
            let ratings = Ratings::new(&zxcvbn_bits);
            ratings.fill(vault);
            for q in &queries {
                let options = Options {
                    zone: &core_tests::Berlin,
                    ratings: Some(&ratings),
                    ..Options::new(*now)
                };
                let found = search::search(vault, q, &options).unwrap();
                let ids: Vec<String> = found
                    .ids
                    .iter()
                    .map(|id| format!("{:?}", ops::hex(*id)))
                    .collect();
                let want = format!(
                    r#"{{"ids":[{}],"invalid":{},"more":false}}"#,
                    ids.join(","),
                    found.invalid
                );
                let got = browse_call(&mut s, "vault_search", &[q], unix(*now))
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    std::str::from_utf8(got.expose()).unwrap(),
                    want,
                    "{name}: {q}"
                );
            }
        }
        // No query; and FEA-01.32: 1,024 characters run, 1,025 do not; nor
        // 17 patterns.
        queries.extend([
            String::new(),
            "x".repeat(1_024),
            "x".repeat(1_025),
            "*a ".repeat(17),
        ]);

        let mut calls: Vec<(&str, Vec<String>, i64)> = vec![("vault_tree", vec![], unix(*now))];
        calls.extend(
            queries
                .into_iter()
                .map(|q| ("vault_search", vec![q], unix(*now))),
        );
        if *name == "kept" {
            // The clocks go back in these two days, so they are 49 hours: the
            // entry that ends 48.5 hours from here is inside them only by the
            // local clock of their end.
            let at = browse_demo::NOW - 60 - (2 * 86_400 + 1_800);
            calls.push(("vault_search", vec!["is:expired-2".into()], at));
        }
        for e in vault.root.all_entries() {
            let id = ops::hex(e.uuid);
            calls.push(("entry_detail", vec![id.clone()], unix(*now)));
            calls.extend(
                [59, 1_111_111_109, unix(*now)].map(|at| ("otp_code", vec![id.clone()], at)),
            );
            let files = e.attachments.iter().map(|a| a.name.clone());
            let names = e.fields().map(|(n, _)| n.to_owned()).chain(files);
            for n in names.chain(["password".into(), String::new()]) {
                calls.push(("entry_value", vec![id.clone(), n], 59));
            }
        }
        for op in ["entry_detail", "otp_code"] {
            let root = ops::hex(vault.root.uuid);
            calls.extend([root, "3A".repeat(16), "3a".into()].map(|id| (op, vec![id], 59)));
            calls.push((op, vec![], 59));
        }
        for (op, fields, at) in calls {
            let refs: Vec<&str> = fields.iter().map(String::as_str).collect();
            let (status, reply) = match browse_call(&mut s, op, &refs, at) {
                Ok(reply) => {
                    let reply = reply.unwrap();
                    if !matches!(op, "entry_value" | "otp_code") {
                        let found = found_in(reply.expose(), &hidden);
                        assert!(found.is_empty(), "{name}: {op} {refs:?} gives {found:?}");
                    }
                    (0, json_hex(reply.expose()))
                }
                Err(status) => (status as i32, Value::Null),
            };
            let case = [
                (*name).into(),
                op.into(),
                fields.into(),
                at.into(),
                status.into(),
                reply,
            ];
            cases.push(Value::from(case));
        }
    }

    // FEA-05's estimates (T12's second half): the Mac's in this UTC year, and
    // in 2026 and 2076, the pair of the native test of the year (LD-136
    // change 11): a year and a date in a password count by their distance to
    // the clock's year, so a build that reads no year from the clock fails a
    // row (C1-F2). 1992045 is that test's date, 19-9-2045 or 1992-04-5: the
    // matcher takes the one nearer to the clock's year, so a matcher that
    // reads another year fails a row too.
    let today = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let today = today.unwrap().as_secs() as i64;
    let mid = |year: i64| unix(core_tests::at(year, 6, 1, 0, 0, 0));
    let mut bits = Vec::new();
    for p in ["summer2019", "1991-04-13", "1992045", "4111-1111"] {
        let (near, far) = (zxcvbn_bits_in(p, &[], 2026), zxcvbn_bits_in(p, &[], 2076));
        assert!(p == "4111-1111" || near != far, "{p}: {near} {far}");
        for (at, b) in [
            (today, zxcvbn_bits(p, &[])),
            (mid(2026), near),
            (mid(2076), far),
        ] {
            bits.push(Value::from([
                Value::from(p),
                at.into(),
                hexs(&b.to_le_bytes()).into(),
            ]));
        }
    }

    let mut big = demo("big-10000.larsalvault", "demo-pass-6");
    let u = upload(&holder, &mut big, password, aes);
    let listing = native_listing(&big, listed_at);
    fixture(&dir, "browse-big", &u, listing, Vec::new());

    // What a save needs the most memory for (WEB-04.9's status 10): texts that
    // are five times as long in the document, and an attachment that gzip does
    // not make smaller.
    let mut heavy = small_vault();
    for n in 0..2 {
        let mut e = core_tests::entry(0x10 + n, "Heavy");
        e.set_field("Notes".into(), core_tests::field(&"&".repeat(1 << 20)));
        heavy.root.entries.push(e);
    }
    let noise = (0..3_u32 << 15).flat_map(|n| hash::sha256(&[&n.to_le_bytes()]).expose().to_vec());
    heavy.root.entries[0]
        .attachments
        .push(larsal_model::Attachment {
            name: "noise.bin".into(),
            data: SecretBytes::new(noise.collect()).into(),
        });
    let u = upload(&holder, &mut heavy, password, aes);
    let listing = native_listing(&heavy, listed_at);
    fixture(&dir, "browse-heavy", &u, listing, Vec::new());

    let record = String::from_utf8(account.record().to_json()).unwrap();
    let file = larsal_model::json!({
        "kit": account.kit().expose(),
        "password": signin::PASSWORD,
        "records": [["the account's".to_owned(), record]],
        "cases": cases,
        "withheld": held_back,
        "bits": bits
    });
    write(
        &dir,
        "browse.json",
        larsal_model::json::to_string(&file).as_bytes(),
    );
}

/// A field of an `edit` step: text, a file of the fixtures, that many times
/// one letter, or a field of the last sealed file's reply.
#[derive(Clone)]
enum Part {
    Text(String),
    File(&'static str),
    Fill(usize),
    Sealed(usize),
}

impl From<&str> for Part {
    fn from(text: &str) -> Self {
        Self::Text(text.to_owned())
    }
}

impl Part {
    fn json(&self) -> Value {
        match self {
            Self::Text(text) => text.clone().into(),
            Self::File(name) => larsal_model::json!({ "file": *name }),
            Self::Fill(n) => larsal_model::json!({ "fill": i64::try_from(*n).unwrap() }),
            Self::Sealed(n) => larsal_model::json!({ "sealed": i64::try_from(*n).unwrap() }),
        }
    }

    fn bytes(&self, dir: &Path, sealed: &[Vec<u8>]) -> Vec<u8> {
        match self {
            Self::Text(text) => text.clone().into_bytes(),
            Self::File(name) => std::fs::read(dir.join(name)).unwrap(),
            Self::Fill(n) => vec![b'x'; *n],
            Self::Sealed(n) => sealed[*n].clone(),
        }
    }
}

/// One call of an operation of the `edit` run, here.
fn edit_call(s: &mut Session, op: &str, input: &[u8], now: Duration) -> ops::Reply {
    match op {
        "vault_tree" => ops::vault_tree(s, input, now),
        "lock" => ops::lock(s, input),
        "entry_draft" => change::entry_draft(s, input),
        "new_draft" => change::new_draft(s, input),
        "delete_ask" => change::delete_ask(s, input),
        "change_make" => change::change_make(s, input, now),
        "change_seal" => change::change_seal(s, input),
        "vault_update" => change::vault_update(s, input, now),
        "change_done" => change::change_done(s, input),
        "change_drop" => change::change_drop(s, input),
        _ => panic!("{op}"),
    }
}

/// The fields of one reply (WEB-01.4).
fn parts(mut reply: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some((len, rest)) = reply.split_first_chunk::<4>() {
        let (field, rest) = rest.split_at(u32::from_be_bytes(*len) as usize);
        out.push(field.to_vec());
        reply = rest;
    }
    out
}

const WEB_PASSWORD: &str = "demo-web-pass-1";
/// What the `edit` run types into a password field.
const TYPED: &str = "demo-web-typed-pass";
/// What it types into the user name, which its vault protects: a CR LF and a
/// LF, each one space as it is stored (MOD-01.5).
const TYPED_USER: &str = "demo-web-typed-user-name-one\r\ntwo\nthree-of-the-typed-user";
/// A part of the text that only a screening in two steps leaves in memory: the
/// CR LF made one space, the LF not yet. Away from both ends of that text,
/// where the allocator writes its own words into a block it frees.
const TYPED_USER_HALF: &str = "-one two\nthree-";

/// What the vault file `bytes` holds, entry by entry, without ids: its group,
/// the six fields of WEB-04.1 and the number of its earlier versions.
fn held_in(bytes: &[u8], part: &SecretBytes) -> Value {
    let key_file = read_key_file(Cursor::new(part.expose()), &Limits::DEFAULT).unwrap();
    let pw = SecretString::from(WEB_PASSWORD);
    let credentials = Credentials {
        password: Some(&pw),
        key_file: Some(&key_file),
        hardware_key: None,
    };
    let (mut host, limits) = (native_host(), Limits::DEFAULT);
    let opened = larsal_format::open(bytes, &credentials, &mut host, &limits, None, clock);
    let Ok(Opened::Vault(opened)) = opened else {
        panic!("a sealed file opens")
    };
    let mut rows = Vec::new();
    for g in opened.vault.root.subtree() {
        for e in &g.entries {
            let fields = ["Title", "UserName", "Password", "URL", "Notes"].map(|n| e.value(n));
            let history = e.history.len().to_string();
            let mut row = vec![g.name.clone(), e.tags().join(";"), history];
            row.extend(fields.map(String::from));
            rows.push(row);
        }
    }
    rows.sort();
    let gone = opened.vault.deleted_objects.len().to_string();
    rows.push(vec!["deleted".into(), gone]);
    Value::Array(rows.into_iter().map(Value::from).collect())
}

/// E20-S10's fixture (mode `edit`), into `LARSAL_WEB_FIXTURES`: visit.json, an
/// account that signs in by its kit and one visit's calls on the demo vault of
/// the browse pages, each with the status and the reply the operation gives
/// here (WEB-04 T12), and what each file it sealed holds; `edit`, that vault;
/// the server's newer copies, good and bad; and `edit-other`, another vault.
#[test]
#[ignore = "writes the jsc fixtures; run by scripts/web-jsc.sh"]
fn e20_s10_jsc_fixtures() {
    let dir = PathBuf::from(std::env::var("LARSAL_WEB_FIXTURES").unwrap());
    let account = known_account();
    let holder = holder(&account);
    let listed_at = Time::from_unix((NOW_MS / 1000.0) as i64).unwrap();
    let aes = Kdf::AesKdf { rounds: 1_000 };
    let start = u64::try_from(browse_demo::NOW).unwrap();
    let id = |n: u8| ops::hex(browse_demo::uuid(n));

    let part = random::bytes(32).unwrap();
    let file = |v: &Vault, password: &str| {
        let key_file = read_key_file(Cursor::new(part.expose()), &Limits::DEFAULT).unwrap();
        let pw = SecretString::from(password);
        let credentials = Credentials {
            password: Some(&pw),
            key_file: Some(&key_file),
            hardware_key: None,
        };
        let (mut host, limits) = (native_host(), larsal_web::host::limits());
        let limits = Limits {
            kdf: limits.kdf,
            ..Limits::DEFAULT
        };
        let saved = larsal_format::save(v, &credentials, None, &mut host, &limits, None, clock);
        match saved {
            Ok(Saved::File(saved)) => saved.bytes,
            _ => panic!("demo save failed"),
        }
    };
    let mut vault = browse_demo::vault();
    vault.encryption.kdf = aes;
    vault.meta.default_user_name = "demo-default".into();
    vault.meta.memory_protection.user_name = true;
    let mine = signed(&holder, file(&vault, WEB_PASSWORD), &part, WEB_PASSWORD);
    let listing = native_listing(&vault, listed_at);
    fixture(&dir, "edit", &mine, listing, Vec::new());
    let mut other = small_vault();
    let u = upload(&holder, &mut other, "demo-web-pass-2", aes);
    fixture(
        &dir,
        "edit-other",
        &u,
        native_listing(&other, listed_at),
        Vec::new(),
    );

    // The server's copies: the Mac's, with a later change of another entry and
    // a move, and one that each check refuses.
    let mut mac = vault.duplicate();
    let at = |n: u64| Time::from_unix(i64::try_from(start + n).unwrap()).unwrap();
    larsal_core::edit::edit_entry(
        &mut mac,
        browse_demo::uuid(browse_demo::OTP),
        at(500),
        |e| {
            e.set_field("Notes".into(), core_tests::field("from the Mac"));
        },
    )
    .unwrap();
    let mut costly = vault.duplicate();
    costly.encryption.kdf = argon2(524_288, 1, 1);
    let mut newer = file(&vault, WEB_PASSWORD);
    newer[10] = 5;
    let mut elsewhere = vault.duplicate();
    elsewhere.root.uuid = larsal_model::Uuid([0x77; 16]);
    let signer = holder.id.to_string();
    let copies = [
        ("edit-mac", file(&mac, WEB_PASSWORD), 3),
        ("edit-again", file(&vault, WEB_PASSWORD), 2),
        ("edit-key", file(&vault, "demo-web-pass-3"), 2),
        ("edit-costly", file(&costly, WEB_PASSWORD), 2),
        ("edit-newer", newer, 2),
        ("edit-elsewhere", file(&elsewhere, WEB_PASSWORD), 2),
    ];
    let copies = copies.map(|(name, bytes, version)| {
        let line = signature_line(&holder.identity, &mine.vault_id, version, &bytes);
        write(&dir, &format!("{name}.vault"), &bytes);
        (name, format!("\"{version}\""), line)
    });
    let copy = |of: &str| -> Vec<Part> {
        let (name, etag, line) = copies.iter().find(|(name, ..)| *name == of).unwrap();
        let file = match *name {
            "edit-mac" => "edit-mac.vault",
            "edit-again" => "edit-again.vault",
            "edit-key" => "edit-key.vault",
            "edit-costly" => "edit-costly.vault",
            "edit-newer" => "edit-newer.vault",
            _ => "edit-elsewhere.vault",
        };
        vec![
            Part::File(file),
            (&etag[..]).into(),
            (&line[..]).into(),
            (&signer[..]).into(),
        ]
    };

    use browse_demo::{BINNED, NAMES, OTP, P1, SSH};
    let text = |list: &[&str]| -> Vec<Part> { list.iter().map(|t| (*t).into()).collect() };
    let (ssh, names, binned, p1) = (id(SSH), id(NAMES), id(BINNED), id(P1));
    let (work, otp) = (id(2), id(OTP));
    let hidden = id(browse_demo::HIDDEN);
    let typed = [
        "edit", &ssh, "Title", "Typed", "UserName", TYPED_USER, "Password", TYPED, "Tags", "b; a",
    ];
    let mut first = copy("edit-again");
    first[0] = Part::File("edit.vault");
    first[1] = "\"1\"".into();
    first[2] = (&mine.signature[..]).into();
    let mut forged = copy("edit-mac");
    forged[2] = (&mine.signature[..]).into();
    let passkey = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
    let over = vec![
        "edit".into(),
        (&ssh[..]).into(),
        "Notes".into(),
        Part::Fill((48 << 20) + 1),
    ];
    let own = |tag: &str| -> Vec<Part> {
        let signer = (&signer[..]).into();
        vec![Part::Sealed(0), tag.into(), Part::Sealed(1), signer]
    };
    let steps: Vec<(&str, Vec<Part>)> = vec![
        ("vault_tree", vec![]),
        ("change_make", text(&["edit", &ssh, "Title", "x"])),
        ("change_make", text(&["delete", &ssh])),
        ("change_seal", vec![]),
        ("change_done", text(&["\"2\""])),
        ("entry_draft", vec![]),
        ("entry_draft", text(&["11"])),
        ("entry_draft", text(&[&binned])),
        ("delete_ask", vec![]),
        ("new_draft", text(&["x"])),
        ("change_drop", text(&["x"])),
        ("entry_draft", text(&[&hidden])),
        ("entry_draft", text(&[&ssh])),
        ("change_make", vec![]),
        ("change_make", text(&["edit", &ssh, "Host", "x"])),
        // A typed user name, and then a name that no change takes (T13).
        (
            "change_make",
            text(&["edit", &ssh, "UserName", TYPED_USER, "Host", "x"]),
        ),
        ("change_make", text(&["edit", &ssh, passkey, "x"])),
        ("change_make", text(&["edit", &ssh, "otp", "x"])),
        ("change_make", text(&["edit", &otp, "Title", "x"])),
        ("change_make", text(&["delete", &ssh])),
        ("change_make", text(&["new", &work, "Title", "x"])),
        ("change_make", over),
        ("change_make", text(&["edit", &ssh])),
        // The edit; every copy that is refused; its own file comes back.
        ("entry_draft", text(&[&ssh])),
        ("change_make", text(&typed)),
        ("change_done", text(&["\"2\""])),
        ("change_seal", text(&["x"])),
        ("change_seal", vec![]),
        ("change_seal", vec![]),
        ("change_done", vec![]),
        ("change_done", text(&["\"3\""])),
        ("vault_update", vec![]),
        ("vault_update", forged),
        ("vault_update", first.clone()),
        ("vault_update", copy("edit-key")),
        ("vault_update", copy("edit-costly")),
        ("vault_update", copy("edit-newer")),
        ("vault_update", copy("edit-elsewhere")),
        ("vault_tree", vec![]),
        ("vault_update", own("\"2\"")),
        ("vault_update", first),
        ("vault_update", copy("edit-again")),
        ("vault_update", own("\"2\"")),
        ("vault_tree", vec![]),
        ("change_make", text(&typed)),
        // The Mac's copy, and the same entry once more on top of it.
        ("entry_draft", text(&[&ssh])),
        ("vault_update", copy("edit-mac")),
        ("change_make", text(&["edit", &ssh, "Notes", "again"])),
        ("change_seal", vec![]),
        ("change_done", text(&["\"4\""])),
        ("vault_tree", vec![]),
        // Into the bin and out of it, and a new entry.
        ("delete_ask", text(&[&names])),
        ("change_make", text(&["delete", &names, "Title", "x"])),
        ("change_make", text(&["delete", &names])),
        ("change_drop", vec![]),
        ("change_make", text(&["delete", &names])),
        ("delete_ask", text(&[&names])),
        ("change_make", text(&["delete", &names])),
        ("change_seal", vec![]),
        ("change_done", text(&["\"5\""])),
        ("delete_ask", text(&[&binned])),
        ("change_make", text(&["delete", &binned])),
        ("change_seal", vec![]),
        ("change_done", text(&["\"6\""])),
        ("delete_ask", text(&[&ssh])),
        ("new_draft", vec![]),
        (
            "change_make",
            text(&["new", &work, "Title", "New", "Password", TYPED]),
        ),
        ("change_seal", vec![]),
        ("change_done", text(&["\"7\""])),
        // After a lock nothing of them runs.
        ("entry_draft", text(&[&p1])),
        ("change_make", text(&["edit", &p1, "Title", "x"])),
        ("lock", vec![]),
        ("entry_draft", text(&[&p1])),
        ("new_draft", vec![]),
        ("delete_ask", text(&[&p1])),
        ("change_make", text(&["edit", &p1, "Title", "x"])),
        ("change_seal", vec![]),
        ("vault_update", copy("edit-mac")),
        ("change_done", text(&["\"8\""])),
        ("change_drop", vec![]),
    ];

    let mut s = holder.session();
    s.ceiling = ops::WEB_ARGON2_MAX_MEMORY;
    ops::vault_open(&mut s, &mine.input()).unwrap();
    // C1-R3-8 (WEB-01.5, C7): no reply of the four operations that give the
    // vault's texts holds a value it hides, by withheld()'s rule, as the browse
    // fixtures check theirs. Mode `edit` checks that vault.wasm gives these
    // replies byte for byte, but a hash and a new entry's id.
    let hidden = withheld(&vault);
    let scan = ["entry_draft", "new_draft", "change_make", "vault_update"];
    let mut scanned = std::collections::BTreeMap::new();
    let (mut cases, mut files, mut sealed) = (Vec::new(), Vec::new(), Vec::new());
    for (n, (op, fields)) in steps.iter().enumerate() {
        let at = start + 60 * u64::try_from(n).unwrap();
        let bytes: Vec<Vec<u8>> = fields.iter().map(|f| f.bytes(&dir, &sealed)).collect();
        let refs: Vec<&[u8]> = bytes.iter().map(|b| &b[..]).collect();
        let done = edit_call(&mut s, op, &encode(&refs), Duration::from_secs(at));
        if let (Ok(Some(reply)), true) = (&done, scan.contains(op)) {
            let found = found_in(reply.expose(), &hidden);
            assert!(found.is_empty(), "step {n}: {op} gives {found:?}");
            *scanned.entry(*op).or_insert(0) += 1;
        }
        let mib = s.refused_mib.take().map(|mib| mib.to_string());
        let (status, reply) = match done {
            Ok(None) => (0, Value::Null),
            Ok(Some(reply)) if *op == "change_seal" => {
                sealed = parts(reply.expose());
                files.push(held_in(&sealed[0], &part));
                (0, String::from_utf8(sealed[2].clone()).unwrap().into())
            }
            Ok(Some(reply)) => {
                let reply = String::from_utf8(reply.expose().to_vec()).unwrap();
                (0, reply.into())
            }
            Err(status) => (status as i32, mib.map_or(Value::Null, Value::from)),
        };
        let fields: Vec<Value> = fields.iter().map(Part::json).collect();
        let at = i64::try_from(at).unwrap();
        let step: [Value; 5] = [(*op).into(), fields.into(), at.into(), status.into(), reply];
        cases.push(Value::from(step));
    }
    let statuses: Vec<i64> = cases
        .iter()
        .map(|c| c.as_array().unwrap()[3].as_i64().unwrap())
        .collect();
    for status in [0, 1, 2, 3, 4, 5, 7, 8, 9] {
        assert!(statuses.contains(&status), "a step with status {status}");
    }
    assert_eq!(files.len(), 5);
    assert!(
        !hidden.is_empty() && scanned.len() == scan.len(),
        "{scanned:?}"
    );
    println!(
        "e20_s10 C1-R3-8: none of {} hidden values (raw, hex, base64) in the replies {scanned:?}",
        hidden.len()
    );

    // WEB-04 T13: where the memory and the replies may hold what.
    let identity = holder.identity.expose();
    let stored = larsal_core::edit::screen_line(TYPED_USER);
    assert!(TYPED_USER.replace("\r\n", " ").contains(TYPED_USER_HALF));
    assert!(!stored.contains(TYPED_USER_HALF) && !TYPED_USER.contains(TYPED_USER_HALF));
    let needles: [(&str, &[u8]); 8] = [
        ("identity key, ML-DSA seed", &identity[..32]),
        ("identity key, Ed25519 seed", &identity[32..]),
        ("the vault's master password", WEB_PASSWORD.as_bytes()),
        ("the other vault's master password", b"demo-web-pass-2"),
        ("the vault's key-file part", part.expose()),
        ("the typed password", TYPED.as_bytes()),
        ("the typed user name", stored.as_bytes()),
        (
            "the typed user name, screened in two steps",
            TYPED_USER_HALF.as_bytes(),
        ),
    ];
    let memory: Vec<Value> = needles
        .iter()
        .map(|(name, value)| {
            let forms = signin::forms(value).into_iter();
            let forms = forms.map(|(form, text)| Value::from([Value::from(form), json_hex(&text)]));
            Value::from([Value::from(*name), Value::Array(forms.collect())])
        })
        .collect();
    let record = String::from_utf8(account.record().to_json()).unwrap();
    let file = larsal_model::json!({
        "kit": account.kit().expose(),
        "password": signin::PASSWORD,
        "records": [["the account's".to_owned(), record]],
        "id": holder.id.to_string(),
        "registration": signin::new_id().to_string(),
        "identity_public": json_hex(&holder.identity_public),
        "vault_id": mine.vault_id.to_string(),
        "name": vault.meta.name.as_str(),
        "part": json_hex(part.expose()),
        "steps": cases,
        "files": files,
        "memory": memory
    });
    let file = larsal_model::json::to_string(&file);
    write(&dir, "visit.json", file.as_bytes());
}

/// The native side of mode `edit` (WEB-04 C6, T13): each file vault.wasm sealed
/// opens here and holds what the same calls gave natively, its signature is the
/// account's over SYN-01.7's message of the version after the one it replaces,
/// and no two files share a random value; each hash a reply gave is the
/// SHA-256 of the file it names (E19-S2's `Version-Hash`).
#[test]
#[ignore = "checks the jsc run's files; run by scripts/web-jsc.sh"]
fn e20_s10_jsc_files() {
    let dir = PathBuf::from(std::env::var("LARSAL_WEB_FIXTURES").unwrap());
    let read = |name: &str| {
        let bytes = std::fs::read(dir.join(name)).unwrap();
        larsal_model::json::from_slice(&bytes).unwrap()
    };
    let (fixture, run) = (read("visit.json"), read("sealed.json"));
    let text = |name: &str| fixture[name].as_str().unwrap();
    let part = SecretBytes::new(signin::unhex(text("part")));
    let vault = VaultId::parse(text("vault_id")).unwrap();
    let public = signin::unhex(text("identity_public"));
    let (sealed, files) = (
        run["files"].as_array().unwrap(),
        fixture["files"].as_array().unwrap(),
    );
    assert_eq!(sealed.len(), files.len());
    let first = std::fs::read(dir.join("edit.vault")).unwrap();
    // Not the minor version: a save picks it from what the vault holds (FMT-16.19).
    let settings = |bytes: &[u8]| {
        let mut h = larsal_format::header::read_header(bytes, &Limits::DEFAULT).unwrap();
        let random = [h.master_seed.to_vec(), h.iv.to_vec(), salt(&mut h.kdf)];
        (
            format!("{:?}", (h.major, h.cipher, h.compression, h.kdf)),
            random,
        )
    };
    let (own, random) = settings(&first);
    let mut seen = random.to_vec();
    for (sealed, held) in sealed.iter().zip(files) {
        let sealed = sealed.as_array().unwrap();
        let [file, line, tag] = [0, 1, 2].map(|n| sealed[n].as_str().unwrap());
        assert_eq!(sealed.len(), 4, "{tag}");
        let file = signin::unhex(file);
        assert!(held_in(&file, &part) == *held, "{tag}");
        let replaces = larsal_proto::routes::etag_version(tag).unwrap();
        let sha: [u8; 32] = hash::sha256(&[&file]).expose().try_into().unwrap();
        let message = upload_message(&vault, replaces + 1, &sha).unwrap();
        let signature = base64::decode(Form::Url, line).unwrap();
        pq::composite_verify(&public, &message, &signature).unwrap();
        let (settings, random) = settings(&file);
        assert_eq!(settings, own);
        for value in random {
            assert!(
                value.iter().any(|b| *b != 0) && !seen.contains(&value),
                "{tag}"
            );
            seen.push(value);
        }
    }

    // vault_open's reply, and each of vault_update and change_seal that ended
    // well: a hash, and the file of the fixtures or the sealed file it names.
    let replied = fixture["steps"].as_array().unwrap().iter().filter(|step| {
        let step = step.as_array().unwrap();
        let op = step[0].as_str().unwrap();
        matches!(op, "vault_update" | "change_seal") && step[3].as_i64() == Some(0)
    });
    let hashes = run["hashes"].as_array().unwrap();
    assert_eq!(hashes.len(), 1 + replied.count());
    for pair in hashes {
        let [hash, of] = [0, 1].map(|n| &pair.as_array().unwrap()[n]);
        let bytes = match of.as_str() {
            Some(name) => std::fs::read(dir.join(name)).unwrap(),
            None => {
                let n = usize::try_from(of.as_i64().unwrap()).unwrap();
                signin::unhex(sealed[n].as_array().unwrap()[0].as_str().unwrap())
            }
        };
        let sha = hexs(hash::sha256(&[&bytes]).expose());
        assert_eq!(hash.as_str(), Some(&sha[..]), "the hash of {of:?}");
    }
    println!(
        "e20_s10 {} files of vault.wasm open and verify natively; {} hashes name their files",
        files.len(),
        hashes.len()
    );
}

/// Takes the salt out of `kdf`; what is left is its cost.
fn salt(kdf: &mut KdfParams) -> Vec<u8> {
    match kdf {
        KdfParams::AesKdf { seed: salt, .. } | KdfParams::Argon2 { salt, .. } => {
            std::mem::take(salt)
        }
    }
}

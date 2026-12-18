//! E20-S7, E20-S9: one demo account with all the sign-in operations read, for
//! their unit tests (src/ops/signin/tests.rs) and the `jsc` fixtures
//! (tests/web_open.rs): its kit and its keys record, its Mac's side of a
//! compare, the passkeys of WebAuthn Level 3's published vectors, a browser's
//! PRF blob, and the records and seals an operation must refuse, each with its
//! status. Demo data only.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use larsal_crypto::account::AccountKeys;
use larsal_crypto::base64::{self, Form};
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_crypto::{pq, random, sign, wrap_record};
use larsal_proto::account::AccountKeys as KeysRecord;
use larsal_proto::approval::{self as wire, CompareKeys, DEVICE_KEY};
use larsal_proto::compare::Responder;
use larsal_proto::messages::{AccountId, Id};
use larsal_proto::{base32, kit, prf, unlock, wrap};

/// The page's origin, and the kit's line that names the same server.
pub const ORIGIN: &str = "https://vault.example.org";
pub const SERVER: &str = "https://Vault.Example.org:443/";
/// The account password.
pub const PASSWORD: &str = "demo-account-pass-7";
/// The Mac's device key: 65 bytes, no more is asked of it here.
pub const MAC_DEVICE: [u8; DEVICE_KEY] = [4; DEVICE_KEY];

pub fn copy(secret: &SecretBytes) -> SecretBytes {
    SecretBytes::new(secret.expose().to_vec())
}

pub fn hexs(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

pub fn new_id() -> Id {
    Id::from_bytes(random::bytes(16).unwrap().expose().try_into().unwrap())
}

/// WEB-01.4's fields: CRY-04.2's encoding without a label.
pub fn input(fields: &[&[u8]]) -> Vec<u8> {
    sign::field_list(fields).unwrap()
}

/// `bytes` with one bit of the byte at `at` changed.
pub fn changed(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[at] ^= 1;
    out
}

/// A demo account: its id and all its keys.
pub struct Demo {
    pub id: AccountId,
    pub keys: AccountKeys,
}

impl Demo {
    pub fn new() -> Self {
        Self {
            id: new_id(),
            keys: AccountKeys::new().unwrap(),
        }
    }

    /// The account of these secrets, for a run whose seeds are known.
    pub fn of(id: AccountId, secret: &[u8], identity: &[u8], kem_seed: &[u8]) -> Self {
        let plaintext = SecretBytes::new([identity, kem_seed].concat());
        Self {
            id,
            keys: AccountKeys::from_blob(SecretBytes::new(secret.to_vec()), &plaintext).unwrap(),
        }
    }

    /// The kit's text.
    pub fn kit(&self) -> SecretString {
        kit::text(SERVER, &[7; 32], &self.id, self.keys.account_secret())
    }

    /// This account's secret with other keys.
    fn with(&self, identity: &SecretBytes, kem_seed: &SecretBytes) -> Self {
        let secret = self.keys.account_secret().expose();
        Self::of(self.id, secret, identity.expose(), kem_seed.expose())
    }

    /// The account keys record of these keys: its blob costs one Argon2id
    /// run.
    pub fn record(&self) -> KeysRecord {
        let password = SecretString::from(PASSWORD);
        let secret = self.keys.account_secret();
        let recovery = unlock::recovery_seed(&self.id, secret).unwrap();
        KeysRecord {
            identity_public_key: self.keys.identity_public_key().to_vec(),
            kem_public_key: self.keys.kem_public_key().to_vec(),
            kem_signature: self.keys.kem_signature(self.id.as_bytes()).unwrap(),
            recovery_public_key: sign::ed25519_public(&recovery).unwrap(),
            blob: unlock::make_blob(&self.keys, &self.id, &password).unwrap(),
        }
    }

    /// The Mac's side of a compare (SYN-05's role R), from N's commitment.
    pub fn answer(&self, approval: &Id, commit: &[u8]) -> (Responder, CompareKeys) {
        let ctx = wire::ctx(&self.id, approval).unwrap();
        let keys = wire::keys_r(self.keys.identity_public_key(), &MAC_DEVICE).unwrap();
        Responder::answer(ctx, keys, commit.try_into().unwrap()).unwrap()
    }

    /// This account's blob for the browser whose passkey has the id
    /// `credential` and the PRF output `output`, and its `K_prf` (SYN-06.18).
    pub fn prf(&self, output: &[u8], credential: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let output = SecretBytes::new(output.to_vec());
        let blob = prf::seal(&output, &self.id, credential, self.keys.account_secret());
        let info = input(&[b"sync-web-prf-key-v1", credential]);
        let key = larsal_crypto::wrap::hkdf_sha256(self.id.as_bytes(), &output, &info);
        (blob.unwrap().to_vec(), key.unwrap().expose().to_vec())
    }

    /// Every secret of the account an operation must never give back, by
    /// name.
    pub fn secrets(&self) -> Vec<(&'static str, Vec<u8>)> {
        let secret = self.keys.account_secret();
        let recovery = unlock::recovery_seed(&self.id, secret).unwrap();
        let (ml_dsa, ed25519) = self.keys.identity_private_key().expose().split_at(32);
        vec![
            ("account secret", secret.expose().to_vec()),
            ("identity key, ML-DSA seed", ml_dsa.to_vec()),
            ("identity key, Ed25519 seed", ed25519.to_vec()),
            ("receiving seed", self.keys.kem_seed().expose().to_vec()),
            ("recovery seed", recovery.expose().to_vec()),
            ("account password", PASSWORD.as_bytes().to_vec()),
            ("approval code", b"demo approval 16".to_vec()),
        ]
    }
}

/// The good account keys record and those an unlock must refuse, with the
/// status after a kit and after a seal (WEB-01.7, SYN-06.4, SYN-06.6). Only a
/// holder of the account secret can make a blob that opens, so a record whose
/// blob holds another identity key is taken after a kit; after a compare,
/// which named the Mac's key, it is refused.
pub fn records(demo: &Demo) -> Vec<(&'static str, Vec<u8>, [i32; 2])> {
    let good = demo.record();
    let identity = demo.keys.identity_private_key();
    let other = Demo::new();
    let other_identity = demo.with(other.keys.identity_private_key(), demo.keys.kem_seed());
    let other_kem = demo.with(identity, other.keys.kem_seed());
    let edit = |f: &dyn Fn(&mut KeysRecord)| {
        let mut record = good.clone();
        f(&mut record);
        record.to_json()
    };
    let id = demo.id;
    vec![
        ("the account's record", good.to_json(), [0, 0]),
        ("a version 2 blob", edit(&|r| r.blob[1] = 2), [5, 5]),
        (
            "a version 2 blob of another length, with no binding",
            edit(&|r| {
                r.blob = vec![0, 2, 0];
                r.kem_signature[0] ^= 1;
            }),
            [5, 5],
        ),
        (
            "another identity key",
            edit(&|r| r.identity_public_key = other.keys.identity_public_key().to_vec()),
            [3, 3],
        ),
        (
            "a binding with one changed byte",
            edit(&|r| r.kem_signature[40] ^= 1),
            [3, 3],
        ),
        (
            "the same binding and a blob that does not open",
            edit(&|r| {
                r.kem_signature[40] ^= 1;
                r.blob[60] ^= 1;
            }),
            [3, 3],
        ),
        (
            "another account's keys, bound for this account",
            edit(&|r| {
                r.identity_public_key = other.keys.identity_public_key().to_vec();
                r.kem_public_key = other.keys.kem_public_key().to_vec();
                r.kem_signature = other.keys.kem_signature(id.as_bytes()).unwrap();
            }),
            [3, 3],
        ),
        (
            "another receiving key, bound by the right identity key",
            edit(&|r| {
                r.kem_public_key = other_kem.keys.kem_public_key().to_vec();
                r.kem_signature = other_kem.keys.kem_signature(id.as_bytes()).unwrap();
            }),
            [3, 3],
        ),
        (
            "another identity key in the blob too",
            other_identity.record().to_json(),
            [0, 3],
        ),
        (
            "a blob one byte short",
            edit(&|r| r.blob.truncate(unlock::BLOB_LEN - 1)),
            [2, 2],
        ),
        ("one changed blob byte", edit(&|r| r.blob[60] ^= 1), [2, 2]),
        (
            "a record with a field left out",
            br#"{"blob":"AAE"}"#.to_vec(),
            [1, 1],
        ),
    ]
}

/// The seal of `secret` for the request (account, approval, N's device key),
/// to the one-request key `to`, by a signer (id, identity private key).
pub fn seal(
    (account, approval, device): (&AccountId, &Id, &[u8; DEVICE_KEY]),
    to: &[u8],
    secret: &[u8],
    (signer, identity): (&AccountId, &SecretBytes),
) -> Vec<u8> {
    let info = wire::seal_info(account, approval, device).unwrap();
    wrap::to_json(&wrap_record::make(to, &info, secret, *signer.as_bytes(), identity).unwrap())
}

/// The good seal and those N must refuse, with their statuses
/// (WEB-03.10 step 6, CRY-05.4): made for the request of `approval` and N's
/// `device` key, to N's one-request public key `to`.
pub fn seals(
    demo: &Demo,
    approval: &Id,
    device: &[u8; DEVICE_KEY],
    to: &[u8],
) -> Vec<(&'static str, Vec<u8>, i32)> {
    let other = Demo::new();
    let (other_key, other_kem) = (other.keys.identity_private_key(), pq::xwing_keypair());
    let secret = demo.keys.account_secret().expose();
    let by = (&demo.id, demo.keys.identity_private_key());
    let request = (&demo.id, approval, device);
    let good = seal(request, to, secret, by);
    let edit = |f: &dyn Fn(&mut wrap_record::WrapRecord)| {
        let mut record = wrap::read(&good).unwrap();
        f(&mut record);
        wrap::to_json(&record)
    };
    let spaced = |len: usize| {
        let (end, rest) = good.split_last().unwrap();
        [rest, &vec![b' '; len - good.len()], &[*end]].concat()
    };
    vec![
        ("the request's seal", good.clone(), 0),
        ("a seal of 16 KiB", spaced(16 * 1024), 0),
        ("a seal of 16 KiB and one byte", spaced(16 * 1024 + 1), 1),
        ("not a record", b"{}".to_vec(), 1),
        (
            "another signer's key",
            seal(request, to, secret, (&demo.id, other_key)),
            3,
        ),
        (
            "the right key under another signer's id",
            seal(request, to, secret, (&other.id, by.1)),
            3,
        ),
        (
            "another account's whole seal",
            seal(
                (&other.id, approval, device),
                to,
                secret,
                (&other.id, other_key),
            ),
            3,
        ),
        (
            "another approval's seal",
            seal((&demo.id, &new_id(), device), to, secret, by),
            3,
        ),
        (
            "another device key's seal",
            seal((&demo.id, approval, &MAC_DEVICE), to, secret, by),
            3,
        ),
        (
            "a seal to another one-request key",
            seal(request, &other_kem.unwrap().1, secret, by),
            3,
        ),
        (
            "a seal of 31 bytes",
            seal(request, to, &secret[..31], by),
            3,
        ),
        ("another suite", edit(&|r| r.suite = [32, 1, 3]), 3),
        ("one changed byte of enc", edit(&|r| r.enc[700] ^= 1), 3),
        ("one changed byte of ct", edit(&|r| r.ct[5] ^= 1), 3),
        ("one changed byte of info", edit(&|r| r.info[30] ^= 1), 3),
        (
            "one changed byte of the signature",
            edit(&|r| r.signature[3_330] ^= 1),
            3,
        ),
    ]
}

/// One value of a published WebAuthn vector (Level 3, sections 16.2 to
/// 16.6), as larsal-proto's reader is tested with them.
pub fn vector(section: &str, name: &str) -> Vec<u8> {
    let text = include_str!("../../../larsal-proto/testdata/webauthn-l3-vectors.txt");
    let (_, rest) = text.split_once(&format!("\n[{section} ")).unwrap();
    let values = rest.split("\n[").next().unwrap();
    let mut lines = values.lines();
    unhex(
        lines
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(" = "))
            .unwrap(),
    )
}

/// The vector's passkey as the page gets it: the attestation object, its
/// public key and its credential id. The key is read here from the object's
/// end (the COSE key's x and y, 3 bytes between them), not by the reader
/// under test.
pub fn passkey(section: &str) -> (Vec<u8>, [u8; DEVICE_KEY], Vec<u8>) {
    let object = vector(section, "registration.attestationObject");
    let (x, y) = (
        &object[object.len() - 67..][..32],
        &object[object.len() - 32..],
    );
    let key = [&[4], x, y].concat().try_into().unwrap();
    (object, key, vector(section, "registration.credential_id"))
}

/// The vector's sign-in as the page gets it: the authenticator data, the
/// client data and the signature.
pub fn assertion(section: &str) -> [Vec<u8>; 3] {
    ["authenticatorData", "clientDataJSON", "signature"]
        .map(|name| vector(section, &format!("authentication.{name}")))
}

/// `value` in every form a reply could leak it in: raw, hex, base32 (the
/// kit's form and one run) and base64 (both alphabets). A text form is
/// searched without its last characters, which the bytes after the value
/// would change, and in either case where the form has no case.
pub fn forms(value: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let cut = |text: String, n: usize| text.as_bytes()[..text.len() - n].to_vec();
    let hex = hexs(value);
    let kit = base32::encode(value, true).expose().to_owned();
    let run = base32::encode(value, false).expose().to_owned();
    let end = usize::from(!value.len().is_multiple_of(3));
    let standard = base64::encode(Form::Unpadded, value);
    let url = base64::encode(Form::Url, value);
    vec![
        ("raw", value.to_vec()),
        ("hex", hex.to_uppercase().into_bytes()),
        ("hex", hex.into_bytes()),
        ("base32", cut(kit.to_lowercase(), 1)),
        ("base32", cut(kit, 1)),
        ("base32", cut(run.to_lowercase(), 1)),
        ("base32", cut(run, 1)),
        ("base64", cut(standard, end)),
        ("base64", cut(url, end)),
    ]
}

/// The first secret that any of `replies` holds in any of its [`forms`].
pub fn leak(replies: &[Vec<u8>], secrets: &[(&'static str, Vec<u8>)]) -> Option<String> {
    for (name, value) in secrets {
        for (form, needle) in forms(value) {
            assert!(needle.len() >= 8, "{name}, {form}: too short to search");
            let hit = |r: &Vec<u8>| r.windows(needle.len()).any(|w| w == needle);
            if replies.iter().any(hit) {
                return Some(format!("{name}, {form}"));
            }
        }
    }
    None
}

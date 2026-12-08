//! E7-S5 (APP-06.31, INT-04.56 step 2): the verify use's check runs the
//! unlock path's own steps on the kept reference: FMT-05.7 steps 4b to 5
//! for version 4 (one KDF run, the header HMAC), FMT-05.13's start bytes
//! compare for a version 3 file not saved since. The spies are the probe's
//! counts (LD-78). Demo vaults of testdata/ only.

mod format_common;

use larsal_crypto::kdf::{Host, SpeedRecord};
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_format::Error;
use larsal_format::error::HardwareKeyReason;
use larsal_format::keyfile::{KeyFileKey, read_key_file};
use larsal_format::keys::{ChallengeResponse, Credentials, SoftwareKey};
use larsal_format::limits::Limits;
use larsal_format::payload::{check_reference, probe, reference};
use larsal_format::{Opened, Saved, open, save};
use std::path::PathBuf;

fn testdata(name: &str) -> Vec<u8> {
    std::fs::read(PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata")).join(name))
        .unwrap()
}

/// A host with an AES-KDF speed record, so no calibration run is needed.
fn host() -> Host {
    Host {
        physical_memory: 16 << 30,
        logical_processors: 8,
        argon2_record: None,
        aes_record: Some(SpeedRecord {
            count: 100_000_000,
            memory_kib: 0,
            lanes: 1,
            ms: 1000,
        }),
    }
}

/// A fixed clock for open and save (E20-S2): tests never read the time.
fn clock() -> std::time::Duration {
    std::time::Duration::from_secs(1_793_178_720)
}

fn key_file(name: &str) -> KeyFileKey {
    read_key_file(std::io::Cursor::new(testdata(name)), &Limits::DEFAULT).unwrap()
}

fn check(reference: &[u8], password: &str, key: Option<&KeyFileKey>) -> Result<(), Error> {
    let password = SecretString::from(password);
    let credentials = Credentials {
        password: Some(&password),
        key_file: key,
        ..Default::default()
    };
    check_reference(reference, &credentials, &mut host(), &Limits::DEFAULT)
}

#[test]
fn app06_t68_t71_version_3_start_bytes_compare() {
    let file = testdata("password-only.larsalvault");
    let start = reference(&file, &Limits::DEFAULT).unwrap();
    let header = larsal_format::header::read_header(&file, &Limits::DEFAULT).unwrap();
    assert_eq!(
        start.len(),
        header.len + 32,
        "the header and 32 payload bytes"
    );
    assert_eq!(start, file[..start.len()]);
    let _ = probe::take();
    assert_eq!(check(&start, "wrong", None), Err(Error::WrongKey));
    let counts = probe::take();
    assert_eq!(
        (counts.kdf, counts.decrypt, counts.inflate),
        (1, 1, 0),
        "one KDF run, the start bytes only"
    );
    assert!(counts.decrypted <= 32, "{counts:?}");
    assert_eq!(check(&start, "demo-pass-1", None), Ok(()));
    let counts = probe::take();
    assert_eq!((counts.kdf, counts.decrypt, counts.inflate), (1, 1, 0));
    assert!(
        counts.decrypted <= 32,
        "no payload past the start bytes: {counts:?}"
    );
    // T71: the KDF's result decides: the same password on a reference whose
    // start bytes changed fails.
    let mut flipped = start.clone();
    flipped[header.len] ^= 1;
    assert_eq!(check(&flipped, "demo-pass-1", None), Err(Error::WrongKey));
}

/// APP-06 T71 (R2-6): the KDF's result decides. The vault's password with
/// one bit of the KDF output flipped (the test-only hook of feature
/// `test-kdf-flip`) is wrong; without the hook it passes. Version 3 (the
/// start bytes compare) and version 4 (the header HMAC). The kept password
/// part's half of T71 is larsal-ffi's
/// `app06_t71_the_kept_password_is_never_compared`.
#[test]
fn app06_t71_one_flipped_kdf_bit_is_wrong() {
    for (file, password) in [
        ("password-only.larsalvault", "demo-pass-1"),
        ("rich-v4.larsalvault", "demo-pass-5"),
    ] {
        let start = reference(&testdata(file), &Limits::DEFAULT).unwrap();
        probe::flip_next_kdf();
        assert_eq!(
            check(&start, password, None),
            Err(Error::WrongKey),
            "{file}"
        );
        assert_eq!(check(&start, password, None), Ok(()), "{file}");
    }
}

#[test]
fn app06_t70_key_file_part_given_by_the_caller() {
    let file = testdata("password-and-keyfile.larsalvault");
    let start = reference(&file, &Limits::DEFAULT).unwrap();
    let key = key_file("key-hex64.larsalkey");
    assert_eq!(check(&start, "wrong", Some(&key)), Err(Error::WrongKey));
    assert_eq!(check(&start, "demo-pass-2", Some(&key)), Ok(()));
    assert_eq!(
        check(&start, "demo-pass-2", None),
        Err(Error::WrongKey),
        "the key file part counts"
    );
}

#[test]
fn app06_t74_version_4_header_hmac_as_opened() {
    let file = testdata("rich-v4.larsalvault");
    let start = reference(&file, &Limits::DEFAULT).unwrap();
    let header = larsal_format::header::read_header(&file, &Limits::DEFAULT).unwrap();
    assert_eq!(
        start.len(),
        header.len + 64,
        "the header, its hash and its HMAC"
    );
    let _ = probe::take();
    assert_eq!(check(&start, "wrong", None), Err(Error::WrongKey));
    let counts = probe::take();
    assert_eq!(
        (counts.kdf, counts.decrypt),
        (1, 0),
        "one KDF run, no start bytes compare"
    );
    assert_eq!(check(&start, "demo-pass-5", None), Ok(()));
    let counts = probe::take();
    assert_eq!((counts.kdf, counts.decrypt, counts.decrypted), (1, 0, 0));
    // The HMAC decides: one bit of the stored HMAC changed fails.
    let mut flipped = start.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    assert_eq!(check(&flipped, "demo-pass-5", None), Err(Error::WrongKey));
    // A header whose hash does not match is not checked at all.
    let mut broken = start.clone();
    broken[header.len] ^= 1;
    let _ = probe::take();
    assert_eq!(check(&broken, "demo-pass-5", None), Err(Error::Corrupt));
    assert_eq!(probe::take().kdf, 0);
}

#[test]
fn app06_t73_saved_version_4_header_is_the_new_reference() {
    let file = testdata("password-only.larsalvault");
    let old = SecretString::from("demo-pass-1");
    let creds = Credentials {
        password: Some(&old),
        ..Default::default()
    };
    let Ok(Opened::Vault(v)) = open(&file, &creds, &mut host(), &Limits::DEFAULT, None, clock)
    else {
        panic!("open");
    };
    let new = SecretString::from("demo-new");
    let creds = Credentials {
        password: Some(&new),
        ..Default::default()
    };
    let saved = match save(
        &v.vault,
        &creds,
        None,
        &mut host(),
        &Limits::DEFAULT,
        None,
        clock,
    )
    .unwrap()
    {
        Saved::File(f) => f,
        Saved::Ask(r) => panic!("{r:?}"),
    };
    let start = reference(&saved.bytes, &Limits::DEFAULT).unwrap();
    let header = larsal_format::header::read_header(&saved.bytes, &Limits::DEFAULT).unwrap();
    assert!(header.v3.is_none(), "Larsal writes version 4");
    assert_eq!(check(&start, "demo-pass-1", None), Err(Error::WrongKey));
    assert_eq!(check(&start, "demo-new", None), Ok(()));
}

#[test]
fn no_part_and_short_references_are_refused_without_key_work() {
    let file = testdata("rich-v4.larsalvault");
    let start = reference(&file, &Limits::DEFAULT).unwrap();
    let _ = probe::take();
    let none = Credentials::default();
    assert_eq!(
        check_reference(&start, &none, &mut host(), &Limits::DEFAULT),
        Err(Error::NoCredentials)
    );
    assert_eq!(
        check(&start[..start.len() - 1], "demo-pass-5", None),
        Err(Error::Corrupt)
    );
    let v3 = testdata("password-only.larsalvault");
    let v3 = reference(&v3, &Limits::DEFAULT).unwrap();
    assert_eq!(
        check(&v3[..v3.len() - 1], "demo-pass-1", None),
        Err(Error::Corrupt)
    );
    assert_eq!(probe::take().kdf, 0);
    assert_eq!(
        reference(&file[..40], &Limits::DEFAULT)
            .map(|r| r.len())
            .ok(),
        None
    );
}

/// A slot that records each padded challenge it is sent.
struct Seen(SoftwareKey, std::cell::RefCell<Vec<[u8; 64]>>);

impl ChallengeResponse for Seen {
    fn challenge(&self, padded: &[u8; 64]) -> Result<SecretBytes, HardwareKeyReason> {
        self.1.borrow_mut().push(*padded);
        self.0.challenge(padded)
    }
}

/// A slot whose device is gone (unplugged).
struct Gone;

impl ChallengeResponse for Gone {
    fn challenge(&self, _: &[u8; 64]) -> Result<SecretBytes, HardwareKeyReason> {
        Err(HardwareKeyReason::Missing)
    }
}

/// APP-06 T72 (APP-06.31, hardware key): a version 4.1 vault with the
/// password `demo-hw` and a hardware key, made by the test vault builder
/// (its variable-mode slot, INT-07.29's software key). The check
/// challenges the slot once with KS, the KDF seed of the file's header
/// (the builder's 32 bytes `4B`), padded to 64 bytes with `20` (FMT-04.8,
/// FMT-04.9), and passes. With the device gone: the hardware key error
/// (the panel's M06-17, larsal-ffi's mapping), never WrongKey, and no KDF
/// ran (spy).
#[test]
fn app06_t72_hardware_key_challenged_with_the_kdf_seed() {
    const HW: &[u8] = b"Larsal demo HMAC key";
    let file = format_common::Demo {
        password: Some("demo-hw".into()),
        hardware: Some(HW.to_vec()),
        ..format_common::Demo::new()
    }
    .build();
    let start = reference(&file, &Limits::DEFAULT).unwrap();
    let password = SecretString::from("demo-hw");
    let key = Seen(format_common::soft_key(HW), Default::default());
    let creds = Credentials {
        password: Some(&password),
        hardware_key: Some(&key),
        ..Default::default()
    };
    let _ = probe::take();
    assert_eq!(
        check_reference(&start, &creds, &mut host(), &Limits::DEFAULT),
        Ok(())
    );
    assert_eq!(probe::take().kdf, 1);
    let mut expected = [0x20u8; 64];
    expected[..32].copy_from_slice(&[0x4B; 32]);
    assert_eq!(key.1.borrow().as_slice(), &[expected]);
    let gone = Credentials {
        password: Some(&password),
        hardware_key: Some(&Gone),
        ..Default::default()
    };
    assert_eq!(
        check_reference(&start, &gone, &mut host(), &Limits::DEFAULT),
        Err(Error::HardwareKey(HardwareKeyReason::Missing))
    );
    assert_eq!(probe::take().kdf, 0, "a KDF ran without the device");
}

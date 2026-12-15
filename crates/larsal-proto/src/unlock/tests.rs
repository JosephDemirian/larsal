//! E20-S7: the account blob, the recovery seed and the record's two checks
//! as both callers run them (SYN-06 T03 and T04 through larsal-sync). Demo
//! keys and passwords only.

use super::*;
use larsal_crypto::pq;

const ACCOUNT: AccountId = AccountId::from_bytes([3; 16]);

/// SYN-06.4, WEB-01.7: the version is read before the length and both before
/// any Argon2id run (reading takes no secret); the right password opens the
/// blob to the keys' plaintext and any other input does not.
#[test]
fn syn06_4_the_blob_reads_its_version_first_and_opens_only_its_own() {
    let keys = AccountKeys::new().unwrap();
    let pw = SecretString::from("demo-account-pw");
    let blob = make_blob(&keys, &ACCOUNT, &pw).unwrap();
    assert_eq!(blob.len(), BLOB_LEN);

    let mut v2 = blob.clone();
    v2[1] = 2;
    for other in [&v2[..], &v2[..3], &[0, 2]] {
        assert_eq!(Blob::read(other).err(), Some(Error::Unsupported));
    }
    for other in [&blob[..BLOB_LEN - 1], &blob[..2], &[0], &[]] {
        assert_eq!(Blob::read(other).err(), Some(Error::WrapInvalid));
    }
    assert_eq!(
        Blob::read(&[&blob[..], &[0]].concat()).err(),
        Some(Error::WrapInvalid)
    );

    let read = Blob::read(&blob).unwrap();
    let opened = read.open(&ACCOUNT, keys.account_secret(), &pw).unwrap();
    assert_eq!(opened.expose(), keys.blob_plaintext().expose());
    let refused = |account: &AccountId, secret: &SecretBytes, pw: &str| {
        read.open(account, secret, &SecretString::from(pw)).err() == Some(Error::WrapInvalid)
    };
    assert!(refused(&ACCOUNT, keys.account_secret(), "demo-account-pX"));
    assert!(refused(
        &ACCOUNT,
        &SecretBytes::new(vec![2; 32]),
        "demo-account-pw"
    ));
    assert!(refused(
        &AccountId::from_bytes([4; 16]),
        keys.account_secret(),
        "demo-account-pw"
    ));
}

/// SYN-06.5, SYN-06 T17: the recovery seed of the independent HKDF
/// (proof/independent_kv.log of E17-S1).
#[test]
fn syn06_5_recovery_seed_known_value() {
    let seed = recovery_seed(&ACCOUNT, &SecretBytes::new(vec![2; 32])).unwrap();
    let hex: String = seed.expose().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "160a056f4f962c212cfe7392b362a9e82bddab5efde17ef98c6ea22eda981ee7"
    );
}

/// SYN-06.6, CRY-05.8: the binding holds for its own account, identity key
/// and receiving key only; a record is the keys' only with both public keys.
#[test]
fn syn06_6_the_records_binding_and_its_keys() {
    let keys = AccountKeys::new().unwrap();
    let record = |k: &AccountKeys| KeysRecord {
        identity_public_key: k.identity_public_key().to_vec(),
        kem_public_key: k.kem_public_key().to_vec(),
        kem_signature: k.kem_signature(ACCOUNT.as_bytes()).unwrap(),
        recovery_public_key: [0; 32],
        blob: vec![1],
    };
    let good = record(&keys);
    assert!(
        bound(&good, &ACCOUNT) && pinned(&good, &keys),
        "the control"
    );
    assert!(!bound(&good, &AccountId::from_bytes([4; 16])));

    let other = record(&AccountKeys::new().unwrap());
    assert!(bound(&other, &ACCOUNT) && !pinned(&other, &keys));
    for part in 0..3 {
        let mut mixed = good.clone();
        match part {
            0 => mixed.identity_public_key = other.identity_public_key.clone(),
            1 => mixed.kem_public_key = other.kem_public_key.clone(),
            _ => mixed.kem_signature = other.kem_signature.clone(),
        }
        assert!(!bound(&mixed, &ACCOUNT), "part {part}");
        assert_eq!(pinned(&mixed, &keys), part == 2, "part {part}");
    }
    assert_eq!(good.kem_signature.len(), pq::SIGNATURE);
}

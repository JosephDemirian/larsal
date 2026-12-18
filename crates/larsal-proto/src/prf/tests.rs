//! SYN-06 T23 and AT-M05: the PRF blob against the known values of another
//! program, and every blob that must not open. Demo bytes only.

use super::*;
use larsal_crypto::{hash, random};

/// SYN-06 T23's account id, credential id and account secret.
const ACCOUNT: AccountId = AccountId::from_bytes([3; 16]);
const CREDENTIAL: [u8; 16] = [0x22; 16];
const SECRET: [u8; 32] = [2; 32];
/// The blob of T23's values with the nonce of twelve 0x44, and its `K_prf`:
/// Python's hmac and hashlib and an AES-256-GCM written from NIST SP 800-38D,
/// checked first on RFC 5869's cases A.1 to A.3 and on cases 13 to 16 of the
/// GCM specification.
const BLOB: &str = "0001444444444444444444444444636a17cd3efffb4f78735cc49a658016\
                    e2b4c041498f3e08713b121ddd6d1cb13e815ae8b06c08e2c5696fd260677b4b";
const KEY: &str = "317bec2f8094282efdf5172cb5553653b33e10a4daf8f532f93d59d8192920c4";

fn output(byte: u8) -> SecretBytes {
    SecretBytes::new(vec![byte; OUTPUT_LEN])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn known() -> Vec<u8> {
    let digits = |i: usize| u8::from_str_radix(&BLOB[i..][..2], 16).unwrap();
    (0..BLOB.len()).step_by(2).map(digits).collect()
}

/// WEB-03.13: `P_in` is the SHA-256 of its field list, 4 bytes of length and
/// 21 of label.
#[test]
fn web03_13_the_prf_input_is_the_hash_of_its_label() {
    let list = [&[0, 0, 0, 21][..], b"sync-web-prf-input-v1"].concat();
    assert_eq!(hash::sha256(&[&list]).expose(), INPUT);
}

/// T23: the other program's key is `K_prf`, and its blob opens to `S_acct`.
#[test]
fn syn06_18_t23_the_known_key_and_blob() {
    let key = key(&output(0x11), &ACCOUNT, &CREDENTIAL).unwrap();
    assert_eq!(hex(key.expose()), KEY);
    let blob = known();
    assert_eq!(blob.len(), BLOB_LEN);
    let opened = open(&output(0x11), &ACCOUNT, &CREDENTIAL, &blob).unwrap();
    assert_eq!(opened.expose(), SECRET);
}

/// T23, AT-M05: a blob opens with its own PRF output, account and credential
/// id, and with none of: another of each, another version, any changed byte,
/// a byte more or fewer. Every refusal is the same one.
#[test]
fn syn06_18_t23_a_blob_opens_for_its_own_passkey_and_account_only() {
    let secret = random::bytes(32).unwrap();
    let (p, longest) = (output(0x11), vec![0x22; 1023]);
    for credential in [&CREDENTIAL[..], &longest] {
        let blob = seal(&p, &ACCOUNT, credential, &secret).unwrap();
        let opened = open(&p, &ACCOUNT, credential, &blob).unwrap();
        assert_eq!(opened.expose(), secret.expose(), "the control");

        let refused = |p: &SecretBytes, account: &AccountId, credential: &[u8], blob: &[u8]| {
            open(p, account, credential, blob).err() == Some(Error::WrapInvalid)
        };
        assert!(refused(&output(0x12), &ACCOUNT, credential, &blob));
        let other = AccountId::from_bytes([4; 16]);
        assert!(refused(&p, &other, credential, &blob));
        let mut id = credential.to_vec();
        id[7] ^= 1;
        assert!(refused(&p, &ACCOUNT, &id, &blob));
        assert!(refused(&p, &ACCOUNT, &credential[1..], &blob));
        for at in 0..BLOB_LEN {
            let mut changed = blob;
            changed[at] ^= 1;
            assert!(refused(&p, &ACCOUNT, credential, &changed), "byte {at}");
        }
        let longer = [&blob[..], &[0]].concat();
        for other in [&longer[..], &blob[..61], &blob[..2], &blob[1..], &[]] {
            assert!(refused(&p, &ACCOUNT, credential, other), "{}", other.len());
        }
    }
}

/// SYN-06.18: each of the key's and the associated data's fields is bound on
/// its own: a blob that a program made with the right key and the other
/// associated data, or the other way round, does not open.
#[test]
fn syn06_18_the_credential_id_is_in_the_key_and_in_the_associated_data() {
    let (p, other) = (output(0x11), [0x23; 16]);
    let made = |key_id: &[u8], aad_id: &[u8]| {
        let key = key(&p, &ACCOUNT, key_id).unwrap();
        let sealed = wrap::seal(&key, &aad(&ACCOUNT, aad_id).unwrap(), &SECRET).unwrap();
        [&VERSION[..], &sealed].concat()
    };
    let opens = |blob: &[u8]| open(&p, &ACCOUNT, &CREDENTIAL, blob).is_ok();
    assert!(opens(&made(&CREDENTIAL, &CREDENTIAL)), "the control");
    assert!(!opens(&made(&other, &CREDENTIAL)));
    assert!(!opens(&made(&CREDENTIAL, &other)));
}

/// CRY-04.7: every blob has its own nonce, and a secret of another length
/// makes none.
#[test]
fn syn06_18_each_blob_has_a_fresh_nonce() {
    let secret = SecretBytes::new(SECRET.to_vec());
    let blob = || seal(&output(0x11), &ACCOUNT, &CREDENTIAL, &secret).unwrap();
    let (a, b) = (blob(), blob());
    assert_ne!(a[2..14], b[2..14]);
    assert_ne!(a[14..], b[14..]);
    for len in [0, 31, 33] {
        let short = SecretBytes::new(vec![2; len]);
        let made = seal(&output(0x11), &ACCOUNT, &CREDENTIAL, &short);
        assert_eq!(made, Err(Error::KeyLength), "{len}");
    }
}

/// WEB-03.8's record, SYN-01.8: 62 bytes of any content, as base64url.
#[test]
fn web03_8_the_prf_blob_record() {
    let record = PrfBlob {
        blob: known().try_into().unwrap(),
    };
    let json = record.to_json();
    assert_eq!(PrfBlob::read(&json), Ok(record));
    let text = String::from_utf8(json).unwrap();
    let blob =
        "AAFERERERERERERERERjahfNPv_7T3hzXMSaZYAW4rTAQUmPPghxOxId3W0csT6BWuiwbAjixWlv0mBne0s";
    assert_eq!(text, format!(r#"{{"blob":"{blob}"}}"#));
    let more = format!(r#"{{"blob":"{blob}","version":9}}"#);
    assert_eq!(PrfBlob::read(more.as_bytes()), Ok(record), "an extra field");
    let invalid = Err(crate::Error::Invalid("blob"));
    for value in [
        format!("\"{}\"", b64(&record.blob[..61])),
        format!("\"{}\"", b64(&[&record.blob[..], &[0]].concat())),
        format!("\"{blob}=\""),
        format!("\"{}\"", blob.replace('_', "/")),
        "\"\"".to_owned(),
        "62".to_owned(),
    ] {
        let bytes = format!(r#"{{"blob":{value}}}"#);
        assert_eq!(PrfBlob::read(bytes.as_bytes()), invalid, "{value}");
    }
    let missing = Err(crate::Error::Missing("blob"));
    assert_eq!(PrfBlob::read(b"{}"), missing);
}

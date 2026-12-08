//! Fuzz target `passkey_key_read` (E7-S5, INT-04.3, lead ruling (3)): a
//! passkey's private key read from arbitrary bytes, as PEM text and as
//! PKCS#8 DER, must never panic, hang or allocate from an unchecked length.
//! A key that reads gives its public forms and writes PEM that reads back
//! to the same key. One seed per form in corpus/passkey_key_read/.
#![no_main]

use larsal_crypto::sign::PasskeyKey;
use libfuzzer_sys::fuzz_target;

fn check(key: &PasskeyKey) {
    let cose = key.cose_public().expect("a COSE key");
    assert!(key.spki().is_ok());
    let pem = key.to_pem().expect("PEM");
    let again = PasskeyKey::from_pem(pem.expose()).expect("Larsal's own PEM reads");
    assert_eq!(again.alg(), key.alg());
    assert_eq!(again.cose_public().expect("a COSE key"), cose);
}

fuzz_target!(|data: &[u8]| {
    if let Ok(key) = PasskeyKey::from_der(data) {
        check(&key);
    }
    if let Ok(text) = core::str::from_utf8(data)
        && let Ok(key) = PasskeyKey::from_pem(text)
    {
        check(&key);
    }
});

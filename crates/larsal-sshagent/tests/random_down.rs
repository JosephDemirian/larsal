//! E24-S3a Checker 2 C2-F2 (rule 3): every RSA signature is blinded with a
//! draw from the OS random source, and the `test-random` seam breaks that
//! source only. With the source down, RSA signing with flag 2 and with flag
//! 4 fails as [`Error::RandomSource`] and returns no signature; back up, it
//! signs again. Its own program: the seam is process-wide.

mod common;

use common::*;
use larsal_crypto::Error;
use larsal_crypto::random::test_os_source_down;

#[test]
fn c2_f2_rsa_signing_fails_as_random_source_when_the_os_source_is_down() {
    let key = keys().key("kr").unlock(&pass("")).unwrap();
    let blob = keys().key("kr").public_blob().to_vec();
    for flags in [2, 4] {
        let sig = key.sign(b"c2 data", flags).unwrap();
        assert_eq!(
            larsal_crypto::ssh::verify(&blob, b"c2 data", &sig),
            Some(true)
        );
    }
    let was = test_os_source_down(true);
    let down: Vec<_> = [2, 4].iter().map(|&f| key.sign(b"c2 data", f)).collect();
    test_os_source_down(was);
    for got in down {
        assert_eq!(got.err(), Some(Error::RandomSource));
    }
    for flags in [2, 4] {
        assert!(
            key.sign(b"c2 data", flags).is_ok(),
            "signs again once the source is back"
        );
    }
}

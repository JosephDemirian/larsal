//! Fuzz target `webauthn_reader` (E20-S5; SYN-01.15, SYN-01 T26, WEB-03.5,
//! WEB-03.6, AT-L09): larsal-proto's WebAuthn readers on arbitrary bytes, as
//! anyone can send them before a sign-in: the client data JSON, the
//! authenticator data, and the CBOR attestation object with its COSE key.
//! Each reads the whole input, and the last one reads it again as the
//! authenticator data of an object whose CBOR around it is right. Must never
//! panic, hang or allocate from an unchecked length. What reads is in its
//! limits and has one end: one byte less or one more never reads.
#![no_main]

use larsal_crypto::sign;
use larsal_proto::limits::{
    AUTHENTICATOR_DATA, CREDENTIAL_ID, MAX_ATTESTATION_OBJECT, MAX_CLIENT_DATA,
};
use larsal_proto::webauthn::{AuthenticatorData, ClientData, attestation};
use libfuzzer_sys::fuzz_target;

fn object(bytes: &[u8]) {
    if let Ok((_, credential)) = attestation(bytes) {
        assert!(bytes.len() <= MAX_ATTESTATION_OBJECT);
        assert!(CREDENTIAL_ID.contains(&credential.id.len()));
        assert!(sign::p256_public_ok(&credential.public_key));
        assert!(attestation(&bytes[..bytes.len() - 1]).is_err());
        assert!(attestation(&[bytes, &[0]].concat()).is_err());
    }
}

fuzz_target!(|data: &[u8]| {
    if ClientData::read(data).is_ok() {
        assert!(data.len() <= MAX_CLIENT_DATA);
    }
    if let Ok(read) = AuthenticatorData::read(data) {
        assert!(AUTHENTICATOR_DATA.contains(&data.len()));
        assert_eq!(read.rp_id_hash, data[..32]);
        assert_eq!(read.sign_count.to_be_bytes(), data[33..37]);
        // With no flag for more, the first 37 bytes are all there is.
        assert_eq!(read.has(1 << 7), data.len() > 37);
    }
    object(data);
    let head = match u16::try_from(data.len()).unwrap_or(u16::MAX).to_be_bytes() {
        [0, n @ ..24] => vec![0x40 | n],
        [0, n] => vec![0x58, n],
        [high, low] => vec![0x59, high, low],
    };
    let fields = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData";
    object(&[&fields[..], &head, data].concat());
});

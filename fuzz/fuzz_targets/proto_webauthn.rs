//! Fuzz target `proto_webauthn` (E20-S5, E20-S7, E20-S9; SYN-01.15, SYN-01 T26,
//! WEB-03.8, AT-L09): the records of the web vault's sign-in routes on
//! arbitrary bytes, as a hostile browser or server gives them: a passkey's
//! sign-in, its session, a registration challenge and a claim; a claim with
//! a session, a kit's sign-in, its session, a registration and its reply; a
//! PRF blob.
//! Must never panic or hang.
//! Each record that reads is in its limits, is written back and reads back
//! the same.
#![no_main]

use larsal_proto::limits::{
    AUTHENTICATOR_DATA, CREDENTIAL_ID, MAX_ATTESTATION_OBJECT, MAX_CLIENT_DATA,
};
use larsal_proto::prf::PrfBlob;
use larsal_proto::webauthn::{
    WebClaim, WebClaimExisting, WebRecoverySession, WebRecoverySignIn, WebRegistered,
    WebRegistration, WebRegistrationChallenge, WebSession, WebSignIn,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = WebSignIn::read(data) {
        assert!(CREDENTIAL_ID.contains(&r.credential_id.len()));
        assert!((1..=MAX_CLIENT_DATA).contains(&r.client_data_json.len()));
        assert!(AUTHENTICATOR_DATA.contains(&r.authenticator_data.len()));
        assert!((8..=72).contains(&r.signature.len()));
        assert_eq!(WebSignIn::read(&r.to_json()), Ok(r));
    }
    if let Ok(r) = WebClaim::read(data) {
        assert!(CREDENTIAL_ID.contains(&r.credential_id.len()));
        assert!((1..=MAX_CLIENT_DATA).contains(&r.client_data_json.len()));
        assert!((1..=MAX_ATTESTATION_OBJECT).contains(&r.attestation_object.len()));
        assert_eq!(WebClaim::read(&r.to_json()), Ok(r));
    }
    if let Ok(r) = WebRegistrationChallenge::read(data) {
        assert_eq!(WebRegistrationChallenge::read(&r.to_json()), Ok(r));
    }
    if let Ok(r) = WebSession::read(data) {
        let again = WebSession::read(&r.to_json()).unwrap();
        assert_eq!(again.session.token.expose(), r.session.token.expose());
        assert_eq!(
            (again.session.idle_seconds, again.session.expires),
            (r.session.idle_seconds, r.session.expires)
        );
        assert_eq!(
            (again.device_id, again.account_id),
            (r.device_id, r.account_id)
        );
        assert_eq!(again.public_key, r.public_key);
    }
    if let Ok(r) = WebClaimExisting::read(data) {
        let again = WebClaimExisting::read(&r.to_json()).unwrap();
        assert_eq!(r.code.expose().len(), 16);
        assert_eq!(again.code.expose(), r.code.expose());
    }
    if let Ok(r) = WebRecoverySignIn::read(data) {
        assert_eq!(WebRecoverySignIn::read(&r.to_json()), Ok(r));
    }
    if let Ok(r) = WebRecoverySession::read(data) {
        let again = WebRecoverySession::read(&r.to_json()).unwrap();
        assert_eq!(again.token.expose(), r.token.expose());
        assert_eq!(
            (again.expires, again.registration_id),
            (r.expires, r.registration_id)
        );
    }
    if let Ok(r) = WebRegistration::read(data) {
        assert_eq!(r.device_signature.len(), 3373);
        assert_eq!(WebRegistration::read(&r.to_json()), Ok(r));
    }
    if let Ok(r) = WebRegistered::read(data) {
        assert_eq!(WebRegistered::read(&r.to_json()), Ok(r));
    }
    if let Ok(r) = PrfBlob::read(data) {
        assert_eq!(PrfBlob::read(&r.to_json()), Ok(r));
    }
});

//! A browser joins by the Recovery Kit, and comes back with a code (E20-S7;
//! SYN-06.16, SYN-06.17).
//!
//! - `POST /v1/web/recovery/signin`: the recovery key's signature over a
//!   nonce of `POST /v1/recovery/challenge`; 200 with a recovery session and
//!   a registration id. No device is made.
//! - `POST /v1/web/registration/challenge` (the recovery session): the
//!   challenge and the user handle of a new passkey.
//! - `POST /v1/web/registration` (the recovery session): the passkey and the
//!   account's signature over it; 201 with the browser's device.
//! - `POST /v1/web/approvals/claim-existing` (a browser's session): the
//!   browser claims the request of the code with the device it has.
//!   `approvals.rs` runs the rest of SYN-06.11.
//!
//! Guarantees: a recovery session is no device's. It serves the four routes
//! of [`super::recovery_serves`], its end never moves, and its registration
//! id is used once: a registration ends the session whether it passes or not.
//! The browser's row is made only after the account's identity key verified
//! the signature over the list this module builds from the session's own
//! account and id and the key the authenticator attested. The server keeps
//! the SHA-256 of the session's token, never the token.

use super::{Refused, draw, new_passkey, not_served};
use crate::Error;
use crate::accounts::{bad_request, new_id, read_json};
use crate::approvals::{Done, answer, by_code, conflict};
use crate::auth::{Auth, token_hash, unauthorized};
use crate::blobs::Blobs;
use crate::http::{Body, blocking, error, failed, reply};
use crate::keys::{self, lines};
use crate::store::web::{self as rows, Passkey, Recovery};
use crate::store::{self, Caller, Stage};
use crate::webauthn::WebOrigin;
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap};
use hyper::{Response, StatusCode};
use larsal_crypto::{pq, random};
use larsal_proto::approval::{self, ApprovalClaimed};
use larsal_proto::limits::{CHALLENGE_SECONDS, RECOVERY_SESSION_SECONDS};
use larsal_proto::messages::{DeviceId, ErrorCode};
use larsal_proto::routes::{self, Route};
use larsal_proto::signin;
use larsal_proto::webauthn::{
    WebClaimExisting, WebRecoverySession, WebRecoverySignIn, WebRegistered, WebRegistration,
    WebRegistrationChallenge,
};
use rusqlite::Connection;
use std::sync::Arc;

// The tests count the calls of the one check (C2-5).
#[cfg(not(test))]
use signin::web_recovery_verify;
#[cfg(test)]
use tests::web_recovery_verify;

/// `POST /v1/web/recovery/signin` (SYN-06.16 steps 1 and 2), checked as
/// SYN-06.12's: the nonce is used up whatever comes next. Any failed check:
/// 401, one body for every reason, after the same work.
pub(crate) async fn recovery_sign_in(
    body: &mut Incoming,
    blobs: &Arc<Blobs>,
    auth: &Auth,
) -> Response<Body> {
    let Some(web) = auth.web.clone() else {
        return not_served();
    };
    let Some(record) = read_json(body)
        .await
        .and_then(|b| WebRecoverySignIn::read(&b).ok())
    else {
        return bad_request();
    };
    let (b, now, decoy) = (blobs.clone(), auth.now(), auth.decoy);
    match blocking(move || b.store(|db| recover(db, &web, &record, now, &decoy))).await {
        Ok(Some(session)) => reply(StatusCode::OK, session.to_json()),
        Ok(None) => unauthorized(),
        Err(e) => failed(&e),
    }
}

/// The checks of [`recovery_sign_in`] on the store, in SYN-06.12's order. A
/// keyless or unknown account is checked against `decoy`, for the time only.
fn recover(
    db: &mut Connection,
    web: &WebOrigin,
    record: &WebRecoverySignIn,
    now: u64,
    decoy: &[u8; 32],
) -> Result<Option<WebRecoverySession>, Error> {
    let Some((bound, ends)) = store::take_recovery(db, &record.nonce)? else {
        return Ok(None);
    };
    if bound != record.account_id || now >= ends {
        return Ok(None);
    }
    let keys = store::account_keys(db, &bound)?;
    let key = keys.as_ref().map_or(decoy, |k| &k.recovery_public_key);
    let passed = std::hint::black_box(web_recovery_verify(
        key,
        &web.origin,
        &record.nonce,
        &bound,
        &record.signature,
    ));
    if keys.is_none() || !passed {
        return Ok(None);
    }
    let token = random::bytes(32).map_err(|e| Error::new(format!("cannot draw a token: {e}")))?;
    let hash = token_hash(token.expose())?;
    let expires = now.saturating_add(RECOVERY_SESSION_SECONDS);
    let registration_id = rows::open_recovery(db, &hash, &bound, &mut new_id, expires, now)?;
    Ok(Some(WebRecoverySession {
        token,
        expires,
        registration_id,
    }))
}

/// The live recovery session of the request's one `Authorization: Bearer`
/// line, if that names one.
pub(crate) async fn session(
    headers: &HeaderMap,
    blobs: &Arc<Blobs>,
    auth: &Auth,
) -> Result<Option<Recovery>, Error> {
    let Some(token) = routes::bearer(&lines(headers, &header::AUTHORIZATION)) else {
        return Ok(None);
    };
    let hash = token_hash(token.expose())?;
    drop(token);
    let (b, now) = (blobs.clone(), auth.now());
    blocking(move || b.store(|db| rows::recovery(db, &hash, now))).await
}

/// One route under a recovery session, which [`super::recovery_serves`] let
/// through (SYN-06.16 step 3).
pub(crate) async fn serve(
    route: Route,
    session: Recovery,
    body: &mut Incoming,
    blobs: &Arc<Blobs>,
    auth: &Auth,
) -> Response<Body> {
    match route {
        Route::KeysGet => keys::get(session.account, blobs).await,
        Route::SignOut => sign_out(session, blobs).await,
        Route::WebRegistrationChallenge => challenge(session, blobs, auth).await,
        Route::WebRegistration => registration(session, body, blobs, auth).await,
        _ => unauthorized(),
    }
}

/// `POST /v1/signout` with a recovery session: it ends, and its registration
/// id with it; 204.
async fn sign_out(session: Recovery, blobs: &Arc<Blobs>) -> Response<Body> {
    let b = blobs.clone();
    match blocking(move || b.store(|db| rows::end_recovery(db, &session))).await {
        Ok(()) => reply(StatusCode::NO_CONTENT, Vec::new()),
        Err(e) => failed(&e),
    }
}

/// `POST /v1/web/registration/challenge` (WEB-03.4): a challenge and 64
/// random bytes for the new passkey's user handle, bound to the session's
/// registration id, in place of one asked before. They end with the session.
async fn challenge(session: Recovery, blobs: &Arc<Blobs>, auth: &Auth) -> Response<Body> {
    let (b, now) = (blobs.clone(), auth.now());
    let opened = blocking(move || {
        let (challenge, user_handle) = (draw()?, draw()?);
        b.store(|db| {
            // The session may have ended since the route was let through.
            let Some(session) = rows::recovery(db, &session.hash, now)? else {
                return Ok(None);
            };
            let expires = now.saturating_add(CHALLENGE_SECONDS).min(session.expires);
            let registration = Some((&session.registration, &user_handle));
            rows::open_challenge(db, &challenge, registration, expires, now)?;
            Ok(Some(WebRegistrationChallenge {
                id: session.registration,
                account_id: session.account,
                challenge,
                user_handle,
                expires,
            }))
        })
    });
    match opened.await {
        Ok(Some(record)) => reply(StatusCode::OK, record.to_json()),
        Ok(None) => unauthorized(),
        Err(e) => failed(&e),
    }
}

/// Why a registration is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// 401: the session ended before the store was reached.
    Ended,
    /// 400 or 409: WEB-03.5's checks of the passkey.
    Passkey(Refused),
    /// 403: the account's identity key did not sign this key and this id.
    Unsigned,
}

/// `POST /v1/web/registration` (SYN-06.16 step 5): 201 with the browser's
/// device, active at once. A body that is not a [`WebRegistration`] gets 400
/// and changes nothing; every other refusal uses up the registration id and
/// ends the session.
async fn registration(
    session: Recovery,
    body: &mut Incoming,
    blobs: &Arc<Blobs>,
    auth: &Auth,
) -> Response<Body> {
    let Some(web) = auth.web.clone() else {
        return not_served();
    };
    let Some(record) = read_json(body)
        .await
        .and_then(|b| WebRegistration::read(&b).ok())
    else {
        return bad_request();
    };
    let (b, now) = (blobs.clone(), auth.now());
    match blocking(move || b.store(|db| register(db, &web, &session.hash, &record, now))).await {
        Ok(Ok(device_id)) => reply(StatusCode::CREATED, WebRegistered { device_id }.to_json()),
        Ok(Err(Refusal::Ended)) => unauthorized(),
        Ok(Err(Refusal::Passkey(Refused::Check))) => bad_request(),
        Ok(Err(Refusal::Passkey(Refused::Taken))) => {
            error(StatusCode::CONFLICT, ErrorCode::Conflict)
        }
        Ok(Err(Refusal::Unsigned)) => error(StatusCode::FORBIDDEN, ErrorCode::Forbidden),
        Err(e) => failed(&e),
    }
}

fn register(
    db: &mut Connection,
    web: &WebOrigin,
    hash: &[u8; 32],
    record: &WebRegistration,
    now: u64,
) -> Result<Result<DeviceId, Refusal>, Error> {
    let Some(session) = rows::recovery(db, hash, now)? else {
        return Ok(Err(Refusal::Ended));
    };
    let device = match checked(db, web, &session, record, now)? {
        Ok(passkey) => {
            let (device, name) = (new_id()?, &record.claim.device_name);
            let signature = &record.device_signature;
            rows::register(db, &session, &device, &passkey, name, signature, now)?
                .then_some(device)
                .ok_or(Refusal::Passkey(Refused::Taken))
        }
        Err(refusal) => Err(refusal),
    };
    if device.is_err() {
        rows::end_recovery(db, &session)?;
    }
    Ok(device)
}

/// WEB-03.5's checks of the passkey, then the account's signature over it
/// (SYN-06.19): the field list is this server's own, of the session's account
/// and registration id and the key the authenticator attested.
fn checked(
    db: &Connection,
    web: &WebOrigin,
    session: &Recovery,
    record: &WebRegistration,
    now: u64,
) -> Result<Result<Passkey, Refusal>, Error> {
    let claim = &record.claim;
    let passkey = match new_passkey(
        db,
        web,
        &session.registration,
        &claim.client_data_json,
        &claim.attestation_object,
        &claim.credential_id,
        now,
    )? {
        Ok(passkey) => passkey,
        Err(refused) => return Ok(Err(Refusal::Passkey(refused))),
    };
    let message =
        approval::device_message(&session.account, &passkey.public_key, &session.registration)
            .map_err(|_| Error::new("cannot build the device message"))?;
    let signed = store::account_keys(db, &session.account)?.is_some_and(|keys| {
        let identity = &keys.identity_public_key;
        pq::composite_verify(identity, &message, &record.device_signature).is_ok()
    });
    Ok(if signed {
        Ok(passkey)
    } else {
        Err(Refusal::Unsigned)
    })
}

/// `POST /v1/web/approvals/claim-existing` (SYN-06.17): the claim of the
/// code's request by a browser of the same account, whose device key is N's
/// from here on; 201 as any claim. 401 for a code that names no live request
/// and for another account's request, which stays as it is; 409 (the request
/// ends) when it is claimed already.
pub(crate) async fn claim_existing(
    body: &mut Incoming,
    caller: Caller,
    blobs: &Arc<Blobs>,
    auth: &Auth,
) -> Response<Body> {
    let Some(hash) = read_json(body)
        .await
        .and_then(|b| WebClaimExisting::read(&b).ok())
        .and_then(|r| approval::code_hash(&r.code).ok())
    else {
        return bad_request();
    };
    let (b, now) = (blobs.clone(), auth.now());
    let claimed = blocking(move || {
        b.store(|db| {
            let Some(row) = by_code(db, &hash, now)?.filter(|r| r.account == caller.account) else {
                return Ok(Done::Refused);
            };
            if row.stage != Stage::Open || !rows::claim_by_session(db, &row.id, &caller.device)? {
                return conflict(db, &row.id);
            }
            let claimed = ApprovalClaimed {
                approval_id: row.id,
                account_id: row.account,
                expires: row.state.expires,
            };
            Ok(Done::Reply(StatusCode::CREATED, claimed.to_json()))
        })
    });
    answer(claimed.await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::tests::Scratch;
    use larsal_crypto::secret::SecretBytes;
    use larsal_crypto::sign;
    use larsal_proto::account::AccountKeys;
    use larsal_proto::messages::AccountId;
    use std::cell::Cell;

    thread_local! {
        static CALLS: Cell<usize> = const { Cell::new(0) };
    }

    /// The one check of [`recover`], counted on this thread.
    pub(super) fn web_recovery_verify(
        key: &[u8; 32],
        origin: &str,
        nonce: &[u8; 32],
        account: &AccountId,
        signature: &[u8; 64],
    ) -> bool {
        CALLS.with(|n| n.set(n.get().wrapping_add(1)));
        signin::web_recovery_verify(key, origin, nonce, account, signature)
    }

    /// E20-S7 round 2 (C2-5), SYN-06.12: a kit sign-in for an account with no
    /// keys and for one nobody has verifies the signature once, against the
    /// decoy, as one for a known account does; only the known account's own
    /// kit gets a session.
    #[test]
    fn syn06_12_c2_5_the_decoy_path_verifies_once_as_a_known_account_does() {
        let scratch = Scratch::new();
        let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
        let t0 = 1_800_000_000;
        let known = AccountId::from_bytes([1; 16]);
        let keyless = AccountId::from_bytes([2; 16]);
        let unknown = AccountId::from_bytes([9; 16]);
        for (n, account) in [(1u8, &known), (2, &keyless)] {
            let device = DeviceId::from_bytes([n + 100; 16]);
            let made = store::create_account(&mut db, account, &device, &[n; 65], "Mac", t0);
            assert!(made.unwrap());
        }
        let kit = SecretBytes::new(vec![5; 32]);
        let keys = AccountKeys {
            identity_public_key: vec![1; 1984],
            kem_public_key: vec![2; 1216],
            kem_signature: vec![3; 3373],
            recovery_public_key: sign::ed25519_public(&kit).unwrap(),
            blob: vec![4; 158],
        };
        assert!(store::put_account_keys(&db, &known, &keys).unwrap());
        let web = WebOrigin::of("https://site-a.test").unwrap();
        let decoy = sign::ed25519_public(&SecretBytes::new(vec![6; 32])).unwrap();
        let mut drawn = 0u8;
        let mut sign_in = |db: &mut Connection, account: &AccountId, by: &SecretBytes| {
            drawn += 1;
            let nonce = [drawn; 32];
            store::recovery_challenge(db, &nonce, account, t0 + 300, t0).unwrap();
            let message = signin::web_recovery_message(&web.origin, &nonce, account).unwrap();
            let record = WebRecoverySignIn {
                account_id: *account,
                nonce,
                signature: sign::ed25519_sign(by, &message).unwrap(),
            };
            CALLS.with(|n| n.set(0));
            let session = recover(db, &web, &record, t0 + 1, &decoy).unwrap();
            (session.is_some(), CALLS.with(Cell::get))
        };
        let other = SecretBytes::new(vec![7; 32]);
        assert_eq!(sign_in(&mut db, &known, &kit), (true, 1), "its own kit");
        assert_eq!(sign_in(&mut db, &known, &other), (false, 1), "another seed");
        assert_eq!(sign_in(&mut db, &keyless, &kit), (false, 1), "no keys");
        assert_eq!(sign_in(&mut db, &unknown, &kit), (false, 1), "nobody's");
    }
}

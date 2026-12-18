//! A browser's passkey sign-in (E20-S5; spec WEB-03, SYN-04.12, SYN-04.13,
//! SYN-06.15): a browser is a device whose device key is its passkey.
//!
//! - `POST /v1/web/signin/challenge`: a nonce for a sign-in, to anyone.
//! - `POST /v1/web/signin`: the passkey's assertion; 200 with a session.
//! - `POST /v1/web/approvals/challenge` (`Authorization: Approval <code>`):
//!   the challenge and the user handle for a new passkey.
//! - `POST /v1/web/approvals/claim` (the code): the browser claims the
//!   request with its new passkey, as a Mac does with its device key at
//!   `POST /v1/approvals/claim`. From there `approvals.rs` runs SYN-06.11 as
//!   for a Mac; the seal makes the browser's row.
//!
//! The routes of [`join`] are E20-S7's: a browser by the Recovery Kit, and a
//! known browser's claim of a code. Those of [`prf`] are E20-S9's: the blob
//! that keeps a browser's account secret under its passkey.
//!
//! All are served only with a web origin (WEB-02.1; `http.rs` answers
//! 404 without one). larsal-proto's `webauthn.rs` reads what the browser
//! sends; this module checks it: [`new_passkey`] is WebAuthn Level 3 section
//! 7.1 as WEB-03.5 says it, [`assertion`] section 7.2 as WEB-03.6 does, and
//! [`serves`] and [`recovery_serves`] are the one list of what a browser's
//! session and its recovery session may call.
//!
//! Guarantees: a challenge is used once, at the first request that names it,
//! whether that request passes or fails. A refused sign-in is 401 with one
//! body for every reason, after the same signature check whether or not the
//! passkey is known. The store keeps the passkey's public half and the
//! SHA-256 of a session's token (SYN-04.15), never client data, a signature
//! of a sign-in or a token.

use crate::Error;
use crate::accounts::{DECOY, bad_request, read_json};
use crate::approvals::{Done, answer, by_code, code_hash, conflict, unauthorized_approval};
use crate::auth::{Auth, token_hash, unauthorized};
use crate::blobs::Blobs;
use crate::http::{Body, blocking, error, failed, reply};
use crate::store::web::{self as rows, Browser, Passkey};
use crate::store::{self, Caller, Stage};
use hyper::body::Incoming;
use hyper::header::HeaderMap;
use hyper::{Response, StatusCode};
use larsal_crypto::{hash, random, sign};
use larsal_proto::approval::ApprovalClaimed;
use larsal_proto::limits::{CHALLENGE_SECONDS, SESSION_IDLE_SECONDS, WEB_SESSION_MAX_SECONDS};
use larsal_proto::messages::{Challenge, ErrorCode, Id, Session};
use larsal_proto::routes::Route;
use larsal_proto::webauthn::{
    self as wire, AuthenticatorData, BACKED_UP, BACKUP_ELIGIBLE, ClientData, USER_PRESENT,
    USER_VERIFIED, WebClaim, WebRegistrationChallenge, WebSession, WebSignIn,
};
use rusqlite::Connection;
use std::sync::Arc;

pub(crate) mod join;
pub(crate) mod prf;

/// The web origin (WEB-02.2), and the RP ID its passkeys are for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WebOrigin {
    /// As a browser writes it: no port when it is 443.
    origin: String,
    /// The SHA-256 of the RP ID, the origin's host (WEB-03.2).
    rp_id_hash: [u8; 32],
}

impl WebOrigin {
    /// Of a web origin `web::check` took: `https://`, a host name in lower
    /// case, and `:` and the port when it is not 443.
    ///
    /// # Errors
    /// It is another text.
    pub(crate) fn of(origin: &str) -> Result<Self, Error> {
        let host = origin
            .strip_prefix("https://")
            .and_then(|rest| rest.split(':').next())
            .filter(|host| !host.is_empty())
            .ok_or_else(|| Error::new("the web origin has no host"))?;
        let rp_id_hash = sha256(&[host.as_bytes()])?;
        Ok(Self {
            origin: origin.to_owned(),
            rp_id_hash,
        })
    }
}

fn sha256(parts: &[&[u8]]) -> Result<[u8; 32], Error> {
    <[u8; 32]>::try_from(hash::sha256(parts).expose())
        .map_err(|_| Error::new("a SHA-256 that is not 32 bytes"))
}

/// SYN-04.13 and SYN-06.11 step 5: whether the session of `caller` serves
/// `route`, judged by its device as it is at this request; every other route
/// answers it 403 and does nothing. A browser reads: its account's keys,
/// vaults and key-file parts; it replaces a vault it has read (WEB-04.11;
/// `vaults.rs` refuses a new one); it claims a code with the device it has
/// (SYN-06.17) and keeps its own PRF blob (SYN-06.18), which no Mac does. A
/// pending device, a Mac or a browser, reads
/// the keys and confirms its own request (`approvals.rs` checks that it is its
/// own); a pending Mac's answers on the two approval routes are theirs.
pub(crate) fn serves(caller: &Caller, route: Route) -> bool {
    use Route::{
        ApprovalDelete, ApprovalGet, KeyPartGet, KeysGet, SignOut, VaultGet, VaultPut, Vaults,
        WebClaimExisting, WebPrfGet, WebPrfPut,
    };
    match (caller.browser, caller.pending) {
        (false, false) => !matches!(route, WebClaimExisting | WebPrfPut | WebPrfGet),
        (false, true) => matches!(route, KeysGet | ApprovalGet(_) | ApprovalDelete(_)),
        (true, true) => matches!(route, KeysGet | ApprovalGet(_) | SignOut),
        (true, false) => matches!(
            route,
            KeysGet
                | ApprovalGet(_)
                | SignOut
                | Vaults
                | VaultGet(_)
                | VaultPut(_)
                | KeyPartGet(_)
                | WebClaimExisting
                | WebPrfPut
                | WebPrfGet
        ),
    }
}

/// SYN-06.16 step 3: whether a recovery session serves `route`. It is no
/// device's session: at every other route its token is an unknown one (401).
pub(crate) fn recovery_serves(route: Route) -> bool {
    use Route::{KeysGet, SignOut, WebRegistration, WebRegistrationChallenge};
    matches!(
        route,
        KeysGet | SignOut | WebRegistrationChallenge | WebRegistration
    )
}

/// What WEB-03.5 steps 7 to 17 and WEB-03.6 steps 10 to 18 both ask: the
/// call `kind`, the nonce, this server's page and no frame of another
/// origin, this server's RP ID, the user present and verified, and no
/// backup of a passkey that cannot have one.
fn ceremony(
    web: &WebOrigin,
    kind: &str,
    nonce: &[u8; 32],
    client: &ClientData,
    data: &AuthenticatorData,
) -> bool {
    client.kind == kind
        && client.challenge == *nonce
        && client.origin == web.origin
        && !client.framed
        && data.rp_id_hash == web.rp_id_hash
        && data.has(USER_PRESENT | USER_VERIFIED)
        && (data.has(BACKUP_ELIGIBLE) || !data.has(BACKED_UP))
}

/// Why a new passkey is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// 400: a check of WEB-03.5 failed.
    Check,
    /// 409: its credential id or its key is in use (step 26).
    Taken,
}

/// WEB-03.5 (section 7.1 steps 5 to 27): the checks of a new passkey, for
/// the one registration challenge open for `owner`, the approval's id
/// or the registration's. The challenge is used up whatever comes
/// of it; nothing else is written, and the caller stores the record.
pub(crate) fn new_passkey(
    db: &Connection,
    web: &WebOrigin,
    owner: &Id,
    client_data_json: &[u8],
    attestation_object: &[u8],
    credential_id: &[u8],
    now: u64,
) -> Result<Result<Passkey, Refused>, Error> {
    let client = ClientData::read(client_data_json).ok();
    let named = client.as_ref().map(|c| &c.challenge);
    let open = rows::take_registration(db, owner, named, now)?;
    let read = wire::attestation(attestation_object).ok();
    let (Some(client), Some(open), Some((data, credential))) = (client, open, read) else {
        return Ok(Err(Refused::Check));
    };
    if !ceremony(web, "webauthn.create", &open.nonce, &client, &data)
        || credential.id != credential_id
    {
        return Ok(Err(Refused::Check));
    }
    let passkey = Passkey {
        credential_id: credential.id,
        public_key: credential.public_key,
        user_handle: open.user_handle,
        sign_count: data.sign_count,
        backup_eligible: data.has(BACKUP_ELIGIBLE),
        backed_up: data.has(BACKED_UP),
    };
    Ok(if rows::passkey_taken(db, &passkey)? {
        Err(Refused::Taken)
    } else {
        Ok(passkey)
    })
}

/// WEB-03.6 (section 7.2 steps 6 to 24): the checks of a passkey's sign-in.
/// The browser when all of them pass, its sign count, backup state and
/// `last_seen` then stored; `None`, with nothing changed, when one fails.
/// The nonce is used up whatever comes of it.
pub(crate) fn assertion(
    db: &Connection,
    web: &WebOrigin,
    record: &WebSignIn,
    now: u64,
) -> Result<Option<Browser>, Error> {
    let open = rows::take_sign_in(db, &record.nonce, now)?;
    let found = rows::browser(db, &record.credential_id)?;
    // The signature is checked first, with the decoy for a passkey nobody
    // has, so the time of a refusal does not tell whether it is known.
    let key = found.as_ref().map_or(&DECOY, |b| &b.passkey.public_key);
    let client_hash = sha256(&[&record.client_data_json])?;
    let signed = [&record.authenticator_data[..], &client_hash].concat();
    let verified = sign::p256_verify(key, &signed, &record.signature).is_ok();
    let (Some(browser), Ok(client), Ok(data)) = (
        found,
        ClientData::read(&record.client_data_json),
        AuthenticatorData::read(&record.authenticator_data),
    ) else {
        return Ok(None);
    };
    let known = &browser.passkey;
    // Step 22: a synced passkey counts nothing; any other count must grow,
    // or the authenticator may have been cloned.
    let counted =
        (known.sign_count, data.sign_count) == (0, 0) || data.sign_count > known.sign_count;
    let passed = open
        && verified
        && record.user_handle == Some(known.user_handle)
        && ceremony(web, "webauthn.get", &record.nonce, &client, &data)
        && data.has(BACKUP_ELIGIBLE) == known.backup_eligible
        && counted;
    if !passed {
        return Ok(None);
    }
    let backed_up = data.has(BACKED_UP);
    rows::signed_in(db, &browser.device, data.sign_count, backed_up, now)?;
    Ok(Some(browser))
}

/// `N` bytes from larsal-crypto's random source.
fn draw<const N: usize>() -> Result<[u8; N], Error> {
    let mut out = [0; N];
    random::fill(&mut out).map_err(|e| Error::new(format!("cannot draw a challenge: {e}")))?;
    Ok(out)
}

/// With no web origin there is no web vault: as an unknown path.
fn not_served() -> Response<Body> {
    error(StatusCode::NOT_FOUND, ErrorCode::NotFound)
}

/// `POST /v1/web/signin/challenge` (WEB-03.4): 32 random bytes, valid
/// [`CHALLENGE_SECONDS`], for anyone and bound to no device: the user picks
/// the passkey, so only the assertion names the browser.
pub(crate) async fn challenge(blobs: &Arc<Blobs>, auth: &Auth) -> Response<Body> {
    let (b, now) = (blobs.clone(), auth.now());
    let expires = now.saturating_add(CHALLENGE_SECONDS);
    let opened = blocking(move || {
        let nonce = draw()?;
        b.store(|db| rows::open_challenge(db, &nonce, None, expires, now))?;
        Ok(Challenge { nonce, expires })
    });
    match opened.await {
        Ok(challenge) => reply(StatusCode::OK, challenge.to_json()),
        Err(e) => failed(&e),
    }
}

/// `POST /v1/web/signin` (WEB-03.6, WEB-03.7): the requests past their 15
/// minutes end first, as at SYN-04.4's sign-in; then the checks of
/// [`assertion`], then a session, stored as the SHA-256 of its token. Any
/// failed check: 401, one body for every reason.
pub(crate) async fn sign_in(
    body: &mut Incoming,
    blobs: &Arc<Blobs>,
    auth: &Auth,
) -> Response<Body> {
    let Some(web) = auth.web.clone() else {
        return not_served();
    };
    let Some(record) = read_json(body).await.and_then(|b| WebSignIn::read(&b).ok()) else {
        return bad_request();
    };
    let (b, now) = (blobs.clone(), auth.now());
    let passed = blocking(move || {
        b.store(|db| {
            store::sweep(db, now)?;
            let Some(browser) = assertion(db, &web, &record, now)? else {
                return Ok(None);
            };
            let token =
                random::bytes(32).map_err(|e| Error::new(format!("cannot draw a token: {e}")))?;
            store::open_session(db, &token_hash(token.expose())?, &browser.device, now)?;
            Ok(Some(WebSession {
                session: Session {
                    token,
                    idle_seconds: SESSION_IDLE_SECONDS,
                    expires: now.saturating_add(WEB_SESSION_MAX_SECONDS),
                },
                device_id: browser.device,
                account_id: browser.account,
                public_key: browser.passkey.public_key,
            }))
        })
    });
    match passed.await {
        Ok(Some(session)) => reply(StatusCode::OK, session.to_json()),
        Ok(None) => unauthorized(),
        Err(e) => failed(&e),
    }
}

/// `POST /v1/web/approvals/challenge` (WEB-03.4, SYN-06.15 step 2): a
/// challenge and 64 random bytes for the new passkey's user handle, bound
/// to the request of the code, in place of one asked before. They end with
/// the request. 401 for a code that names no live request; 409 (the request
/// ends) once it is claimed.
pub(crate) async fn approval_challenge(
    headers: &HeaderMap,
    blobs: &Arc<Blobs>,
    auth: &Auth,
) -> Response<Body> {
    let Some(hash) = code_hash(headers) else {
        return unauthorized_approval();
    };
    let (b, now) = (blobs.clone(), auth.now());
    let opened = blocking(move || {
        let (challenge, user_handle) = (draw()?, draw()?);
        b.store(|db| {
            let Some(row) = by_code(db, &hash, now)? else {
                return Ok(Done::Refused);
            };
            if row.stage != Stage::Open {
                return conflict(db, &row.id);
            }
            let expires = now.saturating_add(CHALLENGE_SECONDS).min(row.state.expires);
            let registration = Some((&row.id, &user_handle));
            rows::open_challenge(db, &challenge, registration, expires, now)?;
            let record = WebRegistrationChallenge {
                id: row.id,
                account_id: row.account,
                challenge,
                user_handle,
                expires,
            };
            Ok(Done::Reply(StatusCode::OK, record.to_json()))
        })
    });
    answer(opened.await)
}

/// `POST /v1/web/approvals/claim` (WEB-03.5, SYN-06.15 step 2): the claim of
/// the code's request by a browser, whose new passkey's public key is N's
/// device public key from here on; 201 as a Mac's claim. 401 for a code
/// that names no live request; 409 (the request ends) when it is claimed
/// already. A passkey [`new_passkey`] refuses gets 400, or 409 when it is
/// registered already: nothing is stored and the request stays open, so the
/// page may ask for another challenge.
pub(crate) async fn approval_claim(
    headers: &HeaderMap,
    body: &mut Incoming,
    blobs: &Arc<Blobs>,
    auth: &Auth,
) -> Response<Body> {
    let Some(web) = auth.web.clone() else {
        return not_served();
    };
    let Some(hash) = code_hash(headers) else {
        return unauthorized_approval();
    };
    let Some(record) = read_json(body).await.and_then(|b| WebClaim::read(&b).ok()) else {
        return bad_request();
    };
    let (b, now) = (blobs.clone(), auth.now());
    let claimed = blocking(move || {
        b.store(|db| {
            let Some(row) = by_code(db, &hash, now)? else {
                return Ok(Done::Refused);
            };
            if row.stage != Stage::Open {
                return conflict(db, &row.id);
            }
            let passkey = match new_passkey(
                db,
                &web,
                &row.id,
                &record.client_data_json,
                &record.attestation_object,
                &record.credential_id,
                now,
            )? {
                Ok(passkey) => passkey,
                Err(Refused::Check) => {
                    let code = ErrorCode::BadRequest;
                    return Ok(Done::Reply(StatusCode::BAD_REQUEST, code.body()));
                }
                // The request does not end: not `conflict`.
                Err(Refused::Taken) => return Ok(Done::Conflict),
            };
            if !rows::claim_approval(db, &row.id, &passkey, &record.device_name)? {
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

/// Tests only (`TestSeams::open_challenge`): opens the challenge `nonce` as
/// the challenge routes do with one they draw.
#[cfg(any(test, feature = "test-seams"))]
pub(crate) fn open_challenge(
    blobs: &Blobs,
    auth: &Auth,
    nonce: &[u8; 32],
    registration: Option<(Id, [u8; 64])>,
) -> Result<(), Error> {
    let now = auth.now();
    let expires = now.saturating_add(CHALLENGE_SECONDS);
    let registration = registration.as_ref().map(|(id, handle)| (id, handle));
    blobs.store(|db| rows::open_challenge(db, nonce, registration, expires, now))
}

#[cfg(test)]
mod tests {
    use super::*;
    use larsal_proto::messages::{AccountId, DeviceId};

    /// WEB-03.2: the RP ID is the web origin's host.
    #[test]
    fn web03_2_rp_id_is_the_host_of_the_web_origin() {
        let with_port = WebOrigin::of("https://site-a.test:8443").unwrap();
        let without = WebOrigin::of("https://site-a.test").unwrap();
        // SHA-256 of "site-a.test", made with another program.
        let want = "b2c062755d50045686140491e3fee16caf28881bf1b4ee15a837c5526787cf63";
        let hex: String = with_port
            .rp_id_hash
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(hex, want);
        assert_eq!(with_port.rp_id_hash, without.rp_id_hash);
        assert_eq!(with_port.origin, "https://site-a.test:8443");
        assert!(WebOrigin::of("http://site-a.test").is_err());
        assert!(WebOrigin::of("https://:8443").is_err());
    }

    /// SYN-04.13, SYN-06.11 step 5: every route with a session, for an
    /// active and a pending browser and a pending Mac; an active Mac has all
    /// but the three that are a browser's alone.
    #[test]
    fn syn04_13_routes_of_each_session() {
        let id = Id::from_bytes([1; 16]);
        let caller = |browser, pending| Caller {
            account: AccountId::from_bytes([2; 16]),
            device: DeviceId::from_bytes([3; 16]),
            session: [4; 32],
            pending,
            browser,
        };
        let (active, pending) = (caller(true, false), caller(true, true));
        let (mac, new_mac) = (caller(false, false), caller(false, true));
        // The route, then who may call it: browser, pending browser, pending Mac.
        for (route, want) in [
            (Route::KeysGet, [true, true, true]),
            (Route::ApprovalGet(id), [true, true, true]),
            (Route::SignOut, [true, true, false]),
            (Route::Vaults, [true, false, false]),
            (Route::VaultGet(id), [true, false, false]),
            (Route::KeyPartGet(id), [true, false, false]),
            (Route::ApprovalDelete(id), [false, false, true]),
            (Route::Devices, [false; 3]),
            (Route::DeviceDelete(id), [false; 3]),
            (Route::SignOutEverywhere, [false; 3]),
            (Route::VaultPut(id), [true, false, false]),
            (Route::KeysPut, [false; 3]),
            (Route::KeyPartPut(id), [false; 3]),
            (Route::Approvals, [false; 3]),
            (Route::ApprovalKeys(id), [false; 3]),
            (Route::ApprovalSeal(id), [false; 3]),
            (Route::GroupCreate, [false; 3]),
            (Route::Groups, [false; 3]),
            (Route::GroupEntries(id, 1), [false; 3]),
            (Route::GroupAppend(id), [false; 3]),
            (Route::WebClaimExisting, [true, false, false]),
            (Route::WebPrfPut, [true, false, false]),
            (Route::WebPrfGet, [true, false, false]),
        ] {
            let got = [&active, &pending, &new_mac].map(|c| serves(c, route));
            assert_eq!(got, want, "{route:?}");
            assert_eq!(serves(&mac, route), !route.name().starts_with("web_"));
        }
    }

    /// E20-S7 round 2 (C1 F1), SYN-06.16 step 3, SYN-06.17: E20-S7's four
    /// routes for each session, and the routes of a recovery session, which
    /// is no device's: the routes above and all others but its four are
    /// none of its. Three of the four take no device's session, so `serves`
    /// is never asked for them.
    #[test]
    fn syn06_16_syn06_17_the_four_routes_and_a_recovery_session() {
        let id = Id::from_bytes([1; 16]);
        let caller = |browser, pending| Caller {
            account: AccountId::from_bytes([2; 16]),
            device: DeviceId::from_bytes([3; 16]),
            session: [4; 32],
            pending,
            browser,
        };
        // Browser, pending browser, pending Mac, Mac.
        let callers = [(true, false), (true, true), (false, true), (false, false)];
        let callers = callers.map(|(browser, pending)| caller(browser, pending));
        let claims = callers
            .each_ref()
            .map(|c| serves(c, Route::WebClaimExisting));
        assert_eq!(claims, [true, false, false, false]);
        assert!(Route::WebClaimExisting.needs_session());
        for route in [
            Route::WebRecoverySignIn,
            Route::WebRegistrationChallenge,
            Route::WebRegistration,
        ] {
            assert!(!route.needs_session(), "{route:?}");
        }
        let its_own = [
            Route::KeysGet,
            Route::SignOut,
            Route::WebRegistrationChallenge,
            Route::WebRegistration,
        ];
        for route in its_own {
            assert!(recovery_serves(route), "{route:?}");
        }
        for route in [
            Route::Health,
            Route::Vaults,
            Route::VaultGet(id),
            Route::VaultPut(id),
            Route::Accounts,
            Route::Challenge,
            Route::SignIn,
            Route::DeviceDelete(id),
            Route::Devices,
            Route::SignOutEverywhere,
            Route::KeysPut,
            Route::KeyPartPut(id),
            Route::KeyPartGet(id),
            Route::RecoveryChallenge,
            Route::RecoverySignIn,
            Route::Approvals,
            Route::ApprovalClaim,
            Route::ApprovalGet(id),
            Route::ApprovalCommit(id),
            Route::ApprovalKeys(id),
            Route::ApprovalReveal(id),
            Route::ApprovalSeal(id),
            Route::ApprovalDelete(id),
            Route::GroupCreate,
            Route::Groups,
            Route::GroupEntries(id, 1),
            Route::GroupAppend(id),
            Route::WebChallenge,
            Route::WebSignIn,
            Route::WebApprovalChallenge,
            Route::WebApprovalClaim,
            Route::WebClaimExisting,
            Route::WebRecoverySignIn,
        ] {
            assert!(!recovery_serves(route), "{route:?}");
        }
    }
}

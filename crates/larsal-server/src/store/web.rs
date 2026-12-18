//! The rows of a browser (E20-S5; SYN-02.3, WEB-03): the web vault's two
//! kinds of challenge, the passkey an open claim holds in its approval's
//! row, the browser's device, the recovery sessions of E20-S7 (SYN-06.16)
//! and the PRF blob of E20-S9 (SYN-06.18).
//!
//! Guarantees: a passkey is kept as its public key, its credential id, its
//! user handle, its sign count and its two backup flags, and nothing else
//! of it (SYN-04.15); a browser's row is made only by the seal of its
//! request ([`super::seal_approval`]) or by its registration ([`register`]).
//! A recovery session is kept as the SHA-256 of its token; it is no device's,
//! and its end never moves.

use super::{
    Draw, Kind, NOT_PENDING, Stage, at, failed, fresh_id, insert_device, minute, number, step,
    sweep_in,
};
use crate::Error;
use larsal_proto::messages::{AccountId, BrowserProof, DeviceId, DeviceKind, Id};
use larsal_proto::prf::PrfBlob;
use rusqlite::{Connection, OptionalExtension, Row, ToSql, TransactionBehavior, params};

/// The kind of a device that is a browser; a Mac's is 0 (SYN-02.3).
pub(crate) const BROWSER: i64 = 1;

/// A passkey as the server keeps it (WEB-03.5 step 27).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Passkey {
    pub(crate) credential_id: Vec<u8>,
    /// 65 SEC1 bytes of a point on P-256.
    pub(crate) public_key: [u8; 65],
    /// The 64 bytes the server drew for this passkey (WEB-03.3).
    pub(crate) user_handle: [u8; 64],
    pub(crate) sign_count: u32,
    /// BE and BS: the passkey may be, and is, backed up (WEB-03.15).
    pub(crate) backup_eligible: bool,
    pub(crate) backed_up: bool,
}

/// A new passkey's challenge, taken from the store (WEB-03.4).
pub(crate) struct Registration {
    pub(crate) nonce: [u8; 32],
    /// The user handle drawn with it.
    pub(crate) user_handle: [u8; 64],
}

/// A recovery session (SYN-06.16 step 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Recovery {
    /// The SHA-256 of its token, the row's key.
    pub(crate) hash: [u8; 32],
    pub(crate) account: AccountId,
    /// What its passkey's challenge is bound to and its device signature
    /// covers; used once.
    pub(crate) registration: Id,
    /// The first second at which it has ended.
    pub(crate) expires: u64,
}

/// A browser's device row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Browser {
    pub(crate) device: DeviceId,
    pub(crate) account: AccountId,
    pub(crate) passkey: Passkey,
}

/// WEB-03.4: deletes every expired challenge, then stores `nonce` until
/// `expires`: a sign-in's (kind 2), bound to nobody, or with `registration`
/// a new passkey's (kind 3), bound to that approval's id, with the user
/// handle drawn for it, in place of the one open for the same id.
pub(crate) fn open_challenge(
    db: &mut Connection,
    nonce: &[u8; 32],
    registration: Option<(&Id, &[u8; 64])>,
    expires: u64,
    now: u64,
) -> Result<(), Error> {
    let kind = match registration {
        Some(_) => Kind::WebRegistration,
        None => Kind::WebSignIn,
    };
    let (owner, handle) = registration.map(|(id, h)| (id.as_bytes(), h)).unzip();
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(failed)?;
    tx.execute(
        "DELETE FROM challenges WHERE expires <= ?1 OR (kind = ?2 AND device = ?3)",
        params![at(now)?, kind as i64, owner],
    )
    .map_err(failed)?;
    tx.execute(
        "INSERT INTO challenges (nonce, user_handle, device, expires, kind) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![nonce, handle, owner, at(expires)?, kind as i64],
    )
    .map_err(failed)?;
    tx.commit().map_err(failed)
}

/// WEB-03.4's one use of a sign-in challenge: the nonce goes, of whatever
/// kind it is; true when it was an open sign-in's.
pub(crate) fn take_sign_in(db: &Connection, nonce: &[u8; 32], now: u64) -> Result<bool, Error> {
    let row: Option<(i64, i64)> = db
        .query_row(
            "DELETE FROM challenges WHERE nonce = ?1 RETURNING kind, expires",
            [nonce],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(failed)?;
    let now = at(now)?;
    Ok(row.is_some_and(|(kind, expires)| kind == Kind::WebSignIn as i64 && now < expires))
}

/// WEB-03.4's one use of a registration challenge: the one of `owner` goes,
/// and so does the nonce the client data names, of whatever kind it is.
/// `None` when none was open.
pub(crate) fn take_registration(
    db: &Connection,
    owner: &Id,
    named: Option<&[u8; 32]>,
    now: u64,
) -> Result<Option<Registration>, Error> {
    let row: Option<(Registration, i64)> = db
        .query_row(
            "DELETE FROM challenges WHERE device = ?1 AND kind = ?2 \
             RETURNING nonce, user_handle, expires",
            params![owner.as_bytes(), Kind::WebRegistration as i64],
            |r| {
                let open = Registration {
                    nonce: r.get(0)?,
                    user_handle: r.get(1)?,
                };
                Ok((open, r.get(2)?))
            },
        )
        .optional()
        .map_err(failed)?;
    db.execute("DELETE FROM challenges WHERE nonce = ?1", [named])
        .map_err(failed)?;
    let now = at(now)?;
    Ok(row
        .filter(|(_, expires)| now < *expires)
        .map(|(open, _)| open))
}

/// WEB-03.5 step 26: whether a device, pending or not, or an open claim has
/// this credential id, or a device this public key.
pub(crate) fn passkey_taken(db: &Connection, passkey: &Passkey) -> Result<bool, Error> {
    db.query_row(
        "SELECT EXISTS (SELECT 1 FROM devices WHERE credential_id = ?1 OR public_key = ?2) \
         OR EXISTS (SELECT 1 FROM approvals WHERE credential_id = ?1)",
        params![passkey.credential_id, passkey.public_key],
        |r| r.get(0),
    )
    .map_err(failed)
}

/// SYN-06.15 step 2, as [`super::claim_approval`]: the browser's claim, with
/// its passkey kept in the request's row until the seal.
pub(crate) fn claim_approval(
    db: &Connection,
    id: &Id,
    passkey: &Passkey,
    name: &str,
) -> Result<bool, Error> {
    step(
        db,
        id,
        Stage::Open,
        "device_public_key = ?2, device_name = ?3, credential_id = ?4, user_handle = ?5, \
         sign_count = ?6, backup_eligible = ?7, backup_state = ?8",
        &[
            &passkey.public_key,
            &name,
            &passkey.credential_id,
            &passkey.user_handle,
            &passkey.sign_count,
            &passkey.backup_eligible,
            &passkey.backed_up,
        ],
    )
}

/// SYN-06.15 step 3, within the seal's transaction: when a browser claimed
/// request `id`, the new `device` row becomes the browser's, with the passkey
/// of the claim, the identity key's `signature` that approved it and the
/// request's id, which that signature covers (SYN-06.19). A Mac's row stays
/// as it is.
pub(super) fn adopt(
    db: &Connection,
    id: &Id,
    device: &DeviceId,
    signature: &[u8],
) -> Result<(), Error> {
    db.execute(
        "UPDATE devices SET kind = ?1, credential_id = a.credential_id, \
         user_handle = a.user_handle, sign_count = a.sign_count, \
         backup_eligible = a.backup_eligible, backup_state = a.backup_state, \
         device_signature = ?2, signed_id = a.id \
         FROM approvals AS a \
         WHERE devices.id = ?3 AND a.id = ?4 AND a.credential_id IS NOT NULL",
        params![BROWSER, signature, device.as_bytes(), id.as_bytes()],
    )
    .map_err(failed)
    .map(drop)
}

/// WEB-03.6 step 6: the browser whose passkey has this credential id, also
/// one whose request is still open; a revoked one has no row.
pub(crate) fn browser(db: &Connection, credential_id: &[u8]) -> Result<Option<Browser>, Error> {
    db.query_row(
        "SELECT id, account, credential_id, public_key, user_handle, sign_count, \
         backup_eligible, backup_state FROM devices WHERE credential_id = ?1 AND kind = ?2",
        params![credential_id, BROWSER],
        |r| {
            Ok(Browser {
                device: DeviceId::from_bytes(r.get(0)?),
                account: AccountId::from_bytes(r.get(1)?),
                passkey: Passkey {
                    credential_id: r.get(2)?,
                    public_key: r.get(3)?,
                    user_handle: r.get(4)?,
                    sign_count: r.get(5)?,
                    backup_eligible: r.get(6)?,
                    backed_up: r.get(7)?,
                },
            })
        },
    )
    .optional()
    .map_err(failed)
}

/// WEB-03.6 steps 24 and 25: what a passed sign-in of `device` changes: its
/// sign count, its backup state and `last_seen` (to the minute).
pub(crate) fn signed_in(
    db: &Connection,
    device: &DeviceId,
    sign_count: u32,
    backed_up: bool,
    now: u64,
) -> Result<(), Error> {
    db.execute(
        "UPDATE devices SET sign_count = ?2, backup_state = ?3, last_seen = ?4 WHERE id = ?1",
        params![device.as_bytes(), sign_count, backed_up, at(minute(now))?],
    )
    .map_err(failed)
    .map(drop)
}

/// SYN-06.18: keeps the PRF blob of `device`, in place of the one before.
/// False when no such device is left. Only an active browser's row keeps
/// one: a Mac's and a pending browser's are left as they are, whatever the
/// routes let through.
pub(crate) fn keep_prf(
    db: &Connection,
    device: &DeviceId,
    record: &PrfBlob,
) -> Result<bool, Error> {
    db.execute(
        &format!("UPDATE devices SET prf_blob = ?2 WHERE id = ?1 AND kind = ?3 AND {NOT_PENDING}"),
        params![device.as_bytes(), record.blob, BROWSER],
    )
    .map(|rows| rows == 1)
    .map_err(failed)
}

/// The PRF blob kept for `device`, if any, when it is an active browser's.
pub(crate) fn prf(db: &Connection, device: &DeviceId) -> Result<Option<PrfBlob>, Error> {
    db.query_row(
        &format!(
            "SELECT prf_blob FROM devices WHERE id = ?1 AND kind = ?2 AND {NOT_PENDING} \
             AND prf_blob IS NOT NULL"
        ),
        params![device.as_bytes(), BROWSER],
        |r| r.get(0).map(|blob| PrfBlob { blob }),
    )
    .optional()
    .map_err(failed)
}

/// SYN-06.17: the claim of request `id` by a browser that has its `device`
/// already: its key and its name, as [`super::claim_approval`], and the
/// device, so that the seal makes no row. A revoked device takes the request
/// with it (`ON DELETE CASCADE`).
pub(crate) fn claim_by_session(db: &Connection, id: &Id, device: &DeviceId) -> Result<bool, Error> {
    step(
        db,
        id,
        Stage::Open,
        "claimant = ?2, device_public_key = (SELECT public_key FROM devices WHERE id = ?2), \
         device_name = (SELECT name FROM devices WHERE id = ?2)",
        &[device.as_bytes()],
    )
}

/// Whether a browser claimed request `id` with its own session.
pub(super) fn claimed_by_session(db: &Connection, id: &Id) -> Result<bool, Error> {
    db.query_row(
        "SELECT EXISTS (SELECT 1 FROM approvals WHERE id = ?1 AND claimant IS NOT NULL)",
        [id.as_bytes()],
        |r| r.get(0),
    )
    .map_err(failed)
}

/// SYN-04.14: what the list says a device is, from the columns 4 to 7 of its
/// query.
pub(super) fn kind(r: &Row<'_>) -> rusqlite::Result<DeviceKind> {
    if r.get::<_, i64>(4)? != BROWSER {
        return Ok(DeviceKind::Mac);
    }
    let public_key = r.get(5)?;
    let signed = r
        .get::<_, Option<Vec<u8>>>(6)?
        .zip(r.get::<_, Option<[u8; 16]>>(7)?);
    Ok(DeviceKind::Browser(signed.map(
        |(device_signature, signed_id)| BrowserProof {
            public_key,
            device_signature,
            signed_id: Id::from_bytes(signed_id),
        },
    )))
}

/// SYN-06.16 step 2: opens a recovery session of `account` until `expires`
/// and gives its registration id. No `devices` row is made.
pub(crate) fn open_recovery(
    db: &mut Connection,
    hash: &[u8; 32],
    account: &AccountId,
    draw: Draw<'_>,
    expires: u64,
    now: u64,
) -> Result<Id, Error> {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(failed)?;
    sweep_in(&tx, now)?;
    let registration = fresh_id(&tx, draw)?;
    tx.execute(
        "INSERT INTO recovery_sessions (hash, account, registration, expires) \
         VALUES (?1, ?2, ?3, ?4)",
        params![
            hash,
            account.as_bytes(),
            registration.as_bytes(),
            at(expires)?
        ],
    )
    .map_err(failed)?;
    tx.commit().map_err(failed)?;
    Ok(registration)
}

/// The recovery session stored under `hash`, if it is live on the clock
/// `now`. Its use changes nothing: it ends when it was to end.
pub(crate) fn recovery(
    db: &Connection,
    hash: &[u8; 32],
    now: u64,
) -> Result<Option<Recovery>, Error> {
    db.query_row(
        "SELECT account, registration, expires FROM recovery_sessions \
         WHERE hash = ?1 AND expires > ?2",
        params![hash, at(now)?],
        |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)?)),
    )
    .optional()
    .map_err(failed)?
    .map(|(account, registration, expires)| {
        Ok(Recovery {
            hash: *hash,
            account: AccountId::from_bytes(account),
            registration: Id::from_bytes(registration),
            expires: number(expires)?,
        })
    })
    .transpose()
}

/// Ends the recovery sessions that `which` picks, a condition with `value` as
/// `?1`, each with the challenge open for its registration (WEB-03.4).
pub(super) fn end_recoveries(db: &Connection, which: &str, value: impl ToSql) -> Result<(), Error> {
    db.execute(
        &format!(
            "DELETE FROM challenges WHERE device IN \
             (SELECT registration FROM recovery_sessions WHERE {which})"
        ),
        [&value],
    )
    .map_err(failed)?;
    db.execute(
        &format!("DELETE FROM recovery_sessions WHERE {which}"),
        [&value],
    )
    .map_err(failed)
    .map(drop)
}

/// The end of one recovery session: signed out, refused or registered. Its
/// registration id is used up with it.
pub(crate) fn end_recovery(db: &mut Connection, session: &Recovery) -> Result<(), Error> {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(failed)?;
    end_recoveries(&tx, "hash = ?1", session.hash)?;
    tx.commit().map_err(failed)
}

/// SYN-06.16 step 5, in one transaction: the browser's row, active, with its
/// passkey, the identity key's `signature` and the registration id it covers;
/// and the end of its recovery session. False, with nothing changed, when the
/// key is registered already.
pub(crate) fn register(
    db: &mut Connection,
    session: &Recovery,
    device: &DeviceId,
    passkey: &Passkey,
    name: &str,
    signature: &[u8],
    now: u64,
) -> Result<bool, Error> {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(failed)?;
    let key = &passkey.public_key;
    if !insert_device(&tx, &session.account, device, key, name, now)? {
        return Ok(false);
    }
    tx.execute(
        "UPDATE devices SET kind = ?2, credential_id = ?3, user_handle = ?4, sign_count = ?5, \
         backup_eligible = ?6, backup_state = ?7, device_signature = ?8, signed_id = ?9 \
         WHERE id = ?1",
        params![
            device.as_bytes(),
            BROWSER,
            passkey.credential_id,
            passkey.user_handle,
            passkey.sign_count,
            passkey.backup_eligible,
            passkey.backed_up,
            signature,
            session.registration.as_bytes()
        ],
    )
    .map_err(failed)?;
    end_recoveries(&tx, "hash = ?1", session.hash)?;
    tx.commit().map_err(failed)?;
    Ok(true)
}

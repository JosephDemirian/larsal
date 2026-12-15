//! The rows of a browser (E20-S5; SYN-02.3, WEB-03): the web vault's two
//! kinds of challenge, the passkey an open claim holds in its approval's
//! row, and the browser's device.
//!
//! Guarantees: a passkey is kept as its public key, its credential id, its
//! user handle, its sign count and its two backup flags, and nothing else
//! of it (SYN-04.15); a browser's row is made only by the seal of its
//! request ([`super::seal_approval`]).

use super::{Kind, Stage, at, failed, minute, step};
use crate::Error;
use larsal_proto::messages::{AccountId, DeviceId, Id};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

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

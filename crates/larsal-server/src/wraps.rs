//! The wrap routes (E18-S3; SHR-01.12, SHR-01.17, LD-674 (a)): `PUT` and
//! `DELETE /v1/groups/{group_id}/vaults/{vault_id}/wraps/{epoch}/{member_id}`,
//! `GET /v1/groups/{group_id}/wraps` and `GET …/wraps/missing`.
//!
//! The server keeps each wrap record as sent, per group, vault, epoch and
//! reader (the `group_wraps` rows), of the vault's current and previous
//! epoch only: a PUT for epoch `e` deletes that vault's rows below `e − 1`,
//! in its own transaction. It never opens a wrap and checks no signature on
//! it (clients do, SHR-01.10). It refuses a record of another suite than
//! CRY-05.4's hybrid `[25722, 1, 3]` before the store is asked (400), and
//! relays only records of that suite (LD-674 (a)). Every right of a write
//! comes from the state its stored list gives at its head (SHR-02.6, the
//! clients' own code); a read takes the caller's membership from the member
//! index (R2-5). An account the list never named gets 404 on every path, as
//! an unknown group does; a former member 403 (SHR-04.5).
//!
//! - `PUT`: 403 when the caller may not manage the vault, the recipient may
//!   not read it, or `epoch` is not the vault's current epoch; else the
//!   record replaces any of that path: 204.
//! - `DELETE`: for the recipient only (403 for another `member_id`); 204,
//!   also when there was nothing to delete.
//! - `GET …/wraps`: this account's wraps, at most [`MAX_WRAPS_REPLY`]
//!   (SHR-01.17).
//! - `GET …/wraps/missing`: for a manager of a vault only (403 otherwise):
//!   each reader of each vault it manages with no wrap of the current epoch.
//!
//! Guarantees: the rows hold ids, epochs and the records as sent (HPKE
//! ciphertexts and public values): no key in plain, as the server holds
//! none; a refused request stores nothing.

use crate::Error;
use crate::accounts::{bad_request, read_json};
use crate::blobs::Blobs;
use crate::groups::{FORBIDDEN, NOT_FOUND, Refused, answer, membership, outsider, stored};
use crate::http::{Body, blocking, failed, reply};
use hyper::body::Incoming;
use hyper::{Response, StatusCode};
use larsal_crypto::wrap_record::SUITE;
use larsal_proto::limits::MAX_WRAPS_REPLY;
use larsal_proto::members::{Family, Policy};
use larsal_proto::messages::{AccountId, Id, VaultId};
use larsal_proto::share::{self, MissingItem, missing_reply, wraps_reply};
use rusqlite::{Connection, TransactionBehavior, params};
use std::sync::Arc;

fn sql(e: rusqlite::Error) -> Error {
    Error::new(format!("the store failed: {e}"))
}

fn integer(n: u64) -> Result<i64, Error> {
    i64::try_from(n).map_err(|_| Error::new("an epoch over i64"))
}

/// One wrap path: group, vault, epoch, recipient.
pub(crate) type Path = (Id, VaultId, u64, AccountId);

fn done(r: Result<Result<Vec<u8>, Refused>, Error>, ok: StatusCode) -> Response<Body> {
    match r {
        Ok(Ok(body)) => reply(ok, body),
        Ok(Err(refused)) => answer(refused),
        Err(e) => failed(&e),
    }
}

/// `PUT …/wraps/{epoch}/{member_id}`.
pub(crate) async fn put(
    body: &mut Incoming,
    path: Path,
    account: AccountId,
    blobs: &Arc<Blobs>,
) -> Response<Body> {
    let Some(record) = read_json(body)
        .await
        .and_then(|b| larsal_proto::wrap::read(&b).ok())
    else {
        return bad_request();
    };
    // LD-674 (a): a classical or unknown suite is never stored.
    if record.suite != SUITE {
        return bad_request();
    }
    let bytes = larsal_proto::wrap::to_json(&record);
    let b = blobs.clone();
    let r = blocking(move || b.store(|db| put_tx(db, path, &account, &bytes))).await;
    done(r, StatusCode::NO_CONTENT)
}

pub(crate) fn put_tx(
    db: &mut Connection,
    (group, vault, epoch, member): Path,
    account: &AccountId,
    record: &[u8],
) -> Result<Result<Vec<u8>, Refused>, Error> {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sql)?;
    let Some(state) = stored(&tx, &group)? else {
        return Ok(Err(NOT_FOUND));
    };
    if !state.members.contains_key(account) {
        return Ok(Err(if state.former(account).is_some() {
            FORBIDDEN
        } else {
            NOT_FOUND
        }));
    }
    let current = state
        .vaults
        .get(&vault)
        .map(larsal_proto::members::Vault::epoch);
    if !share::may_manage(&state, account, &vault)
        || !Family.may_read(&state, &member, &vault)
        || current != Some(epoch)
    {
        return Ok(Err(FORBIDDEN));
    }
    tx.execute(
        "INSERT OR REPLACE INTO group_wraps (group_id, vault_id, epoch, member_id, record) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            group.as_bytes(),
            vault.as_bytes(),
            integer(epoch)?,
            member.as_bytes(),
            record
        ],
    )
    .map_err(sql)?;
    // SHR-01.12: the current and the previous epoch only.
    tx.execute(
        "DELETE FROM group_wraps WHERE group_id = ?1 AND vault_id = ?2 AND epoch < ?3",
        params![
            group.as_bytes(),
            vault.as_bytes(),
            integer(epoch.saturating_sub(1))?
        ],
    )
    .map_err(sql)?;
    tx.commit().map_err(sql)?;
    Ok(Ok(Vec::new()))
}

/// `DELETE …/wraps/{epoch}/{member_id}`.
pub(crate) async fn delete(path: Path, account: AccountId, blobs: &Arc<Blobs>) -> Response<Body> {
    let b = blobs.clone();
    let r = blocking(move || b.store(|db| delete_in(db, path, &account))).await;
    done(r, StatusCode::NO_CONTENT)
}

pub(crate) fn delete_in(
    db: &Connection,
    (group, vault, epoch, member): Path,
    account: &AccountId,
) -> Result<Result<Vec<u8>, Refused>, Error> {
    if let Some(r) = outsider(membership(db, &group, account)?) {
        return Ok(Err(r));
    }
    if member != *account {
        return Ok(Err(FORBIDDEN));
    }
    // No row is of an epoch SQLite's integers do not hold.
    let Ok(epoch) = integer(epoch) else {
        return Ok(Ok(Vec::new()));
    };
    db.execute(
        "DELETE FROM group_wraps WHERE group_id = ?1 AND vault_id = ?2 AND epoch = ?3 \
         AND member_id = ?4",
        params![group.as_bytes(), vault.as_bytes(), epoch, member.as_bytes()],
    )
    .map_err(sql)?;
    Ok(Ok(Vec::new()))
}

/// `GET /v1/groups/{group_id}/wraps`.
pub(crate) async fn list(group: Id, account: AccountId, blobs: &Arc<Blobs>) -> Response<Body> {
    let b = blobs.clone();
    let r = blocking(move || b.store(|db| wraps_of(db, &group, &account))).await;
    done(r, StatusCode::OK)
}

pub(crate) fn wraps_of(
    db: &Connection,
    group: &Id,
    account: &AccountId,
) -> Result<Result<Vec<u8>, Refused>, Error> {
    if let Some(r) = outsider(membership(db, group, account)?) {
        return Ok(Err(r));
    }
    let mut q = db
        .prepare(
            "SELECT vault_id, epoch, record FROM group_wraps WHERE group_id = ?1 \
             AND member_id = ?2 ORDER BY vault_id, epoch",
        )
        .map_err(sql)?;
    let rows = q
        .query_map(params![group.as_bytes(), account.as_bytes()], |r| {
            Ok((
                r.get::<_, [u8; 16]>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })
        .map_err(sql)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql)?;
    let mut items = Vec::new();
    for (vault, epoch, record) in rows {
        // LD-674 (a): only the hybrid suite is relayed.
        let hybrid = larsal_proto::wrap::read(&record).is_ok_and(|w| w.suite == SUITE);
        if hybrid {
            let epoch = u64::try_from(epoch).map_err(|_| Error::new("an epoch below 0"))?;
            items.push((VaultId::from_bytes(vault), epoch, record));
        }
    }
    let body = wraps_reply(&items);
    if body.len() > MAX_WRAPS_REPLY {
        return Err(Error::new("a wraps reply over 4 MiB"));
    }
    Ok(Ok(body))
}

/// `GET /v1/groups/{group_id}/wraps/missing`.
pub(crate) async fn missing(group: Id, account: AccountId, blobs: &Arc<Blobs>) -> Response<Body> {
    let b = blobs.clone();
    let r = blocking(move || b.store(|db| missing_of(db, &group, &account))).await;
    done(r, StatusCode::OK)
}

pub(crate) fn missing_of(
    db: &Connection,
    group: &Id,
    account: &AccountId,
) -> Result<Result<Vec<u8>, Refused>, Error> {
    let Some(state) = stored(db, group)? else {
        return Ok(Err(NOT_FOUND));
    };
    if !state.members.contains_key(account) {
        return Ok(Err(if state.former(account).is_some() {
            FORBIDDEN
        } else {
            NOT_FOUND
        }));
    }
    let managed: Vec<(VaultId, u64)> = state
        .vaults
        .iter()
        .filter(|(v, _)| share::may_manage(&state, account, v))
        .map(|(v, s)| (*v, s.epoch()))
        .collect();
    if managed.is_empty() {
        return Ok(Err(FORBIDDEN));
    }
    let mut items = Vec::new();
    for (vault, epoch) in managed {
        for reader in state.members.keys() {
            if !Family.may_read(&state, reader, &vault) {
                continue;
            }
            let held: bool = db
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM group_wraps WHERE group_id = ?1 \
                     AND vault_id = ?2 AND epoch = ?3 AND member_id = ?4)",
                    params![
                        group.as_bytes(),
                        vault.as_bytes(),
                        integer(epoch)?,
                        reader.as_bytes()
                    ],
                    |r| r.get(0),
                )
                .map_err(sql)?;
            if !held {
                items.push(MissingItem {
                    vault_id: vault,
                    epoch,
                    member_id: *reader,
                });
            }
        }
    }
    Ok(Ok(missing_reply(&items)))
}

//! The member-list routes (E18-S2; SHR-02.7, SHR-02.8, SHR-02.15,
//! CRY-05.9): `POST /v1/groups`, `GET /v1/groups`, `GET
//! /v1/groups/{group_id}/entries/{from}` and `POST
//! /v1/groups/{group_id}/entries`.
//!
//! The server keeps each group's entries as they were sent (the
//! `member_entries` rows), its head and kind (the `groups` row), and a
//! member index (the `group_members` rows: per group and account, the
//! `seq` that made it a member and the `seq` that took it out, or none).
//! Every role it checks comes from the state of its stored list, derived by
//! larsal-proto's [`State::accept`] with the [`Family`] policy, the same
//! code the clients run (SHR-02.6, SHR-02.7): never from a table of its
//! own. An append answers who sends it from the index and its `If-Match`
//! from the `groups` row first (404 before 412 for a caller the head's
//! state does not list), and only then replays the stored list to check its
//! entry (E18-S3, m42 lead row 13 (e)); the group list and a read of
//! entries answer from the index, the `groups` row and the rows they
//! return, with no replay (E18-S2 round 2, R2-5). E18-S3: a `create` or
//! `add` that would make an account a current member of more than
//! [`MAX_ACCOUNT_GROUPS`] groups, as the group list counts them, is refused
//! (403; SHR-02.8's `<G>`, m42 lead row 15). A team list
//! is refused at step 6 (403, `MSG-GROUP-NO-TEAMS`) until E18-S6 fills the
//! policy seam, so no team group is ever stored.
//!
//! Guarantees: an append's `If-Match` compare, its insert, the head and
//! the member index row it changes are one IMMEDIATE transaction under the
//! writer lock (SYN-02.8), so two entries made on one head never both get
//! in and the index always equals the state the stored list gives; a
//! `create` or `add` whose keys are not the keys the server stores for
//! `member_id`, or whose `member_id` has no stored keys, is refused (403)
//! and nothing is stored; a store error is the server's (500), never a
//! refusal; a refused request stores nothing. The rows hold ids, `seq`s,
//! hashes, the kind and the signed records: no name and no email (LD-340),
//! and no private key (the server holds none, so it cannot make an entry
//! that passes step 4).

use crate::Error;
use crate::accounts::{bad_request, read_json};
use crate::blobs::Blobs;
use crate::http::{Body, blocking, error, failed, reply};
use crate::keys::lines;
use crate::store;
use crate::vaults::with_etag;
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap};
use hyper::{Response, StatusCode};
use larsal_crypto::account::pins_match;
use larsal_proto::limits::{MAX_ACCOUNT_GROUPS, MAX_ENTRIES};
use larsal_proto::members::{
    Action, Appended, Entry, Family, GroupItem, HASH, Kind, State, entries_reply, group_list,
    read_entry_body,
};
use larsal_proto::messages::{AccountId, ErrorCode, Id};
use larsal_proto::routes::{self, PreconditionError};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use std::sync::Arc;

fn sql(e: rusqlite::Error) -> Error {
    Error::new(format!("the store failed: {e}"))
}

/// What a route answers when it does not succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    Status(StatusCode, ErrorCode),
}

pub(crate) const NOT_FOUND: Refused = Refused::Status(StatusCode::NOT_FOUND, ErrorCode::NotFound);
pub(crate) const FORBIDDEN: Refused = Refused::Status(StatusCode::FORBIDDEN, ErrorCode::Forbidden);
pub(crate) const BAD: Refused = Refused::Status(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
const CONFLICT: Refused = Refused::Status(StatusCode::CONFLICT, ErrorCode::Conflict);
pub(crate) const STALE: Refused = Refused::Status(
    StatusCode::PRECONDITION_FAILED,
    ErrorCode::PreconditionFailed,
);

pub(crate) fn answer(r: Refused) -> Response<Body> {
    let Refused::Status(status, code) = r;
    error(status, code)
}

/// Where the member index puts an account in a group (SHR-02.15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Membership {
    /// The index never named it, or there is no such group.
    Never,
    /// Its latest membership ended at this `seq`.
    Former(u64),
    /// A member now.
    Member,
}

/// `account` in the member index of `group`: one row read, no replay.
pub(crate) fn membership(
    db: &Connection,
    group: &Id,
    account: &AccountId,
) -> Result<Membership, Error> {
    let removed: Option<Option<i64>> = db
        .query_row(
            "SELECT removed_seq FROM group_members WHERE group_id = ?1 AND account_id = ?2",
            params![group.as_bytes(), account.as_bytes()],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql)?;
    Ok(match removed {
        None => Membership::Never,
        Some(None) => Membership::Member,
        Some(Some(out)) => Membership::Former(whole(out)?),
    })
}

/// 404 for an account never in the group, 403 for a former member
/// (SYN-01.6's rule, SHR-02.15, SHR-04.5).
pub(crate) fn outsider(m: Membership) -> Option<Refused> {
    match m {
        Membership::Never => Some(NOT_FOUND),
        Membership::Former(_) => Some(FORBIDDEN),
        Membership::Member => None,
    }
}

/// The state of the stored list of `group` (SHR-02.5), replayed through
/// SHR-02.6 from seq 1; `None` for an unknown group. Only an append needs
/// it (writes are rare).
// ponytail: an append replays the whole list (one composite verify an
// entry); a cached state per head is the upgrade if lists grow long.
pub(crate) fn stored(db: &Connection, group: &Id) -> Result<Option<State>, Error> {
    let mut stmt = db
        .prepare("SELECT seq, record FROM member_entries WHERE group_id = ?1 ORDER BY seq")
        .map_err(sql)?;
    let rows = stmt
        .query_map([group.as_bytes()], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
        })
        .map_err(sql)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql)?;
    #[cfg(test)]
    tests::rows_read(rows.len());
    if rows.is_empty() {
        return Ok(None);
    }
    let mut state = State::new(*group);
    for (seq, record) in rows {
        let entry = Entry::read(&record)
            .map_err(|e| Error::new(format!("a stored entry does not read: {e}")))?;
        if u64::try_from(seq).ok() != Some(entry.seq) {
            return Err(Error::new("a stored entry is out of place"));
        }
        state
            .accept(&entry, &Family)
            .map_err(|s| Error::new(format!("a stored entry fails step {}", s.0)))?;
    }
    Ok(Some(state))
}

/// SHR-02.6 on `state`, then SHR-02.7's key check: a `create` or `add`
/// must carry the keys the server stores for `member_id`, compared whole
/// in constant time; then SHR-02.8's `<G>` (E18-S3): its account may be a
/// current member of at most [`MAX_ACCOUNT_GROUPS`] - 1 other groups. Steps
/// 1 to 3 give 400; the rest 403; a store error is an [`Error`] (500),
/// never a refusal.
fn check(db: &Connection, state: &mut State, entry: &Entry) -> Result<Result<(), Refused>, Error> {
    let mut after = state.clone();
    if let Err(step) = after.accept(entry, &Family) {
        return Ok(Err(if step.is_form() { BAD } else { FORBIDDEN }));
    }
    if matches!(entry.action, Action::Create | Action::Add) {
        let Some(member) = entry.member_id else {
            return Ok(Err(FORBIDDEN));
        };
        let Some(keys) = store::account_keys(db, &member)? else {
            return Ok(Err(FORBIDDEN));
        };
        let same = pins_match(
            &keys.identity_public_key,
            &keys.kem_public_key,
            &entry.identity_key,
            &entry.kem_key,
        );
        if !same {
            return Ok(Err(FORBIDDEN));
        }
        if current_groups(db, &member, &state.group_id)? >= MAX_ACCOUNT_GROUPS {
            return Ok(Err(FORBIDDEN));
        }
    }
    *state = after;
    Ok(Ok(()))
}

/// The groups other than `group` that the member index lists `account` in
/// now, as [`listed`] counts them (SHR-02.8's `<G>`).
fn current_groups(db: &Connection, account: &AccountId, group: &Id) -> Result<usize, Error> {
    let n: i64 = db
        .query_row(
            "SELECT count(*) FROM group_members WHERE account_id = ?1 AND group_id != ?2 \
             AND removed_seq IS NULL",
            params![account.as_bytes(), group.as_bytes()],
            |r| r.get(0),
        )
        .map_err(sql)?;
    usize::try_from(n).map_err(|_| Error::new("a count below 0"))
}

fn integer(n: u64) -> Result<i64, Error> {
    i64::try_from(n).map_err(|_| Error::new("a seq over i64"))
}

fn whole(n: i64) -> Result<u64, Error> {
    u64::try_from(n).map_err(|_| Error::new("a stored seq below 0"))
}

/// The member index row of `account` in `state`: the `seq` that made it a
/// member and, for a former member (SHR-02.15), the `seq` of the latest
/// entry that took it out; `None` for an account the list never named.
fn index_row(state: &State, account: &AccountId) -> Option<(u64, Option<u64>)> {
    if let Some(m) = state.members.get(account) {
        return Some((m.joined_seq, None));
    }
    state
        .past
        .iter()
        .rev()
        .find(|p| p.account == *account)
        .map(|p| (p.joined_seq, Some(p.left_seq)))
}

/// Writes the member index row of the account `entry` is about, as `after`
/// (the state the entry gives) has it. Only a `create`, `add`, `remove` or
/// `leave` changes who is a member, and each names its account in
/// `member_id`; for any other entry the row is written unchanged.
fn index(db: &Connection, group: &Id, entry: &Entry, after: &State) -> Result<(), Error> {
    let Some(account) = entry.member_id else {
        return Ok(());
    };
    let Some((joined, removed)) = index_row(after, &account) else {
        return Ok(());
    };
    db.execute(
        "INSERT OR REPLACE INTO group_members (group_id, account_id, joined_seq, removed_seq) \
         VALUES (?1, ?2, ?3, ?4)",
        params![
            group.as_bytes(),
            account.as_bytes(),
            integer(joined)?,
            removed.map(integer).transpose()?
        ],
    )
    .map_err(sql)?;
    Ok(())
}

/// Stores `entry`, moves the head to `after`'s (only from the entry before)
/// and writes its member index row, inside the caller's transaction.
fn insert(tx: &Transaction<'_>, group: &Id, entry: &Entry, after: &State) -> Result<(), Error> {
    let (seq, hash) = after.head();
    tx.execute(
        "INSERT INTO member_entries (group_id, seq, record, hash) VALUES (?1, ?2, ?3, ?4)",
        params![group.as_bytes(), integer(seq)?, entry.to_json(), &hash[..]],
    )
    .map_err(sql)?;
    let moved = tx
        .execute(
            "UPDATE groups SET head_seq = ?2, head_hash = ?3 WHERE id = ?1 AND head_seq = ?4",
            params![
                group.as_bytes(),
                integer(seq)?,
                &hash[..],
                integer(seq.saturating_sub(1))?
            ],
        )
        .map_err(sql)?;
    if moved != 1 {
        return Err(Error::new("the head moved under the writer lock"));
    }
    index(tx, group, entry, after)?;
    // SHR-01.12, SHR-04.5 (E18-S3): the wraps of an account that may no
    // longer read the group's vaults go with its membership.
    if let Some(gone) = entry.member_id.filter(|m| !after.members.contains_key(m)) {
        tx.execute(
            "DELETE FROM group_wraps WHERE group_id = ?1 AND member_id = ?2",
            params![group.as_bytes(), gone.as_bytes()],
        )
        .map_err(sql)?;
    }
    Ok(())
}

/// `POST /v1/groups`: 409 when the group id or the first vault's id exists
/// (a vault row, or another group's first vault); 400 for a record that
/// does not read or fails SHR-02.6 step 1 to 3; 403 for step 4 to 8 (a
/// team, too) or SHR-02.7's key check; else 201 with `{"group_id","seq":1}`
/// and `ETag: "1"`.
pub(crate) async fn create(body: &mut Incoming, blobs: &Arc<Blobs>) -> Response<Body> {
    let Some(entry) = read_json(body).await.and_then(|b| read_entry_body(&b).ok()) else {
        return bad_request();
    };
    let b = blobs.clone();
    let made = blocking(move || b.store(|db| create_tx(db, &entry))).await;
    match made {
        Ok(Ok(group_id)) => {
            let body = Appended {
                group_id: Some(group_id),
                seq: 1,
            };
            with_etag(reply(StatusCode::CREATED, body.to_json()), 1)
        }
        Ok(Err(r)) => answer(r),
        Err(e) => failed(&e),
    }
}

/// What `POST /v1/groups` runs under the writer lock: [`create_in`] in one
/// IMMEDIATE transaction, committed only when it succeeds.
fn create_tx(db: &mut Connection, entry: &Entry) -> Result<Result<Id, Refused>, Error> {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sql)?;
    let out = create_in(&tx, entry)?;
    if out.is_ok() {
        tx.commit().map_err(sql)?;
    }
    Ok(out)
}

fn create_in(tx: &Transaction<'_>, entry: &Entry) -> Result<Result<Id, Refused>, Error> {
    let group = entry.group_id;
    let vault = entry.vault_id.map(|v| *v.as_bytes()).unwrap_or_default();
    let taken: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM groups WHERE id = ?1 OR vault = ?2 \
             UNION ALL SELECT 1 FROM vaults WHERE id = ?2 LIMIT 1",
            params![group.as_bytes(), &vault[..]],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql)?;
    if taken.is_some() {
        return Ok(Err(CONFLICT));
    }
    let mut state = State::new(group);
    if let Err(r) = check(tx, &mut state, entry)? {
        return Ok(Err(r));
    }
    let kind = state.kind.map_or("", Kind::as_str);
    tx.execute(
        "INSERT INTO groups (id, kind, vault, head_seq, head_hash) VALUES (?1, ?2, ?3, 0, ?4)",
        params![group.as_bytes(), kind, &vault[..], &[0u8; HASH][..]],
    )
    .map_err(sql)?;
    insert(tx, &group, entry, &state)?;
    Ok(Ok(group))
}

/// `GET /v1/groups`: the groups whose state at the server's head lists
/// this account (SHR-02.8), with each one's kind and head `seq`.
pub(crate) async fn list(account: AccountId, blobs: &Arc<Blobs>) -> Response<Body> {
    let b = blobs.clone();
    let found = blocking(move || b.store(|db| listed(db, &account))).await;
    match found {
        Ok(groups) => reply(StatusCode::OK, group_list(&groups)),
        Err(e) => failed(&e),
    }
}

/// The groups the member index lists `account` in now (no removal `seq`),
/// from the index and the `groups` rows only: no replay, no signature.
fn listed(db: &Connection, account: &AccountId) -> Result<Vec<GroupItem>, Error> {
    let mut stmt = db
        .prepare(
            "SELECT g.id, g.kind, g.head_seq FROM group_members m \
             JOIN groups g ON g.id = m.group_id \
             WHERE m.account_id = ?1 AND m.removed_seq IS NULL ORDER BY g.id",
        )
        .map_err(sql)?;
    let rows = stmt
        .query_map([account.as_bytes()], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .map_err(sql)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql)?;
    rows.into_iter()
        .map(|(id, kind, seq)| {
            Ok(GroupItem {
                id: <[u8; 16]>::try_from(id)
                    .map(Id::from_bytes)
                    .map_err(|_| Error::new("a group id is not 16 bytes"))?,
                kind: Kind::parse(&kind).ok_or_else(|| Error::new("a group kind is unknown"))?,
                seq: whole(seq)?,
            })
        })
        .collect()
}

/// `GET /v1/groups/{group_id}/entries/{from}`: a member gets up to
/// [`MAX_ENTRIES`] entries from `from` and the head; a former member
/// (SHR-02.15) the entries up to the latest one that took it out, with that
/// entry as the head, and 403 for a `from` above it; anyone else 404, as
/// for an unknown group.
pub(crate) async fn entries(
    group: Id,
    from: u64,
    account: AccountId,
    blobs: &Arc<Blobs>,
) -> Response<Body> {
    let b = blobs.clone();
    let found = blocking(move || b.store(|db| read(db, &group, from, &account))).await;
    match found {
        Ok(Ok(body)) => reply(StatusCode::OK, body),
        Ok(Err(r)) => answer(r),
        Err(e) => failed(&e),
    }
}

/// The reply of `entries/{from}` for `account`: its rights from the member
/// index, then only the rows it returns (at most [`MAX_ENTRIES`]) and the
/// head (the `groups` row for a member; the removal entry's hash for a
/// former member).
fn read(
    db: &Connection,
    group: &Id,
    from: u64,
    account: &AccountId,
) -> Result<Result<Vec<u8>, Refused>, Error> {
    let (last, hash): (i64, Vec<u8>) = match membership(db, group, account)? {
        Membership::Never => return Ok(Err(NOT_FOUND)),
        Membership::Member => db
            .query_row(
                "SELECT head_seq, head_hash FROM groups WHERE id = ?1",
                [group.as_bytes()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(sql)?,
        Membership::Former(out) => {
            if from > out {
                return Ok(Err(FORBIDDEN));
            }
            let out = integer(out)?;
            let hash = db
                .query_row(
                    "SELECT hash FROM member_entries WHERE group_id = ?1 AND seq = ?2",
                    params![group.as_bytes(), out],
                    |r| r.get(0),
                )
                .map_err(sql)?;
            (out, hash)
        }
    };
    let hash =
        <[u8; HASH]>::try_from(hash).map_err(|_| Error::new("a stored hash is not 32 bytes"))?;
    let page = i64::try_from(MAX_ENTRIES).map_err(|_| Error::new("a page over i64"))?;
    let mut stmt = db
        .prepare(
            "SELECT record FROM member_entries WHERE group_id = ?1 AND seq >= ?2 AND seq <= ?3 \
             ORDER BY seq LIMIT ?4",
        )
        .map_err(sql)?;
    let records = stmt
        .query_map(
            params![
                group.as_bytes(),
                i64::try_from(from).unwrap_or(i64::MAX),
                last,
                page
            ],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .map_err(sql)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql)?;
    #[cfg(test)]
    tests::rows_read(records.len());
    Ok(Ok(entries_reply(&records, (whole(last)?, hash))))
}

/// `POST /v1/groups/{group_id}/entries`: 428 without `If-Match`, 400 for
/// a record that does not read; then, in one transaction: 404 for a caller
/// the head's state does not list (403 for a former member), 412 when
/// `If-Match` does not name the head's `seq` (both answered from the member
/// index and the `groups` row, before the list is replayed), 400 for
/// SHR-02.6 step 1 to 3, 403 for step 4 to 8, SHR-02.7's key check or
/// SHR-02.8's `<G>`; else the entry is stored and the head moves: 201 with
/// `{"seq"}` and `ETag: "<seq>"`.
pub(crate) async fn append(
    headers: &HeaderMap,
    body: &mut Incoming,
    group: Id,
    account: AccountId,
    blobs: &Arc<Blobs>,
) -> Response<Body> {
    let want = match routes::entry_precondition(
        &lines(headers, &header::IF_MATCH),
        &lines(headers, &header::IF_NONE_MATCH),
    ) {
        Ok(want) => want,
        Err(PreconditionError::Required) => {
            return error(
                StatusCode::PRECONDITION_REQUIRED,
                ErrorCode::PreconditionRequired,
            );
        }
        Err(PreconditionError::Bad) => return bad_request(),
    };
    let Some(entry) = read_json(body).await.and_then(|b| read_entry_body(&b).ok()) else {
        return bad_request();
    };
    let b = blobs.clone();
    let made = blocking(move || b.store(|db| append_tx(db, group, account, want, &entry))).await;
    match made {
        Ok(Ok(seq)) => {
            let body = Appended {
                group_id: None,
                seq,
            };
            with_etag(reply(StatusCode::CREATED, body.to_json()), seq)
        }
        Ok(Err(r)) => answer(r),
        Err(e) => failed(&e),
    }
}

/// What `POST …/entries` runs under the writer lock: [`append_in`] in one
/// IMMEDIATE transaction, committed only when it succeeds, so the entry,
/// the head and the member index row are stored together or not at all.
fn append_tx(
    db: &mut Connection,
    group: Id,
    account: AccountId,
    want: Option<u64>,
    entry: &Entry,
) -> Result<Result<u64, Refused>, Error> {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sql)?;
    let out = append_in(&tx, group, account, want, entry)?;
    if out.is_ok() {
        tx.commit().map_err(sql)?;
    }
    Ok(out)
}

fn append_in(
    tx: &Transaction<'_>,
    group: Id,
    account: AccountId,
    want: Option<u64>,
    entry: &Entry,
) -> Result<Result<u64, Refused>, Error> {
    // m42 lead row 13 (e): who sends it and `If-Match` from one index row
    // and the head row, so a refused append replays nothing.
    if let Some(r) = outsider(membership(tx, &group, &account)?) {
        return Ok(Err(r));
    }
    let head: i64 = tx
        .query_row(
            "SELECT head_seq FROM groups WHERE id = ?1",
            [group.as_bytes()],
            |r| r.get(0),
        )
        .map_err(sql)?;
    #[cfg(test)]
    tests::inside_the_compare(tx);
    if want.is_none() || want.and_then(|w| i64::try_from(w).ok()) != Some(head) {
        return Ok(Err(STALE));
    }
    let Some(mut state) = stored(tx, &group)? else {
        return Err(Error::new("a group in the index has no stored list"));
    };
    if !state.members.contains_key(&account) || state.seq() != whole(head)? {
        return Err(Error::new(
            "the member index or head disagrees with the list",
        ));
    }
    if let Err(r) = check(tx, &mut state, entry)? {
        return Ok(Err(r));
    }
    insert(tx, &group, entry, &state)?;
    Ok(Ok(state.seq()))
}

#[cfg(test)]
mod tests;

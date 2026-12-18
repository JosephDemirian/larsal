//! The shared vault's records (E18-S3; SHR-01.5, SHR-01.9, SHR-01.12,
//! SHR-01.17, SHR-03.10): the key check of an epoch's key, the info of a
//! vault-key wrap, the field list of a shared upload's signature, its two
//! new headers, and the replies of the wrap routes. Client (larsal-sync)
//! and server (larsal-server) both build them from these functions.
//!
//! Guarantees: every reader takes untrusted bytes and never panics; a reply
//! over its limit is refused before it is parsed ([`MAX_WRAPS_REPLY`] for
//! the wraps list, SHR-01.17; [`MAX_JSON`] for the missing list), and each
//! wrap in it is read by [`crate::wrap::read`] (at most 16 KiB each). The
//! key check hashes the key straight from its wiping buffer: the key is
//! never copied into a field list of its own.

use crate::Error;
use crate::limits::{MAX_JSON, MAX_WRAPS_REPLY};
use crate::members::{Family, HASH, Policy, Role, State};
use crate::messages::{AccountId, Id, VaultId, id, number, read_record, write};
use crate::routes::from_segment;
use larsal_crypto::hash::sha256;
use larsal_crypto::secret::SecretBytes;
use larsal_crypto::sign::field_list;
use larsal_crypto::wrap_record::WrapRecord;
use larsal_model::json::{self, Value};

/// The label of the key check (SHR-01.5).
const KEY_CHECK_LABEL: &[u8] = b"sync-vault-key-check-v1";
/// The label of a wrap's info (SYN-06.9, SHR-01.9).
const WRAP_INFO_LABEL: &[u8] = b"sync-wrap-info-v1";
/// The purpose field of a vault-key wrap's info (SHR-01.9).
const VAULT_KEY: &[u8] = b"vault-key";
/// The label of a shared upload's signature (SHR-03.10).
const SHARE_UPLOAD_LABEL: &[u8] = b"sync-share-upload-v1";
/// The epoch a shared upload names (SHR-03.10).
pub const UPLOAD_EPOCH: &str = "upload-epoch";
/// The head a shared upload names, `<seq>:<64 lowercase hex>` (SHR-03.10).
pub const UPLOAD_LIST_HEAD: &str = "upload-list-head";
/// A vault key, in bytes (SHR-01.1).
pub const VAULT_KEY_LEN: usize = 32;

/// `check(V, e, F)` (SHR-01.5): SHA-256 of the field list
/// (`sync-vault-key-check-v1`, `group_id`, `vault_id`, `e` as u64, `F`),
/// the CRY-04.2 bytes hashed part by part so `F` stays in its own buffer.
///
/// # Errors
/// [`Error::Invalid`] for a key that is not 32 bytes.
pub fn key_check(
    group: &Id,
    vault: &VaultId,
    epoch: u64,
    key: &SecretBytes,
) -> Result<[u8; HASH], Error> {
    if key.len() != VAULT_KEY_LEN {
        return Err(Error::Invalid("key"));
    }
    let len = |n: usize| u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes();
    let e = epoch.to_be_bytes();
    let parts: [&[u8]; 10] = [
        &len(KEY_CHECK_LABEL.len()),
        KEY_CHECK_LABEL,
        &len(16),
        group.as_bytes(),
        &len(16),
        vault.as_bytes(),
        &len(8),
        &e,
        &len(VAULT_KEY_LEN),
        key.expose(),
    ];
    <[u8; HASH]>::try_from(sha256(&parts).expose()).map_err(|_| Error::TooLarge)
}

/// The info of a wrap of `F_e` for `member` (SHR-01.9): the field list
/// (`sync-wrap-info-v1`, `vault-key`, `group_id`, `vault_id`, `e` as u64,
/// the member's account id). The reader builds it itself, never from the
/// record (SHR-01.10 step 2).
///
/// # Errors
/// None in practice ([`Error::TooLarge`] otherwise).
pub fn wrap_info(
    group: &Id,
    vault: &VaultId,
    epoch: u64,
    member: &AccountId,
) -> Result<Vec<u8>, Error> {
    field_list(&[
        WRAP_INFO_LABEL,
        VAULT_KEY,
        group.as_bytes(),
        vault.as_bytes(),
        &epoch.to_be_bytes(),
        member.as_bytes(),
    ])
    .map_err(|_| Error::TooLarge)
}

/// SHR-03.1: `member` may edit `vault` in `state`: in a family, every
/// member who may read it (E18-S6 adds the team's rights, SHR-03.2).
#[must_use]
pub fn may_edit(state: &State, member: &AccountId, vault: &VaultId) -> bool {
    Family.may_read(state, member, vault)
}

/// SHR-03.1: `member` may manage `vault` in `state` (sign SHR-03.3's
/// entries and wrap its key): in a family, an Organizer who may read it.
#[must_use]
pub fn may_manage(state: &State, member: &AccountId, vault: &VaultId) -> bool {
    Family.may_read(state, member, vault)
        && state
            .members
            .get(member)
            .is_some_and(|m| m.role == Role::Organizer)
}

/// What a shared upload names besides its body (SHR-03.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named {
    /// The vault's group.
    pub group: Id,
    /// `Upload-Epoch`.
    pub epoch: u64,
    /// `Upload-List-Head`: the uploader's head `seq` and hash.
    pub head: (u64, [u8; HASH]),
}

/// The bytes a shared upload's signature covers (SHR-03.10): the field list
/// (`sync-share-upload-v1`, `vault_id`, the new version as u64, the SHA-256
/// of the body, `group_id`, the epoch as u64, the head `seq` as u64, the
/// head hash).
///
/// # Errors
/// None in practice ([`Error::TooLarge`] otherwise).
pub fn upload_message(
    vault: &VaultId,
    version: u64,
    sha256: &[u8; 32],
    named: &Named,
) -> Result<Vec<u8>, Error> {
    field_list(&[
        SHARE_UPLOAD_LABEL,
        vault.as_bytes(),
        &version.to_be_bytes(),
        sha256,
        named.group.as_bytes(),
        &named.epoch.to_be_bytes(),
        &named.head.0.to_be_bytes(),
        &named.head.1,
    ])
    .map_err(|_| Error::TooLarge)
}

/// `Upload-Epoch`'s value: exactly one field line holding a decimal from 1
/// with no sign and no leading zero; `None` for anything else.
#[must_use]
pub fn read_epoch(lines: &[&[u8]]) -> Option<u64> {
    let [line] = lines else {
        return None;
    };
    from_segment(line)
}

/// `Upload-List-Head`'s value: exactly one field line, `<seq>:<hash>`, the
/// `seq` a decimal from 1 as [`read_epoch`] reads one, the hash 64
/// lowercase hex digits; `None` for anything else.
#[must_use]
pub fn read_head(lines: &[&[u8]]) -> Option<(u64, [u8; HASH])> {
    let [line] = lines else {
        return None;
    };
    let at = line.iter().position(|b| *b == b':')?;
    let (seq, rest) = line.split_at(at);
    let hex = rest.get(1..)?;
    let lower = |b: &u8| b.is_ascii_digit() || (b'a'..=b'f').contains(b);
    if hex.len() != HASH.saturating_mul(2) || !hex.iter().all(lower) {
        return None;
    }
    let mut hash = [0u8; HASH];
    for (byte, pair) in hash.iter_mut().zip(hex.chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some((from_segment(seq)?, hash))
}

/// `Upload-List-Head`'s value of `head`.
#[must_use]
pub fn head_value(head: &(u64, [u8; HASH])) -> String {
    let hex: String = head.1.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}:{hex}", head.0)
}

/// One wrap of `GET /v1/groups/{group_id}/wraps` (SHR-01.12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapItem {
    /// The vault.
    pub vault_id: VaultId,
    /// The epoch the server stored it under.
    pub epoch: u64,
    /// The record, untrusted until SHR-01.10 opens it; its error when it
    /// does not read as a hybrid record (a classical one, for one: its
    /// suite, enc and signature sizes), which SHR-01.10 step 1 refuses.
    pub wrap: Result<WrapRecord, Error>,
}

/// `{"wraps":[{"vault_id","epoch","wrap"}]}` from stored records (each one
/// wrap's JSON as [`crate::wrap::to_json`] wrote it).
#[must_use]
pub fn wraps_reply(items: &[(VaultId, u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = b"{\"wraps\":[".to_vec();
    for (i, (vault, epoch, record)) in items.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(
            format!("{{\"vault_id\":\"{vault}\",\"epoch\":{epoch},\"wrap\":").as_bytes(),
        );
        out.extend_from_slice(record);
        out.push(b'}');
    }
    out.extend_from_slice(b"]}");
    out
}

/// Reads the wraps reply: at most [`MAX_WRAPS_REPLY`] bytes (SHR-01.17)
/// before it is parsed; an item whose vault or epoch does not read is its
/// error, and one whose record does not read keeps that error in
/// [`WrapItem::wrap`], so the client can still open the others and delete
/// that one (SHR-01.10).
///
/// # Errors
/// As [`read_record`], or a missing or invalid `wraps`.
pub fn read_wraps(bytes: &[u8]) -> Result<Vec<Result<WrapItem, Error>>, Error> {
    let map = read_record(bytes, MAX_WRAPS_REPLY)?;
    let items = map
        .get("wraps")
        .ok_or(Error::Missing("wraps"))?
        .as_array()
        .ok_or(Error::Invalid("wraps"))?;
    Ok(items
        .iter()
        .map(|v| {
            let m = v.as_object().ok_or(Error::Invalid("wraps"))?;
            let wrap = m.get("wrap").ok_or(Error::Missing("wrap"))?;
            Ok(WrapItem {
                vault_id: id(m, "vault_id")?,
                epoch: number(m, "epoch")?,
                wrap: crate::wrap::read(json::to_string(wrap).as_bytes()),
            })
        })
        .collect())
}

/// One reader with no wrap of a vault's current epoch (SHR-01.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingItem {
    /// The vault.
    pub vault_id: VaultId,
    /// Its current epoch.
    pub epoch: u64,
    /// The reader.
    pub member_id: AccountId,
}

/// `{"missing":[{"vault_id","epoch","member_id"}]}`.
#[must_use]
pub fn missing_reply(items: &[MissingItem]) -> Vec<u8> {
    let items: Vec<Value> = items
        .iter()
        .map(|m| {
            larsal_model::json!({
                "vault_id": m.vault_id.to_string(),
                "epoch": m.epoch,
                "member_id": m.member_id.to_string()
            })
        })
        .collect();
    write(&larsal_model::json!({ "missing": items }))
}

/// Reads [`missing_reply`]'s record, at most [`MAX_JSON`] bytes.
///
/// # Errors
/// As [`read_record`], or an item that does not read.
pub fn read_missing(bytes: &[u8]) -> Result<Vec<MissingItem>, Error> {
    let map = read_record(bytes, MAX_JSON)?;
    map.get("missing")
        .ok_or(Error::Missing("missing"))?
        .as_array()
        .ok_or(Error::Invalid("missing"))?
        .iter()
        .map(|v| {
            let m = v.as_object().ok_or(Error::Invalid("missing"))?;
            Ok(MissingItem {
                vault_id: id(m, "vault_id")?,
                epoch: number(m, "epoch")?,
                member_id: id(m, "member_id")?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;

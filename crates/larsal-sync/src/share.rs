//! A shared vault on a Mac (E18-S3; SHR-01, SHR-03.10 to SHR-03.12,
//! SHR-02.12): its key, its file, its wraps, its uploads and the check of
//! every version it downloads, and the account password's check before its
//! key is taken (SHR-01.8).
//!
//! - The key of epoch `e` is `F_e`, 32 bytes from larsal-crypto's random
//!   source, used as the vault's only key part: the key-file part of
//!   FMT-04.3, so the composite key is `SHA256(F_e)` (SHR-01.1). It lives in
//!   the device store under [`key_label`], which names the account that holds
//!   it by its identity key ([`owner`]), and nowhere else (SHR-01.7).
//! - Every save writes SHR-01.2's KDF floor ([`FLOOR`]), a merge result's
//!   included; a downloaded version whose outer header names other KDF
//!   settings is refused before any KDF runs (SHR-01.3).
//! - Making a family's first vault goes on after a stop at any point
//!   (SHR-01.4): [`plan`] draws the ids and gives the link, which the caller
//!   saves first; [`begin`] keeps `F_1`, then writes the file; the vault's
//!   next [`run`] asks the server for the group by its id, sends the `create`
//!   when it is not there, uploads version 1 with `If-None-Match: *` and wraps
//!   `F_1`. Each does only what is not done, so no second key is drawn and no
//!   second group is made.
//! - A wrap of `F_e` is CRY-05.4's hybrid record to the reader's `kem_key` in
//!   the verified list, its info SHR-01.9's field list, signed by this Mac's
//!   account (SHR-01.11's third bullet). One is opened by SHR-01.10's steps;
//!   a wrap for this account that fails is deleted so a manager wraps again.
//! - Every upload carries SHR-03.10's headers and signature and is keyed by
//!   the current epoch's key at this Mac's head (SHR-01.14); every
//!   downloaded version passes SHR-03.12's seven steps, then SHR-01.3, then
//!   opens with its epoch's key (SHR-01.13); a 412 updates the list and the
//!   keys before the next try (SHR-03.11, SYN-03.6). After every read of the
//!   list the gate of SHR-02.11 is asked again, and a list counts only while
//!   it holds the head this Mac's last version named (SHR-02.14).
//! - The file is read, merged and saved in one step under the vault's lock
//!   ([`Local`]), and only while it is the one this unlock opened or wrote
//!   (SYN-03.5 step 2 (a)). What goes up is on disk before its PUT, and no
//!   file is written after it, so a save the app makes meanwhile stays.
//! - A stop between two writes can leave the file keyed by another epoch than
//!   the state names; every key this Mac holds for the vault is tried, so the
//!   file opens all the same.
//! - [`unlock_key`] gives the file's key only after the account password
//!   opened this Mac's copy of the account blob (SHR-01.8), and only the key
//!   kept under the identity key that copy opened to; with no account on
//!   this Mac any more, [`unlock_with_kit`] needs the Recovery Kit as well.
//!
//! Guarantees: every key is a [`SecretBytes`], wiped on drop; no key, key
//! check result or plaintext goes into the state file, the groups file, a
//! request in plain form or an error (SHR-01.7, SHR-01.16); hashes, key
//! checks and heads are compared whole in constant time (CRY-04.11); crypto
//! only through larsal-crypto; this module writes no log line.

use crate::account::{AccountFail, Keep, Kit, from_kept, open_blob, secrets_label};
use crate::client::{Fail, Reply, Server, Signer, other};
use crate::group::{Act, Group, GroupMessage, Pins, Refusal, Status as GroupStatus, Updated};
use crate::state::{self, Blob, Link, Measures, Shared};
use crate::sync::{self, Clock, Message, Report, Status, Try, hash};
use larsal_core::storage::{self, SaveError, SaveRequest};
use larsal_crypto::account::AccountKeys;
use larsal_crypto::base64::{self, Form};
use larsal_crypto::kdf::{Argon2Type, Host, KdfParams, SpeedRecord};
use larsal_crypto::secret::{SecretBytes, SecretString, ct_eq};
use larsal_crypto::wrap_record::{self, WrapRecord};
use larsal_crypto::{pq, random};
use larsal_format::keyfile::{KeyFileKey, read_key_file};
use larsal_format::keys::Credentials;
use larsal_format::limits::Limits;
use larsal_format::{Opened, Saved};
use larsal_model::{Argon2Kind, FileVersion, Kdf, Time, Uuid, Vault};
use larsal_platform::net::Method;
use larsal_proto::account::UPLOAD_SIGNATURE;
use larsal_proto::limits::{MAX_GROUP_ENTRIES, MAX_JSON, MAX_WRAPS_REPLY};
use larsal_proto::members::{Family, HASH, Policy, State, read_entries};
use larsal_proto::messages::{AccountId, Id, VaultId};
use larsal_proto::routes;
use larsal_proto::share::{
    self, MissingItem, Named, UPLOAD_EPOCH, UPLOAD_LIST_HEAD, VAULT_KEY_LEN, WrapItem,
};
use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::Path;

/// SHR-01.2's KDF floor: Argon2id, 1 MiB, 1 iteration, 1 lane (larsal-format
/// writes version 0x13).
pub const FLOOR: Kdf = Kdf::Argon2 {
    kind: Argon2Kind::Id,
    iterations: 1,
    memory_kib: 1024,
    lanes: 1,
};

/// The most wraps an honest server holds for one reader: 100 vaults
/// (SHR-03.4) with two epochs each (SHR-01.17). No reply makes this Mac open
/// more.
const MAX_WRAPS: usize = 200;

/// The owner part of [`key_label`]: the SHA-256 of `keys`' composite
/// identity public key. A run takes `keys` from its account's secrets, an
/// unlock from the blob copy the password opened; never from the state file.
#[must_use]
pub fn owner(keys: &AccountKeys) -> [u8; 32] {
    hash(keys.identity_public_key())
}

/// The device store label of `F_e` (SHR-01.7): the server, the account that
/// holds it ([`owner`]), the group, the vault and the epoch. Whoever can
/// write the state file can name another account and blob copy in it; a
/// blob of theirs opens to their identity key, whose labels hold no key of
/// this account (SHR-01.8).
#[must_use]
pub fn key_label(
    address: &str,
    owner: &[u8; 32],
    group: &Id,
    vault: &VaultId,
    epoch: u64,
) -> String {
    let owner = crate::state::hex(owner);
    format!("{address} owner {owner} group {group} vault {vault} epoch {epoch}")
}

/// Why a step of this module did not end well; never a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareFail {
    /// A call failed as [`Fail`] says.
    Net(Fail),
    /// The device store refused, or the random source failed.
    Store,
    /// The vault could not be made, saved or written on this Mac.
    Vault,
    /// No usable account keys on this Mac (none, or the account stopped).
    Key,
}

impl From<Fail> for ShareFail {
    fn from(f: Fail) -> Self {
        Self::Net(f)
    }
}

/// The KDF cost check's view of this Mac: every file here is at SHR-01.2's
/// settings, far inside every band, so no question is ever asked. The speed
/// record is one run at those settings: with none, each open and each save
/// would first measure this Mac with runs of up to 64 MiB.
fn host() -> Host {
    Host {
        physical_memory: 8 << 30,
        logical_processors: 1,
        argon2_record: Some(SpeedRecord {
            count: 1,
            memory_kib: 1024,
            lanes: 1,
            ms: 1,
        }),
        aes_record: None,
    }
}

/// `key` as the key-file part `F` (32 bytes are used as they are).
fn part(key: &SecretBytes) -> Option<KeyFileKey> {
    if key.len() != VAULT_KEY_LEN {
        return None;
    }
    read_key_file(std::io::Cursor::new(key.expose()), &Limits::DEFAULT).ok()
}

fn now() -> Time {
    let secs = larsal_platform::macos::unix_time().as_secs();
    Time::from_unix(i64::try_from(secs).unwrap_or(i64::MAX)).unwrap_or_default()
}

/// SHR-01.1, SHR-01.2: the file of `vault` keyed by `key` alone, at
/// [`FLOOR`] whatever settings the vault held (a merge result's included).
///
/// # Errors
/// [`ShareFail::Vault`] when the vault does not save.
pub(crate) fn seal(vault: &mut Vault, key: &SecretBytes) -> Result<Vec<u8>, ShareFail> {
    vault.encryption.kdf = FLOOR;
    let kf = part(key).ok_or(ShareFail::Vault)?;
    let credentials = Credentials {
        password: None,
        key_file: Some(&kf),
        hardware_key: None,
    };
    match larsal_format::save(
        vault,
        &credentials,
        None,
        &mut host(),
        &Limits::DEFAULT,
        None,
        larsal_platform::macos::unix_time,
    ) {
        Ok(Saved::File(f)) => Ok(f.bytes),
        _ => Err(ShareFail::Vault),
    }
}

/// SHR-01.3: the outer header of `bytes` names exactly SHR-01.2's
/// settings. Read before any KDF runs.
#[must_use]
pub(crate) fn at_floor(bytes: &[u8]) -> bool {
    larsal_format::header::read_header(bytes, &Limits::DEFAULT).is_ok_and(|h| {
        matches!(
            h.kdf,
            KdfParams::Argon2 {
                kind: Argon2Type::Id,
                version: 0x13,
                iterations: 1,
                memory_kib: 1024,
                lanes: 1,
                ..
            }
        )
    })
}

/// SHR-01.3 then SHR-01.13: the vault of `bytes` opened with `key` alone;
/// `None` for other KDF settings (no KDF runs) or bytes that do not open
/// with it.
#[must_use]
pub(crate) fn open(bytes: &[u8], key: &SecretBytes) -> Option<Vault> {
    if !at_floor(bytes) {
        return None;
    }
    let kf = part(key)?;
    let credentials = Credentials {
        password: None,
        key_file: Some(&kf),
        hardware_key: None,
    };
    #[cfg(test)]
    probe::kdf();
    match larsal_format::open(
        bytes,
        &credentials,
        &mut host(),
        &Limits::DEFAULT,
        None,
        larsal_platform::macos::unix_time,
    ) {
        Ok(Opened::Vault(o)) => Some(o.vault),
        _ => None,
    }
}

/// A shared vault this Mac takes for `account` but has never had (a member's
/// first sync of it): no version accepted (epoch 0), the file to come at
/// `path`.
#[must_use]
pub fn link_for(
    address: &str,
    account: &AccountId,
    group: &Id,
    vault: &VaultId,
    path: &Path,
) -> Shared {
    Shared {
        link: Link {
            server: address.to_owned(),
            vault_id: *vault,
            file: path.to_string_lossy().into_owned(),
            bookmark: Vec::new(),
            root: Uuid([0; 16]),
            highest: 0,
            server_sha: [0; 32],
            local_sha: [0; 32],
            saved_sha: None,
            seen: Measures {
                newest: Time::default(),
                version: FileVersion { major: 4, minor: 1 },
                kdf: FLOOR,
            },
        },
        account: *account,
        group: *group,
        epoch: 0,
        head: (0, [0; HASH]),
    }
}

fn random_id() -> Result<Id, ShareFail> {
    let mut b = [0u8; 16];
    random::fill(&mut b).map_err(|_| ShareFail::Store)?;
    Ok(Id::from_bytes(b))
}

/// Whether this Mac makes `shared`'s vault and the server has not confirmed
/// its `create` yet: epoch 1 and no head (SHR-01.4 steps 1 to 3).
#[must_use]
pub fn making(shared: &Shared) -> bool {
    shared.epoch > 0 && shared.head.0 == 0
}

/// SHR-01.4's first step for a family's first vault: draws the ids of the
/// group and the vault to come at `path` and gives their link ([`making`]).
/// The caller writes it to the state before [`begin`], so whatever stops the
/// rest, the same ids go on. Nothing is kept, written or sent here.
///
/// # Errors
/// [`ShareFail::Key`] without usable account keys; [`ShareFail::Vault`] when
/// something is at `path` already; [`ShareFail::Store`].
pub fn plan<K: Signer>(server: &Server<K>, path: &Path) -> Result<Shared, ShareFail> {
    let (me, _) = server.usable().map_err(|_| ShareFail::Key)?;
    if !matches!(storage::stamp(path), Ok(None)) {
        return Err(ShareFail::Vault);
    }
    let mut shared = link_for(&server.base, me, &random_id()?, &random_id()?, path);
    shared.epoch = 1;
    Ok(shared)
}

/// The device store label of `shared`'s key of `epoch` under `server`'s
/// account, while that account is the link's and not stopped (SYN-04.9,
/// SYN-06.6).
fn label_of<K: Signer>(server: &Server<K>, shared: &Shared, epoch: u64) -> Option<String> {
    let (me, keys) = server.usable().ok()?;
    (*me == shared.account).then(|| {
        let vault = &shared.link.vault_id;
        key_label(&server.base, &owner(keys), &shared.group, vault, epoch)
    })
}

/// SHR-01.4 steps 1 and 2 for the link [`plan`] gave: keeps `F_1` in `keep`
/// under the label of `server`'s account, then makes a new vault named
/// `name` with MOD-12.22's values, the key of SHR-01.1 and the KDF of
/// SHR-01.2 and saves it at the link's path. Called again after a stop it
/// goes on with the `F_1` and the file already there, and makes a file that
/// is gone again while the link shows no save by the user in it (the caller
/// keeps `saved_sha` at each save, SYN-03.3); with both done it does
/// nothing, so a caller that finds a [`making`] link when it starts calls it
/// again. The caller writes the state once more, then opens the vault by
/// [`unlock_key`]: `F_1` is given out here to nobody. Step 3 and the rest
/// are the vault's next [`run`].
///
/// # Errors
/// [`ShareFail::Key`] unless `server` holds the link's account, not
/// stopped; [`ShareFail::Store`]; [`ShareFail::Vault`] when the file cannot
/// be made (a key drawn here then goes), when the one at the path is not the
/// empty vault of the kept `F_1` (it stays, and no key is drawn), or when one
/// the user worked in is gone from there (no empty one takes its place).
pub fn begin<K: Signer>(
    server: &Server<K>,
    keep: &dyn Keep,
    shared: &mut Shared,
    name: &str,
) -> Result<(), ShareFail> {
    let path = Path::new(&shared.link.file);
    let there = !matches!(storage::stamp(path), Ok(None));
    if !making(shared) || (there && shared.link.saved_sha.is_some()) {
        return Ok(());
    }
    // Moved, or its disk is out: an empty vault here would go up for it.
    let made = shared.link.local_sha;
    if shared.link.saved_sha.is_some_and(|sha| !ct_eq(&sha, &made)) {
        return Err(ShareFail::Vault);
    }
    let label = label_of(server, shared, 1).ok_or(ShareFail::Key)?;
    let held = keep.get(&label);
    let drawn = held.is_none();
    let key = match held {
        Some(key) => key,
        // A new key opens no file that is there, and would take the place of
        // the one that does, should the device store only not give it now.
        None if there => return Err(ShareFail::Vault),
        None => {
            let key = random::bytes(VAULT_KEY_LEN).map_err(|_| ShareFail::Store)?;
            keep.put(&label, &key).map_err(|_| ShareFail::Store)?;
            key
        }
    };
    let Some((vault, bytes)) = first_file(path, &key, name) else {
        if drawn {
            let _ = keep.remove(&label);
        }
        return Err(ShareFail::Vault);
    };
    let sha = hash(&bytes);
    shared.link.root = vault.root.uuid;
    shared.link.local_sha = sha;
    shared.link.saved_sha = Some(sha);
    Ok(())
}

/// The new vault at `path`, or the one a stopped [`begin`] left there: it
/// opens with `key` and still holds no entry.
fn first_file(path: &Path, key: &SecretBytes, name: &str) -> Option<(Vault, Vec<u8>)> {
    if storage::stamp(path).ok()?.is_some() {
        let bytes = storage::read_bounded(path).ok()?;
        let vault = open(&bytes, key)?;
        let empty = vault.root.all_entries().next().is_none();
        return empty.then_some((vault, bytes));
    }
    let mut vault = larsal_core::settings::new_vault(name, now(), 1).ok()?;
    let bytes = seal(&mut vault, key).ok()?;
    #[cfg(test)]
    probe::new_file();
    storage::write_export_if(path, &bytes, &[], &|there| there.is_none()).ok()?;
    Some((vault, bytes))
}

/// SHR-01.5: `key` is the key of `epoch` of `vault`: its check equals the
/// one `state` names, compared whole in constant time.
fn fits(state: &State, vault: &VaultId, epoch: u64, key: &SecretBytes) -> bool {
    let want = epoch
        .checked_sub(1)
        .and_then(|i| usize::try_from(i).ok())
        .and_then(|i| state.vaults.get(vault)?.checks.get(i));
    want.is_some_and(|want| {
        share::key_check(&state.group_id, vault, epoch, key).is_ok_and(|got| ct_eq(want, &got))
    })
}

/// The key of `epoch` of `vault` the account `owner` holds on this Mac
/// (SHR-01.7), only while it [`fits`] `state` (SHR-01.5): one a lost race
/// left under that label counts as none.
fn held_key(
    keep: &dyn Keep,
    (address, owner): (&str, &[u8; 32]),
    state: &State,
    (vault, epoch): (&VaultId, u64),
) -> Option<SecretBytes> {
    let key = keep.get(&key_label(address, owner, &state.group_id, vault, epoch))?;
    fits(state, vault, epoch, &key).then_some(key)
}

/// SHR-01.8, SYN-03.10's last line: the key the account `owner` holds on
/// this Mac that opens `bytes`, the vault's file, and the vault: the key of
/// the state's epoch first, then the other epochs', the newest first.
// ponytail: asks the store for each epoch a list can reach (256) once the
// first key does not fit; the held epochs kept in the state are the upgrade.
fn file_key(
    keep: &dyn Keep,
    shared: &Shared,
    owner: &[u8; 32],
    bytes: &[u8],
) -> Option<(SecretBytes, Vault)> {
    if !at_floor(bytes) {
        return None;
    }
    let (address, group, vault) = (&shared.link.server, &shared.group, &shared.link.vault_id);
    let others = (1..=MAX_GROUP_ENTRIES).rev().filter(|e| *e != shared.epoch);
    std::iter::once(shared.epoch)
        .chain(others)
        .find_map(|epoch| {
            let key = keep.get(&key_label(address, owner, group, vault, epoch))?;
            let vault = open(bytes, &key)?;
            Some((key, vault))
        })
}

/// The values SYN-03.3 keeps of a version's vault (SYN-03.7), as the app
/// measures a personal one.
fn measures(v: &Vault) -> Measures {
    Measures {
        newest: larsal_core::guard::newest(v, v.read_version),
        version: v.read_version.unwrap_or(FileVersion { major: 4, minor: 0 }),
        kdf: v.encryption.kdf,
    }
}

/// SHR-01.9: the wrap of `key` (epoch `epoch` of `vault`) for `member`, to
/// its `kem_key` in the verified `state`, signed by `me`.
fn wrap_for(
    (me, keys): (&AccountId, &AccountKeys),
    state: &State,
    (vault, epoch): (&VaultId, u64),
    member: &AccountId,
    key: &SecretBytes,
) -> Option<WrapRecord> {
    let m = state.members.get(member)?;
    let info = share::wrap_info(&state.group_id, vault, epoch, member).ok()?;
    wrap_record::make(
        &m.kem_key,
        &info,
        key.expose(),
        *me.as_bytes(),
        keys.identity_private_key(),
    )
    .ok()
}

/// SHR-01.10 (with SHR-01.17): the key `record` holds for `me` at `epoch`
/// of `vault`, or `None` (`WrapInvalid`, `MSG-GROUP-BAD-KEY`) unless (1) the
/// suite is `[25722, 1, 3]`; (2) the record's info equals the info this Mac
/// builds itself; (3) the signer may manage the vault in `state` (this Mac's
/// head) and the composite signature verifies with the identity key the list
/// holds for it; (4) it opens with this Mac's X-Wing seed; and (5) the key
/// check of `(vault, epoch)` in the list holds ([`fits`]). The signer's
/// right is asked first; [`wrap_record::open`] does (1), (2), the signature
/// and (4), in that order.
#[must_use]
pub(crate) fn open_wrap(
    state: &State,
    mine: (&AccountId, &AccountKeys),
    vault: &VaultId,
    epoch: u64,
    record: &WrapRecord,
) -> Option<SecretBytes> {
    let signer = AccountId::from_bytes(record.signer);
    if !share::may_manage(state, &signer, vault) {
        return None;
    }
    let signer_key = &state.members.get(&signer)?.identity_key;
    open_signed(state, mine, (vault, epoch), record, signer_key)
}

/// [`open_wrap`] but for the signer's right, with the signer's identity key.
/// `None` for a record whose info is not the one built here: it is never
/// taken from the record.
fn open_signed(
    state: &State,
    (me, keys): (&AccountId, &AccountKeys),
    (vault, epoch): (&VaultId, u64),
    record: &WrapRecord,
    signer_key: &[u8],
) -> Option<SecretBytes> {
    let info = share::wrap_info(&state.group_id, vault, epoch, me).ok()?;
    let key = wrap_record::open(record, signer_key, &info, keys.kem_seed()).ok()?;
    fits(state, vault, epoch, &key).then_some(key)
}

/// `record` fails SHR-01.10 only because its signer, a member or a former
/// one, may not manage the vault any more: it opens to the right key with
/// the identity key the list holds or held for the signer. After an honest
/// change of Organizer every member's own wrap is such a one.
fn outlived(
    state: &State,
    mine: (&AccountId, &AccountKeys),
    path: (&VaultId, u64),
    record: &WrapRecord,
) -> bool {
    let signer = AccountId::from_bytes(record.signer);
    let signer_key = match state.members.get(&signer) {
        Some(m) => Some(&m.identity_key[..]),
        None => state
            .former(&signer)
            .and_then(|left| state.key_before(&signer, left)),
    };
    signer_key.is_some_and(|key| open_signed(state, mine, path, record, key).is_some())
}

fn wraps_path(group: &Id) -> String {
    format!("{}/{group}/wraps", routes::GROUPS)
}

fn wrap_path(group: &Id, vault: &VaultId, epoch: u64, member: &AccountId) -> String {
    format!(
        "{}/{group}/vaults/{vault}/wraps/{epoch}/{member}",
        routes::GROUPS
    )
}

/// The status of a wrap's PUT or DELETE. A 429 or a 5xx is a failed try,
/// waited out or Offline as every other request of a run (SYN-03.10).
fn wrap_status(r: &Reply) -> Result<u16, Fail> {
    match r.status {
        429 | 500..=599 => Err(other(r.status, r.retry_after)),
        s => Ok(s),
    }
}

impl<K: Signer> Server<K> {
    /// `PUT …/wraps/{epoch}/{member_id}` (SHR-01.12): the status.
    ///
    /// # Errors
    /// As [`Fail`]; a 429 or a 5xx too.
    pub(crate) fn put_wrap(
        &mut self,
        group: &Id,
        (vault, epoch): (&VaultId, u64),
        member: &AccountId,
        record: &WrapRecord,
    ) -> Result<u16, Fail> {
        let body = larsal_proto::wrap::to_json(record);
        let path = wrap_path(group, vault, epoch, member);
        let r = self.call(
            Method::Put(&body),
            &path,
            &[("content-type", "application/json")],
            MAX_JSON as u64,
        )?;
        wrap_status(&r)
    }

    /// `DELETE …/wraps/{epoch}/{member_id}` (SHR-01.12): the status.
    ///
    /// # Errors
    /// As [`Fail`]; a 429 or a 5xx too.
    pub(crate) fn delete_wrap(
        &mut self,
        group: &Id,
        (vault, epoch): (&VaultId, u64),
        member: &AccountId,
    ) -> Result<u16, Fail> {
        let path = wrap_path(group, vault, epoch, member);
        let r = self.call(Method::Delete, &path, &[], MAX_JSON as u64)?;
        wrap_status(&r)
    }

    /// `GET /v1/groups/{group_id}/wraps` (SHR-01.12): this account's wraps,
    /// from a reply of at most 4 MiB (SHR-01.17), each item read on its own.
    ///
    /// # Errors
    /// As [`Fail`]; a reply that does not read is [`Fail::Protocol`].
    pub(crate) fn wraps(
        &mut self,
        group: &Id,
    ) -> Result<Vec<Result<WrapItem, larsal_proto::Error>>, Fail> {
        let r = self.call(Method::Get, &wraps_path(group), &[], MAX_WRAPS_REPLY as u64)?;
        match r.status {
            200 => share::read_wraps(&r.body).map_err(|_| Fail::Protocol),
            s => Err(other(s, r.retry_after)),
        }
    }

    /// `GET /v1/groups/{group_id}/wraps/missing` (SHR-01.12).
    ///
    /// # Errors
    /// As [`Fail`]; a reply that does not read is [`Fail::Protocol`].
    pub(crate) fn missing(&mut self, group: &Id) -> Result<Vec<MissingItem>, Fail> {
        let path = format!("{}/missing", wraps_path(group));
        let r = self.call(Method::Get, &path, &[], MAX_JSON as u64)?;
        match r.status {
            200 => share::read_missing(&r.body).map_err(|_| Fail::Protocol),
            s => Err(other(s, r.retry_after)),
        }
    }

    /// `PUT /v1/vaults/{vault}` of a shared vault (SHR-03.10, SHR-03.16):
    /// over version `base` with `If-Match`, or version 1 with
    /// `If-None-Match: *`, with `Upload-Epoch`, `Upload-List-Head` and the
    /// composite `Upload-Signature` over SHR-03.10's field list.
    ///
    /// # Errors
    /// [`Fail::Key`] without usable account keys (nothing is sent); else as
    /// [`Fail`]; every status is a [`Reply`].
    pub(crate) fn put_shared(
        &mut self,
        vault: &VaultId,
        bytes: &[u8],
        base: Option<u64>,
        named: &Named,
    ) -> Result<Reply, Fail> {
        let new = base
            .map_or(Some(1), |b| b.checked_add(1))
            .ok_or(Fail::Protocol)?;
        let message =
            share::upload_message(vault, new, &hash(bytes), named).map_err(|_| Fail::Protocol)?;
        let signature = {
            let (_, keys) = self.usable().map_err(|_| Fail::Key)?;
            let signed =
                pq::composite_sign(keys.identity_private_key(), &message).map_err(|_| Fail::Key)?;
            base64::encode(Form::Url, &signed)
        };
        let tag = base.map(routes::etag);
        let precondition = match &tag {
            Some(tag) => ("if-match", tag.as_str()),
            None => ("if-none-match", "*"),
        };
        let epoch = named.epoch.to_string();
        let head = share::head_value(&named.head);
        let headers = [
            precondition,
            (UPLOAD_EPOCH, epoch.as_str()),
            (UPLOAD_LIST_HEAD, head.as_str()),
            (UPLOAD_SIGNATURE, signature.as_str()),
        ];
        let path = format!("{}/{vault}", routes::VAULTS);
        self.call(Method::Put(bytes), &path, &headers, MAX_JSON as u64)
    }

    /// SHR-01.13, SHR-01.10, SHR-01.11: reads this account's wraps of
    /// `group` ([`MAX_WRAPS`] at most) and opens each one of a vault its
    /// verified state lets this account read, of that vault's current or
    /// previous epoch, the only ones a server keeps (SHR-01.12); every other
    /// item is ignored (a wrap of an epoch above the state's is opened by a
    /// later run). A key that opens is kept in `keep`, under this account's
    /// label ([`key_label`]), unless the right one is there ([`held_key`]).
    /// A wrap that does not open, or whose record does
    /// not read (SHR-01.17: a suite other than the hybrid one fails step 1),
    /// is deleted on the server, once however often the reply names it; but
    /// one whose right key this Mac holds and whose signer only may not
    /// manage the vault any more stays ([`outlived`]). True when one did not
    /// open or read (`MSG-GROUP-BAD-KEY`).
    ///
    /// # Errors
    /// [`ShareFail::Key`] without usable account keys;
    /// [`ShareFail::Store`]; else [`ShareFail::Net`].
    pub(crate) fn take_wraps(&mut self, group: &Group, keep: &dyn Keep) -> Result<bool, ShareFail> {
        let state = &group.state;
        let gid = state.group_id;
        let items = self.wraps(&gid)?;
        let mut unread = false;
        let mut bad = BTreeSet::new();
        let me = {
            let (me, keys) = self.usable().map_err(|_| ShareFail::Key)?;
            let mine = (self.base.as_str(), &owner(keys));
            for item in items.into_iter().take(MAX_WRAPS) {
                let Ok(item) = item else {
                    unread = true;
                    continue;
                };
                let (vault, epoch) = (&item.vault_id, item.epoch);
                let current = state
                    .vaults
                    .get(vault)
                    .map(larsal_proto::members::Vault::epoch);
                if !Family.may_read(state, me, vault)
                    || current.is_none_or(|e| epoch > e || epoch.saturating_add(1) < e)
                {
                    continue;
                }
                let held = held_key(keep, mine, state, (vault, epoch)).is_some();
                let record = item.wrap.as_ref().ok();
                match record.and_then(|w| open_wrap(state, (me, keys), vault, epoch, w)) {
                    Some(key) if !held => {
                        keep.put(&key_label(mine.0, mine.1, &gid, vault, epoch), &key)
                            .map_err(|_| ShareFail::Store)?;
                    }
                    Some(_) => {}
                    None if held
                        && record
                            .is_some_and(|w| outlived(state, (me, keys), (vault, epoch), w)) => {}
                    None => {
                        bad.insert((item.vault_id, epoch));
                    }
                }
            }
            *me
        };
        for (vault, epoch) in &bad {
            self.delete_wrap(&gid, (vault, *epoch), &me)?;
        }
        Ok(unread || !bad.is_empty())
    }

    /// SHR-01.11's third bullet for `vault`: when this account may manage it
    /// and this Mac holds its current key, wraps that key once to each reader
    /// the server lists as missing whom this Mac's verified state also shows
    /// as a reader. The number of wraps the server took.
    ///
    /// # Errors
    /// [`ShareFail::Key`] when a wrap cannot be made; else
    /// [`ShareFail::Net`].
    pub(crate) fn heal(
        &mut self,
        group: &Group,
        vault: &VaultId,
        keep: &dyn Keep,
    ) -> Result<usize, ShareFail> {
        let state = &group.state;
        let Some(me) = self.account_id() else {
            return Ok(0);
        };
        let Some(epoch) = state
            .vaults
            .get(vault)
            .map(larsal_proto::members::Vault::epoch)
        else {
            return Ok(0);
        };
        if !share::may_manage(state, &me, vault) || !group.may(&me, Act::Wrap) {
            return Ok(0);
        }
        let mine = owner(self.usable().map_err(|_| ShareFail::Key)?.1);
        let Some(key) = held_key(keep, (&self.base, &mine), state, (vault, epoch)) else {
            return Ok(0);
        };
        let readers: BTreeSet<AccountId> = self
            .missing(&state.group_id)?
            .into_iter()
            .filter(|m| m.vault_id == *vault && m.epoch == epoch)
            .filter(|m| Family.may_read(state, &m.member_id, vault))
            .map(|m| m.member_id)
            .collect();
        let records = {
            let mine = self.usable().map_err(|_| ShareFail::Key)?;
            readers
                .into_iter()
                .map(|reader| {
                    wrap_for(mine, state, (vault, epoch), &reader, &key)
                        .map(|r| (reader, r))
                        .ok_or(ShareFail::Key)
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        let mut made = 0usize;
        for (member, record) in &records {
            if self.put_wrap(&state.group_id, (vault, epoch), member, record)? == 204 {
                made = made.saturating_add(1);
            }
        }
        Ok(made)
    }

    /// SHR-01.16, SHR-01.8: this account's blob as `GET /v1/account/keys`
    /// gives it after SYN-06.6's checks of the keys, as this Mac's copy.
    ///
    /// # Errors
    /// As the check of the keys.
    pub fn blob_copy(&mut self, keep: &dyn Keep) -> Result<Blob, AccountFail> {
        let record = self.checked_keys(keep)?;
        let account = self.account_id().ok_or(AccountFail::NoKeys)?;
        Ok(Blob {
            server: self.base.clone(),
            account,
            blob: record.blob,
        })
    }

    /// SHR-03.12 step 5: the state at the earlier head `seq`, replayed from
    /// the server's entries 1 to `seq`, each entry's hash equal to the one
    /// `held` (this Mac's verified state) holds; `None` otherwise.
    ///
    /// # Errors
    /// As [`Fail`] when no answer came: no server, a 429 or a 5xx.
    // ponytail: reads the list again from entry 1 for each version that
    // names an older head than this Mac's; a state kept per head on this
    // Mac is the upgrade if that costs too much.
    fn state_at(&mut self, held: &State, seq: u64) -> Result<Option<State>, Fail> {
        if seq == held.seq() {
            return Ok(Some(held.clone()));
        }
        let mut state = State::new(held.group_id);
        while state.seq() < seq {
            let before = state.seq();
            let path = format!(
                "{}/{}/entries/{}",
                routes::GROUPS,
                held.group_id,
                before.saturating_add(1)
            );
            let r = self.call(Method::Get, &path, &[], MAX_JSON as u64)?;
            match r.status {
                200 => {}
                s => match other(s, r.retry_after) {
                    Fail::Protocol => return Ok(None),
                    away => return Err(away),
                },
            }
            let Ok(reply) = read_entries(&r.body) else {
                return Ok(None);
            };
            for e in reply.entries {
                if state.seq() >= seq {
                    break;
                }
                let Ok(e) = e else {
                    return Ok(None);
                };
                let mine = held.hash_at(e.seq);
                let same = e.hash().is_ok_and(|h| mine.is_some_and(|m| ct_eq(&m, &h)));
                if !same || state.accept(&e, &Family).is_err() {
                    return Ok(None);
                }
            }
            if state.seq() == before {
                return Ok(None);
            }
        }
        Ok(Some(state))
    }
}

fn group_message(m: GroupMessage) -> Message {
    match m {
        GroupMessage::Fork => Message::GroupFork,
        GroupMessage::Rollback => Message::GroupRollback,
        GroupMessage::BadList | GroupMessage::NoTeams => Message::GroupBadList,
    }
}

/// A try that ends the run with `message` and the status Error.
fn end(message: Message) -> Try {
    Try::Done(Report::error(message))
}

fn failed(f: ShareFail) -> Try {
    match f {
        ShareFail::Net(f) => sync::failed(f),
        ShareFail::Key => end(Message::KeysChanged),
        ShareFail::Store | ShareFail::Vault => end(Message::Error),
    }
}

/// The unlocked shared vault a [`run`] syncs: the caller's session.
pub trait Local {
    /// Calls `step` once, as one step under the vault's lock, as a save is
    /// (SYN-03.5 step 3); not at all while something keeps the vault busy
    /// (SYN-03.4): the run then ends without a status. `step` gets the
    /// SHA-256 of the file's bytes this unlock last opened or wrote (SYN-03.5
    /// step 2 (a); `None`: neither yet) and gives the SHA-256 of what it
    /// wrote to the file, `None` when nothing: the caller keeps it as the
    /// new value and takes the file as the open vault in the same step.
    fn step(&self, step: &mut dyn FnMut(Option<[u8; 32]>) -> Option<[u8; 32]>);
}

/// The server refused the `create` of a new shared vault for good, with this
/// status (400, 403, or 409 for another group's id): `F_1` and the vault
/// file, as [`begin`] wrote it, are gone from this Mac; the caller closes
/// the vault and takes its link out of the state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused(pub u16);

/// One run of one shared vault: what it reads and moves.
struct Run<'a, K: Signer> {
    server: &'a mut Server<K>,
    group: &'a mut Group,
    pins: &'a mut Pins,
    shared: &'a mut Shared,
    keep: &'a dyn Keep,
    local: &'a dyn Local,
    clock: &'a dyn Clock,
    /// A wrap did not open or read (`MSG-GROUP-BAD-KEY`).
    bad_key: bool,
    /// What the step under the lock wrote to the file, for [`Local::step`].
    wrote: Option<[u8; 32]>,
    /// The `create` was refused for good and nothing of it is left.
    refused: Option<u16>,
}

impl<K: Signer> Run<'_, K> {
    fn synced(&self) -> Try {
        let now = self.clock.now_ms();
        Try::Done(Report::of(Status::Synced(now), Vec::new()))
    }

    /// This Mac made the vault and its version 1 is not up yet, as far as it
    /// knows (SHR-01.4 steps 1 to 4).
    fn first(&self) -> bool {
        self.shared.epoch > 0 && self.shared.link.highest == 0
    }

    /// The right key of `epoch` this account holds on this Mac
    /// ([`held_key`]).
    fn held(&self, epoch: u64) -> Option<SecretBytes> {
        let (_, keys) = self.server.usable().ok()?;
        let mine = (self.server.base.as_str(), &owner(keys));
        let vault = &self.shared.link.vault_id;
        held_key(self.keep, mine, &self.group.state, (vault, epoch))
    }

    /// `F_1` as this account keeps it, read once for a whole read of the list
    /// while this Mac makes V (SHR-01.4).
    fn f1(&self) -> Option<SecretBytes> {
        self.keep.get(&label_of(self.server, self.shared, 1)?)
    }

    /// SHR-02.9's read of the list. One that does not hold the head this
    /// Mac's last version named, which only moves forward (SHR-02.14,
    /// SHR-01.16), is refused and nothing of it is kept: it ends before that
    /// head (`MSG-GROUP-ROLLBACK`) or has another entry there
    /// (`MSG-GROUP-BAD-LIST`). Only a Mac whose copy of the group is lost, or
    /// older than its state, can be shown one. The status of a list refused
    /// on its own is kept only over a copy this Mac holds: with none, its
    /// entries are the server's word alone, and their fork stops nothing for
    /// good (AT-L22).
    fn read(&mut self) -> Result<Updated, Fail> {
        let (mut group, mut pins) = (self.group.clone(), self.pins.clone());
        let updated = self.server.update(&mut group, &mut pins);
        let (seq, named) = self.shared.head;
        let at = group.state.hash_at(seq);
        if at.is_some_and(|h| ct_eq(&h, &named)) {
            (*self.group, *self.pins) = (group, pins);
            return updated;
        }
        match updated {
            Ok(Updated::Refused(_)) if self.group.state.seq() == 0 => {}
            Ok(Updated::Refused(_)) => {
                self.group.status = group.status;
                return updated;
            }
            // A group that stopped is done without a read.
            Ok(Updated::Done) if group.status != GroupStatus::Error => {}
            _ => return updated,
        }
        self.group.status = GroupStatus::Refused;
        let message = match at {
            None => GroupMessage::Rollback,
            Some(_) => GroupMessage::BadList,
        };
        Ok(Updated::Refused(Refusal {
            message,
            seq: None,
            step: None,
        }))
    }

    /// [`Run::read`], then the gate of SHR-02.9 and SHR-02.11, then SHR-02.15:
    /// after every read of the list in a run, the one in [`Run::check`] too,
    /// so what this very read blocked, stopped or took away opens no version
    /// and no wrap, wraps nothing and uploads nothing. No other line of the
    /// run asks the gate: nothing else moves the group's status and goes on.
    ///
    /// While this Mac makes V no head says which list is V's: the group and
    /// the pins keep what this read gave only once it holds this account's
    /// own `create` ([`Run::made_here`]); else they go back to what they were
    /// (SHR-02.10, SHR-01.4).
    fn list(&mut self) -> Result<(), Try> {
        let before = making(self.shared).then(|| (self.group.clone(), self.pins.clone()));
        let listed = self.listed();
        if let Some(before) = before.filter(|_| making(self.shared)) {
            (*self.group, *self.pins) = before;
        }
        listed
    }

    /// [`Run::list`] but for what goes back.
    fn listed(&mut self) -> Result<(), Try> {
        let making = making(self.shared);
        // A member's link with no version names no head: only the group
        // `take_groups` gave says which list is V's ([`run`]).
        if !making && self.shared.head.0 == 0 && self.group.state.seq() == 0 {
            return Err(end(Message::GroupBadList));
        }
        // `F_1` is read once: all this read of the list does is weighed
        // against that one answer of the device store.
        let f1 = if making { self.f1() } else { None };
        let mut updated = self.read();
        if making && self.group.state.seq() == 0 && matches!(updated, Ok(Updated::Gone)) {
            self.create(f1.as_ref())?;
            updated = self.read();
        }
        match updated {
            Ok(Updated::Done) => {}
            Ok(Updated::Refused(x)) => return Err(end(group_message(x.message))),
            Ok(Updated::Former | Updated::Gone) if making && self.group.state.seq() == 0 => {
                return Err(self.refused(409, f1.as_ref()));
            }
            Ok(Updated::Former | Updated::Gone) => return Err(end(Message::Gone)),
            Err(f) => return Err(sync::failed(f)),
        }
        let me = self.shared.account;
        if !self.group.may(&me, Act::Open) {
            return Err(end(match self.group.status {
                GroupStatus::Error => Message::GroupFork,
                _ => Message::GroupBadList,
            }));
        }
        if making {
            // Without `F_1` to look at, the group may be this Mac's own.
            let Some(f1) = f1 else {
                return Err(end(Message::Error));
            };
            let Some(hash) = self.made_here(&me, &f1) else {
                return Err(self.refused(409, Some(&f1)));
            };
            self.shared.head = (1, hash);
        }
        // SHR-02.15: taken out at this Mac's verified head (or the vault
        // left the group): nothing more is asked (E18-S5 wipes).
        if !Family.may_read(&self.group.state, &me, &self.shared.link.vault_id) {
            return Err(end(Message::Gone));
        }
        Ok(())
    }

    /// SHR-01.4 step 3 for a group the server does not hold: the same
    /// `create` each time, with the link's ids and the check of `f1`, the
    /// kept `F_1` (`MSG-GROUP-WAITING-KEY` without it), once the file of step
    /// 2 is there.
    fn create(&mut self, f1: Option<&SecretBytes>) -> Result<(), Try> {
        self.step(|run, proven| run.own(proven)?.ok_or_else(|| end(Message::LocalFile)))?;
        let (group, vault) = (self.shared.group, self.shared.link.vault_id);
        let check = f1.and_then(|key| share::key_check(&group, &vault, 1, key).ok());
        let Some(check) = check else {
            return Err(end(Message::GroupWaitingKey));
        };
        match self.server.create_group_with(group, vault, check) {
            Ok(Ok(made)) => *self.group = made,
            // One of this Mac's own that came in late, or another create:
            // the list says which.
            Ok(Err(409)) => {}
            Ok(Err(status)) => return Err(self.refused(status, f1)),
            Err(f) => return Err(sync::failed(f)),
        }
        Ok(())
    }

    /// The hash of the group's `create` when it is this account's own, for
    /// this vault, with the key check of `f1`, the kept `F_1`.
    fn made_here(&self, me: &AccountId, f1: &SecretBytes) -> Option<[u8; HASH]> {
        let state = &self.group.state;
        let (_, keys) = self.server.usable().ok()?;
        let mine = self.group.takes(me, keys.identity_public_key())
            && state.members.get(me)?.joined_seq == 1
            && fits(state, &self.shared.link.vault_id, 1, f1);
        mine.then(|| state.hash_at(1)).flatten()
    }

    /// The `create` was refused for good, or the group of the link's id is
    /// not this account's own: the file as [`begin`] wrote it goes, then
    /// `F_1`, and by [`Refused`] the link. A file that holds anything else, or
    /// is not there to look at, may be the user's work, and without `f1`, the
    /// one read of `F_1`, the group may be this Mac's own: then all three
    /// stay.
    fn refused(&mut self, status: u16, f1: Option<&SecretBytes>) -> Try {
        let left = self.step(|run, _| {
            let path = Path::new(&run.shared.link.file);
            let as_made = f1.is_some()
                && storage::read_bounded(path)
                    .is_ok_and(|b| ct_eq(&hash(&b), &run.shared.link.local_sha));
            if as_made && std::fs::remove_file(path).is_ok() {
                if let Some(label) = label_of(run.server, run.shared, 1) {
                    let _ = run.keep.remove(&label);
                }
                run.refused = Some(status);
            }
            Ok(())
        });
        left.map_or_else(|busy| busy, |()| end(Message::Error))
    }

    /// SHR-01.13's read of this account's wraps.
    fn wraps(&mut self) -> Result<(), Try> {
        let bad = self
            .server
            .take_wraps(self.group, self.keep)
            .map_err(failed)?;
        self.bad_key |= bad;
        Ok(())
    }

    /// SHR-01.11's third bullet for this vault.
    fn heal(&mut self) -> Result<(), Try> {
        let vault = self.shared.link.vault_id;
        self.server
            .heal(self.group, &vault, self.keep)
            .map_err(failed)?;
        Ok(())
    }

    /// `f` as one step under the vault's lock ([`Local::step`]).
    fn step<T>(
        &mut self,
        f: impl FnOnce(&mut Self, Option<[u8; 32]>) -> Result<T, Try>,
    ) -> Result<T, Try> {
        let local = self.local;
        let mut f = Some(f);
        let mut out = None;
        local.step(&mut |proven| {
            if let Some(f) = f.take() {
                out = Some(f(self, proven));
            }
            self.wrote.take()
        });
        // Busy: as the personal run.
        out.unwrap_or_else(|| {
            Err(Try::Done(Report {
                status: None,
                messages: Vec::new(),
            }))
        })
    }

    /// SYN-03.5 step 2 (a): the file's bytes while they are the ones this
    /// unlock last opened or wrote (`proven`); `None` when no file is there.
    fn own(&self, proven: Option<[u8; 32]>) -> Result<Option<Vec<u8>>, Try> {
        let path = Path::new(&self.shared.link.file);
        if matches!(storage::stamp(path), Ok(None)) {
            return Ok(None);
        }
        storage::read_bounded(path)
            .ok()
            .filter(|bytes| proven.is_some_and(|p| ct_eq(&p, &hash(bytes))))
            .map(Some)
            .ok_or_else(|| end(Message::LocalFile))
    }

    /// The vault of the file's `bytes`, with whichever of this account's
    /// keys opens it.
    fn opened(&self, bytes: &[u8]) -> Result<Vault, Try> {
        let (_, keys) = self
            .server
            .usable()
            .map_err(|_| end(Message::KeysChanged))?;
        match file_key(self.keep, self.shared, &owner(keys), bytes) {
            Some((_, vault)) => Ok(vault),
            None => Err(end(Message::LocalFile)),
        }
    }

    /// The safe save (APP-05) of `bytes` over the file, which held `old`, or
    /// where no file is: never over what another program wrote meanwhile.
    fn save(&mut self, old: Option<&[u8]>, bytes: &[u8]) -> Result<(), Try> {
        let path = Path::new(&self.shared.link.file);
        let other_file = match old {
            Some(old) => {
                let last = Some(storage::checksum(old));
                match storage::save(&SaveRequest::plain(path, bytes, last, Path::new(""))) {
                    Ok(_) => None,
                    Err(e) => Some(matches!(e, SaveError::ChangedOnDisk(_))),
                }
            }
            None => {
                #[cfg(test)]
                probe::new_file();
                storage::write_export_if(path, bytes, &[], &|there| there.is_none())
                    .err()
                    .map(|e| e.kind() == ErrorKind::AlreadyExists)
            }
        };
        match other_file {
            None => {
                let sha = hash(bytes);
                self.shared.link.saved_sha = Some(sha);
                self.wrote = Some(sha);
                Ok(())
            }
            Some(true) => Err(end(Message::LocalFile)),
            Some(false) => Err(end(Message::Error)),
        }
    }

    /// One try; `Err` for one that ended early.
    fn one_try(&mut self) -> Result<Try, Try> {
        // SYN-04.9: V is its account's alone. With none on this Mac, or
        // another one of that server, V is signed out.
        if self.server.account_id() != Some(self.shared.account) {
            return Err(sync::failed(Fail::SignedOut));
        }
        if self.server.stopped() {
            return Err(end(Message::KeysChanged));
        }
        // SHR-02.9 first, then this account's keys (SHR-01.13), then the
        // missing wraps; the maker's own come after version 1 (SHR-01.4).
        self.list()?;
        self.wraps()?;
        if !self.first() {
            self.heal()?;
        }
        let (vault, highest) = (self.shared.link.vault_id, self.shared.link.highest);
        let r = self.server.get(&vault, highest).map_err(sync::failed)?;
        match r.status {
            // SHR-01.4 step 4: the entry is in, no version yet (also after a
            // crash after step 3). A member before the maker's first upload
            // has nothing to take yet.
            404 if self.first() => self.send(None),
            404 if highest == 0 => Ok(self.synced()),
            304 if highest > 0 => self.send(Some(highest)),
            200 => self.take(&r),
            _ => Err(sync::other(&r)),
        }
    }

    /// SHR-03.12, SHR-01.3, SHR-01.13 and SYN-03.5 step 3 on a downloaded
    /// version.
    fn take(&mut self, r: &Reply) -> Result<Try, Try> {
        let version = r.version.ok_or_else(|| end(Message::Error))?;
        let listed = self.group.state.seq();
        let (epoch, head) = self.check(r, version)?;
        if !at_floor(&r.body) {
            return Err(end(Message::GroupBadVersion));
        }
        // The check read new entries: the wraps of their epochs count now.
        if self.group.state.seq() > listed {
            self.wraps()?;
        }
        let Some(key) = self.held(epoch) else {
            return Err(end(Message::GroupWaitingKey));
        };
        let Some(mut copy) = open(&r.body, &key) else {
            return Err(end(Message::GroupBadVersion));
        };
        let seen = measures(&copy);
        let up = self.may_upload();
        // SYN-03.5 step 3: the open vault is the source, the copy the target;
        // MOD-11's server sync. A result is keyed for its upload (SHR-01.14),
        // or by the version's key when none may follow; it differs from
        // `local_sha` until it is uploaded.
        let (changed, bytes) = self.step(|run, proven| {
            let own = run.own(proven)?;
            let changed = match &own {
                // A Mac that never accepted a version has no file yet.
                None if run.shared.epoch == 0 => false,
                None => return Err(end(Message::LocalFile)),
                Some(mine) => {
                    let mine = run.opened(mine)?;
                    let options =
                        larsal_core::merge::Options::new(larsal_core::merge::Kind::ServerSync);
                    match larsal_core::merge::merge(&mut copy, &mine, &options, now()) {
                        Ok(m) => !m.changes.is_empty(),
                        Err(_) => return Err(end(Message::Error)),
                    }
                }
            };
            let bytes = if changed {
                let key = up.as_ref().map_or(&key, |(_, current)| current);
                seal(&mut copy, key).map_err(failed)?
            } else {
                r.body.clone()
            };
            run.save(own.as_deref(), &bytes)?;
            Ok((changed, bytes))
        })?;
        // Accepted. SHR-01.4 step 5 follows when it is this Mac's own version
        // 1, whose reply was lost.
        let first = self.first();
        let sha = hash(&r.body);
        let link = &mut self.shared.link;
        let warned = sync::warnings(&link.seen, &seen);
        sync::record(link, version, sha, &seen);
        link.root = copy.root.uuid;
        if !changed {
            link.local_sha = sha;
        }
        self.shared.epoch = epoch;
        self.shared.head = head;
        let healed = if first { self.heal() } else { Ok(()) };
        let rest = healed.and_then(|()| match up {
            _ if !changed => Ok(self.synced()),
            Ok((named, _)) => self.put(&bytes, Some(version), &named, &measures(&copy)),
            Err(message) => Err(end(message)),
        });
        Ok(rest.unwrap_or_else(|t| t).with_messages(warned))
    }

    /// SHR-03.12's seven steps; the version's epoch and named head. A server
    /// that does not answer steps 2 and 5 is away, not wrong (SYN-03.10).
    fn check(&mut self, r: &Reply, version: u64) -> Result<(u64, (u64, [u8; HASH])), Try> {
        let bad = || end(Message::GroupBadVersion);
        // 1. The four headers, present and well formed.
        let (Some(signer), Some(signature), Some(epoch), Some(head)) =
            (r.signer, r.signature.as_ref(), r.epoch, r.head)
        else {
            return Err(bad());
        };
        // 2. The list first when the named head is above this Mac's; then
        // the signature with the key the verified list holds for the signer.
        if head.0 > self.group.state.seq() {
            self.list()?;
        }
        let vault = self.shared.link.vault_id;
        let named = Named {
            group: self.shared.group,
            epoch,
            head,
        };
        let state = &self.group.state;
        let signed = state
            .key_before(&signer, head.0.saturating_add(1))
            .is_some_and(|key| {
                share::upload_message(&vault, version, &hash(&r.body), &named)
                    .is_ok_and(|m| pq::composite_verify(key, &m, signature).is_ok())
            });
        if !signed {
            return Err(bad());
        }
        // 3. SHR-02.12 on the named head.
        if head.0 > state.seq() {
            return Err(bad());
        }
        if !state.hash_at(head.0).is_some_and(|h| ct_eq(&h, &head.1)) {
            if state.members.contains_key(&signer) {
                self.group.status = GroupStatus::Error;
                return Err(end(Message::GroupFork));
            }
            return Err(bad());
        }
        // 4. At this Mac's head the signer may still edit the vault.
        if !share::may_edit(state, &signer, &vault) {
            return Err(bad());
        }
        // 5. At the named head the signer could edit it, at that epoch.
        let then = self
            .server
            .state_at(&self.group.state, head.0)
            .map_err(sync::failed)?
            .ok_or_else(bad)?;
        let epoch_then = then
            .vaults
            .get(&vault)
            .map(larsal_proto::members::Vault::epoch);
        if !share::may_edit(&then, &signer, &vault) || epoch_then != Some(epoch) {
            return Err(bad());
        }
        // 6. Neither the epoch nor the named seq below the last accepted.
        if epoch < self.shared.epoch || head.0 < self.shared.head.0 {
            return Err(bad());
        }
        // 7. SYN-03.7's version and hash guard.
        let link = &self.shared.link;
        let same = ct_eq(&hash(&r.body), &link.server_sha);
        if version < link.highest || (version == link.highest && !same) {
            return Err(bad());
        }
        Ok((epoch, head))
    }

    /// What an upload needs at this Mac's head, past [`Run::list`]'s gate: the
    /// right to edit, SHR-03.10's values and the current epoch's key
    /// (SHR-01.14); else the message that says why nothing goes up.
    fn may_upload(&self) -> Result<(Named, SecretBytes), Message> {
        let state = &self.group.state;
        let vault = &self.shared.link.vault_id;
        if !share::may_edit(state, &self.shared.account, vault) {
            return Err(Message::NoWrite);
        }
        let epoch = state
            .vaults
            .get(vault)
            .map(larsal_proto::members::Vault::epoch)
            .ok_or(Message::GroupBadList)?;
        let key = self.held(epoch).ok_or(Message::GroupWaitingKey)?;
        let named = Named {
            group: state.group_id,
            epoch,
            head: state.head(),
        };
        Ok((named, key))
    }

    /// SYN-03.5 step 2, SHR-01.14: this Mac's file over version `base`, or as
    /// version 1 (SHR-01.4 step 4): nothing when it is as the last run left
    /// it, else keyed by the current epoch's key and saved, then sent.
    fn send(&mut self, base: Option<u64>) -> Result<Try, Try> {
        let up = self.may_upload();
        let sent = self.step(|run, proven| {
            let Some(own) = run.own(proven)? else {
                return Err(end(Message::LocalFile));
            };
            if base.is_some() && ct_eq(&hash(&own), &run.shared.link.local_sha) {
                return Ok(None);
            }
            let (named, key) = up.map_err(end)?;
            let mut vault = run.opened(&own)?;
            let bytes = seal(&mut vault, &key).map_err(failed)?;
            run.save(Some(&own), &bytes)?;
            Ok(Some((bytes, named, measures(&vault))))
        })?;
        match sent {
            None => Ok(self.synced()),
            Some((bytes, named, seen)) => self.put(&bytes, base, &named, &seen),
        }
    }

    /// SYN-03.5 step 4: the file's `bytes` over version `base`; version 1 is
    /// followed by SHR-01.4 step 5's wraps. Only the state moves: the file
    /// may hold a newer save by now, which the next run then sends.
    fn put(
        &mut self,
        bytes: &[u8],
        base: Option<u64>,
        named: &Named,
        seen: &Measures,
    ) -> Result<Try, Try> {
        let vault = self.shared.link.vault_id;
        let r = self
            .server
            .put_shared(&vault, bytes, base, named)
            .map_err(sync::failed)?;
        if !matches!(r.status, 200 | 201) {
            return Err(sync::other(&r));
        }
        let version = base.unwrap_or(0).saturating_add(1);
        if r.version != Some(version) {
            return Err(end(Message::Error));
        }
        let first = self.first();
        let sha = hash(bytes);
        let link = &mut self.shared.link;
        sync::record(link, version, sha, seen);
        link.local_sha = sha;
        self.shared.epoch = named.epoch;
        self.shared.head = named.head;
        if first {
            self.heal()?;
        }
        Ok(self.synced())
    }
}

/// One run of a shared vault (SYN-03.5 with SHR-03.10 to SHR-03.12), in the
/// tries of every run (SYN-03.6, SYN-03.10); each try updates the list and
/// the keys first, so one after a 412 does too (SHR-03.11). `group` is this
/// Mac's copy of the vault's group, or `Group::new` for a link whose `create`
/// is not confirmed ([`making`]) or whose copy is lost while the link names a
/// head: that head, the one the link's last version named, then says which
/// list is V's. A member's link with no version yet names no head: it takes
/// the group [`Server::take_groups`] gave, and with `Group::new` the run
/// ends with `MSG-GROUP-BAD-LIST` and asks nothing (SHR-02.10). While V is
/// made, `group` and `pins` keep a list only once it holds this account's
/// own `create`. `group`, `pins` and `shared` hold what the run moved, also
/// when it ended early; the caller writes them to the groups file, then to
/// the state file.
///
/// Unlocked vaults only (SHR-01.11, SYN-03.4): it takes the vault's keys
/// from `keep`.
///
/// # Errors
/// [`Refused`]: the vault to make came to nothing.
pub fn run<K: Signer>(
    server: &mut Server<K>,
    group: &mut Group,
    pins: &mut Pins,
    shared: &mut Shared,
    keep: &dyn Keep,
    local: &dyn Local,
    clock: &dyn Clock,
) -> Result<Report, Refused> {
    let mut run = Run {
        server,
        group,
        pins,
        shared,
        keep,
        local,
        clock,
        bad_key: false,
        wrote: None,
        refused: None,
    };
    let mut report = sync::tries(clock, || run.one_try().unwrap_or_else(|t| t));
    if run.bad_key {
        report.messages.insert(0, Message::GroupBadKey);
    }
    run.refused
        .map_or(Ok(report), |status| Err(Refused(status)))
}

/// Why [`unlock_key`] or [`unlock_with_kit`] gave no key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unlock {
    /// The account password did not open a blob copy, also when another
    /// copy is of another version: APP-06's wrong-key words; with the
    /// Recovery Kit, `MSG-ACCOUNT-RESTORE-FAILED` (never which of the two),
    /// also for a kit of another account. No vault key was read.
    WrongPassword,
    /// Every blob copy is of another version (`MSG-ACCOUNT-NEEDS-UPDATE`):
    /// none could be tried. No vault key was read.
    NeedsUpdate,
    /// This Mac holds no secrets of the vault's account any more (a drop,
    /// SYN-04.9): `MSG-SYNC-SIGNED-OUT`. Back in the account the same
    /// password opens the vault; [`unlock_with_kit`] does without a server.
    SignedOut,
    /// No link of the file, no blob copy of its account, or no key of the
    /// vault on this Mac.
    Missing,
}

/// What an unlock gives.
pub struct Unlocked {
    /// The key of the vault's file.
    pub key: SecretBytes,
    /// The blob copy that opened, for [`state::State::blob_opened`].
    pub blob: Blob,
}

/// SHR-01.8: the key of the shared vault whose file is `file`, taken from
/// `keep` only after `password` opened this Mac's copy of the account blob
/// with `K_wrap` (SYN-06.3, SYN-06.4), the newest copy first (SHR-01.16),
/// and only under the label of the identity key that copy opened to
/// ([`owner`], SHR-01.7): a state file that names another account or blob
/// copy opens to that account's labels, which hold no key of this one. It
/// is the key that opens the file, whatever epoch it is of; for a file that
/// is gone or that none opens, the key of the state's epoch, so the unlock
/// goes on to APP-06's own words. The password never leaves the Mac.
///
/// # Errors
/// [`Unlock`].
pub fn unlock_key(
    keep: &dyn Keep,
    state: &state::State,
    file: &str,
    password: &SecretString,
) -> Result<Unlocked, Unlock> {
    let shared = state.shared_at(file).ok_or(Unlock::Missing)?;
    let keys = keep
        .get(&secrets_label(&shared.link.server, &shared.account))
        .and_then(|item| from_kept(&item).ok())
        .ok_or(Unlock::SignedOut)?;
    unlock(keep, state, shared, keys.account_secret(), password)
}

/// [`unlock_key`] with the account secret of the Recovery Kit in place of
/// the one this Mac held, for a vault that is [`Unlock::SignedOut`]
/// (SYN-04.9, SHR-01.8): no server is asked, so one that turns this Mac away
/// keeps nobody out of their own copy. `kit` and `password` are both needed.
///
/// # Errors
/// [`Unlock`]; a kit of another account than the link's is a
/// [`Unlock::WrongPassword`], told before any KDF runs.
pub fn unlock_with_kit(
    keep: &dyn Keep,
    state: &state::State,
    file: &str,
    kit: &Kit,
    password: &SecretString,
) -> Result<Unlocked, Unlock> {
    let shared = state.shared_at(file).ok_or(Unlock::Missing)?;
    if kit.account_id() != shared.account {
        return Err(Unlock::WrongPassword);
    }
    unlock(keep, state, shared, kit.secret(), password)
}

fn unlock(
    keep: &dyn Keep,
    state: &state::State,
    shared: &Shared,
    secret: &SecretBytes,
    password: &SecretString,
) -> Result<Unlocked, Unlock> {
    let mut why = Unlock::Missing;
    let mut opened = None;
    for blob in state.blobs_of(&shared.link.server, &shared.account) {
        let keys = open_blob(&blob.blob, &blob.account, secret, password).and_then(|plain| {
            let secret = SecretBytes::new(secret.expose().to_vec());
            AccountKeys::from_blob(secret, &plain).map_err(|_| AccountFail::RestoreFailed)
        });
        match keys {
            Ok(keys) => {
                opened = Some((blob.clone(), owner(&keys)));
                break;
            }
            // A mistyped password says so, whatever other copy is there.
            Err(AccountFail::NeedsUpdate) if why == Unlock::Missing => why = Unlock::NeedsUpdate,
            Err(AccountFail::NeedsUpdate) => {}
            Err(_) => why = Unlock::WrongPassword,
        }
    }
    let (blob, owner) = opened.ok_or(why)?;
    let bytes = storage::read_bounded(Path::new(&shared.link.file)).unwrap_or_default();
    let key = file_key(keep, shared, &owner, &bytes)
        .map(|(key, _)| key)
        .or_else(|| {
            keep.get(&key_label(
                &shared.link.server,
                &owner,
                &shared.group,
                &shared.link.vault_id,
                shared.epoch,
            ))
        })
        .ok_or(Unlock::Missing)?;
    Ok(Unlocked { key, blob })
}

/// Test-only seams on this thread: the KDF runs [`open`] reached (SHR-01
/// T03), and a step that runs once right before a new file of V is written
/// (between the look at its path and the write).
#[cfg(test)]
pub(crate) mod probe {
    use std::cell::{Cell, RefCell};

    thread_local! {
        static KDF: Cell<usize> = const { Cell::new(0) };
        static NEW_FILE: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
    }

    pub(crate) fn kdf() {
        KDF.with(|n| n.set(n.get().saturating_add(1)));
    }

    pub(crate) fn kdf_runs() -> usize {
        KDF.with(Cell::get)
    }

    /// `f` runs once, right before the next new file of V is written.
    pub(crate) fn before_new_file(f: impl FnOnce() + 'static) {
        NEW_FILE.with(|s| *s.borrow_mut() = Some(Box::new(f)));
    }

    pub(crate) fn new_file() {
        if let Some(f) = NEW_FILE.with(|s| s.borrow_mut().take()) {
            f();
        }
    }
}

//! Containers (INT-08.6, INT-08.8, INT-08.9, INT-08.12 to INT-08.14,
//! INT-08.33, INT-08.35, INT-08.36): the vault file a share reads and
//! writes, or a zip archive around it.

use crate::{Error, NotShare};
use larsal_core::edit::SHARED_KEY;
use larsal_core::import::{self, ImportError, zip};
use larsal_core::{origin, recycle, storage};
use larsal_crypto::kdf::{CostReport, Host};
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_format::detect::SIGNATURE_1;
use larsal_format::keys::Credentials;
use larsal_format::limits::{Limit, Limits};
use larsal_format::{Clock, Opened, OpenedVault, Saved};
use larsal_model::custom_data::same_key;
use larsal_model::settings::Compression;
use larsal_model::{DeletedObject, Group, Icon, Time, Uuid, Vault};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// The name of the zip entry that holds the vault (INT-08.9 entry 2),
/// stored encoded (AGENTS rule 1).
pub const VAULT_ENTRY: &[u8] = &[
    0x63, 0x6F, 0x6E, 0x74, 0x61, 0x69, 0x6E, 0x65, 0x72, 0x2E, 0x73, 0x68, 0x61, 0x72, 0x65, 0x2E,
    0x6B, 0x64, 0x62, 0x78,
];

/// The first bytes of a zip archive (a local header).
pub const ZIP_START: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];

/// The share key (INT-08.6): exactly one part, the share password; an
/// empty password is the empty password part, never "no password"
/// (FMT-04.2). No key file, no hardware key.
#[must_use]
pub fn credentials(password: &SecretString) -> Credentials<'_> {
    Credentials {
        password: Some(password),
        ..Credentials::default()
    }
}

/// Opens a container's bytes with the share key (INT-08.8, INT-08.9,
/// INT-08.36). By its first bytes: `03 D9 A2 9A` is an unsigned
/// container; `50 4B 03 04` a zip archive, whose one entry named
/// [`VAULT_ENTRY`] (exact bytes) is the vault and every other entry, the
/// signature included, is ignored; anything else is not a share file.
///
/// Guarantees: the archive is read by larsal-core's ZIP reader inside
/// `limits.total_file`, and its vault entry never inflates past it
/// (AT-A06); the vault is read under `limits` (FMT-08.12, AT-A08); a KDF
/// cost in the ask band is refused like one above a ceiling, without a
/// question and before any key work (AT-A05). Every share item below the
/// container's root is dropped (INT-08.33). The open time comes from `clock`
/// (B17).
///
/// # Errors
/// [`Error::NotShare`] (MI08-04) or [`Error::Vault`] (MI08-02).
pub fn open(
    file: &[u8],
    password: &SecretString,
    host: &mut Host,
    limits: &Limits,
    clock: Clock,
) -> Result<OpenedVault, Error> {
    let zipped;
    let vault_file = match file.first_chunk::<4>() {
        Some(&SIGNATURE_1) => file,
        Some(&ZIP_START) => {
            zipped = vault_entry(file, limits)?;
            zipped.expose()
        }
        _ => return Err(Error::NotShare(NotShare::UnknownKind)),
    };
    let mut opened = match larsal_format::open(
        vault_file,
        &credentials(password),
        host,
        limits,
        None,
        clock,
    ) {
        Ok(Opened::Vault(v)) => *v,
        Ok(Opened::Ask(_)) => {
            return Err(Error::Vault(larsal_format::Error::TooLarge(Limit::KdfCost)));
        }
        Err(e) => return Err(Error::Vault(e)),
    };
    for g in &mut opened.vault.root.groups {
        strip(g, None);
    }
    // MOD-12.17: every Password protected from the read on; no time moves.
    larsal_core::settings::protect_all_passwords(&mut opened.vault);
    Ok(opened)
}

/// [`open`] on the file at `path` (INT-08.16 step 1). A file that is not
/// regular is refused without waiting on it; one over the vault file limit
/// before it is read.
///
/// # Errors
/// [`Error::Io`] with the system's reason, or those of [`open`].
pub fn open_file(
    path: &Path,
    password: &SecretString,
    host: &mut Host,
    limits: &Limits,
    clock: Clock,
) -> Result<OpenedVault, Error> {
    open(&read_file(path)?, password, host, limits, clock)
}

/// The bytes of the file at `path` for [`open`]: a file that is not
/// regular is refused without waiting on it; one over the vault file limit
/// before it is read.
///
/// # Errors
/// [`Error::Io`] with the system's reason; `TooLarge(TotalFile)`.
pub fn read_file(path: &Path) -> Result<Vec<u8>, Error> {
    storage::read_bounded(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::FileTooLarge => {
            Error::Vault(larsal_format::Error::TooLarge(Limit::TotalFile))
        }
        kind => Error::Io(kind),
    })
}

/// The vault entry of a zip container.
fn vault_entry(file: &[u8], limits: &Limits) -> Result<SecretBytes, Error> {
    if file.len() > limits.total_file {
        return Err(Error::Vault(larsal_format::Error::TooLarge(
            Limit::TotalFile,
        )));
    }
    let archive = zip::open(file).map_err(zip_error)?;
    let mut named = archive
        .members()
        .iter()
        .filter(|m| m.name.as_bytes() == VAULT_ENTRY);
    let member = match (named.next(), named.next()) {
        (None, _) => return Err(Error::NotShare(NotShare::NoVault)),
        (Some(_), Some(_)) => return Err(Error::NotShare(NotShare::TwoVaults)),
        (Some(m), None) => m,
    };
    archive
        .read(member, limits.total_file, import::Limit::File)
        .map_err(zip_error)
}

fn zip_error(e: ImportError) -> Error {
    Error::Vault(match e {
        ImportError::TooLarge(_) => larsal_format::Error::TooLarge(Limit::TotalFile),
        ImportError::ZipUnsupported => larsal_format::Error::Unsupported,
        _ => larsal_format::Error::Corrupt,
    })
}

/// Removes every share item of `g` and the groups below it, and the
/// subtree of the recycle bin `bin` wherever it sits.
fn strip(g: &mut Group, bin: Option<Uuid>) {
    let mut stack = vec![g];
    while let Some(g) = stack.pop() {
        let key = core::str::from_utf8(SHARED_KEY).unwrap_or("");
        g.custom_data.items.retain(|i| !same_key(&i.key, key));
        g.groups.retain(|c| Some(c.uuid) != bin);
        stack.extend(g.groups.iter_mut());
    }
}

/// The container of share group `share` of `vault` (INT-08.12): a new
/// vault named after the group, recycle bin off, other metadata at
/// new-vault defaults at `now`; its root a copy of the group with its id,
/// fields, times and entries with full history; with `keep_groups` every
/// group below it too, else none; the custom icons the copies use; the whole
/// deleted-objects list of the source (FMT-15.12). Encryption: the source
/// vault's cipher and KDF, gzip (D-INT08-6); the writer draws a fresh seed
/// and salt and writes version 4.
///
/// Larsal's rules: no group of the container carries a share item
/// (INT-08.33, D-INT08-5); the recycle bin and everything in it stay out
/// (INT-08.35, D-INT08-8); a share group inside the bin is inactive.
/// Every field keeps its text as written: no reference or placeholder is
/// resolved, so no value from outside the share enters the container
/// (INT-08.13, F-140: MOD-08's "references can exfiltrate").
///
/// # Errors
/// [`Error::NoGroup`] when `vault` has no group `share`;
/// [`Error::Recycled`] when the group is in the recycle bin.
pub fn build(share: Uuid, keep_groups: bool, vault: &Vault, now: Time) -> Result<Vault, Error> {
    let group = vault.root.find_group(share).ok_or(Error::NoGroup)?;
    if recycle::group_in_bin(vault, share) {
        return Err(Error::Recycled);
    }
    let mut root = group.duplicate();
    if !keep_groups {
        root.groups.clear();
    }
    strip(&mut root, recycle::bin_id(vault));
    // INT-08.32: what a share brought and a user moved in stays this vault's own.
    origin::strip_tree(&mut root);
    let mut c = Vault::new(root, now);
    c.meta.name.clone_from(&group.name);
    c.meta.recycle_bin_enabled = false;
    c.encryption = larsal_model::settings::Encryption {
        compression: Compression::Gzip,
        ..vault.encryption
    };
    c.deleted_objects = deleted_list(share, group, vault);
    let used = used_icons(&c.root);
    c.meta.custom_icons = vault
        .meta
        .custom_icons
        .iter()
        .filter(|i| used.contains(&i.uuid))
        .cloned()
        .collect();
    Ok(c)
}

/// INT-08.32: the list a container takes: the plain records, a user's, and the rows
/// `origin::export_rows` allows, as (id, time). Never another share's rows, so a member
/// of one share cannot erase in another through an export. A list past the format's
/// limit loses its last rows: such a deletion does not reach, and the export can be saved.
fn deleted_list(share: Uuid, group: &Group, vault: &Vault) -> Vec<DeletedObject> {
    let inside: HashSet<Uuid> = group.subtree().iter().map(|g| g.uuid).collect();
    debug_assert!(inside.contains(&share));
    let mut seen: HashSet<(Uuid, Time)> = vault
        .deleted_objects
        .iter()
        .map(|d| (d.uuid, d.deleted_at))
        .collect();
    let mut list = vault.deleted_objects.clone();
    for (id, at) in origin::export_rows(vault, share, &inside) {
        if seen.insert((id, at)) {
            list.push(DeletedObject {
                uuid: id,
                deleted_at: at,
                unknown: Vec::new(),
            });
        }
    }
    list.truncate(Limits::DEFAULT.deleted_objects);
    list
}

/// The custom icon ids that groups, entries and history items below `root`
/// use.
fn used_icons(root: &Group) -> HashSet<Uuid> {
    let custom = |i: Icon| match i {
        Icon::Custom(id) => Some(id),
        Icon::Standard(_) => None,
    };
    let mut out = HashSet::new();
    for g in root.subtree() {
        out.extend(custom(g.icon));
        for e in &g.entries {
            out.extend(custom(e.icon));
            out.extend(e.history.iter().filter_map(|h| custom(h.icon)));
        }
    }
    out
}

/// Writes `container` to `path` as an unsigned container (INT-08.8,
/// INT-08.14): larsal-format builds it under the share key with fresh random
/// values, version 4; larsal-core's storage writes it atomically with mode
/// 0600, a link at `path` replaced, never followed (APP-05, SD-09, AT-I06).
/// No backup. A KDF cost in the ask band runs: the settings are the source
/// vault's, approved when it was opened (CRY-02.14: a save never asks).
/// Returns [`crate::run::head`] of the bytes written, so the writer's own
/// export is never imported back (INT-08.17). The file of a path in `keep`
/// (the open vaults' files and their backups) is never replaced: checked
/// after the KDF, in the folder the write uses (INT-08.34, F-162). The save
/// time comes from `clock` (B17).
///
/// # Errors
/// [`Error::Vault`] from the writer; [`Error::Io`] with the system's
/// reason (MI08-07), `PermissionDenied` for a file in `keep`. On any error
/// the file at `path` is unchanged.
pub fn write_file(
    path: &Path,
    container: &Vault,
    password: &SecretString,
    host: &mut Host,
    limits: &Limits,
    keep: &[PathBuf],
    clock: Clock,
) -> Result<[u8; 32], Error> {
    let bytes = file_bytes(container, password, host, limits, clock)?;
    storage::write_export_except(path, &bytes, keep).map_err(|e| Error::Io(e.kind()))?;
    Ok(crate::run::head(&bytes))
}

/// What an export may replace at its path (INT-08.34): only [`look`] makes
/// one, and [`write_share`] needs one.
#[derive(Debug)]
pub struct Looked(Option<storage::Stamp>);

/// INT-08.34: a share never replaces a file Larsal did not write as this
/// share's container. Nothing at `path` may be created. A regular file there
/// may be replaced only when its first bytes are `record`, the head of the
/// last container this share wrote (hex), or when it opens with the share key
/// and has a container's shape (INT-08.12), so the other side's rewrite is
/// kept. Anything else is refused before the KDF: a link, a folder, a FIFO, a
/// file that does not open. A container is opened with `clock` (B17).
///
/// # Errors
/// [`Error::NotThisShare`] (MI08-26); [`Error::Io`] with the system's reason
/// when the folder cannot be read.
pub fn look(
    path: &Path,
    password: &SecretString,
    host: &mut Host,
    limits: &Limits,
    record: Option<&str>,
    clock: Clock,
) -> Result<Looked, Error> {
    let seen = storage::stamp(path).map_err(|e| Error::Io(e.kind()))?;
    if seen.is_some_and(|s| {
        s.kind != storage::NodeType::File || !ours(path, password, host, limits, record, clock)
    }) {
        return Err(Error::NotThisShare);
    }
    Ok(Looked(seen))
}

/// The only write a share's export makes: [`write_file`], and what `looked`
/// saw must still be there at the rename, in the folder the write uses
/// (INT-08.34). The save time comes from `clock` (B17).
///
/// # Errors
/// [`Error::Io`] with `AlreadyExists` when the file changed after the look;
/// else as [`write_file`]. On any error the file at `path` is unchanged.
#[allow(clippy::too_many_arguments)]
pub fn write_share(
    path: &Path,
    container: &Vault,
    password: &SecretString,
    host: &mut Host,
    limits: &Limits,
    keep: &[PathBuf],
    looked: &Looked,
    clock: Clock,
) -> Result<[u8; 32], Error> {
    let bytes = file_bytes(container, password, host, limits, clock)?;
    storage::write_export_if(path, &bytes, keep, &|now| now == looked.0)
        .map_err(|e| Error::Io(e.kind()))?;
    Ok(crate::run::head(&bytes))
}

/// INT-08.34: the file at `path` is the last container this share wrote
/// (`record`), or a container of this share: it opens with the share key and
/// has INT-08.12's shape. A file that cannot be read is not.
fn ours(
    path: &Path,
    password: &SecretString,
    host: &mut Host,
    limits: &Limits,
    record: Option<&str>,
    clock: Clock,
) -> bool {
    let Ok(bytes) = read_file(path) else {
        return false;
    };
    record == Some(crate::run::hex(&crate::run::head(&bytes)).as_str())
        || open(&bytes, password, host, limits, clock).is_ok_and(|o| {
            !o.vault.meta.recycle_bin_enabled && o.vault.meta.name == o.vault.root.name
        })
}

/// The bytes of `container` as a file under the share key.
fn file_bytes(
    container: &Vault,
    password: &SecretString,
    host: &mut Host,
    limits: &Limits,
    clock: Clock,
) -> Result<Vec<u8>, Error> {
    let key = credentials(password);
    let mut save = |approval: Option<&CostReport>| {
        larsal_format::save(container, &key, None, host, limits, approval, clock)
            .map_err(Error::Vault)
    };
    let saved = match save(None)? {
        Saved::Ask(report) => save(Some(&report))?,
        done @ Saved::File(_) => done,
    };
    let Saved::File(file) = saved else {
        return Err(Error::Vault(larsal_format::Error::TooLarge(Limit::KdfCost)));
    };
    Ok(file.bytes)
}

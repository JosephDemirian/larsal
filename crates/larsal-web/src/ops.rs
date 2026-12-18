//! The operations of WEB-01.3's table, on one session, with WEB-01.4's
//! input fields and statuses. `abi` calls them with the input buffer it owns
//! and wipes. Here the vault's (E20-S3); in [`signin`] the sign-in, the add,
//! the account's unlock (E20-S7) and the kept account key (E20-S9), which
//! give the session its account: until then `vault_open` returns status 7
//! (out of order); in [`browse`] the open vault's search, entries and codes
//! (E20-S8b); in [`change`] one change of an entry, its file for the server
//! and the server's newer copies (E20-S10, WEB-04).
#![forbid(unsafe_code)]

pub mod browse;
pub mod change;
pub mod signin;

use crate::host;
use larsal_core::{expiry, recycle, view};
use larsal_crypto::kdf::KdfParams;
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_crypto::{hash, pq, wrap_record};
use larsal_format::keyfile::{KeyFileKey, read_key_file};
use larsal_format::keys::Credentials;
use larsal_format::{Opened, OpenedVault};
use larsal_model::json::Value;
use larsal_model::{Group, Icon, Time, Uuid, json};
use larsal_proto::account::{keypart_info, upload_message, upload_signature};
use larsal_proto::messages::{AccountId, VaultId};
use larsal_proto::routes::etag_version;
use std::collections::HashMap;
use std::io::Cursor;
use std::time::Duration;

/// WEB-01.10's `WEB_ARGON2_MAX_MEMORY`, in bytes: an open value that the
/// lead records in LD-864 before E20-S8a from E20-S3's measurements; until
/// then tests use 256 MiB, and so does this build.
pub const WEB_ARGON2_MAX_MEMORY: u64 = 256 << 20;

/// What the fallible reservation takes beyond the vault's Argon2 memory, so
/// the run finds its block whatever small allocations come between.
const RESERVE_SLACK: u64 = 1 << 20;

/// A status of WEB-01.4. 0 is success; an error leaves no reply, but for 4
/// ([`Session::refused_mib`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// An input or a server record that does not read.
    Unreadable = 1,
    /// A secret that does not open: a master password, an account password,
    /// a Recovery Kit or a PRF blob.
    WrongSecret = 2,
    /// A signature or a signer that does not verify.
    BadSignature = 3,
    /// The vault's Argon2 memory is over the ceiling, or a run's memory (a
    /// vault's or the account password's) cannot be had.
    TooCostly = 4,
    /// A file version this build does not read.
    NeedsUpdate = 5,
    /// A search query over FEA-01.32's limit.
    SearchTooLong = 6,
    /// Anything else: out of order, the random import failed.
    Other = 7,
    /// A server copy older than the newest this session has seen of its vault,
    /// or that version with other bytes (WEB-04.5 step 2).
    Older = 8,
    /// A change over a limit of MOD-01.9 or FMT-08.12 (WEB-04.9).
    TooLarge = 9,
    /// No room in memory for the vault and its copy (WEB-04.9).
    NoRoom = 10,
}

/// What an operation gives back: its reply (wiped when freed), or a status.
pub type Reply = Result<Option<SecretBytes>, Status>;

/// The account the session's unlock gave (WEB-01.7): its id, its identity
/// public key, its receiving seed and its identity private key. From
/// [`signin::account_unlock`], or the `jsc` build's seam.
pub struct Account {
    /// The account id (SYN-04.2).
    pub id: AccountId,
    /// The 1,984-byte composite identity public key.
    pub identity_public: Vec<u8>,
    /// The 32-byte X-Wing receiving seed.
    pub kem_seed: SecretBytes,
    /// The identity private key, until the lock (WEB-04.10): it signs in
    /// [`signin::device_sign`] and [`change::change_seal`], each time over the
    /// one message those build themselves.
    pub identity: SecretBytes,
}

/// The open vault: the copy that was read, and what a save needs of it.
pub struct Open {
    /// The vault as it stands, with its header and its last key.
    pub opened: Box<OpenedVault>,
    /// Its id on the server.
    id: VaultId,
    /// The server's version that `opened` is, or is merged with.
    version: u64,
    /// The master password it opened with, until the lock or another vault
    /// (WEB-04.10).
    password: SecretString,
    /// The key-file part's key, as long.
    key_file: KeyFileKey,
    /// WEB-04.5 step 4's mark: the server's copy has lost something that
    /// `opened` holds.
    lost: bool,
}

/// What wasm keeps between operations (WEB-01.3's last column).
pub struct Session {
    /// The unlocked account, if any.
    pub account: Option<Account>,
    /// The open vault, one at a time.
    pub vault: Option<Open>,
    /// The editor, the question and the change of the open vault, and what is
    /// kept for each vault (E20-S10).
    pub change: change::Change,
    /// The strength `is:weak` rated the open vault's passwords with, by
    /// entry id and change time (larsal-core's `Ratings`): numbers only.
    pub ratings: HashMap<(Uuid, Time), f64>,
    /// What the sign-in, the add, the unlock and the kept account key keep
    /// (E20-S7, E20-S9).
    pub signin: signin::Signin,
    /// The Argon2 memory ceiling in bytes (WEB-01.10).
    pub ceiling: u64,
    /// The Argon2 memory, in whole MiB rounded up, of the key derivation that
    /// was refused last: abi.rs takes it after each refusal, and gives it as
    /// status 4's reply, in decimal digits.
    pub refused_mib: Option<u64>,
    /// The `jsc` build's kept keys (`selftest`); `lock` drops them too.
    #[cfg(feature = "selftest")]
    pub kept: crate::selftest::Kept,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            account: None,
            vault: None,
            change: change::Change::default(),
            ratings: HashMap::new(),
            signin: signin::Signin::default(),
            ceiling: WEB_ARGON2_MAX_MEMORY,
            refused_mib: None,
            #[cfg(feature = "selftest")]
            kept: crate::selftest::Kept::default(),
        }
    }
}

/// Splits an input into exactly `N` fields (WEB-01.4): each a u32 big-endian
/// length and that many bytes, with nothing after the last.
///
/// # Errors
/// [`Status::Unreadable`] for a short or long input.
pub fn fields<const N: usize>(input: &[u8]) -> Result<[&[u8]; N], Status> {
    let mut out: [&[u8]; N] = [&[]; N];
    let mut rest = input;
    for slot in &mut out {
        let (len, tail) = rest.split_first_chunk::<4>().ok_or(Status::Unreadable)?;
        let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| Status::Unreadable)?;
        let (field, tail) = tail.split_at_checked(len).ok_or(Status::Unreadable)?;
        *slot = field;
        rest = tail;
    }
    if rest.is_empty() {
        Ok(out)
    } else {
        Err(Status::Unreadable)
    }
}

fn text(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes).ok()
}

/// `vault_open` (WEB-01.9). Fields: the vault id (32 hex digits), the `ETag`
/// value, the vault bytes, the `Upload-Signature` line, the `Upload-Signer`
/// value (an absent header is an empty field), the key-file part's wrap
/// record (JSON), the master password (UTF-8). Reply, as JSON:
/// `{"hash","name"}`: the SHA-256 of the file it opened, in 64 lowercase hex
/// digits, which the page sends beside the `ETag` (`Version-Hash`, E19-S2),
/// and the vault's name.
///
/// In this order, before any key work: the vault before is dropped, with its
/// editor and its credentials; the upload signature is checked with the
/// account's identity key and the account as the signer (status 3); a copy
/// older than the newest this session has seen of this vault is refused
/// (status 8, WEB-04.5 step 2); the key-file part's wrap is opened with info
/// built here (status 3); then [`unsealed`]: the KDF settings are read from
/// the outer header and an Argon2 memory over the ceiling is refused, the
/// memory is reserved fallibly (status 4, with the memory in
/// [`Session::refused_mib`] and nothing else kept), the key is derived and the
/// vault opened, at the time of `now_ms`. The master password and the key-file
/// part stay, for its saves (WEB-04.10).
///
/// # Errors
/// 7 with no account (out of order); 1 for fields or records that do not
/// read, and for an iteration count over larsal-crypto's limit; 3, 4, 8 as
/// above; 2 for a master password that does not open it; 5 for a format this
/// build does not read.
pub fn vault_open(s: &mut Session, input: &[u8]) -> Reply {
    s.vault = None;
    s.change.close();
    s.ratings.clear();
    let account = s.account.as_ref().ok_or(Status::Other)?;
    let [vault, etag, file, signature, signer, wrap, password] = fields::<7>(input)?;
    let vault = text(vault)
        .and_then(VaultId::parse)
        .ok_or(Status::Unreadable)?;

    // 1. The upload signature (SYN-03.11, SYN-01.7), and no older copy.
    let copy = signed(account, &vault, [etag, file, signature, signer])?;
    let newer = s.change.newer(&vault, &copy)?;

    // 2. The key-file part (SYN-06.9): signer and info checked here.
    let record = larsal_proto::wrap::read(wrap).map_err(|_| Status::Unreadable)?;
    if record.signer != *account.id.as_bytes() {
        return Err(Status::BadSignature);
    }
    let info = keypart_info(&account.id, &vault).map_err(|_| Status::Other)?;
    let part = wrap_record::open(&record, &account.identity_public, &info, &account.kem_seed)
        .map_err(|_| Status::BadSignature)?;

    // 3 and 4. The KDF settings and the ceiling, then the key and the vault.
    let password = text(password).ok_or(Status::Unreadable)?;
    let password = SecretString::from(password);
    let key_file =
        read_key_file(Cursor::new(part.expose()), &host::limits()).map_err(format_status)?;
    drop(part);
    let memory = (&mut s.refused_mib, s.ceiling);
    let opened = unsealed(file, (&password, &key_file), memory, 0)?;
    let given = browse::reply(&json!({
        "hash": copy.hash(),
        "name": opened.vault.meta.name.as_str(),
    }));
    if newer {
        s.change.taken(vault, copy);
    }
    s.vault = Some(Open {
        opened,
        id: vault,
        version: copy.version,
        password,
        key_file,
        lost: false,
    });
    given
}

/// A copy of a vault on the server whose upload signature holds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ServerCopy {
    /// The version its `ETag` names.
    version: u64,
    /// The SHA-256 of its file.
    sha: [u8; 32],
}

impl ServerCopy {
    /// The SHA-256 of its file in 64 lowercase hex digits: a reply gives it,
    /// so that the page can name these bytes beside the version (E19-S2's
    /// `Version-Hash`).
    fn hash(&self) -> String {
        self.sha.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// WEB-01.9 step 1 and WEB-04.5 step 1: the copy of `vault` that a reply's
/// `ETag`, bytes, `Upload-Signature` and `Upload-Signer` give, when `account`
/// signed exactly these bytes as this version of this vault.
fn signed(
    account: &Account,
    vault: &VaultId,
    [etag, file, signature, signer]: [&[u8]; 4],
) -> Result<ServerCopy, Status> {
    let version = text(etag)
        .and_then(etag_version)
        .ok_or(Status::Unreadable)?;
    let sha = sha256(file)?;
    let message = upload_message(vault, version, &sha).map_err(|_| Status::Other)?;
    let signer = text(signer).and_then(AccountId::parse);
    let signed = signer == Some(account.id)
        && upload_signature(&[signature]).is_some_and(|sig| {
            pq::composite_verify(&account.identity_public, &message, &sig).is_ok()
        });
    if signed {
        Ok(ServerCopy { version, sha })
    } else {
        Err(Status::BadSignature)
    }
}

fn sha256(bytes: &[u8]) -> Result<[u8; 32], Status> {
    let digest = hash::sha256(&[bytes]);
    digest.expose().try_into().map_err(|_| Status::Other)
}

/// WEB-01.9 steps 3 and 4: the KDF settings of `file`'s outer header within the
/// ceiling and their memory there ([`afford`]), and `beside` more bytes
/// ([`change::room`]); then the key and the vault, at the page's time.
fn unsealed(
    file: &[u8],
    (password, key_file): (&SecretString, &KeyFileKey),
    (refused_mib, ceiling): (&mut Option<u64>, u64),
    beside: usize,
) -> Result<Box<OpenedVault>, Status> {
    let limits = host::limits();
    let header = larsal_format::header::read_header(file, &limits).map_err(format_status)?;
    afford(refused_mib, ceiling, &header.kdf)?;
    change::room(beside)?;
    let credentials = Credentials {
        password: Some(password),
        key_file: Some(key_file),
        hardware_key: None,
    };
    let mut kdf_host = host::web_host(ceiling);
    let opened = larsal_format::open(
        file,
        &credentials,
        &mut kdf_host,
        &limits,
        None,
        host::clock,
    )
    .map_err(format_status)?;
    let Opened::Vault(mut opened) = opened else {
        return Err(Status::Other);
    };
    // MOD-12.17: every Password protected from the read on; no time moves.
    larsal_core::settings::protect_all_passwords(&mut opened.vault);
    Ok(opened)
}

/// [`reserve`]; `refused_mib` is then the memory that status 4's reply names
/// when it refused, else nothing (R9: 4 means the memory and nothing else).
fn afford(refused_mib: &mut Option<u64>, ceiling: u64, kdf: &KdfParams) -> Result<(), Status> {
    let afforded = reserve(kdf, ceiling);
    *refused_mib = match (afforded, kdf) {
        (Err(_), KdfParams::Argon2 { memory_kib, .. }) => Some(memory_kib.div_ceil(1024)),
        _ => None,
    };
    afforded
}

/// WEB-01.10: an Argon2 memory over `ceiling` is refused, and one under it
/// is reserved fallibly and given back at once, so a browser that cannot
/// grow memory that far gets status 4 here instead of a trap in the run.
/// AES-KDF has no memory cost and is never refused.
///
/// # Errors
/// [`Status::TooCostly`] as above, with nothing kept.
pub fn reserve(kdf: &KdfParams, ceiling: u64) -> Result<(), Status> {
    let KdfParams::Argon2 { memory_kib, .. } = kdf else {
        return Ok(());
    };
    let bytes = memory_kib.checked_mul(1024).ok_or(Status::TooCostly)?;
    if bytes > ceiling {
        return Err(Status::TooCostly);
    }
    let want = bytes
        .checked_add(RESERVE_SLACK)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(Status::TooCostly)?;
    let mut memory: Vec<u8> = Vec::new();
    memory
        .try_reserve_exact(want)
        .map_err(|_| Status::TooCostly)?;
    drop(memory);
    Ok(())
}

/// WEB-01.4's status of a larsal-format error. A key derivation larsal-crypto
/// refuses for its cost comes after [`afford`] took the memory, so it is the
/// iteration count: a file the module does not read (status 1), not 4.
#[must_use]
pub fn format_status(e: larsal_format::Error) -> Status {
    use larsal_format::Error as E;
    match e {
        E::WrongKey | E::NoCredentials | E::HardwareKey(_) => Status::WrongSecret,
        E::OldFormat | E::Unsupported => Status::NeedsUpdate,
        E::NotAVault | E::Corrupt | E::KeyFile(_) | E::TooLarge(_) => Status::Unreadable,
        E::Io(_) => Status::Other,
    }
}

/// `vault_tree` (WEB-01.3, WEB-01.11). No fields. Reply, as JSON:
/// `{"groups":[{"id","name","parent","icon"}],"entries":[{"id","group",
/// "title","username","icon","code","expired"}],"bin"}` with every group and live
/// entry in tree order (each group, then its entries, then its subgroups;
/// the recycle bin is a group, and `bin` is its id, or null while the vault has
/// none, WEB-04.9). Ids are 32 lowercase hex digits; the root's
/// parent is null. A title or user name the vault protects (its own flag or
/// the vault's protection setting, WEB-01.5) is null. A group's icon is its
/// standard icon's number, null for a custom one (a folder); an entry's
/// custom icon is icon 0 (WEB-01.11). `code` marks one-time password
/// settings and `expired` an entry past its expiry, as in the Mac's list.
/// Never a password, a protected value, a passkey field, a one-time password
/// secret or an attachment.
///
/// # Errors
/// [`Status::Other`] with no open vault; [`Status::Unreadable`] with input.
pub fn vault_tree(s: &Session, input: &[u8], now: Duration) -> Reply {
    let opened = s.vault.as_ref().ok_or(Status::Other)?;
    if !input.is_empty() {
        return Err(Status::Unreadable);
    }
    Ok(Some(SecretBytes::new(
        tree(&opened.opened.vault, now).into_bytes(),
    )))
}

/// [`vault_tree`]'s JSON of `vault` at `now`.
#[must_use]
pub fn tree(vault: &larsal_model::Vault, now: Duration) -> String {
    let now = seconds(now).into();
    let or_null = |text: Option<&str>| text.map_or(Value::Null, Value::from);
    let mut groups = Vec::new();
    let mut entries = Vec::new();
    // Pre-order, without recursion: a deep vault cannot overflow the stack.
    let mut todo: Vec<(&Group, Option<Uuid>)> = vec![(&vault.root, None)];
    while let Some((g, parent)) = todo.pop() {
        groups.push(json!({
            "id": hex(g.uuid),
            "name": g.name.as_str(),
            "parent": parent.map_or(Value::Null, |p| hex(p).into()),
            "icon": standard(g.icon).map_or(Value::Null, Value::from),
        }));
        for e in &g.entries {
            entries.push(json!({
                "id": hex(e.uuid),
                "group": hex(g.uuid),
                "title": or_null(view::shown(vault, e, "Title")),
                "username": or_null(view::shown(vault, e, "UserName")),
                "icon": standard(e.icon).unwrap_or(0),
                "code": view::has_totp_fields(e),
                "expired": expiry::is_expired(&e.times, now),
            }));
        }
        todo.extend(g.groups.iter().rev().map(|c| (c, Some(g.uuid))));
    }
    let bin = recycle::bin_id(vault).map_or(Value::Null, |id| hex(id).into());
    json!({ "groups": groups, "entries": entries, "bin": bin }).to_string()
}

/// The number of a standard icon; `None` for a custom one, which the web
/// never draws (WEB-01.11).
fn standard(icon: Icon) -> Option<i32> {
    match icon {
        Icon::Standard(n) => Some(n),
        Icon::Custom(_) => None,
    }
}

/// `now` ([`host::clock`]) in the model's whole seconds, as the Mac's lists
/// and searches take the clock.
fn seconds(now: Duration) -> Time {
    i64::try_from(now.as_secs())
        .ok()
        .and_then(Time::from_unix)
        .unwrap_or_default()
}

/// 32 lowercase hex digits.
#[must_use]
pub fn hex(id: Uuid) -> String {
    format!("{:032x}", u128::from_be_bytes(id.0))
}

/// `lock` (WEB-01.3, WEB-01.17 step 3): every session value is dropped, and
/// its types wipe; the ceiling goes back to the build's.
///
/// # Errors
/// [`Status::Unreadable`] with any input; the session is dropped anyway.
pub fn lock(s: &mut Session, input: &[u8]) -> Reply {
    *s = Session::default();
    if input.is_empty() {
        Ok(None)
    } else {
        Err(Status::Unreadable)
    }
}

#[cfg(test)]
mod tests;

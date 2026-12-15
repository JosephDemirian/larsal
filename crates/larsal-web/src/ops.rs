//! The operations of WEB-01.3's table, on one session, with WEB-01.4's
//! input fields and statuses. `abi` calls them with the input buffer it owns
//! and wipes. Here the vault's (E20-S3); in [`signin`] the sign-in, the add
//! and the account's unlock (E20-S7), which give the session its account:
//! until then `vault_open` returns status 7 (out of order).
//!
//! The rest of the table comes with its story, not as stubs (LD-881):
//! - E20-S9 (the PRF blob): `prf_keep`, `prf_open`, `prf_wrap`.
//! - E20-S8b (larsal-core in wasm): `vault_search`, `entry_detail`,
//!   `entry_value`, `otp_code`.
#![forbid(unsafe_code)]

pub mod signin;

use crate::host;
use larsal_crypto::kdf::KdfParams;
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_crypto::{hash, pq, wrap_record};
use larsal_format::keyfile::read_key_file;
use larsal_format::keys::Credentials;
use larsal_format::limits::Limit;
use larsal_format::{Opened, OpenedVault};
use larsal_model::json::{Map, Value};
use larsal_model::{Entry, Group, Icon, Time, Uuid};
use larsal_proto::account::{keypart_info, upload_message, upload_signature};
use larsal_proto::messages::{AccountId, VaultId};
use larsal_proto::routes::etag_version;
use std::io::Cursor;
use std::time::Duration;

/// WEB-01.10's `WEB_ARGON2_MAX_MEMORY`, in bytes: an open value that the
/// lead records in LD-864 before E20-S8a from E20-S3's measurements; until
/// then tests use 256 MiB, and so does this build.
pub const WEB_ARGON2_MAX_MEMORY: u64 = 256 << 20;

/// What the fallible reservation takes beyond the vault's Argon2 memory, so
/// the run finds its block whatever small allocations come between.
const RESERVE_SLACK: u64 = 1 << 20;

/// A status of WEB-01.4. 0 is success; an error leaves no reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// An input or a server record that does not read.
    Unreadable = 1,
    /// A secret that does not open: a master password, an account password
    /// or a Recovery Kit.
    WrongSecret = 2,
    /// A signature or a signer that does not verify.
    BadSignature = 3,
    /// The vault's Argon2 memory is over the ceiling, or a run's memory (a
    /// vault's or the account password's) cannot be had.
    TooCostly = 4,
    /// A file version this build does not read.
    NeedsUpdate = 5,
    /// A search query over FEA-01.32's limit (E20-S8b).
    SearchTooLong = 6,
    /// Anything else: out of order, the random import failed.
    Other = 7,
}

/// What an operation gives back: its reply (wiped when freed), or a status.
pub type Reply = Result<Option<SecretBytes>, Status>;

/// The account the session's unlock gave (WEB-01.7): its id, its identity
/// public key and its receiving seed. From [`signin::account_unlock`], or
/// the `jsc` build's seam.
pub struct Account {
    /// The account id (SYN-04.2).
    pub id: AccountId,
    /// The 1,984-byte composite identity public key.
    pub identity_public: Vec<u8>,
    /// The 32-byte X-Wing receiving seed.
    pub kem_seed: SecretBytes,
}

/// What wasm keeps between operations (WEB-01.3's last column).
pub struct Session {
    /// The unlocked account, if any.
    pub account: Option<Account>,
    /// The open vault, one at a time.
    pub vault: Option<Box<OpenedVault>>,
    /// What the sign-in, the add and the unlock keep (E20-S7).
    pub signin: signin::Signin,
    /// The Argon2 memory ceiling in bytes (WEB-01.10).
    pub ceiling: u64,
    /// The `jsc` build's kept keys (`selftest`); `lock` drops them too.
    #[cfg(feature = "selftest")]
    pub kept: crate::selftest::Kept,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            account: None,
            vault: None,
            signin: signin::Signin::default(),
            ceiling: WEB_ARGON2_MAX_MEMORY,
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
/// record (JSON), the master password (UTF-8). Reply: the vault's name.
///
/// In this order, before any key work: the vault before is dropped; the
/// upload signature is checked with the account's identity key and the
/// account as the signer (status 3); the key-file part's wrap is opened
/// with info built here (status 3); the KDF settings are read from the outer
/// header and an Argon2 memory over the ceiling is refused, then the memory
/// is reserved fallibly (status 4, nothing kept); then the key is derived
/// and the vault opened, at the time of `now_ms`.
///
/// # Errors
/// 7 with no account (out of order); 1 for fields or records that do not
/// read; 3, 4 as above; 2 for a master password that does not open it; 5
/// for a format this build does not read.
pub fn vault_open(s: &mut Session, input: &[u8]) -> Reply {
    s.vault = None;
    let account = s.account.as_ref().ok_or(Status::Other)?;
    let [vault, etag, file, signature, signer, wrap, password] = fields::<7>(input)?;
    let vault = text(vault)
        .and_then(VaultId::parse)
        .ok_or(Status::Unreadable)?;
    let version = text(etag)
        .and_then(etag_version)
        .ok_or(Status::Unreadable)?;

    // 1. The upload signature (SYN-03.11, SYN-01.7).
    let sha: [u8; 32] = hash::sha256(&[file])
        .expose()
        .try_into()
        .map_err(|_| Status::Other)?;
    let message = upload_message(&vault, version, &sha).map_err(|_| Status::Other)?;
    let signer = text(signer).and_then(AccountId::parse);
    let signed = signer == Some(account.id)
        && upload_signature(&[signature]).is_some_and(|sig| {
            pq::composite_verify(&account.identity_public, &message, &sig).is_ok()
        });
    if !signed {
        return Err(Status::BadSignature);
    }

    // 2. The key-file part (SYN-06.9): signer and info checked here.
    let record = larsal_proto::wrap::read(wrap).map_err(|_| Status::Unreadable)?;
    if record.signer != *account.id.as_bytes() {
        return Err(Status::BadSignature);
    }
    let info = keypart_info(&account.id, &vault).map_err(|_| Status::Other)?;
    let part = wrap_record::open(&record, &account.identity_public, &info, &account.kem_seed)
        .map_err(|_| Status::BadSignature)?;

    // 3. The KDF settings and the ceiling (WEB-01.10).
    let limits = host::limits();
    let header = larsal_format::header::read_header(file, &limits).map_err(format_status)?;
    reserve(&header.kdf, s.ceiling)?;

    // 4. The key and the vault, at the page's time.
    let key_file = read_key_file(Cursor::new(part.expose()), &limits).map_err(format_status)?;
    drop(part);
    let password = SecretString::new(text(password).ok_or(Status::Unreadable)?.to_owned());
    let credentials = Credentials {
        password: Some(&password),
        key_file: Some(&key_file),
        hardware_key: None,
    };
    let mut kdf_host = host::web_host(s.ceiling);
    let opened = larsal_format::open(
        file,
        &credentials,
        &mut kdf_host,
        &limits,
        None,
        host::clock,
    )
    .map_err(format_status)?;
    let Opened::Vault(opened) = opened else {
        return Err(Status::Other);
    };
    let name = opened.vault.meta.name.clone().into_bytes();
    s.vault = Some(opened);
    Ok(Some(SecretBytes::new(name)))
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

/// WEB-01.4's status of a larsal-format error.
#[must_use]
pub fn format_status(e: larsal_format::Error) -> Status {
    use larsal_format::Error as E;
    match e {
        E::WrongKey | E::NoCredentials | E::HardwareKey(_) => Status::WrongSecret,
        E::OldFormat | E::Unsupported => Status::NeedsUpdate,
        E::TooLarge(Limit::KdfCost) => Status::TooCostly,
        E::NotAVault | E::Corrupt | E::KeyFile(_) | E::TooLarge(_) => Status::Unreadable,
        E::Io(_) => Status::Other,
    }
}

/// `vault_tree` (WEB-01.3, WEB-01.11). No fields. Reply, as JSON:
/// `{"groups":[{"id","name","parent"}],"entries":[{"id","group","title",
/// "username","icon","code","expired"}]}` with every group and live entry
/// in tree order (each group, then its entries, then its subgroups; the
/// recycle bin is a group). Ids are 32 lowercase hex digits; the root's
/// parent is null. A title or user name the vault protects (its own flag or
/// the vault's protection setting, WEB-01.5) is null; a custom icon is
/// icon 0 (WEB-01.11); `code` marks one-time password settings (the fields
/// of FEA-04.20); `expired` is `Expires` with an expiry before `now`.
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
        tree(&opened.vault, now).into_bytes(),
    )))
}

/// [`vault_tree`]'s JSON of `vault` at `now`.
#[must_use]
pub fn tree(vault: &larsal_model::Vault, now: Duration) -> String {
    let protect = &vault.meta.memory_protection;
    let now = i64::try_from(now.as_secs())
        .ok()
        .and_then(Time::from_unix)
        .unwrap_or_default();
    let shown = |e: &Entry, name: &str| -> Value {
        match e.field(name) {
            Some(f) if f.protected || protect.for_field(name) => Value::Null,
            Some(f) => Value::String(f.value.expose().to_owned()),
            None => Value::String(String::new()),
        }
    };
    let mut groups = Vec::new();
    let mut entries = Vec::new();
    // Pre-order, without recursion: a deep vault cannot overflow the stack.
    let mut todo: Vec<(&Group, Option<Uuid>)> = vec![(&vault.root, None)];
    while let Some((g, parent)) = todo.pop() {
        let mut item = Map::new();
        item.insert("id".into(), hex(g.uuid).into());
        item.insert("name".into(), g.name.clone().into());
        item.insert(
            "parent".into(),
            parent.map_or(Value::Null, |p| hex(p).into()),
        );
        groups.push(Value::Object(item));
        for e in &g.entries {
            let mut item = Map::new();
            item.insert("id".into(), hex(e.uuid).into());
            item.insert("group".into(), hex(g.uuid).into());
            item.insert("title".into(), shown(e, "Title"));
            item.insert("username".into(), shown(e, "UserName"));
            let icon = match e.icon {
                Icon::Standard(n) => i64::from(n),
                Icon::Custom(_) => 0,
            };
            item.insert("icon".into(), icon.into());
            item.insert("code".into(), has_code(e).into());
            item.insert(
                "expired".into(),
                (e.times.expires && e.times.expiry < now).into(),
            );
            entries.push(Value::Object(item));
        }
        todo.extend(g.groups.iter().rev().map(|c| (c, Some(g.uuid))));
    }
    let mut tree = Map::new();
    tree.insert("groups".into(), Value::Array(groups));
    tree.insert("entries".into(), Value::Array(entries));
    larsal_model::json::to_string(&Value::Object(tree))
}

/// One-time password settings (FEA-04.20's fields: forms U and K's `otp`,
/// form L's `TOTP Seed`, form T's secret). ponytail: a field check; E20-S8b
/// takes larsal-core's reader with `otp_code`.
fn has_code(e: &Entry) -> bool {
    ["otp", "TOTP Seed", "TimeOtp-Secret-Base32"]
        .iter()
        .any(|name| e.field(name).is_some())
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

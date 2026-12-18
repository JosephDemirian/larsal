//! This Mac's sync state (SYN-03.3; P4): never synced, never in or next to
//! a vault; kept in Larsal's settings folder.
//!
//! Per server: its address and pinned certificate (SYN-01.2), and once
//! signed up the account and device ids, the device key's label and its
//! public key (LD-325 (5) (a)). Per linked vault: the server, the
//! `vault_id`, the local file and the vault's root group id, the highest
//! version seen with the SHA-256 of its server bytes, the newest change
//! time, file version and KDF settings of the last server version this Mac
//! accepted or uploaded (SYN-03.7), and the SHA-256 of the local file after
//! the last run. Per file that needs a key-file part: where that part is
//! (SYN-03.1 step 2), which survives a failed upload and the end of a link
//! because the file still needs the part to open. Per vault, by its root group
//! id: the keys this Mac retired (MOD-11.31, LD-267 (2)), as salted digests.
//! E18-S3 (SHR-01.16): per shared vault, its link, its account, its group and
//! the epoch and named head of the last version this Mac accepted or
//! uploaded, kept apart from the links so a personal vault's run never takes
//! it; per server account, the copy of the account blob that SHR-01.8 checks
//! the account password against (ciphertext under `K_wrap`), and beside it a
//! newer one until that has opened once.
//! E17-S3: while a drop of a server's account data (SYN-04.9) has not
//! finished, the device store labels it still removes and the device key's
//! label and public key; nothing of it once it has.
//!
//! Guarantees: the file holds ids, versions, times, public KDF settings,
//! hashes, salted digests, a public key, key labels and account blob copies
//! (ciphertext): never a password, a key, a key check result, a key-file
//! part, a plaintext or a session token (SYN-04.6, SHR-01.16). It is written atomically
//! (a temp file, then a rename) with mode 0600. A file that does not read,
//! is over 1 MiB, or holds a key or value this reader does not know is
//! [`Error::Bad`] and is never written over by the caller (as F-241's
//! state file); only a missing file reads as empty.

use larsal_core::guard::{kdf_json, kdf_of};
use larsal_core::retired::{Record, record_json, record_of_json};
use larsal_model::json::{self, Map, Value};
use larsal_model::{FileVersion, Kdf, Time, Uuid};
pub use larsal_proto::messages::{AccountId, DeviceId, Id, VaultId};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

/// The largest state file read.
const MAX_FILE: u64 = 1 << 20;

/// The measures of one version of a vault that the rollback guard compares
/// (SYN-03.7; APP-05.26's measures).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Measures {
    /// The newest change time (larsal-core `guard::newest`).
    pub newest: Time,
    /// The file version.
    pub version: FileVersion,
    /// The KDF settings.
    pub kdf: Kdf,
}

/// This Mac's account on one server (SYN-04.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// The account id.
    pub account: AccountId,
    /// This Mac's device id.
    pub device: DeviceId,
    /// The device key's label in its store: 32 hex digits of 16 random
    /// bytes (LD-325 (5) (a)).
    pub label: String,
    /// The device key's public key, compared on every open of the key.
    pub public_key: [u8; 65],
    /// SYN-06.7 (E17-S4 R3-1): the Recovery Kit this Mac made at Create
    /// Account has not reached Done. Written only while true, so an entry
    /// that is not due keeps the bytes it had before the mark existed.
    pub kit_due: bool,
}

/// One server Larsal was told to use (SYN-01.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// `https://<host>:<port>`.
    pub address: String,
    /// The SHA-256 of its certificate, pinned after "They match".
    pub pin: [u8; 32],
    /// This Mac's account there, after sign-up.
    pub account: Option<Account>,
}

/// One local vault linked to one server vault (SYN-03.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// The server's address (its entry in [`State::servers`]).
    pub server: String,
    /// The server vault.
    pub vault_id: VaultId,
    /// The local file's path: where [`Link::bookmark`] last resolved.
    pub file: String,
    /// The local file as the app's security-scoped bookmark (SYN-03.3,
    /// LD-355): made by macOS from the user's own choice, opaque here, and
    /// empty when none was kept. Larsal's app runs a link only after this
    /// launch resolved it; a path alone never stands in for it.
    pub bookmark: Vec<u8>,
    /// The vault's root group id.
    pub root: Uuid,
    /// The highest version seen; only moves up.
    pub highest: u64,
    /// The SHA-256 of the server bytes of that version.
    pub server_sha: [u8; 32],
    /// The SHA-256 of the local file after the last run that left the
    /// server and this Mac with the same content.
    pub local_sha: [u8; 32],
    /// E16-S9 round 3 (R2, C1R2-F1): the SHA-256 of the bytes Larsal last
    /// wrote to the linked file on this Mac, written at each completed write
    /// of that file: the user's save and the run's merge save (round 4, Q1,
    /// C1R3-F1); `None` in a state written before it (or before a write).
    /// Choose File... and the launch's follow of a moved file take a new
    /// place that holds them (SYN-03.3).
    pub saved_sha: Option<[u8; 32]>,
    /// The last server version this Mac accepted or uploaded; its newest
    /// change time only moves up.
    pub seen: Measures,
}

/// E18-S3 (SHR-01.16): a shared vault on this Mac: its link (SYN-03.3's
/// fields; `highest` is 0 until its first version is on the server, SHR-01.4
/// step 4), the account it is shared with, its group, and the epoch and the
/// named head (`seq`, hash) of the last version this Mac accepted or
/// uploaded; both only move up (SHR-03.12 step 6). Epoch 1 with no head yet:
/// this Mac makes the vault and its `create` is not confirmed (SHR-01.4).
/// Kept apart from [`State::links`]: no personal vault's run takes it. The
/// local file may be keyed by a later epoch's key than `epoch`: it is saved
/// before its upload (SHR-01.14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shared {
    /// The link.
    pub link: Link,
    /// This Mac's account in the group: its password unlocks the vault
    /// (SHR-01.8), also after this Mac dropped the account (SYN-04.9).
    pub account: AccountId,
    /// The vault's group.
    pub group: Id,
    /// The epoch of the last version accepted or uploaded.
    pub epoch: u64,
    /// The head that version named.
    pub head: (u64, [u8; 32]),
}

/// E18-S3 (SHR-01.16, SHR-01.8): this Mac's copy of an account's blob
/// (SYN-06.4) on one server, which the unlock of a shared vault opens with
/// the account password: ciphertext under `K_wrap`, never a plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    /// The server's address.
    pub server: String,
    /// The account.
    pub account: AccountId,
    /// The blob, as `GET /v1/account/keys` gave it after SYN-06.6's checks.
    pub blob: Vec<u8>,
}

/// Where the key-file part of one local file lives (SYN-03.1 step 2): never
/// the part itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// The local file's path.
    pub file: String,
    /// The vault's root group id.
    pub root: Uuid,
    /// The part's label in the device store, as [`part_label`] makes it.
    pub label: String,
}

/// The device store's label of the part of the server vault `vault_id` on the
/// server at `address`.
#[must_use]
pub fn part_label(address: &str, vault_id: VaultId) -> String {
    format!("{address} {vault_id}")
}

/// The whole state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    /// The servers, in the order they were added.
    pub servers: Vec<Server>,
    /// The links, one per server vault.
    pub links: Vec<Link>,
    /// The files that need a part, one entry per file.
    pub parts: Vec<Part>,
    /// The keys this Mac retired, by vault root (MOD-11.31, LD-267 (2)).
    pub retired: BTreeMap<Uuid, Vec<Record>>,
    /// E17-S3 (SYN-04.9): the drops of a server's account data that have
    /// not finished; written before the device store items go, cleared
    /// after (`drop.rs`).
    pub dropping: Vec<Dropping>,
    /// E18-S3 (SHR-01.16): the shared vaults, one per server vault.
    pub shared: Vec<Shared>,
    /// E18-S3 (SHR-01.16): the account blob copies, per server account the
    /// one that opens, then at most one newer that has not opened yet.
    pub blobs: Vec<Blob>,
}

/// E17-S3 (SYN-04.9, the lead's ruling (4)): what one drop still has to
/// remove from the device store, by exact label: never a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dropping {
    /// The server's address.
    pub server: String,
    /// The device store items: the account's secrets and its stop.
    pub labels: Vec<String>,
    /// The device key: its label and the public key the state held.
    pub key: Option<(String, [u8; 65])>,
}

/// Why a state file was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// It exists but cannot be read (permissions, a FIFO, a folder).
    Unreadable,
    /// Over 1 MiB, not JSON, or a key or value this reader does not know.
    Bad,
}

impl State {
    /// The server entry for `address`.
    #[must_use]
    pub fn server(&self, address: &str) -> Option<&Server> {
        self.servers.iter().find(|s| s.address == address)
    }

    /// The server entry for `address`, to change.
    pub fn server_mut(&mut self, address: &str) -> Option<&mut Server> {
        self.servers.iter_mut().find(|s| s.address == address)
    }

    /// E18-S3: the shared vault whose local file is `file`.
    #[must_use]
    pub fn shared_at(&self, file: &str) -> Option<&Shared> {
        self.shared.iter().find(|s| s.link.file == file)
    }

    /// E18-S3 (SHR-01.16): keeps a downloaded `blob` beside the copy of its
    /// server account that opens, in place of a newer one that has not opened
    /// yet; the only copy when there is none.
    pub fn keep_blob(&mut self, blob: Blob) {
        let mut first = true;
        self.blobs.retain(|b| {
            b.server != blob.server || b.account != blob.account || std::mem::take(&mut first)
        });
        if !self.blobs.contains(&blob) {
            self.blobs.push(blob);
        }
    }

    /// E18-S3: the blob copies of `account` on the server at `address`, the
    /// newest first.
    pub fn blobs_of<'a>(
        &'a self,
        address: &'a str,
        account: &'a AccountId,
    ) -> impl Iterator<Item = &'a Blob> {
        self.blobs
            .iter()
            .rev()
            .filter(move |b| b.server == address && b.account == *account)
    }

    /// E18-S3 (SHR-01.16): `blob` opened with the account password: an older
    /// copy of its account goes. True when one went: the caller writes the
    /// state.
    pub fn blob_opened(&mut self, blob: &Blob) -> bool {
        let newest = self.blobs_of(&blob.server, &blob.account).next();
        if newest != Some(blob) {
            return false;
        }
        let before = self.blobs.len();
        self.blobs
            .retain(|b| b.server != blob.server || b.account != blob.account || b == blob);
        self.blobs.len() < before
    }

    /// Keeps `records` for the vault `root`, each once; true when one was new.
    pub fn keep_retired(&mut self, root: Uuid, records: &[Record]) -> bool {
        let kept = self.retired.entry(root).or_default();
        let before = kept.len();
        for r in records {
            if !kept.contains(r) {
                kept.push(r.clone());
            }
        }
        kept.len() > before
    }

    /// The state read from `path`; a missing file is the empty state.
    ///
    /// # Errors
    /// [`Error::Unreadable`] or [`Error::Bad`]: the caller keeps the state
    /// in memory and never writes over that file.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let mut bytes = Vec::new();
        // A FIFO or a device at the path is refused, never waited on.
        let read = larsal_platform::macos::open_regular(path).and_then(|f| {
            if f.metadata()?.len() > MAX_FILE {
                return Ok(false);
            }
            f.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
            Ok(true)
        });
        match read {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(_) => Err(Error::Unreadable),
            Ok(false) => Err(Error::Bad),
            Ok(true) => Self::read(&bytes).ok_or(Error::Bad),
        }
    }

    /// Writes the state to `path` atomically, mode 0600, making its folder
    /// (0700) when missing. It is at most 1 MiB, checked before anything is
    /// written as when it is read, so the file on disk always reads (as the
    /// groups file's).
    ///
    /// # Errors
    /// `FileTooLarge` for a state over 1 MiB; else the system's error; the
    /// old file is then unchanged.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let bytes = json::to_string_pretty(&self.to_json());
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_FILE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                "the state file would be over 1 MiB",
            ));
        }
        if let Some(folder) = path.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(folder)?;
        }
        larsal_core::storage::write_export(path, bytes.as_bytes())
    }

    /// The state as its JSON record.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let servers = self.servers.iter().map(server_json).collect();
        let links = self.links.iter().map(link_json).collect();
        let mut m = Map::new();
        m.insert("servers".into(), Value::Array(servers));
        m.insert("links".into(), Value::Array(links));
        let parts = self.parts.iter().map(part_json).collect();
        m.insert("parts".into(), Value::Array(parts));
        let mut retired = Map::new();
        for (root, records) in &self.retired {
            let records = records.iter().map(record_json).collect();
            retired.insert(hex(&root.0), Value::Array(records));
        }
        m.insert("retired".into(), Value::Object(retired));
        if !self.dropping.is_empty() {
            let dropping = self.dropping.iter().map(dropping_json).collect();
            m.insert("dropping".into(), Value::Array(dropping));
        }
        if !self.shared.is_empty() {
            let shared = self.shared.iter().map(shared_json).collect();
            m.insert("shared".into(), Value::Array(shared));
        }
        if !self.blobs.is_empty() {
            let blobs = self.blobs.iter().map(blob_json).collect();
            m.insert("blobs".into(), Value::Array(blobs));
        }
        Value::Object(m)
    }

    /// The state of a file's bytes; `None` for anything this reader does
    /// not know, a duplicate key included.
    #[must_use]
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let v = json::from_slice_unique(bytes).ok()?;
        let m = only(
            &v,
            &[
                "servers", "links", "parts", "retired", "dropping", "shared", "blobs",
            ],
        )?;
        let servers = m
            .get("servers")?
            .as_array()?
            .iter()
            .map(server_of)
            .collect::<Option<Vec<_>>>()?;
        let links = m
            .get("links")?
            .as_array()?
            .iter()
            .map(|l| link_of(l, 1))
            .collect::<Option<Vec<_>>>()?;
        // A state E16-S7a wrote has neither of the last two keys.
        let parts = match m.get("parts") {
            None => Vec::new(),
            Some(p) => p.as_array()?.iter().map(part_of).collect::<Option<_>>()?,
        };
        let mut retired = BTreeMap::new();
        if let Some(r) = m.get("retired") {
            for (root, records) in r.as_object()? {
                let records = records
                    .as_array()?
                    .iter()
                    .map(record_of_json)
                    .collect::<Option<_>>()?;
                retired.insert(Uuid(unhex(&root.clone().into())?), records);
            }
        }
        let dropping = match m.get("dropping") {
            None => Vec::new(),
            Some(d) => d
                .as_array()?
                .iter()
                .map(dropping_of)
                .collect::<Option<_>>()?,
        };
        // E18-S3: a state written before it has neither.
        let shared = match m.get("shared") {
            None => Vec::new(),
            Some(s) => s.as_array()?.iter().map(shared_of).collect::<Option<_>>()?,
        };
        let blobs = match m.get("blobs") {
            None => Vec::new(),
            Some(b) => b.as_array()?.iter().map(blob_of).collect::<Option<_>>()?,
        };
        Some(Self {
            servers,
            links,
            parts,
            retired,
            dropping,
            shared,
            blobs,
        })
    }
}

/// `v` as an object whose keys are all in `keys`.
fn only<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Map> {
    let m = v.as_object()?;
    m.keys().all(|k| keys.contains(&k.as_str())).then_some(m)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(v: &Value) -> Option<[u8; N]> {
    let text = v.as_str()?;
    if text.len() != N.checked_mul(2)?
        || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut out = [0u8; N];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// The bytes of a bookmark: lower-case hex of 1 to [`MAX_BOOKMARK`] bytes.
fn unhex_bytes(v: &Value) -> Option<Vec<u8>> {
    let text = v.as_str()?;
    if text.is_empty()
        || text.len() % 2 != 0
        || text.len() > MAX_BOOKMARK.checked_mul(2)?
        || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// The longest bookmark the state keeps: macOS makes them of about 1 KiB.
pub const MAX_BOOKMARK: usize = 64 * 1024;

fn id_of(v: &Value) -> Option<VaultId> {
    VaultId::parse(v.as_str()?)
}

fn server_json(s: &Server) -> Value {
    let mut m = Map::new();
    m.insert("address".into(), s.address.clone().into());
    m.insert("pin".into(), hex(&s.pin).into());
    if let Some(a) = &s.account {
        let mut am = Map::new();
        am.insert("account".into(), a.account.to_string().into());
        am.insert("device".into(), a.device.to_string().into());
        am.insert("label".into(), a.label.clone().into());
        am.insert("public_key".into(), hex(&a.public_key).into());
        if a.kit_due {
            am.insert("kit_due".into(), true.into());
        }
        m.insert("account".into(), Value::Object(am));
    }
    Value::Object(m)
}

fn server_of(v: &Value) -> Option<Server> {
    let m = only(v, &["address", "pin", "account"])?;
    let account = match m.get("account") {
        None => None,
        Some(a) => {
            let am = only(a, &["account", "device", "label", "public_key", "kit_due"])?;
            let label = am.get("label")?.as_str()?;
            unhex::<16>(am.get("label")?)?;
            // Only `true` is ever written; any other value is a bad file.
            let kit_due = match am.get("kit_due") {
                None => false,
                Some(due) => due.as_bool().filter(|due| *due)?,
            };
            Some(Account {
                account: id_of(am.get("account")?)?,
                device: id_of(am.get("device")?)?,
                label: label.to_owned(),
                public_key: unhex(am.get("public_key")?)?,
                kit_due,
            })
        }
    };
    Some(Server {
        address: m.get("address")?.as_str()?.to_owned(),
        pin: unhex(m.get("pin")?)?,
        account,
    })
}

fn link_json(l: &Link) -> Value {
    let mut m = Map::new();
    m.insert("server".into(), l.server.clone().into());
    m.insert("vault_id".into(), l.vault_id.to_string().into());
    m.insert("file".into(), l.file.clone().into());
    if !l.bookmark.is_empty() {
        m.insert("bookmark".into(), hex(&l.bookmark).into());
    }
    m.insert("root".into(), hex(&l.root.0).into());
    m.insert("highest".into(), l.highest.into());
    m.insert("server_sha".into(), hex(&l.server_sha).into());
    m.insert("local_sha".into(), hex(&l.local_sha).into());
    if let Some(saved) = &l.saved_sha {
        m.insert("saved_sha".into(), hex(saved).into());
    }
    m.insert("newest".into(), l.seen.newest.0.into());
    m.insert(
        "version".into(),
        format!("{}.{}", l.seen.version.major, l.seen.version.minor).into(),
    );
    m.insert("kdf".into(), kdf_json(&l.seen.kdf));
    Value::Object(m)
}

/// A link of `v`; `highest` at least `min` (1 for a personal vault's link,
/// 0 for a shared vault's, whose first version may not be up yet).
fn link_of(v: &Value, min: u64) -> Option<Link> {
    let keys = [
        "server",
        "vault_id",
        "file",
        "bookmark",
        "root",
        "highest",
        "server_sha",
        "local_sha",
        "saved_sha",
        "newest",
        "version",
        "kdf",
    ];
    let m = only(v, &keys)?;
    let (major, minor) = m.get("version")?.as_str()?.split_once('.')?;
    let version = FileVersion {
        major: major.parse().ok()?,
        minor: minor.parse().ok()?,
    };
    Some(Link {
        server: m.get("server")?.as_str()?.to_owned(),
        vault_id: id_of(m.get("vault_id")?)?,
        file: m.get("file")?.as_str()?.to_owned(),
        bookmark: match m.get("bookmark") {
            None => Vec::new(),
            Some(b) => unhex_bytes(b)?,
        },
        root: Uuid(unhex(m.get("root")?)?),
        highest: m.get("highest")?.as_u64().filter(|h| *h >= min)?,
        server_sha: unhex(m.get("server_sha")?)?,
        local_sha: unhex(m.get("local_sha")?)?,
        saved_sha: match m.get("saved_sha") {
            None => None,
            Some(s) => Some(unhex(s)?),
        },
        seen: Measures {
            newest: Time(m.get("newest")?.as_i64()?),
            version,
            kdf: kdf_of(m.get("kdf")?)?,
        },
    })
}

fn shared_json(s: &Shared) -> Value {
    let mut m = Map::new();
    m.insert("link".into(), link_json(&s.link));
    m.insert("account".into(), s.account.to_string().into());
    m.insert("group_id".into(), s.group.to_string().into());
    m.insert("epoch".into(), s.epoch.into());
    m.insert("head_seq".into(), s.head.0.into());
    m.insert("head_hash".into(), hex(&s.head.1).into());
    Value::Object(m)
}

fn shared_of(v: &Value) -> Option<Shared> {
    let keys = [
        "link",
        "account",
        "group_id",
        "epoch",
        "head_seq",
        "head_hash",
    ];
    let m = only(v, &keys)?;
    Some(Shared {
        link: link_of(m.get("link")?, 0)?,
        account: id_of(m.get("account")?)?,
        group: id_of(m.get("group_id")?)?,
        // 0 and 0: no version accepted yet (`share::link_for`).
        epoch: m.get("epoch")?.as_u64()?,
        head: (m.get("head_seq")?.as_u64()?, unhex(m.get("head_hash")?)?),
    })
}

fn blob_json(b: &Blob) -> Value {
    let mut m = Map::new();
    m.insert("server".into(), b.server.clone().into());
    m.insert("account".into(), b.account.to_string().into());
    m.insert("blob".into(), hex(&b.blob).into());
    Value::Object(m)
}

fn blob_of(v: &Value) -> Option<Blob> {
    let m = only(v, &["server", "account", "blob"])?;
    Some(Blob {
        server: m.get("server")?.as_str()?.to_owned(),
        account: id_of(m.get("account")?)?,
        blob: unhex_bytes(m.get("blob")?)?,
    })
}

fn part_json(p: &Part) -> Value {
    let mut m = Map::new();
    m.insert("file".into(), p.file.clone().into());
    m.insert("root".into(), hex(&p.root.0).into());
    m.insert("label".into(), p.label.clone().into());
    Value::Object(m)
}

fn dropping_json(d: &Dropping) -> Value {
    let mut m = Map::new();
    m.insert("server".into(), d.server.clone().into());
    let labels = d.labels.iter().map(|l| l.clone().into()).collect();
    m.insert("labels".into(), Value::Array(labels));
    if let Some((label, public)) = &d.key {
        m.insert("key_label".into(), label.clone().into());
        m.insert("public_key".into(), hex(public).into());
    }
    Value::Object(m)
}

fn dropping_of(v: &Value) -> Option<Dropping> {
    let m = only(v, &["server", "labels", "key_label", "public_key"])?;
    let labels = m
        .get("labels")?
        .as_array()?
        .iter()
        .map(|l| l.as_str().map(str::to_owned))
        .collect::<Option<_>>()?;
    let key = match (m.get("key_label"), m.get("public_key")) {
        (None, None) => None,
        (Some(label), Some(public)) => {
            unhex::<16>(label)?;
            Some((label.as_str()?.to_owned(), unhex(public)?))
        }
        _ => return None,
    };
    Some(Dropping {
        server: m.get("server")?.as_str()?.to_owned(),
        labels,
        key,
    })
}

fn part_of(v: &Value) -> Option<Part> {
    let m = only(v, &["file", "root", "label"])?;
    Some(Part {
        file: m.get("file")?.as_str()?.to_owned(),
        root: Uuid(unhex(m.get("root")?)?),
        label: m.get("label")?.as_str()?.to_owned(),
    })
}

/// E18-S2 (SHR-02.14, SHR-02.11): this Mac's groups and its pins, in a
/// file of their own beside the state file: never synced, written
/// atomically with mode 0600. Per group: the server, the group id and kind,
/// the hash of every verified entry, the derived state of SHR-02.5 (its
/// head is the last hash), the status and the blocked accounts. The pins:
/// account id to its whole identity and receiving keys. Only public keys,
/// ids, hashes and key checks: never a private key, a wrap or a vault key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Groups {
    /// The groups.
    pub groups: Vec<crate::group::Group>,
    /// The pins.
    pub pins: crate::group::Pins,
}

/// The largest groups file read: 6 members' keys and long histories.
const MAX_GROUPS_FILE: u64 = 4 << 20;

impl Groups {
    /// The file at `path`; a missing file is empty.
    ///
    /// # Errors
    /// [`Error::Unreadable`] or [`Error::Bad`], as [`State::load`].
    pub fn load(path: &Path) -> Result<Self, Error> {
        let mut bytes = Vec::new();
        let read = larsal_platform::macos::open_regular(path).and_then(|f| {
            if f.metadata()?.len() > MAX_GROUPS_FILE {
                return Ok(false);
            }
            f.take(MAX_GROUPS_FILE + 1).read_to_end(&mut bytes)?;
            Ok(true)
        });
        match read {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(_) => Err(Error::Unreadable),
            Ok(false) => Err(Error::Bad),
            Ok(true) => Self::read(&bytes).ok_or(Error::Bad),
        }
    }

    /// Writes the file atomically with mode 0600 (SHR-02.14). It is at most
    /// 4 MiB, checked before anything is written as when it is read (m42 lead
    /// row 13 (f)): a state over it is not written, the old file stays, so a
    /// file on disk always reads. A head only moves forward: when the file at
    /// `path` holds a group of the same server and id at a higher `seq`, or
    /// at the same `seq` with another hash, nothing is written; when a file
    /// at `path` does not read, so its heads cannot be compared, nothing is
    /// written either (fail closed, R2-6).
    ///
    /// # Errors
    /// `FileTooLarge` for a file over 4 MiB; `InvalidInput` for a head that
    /// would move back; `InvalidData` for an old file that does not read;
    /// else the system's error; the old file is then unchanged.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let bytes = json::to_string(&self.to_json());
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_GROUPS_FILE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                "the groups file would be over 4 MiB",
            ));
        }
        let old = Self::load(path).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the groups file there does not read",
            )
        })?;
        for g in &self.groups {
            let same = |o: &&crate::group::Group| {
                o.server == g.server && o.state.group_id == g.state.group_id
            };
            if let Some(o) = old.groups.iter().find(same) {
                let (seq, hash) = g.state.head();
                let (old_seq, old_hash) = o.state.head();
                let back = old_seq > seq
                    || (old_seq == seq && !larsal_crypto::secret::ct_eq(&old_hash, &hash));
                if back {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "a group's head would move back",
                    ));
                }
            }
        }
        if let Some(folder) = path.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(folder)?;
        }
        larsal_core::storage::write_export(path, bytes.as_bytes())
    }

    /// The file's JSON record.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let groups = self.groups.iter().map(group_json).collect();
        let pins = self
            .pins
            .0
            .iter()
            .map(|(id, (ik, kk))| {
                let mut m = Map::new();
                m.insert("account".into(), Value::String(id.to_string()));
                m.insert("identity_key".into(), b64(ik));
                m.insert("kem_key".into(), b64(kk));
                Value::Object(m)
            })
            .collect();
        let mut m = Map::new();
        m.insert("groups".into(), Value::Array(groups));
        m.insert("pins".into(), Value::Array(pins));
        Value::Object(m)
    }

    /// The file of these bytes; `None` for anything this reader does not
    /// know.
    #[must_use]
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let v = json::from_slice_unique(bytes).ok()?;
        let m = only(&v, &["groups", "pins"])?;
        let groups = m
            .get("groups")?
            .as_array()?
            .iter()
            .map(group_of)
            .collect::<Option<Vec<_>>>()?;
        let mut pins = BTreeMap::new();
        for p in m.get("pins")?.as_array()? {
            let p = only(p, &["account", "identity_key", "kem_key"])?;
            let id = id_of(p.get("account")?)?;
            let keys = (unb64(p.get("identity_key")?)?, unb64(p.get("kem_key")?)?);
            pins.insert(id, keys);
        }
        Some(Self {
            groups,
            pins: crate::group::Pins(pins),
        })
    }
}

fn b64(bytes: &[u8]) -> Value {
    Value::String(larsal_crypto::base64::encode(
        larsal_crypto::base64::Form::Url,
        bytes,
    ))
}

fn unb64(v: &Value) -> Option<Vec<u8>> {
    larsal_crypto::base64::decode(larsal_crypto::base64::Form::Url, v.as_str()?).ok()
}

fn hash_of(v: &Value) -> Option<[u8; 32]> {
    unb64(v)?.try_into().ok()
}

fn status_word(s: crate::group::Status) -> &'static str {
    use crate::group::Status;
    match s {
        Status::InUse => "in_use",
        Status::Refused => "refused",
        Status::Error => "error",
        Status::Blocked => "blocked",
    }
}

fn group_json(g: &crate::group::Group) -> Value {
    let s = &g.state;
    let members: Vec<Value> = s
        .members
        .iter()
        .map(|(id, m)| {
            let rights: Map = m
                .rights
                .iter()
                .map(|(v, r)| (v.to_string(), Value::String(r.as_str().into())))
                .collect();
            larsal_model::json!({
                "account": id.to_string(),
                "identity_key": b64(&m.identity_key),
                "kem_key": b64(&m.kem_key),
                "role": m.role.as_str(),
                "joined": m.joined,
                "joined_seq": m.joined_seq,
                "rights": Value::Object(rights)
            })
        })
        .collect();
    let vaults: Vec<Value> = s
        .vaults
        .iter()
        .map(|(id, v)| {
            larsal_model::json!({
                "vault_id": id.to_string(),
                "checks": Value::Array(v.checks.iter().map(|c| b64(c)).collect()),
                "rotation_due": v.rotation_due
            })
        })
        .collect();
    let past: Vec<Value> = s
        .past
        .iter()
        .map(|p| {
            larsal_model::json!({
                "account": p.account.to_string(),
                "identity_key": b64(&p.identity_key),
                "joined_seq": p.joined_seq,
                "left_seq": p.left_seq
            })
        })
        .collect();
    larsal_model::json!({
        "server": g.server.as_str(),
        "group_id": s.group_id.to_string(),
        "kind": s.kind.map_or("", larsal_proto::members::Kind::as_str),
        "members": members,
        "vaults": vaults,
        "hashes": Value::Array(s.hashes.iter().map(|h| b64(h)).collect()),
        "invites": Value::Array(s.invites.iter().map(|i| Value::String(i.to_string())).collect()),
        "past": past,
        "status": status_word(g.status),
        "blocked": Value::Array(g.blocked.iter().map(|i| Value::String(i.to_string())).collect())
    })
}

fn group_of(v: &Value) -> Option<crate::group::Group> {
    use crate::group::{Group, Status};
    use larsal_proto::members::{Kind, Member, Past, Right, Role, Vault};
    let m = only(
        v,
        &[
            "server", "group_id", "kind", "members", "vaults", "hashes", "invites", "past",
            "status", "blocked",
        ],
    )?;
    let mut state = larsal_proto::members::State::new(id_of(m.get("group_id")?)?);
    state.kind = match m.get("kind")?.as_str()? {
        "" => None,
        k => Some(Kind::parse(k)?),
    };
    for x in m.get("members")?.as_array()? {
        let x = only(
            x,
            &[
                "account",
                "identity_key",
                "kem_key",
                "role",
                "joined",
                "joined_seq",
                "rights",
            ],
        )?;
        let mut rights = BTreeMap::new();
        for (vault, right) in x.get("rights")?.as_object()? {
            rights.insert(VaultId::parse(vault)?, Right::parse(right.as_str()?)?);
        }
        state.members.insert(
            id_of(x.get("account")?)?,
            Member {
                identity_key: unb64(x.get("identity_key")?)?,
                kem_key: unb64(x.get("kem_key")?)?,
                role: Role::parse(x.get("role")?.as_str()?)?,
                joined: x.get("joined")?.as_u64()?,
                joined_seq: x.get("joined_seq")?.as_u64()?,
                rights,
            },
        );
    }
    for x in m.get("vaults")?.as_array()? {
        let x = only(x, &["vault_id", "checks", "rotation_due"])?;
        let checks = x
            .get("checks")?
            .as_array()?
            .iter()
            .map(hash_of)
            .collect::<Option<Vec<_>>>()?;
        let rotation_due = x.get("rotation_due")?.as_bool()?;
        state.vaults.insert(
            id_of(x.get("vault_id")?)?,
            Vault {
                checks,
                rotation_due,
            },
        );
    }
    state.hashes = m
        .get("hashes")?
        .as_array()?
        .iter()
        .map(hash_of)
        .collect::<Option<_>>()?;
    state.invites = m
        .get("invites")?
        .as_array()?
        .iter()
        .map(id_of)
        .collect::<Option<_>>()?;
    for x in m.get("past")?.as_array()? {
        let x = only(x, &["account", "identity_key", "joined_seq", "left_seq"])?;
        state.past.push(Past {
            account: id_of(x.get("account")?)?,
            identity_key: unb64(x.get("identity_key")?)?,
            joined_seq: x.get("joined_seq")?.as_u64()?,
            left_seq: x.get("left_seq")?.as_u64()?,
        });
    }
    let status = match m.get("status")?.as_str()? {
        "in_use" => Status::InUse,
        "refused" => Status::Refused,
        "error" => Status::Error,
        "blocked" => Status::Blocked,
        _ => return None,
    };
    Some(Group {
        server: m.get("server")?.as_str()?.to_owned(),
        state,
        status,
        blocked: m
            .get("blocked")?
            .as_array()?
            .iter()
            .map(id_of)
            .collect::<Option<_>>()?,
    })
}

#[cfg(test)]
// Rust rule 4 exempts tests; clippy.toml has no test switch for this lint.
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    pub(crate) fn sample() -> State {
        State {
            servers: vec![
                Server {
                    address: "https://127.0.0.1:8443".into(),
                    pin: [7; 32],
                    account: Some(Account {
                        account: AccountId::from_bytes([1; 16]),
                        device: DeviceId::from_bytes([2; 16]),
                        label: "0123456789abcdef0123456789abcdef".into(),
                        public_key: [4; 65],
                        kit_due: false,
                    }),
                },
                Server {
                    address: "https://localhost:9443".into(),
                    pin: [8; 32],
                    account: None,
                },
            ],
            links: vec![Link {
                server: "https://127.0.0.1:8443".into(),
                vault_id: VaultId::from_bytes([3; 16]),
                file: "/tmp/demo.larsalvault".into(),
                bookmark: vec![0x62, 0x6f, 0x6f, 0x6b],
                root: Uuid([5; 16]),
                highest: 3,
                server_sha: [6; 32],
                local_sha: [9; 32],
                saved_sha: None,
                seen: Measures {
                    newest: Time(63_900_000_000),
                    version: FileVersion { major: 4, minor: 1 },
                    kdf: Kdf::Argon2 {
                        kind: larsal_model::Argon2Kind::Id,
                        iterations: 2,
                        memory_kib: 65_536,
                        lanes: 2,
                    },
                },
            }],
            parts: vec![Part {
                file: "/tmp/demo.larsalvault".into(),
                root: Uuid([5; 16]),
                label: part_label("https://127.0.0.1:8443", VaultId::from_bytes([3; 16])),
            }],
            retired: BTreeMap::from([(
                Uuid([5; 16]),
                vec![Record {
                    salt: [1; 32],
                    digest: [2; 32],
                    alone: Some([3; 32]),
                    kdf: larsal_crypto::kdf::KdfParams::AesKdf {
                        rounds: 60_000,
                        seed: vec![4; 32],
                    },
                    v4: true,
                }],
            )]),
            dropping: Vec::new(),
            shared: Vec::new(),
            blobs: Vec::new(),
        }
    }

    /// SYN-03.3, SYN-03 T26: the state round-trips through its file, which
    /// has mode 0600; a server with no link keeps its address and pin.
    #[test]
    fn syn03_3_state_round_trips_with_mode_0600() {
        let dir = std::env::temp_dir().join(format!("larsal-sync-state-{}", std::process::id()));
        let path = dir.join("sync-state.json");
        let s = sample();
        s.save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(State::load(&path).unwrap(), s);
        assert_eq!(
            State::load(&dir.join("missing.json")).unwrap(),
            State::default()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// E18-S3 (SHR-01.16; as the groups file, SHR-02.14): a state over the
    /// 1 MiB the reader takes is not written, so the file on disk stays the
    /// last one and reads.
    #[test]
    fn shr01_16_a_state_over_1_mib_is_never_written() {
        let dir = std::env::temp_dir().join(format!("larsal-sync-big-{}", std::process::id()));
        let path = dir.join("sync-state.json");
        let mut s = sample();
        s.blobs.push(Blob {
            server: "https://127.0.0.1:8443".into(),
            account: AccountId::from_bytes([1; 16]),
            blob: vec![7; 40],
        });
        s.save(&path).unwrap();
        let before = std::fs::read(&path).unwrap();
        let mut big = s.clone();
        big.blobs[0].blob = vec![7; 1 << 19];
        let e = big.save(&path).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::FileTooLarge);
        assert!(std::fs::read(&path).unwrap() == before, "written over");
        assert_eq!(State::load(&path).unwrap(), s);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// SYN-03.3 (as F-241): a key or value this reader does not know is a
    /// bad file, never read as empty or in part.
    #[test]
    fn syn03_3_state_refuses_a_key_or_value_it_does_not_know() {
        let good = json::to_string(&sample().to_json());
        assert!(State::read(good.as_bytes()).is_some());
        for (from, to) in [
            (r#""links":"#, r#""x":1,"links":"#),
            (r#""highest":3"#, r#""highest":3,"token":"a""#),
            (r#""highest":3"#, r#""highest":0"#),
            (
                r#""label":"0123456789abcdef0123456789abcdef""#,
                r#""label":"x""#,
            ),
            (r#""public_key":""#, r#""secret":"00","public_key":""#),
            (r#""version":"4.1""#, r#""version":"4""#),
            (r#""pin":"07"#, r#""pin":"7"#),
        ] {
            assert!(good.contains(from), "{from}");
            let bad = good.replacen(from, to, 1);
            assert_eq!(State::read(bad.as_bytes()), None, "{to}");
        }
        assert_eq!(
            State::read(br#"{"servers":[],"servers":[],"links":[]}"#),
            None
        );
    }

    /// SYN-03.1 step 2, LD-267 (2): the part's place and the retired-key
    /// records round-trip and hold salted digests, never a part; a key the
    /// reader does not know in them is a bad file; a state E16-S7a wrote, with
    /// neither, still reads; a record is kept once.
    #[test]
    fn syn03_3_parts_and_retired_keys_round_trip() {
        let mut s = sample();
        let good = json::to_string(&s.to_json());
        assert_eq!(State::read(good.as_bytes()).as_ref(), Some(&s));
        for (from, to) in [
            (r#""label":"https"#, r#""part":"00","label":"https"#),
            (r#""digest":""#, r#""key":"00","digest":""#),
            (r#""retired":{"05"#, r#""retired":{"5"#),
        ] {
            assert!(good.contains(from), "{from}");
            let bad = good.replacen(from, to, 1);
            assert_eq!(State::read(bad.as_bytes()), None, "{to}");
        }
        let old = State::read(br#"{"servers":[],"links":[]}"#).unwrap();
        assert!(old.parts.is_empty() && old.retired.is_empty());
        let record = s.retired[&Uuid([5; 16])][0].clone();
        assert!(!s.keep_retired(Uuid([5; 16]), std::slice::from_ref(&record)));
        assert!(s.keep_retired(Uuid([6; 16]), &[record]));
        assert_eq!(s.retired.len(), 2);
    }

    /// SYN-03.3, LD-355: a link keeps its file's bookmark as the app gave it;
    /// a link E16-S7b wrote, with none, still reads with none; a bookmark
    /// that is not lower-case hex of 1 to 64 KiB is a bad file, never read
    /// as none.
    #[test]
    fn syn03_3_ld355_link_keeps_its_bookmark() {
        let s = sample();
        let good = json::to_string(&s.to_json());
        assert!(good.contains(r#""bookmark":"626f6f6b""#), "{good}");
        assert_eq!(
            State::read(good.as_bytes()).unwrap().links[0].bookmark,
            b"book"
        );
        let none = good.replacen(r#""bookmark":"626f6f6b","#, "", 1);
        assert_ne!(none, good);
        assert!(
            State::read(none.as_bytes()).unwrap().links[0]
                .bookmark
                .is_empty()
        );
        let mut empty = s.clone();
        empty.links[0].bookmark.clear();
        assert!(!json::to_string(&empty.to_json()).contains("bookmark"));
        let long = format!(r#""bookmark":"{}""#, "00".repeat(MAX_BOOKMARK + 1));
        for to in [
            r#""bookmark":"""#,
            r#""bookmark":"626F6F6B""#,
            r#""bookmark":"626""#,
            &long,
        ] {
            let bad = good.replacen(r#""bookmark":"626f6f6b""#, to, 1);
            assert_eq!(
                State::read(bad.as_bytes()),
                None,
                "{}",
                &to[..to.len().min(40)]
            );
        }
        let most = good.replacen(
            r#""bookmark":"626f6f6b""#,
            &format!(r#""bookmark":"{}""#, "00".repeat(MAX_BOOKMARK)),
            1,
        );
        assert_eq!(
            State::read(most.as_bytes()).unwrap().links[0]
                .bookmark
                .len(),
            MAX_BOOKMARK
        );
    }

    /// E16-S9 round 3 (R2, C1R2-F1), SYN-03.3: a link keeps the SHA-256 of
    /// the bytes Larsal last saved to its file; a state written before it
    /// reads with none, and one that is not 32 bytes of lower-case hex is a
    /// bad file, never read as none.
    #[test]
    fn syn03_3_c1r2_f1_a_link_keeps_the_hash_last_saved() {
        let mut s = sample();
        let old = json::to_string(&s.to_json());
        assert!(!old.contains("saved_sha"), "{old}");
        assert_eq!(
            State::read(old.as_bytes()).unwrap().links[0].saved_sha,
            None
        );
        s.links[0].saved_sha = Some([0x5e; 32]);
        let good = json::to_string(&s.to_json());
        let saved = format!(r#""saved_sha":"{}""#, "5e".repeat(32));
        assert!(good.contains(&saved), "{good}");
        assert_eq!(State::read(good.as_bytes()), Some(s));
        for value in ["\"\"", "\"5E\"", "null"] {
            let bad = good.replacen(&saved, &format!(r#""saved_sha":{value}"#), 1);
            assert_eq!(State::read(bad.as_bytes()), None, "{value}");
        }
    }

    /// E17-S4 round 3 (R3-1), SYN-06.7: this Mac's account entry holds the
    /// mark only while its Recovery Kit is due. An entry that is not due has
    /// the bytes it had before the mark existed; one that is reads back due;
    /// any other value of the mark is a bad file, never read as not due.
    #[test]
    fn syn06_7_r3_1_the_kit_due_mark_is_written_only_while_due() {
        let mut s = sample();
        let entry = |due: &str| {
            format!(
                r#"{{"account":{{"account":"{}","device":"{}",{due}"label":"{}","public_key":"{}"}},"address":"https://127.0.0.1:8443","pin":"{}"}}"#,
                "01".repeat(16),
                "02".repeat(16),
                "0123456789abcdef0123456789abcdef",
                "04".repeat(65),
                "07".repeat(32)
            )
        };
        assert_eq!(json::to_string(&server_json(&s.servers[0])), entry(""));
        let today = json::to_string(&s.to_json());
        assert!(!today.contains("kit_due"), "{today}");
        if let Some(a) = s.servers[0].account.as_mut() {
            a.kit_due = true;
        }
        let due = r#""kit_due":true,"#;
        assert_eq!(json::to_string(&server_json(&s.servers[0])), entry(due));
        let good = json::to_string(&s.to_json());
        assert_eq!(State::read(good.as_bytes()).as_ref(), Some(&s));
        assert_eq!(good.replacen(due, "", 1), today);
        let read = State::read(today.as_bytes()).unwrap();
        assert!(!read.servers[0].account.as_ref().unwrap().kit_due);
        for value in ["false", "1", "\"true\"", "null"] {
            let bad = good.replacen(due, &format!(r#""kit_due":{value},"#), 1);
            assert_eq!(State::read(bad.as_bytes()), None, "{value}");
        }
    }
}

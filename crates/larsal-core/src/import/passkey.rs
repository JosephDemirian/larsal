//! A `.passkey` file into a vault (INT-04.47, INT-04.48; story E7-S5): the
//! checks in the card's order, first failure wins, each with its message
//! naming the file (MI04-20 to MI04-24), then the placement.
//!
//! Guarantees: the size is checked before anything is read or parsed
//! (D-INT04-13: over 1 MiB is MI04-21); the private key, the credential id
//! and the user handle are read straight into wiping memory and never sit
//! in a plain string; a key that does not parse or cannot sign (INT-04.3)
//! is refused before any placement; a relying party that is no host name as
//! a WebAuthn RP ID is reads as missing (MI04-23, R5-1), so no `{` reaches
//! `KPEX_PASSKEY_RELYING_PARTY`, which the login matcher reads as one of
//! the entry's URLs (INT-04.8); a refused placement changes nothing.

use crate::edit;
use larsal_crypto::secret::SecretString;
use larsal_crypto::sign::PasskeyKey;
use larsal_model::json::{self, Value};
use larsal_model::{Entry, Field, Icon, Time, Uuid, Vault};

/// D-INT04-13: the largest `.passkey` file Larsal reads.
pub const MAX_FILE: u64 = 1 << 20;

/// MI04-16's group: made at the root when missing (INT-04.48).
pub const IMPORTED: &str = "Imported Passkeys";

/// The standard icon of a new passkey entry (INT-04.7).
const ICON: i32 = 13;

/// The tag a passkey adds (INT-04.46).
const TAG: &str = "Passkey";

/// INT-04.2: the prefix of every passkey field.
const PREFIX: &str = "KPEX_PASSKEY";

/// The passkey user name other apps write (INT-04.4), as bytes.
const FOREIGN_USER: [u8; 21] = [
    0x4B, 0x50, 0x58, 0x43, 0x5F, 0x50, 0x41, 0x53, 0x53, 0x4B, 0x45, 0x59, 0x5F, 0x55, 0x53, 0x45,
    0x52, 0x4E, 0x41, 0x4D, 0x45,
];

/// The members, in INT-04.47's order of the missing check.
const MEMBERS: [&str; 6] = [
    "relyingParty",
    "url",
    "username",
    "credentialId",
    "userHandle",
    "privateKey",
];

/// The members read into wiping memory.
const SECRET: [&str; 3] = ["credentialId", "userHandle", "privateKey"];

/// Why a file cannot be imported (INT-04.47's table).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// MI04-20.
    CannotOpen,
    /// MI04-21: over [`MAX_FILE`].
    TooLarge,
    /// MI04-22: not a JSON object, or an empty one.
    NoData,
    /// MI04-23: the missing members, joined by ", ".
    Missing(String),
    /// MI04-24: the private key missing, malformed or unable to sign.
    BadKey,
}

impl Problem {
    /// The message for the file named `file`.
    #[must_use]
    pub fn message(&self, file: &str) -> String {
        match self {
            Self::CannotOpen => {
                format!("Larsal can't read {file}. Check that it exists and that you can open it.")
            }
            Self::TooLarge => format!("{file} is too big to be a passkey file."),
            Self::NoData => format!("{file} has no passkey data."),
            Self::Missing(names) => format!("{file} is incomplete. Missing: {names}"),
            Self::BadKey => format!("{file} does not hold a usable private key."),
        }
    }
}

/// A `.passkey` file that passed every check.
pub struct PasskeyFile {
    /// The RP ID, its ASCII letters lowered (MI04-07's line; R6-2).
    pub relying_party: String,
    /// The entry URL, used only for a new entry.
    pub url: String,
    /// The passkey user name (MI04-08's line).
    pub username: String,
    credential_id: SecretString,
    user_handle: SecretString,
    private_key: SecretString,
}

impl PasskeyFile {
    /// R4-1 (c), MOD-08.28: the file's user name would be a live reference
    /// or placeholder as a new entry's user name (the browser save guard
    /// refuses it in `vault`): that entry's user name then stays empty and
    /// the passkey's own field keeps the name exactly (INT-04.48's result
    /// names the entry).
    #[must_use]
    pub fn account_held(&self, vault: &Vault, now: Time) -> bool {
        crate::refs::browser_refuses(vault, &self.username, now)
    }
}

impl core::fmt::Debug for PasskeyFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PasskeyFile")
            .field("relying_party", &self.relying_party)
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

/// INT-04.47 on the file at `path`: opened (MI04-20), its size checked
/// with its metadata before one byte is read (MI04-21, D-INT04-13), then
/// read with that bound and checked by [`read`]. The bytes are wiped.
///
/// # Errors
/// The first [`Problem`].
pub fn read_file(path: &std::path::Path) -> Result<PasskeyFile, Problem> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|_| Problem::CannotOpen)?;
    let meta = file.metadata().map_err(|_| Problem::CannotOpen)?;
    if !meta.is_file() {
        return Err(Problem::CannotOpen);
    }
    if meta.len() > MAX_FILE {
        return Err(Problem::TooLarge);
    }
    // One buffer of the file's size and one byte more, never grown, so no
    // copy of the key is left behind; a file that grew meanwhile still
    // stops at the bound.
    let size = usize::try_from(meta.len()).map_err(|_| Problem::TooLarge)?;
    let mut bytes = larsal_crypto::secret::SecretBytes::zeroed(size.saturating_add(1));
    let mut filled = 0usize;
    let mut file = file;
    while let Some(room) = bytes.expose_mut().get_mut(filled..) {
        if room.is_empty() {
            break;
        }
        match file.read(room) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Problem::CannotOpen),
        }
    }
    if filled > size {
        // It grew while it was read.
        return Err(Problem::CannotOpen);
    }
    read(bytes.expose().get(..filled).unwrap_or(&[]))
}

/// INT-04.47's checks on the file's bytes, in the card's order. The caller
/// checks the size with the file's metadata before it reads (MI04-21
/// first); `bytes` over [`MAX_FILE`] is refused here too.
///
/// # Errors
/// The first [`Problem`].
pub fn read(bytes: &[u8]) -> Result<PasskeyFile, Problem> {
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_FILE) {
        return Err(Problem::TooLarge);
    }
    let Ok((Value::Object(plain), mut secrets)) = json::from_slice_secret(bytes, &SECRET) else {
        return Err(Problem::NoData);
    };
    if plain.is_empty() && secrets.is_empty() {
        return Err(Problem::NoData);
    }
    // R5-1 (D-INT04-13): a relying party that is no host name as a WebAuthn
    // RP ID is (the exchange import's test) reads as missing.
    let missing: Vec<&str> = MEMBERS
        .iter()
        .copied()
        .filter(|m| match *m {
            "relyingParty" => !plain
                .get(*m)
                .and_then(Value::as_str)
                .is_some_and(crate::exchange::rp_ok),
            _ => !plain.contains_key(*m) && !secrets.contains_key(*m),
        })
        .collect();
    if !missing.is_empty() {
        return Err(Problem::Missing(missing.join(", ")));
    }
    // Present but not text: empty text.
    let text = |m: &str| {
        plain
            .get(m)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let mut secret = |m: &str| secrets.remove(m).unwrap_or_else(|| SecretString::from(""));
    let private_key = secret("privateKey");
    let trimmed = private_key
        .expose()
        .trim_matches(|c: char| matches!(c, ' ' | '\t' | '\n' | '\r'));
    if !trimmed.starts_with("-----BEGIN PRIVATE KEY-----")
        || !trimmed.ends_with("-----END PRIVATE KEY-----")
    {
        return Err(Problem::BadKey);
    }
    // D-INT04-13: Larsal also refuses a key that does not parse or cannot
    // sign (INT-04.3). C1R3-4 (lead ruling R4-1 (c), amending E7-S5's ruling
    // (12)): a key from a file comes from outside, so it must be a key pair
    // larsal-crypto proves (`check_pair`: RS256's own values agree and a
    // trial signature verifies), else MI04-24.
    let key = PasskeyKey::from_pem(private_key.expose()).map_err(|_| Problem::BadKey)?;
    if key.check_pair().is_err() {
        return Err(Problem::BadKey);
    }
    drop(key);
    Ok(PasskeyFile {
        // R6-2: its ASCII letters lowered, as the exchange import stores an
        // RP ID: passkey.get compares it with the request's, lowered.
        relying_party: crate::exchange::lowered(&text("relyingParty")),
        url: text("url"),
        username: text("username"),
        credential_id: secret("credentialId"),
        user_handle: secret("userHandle"),
        private_key,
    })
}

/// Where the Import button puts the passkey (INT-04.48).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// An existing entry, or the entry level's selected one: stored into
    /// it (INT-04.6).
    Entry(Uuid),
    /// MI04-17 in this group.
    New(Uuid),
    /// MI04-17 with the default item MI04-16: [`IMPORTED`] at the root,
    /// made when missing.
    Imported,
}

/// INT-04.48's Import: the passkey of `file` into `vault` at `place`, at
/// `now`. Returns the entry's id.
///
/// # Errors
/// The edit error: no such entry or group, a group in the recycle bin.
pub fn place(
    vault: &mut Vault,
    file: &PasskeyFile,
    at: Place,
    now: Time,
) -> Result<Uuid, crate::Error> {
    let fields = [
        (
            "KPEX_PASSKEY_RELYING_PARTY",
            file.relying_party.as_str(),
            false,
        ),
        ("KPEX_PASSKEY_USERNAME", file.username.as_str(), false),
        (
            "KPEX_PASSKEY_CREDENTIAL_ID",
            file.credential_id.expose(),
            true,
        ),
        (
            "KPEX_PASSKEY_PRIVATE_KEY_PEM",
            file.private_key.expose(),
            true,
        ),
        ("KPEX_PASSKEY_USER_HANDLE", file.user_handle.expose(), true),
        // D-INT04-19 (review R5-01): both backup flags `1`.
        ("KPEX_PASSKEY_FLAG_BE", "1", false),
        ("KPEX_PASSKEY_FLAG_BS", "1", false),
    ];
    let group = match at {
        Place::Entry(id) => {
            edit::edit_entry(vault, id, now, |e| put(e, &fields))?;
            return Ok(id);
        }
        Place::New(g) => g,
        Place::Imported => {
            let found = vault
                .root
                .groups
                .iter()
                .find(|g| g.name == IMPORTED)
                .map(|g| g.uuid);
            match found {
                Some(g) => g,
                None => {
                    let mut g = edit::new_group(vault)?;
                    g.name = IMPORTED.into();
                    let root = vault.root.uuid;
                    edit::add_group(vault, root, g, now)?
                }
            }
        }
    };
    // R4-1 (c), (e): no text of the file becomes a live reference or
    // placeholder in a field the fill, Auto-Type or search resolve: the RP
    // ID in the title, the user name and the URL each go only when the
    // browser save guard takes them (MOD-08.28). The passkey's user name
    // field above keeps the name exactly, and nothing resolves it; the
    // relying party passed `rp_ok` in [`read`] (R5-1), so its field, which
    // the login matcher resolves (INT-04.8), holds no `{`.
    let kept = |text: &str| !crate::refs::browser_refuses(vault, text, now);
    let site = if kept(&file.relying_party) {
        file.relying_party.as_str()
    } else {
        ""
    };
    let user = if kept(&file.username) {
        file.username.as_str()
    } else {
        ""
    };
    let url = if kept(&file.url) {
        file.url.as_str()
    } else {
        ""
    };
    let mut e = edit::new_entry(vault, group, false)?;
    let protect = vault.meta.memory_protection.clone();
    let title = format!("{site} (Passkey)");
    for (name, value) in [
        ("Title", title.as_str()),
        ("UserName", user),
        ("URL", url),
        ("Password", ""),
    ] {
        e.set_field(
            name.into(),
            Field {
                value: SecretString::from(value),
                protected: protect.for_field(name),
            },
        );
    }
    e.icon = Icon::Standard(ICON);
    put(&mut e, &fields);
    edit::add_entry(vault, group, e, now)
}

/// INT-04.6 steps 2 to 4 on `e`: every passkey field and the foreign
/// user-name field go, `fields` come (name, value, protected), and the tag
/// "Passkey". Shared with the browser's registration (larsal-browser).
pub fn put(e: &mut Entry, fields: &[(&str, &str, bool)]) {
    let foreign = core::str::from_utf8(&FOREIGN_USER).unwrap_or("");
    let names: Vec<String> = e
        .fields()
        .map(|(n, _)| n.to_owned())
        .filter(|n| n.starts_with(PREFIX) || n == foreign)
        .collect();
    for n in names {
        e.remove_field(&n);
    }
    for (name, value, protected) in fields {
        e.set_field(
            (*name).to_owned(),
            Field {
                value: SecretString::from(*value),
                protected: *protected,
            },
        );
    }
    let mut tags = e.tags().to_vec();
    if !tags.iter().any(|t| t == TAG) {
        tags.push(TAG.into());
    }
    e.set_tags(tags);
}

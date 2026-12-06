//! Larsal and the SSH agent (E9-S1, E9-S2, E24-S3a; spec INT-06).
//!
//! E24-S3a (LD-385, INT-06.E24.07): Larsal's own agent is the only place
//! Larsal's keys are served from. [`SshKey`] reads an OpenSSH private key
//! and decrypts it in memory; a [`Keyring`] holds the keys of the unlocked
//! vaults and empties a vault's part at lock (LD-387); [`OwnAgent`] serves
//! them on Larsal's socket. Larsal never connects to another agent: it adds no
//! key there, forwards no message there and lists none of its keys.
//!
//! E24-S3b (LD-386, LD-388): a key signs only for a program whose identity
//! macOS verified, after the user's answer through an [`Asker`] for that
//! request ([`Decision`]), or under a grant for that very program instance,
//! key revision, vault session and purpose ([`Scope`], [`GrantInfo`]),
//! which lives in memory only and ends at lock, revoke and every change.
//!
//! E9-S2: [`Settings`] reads and writes an entry's SSH settings attachment;
//! [`EntryKey`] finds an entry's key in an attachment or a file and unlocks
//! it with the entry's password resolved as Copy resolves it;
//! [`unlock_plan`] says which keys load when a vault unlocks.
//!
//! E24-S2: [`new_key_files`] are what New SSH Key adds to an entry, and
//! [`new_key_blocked`] names what stands in its way.
//!
//! Every failure is an [`Error`] that maps to one of the card's messages
//! ([`messages`]); none holds a secret.
#![forbid(unsafe_code)]
// Rust rule 4: agent requests and key files are hostile input. Test code is
// exempt via clippy.toml.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
#![deny(missing_docs)]

mod agent;
mod entry;
mod key;
mod keyring;
pub mod messages;
mod new_key;
mod purpose;
mod server;
mod settings;

pub use agent::{MAX_LIFETIME, MAX_REPLY, MAX_SOCKET_PATH, TIMEOUT};
pub use entry::{EntryKey, Step, current_stamp, has_ssh_key, key_path, unlock_plan};
pub use key::{MAX_KEY_SIZE, MAX_ROUNDS, SshKey};
pub use keyring::{Current, GrantInfo, Keyring, Refused, Session};
pub use larsal_crypto::ssh::AgentKey;
pub use new_key::{new_key_blocked, new_key_files};
pub use purpose::Scope;
pub use server::{
    Asker, Decision, IDLE, Kind, MAX_CLIENTS, MAX_PENDING, MAX_PENDING_PER_PEER, Options, OwnAgent,
    QUESTION_TIME, Question, SkFailure, SkRequest, SkSignature, SkSigner, scope_name, setup_line,
};
pub use settings::{MAX_SETTINGS, SETTINGS_NAME, Settings, Source};

use std::path::PathBuf;

/// Every way this crate fails (Rust rule 8). Each value names one message of
/// spec INT-06 ([`Error::id`]). Guarantees: no value holds a key byte, a
/// passphrase or any other secret; paths, cipher and type names and round
/// counts are not secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// MI06-08: the key is over [`MAX_KEY_SIZE`]; nothing was parsed.
    TooLarge,
    /// MI06-09: the key has no bytes.
    Empty,
    /// MI06-10: not an SSH private key Larsal reads.
    NotAKey,
    /// MI06-11: an older PEM, PKCS#8 or PuTTY key; the user converts it.
    OldFormat,
    /// MI06-12: a DSA key.
    Dsa,
    /// MI06-13: a cipher or key type Larsal does not read, with its name.
    Unsupported(String),
    /// MI06-14: a protected key and an empty passphrase; nothing was tried.
    NoPassphrase,
    /// MI06-15: the passphrase does not unlock the key.
    WrongPassphrase,
    /// MI06-16: the key's bcrypt-pbkdf rounds are outside 1 to
    /// [`MAX_ROUNDS`]; refused before any key derivation.
    TooManyRounds(u32),
    /// MI06-17: a lifetime of 0 (or above [`MAX_LIFETIME`]).
    Lifetime,
    /// MI06-05: this key is loaded from another open vault, named.
    OtherVault(String),
    /// MI06-06: the entry has no attachment with the stored name.
    NoAttachment,
    /// MI06-07: the key file cannot be opened (missing, a folder, no
    /// permission, not a regular file).
    CannotOpen {
        /// The path Larsal tried, after INT-06.5's expansion.
        path: PathBuf,
    },
    /// MI06-24: the settings attachment cannot be read (INT-06.2).
    SettingsUnreadable,
    /// MI06-38 (INT-06.E24.17, INT-06.E24.29): a key type Larsal's agent
    /// has no reviewed signing backend for, or (E24-S3d) a key on a
    /// security key whose application does not begin with `ssh:` or whose
    /// flags ask for user verification: it is not loaded. No software
    /// stands in for a security key and no library is loaded.
    NeedsBackend,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => f.write_str("the key is over 1 MiB"),
            Self::Empty => f.write_str("the key is empty"),
            Self::NotAKey => f.write_str("not an SSH private key Larsal reads"),
            Self::OldFormat => f.write_str("an older key format"),
            Self::Dsa => f.write_str("a DSA key"),
            Self::Unsupported(v) => write!(f, "uses {v}, which Larsal does not read"),
            Self::NoPassphrase => f.write_str("the key needs a passphrase"),
            Self::WrongPassphrase => f.write_str("the passphrase does not unlock the key"),
            Self::TooManyRounds(v) => write!(f, "the key uses {v} rounds"),
            Self::Lifetime => f.write_str("the time limit is out of range"),
            Self::OtherVault(_) => f.write_str("the key is loaded from another open vault"),
            Self::NoAttachment => f.write_str("the entry has no attachment with that name"),
            Self::CannotOpen { path } => {
                write!(f, "the key file {} cannot be opened", path.display())
            }
            Self::SettingsUnreadable => f.write_str("the SSH settings cannot be read"),
            Self::NeedsBackend => f.write_str("the key type needs a reviewed signing backend"),
        }
    }
}

impl std::error::Error for Error {}

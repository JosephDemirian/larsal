//! Passkeys in and out by the Credential Exchange Format (story E24-S5,
//! INT-04.E24.12 to INT-04.E24.21): the FIDO Alliance's CXF 1.0 with its
//! errata of 2026-03-09, as macOS 26's credential exchange hands it to an
//! app and takes it back.
//!
//! The OS decodes and protects the exchange; the app's adapter walks the
//! typed values it gets and feeds them here one call at a time ([`Reader`]),
//! and on export reads each passkey's parts from [`Outgoing`]. Rust owns
//! the mapping, the bounds, the duplicate policy and the commit:
//! - [`Reader`] treats what it is fed as hostile (INT-04.E24.16): every cap
//!   of [`MAX_TOTAL`], [`MAX_CREDENTIALS`], [`MAX_DEPTH`] and [`MAX_KEY`] is
//!   checked before Larsal allocates for the value and before any DER is
//!   read; a protected value goes straight into a [`SecretBytes`] of its
//!   announced length; the first refusal sticks; a refusal names a fixed
//!   reason, never a byte of the payload.
//! - [`Staged`] holds only passkeys that passed every check (INT-04.E24.15):
//!   RP ID (its ASCII letters lowered first, lead ruling R3-4), credential
//!   id, user handle and a key that reads (larsal-crypto
//!   `PasskeyKey::from_der`) and that larsal-crypto proves a key pair
//!   (`PasskeyKey::check_pair`, lead ruling R3-1: RS256's own values agree,
//!   and a signature of a fixed message verifies with the key's public key).
//!   Anything broken fails the whole batch.
//! - [`Staged::review`] and [`Staged::commit`] apply INT-04.E24.17: the
//!   identity is the RP ID with the credential id's bytes; the same identity
//!   with the same key and handle is a duplicate, kept as it is; with another
//!   key or handle the whole import is refused; nothing is overwritten.
//! - [`Staged::commit`] adds every new passkey or nothing (INT-04.E24.18): it
//!   works on a copy and swaps it in only when every entry was added. Larsal
//!   keeps no signature counter (INT-04.44), so an imported passkey signs
//!   with counter 0, always.
//! - [`plan`] and [`stage`] apply INT-04.E24.19 for an export: only the
//!   selected live passkeys; a device-bound one (backup eligibility clear,
//!   INT-04.5) or one that cannot be read or whose key is no key pair
//!   (R3-1) is excluded with its reason, and [`stage`], the last step before
//!   the handoff, checks again; the key is the stored key, never a new one;
//!   no history item.

use crate::edit;
use crate::import::passkey::{IMPORTED, put};
use larsal_crypto::base64::{self, Form};
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_crypto::sign::PasskeyKey;
use larsal_model::{Entry, Field, Group, Icon, Time, Uuid, Vault};

/// The CXF version Larsal reads and writes (INT-04.E24.12).
pub const VERSION: &str = "1.0";

/// INT-04.E24.16: all text and values of one exchange, together.
pub const MAX_TOTAL: u64 = 16 << 20;

/// INT-04.E24.16: credentials of every kind in one exchange.
pub const MAX_CREDENTIALS: usize = 10_000;

/// INT-04.E24.16: levels of nesting.
pub const MAX_DEPTH: usize = 32;

/// INT-04.E24.16: one value (a key, a credential id, a user handle).
pub const MAX_KEY: u64 = 1 << 20;

/// WebAuthn Level 3 §5.4.3: a user handle has at most 64 bytes.
const MAX_HANDLE: usize = 64;

/// WebAuthn Level 3 §4: a credential id has at most 1023 bytes.
const MAX_ID: usize = 1023;

/// A domain name has at most 253 characters.
const MAX_RP: usize = 253;

/// The new entry's icon (INT-04.7).
const ICON: i32 = 13;

/// Larsal's field for a display name that differs from the user name
/// (INT-04.E24.15, LD-382; proposed card amendment). The prefix makes it a
/// passkey field (INT-04.2), so INT-04.6 and INT-04.46 remove it too.
pub const DISPLAY: &str = "KPEX_PASSKEY_USER_DISPLAY_NAME";

/// Why an exchange was refused. A fixed reason: never a byte of what was
/// fed (INT-04.E24.16, INT-04.E24.25).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Not CXF 1.0 (INT-04.E24.12, INT-04.E24.13).
    Version,
    /// Over [`MAX_TOTAL`].
    TooLarge,
    /// Over [`MAX_CREDENTIALS`].
    TooMany,
    /// Over [`MAX_DEPTH`].
    TooDeep,
    /// One value over [`MAX_KEY`].
    KeyTooLarge,
    /// Out of order, incomplete, or a value of the wrong form.
    Malformed,
    /// A key that does not read, or that is no key pair (larsal-crypto
    /// `PasskeyKey::check_pair`, R3-1: an RS256 key whose values disagree, or
    /// a signature that does not verify with the key's public key).
    BadKey,
    /// A key of another algorithm than ES256, EdDSA or RS256.
    Algorithm,
    /// One identity with another key or user handle (INT-04.E24.17).
    Conflict,
    /// The vault or the chosen place changed since the review
    /// (INT-04.E24.17), or a selected passkey is no longer there.
    Changed,
    /// The chosen group cannot take entries (the recycle bin, a group that
    /// is gone).
    Place,
    /// An id that is not a live passkey entry of the vault: unselected,
    /// recycled, a history item or another vault's (INT-04.E24.14).
    NotListed,
}

impl Refusal {
    /// INT-04.E24.25's fixed words for a refused import. The same for every
    /// reason, so no payload detail reaches the screen.
    pub const IMPORT: &'static str = "These credentials could not be imported. Nothing was saved.";

    /// INT-04.E24.25's fixed words for a refused export: it ended before the
    /// custody boundary, so nothing left Larsal. The same for every reason.
    pub const EXPORT: &'static str = "Transfer cancelled before handoff.";

    /// The reason's name, for tests and the debug log (no value).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::TooLarge => "too-large",
            Self::TooMany => "too-many",
            Self::TooDeep => "too-deep",
            Self::KeyTooLarge => "key-too-large",
            Self::Malformed => "malformed",
            Self::BadKey => "bad-key",
            Self::Algorithm => "algorithm",
            Self::Conflict => "conflict",
            Self::Changed => "changed",
            Self::Place => "place",
            Self::NotListed => "not-listed",
        }
    }
}

/// A protected part of a passkey.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The credential id's bytes.
    CredentialId,
    /// The user handle's bytes.
    UserHandle,
    /// The private key, PKCS#8 DER.
    Key,
}

/// One passkey as read.
struct Read {
    rp: String,
    user: String,
    display: String,
    id: Option<SecretBytes>,
    handle: Option<SecretBytes>,
    key: Option<SecretBytes>,
    unsupported: bool,
}

impl Read {
    fn slot(&mut self, part: Part) -> &mut Option<SecretBytes> {
        match part {
            Part::CredentialId => &mut self.id,
            Part::UserHandle => &mut self.handle,
            Part::Key => &mut self.key,
        }
    }
}

/// A value being filled: its part, its buffer of the announced length, the
/// bytes filled so far.
struct Filling {
    part: Part,
    buf: SecretBytes,
    filled: usize,
}

/// The exchange as fed by the OS adapter (INT-04.E24.16), one call at a
/// time: [`Reader::open`] and [`Reader::close`] around each level (an
/// account, an item), [`Reader::passkey`] then [`Reader::value`] and
/// [`Reader::word`] for its three parts, [`Reader::other`] for a credential
/// of another kind, [`Reader::unsupported`] for passkey state Larsal cannot
/// keep, then [`Reader::finish`].
///
/// Guarantees: each cap is checked before the value is allocated; the first
/// refusal sticks and every later call returns it; protected values live
/// only in [`SecretBytes`].
pub struct Reader {
    depth: usize,
    total: u64,
    credentials: usize,
    passkeys: Vec<Read>,
    current: Option<Read>,
    filling: Option<Filling>,
    others: u32,
    refused: Option<Refusal>,
}

impl core::fmt::Debug for Reader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reader")
            .field("depth", &self.depth)
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

impl Reader {
    /// A reader for an exchange of format `version` (INT-04.E24.12: the OS's
    /// negotiated version, recorded by the caller).
    ///
    /// # Errors
    /// [`Refusal::Version`] for anything but [`VERSION`].
    pub fn new(version: &str) -> Result<Self, Refusal> {
        if version != VERSION {
            return Err(Refusal::Version);
        }
        Ok(Self {
            depth: 0,
            total: 0,
            credentials: 0,
            passkeys: Vec::new(),
            current: None,
            filling: None,
            others: 0,
            refused: None,
        })
    }

    fn check(&self) -> Result<(), Refusal> {
        self.refused.map_or(Ok(()), Err)
    }

    fn refuse(&mut self, why: Refusal) -> Result<(), Refusal> {
        self.refused = Some(why);
        // Every value read so far is dropped, and so wiped, at once.
        self.passkeys.clear();
        self.current = None;
        self.filling = None;
        Err(why)
    }

    /// Ends the value being filled; a value not filled to its length is
    /// malformed.
    fn end_value(&mut self) -> Result<(), Refusal> {
        let Some(f) = self.filling.take() else {
            return Ok(());
        };
        if f.filled != f.buf.len() {
            return self.refuse(Refusal::Malformed);
        }
        let Some(current) = self.current.as_mut() else {
            return self.refuse(Refusal::Malformed);
        };
        *current.slot(f.part) = Some(f.buf);
        Ok(())
    }

    /// Ends the passkey being read.
    fn end_passkey(&mut self) -> Result<(), Refusal> {
        self.end_value()?;
        if let Some(read) = self.current.take() {
            self.passkeys.push(read);
        }
        Ok(())
    }

    /// Counts `len` bytes into the total, before anything is allocated.
    fn count(&mut self, len: u64) -> Result<(), Refusal> {
        match self.total.checked_add(len) {
            Some(t) if t <= MAX_TOTAL => {
                self.total = t;
                Ok(())
            }
            _ => self.refuse(Refusal::TooLarge),
        }
    }

    /// One more credential, of any kind.
    fn one_more(&mut self) -> Result<(), Refusal> {
        if self.credentials >= MAX_CREDENTIALS {
            return self.refuse(Refusal::TooMany);
        }
        self.credentials = self.credentials.saturating_add(1);
        Ok(())
    }

    /// A level begins (an account, an item, a collection).
    ///
    /// # Errors
    /// [`Refusal::TooDeep`] past [`MAX_DEPTH`], or an earlier refusal.
    pub fn open(&mut self) -> Result<(), Refusal> {
        self.check()?;
        self.end_passkey()?;
        if self.depth >= MAX_DEPTH {
            return self.refuse(Refusal::TooDeep);
        }
        self.depth = self.depth.saturating_add(1);
        Ok(())
    }

    /// The level ends.
    ///
    /// # Errors
    /// [`Refusal::Malformed`] with no level open, or an earlier refusal.
    pub fn close(&mut self) -> Result<(), Refusal> {
        self.check()?;
        self.end_passkey()?;
        if self.depth == 0 {
            return self.refuse(Refusal::Malformed);
        }
        self.depth = self.depth.saturating_sub(1);
        Ok(())
    }

    /// A credential of another kind than a passkey: not imported, counted
    /// (INT-04.E24.16).
    ///
    /// # Errors
    /// [`Refusal::TooMany`], or an earlier refusal.
    pub fn other(&mut self) -> Result<(), Refusal> {
        self.check()?;
        self.end_passkey()?;
        self.one_more()?;
        self.others = self.others.saturating_add(1);
        Ok(())
    }

    /// A passkey begins, with its public texts: RP ID, user name and
    /// display name (CXF `rpId`, `username`, `userDisplayName`).
    ///
    /// # Errors
    /// [`Refusal::TooMany`], [`Refusal::TooLarge`] (the texts count into
    /// the total first, before any further copy: the reader copies them only
    /// after; the bridge's UniFFI has already lifted them into Rust strings
    /// before this runs, one copy no check here can come before), or an
    /// earlier refusal.
    pub fn passkey(&mut self, rp: &str, user: &str, display: &str) -> Result<(), Refusal> {
        self.check()?;
        self.end_passkey()?;
        self.one_more()?;
        for text in [rp, user, display] {
            self.count(u64::try_from(text.len()).unwrap_or(u64::MAX))?;
        }
        // R3-4: the RP ID's ASCII letters lowered before every check and
        // before it is stored (host names are case-insensitive; the sign-in
        // lowers the request's RP ID too, larsal-browser `rp_id`).
        self.current = Some(Read {
            rp: lowered(rp),
            user: user.to_owned(),
            display: display.to_owned(),
            id: None,
            handle: None,
            key: None,
            unsupported: false,
        });
        Ok(())
    }

    /// The passkey carries state Larsal cannot keep (CXF `fido2Extensions`
    /// with `hmacCredentials` or `largeBlob`): it is not imported, and
    /// counted (INT-04.E24.15).
    ///
    /// # Errors
    /// [`Refusal::Malformed`] outside a passkey, or an earlier refusal.
    pub fn unsupported(&mut self) -> Result<(), Refusal> {
        self.check()?;
        self.end_value()?;
        match self.current.as_mut() {
            Some(read) => {
                read.unsupported = true;
                Ok(())
            }
            None => self.refuse(Refusal::Malformed),
        }
    }

    /// A protected value of the current passkey begins, `len` bytes long.
    /// Its caps are checked first; then a zeroed buffer of exactly `len`
    /// bytes is made, which [`Reader::word`] fills.
    ///
    /// # Errors
    /// [`Refusal::KeyTooLarge`] over [`MAX_KEY`], [`Refusal::TooLarge`],
    /// [`Refusal::Malformed`] outside a passkey or for a part given twice,
    /// or an earlier refusal.
    pub fn value(&mut self, part: Part, len: u64) -> Result<(), Refusal> {
        self.check()?;
        self.end_value()?;
        if len > MAX_KEY {
            return self.refuse(Refusal::KeyTooLarge);
        }
        self.count(len)?;
        let given = match self.current.as_mut() {
            Some(read) => read.slot(part).is_some(),
            None => true,
        };
        if given {
            return self.refuse(Refusal::Malformed);
        }
        let Ok(size) = usize::try_from(len) else {
            return self.refuse(Refusal::KeyTooLarge);
        };
        self.filling = Some(Filling {
            part,
            buf: SecretBytes::zeroed(size),
            filled: 0,
        });
        Ok(())
    }

    /// The next 8 bytes of the value being filled, little-endian; the last
    /// word of a value whose length is not a multiple of 8 gives only its
    /// low bytes. The word is wiped from the reader's own copy.
    ///
    /// # Errors
    /// [`Refusal::Malformed`] with no value open or past its end, or an
    /// earlier refusal.
    pub fn word(&mut self, word: u64) -> Result<(), Refusal> {
        self.check()?;
        let mut bytes = word.to_le_bytes();
        let done = match self.filling.as_mut() {
            Some(f) => {
                let room = f.buf.len().saturating_sub(f.filled);
                let take = room.min(bytes.len());
                let end = f.filled.saturating_add(take);
                match (f.buf.expose_mut().get_mut(f.filled..end), bytes.get(..take)) {
                    (Some(dst), Some(src)) if take > 0 => {
                        dst.copy_from_slice(src);
                        f.filled = end;
                        true
                    }
                    _ => false,
                }
            }
            None => false,
        };
        bytes.fill(0);
        if done {
            Ok(())
        } else {
            self.refuse(Refusal::Malformed)
        }
    }

    /// [`Reader::value`] and its words at once, from `bytes` (tests, the
    /// fuzz target).
    ///
    /// # Errors
    /// As [`Reader::value`] and [`Reader::word`].
    pub fn bytes(&mut self, part: Part, bytes: &[u8]) -> Result<(), Refusal> {
        self.value(part, u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
        for chunk in bytes.chunks(8) {
            let mut word = [0u8; 8];
            if let Some(dst) = word.get_mut(..chunk.len()) {
                dst.copy_from_slice(chunk);
            }
            let w = u64::from_le_bytes(word);
            word.fill(0);
            self.word(w)?;
        }
        Ok(())
    }

    /// The end of the exchange: every passkey is checked (INT-04.E24.15,
    /// INT-04.E24.16); one that fails refuses the whole batch.
    ///
    /// # Errors
    /// [`Refusal::Malformed`] for a level left open, a missing or unfinished
    /// part, an empty or invalid RP ID, an empty or oversized credential id
    /// or user handle; [`Refusal::Algorithm`] and [`Refusal::BadKey`] for the
    /// key; [`Refusal::Conflict`] for one identity twice with different
    /// keys or handles; or an earlier refusal.
    pub fn finish(mut self) -> Result<Staged, Refusal> {
        self.check()?;
        self.end_passkey()?;
        if self.depth != 0 {
            return Err(Refusal::Malformed);
        }
        let mut items: Vec<(Ready, bool)> = Vec::new();
        for read in core::mem::take(&mut self.passkeys) {
            let (Some(id), Some(handle), Some(key)) = (read.id, read.handle, read.key) else {
                return Err(Refusal::Malformed);
            };
            if !rp_ok(&read.rp)
                || id.is_empty()
                || id.len() > MAX_ID
                || handle.is_empty()
                || handle.len() > MAX_HANDLE
            {
                return Err(Refusal::Malformed);
            }
            let key = PasskeyKey::from_der(key.expose()).map_err(|e| match e {
                larsal_crypto::Error::Unsupported => Refusal::Algorithm,
                _ => Refusal::BadKey,
            })?;
            // R3-1 (INT-04.E24.16): a key from outside is a key pair.
            key.check_pair().map_err(|_| Refusal::BadKey)?;
            // R4-12: and the PEM the entry will hold reads back with the
            // vault's own reader (its 16 KiB cap), so no entry is made that
            // can never sign.
            let pem = key.to_pem().map_err(|_| Refusal::BadKey)?;
            PasskeyKey::from_pem(pem.expose()).map_err(|_| Refusal::BadKey)?;
            let public = key.cose_public().map_err(|_| Refusal::BadKey)?;
            let item = Ready {
                rp: read.rp,
                user: read.user,
                display: read.display,
                id,
                handle,
                key,
                public,
            };
            items.push((item, read.unsupported));
        }
        // INT-04.E24.17 inside the batch: sorted by identity (indices only,
        // no secret moves), so each pair to compare is adjacent; one
        // identity with another key or handle refuses the batch, an exact
        // repeat counts once.
        let mut order: Vec<usize> = (0..items.len()).collect();
        order.sort_by(|a, b| match (items.get(*a), items.get(*b)) {
            (Some((x, _)), Some((y, _))) => {
                (x.rp.as_str(), x.id.expose()).cmp(&(y.rp.as_str(), y.id.expose()))
            }
            _ => core::cmp::Ordering::Equal,
        });
        let mut repeat = vec![false; items.len()];
        for pair in order.windows(2) {
            let (Some(&i), Some(&j)) = (pair.first(), pair.get(1)) else {
                continue;
            };
            let (Some((a, _)), Some((b, _))) = (items.get(i), items.get(j)) else {
                continue;
            };
            if a.same_identity(&b.rp, &b.id) {
                if !a.same_secret(&b.public, &b.handle) {
                    return Err(Refusal::Conflict);
                }
                if let Some(r) = repeat.get_mut(i.max(j)) {
                    *r = true;
                }
            }
        }
        let mut ready: Vec<Ready> = Vec::new();
        let mut unsupported = 0u32;
        let mut repeated = 0u32;
        for ((item, blocked), again) in items.into_iter().zip(repeat) {
            if again {
                repeated = repeated.saturating_add(1);
            } else if blocked {
                unsupported = unsupported.saturating_add(1);
            } else {
                ready.push(item);
            }
        }
        Ok(Staged {
            ready,
            others: self.others,
            unsupported,
            repeated,
        })
    }
}

/// An RP ID with its ASCII letters lowered (R3-4), and nothing else changed:
/// a letter outside ASCII stays, so [`rp_ok`] refuses it (R4-13: the Kelvin
/// sign never becomes `k`). The one rule for an incoming RP ID, a stored one
/// compared with it, and one going out. Lowered in place, as round 3's import
/// did: E4-B1's guard (tests/no_plain_copies.rs) allows a case change only
/// of a single character. R6-2: the `.passkey` file reader and the provider
/// JSON import store their RP ID so too.
pub(crate) fn lowered(rp: &str) -> String {
    let mut rp = rp.to_owned();
    rp.make_ascii_lowercase();
    rp
}

/// An RP ID as WebAuthn uses it: a host name, ASCII letters, digits, `-`
/// and `.`; never empty, never a port, a path or white space; no empty
/// label (`a..b`, a dot first or last), and no IP address (`1.2.3.4`: its
/// last label is all digits, which no domain's is). R4-11: passkey.create's
/// own test lives in larsal-browser, which this crate cannot call; this one
/// asks the same of a name that comes from another provider. R5-1 and R5-2:
/// the `.passkey` file reader and the provider JSON import ask it too.
pub(crate) fn rp_ok(rp: &str) -> bool {
    !rp.is_empty()
        && rp.len() <= MAX_RP
        && rp
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && rp.split('.').all(|label| !label.is_empty())
        && !rp
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()))
}

/// A passkey that passed every check.
struct Ready {
    rp: String,
    user: String,
    display: String,
    id: SecretBytes,
    handle: SecretBytes,
    key: PasskeyKey,
    /// The COSE public key: what "the same key" compares.
    public: Vec<u8>,
}

impl Ready {
    fn same_identity(&self, rp: &str, id: &SecretBytes) -> bool {
        self.rp == rp && self.id == *id
    }

    fn same_secret(&self, public: &[u8], handle: &SecretBytes) -> bool {
        self.public == public && self.handle == *handle
    }
}

/// What an import holds after [`Reader::finish`].
pub struct Staged {
    ready: Vec<Ready>,
    others: u32,
    unsupported: u32,
    repeated: u32,
}

impl core::fmt::Debug for Staged {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Staged")
            .field("passkeys", &self.ready.len())
            .field("others", &self.others)
            .field("unsupported", &self.unsupported)
            .finish_non_exhaustive()
    }
}

/// The review of an import against one vault (frame
/// `e24-s1-exchange-duplicates`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Review {
    /// New passkeys to add.
    pub new: u32,
    /// Exact duplicates (the same identity, key and handle, in the vault or
    /// twice in the exchange): kept as they are.
    pub duplicates: u32,
    /// Credentials of other kinds: not imported.
    pub others: u32,
    /// Passkeys with state Larsal cannot keep: not imported.
    pub unsupported: u32,
    /// New passkeys whose account name the browser save guard refuses
    /// (MOD-08.28, lead ruling R4-1): their entry's user name stays empty and
    /// the passkey's own field keeps the name as it came (INT-04.E24.15).
    pub held: u32,
}

/// Where an import goes (INT-04.E24.14: the user chooses).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// This group.
    Group(Uuid),
    /// "Imported Passkeys" at the root, made when missing (INT-04.48).
    Imported,
}

/// A committed import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    /// The review it was made from.
    pub review: Review,
    /// The group the new entries went into.
    pub group: Uuid,
    /// The new entries, in the exchange's order.
    pub entries: Vec<Uuid>,
}

impl Staged {
    /// The passkeys that passed (before the vault's duplicates).
    #[must_use]
    pub fn len(&self) -> usize {
        self.ready.len()
    }

    /// No passkey passed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ready.is_empty()
    }

    /// For each passkey: `true` when the vault already holds it exactly.
    /// Each stored passkey's credential id is decoded once (R4-9 (a)), and
    /// its RP ID is compared with its ASCII letters lowered, as an incoming
    /// one is (R4-13); the stored field is not rewritten.
    fn classify(&self, vault: &Vault) -> Result<Vec<bool>, Refusal> {
        let mut stored: Vec<(String, SecretBytes, &Entry)> = live_entries(vault)
            .into_iter()
            .filter(|e| has_key(e))
            .filter_map(|e| {
                let rp = lowered(e.value("KPEX_PASSKEY_RELYING_PARTY"));
                Some((rp, decoded(answer_id(e))?, e))
            })
            .collect();
        stored.sort_by(|a, b| (a.0.as_str(), a.1.expose()).cmp(&(b.0.as_str(), b.1.expose())));
        self.ready
            .iter()
            .map(|r| {
                let at = stored.partition_point(|s| {
                    (s.0.as_str(), s.1.expose()) < (r.rp.as_str(), r.id.expose())
                });
                let mut dup = false;
                for (_, _, e) in stored
                    .get(at..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|s| s.0 == r.rp && s.1 == r.id)
                {
                    let public = PasskeyKey::from_pem(e.value("KPEX_PASSKEY_PRIVATE_KEY_PEM"))
                        .ok()
                        .and_then(|k| k.cose_public().ok());
                    let same_key = public.as_deref() == Some(r.public.as_slice());
                    let same_handle =
                        decoded(e.value("KPEX_PASSKEY_USER_HANDLE")).is_some_and(|h| h == r.handle);
                    if !(same_key && same_handle) {
                        return Err(Refusal::Conflict);
                    }
                    dup = true;
                }
                Ok(dup)
            })
            .collect()
    }

    /// [`Staged::classify`] against `vault`, and the RP IDs of the new
    /// passkeys whose account name is held (R4-1), in the exchange's order.
    fn judged(&self, vault: &Vault, now: Time) -> Result<(Vec<bool>, Vec<String>), Refusal> {
        let dups = self.classify(vault)?;
        let held = self
            .ready
            .iter()
            .zip(&dups)
            .filter(|(r, dup)| !**dup && held(vault, &r.user, now))
            .map(|(r, _)| r.rp.clone())
            .collect();
        Ok((dups, held))
    }

    /// The review of `dups`, `held` of the new ones held.
    fn counted(&self, dups: &[bool], held: usize) -> Review {
        let duplicates = dups.iter().filter(|d| **d).count();
        let new = dups.len().saturating_sub(duplicates);
        Review {
            new: u32::try_from(new).unwrap_or(u32::MAX),
            duplicates: u32::try_from(duplicates)
                .unwrap_or(u32::MAX)
                .saturating_add(self.repeated),
            others: self.others,
            unsupported: self.unsupported,
            held: u32::try_from(held).unwrap_or(u32::MAX),
        }
    }

    /// INT-04.E24.17 against `vault`: how many are new and how many are
    /// exact duplicates, and how many new ones keep their account name only
    /// in the passkey (R4-1).
    ///
    /// # Errors
    /// [`Refusal::Conflict`] when a live passkey of the vault has one of the
    /// identities with another key or user handle.
    pub fn review(&self, vault: &Vault, now: Time) -> Result<Review, Refusal> {
        self.review_held(vault, now).map(|(review, _)| review)
    }

    /// [`Staged::review`], and R4-1's RP IDs of the new passkeys whose
    /// account name the browser save guard refuses, in the exchange's order,
    /// for the review to name before the user confirms. One classification.
    ///
    /// # Errors
    /// As [`Staged::review`].
    pub fn review_held(&self, vault: &Vault, now: Time) -> Result<(Review, Vec<String>), Refusal> {
        let (dups, held) = self.judged(vault, now)?;
        Ok((self.counted(&dups, held.len()), held))
    }

    /// INT-04.E24.18: every new passkey into `vault` at `target`, as a new
    /// entry each (INT-04.7: title "‹RP ID› (Passkey)", icon 13, the tag
    /// "Passkey", both backup flags `1`), or nothing. The review runs again
    /// here; `expected` is the review the user confirmed, and any difference
    /// refuses ([`Refusal::Changed`]). No signature counter is kept.
    ///
    /// # Errors
    /// [`Refusal::Conflict`], [`Refusal::Changed`], [`Refusal::Place`];
    /// `vault` is then unchanged.
    pub fn commit(
        &self,
        vault: &mut Vault,
        target: Target,
        expected: Review,
        now: Time,
    ) -> Result<Done, Refusal> {
        let (dups, held) = self.judged(vault, now)?;
        let review = self.counted(&dups, held.len());
        if review != expected {
            return Err(Refusal::Changed);
        }
        // Nothing new (only exact duplicates): the vault stays as it is, no
        // group is made (INT-04.E24.17: no churn).
        if dups.iter().all(|d| *d) {
            let group = match target {
                Target::Group(g) => g,
                Target::Imported => vault.root.uuid,
            };
            return Ok(Done {
                review,
                group,
                entries: Vec::new(),
            });
        }
        let mut copy = vault.duplicate();
        let group = match target {
            Target::Group(g) => {
                if !group_ok(&copy, g) {
                    return Err(Refusal::Place);
                }
                g
            }
            Target::Imported => imported_group(&mut copy, now)?,
        };
        let mut made = Vec::new();
        for (r, dup) in self.ready.iter().zip(dups) {
            if !dup {
                made.push(new_entry(&copy, r, now)?);
            }
        }
        // R4-9 (a): added at once, against one set of the vault's ids.
        let entries = edit::add_entries(&mut copy, group, made, now).map_err(|_| Refusal::Place)?;
        *vault = copy;
        Ok(Done {
            review,
            group,
            entries,
        })
    }
}

/// R4-1 (MOD-08.28): an account name the browser save guard refuses in
/// `vault` would be a live reference or placeholder in the entry's user
/// name, which the fill, Auto-Type and search resolve; such a name stays
/// only in the passkey's own field, which nothing resolves.
fn held(vault: &Vault, user: &str, now: Time) -> bool {
    crate::refs::browser_refuses(vault, user, now)
}

/// A new passkey entry for `r` in `vault` (INT-04.7 with INT-04.6 steps 3
/// and 4); [`edit::add_entries`] gives it its fresh id and its times.
fn new_entry(vault: &Vault, r: &Ready, now: Time) -> Result<Entry, Refusal> {
    let mut e = Entry::new(Uuid::ZERO, Time(0));
    let protect = vault.meta.memory_protection.clone();
    let title = format!("{} (Passkey)", r.rp);
    // R4-1: the user name only when the browser save guard takes it; the
    // passkey's own field below keeps it exactly (INT-04.E24.15).
    let login = if held(vault, &r.user, now) {
        ""
    } else {
        r.user.as_str()
    };
    for (name, value) in [
        ("Title", title.as_str()),
        ("UserName", login),
        ("URL", ""),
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
    let id = base64::encode_secret(Form::Url, r.id.expose());
    let handle = base64::encode_secret(Form::Url, r.handle.expose());
    let pem = r.key.to_pem().map_err(|_| Refusal::BadKey)?;
    let mut fields = vec![
        ("KPEX_PASSKEY_RELYING_PARTY", r.rp.as_str(), false),
        ("KPEX_PASSKEY_USERNAME", r.user.as_str(), false),
        ("KPEX_PASSKEY_CREDENTIAL_ID", id.expose(), true),
        ("KPEX_PASSKEY_PRIVATE_KEY_PEM", pem.expose(), true),
        ("KPEX_PASSKEY_USER_HANDLE", handle.expose(), true),
        // INT-04.5 (D-INT04-19): an exchanged passkey is a multi-device
        // credential, as for Larsal's other imports.
        ("KPEX_PASSKEY_FLAG_BE", "1", false),
        ("KPEX_PASSKEY_FLAG_BS", "1", false),
    ];
    if !r.display.is_empty() && r.display != r.user {
        fields.push((DISPLAY, r.display.as_str(), false));
    }
    put(&mut e, &fields);
    Ok(e)
}

/// "Imported Passkeys" at the root, made in `vault` when missing.
fn imported_group(vault: &mut Vault, now: Time) -> Result<Uuid, Refusal> {
    if let Some(g) = vault.root.groups.iter().find(|g| g.name == IMPORTED) {
        return Ok(g.uuid);
    }
    let mut g = edit::new_group(vault).map_err(|_| Refusal::Place)?;
    g.name = IMPORTED.into();
    let root = vault.root.uuid;
    edit::add_group(vault, root, g, now).map_err(|_| Refusal::Place)
}

/// `g` is a group of `vault` outside the recycle bin.
fn group_ok(vault: &Vault, g: Uuid) -> bool {
    let mut found = false;
    walk(&vault.root, vault.meta.recycle_bin, &mut |group| {
        found |= group.uuid == g;
    });
    found
}

/// Every group outside the recycle bin, `f` on each.
fn walk(g: &Group, bin: Option<Uuid>, f: &mut dyn FnMut(&Group)) {
    if Some(g.uuid) == bin {
        return;
    }
    f(g);
    for c in &g.groups {
        walk(c, bin, f);
    }
}

/// Every entry outside the recycle bin (history items are not entries).
fn live_entries(vault: &Vault) -> Vec<&Entry> {
    let mut out = Vec::new();
    let mut stack = vec![&vault.root];
    while let Some(g) = stack.pop() {
        if Some(g.uuid) == vault.meta.recycle_bin {
            continue;
        }
        out.extend(g.entries.iter());
        stack.extend(g.groups.iter());
    }
    out
}

/// INT-04.4: the credential id an entry answers with.
fn answer_id(e: &Entry) -> &str {
    e.field("KPEX_PASSKEY_GENERATED_USER_ID").map_or_else(
        || e.value("KPEX_PASSKEY_CREDENTIAL_ID"),
        |f| f.value.expose(),
    )
}

/// INT-04.4: the passkey user name an entry answers with.
fn answer_user(e: &Entry) -> &str {
    let foreign = core::str::from_utf8(&crate::export::passkey::FOREIGN_USER).unwrap_or("\u{0}");
    e.field(foreign)
        .map_or_else(|| e.value("KPEX_PASSKEY_USERNAME"), |f| f.value.expose())
}

/// A stored id or handle as bytes: base64url, with or without padding.
fn decoded(text: &str) -> Option<SecretBytes> {
    base64::decode_secret(Form::Url, text.as_bytes()).ok()
}

fn has_key(e: &Entry) -> bool {
    e.field("KPEX_PASSKEY_PRIVATE_KEY_PEM").is_some()
}

/// Why a selected passkey stays out of an export (INT-04.E24.19), named
/// before the user confirms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Excluded {
    /// Registered as a device-bound credential (backup eligibility clear,
    /// INT-04.5): WebAuthn fixes that at registration, so it never leaves.
    DeviceBound,
    /// Its key, credential id or user handle cannot be read as CXF needs, or
    /// its key is no key pair (R3-1).
    NotExportable,
}

/// One row of an export review: no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The entry.
    pub entry: Uuid,
    /// Its title.
    pub title: String,
    /// The RP ID.
    pub rp: String,
    /// The passkey user name (INT-04.4).
    pub user: String,
    /// When the entry last changed: the review binds to it.
    pub changed: Time,
}

/// An export's review (frame `e24-s1-exchange-review`), bound to the
/// selection and to each entry's last change (INT-04.E24.14).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Plan {
    /// Selected and eligible: these go.
    pub ready: Vec<Row>,
    /// Selected and excluded, each with its reason.
    pub excluded: Vec<(Row, Excluded)>,
    /// The vault's other live passkeys: not selected, never sent.
    pub not_selected: Vec<Row>,
}

/// One passkey of an export, ready for the OS call: public texts, and the
/// protected parts in wiping memory, read through [`Outgoing::part`].
pub struct Outgoing {
    /// The entry.
    pub entry: Uuid,
    /// The CXF item's id: fresh random bytes from larsal-crypto for each
    /// staging, never the entry's id (R4-2).
    pub item: [u8; 16],
    /// The CXF item's title: the entry's title, or INT-04.7's
    /// "‹RP ID› (Passkey)" when the title is hidden (its own flag or the
    /// vault's, LD-207; R4-2).
    pub title: String,
    /// The RP ID, its ASCII letters lowered (R4-13).
    pub rp: String,
    /// The passkey user name.
    pub user: String,
    /// The display name: Larsal's display field, else the user name.
    pub display: String,
    id: SecretBytes,
    handle: SecretBytes,
    key: SecretBytes,
}

impl core::fmt::Debug for Outgoing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Outgoing")
            .field("rp", &self.rp)
            .finish_non_exhaustive()
    }
}

impl Outgoing {
    /// A protected part's bytes: the credential id, the user handle, or the
    /// stored key as PKCS#8 DER (never a new key).
    #[must_use]
    pub fn part(&self, part: Part) -> &[u8] {
        match part {
            Part::CredentialId => self.id.expose(),
            Part::UserHandle => self.handle.expose(),
            Part::Key => self.key.expose(),
        }
    }
}

fn row(vault: &Vault, e: &Entry) -> Row {
    let _ = vault;
    Row {
        entry: e.uuid,
        title: e.value("Title").to_owned(),
        rp: e.value("KPEX_PASSKEY_RELYING_PARTY").to_owned(),
        user: answer_user(e).to_owned(),
        changed: e.times.last_modification,
    }
}

/// INT-04.5's backup eligibility: the field is exactly `1` or `true`.
fn backup_eligible(e: &Entry) -> bool {
    matches!(e.value("KPEX_PASSKEY_FLAG_BE"), "1" | "true")
}

/// `e` of `vault` as an outgoing passkey, or why not.
fn outgoing(vault: &Vault, e: &Entry) -> Result<Outgoing, Excluded> {
    if !backup_eligible(e) {
        return Err(Excluded::DeviceBound);
    }
    // R4-13: compared and sent with its ASCII letters lowered, as an import
    // stores it; the stored field stays as it is.
    let rp = lowered(e.value("KPEX_PASSKEY_RELYING_PARTY"));
    let id = decoded(answer_id(e)).filter(|i| !i.is_empty() && i.len() <= MAX_ID);
    let handle = decoded(e.value("KPEX_PASSKEY_USER_HANDLE"))
        .filter(|h| !h.is_empty() && h.len() <= MAX_HANDLE);
    let pem = e.value("KPEX_PASSKEY_PRIVATE_KEY_PEM");
    // The stored key as it is (INT-04.E24.19: never rekeyed): its PEM body
    // decoded; it must read (INT-04.3) and be a key pair (R3-1).
    let der = pem_body(pem)
        .filter(|der| PasskeyKey::from_der(der.expose()).is_ok_and(|key| key.check_pair().is_ok()));
    let (Some(id), Some(handle), Some(key), true) = (id, handle, der, rp_ok(&rp)) else {
        return Err(Excluded::NotExportable);
    };
    // R4-2: a hidden title never goes out (LD-207, the list's own rule).
    let flag = vault.meta.memory_protection.for_field("Title");
    let title = if crate::health::shown_title(e, flag) == crate::health::MASKED_TITLE {
        format!("{rp} (Passkey)")
    } else {
        e.value("Title").to_owned()
    };
    let user = answer_user(e).to_owned();
    // Read in place, copied once for the OS call like the title and the user (an unprotected field).
    let display = match e.value(DISPLAY) {
        "" => user.clone(),
        d => d.to_owned(),
    };
    Ok(Outgoing {
        entry: e.uuid,
        // Drawn by [`stage`], the last step before the handoff.
        item: [0; 16],
        title,
        rp,
        user,
        display,
        id,
        handle,
        key,
    })
}

/// The DER inside a PEM private key, white space dropped.
fn pem_body(pem: &str) -> Option<SecretBytes> {
    let body = pem
        .trim_matches(|c: char| c.is_ascii_whitespace())
        .strip_prefix("-----BEGIN PRIVATE KEY-----")?
        .strip_suffix("-----END PRIVATE KEY-----")?;
    let mut packed = SecretBytes::zeroed(body.len());
    let mut used = 0usize;
    for (slot, b) in packed
        .expose_mut()
        .iter_mut()
        .zip(body.bytes().filter(|b| !b.is_ascii_whitespace()))
    {
        *slot = b;
        used = used.saturating_add(1);
    }
    base64::decode_secret(Form::Padded, packed.expose().get(..used)?).ok()
}

/// INT-04.E24.14 and INT-04.E24.19: the review of exporting `selected` from
/// `vault`. Each selected id must be a live passkey entry of the vault.
///
/// # Errors
/// [`Refusal::NotListed`] for an id that is not one (unselected rows are
/// never sent: they are only listed).
pub fn plan(vault: &Vault, selected: &[Uuid]) -> Result<Plan, Refusal> {
    let live: Vec<&Entry> = live_entries(vault)
        .into_iter()
        .filter(|e| has_key(e))
        .collect();
    let mut out = Plan::default();
    for id in selected {
        let e = live
            .iter()
            .find(|e| e.uuid == *id)
            .ok_or(Refusal::NotListed)?;
        if out.ready.iter().any(|r| r.entry == *id)
            || out.excluded.iter().any(|(r, _)| r.entry == *id)
        {
            continue;
        }
        match outgoing(vault, e) {
            Ok(_) => out.ready.push(row(vault, e)),
            Err(why) => out.excluded.push((row(vault, e), why)),
        }
    }
    out.not_selected = live
        .iter()
        .filter(|e| !selected.contains(&e.uuid))
        .map(|e| row(vault, e))
        .collect();
    Ok(out)
}

/// The passkeys of a reviewed export, read from `vault` again just before
/// the OS call: `reviewed` must still be exactly what [`plan`] gives now
/// (the same selection, the same last change of each entry), else nothing
/// is staged.
///
/// # Errors
/// [`Refusal::Changed`], [`Refusal::NotListed`].
pub fn stage(vault: &Vault, reviewed: &Plan) -> Result<Vec<Outgoing>, Refusal> {
    let selected: Vec<Uuid> = reviewed
        .ready
        .iter()
        .map(|r| r.entry)
        .chain(reviewed.excluded.iter().map(|(r, _)| r.entry))
        .collect();
    let now = plan(vault, &selected).map_err(|_| Refusal::Changed)?;
    if now.ready != reviewed.ready || now.excluded != reviewed.excluded {
        return Err(Refusal::Changed);
    }
    let live = live_entries(vault);
    reviewed
        .ready
        .iter()
        .map(|r| {
            let e = live
                .iter()
                .find(|e| e.uuid == r.entry)
                .ok_or(Refusal::Changed)?;
            let mut o = outgoing(vault, e).map_err(|_| Refusal::Changed)?;
            // R4-2: the CXF item's id is fresh for each staging, never the
            // entry's own id.
            o.item = larsal_crypto::random::uuid_v4().map_err(|_| Refusal::Changed)?;
            Ok(o)
        })
        .collect()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use larsal_crypto::sign::PasskeyAlg;

    /// A demo vault: root with one passkey entry for example.com (P1, BE
    /// set), one device-bound passkey (P2, no flag fields), a login, and a
    /// recycle bin holding a recycled passkey (P3).
    struct Demo {
        vault: Vault,
        p1: Uuid,
        p2: Uuid,
        p3: Uuid,
        k1: PasskeyKey,
    }

    fn time() -> Time {
        Time::from_unix(1_793_178_720).unwrap()
    }

    fn set(e: &mut Entry, name: &str, value: &str, protected: bool) {
        e.set_field(
            name.into(),
            Field {
                value: SecretString::from(value),
                protected,
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn passkey_entry(
        v: &Vault,
        group: Uuid,
        title: &str,
        rp: &str,
        id: &[u8],
        handle: &[u8],
        key: &PasskeyKey,
        be: bool,
    ) -> Entry {
        let mut e = edit::new_entry(v, group, false).unwrap();
        set(&mut e, "Title", title, false);
        set(&mut e, "KPEX_PASSKEY_RELYING_PARTY", rp, false);
        set(&mut e, "KPEX_PASSKEY_USERNAME", "alex@example.com", false);
        set(
            &mut e,
            "KPEX_PASSKEY_CREDENTIAL_ID",
            &base64::encode(Form::Url, id),
            true,
        );
        set(
            &mut e,
            "KPEX_PASSKEY_USER_HANDLE",
            &base64::encode(Form::Url, handle),
            true,
        );
        set(
            &mut e,
            "KPEX_PASSKEY_PRIVATE_KEY_PEM",
            key.to_pem().unwrap().expose(),
            true,
        );
        if be {
            set(&mut e, "KPEX_PASSKEY_FLAG_BE", "1", false);
            set(&mut e, "KPEX_PASSKEY_FLAG_BS", "1", false);
        }
        e
    }

    fn demo() -> Demo {
        let root = Group::new(Uuid([1; 16]), "Personal".into(), time());
        let mut vault = Vault::new(root, time());
        let root = vault.root.uuid;
        let mut bin = edit::new_group(&vault).unwrap();
        bin.name = "Recycle Bin".into();
        let bin = edit::add_group(&mut vault, root, bin, time()).unwrap();
        vault.meta.recycle_bin = Some(bin);
        let k1 = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let k2 = PasskeyKey::generate(PasskeyAlg::EdDsa).unwrap();
        let e1 = passkey_entry(
            &vault,
            root,
            "Example",
            "example.com",
            &[0xA1; 32],
            b"handle-1",
            &k1,
            true,
        );
        let p1 = edit::add_entry(&mut vault, root, e1, time()).unwrap();
        let e2 = passkey_entry(
            &vault,
            root,
            "Device",
            "device.example",
            &[0xA2; 32],
            b"handle-2",
            &k2,
            false,
        );
        let p2 = edit::add_entry(&mut vault, root, e2, time()).unwrap();
        let e3 = passkey_entry(
            &vault,
            root,
            "Old",
            "old.example",
            &[0xA3; 32],
            b"handle-3",
            &k1,
            true,
        );
        let p3 = edit::add_entry(&mut vault, root, e3, time()).unwrap();
        vault.meta.recycle_bin_enabled = true;
        crate::recycle::delete_entries(&mut vault, &[p3], time(), |_, _| {
            crate::recycle::References::Skip
        })
        .unwrap();
        assert!(crate::recycle::entry_in_bin(&vault, p3), "P3 is recycled");
        let mut login = edit::new_entry(&vault, root, false).unwrap();
        set(&mut login, "Title", "Login only", false);
        edit::add_entry(&mut vault, root, login, time()).unwrap();
        Demo {
            vault,
            p1,
            p2,
            p3,
            k1,
        }
    }

    /// PKCS#8 DER of `key`, from Larsal's own PEM.
    fn der(key: &PasskeyKey) -> Vec<u8> {
        pem_body(key.to_pem().unwrap().expose())
            .unwrap()
            .expose()
            .to_vec()
    }

    struct Item<'a> {
        rp: &'a str,
        user: &'a str,
        display: &'a str,
        id: Vec<u8>,
        handle: Vec<u8>,
        key: Vec<u8>,
    }

    fn item<'a>(rp: &'a str, id: u8, key: &PasskeyKey) -> Item<'a> {
        Item {
            rp,
            user: "alex",
            display: "Alex Demo",
            id: vec![id; 16],
            handle: vec![id ^ 0x55; 16],
            key: der(key),
        }
    }

    /// One account holding one item per passkey, as the adapter feeds it.
    fn feed(items: &[Item<'_>]) -> Result<Staged, Refusal> {
        let mut r = Reader::new(VERSION)?;
        r.open()?;
        for i in items {
            r.open()?;
            r.passkey(i.rp, i.user, i.display)?;
            r.bytes(Part::CredentialId, &i.id)?;
            r.bytes(Part::UserHandle, &i.handle)?;
            r.bytes(Part::Key, &i.key)?;
            r.close()?;
        }
        r.close()?;
        r.finish()
    }

    fn entry_of(v: &Vault, id: Uuid) -> &Entry {
        live_entries(v).into_iter().find(|e| e.uuid == id).unwrap()
    }

    #[test]
    fn e24_12_only_cxf_1_0_reads() {
        assert_eq!(Reader::new("1.0").map(|_| ()), Ok(()));
        for v in ["", "1", "1.1", "2.0", "v1", " 1.0"] {
            assert_eq!(Reader::new(v).map(|_| ()), Err(Refusal::Version), "{v:?}");
        }
    }

    /// INT-04.E24.12 (E24-P12): a readable CXF JSON file is no exchange. The
    /// exchange reads only what the OS hands over ([`Reader`] has no file or
    /// JSON entry), and Larsal's one passkey file path (INT-04.47) refuses
    /// a CXF document with a demo key in it.
    #[test]
    fn e24_12_a_readable_cxf_json_file_is_refused() {
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let cxf = format!(
            r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"provider.example","exporterDisplayName":"Other provider","timestamp":1793178720,"accounts":[{{"id":"AQ","username":"","email":"","items":[{{"id":"Ag","title":"site-a.test","credentials":[{{"type":"passkey","credentialId":"WlpaWlpaWlpaWlpaWlpaWlpaWlo","rpId":"site-a.test","username":"dana","userDisplayName":"Dana Demo","userHandle":"ZGVtbw","key":"{}"}}]}}]}}]}}"#,
            base64::encode(Form::Url, &der(&k))
        );
        assert!(crate::import::passkey::read(cxf.as_bytes()).is_err());
    }

    #[test]
    fn e24_15_e24_18_import_maps_every_field_and_saves_all() {
        let mut d = demo();
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let staged = feed(&[item("site-a.test", 7, &k)]).unwrap();
        let review = staged.review(&d.vault, time()).unwrap();
        assert_eq!(
            review,
            Review {
                new: 1,
                duplicates: 0,
                others: 0,
                unsupported: 0,
                held: 0
            }
        );
        let done = staged
            .commit(&mut d.vault, Target::Imported, review, time())
            .unwrap();
        assert_eq!(done.entries.len(), 1);
        let e = entry_of(&d.vault, done.entries[0]);
        assert_eq!(e.value("Title"), "site-a.test (Passkey)");
        assert_eq!(e.value("KPEX_PASSKEY_RELYING_PARTY"), "site-a.test");
        assert_eq!(e.value("KPEX_PASSKEY_USERNAME"), "alex");
        assert_eq!(e.value(DISPLAY), "Alex Demo", "display name kept apart");
        assert_eq!(
            base64::decode(Form::Url, e.value("KPEX_PASSKEY_CREDENTIAL_ID")).unwrap(),
            vec![7; 16]
        );
        assert_eq!(
            base64::decode(Form::Url, e.value("KPEX_PASSKEY_USER_HANDLE")).unwrap(),
            vec![7 ^ 0x55; 16]
        );
        let stored = PasskeyKey::from_pem(e.value("KPEX_PASSKEY_PRIVATE_KEY_PEM")).unwrap();
        assert_eq!(
            stored.cose_public().unwrap(),
            k.cose_public().unwrap(),
            "the same key"
        );
        for f in [
            "KPEX_PASSKEY_CREDENTIAL_ID",
            "KPEX_PASSKEY_USER_HANDLE",
            "KPEX_PASSKEY_PRIVATE_KEY_PEM",
        ] {
            assert!(e.field(f).unwrap().protected, "{f} protected");
        }
        assert_eq!(e.value("KPEX_PASSKEY_FLAG_BE"), "1");
        assert!(e.tags().iter().any(|t| t == "Passkey"));
        // INT-04.E24.18: no counter is kept: no field holds one.
        assert!(!e.fields().any(|(n, _)| {
            n.as_bytes()
                .windows(5)
                .any(|w| w.eq_ignore_ascii_case(b"count"))
        }));
        let g = d
            .vault
            .root
            .groups
            .iter()
            .find(|g| g.name == IMPORTED)
            .unwrap();
        assert_eq!(done.group, g.uuid);
    }

    #[test]
    fn e24_15_round_trip_keeps_key_rp_id_handle_and_display_name() {
        let mut d = demo();
        let k = PasskeyKey::generate(PasskeyAlg::EdDsa).unwrap();
        let mut it = item("shop.example", 9, &k);
        it.id = (0u8..=200).collect();
        it.handle = vec![0, 0xFF, 0x10, 0x80];
        let staged = feed(&[it]).unwrap();
        let review = staged.review(&d.vault, time()).unwrap();
        let done = staged
            .commit(&mut d.vault, Target::Imported, review, time())
            .unwrap();
        let plan = plan(&d.vault, &done.entries).unwrap();
        let out = stage(&d.vault, &plan).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].rp, "shop.example");
        assert_eq!(out[0].user, "alex");
        assert_eq!(out[0].display, "Alex Demo");
        assert_eq!(
            out[0].part(Part::CredentialId),
            (0u8..=200).collect::<Vec<_>>().as_slice()
        );
        assert_eq!(out[0].part(Part::UserHandle), &[0, 0xFF, 0x10, 0x80]);
        let back = PasskeyKey::from_der(out[0].part(Part::Key)).unwrap();
        assert_eq!(back.cose_public().unwrap(), k.cose_public().unwrap());
    }

    #[test]
    fn e24_17_exact_duplicate_is_kept_and_counted() {
        let mut d = demo();
        // P1's own identity, key and handle, from the other provider, which
        // names the account differently: still a duplicate, nothing changes.
        let dup = Item {
            rp: "example.com",
            user: "alex",
            display: "Alex Demo",
            id: vec![0xA1; 32],
            handle: b"handle-1".to_vec(),
            key: der(&d.k1),
        };
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let staged = feed(&[dup, item("site-a.test", 3, &k)]).unwrap();
        let review = staged.review(&d.vault, time()).unwrap();
        assert_eq!((review.new, review.duplicates), (1, 1));
        let before = entry_of(&d.vault, d.p1).duplicate(true);
        let done = staged
            .commit(&mut d.vault, Target::Imported, review, time())
            .unwrap();
        assert_eq!(done.entries.len(), 1);
        let after = entry_of(&d.vault, d.p1);
        assert_eq!(
            *after, before,
            "the existing entry unchanged, no history churn"
        );
    }

    #[test]
    fn e24_17_same_identity_other_key_refuses_everything() {
        let mut d = demo();
        let other = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let conflict = Item {
            rp: "example.com",
            user: "alex",
            display: "",
            id: vec![0xA1; 32],
            handle: b"handle-1".to_vec(),
            key: der(&other),
        };
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let staged = feed(&[item("site-a.test", 3, &k), conflict]).unwrap();
        assert_eq!(staged.review(&d.vault, time()), Err(Refusal::Conflict));
        let before = d.vault.duplicate();
        let fake = Review {
            new: 1,
            duplicates: 0,
            others: 0,
            unsupported: 0,
            held: 0,
        };
        assert_eq!(
            staged.commit(&mut d.vault, Target::Imported, fake, time()),
            Err(Refusal::Conflict)
        );
        assert_eq!(d.vault, before, "nothing written, P1 not overwritten");
    }

    #[test]
    fn e24_17_same_identity_other_handle_refuses() {
        let d = demo();
        let conflict = Item {
            rp: "example.com",
            user: "alex",
            display: "",
            id: vec![0xA1; 32],
            handle: b"another".to_vec(),
            key: der(&d.k1),
        };
        assert_eq!(
            feed(&[conflict]).unwrap().review(&d.vault, time()),
            Err(Refusal::Conflict)
        );
    }

    #[test]
    fn e24_17_in_batch_twice_same_is_one_other_key_is_conflict() {
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let o = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let s = feed(&[item("a.example", 1, &k), item("a.example", 1, &k)]).unwrap();
        assert_eq!(s.len(), 1);
        assert_eq!(s.review(&demo().vault, time()).unwrap().duplicates, 1);
        let r = feed(&[item("a.example", 1, &k), item("a.example", 1, &o)]);
        assert_eq!(r.map(|_| ()), Err(Refusal::Conflict));
        // A different credential id for the same RP and account is distinct.
        let s = feed(&[item("a.example", 1, &k), item("a.example", 2, &o)]).unwrap();
        assert_eq!(s.review(&demo().vault, time()).unwrap().new, 2);
    }

    #[test]
    fn e24_17_changed_vault_restarts_the_review() {
        let mut d = demo();
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let staged = feed(&[item("site-a.test", 5, &k)]).unwrap();
        let review = staged.review(&d.vault, time()).unwrap();
        // Meanwhile the same passkey reached the vault (a sync, a second import).
        let again = feed(&[item("site-a.test", 5, &k)]).unwrap();
        let r2 = again.review(&d.vault, time()).unwrap();
        again
            .commit(&mut d.vault, Target::Imported, r2, time())
            .unwrap();
        let before = d.vault.duplicate();
        assert_eq!(
            staged.commit(&mut d.vault, Target::Imported, review, time()),
            Err(Refusal::Changed)
        );
        assert_eq!(d.vault, before);
    }

    #[test]
    fn e24_16_other_kinds_and_unsupported_state_are_counted_not_imported() {
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let mut r = Reader::new(VERSION).unwrap();
        r.open().unwrap();
        r.other().unwrap();
        r.other().unwrap();
        r.passkey("prf.example", "a", "a").unwrap();
        r.bytes(Part::CredentialId, &[1; 16]).unwrap();
        r.bytes(Part::UserHandle, &[2; 16]).unwrap();
        r.bytes(Part::Key, &der(&k)).unwrap();
        r.unsupported().unwrap();
        r.close().unwrap();
        let s = r.finish().unwrap();
        assert!(s.is_empty());
        let review = s.review(&demo().vault, time()).unwrap();
        assert_eq!(
            review,
            Review {
                new: 0,
                duplicates: 0,
                others: 2,
                unsupported: 1,
                held: 0
            }
        );
    }

    #[test]
    fn e24_16_cap_total_at_the_limit_and_one_past() {
        let mut r = Reader::new(VERSION).unwrap();
        r.passkey("a.example", "", "").unwrap();
        let used = u64::try_from("a.example".len()).unwrap();
        // Up to exactly MAX_TOTAL: values of MAX_KEY, then the rest.
        let mut left = MAX_TOTAL - used;
        let parts = [Part::CredentialId, Part::UserHandle, Part::Key];
        let mut n = 0;
        while left > 0 {
            if n == 3 {
                r.passkey("b", "", "").unwrap();
                left -= 1;
                n = 0;
                continue;
            }
            let len = left.min(MAX_KEY);
            r.value(parts[n], len).unwrap();
            r.filling = None;
            n += 1;
            left -= len;
        }
        assert_eq!(r.total, MAX_TOTAL, "at the limit");
        // One byte past: refused before any buffer is made (a length that
        // could never be allocated proves the order).
        r.passkey("c", "", "").map(|_| ()).unwrap_err();
        let mut r = Reader::new(VERSION).unwrap();
        r.total = MAX_TOTAL;
        r.passkey("", "", "").unwrap();
        assert_eq!(r.value(Part::Key, 1), Err(Refusal::TooLarge));
        let mut r = Reader::new(VERSION).unwrap();
        r.total = MAX_TOTAL - 1;
        r.passkey("", "", "").unwrap();
        assert_eq!(r.value(Part::Key, MAX_KEY), Err(Refusal::TooLarge));
    }

    #[test]
    fn e24_16_cap_key_at_the_limit_and_one_past_before_allocation() {
        let mut r = Reader::new(VERSION).unwrap();
        r.passkey("a.example", "u", "u").unwrap();
        assert_eq!(r.value(Part::Key, MAX_KEY), Ok(()), "at the limit");
        let mut r = Reader::new(VERSION).unwrap();
        r.passkey("a.example", "u", "u").unwrap();
        assert_eq!(r.value(Part::Key, MAX_KEY + 1), Err(Refusal::KeyTooLarge));
        // No allocation comes first: a length no machine can hold.
        let mut r = Reader::new(VERSION).unwrap();
        r.passkey("a.example", "u", "u").unwrap();
        assert_eq!(r.value(Part::Key, u64::MAX), Err(Refusal::KeyTooLarge));
        // A key of exactly MAX_KEY bytes is checked as DER only at the end.
        let mut r = Reader::new(VERSION).unwrap();
        r.passkey("a.example", "u", "u").unwrap();
        r.bytes(Part::CredentialId, &[1; 8]).unwrap();
        r.bytes(Part::UserHandle, &[1; 8]).unwrap();
        r.bytes(Part::Key, &vec![0x30; usize::try_from(MAX_KEY).unwrap()])
            .unwrap();
        assert_eq!(r.finish().map(|_| ()), Err(Refusal::BadKey));
    }

    #[test]
    fn e24_16_cap_credentials_at_the_limit_and_one_past() {
        let mut r = Reader::new(VERSION).unwrap();
        for _ in 0..MAX_CREDENTIALS {
            r.other().unwrap();
        }
        assert!(r.finish().is_ok(), "10,000 at the limit");
        let mut r = Reader::new(VERSION).unwrap();
        for _ in 0..MAX_CREDENTIALS {
            r.other().unwrap();
        }
        assert_eq!(r.passkey("a.example", "", ""), Err(Refusal::TooMany));
        assert_eq!(r.other(), Err(Refusal::TooMany), "the refusal sticks");
    }

    #[test]
    fn e24_16_cap_depth_at_the_limit_and_one_past() {
        let mut r = Reader::new(VERSION).unwrap();
        for _ in 0..MAX_DEPTH {
            r.open().unwrap();
        }
        for _ in 0..MAX_DEPTH {
            r.close().unwrap();
        }
        assert!(r.finish().is_ok(), "32 levels");
        let mut r = Reader::new(VERSION).unwrap();
        for _ in 0..MAX_DEPTH {
            r.open().unwrap();
        }
        assert_eq!(r.open(), Err(Refusal::TooDeep));
        // Deep nesting refuses the whole batch, even after good passkeys.
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let mut r = Reader::new(VERSION).unwrap();
        r.passkey("a.example", "u", "u").unwrap();
        r.bytes(Part::CredentialId, &[1; 8]).unwrap();
        r.bytes(Part::UserHandle, &[1; 8]).unwrap();
        r.bytes(Part::Key, &der(&k)).unwrap();
        let deep = (0..=MAX_DEPTH).try_for_each(|_| r.open());
        assert_eq!(deep, Err(Refusal::TooDeep));
        assert_eq!(r.finish().map(|_| ()), Err(Refusal::TooDeep));
    }

    /// The hostile inputs of lead ruling (7): each refuses the whole batch,
    /// and the vault stays exactly as it was.
    #[test]
    fn e24_16_hostile_inputs_refuse_with_nothing_saved() {
        let d = demo();
        let good = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let other = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        // Bad DER: cut short, trailing bytes, not DER at all.
        let mut cut = der(&good);
        cut.truncate(cut.len() - 3);
        let mut trailing = der(&good);
        trailing.push(0);
        // A key whose embedded public key is another key's: P-256 PKCS#8
        // with the [1] public key swapped (the last 65 bytes are the point).
        let mut mismatched = der(&good);
        let theirs = der(&other);
        let n = mismatched.len();
        mismatched[n - 64..].copy_from_slice(&theirs[n - 64..]);
        // A wrong algorithm: P-384 (secp384r1) PKCS#8 header.
        let mut p384 = vec![
            0x30, 0x4E, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
            0x02, 0x01, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22, 0x04, 0x37, 0x30, 0x35, 0x02,
            0x01, 0x01, 0x04, 0x30,
        ];
        p384.extend_from_slice(&[7; 48]);
        let cases: Vec<(&str, Vec<u8>, Refusal)> = vec![
            ("cut", cut, Refusal::BadKey),
            ("trailing", trailing, Refusal::BadKey),
            ("garbage", b"not DER".to_vec(), Refusal::BadKey),
            ("mismatched public key", mismatched, Refusal::BadKey),
            ("P-384", p384, Refusal::Algorithm),
        ];
        for (what, key, why) in cases {
            let mut bad = item("bad.example", 2, &good);
            bad.key = key;
            // A good passkey first: the whole batch still fails.
            let got = feed(&[item("ok.example", 1, &good), bad]).map(|_| ());
            assert_eq!(got, Err(why), "{what}");
        }
        // Wrong forms: empty RP, an RP with a port or a path, empty or
        // oversized id and handle, a missing part, an unfinished value.
        for (what, f) in [
            (
                "empty rp",
                (|i: &mut Item<'_>| i.rp = "") as fn(&mut Item<'_>),
            ),
            ("rp with port", |i| i.rp = "a.example:8443"),
            ("rp with path", |i| i.rp = "a.example/x"),
            ("empty id", |i| i.id.clear()),
            ("long id", |i| i.id = vec![1; MAX_ID + 1]),
            ("empty handle", |i| i.handle.clear()),
            ("long handle", |i| i.handle = vec![1; MAX_HANDLE + 1]),
        ] {
            let mut bad = item("ok.example", 2, &good);
            f(&mut bad);
            assert_eq!(feed(&[bad]).map(|_| ()), Err(Refusal::Malformed), "{what}");
        }
        let mut r = Reader::new(VERSION).unwrap();
        r.passkey("a.example", "", "").unwrap();
        r.bytes(Part::CredentialId, &[1; 8]).unwrap();
        r.bytes(Part::Key, &der(&good)).unwrap();
        assert_eq!(r.finish().map(|_| ()), Err(Refusal::Malformed), "no handle");
        let mut r = Reader::new(VERSION).unwrap();
        r.passkey("a.example", "", "").unwrap();
        r.value(Part::Key, 20).unwrap();
        r.word(1).unwrap();
        assert_eq!(
            r.finish().map(|_| ()),
            Err(Refusal::Malformed),
            "unfinished"
        );
        let mut r = Reader::new(VERSION).unwrap();
        r.passkey("a.example", "", "").unwrap();
        r.value(Part::Key, 8).unwrap();
        r.word(1).unwrap();
        assert_eq!(r.word(2), Err(Refusal::Malformed), "past the end");
        let mut r = Reader::new(VERSION).unwrap();
        assert_eq!(r.close(), Err(Refusal::Malformed), "close without open");
        let mut r = Reader::new(VERSION).unwrap();
        assert_eq!(
            r.value(Part::Key, 1),
            Err(Refusal::Malformed),
            "value outside a passkey"
        );
        // A duplicate identity with another key, inside one exchange.
        let mut twin = item("ok.example", 1, &other);
        twin.handle = item("ok.example", 1, &good).handle;
        assert_eq!(
            feed(&[item("ok.example", 1, &good), twin]).map(|_| ()),
            Err(Refusal::Conflict)
        );
        // Nothing reached the vault: a refused reader stages nothing.
        let mut v = d.vault.duplicate();
        let staged = feed(&[item("ok.example", 1, &good)]).unwrap();
        let wrong = Review {
            new: 2,
            duplicates: 0,
            others: 0,
            unsupported: 0,
            held: 0,
        };
        assert_eq!(
            staged.commit(&mut v, Target::Imported, wrong, time()),
            Err(Refusal::Changed)
        );
        assert_eq!(v, d.vault, "unchanged");
    }

    #[test]
    fn e24_16_refusal_names_no_payload() {
        for r in [
            Refusal::Version,
            Refusal::TooLarge,
            Refusal::TooMany,
            Refusal::TooDeep,
            Refusal::KeyTooLarge,
            Refusal::Malformed,
            Refusal::BadKey,
            Refusal::Algorithm,
            Refusal::Conflict,
            Refusal::Changed,
            Refusal::Place,
            Refusal::NotListed,
        ] {
            assert!(
                r.name()
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'-')
            );
        }
        assert_eq!(
            Refusal::IMPORT,
            "These credentials could not be imported. Nothing was saved."
        );
    }

    #[test]
    fn e24_18_a_place_in_the_bin_or_gone_refuses_and_changes_nothing() {
        let mut d = demo();
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let staged = feed(&[item("site-a.test", 5, &k)]).unwrap();
        let review = staged.review(&d.vault, time()).unwrap();
        let before = d.vault.duplicate();
        let bin = d.vault.meta.recycle_bin.unwrap();
        for g in [bin, Uuid([0xEE; 16])] {
            assert_eq!(
                staged.commit(&mut d.vault, Target::Group(g), review, time()),
                Err(Refusal::Place)
            );
            assert_eq!(d.vault, before);
        }
        let root = d.vault.root.uuid;
        let done = staged
            .commit(&mut d.vault, Target::Group(root), review, time())
            .unwrap();
        assert_eq!(done.group, root, "the importer's group");
    }

    #[test]
    fn e24_14_e24_19_export_plan_names_exclusions_and_never_sends_the_unselected() {
        let d = demo();
        // P3 is in the recycle bin: never listed, refused as a selection.
        assert_eq!(plan(&d.vault, &[d.p3]), Err(Refusal::NotListed));
        // A login entry is not a passkey.
        let login = live_entries(&d.vault)
            .into_iter()
            .find(|e| e.value("Title") == "Login only")
            .unwrap()
            .uuid;
        assert_eq!(plan(&d.vault, &[login]), Err(Refusal::NotListed));
        let p = plan(&d.vault, &[d.p1, d.p2]).unwrap();
        assert_eq!(
            p.ready.iter().map(|r| r.entry).collect::<Vec<_>>(),
            vec![d.p1]
        );
        assert_eq!(p.excluded.len(), 1);
        assert_eq!(
            p.excluded[0].1,
            Excluded::DeviceBound,
            "named before consent"
        );
        assert!(p.not_selected.is_empty());
        let only = plan(&d.vault, &[d.p1]).unwrap();
        assert!(
            only.excluded.is_empty(),
            "an unselected passkey is not even planned"
        );
        assert_eq!(
            only.not_selected
                .iter()
                .map(|r| r.entry)
                .collect::<Vec<_>>(),
            vec![d.p2]
        );
        let out = stage(&d.vault, &only).unwrap();
        assert_eq!(out.iter().map(|o| o.entry).collect::<Vec<_>>(), vec![d.p1]);
        // The stored key as it is: the same DER as the entry's PEM.
        let stored =
            pem_body(entry_of(&d.vault, d.p1).value("KPEX_PASSKEY_PRIVATE_KEY_PEM")).unwrap();
        assert_eq!(out[0].part(Part::Key), stored.expose(), "never rekeyed");
        assert_eq!(out[0].part(Part::CredentialId), &[0xA1; 32]);
        // History items never ride along: only the entry's own fields.
        assert_eq!(out[0].display, "alex@example.com");
    }

    #[test]
    fn e24_19_unreadable_passkey_is_excluded_not_sent() {
        let mut d = demo();
        crate::edit::change_entry(&mut d.vault, d.p1, time(), |e| {
            set(
                e,
                "KPEX_PASSKEY_PRIVATE_KEY_PEM",
                "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
                true,
            );
        })
        .unwrap();
        let p = plan(&d.vault, &[d.p1]).unwrap();
        assert!(p.ready.is_empty());
        assert_eq!(p.excluded[0].1, Excluded::NotExportable);
        assert!(stage(&d.vault, &p).unwrap().is_empty());
    }

    #[test]
    fn e24_14_changed_selection_after_review_stages_nothing() {
        let mut d = demo();
        let p = plan(&d.vault, &[d.p1]).unwrap();
        crate::edit::change_entry(
            &mut d.vault,
            d.p1,
            Time::from_unix(1_793_200_000).unwrap(),
            |e| {
                set(e, "KPEX_PASSKEY_USERNAME", "someone-else", false);
            },
        )
        .unwrap();
        assert_eq!(stage(&d.vault, &p).map(|o| o.len()), Err(Refusal::Changed));
    }

    /// R2-3 (INT-04.E24.17): inside one batch, one identity with the same key
    /// and another user handle is a conflict, never a repeat.
    #[test]
    fn r2_3_in_batch_same_key_other_handle_is_a_conflict() {
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let mut twin = item("a.example", 1, &k);
        twin.handle = b"another handle".to_vec();
        assert_eq!(
            feed(&[item("a.example", 1, &k), twin]).map(|_| ()),
            Err(Refusal::Conflict)
        );
    }

    /// R2-7 (INT-04.E24.17, E24-P17 no churn): an import of exact duplicates
    /// only changes nothing: no group is made, nothing is swapped in.
    #[test]
    fn r2_7_duplicates_only_change_nothing() {
        let mut d = demo();
        let dup = Item {
            rp: "example.com",
            user: "alex",
            display: "",
            id: vec![0xA1; 32],
            handle: b"handle-1".to_vec(),
            key: der(&d.k1),
        };
        let staged = feed(&[dup]).unwrap();
        let review = staged.review(&d.vault, time()).unwrap();
        assert_eq!((review.new, review.duplicates), (0, 1));
        let before = d.vault.duplicate();
        let done = staged
            .commit(&mut d.vault, Target::Imported, review, time())
            .unwrap();
        assert!(done.entries.is_empty());
        assert!(!d.vault.root.groups.iter().any(|g| g.name == IMPORTED));
        assert_eq!(d.vault, before, "nothing swapped in");
    }

    /// R2-11 (INT-04.E24.16): a text over the total is refused by
    /// [`Reader::passkey`] before the reader copies it; nothing of it or of
    /// the passkey is kept, and the refusal sticks.
    #[test]
    fn r2_11_a_text_over_the_total_is_refused_and_nothing_kept() {
        let mut r = Reader::new(VERSION).unwrap();
        let big = "x".repeat(usize::try_from(MAX_TOTAL).unwrap() + 1);
        assert_eq!(r.passkey("a.example", "u", &big), Err(Refusal::TooLarge));
        assert!(r.current.is_none() && r.passkeys.is_empty() && r.filling.is_none());
        assert_eq!(r.total, 10, "only the texts before it were counted");
        assert_eq!(r.other(), Err(Refusal::TooLarge));
        assert_eq!(r.finish().map(|_| ()), Err(Refusal::TooLarge));
    }

    /// R2-12 (INT-04.E24.17): a vault passkey with the same identity and
    /// handle whose key does not read is no exact duplicate: a conflict.
    #[test]
    fn r2_12_an_unreadable_vault_key_is_no_duplicate() {
        let mut d = demo();
        crate::edit::change_entry(&mut d.vault, d.p1, time(), |e| {
            set(
                e,
                "KPEX_PASSKEY_PRIVATE_KEY_PEM",
                "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
                true,
            );
        })
        .unwrap();
        let same = Item {
            rp: "example.com",
            user: "alex",
            display: "",
            id: vec![0xA1; 32],
            handle: b"handle-1".to_vec(),
            key: der(&d.k1),
        };
        assert_eq!(
            feed(&[same]).unwrap().review(&d.vault, time()),
            Err(Refusal::Conflict)
        );
    }

    /// R2-12 (INT-04.E24.16): a level left open at the end is refused.
    #[test]
    fn r2_12_a_level_left_open_is_refused() {
        let mut r = Reader::new(VERSION).unwrap();
        r.open().unwrap();
        assert_eq!(r.finish().map(|_| ()), Err(Refusal::Malformed));
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let mut r = Reader::new(VERSION).unwrap();
        r.open().unwrap();
        r.open().unwrap();
        r.passkey("a.example", "u", "u").unwrap();
        r.bytes(Part::CredentialId, &[1; 8]).unwrap();
        r.bytes(Part::UserHandle, &[1; 8]).unwrap();
        r.bytes(Part::Key, &der(&k)).unwrap();
        r.close().unwrap();
        assert_eq!(r.finish().map(|_| ()), Err(Refusal::Malformed));
    }

    /// R2-12 (INT-04.E24.16, WebAuthn's maximum): a credential id of 1023
    /// bytes is taken, 1024 refused; a handle of 64 bytes is taken.
    #[test]
    fn r2_12_an_id_of_1023_bytes_is_taken_1024_refused() {
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let mut longest = item("a.example", 1, &k);
        longest.id = (0..MAX_ID).map(|i| (i % 256) as u8).collect();
        longest.handle = vec![0xFF; MAX_HANDLE];
        let staged = feed(&[longest]).unwrap();
        assert_eq!(staged.len(), 1);
        let mut over = item("a.example", 1, &k);
        over.id = vec![1; MAX_ID + 1];
        assert_eq!(feed(&[over]).map(|_| ()), Err(Refusal::Malformed));
    }

    /// The content ranges of the eight INTEGERs after the version of the
    /// PKCS#1 key inside an RS256 key's PKCS#8 DER (as Larsal writes it):
    /// n, e, d, p, q, d mod p−1, d mod q−1, q⁻¹ mod p.
    fn rsa_values(der: &[u8]) -> Vec<core::ops::Range<usize>> {
        // The content start and length of the value at `at`.
        let tlv = |at: usize| match der[at + 1] {
            short @ 0..=0x7F => (at + 2, usize::from(short)),
            0x81 => (at + 3, usize::from(der[at + 2])),
            _ => (
                at + 4,
                (usize::from(der[at + 2]) << 8) | usize::from(der[at + 3]),
            ),
        };
        let (info, _) = tlv(0);
        let (version, len) = tlv(info);
        let (alg, len) = tlv(version + len);
        let (octets, _) = tlv(alg + len);
        let (pkcs1, _) = tlv(octets);
        let (version, len) = tlv(pkcs1);
        let mut at = version + len;
        (0..8)
            .map(|_| {
                let (start, len) = tlv(at);
                at = start + len;
                start..at
            })
            .collect()
    }

    /// R3-1 (INT-04.E24.16, E24-P16, E24-P19): a key from outside passes only
    /// as a key pair larsal-crypto proves. Checker 2's C2-P1 key (an RS256
    /// modulus with its last byte XOR 2), a changed private exponent, changed
    /// CRT values, a changed public exponent and ES256's swapped public
    /// point: on import each refuses the whole batch after a good passkey,
    /// nothing saved; stored in a vault, each is excluded before consent and
    /// never staged, and a key that turned bad after the review cancels the
    /// transfer before the handoff (the export's words, `Changed`).
    #[test]
    fn r3_1_a_key_that_is_no_pair_is_refused_on_import_and_on_export() {
        let good = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let rsa = der(&PasskeyKey::generate(PasskeyAlg::Rs256).unwrap());
        let changed = |at: usize| {
            let mut key = rsa.clone();
            let end = rsa_values(&key)[at].end;
            key[end - 1] ^= 2;
            key
        };
        let mut swapped = der(&good);
        let theirs = der(&PasskeyKey::generate(PasskeyAlg::Es256).unwrap());
        let n = swapped.len();
        swapped[n - 64..].copy_from_slice(&theirs[n - 64..]);
        let whole = Item {
            key: rsa.clone(),
            ..item("rsa.example", 3, &good)
        };
        assert_eq!(
            feed(&[whole]).map(|s| s.len()),
            Ok(1),
            "the RS256 key itself"
        );
        for (what, key, why) in [
            ("n XOR 2 (C2-P1)", changed(0), Refusal::BadKey),
            ("d", changed(2), Refusal::BadKey),
            ("d mod p-1", changed(5), Refusal::BadKey),
            ("q^-1 mod p", changed(7), Refusal::BadKey),
            ("e", changed(1), Refusal::Algorithm),
            ("ES256 swapped point", swapped, Refusal::BadKey),
        ] {
            let mut d = demo();
            let before = d.vault.duplicate();
            let bad = Item {
                key: key.clone(),
                ..item("bad.example", 2, &good)
            };
            let got = feed(&[item("ok.example", 1, &good), bad]).map(|_| ());
            assert_eq!(got, Err(why), "{what}: import");
            assert_eq!(d.vault, before, "{what}: nothing saved");
            // Export: P1 reviewed with its good key, then its key replaced.
            let reviewed = plan(&d.vault, &[d.p1]).unwrap();
            let pem = format!(
                "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                base64::encode(Form::Padded, &key)
            );
            crate::edit::change_entry(&mut d.vault, d.p1, time(), |e| {
                set(e, "KPEX_PASSKEY_PRIVATE_KEY_PEM", &pem, true);
            })
            .unwrap();
            assert_eq!(
                stage(&d.vault, &reviewed).map(|o| o.len()),
                Err(Refusal::Changed),
                "{what}: cancelled before the handoff"
            );
            let again = plan(&d.vault, &[d.p1]).unwrap();
            assert!(again.ready.is_empty(), "{what}");
            assert_eq!(
                again
                    .excluded
                    .iter()
                    .map(|(_, why)| *why)
                    .collect::<Vec<_>>(),
                vec![Excluded::NotExportable],
                "{what}: named before consent"
            );
            assert!(
                stage(&d.vault, &again).unwrap().is_empty(),
                "{what}: never sent"
            );
        }
    }

    /// R3-4 (INT-04.E24.17): RP IDs are compared in lower case. Checker 2's
    /// C2-P2: EXAMPLE.COM with P1's id and handle and another key is a
    /// conflict with P1 (example.com); one batch with a.example and
    /// A.EXAMPLE, one id and two keys, is a conflict; nothing is saved. A
    /// new RP ID in capitals is stored, and exported, in lower case.
    #[test]
    fn r3_4_rp_ids_are_compared_and_stored_in_lower_case() {
        let mut d = demo();
        let before = d.vault.duplicate();
        let other = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let upper = Item {
            rp: "EXAMPLE.COM",
            user: "alex",
            display: "",
            id: vec![0xA1; 32],
            handle: b"handle-1".to_vec(),
            key: der(&other),
        };
        let staged = feed(&[upper]).unwrap();
        assert_eq!(staged.review(&d.vault, time()), Err(Refusal::Conflict));
        assert_eq!(
            staged
                .commit(&mut d.vault, Target::Imported, Review::default(), time())
                .map(|_| ()),
            Err(Refusal::Conflict)
        );
        assert_eq!(d.vault, before, "nothing saved");
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        assert_eq!(
            feed(&[item("a.example", 1, &k), item("A.EXAMPLE", 1, &other)]).map(|_| ()),
            Err(Refusal::Conflict)
        );
        let staged = feed(&[item("Site-B.TEST", 9, &k)]).unwrap();
        let review = staged.review(&d.vault, time()).unwrap();
        let done = staged
            .commit(&mut d.vault, Target::Imported, review, time())
            .unwrap();
        let e = entry_of(&d.vault, done.entries[0]);
        assert_eq!(e.value("KPEX_PASSKEY_RELYING_PARTY"), "site-b.test");
        assert_eq!(e.value("Title"), "site-b.test (Passkey)");
        let out = stage(&d.vault, &plan(&d.vault, &done.entries).unwrap()).unwrap();
        assert_eq!(out[0].rp, "site-b.test", "exported as stored");
    }

    /// The id of the demo's entry "Login only", its password set to
    /// "pw-demo" (MOD-08.28's example: another entry's secret).
    fn login_only(d: &mut Demo) -> Uuid {
        let id = live_entries(&d.vault)
            .into_iter()
            .find(|e| e.value("Title") == "Login only")
            .unwrap()
            .uuid;
        crate::edit::change_entry(&mut d.vault, id, time(), |e| {
            set(e, "Password", "pw-demo", true);
        })
        .unwrap();
        id
    }

    /// The account names of Checker 2's R1 probes and Checker 1's list:
    /// references, placeholders, a nested one and one inside plain text.
    const HELD: [&str; 7] = [
        "{REF:P@T:Login only}",
        "{REF:P@U:alex@example.com}",
        "{S:KPEX_PASSKEY_PRIVATE_KEY_PEM}",
        "{USERNAME}",
        "{PASSWORD}",
        "{REF:P@T:{REF:T@T:Login only}}",
        "dana {REF:P@T:Login only}",
    ];

    /// Lead ruling R4-1 (a) (MOD-08.28, Checker 2's R1): an account name from
    /// another provider that the browser save guard (`refs::browser_refuses`)
    /// refuses never becomes the entry's user name, where the fill, Auto-Type
    /// and search resolve it. The passkey's own field keeps it exactly
    /// (INT-04.E24.15); the review counts it and names its site before the
    /// commit; a plain name in the same batch is the control. Readers here:
    /// the search (it never reads a passkey field and finds no other entry's
    /// password) and Copy's resolution (the user name gives nothing, and
    /// `{S:…}` of the passkey field gives nothing). The fill (larsal-browser
    /// int04), Auto-Type (larsal-autotype int05_match) and the detail view
    /// (larsal-ffi exchange) are tested in their crates.
    #[test]
    fn r4_1_a_an_account_name_the_guard_refuses_stays_in_the_passkey_only() {
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        for name in HELD {
            let mut d = demo();
            let login = login_only(&mut d);
            assert!(
                crate::refs::browser_refuses(&d.vault, name, time()),
                "{name}: the guard refuses it"
            );
            let control = Item {
                user: "dana",
                ..item("site-b.test", 8, &k)
            };
            let held = Item {
                user: name,
                ..item("site-a.test", 7, &k)
            };
            let staged = feed(&[held, control]).unwrap();
            let (review, sites) = staged.review_held(&d.vault, time()).unwrap();
            assert_eq!((review.new, review.held), (2, 1), "{name}");
            assert_eq!(sites, vec!["site-a.test".to_owned()], "{name}: named");
            assert_eq!(staged.review(&d.vault, time()), Ok(review));
            let done = staged
                .commit(&mut d.vault, Target::Imported, review, time())
                .unwrap();
            let (a, b) = (done.entries[0], done.entries[1]);
            let e = entry_of(&d.vault, a);
            assert_eq!(e.value("UserName"), "", "{name}: no user name");
            assert_eq!(
                e.value("KPEX_PASSKEY_USERNAME"),
                name,
                "{name}: kept exactly"
            );
            assert_eq!(e.value("Title"), "site-a.test (Passkey)");
            assert_eq!(entry_of(&d.vault, b).value("UserName"), "dana", "control");
            // Search: another entry's password and the private key find
            // only their own entries, never the passkey's.
            let options = crate::search::run::Options::new(time());
            for query in ["pw-demo", "PRIVATE KEY", "Login only"] {
                let found = crate::search::run::search(&d.vault, query, &options).unwrap();
                assert!(!found.ids.contains(&a), "{name}: search {query:?}");
            }
            let found = crate::search::run::search(&d.vault, "dana", &options).unwrap();
            assert!(
                found.ids.contains(&b),
                "control: the search reads a plain name"
            );
            // Copy: the user name resolves to nothing; the passkey's field
            // gives nothing by `{S:…}` (LD-170 (4)).
            let meter = core::cell::Cell::new(crate::refs::COPY_BUDGET);
            let ctx = crate::refs::copy_context(&d.vault, "", time(), &meter);
            for text in [
                e.value("UserName"),
                "{S:KPEX_PASSKEY_USERNAME}",
                "{USERNAME}",
            ] {
                let got = crate::refs::resolve(text, e, &ctx);
                assert_eq!(got.text.expose(), "", "{name}: Copy of {text:?}");
            }
            assert_eq!(
                entry_of(&d.vault, login).value("Password"),
                "pw-demo",
                "the other entry is untouched"
            );
        }
    }

    /// Lead ruling R4-3 (Checker 2's mutant Y1, INT-04.E24.16): a value
    /// shorter than it announced is refused at the next call, whatever that
    /// call is; nothing of it or of its passkey is kept, it is never padded,
    /// and the refusal sticks. The control fills the same value in full.
    #[test]
    fn r4_3_a_value_shorter_than_announced_is_refused_never_padded() {
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let short = |r: &mut Reader| {
            r.open().unwrap();
            r.open().unwrap();
            r.passkey("a.example", "u", "u").unwrap();
            r.value(Part::CredentialId, 16).unwrap();
            r.word(u64::from_le_bytes([7; 8])).unwrap();
        };
        let mut full = Reader::new(VERSION).unwrap();
        short(&mut full);
        full.word(u64::from_le_bytes([7; 8])).unwrap();
        full.bytes(Part::UserHandle, &[2; 8]).unwrap();
        full.bytes(Part::Key, &der(&k)).unwrap();
        full.close().unwrap();
        full.close().unwrap();
        assert_eq!(full.finish().map(|s| s.len()), Ok(1), "the control");
        for next in 0..4 {
            let mut r = Reader::new(VERSION).unwrap();
            short(&mut r);
            let got = match next {
                0 => r.value(Part::UserHandle, 8),
                1 => r.close(),
                2 => r.passkey("b.example", "u", "u"),
                _ => r.other(),
            };
            assert_eq!(got, Err(Refusal::Malformed), "call {next}");
            assert!(r.current.is_none() && r.passkeys.is_empty() && r.filling.is_none());
            assert_eq!(r.bytes(Part::Key, &der(&k)), Err(Refusal::Malformed));
            assert_eq!(r.finish().map(|_| ()), Err(Refusal::Malformed));
        }
        let mut r = Reader::new(VERSION).unwrap();
        short(&mut r);
        assert_eq!(r.finish().map(|_| ()), Err(Refusal::Malformed), "finish");
    }

    /// Lead ruling R4-3 (Checker 2's mutant Y2, INT-04.E24.16): a part given
    /// twice is refused when the second begins, before a byte of it is
    /// taken, so it never replaces the first; nothing is kept and the
    /// refusal stands for every later call.
    #[test]
    fn r4_3_a_part_given_twice_is_refused_and_never_replaces_the_first() {
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let key = der(&k);
        for part in [Part::CredentialId, Part::UserHandle, Part::Key] {
            let mut r = Reader::new(VERSION).unwrap();
            r.open().unwrap();
            r.open().unwrap();
            r.passkey("a.example", "u", "u").unwrap();
            r.bytes(Part::CredentialId, &[1; 16]).unwrap();
            r.bytes(Part::UserHandle, &[2; 16]).unwrap();
            r.bytes(Part::Key, &key).unwrap();
            let len = if part == Part::Key { key.len() } else { 16 };
            assert_eq!(
                r.value(part, u64::try_from(len).unwrap()),
                Err(Refusal::Malformed),
                "{part:?}"
            );
            assert!(r.filling.is_none() && r.current.is_none() && r.passkeys.is_empty());
            assert_eq!(r.word(9), Err(Refusal::Malformed));
            assert_eq!(r.close(), Err(Refusal::Malformed));
            assert_eq!(r.finish().map(|_| ()), Err(Refusal::Malformed));
        }
    }

    /// Lead ruling R4-3 (Checker 2's mutant Y10, INT-04.E24.19): a stored RP
    /// ID that is no host name is excluded before consent and never sent:
    /// white space, a port, a scheme, an empty label, an IP address, a
    /// letter outside ASCII, nothing at all.
    #[test]
    fn r4_3_an_rp_id_that_is_no_host_name_is_never_sent() {
        for rp in [
            "exa mple.com",
            "example.com:443",
            "https://example.com",
            "a..b",
            "1.2.3.4",
            "\u{212A}aps.example",
            "",
        ] {
            let mut d = demo();
            crate::edit::change_entry(&mut d.vault, d.p1, time(), |e| {
                set(e, "KPEX_PASSKEY_RELYING_PARTY", rp, false);
            })
            .unwrap();
            let p = plan(&d.vault, &[d.p1]).unwrap();
            assert!(p.ready.is_empty(), "{rp:?}");
            assert_eq!(
                p.excluded.iter().map(|(_, why)| *why).collect::<Vec<_>>(),
                vec![Excluded::NotExportable],
                "{rp:?}: named before consent"
            );
            assert!(
                stage(&d.vault, &p).unwrap().is_empty(),
                "{rp:?}: never sent"
            );
        }
        let d = demo();
        let p = plan(&d.vault, &[d.p1]).unwrap();
        assert_eq!(stage(&d.vault, &p).unwrap().len(), 1, "the control");
    }

    /// Lead ruling R4-11: an RP ID that can never be a host name (an empty
    /// label, a dot first or last, an IP address) is not importable, as
    /// passkey.create never takes it: the batch is refused as malformed. Host
    /// names with digits, hyphens and one label still pass.
    #[test]
    fn r4_11_an_rp_id_that_can_never_be_one_is_not_importable() {
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        for rp in [
            "a..b",
            "1.2.3.4",
            ".example.com",
            "example.com.",
            "192.0.2.10",
            ".",
        ] {
            assert_eq!(
                feed(&[item("ok.example", 1, &k), item(rp, 2, &k)]).map(|_| ()),
                Err(Refusal::Malformed),
                "{rp:?}"
            );
        }
        for rp in [
            "a.b",
            "xn--bcher-kva.example",
            "1a.example",
            "localhost",
            "a-1.b2",
        ] {
            assert_eq!(feed(&[item(rp, 1, &k)]).map(|s| s.len()), Ok(1), "{rp:?}");
        }
    }

    /// Schoolbook product of two big-endian magnitudes, big-endian, no
    /// leading zero byte.
    fn times(a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut out = vec![0u32; a.len() + b.len() + 1];
        for (i, x) in a.iter().rev().enumerate() {
            let mut carry = 0u32;
            for (j, y) in b.iter().rev().enumerate() {
                let t = out[i + j] + u32::from(*x) * u32::from(*y) + carry;
                out[i + j] = t & 0xFF;
                carry = t >> 8;
            }
            let mut at = i + b.len();
            while carry > 0 {
                let t = out[at] + carry;
                out[at] = t & 0xFF;
                carry = t >> 8;
                at += 1;
            }
        }
        let be: Vec<u8> = out
            .iter()
            .rev()
            .map(|d| u8::try_from(*d).unwrap())
            .collect();
        let first = be.iter().position(|b| *b != 0).unwrap_or(be.len());
        be[first..].to_vec()
    }

    /// A DER element: tag, definite length, content.
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let n = content.len();
        let mut out = vec![tag];
        if n < 0x80 {
            out.push(u8::try_from(n).unwrap());
        } else if n < 0x100 {
            out.extend([0x81, u8::try_from(n).unwrap()]);
        } else {
            out.extend([
                0x82,
                u8::try_from(n >> 8).unwrap(),
                u8::try_from(n & 0xFF).unwrap(),
            ]);
        }
        out.extend_from_slice(content);
        out
    }

    /// A DER INTEGER of the magnitude `m` (no leading zero byte).
    fn int(m: &[u8]) -> Vec<u8> {
        let first = m.iter().position(|b| *b != 0).unwrap_or(m.len());
        let m = &m[first..];
        let mut content = Vec::new();
        if m.first().is_none_or(|b| *b >= 0x80) {
            content.push(0);
        }
        content.extend_from_slice(m);
        tlv(0x02, &content)
    }

    /// RSA PKCS#8 (RFC 5208, RFC 8017 A.1.2) of the eight values n, e, d, p,
    /// q, d mod p−1, d mod q−1, q⁻¹ mod p.
    fn rsa_pkcs8(values: &[Vec<u8>]) -> Vec<u8> {
        let mut pkcs1 = vec![0x02, 0x01, 0x00];
        for v in values {
            pkcs1.extend(int(v));
        }
        let alg = [
            0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05,
            0x00,
        ];
        let mut info = vec![0x02, 0x01, 0x00];
        info.extend(alg);
        info.extend(tlv(0x04, &tlv(0x30, &pkcs1)));
        tlv(0x30, &info)
    }

    /// Lead ruling R4-12 (C1R3-1, INT-04.E24.16): no entry that can never
    /// sign. Checker 1's shapes: one RS256 key pair whose private exponent
    /// grows by a multiple of φ(n) (still a right exponent: d mod p−1 and
    /// d mod q−1 stay), so that its PKCS#8 is 12,057 bytes (its PEM 16,382
    /// characters: taken, and the stored key reads and signs), or 12,058,
    /// 14,000 or 16,384 bytes (each PEM over the vault reader's 16 KiB:
    /// refused as BadKey, nothing kept). The dropped read-back is a mutant.
    #[test]
    fn r4_12_a_key_whose_pem_the_vault_cannot_read_back_is_refused() {
        let base = der(&PasskeyKey::generate(PasskeyAlg::Rs256).unwrap());
        let values: Vec<Vec<u8>> = rsa_values(&base)
            .into_iter()
            .map(|r| base[r].to_vec())
            .collect();
        assert_eq!(
            rsa_pkcs8(&values),
            base,
            "the encoder writes Larsal's own DER"
        );
        let less = |m: &[u8]| {
            let mut m = m.to_vec();
            let last = m.len() - 1;
            m[last] -= 1; // p and q are odd
            m
        };
        let phi = times(&less(&values[3]), &less(&values[4]));
        let d0 = {
            let first = values[2].iter().position(|b| *b != 0).unwrap();
            values[2][first..].to_vec()
        };
        // d' = d + φ·2^(8·j) with j ≥ len(d): φ, then zeros, then d.
        let grown = |j: usize| {
            let mut d = phi.clone();
            d.extend(vec![0; j - d0.len()]);
            d.extend_from_slice(&d0);
            let mut v = values.clone();
            v[2] = d;
            rsa_pkcs8(&v)
        };
        let at = grown(d0.len()).len();
        for (size, takes) in [
            (12_057, true),
            (12_058, false),
            (14_000, false),
            (16_384, false),
        ] {
            let key = grown(d0.len() + size - at);
            assert_eq!(key.len(), size);
            assert!(
                PasskeyKey::from_der(&key).unwrap().check_pair().is_ok(),
                "{size}: a pair"
            );
            let mut d = demo();
            let before = d.vault.duplicate();
            let one = Item {
                key: key.clone(),
                ..item(
                    "big.example",
                    5,
                    &PasskeyKey::generate(PasskeyAlg::Es256).unwrap(),
                )
            };
            let got = feed(&[one]);
            if !takes {
                assert_eq!(got.map(|_| ()), Err(Refusal::BadKey), "{size}");
                assert_eq!(d.vault, before, "{size}: nothing saved");
                continue;
            }
            let staged = got.unwrap();
            let review = staged.review(&d.vault, time()).unwrap();
            let done = staged
                .commit(&mut d.vault, Target::Imported, review, time())
                .unwrap();
            let pem = entry_of(&d.vault, done.entries[0]).value("KPEX_PASSKEY_PRIVATE_KEY_PEM");
            assert_eq!(pem.len(), 16_382, "its PEM");
            let stored = PasskeyKey::from_pem(pem).unwrap();
            assert!(stored.sign(b"R4-12").is_ok() && stored.check_pair().is_ok());
        }
    }

    /// Lead ruling R4-13 (C1R3-7, C1R3-8, INT-04.E24.15): one rule for an RP
    /// ID's letters on both sides. A stored CAPS.EXAMPLE against an incoming
    /// caps.example with the same id, key and handle is a duplicate, the
    /// stored field is not rewritten, and its export sends caps.example. An
    /// RP ID with the Kelvin sign (U+212A, which Unicode lowers to k) stays
    /// refused as malformed in and out (Checker 1's mutant L3).
    #[test]
    fn r4_13_stored_capitals_compare_and_go_out_lowered() {
        let mut d = demo();
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let root = d.vault.root.uuid;
        let e = passkey_entry(
            &d.vault,
            root,
            "Caps",
            "CAPS.EXAMPLE",
            &[0xC1; 16],
            b"caps-handle",
            &k,
            true,
        );
        let caps = edit::add_entry(&mut d.vault, root, e, time()).unwrap();
        let same = Item {
            rp: "caps.example",
            user: "alex",
            display: "",
            id: vec![0xC1; 16],
            handle: b"caps-handle".to_vec(),
            key: der(&k),
        };
        let staged = feed(&[same]).unwrap();
        let review = staged.review(&d.vault, time()).unwrap();
        assert_eq!((review.new, review.duplicates), (0, 1));
        let before = d.vault.duplicate();
        staged
            .commit(&mut d.vault, Target::Imported, review, time())
            .unwrap();
        assert_eq!(d.vault, before, "a duplicate: nothing changes");
        assert_eq!(
            entry_of(&d.vault, caps).value("KPEX_PASSKEY_RELYING_PARTY"),
            "CAPS.EXAMPLE",
            "the stored field is not rewritten"
        );
        let p = plan(&d.vault, &[caps]).unwrap();
        assert_eq!(
            p.ready[0].rp, "CAPS.EXAMPLE",
            "the review shows it as stored"
        );
        let out = stage(&d.vault, &p).unwrap();
        assert_eq!(out[0].rp, "caps.example", "sent lowered");
        assert_eq!(out[0].title, "Caps");
        let kelvin = "\u{212A}aps.example";
        assert_eq!(
            feed(&[item(kelvin, 4, &k)]).map(|_| ()),
            Err(Refusal::Malformed)
        );
        crate::edit::change_entry(&mut d.vault, caps, time(), |e| {
            set(e, "KPEX_PASSKEY_RELYING_PARTY", kelvin, false);
        })
        .unwrap();
        let p = plan(&d.vault, &[caps]).unwrap();
        assert_eq!(
            p.excluded.iter().map(|(_, why)| *why).collect::<Vec<_>>(),
            vec![Excluded::NotExportable]
        );
    }

    /// Lead ruling R4-2 (LD-207): a hidden title never goes into the OS
    /// call: the item's title is then INT-04.7's "‹RP ID› (Passkey)", by
    /// the entry's own flag or the vault's; the passkey user name and the
    /// display name go as they are; each staging draws a fresh random item
    /// id, never the entry's.
    #[test]
    fn r4_2_a_hidden_title_is_not_sent_and_each_item_id_is_fresh() {
        let mut d = demo();
        crate::edit::change_entry(&mut d.vault, d.p1, time(), |e| {
            set(e, DISPLAY, "Alex Demo", false);
        })
        .unwrap();
        let p = plan(&d.vault, &[d.p1]).unwrap();
        let first = stage(&d.vault, &p).unwrap();
        assert_eq!(first[0].title, "Example", "a title shown is sent");
        assert_eq!(
            (first[0].user.as_str(), first[0].display.as_str()),
            ("alex@example.com", "Alex Demo")
        );
        let second = stage(&d.vault, &p).unwrap();
        assert_ne!(first[0].item, [0; 16]);
        assert_ne!(first[0].item, d.p1.0, "never the entry's id");
        assert_ne!(first[0].item, second[0].item, "fresh for each staging");
        // The entry's own flag.
        crate::edit::change_entry(&mut d.vault, d.p1, time(), |e| {
            set(e, "Title", "Example", true);
        })
        .unwrap();
        let p = plan(&d.vault, &[d.p1]).unwrap();
        assert_eq!(
            stage(&d.vault, &p).unwrap()[0].title,
            "example.com (Passkey)"
        );
        // The vault's flag, the entry's own off.
        crate::edit::change_entry(&mut d.vault, d.p1, time(), |e| {
            set(e, "Title", "Example", false);
        })
        .unwrap();
        d.vault.meta.memory_protection.title = true;
        let p = plan(&d.vault, &[d.p1]).unwrap();
        let out = stage(&d.vault, &p).unwrap();
        assert_eq!(out[0].title, "example.com (Passkey)");
        assert_eq!(
            out[0].user, "alex@example.com",
            "the credential's own name goes"
        );
    }

    /// Lead ruling R4-9 (a) (INT-04.E24.17): the stored credential ids are
    /// decoded once for a review and once for a commit. 10,000 new passkeys
    /// on top of 10,000 stored ones of the same RP ID: the review and the
    /// commit each end in under 10 s (larsal-core builds at opt-level 3 in
    /// the test profile, Cargo.toml).
    #[test]
    fn r4_9_a_ten_thousand_on_ten_thousand_review_and_commit_in_bounded_time() {
        const N: usize = 10_000;
        let id_of = |i: usize| {
            let mut id = vec![0x5A; 16];
            id[..8].copy_from_slice(&u64::try_from(i).unwrap().to_be_bytes());
            id
        };
        let k = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let mut d = demo();
        let root = d.vault.root.uuid;
        let template = passkey_entry(
            &d.vault,
            root,
            "One",
            "one.example",
            &id_of(0),
            b"h",
            &k,
            true,
        );
        for i in 0..N {
            let mut e = template.duplicate(false);
            let mut uuid = [0x33; 16];
            uuid[..8].copy_from_slice(&u64::try_from(i).unwrap().to_be_bytes());
            e.uuid = Uuid(uuid);
            set(
                &mut e,
                "KPEX_PASSKEY_CREDENTIAL_ID",
                &base64::encode(Form::Url, &id_of(i)),
                true,
            );
            d.vault.root.entries.push(e);
        }
        let key = der(&k);
        let items: Vec<Item<'_>> = (N..2 * N)
            .map(|i| Item {
                rp: "one.example",
                user: "alex",
                display: "",
                id: id_of(i),
                handle: vec![7; 16],
                key: key.clone(),
            })
            .collect();
        let staged = feed(&items).unwrap();
        let start = std::time::Instant::now();
        let review = staged.review(&d.vault, time()).unwrap();
        let reviewed = start.elapsed();
        assert_eq!((review.new, review.duplicates), (10_000, 0));
        let start = std::time::Instant::now();
        let done = staged
            .commit(&mut d.vault, Target::Imported, review, time())
            .unwrap();
        let committed = start.elapsed();
        assert_eq!(done.entries.len(), N);
        let limit = std::time::Duration::from_secs(10);
        assert!(reviewed < limit, "review {reviewed:?}");
        assert!(committed < limit, "commit {committed:?}");
        // A stored one again: a duplicate, found among 20,000.
        let again = feed(&[Item {
            rp: "one.example",
            user: "alex",
            display: "",
            id: id_of(N + 17),
            handle: vec![7; 16],
            key: key.clone(),
        }])
        .unwrap();
        let review = again.review(&d.vault, time()).unwrap();
        assert_eq!((review.new, review.duplicates), (0, 1));
    }
}

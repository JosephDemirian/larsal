//! The signed member list (E18-S2; SHR-02, CRY-05.9, SHR-03.1, SHR-03.3,
//! SHR-03.4): one chain of entries per group, each signed with the
//! composite identity key of the member who made it and each naming the
//! hash of the entry before it. Client (larsal-sync) and server
//! (larsal-server) both build `M`, the hash and the state from these
//! functions and run [`State::accept`], so both run the same checks in the
//! same order (SHR-02.6).
//!
//! - [`Entry`]: the record of SHR-02.4 with SHR-02.16's names and sizes
//!   (`kem_key` 1,216 bytes, `kem_signature`, `consent` and the signature
//!   3,373, `identity_key` 1,984); [`Entry::read`] is step 1 and refuses a
//!   record over [`MAX_ENTRY`] before it is parsed.
//! - [`Entry::message`] is `M` (CRY-04.2's field list of fields 1 to 18),
//!   [`Entry::hash`] the entry's hash, [`list_code`] SHR-02.13's code.
//! - [`State`] is SHR-02.5's state; [`State::accept`] runs steps 2 to 8 on
//!   the state before the entry and changes nothing when one fails.
//! - [`Policy`] is the seam of steps 6 and 7 (and of who may read a vault,
//!   which step 8 and a `leave` need): [`Family`] holds SHR-03.1, the family
//!   column of SHR-03.3 and SHR-03.4's family and shared limits. E18-S6
//!   adds the team policy (on the server only in `crates/larsal-server-teams/`,
//!   SHR-03.5); until then [`Family`] refuses every team list at step 6.
//!
//! Guarantees: every reader takes untrusted bytes and never panics; every
//! signature is checked with larsal-crypto's composite verify (CRY-05.5), so
//! an Ed25519-only signature or an X25519 key is refused (CRY-05.7); every
//! compare of a hash or a key is constant time (CRY-04.11). Nothing here is
//! secret, and no field holds a name or an email (LD-340).

use crate::Error;
use crate::limits::{MAX_ACCOUNT_GROUPS, MAX_ENTRIES, MAX_ENTRY, MAX_GROUP_ENTRIES, MAX_JSON};
use crate::messages::{Id, array, b64, byte_string, id, number, read_record, text, write};
use larsal_crypto::account::check_kem_binding;
use larsal_crypto::hash::sha256;
use larsal_crypto::pq::{self, IDENTITY_PUBLIC, PUBLIC_KEY, SIGNATURE};
use larsal_crypto::secret::ct_eq;
use larsal_crypto::sign::field_list;
use larsal_model::json::{self, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Field 1 of every entry (CRY-04.2, SHR-02.2).
pub const ENTRY_LABEL: &[u8] = b"sync-member-entry-v1";
/// The label of an entry's hash (SHR-02.3).
const HASH_LABEL: &[u8] = b"sync-member-hash-v1";
/// The label of a newcomer's consent (SHR-03.8).
const CONSENT_LABEL: &[u8] = b"sync-member-consent-v1";
/// The label of the list code (SHR-02.13).
const CODE_LABEL: &[u8] = b"sync-member-list-code-v1";
/// A hash and a key check, in bytes (SHA-256).
pub const HASH: usize = 32;
/// The most people in a family (SHR-03.4).
pub const FAMILY_PEOPLE: usize = 6;
/// The most Organizers in a family (SHR-03.4).
pub const FAMILY_ORGANIZERS: usize = 2;
/// The body of `POST /v1/groups` and of `POST …/entries`, `{"entry":…}`,
/// in bytes: the entry and its 10 bytes of wrapping, exactly (R2-6).
pub const MAX_ENTRY_BODY: usize = MAX_ENTRY + b"{\"entry\":}".len();

macro_rules! words {
    ($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $v:ident = $s:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name { $($(#[$vm])* $v),+ }

        impl $name {
            /// Every value, in the card's order.
            pub const ALL: &'static [$name] = &[$($name::$v),+];

            /// The ASCII an entry holds.
            #[must_use]
            pub fn as_str(self) -> &'static str {
                match self { $($name::$v => $s),+ }
            }

            /// The value of exactly these characters; anything else, another
            /// case included, is `None` (SHR-02's edge cases: `Add`).
            #[must_use]
            pub fn parse(text: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|v| v.as_str() == text)
            }
        }
    };
}

words! {
    /// Field 7 (SHR-02.2).
    Action {
        /// The first entry: the group, its creator and its first vault.
        Create = "create",
        /// A new member.
        Add = "add",
        /// A member taken out by another.
        Remove = "remove",
        /// A member who leaves.
        Leave = "leave",
        /// A member's new role.
        Role = "role",
        /// A further team vault.
        Vault = "vault",
        /// A team member's right on a vault.
        Grant = "grant",
        /// A vault's new epoch.
        Rotate = "rotate",
    }
}

words! {
    /// Field 8: the group's kind, fixed at `create` (SHR-02.1).
    Kind {
        /// A family (SHR-03.1).
        Family = "family",
        /// A team (SHR-03.2; E18-S6).
        Team = "team",
    }
}

words! {
    /// Field 13: a role of SHR-03.1 or SHR-03.2, in lower case.
    Role {
        /// Family: reads, edits and manages.
        Organizer = "organizer",
        /// Family and team: a member.
        Member = "member",
        /// Team: manages everything.
        Owner = "owner",
        /// Team: manages everything but what touches an Owner.
        Admin = "admin",
        /// Team: at most `view`.
        ReadOnly = "read-only",
    }
}

words! {
    /// Field 15: a team member's right on one vault (SHR-03.2).
    Right {
        /// No right.
        None = "none",
        /// May read.
        View = "view",
        /// May read and edit.
        Edit = "edit",
        /// May read, edit and manage.
        Manage = "manage",
    }
}

impl Action {
    /// Which of fields 8 to 17 the action uses, in [`OPTIONAL`]'s order
    /// (SHR-02.2's "Used by" column).
    fn uses(self) -> [bool; 10] {
        //               kind   member identity kem    kem_s  role   vault  right  invite consent
        match self {
            Action::Create => [
                true, true, true, true, true, true, true, false, false, false,
            ],
            Action::Add => [
                false, true, true, true, true, true, false, false, true, true,
            ],
            Action::Remove | Action::Leave => [
                false, true, false, false, false, false, false, false, false, false,
            ],
            Action::Role => [
                false, true, false, false, false, true, false, false, false, false,
            ],
            Action::Vault | Action::Rotate => [
                false, false, false, false, false, false, true, false, false, false,
            ],
            Action::Grant => [
                false, true, false, false, false, false, true, true, false, false,
            ],
        }
    }
}

/// The names of fields 8 to 17 in the record (SHR-02.4, SHR-02.16).
const OPTIONAL: [&str; 10] = [
    "kind",
    "member_id",
    "identity_key",
    "kem_key",
    "kem_signature",
    "role",
    "vault_id",
    "right",
    "invite_id",
    "consent",
];

/// One item of field 18: a vault and the key check of the epoch the entry
/// starts or raises (SHR-01.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyCheck {
    /// The vault.
    pub vault_id: Id,
    /// `check(V, e, F)`, 32 bytes.
    pub check: [u8; HASH],
}

/// One entry (SHR-02.2, SHR-02.16). An unused field is `None` or empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Field 2.
    pub group_id: Id,
    /// Field 3: 1 for the first entry, then + 1.
    pub seq: u64,
    /// Field 4: the hash of entry `seq − 1`; 32 zero bytes for seq 1.
    pub prev: [u8; HASH],
    /// Field 5: seconds since 1970 on the signer's clock; never checked.
    pub time: u64,
    /// Field 6: the signer's account id.
    pub signer: Id,
    /// Field 7.
    pub action: Action,
    /// Field 8.
    pub kind: Option<Kind>,
    /// Field 9: the account the entry is about.
    pub member_id: Option<Id>,
    /// Field 10: the composite identity public key, 1,984 bytes.
    pub identity_key: Vec<u8>,
    /// Field 11: the X-Wing receiving key, 1,216 bytes.
    pub kem_key: Vec<u8>,
    /// Field 12: the composite signature over (`sync-kem-key-v1`,
    /// `member_id`, `kem_key`), 3,373 bytes.
    pub kem_signature: Vec<u8>,
    /// Field 13.
    pub role: Option<Role>,
    /// Field 14.
    pub vault_id: Option<Id>,
    /// Field 15.
    pub right: Option<Right>,
    /// Field 16: the invite an `add` closes.
    pub invite_id: Option<Id>,
    /// Field 17: the newcomer's composite consent signature, 3,373 bytes.
    pub consent: Vec<u8>,
    /// Field 18, sorted by vault id.
    pub keys: Vec<KeyCheck>,
    /// The signer's composite signature over `M`, 3,373 bytes.
    pub signature: Vec<u8>,
}

/// A byte field that is `""` (unused) or exactly `size` bytes.
fn bytes_or_empty(map: &Map, field: &'static str, size: usize) -> Result<Vec<u8>, Error> {
    let out = byte_string(map, field, 0..=size)?;
    if out.is_empty() || out.len() == size {
        Ok(out)
    } else {
        Err(Error::Invalid(field))
    }
}

/// An id field that is `""` (unused) or 32 lowercase hex digits.
fn id_or_empty(map: &Map, field: &'static str) -> Result<Option<Id>, Error> {
    match text(map, field)? {
        "" => Ok(None),
        t => Id::parse(t).map(Some).ok_or(Error::Invalid(field)),
    }
}

/// A text field that is `""` (unused) or one of its words.
fn word_or_empty<T>(
    map: &Map,
    field: &'static str,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<Option<T>, Error> {
    match text(map, field)? {
        "" => Ok(None),
        t => parse(t).map(Some).ok_or(Error::Invalid(field)),
    }
}

fn key_checks(map: &Map) -> Result<Vec<KeyCheck>, Error> {
    let items = map
        .get("keys")
        .ok_or(Error::Missing("keys"))?
        .as_array()
        .ok_or(Error::Invalid("keys"))?;
    items
        .iter()
        .map(|item| {
            let m = item.as_object().ok_or(Error::Invalid("keys"))?;
            Ok(KeyCheck {
                vault_id: id(m, "vault_id")?,
                check: array(m, "key_check")?,
            })
        })
        .collect()
}

fn digest(bytes: &[u8]) -> Result<[u8; HASH], Error> {
    <[u8; HASH]>::try_from(sha256(&[bytes]).expose()).map_err(|_| Error::TooLarge)
}

fn list(fields: &[&[u8]]) -> Result<Vec<u8>, Error> {
    field_list(fields).map_err(|_| Error::TooLarge)
}

fn id_bytes(id: Option<&Id>) -> &[u8] {
    id.map_or(&[], |i| i.as_bytes())
}

fn word_bytes(word: Option<&'static str>) -> &'static [u8] {
    word.unwrap_or("").as_bytes()
}

impl Entry {
    /// SHR-02.6 step 1: reads the record. The length is checked first (over
    /// [`MAX_ENTRY`] is [`Error::TooLarge`], before any byte is parsed);
    /// then every field must be there, with its size and alphabet, `action`
    /// one of SHR-02.2's words, every field the action uses present, every
    /// other field empty, and `keys` sorted by vault id.
    ///
    /// # Errors
    /// As [`read_record`], or the first field that is missing or invalid.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let map = read_record(bytes, MAX_ENTRY)?;
        let action = Action::parse(text(&map, "action")?).ok_or(Error::Invalid("action"))?;
        let entry = Self {
            group_id: id(&map, "group_id")?,
            seq: number(&map, "seq")?,
            prev: array(&map, "prev")?,
            time: number(&map, "time")?,
            signer: id(&map, "signer")?,
            action,
            kind: word_or_empty(&map, "kind", Kind::parse)?,
            member_id: id_or_empty(&map, "member_id")?,
            identity_key: bytes_or_empty(&map, "identity_key", IDENTITY_PUBLIC)?,
            kem_key: bytes_or_empty(&map, "kem_key", PUBLIC_KEY)?,
            kem_signature: bytes_or_empty(&map, "kem_signature", SIGNATURE)?,
            role: word_or_empty(&map, "role", Role::parse)?,
            vault_id: id_or_empty(&map, "vault_id")?,
            right: word_or_empty(&map, "right", Right::parse)?,
            invite_id: id_or_empty(&map, "invite_id")?,
            consent: bytes_or_empty(&map, "consent", SIGNATURE)?,
            keys: key_checks(&map)?,
            signature: byte_string(&map, "signature", SIGNATURE..=SIGNATURE)?,
        };
        entry.shape()?;
        Ok(entry)
    }

    /// The rest of step 1: the sizes of an entry built in code, the fields
    /// the action uses, and `keys` sorted by vault id (SHR-02's edge cases).
    ///
    /// # Errors
    /// [`Error::Invalid`] with the first field that breaks it.
    pub fn shape(&self) -> Result<(), Error> {
        let sized = |b: &[u8], n: usize| b.is_empty() || b.len() == n;
        if !sized(&self.identity_key, IDENTITY_PUBLIC) {
            return Err(Error::Invalid("identity_key"));
        }
        if !sized(&self.kem_key, PUBLIC_KEY) {
            return Err(Error::Invalid("kem_key"));
        }
        for (b, name) in [
            (&self.kem_signature, "kem_signature"),
            (&self.consent, "consent"),
        ] {
            if !sized(b, SIGNATURE) {
                return Err(Error::Invalid(name));
            }
        }
        if self.signature.len() != SIGNATURE {
            return Err(Error::Invalid("signature"));
        }
        let present = [
            self.kind.is_some(),
            self.member_id.is_some(),
            !self.identity_key.is_empty(),
            !self.kem_key.is_empty(),
            !self.kem_signature.is_empty(),
            self.role.is_some(),
            self.vault_id.is_some(),
            self.right.is_some(),
            self.invite_id.is_some(),
            !self.consent.is_empty(),
        ];
        for ((used, there), name) in self.action.uses().iter().zip(present).zip(OPTIONAL) {
            if *used != there {
                return Err(Error::Invalid(name));
            }
        }
        let sorted = self
            .keys
            .windows(2)
            .all(|w| matches!(w, [a, b] if a.vault_id.as_bytes() <= b.vault_id.as_bytes()));
        if sorted {
            Ok(())
        } else {
            Err(Error::Invalid("keys"))
        }
    }

    /// The record (SHR-02.4): every field always present, an unused one
    /// `""`.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let hex = |i: Option<Id>| i.map(|i| i.to_string()).unwrap_or_default();
        let word = |w: Option<&'static str>| w.unwrap_or("");
        let keys: Vec<Value> = self
            .keys
            .iter()
            .map(|k| {
                larsal_model::json!({
                    "vault_id": k.vault_id.to_string(),
                    "key_check": b64(&k.check)
                })
            })
            .collect();
        larsal_model::json!({
            "group_id": self.group_id.to_string(),
            "seq": self.seq,
            "prev": b64(&self.prev),
            "time": self.time,
            "signer": self.signer.to_string(),
            "action": self.action.as_str(),
            "kind": word(self.kind.map(Kind::as_str)),
            "member_id": hex(self.member_id),
            "identity_key": b64(&self.identity_key),
            "kem_key": b64(&self.kem_key),
            "kem_signature": b64(&self.kem_signature),
            "role": word(self.role.map(Role::as_str)),
            "vault_id": hex(self.vault_id),
            "right": word(self.right.map(Right::as_str)),
            "invite_id": hex(self.invite_id),
            "consent": b64(&self.consent),
            "keys": keys,
            "signature": b64(&self.signature)
        })
    }

    /// The record's bytes.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        write(&self.to_value())
    }

    /// `M` (SHR-02.3): the CRY-04.2 field list of fields 1 to 18, u64 values
    /// as 8 bytes big endian, words as their ASCII, `keys` as the bytes of
    /// its own field list (each vault id, then its check), an unused field
    /// as zero bytes. Built from the fields, never from received bytes.
    ///
    /// # Errors
    /// [`Error::TooLarge`] only for a field of 4 GiB.
    pub fn message(&self) -> Result<Vec<u8>, Error> {
        let mut checks: Vec<&[u8]> = Vec::new();
        for k in &self.keys {
            checks.push(k.vault_id.as_bytes());
            checks.push(&k.check);
        }
        let keys = list(&checks)?;
        list(&[
            ENTRY_LABEL,
            self.group_id.as_bytes(),
            &self.seq.to_be_bytes(),
            &self.prev,
            &self.time.to_be_bytes(),
            self.signer.as_bytes(),
            self.action.as_str().as_bytes(),
            word_bytes(self.kind.map(Kind::as_str)),
            id_bytes(self.member_id.as_ref()),
            &self.identity_key,
            &self.kem_key,
            &self.kem_signature,
            word_bytes(self.role.map(Role::as_str)),
            id_bytes(self.vault_id.as_ref()),
            word_bytes(self.right.map(Right::as_str)),
            id_bytes(self.invite_id.as_ref()),
            &self.consent,
            &keys,
        ])
    }

    /// The entry's hash (SHR-02.3): `SHA-256(field list
    /// ("sync-member-hash-v1", M, signature))`.
    ///
    /// # Errors
    /// As [`Entry::message`].
    pub fn hash(&self) -> Result<[u8; HASH], Error> {
        entry_hash(&self.message()?, &self.signature)
    }
}

fn entry_hash(message: &[u8], signature: &[u8]) -> Result<[u8; HASH], Error> {
    digest(&list(&[HASH_LABEL, message, signature])?)
}

/// The bytes a newcomer's consent covers (SHR-03.8, SHR-03.16): the field
/// list (`sync-member-consent-v1`, `group_id`, `invite_id`, the newcomer's
/// account id, its composite identity public key, the role, the inviter's
/// account id).
///
/// # Errors
/// [`Error::TooLarge`] only for a field of 4 GiB.
pub fn consent_message(
    group_id: &Id,
    invite_id: &Id,
    member_id: &Id,
    identity_key: &[u8],
    role: Role,
    signer: &Id,
) -> Result<Vec<u8>, Error> {
    list(&[
        CONSENT_LABEL,
        group_id.as_bytes(),
        invite_id.as_bytes(),
        member_id.as_bytes(),
        identity_key,
        role.as_str().as_bytes(),
        signer.as_bytes(),
    ])
}

/// SHR-02.13: the list code of a head, the first 8 bytes of
/// `SHA-256(field list ("sync-member-list-code-v1", group_id, seq as u64,
/// head hash))` read as a u64 big endian, modulo 1,000,000.
///
/// # Errors
/// None in practice.
pub fn list_code(group_id: &Id, seq: u64, hash: &[u8; HASH]) -> Result<u32, Error> {
    let d = digest(&list(&[
        CODE_LABEL,
        group_id.as_bytes(),
        &seq.to_be_bytes(),
        hash,
    ])?)?;
    let first = d.first_chunk::<8>().copied().ok_or(Error::TooLarge)?;
    let code = u64::from_be_bytes(first)
        .checked_rem(1_000_000)
        .ok_or(Error::TooLarge)?;
    u32::try_from(code).map_err(|_| Error::TooLarge)
}

/// SHR-02.13's shown form: 6 digits in two groups of 3 (SYN-05.4).
#[must_use]
pub fn list_code_text(code: u32) -> String {
    let digits = format!("{code:06}");
    let (a, b) = digits.split_at(digits.len().saturating_sub(3));
    format!("{a} {b}")
}

/// One member in a state (SHR-02.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its composite identity public key.
    pub identity_key: Vec<u8>,
    /// Its X-Wing receiving key.
    pub kem_key: Vec<u8>,
    /// Its role.
    pub role: Role,
    /// The `time` of the entry that added it (the signer's word).
    pub joined: u64,
    /// The `seq` of that entry.
    pub joined_seq: u64,
    /// A team member's right per vault (`grant`); none in a family.
    pub rights: BTreeMap<Id, Right>,
}

/// One vault in a state (SHR-02.5, SHR-01.6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Vault {
    /// The key check of each epoch from 1; the epoch is their count.
    pub checks: Vec<[u8; HASH]>,
    /// A `leave` made its rotation due (SHR-04.11).
    pub rotation_due: bool,
}

impl Vault {
    /// The current epoch.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        u64::try_from(self.checks.len()).unwrap_or(u64::MAX)
    }
}

/// The state after an entry (SHR-02.5): derived from the entries from seq
/// 1 on by [`State::accept`] and nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// The group.
    pub group_id: Id,
    /// Its kind, from `create`.
    pub kind: Option<Kind>,
    /// The members, by account id.
    pub members: BTreeMap<Id, Member>,
    /// The vaults, by vault id.
    pub vaults: BTreeMap<Id, Vault>,
    /// The hash of every entry: entry `seq` at `seq − 1`.
    pub hashes: Vec<[u8; HASH]>,
    /// Every invite an `add` closed (SHR-02.6 step 5).
    pub invites: BTreeSet<Id>,
    /// Every membership an entry ended (a `remove` or a `leave`), oldest
    /// first: SHR-02.15's former members and the keys SHR-02.9 step 2
    /// verifies an old `seq` with.
    pub past: Vec<Past>,
}

/// One membership that ended (SHR-02.15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Past {
    /// The account.
    pub account: Id,
    /// Its identity key while it was a member.
    pub identity_key: Vec<u8>,
    /// The `seq` of the entry that added it.
    pub joined_seq: u64,
    /// The `seq` of the `remove` or `leave` that took it out.
    pub left_seq: u64,
}

/// Why [`State::accept`] refused an entry: the step of SHR-02.6 that
/// failed, 1 to 8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step(pub u8);

impl Step {
    /// True for steps 1 to 3, which the server answers 400; steps 4 to 8
    /// get 403 (SHR-02.8).
    #[must_use]
    pub fn is_form(self) -> bool {
        self.0 <= 3
    }
}

impl State {
    /// The empty state of `group_id`, before its `create`.
    #[must_use]
    pub fn new(group_id: Id) -> Self {
        Self {
            group_id,
            kind: None,
            members: BTreeMap::new(),
            vaults: BTreeMap::new(),
            hashes: Vec::new(),
            invites: BTreeSet::new(),
            past: Vec::new(),
        }
    }

    /// The head's `seq`: 0 before the `create`.
    #[must_use]
    pub fn seq(&self) -> u64 {
        u64::try_from(self.hashes.len()).unwrap_or(u64::MAX)
    }

    /// The hash of entry `seq`; 32 zero bytes for seq 0, `None` above the
    /// head.
    #[must_use]
    pub fn hash_at(&self, seq: u64) -> Option<[u8; HASH]> {
        match seq.checked_sub(1) {
            None => Some([0; HASH]),
            Some(i) => self.hashes.get(usize::try_from(i).ok()?).copied(),
        }
    }

    /// The head: its `seq` and hash (32 zero bytes before the `create`).
    #[must_use]
    pub fn head(&self) -> (u64, [u8; HASH]) {
        (self.seq(), self.hashes.last().copied().unwrap_or([0; HASH]))
    }

    /// SHR-02.6 steps 1 (again, for an entry built in code) to 8 on this
    /// state, the state before the entry, in the card's order; on success
    /// the state moves to the state after it. A refused entry changes
    /// nothing.
    ///
    /// # Errors
    /// The [`Step`] that failed first.
    pub fn accept(&mut self, e: &Entry, policy: &dyn Policy) -> Result<(), Step> {
        e.shape().map_err(|_| Step(1))?;
        // Step 2: this group, the next seq, the head's hash.
        let (seq, head) = self.head();
        let next = seq.checked_add(1).ok_or(Step(2))?;
        if e.group_id != self.group_id || e.seq != next || !ct_eq(&e.prev, &head) {
            return Err(Step(2));
        }
        // Step 3: seq 1 is a create and no other entry is.
        let create = e.action == Action::Create;
        if (next == 1) != create || (create && e.member_id != Some(e.signer)) {
            return Err(Step(3));
        }
        // Step 4: the signer's key in the state before; for a create, its own.
        let key = if create {
            &e.identity_key[..]
        } else {
            let member = self.members.get(&e.signer).ok_or(Step(4))?;
            &member.identity_key[..]
        };
        let message = e.message().map_err(|_| Step(4))?;
        pq::composite_verify(key, &message, &e.signature).map_err(|_| Step(4))?;
        // Step 5: the receiving key's binding; an add's consent and invite.
        if matches!(e.action, Action::Create | Action::Add) {
            let member = e.member_id.ok_or(Step(5))?;
            check_kem_binding(
                &e.identity_key,
                member.as_bytes(),
                &e.kem_key,
                &e.kem_signature,
            )
            .map_err(|_| Step(5))?;
        }
        if e.action == Action::Add {
            let (Some(member), Some(invite), Some(role)) = (e.member_id, e.invite_id, e.role)
            else {
                return Err(Step(5));
            };
            let consent = consent_message(
                &e.group_id,
                &invite,
                &member,
                &e.identity_key,
                role,
                &e.signer,
            )
            .map_err(|_| Step(5))?;
            pq::composite_verify(&e.identity_key, &consent, &e.consent).map_err(|_| Step(5))?;
            if self.invites.contains(&invite) {
                return Err(Step(5));
            }
        }
        // Step 6: the signer may make this entry (SHR-03.3).
        if !policy.may_sign(self, e) {
            return Err(Step(6));
        }
        // Step 7: the state after keeps the limits (SHR-03.4).
        let mut after = self.after(e, policy);
        if !policy.limits_hold(self, e, &after) {
            return Err(Step(7));
        }
        // Step 8: keys names exactly the vaults it must (SHR-01.6).
        let named = e.keys.iter().map(|k| k.vault_id);
        if named.ne(self.must_name(e, &after, policy)) {
            return Err(Step(8));
        }
        after
            .hashes
            .push(entry_hash(&message, &e.signature).map_err(|_| Step(8))?);
        *self = after;
        Ok(())
    }

    /// The vaults `e`'s `keys` must name, sorted (SHR-02.6 step 8): those it
    /// starts (`create`, `vault`), the one of a `rotate`, and every vault on
    /// which somebody who could read it before cannot read it after;
    /// nothing for a `leave`.
    fn must_name(&self, e: &Entry, after: &State, policy: &dyn Policy) -> Vec<Id> {
        if e.action == Action::Leave {
            return Vec::new();
        }
        let mut out = BTreeSet::new();
        if matches!(e.action, Action::Create | Action::Vault | Action::Rotate) {
            out.extend(e.vault_id);
        }
        for v in self.vaults.keys() {
            let lost = self
                .members
                .keys()
                .any(|m| policy.may_read(self, m, v) && !policy.may_read(after, m, v));
            if lost {
                out.insert(*v);
            }
        }
        out.into_iter().collect()
    }

    /// SHR-02.5's effects of `e` on a copy of this state (its hash not yet
    /// added).
    fn after(&self, e: &Entry, policy: &dyn Policy) -> State {
        let mut s = self.clone();
        let check = |v: &Id| e.keys.iter().find(|k| k.vault_id == *v).map(|k| k.check);
        let member = || Member {
            identity_key: e.identity_key.clone(),
            kem_key: e.kem_key.clone(),
            role: e.role.unwrap_or(Role::Member),
            joined: e.time,
            joined_seq: e.seq,
            rights: BTreeMap::new(),
        };
        let new_vault = |s: &mut State| {
            if let Some(v) = e.vault_id {
                let checks = check(&v).into_iter().collect();
                s.vaults.insert(
                    v,
                    Vault {
                        checks,
                        rotation_due: false,
                    },
                );
            }
        };
        match e.action {
            Action::Create => {
                s.kind = e.kind;
                s.members.extend(e.member_id.map(|m| (m, member())));
                new_vault(&mut s);
            }
            Action::Add => {
                s.members.extend(e.member_id.map(|m| (m, member())));
                s.invites.extend(e.invite_id);
            }
            Action::Remove | Action::Leave => {
                if let Some(m) = e.member_id {
                    if e.action == Action::Leave {
                        for (v, vault) in &mut s.vaults {
                            if policy.may_read(self, &m, v) {
                                vault.rotation_due = true;
                            }
                        }
                    }
                    if let Some(gone) = s.members.remove(&m) {
                        s.past.push(Past {
                            account: m,
                            identity_key: gone.identity_key,
                            joined_seq: gone.joined_seq,
                            left_seq: e.seq,
                        });
                    }
                }
            }
            Action::Role => {
                if let (Some(m), Some(role)) = (e.member_id, e.role)
                    && let Some(member) = s.members.get_mut(&m)
                {
                    member.role = role;
                }
            }
            Action::Vault => new_vault(&mut s),
            Action::Grant => {
                if let (Some(m), Some(v), Some(right)) = (e.member_id, e.vault_id, e.right)
                    && let Some(member) = s.members.get_mut(&m)
                {
                    member.rights.insert(v, right);
                }
            }
            Action::Rotate => {}
        }
        if !matches!(e.action, Action::Create | Action::Vault) {
            for k in &e.keys {
                if let Some(vault) = s.vaults.get_mut(&k.vault_id) {
                    vault.checks.push(k.check);
                    vault.rotation_due = false;
                }
            }
        }
        s
    }

    /// The state of a whole list from seq 1, each entry through
    /// [`State::accept`].
    ///
    /// # Errors
    /// The `seq` of the first refused entry (its place in `entries`, from
    /// 1) and its [`Step`].
    pub fn replay<'a>(
        group_id: Id,
        entries: impl IntoIterator<Item = &'a Entry>,
        policy: &dyn Policy,
    ) -> Result<Self, (u64, Step)> {
        let mut state = Self::new(group_id);
        for e in entries {
            let at = state.seq().saturating_add(1);
            state.accept(e, policy).map_err(|step| (at, step))?;
        }
        Ok(state)
    }

    /// Whether `account` is a former member (SHR-02.15): an entry took it
    /// out and the state does not list it; then the `seq` of the latest
    /// entry that did.
    #[must_use]
    pub fn former(&self, account: &Id) -> Option<u64> {
        if self.members.contains_key(account) {
            return None;
        }
        self.past
            .iter()
            .filter(|p| p.account == *account)
            .map(|p| p.left_seq)
            .max()
    }

    /// The identity key this list gives `account` in the state before
    /// `seq` (after entry `seq − 1`), or `None` when it was no member then
    /// (SHR-02.9 step 2).
    #[must_use]
    pub fn key_before(&self, account: &Id, seq: u64) -> Option<&[u8]> {
        if let Some(m) = self.members.get(account)
            && m.joined_seq < seq
        {
            return Some(&m.identity_key);
        }
        self.past
            .iter()
            .find(|p| p.account == *account && p.joined_seq < seq && seq <= p.left_seq)
            .map(|p| &p.identity_key[..])
    }
}

/// The seam of SHR-02.6 steps 6 and 7, and of who may read a vault (step 8
/// and a `leave`'s rotation): [`Family`] here, the team policy in E18-S6.
pub trait Policy {
    /// Step 6 (SHR-03.3): the signer may make `entry` in `before`.
    fn may_sign(&self, before: &State, entry: &Entry) -> bool;
    /// Step 7 (SHR-03.4): `after`, the state after `entry`, keeps the
    /// limits.
    fn limits_hold(&self, before: &State, entry: &Entry, after: &State) -> bool;
    /// SHR-03.1, SHR-03.2: `member` may read `vault` in `state`.
    fn may_read(&self, state: &State, member: &Id, vault: &Id) -> bool;
}

/// SHR-03.1, the family column of SHR-03.3 and SHR-03.4's family and
/// shared limits. Every team list is refused at step 6 until E18-S6
/// (SHR-03.5, `MSG-GROUP-NO-TEAMS`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Family;

impl Policy for Family {
    fn may_sign(&self, before: &State, e: &Entry) -> bool {
        if before.kind == Some(Kind::Team) || e.kind == Some(Kind::Team) {
            return false;
        }
        let organizer = before
            .members
            .get(&e.signer)
            .is_some_and(|m| m.role == Role::Organizer);
        let family_role = matches!(e.role, Some(Role::Organizer | Role::Member));
        let other_member = e
            .member_id
            .is_some_and(|m| m != e.signer && before.members.contains_key(&m));
        match e.action {
            Action::Create => e.kind == Some(Kind::Family) && e.role == Some(Role::Organizer),
            Action::Add => organizer && family_role,
            Action::Remove => organizer && other_member,
            Action::Leave => e.member_id == Some(e.signer),
            Action::Role => organizer && other_member && family_role,
            Action::Vault | Action::Grant => false,
            Action::Rotate => {
                organizer && e.vault_id.is_some_and(|v| before.vaults.contains_key(&v))
            }
        }
    }

    fn limits_hold(&self, before: &State, e: &Entry, after: &State) -> bool {
        let organizers = after
            .members
            .values()
            .filter(|m| m.role == Role::Organizer)
            .count();
        after.members.len() <= FAMILY_PEOPLE
            && (after.members.is_empty() || (1..=FAMILY_ORGANIZERS).contains(&organizers))
            && shared_limits(before, e, after)
    }

    fn may_read(&self, state: &State, member: &Id, vault: &Id) -> bool {
        state.members.contains_key(member) && state.vaults.contains_key(vault)
    }
}

/// SHR-03.4's limits of both kinds: a list holds at most
/// [`MAX_GROUP_ENTRIES`] entries (m42 lead row 15), an account appears once
/// (an `add` of a member is refused), and one identity key belongs to one
/// account (compared whole, in constant time).
#[must_use]
pub fn shared_limits(before: &State, e: &Entry, after: &State) -> bool {
    let room = e.seq <= MAX_GROUP_ENTRIES;
    let once = e.action != Action::Add
        || e.member_id
            .is_some_and(|m| !before.members.contains_key(&m));
    let keys: Vec<&[u8]> = after
        .members
        .values()
        .map(|m| &m.identity_key[..])
        .collect();
    let mut unique = true;
    for (i, a) in keys.iter().enumerate() {
        for b in keys.iter().skip(i.saturating_add(1)) {
            unique &= !ct_eq(a, b);
        }
    }
    room && once && unique
}

/// The body of `POST /v1/groups` and `POST …/entries`: `{"entry":…}`.
#[must_use]
pub fn entry_body(entry: &Entry) -> Vec<u8> {
    write(&larsal_model::json!({ "entry": entry.to_value() }))
}

/// Reads `{"entry":…}`: at most [`MAX_ENTRY_BODY`] bytes before it is
/// parsed, and the entry at most [`MAX_ENTRY`] as written.
///
/// # Errors
/// As [`read_record`] and [`Entry::read`].
pub fn read_entry_body(bytes: &[u8]) -> Result<Entry, Error> {
    let map = read_record(bytes, MAX_ENTRY_BODY)?;
    let entry = map.get("entry").ok_or(Error::Missing("entry"))?;
    Entry::read(json::to_string(entry).as_bytes())
}

/// The reply of `GET /v1/groups/{group_id}/entries/{from}` (SHR-02.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntriesReply {
    /// Each entry as read; one that does not read is its error, so the
    /// client can still look at the others (SHR-02.9).
    pub entries: Vec<Result<Entry, Error>>,
    /// The head the server names: its `seq` and hash.
    pub head: (u64, [u8; HASH]),
}

/// Reads the reply: at most [`MAX_JSON`] bytes, at most [`MAX_ENTRIES`]
/// entries (counted before any entry is read), each at most [`MAX_ENTRY`]
/// as written.
///
/// # Errors
/// As [`read_record`]; [`Error::TooLarge`] for more than [`MAX_ENTRIES`]
/// entries; a missing or invalid `entries` or `head`.
pub fn read_entries(bytes: &[u8]) -> Result<EntriesReply, Error> {
    let map = read_record(bytes, MAX_JSON)?;
    let items = map
        .get("entries")
        .ok_or(Error::Missing("entries"))?
        .as_array()
        .ok_or(Error::Invalid("entries"))?;
    if items.len() > MAX_ENTRIES {
        return Err(Error::TooLarge);
    }
    let head = map
        .get("head")
        .ok_or(Error::Missing("head"))?
        .as_object()
        .ok_or(Error::Invalid("head"))?;
    let head = (number(head, "seq")?, array(head, "hash")?);
    let entries = items
        .iter()
        .map(|v| Entry::read(json::to_string(v).as_bytes()))
        .collect();
    Ok(EntriesReply { entries, head })
}

/// The reply's bytes from stored records (each one entry's JSON as
/// [`Entry::to_json`] wrote it) and the head.
#[must_use]
pub fn entries_reply(records: &[Vec<u8>], head: (u64, [u8; HASH])) -> Vec<u8> {
    let mut out = b"{\"entries\":[".to_vec();
    for (i, r) in records.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(r);
    }
    out.extend_from_slice(b"],\"head\":");
    out.extend(write(
        &larsal_model::json!({"seq": head.0, "hash": b64(&head.1)}),
    ));
    out.push(b'}');
    out
}

/// One group of `GET /v1/groups` (SHR-02.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupItem {
    /// The group.
    pub id: Id,
    /// Its kind.
    pub kind: Kind,
    /// The server's head `seq`.
    pub seq: u64,
}

/// `{"groups":[{"id","kind","seq"}]}`.
#[must_use]
pub fn group_list(groups: &[GroupItem]) -> Vec<u8> {
    let items: Vec<Value> = groups
        .iter()
        .map(|g| {
            larsal_model::json!({
                "id": g.id.to_string(),
                "kind": g.kind.as_str(),
                "seq": g.seq
            })
        })
        .collect();
    write(&larsal_model::json!({ "groups": items }))
}

/// Reads [`group_list`]'s record, refused whole (the lead's rulings (2) and
/// (3) for E18-S3, as SHR-02.9 refuses a whole reply for one bad entry):
/// more than [`MAX_ACCOUNT_GROUPS`] items, counted before any is read; an
/// item that does not read; or one id named twice.
///
/// # Errors
/// As [`read_record`]; [`Error::TooLarge`] for more than
/// [`MAX_ACCOUNT_GROUPS`] items; [`Error::Invalid`] for an item that does not
/// read or an id named twice.
pub fn read_group_list(bytes: &[u8]) -> Result<Vec<GroupItem>, Error> {
    let map = read_record(bytes, MAX_JSON)?;
    let items = map
        .get("groups")
        .ok_or(Error::Missing("groups"))?
        .as_array()
        .ok_or(Error::Invalid("groups"))?;
    if items.len() > MAX_ACCOUNT_GROUPS {
        return Err(Error::TooLarge);
    }
    let groups = items
        .iter()
        .map(|v| {
            let m = v.as_object().ok_or(Error::Invalid("groups"))?;
            Ok(GroupItem {
                id: id(m, "id")?,
                kind: Kind::parse(text(m, "kind")?).ok_or(Error::Invalid("kind"))?,
                seq: number(m, "seq")?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let mut seen = BTreeSet::new();
    if groups.iter().all(|g| seen.insert(g.id)) {
        Ok(groups)
    } else {
        Err(Error::Invalid("groups"))
    }
}

/// The reply of `POST /v1/groups`, `{"group_id","seq":1}`, and of `POST
/// …/entries`, `{"seq"}` (with no `group_id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Appended {
    /// The group, for a create.
    pub group_id: Option<Id>,
    /// The new head's `seq`.
    pub seq: u64,
}

impl Appended {
    /// The record's bytes.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        match self.group_id {
            Some(g) => write(&larsal_model::json!({"group_id": g.to_string(), "seq": self.seq})),
            None => write(&larsal_model::json!({"seq": self.seq})),
        }
    }

    /// Reads the record.
    ///
    /// # Errors
    /// As [`read_record`], or an invalid field.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let map = read_record(bytes, MAX_JSON)?;
        let group_id = match map.get("group_id") {
            None => None,
            Some(_) => Some(id(&map, "group_id")?),
        };
        Ok(Self {
            group_id,
            seq: number(&map, "seq")?,
        })
    }
}

#[cfg(test)]
mod tests;

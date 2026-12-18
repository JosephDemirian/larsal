//! Credential exchange's bridge (story E24-S5, INT-04.E24.12 to .21): what
//! Swift's exchange screens call. Rust holds every key, credential id and
//! user handle of an exchange in wiping memory, checks the user's password
//! for this exact export or import (APP-06.31's check, through the bridge's
//! own `verify`), re-reads the vault just before the OS call, and commits an
//! import through the vault's save.
//!
//! The one crossing (LD-220 row proposed by E24-S5): macOS 26's exchange API
//! takes each private key as Swift `Data` and hands one back. Protected bytes
//! therefore cross only one machine word at a time, by value
//! ([`ExchangeExport::word`], [`ExchangeImport::word`]): no UniFFI buffer, no
//! Swift array or string ever holds them. Swift writes the words straight
//! into the one buffer it passes to the OS, inside one function, and
//! overwrites that buffer after the call.

use crate::bridge_vaults::PlaceRow;
use crate::session::{self, LarsalError, Session};
use crate::views::{hex, parse_id};
use larsal_browser::Verified;
use larsal_core::exchange::{self, Excluded, Outgoing, Part, Plan, Refusal, Staged, Target};
use larsal_core::{health, refs};
use larsal_crypto::secret::SecretString;
use larsal_model::{Entry, Group, Uuid, Vault};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

/// A protected part of a passkey, as Swift names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ExchangePart {
    /// The credential id.
    CredentialId,
    /// The user handle.
    UserHandle,
    /// The private key, PKCS#8 DER.
    Key,
}

impl From<ExchangePart> for Part {
    fn from(p: ExchangePart) -> Self {
        match p {
            ExchangePart::CredentialId => Self::CredentialId,
            ExchangePart::UserHandle => Self::UserHandle,
            ExchangePart::Key => Self::Key,
        }
    }
}

/// One passkey as a review lists it: no secret, nothing the vault hides
/// (R4-2, LD-207).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ExchangeRow {
    /// The entry, 32 hex digits.
    pub entry: String,
    /// The entry's title as the list shows it: a hidden one as the mask.
    pub title: String,
    /// The RP ID as the Passkeys report shows it; a hidden one as the mask
    /// (R6-1).
    pub site: String,
    /// The passkey user name (INT-04.4), else the entry's, as the Passkeys
    /// report shows it; a hidden one as the mask.
    pub account: String,
    /// The entry's group path, " › " between names.
    pub place: String,
}

/// An export's review (frame `e24-s1-exchange-review`): what goes, what is
/// excluded and why (INT-04.E24.19, named before consent), and what stays.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ExportReview {
    /// Selected and eligible.
    pub ready: Vec<ExchangeRow>,
    /// Selected, registered as device-bound: excluded.
    pub device_bound: Vec<ExchangeRow>,
    /// Selected, not readable as CXF needs: excluded.
    pub not_exportable: Vec<ExchangeRow>,
    /// The vault's other live passkeys: never sent.
    pub not_selected: Vec<ExchangeRow>,
}

/// One staged passkey's public parts and the lengths of its protected ones.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ExchangeOutgoing {
    /// The entry, 32 hex digits: for Larsal's own use, never sent.
    pub entry: String,
    /// The CXF item's id: 16 fresh random bytes for this transfer (R4-2).
    pub item: Vec<u8>,
    /// The CXF item's title: the entry's, or "‹RP ID› (Passkey)" when the
    /// title is hidden (R4-2).
    pub title: String,
    /// The RP ID.
    pub site: String,
    /// The passkey user name.
    pub account: String,
    /// The display name.
    pub display: String,
    /// Bytes of the credential id.
    pub id_len: u32,
    /// Bytes of the user handle.
    pub handle_len: u32,
    /// Bytes of the key.
    pub key_len: u32,
}

/// An import's review (frame `e24-s1-exchange-duplicates`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportReview {
    /// New passkeys to add.
    pub new: u32,
    /// Exact duplicates: kept unchanged.
    pub duplicates: u32,
    /// Credentials of other kinds: not imported.
    pub others: u32,
    /// Passkeys with state Larsal cannot keep: not imported.
    pub unsupported: u32,
    /// R4-1: the RP IDs of the new passkeys whose account name stays only
    /// in the passkey (the browser save guard refuses it, MOD-08.28): their
    /// entry's user name is left empty. Named before the user confirms.
    pub held: Vec<String>,
}

impl From<ImportReview> for exchange::Review {
    fn from(r: ImportReview) -> Self {
        Self {
            new: r.new,
            duplicates: r.duplicates,
            others: r.others,
            unsupported: r.unsupported,
            held: len32(r.held.len()),
        }
    }
}

/// A saved import (frame `e24-s1-exchange-complete`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportDone {
    /// Passkeys added.
    pub imported: u32,
    /// Exact duplicates kept unchanged.
    pub duplicates: u32,
    /// The group's path, " › " between names.
    pub place: String,
    /// The first new passkey.
    pub first: Option<ExchangeRow>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A running exchange, by its session's address.
enum Running {
    Export(usize, u64, Weak<ExchangeExport>),
    Import(usize, Weak<ExchangeImport>),
}

/// INT-04.E24.21: every exchange still running, so that a lock ends it.
static RUNNING: Mutex<Vec<Running>> = Mutex::new(Vec::new());

/// APP-02.15 step 5 for a sheet that shows one vault's rows (E24-S5's
/// exchange sheet, E7-S5's Import Passkey sheet; Swift implements it): a
/// lock or a close of that vault, or a lock of every vault, ends the sheet
/// before the lock goes on, on the locking thread (on the main thread the
/// sheet is gone when the lock returns).
#[uniffi::export(with_foreign)]
pub trait VaultSheet: Send + Sync {
    /// The sheet's vault locked or closed: the sheet ends now.
    fn ended(&self);
}

/// A sheet's watch on its vault ([`Session::watch_sheet`]); dropped, it
/// ends.
#[derive(uniffi::Object)]
pub struct SheetWatch(Arc<dyn VaultSheet>);

/// Every sheet watch, by its session's address and its vault.
static SHEETS: Mutex<Vec<(usize, u64, Weak<SheetWatch>)>> = Mutex::new(Vec::new());

fn owner(s: &Session) -> usize {
    std::ptr::from_ref(s).addr()
}

/// A lock or a close of `vault` (`None`: of every vault) in `session`: its
/// exchanges end at once and what they hold is wiped (INT-04.E24.21). An
/// import not yet reviewed against a vault ends on any lock. Then each sheet
/// of that vault ends (APP-02.15 step 5), with no lock held, so a sheet may
/// call back in.
pub(crate) fn locked(session: &Session, vault: Option<u64>) {
    let me = owner(session);
    let hit = |of: Option<u64>| vault.is_none_or(|v| of.is_none_or(|o| o == v));
    lock(&RUNNING).retain(|r| match r {
        Running::Export(o, v, e) => match e.upgrade() {
            Some(e) if *o == me && hit(Some(*v)) => {
                e.finish();
                false
            }
            other => other.is_some(),
        },
        Running::Import(o, i) => match i.upgrade() {
            Some(i) if *o == me && hit(i.vault()) => {
                i.cancel();
                false
            }
            other => other.is_some(),
        },
    });
    let mut ended = Vec::new();
    lock(&SHEETS).retain(|(o, v, w)| match w.upgrade() {
        Some(w) if *o == me && hit(Some(*v)) => {
            ended.push(w);
            false
        }
        other => other.is_some(),
    });
    for watch in ended {
        watch.0.ended();
    }
}

/// INT-04.E24.25's fixed words for an import; the reason's name goes to
/// tests only.
fn refused(_why: Refusal) -> LarsalError {
    LarsalError::Refused(Refusal::IMPORT.to_owned())
}

/// INT-04.E24.25's fixed words for an export, refused before the custody
/// boundary: never the import's words.
fn refused_export(_why: Refusal) -> LarsalError {
    LarsalError::Refused(Refusal::EXPORT.to_owned())
}

/// The path of group `id`: the root's name, then each name below it.
fn group_path(v: &Vault, id: Uuid) -> Option<String> {
    fn walk(g: &Group, id: Uuid, names: &mut Vec<String>) -> bool {
        names.push(g.name.clone());
        if g.uuid == id || g.groups.iter().any(|c| walk(c, id, names)) {
            return true;
        }
        names.pop();
        false
    }
    let mut names = Vec::new();
    walk(&v.root, id, &mut names).then(|| names.join(" › "))
}

/// The path of the group holding entry `id`.
fn entry_place(v: &Vault, id: Uuid) -> String {
    let mut stack = vec![&v.root];
    while let Some(g) = stack.pop() {
        if g.entries.iter().any(|e| e.uuid == id) {
            return group_path(v, g.uuid).unwrap_or_default();
        }
        stack.extend(g.groups.iter());
    }
    String::new()
}

/// A review row as the vault's lists show it (R4-2, LD-207): the title by
/// the list's own rule (larsal-core `health::shown_title`), the site and
/// the account by the Passkeys report's (`views::plain` of the relying
/// party, R6-1; `views::passkey_user`: INT-04.4's name, else the entry's
/// user name), and a stored site or account that rule hides as the mask
/// (`refs::MASK`).
fn row(v: &Vault, e: &Entry, r: &exchange::Row) -> ExchangeRow {
    let flag = v.meta.memory_protection.for_field("Title");
    let masked = |shown: String, stored: &str| {
        if shown.is_empty() && !stored.is_empty() {
            refs::MASK.to_owned()
        } else {
            shown
        }
    };
    let stored = if r.user.is_empty() {
        e.value("UserName")
    } else {
        r.user.as_str()
    };
    ExchangeRow {
        entry: hex(r.entry),
        title: health::shown_title(e, flag).to_owned(),
        site: masked(
            crate::views::plain(e, "KPEX_PASSKEY_RELYING_PARTY"),
            r.rp.as_str(),
        ),
        account: masked(crate::views::passkey_user(v, e), stored),
        place: entry_place(v, r.entry),
    }
}

/// The live entries of `v` by id, for [`row`].
fn by_id(v: &Vault) -> std::collections::HashMap<Uuid, &Entry> {
    crate::views::live(v)
        .into_iter()
        .map(|e| (e.uuid, e))
        .collect()
}

fn len32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// APP-06.31's check of `password` for vault `vault`: `Ok` on a match.
fn check(s: &Session, vault: u64, password: String) -> Result<(), LarsalError> {
    let me = s.me.upgrade().ok_or(LarsalError::Locked)?;
    let password = SecretString::new(password);
    match crate::bridge_vaults::verify_user(&me, vault, &password) {
        Verified::Match => Ok(()),
        Verified::Wrong => Err(LarsalError::Refused(
            "Wrong password, key file or security key. Check them and try again.".into(),
        )),
        Verified::Problem(text) => Err(LarsalError::Refused(text)),
        Verified::Cannot => Err(LarsalError::NotAvailable),
    }
}

/// Where an export is.
enum ExportStep {
    /// Reviewed; not verified.
    Reviewed,
    /// Verified for exactly this review.
    Verified,
    /// Read again from the vault just before the OS call.
    Staged(Vec<Outgoing>),
    /// Handed over, cancelled or refused: nothing is held.
    Over,
}

/// One export (INT-04.E24.14, .19 to .21): its review, its verification
/// and, between [`ExchangeExport::stage`] and [`ExchangeExport::finish`], the
/// passkeys in wiping memory.
#[derive(uniffi::Object)]
pub struct ExchangeExport {
    session: Arc<Session>,
    vault: u64,
    plan: Plan,
    review: ExportReview,
    step: Mutex<ExportStep>,
}

#[uniffi::export]
impl ExchangeExport {
    /// The review the user confirms (no secret).
    pub fn review(&self) -> ExportReview {
        self.review.clone()
    }

    /// The fresh verification for this exact export (INT-04.E24.14): the
    /// typed password, checked as APP-06.31 checks it.
    ///
    /// # Errors
    /// `Refused` with M06-06 or a key's message; `NotAvailable` when no
    /// check can run; `Refused` after the export ended.
    pub fn verify(&self, password: String) -> Result<(), LarsalError> {
        if !matches!(*lock(&self.step), ExportStep::Reviewed) {
            return Err(refused_export(Refusal::Changed));
        }
        check(&self.session, self.vault, password)?;
        let mut step = lock(&self.step);
        if matches!(*step, ExportStep::Reviewed) {
            *step = ExportStep::Verified;
        }
        Ok(())
    }

    /// Just before the OS call: the reviewed passkeys read from the vault
    /// again, only when the selection and every entry are as reviewed
    /// (INT-04.E24.14, .21). The public parts and lengths come back; the
    /// protected parts stay here for [`ExchangeExport::word`].
    ///
    /// # Errors
    /// `Refused` when not verified, when anything changed (a new review is
    /// needed) or after the export ended; `Locked`.
    pub fn stage(&self) -> Result<Vec<ExchangeOutgoing>, LarsalError> {
        let mut step = lock(&self.step);
        if !matches!(*step, ExportStep::Verified) {
            *step = ExportStep::Over;
            return Err(refused_export(Refusal::Changed));
        }
        let staged = self.session.with_vault(self.vault, |v| {
            exchange::stage(v, &self.plan).map_err(refused_export)
        });
        let staged = match staged {
            Ok(s) => s,
            Err(e) => {
                *step = ExportStep::Over;
                return Err(e);
            }
        };
        let out = staged
            .iter()
            .map(|o| ExchangeOutgoing {
                entry: hex(o.entry),
                item: o.item.to_vec(),
                title: o.title.clone(),
                site: o.rp.clone(),
                account: o.user.clone(),
                display: o.display.clone(),
                id_len: len32(o.part(Part::CredentialId).len()),
                handle_len: len32(o.part(Part::UserHandle).len()),
                key_len: len32(o.part(Part::Key).len()),
            })
            .collect();
        *step = ExportStep::Staged(staged);
        Ok(out)
    }

    /// Word `at` (bytes `8 × at` to `8 × at + 7`, little-endian; past the end
    /// zero) of passkey `index`'s protected `part`, by value.
    ///
    /// # Errors
    /// `Refused` when nothing is staged or `index` or `at` is out of range.
    pub fn word(&self, index: u32, part: ExchangePart, at: u32) -> Result<u64, LarsalError> {
        let step = lock(&self.step);
        let ExportStep::Staged(staged) = &*step else {
            return Err(refused_export(Refusal::Changed));
        };
        let bytes = usize::try_from(index)
            .ok()
            .and_then(|i| staged.get(i))
            .map(|o| o.part(part.into()))
            .ok_or_else(|| refused_export(Refusal::NotListed))?;
        let start = usize::try_from(at)
            .ok()
            .and_then(|a| a.checked_mul(8))
            .filter(|s| *s < bytes.len())
            .ok_or_else(|| refused_export(Refusal::NotListed))?;
        let mut word = [0u8; 8];
        let end = start.saturating_add(8).min(bytes.len());
        if let (Some(dst), Some(src)) = (word.get_mut(..end - start), bytes.get(start..end)) {
            dst.copy_from_slice(src);
        }
        let out = u64::from_le_bytes(word);
        word.fill(0);
        Ok(out)
    }

    /// The OS call returned, failed or was cancelled, or Larsal locked: the
    /// staged passkeys are wiped now and the export ends (INT-04.E24.21).
    /// Nothing in the vault changes (no source deletion, INT-04.E24.19).
    pub fn finish(&self) {
        *lock(&self.step) = ExportStep::Over;
    }
}

/// Where an import is.
enum ImportStep {
    /// Being fed.
    Reading(exchange::Reader),
    /// Fed and checked.
    Staged(Staged),
    /// Reviewed against `vault` at `version`.
    Reviewed {
        staged: Staged,
        vault: u64,
        epoch: u64,
        version: u64,
        review: exchange::Review,
    },
    /// Verified for exactly that review.
    Verified {
        staged: Staged,
        vault: u64,
        epoch: u64,
        version: u64,
        review: exchange::Review,
    },
    /// R4-9 (b): a step's work runs with no lock held (the key checks of
    /// finish, a review, a commit); Cancel or a lock meanwhile ends the
    /// import, and what the step made is wiped when it returns.
    Checking,
    /// Refused, saved or cancelled: nothing is held.
    Over(Option<Refusal>),
}

/// One import (INT-04.E24.15 to .18): the exchange as the OS adapter feeds
/// it, checked in Rust, reviewed, verified and committed through the save.
#[derive(uniffi::Object)]
pub struct ExchangeImport {
    session: Arc<Session>,
    step: Mutex<ImportStep>,
    /// Tests only (R4-9 (b)): the slow stage. A step's work waits here, with
    /// no lock held, until the test lets it go.
    #[cfg(test)]
    gate: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl ExchangeImport {
    /// Where a step's work may be held by a test (R4-9 (b)); nothing
    /// outside tests.
    fn slow(&self) {
        #[cfg(test)]
        {
            let gate = lock(&self.gate).take();
            if let Some(gate) = gate {
                let _ = gate.recv();
            }
        }
    }

    /// One reader call; the first refusal ends the import.
    fn feed(
        &self,
        f: impl FnOnce(&mut exchange::Reader) -> Result<(), Refusal>,
    ) -> Result<(), LarsalError> {
        let mut step = lock(&self.step);
        let ImportStep::Reading(reader) = &mut *step else {
            return Err(refused(Refusal::Malformed));
        };
        match f(reader) {
            Ok(()) => Ok(()),
            Err(why) => {
                *step = ImportStep::Over(Some(why));
                Err(refused(why))
            }
        }
    }

    /// The vault it was reviewed against, if any.
    fn vault(&self) -> Option<u64> {
        match &*lock(&self.step) {
            ImportStep::Reviewed { vault, .. } | ImportStep::Verified { vault, .. } => Some(*vault),
            _ => None,
        }
    }
}

#[uniffi::export]
impl ExchangeImport {
    /// A level begins.
    ///
    /// # Errors
    /// `Refused` with INT-04.E24.25's words.
    pub fn open(&self) -> Result<(), LarsalError> {
        self.feed(exchange::Reader::open)
    }

    /// The level ends.
    ///
    /// # Errors
    /// As [`ExchangeImport::open`].
    pub fn close(&self) -> Result<(), LarsalError> {
        self.feed(exchange::Reader::close)
    }

    /// A credential of another kind.
    ///
    /// # Errors
    /// As [`ExchangeImport::open`].
    pub fn other(&self) -> Result<(), LarsalError> {
        self.feed(exchange::Reader::other)
    }

    /// A passkey begins, with its public texts.
    ///
    /// # Errors
    /// As [`ExchangeImport::open`].
    pub fn passkey(&self, site: String, user: String, display: String) -> Result<(), LarsalError> {
        self.feed(|r| r.passkey(&site, &user, &display))
    }

    /// The passkey carries state Larsal cannot keep.
    ///
    /// # Errors
    /// As [`ExchangeImport::open`].
    pub fn unsupported(&self) -> Result<(), LarsalError> {
        self.feed(exchange::Reader::unsupported)
    }

    /// A protected value of `len` bytes begins; its caps are checked before
    /// anything is allocated (INT-04.E24.16).
    ///
    /// # Errors
    /// As [`ExchangeImport::open`].
    pub fn value(&self, part: ExchangePart, len: u64) -> Result<(), LarsalError> {
        self.feed(|r| r.value(part.into(), len))
    }

    /// The next 8 bytes of the value, little-endian, by value.
    ///
    /// # Errors
    /// As [`ExchangeImport::open`].
    pub fn word(&self, word: u64) -> Result<(), LarsalError> {
        self.feed(|r| r.word(word))
    }

    /// The end of the exchange: every passkey is checked; one that fails
    /// refuses the batch (INT-04.E24.15, .16).
    ///
    /// # Errors
    /// As [`ExchangeImport::open`].
    pub fn finish(&self) -> Result<(), LarsalError> {
        let reader = {
            let mut step = lock(&self.step);
            match core::mem::replace(&mut *step, ImportStep::Checking) {
                ImportStep::Reading(reader) => reader,
                other => {
                    *step = other;
                    return Err(refused(Refusal::Malformed));
                }
            }
        };
        // R4-9 (b): the key checks run with no lock held.
        self.slow();
        let checked = reader.finish();
        let mut step = lock(&self.step);
        if !matches!(*step, ImportStep::Checking) {
            // Cancelled or locked meanwhile: the staged keys are wiped here.
            drop(checked);
            return Err(refused(Refusal::Changed));
        }
        match checked {
            Ok(staged) => {
                *step = ImportStep::Staged(staged);
                Ok(())
            }
            Err(why) => {
                *step = ImportStep::Over(Some(why));
                Err(refused(why))
            }
        }
    }

    /// The review against vault `vault`, the importer's choice
    /// (INT-04.E24.14, .17). Choosing another vault reviews again.
    ///
    /// # Errors
    /// `Refused` for a conflict (the import ends) or out of order;
    /// `UnknownVault`, `Locked`.
    pub fn review(&self, vault: u64) -> Result<ImportReview, LarsalError> {
        let staged = {
            let mut step = lock(&self.step);
            match core::mem::replace(&mut *step, ImportStep::Checking) {
                ImportStep::Staged(s)
                | ImportStep::Reviewed { staged: s, .. }
                | ImportStep::Verified { staged: s, .. } => s,
                other => {
                    *step = other;
                    return Err(refused(Refusal::Malformed));
                }
            }
        };
        let looked = self.session.with_share(vault, |slot| {
            let v = slot.vault.as_deref().ok_or(LarsalError::Locked)?;
            let review = staged.review_held(v, crate::views::now());
            Ok::<_, LarsalError>((review, slot.epoch, *slot.version))
        });
        let mut step = lock(&self.step);
        if !matches!(*step, ImportStep::Checking) {
            // Cancelled or locked meanwhile: the staged keys are wiped here.
            drop(staged);
            return Err(refused(Refusal::Changed));
        }
        match looked {
            Ok(Ok((Ok((review, held)), epoch, version))) => {
                *step = ImportStep::Reviewed {
                    staged,
                    vault,
                    epoch,
                    version,
                    review,
                };
                Ok(ImportReview {
                    new: review.new,
                    duplicates: review.duplicates,
                    others: review.others,
                    unsupported: review.unsupported,
                    held,
                })
            }
            Ok(Ok((Err(why), _, _))) => {
                *step = ImportStep::Over(Some(why));
                Err(refused(why))
            }
            Ok(Err(e)) | Err(e) => {
                *step = ImportStep::Staged(staged);
                Err(e)
            }
        }
    }

    /// The fresh verification for this exact import (INT-04.E24.14).
    ///
    /// # Errors
    /// As [`ExchangeExport::verify`]; `Refused` when not reviewed.
    pub fn verify(&self, password: String) -> Result<(), LarsalError> {
        let vault = match &*lock(&self.step) {
            ImportStep::Reviewed { vault, .. } => *vault,
            _ => return Err(refused(Refusal::Changed)),
        };
        check(&self.session, vault, password)?;
        let mut step = lock(&self.step);
        *step = match core::mem::replace(&mut *step, ImportStep::Over(None)) {
            ImportStep::Reviewed {
                staged,
                vault,
                epoch,
                version,
                review,
            } => ImportStep::Verified {
                staged,
                vault,
                epoch,
                version,
                review,
            },
            other => other,
        };
        Ok(())
    }

    /// INT-04.E24.18: every new passkey into the reviewed vault at `group`
    /// (`None`: "Imported Passkeys" at the root), then the vault's save.
    /// Only a vault that did not change since the review takes it
    /// (INT-04.E24.17: a change restarts the review); a refused or failed
    /// save leaves the vault as it was and reports no success.
    ///
    /// # Errors
    /// `Refused` with INT-04.E24.25's words (the import ends), or with the
    /// save's reason; `Locked`, `UnknownGroup`.
    pub fn commit(&self, group: Option<String>) -> Result<ImportDone, LarsalError> {
        let target = match group {
            Some(g) => Target::Group(parse_id(&g, LarsalError::UnknownGroup)?),
            None => Target::Imported,
        };
        let (staged, vault, epoch, version, review) = {
            let mut step = lock(&self.step);
            let ImportStep::Verified {
                staged,
                vault,
                epoch,
                version,
                review,
            } = core::mem::replace(&mut *step, ImportStep::Over(None))
            else {
                return Err(refused(Refusal::Changed));
            };
            *step = ImportStep::Checking;
            (staged, vault, epoch, version, review)
        };
        let over = |why: Refusal| *lock(&self.step) = ImportStep::Over(Some(why));
        // R4-9 (b): the commit's checks run on a copy of the vault with no
        // lock held; the copy goes in only when neither the vault (its lock
        // count, its version) nor this import (Cancel, a lock) changed.
        let copy = self.session.with_share(vault, |slot| {
            let v = slot.vault.as_deref().ok_or(LarsalError::Locked)?;
            if slot.epoch != epoch || *slot.version != version {
                return Err(refused(Refusal::Changed));
            }
            Ok(v.duplicate())
        });
        let mut copy = match copy {
            Ok(Ok(copy)) => copy,
            Ok(Err(e)) | Err(e) => {
                over(Refusal::Changed);
                return Err(e);
            }
        };
        let made = !copy
            .root
            .groups
            .iter()
            .any(|g| g.name == larsal_core::import::passkey::IMPORTED);
        self.slow();
        let done = staged.commit(&mut copy, target, review, crate::views::now());
        drop(staged);
        let done = match done {
            Ok(done) => done,
            Err(why) => {
                over(why);
                return Err(refused(why));
            }
        };
        let committed = self.session.with_share(vault, |slot| {
            let v = slot.vault.ok_or(LarsalError::Locked)?;
            let mut step = lock(&self.step);
            if !matches!(*step, ImportStep::Checking)
                || slot.epoch != epoch
                || *slot.version != version
            {
                return Err(refused(Refusal::Changed));
            }
            *step = ImportStep::Over(None);
            drop(step);
            if done.entries.is_empty() {
                // Only exact duplicates: nothing changed, nothing to save.
                return Ok((false, None, String::new()));
            }
            *v = copy;
            *slot.version = slot.version.wrapping_add(1);
            slot.edit.changes = slot.edit.changes.saturating_add(1);
            for id in &done.entries {
                slot.rated.forget(*id);
            }
            let first = done.entries.first().and_then(|id| {
                let e = crate::views::live(v).into_iter().find(|e| e.uuid == *id)?;
                exchange::plan(v, &[*id])
                    .ok()
                    .and_then(|p| {
                        p.ready
                            .into_iter()
                            .chain(p.excluded.into_iter().map(|(r, _)| r))
                            .next()
                    })
                    .map(|r| row(v, e, &r))
            });
            let place = group_path(v, done.group).unwrap_or_default();
            Ok((made && target == Target::Imported, first, place))
        });
        let (made, first, place) = match committed {
            Ok(Ok(out)) => out,
            Ok(Err(e)) | Err(e) => {
                over(Refusal::Changed);
                return Err(e);
            }
        };
        if done.entries.is_empty() {
            return Ok(ImportDone {
                imported: 0,
                duplicates: done.review.duplicates,
                place,
                first,
            });
        }
        // INT-04.E24.18: complete only when saved.
        let status = self.session.save(vault);
        let saved = matches!(&status, Ok(s) if s.failure.is_none() && s.on_disk.is_none() && !s.format_notice);
        if !saved {
            let _ = self.session.with_share(vault, |slot| {
                if let Some(v) = slot.vault {
                    undo(v, &done, made);
                    slot.edit.changes = slot.edit.changes.saturating_sub(1);
                    *slot.version = slot.version.wrapping_add(1);
                }
            });
            session::changed();
            let reason = status?
                .failure
                .unwrap_or_else(|| "The vault was not saved.".into());
            return Err(LarsalError::Refused(format!(
                "{} {reason}",
                Refusal::IMPORT
            )));
        }
        session::changed();
        Ok(ImportDone {
            imported: len32(done.entries.len()),
            duplicates: done.review.duplicates,
            place,
            first,
        })
    }

    /// Cancel, a lock or a late callback: everything held is wiped and the
    /// import ends; the vault does not change.
    pub fn cancel(&self) {
        *lock(&self.step) = ImportStep::Over(None);
    }

    /// Tests only: the name of the refusal that ended the import.
    pub fn refusal(&self) -> Option<String> {
        match &*lock(&self.step) {
            ImportStep::Over(Some(why)) => Some(why.name().to_owned()),
            _ => None,
        }
    }
}

/// A save that failed: the import's entries go, and the group it made.
/// They were never in a saved file, so no deleted-object record is kept.
fn undo(v: &mut Vault, done: &exchange::Done, made: bool) {
    fn walk(g: &mut Group, done: &exchange::Done) {
        if g.uuid == done.group {
            g.entries.retain(|e| !done.entries.contains(&e.uuid));
        }
        for c in &mut g.groups {
            walk(c, done);
        }
    }
    walk(&mut v.root, done);
    if made {
        v.root
            .groups
            .retain(|g| !(g.uuid == done.group && g.entries.is_empty() && g.groups.is_empty()));
    }
}

#[uniffi::export]
impl Session {
    /// An export of `selected` (entry ids) from vault `vault`: the review
    /// (INT-04.E24.14, .19). Ids that are not live passkey entries refuse it.
    ///
    /// # Errors
    /// `Refused` with INT-04.E24.25's words for an id not listed;
    /// `UnknownEntry`, `UnknownVault`, `Locked`.
    pub fn passkey_export(
        &self,
        vault: u64,
        selected: Vec<String>,
    ) -> Result<Arc<ExchangeExport>, LarsalError> {
        let me = self.me.upgrade().ok_or(LarsalError::Locked)?;
        let ids = selected
            .iter()
            .map(|s| parse_id(s, LarsalError::UnknownEntry))
            .collect::<Result<Vec<_>, _>>()?;
        let (plan, review) = self.with_vault(vault, |v| {
            let plan = exchange::plan(v, &ids).map_err(refused_export)?;
            let live = by_id(v);
            let shown = |r: &exchange::Row| {
                live.get(&r.entry)
                    .map(|e| row(v, e, r))
                    .ok_or(LarsalError::UnknownEntry)
            };
            let rows = |want: Excluded| {
                plan.excluded
                    .iter()
                    .filter(|(_, why)| *why == want)
                    .map(|(r, _)| shown(r))
                    .collect::<Result<Vec<_>, _>>()
            };
            let review = ExportReview {
                ready: plan.ready.iter().map(shown).collect::<Result<_, _>>()?,
                device_bound: rows(Excluded::DeviceBound)?,
                not_exportable: rows(Excluded::NotExportable)?,
                not_selected: plan
                    .not_selected
                    .iter()
                    .map(shown)
                    .collect::<Result<_, _>>()?,
            };
            Ok((plan, review))
        })?;
        let export = Arc::new(ExchangeExport {
            session: me,
            vault,
            plan,
            review,
            step: Mutex::new(ExportStep::Reviewed),
        });
        lock(&RUNNING).push(Running::Export(owner(self), vault, Arc::downgrade(&export)));
        Ok(export)
    }

    /// An import of an exchange of CXF version `version` (INT-04.E24.12:
    /// only "1.0"), for the OS adapter to feed.
    ///
    /// # Errors
    /// `Refused` with INT-04.E24.25's words for another version; `Locked`.
    pub fn passkey_import(&self, version: String) -> Result<Arc<ExchangeImport>, LarsalError> {
        let me = self.me.upgrade().ok_or(LarsalError::Locked)?;
        let reader = exchange::Reader::new(&version).map_err(refused)?;
        let import = Arc::new(ExchangeImport {
            session: me,
            step: Mutex::new(ImportStep::Reading(reader)),
            #[cfg(test)]
            gate: Mutex::new(None),
        });
        lock(&RUNNING).push(Running::Import(owner(self), Arc::downgrade(&import)));
        Ok(import)
    }

    /// The import's "Save in" list (INT-04.E24.14): first "Imported
    /// Passkeys" at the root (id empty; made when missing), then every
    /// group outside the recycle bin by path.
    ///
    /// # Errors
    /// `UnknownVault`, `Locked`.
    pub fn exchange_places(&self, vault: u64) -> Result<Vec<PlaceRow>, LarsalError> {
        self.with_vault(vault, |v| {
            let bin = v.meta.recycle_bin;
            let imported = larsal_core::import::passkey::IMPORTED;
            let mut out = vec![PlaceRow {
                id: String::new(),
                name: format!("{} › {imported}", v.root.name),
            }];
            let mut stack = vec![(&v.root, v.root.name.clone())];
            while let Some((g, path)) = stack.pop() {
                if Some(g.uuid) == bin {
                    continue;
                }
                for c in g.groups.iter().rev() {
                    stack.push((c, format!("{path} › {}", c.name)));
                }
                let is_default =
                    g.name == imported && v.root.groups.iter().any(|r| r.uuid == g.uuid);
                if !is_default {
                    out.push(PlaceRow {
                        id: hex(g.uuid),
                        name: path,
                    });
                }
            }
            Ok(out)
        })
    }

    /// APP-02.15 step 5: `sheet` ends when vault `vault` locks or closes,
    /// or on a lock of every vault, while Swift holds the watch.
    pub fn watch_sheet(&self, vault: u64, sheet: Arc<dyn VaultSheet>) -> Arc<SheetWatch> {
        let watch = Arc::new(SheetWatch(sheet));
        let mut sheets = lock(&SHEETS);
        sheets.retain(|(_, _, w)| w.strong_count() > 0);
        sheets.push((owner(self), vault, Arc::downgrade(&watch)));
        watch
    }

    /// Tests only (E24-S5 R2-1): the browser bridge's `passkey.get` for
    /// entry `entry` of vault `vault`, through the vault side the
    /// extension's requests reach (`bridge_vaults::handler`'s): `request`
    /// holds the page's `origin` and `public_key` (WebAuthn's request
    /// options); the browser's association is stored first, as Connect
    /// stores it; the verify panel's Confirm types `password` on a dialog
    /// line of the seam's own, so no window sees it. The reply as JSON: the
    /// assertion (the credential the page gets), no key; a WebAuthn error
    /// is a refusal. Only in a debug core with `test-seams`, in a
    /// launch a test started; else `NotAvailable`.
    ///
    /// # Errors
    /// `NotAvailable` outside such a launch; `Refused` with the bridge's
    /// error number; `UnknownVault`, `Locked`, `UnknownEntry`.
    pub fn exchange_test_sign_in(
        &self,
        vault: u64,
        entry: String,
        request: String,
        password: String,
    ) -> Result<String, LarsalError> {
        #[cfg(feature = "test-seams")]
        if crate::instance::started_by_test() {
            return sign_in_seam(self, vault, &entry, &request, password);
        }
        let _ = (vault, entry, request, password);
        Err(LarsalError::NotAvailable)
    }
}

/// [`Session::exchange_test_sign_in`]'s work: debug cores with `test-seams`
/// and Rust's own tests only.
#[cfg(any(test, feature = "test-seams"))]
fn sign_in_seam(
    s: &Session,
    vault: u64,
    entry: &str,
    request: &str,
    password: String,
) -> Result<String, LarsalError> {
    use larsal_browser::{Answer, Live, Prompts, Question, Request, Typed};
    use larsal_model::json::{self, Map, Value};
    use std::sync::atomic::{AtomicBool, Ordering};
    // A demo identification key (public).
    const KEY: [u8; 32] = [0x5A; 32];
    let me = s.me.upgrade().ok_or(LarsalError::Locked)?;
    let id = parse_id(entry, LarsalError::UnknownEntry)?;
    let bad = || LarsalError::Refused("The seam's request is not a JSON object.".into());
    let Ok(Value::Object(mut content)) = json::from_slice(request.as_bytes()) else {
        return Err(bad());
    };
    let now = crate::views::now();
    let vid = s.with_edit(vault, |v, _, _, _| {
        let key = larsal_crypto::base64::encode(larsal_crypto::base64::Form::Padded, &KEY);
        let created = larsal_browser::iso(now);
        larsal_core::settings::add_association(v, "Demo browser", &key, &created, now);
        Ok(larsal_browser::vault_id(v))
    })?;
    let mut place = Map::new();
    place.insert("vault".into(), vid.as_str().into());
    place.insert("id".into(), larsal_browser::entry_id(id).as_str().into());
    content.insert("entry".into(), Value::Object(place));
    content.insert("type".into(), "passkey.get".into());
    content.insert("req".into(), 1u64.into());
    let text = json::to_string(&Value::Object(content));
    let Ok((Value::Object(content), secrets)) =
        json::from_slice_secret(text.as_bytes(), &["password"])
    else {
        return Err(bad());
    };
    let line = Arc::new(Prompts::new(
        Arc::new(std::time::Instant::now),
        Box::new(|| {}),
    ));
    let side = crate::bridge_vaults::handler_on(Arc::downgrade(&me), Arc::clone(&line));
    // The screen: the verify panel's Confirm once, from a thread of its own;
    // any other dialog, or the panel again, is denied.
    let typed = Typed::new(SecretString::new(password));
    let stop = Arc::new(AtomicBool::new(false));
    let screen = {
        let (line, stop) = (Arc::clone(&line), Arc::clone(&stop));
        std::thread::spawn(move || {
            let mut answered = false;
            while !stop.load(Ordering::SeqCst) {
                match line.current() {
                    Some((_, Question::Verify(v))) if v.busy => {}
                    Some((n, Question::Verify(v))) if !answered && v.error.is_none() => {
                        answered = line.answer(n, Answer::Password(typed.clone()));
                    }
                    Some((n, _)) => {
                        line.answer(n, Answer::Deny { remember: false });
                    }
                    None => {}
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        })
    };
    let reply = side.handle(&Request {
        kind: "passkey.get",
        content: &content,
        secrets: &secrets,
        browser: "Chrome",
        identity: Some(&KEY),
        session: &Live::default(),
        keys: (&[1; 32], &[2; 32]),
    });
    stop.store(true, Ordering::SeqCst);
    let _ = screen.join();
    // The assertion alone; a WebAuthn error the page would get is a refusal.
    match reply.map(|mut m| m.remove("response")) {
        Ok(Some(Value::Object(c))) if !c.contains_key("errorCode") => {
            Ok(json::to_string(&Value::Object(c)))
        }
        Ok(other) => Err(LarsalError::Refused(format!(
            "The bridge answered {}.",
            other.map_or_else(String::new, |v| json::to_string(&v))
        ))),
        Err(n) => Err(LarsalError::Refused(format!(
            "The bridge answered error {n}."
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::UnlockResult;
    use crate::test_dir::TempDir;
    use larsal_crypto::base64::{self, Form};
    use larsal_crypto::sign::{PasskeyAlg, PasskeyKey};
    use std::path::{Path, PathBuf};

    const PASS: &str = "demo-pass-1";

    /// A copy of the demo vault "password-only" (testdata/README.md),
    /// opened in `s` and unlocked; it has a reference header, so the verify
    /// check runs. A version 3 file: its first save waits for APP-05.32's
    /// notice.
    fn open_in(s: &Session, tag: &str) -> (u64, TempDir, PathBuf) {
        let folder = TempDir::new(&format!("exchange-{tag}"));
        let path = folder.join("password-only.larsalvault");
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/password-only.larsalvault"),
            &path,
        )
        .unwrap();
        let v = s.open(path.to_string_lossy().into_owned()).unwrap();
        assert_eq!(
            s.unlock(v, Some(PASS.into()), None).unwrap(),
            UnlockResult::Unlocked
        );
        (v, folder, path)
    }

    /// [`open_in`] a new session, with the format notice confirmed by the
    /// user (an import then saves; without it the import refuses, as a
    /// failed save does).
    fn unlocked(tag: &str) -> (Arc<Session>, u64, TempDir, PathBuf) {
        let s = Session::new();
        let (v, folder, path) = open_in(&s, tag);
        s.confirm_format_notice(v).unwrap();
        (s, v, folder, path)
    }

    fn der(key: &PasskeyKey) -> Vec<u8> {
        let pem = key.to_pem().unwrap();
        let body: String = pem
            .expose()
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        base64::decode(Form::Padded, &body).unwrap()
    }

    /// The OS adapter's feed of one passkey, word by word.
    fn feed(imp: &ExchangeImport, site: &str, id: &[u8], handle: &[u8], key: &[u8]) {
        imp.open().unwrap();
        imp.passkey(site.into(), "alex".into(), "Alex Demo".into())
            .unwrap();
        for (part, bytes) in [
            (ExchangePart::CredentialId, id),
            (ExchangePart::UserHandle, handle),
            (ExchangePart::Key, key),
        ] {
            imp.value(part, bytes.len() as u64).unwrap();
            for chunk in bytes.chunks(8) {
                let mut w = [0u8; 8];
                w[..chunk.len()].copy_from_slice(chunk);
                imp.word(u64::from_le_bytes(w)).unwrap();
            }
        }
        imp.close().unwrap();
    }

    fn unsaved(s: &Session, v: u64) -> u32 {
        s.save_status(v).unwrap().changes
    }

    fn entries(s: &Session, v: u64) -> usize {
        s.with_vault(v, |vault| Ok(vault.root.all_entries().count()))
            .unwrap()
    }

    /// INT-04.E24.14, .16 and .18 through the bridge: fed word by word,
    /// reviewed, a wrong password refused, verified, committed and saved;
    /// a fresh session reading the file finds the passkey (complete only
    /// when saved). Its key is the other provider's.
    #[test]
    fn e24_18_import_verifies_commits_and_saves_before_success() {
        let (s, v, _folder, path) = unlocked("import");
        let theirs = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "site-a.test", &[7; 20], b"handle-7", &der(&theirs));
        imp.finish().unwrap();
        let review = imp.review(v).unwrap();
        assert_eq!(
            review,
            ImportReview {
                new: 1,
                duplicates: 0,
                others: 0,
                unsupported: 0,
                held: Vec::new()
            }
        );
        assert!(
            matches!(imp.commit(None), Err(LarsalError::Refused(_))),
            "no commit before the verification"
        );
        // The refused commit ended that import: a new one.
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "site-a.test", &[7; 20], b"handle-7", &der(&theirs));
        imp.finish().unwrap();
        imp.review(v).unwrap();
        assert_eq!(
            imp.verify("wrong".into()),
            Err(LarsalError::Refused(
                "Wrong password, key file or security key. Check them and try again.".into()
            ))
        );
        imp.verify(PASS.into()).unwrap();
        let before = std::fs::read(&path).unwrap();
        let n = entries(&s, v);
        let done = imp.commit(None).unwrap();
        assert_eq!(done.imported, 1);
        let root = s.with_vault(v, |x| Ok(x.root.name.clone())).unwrap();
        assert_eq!(done.place, format!("{root} › Imported Passkeys"));
        assert_eq!(
            done.first
                .as_ref()
                .map(|r| (r.site.as_str(), r.account.as_str())),
            Some(("site-a.test", "alex"))
        );
        assert_eq!(entries(&s, v), n + 1);
        assert_eq!(unsaved(&s, v), 0, "saved");
        assert_ne!(std::fs::read(&path).unwrap(), before, "written");
        // A fresh session reads the passkey from the file.
        let again = Session::new();
        let w = again.open(path.to_string_lossy().into_owned()).unwrap();
        again.unlock(w, Some(PASS.into()), None).unwrap();
        let key = again
            .with_vault(w, |x| {
                Ok(x.root
                    .all_entries()
                    .find(|e| e.value("KPEX_PASSKEY_RELYING_PARTY") == "site-a.test")
                    .map(|e| e.value("KPEX_PASSKEY_PRIVATE_KEY_PEM").to_owned()))
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            PasskeyKey::from_pem(&key).unwrap().cose_public().unwrap(),
            theirs.cose_public().unwrap(),
            "the other provider's key, unchanged"
        );
        // A second import of the same passkey is an exact duplicate.
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "site-a.test", &[7; 20], b"handle-7", &der(&theirs));
        imp.finish().unwrap();
        assert_eq!(imp.review(v).unwrap().duplicates, 1);
    }

    /// INT-04.E24.18 (E24-P18): a save that fails keeps nothing and reports
    /// no success; the vault is as it was.
    #[test]
    fn e24_18_failed_save_keeps_nothing_and_reports_no_success() {
        use std::os::unix::fs::PermissionsExt;
        let (s, v, folder, path) = unlocked("save-fails");
        let theirs = PasskeyKey::generate(PasskeyAlg::EdDsa).unwrap();
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "shop.example", &[9; 16], b"handle-9", &der(&theirs));
        imp.finish().unwrap();
        imp.review(v).unwrap();
        imp.verify(PASS.into()).unwrap();
        let n = entries(&s, v);
        let groups = s.with_vault(v, |x| Ok(x.root.groups.len())).unwrap();
        let before = std::fs::read(&path).unwrap();
        let mode = |m| {
            std::fs::set_permissions(folder.join(""), std::fs::Permissions::from_mode(m)).unwrap();
        };
        mode(0o555);
        let got = imp.commit(None);
        mode(0o755);
        match got {
            Err(LarsalError::Refused(text)) => assert!(
                text.starts_with("These credentials could not be imported. Nothing was saved."),
                "{text}"
            ),
            other => panic!("expected a refusal: {other:?}"),
        }
        assert_eq!(entries(&s, v), n, "nothing kept");
        assert_eq!(
            s.with_vault(v, |x| Ok(x.root.groups.len())).unwrap(),
            groups,
            "the group it made is gone"
        );
        assert_eq!(unsaved(&s, v), 0, "no change counted");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    /// INT-04.E24.17 (E24-P17): a change of the vault after the review
    /// restarts it; nothing is written.
    #[test]
    fn e24_17_vault_changed_after_review_refuses_the_commit() {
        let (s, v, _folder, path) = unlocked("changed");
        let theirs = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "site-a.test", &[3; 16], b"handle-3", &der(&theirs));
        imp.finish().unwrap();
        imp.review(v).unwrap();
        imp.verify(PASS.into()).unwrap();
        // An edit meanwhile (the door every edit takes).
        s.with_edit(v, |_, _, _, _| Ok(())).unwrap();
        let n = entries(&s, v);
        let before = std::fs::read(&path).unwrap();
        assert_eq!(
            imp.commit(None),
            Err(LarsalError::Refused(Refusal::IMPORT.into()))
        );
        assert_eq!(imp.refusal().as_deref(), Some("changed"));
        assert_eq!(entries(&s, v), n);
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    /// INT-04.E24.12 and .16: another version, and a value over its cap,
    /// end the import with the fixed words; later calls are refused too.
    #[test]
    fn e24_16_refusals_end_the_import_with_fixed_words() {
        let (s, v, _folder, _) = unlocked("refused");
        assert!(matches!(
            s.passkey_import("2.0".into()),
            Err(LarsalError::Refused(t)) if t == Refusal::IMPORT
        ));
        let imp = s.passkey_import("1.0".into()).unwrap();
        imp.passkey("a.example".into(), "u".into(), "u".into())
            .unwrap();
        assert_eq!(
            imp.value(ExchangePart::Key, exchange::MAX_KEY + 1),
            Err(LarsalError::Refused(Refusal::IMPORT.into()))
        );
        assert_eq!(imp.refusal().as_deref(), Some("key-too-large"));
        assert!(imp.word(0).is_err());
        assert!(imp.finish().is_err());
        assert!(imp.review(v).is_err());
        // A broken key in a mixed batch: the whole batch is refused.
        let good = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "ok.example", &[1; 16], b"h1", &der(&good));
        feed(&imp, "bad.example", &[2; 16], b"h2", b"not DER at all");
        assert_eq!(
            imp.finish(),
            Err(LarsalError::Refused(Refusal::IMPORT.into()))
        );
        assert_eq!(imp.refusal().as_deref(), Some("bad-key"));
    }

    /// Lead ruling (7) for INT-04.E24.16 and .17 (E24-P16, E24-P17), through
    /// the bridge: each cap at its limit and one past it, deep nesting, bad
    /// DER, a key whose public key is another's, a wrong algorithm, and one
    /// identity with another key (in the vault and inside the batch): each
    /// refused, the import ended, nothing saved, the vault file the same
    /// bytes and no change counted. An import of exact duplicates only
    /// changes nothing either.
    #[test]
    fn e24_16_e24_17_hostile_batches_leave_the_vault_byte_for_byte() {
        let (s, v, _folder, path) = unlocked("hostile");
        let good = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "site-a.test", &[1; 16], b"handle-1", &der(&good));
        imp.finish().unwrap();
        imp.review(v).unwrap();
        imp.verify(PASS.into()).unwrap();
        imp.commit(None).unwrap();
        let before = std::fs::read(&path).unwrap();
        let n = entries(&s, v);
        let other = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let mut mismatched = der(&good);
        let theirs = der(&other);
        let len = mismatched.len();
        mismatched[len - 64..].copy_from_slice(&theirs[len - 64..]);
        let mut p384 = vec![
            0x30, 0x4E, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
            0x02, 0x01, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22, 0x04, 0x37, 0x30, 0x35, 0x02,
            0x01, 0x01, 0x04, 0x30,
        ];
        p384.extend_from_slice(&[7; 48]);
        let refused = Err(LarsalError::Refused(Refusal::IMPORT.into()));
        let unchanged = |what: &str| {
            assert_eq!(
                std::fs::read(&path).unwrap(),
                before,
                "{what}: the same bytes"
            );
            assert_eq!(
                (entries(&s, v), unsaved(&s, v)),
                (n, 0),
                "{what}: nothing kept"
            );
        };
        let ended = |what: &str, imp: &ExchangeImport, why: &str| {
            assert_eq!(imp.refusal().as_deref(), Some(why), "{what}");
            assert!(
                imp.review(v).is_err() && imp.commit(None).is_err(),
                "{what}: ended"
            );
            unchanged(what);
        };
        // The key cap: 1 MiB is taken (an unfinished value is then malformed), one byte more is refused.
        let imp = s.passkey_import("1.0".into()).unwrap();
        imp.passkey("a.example".into(), "u".into(), "u".into())
            .unwrap();
        assert_eq!(
            imp.value(ExchangePart::Key, exchange::MAX_KEY),
            Ok(()),
            "key at the limit"
        );
        assert_eq!(imp.finish(), refused, "unfinished");
        ended("key at the limit", &imp, "malformed");
        let imp = s.passkey_import("1.0".into()).unwrap();
        imp.passkey("a.example".into(), "u".into(), "u".into())
            .unwrap();
        assert_eq!(imp.value(ExchangePart::Key, exchange::MAX_KEY + 1), refused);
        ended("key one past", &imp, "key-too-large");
        // The total: 16 MiB of text is taken, one byte more is refused.
        let total = usize::try_from(exchange::MAX_TOTAL).unwrap();
        let imp = s.passkey_import("1.0".into()).unwrap();
        assert_eq!(
            imp.passkey(String::new(), String::new(), "x".repeat(total)),
            Ok(()),
            "total at the limit"
        );
        assert_eq!(imp.value(ExchangePart::Key, 1), refused);
        ended("total one past", &imp, "too-large");
        // The count: 10,000 credentials are taken, one more is refused.
        let imp = s.passkey_import("1.0".into()).unwrap();
        for _ in 0..exchange::MAX_CREDENTIALS {
            imp.other().unwrap();
        }
        imp.finish().unwrap();
        assert_eq!(imp.review(v).unwrap().others, 10_000, "count at the limit");
        imp.cancel();
        let imp = s.passkey_import("1.0".into()).unwrap();
        for _ in 0..exchange::MAX_CREDENTIALS {
            imp.other().unwrap();
        }
        assert_eq!(imp.other(), refused);
        ended("count one past", &imp, "too-many");
        // Nesting: 32 levels are taken, one more is refused.
        let imp = s.passkey_import("1.0".into()).unwrap();
        for _ in 0..exchange::MAX_DEPTH {
            imp.open().unwrap();
        }
        for _ in 0..exchange::MAX_DEPTH {
            imp.close().unwrap();
        }
        imp.finish().unwrap();
        imp.cancel();
        let imp = s.passkey_import("1.0".into()).unwrap();
        for _ in 0..exchange::MAX_DEPTH {
            imp.open().unwrap();
        }
        assert_eq!(imp.open(), refused);
        ended("depth one past", &imp, "too-deep");
        // Keys that do not read, are not their own, or are of another algorithm; a good one first.
        for (what, key, why) in [
            ("bad DER", b"not DER at all".to_vec(), "bad-key"),
            ("public key of another", mismatched, "bad-key"),
            ("P-384", p384, "algorithm"),
        ] {
            let imp = s.passkey_import("1.0".into()).unwrap();
            feed(&imp, "ok.example", &[2; 16], b"handle-2", &der(&other));
            feed(&imp, "bad.example", &[3; 16], b"handle-3", &key);
            assert_eq!(imp.finish(), refused, "{what}");
            ended(what, &imp, why);
        }
        // One identity with another key: against the vault, and twice in one batch.
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "site-a.test", &[1; 16], b"handle-1", &der(&other));
        imp.finish().unwrap();
        assert_eq!(imp.review(v).map(|_| ()), refused);
        ended("conflict with the vault", &imp, "conflict");
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "new.example", &[4; 16], b"handle-4", &der(&good));
        feed(&imp, "new.example", &[4; 16], b"handle-4", &der(&other));
        assert_eq!(imp.finish(), refused);
        ended("conflict in the batch", &imp, "conflict");
        // Exact duplicates only: reviewed, verified and committed, yet nothing changes.
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "site-a.test", &[1; 16], b"handle-1", &der(&good));
        imp.finish().unwrap();
        assert_eq!(imp.review(v).unwrap().duplicates, 1);
        imp.verify(PASS.into()).unwrap();
        let done = imp.commit(None).unwrap();
        assert_eq!((done.imported, done.duplicates), (0, 1));
        unchanged("duplicates only");
    }

    /// INT-04.E24.14, .19 to .21: an export is reviewed, verified for that
    /// review, read again just before the OS call, handed over word by word
    /// by value, and wiped at its end; nothing changes in the vault.
    #[test]
    fn e24_19_export_reviews_verifies_stages_and_wipes() {
        let (s, v, _folder, path) = unlocked("export");
        let theirs = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let key = der(&theirs);
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "site-a.test", &[5; 21], b"handle-5", &key);
        feed(&imp, "shop.example", &[6; 16], b"handle-6", &key);
        imp.finish().unwrap();
        imp.review(v).unwrap();
        imp.verify(PASS.into()).unwrap();
        imp.commit(None).unwrap();
        let ids: Vec<(String, String)> = s
            .with_vault(v, |x| {
                Ok(x.root
                    .all_entries()
                    .filter(|e| !e.value("KPEX_PASSKEY_RELYING_PARTY").is_empty())
                    .map(|e| {
                        (
                            hex(e.uuid),
                            e.value("KPEX_PASSKEY_RELYING_PARTY").to_owned(),
                        )
                    })
                    .collect())
            })
            .unwrap();
        let site_a = ids
            .iter()
            .find(|(_, rp)| rp == "site-a.test")
            .unwrap()
            .0
            .clone();
        // Not a passkey entry: refused.
        assert!(s.passkey_export(v, vec!["0".repeat(32)]).is_err());
        let ex = s.passkey_export(v, vec![site_a.clone()]).unwrap();
        let review = ex.review();
        assert_eq!(review.ready.len(), 1);
        assert_eq!(review.ready[0].site, "site-a.test");
        assert_eq!(review.not_selected.len(), 1, "shop.example stays");
        assert!(review.device_bound.is_empty() && review.not_exportable.is_empty());
        // No staging before the verification; that export ends.
        assert!(ex.stage().is_err());
        assert!(ex.word(0, ExchangePart::Key, 0).is_err());
        let ex = s.passkey_export(v, vec![site_a.clone()]).unwrap();
        assert!(ex.verify("wrong".into()).is_err());
        ex.verify(PASS.into()).unwrap();
        let before = std::fs::read(&path).unwrap();
        let out = ex.stage().unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].site, "site-a.test");
        assert_eq!(out[0].display, "Alex Demo");
        assert_eq!(out[0].key_len as usize, key.len());
        let read = |part, len: u32| -> Vec<u8> {
            let mut bytes = Vec::new();
            for at in 0..len.div_ceil(8) {
                bytes.extend_from_slice(&ex.word(0, part, at).unwrap().to_le_bytes());
            }
            bytes.truncate(len as usize);
            bytes
        };
        assert_eq!(
            read(ExchangePart::Key, out[0].key_len),
            key,
            "never rekeyed"
        );
        assert_eq!(read(ExchangePart::CredentialId, out[0].id_len), vec![5; 21]);
        assert_eq!(
            read(ExchangePart::UserHandle, out[0].handle_len),
            b"handle-5"
        );
        assert!(
            ex.word(0, ExchangePart::Key, out[0].key_len.div_ceil(8))
                .is_err()
        );
        assert!(
            ex.word(1, ExchangePart::Key, 0).is_err(),
            "only the selection"
        );
        ex.finish();
        assert!(
            ex.word(0, ExchangePart::Key, 0).is_err(),
            "wiped at the end"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before, "no source deletion");
        assert_eq!(unsaved(&s, v), 0);
    }

    /// INT-04.E24.14 (E24-P14): a passkey changed after the review stages
    /// nothing; a new review is needed.
    #[test]
    fn e24_14_export_changed_after_review_stages_nothing() {
        let (s, v, _folder, _) = unlocked("export-changed");
        let theirs = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "site-a.test", &[5; 16], b"handle-5", &der(&theirs));
        imp.finish().unwrap();
        imp.review(v).unwrap();
        imp.verify(PASS.into()).unwrap();
        let id = imp.commit(None).unwrap().first.unwrap().entry;
        let ex = s.passkey_export(v, vec![id.clone()]).unwrap();
        ex.verify(PASS.into()).unwrap();
        let uuid = parse_id(&id, LarsalError::UnknownEntry).unwrap();
        s.with_edit(v, |x, _, _, _| {
            let later = larsal_model::Time::from_unix(1_893_456_000).unwrap();
            larsal_core::edit::change_entry(x, uuid, later, |e| {
                e.set_field(
                    "KPEX_PASSKEY_USERNAME".into(),
                    larsal_model::Field {
                        value: SecretString::from("someone-else"),
                        protected: false,
                    },
                );
            })
            .map_err(|e| crate::edit::refused(&e))
        })
        .unwrap();
        assert!(ex.stage().is_err());
        assert!(ex.word(0, ExchangePart::Key, 0).is_err());
    }

    /// INT-04.E24.21 (E24-P21): a lock before the handoff ends every
    /// exchange of that vault and wipes its stage; after unlocking, a late
    /// commit saves nothing.
    #[test]
    fn e24_21_lock_ends_the_exchange_and_wipes_the_stage() {
        let (s, v, _folder, path) = unlocked("lock");
        let theirs = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "site-a.test", &[4; 16], b"handle-4", &der(&theirs));
        imp.finish().unwrap();
        imp.review(v).unwrap();
        imp.verify(PASS.into()).unwrap();
        let id = imp.commit(None).unwrap().first.unwrap().entry;
        // A staged export.
        let ex = s.passkey_export(v, vec![id]).unwrap();
        ex.verify(PASS.into()).unwrap();
        ex.stage().unwrap();
        assert!(ex.word(0, ExchangePart::Key, 0).is_ok());
        // A verified import waiting for its commit, and one still fed.
        let other = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "shop.example", &[8; 16], b"handle-8", &der(&other));
        imp.finish().unwrap();
        imp.review(v).unwrap();
        imp.verify(PASS.into()).unwrap();
        let fed = s.passkey_import("1.0".into()).unwrap();
        fed.open().unwrap();
        let before = std::fs::read(&path).unwrap();
        s.lock(v).unwrap();
        assert!(
            ex.word(0, ExchangePart::Key, 0).is_err(),
            "the stage is wiped"
        );
        assert!(fed.close().is_err(), "the feed ended");
        s.unlock(v, Some(PASS.into()), None).unwrap();
        assert!(imp.commit(None).is_err(), "no late commit");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    /// One demo passkey imported into `v` and saved; its entry.
    fn imported(s: &Session, v: u64, mark: u8) -> String {
        let key = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "site-a.test", &[mark; 16], b"handle", &der(&key));
        imp.finish().unwrap();
        imp.review(v).unwrap();
        imp.verify(PASS.into()).unwrap();
        imp.commit(None).unwrap().first.unwrap().entry
    }

    /// An export of one imported passkey of `v`, verified and staged.
    fn staged(s: &Session, v: u64, mark: u8) -> Arc<ExchangeExport> {
        let ex = s.passkey_export(v, vec![imported(s, v, mark)]).unwrap();
        ex.verify(PASS.into()).unwrap();
        ex.stage().unwrap();
        ex
    }

    /// A sheet that counts its ends; with `call`, it calls back into the
    /// session as it ends (no lock may be held then).
    #[derive(Default)]
    struct Sheet {
        ends: std::sync::atomic::AtomicUsize,
        call: Option<(Weak<Session>, u64)>,
    }

    impl Sheet {
        fn ends(&self) -> usize {
            self.ends.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl VaultSheet for Sheet {
        fn ended(&self) {
            if let Some(s) = self.call.as_ref().and_then(|(s, _)| s.upgrade()) {
                let v = self.call.as_ref().map_or(0, |c| c.1);
                let _ = s.save_status(v);
                drop(s.watch_sheet(v, Arc::new(Self::default())));
            }
            self.ends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn groups(s: &Session, v: u64) -> usize {
        s.with_vault(v, |x| Ok(x.root.groups.len())).unwrap()
    }

    fn import_words(got: Result<ImportDone, LarsalError>) -> bool {
        matches!(got, Err(LarsalError::Refused(t)) if t.starts_with(Refusal::IMPORT))
    }

    /// R2-1 (INT-04.E24.15, .18; the seam the Swift custody test signs in
    /// with): an imported passkey with WebAuthn's longest credential id (1023
    /// bytes) and user handle (64 bytes), each holding 0x00 and 0xFF, answers
    /// the bridge's `passkey.get` with that id and that handle, the RP ID's
    /// hash, a zero counter and a signature the other provider's public key
    /// verifies. Outside a test's launch the export is not available.
    #[test]
    fn r2_1_the_bridge_signs_in_with_the_exact_id_and_handle() {
        let (s, v, _folder, _) = unlocked("sign-in");
        let theirs = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let id: Vec<u8> = (0..1023u32).map(|i| (255 - i % 256) as u8).collect();
        let handle: Vec<u8> = [0x00, 0xFF].into_iter().chain(2..64).collect();
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "site-a.test", &id, &handle, &der(&theirs));
        imp.finish().unwrap();
        imp.review(v).unwrap();
        imp.verify(PASS.into()).unwrap();
        let entry = imp.commit(None).unwrap().first.unwrap().entry;
        let cred = base64::encode(Form::Url, &id);
        let request = format!(
            r#"{{"origin":"https://site-a.test","public_key":{{"challenge":"ZGVtby1jaGFsbGVuZ2UtZm9yLXNpdGUtYQ","rpId":"site-a.test","allowCredentials":[{{"id":"{cred}","type":"public-key"}}],"userVerification":"required","timeout":60000}}}}"#
        );
        if !cfg!(feature = "test-seams") {
            assert_eq!(
                s.exchange_test_sign_in(v, entry.clone(), request.clone(), PASS.into()),
                Err(LarsalError::NotAvailable)
            );
        }
        let reply = sign_in_seam(&s, v, &entry, &request, PASS.into()).unwrap();
        let Ok(larsal_model::json::Value::Object(c)) =
            larsal_model::json::from_slice(reply.as_bytes())
        else {
            panic!("{reply}")
        };
        assert_eq!(c["id"].as_str(), Some(cred.as_str()), "the exact id");
        let r = c["response"].as_object().unwrap();
        let bytes = |k: &str| base64::decode(Form::Url, r[k].as_str().unwrap()).unwrap();
        assert_eq!(bytes("userHandle"), handle, "the exact handle");
        let data = bytes("authenticatorData");
        assert_eq!(
            &data[..32],
            larsal_crypto::hash::sha256(&[b"site-a.test"]).expose(),
            "rpIdHash"
        );
        assert_eq!(&data[33..37], &[0, 0, 0, 0], "the counter is zero");
        let mut message = data.clone();
        message
            .extend_from_slice(larsal_crypto::hash::sha256(&[&bytes("clientDataJSON")]).expose());
        let spki = theirs.spki().unwrap();
        assert_eq!(
            larsal_crypto::sign::p256_verify(
                &spki[spki.len() - 65..],
                &message,
                &bytes("signature")
            ),
            Ok(())
        );
    }

    /// R2-2 (INT-04.E24.25): every refusal of an export says the export's
    /// words, never the import's: an id not listed, a word with nothing
    /// staged, a stage before the verification, a verification after the
    /// export ended, a stage after the entry changed; and (R3-5, C1R2-1) a
    /// word of a staged export whose index or position is out of range.
    #[test]
    fn r2_2_r3_5_every_export_refusal_says_the_export_words() {
        let (s, v, _folder, _) = unlocked("export-words");
        let words = || LarsalError::Refused(Refusal::EXPORT.into());
        assert_eq!(
            s.passkey_export(v, vec!["0".repeat(32)]).err(),
            Some(words())
        );
        let id = imported(&s, v, 0x21);
        let ex = s.passkey_export(v, vec![id.clone()]).unwrap();
        assert_eq!(ex.word(0, ExchangePart::Key, 0), Err(words()));
        assert_eq!(ex.stage().err(), Some(words()));
        assert_eq!(ex.verify(PASS.into()), Err(words()), "ended");
        let ex = s.passkey_export(v, vec![id.clone()]).unwrap();
        ex.verify(PASS.into()).unwrap();
        let uuid = parse_id(&id, LarsalError::UnknownEntry).unwrap();
        s.with_edit(v, |x, _, _, _| {
            let later = larsal_model::Time::from_unix(1_893_456_000).unwrap();
            larsal_core::edit::change_entry(x, uuid, later, |e| {
                e.set_field(
                    "Title".into(),
                    larsal_model::Field {
                        value: SecretString::from("Changed"),
                        protected: false,
                    },
                );
            })
            .map_err(|e| crate::edit::refused(&e))
        })
        .unwrap();
        assert_eq!(ex.stage().err(), Some(words()), "changed");
        let ex = staged(&s, v, 0x22);
        assert!(ex.word(0, ExchangePart::Key, 0).is_ok(), "staged");
        assert_eq!(
            ex.word(1, ExchangePart::Key, 0),
            Err(words()),
            "index out of range"
        );
        assert_eq!(
            ex.word(0, ExchangePart::Key, u32::MAX),
            Err(words()),
            "position out of range"
        );
    }

    /// R3-6 (C1R2-2), as browser_seam's
    /// ld610_the_seam_needs_a_launch_started_by_a_test checks its own gate:
    /// the test-only sign-in seam answers only in a debug core with
    /// `test-seams` and only in a launch a test started
    /// (`LARSAL_TEST_INSTANCE_DIR`); anywhere else it is not available. In
    /// a launch it answers, its first check (the entry id) is reached.
    #[test]
    fn r3_6_the_sign_in_seam_needs_a_launch_started_by_a_test() {
        const NAME: &str =
            "exchange::tests::r3_6_the_sign_in_seam_needs_a_launch_started_by_a_test";
        const WANT: &str = "LARSAL_TEST_SEAM_WANT";
        if let Some(want) = std::env::var_os(WANT) {
            // The child of the run below: its environment is the case.
            let s = Session::new();
            let got = s.exchange_test_sign_in(1, "x".into(), "{}".into(), PASS.into());
            let open = matches!(got, Err(LarsalError::UnknownEntry));
            assert!(open || got == Err(LarsalError::NotAvailable), "{got:?}");
            assert_eq!(open, want == "on", "{got:?}");
            return;
        }
        // A test may not set a variable (no unsafe code), so each case runs
        // in a child of this test program.
        let dir = TempDir::new("e24s5-seam-gate");
        let seams = if cfg!(feature = "test-seams") {
            "on"
        } else {
            "off"
        };
        for (started_by_test, want) in [(false, "off"), (true, seams)] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .args(["--exact", NAME, "--test-threads=1"])
                .env(WANT, want)
                .env_remove(crate::instance::TEST_DIR_VARIABLE);
            if started_by_test {
                child.env(crate::instance::TEST_DIR_VARIABLE, &*dir);
            }
            let out = child.output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success(), "{want}: {text}");
            assert!(
                text.contains("1 passed"),
                "{want}: the child ran no test: {text}"
            );
        }
    }

    /// R2-2 (APP-02.15 step 5) and R2-6 (INT-04.E24.21): a lock of one vault
    /// ends that vault's exchange and sheet only; a sheet may call back into
    /// the session as it ends; a dropped watch is never called; then Lock
    /// Everything ends every other exchange and sheet and wipes the stages.
    #[test]
    fn r2_6_lock_everything_and_a_lock_of_one_vault_end_exchanges_and_sheets() {
        let (s, v, _folder, _) = unlocked("hooks");
        let (w, _second, _) = open_in(&s, "hooks-second");
        s.confirm_format_notice(w).unwrap();
        let (ex_v, ex_w) = (staged(&s, v, 0x31), staged(&s, w, 0x32));
        let sheet_v = Arc::new(Sheet {
            call: Some((Arc::downgrade(&s), v)),
            ..Sheet::default()
        });
        let (sheet_w, gone) = (Arc::new(Sheet::default()), Arc::new(Sheet::default()));
        let _watch_v = s.watch_sheet(v, sheet_v.clone());
        let _watch_w = s.watch_sheet(w, sheet_w.clone());
        drop(s.watch_sheet(w, gone.clone()));
        s.lock(v).unwrap();
        assert_eq!((sheet_v.ends(), sheet_w.ends()), (1, 0), "only v's sheet");
        assert!(
            ex_v.word(0, ExchangePart::Key, 0).is_err(),
            "v's stage wiped"
        );
        assert!(
            ex_w.word(0, ExchangePart::Key, 0).is_ok(),
            "w's export stays"
        );
        s.lock_all();
        assert_eq!((sheet_v.ends(), sheet_w.ends()), (1, 1), "each sheet once");
        assert!(
            ex_w.word(0, ExchangePart::Key, 0).is_err(),
            "w's stage wiped"
        );
        assert_eq!(gone.ends(), 0, "a dropped watch is never called");
    }

    /// R2-6 (INT-04.E24.21) and R2-2: a close of the vault ends its
    /// exchanges (a staged export, an import still fed) and its sheet.
    #[test]
    fn r2_6_closing_the_vault_ends_its_exchanges_and_its_sheet() {
        let (s, v, _folder, _) = unlocked("close");
        let ex = staged(&s, v, 0x33);
        let fed = s.passkey_import("1.0".into()).unwrap();
        fed.open().unwrap();
        let sheet = Arc::new(Sheet::default());
        let _watch = s.watch_sheet(v, sheet.clone());
        s.close(v).unwrap();
        assert_eq!(sheet.ends(), 1, "the sheet ended");
        assert!(
            ex.word(0, ExchangePart::Key, 0).is_err(),
            "the stage is wiped"
        );
        assert!(fed.close().is_err(), "the feed ended");
    }

    /// R2-4 (INT-04.E24.18): a save that waits for APP-05.32's format notice
    /// writes nothing: the import keeps nothing and reports no success.
    #[test]
    fn r2_4_a_save_waiting_for_the_format_notice_is_no_success() {
        let s = Session::new();
        let (v, _folder, path) = open_in(&s, "notice");
        let theirs = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "site-a.test", &[2; 16], b"handle-2", &der(&theirs));
        imp.finish().unwrap();
        imp.review(v).unwrap();
        imp.verify(PASS.into()).unwrap();
        let (n, g, before) = (entries(&s, v), groups(&s, v), std::fs::read(&path).unwrap());
        assert!(import_words(imp.commit(None)), "no success");
        assert_eq!((entries(&s, v), groups(&s, v), unsaved(&s, v)), (n, g, 0));
        assert_eq!(std::fs::read(&path).unwrap(), before, "nothing written");
    }

    /// R2-4 (INT-04.E24.18, APP-05.10): a save that finds the file changed on
    /// disk writes nothing: the import keeps nothing and reports no success.
    #[test]
    fn r2_4_a_save_finding_the_file_changed_on_disk_is_no_success() {
        let (s, v, _folder, path) = unlocked("on-disk");
        let theirs = PasskeyKey::generate(PasskeyAlg::Es256).unwrap();
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "site-a.test", &[3; 16], b"handle-3", &der(&theirs));
        imp.finish().unwrap();
        imp.review(v).unwrap();
        imp.verify(PASS.into()).unwrap();
        // Another window saves the file meanwhile.
        let other = Session::new();
        let w = other.open(path.to_string_lossy().into_owned()).unwrap();
        other.unlock(w, Some(PASS.into()), None).unwrap();
        other.confirm_format_notice(w).unwrap();
        imported(&other, w, 0x34);
        let (n, g, theirs_now) = (entries(&s, v), groups(&s, v), std::fs::read(&path).unwrap());
        assert!(import_words(imp.commit(None)), "no success");
        assert_eq!((entries(&s, v), groups(&s, v), unsaved(&s, v)), (n, g, 0));
        assert_eq!(std::fs::read(&path).unwrap(), theirs_now, "nothing written");
    }

    /// The OS adapter's feed of one passkey whose account name is `user`.
    fn feed_as(imp: &ExchangeImport, site: &str, user: &str, id: &[u8], key: &[u8]) {
        imp.open().unwrap();
        imp.passkey(site.into(), user.into(), "Demo".into())
            .unwrap();
        for (part, bytes) in [
            (ExchangePart::CredentialId, id),
            (ExchangePart::UserHandle, b"handle".as_slice()),
            (ExchangePart::Key, key),
        ] {
            imp.value(part, bytes.len() as u64).unwrap();
            for chunk in bytes.chunks(8) {
                let mut w = [0u8; 8];
                w[..chunk.len()].copy_from_slice(chunk);
                imp.word(u64::from_le_bytes(w)).unwrap();
            }
        }
        imp.close().unwrap();
    }

    /// `f` on entry `id` of vault `v`, as one change.
    fn change(s: &Session, v: u64, id: &str, f: impl Fn(&mut Entry)) {
        let uuid = parse_id(id, LarsalError::UnknownEntry).unwrap();
        s.with_edit(v, |x, _, _, _| {
            let later = larsal_model::Time::from_unix(1_893_456_000).unwrap();
            larsal_core::edit::change_entry(x, uuid, later, |e| f(e))
                .map_err(|e| crate::edit::refused(&e))
        })
        .unwrap();
    }

    fn put(e: &mut Entry, name: &str, value: &str, protected: bool) {
        e.set_field(
            name.into(),
            larsal_model::Field {
                value: SecretString::from(value),
                protected,
            },
        );
    }

    /// Lead ruling R4-1 (a) through the bridge (MOD-08.28): an account name
    /// the browser save guard refuses is counted and named by the review
    /// before the user confirms; after the commit the entry's user name is
    /// empty and the passkey's own field keeps the name exactly. Its readers
    /// here: the detail view shows it as text and resolves nothing, Show of
    /// the user name gives nothing, and Show and Copy refuse the passkey's
    /// field (`check_field`). A plain name in the batch is the control.
    #[test]
    fn r4_1_a_a_held_account_name_is_named_before_the_commit_and_resolved_nowhere() {
        let (s, v, _folder, _) = unlocked("r41a");
        let key = der(&PasskeyKey::generate(PasskeyAlg::Es256).unwrap());
        let name = "{REF:P@T:Login only}";
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed_as(&imp, "site-b.test", name, &[2; 16], &key);
        feed_as(&imp, "site-a.test", "dana", &[1; 16], &key);
        imp.finish().unwrap();
        let review = imp.review(v).unwrap();
        assert_eq!(
            (review.new, review.held.clone()),
            (2, vec!["site-b.test".to_owned()])
        );
        imp.verify(PASS.into()).unwrap();
        imp.commit(None).unwrap();
        let ids: Vec<(String, String, String)> = s
            .with_vault(v, |x| {
                Ok(x.root
                    .all_entries()
                    .filter(|e| e.value("KPEX_PASSKEY_RELYING_PARTY").starts_with("site-"))
                    .map(|e| {
                        (
                            hex(e.uuid),
                            e.value("UserName").to_owned(),
                            e.value("KPEX_PASSKEY_USERNAME").to_owned(),
                        )
                    })
                    .collect())
            })
            .unwrap();
        let held = ids.iter().find(|(_, _, k)| k == name).unwrap();
        assert_eq!(held.1, "", "no user name");
        let plain = ids.iter().find(|(_, _, k)| k == "dana").unwrap();
        assert_eq!(plain.1, "dana", "control");
        let detail = s.entry(v, held.0.clone()).unwrap();
        assert_eq!(detail.passkey.unwrap().user, name, "shown as text");
        assert_eq!(
            s.show_field(v, held.0.clone(), "UserName".into()),
            Ok(String::new())
        );
        for field in ["KPEX_PASSKEY_USERNAME", "KPEX_PASSKEY_PRIVATE_KEY_PEM"] {
            assert_eq!(
                s.show_field(v, held.0.clone(), field.into()),
                Err(LarsalError::UnknownField)
            );
            assert!(matches!(
                s.copy_field(v, held.0.clone(), field.into()),
                Err(LarsalError::UnknownField)
            ));
        }
    }

    /// Lead ruling R4-2 (LD-207): the exchange's rows show what the lists
    /// show, by the field's own flag and by the vault's: a hidden title as
    /// the mask (`health::shown_title`), the account by the Passkeys
    /// report's rule (`views::passkey_user`: the passkey user name, else the
    /// entry's user name) and a hidden one as `refs::MASK`; the same for an
    /// import's first row. The OS call gets "‹RP ID› (Passkey)" for a hidden
    /// title, the credential's own user name, and a fresh random item id of
    /// 16 bytes for each staging, never the entry's id.
    #[test]
    fn r4_2_rows_mask_what_the_vault_hides_and_the_os_call_gets_no_hidden_title() {
        let (s, v, _folder, _) = unlocked("r42");
        let id = imported(&s, v, 3);
        let review = || {
            s.passkey_export(v, vec![id.clone()])
                .unwrap()
                .review()
                .ready[0]
                .clone()
        };
        let staged = || {
            let ex = s.passkey_export(v, vec![id.clone()]).unwrap();
            ex.verify(PASS.into()).unwrap();
            let out = ex.stage().unwrap().remove(0);
            ex.finish();
            out
        };
        change(&s, v, &id, |e| put(e, "Title", "My Bank", false));
        let row = review();
        assert_eq!(
            (row.title.as_str(), row.account.as_str()),
            ("My Bank", "alex")
        );
        let out = staged();
        assert_eq!(
            (out.title.as_str(), out.account.as_str()),
            ("My Bank", "alex")
        );
        let uuid = parse_id(&id, LarsalError::UnknownEntry).unwrap();
        assert_eq!(out.item.len(), 16);
        assert_ne!(out.item, uuid.0.to_vec(), "never the entry's id");
        assert_ne!(staged().item, out.item, "fresh for each staging");
        // The title's own flag.
        change(&s, v, &id, |e| put(e, "Title", "My Bank", true));
        assert_eq!(review().title, health::MASKED_TITLE);
        let out = staged();
        assert_eq!(
            out.title, "site-a.test (Passkey)",
            "a hidden title is not sent"
        );
        assert_eq!(
            (out.account.as_str(), out.display.as_str()),
            ("alex", "Alex Demo")
        );
        // The vault's flag for the title.
        change(&s, v, &id, |e| put(e, "Title", "My Bank", false));
        s.with_edit(v, |x, _, _, _| {
            x.meta.memory_protection.title = true;
            Ok(())
        })
        .unwrap();
        assert_eq!(review().title, health::MASKED_TITLE);
        assert_eq!(staged().title, "site-a.test (Passkey)");
        // The passkey user name's own flag: the entry's user name shows.
        change(&s, v, &id, |e| {
            put(e, "KPEX_PASSKEY_USERNAME", "alex", true);
            put(e, "UserName", "alex.entry", false);
        });
        assert_eq!(review().account, "alex.entry");
        // Both hidden, the entry's by the vault's flag: the mask.
        s.with_edit(v, |x, _, _, _| {
            x.meta.memory_protection.user_name = true;
            Ok(())
        })
        .unwrap();
        assert_eq!(review().account, refs::MASK);
        // No passkey user name, the entry's hidden by its own flag: the mask.
        s.with_edit(v, |x, _, _, _| {
            x.meta.memory_protection.user_name = false;
            Ok(())
        })
        .unwrap();
        change(&s, v, &id, |e| {
            put(e, "KPEX_PASSKEY_USERNAME", "", false);
            put(e, "UserName", "alex.entry", true);
        });
        assert_eq!(review().account, refs::MASK);
        // An import's first row, the vault's title flag on.
        let key = der(&PasskeyKey::generate(PasskeyAlg::Es256).unwrap());
        let imp = s.passkey_import("1.0".into()).unwrap();
        feed(&imp, "shop.example", &[9; 16], b"handle-9", &key);
        imp.finish().unwrap();
        imp.review(v).unwrap();
        imp.verify(PASS.into()).unwrap();
        let first = imp.commit(None).unwrap().first.unwrap();
        assert_eq!(
            (first.title.as_str(), first.account.as_str()),
            (health::MASKED_TITLE, "alex")
        );
    }

    /// Lead ruling R6-1 (rule 4, R4-2; Checker 2's round 5 probe P1,
    /// adopted): a relying party hidden by its own flag shows in no review
    /// row, ready, device-bound or not selected (the start frame's first row
    /// is one of them), as the Passkeys report hides it (`views::plain`):
    /// the mask, since a value is stored. With the flag off it shows. A
    /// selected passkey's RP ID still goes into the OS call as the
    /// credential's rpId, which the export needs (LD-220 (4)'s crossing).
    #[test]
    fn r6_1_c2r5_p1_a_hidden_relying_party_is_not_shown_by_the_review() {
        let (s, v, _folder, _) = unlocked("r61");
        let id = imported(&s, v, 3);
        let other = imported(&s, v, 4);
        let bound = imported(&s, v, 5);
        change(&s, v, &bound, |e| {
            put(e, "KPEX_PASSKEY_FLAG_BE", "0", false)
        });
        let hide = |on: bool| {
            for e in [&id, &other, &bound] {
                change(&s, v, e, |x| {
                    put(x, "KPEX_PASSKEY_RELYING_PARTY", "site-a.test", on);
                });
            }
        };
        let sites = || {
            let r = s
                .passkey_export(v, vec![id.clone(), bound.clone()])
                .unwrap()
                .review();
            r.ready
                .iter()
                .chain(&r.device_bound)
                .chain(&r.not_selected)
                .map(|x| x.site.clone())
                .collect::<Vec<_>>()
        };
        hide(true);
        let report = s.passkeys_report(v).unwrap();
        assert!(
            report.iter().all(|r| r.site.is_empty()),
            "control: the report hides it"
        );
        assert_eq!(
            sites(),
            [refs::MASK; 3],
            "ready, device-bound, not selected"
        );
        let ex = s.passkey_export(v, vec![id.clone()]).unwrap();
        ex.verify(PASS.into()).unwrap();
        assert_eq!(ex.stage().unwrap()[0].site, "site-a.test", "the rpId");
        ex.finish();
        hide(false);
        assert_eq!(sites(), ["site-a.test"; 3], "shown when not hidden");
    }

    /// Lead ruling R4-9 (b) (INT-04.E24.21): the key checks of finish and
    /// the commit's work run with no lock held; here they are held at the
    /// test's slow stage (`gate`). Cancel and a lock of the vault answer at
    /// once meanwhile; when the step returns its work is dropped (wiped),
    /// nothing is staged or stored, and nothing is saved.
    #[test]
    fn r4_9_b_cancel_and_a_lock_answer_while_finish_and_commit_run() {
        let (s, v, _folder, path) = unlocked("r49b");
        let key = der(&PasskeyKey::generate(PasskeyAlg::Es256).unwrap());
        let hold = |imp: &ExchangeImport| {
            let (go, wait) = std::sync::mpsc::channel::<()>();
            *lock(&imp.gate) = Some(wait);
            go
        };
        let until_checking = |imp: &ExchangeImport| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !matches!(*lock(&imp.step), ImportStep::Checking) {
                assert!(std::time::Instant::now() < deadline, "the step never ran");
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };
        for by_lock in [false, true] {
            // finish
            let imp = s.passkey_import("1.0".into()).unwrap();
            feed(&imp, "site-a.test", &[1; 16], b"handle-1", &key);
            let go = hold(&imp);
            let work = {
                let imp = Arc::clone(&imp);
                std::thread::spawn(move || imp.finish())
            };
            until_checking(&imp);
            if by_lock {
                s.lock(v).unwrap();
            } else {
                imp.cancel();
            }
            assert!(
                !work.is_finished(),
                "the checks still run: nothing waited for them"
            );
            go.send(()).unwrap();
            assert!(matches!(work.join().unwrap(), Err(LarsalError::Refused(_))));
            assert!(
                matches!(*lock(&imp.step), ImportStep::Over(_)),
                "nothing staged"
            );
            if by_lock {
                s.unlock(v, Some(PASS.into()), None).unwrap();
            }
            // commit
            let n = entries(&s, v);
            let before = std::fs::read(&path).unwrap();
            let imp = s.passkey_import("1.0".into()).unwrap();
            feed(&imp, "site-b.test", &[2; 16], b"handle-2", &key);
            imp.finish().unwrap();
            imp.review(v).unwrap();
            imp.verify(PASS.into()).unwrap();
            let go = hold(&imp);
            let work = {
                let imp = Arc::clone(&imp);
                std::thread::spawn(move || imp.commit(None))
            };
            until_checking(&imp);
            if by_lock {
                s.lock(v).unwrap();
            } else {
                imp.cancel();
            }
            assert!(
                !work.is_finished(),
                "the commit still runs: nothing waited for it"
            );
            go.send(()).unwrap();
            assert!(work.join().unwrap().is_err(), "no success");
            assert!(matches!(*lock(&imp.step), ImportStep::Over(_)));
            if by_lock {
                s.unlock(v, Some(PASS.into()), None).unwrap();
            }
            assert_eq!(entries(&s, v), n, "nothing stored");
            assert_eq!(unsaved(&s, v), 0);
            assert_eq!(std::fs::read(&path).unwrap(), before, "nothing saved");
        }
    }

    /// Checker 1 round 6 probe P1 (R6-1): a relying party hidden by its own
    /// flag in a not-exportable row (its stored RP ID is no host name) shows
    /// the mask too, beside a ready one; the Passkeys report, the control of
    /// the adopted test, lists both passkeys (its "all empty" is not vacuous).
    #[test]
    fn c1r6_p1_a_hidden_relying_party_in_a_not_exportable_row_is_masked() {
        let (s, v, _folder, _) = unlocked("c1r6p1");
        let ok = imported(&s, v, 3);
        let bad = imported(&s, v, 4);
        change(&s, v, &ok, |e| {
            put(e, "KPEX_PASSKEY_RELYING_PARTY", "site-a.test", true);
        });
        change(&s, v, &bad, |e| {
            put(e, "KPEX_PASSKEY_RELYING_PARTY", "a..b", true);
        });
        let report = s.passkeys_report(v).unwrap();
        println!(
            "C1R6P1 report rows {} sites {:?}",
            report.len(),
            report.iter().map(|r| r.site.clone()).collect::<Vec<_>>()
        );
        assert_eq!(report.len(), 2, "the control lists both passkeys");
        let r = s
            .passkey_export(v, vec![ok.clone(), bad.clone()])
            .unwrap()
            .review();
        let sites = |rows: &[ExchangeRow]| rows.iter().map(|x| x.site.clone()).collect::<Vec<_>>();
        println!(
            "C1R6P1 ready {:?} not_exportable {:?} device_bound {:?} not_selected {:?}",
            sites(&r.ready),
            sites(&r.not_exportable),
            sites(&r.device_bound),
            sites(&r.not_selected)
        );
        assert_eq!(sites(&r.ready), [refs::MASK]);
        assert_eq!(sites(&r.not_exportable), [refs::MASK], "not exportable");
    }
}

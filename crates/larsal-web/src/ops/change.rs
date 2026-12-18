//! One change of an entry and its save (WEB-04, E20-S10): the editor
//! ([`entry_draft`], [`new_draft`]), a delete's question ([`delete_ask`]), the
//! change itself, on a copy ([`change_make`]), its file and signature
//! ([`change_seal`]), the server's newer copies ([`vault_update`]) and the two
//! ends ([`change_done`], [`change_drop`]).
//!
//! Every change is larsal-core's own function, the one the Mac calls, the merge
//! is its `merge`, and the file is larsal-format's `save`. Here are the input
//! fields, the JSON, the order of the calls and what is kept between them.
//!
//! Guarantees:
//! - the open vault changes only in [`change_done`] and [`vault_update`]; after
//!   every status but 0 it is as before, and so is what is kept, but for the
//!   copy of the change before;
//! - nothing a caller chose is ever signed: [`change_seal`] builds the one
//!   message from the open vault's id, the version after the one it holds and
//!   the file it just made (WEB-04.10);
//! - no reply holds the text of a field the vault protects (WEB-01.5);
//! - nobody says here how a `PUT` ended, so every sealed file counts as one the
//!   server may still store, until a newer copy is taken in, a save succeeds or
//!   the lock (WEB-04.6).
#![forbid(unsafe_code)]

use super::browse::reply;
use super::{
    Open, Reply, ServerCopy, Session, Status, afford, fields, format_status, hex, seconds, sha256,
    signed, text, unsealed,
};
use crate::host;
use larsal_core::merge::{self, Kind, Options, same_version};
use larsal_core::recycle::{self, References};
use larsal_core::{edit, guard, origin, tags, view};
use larsal_crypto::base64::{self, Form};
use larsal_crypto::pq;
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_crypto::sign::field_list;
use larsal_format::header::header_settings;
use larsal_format::keys::{Credentials, TransformedKey};
use larsal_format::limits::Limit;
use larsal_format::{Saved, SavedFile};
use larsal_model::custom_data::clean_key;
use larsal_model::json::Value;
use larsal_model::{
    CustomData, CustomDataItem, Entry, Field, FileVersion, Time, Uuid, Vault, json,
};
use larsal_proto::account::upload_message;
use larsal_proto::messages::{Id, VaultId};
use larsal_proto::routes::{etag, etag_version};
use std::collections::HashMap;
use std::time::Duration;

/// The fields of WEB-04.1 as `change_make` names them: the format's own names,
/// and `Tags` for the tags, as one text (MOD-07.3).
const FIELDS: [&str; 6] = ["Title", "UserName", "Password", "URL", "Notes", TAGS];
const TAGS: &str = "Tags";

/// What one group, entry or earlier version takes in a vault's document beside
/// its texts ([`weight`]).
const OBJECT: usize = 768;
/// The same for one field, attachment or association of it.
const PIECE: usize = 96;
/// What a save and an opening take for any vault: the reader's and gzip's own
/// buffers.
const FIXED: usize = 5 << 20;

/// What this module keeps between calls (WEB-04.9's last column).
#[derive(Default)]
pub struct Change {
    /// The open editor or question, one at a time.
    doing: Option<Doing>,
    /// The copy with the change, after [`change_make`].
    made: Option<Box<Made>>,
    /// The deletes whose open end a newer copy ended, for the next
    /// [`delete_ask`] alone (WEB-04.6).
    settled: Vec<(Uuid, Place)>,
    /// What is kept for each vault until the lock, whichever is open.
    vaults: HashMap<VaultId, Kept>,
}

/// What is kept for one vault.
struct Kept {
    /// The highest version seen, and its file (WEB-04.5 step 2).
    highest: ServerCopy,
    /// The files sealed since: each may still be stored (WEB-04.6).
    sealed: Vec<Sealed>,
}

/// One sealed file.
pub(super) struct Sealed {
    sha: [u8; 32],
    /// A delete's entry and where it would go.
    delete: Option<(Uuid, Place)>,
}

/// Where a delete puts an entry (MOD-04.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    Bin,
    Gone,
}

enum Doing {
    Edit(Editor),
    Delete(Question),
}

/// The open editor of one entry.
struct Editor {
    /// The entry as it was when the editor opened; of a new one its id and the
    /// text [`new_draft`] gave.
    opened: Entry,
    new: bool,
    /// Each file this editor sealed, in order.
    tries: Vec<Try>,
    /// The entry as this page's own files brought it back.
    own: Vec<Entry>,
    /// A newer copy that is not this page's own came in since the opening.
    others: bool,
}

/// What one try did to the editor's entry: the difference is what it changed.
struct Try {
    found: Entry,
    sent: Entry,
}

/// The open question of a delete.
struct Question {
    /// The entry and its group as the question saw them.
    entry: Entry,
    group: Uuid,
    place: Place,
    referenced: bool,
    others: bool,
}

/// The copy of the open vault that a save sends.
struct Made {
    vault: Vault,
    edit: Option<Try>,
    delete: Option<(Uuid, Place)>,
    /// After [`change_seal`]: what the open vault needs of the file.
    file: Option<File>,
}

struct File {
    sha: [u8; 32],
    key: TransformedKey,
    version: FileVersion,
}

/// What [`change_make`] found to do.
enum Outcome {
    /// The entry to edit is gone, or in the bin.
    Gone,
    /// The delete must be asked again.
    Ask,
    /// Nothing stored would change.
    Same,
    /// The copy with the change.
    Made(Box<Made>, Words),
}

/// WEB-04.5's words for a save that altered the entry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Words {
    /// On the entry as this page knew it.
    Own,
    /// On top of another device's version, which is the newest in the history.
    Both,
    /// The same in a vault whose limits kept no such item (MOD-03.8).
    BothNoHistory,
}

impl Words {
    /// The message a save ends with, when `others` says that another device's
    /// copy came in since the opening.
    fn message(self, others: bool) -> &'static str {
        match self {
            Self::Both => "MSG-WEB-SAVED-BOTH",
            Self::BothNoHistory => "MSG-WEB-SAVED-BOTH-NO-HISTORY",
            Self::Own if others => "MSG-WEB-SAVED-MERGED",
            Self::Own => "MSG-WEB-SAVED",
        }
    }
}

impl Change {
    /// Another vault opens, or another account: nothing is left of the open
    /// vault's editor, question and change. What is kept for each vault stays.
    pub(super) fn close(&mut self) {
        self.doing = None;
        self.made = None;
        self.settled.clear();
    }

    /// WEB-04.5 step 2: whether `copy` is newer than the newest copy of `vault`
    /// this session has seen.
    ///
    /// # Errors
    /// 8 for an older version, and for that one with other bytes.
    pub(super) fn newer(&self, vault: &VaultId, copy: &ServerCopy) -> Result<bool, Status> {
        let Some(Kept { highest, .. }) = self.vaults.get(vault) else {
            return Ok(true);
        };
        if copy.version < highest.version
            || (copy.version == highest.version && copy.sha != highest.sha)
        {
            return Err(Status::Older);
        }
        Ok(copy.version > highest.version)
    }

    /// `copy` of `vault` is the open vault now: the newest seen. Every `PUT`
    /// before it names a version that is gone, so no file sealed before can
    /// still be stored; they are given back.
    pub(super) fn taken(&mut self, vault: VaultId, copy: ServerCopy) -> Vec<Sealed> {
        let now = Kept {
            highest: copy,
            sealed: Vec::new(),
        };
        self.vaults
            .insert(vault, now)
            .map_or_else(Vec::new, |before| before.sealed)
    }

    /// The names of what is kept, for the tests that a lock leaves nothing.
    #[cfg(test)]
    pub(super) fn kept(&self) -> impl Iterator<Item = &'static str> {
        let Self {
            doing,
            made,
            settled,
            vaults,
        } = self;
        [
            ("doing", doing.is_some()),
            ("made", made.is_some()),
            ("settled", !settled.is_empty()),
            ("vaults", !vaults.is_empty()),
        ]
        .into_iter()
        .filter_map(|(name, held)| held.then_some(name))
    }

    /// An editor or a question opens, in place of the one before.
    fn open(&mut self, doing: Doing) {
        self.close();
        self.doing = Some(doing);
    }
}

impl Doing {
    fn edit(opened: Entry, new: bool) -> Self {
        Self::Edit(Editor {
            opened,
            new,
            tries: Vec::new(),
            own: Vec::new(),
            others: false,
        })
    }
}

impl Editor {
    /// The change of WEB-04.4 step 1 and WEB-04.6 on a copy of `vault`: the
    /// fields of `typed`, and back to its value before this editor's tries each
    /// other one that such a try set. A new entry goes into `group`; once the
    /// vault holds it, its save is an edit like any other, with what
    /// [`new_draft`] gave as the text the editor opened with.
    fn make(
        &self,
        vault: &Vault,
        group: Option<Uuid>,
        typed: &[(&'static str, SecretString)],
        now: Duration,
    ) -> Result<Outcome, Status> {
        let typed = |name: &str| typed.iter().find(|(n, _)| *n == name).map(|(_, t)| t);
        let id = self.opened.uuid;
        let Some((e, at)) = find(vault, id) else {
            return match group {
                Some(group) if !deleted(vault, id) => self.add(vault, group, typed, now),
                _ => Ok(Outcome::Gone),
            };
        };
        if recycle::group_in_bin(vault, at) {
            return Ok(Outcome::Gone);
        }
        let mut set = Vec::new();
        for name in FIELDS {
            let left = |t: &&SecretString| self.new && **t == held(&self.opened, name);
            match typed(name).filter(|t| !left(t)) {
                Some(t) => set.push((name, SecretString::from(t.expose()))),
                None => set.extend(self.before(name, e).map(|t| (name, t))),
            }
        }
        let mut copy = vault.duplicate();
        let edited = edit::edit_entry(&mut copy, id, later(now, e), |e| {
            for (name, value) in &set {
                put(e, name, value, vault);
            }
        });
        if !edited.map_err(|e| refused(&e))? {
            return Ok(Outcome::Same);
        }
        let (sent, _) = find(&copy, id).ok_or(Status::Other)?;
        let known = self.tries.iter().map(|t| &t.sent).chain(&self.own);
        let words = if std::iter::once(&self.opened)
            .chain(known)
            .any(|k| same_version(k, e))
        {
            Words::Own
        } else if sent.history.last().is_some_and(|h| same_version(h, e)) {
            Words::Both
        } else {
            Words::BothNoHistory
        };
        let edit = Try {
            found: e.duplicate(false),
            sent: sent.duplicate(false),
        };
        Ok(Outcome::Made(Made::of(copy, Some(edit), None), words))
    }

    /// The new entry itself (MOD-01.22, MOD-01.25), under the id of its editor,
    /// in `group`, or in the root group when that one is gone or in the bin.
    fn add<'t>(
        &self,
        vault: &Vault,
        group: Uuid,
        typed: impl Fn(&str) -> Option<&'t SecretString>,
        now: Duration,
    ) -> Result<Outcome, Status> {
        let group = if recycle::can_create_in(vault, group) {
            group
        } else {
            vault.root.uuid
        };
        let mut e = edit::new_entry(vault, group, true).map_err(|e| refused(&e))?;
        e.uuid = self.opened.uuid;
        for name in FIELDS {
            match typed(name) {
                Some(t) => put(&mut e, name, t, vault),
                None => put(&mut e, name, &held(&self.opened, name), vault),
            }
        }
        let mut copy = vault.duplicate();
        let id = edit::add_entry(&mut copy, group, e, seconds(now)).map_err(|e| refused(&e))?;
        let (sent, _) = find(&copy, id).ok_or(Status::Other)?;
        let edit = Try {
            found: self.opened.duplicate(false),
            sent: sent.duplicate(false),
        };
        let made = Made::of(copy, Some(edit), None);
        Ok(Outcome::Made(made, Words::Own))
    }

    /// WEB-04.6: what the field `name` of `e` held before the tries of this
    /// editor that set it, while it still holds what one of them sent: its
    /// value when the editor opened, or a newer one of another device that a
    /// try replaced. `None` when no try set the value it holds.
    fn before(&self, name: &str, e: &Entry) -> Option<SecretString> {
        let mut holds = held(e, name);
        let mut back = false;
        for t in self.tries.iter().rev() {
            let (found, sent) = (held(&t.found, name), held(&t.sent, name));
            if sent == holds && found != sent {
                (holds, back) = (found, true);
            }
        }
        back.then_some(holds)
    }
}

impl Question {
    /// The delete of MOD-04.4 on a copy of `vault`, as long as it is still the
    /// one the question asked about (WEB-04.5).
    fn make(&self, vault: &Vault, now: Duration) -> Result<Outcome, Status> {
        let id = self.entry.uuid;
        let Some((e, group)) = find(vault, id) else {
            return Ok(Outcome::Same);
        };
        let place = place(vault, group);
        if self.place == Place::Bin && recycle::group_in_bin(vault, group) {
            return Ok(Outcome::Same);
        }
        if place != self.place
            || group != self.group
            || !same_version(e, &self.entry)
            || (place == Place::Gone && referenced(vault, id))
        {
            return Ok(Outcome::Ask);
        }
        let mut at = later(now, e);
        if place == Place::Bin && recycle::bin_id(vault).is_none() {
            // A first bin older than the setting it replaces loses the next
            // merge (MOD-11.19).
            at = at.max(past(vault.meta.recycle_bin_changed));
        }
        let mut copy = vault.duplicate();
        // Nothing refers to it: checked above, so the answer is never asked.
        let done = recycle::delete_entries(&mut copy, &[id], at, |_, _| References::Skip);
        if done.map_err(|e| refused(&e))?.skipped > 0 {
            return Ok(Outcome::Ask);
        }
        let made = Made::of(copy, None, Some((id, place)));
        Ok(Outcome::Made(made, Words::Own))
    }
}

impl Made {
    fn of(vault: Vault, edit: Option<Try>, delete: Option<(Uuid, Place)>) -> Box<Self> {
        Box::new(Self {
            vault,
            edit,
            delete,
            file: None,
        })
    }
}

// ---------------------------------------------------------------------------
// The operations.

/// `entry_draft` (WEB-04.2). Field: an entry id. Reply, as JSON:
/// `{"fields":[{"name","text","protected","filled"}],"password","tags"}`: the
/// title, the user name, the website and the notes under their names in
/// [`change_make`], each as stored, `text` null for one the vault protects and
/// `filled` for one that is not empty; whether the entry has a password; its
/// tags. Kept: the entry as it is now, in place of an editor or a question
/// before.
///
/// # Errors
/// 7 with no open vault, and for an entry that is gone or in the bin; 1 for a
/// field that does not read.
pub fn entry_draft(s: &mut Session, input: &[u8]) -> Reply {
    let vault = &s.vault.as_ref().ok_or(Status::Other)?.opened.vault;
    let [entry] = fields::<1>(input)?;
    let (e, group) = find(vault, id(entry)?).ok_or(Status::Other)?;
    if recycle::group_in_bin(vault, group) {
        return Err(Status::Other);
    }
    let texts: Vec<Value> = ["Title", "UserName", "URL", "Notes"]
        .iter()
        .map(|name| {
            let text = view::shown(vault, e, name);
            json!({
                "name": *name,
                "text": text.map_or(Value::Null, Value::from),
                "protected": text.is_none(),
                "filled": !e.value(name).is_empty(),
            })
        })
        .collect();
    let given = reply(&json!({
        "fields": texts,
        "password": !e.value("Password").is_empty(),
        "tags": e.tags().to_vec(),
    }));
    let editor = Doing::edit(e.duplicate(false), false);
    s.change.open(editor);
    given
}

/// `new_draft` (WEB-04.2). No fields. Reply, as JSON: `{"username"}`, the
/// vault's default user name (MOD-01.22). Kept: it and the new entry's id, in
/// place of an editor or a question before.
///
/// # Errors
/// 7 with no open vault, or when the random import fails; 1 with any input.
pub fn new_draft(s: &mut Session, input: &[u8]) -> Reply {
    let vault = &s.vault.as_ref().ok_or(Status::Other)?.opened.vault;
    if !input.is_empty() {
        return Err(Status::Unreadable);
    }
    let e = edit::new_entry(vault, vault.root.uuid, false).map_err(|e| refused(&e))?;
    let given = reply(&json!({ "username": e.value("UserName") }));
    s.change.open(Doing::edit(e, true));
    given
}

/// `delete_ask` (WEB-04.7). Field: an entry id. Reply, as JSON:
/// `{"done":true}` when an earlier delete of it, whose end was open, is done by
/// now (WEB-04.6), and then nothing is open; else `{"done":false,"forever",
/// "referenced"}`: whether the delete would be for good, and whether other
/// entries hold a reference to it (MOD-04.6). Kept: the entry as it is now and
/// what the delete would do, in place of an editor or a question before.
///
/// # Errors
/// 7 with no open vault, and for an entry that is gone; 1 for a field that does
/// not read.
pub fn delete_ask(s: &mut Session, input: &[u8]) -> Reply {
    let vault = &s.vault.as_ref().ok_or(Status::Other)?.opened.vault;
    let [entry] = fields::<1>(input)?;
    let id = id(entry)?;
    let found = find(vault, id);
    let done = s.change.settled.iter().any(|(of, place)| {
        let there = |(_, group): &(&Entry, Uuid)| {
            *place == Place::Bin && recycle::group_in_bin(vault, *group)
        };
        *of == id && found.as_ref().is_none_or(there)
    });
    if done {
        s.change.close();
        return reply(&json!({ "done": true }));
    }
    let (e, group) = found.ok_or(Status::Other)?;
    let question = Question {
        entry: e.duplicate(false),
        group,
        place: place(vault, group),
        referenced: referenced(vault, id),
        others: false,
    };
    let given = reply(&json!({
        "done": false,
        "forever": question.place == Place::Gone,
        "referenced": question.referenced,
    }));
    s.change.open(Doing::Delete(question));
    given
}

/// `change_make` (WEB-04.4 step 1). Fields: `edit` and the entry id, or `new`
/// and a group id, and then a name of [`FIELDS`] and a text for each input that
/// counts; or `delete` and the entry id. Reply, as JSON: `{"result"}`, one of
/// `made`, `same` (nothing to send: the save has ended), `gone` and `ask`; with
/// the first two also `message`, the id of the message the save ends with, and
/// `entry`, the entry's id. Kept: after `made` the copy with the change; after
/// `same` nothing of the editor or the question; else the editor or the
/// question alone.
///
/// A change that alters nothing is `made` all the same while a file sealed
/// before may still be stored, so that a late one gets 412, and while the
/// server's copy has lost something, so that it gets it back.
///
/// # Errors
/// 7 without an open editor or question of this entry, for any other field
/// name, and for a delete for good of an entry that others refer to; 1 for
/// fields that do not read; 9 over a limit of MOD-01.9; 10 when there is no
/// room for a copy of the vault.
pub fn change_make(s: &mut Session, input: &[u8], now: Duration) -> Reply {
    let open = s.vault.as_ref().ok_or(Status::Other)?;
    let vault = &open.opened.vault;
    let doing = s.change.doing.as_ref().ok_or(Status::Other)?;
    let parts = every(input)?;
    let [what, of, pairs @ ..] = &parts[..] else {
        return Err(Status::Unreadable);
    };
    let (what, of, typed) = (
        text(what).ok_or(Status::Unreadable)?,
        id(of)?,
        typed(pairs)?,
    );
    let room_for_copy = || room(weight(vault).0);
    let (outcome, entry, others) = match (what, doing) {
        ("edit", Doing::Edit(ed)) if !ed.new && ed.opened.uuid == of => {
            room_for_copy()?;
            (ed.make(vault, None, &typed, now)?, of, ed.others)
        }
        ("new", Doing::Edit(ed)) if ed.new => {
            room_for_copy()?;
            let made = ed.make(vault, Some(of), &typed, now)?;
            (made, ed.opened.uuid, ed.others)
        }
        ("delete", Doing::Delete(q))
            if q.entry.uuid == of
                && typed.is_empty()
                && !(q.place == Place::Gone && q.referenced) =>
        {
            room_for_copy()?;
            (q.make(vault, now)?, of, q.others)
        }
        ("edit" | "new" | "delete", _) => return Err(Status::Other),
        _ => return Err(Status::Unreadable),
    };
    s.change.settled.clear();
    s.change.made = None;
    let waiting = |k: &Kept| !k.sealed.is_empty();
    let (result, words) = match outcome {
        Outcome::Gone => return reply(&json!({ "result": "gone" })),
        Outcome::Ask => return reply(&json!({ "result": "ask" })),
        Outcome::Made(made, words) => {
            s.change.made = Some(made);
            ("made", words)
        }
        Outcome::Same if open.lost || s.change.vaults.get(&open.id).is_some_and(waiting) => {
            s.change.made = Some(Made::of(vault.duplicate(), None, None));
            ("made", Words::Own)
        }
        Outcome::Same => {
            s.change.doing = None;
            ("same", Words::Own)
        }
    };
    reply(&json!({
        "result": result,
        "message": words.message(others),
        "entry": hex(entry),
    }))
}

/// `change_seal` (WEB-04.4 step 2). No fields. Reply: the vault file of the
/// copy with the change, its `Upload-Signature` line, the `ETag` of the version
/// it replaces, for `If-Match`, and the SHA-256 of that version's file in 64
/// lowercase hex digits, for `Version-Hash` (E19-S2). The file is
/// larsal-format's `save`: fresh random values, read back before it is given
/// out, under the credentials the vault opened with. The signature is the
/// account's over SYN-01.7's message, built here. Kept: what WEB-04.6 says of
/// the file and of the try.
///
/// # Errors
/// 7 without a copy that [`change_make`] made, for one sealed already, and when
/// the random import fails; 1 with any input, and for an iteration count over
/// larsal-crypto's limit; 4 for the key derivation's memory; 9 over a limit of
/// FMT-08.12; 10 when there is no room for the file. Then nothing was given
/// out and the same call may come again.
pub fn change_seal(s: &mut Session, input: &[u8]) -> Reply {
    let account = s.account.as_ref().ok_or(Status::Other)?;
    let open = s.vault.as_ref().ok_or(Status::Other)?;
    let made = s.change.made.as_mut().ok_or(Status::Other)?;
    if made.file.is_some() {
        return Err(Status::Other);
    }
    if !input.is_empty() {
        return Err(Status::Unreadable);
    }
    let next = open.version.checked_add(1).ok_or(Status::Other)?;
    let (_, _, kdf) = header_settings(&made.vault.encryption, Vec::new());
    afford(&mut s.refused_mib, s.ceiling, &kdf)?;
    let (document, files) = weight(&made.vault);
    // larsal-format's `save`: the buffer of the document doubles as it grows,
    // so it and those before it take up to twice the next power of two; beside
    // it come first the reader's own check, then the document once more. An
    // attachment is there up to six times: packed and sealed in buffers that
    // double too, in the file, and in the reply.
    let doubled = document.checked_next_power_of_two().unwrap_or(usize::MAX);
    room(sum(&[
        doubled.saturating_mul(2),
        document,
        files.saturating_mul(6),
        FIXED,
    ]))?;
    let saved = larsal_format::save(
        &made.vault,
        &Credentials {
            password: Some(&open.password),
            key_file: Some(&open.key_file),
            hardware_key: None,
        },
        Some(&open.opened.key),
        &mut host::web_host(s.ceiling),
        &host::limits(),
        None,
        host::clock,
    );
    let file = match saved {
        Ok(Saved::File(file)) => *file,
        Ok(Saved::Ask(_)) => return Err(Status::Other),
        Err(larsal_format::Error::TooLarge(limit)) if limit != Limit::KdfCost => {
            return Err(Status::TooLarge);
        }
        Err(e) => return Err(format_status(e)),
    };
    let SavedFile {
        bytes,
        version,
        key,
    } = file;
    let sha = sha256(&bytes)?;
    let message = upload_message(&open.id, next, &sha).map_err(other)?;
    let signature = pq::composite_sign(&account.identity, &message).map_err(other)?;
    let line = base64::encode(Form::Url, &signature);
    let kept = s.change.vaults.get_mut(&open.id).ok_or(Status::Other)?;
    let (replaces, hash) = (etag(open.version), kept.highest.hash());
    let reply = [
        &bytes,
        line.as_bytes(),
        replaces.as_bytes(),
        hash.as_bytes(),
    ];
    let given = field_list(&reply).map_err(other)?;
    kept.sealed.push(Sealed {
        sha,
        delete: made.delete,
    });
    if let (Some(Doing::Edit(ed)), Some(t)) = (&mut s.change.doing, made.edit.take()) {
        ed.tries.push(t);
    }
    made.file = Some(File { sha, key, version });
    Ok(Some(SecretBytes::new(given)))
}

/// `vault_update` (WEB-04.5). Fields: the bytes of the server's copy, its
/// `ETag`, `Upload-Signature` and `Upload-Signer`. In this order: the signature
/// (status 3); the version and its bytes against the highest seen (status 8);
/// the key derivation's memory (status 4) and the room for the copy beside the
/// open vault (status 10); the opening with the kept credentials; a merge with
/// MOD-11, the copy the target and the open vault the source. The result is the
/// open vault. Reply, as JSON: `{"hash","lost"}`: the SHA-256 of the copy's
/// file, which the open vault now is or is merged with, in 64 lowercase hex
/// digits, for `Version-Hash` (E19-S2); whether the server's copy has lost
/// something this vault holds (WEB-04.5 step 4), as it stands now. The version
/// the vault holds already, with the same bytes, changes nothing.
///
/// # Errors
/// 7 with no open vault; 1 for fields that do not read, for a copy of another
/// vault, and for an iteration count over larsal-crypto's limit; 2 for one
/// under other credentials; 3, 4, 8 and 10 as above; 5 for a format this build
/// does not read. Then no open end has ended.
pub fn vault_update(s: &mut Session, input: &[u8], now: Duration) -> Reply {
    let account = s.account.as_ref().ok_or(Status::Other)?;
    let open = s.vault.as_mut().ok_or(Status::Other)?;
    let [file, etag, signature, signer] = fields::<4>(input)?;
    let copy = signed(account, &open.id, [etag, file, signature, signer])?;
    if s.change.newer(&open.id, &copy)? {
        take_in(open, file, (&mut s.refused_mib, s.ceiling), now)?;
        open.version = copy.version;
        s.ratings.clear();
        s.change.came(open, copy);
    }
    reply(&json!({ "hash": copy.hash(), "lost": open.lost }))
}

/// WEB-04.5 steps 3 and 4: `file` opened and the open vault merged into it.
fn take_in(
    open: &mut Open,
    file: &[u8],
    (refused_mib, ceiling): (&mut Option<u64>, u64),
    now: Duration,
) -> Result<(), Status> {
    let mine = &open.opened.vault;
    // The copy is about as large as the open vault, or grew by its file. Its
    // document, its vault and what the reader keeps beside them; its
    // attachments unpacked and in the vault.
    let (document, files) = weight(mine);
    let beside = sum(&[
        document.saturating_mul(3),
        files.saturating_mul(2),
        file.len().saturating_mul(2),
        FIXED,
    ]);
    let credentials = (&open.password, &open.key_file);
    let mut copy = unsealed(file, credentials, (refused_mib, ceiling), beside)?;
    if copy.vault.root.uuid != mine.root.uuid {
        return Err(Status::Unreadable);
    }
    let lost = guard::newest(&copy.vault, copy.vault.read_version)
        < guard::newest(mine, mine.read_version);
    let options = Options::new(Kind::ServerSync);
    merge::merge(&mut copy.vault, mine, &options, seconds(now)).map_err(other)?;
    open.opened = copy;
    open.lost |= lost;
    Ok(())
}

impl Change {
    /// The bookkeeping of a newer `copy` that `open` now holds: whose it was,
    /// for the words at the end (WEB-04.5), and which deletes it settles
    /// (WEB-04.6). A file of this page's own was sealed after the copy before
    /// it came in, so it has lost nothing.
    fn came(&mut self, open: &mut Open, copy: ServerCopy) {
        let ended = self.taken(open.id, copy);
        let own = ended.iter().any(|f| f.sha == copy.sha);
        open.lost &= !own;
        self.made = None;
        self.settled
            .extend(ended.into_iter().filter_map(|f| f.delete));
        match &mut self.doing {
            Some(Doing::Edit(ed)) if own => {
                let e = find(&open.opened.vault, ed.opened.uuid);
                ed.own.extend(e.map(|(e, _)| e.duplicate(false)));
            }
            Some(Doing::Edit(Editor { others, .. }) | Doing::Delete(Question { others, .. })) => {
                *others |= !own;
            }
            None => {}
        }
    }
}

/// `change_done` (WEB-04.4 step 4). Field: the `ETag` of the server's 200. The
/// copy with the change is the open vault, and its version and file the highest
/// seen. No reply. Kept: nothing of the editor, the question or an open end.
///
/// # Errors
/// 7 without a sealed copy, and for any version but the next; 1 for a field
/// that does not read. Then nothing changes.
pub fn change_done(s: &mut Session, input: &[u8]) -> Reply {
    let open = s.vault.as_mut().ok_or(Status::Other)?;
    let file = s.change.made.as_ref().and_then(|m| m.file.as_ref());
    let sha = file.ok_or(Status::Other)?.sha;
    let [tag] = fields::<1>(input)?;
    let version = text(tag).and_then(etag_version).ok_or(Status::Unreadable)?;
    if Some(version) != open.version.checked_add(1) {
        return Err(Status::Other);
    }
    let Some(Made {
        mut vault,
        file: Some(file),
        ..
    }) = s.change.made.take().map(|made| *made)
    else {
        return Err(Status::Other);
    };
    vault.read_version = Some(file.version);
    open.opened.vault = vault;
    open.opened.key = file.key;
    open.version = version;
    open.lost = false;
    s.change.taken(open.id, ServerCopy { version, sha });
    s.change.close();
    Ok(None)
}

/// `change_drop` (WEB-04.8). No fields, no reply. Nothing is left of the editor
/// or the question; the open vault and every open end stay.
///
/// # Errors
/// 7 with no open vault; 1 with any input.
pub fn change_drop(s: &mut Session, input: &[u8]) -> Reply {
    if s.vault.is_none() {
        return Err(Status::Other);
    }
    if !input.is_empty() {
        return Err(Status::Unreadable);
    }
    s.change.close();
    Ok(None)
}

// ---------------------------------------------------------------------------
// What they share.

fn other<E>(_: E) -> Status {
    Status::Other
}

/// WEB-04.9's status of a change larsal-core refuses.
fn refused(e: &larsal_core::Error) -> Status {
    use larsal_core::Error as E;
    match e {
        E::FieldTooLarge | E::TooLarge => Status::TooLarge,
        _ => Status::Other,
    }
}

/// An id of 32 lowercase hex digits.
fn id(bytes: &[u8]) -> Result<Uuid, Status> {
    let id = text(bytes).and_then(Id::parse).ok_or(Status::Unreadable)?;
    Ok(Uuid(*id.as_bytes()))
}

/// All the fields of an input, however many (WEB-01.4).
fn every(input: &[u8]) -> Result<Vec<&[u8]>, Status> {
    let mut out = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let (len, tail) = rest.split_first_chunk::<4>().ok_or(Status::Unreadable)?;
        let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| Status::Unreadable)?;
        let (field, tail) = tail.split_at_checked(len).ok_or(Status::Unreadable)?;
        out.push(field);
        rest = tail;
    }
    Ok(out)
}

/// `change_make`'s pairs, each text as the Mac stores it: one space for each
/// line break in a one-line field (MOD-01.5), tags as their set (MOD-07.3).
///
/// # Errors
/// 7 for a name that is not one of [`FIELDS`]; 1 for a name with no text, one
/// given twice, or a text that is not UTF-8.
fn typed(pairs: &[&[u8]]) -> Result<Vec<(&'static str, SecretString)>, Status> {
    let mut out: Vec<(&'static str, SecretString)> = Vec::new();
    let (pairs, rest) = pairs.as_chunks::<2>();
    for [name, value] in pairs {
        let name = FIELDS.into_iter().find(|n| n.as_bytes() == *name);
        let name = name.ok_or(Status::Other)?;
        let value = text(value).ok_or(Status::Unreadable)?;
        if out.iter().any(|(n, _)| *n == name) {
            return Err(Status::Unreadable);
        }
        let value = match name {
            "Title" | "UserName" | "URL" => screened(value),
            TAGS => joined(&tags::from_text(value)),
            _ => SecretString::from(value),
        };
        out.push((name, value));
    }
    if rest.is_empty() {
        Ok(out)
    } else {
        Err(Status::Unreadable)
    }
}

/// [`edit::screen_line`] in one pass (MOD-01.5: CR LF, CR and LF each one
/// space), into one buffer as long as `text`, which never grows: the only copy
/// of the typed text is the one that is wiped (rule 4).
fn screened(text: &str) -> SecretString {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                chars.next_if_eq(&'\n');
                out.push(' ');
            }
            '\n' => out.push(' '),
            c => out.push(c),
        }
    }
    SecretString::new(out)
}

/// Tags as one text that [`tags::from_text`] reads back to the same set.
fn joined(tags: &[String]) -> SecretString {
    SecretString::new(tags.join(";"))
}

/// What `e` holds in the field `name` of [`FIELDS`].
fn held(e: &Entry, name: &str) -> SecretString {
    if name == TAGS {
        joined(e.tags())
    } else {
        SecretString::from(e.value(name))
    }
}

/// Sets the field `name` of [`FIELDS`] in an entry of `vault`; the field keeps
/// its own protection, and a Password gets its own flag, as import's `set()`
/// gives it (MOD-12.17). A text that the file protects, by its own flag or the
/// vault's, as the writer writes it (larsal-format's document/write.rs), stays
/// as typed; any other goes without the characters a save drops (FMT-12.25),
/// so it is the text that this page's own file brings back. Since MOD-12.17
/// this rule and [`view::is_protected`] agree for every Password: the view
/// hides it (F-272), and the file protects it.
fn put(e: &mut Entry, name: &str, value: &SecretString, vault: &Vault) {
    if name == TAGS {
        e.set_tags(tags::from_text(&clean_key(value.expose())));
        return;
    }
    let protected = e.field(name).is_some_and(|f| f.protected) || name == "Password";
    let mut field = Field {
        value: SecretString::from(value.expose()),
        protected,
    };
    if !(field.protected || vault.meta.memory_protection.for_field(name)) {
        field.value = SecretString::new(clean_key(value.expose()));
    }
    e.set_field(name.to_owned(), field);
}

/// Live entry `id` and the id of its group; the first in tree order when a
/// file repeats an id.
fn find(vault: &Vault, id: Uuid) -> Option<(&Entry, Uuid)> {
    vault.root.subtree().into_iter().find_map(|g| {
        let e = g.entries.iter().find(|e| e.uuid == id)?;
        Some((e, g.uuid))
    })
}

/// Entry `id` was deleted for good: its record, or with a share known its row
/// (FMT-15.7, INT-08.32).
fn deleted(vault: &Vault, id: Uuid) -> bool {
    let rows = origin::read_rows(&vault.meta.custom_data);
    vault.deleted_objects.iter().any(|d| d.uuid == id) || rows.keys().any(|(of, _)| *of == id)
}

/// Where a delete puts an entry of `group` (MOD-04.4).
fn place(vault: &Vault, group: Uuid) -> Place {
    if vault.meta.recycle_bin_enabled && !recycle::group_in_bin(vault, group) {
        Place::Bin
    } else {
        Place::Gone
    }
}

/// Other entries refer to `id` (MOD-04.6).
fn referenced(vault: &Vault, id: Uuid) -> bool {
    !recycle::referencing(vault, id, &[]).is_empty()
}

/// The time of a change of `e` (WEB-04.4 step 1): `now`, or one second past its
/// latest change or move when the clock is behind that. A merge would bring
/// back the version a change with an older time replaced (MOD-11.11).
fn later(now: Duration, e: &Entry) -> Time {
    let last = e.times.last_modification.max(e.times.location_changed);
    seconds(now).max(past(last))
}

fn past(t: Time) -> Time {
    Time(t.0.saturating_add(1))
}

fn sum(parts: &[usize]) -> usize {
    parts.iter().copied().fold(0, usize::saturating_add)
}

/// About how large the document is that a save of `v` writes, never less, and
/// apart from it the attachments. A copy of `v` in memory takes less than the
/// document, and shares the attachments.
///
/// ponytail: what another app left in the file and no part of Larsal reads is
/// not counted; count it when vaults that hold much of it must fit closely.
fn weight(v: &Vault) -> (usize, usize) {
    let (mut document, mut files) = (0_usize, 0_usize);
    let mut add = |parts: &[usize]| document = document.saturating_add(sum(parts));
    let items = |of: &CustomData| {
        let item = |i: &CustomDataItem| sum(&[OBJECT, written(&i.key), written(i.value.expose())]);
        of.items.iter().map(item).fold(0, usize::saturating_add)
    };
    let base64 = |len: usize| len.div_ceil(3).saturating_mul(4);
    add(&[
        OBJECT,
        items(&v.meta.custom_data),
        v.deleted_objects.len().saturating_mul(2 * PIECE),
    ]);
    for icon in &v.meta.custom_icons {
        add(&[OBJECT, base64(icon.data.len())]);
    }
    for g in v.root.subtree() {
        let texts = [&g.name, &g.notes, &g.tags].map(|t| written(t));
        add(&[OBJECT, sum(&texts), items(&g.custom_data)]);
        let versions = g.entries.iter();
        for e in versions.flat_map(|e| std::iter::once(e).chain(&e.history)) {
            add(&[OBJECT, items(&e.custom_data)]);
            for (name, field) in e.fields() {
                let text = field.value.expose();
                let text = if field.protected {
                    base64(text.len())
                } else {
                    written(text)
                };
                add(&[PIECE, written(name), text]);
            }
            for a in &e.attachments {
                add(&[PIECE, written(&a.name)]);
                files = files.saturating_add(a.data.len());
            }
            for a in &e.auto_type.associations {
                add(&[PIECE, written(&a.window), written(&a.sequence)]);
            }
            for tag in e.tags() {
                // Few bytes of the document, more of a copy.
                add(&[PIECE / 3, written(tag)]);
            }
        }
    }
    (document, files)
}

/// How long `text` is in the document (FMT-12.26).
fn written(text: &str) -> usize {
    let byte = |b: u8| match b {
        b'<' | b'>' => 4,
        b'&' | b'\r' => 5,
        b'"' => 6,
        _ => 1,
    };
    text.bytes().map(byte).fold(0, usize::saturating_add)
}

/// Status 10 when the browser cannot give `bytes` now: they are reserved in one
/// piece and given back at once, so the step that follows finds them instead of
/// a trap in its middle, as `reserve` does for a key derivation.
pub(super) fn room(bytes: usize) -> Result<(), Status> {
    let mut memory: Vec<u8> = Vec::new();
    memory
        .try_reserve_exact(bytes)
        .map_err(|_| Status::NoRoom)?;
    drop(memory);
    Ok(())
}

#[cfg(test)]
pub(super) mod tests;

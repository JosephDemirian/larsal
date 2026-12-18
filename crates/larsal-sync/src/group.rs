//! The signed member list on a Mac (E18-S2; SHR-02.1, SHR-02.9 to
//! SHR-02.11, SHR-02.13, SHR-02.14, CRY-05.9): making a family group,
//! reading `GET /v1/groups`, updating a group's list with SHR-02.9's checks
//! in the card's order, the pins of SHR-02.11, which groups this account
//! takes (SHR-02.10), the group's status and what it allows, and appending
//! an entry with `If-Match` on the head (SHR-02.7).
//!
//! Every entry is checked with larsal-proto's [`State::accept`] and the
//! [`Family`] policy, the code the server runs (SHR-02.6); a team list is
//! refused at step 6 with [`GroupMessage::NoTeams`] until E18-S6.
//!
//! Guarantees: a refused reply changes nothing (the state, the pins and the
//! head stay as they were); after [`GroupMessage::Fork`] the group's status
//! is [`Status::Error`] for good and this module sends no request for it;
//! the pins hold whole keys and every compare of a hash, key or pin is
//! constant time (CRY-04.11, larsal-crypto); entries are signed only with
//! this Mac's own account key (SYN-06.8). This module writes no log line:
//! [`not_taken_line`] gives the caller SHR-02.10's line, a count only.

use crate::client::{Fail, Server, Signer, other};
use larsal_crypto::account::{AccountKeys, pins_match};
use larsal_crypto::pq;
use larsal_crypto::random;
use larsal_crypto::secret::ct_eq;
use larsal_platform::net::Method;
use larsal_proto::limits::MAX_JSON;
use larsal_proto::members::{
    Action, Appended, Entry, Family, GroupItem, HASH, KeyCheck, Kind, Policy, Role, State, Step,
    consent_message, entry_body, read_entries, read_group_list,
};
use larsal_proto::messages::{AccountId, Id, VaultId};
use larsal_proto::routes;
use std::collections::{BTreeMap, BTreeSet};

/// What a refused reply shows (SHR-02.9, SHR-03.5). A pin that differs
/// (SHR-02.11) refuses no reply: it is [`Status::Blocked`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupMessage {
    /// `MSG-GROUP-ROLLBACK`: the server's head is below this Mac's.
    Rollback,
    /// `MSG-GROUP-FORK`: a current member signed an entry on another
    /// branch; the group stops on this Mac.
    Fork,
    /// `MSG-GROUP-BAD-LIST`: every other failure.
    BadList,
    /// `MSG-GROUP-NO-TEAMS`: a team list, refused until E18-S6.
    NoTeams,
}

/// A group's status on this Mac (SHR-02.9, SHR-02.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// In use.
    InUse,
    /// The last reply was refused (rollback or a bad list): nothing is
    /// uploaded, wrapped or signed until a later reply passes.
    Refused,
    /// After a fork, for good: only the user's `leave` (SHR-04.11).
    Error,
    /// A pin differs (SHR-02.11; shown as `MSG-GROUP-KEY-CHANGED`): the
    /// list is still read and checked; only a `remove` of a blocked account
    /// by a member who may remove it, and the user's `leave`.
    Blocked,
}

/// A refused reply: its message, and the entry and step when one entry
/// failed SHR-02.6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    /// The message.
    pub message: GroupMessage,
    /// The `seq` of the entry that failed, when one did.
    pub seq: Option<u64>,
    /// The step of SHR-02.6 it failed.
    pub step: Option<Step>,
}

impl Refusal {
    fn bad(seq: Option<u64>, step: Option<Step>) -> Self {
        Self {
            message: GroupMessage::BadList,
            seq,
            step,
        }
    }
}

/// This Mac's pins (SHR-02.11, SHR-02.16): account id to its whole
/// identity key and receiving key. Kept in local state, never synced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pins(pub BTreeMap<AccountId, (Vec<u8>, Vec<u8>)>);

impl Pins {
    /// The accounts among `state`'s members whose keys differ from a pin:
    /// the account id pinned with other keys, or its identity key pinned
    /// under another account id. Members with no pin are pinned now.
    fn check(&mut self, state: &State) -> BTreeSet<AccountId> {
        let mut conflicts = BTreeSet::new();
        for (id, m) in &state.members {
            let other_id = self
                .0
                .iter()
                .filter(|(pinned, _)| *pinned != id)
                .fold(false, |hit, (_, (ik, _))| hit | ct_eq(ik, &m.identity_key));
            let mine = match self.0.get(id) {
                Some((ik, kk)) => pins_match(ik, kk, &m.identity_key, &m.kem_key),
                None => true,
            };
            if other_id || !mine {
                conflicts.insert(*id);
            } else if !self.0.contains_key(id) {
                self.0
                    .insert(*id, (m.identity_key.clone(), m.kem_key.clone()));
            }
        }
        conflicts
    }
}

/// One group on this Mac (SHR-02.14): the server it lives on, its verified
/// state and head, its status, and the accounts that block it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// The server's address.
    pub server: String,
    /// The verified state (SHR-02.5); its head is this Mac's head.
    pub state: State,
    /// The status.
    pub status: Status,
    /// The members whose keys differ from a pin (SHR-02.11).
    pub blocked: BTreeSet<AccountId>,
}

/// What this Mac may do in a group (SHR-02.9, SHR-02.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// Open a version or a wrap from the server.
    Open,
    /// Upload a version of one of the group's vaults.
    Upload,
    /// Wrap a vault key.
    Wrap,
    /// Sign an entry of this action, about this account.
    Sign(Action, Option<AccountId>),
}

impl Group {
    /// A group read for the first time: its state is empty until a reply
    /// passes.
    #[must_use]
    pub fn new(server: &str, group_id: Id) -> Self {
        Self {
            server: server.to_owned(),
            state: State::new(group_id),
            status: Status::InUse,
            blocked: BTreeSet::new(),
        }
    }

    /// SHR-02.9 and SHR-02.11's gate. In use: all. After a refused reply:
    /// nothing until a later reply passes. After a fork: only this
    /// account's `leave` (SHR-04.11, completed by E18-S4). Blocked: the
    /// `leave`, and a `remove` of a blocked account by `me` when the policy
    /// lets `me` remove it (completed by E18-S4 and E18-S5).
    #[must_use]
    pub fn may(&self, me: &AccountId, act: Act) -> bool {
        let leave = act == Act::Sign(Action::Leave, Some(*me));
        match self.status {
            Status::InUse => true,
            Status::Refused => false,
            Status::Error => leave,
            Status::Blocked => {
                let Act::Sign(Action::Remove, Some(who)) = act else {
                    return leave;
                };
                let probe = draft(&self.state, me, Action::Remove).about(who);
                self.blocked.contains(&who) && Family.may_sign(&self.state, &probe)
            }
        }
    }

    /// SHR-02.10: this account takes the group only when its verified list
    /// holds the `create` this account signed or an `add` whose consent it
    /// made: then the state lists it with its own identity key (a create
    /// verifies with that key, an add's consent too), compared whole in
    /// constant time.
    #[must_use]
    pub fn takes(&self, me: &AccountId, my_identity: &[u8]) -> bool {
        self.state
            .members
            .get(me)
            .is_some_and(|m| ct_eq(&m.identity_key, my_identity))
    }
}

/// SHR-02.9 step 2's five conditions: this group; `seq` from 2 to the
/// head's `seq + 1`; the signer a member at this Mac's head; the signature verifies
/// with the key the list gives the signer before that `seq`; `prev` not
/// the hash this Mac holds for `seq − 1`.
fn is_fork(held: &State, e: &Entry) -> bool {
    let top = held.seq().saturating_add(1);
    if e.group_id != held.group_id || e.seq < 2 || e.seq > top {
        return false;
    }
    if !held.members.contains_key(&e.signer) {
        return false;
    }
    let Some(key) = held.key_before(&e.signer, e.seq) else {
        return false;
    };
    let Ok(message) = e.message() else {
        return false;
    };
    if pq::composite_verify(key, &message, &e.signature).is_err() {
        return false;
    }
    match held.hash_at(e.seq.saturating_sub(1)) {
        Some(mine) => !ct_eq(&mine, &e.prev),
        None => false,
    }
}

/// What a reply that passed gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passed {
    /// The state after the reply's entries.
    pub state: State,
    /// The pins after them.
    pub pins: Pins,
    /// The current members whose keys differ from a pin.
    pub blocked: BTreeSet<AccountId>,
    /// The reply's head is reached.
    pub reached: bool,
}

/// SHR-02.9: one reply of `entries/{held seq + 1}` checked on `held`, in
/// the card's order: rollback; then a fork (an entry that meets all five
/// conditions of step 2, looked for in the whole reply); then every other
/// failure (the `head` field against the reply and this Mac's head, an
/// entry that does not read, any entry that fails SHR-02.6). After each
/// entry the pins are compared with the members of the state (SHR-02.11).
///
/// # Errors
/// The [`Refusal`]; `held` and `pins` are then as they were.
pub fn check_reply(held: &State, pins: &Pins, reply: &[u8]) -> Result<Passed, Refusal> {
    let r = read_entries(reply).map_err(|_| Refusal::bad(None, None))?;
    let (head_seq, head_hash) = r.head;
    let (mine, mine_hash) = held.head();
    if head_seq < mine {
        return Err(Refusal {
            message: GroupMessage::Rollback,
            seq: None,
            step: None,
        });
    }
    if let Some(e) = r.entries.iter().flatten().find(|e| is_fork(held, e)) {
        return Err(Refusal {
            message: GroupMessage::Fork,
            seq: Some(e.seq),
            step: None,
        });
    }
    match r.entries.last() {
        None if head_seq > mine || !ct_eq(&head_hash, &mine_hash) => {
            return Err(Refusal::bad(None, None));
        }
        None => {}
        Some(Err(_)) => return Err(Refusal::bad(None, Some(Step(1)))),
        Some(Ok(last)) => {
            let same = last.hash().is_ok_and(|h| ct_eq(&h, &head_hash));
            if head_seq < last.seq || (head_seq == last.seq && !same) {
                return Err(Refusal::bad(Some(last.seq), None));
            }
        }
    }
    let mut state = held.clone();
    let mut pins = pins.clone();
    let mut blocked = pins.check(&state);
    for item in &r.entries {
        let e = item
            .as_ref()
            .map_err(|_| Refusal::bad(Some(state.seq().saturating_add(1)), Some(Step(1))))?;
        if let Err(step) = state.accept(e, &Family) {
            let team = e.kind == Some(Kind::Team) || state.kind == Some(Kind::Team);
            return Err(Refusal {
                message: if step == Step(6) && team {
                    GroupMessage::NoTeams
                } else {
                    GroupMessage::BadList
                },
                seq: Some(e.seq),
                step: Some(step),
            });
        }
        blocked = pins.check(&state);
    }
    let reached = state.seq() == head_seq;
    Ok(Passed {
        state,
        pins,
        blocked,
        reached,
    })
}

/// What an update came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Updated {
    /// The list is at the server's head (or the group is in Error, and
    /// nothing was asked).
    Done,
    /// A reply was refused: nothing changed but the status.
    Refused(Refusal),
    /// The server answers 403 for this group: this account was taken out
    /// (SHR-02.15; E18-S4 verifies that entry and wipes).
    Former,
    /// The server does not list this group for this account (404).
    Gone,
}

/// An unsigned entry on a state's head, every optional field empty.
#[derive(Debug, Clone)]
pub struct Draft(Entry);

/// An entry of `action` by `signer` on `state`'s head; the caller fills
/// its fields, then [`sign`]s it (m42 lead row 13 (k): this crate only).
#[must_use]
pub(crate) fn draft(state: &State, signer: &AccountId, action: Action) -> Draft {
    let (seq, prev) = state.head();
    Draft(Entry {
        group_id: state.group_id,
        seq: seq.saturating_add(1),
        prev,
        time: now(),
        signer: *signer,
        action,
        kind: None,
        member_id: None,
        identity_key: Vec::new(),
        kem_key: Vec::new(),
        kem_signature: Vec::new(),
        role: None,
        vault_id: None,
        right: None,
        invite_id: None,
        consent: Vec::new(),
        keys: Vec::new(),
        signature: vec![0; pq::SIGNATURE],
    })
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Draft {
    /// The entry is about `member`.
    #[must_use]
    pub fn about(mut self, member: AccountId) -> Entry {
        self.0.member_id = Some(member);
        self.0
    }

    /// The entry as it is now.
    #[must_use]
    pub fn entry(self) -> Entry {
        self.0
    }
}

/// Signs `entry` with this Mac's account identity key (SHR-02.3,
/// CRY-05.5); this crate only (m42 lead row 13 (k)).
///
/// # Errors
/// [`Fail::Key`] when the key does not sign.
pub(crate) fn sign(mut entry: Entry, keys: &AccountKeys) -> Result<Entry, Fail> {
    let m = entry.message().map_err(|_| Fail::Key)?;
    entry.signature = pq::composite_sign(keys.identity_private_key(), &m).map_err(|_| Fail::Key)?;
    Ok(entry)
}

/// A newcomer's consent (SHR-03.8): its composite signature over
/// [`consent_message`], made with its own key.
///
/// # Errors
/// [`Fail::Key`] when the key does not sign.
pub fn consent(
    keys: &AccountKeys,
    me: &AccountId,
    group_id: &Id,
    invite_id: &Id,
    role: Role,
    inviter: &AccountId,
) -> Result<Vec<u8>, Fail> {
    let m = consent_message(
        group_id,
        invite_id,
        me,
        keys.identity_public_key(),
        role,
        inviter,
    )
    .map_err(|_| Fail::Key)?;
    pq::composite_sign(keys.identity_private_key(), &m).map_err(|_| Fail::Key)
}

fn entries_path(group: &Id, from: u64) -> String {
    format!("{}/{group}/entries/{from}", routes::GROUPS)
}

fn append_path(group: &Id) -> String {
    format!("{}/{group}/entries", routes::GROUPS)
}

const LIMIT: u64 = MAX_JSON as u64;

impl<K: Signer> Server<K> {
    fn own(&self) -> Result<(AccountId, &AccountKeys), Fail> {
        match &self.account {
            Some((id, keys)) if !self.stopped => Ok((*id, keys)),
            _ => Err(Fail::Key),
        }
    }

    /// SHR-02.1: a new family group with this account as its Organizer and
    /// `vault` as its first vault at epoch 1 with key check `check`; the
    /// group id comes from larsal-crypto's random source. `Ok(Err(status))`
    /// for a 400, 403 or 409.
    ///
    /// # Errors
    /// [`Fail::Key`] without the account's keys; else as [`Fail`].
    pub fn create_group(
        &mut self,
        vault: VaultId,
        check: [u8; HASH],
    ) -> Result<Result<Group, u16>, Fail> {
        self.own()?;
        let mut id = [0u8; 16];
        random::fill(&mut id).map_err(|_| Fail::Key)?;
        self.create_group_with(Id::from_bytes(id), vault, check)
    }

    /// [`Server::create_group`] with the group id `id`, drawn by the caller
    /// (E18-S3, SHR-01.4: the key check of `F_1` names the group, so its id
    /// is drawn before the check is made).
    ///
    /// # Errors
    /// As [`Server::create_group`].
    pub fn create_group_with(
        &mut self,
        id: Id,
        vault: VaultId,
        check: [u8; HASH],
    ) -> Result<Result<Group, u16>, Fail> {
        let (me, keys) = self.own()?;
        let state = State::new(id);
        let mut e = draft(&state, &me, Action::Create).about(me);
        e.kind = Some(Kind::Family);
        e.identity_key = keys.identity_public_key().to_vec();
        e.kem_key = keys.kem_public_key().to_vec();
        e.kem_signature = keys.kem_signature(me.as_bytes()).map_err(|_| Fail::Key)?;
        e.role = Some(Role::Organizer);
        e.vault_id = Some(vault);
        e.keys = vec![KeyCheck {
            vault_id: vault,
            check,
        }];
        let e = sign(e, keys)?;
        let mut group = Group::new(&self.base, state.group_id);
        group.state.accept(&e, &Family).map_err(|_| Fail::Key)?;
        let body = entry_body(&e);
        let r = self.call(Method::Post(&body), routes::GROUPS, &[], LIMIT)?;
        match r.status {
            201 => {
                let made = Appended::read(&r.body).map_err(|_| Fail::Protocol)?;
                if made.group_id != Some(group.state.group_id) || made.seq != 1 {
                    return Err(Fail::Protocol);
                }
                Ok(Ok(group))
            }
            s @ (400 | 403 | 409) => Ok(Err(s)),
            s => Err(other(s, r.retry_after)),
        }
    }

    /// `GET /v1/groups` (SHR-02.8): what the server lists for this
    /// account. Untrusted: see [`Server::take_groups`].
    ///
    /// # Errors
    /// As [`Fail`].
    pub fn groups(&mut self) -> Result<Vec<GroupItem>, Fail> {
        let r = self.call(Method::Get, routes::GROUPS, &[], LIMIT)?;
        match r.status {
            200 => read_group_list(&r.body).map_err(|_| Fail::Protocol),
            s => Err(other(s, r.retry_after)),
        }
    }

    /// SHR-02.9: reads `entries/{own seq + 1}` until the reply's head is
    /// reached, each reply through [`check_reply`]. A group in Error is not
    /// asked at all.
    ///
    /// # Errors
    /// As [`Fail`]; the group is then unchanged.
    pub fn update(&mut self, group: &mut Group, pins: &mut Pins) -> Result<Updated, Fail> {
        if group.status == Status::Error {
            return Ok(Updated::Done);
        }
        loop {
            let from = group.state.seq().saturating_add(1);
            let r = self.call(
                Method::Get,
                &entries_path(&group.state.group_id, from),
                &[],
                LIMIT,
            )?;
            match r.status {
                200 => {}
                403 => return Ok(Updated::Former),
                404 => return Ok(Updated::Gone),
                s => return Err(other(s, r.retry_after)),
            }
            match check_reply(&group.state, pins, &r.body) {
                Ok(p) => {
                    let grew = p.state.seq() > group.state.seq();
                    group.state = p.state;
                    *pins = p.pins;
                    group.blocked = p.blocked;
                    group.status = if group.blocked.is_empty() {
                        Status::InUse
                    } else {
                        Status::Blocked
                    };
                    if p.reached || !grew {
                        return Ok(Updated::Done);
                    }
                }
                Err(refusal) => {
                    group.status = match refusal.message {
                        GroupMessage::Fork => Status::Error,
                        _ => Status::Refused,
                    };
                    return Ok(Updated::Refused(refusal));
                }
            }
        }
    }

    /// SHR-02.10: the groups this account takes from the server's list.
    /// A group already in `known` is kept; a new one is read from seq 1 and
    /// taken only when [`Group::takes`] holds; any other is never kept,
    /// shown, opened, wrapped to or written to, and only counted.
    ///
    /// # Errors
    /// As [`Fail`].
    pub fn take_groups(
        &mut self,
        known: &[Group],
        pins: &mut Pins,
    ) -> Result<(Vec<Group>, usize), Fail> {
        let (me, keys) = self.own()?;
        let mine = keys.identity_public_key().to_vec();
        let mut taken = Vec::new();
        let mut not_taken = 0usize;
        for item in self.groups()? {
            if known.iter().any(|g| g.state.group_id == item.id) {
                continue;
            }
            let mut group = Group::new(&self.base, item.id);
            let mut trial = pins.clone();
            let ok = matches!(self.update(&mut group, &mut trial)?, Updated::Done);
            if ok && group.takes(&me, &mine) {
                *pins = trial;
                taken.push(group);
            } else {
                not_taken = not_taken.saturating_add(1);
            }
        }
        Ok((taken, not_taken))
    }

    /// SHR-02.7, SHR-02.8: signs the entry `make` builds on the group's
    /// head and sends it with `If-Match` on that head. On 412 the list is
    /// read again and `make` asked again on the new head, at most 3 tries
    /// in all; `make` returns `None` when the action no longer holds. The
    /// gate ([`Group::may`]) and SHR-02.6 on this Mac's own state are
    /// checked before each send.
    ///
    /// # Errors
    /// [`Fail::Key`] when the gate or SHR-02.6 refuses, `make` gives up, or
    /// the key does not sign: nothing is sent; else as [`Fail`].
    pub fn append(
        &mut self,
        group: &mut Group,
        pins: &mut Pins,
        make: &dyn Fn(&State, &AccountId) -> Option<Entry>,
    ) -> Result<u64, Fail> {
        for _ in 0..3 {
            let (me, keys) = self.own()?;
            let Some(unsigned) = make(&group.state, &me) else {
                return Err(Fail::Key);
            };
            if !group.may(&me, Act::Sign(unsigned.action, unsigned.member_id)) {
                return Err(Fail::Key);
            }
            let e = sign(unsigned, keys)?;
            let mut after = group.state.clone();
            after.accept(&e, &Family).map_err(|_| Fail::Key)?;
            let tag = routes::etag(group.state.seq());
            let body = entry_body(&e);
            let r = self.call(
                Method::Post(&body),
                &append_path(&group.state.group_id),
                &[("if-match", &tag)],
                LIMIT,
            )?;
            match r.status {
                201 => {
                    let made = Appended::read(&r.body).map_err(|_| Fail::Protocol)?;
                    if made.seq != e.seq || r.version != Some(e.seq) {
                        return Err(Fail::Protocol);
                    }
                    group.state = after;
                    group.blocked = pins.check(&group.state);
                    if group.status != Status::Error {
                        group.status = if group.blocked.is_empty() {
                            Status::InUse
                        } else {
                            Status::Blocked
                        };
                    }
                    return Ok(e.seq);
                }
                412 => {
                    self.update(group, pins)?;
                }
                s => return Err(other(s, r.retry_after)),
            }
        }
        Err(Fail::Protocol)
    }
}

/// SHR-02.10's log line for the caller to write: the count only, never an
/// id (SYN-01.13).
#[must_use]
pub fn not_taken_line(count: usize) -> String {
    format!("groups not taken: {count}")
}

#[cfg(test)]
mod tests;

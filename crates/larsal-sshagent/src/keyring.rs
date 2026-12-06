//! The keys Larsal's own agent holds for the unlocked vaults (INT-06.22,
//! INT-06.23, INT-06.27, INT-06.31, INT-06.35, R06-5; E24-S3a: LD-385,
//! LD-387, LD-390, INT-06.E24.07, INT-06.E24.15, INT-06.E24.18), and the
//! program approvals for them (E24-S3b: LD-386, INT-06.E24.10,
//! INT-06.E24.14, INT-06.E24.16): memory only, never written, never synced.

use crate::Error;
use crate::entry::{EntryKey, Step, unlock_plan};
use crate::purpose::Scope;
use larsal_crypto::secret::SecretString;
use larsal_crypto::ssh::{AgentKey, can_sign};
use larsal_model::{Uuid, Vault};
use larsal_platform::macos::{Instance, PeerIdentity};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

/// One unlocked vault, as the keyring names it (INT-06.23).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// Unique for the life of Larsal; never reused.
    pub id: u64,
    /// The vault's name, for MI06-05.
    pub name: String,
}

/// A key Larsal could not load, for MI06-18.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The entry.
    pub entry: Uuid,
    /// Its title.
    pub title: String,
    /// Why.
    pub error: Error,
}

/// A key in Larsal's own agent. The key wipes itself when the last `Arc`
/// drops: at once, or when a signature in progress ends.
pub(crate) struct Held {
    pub(crate) blob: Vec<u8>,
    pub(crate) key: Arc<AgentKey>,
    pub(crate) comment: String,
    pub(crate) title: String,
    pub(crate) fingerprint: String,
    /// The key asks before each use (INT-06.31).
    pub(crate) asks: bool,
    session: u64,
    vault: String,
    expires: Option<Instant>,
    /// INT-06.E24.10: unique for every load; a grant names it.
    pub(crate) revision: u64,
    /// The entry, and the stamp of what this revision was read from
    /// (INT-06.E24.16).
    entry: Uuid,
    stamp: [u8; 32],
    /// The key's type name (`ssh-ed25519`, `ssh-rsa`, …).
    pub(crate) algorithm: String,
}

/// A remembered approval (INT-06.E24.10, LD-386): Allow Until Lock for one
/// verified program instance, one key revision of one vault session, and
/// one purpose. Memory only.
struct Grant {
    id: u64,
    peer: PeerIdentity,
    program: String,
    blob: Vec<u8>,
    revision: u64,
    session: u64,
    scope: Scope,
}

/// What Settings lists of a grant (INT-06.E24.16): public metadata only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantInfo {
    /// For [`Keyring::revoke`].
    pub id: u64,
    /// What the question called the key.
    pub title: String,
    /// The key's full `SHA256:` fingerprint.
    pub fingerprint: String,
    /// The verified program, as its hint shows it.
    pub program: String,
    /// The purpose it is for.
    pub scope: Scope,
}

/// INT-06.E24.16's check of a loaded revision against the vault now:
/// `(session, entry, stamp)` gives `true` while the entry still holds exactly
/// what the revision was read from. The app's core sets it; without one,
/// every revision is current.
pub type Current = dyn Fn(u64, Uuid, &[u8; 32]) -> bool + Send + Sync;

/// One request's authorization (INT-06.E24.14): what it was approved for,
/// rechecked under the state lock before signing and again at release.
#[derive(Clone)]
pub(crate) struct Ticket {
    pub(crate) blob: Vec<u8>,
    pub(crate) key: Weak<AgentKey>,
    pub(crate) revision: u64,
    pub(crate) session: u64,
    /// The state's epoch at receipt: a revoke, a lock or an end event since
    /// then voids the request.
    pub(crate) epoch: u64,
    /// The grant it signs under, when it was not asked.
    pub(crate) grant: Option<u64>,
    /// Receipt plus the question time; never extended.
    pub(crate) deadline: Instant,
}

/// A key as Larsal's agent sees it while it works: no strong reference.
pub(crate) struct OwnKey {
    pub(crate) key: Weak<AgentKey>,
    pub(crate) title: String,
    pub(crate) comment: String,
    pub(crate) fingerprint: String,
    pub(crate) asks: bool,
    pub(crate) revision: u64,
    pub(crate) session: u64,
    pub(crate) entry: Uuid,
    pub(crate) stamp: [u8; 32],
    pub(crate) algorithm: String,
}

/// How an open question ended.
pub(crate) enum Answer {
    /// The user chose.
    User(crate::server::Decision),
    /// The key left Larsal's agent (lock, remove, lifetime, turn off).
    Cancelled,
}

struct Pending {
    id: u64,
    blob: Vec<u8>,
    tx: Sender<Answer>,
}

#[derive(Default)]
struct State {
    own: Vec<Held>,
    pending: Option<Pending>,
    grants: Vec<Grant>,
    /// Rises at every revoke, lock, removal and end event (INT-06.E24.14).
    epoch: u64,
    next_grant: u64,
    next_revision: u64,
    /// The sessions whose vault locked: a load for one of them is refused,
    /// so a load that was on its way when the lock ran adds nothing after
    /// it. Session ids are never reused. Grows by one id per lock for the
    /// life of Larsal (8 bytes each).
    locked: Vec<u64>,
}

impl State {
    /// Drops every key `gone` selects, wiped; an open question about one of
    /// them ends as Deny (SR-16).
    fn drop_own(&mut self, gone: impl Fn(&Held) -> bool) {
        let (out, keep): (Vec<Held>, Vec<Held>) = self.own.drain(..).partition(|h| gone(h));
        self.own = keep;
        if !out.is_empty() {
            self.epoch = self.epoch.wrapping_add(1);
            self.grants
                .retain(|g| !out.iter().any(|h| h.revision == g.revision));
        }
        for h in &out {
            if self.pending.as_ref().is_some_and(|p| p.blob == h.blob)
                && let Some(p) = self.pending.take()
            {
                let _ = p.tx.send(Answer::Cancelled);
            }
        }
    }

    /// Drops the keys whose lifetime ended (INT-06.35).
    fn purge(&mut self) {
        let now = Instant::now();
        self.drop_own(|h| h.expires.is_some_and(|t| t <= now));
    }

    /// Larsal's agent holds this very key (not only one with the same blob)
    /// and its lifetime has not ended.
    fn holds(&mut self, blob: &[u8], key: &Weak<AgentKey>) -> bool {
        self.purge();
        self.own
            .iter()
            .any(|h| h.blob == blob && std::ptr::eq(Arc::as_ptr(&h.key), key.as_ptr()))
    }

    /// INT-06.E24.14: the ticket still stands: that very key revision of
    /// that session is held, nothing ended approvals since receipt, the grant
    /// it signs under (if any) is still there, and the deadline has not
    /// passed.
    fn stands(&mut self, t: &Ticket) -> bool {
        self.holds(&t.blob, &t.key)
            && self
                .own
                .iter()
                .any(|h| h.blob == t.blob && h.revision == t.revision && h.session == t.session)
            && self.epoch == t.epoch
            && t.grant
                .is_none_or(|g| self.grants.iter().any(|x| x.id == g))
            && Instant::now() < t.deadline
    }

    fn end_grants(&mut self, gone: impl Fn(&Grant) -> bool) {
        let before = self.grants.len();
        self.grants.retain(|g| !gone(g));
        if self.grants.len() != before {
            self.epoch = self.epoch.wrapping_add(1);
        }
    }
}

/// The keys of Larsal's own agent, shared by the vault sessions and
/// [`crate::OwnAgent`]. Memory only.
///
/// Guarantees: a key is held once (R06-5) and only while its vault is
/// unlocked; [`Keyring::lock`] drops every key of that vault, wiped, in one
/// step under the state lock, whatever the key's old remove-on-lock option
/// (LD-387), and from that step on no signature with it leaves Larsal's
/// agent ([`Keyring::release`]); one load at a time; nothing here talks to
/// another agent (LD-385); no secret in any error.
#[derive(Default)]
pub struct Keyring {
    ops: Mutex<()>,
    state: Mutex<State>,
    current: Mutex<Option<Arc<Current>>>,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Keyring({} keys)", self.state().own.len())
    }
}

impl Keyring {
    /// An empty keyring.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn ops(&self) -> MutexGuard<'_, ()> {
        self.ops.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Loads an unlocked key into Larsal's agent (INT-06.22, INT-06.27,
    /// INT-06.E24.07). Before anything is held: a lifetime out of range is
    /// [`Error::Lifetime`]; a key type Larsal's agent cannot sign with, or a
    /// key on a security key whose application does not begin with `ssh:`
    /// or whose flags ask for more than user presence (and residence), such
    /// as user verification (`04`, no PIN flow yet), is
    /// [`Error::NeedsBackend`] (E24-S3d); a key held for
    /// another session is [`Error::OtherVault`]. A key the same session
    /// already holds is replaced, except that an asking entry's key stays
    /// when an entry that does not ask loads the same key (R06-5, LD-175).
    /// `unlocked` is wiped when this returns, except the copy Larsal's agent
    /// keeps.
    pub fn load(&self, session: &Session, key: &EntryKey, unlocked: AgentKey) -> Result<(), Error> {
        let _ops = self.ops();
        self.load_held(session, key, unlocked)
    }

    fn load_held(
        &self,
        session: &Session,
        key: &EntryKey,
        unlocked: AgentKey,
    ) -> Result<(), Error> {
        let blob = key.key().public_blob().to_vec();
        let lifetime = key.lifetime()?;
        if !can_sign(key.key().algorithm()) && !sk_loads(&unlocked) {
            return Err(Error::NeedsBackend);
        }
        let comment = key.comment(&unlocked);
        let title = key.question_name(&unlocked);
        let asks = key.asks();
        let algorithm = key.key().algorithm().to_owned();
        let mut s = self.state();
        s.purge();
        // INT-06.E24.15: the vault locked while this load was on its way.
        // Nothing is held and nobody waits for a message.
        if s.locked.contains(&session.id) {
            return Ok(());
        }
        match s.own.iter().find(|h| h.blob == blob) {
            Some(h) if h.session != session.id => return Err(Error::OtherVault(h.vault.clone())),
            Some(h) if h.asks && !asks => return Ok(()),
            _ => {}
        }
        s.drop_own(|h| h.blob == blob);
        s.next_revision = s.next_revision.wrapping_add(1);
        let revision = s.next_revision;
        s.own.push(Held {
            blob,
            key: Arc::new(unlocked),
            comment,
            title,
            fingerprint: key.key().fingerprint().to_owned(),
            asks,
            session: session.id,
            vault: session.name.clone(),
            expires: lifetime
                .and_then(|t| Instant::now().checked_add(Duration::from_secs(t.into()))),
            revision,
            entry: key.entry(),
            stamp: key.stamp(),
            algorithm,
        });
        Ok(())
    }

    /// INT-06.22: reads, unlocks and loads, one after another in
    /// [`unlock_plan`]'s order, every key `vault` loads when it unlocks;
    /// passwords resolve as Copy resolves them ([`EntryKey::unlock`]).
    /// Stops after the current key once `stop` is set: set it before calling
    /// [`Keyring::lock`] for this session, so no key is loaded after the
    /// lock. Returns every entry that failed, for MI06-18.
    pub fn add_on_unlock(
        &self,
        session: &Session,
        vault: &Vault,
        vault_dir: &Path,
        stop: &AtomicBool,
    ) -> Vec<Refused> {
        let plan = unlock_plan(vault, vault_dir);
        self.add_planned(
            session,
            plan,
            |id| {
                let entry = vault.root.all_entries().find(|e| e.uuid == id)?;
                Some(EntryKey::passphrase(vault, entry, vault_dir))
            },
            stop,
        )
    }

    /// [`Keyring::add_on_unlock`] for a caller that holds the vault behind
    /// its own lock: `plan` is [`unlock_plan`]'s, and `passphrase` gives an
    /// entry's resolved password ([`EntryKey::passphrase`]) or `None` when
    /// the entry or its vault is gone (the step is skipped). The vault is
    /// needed only inside `passphrase`; decryption runs without it. Same
    /// order, stop rule and result.
    pub fn add_planned(
        &self,
        session: &Session,
        plan: Vec<Step>,
        mut passphrase: impl FnMut(Uuid) -> Option<SecretString>,
        stop: &AtomicBool,
    ) -> Vec<Refused> {
        let mut refused = Vec::new();
        for step in plan {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let result = match step.key.map(|key| (passphrase(step.entry), key)) {
                Err(e) => Err(e),
                Ok((None, _)) => continue,
                Ok((Some(pass), key)) => match key.key().unlock(&pass) {
                    Err(e) => Err(e),
                    Ok(unlocked) => {
                        let _ops = self.ops();
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        self.load_held(session, &key, unlocked)
                    }
                },
            };
            if let Err(error) = result {
                refused.push(Refused {
                    entry: step.entry,
                    title: step.title,
                    error,
                });
            }
        }
        refused
    }

    /// "Remove from SSH Agent" (INT-06.17, INT-06.27, LD-390): the key leaves
    /// Larsal's agent, wiped. `true` when it held the key.
    pub fn unload(&self, blob: &[u8]) -> bool {
        self.remove_own(blob)
    }

    /// The vault of `session` locks (INT-06.24, INT-06.31, AT-H01,
    /// INT-06.E24.15, LD-387), in one step under the state lock: an open
    /// question about one of its keys ends as Deny, and every key Larsal's
    /// agent holds for it is dropped and wiped, whatever its old
    /// remove-on-lock option. From then on no request finds the key, a
    /// request waiting for its turn finds nothing to ask about, and a
    /// signature already being made is never sent ([`Keyring::release`]).
    /// Never waits on a client, a question or a signature: a signature in
    /// progress keeps its own reference until it ends, then the key is
    /// wiped. A load for this session that comes after it adds nothing
    /// (a load already past the state lock was dropped with the rest).
    /// Never fails.
    pub fn lock(&self, session: u64) {
        let mut s = self.state();
        s.drop_own(|h| h.session == session);
        s.end_grants(|g| g.session == session);
        s.epoch = s.epoch.wrapping_add(1);
        if !s.locked.contains(&session) {
            s.locked.push(session);
        }
    }

    // ------------------------------------------- program approvals (E24-S3b)

    /// INT-06.E24.16: sets the check of loaded revisions against the vaults
    /// (see [`Current`]). Larsal's agent runs it, with no keyring lock held,
    /// before it asks or uses a grant, before it signs and right before a
    /// signature leaves; a revision that is no longer current is dropped
    /// with its grants.
    pub fn set_current(&self, check: Arc<Current>) {
        *self.current.lock().unwrap_or_else(PoisonError::into_inner) = Some(check);
    }

    /// The approvals Larsal holds now (INT-06.E24.16), for Settings. Grants
    /// of a program instance that quit are dropped first.
    pub fn grants(&self) -> Vec<GrantInfo> {
        let peers: Vec<(u64, PeerIdentity)> = self
            .state()
            .grants
            .iter()
            .map(|g| (g.id, g.peer.clone()))
            .collect();
        // macOS's check runs without the state lock.
        let gone: Vec<u64> = peers
            .into_iter()
            .filter(|(_, p)| !p.still_running())
            .map(|(id, _)| id)
            .collect();
        let mut s = self.state();
        s.end_grants(|g| gone.contains(&g.id));
        let State { grants, own, .. } = &*s;
        grants
            .iter()
            .filter_map(|g| {
                let h = own.iter().find(|h| h.revision == g.revision)?;
                Some(GrantInfo {
                    id: g.id,
                    title: h.title.clone(),
                    fingerprint: h.fingerprint.clone(),
                    program: g.program.clone(),
                    scope: g.scope,
                })
            })
            .collect()
    }

    /// Revoke (INT-06.E24.16): the grant ends at once, and every request
    /// waiting to complete is void. `true` when it was there.
    pub fn revoke(&self, id: u64) -> bool {
        let mut s = self.state();
        let was = s.grants.iter().any(|g| g.id == id);
        s.end_grants(|g| g.id == id);
        s.epoch = s.epoch.wrapping_add(1);
        was
    }

    /// Revoke All (INT-06.E24.16), and the app's sleep, user switch and quit
    /// (INT-06.E24.10): every grant ends, every request waiting to complete
    /// is void and an open question ends as Deny.
    pub fn revoke_all(&self) {
        let mut s = self.state();
        s.end_grants(|_| true);
        s.epoch = s.epoch.wrapping_add(1);
        if let Some(p) = s.pending.take() {
            let _ = p.tx.send(Answer::Cancelled);
        }
    }

    /// The grant for this verified instance, key revision, session and
    /// scope, if one stands.
    pub(crate) fn grant_for(
        &self,
        peer: &Instance,
        own: &OwnKey,
        blob: &[u8],
        scope: Scope,
    ) -> Option<u64> {
        let s = self.state();
        s.grants
            .iter()
            .find(|g| {
                g.peer.instance() == *peer
                    && g.blob == blob
                    && g.revision == own.revision
                    && g.session == own.session
                    && g.scope == scope
            })
            .map(|g| g.id)
    }

    /// A new grant for the ticket's key revision, only while the ticket
    /// stands. An ask-first key never gets one (INT-06.E24.11).
    pub(crate) fn add_grant(
        &self,
        ticket: &Ticket,
        peer: &PeerIdentity,
        program: &str,
        scope: Scope,
    ) -> Option<u64> {
        let mut s = self.state();
        if !s.stands(ticket)
            || s.own
                .iter()
                .any(|h| h.revision == ticket.revision && h.asks)
        {
            return None;
        }
        s.next_grant = s.next_grant.wrapping_add(1);
        let id = s.next_grant;
        s.grants.push(Grant {
            id,
            peer: peer.clone(),
            program: program.to_owned(),
            blob: ticket.blob.clone(),
            revision: ticket.revision,
            session: ticket.session,
            scope,
        });
        Some(id)
    }

    /// INT-06.E24.09: the program instance failed its check: its grants end.
    pub(crate) fn end_instance(&self, peer: &Instance) {
        self.state().end_grants(|g| g.peer.instance() == *peer);
    }

    /// The state's epoch now, for a new [`Ticket`].
    pub(crate) fn epoch(&self) -> u64 {
        self.state().epoch
    }

    /// INT-06.E24.14: the ticket still stands (see `State::stands`).
    pub(crate) fn stands(&self, ticket: &Ticket) -> bool {
        self.state().stands(ticket)
    }

    /// INT-06.E24.16: `own`'s revision is still what its entry holds; when
    /// it is not, the revision leaves Larsal's agent, wiped, with its grants.
    /// Runs the app's check without any keyring lock.
    pub(crate) fn current(&self, own: &OwnKey) -> bool {
        let check = self
            .current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let ok = check.is_none_or(|c| c(own.session, own.entry, &own.stamp));
        if !ok {
            self.state().drop_own(|h| h.revision == own.revision);
        }
        ok
    }

    /// "Remove All Keys…" (INT-06.28, LD-390): every key leaves Larsal's
    /// agent, wiped. Keys in other agents are not touched: Larsal never
    /// talks to them.
    pub fn remove_all(&self) {
        self.remove_all_own();
    }

    /// The feature is turned off (INT-06.26): every key leaves Larsal's
    /// agent, wiped. Waits for a load in progress (memory only), so once the
    /// sessions' stop flags are set nothing is loaded after it.
    pub fn turn_off(&self) {
        let _ops = self.ops();
        self.remove_all_own();
    }

    /// The Loaded state (INT-06.30): Larsal's agent holds the key.
    pub fn is_loaded(&self, blob: &[u8]) -> bool {
        let mut s = self.state();
        s.purge();
        s.own.iter().any(|h| h.blob == blob)
    }

    // ---------------------------------------------------- Larsal's own agent

    /// INT-06.35: drops the keys whose lifetime ended.
    pub(crate) fn purge(&self) {
        self.state().purge();
    }

    /// Tests: the lifetime of the key with this blob ends now, as when its
    /// time runs out; the key stays held until something purges it.
    #[cfg(test)]
    pub(crate) fn end_lifetime(&self, blob: &[u8]) {
        let now = Instant::now();
        for h in self.state().own.iter_mut().filter(|h| h.blob == blob) {
            h.expires = Some(now);
        }
    }

    /// The public blobs and comments Larsal's agent holds now (the agent's
    /// list; E24-S3c's git recipe, frame git-setup: public data only).
    /// INT-06.E24.16: a key whose entry changed since it loaded is dropped
    /// first (checked with no lock held), so a list never shows a stale
    /// revision.
    pub fn own_list(&self) -> Vec<(Vec<u8>, String)> {
        let check = self
            .current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(check) = check {
            let loaded: Vec<(u64, u64, Uuid, [u8; 32])> = self
                .state()
                .own
                .iter()
                .map(|h| (h.revision, h.session, h.entry, h.stamp))
                .collect();
            let stale: Vec<u64> = loaded
                .into_iter()
                .filter(|(_, session, entry, stamp)| !check(*session, *entry, stamp))
                .map(|(revision, ..)| revision)
                .collect();
            if !stale.is_empty() {
                self.state().drop_own(|h| stale.contains(&h.revision));
            }
        }
        let mut s = self.state();
        s.purge();
        s.own
            .iter()
            .map(|h| (h.blob.clone(), h.comment.clone()))
            .collect()
    }

    /// The key with this blob, as a weak handle only (INT-06.31: a lock,
    /// remove or lifetime end frees it at once), with its title, comment,
    /// fingerprint and whether it asks.
    pub(crate) fn own_key(&self, blob: &[u8]) -> Option<OwnKey> {
        let mut s = self.state();
        s.purge();
        s.own.iter().find(|h| h.blob == blob).map(|h| OwnKey {
            key: Arc::downgrade(&h.key),
            title: h.title.clone(),
            comment: h.comment.clone(),
            fingerprint: h.fingerprint.clone(),
            asks: h.asks,
            revision: h.revision,
            session: h.session,
            entry: h.entry,
            stamp: h.stamp,
            algorithm: h.algorithm.clone(),
        })
    }

    /// The key itself, for one signature; `None` once that very key left
    /// Larsal's agent or its lifetime ended.
    pub(crate) fn take_for_signing(&self, ticket: &Ticket) -> Option<Arc<AgentKey>> {
        let mut s = self.state();
        s.stands(ticket).then(|| ticket.key.upgrade()).flatten()
    }

    /// The one gate a signature passes on its way out (INT-06.E24.15,
    /// LD-387): `send` runs under the state lock, and only while Larsal's
    /// agent still holds that very key and its lifetime has not ended. So a
    /// lock, remove or lifetime end that ran before this call keeps the
    /// signature in Larsal, and one that comes later waits only for `send`,
    /// which must not wait on the client. `None` when the key is gone (the
    /// signature is dropped), else what `send` says.
    pub(crate) fn release(&self, ticket: &Ticket, send: impl FnOnce() -> bool) -> Option<bool> {
        let mut s = self.state();
        s.stands(ticket).then(send)
    }

    /// R06-3, LD-390: remove-one on Larsal's socket for a key Larsal's agent
    /// holds.
    pub(crate) fn remove_own(&self, blob: &[u8]) -> bool {
        let mut s = self.state();
        let held = s.own.iter().any(|h| h.blob == blob);
        s.drop_own(|h| h.blob == blob);
        held
    }

    /// R06-3, LD-390: remove-all on Larsal's socket empties Larsal's agent.
    pub(crate) fn remove_all_own(&self) {
        let mut s = self.state();
        s.drop_own(|_| true);
        s.end_grants(|_| true);
    }

    /// Registers the one open question, under the same lock that checks
    /// Larsal's agent still holds `key`, so a lock always finds and ends it.
    /// `false` (nothing registered) once the key is gone.
    pub(crate) fn open_question(&self, id: u64, ticket: &Ticket, tx: Sender<Answer>) -> bool {
        let mut s = self.state();
        if !s.stands(ticket) {
            return false;
        }
        s.pending = Some(Pending {
            id,
            blob: ticket.blob.clone(),
            tx,
        });
        true
    }

    /// The question ended.
    pub(crate) fn close_question(&self, id: u64) {
        let mut s = self.state();
        if s.pending.as_ref().is_some_and(|p| p.id == id) {
            s.pending = None;
        }
    }

    /// Ends the open question, if any, as Cancelled (Larsal's agent stops).
    pub(crate) fn cancel_question(&self) {
        if let Some(p) = self.state().pending.take() {
            let _ = p.tx.send(Answer::Cancelled);
        }
    }
}

/// E24-S3d (INT-06.E24.17): a key on a security key that Larsal's FIDO
/// client signs for: its application begins with `ssh:` (ssh-keygen's
/// `-O application`, PROTOCOL.u2f) and its flags hold only user presence
/// (`01`) and residence (`20`). User verification (`04`) needs a PIN flow
/// Larsal does not have.
fn sk_loads(unlocked: &AgentKey) -> bool {
    unlocked
        .sk()
        .is_some_and(|sk| sk.application.starts_with("ssh:") && sk.flags & !0x21 == 0)
}

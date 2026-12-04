//! E9-S2 and E24-S3a wiring (spec INT-06, LD-385, LD-387): the session and
//! Larsal's own SSH agent, the only place Larsal's keys are served from
//! (INT-06.E24.07). When a vault unlocks, its keys load into Larsal's agent
//! off the caller's thread (INT-06.22); a lock, close or lock-all drops and
//! wipes them before it waits for anything else (INT-06.E24.15); Larsal's
//! agent runs while the feature is on (INT-06.32) and asks through the
//! window, one question at a time (INT-06.E24.19).
//!
//! E24-S3b (LD-386, LD-388): every Allow needs a fresh check of the vault
//! password, in Rust, through the unlock's own key derivation
//! ([`Session::answer_ssh_question`]); unlocking never approves a program.
//! The window lists the program approvals and revokes them; sleep, a user
//! switch and quit end them ([`Session::ssh_event`]). Each loaded key
//! revision is checked against its entry before it is used
//! (INT-06.E24.16).
//!
//! Guarantees: Larsal never connects to another agent, whatever
//! `SSH_AUTH_SOCK` names: it adds no key there, forwards nothing there and
//! removes nothing there (LD-385); while the feature is off no socket is
//! opened (INT-06.21); the vault is held only to plan and to resolve one
//! passphrase at a time, never while a key is decrypted or loaded; Swift
//! gets a question's words and an error's message only, never a key, a
//! passphrase or the data to sign (AGENTS rule 4); the vault password the
//! user types for a fresh check goes into a wiped buffer at once and is
//! never kept.

use crate::session::{self, LarsalError, Session};
use crate::views::Copied;
use larsal_crypto::secret::SecretString;
use larsal_model::{Uuid, Vault};
use larsal_sshagent::messages::{Names, text};
use larsal_sshagent::{
    Asker, Decision, EntryKey, Keyring, Kind, Options, OwnAgent, Question, Settings, Source,
    current_stamp, key_path, unlock_plan,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

/// Which frame a question of Larsal's agent is (INT-06.E24.19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SshQuestionKind {
    /// ssh-approval: Deny, Allow Once, Allow Until Lock.
    Approval,
    /// ssh-once: the key asks before each use: Deny, Verify and Allow Once.
    Once,
    /// ssh-forwarded: Deny, Verify and Allow Once.
    Forwarded,
    /// An unknown purpose: Deny, Allow Once.
    Unknown,
    /// ssh-unknown: Larsal did not sign; Deny only.
    Unverified,
}

/// A question of Larsal's agent (INT-06.E24.19, frames `ssh-approval`,
/// `ssh-once`, `ssh-forwarded`, `ssh-unknown`): its words and public facts
/// only.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SshQuestion {
    /// For [`Session::answer_ssh_question`].
    pub id: u64,
    /// Which frame.
    pub kind: SshQuestionKind,
    /// The title.
    pub heading: String,
    /// The line under the title.
    pub text: String,
    /// The panel's lines.
    pub panel: Vec<String>,
    /// The key's full `SHA256:` fingerprint.
    pub fingerprint: String,
    /// The note under the fingerprint.
    pub note: String,
    /// The verified program's name (a hint).
    pub program: String,
    /// The verified code: signing identifier, team, code hash.
    pub code: String,
    /// The executable path (a hint); empty when unknown.
    pub path: String,
    /// Git: the signed message's digest, labelled.
    pub digest: Option<String>,
    /// Allow Until Lock is offered.
    pub until_lock: bool,
    /// Milliseconds left until the request's deadline when it showed.
    pub expires_in_ms: u64,
}

/// The window's answer (INT-06.E24.10, INT-06.E24.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SshChoice {
    /// Nothing is signed.
    Deny,
    /// This request only.
    AllowOnce,
    /// Until the vault locks, for this program instance, key and purpose.
    AllowUntilLock,
}

/// A program approval as Settings lists it (frame `ssh-revocation`,
/// INT-06.E24.16): public metadata only.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SshGrant {
    /// For [`Session::revoke_ssh_grant`].
    pub id: u64,
    /// The key's name.
    pub title: String,
    /// The key's full `SHA256:` fingerprint.
    pub fingerprint: String,
    /// The verified program (a hint).
    pub program: String,
    /// "SSH authentication" or "Git signing".
    pub purpose: String,
    /// "Until lock".
    pub duration: String,
}

/// The app's events that end every program approval (INT-06.E24.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SshEvent {
    /// The Mac goes to sleep.
    Sleep,
    /// Another user takes the screen (fast user switching).
    UserSwitch,
    /// Larsal quits.
    Quit,
}

/// A key that was not added when its vault unlocked: the "Details" of
/// MI06-18.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SshFailure {
    /// The entry title.
    pub title: String,
    /// The card's message id, for example `MI06-14`.
    pub id: String,
    /// The message in the card's words.
    pub message: String,
}

/// Larsal's own agent for the Settings page's setup (frame `ssh-agent`,
/// MI06-32, LD-385).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SshAgentInfo {
    /// The socket path: where Larsal's agent listens, or will listen once
    /// the feature is on.
    pub socket: String,
    /// `IdentityAgent "<socket>"` for `~/.ssh/config`.
    pub setup_line: String,
    /// Larsal's agent listens now.
    pub running: bool,
    /// Why it does not run while the feature is on; `None` otherwise.
    pub error: Option<String>,
}

/// One unlocked vault as Larsal's records name it.
struct Open {
    vault: u64,
    session: larsal_sshagent::Session,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

#[derive(Default)]
struct State {
    /// S-SSH-01.
    on: bool,
    /// Tests: a throwaway socket and question time; else the card's.
    options: Option<Options>,
    agent: Option<OwnAgent>,
    agent_error: Option<String>,
    open: Vec<Open>,
    next: u64,
    failures: Vec<SshFailure>,
    /// The adds a lock or the turn-off stopped, for [`Session::ssh_settled`]:
    /// each ends after the key it decrypts and loads nothing.
    stopping: Vec<JoinHandle<()>>,
}

/// The session's SSH agent part.
#[derive(Default)]
pub(crate) struct Ssh {
    keyring: Arc<Keyring>,
    ask: Arc<Ask>,
    state: Mutex<State>,
}

impl Ssh {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The open question and the window's answer to it.
#[derive(Default)]
struct Ask {
    now: Mutex<Option<(SshQuestion, Option<Decision>, u64)>>,
    answered: Condvar,
    /// The last ssh-unknown notice, until the window closes it.
    notice: Mutex<Option<SshQuestion>>,
    /// The vault password as typed into the open question's field, with
    /// that question's id (ruling (3) of E24-S3b: Swift keeps no copy).
    /// Wiped when the question ends or is answered.
    typed: Mutex<Option<(u64, SecretString)>>,
    /// The ids cancelled before their question showed, read and changed
    /// only under `now`'s lock: such a question is Deny at once and never
    /// shows; `ask` removes its id. Exact ids, not the highest: a request
    /// takes its id before its turn in the queue, so ids may be asked out
    /// of order (LD-213 (1)).
    // ponytail: a cancel that lands just after its question ended (an
    // answer in the same instant as the time limit) leaves its 8-byte id
    // here for good; prune ids below the oldest waiting ticket if it matters.
    cancelled: Mutex<HashSet<u64>>,
}

impl Ask {
    fn now(&self) -> MutexGuard<'_, Option<(SshQuestion, Option<Decision>, u64)>> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn notice(&self) -> MutexGuard<'_, Option<SshQuestion>> {
        self.notice.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn typed(&self) -> MutexGuard<'_, Option<(u64, SecretString)>> {
        self.typed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take it only while holding `now`'s lock.
    fn cancelled(&self) -> MutexGuard<'_, HashSet<u64>> {
        self.cancelled
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

fn shown(question: &Question) -> SshQuestion {
    SshQuestion {
        id: question.id,
        kind: match question.kind {
            Kind::Approval => SshQuestionKind::Approval,
            Kind::Once => SshQuestionKind::Once,
            Kind::Forwarded => SshQuestionKind::Forwarded,
            Kind::Unknown => SshQuestionKind::Unknown,
            Kind::Unverified => SshQuestionKind::Unverified,
        },
        heading: question.heading(),
        text: question.text(),
        panel: question.panel(),
        fingerprint: question.fingerprint.clone(),
        note: question.note(),
        program: question.program.clone(),
        code: question.code.clone(),
        path: question.path.clone(),
        digest: question.digest.clone(),
        until_lock: question.until_lock,
        expires_in_ms: u64::try_from(question.expires_in.as_millis()).unwrap_or(u64::MAX),
    }
}

impl Asker for Ask {
    /// Shows the question in the window and waits for its answer; a cancel
    /// or a newer question ends the wait as Deny. Larsal comes to the front;
    /// the window focuses Deny, denies on Escape and takes an allow only
    /// from a deliberate click after the key-up and one second
    /// (INT-06.E24.19). An Allow arrives only after the vault password
    /// checked ([`Session::answer_ssh_question`]).
    fn ask(&self, question: &Question) -> Decision {
        let id = question.id;
        let mut now = self.now();
        if self.cancelled().remove(&id) {
            return Decision::Deny;
        }
        *now = Some((shown(question), None, question.session));
        drop(now);
        session::changed();
        session::front();
        now = self.now();
        let answer = loop {
            match now.as_ref() {
                Some((q, Some(a), _)) if q.id == id => break *a,
                Some((q, None, _)) if q.id == id => {}
                _ => return Decision::Deny,
            }
            now = self
                .answered
                .wait(now)
                .unwrap_or_else(PoisonError::into_inner);
        };
        *now = None;
        drop(now);
        *self.typed() = None;
        session::changed();
        answer
    }

    fn notice(&self, question: &Question) {
        *self.notice() = Some(shown(question));
        session::changed();
    }

    fn cancel(&self, id: u64) {
        let mut now = self.now();
        if now.as_ref().is_some_and(|(q, _, _)| q.id == id) {
            *now = None;
        } else {
            self.cancelled().insert(id);
        }
        drop(now);
        let mut typed = self.typed();
        if typed.as_ref().is_some_and(|(t, _)| *t == id) {
            *typed = None;
        }
        drop(typed);
        self.answered.notify_all();
        session::changed();
    }
}

/// The vault file's folder: `{DB_DIR}` and relative key paths.
fn folder(path: &Path) -> &Path {
    path.parent().unwrap_or(path)
}

fn home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default()
}

/// The key's name and file for a failure's message (INT-06.5): the
/// attachment name, or the expanded file path and its last part.
fn key_names(vault: &Vault, dir: &Path, entry: Uuid) -> (String, String) {
    let settings = vault
        .root
        .all_entries()
        .find(|e| e.uuid == entry)
        .and_then(|e| Settings::of(e).ok().flatten());
    match settings {
        None => Default::default(),
        Some(s) if s.source == Source::Attachment => (s.attachment_name.clone(), s.attachment_name),
        Some(s) => {
            let path = key_path(&s.file_name, &home(), dir, &|n| std::env::var_os(n));
            let name = path
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            (name, path.display().to_string())
        }
    }
}

/// INT-06.22 on a thread of its own: plans and loads the keys of vault
/// `vault` into Larsal's agent; MI06-18 when some were not loaded.
fn add_on_unlock(
    me: &Weak<Session>,
    vault: u64,
    who: &larsal_sshagent::Session,
    stop: &AtomicBool,
) {
    let Some(session) = me.upgrade() else { return };
    let Ok(plan) = session.with_open(vault, |v, path, _| Ok(unlock_plan(v, folder(path)))) else {
        return;
    };
    let passphrase = |entry: Uuid| -> Option<SecretString> {
        session
            .with_open(vault, |v, path, _| {
                let e = v.root.all_entries().find(|e| e.uuid == entry);
                Ok(e.map(|e| EntryKey::passphrase(v, e, folder(path))))
            })
            .ok()
            .flatten()
    };
    let refused = session.ssh.keyring.add_planned(who, plan, passphrase, stop);
    if refused.is_empty() || stop.load(Ordering::SeqCst) {
        return;
    }
    let failures: Vec<SshFailure> = refused
        .iter()
        .map(|r| {
            let (name, file) = session
                .with_open(vault, |v, path, _| Ok(key_names(v, folder(path), r.entry)))
                .unwrap_or_default();
            SshFailure {
                title: r.title.clone(),
                id: r.error.id().to_owned(),
                message: r.error.message(&Names {
                    title: &r.title,
                    name: &name,
                    file: &file,
                }),
            }
        })
        .collect();
    let titles: Vec<&str> = failures.iter().map(|f| f.title.as_str()).collect();
    let banner = larsal_sshagent::messages::fill(
        text("MI06-18").unwrap_or_default(),
        &[("‹titles›", &titles.join(", "))],
    );
    // The card's row names the "Details" button after the sentence.
    let banner = banner
        .split(" Button")
        .next()
        .unwrap_or_default()
        .to_owned();
    session.ssh.state().failures.extend(failures);
    session.set_banner(banner);
    session::changed();
}

impl Session {
    /// The "vault unlocked" step (APP-06.22 step 10): while the feature is
    /// on and Larsal's agent runs, the vault's keys start to load into it
    /// off this thread. While its start failed nothing loads: no key is
    /// decrypted or held that nothing can serve, and no lifetime runs
    /// without the agent's timer; once a later start succeeds, keys load
    /// from each vault's next unlock on, as for a turn-on with vaults open
    /// (lead ruling (D)). Called with the session's state lock held, so a
    /// later lock always finds this vault.
    pub(crate) fn ssh_unlocked(&self, vault: u64, name: String) {
        let mut s = self.ssh.state();
        if !s.on || s.agent.is_none() {
            return;
        }
        s.next = s.next.wrapping_add(1);
        let who = larsal_sshagent::Session { id: s.next, name };
        let stop = Arc::new(AtomicBool::new(false));
        let (me, run_who, run_stop) = (self.me.clone(), who.clone(), Arc::clone(&stop));
        let worker = std::thread::Builder::new()
            .name("ssh-unlock".into())
            .spawn(move || add_on_unlock(&me, vault, &run_who, &run_stop))
            .ok();
        s.open.push(Open {
            vault,
            session: who,
            stop,
            worker,
        });
    }

    /// The lock's first step (APP-02.15, INT-06.24, INT-06.E24.15, LD-387)
    /// for `vault`, or for every vault with `None`: its adds stop after the
    /// current key, and Larsal's agent drops and wipes every key of it in
    /// one step, whatever the key's old remove-on-lock option: an open
    /// question about one ends as Deny, a request waiting for its turn
    /// finds nothing, a signature being made is never sent, and a load on
    /// its way adds nothing. Memory only: it never waits on a client, a
    /// file or another agent. Lock, close and lock-all call it before they
    /// wait for the session's state, so a save or any slow work holding the
    /// state never delays it, and again after, for an unlock that ended in
    /// between. Call it without the state lock.
    pub(crate) fn ssh_locked(&self, vault: Option<u64>) {
        let mut s = self.ssh.state();
        let (gone, keep): (Vec<Open>, Vec<Open>) = std::mem::take(&mut s.open)
            .into_iter()
            .partition(|o| vault.is_none_or(|v| o.vault == v));
        s.open = keep;
        for open in &gone {
            open.stop.store(true, Ordering::SeqCst);
            self.ssh.keyring.lock(open.session.id);
        }
        s.stopping.retain(|w| !w.is_finished());
        s.stopping
            .extend(gone.into_iter().filter_map(|open| open.worker));
    }

    /// Tests: the agent socket and question time Larsal's own agent uses
    /// from the next turn-on (a throwaway place, never the user's files).
    #[doc(hidden)]
    pub fn set_ssh_options(&self, socket: PathBuf, question_time: Duration) {
        self.ssh.state().options = Some(Options {
            socket,
            question_time,
        });
    }

    /// INT-06.E24.11's fresh check: `typed` is the password of the vault
    /// whose keyring session is `who`, through the unlock's own key
    /// derivation with the vault's other key parts (APP-06's path,
    /// `larsal_core::retired::Record::matches`). Runs the KDF: off the main
    /// thread. False for a wrong password, a locked or unknown vault, and a
    /// vault without a password.
    fn vault_password_ok(&self, who: u64, typed: &SecretString) -> bool {
        let vault = self
            .ssh
            .state()
            .open
            .iter()
            .find(|o| o.session.id == who)
            .map(|o| o.vault);
        let Some(vault) = vault else {
            return false;
        };
        let Some(saver) = self.with_edit_state(vault, |e| e.saver.clone()) else {
            return false;
        };
        let sv = saver.lock().unwrap_or_else(PoisonError::into_inner);
        if sv.password.is_none() {
            return false;
        }
        let part = sv.hardware.map(crate::hwkey::Choice::part);
        let credentials = larsal_format::keys::Credentials {
            password: Some(typed),
            key_file: sv.key_file.as_ref(),
            hardware_key: part.as_deref(),
        };
        let Ok(record) = larsal_core::retired::Record::new(&sv.key) else {
            return false;
        };
        let mut host = self.host.lock().unwrap_or_else(PoisonError::into_inner);
        record
            .matches(
                &credentials,
                &mut host,
                &larsal_format::limits::Limits::DEFAULT,
            )
            .unwrap_or(false)
    }

    /// INT-06.E24.16: the check of a loaded revision against its vault now,
    /// for Larsal's agent ([`Keyring::set_current`]).
    fn revision_check(&self) -> Arc<larsal_sshagent::Current> {
        let me = self.me.clone();
        Arc::new(move |who: u64, entry: Uuid, stamp: &[u8; 32]| {
            let Some(session) = me.upgrade() else {
                return false;
            };
            let vault = session
                .ssh
                .state()
                .open
                .iter()
                .find(|o| o.session.id == who)
                .map(|o| o.vault);
            let Some(vault) = vault else {
                return false;
            };
            session
                .with_open(vault, |v, path, _| {
                    Ok(current_stamp(v, entry, folder(path)).as_ref() == Some(stamp))
                })
                .unwrap_or(false)
        })
    }

    /// Tests: waits until the adds of every unlocked vault and the adds a
    /// lock or the turn-off stopped have ended.
    #[doc(hidden)]
    pub fn ssh_settled(&self) {
        let workers: Vec<JoinHandle<()>> = {
            let mut s = self.ssh.state();
            let stopping = std::mem::take(&mut s.stopping);
            s.open
                .iter_mut()
                .filter_map(|o| o.worker.take())
                .chain(stopping)
                .collect()
        };
        for w in workers {
            let _ = w.join();
        }
    }
}

#[uniffi::export]
impl Session {
    /// S-SSH-01 (APP-01, INT-06.38; E5-S9 stores it): the feature switch.
    /// Turning it on starts Larsal's own agent (INT-06.32); turning it off
    /// stops the adds in progress and Larsal's agent, and every key leaves
    /// it, wiped (INT-06.26). Off by default: until then no socket is opened
    /// (INT-06.21). No other agent is contacted, on or off (LD-385).
    pub fn set_ssh_agent(&self, enabled: bool) {
        let mut s = self.ssh.state();
        let was = std::mem::replace(&mut s.on, enabled);
        if enabled && s.agent.is_none() {
            let options = s
                .options
                .clone()
                .unwrap_or_else(|| Options::for_home(&home()));
            let ask: Arc<dyn Asker> = self.ssh.ask.clone();
            self.ssh.keyring.set_current(self.revision_check());
            match OwnAgent::start(options, Arc::clone(&self.ssh.keyring), ask) {
                Ok(agent) => {
                    s.agent = Some(agent);
                    s.agent_error = None;
                }
                Err(e) => s.agent_error = Some(e.to_string()),
            }
        }
        if enabled || !was {
            return;
        }
        let gone = std::mem::take(&mut s.open);
        for open in &gone {
            open.stop.store(true, Ordering::SeqCst);
        }
        s.stopping.retain(|w| !w.is_finished());
        s.stopping
            .extend(gone.into_iter().filter_map(|open| open.worker));
        let agent = s.agent.take();
        drop(s);
        if let Some(agent) = agent {
            agent.stop();
        }
        self.ssh.keyring.turn_off();
    }

    /// At quit, after [`Session::lock_all`] dropped every key (INT-06.25,
    /// INT-06.32): Larsal's own agent stops and its socket goes. No other
    /// agent is touched (LD-385).
    pub fn stop_ssh_agent(&self) {
        let agent = self.ssh.state().agent.take();
        if let Some(agent) = agent {
            agent.stop();
        }
    }

    /// The question Larsal's agent asks now (INT-06.E24.19), if any.
    #[must_use]
    pub fn ssh_question(&self) -> Option<SshQuestion> {
        self.ssh
            .ask
            .now()
            .as_ref()
            .filter(|(_, answer, _)| answer.is_none())
            .map(|(q, _, _)| q.clone())
    }

    /// The window's answer to question `id` (INT-06.E24.11,
    /// INT-06.E24.14). An allow needs `password`, the vault password the
    /// user just typed: it is checked in Rust through the unlock's key
    /// derivation and wiped; a wrong or missing one, and Allow Until Lock
    /// where it is not offered, answer Deny. Only the first answer to a
    /// question counts; an answer for a question that ended is ignored.
    /// Runs the key derivation: call it off the main thread. `true` when an
    /// allow was taken.
    pub fn answer_ssh_question(
        &self,
        id: u64,
        choice: SshChoice,
        password: Option<String>,
    ) -> bool {
        let typed = self.ssh.ask.typed().take().filter(|(t, _)| *t == id);
        let password = password
            .map(SecretString::new)
            .or_else(|| typed.map(|(_, p)| p));
        let pending = self
            .ssh
            .ask
            .now()
            .as_ref()
            .filter(|(q, a, _)| q.id == id && a.is_none())
            .map(|(q, _, who)| (q.until_lock, *who));
        let Some((until_lock, who)) = pending else {
            return false;
        };
        let decision = match choice {
            SshChoice::Deny => Decision::Deny,
            SshChoice::AllowOnce => Decision::AllowOnce,
            SshChoice::AllowUntilLock if until_lock => Decision::AllowUntilLock,
            SshChoice::AllowUntilLock => Decision::Deny,
        };
        let decision = match (decision, password) {
            (Decision::Deny, _) | (_, None) => Decision::Deny,
            (d, Some(p)) if self.vault_password_ok(who, &p) => d,
            _ => Decision::Deny,
        };
        let mut now = self.ssh.ask.now();
        let mut taken = false;
        if let Some((q, answer, _)) = now.as_mut()
            && q.id == id
            && answer.is_none()
        {
            *answer = Some(decision);
            taken = decision != Decision::Deny;
        }
        drop(now);
        self.ssh.ask.answered.notify_all();
        taken
    }

    /// The question `id`'s password field changed: Rust keeps what was
    /// typed for that question only (wiped when it ends), and an allow with
    /// no `password` uses it. Swift keeps no copy (ruling (3) of E24-S3b).
    pub fn ssh_password_typed(&self, id: u64, text: String) {
        let open = self
            .ssh
            .ask
            .now()
            .as_ref()
            .is_some_and(|(q, a, _)| q.id == id && a.is_none());
        if open {
            *self.ssh.ask.typed() = Some((id, SecretString::new(text)));
        }
    }

    /// The ssh-unknown notice (INT-06.E24.29: "Program identity could not be
    /// checked"), until [`Session::close_ssh_notice`].
    #[must_use]
    pub fn ssh_notice(&self) -> Option<SshQuestion> {
        self.ssh.ask.notice().clone()
    }

    /// The window closed the notice `id`.
    pub fn close_ssh_notice(&self, id: u64) {
        let mut n = self.ssh.ask.notice();
        if n.as_ref().is_some_and(|q| q.id == id) {
            *n = None;
        }
    }

    /// Program approvals (frame `ssh-revocation`, INT-06.E24.16): the
    /// grants Larsal holds in memory now. Public metadata only.
    #[must_use]
    pub fn ssh_grants(&self) -> Vec<SshGrant> {
        self.ssh
            .keyring
            .grants()
            .into_iter()
            .map(|g| SshGrant {
                id: g.id,
                title: g.title,
                fingerprint: g.fingerprint,
                program: g.program,
                purpose: larsal_sshagent::scope_name(g.scope).to_owned(),
                duration: "Until lock".to_owned(),
            })
            .collect()
    }

    /// Revoke: the grant ends at once, and a request waiting to complete
    /// under it signs nothing. `true` when it was there.
    pub fn revoke_ssh_grant(&self, id: u64) -> bool {
        let was = self.ssh.keyring.revoke(id);
        session::changed();
        was
    }

    /// Revoke All: every grant ends at once.
    pub fn revoke_all_ssh_grants(&self) {
        self.ssh.keyring.revoke_all();
        session::changed();
    }

    /// INT-06.E24.10: sleep, a user switch and quit end every program
    /// approval at once.
    pub fn ssh_event(&self, event: SshEvent) {
        let _ = event;
        self.ssh.keyring.revoke_all();
        session::changed();
    }

    /// The keys that were not added when their vaults unlocked, once
    /// (MI06-18's "Details").
    pub fn take_ssh_failures(&self) -> Vec<SshFailure> {
        std::mem::take(&mut self.ssh.state().failures)
    }

    /// Larsal's own agent for the Settings page's setup (frame `ssh-agent`,
    /// MI06-32): its socket and the line that points a host at it, whether
    /// it runs, and why not while the feature is on.
    #[must_use]
    pub fn ssh_agent_info(&self) -> SshAgentInfo {
        let s = self.ssh.state();
        let socket = s.agent.as_ref().map_or_else(
            || {
                s.options
                    .clone()
                    .unwrap_or_else(|| Options::for_home(&home()))
                    .socket
            },
            |a| a.socket().to_path_buf(),
        );
        SshAgentInfo {
            socket: socket.display().to_string(),
            setup_line: larsal_sshagent::setup_line(&socket),
            running: s.agent.is_some(),
            error: s.agent_error.clone().filter(|_| s.on),
        }
    }

    /// Copy Setup Line (frame `ssh-agent`, MI06-32): the line that points a
    /// host at Larsal's agent, copied under Copy's APP-03 rules. Public.
    ///
    /// # Errors
    /// `NotAvailable` when the clipboard could not be written.
    pub fn copy_ssh_setup_line(&self) -> Result<Copied, LarsalError> {
        let line = self.ssh_agent_info().setup_line;
        self.copy_value("Setup line".to_owned(), &line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn question(id: u64) -> Question {
        Question {
            id,
            session: 0,
            kind: Kind::Once,
            title: "Demo key".into(),
            comment: String::new(),
            fingerprint: String::new(),
            program: "ssh".into(),
            code: String::new(),
            path: String::new(),
            purpose: "Unknown purpose".into(),
            destination: "Unknown".into(),
            digest: None,
            forwarded: false,
            asks_first: true,
            until_lock: false,
            expires_in: Duration::from_secs(60),
        }
    }

    /// The window's answer straight into the open question (the fresh
    /// password check is the integration tests' part).
    fn answer_of(session: &Session, id: u64, d: Decision) {
        if let Some((q, a, _)) = session.ssh.ask.now().as_mut()
            && q.id == id
        {
            *a = Some(d);
        }
        session.ssh.ask.answered.notify_all();
    }

    /// `ask` on its own thread; its answer arrives on the receiver.
    fn ask_later(ask: &Arc<Ask>, id: u64) -> mpsc::Receiver<Decision> {
        let (tx, rx) = mpsc::channel();
        let ask = Arc::clone(ask);
        std::thread::spawn(move || {
            let _ = tx.send(ask.ask(&question(id)));
        });
        rx
    }

    /// SR-16, INT-06.34: a lock's cancel can land before the question's
    /// thread asks (a busy Mac starts it late). That question is Deny at
    /// once and never shows; a newer one still does.
    #[test]
    fn int06_34_a_cancel_before_its_question_shows_is_deny_at_once() {
        let session = Session::new();
        let ask = Arc::clone(&session.ssh.ask);
        ask.cancel(7);
        let answer = ask_later(&ask, 7).recv_timeout(Duration::from_secs(2));
        let shown = session.ssh_question();
        ask.cancel(7); // ends the wait of a build without the fix
        assert_eq!(answer, Ok(Decision::Deny), "Deny at once");
        assert_eq!(shown, None, "a dead question on the window");
        let answer = ask_later(&ask, 8);
        let t0 = std::time::Instant::now();
        while session.ssh_question().is_none() {
            assert!(t0.elapsed() < Duration::from_secs(10), "no question");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(session.ssh_question().map(|q| q.id), Some(8));
        answer_of(&session, 8, Decision::AllowOnce);
        assert_eq!(
            answer.recv_timeout(Duration::from_secs(10)),
            Ok(Decision::AllowOnce)
        );
        assert_eq!(session.ssh_question(), None);
    }

    /// LD-213 (1), INT-06.33, INT-06.34: a request takes its id before its
    /// turn in the queue, so two requests that arrive together can be asked
    /// out of id order. Question 8 shows first and ends without an answer
    /// (its time ran out, or its vault locked); question 7 still shows and
    /// can be allowed.
    #[test]
    fn ld213_a_lower_id_asked_after_a_cancelled_higher_one_still_shows() {
        let session = Session::new();
        let ask = Arc::clone(&session.ssh.ask);
        let eight = ask_later(&ask, 8);
        let t0 = std::time::Instant::now();
        while session.ssh_question().is_none() {
            assert!(t0.elapsed() < Duration::from_secs(10), "no question");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(session.ssh_question().map(|q| q.id), Some(8));
        ask.cancel(8);
        assert_eq!(
            eight.recv_timeout(Duration::from_secs(10)),
            Ok(Decision::Deny)
        );
        let seven = ask_later(&ask, 7);
        let t0 = std::time::Instant::now();
        while session.ssh_question().is_none() && t0.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let showed = session.ssh_question().map(|q| q.id);
        answer_of(&session, 7, Decision::AllowOnce);
        assert_eq!(showed, Some(7), "question 7 was denied unseen");
        assert_eq!(
            seven.recv_timeout(Duration::from_secs(10)),
            Ok(Decision::AllowOnce)
        );
        assert_eq!(session.ssh_question(), None);
    }

    /// F-074, MOD-13.8: the forced prompt's end adds the vault's SSH record
    /// with the session's state lock held, as an unlock does, so a lock
    /// from another thread always finds the record: no other thread sees
    /// the vault open before it.
    #[test]
    fn f_074_the_forced_prompt_ends_with_the_ssh_record_under_the_state_lock() {
        let dir =
            std::env::temp_dir().join(format!("larsal-ffi-ssh-forced-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("Work.larsalvault");
        std::fs::copy(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../testdata/option-a-work-key-change.larsalvault"
            ),
            &path,
        )
        .unwrap();
        let session = Session::new();
        let v = session.open(path.to_string_lossy().into_owned()).unwrap();
        session.unlock(v, Some("demo-pass-8".into()), None).unwrap();
        let settings = crate::vault_settings::VaultSettings::new(Arc::clone(&session), v);
        let new = "orchid-meteor-pine-quartz-41";
        settings.set_password(new.into()).unwrap();
        settings.set_repeat(new.into()).unwrap();
        assert_eq!(
            settings.change_password(vec![]).unwrap(),
            crate::wizard::Outcome::Done
        );
        // The SSH records held: the prompt's end waits at the record.
        let records = session.ssh.state();
        let s = Arc::clone(&session);
        let end = std::thread::spawn(move || s.end_key_change(v));
        std::thread::sleep(Duration::from_millis(300));
        let (tx, seen) = std::sync::mpsc::channel();
        let s = Arc::clone(&session);
        let probe = std::thread::spawn(move || {
            let _ = tx.send(s.with_slots(|slots, _| slots[0].1.is_some()));
        });
        assert_ne!(
            seen.recv_timeout(Duration::from_millis(500)),
            Ok(true),
            "the state lock went before the SSH record"
        );
        drop(records);
        assert_eq!(end.join().unwrap(), Ok(true));
        probe.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

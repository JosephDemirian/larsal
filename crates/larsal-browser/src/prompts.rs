//! Larsal's bridge dialogs (INT-02.15): at most one shows at a time, across
//! every session; the others wait in arrival order, at most
//! [`MAX_QUEUE`]. A dialog ends by its answer, by its time limit (then
//! Deny without remembering; the unlock panel has none, INT-01.45), or when
//! its request is gone: its session ended or its vault locked (SR-16). Nothing here holds a vault: the
//! caller makes each question when its turn comes, so a question asked
//! after an earlier answer sees what that answer remembered.
//!
//! The screen reads [`Prompts::current`] and answers with
//! [`Prompts::answer`]; tests answer the same way from a thread of their
//! own. Questions carry what the dialog shows only: titles and user names
//! as plain text (AT-E01), never a password.

use crate::server::Clock;
use std::collections::VecDeque;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Requests that wait for a dialog, across all sessions; one more gets
/// error 42 (INT-02.15, INT-01.44).
pub const MAX_QUEUE: usize = 16;
/// The Connect dialog's time (INT-02.4, INT-01.45).
pub const CONNECT_TIME: Duration = Duration::from_secs(120);
/// The time of the site access prompt, the update and create-group
/// questions and the vault picker (INT-02.15, INT-01.45).
pub const PROMPT_TIME: Duration = Duration::from_secs(60);
/// How often a waiting request looks at its session, its vault and the
/// clock.
const TICK: Duration = Duration::from_millis(25);

/// What one dialog shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    /// The Connect dialog (INT-02.4, frame `dialogs-connect-a-browser`).
    Connect(Connect),
    /// The site access prompt (INT-02.18, frame
    /// `dialogs-browser-asks-for-an-entry`).
    Access(Access),
    /// The unlock panel for the shown vault (INT-02.11, APP-06; S-BRW-10):
    /// no time limit; it closes by the user, a lock of everything
    /// (APP-06.27), the vault unlocking, or the session ending.
    Unlock(Unlock),
    /// MI02-07 with "Not Now" and "Update" (INT-02.25).
    Update(Ask),
    /// MI02-08 with "Cancel" and "Create" (INT-02.26).
    Group(Ask),
    /// The vault picker MI02-09 with "Cancel" and "Save Here" (INT-02.27);
    /// for a passkey its title is MI04-19 (INT-04.20).
    Pick(VaultPick),
    /// MI04-02, the notice with one OK button (INT-04.21): OK is
    /// [`Answer::Yes`], closing it a Deny.
    Notice(Ask),
    /// MI04-01, the overwrite question with Replace (MI04-11, [`Answer::Yes`])
    /// and Cancel, the default (INT-04.6).
    Overwrite(Ask),
    /// The unlock panel in its verify use (APP-06.31, INT-04.56 step 2): the
    /// password only, answered with [`Answer::Password`].
    Verify(Verify),
}

impl Question {
    /// The vault it belongs to.
    #[must_use]
    pub fn vault(&self) -> u64 {
        match self {
            Self::Connect(c) => c.vault,
            Self::Access(a) => a.vault,
            Self::Unlock(u) => u.vault,
            Self::Update(a) | Self::Group(a) => a.vault,
            Self::Pick(p) => p.vault,
            Self::Notice(a) | Self::Overwrite(a) => a.vault,
            Self::Verify(v) => v.vault,
        }
    }
}

/// INT-02.11: the unlock panel of the shown vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unlock {
    /// The vault to unlock, as [`crate::Vaults`] names it.
    pub vault: u64,
    /// MI02-04, "‹browser› asks to use this vault."
    pub purpose: String,
}

/// A question with two buttons (MI02-07, MI02-08). Never a password; a
/// protected title shows as the mask (INT-02.18).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    /// The vault it changes.
    pub vault: u64,
    /// The question's words.
    pub text: String,
    /// The text holds the mask of a hidden value in place of the title.
    pub hidden: bool,
}

/// APP-06.31: the unlock panel in its verify use, for a passkey request
/// (INT-04.56 step 2). It asks for the password only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verify {
    /// The vault whose password verifies, as [`crate::Vaults`] names it:
    /// the target's or the chosen entry's, never another open vault.
    pub vault: u64,
    /// MI04-39 (sign-in) or MI04-40 (save).
    pub purpose: String,
    /// M06-05, M06-06 or a security key's message after a try, else
    /// `None`.
    pub error: Option<String>,
    /// Rust checks the typed password: the panel stays, its form disabled
    /// and its button still M06-42, and it takes no answer (APP-06.31).
    pub busy: bool,
}

/// The password typed in the verify panel (APP-06.31), handed to Rust to
/// check. Wiped when the last copy goes; `Debug` prints `[hidden]`; two
/// answers are equal only when they are the same typed text.
#[derive(Clone)]
pub struct Typed(std::sync::Arc<larsal_crypto::secret::SecretString>);

impl Typed {
    /// Takes the typed text.
    #[must_use]
    pub fn new(text: larsal_crypto::secret::SecretString) -> Self {
        Self(std::sync::Arc::new(text))
    }

    /// The typed text, for the check.
    #[must_use]
    pub fn expose(&self) -> &larsal_crypto::secret::SecretString {
        &self.0
    }
}

impl std::fmt::Debug for Typed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[hidden]")
    }
}

impl PartialEq for Typed {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Typed {}

/// INT-02.27: "Save the sign-in in which vault?".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultPick {
    /// The vault selected at first: the shown one when usable.
    pub vault: u64,
    /// MI02-09.
    pub title: String,
    /// One row per usable vault, in open order: its id and its name.
    pub vaults: Vec<(u64, String)>,
}

/// INT-02.4: "Connect a new browser?".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connect {
    /// The vault, as [`crate::Vaults`] names it.
    pub vault: u64,
    /// The text, naming the vault.
    pub text: String,
    /// The Name field's first value (INT-02.4).
    pub name: String,
    /// MI02-01 with the four pairing words (INT-02.5).
    pub words: String,
}

/// INT-02.18: "‹browser› asks for a sign-in on ‹P›".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    /// The vault of the rows.
    pub vault: u64,
    /// The title.
    pub title: String,
    /// "Choose the entries ‹browser› may use on this site."
    pub text: String,
    /// One row per entry in state ask: title and user name resolved for
    /// display, plain text, never a protected value. Each starts checked.
    pub rows: Vec<Row>,
    /// "Remember for ‹P›", or `None` when the box is hidden (HTTP sign-in,
    /// INT-02.19).
    pub remember: Option<String>,
    /// MI02-05 or MI02-06 above the rows (INT-02.19).
    pub line: Option<String>,
}

/// One row of the site access prompt (INT-02.18).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The title, resolved for display; empty when `title_hidden`.
    pub title: String,
    /// The user name, resolved for display; empty when `username_hidden`.
    pub username: String,
    /// The title is protected (its own flag or the vault's, MOD-01.7) or
    /// its resolution read a protected value: the row shows the mask of
    /// hidden values (LD-207) in its place.
    pub title_hidden: bool,
    /// The same for the user name.
    pub username_hidden: bool,
    /// The host of the entry's URL for its logo; empty when there is none
    /// or the URL is hidden as above.
    pub host: String,
    /// The entry's standard icon number; -1 for a custom icon.
    pub icon: i32,
    /// The entry's custom icon's name, if any.
    pub custom_icon: Option<String>,
}

/// The user's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Deny or Escape; `remember`: the site access prompt's Remember box
    /// (INT-02.18), false for every other dialog.
    Deny {
        /// The Remember box.
        remember: bool,
    },
    /// Connect with this name (INT-02.6).
    Connect(String),
    /// Allow Selected: each row checked or not, and Remember.
    Allow {
        /// One per row, in row order.
        checked: Vec<bool>,
        /// The Remember box.
        remember: bool,
    },
    /// "Update" (MI02-07), "Create" (MI02-08), or the unlock panel
    /// unlocked its vault.
    Yes,
    /// "Save Here" with this vault (INT-02.27).
    Vault(u64),
    /// The verify panel's Confirm (M06-42) with the typed password
    /// (APP-06.31). It is only an answer: Rust checks it, and only that
    /// check verifies the user (INT-04.56).
    Password(Typed),
}

/// How a request's turn at the dialog ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The user answered (Deny included).
    Answered(Answer),
    /// When its turn came, the question was no longer needed.
    NotNeeded,
    /// The time ran out, or its vault locked: Deny, nothing remembered.
    Ended,
    /// Its session ended: no reply is sent (INT-01.45).
    Gone,
    /// [`MAX_QUEUE`] already wait: error 42.
    Busy,
}

/// The dialog on screen.
struct Showing {
    id: u64,
    /// `None` while its question is being made.
    question: Option<Question>,
    /// `None`: no time limit (the unlock panel, INT-01.45).
    until: Option<Instant>,
    answer: Option<Answer>,
    /// A request's [`Turn`] (a passkey request, INT-04.29) holds the line.
    turn: bool,
}

#[derive(Default)]
struct Line {
    next: u64,
    waiting: VecDeque<u64>,
    shown: Option<Showing>,
    /// Locks of everything so far (APP-06.27): an unlock panel asked for
    /// before one is no longer made (INT-02.11).
    locks: u64,
}

/// The line of bridge dialogs (see the module docs).
pub struct Prompts {
    line: Mutex<Line>,
    turn: Condvar,
    clock: Clock,
    /// Called when the dialog on screen changes: Larsal's window reads
    /// [`Prompts::current`] again and comes to the front (INT-02.15).
    changed: Box<dyn Fn() + Send + Sync>,
}

impl std::fmt::Debug for Prompts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let line = self.line();
        f.debug_struct("Prompts")
            .field("waiting", &line.waiting.len())
            .field("shown", &line.shown.as_ref().map(|s| s.id))
            .finish()
    }
}

impl Prompts {
    /// An empty line; `changed` runs on each change of the dialog on screen.
    #[must_use]
    pub fn new(clock: Clock, changed: Box<dyn Fn() + Send + Sync>) -> Self {
        Self {
            line: Mutex::default(),
            turn: Condvar::new(),
            clock,
            changed,
        }
    }

    fn line(&self) -> MutexGuard<'_, Line> {
        self.line.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The dialog on screen: its id for [`Prompts::answer`] and its
    /// question.
    #[must_use]
    pub fn current(&self) -> Option<(u64, Question)> {
        self.shown().map(|(id, question, _)| (id, question))
    }

    /// [`Prompts::current`] and, read with it, whether the dialog is a
    /// prompt of a request's [`Turn`]: a passkey request's, which shows in
    /// Larsal's passkey panel and never brings Larsal's window (INT-04.28,
    /// INT-04.29; E7-S5 R3-1, R3-5).
    #[must_use]
    pub fn shown(&self) -> Option<(u64, Question, bool)> {
        let line = self.line();
        let shown = line.shown.as_ref()?;
        Some((shown.id, shown.question.clone()?, shown.turn))
    }

    /// The request whose [`Turn`] holds the line (a passkey request,
    /// INT-04.29): its id, which each of its prompts carries in
    /// [`Prompts::current`], from the turn's start until it ends, also
    /// between two of its prompts. Larsal raises its passkey panel once for
    /// the request and gives back its earlier state once, when this ends
    /// (INT-04.28; E7-S5 R3-2).
    #[must_use]
    pub fn turn_id(&self) -> Option<u64> {
        self.line().shown.as_ref().filter(|s| s.turn).map(|s| s.id)
    }

    /// How many locks of everything there have been ([`Prompts::cancel_unlock`]).
    #[must_use]
    pub fn locks(&self) -> u64 {
        self.line().locks
    }

    /// Answers dialog `id`; false when it is no longer on screen.
    pub fn answer(&self, id: u64, answer: Answer) -> bool {
        let mut line = self.line();
        let Some(shown) = line.shown.as_mut().filter(|s| {
            s.id == id
                && s.answer.is_none()
                && s.question
                    .as_ref()
                    .is_some_and(|q| !matches!(q, Question::Verify(v) if v.busy))
        }) else {
            return false;
        };
        shown.answer = Some(answer);
        drop(line);
        self.turn.notify_all();
        true
    }

    /// A lock of every vault (APP-06.27): the unlock panel on screen, if
    /// any, closes as a cancel, and [`Prompts::locks`] counts one more, so
    /// an unlock still waiting in the line shows no panel (INT-02.11).
    pub fn cancel_unlock(&self) {
        let mut line = self.line();
        line.locks = line.locks.wrapping_add(1);
        if let Some(shown) = line
            .shown
            .as_mut()
            .filter(|s| matches!(s.question, Some(Question::Unlock(_))) && s.answer.is_none())
        {
            shown.answer = Some(Answer::Deny { remember: false });
            drop(line);
            self.turn.notify_all();
        }
    }

    /// Waits for this request's turn, shows the question `make` gives then
    /// (`None`: no longer needed), and waits for its answer, at most
    /// `limit` from when it shows (`None`: no limit, the unlock panel).
    /// `gone` tells that the session ended; `locked` that the vault locked
    /// (for the unlock panel: that it unlocked). The caller holds no vault
    /// while waiting: `make` runs with no lock of the line held.
    pub fn ask(
        &self,
        limit: Option<Duration>,
        gone: &dyn Fn() -> bool,
        locked: &dyn Fn() -> bool,
        make: &mut dyn FnMut() -> Option<Question>,
    ) -> Outcome {
        let mut line = self.line();
        if line.waiting.len() >= MAX_QUEUE {
            return Outcome::Busy;
        }
        let id = line.next;
        line.next = line.next.wrapping_add(1);
        line.waiting.push_back(id);
        loop {
            let now = (self.clock)();
            let mine = line.shown.as_ref().is_some_and(|s| s.id == id);
            let ended = if gone() {
                Some(Outcome::Gone)
            } else if locked()
                || (mine
                    && line
                        .shown
                        .as_ref()
                        .and_then(|s| s.until)
                        .is_some_and(|until| now >= until))
            {
                Some(Outcome::Ended)
            } else {
                None
            };
            if let Some(outcome) = ended {
                line.waiting.retain(|w| *w != id);
                if mine {
                    line.shown = None;
                }
                drop(line);
                self.after(mine);
                return outcome;
            }
            if mine && let Some(answer) = line.shown.as_mut().and_then(|s| s.answer.take()) {
                line.shown = None;
                drop(line);
                self.after(true);
                return Outcome::Answered(answer);
            }
            if line.shown.is_none() && line.waiting.front() == Some(&id) {
                line.waiting.pop_front();
                line.shown = Some(Showing {
                    id,
                    question: None,
                    until: None,
                    answer: None,
                    turn: false,
                });
                // F-1065: a lock of everything while `make` runs finds no
                // unlock panel to cancel; the count it moved ends the
                // Unlock question here instead of showing it after the lock.
                let locks = line.locks;
                drop(line);
                let question = make();
                line = self.line();
                let question =
                    question.filter(|q| !matches!(q, Question::Unlock(_)) || line.locks == locks);
                let Some(question) = question else {
                    line.shown = None;
                    drop(line);
                    self.turn.notify_all();
                    return Outcome::NotNeeded;
                };
                if let Some(shown) = line.shown.as_mut() {
                    shown.question = Some(question);
                    shown.until = limit.map(|l| (self.clock)().checked_add(l).unwrap_or(now));
                }
                drop(line);
                (self.changed)();
                line = self.line();
                continue;
            }
            line = self
                .turn
                .wait_timeout(line, TICK)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// INT-04.29: waits for a turn at the line that holds several prompts in
    /// a row (a passkey request's notice, picker, questions and verify
    /// panel), so no other dialog shows between them. `gone` tells that the
    /// session ended (the turn is `Err(Outcome::Gone)`), `locked` that a
    /// vault the request uses locked (`Err(Outcome::Ended)`). The turn ends
    /// when the [`Turn`] drops.
    ///
    /// # Errors
    /// [`Outcome::Busy`] when [`MAX_QUEUE`] already wait; `Gone` or `Ended`
    /// as above while waiting.
    pub fn turn(
        &self,
        limit: Duration,
        gone: &dyn Fn() -> bool,
        locked: &dyn Fn() -> bool,
    ) -> Result<Turn<'_>, Outcome> {
        let mut line = self.line();
        if line.waiting.len() >= MAX_QUEUE {
            return Err(Outcome::Busy);
        }
        let id = line.next;
        line.next = line.next.wrapping_add(1);
        line.waiting.push_back(id);
        loop {
            let ended = if gone() {
                Some(Outcome::Gone)
            } else if locked() {
                Some(Outcome::Ended)
            } else {
                None
            };
            if let Some(outcome) = ended {
                line.waiting.retain(|w| *w != id);
                drop(line);
                self.after(false);
                return Err(outcome);
            }
            if line.shown.is_none() && line.waiting.front() == Some(&id) {
                line.waiting.pop_front();
                line.shown = Some(Showing {
                    id,
                    question: None,
                    until: None,
                    answer: None,
                    turn: true,
                });
                return Ok(Turn {
                    prompts: self,
                    id,
                    limit,
                    until: None,
                });
            }
            line = self
                .turn
                .wait_timeout(line, TICK)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// A request left the line: the next may go, and the screen reads again
    /// when the dialog on it closed.
    fn after(&self, was_shown: bool) {
        self.turn.notify_all();
        if was_shown {
            (self.changed)();
        }
    }
}

/// One request's turn at the line (INT-04.29): its prompts show one after
/// another and share one time limit, which starts when the first shows
/// (INT-04.18). While it is held, no other request's dialog shows.
pub struct Turn<'p> {
    prompts: &'p Prompts,
    id: u64,
    limit: Duration,
    until: Option<Instant>,
}

impl std::fmt::Debug for Turn<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Turn").field("id", &self.id).finish()
    }
}

impl Turn<'_> {
    /// Shows `question` and waits for its answer. It closes as
    /// [`Outcome::Ended`] when the turn's time limit ends or `locked` turns
    /// true, and as [`Outcome::Gone`] when `gone` does. `own` is the
    /// prompt's own shorter limit (the group question's 60 seconds,
    /// INT-04.24): when it ends first, the answer is a Deny, as Cancel.
    pub fn ask(
        &mut self,
        own: Option<Duration>,
        gone: &dyn Fn() -> bool,
        locked: &dyn Fn() -> bool,
        question: Question,
    ) -> Outcome {
        let p = self.prompts;
        let start = (p.clock)();
        let until = *self
            .until
            .get_or_insert_with(|| start.checked_add(self.limit).unwrap_or(start));
        let own_until = own
            .and_then(|o| start.checked_add(o))
            .filter(|o| *o < until);
        let mut line = p.line();
        match line.shown.as_mut().filter(|s| s.id == self.id) {
            Some(shown) => {
                shown.question = Some(question);
                shown.until = Some(own_until.unwrap_or(until));
                shown.answer = None;
            }
            None => return Outcome::Ended,
        }
        drop(line);
        (p.changed)();
        line = p.line();
        loop {
            let now = (p.clock)();
            let ended = if gone() {
                Some(Outcome::Gone)
            } else if locked() || now >= until {
                Some(Outcome::Ended)
            } else if own_until.is_some_and(|o| now >= o) {
                Some(Outcome::Answered(Answer::Deny { remember: false }))
            } else {
                line.shown
                    .as_mut()
                    .filter(|s| s.id == self.id)
                    .and_then(|s| s.answer.take())
                    .map(Outcome::Answered)
            };
            if let Some(outcome) = ended {
                if let Some(shown) = line.shown.as_mut().filter(|s| s.id == self.id) {
                    // APP-06.31: a typed password keeps the verify panel on
                    // screen, busy, until Rust's check ends (the next ask or
                    // the turn's end); every other end closes the dialog.
                    match (&outcome, shown.question.as_mut()) {
                        (Outcome::Answered(Answer::Password(_)), Some(Question::Verify(v))) => {
                            v.busy = true;
                            v.error = None;
                        }
                        _ => shown.question = None,
                    }
                    shown.until = None;
                    shown.answer = None;
                }
                drop(line);
                (p.changed)();
                return outcome;
            }
            line = p
                .turn
                .wait_timeout(line, TICK)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut line = self.prompts.line();
        // A question kept on screen closes now, so the screen reads again.
        let mut kept = false;
        if line.shown.as_ref().is_some_and(|s| s.id == self.id) {
            kept = line.shown.take().is_some_and(|s| s.question.is_some());
        }
        drop(line);
        // E7-S5 R3-2: a turn that showed a prompt reads the screen again at
        // its end, so Larsal gives back its earlier state once, after the
        // request's last prompt (INT-04.28).
        self.prompts.after(kept || self.until.is_some());
    }
}

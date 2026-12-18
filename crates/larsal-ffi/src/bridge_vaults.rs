//! E7-S2: the browser bridge's vault side over Larsal's session (INT-02), and
//! its dialogs for the window: the Connect dialog (INT-02.4) and the site
//! access prompt (INT-02.18). One line of dialogs for the whole app
//! (INT-02.15); the window reads [`Session::browser_question`] when the
//! session changes and answers with [`Session::answer_browser_connect`] or
//! [`Session::answer_browser_access`], as for SSH key use (INT-06.34).
//! The words come from Rust; titles and user names are plain text
//! (AT-E01), never a password.
//!
//! E7-S4 adds four kinds to the same line: the unlock panel (`unlock`,
//! INT-02.11, S-BRW-10; no time limit, closed as a cancel by a lock of
//! everything, APP-06.27), the update question (`update`, MI02-07), the
//! create-group question (`group`, MI02-08) and the vault picker (`pick`,
//! MI02-09), answered with [`Session::answer_browser_unlock`],
//! [`Session::answer_browser_question`] and [`Session::answer_browser_pick`].

use crate::session::{self, LarsalError, Session};
use crate::start::LarsalEvents;
use larsal_browser::{
    Answer, Changed, OpenVault, Options, Prompts, Question, SharedHandler, Typed, VaultSide,
    Vaults, Verified,
};
use larsal_crypto::secret::SecretString;
use larsal_format::keys::Credentials;
use larsal_format::limits::Limits;
use larsal_model::{Time, Uuid, Vault};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::Instant;

/// MI02-02.
const NAME_TAKEN: &str = "A browser with this name is already connected. Choose another name.";

/// The app's one line of bridge dialogs (INT-02.15). A change of the
/// dialog on screen tells the window; a new one brings Larsal to the front
/// ([`shown_changed`]).
pub(crate) fn line() -> &'static Arc<Prompts> {
    static LINE: OnceLock<Arc<Prompts>> = OnceLock::new();
    LINE.get_or_init(|| {
        Arc::new(Prompts::new(
            Arc::new(Instant::now),
            Box::new(|| shown_changed(line(), &session::front)),
        ))
    })
}

/// The dialog on `line` changed: the window reads it again, and `front`
/// brings Larsal's window to the front for a dialog over it (INT-02.15).
/// The unlock panel shows alone, as Auto-Type's does (APP-06.27); so does
/// every prompt of a passkey request (its turn, INT-04.29: the notice, the
/// vault picker, the overwrite and group questions and the verify panel),
/// in the passkey panel, which brings only itself to the front and never
/// runs the window's rules (INT-04.28; E7-S5 R3-1, R3-5).
fn shown_changed(line: &Prompts, front: &dyn Fn()) {
    session::changed();
    if line
        .shown()
        .is_some_and(|(_, q, turn)| !turn && !matches!(q, Question::Unlock(_)))
    {
        front();
    }
}

/// The vault side for the bridge over `session` (the handler the browser
/// integration's `Bridge::shared` takes).
#[must_use]
pub fn handler(session: Weak<Session>) -> Arc<dyn SharedHandler> {
    Arc::new(VaultSide::new(
        Arc::new(SessionVaults(session)),
        Arc::clone(line()),
    ))
}

/// [`handler`]'s vault side with its dialogs on `line` instead of the
/// app's: E24-S5's sign-in seam (exchange.rs) answers its verify panel there.
#[cfg(any(test, feature = "test-seams"))]
pub(crate) fn handler_on(session: Weak<Session>, line: Arc<Prompts>) -> Arc<dyn SharedHandler> {
    Arc::new(VaultSide::new(Arc::new(SessionVaults(session)), line))
}

/// Larsal's open vaults as the bridge reaches them.
struct SessionVaults(Weak<Session>);

/// A vault's save state and its lock, held by the caller.
type Held<'a> = (&'a Arc<Mutex<crate::edit::Saver>>, &'a crate::edit::Saver);

impl SessionVaults {
    /// Vault `id` under the session lock, for `f`; with `held`, the save
    /// lock the caller holds, and `f`'s third argument says whether
    /// APP-06.31's check can run (as [`SessionVaults::reference_saver`]).
    fn hold(
        &self,
        id: u64,
        held: Option<Held<'_>>,
        f: &mut dyn FnMut(&mut Vault, &str, bool) -> Changed,
    ) -> bool {
        let Some(s) = self.0.upgrade() else {
            return false;
        };
        if !self.list().iter().any(|v| v.id == id && v.unlocked) {
            return false;
        }
        let mut data = false;
        let done = s
            .with_share(id, |slot| {
                let Some(vault) = slot.vault else {
                    return false;
                };
                let ready = held.is_some_and(|(arc, sv)| {
                    slot.edit
                        .saver
                        .as_ref()
                        .is_some_and(|k| Arc::ptr_eq(k, arc))
                        && !slot.edit.disk.new_key
                        && !sv.reference.is_empty()
                        && sv.password.as_ref().is_some_and(|p| !p.expose().is_empty())
                });
                let dir = slot
                    .path
                    .parent()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                // INT-02.9: a view-state change is kept for the next save
                // and marks nothing; a data change marks the vault changed.
                // F-278: a look changes nothing, so a share import tried
                // meanwhile still lands.
                let what = f(vault, &dir, ready);
                if what != Changed::Nothing {
                    *slot.version = slot.version.wrapping_add(1);
                }
                if what == Changed::Data {
                    slot.edit.count_change();
                    data = true;
                }
                true
            })
            .unwrap_or(false);
        if data {
            session::changed();
        }
        done
    }

    /// The save state of vault `id` when APP-06.31's check can run on it
    /// (see [`Vaults::can_verify`]). The session lock is let go before the
    /// save lock is taken (one lock order, LD-199 (4)).
    fn reference_saver(&self, id: u64) -> Option<Arc<Mutex<crate::edit::Saver>>> {
        let s = self.0.upgrade()?;
        if !self.list().iter().any(|v| v.id == id && v.unlocked) {
            return None;
        }
        let saver = s
            .with_edit_view(id, |_, es| es.saver.clone().filter(|_| !es.disk.new_key))
            .ok()??;
        let ready = {
            let sv = saver.lock().unwrap_or_else(PoisonError::into_inner);
            !sv.reference.is_empty() && sv.password.as_ref().is_some_and(|p| !p.expose().is_empty())
        };
        ready.then_some(saver)
    }
}

impl Vaults for SessionVaults {
    fn list(&self) -> Vec<OpenVault> {
        let Some(s) = self.0.upgrade() else {
            return Vec::new();
        };
        s.with_slots(|slots, shown| {
            slots
                .iter()
                .map(|(id, vault, path)| OpenVault {
                    id: *id,
                    name: path
                        .file_stem()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    shown: shown == Some(*id),
                    // MOD-13.8: `with_slots` gives `None` behind the forced
                    // prompt too.
                    unlocked: vault.is_some(),
                })
                .collect()
        })
    }

    fn with(&self, id: u64, f: &mut dyn FnMut(&mut Vault, &str) -> Changed) -> bool {
        self.hold(id, None, &mut |v, dir, _| f(v, dir))
    }

    /// INT-04.57: the checks again and the store or signature run in one
    /// hold of the vault: the save lock first (no save meanwhile), then
    /// the session lock, as a save takes them (LD-199 (4)); `ready` is
    /// [`Vaults::can_verify`] read inside that hold.
    fn with_verify(&self, id: u64, f: &mut dyn FnMut(&mut Vault, &str, bool) -> Changed) -> bool {
        let saver = self.0.upgrade().and_then(|s| {
            s.with_edit_view(id, |_, es| es.saver.clone())
                .ok()
                .flatten()
        });
        let guard = saver
            .as_ref()
            .map(|sv| sv.lock().unwrap_or_else(PoisonError::into_inner));
        self.hold(id, saver.as_ref().zip(guard.as_deref()), f)
    }

    fn options(&self) -> Options {
        let Some(s) = self.0.upgrade() else {
            return Options::default();
        };
        let flag = |key: &str| s.settings.flag(key.to_owned());
        Options {
            notify: flag("browser.notify"),
            ask_unlock: flag("browser.unlock_on_request"),
            match_scheme: flag("browser.match_scheme"),
            best_only: flag("browser.best_match_only"),
            allow_expired: flag("browser.allow_expired"),
            search_all: flag("browser.search_all_vaults"),
            never_ask: flag("browser.never_ask_access"),
            update_silently: flag("browser.never_ask_update"),
            skip_http_ask: flag("browser.skip_http_auth_ask"),
            extra_fields: flag("browser.extra_fields"),
            icons: flag("icons.download"),
            passkeys_localhost: flag("browser.passkeys_localhost"),
        }
    }

    /// INT-04.56 step 3 (APP-06.31 "No reference"): the vault is unlocked,
    /// has a reference header, its credentials hold a password that is not
    /// empty, and they did not change since the last save.
    fn can_verify(&self, id: u64) -> bool {
        self.reference_saver(id).is_some()
    }

    /// APP-06.31's check of a typed password, in Rust, through the unlock
    /// path's own steps (larsal-format's `payload::check_reference`): the
    /// key file part and the hardware key slot kept since unlock, the
    /// session's KDF host, one KDF run per call. The kept password part is
    /// never compared.
    fn verify(&self, id: u64, password: &SecretString) -> Verified {
        let (Some(s), Some(saver)) = (self.0.upgrade(), self.reference_saver(id)) else {
            return Verified::Cannot;
        };
        // The save lock, then the KDF host's (as a save takes them).
        let sv = saver.lock().unwrap_or_else(PoisonError::into_inner);
        let part = sv.hardware.map(crate::hwkey::Choice::part);
        let credentials = Credentials {
            password: Some(password),
            key_file: sv.key_file.as_ref(),
            hardware_key: part.as_deref(),
        };
        let mut host = s.host.lock().unwrap_or_else(PoisonError::into_inner);
        let checked = larsal_format::payload::check_reference(
            &sv.reference,
            &credentials,
            &mut host,
            &Limits::DEFAULT,
        );
        match checked {
            Ok(()) => Verified::Match,
            Err(larsal_format::Error::WrongKey) => Verified::Wrong,
            Err(e @ larsal_format::Error::HardwareKey(_)) => {
                Verified::Problem(crate::messages::for_open_error(&e, "", "").text)
            }
            Err(_) => Verified::Cannot,
        }
    }

    fn now(&self) -> Time {
        crate::views::now()
    }

    fn computer(&self) -> String {
        let name = larsal_platform::macos::host_name();
        name.strip_suffix(".local").unwrap_or(&name).to_owned()
    }

    fn notify(&self, _text: &str) {
        // ponytail: MI02-13 is made and rate-limited in larsal-browser; posting
        // it needs macOS's notification permission prompt, a visible step
        // (W-08). Post it here once that step is approved.
    }

    /// INT-01.35 as an automatic trigger for the shown vault (APP-02.14,
    /// APP-02.16): it never asks ([`lock_vault`]).
    fn lock(&self, id: u64) {
        let Some(s) = self.0.upgrade() else {
            return;
        };
        lock_vault(&s, id, session::events());
    }

    /// MOD-06.11's download for one new entry, on a thread of its own: the
    /// reply does not wait for the network.
    fn fetch_icon(&self, id: u64, entry: Uuid) {
        let session = self.0.clone();
        let entry = larsal_browser::entry_id(entry);
        std::thread::spawn(move || {
            if let Some(s) = session.upgrade() {
                let _ = s.fetch_site_icons(id, vec![entry]);
            }
        });
    }
}

/// INT-01.35's lock of vault `id`, an automatic trigger (APP-02.16, F-01).
/// With the window's `events`, the window locks it as APP-09.12's lock
/// does (LD-217 (4)): its step 8 save in a coordinated write, waited for at
/// most 1 s (F-101), a recovery copy of what was not saved, the lock; this
/// returns at once. Without (tests, no window), step 8 here: a change is
/// saved when `save.on_lock` or `save.after_every_change` is on; what that
/// does not save (both off, a failed save, a file changed on disk) goes to
/// a recovery copy; then the lock.
fn lock_vault(s: &Session, id: u64, events: Option<&dyn LarsalEvents>) {
    if let Some(events) = events {
        events.lock_vault(id);
        return;
    }
    if s.save_status(id).is_ok_and(|st| st.changes > 0) {
        let flag = |key: &str| s.settings.flag(key.to_owned());
        let saves = flag("save.on_lock") || flag("save.after_every_change");
        if !(saves && s.save(id).is_ok_and(|st| st.changes == 0)) {
            let _ = s.write_recovery_copy(id);
        }
    }
    if s.lock(id).is_ok() {
        session::changed();
    }
}

/// One row of the site access prompt (INT-02.18). Never a protected value:
/// a hidden title or user name comes empty with its mark.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BrowserQuestionRow {
    /// The title, resolved for display, plain text; empty when hidden.
    pub title: String,
    /// The user name, resolved for display, plain text; empty when hidden.
    pub username: String,
    /// The title is protected or reads a protected value: the row shows the
    /// mask of hidden values (LD-207).
    pub title_hidden: bool,
    /// The same for the user name.
    pub username_hidden: bool,
    /// The host of the entry's URL for its logo; empty when none or hidden.
    pub host: String,
    /// The standard icon number; -1 for a custom icon.
    pub icon: i32,
    /// The custom icon's name, if any.
    pub custom_icon: Option<String>,
}

/// One vault of the vault picker (INT-02.27).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BrowserVaultRow {
    /// The session's vault id, for the answer.
    pub id: u64,
    /// The vault's name.
    pub name: String,
}

/// The bridge dialog on screen: the Connect dialog (`connect`, frame
/// `dialogs-connect-a-browser`), the site access prompt (`access`,
/// frame `dialogs-browser-asks-for-an-entry`), the unlock panel
/// (`unlock`, W-17's panel with MI02-04), the update question (`update`,
/// MI02-07), the create-group question (`group`, MI02-08) or the vault
/// picker (`pick`, MI02-09).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BrowserQuestion {
    /// For the answer.
    pub id: u64,
    /// The vault it shows over.
    pub vault: u64,
    /// `connect` or `access`.
    pub kind: String,
    /// "Connect a new browser?" or "‹browser› asks for a sign-in on ‹P›".
    pub title: String,
    /// The text under the title.
    pub text: String,
    /// Connect: the Name field's first value; empty for `access`.
    pub name: String,
    /// Connect: MI02-01 with the four pairing words; empty for `access`.
    pub words: String,
    /// Access: one row per entry, each starting checked.
    pub rows: Vec<BrowserQuestionRow>,
    /// Access: "Remember for ‹P›", or `None` when the box is hidden.
    pub remember: Option<String>,
    /// Access: MI02-05 or MI02-06 above the rows (INT-02.19).
    pub line: Option<String>,
    /// Update: the text shows the mask in place of a hidden title
    /// (INT-02.18); VoiceOver reads it "hidden".
    pub hidden: bool,
    /// Pick: one row per usable vault; `vault` is the one selected first.
    pub vaults: Vec<BrowserVaultRow>,
    /// Verify: Rust checks the typed password; the panel stays with its
    /// form disabled and its button still M06-42 (APP-06.31).
    #[uniffi(default = false)]
    pub busy: bool,
    /// A prompt of a passkey request's turn (INT-04.29): it shows alone in
    /// the passkey panel, never over the window, the vault picker and the
    /// group question too (INT-04.28; E7-S5 R3-1, R3-5). Read with the
    /// question, so one read routes it.
    #[uniffi(default = false)]
    pub passkey: bool,
}

fn question(id: u64, q: Question) -> BrowserQuestion {
    match q {
        Question::Connect(c) => BrowserQuestion {
            id,
            vault: c.vault,
            kind: "connect".into(),
            title: "Connect a new browser?".into(),
            text: c.text,
            name: c.name,
            words: c.words,
            rows: Vec::new(),
            remember: None,
            line: None,
            hidden: false,
            vaults: Vec::new(),
            busy: false,
            passkey: false,
        },
        Question::Access(a) => BrowserQuestion {
            id,
            vault: a.vault,
            kind: "access".into(),
            title: a.title,
            text: a.text,
            name: String::new(),
            words: String::new(),
            rows: a
                .rows
                .into_iter()
                .map(|r| BrowserQuestionRow {
                    title: r.title,
                    username: r.username,
                    title_hidden: r.title_hidden,
                    username_hidden: r.username_hidden,
                    host: r.host,
                    icon: r.icon,
                    custom_icon: r.custom_icon,
                })
                .collect(),
            remember: a.remember,
            line: a.line,
            hidden: false,
            vaults: Vec::new(),
            busy: false,
            passkey: false,
        },
        Question::Unlock(u) => plain(id, u.vault, "unlock", String::new(), u.purpose, false),
        Question::Update(a) => plain(id, a.vault, "update", String::new(), a.text, a.hidden),
        Question::Group(a) => plain(id, a.vault, "group", String::new(), a.text, false),
        // INT-04's notice MI04-02 (OK only) and overwrite question MI04-01.
        Question::Notice(a) => plain(id, a.vault, "notice", String::new(), a.text, false),
        Question::Overwrite(a) => plain(id, a.vault, "overwrite", String::new(), a.text, false),
        // APP-06.31: the unlock panel in its verify use; the purpose line in
        // `text`, M06-05 or M06-06 in `line`.
        Question::Verify(v) => BrowserQuestion {
            line: v.error,
            busy: v.busy,
            ..plain(id, v.vault, "verify", String::new(), v.purpose, false)
        },
        Question::Pick(p) => BrowserQuestion {
            vaults: p
                .vaults
                .into_iter()
                .map(|(id, name)| BrowserVaultRow { id, name })
                .collect(),
            ..plain(id, p.vault, "pick", p.title, String::new(), false)
        },
    }
}

/// A question of `kind` with a title and a text only.
fn plain(
    id: u64,
    vault: u64,
    kind: &str,
    title: String,
    text: String,
    hidden: bool,
) -> BrowserQuestion {
    BrowserQuestion {
        id,
        vault,
        kind: kind.into(),
        title,
        text,
        name: String::new(),
        words: String::new(),
        rows: Vec::new(),
        remember: None,
        line: None,
        hidden,
        vaults: Vec::new(),
        busy: false,
        passkey: false,
    }
}

/// APP-06.27: a lock of every vault closes the bridge's unlock panel as a
/// cancel; every `unlock` waiting on it gets error 6 (INT-02.11).
pub(crate) fn locked_everything() {
    line().cancel_unlock();
}

#[uniffi::export]
impl Session {
    /// The bridge dialog to show now, if any (INT-02.15).
    #[must_use]
    pub fn browser_question(&self) -> Option<BrowserQuestion> {
        line().shown().map(|(id, q, passkey)| BrowserQuestion {
            passkey,
            ..question(id, q)
        })
    }

    /// The Connect dialog's answer: `Some(name)` is Connect, `None` Deny or
    /// Escape. A dialog that ended meanwhile ignores it.
    pub fn answer_browser_connect(&self, id: u64, name: Option<String>) {
        let answer = name.map_or(Answer::Deny { remember: false }, Answer::Connect);
        line().answer(id, answer);
    }

    /// The site access prompt's answer: Allow Selected (`allow`) with each
    /// row checked or not, or Deny; and the Remember box (INT-02.18).
    pub fn answer_browser_access(&self, id: u64, allow: bool, checked: Vec<bool>, remember: bool) {
        let answer = if allow {
            Answer::Allow { checked, remember }
        } else {
            Answer::Deny { remember }
        };
        line().answer(id, answer);
    }

    /// The unlock panel's end (INT-02.11): `unlocked` when it unlocked its
    /// vault, false for Cancel or Escape. Rust checks the vault again: only
    /// an unlocked vault answers the browser.
    pub fn answer_browser_unlock(&self, id: u64, unlocked: bool) {
        let answer = if unlocked {
            Answer::Yes
        } else {
            Answer::Deny { remember: false }
        };
        line().answer(id, answer);
    }

    /// MI02-07's "Update" or MI02-08's "Create" (`yes`); "Not Now",
    /// "Cancel" or Escape otherwise (INT-02.25, INT-02.26).
    pub fn answer_browser_question(&self, id: u64, yes: bool) {
        let answer = if yes {
            Answer::Yes
        } else {
            Answer::Deny { remember: false }
        };
        line().answer(id, answer);
    }

    /// The passkey request whose prompts hold the line (INT-04.29): its
    /// id, which each of its prompts carries in
    /// [`Session::browser_question`], from its turn's start until its last
    /// prompt ends, also between two prompts; `None` otherwise. Its prompts
    /// show in the passkey panel, which Larsal raises once for the request
    /// and whose earlier state it gives back once, when this ends
    /// (INT-04.28; E7-S5 R3-2, R3-5).
    #[must_use]
    pub fn browser_passkey_turn(&self) -> Option<u64> {
        line().turn_id()
    }

    /// The verify panel's Confirm (M06-42) with the typed password, or
    /// `None` for Cancel, Escape or a close (APP-06.31). The password is
    /// only handed over: Rust checks it, and only that check verifies the
    /// user (INT-04.56); the panel clears its field.
    pub fn answer_browser_verify(&self, id: u64, password: Option<String>) {
        let answer = password.map_or(Answer::Deny { remember: false }, |p| {
            Answer::Password(Typed::new(SecretString::new(p)))
        });
        line().answer(id, answer);
    }

    /// The vault picker's "Save Here" with `vault`, or `None` for Cancel
    /// (INT-02.27).
    pub fn answer_browser_pick(&self, id: u64, vault: Option<u64>) {
        let answer = vault.map_or(Answer::Deny { remember: false }, Answer::Vault);
        line().answer(id, answer);
    }

    /// INT-02.2 for the Connect dialog's Name field in vault `vault`:
    /// `None` when Connect may be pressed; `Some("")` while the name is not
    /// valid (Connect disabled); `Some(MI02-02)` when the name is taken.
    #[must_use]
    pub fn browser_name_problem(&self, vault: u64, name: String) -> Option<String> {
        let Some(name) = larsal_browser::valid_name(&name) else {
            return Some(String::new());
        };
        let taken = self
            .with_vault(vault, |v| {
                Ok(larsal_core::settings::associations(v)
                    .iter()
                    .any(|a| a.name == name))
            })
            .unwrap_or(false);
        taken.then(|| NAME_TAKEN.to_owned())
    }
}

/// INT-04.48's placement dialog for a `.passkey` file that passed every
/// check of INT-04.47: the lines MI04-07 and MI04-08. Never the key, the
/// credential id or the user handle.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyFileLines {
    /// MI04-07: "Site: ‹RP ID›".
    pub site: String,
    /// MI04-08: "Account: ‹user name›".
    pub account: String,
}

/// INT-04.48's Import, done.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyImported {
    /// The entry's id, 32 lowercase hex digits.
    pub entry: String,
    /// R4-1 (c): the words that name the new entry whose user name stayed
    /// empty (the file's account name is a placeholder or a reference, which
    /// the browser save guard refuses, MOD-08.28; the passkey keeps it);
    /// `None` otherwise.
    pub held: Option<String>,
}

/// Where INT-04.48's Import puts the passkey.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PasskeyPlace {
    /// Into this entry (an existing entry, or the entry level's selected
    /// one): INT-04.6.
    Entry {
        /// The entry id, 32 lowercase hex digits.
        id: String,
    },
    /// MI04-17 in this group.
    NewIn {
        /// The group id, 32 lowercase hex digits.
        group: String,
    },
    /// MI04-17 with MI04-16: "Imported Passkeys" at the root.
    Imported,
}

/// One row of the placement dialog's lists (INT-04.48).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PlaceRow {
    /// 32 lowercase hex digits.
    pub id: String,
    /// A group's full path, or an entry's title.
    pub name: String,
}

/// The placement dialog's lists (INT-04.48), at the vault level.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyPlaces {
    /// Every group by full path, the recycle bin and the groups inside it
    /// left out; MI04-16 goes before them.
    pub groups: Vec<PlaceRow>,
    /// The chosen group's entries by title; MI04-17 goes before them.
    pub entries: Vec<PlaceRow>,
}

#[uniffi::export]
impl Session {
    /// INT-04.48's lists for vault `vault`: every group by full path (the
    /// root by its name, the others from below it, "/" between), except
    /// the recycle bin and the groups inside it; and the entries of
    /// `group` (`None`: the default item MI04-16, which holds none), by
    /// title with placeholders resolved for display, case-insensitive. A
    /// protected title is empty, as in the list.
    ///
    /// # Errors
    /// `Locked`; `UnknownGroup` for a group that is not listed.
    pub fn passkey_places(
        &self,
        vault: u64,
        group: Option<String>,
    ) -> Result<PasskeyPlaces, LarsalError> {
        use crate::views::hex;
        use larsal_core::refs;
        let wanted = group
            .map(|g| crate::views::parse_id(&g, LarsalError::UnknownGroup))
            .transpose()?;
        self.with_open(vault, |v, path, _| {
            let bin = v.meta.recycle_bin;
            let mut groups = Vec::new();
            let mut chosen = None;
            let mut stack = vec![(&v.root, v.root.name.clone(), true)];
            while let Some((g, name, root)) = stack.pop() {
                if Some(g.uuid) == bin {
                    continue;
                }
                if Some(g.uuid) == wanted {
                    chosen = Some(g);
                }
                for c in g.groups.iter().rev() {
                    let below = if root {
                        c.name.clone()
                    } else {
                        format!("{name}/{}", c.name)
                    };
                    stack.push((c, below, false));
                }
                groups.push(PlaceRow {
                    id: hex(g.uuid),
                    name,
                });
            }
            let mut entries = Vec::new();
            if wanted.is_some() {
                let g = chosen.ok_or(LarsalError::UnknownGroup)?;
                let dir = path.parent().unwrap_or(path).to_string_lossy();
                let meter = std::cell::Cell::new(refs::COPY_BUDGET);
                let ctx = refs::Context {
                    vault_dir: &dir,
                    display: true,
                    meter: Some(&meter),
                    ..refs::Context::new(Some(v), crate::views::now())
                };
                for e in &g.entries {
                    let title = crate::views::plain_in(v, e, "Title");
                    entries.push(PlaceRow {
                        id: hex(e.uuid),
                        name: refs::resolve(&title, e, &ctx).text.expose().to_owned(),
                    });
                }
                entries.sort_by_cached_key(|r| r.name.to_lowercase());
            }
            Ok(PasskeyPlaces { groups, entries })
        })
    }

    /// INT-04.47: the checks on the `.passkey` file at `path`, the size
    /// first; the placement dialog's lines, or the message that names the
    /// file (MI04-20 to MI04-24). Nothing goes into a vault here.
    ///
    /// # Errors
    /// `Refused` with the message.
    pub fn read_passkey_file(&self, path: String) -> Result<PasskeyFileLines, LarsalError> {
        let path = std::path::Path::new(&path);
        let file = larsal_core::import::passkey::read_file(path).map_err(|p| {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            LarsalError::Refused(p.message(&crate::messages::clean_name(&name)))
        })?;
        Ok(PasskeyFileLines {
            site: format!("Site: {}", file.relying_party),
            account: format!("Account: {}", file.username),
        })
    }

    /// INT-04.48's Import: the file at `path` is read and checked again,
    /// then its passkey goes into vault `vault` at `place`; one change of
    /// the vault. Returns the entry's id, and the words that name it when its
    /// user name stayed empty (R4-1 (c)).
    ///
    /// # Errors
    /// `Refused` with INT-04.47's message; `UnknownVault`, `Locked`,
    /// `UnknownEntry`, `UnknownGroup` or the edit's refusal.
    pub fn import_passkey(
        &self,
        vault: u64,
        path: String,
        place: PasskeyPlace,
    ) -> Result<PasskeyImported, LarsalError> {
        use larsal_core::import::passkey::{self, Place};
        self.read_passkey_file(path.clone())?;
        let file = passkey::read_file(std::path::Path::new(&path))
            .map_err(|p| LarsalError::Refused(p.message("")))?;
        let at = match place {
            PasskeyPlace::Entry { id } => {
                Place::Entry(crate::views::parse_id(&id, LarsalError::UnknownEntry)?)
            }
            PasskeyPlace::NewIn { group } => {
                Place::New(crate::views::parse_id(&group, LarsalError::UnknownGroup)?)
            }
            PasskeyPlace::Imported => Place::Imported,
        };
        let new = !matches!(at, Place::Entry(_));
        let (id, held) = self.change(vault, |v, now| {
            let held = new && file.account_held(v, now);
            let id = passkey::place(v, &file, at, now).map_err(|e| crate::edit::refused(&e))?;
            let title = held.then(|| {
                let title = crate::views::live(v)
                    .into_iter()
                    .find(|e| e.uuid == id)
                    .map(|e| {
                        let flag = v.meta.memory_protection.for_field("Title");
                        larsal_core::health::shown_title(e, flag).to_owned()
                    })
                    .unwrap_or_default();
                format!(
                    "The account name in this file is a placeholder or a reference, so Larsal left the user name of \u{201c}{title}\u{201d} empty. The passkey keeps the name."
                )
            });
            Ok(((id, title), vec![id]))
        })?;
        session::changed();
        Ok(PasskeyImported {
            entry: larsal_browser::entry_id(id),
            held,
        })
    }
}

/// APP-06.31's check of a typed password for vault `id`, as the verify
/// panel's (credential exchange, E24-S5: the fresh verification for one
/// export or import, INT-04.E24.14).
pub(crate) fn verify_user(s: &Arc<Session>, id: u64, password: &SecretString) -> Verified {
    SessionVaults(Arc::downgrade(s)).verify(id, password)
}

/// Tests (F-278): the bridge's door to a vault, as the bridge uses it.
#[cfg(test)]
pub(crate) fn bridge_door(
    s: &Arc<Session>,
    id: u64,
    f: &mut dyn FnMut(&mut Vault, &str) -> Changed,
) -> bool {
    SessionVaults(Arc::downgrade(s)).with(id, f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::UnlockResult;
    use crate::test_dir::TempDir;
    use larsal_browser::{Ask, Live, Outcome, Request, VaultPick};
    use larsal_model::json::{self, Map, Value};
    use std::path::Path;

    const K: [u8; 32] = [0x5A; 32];

    /// The dialog line is the process's one: tests that show a dialog take
    /// turns, so one test's screen never answers another's dialog.
    static LINE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn turn() -> std::sync::MutexGuard<'static, ()> {
        LINE.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn demo(name: &str) -> (Arc<Session>, u64, TempDir) {
        let folder = TempDir::new(&format!("bridge-{name}"));
        let path = folder.join(format!("{name}.larsalvault"));
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../testdata/option-a-personal.larsalvault"),
            &path,
        )
        .unwrap();
        let s = Session::new();
        let v = s.open(path.to_string_lossy().into_owned()).unwrap();
        assert_eq!(
            s.unlock(v, Some("demo-pass-7".into()), None).unwrap(),
            UnlockResult::Unlocked
        );
        (s, v, folder)
    }

    fn send(h: &dyn SharedHandler, live: &Live, kind: &str, fields: &str) -> Result<Map, u8> {
        let text = format!(r#"{{"type":"{kind}","req":1{fields}}}"#);
        let Ok((Value::Object(content), secrets)) =
            json::from_slice_secret(text.as_bytes(), &["password"])
        else {
            panic!("{text}")
        };
        h.handle(&Request {
            kind,
            content: &content,
            secrets: &secrets,
            browser: "Firefox",
            identity: Some(&K),
            session: live,
            keys: (&[1; 32], &[2; 32]),
        })
    }

    /// A copy of the demo vault `file` (testdata/README.md), unlocked with
    /// `password`.
    fn unlocked(
        tag: &str,
        file: &str,
        password: &str,
    ) -> (Arc<Session>, u64, TempDir, std::path::PathBuf) {
        let folder = TempDir::new(&format!("verify-{tag}"));
        let path = folder.join(format!("{file}.larsalvault"));
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("../../testdata/{file}.larsalvault")),
            &path,
        )
        .unwrap();
        let s = Session::new();
        let v = s.open(path.to_string_lossy().into_owned()).unwrap();
        assert_eq!(
            s.unlock(v, Some(password.into()), None).unwrap(),
            UnlockResult::Unlocked
        );
        (s, v, folder, path)
    }

    fn check(side: &SessionVaults, v: u64, password: &str) -> (Verified, usize, usize) {
        let _ = larsal_format::payload::probe::take();
        let out = side.verify(v, &SecretString::from(password));
        let counts = larsal_format::payload::probe::take();
        (out, counts.kdf, counts.decrypt)
    }

    /// APP-06 T68, T73 and T74 (E7-S5): the verify use's check on Larsal's
    /// session. A version 3 file not saved since: the start bytes compare;
    /// a credential change not saved: no reference; after the save (version
    /// 4): its header HMAC, old password wrong, new one right. Nothing is
    /// saved, reloaded or written by a check.
    #[test]
    fn app06_t68_t73_verify_use_checks_the_reference_header() {
        let (s, v, _folder, path) = unlocked("t68", "password-only", "demo-pass-1");
        let side = SessionVaults(Arc::downgrade(&s));
        let before = std::fs::read(&path).unwrap();
        assert!(side.can_verify(v));
        assert_eq!(check(&side, v, "wrong"), (Verified::Wrong, 1, 1));
        assert_eq!(check(&side, v, "demo-pass-1"), (Verified::Match, 1, 1));
        assert_eq!(std::fs::read(&path).unwrap(), before, "nothing written");
        assert!(!unsaved(&s, v), "nothing changed");
        // T73: MOD-12.10 not saved: no reference, no KDF.
        let vs = crate::vault_settings::VaultSettings::new(Arc::clone(&s), v);
        vs.set_password("demo-new-4v8Nq2LmZ7".into()).unwrap();
        vs.set_repeat("demo-new-4v8Nq2LmZ7".into()).unwrap();
        assert_eq!(
            vs.change_password(vec![]).unwrap(),
            crate::wizard::Outcome::Done
        );
        assert!(!side.can_verify(v));
        assert_eq!(
            check(&side, v, "demo-new-4v8Nq2LmZ7"),
            (Verified::Cannot, 0, 0)
        );
        let mut ready = None;
        assert!(side.with_verify(v, &mut |_, _, r| {
            ready = Some(r);
            Changed::Nothing
        }));
        assert_eq!(
            ready,
            Some(false),
            "with_verify reads the same inside its hold"
        );
        // APP-05.32: a version 3 file's first save asks first.
        assert!(s.save(v).unwrap().format_notice);
        s.confirm_format_notice(v).unwrap();
        let st = s.save(v).unwrap();
        assert_eq!((st.changes, &st.failure), (0, &None), "{st:?}");
        assert!(side.can_verify(v));
        assert_eq!(check(&side, v, "demo-pass-1"), (Verified::Wrong, 1, 0));
        assert_eq!(
            check(&side, v, "demo-new-4v8Nq2LmZ7"),
            (Verified::Match, 1, 0)
        );
        let mut ready = None;
        assert!(side.with_verify(v, &mut |_, _, r| {
            ready = Some(r);
            Changed::Nothing
        }));
        assert_eq!(ready, Some(true));
        // A locked vault: nothing to check.
        s.lock(v).unwrap();
        assert!(!side.can_verify(v));
        assert_eq!(
            check(&side, v, "demo-new-4v8Nq2LmZ7"),
            (Verified::Cannot, 0, 0)
        );
    }

    /// APP-06 T71 (R2-6): the kept password part is never compared. With
    /// the password kept since unlock overwritten with zero bytes, `wrong`
    /// is still wrong and the vault's password still passes, each after one
    /// KDF run. T71's flipped KDF bit is larsal-format's
    /// `app06_t71_one_flipped_kdf_bit_is_wrong`.
    #[test]
    fn app06_t71_the_kept_password_is_never_compared() {
        let (s, v, _folder, _) = unlocked("t71", "password-only", "demo-pass-1");
        let side = SessionVaults(Arc::downgrade(&s));
        let saver = side.reference_saver(v).unwrap();
        {
            let mut sv = saver.lock().unwrap_or_else(PoisonError::into_inner);
            let n = sv.password.as_ref().map_or(0, |p| p.expose().len());
            assert!(n > 0, "a password is kept since unlock");
            sv.password = Some(SecretString::from("\0".repeat(n).as_str()));
        }
        assert_eq!(check(&side, v, "wrong"), (Verified::Wrong, 1, 1));
        assert_eq!(check(&side, v, "demo-pass-1"), (Verified::Match, 1, 1));
    }

    /// APP-06 T74: a version 4 file as opened: FMT-05.7 steps 4b to 5 on
    /// its own header, no start bytes compare.
    #[test]
    fn app06_t74_version_4_as_opened() {
        let (s, v, _folder, _) = unlocked("t74", "rich-v4", "demo-pass-5");
        let side = SessionVaults(Arc::downgrade(&s));
        assert_eq!(check(&side, v, "wrong"), (Verified::Wrong, 1, 0));
        assert_eq!(check(&side, v, "demo-pass-5"), (Verified::Match, 1, 0));
        assert!(!unsaved(&s, v));
    }

    /// APP-06 T70: the key file part kept since unlock; the key file moved
    /// away does not matter (it is not read again).
    #[test]
    fn app06_t70_key_file_kept_since_unlock() {
        let folder = TempDir::new("verify-keyfile");
        let path = folder.join("password-and-keyfile.larsalvault");
        let key = folder.join("key-hex64.larsalkey");
        let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
        std::fs::copy(data.join("password-and-keyfile.larsalvault"), &path).unwrap();
        std::fs::copy(data.join("key-hex64.larsalkey"), &key).unwrap();
        let s = Session::new();
        let v = s.open(path.to_string_lossy().into_owned()).unwrap();
        assert_eq!(
            s.unlock(
                v,
                Some("demo-pass-2".into()),
                Some(key.to_string_lossy().into_owned())
            )
            .unwrap(),
            UnlockResult::Unlocked
        );
        std::fs::remove_file(&key).unwrap();
        let side = SessionVaults(Arc::downgrade(&s));
        assert_eq!(check(&side, v, "wrong"), (Verified::Wrong, 1, 1));
        assert_eq!(check(&side, v, "demo-pass-2"), (Verified::Match, 1, 1));
    }

    /// INT-04.56 step 3: a vault opened with a key file alone has no
    /// password to verify.
    #[test]
    fn int04_56_key_file_alone_cannot_verify() {
        let folder = TempDir::new("verify-keyonly");
        let path = folder.join("keyfile-hex64.larsalvault");
        let key = folder.join("key-hex64.larsalkey");
        let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
        std::fs::copy(data.join("keyfile-hex64.larsalvault"), &path).unwrap();
        std::fs::copy(data.join("key-hex64.larsalkey"), &key).unwrap();
        let s = Session::new();
        let v = s.open(path.to_string_lossy().into_owned()).unwrap();
        assert_eq!(
            s.unlock(v, None, Some(key.to_string_lossy().into_owned()))
                .unwrap(),
            UnlockResult::Unlocked
        );
        let side = SessionVaults(Arc::downgrade(&s));
        assert!(!side.can_verify(v));
        assert_eq!(check(&side, v, "anything"), (Verified::Cannot, 0, 0));
    }

    /// The verify panel on the line: its words and its answer. The
    /// password goes to Rust only as an answer (ruling (2)): no FFI call
    /// reports a pass.
    #[test]
    fn app06_31_verify_question_and_answer() {
        let q = question(
            9,
            Question::Verify(larsal_browser::Verify {
                vault: 3,
                purpose:
                    "Firefox wants to sign in to example.com with a passkey from \u{201C}V\u{201D}."
                        .into(),
                error: Some(
                    "Wrong password, key file or security key. Check them and try again.".into(),
                ),
                busy: false,
            }),
        );
        assert_eq!((q.kind.as_str(), q.vault), ("verify", 3));
        assert!(!q.busy);
        assert!(q.text.starts_with("Firefox wants to sign in"));
        assert_eq!(
            q.line.as_deref(),
            Some("Wrong password, key file or security key. Check them and try again.")
        );
        let n = question(
            1,
            Question::Notice(Ask {
                vault: 3,
                text: "A passkey for this site and account is already in your vault.".into(),
                hidden: false,
            }),
        );
        assert_eq!(n.kind, "notice");
        let o = question(
            1,
            Question::Overwrite(Ask {
                vault: 3,
                text: "x".into(),
                hidden: false,
            }),
        );
        assert_eq!(o.kind, "overwrite");
    }

    /// INT-04 T70 and T71 through the session: the size check first, the
    /// dialog's lines, and the import as one change of the vault.
    #[test]
    fn int04_t70_t71_passkey_file_import_through_the_session() {
        let (s, v, folder, _) = unlocked("t70-import", "password-only", "demo-pass-1");
        let big = folder.join("big.passkey");
        std::fs::write(&big, vec![b'x'; 2 << 20]).unwrap();
        assert_eq!(
            s.read_passkey_file(big.to_string_lossy().into_owned()),
            Err(LarsalError::Refused(
                "big.passkey is too big to be a passkey file.".into()
            ))
        );
        let file = folder.join("p1.passkey");
        let pem = "-----BEGIN PRIVATE KEY-----\\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFO0mBiERh5J1d0+Z\\nGtQqZRub8OxZ2f2ES/PiR8GdzBmhRANCAAS6B148QyqG2wZnYQS6trlr6Z5GLMH8\\nQrizCy9u7t9LQw48eo88I5vZRshTQUzcJGCcuQ5FKOfhfj447uQxVgK7\\n-----END PRIVATE KEY-----\\n";
        std::fs::write(
            &file,
            format!(
                r#"{{"credentialId":"oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3uLm6u7y9vr8","privateKey":"{pem}","relyingParty":"example.com","url":"https://example.com","userHandle":"ZGVtby11c2VyLTE","username":"alice"}}"#
            ),
        )
        .unwrap();
        let path = file.to_string_lossy().into_owned();
        assert_eq!(
            s.read_passkey_file(path.clone()).unwrap(),
            PasskeyFileLines {
                site: "Site: example.com".into(),
                account: "Account: alice".into(),
            }
        );
        assert!(!unsaved(&s, v));
        let done = s.import_passkey(v, path, PasskeyPlace::Imported).unwrap();
        assert_eq!(done.held, None, "a plain account name");
        let id = done.entry;
        assert!(unsaved(&s, v));
        let (title, be) = s
            .with_vault(v, |vault| {
                let e = vault
                    .root
                    .all_entries()
                    .find(|e| larsal_browser::entry_id(e.uuid) == id)
                    .unwrap();
                Ok((
                    e.value("Title").to_owned(),
                    e.value("KPEX_PASSKEY_FLAG_BE").to_owned(),
                ))
            })
            .unwrap();
        assert_eq!(
            (title.as_str(), be.as_str()),
            ("example.com (Passkey)", "1")
        );
        // INT-04.48's lists: the root first, no recycle bin, the new group
        // with its one entry.
        let places = s.passkey_places(v, None).unwrap();
        assert!(places.entries.is_empty(), "MI04-16 holds no entries");
        let root = s
            .with_vault(v, |vault| Ok(vault.root.name.clone()))
            .unwrap();
        assert_eq!(places.groups[0].name, root);
        let bin = s
            .with_vault(v, |vault| Ok(vault.meta.recycle_bin.map(crate::views::hex)))
            .unwrap();
        assert!(places.groups.iter().all(|g| Some(&g.id) != bin.as_ref()));
        let imported = places
            .groups
            .iter()
            .find(|g| g.name == "Imported Passkeys")
            .unwrap();
        let inside = s.passkey_places(v, Some(imported.id.clone())).unwrap();
        assert_eq!(
            inside.entries,
            [PlaceRow {
                id: id.clone(),
                name: "example.com (Passkey)".into()
            }]
        );
        assert_eq!(
            s.passkey_places(v, Some("0".repeat(32))),
            Err(LarsalError::UnknownGroup)
        );
        if let Some(bin) = bin {
            assert_eq!(
                s.passkey_places(v, Some(bin)),
                Err(LarsalError::UnknownGroup)
            );
        }
    }

    /// F-279 (1): a fresh settings store gives the card's defaults, and each
    /// S-BRW key the vault side reads reaches its option (a misspelled key
    /// would read as off).
    #[test]
    fn f279_1_every_s_brw_setting_reaches_the_vault_side() {
        let s = Session::new();
        let side = SessionVaults(Arc::downgrade(&s));
        assert_eq!(side.options(), Options::default());
        let folder = TempDir::new("bridge-options");
        std::fs::write(
            folder.join("settings.json"),
            r#"{"browser.notify":false,"browser.unlock_on_request":false,"browser.match_scheme":false,"browser.best_match_only":true,"browser.allow_expired":true,"browser.search_all_vaults":true,"browser.never_ask_access":true,"browser.never_ask_update":true,"browser.skip_http_auth_ask":true,"browser.extra_fields":false,"icons.download":true,"browser.passkeys_localhost":true}"#,
        )
        .unwrap();
        s.settings.use_folder(folder.to_string_lossy().into_owned());
        assert_eq!(
            side.options(),
            Options {
                notify: false,
                ask_unlock: false,
                match_scheme: false,
                best_only: true,
                allow_expired: true,
                search_all: true,
                never_ask: true,
                update_silently: true,
                skip_http_ask: true,
                extra_fields: false,
                icons: true,
                passkeys_localhost: true,
            }
        );
    }

    fn unsaved(s: &Session, v: u64) -> bool {
        s.with_edit(v, |_, _, _, es| Ok(es.unsaved())).unwrap()
    }

    #[test]
    fn t01_int02_6_connect_through_the_window_stores_the_association_as_a_data_change() {
        let _turn = turn();
        let (s, v, _folder) = demo("connect");
        let h = handler(Arc::downgrade(&s));
        let status = send(&*h, &Live::default(), "status", "").unwrap();
        let first = status["vaults"].as_array().unwrap()[0]
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(first["name"].as_str(), Some("connect"));
        assert_eq!(first["state"].as_str(), Some("unlocked"));
        let screen = {
            let s = s.clone();
            std::thread::spawn(move || {
                loop {
                    if let Some(q) = s.browser_question() {
                        assert_eq!(q.kind, "connect");
                        assert_eq!(
                            s.browser_name_problem(q.vault, "  ".into()),
                            Some(String::new())
                        );
                        assert_eq!(s.browser_name_problem(q.vault, q.name.clone()), None);
                        s.answer_browser_connect(q.id, Some("Firefox on Test".into()));
                        return q;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            })
        };
        let reply = send(&*h, &Live::default(), "connect", "").unwrap();
        let q = screen.join().unwrap();
        assert!(q.words.starts_with("Check that the extension shows: "));
        assert_eq!(reply["name"].as_str(), Some("Firefox on Test"));
        assert!(unsaved(&s, v), "a data change (APP-05)");
        assert_eq!(
            s.browser_name_problem(v, "Firefox on Test".into())
                .as_deref(),
            Some(NAME_TAKEN)
        );
        assert!(s.browser_question().is_none());
    }

    #[test]
    fn int02_9_10_find_and_get_use_the_session_and_last_use_marks_nothing() {
        let (s, v, _folder) = demo("find");
        let h = handler(Arc::downgrade(&s));
        assert_eq!(
            send(
                &*h,
                &Live::default(),
                "logins.find",
                r#","url":"https://github.com/""#
            ),
            Err(8)
        );
        s.with_edit(v, |vault, _, _, _| {
            let key = larsal_crypto::base64::encode(larsal_crypto::base64::Form::Padded, &K);
            assert!(larsal_core::settings::add_association(
                vault,
                "demo",
                &key,
                "2026-11-01T00:00:00Z",
                crate::views::now()
            ));
            Ok(())
        })
        .unwrap();
        let found = send(
            &*h,
            &Live::default(),
            "logins.find",
            r#","url":"https://github.com/","top_url":"https://github.com/""#,
        )
        .unwrap();
        let entries = found["entries"].as_array().unwrap();
        let github = entries
            .iter()
            .map(|e| e.as_object().unwrap())
            .find(|e| e["access"].as_str() == Some("allowed"))
            .expect("the demo GitHub entry allows github.com");
        let id = github["id"].as_str().unwrap().to_owned();
        let vid = github["vault"].as_str().unwrap().to_owned();
        let before = unsaved(&s, v);
        let got = send(
            &*h,
            &Live::default(),
            "logins.get",
            &format!(r#","ids":[{{"vault":"{vid}","id":"{id}"}}],"url":"https://github.com/","top_url":"https://github.com/""#),
        )
        .unwrap();
        assert!(
            !got["entries"].as_array().unwrap()[0].as_object().unwrap()["password"]
                .as_str()
                .unwrap()
                .is_empty()
        );
        assert_eq!(unsaved(&s, v), before, "last use is a view-state change");
        assert!(
            s.with_vault(v, |vault| Ok(vault
                .meta
                .custom_data
                .get("_LAST_USED_demo")
                .is_some()))
                .unwrap()
        );
        s.lock(v).unwrap();
        assert_eq!(
            send(
                &*h,
                &Live::default(),
                "logins.find",
                r#","url":"https://github.com/""#
            ),
            Err(1)
        );
    }

    /// V-1: what Swift reads of a prompt row never holds a protected value.
    /// With the vault protecting user names, the demo GitHub entry asked
    /// for on another site (an outside fill, INT-02.22) shows its title and
    /// logo host, and its user name empty with its mark.
    #[test]
    fn v1_int02_18_the_prompt_row_swift_reads_hides_a_protected_user_name() {
        let _turn = turn();
        let (s, v, _folder) = demo("rows");
        let h = handler(Arc::downgrade(&s));
        let (vid, id, user) = s
            .with_edit(v, |vault, _, _, _| {
                let key = larsal_crypto::base64::encode(larsal_crypto::base64::Form::Padded, &K);
                let now = crate::views::now();
                assert!(larsal_core::settings::add_association(
                    vault,
                    "demo",
                    &key,
                    "2026-11-01T00:00:00Z",
                    now
                ));
                vault.meta.memory_protection.user_name = true;
                let e = vault
                    .root
                    .all_entries()
                    .find(|e| e.value("Title") == "GitHub")
                    .expect("the demo GitHub entry");
                Ok((
                    larsal_browser::vault_id(vault),
                    larsal_browser::entry_id(e.uuid),
                    e.value("UserName").to_owned(),
                ))
            })
            .unwrap();
        assert!(!user.is_empty());
        let screen = {
            let s = s.clone();
            std::thread::spawn(move || {
                loop {
                    if let Some(q) = s.browser_question() {
                        s.answer_browser_access(q.id, false, Vec::new(), false);
                        return q;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            })
        };
        let got = send(
            &*h,
            &Live::default(),
            "logins.get",
            &format!(
                r#","ids":[{{"vault":"{vid}","id":"{id}"}}],"url":"https://example.org/","top_url":"https://example.org/""#
            ),
        );
        assert_eq!(got, Err(6));
        let q = screen.join().unwrap();
        assert_eq!(q.kind, "access");
        let row = &q.rows[0];
        assert_eq!((row.title.as_str(), row.title_hidden), ("GitHub", false));
        assert_eq!((row.username.as_str(), row.username_hidden), ("", true));
        assert_eq!(row.host, "github.com");
        assert!(!format!("{q:?}").contains(&user), "{q:?}");
    }

    /// Verify E7-S2 second pass (C2R3-01, F-635): the bridge passes a hidden
    /// title's mark on to Swift. Verify's probe, now a project test.
    #[test]
    fn verify_c2r3_01_the_prompt_row_swift_reads_hides_a_protected_title() {
        let _turn = turn();
        let (s, v, _folder) = demo("rows-title");
        let h = handler(Arc::downgrade(&s));
        let (vid, id, title) = s
            .with_edit(v, |vault, _, _, _| {
                let key = larsal_crypto::base64::encode(larsal_crypto::base64::Form::Padded, &K);
                let now = crate::views::now();
                assert!(larsal_core::settings::add_association(
                    vault,
                    "demo",
                    &key,
                    "2026-11-01T00:00:00Z",
                    now
                ));
                vault.meta.memory_protection.title = true;
                let e = vault
                    .root
                    .all_entries()
                    .find(|e| e.value("Title") == "GitHub")
                    .expect("the demo GitHub entry");
                Ok((
                    larsal_browser::vault_id(vault),
                    larsal_browser::entry_id(e.uuid),
                    e.value("Title").to_owned(),
                ))
            })
            .unwrap();
        assert_eq!(title, "GitHub");
        let screen = {
            let s = s.clone();
            std::thread::spawn(move || {
                loop {
                    if let Some(q) = s.browser_question() {
                        s.answer_browser_access(q.id, false, Vec::new(), false);
                        return q;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            })
        };
        let got = send(
            &*h,
            &Live::default(),
            "logins.get",
            &format!(
                r#","ids":[{{"vault":"{vid}","id":"{id}"}}],"url":"https://example.org/","top_url":"https://example.org/""#
            ),
        );
        assert_eq!(got, Err(6));
        let q = screen.join().unwrap();
        assert_eq!(q.kind, "access");
        let row = &q.rows[0];
        assert_eq!((row.title.as_str(), row.title_hidden), ("", true));
        assert!(!row.username_hidden);
        assert_eq!(row.host, "github.com");
        assert!(!format!("{q:?}").contains(&title), "{q:?}");
    }

    fn icons(g: &mut larsal_model::Group, n: i32) {
        for e in &mut g.entries {
            e.icon = larsal_model::Icon::Standard(n);
        }
        for c in &mut g.groups {
            icons(c, n);
        }
    }

    /// F-635 (C2R3-01): the prompt row Swift reads carries the entry's
    /// standard icon number (INT-02.18), not a default one.
    #[test]
    fn f635_int02_18_the_prompt_row_swift_reads_carries_the_icon_number() {
        let _turn = turn();
        let (s, v, _folder) = demo("rows-icon");
        let h = handler(Arc::downgrade(&s));
        let (vid, id) = s
            .with_edit(v, |vault, _, _, _| {
                let key = larsal_crypto::base64::encode(larsal_crypto::base64::Form::Padded, &K);
                let now = crate::views::now();
                assert!(larsal_core::settings::add_association(
                    vault,
                    "demo",
                    &key,
                    "2026-11-01T00:00:00Z",
                    now
                ));
                icons(&mut vault.root, 42);
                let e = vault
                    .root
                    .all_entries()
                    .find(|e| e.value("Title") == "GitHub")
                    .expect("the demo GitHub entry");
                Ok((
                    larsal_browser::vault_id(vault),
                    larsal_browser::entry_id(e.uuid),
                ))
            })
            .unwrap();
        let screen = {
            let s = s.clone();
            std::thread::spawn(move || {
                loop {
                    if let Some(q) = s.browser_question() {
                        s.answer_browser_access(q.id, false, Vec::new(), false);
                        return q;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            })
        };
        let got = send(
            &*h,
            &Live::default(),
            "logins.get",
            &format!(
                r#","ids":[{{"vault":"{vid}","id":"{id}"}}],"url":"https://example.org/","top_url":"https://example.org/""#
            ),
        );
        assert_eq!(got, Err(6));
        let q = screen.join().unwrap();
        assert_eq!(
            (q.rows[0].icon, q.rows[0].custom_icon.as_deref()),
            (42, None)
        );
    }

    // ---- E7-S4 round 2: F-01's hand-off, F-02's answers, C2-03 ----

    /// Counts what the window is handed.
    #[derive(Default)]
    struct Window(std::sync::Mutex<Vec<u64>>);

    impl LarsalEvents for Window {
        fn bring_to_front(&self) {}
        fn session_changed(&self) {}
        fn lock_all(&self) {}
        fn lock_vault(&self, vault: u64) {
            self.0.lock().unwrap().push(vault);
        }
        fn on_file(&self, _: String, _: Arc<session::FileWork>) {}
    }

    /// F-01 (INT-01.35, APP-02.16, LD-217 (4)): with the window, the
    /// bridge's lock goes to it once, with the shown vault's id; Rust
    /// neither saves nor locks the vault itself.
    #[test]
    fn f_01_int01_35_with_the_window_the_lock_goes_to_it_and_rust_neither_saves_nor_locks() {
        let (s, v, folder) = demo("lock-window");
        let path = folder.join("lock-window.larsalvault");
        assert!(bridge_door(&s, v, &mut |vault, _| {
            vault.meta.description = "a change not saved".into();
            Changed::Data
        }));
        let before = std::fs::read(&path).unwrap();
        let window = Window::default();
        lock_vault(&s, v, Some(&window));
        assert_eq!(*window.0.lock().unwrap(), [v]);
        assert_eq!(s.save_status(v).unwrap().changes, 1, "Rust saved");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(
            s.vaults().iter().any(|i| i.id == v && !i.locked),
            "Rust locked"
        );
    }

    /// Puts `q` on the app's dialog line from a thread, waits until the
    /// window would show it, lets `answer` answer it through the session,
    /// and gives what the request got.
    fn asked(s: &Arc<Session>, q: Question, answer: impl FnOnce(&Session, u64)) -> Outcome {
        let request = std::thread::spawn(move || {
            line().ask(
                Some(std::time::Duration::from_secs(60)),
                &|| false,
                &|| false,
                &mut || Some(q.clone()),
            )
        });
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        let id = loop {
            if let Some(shown) = s.browser_question() {
                break shown.id;
            }
            assert!(Instant::now() < deadline, "the question never showed");
            std::thread::sleep(std::time::Duration::from_millis(2));
        };
        answer(s, id);
        request.join().unwrap()
    }

    /// F-02 (INT-02.25 to INT-02.27): the window's answers reach the
    /// request: Update or Create is Yes, Not Now or Cancel Deny; Save Here
    /// is its vault, the picker's Cancel Deny.
    #[test]
    fn f_02_int02_25_27_each_answer_of_the_window_reaches_its_request() {
        let _turn = turn();
        let s = Session::new();
        let ask = |text: &str| Ask {
            vault: 1,
            text: text.into(),
            hidden: false,
        };
        let update = Question::Update(ask("Update the sign-in?"));
        let group = Question::Group(ask("Make the group?"));
        let pick = Question::Pick(VaultPick {
            vault: 1,
            title: "Save the sign-in in which vault?".into(),
            vaults: vec![(1, "Personal".into()), (2, "Work".into())],
        });
        let deny = Outcome::Answered(Answer::Deny { remember: false });
        for q in [update, group] {
            let yes = asked(&s, q.clone(), |s, id| s.answer_browser_question(id, true));
            assert_eq!(yes, Outcome::Answered(Answer::Yes), "{q:?}");
            let no = asked(&s, q.clone(), |s, id| s.answer_browser_question(id, false));
            assert_eq!(no, deny, "{q:?}");
        }
        let here = asked(&s, pick.clone(), |s, id| s.answer_browser_pick(id, Some(2)));
        assert_eq!(here, Outcome::Answered(Answer::Vault(2)));
        let cancel = asked(&s, pick, |s, id| s.answer_browser_pick(id, None));
        assert_eq!(cancel, deny);
        assert!(s.browser_question().is_none());
    }

    /// C2-03 (APP-06.27, INT-02.11): `Session::lock_all` reaches the
    /// bridge's line: the unlock panel's request gets Deny, the question is
    /// gone.
    #[test]
    fn c2_03_app06_27_lock_all_closes_the_bridges_unlock_panel() {
        let _turn = turn();
        let s = Session::new();
        let panel = Question::Unlock(larsal_browser::Unlock {
            vault: 1,
            purpose: "Firefox asks to use this vault.".into(),
        });
        let got = asked(&s, panel, |s, _| s.lock_all());
        assert_eq!(got, Outcome::Answered(Answer::Deny { remember: false }));
        assert!(s.browser_question().is_none());
    }

    // ---- E7-S5 round 3: R3-1, R3-2, R3-5 (INT-04.28, C2R2-01) ----

    /// Waits until `q` shows on `line`, and gives its id; fails, never
    /// hangs (F-1068).
    fn shows(line: &Prompts, q: &Question) -> u64 {
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if let Some((id, shown)) = line.current()
                && shown == *q
            {
                return id;
            }
            assert!(Instant::now() < deadline, "{q:?} never showed");
            std::thread::yield_now();
        }
    }

    /// R3-1 and R3-5 (INT-04.28, C2R2-01, F-C1R2-01): through
    /// [`shown_changed`], the app's line's own change, over a line of its
    /// own: no prompt of a passkey request's turn (the verify panel,
    /// MI04-02, the vault picker MI04-19, MI04-01 and the group question)
    /// asks Larsal's window to come to the front; the same group question
    /// and picker of a sign-in's save (INT-02.26, INT-02.27) do, over the
    /// window, and the unlock panel does not (controls).
    #[test]
    fn r3_1_int04_28_no_prompt_of_a_passkey_request_brings_the_window() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let fronts = Arc::new(AtomicUsize::new(0));
        let counted = fronts.clone();
        let line: Arc<Prompts> = Arc::new_cyclic(|me: &Weak<Prompts>| {
            let me = me.clone();
            Prompts::new(
                Arc::new(Instant::now),
                Box::new(move || {
                    if let Some(line) = me.upgrade() {
                        shown_changed(&line, &|| {
                            counted.fetch_add(1, SeqCst);
                        });
                    }
                }),
            )
        });
        let ask = |text: &str| Ask {
            vault: 1,
            text: text.into(),
            hidden: false,
        };
        let pick = VaultPick {
            vault: 1,
            title: "Save the passkey in which vault?".into(),
            vaults: vec![(1, "Personal".into()), (2, "Work".into())],
        };
        let group = Question::Group(ask(
            "Work Browser wants to make the group \u{201C}Browser Passkeys\u{201D} in \u{201C}Personal\u{201D}.",
        ));
        let passkey = vec![
            (
                Question::Verify(larsal_browser::Verify {
                    vault: 1,
                    purpose: "Work Browser wants to sign in to example.com with a passkey.".into(),
                    error: None,
                    busy: false,
                }),
                Answer::Deny { remember: false },
            ),
            (
                Question::Notice(ask(
                    "A passkey for this site and account is already in your vault.",
                )),
                Answer::Yes,
            ),
            (Question::Pick(pick.clone()), Answer::Vault(2)),
            (
                Question::Overwrite(ask(
                    "Example - alice already has a passkey. Replace it with the new one?",
                )),
                Answer::Yes,
            ),
            (group.clone(), Answer::Yes),
        ];
        let questions: Vec<Question> = passkey.iter().map(|(q, _)| q.clone()).collect();
        let request = {
            let line = line.clone();
            std::thread::spawn(move || {
                let no = &|| false;
                let mut turn = line
                    .turn(std::time::Duration::from_secs(60), no, no)
                    .unwrap();
                questions
                    .into_iter()
                    .map(|q| turn.ask(None, no, no, q))
                    .collect::<Vec<_>>()
            })
        };
        for (q, a) in passkey {
            let id = shows(&line, &q);
            assert_eq!(fronts.load(SeqCst), 0, "{q:?} brought the window");
            assert!(line.answer(id, a));
        }
        let outcomes = request.join().unwrap();
        assert_eq!(outcomes.len(), 5);
        assert!(
            outcomes.iter().all(|o| matches!(o, Outcome::Answered(_))),
            "{outcomes:?}"
        );
        assert_eq!(
            fronts.load(SeqCst),
            0,
            "no prompt of the turn brought the window"
        );
        // Controls, one at a time on the same line (INT-02.15's `ask`).
        let unlock = Question::Unlock(larsal_browser::Unlock {
            vault: 1,
            purpose: "Work Browser asks to use this vault.".into(),
        });
        for (q, a, brings) in [
            (unlock, Answer::Deny { remember: false }, false),
            (group, Answer::Yes, true),
            (Question::Pick(pick), Answer::Vault(1), true),
        ] {
            let before = fronts.load(SeqCst);
            let request = {
                let line = line.clone();
                let q = q.clone();
                std::thread::spawn(move || {
                    line.ask(
                        Some(std::time::Duration::from_secs(60)),
                        &|| false,
                        &|| false,
                        &mut || Some(q.clone()),
                    )
                })
            };
            let id = shows(&line, &q);
            assert!(line.answer(id, a));
            assert!(matches!(request.join().unwrap(), Outcome::Answered(_)));
            assert_eq!(fronts.load(SeqCst) > before, brings, "control {q:?}");
        }
    }

    /// R3-2 and R3-5 (INT-04.28, F-C1R2-01, F-C1R2-02) through the app's
    /// own line: the window learns a passkey request's turn from
    /// `browser_passkey_turn`: while its first prompt shows, between two
    /// prompts and while its next shows, the id its prompts carry; after
    /// its end, none. Each of its prompts says `passkey`. A sign-in's
    /// question (INT-02.15's `ask`) is no passkey request's.
    #[test]
    fn r3_2_int04_28_the_window_learns_a_passkey_requests_turn_until_its_end() {
        let _turn = turn();
        let s = Session::new();
        let ask = |text: &str| Ask {
            vault: 1,
            text: text.into(),
            hidden: false,
        };
        let overwrite = Question::Overwrite(ask(
            "Example - alice already has a passkey. Replace it with the new one?",
        ));
        let verify = Question::Verify(larsal_browser::Verify {
            vault: 1,
            purpose: "Work Browser wants to save a passkey for example.com.".into(),
            error: None,
            busy: false,
        });
        let (go_on, wait) = std::sync::mpsc::channel::<()>();
        let request = std::thread::spawn(move || {
            let no = &|| false;
            let mut t = line()
                .turn(std::time::Duration::from_secs(60), no, no)
                .unwrap();
            let first = t.ask(None, no, no, overwrite);
            wait.recv().unwrap();
            let second = t.ask(None, no, no, verify);
            (first, second)
        });
        let wait_for = |kind: &str| {
            let deadline = Instant::now() + std::time::Duration::from_secs(10);
            loop {
                match s.browser_question() {
                    Some(q) if q.kind == kind => return q.id,
                    _ => assert!(Instant::now() < deadline, "{kind} never showed"),
                }
                std::thread::yield_now();
            }
        };
        let id = wait_for("overwrite");
        assert_eq!(s.browser_passkey_turn(), Some(id), "its first prompt");
        assert!(
            s.browser_question().unwrap().passkey,
            "MI04-01 of a passkey request"
        );
        s.answer_browser_question(id, true);
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        while s.browser_question().is_some() {
            assert!(Instant::now() < deadline, "MI04-01 never closed");
            std::thread::yield_now();
        }
        assert_eq!(s.browser_passkey_turn(), Some(id), "between two prompts");
        go_on.send(()).unwrap();
        assert_eq!(wait_for("verify"), id, "one id for the request");
        assert_eq!(s.browser_passkey_turn(), Some(id), "its next prompt");
        assert!(s.browser_question().unwrap().passkey, "its verify panel");
        s.answer_browser_verify(id, None);
        let (first, second) = request.join().unwrap();
        assert_eq!(first, Outcome::Answered(Answer::Yes));
        assert_eq!(second, Outcome::Answered(Answer::Deny { remember: false }));
        assert_eq!(s.browser_passkey_turn(), None, "after its end");
        assert!(s.browser_question().is_none());
        let got = asked(&s, Question::Group(ask("Make the group?")), |s, id| {
            assert_eq!(s.browser_passkey_turn(), None, "a sign-in's question");
            assert!(!s.browser_question().unwrap().passkey, "over the window");
            s.answer_browser_question(id, false);
        });
        assert_eq!(got, Outcome::Answered(Answer::Deny { remember: false }));
    }

    /// Lead ruling R4-1 (c) through the session: a file whose account name
    /// is a reference keeps it only in the passkey; the entry's user name is
    /// empty and the result names the entry by its title as the list shows
    /// it. Checker 2's C2-P1 key (an RS256 modulus whose last byte is XOR 2)
    /// in a file is refused with MI04-24 and nothing is saved.
    #[test]
    fn r4_1_c_a_held_account_name_is_named_and_a_file_key_that_is_no_pair_saves_nothing() {
        use larsal_crypto::base64::{self, Form};
        use larsal_crypto::sign::{PasskeyAlg, PasskeyKey};
        let (s, v, folder, _) = unlocked("r41c-import", "password-only", "demo-pass-1");
        let json = |pem: &str, user: &str| {
            format!(
                r#"{{"credentialId":"oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3uLm6u7y9vr8","privateKey":"{}","relyingParty":"example.com","url":"https://example.com","userHandle":"ZGVtby11c2VyLTE","username":"{user}"}}"#,
                pem.replace('\n', "\\n")
            )
        };
        let k1 = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFO0mBiERh5J1d0+Z\nGtQqZRub8OxZ2f2ES/PiR8GdzBmhRANCAAS6B148QyqG2wZnYQS6trlr6Z5GLMH8\nQrizCy9u7t9LQw48eo88I5vZRshTQUzcJGCcuQ5FKOfhfj447uQxVgK7\n-----END PRIVATE KEY-----\n";
        let name = "{REF:P@T:Login only}";
        let file = folder.join("held.passkey");
        std::fs::write(&file, json(k1, name)).unwrap();
        let done = s
            .import_passkey(
                v,
                file.to_string_lossy().into_owned(),
                PasskeyPlace::Imported,
            )
            .unwrap();
        assert_eq!(
            done.held.as_deref(),
            Some(
                "The account name in this file is a placeholder or a reference, so Larsal left the user name of \u{201c}example.com (Passkey)\u{201d} empty. The passkey keeps the name."
            )
        );
        let (user, kept) = s
            .with_vault(v, |vault| {
                let e = vault
                    .root
                    .all_entries()
                    .find(|e| larsal_browser::entry_id(e.uuid) == done.entry)
                    .unwrap();
                Ok((
                    e.value("UserName").to_owned(),
                    e.value("KPEX_PASSKEY_USERNAME").to_owned(),
                ))
            })
            .unwrap();
        assert_eq!((user.as_str(), kept.as_str()), ("", name));
        // C2-P1 in a file.
        let pem = PasskeyKey::generate(PasskeyAlg::Rs256)
            .unwrap()
            .to_pem()
            .unwrap();
        let body: String = pem
            .expose()
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let mut der = base64::decode(Form::Padded, &body).unwrap();
        let e = der
            .windows(5)
            .position(|w| w == [0x02, 0x03, 0x01, 0x00, 0x01])
            .unwrap();
        der[e - 1] ^= 2;
        let broken = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::encode(Form::Padded, &der)
        );
        let bad = folder.join("bad.passkey");
        std::fs::write(&bad, json(&broken, "alice")).unwrap();
        let count = || {
            s.with_vault(v, |vault| Ok(vault.root.all_entries().count()))
                .unwrap()
        };
        let n = count();
        let changed = s.save_status(v).unwrap().changes;
        let got = s.import_passkey(
            v,
            bad.to_string_lossy().into_owned(),
            PasskeyPlace::Imported,
        );
        assert!(
            matches!(&got, Err(LarsalError::Refused(t)) if t.ends_with("does not hold a usable private key.")),
            "{got:?}"
        );
        assert_eq!(count(), n, "nothing saved");
        assert_eq!(s.save_status(v).unwrap().changes, changed);
    }
}

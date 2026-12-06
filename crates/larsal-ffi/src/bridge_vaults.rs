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

use crate::session::{self, Session};
use crate::start::LarsalEvents;
use larsal_browser::{
    Answer, Changed, OpenVault, Options, Prompts, Question, SharedHandler, VaultSide, Vaults,
};
use larsal_model::{Time, Uuid, Vault};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Instant;

/// MI02-02.
const NAME_TAKEN: &str = "A browser with this name is already connected. Choose another name.";

/// The app's one line of bridge dialogs (INT-02.15). A change of the
/// dialog on screen tells the window; a new one brings Larsal to the front.
pub(crate) fn line() -> &'static Arc<Prompts> {
    static LINE: OnceLock<Arc<Prompts>> = OnceLock::new();
    LINE.get_or_init(|| {
        Arc::new(Prompts::new(
            Arc::new(Instant::now),
            Box::new(|| {
                session::changed();
                // The unlock panel shows alone, as Auto-Type's does
                // (APP-06.27); the other dialogs over the window.
                if line()
                    .current()
                    .is_some_and(|(_, q)| !matches!(q, Question::Unlock(_)))
                {
                    session::front();
                }
            }),
        ))
    })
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

/// Larsal's open vaults as the bridge reaches them.
struct SessionVaults(Weak<Session>);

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
                let dir = slot
                    .path
                    .parent()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                // INT-02.9: a view-state change is kept for the next save
                // and marks nothing; a data change marks the vault changed.
                // F-278: a look changes nothing, so a share import tried
                // meanwhile still lands.
                let what = f(vault, &dir);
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
        },
        Question::Unlock(u) => plain(id, u.vault, "unlock", String::new(), u.purpose, false),
        Question::Update(a) => plain(id, a.vault, "update", String::new(), a.text, a.hidden),
        Question::Group(a) => plain(id, a.vault, "group", String::new(), a.text, false),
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
        line().current().map(|(id, q)| question(id, q))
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
            r#"{"browser.notify":false,"browser.unlock_on_request":false,"browser.match_scheme":false,"browser.best_match_only":true,"browser.allow_expired":true,"browser.search_all_vaults":true,"browser.never_ask_access":true,"browser.never_ask_update":true,"browser.skip_http_auth_ask":true,"browser.extra_fields":false,"icons.download":true}"#,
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
}

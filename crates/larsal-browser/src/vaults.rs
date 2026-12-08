//! The vault side of the bridge (INT-02, E7-S2): [`VaultSide`] answers
//! the requests of INT-01.30 that read vaults, over any [`Vaults`] (Larsal's
//! session in larsal-ffi; a demo set in the tests).
//!
//! - Which vaults a request uses (INT-02.10) and which entries a page may
//!   see (INT-02.13, INT-02.14, INT-02.17, INT-02.19).
//! - `logins.find`, `logins.search` and `logins.recent` give summaries
//!   only, never a secret, and never open a dialog (INT-02.20, R02-1,
//!   R02-2); `logins.get` and `code.get` give secrets only for entries in
//!   state allowed, or after the user's Allow in the site access prompt
//!   (INT-02.18, INT-02.21, INT-02.23).
//! - One work meter and one entry index per request bound every
//!   resolution (LD-126 (1), (3), LD-326 (1)).
//! - Nothing waits while holding a vault: a prompt waits in [`Prompts`]
//!   and reads the vault again when its turn comes (INT-02.15).
//! - E7-S4: `unlock`'s panel (INT-02.11), `lock` (INT-01.35), saving and
//!   updating sign-ins and groups (INT-02.24 to INT-02.27). A password
//!   comes from the request's secrets (LD-308 (6)) and goes into the entry
//!   without a plain copy.

use crate::channel::{Request, SharedHandler};
use crate::matching::{Page, Site, order, url_host};
use crate::prompts::{
    Access, Answer, Ask, CONNECT_TIME, Connect, Outcome, PROMPT_TIME, Prompts, Question, Row,
    Unlock, VaultPick,
};
use crate::psl::registrable_domain;
use crate::site::{self, Lists, State};
use larsal_core::expiry::is_expired;
use larsal_core::refs::{self, COPY_BUDGET, Context, EntryIndex};
use larsal_core::time::Instant;
use larsal_crypto::base64::{self, Form};
use larsal_crypto::secret::SecretString;
use larsal_model::json::{Map, Value};
use larsal_model::{Entry, Field, Group, Icon, Time, Uuid, Vault};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

pub(crate) mod passkeys;

/// The error numbers of INT-01.40 this side sends.
mod code {
    pub const LOCKED: u8 = 1;
    pub const DENIED: u8 = 6;
    pub const NOT_PROVEN: u8 = 8;
    pub const UNKNOWN: u8 = 12;
    pub const NOT_A_PAGE: u8 = 14;
    pub const NONE: u8 = 15;
    pub const NOT_MADE: u8 = 17;
    pub const BAD_ID: u8 = 18;
    pub const PLACEHOLDER: u8 = 34;
    pub const BUSY: u8 = 42;
    pub const TOO_LARGE: u8 = 43;
}

/// Summaries `logins.find` gives at most, the best first (INT-02.20).
pub const MAX_FOUND: usize = 200;
/// Summaries `logins.search` gives at most (INT-02.22).
pub const MAX_SEARCH: usize = 50;
/// Summaries `logins.recent` gives at most (INT-02.9).
pub const MAX_RECENT: usize = 5;
/// Entry references one `logins.get` may name (INT-02.21).
pub const MAX_IDS: usize = 20;
/// One notification per browser and host in this many seconds (INT-02.31).
const NOTICE_GAP: i64 = 600;
/// Browser and host pairs remembered for [`NOTICE_GAP`].
const MAX_NOTICES: usize = 1_000;
/// The prefix of the extra fields for the browser (INT-02.21).
const KPH: &str = "KPH: ";
/// The prefix of the passkey fields (INT-04).
const PASSKEY: &str = "KPEX_PASSKEY";
const HIDE: &str = "BrowserHideEntry";
const SKIP: &str = "BrowserSkipAutoSubmit";
const ONLY_HTTP: &str = "BrowserOnlyHttpAuth";
const NOT_HTTP: &str = "BrowserNotHttpAuth";
const OMIT_WWW: &str = "BrowserOmitWww";
const RESTRICT: &str = "BrowserRestrictKey";
/// INT-02.24: the most bytes of a saved user name or password.
pub const MAX_SECRET: usize = 65_536;
/// INT-02.24: the most characters of a saved title.
pub const MAX_TITLE: usize = 1_024;
/// INT-02.25: the most reference steps an update follows.
pub const MAX_STEPS: usize = 10;
/// INT-02.26: the default group of new sign-ins.
const SIGN_INS: &str = "Browser Sign-ins";
/// INT-02.18, APP-01.23: the mask a hidden value shows as.
const MASK: &str = "\u{25CF}\u{25CF}\u{25CF}\u{25CF}\u{25CF}\u{25CF}";
/// How often a second `unlock` looks at its session while it waits for
/// the first one's panel (INT-02.11).
const TICK: Duration = Duration::from_millis(25);

/// The S-BRW settings a request reads (APP-01); [`Options::default`] is
/// the card's defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct Options {
    /// S-BRW-09 "Show a notification" (on).
    pub notify: bool,
    /// S-BRW-10 ask to unlock a locked vault (on).
    pub ask_unlock: bool,
    /// S-BRW-11 match scheme (on).
    pub match_scheme: bool,
    /// S-BRW-12 best matches only (off).
    pub best_only: bool,
    /// S-BRW-13 allow expired entries (off).
    pub allow_expired: bool,
    /// S-BRW-14 search every open vault (off).
    pub search_all: bool,
    /// S-BRW-15 never ask before giving access (off).
    pub never_ask: bool,
    /// S-BRW-16 update without asking (off).
    pub update_silently: bool,
    /// S-BRW-17 HTTP sign-in without asking (off).
    pub skip_http_ask: bool,
    /// S-BRW-18 extra fields (on).
    pub extra_fields: bool,
    /// S-ENTRY-11 website icon downloads (off; MOD-06, SN-02).
    pub icons: bool,
    /// S-BRW-19 passkeys on `localhost` and `file://` pages (off; INT-04.9).
    pub passkeys_localhost: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            notify: true,
            ask_unlock: true,
            match_scheme: true,
            best_only: false,
            allow_expired: false,
            search_all: false,
            never_ask: false,
            update_silently: false,
            skip_http_ask: false,
            extra_fields: true,
            icons: false,
            passkeys_localhost: false,
        }
    }
}

/// One open vault as the bridge sees it, in open order (APP-09).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenVault {
    /// The session's id of the vault.
    pub id: u64,
    /// Its file name without the extension (INT-01.30 `status`).
    pub name: String,
    /// The shown vault.
    pub shown: bool,
    /// Unlocked and not behind MOD-13's forced prompt (MOD-13.8).
    pub unlocked: bool,
}

/// What a [`Vaults::with`] call changed (APP-05).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Changed {
    /// Nothing.
    Nothing,
    /// A view-state change: written with the next save, no changed mark
    /// (INT-02.9).
    View,
    /// A data change: the vault is changed (INT-02.6, INT-02.16).
    Data,
}

/// Larsal's open vaults, as the bridge reaches them.
pub trait Vaults: Send + Sync {
    /// The open vaults in open order.
    fn list(&self) -> Vec<OpenVault>;
    /// Runs `f` on vault `id` and its file's folder (`{DB_DIR}`) while it
    /// is unlocked; false when it is not. `f` says what it changed.
    fn with(&self, id: u64, f: &mut dyn FnMut(&mut Vault, &str) -> Changed) -> bool;
    /// The S-BRW settings now.
    fn options(&self) -> Options;
    /// The clock.
    fn now(&self) -> Time;
    /// The Mac's name (INT-02.4).
    fn computer(&self) -> String;
    /// Posts notification `text` (INT-02.31).
    fn notify(&self, text: &str);
    /// Locks vault `id` as an automatic trigger (INT-01.35, APP-02.14).
    fn lock(&self, id: u64);
    /// Downloads the website icon of entry `entry` of vault `id` (MOD-06);
    /// called only while S-ENTRY-11 is on (INT-02.24).
    fn fetch_icon(&self, id: u64, entry: Uuid);
    /// INT-04.56 step 3: whether vault `id` can verify its user now: its
    /// credentials hold a password other than the empty one (or it has a
    /// usable Touch ID slot), and they have not changed since the vault was
    /// opened or saved (MOD-12.10). False unless the app says so.
    fn can_verify(&self, _id: u64) -> bool {
        false
    }
    /// APP-06.31's check of `password` for vault `id`: the composite key with
    /// the key file part and hardware key kept since unlock, the KDF once,
    /// and the reference header's check. Only Rust runs it; the screen only
    /// types the password.
    fn verify(&self, _id: u64, _password: &SecretString) -> Verified {
        Verified::Cannot
    }
    /// [`Vaults::with`] that also gives `f` [`Vaults::can_verify`], read under
    /// the same hold of the vault where the app can (INT-04.57).
    fn with_verify(&self, id: u64, f: &mut dyn FnMut(&mut Vault, &str, bool) -> Changed) -> bool {
        let ready = self.can_verify(id);
        self.with(id, &mut |v, dir| f(v, dir, ready))
    }
    /// A test seam of INT-04.57: called while vault `id` is held, after a
    /// passkey request's checks passed again and before its store or
    /// signature. Larsal's app does nothing here.
    fn held(&self, _id: u64) {}
}

/// The result of [`Vaults::verify`] (APP-06.31).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verified {
    /// The key checks: the user is verified.
    Match,
    /// The key does not check (M06-06).
    Wrong,
    /// No answer this time, with the message the panel shows (a hardware
    /// key's, M06-17 to M06-20; APP-06.31 "Results"); the user may try
    /// again.
    Problem(String),
    /// No check can run: no reference header (the credentials changed and
    /// were not saved), the vault locked, or no password (error 23).
    Cannot,
}

/// A vault a request may use (INT-02.10): its id, its vault id and the
/// names under which it holds the session's key.
struct Use {
    id: u64,
    vid: String,
    names: Vec<String>,
}

/// The entry options as INT-02.14 resolves them.
#[derive(Debug, Clone, Copy, Default)]
#[allow(clippy::struct_excessive_bools)]
struct Flags {
    skip_submit: bool,
    only_http: bool,
    not_http: bool,
    omit_www: bool,
}

/// The group options a group passes down (MOD-02.17): the nearest group
/// that has a key decides.
#[derive(Clone, Default)]
struct Up {
    hide: Option<bool>,
    skip: Option<bool>,
    only: Option<bool>,
    not: Option<bool>,
    www: Option<bool>,
    restrict: Option<String>,
}

/// INT-02.13 steps 1 to 3 (and INT-02.12): every entry of `v` the bridge
/// may see under `names`, in tree order, with its group and options.
fn visible<'v>(v: &'v Vault, names: &[String]) -> Vec<(&'v Entry, &'v Group, Flags)> {
    let left_out = [
        larsal_core::recycle::bin_id(v),
        v.meta.entry_templates_group,
    ];
    let mut out = Vec::new();
    let mut stack = vec![(&v.root, Up::default())];
    while let Some((g, above)) = stack.pop() {
        if left_out.contains(&Some(g.uuid)) {
            continue;
        }
        let flag =
            |key: &str, above: Option<bool>| g.custom_data.get(key).map(|x| x == "true").or(above);
        let up = Up {
            hide: flag(HIDE, above.hide),
            skip: flag(SKIP, above.skip),
            only: flag(ONLY_HTTP, above.only),
            not: flag(NOT_HTTP, above.not),
            www: flag(OMIT_WWW, above.www),
            restrict: g
                .custom_data
                .get(RESTRICT)
                .map(str::to_owned)
                .or(above.restrict),
        };
        let reaches = up
            .restrict
            .as_deref()
            .is_none_or(|r| r.is_empty() || names.iter().any(|n| n == r));
        if reaches {
            for e in &g.entries {
                let own = |key: &str| e.custom_data.get(key) == Some("true");
                if up.hide.unwrap_or_else(|| own(HIDE)) {
                    continue;
                }
                let flags = Flags {
                    skip_submit: up.skip.unwrap_or_else(|| own(SKIP)),
                    only_http: up.only.unwrap_or_else(|| own(ONLY_HTTP)),
                    not_http: up.not.unwrap_or_else(|| own(NOT_HTTP)),
                    omit_www: up.www.unwrap_or(false),
                };
                out.push((e, g, flags));
            }
        }
        for c in g.groups.iter().rev() {
            stack.push((c, up.clone()));
        }
    }
    out
}

/// The page of one request (INT-03.1) with P, F and INT-02.19's line.
struct Target {
    page: Page,
    /// P, the page host in ASCII form; empty for a file page.
    p: String,
    /// F, the form host when present and different from P.
    f: Option<String>,
    http_auth: bool,
    /// MI02-05 or MI02-06 when the frame or the form is of another site.
    line: Option<String>,
}

fn text<'a>(r: &'a Map, key: &str) -> Option<&'a str> {
    r.get(key).and_then(Value::as_str)
}

impl Target {
    /// Reads `url`, `top_url`, `form_url` (when `form`) and `http_auth`.
    /// A page with a host needs `top_url` (INT-01.30, F-276): error 14.
    fn read(r: &Map, o: &Options, form: bool) -> Result<Self, u8> {
        let url = text(r, "url").ok_or(code::NOT_A_PAGE)?;
        let form_url = if form { text(r, "form_url") } else { None };
        let page = Page::read(url, form_url, o.match_scheme)?;
        let p = page.host().unwrap_or_default();
        let f = page.form_host().filter(|f| *f != p);
        let line = match page.host() {
            Some(p) => other_site(
                &p,
                text(r, "top_url").ok_or(code::NOT_A_PAGE)?,
                f.as_deref(),
            )?,
            None => None,
        };
        Ok(Self {
            page,
            p,
            f,
            http_auth: r.get("http_auth").and_then(Value::as_bool) == Some(true),
            line,
        })
    }

    /// The page of a save or an update (INT-02.24, INT-02.25): `url` and
    /// `form_url`; they carry no `top_url` (INT-01.30), so no line.
    fn page(r: &Map, o: &Options) -> Result<Self, u8> {
        let url = text(r, "url").ok_or(code::NOT_A_PAGE)?;
        let page = Page::read(url, text(r, "form_url"), o.match_scheme)?;
        let p = page.host().unwrap_or_default();
        let f = page.form_host().filter(|f| *f != p);
        Ok(Self {
            page,
            p,
            f,
            http_auth: false,
            line: None,
        })
    }

    /// P and F, the hosts a Remember adds (INT-02.18).
    fn hosts(&self) -> Vec<String> {
        core::iter::once(self.p.clone())
            .chain(self.f.clone())
            .collect()
    }
}

/// INT-02.19: the line when the registrable domain of the top page or of
/// F differs from P's (a host without one stands for itself). A `top_url`
/// Larsal cannot read: error 14.
fn other_site(p: &str, top_url: &str, f: Option<&str>) -> Result<Option<String>, u8> {
    let site = |h: &str| registrable_domain(h).unwrap_or_else(|| h.to_owned());
    let top = url_host(top_url).ok_or(code::NOT_A_PAGE)?;
    if site(&top) != site(p) {
        return Ok(Some(format!(
            "This sign-in form is inside a frame from {p} on {top}."
        )));
    }
    Ok(f.filter(|f| site(f) != site(p))
        .map(|f| format!("This form sends what you type to {f}.")))
}

/// INT-02.13 steps 4 to 7 for one visible entry: its rank and its state
/// from its lists, `None` when it is not kept.
fn fit(t: &Target, e: &Entry, flags: Flags, ctx: &Context<'_>, o: &Options) -> Option<(u8, State)> {
    let lists = Lists::of(e);
    let site = Site {
        omit_www: flags.omit_www,
        allow: &lists.allow,
        deny: &lists.deny,
    };
    let rank = t.page.rank(e, ctx, &site)?;
    if (t.http_auth && flags.not_http) || (!t.http_auth && flags.only_http) {
        return None;
    }
    if !o.allow_expired && is_expired(&e.times, Instant::from(ctx.now)) {
        return None;
    }
    let state = State::of(&lists, &t.p, t.f.as_deref());
    (state != State::Denied).then_some((rank, state))
}

/// INT-02.17 to INT-02.19, INT-02.22: the state after the settings.
fn access(state: State, t: &Target, outside: bool, o: &Options) -> State {
    if state == State::Denied {
        State::Denied
    } else if t.line.is_some() || outside {
        State::Ask
    } else if t.http_auth {
        if o.skip_http_ask {
            State::Allowed
        } else {
            State::Ask
        }
    } else if o.never_ask {
        State::Allowed
    } else {
        state
    }
}

/// MOD-01.7, LD-207: the field's own flag, or the vault's flag for a
/// standard field (as larsal-core `refs` masks).
fn protected(v: Option<&Vault>, name: &str, f: &Field) -> bool {
    f.protected || v.is_some_and(|v| v.meta.memory_protection.for_field(name))
}

/// A title, user name or URL for a summary (R02-2) or a prompt row
/// (INT-02.18): resolved for display; `None` when its field is protected
/// or its resolution read a protected value (the Password always, F-272).
fn shown(e: &Entry, name: &str, ctx: &Context<'_>) -> Option<String> {
    let Some(f) = e.field(name) else {
        return Some(String::new());
    };
    if protected(ctx.vault, name, f) {
        return None;
    }
    let raw = f.value.expose();
    if !raw.contains('{') {
        return Some(raw.to_owned());
    }
    let r = refs::resolve(raw, e, ctx);
    (!r.masked).then(|| r.text.expose().to_owned())
}

/// A field resolved in full (MOD-08), for `logins.get`'s reply.
fn resolved(e: &Entry, name: &str, ctx: &Context<'_>) -> String {
    let raw = e.value(name);
    if raw.contains('{') {
        refs::resolve(raw, e, ctx).text.expose().to_owned()
    } else {
        raw.to_owned()
    }
}

/// The live entry `id` of `v`.
fn live(v: &Vault, id: Uuid) -> Option<&Entry> {
    v.root.all_entries().find(|e| e.uuid == id)
}

fn has_code(e: &Entry) -> bool {
    larsal_core::totp::settings(e).is_some_and(|s| s.problem().is_none())
}

/// INT-02.20: an entry summary, never with a secret. `rp`: `logins.find`'s
/// `rp_id`, when it came: the RP ID, or `None` when the page may not use it.
fn summary(
    vid: &str,
    e: &Entry,
    g: &Group,
    flags: Flags,
    ctx: &Context<'_>,
    access: State,
    rp: Option<Option<&str>>,
) -> Map {
    let mut m = Map::new();
    m.insert("vault".into(), vid.into());
    m.insert("id".into(), site::entry_id(e.uuid).into());
    let mut hidden = false;
    for (key, field) in [("title", "Title"), ("username", "UserName")] {
        let value = shown(e, field, ctx);
        hidden |= value.is_none();
        m.insert(key.into(), value.unwrap_or_default().into());
    }
    if hidden {
        m.insert("hidden_value".into(), true.into());
    }
    m.insert("group".into(), g.name.as_str().into());
    // R04-1 (E7-S5): the group's id, for the save frame's New entry.
    m.insert("group_id".into(), site::entry_id(g.uuid).into());
    m.insert("code".into(), has_code(e).into());
    let passkey = e.fields().any(|(n, _)| n.starts_with(PASSKEY));
    // Review R3-10: with `rp_id`, only a passkey of that RP ID exactly.
    let passkey = match rp {
        None => passkey,
        Some(rp) => passkey && rp.is_some_and(|rp| passkeys::rp_of(e) == rp),
    };
    m.insert("passkey".into(), passkey.into());
    m.insert("skip_submit".into(), flags.skip_submit.into());
    if is_expired(&e.times, Instant::from(ctx.now)) {
        m.insert("expired".into(), true.into());
    }
    let access = if access == State::Allowed {
        "allowed"
    } else {
        "ask"
    };
    m.insert("access".into(), access.into());
    m
}

/// A display context: protected values show as the mask and say so
/// (MOD-08.23), and `{TOTP}` gives nothing: a summary never carries a
/// code (R02-2).
fn display<'a>(
    v: &'a Vault,
    dir: &'a str,
    now: Time,
    meter: &'a Cell<usize>,
    index: &'a EntryIndex<'a>,
) -> Context<'a> {
    Context {
        display: true,
        index: Some(index),
        otp: no_code,
        ..refs::copy_context(v, dir, now, meter)
    }
}

fn no_code(_: &Entry, _: Time) -> Option<larsal_crypto::secret::SecretString> {
    None
}

/// The context `logins.get` and matching resolve in (MOD-08.25).
fn full<'a>(
    v: &'a Vault,
    dir: &'a str,
    now: Time,
    meter: &'a Cell<usize>,
    index: &'a EntryIndex<'a>,
) -> Context<'a> {
    Context {
        index: Some(index),
        ..refs::copy_context(v, dir, now, meter)
    }
}

/// One entry a `logins.get` or `code.get` names, with its state.
#[derive(Debug, Clone)]
struct Pick {
    /// Index into the request's [`Use`] list.
    at: usize,
    id: Uuid,
    state: State,
    /// Found through search or recent, not by the page (INT-02.22).
    outside: bool,
    flags: Flags,
}

/// INT-02.21: `ids`, 1 to 20 `{"vault","id"}` pairs, first ones first,
/// without repeats.
fn read_ids(r: &Map) -> Result<Vec<(String, Uuid)>, u8> {
    let list = r
        .get("ids")
        .and_then(Value::as_array)
        .filter(|l| !l.is_empty())
        .ok_or(code::BAD_ID)?;
    if list.len() > MAX_IDS {
        return Err(code::TOO_LARGE);
    }
    let mut out: Vec<(String, Uuid)> = Vec::with_capacity(list.len());
    for item in list {
        let item = item.as_object().ok_or(code::BAD_ID)?;
        let vault = text(item, "vault").ok_or(code::BAD_ID)?;
        let id = text(item, "id")
            .and_then(site::read_entry_id)
            .ok_or(code::BAD_ID)?;
        if !out.iter().any(|(v, i)| v == vault && *i == id) {
            out.push((vault.to_owned(), id));
        }
    }
    Ok(out)
}

/// INT-02.11: the unlock panel a second `unlock` waits for.
#[derive(Default)]
struct Panel {
    /// The vault whose panel is asked for, its round, and how many
    /// `unlock` requests of live sessions wait for it besides the first.
    open: Option<(u64, u64, Arc<AtomicUsize>)>,
    /// The rounds so far.
    rounds: u64,
    /// The last rounds that ended, and whether their vault was unlocked
    /// then; at most [`crate::MAX_WAITING`] per session can wait, so a
    /// short list covers every one still waiting.
    ended: std::collections::VecDeque<(u64, bool)>,
}

/// A joined `unlock` while it waits for the panel ([`VaultSide::panel`]):
/// one of the round's count until it leaves.
struct Joined<'a>(&'a AtomicUsize);

impl Drop for Joined<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The vault side (see the module docs).
pub struct VaultSide {
    vaults: Arc<dyn Vaults>,
    prompts: Arc<Prompts>,
    /// Browser, host and time of the last notifications (INT-02.31).
    notices: Mutex<Vec<(String, String, Time)>>,
    panel: Mutex<Panel>,
    panel_done: Condvar,
}

impl std::fmt::Debug for VaultSide {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultSide").finish_non_exhaustive()
    }
}

impl VaultSide {
    /// The vault side over `vaults`, its dialogs in `prompts`.
    #[must_use]
    pub fn new(vaults: Arc<dyn Vaults>, prompts: Arc<Prompts>) -> Self {
        Self {
            vaults,
            prompts,
            notices: Mutex::default(),
            panel: Mutex::default(),
            panel_done: Condvar::new(),
        }
    }

    fn unlocked(&self, id: u64) -> bool {
        self.vaults.list().iter().any(|v| v.id == id && v.unlocked)
    }

    /// INT-02.10: the usable vaults, in open order. Error 8 without a
    /// proven key or when no unlocked one stores it; error 1 when none the
    /// request may use is unlocked.
    fn usable(&self, r: &Request<'_>, o: &Options) -> Result<Vec<Use>, u8> {
        let key = r.identity.ok_or(code::NOT_PROVEN)?;
        let may: Vec<OpenVault> = self
            .vaults
            .list()
            .into_iter()
            .filter(|v| (o.search_all || v.shown) && v.unlocked)
            .collect();
        if may.is_empty() {
            return Err(code::LOCKED);
        }
        let mut out = Vec::new();
        for ov in may {
            self.vaults.with(ov.id, &mut |v, _| {
                let names = site::names(v, key);
                if !names.is_empty() {
                    out.push(Use {
                        id: ov.id,
                        vid: site::vault_id(v),
                        names,
                    });
                }
                Changed::Nothing
            });
        }
        if out.is_empty() {
            Err(code::NOT_PROVEN)
        } else {
            Ok(out)
        }
    }

    /// INT-01.30 `status`.
    fn status(&self, r: &Request<'_>) -> Map {
        let mut list = Vec::new();
        for ov in self.vaults.list() {
            let mut m = Map::new();
            m.insert("name".into(), ov.name.as_str().into());
            let state = if ov.unlocked { "unlocked" } else { "locked" };
            m.insert("state".into(), state.into());
            m.insert("shown".into(), ov.shown.into());
            if let (true, Some(key)) = (ov.unlocked, r.identity) {
                self.vaults.with(ov.id, &mut |v, _| {
                    if let Some(name) = site::names(v, key).into_iter().next() {
                        m.insert("id".into(), site::vault_id(v).into());
                        m.insert("connection".into(), name.into());
                    }
                    Changed::Nothing
                });
            }
            list.push(Value::Object(m));
        }
        let mut reply = Map::new();
        reply.insert("vaults".into(), Value::Array(list));
        reply
    }

    /// The name and vault id under which the shown vault `id` already
    /// stores `key` (INT-02.3).
    fn known(&self, id: u64, key: &[u8; 32]) -> Option<Map> {
        let mut out = None;
        self.vaults.with(id, &mut |v, _| {
            out = site::names(v, key).into_iter().next().map(|name| {
                let mut m = Map::new();
                m.insert("name".into(), name.into());
                m.insert("vault".into(), site::vault_id(v).into());
                m
            });
            Changed::Nothing
        });
        out
    }

    /// INT-02.3 to INT-02.6: `connect`.
    fn connect(&self, r: &Request<'_>) -> Result<Map, u8> {
        let key = r.identity.ok_or(code::NOT_PROVEN)?;
        let shown = self
            .vaults
            .list()
            .into_iter()
            .find(|v| v.shown && v.unlocked)
            .ok_or(code::LOCKED)?;
        if let Some(reply) = self.known(shown.id, key) {
            return Ok(reply);
        }
        let _wait = r.session.wait().ok_or(code::BUSY)?;
        let words = format!(
            "Check that the extension shows: {}",
            site::pairing_words(r.keys.0, r.keys.1, key)
        );
        let suggested = text(r.content, "name");
        let computer = self.vaults.computer();
        let mut make = || {
            let mut q = None;
            self.vaults.with(shown.id, &mut |v, _| {
                if site::names(v, key).is_empty() {
                    let taken = larsal_core::settings::associations(v);
                    let taken = |n: &str| taken.iter().any(|a| a.name == n);
                    let title = if v.meta.name.is_empty() {
                        shown.name.as_str()
                    } else {
                        v.meta.name.as_str()
                    };
                    q = Some(Question::Connect(Connect {
                        vault: shown.id,
                        text: format!(
                            "A Larsal extension asks to connect to “{title}”. Name it so you know it later. Only allow it if you just installed the extension."
                        ),
                        name: default_name(suggested, r.browser, &computer, &taken),
                        words: words.clone(),
                    }));
                }
                Changed::Nothing
            });
            q
        };
        let outcome = self.prompts.ask(
            Some(CONNECT_TIME),
            &|| r.session.ended(),
            &|| !self.unlocked(shown.id),
            &mut make,
        );
        match outcome {
            Outcome::Answered(Answer::Connect(name)) => {
                let name = site::valid_name(&name).ok_or(code::DENIED)?;
                let now = self.vaults.now();
                let value = base64::encode(Form::Padded, key);
                let mut made = false;
                self.vaults.with(shown.id, &mut |v, _| {
                    made = larsal_core::settings::add_association(
                        v,
                        name,
                        &value,
                        &site::iso(now),
                        now,
                    );
                    if made {
                        Changed::Data
                    } else {
                        Changed::Nothing
                    }
                });
                if made {
                    self.known(shown.id, key).ok_or(code::DENIED)
                } else {
                    Err(code::DENIED)
                }
            }
            // Connected meanwhile (INT-02.3), else locked.
            Outcome::NotNeeded => self.known(shown.id, key).ok_or(code::DENIED),
            Outcome::Busy => Err(code::BUSY),
            _ => Err(code::DENIED),
        }
    }

    /// INT-02.7: `check`.
    fn check(&self, r: &Request<'_>) -> Result<Map, u8> {
        let key = r.identity.ok_or(code::NOT_PROVEN)?;
        let mut list = Vec::new();
        for ov in self.vaults.list().into_iter().filter(|v| v.unlocked) {
            self.vaults.with(ov.id, &mut |v, _| {
                if let Some(name) = site::names(v, key).into_iter().next() {
                    let mut m = Map::new();
                    m.insert("id".into(), site::vault_id(v).into());
                    m.insert("name".into(), ov.name.as_str().into());
                    m.insert("connection".into(), name.into());
                    list.push(Value::Object(m));
                }
                Changed::Nothing
            });
        }
        if list.is_empty() {
            return Err(code::NOT_PROVEN);
        }
        let mut reply = Map::new();
        reply.insert("vaults".into(), Value::Array(list));
        Ok(reply)
    }

    /// INT-01.30 `disconnect`.
    fn disconnect(&self, r: &Request<'_>, o: &Options) -> Result<Map, u8> {
        self.usable(r, o)?;
        let key = r.identity.ok_or(code::NOT_PROVEN)?;
        let now = self.vaults.now();
        let mut unchanged = Vec::new();
        for ov in self.vaults.list() {
            if !ov.unlocked {
                unchanged.push(Value::from(ov.name));
                continue;
            }
            self.vaults.with(ov.id, &mut |v, _| {
                let names = site::names(v, key);
                let names: Vec<&str> = names.iter().map(String::as_str).collect();
                if larsal_core::settings::remove_associations(v, &names, now) > 0 {
                    Changed::Data
                } else {
                    Changed::Nothing
                }
            });
        }
        let mut reply = Map::new();
        reply.insert("unchanged".into(), Value::Array(unchanged));
        Ok(reply)
    }

    /// INT-02.11: `unlock`. No association needed. The shown vault
    /// unlocked: the answer at once. Locked: error 1 at once with S-BRW-10
    /// off; else the unlock panel for it, no time limit, and the answer
    /// when the panel closes. The reply holds the vault id only when the
    /// vault stores the session's proven key. A second `unlock` while the
    /// panel is asked for waits for the same panel and gets the same
    /// answer. A lock of everything ends every `unlock` still waiting:
    /// error 6, no panel (APP-06.27).
    fn unlock(&self, r: &Request<'_>, o: &Options) -> Result<Map, u8> {
        let locks = self.prompts.locks();
        let shown = self
            .vaults
            .list()
            .into_iter()
            .find(|v| v.shown)
            .ok_or(code::LOCKED)?;
        if !shown.unlocked {
            if !o.ask_unlock {
                return Err(code::LOCKED);
            }
            let _wait = r.session.wait().ok_or(code::BUSY)?;
            if !self.panel(r, shown.id, locks) {
                return Err(code::DENIED);
            }
        }
        let mut reply = Map::new();
        if let Some(key) = r.identity {
            self.vaults.with(shown.id, &mut |v, _| {
                if !site::names(v, key).is_empty() {
                    reply.insert("vault".into(), site::vault_id(v).into());
                }
                Changed::Nothing
            });
        }
        Ok(reply)
    }

    /// Shows the unlock panel of vault `id`, or waits for the one already
    /// asked for: whether `id` was unlocked when it closed. `locks`: the
    /// line's count of locks of everything when the request came; after
    /// another one the panel is no longer made. The panel closes for a
    /// session end only when no other waiting `unlock`'s session lives
    /// (INT-02.11, INT-01.45).
    fn panel(&self, r: &Request<'_>, id: u64, locks: u64) -> bool {
        let mut p = self.panel.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, round, joined)) = p.open.clone().filter(|(v, ..)| *v == id) {
            joined.fetch_add(1, Ordering::SeqCst);
            let _left = Joined(&joined);
            loop {
                if let Some((_, ok)) = p.ended.iter().find(|(done, _)| *done == round) {
                    return *ok;
                }
                if r.session.ended() {
                    return false;
                }
                p = self
                    .panel_done
                    .wait_timeout(p, TICK)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
        }
        p.rounds = p.rounds.wrapping_add(1);
        let round = p.rounds;
        let joined = Arc::new(AtomicUsize::new(0));
        p.open = Some((id, round, Arc::clone(&joined)));
        drop(p);
        let purpose = format!("{} asks to use this vault.", r.browser);
        let mut make = || {
            (!self.unlocked(id) && self.prompts.locks() == locks).then(|| {
                Question::Unlock(Unlock {
                    vault: id,
                    purpose: purpose.clone(),
                })
            })
        };
        // No time limit (INT-01.45); the panel closes when the vault
        // unlocks by any way.
        let outcome = self.prompts.ask(
            None,
            &|| r.session.ended() && joined.load(Ordering::SeqCst) == 0,
            &|| self.unlocked(id),
            &mut make,
        );
        let ok = match outcome {
            Outcome::Answered(Answer::Yes) | Outcome::NotNeeded | Outcome::Ended => {
                self.unlocked(id)
            }
            _ => false,
        };
        let mut p = self.panel.lock().unwrap_or_else(PoisonError::into_inner);
        if p.open.as_ref().is_some_and(|(_, n, _)| *n == round) {
            p.open = None;
        }
        if p.ended.len() >= 64 {
            p.ended.pop_front();
        }
        p.ended.push_back((round, ok));
        drop(p);
        self.panel_done.notify_all();
        ok
    }

    /// INT-01.35: `lock` locks the shown vault, as an automatic trigger;
    /// other vaults stay as they are. Already locked: success
    /// (APP-02.15 step 1).
    fn lock(&self, r: &Request<'_>, o: &Options) -> Result<Map, u8> {
        self.usable(r, o)?;
        if let Some(shown) = self
            .vaults
            .list()
            .into_iter()
            .find(|v| v.shown && v.unlocked)
        {
            self.vaults.lock(shown.id);
        }
        Ok(Map::new())
    }

    /// INT-02.13 to INT-02.20: `logins.find`.
    fn find(&self, r: &Request<'_>, o: &Options) -> Result<Map, u8> {
        let uses = self.usable(r, o)?;
        let t = Target::read(r.content, o, true)?;
        // INT-02.20 (review R3-10): `rp_id`, the RP ID of the page's
        // passkey call, checked as INT-04.11 checks it for this page.
        let rp = text(r.content, "rp_id").map(|given| passkeys::page_rp_id(given, &t.p));
        let rp = rp.as_ref().map(Option::as_deref);
        let now = self.vaults.now();
        let meter = Cell::new(COPY_BUDGET);
        let mut found: Vec<(u8, Map)> = Vec::new();
        for u in &uses {
            self.vaults.with(u.id, &mut |v, dir| {
                let index = EntryIndex::new(v);
                let ctx = full(v, dir, now, &meter, &index);
                let mut kept = Vec::new();
                for (e, g, flags) in visible(v, &u.names) {
                    if let Some((rank, state)) = fit(&t, e, flags, &ctx, o) {
                        kept.push((rank, (e, g, flags, access(state, &t, false, o))));
                    }
                }
                // Summaries only for what can be given: the order across
                // vaults keeps each vault's best.
                order(&mut kept, o.best_only);
                kept.truncate(MAX_FOUND);
                let shown = display(v, dir, now, &meter, &index);
                for (rank, (e, g, flags, state)) in kept {
                    found.push((rank, summary(&u.vid, e, g, flags, &shown, state, rp)));
                }
                Changed::Nothing
            });
        }
        order(&mut found, o.best_only);
        found.truncate(MAX_FOUND);
        if found.is_empty() {
            return Err(code::NONE);
        }
        Ok(entries(found.into_iter().map(|f| f.1)))
    }

    /// The entries `ids` names that this page may see or that search and
    /// recent could give, with their states, in the order asked; `page`:
    /// only those INT-02.13 keeps for the page (`code.get`). `meter` is the
    /// request's one work meter (LD-326 (1), F-277).
    fn picks(
        &self,
        uses: &[Use],
        ids: &[(String, Uuid)],
        t: &Target,
        o: &Options,
        page: bool,
        meter: &Cell<usize>,
    ) -> Vec<Pick> {
        let now = self.vaults.now();
        let mut out: Vec<(usize, Pick)> = Vec::new();
        for (at, u) in uses.iter().enumerate() {
            if !ids.iter().any(|(vid, _)| *vid == u.vid) {
                continue;
            }
            self.vaults.with(u.id, &mut |v, dir| {
                let index = EntryIndex::new(v);
                let ctx = full(v, dir, now, meter, &index);
                for (e, _, flags) in visible(v, &u.names) {
                    let Some(asked) = ids
                        .iter()
                        .position(|(vid, id)| *vid == u.vid && *id == e.uuid)
                    else {
                        continue;
                    };
                    let (state, outside) = match fit(t, e, flags, &ctx, o) {
                        Some((_, state)) => (access(state, t, false, o), false),
                        None if page => continue,
                        None if !o.allow_expired && is_expired(&e.times, Instant::from(now)) => {
                            continue;
                        }
                        None => (
                            access(State::of(&Lists::of(e), &t.p, t.f.as_deref()), t, true, o),
                            true,
                        ),
                    };
                    if state != State::Denied {
                        out.push((
                            asked,
                            Pick {
                                at,
                                id: e.uuid,
                                state,
                                outside,
                                flags,
                            },
                        ));
                    }
                }
                Changed::Nothing
            });
        }
        out.sort_by_key(|p| p.0);
        out.into_iter().map(|p| p.1).collect()
    }

    /// The prompt rows of `asked` (INT-02.18): title and user name as a
    /// summary shows them ([`shown`]: a hidden one is empty with its mark),
    /// and the logo's host and icon.
    fn rows(&self, uses: &[Use], asked: &[Pick], meter: &Cell<usize>) -> Vec<Row> {
        let now = self.vaults.now();
        let mut rows: Vec<(usize, Row)> = Vec::new();
        for (at, u) in uses.iter().enumerate() {
            self.vaults.with(u.id, &mut |v, dir| {
                let index = EntryIndex::new(v);
                let ctx = display(v, dir, now, meter, &index);
                for (i, p) in asked.iter().enumerate().filter(|(_, p)| p.at == at) {
                    if let Some(e) = live(v, p.id) {
                        let title = shown(e, "Title", &ctx);
                        let username = shown(e, "UserName", &ctx);
                        let (icon, custom_icon) = match e.icon {
                            Icon::Standard(n) => (n, None),
                            Icon::Custom(id) => (
                                -1,
                                v.meta
                                    .custom_icons
                                    .iter()
                                    .find(|c| c.uuid == id)
                                    .map(|c| c.name.clone()),
                            ),
                        };
                        let row = Row {
                            title_hidden: title.is_none(),
                            username_hidden: username.is_none(),
                            title: title.unwrap_or_default(),
                            username: username.unwrap_or_default(),
                            host: shown(e, "URL", &ctx)
                                .and_then(|u| web_host(&u))
                                .unwrap_or_default(),
                            icon,
                            custom_icon,
                        };
                        rows.push((i, row));
                    }
                }
                Changed::Nothing
            });
        }
        rows.sort_by_key(|r| r.0);
        rows.into_iter().map(|r| r.1).collect()
    }

    /// INT-02.18: adds `hosts` to Allow (`allow`) or Deny of each entry.
    fn remember(&self, uses: &[Use], picks: &[(&Pick, Vec<String>, bool)]) {
        let now = self.vaults.now();
        for (at, u) in uses.iter().enumerate() {
            let mine: Vec<_> = picks.iter().filter(|p| p.0.at == at).collect();
            if mine.is_empty() {
                continue;
            }
            self.vaults.with(u.id, &mut |v, _| {
                let mut changed = Changed::Nothing;
                for (p, hosts, allow) in &mine {
                    let done = larsal_core::edit::change_entry(v, p.id, now, |e| {
                        let mut lists = Lists::of(e);
                        lists.add(hosts, *allow);
                        lists.write(e, now);
                    });
                    if done.is_ok_and(|d| d) {
                        changed = Changed::Data;
                    }
                }
                changed
            });
        }
    }

    /// The picks given after INT-02.18's prompt for those in state ask,
    /// and whether a dialog showed. Error 6 when the user denied, the time
    /// ran out or the vault locked; 42 when the line is full. The given
    /// picks are in the order asked (INT-02.21).
    #[allow(clippy::too_many_arguments)]
    fn decide(
        &self,
        r: &Request<'_>,
        uses: &[Use],
        ids: &[(String, Uuid)],
        t: &Target,
        o: &Options,
        page: bool,
        meter: &Cell<usize>,
    ) -> Result<(Vec<Pick>, bool), u8> {
        let picks = self.picks(uses, ids, t, o, page, meter);
        if picks.is_empty() {
            return Err(if page { code::BAD_ID } else { code::NONE });
        }
        if picks.iter().all(|p| p.state == State::Allowed) {
            return Ok((picks, false));
        }
        let _wait = r.session.wait().ok_or(code::BUSY)?;
        // Every pick at the prompt's turn, in the order asked (F-275), and
        // those of them in state ask.
        let mut all: Vec<Pick> = Vec::new();
        let mut asked: Vec<Pick> = Vec::new();
        let remember = (!t.http_auth && t.line.is_none()).then(|| format!("Remember for {}", t.p));
        let mut make = || {
            // Checked again at its turn: an earlier answer may have
            // remembered (INT-02 edge cases).
            all = self.picks(uses, ids, t, o, page, meter);
            asked = all
                .iter()
                .filter(|p| p.state == State::Ask)
                .cloned()
                .collect();
            let rows = self.rows(uses, &asked, meter);
            let vault = asked.first().and_then(|p| uses.get(p.at)).map(|u| u.id)?;
            (rows.len() == asked.len()).then(|| {
                Question::Access(Access {
                    vault,
                    title: format!("{} asks for a sign-in on {}", r.browser, t.p),
                    text: format!("Choose the entries {} may use on this site.", r.browser),
                    rows,
                    remember: remember.clone(),
                    line: t.line.clone(),
                })
            })
        };
        let vaults: Vec<u64> = uses.iter().map(|u| u.id).collect();
        let outcome = self.prompts.ask(
            Some(PROMPT_TIME),
            &|| r.session.ended(),
            &|| vaults.iter().any(|id| !self.unlocked(*id)),
            &mut make,
        );
        let hosts = |p: &Pick| {
            if p.outside {
                vec![t.p.clone()]
            } else {
                t.hosts()
            }
        };
        let may_remember = remember.is_some();
        match outcome {
            Outcome::NotNeeded if !all.is_empty() => Ok((
                all.into_iter().filter(|p| p.state != State::Ask).collect(),
                false,
            )),
            Outcome::Answered(Answer::Allow { checked, remember }) => {
                if remember && may_remember {
                    let marks: Vec<_> = asked
                        .iter()
                        .zip(checked.iter().chain(core::iter::repeat(&false)))
                        .map(|(p, c)| (p, hosts(p), *c))
                        .collect();
                    self.remember(uses, &marks);
                }
                let yes: Vec<(usize, Uuid)> = asked
                    .iter()
                    .zip(checked.into_iter().chain(core::iter::repeat(false)))
                    .filter(|(_, c)| *c)
                    .map(|(p, _)| (p.at, p.id))
                    .collect();
                let given: Vec<Pick> = all
                    .into_iter()
                    .filter(|p| p.state != State::Ask || yes.contains(&(p.at, p.id)))
                    .collect();
                if given.is_empty() {
                    return Err(code::DENIED);
                }
                Ok((given, true))
            }
            Outcome::Answered(Answer::Deny { remember: true }) if may_remember => {
                let marks: Vec<_> = asked.iter().map(|p| (p, hosts(p), false)).collect();
                self.remember(uses, &marks);
                Err(code::DENIED)
            }
            Outcome::Busy => Err(code::BUSY),
            _ => Err(code::DENIED),
        }
    }

    /// INT-02.31: MI02-13, at most once per browser and host in 10 minutes.
    fn notice(&self, browser: &str, host: &str) {
        let now = self.vaults.now();
        let mut seen = self.notices.lock().unwrap_or_else(PoisonError::into_inner);
        seen.retain(|n| now.0.saturating_sub(n.2.0) < NOTICE_GAP);
        if seen.iter().any(|n| n.0 == browser && n.1 == host) {
            return;
        }
        if seen.len() >= MAX_NOTICES {
            seen.remove(0);
        }
        seen.push((browser.to_owned(), host.to_owned(), now));
        drop(seen);
        self.vaults
            .notify(&format!("{browser} filled a sign-in on {host}."));
    }

    /// Runs `give` on each given entry in its vault and records its use
    /// (INT-02.9); the replies in the order of `given`.
    fn give(
        &self,
        uses: &[Use],
        given: &[Pick],
        meter: &Cell<usize>,
        give: &dyn Fn(&str, &Entry, &Pick, &Context<'_>) -> Option<Map>,
    ) -> Vec<Map> {
        let now = self.vaults.now();
        let mut out: Vec<(usize, Map)> = Vec::new();
        for (at, u) in uses.iter().enumerate() {
            if !given.iter().any(|p| p.at == at) {
                continue;
            }
            self.vaults.with(u.id, &mut |v, dir| {
                let mut used = Vec::new();
                {
                    let index = EntryIndex::new(v);
                    let ctx = full(v, dir, now, meter, &index);
                    for (i, p) in given.iter().enumerate().filter(|(_, p)| p.at == at) {
                        if let Some(m) = live(v, p.id).and_then(|e| give(&u.vid, e, p, &ctx)) {
                            out.push((i, m));
                            used.push(p.id);
                        }
                    }
                }
                for id in &used {
                    site::record_use(v, *id, &u.names, now);
                }
                if used.is_empty() {
                    Changed::Nothing
                } else {
                    Changed::View
                }
            });
        }
        out.sort_by_key(|m| m.0);
        out.into_iter().map(|m| m.1).collect()
    }

    /// INT-02.21: `logins.get`.
    fn get(&self, r: &Request<'_>, o: &Options) -> Result<Map, u8> {
        let uses = self.usable(r, o)?;
        let ids = read_ids(r.content)?;
        let t = Target::read(r.content, o, true)?;
        let meter = Cell::new(COPY_BUDGET);
        let (given, asked) = self.decide(r, &uses, &ids, &t, o, false, &meter)?;
        let extra = o.extra_fields;
        let list = self.give(&uses, &given, &meter, &|vid, e, p, ctx| {
            let mut m = Map::new();
            m.insert("vault".into(), vid.into());
            m.insert("id".into(), site::entry_id(e.uuid).into());
            for (key, field) in [
                ("title", "Title"),
                ("username", "UserName"),
                ("password", "Password"),
            ] {
                m.insert(key.into(), resolved(e, field, ctx).into());
            }
            if let Some(code) = larsal_core::totp::code_for(e, ctx.now) {
                m.insert("code".into(), code.expose().into());
            }
            m.insert("skip_submit".into(), p.flags.skip_submit.into());
            if is_expired(&e.times, Instant::from(ctx.now)) {
                m.insert("expired".into(), true.into());
            }
            if extra {
                let mut fields: Vec<(&str, String)> = e
                    .fields()
                    .filter_map(|(n, _)| Some((n.strip_prefix(KPH)?, resolved(e, n, ctx))))
                    .collect();
                fields.sort_by(|a, b| a.0.cmp(b.0));
                let fields: Vec<Value> = fields
                    .into_iter()
                    .map(|(n, value)| {
                        let mut f = Map::new();
                        f.insert("name".into(), n.into());
                        f.insert("value".into(), value.into());
                        Value::Object(f)
                    })
                    .collect();
                m.insert("fields".into(), Value::Array(fields));
            }
            Some(m)
        });
        if list.is_empty() {
            return Err(code::DENIED);
        }
        if !asked && o.notify {
            self.notice(r.browser, &t.p);
        }
        Ok(entries(list.into_iter()))
    }

    /// INT-02.23: `code.get`.
    fn code(&self, r: &Request<'_>, o: &Options) -> Result<Map, u8> {
        let uses = self.usable(r, o)?;
        let vault = text(r.content, "vault").ok_or(code::BAD_ID)?;
        let id = text(r.content, "id")
            .and_then(site::read_entry_id)
            .ok_or(code::BAD_ID)?;
        let ids = [(vault.to_owned(), id)];
        let t = Target::read(r.content, o, false)?;
        let meter = Cell::new(COPY_BUDGET);
        // No valid one-time settings: error 15, before any prompt.
        let kept = self.picks(&uses, &ids, &t, o, true, &meter);
        let first = kept.first().ok_or(code::BAD_ID)?;
        let mut valid = false;
        if let Some(u) = uses.get(first.at) {
            self.vaults.with(u.id, &mut |v, _| {
                valid = live(v, id).is_some_and(has_code);
                Changed::Nothing
            });
        }
        if !valid {
            return Err(code::NONE);
        }
        let (given, asked) = self.decide(r, &uses, &ids, &t, o, true, &meter)?;
        let list = self.give(&uses, &given, &meter, &|_, e, _, ctx| {
            let s = larsal_core::totp::settings(e)?;
            let mut m = Map::new();
            m.insert("code".into(), s.code(ctx.now)?.expose().into());
            m.insert("period".into(), s.period.into());
            m.insert("remaining".into(), s.seconds_left(ctx.now)?.into());
            Some(m)
        });
        let reply = list.into_iter().next().ok_or(code::NONE)?;
        if !asked && o.notify {
            self.notice(r.browser, &t.p);
        }
        Ok(reply)
    }

    /// INT-02.22 (R02-1): `logins.search`, one plain term without letter
    /// case in the title, the user name and the main URL's host.
    fn search(&self, r: &Request<'_>, o: &Options) -> Result<Map, u8> {
        let uses = self.usable(r, o)?;
        let term = text(r.content, "text")
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        let t = Target::read(r.content, o, true).ok();
        let now = self.vaults.now();
        let meter = Cell::new(COPY_BUDGET);
        let mut found: Vec<Map> = Vec::new();
        for u in &uses {
            if term.is_empty() || found.len() >= MAX_SEARCH {
                break;
            }
            self.vaults.with(u.id, &mut |v, dir| {
                let index = EntryIndex::new(v);
                let ctx = full(v, dir, now, &meter, &index);
                let shown = display(v, dir, now, &meter, &index);
                for (e, g, flags) in visible(v, &u.names) {
                    if found.len() >= MAX_SEARCH {
                        break;
                    }
                    if (!o.allow_expired && is_expired(&e.times, Instant::from(now)))
                        || !matches(v, e, &term)
                    {
                        continue;
                    }
                    let state = t
                        .as_ref()
                        .and_then(|t| {
                            fit(t, e, flags, &ctx, o).map(|(_, s)| access(s, t, false, o))
                        })
                        .unwrap_or(State::Ask);
                    found.push(summary(&u.vid, e, g, flags, &shown, state, None));
                }
                Changed::Nothing
            });
        }
        Ok(entries(found.into_iter()))
    }

    /// A vault's name for a dialog: its own name, else its file name.
    fn display_name(&self, id: u64) -> String {
        let file = self
            .vaults
            .list()
            .into_iter()
            .find(|v| v.id == id)
            .map(|v| v.name)
            .unwrap_or_default();
        let mut name = file.clone();
        self.vaults.with(id, &mut |v, _| {
            if !v.meta.name.is_empty() {
                name.clone_from(&v.meta.name);
            }
            Changed::Nothing
        });
        name
    }

    /// The usable vault a request names by `vault` (INT-02.26; one that is
    /// not usable: error 18, F-1067), else the shown one when usable, else
    /// the first usable one.
    fn chosen<'u>(&self, uses: &'u [Use], r: &Map) -> Result<&'u Use, u8> {
        let shown = self
            .vaults
            .list()
            .into_iter()
            .find(|v| v.shown)
            .map(|v| v.id);
        // F-1067: a `vault` that names no vault the site may use is
        // INT-01.40 row 18; only a missing `vault` takes the shown one.
        if let Some(vid) = text(r, "vault") {
            return uses.iter().find(|u| u.vid == vid).ok_or(code::BAD_ID);
        }
        uses.iter()
            .find(|u| Some(u.id) == shown)
            .or_else(|| uses.first())
            .ok_or(code::NOT_PROVEN)
    }

    /// INT-02.27: the vault picker over `uses`; the index of the vault
    /// chosen. Cancel: error 1; the time, a lock or a closed session: 6.
    fn pick(&self, r: &Request<'_>, uses: &[Use]) -> Result<usize, u8> {
        let _wait = r.session.wait().ok_or(code::BUSY)?;
        let shown = self
            .vaults
            .list()
            .into_iter()
            .find(|v| v.shown)
            .map(|v| v.id);
        let mut make = || {
            let rows: Vec<(u64, String)> = uses
                .iter()
                .filter(|u| self.unlocked(u.id))
                .map(|u| (u.id, self.display_name(u.id)))
                .collect();
            let first = rows
                .iter()
                .find(|row| Some(row.0) == shown)
                .or_else(|| rows.first())
                .map(|row| row.0)?;
            Some(Question::Pick(VaultPick {
                vault: first,
                title: "Save the sign-in in which vault?".into(),
                vaults: rows,
            }))
        };
        let ids: Vec<u64> = uses.iter().map(|u| u.id).collect();
        let outcome = self.prompts.ask(
            Some(PROMPT_TIME),
            &|| r.session.ended(),
            &|| ids.iter().any(|id| !self.unlocked(*id)),
            &mut make,
        );
        match outcome {
            Outcome::Answered(Answer::Vault(id)) => uses
                .iter()
                .position(|u| u.id == id && self.unlocked(id))
                .ok_or(code::DENIED),
            Outcome::Answered(Answer::Deny { .. }) => Err(code::LOCKED),
            Outcome::Busy => Err(code::BUSY),
            _ => Err(code::DENIED),
        }
    }

    /// INT-02.24: `logins.save`. No Larsal dialog but the vault picker.
    fn save(&self, r: &Request<'_>, o: &Options) -> Result<Map, u8> {
        let uses = self.usable(r, o)?;
        let t = Target::page(r.content, o)?;
        let user = text(r.content, "username").unwrap_or_default();
        let pass = secret(r, "password");
        let title = text(r.content, "title");
        sizes(user, pass, title)?;
        let now = self.vaults.now();
        let mut refused = false;
        for u in &uses {
            self.vaults.with(u.id, &mut |v, _| {
                refused |= refuses(v, now, user, pass);
                Changed::Nothing
            });
        }
        if refused {
            return Err(code::PLACEHOLDER);
        }
        let at = if o.search_all && uses.len() > 1 {
            self.pick(r, &uses)?
        } else {
            0
        };
        let u = uses.get(at).ok_or(code::LOCKED)?;
        let asked_group = text(r.content, "group").and_then(site::read_entry_id);
        let url = t.page.saved_url();
        let title = title
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .unwrap_or(t.p.as_str());
        let mut made: Result<Uuid, u8> = Err(code::LOCKED);
        self.vaults.with(u.id, &mut |v, _| {
            if refuses(v, now, user, pass) {
                made = Err(code::PLACEHOLDER);
                return Changed::Nothing;
            }
            let (group, new_group) =
                match asked_group.filter(|g| larsal_core::recycle::can_create_in(v, *g)) {
                    Some(g) => (g, false),
                    None => match default_group(v, now) {
                        Ok(g) => g,
                        Err(e) => {
                            made = Err(e);
                            return Changed::Nothing;
                        }
                    },
                };
            made = add_sign_in(
                v,
                group,
                now,
                [("Title", title), ("UserName", user), ("URL", url.as_str())],
                pass,
            );
            if made.is_ok() || new_group {
                Changed::Data
            } else {
                Changed::Nothing
            }
        });
        let id = made?;
        if o.icons && r.content.get("icon").and_then(Value::as_bool) == Some(true) {
            self.vaults.fetch_icon(u.id, id);
        }
        let mut entry = Map::new();
        entry.insert("vault".into(), u.vid.as_str().into());
        entry.insert("id".into(), site::entry_id(id).into());
        let mut reply = Map::new();
        reply.insert("entry".into(), Value::Object(entry));
        Ok(reply)
    }

    /// INT-02.25: the entry `logins.update` changes, read on the vault as it
    /// is now: the entry kept for this page, then the entry its password
    /// reference leads to. Error 18 for either.
    fn holder(
        &self,
        uses: &[Use],
        ids: &[(String, Uuid)],
        t: &Target,
        o: &Options,
        meter: &Cell<usize>,
    ) -> Result<(usize, Uuid), u8> {
        let kept = self.picks(uses, ids, t, o, true, meter);
        let pick = kept.first().ok_or(code::BAD_ID)?;
        let u = uses.get(pick.at).ok_or(code::BAD_ID)?;
        let mut holder = Err(code::BAD_ID);
        self.vaults.with(u.id, &mut |v, _| {
            holder = follow(v, pick.id);
            Changed::Nothing
        });
        holder.map(|h| (pick.at, h))
    }

    /// INT-02.25: `logins.update`.
    fn update(&self, r: &Request<'_>, o: &Options) -> Result<Map, u8> {
        let uses = self.usable(r, o)?;
        let vault = text(r.content, "vault").ok_or(code::BAD_ID)?;
        let id = text(r.content, "id")
            .and_then(site::read_entry_id)
            .ok_or(code::BAD_ID)?;
        let ids = [(vault.to_owned(), id)];
        let t = Target::page(r.content, o)?;
        let user = text(r.content, "username").unwrap_or_default();
        let pass = secret(r, "password");
        sizes(user, pass, None)?;
        let meter = Cell::new(COPY_BUDGET);
        let (at, holder) = self.holder(&uses, &ids, &t, o, &meter)?;
        let u = uses.get(at).ok_or(code::BAD_ID)?;
        let now = self.vaults.now();
        let mut found: Result<(bool, Option<String>), u8> = Err(code::BAD_ID);
        self.vaults.with(u.id, &mut |v, dir| {
            found = if refuses(v, now, user, pass) {
                Err(code::PLACEHOLDER)
            } else {
                let index = EntryIndex::new(v);
                let ctx = display(v, dir, now, &meter, &index);
                let title = live(v, id).and_then(|e| shown(e, "Title", &ctx));
                live(v, holder)
                    .ok_or(code::BAD_ID)
                    .map(|e| (differs(e, user, pass), title))
            };
            Changed::Nothing
        });
        let (differs, title) = found?;
        if !differs {
            let mut reply = Map::new();
            reply.insert("updated".into(), false.into());
            return Ok(reply);
        }
        if !o.update_silently {
            let _wait = r.session.wait().ok_or(code::BUSY)?;
            let shown_title = title.as_deref().unwrap_or(MASK);
            let words = format!(
                "Update the sign-in \u{201C}{shown_title}\u{201D} for {} with what {} sent?",
                t.p, r.browser
            );
            let mut make = || {
                Some(Question::Update(Ask {
                    vault: u.id,
                    text: words.clone(),
                    hidden: title.is_none(),
                }))
            };
            let outcome = self.prompts.ask(
                Some(PROMPT_TIME),
                &|| r.session.ended(),
                &|| !self.unlocked(u.id),
                &mut make,
            );
            match outcome {
                Outcome::Answered(Answer::Yes) => {}
                Outcome::Busy => return Err(code::BUSY),
                _ => return Err(code::DENIED),
            }
        }
        // The vault as it is now: the entry is still kept, and the reference
        // still leads where it did.
        let (at, holder) = self.holder(&uses, &ids, &t, o, &meter)?;
        let u = uses.get(at).ok_or(code::BAD_ID)?;
        let mut done: Result<bool, u8> = Err(code::BAD_ID);
        self.vaults.with(u.id, &mut |v, _| {
            let protect = v.meta.memory_protection.for_field("Password");
            done = larsal_core::edit::edit_entry(v, holder, now, |e| {
                e.set_field(
                    "Password".into(),
                    Field {
                        value: SecretString::from(pass),
                        protected: protect || e.field("Password").is_some_and(|f| f.protected),
                    },
                );
                if !larsal_core::edit::holds_reference(e.value("UserName")) {
                    let protected = e.field("UserName").is_some_and(|f| f.protected);
                    e.set_field(
                        "UserName".into(),
                        Field {
                            value: SecretString::from(user),
                            protected,
                        },
                    );
                }
            })
            .map_err(|_| code::BAD_ID);
            if done.is_ok() {
                Changed::Data
            } else {
                Changed::Nothing
            }
        });
        done?;
        let mut reply = Map::new();
        reply.insert("updated".into(), true.into());
        Ok(reply)
    }

    /// INT-02.26: `groups.list`, the tree without the recycle bin.
    fn groups(&self, r: &Request<'_>, o: &Options) -> Result<Map, u8> {
        let uses = self.usable(r, o)?;
        let u = self.chosen(&uses, r.content)?;
        let mut tree = Value::Null;
        self.vaults.with(u.id, &mut |v, _| {
            tree = group_tree(&v.root, larsal_core::recycle::bin_id(v));
            Changed::Nothing
        });
        let mut reply = Map::new();
        reply.insert("groups".into(), Value::Array(vec![tree]));
        Ok(reply)
    }

    /// INT-02.26: `groups.create` with `path` (INT-04.24's path rules).
    fn create(&self, r: &Request<'_>, o: &Options) -> Result<Map, u8> {
        let uses = self.usable(r, o)?;
        let u = self.chosen(&uses, r.content)?;
        let path = text(r.content, "path").ok_or(code::BAD_ID)?;
        let names = path_names(path).ok_or(code::BAD_ID)?;
        let found = |me: &Self| {
            let mut out = None;
            me.vaults.with(u.id, &mut |v, _| {
                out = find_path(v, &names).ok().map(|g| group_reply(v, g));
                Changed::Nothing
            });
            out
        };
        if let Some(reply) = found(self) {
            return Ok(reply);
        }
        // INT-01.40 row 17: a level past LD-106's limit cannot be made; no
        // question for it.
        if names.len() > larsal_core::edit::MAX_GROUP_LEVEL {
            return Err(code::NOT_MADE);
        }
        let _wait = r.session.wait().ok_or(code::BUSY)?;
        let words = format!(
            "{} wants to make the group \u{201C}{}\u{201D} in \u{201C}{}\u{201D}.",
            r.browser,
            shown_path(path),
            self.display_name(u.id)
        );
        let mut make = || {
            found(self).is_none().then(|| {
                Question::Group(Ask {
                    vault: u.id,
                    text: words.clone(),
                    hidden: false,
                })
            })
        };
        let outcome = self.prompts.ask(
            Some(PROMPT_TIME),
            &|| r.session.ended(),
            &|| !self.unlocked(u.id),
            &mut make,
        );
        match outcome {
            Outcome::Answered(Answer::Yes) => {}
            Outcome::NotNeeded => return found(self).ok_or(code::DENIED),
            Outcome::Busy => return Err(code::BUSY),
            _ => return Err(code::DENIED),
        }
        let now = self.vaults.now();
        // F-1061: a vault that locked after Create answers 1, as
        // `logins.save` does (INT-02.26); a making that fails gives its own.
        let mut made: Result<Map, u8> = Err(code::LOCKED);
        self.vaults.with(u.id, &mut |v, _| {
            let (made_any, result) = make_path(v, &names, now);
            made = result.map(|g| group_reply(v, g));
            if made_any {
                Changed::Data
            } else {
                Changed::Nothing
            }
        });
        made
    }

    /// INT-02.9: `logins.recent`.
    fn recent(&self, r: &Request<'_>, o: &Options) -> Result<Map, u8> {
        let uses = self.usable(r, o)?;
        let now = self.vaults.now();
        let meter = Cell::new(COPY_BUDGET);
        let mut found: Vec<(String, Map)> = Vec::new();
        for u in &uses {
            self.vaults.with(u.id, &mut |v, dir| {
                let index = EntryIndex::new(v);
                let shown = display(v, dir, now, &meter, &index);
                for (e, g, flags) in visible(v, &u.names) {
                    if !o.allow_expired && is_expired(&e.times, Instant::from(now)) {
                        continue;
                    }
                    if let Some(at) = site::last_use(e, &u.names) {
                        found.push((at, summary(&u.vid, e, g, flags, &shown, State::Ask, None)));
                    }
                }
                Changed::Nothing
            });
        }
        found.sort_by(|a, b| b.0.cmp(&a.0));
        found.truncate(MAX_RECENT);
        Ok(entries(found.into_iter().map(|f| f.1)))
    }
}

/// A secret field of the request (LD-308 (6)), empty when absent; borrowed,
/// never copied out of its wiping type.
fn secret<'a>(r: &'a Request<'_>, key: &str) -> &'a str {
    r.secrets.get(key).map_or("", SecretString::expose)
}

/// INT-02.24's limits: error 43.
fn sizes(user: &str, pass: &str, title: Option<&str>) -> Result<(), u8> {
    if user.len() > MAX_SECRET
        || pass.len() > MAX_SECRET
        || title.is_some_and(|t| t.chars().count() > MAX_TITLE)
    {
        Err(code::TOO_LARGE)
    } else {
        Ok(())
    }
}

/// MOD-08.28's test (D-08-5) in vault `v` for the user name and the
/// password: error 34 when either is refused.
fn refuses(v: &Vault, now: Time, user: &str, pass: &str) -> bool {
    refs::browser_refuses(v, user, now) || refs::browser_refuses(v, pass, now)
}

/// INT-02.25: neither the user name nor the password differs. A user name
/// that is a reference stays, so it never differs.
fn differs(e: &Entry, user: &str, pass: &str) -> bool {
    let name = e.value("UserName");
    e.value("Password") != pass || (!larsal_core::edit::holds_reference(name) && name != user)
}

/// INT-02.25: from entry `start`, the entry its password reference leads
/// to, at most [`MAX_STEPS`] steps. A reference Larsal cannot follow (a
/// missing target, one in the recycle bin, a loop, any form but
/// `{REF:P@I:‹id›}` as the whole value): error 18.
fn follow(v: &Vault, start: Uuid) -> Result<Uuid, u8> {
    let mut at = start;
    for step in 0..=MAX_STEPS {
        if larsal_core::recycle::entry_in_bin(v, at) {
            return Err(code::BAD_ID);
        }
        let e = live(v, at).ok_or(code::BAD_ID)?;
        let password = e.value("Password");
        if !larsal_core::edit::holds_reference(password) {
            return Ok(at);
        }
        if step == MAX_STEPS {
            break;
        }
        at = password_reference(password).ok_or(code::BAD_ID)?;
    }
    Err(code::BAD_ID)
}

/// `{REF:P@I:‹32 hex digits›}` as the whole value (MOD-08.13: any letter
/// case), and the id it names.
fn password_reference(value: &str) -> Option<Uuid> {
    let head = value.get(..9)?;
    if !head.eq_ignore_ascii_case("{REF:P@I:") {
        return None;
    }
    let hex = value.get(9..)?.strip_suffix('}')?;
    site::read_entry_id(&hex.to_ascii_lowercase())
}

/// INT-02.26: the first group named "Browser Sign-ins" in tree order outside
/// the recycle bin, else a new one under the root with icon 1, made without
/// a question; and whether it was made.
fn default_group(v: &mut Vault, now: Time) -> Result<(Uuid, bool), u8> {
    let bin = larsal_core::recycle::bin_id(v);
    let mut stack = vec![&v.root];
    while let Some(g) = stack.pop() {
        if Some(g.uuid) == bin {
            continue;
        }
        if g.name == SIGN_INS {
            return Ok((g.uuid, false));
        }
        stack.extend(g.groups.iter().rev());
    }
    let mut g = larsal_core::edit::new_group(v).map_err(|_| code::DENIED)?;
    g.name = SIGN_INS.into();
    g.icon = Icon::Standard(1);
    let root = v.root.uuid;
    larsal_core::edit::add_group(v, root, g, now)
        .map(|id| (id, true))
        .map_err(|_| code::DENIED)
}

/// INT-02.24: the new entry in `group`: the given fields, the password,
/// icon 1, everything else as a new entry (MOD-01). The password goes from
/// its secret straight into the entry's wiping field.
fn add_sign_in(
    v: &mut Vault,
    group: Uuid,
    now: Time,
    fields: [(&str, &str); 3],
    pass: &str,
) -> Result<Uuid, u8> {
    let mut e = larsal_core::edit::new_entry(v, group, false).map_err(|_| code::DENIED)?;
    let protect = v.meta.memory_protection.clone();
    for (name, value) in fields {
        e.set_field(
            name.into(),
            Field {
                value: SecretString::from(value),
                protected: protect.for_field(name),
            },
        );
    }
    e.set_field(
        "Password".into(),
        Field {
            value: SecretString::from(pass),
            protected: protect.for_field("Password"),
        },
    );
    e.icon = Icon::Standard(1);
    larsal_core::edit::add_entry(v, group, e, now).map_err(|e| match e {
        larsal_core::Error::FieldTooLarge => code::TOO_LARGE,
        _ => code::DENIED,
    })
}

/// INT-02.26: a group and its children in stored order, without the
/// recycle bin. ponytail: recursive; a vault's groups nest as deep as its
/// reader allows (MOD-02's depth limit).
fn group_tree(g: &Group, bin: Option<Uuid>) -> Value {
    let mut m = Map::new();
    m.insert("id".into(), site::entry_id(g.uuid).into());
    m.insert("name".into(), g.name.as_str().into());
    let children = g
        .groups
        .iter()
        .filter(|c| Some(c.uuid) != bin)
        .map(|c| group_tree(c, bin))
        .collect();
    m.insert("children".into(), Value::Array(children));
    Value::Object(m)
}

/// F-1066: MI02-08 shows the path a client sent with each control
/// character, line or paragraph separator and bidi formatting character
/// written as `\u{…}`, so a sent line break or direction override cannot
/// shape the question; every other character as sent.
fn shown_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for c in path.chars() {
        if c.is_control()
            || matches!(
                c,
                '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
                    | '\u{2028}' | '\u{2029}'
            )
        {
            out.push_str(&format!("\\u{{{:X}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// INT-04.24's path rules: relative to the root, `/` between levels, a
/// leading or trailing `/` optional, names exact. An empty level names
/// nothing (`None`).
fn path_names(path: &str) -> Option<Vec<&str>> {
    let path = path.strip_prefix('/').unwrap_or(path);
    let path = path.strip_suffix('/').unwrap_or(path);
    if path.is_empty() {
        return Some(Vec::new());
    }
    let names: Vec<&str> = path.split('/').collect();
    names.iter().all(|n| !n.is_empty()).then_some(names)
}

/// The group `names` leads to from the root, the first match at each level
/// in stored order, outside the recycle bin; else the deepest group found
/// and how many levels it covers.
fn find_path(v: &Vault, names: &[&str]) -> Result<Uuid, (Uuid, usize)> {
    let bin = larsal_core::recycle::bin_id(v);
    let mut g = &v.root;
    for (i, name) in names.iter().enumerate() {
        match g
            .groups
            .iter()
            .find(|c| c.name == *name && Some(c.uuid) != bin)
        {
            Some(c) => g = c,
            None => return Err((g.uuid, i)),
        }
    }
    Ok(g.uuid)
}

/// INT-02.26's Create: every missing level of `names`, each with a new
/// random id and `BrowserHideEntry` = `false`; whether any was made, and
/// the last level. A level that cannot be made: the levels made here go
/// again, the vault is as it was, error 17 (INT-01.40).
fn make_path(v: &mut Vault, names: &[&str], now: Time) -> (bool, Result<Uuid, u8>) {
    let (mut parent, have) = match find_path(v, names) {
        Ok(g) => return (false, Ok(g)),
        Err(found) => found,
    };
    let (top, mut first) = (parent, None);
    for name in names.iter().skip(have) {
        let Ok(mut g) = larsal_core::edit::new_group(v) else {
            return unmake(v, top, first);
        };
        g.name = (*name).to_owned();
        g.custom_data.items.push(larsal_model::CustomDataItem {
            key: HIDE.into(),
            value: SecretString::from("false"),
            last_modified: Some(now),
            unknown: Vec::new(),
        });
        match larsal_core::edit::add_group(v, parent, g, now) {
            Ok(id) => {
                parent = id;
                first.get_or_insert(id);
            }
            Err(_) => return unmake(v, top, first),
        }
    }
    (first.is_some(), Ok(parent))
}

/// [`make_path`]'s failure: group `first`, the first level it made under
/// `top`, goes with every level below it.
fn unmake(v: &mut Vault, top: Uuid, first: Option<Uuid>) -> (bool, Result<Uuid, u8>) {
    let mut stack = vec![&mut v.root];
    while let Some(g) = stack.pop() {
        if g.uuid == top {
            g.groups.retain(|c| Some(c.uuid) != first);
            break;
        }
        stack.extend(g.groups.iter_mut());
    }
    (false, Err(code::NOT_MADE))
}

/// `{"group":{"id","name"}}` for group `id` of `v`.
fn group_reply(v: &Vault, id: Uuid) -> Map {
    let mut stack = vec![&v.root];
    let mut name = String::new();
    while let Some(g) = stack.pop() {
        if g.uuid == id {
            name.clone_from(&g.name);
            break;
        }
        stack.extend(g.groups.iter());
    }
    let mut group = Map::new();
    group.insert("id".into(), site::entry_id(id).into());
    group.insert("name".into(), name.into());
    let mut reply = Map::new();
    reply.insert("group".into(), Value::Object(group));
    reply
}

/// The host of an entry URL, with or without its scheme.
fn web_host(u: &str) -> Option<String> {
    url_host(u).or_else(|| url_host(&format!("https://{u}")))
}

/// R02-1: `term` (lower case, not empty) is part of the title, the user
/// name or the main URL's host. Protected fields (as [`shown`] hides them)
/// and values holding a placeholder are never searched.
fn matches(v: &Vault, e: &Entry, term: &str) -> bool {
    let plain = |name: &str| {
        e.field(name)
            .filter(|f| !protected(Some(v), name, f) && !f.value.expose().contains('{'))
            .map(|f| f.value.expose())
    };
    let host = plain("URL").and_then(web_host);
    ["Title", "UserName"]
        .into_iter()
        .filter_map(plain)
        .any(|t| t.to_lowercase().contains(term))
        || host.is_some_and(|h| h.contains(term))
}

/// INT-02.4: the request's name when valid and free, else "‹browser› on
/// ‹computer›", else "‹browser› 2", "‹browser› 3" … the first free one.
fn default_name(
    suggested: Option<&str>,
    browser: &str,
    computer: &str,
    taken: &dyn Fn(&str) -> bool,
) -> String {
    let free = |n: &str| site::valid_name(n).filter(|n| !taken(n)).map(str::to_owned);
    suggested
        .and_then(free)
        .or_else(|| free(&format!("{browser} on {computer}")))
        .or_else(|| (2..=1_000u32).find_map(|i| free(&format!("{browser} {i}"))))
        .unwrap_or_default()
}

fn entries(list: impl Iterator<Item = Map>) -> Map {
    let mut reply = Map::new();
    reply.insert(
        "entries".into(),
        Value::Array(list.map(Value::Object).collect()),
    );
    reply
}

impl SharedHandler for VaultSide {
    fn handle(&self, r: &Request<'_>) -> Result<Map, u8> {
        let o = self.vaults.options();
        match r.kind {
            "status" => Ok(self.status(r)),
            "connect" => self.connect(r),
            "check" => self.check(r),
            "unlock" => self.unlock(r, &o),
            "lock" => self.lock(r, &o),
            "disconnect" => self.disconnect(r, &o),
            "logins.find" => self.find(r, &o),
            "logins.get" => self.get(r, &o),
            "code.get" => self.code(r, &o),
            "logins.search" => self.search(r, &o),
            "logins.recent" => self.recent(r, &o),
            "logins.save" => self.save(r, &o),
            "logins.update" => self.update(r, &o),
            "groups.list" => self.groups(r, &o),
            "groups.create" => self.create(r, &o),
            "passkey.create" => self.passkey_create(r, &o),
            "passkey.get" => self.passkey_get(r, &o),
            // Later stories (INT-01.34 to INT-01.36): the association check
            // first, then "unknown".
            _ => {
                self.usable(r, &o)?;
                Err(code::UNKNOWN)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn groups(g: &Group) -> usize {
        g.groups.iter().map(|c| groups(c).saturating_add(1)).sum()
    }

    /// F-03 (INT-01.40 row 17): a level Create cannot make (past LD-106's
    /// limit) takes back every level this Create made, and answers 17; the
    /// vault is as it was.
    #[test]
    fn f_03_int01_40_make_path_takes_back_its_levels_and_answers_17() {
        let now = Time::from_unix(1_793_178_720).unwrap();
        let mut v = Vault::new(Group::new(Uuid([0x80; 16]), "V".into(), now), now);
        let web = Group::new(Uuid([0x81; 16]), "Web".into(), now);
        let root = v.root.uuid;
        larsal_core::edit::add_group(&mut v, root, web, now).unwrap();
        let mut names = vec!["Web"];
        names.extend(std::iter::repeat_n("L", larsal_core::edit::MAX_GROUP_LEVEL));
        assert_eq!(make_path(&mut v, &names, now), (false, Err(17)));
        assert_eq!(groups(&v.root), 1, "every level made here is gone");
        assert_eq!(v.root.groups[0].groups.len(), 0);
        // One level less fits: made, the last one returned.
        names.pop();
        let (made, last) = make_path(&mut v, &names, now);
        assert!(made && last.is_ok());
        assert_eq!(groups(&v.root), larsal_core::edit::MAX_GROUP_LEVEL);
    }
}

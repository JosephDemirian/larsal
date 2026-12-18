//! Passkeys on the vault side (story E7-S5, INT-04): `passkey.create`
//! (registration, INT-04.19) and `passkey.get` (authentication, INT-04.40).
//!
//! Every request is checked before any prompt; its prompts (the exclude
//! notice, the vault picker, the overwrite and group questions and the
//! verify panel) show in one turn of the dialog line with one time limit
//! (INT-04.18, INT-04.29). The user is verified in Rust (INT-04.56): only
//! [`VaultSide::verify_user`] makes a [`Pass`], for one vault, and the store
//! or the signature takes it by value. INT-04.57's checks again and the
//! store or the signature run inside one hold of the vault
//! ([`Vaults::with_verify`]), so nothing can change the vault between them.

use super::{
    Changed, Options, Request, Target, Use, VaultSide, Verified, code, default_group, fit, live,
    text, visible,
};
use crate::matching::Page;
use crate::prompts::{Answer, Ask, Outcome, Question, Turn, VaultPick, Verify};
use crate::psl::domain_of;
use crate::site;
use larsal_core::refs::{COPY_BUDGET, EntryIndex};
use larsal_crypto::base64::{self, Form};
use larsal_crypto::secret::SecretString;
use larsal_crypto::sign::{PasskeyAlg, PasskeyKey};
use larsal_model::json::{Map, Value};
use larsal_model::{Entry, Field, Group, Icon, Time, Uuid, Vault};
use std::cell::Cell;
use std::time::Duration;

/// The passkey fields (INT-04, Inputs and outputs).
pub(crate) const RP: &str = "KPEX_PASSKEY_RELYING_PARTY";
const USER: &str = "KPEX_PASSKEY_USERNAME";
const CRED: &str = "KPEX_PASSKEY_CREDENTIAL_ID";
const HANDLE: &str = "KPEX_PASSKEY_USER_HANDLE";
const KEY: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
const BE: &str = "KPEX_PASSKEY_FLAG_BE";
const BS: &str = "KPEX_PASSKEY_FLAG_BS";
const GENERATED: &str = "KPEX_PASSKEY_GENERATED_USER_ID";
/// The prefix of INT-04.2.
const PREFIX: &str = "KPEX_PASSKEY";
/// The passkey user name other apps write (INT-04.4), stored encoded
/// (AGENTS rule 1).
const FOREIGN_USER: [u8; 21] = [
    0x4B, 0x50, 0x58, 0x43, 0x5F, 0x50, 0x41, 0x53, 0x53, 0x4B, 0x45, 0x59, 0x5F, 0x55, 0x53, 0x45,
    0x52, 0x4E, 0x41, 0x4D, 0x45,
];
/// INT-04.24's default group for a new passkey entry.
const PASSKEYS: &str = "Browser Passkeys";
/// INT-02.26's default group for new logins.
const SIGN_INS: &str = "Browser Sign-ins";
/// INT-04.34: Larsal's own AAGUID, 758d4080-a283-44ba-bc65-8d039d852732.
const AAGUID: [u8; 16] = [
    0x75, 0x8D, 0x40, 0x80, 0xA2, 0x83, 0x44, 0xBA, 0xBC, 0x65, 0x8D, 0x03, 0x9D, 0x85, 0x27, 0x32,
];
/// The new entry's icon (INT-04.7, MOD-06).
const ICON: i32 = 13;
/// M06-05 and M06-06 (APP-06).
const M06_05: &str = "Enter the password for this vault.";
const M06_06: &str = "Wrong password, key file or security key. Check them and try again.";
/// MI04-02.
const MI04_02: &str = "A passkey for this site and account is already in your vault.";
/// MI04-19.
const MI04_19: &str = "Save the passkey in which vault?";

/// The codes inside `response` (INT-04.54).
mod pk {
    pub const EXCLUDED: u8 = 21;
    pub const CANCELLED: u8 = 22;
    pub const NO_VERIFY: u8 = 23;
    pub const EMPTY: u8 = 24;
    pub const BAD_URL: u8 = 25;
    pub const DOMAIN: u8 = 27;
    pub const RP: u8 = 28;
    pub const ALGORITHMS: u8 = 29;
    pub const ATTACHMENT: u8 = 30;
    pub const FAILED: u8 = 31;
    pub const CHALLENGE: u8 = 32;
    pub const USER_ID: u8 = 33;
}

/// How a passkey request ends without a credential: a bridge error reply
/// (boxed, INT-01.40) or a code inside `response` (INT-04.54).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Boxed(u8),
    Inside(u8),
}

use End::{Boxed, Inside};

/// INT-04.56's verification passed for one vault, in one request. Only
/// [`VaultSide::verify_user`] makes one, after Rust checked the typed
/// password; the store or the signature takes it by value, for that vault
/// only.
#[derive(Debug)]
struct Pass {
    vault: u64,
}

/// INT-04.2: an entry has a passkey when a string field's key starts with
/// the prefix; the foreign user-name field alone does not count.
pub(crate) fn has_passkey(e: &Entry) -> bool {
    e.fields().any(|(n, _)| n.starts_with(PREFIX))
}

/// INT-04.4: the credential id an entry answers with.
fn answer_id(e: &Entry) -> &str {
    e.field(GENERATED)
        .map_or_else(|| e.value(CRED), |f| f.value.expose())
}

/// INT-04.4: the passkey user name an entry answers with.
fn answer_user(e: &Entry) -> &str {
    let foreign = core::str::from_utf8(&FOREIGN_USER).unwrap_or("");
    e.field(foreign)
        .map_or_else(|| e.value(USER), |f| f.value.expose())
}

/// INT-04.41: `e` is a candidate for `rp_id`.
pub(crate) fn candidate(e: &Entry, rp_id: &str) -> bool {
    has_passkey(e) && e.value(RP) == rp_id
}

/// INT-04.5: a flag field is set when it holds exactly `1` or `true`.
fn flag_set(e: &Entry, name: &str) -> bool {
    matches!(e.value(name), "1" | "true")
}

/// INT-04.33: the authentication flags of `e`: UP and UV always (the
/// verification passed), BE and BS from the fields; `None` for BS without
/// BE (error 31).
fn sign_in_flags(e: &Entry) -> Option<u8> {
    match (flag_set(e, BE), flag_set(e, BS)) {
        (true, true) => Some(0x1D),
        (true, false) => Some(0x0D),
        (false, false) => Some(0x05),
        (false, true) => None,
    }
}

/// INT-04.9: the origin gate. The serialized origin (scheme, `://`, host,
/// optional `:port`, nothing after; scheme and host lower case) that starts
/// with `https://`, or with S-BRW-19 on a `file://` origin or a `localhost`
/// host; its host. Else error 25.
fn origin_host(origin: &str, localhost: bool) -> Result<String, End> {
    let bad = Boxed(pk::BAD_URL);
    let (scheme, rest) = origin.split_once("://").ok_or(bad)?;
    if scheme.is_empty() || scheme != scheme.to_ascii_lowercase() {
        return Err(bad);
    }
    if rest.contains(['/', '?', '#', '@', '\\']) || rest.chars().any(char::is_whitespace) {
        return Err(bad);
    }
    let host = match rest.rsplit_once(':') {
        Some((h, port)) if !rest.starts_with('[') || h.ends_with(']') => {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad);
            }
            h
        }
        _ => rest,
    };
    if host != host.to_lowercase() {
        return Err(bad);
    }
    let local = ["localhost", "localhost."].contains(&host)
        || host.ends_with(".localhost")
        || host.ends_with(".localhost.");
    if scheme == "https" || (localhost && (scheme == "file" || local)) {
        if host.is_empty() && scheme != "file" {
            return Err(bad);
        }
        Ok(host.to_owned())
    } else {
        Err(bad)
    }
}

/// INT-04.10: a valid domain: not empty, ASCII, no trailing `.`, no white
/// space and none of `^ # | / : < > ? @ [ ] \`, not an IP address.
fn valid_domain(h: &str) -> bool {
    !h.is_empty()
        && h.is_ascii()
        && !h.ends_with('.')
        && !h
            .chars()
            .any(|c| c.is_ascii_whitespace() || "^#|/:<>?@[]\\".contains(c))
        && h.parse::<std::net::Ipv4Addr>().is_err()
        && !h
            .rsplit('.')
            .next()
            .is_some_and(|last| !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()))
}

/// INT-02.20 (review R3-10): the RP ID that `logins.find`'s `rp_id` names
/// for the page host `p`, or `None` when the page may not use it
/// (INT-04.10, INT-04.11).
pub(super) fn page_rp_id(given: &str, p: &str) -> Option<String> {
    let h = effective_domain(p).ok()?;
    rp_id(Some(&Value::String(given.into())), &h).ok()
}

/// INT-04.2: the RP ID of an entry's passkey.
pub(super) fn rp_of(e: &Entry) -> &str {
    e.value(RP)
}

/// INT-04.10: the effective domain of the origin's host, else error 27.
fn effective_domain(host: &str) -> Result<String, End> {
    let h = host.to_ascii_lowercase();
    if valid_domain(&h) {
        Ok(h)
    } else {
        Err(Inside(pk::DOMAIN))
    }
}

/// PS(x) of INT-04.11: the public suffix of `x` (the default rule: an
/// unlisted last label is one).
fn public_suffix(x: &str) -> String {
    match domain_of(x) {
        Some(domain) => domain.split_once('.').map_or(domain, |(_, s)| s).to_owned(),
        None => x.to_owned(),
    }
}

/// INT-04.11: the RP ID of a request, from `given` (`rp.id` or `rpId`) and
/// the effective domain `h`. Larsal uses the lower-case ASCII form.
fn rp_id(given: Option<&Value>, h: &str) -> Result<String, End> {
    let bad = Inside(pk::RP);
    let r = match given {
        None | Some(Value::Null) => return Ok(h.to_owned()),
        Some(Value::String(r)) => r.to_ascii_lowercase(),
        Some(_) => return Err(bad),
    };
    if r.is_empty() {
        return Err(bad);
    }
    if r == h {
        return Ok(r);
    }
    let dot_r = format!(".{r}");
    if !valid_domain(&r) || !h.ends_with(&dot_r) {
        return Err(bad);
    }
    if public_suffix(&r) == r {
        return Err(bad);
    }
    let ps_h = public_suffix(h);
    if ps_h.is_empty() || ps_h.ends_with(&dot_r) || !r.ends_with(&format!(".{ps_h}")) {
        return Err(bad);
    }
    Ok(r)
}

/// INT-04.12: base64url text of at least 16 characters, else error 32.
fn challenge(pk: &Map) -> Result<&str, End> {
    text(pk, "challenge")
        .filter(|c| {
            c.chars().count() >= 16
                && c.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        .ok_or(Inside(pk::CHALLENGE))
}

/// INT-04.14: the key type, the first kept item; the default list
/// [-7, -257] when the list is missing or empty; error 29 when nothing is
/// kept.
fn algorithm(params: Option<&Value>) -> Result<PasskeyAlg, End> {
    let Some(list) = params.and_then(Value::as_array).filter(|l| !l.is_empty()) else {
        return Ok(PasskeyAlg::Es256);
    };
    list.iter()
        .filter_map(Value::as_object)
        .filter(|item| text(item, "type") == Some("public-key"))
        .find_map(|item| {
            item.get("alg")
                .and_then(Value::as_i64)
                .and_then(PasskeyAlg::from_cose)
        })
        .ok_or(Inside(pk::ALGORITHMS))
}

/// INT-04.16: the attachment the response names, else error 30.
fn attachment(selection: Option<&Map>) -> Result<&'static str, End> {
    match selection.and_then(|s| s.get("authenticatorAttachment")) {
        None | Some(Value::Null) => Ok("platform"),
        Some(Value::String(a)) => match a.as_str() {
            "" | "platform" => Ok("platform"),
            "cross-platform" => Ok("cross-platform"),
            _ => Err(Inside(pk::ATTACHMENT)),
        },
        Some(_) => Err(Inside(pk::ATTACHMENT)),
    }
}

/// INT-04.16: whether verification is wanted (`required`, `preferred` or
/// missing).
fn wanted(user_verification: Option<&Value>) -> bool {
    match user_verification {
        None | Some(Value::Null) => true,
        Some(v) => matches!(v.as_str(), Some("required" | "preferred")),
    }
}

/// INT-04.17: the client extension results.
fn extension_results(extensions: Option<&Value>) -> Map {
    let mut out = Map::new();
    let cred_props = extensions
        .and_then(Value::as_object)
        .and_then(|e| e.get("credProps"))
        .and_then(Value::as_bool)
        == Some(true);
    if cred_props {
        let mut rk = Map::new();
        rk.insert("rk".into(), true.into());
        out.insert("credProps".into(), Value::Object(rk));
    }
    out
}

/// INT-04.18: the request's one time limit: `timeout` in whole seconds; a
/// missing value or one of 0 or less is 300 seconds (120 when verification
/// is not wanted); then held between 30 and 600 seconds.
fn time_limit(timeout: Option<&Value>, wanted: bool) -> Duration {
    let ms = match timeout {
        Some(Value::Number(n)) => n.to_string().parse::<f64>().ok(),
        _ => None,
    }
    .filter(|t| t.is_finite() && *t > 0.0);
    let secs = match ms {
        // A float to whole seconds: the clamp below bounds it.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Some(ms) => (ms / 1000.0).floor().min(1e6) as u64,
        None if wanted => 300,
        None => 120,
    };
    Duration::from_secs(secs.clamp(30, 600))
}

/// INT-04.30.
fn client_data(kind: &str, challenge: &str, origin: &str) -> String {
    format!(
        r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{origin}","crossOrigin":false}}"#
    )
}

/// INT-04.31.
fn rp_hash(rp_id: &str) -> Vec<u8> {
    larsal_crypto::hash::sha256(&[rp_id.as_bytes()])
        .expose()
        .to_vec()
}

/// INT-04.37: the attestation object of `auth`.
fn attestation(auth: &[u8]) -> Vec<u8> {
    let mut out = vec![
        0xA3, 0x63, 0x66, 0x6D, 0x74, 0x64, 0x6E, 0x6F, 0x6E, 0x65, 0x67, 0x61, 0x74, 0x74, 0x53,
        0x74, 0x6D, 0x74, 0xA0, 0x68, 0x61, 0x75, 0x74, 0x68, 0x44, 0x61, 0x74, 0x61,
    ];
    match (u8::try_from(auth.len()), u16::try_from(auth.len())) {
        (Ok(n), _) if n < 24 => out.push(0x40 | n),
        (Ok(n), _) => out.extend([0x58, n]),
        (_, Ok(n)) => out.extend([0x59].into_iter().chain(n.to_be_bytes())),
        _ => {}
    }
    out.extend_from_slice(auth);
    out
}

fn b64(bytes: &[u8]) -> Value {
    base64::encode(Form::Url, bytes).into()
}

/// `{"response": value}`.
fn reply(value: Value) -> Map {
    let mut m = Map::new();
    m.insert("response".into(), value);
    m
}

/// A request's end as the handler answers it.
fn answer(result: Result<Map, End>) -> Result<Map, u8> {
    match result {
        Ok(credential) => Ok(reply(Value::Object(credential))),
        Err(Boxed(c)) => Err(c),
        Err(Inside(c)) => {
            let mut e = Map::new();
            e.insert("errorCode".into(), u64::from(c).into());
            Ok(reply(Value::Object(e)))
        }
    }
}

/// INT-04.20 and INT-04.42: `{"vault","id"}` or `{"vault","group"}` read
/// strictly: a wrong JSON type, an id that is not 32 lowercase hex digits,
/// `id` or `group` without `vault`, or both: error 18.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    vault: Option<String>,
    id: Option<Uuid>,
    group: Option<Uuid>,
}

fn place(value: Option<&Value>) -> Result<Place, End> {
    let bad = Boxed(code::BAD_ID);
    let m = value.and_then(Value::as_object).ok_or(bad)?;
    let member = |key: &str| match m.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(bad),
    };
    let hex = |s: Option<&str>| match s {
        None => Ok(None),
        Some(s) => site::read_entry_id(s)
            .filter(|_| s.len() == 32 && !s.bytes().any(|b| b.is_ascii_uppercase()))
            .map(Some)
            .ok_or(bad),
    };
    let vault = member("vault")?;
    let id = hex(member("id")?)?;
    let group = hex(member("group")?)?;
    if ((id.is_some() || group.is_some()) && vault.is_none()) || (id.is_some() && group.is_some()) {
        return Err(bad);
    }
    Ok(Place {
        vault: vault.map(str::to_owned),
        id,
        group,
    })
}

/// INT-02.13 steps 1 to 3 for a group: not the recycle bin or inside it,
/// not the templates group, not hidden from the browser, and its resolved
/// `BrowserRestrictKey` empty or one of `names` (INT-04.20). `None` for
/// the root's own resolved key check of a missing default group (INT-04.24).
fn group_ok(v: &Vault, group: Option<Uuid>, names: &[String]) -> bool {
    let left_out = [
        larsal_core::recycle::bin_id(v),
        v.meta.entry_templates_group,
    ];
    let restrict_ok =
        |r: Option<&str>| r.is_none_or(|r| r.is_empty() || names.iter().any(|n| n == r));
    let Some(want) = group else {
        return restrict_ok(v.root.custom_data.get(super::RESTRICT));
    };
    let mut stack: Vec<(&Group, Option<bool>, Option<String>)> = vec![(&v.root, None, None)];
    while let Some((g, hide, restrict)) = stack.pop() {
        if left_out.contains(&Some(g.uuid)) {
            continue;
        }
        let hide = g.custom_data.get(super::HIDE).map(|x| x == "true").or(hide);
        let restrict = g
            .custom_data
            .get(super::RESTRICT)
            .map(str::to_owned)
            .or(restrict);
        if g.uuid == want {
            return hide != Some(true) && restrict_ok(restrict.as_deref());
        }
        for c in &g.groups {
            stack.push((c, hide, restrict.clone()));
        }
    }
    false
}

/// The first group directly under the root named `name`, outside the
/// recycle bin (INT-04.24's path rules).
fn top_group(v: &Vault, name: &str) -> Option<Uuid> {
    let bin = larsal_core::recycle::bin_id(v);
    v.root
        .groups
        .iter()
        .find(|g| g.name == name && Some(g.uuid) != bin)
        .map(|g| g.uuid)
}

/// INT-02.26's default login group: the first "Browser Sign-ins" in tree
/// order outside the recycle bin.
fn sign_ins(v: &Vault) -> Option<Uuid> {
    let bin = larsal_core::recycle::bin_id(v);
    let mut stack = vec![&v.root];
    while let Some(g) = stack.pop() {
        if Some(g.uuid) == bin {
            continue;
        }
        if g.name == SIGN_INS && g.uuid != v.root.uuid {
            return Some(g.uuid);
        }
        stack.extend(g.groups.iter().rev());
    }
    None
}

/// The page of a passkey request: its origin, `http_auth` false.
fn page_of(origin: &str, o: &Options) -> Option<Target> {
    let page = Page::read(origin, None, o.match_scheme).ok()?;
    let p = page.host().unwrap_or_default();
    Some(Target {
        page,
        p,
        f: None,
        http_auth: false,
        line: None,
    })
}

/// INT-02.13 for one entry of `v`: visible under `names` and kept for
/// `t`'s page.
fn kept(
    v: &Vault,
    dir: &str,
    now: Time,
    id: Uuid,
    t: &Target,
    names: &[String],
    o: &Options,
) -> bool {
    let meter = Cell::new(COPY_BUDGET);
    let index = EntryIndex::new(v);
    let ctx = super::full(v, dir, now, &meter, &index);
    visible(v, names)
        .into_iter()
        .find(|(e, _, _)| e.uuid == id)
        .is_some_and(|(e, _, flags)| fit(t, e, flags, &ctx, o).is_some())
}

/// INT-04.21: whether a candidate for `rp_id` in `v` answers with one of
/// `ids`.
fn excluded_in(v: &Vault, names: &[String], rp_id: &str, ids: &[String]) -> bool {
    !ids.is_empty()
        && visible(v, names)
            .into_iter()
            .any(|(e, _, _)| candidate(e, rp_id) && ids.iter().any(|id| id == answer_id(e)))
}

/// The registration's group for a new entry (INT-04.24).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Home {
    /// The target's group G.
    Given(Uuid),
    /// "Browser Passkeys" (made at the store when missing and Create was
    /// answered).
    Passkeys { create: bool },
    /// INT-02's "Browser Sign-ins", after a Cancel at the group question.
    SignIns,
}

/// What a registration checked and asked, for INT-04.57.
struct Registration<'a> {
    origin: &'a str,
    challenge: &'a str,
    rp_id: String,
    rp_name: String,
    user_name: String,
    user_handle: String,
    alg: PasskeyAlg,
    attachment: &'static str,
    results: Map,
    excluded: Vec<String>,
    page: Target,
}

impl VaultSide {
    /// The usable vault named by `vid` (INT-04.20, INT-04.42), else 18.
    fn named<'u>(uses: &'u [Use], vid: &str) -> Result<&'u Use, End> {
        uses.iter()
            .find(|u| !vid.is_empty() && u.vid == vid)
            .ok_or(Boxed(code::BAD_ID))
    }

    /// Waits for a turn at the line (INT-04.29). A lock while waiting: 22.
    fn take_turn<'p>(
        &'p self,
        r: &Request<'_>,
        ids: &[u64],
        limit: Duration,
    ) -> Result<Turn<'p>, End> {
        self.prompts
            .turn(limit, &|| r.session.ended(), &|| {
                ids.iter().any(|id| !self.unlocked(*id))
            })
            .map_err(|outcome| match outcome {
                Outcome::Busy => Boxed(code::BUSY),
                _ => Inside(pk::CANCELLED),
            })
    }

    fn show(
        &self,
        turn: &mut Turn<'_>,
        r: &Request<'_>,
        ids: &[u64],
        own: Option<Duration>,
        question: Question,
    ) -> Outcome {
        turn.ask(
            own,
            &|| r.session.ended(),
            &|| ids.iter().any(|id| !self.unlocked(*id)),
            question,
        )
    }

    /// INT-04.56 step 2 in the turn: the verify panel until Rust checks the
    /// typed password, or until it closes (22). Only this makes a [`Pass`].
    fn verify_user(
        &self,
        turn: &mut Turn<'_>,
        r: &Request<'_>,
        vault: u64,
        purpose: &str,
    ) -> Result<Pass, End> {
        let mut error = None;
        loop {
            let question = Question::Verify(Verify {
                vault,
                purpose: purpose.to_owned(),
                error: error.take(),
                busy: false,
            });
            let Outcome::Answered(Answer::Password(typed)) =
                self.show(turn, r, &[vault], None, question)
            else {
                return Err(Inside(pk::CANCELLED));
            };
            if typed.expose().is_empty() {
                error = Some(M06_05.to_owned());
                continue;
            }
            match self.vaults.verify(vault, typed.expose()) {
                Verified::Match => return Ok(Pass { vault }),
                Verified::Wrong => error = Some(M06_06.to_owned()),
                Verified::Problem(text) => error = Some(text),
                Verified::Cannot => return Err(Inside(pk::NO_VERIFY)),
            }
        }
    }

    /// INT-04.19 step 6 for vault `u`: the default group (18) and the
    /// verification (23).
    fn vault_checks(&self, u: &Use, home: Option<Home>) -> Result<(), End> {
        let mut out = Err(Inside(pk::CANCELLED));
        self.vaults.with(u.id, &mut |v, _| {
            out = match home {
                Some(Home::Passkeys { .. }) => {
                    let g = top_group(v, PASSKEYS);
                    if (g.is_some() && !group_ok(v, g, &u.names))
                        || (g.is_none() && !group_ok(v, None, &u.names))
                    {
                        Err(Boxed(code::BAD_ID))
                    } else {
                        Ok(())
                    }
                }
                _ => Ok(()),
            };
            Changed::Nothing
        });
        out?;
        if self.vaults.can_verify(u.id) {
            Ok(())
        } else {
            Err(Inside(pk::NO_VERIFY))
        }
    }

    /// The display name of a vault for MI04-39 and MI04-40.
    fn purpose(&self, r: &Request<'_>, vault: u64, rp_id: &str, sign_in: bool) -> String {
        let name = self.display_name(vault);
        if sign_in {
            format!(
                "{} wants to sign in to {rp_id} with a passkey from \u{201C}{name}\u{201D}.",
                r.browser
            )
        } else {
            format!(
                "{} wants to save a passkey for {rp_id} in \u{201C}{name}\u{201D}.",
                r.browser
            )
        }
    }

    /// `passkey.create` (INT-04.19).
    pub(super) fn passkey_create(&self, r: &Request<'_>, o: &Options) -> Result<Map, u8> {
        let uses = self.usable(r, o)?;
        answer(self.register(r, o, &uses))
    }

    /// `passkey.get` (INT-04.40).
    pub(super) fn passkey_get(&self, r: &Request<'_>, o: &Options) -> Result<Map, u8> {
        let uses = self.usable(r, o)?;
        answer(self.sign_in(r, o, &uses))
    }

    /// MOD-08.28's test (D-08-5) for `text` in every vault of `uses`, as
    /// `logins.save` asks it before its questions.
    fn refused_anywhere(&self, uses: &[Use], now: Time, text: &str) -> bool {
        let mut refused = false;
        for u in uses {
            self.vaults.with(u.id, &mut |v, _| {
                refused |= larsal_core::refs::browser_refuses(v, text, now);
                Changed::Nothing
            });
        }
        refused
    }

    #[allow(clippy::too_many_lines)]
    fn register(&self, r: &Request<'_>, o: &Options, uses: &[Use]) -> Result<Map, End> {
        // Step 1.
        let pk = r
            .content
            .get("public_key")
            .and_then(Value::as_object)
            .filter(|m| !m.is_empty())
            .ok_or(Boxed(pk::EMPTY))?;
        let origin = text(r.content, "origin").unwrap_or_default();
        let host = origin_host(origin, o.passkeys_localhost)?;
        // Step 2, in the card's order.
        let challenge = challenge(pk)?;
        let user = pk.get("user").and_then(Value::as_object);
        let user_handle = user
            .and_then(|u| text(u, "id"))
            .filter(|id| base64::decode(Form::Url, id).is_ok_and(|b| (1..=64).contains(&b.len())))
            .ok_or(Inside(pk::USER_ID))?;
        let h = effective_domain(&host)?;
        let rp = pk.get("rp").and_then(Value::as_object);
        let rp_id = rp_id(rp.and_then(|m| m.get("id")), &h)?;
        let alg = algorithm(pk.get("pubKeyCredParams"))?;
        let selection = pk.get("authenticatorSelection").and_then(Value::as_object);
        let attachment = attachment(selection)?;
        let results = extension_results(pk.get("extensions"));
        let limit = time_limit(
            pk.get("timeout"),
            wanted(selection.and_then(|s| s.get("userVerification"))),
        );
        // Step 3: the target.
        let target = place(r.content.get("target"))?;
        let page = page_of(origin, o).ok_or(Boxed(code::BAD_ID))?;
        let now = self.vaults.now();
        let known = match target.vault.as_deref() {
            Some(vid) => Some(Self::named(uses, vid)?),
            None => None,
        };
        if let Some(u) = known {
            let mut fine = false;
            self.vaults.with(u.id, &mut |v, dir| {
                fine = match (target.id, target.group) {
                    (Some(id), _) => kept(v, dir, now, id, &page, &u.names, o),
                    (_, Some(g)) => group_ok(v, Some(g), &u.names),
                    _ => true,
                };
                Changed::Nothing
            });
            if !fine {
                return Err(Boxed(code::BAD_ID));
            }
        }
        let mut home = match (target.id, target.group) {
            (Some(_), _) => None,
            (_, Some(g)) => Some(Home::Given(g)),
            _ => Some(Home::Passkeys { create: false }),
        };
        // Step 6 at arrival when the target names the vault (INT-04.29).
        if let Some(u) = known {
            self.vault_checks(u, home)?;
        }
        let excluded: Vec<String> = pk
            .get("excludeCredentials")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(Value::as_object)
                    .filter_map(|item| text(item, "id"))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        // R4-1 (b), MOD-08.28 (D-08-5): a site name the browser save guard
        // refuses in a usable vault gives the title with the RP ID in its
        // place (INT-04.7's form).
        let reg = Registration {
            origin,
            challenge,
            rp_name: rp
                .and_then(|m| text(m, "name"))
                .map(str::trim)
                .filter(|n| !n.is_empty() && !self.refused_anywhere(uses, now, n))
                .unwrap_or(&rp_id)
                .to_owned(),
            rp_id,
            user_name: user
                .and_then(|u| text(u, "name"))
                .unwrap_or_default()
                .to_owned(),
            user_handle: user_handle.to_owned(),
            alg,
            attachment,
            results,
            excluded,
            page,
        };
        // R4-1 (b), (e): a user name, origin or RP ID the guard refuses would
        // be a live reference or placeholder in the new entry's user name,
        // URL or title, which the fill, Auto-Type and search resolve: error
        // 34 before any question, as `logins.save` gives a login with one.
        // make() asks again inside the vault's hold.
        if [reg.user_name.as_str(), reg.origin, reg.rp_id.as_str()]
            .iter()
            .any(|t| self.refused_anywhere(uses, now, t))
        {
            return Err(Boxed(code::PLACEHOLDER));
        }
        // Step 4: the exclude list, in every usable vault.
        let hit = self.excluded_anywhere(uses, &reg.rp_id, &reg.excluded);
        let _wait = r.session.wait().ok_or(Boxed(code::BUSY))?;
        let line_ids: Vec<u64> =
            known.map_or_else(|| uses.iter().map(|u| u.id).collect(), |u| vec![u.id]);
        let mut turn = self.take_turn(r, &line_ids, limit)?;
        if hit {
            let question = Question::Notice(Ask {
                vault: known.map_or_else(|| uses.first().map_or(0, |u| u.id), |u| u.id),
                text: MI04_02.into(),
                hidden: false,
            });
            return match self.show(&mut turn, r, &line_ids, None, question) {
                Outcome::Answered(Answer::Yes) => Err(Inside(pk::EXCLUDED)),
                _ => Err(Inside(pk::CANCELLED)),
            };
        }
        // Step 5: the vault picker; step 6 for the vault now known.
        let u = match known {
            Some(u) => u,
            None => {
                let u = if o.search_all && uses.len() > 1 {
                    self.passkey_pick(&mut turn, r, uses)?
                } else {
                    uses.first().ok_or(Boxed(code::LOCKED))?
                };
                self.vault_checks(u, home)?;
                u
            }
        };
        let ids = [u.id];
        // Step 7: the overwrite question.
        // The id of the passkey MI04-01 named, for INT-04.57 (ruling (5)).
        let mut asked_overwrite: Option<SecretString> = None;
        if let Some(id) = target.id {
            let mut words = None;
            self.vaults.with(u.id, &mut |v, _| {
                words = live(v, id).filter(|e| has_passkey(e)).map(|e| {
                    let words = format!(
                        "{} - {} already has a passkey. Replace it with the new one?",
                        e.value("Title"),
                        answer_user(e)
                    );
                    (words, SecretString::from(answer_id(e)))
                });
                Changed::Nothing
            });
            if let Some((words, named)) = words {
                let question = Question::Overwrite(Ask {
                    vault: u.id,
                    text: words,
                    hidden: false,
                });
                match self.show(&mut turn, r, &ids, None, question) {
                    Outcome::Answered(Answer::Yes) => asked_overwrite = Some(named),
                    _ => return Err(Inside(pk::CANCELLED)),
                }
            }
        }
        // Step 8: the group question.
        if home == Some(Home::Passkeys { create: false }) {
            let mut missing = false;
            self.vaults.with(u.id, &mut |v, _| {
                missing = top_group(v, PASSKEYS).is_none();
                Changed::Nothing
            });
            if missing {
                let question = Question::Group(Ask {
                    vault: u.id,
                    text: format!(
                        "{} wants to make the group \u{201C}{PASSKEYS}\u{201D} in \u{201C}{}\u{201D}.",
                        r.browser,
                        self.display_name(u.id)
                    ),
                    hidden: false,
                });
                match self.show(&mut turn, r, &ids, Some(crate::PROMPT_TIME), question) {
                    Outcome::Answered(Answer::Yes) => home = Some(Home::Passkeys { create: true }),
                    Outcome::Answered(_) => {
                        home = Some(Home::SignIns);
                        if !self.sign_ins_ok(u) {
                            return Err(Inside(pk::CANCELLED));
                        }
                    }
                    _ => return Err(Inside(pk::CANCELLED)),
                }
            }
        }
        // Step 9: the verification.
        let purpose = self.purpose(r, u.id, &reg.rp_id, false);
        let pass = self.verify_user(&mut turn, r, u.id, &purpose)?;
        drop(turn);
        // Steps 10 and 11: INT-04.57, then make and store, in one hold.
        if self.excluded_anywhere(
            uses.iter().filter(|w| w.id != u.id),
            &reg.rp_id,
            &reg.excluded,
        ) {
            return Err(Inside(pk::CANCELLED));
        }
        self.store(u, o, &reg, &target, home, asked_overwrite.as_ref(), pass)
    }

    /// INT-04.21 over `uses`.
    fn excluded_anywhere<'u>(
        &self,
        uses: impl IntoIterator<Item = &'u Use>,
        rp_id: &str,
        ids: &[String],
    ) -> bool {
        let mut hit = false;
        for u in uses {
            self.vaults.with(u.id, &mut |v, _| {
                hit |= excluded_in(v, &u.names, rp_id, ids);
                Changed::Nothing
            });
        }
        hit
    }

    /// INT-04.24's Cancel: "Browser Sign-ins" passes INT-04.20's group
    /// checks, or, while missing, the root's key would.
    fn sign_ins_ok(&self, u: &Use) -> bool {
        let mut ok = false;
        self.vaults.with(u.id, &mut |v, _| {
            ok = group_ok(v, sign_ins(v), &u.names);
            Changed::Nothing
        });
        ok
    }

    /// INT-04.20's vault picker with the title MI04-19, in the turn: Cancel
    /// error 1, the time or a lock 22.
    fn passkey_pick<'u>(
        &self,
        turn: &mut Turn<'_>,
        r: &Request<'_>,
        uses: &'u [Use],
    ) -> Result<&'u Use, End> {
        let shown = self
            .vaults
            .list()
            .into_iter()
            .find(|v| v.shown)
            .map(|v| v.id);
        let rows: Vec<(u64, String)> = uses
            .iter()
            .filter(|u| self.unlocked(u.id))
            .map(|u| (u.id, self.display_name(u.id)))
            .collect();
        let first = rows
            .iter()
            .find(|row| Some(row.0) == shown)
            .or_else(|| rows.first())
            .map(|row| row.0)
            .ok_or(Boxed(code::LOCKED))?;
        let ids: Vec<u64> = uses.iter().map(|u| u.id).collect();
        let question = Question::Pick(VaultPick {
            vault: first,
            title: MI04_19.into(),
            vaults: rows,
        });
        match self.show(turn, r, &ids, None, question) {
            Outcome::Answered(Answer::Vault(id)) => uses
                .iter()
                .find(|u| u.id == id && self.unlocked(id))
                .ok_or(Inside(pk::CANCELLED)),
            Outcome::Answered(Answer::Deny { .. }) => Err(Boxed(code::LOCKED)),
            _ => Err(Inside(pk::CANCELLED)),
        }
    }

    /// INT-04.57 and INT-04.19 steps 10 and 11: the checks again, the key
    /// pair and the response, and the store, in one hold of the vault.
    #[allow(clippy::too_many_arguments)]
    fn store(
        &self,
        u: &Use,
        o: &Options,
        reg: &Registration<'_>,
        target: &Place,
        home: Option<Home>,
        asked_overwrite: Option<&SecretString>,
        pass: Pass,
    ) -> Result<Map, End> {
        let now = self.vaults.now();
        let mut pass = Some(pass);
        let mut out = Err(Inside(pk::CANCELLED));
        self.vaults.with_verify(u.id, &mut |v, dir, ready| {
            let Some(pass) = pass.take().filter(|p| p.vault == u.id) else {
                return Changed::Nothing;
            };
            if let Err(e) =
                recheck_registration(v, dir, now, u, o, reg, target, home, asked_overwrite, ready)
            {
                out = Err(e);
                return Changed::Nothing;
            }
            self.vaults.held(u.id);
            let made = self.make(v, now, reg, target, home, pass);
            let changed = if made.is_ok() {
                Changed::Data
            } else {
                Changed::Nothing
            };
            out = made;
            changed
        });
        out
    }

    /// INT-04.25 to INT-04.27, then INT-04.23's store. Called only inside
    /// the vault's hold, with the request's [`Pass`].
    fn make(
        &self,
        v: &mut Vault,
        now: Time,
        reg: &Registration<'_>,
        target: &Place,
        home: Option<Home>,
        pass: Pass,
    ) -> Result<Map, End> {
        let _ = pass;
        // R4-1 (b): the guard asked again inside the vault's hold, as
        // `logins.save` asks it; nothing is saved.
        let texts = [
            reg.user_name.as_str(),
            reg.origin,
            reg.rp_id.as_str(),
            reg.rp_name.as_str(),
        ];
        if texts
            .iter()
            .any(|t| larsal_core::refs::browser_refuses(v, t, now))
        {
            return Err(Boxed(code::PLACEHOLDER));
        }
        let failed = |_| Inside(pk::FAILED);
        let key = PasskeyKey::generate(reg.alg).map_err(failed)?;
        let id = larsal_crypto::sign::passkey_credential_id().map_err(failed)?;
        let cose = key.cose_public().map_err(failed)?;
        let spki = key.spki().map_err(failed)?;
        let pem = key.to_pem().map_err(failed)?;
        drop(key);
        let data = client_data("webauthn.create", reg.challenge, reg.origin);
        let mut auth = rp_hash(&reg.rp_id);
        auth.push(0x5D);
        auth.extend([0, 0, 0, 0]);
        auth.extend(AAGUID);
        auth.extend([0x00, 0x20]);
        auth.extend(id);
        auth.extend(&cose);
        let id_text = base64::encode(Form::Url, &id);
        let fields = [
            (RP, reg.rp_id.as_str(), false),
            (USER, reg.user_name.as_str(), false),
            (CRED, id_text.as_str(), true),
            (KEY, pem.expose(), true),
            (HANDLE, reg.user_handle.as_str(), true),
            (BE, "1", false),
            (BS, "1", false),
        ];
        match target.id {
            Some(entry) => {
                larsal_core::edit::edit_entry(v, entry, now, |e| {
                    larsal_core::import::passkey::put(e, &fields)
                })
                .map_err(|_| Inside(pk::FAILED))?;
            }
            None => {
                let group = match home {
                    Some(Home::Given(g)) => g,
                    Some(Home::Passkeys { .. }) | None => match top_group(v, PASSKEYS) {
                        Some(g) => g,
                        None => make_passkeys_group(v, now)?,
                    },
                    Some(Home::SignIns) => {
                        default_group(v, now).map_err(|_| Inside(pk::CANCELLED))?.0
                    }
                };
                let mut e = larsal_core::edit::new_entry(v, group, false)
                    .map_err(|_| Inside(pk::FAILED))?;
                let protect = v.meta.memory_protection.clone();
                let title = format!("{} (Passkey)", reg.rp_name);
                for (name, value) in [
                    ("Title", title.as_str()),
                    ("UserName", reg.user_name.as_str()),
                    ("URL", reg.origin),
                    ("Password", ""),
                ] {
                    e.set_field(
                        name.into(),
                        Field {
                            value: SecretString::from(value),
                            protected: protect.for_field(name),
                        },
                    );
                }
                e.icon = Icon::Standard(ICON);
                larsal_core::import::passkey::put(&mut e, &fields);
                larsal_core::edit::add_entry(v, group, e, now).map_err(|_| Inside(pk::FAILED))?;
            }
        }
        let mut response = Map::new();
        response.insert("clientDataJSON".into(), b64(data.as_bytes()));
        response.insert("attestationObject".into(), b64(&attestation(&auth)));
        response.insert("authenticatorData".into(), b64(&auth));
        response.insert("publicKey".into(), b64(&spki));
        response.insert("publicKeyAlgorithm".into(), reg.alg.cose().into());
        response.insert(
            "clientExtensionResults".into(),
            Value::Object(reg.results.clone()),
        );
        let mut credential = Map::new();
        credential.insert("type".into(), "public-key".into());
        credential.insert("id".into(), id_text.as_str().into());
        credential.insert("authenticatorAttachment".into(), reg.attachment.into());
        credential.insert("response".into(), Value::Object(response));
        Ok(credential)
    }

    #[allow(clippy::too_many_lines)]
    fn sign_in(&self, r: &Request<'_>, o: &Options, uses: &[Use]) -> Result<Map, End> {
        // Step 1.
        let pk = r
            .content
            .get("public_key")
            .and_then(Value::as_object)
            .filter(|m| !m.is_empty())
            .ok_or(Boxed(pk::EMPTY))?;
        let origin = text(r.content, "origin").unwrap_or_default();
        let host = origin_host(origin, o.passkeys_localhost)?;
        // Step 3.
        let h = effective_domain(&host)?;
        let rp_id = rp_id(pk.get("rpId"), &h)?;
        let challenge = challenge(pk)?;
        let results = extension_results(pk.get("extensions"));
        let limit = time_limit(pk.get("timeout"), wanted(pk.get("userVerification")));
        // Step 4: the chosen entry and the allowed list.
        let chosen = place(r.content.get("entry"))?;
        let (Some(vid), Some(entry), None) = (chosen.vault.as_deref(), chosen.id, chosen.group)
        else {
            return Err(Boxed(code::BAD_ID));
        };
        let u = Self::named(uses, vid)?;
        let page = page_of(origin, o).ok_or(Boxed(code::BAD_ID))?;
        let allowed = allowed_ids(pk.get("allowCredentials"));
        let now = self.vaults.now();
        let mut found = Err(Boxed(code::BAD_ID));
        self.vaults.with(u.id, &mut |v, dir| {
            found = chosen_ok(v, dir, now, entry, &page, u, o, &rp_id, &allowed);
            Changed::Nothing
        });
        found?;
        // Step 5.
        if !self.vaults.can_verify(u.id) {
            return Err(Inside(pk::NO_VERIFY));
        }
        // Step 6.
        let _wait = r.session.wait().ok_or(Boxed(code::BUSY))?;
        let mut turn = self.take_turn(r, &[u.id], limit)?;
        let purpose = self.purpose(r, u.id, &rp_id, true);
        let pass = self.verify_user(&mut turn, r, u.id, &purpose)?;
        drop(turn);
        // Step 7: INT-04.57, then the signature, in one hold.
        let mut pass = Some(pass);
        let mut out = Err(Inside(pk::CANCELLED));
        self.vaults.with_verify(u.id, &mut |v, dir, ready| {
            let Some(pass) = pass.take().filter(|p| p.vault == u.id) else {
                return Changed::Nothing;
            };
            if let Err(e) = chosen_ok(v, dir, now, entry, &page, u, o, &rp_id, &allowed) {
                out = Err(e);
                return Changed::Nothing;
            }
            if !ready {
                out = Err(Inside(pk::NO_VERIFY));
                return Changed::Nothing;
            }
            self.vaults.held(u.id);
            out = self.signed(v, entry, &rp_id, challenge, origin, &results, pass);
            if out.is_ok() {
                site::record_use(v, entry, &u.names, now);
                Changed::View
            } else {
                Changed::Nothing
            }
        });
        out
    }

    /// INT-04.40 step 7 after the checks: the signature and the response.
    #[allow(clippy::too_many_arguments)]
    fn signed(
        &self,
        v: &Vault,
        entry: Uuid,
        rp_id: &str,
        challenge: &str,
        origin: &str,
        results: &Map,
        pass: Pass,
    ) -> Result<Map, End> {
        let _ = pass;
        let e = live(v, entry).ok_or(Boxed(code::BAD_ID))?;
        let flags = sign_in_flags(e).ok_or(Inside(pk::FAILED))?;
        let key = PasskeyKey::from_pem(e.value(KEY)).map_err(|_| Inside(pk::FAILED))?;
        let data = client_data("webauthn.get", challenge, origin);
        let mut auth = rp_hash(rp_id);
        auth.push(flags);
        auth.extend([0, 0, 0, 0]);
        let mut message = auth.clone();
        message.extend_from_slice(larsal_crypto::hash::sha256(&[data.as_bytes()]).expose());
        let signature = key.sign(&message).map_err(|_| Inside(pk::FAILED))?;
        let mut response = Map::new();
        response.insert("authenticatorData".into(), b64(&auth));
        response.insert("clientDataJSON".into(), b64(data.as_bytes()));
        response.insert("signature".into(), b64(&signature));
        response.insert("userHandle".into(), e.value(HANDLE).into());
        response.insert(
            "clientExtensionResults".into(),
            Value::Object(results.clone()),
        );
        let mut credential = Map::new();
        credential.insert("type".into(), "public-key".into());
        credential.insert("id".into(), answer_id(e).into());
        credential.insert("authenticatorAttachment".into(), "platform".into());
        credential.insert("response".into(), Value::Object(response));
        Ok(credential)
    }
}

/// INT-04.42's allowed list: `None` when missing or empty; the accepted
/// ids otherwise; error 15 when items were given but none accepted.
fn allowed_ids(list: Option<&Value>) -> Result<Option<Vec<String>>, End> {
    let Some(items) = list.and_then(Value::as_array).filter(|l| !l.is_empty()) else {
        return Ok(None);
    };
    let accepted: Vec<String> = items
        .iter()
        .filter_map(Value::as_object)
        .filter(|item| text(item, "type") == Some("public-key"))
        .filter(|item| {
            item.get("transports").is_none_or(|t| {
                t.as_array().is_some_and(|t| {
                    t.is_empty()
                        || t.iter()
                            .any(|x| matches!(x.as_str(), Some("internal" | "nfc" | "usb")))
                })
            })
        })
        .filter_map(|item| text(item, "id").filter(|id| !id.is_empty()))
        .map(str::to_owned)
        .collect();
    if accepted.is_empty() {
        Err(Boxed(code::NONE))
    } else {
        Ok(Some(accepted))
    }
}

/// INT-04.42 on `v` as it is: the chosen entry is a candidate kept for the
/// page (18), and the allowed list admits it (15).
#[allow(clippy::too_many_arguments)]
fn chosen_ok(
    v: &Vault,
    dir: &str,
    now: Time,
    entry: Uuid,
    page: &Target,
    u: &Use,
    o: &Options,
    rp_id: &str,
    allowed: &Result<Option<Vec<String>>, End>,
) -> Result<(), End> {
    let e = live(v, entry)
        .filter(|e| candidate(e, rp_id))
        .ok_or(Boxed(code::BAD_ID))?;
    if !kept(v, dir, now, entry, page, &u.names, o) {
        return Err(Boxed(code::BAD_ID));
    }
    let fine = match allowed.clone()? {
        Some(ids) => ids.iter().any(|id| id == answer_id(e)),
        None => e.field(HANDLE).is_some(),
    };
    if fine { Ok(()) } else { Err(Boxed(code::NONE)) }
}

/// INT-04.57 for a registration, on `v` as it is now.
#[allow(clippy::too_many_arguments)]
fn recheck_registration(
    v: &Vault,
    dir: &str,
    now: Time,
    u: &Use,
    o: &Options,
    reg: &Registration<'_>,
    target: &Place,
    home: Option<Home>,
    asked_overwrite: Option<&SecretString>,
    ready: bool,
) -> Result<(), End> {
    // Step 3: the target.
    if let Some(id) = target.id
        && !kept(v, dir, now, id, &reg.page, &u.names, o)
    {
        return Err(Boxed(code::BAD_ID));
    }
    if let Some(Home::Given(g)) = home
        && !group_ok(v, Some(g), &u.names)
    {
        return Err(Boxed(code::BAD_ID));
    }
    // Step 4: an id that arrived meanwhile: 22, no notice.
    if excluded_in(v, &u.names, &reg.rp_id, &reg.excluded) {
        return Err(Inside(pk::CANCELLED));
    }
    // Step 6: the default group and the verification. A default group that
    // was there at step 8, so no question asked, and is gone now is a target
    // group gone: 18, and no group is made without the question (R2-5a).
    match home {
        Some(Home::Passkeys { create }) => {
            let g = top_group(v, PASSKEYS);
            if (g.is_none() && !create) || !group_ok(v, g, &u.names) {
                return Err(Boxed(code::BAD_ID));
            }
        }
        Some(Home::SignIns) if !group_ok(v, sign_ins(v), &u.names) => {
            return Err(Inside(pk::CANCELLED));
        }
        _ => {}
    }
    if !ready {
        return Err(Inside(pk::NO_VERIFY));
    }
    // Step 7: the target entry's passkey now is the one MI04-01 named, or
    // none when no MI04-01 asked; a passkey that came, changed or went
    // meanwhile: 22, no question (ruling (5), R2-1). A deleted entry ended
    // at step 3 (18, R2-1a).
    if let Some(id) = target.id
        && let Some(e) = live(v, id)
        && has_passkey(e).then(|| answer_id(e)) != asked_overwrite.map(SecretString::expose)
    {
        return Err(Inside(pk::CANCELLED));
    }
    Ok(())
}

/// INT-04.24's Create: "Browser Passkeys" under the root with a new random
/// id, `BrowserHideEntry` = `false` and icon 13.
fn make_passkeys_group(v: &mut Vault, now: Time) -> Result<Uuid, End> {
    let mut g = larsal_core::edit::new_group(v).map_err(|_| Inside(pk::FAILED))?;
    g.name = PASSKEYS.into();
    g.icon = Icon::Standard(ICON);
    g.custom_data.items.push(larsal_model::CustomDataItem {
        key: super::HIDE.into(),
        value: SecretString::from("false"),
        last_modified: Some(now),
        unknown: Vec::new(),
    });
    let root = v.root.uuid;
    larsal_core::edit::add_group(v, root, g, now).map_err(|_| Inside(pk::FAILED))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn int04_9_origin_gate() {
        for good in [
            "https://example.com",
            "https://example.com:8443",
            "https://xn--bcher-kva.example",
        ] {
            assert!(origin_host(good, false).is_ok(), "{good}");
        }
        for bad in [
            "",
            "http://example.com",
            "https://example.com/path",
            "https://example.com/",
            "HTTPS://example.com",
            "https://Example.com",
            "https://u@example.com",
            "https://example.com:",
            "https://example.com:x",
            "file:///tmp/a",
            "http://localhost:8080",
        ] {
            assert_eq!(origin_host(bad, false), Err(Boxed(pk::BAD_URL)), "{bad}");
        }
        assert_eq!(
            origin_host("http://localhost:8080", true).as_deref(),
            Ok("localhost")
        );
        assert_eq!(
            origin_host("http://a.localhost", true).as_deref(),
            Ok("a.localhost")
        );
        assert!(
            origin_host("file:///tmp/a", true).is_err(),
            "a path after the host"
        );
    }

    #[test]
    fn int04_10_valid_domains() {
        for good in [
            "example.com",
            "a-b.example",
            "xn--bcher-kva.example",
            "localhost",
        ] {
            assert!(valid_domain(good), "{good}");
        }
        for bad in [
            "",
            "127.0.0.1",
            "1.2.3",
            "example.com.",
            "ex ample.com",
            "b\u{fc}cher.example",
            "[::1]",
            "a:b",
            "x.123",
        ] {
            assert!(!valid_domain(bad), "{bad}");
        }
    }

    #[test]
    fn int04_11_rp_id_rules() {
        let s = |x: &str| Value::String(x.into());
        assert_eq!(
            rp_id(None, "www.example.com").as_deref(),
            Ok("www.example.com")
        );
        assert_eq!(
            rp_id(Some(&s("example.com")), "www.example.com").as_deref(),
            Ok("example.com")
        );
        assert_eq!(
            rp_id(Some(&s("Example.COM")), "example.com").as_deref(),
            Ok("example.com")
        );
        for (r, h) in [
            ("", "example.com"),
            ("com", "example.com"),
            ("another.com", "example.com"),
            ("github.io", "demo.github.io"),
            ("other.github.io", "demo.github.io"),
            ("example.com:443", "www.example.com"),
            ("https://example.com", "www.example.com"),
        ] {
            assert_eq!(rp_id(Some(&s(r)), h), Err(Inside(pk::RP)), "{r} on {h}");
        }
        assert_eq!(
            rp_id(Some(&Value::Bool(true)), "example.com"),
            Err(Inside(pk::RP))
        );
    }

    #[test]
    fn int04_18_time_limit() {
        let n = |x: &str| larsal_model::json::from_str(x).unwrap();
        assert_eq!(time_limit(None, true), Duration::from_secs(300));
        assert_eq!(time_limit(None, false), Duration::from_secs(120));
        assert_eq!(time_limit(Some(&n("0")), true), Duration::from_secs(300));
        assert_eq!(time_limit(Some(&n("60000")), true), Duration::from_secs(60));
        assert_eq!(time_limit(Some(&n("1999")), true), Duration::from_secs(30));
        assert_eq!(time_limit(Some(&n("1e12")), true), Duration::from_secs(600));
    }

    #[test]
    fn int04_14_algorithms() {
        let list = |s: &str| larsal_model::json::from_slice(s.as_bytes()).unwrap();
        assert_eq!(algorithm(None), Ok(PasskeyAlg::Es256));
        assert_eq!(algorithm(Some(&list("[]"))), Ok(PasskeyAlg::Es256));
        assert_eq!(
            algorithm(Some(&list(
                r#"[{"type":"public-key","alg":-257},{"type":"public-key","alg":-7}]"#
            ))),
            Ok(PasskeyAlg::Rs256)
        );
        assert_eq!(
            algorithm(Some(&list(r#"[{"type":"public-key","alg":-35}]"#))),
            Err(Inside(pk::ALGORITHMS))
        );
        assert_eq!(
            algorithm(Some(&list(
                r#"[{"type":"private-key","alg":-7},{"type":"public-key","alg":-8}]"#
            ))),
            Ok(PasskeyAlg::EdDsa)
        );
    }

    #[test]
    fn int04_33_flags() {
        let mut e = Entry::new(Uuid([1; 16]), Time::from_unix(0).unwrap());
        let set = |e: &mut Entry, n: &str, v: &str| {
            e.set_field(
                n.into(),
                Field {
                    value: SecretString::from(v),
                    protected: false,
                },
            );
        };
        assert_eq!(sign_in_flags(&e), Some(0x05));
        set(&mut e, BE, "1");
        set(&mut e, BS, "1");
        assert_eq!(sign_in_flags(&e), Some(0x1D));
        set(&mut e, BS, "0");
        assert_eq!(sign_in_flags(&e), Some(0x0D));
        set(&mut e, BE, "TRUE");
        set(&mut e, BS, "true");
        assert_eq!(sign_in_flags(&e), None);
    }

    #[test]
    fn int04_37_attestation_headers() {
        assert_eq!(attestation(&[0; 164])[28..30], [0x58, 0xA4]);
        assert_eq!(attestation(&[0; 359])[28..31], [0x59, 0x01, 0x67]);
        assert_eq!(attestation(&[0; 164]).len(), 194);
    }
}

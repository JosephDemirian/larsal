//! The operations of the browse and entry pages (WEB-01.11 to WEB-01.15):
//! `vault_search`, `entry_detail`, `entry_value` and `otp_code`. Search,
//! references, codes, ratings and what an entry shows are larsal-core's, the
//! code the Mac runs (LD-866); here are the input fields, the JSON and the
//! statuses.
//!
//! Guarantees (WEB-01.5):
//! - only [`entry_value`] gives a protected value: one a call, and only of a
//!   field [`entry_detail`] offers Show or Copy for;
//! - no reply holds a one-time password secret, an attachment's bytes, or
//!   more of a passkey than its line's site and user name;
//! - time and zone are the caller's (the `now_ms` and `zone_offset` imports).
#![forbid(unsafe_code)]

use super::{Reply, Session, Status, fields, hex, seconds, standard, text};
use larsal_core::health::{Ratings, zxcvbn_bits_in};
use larsal_core::refs::{self, COPY_BUDGET, Context};
use larsal_core::search::{self, Options};
use larsal_core::time::Zone;
use larsal_core::totp::{self, Problem};
use larsal_core::{expiry, view};
use larsal_crypto::secret::SecretBytes;
use larsal_model::json::Value;
use larsal_model::{Entry, Field, Time, Vault, json};
use larsal_proto::messages::Id;
use std::cell::Cell;
use std::io::Write;
use std::time::Duration;

/// How long one [`vault_search`] rates passwords before it hands back to the
/// page: the page's one thread runs it, and one estimate can take half a
/// second (LD-137).
const RATE_FOR: Duration = Duration::from_millis(200);

/// `vault_search` (WEB-01.12). Field: the query. Reply, as JSON:
/// `{"ids":[...],"invalid":false,"more":false}`: the matching entries in tree
/// order (FEA-01.22), and whether a pattern was not valid or a bound was hit
/// (FEA-01.31). It searches from the root and ignores case, as the web has no
/// settings. A query with `is:weak` rates every live password first, as the
/// Mac does (LD-185), and the ratings stay until the vault goes. `more` says
/// that [`RATE_FOR`] ended before every password was rated: `ids` is empty,
/// and the same query again goes on where this call stopped.
///
/// # Errors
/// 7 with no open vault; 1 for a field that does not read; 6 for a query
/// over FEA-01.32's limits, which runs nothing.
pub fn vault_search(
    s: &mut Session,
    input: &[u8],
    clock: &dyn Fn() -> Duration,
    zone: &dyn Zone,
) -> Reply {
    let vault = &s.vault.as_ref().ok_or(Status::Other)?.opened.vault;
    let [query] = fields::<1>(input)?;
    let query = text(query).ok_or(Status::Unreadable)?;
    let now = clock();
    let year = year(now);
    let estimate = |password: &str, inputs: &[&str]| bits(password, inputs, year);
    let ratings = Ratings::with_cache(&estimate, std::mem::take(&mut s.ratings));
    let until = now.saturating_add(RATE_FOR);
    let rated = !search::rates(query) || ratings.fill_while(vault, || clock() < until);
    let options = Options {
        zone,
        ratings: Some(&ratings),
        ..Options::new(seconds(now))
    };
    let found = rated.then(|| search::search(vault, query, &options));
    s.ratings = ratings.into_cache();
    let found = found.transpose().map_err(|_| Status::SearchTooLong)?;
    let ids = found.iter().flat_map(|f| &f.ids);
    let ids: Vec<Value> = ids.map(|id| hex(*id).into()).collect();
    reply(&json!({
        "ids": ids,
        "invalid": found.as_ref().is_some_and(|f| f.invalid),
        "more": found.is_none(),
    }))
}

/// FEA-05's estimate of `password` in bits, with the dates and years in it
/// counted from `year` (WEB-01.12).
#[must_use]
pub fn bits(password: &str, inputs: &[&str], year: i32) -> f64 {
    zxcvbn_bits_in(password, inputs, year)
}

/// The UTC year of `now`.
#[must_use]
pub fn year(now: Duration) -> i32 {
    let civil = seconds(now).to_civil();
    // The clock's range has a 4-digit year, so neither fallback is reached.
    civil
        .and_then(|c| i32::try_from(c.year).ok())
        .unwrap_or_default()
}

/// `entry_detail` (WEB-01.11). Field: an entry id. Reply, as JSON: `id`,
/// `title`, `icon` (0 for a custom one), `fields` in the Mac's order (each
/// `{"name","text","show","copy"}`), `code` (it has one-time password
/// settings), `passkey` (INT-04.51's `{"rp","user"}`, or null), `tags`,
/// `attachments` (names only), `created`, `modified`, `accessed` and
/// `expires` in Unix seconds (`expires` null for never), and `expired`. A
/// title or a field's text that the vault protects is null; the text of any
/// other field is as stored, with no reference resolved.
///
/// # Errors
/// 7 with no open vault or no such entry; 1 for a field that does not read.
pub fn entry_detail(s: &Session, input: &[u8], now: Duration) -> Reply {
    let vault = &s.vault.as_ref().ok_or(Status::Other)?.opened.vault;
    let [id] = fields::<1>(input)?;
    let e = entry(vault, id)?;
    let listed: Vec<Value> = rows(vault, e)
        .map(|r| {
            json!({
                "name": r.name,
                "text": if r.show { Value::Null } else { r.field.value.expose().into() },
                "show": r.show,
                "copy": r.copy,
            })
        })
        .collect();
    let names: Vec<&str> = e.attachments.iter().map(|a| a.name.as_str()).collect();
    let passkey = view::passkey(vault, e).map(|(rp, user)| json!({ "rp": rp, "user": user }));
    let t = &e.times;
    reply(&json!({
        "id": hex(e.uuid),
        "title": view::shown(vault, e, "Title").map_or(Value::Null, Value::from),
        "icon": standard(e.icon).unwrap_or(0),
        "fields": listed,
        "code": totp::settings(e).is_some(),
        "passkey": passkey.unwrap_or(Value::Null),
        "tags": e.tags().to_vec(),
        "attachments": names,
        "created": unix(t.creation),
        "modified": unix(t.last_modification),
        "accessed": unix(t.last_access),
        "expires": if t.expires { unix(t.expiry).into() } else { Value::Null },
        "expired": expiry::is_expired(t, seconds(now).into()),
    }))
}

/// `entry_value` (WEB-01.13, WEB-01.14). Fields: an entry id, a field name.
/// Reply: that field's value as Copy resolves it (MOD-08.25), UTF-8. The
/// only reply that holds a protected value: the page reads it once and frees
/// it.
///
/// # Errors
/// 7 with no open vault, no such entry, or a name [`entry_detail`] offers
/// neither Show nor Copy for; 1 for fields that do not read.
pub fn entry_value(s: &Session, input: &[u8], now: Duration, zone: &dyn Zone) -> Reply {
    let vault = &s.vault.as_ref().ok_or(Status::Other)?.opened.vault;
    let [id, name] = fields::<2>(input)?;
    let e = entry(vault, id)?;
    let name = text(name).ok_or(Status::Unreadable)?;
    let row = rows(vault, e)
        .find(|r| r.name == name && (r.show || r.copy))
        .ok_or(Status::Other)?;
    // LD-126: the work of one Show or Copy, as on the Mac.
    let meter = Cell::new(COPY_BUDGET);
    let context = Context {
        zone,
        ..refs::copy_context(vault, "", seconds(now), &meter)
    };
    let value = refs::resolve(row.field.value.expose(), e, &context).text;
    Ok(Some(SecretBytes::new(value.expose().into())))
}

/// `otp_code` (WEB-01.15). Field: an entry id. Reply, as JSON:
/// `{"code","period","seconds"}`: the code without its space (FEA-04.11) and
/// the seconds it still counts (FEA-04.14); or `{"error"}`, the message id of
/// the settings' error state (FEA-04.10, D-04-3).
///
/// # Errors
/// 7 with no open vault, no such entry or no one-time password settings; 1
/// for a field that does not read.
pub fn otp_code(s: &Session, input: &[u8], now: Duration) -> Reply {
    let vault = &s.vault.as_ref().ok_or(Status::Other)?.opened.vault;
    let [id] = fields::<1>(input)?;
    let settings = totp::settings(entry(vault, id)?).ok_or(Status::Other)?;
    if let Some(problem) = settings.problem() {
        let error = match problem {
            Problem::UnsupportedType => "MSG-OTP-UNSUPPORTED",
            Problem::InvalidKey => "MSG-OTP-INVALID-KEY",
            Problem::InvalidStep => "MSG-OTP-INVALID-STEP",
            Problem::InvalidDigits => "MSG-OTP-INVALID-DIGITS",
        };
        return reply(&json!({ "error": error }));
    }
    let now = seconds(now);
    let code = settings.code(now).ok_or(Status::Other)?;
    let left = settings.seconds_left(now).ok_or(Status::Other)?;
    // The code goes into the reply's own buffer alone, which is wiped when it
    // is freed: the text is at most 52 bytes, so the buffer never grows and
    // moves. A code is digits or Steam's letters: nothing to escape.
    let mut out = Vec::with_capacity(64);
    write!(
        out,
        r#"{{"code":"{}","period":{},"seconds":{left}}}"#,
        code.expose(),
        settings.period
    )
    .map_err(|_| Status::Other)?;
    Ok(Some(SecretBytes::new(out)))
}

/// One field the entry view lists, and what it offers.
struct Row<'e> {
    name: &'e str,
    field: &'e Field,
    /// Protected: its text stays in wasm until Show (WEB-01.5).
    show: bool,
    /// Copy is on each protected field, the user name and the website
    /// (WEB-01.11).
    copy: bool,
}

/// The fields the view of `e` lists: the Mac's, without the passkey user name
/// that other apps write, which INT-04.1 counts as a passkey field
/// (WEB-01.11: the Passkey line stands for them all).
fn rows<'e>(vault: &'e Vault, e: &'e Entry) -> impl Iterator<Item = Row<'e>> {
    let listed = view::fields(vault, e).into_iter();
    listed
        .filter(|(name, _)| !view::passkey_field(name))
        .map(|(name, field)| {
            let show = view::is_protected(vault, name, field);
            let copy = show || matches!(name, "UserName" | "URL");
            Row {
                name,
                field,
                show,
                copy,
            }
        })
}

/// The entry `id` names (32 lowercase hex digits), the recycle bin's too; the
/// first in tree order when a file repeats an id, as on the Mac.
fn entry<'v>(vault: &'v Vault, id: &[u8]) -> Result<&'v Entry, Status> {
    let id = text(id).and_then(Id::parse).ok_or(Status::Unreadable)?;
    vault
        .root
        .all_entries()
        .find(|e| e.uuid.0 == *id.as_bytes())
        .ok_or(Status::Other)
}

/// Seconds since the Unix epoch.
fn unix(t: Time) -> i64 {
    t.0.saturating_sub(62_135_596_800)
}

/// A reply of JSON text.
pub(super) fn reply(value: &Value) -> Reply {
    Ok(Some(SecretBytes::new(value.to_string().into_bytes())))
}

#[cfg(test)]
mod tests;

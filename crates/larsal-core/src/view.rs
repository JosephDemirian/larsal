//! What the view of an entry shows (MOD-01.7, MOD-01.8, FEA-04.1, INT-04.51,
//! LD-207): the fields it lists and their order, the ones that stay hidden
//! until Show, the ones that never show, and its passkey line. The Mac's
//! window (larsal-ffi) and the web vault (larsal-web, LD-866) both follow
//! these rules, so a value hidden in one is hidden in the other.
//!
//! Guarantees:
//! - [`shown`] and [`plain`] give no text of a hidden field, and nothing
//!   here copies a value;
//! - [`fields`] lists no one-time password field and no field whose name
//!   starts with [`PASSKEY`].

use crate::export::passkey::FOREIGN_USER;
use crate::totp;
use larsal_model::entry::STANDARD_FIELDS;
use larsal_model::{Entry, Field, Vault};

pub use crate::history::otp_field;
pub use crate::search::run::{PASSKEY, passkey_field};

/// Hidden from the screen until Show (MOD-01.7, LD-207), as `refs` masks: the
/// field's own protected flag, the Password always (F-272, MOD-12.16: a file
/// made elsewhere may store it plain with the vault's flag off), or the
/// vault's flag for a standard field.
#[must_use]
pub fn is_protected(v: &Vault, name: &str, f: &Field) -> bool {
    f.protected || name == "Password" || v.meta.memory_protection.for_field(name)
}

/// The stored text of the field `name`, or `None` when it is hidden
/// ([`is_protected`]). A field the entry does not have is empty text.
#[must_use]
pub fn shown<'e>(v: &Vault, e: &'e Entry, name: &str) -> Option<&'e str> {
    match e.field(name) {
        Some(f) if is_protected(v, name, f) => None,
        Some(f) => Some(f.value.expose()),
        None => Some(""),
    }
}

/// A field's value when its own flag is off; empty otherwise. Only for
/// fields the vault flags never cover; standard fields use [`shown`].
#[must_use]
pub fn plain<'e>(e: &'e Entry, name: &str) -> &'e str {
    match e.field(name) {
        Some(f) if !f.protected => f.value.expose(),
        _ => "",
    }
}

/// The fields the view of `e` lists, in its order: a hidden title (FEA-10.1:
/// it is not in the head, so it is a row with its action), the user name,
/// the password, the URL and the notes, each when not empty; then the custom
/// fields as stored, without the one-time password fields (FEA-04.1) and the
/// passkey fields (MOD-01.8).
#[must_use]
pub fn fields<'e>(v: &Vault, e: &'e Entry) -> Vec<(&'e str, &'e Field)> {
    let standard = |name: &'static str| {
        e.field(name)
            .filter(|f| !f.value.is_empty())
            .map(|f| (name, f))
    };
    let title = standard("Title").filter(|(name, f)| is_protected(v, name, f));
    title
        .into_iter()
        .chain(
            ["UserName", "Password", "URL", "Notes"]
                .into_iter()
                .filter_map(standard),
        )
        .chain(e.fields().filter(|(name, _)| {
            !STANDARD_FIELDS.contains(name) && !otp_field(name) && !name.starts_with(PASSKEY)
        }))
        .collect()
}

/// The fields that hold one-time password settings are there (a list row's
/// mark; `totp::settings` parses them, FEA-04.6).
#[must_use]
pub fn has_totp_fields(e: &Entry) -> bool {
    let filled = |n: &str| e.field(n).is_some_and(|f| !f.value.is_empty());
    let [secret, ..] = totp::FORM_T;
    e.field(totp::SETTINGS).is_some() || filled(totp::OTP) || filled(secret)
}

/// INT-04.2: an entry has a passkey when one of its field names starts
/// with [`PASSKEY`] (case-sensitive); the foreign user-name field alone
/// does not count.
#[must_use]
pub fn has_passkey(e: &Entry) -> bool {
    e.fields().any(|(n, _)| n.starts_with(PASSKEY))
}

/// INT-04.51's one line for an entry that has a passkey: its site (the
/// relying party's id) and its user name ([`passkey_user`]).
#[must_use]
pub fn passkey<'e>(v: &Vault, e: &'e Entry) -> Option<(&'e str, &'e str)> {
    has_passkey(e).then(|| (plain(e, "KPEX_PASSKEY_RELYING_PARTY"), passkey_user(v, e)))
}

/// INT-04.4: the passkey user name is the foreign field's when that field
/// exists, else `KPEX_PASSKEY_USERNAME`'s; an empty one falls back to the
/// entry's user name (LD-207: the vault's flag for UserName counts too).
#[must_use]
pub fn passkey_user<'e>(v: &Vault, e: &'e Entry) -> &'e str {
    // The foreign user-name field's name, from its stored bytes.
    let foreign = core::str::from_utf8(&FOREIGN_USER).unwrap_or("");
    let name = if e.field(foreign).is_some() {
        foreign
    } else {
        "KPEX_PASSKEY_USERNAME"
    };
    let user = plain(e, name);
    if user.is_empty() {
        shown(v, e, "UserName").unwrap_or_default()
    } else {
        user
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use larsal_crypto::secret::SecretString;
    use larsal_model::{Group, Time, Uuid};

    fn entry(fields: &[(&str, &str, bool)]) -> Entry {
        let mut e = Entry::new(Uuid([2; 16]), Time::default());
        for (name, value, protected) in fields {
            e.set_field(
                (*name).to_owned(),
                Field {
                    value: SecretString::new((*value).to_owned()),
                    protected: *protected,
                },
            );
        }
        e
    }

    fn vault() -> Vault {
        let root = Group::new(Uuid([1; 16]), "Demo".into(), Time::default());
        Vault::new(root, Time::default())
    }

    /// The order, what is hidden, and what is never listed.
    #[test]
    fn fea10_1_mod01_8_the_view_lists_fields_in_order_and_hides_by_both_flags() {
        let foreign = String::from_utf8(FOREIGN_USER.to_vec()).unwrap();
        let mut v = vault();
        let mut e = entry(&[
            ("Zone", "b", false),
            ("Answer", "a", true),
            ("otp", "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ", true),
            ("TOTP Seed", "GEZDGNBVGY3TQOJQ", true),
            ("TOTP Settings", "30;6", false),
            ("TimeOtp-Length", "8", false),
            ("KPEX_PASSKEY_RELYING_PARTY", "example.com", false),
            ("KPEX_PASSKEY_USERNAME", "alice", false),
            (&foreign, "ada", false),
            ("Notes", "n", false),
            ("URL", "https://example.com", false),
            ("Password", "demo-pw", false),
            ("UserName", "", false),
            ("Title", "Demo", false),
        ]);
        let listed = |v: &Vault, e: &Entry| -> Vec<(String, bool)> {
            fields(v, e)
                .into_iter()
                .map(|(n, f)| (n.to_owned(), is_protected(v, n, f)))
                .collect()
        };
        let row = |n: &str, hidden: bool| (n.to_owned(), hidden);
        let custom = [
            row("Answer", true),
            row(&foreign, false),
            row("Zone", false),
        ];
        // The vault's flag hides the password (its default), whose own flag
        // is off; an empty user name and a title in the head are no rows.
        let mut want = vec![
            row("Password", true),
            row("URL", false),
            row("Notes", false),
        ];
        want.extend(custom.clone());
        assert_eq!(listed(&v, &e), want);
        // A hidden title and a hidden user name.
        v.meta.memory_protection.title = true;
        v.meta.memory_protection.user_name = true;
        e.set_field(
            "UserName".into(),
            Field {
                value: SecretString::new("demo-user".into()),
                protected: false,
            },
        );
        let mut want = vec![
            row("Title", true),
            row("UserName", true),
            row("Password", true),
            row("URL", false),
            row("Notes", false),
        ];
        want.extend(custom);
        assert_eq!(listed(&v, &e), want);
        for name in ["Title", "UserName", "Password", "Answer"] {
            assert_eq!(shown(&v, &e, name), None, "{name}");
        }
        assert_eq!(shown(&v, &e, "URL"), Some("https://example.com"));
        assert_eq!(shown(&v, &e, "No such field"), Some(""));
        assert_eq!(passkey(&v, &e), Some(("example.com", "ada")));
    }

    /// F-272 (MOD-12.16): with the vault's ProtectPassword off, a Password
    /// stored without a flag of its own stays hidden; a custom field of a
    /// look-alike name does not.
    #[test]
    fn f272_the_password_stays_hidden_with_the_vaults_flag_off() {
        let mut v = vault();
        v.meta.memory_protection.password = false;
        let e = entry(&[
            ("Password", "demo-plain-pass", false),
            ("password", "look-alike", false),
        ]);
        let hidden: Vec<(&str, bool)> = fields(&v, &e)
            .into_iter()
            .map(|(n, f)| (n, is_protected(&v, n, f)))
            .collect();
        assert_eq!(hidden, [("Password", true), ("password", false)]);
        assert_eq!(shown(&v, &e, "Password"), None);
        assert_eq!(shown(&v, &e, "password"), Some("look-alike"));
    }

    /// INT-04.4: an empty passkey user name falls back to the entry's, which
    /// stays hidden when the vault hides it.
    #[test]
    fn int04_4_the_passkey_line_falls_back_to_a_user_name_that_shows() {
        let mut v = vault();
        let e = entry(&[
            ("KPEX_PASSKEY_RELYING_PARTY", "example.com", false),
            ("KPEX_PASSKEY_USERNAME", "", false),
            ("UserName", "demo-user", false),
        ]);
        assert_eq!(passkey(&v, &e), Some(("example.com", "demo-user")));
        v.meta.memory_protection.user_name = true;
        assert_eq!(passkey(&v, &e), Some(("example.com", "")));
        assert_eq!(passkey(&v, &entry(&[("Title", "Demo", false)])), None);
    }
}

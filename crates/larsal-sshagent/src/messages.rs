//! The messages of spec INT-06, in the card's words, as data. ‹…› marks a
//! placeholder. Swift shows them; Rust fills them.
//!
//! E24-S3a (LD-385, LD-390): the system agent's messages are retired, never
//! reused: MI06-01 to MI06-04, MI06-19, MI06-21, MI06-22, MI06-26, MI06-28,
//! MI06-33 and MI06-34 ([`RETIRED`]). MI06-20, MI06-25 and MI06-32 take the
//! own agent's words and MI06-38 and MI06-39 are new (proposed-cards.md).
//! E24-S3d: MI06-40 to MI06-43, a key on a security key (proposed-cards.md).
//! E24-S3b's question (INT-06.E24.19) took the words of MI06-29, MI06-30,
//! MI06-31 and MI06-37, which are retired too (E24-S3c, finding F-952): the
//! question's words come from `server::Question`.
//!
//! Guarantees: placeholders are filled in one pass, so text inside a value
//! (an entry title, a path) is never expanded again; no message holds a
//! secret, because no [`Error`] holds one.

use crate::Error;

/// Every message of the card in use, by ID, rising.
pub const MESSAGES: [(&str, &str); 28] = [
    (
        "MI06-05",
        "This key is already loaded from another open vault, ‹vault name›. Lock that vault or remove the key there first.",
    ),
    ("MI06-06", "“‹title›” has no attachment named ‹name›."),
    ("MI06-07", "Larsal can't open the key file ‹path›."),
    (
        "MI06-08",
        "‹name› is over 1 MiB, so it can't be an SSH key.",
    ),
    ("MI06-09", "‹name› has no content."),
    (
        "MI06-10",
        "‹name› is not an SSH private key Larsal can read.",
    ),
    (
        "MI06-11",
        "‹name› uses an older key format. Convert a copy with \"ssh-keygen -p -f ‹file›\", then use the converted file.",
    ),
    (
        "MI06-12",
        "‹name› is a DSA key, which OpenSSH no longer supports. Use an Ed25519 key instead.",
    ),
    (
        "MI06-13",
        "‹name› uses ‹cipher or type›, which Larsal can't read.",
    ),
    (
        "MI06-14",
        "This key is protected by a passphrase. Put the passphrase in the entry's Password field.",
    ),
    ("MI06-15", "The entry's password does not unlock this key."),
    (
        "MI06-16",
        "This key's passphrase protection uses ‹n› rounds; Larsal allows at most 1,000. Protect it again with fewer rounds, for example \"ssh-keygen -p -a 100 -f ‹file›\".",
    ),
    ("MI06-17", "The time limit must be at least 1 minute."),
    (
        "MI06-18",
        "Some SSH keys were not loaded: ‹titles›. Button \"Details\" lists each title with its message.",
    ),
    // LD-390: Remove All Keys removes Larsal's loaded keys only.
    (
        "MI06-20",
        "Every key Larsal loaded was removed from Larsal's SSH agent. Keys added to other agents stay there.",
    ),
    ("MI06-23", "Loaded in agent / Loaded / Not loaded"),
    (
        "MI06-24",
        "Larsal can't read this entry's SSH settings. Saving this page replaces them.",
    ),
    // LD-387: every key leaves at lock, whatever the old remove-on-lock option.
    (
        "MI06-25",
        "Removed when the vault locks / , removed after ‹n› min",
    ),
    ("MI06-27", "Shown after the key is unlocked"),
    // The frame `ssh-agent` (E24 proposals): socket, setup line, Copy Setup Line.
    (
        "MI06-32",
        "Socket · ‹path›. Setup for selected hosts: IdentityAgent \"‹path›\". Button \"Copy Setup Line\"; toast after copying: Setup line copied.",
    ),
    ("MI06-35", "Public key copied / Fingerprint copied"),
    (
        "MI06-36",
        "Choose the private key: an attachment or a file.",
    ),
    // INT-06.E24.29's fixed message for a key type with no reviewed backend.
    ("MI06-38", "Key type needs a reviewed signing backend"),
    // The frame `ssh-agent`'s note (LD-385: earlier copies are disclosed).
    (
        "MI06-39",
        "No system-agent keys are forwarded. Existing copies elsewhere must be removed or revoked separately.",
    ),
    // E24-S3d (INT-06.E24.17; proposed-cards.md): a key on a security key.
    // While it waits for the touch: M06-35's words.
    ("MI06-40", "Waiting for a touch on the security key…"),
    // No device: M06-17's words.
    (
        "MI06-41",
        "Your security key is not connected. Plug it in, then try again.",
    ),
    // No touch before the request's deadline: M06-18's words.
    (
        "MI06-42",
        "The security key was not touched in time. Try again, and touch the key when it flashes.",
    ),
    // A refused handle, a malformed reply or another device failure.
    ("MI06-43", "Signature could not be made"),
];

/// The system agent's messages E24-S3a retired (LD-385, LD-390), and the
/// old question's E24-S3b replaced (INT-06.E24.19; F-952). Their IDs are
/// never reused.
pub const RETIRED: [&str; 15] = [
    "MI06-01", "MI06-02", "MI06-03", "MI06-04", "MI06-19", "MI06-21", "MI06-22", "MI06-26",
    "MI06-28", "MI06-29", "MI06-30", "MI06-31", "MI06-33", "MI06-34", "MI06-37",
];

/// The card's text for `id`, placeholders unfilled; `None` for an unknown or
/// retired ID.
#[must_use]
pub fn text(id: &str) -> Option<&'static str> {
    MESSAGES.iter().find(|(i, _)| *i == id).map(|(_, t)| *t)
}

/// What the caller knows and the error does not, for its message.
#[derive(Debug, Clone, Copy, Default)]
pub struct Names<'a> {
    /// The entry title (‹title›).
    pub title: &'a str,
    /// The key attachment name or file name (‹name›).
    pub name: &'a str,
    /// The key file path for the `ssh-keygen` advice (‹file›).
    pub file: &'a str,
}

impl Error {
    /// The card's message ID for this error.
    #[must_use]
    pub fn id(&self) -> &'static str {
        match self {
            Self::TooLarge => "MI06-08",
            Self::Empty => "MI06-09",
            Self::NotAKey => "MI06-10",
            Self::OldFormat => "MI06-11",
            Self::Dsa => "MI06-12",
            Self::Unsupported(_) => "MI06-13",
            Self::NoPassphrase => "MI06-14",
            Self::WrongPassphrase => "MI06-15",
            Self::TooManyRounds(_) => "MI06-16",
            Self::Lifetime => "MI06-17",
            Self::OtherVault(_) => "MI06-05",
            Self::NoAttachment => "MI06-06",
            Self::CannotOpen { .. } => "MI06-07",
            Self::SettingsUnreadable => "MI06-24",
            Self::NeedsBackend => "MI06-38",
        }
    }

    /// The message the screen shows, in the card's words, filled from this
    /// error and `names`.
    #[must_use]
    pub fn message(&self, names: &Names<'_>) -> String {
        let (path, what, rounds) = match self {
            Self::CannotOpen { path } => (path.display().to_string(), String::new(), String::new()),
            Self::Unsupported(what) | Self::OtherVault(what) => {
                (String::new(), what.clone(), String::new())
            }
            Self::TooManyRounds(n) => (String::new(), String::new(), n.to_string()),
            _ => Default::default(),
        };
        let values = [
            ("‹title›", names.title),
            ("‹name›", names.name),
            ("‹file›", names.file),
            ("‹path›", path.as_str()),
            ("‹cipher or type›", what.as_str()),
            ("‹vault name›", what.as_str()),
            ("‹n›", rounds.as_str()),
        ];
        fill(text(self.id()).unwrap_or_default(), &values)
    }
}

/// Replaces each ‹…› placeholder of `text` that `values` names, in one pass.
#[must_use]
pub fn fill(text: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, from)) = rest.find('‹').and_then(|i| rest.split_at_checked(i)) {
        out.push_str(before);
        let Some((mark, after)) = from
            .find('›')
            .and_then(|i| from.split_at_checked(i.saturating_add('›'.len_utf8())))
        else {
            rest = from;
            break;
        };
        out.push_str(
            values
                .iter()
                .find(|(k, _)| *k == mark)
                .map_or(mark, |(_, v)| v),
        );
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// E24-S3a: every ID once, rising; the retired ones are gone for good.
    #[test]
    fn table_has_every_id_once_in_order() {
        let ids: Vec<&str> = MESSAGES.iter().map(|(id, _)| *id).collect();
        for pair in ids.windows(2) {
            assert!(pair[0] < pair[1], "{pair:?}");
        }
        for (id, text) in MESSAGES {
            assert!(id.starts_with("MI06-") && id.len() == 7, "{id}");
            assert!(!text.is_empty());
        }
        for id in RETIRED {
            assert_eq!(text(id), None, "{id} is retired");
        }
        // Every number from 1 to the last is in use or retired.
        let last: usize = ids.last().unwrap()[5..].parse().unwrap();
        for n in 1..=last {
            let id = format!("MI06-{n:02}");
            assert!(
                text(&id).is_some() != RETIRED.contains(&id.as_str()),
                "{id}"
            );
        }
    }

    #[test]
    fn messages_fill_in_the_cards_words() {
        let names = Names {
            title: "Server root · web-01",
            name: "id_ed25519",
            file: "/tmp/k",
        };
        assert_eq!(
            Error::TooManyRounds(1001).message(&names),
            "This key's passphrase protection uses 1001 rounds; Larsal allows at most 1,000. Protect it again with fewer rounds, for example \"ssh-keygen -p -a 100 -f /tmp/k\"."
        );
        assert_eq!(
            Error::Unsupported("3des-cbc".into()).message(&names),
            "id_ed25519 uses 3des-cbc, which Larsal can't read."
        );
        let path = PathBuf::from("/tmp/a.key");
        assert_eq!(
            Error::CannotOpen { path }.message(&names),
            "Larsal can't open the key file /tmp/a.key."
        );
        // INT-06.E24.29's exact words.
        assert_eq!(
            Error::NeedsBackend.message(&names),
            "Key type needs a reviewed signing backend"
        );
    }

    #[test]
    fn fill_is_one_pass() {
        let title = "‹name›";
        assert_eq!(
            fill(
                "“‹title›” has ‹name› ‹other›",
                &[("‹title›", title), ("‹name›", "x")]
            ),
            "“‹name›” has x ‹other›"
        );
        assert_eq!(fill("open ‹ end", &[]), "open ‹ end");
    }
}

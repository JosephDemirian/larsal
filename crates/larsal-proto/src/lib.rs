//! Larsal's sync wire format (E16; spec SYN-01), shared by Larsal's sync server
//! and its client.
//!
//! It also holds what the Mac and the web vault run in common with no
//! network (E20-S7): [`compare`] (SYN-05's two roles and the seal's opening),
//! [`kit`] (the Recovery Kit's text) and [`unlock`] (the account blob and the
//! checks of an account keys record).
//!
//! E16-S3 holds the parts the server skeleton needs: [`limits`] (every size
//! and time of SYN-01.10 and SYN-01.11), [`routes`] (the paths it serves and
//! the 404 and 405 rule of SYN-01.3) and [`messages`] (the record rules of
//! SYN-01.8, the health record of SYN-01.14 and the error body of SYN-01.9).
//! E16-S4 adds the vault routes, their ETag and precondition rules and the
//! vault records (SYN-01.6). E16-S5 adds the account and sign-in routes and
//! records, the session header (SYN-01.4, SYN-01.5, SYN-04), [`signin`] (the
//! message a device key signs) and [`wrap`] (the wrap record and its limit,
//! LD-305 (5): 4 KiB, then 16 KiB for E25-S3's hybrid record, CRY-05.14).
//! E17-S1 adds [`account`]: the account keys and recovery records, the
//! upload signature's message and header, and the key-file part's wrap info
//! (SYN-06, SYN-01.7). E17-S2 adds [`approval`] (the approval code, the
//! compare's field lists and the approval records of SYN-05 and SYN-06.11)
//! and [`base32`] (the kit's and the approval code's text). E18-S2 adds
//! [`members`]: the signed member list (SHR-02), its records, the accept
//! steps and the family policy that client and server both run (SHR-02.6),
//! and the group routes (SHR-02.8). E18-S3 adds [`share`]: the shared
//! vault's key check, wrap info, upload signature and headers, and the wrap
//! routes' records (SHR-01, SHR-03.10). Later stories add their routes and
//! records here.
//! E20-S5 adds [`webauthn`]: the reader of a passkey's answers and the records
//! of the web vault's sign-in routes (WEB-03). E20-S9 adds [`prf`]: a browser's
//! account secret under its passkey's PRF output, sealed and opened by
//! larsal-web, and the record that carries it (SYN-06.18).
//!
//! Guarantees: every reader takes untrusted bytes and never panics; a record
//! over its size limit is refused before it is parsed. This crate never
//! names larsal-format, larsal-core or larsal-platform: the server links it, and the
//! server never links the vault reader (P16).
#![forbid(unsafe_code)]
// Rust rule 4: records come from the network. Test code is exempt via clippy.toml.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
#![deny(missing_docs)]

pub mod account;
pub mod approval;
pub mod base32;
pub mod limits;
pub mod members;
pub mod messages;
pub mod prf;
pub mod routes;
pub mod share;
pub mod signin;
pub mod webauthn;
pub mod wrap;

// E20-S7: no wire format, but the code larsal-sync and larsal-web both run.
pub mod compare;
pub mod kit;
pub mod unlock;

use std::fmt;

/// Why a record was refused (SYN-01.8). It never holds text from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// More bytes than the record's limit (SYN-01.10).
    TooLarge,
    /// Not one JSON value (RFC 8259), or an object with a repeated key.
    NotJson,
    /// The value is not one JSON object.
    NotObject,
    /// Arrays and objects nest deeper than [`limits::MAX_RECORD_DEPTH`].
    TooDeep,
    /// A field the record needs is missing.
    Missing(&'static str),
    /// A field has the wrong type, or a number outside its range.
    Invalid(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TooLarge => f.write_str("the record is over its size limit"),
            Error::NotJson => f.write_str("the record is not valid JSON"),
            Error::NotObject => f.write_str("the record is not one JSON object"),
            Error::TooDeep => f.write_str("the record nests too deep"),
            Error::Missing(field) => write!(f, "the record has no {field} field"),
            Error::Invalid(field) => write!(f, "the record's {field} field is not valid"),
        }
    }
}

impl std::error::Error for Error {}

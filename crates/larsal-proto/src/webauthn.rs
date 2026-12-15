//! A passkey's answers as WebAuthn Level 3 writes them, and the records of
//! the web vault's sign-in routes (E20-S5; spec WEB-03). Larsal's server and
//! larsal-web read a passkey with this one reader.
//!
//! [`ClientData`] is the JSON the browser wrote, [`AuthenticatorData`] what
//! the authenticator signed, and [`attestation`] reads the CBOR attestation
//! object of a new passkey with the COSE key in it. They check the form, and
//! that a new passkey is one Larsal takes: attestation `none`, ES256 on P-256
//! (WEB-03.5 steps 5, 6, 13, 20 to 22). Whether the origin, the challenge, the
//! RP ID, the flags and the signature are right is the server's check
//! (larsal-server `webauthn.rs`).
//!
//! Guarantees: every reader takes untrusted bytes, checks their length before
//! it reads them, and never panics. CBOR is read in the one form the standard
//! lets an authenticator write (`webauthn/cbor.rs`). What an extension says
//! is read past and never used.

mod cbor;
mod records;

pub use records::{
    WebClaim, WebClaimExisting, WebRecoverySession, WebRecoverySignIn, WebRegistered,
    WebRegistration, WebRegistrationChallenge, WebSession, WebSignIn,
};

use crate::Error;
use crate::limits::{AUTHENTICATOR_DATA, CREDENTIAL_ID, MAX_ATTESTATION_OBJECT, MAX_CLIENT_DATA};
use crate::messages::{array, read_record, text};
use cbor::Cbor;
use larsal_crypto::sign;
use std::fmt;

/// Flag UP: the user was present (section 6.1).
pub const USER_PRESENT: u8 = 1;
/// Flag UV: the authenticator verified the user.
pub const USER_VERIFIED: u8 = 1 << 2;
/// Flag BE: the passkey may be backed up, that is, synced.
pub const BACKUP_ELIGIBLE: u8 = 1 << 3;
/// Flag BS: the passkey is backed up now.
pub const BACKED_UP: u8 = 1 << 4;
/// Flag AT: attested credential data follows the sign count.
const ATTESTED: u8 = 1 << 6;
/// Flag ED: extension data comes last.
const EXTENSIONS: u8 = 1 << 7;

/// What the browser says it did: the members of the client data JSON that
/// Larsal checks (section 5.8.1). Any other member is ignored, since later
/// versions may add some.
///
/// Guarantees: the `Debug` output hides everything, the challenge with it
/// (SYN-01.13).
#[derive(Clone, PartialEq, Eq)]
pub struct ClientData {
    /// `type`: `webauthn.create` or `webauthn.get`.
    pub kind: String,
    /// `challenge`: the nonce it answers.
    pub challenge: [u8; 32],
    /// `origin`: the page's origin as the browser writes it.
    pub origin: String,
    /// True when the page was in a frame of another origin: `crossOrigin` is
    /// true, or there is a `topOrigin`.
    pub framed: bool,
}

impl ClientData {
    /// Reads the bytes the browser gave, at most [`MAX_CLIENT_DATA`]: UTF-8,
    /// with one byte order mark at the front dropped as the standard's UTF-8
    /// decode does, then one JSON object with no repeated key.
    ///
    /// # Errors
    /// As [`read_record`], or a missing or invalid member: a challenge that is
    /// not the base64url of 32 bytes, a `crossOrigin` that is not a boolean.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_CLIENT_DATA {
            return Err(Error::TooLarge);
        }
        let json = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
        let map = read_record(json, MAX_CLIENT_DATA)?;
        let cross_origin = match map.get("crossOrigin") {
            Some(value) => value.as_bool().ok_or(Error::Invalid("crossOrigin"))?,
            None => false,
        };
        Ok(Self {
            kind: text(&map, "type")?.to_owned(),
            challenge: array(&map, "challenge")?,
            origin: text(&map, "origin")?.to_owned(),
            framed: cross_origin || map.contains_key("topOrigin"),
        })
    }
}

impl fmt::Debug for ClientData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientData([hidden])")
    }
}

/// What the authenticator wrote (section 6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatorData {
    /// The SHA-256 of the RP ID the passkey is for.
    pub rp_id_hash: [u8; 32],
    flags: u8,
    /// The signature counter: 0 from an authenticator that keeps none.
    pub sign_count: u32,
}

/// A new passkey: attested credential data (section 6.5.1) without the
/// authenticator's model, which Larsal does not use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// The credential id.
    pub id: Vec<u8>,
    /// Its ES256 key: 65 SEC1 bytes, `04 ‖ x ‖ y`, of a point on P-256.
    pub public_key: [u8; 65],
}

impl AuthenticatorData {
    /// Reads what an authenticator signed at a sign-in, of a length in
    /// [`AUTHENTICATOR_DATA`]. It attests no credential: section 6.1 lets
    /// only a registration set the AT flag.
    ///
    /// # Errors
    /// [`Error::Invalid`] for any other form.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        match parts(bytes) {
            Some((data, None)) if AUTHENTICATOR_DATA.contains(&bytes.len()) => Ok(data),
            _ => Err(Error::Invalid("authenticator_data")),
        }
    }

    /// True when every flag of `flags` (a sum of this module's) is set.
    #[must_use]
    pub fn has(&self, flags: u8) -> bool {
        self.flags & flags == flags
    }
}

/// Authenticator data with nothing after it, and the credential it attests.
fn parts(bytes: &[u8]) -> Option<(AuthenticatorData, Option<Credential>)> {
    let mut rest = Cbor(bytes);
    let rp_id_hash = rest.array()?;
    let [flags] = rest.array()?;
    let sign_count = u32::from_be_bytes(rest.array()?);
    let mut credential = None;
    if flags & ATTESTED != 0 {
        // The authenticator's model (AAGUID).
        rest.take(16)?;
        let len = usize::from(u16::from_be_bytes(rest.array()?));
        let id = rest.take(len).filter(|_| CREDENTIAL_ID.contains(&len))?;
        credential = Some(Credential {
            id: id.to_vec(),
            public_key: es256_key(&mut rest)?,
        });
    }
    if flags & EXTENSIONS != 0 {
        rest.skip_map()?;
    }
    let data = AuthenticatorData {
        rp_id_hash,
        flags,
        sign_count,
    };
    rest.0.is_empty().then_some((data, credential))
}

/// A COSE key (RFC 9052 section 7, RFC 9053 sections 2.1 and 7.1) that is
/// ES256 on P-256, as 65 SEC1 bytes: `kty` EC2, `alg` ES256, `crv` P-256, `x`
/// and `y` of 32 bytes each, and no other label (section 6.5.1 lets none in).
/// The point is checked as CRY-04.4 says.
fn es256_key(rest: &mut Cbor<'_>) -> Option<[u8; 65]> {
    if rest.map()? != 5 {
        return None;
    }
    for expected in [1, 2, 3, -7, -1, 1, -2] {
        (rest.int()? == expected).then_some(())?;
    }
    let x = rest.bytes()?;
    (rest.int()? == -3).then_some(())?;
    let y = rest.bytes().filter(|y| x.len() == 32 && y.len() == 32)?;
    let key: [u8; 65] = [&[4u8][..], x, y].concat().try_into().ok()?;
    sign::p256_public_ok(&key).then_some(key)
}

/// Reads a new passkey's attestation object (section 6.5.4) of at most
/// [`MAX_ATTESTATION_OBJECT`] bytes: a CBOR map of `fmt`, which is `none`, an
/// empty `attStmt`, and `authData`, which attests a credential.
///
/// # Errors
/// [`Error::TooLarge`], or [`Error::Invalid`] for any other form: another
/// attestation, a credential id outside [`CREDENTIAL_ID`], a key that is not
/// ES256 on P-256, extension data that is not one CBOR map, a byte too many.
pub fn attestation(bytes: &[u8]) -> Result<(AuthenticatorData, Credential), Error> {
    if bytes.len() > MAX_ATTESTATION_OBJECT {
        return Err(Error::TooLarge);
    }
    match none_attestation(bytes).and_then(parts) {
        Some((data, Some(credential))) => Ok((data, credential)),
        _ => Err(Error::Invalid("attestation_object")),
    }
}

/// The `authData` of an attestation object with attestation `none`.
fn none_attestation(bytes: &[u8]) -> Option<&[u8]> {
    let mut rest = Cbor(bytes);
    let none = rest.map()? == 3
        && rest.text()? == "fmt"
        && rest.text()? == "none"
        && rest.text()? == "attStmt"
        && rest.map()? == 0
        && rest.text()? == "authData";
    let data = rest.bytes()?;
    (none && rest.0.is_empty()).then_some(data)
}

#[cfg(test)]
mod tests;

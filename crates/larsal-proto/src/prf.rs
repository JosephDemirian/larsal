//! The PRF blob (E20-S9; SYN-06.18, WEB-03.13): a browser's account secret
//! `S_acct` as the server keeps it, under a key that only the browser's
//! passkey gives. larsal-web seals and opens it; the server holds it as
//! [`PrfBlob`] carries it and reads nothing of it but its length.
//!
//! The passkey answers [`INPUT`] with its PRF output `P`. `K_prf` is
//! HKDF-SHA256 with input key material `P`, salt the account id and info the
//! field list (`sync-web-prf-key-v1`, the credential id). The blob is
//! `version (2) ‖ nonce (12) ‖ ciphertext (32) ‖ tag (16)`: AES-256-GCM of
//! `S_acct`, with the field list (`sync-web-prf-blob-v1`, the account id, the
//! credential id, the version) as its associated data.
//!
//! Guarantees: `P`, `K_prf` and `S_acct` live only in `SecretBytes`, wiped on
//! drop; every blob has a fresh nonce from larsal-crypto's random source; a
//! blob made for another passkey, credential id or account, of another
//! version or length, or with one changed byte does not open, and no error
//! says which it was. Crypto only through larsal-crypto.

use crate::limits::MAX_JSON;
use crate::messages::{AccountId, array, b64, read_record, write};
use larsal_crypto::secret::SecretBytes;
use larsal_crypto::{Error, sign, wrap};

/// The blob's length (SYN-06.18).
pub const BLOB_LEN: usize = 62;
/// The length of a PRF output (WebAuthn Level 3, section 10.1.4).
pub const OUTPUT_LEN: usize = 32;
/// `P_in`, what the page asks every passkey's PRF with (WEB-03.13): the
/// SHA-256 of the field list (`sync-web-prf-input-v1`). The page holds these
/// 32 bytes as they stand here.
pub const INPUT: [u8; 32] = [
    0x94, 0x95, 0x35, 0x20, 0xce, 0x93, 0xb5, 0x15, 0xb5, 0x71, 0xc8, 0x9f, 0x7e, 0xce, 0xbf, 0x62,
    0x7b, 0xed, 0x6a, 0x8e, 0xeb, 0xe0, 0xa3, 0x80, 0x73, 0x7d, 0x8e, 0x2a, 0x13, 0x5c, 0xa8, 0x34,
];
/// The one version this build writes and reads, as the blob begins.
const VERSION: [u8; 2] = 1u16.to_be_bytes();

/// `K_prf` (SYN-06.18).
fn key(output: &SecretBytes, account: &AccountId, credential: &[u8]) -> Result<SecretBytes, Error> {
    let info = sign::field_list(&[b"sync-web-prf-key-v1", credential])?;
    wrap::hkdf_sha256(account.as_bytes(), output, &info)
}

/// The associated data (SYN-06.18).
fn aad(account: &AccountId, credential: &[u8]) -> Result<Vec<u8>, Error> {
    sign::field_list(&[
        b"sync-web-prf-blob-v1",
        account.as_bytes(),
        credential,
        &VERSION,
    ])
}

/// The blob of `secret` (`S_acct`) for `account`, under the PRF `output` of
/// the passkey with the id `credential`.
///
/// # Errors
/// [`Error::RandomSource`] when the nonce's draw fails; [`Error::KeyLength`]
/// for a secret that is not 32 bytes.
pub fn seal(
    output: &SecretBytes,
    account: &AccountId,
    credential: &[u8],
    secret: &SecretBytes,
) -> Result<[u8; BLOB_LEN], Error> {
    let key = key(output, account, credential)?;
    let sealed = wrap::seal(&key, &aad(account, credential)?, secret.expose())?;
    let blob = [&VERSION[..], &sealed].concat();
    blob.try_into().map_err(|_| Error::KeyLength)
}

/// The account secret of `blob`.
///
/// # Errors
/// [`Error::WrapInvalid`] for every blob that [`seal`] did not make with the
/// same `output`, `account` and `credential`, whatever is wrong with it.
pub fn open(
    output: &SecretBytes,
    account: &AccountId,
    credential: &[u8],
    blob: &[u8],
) -> Result<SecretBytes, Error> {
    let sealed = blob
        .strip_prefix(&VERSION)
        .filter(|_| blob.len() == BLOB_LEN)
        .ok_or(Error::WrapInvalid)?;
    let key = key(output, account, credential)?;
    wrap::open(&key, &aad(account, credential)?, sealed)
}

/// `PUT` and `GET /v1/web/prf` (WEB-03.8): the blob of one browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrfBlob {
    /// What [`seal`] gave.
    pub blob: [u8; BLOB_LEN],
}

impl PrfBlob {
    /// Reads the record: [`BLOB_LEN`] bytes, of any content.
    ///
    /// # Errors
    /// As [`read_record`], or a missing or invalid field.
    pub fn read(bytes: &[u8]) -> Result<Self, crate::Error> {
        let map = read_record(bytes, MAX_JSON)?;
        Ok(Self {
            blob: array(&map, "blob")?,
        })
    }

    /// The record's bytes.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        write(&larsal_model::json!({"blob": b64(&self.blob)}))
    }
}

#[cfg(test)]
mod tests;

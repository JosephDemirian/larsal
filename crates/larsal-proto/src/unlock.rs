//! The account blob, the recovery key's seed (SYN-06.4, SYN-06.5) and the
//! two checks of an account keys record (SYN-06.6, CRY-05.8) with no network
//! and no store (E17-S1, moved here from larsal-sync by E20-S7): the Mac and
//! the web vault unlock an account with these same pieces, each in its own
//! card's order (SYN-06.11 and SYN-06.12; WEB-01.7).
//!
//! The blob is `version (2) ‖ salt (32) ‖ nonce (12) ‖ ciphertext (96) ‖
//! tag (16)`, 158 bytes. `S_acct`, the blob's plaintext and the recovery
//! seed live only in `SecretBytes`, wiped on drop; no error says which of
//! the two secrets was wrong. Crypto only through larsal-crypto.

use crate::account::AccountKeys as KeysRecord;
use crate::messages::AccountId;
use larsal_crypto::account::{AccountKeys, BLOB_PLAINTEXT, check_kem_binding, pins_match};
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_crypto::{Error, random, sign, wrap};

/// SYN-06.4: the one blob version this build writes and reads.
pub const BLOB_VERSION: u16 = 1;
/// SYN-06.4: version (2) ‖ salt (32) ‖ nonce (12) ‖ ciphertext (96) ‖ tag (16).
pub const BLOB_LEN: usize = 158;
/// The label of the blob's associated data (CRY-04.2, SYN-06.4).
const BLOB_LABEL: &[u8] = b"sync-account-blob-v1";
/// The info of the recovery key's HKDF (SYN-06.5).
const RECOVERY_INFO: &[u8] = b"sync-recovery-key-v1";

/// SYN-06.4's associated data: the field list (`sync-account-blob-v1`,
/// `account_id`, the version as a u16 big endian, the salt).
///
/// # Errors
/// Never in practice (the fields are short).
pub fn blob_aad(account: &AccountId, version: u16, salt: &[u8; 32]) -> Result<Vec<u8>, Error> {
    sign::field_list(&[BLOB_LABEL, account.as_bytes(), &version.to_be_bytes(), salt])
}

/// SYN-06.4: the blob of `keys` for `account` under `password`, with a
/// fresh 32-byte salt from larsal-crypto's random source.
///
/// # Errors
/// As [`make_blob_with`], or [`Error::RandomSource`].
pub fn make_blob(
    keys: &AccountKeys,
    account: &AccountId,
    password: &SecretString,
) -> Result<Vec<u8>, Error> {
    let mut salt = [0u8; 32];
    random::fill(&mut salt)?;
    make_blob_with(keys, account, password, &salt)
}

/// [`make_blob`] with the salt `salt` (SYN-06 T03's known value).
///
/// # Errors
/// [`Error::KdfSettings`] when the Argon2 memory cannot be allocated;
/// [`Error::RandomSource`] when the nonce's draw fails.
pub fn make_blob_with(
    keys: &AccountKeys,
    account: &AccountId,
    password: &SecretString,
    salt: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    let key = wrap::account_key(password, salt, keys.account_secret(), account.as_bytes())?;
    let aad = blob_aad(account, BLOB_VERSION, salt)?;
    let sealed = wrap::seal(&key, &aad, keys.blob_plaintext().expose())?;
    let mut blob = Vec::with_capacity(BLOB_LEN);
    blob.extend_from_slice(&BLOB_VERSION.to_be_bytes());
    blob.extend_from_slice(salt);
    blob.extend_from_slice(&sealed);
    Ok(blob)
}

/// An account blob of this build's version and length, not opened yet: it
/// is read before any Argon2id run.
pub struct Blob<'a> {
    salt: &'a [u8; 32],
    sealed: &'a [u8],
}

impl<'a> Blob<'a> {
    /// Reads the version first, then the length.
    ///
    /// # Errors
    /// [`Error::Unsupported`] for another version; [`Error::WrapInvalid`]
    /// for another length.
    pub fn read(blob: &'a [u8]) -> Result<Self, Error> {
        let (version, rest) = blob.split_first_chunk::<2>().ok_or(Error::WrapInvalid)?;
        if u16::from_be_bytes(*version) != BLOB_VERSION {
            return Err(Error::Unsupported);
        }
        if blob.len() != BLOB_LEN {
            return Err(Error::WrapInvalid);
        }
        let (salt, sealed) = rest.split_first_chunk::<32>().ok_or(Error::WrapInvalid)?;
        Ok(Self { salt, sealed })
    }

    /// The blob's plaintext under `secret` (`S_acct`) and `password`, after
    /// one Argon2id run ([`wrap::account_key`]).
    ///
    /// # Errors
    /// [`Error::KdfSettings`] when the Argon2 memory cannot be allocated;
    /// [`Error::WrapInvalid`] for a changed byte, the wrong secret or the
    /// wrong password, never which.
    pub fn open(
        &self,
        account: &AccountId,
        secret: &SecretBytes,
        password: &SecretString,
    ) -> Result<SecretBytes, Error> {
        let key = wrap::account_key(password, self.salt, secret, account.as_bytes())?;
        let aad = blob_aad(account, BLOB_VERSION, self.salt)?;
        let plaintext = wrap::open(&key, &aad, self.sealed).map_err(|_| Error::WrapInvalid)?;
        if plaintext.len() != BLOB_PLAINTEXT {
            return Err(Error::WrapInvalid);
        }
        Ok(plaintext)
    }
}

/// SYN-06.5: the recovery key's seed: HKDF-SHA256 with salt `account`,
/// input key material `S_acct` and info `sync-recovery-key-v1`.
///
/// # Errors
/// Never in practice.
pub fn recovery_seed(account: &AccountId, secret: &SecretBytes) -> Result<SecretBytes, Error> {
    wrap::hkdf_sha256(account.as_bytes(), secret, RECOVERY_INFO)
}

/// CRY-05.8: whether the receiving key of `record` is bound to `account` by
/// the record's own identity key.
#[must_use]
pub fn bound(record: &KeysRecord, account: &AccountId) -> bool {
    check_kem_binding(
        &record.identity_public_key,
        account.as_bytes(),
        &record.kem_public_key,
        &record.kem_signature,
    )
    .is_ok()
}

/// SYN-06.6: whether `record` holds the public keys of `keys`, both whole,
/// in constant time.
#[must_use]
pub fn pinned(record: &KeysRecord, keys: &AccountKeys) -> bool {
    pins_match(
        keys.identity_public_key(),
        keys.kem_public_key(),
        &record.identity_public_key,
        &record.kem_public_key,
    )
}

#[cfg(test)]
mod tests;

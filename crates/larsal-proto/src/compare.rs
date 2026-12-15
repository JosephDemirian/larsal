//! The code compare of two devices with no network (SYN-05; E17-S2, moved
//! here from larsal-sync by E20-S7): the Mac's approval and the web vault
//! run these same roles.
//!
//! - [`Committer`] is role C, the new device N: its commitment leaves first,
//!   its keys and nonce only after it has R's message (2).
//! - [`Responder`] is role R, the Mac E: it answers only a commitment it
//!   holds, draws `n_R` only then, and checks the reveal against the
//!   commitment, whole, in constant time (CRY-04.11).
//! - Both give a [`Compared`]: the code and the other side's key list.
//! - [`open_seal`] is N's opening of E's seal after the users' Codes match
//!   (SYN-06.11 step 6, WEB-03.10 step 6).
//!
//! Secrets (rule 4): the nonces until revealed, the commitment and the
//! opened `S_acct` live only in `SecretBytes`, wiped on drop; no type here
//! prints one, and no refusal says why. Crypto only through larsal-crypto.

use crate::approval::{self as wire, CompareKeys, DEVICE_KEY, KEYS_R};
use crate::messages::{AccountId, Id};
use larsal_crypto::secret::{SecretBytes, ct_eq};
use larsal_crypto::wrap_record::{self, WrapRecord};
use larsal_crypto::{Error, random};
use std::fmt;

/// SYN-05's nonces.
pub const NONCE: usize = 32;

fn array(bytes: &SecretBytes) -> Option<[u8; NONCE]> {
    bytes.expose().try_into().ok()
}

/// SYN-05's role C (N's side): message (1), the commitment, first; `K_C`
/// and `n_C` leave only in message (3). The fields are open only for the
/// tests of larsal-sync and larsal-web, which build one by hand; nothing else
/// names them.
pub struct Committer {
    /// SYN-06.11's `ctx`.
    pub ctx: Vec<u8>,
    /// `K_C`.
    pub keys: Vec<u8>,
    /// `n_C`, a secret until message (3).
    pub nonce: SecretBytes,
    /// Message (1).
    pub commit: SecretBytes,
}

/// Names no value.
impl fmt::Debug for Committer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[hidden]")
    }
}

impl Committer {
    /// Draws `n_C` from larsal-crypto's random source and makes the
    /// commitment over (`sync-compare-commit-v1`, `ctx`, `K_C` = `keys`,
    /// `n_C`) (SYN-05.1): the keys are fixed before the nonce exists.
    ///
    /// # Errors
    /// [`Error::RandomSource`] when the random source fails.
    pub fn new(ctx: Vec<u8>, keys: Vec<u8>) -> Result<Self, Error> {
        let nonce = random::bytes(NONCE)?;
        let commit = wire::commitment(&ctx, &keys, nonce.expose()).map_err(|_| Error::TooLarge)?;
        Ok(Self {
            ctx,
            keys,
            nonce,
            commit,
        })
    }

    /// Message (1).
    ///
    /// # Errors
    /// Never in practice.
    pub fn commit(&self) -> Result<[u8; NONCE], Error> {
        array(&self.commit).ok_or(Error::KeyLength)
    }

    /// Message (2), `K_R` and `n_R`, in; message (3), `K_C` and `n_C`, out,
    /// with the code (SYN-05.4: the fields in R's order, then C's). `None`
    /// for a `K_R` of another length.
    #[must_use]
    pub fn reveal(self, keys_r: &[u8], nonce_r: &[u8; NONCE]) -> Option<(CompareKeys, Compared)> {
        if keys_r.len() != KEYS_R {
            return None;
        }
        let code = wire::code(&self.ctx, keys_r, &self.keys, nonce_r, self.nonce.expose()).ok()?;
        let message = CompareKeys {
            nonce: array(&self.nonce)?,
            keys: self.keys,
        };
        let other = keys_r.to_vec();
        Some((message, Compared { code, other }))
    }
}

/// SYN-05's role R (E's side): message (2) answers a commitment already
/// held, with `n_R` drawn only then; message (3) is checked against the
/// commitment.
pub struct Responder {
    ctx: Vec<u8>,
    keys: Vec<u8>,
    nonce: SecretBytes,
    commit: SecretBytes,
}

/// Names no value.
impl fmt::Debug for Responder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[hidden]")
    }
}

impl Responder {
    /// SYN-05.2: with the commitment `commit` held, draws `n_R` and makes
    /// message (2) with `K_R` = `keys`.
    ///
    /// # Errors
    /// [`Error::RandomSource`] when the random source fails.
    pub fn answer(
        ctx: Vec<u8>,
        keys: Vec<u8>,
        commit: &[u8; 32],
    ) -> Result<(Self, CompareKeys), Error> {
        let nonce = random::bytes(NONCE)?;
        let message = CompareKeys {
            keys: keys.clone(),
            nonce: array(&nonce).ok_or(Error::KeyLength)?,
        };
        let commit = SecretBytes::new(commit.to_vec());
        Ok((
            Self {
                ctx,
                keys,
                nonce,
                commit,
            },
            message,
        ))
    }

    /// SYN-05.3: message (3) in; the commitment is made again from it and
    /// compared with the one held, all 32 bytes, in constant time. Only a
    /// match gives the code.
    #[must_use]
    pub fn check(self, keys_c: &[u8], nonce_c: &[u8; NONCE]) -> Option<Compared> {
        let again = wire::commitment(&self.ctx, keys_c, nonce_c).ok()?;
        if !ct_eq(again.expose(), self.commit.expose()) {
            return None;
        }
        let code = wire::code(&self.ctx, &self.keys, keys_c, self.nonce.expose(), nonce_c).ok()?;
        let other = keys_c.to_vec();
        Some(Compared { code, other })
    }
}

/// Both messages in: the code to compare and the other side's key list.
pub struct Compared {
    code: u32,
    other: Vec<u8>,
}

/// The code is shown on the screen; the key list is public.
impl fmt::Debug for Compared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Compared")
            .field("code", &wire::shown(self.code))
            .finish_non_exhaustive()
    }
}

impl Compared {
    /// SYN-05.4's code as shown: 6 digits in two groups of 3 (`042 917`).
    #[must_use]
    pub fn code(&self) -> String {
        wire::shown(self.code)
    }

    /// The other side's key list (`K_C` for R, `K_R` for C).
    #[must_use]
    pub fn other_keys(&self) -> &[u8] {
        &self.other
    }
}

/// N opens E's seal: the record's signer is `account`, its signature
/// verifies with `identity` (the identity key of the compared `K_R`), and it
/// opens with the info built here from `account`, `approval` and N's own
/// `device` key (never the record's) and N's one-request `seed`, to 32
/// bytes: `S_acct`. `None` for every refusal, with no detail.
#[must_use]
pub fn open_seal(
    seal: &WrapRecord,
    account: &AccountId,
    approval: &Id,
    device: &[u8; DEVICE_KEY],
    identity: &[u8],
    seed: &SecretBytes,
) -> Option<SecretBytes> {
    if !ct_eq(&seal.signer, account.as_bytes()) {
        return None;
    }
    let info = wire::seal_info(account, approval, device).ok()?;
    let secret = wrap_record::open(seal, identity, &info, seed).ok()?;
    (secret.len() == 32).then_some(secret)
}

#[cfg(test)]
mod tests;

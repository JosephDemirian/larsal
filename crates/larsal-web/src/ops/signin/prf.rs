//! The kept account key (E20-S9; WEB-01.3, WEB-03.12, WEB-03.13, SYN-06.18).
//! When this browser's passkey has a PRF, the server keeps the account secret
//! in a blob that only that PRF's output opens, so a later visit asks for
//! neither the kit nor a code. The blob itself is larsal-proto's `prf`.
//!
//! - In the kit's add: `account_unlock`, then at the sign-in [`prf_keep`] and
//!   `signin_key`, then [`prf_wrap`].
//! - In a code's add, and in a later visit by a code or the kit: [`prf_keep`]
//!   and `signin_key`, then `account_unlock`, then [`prf_wrap`].
//! - In a later visit with a blob: [`prf_keep`], `signin_key`, [`prf_open`],
//!   `account_unlock`.
//!
//! One PRF output is kept at a time. It makes or opens a blob only once
//! `signin_key` has checked the sign-in it came with, and the account secret
//! outlives the unlock only beside such a checked output, or in the kit's add
//! up to its sign-in.
#![forbid(unsafe_code)]

use super::{Locked, Source, id, other};
use crate::ops::{Reply, Session, Status, fields};
use larsal_crypto::secret::SecretBytes;
use larsal_proto::limits::CREDENTIAL_ID;
use larsal_proto::messages::AccountId;
use larsal_proto::prf::{self, OUTPUT_LEN};

/// The PRF output of one sign-in.
pub struct Output {
    pub(super) bytes: SecretBytes,
    /// `signin_key` has checked that sign-in.
    pub(super) signed_in: bool,
}

/// The two ids every blob is bound to, as the page has them.
fn bound<'a>(account: &[u8], credential: &'a [u8]) -> Result<(AccountId, &'a [u8]), Status> {
    let sized = CREDENTIAL_ID.contains(&credential.len());
    let credential = sized.then_some(credential).ok_or(Status::Unreadable)?;
    Ok((id(account)?, credential))
}

/// `prf_keep` (WEB-03.13): runs as soon as an assertion returns. Field: its
/// PRF output. Kept: that output, in place of one before.
///
/// # Errors
/// 7 while a blob opened in this visit waits for its unlock, and once the
/// unlocked account's secret is gone: no blob can be made then. 1 for another
/// length than 32 bytes: then neither a PRF output nor the account secret of
/// an unlock is kept.
pub fn prf_keep(s: &mut Session, input: &[u8]) -> Reply {
    let blob = |l: &Locked| matches!(l.source, Source::Kept);
    let opened = s.signin.locked.as_ref().is_some_and(blob);
    if opened || (s.account.is_some() && s.signin.secret.is_none()) {
        return Err(Status::Other);
    }
    let secret = s.signin.secret.take();
    s.signin.prf = None;
    let [output] = fields::<1>(input)?;
    if output.len() != OUTPUT_LEN {
        return Err(Status::Unreadable);
    }
    s.signin.prf = Some(Output {
        bytes: SecretBytes::new(output.to_vec()),
        signed_in: false,
    });
    s.signin.secret = secret;
    Ok(None)
}

/// `prf_open` (WEB-03.12). Fields: the account id, the credential id, the PRF
/// blob. Kept: the account secret, for `account_unlock`; the PRF output is
/// wiped.
///
/// # Errors
/// 7 unless this visit has its checked sign-in with a PRF output and nothing
/// after it; 1 for ids that do not read, which wipes the PRF output; 2 for a
/// blob that does not open, whatever is wrong with it: the PRF output stays,
/// for a new blob.
pub fn prf_open(s: &mut Session, input: &[u8]) -> Reply {
    let kept = &mut s.signin;
    let begun = s.account.is_some()
        || kept.locked.is_some()
        || kept.asked.is_some()
        || kept.compared.is_some();
    let ready = |o: &mut Output| o.signed_in && !begun;
    let output = kept.prf.take_if(ready).ok_or(Status::Other)?;
    let [account, credential, blob] = fields::<3>(input)?;
    let (account, credential) = bound(account, credential)?;
    let Ok(secret) = prf::open(&output.bytes, &account, credential, blob) else {
        kept.prf = Some(output);
        return Err(Status::WrongSecret);
    };
    kept.locked = Some(Locked {
        account,
        secret,
        source: Source::Kept,
    });
    Ok(None)
}

/// `prf_wrap` (WEB-03.13). Fields: the account id, the credential id. Reply:
/// the PRF blob of the account secret. Both secrets are wiped, on a refusal
/// too.
///
/// # Errors
/// 7 without an unlocked account, its secret and the PRF output of a checked
/// sign-in; 1 for ids that do not read or another account; 7 when the random
/// import fails, which alone changes nothing kept.
pub fn prf_wrap(s: &mut Session, input: &[u8]) -> Reply {
    let account = s.account.as_ref().ok_or(Status::Other)?.id;
    let output = s.signin.prf.as_ref().filter(|o| o.signed_in);
    let (output, secret) = output.zip(s.signin.secret.as_ref()).ok_or(Status::Other)?;
    let wrapped = || {
        let [of, credential] = fields::<2>(input)?;
        let (of, credential) = bound(of, credential)?;
        if of != account {
            return Err(Status::Unreadable);
        }
        prf::seal(&output.bytes, &account, credential, secret).map_err(other)
    };
    let blob = wrapped();
    if blob != Err(Status::Other) {
        (s.signin.prf, s.signin.secret) = (None, None);
    }
    Ok(Some(SecretBytes::new(blob?.to_vec())))
}

//! The sign-in, add and unlock operations of WEB-01.3's table (E20-S7;
//! WEB-03, SYN-05, SYN-06): the Recovery Kit or a Mac's seal gives the
//! account secret, and [`account_unlock`] gives the session its account, so
//! `vault_open` works.
//!
//! - By the kit (WEB-03.11): [`kit_read`], [`recovery_sign`],
//!   [`account_unlock`], [`passkey_key`], [`device_sign`], [`signin_key`].
//! - By a code from a Mac (WEB-03.10): [`passkey_key`], [`compare_commit`],
//!   [`compare_code`], [`seal_open`], [`signin_key`], [`account_unlock`].
//! - A later visit (WEB-03.12): [`signin_key`], then the kit without
//!   `recovery_sign`, or the compare and the seal; then [`account_unlock`].
//! - With a passkey that has a PRF, [`prf`] keeps the account secret for the
//!   next visits (E20-S9).
//!
//! The order is in the types: each value a later operation needs lies in one
//! `Option` of [`Signin`] that only the operation before it fills, and an
//! operation used once takes it out. An operation called out of order finds
//! none, changes nothing and gives status 7. After the order check a refusal
//! leaves no secret that the operation was called to use, so a try that
//! failed goes on with nothing (WEB-03.16). Three refusals change nothing:
//! `account_unlock`'s statuses 2 and 4, so the password may be typed again;
//! [`prf::prf_open`]'s 2, which keeps the PRF output for a new blob; and
//! [`prf::prf_wrap`]'s 7 when the random import fails, which keeps the PRF
//! output and the account secret.
//!
//! The rules themselves are larsal-proto's, which the Mac runs too: the kit's
//! reader, the compare's roles, the seal's opening, the blob and the record's
//! checks, the signed messages and the WebAuthn reader. Secrets live only in
//! `SecretBytes` and `SecretString`, wiped on drop; every private-key
//! operation and the Argon2id run are larsal-crypto's, under its stack wipe.
#![forbid(unsafe_code)]

pub mod prf;

use super::{Account, Reply, Session, Status, fields, text};
use larsal_crypto::account::AccountKeys;
use larsal_crypto::secret::{SecretBytes, SecretString, ct_eq};
use larsal_crypto::{Error, hash, pq, random, sign};
use larsal_proto::account::AccountKeys as KeysRecord;
use larsal_proto::approval::{self as wire, DEVICE_KEY};
use larsal_proto::compare::{self, Committer};
use larsal_proto::limits::{AUTHENTICATOR_DATA, MAX_CLIENT_DATA, MAX_SIGNATURE, MIN_SIGNATURE};
use larsal_proto::messages::{AccountId, Id};
use larsal_proto::unlock::{self, Blob};
use larsal_proto::webauthn::{self, Credential};
use larsal_proto::{kit, signin, wrap};

/// What these operations keep between calls (WEB-01.3's last column).
#[derive(Default)]
pub struct Signin {
    /// This browser's passkey: its public key and credential id from
    /// [`passkey_key`]; from [`signin_key`] of another passkey its key alone,
    /// with an empty id.
    passkey: Option<Credential>,
    /// A compare whose commitment left: for [`compare_code`].
    asked: Option<(Request, Committer)>,
    /// A compare with its code given, and the identity key of its `K_R`: for
    /// [`seal_open`].
    compared: Option<(Request, Vec<u8>)>,
    /// The account secret before the unlock: for [`account_unlock`].
    locked: Option<Locked>,
    /// The kit's add still has its one [`device_sign`] to come: set by the
    /// unlock after a `recovery_sign` (WEB-04.10).
    may_sign: bool,
    /// The account secret after the unlock, while a PRF blob can still be
    /// made of it: in the kit's add until [`signin_key`], and beside a PRF
    /// output that [`signin_key`] checked until [`prf::prf_wrap`].
    secret: Option<SecretBytes>,
    /// The PRF output of the last sign-in (E20-S9).
    prf: Option<prf::Output>,
}

/// One approval request as N compares it, with N's one-request seed.
struct Request {
    account: AccountId,
    approval: Id,
    device: [u8; DEVICE_KEY],
    seed: SecretBytes,
}

/// An account secret that has not opened its account yet.
struct Locked {
    account: AccountId,
    secret: SecretBytes,
    source: Source,
}

/// Where the account secret came from.
enum Source {
    /// A Recovery Kit: the server it names, and whether `recovery_sign` ran
    /// with it, which makes this the kit's add (WEB-03.11).
    Kit { server: String, signed: bool },
    /// A Mac's seal: the identity key both sides compared.
    Seal { identity: Vec<u8> },
    /// This browser's PRF blob.
    Kept,
}

fn unreadable<E>(_: E) -> Status {
    Status::Unreadable
}

/// The random import failed, or a step that never fails in practice did.
fn other<E>(_: E) -> Status {
    Status::Other
}

/// A check of a record that failed: status 3. The checks also fail, and do
/// not say why, when they cannot draw (CRY-05.3's fresh X25519 secret); with
/// the random import down the answer is status 7, as everywhere (WEB-01.3).
fn refused() -> Status {
    random::bytes(1).map_or(Status::Other, |_| Status::BadSignature)
}

/// An id as the page has it: 32 lowercase hex digits (SYN-01.8).
fn id(bytes: &[u8]) -> Result<Id, Status> {
    text(bytes).and_then(Id::parse).ok_or(Status::Unreadable)
}

/// A reply of more than one value: a field sequence as an input is
/// (WEB-01.4), in the order of WEB-01.3's table.
fn reply(values: &[&[u8]]) -> Reply {
    let fields = sign::field_list(values).map_err(other)?;
    Ok(Some(SecretBytes::new(fields)))
}

fn copy(secret: &SecretBytes) -> SecretBytes {
    SecretBytes::new(secret.expose().to_vec())
}

/// `kit_read` (WEB-03.11 step 1). Field: the kit's text (UTF-8), read as the
/// Mac reads it (SYN-06.7). Reply: the `Server:` value as written and the
/// account id; the page compares both (WEB-03.11 step 2, WEB-03.12). Kept:
/// the account secret, in place of one before: a second kit starts the kit's
/// path over.
///
/// # Errors
/// 1 for a text that does not read; then no account secret is kept.
pub fn kit_read(s: &mut Session, input: &[u8]) -> Reply {
    s.signin.locked = None;
    let [kit] = fields::<1>(input)?;
    let kit = text(kit).and_then(kit::read).ok_or(Status::Unreadable)?;
    let given = reply(&[kit.server.as_bytes(), kit.account.to_string().as_bytes()])?;
    s.signin.locked = Some(Locked {
        account: kit.account,
        secret: kit.secret,
        source: Source::Kit {
            server: kit.address,
            signed: false,
        },
    });
    Ok(given)
}

/// `recovery_sign` (WEB-03.11 step 3, SYN-06.16). Fields: the web origin, the
/// nonce (32 bytes), the account id. Reply: the recovery key's 64-byte
/// signature over larsal-proto's `web_recovery_message`. The seed is derived
/// here and wiped here. It signs only for the kit's own account and the one
/// text a browser writes for the kit's own server (WEB-02.2), so two
/// signatures of one kit differ in the nonce alone: a second one is for a
/// second challenge, after a request that got no answer (WEB-03.16).
///
/// # Errors
/// 7 without a kit that waits for its unlock; 1 for fields that do not read,
/// another origin than the kit's server, or another account: each drops the
/// kit's account secret.
pub fn recovery_sign(s: &mut Session, input: &[u8]) -> Reply {
    let kit = |l: &mut Locked| matches!(l.source, Source::Kit { .. });
    let Some(Locked {
        account,
        secret,
        source: Source::Kit { server, .. },
    }) = s.signin.locked.take_if(kit)
    else {
        return Err(Status::Other);
    };
    let [origin, nonce, of] = fields::<3>(input)?;
    let nonce = nonce.try_into().map_err(unreadable)?;
    // A browser leaves the default port out.
    let own = server.strip_suffix(":443").unwrap_or(&server);
    if origin != own.as_bytes() || id(of)? != account {
        return Err(Status::Unreadable);
    }
    let message = signin::web_recovery_message(own, &nonce, &account).map_err(other)?;
    let seed = unlock::recovery_seed(&account, &secret).map_err(other)?;
    let signature = sign::ed25519_sign(&seed, &message).map_err(other)?;
    s.signin.locked = Some(Locked {
        account,
        secret,
        source: Source::Kit {
            server,
            signed: true,
        },
    });
    Ok(Some(SecretBytes::new(signature.to_vec())))
}

/// `passkey_key` (WEB-03.5, WEB-03.10 step 3, WEB-03.11 step 5). Field: the
/// attestation object of `create`, read by larsal-proto `webauthn.rs`. Reply:
/// the passkey's public key (65 bytes) and its credential id. Kept: both.
///
/// # Errors
/// 1 for an object that does not read, or a passkey Larsal does not take.
pub fn passkey_key(s: &mut Session, input: &[u8]) -> Reply {
    let [object] = fields::<1>(input)?;
    let (_, passkey) = webauthn::attestation(object).map_err(unreadable)?;
    let given = reply(&[&passkey.public_key, &passkey.id])?;
    s.signin.passkey = Some(passkey);
    Ok(given)
}

/// `signin_key` (WEB-03.7). Fields: WebSession's `public_key` (65 bytes), and
/// the authenticator data, the client data and the signature of the assertion
/// the page just made. Kept: that key, only when it verifies the assertion:
/// ES256 over the authenticator data and the SHA-256 of the client data
/// (WEB-03.6 step 21). The other checks of a sign-in are the server's. The PRF
/// output kept for this sign-in stays, and with it the account secret of an
/// unlock; without one, and on a refusal, both are wiped.
///
/// # Errors
/// 1 for fields outside their sizes; 3 for a key that does not verify it.
pub fn signin_key(s: &mut Session, input: &[u8]) -> Reply {
    let (output, secret) = (s.signin.prf.take(), s.signin.secret.take());
    let [key, data, client, signature] = fields::<4>(input)?;
    let public_key: [u8; DEVICE_KEY] = key.try_into().map_err(unreadable)?;
    let sizes = AUTHENTICATOR_DATA.contains(&data.len())
        && (1..=MAX_CLIENT_DATA).contains(&client.len())
        && (MIN_SIGNATURE..=MAX_SIGNATURE).contains(&signature.len());
    if !sizes {
        return Err(Status::Unreadable);
    }
    let signed = [data, hash::sha256(&[client]).expose()].concat();
    sign::p256_verify(&public_key, &signed, signature).map_err(|_| Status::BadSignature)?;
    let known = s.signin.passkey.as_ref();
    if known.is_none_or(|p| p.public_key != public_key) {
        s.signin.passkey = Some(Credential {
            id: Vec::new(),
            public_key,
        });
    }
    if let Some(mut output) = output.filter(|o| !o.signed_in) {
        output.signed_in = true;
        (s.signin.prf, s.signin.secret) = (Some(output), secret);
    }
    Ok(None)
}

/// `compare_commit` (WEB-03.10 step 4, SYN-05.1). Fields: the account id and
/// the approval id of the claimed request. Reply: the 32-byte commitment.
/// N's device key is the passkey's; the one-request X-Wing pair is drawn
/// first, then `n_C`, once every key under the commitment is fixed. Kept:
/// both, until the seal. A second commitment ends the compare before it,
/// whatever it answers.
///
/// # Errors
/// 7 without a passkey's key, or when the random import fails (nothing is
/// kept); 1 for fields that do not read.
pub fn compare_commit(s: &mut Session, input: &[u8]) -> Reply {
    let passkey = s.signin.passkey.as_ref().ok_or(Status::Other)?;
    let device = passkey.public_key;
    (s.signin.asked, s.signin.compared) = (None, None);
    let [account, approval] = fields::<2>(input)?;
    let (account, approval) = (id(account)?, id(approval)?);
    let (seed, one_request) = pq::xwing_keypair().map_err(other)?;
    let keys = wire::keys_c(&device, &one_request).map_err(other)?;
    let ctx = wire::ctx(&account, &approval).map_err(other)?;
    let committer = Committer::new(ctx, keys).map_err(other)?;
    let commit = committer.commit().map_err(other)?;
    let request = Request {
        account,
        approval,
        device,
        seed,
    };
    s.signin.asked = Some((request, committer));
    Ok(Some(SecretBytes::new(commit.to_vec())))
}

/// `compare_code` (WEB-03.10 step 5, SYN-05.4). Fields: `K_R` and `n_R` as
/// the request holds them. Reply: `K_C`, `n_C` (the reveal) and the code as 6
/// ASCII digits. It runs once for one commitment: `n_C` is public after it,
/// so a second `K_R` must find nothing to answer.
///
/// # Errors
/// 7 without a commitment; 1 for fields that do not read, which also ends
/// the compare.
pub fn compare_code(s: &mut Session, input: &[u8]) -> Reply {
    let (request, committer) = s.signin.asked.take().ok_or(Status::Other)?;
    let [keys_r, nonce_r] = fields::<2>(input)?;
    let nonce_r = nonce_r.try_into().map_err(unreadable)?;
    let (identity, _) = wire::split_keys_r(keys_r).ok_or(Status::Unreadable)?;
    let (reveal, compared) = committer
        .reveal(keys_r, &nonce_r)
        .ok_or(Status::Unreadable)?;
    let digits = compared.code().replace(' ', "");
    let given = reply(&[&reveal.keys, &reveal.nonce, digits.as_bytes()])?;
    s.signin.compared = Some((request, identity));
    Ok(given)
}

/// `seal_open` (WEB-03.10 step 6, SYN-06.11 step 6), only after the user's
/// Codes match. Field: the seal's wrap record (JSON). The signer must be the
/// compared request's account with the identity key in `K_R`, and the info is
/// built from what this side compared. Kept: the account secret. The
/// one-request key is wiped, on a refusal too.
///
/// # Errors
/// 7 without a finished compare; 1 for a record that does not read; 3 for a
/// seal that is not this request's.
pub fn seal_open(s: &mut Session, input: &[u8]) -> Reply {
    let (request, identity) = s.signin.compared.take().ok_or(Status::Other)?;
    let [seal] = fields::<1>(input)?;
    let seal = wrap::read(seal).map_err(unreadable)?;
    let secret = compare::open_seal(
        &seal,
        &request.account,
        &request.approval,
        &request.device,
        &identity,
        &request.seed,
    )
    .ok_or(Status::BadSignature)?;
    s.signin.locked = Some(Locked {
        account: request.account,
        secret,
        source: Source::Seal { identity },
    });
    Ok(None)
}

/// `account_unlock` (WEB-01.7). Fields: the account password (UTF-8, used as
/// typed) and the reply body of `GET /v1/account/keys`. Kept: the session's
/// account with its identity private key, in place of one before and of its
/// open vault, until the lock (WEB-04.10). In the kit's add (`recovery_sign`
/// ran) also the account secret, until `signin_key`; beside a PRF output that
/// `signin_key` checked the account secret stays until `prf_wrap`. After any
/// other unlock it is wiped before this returns.
///
/// # Errors
/// 7 without an account secret; 1 for fields or a record that do not read; 5
/// for a blob of another version, before any Argon2id run; 3 for a receiving
/// key that is not bound to the record's identity key, or a blob whose
/// identity key is not the record's, or not the compared one; 2 for a blob
/// that does not open and 4 when the browser cannot give the memory: these
/// two change nothing, every other one drops the account secret.
pub fn account_unlock(s: &mut Session, input: &[u8]) -> Reply {
    let locked = s.signin.locked.take().ok_or(Status::Other)?;
    let keys = match unlocked(&locked, input) {
        Ok(keys) => keys,
        Err(e) => {
            if matches!(e, Status::WrongSecret | Status::TooCostly) {
                s.signin.locked = Some(locked);
            }
            return Err(e);
        }
    };
    let add = matches!(locked.source, Source::Kit { signed: true, .. });
    s.vault = None;
    s.change.close();
    s.account = Some(Account {
        id: locked.account,
        identity_public: keys.identity_public_key().to_vec(),
        kem_seed: copy(keys.kem_seed()),
        identity: copy(keys.identity_private_key()),
    });
    s.signin.may_sign = add;
    let checked = s.signin.prf.as_ref().is_some_and(|o| o.signed_in);
    s.signin.secret = (add || checked).then_some(locked.secret);
    Ok(None)
}

/// WEB-01.7's four steps in its order: the keys of the blob, once every
/// check passed.
fn unlocked(locked: &Locked, input: &[u8]) -> Result<AccountKeys, Status> {
    let [password, record] = fields::<2>(input)?;
    let password = SecretString::from(text(password).ok_or(Status::Unreadable)?);
    let record = KeysRecord::read(record).map_err(unreadable)?;
    let blob = Blob::read(&record.blob);
    if matches!(blob, Err(Error::Unsupported)) {
        return Err(Status::NeedsUpdate);
    }
    if !unlock::bound(&record, &locked.account) {
        return Err(refused());
    }
    let plaintext = blob
        .and_then(|b| b.open(&locked.account, &locked.secret, &password))
        .map_err(|e| match e {
            Error::KdfSettings => Status::TooCostly,
            _ => Status::WrongSecret,
        })?;
    let keys = AccountKeys::from_blob(copy(&locked.secret), &plaintext).map_err(other)?;
    if !unlock::pinned(&record, &keys) {
        return Err(refused());
    }
    match &locked.source {
        Source::Seal { identity } if !ct_eq(keys.identity_public_key(), identity) => {
            Err(Status::BadSignature)
        }
        _ => Ok(keys),
    }
}

/// `device_sign` (WEB-03.11 step 5, SYN-06.19). Fields: the account id and
/// the registration id. Reply: the identity key's 3,373-byte composite
/// signature over larsal-proto's `device_message` with the passkey's public
/// key. It runs once for each `recovery_sign` (WEB-04.10), a refusal counted.
///
/// # Errors
/// 7 outside the kit's add, a second time in it, or without a passkey's key; 1
/// for fields that do not read or another account.
pub fn device_sign(s: &mut Session, input: &[u8]) -> Reply {
    let Account {
        id: account,
        identity,
        ..
    } = s.account.as_ref().ok_or(Status::Other)?;
    let device = s.signin.passkey.as_ref().ok_or(Status::Other)?.public_key;
    if !std::mem::take(&mut s.signin.may_sign) {
        return Err(Status::Other);
    }
    let [of, registration] = fields::<2>(input)?;
    let registration = id(registration)?;
    if id(of)? != *account {
        return Err(Status::Unreadable);
    }
    let message = wire::device_message(account, &device, &registration).map_err(other)?;
    let signature = pq::composite_sign(identity, &message).map_err(other)?;
    Ok(Some(SecretBytes::new(signature)))
}

#[cfg(test)]
mod tests;

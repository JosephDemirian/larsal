//! The `jsc` build's test seams (feature `selftest`; WEB-01 T03, T25, B27).
//! Never in vault.wasm: the release build has exactly WEB-01.3's exports,
//! and scripts/web-jsc.sh checks that with `WebAssembly.Module.exports`.
//! Each seam is an operation with WEB-01.4's input fields; `abi` exports it
//! as `st_<name>`.
//!
//! - `account`, `ceiling`: what E20-S7's `account_unlock` and LD-864's
//!   figure give a real session.
//! - `crypto_selftest`, `ed25519`, `gcm`, `xwing_public`, `seal`,
//!   `seal_record`, `open`, `random`: larsal-crypto's calls on the harness's
//!   vectors.
//! - `identity_keypair` and `xwing_keypair` keep their keys in the session;
//!   `identity_public`, `sign`, `kept_xwing_public`, `kept_seal`,
//!   `kept_open` use them; `drop_keys` and `lock` drop them. With the
//!   harness's scripted `random` (it knows the seeds) these are CRY-05
//!   T27c's calls, and `stack_mark` gives the caller's stack for T27d.
//! - `bits`: FEA-05's estimate of one password, which `is:weak` uses (T12).
//! - `grow`: a buffer that grows past a block still in use, for LD-133's
//!   `realloc` in `abi`'s allocator: the old block goes back wiped.
#![forbid(unsafe_code)]

use crate::host;
use crate::ops::{Account, Reply, Session, Status, browse, fields};
use larsal_crypto::secret::SecretBytes;
use larsal_crypto::{gcm, pq, random, sign};
use larsal_proto::messages::AccountId;

/// The keys of the CRY-05.17 calls, kept between seams.
#[derive(Default)]
pub struct Kept {
    identity: Option<SecretBytes>,
    xwing: Option<SecretBytes>,
    xwing_public: Vec<u8>,
}

fn reply(bytes: Vec<u8>) -> Reply {
    Ok(Some(SecretBytes::new(bytes)))
}

fn other<E>(_: E) -> Status {
    Status::Other
}

/// Fields: the account id (32 hex digits), the identity public key, the
/// receiving seed, the identity private key.
///
/// # Errors
/// 1 for fields that do not read.
pub fn account(s: &mut Session, input: &[u8]) -> Reply {
    let [id, identity_public, seed, identity] = fields::<4>(input)?;
    let id = std::str::from_utf8(id)
        .ok()
        .and_then(AccountId::parse)
        .ok_or(Status::Unreadable)?;
    s.account = Some(Account {
        id,
        identity_public: identity_public.to_vec(),
        kem_seed: SecretBytes::new(seed.to_vec()),
        identity: SecretBytes::new(identity.to_vec()),
    });
    Ok(None)
}

/// Fields: the ceiling in bytes, a u64 big endian.
///
/// # Errors
/// 1 for fields that do not read.
pub fn ceiling(s: &mut Session, input: &[u8]) -> Reply {
    let [n] = fields::<1>(input)?;
    s.ceiling = u64::from_be_bytes(n.try_into().map_err(|_| Status::Unreadable)?);
    Ok(None)
}

/// larsal-crypto's known answers (SHA-256, SHA-512, AES-256-CBC, AES-KDF,
/// Twofish, Salsa20, ChaCha20, HMAC-SHA-256, Argon2id of RFC 9106 5.3).
///
/// Reply: `ok`, or the name of the first check that failed.
///
/// # Errors
/// None.
pub fn crypto_selftest(_: &mut Session, _: &[u8]) -> Reply {
    match larsal_crypto::selftest::run() {
        Ok(()) => reply(b"ok".to_vec()),
        Err(check) => reply(format!("{check:?}").into_bytes()),
    }
}

/// Fields: a 32-byte Ed25519 seed, a message. Reply: the public key and the
/// signature (32 + 64 bytes), which verifies.
///
/// # Errors
/// 3 when the signature does not verify; 7 for a bad seed.
pub fn ed25519(_: &mut Session, input: &[u8]) -> Reply {
    let [seed, message] = fields::<2>(input)?;
    let seed = SecretBytes::new(seed.to_vec());
    let public = sign::ed25519_public(&seed).map_err(other)?;
    let signature = sign::ed25519_sign(&seed, message).map_err(other)?;
    sign::ed25519_verify(&public, message, &signature).map_err(|_| Status::BadSignature)?;
    reply([&public[..], &signature[..]].concat())
}

/// Fields: key, 12-byte nonce, associated data, plaintext. Reply: the
/// ciphertext and the 16-byte tag, which opens again to the plaintext.
///
/// # Errors
/// 1 for a nonce of another size; 7 when sealing or the reopen fails.
pub fn gcm(_: &mut Session, input: &[u8]) -> Reply {
    let [key, nonce, aad, plaintext] = fields::<4>(input)?;
    let key = SecretBytes::new(key.to_vec());
    let nonce: &[u8; gcm::NONCE] = nonce.try_into().map_err(|_| Status::Unreadable)?;
    let mut data = plaintext.to_vec();
    let tag = gcm::seal_in_place(&key, nonce, aad, &mut data).map_err(other)?;
    let sealed = [&data[..], &tag[..]].concat();
    gcm::open_in_place(&key, nonce, aad, &mut data, &tag).map_err(other)?;
    if data != plaintext {
        return Err(Status::Other);
    }
    reply(sealed)
}

/// Fields: an X-Wing seed. Reply: its public key.
///
/// # Errors
/// 7 when the call fails.
pub fn xwing_public(_: &mut Session, input: &[u8]) -> Reply {
    let [seed] = fields::<1>(input)?;
    reply(pq::xwing_public(&SecretBytes::new(seed.to_vec())).map_err(other)?)
}

/// Fields: a receiving public key, info, plaintext. Reply: enc (1,120
/// bytes) and the ciphertext. Draws 64 bytes (the harness may script them).
///
/// # Errors
/// 7 when the call fails, a failed draw included.
pub fn seal(_: &mut Session, input: &[u8]) -> Reply {
    let [public, info, plaintext] = fields::<3>(input)?;
    let (enc, ct) = pq::seal(public, info, plaintext).map_err(other)?;
    reply([enc, ct].concat())
}

/// R2-3: fields: the 64 encapsulation bytes (a record's ikmE), a receiving
/// public key, info, associated data, plaintext. Reply: enc (1,120 bytes)
/// and the ciphertext of larsal-crypto's seal with that aad, so the harness
/// compares a known-answer record's enc and ct byte for byte. Draws only the
/// 32 bytes of the key's X25519 check.
///
/// # Errors
/// 7 when the call fails, a failed draw included.
pub fn seal_record(_: &mut Session, input: &[u8]) -> Reply {
    let [ikm_e, public, info, aad, plaintext] = fields::<5>(input)?;
    let (enc, ct) = pq::seal_scripted(ikm_e, public, info, aad, plaintext).map_err(other)?;
    reply([enc, ct].concat())
}

/// Fields: an X-Wing seed, enc, info, ciphertext. Reply: the plaintext.
///
/// # Errors
/// 2 when it does not open.
pub fn open(_: &mut Session, input: &[u8]) -> Reply {
    let [seed, enc, info, ct] = fields::<4>(input)?;
    let pt = pq::open(&SecretBytes::new(seed.to_vec()), enc, info, ct)
        .map_err(|_| Status::WrongSecret)?;
    Ok(Some(pt))
}

/// Fields: a count, u32 big endian. Reply: that many bytes from
/// `larsal_crypto::random::bytes`, the product door to the `random` import.
///
/// # Errors
/// 7 when the draw fails (never zeros).
pub fn random(_: &mut Session, input: &[u8]) -> Reply {
    let [n] = fields::<1>(input)?;
    let n = u32::from_be_bytes(n.try_into().map_err(|_| Status::Unreadable)?);
    let n = usize::try_from(n).map_err(other)?;
    Ok(Some(random::bytes(n).map_err(other)?))
}

/// No fields. Makes an identity key (64 drawn bytes) and keeps it. Reply:
/// its public key.
///
/// # Errors
/// 7 when the call fails, a failed draw included; nothing is kept.
pub fn identity_keypair(s: &mut Session, _: &[u8]) -> Reply {
    s.kept.identity = None;
    let (private, public) = pq::identity_keypair().map_err(other)?;
    s.kept.identity = Some(private);
    reply(public)
}

/// No fields. Makes an X-Wing key (32 drawn bytes) and keeps it. Reply:
/// its public key.
///
/// # Errors
/// 7 when the call fails, a failed draw included; nothing is kept.
pub fn xwing_keypair(s: &mut Session, _: &[u8]) -> Reply {
    s.kept.xwing = None;
    let (seed, public) = pq::xwing_keypair().map_err(other)?;
    s.kept.xwing = Some(seed);
    s.kept.xwing_public.clone_from(&public);
    reply(public)
}

/// No fields. Reply: the kept identity key's public key.
///
/// # Errors
/// 7 with no kept key.
pub fn identity_public(s: &mut Session, _: &[u8]) -> Reply {
    let private = s.kept.identity.as_ref().ok_or(Status::Other)?;
    reply(pq::identity_public(private).map_err(other)?)
}

/// Fields: a message. Reply: its composite signature by the kept identity
/// key (draws 32 hedging bytes).
///
/// # Errors
/// 7 with no kept key or a failed draw.
pub fn sign(s: &mut Session, input: &[u8]) -> Reply {
    let [message] = fields::<1>(input)?;
    let private = s.kept.identity.as_ref().ok_or(Status::Other)?;
    reply(pq::composite_sign(private, message).map_err(other)?)
}

/// No fields. Reply: the kept X-Wing key's public key, from its seed.
///
/// # Errors
/// 7 with no kept key.
pub fn kept_xwing_public(s: &mut Session, _: &[u8]) -> Reply {
    let seed = s.kept.xwing.as_ref().ok_or(Status::Other)?;
    reply(pq::xwing_public(seed).map_err(other)?)
}

/// Fields: info, plaintext. Reply: enc and the ciphertext, sealed to the
/// kept X-Wing key.
///
/// # Errors
/// 7 with no kept key or a failed draw.
pub fn kept_seal(s: &mut Session, input: &[u8]) -> Reply {
    let [info, plaintext] = fields::<2>(input)?;
    if s.kept.xwing.is_none() {
        return Err(Status::Other);
    }
    let (enc, ct) = pq::seal(&s.kept.xwing_public, info, plaintext).map_err(other)?;
    reply([enc, ct].concat())
}

/// Fields: enc, info, ciphertext. Reply: the plaintext, opened with the
/// kept X-Wing key.
///
/// # Errors
/// 7 with no kept key; 2 when it does not open.
pub fn kept_open(s: &mut Session, input: &[u8]) -> Reply {
    let [enc, info, ct] = fields::<3>(input)?;
    let seed = s.kept.xwing.as_ref().ok_or(Status::Other)?;
    Ok(Some(
        pq::open(seed, enc, info, ct).map_err(|_| Status::WrongSecret)?,
    ))
}

/// No fields. Drops the kept keys (their `SecretBytes` wipe).
///
/// # Errors
/// None.
pub fn drop_keys(s: &mut Session, _: &[u8]) -> Reply {
    s.kept = Kept::default();
    Ok(None)
}

/// Field: a password (UTF-8). Reply: its estimate E in bits, with the year of
/// `now_ms`, as an f64 little endian.
///
/// # Errors
/// 1 for a field that does not read.
pub fn bits(_: &mut Session, input: &[u8]) -> Reply {
    let [password] = fields::<1>(input)?;
    let password = std::str::from_utf8(password).map_err(|_| Status::Unreadable)?;
    let bits = browse::bits(password, &[], browse::year(host::clock()));
    reply(bits.to_le_bytes().to_vec())
}

/// Field: a marker. Writes it 64 bytes into a buffer, past the pointers the
/// allocator writes into a block it takes back, makes a block after the
/// buffer and grows the buffer while that block is in use, so it must move
/// (E20-S8b's C1R2-F1). Reply: one byte, 1 when it moved. The harness then
/// counts the marker in memory: none, when the old block went back wiped.
///
/// # Errors
/// 1 for fields that do not read.
pub fn grow(_: &mut Session, input: &[u8]) -> Reply {
    let [marker] = fields::<1>(input)?;
    let mut buffer = Vec::with_capacity(marker.len().saturating_add(64));
    buffer.resize(64, 0);
    buffer.extend_from_slice(marker);
    let after = std::hint::black_box(vec![1u8; 64]);
    let at = buffer.as_ptr() as usize;
    buffer.reserve_exact(4096);
    let moved = buffer.as_ptr() as usize != at;
    drop(std::hint::black_box((buffer, after)));
    reply(vec![u8::from(moved)])
}

/// No fields. Reply: the linear-memory address of a local of this call, a
/// u32 little endian: where an operation's frames start, for T27d's paint.
///
/// # Errors
/// None.
pub fn stack_mark(_: &mut Session, _: &[u8]) -> Reply {
    let local = 0u8;
    let at = std::hint::black_box(&local) as *const u8 as usize;
    let at = u32::try_from(at).map_err(other)?;
    reply(at.to_le_bytes().to_vec())
}

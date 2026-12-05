//! Larsal's own X25519MLKEM768 key exchange group for rustls (story E25-S5,
//! CRY-05.11): the hybrid of ML-KEM-768 and X25519 of RFC 10024, TLS
//! NamedGroup 0x11EC, for TLS 1.3 only. Behind the `tls` feature, which only
//! larsal-platform's `net` and larsal-server turn on; the web vault's build
//! never does.
//!
//! It arranges two approved crates and writes no crypto (rule 3), as
//! CRY-05.5's composite arranges ml-dsa and ed25519-dalek: ML-KEM-768 from
//! `ml-kem` (the copy hpke and x-wing use, on which CRY-05.16's vectors run)
//! and X25519 from `x25519-dalek` (CRY-05.15). RFC 10024 lays out the shares
//! and the secret, the ML-KEM part first:
//! - the client's share: its ML-KEM-768 encapsulation key (1,184 bytes), then
//!   its X25519 public key (32): 1,216 bytes;
//! - the server's share: the ML-KEM-768 ciphertext (1,088 bytes), then its
//!   X25519 public key (32): 1,120 bytes;
//! - the shared secret: the ML-KEM shared secret (32 bytes), then the X25519
//!   shared secret (32): 64 bytes, for rustls's key schedule.
//!
//! Refusals, each `PeerMisbehaved::InvalidKeyShare`, on which rustls ends the
//! handshake with one fatal alert (`illegal_parameter`) and nothing else:
//! before its ServerHello on the server, before its Finished on the client.
//! - a share of any other length;
//! - an encapsulation key that fails FIPS 203 section 7.2's checks (ml-kem's
//!   checked read, `EncapsulationKey::new`);
//! - an X25519 result of all zeros (RFC 8446 section 7.4.2; x25519-dalek's
//!   `was_contributory`).
//!
//! Every random byte (the client's 64-byte ML-KEM seed d ‖ z, the server's
//! 32-byte encapsulation randomness m, both X25519 secrets) comes from
//! larsal-crypto's random source (CRY-03), never from rustls's provider. A
//! draw that fails, or a worker thread the system cannot start, is rustls's
//! `FailedToGetRandomBytes`, and nothing is returned.
//!
//! Secrets (CRY-05.17): between `start` and `complete` the client holds only
//! two [`SecretBytes`], its ML-KEM seed and its X25519 secret. Each of the
//! three calls (the client's `start` and `complete`, the server's
//! `start_and_complete`) does all its vendored work, X25519 included, in one
//! `secret::scrubbed_thread` call that gives back public bytes or nothing:
//! the decapsulation key is rebuilt from the seed inside it, and each secret
//! result is written into memory made before the call. The 64-byte secret
//! goes into a `Vec` of capacity 64, filled without growing, that moves into
//! rustls's `SharedSecret` (wiped on drop). No vendored key type leaves the
//! worker, and neither half of the group is reachable alone.
//!
//! The random draws are a seam private to this module (a script in the
//! known-answer tests); outside it they cannot be named:
//! ```compile_fail
//! let _ = larsal_crypto::tls::start_with;
//! ```
//! ```compile_fail
//! let _ = larsal_crypto::tls::start_and_complete_with;
//! ```
//! Control: the group can be named.
//! ```
//! let _ = larsal_crypto::tls::X25519MLKEM768;
//! ```

use crate::random;
use crate::secret::{SecretBytes, scrubbed_thread};
use ml_kem::{
    B32, Ciphertext, Decapsulate as _, DecapsulationKey768, EncapsulationKey768, KeyExport as _,
    MlKem768, Seed,
};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Larsal's X25519MLKEM768 group (0x11EC), for a rustls `CryptoProvider`'s
/// `kx_groups` (CRY-05.11): TLS 1.3 only, with the shares, the secret and
/// the refusals of this module.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &Group;

/// The client's ML-KEM-768 seed d ‖ z (FIPS 203 ML-KEM.KeyGen_internal).
const SEED: usize = 64;
/// An X25519 secret or public key.
const X25519: usize = 32;
/// The server's encapsulation randomness m (FIPS 203 ML-KEM.Encaps_internal).
const M: usize = 32;
/// An ML-KEM-768 encapsulation key.
const EK: usize = 1184;
/// An ML-KEM-768 ciphertext.
const CT: usize = 1088;
/// The client's share: the encapsulation key, then its X25519 public key.
const CLIENT_SHARE: usize = 1216;
/// The server's share: the ciphertext, then its X25519 public key.
const SERVER_SHARE: usize = 1120;
/// The shared secret: ML-KEM's 32 bytes, then X25519's 32.
const SECRET: usize = 64;

/// Every refusal of a share; rustls answers it with `illegal_parameter`.
fn refused() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

/// The group: no state; each call draws its own randomness.
struct Group;

impl std::fmt::Debug for Group {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("X25519MLKEM768")
    }
}

impl SupportedKxGroup for Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(start_with(random::bytes)?))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        start_and_complete_with(random::bytes, client_share)
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// The client between `start` and `complete`: its two secrets, only in
/// `SecretBytes`, and its public share.
struct Client {
    seed: SecretBytes,
    x25519: SecretBytes,
    share: Vec<u8>,
}

impl ActiveKeyExchange for Client {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        if server_share.len() != SERVER_SHARE {
            return Err(refused());
        }
        let mut secret = Zeroizing::new(Vec::with_capacity(SECRET));
        on_worker(|| {
            client_secret_in(
                self.seed.expose(),
                self.x25519.expose(),
                server_share,
                &mut secret,
            )
        })?;
        Ok(SharedSecret::from(std::mem::take(&mut *secret)))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// One draw of `n` bytes; a failed or short draw gives nothing.
fn drawn(
    draw: &mut impl FnMut(usize) -> Result<SecretBytes, crate::Error>,
    n: usize,
) -> Result<SecretBytes, Error> {
    match draw(n) {
        Ok(bytes) if bytes.len() == n => Ok(bytes),
        _ => Err(Error::FailedToGetRandomBytes),
    }
}

/// Runs `f` on a scrubbed worker thread of its own (CRY-05.17).
fn on_worker<T: Send>(f: impl FnOnce() -> Result<T, Error> + Send) -> Result<T, Error> {
    scrubbed_thread(crate::Error::RandomSource, f).map_err(|_| Error::FailedToGetRandomBytes)?
}

/// The client's `start` with its draws from `draw`: the ML-KEM seed, then
/// the X25519 secret.
fn start_with(
    mut draw: impl FnMut(usize) -> Result<SecretBytes, crate::Error>,
) -> Result<Client, Error> {
    let seed = drawn(&mut draw, SEED)?;
    let x25519 = drawn(&mut draw, X25519)?;
    let share = on_worker(|| client_share_in(seed.expose(), x25519.expose()))?;
    Ok(Client {
        seed,
        x25519,
        share,
    })
}

/// The server's `start_and_complete` with its draws from `draw`: m, then
/// the X25519 secret.
fn start_and_complete_with(
    mut draw: impl FnMut(usize) -> Result<SecretBytes, crate::Error>,
    client_share: &[u8],
) -> Result<CompletedKeyExchange, Error> {
    if client_share.len() != CLIENT_SHARE {
        return Err(refused());
    }
    let m = drawn(&mut draw, M)?;
    let x25519 = drawn(&mut draw, X25519)?;
    let mut secret = Zeroizing::new(Vec::with_capacity(SECRET));
    let share = on_worker(|| server_in(client_share, m.expose(), x25519.expose(), &mut secret))?;
    Ok(CompletedKeyExchange {
        group: NamedGroup::X25519MLKEM768,
        pub_key: share,
        secret: SharedSecret::from(std::mem::take(&mut *secret)),
    })
}

/// The two parts of a share: its first `first` bytes, then the X25519
/// public key in the next 32. The callers check the share's length.
fn halves(share: &[u8], first: usize) -> Result<(&[u8], PublicKey), Error> {
    let (head, rest) = share.split_at_checked(first).ok_or_else(refused)?;
    let theirs = rest.first_chunk::<X25519>().ok_or_else(refused)?;
    Ok((head, PublicKey::from(*theirs)))
}

/// The ML-KEM-768 key pair of a 64-byte seed d ‖ z.
fn decapsulation_key(seed: &[u8]) -> Result<DecapsulationKey768, Error> {
    let seed = Seed::try_from(seed).map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(DecapsulationKey768::from_seed(seed))
}

/// The X25519 secret of 32 drawn bytes.
fn static_secret(x25519: &[u8]) -> Result<StaticSecret, Error> {
    let bytes: [u8; X25519] = x25519
        .try_into()
        .map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(StaticSecret::from(bytes))
}

/// The client's share, on the worker: the encapsulation key of the ML-KEM
/// key pair of `seed`, then the X25519 public key of `x25519`.
fn client_share_in(seed: &[u8], x25519: &[u8]) -> Result<Vec<u8>, Error> {
    let dk = decapsulation_key(seed)?;
    let ours = static_secret(x25519)?;
    let ek = dk.encapsulation_key().to_bytes();
    Ok([ek.as_slice(), PublicKey::from(&ours).as_bytes()].concat())
}

/// The server's work, on the worker: the client's encapsulation key read
/// with FIPS 203 section 7.2's checks, encapsulation with `m`, and X25519
/// with `x25519`. Writes the 64-byte secret into `secret` and gives back the
/// server's share; writes nothing on a refusal.
fn server_in(
    client_share: &[u8],
    m: &[u8],
    x25519: &[u8],
    secret: &mut Vec<u8>,
) -> Result<Vec<u8>, Error> {
    let (ek, theirs) = halves(client_share, EK)?;
    let ek =
        EncapsulationKey768::new(ek.try_into().map_err(|_| refused())?).map_err(|_| refused())?;
    let m: &B32 = m.try_into().map_err(|_| Error::FailedToGetRandomBytes)?;
    let (ct, ml_kem) = ek.encapsulate_deterministic(m);
    let ours = static_secret(x25519)?;
    let x_shared = ours.diffie_hellman(&theirs);
    if !x_shared.was_contributory() {
        return Err(refused());
    }
    secret.extend_from_slice(&ml_kem);
    secret.extend_from_slice(x_shared.as_bytes());
    Ok([ct.as_slice(), PublicKey::from(&ours).as_bytes()].concat())
}

/// The client's work, on the worker: decapsulation with the key pair of
/// `seed` rebuilt here, and X25519 with `x25519`. Writes the 64-byte secret
/// into `secret`; writes nothing on a refusal.
fn client_secret_in(
    seed: &[u8],
    x25519: &[u8],
    server_share: &[u8],
    secret: &mut Vec<u8>,
) -> Result<(), Error> {
    let (ct, theirs) = halves(server_share, CT)?;
    let ct: &Ciphertext<MlKem768> = ct.try_into().map_err(|_| refused())?;
    let ml_kem = decapsulation_key(seed)?.decapsulate(ct);
    let x_shared = static_secret(x25519)?.diffie_hellman(&theirs);
    if !x_shared.was_contributory() {
        return Err(refused());
    }
    secret.extend_from_slice(&ml_kem);
    secret.extend_from_slice(x_shared.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests;

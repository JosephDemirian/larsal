//! Signatures for sync, accounts and sharing (story E16-S2, CRY-04): Ed25519
//! sign and verify (RFC 8032), ECDSA P-256 verify (FIPS 186-5, SEC1 v2), and
//! the field lists every signed or bound message is made of (CRY-04.2).
//!
//! An Ed25519 private key is its 32-byte seed in a [`SecretBytes`]; the
//! signing key made from it lives only inside one call, wiped on drop, with
//! 32 KiB of stack below the call zeroed after it.

use crate::Error;
use crate::secret::{SecretBytes, SecretString, scrubbed};

/// Puts fields into bytes for signing and binding (CRY-04.2): for each field
/// in order, its length as a u32 big endian, then its bytes.
///
/// Guarantees: two different lists never give the same bytes, so a
/// signature or binding made for one use cannot be read as another.
///
/// # Errors
/// [`Error::TooLarge`] when a field is 4 GiB or longer.
pub fn field_list(fields: &[&[u8]]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for field in fields {
        let len = u32::try_from(field.len()).map_err(|_| Error::TooLarge)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field);
    }
    Ok(out)
}

fn seed_of(seed: &SecretBytes) -> Result<&[u8; 32], Error> {
    seed.expose().try_into().map_err(|_| Error::KeyLength)
}

/// The Ed25519 public key of a 32-byte seed (RFC 8032 section 5.1.5).
///
/// # Errors
/// [`Error::KeyLength`] when the seed is not 32 bytes.
pub fn ed25519_public(seed: &SecretBytes) -> Result<[u8; 32], Error> {
    let seed = seed_of(seed)?;
    Ok(scrubbed(|| {
        ed25519_dalek::SigningKey::from_bytes(seed)
            .verifying_key()
            .to_bytes()
    }))
}

/// Signs `message` with pure Ed25519 (RFC 8032 section 5.1.6: no prehash,
/// no context) and the key of a 32-byte seed.
///
/// Guarantees: the same seed and message always give the same 64 bytes.
///
/// # Errors
/// [`Error::KeyLength`] when the seed is not 32 bytes.
pub fn ed25519_sign(seed: &SecretBytes, message: &[u8]) -> Result<[u8; 64], Error> {
    use ed25519_dalek::Signer as _;
    let seed = seed_of(seed)?;
    Ok(scrubbed(|| {
        ed25519_dalek::SigningKey::from_bytes(seed)
            .sign(message)
            .to_bytes()
    }))
}

/// Checks a pure Ed25519 signature, strictly (CRY-04.3): it refuses an S
/// that is not below the group order, small-order public keys and R values,
/// and a public key that does not decode.
///
/// # Errors
/// [`Error::SignatureInvalid`] for every failure, and for a public key that
/// is not 32 bytes or a signature that is not 64.
pub fn ed25519_verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    #[cfg(test)]
    probe::count();
    let public: &[u8; 32] = public.try_into().map_err(|_| Error::SignatureInvalid)?;
    let signature: &[u8; 64] = signature.try_into().map_err(|_| Error::SignatureInvalid)?;
    let key =
        ed25519_dalek::VerifyingKey::from_bytes(public).map_err(|_| Error::SignatureInvalid)?;
    key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(signature))
        .map_err(|_| Error::SignatureInvalid)
}

/// Checks an ECDSA P-256 signature over SHA-256 of `message` (CRY-04.4).
///
/// Guarantees: the public key is the 65-byte SEC1 uncompressed form
/// `04 ‖ X ‖ Y` of a point on the curve (compressed and hybrid forms are
/// refused); the signature is strict DER (so at most 72 bytes) with no
/// trailing bytes and r and s from 1 to n − 1. A high s is accepted
/// (the Secure Enclave does not normalize it).
///
/// # Errors
/// [`Error::SignatureInvalid`] for every failure.
pub fn p256_verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    use p256::ecdsa::signature::Verifier as _;
    let key = p256_key(public).ok_or(Error::SignatureInvalid)?;
    let signature =
        p256::ecdsa::Signature::from_der(signature).map_err(|_| Error::SignatureInvalid)?;
    key.verify(message, &signature)
        .map_err(|_| Error::SignatureInvalid)
}

/// The P-256 public key of CRY-04.4: only the uncompressed form (tag 04;
/// its length the SEC1 reader checks) of a point on the curve.
fn p256_key(public: &[u8]) -> Option<p256::ecdsa::VerifyingKey> {
    if public.first() != Some(&0x04) {
        return None;
    }
    p256::ecdsa::VerifyingKey::from_sec1_bytes(public).ok()
}

/// True when `public` is a P-256 public key [`p256_verify`] takes: the
/// 65-byte SEC1 uncompressed form `04 ‖ X ‖ Y` of a point on the curve
/// (SYN-04.2: a device key is checked when it is registered).
#[must_use]
pub fn p256_public_ok(public: &[u8]) -> bool {
    p256_key(public).is_some()
}

/// Tests only (SYN-04, E16-S5): a software P-256 key in memory, the stand-in
/// for a Mac's device key (SYN-04.1) in the server's tests. Built only with
/// the `test-p256-key` feature, which only test builds turn on: in sync,
/// larsal-crypto never signs with P-256 (CRY-04.4).
///
/// Guarantees: the private key comes from [`crate::random`], stays in
/// `p256`'s own type (wiped on drop) and is never returned; `Debug` prints
/// `[hidden]`.
#[cfg(feature = "test-p256-key")]
pub struct P256TestKey(p256::ecdsa::SigningKey);

#[cfg(feature = "test-p256-key")]
impl P256TestKey {
    /// A new key from 32 random bytes.
    ///
    /// # Errors
    /// [`Error::RandomSource`] when the random source fails, and
    /// [`Error::KeyLength`] for the one draw in about 2^128 that is not a
    /// valid scalar.
    pub fn new() -> Result<Self, Error> {
        let scalar = crate::random::bytes(32)?;
        p256::ecdsa::SigningKey::from_slice(scalar.expose())
            .map(Self)
            .map_err(|_| Error::KeyLength)
    }

    /// The public key as 65 SEC1 bytes, `04 ‖ X ‖ Y` (CRY-04.4).
    #[must_use]
    pub fn public(&self) -> Vec<u8> {
        self.0
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }

    /// ECDSA P-256 over SHA-256 of `message`, as X9.62 DER: the form
    /// [`p256_verify`] checks.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        use p256::ecdsa::signature::Signer as _;
        let signature: p256::ecdsa::Signature = self.0.sign(message);
        signature.to_der().as_bytes().to_vec()
    }
}

#[cfg(feature = "test-p256-key")]
impl core::fmt::Debug for P256TestKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[hidden]")
    }
}

// Passkeys (story E7-S5, INT-04): the key pairs, their PKCS#8 PEM form
// (INT-04.3), their COSE and SubjectPublicKeyInfo public keys (INT-04.35,
// INT-04.27) and their signatures (INT-04.38). DER, PEM and CBOR are written
// and read here by hand (lead ruling (3): no pkcs8, pkcs1 or spki crate).

/// The signature algorithm of a passkey (INT-04.14), by its COSE number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyAlg {
    /// ECDSA on P-256 with SHA-256, COSE -7.
    Es256,
    /// Ed25519 (pure, RFC 8032), COSE -8.
    EdDsa,
    /// RSASSA-PKCS1-v1_5 with SHA-256, COSE -257.
    Rs256,
}

impl PasskeyAlg {
    /// The COSE algorithm number: -7, -8 or -257.
    #[must_use]
    pub const fn cose(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::EdDsa => -8,
            Self::Rs256 => -257,
        }
    }

    /// The algorithm of a COSE number, or `None` for any other number.
    #[must_use]
    pub const fn from_cose(alg: i64) -> Option<Self> {
        match alg {
            -7 => Some(Self::Es256),
            -8 => Some(Self::EdDsa),
            -257 => Some(Self::Rs256),
            _ => None,
        }
    }
}

/// A new passkey credential id: 32 bytes from the OS random source
/// (INT-04.26).
///
/// # Errors
/// [`Error::RandomSource`] when the source fails.
pub fn passkey_credential_id() -> Result<[u8; 32], Error> {
    #[cfg(feature = "test-passkey-keys")]
    if let Some(id) = passkey_hook::get().and_then(|h| h.credential_id()) {
        return Ok(id);
    }
    let mut id = [0; 32];
    crate::random::fill(&mut id)?;
    Ok(id)
}

/// INT-04's key hook, for tests only (lead ruling (3) of E7-S5): the feature
/// `test-passkey-keys`, which only dev-dependencies turn on, so a normal
/// build has none (LD-673's release proof). While a hook is set,
/// [`PasskeyKey::generate`] and [`passkey_credential_id`] ask it first (a
/// fixed key pair, a fixed id), and [`PasskeyKey::sign`] tells it before
/// each signature, so tests count the key pairs made and the signatures
/// computed.
#[cfg(feature = "test-passkey-keys")]
pub mod passkey_hook {
    use std::sync::{Arc, Mutex, PoisonError};

    /// What a test fixes and counts.
    pub trait Hook: Send + Sync {
        /// A key pair is to be made: `Some` is the PKCS#8 PEM of the pair
        /// to use instead.
        fn make(&self) -> Option<String>;
        /// A credential id is to be drawn: `Some` is the id to use instead.
        fn credential_id(&self) -> Option<[u8; 32]>;
        /// A signature is to be computed.
        fn sign(&self);
    }

    static HOOK: Mutex<Option<Arc<dyn Hook>>> = Mutex::new(None);

    /// Sets the process's one hook; `None` removes it. Tests that set one
    /// run one at a time.
    pub fn set(hook: Option<Arc<dyn Hook>>) {
        *HOOK.lock().unwrap_or_else(PoisonError::into_inner) = hook;
    }

    pub(super) fn get() -> Option<Arc<dyn Hook>> {
        HOOK.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

/// The longest PEM text read: an RSA 4096 key is about 3.3 KiB.
const PEM_MAX: usize = 16 * 1024;
const PEM_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END: &str = "-----END PRIVATE KEY-----";
const OID_EC: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];
const OID_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
/// The only RSA public exponent read or made (INT-04.3): 65537.
const RSA_E: &[u8] = &[0x01, 0x00, 0x01];
/// The RSA moduli read, in bits; new keys have 2048 (INT-04.25).
const RSA_BITS: core::ops::RangeInclusive<usize> = 2048..=4096;

/// A passkey's private key with its public key (INT-04.3, INT-04.25).
///
/// Guarantees: the private part (the P-256 scalar, the Ed25519 seed, or the
/// RSA key as PKCS#1 DER) lives only in a [`SecretBytes`], wiped on drop; the
/// signing keys made from it live inside one call, with the stack below it
/// zeroed after (RSA: on a worker thread of its own, as `ssh.rs` signs RSA).
/// Every RSA signature is blinded with a fresh draw from the OS random source.
/// Reading never panics and refuses anything but P-256, Ed25519 and RSA keys
/// of 2048 to 4096 bits with exponent 65537. `Debug` prints `[hidden]`.
pub struct PasskeyKey {
    alg: PasskeyAlg,
    private: SecretBytes,
    /// ES256: x ‖ y (64 bytes); EdDSA: the 32-byte public key; RS256: the
    /// modulus, big-endian without leading zero bytes.
    public: Vec<u8>,
}

impl core::fmt::Debug for PasskeyKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PasskeyKey({:?}, [hidden])", self.alg)
    }
}

impl PasskeyKey {
    /// A new key pair from larsal-crypto's random source (INT-04.25): a
    /// P-256 scalar, an Ed25519 seed, or an RSA 2048 key with exponent 65537.
    ///
    /// # Errors
    /// [`Error::RandomSource`] when the random source fails (nothing is
    /// kept), and [`Error::KeyLength`] for the one P-256 draw in about 2^128
    /// that is not a valid scalar.
    pub fn generate(alg: PasskeyAlg) -> Result<Self, Error> {
        #[cfg(feature = "test-passkey-keys")]
        if let Some(pem) = passkey_hook::get().and_then(|h| h.make()) {
            return Self::from_pem(&pem);
        }
        match alg {
            PasskeyAlg::Es256 => Self::es256(crate::random::bytes(32)?),
            PasskeyAlg::EdDsa => Self::eddsa(crate::random::bytes(32)?),
            PasskeyAlg::Rs256 => Self::rs256_with(crate::random::os_unfailing()),
        }
    }

    /// The algorithm the key signs with (INT-04.3: from the key).
    #[must_use]
    pub const fn alg(&self) -> PasskeyAlg {
        self.alg
    }

    fn es256(scalar: SecretBytes) -> Result<Self, Error> {
        if scalar.len() != 32 {
            return Err(Error::KeyLength);
        }
        let public = scrubbed(|| {
            p256::ecdsa::SigningKey::from_slice(scalar.expose()).map(|key| {
                key.verifying_key()
                    .to_sec1_point(false)
                    .as_bytes()
                    .get(1..)
                    .map(<[u8]>::to_vec)
            })
        })
        .map_err(|_| Error::KeyLength)?
        .filter(|xy| xy.len() == 64)
        .ok_or(Error::KeyLength)?;
        Ok(Self {
            alg: PasskeyAlg::Es256,
            private: scalar,
            public,
        })
    }

    fn eddsa(seed: SecretBytes) -> Result<Self, Error> {
        let public = ed25519_public(&seed)?.to_vec();
        Ok(Self {
            alg: PasskeyAlg::EdDsa,
            private: seed,
            public,
        })
    }

    /// A new RSA 2048 key from `rng`, made on a worker thread of its own.
    fn rs256_with<R: crate::random::TrySource + Send>(
        mut rng: crate::random::Unfailing<R>,
    ) -> Result<Self, Error> {
        crate::secret::scrubbed_thread(Error::Unsupported, move || {
            let made = rsa::RsaPrivateKey::new(&mut rng, 2048);
            // A failed draw anywhere: the key (if any) is dropped and wiped.
            if rng.failed() {
                return Err(Error::RandomSource);
            }
            Self::from_rsa(&made.map_err(|_| Error::Unsupported)?)
        })?
    }

    /// The rsa crate's key as PKCS#1 DER, written straight into a
    /// [`SecretBytes`]; each value's bytes are wiped as soon as written.
    fn from_rsa(key: &rsa::RsaPrivateKey) -> Result<Self, Error> {
        use rsa::traits::{PrivateKeyParts as _, PublicKeyParts as _};
        let [p, q] = key.primes() else {
            return Err(Error::Unsupported);
        };
        // q⁻¹ mod p as the key's own CRT step computed it, which sizes p and
        // q alike; `crt_coefficient` does not, and a key read from outside
        // whose primes differ in size would reach crypto-bigint's precision
        // assertion through it (R3-1 runs this on such keys).
        let qinv = zeroize::Zeroizing::new(key.qinv().ok_or(Error::Unsupported)?.retrieve());
        let dp = key.dp().ok_or(Error::Unsupported)?;
        let dq = key.dq().ok_or(Error::Unsupported)?;
        let parts = [key.n().as_ref(), key.e(), key.d(), p, q, dp, dq, &*qinv]
            .map(|v| SecretBytes::new(v.to_be_bytes().into_vec()));
        let [n, e, d, p, q, dp, dq, qinv] = &parts;
        if magnitude(e.expose()) != RSA_E {
            return Err(Error::Unsupported);
        }
        let ints = [n, e, d, p, q, dp, dq, qinv].map(|v| Der::Uint(v.expose()));
        let mut seq = vec![Der::Uint(&[0])];
        seq.extend(ints);
        let pkcs1 = der_secret(&Der::Nest(0x30, seq))?;
        Ok(Self {
            alg: PasskeyAlg::Rs256,
            private: pkcs1,
            public: magnitude(n.expose()).to_vec(),
        })
    }

    /// Reads a PEM private key (INT-04.3): white space around it and any
    /// white space or none between header and footer, LF or CR LF; the
    /// body is standard base64 of a PKCS#8 key ([`Self::from_der`]).
    ///
    /// # Errors
    /// [`Error::TooLarge`] above 16 KiB, [`Error::Unsupported`] for any
    /// other key type or curve, and [`Error::KeyLength`] or
    /// [`Error::Base64`] for anything malformed.
    pub fn from_pem(text: &str) -> Result<Self, Error> {
        if text.len() > PEM_MAX {
            return Err(Error::TooLarge);
        }
        let body = text
            .trim_matches(is_space)
            .strip_prefix(PEM_BEGIN)
            .and_then(|t| t.strip_suffix(PEM_END))
            .ok_or(Error::KeyLength)?;
        let mut packed = SecretBytes::zeroed(body.len());
        let mut used = 0usize;
        let letters = body.bytes().filter(|b| !is_space(char::from(*b)));
        for (slot, letter) in packed.expose_mut().iter_mut().zip(letters) {
            *slot = letter;
            used = used.checked_add(1).ok_or(Error::TooLarge)?;
        }
        let text = packed.expose().get(..used).ok_or(Error::KeyLength)?;
        let der = crate::base64::decode_secret(crate::base64::Form::Padded, text)?;
        Self::from_der(der.expose())
    }

    /// Reads PKCS#8 DER (RFC 5958): EC on P-256 (SEC1 `ECPrivateKey`, with
    /// or without `[0]` parameters and `[1]` public key), Ed25519 (RFC 8410,
    /// version 1 or 2) or RSA (PKCS#1, two primes). A public key the DER
    /// carries must be the private key's own. Strict DER: shortest lengths
    /// and integers, nothing after the end.
    ///
    /// # Errors
    /// As [`Self::from_pem`].
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        if der.len() > PEM_MAX {
            return Err(Error::TooLarge);
        }
        let mut outer = Reader(der);
        let mut info = Reader(outer.take(0x30)?);
        outer.end()?;
        let version = info.small()?;
        if version > 1 {
            return Err(Error::KeyLength);
        }
        let mut alg = Reader(info.take(0x30)?);
        let oid = alg.take(0x06)?;
        let private = info.take(0x04)?;
        info.optional(0xA0)?;
        let public = if version == 1 {
            info.optional(0x81)?
        } else {
            None
        };
        info.end()?;
        if oid == OID_ED25519 {
            alg.end()?;
            return Self::read_ed25519(private, public);
        }
        if public.is_some() {
            return Err(Error::Unsupported);
        }
        if oid == OID_EC {
            let curve = alg.take(0x06)?;
            alg.end()?;
            if curve != OID_P256 {
                return Err(Error::Unsupported);
            }
            return Self::read_ec(private);
        }
        if oid == OID_RSA {
            if alg.optional(0x05)?.is_some_and(|null| !null.is_empty()) {
                return Err(Error::KeyLength);
            }
            alg.end()?;
            return Self::read_rsa(private);
        }
        Err(Error::Unsupported)
    }

    fn read_ed25519(private: &[u8], public: Option<&[u8]>) -> Result<Self, Error> {
        let mut inner = Reader(private);
        let seed = inner.take(0x04)?;
        inner.end()?;
        if seed.len() != 32 {
            return Err(Error::KeyLength);
        }
        let key = Self::eddsa(SecretBytes::new(seed.to_vec()))?;
        match public {
            Some([0, rest @ ..]) if rest == key.public.as_slice() => Ok(key),
            Some(_) => Err(Error::KeyLength),
            None => Ok(key),
        }
    }

    fn read_ec(private: &[u8]) -> Result<Self, Error> {
        let mut outer = Reader(private);
        let mut ec = Reader(outer.take(0x30)?);
        outer.end()?;
        if ec.small()? != 1 {
            return Err(Error::KeyLength);
        }
        let scalar = ec.take(0x04)?;
        if let Some(params) = ec.optional(0xA0)? {
            let mut params = Reader(params);
            let curve = params.take(0x06)?;
            params.end()?;
            if curve != OID_P256 {
                return Err(Error::Unsupported);
            }
        }
        let public = ec.optional(0xA1)?;
        ec.end()?;
        if scalar.len() != 32 {
            return Err(Error::KeyLength);
        }
        let key = Self::es256(SecretBytes::new(scalar.to_vec()))?;
        if let Some(public) = public {
            let mut public = Reader(public);
            let bits = public.take(0x03)?;
            public.end()?;
            match bits {
                [0, 4, xy @ ..] if xy == key.public.as_slice() => {}
                _ => return Err(Error::KeyLength),
            }
        }
        Ok(key)
    }

    /// Checks the PKCS#1 structure and the public values only: no private
    /// value is computed with until a signature (lead ruling (12)).
    fn read_rsa(private: &[u8]) -> Result<Self, Error> {
        let (n, e) = rsa_public(private)?;
        let bits = n
            .len()
            .checked_mul(8)
            .and_then(|b| b.checked_sub(n.first().map_or(8, |f| f.leading_zeros() as usize)))
            .ok_or(Error::KeyLength)?;
        if !RSA_BITS.contains(&bits) || e != RSA_E {
            return Err(Error::Unsupported);
        }
        Ok(Self {
            alg: PasskeyAlg::Rs256,
            private: SecretBytes::new(private.to_vec()),
            public: n.to_vec(),
        })
    }

    /// The key as PEM (INT-04.3): the header line, the PKCS#8 DER in
    /// standard base64 in lines of 64 characters, the footer line, LF line
    /// ends and a final LF.
    ///
    /// # Errors
    /// [`Error::TooLarge`] only if the key could not be written.
    pub fn to_pem(&self) -> Result<SecretString, Error> {
        let der = self.pkcs8()?;
        let text = crate::base64::encode_secret(crate::base64::Form::Padded, der.expose());
        let lines = text.len().div_ceil(64);
        let size = [PEM_BEGIN.len(), 1, text.len(), lines, PEM_END.len(), 1]
            .iter()
            .try_fold(0usize, |n, part| n.checked_add(*part))
            .ok_or(Error::TooLarge)?;
        let mut out = SecretString::new(String::with_capacity(size));
        let mut push = |s: &str| {
            s.chars()
                .all(|c| out.push_within_capacity(c))
                .then_some(())
                .ok_or(Error::TooLarge)
        };
        push(PEM_BEGIN)?;
        push("\n")?;
        for line in text.expose().as_bytes().chunks(64) {
            push(core::str::from_utf8(line).map_err(|_| Error::TooLarge)?)?;
            push("\n")?;
        }
        push(PEM_END)?;
        push("\n")?;
        Ok(out)
    }

    /// The PKCS#8 DER Larsal writes (INT-04.3).
    fn pkcs8(&self) -> Result<SecretBytes, Error> {
        let point = self.point();
        let (alg, private) = match self.alg {
            PasskeyAlg::Es256 => (
                vec![Der::Prim(0x06, OID_EC), Der::Prim(0x06, OID_P256)],
                Der::Nest(
                    0x04,
                    vec![Der::Nest(
                        0x30,
                        vec![
                            Der::Uint(&[1]),
                            Der::Prim(0x04, self.private.expose()),
                            Der::Nest(0xA1, vec![Der::Bits(&point)]),
                        ],
                    )],
                ),
            ),
            PasskeyAlg::EdDsa => (
                vec![Der::Prim(0x06, OID_ED25519)],
                Der::Nest(0x04, vec![Der::Prim(0x04, self.private.expose())]),
            ),
            PasskeyAlg::Rs256 => (
                vec![Der::Prim(0x06, OID_RSA), Der::Prim(0x05, &[])],
                Der::Prim(0x04, self.private.expose()),
            ),
        };
        der_secret(&Der::Nest(
            0x30,
            vec![Der::Uint(&[0]), Der::Nest(0x30, alg), private],
        ))
    }

    /// ES256: the SEC1 point `04 ‖ x ‖ y`; the others: the public key.
    fn point(&self) -> Vec<u8> {
        match self.alg {
            PasskeyAlg::Es256 => [&[4u8][..], &self.public].concat(),
            PasskeyAlg::EdDsa | PasskeyAlg::Rs256 => self.public.clone(),
        }
    }

    /// The COSE public key (INT-04.35): keys in order, shortest integer
    /// forms; P-256 x and y always 32 bytes each (INT-04.25).
    ///
    /// # Errors
    /// [`Error::TooLarge`] only if the key could not be written.
    pub fn cose_public(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        match self.alg {
            PasskeyAlg::Es256 => {
                let (x, y) = self.public.split_at_checked(32).ok_or(Error::KeyLength)?;
                out.extend_from_slice(&[0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21]);
                cbor_bytes(&mut out, x)?;
                out.push(0x22);
                cbor_bytes(&mut out, y)?;
            }
            PasskeyAlg::EdDsa => {
                out.extend_from_slice(&[0xA4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21]);
                cbor_bytes(&mut out, &self.public)?;
            }
            PasskeyAlg::Rs256 => {
                out.extend_from_slice(&[0xA4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20]);
                cbor_bytes(&mut out, &self.public)?;
                out.push(0x21);
                cbor_bytes(&mut out, RSA_E)?;
            }
        }
        Ok(out)
    }

    /// The SubjectPublicKeyInfo DER (INT-04.27): ES256 91 bytes, EdDSA 44,
    /// RS256 294 for a 2048-bit modulus.
    ///
    /// # Errors
    /// [`Error::TooLarge`] only if the key could not be written.
    pub fn spki(&self) -> Result<Vec<u8>, Error> {
        let point = self.point();
        let rsa;
        let (alg, bits) = match self.alg {
            PasskeyAlg::Es256 => (
                vec![Der::Prim(0x06, OID_EC), Der::Prim(0x06, OID_P256)],
                point.as_slice(),
            ),
            PasskeyAlg::EdDsa => (vec![Der::Prim(0x06, OID_ED25519)], point.as_slice()),
            PasskeyAlg::Rs256 => {
                rsa = der_public(&Der::Nest(
                    0x30,
                    vec![Der::Uint(&self.public), Der::Uint(RSA_E)],
                ))?;
                (
                    vec![Der::Prim(0x06, OID_RSA), Der::Prim(0x05, &[])],
                    rsa.as_slice(),
                )
            }
        };
        der_public(&Der::Nest(
            0x30,
            vec![Der::Nest(0x30, alg), Der::Bits(bits)],
        ))
    }

    /// Signs `message` (INT-04.38): ES256 as ECDSA P-256 over SHA-256,
    /// deterministic (RFC 6979), a DER sequence of r and s; EdDSA as pure
    /// Ed25519, 64 bytes; RS256 as RSASSA-PKCS1-v1_5 with SHA-256 through
    /// the rsa crate's blinded private operation, blinded with a fresh draw
    /// from the OS random source, at the modulus length.
    ///
    /// # Errors
    /// [`Error::KeyLength`] when the key cannot sign (an RSA key whose values
    /// do not agree), [`Error::RandomSource`] when the OS random source fails
    /// for RS256 (nothing is returned), [`Error::Unsupported`] when the
    /// worker thread cannot start.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        #[cfg(feature = "test-passkey-keys")]
        if let Some(hook) = passkey_hook::get() {
            hook.sign();
        }
        self.sign_with(message, crate::random::os_unfailing())
    }

    fn sign_with<R: crate::random::TrySource + Send>(
        &self,
        message: &[u8],
        rng: crate::random::Unfailing<R>,
    ) -> Result<Vec<u8>, Error> {
        match self.alg {
            PasskeyAlg::Es256 => {
                use p256::ecdsa::signature::Signer as _;
                let scalar = self.private.expose();
                scrubbed(|| {
                    let key = p256::ecdsa::SigningKey::from_slice(scalar)
                        .map_err(|_| Error::KeyLength)?;
                    let signature: p256::ecdsa::Signature = key.sign(message);
                    Ok(signature.to_der().as_bytes().to_vec())
                })
            }
            PasskeyAlg::EdDsa => ed25519_sign(&self.private, message).map(|s| s.to_vec()),
            PasskeyAlg::Rs256 => rsa_sign(self.private.expose(), message, rng),
        }
    }
}

/// The fixed message [`PasskeyKey::check_pair`] signs.
const PAIR_MESSAGE: &[u8] = b"Larsal passkey key pair check";

/// E24-S5, lead ruling R3-1: a passkey key from outside Larsal is checked as
/// a key pair before Larsal keeps it or hands it on.
impl PasskeyKey {
    /// Proves that a key read from outside Larsal is a key pair
    /// (INT-04.E24.16 "key/public consistency"; lead ruling R3-1):
    /// - (a) RS256: the private key's own consistency, as the arithmetic part
    ///   of OpenSSL's `RSA_check_key` and of the RSA key-pair validation of
    ///   NIST SP 800-56B Rev. 2 checks it: the rsa crate's validation (the
    ///   primes multiply to the modulus; the private exponent inverts the
    ///   public one modulo each prime minus one), and the stored CRT values
    ///   (d mod p−1, d mod q−1, q⁻¹ mod p) are the ones the key gives, so a
    ///   provider that signs with them signs as Larsal does. Left out (lead
    ///   ruling R4-14 (b)): p and q are not tested for being prime. A key
    ///   whose p or q is not prime (a prime power, say) can pass (a); (b)
    ///   then signs right for some blinding draws only, so such a key's
    ///   verdict can differ from one call to the next;
    /// - (b) every algorithm: a signature of a fixed message verifies with
    ///   the public key the key carries (the pair-wise consistency test of
    ///   FIPS 140-3). ES256 and EdDSA keys read with their public key derived
    ///   from the private one (an embedded one must equal it), so (b) runs
    ///   for them as for RS256 and cannot fail for a key that read.
    ///
    /// Keys Larsal makes itself are not checked here (E7-S5 ruling (12)).
    ///
    /// # Errors
    /// [`Error::KeyLength`] when the key is no pair, [`Error::SignatureInvalid`]
    /// when the signature does not verify, [`Error::Unsupported`] when an RSA
    /// value is outside what Larsal reads or the worker thread cannot start,
    /// [`Error::RandomSource`] when the OS random source fails for RS256's
    /// blinding.
    pub fn check_pair(&self) -> Result<(), Error> {
        if matches!(self.alg, PasskeyAlg::Rs256) {
            rsa_consistent(&self.private)?;
        }
        let signature = self.sign_with(PAIR_MESSAGE, crate::random::os_unfailing())?;
        self.verify_own(PAIR_MESSAGE, &signature)
    }

    /// Checks `signature` over `message` with the public key the key carries.
    fn verify_own(&self, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        match self.alg {
            PasskeyAlg::Es256 => p256_verify(&self.point(), message, signature),
            PasskeyAlg::EdDsa => ed25519_verify(&self.public, message, signature),
            PasskeyAlg::Rs256 => {
                use rsa::signature::Verifier as _;
                let public = rsa::RsaPublicKey::new(
                    rsa::BoxedUint::from_be_slice_vartime(&self.public),
                    rsa::BoxedUint::from_be_slice_vartime(RSA_E),
                )
                .map_err(|_| Error::SignatureInvalid)?;
                let signature = rsa::pkcs1v15::Signature::try_from(signature)
                    .map_err(|_| Error::SignatureInvalid)?;
                rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(public)
                    .verify(message, &signature)
                    .map_err(|_| Error::SignatureInvalid)
            }
        }
    }
}

/// R3-1 (a): the rsa crate's checked key of the stored PKCS#1 values
/// ([`rsa_value`]: n = p·q, d·e ≡ 1 modulo p−1 and q−1), written back as
/// PKCS#1 with the CRT values that key computes ([`PasskeyKey::from_rsa`]),
/// is the stored key byte for byte (compared in constant time). On a worker
/// thread of its own, as [`rsa_sign`].
fn rsa_consistent(pkcs1: &SecretBytes) -> Result<(), Error> {
    crate::secret::scrubbed_thread(Error::Unsupported, move || {
        let again = PasskeyKey::from_rsa(&rsa_value(pkcs1.expose())?)?;
        if again.private == *pkcs1 {
            Ok(())
        } else {
            Err(Error::KeyLength)
        }
    })?
}

/// RS256 on a worker thread of its own: the PKCS#1 values become the rsa
/// crate's checked key, which signs through its blinded private operation
/// (`try_sign_with_rng`, never the unblinded `try_sign`), as `ssh.rs`
/// `sign_rsa` does. A failed draw returns nothing.
fn rsa_sign<R: crate::random::TrySource + Send>(
    pkcs1: &[u8],
    message: &[u8],
    mut rng: crate::random::Unfailing<R>,
) -> Result<Vec<u8>, Error> {
    crate::secret::scrubbed_thread(Error::Unsupported, move || {
        use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _};
        let private = rsa_value(pkcs1)?;
        let signed = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(private)
            .try_sign_with_rng(&mut rng, message)
            .map(|s| s.to_vec());
        if rng.failed() {
            return Err(Error::RandomSource);
        }
        signed.map_err(|_| Error::KeyLength)
    })?
}

/// The modulus and exponent of PKCS#1 `RSAPrivateKey` DER (two primes only),
/// after checking the whole structure.
fn rsa_public(pkcs1: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let mut outer = Reader(pkcs1);
    let mut key = Reader(outer.take(0x30)?);
    outer.end()?;
    if key.small()? != 0 {
        return Err(Error::Unsupported);
    }
    let n = key.uint()?;
    let e = key.uint()?;
    for _ in 0..6 {
        key.uint()?;
    }
    key.end()?;
    Ok((n, e))
}

/// The rsa crate's key of PKCS#1 DER; its `Drop` wipes d and the primes.
fn rsa_value(pkcs1: &[u8]) -> Result<rsa::RsaPrivateKey, Error> {
    let mut outer = Reader(pkcs1);
    let mut key = Reader(outer.take(0x30)?);
    outer.end()?;
    if key.small()? != 0 {
        return Err(Error::Unsupported);
    }
    let n = rsa::BoxedUint::from_be_slice_vartime(key.uint()?);
    let e = rsa::BoxedUint::from_be_slice_vartime(key.uint()?);
    // R4-4: d is read straight into n's precision (or its own, when longer),
    // as crypto-bigint asks for a secret value. The rsa crate's private
    // operation runs at d's precision: a d one word shorter than n cut some
    // inputs, so a right key failed check_pair now and then.
    let raw = key.uint()?;
    let bits = u32::try_from(raw.len())
        .ok()
        .and_then(|len| len.checked_mul(8))
        .ok_or(Error::KeyLength)?
        .max(n.bits_precision());
    let d = rsa::BoxedUint::from_be_slice(raw, bits).map_err(|_| Error::KeyLength)?;
    let p = rsa::BoxedUint::from_be_slice_vartime(key.uint()?);
    let q = rsa::BoxedUint::from_be_slice_vartime(key.uint()?);
    rsa::RsaPrivateKey::from_components(n, e, d, vec![p, q]).map_err(|_| Error::KeyLength)
}

const fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// `v` without its leading zero bytes.
fn magnitude(v: &[u8]) -> &[u8] {
    let start = v.iter().position(|b| *b != 0).unwrap_or(v.len());
    v.get(start..).unwrap_or_default()
}

/// A CBOR byte string (RFC 8949 major type 2) with its shortest header.
fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let len = bytes.len();
    if let Ok(small) = u8::try_from(len) {
        if small < 24 {
            out.push(0x40 | small);
        } else {
            out.extend_from_slice(&[0x58, small]);
        }
    } else {
        let [hi, lo] = u16::try_from(len)
            .map_err(|_| Error::TooLarge)?
            .to_be_bytes();
        out.extend_from_slice(&[0x59, hi, lo]);
    }
    out.extend_from_slice(bytes);
    Ok(())
}

/// A DER value to write. It holds borrowed slices only, so a private key's
/// bytes go from their [`SecretBytes`] straight into the output.
enum Der<'a> {
    /// An INTEGER of an unsigned big-endian value, written in its shortest form.
    Uint(&'a [u8]),
    /// A primitive value: its tag and content.
    Prim(u8, &'a [u8]),
    /// A BIT STRING with no unused bits.
    Bits(&'a [u8]),
    /// A constructed value, or an OCTET STRING holding DER: tag and parts.
    Nest(u8, Vec<Der<'a>>),
}

impl Der<'_> {
    fn content_len(&self) -> Option<usize> {
        match self {
            Self::Uint(v) => {
                let m = magnitude(v);
                m.len().checked_add(usize::from(int_pad(m)))
            }
            Self::Prim(_, c) => Some(c.len()),
            Self::Bits(c) => c.len().checked_add(1),
            Self::Nest(_, parts) => parts
                .iter()
                .try_fold(0usize, |n, part| n.checked_add(part.len()?)),
        }
    }

    fn len(&self) -> Option<usize> {
        let content = self.content_len()?;
        let head = match content {
            0..=0x7F => 2,
            0x80..=0xFF => 3,
            0x100..=0xFFFF => 4,
            _ => return None,
        };
        content.checked_add(head)
    }

    fn write(&self, out: &mut Out<'_>) -> Result<(), Error> {
        let content = self.content_len().ok_or(Error::TooLarge)?;
        let tag = match self {
            Self::Uint(_) => 0x02,
            Self::Bits(_) => 0x03,
            Self::Prim(tag, _) | Self::Nest(tag, _) => *tag,
        };
        out.put(&[tag])?;
        match u8::try_from(content) {
            Ok(short) if short < 0x80 => out.put(&[short])?,
            Ok(one) => out.put(&[0x81, one])?,
            Err(_) => {
                let [hi, lo] = u16::try_from(content)
                    .map_err(|_| Error::TooLarge)?
                    .to_be_bytes();
                out.put(&[0x82, hi, lo])?;
            }
        }
        match self {
            Self::Uint(v) => {
                let m = magnitude(v);
                if int_pad(m) {
                    out.put(&[0])?;
                }
                out.put(m)
            }
            Self::Prim(_, c) => out.put(c),
            Self::Bits(c) => {
                out.put(&[0])?;
                out.put(c)
            }
            Self::Nest(_, parts) => parts.iter().try_for_each(|part| part.write(out)),
        }
    }
}

/// True when a magnitude needs a leading zero byte as a DER INTEGER: when it
/// is zero, or its top bit is set.
fn int_pad(magnitude: &[u8]) -> bool {
    magnitude.first().is_none_or(|b| b & 0x80 != 0)
}

struct Out<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl Out<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let end = self.at.checked_add(bytes.len()).ok_or(Error::TooLarge)?;
        self.buf
            .get_mut(self.at..end)
            .ok_or(Error::TooLarge)?
            .copy_from_slice(bytes);
        self.at = end;
        Ok(())
    }
}

/// Writes `der` into a [`SecretBytes`] of exactly its length.
fn der_secret(der: &Der<'_>) -> Result<SecretBytes, Error> {
    let mut out = SecretBytes::zeroed(der.len().ok_or(Error::TooLarge)?);
    let mut cursor = Out {
        buf: out.expose_mut(),
        at: 0,
    };
    der.write(&mut cursor)?;
    if cursor.at != cursor.buf.len() {
        return Err(Error::TooLarge);
    }
    Ok(out)
}

/// Writes public `der`.
fn der_public(der: &Der<'_>) -> Result<Vec<u8>, Error> {
    let mut out = vec![0; der.len().ok_or(Error::TooLarge)?];
    let mut cursor = Out {
        buf: &mut out,
        at: 0,
    };
    der.write(&mut cursor)?;
    if cursor.at != cursor.buf.len() {
        return Err(Error::TooLarge);
    }
    Ok(out)
}

/// A strict DER reader: lengths in their shortest form (at most two length
/// bytes), positive integers in their shortest form, nothing left over.
/// Every failure is [`Error::KeyLength`].
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, tag: u8) -> Result<&'a [u8], Error> {
        let (&found, rest) = self.0.split_first().ok_or(Error::KeyLength)?;
        let (&first, rest) = rest.split_first().ok_or(Error::KeyLength)?;
        let (len, rest) = match first {
            0..=0x7F => (usize::from(first), rest),
            0x81 => match rest.split_first() {
                Some((&len, rest)) if len >= 0x80 => (usize::from(len), rest),
                _ => return Err(Error::KeyLength),
            },
            0x82 => match rest.split_first_chunk::<2>() {
                Some((len, rest)) if u16::from_be_bytes(*len) >= 0x100 => {
                    (usize::from(u16::from_be_bytes(*len)), rest)
                }
                _ => return Err(Error::KeyLength),
            },
            _ => return Err(Error::KeyLength),
        };
        let (content, rest) = rest.split_at_checked(len).ok_or(Error::KeyLength)?;
        if found != tag {
            return Err(Error::KeyLength);
        }
        self.0 = rest;
        Ok(content)
    }

    fn optional(&mut self, tag: u8) -> Result<Option<&'a [u8]>, Error> {
        if self.0.first() == Some(&tag) {
            self.take(tag).map(Some)
        } else {
            Ok(None)
        }
    }

    /// A non-negative INTEGER's value without its sign byte.
    fn uint(&mut self) -> Result<&'a [u8], Error> {
        match self.take(0x02)? {
            [0, next, ..] if next & 0x80 == 0 => Err(Error::KeyLength),
            [0, rest @ ..] => Ok(rest),
            [first, ..] if first & 0x80 != 0 => Err(Error::KeyLength),
            [] => Err(Error::KeyLength),
            value => Ok(value),
        }
    }

    /// An INTEGER from 0 to 255.
    fn small(&mut self) -> Result<u8, Error> {
        match self.uint()? {
            [] => Ok(0),
            [value] => Ok(*value),
            _ => Err(Error::KeyLength),
        }
    }

    fn end(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::KeyLength)
        }
    }
}

/// Test-only: how many times [`ed25519_verify`] ran on this thread, so a test
/// can see that a check ran or did not run (CRY-04 T09).
#[cfg(test)]
pub(crate) mod probe {
    use core::cell::Cell;

    thread_local! {
        static CALLS: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn count() {
        CALLS.with(|n| n.set(n.get().wrapping_add(1)));
    }

    /// Calls on this thread since the last `take`.
    pub(crate) fn take() -> usize {
        CALLS.with(Cell::take)
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
pub(crate) mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn seed(s: &str) -> SecretBytes {
        SecretBytes::new(hex(s))
    }

    /// RFC 8032 section 7.1: TEST 1, TEST 2, TEST 3 and TEST SHA(abc)
    /// (seed, public key, message, signature), from
    /// <https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1>.
    const RFC8032: [[&str; 4]; 4] = [
        [
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ],
        [
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ],
        [
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ],
        [
            "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
            "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
        ],
    ];

    #[test]
    fn t01_ed25519_rfc8032_vectors_sign_and_verify() {
        for [s, public, message, signature] in RFC8032 {
            let s = seed(s);
            let (public, message, signature) = (hex(public), hex(message), hex(signature));
            assert_eq!(ed25519_public(&s).unwrap().to_vec(), public);
            let made = ed25519_sign(&s, &message).unwrap();
            assert_eq!(made.to_vec(), signature);
            assert_eq!(ed25519_verify(&public, &message, &made), Ok(()));
        }
    }

    /// The group order L (RFC 8032 section 5.1), little endian.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];

    fn add_le(a: &[u8], b: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(a[i]) + u16::from(b[i]) + carry;
            out[i] = (v & 0xff) as u8;
            carry = v >> 8;
        }
        out
    }

    #[test]
    fn t03_ed25519_refuses_s_plus_l_and_small_order_keys() {
        let [_, public, _, signature] = RFC8032[0];
        let (public, signature) = (hex(public), hex(signature));
        // S + L: the same point equation holds, but S is not below L.
        let mut high = signature.clone();
        let s = add_le(&signature[32..], &L);
        high[32..].copy_from_slice(&s);
        assert_eq!(
            ed25519_verify(&public, b"", &high),
            Err(Error::SignatureInvalid)
        );
        // Small-order public keys: the identity (y = 1) and the point of
        // order 2 (y = -1), with any signature.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut minus_one = [0xffu8; 32];
        minus_one[0] = 0xec;
        minus_one[31] = 0x7f;
        for key in [identity, minus_one] {
            assert_eq!(
                ed25519_verify(&key, b"", &signature),
                Err(Error::SignatureInvalid)
            );
            // An all-identity signature (R = identity, S = 0) is refused too.
            let mut zero = [0u8; 64];
            zero[0] = 1;
            assert_eq!(
                ed25519_verify(&key, b"", &zero),
                Err(Error::SignatureInvalid)
            );
        }
        // A public key that does not decode (y >= p): SignatureInvalid.
        assert_eq!(
            ed25519_verify(&[0xff; 32], b"", &signature),
            Err(Error::SignatureInvalid)
        );
    }

    /// RFC 6979 appendix A.2.5, the P-256 key, from
    /// <https://www.rfc-editor.org/rfc/rfc6979.html#appendix-A.2.5>.
    fn rfc6979_key() -> Vec<u8> {
        [
            vec![4],
            hex("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"),
            hex("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"),
        ]
        .concat()
    }

    /// A DER `ECDSA-Sig-Value` of r and s (big endian, no leading zeros).
    fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
        let int = |v: &[u8]| {
            let v: Vec<u8> = if v[0] & 0x80 != 0 {
                [&[0][..], v].concat()
            } else {
                v.to_vec()
            };
            [vec![2, v.len() as u8], v].concat()
        };
        let body = [int(r), int(s)].concat();
        [vec![0x30, body.len() as u8], body].concat()
    }

    /// RFC 6979 A.2.5 with SHA-256: "sample" and "test" (r, s).
    fn rfc6979_signatures() -> [(&'static [u8], Vec<u8>, Vec<u8>); 2] {
        [
            (
                b"sample",
                hex("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"),
                hex("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"),
            ),
            (
                b"test",
                hex("F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367"),
                hex("019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083"),
            ),
        ]
    }

    #[test]
    fn t04_p256_rfc6979_sample_and_test_verify() {
        let key = rfc6979_key();
        for (message, r, s) in rfc6979_signatures() {
            assert_eq!(p256_verify(&key, message, &der(&r, &s)), Ok(()));
        }
    }

    /// The group order n of P-256 (SEC 2 section 2.4.2), big endian.
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];

    fn sub_be(a: &[u8; 32], b: &[u8]) -> Vec<u8> {
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let mut v = i16::from(a[i]) - i16::from(b[i]) - borrow;
            borrow = i16::from(v < 0);
            if v < 0 {
                v += 256;
            }
            out[i] = v as u8;
        }
        out.to_vec()
    }

    /// SYN-04.2, CRY-04.4: a registered device key is the uncompressed
    /// form of a point on the curve; the compressed and hybrid forms, a
    /// point off the curve, the point at infinity and other lengths are
    /// refused.
    #[test]
    fn syn04_2_p256_public_ok_takes_only_an_uncompressed_point() {
        let key = rfc6979_key();
        assert!(p256_public_ok(&key));
        let mut compressed = vec![if key[64] & 1 == 1 { 3 } else { 2 }];
        compressed.extend_from_slice(&key[1..33]);
        let mut hybrid = key.clone();
        hybrid[0] = if key[64] & 1 == 1 { 7 } else { 6 };
        let mut off = key.clone();
        off[64] ^= 1;
        for bad in [
            compressed,
            hybrid,
            off,
            vec![0],
            vec![4; 65],
            key[..64].to_vec(),
        ] {
            assert!(!p256_public_ok(&bad), "{bad:02x?}");
        }
    }

    #[test]
    fn t06_p256_encodings() {
        let key = rfc6979_key();
        let [(message, r, s), _] = rfc6979_signatures();
        let good = der(&r, &s);
        // The same key in compressed form (Y is odd: 0x03): refused.
        let mut compressed = vec![if key[64] & 1 == 1 { 3 } else { 2 }];
        compressed.extend_from_slice(&key[1..33]);
        assert_eq!(
            p256_verify(&compressed, message, &good),
            Err(Error::SignatureInvalid)
        );
        // The hybrid form (0x06 or 0x07 with both coordinates): refused.
        let mut hybrid = key.clone();
        hybrid[0] = if key[64] & 1 == 1 { 7 } else { 6 };
        assert_eq!(
            p256_verify(&hybrid, message, &good),
            Err(Error::SignatureInvalid)
        );
        // One trailing byte: refused.
        assert_eq!(
            p256_verify(&key, message, &[good.as_slice(), &[0]].concat()),
            Err(Error::SignatureInvalid)
        );
        // A leading zero byte too many in r (not minimal): refused.
        let mut long_r = vec![0x30, good[1] + 1, 2, good[3] + 1, 0];
        long_r.extend_from_slice(&good[4..]);
        assert_eq!(
            p256_verify(&key, message, &long_r),
            Err(Error::SignatureInvalid)
        );
        // RFC 6979's "sample" s is already high (above n / 2): it passes,
        // and so does its low form n - s.
        assert!(s[0] > 0x7f);
        assert_eq!(p256_verify(&key, message, &good), Ok(()));
        let low = sub_be(&N, &s);
        assert!(low[0] < 0x80);
        assert_eq!(p256_verify(&key, message, &der(&r, &low)), Ok(()));
        // A valid X with Y off the curve (Y + 1): refused.
        let mut off = key.clone();
        off[64] ^= 1;
        assert_eq!(
            p256_verify(&off, message, &good),
            Err(Error::SignatureInvalid)
        );
        // r = 0 and s = n: refused.
        assert_eq!(
            p256_verify(&key, message, &der(&[0], &s)),
            Err(Error::SignatureInvalid)
        );
        assert_eq!(
            p256_verify(&key, message, &der(&r, &N)),
            Err(Error::SignatureInvalid)
        );
        // Over 72 bytes: refused.
        assert_eq!(
            p256_verify(&key, message, &[0x30; 73]),
            Err(Error::SignatureInvalid)
        );
    }

    #[test]
    fn cry04_14_one_changed_byte_of_message_key_or_signature_fails() {
        // CRY-04.14 for both signature kinds: every byte of the message,
        // the public key and the signature, one at a time.
        let [_, public, message, signature] = RFC8032[2];
        let (public, message, signature) = (hex(public), hex(message), hex(signature));
        let key = rfc6979_key();
        let [(m2, r, s2), _] = rfc6979_signatures();
        let der_sig = der(&r, &s2);
        for (verify, pk, msg, sig) in [
            (
                ed25519_verify as fn(&[u8], &[u8], &[u8]) -> Result<(), Error>,
                public,
                message,
                signature,
            ),
            (p256_verify, key, m2.to_vec(), der_sig),
        ] {
            assert_eq!(verify(&pk, &msg, &sig), Ok(()));
            for part in 0..3 {
                let len = [pk.len(), msg.len(), sig.len()][part];
                for i in 0..len {
                    let (mut p, mut m, mut g) = (pk.clone(), msg.clone(), sig.clone());
                    [&mut p, &mut m, &mut g][part][i] ^= 0x01;
                    assert_eq!(
                        verify(&p, &m, &g),
                        Err(Error::SignatureInvalid),
                        "part {part} byte {i}"
                    );
                }
            }
        }
    }

    /// Reads RustCrypto's blobby file: a VLQ count of blobs, a VLQ count of
    /// shared blobs and those blobs, then each blob as a VLQ (low bit set:
    /// an index into the shared blobs; clear: a length) and its bytes.
    pub(crate) fn blobby(d: &[u8]) -> Vec<&[u8]> {
        fn vlq(d: &[u8], i: &mut usize) -> usize {
            let mut b = d[*i];
            *i += 1;
            let mut v = usize::from(b & 0x7f);
            while b & 0x80 != 0 {
                b = d[*i];
                *i += 1;
                v = ((v + 1) << 7) + usize::from(b & 0x7f);
            }
            v
        }
        let mut i = 0;
        let total = vlq(d, &mut i);
        let shared: Vec<&[u8]> = (0..vlq(d, &mut i))
            .map(|_| {
                let n = vlq(d, &mut i);
                i += n;
                &d[i - n..i]
            })
            .collect();
        let mut out = Vec::new();
        while i < d.len() {
            let v = vlq(d, &mut i);
            if v & 1 == 1 {
                out.push(shared[v >> 1]);
            } else {
                i += v >> 1;
                out.push(&d[i - (v >> 1)..i]);
            }
        }
        assert_eq!(out.len(), total);
        out
    }

    /// A coordinate as 32 bytes: Wycheproof writes them as DER integers, so
    /// some have a leading zero byte or are shorter.
    fn coordinate(v: &[u8]) -> Vec<u8> {
        let v: Vec<u8> = v.iter().copied().skip_while(|&b| b == 0).collect();
        [vec![0; 32 - v.len()], v].concat()
    }

    /// CRY-04.13, T05: Wycheproof `ecdsa_secp256r1_sha256_test.json` (DER
    /// signatures), as the p256 0.14.0 copy keeps it: its file
    /// `src/test_vectors/data/wycheproof.blb`, made from Wycheproof
    /// (<https://github.com/C2SP/wycheproof/tree/main/testvectors_v1>) by
    /// RustCrypto's `wycheproof2blb`, 5 blobs a case: x, y, message, DER
    /// signature, valid (1) or not (0). The file's bytes are pinned by the
    /// copy's checksum list (scripts/check-vendor.sh) and by its SHA-256 here.
    #[test]
    fn t05_p256_wycheproof_cases() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vendor/crates-io/p256-0.14.0/src/test_vectors/data/wycheproof.blb"
        );
        let data = std::fs::read(path).unwrap();
        assert_eq!(
            crate::hash::sha256(&[&data]).expose(),
            hex("5c833d53c7ad3f77c470f72d2bca6b1845986f66ac18af85d3db3cf896b403b8")
        );
        let blobs = blobby(&data);
        let (mut valid, mut invalid) = (0, 0);
        for case in blobs.chunks(5) {
            let key = [vec![4], coordinate(case[0]), coordinate(case[1])].concat();
            let want = match case[4] {
                [1] => Ok(()),
                [0] => Err(Error::SignatureInvalid),
                other => panic!("flag {other:?}"),
            };
            assert_eq!(p256_verify(&key, case[2], case[3]), want, "{case:02x?}");
            if want.is_ok() {
                valid += 1
            } else {
                invalid += 1
            }
        }
        assert_eq!((valid, invalid), (147, 239));
    }

    #[test]
    fn t16_field_lists_never_collide() {
        assert_eq!(
            field_list(&[b"a", b"bc"]).unwrap(),
            hex("00000001 61 00000002 6263")
        );
        assert_eq!(
            field_list(&[b"ab", b"c"]).unwrap(),
            hex("00000002 6162 00000001 63")
        );
        assert_eq!(field_list(&[]).unwrap(), Vec::<u8>::new());
        assert_eq!(field_list(&[b""]).unwrap(), vec![0, 0, 0, 0]);
    }

    #[test]
    fn a_seed_of_the_wrong_length_is_refused() {
        for n in [0, 31, 33, 64] {
            let s = SecretBytes::new(vec![7; n]);
            assert_eq!(ed25519_public(&s), Err(Error::KeyLength));
            assert_eq!(ed25519_sign(&s, b"m"), Err(Error::KeyLength));
        }
        let [_, public, _, signature] = RFC8032[0];
        let (public, signature) = (hex(public), hex(signature));
        assert_eq!(
            ed25519_verify(&public[..31], b"", &signature),
            Err(Error::SignatureInvalid)
        );
        assert_eq!(
            ed25519_verify(&public, b"", &signature[..63]),
            Err(Error::SignatureInvalid)
        );
    }

    proptest::proptest! {
        /// Hostile keys and signatures give an answer, never a panic.
        #[test]
        fn hostile_verify_never_panics(
            key in proptest::collection::vec(0u8..=255, 0..80),
            sig in proptest::collection::vec(0u8..=255, 0..80),
            msg in proptest::collection::vec(0u8..=255, 0..40),
        ) {
            let _ = ed25519_verify(&key, &msg, &sig);
            let _ = p256_verify(&key, &msg, &sig);
            let mut sec1 = vec![4];
            sec1.extend(key.iter().copied().cycle().take(64));
            let _ = p256_verify(&sec1, &msg, &sig);
        }

        /// Round trip (Rust rule 10): every seed's signature over every
        /// message verifies with that seed's public key.
        #[test]
        fn sign_then_verify_round_trip(
            seed in proptest::array::uniform32(0u8..=255),
            msg in proptest::collection::vec(0u8..=255, 0..300),
        ) {
            let seed = SecretBytes::new(seed.to_vec());
            let public = ed25519_public(&seed).unwrap();
            let signature = ed25519_sign(&seed, &msg).unwrap();
            proptest::prop_assert_eq!(ed25519_verify(&public, &msg, &signature), Ok(()));
        }
    }
}

/// E7-S5 (INT-04): passkey keys. The expected bytes are the card's, each
/// recomputed outside Larsal (lead ruling (4); the scripts and their output
/// are in the run's proof/independent/: webauthn_bytes.py, rfc6979_p256.py,
/// rfc8032_ed25519.py and openssl_checks.sh).
#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod passkey_tests {
    use super::*;
    use crate::base64::{Form, decode, encode};

    /// The card's K1 (P1's key), in the 64-character layout.
    const K1: &str = "-----BEGIN PRIVATE KEY-----\n\
        MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFO0mBiERh5J1d0+Z\n\
        GtQqZRub8OxZ2f2ES/PiR8GdzBmhRANCAAS6B148QyqG2wZnYQS6trlr6Z5GLMH8\n\
        QrizCy9u7t9LQw48eo88I5vZRshTQUzcJGCcuQ5FKOfhfj447uQxVgK7\n\
        -----END PRIVATE KEY-----\n";
    const K1_X: &str = "BA075E3C432A86DB06676104BAB6B96BE99E462CC1FC42B8B30B2F6EEEDF4B43";
    const K1_Y: &str = "0E3C7A8F3C239BD946C853414CDC24609CB90E4528E7E17E3E38EEE4315602BB";
    /// The card's K2 (P2's key, Ed25519).
    const K2: &str = "-----BEGIN PRIVATE KEY-----\n\
        MC4CAQAwBQYDK2VwBCIEIJz4DANKB5wE/aun9YNvMxcb01J08p7XHSBBA11G5GlI\n\
        -----END PRIVATE KEY-----\n";
    const K2_PUBLIC: &str = "B96352AB8BAA1DAEB327A6D3FB83658F5F9A8E9E23E40F1D5241818F0665C079";
    /// T56's 69-byte message: authenticator data (RP ID hash of
    /// example.com, flags 1D, counter 0) then SHA-256 of the client data.
    const T56_MESSAGE: &str = "A379A6F6EEAFB9A55E378C118034E2751E682FAB9F2D30AB13D2125586CE1947\
        1D00000000DDC51723899433A28C205DD63B4C180BF478D13CCE2CE0FE39BF116F76E4801B";
    /// An RSA 2048 demo key written by another tool (/usr/bin/openssl
    /// genpkey, 2026-12-07), and its SubjectPublicKeyInfo as that tool
    /// writes it.
    const RSA_OTHER: &str = include_str!("../tests/data/passkey/rs256-demo-other-tool.pem");
    const RSA_OTHER_SPKI: &str =
        include_str!("../tests/data/passkey/rs256-demo-other-tool.spki.hex");

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn body(pem: &str) -> String {
        pem.lines().filter(|l| !l.starts_with("-----")).collect()
    }

    fn der_of(pem: &str) -> Vec<u8> {
        decode(Form::Padded, body(pem)).unwrap()
    }

    fn pem_of(der: &[u8]) -> String {
        format!("{PEM_BEGIN}\n{}\n{PEM_END}\n", encode(Form::Padded, der))
    }

    fn sec1(key: &PasskeyKey) -> Vec<u8> {
        key.point()
    }

    #[test]
    fn t46_t47_k1_public_forms_equal_the_card() {
        let key = PasskeyKey::from_pem(K1).unwrap();
        assert_eq!(key.alg(), PasskeyAlg::Es256);
        let cose = key.cose_public().unwrap();
        assert_eq!(
            cose,
            hex(&format!("A5010203262001215820{K1_X}225820{K1_Y}"))
        );
        assert_eq!(cose.len(), 77);
        assert_eq!(
            encode(Form::Url, &key.spki().unwrap()),
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEugdePEMqhtsGZ2EEura5a-meRizB_EK4swsvbu7fS0MOPHqPPCOb2UbIU0FM3CRgnLkORSjn4X4-OO7kMVYCuw"
        );
        assert_eq!(format!("{key:?}"), "PasskeyKey(Es256, [hidden])");
    }

    #[test]
    fn t04_pem_layout_of_k1_and_of_new_keys() {
        assert_eq!(
            PasskeyKey::from_pem(K1).unwrap().to_pem().unwrap().expose(),
            K1
        );
        for (alg, size, head) in [
            (PasskeyAlg::Es256, 138, "308187020100"),
            (PasskeyAlg::EdDsa, 48, "302E020100300506032B657004220420"),
        ] {
            let key = PasskeyKey::generate(alg).unwrap();
            let pem = key.to_pem().unwrap();
            let lines: Vec<&str> = pem.expose().split('\n').collect();
            assert_eq!(lines.first(), Some(&PEM_BEGIN));
            assert_eq!(lines[lines.len() - 2], PEM_END);
            assert_eq!(lines.last(), Some(&""), "a final LF");
            let middle = &lines[1..lines.len() - 2];
            assert!(middle[..middle.len() - 1].iter().all(|l| l.len() == 64));
            assert!((1..=64).contains(&middle[middle.len() - 1].len()));
            assert!(!pem.expose().contains('\r'));
            let der = der_of(pem.expose());
            assert_eq!(der.len(), size, "{alg:?}");
            assert!(der.starts_with(&hex(head)), "{alg:?}");
            let again = PasskeyKey::from_pem(pem.expose()).unwrap();
            assert_eq!(again.cose_public(), key.cose_public());
        }
    }

    #[test]
    fn t03_reads_without_line_breaks_with_crlf_and_with_spaces() {
        let one_line = format!("{PEM_BEGIN}{}{PEM_END}", body(K1));
        let crlf = K1.replace('\n', "\r\n");
        let spaced = format!("  \t{}\n\n", K1.replace('\n', " \n\t"));
        let message = hex(T56_MESSAGE);
        let expected = PasskeyKey::from_pem(K1).unwrap().sign(&message).unwrap();
        for text in [one_line, crlf, spaced] {
            let key = PasskeyKey::from_pem(&text).unwrap();
            assert_eq!(key.sign(&message).unwrap(), expected, "{text:?}");
        }
    }

    #[test]
    fn t56_es256_signature_is_the_card_rfc6979_signature() {
        let key = PasskeyKey::from_pem(K1).unwrap();
        let message = hex(T56_MESSAGE);
        assert_eq!(message.len(), 69);
        let signature = key.sign(&message).unwrap();
        assert_eq!(
            encode(Form::Url, &signature),
            "MEQCIEJXDTD3P2Q3NGqVofE4S7Mk3TQc217Xx5adalAkVglnAiAMDI9UMy4iWgQ8FPZa77GYsDxDb3ZErWslQaxqcJzT4A"
        );
        assert_eq!(p256_verify(&sec1(&key), &message, &signature), Ok(()));
        assert_eq!(key.sign(&message).unwrap(), signature, "deterministic");
    }

    #[test]
    fn t57_eddsa_signature_equals_the_card() {
        let key = PasskeyKey::from_pem(K2).unwrap();
        assert_eq!(key.alg(), PasskeyAlg::EdDsa);
        let signature = key.sign(&hex(T56_MESSAGE)).unwrap();
        assert_eq!(
            signature,
            hex(
                "B8FD0C152E74C99C619944CFCAEF55EA1B4374361E16DF535CF672BAE6B7879B\
                 F9C45D4CC18742CF1F368D89006B0D60AB00EE5BB88A7EF4BD5A1F169242FE0E"
            )
        );
        assert_eq!(
            ed25519_verify(&hex(K2_PUBLIC), &hex(T56_MESSAGE), &signature),
            Ok(())
        );
    }

    #[test]
    fn t54_eddsa_cose_and_public_key() {
        let key = PasskeyKey::from_pem(K2).unwrap();
        assert_eq!(
            key.cose_public().unwrap(),
            hex(&format!("A4010103272006215820{K2_PUBLIC}"))
        );
        let spki = key.spki().unwrap();
        assert_eq!(spki.len(), 44);
        assert_eq!(spki, hex(&format!("302A300506032B6570032100{K2_PUBLIC}")));
        assert_eq!(key.to_pem().unwrap().expose(), K2);
    }

    #[test]
    fn t44_es256_x_with_a_leading_zero_byte_stays_32_bytes() {
        let key = (1u32..)
            .map(|i| {
                let mut scalar = vec![0u8; 28];
                scalar.extend_from_slice(&i.to_be_bytes());
                PasskeyKey::es256(SecretBytes::new(scalar)).unwrap()
            })
            .find(|key| key.public[0] == 0)
            .unwrap();
        let cose = key.cose_public().unwrap();
        assert_eq!(cose.len(), 77);
        assert_eq!(&cose[7..11], &[0x21, 0x58, 0x20, 0x00]);
        assert_eq!(&cose[42..45], &[0x22, 0x58, 0x20]);
        assert_eq!(key.spki().unwrap().len(), 91);
    }

    /// The card's P-384 case (T05): the curve OID secp384r1 (1.3.132.0.34).
    fn p384_der() -> Vec<u8> {
        let mut ec = hex("020101 0430");
        ec.extend([7u8; 48]);
        let mut der = hex("304E 020100 3010 06072A8648CE3D0201 06052B81040022 04 37 30 35");
        der.extend(ec);
        der
    }

    #[test]
    fn t05_other_curves_and_key_types_cannot_sign() {
        let der = p384_der();
        assert_eq!(der.len(), 80);
        assert_eq!(PasskeyKey::from_der(&der).unwrap_err(), Error::Unsupported);
        assert_eq!(
            PasskeyKey::from_pem(&pem_of(&der)).unwrap_err(),
            Error::Unsupported
        );
        // X25519 (1.3.101.110) is not a signing key.
        let mut x25519 = der_of(K2);
        x25519[11] = 0x6E;
        assert_eq!(
            PasskeyKey::from_der(&x25519).unwrap_err(),
            Error::Unsupported
        );
    }

    #[test]
    fn ec_keys_read_with_or_without_parameters_and_public_key() {
        let k1 = PasskeyKey::from_pem(K1).unwrap();
        let scalar = &der_of(K1)[36..68];
        let ec = |extra: &[u8]| {
            let mut inner = hex("020101 0420");
            inner.extend_from_slice(scalar);
            inner.extend_from_slice(extra);
            let mut ec = vec![0x30, u8::try_from(inner.len()).unwrap()];
            ec.extend(inner);
            let mut octet = vec![0x04, u8::try_from(ec.len()).unwrap()];
            octet.extend(ec);
            let mut info = hex("020100 3013 06072A8648CE3D0201 06082A8648CE3D030107");
            info.extend(octet);
            let mut der = vec![0x30, 0x81, u8::try_from(info.len()).unwrap()];
            if info.len() < 0x80 {
                der = vec![0x30, u8::try_from(info.len()).unwrap()];
            }
            der.extend(info);
            der
        };
        let params = hex("A00A 06082A8648CE3D030107");
        let mut public = hex("A144 034200");
        public.extend(sec1(&k1));
        for extra in [
            vec![],
            params.clone(),
            public.clone(),
            [params.clone(), public.clone()].concat(),
        ] {
            let key = PasskeyKey::from_der(&ec(&extra)).unwrap();
            assert_eq!(key.cose_public(), k1.cose_public());
        }
        // A public key that is not the scalar's own.
        let mut wrong = public.clone();
        let last = wrong.len() - 1;
        wrong[last] ^= 1;
        assert_eq!(
            PasskeyKey::from_der(&ec(&wrong)).unwrap_err(),
            Error::KeyLength
        );
        // The [1] before the [0]: not the SEC1 order.
        assert!(PasskeyKey::from_der(&ec(&[public, params].concat())).is_err());
        // [0] parameters naming P-384.
        assert_eq!(
            PasskeyKey::from_der(&ec(&hex("A007 06052B81040022"))).unwrap_err(),
            Error::Unsupported
        );
    }

    #[test]
    fn ed25519_keys_of_version_1_and_2() {
        let v1 = der_of(K2);
        let mut v2 = v1.clone();
        v2[1] += 35;
        v2[4] = 1;
        v2.extend(hex(&format!("8121 00{K2_PUBLIC}")));
        let key = PasskeyKey::from_der(&v2).unwrap();
        assert_eq!(
            key.cose_public(),
            PasskeyKey::from_der(&v1).unwrap().cose_public()
        );
        let last = v2.len() - 1;
        v2[last] ^= 1;
        assert_eq!(PasskeyKey::from_der(&v2).unwrap_err(), Error::KeyLength);
        // Version 3 is unknown.
        let mut v3 = v1.clone();
        v3[4] = 2;
        assert_eq!(PasskeyKey::from_der(&v3).unwrap_err(), Error::KeyLength);
        // A version 1 key with a public key: the [1] is version 2's only.
        let mut v1_public = v1;
        v1_public[1] += 35;
        v1_public.extend(hex(&format!("8121 00{K2_PUBLIC}")));
        assert_eq!(
            PasskeyKey::from_der(&v1_public).unwrap_err(),
            Error::KeyLength
        );
    }

    #[test]
    fn strict_der_refusals() {
        let k2 = der_of(K2);
        let refused = |der: &[u8]| PasskeyKey::from_der(der).unwrap_err();
        // A long length form where the short one fits.
        let mut long = vec![0x30, 0x81];
        long.extend_from_slice(&k2[1..]);
        assert_eq!(refused(&long), Error::KeyLength);
        // A byte after the end; a byte missing.
        assert_eq!(refused(&[k2.clone(), vec![0]].concat()), Error::KeyLength);
        assert_eq!(refused(&k2[..47]), Error::KeyLength);
        // The version as 02 02 00 00 (not the shortest form), and negative.
        let mut padded = hex("302F 02020000");
        padded.extend_from_slice(&k2[5..]);
        assert_eq!(refused(&padded), Error::KeyLength);
        let mut negative = k2.clone();
        negative[4] = 0xFF;
        assert_eq!(refused(&negative), Error::KeyLength);
        // A seed of 31 bytes; an EC scalar of 31 bytes.
        let mut short = hex("302D 020100 300506032B6570 0421 041F");
        short.extend_from_slice(&k2[17..48]);
        assert_eq!(refused(&short), Error::KeyLength);
        let k1 = der_of(K1);
        let mut scalar31 =
            hex("3040 020100 3013 06072A8648CE3D0201 06082A8648CE3D030107 0426 3024 020101 041F");
        scalar31.extend_from_slice(&k1[37..68]);
        assert_eq!(scalar31.len(), 66);
        assert_eq!(refused(&scalar31), Error::KeyLength);
        // Lengths of three bytes and the indefinite form.
        assert_eq!(refused(&hex("3083000002")), Error::KeyLength);
        assert_eq!(refused(&hex("30800000")), Error::KeyLength);
        assert_eq!(refused(&[]), Error::KeyLength);
        assert_eq!(refused(&vec![0x30; PEM_MAX + 1]), Error::TooLarge);
    }

    #[test]
    fn strict_pem_refusals() {
        let refused = |text: &str| PasskeyKey::from_pem(text).unwrap_err();
        assert_eq!(refused(""), Error::KeyLength);
        assert_eq!(
            refused(&K1.replace("PRIVATE KEY", "EC PRIVATE KEY")),
            Error::KeyLength
        );
        assert_eq!(refused(&K1.replace(PEM_END, "")), Error::KeyLength);
        assert_eq!(refused(&format!("{K1}x")), Error::KeyLength);
        assert_eq!(refused(&format!("x{K1}")), Error::KeyLength);
        assert_eq!(refused(&K1.replacen("MIGH", "MIG*", 1)), Error::Base64);
        assert_eq!(refused(&K1.replace("VgK7", "VgK")), Error::Base64);
        let big = format!("{PEM_BEGIN}\n{}\n{PEM_END}\n", "A".repeat(PEM_MAX));
        assert_eq!(refused(&big), Error::TooLarge);
    }

    fn rsa_check(key: &PasskeyKey, message: &[u8], signature: &[u8]) {
        use rsa::signature::Verifier as _;
        let public = rsa::RsaPublicKey::new(
            rsa::BoxedUint::from_be_slice_vartime(&key.public),
            rsa::BoxedUint::from_be_slice_vartime(RSA_E),
        )
        .unwrap();
        let signature = rsa::pkcs1v15::Signature::try_from(signature).unwrap();
        rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(public)
            .verify(message, &signature)
            .unwrap();
    }

    #[test]
    fn rs256_key_written_by_another_tool_reads_and_signs() {
        let key = PasskeyKey::from_pem(RSA_OTHER).unwrap();
        assert_eq!(key.alg(), PasskeyAlg::Rs256);
        assert_eq!(key.spki().unwrap(), hex(RSA_OTHER_SPKI));
        assert_eq!(key.spki().unwrap().len(), 294);
        let cose = key.cose_public().unwrap();
        assert_eq!(
            cose.len(),
            272,
            "INT-04.35 lists 11 + 256 + 5 bytes (the card says 271)"
        );
        assert!(cose.starts_with(&hex("A4010303390100205901 00")));
        assert!(cose.ends_with(&hex("2143010001")));
        let message = hex(T56_MESSAGE);
        let signature = key.sign(&message).unwrap();
        assert_eq!(signature.len(), 256);
        rsa_check(&key, &message, &signature);
        assert_eq!(
            der_of(key.to_pem().unwrap().expose()),
            der_of(RSA_OTHER),
            "Larsal writes this tool's PKCS#8 bytes back unchanged"
        );
    }

    #[test]
    fn t27_new_rs256_key_2048_bits_e_65537() {
        let key = PasskeyKey::generate(PasskeyAlg::Rs256).unwrap();
        assert_eq!(key.public.len(), 256);
        assert!(key.public[0] & 0x80 != 0);
        assert_eq!(key.cose_public().unwrap().len(), 272);
        assert_eq!(key.spki().unwrap().len(), 294);
        let pem = key.to_pem().unwrap();
        let again = PasskeyKey::from_pem(pem.expose()).unwrap();
        assert_eq!(again.public, key.public);
        let message = hex(T56_MESSAGE);
        rsa_check(&again, &message, &again.sign(&message).unwrap());
        assert!(der_of(pem.expose()).starts_with(&hex("308204")));
    }

    #[test]
    fn rs256_values_that_do_not_agree_cannot_sign() {
        let key = PasskeyKey::from_pem(RSA_OTHER).unwrap();
        // d with its last byte changed: the structure reads, the signature does not.
        let mut pkcs1 = key.private.expose().to_vec();
        let mut r = Reader(&pkcs1);
        let mut seq = Reader(r.take(0x30).unwrap());
        seq.small().unwrap();
        seq.uint().unwrap();
        seq.uint().unwrap();
        let d = seq.uint().unwrap();
        let d_end = d.as_ptr() as usize + d.len() - pkcs1.as_ptr() as usize;
        pkcs1[d_end - 1] ^= 2;
        let broken = PasskeyKey {
            alg: PasskeyAlg::Rs256,
            private: SecretBytes::new(pkcs1),
            public: key.public.clone(),
        };
        assert_eq!(broken.sign(b"demo").unwrap_err(), Error::KeyLength);
    }

    /// A source that counts its draws and fails after `ok` of them (the
    /// shape of `ssh.rs`'s `FailsAfter`).
    struct FailsAfter(usize, std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl crate::random::TryDraw for FailsAfter {
        type Error = std::io::Error;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut b = [0u8; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut b = [0u8; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.0 == 0 {
                return Err(std::io::Error::other("demo: source down"));
            }
            self.0 = self.0.saturating_sub(1);
            crate::random::fill(dst).map_err(|_| std::io::Error::other("os"))
        }
    }

    impl crate::random::TrySource for FailsAfter {}

    fn fails_after(ok: usize) -> (FailsAfter, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        (FailsAfter(ok, std::sync::Arc::clone(&n)), n)
    }

    /// Lead ruling (12), the shape of `ssh.rs`'s
    /// e24_s17_each_rsa_signature_draws_from_the_random_source: every RS256
    /// signature draws from the source it is given; ES256 and EdDSA draw
    /// nothing.
    #[test]
    fn e7s5_each_rs256_signature_draws_from_the_random_source() {
        use crate::random::Unfailing;
        let rsa = PasskeyKey::from_pem(RSA_OTHER).unwrap();
        let (_, draws) = fails_after(usize::MAX);
        for _ in 0..3 {
            let source = FailsAfter(usize::MAX, std::sync::Arc::clone(&draws));
            let before = draws.load(std::sync::atomic::Ordering::SeqCst);
            rsa.sign_with(b"demo", Unfailing::new(source)).unwrap();
            assert!(draws.load(std::sync::atomic::Ordering::SeqCst) > before);
        }
        for pem in [K1, K2] {
            let key = PasskeyKey::from_pem(pem).unwrap();
            let (down, tried) = fails_after(0);
            assert!(key.sign_with(b"demo", Unfailing::new(down)).is_ok());
            assert_eq!(tried.load(std::sync::atomic::Ordering::SeqCst), 0);
        }
    }

    /// The shape of `ssh.rs`'s c2_f2 RSA test: with the source down an RS256
    /// signature fails as the random source, and nothing is returned; so
    /// does a new RS256 key.
    #[test]
    fn e7s5_rs256_fails_as_random_source_when_the_source_is_down() {
        use crate::random::Unfailing;
        let rsa = PasskeyKey::from_pem(RSA_OTHER).unwrap();
        let (down, tried) = fails_after(0);
        assert_eq!(
            rsa.sign_with(b"demo", Unfailing::new(down)),
            Err(Error::RandomSource)
        );
        assert!(tried.load(std::sync::atomic::Ordering::SeqCst) > 0);
        for ok in [0, 1] {
            let (down, _) = fails_after(ok);
            assert_eq!(
                PasskeyKey::rs256_with(Unfailing::new(down)).unwrap_err(),
                Error::RandomSource
            );
        }
    }

    #[test]
    fn alg_numbers() {
        for alg in [PasskeyAlg::Es256, PasskeyAlg::EdDsa, PasskeyAlg::Rs256] {
            assert_eq!(PasskeyAlg::from_cose(alg.cose()), Some(alg));
        }
        assert_eq!(PasskeyAlg::from_cose(-35), None);
        assert_eq!(
            PasskeyAlg::from_cose(-257).map(PasskeyAlg::cose),
            Some(-257)
        );
    }

    /// One seed per form for the fuzz target `passkey_key_read`
    /// (fuzz/corpus/passkey_key_read/): each reads, as the target expects.
    #[test]
    fn fuzz_seeds_read() {
        for (name, seed, alg) in [
            (
                "es256",
                include_str!("../../../fuzz/corpus/passkey_key_read/seed-es256"),
                PasskeyAlg::Es256,
            ),
            (
                "es256-bare",
                include_str!("../../../fuzz/corpus/passkey_key_read/seed-es256-bare"),
                PasskeyAlg::Es256,
            ),
            (
                "ed25519-v1",
                include_str!("../../../fuzz/corpus/passkey_key_read/seed-ed25519-v1"),
                PasskeyAlg::EdDsa,
            ),
            (
                "ed25519-v2",
                include_str!("../../../fuzz/corpus/passkey_key_read/seed-ed25519-v2"),
                PasskeyAlg::EdDsa,
            ),
            (
                "rs256",
                include_str!("../../../fuzz/corpus/passkey_key_read/seed-rs256"),
                PasskeyAlg::Rs256,
            ),
        ] {
            assert_eq!(
                PasskeyKey::from_pem(seed).map(|k| k.alg()),
                Ok(alg),
                "{name}"
            );
        }
    }

    proptest::proptest! {
        /// Hostile PEM and DER give an answer, never a panic (Rust rule 4).
        #[test]
        fn hostile_keys_never_panic(
            bytes in proptest::collection::vec(0u8..=255, 0..300),
            text in "[-A-Za-z0-9+/= \r\n]{0,300}",
        ) {
            let _ = PasskeyKey::from_der(&bytes);
            let _ = PasskeyKey::from_pem(&text);
            let _ = PasskeyKey::from_pem(&format!("{PEM_BEGIN}{text}{PEM_END}"));
        }

        /// K1 and K2 with one byte changed, or cut short: an answer, never a
        /// panic; a key that still reads is a P-256 or Ed25519 key.
        #[test]
        fn changed_keys_never_panic(at in 0usize..138, value in 0u8..=255, cut in 0usize..138) {
            for der in [der_of(K1), der_of(K2)] {
                let mut changed = der.clone();
                let at = at % der.len();
                changed[at] = value;
                if let Ok(key) = PasskeyKey::from_der(&changed) {
                    proptest::prop_assert!(key.alg() != PasskeyAlg::Rs256);
                }
                let _ = PasskeyKey::from_der(&der[..cut % der.len()]);
            }
        }
    }
}

/// E24-S5, lead ruling R3-1: [`PasskeyKey::check_pair`]. Demo keys only.
#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod r3_1_tests {
    use super::*;

    /// An RSA 2048 demo key written by another tool (as `passkey_tests`).
    const RSA_OTHER: &str = include_str!("../tests/data/passkey/rs256-demo-other-tool.pem");

    /// The content ranges of the eight INTEGERs after the version of an RS256
    /// key's PKCS#1: n, e, d, p, q, d mod p−1, d mod q−1, q⁻¹ mod p.
    fn values(pkcs1: &[u8]) -> Vec<core::ops::Range<usize>> {
        let mut outer = Reader(pkcs1);
        let mut seq = Reader(outer.take(0x30).unwrap());
        seq.small().unwrap();
        (0..8)
            .map(|_| {
                let v = seq.uint().unwrap();
                let start = v.as_ptr() as usize - pkcs1.as_ptr() as usize;
                start..start + v.len()
            })
            .collect()
    }

    /// The PKCS#1 of `key` with the last byte of value `at` XORed with 2 (an
    /// odd modulus stays odd; every value keeps its length).
    fn changed(key: &PasskeyKey, at: usize) -> Vec<u8> {
        let mut pkcs1 = key.private.expose().to_vec();
        let end = values(&pkcs1)[at].end;
        pkcs1[end - 1] ^= 2;
        pkcs1
    }

    /// (b) alone: the trial signature, verified with the carried public key.
    fn trial(key: &PasskeyKey) -> Result<(), Error> {
        let signature = key.sign_with(PAIR_MESSAGE, crate::random::os_unfailing())?;
        key.verify_own(PAIR_MESSAGE, &signature)
    }

    fn es256() -> PasskeyKey {
        PasskeyKey::es256(crate::random::bytes(32).unwrap()).unwrap()
    }

    fn eddsa() -> PasskeyKey {
        PasskeyKey::eddsa(crate::random::bytes(32).unwrap()).unwrap()
    }

    fn rs256() -> PasskeyKey {
        PasskeyKey::rs256_with(crate::random::os_unfailing()).unwrap()
    }

    /// Key pairs pass: one written by another tool, and new ES256, EdDSA
    /// and RS256 keys read back from their PEM.
    #[test]
    fn r3_1_key_pairs_pass() {
        PasskeyKey::from_pem(RSA_OTHER)
            .unwrap()
            .check_pair()
            .unwrap();
        for key in [es256(), eddsa(), rs256()] {
            let again = PasskeyKey::from_pem(key.to_pem().unwrap().expose()).unwrap();
            again.check_pair().unwrap();
        }
    }

    /// An RS256 key whose values disagree is no pair: Checker 2's C2-P1 key
    /// (n XOR 2: the modulus is not the primes' product), a changed private
    /// exponent, and each changed CRT value. (a) finds every one; (b) finds
    /// n and d, while the CRT values only (a) finds, as the rsa crate signs
    /// with values it computes itself. A changed public exponent is refused
    /// when read (only 65537 is read); built past the reader, (a) finds it.
    #[test]
    fn r3_1_an_rs256_key_whose_values_disagree_is_no_pair() {
        let key = PasskeyKey::from_pem(RSA_OTHER).unwrap();
        for (what, at, signs) in [
            ("n (C2-P1)", 0, false),
            ("d", 2, false),
            ("d mod p-1", 5, true),
            ("d mod q-1", 6, true),
            ("q^-1 mod p", 7, true),
        ] {
            let broken = PasskeyKey::read_rsa(&changed(&key, at)).unwrap();
            assert_eq!(
                rsa_consistent(&broken.private),
                Err(Error::KeyLength),
                "{what}: (a)"
            );
            assert_eq!(trial(&broken).is_ok(), signs, "{what}: (b)");
            assert!(broken.check_pair().is_err(), "{what}");
        }
        assert_eq!(
            PasskeyKey::read_rsa(&changed(&key, 1)).map(|_| ()),
            Err(Error::Unsupported),
            "e"
        );
        let past = PasskeyKey {
            alg: PasskeyAlg::Rs256,
            private: SecretBytes::new(changed(&key, 1)),
            public: key.public.clone(),
        };
        assert_eq!(
            rsa_consistent(&past.private),
            Err(Error::KeyLength),
            "e: (a)"
        );
        assert!(past.check_pair().is_err(), "e");
    }

    /// (b): a key whose "prime" is the product of two primes passes the rsa
    /// crate's validation, which tests no primality, and so passes (a); its
    /// trial signature fails.
    #[test]
    fn r3_1_a_composite_prime_passes_a_and_fails_the_trial_signature() {
        use rsa::traits::{PrivateKeyParts as _, PublicKeyParts as _};
        let e = rsa::BoxedUint::from_be_slice_vartime(RSA_E);
        // About one try in 65,537 has a modulus minus one that e divides
        // (the rsa crate's primes already avoid it); another pair is drawn
        // then.
        let made = (0..4)
            .find_map(|_| {
                let mut rng = crate::random::os_unfailing();
                let one = rsa::RsaPrivateKey::new(&mut rng, 2048).ok()?;
                let two = rsa::RsaPrivateKey::new(&mut rng, 2048).ok()?;
                let composite = one.n().as_ref().clone();
                let prime = two.primes().first()?.clone();
                rsa::RsaPrivateKey::from_p_q(composite, prime, e.clone()).ok()
            })
            .unwrap();
        let key = PasskeyKey::from_rsa(&made).unwrap();
        let read = PasskeyKey::read_rsa(key.private.expose()).unwrap();
        assert_eq!(read.public.len(), 384, "3072 bits: read as any RS256 key");
        assert_eq!(rsa_consistent(&read.private), Ok(()), "(a) passes");
        assert!(trial(&read).is_err(), "(b) fails");
        assert!(read.check_pair().is_err());
    }

    /// A pair whose primes differ in size (another tool may write one; here
    /// 1024 and 1536 bits, either first) passes (a) and (b), and nothing
    /// panics: (a) takes q⁻¹ mod p from the rsa crate's own CRT step.
    #[test]
    fn r3_1_a_pair_whose_primes_differ_in_size_passes() {
        use rsa::traits::PrivateKeyParts as _;
        let e = rsa::BoxedUint::from_be_slice_vartime(RSA_E);
        let mut rng = crate::random::os_unfailing();
        let small = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let large = rsa::RsaPrivateKey::new(&mut rng, 3072).unwrap();
        let (a, b) = (
            small.primes().first().unwrap(),
            large.primes().first().unwrap(),
        );
        for (p, q) in [(a, b), (b, a)] {
            let made = rsa::RsaPrivateKey::from_p_q(p.clone(), q.clone(), e.clone()).unwrap();
            let key = PasskeyKey::from_rsa(&made).unwrap();
            let read = PasskeyKey::read_rsa(key.private.expose()).unwrap();
            assert_eq!(rsa_consistent(&read.private), Ok(()), "(a)");
            assert_eq!(read.check_pair(), Ok(()));
        }
    }

    /// R4-4 (Checker 2's F6, Checker 1's C1R3-2): a right key whose d is a
    /// word shorter than n passes check_pair 60 times of 60: n of 2050 bits
    /// from two 1025-bit primes (before R4-4 it passed 22 to 28 times of
    /// 60), and n of 2049, 2052 and 3073 bits. The same key with n changed
    /// (Checker 2's C2-P1) fails 60 times of 60.
    #[test]
    fn r4_4_a_short_d_gives_one_verdict_every_time() {
        let mut rng = crate::random::os_unfailing();
        let words = |v: &rsa::BoxedUint| magnitude(&v.to_be_bytes()).len().div_ceil(8);
        for bits in [2050, 2049, 2052, 3073] {
            let made = (0..200)
                .find_map(|_| {
                    use rsa::traits::{PrivateKeyParts as _, PublicKeyParts as _};
                    let k = rsa::RsaPrivateKey::new(&mut rng, bits).ok()?;
                    (words(k.d()) < words(k.n().as_ref())).then_some(k)
                })
                .unwrap();
            let made = PasskeyKey::from_rsa(&made).unwrap();
            let key = PasskeyKey::read_rsa(made.private.expose()).unwrap();
            let broken = PasskeyKey::read_rsa(&changed(&key, 0)).unwrap();
            for _ in 0..60 {
                assert_eq!(key.check_pair(), Ok(()), "{bits} bits");
                assert!(broken.check_pair().is_err(), "{bits} bits, n changed");
            }
        }
    }

    /// R4-4: Checker 1's right keys of 2049, 2050 and 2052 bits pass
    /// check_pair and sign 12 times of 12, each signature verifying.
    #[test]
    fn r4_4_right_keys_of_odd_sizes_pass_and_sign_every_time() {
        let mut rng = crate::random::os_unfailing();
        for bits in [2049, 2050, 2052] {
            let made = rsa::RsaPrivateKey::new(&mut rng, bits).unwrap();
            let made = PasskeyKey::from_rsa(&made).unwrap();
            let key = PasskeyKey::read_rsa(made.private.expose()).unwrap();
            for _ in 0..12 {
                assert_eq!(key.check_pair(), Ok(()), "{bits} bits");
                let signature = key.sign(b"R4-4").unwrap();
                assert_eq!(key.verify_own(b"R4-4", &signature), Ok(()), "{bits} bits");
            }
        }
    }

    /// (b) checks with the public key the key carries, for every algorithm:
    /// a key carrying another key's public key fails. Reading never makes
    /// such a key (ES256 and EdDSA derive the public key; RS256 carries its
    /// own modulus); it is built here.
    #[test]
    fn r3_1_a_carried_public_key_not_its_own_fails_the_trial_signature() {
        for (one, two) in [(es256(), es256()), (eddsa(), eddsa()), (rs256(), rs256())] {
            let crossed = PasskeyKey {
                alg: one.alg,
                private: SecretBytes::new(one.private.expose().to_vec()),
                public: two.public.clone(),
            };
            assert_eq!(
                crossed.check_pair(),
                Err(Error::SignatureInvalid),
                "{:?}",
                one.alg
            );
            one.check_pair().unwrap();
        }
    }
}

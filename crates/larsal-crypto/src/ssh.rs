//! OpenSSH private keys for the SSH agent (E9-S1; spec INT-06.6 to INT-06.10).
//!
//! Reads the OpenSSH private key format (`openssh-key-v1`) through the
//! approved `ssh-key` crate and, for a protected key, runs that crate's
//! bcrypt-pbkdf and cipher. Our code only arranges them (AGENTS rule 3).
//!
//! Guarantees:
//! - no input makes these functions panic; a file this module cannot read
//!   is `None` from [`OpenSshKey::parse`];
//! - the round count of a protected key is checked against the caller's
//!   ceiling before any key derivation runs (D-INT06-3);
//! - decrypted key material lives only in `ssh-key`'s private key types,
//!   which wipe themselves on drop, and in [`SecretBytes`]; the stack used by
//!   parsing and decryption is overwritten afterwards;
//! - errors are the plain tags of [`Error`]; none holds a key byte or the
//!   passphrase.

use crate::Error;
use crate::secret::{SecretBytes, SecretString, scrubbed, scrubbed_deep};
use core::fmt;
use ssh_key::encoding::Encode;
use ssh_key::{Cipher, HashAlg, Kdf, PrivateKey};
use zeroize::Zeroizing;

/// The ciphers [`OpenSshKey::agent_key`] decrypts (INT-06.9): every cipher
/// `ssh-keygen -Z` offers except `3des-cbc`.
const DECRYPTABLE: [Cipher; 9] = [
    Cipher::Aes128Cbc,
    Cipher::Aes192Cbc,
    Cipher::Aes256Cbc,
    Cipher::Aes128Ctr,
    Cipher::Aes192Ctr,
    Cipher::Aes256Ctr,
    Cipher::Aes128Gcm,
    Cipher::Aes256Gcm,
    Cipher::ChaCha20Poly1305,
];

/// One OpenSSH private key, parsed but not decrypted.
///
/// Guarantees: its public parts (type, public key blob, fingerprint, public
/// key line) are known without the passphrase, because the format stores
/// them outside the protected part (INT-06.7). An unprotected key's private
/// part is held in `ssh-key`'s self-wiping types, behind a `Box` made while
/// the parse's stack is still to be overwritten: moving an `OpenSshKey` (or
/// a [`NewSshKey`]) copies only the pointer, never a key byte (rule 4,
/// INT-06.E24.02). No `Clone`; `Debug` shows only the type and fingerprint.
pub struct OpenSshKey {
    key: Box<PrivateKey>,
    algorithm: String,
    public_blob: Vec<u8>,
    public_line: String,
    fingerprint: String,
}

impl OpenSshKey {
    /// Parses a PEM file labelled `OPENSSH PRIVATE KEY` holding exactly one
    /// key. `None` for anything else: another label, broken base64 or
    /// structure, unknown cipher or KDF names, or several keys. Never runs a
    /// key derivation.
    #[must_use]
    pub fn parse(pem: &[u8]) -> Option<Self> {
        scrubbed(|| {
            let key = PrivateKey::from_openssh(pem).ok()?;
            let public = key.public_key();
            let public_blob = public.to_bytes().ok()?;
            let public_line = public.to_openssh().ok()?;
            let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
            let algorithm = key.algorithm().as_str().to_owned();
            Some(Self {
                key: Box::new(key),
                algorithm,
                public_blob,
                public_line,
                fingerprint,
            })
        })
    }

    /// The key type name as the file stores it, for example `ssh-ed25519`
    /// or `ecdsa-sha2-nistp256`.
    #[must_use]
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    /// The RSA modulus size in bits; `None` for other key types.
    #[must_use]
    pub fn rsa_bits(&self) -> Option<u32> {
        self.key
            .public_key()
            .key_data()
            .rsa()
            .map(ssh_key::public::RsaPublicKey::key_size)
    }

    /// The public key blob (RFC 4253 section 6.6), as agents list it.
    #[must_use]
    pub fn public_blob(&self) -> &[u8] {
        &self.public_blob
    }

    /// `SHA256:` and the unpadded base64 SHA-256 of the public key blob, as
    /// `ssh-keygen -l` prints it.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// The `.pub` line: type, base64 blob, and the comment when it is known
    /// and not empty.
    #[must_use]
    pub fn public_line(&self) -> &str {
        &self.public_line
    }

    /// The comment stored with the key; `None` while the key is protected
    /// (the comment sits in the protected part).
    #[must_use]
    pub fn comment(&self) -> Option<&str> {
        (!self.key.is_encrypted()).then(|| self.key.comment().as_str_lossy())
    }

    /// True when the private part is protected by a passphrase.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.key.is_encrypted()
    }

    /// The cipher name the file stores, for example `aes256-ctr`; `none`
    /// for an unprotected key.
    #[must_use]
    pub fn cipher_name(&self) -> &'static str {
        self.key.cipher().as_str()
    }

    /// True when the key is unprotected or its cipher is one this module
    /// decrypts.
    #[must_use]
    pub fn can_decrypt(&self) -> bool {
        !self.key.is_encrypted() || DECRYPTABLE.contains(&self.key.cipher())
    }

    /// The bcrypt-pbkdf round count of a protected key; `None` without a KDF.
    #[must_use]
    pub fn kdf_rounds(&self) -> Option<u32> {
        match self.key.kdf() {
            Kdf::Bcrypt { rounds, .. } => Some(*rounds),
            _ => None,
        }
    }

    /// The private key in the form an SSH agent's add message carries
    /// (INT-06.15): its type name and private fields, encoded exactly as in
    /// the file's private section. Decrypts first when the key is protected.
    ///
    /// For a protected key, in this order and before any key derivation:
    /// an empty `passphrase` is [`Error::KdfSettings`]; a cipher outside the
    /// decryptable set is [`Error::Unsupported`]; a KDF other than bcrypt,
    /// an empty salt or zero rounds is [`Error::KdfSettings`]; more rounds
    /// than `max_rounds` is [`Error::KdfCost`]. Then a wrong passphrase (or
    /// any failure that depends on the protected data) is [`Error::Decrypt`].
    /// An unprotected key ignores `passphrase`.
    pub fn agent_key(&self, passphrase: &SecretString, max_rounds: u32) -> Result<AgentKey, Error> {
        if !self.key.is_encrypted() {
            return scrubbed(|| agent_form(&self.key));
        }
        if passphrase.is_empty() {
            return Err(Error::KdfSettings);
        }
        if !self.can_decrypt() {
            return Err(Error::Unsupported);
        }
        match self.key.kdf() {
            Kdf::Bcrypt { salt, rounds } if !salt.is_empty() && *rounds > 0 => {
                if *rounds > max_rounds {
                    return Err(Error::KdfCost);
                }
            }
            _ => return Err(Error::KdfSettings),
        }
        scrubbed_deep(|| {
            let plain = self
                .key
                .decrypt(passphrase.expose().as_bytes())
                .map_err(|_| Error::Decrypt)?;
            agent_form(&plain)
        })
    }
}

impl fmt::Debug for OpenSshKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpenSshKey({} {})", self.algorithm, self.fingerprint)
    }
}

/// A decrypted private key ready for an agent's add message.
///
/// Guarantees: the private fields sit only in [`SecretBytes`] (wiped on
/// drop); no `Clone`; `Debug` shows only the type.
pub struct AgentKey {
    fields: SecretBytes,
    algorithm: String,
    comment: String,
}

impl AgentKey {
    /// `string` key type followed by the private key fields (INT-06.15's
    /// table), in the SSH wire encoding. Secret.
    #[must_use]
    pub fn fields(&self) -> &SecretBytes {
        &self.fields
    }

    /// The key type name, for example `ssh-ed25519`.
    #[must_use]
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    /// The comment stored in the key's private part; may be empty. Not secret.
    #[must_use]
    pub fn comment(&self) -> &str {
        &self.comment
    }
}

/// The sign request's flag for an `rsa-sha2-256` signature (RFC 8332 section
/// 3.2; draft-ietf-sshm-ssh-agent `SSH_AGENT_RSA_SHA2_256`).
pub const RSA_SHA2_256: u32 = 2;
/// The sign request's flag for an `rsa-sha2-512` signature
/// (`SSH_AGENT_RSA_SHA2_512`).
pub const RSA_SHA2_512: u32 = 4;

impl AgentKey {
    /// Signs `data` for Larsal's own SSH agent (E9-S2, E24-S3a; INT-06.33,
    /// INT-06.E24.17) and returns the SSH signature: `string` algorithm name,
    /// `string` signature blob. `flags` are the sign request's flags.
    ///
    /// - Ed25519 signs `data` itself (RFC 8709).
    /// - ECDSA signs with a deterministic nonce (RFC 6979; blob `mpint r`,
    ///   `mpint s`, RFC 5656): P-256 over SHA-256, P-384 over SHA-384, P-521
    ///   over SHA-512.
    /// - RSA signs RSASSA-PKCS1-v1_5 (RFC 8332): exactly [`RSA_SHA2_256`]
    ///   gives `rsa-sha2-256`, exactly [`RSA_SHA2_512`] gives `rsa-sha2-512`;
    ///   no flag, both flags or any other flag is [`Error::Unsupported`], so
    ///   SHA-1 (`ssh-rsa` signatures) never runs. Every RSA signature goes
    ///   through the rsa crate's blinded private operation with a generator
    ///   over the OS source (RUSTSEC-2023-0071, lead ruling (4) of E24-S3a);
    ///   a failed draw is [`Error::RandomSource`] and the result is dropped.
    /// - Every other key type, and any flag for a key that is not RSA, is
    ///   [`Error::Unsupported`]; private fields that do not parse, or whose
    ///   public half does not match, are [`Error::KeyLength`].
    ///
    /// The signing key is made and dropped on a short-lived worker thread
    /// whose stack is overwritten before it ends: no key value is moved on
    /// the caller's stack. The Ed25519 and ECDSA key types wipe themselves on
    /// drop; the rsa crate's key value does not wipe all of its heap parts
    /// (it frees p, q and qinv unwiped), so those bytes are wiped by the
    /// zeroing allocator of LD-133 that every Larsal program installs, and
    /// Larsal's RSA tests prove no copy stays (`tests/rsa_wipe.rs`).
    pub fn sign(&self, data: &[u8], flags: u32) -> Result<Vec<u8>, Error> {
        self.sign_with(data, flags, crate::random::os_unfailing())
    }

    /// [`AgentKey::sign`] with `rng` as RSA's blinding source (tests count
    /// and break it).
    fn sign_with<R>(
        &self,
        data: &[u8],
        flags: u32,
        mut rng: crate::random::Unfailing<R>,
    ) -> Result<Vec<u8>, Error>
    where
        R: crate::random::TrySource + Send,
    {
        let fields = self.fields.expose();
        crate::secret::scrubbed_thread(Error::Unsupported, move || {
            let signed = sign_fields(fields, data, flags, &mut rng);
            if rng.failed() {
                return Err(Error::RandomSource);
            }
            signed
        })?
    }
}

/// True when this module signs with keys of this type (INT-06.33,
/// INT-06.E24.17): `ssh-ed25519`, `ecdsa-sha2-nistp256`,
/// `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521` and `ssh-rsa`. Keys on a
/// security key (`sk-…`) are never signed here: only the security key
/// signs for them, through Larsal's own FIDO client (E24-S3d; see
/// [`AgentKey::sk`] and [`sk_signature`]).
#[must_use]
pub fn can_sign(algorithm: &str) -> bool {
    [ED25519, NISTP256, NISTP384, NISTP521, RSA].contains(&algorithm)
}

/// Checks an SSH signature (`string` algorithm, `string` blob) over `data`
/// with a public key blob (RFC 4253 section 6.6), for the host key in a
/// `session-bind@openssh.com` request (INT-06.33, E24-S3b ruling (9)).
/// `Some(true)` or `Some(false)` for Ed25519 (RFC 8709), ECDSA P-256, P-384
/// and P-521 (RFC 5656: SHA-256, SHA-384 and SHA-512) and RSA with
/// `rsa-sha2-256` or `rsa-sha2-512` (RFC 8332), never `ssh-rsa` (SHA-1): an
/// RSA key with an `ssh-rsa` signature, a signature of another algorithm
/// than the key, a key blob that does not parse, or trailing bytes is
/// `Some(false)`. `None` for any other key type, which Larsal does not
/// check. Public data only; nothing here signs.
#[must_use]
pub fn verify(public_blob: &[u8], data: &[u8], signature: &[u8]) -> Option<bool> {
    let mut key = public_blob;
    let kind = take(&mut key)?;
    let mut sig = signature;
    let kind_of_sig = take(&mut sig);
    let blob = take(&mut sig);
    if kind == RSA.as_bytes() {
        let blob = blob.filter(|_| sig.is_empty());
        return Some(verify_rsa(public_blob, kind_of_sig, blob, data));
    }
    let blob = blob.filter(|_| kind_of_sig == Some(kind) && sig.is_empty());
    if kind == ED25519.as_bytes() {
        let public: [u8; 32] = take(&mut key)?.try_into().ok()?;
        if !key.is_empty() {
            return Some(false);
        }
        let Some(blob) = blob else {
            return Some(false);
        };
        let ok = ed25519_dalek::VerifyingKey::from_bytes(&public).is_ok_and(|k| {
            ed25519_dalek::Signature::from_slice(blob)
                .is_ok_and(|s| k.verify_strict(data, &s).is_ok())
        });
        return Some(ok);
    }
    // RFC 5656 section 3.1.2: `mpint r`, `mpint s`; the curve's own hash.
    macro_rules! ecdsa {
        ($curve:ident, $id:literal, $size:literal) => {{
            use $curve::ecdsa::signature::Verifier as _;
            if take(&mut key)? != $id.as_slice() {
                return Some(false);
            }
            let point = take(&mut key)?;
            if !key.is_empty() {
                return Some(false);
            }
            let Some(mut blob) = blob else {
                return Some(false);
            };
            let (Some(r), Some(s)) = (
                mpint_fixed::<$size>(take(&mut blob)),
                mpint_fixed::<$size>(take(&mut blob)),
            ) else {
                return Some(false);
            };
            let ok = blob.is_empty()
                && $curve::ecdsa::VerifyingKey::from_sec1_bytes(point).is_ok_and(|k| {
                    $curve::ecdsa::Signature::from_scalars(r, s)
                        .is_ok_and(|s| k.verify(data, &s).is_ok())
                });
            return Some(ok);
        }};
    }
    if kind == NISTP256.as_bytes() {
        ecdsa!(p256, b"nistp256", 32);
    }
    if kind == NISTP384.as_bytes() {
        ecdsa!(p384, b"nistp384", 48);
    }
    if kind == NISTP521.as_bytes() {
        ecdsa!(p521, b"nistp521", 66);
    }
    None
}

/// RSA host keys (RFC 8332): the key blob (`string "ssh-rsa"`, `mpint e`,
/// `mpint n`) through ssh-key's parser and the rsa crate's checked public
/// key, the signature as RSASSA-PKCS1-v1_5 with SHA-256 (`rsa-sha2-256`) or
/// SHA-512 (`rsa-sha2-512`). A shorter signature is padded on the left with
/// zero bytes to the modulus length, as OpenSSH reads it; a longer one fails.
fn verify_rsa(public_blob: &[u8], name: Option<&[u8]>, blob: Option<&[u8]>, data: &[u8]) -> bool {
    use rsa::signature::Verifier as _;
    use rsa::traits::PublicKeyParts as _;
    use ssh_key::encoding::Decode as _;
    let (Some(name), Some(blob)) = (name, blob) else {
        return false;
    };
    let mut rest = public_blob;
    let Ok(ssh_key::public::KeyData::Rsa(public)) = ssh_key::public::KeyData::decode(&mut rest)
    else {
        return false;
    };
    if !rest.is_empty() {
        return false;
    }
    let Ok(public) = rsa::RsaPublicKey::try_from(&public) else {
        return false;
    };
    let size = public.size();
    let Some(pad) = size.checked_sub(blob.len()) else {
        return false;
    };
    let mut padded = vec![0u8; pad];
    padded.extend_from_slice(blob);
    let Ok(signature) = rsa::pkcs1v15::Signature::try_from(padded.as_slice()) else {
        return false;
    };
    match name {
        b"rsa-sha2-256" => rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(public)
            .verify(data, &signature)
            .is_ok(),
        b"rsa-sha2-512" => rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha512>::new(public)
            .verify(data, &signature)
            .is_ok(),
        _ => false,
    }
}

const ED25519: &str = "ssh-ed25519";
const NISTP256: &str = "ecdsa-sha2-nistp256";
const NISTP384: &str = "ecdsa-sha2-nistp384";
const NISTP521: &str = "ecdsa-sha2-nistp521";
const RSA: &str = "ssh-rsa";
const SK_ED25519: &str = "sk-ssh-ed25519@openssh.com";
const SK_NISTP256: &str = "sk-ecdsa-sha2-nistp256@openssh.com";

/// What Larsal's FIDO client needs of a key on a security key (E24-S3d,
/// PROTOCOL.u2f): there is no private key in the host, but the key handle
/// is secret and sits only in [`SecretBytes`]; `Debug` hides it.
pub struct SkKey {
    /// `true` for `sk-ssh-ed25519@openssh.com`, `false` for
    /// `sk-ecdsa-sha2-nistp256@openssh.com`.
    pub ed25519: bool,
    /// The application (FIDO rpId), for example `ssh:`.
    pub application: String,
    /// The key's flags byte (`01` user presence required, `04` user
    /// verification required, `20` resident).
    pub flags: u8,
    /// The key handle (credential id).
    pub handle: SecretBytes,
}

impl fmt::Debug for SkKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SkKey({}, flags {:02x}, [hidden])",
            self.application, self.flags
        )
    }
}

impl AgentKey {
    /// For a key on a security key, its application, flags and handle, read
    /// from the agent form (`string` type, [`string` curve,] `string`
    /// public key, `string` application, `byte` flags, `string` key handle,
    /// `string` reserved). `None` for any other type, for fields that do
    /// not parse, or for an application that is not UTF-8.
    #[must_use]
    pub fn sk(&self) -> Option<SkKey> {
        let mut rest = self.fields.expose();
        let kind = take(&mut rest)?;
        let ed25519 = if kind == SK_ED25519.as_bytes() {
            true
        } else if kind == SK_NISTP256.as_bytes() && take(&mut rest)? == b"nistp256" {
            false
        } else {
            return None;
        };
        take(&mut rest)?;
        let application = core::str::from_utf8(take(&mut rest)?).ok()?.to_owned();
        let (&flags, tail) = rest.split_first()?;
        rest = tail;
        let handle = SecretBytes::new(take(&mut rest)?.to_vec());
        take(&mut rest)?;
        rest.is_empty().then_some(SkKey {
            ed25519,
            application,
            flags,
            handle,
        })
    }
}

/// The SSH signature of PROTOCOL.u2f for a key on a security key (E24-S3d):
/// `string` key type, `string` signature (Ed25519: the 64 bytes; ECDSA:
/// `mpint r`, `mpint s`), `byte` flags, `uint32` counter. `signature` is
/// what the authenticator returned (Ed25519 bytes, or ECDSA as X9.62 DER).
/// It is first checked against the key in `public_blob` over the signed
/// data, SHA-256(application) ‖ flags ‖ counter ‖ SHA-256(`data`): a
/// signature that does not verify, made by another credential or over
/// other data, is [`Error::SignatureInvalid`] and never leaves. Any other
/// key type is [`Error::Unsupported`]; a key blob that does not parse is
/// [`Error::KeyLength`]. Public data only; nothing here signs.
pub fn sk_signature(
    public_blob: &[u8],
    data: &[u8],
    signature: &[u8],
    flags: u8,
    counter: u32,
) -> Result<Vec<u8>, Error> {
    use p256::ecdsa::signature::Verifier as _;
    let mut key = public_blob;
    let kind = take(&mut key).ok_or(Error::KeyLength)?;
    let ed25519 = if kind == SK_ED25519.as_bytes() {
        true
    } else if kind == SK_NISTP256.as_bytes() {
        if take(&mut key) != Some(b"nistp256".as_slice()) {
            return Err(Error::KeyLength);
        }
        false
    } else {
        return Err(Error::Unsupported);
    };
    let point = take(&mut key).ok_or(Error::KeyLength)?;
    let application = take(&mut key).ok_or(Error::KeyLength)?;
    if !key.is_empty() {
        return Err(Error::KeyLength);
    }
    let signed = [
        crate::hash::sha256(&[application]).expose(),
        &[flags],
        &counter.to_be_bytes(),
        crate::hash::sha256(&[data]).expose(),
    ]
    .concat();
    let blob = if ed25519 {
        let public: [u8; 32] = point.try_into().map_err(|_| Error::KeyLength)?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&public).map_err(|_| Error::KeyLength)?;
        let sig =
            ed25519_dalek::Signature::from_slice(signature).map_err(|_| Error::SignatureInvalid)?;
        key.verify_strict(&signed, &sig)
            .map_err(|_| Error::SignatureInvalid)?;
        signature.to_vec()
    } else {
        let key =
            p256::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|_| Error::KeyLength)?;
        let sig =
            p256::ecdsa::Signature::from_der(signature).map_err(|_| Error::SignatureInvalid)?;
        key.verify(&signed, &sig)
            .map_err(|_| Error::SignatureInvalid)?;
        let (r, s) = sig.split_bytes();
        let mut blob = Vec::new();
        put_mpint(&mut blob, &r);
        put_mpint(&mut blob, &s);
        blob
    };
    let mut out = Vec::new();
    put(&mut out, kind);
    put(&mut out, &blob);
    out.push(flags);
    out.extend_from_slice(&counter.to_be_bytes());
    Ok(out)
}

/// Signs with the agent form of a key: `string` type, then the private
/// fields of INT-06.15's table. Every copy of secret bytes is wiped. The
/// ECDSA scalar is read as any `mpint` of at most the curve's size, minimal
/// or not: ssh-key writes it at the full size, with a leading zero byte
/// whenever its top byte is zero (LD-209 row carried to E24-S7); nothing
/// here depends on either form.
fn sign_fields<R: crate::random::TrySource>(
    fields: &[u8],
    data: &[u8],
    flags: u32,
    rng: &mut crate::random::Unfailing<R>,
) -> Result<Vec<u8>, Error> {
    use p256::ecdsa::signature::Signer as _;
    let mut rest = fields;
    let kind = take(&mut rest).ok_or(Error::KeyLength)?;
    let mut out = Vec::new();
    if kind == RSA.as_bytes() {
        return sign_rsa(rest, data, flags, rng);
    }
    // RFC 8332's flags name RSA hashes only; any flag on another key fails.
    if flags != 0 {
        return Err(Error::Unsupported);
    }
    macro_rules! ecdsa {
        ($curve:ident, $name:expr, $id:literal, $size:literal) => {{
            if take(&mut rest) != Some($id.as_slice()) {
                return Err(Error::KeyLength);
            }
            let public = take(&mut rest).ok_or(Error::KeyLength)?;
            let scalar =
                Zeroizing::new(mpint_fixed::<$size>(take(&mut rest)).ok_or(Error::KeyLength)?);
            let key = $curve::ecdsa::SigningKey::from_bytes(&(*scalar).into())
                .map_err(|_| Error::KeyLength)?;
            if $curve::ecdsa::VerifyingKey::from_sec1_bytes(public)
                .ok()
                .as_ref()
                != Some(key.verifying_key())
            {
                return Err(Error::KeyLength);
            }
            let sig: $curve::ecdsa::Signature = key.sign(data);
            let (r, s) = sig.split_bytes();
            let mut blob = Vec::new();
            put_mpint(&mut blob, &r);
            put_mpint(&mut blob, &s);
            put(&mut out, $name.as_bytes());
            put(&mut out, &blob);
            return Ok(out);
        }};
    }
    if kind == NISTP384.as_bytes() {
        ecdsa!(p384, NISTP384, b"nistp384", 48);
    }
    if kind == NISTP521.as_bytes() {
        ecdsa!(p521, NISTP521, b"nistp521", 66);
    }
    if kind == ED25519.as_bytes() {
        let public = take(&mut rest).ok_or(Error::KeyLength)?;
        let pair = take(&mut rest).ok_or(Error::KeyLength)?;
        let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
            pair.get(..32)
                .and_then(|s| s.try_into().ok())
                .ok_or(Error::KeyLength)?,
        );
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        if pair.len() != 64 || key.verifying_key().as_bytes() != public {
            return Err(Error::KeyLength);
        }
        put(&mut out, ED25519.as_bytes());
        put(&mut out, &key.sign(data).to_bytes());
        return Ok(out);
    }
    if kind == NISTP256.as_bytes() {
        ecdsa!(p256, NISTP256, b"nistp256", 32);
    }
    Err(Error::Unsupported)
}

/// RSA (RFC 8332): the flag picks the hash before any private work; then
/// `mpint n, e, d, iqmp, p, q` become the rsa crate's checked key, which
/// signs RSASSA-PKCS1-v1_5 through its blinded private operation with `rng`
/// (`try_sign_with_rng`, never the unblinded `try_sign`). The blob is the
/// signature at exactly the modulus length.
fn sign_rsa<R: crate::random::TrySource>(
    mut rest: &[u8],
    data: &[u8],
    flags: u32,
    rng: &mut crate::random::Unfailing<R>,
) -> Result<Vec<u8>, Error> {
    use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _};
    use rsa::traits::PublicKeyParts as _;
    use ssh_key::encoding::Decode as _;
    let name = match flags {
        RSA_SHA2_256 => "rsa-sha2-256",
        RSA_SHA2_512 => "rsa-sha2-512",
        _ => return Err(Error::Unsupported),
    };
    let pair = ssh_key::private::RsaKeypair::decode(&mut rest).map_err(|_| Error::KeyLength)?;
    let private = rsa::RsaPrivateKey::try_from(&pair).map_err(|_| Error::KeyLength)?;
    drop(pair);
    let size = private.size();
    let signed = if flags == RSA_SHA2_256 {
        rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(private)
            .try_sign_with_rng(rng, data)
            .map(|s| s.to_bytes())
    } else {
        rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha512>::new(private)
            .try_sign_with_rng(rng, data)
            .map(|s| s.to_bytes())
    }
    .map_err(|_| Error::KeyLength)?;
    // RFC 8332 section 3: S has the modulus's length in octets.
    let lead = signed.len().saturating_sub(size);
    let value = signed.get(lead..).unwrap_or_default();
    if signed
        .get(..lead)
        .is_some_and(|z| z.iter().any(|b| *b != 0))
        || value.len() > size
    {
        return Err(Error::KeyLength);
    }
    let mut blob = vec![0u8; size.saturating_sub(value.len())];
    blob.extend_from_slice(value);
    let mut out = Vec::new();
    put(&mut out, name.as_bytes());
    put(&mut out, &blob);
    Ok(out)
}

/// Takes one SSH `string` from the front of `rest`.
fn take<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, tail) = rest.split_first_chunk::<4>()?;
    let (head, tail) = tail.split_at_checked(usize::try_from(u32::from_be_bytes(*len)).ok()?)?;
    *rest = tail;
    Some(head)
}

/// Appends an SSH `string`. Lengths here are a few dozen bytes.
fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// A non-negative `mpint` (RFC 4251) of at most `N` value bytes after its
/// leading zero bytes, left-padded to `N`. Negative values and longer ones
/// are `None`.
fn mpint_fixed<const N: usize>(bytes: Option<&[u8]>) -> Option<[u8; N]> {
    let bytes = bytes?;
    if bytes.first().is_some_and(|b| b & 0x80 != 0) {
        return None;
    }
    let value = bytes.get(bytes.iter().take_while(|b| **b == 0).count()..)?;
    let mut out = [0u8; N];
    out.get_mut(N.checked_sub(value.len())?..)?
        .copy_from_slice(value);
    Some(out)
}

/// Appends a non-negative big-endian number as an SSH `mpint`: no leading
/// zero bytes, one zero byte when the top bit is set.
fn put_mpint(out: &mut Vec<u8>, value: &[u8]) {
    let trimmed = value
        .get(value.iter().take_while(|b| **b == 0).count()..)
        .unwrap_or_default();
    let mut m = Vec::with_capacity(trimmed.len().saturating_add(1));
    if trimmed.first().is_some_and(|b| b & 0x80 != 0) {
        m.push(0);
    }
    m.extend_from_slice(trimmed);
    put(out, &m);
}

impl fmt::Debug for AgentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AgentKey({} [hidden])", self.algorithm)
    }
}

/// Encodes an unprotected key's type and private fields into a buffer that
/// is wiped on every path. Encoding a key that parsed does not fail; if it
/// ever did, the answer is the data-dependent [`Error::Decrypt`].
fn agent_form(key: &PrivateKey) -> Result<AgentKey, Error> {
    let data = key.key_data();
    let len = data.encoded_len().map_err(|_| Error::Decrypt)?;
    // Exact capacity: the buffer never grows, so no unwiped copy is left behind.
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    data.encode(&mut *out).map_err(|_| Error::Decrypt)?;
    Ok(AgentKey {
        fields: SecretBytes::new(core::mem::take(&mut *out)),
        algorithm: key.algorithm().as_str().to_owned(),
        comment: key.comment().as_str_lossy().to_owned(),
    })
}

// ------------------------------------------------------------ New SSH Key

/// The key types New SSH Key makes (E24-S2, INT-06.E24.01), in the dialog's
/// order. Guarantees: no other type or size exists here: no RSA under 3072
/// bits, no DSA, no security-key or hybrid type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewKeyKind {
    /// Ed25519 (RFC 8709): a 32-byte random seed, a 256-bit public key; the
    /// default, with no size to choose.
    Ed25519,
    /// ECDSA on NIST P-256 (RFC 5656).
    EcdsaP256,
    /// ECDSA on NIST P-384 (RFC 5656).
    EcdsaP384,
    /// ECDSA on NIST P-521 (RFC 5656).
    EcdsaP521,
    /// RSA, 3072-bit modulus, exponent 65537 (RFC 8332); the RSA size first
    /// selected.
    Rsa3072,
    /// RSA, 4096-bit modulus, exponent 65537.
    Rsa4096,
}

impl NewKeyKind {
    /// Every kind New SSH Key offers, the default first.
    pub const ALL: [Self; 6] = [
        Self::Ed25519,
        Self::EcdsaP256,
        Self::EcdsaP384,
        Self::EcdsaP521,
        Self::Rsa3072,
        Self::Rsa4096,
    ];

    /// The default kind (INT-06.E24.01).
    pub const DEFAULT: Self = Self::Ed25519;

    /// Type and size as the screen names them: `ED25519`, `ECDSA P-256`,
    /// `ECDSA P-384`, `ECDSA P-521`, `RSA 3072`, `RSA 4096`.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Ed25519 => "ED25519",
            Self::EcdsaP256 => "ECDSA P-256",
            Self::EcdsaP384 => "ECDSA P-384",
            Self::EcdsaP521 => "ECDSA P-521",
            Self::Rsa3072 => "RSA 3072",
            Self::Rsa4096 => "RSA 4096",
        }
    }

    /// The public key's type name in the OpenSSH line: `ssh-ed25519`,
    /// `ecdsa-sha2-nistp256`, `-nistp384`, `-nistp521`, `ssh-rsa`.
    #[must_use]
    pub fn algorithm(self) -> &'static str {
        match self {
            Self::Ed25519 => ED25519,
            Self::EcdsaP256 => NISTP256,
            Self::EcdsaP384 => "ecdsa-sha2-nistp384",
            Self::EcdsaP521 => "ecdsa-sha2-nistp521",
            Self::Rsa3072 | Self::Rsa4096 => "ssh-rsa",
        }
    }

    /// The file name OpenSSH gives this type: `id_ed25519`, `id_ecdsa`,
    /// `id_rsa` (the attachment's name).
    #[must_use]
    pub fn file_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "id_ed25519",
            Self::EcdsaP256 | Self::EcdsaP384 | Self::EcdsaP521 => "id_ecdsa",
            Self::Rsa3072 | Self::Rsa4096 => "id_rsa",
        }
    }
}

/// The longest public comment of a new key, in UTF-8 bytes (INT-06.E24.03).
pub const MAX_COMMENT: usize = 256;

/// True when `comment` may label a new key (INT-06.E24.03): at most
/// [`MAX_COMMENT`] UTF-8 bytes; no control character (line breaks and tabs
/// among them), no line or paragraph separator, and no direction mark,
/// embedding, override or isolate (U+061C, U+200E, U+200F, U+202A to
/// U+202E, U+2066 to U+2069). Empty is allowed. Nothing is rewritten: a
/// comment either passes as it is or is refused.
#[must_use]
pub fn comment_ok(comment: &str) -> bool {
    comment.len() <= MAX_COMMENT
        && !comment.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{2028}'
                        | '\u{2029}'
                        | '\u{061C}'
                        | '\u{200E}'
                        | '\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
}

/// A key New SSH Key made (INT-06.E24.02, .04): the private key as a
/// one-key, unprotected `openssh-key-v1` file text, and its public parts.
///
/// Guarantees: the private text lives only in a [`SecretBytes`]; the key
/// read back from it lives in `ssh-key`'s self-wiping types behind the
/// `Box` of [`OpenSshKey`], and every by-value copy of the key while it was
/// made sat on the worker of [`new_key`], whose stack is overwritten before
/// it ends (rule 4, INT-06.E24.02: a move of a `NewSshKey` copies pointers
/// only). The public line, blob and fingerprint are read back from that
/// same text by [`OpenSshKey::parse`], so they belong to that key. No
/// `Clone`; `Debug` shows the type and fingerprint only.
pub struct NewSshKey {
    kind: NewKeyKind,
    private: SecretBytes,
    key: OpenSshKey,
}

impl NewSshKey {
    /// The kind it was made as.
    #[must_use]
    pub fn kind(&self) -> NewKeyKind {
        self.kind
    }

    /// The public line: type, base64 blob, and the comment after one space
    /// when it is not empty. Public.
    #[must_use]
    pub fn public_line(&self) -> &str {
        self.key.public_line()
    }

    /// `SHA256:` and the unpadded base64 SHA-256 of the public blob. Public.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        self.key.fingerprint()
    }

    /// The public key blob (RFC 4253 section 6.6). Public.
    #[must_use]
    pub fn public_blob(&self) -> &[u8] {
        self.key.public_blob()
    }

    /// The private key file text. Secret: it goes only into the vault.
    #[must_use]
    pub fn private(&self) -> &SecretBytes {
        &self.private
    }

    /// The private key file text, moved out (no copy) into the vault's
    /// attachment. Secret.
    #[must_use]
    pub fn into_private(self) -> SecretBytes {
        self.private
    }
}

impl fmt::Debug for NewSshKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NewSshKey({} {})", self.kind.label(), self.fingerprint())
    }
}

/// Makes a new key of `kind` labelled `comment` with the OS random source
/// (E24-S2; INT-06.E24.01 to .03). Call it off the screen thread: an RSA key
/// takes seconds.
///
/// Guarantees: every random byte of the key came from the OS source, through
/// this crate's random module; if any draw failed, the key made from it is
/// wiped and nothing is returned. The comment is stored as given.
///
/// # Errors
/// [`Error::Unsupported`] when `comment` breaks [`comment_ok`], before any
/// work, or if the key cannot be encoded and read back (or the worker
/// cannot run); [`Error::RandomSource`] when the OS source failed.
pub fn new_key(kind: NewKeyKind, comment: &str) -> Result<NewSshKey, Error> {
    new_key_from(kind, comment, crate::random::os_unfailing())
}

/// [`new_key`] with `rng` as the generator (tests pass failing ones).
fn new_key_from<R>(
    kind: NewKeyKind,
    comment: &str,
    mut rng: crate::random::Unfailing<R>,
) -> Result<NewSshKey, Error>
where
    R: crate::random::TrySource + Send,
{
    if !comment_ok(comment) {
        return Err(Error::Unsupported);
    }
    crate::secret::scrubbed_thread(Error::Unsupported, move || {
        let made = make_key(kind, comment, &mut rng);
        // A failed draw anywhere: the key (if any) is dropped and wiped.
        if rng.failed() {
            return Err(Error::RandomSource);
        }
        made
    })?
}

/// The key itself, through `ssh-key`'s own key makers, then encoded as
/// `openssh-key-v1` and read back.
fn make_key<R: crate::random::Source + ?Sized>(
    kind: NewKeyKind,
    comment: &str,
    rng: &mut R,
) -> Result<NewSshKey, Error> {
    use ssh_key::EcdsaCurve;
    use ssh_key::private::{EcdsaKeypair, Ed25519Keypair, KeypairData, RsaKeypair};
    let ecdsa = |rng: &mut R, curve| {
        EcdsaKeypair::random(rng, curve)
            .map(KeypairData::from)
            .map_err(|_| Error::Unsupported)
    };
    let rsa = |rng: &mut R, bits| {
        RsaKeypair::random(rng, bits)
            .map(KeypairData::from)
            .map_err(|_| Error::Unsupported)
    };
    let data = match kind {
        NewKeyKind::Ed25519 => KeypairData::from(Ed25519Keypair::random(rng)),
        NewKeyKind::EcdsaP256 => ecdsa(rng, EcdsaCurve::NistP256)?,
        NewKeyKind::EcdsaP384 => ecdsa(rng, EcdsaCurve::NistP384)?,
        NewKeyKind::EcdsaP521 => ecdsa(rng, EcdsaCurve::NistP521)?,
        NewKeyKind::Rsa3072 => rsa(rng, 3072)?,
        NewKeyKind::Rsa4096 => rsa(rng, 4096)?,
    };
    let key = PrivateKey::new(data, comment).map_err(|_| Error::Unsupported)?;
    let mut text = key
        .to_openssh(ssh_key::LineEnding::LF)
        .map_err(|_| Error::Unsupported)?;
    // The String's own buffer moves into the wiping type: no copy is left.
    let private = SecretBytes::new(core::mem::take(&mut *text).into_bytes());
    let parsed = OpenSshKey::parse(private.expose()).ok_or(Error::Unsupported)?;
    Ok(NewSshKey {
        kind,
        private,
        key: parsed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Demo key K1 of spec INT-06 (made by `ssh-keygen` for the card).
    const K1: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACAXBQ6tk+9cBEQnipP+gWQhhyC3TUJgLfuhlQjm1wPZhgAAAJCFFnN8hRZz
fAAAAAtzc2gtZWQyNTUxOQAAACAXBQ6tk+9cBEQnipP+gWQhhyC3TUJgLfuhlQjm1wPZhg
AAAEBFcbeDr4WGNkaX3X0F79RKibjugiw6qJhq2wgi7SoGGRcFDq2T71wERCeKk/6BZCGH
ILdNQmAt+6GVCObXA9mGAAAACGRlbW9AYXBwAQIDBAU=
-----END OPENSSH PRIVATE KEY-----
";

    #[test]
    fn k1_public_parts_match_the_card() {
        let key = OpenSshKey::parse(K1.as_bytes()).unwrap();
        assert_eq!(key.algorithm(), "ssh-ed25519");
        assert_eq!(
            key.fingerprint(),
            "SHA256:R3aMsbAq88Fv8wlNcuy3oN+ZIl7yqPd3lRkAP/AP+uc"
        );
        assert_eq!(
            key.public_line(),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBcFDq2T71wERCeKk/6BZCGHILdNQmAt+6GVCObXA9mG demo@app"
        );
        assert_eq!(key.comment(), Some("demo@app"));
        assert!(!key.is_encrypted() && key.can_decrypt());
        assert_eq!(key.kdf_rounds(), None);
        assert_eq!(format!("{key:?}").matches("hidden").count(), 0);
    }

    #[test]
    fn k1_agent_form_is_type_public_and_seed_with_public() {
        let key = OpenSshKey::parse(K1.as_bytes()).unwrap();
        let out = key
            .agent_key(&SecretString::new(String::new()), 1000)
            .unwrap();
        let f = out.fields().expose();
        // string "ssh-ed25519", string public (32), string seed||public (64).
        assert_eq!(f.len(), 4 + 11 + 4 + 32 + 4 + 64);
        assert_eq!(&f[..15], b"\0\0\0\x0bssh-ed25519");
        assert_eq!(&f[19..51], &key.public_blob()[19..51]);
        // The card's seed of K1 (T24).
        let seed: Vec<u8> = (0..32)
            .map(|i| {
                u8::from_str_radix(
                    &"4571b783af8586364697dd7d05efd44a89b8ee822c3aa8986adb0822ed2a0619"
                        [i * 2..i * 2 + 2],
                    16,
                )
                .unwrap()
            })
            .collect();
        assert_eq!(&f[55..87], seed.as_slice());
        assert_eq!(&f[87..119], &key.public_blob()[19..51]);
        assert_eq!(out.comment(), "demo@app");
        assert_eq!(format!("{out:?}"), "AgentKey(ssh-ed25519 [hidden])");
    }

    fn hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    fn agent_key(fields: Vec<u8>, algorithm: &str) -> AgentKey {
        AgentKey {
            fields: SecretBytes::new(fields),
            algorithm: algorithm.into(),
            comment: String::new(),
        }
    }

    /// The agent form of a key on a security key (PROTOCOL.u2f).
    fn sk_fields(
        kind: &str,
        curve: Option<&[u8]>,
        public: &[u8],
        application: &str,
        flags: u8,
        handle: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, kind.as_bytes());
        if let Some(curve) = curve {
            put(&mut out, curve);
        }
        put(&mut out, public);
        put(&mut out, application.as_bytes());
        out.push(flags);
        put(&mut out, handle);
        put(&mut out, b"");
        out
    }

    /// E24-S3d: the application, flags and handle of an sk key; nothing for
    /// other types or broken fields.
    #[test]
    fn e24_s3d_sk_fields_are_read_from_the_agent_form() {
        let ed = agent_key(
            sk_fields(
                SK_ED25519,
                None,
                &[7; 32],
                "ssh:larsal-demo",
                0x21,
                b"demo-handle",
            ),
            SK_ED25519,
        )
        .sk()
        .unwrap();
        assert!(ed.ed25519);
        assert_eq!(
            (ed.application.as_str(), ed.flags),
            ("ssh:larsal-demo", 0x21)
        );
        assert_eq!(ed.handle.expose(), b"demo-handle");
        assert!(!format!("{ed:?}").contains("demo-handle"));
        let ec = sk_fields(SK_NISTP256, Some(b"nistp256"), &[4; 65], "ssh:", 0x01, b"h");
        assert!(!agent_key(ec.clone(), SK_NISTP256).sk().unwrap().ed25519);
        let mut longer = ec.clone();
        longer.push(0);
        assert!(agent_key(longer, SK_NISTP256).sk().is_none());
        let other_curve = sk_fields(SK_NISTP256, Some(b"nistp384"), &[4; 65], "ssh:", 1, b"h");
        assert!(agent_key(other_curve, SK_NISTP256).sk().is_none());
        let mut ed25519 = Vec::new();
        put(&mut ed25519, ED25519.as_bytes());
        assert!(agent_key(ed25519, ED25519).sk().is_none());
    }

    /// E24-S3d (PROTOCOL.u2f): the signature is checked over
    /// SHA-256(application) ‖ flags ‖ counter ‖ SHA-256(data), then written as
    /// `string` type, `string` signature, `byte` flags, `uint32` counter.
    #[test]
    fn e24_s3d_sk_signature_is_checked_then_built() {
        let signed = |app: &[u8], flags: u8, counter: u32, data: &[u8]| {
            [
                crate::hash::sha256(&[app]).expose(),
                &[flags],
                &counter.to_be_bytes(),
                crate::hash::sha256(&[data]).expose(),
            ]
            .concat()
        };
        // Ed25519.
        let seed = SecretBytes::new(vec![9; 32]);
        let public = crate::sign::ed25519_public(&seed).unwrap();
        let mut blob = Vec::new();
        put(&mut blob, SK_ED25519.as_bytes());
        put(&mut blob, &public);
        put(&mut blob, b"ssh:");
        let raw = crate::sign::ed25519_sign(&seed, &signed(b"ssh:", 1, 1001, b"demo")).unwrap();
        let out = sk_signature(&blob, b"demo", &raw, 1, 1001).unwrap();
        let mut want = Vec::new();
        put(&mut want, SK_ED25519.as_bytes());
        put(&mut want, &raw);
        want.extend_from_slice(&[1, 0, 0, 0x03, 0xE9]);
        assert_eq!(out, want);
        for (data, flags, counter) in [
            (&b"other"[..], 1, 1001),
            (b"demo", 5, 1001),
            (b"demo", 1, 1002),
        ] {
            assert_eq!(
                sk_signature(&blob, data, &raw, flags, counter),
                Err(Error::SignatureInvalid),
                "{flags} {counter}"
            );
        }
        // A signature made for another application does not verify.
        let elsewhere =
            crate::sign::ed25519_sign(&seed, &signed(b"ssh:x", 1, 1001, b"demo")).unwrap();
        assert_eq!(
            sk_signature(&blob, b"demo", &elsewhere, 1, 1001),
            Err(Error::SignatureInvalid)
        );
        // ECDSA P-256: DER in, mpint r and s out.
        use p256::ecdsa::signature::Signer as _;
        let key = p256::ecdsa::SigningKey::from_slice(&[3; 32]).unwrap();
        let point = key.verifying_key().to_sec1_point(false);
        let mut blob = Vec::new();
        put(&mut blob, SK_NISTP256.as_bytes());
        put(&mut blob, b"nistp256");
        put(&mut blob, point.as_bytes());
        put(&mut blob, b"ssh:larsal-demo");
        let sig: p256::ecdsa::Signature = key.sign(&signed(b"ssh:larsal-demo", 5, 7, b"demo"));
        let out = sk_signature(&blob, b"demo", sig.to_der().as_bytes(), 5, 7).unwrap();
        let mut rest = &out[..];
        assert_eq!(take(&mut rest), Some(SK_NISTP256.as_bytes()));
        let mut inner = take(&mut rest).unwrap();
        let (r, s) = sig.split_bytes();
        assert_eq!(mpint_fixed::<32>(take(&mut inner)), Some(r.into()));
        assert_eq!(mpint_fixed::<32>(take(&mut inner)), Some(s.into()));
        assert!(inner.is_empty());
        assert_eq!(rest, [5, 0, 0, 0, 7]);
        assert_eq!(
            sk_signature(&blob, b"demo", sig.to_der().as_bytes(), 5, 8),
            Err(Error::SignatureInvalid)
        );
        // Other key types are not sk keys.
        let mut ed = Vec::new();
        put(&mut ed, ED25519.as_bytes());
        put(&mut ed, &public);
        assert_eq!(
            sk_signature(&ed, b"demo", &raw, 1, 1),
            Err(Error::Unsupported)
        );
    }

    /// E9-S2: RFC 8032 section 7.1 test 1 (empty message), through the
    /// agent form and back through `verify`.
    #[test]
    fn sign_ed25519_rfc8032_test_1() {
        let seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let public = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let mut fields = Vec::new();
        put(&mut fields, b"ssh-ed25519");
        put(&mut fields, &public);
        put(&mut fields, &[seed, public.clone()].concat());
        let sig = agent_key(fields, ED25519).sign(b"", 0).unwrap();
        let mut want = Vec::new();
        put(&mut want, b"ssh-ed25519");
        put(
            &mut want,
            &hex(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
        );
        assert_eq!(sig, want);
        let mut blob = Vec::new();
        put(&mut blob, b"ssh-ed25519");
        put(&mut blob, &public);
        assert_eq!(verify(&blob, b"", &sig), Some(true));
        assert_eq!(verify(&blob, b"x", &sig), Some(false));
        let mut bad = sig.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(verify(&blob, b"", &bad), Some(false));
        assert_eq!(
            verify(&blob, b"", &[sig.as_slice(), b"\0"].concat()),
            Some(false)
        );
    }

    /// E9-S2: RFC 6979 appendix A.2.5, P-256 with SHA-256, message
    /// "sample"; `r` and `s` have their top bit set, so each `mpint` gets a
    /// zero byte.
    #[test]
    fn sign_p256_rfc6979_sample() {
        let x = hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let point = [
            vec![4],
            hex("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"),
            hex("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"),
        ]
        .concat();
        let mut fields = Vec::new();
        put(&mut fields, NISTP256.as_bytes());
        put(&mut fields, b"nistp256");
        put(&mut fields, &point);
        put(&mut fields, &[vec![0], x].concat()); // mpint: top bit set
        let sig = agent_key(fields, NISTP256).sign(b"sample", 0).unwrap();
        let r = hex("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716");
        let s = hex("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8");
        let mut inner = Vec::new();
        put(&mut inner, &[vec![0], r].concat());
        put(&mut inner, &[vec![0], s].concat());
        let mut want = Vec::new();
        put(&mut want, NISTP256.as_bytes());
        put(&mut want, &inner);
        assert_eq!(sig, want);
        let mut blob = Vec::new();
        put(&mut blob, NISTP256.as_bytes());
        put(&mut blob, b"nistp256");
        put(&mut blob, &point);
        assert_eq!(verify(&blob, b"sample", &sig), Some(true));
        assert_eq!(verify(&blob, b"sample!", &sig), Some(false));
    }

    #[test]
    fn sign_refuses_other_types_and_broken_fields() {
        let key = OpenSshKey::parse(K1.as_bytes()).unwrap();
        let k1 = key
            .agent_key(&SecretString::new(String::new()), 1000)
            .unwrap();
        let sig = k1.sign(b"demo", 0).unwrap();
        assert_eq!(verify(key.public_blob(), b"demo", &sig), Some(true));
        // E24-S3a (INT-06.E24.17): every E9 type but the security-key ones;
        // E24-S3d: those sign only on the security key, never here.
        for kind in [ED25519, NISTP256, NISTP384, NISTP521, RSA] {
            assert!(can_sign(kind), "{kind}");
        }
        for kind in [
            "sk-ssh-ed25519@openssh.com",
            "sk-ecdsa-sha2-nistp256@openssh.com",
            "ssh-dss",
            "",
        ] {
            assert!(!can_sign(kind), "{kind}");
        }
        let mut rsa = Vec::new();
        put(&mut rsa, b"ssh-rsa");
        assert_eq!(
            agent_key(rsa.clone(), "ssh-rsa").sign(b"", RSA_SHA2_256),
            Err(Error::KeyLength)
        );
        let mut dss = Vec::new();
        put(&mut dss, b"ssh-dss");
        assert_eq!(
            agent_key(dss.clone(), "ssh-dss").sign(b"", 0),
            Err(Error::Unsupported)
        );
        // E24-S3d: a key on a security key is never signed in software.
        let sk = sk_fields(SK_ED25519, None, &[7; 32], "ssh:", 0x01, b"demo-handle");
        assert_eq!(
            agent_key(sk, SK_ED25519).sign(b"demo", 0),
            Err(Error::Unsupported)
        );
        let sk = sk_fields(
            SK_NISTP256,
            Some(b"nistp256"),
            &[4; 65],
            "ssh:",
            0x01,
            b"demo-handle",
        );
        assert_eq!(
            agent_key(sk, SK_NISTP256).sign(b"demo", 0),
            Err(Error::Unsupported)
        );
        // E24-S3b ruling (9): RSA host keys are checked now, and a blob with
        // no e and n is a key that does not parse. DSA is never checked.
        assert_eq!(verify(&rsa, b"", &sig), Some(false));
        assert_eq!(verify(&dss, b"", &sig), None);
        // A public half that does not match the seed.
        let mut f = k1.fields().expose().to_vec();
        f[20] ^= 1;
        assert_eq!(agent_key(f, ED25519).sign(b"", 0), Err(Error::KeyLength));
        assert_eq!(
            agent_key(vec![0, 0], ED25519).sign(b"", 0),
            Err(Error::KeyLength)
        );
    }

    /// The agent form of an ECDSA key made from the scalar `x`, with its
    /// public point; `pad` puts that many zero bytes before the scalar's
    /// `mpint` (a non-minimal form).
    fn ecdsa_fields(name: &str, curve: &[u8], point: &[u8], x: &[u8], pad: usize) -> Vec<u8> {
        let mut fields = Vec::new();
        put(&mut fields, name.as_bytes());
        put(&mut fields, curve);
        put(&mut fields, point);
        put(&mut fields, &[vec![0; pad], x.to_vec()].concat());
        fields
    }

    /// The `mpint r`, `mpint s` blob of an ECDSA signature, back as fixed
    /// bytes.
    fn ecdsa_rs<const N: usize>(sig: &[u8], name: &str) -> ([u8; N], [u8; N]) {
        let mut rest = sig;
        assert_eq!(take(&mut rest).unwrap(), name.as_bytes());
        let mut blob = take(&mut rest).unwrap();
        assert!(rest.is_empty());
        let r = mpint_fixed::<N>(take(&mut blob)).unwrap();
        let s = mpint_fixed::<N>(take(&mut blob)).unwrap();
        assert!(blob.is_empty());
        (r, s)
    }

    /// E24-S17 (INT-06.E24.17): RFC 6979 appendix A.2.6, P-384 with SHA-384,
    /// message "sample", through the agent form, also with a scalar written
    /// with extra leading zero bytes; RFC 5656's `ecdsa-sha2-nistp384`.
    #[test]
    fn e24_s17_p384_signs_rfc6979_a_2_6_sample_with_sha384() {
        let x = hex(
            "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5",
        );
        let x48: [u8; 48] = x.clone().try_into().unwrap();
        let point = p384::ecdsa::SigningKey::from_bytes(&x48.into())
            .unwrap()
            .verifying_key()
            .to_sec1_point(false);
        let want_r = hex(
            "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
        );
        let want_s = hex(
            "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8",
        );
        for pad in [0, 1, 3] {
            let fields = ecdsa_fields(NISTP384, b"nistp384", point.as_bytes(), &x, pad);
            let sig = agent_key(fields, NISTP384).sign(b"sample", 0).unwrap();
            let (r, s) = ecdsa_rs::<48>(&sig, NISTP384);
            assert_eq!((r.to_vec(), s.to_vec()), (want_r.clone(), want_s.clone()));
        }
        // A scalar longer than the curve's size, or a public point of
        // another key, is refused.
        let long = ecdsa_fields(
            NISTP384,
            b"nistp384",
            point.as_bytes(),
            &[&[1u8][..], &x].concat(),
            0,
        );
        assert_eq!(
            agent_key(long, NISTP384).sign(b"", 0),
            Err(Error::KeyLength)
        );
        let mut other = point.as_bytes().to_vec();
        other[5] ^= 1;
        let wrong = ecdsa_fields(NISTP384, b"nistp384", &other, &x, 0);
        assert_eq!(
            agent_key(wrong, NISTP384).sign(b"", 0),
            Err(Error::KeyLength)
        );
    }

    /// E24-S17: RFC 6979 appendix A.2.7, P-521 with SHA-512, message
    /// "sample". The 66-byte scalar's first byte is zero and its second has
    /// the top bit set, so that is the minimal `mpint`; with one more zero
    /// byte it is a non-minimal one, also read.
    #[test]
    fn e24_s17_p521_signs_rfc6979_a_2_7_sample_with_sha512() {
        let x = hex(
            "00FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75CAA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538",
        );
        let x66: [u8; 66] = x.clone().try_into().unwrap();
        let point = p521::ecdsa::SigningKey::from_bytes(&x66.into())
            .unwrap()
            .verifying_key()
            .to_sec1_point(false);
        let want_r = hex(
            "00C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F174E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E377FA",
        );
        let want_s = hex(
            "00617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF282623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A67A",
        );
        for pad in [0, 1] {
            let fields = ecdsa_fields(NISTP521, b"nistp521", point.as_bytes(), &x, pad);
            let sig = agent_key(fields, NISTP521).sign(b"sample", 0).unwrap();
            let (r, s) = ecdsa_rs::<66>(&sig, NISTP521);
            assert_eq!((r.to_vec(), s.to_vec()), (want_r.clone(), want_s.clone()));
        }
    }

    /// The agent form of a key New SSH Key makes (E24-S2), as Larsal's
    /// agent holds it.
    fn made(kind: NewKeyKind) -> (NewSshKey, AgentKey) {
        let key = new_key(kind, "demo@larsal").unwrap();
        let agent = OpenSshKey::parse(key.private().expose())
            .unwrap()
            .agent_key(&SecretString::new(String::new()), 1)
            .unwrap();
        (key, agent)
    }

    /// The rsa crate's public key of an `ssh-rsa` public blob (`string`
    /// type, `mpint e`, `mpint n`), for the checks below only.
    fn rsa_public(blob: &[u8]) -> rsa::RsaPublicKey {
        let mut rest = blob;
        assert_eq!(take(&mut rest).unwrap(), b"ssh-rsa");
        let e = take(&mut rest).unwrap();
        let n = take(&mut rest).unwrap();
        // The mpint's sign byte goes: the rsa crate sizes the number by its bytes.
        let n = &n[n.iter().take_while(|b| **b == 0).count()..];
        let e = &e[e.iter().take_while(|b| **b == 0).count()..];
        rsa::RsaPublicKey::new(
            rsa::BoxedUint::from_be_slice_vartime(n),
            rsa::BoxedUint::from_be_slice_vartime(e),
        )
        .unwrap()
    }

    /// E24-S17 (INT-06.E24.17, RFC 8332): flag 2 signs `rsa-sha2-256`, flag
    /// 4 `rsa-sha2-512`, each a PKCS#1 v1.5 signature of the modulus's
    /// length that checks with the public key and that hash only.
    #[test]
    fn e24_s17_rsa_signs_rsa_sha2_256_for_flag_2_and_rsa_sha2_512_for_flag_4() {
        use rsa::signature::Verifier as _;
        for kind in [NewKeyKind::Rsa3072, NewKeyKind::Rsa4096] {
            let (key, agent) = made(kind);
            let public = rsa_public(key.public_blob());
            let size = if kind == NewKeyKind::Rsa3072 {
                384
            } else {
                512
            };
            for (flags, name) in [
                (RSA_SHA2_256, "rsa-sha2-256"),
                (RSA_SHA2_512, "rsa-sha2-512"),
            ] {
                let sig = agent.sign(b"E24-S17 demo data", flags).unwrap();
                let mut rest = sig.as_slice();
                assert_eq!(take(&mut rest).unwrap(), name.as_bytes(), "{kind:?}");
                let s = take(&mut rest).unwrap();
                assert!(rest.is_empty());
                assert_eq!(s.len(), size, "{kind:?} {name}: S has the modulus's length");
                let s = rsa::pkcs1v15::Signature::try_from(s).unwrap();
                let v256 = rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(public.clone());
                let v512 = rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha512>::new(public.clone());
                let (ok256, ok512) = (
                    v256.verify(b"E24-S17 demo data", &s).is_ok(),
                    v512.verify(b"E24-S17 demo data", &s).is_ok(),
                );
                assert_eq!(
                    (ok256, ok512),
                    (flags == RSA_SHA2_256, flags == RSA_SHA2_512)
                );
                assert!(v256.verify(b"other data", &s).is_err());
            }
        }
    }

    /// E24-S17 (INT-06.E24.17, AT-KEY-12): no flag, both flags and unknown
    /// flags fail for RSA, so no `ssh-rsa` (SHA-1) signature is ever made;
    /// any flag fails for a key that is not RSA.
    #[test]
    fn e24_s17_rsa_without_one_sha2_flag_fails_and_sha1_never_runs() {
        let (_, rsa) = made(NewKeyKind::Rsa3072);
        for flags in [0, 1, 2 | 4, 8, 2 | 8, 4 | 1, u32::MAX] {
            assert_eq!(
                rsa.sign(b"demo", flags),
                Err(Error::Unsupported),
                "flags {flags}"
            );
        }
        for kind in [
            NewKeyKind::Ed25519,
            NewKeyKind::EcdsaP256,
            NewKeyKind::EcdsaP384,
            NewKeyKind::EcdsaP521,
        ] {
            let (_, agent) = made(kind);
            assert!(agent.sign(b"demo", 0).is_ok(), "{kind:?}");
            for flags in [RSA_SHA2_256, RSA_SHA2_512, 1] {
                assert_eq!(
                    agent.sign(b"demo", flags),
                    Err(Error::Unsupported),
                    "{kind:?}"
                );
            }
        }
    }

    /// E24-S17, lead ruling (4) of E24-S3a (RUSTSEC-2023-0071): every RSA
    /// signature draws from the random source it is given (the blinding
    /// factor of the rsa crate's blinded private operation); a source that
    /// fails gives no signature. Ed25519 and ECDSA nonces are deterministic
    /// (RFC 8032, RFC 6979) and draw nothing.
    #[test]
    fn e24_s17_each_rsa_signature_draws_from_the_random_source() {
        let (_, rsa) = made(NewKeyKind::Rsa3072);
        let (_, draws) = fails_after(usize::MAX);
        for flags in [RSA_SHA2_256, RSA_SHA2_512, RSA_SHA2_256] {
            let source = FailsAfter(usize::MAX, std::sync::Arc::clone(&draws));
            let before = draws.load(std::sync::atomic::Ordering::SeqCst);
            rsa.sign_with(b"demo", flags, Unfailing::new(source))
                .unwrap();
            let after = draws.load(std::sync::atomic::Ordering::SeqCst);
            assert!(
                after > before,
                "flags {flags}: the signature drew from the source"
            );
        }
        let (down, tried) = fails_after(0);
        assert_eq!(
            rsa.sign_with(b"demo", RSA_SHA2_256, Unfailing::new(down)),
            Err(Error::RandomSource)
        );
        assert!(tried.load(std::sync::atomic::Ordering::SeqCst) > 0);
        for kind in [NewKeyKind::Ed25519, NewKeyKind::EcdsaP384] {
            let (_, agent) = made(kind);
            let (down, tried) = fails_after(0);
            assert!(agent.sign_with(b"demo", 0, Unfailing::new(down)).is_ok());
            assert_eq!(
                tried.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "{kind:?}"
            );
        }
    }

    /// E24-S17: a key of every type New SSH Key makes signs through the
    /// agent form, and the signature checks with its public key: Ed25519
    /// and P-256 through [`verify`], P-384 and P-521 through their crates'
    /// verifiers, RSA in the test above.
    #[test]
    fn e24_s17_every_new_key_type_signs_through_the_agent_form() {
        use p256::ecdsa::signature::Verifier as _;
        for kind in [NewKeyKind::Ed25519, NewKeyKind::EcdsaP256] {
            let (key, agent) = made(kind);
            let sig = agent.sign(b"E24-S17", 0).unwrap();
            assert_eq!(verify(key.public_blob(), b"E24-S17", &sig), Some(true));
        }
        for _ in 0..8 {
            let (key, agent) = made(NewKeyKind::EcdsaP384);
            let sig = agent.sign(b"E24-S17", 0).unwrap();
            let (r, s) = ecdsa_rs::<48>(&sig, NISTP384);
            let mut blob = key.public_blob();
            take(&mut blob).unwrap();
            take(&mut blob).unwrap();
            let k = p384::ecdsa::VerifyingKey::from_sec1_bytes(take(&mut blob).unwrap()).unwrap();
            let s = p384::ecdsa::Signature::from_scalars(r, s).unwrap();
            assert!(k.verify(b"E24-S17", &s).is_ok());
            let (key, agent) = made(NewKeyKind::EcdsaP521);
            let sig = agent.sign(b"E24-S17", 0).unwrap();
            let (r, s) = ecdsa_rs::<66>(&sig, NISTP521);
            let mut blob = key.public_blob();
            take(&mut blob).unwrap();
            take(&mut blob).unwrap();
            let k = p521::ecdsa::VerifyingKey::from_sec1_bytes(take(&mut blob).unwrap()).unwrap();
            let s = p521::ecdsa::Signature::from_scalars(r, s).unwrap();
            assert!(k.verify(b"E24-S17", &s).is_ok());
        }
    }

    /// E24-S3b ruling (9), C1-07: a session-bind host key of every type the
    /// agent checks. A signature by the key over the session id passes; a
    /// changed byte anywhere in the signature, the data or the key fails; a
    /// signature named for another algorithm fails; an RSA signature only
    /// passes as `rsa-sha2-256` or `rsa-sha2-512`, never as `ssh-rsa`.
    /// (Independent signatures: the loopback sshd's own, in
    /// larsal-sshagent's `e24_s13_c1_07_*` interop cases.)
    #[test]
    fn c1_07_each_host_key_type_checks_and_a_changed_byte_fails() {
        let id = b"E24-S3b session id: 32 bytes...";
        let cases = [
            (NewKeyKind::Ed25519, 0),
            (NewKeyKind::EcdsaP256, 0),
            (NewKeyKind::EcdsaP384, 0),
            (NewKeyKind::EcdsaP521, 0),
            (NewKeyKind::Rsa3072, RSA_SHA2_256),
            (NewKeyKind::Rsa3072, RSA_SHA2_512),
        ];
        for (kind, flags) in cases {
            let (key, agent) = made(kind);
            let host = key.public_blob().to_vec();
            let sig = agent.sign(id, flags).unwrap();
            assert_eq!(verify(&host, id, &sig), Some(true), "{kind:?} {flags}");
            for i in 0..sig.len() {
                let mut bad = sig.clone();
                bad[i] ^= 0x01;
                assert_ne!(verify(&host, id, &bad), Some(true), "{kind:?} sig byte {i}");
            }
            for i in 0..id.len() {
                let mut bad = id.to_vec();
                bad[i] ^= 0x80;
                assert_eq!(
                    verify(&host, &bad, &sig),
                    Some(false),
                    "{kind:?} data byte {i}"
                );
            }
            // A changed byte in the key's public value (the last byte of its
            // last field) fails too.
            let mut other = host.clone();
            *other.last_mut().unwrap() ^= 0x01;
            assert_ne!(verify(&other, id, &sig), Some(true), "{kind:?} key");
            let mut trailing = sig.clone();
            trailing.push(0);
            assert_ne!(
                verify(&host, id, &trailing),
                Some(true),
                "{kind:?} trailing"
            );
        }
        // RSA: the same blob under the name ssh-rsa (SHA-1) never passes, and
        // a SHA-256 signature named rsa-sha2-512 fails.
        let (key, agent) = made(NewKeyKind::Rsa3072);
        let host = key.public_blob().to_vec();
        let sig = agent.sign(id, RSA_SHA2_256).unwrap();
        let mut rest = sig.as_slice();
        take(&mut rest).unwrap();
        let blob = take(&mut rest).unwrap().to_vec();
        for name in [&b"ssh-rsa"[..], b"rsa-sha2-512", b"rsa-sha2-384", b""] {
            let mut renamed = Vec::new();
            put(&mut renamed, name);
            put(&mut renamed, &blob);
            assert_eq!(verify(&host, id, &renamed), Some(false), "{name:?}");
        }
        // An ECDSA signature checked against a key of another curve fails.
        let (p384, _) = made(NewKeyKind::EcdsaP384);
        let (_, p521) = made(NewKeyKind::EcdsaP521);
        let sig = p521.sign(id, 0).unwrap();
        assert_eq!(verify(p384.public_blob(), id, &sig), Some(false));
        // Other key types stay unchecked: None, which the agent refuses.
        let mut sk = Vec::new();
        put(&mut sk, b"sk-ssh-ed25519@openssh.com");
        assert_eq!(verify(&sk, id, &sig), None);
    }

    proptest::proptest! {
        /// Hostile session bindings: any key and signature bytes give an
        /// answer, never a panic.
        #[test]
        fn hostile_verify_never_panics(key in proptest::collection::vec(0u8..=255, 0..200), sig in proptest::collection::vec(0u8..=255, 0..200)) {
            let mut blob = Vec::new();
            let names: [&[u8]; 5] = [b"ssh-ed25519", b"ecdsa-sha2-nistp256", b"ecdsa-sha2-nistp384", b"ecdsa-sha2-nistp521", b"ssh-rsa"];
            put(&mut blob, names[usize::from(key.first().copied().unwrap_or(0)) % 5]);
            blob.extend_from_slice(&key);
            let _ = verify(&blob, b"id", &sig);
            let _ = verify(&key, b"id", &sig);
        }
    }

    #[test]
    fn other_labels_and_garbage_are_none() {
        assert!(OpenSshKey::parse(b"").is_none());
        assert!(OpenSshKey::parse(K1.replace("OPENSSH", "RSA").as_bytes()).is_none());
        assert!(OpenSshKey::parse(K1.replace("b3Bl", "c3Bl").as_bytes()).is_none());
        assert!(OpenSshKey::parse(&[0xff; 4096]).is_none());
    }

    // ------------------------------------------------ New SSH Key (E24-S2)

    use crate::random::Unfailing;

    /// A source that serves `ok` draws from the OS source, then fails; it
    /// counts the draws asked for, the failed ones included.
    struct FailsAfter(usize, std::sync::Arc<std::sync::atomic::AtomicUsize>);

    fn fails_after(ok: usize) -> (FailsAfter, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        (FailsAfter(ok, std::sync::Arc::clone(&n)), n)
    }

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

    /// The fields of a one-key `openssh-key-v1` file after its magic.
    fn header(private: &SecretBytes) -> (Vec<u8>, Vec<u8>, Vec<u8>, u32) {
        let text = std::str::from_utf8(private.expose()).unwrap();
        assert!(text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
        assert!(text.ends_with("-----END OPENSSH PRIVATE KEY-----\n"));
        let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
        let raw = crate::base64::decode(crate::base64::Form::Padded, body).unwrap();
        let mut rest = raw.strip_prefix(b"openssh-key-v1\0".as_slice()).unwrap();
        let cipher = take(&mut rest).unwrap().to_vec();
        let kdf = take(&mut rest).unwrap().to_vec();
        let options = take(&mut rest).unwrap().to_vec();
        let count = u32::from_be_bytes(rest[..4].try_into().unwrap());
        (cipher, kdf, options, count)
    }

    #[test]
    fn e24_s01_exactly_ed25519_by_default_three_curves_and_two_rsa_sizes() {
        assert_eq!(NewKeyKind::DEFAULT, NewKeyKind::Ed25519);
        assert_eq!(NewKeyKind::ALL[0], NewKeyKind::DEFAULT);
        let labels: Vec<&str> = NewKeyKind::ALL.iter().map(|k| k.label()).collect();
        assert_eq!(
            labels,
            [
                "ED25519",
                "ECDSA P-256",
                "ECDSA P-384",
                "ECDSA P-521",
                "RSA 3072",
                "RSA 4096"
            ],
            "nothing else: no RSA under 3072 bits, no DSA, no security-key type"
        );
        // Each kind makes a key of its own type and size.
        for kind in NewKeyKind::ALL {
            let key = new_key(kind, "").unwrap();
            let read = OpenSshKey::parse(key.private().expose()).unwrap();
            assert_eq!(read.algorithm(), kind.algorithm(), "{kind:?}");
            assert_eq!(
                read.rsa_bits(),
                match kind {
                    NewKeyKind::Rsa3072 => Some(3072),
                    NewKeyKind::Rsa4096 => Some(4096),
                    _ => None,
                },
                "{kind:?}"
            );
            let curve = |name: &str| {
                let mut blob = key.public_blob();
                take(&mut blob);
                take(&mut blob) == Some(name.as_bytes())
            };
            match kind {
                // RFC 8709: string type, string 32-byte key.
                NewKeyKind::Ed25519 => assert_eq!(key.public_blob().len(), 4 + 11 + 4 + 32),
                NewKeyKind::EcdsaP256 => assert!(curve("nistp256")),
                NewKeyKind::EcdsaP384 => assert!(curve("nistp384")),
                NewKeyKind::EcdsaP521 => assert!(curve("nistp521")),
                NewKeyKind::Rsa3072 | NewKeyKind::Rsa4096 => {}
            }
        }
    }

    #[test]
    fn e24_s02_a_failing_random_source_makes_no_key_of_any_kind() {
        use std::sync::atomic::Ordering::SeqCst;
        for kind in NewKeyKind::ALL {
            // How many draws a key of this kind takes, with a working source.
            let (source, draws) = fails_after(usize::MAX);
            assert!(new_key_from(kind, "demo", Unfailing::new(source)).is_ok());
            let n = draws.load(SeqCst);
            assert!(n >= 1, "{kind:?}");
            // The first draw failing, and the last one.
            for ok in [0, n - 1] {
                let (source, _) = fails_after(ok);
                assert_eq!(
                    new_key_from(kind, "demo", Unfailing::new(source)).err(),
                    Some(Error::RandomSource),
                    "{kind:?} with the source down after {ok} of {n} draws"
                );
            }
        }
    }

    #[test]
    fn e24_s02_each_key_is_new_and_its_public_half_is_its_own() {
        for kind in NewKeyKind::ALL {
            let (a, b) = (new_key(kind, "").unwrap(), new_key(kind, "").unwrap());
            assert_ne!(
                a.public_blob(),
                b.public_blob(),
                "{kind:?}: never a fixed key"
            );
            assert_ne!(a.private().expose(), b.private().expose(), "{kind:?}");
            assert_ne!(a.fingerprint(), b.fingerprint(), "{kind:?}");
        }
        // Signing with the private text verifies with the public blob.
        for kind in [NewKeyKind::Ed25519, NewKeyKind::EcdsaP256] {
            let key = new_key(kind, "demo@larsal").unwrap();
            let agent = OpenSshKey::parse(key.private().expose())
                .unwrap()
                .agent_key(&SecretString::new(String::new()), 1)
                .unwrap();
            let sig = agent.sign(b"E24-S02 demo data", 0).unwrap();
            assert_eq!(
                verify(key.public_blob(), b"E24-S02 demo data", &sig),
                Some(true)
            );
            let other = new_key(kind, "").unwrap();
            assert_eq!(
                verify(other.public_blob(), b"E24-S02 demo data", &sig),
                Some(false)
            );
        }
    }

    #[test]
    fn e24_s03_the_comment_is_kept_exactly_or_refused() {
        let at_limit = "é".repeat(MAX_COMMENT / 2);
        assert_eq!(at_limit.len(), 256);
        for good in [
            "",
            "demo@larsal",
            "Développement · 鍵 🔑",
            at_limit.as_str(),
        ] {
            assert!(comment_ok(good), "{good:?}");
            let key = new_key(NewKeyKind::Ed25519, good).unwrap();
            let read = OpenSshKey::parse(key.private().expose()).unwrap();
            assert_eq!(read.comment(), Some(good), "stored as given");
            let mut parts = key.public_line().splitn(3, ' ');
            assert_eq!(parts.next(), Some("ssh-ed25519"));
            assert!(parts.next().is_some());
            assert_eq!(
                parts.next(),
                (!good.is_empty()).then_some(good),
                "after one space, only when not empty: {:?}",
                key.public_line()
            );
        }
        let over = format!("{at_limit}a");
        for bad in [
            over.as_str(),
            "two\nlines",
            "cr\r",
            "tab\there",
            "nul\0",
            "del\u{7f}",
            "next\u{85}line",
            "line\u{2028}sep",
            "rlo\u{202E}moc.elpmaxe",
            "isolate\u{2066}x\u{2069}",
            "mark\u{200F}",
        ] {
            assert!(!comment_ok(bad), "{bad:?}");
            assert_eq!(
                new_key_from(NewKeyKind::Ed25519, bad, Unfailing::new(fails_after(0).0)).err(),
                Some(Error::Unsupported),
                "refused before any draw: {bad:?}"
            );
        }
    }

    #[test]
    fn e24_s04_the_private_text_is_one_unprotected_openssh_v1_key() {
        for kind in [
            NewKeyKind::Ed25519,
            NewKeyKind::EcdsaP521,
            NewKeyKind::Rsa3072,
        ] {
            let key = new_key(kind, "c").unwrap();
            let (cipher, kdf, options, count) = header(key.private());
            assert_eq!(cipher, b"none");
            assert_eq!(kdf, b"none");
            assert!(options.is_empty());
            assert_eq!(count, 1, "one key");
            // The parser checks the two check values are equal and the padding.
            let read = OpenSshKey::parse(key.private().expose()).unwrap();
            assert!(!read.is_encrypted());
            assert_eq!(read.public_blob(), key.public_blob());
            assert_eq!(read.fingerprint(), key.fingerprint());
            assert_eq!(read.public_line(), key.public_line());
            assert!(format!("{key:?}").starts_with("NewSshKey("));
            assert!(!format!("{key:?}").contains("PRIVATE"));
        }
    }

    /// E24-S03 (Checker 1 C1-F2, lead ruling (2)): every line, control and
    /// text direction character the comment rule names is refused alone, at
    /// the start, in the middle and at the end; the 256 limit counts bytes.
    #[test]
    fn e24_s03_c1_comment_refuses_each_named_character_alone() {
        let named = [
            '\u{0B}', '\u{0C}', '\u{1B}', '\u{85}', '\u{2028}', '\u{2029}', '\u{061C}', '\u{200E}',
            '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}',
            '\u{2067}', '\u{2068}', '\u{2069}',
        ];
        for c in named {
            for s in [format!("{c}"), format!("a{c}b"), format!("ab{c}")] {
                assert!(!comment_ok(&s), "U+{:04X} in {s:?}", c as u32);
            }
        }
        let three = "\u{20AC}".repeat(85);
        assert_eq!(three.len(), 255);
        assert!(comment_ok(&format!("{three}a")), "256 bytes");
        assert!(!comment_ok(&format!("{three}ab")), "257 bytes");
        assert!(
            !comment_ok(&format!("{three}\u{e9}")),
            "257 bytes, last char 2 bytes"
        );
    }

    // ------------------------------------------------ rule 4 (E24-S2, round 3)

    const MASK: u8 = 0x5a;
    /// Set only in the process the worker test starts for its child.
    const CHILD: &str = "LARSAL_E24_WORKER_CHILD";

    /// When the thread that registered it ends (a thread-local's drop: after
    /// `scrubbed_thread`'s wipe, before the stack is given back), the copies
    /// of each masked marker in all writable memory.
    struct AtExit(Vec<Vec<u8>>, std::sync::mpsc::Sender<Vec<usize>>);

    impl Drop for AtExit {
        fn drop(&mut self) {
            let seen = self
                .0
                .iter()
                .map(|m| larsal_platform::memory::copies_in_memory(m, MASK))
                .collect();
            let _ = self.1.send(seen);
        }
    }

    std::thread_local! {
        static AT_EXIT: std::cell::RefCell<Option<AtExit>> =
            const { std::cell::RefCell::new(None) };
    }

    /// A replayable stream (splitmix64), so that the same key can be made
    /// twice; on its first draw it registers its [`AtExit`] on the thread
    /// that draws. A test tool only: keys in Larsal come from the OS source.
    struct Replay(u64, Option<AtExit>);

    impl crate::random::TryDraw for Replay {
        type Error = core::convert::Infallible;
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
            if let Some(at_exit) = self.1.take() {
                AT_EXIT.with(|a| *a.borrow_mut() = Some(at_exit));
            }
            for byte in dst {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                *byte = (z ^ (z >> 31)) as u8;
            }
            Ok(())
        }
    }
    impl crate::random::TrySource for Replay {}

    /// The masked private values of a key text: the Ed25519 seed, or d in
    /// big-endian (ssh-key's form) and little-endian order.
    fn masked_values(text: &[u8]) -> Vec<Vec<u8>> {
        let key = PrivateKey::from_openssh(text).unwrap();
        let masked = |b: &[u8]| -> Vec<u8> { b.iter().map(|x| x ^ MASK).collect() };
        if let Some(pair) = key.key_data().ed25519() {
            return vec![masked(pair.private.as_ref())];
        }
        let be = masked(key.key_data().ecdsa().unwrap().private_key_bytes());
        let mut le = be.clone();
        le.reverse();
        vec![be, le]
    }

    /// The child: for each kind, the markers of the key the replayed stream
    /// makes (worked out on a thread that has ended), then that key made
    /// again by `new_key_from`; the worker counts when it ends.
    #[test]
    #[ignore = "a child of e24_s02_rule4_int06_e24_02_the_key_worker_stack_is_wiped_when_it_ends"]
    fn worker_child() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let kinds = [
            NewKeyKind::Ed25519,
            NewKeyKind::EcdsaP256,
            NewKeyKind::EcdsaP384,
            NewKeyKind::EcdsaP521,
        ];
        for (i, kind) in kinds.into_iter().enumerate() {
            let seed = 0x0e24_5203 + i as u64;
            let markers = std::thread::scope(|s| {
                s.spawn(|| {
                    let key = new_key_from(kind, "demo", Unfailing::new(Replay(seed, None)));
                    masked_values(key.unwrap().private().expose())
                })
                .join()
                .unwrap()
            });
            let (tx, rx) = std::sync::mpsc::channel();
            let source = Replay(seed, Some(AtExit(markers.clone(), tx)));
            let key = new_key_from(kind, "demo", Unfailing::new(source)).unwrap();
            let at_exit = rx.try_recv().expect("the key's worker counted as it ended");
            // The key handed back holds one copy, in ssh-key's big-endian form.
            let held: Vec<usize> = (0..markers.len()).map(|m| usize::from(m == 0)).collect();
            println!(
                "ROW {} worker at its end: {at_exit:?} (the key handed back holds {held:?})",
                kind.label()
            );
            assert_eq!(
                at_exit,
                held,
                "{}: the worker's stack kept a copy",
                kind.label()
            );
            drop(key);
        }
    }

    /// E24-S02, rule 4, INT-06.E24.02 (lead ruling (10) of round 3): the
    /// worker `new_key` makes a key on wipes its stack before it ends; when
    /// it ends, the key it hands back holds the only copy of the seed or d.
    /// Reads all memory, so the child runs alone in a new process.
    #[test]
    fn e24_s02_rule4_int06_e24_02_the_key_worker_stack_is_wiped_when_it_ends() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ssh::tests::worker_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        eprintln!("{text}");
        assert!(
            out.status.success() && text.contains("1 passed") && text.matches("ROW ").count() == 4,
            "{text}"
        );
    }
}

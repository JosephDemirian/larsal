//! The device's P-256 sign-in key for Larsal's sync server (SYN-04.1; P5;
//! E16-S6), through `security-framework`'s safe API (architecture, "Rules
//! for this part" 7): this file has no `unsafe`.
//!
//! Guarantees:
//! - No call returns the private key's bytes. A [`DeviceKey`] only signs
//!   (ECDSA with SHA-256 over the message, an X9.62 DER signature, CRY-04.4)
//!   and gives its public key as 65 SEC1 bytes. It holds a reference to the
//!   key in its store, never the key's bytes, and its `Debug` shows nothing.
//! - [`Store::SecureEnclave`]: the key is made in the Secure Enclave
//!   (`kSecAttrTokenIDSecureEnclave`), usable only on this Mac and only
//!   while it is unlocked (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`,
//!   with `kSecAccessControlPrivateKeyUsage`), in the data protection
//!   keychain. An Intel Mac without a Secure Enclave gets a software P-256
//!   key in the data protection keychain with the same this-device-only
//!   access. Both stores need the keychain entitlement W-02 gives (TN3137);
//!   until then they fail.
//! - [`Store::LoginKeychain`]: until W-02, the app's software P-256 key in
//!   the user's default file-based keychain, the login keychain (TN3137).
//!   It is not this-device-only; that check stays open until W-02.
//! - LD-325 (5) (a): [`DeviceKey::make`] always makes a new key, so the
//!   public key registered at sign-up is the one made in that call; the
//!   caller names it with a label of 16 random bytes and keeps the label
//!   and the public key in local state. [`DeviceKey::open`] takes only a
//!   key whose public key equals the stored one, so a key another program
//!   planted under the label can only stop sign-in, never sign in as this
//!   Mac.
//! - E17-S3: [`DeviceKey::remove`] deletes the one key `open` would take,
//!   by its exact label and the stored public key, when this Mac drops its
//!   account data for a server (SYN-04.9).
//! - `DeviceKey::test_seam` (tests only): a software key in memory that no
//!   keychain holds (`kSecAttrIsPermanent` false, no keychain named), so no
//!   test touches a real keychain (LD-317 (2)).
//!
//! - The key-file part of a server vault (SYN-03.1 step 2): [`part_put`],
//!   [`part_get`] and [`part_remove`] keep its bytes as a generic password
//!   under the keychain service `app.larsal.vault` in the login keychain, the
//!   same store as the sign-in key until W-02, and not this-device-only until
//!   then. The caller holds them in a wiped type.
//!
//! The Secure Enclave and keychain paths are built and reviewed here; they
//! run first in Mac QA (W-08), and no cargo or Swift test calls them.

use larsal_crypto::secret::SecretBytes;
use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::item::{
    ItemSearchOptions, KeyClass, Limit, Location, Reference, SearchResult,
};
use security_framework::key::{Algorithm, GenerateKeyOptions, KeyType, SecKey, Token};
use security_framework::os::macos::keychain::SecKeychain;
use std::fmt;

/// `kSecAccessControlPrivateKeyUsage` (`SecAccessControl.h`): the key may
/// sign; Apple asks for it on every Secure Enclave key.
const PRIVATE_KEY_USAGE: usize = 1 << 30;

/// `errSecItemNotFound` (`SecBase.h`).
const NOT_FOUND: i32 = -25300;

/// The keychain service of a key-file part (AGENTS.md, Naming).
const PART_SERVICE: &str = "app.larsal.vault";

/// The length of the public key: SEC1 uncompressed, `04 ‖ X ‖ Y`.
pub const PUBLIC_KEY_LEN: usize = 65;

/// Where a device key lives (SYN-04.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Store {
    /// The Secure Enclave, this device only; on an Intel Mac without one, a
    /// software key in the data protection keychain, this device only.
    /// Needs the keychain entitlement of W-02.
    SecureEnclave,
    /// The login keychain: the app's store until W-02 gives the entitlement.
    LoginKeychain,
}

/// Why a device key call failed, in plain words. Never holds key bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// macOS refused: its error code (`SecBase.h`), for the debug log.
    Os(i64),
    /// The key's public part is not a P-256 point in the 65-byte form.
    NotP256,
    /// No key in the store has the label and the stored public key
    /// (LD-325 (5) (a)): this Mac's key is gone, or another was planted.
    Missing,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Os(code) => write!(f, "macOS refused the device key (error {code})"),
            Self::NotP256 => f.write_str("the device key is not a P-256 key"),
            Self::Missing => f.write_str("this Mac's device key is not in its store"),
        }
    }
}

impl std::error::Error for KeyError {}

fn os(code: impl Into<i64>) -> KeyError {
    KeyError::Os(code.into())
}

/// This Mac's sign-in key for one server account.
pub struct DeviceKey(SecKey);

impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceKey")
    }
}

impl DeviceKey {
    /// A new key named `label` in `store` (sign-up, SYN-04.2): never a key
    /// found there, so the public key the caller registers is this one's
    /// (LD-325 (5) (a)). The caller draws the label (16 random bytes) and
    /// keeps it with the public key.
    ///
    /// # Errors
    /// [`KeyError::Os`] when macOS refuses to make the key (before W-02,
    /// every [`Store::SecureEnclave`] call).
    pub fn make(store: Store, label: &str) -> Result<Self, KeyError> {
        let mut options = GenerateKeyOptions::default();
        options
            .set_key_type(KeyType::ec_sec_prime_random())
            .set_size_in_bits(256)
            .set_label(label);
        match store {
            Store::LoginKeychain => {
                options.set_location(Location::DefaultFileKeychain);
                make(&options)
            }
            Store::SecureEnclave => {
                options
                    .set_location(Location::DataProtectionKeychain)
                    .set_access_control(this_device_only(PRIVATE_KEY_USAGE)?)
                    .set_token(Token::SecureEnclave);
                match make(&options) {
                    // ponytail: an Intel Mac falls back on any Secure Enclave
                    // failure; narrow it to the "no Secure Enclave" code once
                    // W-08 sees it on such a Mac. Every Apple silicon Mac has
                    // one, so there a failure is an error, never a weaker key.
                    Err(_) if cfg!(target_arch = "x86_64") => {
                        options
                            .set_access_control(this_device_only(0)?)
                            .set_token(Token::Software);
                        make(&options)
                    }
                    made => made,
                }
            }
        }
    }

    /// The key named `label` in `store` whose public key is `public`, the
    /// one [`DeviceKey::make`] gave at sign-up (LD-325 (5) (a)). A key
    /// under the label with another public key is never used. Makes no key.
    ///
    /// # Errors
    /// [`KeyError::Missing`] when no key there has that public key;
    /// [`KeyError::Os`] when macOS refuses the search.
    pub fn open(
        store: Store,
        label: &str,
        public: &[u8; PUBLIC_KEY_LEN],
    ) -> Result<Self, KeyError> {
        Self::pick(find(store, label)?, public)
    }

    /// E17-S3 (SYN-04.9, the lead's ruling (6)): deletes from `store` the
    /// private key named exactly `label` whose public key is `public`, the
    /// one the local state held; a key under the label with another public
    /// key stays. None there is done (a drop that a restart finishes).
    ///
    /// # Errors
    /// [`KeyError::Os`] when macOS refuses the search or the delete.
    pub fn remove(
        store: Store,
        label: &str,
        public: &[u8; PUBLIC_KEY_LEN],
    ) -> Result<(), KeyError> {
        match Self::pick(find(store, label)?, public) {
            Ok(Self(key)) => removed(key.delete().err().map_or(0, |e| e.code())),
            Err(KeyError::Missing) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// The first of `keys` whose public key is `public`.
    fn pick(
        keys: impl IntoIterator<Item = SecKey>,
        public: &[u8; PUBLIC_KEY_LEN],
    ) -> Result<Self, KeyError> {
        keys.into_iter()
            .map(Self)
            // CRY-04.11: a pinned public key, in constant time.
            .find(|key| {
                key.public_key()
                    .is_ok_and(|p| larsal_crypto::secret::ct_eq(&p, public))
            })
            .ok_or(KeyError::Missing)
    }

    /// Tests only (LD-317 (2)): a new software P-256 key in memory. No
    /// keychain holds it (`kSecAttrIsPermanent` false, no keychain named),
    /// it is never written, and it is gone when dropped.
    ///
    /// # Errors
    /// [`KeyError::Os`] when macOS cannot make the key.
    #[cfg(any(test, feature = "test-device-key"))]
    pub fn test_seam() -> Result<Self, KeyError> {
        let mut options = GenerateKeyOptions::default();
        options
            .set_key_type(KeyType::ec_sec_prime_random())
            .set_size_in_bits(256);
        make(&options)
    }

    /// The public key as 65 SEC1 bytes, `04 ‖ X ‖ Y` (CRY-04.4).
    ///
    /// # Errors
    /// [`KeyError::NotP256`] when macOS gives no public key of that form.
    pub fn public_key(&self) -> Result<[u8; PUBLIC_KEY_LEN], KeyError> {
        let public = self.0.public_key().ok_or(KeyError::NotP256)?;
        let bytes = public.external_representation().ok_or(KeyError::NotP256)?;
        match <[u8; PUBLIC_KEY_LEN]>::try_from(bytes.bytes()) {
            Ok(key) if key.first() == Some(&0x04) => Ok(key),
            _ => Err(KeyError::NotP256),
        }
    }

    /// Signs `message`: ECDSA P-256 with SHA-256 over the message, as an
    /// X9.62 DER signature (SYN-04.1, CRY-04.4); larsal-crypto's
    /// `sign::p256_verify` checks it.
    ///
    /// # Errors
    /// [`KeyError::Os`] when macOS refuses to sign.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        self.0
            .create_signature(Algorithm::ECDSASignatureMessageX962SHA256, message)
            .map_err(|e| os(e.code() as i64))
    }
}

/// Access only while this Mac is unlocked, only on this Mac.
fn this_device_only(flags: usize) -> Result<SecAccessControl, KeyError> {
    SecAccessControl::create_with_protection(
        Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
        flags,
    )
    .map_err(|e| os(e.code()))
}

fn make(options: &GenerateKeyOptions) -> Result<DeviceKey, KeyError> {
    SecKey::new(options)
        .map(DeviceKey)
        .map_err(|e| os(e.code() as i64))
}

/// SYN-03.1 step 2: keeps a key-file part under `label`, in place of any part
/// there.
///
/// # Errors
/// [`KeyError::Os`] when macOS refuses.
pub fn part_put(label: &str, part: &SecretBytes) -> Result<(), KeyError> {
    SecKeychain::default()
        .and_then(|k| k.set_generic_password(PART_SERVICE, label, part.expose()))
        .map_err(|e| os(e.code()))
}

/// SYN-03.2: the key-file part under `label`.
///
/// # Errors
/// [`KeyError::Missing`] when there is none, [`KeyError::Os`] when macOS refuses.
pub fn part_get(label: &str) -> Result<SecretBytes, KeyError> {
    let keychain = SecKeychain::default().map_err(|e| os(e.code()))?;
    match keychain.find_generic_password(PART_SERVICE, label) {
        Ok((part, _)) => Ok(SecretBytes::new(part.as_ref().to_vec())),
        Err(e) if e.code() == NOT_FOUND => Err(KeyError::Missing),
        Err(e) => Err(os(e.code())),
    }
}

/// Removes the key-file part under `label`; none there is no error. E17-S3
/// round 2 (R1, C2-01): macOS's status of the delete is read, so a refused
/// delete is never taken for a removal; the item's secret is not read.
///
/// # Errors
/// [`KeyError::Os`] when macOS refuses.
pub fn part_remove(label: &str) -> Result<(), KeyError> {
    removed(crate::macos::keychain::generic_password_delete(
        PART_SERVICE,
        label,
    ))
}

/// E17-S3 round 2 (R1, C2-01): a keychain delete's status as a removal:
/// `errSecSuccess` and `errSecItemNotFound` (none there) removed it; any
/// other status is macOS's refusal, so the caller keeps what it would
/// forget (a drop keeps its record and tries again).
fn removed(status: i32) -> Result<(), KeyError> {
    match status {
        0 | NOT_FOUND => Ok(()),
        refused => Err(os(refused)),
    }
}

/// E17-S3 round 3 (R5, C2R2-02): a step of `generic_password_delete`
/// (`SecKeychainCopyDefault`, `SecKeychainFindGenericPassword`) that gave
/// `status` and a result reference (`null` when none). A failed step is that
/// status, never 0; a status of 0 with no result is `errSecParam` (-50).
/// `Ok` goes on to the next step.
pub(crate) fn delete_step(status: i32, null: bool) -> Result<(), i32> {
    match (status, null) {
        (0, false) => Ok(()),
        (0, true) => Err(-50),
        (refused, _) => Err(refused),
    }
}

/// Every private key named `label` in `store`.
fn find(store: Store, label: &str) -> Result<Vec<SecKey>, KeyError> {
    let mut search = ItemSearchOptions::new();
    search
        .key_class(KeyClass::private())
        .label(label)
        .load_refs(true)
        .limit(Limit::All);
    match store {
        // The data protection keychain, where Secure Enclave keys live.
        Store::SecureEnclave => search.ignore_legacy_keychains(),
        Store::LoginKeychain => {
            search.keychains(&[SecKeychain::default().map_err(|e| os(e.code()))?])
        }
    };
    match search.search() {
        Ok(found) => Ok(found
            .into_iter()
            .filter_map(|r| match r {
                SearchResult::Ref(Reference::Key(key)) => Some(key),
                _ => None,
            })
            .collect()),
        Err(e) if e.code() == NOT_FOUND => Ok(Vec::new()),
        Err(e) => Err(os(e.code())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use larsal_crypto::sign::{field_list, p256_verify};

    /// SYN-04.4's message shape: the CRY-04.2 field list.
    fn challenge() -> Vec<u8> {
        field_list(&[
            b"sync-signin-v1",
            b"https://127.0.0.1:8443",
            &[7u8; 32],
            &[9u8; 16],
        ])
        .unwrap()
    }

    /// SYN-04 T01, the story's first Check: the test-seam key signs through
    /// this file and larsal-crypto's P-256 verify accepts it (CRY-04.4); a
    /// changed message or signature byte is refused.
    #[test]
    fn syn04_t01_test_seam_key_signs_and_larsal_crypto_verifies() {
        let key = DeviceKey::test_seam().unwrap();
        let public = key.public_key().unwrap();
        assert_eq!(public[0], 0x04);
        let message = challenge();
        let signature = key.sign(&message).unwrap();
        assert!(signature.len() <= 72, "{}", signature.len());
        p256_verify(&public, &message, &signature).unwrap();

        let mut changed = message.clone();
        changed[40] ^= 1;
        assert!(p256_verify(&public, &changed, &signature).is_err());
        let mut forged = signature.clone();
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert!(p256_verify(&public, &message, &forged).is_err());
        // Another key's signature does not verify with this public key.
        let other = DeviceKey::test_seam().unwrap();
        assert_ne!(other.public_key().unwrap(), public);
        assert!(p256_verify(&public, &message, &other.sign(&message).unwrap()).is_err());
    }

    /// SYN-04.1: no call returns the private key's bytes. The only call
    /// that gives a key's bytes (`external_representation`) is made once,
    /// on the public key; the key reference is a private field, and `Debug`
    /// shows nothing.
    #[test]
    fn syn04_1_no_call_returns_the_private_key() {
        let src = include_str!("device_key.rs");
        let code = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        assert_eq!(code.matches(".external_representation()").count(), 1);
        let at = code.find(".external_representation()").unwrap();
        assert!(code[..at].trim_end().ends_with("let bytes = public"));
        assert!(code.contains("let public = self.0.public_key()"));
        assert!(code.contains("pub struct DeviceKey(SecKey);"));
        for word in [
            "impl Deref",
            "impl AsRef",
            "fn inner",
            "pub fn key",
            ".attributes()",
        ] {
            assert!(!code.contains(word), "{word}");
        }
        let key = DeviceKey::test_seam().unwrap();
        assert_eq!(format!("{key:?}"), "DeviceKey");
    }

    /// LD-325 (5) (a): a later open takes only the key whose public key is
    /// the stored one. A key planted under the label with another public
    /// key is passed over, and with no key of that public key the open is
    /// `Missing`: a planted key can stop sign-in, never sign in as this
    /// Mac. Proven with test-seam keys (LD-317 (2)): `open` is this pick
    /// over the keychain search, and `make` never searches.
    #[test]
    fn ld325_5a_open_takes_only_the_stored_public_key() {
        let mine = DeviceKey::test_seam().unwrap();
        let stored = mine.public_key().unwrap();
        let DeviceKey(planted) = DeviceKey::test_seam().unwrap();
        let DeviceKey(raw) = mine;
        let picked = DeviceKey::pick([planted.clone(), raw], &stored).unwrap();
        assert_eq!(picked.public_key().unwrap(), stored);
        assert_eq!(
            DeviceKey::pick([planted], &stored).unwrap_err(),
            KeyError::Missing
        );
        assert_eq!(
            DeviceKey::pick(Vec::new(), &stored).unwrap_err(),
            KeyError::Missing
        );
        let src = include_str!("device_key.rs");
        let body = |name: &str| {
            let start = src.find(name).unwrap();
            let end = start + src[start..].find("\n    }\n").unwrap();
            src[start..end].split_whitespace().collect::<String>()
        };
        assert!(body("pub fn open(").ends_with("{Self::pick(find(store,label)?,public)"));
        assert!(!body("pub fn make(").contains("find("));
    }

    /// E17-S3, the lead's ruling (6): the drop's one delete of a device key
    /// is the key named exactly `label` (the keychain search by label, never
    /// a prefix) that `pick` takes, the one whose public key is the stored
    /// one; a planted key under the label is never deleted, and none there
    /// is done. It deletes by the key's reference (`SecItemDelete` with
    /// `kSecValueRef`), one key, never a query that could match others.
    #[test]
    fn e17s3_remove_deletes_only_the_stored_key_by_exact_label() {
        let src = include_str!("device_key.rs");
        let code = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        let start = code.find("pub fn remove(").unwrap();
        let end = start + code[start..].find("\n    }\n").unwrap();
        let exact: String = code[start..end].split_whitespace().collect();
        assert_eq!(
            exact,
            "pubfnremove(store:Store,label:&str,public:&[u8;PUBLIC_KEY_LEN],)->Result<(),KeyError>{matchSelf::pick(find(store,label)?,public){Ok(Self(key))=>removed(key.delete().err().map_or(0,|e|e.code())),Err(KeyError::Missing)=>Ok(()),Err(e)=>Err(e),}"
        );
        assert_eq!(code.matches(".delete()").count(), 1, "this one only");
        let find = &code[code.find("fn find(").unwrap()..];
        assert!(find.contains(".label(label)"));
        for word in ["prefix", "starts_with", "contains(", "Limit::One"] {
            assert!(!find.contains(word), "{word}");
        }
    }

    /// E17-S3 round 2, the lead's ruling R1 (C2-01): a keychain delete that
    /// macOS refuses is no removal. `removed` reads the status: success and
    /// "none there" removed it; a refusal (a failed authorization, a
    /// cancelled prompt, a read-only or missing keychain, one that cannot ask
    /// the user) is `KeyError::Os` with macOS's code, so a drop keeps its
    /// record and tries again at the next start. The part's delete is that
    /// rule over the status of `SecKeychainItemDelete` on the item found
    /// (`macos/keychain.rs`), and so is the device key's. No keychain is
    /// touched here: the rule and the source shape only.
    #[test]
    fn e17s3_r1_c2_01_a_refused_keychain_delete_is_no_removal() {
        assert_eq!(removed(0), Ok(()));
        assert_eq!(removed(NOT_FOUND), Ok(()));
        // errSecAuthFailed, errSecUserCanceled, errSecReadOnly,
        // errSecNoSuchKeychain, errSecNoDefaultKeychain,
        // errSecInteractionNotAllowed, errSecParam.
        for refused in [-25293, -128, -25292, -25294, -25307, -25308, -50] {
            assert_eq!(removed(refused), Err(KeyError::Os(refused.into())));
        }
        let src = include_str!("device_key.rs");
        let code = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        let body = |name: &str| {
            let start = code.find(name).unwrap();
            let end = start + code[start..].find("\n}\n").unwrap();
            code[start..end].split_whitespace().collect::<String>()
        };
        assert!(
            body("pub fn part_remove").ends_with(
                "{removed(crate::macos::keychain::generic_password_delete(PART_SERVICE,label,))"
            ),
            "{}",
            body("pub fn part_remove")
        );
        let platform = include_str!("macos/keychain.rs");
        let delete: String = platform[platform.find("pub fn generic_password_delete").unwrap()..]
            .split_whitespace()
            .collect();
        for step in [
            "SecKeychainCopyDefault(&rawmutkeychain)",
            "SecKeychainFindGenericPassword(keychain,service_length,service.as_ptr().cast(),account_length,account.as_ptr().cast(),ptr::null_mut(),ptr::null_mut(),&rawmutitem,)",
            "letstatus=unsafe{SecKeychainItemDelete(item)};",
        ] {
            assert!(delete.contains(step), "{step}");
        }
        assert!(
            delete.ends_with("unsafe{CFRelease(item)};status}"),
            "the delete's status"
        );
    }

    /// E17-S3 round 3, the lead's ruling R5 (C2R2-02): the early returns of
    /// `generic_password_delete`. A failed `SecKeychainCopyDefault` or
    /// `SecKeychainFindGenericPassword` (a status other than 0, or 0 with a
    /// null result, `errSecParam`) is that status, never 0, so `removed`
    /// never takes a refused find or default keychain for a removal (C2-01);
    /// only 0 with a result goes on to the delete. Each step's guard is that
    /// rule (the source shape). No keychain is touched. Checker 2's mutants
    /// K2 (the find's failure returns 0) and K3 (the default keychain's
    /// failure returns 0) make it red, in the pure rule or at either guard.
    #[test]
    fn e17s3_r5_c2r2_02_a_failed_step_of_the_delete_is_its_status_never_0() {
        assert_eq!(delete_step(0, true), Err(-50), "0 with a null result");
        assert_eq!(delete_step(NOT_FOUND, true), Err(NOT_FOUND), "the find");
        // errSecNoDefaultKeychain and errSecUserCanceled from CopyDefault.
        for refused in [-25308, -128] {
            assert_eq!(delete_step(refused, true), Err(refused));
            assert_eq!(delete_step(refused, false), Err(refused));
        }
        assert_eq!(delete_step(0, false), Ok(()), "on to the delete");
        assert_eq!(removed(-50), Err(KeyError::Os((-50).into())));
        assert_eq!(removed(NOT_FOUND), Ok(()), "none there is removed");
        let platform = include_str!("macos/keychain.rs");
        let delete: String = platform[platform.find("pub fn generic_password_delete").unwrap()..]
            .split_whitespace()
            .collect();
        for guarded in [
            "letstatus=unsafe{SecKeychainCopyDefault(&rawmutkeychain)};ifletErr(refused)=delete_step(status,keychain.is_null()){returnrefused;}",
            "unsafe{CFRelease(keychain)};ifletErr(refused)=delete_step(status,item.is_null()){returnrefused;}",
        ] {
            assert!(delete.contains(guarded), "{guarded}");
        }
    }

    /// LD-317 (2): the test seam names no keychain and no token, and asks
    /// for no permanent key, so macOS keeps it in memory only. The Secure
    /// Enclave and login keychain calls are not reached from any test.
    #[test]
    fn ld317_test_seam_names_no_keychain() {
        let src = include_str!("device_key.rs");
        let start = src.find("pub fn test_seam()").unwrap();
        let seam = &src[start..start + src[start..].find("\n    }\n").unwrap()];
        // F-238: the whole body, not only banned words, so a seam that calls
        // `open` or any other keychain path fails here.
        let exact: String = seam.split_whitespace().collect();
        assert_eq!(
            exact,
            "pubfntest_seam()->Result<Self,KeyError>{letmutoptions=GenerateKeyOptions::default();options.set_key_type(KeyType::ec_sec_prime_random()).set_size_in_bits(256);make(&options)"
        );
        for word in [
            "set_location",
            "set_token",
            "set_access_control",
            "set_label",
            "find(",
        ] {
            assert!(!seam.contains(word), "{word}");
        }
        let tests = &src[src.find("#[cfg(test)]\nmod tests").unwrap()..];
        for call in [
            "part_put(",
            "part_get(",
            "part_remove(",
            "DeviceKey::open(",
            "DeviceKey::remove(",
            "Store::SecureEnclave",
            "Store::LoginKeychain",
        ] {
            assert!(
                !tests.replace(&format!("\"{call}\""), "").contains(call),
                "{call}"
            );
        }
    }
}

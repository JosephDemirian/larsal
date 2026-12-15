//! The records of the web vault's sign-in routes (WEB-03.8), each one JSON
//! object as SYN-01.8 says. The server's reply to a claim is
//! [`crate::approval::ApprovalClaimed`], its sign-in challenge a
//! [`crate::messages::Challenge`].

use crate::Error;
use crate::approval::{code_chars, strict_code};
use crate::limits::{
    AUTHENTICATOR_DATA, CREDENTIAL_ID, MAX_ATTESTATION_OBJECT, MAX_CLIENT_DATA, MAX_JSON,
    MAX_SIGNATURE, MIN_SIGNATURE,
};
use crate::messages::{
    AccountId, DeviceId, Id, Session, array, b64, byte_string, device_name_ok, id, number,
    read_record, text, write,
};
use larsal_crypto::base64::{self, Form};
use larsal_crypto::pq::SIGNATURE;
use larsal_crypto::secret::SecretBytes;
use larsal_model::json::Value;
use std::fmt;

/// `POST /v1/web/signin` (WEB-03.6): the passkey's assertion, as the browser
/// gave it.
///
/// Guarantees: the `Debug` output hides everything (SYN-01.13): with its
/// nonce, an assertion signs the browser in.
#[derive(Clone, PartialEq, Eq)]
pub struct WebSignIn {
    /// The nonce of its challenge.
    pub nonce: [u8; 32],
    /// The passkey's credential id.
    pub credential_id: Vec<u8>,
    /// The client data JSON: [`crate::webauthn::ClientData`] reads it.
    pub client_data_json: Vec<u8>,
    /// What the authenticator signed with the client data's hash:
    /// [`crate::webauthn::AuthenticatorData`] reads it.
    pub authenticator_data: Vec<u8>,
    /// The passkey's DER signature.
    pub signature: Vec<u8>,
    /// The user handle the passkey keeps; `None`, and no field, when the
    /// authenticator gave none.
    pub user_handle: Option<[u8; 64]>,
}

impl WebSignIn {
    /// Reads the record.
    ///
    /// # Errors
    /// As [`read_record`], or a missing or invalid field; only `user_handle`
    /// may be missing.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let map = read_record(bytes, MAX_JSON)?;
        let handle = map.get("user_handle");
        Ok(Self {
            nonce: array(&map, "nonce")?,
            credential_id: byte_string(&map, "credential_id", CREDENTIAL_ID)?,
            client_data_json: byte_string(&map, "client_data_json", 1..=MAX_CLIENT_DATA)?,
            authenticator_data: byte_string(&map, "authenticator_data", AUTHENTICATOR_DATA)?,
            signature: byte_string(&map, "signature", MIN_SIGNATURE..=MAX_SIGNATURE)?,
            user_handle: handle.map(|_| array(&map, "user_handle")).transpose()?,
        })
    }

    /// The record's bytes.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        let mut record = larsal_model::json!({
            "nonce": b64(&self.nonce),
            "credential_id": b64(&self.credential_id),
            "client_data_json": b64(&self.client_data_json),
            "authenticator_data": b64(&self.authenticator_data),
            "signature": b64(&self.signature)
        });
        if let (Some(handle), Value::Object(map)) = (&self.user_handle, &mut record) {
            map.insert("user_handle".to_owned(), b64(handle).into());
        }
        write(&record)
    }
}

impl fmt::Debug for WebSignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebSignIn([hidden])")
    }
}

/// The reply to a passed passkey sign-in (WEB-03.7): the session, as
/// [`Session`] writes it, with the browser's device, its account and the
/// passkey's public key, which the page checks against the assertion it just
/// made.
#[derive(Debug)]
pub struct WebSession {
    /// The browser's session.
    pub session: Session,
    /// The browser's device.
    pub device_id: DeviceId,
    /// Its account.
    pub account_id: AccountId,
    /// The passkey's public key the server checked with: 65 SEC1 bytes.
    pub public_key: [u8; 65],
}

impl WebSession {
    /// Reads the record.
    ///
    /// # Errors
    /// As [`Session::read`], or another missing or invalid field.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let map = read_record(bytes, MAX_JSON)?;
        Ok(Self {
            session: Session::read(bytes)?,
            device_id: id(&map, "device_id")?,
            account_id: id(&map, "account_id")?,
            public_key: array(&map, "public_key")?,
        })
    }

    /// The record's bytes; they hold the token, as the reply must.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        let token = base64::encode_secret(Form::Url, self.session.token.expose());
        write(&larsal_model::json!({
            "token": token.expose(),
            "idle_seconds": self.session.idle_seconds,
            "expires": self.session.expires,
            "device_id": self.device_id.to_string(),
            "account_id": self.account_id.to_string(),
            "public_key": b64(&self.public_key)
        }))
    }
}

/// The reply to a registration challenge (WEB-03.4): what the page gives
/// `navigator.credentials.create`.
///
/// Guarantees: the `Debug` output hides the challenge (SYN-01.13).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct WebRegistrationChallenge {
    /// The request the challenge is bound to: the approval's id, or the
    /// registration's on the Recovery Kit path (E20-S7).
    pub id: Id,
    /// The account the browser joins.
    pub account_id: AccountId,
    /// 32 random bytes, used once.
    pub challenge: [u8; 32],
    /// 64 random bytes for the passkey's `user.id` (WEB-03.3).
    pub user_handle: [u8; 64],
    /// The first second, on the server's clock, at which the challenge is
    /// refused.
    pub expires: u64,
}

impl WebRegistrationChallenge {
    /// Reads the record.
    ///
    /// # Errors
    /// As [`read_record`], or a missing or invalid field.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let map = read_record(bytes, MAX_JSON)?;
        Ok(Self {
            id: id(&map, "id")?,
            account_id: id(&map, "account_id")?,
            challenge: array(&map, "challenge")?,
            user_handle: array(&map, "user_handle")?,
            expires: number(&map, "expires")?,
        })
    }

    /// The record's bytes.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        write(&larsal_model::json!({
            "id": self.id.to_string(),
            "account_id": self.account_id.to_string(),
            "challenge": b64(&self.challenge),
            "user_handle": b64(&self.user_handle),
            "expires": self.expires
        }))
    }
}

impl fmt::Debug for WebRegistrationChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebRegistrationChallenge")
            .field("id", &self.id)
            .field("account_id", &self.account_id)
            .field("challenge", &format_args!("[hidden]"))
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

/// `POST /v1/web/approvals/claim` (SYN-06.15): the browser's new passkey, with
/// the approval code in the `Authorization` line.
///
/// Guarantees: the `Debug` output hides everything (SYN-01.13): the client
/// data holds the challenge.
#[derive(Clone, PartialEq, Eq)]
pub struct WebClaim {
    /// The browser's name ([`device_name_ok`]); the page sends `Browser`.
    pub device_name: String,
    /// The new passkey's credential id.
    pub credential_id: Vec<u8>,
    /// The client data JSON: [`crate::webauthn::ClientData`] reads it.
    pub client_data_json: Vec<u8>,
    /// The attestation object: [`crate::webauthn::attestation`] reads it.
    pub attestation_object: Vec<u8>,
}

impl WebClaim {
    /// Reads the record; a name [`device_name_ok`] refuses is
    /// [`Error::Invalid`].
    ///
    /// # Errors
    /// As [`read_record`], or a missing or invalid field.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let map = read_record(bytes, MAX_JSON)?;
        let name = text(&map, "device_name")?;
        if !device_name_ok(name) {
            return Err(Error::Invalid("device_name"));
        }
        Ok(Self {
            device_name: name.to_owned(),
            credential_id: byte_string(&map, "credential_id", CREDENTIAL_ID)?,
            client_data_json: byte_string(&map, "client_data_json", 1..=MAX_CLIENT_DATA)?,
            attestation_object: byte_string(
                &map,
                "attestation_object",
                1..=MAX_ATTESTATION_OBJECT,
            )?,
        })
    }

    fn value(&self) -> Value {
        larsal_model::json!({
            "device_name": self.device_name.as_str(),
            "credential_id": b64(&self.credential_id),
            "client_data_json": b64(&self.client_data_json),
            "attestation_object": b64(&self.attestation_object)
        })
    }

    /// The record's bytes.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        write(&self.value())
    }
}

impl fmt::Debug for WebClaim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebClaim([hidden])")
    }
}

/// `POST /v1/web/approvals/claim-existing` (SYN-06.17): the approval code, in
/// the body because the browser's own session is in the `Authorization` line.
///
/// Guarantees: the `Debug` output hides the code (SYN-01.13).
pub struct WebClaimExisting {
    /// The approval code's 16 bytes.
    pub code: SecretBytes,
}

impl WebClaimExisting {
    /// Reads the record; the code is its 26 base32 characters in the one form
    /// [`crate::approval::approval`] takes.
    ///
    /// # Errors
    /// As [`read_record`], or a missing or invalid code.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let map = read_record(bytes, MAX_JSON)?;
        let code = strict_code(text(&map, "code")?.as_bytes());
        Ok(Self {
            code: code.ok_or(Error::Invalid("code"))?,
        })
    }

    /// The record's bytes; they hold the code.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        write(&larsal_model::json!({"code": code_chars(&self.code).expose()}))
    }
}

impl fmt::Debug for WebClaimExisting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebClaimExisting([hidden])")
    }
}

/// `POST /v1/web/recovery/signin` (SYN-06.16): the recovery key's signature
/// over [`crate::signin::web_recovery_message`].
///
/// Guarantees: the `Debug` output hides the nonce and the signature
/// (SYN-01.13): together they sign in.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct WebRecoverySignIn {
    /// The account of the kit.
    pub account_id: AccountId,
    /// The nonce of its recovery challenge.
    pub nonce: [u8; 32],
    /// The Ed25519 signature.
    pub signature: [u8; 64],
}

impl WebRecoverySignIn {
    /// Reads the record.
    ///
    /// # Errors
    /// As [`read_record`], or a missing or invalid field.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let map = read_record(bytes, MAX_JSON)?;
        Ok(Self {
            account_id: id(&map, "account_id")?,
            nonce: array(&map, "nonce")?,
            signature: array(&map, "signature")?,
        })
    }

    /// The record's bytes.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        write(&larsal_model::json!({
            "account_id": self.account_id.to_string(),
            "nonce": b64(&self.nonce),
            "signature": b64(&self.signature)
        }))
    }
}

impl fmt::Debug for WebRecoverySignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebRecoverySignIn")
            .field("account_id", &self.account_id)
            .finish_non_exhaustive()
    }
}

/// The reply to a passed recovery sign-in of a browser (SYN-06.16 step 2).
///
/// Guarantees: the token is wiped when dropped, and the `Debug` output hides
/// it.
#[derive(Debug)]
pub struct WebRecoverySession {
    /// The recovery session's token, 32 bytes.
    pub token: SecretBytes,
    /// The first second, on the server's clock, at which it has ended.
    pub expires: u64,
    /// What the browser's device signature covers; used once.
    pub registration_id: Id,
}

impl WebRecoverySession {
    /// Reads the record.
    ///
    /// # Errors
    /// As [`read_record`], or a missing or invalid field.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let map = read_record(bytes, MAX_JSON)?;
        Ok(Self {
            token: SecretBytes::new(array::<32>(&map, "token")?.to_vec()),
            expires: number(&map, "expires")?,
            registration_id: id(&map, "registration_id")?,
        })
    }

    /// The record's bytes; they hold the token, as the reply must.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        let token = base64::encode_secret(Form::Url, self.token.expose());
        write(&larsal_model::json!({
            "token": token.expose(),
            "expires": self.expires,
            "registration_id": self.registration_id.to_string()
        }))
    }
}

/// `POST /v1/web/registration` (SYN-06.16 step 5): the new passkey, as a
/// [`WebClaim`], and the account identity key's signature over
/// [`crate::approval::device_message`] with the registration id.
///
/// Guarantees: the `Debug` output hides everything (SYN-01.13): the client
/// data holds the challenge.
#[derive(Clone, PartialEq, Eq)]
pub struct WebRegistration {
    /// The passkey and the browser's name.
    pub claim: WebClaim,
    /// The composite signature, 3,373 bytes (CRY-05.5).
    pub device_signature: Vec<u8>,
}

impl WebRegistration {
    /// Reads the record.
    ///
    /// # Errors
    /// As [`WebClaim::read`], or a missing or invalid signature.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let map = read_record(bytes, MAX_JSON)?;
        Ok(Self {
            claim: WebClaim::read(bytes)?,
            device_signature: byte_string(&map, "device_signature", SIGNATURE..=SIGNATURE)?,
        })
    }

    /// The record's bytes.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        let mut record = self.claim.value();
        if let Value::Object(map) = &mut record {
            let signature = b64(&self.device_signature);
            map.insert("device_signature".to_owned(), signature.into());
        }
        write(&record)
    }
}

impl fmt::Debug for WebRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebRegistration([hidden])")
    }
}

/// The reply to a passed registration: the browser's device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebRegistered {
    /// The new device.
    pub device_id: DeviceId,
}

impl WebRegistered {
    /// Reads the record.
    ///
    /// # Errors
    /// As [`read_record`], or a missing or invalid id.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let map = read_record(bytes, MAX_JSON)?;
        Ok(Self {
            device_id: id(&map, "device_id")?,
        })
    }

    /// The record's bytes.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        write(&larsal_model::json!({"device_id": self.device_id.to_string()}))
    }
}

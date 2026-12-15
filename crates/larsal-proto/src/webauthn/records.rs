//! The records of the web vault's sign-in routes (WEB-03.8), each one JSON
//! object as SYN-01.8 says. The server's reply to a claim is
//! [`crate::approval::ApprovalClaimed`], its sign-in challenge a
//! [`crate::messages::Challenge`].

use crate::Error;
use crate::limits::{
    AUTHENTICATOR_DATA, CREDENTIAL_ID, MAX_ATTESTATION_OBJECT, MAX_CLIENT_DATA, MAX_JSON,
    MAX_SIGNATURE, MIN_SIGNATURE,
};
use crate::messages::{
    AccountId, DeviceId, Id, Session, array, b64, byte_string, device_name_ok, id, number,
    read_record, text, write,
};
use larsal_crypto::base64::{self, Form};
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

    /// The record's bytes.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        write(&larsal_model::json!({
            "device_name": self.device_name.as_str(),
            "credential_id": b64(&self.credential_id),
            "client_data_json": b64(&self.client_data_json),
            "attestation_object": b64(&self.attestation_object)
        }))
    }
}

impl fmt::Debug for WebClaim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebClaim([hidden])")
    }
}

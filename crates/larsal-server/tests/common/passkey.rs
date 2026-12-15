//! A passkey in software and the browser around it, for the tests of WEB-03
//! (E20-S5): it writes what a page sends the server, as WebAuthn Level 3
//! sections 5.8.1 (the client data), 6.1 (the authenticator data) and 6.5
//! (the attestation object) say, part by part, so that a test changes the
//! one thing it is about. The key is larsal-crypto's `P256TestKey`, tests
//! only.

use larsal_crypto::base64::{Form, encode};
use larsal_crypto::sign::P256TestKey;
use larsal_proto::webauthn::{WebClaim, WebSignIn};

/// The flags of the authenticator data (section 6.1).
pub const UP: u8 = 0x01;
pub const UV: u8 = 0x04;
pub const BE: u8 = 0x08;
pub const BS: u8 = 0x10;
pub const AT: u8 = 0x40;
pub const ED: u8 = 0x80;

/// The client data and the first 37 bytes of the authenticator data of one
/// `navigator.credentials` call.
#[derive(Debug, Clone)]
pub struct Call {
    pub kind: &'static str,
    pub challenge: [u8; 32],
    pub origin: String,
    /// The members of the client data after `origin`, with their comma.
    pub more: &'static str,
    pub rp_id: &'static str,
    pub flags: u8,
    pub count: u32,
}

impl Call {
    pub fn client_data_json(&self) -> Vec<u8> {
        let challenge = encode(Form::Url, &self.challenge);
        let (kind, origin, more) = (self.kind, &self.origin, self.more);
        format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{origin}"{more}}}"#)
            .into_bytes()
    }

    pub fn authenticator_data(&self) -> Vec<u8> {
        let mut data = sha256(self.rp_id.as_bytes());
        data.push(self.flags);
        data.extend(self.count.to_be_bytes());
        data
    }
}

pub fn sha256(bytes: &[u8]) -> Vec<u8> {
    larsal_crypto::hash::sha256(&[bytes]).expose().to_vec()
}

/// The attestation object of format `none` around `data`.
pub fn attestation(data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).unwrap().to_be_bytes();
    let head: &[u8] = match len {
        [0, short] => &[0x58, short],
        [high, low] => &[0x59, high, low],
    };
    let fields = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData";
    [fields, head, data].concat()
}

/// The COSE map (RFC 9053 sections 2.1 and 7.1.1) of the ES256 key on P-256
/// whose 65 SEC1 bytes are `public`.
pub fn cose(public: &[u8; 65]) -> Vec<u8> {
    let (x, y) = public[1..].split_at(32);
    let head = b"\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20";
    [head, x, b"\x22\x58\x20", y].concat()
}

/// One passkey of a browser.
pub struct Passkey {
    pub key: P256TestKey,
    pub credential_id: Vec<u8>,
    /// What the server drew for it (WEB-03.3).
    pub user_handle: [u8; 64],
}

impl Passkey {
    /// A new passkey with a 32-byte credential id.
    pub fn new(user_handle: [u8; 64]) -> Self {
        Self {
            key: P256TestKey::new().unwrap(),
            credential_id: larsal_crypto::random::bytes(32).unwrap().expose().to_vec(),
            user_handle,
        }
    }

    pub fn public_key(&self) -> [u8; 65] {
        self.key.public().try_into().unwrap()
    }

    /// The authenticator data of a registration: `call`'s, then this passkey
    /// as the attested credential with the key `cose`.
    pub fn attested(&self, call: &Call, cose: &[u8]) -> Vec<u8> {
        let len = u16::try_from(self.credential_id.len()).unwrap();
        let (data, id) = (call.authenticator_data(), &self.credential_id);
        [&data, &[0; 16][..], &len.to_be_bytes(), id, cose].concat()
    }

    /// The claim of a page that made this passkey with `call`.
    pub fn claim(&self, call: &Call) -> WebClaim {
        WebClaim {
            device_name: "Browser".to_owned(),
            credential_id: self.credential_id.clone(),
            client_data_json: call.client_data_json(),
            attestation_object: attestation(&self.attested(call, &cose(&self.public_key()))),
        }
    }

    /// The sign-in of a page that got this passkey's assertion with `call`.
    pub fn sign_in(&self, call: &Call) -> WebSignIn {
        let client_data_json = call.client_data_json();
        let authenticator_data = call.authenticator_data();
        let signed = [&authenticator_data[..], &sha256(&client_data_json)].concat();
        WebSignIn {
            nonce: call.challenge,
            credential_id: self.credential_id.clone(),
            signature: self.key.sign(&signed),
            client_data_json,
            authenticator_data,
            user_handle: Some(self.user_handle),
        }
    }
}

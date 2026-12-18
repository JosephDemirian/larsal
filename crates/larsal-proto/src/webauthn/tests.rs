//! The reader on WebAuthn Level 3's published vectors and on every form it
//! refuses, and the records of the web vault's sign-in routes (WEB-03 T05,
//! T08).

#![allow(clippy::arithmetic_side_effects)]

use super::cbor::Cbor;
use super::*;
use crate::limits::MAX_CBOR_DEPTH;
use crate::messages::{Id, Session, b64};
use larsal_crypto::hash::sha256;
use larsal_crypto::secret::SecretBytes;
use larsal_crypto::sign::p256_verify;

/// The published vectors of sections 16.2 to 16.6, as hex.
const VECTORS: &str = include_str!("../../testdata/webauthn-l3-vectors.txt");

fn hex(text: &str) -> Vec<u8> {
    let digits: String = text.split_whitespace().collect();
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}

/// One value of the vector of section `section`.
fn vector(section: &str, name: &str) -> Vec<u8> {
    let (_, rest) = VECTORS.split_once(&format!("\n[{section} ")).unwrap();
    let values = rest.split("\n[").next().unwrap();
    let mut found = values
        .lines()
        .filter_map(|l| l.strip_prefix(name)?.strip_prefix(" = "));
    let value = hex(found.next().unwrap());
    assert!(found.next().is_none() && !value.is_empty());
    value
}

/// Section 16.2's attestation object with `edits` made to its authenticator
/// data, each `from` there once, and `tail` after it: one byte string of the
/// right length, so a refusal comes from the edit.
fn edited(edits: &[(&str, &str)], tail: &[u8]) -> Vec<u8> {
    let object = vector("16.2", "registration.attestationObject");
    let (head, data) = object.split_at(object.len() - 164);
    assert!(head.ends_with(&[0x58, 164]), "the byte string's head");
    let mut data = data.to_vec();
    for (from, to) in edits {
        let (from, to) = (hex(from), hex(to));
        let at: Vec<usize> = (0..=data.len() - from.len())
            .filter(|at| data[*at..].starts_with(&from))
            .collect();
        assert_eq!(at.len(), 1, "{from:x?}");
        data.splice(at[0]..at[0] + from.len(), to);
    }
    data.extend_from_slice(tail);
    let len = u16::try_from(data.len()).unwrap().to_be_bytes();
    let len = if len[0] == 0 {
        vec![0x58, len[1]]
    } else {
        vec![0x59, len[0], len[1]]
    };
    [&head[..head.len() - 2], &len, &data].concat()
}

fn refused(object: &[u8], why: &str) {
    let invalid = Err(Error::Invalid("attestation_object"));
    assert_eq!(attestation(object), invalid, "{why}");
}

/// WEB-03 T05 on the published vectors: both halves of each read, and the
/// signature of each assertion verifies with the key its registration
/// attests; one changed byte does not. Section 16.3's attestation is packed,
/// so `attestation` refuses it, and its parts are read here.
#[test]
fn web03_t05_published_vectors_read_and_their_signatures_verify() {
    for (section, framed, flags, sign_in) in [
        ("16.2", false, 0x59, 0x19),
        ("16.3", false, 0x5d, 0x09),
        ("16.4", true, 0x45, 0x05),
        ("16.5", true, 0x41, 0x05),
        ("16.6", false, 0x49, 0x0d),
    ] {
        let value = |name: &str| vector(section, name);
        for (half, kind) in [
            ("registration", "webauthn.create"),
            ("authentication", "webauthn.get"),
        ] {
            let client = ClientData::read(&value(&format!("{half}.clientDataJSON"))).unwrap();
            assert_eq!(client.kind, kind, "{section}");
            assert_eq!(client.challenge[..], value(&format!("{half}.challenge")));
            assert_eq!(client.origin, "https://example.org");
            assert_eq!(client.framed, framed, "{section}");
        }

        let object = value("registration.attestationObject");
        let mut rest = Cbor(&object);
        assert_eq!((rest.map(), rest.text()), (Some(3), Some("fmt")));
        let format = rest.text().unwrap();
        assert_eq!(rest.text(), Some("attStmt"));
        rest.skip_map().unwrap();
        assert_eq!(rest.text(), Some("authData"));
        let (data, credential) = parts(rest.bytes().unwrap()).unwrap();
        let credential = credential.unwrap();
        assert!(rest.0.is_empty());
        if section == "16.3" {
            assert_eq!(format, "packed");
            refused(&object, "a packed attestation");
        } else {
            assert_eq!(format, "none");
            let read = attestation(&object);
            assert_eq!(read, Ok((data.clone(), credential.clone())), "{section}");
        }
        assert_eq!(data.rp_id_hash, *sha256(&[b"example.org"]).expose());
        assert_eq!((data.flags, data.sign_count), (flags, 0), "{section}");
        assert_eq!(credential.id, value("registration.credential_id"));

        let signed = value("authentication.authenticatorData");
        let data = AuthenticatorData::read(&signed).unwrap();
        assert_eq!(data.rp_id_hash, *sha256(&[b"example.org"]).expose());
        assert_eq!((data.flags, data.sign_count), (sign_in, 0), "{section}");
        let client = value("authentication.clientDataJSON");
        let message = [&signed[..], sha256(&[&client]).expose()].concat();
        let signature = value("authentication.signature");
        let verify = |message: &[u8]| p256_verify(&credential.public_key, message, &signature);
        assert_eq!(verify(&message), Ok(()), "{section}");
        let mut other = message.clone();
        other[36] ^= 1;
        assert!(verify(&other).is_err(), "{section}");
    }
    // The very long credential id is the longest the standard allows.
    assert_eq!(vector("16.6", "registration.credential_id").len(), 1023);
}

/// WEB-03.5 step 20 (CRY-04.3): only an ES256 key on P-256, of exactly the
/// five labels in their one order, whose point lies on the curve.
#[test]
fn web03_5_keys_that_are_not_es256_on_p256_are_refused() {
    let object = edited(&[], &[]);
    assert_eq!(object, vector("16.2", "registration.attestationObject"));
    let (_, good) = attestation(&object).unwrap();
    assert_eq!(good.public_key[0], 4);
    let hexed = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let (x, y) = (
        hexed(&good.public_key[1..33]),
        hexed(&good.public_key[33..]),
    );
    let tail_of_y = &y[2..];
    let cose = format!("a5010203262001215820{x}225820{y}");
    let key = |to: &str| edited(&[(&cose, to)], &[]);
    assert!(attestation(&key(&cose)).is_ok());
    for (why, other) in [
        (
            "alg -8 (EdDSA)",
            format!("a5010203272001215820{x}225820{y}"),
        ),
        (
            "alg -257 (RS256)",
            format!("a50102033901002001215820{x}225820{y}"),
        ),
        ("crv 2 (P-384)", format!("a5010203262002215820{x}225820{y}")),
        ("kty 1 (OKP)", format!("a5010103262001215820{x}225820{y}")),
        (
            "an x of 33 bytes",
            format!("a501020326200121582100{x}225820{y}"),
        ),
        (
            "a y of 31 bytes",
            format!("a5010203262001215820{x}22581f{tail_of_y}"),
        ),
        (
            "a sixth label",
            format!("a6010203262001215820{x}225820{y}2300"),
        ),
        (
            "a head for six labels",
            format!("a6010203262001215820{x}225820{y}"),
        ),
        (
            "a head for four labels",
            format!("a4010203262001215820{x}225820{y}"),
        ),
        (
            "an x of 33 bytes and a y of 31, 64 together",
            format!("a5010203262001215821{x}{}22581f{tail_of_y}", &y[..2]),
        ),
        ("no alg", format!("a401022001215820{x}225820{y}")),
        ("a compressed point", format!("a5010203262001215820{x}22f5")),
        (
            "labels out of order",
            format!("a5010203262001225820{y}215820{x}"),
        ),
        (
            "a label twice",
            format!("a501020102032620012158{x}225820{y}"),
        ),
        (
            "kty in two bytes",
            format!("a501180203262001215820{x}225820{y}"),
        ),
        (
            "an indefinite-length map",
            format!("bf010203262001215820{x}225820{y}ff"),
        ),
        ("a point off the curve", {
            format!("a5010203262001215820{x}225820{x}")
        }),
    ] {
        refused(&key(&other), why);
    }
}

/// WEB-03.5 steps 13, 21, 22 and 25: attestation `none` with an empty
/// statement, one credential with an id of 16 to 1,023 bytes, and not a byte
/// more or less.
#[test]
fn web03_5_other_attestation_objects_are_refused() {
    let object = edited(&[], &[]);
    for len in 0..object.len() {
        refused(&object[..len], "cut short");
    }
    refused(&[&object[..], &[0]].concat(), "a byte too many");
    let map = |to: &[u8]| {
        // a3 "fmt" "none" "attStmt" a0, then "authData" and its bytes.
        let head = hex("a363666d74646e6f6e656761747453746d74a0");
        assert!(object.starts_with(&head));
        [to, &object[head.len()..]].concat()
    };
    for (why, head) in [
        ("packed", "a363666d74667061636b65646761747453746d74a0"),
        (
            "a statement",
            "a363666d74646e6f6e656761747453746d74a163616c6726",
        ),
        ("no statement", "a263666d74646e6f6e65"),
        ("another order", "a36761747453746d74a063666d74646e6f6e65"),
        ("a byte string", "a343666d74646e6f6e656761747453746d74a0"),
        (
            "another first name",
            "a363666d78646e6f6e656761747453746d74a0",
        ),
        (
            "another second name",
            "a363666d74646e6f6e656761747453746d78a0",
        ),
        (
            "a head for four members",
            "a463666d74646e6f6e656761747453746d74a0",
        ),
        (
            "a fourth member",
            "a463666d74646e6f6e656761747453746d74a061610063",
        ),
        (
            "an indefinite length",
            "bf63666d74646e6f6e656761747453746d74a0",
        ),
        ("a long head", "b80363666d74646e6f6e656761747453746d74a0"),
    ] {
        refused(&map(&hex(head)), why);
    }
    let mut other = object.clone();
    let at = object.windows(8).position(|w| w == b"authData").unwrap();
    other[at] = b'A';
    refused(&other, "another third name");

    let id = "0020f91f391db4c9b2fde0ea70189cba3fb63f579ba6122b33ad94ff3ec330084be4";
    let with_id = |len: usize| {
        let len16 = u16::try_from(len).unwrap();
        edited(&[(id, &format!("{len16:04x}{}", "ab".repeat(len)))], &[])
    };
    for len in [0, 15, 1024, 2000] {
        refused(&with_id(len), "the length of the credential id");
    }
    for len in [16, 1023] {
        assert_eq!(attestation(&with_id(len)).unwrap().1.id.len(), len);
    }

    let cleared = edited(&[("5900000000", "1900000000")], &[]);
    refused(&cleared, "AT clear before attested data");
    let data = hex(
        "bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b5\
         1900000000",
    );
    refused(
        &[
            &hex("a363666d74646e6f6e656761747453746d74a068617574684461746158")[..],
            &[37],
            &data,
        ]
        .concat(),
        "no credential at all",
    );
    assert!(AuthenticatorData::read(&data).is_ok());

    let mut large = object.clone();
    large.resize(MAX_ATTESTATION_OBJECT, 0);
    refused(&large, "16,384 bytes, most of them too many");
    large.push(0);
    assert_eq!(attestation(&large), Err(Error::TooLarge));
}

/// RFC 8949 in CTAP2's canonical form: extension data is one map, read past
/// whatever its values are, and refused in any other form.
#[test]
fn web03_5_extension_data_is_read_past_in_its_one_form() {
    let with = |extensions: &str| {
        let tail = hex(extensions);
        attestation(&edited(&[("5900000000", "d900000000")], &tail)).is_ok()
    };
    // MAX_CBOR_DEPTH levels with the map itself, and one more.
    let nested = |levels: usize| format!("a16161{}00", "81".repeat(levels - 1));
    assert_eq!(MAX_CBOR_DEPTH, 8);
    for (what, good) in [
        ("none", "a0".to_owned()),
        ("hmac-secret", format!("a16b{}f5", "686d61632d736563726574")),
        ("prf", "a163707266a167656e61626c6564f5".to_owned()),
        ("integers", "a3000a1818382018641904d2".to_owned()),
        ("24 before -1", "a21818002000".to_owned()),
        ("the shorter list", "a28300000000821818181800".to_owned()),
        ("floats", "a26161f93e006162fb3ff199999999999a".to_owned()),
        ("a simple value", "a16161f820".to_owned()),
        ("bytes and text", "a24161430102036162623a29".to_owned()),
        ("8 levels", nested(8)),
        (
            "a number before a shorter text",
            "a21903e800616100".to_owned(),
        ),
    ] {
        assert!(with(&good), "{what}");
    }
    for (what, bad) in [
        ("nothing", String::new()),
        ("a list", "80".to_owned()),
        ("two maps", "a0a0".to_owned()),
        ("a map cut short", "a16161".to_owned()),
        ("9 levels", nested(9)),
        ("the same key twice", "a2616100616101".to_owned()),
        ("a longer key first", "a262616100616201".to_owned()),
        ("the later key first", "a2616200616101".to_owned()),
        ("text before bytes", "a2616100416101".to_owned()),
        ("-1 before 24", "a22000181800".to_owned()),
        ("the longer list", "a28218181818008300000000".to_owned()),
        ("a long head", "b8016161f5".to_owned()),
        ("a long integer", "a161611817".to_owned()),
        ("a longer integer", "a161611900ff".to_owned()),
        ("one of 4 bytes", "a161611a0000ffff".to_owned()),
        ("one of 8 bytes", "a161611b00000000ffffffff".to_owned()),
        ("a long length", "a1780161f5".to_owned()),
        ("an indefinite map", "bf6161f5ff".to_owned()),
        ("an indefinite text", "a161617f6161ff".to_owned()),
        ("an indefinite list", "a161619fff".to_owned()),
        ("a tag", "a16161c000".to_owned()),
        ("a simple value in two bytes", "a16161f814".to_owned()),
        ("a reserved head", "a161611c".to_owned()),
        ("text that is not UTF-8", "a1616161ff".to_owned()),
        (
            "a length of 2^64 - 1",
            "a161615bffffffffffffffff".to_owned(),
        ),
        ("2^32 values", "a161619b0000000100000000".to_owned()),
    ] {
        assert!(!with(&bad), "{what}");
    }
    // Extension data without its flag, and the flag without its data.
    refused(&edited(&[], &[0xa0]), "ED clear before a map");
}

/// WEB-03.6: a sign-in's authenticator data is 37 to 4,096 bytes and attests
/// no credential.
#[test]
fn web03_6_authenticator_data_of_a_sign_in() {
    let data = vector("16.4", "authentication.authenticatorData");
    let read = AuthenticatorData::read(&data).unwrap();
    assert!(read.has(USER_PRESENT | USER_VERIFIED));
    assert!(!read.has(BACKUP_ELIGIBLE) && !read.has(USER_PRESENT | BACKED_UP));
    let with = |flags: u8, count: u32, tail: &[u8]| {
        let count = count.to_be_bytes();
        AuthenticatorData::read(&[&data[..32], &[flags], &count, tail].concat())
    };
    assert_eq!(
        with(0x05, 0x0102_0304, &[]).unwrap().sign_count,
        0x0102_0304
    );
    assert_eq!(with(0x05, u32::MAX, &[]).unwrap().sign_count, u32::MAX);
    let invalid = Err(Error::Invalid("authenticator_data"));
    for len in 0..data.len() {
        assert_eq!(AuthenticatorData::read(&data[..len]), invalid, "{len}");
    }
    assert_eq!(with(0x05, 0, &[0]), invalid, "a byte too many");
    // A credential, which section 6.1 lets only a registration attest.
    let object = vector("16.4", "registration.attestationObject");
    let attested = &object[object.len() - 164..];
    assert!(matches!(parts(attested), Some((_, Some(_)))));
    assert_eq!(AuthenticatorData::read(attested), invalid);
    // One map of `len` bytes in all, at the limit and one over.
    let extensions = |len: usize| {
        let inner = u16::try_from(len - 6).unwrap().to_be_bytes();
        [&hex("a1616159")[..], &inner, &vec![7; len - 6]].concat()
    };
    assert_eq!(extensions(300).len(), 300);
    assert!(with(0x85, 0, &extensions(4096 - 37)).is_ok());
    assert_eq!(with(0x85, 0, &extensions(4097 - 37)), invalid);
}

/// WEB-03.5 steps 5 to 10: the client data is strict UTF-8 with one byte
/// order mark dropped, one JSON object of at most 4,096 bytes, no repeated
/// key, and tells a frame of another origin.
#[test]
fn web03_5_client_data_is_one_strict_json_object() {
    let challenge = b64(&[0xfb; 32]);
    let body = |more: &str| {
        format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"https://site-a.test"{more}}}"#
        )
    };
    let read = |text: &str| ClientData::read(text.as_bytes());
    let good = read(&body("")).unwrap();
    assert_eq!(good.challenge, [0xfb; 32]);
    assert!(!good.framed);
    for (more, framed) in [
        (r#","crossOrigin":false"#, false),
        (r#","crossOrigin":true"#, true),
        (r#","topOrigin":"https://site-b.test""#, true),
        (r#","crossOrigin":false,"topOrigin":"""#, true),
        (r#","other":{"a":[1,2]}"#, false),
    ] {
        assert_eq!(read(&body(more)).unwrap().framed, framed, "{more}");
    }
    for more in [
        r#","crossOrigin":"false""#,
        r#","crossOrigin":null"#,
        r#","crossOrigin":0"#,
    ] {
        assert_eq!(read(&body(more)), Err(Error::Invalid("crossOrigin")));
    }
    let twice = body(r#","origin":"https://site-b.test""#);
    assert_eq!(read(&twice), Err(Error::NotJson));
    assert_eq!(read(&format!("[{}]", body(""))), Err(Error::NotObject));
    assert_eq!(read(&format!("\u{feff}{}", body(""))), Ok(good.clone()));
    assert!(read(&format!("\u{feff}\u{feff}{}", body(""))).is_err());
    assert!(read("").is_err());
    let mut other = body("").into_bytes();
    let at = other.iter().position(|b| *b == b'w').unwrap();
    other[at] = 0xff;
    assert_eq!(ClientData::read(&other), Err(Error::NotJson), "not UTF-8");
    for (from, to, why) in [
        (r#""type":"webauthn.get","#, "", Error::Missing("type")),
        (r#""challenge":"#, r#""c":"#, Error::Missing("challenge")),
        (r#""origin":"#, r#""o":"#, Error::Missing("origin")),
        (
            challenge.as_str(),
            &b64(&[0xfb; 31]),
            Error::Invalid("challenge"),
        ),
        (
            challenge.as_str(),
            &format!("{challenge}="),
            Error::Invalid("challenge"),
        ),
        (
            challenge.as_str(),
            &challenge.replace('-', "+"),
            Error::Invalid("challenge"),
        ),
    ] {
        assert_eq!(read(&body("").replacen(from, to, 1)), Err(why));
    }
    let mut long = body("");
    long.push_str(&" ".repeat(MAX_CLIENT_DATA - long.len()));
    assert_eq!(read(&long), Ok(good.clone()));
    let marked = |cut: usize| read(&format!("\u{feff}{}", &long[..long.len() - cut]));
    assert_eq!(marked(3), Ok(good), "the byte order mark counts");
    assert_eq!(marked(2), Err(Error::TooLarge));
    long.push(' ');
    assert_eq!(read(&long), Err(Error::TooLarge));
}

/// WEB-03.8: each record writes back to itself, ignores a field it does not
/// know, and is refused without any one of its fields or with a byte string
/// of another length; only `user_handle` may be missing.
#[test]
fn web03_8_records_round_trip_and_refusals() {
    type Read = fn(&[u8]) -> Result<Vec<u8>, Error>;
    type Fields<'a> = &'a [(&'a str, &'a [usize])];
    let sign_in = WebSignIn {
        nonce: [1; 32],
        credential_id: vec![2; 16],
        client_data_json: vec![3],
        authenticator_data: vec![4; 37],
        signature: vec![5; 8],
        user_handle: Some([6; 64]),
    };
    let challenge = WebRegistrationChallenge {
        id: Id::from_bytes([1; 16]),
        account_id: Id::from_bytes([2; 16]),
        challenge: [3; 32],
        user_handle: [4; 64],
        expires: 1_800_000_300,
    };
    let claim = WebClaim {
        device_name: "Browser".to_owned(),
        credential_id: vec![2; 1023],
        client_data_json: vec![3; 4096],
        attestation_object: vec![4; 16_384],
    };
    let session = WebSession {
        session: Session {
            token: SecretBytes::new(vec![7; 32]),
            idle_seconds: 900,
            expires: 1_800_014_400,
        },
        device_id: Id::from_bytes([1; 16]),
        account_id: Id::from_bytes([2; 16]),
        public_key: [4; 65],
    };
    let existing = WebClaimExisting {
        code: SecretBytes::new(vec![8; 16]),
    };
    let recovery = WebRecoverySignIn {
        account_id: Id::from_bytes([2; 16]),
        nonce: [1; 32],
        signature: [5; 64],
    };
    let recovered = WebRecoverySession {
        token: SecretBytes::new(vec![7; 32]),
        expires: 1_800_000_900,
        registration_id: Id::from_bytes([3; 16]),
    };
    let registration = WebRegistration {
        claim: claim.clone(),
        device_signature: vec![6; 3373],
    };
    let registered = WebRegistered {
        device_id: Id::from_bytes([1; 16]),
    };
    assert_eq!(WebSignIn::read(&sign_in.to_json()), Ok(sign_in.clone()));
    assert_eq!(
        WebRegistrationChallenge::read(&challenge.to_json()),
        Ok(challenge)
    );
    assert_eq!(WebClaim::read(&claim.to_json()), Ok(claim.clone()));
    let back = WebSession::read(&session.to_json()).unwrap();
    assert_eq!(back.session.token.expose(), &[7; 32]);
    let back = WebClaimExisting::read(&existing.to_json()).unwrap();
    assert_eq!(back.code.expose(), &[8; 16]);
    assert_eq!(WebRecoverySignIn::read(&recovery.to_json()), Ok(recovery));
    let back = WebRecoverySession::read(&recovered.to_json()).unwrap();
    assert_eq!(back.token.expose(), &[7; 32]);
    assert_eq!(back.expires, recovered.expires);
    assert_eq!(
        WebRegistration::read(&registration.to_json()),
        Ok(registration.clone())
    );
    assert_eq!(WebRegistered::read(&registered.to_json()), Ok(registered));

    // Each record, its reader, and its fields: the lengths a byte string may
    // not have, or none for another kind of field.
    let records: [(Vec<u8>, Read, Fields<'_>); 9] = [
        (
            sign_in.to_json(),
            |b| WebSignIn::read(b).map(|r| r.to_json()),
            &[
                ("nonce", &[31, 33]),
                ("credential_id", &[15, 1024]),
                ("client_data_json", &[0, 4097]),
                ("authenticator_data", &[36, 4097]),
                ("signature", &[7, 73]),
                ("user_handle", &[0, 63, 65]),
            ],
        ),
        (
            challenge.to_json(),
            |b| WebRegistrationChallenge::read(b).map(|r| r.to_json()),
            &[
                ("id", &[]),
                ("account_id", &[]),
                ("challenge", &[31, 33]),
                ("user_handle", &[0, 63, 65]),
                ("expires", &[]),
            ],
        ),
        (
            claim.to_json(),
            |b| WebClaim::read(b).map(|r| r.to_json()),
            &[
                ("device_name", &[]),
                ("credential_id", &[15, 1024]),
                ("client_data_json", &[0, 4097]),
                ("attestation_object", &[0, 16_385]),
            ],
        ),
        (
            session.to_json(),
            |b| WebSession::read(b).map(|r| r.to_json()),
            &[
                ("token", &[31, 33]),
                ("idle_seconds", &[]),
                ("expires", &[]),
                ("device_id", &[]),
                ("account_id", &[]),
                ("public_key", &[64, 66]),
            ],
        ),
        (
            existing.to_json(),
            |b| WebClaimExisting::read(b).map(|r| r.to_json()),
            &[("code", &[])],
        ),
        (
            recovery.to_json(),
            |b| WebRecoverySignIn::read(b).map(|r| r.to_json()),
            &[
                ("account_id", &[]),
                ("nonce", &[31, 33]),
                ("signature", &[63, 65]),
            ],
        ),
        (
            recovered.to_json(),
            |b| WebRecoverySession::read(b).map(|r| r.to_json()),
            &[
                ("token", &[31, 33]),
                ("expires", &[]),
                ("registration_id", &[]),
            ],
        ),
        (
            registration.to_json(),
            |b| WebRegistration::read(b).map(|r| r.to_json()),
            &[
                ("device_name", &[]),
                ("credential_id", &[15, 1024]),
                ("client_data_json", &[0, 4097]),
                ("attestation_object", &[0, 16_385]),
                ("device_signature", &[0, 64, 3372, 3374]),
            ],
        ),
        (
            registered.to_json(),
            |b| WebRegistered::read(b).map(|r| r.to_json()),
            &[("device_id", &[])],
        ),
    ];
    for (record, read, fields) in records {
        let text = String::from_utf8(record.clone()).unwrap();
        assert_eq!(text.matches("\":").count(), fields.len(), "{text}");
        assert_eq!(read(&record), Ok(record.clone()));
        let more = text.replacen('{', r#"{"later":[1],"#, 1);
        assert_eq!(read(more.as_bytes()), Ok(record.clone()));
        for (field, lengths) in fields {
            let name = format!("\"{field}\":");
            let gone = text.replacen(&name, "\"x\":", 1);
            match read(gone.as_bytes()) {
                Ok(_) => assert_eq!(*field, "user_handle"),
                Err(why) => assert_eq!(why, Error::Missing(field)),
            }
            let (before, rest) = text.split_once(&name).unwrap();
            let after = &rest[rest.find([',', '}']).unwrap()..];
            let with = |value: &str| read(format!("{before}{name}{value}{after}").as_bytes());
            assert_eq!(with("true"), Err(Error::Invalid(field)));
            for len in *lengths {
                let value = format!("\"{}\"", b64(&vec![1; *len]));
                assert_eq!(with(&value), Err(Error::Invalid(field)), "{field} {len}");
            }
        }
    }
    let named = |name: &str| {
        let claim = WebClaim {
            device_name: name.to_owned(),
            ..claim.clone()
        };
        WebClaim::read(&claim.to_json()).map(|_| ())
    };
    for bad in ["", "a\nb", &"a".repeat(65)] {
        assert_eq!(named(bad), Err(Error::Invalid("device_name")), "{bad:?}");
    }
    let none = WebSignIn {
        user_handle: None,
        ..sign_in.clone()
    };
    assert_eq!(WebSignIn::read(&none.to_json()), Ok(none));

    // SYN-06.17: the code as the approval routes take it, in one form only.
    let sent = String::from_utf8(existing.to_json()).unwrap();
    let code = "BAEAQCAIBAEAQCAIBAEAQCAIBA";
    assert_eq!(sent, format!(r#"{{"code":"{code}"}}"#));
    for bad in [
        &code.to_lowercase(),
        &code[1..],
        "BAEA QCAI BAEA QCAI BAEA QCAI BA",
        "BAEA-QCAI-BAEA-QCAI-BAEA-QCAI-BA",
        "BAEAQCAIBAEAQCAIBAEAQCAIBB",
        "BAEAQCAIBAEAQCAIBAEAQCAIB1",
        "BAEAQCAIBAEAQCAIBAEAQCAIBA======",
        "",
    ] {
        let sent = sent.replacen(code, bad, 1);
        let read = WebClaimExisting::read(sent.as_bytes());
        assert_eq!(read.err(), Some(Error::Invalid("code")), "{bad}");
    }

    // SYN-01.13: no challenge, code, token or signature in a `Debug` text.
    assert_eq!(format!("{sign_in:?}"), "WebSignIn([hidden])");
    assert_eq!(format!("{claim:?}"), "WebClaim([hidden])");
    assert_eq!(format!("{existing:?}"), "WebClaimExisting([hidden])");
    assert_eq!(format!("{registration:?}"), "WebRegistration([hidden])");
    let shown = format!("{recovery:?}");
    assert!(
        !shown.contains("1, 1") && !shown.contains("5, 5"),
        "{shown}"
    );
    let shown = format!("{recovered:?}");
    assert!(
        shown.contains("[hidden]") && !shown.contains("7, 7"),
        "{shown}"
    );
    let client = vector("16.2", "registration.clientDataJSON");
    let client = ClientData::read(&client).unwrap();
    assert_eq!(format!("{client:?}"), "ClientData([hidden])");
    let shown = format!("{challenge:?}{session:?}");
    assert_eq!(shown.matches("[hidden]").count(), 2, "{shown}");
    assert!(
        !shown.contains("3, 3") && !shown.contains("7, 7"),
        "{shown}"
    );
}

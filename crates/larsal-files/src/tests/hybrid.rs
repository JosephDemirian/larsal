//! FIL-01.23 and CRY-05.12 at this layer (E25-S4): age's hybrid recipient,
//! read and written exactly as the cards say, and never mixed with X25519.

use super::*;
use crate::armor::Source;
use crate::decrypt::HYBRID_LABEL;
use crate::encrypt::encrypt_file_with;
use crate::fsio::{OutputFolder, SourceFile};
use crate::header::{self, Stanza};
use crate::keys::{Key, generate_identity};
use larsal_crypto::{hash, pq};
use std::cell::Cell;

const MSG_FILE_DECRYPT: &str =
    "This file could not be decrypted. Check the passphrase or file key and try again.";
const W_QS_07: &str = "A file for quantum-safe keys can't also go to older keys. Remove the older keys, or send separate files.";

fn stanzas_of(data: &[u8]) -> Result<Vec<Stanza>, Failure> {
    let mut src = Source::detect(Cursor::new(data))?;
    Ok(header::read(&mut src)?.stanzas)
}

fn pq_key(identity: &str) -> Vec<u8> {
    match pq_rec(identity).0 {
        Key::Hybrid(key) => key.into_vec(),
        Key::X25519(_) => unreachable!(),
    }
}

/// A whole file to the demo file key, with one hybrid stanza of any enc and
/// body, and any stanzas after it.
fn hybrid_file(enc: &[u8], body: &[u8], extra: &[u8]) -> Vec<u8> {
    let file_key = demo_file_key();
    let mut stanzas = raw_stanza(&format!("mlkem768x25519 {}", b64(enc)), body);
    stanzas.extend_from_slice(extra);
    let mut file = sealed_header(&file_key, &stanzas);
    file.extend(payload_of(&payload_key(&file_key, &NONCE), &NONCE, PLAIN));
    file
}

/// enc and body of the demo file key sealed to `PQ_A` with `info`.
fn sealed_to_a(info: &[u8]) -> (Vec<u8>, Vec<u8>) {
    pq::seal(&pq_key(PQ_A), info, demo_file_key().expose()).unwrap()
}

#[test]
fn fil01_t23_cry05_t21_a_hybrid_recipient_opens_and_its_stanza_has_the_cards_shape() {
    let file = seal_to(PLAIN, &[pq_rec(PQ_A)]);
    // One stanza, `-> mlkem768x25519 <enc>`: 1,494 characters of canonical
    // base64 for 1,120 bytes, then the 32-byte body on its own line.
    let stanzas = stanzas_of(&file).unwrap();
    let [Stanza::Hybrid { enc, body }] = &stanzas[..] else {
        panic!("one hybrid stanza: {stanzas:?}");
    };
    assert_eq!((enc.len(), body.len()), (1120, 32));
    let text = String::from_utf8_lossy(&file[..header_end(&file)]).into_owned();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "age-encryption.org/v1");
    assert_eq!(lines[1], format!("-> mlkem768x25519 {}", b64(&enc[..])));
    assert_eq!(lines[1].len(), "-> mlkem768x25519 ".len() + 1494);
    assert_eq!(lines[2], b64(body));
    assert!(lines[3].starts_with("--- "));
    assert_eq!(lines.len(), 4, "no other stanza: no classical fallback");
    // Opens with its identity, and with nothing else.
    assert_eq!(open(&file, &Unlock::Identities(&ids(PQ_A))).unwrap(), PLAIN);
    for other in [PQ_B, ID_A] {
        assert_eq!(
            refused(&file, &Unlock::Identities(&ids(other))),
            Failure::NoMatch
        );
    }
    // HPKE SealBase with the card's info and empty associated data: the
    // vendored open with the same inputs gives the file key back.
    let keys = ids(PQ_A);
    let file_key = pq::open(&keys.hybrid[0], &enc[..], HYBRID_LABEL, body).unwrap();
    assert_eq!(file_key.len(), 16);
}

#[test]
fn fil01_t23_cry05_t21_a_changed_enc_or_a_31_byte_body_is_msg_file_decrypt() {
    let keys = ids(PQ_A);
    let unlock = Unlock::Identities(&keys);
    let (enc, body) = sealed_to_a(HYBRID_LABEL);
    assert_eq!(
        open(&hybrid_file(&enc, &body, b""), &unlock).unwrap(),
        PLAIN
    );
    // enc changed by one byte, in its ML-KEM part and in its X25519 part.
    for at in [75, 1100] {
        let mut changed = enc.clone();
        changed[at] ^= 0x01;
        let file = hybrid_file(&changed, &body, b"");
        assert_eq!(refused(&file, &unlock), Failure::NoMatch, "byte {at}");
    }
    // A body of 31 bytes: refused when the header is read.
    let file = hybrid_file(&enc, &body[..31], b"");
    assert_eq!(stanzas_of(&file).err(), Some(Failure::Header));
    assert_eq!(refused(&file, &unlock), Failure::Header);
    // Every one is the one message, and a file opened from none of them.
    assert_eq!(Error::from(Failure::NoMatch).to_string(), MSG_FILE_DECRYPT);
    assert_eq!(Error::from(Failure::Header).to_string(), MSG_FILE_DECRYPT);
}

#[test]
fn fil01_t23_cry05_12_enc_and_body_lengths_are_checked_before_any_work() {
    let (enc, body) = sealed_to_a(HYBRID_LABEL);
    let longer_enc = [&enc[..], &[0]].concat();
    let longer_body = [&body[..], &[0]].concat();
    for (what, e, b) in [
        ("enc of 1,119 bytes", &enc[..1119], &body[..]),
        ("enc of 1,121 bytes", &longer_enc[..], &body[..]),
        ("body of 31 bytes", &enc[..], &body[..31]),
        ("body of 33 bytes", &enc[..], &longer_body[..]),
        ("an X25519 share for enc", &enc[..32], &body[..]),
    ] {
        // The header reader refuses it: no identity is tried, no KEM runs.
        let file = hybrid_file(e, b, b"");
        assert_eq!(stanzas_of(&file).err(), Some(Failure::Header), "{what}");
        assert_eq!(
            refused(&file, &Unlock::Identities(&ids(PQ_A))),
            Failure::Header,
            "{what}"
        );
    }
    // enc in base64 that is not canonical (a padding bit set in its last
    // character), or padded, and a second argument, or none.
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let text = b64(&enc);
    let last = ALPHABET
        .iter()
        .position(|c| *c == *text.as_bytes().last().unwrap())
        .unwrap();
    assert_eq!(last & 0x0f, 0, "1,120 bytes leave 4 padding bits");
    let bent = format!("{}{}", &text[..text.len() - 1], ALPHABET[last | 1] as char);
    for args in [
        format!("mlkem768x25519 {bent}"),
        format!("mlkem768x25519 {text}=="),
        format!("mlkem768x25519 {text} extra"),
        "mlkem768x25519".to_string(),
    ] {
        let file_key = demo_file_key();
        let mut file = sealed_header(&file_key, &raw_stanza(&args, &body));
        file.extend(payload_of(&payload_key(&file_key, &NONCE), &NONCE, PLAIN));
        assert_eq!(stanzas_of(&file).err(), Some(Failure::Header), "{args:.40}");
    }
}

#[test]
fn fil01_t23_cry05_12_the_hpke_info_is_the_cards_ascii_label() {
    assert_eq!(HYBRID_LABEL, b"age-encryption.org/mlkem768x25519");
    let keys = ids(PQ_A);
    let unlock = Unlock::Identities(&keys);
    let (enc, body) = sealed_to_a(HYBRID_LABEL);
    assert_eq!(
        open(&hybrid_file(&enc, &body, b""), &unlock).unwrap(),
        PLAIN
    );
    for info in [
        &b"age-encryption.org/v1/mlkem768x25519"[..],
        b"age-encryption.org/MLKEM768X25519",
        b"age-encryption.org/v1/X25519",
        b"",
    ] {
        let (enc, body) = sealed_to_a(info);
        assert_eq!(
            refused(&hybrid_file(&enc, &body, b""), &unlock),
            Failure::NoMatch
        );
    }
}

#[test]
fn fil01_t23_cry05_t22_a_mixed_list_is_refused_with_w_qs_07_before_any_output() {
    assert_eq!(Error::MixedRecipients.to_string(), W_QS_07);
    for list in [[pq_rec(PQ_A), rec(ID_A)], [rec(ID_B), pq_rec(PQ_B)]] {
        let lock = Lock::Recipients(&list);
        let calls = Cell::new(0);
        let mut draw = |n: usize| {
            calls.set(calls.get() + 1);
            random::bytes(n)
        };
        let mut stream = Vec::new();
        let result =
            encrypt_stream_with(&mut draw, LOW, &mut &*PLAIN, &mut stream, &lock, &mut keep);
        assert_eq!(result, Err(Error::MixedRecipients));
        assert!(stream.is_empty(), "not a byte");
        // The road to a new file: no file and no temporary file.
        let t = Temp::new();
        let source = SourceFile::open(&t.file("demo.bin", PLAIN)).unwrap();
        let out = t.sub("out");
        let folder = OutputFolder::open(&out).unwrap();
        watch::take();
        let result = encrypt_file_with(
            &mut draw,
            LOW,
            source,
            &folder,
            "demo.age".as_ref(),
            &lock,
            &mut keep,
        );
        assert_eq!(result, Err(Error::MixedRecipients));
        assert!(names_in(&out).is_empty(), "nothing in the folder");
        assert!(no_output(&watch::take()));
        assert_eq!(calls.get(), 0, "no key was drawn");
    }
    // Controls: all hybrid, or all X25519, are written and open.
    let both = seal_to(PLAIN, &[pq_rec(PQ_A), pq_rec(PQ_B)]);
    for id in [PQ_A, PQ_B] {
        assert_eq!(open(&both, &Unlock::Identities(&ids(id))).unwrap(), PLAIN);
    }
    let classical = seal_to(PLAIN, &[rec(ID_A), rec(ID_B)]);
    assert_eq!(
        open(&classical, &Unlock::Identities(&ids(ID_B))).unwrap(),
        PLAIN
    );
}

#[test]
fn fil01_t23_a_file_with_a_hybrid_and_an_x25519_stanza_opens_with_either_identity() {
    // Larsal never writes one (above); a file from elsewhere may hold both.
    let (enc, body) = sealed_to_a(HYBRID_LABEL);
    let x = x_stanza(&demo_file_key(), &rec(ID_A), 9);
    let file = hybrid_file(&enc, &body, &x);
    for id in [PQ_A, ID_A] {
        assert_eq!(open(&file, &Unlock::Identities(&ids(id))).unwrap(), PLAIN);
    }
    for id in [PQ_B, ID_B] {
        assert_eq!(
            refused(&file, &Unlock::Identities(&ids(id))),
            Failure::NoMatch
        );
    }
    // One list with both kinds of identity opens either kind of file.
    let list = format!("{ID_B}\n{PQ_A}\n");
    let keys = Identities::from_list(list.as_bytes()).unwrap();
    assert_eq!(format!("{keys:?}"), "Identities(2)");
    for to in [rec(ID_B), pq_rec(PQ_A)] {
        let file = seal_to(PLAIN, &[to]);
        assert_eq!(open(&file, &Unlock::Identities(&keys)).unwrap(), PLAIN);
    }
}

#[test]
fn fil01_t23_cry05_t32_a_new_file_key_is_hybrid() {
    let (private, public) = generate_identity().unwrap();
    assert!(private.expose().starts_with("AGE-SECRET-KEY-PQ-1"));
    assert_eq!(private.expose().len(), 77);
    assert!(public.is_hybrid(), "a new key is labelled W-QS-05");
    let text = public.to_text().unwrap();
    assert!(text.starts_with("age1pq1") && text.len() == 1959);
    assert_eq!(Recipient::parse(&text).unwrap(), public);
    let file = seal_to(PLAIN, &[public]);
    assert!(matches!(
        &stanzas_of(&file).unwrap()[..],
        [Stanza::Hybrid { .. }]
    ));
    let keys = Identities::single(&private).unwrap();
    assert_eq!(open(&file, &Unlock::Identities(&keys)).unwrap(), PLAIN);
    // X25519 recipients still read, and say they are not hybrid.
    assert!(!rec(ID_A).is_hybrid());
    assert!(!Recipient::parse(REC_A).unwrap().is_hybrid());
}

#[test]
fn fil01_t23_cry05_12_hybrid_text_is_original_bech32_and_nothing_else_is_tried() {
    // The tool's recipient for PQ_A, from Larsal's own key and text.
    let ours = pq_rec(PQ_A).to_text().unwrap();
    assert!(ours.starts_with(PQ_A_REC_START));
    let sum = hash::sha256(&[ours.as_bytes()]);
    let hexed: String = sum.expose().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hexed, PQ_A_REC_SHA256);
    let parsed = Recipient::parse(&ours).unwrap();
    assert!(parsed.is_hybrid());
    assert_eq!(parsed.to_text().unwrap(), ours);
    assert_eq!(
        Recipient::parse(&ours.to_ascii_uppercase()).unwrap(),
        parsed
    );
    // Identities in both cases.
    assert!(Identities::single(&secret(&PQ_A.to_ascii_lowercase())).is_ok());
    for bad in [
        // Mixed case, one character changed, cut, and the X25519 prefix.
        ours.replacen("age1pq1", "Age1pq1", 1),
        ours.replacen("age1pq1p", "age1pq1q", 1),
        ours[..ours.len() - 1].to_string(),
        ours.replacen("age1pq1", "age1", 1),
        // The hybrid prefix on 32 bytes, as FIL-01-T20 tried.
        "age1pq1q73he0q5yzfu3d64msd3p6rvksnrwjk3d2598mgtmlqt9wrdr37q2vrn72".to_string(),
        // A tagged recipient text: refused, never emulated.
        larsal_crypto::bech32::encode_lower("age1tag", &[2; 33]).unwrap(),
    ] {
        assert_eq!(Recipient::parse(&bad), Err(Error::Recipient), "{bad:.30}");
    }
    for bad in [
        "AGE-SECRET-KEY-PQ-1QQQQQQQQQQ".to_string(),
        PQ_A.replacen("AGE-SECRET-KEY-PQ-1", "Age-SECRET-KEY-PQ-1", 1),
        PQ_A.replacen("AGE-SECRET-KEY-PQ-1A", "AGE-SECRET-KEY-PQ-1Q", 1),
        PQ_A.replacen("-PQ-", "-PZ-", 1),
    ] {
        assert_eq!(
            Identities::single(&secret(&bad)).map(|_| ()),
            Err(Error::Decrypt),
            "{bad:.30}"
        );
    }
    // A hybrid-only file and an X25519 identity: no match, and nothing else
    // is tried in its place. A malformed hybrid stanza fails the file.
    let only = seal_to(PLAIN, &[pq_rec(PQ_A)]);
    assert_eq!(
        refused(&only, &Unlock::Identities(&ids(ID_A))),
        Failure::NoMatch
    );
    let file_key = demo_file_key();
    let mut file = sealed_header(&file_key, &raw_stanza("mlkem768x25519 demo", &[9; 32]));
    file.extend(payload_of(&payload_key(&file_key, &NONCE), &NONCE, PLAIN));
    assert_eq!(
        refused(&file, &Unlock::Identities(&ids(ID_A))),
        Failure::Header
    );
    // Another case of the type, or a tagged type, is an unknown stanza.
    for kind in ["MLKEM768X25519", "mlkem768p256tag", "p256tag"] {
        let (enc, body) = sealed_to_a(HYBRID_LABEL);
        let stanza = raw_stanza(&format!("{kind} {}", b64(&enc)), &body);
        let mut file = sealed_header(&file_key, &stanza);
        file.extend(payload_of(&payload_key(&file_key, &NONCE), &NONCE, PLAIN));
        assert!(matches!(&stanzas_of(&file).unwrap()[..], [Stanza::Other]));
        assert_eq!(
            refused(&file, &Unlock::Identities(&ids(PQ_A))),
            Failure::NoMatch,
            "{kind}"
        );
    }
}

#[test]
fn fil01_t23_fil01_11_a_low_order_x25519_part_of_enc_fails_the_file() {
    let keys = ids(PQ_A);
    let (enc, body) = sealed_to_a(HYBRID_LABEL);
    for low in [[0u8; 32], {
        let mut one = [0u8; 32];
        one[0] = 1;
        one
    }] {
        let mut bad = enc.clone();
        bad[1088..].copy_from_slice(&low);
        let file = hybrid_file(&bad, &body, b"");
        assert_eq!(refused(&file, &Unlock::Identities(&keys)), Failure::Header);
    }
}

/// The seven low-order X25519 encodings of
/// `fil01_t11_low_order_share_and_one_bit_bad_mac_are_generic` (RFC 7748
/// section 6.1's list and its non-canonical forms).
pub(super) const LOW_ORDER: [&str; 7] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

/// One of [`LOW_ORDER`] as its 32 bytes.
pub(super) fn low_order_point(point: &str) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&point[2 * i..2 * i + 2], 16).unwrap();
    }
    bytes
}

/// `PQ_A`'s key with each of [`LOW_ORDER`] as its X25519 part, and the key of
/// 1,216 zero bytes.
fn low_order_keys() -> Vec<(String, Vec<u8>)> {
    let good = pq_key(PQ_A);
    let mut keys = vec![("1,216 zero bytes".to_string(), vec![0u8; good.len()])];
    for point in LOW_ORDER {
        let mut key = good.clone();
        let at = key.len() - 32;
        key[at..].copy_from_slice(&low_order_point(point));
        keys.push((point.to_string(), key));
    }
    keys
}

#[test]
fn fil01_t11_fil01_23_a_low_order_x25519_part_of_a_hybrid_key_is_refused_at_parse_and_at_write() {
    for (what, key) in low_order_keys() {
        // Its text is well-formed Bech32 of the right length: only the key's
        // check refuses it, in either case.
        let text = larsal_crypto::bech32::encode_long_lower(&key).unwrap();
        assert_eq!(text.len(), 1959, "{what}");
        assert_eq!(Recipient::parse(&text), Err(Error::Recipient), "{what}");
        assert_eq!(
            Recipient::parse(&text.to_ascii_uppercase()),
            Err(Error::Recipient),
            "{what}"
        );
        // Handed to the writer directly: refused again at writing, before any
        // output byte, file or temporary file is written. The file key may be
        // drawn by then, the payload nonce never: the draws are counted.
        let list = [Recipient(Key::Hybrid(key.into_boxed_slice()))];
        let lock = Lock::Recipients(&list);
        let mut stream = Vec::new();
        let mut sizes = Vec::new();
        let result = encrypt_stream_with(
            &mut |n: usize| {
                sizes.push(n);
                random::bytes(n)
            },
            LOW,
            &mut &*PLAIN,
            &mut stream,
            &lock,
            &mut keep,
        );
        assert_eq!(result, Err(Error::Recipient), "{what}");
        assert!(matches!(sizes[..], [] | [16]), "{what}: drew {sizes:?}");
        assert!(stream.is_empty(), "{what}");
        let t = Temp::new();
        let source = SourceFile::open(&t.file("demo.bin", PLAIN)).unwrap();
        let out = t.sub("out");
        let folder = OutputFolder::open(&out).unwrap();
        watch::take();
        let mut sizes = Vec::new();
        let result = encrypt_file_with(
            &mut |n: usize| {
                sizes.push(n);
                random::bytes(n)
            },
            LOW,
            source,
            &folder,
            "demo.age".as_ref(),
            &lock,
            &mut keep,
        );
        assert_eq!(result, Err(Error::Recipient), "{what}");
        assert!(matches!(sizes[..], [] | [16]), "{what}: drew {sizes:?}");
        assert!(names_in(&out).is_empty(), "{what}");
        assert!(no_output(&watch::take()), "{what}");
    }
    // Control: the same key with its own X25519 part reads and is written.
    let text = larsal_crypto::bech32::encode_long_lower(&pq_key(PQ_A)).unwrap();
    assert_eq!(Recipient::parse(&text).unwrap(), pq_rec(PQ_A));
    let file = seal_to(PLAIN, &[Recipient::parse(&text).unwrap()]);
    assert_eq!(open(&file, &Unlock::Identities(&ids(PQ_A))).unwrap(), PLAIN);
}

// --- E25-S6: the Red team's attacks -----------------------------------------

/// E25-S6 attack (2) at the file layer (FIL-01.23, CRY-05.12): Bech32 text
/// whose checksum is right but whose key is malformed. An `age1pq` recipient
/// whose ML-KEM part has coefficient 0 at 3,329 (q) or 4,095 fails FIPS
/// 203's modulus check, so it is refused at parse and nothing is sealed to
/// it; an `AGE-SECRET-KEY-PQ-` identity of a 31- or 33-byte seed is no
/// identity. Controls: the same encoders give back the real recipient and
/// identity, and 3,328 (q - 1) still parses.
#[test]
fn cry05_rt_age1pq_with_a_right_checksum_but_a_malformed_key_or_seed_is_refused() {
    use larsal_crypto::bech32;
    let real = pq_rec(PQ_A).to_text().unwrap();
    let key = bech32::decode_long(&real).unwrap();
    assert_eq!(bech32::encode_long_lower(&key).unwrap(), real, "control");
    let with = |value: u16| {
        let [low, high] = value.to_le_bytes();
        let mut k = key.clone();
        k[0] = low;
        k[1] = (k[1] & 0xf0) | high;
        bech32::encode_long_lower(&k).unwrap()
    };
    assert!(Recipient::parse(&with(3328)).is_ok(), "control: q - 1");
    for value in [3329, 4095] {
        let text = with(value);
        assert_eq!(
            bech32::decode_long(&text).map(|k| k.len()),
            Ok(pq::PUBLIC_KEY)
        );
        assert_eq!(
            Recipient::parse(&text),
            Err(Error::Recipient),
            "coefficient {value}"
        );
    }
    let mut read = ids(PQ_A);
    let seed = read.hybrid.remove(0);
    let again = bech32::encode_upper_secret("AGE-SECRET-KEY-PQ-", &seed).unwrap();
    assert_eq!(again.expose(), PQ_A, "control");
    for (what, bytes) in [
        ("a 31-byte seed", seed.expose()[..31].to_vec()),
        ("a 33-byte seed", [seed.expose(), &[0][..]].concat()),
    ] {
        let text =
            bech32::encode_upper_secret("AGE-SECRET-KEY-PQ-", &SecretBytes::new(bytes)).unwrap();
        assert_eq!(
            Identities::single(&secret(text.expose())).map(|_| ()),
            Err(Error::Decrypt),
            "{what}"
        );
    }
}

// --- E25-S6: the Builder (F-892) ----------------------------------------------

/// E25-S6, F-892 (E25-S4 ruling (d)): a hybrid header tried with hybrid
/// identities that are none of its recipients makes one contributory check
/// per stanza, not one per (stanza, identity) pair, since the check does not
/// depend on the identity (FIL-01.11); and `control` is asked before each
/// stanza, so a cancel ends the header's work there, with `Cancelled`.
#[test]
fn cry05_rt_f892_one_contributory_check_per_stanza_and_a_safe_point_before_each() {
    let to: Vec<Recipient> = (0..3).map(|_| generate_identity().unwrap().1).collect();
    let file = seal_to(PLAIN, &to);
    let mut list = String::new();
    for _ in 0..4 {
        list.push_str(generate_identity().unwrap().0.expose());
        list.push('\n');
    }
    let others = Identities::from_list(list.as_bytes()).unwrap();
    assert_eq!(others.hybrid.len(), 4);
    crate::decrypt::enc_probe::take();
    assert_eq!(
        refused(&file, &Unlock::Identities(&others)),
        Failure::NoMatch
    );
    assert_eq!(crate::decrypt::enc_probe::take(), 3, "one check per stanza");
    let mut asked = 0;
    let result = snapshot(&file).unlock_until(&Unlock::Identities(&others), &mut |phase, done| {
        assert_eq!((phase, done), (Phase::Validate, 0));
        asked += 1;
        asked < 2
    });
    assert!(matches!(result, Err(Failure::Other(Error::Cancelled))));
    assert_eq!(asked, 2, "asked before the first and the second stanza");
    assert_eq!(
        crate::decrypt::enc_probe::take(),
        1,
        "the first stanza only"
    );
}

// --- E25-S6 round 2 (R2-2) ---------------------------------------------------

/// E25-S6 round 2, R2-2 (Checker 1 C1-F2, E25-S4's C1R2-F4; CRY-05.12,
/// FIL-01.23): an `age1pq` recipient whose ML-KEM t-hat is all zero, with
/// its own rho or a zero one and its real X25519 part, has a right checksum
/// and passes FIPS 203's checks, yet anyone could open the ML-KEM half of a
/// file to it. It is refused at parse, so no screen labels it W-QS-05 and
/// nothing is sealed to it. Control: the real recipient text parses and a
/// file to it opens.
#[test]
fn cry05_12_r2_2_an_age1pq_recipient_whose_mlkem_t_hat_is_all_zero_is_refused() {
    use larsal_crypto::bech32;
    let real = pq_rec(PQ_A).to_text().unwrap();
    let key = bech32::decode_long(&real).unwrap();
    for (what, zeros) in [
        ("t-hat zero", 1152),
        ("t-hat and rho zero", pq::PUBLIC_KEY - 32),
    ] {
        let mut bad = key.clone();
        bad[..zeros].fill(0);
        let text = bech32::encode_long_lower(&bad).unwrap();
        assert_eq!(bech32::decode_long(&text).ok(), Some(bad.clone()), "{what}");
        assert_eq!(Recipient::parse(&text), Err(Error::Recipient), "{what}");
    }
    let to = Recipient::parse(&real).unwrap();
    assert!(to.is_hybrid(), "control");
    let file = seal_to(PLAIN, &[to]);
    assert_eq!(open(&file, &Unlock::Identities(&ids(PQ_A))).unwrap(), PLAIN);
}

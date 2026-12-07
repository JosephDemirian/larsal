//! CRY-05 tests that E25-S5 owns for Larsal's X25519MLKEM768 group: the
//! known answers of CRY-05.16 (ACVP ML-KEM-768 keyGen and encapDecap, the
//! Wycheproof `test` and `encaps` cases, RFC 7748 section 6.1's X25519
//! keys), the refusals and fresh draws of CRY-05.11, and the secrets and
//! worker threads of CRY-05.17 (T27, T27b, T27c, T27d). The vector files
//! and where each comes from: tests/data/pq/README.md; each test checks its
//! file's SHA-256 before reading it.
#![allow(clippy::arithmetic_side_effects, deprecated)]

use super::*;
use larsal_platform::memory::copies_in_memory;
use ml_kem::ExpandedKeyEncoding as _;
use std::collections::BTreeSet;
use std::hint::black_box;

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hexed(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const MLKEM_ACVP: (&str, &str) = (
    "mlkem768-acvp.txt",
    "491953645a0d8be76ce5abe3b71606c8948b08e88d8b2131925b7a5a6bcd271f",
);
const MLKEM_WYCHEPROOF: (&str, &str) = (
    "mlkem768-wycheproof.txt",
    "d1da45e27e10ad0a5f51499b43a07b9ffb65a25f986af8a23211c7118eabdfa2",
);

/// A vector file of tests/data/pq, read after its SHA-256 is checked.
fn pinned((name, sha256): (&str, &str)) -> String {
    let path = format!("{}/tests/data/pq/{name}", env!("CARGO_MANIFEST_DIR"));
    let file = std::fs::read(&path).unwrap();
    assert_eq!(
        hexed(crate::hash::sha256(&[&file]).expose()),
        sha256,
        "{name} changed"
    );
    String::from_utf8(file).unwrap()
}

/// One line of a cut file: its kind and its fields, the fields of the
/// `group` line above it first (a line's own field wins).
struct Rec<'a> {
    kind: &'a str,
    fields: Vec<(&'a str, &'a str)>,
}

impl Rec<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .rev()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v)
    }
    fn bytes(&self, key: &str) -> Vec<u8> {
        hex(self.get(key).unwrap_or_else(|| panic!("no {key}")))
    }
    fn tc(&self) -> String {
        format!("{} tc {}", self.kind, self.get("tc").unwrap_or("-"))
    }
    fn valid(&self) -> bool {
        match self.get("result").unwrap() {
            "valid" => true,
            "invalid" => false,
            other => panic!("{}: result {other}", self.tc()),
        }
    }
}

fn records<'a>(text: &'a str, kind: &str) -> Vec<Rec<'a>> {
    let mut group: Vec<(&str, &str)> = Vec::new();
    let mut out = Vec::new();
    for line in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let mut parts = line.split(' ');
        let k = parts.next().unwrap();
        let fields: Vec<(&str, &str)> = parts.map(|p| p.split_once('=').unwrap()).collect();
        if k == "group" {
            group = fields;
        } else if k == kind {
            out.push(Rec {
                kind: k,
                fields: group.iter().copied().chain(fields).collect(),
            });
        }
    }
    out
}

// RFC 7748 section 6.1: Alice's and Bob's X25519 keys and their shared secret.
const ALICE_SECRET: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const ALICE_PUBLIC: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
const BOB_SECRET: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
const BOB_PUBLIC: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
const SHARED: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

/// X25519 public keys whose result is all zeros for every secret (the
/// low-order points and their non-canonical forms, as bridge.rs tests).
const LOW_ORDER: [&str; 7] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

/// Draws that give these bytes, in order: the test seam for the seeds.
fn script(draws: Vec<Vec<u8>>) -> impl FnMut(usize) -> Result<SecretBytes, crate::Error> {
    let mut draws = draws.into_iter();
    move |n| {
        let bytes = draws.next().expect("one draw too many");
        assert_eq!(bytes.len(), n, "a draw of another length");
        Ok(SecretBytes::new(bytes))
    }
}

fn down(_: usize) -> Result<SecretBytes, crate::Error> {
    Err(crate::Error::RandomSource)
}

fn is_refused<T>(got: Result<T, Error>) -> bool {
    matches!(got, Err(e) if e == refused())
}

// --- CRY-05.11: the group ---------------------------------------------------

/// CRY-05.11: the group is NamedGroup 0x11EC, X25519MLKEM768, and rustls may
/// use it in TLS 1.3 only; it has no classical half of its own to offer.
#[test]
fn cry05_11_x25519mlkem768_is_0x11ec_for_tls13_only() {
    let g = X25519MLKEM768;
    assert_eq!(g.name(), NamedGroup::X25519MLKEM768);
    assert_eq!(u16::from(g.name()), 0x11EC);
    assert!(g.usable_for_version(ProtocolVersion::TLSv1_3));
    for old in [
        ProtocolVersion::TLSv1_2,
        ProtocolVersion::TLSv1_1,
        ProtocolVersion::TLSv1_0,
        ProtocolVersion::SSLv3,
    ] {
        assert!(!g.usable_for_version(old), "{old:?}");
    }
    assert!(g.ffdhe_group().is_none());
    let client = g.start().unwrap();
    assert_eq!(client.group(), NamedGroup::X25519MLKEM768);
    assert_eq!(client.pub_key().len(), CLIENT_SHARE);
    assert!(client.hybrid_component().is_none());
    assert_eq!(
        [EK + X25519, CT + X25519, 32 + 32],
        [CLIENT_SHARE, SERVER_SHARE, SECRET]
    );
}

/// CRY-05.11: a client and a server of this group agree one 64-byte secret,
/// with shares of 1,216 and 1,120 bytes.
#[test]
fn cry05_11_client_and_server_agree_one_64_byte_secret() {
    let client = X25519MLKEM768.start().unwrap();
    let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
    assert_eq!(server.group, NamedGroup::X25519MLKEM768);
    assert_eq!(server.pub_key.len(), 1120);
    let secret = client.complete(&server.pub_key).unwrap();
    assert_eq!(secret.secret_bytes().len(), 64);
    assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
}

// --- CRY-05.16: known answers -----------------------------------------------

/// CRY-05.16: from each ACVP ML-KEM-768 keyGen case's seed d ‖ z and RFC
/// 7748's Alice, the client's share is the case's ek, then Alice's public
/// key: 1,216 bytes.
#[test]
fn cry05_16_client_share_is_acvp_keygen_ek_then_rfc7748_alice() {
    let text = pinned(MLKEM_ACVP);
    let cases = records(&text, "keygen");
    for r in &cases {
        let seed = [r.bytes("d"), r.bytes("z")].concat();
        let client = start_with(script(vec![seed, hex(ALICE_SECRET)])).unwrap();
        let want = [r.bytes("ek"), hex(ALICE_PUBLIC)].concat();
        assert_eq!(hexed(client.pub_key()), hexed(&want), "{}", r.tc());
    }
    assert_eq!(cases.len(), 25);
}

/// CRY-05.16: for each ACVP ML-KEM-768 encapDecap encapsulation case, a
/// client share of the case's ek and Alice's public key, with the case's m
/// and Bob's secret, gives the server's share c ‖ Bob's public key and the
/// secret k ‖ RFC 7748's shared secret.
#[test]
fn cry05_16_server_share_and_secret_are_acvp_encap_then_rfc7748() {
    let text = pinned(MLKEM_ACVP);
    let cases = records(&text, "encap");
    for r in &cases {
        let share = [r.bytes("ek"), hex(ALICE_PUBLIC)].concat();
        let draws = script(vec![r.bytes("m"), hex(BOB_SECRET)]);
        let done = start_and_complete_with(draws, &share).unwrap();
        let tc = r.tc();
        assert_eq!(done.group, NamedGroup::X25519MLKEM768, "{tc}");
        let want = [r.bytes("c"), hex(BOB_PUBLIC)].concat();
        assert_eq!(hexed(&done.pub_key), hexed(&want), "{tc}");
        let want = [r.bytes("k"), hex(SHARED)].concat();
        assert_eq!(hexed(done.secret.secret_bytes()), hexed(&want), "{tc}");
    }
    assert_eq!(cases.len(), 25);
}

/// CRY-05.16: for each valid Wycheproof ML-KEM-768 `test` case, the client
/// made from the case's seed and Alice's secret sends ek ‖ Alice's public
/// key and, given the case's c ‖ Bob's public key, gives the secret k ‖
/// RFC 7748's shared secret.
#[test]
fn cry05_16_client_secret_is_wycheproof_k_then_rfc7748() {
    let text = pinned(MLKEM_WYCHEPROOF);
    let cases: Vec<Rec<'_>> = records(&text, "test")
        .into_iter()
        .filter(Rec::valid)
        .collect();
    for r in &cases {
        let tc = r.tc();
        let client = start_with(script(vec![r.bytes("seed"), hex(ALICE_SECRET)])).unwrap();
        let want = [r.bytes("ek"), hex(ALICE_PUBLIC)].concat();
        assert_eq!(hexed(client.pub_key()), hexed(&want), "{tc}");
        let share = [r.bytes("c"), hex(BOB_PUBLIC)].concat();
        let secret = Box::new(client).complete(&share).unwrap();
        let want = [r.bytes("k"), hex(SHARED)].concat();
        assert_eq!(hexed(secret.secret_bytes()), hexed(&want), "{tc}");
    }
    assert_eq!(cases.len(), 161);
}

// --- CRY-05.11: refusals ----------------------------------------------------

/// CRY-05.11: a share of any other length is refused, on both sides. A
/// share one byte long is refused even when its first bytes are a good
/// share, so no byte of a share is ever left unread. Wycheproof's 20
/// invalid ML-KEM-768 `encaps` keys of other lengths than 1,184 bytes, each
/// with Alice's public key, are refused through the server's path.
#[test]
fn cry05_11_refuses_a_share_of_any_other_length() {
    let client = X25519MLKEM768.start().unwrap();
    let good = client.pub_key().to_vec();
    for n in [0, 1, 32, 1088, 1120, 1184, 1215, 1217, 1248, 2432] {
        let share: Vec<u8> = good.iter().copied().cycle().take(n).collect();
        let got = X25519MLKEM768.start_and_complete(&share);
        assert!(is_refused(got), "a client share of {n} bytes");
    }
    let server = X25519MLKEM768.start_and_complete(&good).unwrap();
    for n in [0, 1, 32, 1088, 1119, 1121, 1152, 1216, 2240] {
        let share: Vec<u8> = server.pub_key.iter().copied().cycle().take(n).collect();
        let client = X25519MLKEM768.start().unwrap();
        assert!(
            is_refused(client.complete(&share)),
            "a server share of {n} bytes"
        );
    }
    let text = pinned(MLKEM_WYCHEPROOF);
    let mut lengths = Vec::new();
    for r in records(&text, "encaps").iter().filter(|r| !r.valid()) {
        let ek = r.bytes("ek");
        if ek.len() == EK {
            continue; // cry05_11_refuses_an_encapsulation_key_that_fails_fips203_7_2
        }
        let share = [ek.as_slice(), &hex(ALICE_PUBLIC)].concat();
        let draws = script(vec![r.bytes("m"), hex(BOB_SECRET)]);
        let got = start_and_complete_with(draws, &share);
        assert!(is_refused(got), "{}: a key of {} bytes", r.tc(), ek.len());
        lengths.push(ek.len());
    }
    println!("CRY-05.11 Wycheproof encaps keys of other lengths refused: {lengths:?}");
    assert_eq!(lengths.len(), 20);
    // Control: the shares at their own lengths.
    assert!(client.complete(&server.pub_key).is_ok());
}

/// CRY-05.11 with Wycheproof's ML-KEM-768 `encaps` cases, each sent through
/// the server's path as a client share (the case's ek, then Alice's public
/// key): the 112 invalid keys of 1,184 bytes, which fail FIPS 203 section
/// 7.2's modulus check, are refused by ml-kem's checked read; the 133 valid
/// cases give c ‖ Bob's public key and k ‖ RFC 7748's shared secret. (The 20
/// invalid keys of other lengths are the length test's.)
#[test]
fn cry05_11_refuses_an_encapsulation_key_that_fails_fips203_7_2() {
    let text = pinned(MLKEM_WYCHEPROOF);
    let (mut valid, mut bad_key) = (0, 0);
    for r in records(&text, "encaps") {
        let tc = r.tc();
        let ek = r.bytes("ek");
        if !r.valid() && ek.len() != EK {
            continue; // cry05_11_refuses_a_share_of_any_other_length
        }
        let share = [ek.as_slice(), &hex(ALICE_PUBLIC)].concat();
        let draws = script(vec![r.bytes("m"), hex(BOB_SECRET)]);
        let got = start_and_complete_with(draws, &share);
        if r.valid() {
            let done = got.unwrap_or_else(|e| panic!("{tc}: {e:?}"));
            let want = [r.bytes("c"), hex(BOB_PUBLIC)].concat();
            assert_eq!(hexed(&done.pub_key), hexed(&want), "{tc}");
            let want = [r.bytes("k"), hex(SHARED)].concat();
            assert_eq!(hexed(done.secret.secret_bytes()), hexed(&want), "{tc}");
            valid += 1;
        } else {
            assert!(is_refused(got), "{tc}");
            bad_key += 1;
        }
    }
    println!(
        "CRY-05.11 Wycheproof encaps through the server path: {valid} valid agree, \
         {bad_key} keys of 1,184 bytes refused"
    );
    assert_eq!((valid, bad_key), (133, 112));
}

/// CRY-05.11 (RFC 8446 section 7.4.2): an X25519 result of all zeros is
/// refused, on both sides, whatever the ML-KEM part.
#[test]
fn cry05_11_refuses_an_all_zero_x25519_result() {
    for point in LOW_ORDER {
        let client = X25519MLKEM768.start().unwrap();
        let share = [&client.pub_key()[..EK], &hex(point)].concat();
        let got = X25519MLKEM768.start_and_complete(&share);
        assert!(is_refused(got), "server, client key {point}");
        let good = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        let share = [&good.pub_key[..CT], &hex(point)].concat();
        assert!(
            is_refused(client.complete(&share)),
            "client, server key {point}"
        );
    }
    // Control: the same with the X25519 keys as made.
    let client = X25519MLKEM768.start().unwrap();
    let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
    assert!(client.complete(&server.pub_key).is_ok());
}

// --- CRY-05.11: randomness --------------------------------------------------

/// CRY-05.11 (CRY-03): every share is fresh. No ML-KEM key, ciphertext or
/// X25519 key repeats over 20 clients and 20 answers to one client, and no
/// half of the secret repeats.
#[test]
fn cry05_11_every_share_and_secret_is_fresh() {
    let clients: Vec<Box<dyn ActiveKeyExchange>> =
        (0..20).map(|_| X25519MLKEM768.start().unwrap()).collect();
    let ek: BTreeSet<&[u8]> = clients.iter().map(|c| &c.pub_key()[..EK]).collect();
    let x: BTreeSet<&[u8]> = clients.iter().map(|c| &c.pub_key()[EK..]).collect();
    assert_eq!((ek.len(), x.len()), (20, 20));
    let answers: Vec<CompletedKeyExchange> = (0..20)
        .map(|_| {
            X25519MLKEM768
                .start_and_complete(clients[0].pub_key())
                .unwrap()
        })
        .collect();
    let ct: BTreeSet<&[u8]> = answers.iter().map(|a| &a.pub_key[..CT]).collect();
    let x: BTreeSet<&[u8]> = answers.iter().map(|a| &a.pub_key[CT..]).collect();
    let ml: BTreeSet<&[u8]> = answers
        .iter()
        .map(|a| &a.secret.secret_bytes()[..32])
        .collect();
    let dh: BTreeSet<&[u8]> = answers
        .iter()
        .map(|a| &a.secret.secret_bytes()[32..])
        .collect();
    assert_eq!((ct.len(), x.len(), ml.len(), dh.len()), (20, 20, 20, 20));
}

/// CRY-05.11 (CRY-03): a draw that fails, or one of the wrong length, gives
/// nothing on either side.
#[test]
fn cry05_11_a_failing_random_source_gives_nothing() {
    assert_eq!(start_with(down).err(), Some(Error::FailedToGetRandomBytes));
    let short = |n: usize| Ok(SecretBytes::new(vec![1; n - 1]));
    assert_eq!(start_with(short).err(), Some(Error::FailedToGetRandomBytes));
    let client = X25519MLKEM768.start().unwrap();
    let got = start_and_complete_with(down, client.pub_key());
    assert!(matches!(got, Err(Error::FailedToGetRandomBytes)));
    let got = start_and_complete_with(short, client.pub_key());
    assert!(matches!(got, Err(Error::FailedToGetRandomBytes)));
}

// --- CRY-05.17: secrets -----------------------------------------------------

fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>() {}

/// CRY-05.17, T27: the group prints its name only, a refusal holds no byte
/// of the share, and the vendored types that hold its secrets on the worker
/// wipe themselves on drop (built with their `zeroize` features).
#[test]
fn t27_tls_group_and_refusals_print_no_bytes() {
    assert_eq!(format!("{X25519MLKEM768:?}"), "X25519MLKEM768");
    let e = X25519MLKEM768
        .start_and_complete(&[0xab; 1215])
        .err()
        .unwrap();
    assert_eq!(format!("{e:?}"), "PeerMisbehaved(InvalidKeyShare)");
    wipes_on_drop::<DecapsulationKey768>();
    wipes_on_drop::<StaticSecret>();
    wipes_on_drop::<x25519_dalek::SharedSecret>();
}

/// Runs `f` below 128 KiB of frames of its own, as a caller that is already
/// some way down its stack would (as pq::tests does).
#[inline(never)]
fn below_caller_frames(f: impl FnOnce()) {
    let mut frames = [0x33u8; 128 << 10];
    black_box(&mut frames);
    f();
    black_box(&frames);
}

/// CRY-05.17, T27b: the three calls work from a thread with a 512 KiB
/// stack whose caller already used 128 KiB of it.
#[test]
fn cry05_17_tls_calls_run_on_a_512_kib_thread() {
    std::thread::Builder::new()
        .stack_size(512 << 10)
        .spawn(|| {
            below_caller_frames(|| {
                let client = X25519MLKEM768.start().unwrap();
                let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
                let secret = client.complete(&server.pub_key).unwrap();
                assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
            });
        })
        .unwrap()
        .join()
        .unwrap();
}

/// Every span this file searches memory for is kept XOR this mask, so the
/// search never finds its own needle.
const MASK: u8 = 0x5a;

fn masked(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| b ^ MASK).collect()
}

fn unmasked(bytes: &[u8]) -> SecretBytes {
    SecretBytes::new(bytes.iter().map(|b| b ^ MASK).collect())
}

/// Draws that give these masked bytes, unmasked, in order.
fn masked_script(draws: Vec<Vec<u8>>) -> impl FnMut(usize) -> Result<SecretBytes, crate::Error> {
    let mut draws = draws.into_iter();
    move |n| {
        let bytes = draws.next().expect("one draw too many");
        assert_eq!(bytes.len(), n, "a draw of another length");
        Ok(unmasked(&bytes))
    }
}

/// The first 32 coefficients of ŝ, the expanded decapsulation key of the
/// masked seed, as they sit in memory (one little-endian u16 each), masked.
/// Worked out from ŝ's encoding (FIPS 203 ByteEncode12, the start of the
/// expanded key) on a scrubbed worker, so no copy stays behind.
fn masked_s_hat(masked_seed: &[u8]) -> Vec<u8> {
    scrubbed_thread(crate::Error::RandomSource, || {
        let seed = unmasked(masked_seed);
        let dk = decapsulation_key(seed.expose()).unwrap();
        let expanded = dk.to_expanded_bytes();
        let mut out = Vec::with_capacity(64);
        for b in expanded[..48].chunks(3) {
            let (b0, b1, b2) = (u16::from(b[0]), u16::from(b[1]), u16::from(b[2]));
            for c in [b0 | ((b1 & 0x0f) << 8), (b1 >> 4) | (b2 << 4)] {
                out.extend(c.to_le_bytes().map(|x| x ^ MASK));
            }
        }
        out
    })
    .unwrap()
}

/// CRY-05.17, T27c for the TLS calls: after an exchange through the three
/// calls, no copy of the client's ML-KEM seed, of its expanded
/// decapsulation key ŝ, of either X25519 secret, of m or of either half of
/// the secret is left in this process's writable memory (stacks included).
/// While the client waits for the server's share, its two secrets are each
/// only in their own `SecretBytes`, and ŝ is nowhere. Needles are drawn
/// fresh, so no other test holds them; tests/pq_wipe.rs counts the 64-byte
/// secret again in a process of its own.
#[test]
fn cry05_17_tls_exchange_leaves_no_secret_behind() {
    let fresh = |n: usize| masked(random::bytes(n).unwrap().expose());
    let (seed, client_x, m, server_x) = (fresh(SEED), fresh(X25519), fresh(M), fresh(X25519));
    let s_hat = masked_s_hat(&seed);
    let copies = |needle: &[u8]| copies_in_memory(needle, MASK);
    // Control: the needle is ŝ as memory holds it while a key lives.
    let live = scrubbed_thread(crate::Error::RandomSource, || {
        let unmasked_seed = unmasked(&seed);
        let dk = decapsulation_key(unmasked_seed.expose()).unwrap();
        let live = copies(&s_hat);
        drop(black_box(dk));
        live
    })
    .unwrap();

    let client = start_with(masked_script(vec![seed.clone(), client_x.clone()])).unwrap();
    let waiting = [copies(&seed), copies(&client_x), copies(&s_hat)];
    let draws = masked_script(vec![m.clone(), server_x.clone()]);
    let server = start_and_complete_with(draws, client.pub_key()).unwrap();
    let secret = Box::new(client).complete(&server.pub_key).unwrap();
    assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
    let halves = [
        masked(&secret.secret_bytes()[..32]),
        masked(&secret.secret_bytes()[32..]),
    ];
    let both_held = [copies(&halves[0]), copies(&halves[1])];
    drop(secret);
    drop(server);
    let after = [
        copies(&seed),
        copies(&client_x),
        copies(&s_hat),
        copies(&m),
        copies(&server_x),
        copies(&halves[0]),
        copies(&halves[1]),
    ];
    println!(
        "RESIDUE tls: s_hat while a key lives {live}; while the client waits (seed, X25519, \
         s_hat) {waiting:?}; secret halves while both sides hold them {both_held:?}; after the \
         exchange (seed, client X25519, s_hat, m, server X25519, ML-KEM half, X25519 half) {after:?}"
    );
    assert!(live >= 1, "the needle is not ŝ as memory holds it");
    assert_eq!(waiting, [1, 1, 0]);
    assert_eq!(both_held, [2, 2]);
    assert_eq!(after, [0; 7]);
}

/// The bytes of stack below its caller that `op` writes, found by painting,
/// as pq::tests measures its worker bodies: the deepest `k` 64-byte chunks
/// of a 1 MiB area just below the caller get a needle, `op` runs, and the
/// needle's copies in all writable memory are counted against the same
/// steps without `op`. Run alone: the count reads all of the process's
/// memory.
fn painted_depth(op: &dyn Fn()) -> usize {
    const AREA: usize = 1 << 20;
    const CHUNK: usize = 64;
    #[inline(never)]
    fn paint(masked: &[u8; CHUNK], deep_chunks: usize) {
        let mut area = [0x11u8; AREA];
        for chunk in area.as_chunks_mut::<CHUNK>().0.iter_mut().take(deep_chunks) {
            for (b, m) in chunk.iter_mut().zip(masked) {
                *b = m ^ MASK;
            }
        }
        black_box(&mut area);
    }
    let masked: [u8; CHUNK] = core::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ 0xb7);
    let left_whole = |k: usize| {
        paint(&masked, k);
        let without = copies_in_memory(&masked, MASK);
        paint(&masked, k);
        op();
        copies_in_memory(&masked, MASK) == without
    };
    let (mut whole, mut cut) = (0, AREA / CHUNK);
    assert!(!left_whole(cut), "op wrote nothing");
    while cut - whole > 1 {
        let mid = whole + (cut - whole) / 2;
        if left_whole(mid) {
            whole = mid;
        } else {
            cut = mid;
        }
    }
    AREA - whole * CHUNK
}

/// CRY-05.17, T27d for the three TLS worker bodies: how deep each writes,
/// and that the worker's 768 KiB wipe covers it with 25 percent to spare
/// (the wipe itself is pq::tests's `cry05_17_pq_stack_depth`). Run alone:
/// `--ignored --exact tls::tests::cry05_17_tls_stack_depth --test-threads 1
/// --nocapture`, in a debug and a release build.
#[test]
#[ignore = "reads all memory: run alone, debug and release"]
fn cry05_17_tls_stack_depth() {
    std::thread::Builder::new()
        .stack_size(3 << 20)
        .spawn(measure_depths)
        .unwrap()
        .join()
        .unwrap();
}

fn measure_depths() {
    use crate::secret::PQ_SCRUB_WORDS;
    let (seed, x) = (random::bytes(SEED).unwrap(), random::bytes(X25519).unwrap());
    let m = random::bytes(M).unwrap();
    let client_share = client_share_in(seed.expose(), x.expose()).unwrap();
    let mut secret = Vec::with_capacity(SECRET);
    let server_share = server_in(&client_share, m.expose(), x.expose(), &mut secret).unwrap();
    let bodies: [(&str, &dyn Fn()); 3] = [
        ("client start (client_share_in)", &|| {
            black_box(client_share_in(seed.expose(), x.expose()).unwrap());
        }),
        ("server start_and_complete (server_in)", &|| {
            let mut s = Zeroizing::new(Vec::with_capacity(SECRET));
            black_box(server_in(&client_share, m.expose(), x.expose(), &mut s).unwrap());
        }),
        ("client complete (client_secret_in)", &|| {
            let mut s = Zeroizing::new(Vec::with_capacity(SECRET));
            client_secret_in(seed.expose(), x.expose(), &server_share, &mut s).unwrap();
            black_box(&s);
        }),
    ];
    let build = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let mut deepest = 0;
    for (what, op) in bodies {
        let depth = painted_depth(op);
        println!(
            "STACK {build} tls {what}: {depth} bytes ({} KiB)",
            depth / 1024
        );
        deepest = deepest.max(depth);
    }
    let scrub = PQ_SCRUB_WORDS * 16;
    println!("STACK {build} tls deepest worker body {deepest} bytes; wipe {scrub}");
    assert!(
        deepest + deepest / 4 <= scrub,
        "the wipe is short of depth + 25%"
    );
    secret.fill(0);
}

// --- E25-S6: the Red team's attacks -----------------------------------------

/// Fresh random bytes, as `random::bytes` gives the group.
fn fresh(n: usize) -> Vec<u8> {
    random::bytes(n).unwrap().expose().to_vec()
}

/// One exchange through the three calls with these draws: the client's
/// share, the server's share and the 64-byte secret both sides agreed.
fn recorded_exchange(seed: &[u8], xc: &[u8], m: &[u8], xs: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let client = start_with(script(vec![seed.to_vec(), xc.to_vec()])).unwrap();
    let client_share = client.pub_key().to_vec();
    let server =
        start_and_complete_with(script(vec![m.to_vec(), xs.to_vec()]), &client_share).unwrap();
    let secret = Box::new(client).complete(&server.pub_key).unwrap();
    assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
    (
        client_share,
        server.pub_key.clone(),
        secret.secret_bytes().to_vec(),
    )
}

/// E25-S6 attack (4), the quantum oracle, on the link's key exchange
/// (CRY-05.11; E25-S5): a recorded X25519MLKEM768 exchange (both shares on
/// the wire), with the X25519 private half of both sides handed to the
/// attacker, as a quantum computer would recover them. The 64-byte secret
/// is the only thing the group gives rustls's key schedule, so a transcript
/// opens exactly when the secret is rebuilt. The attacker rebuilds the
/// X25519 half; for the ML-KEM half it encapsulates again to the client's
/// recorded encapsulation key with guessed randomness, decapsulates the
/// recorded ciphertext with an ML-KEM key of its own, or pads. Control:
/// given the server's ML-KEM randomness too, the same method rebuilds the
/// server's share and the secret byte for byte. Without it no guess gives
/// the secret.
#[test]
fn cry05_rt_tls_quantum_oracle_with_both_x25519_secrets_cannot_rebuild_the_secret() {
    let (seed, xc, m, xs) = (fresh(SEED), fresh(X25519), fresh(M), fresh(X25519));
    let (client_share, server_share, real) = recorded_exchange(&seed, &xc, &m, &xs);
    // The oracle's X25519 half, from either side's secret and the other's share.
    let public = |share: &[u8]| PublicKey::from(<[u8; 32]>::try_from(share).unwrap());
    let client_x = static_secret(&xc).unwrap();
    let x_half = client_x.diffie_hellman(&public(&server_share[CT..]));
    let x_half_server = static_secret(&xs)
        .unwrap()
        .diffie_hellman(&public(&client_share[EK..]));
    assert_eq!(x_half.as_bytes(), x_half_server.as_bytes());
    assert_eq!(
        &real[32..],
        x_half.as_bytes(),
        "the oracle holds the X25519 half"
    );
    let ek = EncapsulationKey768::new(client_share[..EK].try_into().unwrap()).unwrap();
    let rebuild = |guess: &[u8]| {
        let (ct, k) = ek.encapsulate_deterministic(guess.try_into().unwrap());
        (ct.to_vec(), [k.as_slice(), x_half.as_bytes()].concat())
    };
    let (ct, secret) = rebuild(&m);
    assert_eq!(
        ct,
        server_share[..CT],
        "control: the server's share rebuilt"
    );
    assert_eq!(secret, real, "control: the oracle with every secret");
    for (how, guess) in [
        ("zero", vec![0u8; 32]),
        ("another exchange's", fresh(M)),
        ("the server's X25519 secret as", xs.clone()),
        ("the client's X25519 secret as", xc.clone()),
    ] {
        let (ct, secret) = rebuild(&guess);
        assert_ne!(ct, server_share[..CT], "{how} ML-KEM randomness");
        assert_ne!(
            secret, real,
            "rebuilt with both X25519 secrets and {how} ML-KEM randomness"
        );
    }
    use ml_kem::Decapsulate as _;
    let ct: &Ciphertext<MlKem768> = server_share[..CT].try_into().unwrap();
    let own = decapsulation_key(&fresh(SEED)).unwrap().decapsulate(ct);
    assert_ne!(
        [own.as_slice(), x_half.as_bytes()].concat(),
        real,
        "another ML-KEM key"
    );
    for pad in [[0u8; 32], [0xff; 32], *x_half.as_bytes()] {
        assert_ne!(
            [&pad[..], x_half.as_bytes()].concat(),
            real,
            "a padded X25519 half"
        );
    }
}

/// E25-S6 attack (1) on the link (CRY-05.11): a man in the middle who
/// strips the client's offer to its X25519 part is refused; one who swaps
/// the ML-KEM half of either share for one it made (its own client's
/// encapsulation key, or its own encapsulation to the real client) keeps
/// the X25519 half real, so neither side's secret is the other's and the
/// handshake cannot finish (TLS 1.3's Finished is keyed by the secret).
#[test]
fn cry05_rt_tls_mlkem_half_stripped_or_swapped_from_another_offer_never_agrees() {
    let client = X25519MLKEM768.start().unwrap();
    let share = client.pub_key().to_vec();
    assert!(is_refused(X25519MLKEM768.start_and_complete(&share[EK..])));
    // The attacker's own client: it knows that client's ML-KEM seed.
    let own = X25519MLKEM768.start().unwrap();
    let spliced = [&own.pub_key()[..EK], &share[EK..]].concat();
    let server = X25519MLKEM768.start_and_complete(&spliced).unwrap();
    let client_secret = client.complete(&server.pub_key).unwrap();
    assert_ne!(
        client_secret.secret_bytes(),
        server.secret.secret_bytes(),
        "a client offer with another offer's ML-KEM half"
    );
    // The server's share with the attacker's own encapsulation to the client.
    let client = X25519MLKEM768.start().unwrap();
    let share = client.pub_key().to_vec();
    let server = X25519MLKEM768.start_and_complete(&share).unwrap();
    let ek = EncapsulationKey768::new(share[..EK].try_into().unwrap()).unwrap();
    let m = fresh(M);
    let (ct, _) = ek.encapsulate_deterministic(m.as_slice().try_into().unwrap());
    let swapped = [ct.as_slice(), &server.pub_key[CT..]].concat();
    let client_secret = client.complete(&swapped).unwrap();
    assert_ne!(
        client_secret.secret_bytes(),
        server.secret.secret_bytes(),
        "a server share with another encapsulation's ML-KEM half"
    );
}

// --- E25-S6: the Builder (F-959, X9) ----------------------------------------

/// F-959 (E25-S6; CRY-05.17, T27c): after an exchange through the three
/// calls, no freed heap block holds 8 bytes of a draw: the client's ML-KEM
/// seed or X25519 secret, or the server's m or X25519 secret. This test
/// program's allocator (lib.rs, tests only) looks at each block handed back
/// before the system allocator takes it, so a dropped, unwiped copy of a draw
/// (Checker 2's X9) is seen. Control: a planted freed copy is seen once.
#[test]
fn cry05_17_tls_no_freed_block_holds_a_draw() {
    use larsal_platform::memory::set_needle;
    use std::sync::atomic::Ordering::Relaxed;
    let draw = |n: usize| masked(random::bytes(n).unwrap().expose());
    let mut held = Vec::new();
    for (what, at) in [
        ("the client's seed", 0),
        ("the client's X25519 secret", 1),
        ("m", 2),
        ("the server's X25519 secret", 3),
    ] {
        let draws = [draw(SEED), draw(X25519), draw(M), draw(X25519)];
        let needle: [u8; 8] = core::array::from_fn(|i| draws[at][i] ^ MASK);
        set_needle(needle);
        crate::SEEN.reset();
        let client = start_with(masked_script(draws[..2].to_vec())).unwrap();
        let server =
            start_and_complete_with(masked_script(draws[2..].to_vec()), client.pub_key()).unwrap();
        let secret = Box::new(client).complete(&server.pub_key).unwrap();
        let agreed = secret.secret_bytes() == server.secret.secret_bytes();
        drop(secret);
        drop(server);
        let (freed, with) = (
            crate::SEEN.freed.load(Relaxed),
            crate::SEEN.with_needle.load(Relaxed),
        );
        set_needle([0; 8]);
        held.push((what, agreed, freed, with));
    }
    let planted = draw(SEED);
    set_needle(core::array::from_fn(|i| planted[i] ^ MASK));
    crate::SEEN.reset();
    drop(black_box(unmasked(&planted).expose().to_vec()));
    let control = crate::SEEN.with_needle.load(Relaxed);
    set_needle([0; 8]);
    println!(
        "F-959 X9 HEAP (draw, agreed, blocks freed, blocks with the needle): {held:?}; control {control}"
    );
    assert_eq!(control, 1, "a freed block with the needle is seen");
    for (what, agreed, freed, with) in held {
        assert!(agreed, "{what}: the two sides agree");
        assert!(freed > 0, "{what}: the probe saw no free");
        assert_eq!(with, 0, "a freed block held {what}");
    }
}

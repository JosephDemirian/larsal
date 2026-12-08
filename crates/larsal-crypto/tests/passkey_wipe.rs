//! E7-S5, lead ruling (3): what sign.rs's passkey calls alone leave in the
//! blocks Rust frees (larsal-ffi's `passkey_wipe` runs the same needles
//! through the bridge). Two probes, as in `rsa_wipe`: one outside the
//! zeroing allocator the Mac app installs (LD-133: larsal-ffi `lib.rs`)
//! shows what a value leaves in the blocks it frees (its own wipe); one
//! inside it shows what reaches the system (all wiped). No freed memory is
//! read.
//!
//! The calls: `PasskeyKey::from_pem`, `sign` and `to_pem`, then the drops.
//! Needles (8 bytes each: the first 8 big-endian bytes, the last 8, and the
//! last 8 reversed, the low limb in little-endian order): K1's ES256
//! scalar, the ECDSA nonce of T56's signature, K2's Ed25519 seed, and the
//! RS256 demo key's d, p, q, dp, dq and qinv. A control needle no value
//! holds reads zero. Inside the zeroing allocator every count is zero
//! (asserted); outside it, the RS256 counts are recorded only (the rsa
//! crate's own values, LD-708, F-742), the others are asserted zero. Demo
//! keys only.

use larsal_crypto::sign::PasskeyKey;
use larsal_platform::memory::{Probe, Seen, Zeroing, set_needle};
use std::alloc::System;
use std::sync::atomic::Ordering::Relaxed;

static BEFORE: Seen = Seen::new();
static AFTER: Seen = Seen::new();

#[global_allocator]
static ALLOC: Probe<Zeroing<Probe<System>>> = Probe(Zeroing(Probe(System, &AFTER)), &BEFORE);

const K1: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFO0mBiERh5J1d0+Z\nGtQqZRub8OxZ2f2ES/PiR8GdzBmhRANCAAS6B148QyqG2wZnYQS6trlr6Z5GLMH8\nQrizCy9u7t9LQw48eo88I5vZRshTQUzcJGCcuQ5FKOfhfj447uQxVgK7\n-----END PRIVATE KEY-----\n";
const K2: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJz4DANKB5wE/aun9YNvMxcb01J08p7XHSBBA11G5GlI\n-----END PRIVATE KEY-----\n";
const K1_SCALAR: &str = "14ED26062111879275774F991AD42A651B9BF0EC59D9FD844BF3E247C19DCC19";
const K2_SEED: &str = "9CF80C034A079C04FDABA7F5836F33171BD35274F29ED71D2041035D46E46948";
/// T56's RFC 6979 nonce (proof/independent/rfc6979_p256.out).
const T56_NONCE: &str = "B0E6C43BA506A52CE28A6F603FFDE31DDBFD92B653399901CD1FB88D819FC690";
/// T56's 69-byte message: authenticator data and the client data hash.
const T56_MESSAGE: &str = "A379A6F6EEAFB9A55E378C118034E2751E682FAB9F2D30AB13D2125586CE19471D00000000DDC51723899433A28C205DD63B4C180BF478D13CCE2CE0FE39BF116F76E4801B";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The three 8-byte needles of a big-endian value.
fn needles(name: &str, value: &[u8]) -> Vec<(String, [u8; 8])> {
    let first: [u8; 8] = value[..8].try_into().unwrap();
    let last: [u8; 8] = value[value.len() - 8..].try_into().unwrap();
    let mut low = last;
    low.reverse();
    vec![
        (format!("{name} first"), first),
        (format!("{name} last"), last),
        (format!("{name} low limb"), low),
    ]
}

/// Blocks freed while `f` runs that held `needle`: outside the zeroing
/// allocator (the value's own wipe) and inside it (what the system gets).
fn freed_with(needle: [u8; 8], f: impl FnOnce()) -> (usize, usize) {
    set_needle(needle);
    BEFORE.reset();
    AFTER.reset();
    f();
    let seen = (
        BEFORE.with_needle.load(Relaxed),
        AFTER.with_needle.load(Relaxed),
    );
    set_needle([0; 8]);
    seen
}

/// A strict DER reader for the test's own use: the next element's tag and
/// content, and the rest.
fn element(der: &[u8]) -> (u8, &[u8], &[u8]) {
    let tag = der[0];
    let (len, at) = match der[1] {
        n if n < 0x80 => (usize::from(n), 2),
        0x81 => (usize::from(der[2]), 3),
        0x82 => (usize::from(der[2]) << 8 | usize::from(der[3]), 4),
        _ => panic!("length"),
    };
    (tag, &der[at..at + len], &der[at + len..])
}

/// The RS256 demo key's d, p, q, dp, dq and qinv, big-endian, without a
/// leading zero byte (PKCS#8 holding PKCS#1).
fn rsa_values(pem: &str) -> Vec<(&'static str, Vec<u8>)> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = larsal_crypto::base64::decode(larsal_crypto::base64::Form::Padded, &body).unwrap();
    let (_, info, _) = element(&der);
    let (_, _, rest) = element(info); // version
    let (_, _, rest) = element(rest); // algorithm
    let (_, octets, _) = element(rest);
    let (_, pkcs1, _) = element(octets);
    let mut rest = pkcs1;
    let mut ints = Vec::new();
    while !rest.is_empty() {
        let (_, value, after) = element(rest);
        let value = if value.len() > 1 && value[0] == 0 {
            &value[1..]
        } else {
            value
        };
        ints.push(value.to_vec());
        rest = after;
    }
    // version, n, e, d, p, q, dp, dq, qinv
    ["d", "p", "q", "dp", "dq", "qinv"]
        .into_iter()
        .zip(ints.into_iter().skip(3))
        .collect()
}

fn read_sign_drop(pem: &str, message: &[u8]) {
    let key = PasskeyKey::from_pem(pem).unwrap();
    let signature = key.sign(message).unwrap();
    let text = key.to_pem().unwrap();
    drop(key);
    drop(text);
    drop(signature);
}

#[test]
fn e7s5_ruling_3_sign_rs_alone_leaves_no_copy_of_a_key() {
    let message = hex(T56_MESSAGE);
    let rs256 = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data/passkey/rs256-demo-other-tool.pem"),
    )
    .unwrap();
    // The positive control: a plain copy of the scalar, freed unwiped, is
    // seen outside the zeroing allocator and never inside it.
    let first: [u8; 8] = hex(K1_SCALAR)[..8].try_into().unwrap();
    let plain = freed_with(first, || drop(std::hint::black_box(hex(K1_SCALAR))));
    let mut rows = vec![format!(
        "{:<22} outside {:>3}  inside {:>3}",
        "positive control", plain.0, plain.1
    )];
    assert_eq!(plain, (1, 0), "the probe sees a plain copy");
    let mut fail = Vec::new();
    let mut check = |name: &str, seen: (usize, usize), outside_asserted: bool| {
        rows.push(format!(
            "{name:<22} outside {:>3}  inside {:>3}",
            seen.0, seen.1
        ));
        if seen.1 != 0 || (outside_asserted && seen.0 != 0) {
            fail.push(format!("{name}: {seen:?}"));
        }
    };
    check(
        "control",
        freed_with(*b"no-key:\xa5", || read_sign_drop(K1, &message)),
        true,
    );
    for (name, needle) in needles("ES256 scalar", &hex(K1_SCALAR))
        .into_iter()
        .chain(needles("ECDSA nonce", &hex(T56_NONCE)))
    {
        check(
            &name,
            freed_with(needle, || read_sign_drop(K1, &message)),
            true,
        );
    }
    for (name, needle) in needles("Ed25519 seed", &hex(K2_SEED)) {
        check(
            &name,
            freed_with(needle, || read_sign_drop(K2, &message)),
            true,
        );
    }
    for (value_name, value) in rsa_values(&rs256) {
        for (name, needle) in needles(&format!("RSA {value_name}"), &value) {
            check(
                &name,
                freed_with(needle, || read_sign_drop(&rs256, &message)),
                false,
            );
        }
    }
    eprintln!(
        "blocks freed with the needle (outside, inside the zeroing allocator):\n{}",
        rows.join("\n")
    );
    assert!(fail.is_empty(), "copies: {fail:?}");
}

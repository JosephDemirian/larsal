//! CRY-05.17, FIL-01-T18 (E25-S4, Checker 2's C2-F1), as tests/pq_wipe.rs:
//! the two calls the file format's hybrid recipient adds, `pq::check_enc`
//! and `pq::check_public`, each with a good and a low-order input, and
//! `pq::open` after them, leave no copy of the X-Wing seed beyond its own
//! `SecretBytes` and no copy of the X-Wing shared secret anywhere in this
//! process's writable memory (stacks included), and no freed heap block
//! holds the seed, the shared secret or the opened file key.
//!
//! The shared secret to look for is worked out here by the vendored X-Wing,
//! on a thread of its own that has ended before any count, and kept masked,
//! so the search never finds its own needle. Checker 2's mutant M19 (the
//! check's worker keeps an unwiped copy of the shared secret) leaves it in
//! 3 freed blocks. One test only: the probes count every block the process
//! frees and read all of its memory, so nothing else may run beside it.

use larsal_crypto::{Error, pq};
use larsal_platform::memory::{Probe, Seen, copies_in_memory, set_needle};
use std::alloc::System;
use std::hint::black_box;
use std::sync::atomic::Ordering::Relaxed;
use zeroize::Zeroize;

static SEEN: Seen = Seen::new();

#[global_allocator]
static ALLOC: Probe<System> = Probe(System, &SEEN);

/// Every span this test searches for is kept XOR this mask.
const MASK: u8 = 0x5a;
/// The file format's hybrid label (FIL-01.23), and a demo file key.
const INFO: &[u8] = b"age-encryption.org/mlkem768x25519";
const FILE_KEY: [u8; 16] = *b"E25fkey-wipe-pq!";

fn masked(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| b ^ MASK).collect()
}

fn unmasked8(bytes: &[u8]) -> [u8; 8] {
    let mut out = [0u8; 8];
    for (o, b) in out.iter_mut().zip(bytes) {
        *o = b ^ MASK;
    }
    out
}

/// The X-Wing shared secret of `enc` under the masked seed, itself masked.
fn masked_shared_secret(masked_seed: &[u8], enc: &[u8]) -> Vec<u8> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(4 << 20)
            .spawn_scoped(scope, || {
                use x_wing::Decapsulate as _;
                let mut seed = [0u8; 32];
                for (b, m) in seed.iter_mut().zip(masked_seed) {
                    *b = m ^ MASK;
                }
                let key = x_wing::DecapsulationKey::from(seed);
                seed.zeroize();
                let ct = x_wing::Ciphertext::try_from(enc).unwrap();
                let mut shared = key.decapsulate(&ct);
                let out = masked(&shared[..]);
                shared[..].zeroize();
                out
            })
            .unwrap()
            .join()
            .unwrap()
    })
}

#[test]
fn fil01_t18_cry05_17_check_enc_and_check_public_leave_no_seed_or_shared_secret() {
    let (seed, pk) = pq::xwing_keypair().unwrap();
    let (enc, ct) = pq::seal(&pk, INFO, &FILE_KEY).unwrap();
    let seed_needle = masked(seed.expose());
    let shared_needle = masked_shared_secret(&seed_needle, &enc);
    // The X25519 parts made the all-zero, low-order point.
    let mut low_enc = enc.clone();
    low_enc[pq::ENC - 32..].fill(0);
    let mut low_pk = pk.clone();
    low_pk[pq::PUBLIC_KEY - 32..].fill(0);
    let calls = || {
        assert_eq!(pq::check_enc(&seed, &enc), Ok(()));
        assert_eq!(pq::check_enc(&seed, &low_enc), Err(Error::WrapInvalid));
        assert_eq!(pq::check_public(&pk), Ok(()));
        assert_eq!(pq::check_public(&low_pk), Err(Error::WrapInvalid));
        let key = pq::open(&seed, &enc, INFO, &ct).unwrap();
        assert_eq!(key.expose(), &FILE_KEY[..]);
    };

    // All memory, before and after three rounds of the calls. Every count is
    // printed before any is checked, so a failure shows them all.
    let count = || {
        (
            copies_in_memory(&seed_needle, MASK),
            copies_in_memory(&shared_needle, MASK),
        )
    };
    let before = count();
    println!(
        "RESIDUE before: seed {}, shared secret {}",
        before.0, before.1
    );
    for _ in 0..3 {
        calls();
    }
    let after = count();
    println!("RESIDUE after: seed {}, shared secret {}", after.0, after.1);

    // The heap: the probe's control first, then each needle over the calls.
    set_needle(*b"E25needl");
    SEEN.reset();
    drop(black_box(b"E25needle demo".to_vec()));
    let control = SEEN.with_needle.load(Relaxed);
    let mut found = Vec::new();
    for (what, needle) in [
        ("seed", unmasked8(&seed_needle)),
        ("shared secret", unmasked8(&shared_needle)),
        ("file key", *b"E25fkey-"),
    ] {
        set_needle(needle);
        SEEN.reset();
        for _ in 0..3 {
            calls();
        }
        let blocks = SEEN.with_needle.load(Relaxed);
        println!("HEAP {what}: {blocks} freed blocks held it");
        found.push((what, blocks));
    }
    set_needle([0; 8]);
    assert!(control >= 1, "the probe saw nothing where a needle was");
    assert_eq!(
        before,
        (1, 0),
        "before the calls: the seed in its SecretBytes only"
    );
    assert_eq!(
        after,
        (1, 0),
        "after the calls: the seed in its SecretBytes only"
    );
    for (what, blocks) in found {
        assert_eq!(blocks, 0, "a freed block held the {what}");
    }
}

//! E25-S6 attack (6), F-959 (CRY-05.17, CRY-05 T27c): the freed-block probe
//! of tests/pq_wipe.rs (`set_needle`, the blocks seen holding it) on the
//! X25519MLKEM768 group's three calls. pq_wipe.rs's `tls` block and
//! tls::tests's `cry05_17_tls_exchange_leaves_no_secret_behind` count whole
//! needles in live memory only, so a freed copy of the secret is not seen.
//! Here the server side completes first, so the 64-byte secret is known
//! before the client completes: a freed heap block that holds 8 bytes of
//! either half while the client completes and both sides drop the secret is
//! seen. Control: a planted freed copy is seen. Built only with `tls`, which
//! the workspace's test build turns on (larsal-platform `net`,
//! larsal-server). One test only: the probe counts every block the process
//! frees, so nothing else may run beside it.

#![cfg(feature = "tls")]

use larsal_platform::memory::{Probe, Seen, set_needle};
use std::alloc::System;
use std::hint::black_box;
use std::sync::atomic::Ordering::Relaxed;

static SEEN: Seen = Seen::new();

#[global_allocator]
static ALLOC: Probe<System> = Probe(System, &SEEN);

#[test]
fn cry05_rt_f959_no_freed_block_holds_a_half_of_the_tls_secret() {
    let group = larsal_crypto::tls::X25519MLKEM768;
    let mut seen = Vec::new();
    for (what, at) in [("the ML-KEM half", 0), ("the X25519 half", 32)] {
        let client = group.start().unwrap();
        let server = group.start_and_complete(client.pub_key()).unwrap();
        let needle: [u8; 8] = server.secret.secret_bytes()[at..at + 8].try_into().unwrap();
        set_needle(needle);
        SEEN.reset();
        let secret = client.complete(&server.pub_key).unwrap();
        let agreed = secret.secret_bytes() == server.secret.secret_bytes();
        drop(secret);
        drop(server);
        let (freed, with) = (SEEN.freed.load(Relaxed), SEEN.with_needle.load(Relaxed));
        set_needle([0; 8]);
        seen.push((what, agreed, freed, with));
    }
    // Control: a freed block that holds the needle is seen.
    let client = group.start().unwrap();
    let server = group.start_and_complete(client.pub_key()).unwrap();
    let needle: [u8; 8] = server.secret.secret_bytes()[..8].try_into().unwrap();
    set_needle(needle);
    SEEN.reset();
    drop(black_box(server.secret.secret_bytes().to_vec()));
    let control = SEEN.with_needle.load(Relaxed);
    set_needle([0; 8]);
    drop(server);
    drop(client);
    println!(
        "E25-S6 F-959 HEAP (what, agreed, blocks freed, blocks with the needle): {seen:?}; control {control}"
    );
    assert_eq!(control, 1, "a freed block with the needle is seen");
    for (what, agreed, freed, with) in seen {
        assert!(agreed, "{what}: the two sides agree");
        assert!(freed > 0, "{what}: the probe saw no free");
        assert_eq!(with, 0, "a freed block held {what}");
    }
}

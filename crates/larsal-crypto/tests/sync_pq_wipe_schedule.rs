//! E25-S6 attack (6), F-711 (CRY-05.17, CRY-05 T27): E25-S3 round 2 Checker
//! 2's wipe probe (builds/e25s3/r2/checker2/attack/c2_wipe.rs), beside
//! tests/sync_pq_wipe.rs, which looks only for K, `S_acct` and the seeds. It
//! needs pq.rs's test-only seam `kem_shared_secret`, so it is built only
//! with `test-kem-secret` (the workspace's test build turns it on through
//! larsal-ffi's and larsal-sync's dev-dependencies). After E25-S3's secret
//! calls (AccountKeys::new, the binding, wrap_record::make and
//! open, the blob written and restored), this process's writable memory holds
//! no copy of a wrap's X-Wing shared secret, of its HPKE key schedule's secret,
//! AEAD key and exporter secret, of a wrapped plaintext once each SecretBytes
//! that held it is dropped, and no more copies of the blob's plaintext where
//! its two keys meet than before the blob was made; and exactly one copy each
//! of S_acct, the ML-DSA-65 seed, the Ed25519 seed and the receiving seed. No
//! freed heap block holds 8 bytes of the shared secret, the AEAD key or the
//! plaintext. Controls: the derived key opens the record's ct (the needles are
//! the values HPKE used), and a planted copy of each is found. One test only.

#![cfg(feature = "test-kem-secret")]

use larsal_crypto::account::AccountKeys;
use larsal_crypto::secret::SecretBytes;
use larsal_crypto::{aead, pq, wrap_record};
use larsal_platform::memory::{Probe, Seen, copies_in_memory, set_needle};
use std::alloc::System;
use std::hint::black_box;
use std::sync::atomic::Ordering::Relaxed;
use zeroize::Zeroize;

static SEEN: Seen = Seen::new();

#[global_allocator]
static ALLOC: Probe<System> = Probe(System, &SEEN);

const MASK: u8 = 0x3c;

fn masked(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| b ^ MASK).collect()
}

/// The first 8 bytes of a masked span, unmasked, with no heap block.
fn needle_of(masked_span: &[u8]) -> [u8; 8] {
    std::array::from_fn(|i| masked_span[i] ^ MASK)
}

const SUITE_ID: [u8; 10] = *b"HPKE\x64\x7a\x00\x01\x00\x03";

fn labeled_extract(salt: &[u8], label: &[u8], ikm: &[u8]) -> Vec<u8> {
    let mut labeled = b"HPKE-v1".to_vec();
    labeled.extend_from_slice(&SUITE_ID);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    let (prk, _) = hkdf::Hkdf::<sha2::Sha256>::extract(Some(salt), &labeled);
    labeled.zeroize();
    prk.to_vec()
}

fn labeled_expand(prk: &[u8], label: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut labeled = u16::try_from(len).unwrap().to_be_bytes().to_vec();
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(&SUITE_ID);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(info);
    let mut out = vec![0u8; len];
    hkdf::Hkdf::<sha2::Sha256>::from_prk(prk)
        .unwrap()
        .expand(&labeled, &mut out)
        .unwrap();
    out
}

/// On a thread of its own that ends before any count: the wrap's X-Wing shared
/// secret (the test-only seam), RFC 9180's key schedule from it (base mode, no
/// psk), and a check that the derived key and nonce open the record's ct to
/// `masked_plain`. Returns the masked shared secret, secret, key and exporter
/// secret.
fn masked_schedule(
    seed: &SecretBytes,
    record: &wrap_record::WrapRecord,
    masked_plain: &[u8],
) -> [Vec<u8>; 4] {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(4 << 20)
            .spawn_scoped(scope, || {
                let ss = pq::kem_shared_secret(seed, &record.enc).unwrap();
                let psk_id_hash = labeled_extract(&[], b"psk_id_hash", &[]);
                let info_hash = labeled_extract(&[], b"info_hash", &record.info);
                let mut ksc = vec![0u8];
                ksc.extend_from_slice(&psk_id_hash);
                ksc.extend_from_slice(&info_hash);
                let mut secret = labeled_extract(ss.expose(), b"secret", &[]);
                let mut key = labeled_expand(&secret, b"key", &ksc, 32);
                let nonce = labeled_expand(&secret, b"base_nonce", &ksc, 12);
                let mut exp = labeled_expand(&secret, b"exp", &ksc, 32);
                let (body, tag) = record.ct.split_at(record.ct.len() - 16);
                let mut data = body.to_vec();
                let k = SecretBytes::new(key.clone());
                aead::open_in_place(
                    &k,
                    &nonce.as_slice().try_into().unwrap(),
                    &[],
                    &mut data,
                    &tag.try_into().unwrap(),
                )
                .expect("the derived HPKE key opens the record");
                let right = masked(&data) == masked_plain;
                data.zeroize();
                assert!(right, "the derived key gives the plaintext");
                drop(k);
                let out = [
                    masked(ss.expose()),
                    masked(&secret),
                    masked(&key),
                    masked(&exp),
                ];
                secret.zeroize();
                key.zeroize();
                exp.zeroize();
                drop(ss);
                out
            })
            .unwrap()
            .join()
            .unwrap()
    })
}

type Counts = (Vec<usize>, Vec<usize>, usize, usize);

#[test]
fn cry05_rt_f711_no_copy_of_the_kem_secret_its_key_schedule_or_a_plaintext_is_left() {
    const INFO: &[u8] = b"E25-S6 info: vault 9, reader 4";
    let account = AccountKeys::new().unwrap();
    let identity = account.identity_private_key();
    let ids = [
        masked(account.account_secret().expose()),
        masked(&identity.expose()[..32]),
        masked(&identity.expose()[32..]),
        masked(account.kem_seed().expose()),
    ];
    let binding = account.kem_signature(&[0xc2; 16]).unwrap();
    // The wrapped plaintext: drawn into a SecretBytes, masked, then wrapped.
    let plain = larsal_crypto::random::bytes(32).unwrap();
    let masked_plain = masked(plain.expose());
    let record = wrap_record::make(
        account.kem_public_key(),
        INFO,
        plain.expose(),
        [0xc2; 16],
        identity,
    )
    .unwrap();
    drop(plain);
    let schedule = masked_schedule(account.kem_seed(), &record, &masked_plain);
    let names = [
        "KEM shared secret",
        "HPKE secret",
        "HPKE AEAD key",
        "HPKE exporter secret",
    ];
    // Where the blob's two keys meet (the Ed25519 seed's last 4 bytes, the
    // receiving seed's first 4): masked straight from the blob, which is then
    // dropped. The account's own two blocks may sit side by side, so the
    // check is against the count before any blob is held.
    let masked_meet = {
        let blob = account.blob_plaintext();
        masked(&blob.expose()[60..68])
    };
    let meet_before = copies_in_memory(&masked_meet, MASK);

    let mut report = Vec::new();
    let count = |after: &str, report: &mut Vec<String>| -> Counts {
        let own: Vec<usize> = ids.iter().map(|n| copies_in_memory(n, MASK)).collect();
        let derived: Vec<usize> = schedule.iter().map(|n| copies_in_memory(n, MASK)).collect();
        let p = copies_in_memory(&masked_plain, MASK);
        let m = copies_in_memory(&masked_meet, MASK);
        report.push(format!(
            "E25-S6 F-711 RESIDUE after {after}: own {own:?} (S_acct, ML-DSA seed, Ed25519 seed, receiving seed), derived {derived:?} {names:?}, plaintext {p}, blob meet {m} (before any blob {meet_before})"
        ));
        (own, derived, p, m)
    };
    let after_make = count("make, plaintext dropped", &mut report);
    let opened = wrap_record::open(
        &record,
        account.identity_public_key(),
        INFO,
        account.kem_seed(),
    )
    .unwrap();
    let opened_right = masked(opened.expose()) == masked_plain;
    let while_open = count("open, plaintext held", &mut report);
    drop(opened);
    let after_open = count("open, plaintext dropped", &mut report);
    let (meet_held, after_blob) = {
        let blob = account.blob_plaintext();
        let held = copies_in_memory(&masked_meet, MASK);
        let restored = AccountKeys::from_blob(
            SecretBytes::new(account.account_secret().expose().to_vec()),
            &blob,
        )
        .unwrap();
        drop(black_box(restored.kem_signature(&[0xc2; 16])));
        drop(restored);
        drop(blob);
        (held, count("blob and from_blob, dropped", &mut report))
    };
    // Planted controls: the search finds each derived value when one copy is
    // held, and none once that copy is wiped.
    let mut planted = Vec::new();
    for n in &schedule {
        let copy = SecretBytes::new(masked(n));
        let held = copies_in_memory(n, MASK);
        drop(copy);
        planted.push((held, copies_in_memory(n, MASK)));
    }
    for line in &report {
        println!("{line}");
    }
    println!(
        "E25-S6 F-711 CONTROLS: opened right {opened_right}, blob meet while held {meet_held}, planted (held, dropped) {planted:?}"
    );
    assert!(opened_right);
    assert_eq!(
        meet_held,
        meet_before + 1,
        "the meet needle finds a held blob"
    );
    assert_eq!(
        planted,
        vec![(1, 0); 4],
        "the search finds a planted derived value"
    );
    for (after, (own, derived, p, m), want_p) in [
        ("make", &after_make, 0),
        ("open, held", &while_open, 1),
        ("open, dropped", &after_open, 0),
        ("blob", &after_blob, 0),
    ] {
        assert_eq!(own, &vec![1, 1, 1, 1], "own secrets after {after}");
        assert_eq!(derived, &vec![0, 0, 0, 0], "derived secrets after {after}");
        assert_eq!(*p, want_p, "plaintext copies after {after}");
        assert_eq!(*m, meet_before, "blob meet copies after {after}");
    }
    assert_eq!(binding.len(), 3373);

    // Freed heap blocks. The plaintext is known before make: make, two opens
    // and the drops all run under its needle. The shared secret and the AEAD
    // key are known only after make (the encapsulation draws fresh
    // randomness): two opens of the record run under each.
    let mut heap = Vec::new();
    let plain = larsal_crypto::random::bytes(32).unwrap();
    let mp = masked(plain.expose());
    set_needle(needle_of(&mp));
    SEEN.reset();
    let r = wrap_record::make(
        account.kem_public_key(),
        b"h",
        plain.expose(),
        [1; 16],
        identity,
    )
    .unwrap();
    for _ in 0..2 {
        drop(
            wrap_record::open(&r, account.identity_public_key(), b"h", account.kem_seed()).unwrap(),
        );
    }
    drop(plain);
    heap.push((
        "plaintext",
        SEEN.freed.load(Relaxed),
        SEEN.with_needle.load(Relaxed),
    ));
    set_needle([0; 8]);
    let sched = masked_schedule(account.kem_seed(), &r, &mp);
    for (what, which) in [("KEM shared secret", 0usize), ("HPKE AEAD key", 2)] {
        set_needle(needle_of(&sched[which]));
        SEEN.reset();
        for _ in 0..2 {
            drop(
                wrap_record::open(&r, account.identity_public_key(), b"h", account.kem_seed())
                    .unwrap(),
            );
        }
        heap.push((
            what,
            SEEN.freed.load(Relaxed),
            SEEN.with_needle.load(Relaxed),
        ));
        set_needle([0; 8]);
    }
    // Control: a freed block that holds the needle is seen.
    set_needle(needle_of(&sched[0]));
    SEEN.reset();
    drop(black_box(masked(&sched[0])));
    let control = SEEN.with_needle.load(Relaxed);
    set_needle([0; 8]);
    println!(
        "E25-S6 F-711 HEAP (what, blocks freed, blocks with the needle): {heap:?}; control {control}"
    );
    assert_eq!(control, 1, "a freed block with the needle is seen");
    for (what, freed, with) in heap {
        assert!(freed > 0, "{what}");
        assert_eq!(with, 0, "a freed block held {what}");
    }
}

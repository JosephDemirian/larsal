//! F-1420 (E20-S7 part 1, Checker 2's C2-2): a Recovery Kit whose line break
//! before `Secret:` was lost holds the secret's text on its Account line.
//! Reading it must leave no copy of that text: larsal-proto's kit reader
//! checks the account's length and digits before it copies the value. Both
//! apps read a kit through that reader, here through larsal-sync's
//! `Kit::read`. The jsc check of the same kit cannot show this on
//! vault.wasm, whose zeroing allocator (LD-133) wipes a copy when it is
//! freed; this probe looks at each block before it goes back. The control: a
//! lower-case copy freed on purpose is seen. One test only: the probe counts
//! every block this process frees. Demo data only.

use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_platform::memory::{Probe, Seen, set_needle};
use larsal_proto::kit;
use larsal_proto::messages::AccountId;
use larsal_sync::account::Kit;
use std::alloc::System;
use std::hint::black_box;
use std::sync::atomic::Ordering::Relaxed;

static SEEN: Seen = Seen::new();

#[global_allocator]
static ALLOC: Probe<System> = Probe(System, &SEEN);

#[test]
fn f1420_a_kit_with_its_secret_on_the_account_line_frees_no_copy_of_it() {
    let secret = SecretBytes::new((0..32).collect());
    let account = AccountId::from_bytes([0xa3; 16]);
    let text = kit::text("https://127.0.0.1:8443", &[0xab; 32], &account, &secret);
    let one_line = SecretString::new(text.expose().replace("\nSecret:", " Secret:"));
    let lower = one_line
        .expose()
        .split("Secret:")
        .nth(1)
        .unwrap()
        .trim()
        .to_ascii_lowercase();
    assert_ne!(
        lower,
        lower.to_ascii_uppercase(),
        "the secret's text has letters"
    );
    let needle: [u8; 8] = lower.as_bytes()[..8].try_into().unwrap();

    set_needle(needle);
    drop(black_box(lower.clone()));
    let control = SEEN.with_needle.swap(0, Relaxed);
    let read = Kit::read(&one_line).is_err();
    let left = SEEN.with_needle.load(Relaxed);
    set_needle([0; 8]);

    assert_eq!(
        control, 1,
        "the control: a freed lower-case copy of the secret is seen"
    );
    assert!(read, "a kit without its Secret line does not read");
    assert_eq!(
        left, 0,
        "kit_read freed {left} blocks that held the secret's text"
    );
}

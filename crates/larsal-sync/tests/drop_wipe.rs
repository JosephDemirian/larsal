//! E17-S3, the lead's ruling (7)'s wipe probe (SYN-04.9 with SYN-06.8, AGENTS.md
//! rule 4): larsal-platform's `copies_in_memory` under its `Zeroing`
//! allocator (LD-133), which larsal-ffi installs in the Mac app, so every
//! freed block is zero (not `memory::Probe`, F-725). N joins by approval and
//! holds the account's keys (its client and its device store); E revokes N;
//! N's next call and its fresh sign-in get 401, so N drops: `drop::begin`
//! and `drop::finish` over N's state and store, then `Server::forget`. E's
//! client and store are dropped first, so after N's drop no form of
//! `S_acct`, the identity key or the receiving seed may be anywhere in this
//! process's writable memory (larsal-server's, in process, holds none). The
//! control: an unwiped copy is found. One test only: the search reads all
//! of this process's memory.

use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_platform::device_key::DeviceKey;
use larsal_platform::memory::{Zeroing, copies_in_memory};
use larsal_sync::account::Keep;
use larsal_sync::client::{Revoked, Server};
use larsal_sync::drop::{begin, finish};
use larsal_sync::state::{Account, State};
use larsal_sync::test_server::{Memory, TestClock, approve, larsal_server};

#[global_allocator]
static ALLOC: Zeroing<std::alloc::System> = Zeroing(std::alloc::System);

const PASSWORD: &str = "E17demoS3-drop-wipe-pw";
/// Every span this test searches all memory for is kept XOR this mask, so
/// the search never finds its own needle.
const MASK: u8 = 0x5a;

/// `values` masked, on a thread of its own that has ended before any count
/// (as tests/account_wipe.rs's `learn`); the values are wiped there.
fn learn(values: Vec<(&'static str, SecretBytes)>) -> Vec<(&'static str, Vec<u8>)> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(4 << 20)
            .spawn_scoped(scope, move || {
                values
                    .into_iter()
                    .map(|(name, v)| (name, v.expose().iter().map(|b| b ^ MASK).collect()))
                    .collect()
            })
            .unwrap()
            .join()
            .unwrap()
    })
}

#[test]
fn e17s3_a_drop_leaves_no_account_secret_in_memory() {
    let password = SecretString::new(String::from(PASSWORD));
    let app = larsal_server();
    let t0 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    app.seams.set_clock(t0);
    let client = || Server::<DeviceKey>::new(&app.address(), app.pin).unwrap();
    let mut e = client();
    let account = e
        .sign_up(DeviceKey::test_seam().unwrap())
        .unwrap()
        .account_id;
    let e_keep = Memory::default();
    drop(e.sign_up_account(&account, &password, &e_keep).unwrap());
    app.seams.set_clock(t0 + 61);
    let mut n = client();
    let n_keep = Memory::default();
    let key = DeviceKey::test_seam().unwrap();
    let public = larsal_sync::client::Signer::public_key(&key).unwrap();
    let device = approve(&mut e, &mut n, key, &*TestClock::at(0), &password, &n_keep).unwrap();
    let address = n.address().to_owned();
    let label = format!("{address} account {account}");
    let item = n_keep.get(&label).unwrap();
    let needles = learn(vec![
        ("S_acct", SecretBytes::new(item.expose()[..32].to_vec())),
        (
            "the identity key",
            SecretBytes::new(item.expose()[32..96].to_vec()),
        ),
        (
            "the receiving seed",
            SecretBytes::new(item.expose()[96..].to_vec()),
        ),
    ]);
    drop(item);

    app.seams.set_clock(t0 + 122);
    assert_eq!(e.revoke(&device), Ok(Revoked::Done));
    drop(e);
    drop(e_keep);
    assert!(n.list().is_err());
    assert!(n.must_drop());
    let mut state = State {
        servers: vec![larsal_sync::state::Server {
            address: address.clone(),
            pin: app.pin,
            account: Some(Account {
                account,
                device,
                label: "0a".repeat(16),
                public_key: public,
                kit_due: false,
            }),
        }],
        ..State::default()
    };
    begin(&mut state, &address);
    assert!(finish(&mut state, &mut |_| true, &n_keep, &|_, _| true));
    n.forget();
    assert!(n_keep.0.lock().unwrap().is_empty());

    let found: Vec<(&str, usize)> = needles
        .iter()
        .map(|(name, span)| (*name, copies_in_memory(span, MASK)))
        .collect();
    println!("RESIDUE after the drop: {found:?}");
    // The control: an unwiped copy of S_acct is found.
    let control = std::hint::black_box(needles[0].1.iter().map(|b| b ^ MASK).collect::<Vec<u8>>());
    let seen = copies_in_memory(&needles[0].1, MASK);
    drop(control);
    println!("RESIDUE control, an unwiped copy of S_acct: {seen}");
    assert!(seen >= 1, "the search found no unwiped copy");
    assert!(found.iter().all(|(_, n)| *n == 0), "{found:?}");
    drop(n);
    drop(n_keep);
}

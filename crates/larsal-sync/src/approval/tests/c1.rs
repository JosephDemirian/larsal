//! Checker 1 of E17-S2 (its finding F1), adopted by E17-S3 (the lead's
//! ruling (10) (a)): attacks on SYN-05 and SYN-06.11 planted through relays
//! this module writes, between two test clients and Larsal's strict server
//! in process. Each kills a check no other test covered: c1_c1 ME1, c1_c2
//! MN1, c1_c3 ME2 and ME3, c1_c13 MN2 and MN3, c1_c14 MX2, c1_c15 MX3.

use super::*;
use std::sync::atomic::AtomicBool;

fn c1_is_state(q: &Request) -> bool {
    q.method == "GET"
        && q.path.starts_with("/v1/approvals/")
        && q.path.len() == "/v1/approvals/".len() + 32
}

fn c1_deletes(w: &World, by_n: bool) -> usize {
    w.seen()
        .iter()
        .filter(|(q, _)| q.method == "DELETE" && is_n(q) == by_n)
        .count()
}

/// The claim's device key swapped on the way to the server (N's own view
/// restored): E's check that K_C names the claim's device refuses the
/// reveal. No code on E, E sends DELETE, nothing sealed or signed.
#[test]
fn c1_c1_a_claim_key_swapped_on_the_way_is_refused_by_e_before_any_code() {
    let real: Arc<Mutex<Option<[u8; DEVICE_KEY]>>> = Arc::default();
    let (r1, r2) = (real.clone(), real);
    let attacker = DeviceKey::test_seam().unwrap().public_key().unwrap();
    let w = World::new(move |app| {
        Scripted::relay(
            app,
            move |q| {
                if q.method == "POST" && q.path == "/v1/approvals/claim" {
                    let mut claim = ApprovalClaim::read(&q.body).unwrap();
                    *r1.lock().unwrap() = Some(claim.device_public_key);
                    claim.device_public_key = attacker;
                    return Some(claim.to_json());
                }
                None
            },
            move |q, body| {
                if !(c1_is_state(q) && is_n(q)) {
                    return None;
                }
                let mut state = ApprovalState::read(body).ok()?;
                if state.device_public_key.is_some() {
                    state.device_public_key = *r2.lock().unwrap();
                }
                Some(state.to_json())
            },
        )
    });
    let mut e = w.e();
    w.later();
    let mut n = w.client();
    let clock = TestClock::at(0);
    let before = probe::counts();
    let approver = e.c.approval_start(&*clock).unwrap();
    let claimant = n
        .approval_claim(&approver.code(), DeviceKey::test_seam().unwrap(), &*clock)
        .unwrap();
    let approver = waiting(approver.poll(&mut e.c, &*clock).unwrap());
    let n_side = ready(claimant.poll(&mut n, &*clock).unwrap());
    let deletes = c1_deletes(&w, false);
    let got = approver.poll(&mut e.c, &*clock);
    assert_eq!(got.err(), Some(AccountFail::CodeFailed), "E shows no code");
    assert_eq!(c1_deletes(&w, false), deletes + 1, "E ended it");
    assert_eq!(&probe::counts()[1..], &before[1..]);
    assert!(!w.seen().iter().any(|(q, _)| q.path.ends_with("/seal")));
    assert_eq!(
        n_side.codes_match().poll(&mut n, &*clock).err(),
        Some(AccountFail::CodeFailed)
    );
    assert_eq!(n.sign_in(), Err(Fail::Key));
}

/// SYN-05's edge case "C gets a second message (2) with other keys": after
/// N revealed, its look shows another K_R (variant 0) or another n_R
/// (variant 1). N ends the request with DELETE; E's seal then finds it
/// gone and seals nothing; N has no device.
#[test]
fn c1_c2_a_second_message_2_toward_n_after_its_reveal_ends_the_request() {
    for variant in 0..2 {
        let revealed: Arc<AtomicBool> = Arc::default();
        let (v1, v2) = (revealed.clone(), revealed);
        let (_, other_identity) = pq::identity_keypair().unwrap();
        let w = World::new(move |app| {
            Scripted::relay(
                app,
                move |q| {
                    if q.method == "POST" && q.path.ends_with("/reveal") {
                        v1.store(true, Ordering::SeqCst);
                    }
                    None
                },
                move |q, body| {
                    if !(c1_is_state(q) && is_n(q) && v2.load(Ordering::SeqCst)) {
                        return None;
                    }
                    let mut state = ApprovalState::read(body).ok()?;
                    let (keys, mut nonce) = state.keys_r.take()?;
                    let keys = if variant == 0 {
                        let (_, device) = wire::split_keys_r(&keys).unwrap();
                        wire::keys_r(&other_identity, &device).unwrap()
                    } else {
                        nonce[0] ^= 1;
                        keys
                    };
                    state.keys_r = Some((keys, nonce));
                    Some(state.to_json())
                },
            )
        });
        let mut e = w.e();
        w.later();
        let mut n = w.client();
        let clock = TestClock::at(0);
        let (e_side, n_side) = to_codes(&w, &mut e, &mut n, &clock);
        assert_eq!(e_side.code(), n_side.code(), "the first messages were real");
        let deletes = c1_deletes(&w, true);
        let got = n_side.codes_match().poll(&mut n, &*clock);
        assert_eq!(
            got.err(),
            Some(AccountFail::CodeFailed),
            "variant {variant}"
        );
        assert_eq!(c1_deletes(&w, true), deletes + 1, "N ended it");
        let before = probe::counts();
        assert_eq!(
            e_side.codes_match().seal(&mut e.c, &*clock).err(),
            Some(AccountFail::CodeFailed)
        );
        assert_eq!(probe::counts(), before, "nothing sealed or signed");
        assert_eq!(n.sign_in(), Err(Fail::Key));
    }
}

/// E's view changed after E answered: its own message (2)'s nonce
/// (variant 0), its K_R (variant 1), the claim's device (variant 2). E
/// ends the request; N's next look fails.
#[test]
fn c1_c3_e_s_view_changed_after_e_answered_ends_the_request() {
    for variant in 0..3 {
        let answered: Arc<AtomicBool> = Arc::default();
        let (a1, a2) = (answered.clone(), answered);
        let (_, other_identity) = pq::identity_keypair().unwrap();
        let other_device = DeviceKey::test_seam().unwrap().public_key().unwrap();
        let w = World::new(move |app| {
            Scripted::relay(
                app,
                move |q| {
                    if q.method == "POST" && q.path.ends_with("/keys") {
                        a1.store(true, Ordering::SeqCst);
                    }
                    None
                },
                move |q, body| {
                    if !(c1_is_state(q) && !is_n(q) && a2.load(Ordering::SeqCst)) {
                        return None;
                    }
                    let mut state = ApprovalState::read(body).ok()?;
                    match variant {
                        0 => {
                            let (k, mut nonce) = state.keys_r.take()?;
                            nonce[31] ^= 1;
                            state.keys_r = Some((k, nonce));
                        }
                        1 => {
                            let (k, nonce) = state.keys_r.take()?;
                            let (_, d) = wire::split_keys_r(&k).unwrap();
                            state.keys_r =
                                Some((wire::keys_r(&other_identity, &d).unwrap(), nonce));
                        }
                        _ => state.device_public_key = Some(other_device),
                    }
                    Some(state.to_json())
                },
            )
        });
        let mut e = w.e();
        w.later();
        let mut n = w.client();
        let clock = TestClock::at(0);
        let approver = e.c.approval_start(&*clock).unwrap();
        let claimant = n
            .approval_claim(&approver.code(), DeviceKey::test_seam().unwrap(), &*clock)
            .unwrap();
        let approver = waiting(approver.poll(&mut e.c, &*clock).unwrap());
        let deletes = c1_deletes(&w, false);
        assert_eq!(
            approver.poll(&mut e.c, &*clock).err(),
            Some(AccountFail::CodeFailed),
            "variant {variant}"
        );
        assert_eq!(c1_deletes(&w, false), deletes + 1, "variant {variant}");
        assert_eq!(
            claimant.poll(&mut n, &*clock).err(),
            Some(AccountFail::CodeFailed)
        );
    }
}

/// N's own checks of its view (the claim and the commitment must be its
/// own): a look that shows another claim device (variant 0) or another
/// commitment (variant 1) ends the request on N with DELETE; N reveals
/// nothing.
#[test]
fn c1_c13_n_s_view_of_its_claim_or_commitment_changed_ends_the_request() {
    for variant in 0..2 {
        let other_device = DeviceKey::test_seam().unwrap().public_key().unwrap();
        let w = World::new(move |app| {
            Scripted::relay(
                app,
                |_| None,
                move |q, body| {
                    if !(c1_is_state(q) && is_n(q)) {
                        return None;
                    }
                    let mut state = ApprovalState::read(body).ok()?;
                    if variant == 0 {
                        state.device_public_key = Some(other_device);
                    } else {
                        state.commit = Some([0x0d; 32]);
                    }
                    Some(state.to_json())
                },
            )
        });
        let mut e = w.e();
        w.later();
        let mut n = w.client();
        let clock = TestClock::at(0);
        let approver = e.c.approval_start(&*clock).unwrap();
        let claimant = n
            .approval_claim(&approver.code(), DeviceKey::test_seam().unwrap(), &*clock)
            .unwrap();
        let approver = waiting(approver.poll(&mut e.c, &*clock).unwrap());
        let deletes = c1_deletes(&w, true);
        assert_eq!(
            claimant.poll(&mut n, &*clock).err(),
            Some(AccountFail::CodeFailed),
            "variant {variant}"
        );
        assert_eq!(c1_deletes(&w, true), deletes + 1, "variant {variant}");
        assert!(!w.seen().iter().any(|(q, _)| q.path.ends_with("/reveal")));
        assert_eq!(
            approver.poll(&mut e.c, &*clock).err(),
            Some(AccountFail::CodeFailed)
        );
    }
}

/// E's own 15 minutes pass between its user's Codes match and the seal
/// (the server's clock has not moved): no seal is made or sent, E ends the
/// request.
#[test]
fn c1_c14_e_s_own_15_minutes_pass_before_the_seal() {
    let w = World::plain();
    let mut e = w.e();
    w.later();
    let mut n = w.client();
    let (e_clock, n_clock) = (TestClock::at(0), TestClock::at(0));
    let approver = e.c.approval_start(&*e_clock).unwrap();
    let claimant = n
        .approval_claim(&approver.code(), DeviceKey::test_seam().unwrap(), &*n_clock)
        .unwrap();
    let approver = waiting(approver.poll(&mut e.c, &*e_clock).unwrap());
    let n_side = ready(claimant.poll(&mut n, &*n_clock).unwrap());
    let e_side = ready(approver.poll(&mut e.c, &*e_clock).unwrap());
    assert_eq!(e_side.code(), n_side.code());
    let matched = e_side.codes_match();
    e_clock.advance(LIFE_MS);
    let deletes = c1_deletes(&w, false);
    let before = probe::counts();
    assert_eq!(
        matched.seal(&mut e.c, &*e_clock).err(),
        Some(AccountFail::CodeFailed)
    );
    assert_eq!(probe::counts(), before, "nothing sealed or signed");
    assert_eq!(c1_deletes(&w, false), deletes + 1);
    assert!(!w.seen().iter().any(|(q, _)| q.path.ends_with("/seal")));
    drop(n_side);
}

/// N's own 15 minutes pass while it waits for E's message (2) (the server's
/// clock has not moved): N reveals nothing, ends the request with DELETE by
/// the code, and E's next look fails.
#[test]
fn c1_c15_n_s_own_15_minutes_pass_before_its_reveal() {
    let w = World::plain();
    let mut e = w.e();
    w.later();
    let mut n = w.client();
    let (e_clock, n_clock) = (TestClock::at(0), TestClock::at(0));
    let approver = e.c.approval_start(&*e_clock).unwrap();
    let claimant = n
        .approval_claim(&approver.code(), DeviceKey::test_seam().unwrap(), &*n_clock)
        .unwrap();
    let approver = waiting(approver.poll(&mut e.c, &*e_clock).unwrap());
    n_clock.advance(LIFE_MS);
    let deletes = c1_deletes(&w, true);
    assert_eq!(
        claimant.poll(&mut n, &*n_clock).err(),
        Some(AccountFail::CodeFailed)
    );
    assert_eq!(c1_deletes(&w, true), deletes + 1, "N ended it");
    assert!(
        !w.seen().iter().any(|(q, _)| q.path.ends_with("/reveal")),
        "N revealed nothing"
    );
    assert!(
        approver.poll(&mut e.c, &*e_clock).is_err(),
        "E's look fails"
    );
}

/// E17-S3 round 2, the lead's ruling R7 (C1-03, Checker 1's plant), ruling
/// (10) (b): a keys record whose blob is of another version after the seal
/// is refused (`NeedsUpdate`): N keeps nothing, holds no account, and the
/// refusal ends the request with the code, so (devices, approvals) is
/// (1, 0): E has one device, the request gives 404 and N's pending device
/// signs in no more.
#[test]
fn syn06_11_b_r7_a_blob_of_another_version_ends_the_request() {
    let lie: Arc<Mutex<Option<Vec<u8>>>> = Arc::default();
    let served = lie.clone();
    let w = World::new(move |app| {
        Scripted::proxy_with(app, move |q| {
            let body = served.lock().unwrap().clone()?;
            (q.method == "GET" && q.path == "/v1/account/keys")
                .then(|| crate::test_server::Response::new(200, &body))
        })
    });
    let mut e = w.e();
    let mut record = e.c.get_keys().unwrap();
    record.blob[1] ^= 0x01;
    *lie.lock().unwrap() = Some(record.to_json());
    let (got, mut n) = to_seal(&w, &mut e);
    let mut sealed = ready(got.unwrap());
    let keep = Memory::default();
    let got = sealed.finish(&mut n, &password(), &keep).err();
    assert_eq!(got, Some(AccountFail::NeedsUpdate));
    assert!(keep.0.lock().unwrap().is_empty());
    assert_eq!(n.account_id(), None);
    *lie.lock().unwrap() = None;
    one_and_none(&w, &mut e, Some(&mut n));
}

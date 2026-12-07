//! Sensitive Checker 2 (E17-S2): a kill test for N's check that the claim
//! and the commitment it reads are its own (`Claimant::poll`, ruling (5): a
//! failed check ends the request). A relay in the middle shows N, after E's
//! message (2), the request with another commitment, or with another device
//! key in the claim: N must end the request (`DELETE`) and reveal nothing.
//! Demo data; 127.0.0.1 only.

use larsal_crypto::secret::SecretString;
use larsal_platform::device_key::DeviceKey;
use larsal_proto::approval::ApprovalState;
use larsal_sync::account::AccountFail;
use larsal_sync::approval::Polled;
use larsal_sync::client::Server;
use larsal_sync::test_server::{Memory, Scripted, TestClock, larsal_server_strict};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering::SeqCst};

/// The P-256 generator, 65 SEC1 bytes (SEC 2 v2 section 2.4.2): a valid
/// public key that is not N's.
const G: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
                 4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn c2_n_ends_a_request_that_shows_another_commitment_or_device() {
    let app = Arc::new(larsal_server_strict());
    let mut t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    app.seams.set_clock(t);
    let g: [u8; 65] = hex(G).try_into().unwrap();
    let lie = Arc::new(AtomicU8::new(0));
    let l = lie.clone();
    let relay = Scripted::relay(
        &app,
        |_| None,
        move |q, body| {
            let by_code = q
                .header("authorization")
                .is_some_and(|v| v.starts_with("Approval "));
            let mode = l.load(SeqCst);
            if q.method != "GET" || !by_code || mode == 0 {
                return None;
            }
            let mut s = ApprovalState::read(body).ok()?;
            s.keys_r.as_ref()?;
            if mode == 1 {
                let c = s.commit.as_mut()?;
                c[0] ^= 1;
            } else {
                s.device_public_key = Some(g);
            }
            Some(s.to_json())
        },
    );
    let client = || {
        let mut c = Server::new(&relay.address(), relay.pin).unwrap();
        c.sign_for_port(app.port);
        c
    };
    let clock = TestClock::at(0);
    let mut e = client();
    let account = e
        .sign_up(DeviceKey::test_seam().unwrap())
        .unwrap()
        .account_id;
    let keep = Memory::default();
    let pw = SecretString::new(String::from("E17demoS2-c2-ours-pw"));
    drop(e.sign_up_account(&account, &pw, &keep).unwrap());
    let mut results = Vec::new();
    for mode in [1u8, 2] {
        t += 61;
        app.seams.set_clock(t);
        lie.store(0, SeqCst);
        let mut n = client();
        let approver = e.approval_start(&*clock).unwrap();
        let claimant = n
            .approval_claim(&approver.code(), DeviceKey::test_seam().unwrap(), &*clock)
            .unwrap();
        let Polled::Waiting(approver) = approver.poll(&mut e, &*clock).unwrap() else {
            panic!("E answered the commitment and waits for N's reveal");
        };
        lie.store(mode, SeqCst);
        let from = relay.seen.lock().unwrap().len();
        let r = claimant.poll(&mut n, &*clock);
        let sent: Vec<(String, String)> = relay.seen.lock().unwrap()[from..]
            .iter()
            .map(|(q, _)| (q.method.clone(), q.path.clone()))
            .collect();
        lie.store(0, SeqCst);
        let revealed = sent
            .iter()
            .any(|(m, p)| m == "POST" && p.ends_with("/reveal"));
        let deleted = sent.iter().any(|(m, _)| m == "DELETE");
        let e_after = approver.poll(&mut e, &*clock);
        let what = if mode == 1 {
            "another commitment"
        } else {
            "another device key"
        };
        println!(
            "C2 OURS {what}: N's poll {:?}; N's requests {sent:?}; N revealed {revealed}; \
             N sent DELETE {deleted}; E's poll then {:?}",
            r.as_ref().err(),
            e_after.as_ref().err()
        );
        results.push((
            matches!(r, Err(AccountFail::CodeFailed)),
            revealed,
            deleted,
            matches!(e_after, Err(AccountFail::CodeFailed)),
        ));
    }
    println!("C2 OURS (N refused, N revealed, N sent DELETE, E ended): {results:?}");
    assert_eq!(results, [(true, false, true, true); 2]);
}

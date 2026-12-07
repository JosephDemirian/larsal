// Sensitive Checker 2's own wipe probe of E17-S2 (ruling (11), rule 4),
// included by tests/c2_wipe_system.rs (the system allocator, as the
// builder's probe) and tests/c2_wipe_zeroing.rs (larsal-platform's
// `Zeroing`, which larsal-ffi installs in the app). Unlike the builder's
// probe, N talks to the server directly (no proxy keeps its requests), and
// the code is searched in every form it takes: its 16 bytes, base32 as
// sent, in lower case, as shown in groups of 4, and the whole
// `Authorization` value. Five requests end five ways: Codes match (N
// joins), Codes differ on E, N cancels after its commitment, 15 minutes
// on both Macs' own clocks, a wrong code typed then E cancels. Counts
// after each end with the clients alive, after the clients are dropped,
// and after everything is dropped.

use larsal_crypto::pq;
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_platform::device_key::DeviceKey;
use larsal_platform::memory::copies_in_memory;
use larsal_proto::approval::{self as wire, ApprovalSeal, read_code};
use larsal_sync::account::{AccountFail, Keep};
use larsal_sync::approval::{LIFE_MS, Polled};
use larsal_sync::client::Server;
use larsal_sync::test_server::{Memory, Scripted, TestClock, larsal_server_strict};
use std::cell::Cell;
use std::time::Duration;

const PASSWORD: &str = "E17demoS2-c2-wipe-pw";
const MASK: u8 = 0x5a;

/// `values` masked, on a thread of its own that has ended before any count;
/// the values are wiped there.
fn learn(values: Vec<(String, SecretBytes)>) -> Vec<(String, Vec<u8>)> {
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

/// The approval code's forms, each in a `SecretBytes`.
fn code_forms(i: &str, code: &SecretBytes) -> Vec<(String, SecretBytes)> {
    let auth = wire::authorization(code);
    let shown = wire::code_shown(code);
    let flat = &auth.expose().as_bytes()[wire::SCHEME.len() + 1..];
    vec![
        (format!("{i}: code"), SecretBytes::new(code.expose().to_vec())),
        (format!("{i}: code base32"), SecretBytes::new(flat.to_vec())),
        (
            format!("{i}: code base32 lower"),
            SecretBytes::new(flat.to_ascii_lowercase()),
        ),
        (
            format!("{i}: code as shown"),
            SecretBytes::new(shown.expose().as_bytes().to_vec()),
        ),
        (
            format!("{i}: Authorization value"),
            SecretBytes::new(auth.expose().as_bytes().to_vec()),
        ),
    ]
}

fn ready<W, R>(p: Polled<W, R>) -> R {
    match p {
        Polled::Ready(r) => r,
        Polled::Waiting(_) => panic!("still waiting"),
    }
}

fn waiting<W, R>(p: Polled<W, R>) -> W {
    match p {
        Polled::Waiting(w) => w,
        Polled::Ready(_) => panic!("ready too early"),
    }
}

/// A needle whose name says it is a written form of the code (not its
/// 16 bytes).
fn text_form(name: &str) -> bool {
    name.contains("base32") || name.contains("as shown") || name.contains("Authorization")
}

#[test]
#[allow(clippy::too_many_lines)]
fn c2_wipe_probe_every_form_of_every_request_secret() {
    let password = || SecretString::new(String::from(PASSWORD));
    let app = larsal_server_strict();
    let t0 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let minute = Cell::new(0);
    let later = || {
        minute.set(minute.get() + 1);
        app.seams.set_clock(t0 + 61 * minute.get());
    };
    app.seams.set_clock(t0);
    // E goes through a relay that changes nothing, so the test can read its
    // seal's `enc`; E's routes carry no form of the code. N goes straight
    // to the server.
    let relay = Scripted::proxy(&app);
    let mut e = Server::new(&relay.address(), relay.pin).unwrap();
    e.sign_for_port(app.port);
    let direct = || Server::new(&app.address(), app.pin).unwrap();
    let clock = TestClock::at(0);

    let account = e
        .sign_up(DeviceKey::test_seam().unwrap())
        .unwrap()
        .account_id;
    let e_keep = Memory::default();
    drop(e.sign_up_account(&account, &password(), &e_keep).unwrap());
    let item = e_keep.get(&format!("{} account {account}", e.address())).unwrap();
    let s_acct = learn(vec![(
        "S_acct".to_owned(),
        SecretBytes::new(item.expose()[..32].to_vec()),
    )]);
    drop(item);
    let mut needles: Vec<(String, Vec<u8>)> = Vec::new();
    let mut counts: Vec<(&'static str, Vec<usize>, usize, usize)> = Vec::new();
    let mut count = |after: &'static str, needles: &[(String, Vec<u8>)]| {
        let found: Vec<usize> = needles
            .iter()
            .map(|(_, span)| copies_in_memory(span, MASK))
            .collect();
        let s = copies_in_memory(&s_acct[0].1, MASK);
        println!("C2 WIPE after {after}: needles {found:?}, S_acct {s}");
        counts.push((after, found, s, needles.len()));
    };

    // 1: Codes match on both; N joins.
    later();
    let mut n1 = direct();
    let n1_keep = Memory::default();
    let approver = e.approval_start(&*clock).unwrap();
    let typed = approver.code();
    let claimant = n1
        .approval_claim(&typed, DeviceKey::test_seam().unwrap(), &*clock)
        .unwrap();
    drop(typed);
    let [code, _, seed] = claimant.test_secrets();
    let approver = waiting(approver.poll(&mut e, &*clock).unwrap());
    let n_side = ready(claimant.poll(&mut n1, &*clock).unwrap());
    let e_side = ready(approver.poll(&mut e, &*clock).unwrap());
    assert_eq!(e_side.code(), n_side.code());
    e_side.codes_match().seal(&mut e, &*clock).unwrap();
    let mut sealed = ready(n_side.codes_match().poll(&mut n1, &*clock).unwrap());
    sealed.finish(&mut n1, &password(), &n1_keep).unwrap();
    drop(sealed);
    let enc = relay
        .requests()
        .iter()
        .find(|q| q.method == "POST" && q.path.ends_with("/seal"))
        .map(|q| ApprovalSeal::read(&q.body).unwrap().seal.enc)
        .unwrap();
    let shared = pq::kem_shared_secret(&seed, &enc).unwrap();
    let mut v = code_forms("1", &code);
    v.push(("1: the one-request seed".to_owned(), seed));
    v.push(("1: the X-Wing shared secret".to_owned(), shared));
    drop(code);
    needles.extend(learn(v));
    count("1: Codes match on both, N joined", &needles);

    // 2: Codes differ on E; N's next look finds the request ended.
    later();
    let mut n2 = direct();
    let approver = e.approval_start(&*clock).unwrap();
    let typed = approver.code();
    let claimant = n2
        .approval_claim(&typed, DeviceKey::test_seam().unwrap(), &*clock)
        .unwrap();
    drop(typed);
    let [code, _, seed] = claimant.test_secrets();
    let approver = waiting(approver.poll(&mut e, &*clock).unwrap());
    let n_side = ready(claimant.poll(&mut n2, &*clock).unwrap());
    let e_side = ready(approver.poll(&mut e, &*clock).unwrap());
    e_side.codes_differ(&mut e);
    assert!(matches!(
        n_side.codes_match().poll(&mut n2, &*clock),
        Err(AccountFail::CodeFailed)
    ));
    let mut v = code_forms("2", &code);
    v.push(("2: the one-request seed".to_owned(), seed));
    drop(code);
    needles.extend(learn(v));
    count("2: Codes differ on E", &needles);

    // 3: N cancels after its commitment, before E answered.
    later();
    let mut n3 = direct();
    let approver = e.approval_start(&*clock).unwrap();
    let typed = approver.code();
    let claimant = n3
        .approval_claim(&typed, DeviceKey::test_seam().unwrap(), &*clock)
        .unwrap();
    drop(typed);
    let [code, nonce_c, seed] = claimant.test_secrets();
    claimant.cancel(&mut n3);
    assert!(matches!(
        approver.poll(&mut e, &*clock),
        Err(AccountFail::CodeFailed)
    ));
    let mut v = code_forms("3", &code);
    v.push(("3: the one-request seed".to_owned(), seed));
    v.push(("3: n_C, never revealed".to_owned(), nonce_c));
    drop(code);
    needles.extend(learn(v));
    count("3: N cancelled after its commitment", &needles);

    // 4: 15 minutes on both Macs' own clocks after E answered, before N's
    // reveal.
    later();
    let mut n4 = direct();
    let own = TestClock::at(0);
    let approver = e.approval_start(&*own).unwrap();
    let typed = approver.code();
    let claimant = n4
        .approval_claim(&typed, DeviceKey::test_seam().unwrap(), &*own)
        .unwrap();
    drop(typed);
    let [code, nonce_c, seed] = claimant.test_secrets();
    let approver = waiting(approver.poll(&mut e, &*own).unwrap());
    own.advance(LIFE_MS);
    assert!(matches!(
        claimant.poll(&mut n4, &*own),
        Err(AccountFail::CodeFailed)
    ));
    assert!(matches!(
        approver.poll(&mut e, &*own),
        Err(AccountFail::CodeFailed)
    ));
    let mut v = code_forms("4", &code);
    v.push(("4: the one-request seed".to_owned(), seed));
    v.push(("4: n_C, never revealed".to_owned(), nonce_c));
    drop(code);
    needles.extend(learn(v));
    count("4: 15 minutes on the Macs' own clocks", &needles);

    // 5: N types a wrong code; then E's user closes the sheet.
    later();
    let mut n5 = direct();
    let approver = e.approval_start(&*clock).unwrap();
    let wrong_code = larsal_crypto::random::bytes(wire::CODE_BYTES).unwrap();
    let wrong = wire::code_shown(&wrong_code);
    assert!(matches!(
        n5.approval_claim(&wrong, DeviceKey::test_seam().unwrap(), &*clock),
        Err(AccountFail::CodeFailed)
    ));
    drop(wrong);
    let real = read_code(approver.code().expose()).unwrap();
    approver.cancel(&mut e);
    let mut v = code_forms("5 (wrong)", &wrong_code);
    v.extend(code_forms("5 (E's)", &real));
    drop(wrong_code);
    drop(real);
    needles.extend(learn(v));
    count("5: a wrong code typed, E cancelled", &needles);

    // The new Macs' clients dropped: their connections close.
    drop(n2);
    drop(n3);
    drop(n4);
    drop(n5);
    std::thread::sleep(Duration::from_secs(2));
    count("N clients 2 to 5 dropped", &needles);
    drop(e);
    drop(n1);
    std::thread::sleep(Duration::from_secs(2));
    count("every client dropped (device stores kept)", &needles);
    drop(e_keep);
    drop(n1_keep);
    count("every client and device store dropped", &needles);

    // The control: an unwiped copy of request 1's code is found.
    let control = std::hint::black_box(needles[0].1.iter().map(|b| b ^ MASK).collect::<Vec<u8>>());
    let seen = copies_in_memory(&needles[0].1, MASK);
    drop(control);
    let names: Vec<&str> = needles.iter().map(|(name, _)| name.as_str()).collect();
    println!("C2 WIPE zeroing allocator {ZEROING}; control {seen}; needles {names:?}");

    // Every count was printed before any is checked.
    assert!(seen >= 1, "the search found no unwiped copy");
    let last = counts.len() - 1;
    let mut failures = Vec::new();
    for (i, (after, found, s, _)) in counts.iter().enumerate() {
        // E17-S3, the lead's ruling (10)(e): each code call goes on a pinned
        // connection of its own, closed when the call returns, so under the
        // zeroing allocator no text form of a code is left at any count, the
        // clients alive or gone (a pooled connection would keep the last
        // request's text until its client goes).
        for (j, n) in found.iter().enumerate() {
            let name = &needles[j].0;
            let must_be_gone = !text_form(name) || ZEROING;
            if must_be_gone && *n != 0 {
                failures.push(format!("{n} copies of {name} after {after}"));
            }
        }
        // E's and N's keys and device store items; then the items only.
        let owners = if i == last {
            0
        } else if i == last - 1 {
            2
        } else {
            4
        };
        if *s != owners {
            failures.push(format!("S_acct {s} (want {owners}) after {after}"));
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}

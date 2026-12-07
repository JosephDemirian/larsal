//! Sensitive Checker 2 of E17-S2: two of its relay attacks, adopted by
//! E17-S3 (the lead's ruling (10) (a)): through larsal-server with
//! `Scripted::relay`, a second message (2) toward N after its reveal and
//! another commitment toward E after E answered (kills MC2), and `K_C`
//! swapped in E's view at the seal: E must seal to the key it compared
//! (kills MC20). Every count is printed before it is checked. Demo data
//! only; every socket is on 127.0.0.1.

use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_crypto::{pq, random, wrap_record};
use larsal_platform::device_key::DeviceKey;
use larsal_proto::approval::{
    self as wire, ApprovalClaim, ApprovalClaimed, ApprovalSeal, ApprovalState, CompareKeys, KEYS_R,
};
use larsal_proto::messages::Id;
use larsal_sync::account::AccountFail;
use larsal_sync::approval::Polled;
use larsal_sync::client::Server;
use larsal_sync::test_server::{
    LarsalServer, Memory, Request, Scripted, TestClock, larsal_server_strict,
};
use std::cell::Cell;
use std::sync::{Arc, Mutex};

const PASSWORD: &str = "E17demoS2-c2-relay-pw";

fn password() -> SecretString {
    SecretString::new(String::from(PASSWORD))
}

fn bytes(n: usize) -> Vec<u8> {
    random::bytes(n).unwrap().expose().to_vec()
}

fn b32() -> [u8; 32] {
    bytes(32).try_into().unwrap()
}

fn now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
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

/// What the relay of the through-server runs does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Mode {
    /// Passes everything on.
    #[default]
    Honest,
    /// Once armed: N's reads show M's own message (2).
    SecondKeysToN,
    /// Once armed: E's reads show another commitment.
    OtherCommitToE,
    /// Once armed: E's reads show `K_C` with M's X-Wing key.
    SwapKcToE,
}

/// The relay's memory of one request.
#[derive(Default)]
struct Middle {
    mode: Mode,
    armed: bool,
    device_n: Option<[u8; 65]>,
    ctx: Option<Vec<u8>>,
    seed: Option<SecretBytes>,
    keys_c_m: Vec<u8>,
    nonce_c_m: [u8; 32],
    keys_r_m: Option<(Vec<u8>, [u8; 32])>,
    identity: Vec<u8>,
}

fn is_n(q: &Request) -> bool {
    q.header("authorization")
        .is_some_and(|a| a.starts_with("Approval "))
}

fn on_request(st: &Mutex<Middle>, q: &Request) -> Option<Vec<u8>> {
    let mut m = st.lock().unwrap();
    if q.method == "POST" && q.path == "/v1/approvals/claim" {
        m.device_n = ApprovalClaim::read(&q.body)
            .ok()
            .map(|c| c.device_public_key);
        return None;
    }
    if q.method != "POST" {
        return None;
    }
    if !is_n(q) && q.path.ends_with("/keys") {
        let sent = CompareKeys::read(&q.body, KEYS_R).ok()?;
        let (identity, e_device) = wire::split_keys_r(&sent.keys)?;
        m.identity = identity;
        m.keys_r_m = Some((
            wire::keys_r(&bytes(pq::IDENTITY_PUBLIC), &e_device).unwrap(),
            b32(),
        ));
    }
    None
}

fn on_reply(st: &Mutex<Middle>, q: &Request, body: &[u8]) -> Option<Vec<u8>> {
    let mut m = st.lock().unwrap();
    if q.method == "POST" && q.path == "/v1/approvals/claim" {
        let c = ApprovalClaimed::read(body).ok()?;
        let device = m.device_n?;
        let (seed, xwing) = pq::xwing_keypair().unwrap();
        m.keys_c_m = wire::keys_c(&device, &xwing).unwrap();
        m.seed = Some(seed);
        m.nonce_c_m = b32();
        m.ctx = Some(wire::ctx(&c.account_id, &c.approval_id).unwrap());
        return None;
    }
    if q.method != "GET" || !q.path.starts_with("/v1/approvals/") {
        return None;
    }
    let n = is_n(q);
    let mut s = ApprovalState::read(body).ok()?;
    match m.mode {
        Mode::SecondKeysToN if n && m.armed => {
            s.keys_r.clone_from(&m.keys_r_m);
        }
        Mode::OtherCommitToE if !n && m.armed => {
            s.commit = Some(b32());
        }
        Mode::SwapKcToE if !n && m.armed => {
            let (_, nonce) = s.keys_c.clone()?;
            s.keys_c = Some((m.keys_c_m.clone(), nonce));
        }
        _ => return None,
    }
    Some(s.to_json())
}

struct World {
    app: LarsalServer,
    relay: Scripted,
    st: Arc<Mutex<Middle>>,
    t0: u64,
    minutes: Cell<u64>,
}

impl World {
    fn new() -> Self {
        let app = larsal_server_strict();
        let st = Arc::new(Mutex::new(Middle::default()));
        let (a, b) = (st.clone(), st.clone());
        let relay = Scripted::relay(
            &app,
            move |q| on_request(&a, q),
            move |q, body| on_reply(&b, q, body),
        );
        let t0 = now_seconds();
        app.seams.set_clock(t0);
        Self {
            app,
            relay,
            st,
            t0,
            minutes: Cell::new(0),
        }
    }

    /// A minute and a second on the server's clock: a new rate window.
    fn later(&self) {
        self.minutes.set(self.minutes.get() + 1);
        self.app.seams.set_clock(self.t0 + 61 * self.minutes.get());
    }

    fn client(&self) -> Server<DeviceKey> {
        let mut c = Server::new(&self.relay.address(), self.relay.pin).unwrap();
        c.sign_for_port(self.app.port);
        c
    }

    /// A new request's relay memory, in `mode`.
    fn mode(&self, mode: Mode) {
        *self.st.lock().unwrap() = Middle {
            mode,
            ..Middle::default()
        };
    }

    fn arm(&self) {
        self.st.lock().unwrap().armed = true;
    }

    fn mark(&self) -> usize {
        self.relay.seen.lock().unwrap().len()
    }

    fn seen_from(&self, from: usize) -> Vec<(Request, Vec<u8>)> {
        self.relay.seen.lock().unwrap()[from..].to_vec()
    }

    /// E: signed up with account keys (the kit dropped).
    fn e(&self) -> (Server<DeviceKey>, Memory, Id) {
        let mut e = self.client();
        let account = e
            .sign_up(DeviceKey::test_seam().unwrap())
            .unwrap()
            .account_id;
        let keep = Memory::default();
        drop(e.sign_up_account(&account, &password(), &keep).unwrap());
        (e, keep, account)
    }
}

fn deletes(seen: &[(Request, Vec<u8>)], by_n: bool) -> usize {
    seen.iter()
        .filter(|(q, _)| q.method == "DELETE" && is_n(q) == by_n)
        .count()
}

/// AT-L10: a second message (2) toward N after its reveal and after E's
/// seal: N refuses the seal, sends `DELETE` (which ends the request and
/// the device E's seal registered) and keeps nothing. Another commitment
/// shown to E after E answered: E ends the request; N never reveals.
#[test]
fn c2_relay_a_second_message_ends_the_request() {
    let w = World::new();
    let (mut e, _keep, _) = w.e();
    let clock = TestClock::at(0);
    let (mut n_refused, mut n_deletes, mut kept) = (0, 0, 0);
    for _ in 0..3 {
        w.later();
        w.mode(Mode::SecondKeysToN);
        let from = w.mark();
        let mut n = w.client();
        let n_keep = Memory::default();
        let approver = e.approval_start(&*clock).unwrap();
        let claimant = n
            .approval_claim(&approver.code(), DeviceKey::test_seam().unwrap(), &*clock)
            .unwrap();
        let approver = waiting(approver.poll(&mut e, &*clock).unwrap());
        let n_side = ready(claimant.poll(&mut n, &*clock).unwrap());
        let e_side = ready(approver.poll(&mut e, &*clock).unwrap());
        assert_eq!(e_side.code(), n_side.code(), "an honest relay so far");
        e_side.codes_match().seal(&mut e, &*clock).unwrap();
        w.arm();
        let r = n_side.codes_match().poll(&mut n, &*clock);
        n_refused += usize::from(matches!(r, Err(AccountFail::CodeFailed)));
        n_deletes += usize::from(deletes(&w.seen_from(from), true) == 1);
        kept += n_keep.0.lock().unwrap().len();
    }
    let (mut e_refused, mut n_ended, mut reveals) = (0, 0, 0);
    for _ in 0..3 {
        w.later();
        w.mode(Mode::OtherCommitToE);
        let from = w.mark();
        let mut n = w.client();
        let approver = e.approval_start(&*clock).unwrap();
        let claimant = n
            .approval_claim(&approver.code(), DeviceKey::test_seam().unwrap(), &*clock)
            .unwrap();
        let approver = waiting(approver.poll(&mut e, &*clock).unwrap());
        w.arm();
        let r = approver.poll(&mut e, &*clock);
        e_refused += usize::from(matches!(r, Err(AccountFail::CodeFailed)));
        let r = claimant.poll(&mut n, &*clock);
        n_ended += usize::from(matches!(r, Err(AccountFail::CodeFailed)));
        reveals += w
            .seen_from(from)
            .iter()
            .filter(|(q, _)| q.path.ends_with("/reveal"))
            .count();
    }
    println!(
        "C2 RELAY second message: N refused {n_refused}/3, N sent DELETE {n_deletes}/3, N kept \
         {kept} items; another commitment: E refused {e_refused}/3, N found it ended \
         {n_ended}/3, reveals sent {reveals}"
    );
    assert_eq!((n_refused, n_deletes, kept), (3, 3, 0));
    assert_eq!((e_refused, n_ended, reveals), (3, 3, 0));
}

/// SYN-06.11 step 5 and AT-L12: at E's seal the relay shows E a `K_C` with
/// its own X-Wing key. E seals to the key it compared: N opens the seal
/// and joins; M's own seed opens nothing.
#[test]
fn c2_relay_e_seals_only_to_the_key_it_compared() {
    let w = World::new();
    let (mut e, _keep, account) = w.e();
    let clock = TestClock::at(0);
    let (mut n_joined, mut m_opened, mut seals) = (0, 0, 0);
    for _ in 0..3 {
        w.later();
        w.mode(Mode::SwapKcToE);
        let from = w.mark();
        let mut n = w.client();
        let n_keep = Memory::default();
        let approver = e.approval_start(&*clock).unwrap();
        let id = approver.id();
        let claimant = n
            .approval_claim(&approver.code(), DeviceKey::test_seam().unwrap(), &*clock)
            .unwrap();
        let approver = waiting(approver.poll(&mut e, &*clock).unwrap());
        let n_side = ready(claimant.poll(&mut n, &*clock).unwrap());
        let e_side = ready(approver.poll(&mut e, &*clock).unwrap());
        assert_eq!(e_side.code(), n_side.code(), "an honest relay so far");
        w.arm();
        e_side.codes_match().seal(&mut e, &*clock).unwrap();
        match n_side.codes_match().poll(&mut n, &*clock) {
            Ok(Polled::Ready(mut sealed)) => {
                sealed.finish(&mut n, &password(), &n_keep).unwrap();
                n_joined += 1;
            }
            other => println!("C2 RELAY N did not open the seal: {:?}", other.err()),
        }
        let seen = w.seen_from(from);
        let posted: Vec<ApprovalSeal> = seen
            .iter()
            .filter(|(q, _)| q.method == "POST" && q.path.ends_with("/seal"))
            .map(|(q, _)| ApprovalSeal::read(&q.body).unwrap())
            .collect();
        seals += posted.len();
        let m = w.st.lock().unwrap();
        let info = wire::seal_info(&account, &id, &m.device_n.unwrap()).unwrap();
        for seal in &posted {
            let opened =
                wrap_record::open(&seal.seal, &m.identity, &info, m.seed.as_ref().unwrap());
            m_opened += usize::from(opened.is_ok());
        }
    }
    println!(
        "C2 RELAY K_C swapped at the seal: seals {seals}, N joined {n_joined}/3, M opened \
         {m_opened}"
    );
    assert_eq!((seals, n_joined, m_opened), (3, 3, 0));
}

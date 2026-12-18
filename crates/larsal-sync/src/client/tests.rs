//! Client checks against Larsal's server in process on 127.0.0.1:0 with its
//! first-start certificate, pinned (LD-327 (6)), and scripted servers on
//! 127.0.0.1. The device key is the test-seam key (LD-317 (2)): no test
//! touches a keychain.
// Rust rule 4 exempts tests; clippy.toml has no test switch for this lint.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::test_server::{
    Memory, Request, Response, Scripted, TestClock, approve_to_seal, larsal_server,
};
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_platform::device_key::DeviceKey;
use larsal_proto::messages::{VaultId, VaultVersion};

/// A key that signs, then changes the signature's last byte.
struct Changed(DeviceKey);

impl Signer for Changed {
    fn public_key(&self) -> Result<[u8; 65], Fail> {
        Signer::public_key(&self.0)
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Fail> {
        let mut s = Signer::sign(&self.0, message)?;
        *s.last_mut().unwrap() ^= 1;
        Ok(s)
    }
}

/// The sign-in routes of a scripted server: any device passes.
pub(crate) fn signin(r: &Request) -> Option<Response> {
    match (r.method.as_str(), r.path.as_str()) {
        ("POST", "/v1/signin/challenge") => Some(Response::new(
            200,
            &Challenge {
                nonce: [1; 32],
                expires: 4_000_000_000,
            }
            .to_json(),
        )),
        ("POST", "/v1/signin") => Some(Response::new(
            200,
            &Session {
                token: SecretBytes::new(vec![2; 32]),
                idle_seconds: 900,
                expires: 4_000_000_000,
            }
            .to_json(),
        )),
        _ => None,
    }
}

/// A client of a scripted server with a test-seam device.
pub(crate) fn client(s: &Scripted) -> Server<DeviceKey> {
    let mut c = Server::new(&s.address(), s.pin).unwrap();
    c.set_device(
        DeviceId::from_bytes([9; 16]),
        DeviceKey::test_seam().unwrap(),
    );
    c
}

/// E16-S7a check 1, SYN-04.4, SYN-04 T04: a client signs up and signs in
/// through `device_key.rs` (the test-seam key) against Larsal's server, and
/// a changed signature gets 401: signed out, no session. The second device
/// is A's approval of B through SYN-06.11 with the code compare (E17-S2):
/// no seam adds a device.
#[test]
fn syn04_4_signs_in_through_device_key_and_a_changed_signature_gets_401() {
    let app = larsal_server();
    let mut a = Server::new(&app.address(), app.pin).unwrap();
    let made = a.sign_up(DeviceKey::test_seam().unwrap()).unwrap();
    a.sign_in().unwrap();
    assert!(a.signed_in());
    assert!(a.list().unwrap().is_empty());
    let password = SecretString::new("demo-account-pw".to_owned());
    a.sign_up_account(&made.account_id, &password, &Memory::default())
        .unwrap();

    // A second device approved by A, its every signature changed in one bit.
    let mut b = Server::new(&app.address(), app.pin).unwrap();
    let key = Changed(DeviceKey::test_seam().unwrap());
    let sealed = approve_to_seal(&mut a, &mut b, key, &*TestClock::at(0)).unwrap();
    assert_eq!(sealed.account_id(), made.account_id);
    assert_ne!(sealed.device_id(), made.device_id);
    assert_eq!(b.sign_in(), Err(Fail::SignedOut));
    assert!(!b.signed_in());
    assert_eq!(b.list().unwrap_err(), Fail::SignedOut);
}

/// SYN-03.10, SYN-04.6, SYN-03 T19: an expired session signs in again once
/// and the call goes on; a device the server does not know is signed out.
#[test]
fn syn03_10_t19_401_signs_in_once_then_signed_out() {
    let app = larsal_server();
    let proxy = Scripted::proxy(&app);
    let mut a = Server::new(&proxy.address(), proxy.pin).unwrap();
    a.sign_for_port(app.port);
    a.sign_up(DeviceKey::test_seam().unwrap()).unwrap();
    a.list().unwrap();
    let signins = |p: &Scripted| {
        p.requests()
            .iter()
            .filter(|r| r.path == "/v1/signin")
            .count()
    };
    assert_eq!(signins(&proxy), 1);
    // 16 minutes later on the server's clock: idle expiry (SYN-04.5).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    app.seams.set_clock(now + 16 * 60);
    a.list().unwrap();
    assert_eq!(signins(&proxy), 2, "one more sign-in, then the call");
    let lists: Vec<u16> = proxy
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(r, _)| r.path == "/v1/vaults")
        .map(|(_, reply)| String::from_utf8_lossy(reply)[9..12].parse().unwrap())
        .collect();
    assert_eq!(lists, [200, 401, 200]);

    let mut unknown = Server::new(&app.address(), app.pin).unwrap();
    unknown.set_device(
        DeviceId::from_bytes([3; 16]),
        DeviceKey::test_seam().unwrap(),
    );
    assert_eq!(unknown.list().unwrap_err(), Fail::SignedOut);
}

/// SYN-04.6: a server that answers 401 again after the new sign-in is
/// Signed out: one more sign-in only, never a loop.
#[test]
fn syn04_6_a_401_after_the_new_sign_in_is_signed_out() {
    let lists = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let seen = std::sync::Arc::clone(&lists);
    let s = Scripted::new(move |r| {
        signin(r).unwrap_or_else(|| {
            // A client that kept signing in would get its list at last.
            match seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                1..=4 => Response::new(401, b"{}"),
                _ => Response::new(200, br#"{"vaults":[]}"#),
            }
        })
    });
    let mut c = client(&s);
    c.list().unwrap();
    assert_eq!(c.list().unwrap_err(), Fail::SignedOut);
    assert!(!c.signed_in());
    assert_eq!(s.count("GET"), 3);
    let signins = s
        .requests()
        .iter()
        .filter(|r| r.path == "/v1/signin")
        .count();
    assert_eq!(signins, 2);
}

/// SYN-01.2: pinned to another certificate, no request reaches the
/// server: the certificate changed.
#[test]
fn syn01_2_another_certificate_stops_every_request() {
    let s = Scripted::new(|_| Response::new(200, b"{}"));
    let mut c = Server::<DeviceKey>::new(&s.address(), [0; 32]).unwrap();
    assert_eq!(c.health(), Err(Fail::CertChanged));
    assert_eq!(c.list().unwrap_err(), Fail::Key, "no device: nothing sent");
    c.set_device(
        DeviceId::from_bytes([9; 16]),
        DeviceKey::test_seam().unwrap(),
    );
    assert_eq!(c.list().unwrap_err(), Fail::CertChanged);
    assert!(s.requests().is_empty());
    assert_eq!(fingerprint(&s.address()), Ok(s.pin));
    assert!(
        s.requests().is_empty(),
        "the fingerprint read sends nothing"
    );
}

/// SYN-01.14, SYN-01 T21: Larsal's server answers health as a sync server; a
/// server that answers 404 does not.
#[test]
fn syn01_14_t21_health_names_only_an_larsal_server() {
    let app = larsal_server();
    let a = Server::<DeviceKey>::new(&app.address(), app.pin).unwrap();
    assert_eq!(a.health(), Ok(true));
    let s = Scripted::new(|_| Response::new(404, br#"{"error":"not_found"}"#));
    let b = Server::<DeviceKey>::new(&s.address(), s.pin).unwrap();
    assert_eq!(b.health(), Ok(false));
}

/// SYN-01.10, SYN-01 T17: a vault list of exactly 1 MiB is read in full;
/// a list or a challenge reply of 1 MiB + 1 byte is a protocol error.
#[test]
fn syn01_10_t17_client_reply_limits() {
    let item = |n: u32| {
        let mut id = [0u8; 16];
        id[12..].copy_from_slice(&n.to_be_bytes());
        VaultVersion {
            id: VaultId::from_bytes(id),
            version: u64::from(n) + 1,
            size: 1000,
        }
        .to_json()
    };
    let list = move |len: usize| {
        let mut body = br#"{"vaults":["#.to_vec();
        let mut n = 0;
        while body.len() + item(n).len() + 3 < len {
            if n > 0 {
                body.push(b',');
            }
            body.extend_from_slice(&item(n));
            n += 1;
        }
        body.extend_from_slice(b"]}");
        body.resize(len, b' ');
        (body, n)
    };
    let (exact, n) = list(MAX_JSON);
    let s =
        Scripted::new(move |r| signin(r).unwrap_or_else(|| Response::new(200, &list(MAX_JSON).0)));
    assert_eq!(exact.len(), MAX_JSON);
    let listed = client(&s).list().unwrap();
    assert_eq!(listed.len(), n as usize);
    assert!(n > 10_000);

    let s = Scripted::new(move |r| {
        signin(r).unwrap_or_else(|| Response::new(200, &list(MAX_JSON + 1).0))
    });
    assert_eq!(client(&s).list().unwrap_err(), Fail::Protocol);

    let s = Scripted::new(|r| {
        if r.path == "/v1/signin/challenge" {
            let mut body = Challenge {
                nonce: [1; 32],
                expires: 4_000_000_000,
            }
            .to_json();
            body.resize(MAX_JSON + 1, b' ');
            return Response::new(200, &body);
        }
        signin(r).unwrap()
    });
    assert_eq!(client(&s).sign_in(), Err(Fail::Protocol));
}

/// SYN-03.10 (LD-273 (9)), SYN-03 T29 and T30: a `Retry-After` is whole
/// seconds, at most 300; anything else counts as 300.
#[test]
fn syn03_10_retry_after_is_whole_seconds_at_most_300() {
    for (value, wait) in [
        (None, 300),
        (Some("3600"), 300),
        (Some("Fri, 31 Dec 2099 23:59:59 GMT"), 300),
        (Some("1.5"), 300),
        (Some("99999999999999999999999"), 300),
        (Some("-1"), 300),
        (Some(""), 300),
        (Some("12"), 12),
        (Some(" 7 "), 7),
        (Some("0"), 0),
    ] {
        assert_eq!(retry_after(value), wait, "{value:?}");
    }
}

/// SYN-01.2, SYN-04.4: the address is `https://host:port` (port 443 when
/// left out), the origin always writes the port; the printed fingerprint
/// is 8 groups of 8 uppercase hex digits and reads back.
#[test]
fn syn01_2_address_origin_and_printed_fingerprint() {
    assert_eq!(
        parse_address("https://LocalHost:8443/"),
        Some((
            "https://localhost:8443".into(),
            "https://localhost:8443".into()
        ))
    );
    assert_eq!(
        parse_address("https://sync.example").map(|a| a.1),
        Some("https://sync.example:443".into())
    );
    for bad in [
        "http://127.0.0.1:1",
        "https://",
        "https://a@b:1",
        "https://a:0",
        "https://a:99999",
        "https://a:1/v1",
        "https://a:",
        "https://[::1]:1",
    ] {
        assert_eq!(parse_address(bad), None, "{bad}");
    }
    let pin: [u8; 32] = std::array::from_fn(|i| u8::try_from(i * 7).unwrap());
    let text = printed(&pin);
    assert_eq!(text.len(), 64 + 7);
    assert_eq!(text.split(' ').count(), 8);
    assert!(!text.chars().any(|c| c.is_ascii_lowercase()));
    assert_eq!(read_printed(&text), Some(pin));
    assert_eq!(
        read_printed(&text.to_lowercase().replace(' ', "")),
        Some(pin)
    );
    assert_eq!(read_printed(&text[1..]), None);
}

/// SYN-04.6, SYN-04 T08 (the client's memory half): the token lives only
/// in the client; its `Debug` output, and the one of a reply, never shows
/// it.
#[test]
fn syn04_6_t08_debug_output_never_shows_the_token() {
    let s = Scripted::new(|r| signin(r).unwrap_or_else(|| Response::new(200, br#"{"vaults":[]}"#)));
    let mut c = client(&s);
    c.list().unwrap();
    let token = larsal_crypto::base64::encode(Form::Url, &[2; 32]);
    let sent = s.requests();
    let auth = sent.last().unwrap().header("authorization").unwrap();
    assert_eq!(auth, format!("Bearer {token}"));
    let shown = format!("{c:?}");
    assert!(!shown.contains(&token), "{shown}");
    assert!(shown.contains("signed_in: true"));
}

/// F-285 / SYN-01.8: inspect the real requests for all three JSON POSTs.
#[test]
fn f285_all_three_posts_send_json_content_type() {
    let app = larsal_server();
    let proxy = Scripted::proxy(&app);
    let mut c = Server::new(&proxy.address(), proxy.pin).unwrap();
    c.sign_for_port(app.port);
    c.sign_up(DeviceKey::test_seam().unwrap()).unwrap();
    c.sign_in().unwrap();
    let posts: Vec<Request> = proxy
        .requests()
        .into_iter()
        .filter(|r| r.method == "POST")
        .collect();
    assert_eq!(
        posts.iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
        ["/v1/accounts", "/v1/signin/challenge", "/v1/signin"]
    );
    for r in posts {
        assert_eq!(
            r.header("content-type"),
            Some("application/json"),
            "{}",
            r.path
        );
    }
}

/// LD-325 (5) (b): the sign-in reply holds the token, so its bytes move into the
/// wiping buffer, and the token is read only from there; a copy would leave them in
/// the reply. This reads the source text: it holds the move, not the wipe.
#[test]
fn ld325_5b_the_signin_reply_moves_into_the_wiping_buffer() {
    let src = include_str!("../client.rs");
    let moved = "let body = SecretBytes::new(std::mem::take(&mut a.body));";
    assert_eq!(src.matches(moved).count(), 1);
    assert_eq!(src.matches("Session::read(body.expose())").count(), 1);
    assert!(!src.contains("a.body.clone()"));
}

/// E17-S3: the routes of [`Queues`].
const CHALLENGE: usize = 0;
const SIGNIN: usize = 1;
const LIST: usize = 2;

/// E17-S3, the lead's ruling (4): a scripted server whose challenge,
/// sign-in and vault list answer the statuses queued for them in turn, then
/// 200. A queued 0 holds a 200 for 31 s, past the client's 30 s read
/// timeout.
#[derive(Clone, Default)]
struct Queues(std::sync::Arc<std::sync::Mutex<[std::collections::VecDeque<u16>; 3]>>);

impl Queues {
    fn push(&self, route: usize, statuses: &[u16]) {
        self.0.lock().unwrap()[route].extend(statuses);
    }

    fn server(&self) -> Scripted {
        let q = self.clone();
        Scripted::new(move |r| {
            let at = match (r.method.as_str(), r.path.as_str()) {
                ("POST", "/v1/signin/challenge") => CHALLENGE,
                ("POST", "/v1/signin") => SIGNIN,
                _ => LIST,
            };
            let status = q.0.lock().unwrap()[at].pop_front().unwrap_or(200);
            if status == 0 {
                std::thread::sleep(std::time::Duration::from_secs(31));
            }
            match status {
                0 | 200 => signin(r).unwrap_or_else(|| Response::new(200, br#"{"vaults":[]}"#)),
                429 => Response::new(429, b"{}").with("retry-after", "1"),
                s => Response::new(s, b"{}"),
            }
        })
    }
}

/// E17-S3, SYN-04.9, the lead's ruling (4) (i): a call answered 401, then
/// at once a fresh sign-in (a new challenge, a new signature) answered
/// 401: this Mac must drop.
#[test]
fn syn04_9_a_401_then_a_refused_fresh_sign_in_drops() {
    let q = Queues::default();
    q.push(LIST, &[200, 401]);
    q.push(SIGNIN, &[200, 401]);
    let s = q.server();
    let mut c = client(&s);
    c.list().unwrap();
    assert!(!c.must_drop());
    assert_eq!(c.list().unwrap_err(), Fail::SignedOut);
    assert!(c.must_drop());
    assert_eq!(s.count("GET"), 2);
}

/// E17-S3, the lead's ruling (4) (ii): holding no session, a fresh sign-in
/// answered 401, then at once a second one answered 401: this Mac must
/// drop; the first alone is no drop.
#[test]
fn syn04_9_two_refused_sign_ins_in_a_row_drop_and_one_does_not() {
    let q = Queues::default();
    q.push(SIGNIN, &[401, 401]);
    let s = q.server();
    let mut c = client(&s);
    assert_eq!(c.sign_in(), Err(Fail::SignedOut));
    assert!(!c.must_drop(), "one refused sign-in");
    assert_eq!(c.sign_in(), Err(Fail::SignedOut));
    assert!(c.must_drop());

    // One refused sign-in, then one that passes: no drop.
    let q = Queues::default();
    q.push(SIGNIN, &[401]);
    let s = q.server();
    let mut c = client(&s);
    assert_eq!(c.sign_in(), Err(Fail::SignedOut));
    c.list().unwrap();
    assert!(!c.must_drop());
}

/// E17-S3, the lead's ruling (4): never a drop when a 429, a 5xx, a 400 or
/// a sign-in that passed comes between two refusals: a refused sign-in,
/// then the event, then a refused sign-in. The control (nothing between)
/// drops.
#[test]
fn syn04_9_a_429_5xx_400_or_passed_sign_in_between_is_no_drop() {
    for (between, want) in [
        (None, true),
        (Some(429), false),
        (Some(500), false),
        (Some(503), false),
        (Some(400), false),
        (Some(200), false),
    ] {
        let q = Queues::default();
        q.push(SIGNIN, &[401]);
        q.push(SIGNIN, between.as_slice());
        q.push(SIGNIN, &[401]);
        let s = q.server();
        let mut c = client(&s);
        assert_eq!(c.sign_in(), Err(Fail::SignedOut));
        if let Some(status) = between {
            let got = c.sign_in();
            assert_eq!(got.is_ok(), status == 200, "{status}: {got:?}");
        }
        assert_eq!(c.sign_in(), Err(Fail::SignedOut));
        assert_eq!(c.must_drop(), want, "{between:?}");
    }
}

/// E17-S3, the lead's ruling (4): a session call answered 429 or a 5xx is
/// no drop, however often it comes; the call fails with what it was
/// answered and the next call goes on with the session.
#[test]
fn syn04_9_a_call_answered_429_or_5xx_is_no_drop() {
    for status in [429, 500, 502, 503] {
        let q = Queues::default();
        q.push(LIST, &[status, status, status]);
        let s = q.server();
        let mut c = client(&s);
        for _ in 0..3 {
            let got = c.list().unwrap_err();
            assert!(
                matches!(got, Fail::Limited(_) | Fail::Offline),
                "{status}: {got:?}"
            );
            assert!(!c.must_drop(), "{status}");
        }
        c.list().unwrap();
        assert!(!c.must_drop(), "{status}");
        assert_eq!(s.count("GET"), 4);
    }
}

/// E17-S3, the lead's ruling (4): a 401 followed by a sign-in that passed
/// is no drop, nor is one more refused sign-in after it (a new run).
#[test]
fn syn04_9_a_401_then_a_passed_sign_in_is_no_drop() {
    let q = Queues::default();
    q.push(LIST, &[200, 401, 200]);
    q.push(SIGNIN, &[200, 200, 401]);
    let s = q.server();
    let mut c = client(&s);
    c.list().unwrap();
    c.list().unwrap();
    assert!(!c.must_drop());
    assert_eq!(c.sign_in(), Err(Fail::SignedOut));
    assert!(!c.must_drop(), "one refusal of a new run");
}

/// E17-S3 (NOTES.txt: "a new challenge, a new signature"): a 401 to the
/// challenge is no refused sign-in: a call's 401, then challenges answered
/// 401 again and again, is never a drop (E16-S9's signed-out status shows).
#[test]
fn syn04_9_a_401_of_the_challenge_is_no_drop() {
    let q = Queues::default();
    q.push(LIST, &[200, 401]);
    q.push(CHALLENGE, &[200, 401, 401, 401]);
    let s = q.server();
    let mut c = client(&s);
    c.list().unwrap();
    assert_eq!(c.list().unwrap_err(), Fail::SignedOut);
    assert_eq!(c.sign_in(), Err(Fail::SignedOut));
    assert_eq!(c.sign_in(), Err(Fail::SignedOut));
    assert!(!c.must_drop());
}

/// E17-S3, the lead's ruling (4): a timeout between two refusals is no
/// drop: a call's 401, then a sign-in whose challenge is held past the
/// 30 s read timeout, then a refused sign-in.
#[test]
fn syn04_9_a_timeout_between_is_no_drop() {
    let q = Queues::default();
    q.push(LIST, &[200, 401]);
    q.push(CHALLENGE, &[200, 0]);
    q.push(SIGNIN, &[200, 401]);
    let s = q.server();
    let mut c = client(&s);
    c.list().unwrap();
    assert_eq!(c.list().unwrap_err(), Fail::Offline, "timed out");
    assert!(!c.must_drop());
    assert_eq!(c.sign_in(), Err(Fail::SignedOut));
    assert!(!c.must_drop());
}

/// E17-S3, the lead's ruling (4): a TLS or pin failure between two
/// refusals is no drop (the client is pinned to another certificate for
/// one sign-in, which reaches no server).
#[test]
fn syn04_9_a_pin_failure_between_is_no_drop() {
    let q = Queues::default();
    q.push(SIGNIN, &[401, 401]);
    let s = q.server();
    let mut c = client(&s);
    assert_eq!(c.sign_in(), Err(Fail::SignedOut));
    c.net = net::Client::pinned(timeouts(), [0; 32]).unwrap();
    assert_eq!(c.sign_in(), Err(Fail::CertChanged));
    c.net = net::Client::pinned(timeouts(), s.pin).unwrap();
    assert_eq!(c.sign_in(), Err(Fail::SignedOut));
    assert!(!c.must_drop());
    assert_eq!(
        s.requests()
            .iter()
            .filter(|r| r.path == "/v1/signin")
            .count(),
        2
    );
}

/// E17-S3, the lead's ruling (4)'s restart: the run of refusals lives in
/// memory only. A client refused once, then made again from the state file
/// (its server, pin and device), is not dropping after its first refused
/// sign-in, and drops at its second.
#[test]
fn syn04_9_a_client_from_the_state_file_drops_at_its_second_refusal() {
    use crate::state::{Account, Server as Entry, State};
    let q = Queues::default();
    q.push(SIGNIN, &[401, 401, 401]);
    let s = q.server();
    let mut c = client(&s);
    assert_eq!(c.sign_in(), Err(Fail::SignedOut));
    let key = DeviceKey::test_seam().unwrap();
    let state = State {
        servers: vec![Entry {
            address: c.address().to_owned(),
            pin: s.pin,
            account: Some(Account {
                account: AccountId::from_bytes([4; 16]),
                device: DeviceId::from_bytes([9; 16]),
                label: "0123456789abcdef0123456789abcdef".to_owned(),
                public_key: Signer::public_key(&key).unwrap(),
                kit_due: false,
            }),
        }],
        ..State::default()
    };
    let dir = std::env::temp_dir().join(format!("larsal-e17s3-restart-{}", std::process::id()));
    let path = dir.join("sync-state.json");
    state.save(&path).unwrap();
    drop(c);
    let read = State::load(&path).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let entry = &read.servers[0];
    let mut again = Server::new(&entry.address, entry.pin).unwrap();
    again.set_device(entry.account.as_ref().unwrap().device, key);
    assert_eq!(again.sign_in(), Err(Fail::SignedOut));
    assert!(!again.must_drop(), "the first refusal after the restart");
    assert_eq!(again.sign_in(), Err(Fail::SignedOut));
    assert!(again.must_drop());
}

/// Larsal's server in process with its clock, moved a minute on for each
/// [`Clocked::later`] (SYN-01.12's sign-in bucket).
struct Clocked {
    app: crate::test_server::LarsalServer,
    t0: u64,
    minute: std::cell::Cell<u64>,
}

impl Clocked {
    fn new() -> Self {
        let app = larsal_server();
        let t0 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        app.seams.set_clock(t0);
        Self {
            app,
            t0,
            minute: std::cell::Cell::new(0),
        }
    }

    fn later(&self) {
        self.minute.set(self.minute.get() + 1);
        self.app.seams.set_clock(self.t0 + 61 * self.minute.get());
    }

    fn client(&self) -> Server<DeviceKey> {
        Server::new(&self.app.address(), self.app.pin).unwrap()
    }

    /// E with an account and its keys, and N joined by approval.
    fn two(&self) -> (Server<DeviceKey>, Server<DeviceKey>, DeviceId, DeviceId) {
        let mut e = self.client();
        let made = e.sign_up(DeviceKey::test_seam().unwrap()).unwrap();
        let password = SecretString::new("demo-e17s3-pw".to_owned());
        e.sign_up_account(&made.account_id, &password, &Memory::default())
            .unwrap();
        self.later();
        let mut n = self.client();
        let n_id = crate::test_server::approve(
            &mut e,
            &mut n,
            DeviceKey::test_seam().unwrap(),
            &*TestClock::at(0),
            &password,
            &Memory::default(),
        )
        .unwrap();
        self.later();
        (e, n, made.device_id, n_id)
    }
}

/// E17-S3, SYN-04.8, SYN-04 T11 at the client: each Mac's list is the
/// account's two devices, its own marked `this_device`.
#[test]
fn syn04_8_t11_the_client_lists_the_accounts_devices() {
    let w = Clocked::new();
    let (mut e, mut n, e_id, n_id) = w.two();
    for (c, mine) in [(&mut e, e_id), (&mut n, n_id)] {
        let list = c.devices().unwrap();
        assert!(list.iter().all(|(_, verdict)| *verdict == Verdict::Mac));
        let mut ids: Vec<DeviceId> = list.iter().map(|(d, _)| d.device_id).collect();
        ids.sort_by_key(|d| *d.as_bytes());
        let mut want = vec![e_id, n_id];
        want.sort_by_key(|d| *d.as_bytes());
        assert_eq!(ids, want);
        let marked: Vec<DeviceId> = list
            .iter()
            .filter(|(d, _)| d.this_device)
            .map(|(d, _)| d.device_id)
            .collect();
        assert_eq!(marked, [mine]);
    }
}

/// E17-S3 check 1, SYN-04.8, SYN-04 T10, the lead's ruling (5): E revokes
/// N; N's next call gets 401 and its next sign-in 401, so N must drop. A
/// device of no account of E's gets 404; E alone then gets 409 for itself.
#[test]
fn syn04_8_t10_a_revoked_mac_gets_401_and_drops() {
    let w = Clocked::new();
    let (mut e, mut n, e_id, n_id) = w.two();
    assert_eq!(e.revoke(&n_id), Ok(Revoked::Done));
    assert!(!e.must_drop(), "E revoked another Mac");
    assert_eq!(n.list().unwrap_err(), Fail::SignedOut);
    assert!(n.must_drop());
    assert_eq!(
        e.revoke(&DeviceId::from_bytes([0x77; 16])),
        Ok(Revoked::NotFound)
    );
    assert_eq!(e.revoke(&e_id), Ok(Revoked::Last));
    assert!(!e.must_drop());
    assert_eq!(e.devices().unwrap().len(), 1);
}

/// E17-S3, the lead's rulings (2) and (5): a Mac may revoke itself; after
/// the 204 it must drop and holds no session; the other Mac is the
/// account's one device.
#[test]
fn syn04_8_a_mac_that_revokes_itself_drops() {
    let w = Clocked::new();
    let (mut e, mut n, e_id, n_id) = w.two();
    assert_eq!(n.revoke(&n_id), Ok(Revoked::Done));
    assert!(n.must_drop());
    assert!(!n.signed_in());
    let list = e.devices().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].0.device_id, e_id);
}

/// E17-S3 checks 2 and 3 at the client, SYN-04.9, SYN-04 T12: E signs out
/// everywhere and signs in again at once; only E is registered; N's next
/// call gets 401 and its next sign-in 401, so N must drop; E does not.
#[test]
fn syn04_9_t12_sign_out_everywhere_at_the_client() {
    let w = Clocked::new();
    let (mut e, mut n, e_id, _) = w.two();
    e.sign_out_everywhere().unwrap();
    assert!(e.signed_in(), "E signed in again");
    let list = e.devices().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].0.device_id, e_id);
    assert!(list[0].0.this_device);
    assert_eq!(n.list().unwrap_err(), Fail::SignedOut);
    assert!(n.must_drop());
    assert!(!e.must_drop());
}

/// E17-S3 round 2, the lead's ruling R6 (C1-06, C2-07), ruling (7): a
/// forgotten client holds no device key. N's device is still the
/// account's (nothing was revoked), so a client that kept its key would
/// sign in again; after `forget()` the sign-in finds no key (`Fail::Key`),
/// and N stays signed out with no account.
#[test]
fn syn04_9_r6_a_forgotten_client_holds_no_device_key() {
    let w = Clocked::new();
    let (_e, mut n, _, _) = w.two();
    w.later();
    assert_eq!(n.sign_in(), Ok(()), "the device signs in before");
    n.forget();
    assert!(!n.signed_in());
    w.later();
    assert_eq!(n.sign_in(), Err(Fail::Key), "no device key after forget()");
    assert!(!n.signed_in());
    assert_eq!(n.account_id(), None);
}

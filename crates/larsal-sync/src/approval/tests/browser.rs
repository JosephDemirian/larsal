//! E20-S7's checks of the two ways a browser gets the account secret from a
//! Mac (SYN-06.15, SYN-06.17) and of the device list that shows it
//! (SYN-04.14), against Larsal's server in process with its web vault on.
//! E is this crate's client. The browser is played with what its page runs:
//! the C role and the opening of the seal in larsal-proto's `compare.rs`,
//! and the software passkey of larsal-server's own tests; its page is
//! E20-S8a's.

use super::*;
use larsal_proto::compare;
use larsal_proto::messages::{DeviceItem, DeviceKind, Verdict, device_list, read_device_list};
use larsal_proto::webauthn::{WebClaimExisting, WebRegistrationChallenge, WebSession};
use larsal_server::http::{Config, RateLimits};
use larsal_server::web::Settings;
use passkey::{AT, BE, BS, Call, Passkey, UP, UV};
use std::os::unix::fs::PermissionsExt as _;

#[path = "../../../../larsal-server/tests/common/web.rs"]
mod demo;
mod edit;
#[allow(dead_code)]
#[path = "../../../../larsal-server/tests/common/passkey.rs"]
mod passkey;
mod shared;

/// The server's own name and the page's: no test resolves it.
const ORIGIN: &str = "https://site-a.test:8443";

/// What a page's `navigator.credentials` call writes.
fn call(kind: &'static str, challenge: [u8; 32], flags: u8) -> Call {
    Call {
        kind,
        challenge,
        origin: ORIGIN.to_owned(),
        more: r#","crossOrigin":false"#,
        rp_id: "site-a.test",
        flags: UP | UV | BE | BS | flags,
        count: 0,
    }
}

/// A [`World`] whose server has its web vault on and no rate limit a test
/// meets, and the folder of that web vault.
fn web_world(proxy_of: impl FnOnce(&LarsalServer) -> Scripted) -> (World, Scratch) {
    let web = scratch("web");
    let folder = web.0.join("web");
    demo::write(&folder, &demo::files());
    let key = rcgen::KeyPair::generate().unwrap();
    let names = ["site-a.test", "127.0.0.1"].map(str::to_owned);
    let cert = rcgen::CertificateParams::new(names).unwrap();
    let cert = demo::pem("CERTIFICATE", cert.self_signed(&key).unwrap().der());
    let file = |name: &str, text: String| {
        let path = web.0.join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        Some(path)
    };
    let settings = Settings {
        folder: Some(folder),
        origin: Some(ORIGIN.to_owned()),
        cert: file("cert.pem", cert),
        key: file("key.pem", demo::pem("PRIVATE KEY", &key.serialize_der())),
    };
    let rate = RateLimits {
        signin: 10_000,
        writes: 10_000,
        reads: 10_000,
    };
    let config = Config {
        rate,
        ..Config::default()
    };
    let mut w = World::of(larsal_server_with(config, settings), proxy_of);
    w.name = ("site-a.test", 8443);
    (w, web)
}

/// One request of a page with one `Authorization` line: the reply's body,
/// its status `want`.
fn send(
    http: &Server<DeviceKey>,
    method: Method<'_>,
    path: &str,
    auth: &str,
    want: u16,
) -> Vec<u8> {
    let headers = [JSON, ("authorization", auth)];
    let a = http
        .send_alone(method, path, &headers, MAX_JSON as u64)
        .unwrap();
    assert_eq!(a.status, want, "{path}");
    a.body
}

/// A browser's page from its claim to the opened seal.
struct Page {
    http: Server<DeviceKey>,
    /// The public key of its passkey.
    device: [u8; DEVICE_KEY],
    code: SecretBytes,
    claimed: ApprovalClaimed,
    seed: SecretBytes,
    role: Option<Committer>,
}

impl Page {
    /// SYN-06.15 step 2: a browser with a new passkey claims the code E shows.
    fn joins(w: &World, shown: &SecretString) -> (Passkey, Self) {
        let http = w.client();
        let code = wire::read_code(shown.expose()).unwrap();
        let auth = wire::authorization(&code);
        let path = routes::WEB_APPROVAL_CHALLENGE;
        let r = send(&http, Method::Post(b""), path, auth.expose(), 200);
        let made = WebRegistrationChallenge::read(&r).unwrap();
        let p = Passkey::new(made.user_handle);
        let claim = p.claim(&call("webauthn.create", made.challenge, AT));
        let (body, path) = (claim.to_json(), routes::WEB_APPROVAL_CLAIM);
        let r = send(&http, Method::Post(&body), path, auth.expose(), 201);
        let claimed = ApprovalClaimed::read(&r).unwrap();
        let page = Self::over(w, p.public_key(), code, claimed);
        (p, page)
    }

    /// SYN-06.17: the browser of `p` signs in and claims it with its session.
    fn returns(w: &World, shown: &SecretString, p: &Passkey) -> Self {
        let http = w.client();
        let code = wire::read_code(shown.expose()).unwrap();
        let session = signed_in(&http, p);
        let body = WebClaimExisting {
            code: SecretBytes::new(code.expose().to_vec()),
        }
        .to_json();
        let path = routes::WEB_CLAIM_EXISTING;
        let r = send(&http, Method::Post(&body), path, &session, 201);
        let claimed = ApprovalClaimed::read(&r).unwrap();
        Self::over(w, p.public_key(), code, claimed)
    }

    /// What a page holds once `claimed` is in, for the passkey key `device`:
    /// its one-request key and its role C.
    fn over(
        w: &World,
        device: [u8; DEVICE_KEY],
        code: SecretBytes,
        claimed: ApprovalClaimed,
    ) -> Self {
        let (seed, xwing) = pq::xwing_keypair().unwrap();
        let ctx = wire::ctx(&claimed.account_id, &claimed.approval_id).unwrap();
        let keys_c = wire::keys_c(&device, &xwing).unwrap();
        Self {
            http: w.client(),
            device,
            code,
            claimed,
            seed,
            role: Some(Committer::new(ctx, keys_c).unwrap()),
        }
    }

    /// Another page over this one's claim, for the passkey key `device`: the
    /// browser itself, when this page is a relay's.
    fn beside(&self, w: &World, device: [u8; DEVICE_KEY]) -> Self {
        let code = SecretBytes::new(self.code.expose().to_vec());
        Self::over(w, device, code, self.claimed)
    }

    fn post(&self, tail: &str, body: &[u8]) {
        let id = &self.claimed.approval_id;
        post_by_code(&self.http, id, tail, &self.code, body).unwrap();
    }

    fn commits(&self) {
        let commit = self.role.as_ref().unwrap().commit().unwrap();
        self.post("/commit", &CompareCommit { commit }.to_json());
    }

    fn state(&self) -> Result<ApprovalState, AccountFail> {
        state_by_code(&self.http, &self.claimed.approval_id, &self.code)
    }

    /// The message that reveals, and what the page shows.
    fn compares(&mut self, keys_r: &[u8], nonce_r: &[u8; NONCE]) -> (CompareKeys, Compared) {
        self.role.take().unwrap().reveal(keys_r, nonce_r).unwrap()
    }

    /// E's seal, opened with the identity key of the compared `keys_r`.
    fn opens(&self, keys_r: &[u8]) -> SecretBytes {
        let (seal, _) = self.state().unwrap().seal.unwrap();
        let (identity, _) = wire::split_keys_r(keys_r).unwrap();
        let (account, id) = (&self.claimed.account_id, &self.claimed.approval_id);
        let seal = record::read(&seal).unwrap();
        compare::open_seal(&seal, account, id, &self.device, &identity, &self.seed).unwrap()
    }
}

/// The `Authorization` value of a new session of the browser of `p`.
fn signed_in(http: &Server<DeviceKey>, p: &Passkey) -> String {
    let alone = |path: &str, body: &[u8]| {
        let limit = MAX_JSON as u64;
        let a = http
            .send_alone(Method::Post(body), path, &[JSON], limit)
            .unwrap();
        assert_eq!(a.status, 200, "{path}");
        a.body
    };
    let nonce = larsal_proto::messages::Challenge::read(&alone(routes::WEB_CHALLENGE, b""));
    let record = p.sign_in(&call("webauthn.get", nonce.unwrap().nonce, 0));
    let r = WebSession::read(&alone(routes::WEB_SIGNIN, &record.to_json())).unwrap();
    let token = base64::encode(Form::Url, r.session.token.expose());
    format!("Bearer {token}")
}

/// E and a browser to E's seal and the browser's confirm (SYN-06.15 steps 1
/// to 4; SYN-06.17), both users choosing Codes match: the account secret the
/// browser opened. `known` is the passkey of a browser that has joined.
fn lets_in(w: &World, e: &mut Mac, known: Option<&Passkey>) -> (Option<Passkey>, SecretBytes) {
    let clock = TestClock::default();
    let approver = e.c.approval_start(&clock).unwrap();
    let (p, mut page) = match known {
        None => {
            let (p, page) = Page::joins(w, &approver.code());
            (Some(p), page)
        }
        Some(p) => (None, Page::returns(w, &approver.code(), p)),
    };
    page.commits();
    let approver = waiting(approver.poll(&mut e.c, &clock).unwrap());
    let (keys_r, nonce_r) = page.state().unwrap().keys_r.unwrap();
    let (message, shown) = page.compares(&keys_r, &nonce_r);
    page.post("/reveal", &message.to_json());
    let ours = ready(approver.poll(&mut e.c, &clock).unwrap());
    assert_eq!(ours.code(), shown.code());
    assert_eq!(ours.device_name(), "Browser");
    ours.codes_match().seal(&mut e.c, &clock).unwrap();
    let secret = page.opens(&keys_r);
    let session = signed_in(&page.http, p.as_ref().or(known).unwrap());
    let own = path(&page.claimed.approval_id, "");
    send(&page.http, Method::Get, &own, &session, 200);
    (p, secret)
}

/// E's device list with E's own device first: the server lists two devices
/// of one second by their random ids. `last_seen` moves with the minute, so
/// it is left out.
fn listed(e: &mut Mac) -> Vec<(DeviceItem, Verdict)> {
    let mut list = e.c.devices().unwrap();
    list.sort_by_key(|(item, _)| !item.this_device);
    assert!(list[0].0.this_device);
    list.iter_mut().for_each(|(item, _)| item.last_seen = 0);
    list
}

fn verdicts(e: &mut Mac) -> Vec<Verdict> {
    listed(e).into_iter().map(|(_, verdict)| verdict).collect()
}

/// SYN-06.15, SYN-06.17, SYN-06 T22: a browser joins by the code E shows and
/// later comes back with another one. Both times the two codes are equal and
/// the browser opens the account secret from E's seal. E's list has one
/// browser throughout, with a signature that E's own client checked; a
/// browser E revokes is gone from it.
#[test]
fn syn06_17_t22_a_browser_joins_and_comes_back_with_the_account_secret() {
    let (w, _web) = web_world(Scripted::proxy);
    let mut e = w.e();
    let (_, keys) = e.c.usable().unwrap();
    let account_secret = SecretBytes::new(keys.account_secret().expose().to_vec());
    let (p, secret) = lets_in(&w, &mut e, None);
    assert!(secret.expose() == account_secret.expose());
    let list = listed(&mut e);
    assert_eq!(verdicts(&mut e), [Verdict::Mac, Verdict::SignedBrowser]);
    for _ in 0..2 {
        let (_, secret) = lets_in(&w, &mut e, p.as_ref());
        assert!(secret.expose() == account_secret.expose());
        assert_eq!(listed(&mut e), list);
    }
    assert_eq!(e.c.revoke(&list[1].0.device_id), Ok(Revoked::Done));
    assert_eq!(verdicts(&mut e), [Verdict::Mac]);
}

/// AT-L10, AT-M10, SYN-05.7 for both ways in: a server or a relay puts its
/// own passkey, its own one-request key or another nonce in the place of the
/// browser's or of E's. The two codes differ (but for one run in a million);
/// a nonce changed in the reveal shows none. E's user picks Codes differ:
/// nothing was sealed, signed or pinned, the request has ended, and the list
/// has no browser more.
#[test]
fn syn06_15_syn06_17_at_l10_a_swapped_key_or_nonce_gives_other_codes() {
    let (w, _web) = web_world(Scripted::proxy);
    let mut e = w.e();
    let clock = TestClock::default();
    let browsers = [(); 2].map(|()| lets_in(&w, &mut e, None).0.unwrap());
    let before = (probe::counts(), verdicts(&mut e));
    for known in [false, true] {
        for swap in ["a passkey", "a one-request key", "n_R", "n_C"] {
            let approver = e.c.approval_start(&clock).unwrap();
            // What the server and E are told is `told`'s.
            let mut told = match known {
                false => Page::joins(&w, &approver.code()).1,
                true => Page::returns(&w, &approver.code(), &browsers[0]),
            };
            // What the browser holds itself, where that is another thing.
            let mut own = match swap {
                "a passkey" => Some(told.beside(&w, browsers[1].public_key())),
                "a one-request key" => Some(told.beside(&w, told.device)),
                _ => None,
            };
            told.commits();
            let approver = waiting(approver.poll(&mut e.c, &clock).unwrap());
            let (keys_r, mut nonce_r) = told.state().unwrap().keys_r.unwrap();
            nonce_r[31] ^= u8::from(swap == "n_R");
            let (mut message, shown) = told.compares(&keys_r, &nonce_r);
            let shown = match &mut own {
                Some(own) => own.compares(&keys_r, &nonce_r).1,
                None => shown,
            };
            message.nonce[0] ^= u8::from(swap == "n_C");
            told.post("/reveal", &message.to_json());
            let ours = approver.poll(&mut e.c, &clock);
            if swap == "n_C" {
                assert_eq!(ours.err(), Some(AccountFail::CodeFailed), "{swap}");
            } else {
                let ours = ready(ours.unwrap());
                assert_ne!(ours.code(), shown.code(), "{known} {swap}");
                ours.codes_differ(&mut e.c);
            }
            assert_eq!(told.state().err(), Some(AccountFail::CodeFailed));
            let [_, sealed, signed, pinned] = probe::counts();
            assert_eq!([sealed, signed, pinned], before.0[1..], "{known} {swap}");
            assert_eq!(verdicts(&mut e), before.1, "{known} {swap}");
        }
    }
}

/// What a lying server does to the list on its way to E.
type Lie = Box<dyn Fn(&mut [DeviceItem]) + Send>;

/// SYN-04 T19, SYN-06 T24, AT-M10: a server that swaps one browser's key, its
/// signature or its signed id in the list, that shows it with no proof, or
/// with a signature of another identity key, makes that browser the unsigned
/// one: E's client says so, lists every other device as before and gives no
/// error. A true list has none.
#[test]
fn syn04_14_t19_a_lie_about_one_browser_fails_that_browser_alone() {
    let lie: Arc<Mutex<Option<Lie>>> = Arc::default();
    let told = lie.clone();
    let (w, _web) = web_world(move |app| {
        Scripted::relay(
            app,
            |_| None,
            move |q, body| {
                let lie = told.lock().unwrap();
                let lie = lie.as_ref().filter(|_| q.path == routes::DEVICES)?;
                let mut list = read_device_list(body).unwrap();
                list.sort_by_key(|item| !item.this_device);
                lie(&mut list);
                Some(device_list(&list))
            },
        )
    });
    let mut e = w.e();
    for _ in 0..2 {
        lets_in(&w, &mut e, None);
    }
    let account = e.made.account_id;
    let signed = [Verdict::Mac, Verdict::SignedBrowser, Verdict::SignedBrowser];
    assert_eq!(verdicts(&mut e), signed);
    let truth = listed(&mut e);

    fn proof(item: &mut DeviceItem) -> &mut larsal_proto::messages::BrowserProof {
        match &mut item.kind {
            DeviceKind::Browser(Some(proof)) => proof,
            other => panic!("{other:?}"),
        }
    }
    let (strange, _) = pq::identity_keypair().unwrap();
    let lies: [(&str, Lie); 5] = [
        (
            "the other one's key",
            Box::new(|list| {
                let key = proof(&mut list[2]).public_key;
                proof(&mut list[1]).public_key = key;
            }),
        ),
        (
            "the other one's signature",
            Box::new(|list| {
                let signature = proof(&mut list[2]).device_signature.clone();
                proof(&mut list[1]).device_signature = signature;
            }),
        ),
        (
            "the other one's signed id",
            Box::new(|list| {
                let id = proof(&mut list[2]).signed_id;
                proof(&mut list[1]).signed_id = id;
            }),
        ),
        (
            "no proof",
            Box::new(|list| list[1].kind = DeviceKind::Browser(None)),
        ),
        (
            "a signature by another identity key",
            Box::new(move |list| {
                let proof = proof(&mut list[1]);
                let message = wire::device_message(&account, &proof.public_key, &proof.signed_id);
                proof.device_signature = pq::composite_sign(&strange, &message.unwrap()).unwrap();
            }),
        ),
    ];
    for (what, told) in lies {
        *lie.lock().unwrap() = Some(told);
        let list = listed(&mut e);
        assert_eq!(list[1].1, Verdict::UnsignedBrowser, "{what}");
        assert_eq!([&list[0], &list[2]], [&truth[0], &truth[2]], "{what}");
    }
    *lie.lock().unwrap() = None;
    assert_eq!(listed(&mut e), truth);
}

/// E20-S7 round 2 (C1 F5, C2-4), SYN-04.14: a Mac whose client holds no
/// account keys has no identity key to check a browser's signature with, so
/// it takes a browser that the account signed for unsigned; with the keys
/// back, signed again.
#[test]
fn syn04_14_a_mac_without_the_account_keys_takes_no_browser_for_signed() {
    let (w, _web) = web_world(Scripted::proxy);
    let mut e = w.e();
    lets_in(&w, &mut e, None);
    assert_eq!(verdicts(&mut e), [Verdict::Mac, Verdict::SignedBrowser]);
    let keys = e.c.account.take();
    assert!(keys.is_some());
    assert_eq!(verdicts(&mut e), [Verdict::Mac, Verdict::UnsignedBrowser]);
    e.c.account = keys;
    assert_eq!(verdicts(&mut e), [Verdict::Mac, Verdict::SignedBrowser]);
}

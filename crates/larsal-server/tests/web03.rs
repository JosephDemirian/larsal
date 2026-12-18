//! WEB-03 checks of E20-S5: a browser's four sign-in routes, its session and
//! its rows, against an in-process server on 127.0.0.1 whose web vault is on
//! (E20-S4). A Mac E, driven by raw HTTP, approves each browser (SYN-06.15).
//! The browser is the software passkey of `common/passkey.rs`; one claim and
//! two sign-ins of a real browser are in `data/web03-browser.txt`, and the
//! Recommendation's own vectors in larsal-proto's `testdata`. The web origin
//! is E7-S7b's `https://site-a.test`; every client connects to 127.0.0.1
//! only, and expiry runs on the test clock.

mod common;
#[path = "common/web.rs"]
mod demo;
#[path = "web03/join.rs"]
mod join;
#[path = "common/passkey.rs"]
mod passkey;
#[path = "web03/prf.rs"]
mod prf;

use common::{
    Device, Reply, Running, Scratch, account_keys, approval_line, bearer, block_on, challenge,
    exchange, post_sign_in, put_keys, recovery_seed, request, scratch, set_clock, sign_up, signed,
    start_bare, upload_header,
};
use larsal_crypto::account::AccountKeys;
use larsal_crypto::base64::{Form, encode};
use larsal_crypto::{pq, random, sign, wrap_record};
use larsal_proto::account::{RecoveryChallengeRequest, RecoverySignIn};
use larsal_proto::approval::{
    self, ApprovalCreate, ApprovalSeal, ApprovalStart, ApprovalState, CompareCommit, CompareKeys,
};
use larsal_proto::messages::{Challenge, Id, VaultId};
use larsal_proto::webauthn::{WebClaim, WebRegistrationChallenge, WebSession, WebSignIn};
use larsal_server::Server;
use larsal_server::http::{Config, RateLimits};
use larsal_server::web::Settings;
use passkey::{AT, BE, BS, Call, ED, Passkey, UP, UV, attestation, cose, sha256};
use rcgen::{CertificateParams, KeyPair};
use rusqlite::types::Value;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use tokio_rustls::rustls::pki_types::CertificateDer;

/// A second on the test clock: 2027-01-15.
const T0: u64 = 1_800_000_000;
/// The web origin. The server listens on a free port: only the text that the
/// browser writes is compared, never the port of the connection.
const ORIGIN: &str = "https://site-a.test:8443";
const OTHER_ORIGIN: &str = "https://site-b.test:8443";
const X: VaultId = VaultId::from_bytes([0x58; 16]);
/// A vault no account has.
const Y: VaultId = VaultId::from_bytes([0x59; 16]);

const CHALLENGE: &str = "/v1/web/signin/challenge";
const SIGN_IN: &str = "/v1/web/signin";
const ASK: &str = "/v1/web/approvals/challenge";
const CLAIM: &str = "/v1/web/approvals/claim";

/// What a page's `navigator.credentials.create` writes for a synced passkey.
fn create(challenge: [u8; 32]) -> Call {
    Call {
        kind: "webauthn.create",
        challenge,
        origin: ORIGIN.to_owned(),
        more: r#","crossOrigin":false"#,
        rp_id: "site-a.test",
        flags: UP | UV | BE | BS | AT,
        count: 0,
    }
}

/// What its `navigator.credentials.get` writes.
fn get(nonce: [u8; 32]) -> Call {
    Call {
        kind: "webauthn.get",
        flags: UP | UV | BE | BS,
        ..create(nonce)
    }
}

/// A server with its web vault on, and the signed-in Mac E of one account
/// that has its keys.
struct Site {
    /// `s.auth` is E's session.
    s: Running,
    mac: Device,
    keys: AccountKeys,
    /// What a Mac signs (SYN-04.4): the web origin, always with its port.
    mac_origin: String,
    _web: Scratch,
}

/// A browser's request by code (SYN-06.15 step 1).
struct Ask {
    id: Id,
    /// N's `Authorization: Approval` line.
    line: String,
}

impl Site {
    /// At [`ORIGIN`], the rate limits raised.
    async fn new() -> Self {
        let rate = RateLimits {
            signin: 10_000,
            writes: 10_000,
            reads: 10_000,
        };
        let config = Config {
            rate,
            ..Config::default()
        };
        Self::at(ORIGIN, config).await
    }

    async fn at(origin: &str, config: Config) -> Self {
        let web = scratch();
        demo::write(&web.0.join("web"), &demo::files());
        let key = KeyPair::generate().unwrap();
        // The test clients connect by address.
        let names = ["site-a.test", "127.0.0.1"].map(str::to_owned);
        let cert = CertificateParams::new(names).unwrap();
        let cert = demo::pem("CERTIFICATE", cert.self_signed(&key).unwrap().der());
        let file = |name: &str, text: String| {
            let path = web.0.join(name);
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            Some(path)
        };
        let settings = Settings {
            folder: Some(web.0.join("web")),
            origin: Some(origin.to_owned()),
            cert: file("cert.pem", cert),
            key: file("key.pem", demo::pem("PRIVATE KEY", &key.serialize_der())),
        };
        let mac_origin = match origin.matches(':').count() {
            1 => format!("{origin}:443"),
            _ => origin.to_owned(),
        };
        let data = scratch();
        let server = Server::start_web(&data.0, 0, config, Some(&mac_origin), &settings)
            .await
            .unwrap();
        let s = Running {
            addr: server.address().unwrap(),
            cert: CertificateDer::from(server.certificate().der().to_vec()),
            data,
            seams: Some(server.test_seams()),
            auth: String::new(),
            sent: Arc::default(),
        };
        tokio::spawn(async move { server.serve().await.unwrap() });
        set_clock(&s, T0);
        let mac = sign_up(&s).await;
        let (keys, record) = account_keys(&mac.account);
        let mut site = Self {
            s,
            mac,
            keys,
            mac_origin,
            _web: web,
        };
        let nonce = challenge(&site.s, &site.mac.id).await.nonce;
        let record_of_mac = signed(&site.mac, &site.mac_origin, &nonce);
        let r = post_sign_in(&site.s, &record_of_mac).await;
        assert_eq!(r.status, 200, "{r:?}");
        site.s.auth = bearer(&larsal_proto::messages::Session::read(&r.body).unwrap());
        assert_eq!(put_keys(&site.s, &record).await.status, 201);
        site
    }

    async fn call(&self, method: &str, path: &str, line: &str, body: &[u8]) -> Reply {
        exchange(&self.s, &request(method, path, line, body)).await
    }

    /// Step 1: E's request.
    async fn ask(&self) -> Ask {
        let code = random::bytes(approval::CODE_BYTES).unwrap();
        let body = ApprovalCreate {
            code_hash: approval::code_hash(&code).unwrap(),
        };
        let auth = &self.s.auth;
        let r = self
            .call("POST", "/v1/approvals", auth, &body.to_json())
            .await;
        assert_eq!(r.status, 201, "{r:?}");
        Ask {
            id: ApprovalStart::read(&r.body).unwrap().approval_id,
            line: approval_line(&code),
        }
    }

    /// Step 2's challenge for a new passkey: 200.
    async fn registration(&self, ask: &Ask) -> WebRegistrationChallenge {
        let r = self.call("POST", ASK, &ask.line, b"").await;
        assert_eq!(r.status, 200, "{r:?}");
        let made = WebRegistrationChallenge::read(&r.body).unwrap();
        assert_eq!((made.id, made.account_id), (ask.id, self.mac.account));
        made
    }

    async fn claim(&self, ask: &Ask, claim: &WebClaim) -> Reply {
        self.call("POST", CLAIM, &ask.line, &claim.to_json()).await
    }

    /// SYN-06.11 steps 2 to 5 after the claim of the device key `key`, both
    /// sides answering Codes match: the reply to E's seal, whose device
    /// signature covers the key `covered`.
    async fn seal(&self, ask: &Ask, key: &[u8; 65], covered: &[u8; 65]) -> Reply {
        let (account, auth) = (&self.mac.account, &self.s.auth);
        let path = |step: &str| format!("/v1/approvals/{}/{step}", ask.id);
        let (_, xwing) = pq::xwing_keypair().unwrap();
        let (n_c, n_r) = ([0xc1; 32], [0xe1; 32]);
        let keys_c = approval::keys_c(key, &xwing).unwrap();
        let ctx = approval::ctx(account, &ask.id).unwrap();
        let commit = approval::commitment(&ctx, &keys_c, &n_c).unwrap();
        let commit = CompareCommit {
            commit: commit.expose().try_into().unwrap(),
        };
        let mine: [u8; 65] = self.mac.key.public().try_into().unwrap();
        let keys_r = CompareKeys {
            keys: approval::keys_r(self.keys.identity_public_key(), &mine).unwrap(),
            nonce: n_r,
        };
        let reveal = CompareKeys {
            keys: keys_c,
            nonce: n_c,
        };
        for (step, line, body) in [
            ("commit", &ask.line, commit.to_json()),
            ("keys", auth, keys_r.to_json()),
            ("reveal", &ask.line, reveal.to_json()),
        ] {
            let r = self.call("POST", &path(step), line, &body).await;
            assert_eq!(r.status, 204, "{step}: {r:?}");
        }
        let identity = self.keys.identity_private_key();
        let seal = wrap_record::make(
            &xwing,
            &approval::seal_info(account, &ask.id, key).unwrap(),
            self.keys.account_secret().expose(),
            *account.as_bytes(),
            identity,
        )
        .unwrap();
        let message = approval::device_message(account, covered, &ask.id).unwrap();
        let body = ApprovalSeal {
            seal,
            device_signature: pq::composite_sign(identity, &message).unwrap(),
        };
        self.call("POST", &path("seal"), auth, &body.to_json())
            .await
    }

    /// A browser that E has sealed and that has not confirmed yet.
    async fn pending(&self) -> (Ask, Passkey) {
        let ask = self.ask().await;
        let made = self.registration(&ask).await;
        let p = Passkey::new(made.user_handle);
        let r = self.claim(&ask, &p.claim(&create(made.challenge))).await;
        assert_eq!(r.status, 201, "{r:?}");
        let r = self.seal(&ask, &p.public_key(), &p.public_key()).await;
        assert_eq!(r.status, 204, "{r:?}");
        (ask, p)
    }

    /// [`Site::pending`], then its first sign-in and its confirm (step 4):
    /// an active browser and its session's `Authorization` line.
    async fn browser(&self) -> (Passkey, String) {
        let (ask, p) = self.pending().await;
        let auth = bearer(&self.signed_in(&p).await.session);
        let own = format!("/v1/approvals/{}", ask.id);
        let r = self.call("GET", &own, &auth, b"").await;
        assert_eq!(r.status, 200, "{r:?}");
        (p, auth)
    }

    /// `POST /v1/web/signin/challenge`: 200.
    async fn nonce(&self) -> [u8; 32] {
        let r = self.call("POST", CHALLENGE, "", b"").await;
        assert_eq!(r.status, 200, "{r:?}");
        Challenge::read(&r.body).unwrap().nonce
    }

    async fn sign_in(&self, record: &WebSignIn) -> Reply {
        self.call("POST", SIGN_IN, "", &record.to_json()).await
    }

    /// A sign-in with a new nonce: 200.
    async fn signed_in(&self, p: &Passkey) -> WebSession {
        let r = self.sign_in(&p.sign_in(&get(self.nonce().await))).await;
        assert_eq!(r.status, 200, "{r:?}");
        WebSession::read(&r.body).unwrap()
    }

    /// The kinds of the open challenges, in order.
    fn open(&self) -> Vec<i64> {
        let db = store(&self.s);
        let mut q = db
            .prepare("SELECT kind FROM challenges ORDER BY kind")
            .unwrap();
        let kinds = q.query_map([], |r| r.get(0)).unwrap();
        kinds.map(Result::unwrap).collect()
    }
}

fn store(s: &Running) -> rusqlite::Connection {
    rusqlite::Connection::open(s.data.0.join("store.sqlite")).unwrap()
}

/// Every value of every row of every table but `but`, with its
/// `table.column`, read beside the server.
fn values(s: &Running, but: &[&str]) -> Vec<(String, Value)> {
    let db = store(s);
    let tables = "SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name";
    let mut q = db.prepare(tables).unwrap();
    let tables = q.query_map([], |r| r.get::<_, String>(0)).unwrap();
    let mut all = Vec::new();
    for table in tables.map(Result::unwrap) {
        if but.contains(&table.as_str()) {
            continue;
        }
        let mut q = db.prepare(&format!("SELECT * FROM {table}")).unwrap();
        let columns: Vec<String> = q.column_names().iter().map(|c| (*c).to_owned()).collect();
        let mut rows = q.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            for (i, column) in columns.iter().enumerate() {
                all.push((format!("{table}.{column}"), row.get(i).unwrap()));
            }
        }
    }
    all
}

/// The `devices` row of the device key `key`, by column.
fn device_row(s: &Running, key: &[u8; 65]) -> Vec<(String, Value)> {
    let all = values(s, &[]);
    let devices: Vec<_> = all
        .into_iter()
        .filter(|(name, _)| name.starts_with("devices."))
        .collect();
    let width = devices.iter().position(|(n, _)| n == "devices.last_seen");
    let want = Value::Blob(key.to_vec());
    let row = devices
        .chunks(width.unwrap() + 1)
        .find(|row| row[2].1 == want)
        .unwrap();
    row.iter()
        .map(|(name, value)| (name["devices.".len()..].to_owned(), value.clone()))
        .collect()
}

/// `bytes` with the first `from` in it replaced by `to`.
fn swap(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let at = bytes.windows(from.len()).position(|w| w == from).unwrap();
    [&bytes[..at], to, &bytes[at + from.len()..]].concat()
}

/// `json` with the string value of its member `name` replaced by `value`, or
/// the member taken out.
fn edit(json: &[u8], name: &str, value: Option<&str>) -> Vec<u8> {
    let text = std::str::from_utf8(json).unwrap();
    let start = text.find(&format!("\"{name}\":\"")).unwrap();
    let from = start + name.len() + 4;
    let end = from + text[from..].find('"').unwrap();
    let edited = match value {
        Some(value) => [&text[..from], value, &text[end..]].concat(),
        None => [&text[..start], &text[end + 1..]]
            .concat()
            .replace("{,", "{")
            .replace(",,", ",")
            .replace(",}", "}"),
    };
    edited.into_bytes()
}

fn b64(bytes: &[u8]) -> String {
    encode(Form::Url, bytes)
}

fn unhex(text: &str) -> Vec<u8> {
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    let byte = |pair: &[u8; 2]| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16);
    pairs.iter().map(|p| byte(p).unwrap()).collect()
}

/// WEB-03 T02 (and WEB-03.2): an assertion whose client data names another
/// origin is refused, also where the same passkey would pass: site-b's page
/// with site-a's nonce, a page of a subdomain, which may use this RP ID, the
/// default port, and another port; this server's own origin passes.
#[test]
fn web03_2_t02_a_sign_in_names_this_servers_origin() {
    block_on(async {
        let site = Site::new().await;
        let (p, _) = site.browser().await;
        for (origin, rp_id, status) in [
            (OTHER_ORIGIN, "site-b.test", 401),
            (OTHER_ORIGIN, "site-a.test", 401),
            ("https://sub.site-a.test:8443", "site-a.test", 401),
            ("https://site-a.test:443", "site-a.test", 401),
            ("https://site-a.test", "site-a.test", 401),
            ("http://site-a.test:8443", "site-a.test", 401),
            ("https://site-a.test:8443/", "site-a.test", 401),
            ("https://SITE-A.test:8443", "site-a.test", 401),
            (ORIGIN, "site-a.test", 200),
        ] {
            let call = Call {
                origin: origin.to_owned(),
                rp_id,
                ..get(site.nonce().await)
            };
            let r = site.sign_in(&p.sign_in(&call)).await;
            assert_eq!(r.status, status, "{origin} {rp_id}");
        }
    });
}

/// WEB-03 T04 (the recovery session's row waits for E20-S7): a nonce works
/// for its own kind only, once, for 300 s; whatever request names it first
/// uses it up; a new registration challenge takes the place of the one
/// before, and the failed claim uses up the open one too.
#[test]
fn web03_4_t04_challenge_kinds_and_lifetime() {
    block_on(async {
        let site = Site::new().await;
        let (p, _) = site.browser().await;
        assert_eq!(site.open(), []);

        // Kind 2 at a claim, with no registration challenge open, then beside one.
        let ask = site.ask().await;
        for beside in [false, true] {
            let nonce = site.nonce().await;
            let mut handle = [1; 64];
            if beside {
                handle = site.registration(&ask).await.user_handle;
            }
            let claim = Passkey::new(handle).claim(&create(nonce));
            let r = site.claim(&ask, &claim).await;
            r.assert_error(400, "bad_request");
            assert_eq!(site.open(), [], "both are used up");
        }
        // The challenge of another request, beside its own: both go.
        let other = site.ask().await;
        let made = site.registration(&other).await;
        site.registration(&ask).await;
        let new = Passkey::new(made.user_handle);
        let r = site.claim(&ask, &new.claim(&create(made.challenge))).await;
        r.assert_error(400, "bad_request");
        assert_eq!(site.open(), []);
        // Kind 3 at the sign-in; then it is gone for its claim.
        let made = site.registration(&ask).await;
        let r = site.sign_in(&p.sign_in(&get(made.challenge))).await;
        r.assert_unauthorized();
        let new = Passkey::new(made.user_handle);
        let r = site.claim(&ask, &new.claim(&create(made.challenge))).await;
        r.assert_error(400, "bad_request");
        // Kind 0, a Mac's, at the browser's sign-in; then it is gone for the Mac.
        let nonce = challenge(&site.s, &site.mac.id).await.nonce;
        let r = site.sign_in(&p.sign_in(&get(nonce))).await;
        r.assert_unauthorized();
        let of_mac = signed(&site.mac, &site.mac_origin, &nonce);
        post_sign_in(&site.s, &of_mac).await.assert_unauthorized();
        // Kind 2 at the Mac's sign-in, and at the recovery sign-in.
        let nonce = site.nonce().await;
        let of_mac = signed(&site.mac, &site.mac_origin, &nonce);
        post_sign_in(&site.s, &of_mac).await.assert_unauthorized();
        let r = site.sign_in(&p.sign_in(&get(nonce))).await;
        r.assert_unauthorized();
        let account = site.mac.account;
        let seed = recovery_seed(&site.keys, &account);
        let recovery = |nonce: [u8; 32]| {
            let key: [u8; 65] = Passkey::new([0; 64]).public_key();
            let origin = &site.mac_origin;
            let message = larsal_proto::signin::recovery_message(origin, &nonce, &account, &key);
            RecoverySignIn {
                account_id: account,
                nonce,
                device_public_key: key,
                device_name: "New Mac".to_owned(),
                signature: sign::ed25519_sign(&seed, &message.unwrap()).unwrap(),
            }
            .to_json()
        };
        let body = recovery(site.nonce().await);
        let r = site.call("POST", "/v1/recovery/signin", "", &body).await;
        r.assert_unauthorized();
        // Kind 1, a recovery challenge, at the browser's sign-in.
        let body = RecoveryChallengeRequest {
            account_id: account,
        }
        .to_json();
        let r = site.call("POST", "/v1/recovery/challenge", "", &body).await;
        let nonce = Challenge::read(&r.body).unwrap().nonce;
        let r = site.sign_in(&p.sign_in(&get(nonce))).await;
        r.assert_unauthorized();
        assert_eq!(site.open(), []);

        // 299 s old and 301 s old, at the sign-in and at the claim.
        for (age, signs_in) in [(299, 200), (300, 401), (301, 401)] {
            set_clock(&site.s, T0);
            let r = site.call("POST", CHALLENGE, "", b"").await;
            let made = Challenge::read(&r.body).unwrap();
            assert_eq!(made.expires, T0 + 300);
            set_clock(&site.s, T0 + age);
            let r = site.sign_in(&p.sign_in(&get(made.nonce))).await;
            assert_eq!(r.status, signs_in, "{age} s");
        }
        let late = site.ask().await;
        for (age, claims) in [(301, 400), (300, 400), (299, 201)] {
            set_clock(&site.s, T0);
            let made = site.registration(&late).await;
            assert_eq!(made.expires, T0 + 300);
            set_clock(&site.s, T0 + age);
            let new = Passkey::new(made.user_handle);
            let r = site.claim(&late, &new.claim(&create(made.challenge))).await;
            assert_eq!(r.status, claims, "{age} s");
        }
        // One that nobody used is gone when the next one opens after its 300 s;
        // that one is used twice, the first time with success.
        set_clock(&site.s, T0);
        site.nonce().await;
        set_clock(&site.s, T0 + 300);
        let record = p.sign_in(&get(site.nonce().await));
        assert_eq!(site.open(), [2]);
        assert_eq!(site.sign_in(&record).await.status, 200);
        site.sign_in(&record).await.assert_unauthorized();

        // Two people sign in at once, and two requests register: one challenge
        // leaves the other, and each is used with success.
        let both = [site.nonce().await, site.nonce().await];
        assert_eq!(site.open(), [2, 2]);
        for nonce in both {
            assert_eq!(site.sign_in(&p.sign_in(&get(nonce))).await.status, 200);
        }
        let asks = [site.ask().await, site.ask().await];
        let both = [
            site.registration(&asks[0]).await,
            site.registration(&asks[1]).await,
        ];
        assert_eq!(site.open(), [3, 3]);
        for (ask, made) in asks.iter().zip(both) {
            let new = Passkey::new(made.user_handle);
            let r = site.claim(ask, &new.claim(&create(made.challenge))).await;
            assert_eq!(r.status, 201, "{r:?}");
        }

        // Two registration challenges: the first is replaced, and the claim
        // that names it uses up the second as well.
        let (first, second) = (site.registration(&ask).await, site.registration(&ask).await);
        assert_ne!(first.user_handle, second.user_handle, "WEB-03.3");
        assert_eq!(site.open(), [3]);
        for made in [first, second] {
            let new = Passkey::new(made.user_handle);
            let r = site.claim(&ask, &new.claim(&create(made.challenge))).await;
            r.assert_error(400, "bad_request");
        }
        // The request is still open: a right claim, then E's cancel, with
        // which a challenge of another request ends.
        let made = site.registration(&ask).await;
        let new = Passkey::new(made.user_handle);
        let r = site.claim(&ask, &new.claim(&create(made.challenge))).await;
        assert_eq!(r.status, 201, "{r:?}");
        let other = site.ask().await;
        site.registration(&other).await;
        assert_eq!(site.open(), [3]);
        let path = format!("/v1/approvals/{}", other.id);
        let r = site.call("DELETE", &path, &site.s.auth, b"").await;
        assert_eq!(r.status, 204, "{r:?}");
        assert_eq!(site.open(), []);
    });
}

type MakeClaim = fn(&Passkey, Call) -> WebClaim;

/// The claim of `p` with another COSE key.
fn with_key(p: &Passkey, call: &Call, key: &[u8]) -> WebClaim {
    WebClaim {
        attestation_object: attestation(&p.attested(call, key)),
        ..p.claim(call)
    }
}

/// The claim of `p` with its attestation object changed.
fn with_object(p: &Passkey, call: &Call, change: fn(Vec<u8>) -> Vec<u8>) -> WebClaim {
    let claim = p.claim(call);
    WebClaim {
        attestation_object: change(claim.attestation_object),
        ..claim
    }
}

/// The claim of a passkey whose credential id is `length` bytes long.
fn with_id(p: &Passkey, call: &Call, length: usize) -> WebClaim {
    let other = Passkey::new(p.user_handle);
    Passkey {
        credential_id: vec![0x1d; length],
        ..other
    }
    .claim(call)
}

/// WEB-03 T05's mutations: each one thing that WEB-03.5 refuses.
const CLAIMS: &[(&str, MakeClaim)] = &[
    ("type webauthn.get", |p, c| {
        p.claim(&Call {
            kind: "webauthn.get",
            ..c
        })
    }),
    ("another challenge", |p, c| {
        p.claim(&Call {
            challenge: [7; 32],
            ..c
        })
    }),
    ("another origin", |p, c| {
        p.claim(&Call {
            origin: OTHER_ORIGIN.to_owned(),
            ..c
        })
    }),
    ("crossOrigin true", |p, c| {
        p.claim(&Call {
            more: r#","crossOrigin":true"#,
            ..c
        })
    }),
    ("a topOrigin", |p, c| {
        p.claim(&Call {
            more: r#","crossOrigin":false,"topOrigin":"https://site-a.test:8443""#,
            ..c
        })
    }),
    ("two members of one name", |p, c| {
        p.claim(&Call {
            more: r#","origin":"https://site-a.test:8443""#,
            ..c
        })
    }),
    ("another rpIdHash", |p, c| {
        p.claim(&Call {
            rp_id: "site-b.test",
            ..c
        })
    }),
    ("UP clear", |p, c| {
        p.claim(&Call {
            flags: c.flags & !UP,
            ..c
        })
    }),
    ("UV clear", |p, c| {
        p.claim(&Call {
            flags: c.flags & !UV,
            ..c
        })
    }),
    ("BS set with BE clear", |p, c| {
        p.claim(&Call {
            flags: c.flags & !BE,
            ..c
        })
    }),
    ("alg -8", |p, c| {
        with_key(
            p,
            &c,
            &swap(&cose(&p.public_key()), b"\x03\x26", b"\x03\x27"),
        )
    }),
    ("alg -257", |p, c| {
        let key = cose(&p.public_key());
        with_key(p, &c, &swap(&key, b"\x03\x26", b"\x03\x39\x01\x00"))
    }),
    ("crv 2", |p, c| {
        with_key(
            p,
            &c,
            &swap(&cose(&p.public_key()), b"\x20\x01", b"\x20\x02"),
        )
    }),
    ("an x of 33 bytes", |p, c| {
        let key = cose(&p.public_key());
        with_key(p, &c, &swap(&key, b"\x21\x58\x20", b"\x21\x58\x21\x00"))
    }),
    ("one more label", |p, c| {
        let key = swap(&cose(&p.public_key()), b"\xa5", b"\xa6");
        with_key(p, &c, &[&key[..], b"\x23\x00"].concat())
    }),
    ("a compressed point", |p, c| {
        with_key(p, &c, &[&cose(&p.public_key())[..42], b"\x22\xf5"].concat())
    }),
    ("a point that is not on the curve", |p, c| {
        let mut key = cose(&p.public_key());
        *key.last_mut().unwrap() ^= 1;
        with_key(p, &c, &key)
    }),
    ("fmt packed", |p, c| {
        with_object(p, &c, |o| swap(&o, b"\x64none", b"\x66packed"))
    }),
    ("a non-empty attStmt", |p, c| {
        with_object(p, &c, |o| swap(&o, b"attStmt\xa0", b"attStmt\xa1\x61x\x01"))
    }),
    ("an attested credential id of 15 bytes", |p, c| WebClaim {
        credential_id: p.credential_id.clone(),
        ..with_id(p, &c, 15)
    }),
    ("an attested credential id of 1,024 bytes", |p, c| {
        WebClaim {
            credential_id: p.credential_id.clone(),
            ..with_id(p, &c, 1024)
        }
    }),
    ("credential_id unlike the attested one", |p, c| {
        let mut claim = p.claim(&c);
        claim.credential_id[31] ^= 1;
        claim
    }),
    ("AT clear", |p, c| {
        p.claim(&Call {
            flags: c.flags & !AT,
            ..c
        })
    }),
    ("AT clear and no credential", |p, c| {
        let call = Call {
            flags: c.flags & !AT,
            ..c
        };
        WebClaim {
            attestation_object: attestation(&call.authenticator_data()),
            ..p.claim(&call)
        }
    }),
    ("an indefinite-length map", |p, c| {
        with_object(p, &c, |o| [b"\xbf", &o[1..], b"\xff"].concat())
    }),
    ("a byte after the object", |p, c| {
        with_object(p, &c, |o| [&o[..], b"\x00"].concat())
    }),
];

/// WEB-03 T05: each claim with one thing wrong gets 400, makes no row and
/// uses up its challenge; a credential id, or a key, that is in use gets
/// 409. The request stays open through all of them, and the right claim, its
/// authenticator data with extension data in it, then gets 201.
#[test]
fn web03_5_t05_registration_checks() {
    block_on(async {
        let site = Site::new().await;
        let (known, _) = site.browser().await;
        let (_, sealed) = site.pending().await;
        let claimed = {
            let ask = site.ask().await;
            let made = site.registration(&ask).await;
            let p = Passkey::new(made.user_handle);
            let r = site.claim(&ask, &p.claim(&create(made.challenge))).await;
            assert_eq!(r.status, 201, "{r:?}");
            p
        };
        let ask = site.ask().await;
        let before = values(&site.s, &["challenges"]);
        for (what, claim) in CLAIMS {
            let made = site.registration(&ask).await;
            let p = Passkey::new(made.user_handle);
            let r = site.claim(&ask, &claim(&p, create(made.challenge))).await;
            assert_eq!(r.status, 400, "{what}");
            r.assert_error(400, "bad_request");
            assert_eq!(values(&site.s, &["challenges"]), before, "{what}");
            assert_eq!(site.open(), [], "{what}: the challenge is used up");
        }
        // A credential id that the record's own limits refuse leaves the
        // challenge (SYN-01.8).
        for length in [15, 1024] {
            let made = site.registration(&ask).await;
            let p = Passkey::new(made.user_handle);
            let claim = with_id(&p, &create(made.challenge), length);
            let r = site.claim(&ask, &claim).await;
            r.assert_error(400, "bad_request");
            assert_eq!(site.open(), [3], "{length}");
            assert_eq!(values(&site.s, &["challenges"]), before, "{length}");
        }
        // In use: a browser's credential id, an open claim's, a browser's key,
        // a Mac's and that of a browser that has not confirmed yet.
        let mac: [u8; 65] = site.mac.key.public().try_into().unwrap();
        for (id, key) in [
            (Some(&known.credential_id), None),
            (Some(&claimed.credential_id), None),
            (None, Some(known.public_key())),
            (None, Some(mac)),
            (None, Some(sealed.public_key())),
        ] {
            let made = site.registration(&ask).await;
            let mut p = Passkey::new(made.user_handle);
            p.credential_id = id.unwrap_or(&p.credential_id).clone();
            let key = cose(&key.unwrap_or(p.public_key()));
            let claim = with_key(&p, &create(made.challenge), &key);
            let r = site.claim(&ask, &claim).await;
            r.assert_error(409, "conflict");
            assert_eq!(values(&site.s, &["challenges"]), before);
            assert_eq!(site.open(), []);
        }
        // The longest credential id, and what a security key with PRF adds:
        // a passkey that cannot be backed up, then one that is not yet.
        let second = site.ask().await;
        for (ask, backup, stored) in [(ask, 0, [7, 0, 0]), (second, BE, [7, 1, 0])] {
            let made = site.registration(&ask).await;
            let mut p = Passkey::new(made.user_handle);
            p.credential_id = random::bytes(1023).unwrap().expose().to_vec();
            let call = Call {
                flags: UP | UV | AT | ED | backup,
                count: 7,
                ..create(made.challenge)
            };
            let extended = [&cose(&p.public_key())[..], b"\xa1\x6bhmac-secret\xf5"].concat();
            let r = site.claim(&ask, &with_key(&p, &call, &extended)).await;
            assert_eq!(r.status, 201, "{r:?}");
            let r = site.seal(&ask, &p.public_key(), &p.public_key()).await;
            assert_eq!(r.status, 204, "{r:?}");
            let row = device_row(&site.s, &p.public_key());
            let of = |name: &str| row.iter().find(|(n, _)| n == name).unwrap().1.clone();
            assert_eq!(of("credential_id"), Value::Blob(p.credential_id.clone()));
            let counted = ["sign_count", "backup_eligible", "backup_state"].map(of);
            assert_eq!(counted, stored.map(Value::Integer));
            // BE is for the passkey's life: the other value is refused.
            for (be, status) in [(backup ^ BE, 401), (backup, 200)] {
                let call = Call {
                    flags: UP | UV | be,
                    count: 8,
                    ..get(site.nonce().await)
                };
                let r = site.sign_in(&p.sign_in(&call)).await;
                assert_eq!(r.status, status, "{be}");
            }
        }
    });
}

/// WEB-03 T05: the Recommendation's vector "ES256 Credential with No
/// Attestation" (section 16.2; larsal-proto's test checks its signature).
/// The server, set to its RP ID and origin, with its challenge open, refuses
/// its claim for step 16 alone: UV is clear. The same claim with only that
/// bit set, which no document publishes, passes every other check.
#[test]
fn web03_5_t05_the_published_vector_is_refused_for_user_verification() {
    let text = include_str!("../../larsal-proto/testdata/webauthn-l3-vectors.txt");
    let vector = text.split("[16.2 ").nth(1).unwrap();
    let value = |name: &str| {
        let line = vector.lines().find(|l| l.starts_with(name)).unwrap();
        unhex(line.split(" = ").nth(1).unwrap())
    };
    let nonce: [u8; 32] = value("registration.challenge").try_into().unwrap();
    let claim = WebClaim {
        device_name: "Browser".to_owned(),
        credential_id: value("registration.credential_id"),
        client_data_json: value("registration.clientDataJSON"),
        attestation_object: value("registration.attestationObject"),
    };
    block_on(async {
        let site = Site::at("https://example.org", Config::default()).await;
        let ask = site.ask().await;
        let open = || {
            let seams = site.s.seams.as_ref().unwrap();
            seams
                .open_challenge(&nonce, Some((ask.id, [9; 64])))
                .unwrap();
        };
        let before = values(&site.s, &["challenges"]);
        open();
        let r = site.claim(&ask, &claim).await;
        r.assert_error(400, "bad_request");
        assert_eq!(values(&site.s, &["challenges"]), before);
        assert_eq!(site.open(), []);

        let flags = 30 + 32;
        assert_eq!(claim.attestation_object[flags], UP | BE | BS | AT);
        let mut verified = claim.clone();
        verified.attestation_object[flags] |= UV;
        open();
        assert_eq!(site.claim(&ask, &verified).await.status, 201);
    });
}

/// WEB-03 T06: the one published assertion with UV set (section 16.6, the
/// very long credential id) signs in with its own bytes, once the claim of
/// its registration, the UV bit set as above, has passed and E has sealed it.
#[test]
fn web03_6_t06_a_published_assertion_signs_in() {
    let text = include_str!("../../larsal-proto/testdata/webauthn-l3-vectors.txt");
    let vector = text.split("[16.6 ").nth(1).unwrap();
    let value = |name: &str| {
        let line = vector.lines().find(|l| l.starts_with(name)).unwrap();
        unhex(line.split(" = ").nth(1).unwrap())
    };
    let nonce = |name: &str| -> [u8; 32] { value(name).try_into().unwrap() };
    let mut object = value("registration.attestationObject");
    let flags = 31 + 32;
    assert_eq!(object[flags], UP | BE | AT);
    object[flags] |= UV;
    let claim = WebClaim {
        device_name: "Browser".to_owned(),
        credential_id: value("registration.credential_id"),
        client_data_json: value("registration.clientDataJSON"),
        attestation_object: object,
    };
    block_on(async {
        let site = Site::at("https://example.org", Config::default()).await;
        let seams = site.s.seams.as_ref().unwrap();
        let ask = site.ask().await;
        let (challenge, handle) = (nonce("registration.challenge"), [9; 64]);
        seams
            .open_challenge(&challenge, Some((ask.id, handle)))
            .unwrap();
        assert_eq!(site.claim(&ask, &claim).await.status, 201);
        let path = format!("/v1/approvals/{}", ask.id);
        let r = site.call("GET", &path, &site.s.auth, b"").await;
        let key = ApprovalState::read(&r.body).unwrap().device_public_key;
        let key = key.unwrap();
        assert_eq!(site.seal(&ask, &key, &key).await.status, 204);
        let nonce = nonce("authentication.challenge");
        seams.open_challenge(&nonce, None).unwrap();
        let record = WebSignIn {
            nonce,
            credential_id: claim.credential_id,
            client_data_json: value("authentication.clientDataJSON"),
            authenticator_data: value("authentication.authenticatorData"),
            signature: value("authentication.signature"),
            user_handle: Some(handle),
        };
        let r = site.sign_in(&record).await;
        assert_eq!(r.status, 200, "{r:?}");
    });
}

/// WEB-03 T05 and T06 with a real browser's own bytes: its claim gets 201
/// and, once E has sealed it, its two sign-ins get 200, each once. The sign
/// count it wrote is stored.
#[test]
fn web03_5_t05_t06_a_real_browsers_claim_and_sign_ins() {
    let text = include_str!("data/web03-browser.txt");
    let field = |name: &str| {
        let line = |l: &'static str| l.strip_prefix(name)?.strip_prefix(" = ");
        text.lines().find_map(line).unwrap()
    };
    let value = |name: String| unhex(field(&name));
    let nonce = |name: &str| value(format!("{name}.challenge")).try_into().unwrap();
    block_on(async {
        let site = Site::at(field("origin"), Config::default()).await;
        let seams = site.s.seams.as_ref().unwrap();
        let ask = site.ask().await;
        let handle: [u8; 64] = value("claim.user_handle".to_owned()).try_into().unwrap();
        seams
            .open_challenge(&nonce("claim"), Some((ask.id, handle)))
            .unwrap();
        let claim = WebClaim {
            device_name: "Browser".to_owned(),
            credential_id: value("claim.credential_id".to_owned()),
            client_data_json: value("claim.client_data_json".to_owned()),
            attestation_object: value("claim.attestation_object".to_owned()),
        };
        let r = site.claim(&ask, &claim).await;
        assert_eq!(r.status, 201, "{r:?}");
        // E reads the passkey's public key as N's device key, and seals it.
        let path = format!("/v1/approvals/{}", ask.id);
        let r = site.call("GET", &path, &site.s.auth, b"").await;
        let state = ApprovalState::read(&r.body).unwrap();
        let key = state.device_public_key.unwrap();
        assert_eq!(site.seal(&ask, &key, &key).await.status, 204);
        for name in ["first", "second"] {
            seams.open_challenge(&nonce(name), None).unwrap();
            let part = |part: &str| value(format!("{name}.{part}"));
            let record = WebSignIn {
                nonce: nonce(name),
                credential_id: part("credential_id"),
                client_data_json: part("client_data_json"),
                authenticator_data: part("authenticator_data"),
                signature: part("signature"),
                user_handle: Some(part("user_handle").try_into().unwrap()),
            };
            let r = site.sign_in(&record).await;
            assert_eq!(r.status, 200, "{name}: {r:?}");
            let session = WebSession::read(&r.body).unwrap();
            assert_eq!(session.public_key, key);
            assert_eq!(session.account_id, site.mac.account);
            site.sign_in(&record).await.assert_unauthorized();
        }
        let row = device_row(&site.s, &key);
        let count = row.iter().find(|(n, _)| n == "sign_count").unwrap();
        assert_eq!(count.1, Value::Integer(3));
    });
}

type MakeSignIn = fn(&Passkey, Call) -> WebSignIn;

/// WEB-03 T06's mutations: each one thing that WEB-03.6 refuses.
const SIGN_INS: &[(&str, MakeSignIn)] = &[
    ("type webauthn.create", |p, c| {
        p.sign_in(&Call {
            kind: "webauthn.create",
            ..c
        })
    }),
    ("another origin", |p, c| {
        p.sign_in(&Call {
            origin: OTHER_ORIGIN.to_owned(),
            ..c
        })
    }),
    ("crossOrigin true", |p, c| {
        p.sign_in(&Call {
            more: r#","crossOrigin":true"#,
            ..c
        })
    }),
    ("a topOrigin", |p, c| {
        p.sign_in(&Call {
            more: r#","topOrigin":"https://site-a.test:8443""#,
            ..c
        })
    }),
    ("another rpIdHash", |p, c| {
        p.sign_in(&Call {
            rp_id: "site-b.test",
            ..c
        })
    }),
    ("UP clear", |p, c| {
        p.sign_in(&Call {
            flags: c.flags & !UP,
            ..c
        })
    }),
    ("UV clear", |p, c| {
        p.sign_in(&Call {
            flags: c.flags & !UV,
            ..c
        })
    }),
    ("BE and BS clear", |p, c| {
        p.sign_in(&Call {
            flags: c.flags & !(BE | BS),
            ..c
        })
    }),
    ("BE clear with BS set", |p, c| {
        p.sign_in(&Call {
            flags: c.flags & !BE,
            ..c
        })
    }),
    ("AT set", |p, c| {
        p.sign_in(&Call {
            flags: c.flags | AT,
            ..c
        })
    }),
    ("the client data of another nonce", |p, c| WebSignIn {
        nonce: c.challenge,
        ..p.sign_in(&Call {
            challenge: [7; 32],
            ..c
        })
    }),
    ("no user_handle", |p, c| WebSignIn {
        user_handle: None,
        ..p.sign_in(&c)
    }),
    ("an unknown credential id", |p, c| WebSignIn {
        credential_id: vec![1; 32],
        ..p.sign_in(&c)
    }),
    ("another key's signature", |p, c| WebSignIn {
        signature: Passkey::new(p.user_handle).sign_in(&c).signature,
        ..p.sign_in(&c)
    }),
    ("one changed byte of the signature", |p, c| {
        let mut record = p.sign_in(&c);
        *record.signature.last_mut().unwrap() ^= 1;
        record
    }),
    // The count goes from 0 to 1: only the signature says no.
    ("one changed byte of authenticator_data", |p, c| {
        let mut record = p.sign_in(&c);
        *record.authenticator_data.last_mut().unwrap() ^= 1;
        record
    }),
    // A member nobody reads: only the signature says no.
    ("one changed byte of client_data_json", |p, c| {
        let record = p.sign_in(&c);
        WebSignIn {
            client_data_json: swap(&record.client_data_json, b"crossO", b"crosso"),
            ..record
        }
    }),
    ("client data that is no JSON", |p, c| WebSignIn {
        client_data_json: b"{".to_vec(),
        ..p.sign_in(&c)
    }),
];

/// WEB-03 T06: a synced passkey (count 0, BE set) signs in; then each
/// sign-in with one thing wrong gets the same 401, changes no row but its
/// nonce's and opens no session. A count that a passkey once wrote must
/// grow: 5 passes once, then 5 and 0 are refused and 6 passes.
#[test]
fn web03_6_t06_sign_in_checks() {
    block_on(async {
        let site = Site::new().await;
        let (p, _) = site.browser().await;
        let (other, _) = site.browser().await;
        let session = site.signed_in(&p).await;
        assert_eq!(session.public_key, p.public_key());
        let before = values(&site.s, &["challenges"]);
        let mut refused = Vec::new();
        for (what, record) in SIGN_INS {
            let r = site.sign_in(&record(&p, get(site.nonce().await))).await;
            assert_eq!(r.status, 401, "{what}");
            assert_eq!(site.open(), [], "{what}: the nonce is used up");
            refused.push(r);
        }
        let call = get(site.nonce().await);
        let handle = Some(other.user_handle);
        let record = WebSignIn {
            user_handle: handle,
            ..p.sign_in(&call)
        };
        refused.push(site.sign_in(&record).await);
        assert_eq!(values(&site.s, &["challenges"]), before);

        let with = async |count| {
            let call = Call {
                count,
                ..get(site.nonce().await)
            };
            let record = p.sign_in(&call);
            (site.sign_in(&record).await, record)
        };
        let (five, used) = with(5).await;
        assert_eq!(five.status, 200, "{five:?}");
        refused.push(site.sign_in(&used).await);
        for count in [5, 0] {
            refused.push(with(count).await.0);
        }
        assert_eq!(with(6).await.0.status, 200);
        // No longer backed up: BS is stored anew, BE as it was.
        let call = Call {
            flags: UP | UV | BE,
            count: 7,
            ..get(site.nonce().await)
        };
        assert_eq!(site.sign_in(&p.sign_in(&call)).await.status, 200);
        let row = device_row(&site.s, &p.public_key());
        for (name, want) in [("backup_eligible", 1), ("backup_state", 0)] {
            assert!(row.contains(&(name.to_owned(), Value::Integer(want))));
        }
        for r in refused {
            r.assert_unauthorized();
            let names: Vec<&str> = r.headers.iter().map(|(name, _)| name.as_str()).collect();
            let first = [
                "content-type",
                "www-authenticate",
                "cache-control",
                "content-length",
            ];
            for name in first {
                assert!(names.contains(&name), "{name}: {names:?}");
            }
        }
    });
}

/// WEB-03 T07: a browser's session works at 0 and at 14 minutes; after 16
/// minutes unused it is over; used every 10 minutes it ends 4 hours after it
/// was made. A Mac's stays at 8 hours.
#[test]
fn web03_7_t07_a_browsers_session_ends() {
    block_on(async {
        let site = Site::new().await;
        let (p, _) = site.browser().await;
        let vaults = async |auth: &str| site.call("GET", "/v1/vaults", auth, b"").await;
        let session = site.signed_in(&p).await;
        let reply = (session.session.idle_seconds, session.session.expires);
        assert_eq!(reply, (900, T0 + 4 * 3600));
        let auth = bearer(&session.session);
        assert_eq!(vaults(&auth).await.status, 200);
        set_clock(&site.s, T0 + 14 * 60);
        assert_eq!(vaults(&auth).await.status, 200);
        set_clock(&site.s, T0 + 30 * 60);
        vaults(&auth).await.assert_unauthorized();

        set_clock(&site.s, T0);
        let auth = bearer(&site.signed_in(&p).await.session);
        for minutes in (10..4 * 60).step_by(10) {
            set_clock(&site.s, T0 + minutes * 60);
            assert_eq!(vaults(&auth).await.status, 200, "{minutes} min");
            assert_eq!(vaults(&site.s.auth).await.status, 200, "{minutes} min");
        }
        for minutes in [4 * 60, 4 * 60 + 10] {
            set_clock(&site.s, T0 + minutes * 60);
            vaults(&auth).await.assert_unauthorized();
            assert_eq!(vaults(&site.s.auth).await.status, 200, "the Mac's");
        }
    });
}

/// WEB-03 T08 for E20-S5's four routes: every other method is 405 with
/// `Allow: POST`; a record with a missing field or a byte string of a length
/// that its table does not allow is 400 and leaves the nonce, a field more is
/// ignored; only an absent `user_handle` is the sign-in's own 401.
#[test]
fn web03_8_t08_methods_and_records() {
    block_on(async {
        let site = Site::new().await;
        for path in [CHALLENGE, SIGN_IN, ASK, CLAIM] {
            for method in ["GET", "PUT", "DELETE", "PATCH", "OPTIONS"] {
                let r = site.call(method, path, &site.s.auth, b"").await;
                r.assert_error(405, "method_not_allowed");
                assert_eq!(r.header("allow"), Some("POST"), "{method} {path}");
            }
        }

        let (p, _) = site.browser().await;
        let record = p.sign_in(&get(site.nonce().await)).to_json();
        let sign_in = async |body: &[u8]| site.call("POST", SIGN_IN, "", body).await;
        for (name, lengths) in [
            ("nonce", &[0, 31, 33][..]),
            ("credential_id", &[0, 15, 1024]),
            ("client_data_json", &[0, 4097]),
            ("authenticator_data", &[0, 36, 4097]),
            ("signature", &[0, 7, 73]),
            ("user_handle", &[0, 63, 65]),
        ] {
            for length in lengths {
                let body = edit(&record, name, Some(&b64(&vec![1; *length])));
                let r = sign_in(&body).await;
                assert_eq!(r.status, 400, "{name} of {length}");
                r.assert_error(400, "bad_request");
            }
            if name != "user_handle" {
                let r = sign_in(&edit(&record, name, None)).await;
                r.assert_error(400, "bad_request");
            }
        }
        for body in [&b""[..], b"[]", b"{}", &record[..record.len() - 1]] {
            sign_in(body).await.assert_error(400, "bad_request");
        }
        assert_eq!(site.open(), [2], "the nonce is still there");
        let more = swap(&record, b"{", br#"{"later":[1],"#);
        assert_eq!(sign_in(&more).await.status, 200);
        let record = p.sign_in(&get(site.nonce().await)).to_json();
        let absent = edit(&record, "user_handle", None);
        sign_in(&absent).await.assert_unauthorized();

        let ask = site.ask().await;
        let made = site.registration(&ask).await;
        let p = Passkey::new(made.user_handle);
        let record = p.claim(&create(made.challenge)).to_json();
        let claim = async |body: &[u8]| site.call("POST", CLAIM, &ask.line, body).await;
        for (name, lengths) in [
            ("credential_id", &[0, 15, 1024][..]),
            ("client_data_json", &[0, 4097]),
            ("attestation_object", &[0, 16385]),
        ] {
            for length in lengths {
                let body = edit(&record, name, Some(&b64(&vec![1; *length])));
                let r = claim(&body).await;
                assert_eq!(r.status, 400, "{name} of {length}");
            }
            let r = claim(&edit(&record, name, None)).await;
            r.assert_error(400, "bad_request");
        }
        for name in [None, Some(""), Some(&*"a".repeat(65)), Some("a\\nb")] {
            let r = claim(&edit(&record, "device_name", name)).await;
            r.assert_error(400, "bad_request");
        }
        assert_eq!(site.open(), [3], "the challenge is still there");
        let more = swap(&record, b"{", br#"{"later":{},"#);
        assert_eq!(claim(&more).await.status, 201);
    });
}

/// WEB-03 T08 and SYN-01 T25 (E20-S5's four routes): a session of a Mac, one
/// of a browser and none give the same answers, since the two sign-in routes
/// ask for none and the two approval routes take only the code; the 11th
/// request in a minute to each of them gets 429.
#[test]
fn syn01_4_t25_web_routes_take_no_session_and_ten_a_minute() {
    block_on(async {
        let site = Site::at(ORIGIN, Config::default()).await;
        let mut now = T0 + 60;
        set_clock(&site.s, now);
        let (p, browser) = site.browser().await;
        for auth in [&site.s.auth, &browser, &String::new()] {
            now += 60;
            set_clock(&site.s, now);
            let r = site.call("POST", CHALLENGE, auth, b"").await;
            assert_eq!(r.status, 200, "{r:?}");
            let nonce = Challenge::read(&r.body).unwrap().nonce;
            let record = p.sign_in(&get(nonce)).to_json();
            let r = site.call("POST", SIGN_IN, auth, &record).await;
            assert_eq!(r.status, 200, "{r:?}");
            for path in [ASK, CLAIM] {
                let r = site.call("POST", path, auth, b"").await;
                r.assert_error(401, "unauthorized");
                assert_eq!(r.header("www-authenticate"), Some("Approval"), "{path}");
            }
        }
        for (path, status) in [(CHALLENGE, 200), (SIGN_IN, 400), (ASK, 401), (CLAIM, 401)] {
            now += 60;
            set_clock(&site.s, now);
            for n in 1..=10 {
                let r = site.call("POST", path, "", b"").await;
                assert_eq!(r.status, status, "{path} {n}");
            }
            let r = site.call("POST", path, "", b"").await;
            r.assert_error(429, "rate_limited");
            assert_eq!(r.header("retry-after"), Some("60"), "{path}");
        }
    });
}

/// SYN-06.15 step 2 and WEB-03.8: the answers of the two code routes beside
/// the checks of the passkey. A code nobody has, and one past its 15
/// minutes: 401. A request that a Mac or a browser has claimed already: 409,
/// and it ends, as a second claim ends it (SYN-06.11). The claim's reply is
/// the one a Mac gets.
#[test]
fn syn06_15_answers_of_the_two_code_routes() {
    block_on(async {
        let site = Site::new().await;
        let nobody = approval_line(&random::bytes(approval::CODE_BYTES).unwrap());
        let body = Passkey::new([1; 64]).claim(&create([1; 32])).to_json();
        let live = site.ask().await;
        for line in [&nobody, &String::new(), &site.s.auth, &live.line.repeat(2)] {
            for path in [ASK, CLAIM] {
                let r = site.call("POST", path, line, &body).await;
                r.assert_error(401, "unauthorized");
                assert_eq!(r.header("www-authenticate"), Some("Approval"));
            }
        }
        // 15 minutes: the challenge ends with its request, then the code.
        set_clock(&site.s, T0 + 899);
        assert_eq!(site.registration(&live).await.expires, T0 + 900);
        set_clock(&site.s, T0 + 900);
        for path in [ASK, CLAIM] {
            let r = site.call("POST", path, &live.line, &body).await;
            r.assert_error(401, "unauthorized");
        }
        assert_eq!(site.open(), []);
        set_clock(&site.s, T0);

        for path in [ASK, CLAIM] {
            let ask = site.ask().await;
            let made = site.registration(&ask).await;
            let p = Passkey::new(made.user_handle);
            let claim = p.claim(&create(made.challenge));
            let r = site.claim(&ask, &claim).await;
            assert_eq!(r.status, 201, "{r:?}");
            let claimed = approval::ApprovalClaimed::read(&r.body).unwrap();
            let want = (ask.id, site.mac.account, T0 + 900);
            let got = (claimed.approval_id, claimed.account_id, claimed.expires);
            assert_eq!(got, want);
            let r = site.call("POST", path, &ask.line, &claim.to_json()).await;
            r.assert_error(409, "conflict");
            let gone = format!("/v1/approvals/{}", ask.id);
            let r = site.call("GET", &gone, &site.s.auth, b"").await;
            r.assert_error(404, "not_found");
        }
        // A Mac claims first.
        let ask = site.ask().await;
        let made = site.registration(&ask).await;
        let p = Passkey::new(made.user_handle);
        let mac = approval::ApprovalClaim {
            device_public_key: Passkey::new([2; 64]).public_key(),
            device_name: "Mac 2".to_owned(),
        };
        let r = site
            .call("POST", "/v1/approvals/claim", &ask.line, &mac.to_json())
            .await;
        assert_eq!(r.status, 201, "{r:?}");
        let r = site.claim(&ask, &p.claim(&create(made.challenge))).await;
        r.assert_error(409, "conflict");
        assert_eq!(site.open(), []);
    });
}

/// SYN-06 T24, the seal (the registration's part is E20-S7's): a seal whose
/// device signature covers another key than the claimed passkey's is
/// refused with 403, the request ends and no device row is made. The right
/// one is kept in the browser's row and verifies over a field list built
/// here by hand (CRY-04.2).
#[test]
fn syn06_19_t24_a_seal_for_another_key_makes_no_row() {
    block_on(async {
        let site = Site::new().await;
        let ask = site.ask().await;
        let made = site.registration(&ask).await;
        let p = Passkey::new(made.user_handle);
        let r = site.claim(&ask, &p.claim(&create(made.challenge))).await;
        assert_eq!(r.status, 201, "{r:?}");
        let other = Passkey::new([3; 64]).public_key();
        let r = site.seal(&ask, &p.public_key(), &other).await;
        r.assert_error(403, "forbidden");
        let held = |s: &Running, table: &str| {
            let all = values(s, &[]);
            let column = format!("{table}.id");
            all.into_iter().filter(|(name, _)| *name == column).count()
        };
        assert_eq!(held(&site.s, "devices"), 1, "E's only");
        assert_eq!(held(&site.s, "approvals"), 0);
        let r = site.sign_in(&p.sign_in(&get(site.nonce().await))).await;
        r.assert_unauthorized();

        let (ask, p) = site.pending().await;
        let row = device_row(&site.s, &p.public_key());
        let of = |name: &str| match &row.iter().find(|(n, _)| n == name).unwrap().1 {
            Value::Blob(bytes) => bytes.clone(),
            other => panic!("{name}: {other:?}"),
        };
        assert_eq!(of("signed_id"), ask.id.as_bytes());
        let mut list = Vec::new();
        for field in [
            &b"sync-device-v1"[..],
            site.mac.account.as_bytes(),
            &p.public_key(),
            ask.id.as_bytes(),
        ] {
            list.extend(u32::try_from(field.len()).unwrap().to_be_bytes());
            list.extend(field);
        }
        let signature = of("device_signature");
        assert_eq!(signature.len(), 3373);
        let identity = site.keys.identity_public_key();
        pq::composite_verify(identity, &list, &signature).unwrap();
    });
}

/// SYN-02 T17 (E20-S5's columns) and SYN-04 T17's row: the schema is one
/// above the base's; a browser's row holds its kind, the passkey's public
/// half and E's signature with its id; a Mac's row has none of them; the
/// open challenges are bound as SYN-02.3 says.
#[test]
fn syn02_3_t17_browser_rows_and_challenges() {
    block_on(async {
        let site = Site::new().await;
        let version: i64 = store(&site.s)
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 8);
        let (ask, p) = site.pending().await;
        set_clock(&site.s, T0 + 95);
        let session = site.signed_in(&p).await;
        let account = Value::Blob(site.mac.account.as_bytes().to_vec());
        let minute = Value::Integer(i64::try_from(T0 + 60).unwrap());
        let row = device_row(&site.s, &p.public_key());
        let signature = row[9].1.clone();
        let want = [
            ("id", Value::Blob(session.device_id.as_bytes().to_vec())),
            ("account", account.clone()),
            ("public_key", Value::Blob(p.public_key().to_vec())),
            ("kind", Value::Integer(1)),
            ("credential_id", Value::Blob(p.credential_id.clone())),
            ("user_handle", Value::Blob(p.user_handle.to_vec())),
            ("sign_count", Value::Integer(0)),
            ("backup_eligible", Value::Integer(1)),
            ("backup_state", Value::Integer(1)),
            ("device_signature", signature),
            ("signed_id", Value::Blob(ask.id.as_bytes().to_vec())),
            ("prf_blob", Value::Null),
            ("name", Value::Text("Browser".to_owned())),
            ("added", Value::Integer(i64::try_from(T0).unwrap())),
            ("last_seen", minute),
        ];
        assert_eq!(row, want.map(|(name, value)| (name.to_owned(), value)));
        let mac = device_row(&site.s, &site.mac.key.public().try_into().unwrap());
        let of_browsers = [
            "credential_id",
            "user_handle",
            "sign_count",
            "backup_eligible",
            "backup_state",
            "device_signature",
            "signed_id",
            "prf_blob",
        ];
        for (name, value) in &mac {
            let absent = of_browsers.contains(&name.as_str());
            assert_eq!(*value == Value::Null, absent, "{name}: {value:?}");
        }
        assert_eq!(mac[3], ("kind".to_owned(), Value::Integer(0)));

        let nonce = site.nonce().await;
        let other = site.ask().await;
        let made = site.registration(&other).await;
        let expires = Value::Integer(i64::try_from(T0 + 95 + 300).unwrap());
        let mut open = values(&site.s, &[]);
        open.retain(|(name, _)| name.starts_with("challenges."));
        let blob = |bytes: &[u8]| Value::Blob(bytes.to_vec());
        let sign_in = [
            blob(&nonce),
            Value::Null,
            Value::Null,
            expires.clone(),
            Value::Integer(2),
        ];
        let registration = [
            blob(&made.challenge),
            blob(other.id.as_bytes()),
            blob(&made.user_handle),
            expires,
            Value::Integer(3),
        ];
        let got: Vec<Value> = open.into_iter().map(|(_, value)| value).collect();
        let mut rows: Vec<&[Value]> = got.chunks(5).collect();
        rows.sort_by_key(|row| row[4] == Value::Integer(3));
        assert_eq!(rows, [&sign_in[..], &registration[..]]);
    });
}

/// SYN-04 T17 (and SYN-04.15): a browser's device id signs nobody in at the
/// Mac's route, with its own key's signature even, and a passkey nobody has
/// not at the browser's. Every row and column of the store after a browser
/// was added, signed in and asked for new challenges holds only the card's
/// values: none of them, and no file of the store, holds a token, the
/// client data, an assertion's signature or the attestation object, and no
/// row a challenge that was used.
#[test]
fn syn04_12_t17_kinds_apart_and_only_the_cards_values() {
    block_on(async {
        let site = Site::new().await;
        let ask = site.ask().await;
        let made = site.registration(&ask).await;
        let p = Passkey::new(made.user_handle);
        let claim = p.claim(&create(made.challenge));
        assert_eq!(site.claim(&ask, &claim).await.status, 201);
        let key = p.public_key();
        assert_eq!(site.seal(&ask, &key, &key).await.status, 204);
        let record = p.sign_in(&get(site.nonce().await));
        let r = site.sign_in(&record).await;
        let session = WebSession::read(&r.body).unwrap();
        let auth = bearer(&session.session);
        let own = format!("/v1/approvals/{}", ask.id);
        assert_eq!(site.call("GET", &own, &auth, b"").await.status, 200);

        // Kinds apart.
        let nonce = challenge(&site.s, &session.device_id).await.nonce;
        let as_mac = Device {
            key: p.key,
            id: session.device_id,
            account: session.account_id,
        };
        let as_mac = signed(&as_mac, &site.mac_origin, &nonce);
        post_sign_in(&site.s, &as_mac).await.assert_unauthorized();
        let nobody = Passkey::new([1; 64]).sign_in(&get(site.nonce().await));
        site.sign_in(&nobody).await.assert_unauthorized();

        let sign_in_nonce = site.nonce().await;
        let other = site.ask().await;
        let open = site.registration(&other).await;

        // Every value of every row, with what it is.
        let token = session.session.token.expose();
        let mac_token = {
            let line = site.s.auth.trim_end();
            let text = line.rsplit(' ').next().unwrap();
            larsal_crypto::base64::decode(Form::Url, text).unwrap()
        };
        let all = values(&site.s, &[]);
        let (_, keys) = account_keys(&site.mac.account);
        let expected = [
            ("accounts.id", 1),
            ("accounts.created", 1),
            ("accounts.identity_public_key", 1),
            ("accounts.kem_public_key", 1),
            ("accounts.kem_signature", 1),
            ("accounts.recovery_public_key", 1),
            ("accounts.blob", 1),
            ("sessions.hash", 2),
            ("challenges.nonce", 2),
            ("approvals.code_hash", 1),
            ("devices.id", 2),
        ];
        for (column, count) in expected {
            let found = all.iter().filter(|(name, _)| name == column).count();
            assert_eq!(found, count, "{column}");
        }
        let blobs: Vec<(&str, &[u8])> = all
            .iter()
            .filter_map(|(name, value)| match value {
                Value::Blob(bytes) => Some((name.as_str(), bytes.as_slice())),
                Value::Text(text) => Some((name.as_str(), text.as_bytes())),
                _ => None,
            })
            .collect();
        let hashes: Vec<&[u8]> = blobs
            .iter()
            .filter(|(name, _)| *name == "sessions.hash")
            .map(|(_, bytes)| *bytes)
            .collect();
        for token in [token, &mac_token] {
            assert!(hashes.contains(&&sha256(token)[..]));
        }
        assert_eq!(keys.blob.len(), 158);
        let nonces: Vec<&[u8]> = blobs
            .iter()
            .filter(|(name, _)| *name == "challenges.nonce")
            .map(|(_, bytes)| *bytes)
            .collect();
        for nonce in [&sign_in_nonce, &open.challenge] {
            assert!(nonces.contains(&&nonce[..]));
        }

        let holds = |hay: &[u8], needle: &[u8]| {
            let hex: String = needle.iter().map(|b| format!("{b:02x}")).collect();
            let forms = [needle.to_vec(), hex.into_bytes(), b64(needle).into_bytes()];
            let found = |form: &Vec<u8>| hay.windows(form.len()).any(|w| w == form);
            forms.iter().any(found)
        };
        // Never stored in any form: the tokens, and what the page sent.
        let secret: [(&str, &[u8]); 7] = [
            ("the browser's token", token),
            ("the Mac's token", &mac_token),
            ("the registration's client data", &claim.client_data_json),
            ("the attestation object", &claim.attestation_object),
            ("the sign-in's client data", &record.client_data_json),
            ("the authenticator data", &record.authenticator_data),
            ("the assertion's signature", &record.signature),
        ];
        let mut files = Vec::new();
        let mut folders = vec![site.s.data.0.clone()];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                match path.is_dir() {
                    true => folders.push(path),
                    false => files.push((path.clone(), std::fs::read(path).unwrap())),
                }
            }
        }
        assert!(files.iter().any(|(path, _)| path.ends_with("store.sqlite")));
        for (what, bytes) in secret {
            for (path, file) in &files {
                assert!(!holds(file, bytes), "{what} is in {}", path.display());
            }
        }
        // No row keeps a challenge that was used.
        for (name, bytes) in &blobs {
            for used in [&made.challenge, &record.nonce, &nonce, &nobody.nonce] {
                assert!(!holds(bytes, used), "{name}");
            }
        }
    });
}

/// SYN-04 T18 (the recovery token's part is E20-S7's) and SYN-04.13's list:
/// used every 10 minutes a browser's session ends after 4 hours; a fresh one
/// reads the account's keys, vaults and key-file parts, replaces a vault and
/// signs out, and every other session route answers 403 with no row changed.
#[test]
fn syn04_13_t18_a_browsers_session_serves_its_list_only() {
    block_on(async {
        let site = Site::new().await;
        let (p, auth) = site.browser().await;
        let vaults = async |auth: &str| site.call("GET", "/v1/vaults", auth, b"").await;
        for minutes in (10..4 * 60).step_by(10) {
            set_clock(&site.s, T0 + minutes * 60);
            assert_eq!(vaults(&auth).await.status, 200, "{minutes} min");
        }
        set_clock(&site.s, T0 + 4 * 3600);
        vaults(&auth).await.assert_unauthorized();

        set_clock(&site.s, T0);
        let auth = bearer(&site.signed_in(&p).await.session);
        let (body, vault) = (b"demo vault bytes", format!("/v1/vaults/{X}"));
        let line = |auth: &str, version| {
            let signature = upload_header(&site.keys, &X, version, body);
            match version {
                1 => format!("{auth}If-None-Match: *\r\n{signature}"),
                _ => format!("{auth}If-Match: \"1\"\r\n{signature}"),
            }
        };
        let r = site.call("PUT", &vault, &line(&site.s.auth, 1), body).await;
        assert_eq!(r.status, 201, "{r:?}");
        let other = site.ask().await;
        let before = values(&site.s, &[]);
        let create = ApprovalCreate { code_hash: [5; 32] };
        let none = String::new();
        for (method, path, more, body) in [
            ("GET", "/v1/devices".to_owned(), &none, vec![]),
            (
                "DELETE",
                format!("/v1/devices/{}", site.mac.id),
                &none,
                vec![],
            ),
            (
                "POST",
                "/v1/devices/signout-everywhere".to_owned(),
                &none,
                vec![],
            ),
            ("POST", "/v1/approvals".to_owned(), &none, create.to_json()),
            ("PUT", vault.clone(), &line("", 1), body.to_vec()),
            ("PUT", format!("{vault}/keypart"), &none, b"{}".to_vec()),
            (
                "PUT",
                "/v1/account/keys".to_owned(),
                &"If-None-Match: *\r\n".to_owned(),
                account_keys(&site.mac.account).1.to_json(),
            ),
            // Beside the card's seven: another device's request, and groups.
            ("GET", format!("/v1/approvals/{}", other.id), &none, vec![]),
            (
                "DELETE",
                format!("/v1/approvals/{}", other.id),
                &none,
                vec![],
            ),
            // No request has this id: a Mac gets 404.
            ("DELETE", format!("/v1/approvals/{X}"), &none, vec![]),
            (
                "POST",
                format!("/v1/approvals/{}/keys", other.id),
                &none,
                CompareKeys {
                    keys: vec![1; larsal_proto::approval::KEYS_R],
                    nonce: [1; 32],
                }
                .to_json(),
            ),
            ("GET", "/v1/groups".to_owned(), &none, vec![]),
        ] {
            let r = site
                .call(method, &path, &format!("{auth}{more}"), &body)
                .await;
            assert_eq!(r.status, 403, "{method} {path}: {r:?}");
            r.assert_error(403, "forbidden");
        }
        assert_eq!(values(&site.s, &[]), before);

        let r = site.call("GET", &vault, &auth, b"").await;
        assert_eq!((r.status, &r.body[..]), (200, &body[..]));
        let r = site.call("PUT", &vault, &line(&auth, 2), body).await;
        assert_eq!(r.status, 200, "{r:?}");
        let r = site.call("GET", "/v1/account/keys", &auth, b"").await;
        assert_eq!(r.status, 200, "{r:?}");
        let r = site
            .call("GET", &format!("{vault}/keypart"), &auth, b"")
            .await;
        r.assert_error(404, "not_found");
        let r = site.call("POST", "/v1/signout", &auth, b"").await;
        assert_eq!(r.status, 204, "{r:?}");
        vaults(&auth).await.assert_unauthorized();
    });
}

/// WEB-04.11, T14: a browser's session replaces a vault of its account and
/// makes none; a pending browser's does neither. The signature's rules are a
/// Mac's: 400 without one, 403 with one that does not verify. What is refused
/// stores nothing, and the Mac goes on as before.
#[test]
fn web04_11_t14_a_browser_replaces_a_vault_and_makes_none() {
    block_on(async {
        let site = Site::new().await;
        let (_, web) = site.browser().await;
        let (_, p) = site.pending().await;
        let waiting = bearer(&site.signed_in(&p).await.session);
        let (body, new, first) = (b"demo vault bytes", "If-None-Match: *", "If-Match: \"1\"");
        let put = |auth: &str, vault: &VaultId, pre: &str, signed: &str| {
            let line = format!("{auth}{pre}\r\n{signed}");
            request("PUT", &format!("/v1/vaults/{vault}"), &line, body)
        };
        let sign = |vault, version| upload_header(&site.keys, vault, version, body);
        let r = exchange(&site.s, &put(&site.s.auth, &X, new, &sign(&X, 1))).await;
        assert_eq!(r.status, 201, "{r:?}");
        let before = values(&site.s, &[]);
        for (auth, vault, pre, signed, status, code) in [
            (&web, &Y, new, sign(&Y, 1), 403, "forbidden"),
            (&web, &X, new, sign(&X, 1), 403, "forbidden"),
            // The same answer before its signature is looked at.
            (&web, &Y, new, String::new(), 403, "forbidden"),
            (&web, &X, first, String::new(), 400, "bad_request"),
            // Version 1's signature over the same bytes.
            (&web, &X, first, sign(&X, 1), 403, "forbidden"),
            (&waiting, &X, first, sign(&X, 2), 403, "forbidden"),
            (&waiting, &Y, new, sign(&Y, 1), 403, "forbidden"),
        ] {
            let r = exchange(&site.s, &put(auth, vault, pre, &signed)).await;
            r.assert_error(status, code);
            assert_eq!(values(&site.s, &[]), before, "{vault} {pre}");
        }
        // The new vault is refused with no byte of its body sent.
        let whole = put(&web, &Y, new, &sign(&Y, 1));
        let head = whole.strip_suffix(body).unwrap();
        exchange(&site.s, head).await.assert_error(403, "forbidden");

        let r = exchange(&site.s, &put(&web, &X, first, &sign(&X, 2))).await;
        assert_eq!((r.status, r.header("etag")), (200, Some("\"2\"")), "{r:?}");
        let second = "If-Match: \"2\"";
        let r = exchange(&site.s, &put(&site.s.auth, &X, second, &sign(&X, 3))).await;
        assert_eq!((r.status, r.header("etag")), (200, Some("\"3\"")), "{r:?}");
        let r = exchange(&site.s, &put(&site.s.auth, &Y, new, &sign(&Y, 1))).await;
        assert_eq!(r.status, 201, "a Mac makes a vault: {r:?}");
    });
}

/// SYN-04.13 and SYN-06.15 steps 3 and 4 (SYN-04 T21's part without the
/// page): E's seal makes the browser pending. Signed in, it reads the
/// account's keys, confirms its own request and nothing else; after the
/// confirm the same token serves the list. A browser whose request ends
/// first, and one that a Mac revokes, is gone with its session.
#[test]
fn syn04_13_a_pending_browser_confirms_its_own_request() {
    block_on(async {
        let site = Site::new().await;
        let get_as = async |path: &str, auth: &str| site.call("GET", path, auth, b"").await;
        let (ask, p) = site.pending().await;
        let session = site.signed_in(&p).await;
        let auth = bearer(&session.session);
        let keys = get_as("/v1/account/keys", &auth).await;
        assert_eq!(keys.status, 200, "{keys:?}");
        let other = site.ask().await;
        let own = format!("/v1/approvals/{}", ask.id);
        let before = values(&site.s, &[]);
        for path in ["/v1/vaults", &format!("/v1/approvals/{}", other.id)] {
            get_as(path, &auth).await.assert_error(403, "forbidden");
        }
        let r = site.call("DELETE", &own, &auth, b"").await;
        r.assert_error(403, "forbidden");
        assert_eq!(values(&site.s, &[]), before);
        let r = get_as(&own, &auth).await;
        assert_eq!(r.status, 200, "{r:?}");
        assert_eq!(get_as("/v1/vaults", &auth).await.status, 200);
        get_as(&own, &site.s.auth)
            .await
            .assert_error(404, "not_found");

        // A pending one signs out; then its request passes its 15 minutes.
        let (_, late) = site.pending().await;
        let session = site.signed_in(&late).await;
        let late_auth = bearer(&session.session);
        let r = site.call("POST", "/v1/signout", &late_auth, b"").await;
        assert_eq!(r.status, 204, "{r:?}");
        set_clock(&site.s, T0 + 900);
        let r = site.sign_in(&late.sign_in(&get(site.nonce().await))).await;
        r.assert_unauthorized();
        set_clock(&site.s, T0);

        // The Mac revokes the first one (WEB-03 T17's part here).
        let auth = bearer(&site.signed_in(&p).await.session);
        let path = format!("/v1/devices/{}", session_device(&site, &p));
        let r = site.call("DELETE", &path, &site.s.auth, b"").await;
        assert_eq!(r.status, 204, "{r:?}");
        get_as("/v1/vaults", &auth).await.assert_unauthorized();
        let r = site.sign_in(&p.sign_in(&get(site.nonce().await))).await;
        r.assert_unauthorized();
    });
}

/// The device id of `p`'s row, as text.
fn session_device(site: &Site, p: &Passkey) -> Id {
    match &device_row(&site.s, &p.public_key())[0].1 {
        Value::Blob(id) => Id::from_bytes(id.as_slice().try_into().unwrap()),
        other => panic!("{other:?}"),
    }
}

/// WEB-02.1: a server without the web vault does not serve the four routes:
/// 404 as a path that is not served, whatever the method.
#[test]
fn web03_8_without_the_web_vault_the_routes_are_not_served() {
    block_on(async {
        let s = start_bare(Config::default()).await;
        for path in [CHALLENGE, SIGN_IN, ASK, CLAIM, "/v1/web/nothing"] {
            for method in ["POST", "GET"] {
                let r = exchange(&s, &request(method, path, "", b"")).await;
                r.assert_error(404, "not_found");
            }
        }
    });
}

/// WEB-02 T05 (its part without a browser) for the statuses that E20-S4's
/// table in `web02.rs` does not read: every other one the server writes, a
/// vault sent in parts among them, has the nine header fields of WEB-02.5
/// too, each once, with the values that table checks at `GET /v1/health`.
#[test]
fn web02_5_t05_the_other_statuses_have_the_header_fields() {
    const FIELDS: [&str; 9] = [
        "cache-control",
        "content-security-policy",
        "cross-origin-opener-policy",
        "cross-origin-resource-policy",
        "integrity-policy",
        "permissions-policy",
        "referrer-policy",
        "strict-transport-security",
        "x-content-type-options",
    ];
    let fields = |r: &Reply| {
        let mut found = r.headers.clone();
        found.retain(|(name, _)| FIELDS.contains(&name.as_str()));
        found.sort();
        found
    };
    block_on(async {
        let site = Site::new().await;
        let (ask, p) = site.pending().await;
        let pending = bearer(&site.signed_in(&p).await.session);
        let health = fields(&site.call("GET", "/v1/health", "", b"").await);
        let names: Vec<&str> = health.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, FIELDS);

        let (mac, vault) = (&site.s.auth, format!("/v1/vaults/{X}"));
        let body = vec![0x5a; 200_000];
        let signature = upload_header(&site.keys, &X, 1, &body);
        let create_it = format!("{mac}If-None-Match: *\r\n{signature}");
        let same = format!("{mac}If-None-Match: \"1\"\r\n");
        let claim = p.claim(&create([1; 32])).to_json();
        let chunked =
            format!("PUT {vault} HTTP/1.1\r\nHost: x\r\n{mac}Transfer-Encoding: chunked\r\n\r\n");
        for (ask, status) in [
            (chunked.into_bytes(), 411),
            (request("PUT", &vault, mac, b""), 428),
            (request("PUT", &vault, &create_it, &body), 201),
            (request("PUT", &vault, &create_it, b""), 412),
            (request("GET", &vault, mac, b""), 200),
            (request("GET", &vault, &same, b""), 304),
            (request("GET", "/v1/devices", &pending, b""), 403),
            (request("POST", "/v1/signout", &pending, b""), 204),
            (request("POST", CLAIM, &ask.line, &claim), 409),
        ] {
            let r = exchange(&site.s, &ask).await;
            assert_eq!(r.status, status, "{:?}", r.headers);
            assert_eq!(fields(&r), health, "{status}");
            assert!(status != 200 || r.body == body, "the whole vault");
        }
        // The vault's file is gone, by damage from outside.
        std::fs::remove_dir_all(site.s.data.0.join("blobs")).unwrap();
        let r = site.call("GET", &vault, mac, b"").await;
        r.assert_error(500, "server_error");
        assert_eq!(fields(&r), health);
    });
}

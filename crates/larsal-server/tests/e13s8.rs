//! E13-S8 (LD-340), run 1: ruling (1)'s raw part. Revoke (`DELETE
//! /v1/devices/{id}`) and sign-out (`POST /v1/signout`) go as raw requests to
//! the server binary, as LD-321 (4)'s T20 does, after a sign-up, its account
//! keys (a real blob, sealed under a run-unique account password and the
//! account's `S_acct`, whose Recovery Kit text this part writes as a client
//! would), a recovery sign-in that adds the device revoked, and an approval
//! made, claimed and ended. Every reply is kept as the raw bytes read from
//! the socket (round 2, ruling R6). The whole data folder is snapshot after
//! each step (revoke and sign-out among them) and at the end, then searched
//! raw (every file) and value by value (every column of the 8 tables and
//! sqlite_master, read through rusqlite on a copy with the WAL applied), with
//! every request and reply and the binary's whole stderr, for each needle in
//! every form of ruling (3) (the forms and the search are `e13s8/forms.rs`,
//! shared with larsal-ffi's part). Planted copies of a reply, a request, the
//! stderr and a snapshot file go through the same loop (ruling R2). The log
//! is LD-321's: only request lines, in the order sent, holding no token,
//! code, body or JSON value. The tables go under `$E13S8_PROOF/server` when
//! it is set.

mod common;
#[path = "e13s8/forms.rs"]
mod forms;

use common::{Device, Running, Scratch, block_on, recovery_seed, request, scratch};
use larsal_crypto::secret::SecretString;
use larsal_crypto::sign::P256TestKey;
use larsal_proto::account::{Recovered, RecoveryChallengeRequest, RecoverySignIn};
use larsal_proto::approval::{self, ApprovalClaim, ApprovalCreate, ApprovalStart};
use larsal_proto::messages::{AccountCreate, AccountCreated, Challenge, ChallengeRequest, Session};
use larsal_proto::routes::{Match, find};
use larsal_proto::signin;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use tokio::io::AsyncWriteExt;
use tokio_rustls::rustls::pki_types::CertificateDer;
use tokio_rustls::rustls::version;

struct Stop(std::process::Child);

impl Drop for Stop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The routes N's `Authorization: Approval` line goes on (ruling (2b)).
const APPROVAL_LINE_ROUTES: [&str; 5] = [
    "approval_claim",
    "approval_commit",
    "approval_reveal",
    "approval_get",
    "approval_delete",
];

/// Ruling (2b)'s allowed place of an approval code's SHA-256 in a request;
/// only the form the client sends (C1R2-07, `forms::sent_form_only`).
const BODY: &str = "its SHA-256 in POST /v1/approvals's body";

const TABLES: [&str; 8] = [
    "accounts",
    "devices",
    "challenges",
    "sessions",
    "vaults",
    "vault_versions",
    "keyparts",
    "approvals",
];

/// A searched place: its name, its bytes, its route, the span of its
/// approval line, where its body starts, its file or value, and whether it
/// is a planted copy (ruling R2).
struct Hay {
    place: String,
    bytes: Vec<u8>,
    route: &'static str,
    line: Option<(usize, usize)>,
    body: usize,
    what: String,
    planted: bool,
}

impl Hay {
    fn of(place: String, bytes: Vec<u8>, what: &str, planted: bool) -> Self {
        Self {
            place,
            bytes,
            route: "",
            line: None,
            body: 0,
            what: what.to_owned(),
            planted,
        }
    }
}

/// One request and the reply as read from the socket; or a planted copy.
struct Exchange {
    request: Vec<u8>,
    reply: Vec<u8>,
    planted: bool,
}

/// Every request this part sent, with the raw reply bytes read from the
/// socket (ruling R6), in order.
type Wire = Mutex<Vec<(Vec<u8>, Vec<u8>)>>;

/// What the run left: the checks' failures and the tables.
struct Proof {
    failures: BTreeMap<&'static str, Vec<String>>,
    dir: PathBuf,
}

impl Proof {
    fn fail(&mut self, check: &'static str, what: String) {
        self.failures.entry(check).or_default().push(what);
    }

    fn check(&self, name: &str) {
        let failed = self
            .failures
            .get(name)
            .cloned()
            .unwrap_or_else(|| vec![format!("the check {name} did not run")]);
        assert!(
            failed.is_empty(),
            "{name} ({}):\n{}",
            self.dir.display(),
            failed.join("\n")
        );
    }
}

/// Every column of every table and of sqlite_master of the store in
/// `snap`, through rusqlite on a copy in `scratch` (the WAL applied, never
/// `immutable=1`): (table, column, row, bytes).
fn values(snap: &Path, scratch: &Path) -> Vec<(String, String, usize, Vec<u8>)> {
    let _ = std::fs::remove_dir_all(scratch);
    std::fs::create_dir_all(scratch).unwrap();
    for name in ["store.sqlite", "store.sqlite-wal", "store.sqlite-shm"] {
        if snap.join(name).exists() {
            std::fs::copy(snap.join(name), scratch.join(name)).unwrap();
        }
    }
    let db = rusqlite::Connection::open(scratch.join("store.sqlite")).unwrap();
    let mut tables: Vec<String> = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    tables.push("sqlite_master".to_owned());
    let mut out = Vec::new();
    for t in tables {
        let mut q = db.prepare(&format!("SELECT * FROM \"{t}\"")).unwrap();
        let columns: Vec<String> = q.column_names().iter().map(|c| (*c).to_owned()).collect();
        let mut rows = q.query([]).unwrap();
        let mut n = 0;
        while let Some(row) = rows.next().unwrap() {
            for (i, c) in columns.iter().enumerate() {
                use rusqlite::types::ValueRef;
                let bytes = match row.get_ref(i).unwrap() {
                    ValueRef::Null => Vec::new(),
                    ValueRef::Integer(v) => v.to_string().into_bytes(),
                    ValueRef::Real(v) => v.to_string().into_bytes(),
                    ValueRef::Text(b) | ValueRef::Blob(b) => b.to_vec(),
                };
                out.push((t.clone(), c.clone(), n, bytes));
            }
            n += 1;
        }
    }
    out
}

/// One request on its own TLS connection (as common's `exchange` sends it);
/// the reply kept whole, as read from the socket (ruling R6).
async fn ex(s: &Running, wire: &Wire, request: &[u8]) -> common::Reply {
    let mut stream = common::tls(s, &version::TLS13).await;
    stream.write_all(request).await.unwrap();
    stream.flush().await.unwrap();
    let raw = common::read_all(&mut stream).await;
    wire.lock().unwrap().push((request.to_vec(), raw.clone()));
    common::Reply::parse(&raw)
}

/// A challenge, then a sign-in signed over the server's origin: the
/// `Authorization` line of the session.
async fn sign_in(s: &Running, wire: &Wire, d: &Device) -> String {
    let body = ChallengeRequest { device_id: d.id }.to_json();
    let r = ex(s, wire, &request("POST", "/v1/signin/challenge", "", &body)).await;
    assert_eq!(r.status, 200, "{r:?}");
    let c = Challenge::read(&r.body).unwrap();
    let record = common::signed(d, &common::origin(s), &c.nonce);
    let r = ex(
        s,
        wire,
        &request("POST", "/v1/signin", "", &record.to_json()),
    )
    .await;
    assert_eq!(r.status, 200, "{r:?}");
    common::bearer(&Session::read(&r.body).unwrap())
}

/// The bytes of a reply as the search reads them: as read from the socket.
fn reply_bytes(raw: &[u8]) -> Vec<u8> {
    raw.to_vec()
}

/// The run and its search, once for this test program.
fn the_proof() -> &'static Proof {
    static PROOF: OnceLock<Proof> = OnceLock::new();
    PROOF.get_or_init(make)
}

fn make() -> Proof {
    let dir = std::env::var_os("E13S8_PROOF")
        .filter(|p| !p.is_empty())
        .map_or_else(
            || std::env::temp_dir().join(format!("e13s8-proof-{}", std::process::id())),
            PathBuf::from,
        )
        .join("server");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut p = Proof {
        failures: [
            "routes", "log", "needles", "tables", "planted", "replies", "r7",
        ]
        .into_iter()
        .map(|c| (c, Vec::new()))
        .collect(),
        dir: dir.clone(),
    };
    let snaps = dir.join("snap");
    let port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let data: Scratch = scratch();
    let data_dir = data.0.clone();
    let mut server = Stop(
        Command::new(env!("CARGO_BIN_EXE_larsal-server"))
            .arg("--data")
            .arg(&data.0)
            .arg("--port")
            .arg(port.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut out = std::io::BufReader::new(server.0.stdout.take().unwrap());
    let mut first = String::new();
    std::io::BufRead::read_line(&mut out, &mut first).unwrap();
    assert!(first.starts_with("Larsal sync server (demo)"), "{first}");
    let mut err = server.0.stderr.take().unwrap();
    let der = std::fs::read(data.0.join("tls").join("cert.der")).unwrap();
    let mut s = Running {
        addr: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        cert: CertificateDer::from(der.clone()),
        data,
        seams: None,
        auth: String::new(),
        sent: std::sync::Arc::default(),
    };
    let wire: Wire = Mutex::default();
    let mut labels: Vec<String> = Vec::new();
    let mut snap = |label: &str| {
        let name = format!("{:02}-{label}", labels.len());
        forms::snapshot(&data_dir, &snaps.join(&name));
        labels.push(name);
    };
    let hex8 = || forms::hex(larsal_crypto::random::bytes(4).unwrap().expose());
    let code = larsal_crypto::random::bytes(approval::CODE_BYTES).unwrap();
    // LD-321 T20's path words: a path no route has is logged by its route
    // name only.
    let words = format!("/v1/e13s8-secret-path-words-{}", hex8());
    // Ruling R7: the account password the blob is sealed under.
    let password = format!("server-part-account-password-{}", hex8());
    let (keys, d1, d2, k_wrap) = block_on(async {
        snap("start");
        let r = ex(&s, &wire, &request("GET", "/v1/health", "", b"")).await;
        assert_eq!(r.status, 200);
        let r = ex(&s, &wire, &request("GET", &words, "", b"")).await;
        assert_eq!(r.status, 404, "{r:?}");
        // Sign-up (POST /v1/accounts).
        let key = P256TestKey::new().unwrap();
        let record = AccountCreate {
            device_public_key: key.public().try_into().unwrap(),
            device_name: "Mac".to_owned(),
        };
        let r = ex(
            &s,
            &wire,
            &request("POST", "/v1/accounts", "", &record.to_json()),
        )
        .await;
        assert_eq!(r.status, 201, "{r:?}");
        let made = AccountCreated::read(&r.body).unwrap();
        let d1 = Device {
            key,
            id: made.device_id,
            account: made.account_id,
        };
        snap("sign-up");
        // The account keys with a real blob (SYN-06.4, as larsal-sync's
        // make_blob seals it), then sign-out of that session.
        let auth = sign_in(&s, &wire, &d1).await;
        let (keys, mut record) = common::account_keys(&d1.account);
        let mut salt = [0u8; 32];
        larsal_crypto::random::fill(&mut salt).unwrap();
        let account = *d1.account.as_bytes();
        let k_wrap = larsal_crypto::wrap::account_key(
            &SecretString::new(password.clone()),
            &salt,
            keys.account_secret(),
            &account,
        )
        .unwrap();
        let version = 1u16.to_be_bytes();
        let aad =
            larsal_crypto::sign::field_list(&[b"sync-account-blob-v1", &account, &version, &salt])
                .unwrap();
        let sealed =
            larsal_crypto::wrap::seal(&k_wrap, &aad, keys.blob_plaintext().expose()).unwrap();
        record.blob = [&version[..], &salt, &sealed].concat();
        let pre = format!("{auth}If-None-Match: *\r\n");
        let r = ex(
            &s,
            &wire,
            &request("PUT", "/v1/account/keys", &pre, &record.to_json()),
        )
        .await;
        assert_eq!(r.status, 201, "{r:?}");
        let r = ex(&s, &wire, &request("POST", "/v1/signout", &auth, b"")).await;
        assert_eq!(r.status, 204, "{r:?}");
        snap("keys");
        // A recovery sign-in (SYN-06.12) adds the device revoked below.
        let key2 = P256TestKey::new().unwrap();
        let public2: [u8; 65] = key2.public().try_into().unwrap();
        let ask = RecoveryChallengeRequest {
            account_id: d1.account,
        }
        .to_json();
        let r = ex(
            &s,
            &wire,
            &request("POST", "/v1/recovery/challenge", "", &ask),
        )
        .await;
        assert_eq!(r.status, 200, "{r:?}");
        let nonce = Challenge::read(&r.body).unwrap().nonce;
        snap("recovery-challenge");
        let seed = recovery_seed(&keys, &d1.account);
        let origin = signin::origin("127.0.0.1", port);
        let message = signin::recovery_message(&origin, &nonce, &d1.account, &public2).unwrap();
        let record = RecoverySignIn {
            account_id: d1.account,
            nonce,
            device_public_key: public2,
            device_name: "Mac".to_owned(),
            signature: larsal_crypto::sign::ed25519_sign(&seed, &message).unwrap(),
        };
        let r = ex(
            &s,
            &wire,
            &request("POST", "/v1/recovery/signin", "", &record.to_json()),
        )
        .await;
        assert_eq!(r.status, 200, "{r:?}");
        let d2 = Recovered::read(&r.body).unwrap().device_id;
        snap("recovery-sign-in");
        s.auth = sign_in(&s, &wire, &d1).await;
        snap("signed-in");
        // An approval made, claimed and ended (SYN-06.11's first steps).
        let start = ApprovalCreate {
            code_hash: approval::code_hash(&code).unwrap(),
        };
        let r = ex(
            &s,
            &wire,
            &request("POST", "/v1/approvals", &s.auth, &start.to_json()),
        )
        .await;
        assert_eq!(r.status, 201, "{r:?}");
        let id = ApprovalStart::read(&r.body).unwrap().approval_id;
        snap("approval-created");
        let claim = ApprovalClaim {
            device_public_key: P256TestKey::new().unwrap().public().try_into().unwrap(),
            device_name: "New Mac".to_owned(),
        };
        let line = common::approval_line(&code);
        let r = ex(
            &s,
            &wire,
            &request("POST", "/v1/approvals/claim", &line, &claim.to_json()),
        )
        .await;
        assert_eq!(r.status, 201, "{r:?}");
        snap("approval-claimed");
        let path = format!("/v1/approvals/{id}");
        let r = ex(&s, &wire, &request("GET", &path, &line, b"")).await;
        assert_eq!(r.status, 200, "{r:?}");
        let r = ex(&s, &wire, &request("DELETE", &path, &s.auth, b"")).await;
        assert_eq!(r.status, 204, "{r:?}");
        snap("approval-ended");
        // Revoke and sign-out.
        let r = ex(
            &s,
            &wire,
            &request("DELETE", &format!("/v1/devices/{d2}"), &s.auth, b""),
        )
        .await;
        assert_eq!(r.status, 204, "{r:?}");
        snap("revoke");
        let r = ex(&s, &wire, &request("POST", "/v1/signout", &s.auth, b"")).await;
        assert_eq!(r.status, 204, "{r:?}");
        snap("sign-out");
        (keys, d1, d2, k_wrap)
    });
    drop(server);
    snap("end");
    let mut log = Vec::new();
    std::io::Read::read_to_end(&mut err, &mut log).unwrap();
    std::fs::write(dir.join("server-stderr.txt"), &log).unwrap();
    let sent = wire.into_inner().unwrap();

    // The Recovery Kit this account's sign-up would show (larsal-sync's
    // Kit::text, written here: the server's tests name no client crate).
    let pin = larsal_crypto::hash::sha256(&[&der]);
    let printed: Vec<String> = pin
        .expose()
        .chunks(4)
        .map(|c| c.iter().map(|b| format!("{b:02X}")).collect())
        .collect();
    let mut grouped = String::new();
    larsal_proto::base32::push(&mut grouped, keys.account_secret().expose(), true);
    let kit = format!(
        "Larsal Recovery Kit\nFormat: 1\nServer: https://127.0.0.1:{port}\nFingerprint: {}\nAccount: {}\nSecret: {grouped}\n",
        printed.join(" "),
        forms::hex(d1.account.as_bytes())
    );

    // The needles (ruling (2)): this part's secrets, (name, text, code,
    // value); ruling R7 adds the account password, the kit and the path
    // words.
    let identity = keys.identity_private_key().expose().to_vec();
    let bin = |n: &'static str, v: &[u8]| (n, false, false, v.to_vec());
    let text = |n: &'static str, v: &str| (n, true, false, v.as_bytes().to_vec());
    let needles: Vec<(&str, bool, bool, Vec<u8>)> = vec![
        bin("S_acct", keys.account_secret().expose()),
        bin("the identity private key", &identity),
        bin("its ML-DSA seed", &identity[..32]),
        bin("its Ed25519 seed", &identity[32..]),
        bin("the X-Wing receiving seed", keys.kem_seed().expose()),
        bin("the blob's plaintext", keys.blob_plaintext().expose()),
        bin(
            "seed_R, the recovery seed",
            recovery_seed(&keys, &d1.account).expose(),
        ),
        bin("K_wrap", k_wrap.expose()),
        ("the approval code", false, true, code.expose().to_vec()),
        text(
            "the approval code as shown",
            approval::code_shown(&code).expose(),
        ),
        text("the account password", &password),
        text("the Recovery Kit's whole text", &kit),
        text("the kit's Secret line", &format!("Secret: {grouped}")),
        text("S_acct in base32, grouped", &grouped),
        text(
            "S_acct in base32, grouped, lower case",
            &grouped.to_lowercase(),
        ),
        text("S_acct in base32, flat", &grouped.replace('-', "")),
        text(
            "S_acct in base32, flat, lower case",
            &grouped.replace('-', "").to_lowercase(),
        ),
        text("the path words", &words),
        // Ruling R2's controls: found where planted, nowhere else.
        text(
            "the planted control",
            &format!("control-{}{}", hex8(), hex8()),
        ),
        text("the literal control", forms::LITERAL_CONTROL),
    ];
    let control = needles.len() - 2;
    let literal = needles.len() - 1;
    let mut list = Vec::new();
    for (i, (_, text, _, value)) in needles.iter().enumerate() {
        for (form, bytes) in forms::all_forms(value, *text) {
            if bytes.len() >= 6 {
                list.push(forms::Needle {
                    secret: i,
                    form,
                    bytes,
                });
            }
        }
    }
    let raw: Vec<forms::Needle> = list
        .iter()
        .filter(|n| n.form == "raw" || n.form == "sha256:raw")
        .cloned()
        .collect();
    let (all, raw) = (forms::Index::new(list), forms::Index::new(raw));

    // The exchanges: every one sent, then ruling R2's planted copy, a request
    // with the planted forms in a header and its body (and the account
    // password, ruling R7) and a reply with them in its reason phrase (ruling
    // R6: the rebuilt reply drops it).
    let mut planted = forms::planted(&needles[control].3);
    planted.extend_from_slice(&forms::literal_planted().0);
    let mut exchanges: Vec<Exchange> = sent
        .iter()
        .map(|(q, a)| Exchange {
            request: q.clone(),
            reply: a.clone(),
            planted: false,
        })
        .collect();
    {
        let (q, _) = &sent[2];
        let end = q.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let mut request = q[..end + 2].to_vec();
        request.extend_from_slice(b"X-Planted: ");
        request.extend_from_slice(&planted);
        request.extend_from_slice(b"\r\n\r\n");
        request.extend_from_slice(&q[end + 4..]);
        request.extend_from_slice(&planted);
        request.extend_from_slice(password.as_bytes());
        let (_, a) = &sent[0];
        let eol = a.windows(2).position(|w| w == b"\r\n").unwrap();
        let mut reply = a[..eol].to_vec();
        reply.push(b' ');
        reply.extend_from_slice(&planted);
        reply.extend_from_slice(&a[eol..]);
        exchanges.push(Exchange {
            request,
            reply,
            planted: true,
        });
    }

    // The places.
    let mut hays: Vec<Hay> = Vec::new();
    let mut names = Vec::new();
    let mut t = String::from("exchange\tmethod\troute\tstatus\treply bytes\treply SHA-256\n");
    for (i, x) in exchanges.iter().enumerate() {
        let q = &x.request;
        let head_end = q
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map_or(q.len(), |p| p + 4);
        let first =
            String::from_utf8_lossy(&q[..q.iter().position(|&b| b == b'\r').unwrap()]).into_owned();
        let mut w = first.split(' ');
        let (method, path) = (w.next().unwrap().to_owned(), w.next().unwrap().to_owned());
        let route = forms::route_name(&method, &path);
        let found = match find(&method, path.split('?').next().unwrap()) {
            Match::Route(r) => r.name(),
            Match::NotFound => "not_found",
            Match::MethodNotAllowed(_) => "method_not_allowed",
        };
        if found != route {
            p.fail(
                "routes",
                format!("{method} {path}: routes.rs finds {found}, the harness {route}"),
            );
        }
        let tag = if x.planted { "(planted) " } else { "" };
        if !x.planted {
            names.push((method.clone(), route));
            let _ = writeln!(
                t,
                "{i:02}\t{method}\t{route}\t{}\t{}\t{}",
                String::from_utf8_lossy(x.reply.get(9..12).unwrap_or(b"")),
                x.reply.len(),
                forms::hex(larsal_crypto::hash::sha256(&[&x.reply]).expose())
            );
        }
        let lower = q[..head_end].to_ascii_lowercase();
        let line = lower
            .windows(24)
            .position(|w| w == b"authorization: approval ")
            .map(|at| {
                let end = lower[at..]
                    .windows(2)
                    .position(|w| w == b"\r\n")
                    .map_or(head_end, |e| at + e);
                (at, end)
            });
        hays.push(Hay {
            place: format!("request {tag}{i:02} {method} {route}"),
            bytes: q.clone(),
            route,
            line,
            body: head_end,
            what: String::new(),
            planted: x.planted,
        });
        hays.push(Hay::of(
            format!("reply {tag}{i:02} {method} {route}"),
            reply_bytes(&x.reply),
            "",
            x.planted,
        ));
    }
    std::fs::write(dir.join("replies.tsv"), t).unwrap();
    hays.push(Hay::of(
        "the binary's stderr (its log)".to_owned(),
        log.clone(),
        "",
        false,
    ));
    let mut planted_log = log.clone();
    planted_log.extend_from_slice(b"larsal-server: ");
    planted_log.extend_from_slice(&planted);
    planted_log.push(b'\n');
    hays.push(Hay::of(
        "the binary's stderr (a planted copy, one line more)".to_owned(),
        planted_log,
        "",
        true,
    ));
    let mut rows: BTreeMap<String, Vec<String>> = TABLES
        .iter()
        .map(|t| ((*t).to_owned(), Vec::new()))
        .collect();
    for label in &labels {
        let d = snaps.join(label);
        for (path, bytes) in forms::files(&d) {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let rel = path.strip_prefix(&d).unwrap().display().to_string();
            if label == labels.last().unwrap() && name == "store.sqlite" {
                let mut copy = bytes.clone();
                copy.extend_from_slice(&planted);
                hays.push(Hay::of(
                    format!("snapshot (a planted copy) {label}: {rel}"),
                    copy,
                    "file store.sqlite",
                    true,
                ));
            }
            hays.push(Hay::of(
                format!("snapshot {label}: {rel}"),
                bytes,
                &format!("file {name}"),
                false,
            ));
        }
        let mut held: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
        for (t, c, row, bytes) in values(&d, &dir.join("values")) {
            held.entry(t.clone()).or_default().insert(row);
            hays.push(Hay::of(
                format!("snapshot {label}: value {t}.{c} row {row}"),
                bytes,
                &format!("value {t}.{c}"),
                false,
            ));
        }
        for (t, r) in held {
            if let Some(l) = rows.get_mut(&t) {
                l.push(format!("{label} ({})", r.len()));
            }
        }
    }
    let mut t = String::from("table\tsnapshots holding rows (rows)\n");
    for (table, l) in &rows {
        let _ = writeln!(t, "{table}\t{}", l.join(", "));
    }
    std::fs::write(dir.join("tables.tsv"), t).unwrap();
    for table in ["accounts", "devices", "challenges", "sessions", "approvals"] {
        if rows[table].is_empty() {
            p.fail("tables", format!("{table} holds rows in no snapshot"));
        }
    }

    // The search, with ruling (2b)'s allowed places of the code and the path
    // words' one allowed place: the request line that sends them (LD-321
    // T20's probe).
    let allowed = |name: &str, code: bool, form: &str, hay: &Hay, at: usize, len: usize| {
        if name == "the path words" {
            let eol = hay.bytes.windows(2).position(|w| w == b"\r\n").unwrap_or(0);
            return (hay.route == "not_found" && hay.body > 0 && at + len <= eol)
                .then_some("its own request line (LD-321 T20's probe)");
        }
        if !code {
            return None;
        }
        let hash = form.starts_with("sha256:");
        if let Some((a, b)) = hay.line
            && !hash
            && at >= a
            && at + len <= b
            && APPROVAL_LINE_ROUTES.contains(&hay.route)
        {
            return Some("N's Authorization: Approval line");
        }
        if hash && hay.route == "approvals" && at >= hay.body {
            return Some(BODY);
        }
        if form == "sha256:raw"
            && (hay.what == "file store.sqlite" || hay.what == "file store.sqlite-wal")
        {
            return Some("its SHA-256 in store.sqlite / store.sqlite-wal");
        }
        (form == "sha256:raw" && hay.what == "value approvals.code_hash")
            .then_some("its SHA-256 in approvals.code_hash")
    };
    // (needle, form, hay, at, allowed place)
    let mut hits: Vec<(usize, String, usize, usize, Option<&'static str>)> = Vec::new();
    let mut bytes = 0;
    for (h, hay) in hays.iter().enumerate() {
        bytes += hay.bytes.len();
        let first = hits.len();
        let mut lens = Vec::new();
        let mut hit = |index: &forms::Index, i: usize, at: usize, len: usize, run: bool| {
            let n = &index.needles[i];
            let (name, _, code, _) = &needles[n.secret];
            let form = if run {
                format!("{} (decoded run)", n.form)
            } else {
                n.form.clone()
            };
            let a = allowed(name, *code, &n.form, hay, at, len);
            hits.push((n.secret, form, h, at, a));
            lens.push(len);
        };
        all.search(&hay.bytes, |i, at| {
            hit(&all, i, at, all.needles[i].bytes.len(), false);
        });
        for (start, end, decoded) in forms::runs(&hay.bytes) {
            raw.search(&decoded, |i, _| hit(&raw, i, start, end - start, true));
        }
        // C1R2-07: in the approvals body, only the form the client sends.
        let body: Vec<(usize, &str, usize, usize)> = hits[first..]
            .iter()
            .zip(&lens)
            .filter(|(x, _)| x.4 == Some(BODY))
            .map(|(x, len)| (x.0, x.1.as_str(), x.3, x.3 + len))
            .collect();
        let keep = forms::sent_form_only(&body);
        for (x, keep) in hits[first..]
            .iter_mut()
            .filter(|x| x.4 == Some(BODY))
            .zip(keep)
        {
            if !keep {
                x.4 = None;
            }
        }
    }
    let mut outside = 0;
    let mut inside: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for (n, form, h, _, a) in hits.iter().filter(|x| !hays[x.2].planted) {
        let name = needles[*n].0;
        match a {
            Some(a) => *inside.entry((name, *a)).or_default() += 1,
            None => {
                outside += 1;
                p.fail("needles", format!("{name} as {form} in {}", hays[*h].place));
            }
        }
    }
    for place in [
        "N's Authorization: Approval line",
        "its SHA-256 in POST /v1/approvals's body",
        "its SHA-256 in approvals.code_hash",
        "its SHA-256 in store.sqlite / store.sqlite-wal",
    ] {
        if !inside.keys().any(|(_, a)| *a == place) {
            p.fail(
                "needles",
                format!("the code never seen in its allowed place: {place}"),
            );
        }
    }
    let mut t = String::from("needle\tallowed place\tcount\n");
    for ((n, a), c) in &inside {
        let _ = writeln!(t, "{n}\t{a}\t{c}");
    }
    std::fs::write(dir.join("allowed.tsv"), t).unwrap();
    let mut t = String::from(
        "kind\tneedle\tbytes\tforms searched\tfound outside allowed places\tfound in allowed places\n",
    );
    for (i, (name, text, code, value)) in needles.iter().enumerate() {
        let own = |allowed: bool| {
            hits.iter()
                .filter(|x| x.0 == i && !hays[x.2].planted && x.4.is_some() == allowed)
                .count()
        };
        let _ = writeln!(
            t,
            "{}\t{name}\t{}\t{}\t{}\t{}",
            if *code {
                "code"
            } else if *text {
                "text"
            } else {
                "bin"
            },
            value.len(),
            all.needles.iter().filter(|n| n.secret == i).count(),
            own(false),
            own(true)
        );
    }
    std::fs::write(dir.join("needles.tsv"), t).unwrap();

    // Ruling R2: every form of the planted control in every planted place,
    // the literal control's at its place; neither in the run's own bytes.
    let mut required = forms::form_names(true);
    required.extend(
        forms::form_names(false)
            .into_iter()
            .map(|f| format!("sha256:{f}")),
    );
    let (block, offsets) = forms::literal_planted();
    let mut t = String::from(
        "form\tplanted place\tplanted control hits\tliteral control found at its place\n",
    );
    for (h, hay) in hays.iter().enumerate().filter(|(_, x)| x.planted) {
        let base = hay
            .bytes
            .windows(block.len())
            .position(|w| w == block.as_slice());
        for f in &required {
            let n = hits
                .iter()
                .filter(|x| x.0 == control && x.2 == h && x.1 == *f)
                .count();
            let lit = base.is_some_and(|b| {
                hits.iter().any(|x| {
                    x.0 == literal
                        && x.2 == h
                        && x.1 == *f
                        && offsets.iter().any(|(m, o)| m == f && b + o == x.3)
                })
            });
            let _ = writeln!(
                t,
                "{f}\t{}\t{n}\t{}",
                hay.place,
                if lit { "yes" } else { "no" }
            );
            let checks: &[&'static str] = if hay.place.starts_with("reply") {
                &["planted", "replies"]
            } else {
                &["planted"]
            };
            for check in checks {
                if n == 0 {
                    p.fail(check, format!("{}: the form {f} not found", hay.place));
                }
                if !lit {
                    p.fail(
                        check,
                        format!("{}: the literal form {f} not found at its place", hay.place),
                    );
                }
            }
        }
    }
    std::fs::write(dir.join("planted.tsv"), t).unwrap();
    let planted_places = hays.iter().filter(|x| x.planted).count();
    if planted_places != 4 {
        p.fail(
            "planted",
            format!("{planted_places} planted places, not 4 (a request, a reply, the stderr, a snapshot file)"),
        );
    }
    for (n, what) in [
        (control, "the planted control"),
        (literal, "the literal control"),
    ] {
        for x in hits.iter().filter(|x| x.0 == n && !hays[x.2].planted) {
            p.fail(
                "planted",
                format!("{what} as {} in {}", x.1, hays[x.2].place),
            );
        }
    }
    // Ruling R6: one reply place a reply, each as read from the socket.
    let replies = hays
        .iter()
        .filter(|x| !x.planted && x.place.starts_with("reply"))
        .count();
    if replies != sent.len() {
        p.fail(
            "replies",
            format!("{replies} replies searched, {} read", sent.len()),
        );
    }
    // Ruling R7: the three needles listed, and the account password planted
    // into the planted request found there.
    let listed = std::fs::read_to_string(dir.join("needles.tsv")).unwrap();
    for name in [
        "the account password",
        "the Recovery Kit's whole text",
        "the path words",
    ] {
        if !listed.lines().any(|l| l.split('\t').nth(1) == Some(name)) {
            p.fail("r7", format!("needles.tsv lists no {name}"));
        }
    }
    let pw = needles
        .iter()
        .position(|n| n.0 == "the account password")
        .unwrap();
    if !hits
        .iter()
        .any(|x| x.0 == pw && hays[x.2].planted && hays[x.2].place.starts_with("request"))
    {
        p.fail(
            "r7",
            "the account password planted into the planted request: not found".to_owned(),
        );
    }

    // The log (LD-321 (4), ruling (3)).
    let text = String::from_utf8_lossy(&log).into_owned();
    let lines: Vec<&str> = text.lines().collect();
    let mut logged = Vec::new();
    for l in &lines {
        if forms::is_request_line(l) {
            let w: Vec<&str> = l.split(' ').collect();
            logged.push((w[1].to_owned(), w[2].to_owned()));
        } else if !forms::is_other_server_line(l) {
            p.fail(
                "log",
                format!("not a request, sweep or route-failed line: {l}"),
            );
        }
    }
    let recorded: Vec<(String, String)> = names
        .iter()
        .map(|(m, r)| (m.clone(), (*r).to_owned()))
        .collect();
    if logged != recorded {
        p.fail("log", format!("recorded {recorded:?}\nlogged {logged:?}"));
    }
    let mut secrets: Vec<Vec<u8>> = vec![
        b"Authorization".to_vec(),
        b"Bearer".to_vec(),
        words.as_bytes().to_vec(),
        words.trim_start_matches("/v1/").as_bytes().to_vec(),
    ];
    for (q, a) in &sent {
        let reply = common::Reply::parse(a);
        let end = q.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let (head, body) = (&q[..end], &q[end + 4..]);
        for line in String::from_utf8_lossy(head).split("\r\n") {
            for prefix in ["Authorization: Bearer ", "Authorization: Approval "] {
                if let Some(v) = line.strip_prefix(prefix) {
                    secrets.push(v.as_bytes().to_vec());
                }
            }
        }
        let reply_body: &[u8] = if reply.body.starts_with(b"{\"error\":") {
            b""
        } else {
            &reply.body
        };
        for b in [body, reply_body] {
            if b.len() >= 6 {
                secrets.push(b.to_vec());
            }
            for v in String::from_utf8_lossy(b).split('"').skip(1).step_by(2) {
                if v.len() >= 8 && !v.contains(':') {
                    secrets.push(v.as_bytes().to_vec());
                }
            }
        }
    }
    for secret in &secrets {
        if log.windows(secret.len()).any(|w| w == secret.as_slice()) {
            p.fail(
                "log",
                format!("the log holds {:?}", String::from_utf8_lossy(secret)),
            );
        }
    }

    // The routes of this part.
    let mut t = String::from("route\tin the recording\tin the log\n");
    for route in forms::ROUTES {
        let r = names.iter().filter(|(_, n)| *n == route).count();
        let l = logged.iter().filter(|(_, n)| n == route).count();
        let _ = writeln!(t, "{route}\t{r}\t{l}");
    }
    std::fs::write(dir.join("routes.tsv"), t).unwrap();
    for route in [
        "health",
        "accounts",
        "challenge",
        "signin",
        "signout",
        "keys_put",
        "recovery_challenge",
        "recovery_signin",
        "approvals",
        "approval_claim",
        "approval_get",
        "approval_delete",
        "device_delete",
    ] {
        let r = names.iter().filter(|(_, n)| *n == route).count();
        let l = logged.iter().filter(|(_, n)| n == route).count();
        if r == 0 || l == 0 {
            p.fail("routes", format!("{route}: {r} recorded, {l} logged"));
        }
    }
    let summary = format!(
        "server part: {} requests, {} log lines, {} snapshots, {} places of the hay list ({} the run's own, {planted_places} planted), {bytes} bytes, {} needles in {} forms, {outside} hits outside allowed places, {} in allowed places; d1 {}, d2 {} revoked\n",
        sent.len(),
        lines.len(),
        labels.len(),
        hays.len(),
        hays.len() - planted_places,
        needles.len(),
        all.needles.len(),
        inside.values().sum::<usize>(),
        d1.id,
        d2,
    );
    std::fs::write(dir.join("summary.txt"), &summary).unwrap();
    println!("{summary}");
    p
}

/// Ruling (1): revoke and sign-out reached, with the other routes of this
/// part, in the recording and in the log; the harness's route names are
/// routes.rs `find`'s.
#[test]
fn e13s8_ld340_r1_syn01_13_revoke_and_sign_out_reached_and_logged() {
    the_proof().check("routes");
}

/// Ruling (3), LD-321 (4): the log is the request lines, in order, holding
/// no token, code, body or JSON value.
#[test]
fn e13s8_ld340_ld321_the_log_is_request_lines_with_no_secret() {
    the_proof().check("log");
}

/// Rulings (2), (2b), (3), AT-L08, SV-01: after revoke and sign-out, no
/// needle in any form outside its allowed places, in any snapshot (raw and
/// value by value), request, reply or the log.
#[test]
fn e13s8_ld340_at_l08_sv01_revoke_and_sign_out_leave_no_secret() {
    the_proof().check("needles");
}

/// Ruling (3): the tables of this part's snapshots held rows.
#[test]
fn e13s8_ld340_r3_server_part_tables_hold_rows() {
    the_proof().check("tables");
}

/// C1-02, ruling R2: a planted request, reply, stderr and snapshot file go
/// through this part's one search loop; every form of the planted control is
/// found in each, the literal control's at its place, neither in the run's
/// own bytes.
#[test]
fn e13s8_c1_02_r2_server_part_planted_control_found_through_the_main_search() {
    the_proof().check("planted");
}

/// C1-06, ruling R6: the replies are searched as read from the socket
/// (replies.tsv: each one's length and SHA-256); the planted reply's forms,
/// in its reason phrase, are found.
#[test]
fn e13s8_c1_06_r6_server_part_replies_searched_as_read_from_the_socket() {
    the_proof().check("replies");
}

/// C1-07, ruling R7: needles.tsv lists the account password, the Recovery
/// Kit's text and the path words; the account password planted into the
/// planted request is found there.
#[test]
fn e13s8_c1_07_r7_server_part_needles_list_password_kit_and_path_words() {
    the_proof().check("r7");
}

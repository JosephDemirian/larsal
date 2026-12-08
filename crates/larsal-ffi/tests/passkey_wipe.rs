//! E7-S5, lead ruling (3): what a passkey create and a passkey get leave in
//! the blocks Rust frees, for each algorithm, sent as the browser sends
//! them: hello, the proof of the identification key, and the boxed
//! requests, through larsal-browser's bridge (`Bridge::shared` over
//! `VaultSide`), the verify panel answered with the vault's password, which
//! Rust checks against a real reference header (APP-06.31, rich-v4's).
//! Two probes, as in larsal-crypto's `rsa_wipe`: one outside the zeroing
//! allocator the Mac app installs (LD-133: larsal-ffi `lib.rs`) shows what
//! a value leaves in the blocks it frees (its own wipe); one inside it
//! shows what reaches the system (all wiped). No freed memory is read.
//! larsal-crypto's own `passkey_wipe` covers sign.rs's calls alone.
//!
//! This program does not link larsal-ffi's `lib.rs` objects into its
//! allocator (a program has one global allocator, and the probes are it);
//! the bridge's own test client lives in larsal-ffi's unit tests, under
//! `lib.rs`'s allocator, so the client here is the same wire, written out.
//!
//! The create's key pair and credential id come from INT-04's test-only
//! key hook (larsal-crypto `passkey_hook`), so the needles are known before
//! the key is made. The get signs T56's message (request A1, entry P1), so
//! the ECDSA nonce is T56's.
//!
//! Needles (8 bytes each: the first 8 big-endian bytes, the last 8, and the
//! last 8 reversed, the low limb in little-endian order): K1's ES256 scalar,
//! T56's ECDSA nonce, K2's Ed25519 seed, the RS256 demo key's d, p, q, dp,
//! dq and qinv, and the panel's password. Inside the zeroing allocator
//! every count is zero (asserted); outside it, the RS256 counts are
//! recorded only (the rsa crate's own values, LD-708, F-742), and the
//! others are asserted zero. A control needle that no value holds reads
//! zero in three runs (asserted): the probe wipes its own copy of the
//! needle after each search, so a value built later in those stack bytes
//! (a `Hasher` box, `rsa_wipe`'s note) carries none into the heap. Demo
//! data only.

use larsal_browser::{
    Answer, Bridge, Changed, OpenVault, Options, Prompts, Question, Route, SharedHandler, Typed,
    VaultSide, Vaults, Verified,
};
use larsal_crypto::base64::{self, Form};
use larsal_crypto::bridge::{self, Secret};
use larsal_crypto::kdf::{Host, SpeedRecord};
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_crypto::sign::passkey_hook::{self, Hook};
use larsal_format::keys::Credentials;
use larsal_format::limits::Limits;
use larsal_format::payload::{check_reference, reference};
use larsal_model::json::{self, Map, Value};
use larsal_model::{CustomDataItem, Entry, Field, Group, Time, Uuid, Vault};
use larsal_platform::memory::{Probe, Seen, Zeroing, set_needle};
use std::alloc::System;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static BEFORE: Seen = Seen::new();
static AFTER: Seen = Seen::new();

#[global_allocator]
static ALLOC: Probe<Zeroing<Probe<System>>> = Probe(Zeroing(Probe(System, &AFTER)), &BEFORE);

const K1: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFO0mBiERh5J1d0+Z\nGtQqZRub8OxZ2f2ES/PiR8GdzBmhRANCAAS6B148QyqG2wZnYQS6trlr6Z5GLMH8\nQrizCy9u7t9LQw48eo88I5vZRshTQUzcJGCcuQ5FKOfhfj447uQxVgK7\n-----END PRIVATE KEY-----\n";
const K2: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJz4DANKB5wE/aun9YNvMxcb01J08p7XHSBBA11G5GlI\n-----END PRIVATE KEY-----\n";
const K1_SCALAR: &str = "14ED26062111879275774F991AD42A651B9BF0EC59D9FD844BF3E247C19DCC19";
const K2_SEED: &str = "9CF80C034A079C04FDABA7F5836F33171BD35274F29ED71D2041035D46E46948";
/// T56's RFC 6979 nonce (proof/independent/rfc6979_p256.out).
const T56_NONCE: &str = "B0E6C43BA506A52CE28A6F603FFDE31DDBFD92B653399901CD1FB88D819FC690";
/// A needle no value holds.
const CONTROL: [u8; 8] = *b"no-key:\xa5";
/// rich-v4's password (testdata/README).
const PASSWORD: &str = "demo-pass-5";
/// The credential id of P1 and of A1's allow list.
const C1: &str = "oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3uLm6u7y9vr8";
/// 2026-10-28T09:12:00Z.
const T: i64 = 1_793_178_720;
/// The association prefix, stored encoded (AGENTS.md rule 1).
const PREFIX: [u8; 13] = [
    0x4B, 0x50, 0x58, 0x43, 0x5F, 0x42, 0x52, 0x4F, 0x57, 0x53, 0x45, 0x52, 0x5F,
];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn wire(bytes: &[u8]) -> String {
    base64::encode(Form::Padded, bytes)
}

/// The three 8-byte needles of a big-endian value.
fn needles(name: &str, value: &[u8]) -> Vec<(String, [u8; 8])> {
    let first: [u8; 8] = value[..8].try_into().unwrap();
    let last: [u8; 8] = value[value.len() - 8..].try_into().unwrap();
    let mut low = last;
    low.reverse();
    vec![
        (format!("{name} first"), first),
        (format!("{name} last"), last),
        (format!("{name} low limb"), low),
    ]
}

/// Blocks freed while `f` runs that held `needle`: outside the zeroing
/// allocator (the value's own wipe), inside it (what the system gets), and
/// the size of the largest such block outside.
fn freed_with(needle: [u8; 8], f: impl FnOnce()) -> (usize, usize, usize) {
    set_needle(needle);
    BEFORE.reset();
    AFTER.reset();
    f();
    let seen = (
        BEFORE.with_needle.load(Relaxed),
        AFTER.with_needle.load(Relaxed),
        BEFORE.largest_with_needle.load(Relaxed),
    );
    set_needle([0; 8]);
    seen
}

/// A strict DER reader for the test's own use: the next element's tag and
/// content, and the rest.
fn element(der: &[u8]) -> (u8, &[u8], &[u8]) {
    let tag = der[0];
    let (len, at) = match der[1] {
        n if n < 0x80 => (usize::from(n), 2),
        0x81 => (usize::from(der[2]), 3),
        0x82 => (usize::from(der[2]) << 8 | usize::from(der[3]), 4),
        _ => panic!("length"),
    };
    (tag, &der[at..at + len], &der[at + len..])
}

/// The RS256 demo key's d, p, q, dp, dq and qinv, big-endian, without a
/// leading zero byte (PKCS#8 holding PKCS#1).
fn rsa_values(pem: &str) -> Vec<(&'static str, Vec<u8>)> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = base64::decode(Form::Padded, &body).unwrap();
    let (_, info, _) = element(&der);
    let (_, _, rest) = element(info); // version
    let (_, _, rest) = element(rest); // algorithm
    let (_, octets, _) = element(rest);
    let (_, pkcs1, _) = element(octets);
    let mut rest = pkcs1;
    let mut ints = Vec::new();
    while !rest.is_empty() {
        let (_, value, after) = element(rest);
        let value = if value.len() > 1 && value[0] == 0 {
            &value[1..]
        } else {
            value
        };
        ints.push(value.to_vec());
        rest = after;
    }
    // version, n, e, d, p, q, dp, dq, qinv
    ["d", "p", "q", "dp", "dq", "qinv"]
        .into_iter()
        .zip(ints.into_iter().skip(3))
        .collect()
}

fn host() -> Host {
    Host {
        physical_memory: 16 << 30,
        logical_processors: 8,
        argon2_record: None,
        aes_record: Some(SpeedRecord {
            count: 100_000_000,
            memory_kib: 0,
            lanes: 1,
            ms: 1000,
        }),
    }
}

/// INT-04's key hook: the create's key pair is `pem`, its credential id
/// fixed.
struct Fixed(String);

impl Hook for Fixed {
    fn make(&self) -> Option<String> {
        Some(self.0.clone())
    }
    fn credential_id(&self) -> Option<[u8; 32]> {
        Some([0xC5; 32])
    }
    fn sign(&self) {}
}

fn set(e: &mut Entry, name: &str, value: &str, protected: bool) {
    e.set_field(
        name.into(),
        Field {
            value: SecretString::new(value.into()),
            protected,
        },
    );
}

/// Vault V's P1 (INT-04's test cases) with `pem` as its key, and the
/// association of `id`.
fn vault(pem: &str, id: &[u8; 32]) -> Vault {
    let now = Time::from_unix(T - 86_400 * 30).unwrap();
    let mut root = Group::new(Uuid([0x80; 16]), "Root".into(), now);
    let mut p1 = Entry::new(Uuid([1; 16]), now);
    set(&mut p1, "Title", "Example (Passkey)", false);
    set(&mut p1, "UserName", "alice", false);
    set(&mut p1, "URL", "https://example.com", false);
    set(&mut p1, "KPEX_PASSKEY_RELYING_PARTY", "example.com", false);
    set(&mut p1, "KPEX_PASSKEY_USERNAME", "alice", false);
    set(&mut p1, "KPEX_PASSKEY_CREDENTIAL_ID", C1, true);
    set(&mut p1, "KPEX_PASSKEY_USER_HANDLE", "ZGVtby11c2VyLTE", true);
    set(&mut p1, "KPEX_PASSKEY_PRIVATE_KEY_PEM", pem, true);
    set(&mut p1, "KPEX_PASSKEY_FLAG_BE", "1", false);
    set(&mut p1, "KPEX_PASSKEY_FLAG_BS", "1", false);
    p1.set_tags(vec!["Passkey".into()]);
    root.entries.push(p1);
    let mut v = Vault::new(root, now);
    v.meta.name = "V".into();
    v.meta.custom_data.items.push(CustomDataItem {
        key: format!("{}demo", String::from_utf8(PREFIX.to_vec()).unwrap()),
        value: SecretString::new(wire(id)),
        last_modified: None,
        unknown: Vec::new(),
    });
    v
}

/// One shown, unlocked vault; the verify panel's password is checked
/// against rich-v4's reference header, as APP-06.31 checks it.
struct One {
    vault: Mutex<Vault>,
    start: Vec<u8>,
}

impl Vaults for One {
    fn list(&self) -> Vec<OpenVault> {
        vec![OpenVault {
            id: 1,
            name: "V".into(),
            shown: true,
            unlocked: true,
        }]
    }
    fn with(&self, _: u64, f: &mut dyn FnMut(&mut Vault, &str) -> Changed) -> bool {
        f(&mut self.vault.lock().unwrap(), "/tmp/demo");
        true
    }
    fn options(&self) -> Options {
        Options::default()
    }
    fn now(&self) -> Time {
        Time::from_unix(T).unwrap()
    }
    fn computer(&self) -> String {
        "Test Mac".into()
    }
    fn notify(&self, _: &str) {}
    fn lock(&self, _: u64) {}
    fn fetch_icon(&self, _: u64, _: Uuid) {}
    fn can_verify(&self, _: u64) -> bool {
        true
    }
    fn verify(&self, _: u64, password: &SecretString) -> Verified {
        let credentials = Credentials {
            password: Some(password),
            ..Default::default()
        };
        match check_reference(&self.start, &credentials, &mut host(), &Limits::DEFAULT) {
            Ok(()) => Verified::Match,
            Err(_) => Verified::Wrong,
        }
    }
}

/// The browser's side of the channel: hello, the proof, boxed requests.
struct Client {
    bridge: Bridge,
    sid: String,
    key: [u8; 32],
    app: [u8; 32],
    request: SecretBytes,
    reply: SecretBytes,
    nonce: u64,
}

impl Client {
    fn take(bridge: &mut Bridge, message: &str) -> Value {
        let reply = bridge
            .take(1, Route::Port, message.as_bytes(), Instant::now())
            .expect("a reply");
        json::from_slice(&reply).unwrap()
    }

    fn hello(handler: Arc<dyn SharedHandler>) -> Self {
        let mut bridge = Bridge::shared("test", handler);
        let client = Secret::generate().unwrap();
        let key = client.public();
        let hello = Self::take(
            &mut bridge,
            &format!(
                r#"{{"type":"hello","versions":[1],"key":"{}","browser":"Firefox"}}"#,
                wire(&key)
            ),
        );
        let text = |k: &str| hello.get(k).and_then(Value::as_str).unwrap().to_owned();
        let app: [u8; 32] = base64::decode(Form::Padded, text("key"))
            .unwrap()
            .try_into()
            .unwrap();
        let z = client.agree(&app).unwrap();
        Self {
            sid: text("sid"),
            request: bridge::request_key(&z, &key, &app).unwrap(),
            reply: bridge::reply_key(&z, &key, &app).unwrap(),
            bridge,
            key,
            app,
            nonce: 0,
        }
    }

    /// `content` boxed with a fresh nonce; the opened reply.
    fn send(&mut self, content: &str) -> Value {
        self.nonce += 1;
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.nonce.to_be_bytes());
        let sealed = bridge::seal(&self.request, &nonce, content.as_bytes()).unwrap();
        let message = format!(
            r#"{{"type":"box","sid":"{}","nonce":"{}","box":"{}"}}"#,
            self.sid,
            wire(&nonce),
            wire(&sealed)
        );
        let reply = Self::take(&mut self.bridge, &message);
        let sealed =
            base64::decode(Form::Padded, reply.get("box").unwrap().as_str().unwrap()).unwrap();
        json::from_slice(bridge::open(&self.reply, &nonce, &sealed).unwrap().expose()).unwrap()
    }

    /// INT-01.28: proves `id` on this session.
    fn prove(&mut self, id: &Secret) {
        let z = id.agree(&self.app).unwrap();
        let key = bridge::proof_key(&z, &self.key, &self.app, &id.public()).unwrap();
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&(self.nonce + 1).to_be_bytes());
        let proof = bridge::seal(&key, &nonce, &self.key).unwrap();
        let reply = self.send(&format!(
            r#"{{"type":"check","req":5,"id_key":"{}","proof":"{}"}}"#,
            wire(&id.public()),
            wire(&proof)
        ));
        assert!(reply.get("error").is_none(), "{reply:?}");
    }
}

/// The screen: Create at the group question, the password in the verify
/// panel, each dialog once (a request's dialogs share one number, so each
/// is told apart by its words too).
fn answer_all(prompts: Arc<Prompts>, stop: Arc<AtomicBool>) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut seen: Vec<(u64, Question)> = Vec::new();
        while !stop.load(Ordering::SeqCst) {
            if let Some((n, q)) = prompts.current()
                && !seen.iter().any(|(m, p)| *m == n && *p == q)
            {
                let answer = match &q {
                    Question::Group(_) => Some(Answer::Yes),
                    Question::Verify(v) if !v.busy => {
                        Some(Answer::Password(Typed::new(SecretString::from(PASSWORD))))
                    }
                    _ => None,
                };
                seen.push((n, q));
                if let Some(a) = answer {
                    prompts.answer(n, a);
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    })
}

fn request(kind: &str, body: &str) -> String {
    format!(r#"{{"type":"{kind}","req":9,"origin":"https://example.com",{body}}}"#)
}

/// R1 (the card's create request) with `alg`, then A1 (the get) for P1.
fn create_and_get(alg: i64) -> (String, String) {
    let create = request(
        "passkey.create",
        &format!(
            r#""target":{{}},"public_key":{{
            "challenge":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            "rp":{{"id":"example.com","name":"Example"}},
            "user":{{"id":"ZGVtby11c2VyLTM","name":"carol"}},
            "pubKeyCredParams":[{{"type":"public-key","alg":{alg}}}],
            "excludeCredentials":[],"timeout":60000}}"#
        ),
    );
    let get = request(
        "passkey.get",
        &format!(
            r#""entry":{{"vault":"{{V}}","id":"{{P1}}"}},"public_key":{{
            "challenge":"EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8","rpId":"example.com",
            "allowCredentials":[{{"id":"{C1}","type":"public-key","transports":["internal"]}}],
            "userVerification":"required","timeout":60000}}"#
        ),
    );
    (create, get)
}

/// One demo vault holding `pem` as P1's key and a session proven for it,
/// then R1 with `alg` and A1 while the probe looks for `needle`; both
/// replies are checked (answered, no error).
fn through_the_bridge(pem: &str, alg: i64, start: &[u8], needle: [u8; 8]) -> (usize, usize, usize) {
    let id = Secret::generate().unwrap();
    let vaults = Arc::new(One {
        vault: Mutex::new(vault(pem, &id.public())),
        start: start.to_vec(),
    });
    let vault_id = {
        let mut out = String::new();
        vaults.with(1, &mut |v, _| {
            out = larsal_browser::vault_id(v);
            Changed::Nothing
        });
        out
    };
    let prompts = Arc::new(Prompts::new(Arc::new(Instant::now), Box::new(|| {})));
    let side: Arc<dyn SharedHandler> = Arc::new(VaultSide::new(vaults.clone(), prompts.clone()));
    let mut client = Client::hello(side);
    client.prove(&id);
    let (create, get) = create_and_get(alg);
    let get = get
        .replace("{V}", &vault_id)
        .replace("{P1}", &larsal_browser::entry_id(Uuid([1; 16])));
    passkey_hook::set(Some(Arc::new(Fixed(pem.to_owned()))));
    let stop = Arc::new(AtomicBool::new(false));
    let screen = answer_all(prompts, stop.clone());
    let mut replies = Vec::new();
    let seen = freed_with(needle, || {
        replies.push(client.send(&create));
        replies.push(client.send(&get));
    });
    stop.store(true, Ordering::SeqCst);
    screen.join().unwrap();
    passkey_hook::set(None);
    for (reply, member) in replies.iter().zip(["publicKey", "signature"]) {
        assert!(reply.get("error").is_none(), "{reply:?}");
        let response = reply.get("response").and_then(Value::as_object).unwrap();
        assert!(response.get("errorCode").is_none(), "{response:?}");
        let inner = response.get("response").and_then(Value::as_object);
        assert!(
            inner.and_then(|m: &Map| m.get(member)).is_some(),
            "{member}: {response:?}"
        );
    }
    seen
}

#[test]
fn e7s5_ruling_3_create_and_get_through_the_bridge_leave_no_copy() {
    let data = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let rs256 = std::fs::read_to_string(
        data.join("crates/larsal-crypto/tests/data/passkey/rs256-demo-other-tool.pem"),
    )
    .unwrap();
    let file = std::fs::read(data.join("testdata/rich-v4.larsalvault")).unwrap();
    let start = reference(&file, &Limits::DEFAULT).unwrap();
    // The positive control: a plain copy of the scalar, freed unwiped, is
    // seen outside the zeroing allocator and never inside it.
    let first: [u8; 8] = hex(K1_SCALAR)[..8].try_into().unwrap();
    let plain = freed_with(first, || drop(std::hint::black_box(hex(K1_SCALAR))));
    let mut rows = vec![format!(
        "{:<22} outside {:>3}  inside {:>3}  largest {:>4}",
        "positive control", plain.0, plain.1, plain.2
    )];
    assert_eq!((plain.0, plain.1), (1, 0), "the probe sees a plain copy");
    // A needle no value holds reads zero, run after run.
    for n in 0..3 {
        let seen = through_the_bridge(K1, -7, &start, CONTROL);
        rows.push(format!(
            "{:<22} outside {:>3}  inside {:>3}  largest {:>4}",
            format!("control {n}"),
            seen.0,
            seen.1,
            seen.2
        ));
        assert_eq!((seen.0, seen.1), (0, 0), "control {n}: {seen:?}");
    }
    let mut fail = Vec::new();
    let mut check = |name: &str, seen: (usize, usize, usize), outside_asserted: bool| {
        rows.push(format!(
            "{name:<22} outside {:>3}  inside {:>3}  largest {:>4}",
            seen.0, seen.1, seen.2
        ));
        if seen.1 != 0 || (outside_asserted && seen.0 != 0) {
            fail.push(format!("{name}: {seen:?}"));
        }
    };
    let password: [u8; 8] = PASSWORD.as_bytes()[..8].try_into().unwrap();
    for (pem, alg) in [(K1, -7), (K2, -8)] {
        check(
            &format!("panel password {alg}"),
            through_the_bridge(pem, alg, &start, password),
            true,
        );
    }
    for (name, needle) in needles("ES256 scalar", &hex(K1_SCALAR))
        .into_iter()
        .chain(needles("ECDSA nonce", &hex(T56_NONCE)))
    {
        check(&name, through_the_bridge(K1, -7, &start, needle), true);
    }
    for (name, needle) in needles("Ed25519 seed", &hex(K2_SEED)) {
        check(&name, through_the_bridge(K2, -8, &start, needle), true);
    }
    check(
        "panel password -257",
        through_the_bridge(&rs256, -257, &start, password),
        true,
    );
    for (value_name, value) in rsa_values(&rs256) {
        for (name, needle) in needles(&format!("RSA {value_name}"), &value) {
            check(
                &name,
                through_the_bridge(&rs256, -257, &start, needle),
                false,
            );
        }
    }
    eprintln!(
        "blocks freed with the needle (outside, inside the zeroing allocator; the size of\n\
         the largest outside):\n{}",
        rows.join("\n")
    );
    assert!(fail.is_empty(), "copies: {fail:?}");
}

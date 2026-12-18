//! E20-S7 and E20-S9: the twelve operations natively, on the demo account of
//! tests/demo; what only E20-S9's three do is in [`kept_key`].
//! The other side is its own code: the Mac's role of the compare and the
//! server's checks are larsal-proto's. The same paths run on vault.wasm under
//! `jsc` (tests/jsc/harness.js, mode `signin`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::super::{change, lock, vault_open, vault_tree};
use super::*;
use larsal_proto::compare::Responder;
use larsal_proto::limits::{MAX_JSON, MAX_WRAP};
use std::sync::LazyLock;
use std::time::Duration;

#[path = "../../../tests/demo/mod.rs"]
mod demo;
mod kept_key;
use demo::{Demo, MAC_DEVICE, ORIGIN, PASSWORD, SERVER, changed, input};

/// The demo account and its keys record.
static DEMO: LazyLock<(Demo, Vec<u8>)> = LazyLock::new(|| {
    let demo = Demo::new();
    let record = demo.record().to_json();
    (demo, record)
});

type Op = fn(&mut Session, &[u8]) -> Reply;

const OPS: [(&str, Op); 12] = [
    ("kit_read", kit_read),
    ("recovery_sign", recovery_sign),
    ("passkey_key", passkey_key),
    ("signin_key", signin_key),
    ("compare_commit", compare_commit),
    ("compare_code", compare_code),
    ("seal_open", seal_open),
    ("account_unlock", account_unlock),
    ("device_sign", device_sign),
    ("prf_keep", prf::prf_keep),
    ("prf_open", prf::prf_open),
    ("prf_wrap", prf::prf_wrap),
];

/// Every value `s` keeps, by name, with all its bytes. No `..` in a pattern:
/// a value added later must be named here to compile.
fn kept(s: &Session) -> Vec<(&'static str, Vec<u8>)> {
    let Session {
        account,
        vault,
        change,
        ratings,
        signin,
        ceiling,
        refused_mib,
        #[cfg(feature = "selftest")]
            kept: _,
    } = s;
    let Signin {
        passkey,
        asked,
        compared,
        locked,
        may_sign,
        secret,
        prf,
    } = signin;
    let request = |r: &Request| {
        let Request {
            account,
            approval,
            device,
            seed,
        } = r;
        let ids = [*account.as_bytes(), *approval.as_bytes()].concat();
        [&ids, &device[..], seed.expose()].concat()
    };
    let mut out = vec![("ceiling", ceiling.to_be_bytes().to_vec())];
    if let Some(mib) = refused_mib {
        out.push(("refused-mib", mib.to_be_bytes().to_vec()));
    }
    if let Some(Account {
        id,
        identity_public,
        kem_seed,
        identity,
    }) = account
    {
        let bytes = [id.as_bytes(), &identity_public[..], kem_seed.expose()].concat();
        out.push(("account", bytes));
        out.push(("identity-key", identity.expose().to_vec()));
    }
    out.extend(change.kept().map(|name| (name, Vec::new())));
    if vault.is_some() {
        out.push(("vault", Vec::new()));
    }
    if !ratings.is_empty() {
        out.push(("ratings", Vec::new()));
    }
    if let Some(Credential { id, public_key }) = passkey {
        out.push(("passkey", [&public_key[..], id].concat()));
    }
    if let Some((r, c)) = asked {
        let values = [c.nonce.expose(), c.commit.expose()].concat();
        out.push((
            "asked",
            [request(r), c.ctx.clone(), c.keys.clone(), values].concat(),
        ));
    }
    if let Some((r, identity)) = compared {
        out.push(("compared", [&request(r), &identity[..]].concat()));
    }
    if let Some(Locked {
        account,
        secret,
        source,
    }) = locked
    {
        let (name, from) = match source {
            Source::Kit {
                server,
                signed: false,
            } => ("kit", server.as_bytes()),
            Source::Kit {
                server,
                signed: true,
            } => ("kit-signed", server.as_bytes()),
            Source::Seal { identity } => ("seal", &identity[..]),
            Source::Kept => ("blob", &[][..]),
        };
        out.push((name, [account.as_bytes(), secret.expose(), from].concat()));
    }
    if *may_sign {
        out.push(("may-sign", Vec::new()));
    }
    if let Some(secret) = secret {
        out.push(("account-secret", secret.expose().to_vec()));
    }
    if let Some(prf::Output { bytes, signed_in }) = prf {
        let name = if *signed_in { "prf" } else { "prf-new" };
        out.push((name, bytes.expose().to_vec()));
    }
    out
}

/// A copy of what `s` keeps, but for an open vault.
fn twin(s: &Session) -> Session {
    let request = |r: &Request| Request {
        seed: copy(&r.seed),
        ..*r
    };
    let Signin {
        passkey,
        asked,
        compared,
        locked,
        may_sign,
        secret,
        prf,
    } = &s.signin;
    Session {
        account: s.account.as_ref().map(|a| Account {
            id: a.id,
            identity_public: a.identity_public.clone(),
            kem_seed: copy(&a.kem_seed),
            identity: copy(&a.identity),
        }),
        signin: Signin {
            passkey: passkey.clone(),
            asked: asked.as_ref().map(|(r, c)| {
                let committer = Committer {
                    ctx: c.ctx.clone(),
                    keys: c.keys.clone(),
                    nonce: copy(&c.nonce),
                    commit: copy(&c.commit),
                };
                (request(r), committer)
            }),
            compared: compared.as_ref().map(|(r, key)| (request(r), key.clone())),
            locked: locked.as_ref().map(|l| Locked {
                account: l.account,
                secret: copy(&l.secret),
                source: match &l.source {
                    Source::Kit { server, signed } => Source::Kit {
                        server: server.clone(),
                        signed: *signed,
                    },
                    Source::Seal { identity } => Source::Seal {
                        identity: identity.clone(),
                    },
                    Source::Kept => Source::Kept,
                },
            }),
            may_sign: *may_sign,
            secret: secret.as_ref().map(copy),
            prf: prf.as_ref().map(|o| prf::Output {
                bytes: copy(&o.bytes),
                signed_in: o.signed_in,
            }),
        },
        ..Session::default()
    }
}

/// The names of what `s` keeps beside the ceiling.
fn names(s: &Session) -> Vec<&'static str> {
    kept(s)[1..].iter().map(|(name, _)| *name).collect()
}

/// The page, with the Mac and the server beside it: each operation with the
/// input its path gives it, and every reply a script could read.
struct Page {
    s: Session,
    approval: Id,
    registration: Id,
    nonce: [u8; 32],
    /// The vector whose passkey this browser has.
    section: &'static str,
    password: &'static str,
    record: Vec<u8>,
    mac: Option<Responder>,
    message: (Vec<u8>, Vec<u8>),
    /// N's one-request key as the Mac learned it, and its seal.
    seal: Vec<u8>,
    one_request: Vec<u8>,
    /// Both screens' codes, N's first.
    codes: [String; 2],
    /// The passkey's PRF output, and this browser's blob as the server has it.
    output: Vec<u8>,
    blob: Vec<u8>,
    replies: Vec<Vec<u8>>,
    seeds: Vec<Vec<u8>>,
}

impl Page {
    fn new() -> Self {
        let (demo, record) = &*DEMO;
        let approval = demo::new_id();
        let device = demo::passkey("16.2").1;
        let (_, one_request) = pq::xwing_keypair().unwrap();
        let message = demo.answer(&approval, &[0; 32]).1;
        let output = random::bytes(32).unwrap().expose().to_vec();
        let mut page = Self {
            s: Session::default(),
            approval,
            registration: demo::new_id(),
            nonce: random::bytes(32).unwrap().expose().try_into().unwrap(),
            section: "16.2",
            password: PASSWORD,
            record: record.clone(),
            mac: None,
            message: (message.keys, message.nonce.to_vec()),
            seal: Vec::new(),
            one_request,
            codes: [String::new(), String::new()],
            blob: demo.prf(&output, &demo::passkey("16.2").2).0,
            output,
            replies: Vec::new(),
            seeds: Vec::new(),
        };
        page.sealed(&device);
        page
    }

    /// The Mac seals the account secret for this request.
    fn sealed(&mut self, device: &[u8; DEVICE_KEY]) {
        let demo = &DEMO.0;
        self.seal = demo::seal(
            (&demo.id, &self.approval, device),
            &self.one_request,
            demo.keys.account_secret().expose(),
            (&demo.id, demo.keys.identity_private_key()),
        );
    }

    /// The input `op` gets in its path.
    fn input(&self, op: &str) -> Vec<u8> {
        let demo = &DEMO.0;
        let account = demo.id.to_string();
        let (object, key, passkey) = demo::passkey(self.section);
        let [data, client, signature] = demo::assertion(self.section);
        match op {
            "kit_read" => input(&[demo.kit().expose().as_bytes()]),
            "recovery_sign" => input(&[ORIGIN.as_bytes(), &self.nonce, account.as_bytes()]),
            "passkey_key" => input(&[&object]),
            "signin_key" => input(&[&key, &data, &client, &signature]),
            "compare_commit" => input(&[account.as_bytes(), self.approval.to_string().as_bytes()]),
            "compare_code" => input(&[&self.message.0, &self.message.1]),
            "seal_open" => input(&[&self.seal]),
            "account_unlock" => input(&[self.password.as_bytes(), &self.record]),
            "device_sign" => input(&[account.as_bytes(), self.registration.to_string().as_bytes()]),
            "prf_keep" => input(&[&self.output]),
            "prf_open" => input(&[account.as_bytes(), &passkey, &self.blob]),
            "prf_wrap" => input(&[account.as_bytes(), &passkey]),
            _ => panic!("no such operation: {op}"),
        }
    }

    /// Calls `op` with `input`: its reply, kept, or its status.
    fn call(&mut self, op: &str, input: &[u8]) -> Result<Vec<u8>, i32> {
        let (_, f) = OPS.iter().find(|(name, _)| *name == op).unwrap();
        let reply = f(&mut self.s, input).map_err(|status| status as i32)?;
        let reply = reply.map_or(Vec::new(), |r| r.expose().to_vec());
        self.replies.push(reply.clone());
        Ok(reply)
    }

    /// One step of a path, then what the Mac does with the reply.
    fn step(&mut self, op: &str) -> Result<Vec<u8>, i32> {
        let reply = self.call(op, &self.input(op))?;
        if op == "compare_commit" {
            let (mac, message) = DEMO.0.answer(&self.approval, &reply);
            (self.mac, self.message) = (Some(mac), (message.keys, message.nonce.to_vec()));
            let (request, _) = self.s.signin.asked.as_ref().unwrap();
            self.seeds.push(request.seed.expose().to_vec());
        }
        if op == "compare_code" {
            let [keys, nonce, digits] = fields::<3>(&reply).unwrap();
            let mac = self.mac.take().unwrap();
            let compared = mac.check(keys, nonce.try_into().unwrap()).unwrap();
            let (device, one_request) = wire::split_keys_c(compared.other_keys()).unwrap();
            self.codes = [
                text(digits).unwrap().into(),
                compared.code().replace(' ', ""),
            ];
            self.one_request = one_request;
            self.sealed(&device);
        }
        Ok(reply)
    }

    /// Every step of `ops`, each with success.
    fn steps(&mut self, ops: &[&str]) -> &mut Self {
        for op in ops {
            self.step(op).unwrap_or_else(|e| panic!("{op}: status {e}"));
        }
        self
    }

    /// Calls each of `refused`: status 7 with the input its path gives it,
    /// with none and with bytes that do not read, and not one kept value
    /// changed.
    fn refuses(&mut self, refused: &str, when: &str) {
        let before = kept(&self.s);
        for op in refused.split_whitespace() {
            for input in [self.input(op), Vec::new(), vec![9; 3]] {
                assert_eq!(self.call(op, &input), Err(7), "{op} {when}");
                assert!(kept(&self.s) == before, "{op} {when} changed a kept value");
            }
        }
    }
}

/// tests/demo/paths.txt: after each step of WEB-03.10 to WEB-03.13 exactly the
/// named values are kept (WEB-01.3's last column, R6) and the named
/// operations, and no other, are out of order (R5: every pair of a state and
/// an operation is asked); after `lock` nothing is kept. No reply of any path
/// holds a secret in any form (the board's acceptance check).
#[test]
fn e20_s7_web01_3_order_and_kept_values_of_every_path() {
    let demo = &DEMO.0;
    let table = include_str!("../../../tests/demo/paths.txt");
    let paths: Vec<_> = table.split("\n== ").skip(1).collect();
    assert_eq!(paths.len(), 11);
    for path in paths {
        let (path, steps) = path.split_once('\n').unwrap();
        let steps = steps.lines().filter(|l| l.contains('|'));
        let mut page = Page::new();
        for step in steps {
            let [op, keeps, refused] = <[&str; 3]>::try_from(step.split('|').collect::<Vec<_>>())
                .unwrap()
                .map(str::trim);
            match op {
                "start" => {}
                "lock" => assert!(lock(&mut page.s, &[]).unwrap().is_none()),
                // A blob that another passkey made.
                "prf_open 2" => {
                    let other = changed(&page.blob, 61);
                    let good = std::mem::replace(&mut page.blob, other);
                    assert_eq!(page.step("prf_open"), Err(2), "{path}");
                    page.blob = good;
                }
                _ => drop(page.steps(&[op])),
            }
            let when = format!("{path}, after {op}");
            assert_eq!(names(&page.s).join(" "), keeps, "{when}");
            page.refuses(refused, &when);
            let in_order = |op: &str| !refused.split(' ').any(|r| r == op);
            for (op, f) in OPS.iter().filter(|(op, _)| in_order(op)) {
                let mut s = twin(&page.s);
                assert!(kept(&s) == kept(&page.s), "{when}");
                // It gets as far as its input, which does not read.
                let got = f(&mut s, &[9; 3]).err();
                assert_eq!(got, Some(Status::Unreadable), "{op} {when}");
            }
        }
        assert!(kept(&page.s) == kept(&Session::default()), "{path}");
        assert_eq!(page.codes[0], page.codes[1], "{path}");

        let mut secrets = demo.secrets();
        secrets.extend(page.seeds.iter().map(|s| ("one-request key", s.clone())));
        let key = demo.prf(&page.output, &demo::passkey("16.2").2).1;
        secrets.extend([("PRF output", page.output.clone()), ("PRF key", key)]);
        assert!(page.replies.len() >= 3);
        assert_eq!(demo::leak(&page.replies, &secrets), None, "{path}");
        // The control: the same search finds each secret in each form.
        for (name, value) in &secrets {
            for (form, text) in demo::forms(value) {
                let reply = [b"some ".to_vec(), text, b" more".to_vec()].concat();
                let found = demo::leak(&[reply], &[(name, value.clone())]);
                assert!(found.is_some(), "{name}, {form}");
            }
        }
    }
}

/// WEB-01.3's `lock`, with every value kept at once, which no order of calls
/// gives: nothing is left.
#[test]
fn e20_s7_web01_3_lock_drops_every_value() {
    let mut page = Page::new();
    page.steps(&["kit_read", "recovery_sign", "account_unlock"]);
    page.steps(&["passkey_key", "compare_commit"]);
    let asked = page.s.signin.asked.take();
    page.steps(&["compare_commit", "compare_code", "kit_read", "prf_keep"]);
    (page.s.signin.asked, page.s.ceiling) = (asked, 1);
    let every = "account identity-key passkey asked compared kit may-sign account-secret prf-new";
    assert_eq!(names(&page.s).join(" "), every);
    assert!(lock(&mut page.s, &[]).unwrap().is_none());
    assert!(kept(&page.s) == kept(&Session::default()));
}

/// WEB-01 T03's row of `vault_open`: status 7 until the unlock, then the
/// account is the record's own.
#[test]
fn e20_s7_web01_7_the_unlock_gives_the_session_its_account() {
    let demo = &DEMO.0;
    let mut page = Page::new();
    let empty = input(&[&b""[..]; 7]);
    page.steps(&["kit_read"]);
    assert_eq!(vault_open(&mut page.s, &empty).err(), Some(Status::Other));
    page.steps(&["account_unlock"]);
    assert_eq!(
        vault_open(&mut page.s, &empty).err(),
        Some(Status::Unreadable),
        "the order check passed"
    );
    let none = vault_tree(&page.s, &[], Duration::ZERO);
    assert_eq!(none.err(), Some(Status::Other));
    let account = page.s.account.as_ref().unwrap();
    assert_eq!(account.id, demo.id);
    assert_eq!(account.identity_public, demo.keys.identity_public_key());
    assert_eq!(account.kem_seed.expose(), demo.keys.kem_seed().expose());
}

/// WEB-04.10: an open vault and its editor go when an account signs in.
#[test]
fn web04_t13_an_unlock_closes_what_was_open() {
    let mut page = Page::new();
    page.steps(&["kit_read"]);
    page.s.vault = change::tests::session(&change::tests::demo()).vault;
    change::new_draft(&mut page.s, &[]).unwrap();
    assert_eq!(page.s.change.kept().collect::<Vec<_>>(), ["doing"]);
    page.steps(&["account_unlock"]);
    assert!(page.s.vault.is_none());
    assert_eq!(page.s.change.kept().count(), 0);
}

/// The replies of WEB-01.3's table, as WEB-01.4's fields where there is more
/// than one value, and both signatures as the server checks them.
#[test]
fn e20_s7_replies_and_signatures_are_what_the_server_checks() {
    let (demo, record) = &*DEMO;
    let record = KeysRecord::read(record).unwrap();
    let mut page = Page::new();
    let reply = page.step("kit_read").unwrap();
    let account = demo.id.to_string();
    assert_eq!(
        fields::<2>(&reply).unwrap(),
        [SERVER.as_bytes(), account.as_bytes()]
    );

    let reply = page.step("recovery_sign").unwrap();
    let signature: [u8; 64] = reply.try_into().unwrap();
    let verify = |origin: &str, nonce: &[u8; 32]| {
        let key = &record.recovery_public_key;
        signin::web_recovery_verify(key, origin, nonce, &demo.id, &signature)
    };
    assert!(verify(ORIGIN, &page.nonce));
    assert!(!verify(ORIGIN, &[0; 32]) && !verify("https://vault.example.com", &page.nonce));
    // Never the Mac's message (SYN-06.12), whatever device key it names.
    let (_, device, id) = demo::passkey("16.2");
    assert!(!larsal_proto::signin::recovery_verify(
        &record.recovery_public_key,
        ORIGIN,
        &page.nonce,
        &demo.id,
        &device,
        &signature
    ));

    page.steps(&["account_unlock"]);
    let reply = page.step("passkey_key").unwrap();
    assert_eq!(fields::<2>(&reply).unwrap(), [&device[..], &id[..]]);

    let signature = page.step("device_sign").unwrap();
    assert_eq!(signature.len(), pq::SIGNATURE);
    let verify = |account: &AccountId, device: &[u8; DEVICE_KEY], registration: &Id| {
        let message = wire::device_message(account, device, registration).unwrap();
        pq::composite_verify(demo.keys.identity_public_key(), &message, &signature).is_ok()
    };
    assert!(verify(&demo.id, &device, &page.registration));
    assert!(!verify(&demo::new_id(), &device, &page.registration));
    assert!(!verify(&demo.id, &MAC_DEVICE, &page.registration));
    assert!(!verify(&demo.id, &device, &demo::new_id()));
    // Its Ed25519 half alone is no approval (CRY-05 T33).
    let message = wire::device_message(&demo.id, &device, &page.registration).unwrap();
    let mut half = signature.clone();
    half[..pq::SIGNATURE - 64].fill(0);
    for half in [&half[..], &signature[pq::SIGNATURE - 64..]] {
        assert!(pq::composite_verify(demo.keys.identity_public_key(), &message, half).is_err());
    }

    // For the unlocked account only; that refusal counts as the one run.
    page.steps(&["kit_read", "recovery_sign", "account_unlock"]);
    let [other, registration] = [demo::new_id(), page.registration].map(|id| id.to_string());
    let other = input(&[other.as_bytes(), registration.as_bytes()]);
    assert_eq!(page.call("device_sign", &other), Err(1));
    assert!(!names(&page.s).contains(&"may-sign"));
    assert!(names(&page.s).contains(&"identity-key"));
}

/// `recovery_sign` signs for the kit's own account and the one text a browser
/// writes for the kit's own server (WEB-02.2) only; anything else ends the
/// kit's path with nothing kept.
#[test]
fn e20_s7_web03_11_recovery_sign_is_for_the_kits_server_and_account() {
    let demo = &DEMO.0;
    let account = demo.id.to_string();
    let signs = |server: &str, origin: &str, nonce: &[u8], account: &str| {
        let mut page = Page::new();
        let typed = kit::text(server, &[7; 32], &demo.id, demo.keys.account_secret());
        let typed = input(&[typed.expose().as_bytes()]);
        page.call("kit_read", &typed).unwrap();
        let fields = input(&[origin.as_bytes(), nonce, account.as_bytes()]);
        let status = page.call("recovery_sign", &fields).err();
        if status.is_some() {
            assert!(names(&page.s).is_empty(), "{origin} {account}");
            page.refuses("recovery_sign account_unlock", "after a refusal");
        }
        status
    };
    let (nonce, port) = ([5; 32], "https://vault.example.org:8443");
    for (server, origin) in [(SERVER, ORIGIN), (ORIGIN, ORIGIN), (port, port)] {
        let status = signs(server, origin, &nonce, &account);
        assert_eq!(status, None, "{server} {origin}");
    }
    assert_eq!(signs(port, ORIGIN, &nonce, &account), Some(1));
    for origin in [
        // The kit's server, not as a browser writes it.
        "https://vault.example.org:443",
        "https://vault.example.org/",
        "https://Vault.example.org",
        SERVER,
        // Another server, or none.
        "https://vault.example.com",
        port,
        "https://vault.example.org.example.com",
        "http://vault.example.org",
        "vault.example.org",
        "",
    ] {
        let status = signs(SERVER, origin, &nonce, &account);
        assert_eq!(status, Some(1), "{origin}");
    }
    assert_eq!(signs(SERVER, ORIGIN, &nonce[..31], &account), Some(1));
    assert_eq!(signs(SERVER, ORIGIN, &[5; 33], &account), Some(1));
    let other = demo::new_id().to_string();
    for id in [&other[..], &account.to_uppercase(), &account[..31], ""] {
        assert_eq!(signs(SERVER, ORIGIN, &nonce, id), Some(1), "{id}");
    }
}

/// SYN-05, WEB-03 T10: the two screens show one code, and another one as soon
/// as a key or a nonce is not the same on both sides.
#[test]
fn e20_s7_syn05_a_swapped_key_or_nonce_gives_another_code() {
    let demo = &DEMO.0;
    let mut page = Page::new();
    page.steps(&["passkey_key", "compare_commit"]);
    let ctx = wire::ctx(&demo.id, &page.approval).unwrap();
    let message = page.message.clone();
    let (request, committer) = page.s.signin.asked.take().unwrap();
    let nonce_c = committer.nonce.expose().to_vec();
    let keys_c = committer.keys.clone();
    let (keys_r, nonce_r) = (&message.0, &message.1);
    let code = |keys_r: &[u8], keys_c: &[u8], nonce_r: &[u8], nonce_c: &[u8]| {
        wire::code(&ctx, keys_r, keys_c, nonce_r, nonce_c).unwrap()
    };
    let mac = code(keys_r, &keys_c, nonce_r, &nonce_c);

    // What N shows for a message the server changed on its way.
    let mut shows = |keys_r: &[u8], nonce_r: &[u8]| {
        let again = Request {
            seed: copy(&request.seed),
            ..request
        };
        let committer = Committer {
            ctx: ctx.clone(),
            keys: keys_c.clone(),
            nonce: SecretBytes::new(nonce_c.clone()),
            commit: copy(&committer.commit),
        };
        page.s.signin.asked = Some((again, committer));
        let reply = page
            .call("compare_code", &input(&[keys_r, nonce_r]))
            .unwrap();
        let [keys, nonce, digits] = fields::<3>(&reply).unwrap();
        assert!(keys == keys_c && nonce == nonce_c && digits.len() == 6);
        text(digits).unwrap().parse::<u32>().unwrap()
    };
    assert_eq!(shows(keys_r, nonce_r), mac, "nothing swapped");
    let other = Demo::new();
    let other_identity = wire::keys_r(other.keys.identity_public_key(), &MAC_DEVICE).unwrap();
    let other_mac = wire::keys_r(demo.keys.identity_public_key(), &[5; 65]).unwrap();
    assert_ne!(shows(&other_identity, nonce_r), mac, "the identity key");
    assert_ne!(shows(&other_mac, nonce_r), mac, "the Mac's device key");
    assert_ne!(shows(keys_r, &changed(nonce_r, 31)), mac, "n_R");

    // What the Mac shows when the server puts its own keys before N's.
    let (device, one_request) = wire::split_keys_c(&keys_c).unwrap();
    let other_device = demo::passkey("16.4").1;
    let (_, other_kem) = pq::xwing_keypair().unwrap();
    for (what, keys, nonce) in [
        (
            "the passkey's key",
            wire::keys_c(&other_device, &one_request),
            nonce_c.clone(),
        ),
        (
            "the one-request key",
            wire::keys_c(&device, &other_kem),
            nonce_c.clone(),
        ),
        ("n_C", Ok(keys_c.clone()), changed(&nonce_c, 0)),
    ] {
        assert_ne!(code(keys_r, &keys.unwrap(), nonce_r, &nonce), mac, "{what}");
    }
}

/// WEB-03.10 step 6: only the compared request's seal opens; any other ends
/// the try with nothing kept but the passkey, the one-request key included
/// (F-907).
#[test]
fn e20_s7_web03_10_only_the_compared_requests_seal_opens() {
    // A passkey made after the commitment does not move the request.
    let mut page = Page::new();
    page.steps(&["passkey_key", "compare_commit", "compare_code"]);
    page.section = "16.4";
    page.steps(&["passkey_key", "seal_open"]);

    let demo = &DEMO.0;
    let mut page = Page::new();
    page.steps(&["passkey_key", "compare_commit", "compare_code"]);
    let seals = demo::seals(
        demo,
        &page.approval,
        &demo::passkey("16.2").1,
        &page.one_request,
    );
    assert!(seals.len() >= 16);
    let (request, identity) = page.s.signin.compared.take().unwrap();
    for (what, seal, status) in seals {
        let again = Request {
            seed: copy(&request.seed),
            ..request
        };
        page.s.signin.compared = Some((again, identity.clone()));
        let got = page.call("seal_open", &input(&[&seal])).err().unwrap_or(0);
        assert_eq!(got, status, "{what}");
        if status == 0 {
            assert_eq!(names(&page.s), ["passkey", "seal"], "{what}");
            let locked = page.s.signin.locked.take().unwrap();
            let secret = demo.keys.account_secret().expose();
            assert!(locked.account == demo.id && locked.secret.expose() == secret);
        } else {
            assert_eq!(names(&page.s), ["passkey"], "{what}");
            page.refuses("seal_open account_unlock", what);
        }
    }
}

/// WEB-01.7's order and statuses (T07's server half), after a kit and after a
/// seal. A refusal drops the account secret; status 2 alone keeps it.
#[test]
fn e20_s7_web01_7_account_unlock_statuses() {
    let records = demo::records(&DEMO.0);
    assert!(records.len() >= 11);
    let start = |by: usize| {
        let mut page = Page::new();
        page.steps(if by == 0 {
            &["kit_read"]
        } else {
            &["passkey_key", "compare_commit", "compare_code", "seal_open"]
        });
        page
    };
    for (what, record, statuses) in records {
        for (by, want) in statuses.into_iter().enumerate() {
            let mut page = start(by);
            let before = kept(&page.s);
            page.record = record.clone();
            let got = page.step("account_unlock").err().unwrap_or(0);
            assert_eq!(got, want, "{what}, path {by}");
            match want {
                0 => assert!(names(&page.s).contains(&"account"), "{what}"),
                2 => assert!(kept(&page.s) == before, "{what}, path {by}"),
                _ => page.refuses("account_unlock", what),
            }
            assert_eq!(page.s.account.is_some(), want == 0, "{what}, path {by}");
        }
    }
}

/// WEB-01.3: a password that does not open the blob changes nothing kept, so
/// the right one then works, with the kit's add still the kit's add.
#[test]
fn e20_s7_web01_3_a_wrong_password_changes_nothing() {
    for steps in [
        &["kit_read"][..],
        &["kit_read", "recovery_sign"],
        &["passkey_key", "compare_commit", "compare_code", "seal_open"],
    ] {
        let mut page = Page::new();
        page.steps(steps);
        let before = kept(&page.s);
        for wrong in ["demo-account-pass-8", "Demo-account-pass-7", ""] {
            page.password = wrong;
            assert_eq!(page.step("account_unlock"), Err(2), "{wrong:?}");
            assert!(kept(&page.s) == before, "{wrong:?} after {steps:?}");
        }
        page.password = PASSWORD;
        page.steps(&["account_unlock"]);
        let add = steps.contains(&"recovery_sign");
        let kept = names(&page.s);
        assert!(kept.contains(&"identity-key"), "{steps:?}");
        assert_eq!(kept.contains(&"may-sign"), add, "{steps:?}");
        assert_eq!(kept.contains(&"account-secret"), add, "{steps:?}");
    }
}

/// WEB-03.5 to WEB-03.7 on WebAuthn Level 3's published vectors: the ES256
/// ones give their key and id and verify; every other form gives the table's
/// status and keeps nothing new.
#[test]
fn e20_s7_web03_7_published_webauthn_vectors() {
    let mut page = Page::new();
    for section in ["16.2", "16.4", "16.5", "16.6"] {
        page.section = section;
        let (_, key, id) = demo::passkey(section);
        let reply = page.step("passkey_key").unwrap();
        assert_eq!(
            fields::<2>(&reply).unwrap(),
            [&key[..], &id[..]],
            "{section}"
        );
        assert_eq!(page.step("signin_key"), Ok(Vec::new()), "{section}");
        let passkey = page.s.signin.passkey.as_ref().unwrap();
        assert!(passkey.public_key == key && passkey.id == id, "{section}");
    }
    // A sign-in with another passkey takes its key, and not the id of the one
    // before.
    for section in ["16.3", "16.2"] {
        page.section = section;
        page.steps(&["signin_key"]);
        let passkey = page.s.signin.passkey.as_ref().unwrap();
        let key = demo::passkey(section).1;
        assert!(
            passkey.public_key == key && passkey.id.is_empty(),
            "{section}"
        );
    }
    let key = demo::passkey("16.2").1;

    let before = kept(&page.s);
    let object = demo::vector("16.2", "registration.attestationObject");
    let at = |needle: &[u8]| {
        let mut found = object.windows(needle.len()).enumerate();
        found.find(|(_, w)| *w == needle).unwrap().0
    };
    let alg = at(&[3, 0x26]) + 1;
    let mut eddsa = object.clone();
    eddsa[alg] = 0x27;
    for (what, object) in [
        ("another algorithm", eddsa),
        ("a point off the curve", changed(&object, object.len() - 1)),
        ("trailing bytes", [&object[..], &[0]].concat()),
        ("no bytes", Vec::new()),
        (
            "a packed attestation",
            demo::vector("16.3", "registration.attestationObject"),
        ),
    ] {
        assert_eq!(
            page.call("passkey_key", &input(&[&object])),
            Err(1),
            "{what}"
        );
        assert!(kept(&page.s) == before, "{what}");
    }

    let [data, client, signature] = demo::assertion("16.2");
    let other = demo::passkey("16.4").1;
    // 70 bytes, so one more stays inside a signature's size.
    let short = demo::passkey("16.3").1;
    let [short_data, short_client, mut longer] = demo::assertion("16.3");
    longer.push(0);
    for (what, status, fields) in [
        (
            "another passkey's key",
            3,
            [&other[..], &data, &client, &signature],
        ),
        (
            "a point off the curve",
            3,
            [&changed(&key, 64), &data, &client, &signature],
        ),
        (
            "changed authenticator data",
            3,
            [&key, &changed(&data, 36), &client, &signature],
        ),
        (
            "changed client data",
            3,
            [&key, &data, &changed(&client, 40), &signature],
        ),
        (
            "a changed signature byte",
            3,
            [&key, &data, &client, &changed(&signature, 20)],
        ),
        (
            "a byte after the signature",
            3,
            [&short, &short_data, &short_client, &longer],
        ),
        (
            "a key of 64 bytes",
            1,
            [&key[..64], &data, &client, &signature],
        ),
        ("no signature", 1, [&key, &data, &client, &[]]),
        (
            "a signature over its size",
            1,
            [&key, &data, &client, &[0x30; 73]],
        ),
        (
            "authenticator data too short",
            1,
            [&key, &data[..36], &client, &signature],
        ),
        ("no client data", 1, [&key, &data, &[], &signature]),
    ] {
        assert_eq!(
            page.call("signin_key", &input(&fields)),
            Err(status),
            "{what}"
        );
        assert!(kept(&page.s) == before, "{what}");
    }
}

/// WEB-01.4 on hostile input: one byte short, one field too many, a length
/// past the end, and a record one byte over SYN-01.10's limit: status 1 and
/// no secret kept, for every operation in the state its path calls it in.
#[test]
fn e20_s7_web01_4_hostile_input_is_status_1_and_keeps_no_secret() {
    let kit: &[&str] = &["kit_read"];
    let states: [(&str, &[&str]); 12] = [
        ("kit_read", kit),
        ("recovery_sign", kit),
        ("passkey_key", &[]),
        (
            "signin_key",
            &["kit_read", "recovery_sign", "account_unlock"],
        ),
        (
            "compare_commit",
            &["passkey_key", "compare_commit", "compare_code"],
        ),
        ("compare_code", &["passkey_key", "compare_commit"]),
        (
            "seal_open",
            &["passkey_key", "compare_commit", "compare_code"],
        ),
        ("account_unlock", kit),
        (
            "device_sign",
            &["kit_read", "recovery_sign", "account_unlock", "passkey_key"],
        ),
        ("prf_keep", &["kit_read", "recovery_sign", "account_unlock"]),
        ("prf_open", &["prf_keep", "signin_key"]),
        (
            "prf_wrap",
            &["prf_keep", "signin_key", "kit_read", "account_unlock"],
        ),
    ];
    for (op, steps) in states {
        let mut page = Page::new();
        page.steps(steps);
        let good = page.input(op);
        let n = {
            let (mut n, mut rest) = (0, &good[..]);
            while let Some((len, tail)) = rest.split_first_chunk::<4>() {
                rest = &tail[u32::from_be_bytes(*len) as usize..];
                n += 1;
            }
            n
        };
        let past = [&good[..], &[0, 0, 1, 0, 1]].concat();
        let mut inputs = vec![
            good[..good.len() - 1].to_vec(),
            [&good[..], &input(&[b""])].concat(),
            [&good[..], &[0]].concat(),
            past,
            [&[0xff; 4], &good[4..]].concat(),
            vec![0xff; 4 * n],
            Vec::new(),
        ];
        match op {
            "seal_open" => inputs.push(input(&[&padded(&page.seal, MAX_WRAP + 1)])),
            "compare_code" => {
                let (keys, nonce) = (&good[4..good.len() - 36], &good[good.len() - 32..]);
                inputs.push(input(&[&keys[1..], nonce]));
                inputs.push(input(&[keys, &nonce[1..]]));
            }
            "account_unlock" => inputs.push(input(&[
                PASSWORD.as_bytes(),
                &padded(&page.record, MAX_JSON + 1),
            ])),
            _ => {}
        }
        for hostile in inputs {
            let mut page = Page::new();
            page.steps(steps);
            assert_eq!(
                page.call(op, &hostile),
                Err(1),
                "{op}, {} bytes",
                hostile.len()
            );
            let left = names(&page.s);
            let secret = match op {
                // The unlock of the kit's add is not what this call uses.
                "signin_key" => &["kit", "account-secret"][..],
                "device_sign" => &["may-sign"],
                "prf_keep" | "prf_open" | "prf_wrap" => {
                    &["blob", "account-secret", "prf", "prf-new"]
                }
                _ => &["kit", "kit-signed", "seal", "asked", "compared"],
            };
            assert!(!left.iter().any(|k| secret.contains(k)), "{op}: {left:?}");
        }
    }
}

/// A JSON record with spaces before its last byte, `len` bytes long.
fn padded(record: &[u8], len: usize) -> Vec<u8> {
    let (end, rest) = record.split_last().unwrap();
    [rest, &vec![b' '; len - record.len()], &[*end]].concat()
}

//! LD-308 (6) (lead ruling 3): the password of a `logins.save` request is
//! read from the opened box straight into a wiping type and goes into the
//! new entry without a plain `String` copy. One test only: the probe counts
//! every block the process frees and looks in each for the password's
//! first 8 bytes. Demo data only.

use larsal_browser::{
    Bridge, Changed, OpenVault, Options, Prompts, Route, VaultSide, Vaults, entry_id,
};
use larsal_crypto::base64::{self, Form};
use larsal_crypto::bridge::{self, Secret};
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_model::json::{self, Value};
use larsal_model::{CustomDataItem, Group, Time, Uuid, Vault};
use larsal_platform::memory::{Probe, Seen, set_needle};
use std::alloc::System;
use std::hint::black_box;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::Instant;

static SEEN: Seen = Seen::new();

#[global_allocator]
static ALLOC: Probe<System> = Probe(System, &SEEN);

/// The password's first 8 bytes, the needle.
const MARKER: [u8; 8] = *b"LD308pwQ";
/// The password as the extension sends it: the marker, an escape and more.
const PASSWORD: &[u8] = br"LD308pwQA-demo-pass";
/// The association prefix, stored encoded (AGENTS.md rule 1).
const PREFIX: [u8; 13] = [
    0x4B, 0x50, 0x58, 0x43, 0x5F, 0x42, 0x52, 0x4F, 0x57, 0x53, 0x45, 0x52, 0x5F,
];

fn b64(bytes: &[u8]) -> String {
    base64::encode(Form::Padded, bytes)
}

fn needle_blocks() -> usize {
    SEEN.with_needle.load(Relaxed)
}

/// One shown, unlocked demo vault that stores the identification key.
struct One(Mutex<Vault>);

impl Vaults for One {
    fn list(&self) -> Vec<OpenVault> {
        vec![OpenVault {
            id: 1,
            name: "ld308-demo".into(),
            shown: true,
            unlocked: true,
        }]
    }
    fn with(&self, _: u64, f: &mut dyn FnMut(&mut Vault, &str) -> Changed) -> bool {
        f(&mut self.0.lock().unwrap(), "/tmp/demo");
        true
    }
    fn options(&self) -> Options {
        Options::default()
    }
    fn now(&self) -> Time {
        Time::from_unix(1_793_178_720).unwrap()
    }
    fn computer(&self) -> String {
        "Test Mac".into()
    }
    fn notify(&self, _: &str) {}
    fn lock(&self, _: u64) {}
    fn fetch_icon(&self, _: u64, _: Uuid) {}
}

fn demo_vault(id_key: &[u8; 32]) -> Vault {
    let now = Time::from_unix(1_793_178_720).unwrap();
    let mut v = Vault::new(Group::new(Uuid([0x80; 16]), "V".into(), now), now);
    let name = format!("{}demo", String::from_utf8(PREFIX.to_vec()).unwrap());
    v.meta.custom_data.items.push(CustomDataItem {
        key: name,
        value: SecretString::new(b64(id_key)),
        last_modified: None,
        unknown: Vec::new(),
    });
    v
}

/// A box message of `content` sealed with `key` under `nonce`.
fn boxed(key: &SecretBytes, sid: &str, nonce: &[u8; 12], content: &[u8]) -> String {
    let sealed = bridge::seal(key, nonce, content).unwrap();
    format!(
        r#"{{"type":"box","sid":"{sid}","nonce":"{}","box":"{}"}}"#,
        b64(nonce),
        b64(&sealed)
    )
}

fn opened(key: &SecretBytes, nonce: &[u8; 12], reply: &[u8]) -> Value {
    let reply = json::from_slice(reply).unwrap();
    let text = |k: &str| reply.get(k).and_then(Value::as_str).unwrap().to_owned();
    let sealed = base64::decode(Form::Padded, text("box")).unwrap();
    json::from_slice(bridge::open(key, nonce, &sealed).unwrap().expose()).unwrap()
}

/// LD-308 (6): through the whole channel (hello, proof, the boxed
/// `logins.save`), no block freed while Larsal reads, checks and stores the
/// password holds it; the entry holds the decoded password; and the
/// request's secrets print `[hidden]`. A control first: a plain copy freed
/// is seen.
#[test]
fn ld308_6_a_saved_password_never_lands_in_a_plain_string() {
    set_needle(MARKER);
    SEEN.reset();
    drop(black_box(String::from_utf8(PASSWORD.to_vec()).unwrap()));
    assert_eq!(needle_blocks(), 1, "the probe missed a plain copy");
    set_needle([0; 8]);

    let id = Secret::generate().unwrap();
    let vaults = Arc::new(One(Mutex::new(demo_vault(&id.public()))));
    let prompts = Arc::new(Prompts::new(Arc::new(Instant::now), Box::new(|| {})));
    let side = Arc::new(VaultSide::new(vaults.clone(), prompts));
    let mut b = Bridge::shared("1.0", side);
    let now = Instant::now();
    // Hello.
    let client = Secret::generate().unwrap();
    let key = client.public();
    let hello = format!(
        r#"{{"type":"hello","versions":[1],"key":"{}","browser":"Chrome"}}"#,
        b64(&key)
    );
    let reply = json::from_slice(&b.take(1, Route::Port, hello.as_bytes(), now).unwrap()).unwrap();
    let text = |k: &str| reply.get(k).and_then(Value::as_str).unwrap().to_owned();
    let app: [u8; 32] = base64::decode(Form::Padded, text("key"))
        .unwrap()
        .try_into()
        .unwrap();
    let sid = text("sid");
    let z = client.agree(&app).unwrap();
    let request = bridge::request_key(&z, &key, &app).unwrap();
    let reply_key = bridge::reply_key(&z, &key, &app).unwrap();
    // The proof of the identification key (INT-01.28).
    let nonce = [1u8; 12];
    let z_id = id.agree(&app).unwrap();
    let proof_key = bridge::proof_key(&z_id, &key, &app, &id.public()).unwrap();
    let proof = bridge::seal(&proof_key, &nonce, &key).unwrap();
    let check = format!(
        r#"{{"type":"check","req":5,"id_key":"{}","proof":"{}"}}"#,
        b64(&id.public()),
        b64(&proof)
    );
    let message = boxed(&request, &sid, &nonce, check.as_bytes());
    let reply = b.take(1, Route::Port, message.as_bytes(), now).unwrap();
    assert_eq!(
        opened(&reply_key, &nonce, &reply)
            .get("type")
            .and_then(Value::as_str),
        Some("check")
    );
    // The save, its content built in a buffer of its own size and sealed
    // before the probe looks.
    let head =
        br#"{"type":"logins.save","req":9,"url":"https://new.example.com/","username":"u1","password":""#;
    let tail = br#""}"#;
    let mut content = Vec::with_capacity(head.len() + PASSWORD.len() + tail.len());
    content.extend_from_slice(head);
    content.extend_from_slice(PASSWORD);
    content.extend_from_slice(tail);
    let content = SecretBytes::new(content);
    let nonce = [2u8; 12];
    let message = boxed(&request, &sid, &nonce, content.expose());
    drop(content);

    set_needle(MARKER);
    SEEN.reset();
    let reply = b.take(1, Route::Port, message.as_bytes(), now).unwrap();
    let freed = SEEN.freed.load(Relaxed);
    let with = needle_blocks();
    set_needle([0; 8]);
    assert!(freed > 0, "the probe saw nothing freed");
    assert_eq!(with, 0, "a freed block held the password");

    let reply = opened(&reply_key, &nonce, &reply);
    let entry = reply.get("entry").and_then(Value::as_object).unwrap();
    let saved = entry.get("id").and_then(Value::as_str).unwrap().to_owned();
    vaults.with(1, &mut |v, _| {
        let mut stack = vec![&v.root];
        let mut found = None;
        while let Some(g) = stack.pop() {
            found = found.or_else(|| {
                g.entries
                    .iter()
                    .find(|e| entry_id(e.uuid) == saved)
                    .map(|e| e.value("Password").to_owned())
            });
            stack.extend(g.groups.iter());
        }
        assert_eq!(found.as_deref(), Some("LD308pwQA-demo-pass"));
        Changed::Nothing
    });
    // The reader's own output: the secrets print hidden.
    let (_, secrets) =
        json::from_slice_secret(br#"{"password":"LD308pwQ"}"#, &["password"]).unwrap();
    assert_eq!(format!("{secrets:?}"), r#"{"password": [hidden]}"#);
}

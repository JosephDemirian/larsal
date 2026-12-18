//! E20-S7's checks on the same site: a browser that joins by the Recovery
//! Kit (SYN-06.16), a known browser that claims a code with its own session
//! (SYN-06.17) and the browsers of the device list (SYN-04.14). The page is
//! E20-S8a's: here the test plays it, with the recovery key of the kit and
//! the identity key a page has once it unlocked the account. Both sides of
//! the compare in their product code are larsal-sync's
//! `approval/tests/browser.rs`.

use super::*;
use larsal_crypto::sign::P256TestKey;
use larsal_proto::approval::{ApprovalClaim, ApprovalClaimed};
use larsal_proto::messages::{DeviceItem, DeviceKind, Verdict, read_device_list};
use larsal_proto::routes::{self, Match, Route};
use larsal_proto::signin;
use larsal_proto::webauthn::{
    WebRecoverySession, WebRecoverySignIn, WebRegistered, WebRegistration,
};

const KIT: &str = "/v1/recovery/challenge";
const RECOVER: &str = "/v1/web/recovery/signin";
const NEW: &str = "/v1/web/registration/challenge";
const REGISTER: &str = "/v1/web/registration";
const EXISTING: &str = "/v1/web/approvals/claim-existing";
const KEYS: &str = "/v1/account/keys";

/// A recovery session (SYN-06.16 step 2), as the page holds it.
struct Kit {
    session: WebRecoverySession,
    /// Its `Authorization` line.
    auth: String,
}

/// What the page sends for a kit whose recovery key is of `keys`.
fn by_kit(keys: &AccountKeys, account: Id, origin: &str, nonce: [u8; 32]) -> WebRecoverySignIn {
    let message = signin::web_recovery_message(origin, &nonce, &account).unwrap();
    WebRecoverySignIn {
        account_id: account,
        nonce,
        signature: sign::ed25519_sign(&recovery_seed(keys, &account), &message).unwrap(),
    }
}

/// The registration of `claim`, whose device signature covers `account`,
/// `key` and `id`.
fn signed_over(
    keys: &AccountKeys,
    claim: WebClaim,
    account: &Id,
    key: &[u8; 65],
    id: &Id,
) -> WebRegistration {
    let message = approval::device_message(account, key, id).unwrap();
    WebRegistration {
        claim,
        device_signature: pq::composite_sign(keys.identity_private_key(), &message).unwrap(),
    }
}

impl Site {
    async fn kit_nonce(&self, account: Id) -> [u8; 32] {
        let body = RecoveryChallengeRequest {
            account_id: account,
        };
        let r = self.call("POST", KIT, "", &body.to_json()).await;
        assert_eq!(r.status, 200, "{r:?}");
        Challenge::read(&r.body).unwrap().nonce
    }

    async fn recover(&self, record: &WebRecoverySignIn) -> Reply {
        self.call("POST", RECOVER, "", &record.to_json()).await
    }

    /// A recovery session of `account`: 200.
    async fn kit_of(&self, keys: &AccountKeys, account: Id) -> Kit {
        let nonce = self.kit_nonce(account).await;
        let r = self.recover(&by_kit(keys, account, ORIGIN, nonce)).await;
        assert_eq!(r.status, 200, "{r:?}");
        let session = WebRecoverySession::read(&r.body).unwrap();
        let auth = format!("Authorization: Bearer {}\r\n", b64(session.token.expose()));
        Kit { session, auth }
    }

    async fn kit(&self) -> Kit {
        self.kit_of(&self.keys, self.mac.account).await
    }

    /// The challenge of a new passkey under `kit`, and the passkey: 200.
    async fn new_passkey(&self, kit: &Kit) -> (Passkey, WebRegistrationChallenge) {
        let r = self.call("POST", NEW, &kit.auth, b"").await;
        assert_eq!(r.status, 200, "{r:?}");
        let made = WebRegistrationChallenge::read(&r.body).unwrap();
        let ids = (kit.session.registration_id, self.mac.account);
        assert_eq!((made.id, made.account_id), ids);
        (Passkey::new(made.user_handle), made)
    }

    /// The registration a page sends for `p`.
    fn right(&self, kit: &Kit, p: &Passkey, made: &WebRegistrationChallenge) -> WebRegistration {
        let claim = p.claim(&create(made.challenge));
        let id = &kit.session.registration_id;
        signed_over(&self.keys, claim, &self.mac.account, &p.public_key(), id)
    }

    async fn register(&self, kit: &Kit, record: &WebRegistration) -> Reply {
        self.call("POST", REGISTER, &kit.auth, &record.to_json())
            .await
    }

    /// The claim of `ask`'s code with the session of `auth` (SYN-06.17).
    async fn existing(&self, auth: &str, ask: &Ask) -> Reply {
        let code = ask.line.trim_end().rsplit(' ').next().unwrap();
        let body = format!(r#"{{"code":"{code}"}}"#);
        self.call("POST", EXISTING, auth, body.as_bytes()).await
    }

    /// Another account with its Mac and that Mac's `Authorization` line.
    async fn another(&self) -> (Device, String) {
        let mac = sign_up(&self.s).await;
        let nonce = challenge(&self.s, &mac.id).await.nonce;
        let r = post_sign_in(&self.s, &signed(&mac, &self.mac_origin, &nonce)).await;
        assert_eq!(r.status, 200, "{r:?}");
        let session = larsal_proto::messages::Session::read(&r.body).unwrap();
        (mac, bearer(&session))
    }

    /// The account's devices as E lists them, each with E's verdict.
    async fn listed(&self) -> Vec<(DeviceItem, Verdict)> {
        let r = self.call("GET", "/v1/devices", &self.s.auth, b"").await;
        assert_eq!(r.status, 200, "{r:?}");
        let judge = |item: DeviceItem| {
            let identity = self.keys.identity_public_key();
            let verdict = item.verdict(&self.mac.account, identity);
            (item, verdict)
        };
        let list = read_device_list(&r.body).unwrap();
        list.into_iter().map(judge).collect()
    }

    /// SYN-06.11 steps 2 to 5 for a claim of the device key `key`, both users
    /// choosing Codes match: each request's path, its line and its body.
    fn steps(&self, ask: &Ask, key: &[u8; 65]) -> [(String, String, Vec<u8>); 4] {
        let (account, e) = (&self.mac.account, &self.s.auth);
        let (_, xwing) = pq::xwing_keypair().unwrap();
        let keys_c = approval::keys_c(key, &xwing).unwrap();
        let ctx = approval::ctx(account, &ask.id).unwrap();
        let commit = approval::commitment(&ctx, &keys_c, &[0xc1; 32]).unwrap();
        let commit = commit.expose().try_into().unwrap();
        let mine: [u8; 65] = self.mac.key.public().try_into().unwrap();
        let keys_r = approval::keys_r(self.keys.identity_public_key(), &mine).unwrap();
        let message = |keys, nonce| CompareKeys { keys, nonce }.to_json();
        let identity = self.keys.identity_private_key();
        let info = approval::seal_info(account, &ask.id, key).unwrap();
        let secret = self.keys.account_secret().expose();
        let covered = approval::device_message(account, key, &ask.id).unwrap();
        let seal = ApprovalSeal {
            seal: wrap_record::make(&xwing, &info, secret, *account.as_bytes(), identity).unwrap(),
            device_signature: pq::composite_sign(identity, &covered).unwrap(),
        };
        [
            ("commit", &ask.line, CompareCommit { commit }.to_json()),
            ("keys", e, message(keys_r, [0xe1; 32])),
            ("reveal", &ask.line, message(keys_c, [0xc1; 32])),
            ("seal", e, seal.to_json()),
        ]
        .map(|(step, line, body)| {
            let path = format!("/v1/approvals/{}/{step}", ask.id);
            (path, line.clone(), body)
        })
    }

    /// Every value of every `devices` row.
    fn devices(&self) -> Vec<(String, Value)> {
        let mut all = values(&self.s, &[]);
        all.retain(|(name, _)| name.starts_with("devices."));
        all
    }

    fn count(&self, table: &str) -> i64 {
        let count = format!("SELECT count(*) FROM {table}");
        store(&self.s).query_row(&count, [], |r| r.get(0)).unwrap()
    }
}

/// SYN-06 T21, SYN-06.16: a right kit gives a recovery session and makes no
/// row. With it the page reads the account's keys and registers one passkey:
/// the browser's row is active, with the passkey's public half, the account's
/// signature and the registration id that covers it. The session has ended:
/// its token serves nothing, and the same registration makes no second row.
/// The browser signs in at once, and each Mac takes it for signed.
#[test]
fn syn06_16_t21_the_kit_makes_one_active_browser() {
    block_on(async {
        let site = Site::new().await;
        let kit = site.kit().await;
        assert_eq!(kit.session.expires, T0 + 900);
        let read = site.call("GET", KEYS, &kit.auth, b"").await;
        let of_mac = site.call("GET", KEYS, &site.s.auth, b"").await;
        assert_eq!((read.status, &read.body), (200, &of_mac.body));
        let (p, made) = site.new_passkey(&kit).await;
        assert_eq!(made.expires, T0 + 300);
        let rows = || (site.count("devices"), site.count("recovery_sessions"));
        assert_eq!(rows(), (1, 1), "no row before the registration");

        let record = site.right(&kit, &p, &made);
        let r = site.register(&kit, &record).await;
        assert_eq!(r.status, 201, "{r:?}");
        let device = WebRegistered::read(&r.body).unwrap().device_id;
        assert_eq!(rows(), (2, 0));
        assert_eq!(site.open(), [0i64; 0], "its challenge is used up");
        let blob = |bytes: &[u8]| Value::Blob(bytes.to_vec());
        let int = |n: u64| Value::Integer(i64::try_from(n).unwrap());
        let want = [
            ("id", blob(device.as_bytes())),
            ("account", blob(site.mac.account.as_bytes())),
            ("public_key", blob(&p.public_key())),
            ("kind", int(1)),
            ("credential_id", blob(&p.credential_id)),
            ("user_handle", blob(&p.user_handle)),
            ("sign_count", int(0)),
            ("backup_eligible", int(1)),
            ("backup_state", int(1)),
            ("device_signature", blob(&record.device_signature)),
            ("signed_id", blob(kit.session.registration_id.as_bytes())),
            ("prf_blob", Value::Null),
            ("name", Value::Text("Browser".to_owned())),
            ("added", int(T0)),
            ("last_seen", int(T0 / 60 * 60)),
        ];
        let row = device_row(&site.s, &p.public_key());
        assert_eq!(row, want.map(|(name, value)| (name.to_owned(), value)));

        site.register(&kit, &record).await.assert_unauthorized();
        for (method, path) in [("GET", KEYS), ("POST", NEW), ("POST", "/v1/signout")] {
            let r = site.call(method, path, &kit.auth, b"").await;
            r.assert_unauthorized();
        }
        assert_eq!(rows(), (2, 0));

        let session = site.signed_in(&p).await;
        assert_eq!(session.device_id, device);
        let auth = bearer(&session.session);
        let r = site.call("GET", "/v1/vaults", &auth, b"").await;
        assert_eq!(r.status, 200, "active with no confirm: {r:?}");
        let listed = site.listed().await;
        let of = |id: &Id| listed.iter().find(|(d, _)| d.device_id == *id).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(of(&site.mac.id).1, Verdict::Mac);
        assert_eq!(of(&device).1, Verdict::SignedBrowser);
    });
}

/// SYN-06 T21 and T24, SYN-06.16 step 5: each refused registration makes no
/// row, uses up its registration id and ends its session, so the right one
/// comes too late. A signature over another key, another id (an open
/// request's) or another account, one by another identity key, and one of
/// which only one half holds: 403. A passkey that fails WEB-03.5: 400; one
/// that is registered already: 409.
#[test]
fn syn06_16_t21_t24_a_refused_registration_makes_no_row_and_ends_its_session() {
    const ML_DSA: usize = 3309;
    block_on(async {
        let site = Site::new().await;
        let (known, _) = site.browser().await;
        let open = site.ask().await;
        let (strange, _) = account_keys(&site.mac.account);
        let cases = [
            ("another key", 403),
            ("another id", 403),
            ("another account", 403),
            ("another signer", 403),
            ("the Ed25519 half alone", 403),
            ("the ML-DSA half alone", 403),
            ("another origin", 400),
            ("another challenge", 400),
            ("no user verification", 400),
            ("a registered passkey", 409),
        ];
        for (case, status) in cases {
            let kit = site.kit().await;
            let (p, made) = site.new_passkey(&kit).await;
            let (me, key) = (site.mac.account, p.public_key());
            let id = kit.session.registration_id;
            let call = create(made.challenge);
            let over = |by: &AccountKeys, account: &Id, key: &[u8; 65], id: &Id| {
                signed_over(by, p.claim(&call), account, key, id)
            };
            let right = site.right(&kit, &p, &made);
            let for_known = over(&site.keys, &me, &known.public_key(), &id);
            let mixed = |from: usize, to: usize| {
                let mut record = right.clone();
                let half = &for_known.device_signature[from..to];
                record.device_signature[from..to].copy_from_slice(half);
                record
            };
            let claimed = |call: Call| WebRegistration {
                claim: p.claim(&call),
                ..right.clone()
            };
            let record = match case {
                "another key" => for_known.clone(),
                "another id" => over(&site.keys, &me, &key, &open.id),
                "another account" => over(&site.keys, &X, &key, &id),
                "another signer" => over(&strange, &me, &key, &id),
                "the Ed25519 half alone" => mixed(0, ML_DSA),
                "the ML-DSA half alone" => mixed(ML_DSA, 3373),
                "another origin" => claimed(Call {
                    origin: OTHER_ORIGIN.to_owned(),
                    ..call.clone()
                }),
                "another challenge" => claimed(create([9; 32])),
                "no user verification" => claimed(Call {
                    flags: UP | BE | BS | AT,
                    ..call.clone()
                }),
                _ => signed_over(
                    &site.keys,
                    known.claim(&call),
                    &me,
                    &known.public_key(),
                    &id,
                ),
            };
            let before = values(&site.s, &["challenges", "recovery_sessions"]);
            let r = site.register(&kit, &record).await;
            let word = match status {
                400 => "bad_request",
                403 => "forbidden",
                _ => "conflict",
            };
            assert_eq!(r.status, status, "{case}: {r:?}");
            r.assert_error(status, word);
            site.register(&kit, &right).await.assert_unauthorized();
            let r = site.call("GET", KEYS, &kit.auth, b"").await;
            r.assert_unauthorized();
            assert_eq!(values(&site.s, &[]), before, "{case}: no row is left");
        }
    });
}

/// SYN-06.16 step 5 and WEB-03 T08: a body that is no WebRegistration gets
/// 400 and changes nothing: the session, its id and its challenge go on, and
/// the right registration then passes, a field more in it ignored.
#[test]
fn syn06_16_t21_a_body_that_does_not_read_changes_nothing() {
    block_on(async {
        let site = Site::new().await;
        let kit = site.kit().await;
        let (p, made) = site.new_passkey(&kit).await;
        let record = site.right(&kit, &p, &made).to_json();
        let before = values(&site.s, &[]);
        let send = async |body: &[u8]| site.call("POST", REGISTER, &kit.auth, body).await;
        for body in [&b""[..], b"[]", b"{}", &record[..record.len() - 1]] {
            send(body).await.assert_error(400, "bad_request");
        }
        for (name, lengths) in [
            ("credential_id", &[15, 1024][..]),
            ("client_data_json", &[0, 4097]),
            ("attestation_object", &[0, 16_385]),
            ("device_signature", &[0, 64, 3372, 3374]),
        ] {
            let missing = send(&edit(&record, name, None)).await;
            missing.assert_error(400, "bad_request");
            for length in lengths {
                let body = edit(&record, name, Some(&b64(&vec![1; *length])));
                let r = send(&body).await;
                assert_eq!(r.status, 400, "{name} of {length}");
            }
        }
        for name in [None, Some(""), Some(&*"a".repeat(65)), Some("a\\nb")] {
            let r = send(&edit(&record, "device_name", name)).await;
            r.assert_error(400, "bad_request");
        }
        assert_eq!(values(&site.s, &[]), before);
        let more = swap(&record, b"{", br#"{"later":[1],"#);
        assert_eq!(send(&more).await.status, 201);
    });
}

/// SYN-06 T21, LD-871: neither recovery signature passes at the other route.
/// Nor does one over another origin or another nonce, one of another seed, a
/// nonce of another kind, for another account, used before or 300 s old, nor
/// any for an account without keys or one nobody has: 401, one answer for
/// every reason, and no recovery session.
#[test]
fn syn06_16_t21_a_recovery_sign_in_takes_its_own_signature_only() {
    block_on(async {
        let site = Site::new().await;
        let (me, keys) = (site.mac.account, &site.keys);
        let refused = async |record: &WebRecoverySignIn, case: &str| {
            let r = site.recover(record).await;
            assert_eq!(r.status, 401, "{case}: {r:?}");
            r.assert_unauthorized();
            assert_eq!(site.count("recovery_sessions"), 0, "{case}");
        };
        let key = P256TestKey::new().unwrap();
        let device: [u8; 65] = key.public().try_into().unwrap();
        for origin in [ORIGIN, &site.mac_origin, "https://127.0.0.1:1"] {
            let nonce = site.kit_nonce(me).await;
            let message = signin::recovery_message(origin, &nonce, &me, &device).unwrap();
            let seed = recovery_seed(keys, &me);
            let record = WebRecoverySignIn {
                account_id: me,
                nonce,
                signature: sign::ed25519_sign(&seed, &message).unwrap(),
            };
            refused(&record, "the Mac's signature").await;
            let nonce = site.kit_nonce(me).await;
            let record = RecoverySignIn {
                account_id: me,
                nonce,
                device_public_key: device,
                device_name: "Mac".to_owned(),
                signature: by_kit(keys, me, origin, nonce).signature,
            };
            let r = site
                .call("POST", "/v1/recovery/signin", "", &record.to_json())
                .await;
            r.assert_unauthorized();
        }
        assert_eq!(site.count("devices"), 1);
        for origin in [
            OTHER_ORIGIN,
            "https://site-a.test",
            "https://site-a.test:443",
        ] {
            let nonce = site.kit_nonce(me).await;
            refused(&by_kit(keys, me, origin, nonce), origin).await;
        }
        let nonce = site.kit_nonce(me).await;
        let of_another = by_kit(keys, me, ORIGIN, [7; 32]).signature;
        let record = WebRecoverySignIn {
            signature: of_another,
            ..by_kit(keys, me, ORIGIN, nonce)
        };
        refused(&record, "a signature of another nonce").await;
        refused(&by_kit(keys, me, ORIGIN, nonce), "a nonce used before").await;
        let nonce = site.kit_nonce(me).await;
        let (strange, _) = account_keys(&me);
        refused(&by_kit(&strange, me, ORIGIN, nonce), "another seed").await;
        let mac = challenge(&site.s, &site.mac.id).await.nonce;
        let ask = site.ask().await;
        for (nonce, case) in [
            (mac, "a device's nonce"),
            (site.nonce().await, "a passkey sign-in's"),
            (site.registration(&ask).await.challenge, "a registration's"),
            ([5; 32], "a nonce nobody drew"),
        ] {
            refused(&by_kit(keys, me, ORIGIN, nonce), case).await;
        }
        let (keyless, _) = site.another().await;
        for (account, case) in [
            (keyless.account, "an account without keys"),
            (X, "an account nobody has"),
        ] {
            let nonce = site.kit_nonce(account).await;
            refused(&by_kit(keys, account, ORIGIN, nonce), case).await;
            let nonce = site.kit_nonce(account).await;
            refused(&by_kit(keys, me, ORIGIN, nonce), "another's nonce").await;
        }
        let (early, late) = (site.kit_nonce(me).await, site.kit_nonce(me).await);
        set_clock(&site.s, T0 + 300);
        refused(&by_kit(keys, me, ORIGIN, late), "300 s").await;
        set_clock(&site.s, T0 + 299);
        let r = site.recover(&by_kit(keys, me, ORIGIN, early)).await;
        assert_eq!(r.status, 200, "{r:?}");
    });
}

/// SYN-06.16 step 3, SYN-04 T18's recovery part, WEB-03 T08 and SYN-01 T25:
/// at every session route but its own four a recovery session's token gets
/// the very answer of a token nobody has, and nothing changes. No other
/// session reaches the two registration routes.
#[test]
fn syn06_16_t21_a_recovery_session_serves_four_routes_only() {
    block_on(async {
        let site = Site::new().await;
        let (_, browser) = site.browser().await;
        let ask = site.ask().await;
        let kit = site.kit().await;
        let nobody = format!("Authorization: Bearer {}\r\n", b64(&[7; 32]));
        let (vault, own) = (
            format!("/v1/vaults/{X}"),
            format!("/v1/approvals/{}", ask.id),
        );
        let before = values(&site.s, &[]);
        for (method, path) in [
            ("GET", "/v1/devices".to_owned()),
            ("DELETE", format!("/v1/devices/{}", site.mac.id)),
            ("POST", "/v1/devices/signout-everywhere".to_owned()),
            ("GET", "/v1/vaults".to_owned()),
            ("GET", vault.clone()),
            ("PUT", vault.clone()),
            ("GET", format!("{vault}/keypart")),
            ("PUT", format!("{vault}/keypart")),
            ("PUT", KEYS.to_owned()),
            ("POST", "/v1/approvals".to_owned()),
            ("GET", own.clone()),
            ("DELETE", own.clone()),
            ("POST", format!("{own}/keys")),
            ("POST", format!("{own}/seal")),
            ("GET", "/v1/groups".to_owned()),
            ("POST", "/v1/groups".to_owned()),
            ("GET", format!("/v1/groups/{X}/entries/1")),
            ("POST", format!("/v1/groups/{X}/entries")),
            ("POST", EXISTING.to_owned()),
            ("GET", "/v1/web/prf".to_owned()),
            ("PUT", "/v1/web/prf".to_owned()),
        ] {
            let r = site.call(method, &path, &kit.auth, b"{}").await;
            assert_eq!(r.status, 401, "{method} {path}: {r:?}");
            r.assert_unauthorized();
            let unknown = site.call(method, &path, &nobody, b"{}").await;
            unknown.assert_unauthorized();
        }
        for (method, path) in [("POST", NEW), ("POST", REGISTER)] {
            for auth in [&nobody, &String::new(), &site.s.auth, &browser, &ask.line] {
                let r = site.call(method, path, auth, b"{}").await;
                r.assert_unauthorized();
            }
        }
        assert_eq!(values(&site.s, &[]), before);
        let twice = format!("{0}{0}", kit.auth);
        site.call("GET", KEYS, &twice, b"")
            .await
            .assert_unauthorized();

        assert_eq!(site.call("GET", KEYS, &kit.auth, b"").await.status, 200);
        assert_eq!(site.call("POST", NEW, &kit.auth, b"").await.status, 200);
        let r = site.call("POST", "/v1/signout", &kit.auth, b"").await;
        assert_eq!(r.status, 204, "{r:?}");
        assert_eq!((site.count("recovery_sessions"), site.open()), (0, vec![]));
        let r = site.call("GET", KEYS, &kit.auth, b"").await;
        r.assert_unauthorized();
    });
}

/// SYN-06.16 step 2 and WEB-03 T04: a recovery session ends 15 minutes after
/// it was made, used every minute or never, and its registration id with it.
/// A registration challenge lives 300 s, and never past its session; a new
/// one replaces the one before; a nonce of another kind, or of another
/// registration, is none.
#[test]
fn syn06_16_t21_a_recovery_session_and_its_challenge_end_in_time() {
    block_on(async {
        let site = Site::new().await;
        let (used, idle) = (site.kit().await, site.kit().await);
        for second in (0..900).step_by(60).chain([899]) {
            set_clock(&site.s, T0 + second);
            let r = site.call("GET", KEYS, &used.auth, b"").await;
            assert_eq!(r.status, 200, "{second} s");
        }
        let (p, made) = site.new_passkey(&idle).await;
        assert_eq!(made.expires, T0 + 900, "not past its session");
        let record = site.right(&idle, &p, &made);
        set_clock(&site.s, T0 + 900);
        for kit in [&used, &idle] {
            for (method, path) in [("GET", KEYS), ("POST", NEW), ("POST", "/v1/signout")] {
                let r = site.call(method, path, &kit.auth, b"").await;
                r.assert_unauthorized();
            }
        }
        site.register(&idle, &record).await.assert_unauthorized();
        assert_eq!(site.count("devices"), 1);

        // 300 s, and one use.
        for (wait, status) in [(299, 201), (300, 400)] {
            set_clock(&site.s, T0 + 900);
            let kit = site.kit().await;
            let (p, made) = site.new_passkey(&kit).await;
            set_clock(&site.s, T0 + 900 + wait);
            let r = site.register(&kit, &site.right(&kit, &p, &made)).await;
            assert_eq!(r.status, status, "{wait} s: {r:?}");
        }
        set_clock(&site.s, T0 + 900);
        let kit = site.kit().await;
        let (p, replaced) = site.new_passkey(&kit).await;
        site.new_passkey(&kit).await;
        let r = site.register(&kit, &site.right(&kit, &p, &replaced)).await;
        r.assert_error(400, "bad_request");
        // Another kit's challenge, and a nonce of each other kind.
        let (other, kit) = (site.kit().await, site.kit().await);
        let (_, elsewhere) = site.new_passkey(&other).await;
        site.new_passkey(&kit).await;
        let record = site.right(&kit, &p, &elsewhere);
        let r = site.register(&kit, &record).await;
        r.assert_error(400, "bad_request");
        let nonces = [
            site.nonce().await,
            site.kit_nonce(site.mac.account).await,
            challenge(&site.s, &site.mac.id).await.nonce,
        ];
        for nonce in nonces {
            let kit = site.kit().await;
            let record = signed_over(
                &site.keys,
                p.claim(&create(nonce)),
                &site.mac.account,
                &p.public_key(),
                &kit.session.registration_id,
            );
            let r = site.register(&kit, &record).await;
            r.assert_error(400, "bad_request");
        }
    });
}

/// SYN-04.9 with SYN-06.16: sign out everywhere ends every recovery session
/// of the account with its challenge, as every other session; another
/// account's stays.
#[test]
fn syn04_9_sign_out_everywhere_ends_the_accounts_recovery_sessions() {
    block_on(async {
        let site = Site::new().await;
        let (mac, auth) = site.another().await;
        let (keys, record) = account_keys(&mac.account);
        let pre = format!("{auth}If-None-Match: *\r\n");
        let r = site.call("PUT", KEYS, &pre, &record.to_json()).await;
        assert_eq!(r.status, 201, "{r:?}");
        let theirs = site.kit_of(&keys, mac.account).await;
        let mine = [site.kit().await, site.kit().await];
        site.new_passkey(&mine[0]).await;
        let everywhere = "/v1/devices/signout-everywhere";
        let r = site.call("POST", everywhere, &site.s.auth, b"").await;
        assert_eq!(r.status, 204, "{r:?}");
        for kit in &mine {
            let r = site.call("GET", KEYS, &kit.auth, b"").await;
            r.assert_unauthorized();
        }
        assert_eq!((site.count("recovery_sessions"), site.open()), (1, vec![]));
        let r = site.call("GET", KEYS, &theirs.auth, b"").await;
        assert_eq!((r.status, r.body), (200, record.to_json()));
    });
}

/// SYN-06 T22, SYN-06.17: a browser that signed in claims E's code with its
/// own session. E sees that browser's key and name; the compare and the seal
/// run as for any claim; the browser reads the seal, and its confirm with the
/// same session ends the request. The account has one row of it throughout,
/// byte for byte the same, and the browser is never pending. Before that
/// confirm, another browser's read, active or pending, gets 403 and changes
/// no row (C1 F2).
#[test]
fn syn06_17_t22_a_known_browser_claims_a_code_and_its_row_stays() {
    block_on(async {
        let site = Site::new().await;
        let (p, auth) = site.browser().await;
        let (key, device) = (p.public_key(), session_device(&site, &p));
        let row = device_row(&site.s, &key);
        let ask = site.ask().await;
        let own = format!("/v1/approvals/{}", ask.id);
        let r = site.existing(&auth, &ask).await;
        assert_eq!(r.status, 201, "{r:?}");
        let claimed = ApprovalClaimed::read(&r.body).unwrap();
        let want = (ask.id, site.mac.account, T0 + 900);
        let got = (claimed.approval_id, claimed.account_id, claimed.expires);
        assert_eq!(got, want);
        let state = async |line: &str| {
            let r = site.call("GET", &own, line, b"").await;
            assert_eq!(r.status, 200, "{r:?}");
            ApprovalState::read(&r.body).unwrap()
        };
        let seen = state(&site.s.auth).await;
        assert_eq!(seen.device_public_key, Some(key));
        assert_eq!(seen.device_name.as_deref(), Some("Browser"));
        // It confirms nothing before the seal.
        let r = site.call("GET", &own, &auth, b"").await;
        r.assert_error(403, "forbidden");

        let r = site.seal(&ask, &key, &key).await;
        assert_eq!(r.status, 204, "{r:?}");
        let vaults = async || site.call("GET", "/v1/vaults", &auth, b"").await.status;
        assert_eq!(vaults().await, 200, "never pending");
        assert_eq!(site.listed().await.len(), 2);
        let (_, sealed_for) = state(&ask.line).await.seal.unwrap();
        assert_eq!(sealed_for, device);
        // C1 F2: another browser's read, active or pending, confirms nothing
        // and changes no row; the claimant's then confirms.
        let (_, second) = site.browser().await;
        let (_, waiting) = site.pending().await;
        let pending = bearer(&site.signed_in(&waiting).await.session);
        let before = values(&site.s, &[]);
        for other in [&second, &pending] {
            let r = site.call("GET", &own, other, b"").await;
            r.assert_error(403, "forbidden");
            assert_eq!(values(&site.s, &[]), before, "every row unchanged");
        }
        assert_eq!(state(&auth).await.seal.map(|(_, d)| d), Some(device));
        assert_eq!(device_row(&site.s, &key), row);
        // The second browser's and the pending one's rows, and the pending
        // one's request.
        assert_eq!((site.count("devices"), site.count("approvals")), (4, 1));
        assert_eq!(vaults().await, 200);
        let r = site.call("GET", &own, &site.s.auth, b"").await;
        r.assert_error(404, "not_found");
    });
}

/// SYN-06 T22 and SYN-04 T21: at claim-existing a code nobody has, one past
/// its 15 minutes and one of another account's Mac all get the same 401, and
/// that account's request stays open and unclaimed: its own Mac claims it. A
/// request that is claimed already: 409, and it ends. A Mac's session and a
/// pending browser's: 403; a recovery session's and none: 401.
#[test]
fn syn06_17_t22_the_refusals_of_claim_existing() {
    block_on(async {
        let site = Site::new().await;
        let (p, auth) = site.browser().await;
        let row = device_row(&site.s, &p.public_key());
        let code_refused = |r: &Reply| {
            r.assert_error(401, "unauthorized");
            assert_eq!(r.header("www-authenticate"), Some("Approval"));
        };
        let nobody = Ask {
            id: X,
            line: approval_line(&random::bytes(approval::CODE_BYTES).unwrap()),
        };
        code_refused(&site.existing(&auth, &nobody).await);

        // F's request.
        let (_, of_f) = site.another().await;
        let code = random::bytes(approval::CODE_BYTES).unwrap();
        let body = ApprovalCreate {
            code_hash: approval::code_hash(&code).unwrap(),
        };
        let r = site
            .call("POST", "/v1/approvals", &of_f, &body.to_json())
            .await;
        assert_eq!(r.status, 201, "{r:?}");
        let theirs = Ask {
            id: ApprovalStart::read(&r.body).unwrap().approval_id,
            line: approval_line(&code),
        };
        let before = values(&site.s, &[]);
        code_refused(&site.existing(&auth, &theirs).await);
        assert_eq!(values(&site.s, &[]), before, "open and unclaimed");
        let mac_claims = async |ask: &Ask| {
            let claim = ApprovalClaim {
                device_public_key: P256TestKey::new().unwrap().public().try_into().unwrap(),
                device_name: "Mac 2".to_owned(),
            };
            let path = "/v1/approvals/claim";
            site.call("POST", path, &ask.line, &claim.to_json()).await
        };
        assert_eq!(mac_claims(&theirs).await.status, 201);
        // Claimed by its own Mac, it is still another account's: the same
        // 401, and it stays as it is.
        let before = values(&site.s, &[]);
        code_refused(&site.existing(&auth, &theirs).await);
        assert_eq!(values(&site.s, &[]), before, "claimed and untouched");

        // Claimed already: by a Mac, and by this browser.
        for by_mac in [true, false] {
            let ask = site.ask().await;
            let first = match by_mac {
                true => mac_claims(&ask).await,
                false => site.existing(&auth, &ask).await,
            };
            assert_eq!(first.status, 201, "{first:?}");
            let r = site.existing(&auth, &ask).await;
            r.assert_error(409, "conflict");
            code_refused(&site.existing(&auth, &ask).await);
            let own = format!("/v1/approvals/{}", ask.id);
            let r = site.call("GET", &own, &site.s.auth, b"").await;
            r.assert_error(404, "not_found");
        }

        // The other sessions.
        let ask = site.ask().await;
        let (_, waiting) = site.pending().await;
        let pending = bearer(&site.signed_in(&waiting).await.session);
        let kit = site.kit().await;
        let before = values(&site.s, &[]);
        for other in [&site.s.auth, &pending] {
            let r = site.existing(other, &ask).await;
            r.assert_error(403, "forbidden");
        }
        for other in [&kit.auth, &String::new(), &ask.line] {
            site.existing(other, &ask).await.assert_unauthorized();
        }
        for body in [&b""[..], b"{}", br#"{"code":""}"#, br#"{"code":"a"}"#] {
            let r = site.call("POST", EXISTING, &auth, body).await;
            r.assert_error(400, "bad_request");
        }
        assert_eq!(values(&site.s, &[]), before);

        // 15 minutes: the code ends, the browser's session, used, does not.
        for second in [600, 899] {
            set_clock(&site.s, T0 + second);
            let r = site.call("GET", "/v1/vaults", &auth, b"").await;
            assert_eq!(r.status, 200, "{r:?}");
        }
        set_clock(&site.s, T0 + 900);
        code_refused(&site.existing(&auth, &ask).await);
        set_clock(&site.s, T0);
        assert_eq!(device_row(&site.s, &p.public_key())[..14], row[..14]);
    });
}

/// SYN-06.17 with SYN-06.11 and SYN-04.8: a request that a known browser
/// claimed and that then ends (a seal over another key, Codes differ, a
/// second claim) leaves that browser's row as it was. A browser revoked
/// before the seal takes its request with it, and nothing is sealed to it.
#[test]
fn syn06_17_t22_a_request_that_ends_leaves_the_browsers_row() {
    block_on(async {
        let site = Site::new().await;
        let (p, auth) = site.browser().await;
        let (other, _) = site.browser().await;
        let key = p.public_key();
        let row = device_row(&site.s, &key);
        let gone = async |ask: &Ask| {
            let own = format!("/v1/approvals/{}", ask.id);
            let r = site.call("GET", &own, &site.s.auth, b"").await;
            r.assert_error(404, "not_found");
            assert_eq!(site.count("approvals"), 0);
        };

        let ask = site.ask().await;
        assert_eq!(site.existing(&auth, &ask).await.status, 201);
        let r = site.seal(&ask, &key, &other.public_key()).await;
        r.assert_error(403, "forbidden");
        gone(&ask).await;

        let ask = site.ask().await;
        assert_eq!(site.existing(&auth, &ask).await.status, 201);
        assert_eq!(site.seal(&ask, &key, &key).await.status, 204);
        let own = format!("/v1/approvals/{}", ask.id);
        let r = site.call("DELETE", &own, &ask.line, b"").await;
        assert_eq!(r.status, 204, "{r:?}");
        gone(&ask).await;
        assert_eq!(device_row(&site.s, &key), row);
        let r = site.call("GET", "/v1/vaults", &auth, b"").await;
        assert_eq!(r.status, 200, "{r:?}");

        let ask = site.ask().await;
        assert_eq!(site.existing(&auth, &ask).await.status, 201);
        let path = format!("/v1/devices/{}", session_device(&site, &p));
        let r = site.call("DELETE", &path, &site.s.auth, b"").await;
        assert_eq!(r.status, 204, "{r:?}");
        gone(&ask).await;
        site.call("GET", &own, &ask.line, b"")
            .await
            .assert_error(401, "unauthorized");
    });
}

/// SYN-06 T20 and T22, AT-M10: the `devices` rows are read after every
/// request of both ways in. A browser that joins by a code has no row until
/// E's seal makes it, and its confirm changes none; one that comes back
/// changes none with any request, its seal and its confirm included.
#[test]
fn syn06_15_syn06_17_the_rows_after_every_request() {
    block_on(async {
        let site = Site::new().await;
        let e = &site.s.auth;
        let alone = site.devices();
        let unchanged = |step: &str, rows: &[(String, Value)]| {
            assert!(site.devices() == rows, "{step} changed a row");
        };

        let ask = site.ask().await;
        unchanged("the request", &alone);
        let made = site.registration(&ask).await;
        unchanged("the challenge", &alone);
        let p = Passkey::new(made.user_handle);
        let r = site.claim(&ask, &p.claim(&create(made.challenge))).await;
        assert_eq!(r.status, 201, "{r:?}");
        unchanged("the claim", &alone);
        for (path, line, body) in site.steps(&ask, &p.public_key()) {
            let r = site.call("POST", &path, &line, &body).await;
            assert_eq!(r.status, 204, "{path}: {r:?}");
            match path.ends_with("/seal") {
                false => unchanged(&path, &alone),
                true => assert_eq!(site.devices().len(), alone.len() * 2),
            }
        }
        let auth = bearer(&site.signed_in(&p).await.session);
        let two = site.devices();
        let own = format!("/v1/approvals/{}", ask.id);
        assert_eq!(site.call("GET", &own, &auth, b"").await.status, 200);
        unchanged("the confirm", &two);

        let ask = site.ask().await;
        assert_eq!(site.existing(&auth, &ask).await.status, 201);
        unchanged("the claim with a session", &two);
        for (path, line, body) in site.steps(&ask, &p.public_key()) {
            let r = site.call("POST", &path, &line, &body).await;
            assert_eq!(r.status, 204, "{path}: {r:?}");
            unchanged(&path, &two);
        }
        let own = format!("/v1/approvals/{}", ask.id);
        for line in [&ask.line, e, &auth] {
            assert_eq!(site.call("GET", &own, line, b"").await.status, 200);
            unchanged("a look at the seal", &two);
        }
        assert_eq!(site.call("GET", &own, e, b"").await.status, 404, "ended");
    });
}

/// SYN-04 T19's server half and T16 for a browser: the list gives each
/// browser, by a code or by the kit, its kind, its key, the account's
/// signature and the id it covers, and a Mac `""` for the three; a pending
/// browser is not in it. A revoked browser's session and passkey end, one
/// by the kit as one by a code.
#[test]
fn syn04_14_t19_the_list_names_each_browser_with_its_proof() {
    block_on(async {
        let site = Site::new().await;
        let (by_code, _) = site.browser().await;
        let kit = site.kit().await;
        let (by_kit, made) = site.new_passkey(&kit).await;
        let record = site.right(&kit, &by_kit, &made);
        assert_eq!(site.register(&kit, &record).await.status, 201);
        site.pending().await;
        let listed = site.listed().await;
        assert_eq!(listed.len(), 3, "the pending one is not listed");
        for (item, verdict) in &listed {
            match &item.kind {
                DeviceKind::Mac => {
                    assert_eq!((item.device_id, item.this_device), (site.mac.id, true));
                    assert_eq!(*verdict, Verdict::Mac);
                }
                DeviceKind::Browser(proof) => {
                    let proof = proof.as_ref().unwrap();
                    let p = [&by_code, &by_kit]
                        .into_iter()
                        .find(|p| p.public_key() == proof.public_key)
                        .unwrap();
                    assert_eq!(item.device_id, session_device(&site, p));
                    assert_eq!(*verdict, Verdict::SignedBrowser);
                    assert_eq!((&*item.name, item.this_device), ("Browser", false));
                }
            }
        }
        for p in [&by_code, &by_kit] {
            let auth = bearer(&site.signed_in(p).await.session);
            let path = format!("/v1/devices/{}", session_device(&site, p));
            let r = site.call("DELETE", &path, &site.s.auth, b"").await;
            assert_eq!(r.status, 204, "{r:?}");
            let r = site.call("GET", "/v1/vaults", &auth, b"").await;
            r.assert_unauthorized();
            let r = site.sign_in(&p.sign_in(&get(site.nonce().await))).await;
            r.assert_unauthorized();
        }
        assert_eq!(site.listed().await.len(), 1);
    });
}

/// SYN-04.10, SYN-04.15 and SYN-02.3 after both of E20-S7's ways in: a
/// recovery session's row is its token's SHA-256, its account, its
/// registration id and its end. No file of the store and no log line holds
/// the token, a code, the recovery signature, the client data, the
/// attestation object, or the account's secret or private keys; no row keeps
/// a nonce that was used.
#[test]
fn syn04_15_only_the_cards_values_after_a_kit_and_a_later_visit() {
    block_on(async {
        let site = Site::new().await;
        let nonce = site.kit_nonce(site.mac.account).await;
        let recovery = by_kit(&site.keys, site.mac.account, ORIGIN, nonce);
        let r = site.recover(&recovery).await;
        let session = WebRecoverySession::read(&r.body).unwrap();
        let auth = format!("Authorization: Bearer {}\r\n", b64(session.token.expose()));
        let first = Kit { session, auth };
        let (p, made) = site.new_passkey(&first).await;
        let record = site.right(&first, &p, &made);
        assert_eq!(site.register(&first, &record).await.status, 201);
        let visit = bearer(&site.signed_in(&p).await.session);
        let ask = site.ask().await;
        assert_eq!(site.existing(&visit, &ask).await.status, 201);
        let key = p.public_key();
        assert_eq!(site.seal(&ask, &key, &key).await.status, 204);
        let open = site.kit().await;

        let all = values(&site.s, &[]);
        let blob = |bytes: &[u8]| Value::Blob(bytes.to_vec());
        let sessions: Vec<_> = all
            .iter()
            .filter(|(name, _)| name.starts_with("recovery_sessions."))
            .map(|(name, value)| (&name["recovery_sessions.".len()..], value.clone()))
            .collect();
        let id = open.session.registration_id;
        let want = [
            ("hash", blob(&sha256(open.session.token.expose()))),
            ("account", blob(site.mac.account.as_bytes())),
            ("registration", blob(id.as_bytes())),
            ("expires", Value::Integer(i64::try_from(T0 + 900).unwrap())),
        ];
        assert_eq!(sessions, want);
        let claimants = all.iter().filter(|(n, _)| n == "approvals.claimant");
        let device = blob(session_device(&site, &p).as_bytes());
        assert_eq!(claimants.map(|(_, v)| v).collect::<Vec<_>>(), [&device]);

        let typed = ask.line.trim_end().rsplit(' ').next().unwrap();
        let code = approval::read_code(typed).unwrap();
        let seed = recovery_seed(&site.keys, &site.mac.account);
        let secret: [(&str, &[u8]); 11] = [
            ("the ended session's token", first.session.token.expose()),
            ("the open session's token", open.session.token.expose()),
            ("the code", code.expose()),
            ("the code as typed", typed.as_bytes()),
            ("the recovery signature", &recovery.signature),
            ("the client data", &record.claim.client_data_json),
            ("the attestation object", &record.claim.attestation_object),
            ("the account secret", site.keys.account_secret().expose()),
            (
                "the identity key",
                site.keys.identity_private_key().expose(),
            ),
            ("the recovery seed", seed.expose()),
            ("a nonce that was used", &nonce),
        ];
        let mut texts: Vec<(String, Vec<u8>)> = Vec::new();
        for (name, value) in &all {
            match value {
                Value::Blob(bytes) => texts.push((name.clone(), bytes.clone())),
                Value::Text(text) => texts.push((name.clone(), text.clone().into_bytes())),
                _ => {}
            }
        }
        for (name, bytes) in &texts {
            assert!(!bytes.windows(32).any(|w| w == made.challenge), "{name}");
        }
        for file in ["store.sqlite", "store.sqlite-wal"] {
            let bytes = std::fs::read(site.s.data.0.join(file)).unwrap();
            texts.push((file.to_owned(), bytes));
        }
        let (log, _) = site.s.seams.as_ref().unwrap().requests();
        assert!(log.iter().any(|line| line.contains("web_registration 201")));
        texts.push(("the log".to_owned(), log.join("\n").into_bytes()));
        // C2-6: every line the log took, the request lines and all others.
        let lines = site.s.seams.as_ref().unwrap().log_lines();
        assert!(
            lines
                .iter()
                .any(|line| line.contains("web_registration 201"))
        );
        texts.push(("the log's lines".to_owned(), lines.join("\n").into_bytes()));
        for (what, bytes) in secret {
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            for form in [bytes.to_vec(), hex.into_bytes(), b64(bytes).into_bytes()] {
                for (place, text) in &texts {
                    // A deleted row may stay in the store's free pages until
                    // they are written again: nonces are no secret then.
                    if what == "a nonce that was used" && place.starts_with("store.sqlite") {
                        continue;
                    }
                    let found = text.windows(form.len()).any(|w| w == form);
                    assert!(!found, "{what} is in {place}");
                }
            }
        }
    });
}

/// WEB-03 T08 and SYN-01 T25 for E20-S7's four routes: every other method is
/// 405 with `Allow: POST`; the 11th request in a minute to each of the two
/// sign-in routes gets 429 and the other two go on; without a web vault none
/// of the four is served.
#[test]
fn web03_8_t08_t25_methods_limits_and_no_web_vault() {
    block_on(async {
        let site = Site::at(ORIGIN, Config::default()).await;
        for path in [RECOVER, NEW, REGISTER, EXISTING] {
            for method in ["GET", "PUT", "DELETE", "PATCH", "OPTIONS"] {
                let r = site.call(method, path, &site.s.auth, b"").await;
                r.assert_error(405, "method_not_allowed");
                assert_eq!(r.header("allow"), Some("POST"), "{method} {path}");
            }
        }
        let mut now = T0 + 60;
        for (path, status, limited) in [
            (RECOVER, 400, true),
            (EXISTING, 401, true),
            (NEW, 401, false),
            (REGISTER, 401, false),
        ] {
            now += 60;
            set_clock(&site.s, now);
            for n in 1..=10 {
                let r = site.call("POST", path, "", b"").await;
                assert_eq!(r.status, status, "{path} {n}");
            }
            let r = site.call("POST", path, "", b"").await;
            assert_eq!(r.status, if limited { 429 } else { status }, "{path}");
        }
        let s = start_bare(Config::default()).await;
        for path in [RECOVER, NEW, REGISTER, EXISTING] {
            for method in ["POST", "GET"] {
                let r = exchange(&s, &request(method, path, "", b"")).await;
                r.assert_error(404, "not_found");
            }
        }
    });
}

/// A Mac that claimed `ask`, that E sealed, and that signed in and has not
/// confirmed: its `Authorization` line (SYN-06.11 steps 2 to 5 with a Mac's
/// claim; Checker 1's `c1_pending_mac` of round 1).
async fn pending_mac(site: &Site, ask: &Ask) -> String {
    let key = P256TestKey::new().unwrap();
    let device: [u8; 65] = key.public().try_into().unwrap();
    let claim = ApprovalClaim {
        device_public_key: device,
        device_name: "Mac 2".to_owned(),
    };
    let path = "/v1/approvals/claim";
    let r = site.call("POST", path, &ask.line, &claim.to_json()).await;
    assert_eq!(r.status, 201, "{r:?}");
    for (path, line, body) in site.steps(ask, &device) {
        let r = site.call("POST", &path, &line, &body).await;
        assert_eq!(r.status, 204, "{path}: {r:?}");
    }
    let own = format!("/v1/approvals/{}", ask.id);
    let r = site.call("GET", &own, &ask.line, b"").await;
    assert_eq!(r.status, 200, "{r:?}");
    let (_, id) = ApprovalState::read(&r.body).unwrap().seal.unwrap();
    let account = site.mac.account;
    let mac = Device { key, id, account };
    let nonce = challenge(&site.s, &mac.id).await.nonce;
    let r = post_sign_in(&site.s, &signed(&mac, &site.mac_origin, &nonce)).await;
    assert_eq!(r.status, 200, "{r:?}");
    bearer(&larsal_proto::messages::Session::read(&r.body).unwrap())
}

/// The eight callers of the table below.
const KINDS: [&str; 8] = [
    "none",
    "a token nobody has",
    "the code",
    "a recovery session",
    "E",
    "a pending Mac",
    "a browser",
    "a pending browser",
];

/// What one of [`KINDS`] gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Want {
    /// Served, with this status.
    Is(u16),
    /// 401, `WWW-Authenticate: Bearer`: the answer to no session.
    Bearer,
    /// 401, `WWW-Authenticate: Approval`: the answer to no live code.
    Approval,
    /// Refused with this status and its error code.
    No(u16),
}

/// The `Authorization` line of `kind` on `site`; `other` is an open request
/// whose code is the code's.
async fn caller_of(site: &Site, kind: &str, other: &Ask) -> String {
    match kind {
        "none" => String::new(),
        "a token nobody has" => format!("Authorization: Bearer {}\r\n", b64(&[7; 32])),
        "the code" => other.line.clone(),
        "a recovery session" => site.kit().await.auth,
        "E" => site.s.auth.clone(),
        "a pending Mac" => pending_mac(site, &site.ask().await).await,
        "a browser" => site.browser().await.1,
        _ => bearer(&site.signed_in(&site.pending().await.1).await.session),
    }
}

/// What each of [`KINDS`] gets at `route` with the request of
/// [`syn04_13_syn06_16_every_caller_meets_every_route`]. No arm is `_`: a
/// route that a later story adds does not build here until it has its row.
fn answers(route: Route) -> [Want; 8] {
    use Want::{Approval as A, Bearer as B};
    const OK: Want = Want::Is(200);
    const DONE: Want = Want::Is(204);
    const BAD: Want = Want::No(400);
    const F: Want = Want::No(403);
    const NONE: Want = Want::No(404);
    const PRE: Want = Want::No(428);
    match route {
        Route::Health => [OK; 8],
        Route::Vaults => [B, B, B, B, OK, F, OK, F],
        Route::VaultGet(_) => [B, B, B, B, NONE, F, NONE, F],
        Route::VaultPut(_) => [B, B, B, B, PRE, F, PRE, F],
        Route::Accounts => [BAD; 8],
        Route::Challenge => [BAD; 8],
        Route::SignIn => [BAD; 8],
        Route::SignOut => [B, B, B, DONE, DONE, F, DONE, DONE],
        Route::DeviceDelete(_) => [B, B, B, B, NONE, F, F, F],
        Route::Devices => [B, B, B, B, OK, F, F, F],
        Route::SignOutEverywhere => [B, B, B, B, DONE, F, F, F],
        Route::KeysPut => [B, B, B, B, PRE, F, F, F],
        Route::KeysGet => [B, B, B, OK, OK, OK, OK, OK],
        Route::KeyPartPut(_) => [B, B, B, B, BAD, F, F, F],
        Route::KeyPartGet(_) => [B, B, B, B, NONE, F, NONE, F],
        Route::RecoveryChallenge => [BAD; 8],
        Route::RecoverySignIn => [BAD; 8],
        Route::Approvals => [B, B, B, B, BAD, F, F, F],
        Route::ApprovalClaim => [A, A, BAD, A, A, A, A, A],
        Route::ApprovalGet(_) => [B, B, OK, B, OK, F, F, F],
        Route::ApprovalCommit(_) => [A, A, BAD, A, A, A, A, A],
        Route::ApprovalKeys(_) => [B, B, B, B, BAD, F, F, F],
        Route::ApprovalReveal(_) => [A, A, BAD, A, A, A, A, A],
        Route::ApprovalSeal(_) => [B, B, B, B, BAD, F, F, F],
        Route::ApprovalDelete(_) => [B, B, DONE, B, DONE, F, F, F],
        Route::GroupCreate => [B, B, B, B, BAD, F, F, F],
        Route::Groups => [B, B, B, B, OK, F, F, F],
        Route::GroupEntries(..) => [B, B, B, B, NONE, F, F, F],
        Route::GroupAppend(_) => [B, B, B, B, PRE, F, F, F],
        Route::WebChallenge => [OK; 8],
        Route::WebSignIn => [BAD; 8],
        Route::WebApprovalChallenge => [A, A, OK, A, A, A, A, A],
        Route::WebApprovalClaim => [A, A, BAD, A, A, A, A, A],
        Route::WebClaimExisting => [B, B, B, B, F, F, BAD, F],
        Route::WebRecoverySignIn => [OK; 8],
        Route::WebRegistrationChallenge => [B, B, B, OK, B, B, B, B],
        Route::WebRegistration => [B, B, B, BAD, B, B, B, B],
        Route::WebPrfPut => [B, B, B, B, F, F, BAD, F],
        Route::WebPrfGet => [B, B, B, B, F, F, NONE, F],
        Route::WrapPut(..) => [B, B, B, B, BAD, F, F, F],
        Route::WrapDelete(..) => [B, B, B, B, NONE, F, F, F],
        Route::Wraps(_) => [B, B, B, B, NONE, F, F, F],
        Route::WrapsMissing(_) => [B, B, B, B, NONE, F, F, F],
    }
}

/// E20-S7 round 2 (C1 F1), SYN-04.13, SYN-06.16 step 3, SYN-06.17, WEB-03.8:
/// each of the eight callers, each on a site of its own, meets every route
/// of larsal-proto's table, the four of E20-S7 among them: the answer of
/// [`answers`], its error code and `WWW-Authenticate`, and no refusal changes
/// a row. A body is `{}` where the route reads one; the kit's sign-in takes
/// no session and gets a right record. The last two requests end the open
/// request and the caller's session; sign out everywhere, which ends every
/// session, meets each caller on a second site.
#[test]
fn syn04_13_syn06_16_every_caller_meets_every_route() {
    block_on(async {
        let mut names = std::collections::BTreeSet::new();
        let mut wrong = Vec::new();
        for (n, kind) in KINDS.into_iter().enumerate() {
            for everywhere in [false, true] {
                let site = Site::new().await;
                let other = site.ask().await;
                let auth = caller_of(&site, kind, &other).await;
                let nonce = site.kit_nonce(site.mac.account).await;
                let kit = by_kit(&site.keys, site.mac.account, ORIGIN, nonce).to_json();
                let (vault, own) = (
                    format!("/v1/vaults/{X}"),
                    format!("/v1/approvals/{}", other.id),
                );
                let requests: Vec<(&str, String, &[u8])> = match everywhere {
                    true => vec![("POST", "/v1/devices/signout-everywhere".to_owned(), b"")],
                    false => vec![
                        ("GET", "/v1/health".to_owned(), b""),
                        ("GET", "/v1/vaults".to_owned(), b""),
                        ("GET", vault.clone(), b""),
                        ("PUT", vault.clone(), b"{}"),
                        ("POST", "/v1/accounts".to_owned(), b"{}"),
                        ("POST", "/v1/signin/challenge".to_owned(), b"{}"),
                        ("POST", "/v1/signin".to_owned(), b"{}"),
                        ("DELETE", format!("/v1/devices/{X}"), b""),
                        ("GET", "/v1/devices".to_owned(), b""),
                        ("PUT", KEYS.to_owned(), b"{}"),
                        ("GET", KEYS.to_owned(), b""),
                        ("PUT", format!("{vault}/keypart"), b"{}"),
                        ("GET", format!("{vault}/keypart"), b""),
                        ("POST", KIT.to_owned(), b"{}"),
                        ("POST", "/v1/recovery/signin".to_owned(), b"{}"),
                        ("POST", "/v1/approvals".to_owned(), b"{}"),
                        ("POST", "/v1/approvals/claim".to_owned(), b"{}"),
                        ("GET", own.clone(), b""),
                        ("POST", format!("{own}/commit"), b"{}"),
                        ("POST", format!("{own}/keys"), b"{}"),
                        ("POST", format!("{own}/reveal"), b"{}"),
                        ("POST", format!("{own}/seal"), b"{}"),
                        ("POST", "/v1/groups".to_owned(), b"{}"),
                        ("GET", "/v1/groups".to_owned(), b""),
                        ("GET", format!("/v1/groups/{X}/entries/1"), b""),
                        ("POST", format!("/v1/groups/{X}/entries"), b"{}"),
                        (
                            "PUT",
                            format!("/v1/groups/{X}/vaults/{X}/wraps/1/{X}"),
                            b"{}",
                        ),
                        (
                            "DELETE",
                            format!("/v1/groups/{X}/vaults/{X}/wraps/1/{X}"),
                            b"",
                        ),
                        ("GET", format!("/v1/groups/{X}/wraps"), b""),
                        ("GET", format!("/v1/groups/{X}/wraps/missing"), b""),
                        ("POST", CHALLENGE.to_owned(), b""),
                        ("POST", SIGN_IN.to_owned(), b"{}"),
                        ("POST", ASK.to_owned(), b""),
                        ("POST", CLAIM.to_owned(), b"{}"),
                        ("POST", EXISTING.to_owned(), b"{}"),
                        ("POST", RECOVER.to_owned(), &kit),
                        ("POST", NEW.to_owned(), b""),
                        ("POST", REGISTER.to_owned(), b"{}"),
                        ("PUT", "/v1/web/prf".to_owned(), b"{}"),
                        ("GET", "/v1/web/prf".to_owned(), b""),
                        ("DELETE", own.clone(), b""),
                        ("POST", "/v1/signout".to_owned(), b""),
                    ],
                };
                for (method, path, body) in requests {
                    let Match::Route(route) = routes::find(method, &path) else {
                        panic!("{method} {path} is no route");
                    };
                    names.insert(route.name());
                    let want = answers(route)[n];
                    let before = values(&site.s, &[]);
                    let r = site.call(method, &path, &auth, body).await;
                    let www = r.header("www-authenticate");
                    let refused = |status: u16, code: &str| {
                        r.status == status
                            && r.body == format!(r#"{{"error":"{code}"}}"#).as_bytes()
                    };
                    let right = match want {
                        Want::Is(status) => r.status == status,
                        Want::Bearer => refused(401, "unauthorized") && www == Some("Bearer"),
                        Want::Approval => refused(401, "unauthorized") && www == Some("Approval"),
                        Want::No(status) => {
                            let code = match status {
                                400 => "bad_request",
                                403 => "forbidden",
                                404 => "not_found",
                                _ => "precondition_required",
                            };
                            refused(status, code) && www.is_none()
                        }
                    };
                    let body = String::from_utf8_lossy(&r.body);
                    let at = format!("{kind} at {method} {path}");
                    if !right {
                        wrong.push(format!("{at}: {} {body} {www:?}, not {want:?}", r.status));
                    }
                    if r.status >= 400 && values(&site.s, &[]) != before {
                        wrong.push(format!("{at}: the refusal {} changed a row", r.status));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        assert_eq!(
            names.len(),
            43,
            "every route of larsal-proto's table: {names:?}"
        );
    });
}

/// E20-S7 round 2 (C1 F3), SYN-06.16 step 2 with WEB-02.2: at a web origin
/// on port 443 a browser writes the origin with no port, and the kit signs
/// that text: 200. The same signature over the origin a Mac signs, with
/// `:443`, gets 401.
#[test]
fn syn06_16_t21_a_kit_signs_the_web_origin_as_a_browser_writes_it() {
    block_on(async {
        let rate = RateLimits {
            signin: 10_000,
            writes: 10_000,
            reads: 10_000,
        };
        let config = Config {
            rate,
            ..Config::default()
        };
        let web = "https://site-a.test";
        let site = Site::at(web, config).await;
        assert_eq!(site.mac_origin, "https://site-a.test:443");
        let me = site.mac.account;
        let nonce = site.kit_nonce(me).await;
        let r = site
            .recover(&by_kit(&site.keys, me, &site.mac_origin, nonce))
            .await;
        r.assert_unauthorized();
        assert_eq!(site.count("recovery_sessions"), 0);
        let nonce = site.kit_nonce(me).await;
        let r = site.recover(&by_kit(&site.keys, me, web, nonce)).await;
        assert_eq!(r.status, 200, "{r:?}");
        assert_eq!(site.count("recovery_sessions"), 1);
    });
}

/// E20-S7 round 2 (C1 F4), SYN-06.16 step 5: a refused registration, a
/// sign-out and a registration each end their own recovery session only:
/// another kit of the same account reads the keys after each.
#[test]
fn syn06_16_t21_each_kit_ends_its_own_session_only() {
    block_on(async {
        let site = Site::new().await;
        let kept = site.kit().await;
        let reads = async || site.call("GET", KEYS, &kept.auth, b"").await.status;
        let kit = site.kit().await;
        let (p, made) = site.new_passkey(&kit).await;
        let (id, call) = (kit.session.registration_id, create(made.challenge));
        let over_x = signed_over(&site.keys, p.claim(&call), &X, &p.public_key(), &id);
        site.register(&kit, &over_x)
            .await
            .assert_error(403, "forbidden");
        assert_eq!(reads().await, 200, "after a refused registration");
        let kit = site.kit().await;
        let r = site.call("POST", "/v1/signout", &kit.auth, b"").await;
        assert_eq!(r.status, 204, "{r:?}");
        assert_eq!(reads().await, 200, "after a sign-out");
        let kit = site.kit().await;
        let (p, made) = site.new_passkey(&kit).await;
        let r = site.register(&kit, &site.right(&kit, &p, &made)).await;
        assert_eq!(r.status, 201, "{r:?}");
        assert_eq!(reads().await, 200, "after a registration");
        assert_eq!(site.count("recovery_sessions"), 1);
    });
}

/// A site with a browser of the account and two passkey challenges that no
/// other request takes when it ends: an open request's and a recovery
/// session's.
async fn two_challenges() -> (Site, Passkey, String) {
    let site = Site::new().await;
    let (p, auth) = site.browser().await;
    let stays = site.ask().await;
    site.registration(&stays).await;
    site.new_passkey(&site.kit().await).await;
    assert_eq!(left(&site), (1, vec![3, 3]));
    (site, p, auth)
}

/// The requests left, and the kinds of the open challenges.
fn left(site: &Site) -> (i64, Vec<i64>) {
    (site.count("approvals"), site.open())
}

/// E20-S7 round 2 (C1 F6), WEB-03.4: a passkey challenge asked with a
/// request's code ends with the request that a known browser claimed, at
/// that browser's confirm. The other two challenges stay.
#[test]
fn syn06_17_t22_a_claimed_requests_challenge_ends_at_the_confirm() {
    block_on(async {
        let (site, p, auth) = two_challenges().await;
        let key = p.public_key();
        let ask = site.ask().await;
        site.registration(&ask).await;
        assert_eq!(left(&site), (2, vec![3, 3, 3]));
        assert_eq!(site.existing(&auth, &ask).await.status, 201);
        assert_eq!(site.seal(&ask, &key, &key).await.status, 204);
        let own = format!("/v1/approvals/{}", ask.id);
        assert_eq!(site.call("GET", &own, &auth, b"").await.status, 200);
        assert_eq!(left(&site), (1, vec![3, 3]));
    });
}

/// E20-S7 round 2 (C1 F6), WEB-03.4 with SYN-04.8: the same at the revoke of
/// the browser that claimed the request, which takes the request with it.
#[test]
fn syn06_17_t22_a_claimed_requests_challenge_ends_at_its_claimants_revoke() {
    block_on(async {
        let (site, p, auth) = two_challenges().await;
        let ask = site.ask().await;
        site.registration(&ask).await;
        assert_eq!(site.existing(&auth, &ask).await.status, 201);
        let path = format!("/v1/devices/{}", session_device(&site, &p));
        let r = site.call("DELETE", &path, &site.s.auth, b"").await;
        assert_eq!(r.status, 204, "{r:?}");
        assert_eq!(left(&site), (1, vec![3, 3]));
    });
}

/// E20-S7 round 2 (C1 F6), WEB-03.4 with SYN-06.11 step 6: the same at the
/// confirm of a Mac that claimed the request.
#[test]
fn syn06_11_a_requests_challenge_ends_at_a_macs_confirm() {
    block_on(async {
        let (site, _, _) = two_challenges().await;
        let ask = site.ask().await;
        site.registration(&ask).await;
        let mac = pending_mac(&site, &ask).await;
        let own = format!("/v1/approvals/{}", ask.id);
        assert_eq!(site.call("GET", &own, &mac, b"").await.status, 200);
        assert_eq!(left(&site), (1, vec![3, 3]));
    });
}

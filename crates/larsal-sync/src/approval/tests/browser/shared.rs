//! E18-S3 round 4 (the lead's R3): WEB-04.11 and SYN-04.13 beside a family's
//! shared vault (SHR-03.11, LD-869). The server answers a browser's
//! `If-None-Match: *` with 403 before it looks for the vault's group, so a
//! browser makes no vault, a group's included. A member account's browser,
//! played as in [`super`], sends the first version of V that the account's
//! Mac is sending, with its own session; then the Mac's goes on.

use super::*;
use crate::group::{Group, Pins};
use crate::share;
use larsal_proto::account::UPLOAD_SIGNATURE;
use larsal_proto::share::{UPLOAD_EPOCH, UPLOAD_LIST_HEAD};

/// The app's side of a run of V: the SHA-256 of the file's bytes this
/// unlock last opened or wrote.
struct Lock(Mutex<Option<[u8; 32]>>);

impl share::Local for Lock {
    fn step(&self, step: &mut dyn FnMut(Option<[u8; 32]>) -> Option<[u8; 32]>) {
        let mut proven = self.0.lock().unwrap();
        if let Some(sha) = step(*proven) {
            *proven = Some(sha);
        }
    }
}

/// Runs once, when a `PUT` of a vault reaches the proxy, before the server
/// sees it.
type Hook = Arc<Mutex<Option<Box<dyn FnOnce(&Request) + Send>>>>;

/// What the browser got in the hook: its `PUT`'s status and body, then its
/// `GET`'s, and the body of the Mac's `PUT`.
type Got = Arc<Mutex<Vec<(u16, Vec<u8>, u16, Vec<u8>, Vec<u8>)>>>;

/// The fields of E's first `PUT` of V that the browser sends as they are.
const NAMED: [&str; 4] = [
    "if-none-match",
    UPLOAD_EPOCH,
    UPLOAD_LIST_HEAD,
    UPLOAD_SIGNATURE,
];

const FORBIDDEN: &[u8] = br#"{"error":"forbidden"}"#;
const NOT_FOUND: &[u8] = br#"{"error":"not_found"}"#;

/// The status of a raw reply.
fn status_of(raw: &[u8]) -> u16 {
    let line = std::str::from_utf8(&raw[..raw.len().min(12)]).unwrap();
    line.split(' ').nth(1).unwrap().parse().unwrap()
}

/// WEB-04.11, SYN-04.13, SHR-03.11 (the lead's round 4 R3): E makes the
/// family's first vault V. When E's first `PUT` of V is on its way (G's
/// `create` taken, no version of V stored), the browser of E's account sends
/// the same request (`If-None-Match: *`, the epoch, the list's head and E's
/// signature) with its own session: 403 `forbidden`, and its `GET` of V right
/// after finds nothing (404). E's `PUT` then gets 201 and the run ends
/// synced. The browser still reads V's version (its bytes are under `F_1`),
/// and the group and wrap routes, where `F_1` is, answer its session 403
/// (larsal-server's `webauthn::serves`).
#[test]
fn web04_11_syn04_13_r4_3_a_browser_makes_no_group_vault_and_the_mac_does() {
    let hook: Hook = Arc::default();
    let h = hook.clone();
    let (w, _web) = web_world(move |app| {
        Scripted::proxy_with(app, move |q| {
            if q.method == "PUT" && q.path.starts_with(routes::VAULTS) {
                let f = h.lock().unwrap().take();
                if let Some(f) = f {
                    f(q);
                }
            }
            None
        })
    });
    let mut e = w.e();
    let p = lets_in(&w, &mut e, None).0.unwrap();
    let browser = w.client();
    let session = signed_in(&browser, &p);
    let dir = scratch("e18s3-r4-browser");
    std::fs::create_dir_all(&dir.0).unwrap();
    let mut sh = share::plan(&e.c, &dir.0.join("V.larsalvault")).unwrap();
    let (gid, v) = (sh.group, sh.link.vault_id);
    let (mut g, mut pins) = (Group::new(&e.c.base, gid), Pins::default());
    share::begin(&e.c, &e.keep, &mut sh, "Family").unwrap();
    let made = std::fs::read(&sh.link.file).unwrap();
    let lock = Lock(Mutex::new(Some(hash(&made))));
    let got: Got = Arc::default();
    let (seen, address, pin, auth) = (got.clone(), w.proxy.address(), w.proxy.pin, session.clone());
    *hook.lock().unwrap() = Some(Box::new(move |q: &Request| {
        let c: Server<DeviceKey> = Server::new(&address, pin).unwrap();
        let mut headers = vec![("authorization", auth.as_str())];
        for name in NAMED {
            headers.push((name, q.header(name).unwrap()));
        }
        let limit = MAX_JSON as u64;
        let put = c.send_alone(Method::Put(&q.body), &q.path, &headers, limit);
        let get = c.send_alone(Method::Get, &q.path, &headers[..1], limit);
        let (put, get) = (put.unwrap(), get.unwrap());
        let row = (put.status, put.body, get.status, get.body, q.body.clone());
        seen.lock().unwrap().push(row);
    }));
    let clock = TestClock::default();
    let report = share::run(&mut e.c, &mut g, &mut pins, &mut sh, &e.keep, &lock, &clock);
    let report = report.unwrap();
    assert!(
        matches!(report.status, Some(Status::Synced(_))) && report.messages.is_empty(),
        "{report:?}"
    );
    let got = got.lock().unwrap().clone();
    assert_eq!(got.len(), 1, "the browser sent once");
    let (put, put_body, get, get_body, first) = &got[0];
    assert_eq!((*put, put_body.as_slice()), (403, FORBIDDEN));
    assert_eq!((*get, get_body.as_slice()), (404, NOT_FOUND));
    let path = format!("{}/{v}", routes::VAULTS);
    let puts: Vec<(bool, u16)> = w
        .proxy
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(q, _)| q.method == "PUT" && q.path == path)
        .map(|(q, raw)| {
            (
                q.header("authorization") == Some(session.as_str()),
                status_of(raw),
            )
        })
        .collect();
    assert_eq!(puts, [(true, 403), (false, 201)], "the browser's, then E's");
    assert_eq!(send(&browser, Method::Get, &path, &session, 200), *first);
    for path in [
        format!("{}/{gid}/wraps", routes::GROUPS),
        routes::GROUPS.to_owned(),
    ] {
        let body = send(&browser, Method::Get, &path, &session, 403);
        assert_eq!(body, FORBIDDEN, "{path}");
    }
}

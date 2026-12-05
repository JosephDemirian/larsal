//! The loop, the guard and the timing against scripted servers on
//! 127.0.0.1, with a stand-in for the open vault and a test clock (no
//! test sleeps). The full runs with real vaults, two Macs and Larsal's server
//! are larsal-ffi's (`sync.rs` tests).
// Rust rule 4 exempts tests; clippy.toml has no test switch for this lint.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::client::tests::{client, signin};
use crate::test_server::{
    Hello, Hellos, NamedGroup, ProtocolVersion, Request, Response, Scripted, TestClock,
    larsal_server,
};
use larsal_model::{Argon2Kind, FileVersion, Kdf, Time, Uuid};
use larsal_platform::device_key::DeviceKey;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

fn m(newest: i64, major: u16, memory_kib: u64) -> Measures {
    Measures {
        newest: Time(newest),
        version: FileVersion { major, minor: 1 },
        kdf: Kdf::Argon2 {
            kind: Argon2Kind::Id,
            iterations: 2,
            memory_kib,
            lanes: 2,
        },
    }
}

/// A link that has seen version 5 (`b"v5"`), with the local file
/// `b"local"` uploaded.
fn link() -> Link {
    Link {
        server: String::new(),
        vault_id: VaultId::from_bytes([3; 16]),
        file: "/tmp/demo.larsalvault".into(),
        bookmark: Vec::new(),
        root: Uuid([1; 16]),
        highest: 5,
        server_sha: hash(b"v5"),
        local_sha: hash(b"local"),
        saved_sha: None,
        seen: m(1_000, 4, 65_536),
    }
}

type MergeFn = dyn Fn(&[u8]) -> Merge + Send + Sync;

/// The open vault: its file is `file`; a merge answers `merge`.
struct Fake {
    file: Option<Vec<u8>>,
    merge: Box<MergeFn>,
    merges: AtomicUsize,
}

impl Fake {
    fn new(file: &[u8], merge: impl Fn(&[u8]) -> Merge + Send + Sync + 'static) -> Self {
        Self {
            file: Some(file.to_vec()),
            merge: Box::new(merge),
            merges: AtomicUsize::new(0),
        }
    }

    /// A merge that keeps a local change: the copy's measures are
    /// `copy`, the result is saved as `b"merged"`.
    fn changed(copy: Measures) -> Self {
        Self::new(b"local", move |_| Merge::Done {
            copy,
            result: m(2_000, 4, 65_536),
            changed: true,
            saved: b"merged".to_vec(),
        })
    }

    fn merges(&self) -> usize {
        self.merges.load(Ordering::SeqCst)
    }
}

impl Local for Fake {
    fn read(&self) -> Option<Result<(Vec<u8>, Measures), Unproven>> {
        self.file.clone().map(|f| Ok((f, m(1_500, 4, 65_536))))
    }

    fn merge(&self, server: &[u8], _version: u64) -> Merge {
        self.merges.fetch_add(1, Ordering::SeqCst);
        (self.merge)(server)
    }
}

fn vault(version: u64, body: &[u8]) -> Response {
    Response::new(200, body).with("ETag", &format!("\"{version}\""))
}

/// A server: the sign-in routes, then `script`.
fn server(script: impl Fn(&Request) -> Response + Send + Sync + 'static) -> Scripted {
    Scripted::new(move |r| signin(r).unwrap_or_else(|| script(r)))
}

fn vault_requests(s: &Scripted) -> Vec<Request> {
    s.requests()
        .into_iter()
        .filter(|r| r.path.starts_with("/v1/vaults/"))
        .collect()
}

/// E16-S7a check 5, SYN-03.6, SYN-03 T08: a server that answers every PUT
/// with 412 gets exactly 3 PUTs, with waits of 1 to 3 s before the 2nd and
/// the 3rd; then `MSG-SYNC-BUSY` with the status Error.
#[test]
fn syn03_6_t08_endless_412_gives_3_tries_then_busy() {
    let s = server(|r| match r.method.as_str() {
        "GET" => vault(6, b"v6"),
        _ => Response::new(412, br#"{"error":"precondition_failed"}"#),
    });
    let clock = TestClock::at(0);
    let local = Fake::changed(m(1_200, 4, 65_536));
    let mut l = link();
    let report = run(&mut client(&s), &mut l, &local, &*clock);
    assert_eq!(report, Report::error(Message::Busy));
    assert_eq!(Message::Busy.id(), "MSG-SYNC-BUSY");
    let puts: Vec<Request> = vault_requests(&s)
        .into_iter()
        .filter(|r| r.method == "PUT")
        .collect();
    assert_eq!(puts.len(), 3);
    for p in &puts {
        assert_eq!(p.header("if-match"), Some("\"6\""));
        assert_eq!(p.body, b"merged");
    }
    let waits = clock.waits();
    assert_eq!(waits.len(), 2, "{waits:?}");
    assert!(
        waits.iter().all(|w| (1_000..=3_000).contains(w)),
        "{waits:?}"
    );
    assert_eq!(local.merges(), 3);
}

/// SYN-03.6: the waits are random, not one fixed value (larsal-crypto's
/// source): 40 draws give more than one value, all from 1 to 3 s.
#[test]
fn syn03_6_the_wait_is_random_from_1_to_3_s() {
    let draws: std::collections::BTreeSet<u64> = (0..40).map(|_| jitter_ms()).collect();
    assert!(draws.len() > 1);
    assert!(draws.iter().all(|w| (1_000..=3_000).contains(w)));
}

/// E16-S7a check 4, SYN-03.7, SYN-03 T10: this Mac has seen version 5. A
/// list with version 4, and version 5 served with other bytes, are both
/// refused with `MSG-SYNC-ROLLBACK`: nothing merged, nothing uploaded.
#[test]
fn syn03_7_t10_a_rolled_back_server_is_refused_with_a_warning() {
    let l = link();
    let listed = [VaultVersion {
        id: l.vault_id,
        version: 4,
        size: 2,
    }];
    assert_eq!(
        check_listed(&l, &listed),
        Some(Report::error(Message::Rollback))
    );
    let other = [VaultVersion {
        id: VaultId::from_bytes([4; 16]),
        version: 1,
        size: 2,
    }];
    assert_eq!(check_listed(&l, &other), None);
    assert_eq!(
        check_listed(
            &l,
            &[VaultVersion {
                version: 5,
                ..listed[0]
            }]
        ),
        None
    );

    for (version, body) in [(5, &b"v5 other"[..]), (4, &b"v4"[..])] {
        let s = server(move |_| vault(version, body));
        let local = Fake::changed(m(1_200, 4, 65_536));
        let mut l = link();
        let before = l.clone();
        let report = run(&mut client(&s), &mut l, &local, &*TestClock::at(0));
        assert_eq!(report, Report::error(Message::Rollback), "{version}");
        assert!(
            Message::Rollback
                .text("Personal", "")
                .contains("older copy")
        );
        assert_eq!(local.merges(), 0, "nothing merged");
        assert_eq!(s.count("PUT"), 0, "nothing uploaded");
        assert_eq!(l, before, "the state does not move");
    }
}

/// SYN-03.7, SYN-03 T11: version 6 holding an older file (its newest
/// change time is earlier than the stored one) is merged, the result
/// uploaded, and `MSG-SYNC-WENT-BACK` shown.
#[test]
fn syn03_7_t11_an_old_file_under_a_new_number_is_merged_and_warns() {
    let s = server(|r| match r.method.as_str() {
        "GET" => vault(6, b"v2 bytes"),
        _ => vault(7, br#"{"id":"x"}"#),
    });
    let local = Fake::changed(m(500, 4, 65_536));
    let mut l = link();
    let report = run(&mut client(&s), &mut l, &local, &*TestClock::at(9));
    assert_eq!(
        report,
        Report::of(Status::Synced(9), vec![Message::WentBack])
    );
    assert_eq!(s.count("PUT"), 1);
    assert_eq!(
        (l.highest, l.server_sha, l.local_sha),
        (7, hash(b"merged"), hash(b"merged"))
    );
    assert_eq!(l.seen.newest, Time(2_000), "the result's");
}

/// SYN-03.7, LD-269 (4), SYN-03 T12: weaker KDF settings and a lower file
/// version only warn, by name and never by value; the copy is merged.
#[test]
fn syn03_7_t12_weaker_settings_warn_by_name_only() {
    let s = server(|r| match r.method.as_str() {
        "GET" => vault(6, b"v6"),
        _ => vault(7, b"{}"),
    });
    let local = Fake::changed(m(1_200, 3, 16_384));
    let mut l = link();
    let report = run(&mut client(&s), &mut l, &local, &*TestClock::at(0));
    let weaker = Message::Weaker(vec!["file format version", "key derivation"]);
    assert_eq!(report.messages, std::slice::from_ref(&weaker));
    assert_eq!(report.status, Some(Status::Synced(0)));
    let text = weaker.text("Personal", "");
    assert!(!text.chars().any(|c| c.is_ascii_digit()), "{text}");
    assert_eq!(s.count("PUT"), 1);
}

/// SYN-03.5 step 2, SYN-03 T06: 304 with the local file as uploaded: one
/// GET, no PUT, Synced.
#[test]
fn syn03_5_t06_304_with_no_local_change_sends_no_put() {
    let s = server(|_| Response::new(304, b"").with("ETag", "\"5\""));
    let local = Fake::new(b"local", |_| unreachable!());
    let mut l = link();
    let report = run(&mut client(&s), &mut l, &local, &*TestClock::at(4));
    assert_eq!(report, Report::of(Status::Synced(4), Vec::new()));
    let sent = vault_requests(&s);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].method, "GET");
    assert_eq!(sent[0].header("if-none-match"), Some("\"5\""));
}

/// SYN-03.5 step 2: 304 with a changed local file uploads it with
/// `If-Match` of the highest version; the new version is recorded.
#[test]
fn syn03_5_304_with_a_local_change_uploads_the_file() {
    let s = server(|r| match r.method.as_str() {
        "GET" => Response::new(304, b"").with("ETag", "\"5\""),
        _ => vault(6, b"{}"),
    });
    let local = Fake::new(b"local 2", |_| unreachable!());
    let mut l = link();
    let report = run(&mut client(&s), &mut l, &local, &*TestClock::at(0));
    assert_eq!(report.status, Some(Status::Synced(0)));
    let put = vault_requests(&s).pop().unwrap();
    assert_eq!(
        (put.method.as_str(), put.header("if-match")),
        ("PUT", Some("\"5\""))
    );
    assert_eq!(put.body, b"local 2");
    assert_eq!((l.highest, l.local_sha), (6, hash(b"local 2")));
    assert_eq!(l.seen, m(1_500, 4, 65_536), "the uploaded vault's");
}

/// SYN-03.5 step 3, SYN-03 T07: a merge with nothing new on this Mac
/// uploads nothing; the state takes the server's version and the new
/// local file.
#[test]
fn syn03_5_t07_an_empty_merge_uploads_nothing() {
    let s = server(|_| vault(6, b"v6"));
    let local = Fake::new(b"local", |_| Merge::Done {
        copy: m(1_800, 4, 65_536),
        result: m(1_800, 4, 65_536),
        changed: false,
        saved: b"saved v6".to_vec(),
    });
    let mut l = link();
    let report = run(&mut client(&s), &mut l, &local, &*TestClock::at(0));
    assert_eq!(report, Report::of(Status::Synced(0), Vec::new()));
    assert_eq!(s.count("PUT"), 0);
    assert_eq!(
        (l.highest, l.server_sha, l.local_sha),
        (6, hash(b"v6"), hash(b"saved v6"))
    );
}

/// SYN-03.10, SYN-03 T20: a 404 for a linked vault is `MSG-SYNC-GONE`; Larsal
/// never makes it again (no PUT, no `If-None-Match: *`).
#[test]
fn syn03_10_t20_404_is_gone_and_makes_nothing() {
    let s = server(|_| Response::new(404, br#"{"error":"not_found"}"#));
    let local = Fake::changed(m(1_200, 4, 65_536));
    let mut l = link();
    let report = run(&mut client(&s), &mut l, &local, &*TestClock::at(0));
    assert_eq!(report, Report::error(Message::Gone));
    assert_eq!(s.count("PUT"), 0);
    assert!(
        s.requests()
            .iter()
            .all(|r| r.header("if-none-match") != Some("*"))
    );
    assert_eq!(l, link());
}

/// SYN-01.9, SYN-01 T15: a 403 with text of its own is `MSG-SYNC-NO-WRITE`;
/// the server's text is never kept or shown.
#[test]
fn syn01_9_t15_403_shows_app_words_never_the_servers() {
    let s = server(|r| match r.method.as_str() {
        "GET" => vault(6, b"v6"),
        _ => Response::new(
            403,
            br#"{"error":"forbidden","message":"<b>Click here</b>"}"#,
        ),
    });
    let local = Fake::changed(m(1_200, 4, 65_536));
    let mut l = link();
    let report = run(&mut client(&s), &mut l, &local, &*TestClock::at(0));
    assert_eq!(report, Report::error(Message::NoWrite));
    let shown: String = report
        .messages
        .iter()
        .map(|m| m.text("Personal", "https://127.0.0.1:1"))
        .collect();
    assert!(!shown.contains("Click") && !format!("{report:?}").contains("Click"));
    assert!(shown.contains("kept on this Mac"));
}

/// SYN-03.10: the other replies, each with its own status and message.
#[test]
fn syn03_10_each_reply_has_its_status() {
    for (status, report) in [
        (413, Report::error(Message::TooLarge)),
        (400, Report::error(Message::Error)),
        (411, Report::error(Message::Error)),
        (428, Report::error(Message::Error)),
        (409, Report::error(Message::Error)),
        (500, Report::of(Status::Offline, Vec::new())),
        (503, Report::of(Status::Offline, Vec::new())),
    ] {
        let s = server(move |r| match r.method.as_str() {
            "GET" => vault(6, b"v6"),
            _ => Response::new(status, br#"{"error":"x"}"#),
        });
        let local = Fake::changed(m(1_200, 4, 65_536));
        let got = run(&mut client(&s), &mut link(), &local, &*TestClock::at(0));
        assert_eq!(got, report, "{status}");
    }
    // A 200 without a canonical ETag is a protocol error, merged nothing.
    let s = server(|_| Response::new(200, b"v6").with("ETag", "W/\"6\""));
    let local = Fake::changed(m(1_200, 4, 65_536));
    let got = run(&mut client(&s), &mut link(), &local, &*TestClock::at(0));
    assert_eq!((got, local.merges()), (Report::error(Message::Error), 0));
    // Sign-in refused: Signed out.
    let s = Scripted::new(|_| Response::new(401, br#"{"error":"unauthorized"}"#));
    let got = run(&mut client(&s), &mut link(), &local, &*TestClock::at(0));
    assert_eq!(got, Report::of(Status::SignedOut, vec![Message::SignedOut]));
    // Another certificate: stopped before any request.
    let mut pinned = Server::new(&s.address(), [1; 32]).unwrap();
    pinned.set_device(
        larsal_proto::messages::DeviceId::from_bytes([9; 16]),
        larsal_platform::device_key::DeviceKey::test_seam().unwrap(),
    );
    let before = s.requests().len();
    let got = run(&mut pinned, &mut link(), &local, &*TestClock::at(0));
    assert_eq!(got, Report::error(Message::CertChanged));
    assert_eq!(s.requests().len(), before);
}

/// SYN-03.8, SYN-03.4: a copy that does not open with this Mac's key is
/// Needs password and uploads nothing; another vault is refused; a vault
/// that became busy stops the run before its merge with no status.
#[test]
fn syn03_8_wrong_key_other_vault_and_busy_upload_nothing() {
    for (merge, report) in [
        (
            Merge::WrongKey,
            Report::of(Status::NeedsPassword, vec![Message::OtherKey]),
        ),
        (
            Merge::OldKey,
            Report::of(Status::ReplacedPassword, vec![Message::OldKey]),
        ),
        (Merge::OtherVault, Report::error(Message::OtherVault)),
        (Merge::Failed, Report::error(Message::Error)),
        (
            Merge::Busy,
            Report {
                status: None,
                messages: Vec::new(),
            },
        ),
    ] {
        let s = server(|_| vault(6, b"v6"));
        let merge = Mutex::new(Some(merge));
        let local = Fake::new(b"local", move |_| merge.lock().unwrap().take().unwrap());
        let mut l = link();
        let got = run(&mut client(&s), &mut l, &local, &*TestClock::at(0));
        assert_eq!(got, report);
        assert_eq!(s.count("PUT"), 0);
        assert_eq!(l, link(), "the state does not move");
    }
}

/// SYN-03.10, SYN-03 T21: the server stopped: Offline, no message, the
/// vault untouched.
#[test]
fn syn03_10_t21_offline_changes_nothing() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut c = Server::new(&format!("https://127.0.0.1:{port}"), [0; 32]).unwrap();
    c.set_device(
        larsal_proto::messages::DeviceId::from_bytes([9; 16]),
        larsal_platform::device_key::DeviceKey::test_seam().unwrap(),
    );
    let local = Fake::changed(m(1_200, 4, 65_536));
    let mut l = link();
    let got = run(&mut c, &mut l, &local, &*TestClock::at(0));
    assert_eq!(got, Report::of(Status::Offline, Vec::new()));
    assert_eq!((local.merges(), l), (0, link()));
}

/// A server whose answer to the n-th GET is `get(n)` (from 0), every PUT
/// 412; it notes the clock at each GET.
fn counted(
    clock: &Arc<TestClock>,
    get: impl Fn(usize) -> Response + Send + Sync + 'static,
) -> (Scripted, Arc<Mutex<Vec<u64>>>) {
    let times = Arc::new(Mutex::new(Vec::new()));
    let (c, t) = (clock.clone(), times.clone());
    let s = server(move |r| {
        if r.method == "GET" {
            let mut t = t.lock().unwrap();
            t.push(c.now_ms());
            return get(t.len() - 1);
        }
        Response::new(412, br#"{"error":"precondition_failed"}"#)
    });
    (s, times)
}

/// SYN-03.10, SYN-03.6, SYN-03 T29: after a 429 with `Retry-After: 3600`
/// Larsal waits 300 s, not 3600; the 429 is the 1st of the 3 tries (3 GETs,
/// 2 PUTs, a 1 to 3 s wait before the 3rd, then `MSG-SYNC-BUSY`). A server
/// that answers three GETs with 429 gets 3 GETs at 0, 300 and 600 s and
/// the run ends Offline with no message.
#[test]
fn syn03_10_t29_a_long_retry_after_waits_300_s_and_counts_as_a_try() {
    let clock = TestClock::at(0);
    let (s, times) = counted(&clock, |n| {
        if n == 0 {
            Response::new(429, br#"{"error":"rate_limited"}"#).with("Retry-After", "3600")
        } else {
            Response::new(304, b"").with("ETag", "\"5\"")
        }
    });
    let local = Fake::new(b"local 2", |_| unreachable!());
    let report = run(&mut client(&s), &mut link(), &local, &*clock);
    assert_eq!(report, Report::error(Message::Busy));
    assert_eq!((s.count("GET"), s.count("PUT")), (3, 2));
    let t = times.lock().unwrap().clone();
    assert_eq!(&t[..2], [0, 300_000]);
    assert!((1_000..=3_000).contains(&(t[2] - t[1])), "{t:?}");

    let clock = TestClock::at(0);
    // A 4th GET would find the server free: a run that tried again ends
    // Synced, not Offline.
    let (s, times) = counted(&clock, |n| {
        if n < 3 {
            Response::new(429, br#"{"error":"rate_limited"}"#).with("Retry-After", "3600")
        } else {
            Response::new(304, b"").with("ETag", "\"5\"")
        }
    });
    let report = run(&mut client(&s), &mut link(), &local, &*clock);
    assert_eq!(report, Report::of(Status::Offline, Vec::new()));
    assert_eq!(*times.lock().unwrap(), [0, 300_000, 600_000]);
}

/// SYN-03.10, SYN-03 T30: a `Retry-After` that is missing, a date, a
/// fraction or too long counts as 300 s; the run then ends Synced.
#[test]
fn syn03_10_t30_a_retry_after_that_is_no_number_counts_as_300_s() {
    for value in [
        None,
        Some("Fri, 31 Dec 2099 23:59:59 GMT"),
        Some("1.5"),
        Some("99999999999999999999999"),
    ] {
        let clock = TestClock::at(0);
        let (s, times) = counted(&clock, move |n| match (n, value) {
            (0, Some(v)) => Response::new(429, b"{}").with("Retry-After", v),
            (0, None) => Response::new(429, b"{}"),
            _ => Response::new(304, b"").with("ETag", "\"5\""),
        });
        let local = Fake::new(b"local", |_| unreachable!());
        let report = run(&mut client(&s), &mut link(), &local, &*clock);
        assert_eq!(
            report,
            Report::of(Status::Synced(300_000), Vec::new()),
            "{value:?}"
        );
        assert_eq!(*times.lock().unwrap(), [0, 300_000], "{value:?}");
    }
}

/// E16-S7a check 6, SYN-03.4, SYN-03 T09 (the schedule): with a test clock,
/// runs at the unlock, once 2 s after the second of two saves 1 s apart,
/// once at 60 s; none while locked, and Sync now does nothing while
/// locked.
#[test]
fn syn03_4_t09_runs_on_unlock_after_a_save_every_60_s_and_never_locked() {
    let mut s = Schedule::default();
    let mut runs = Vec::new();
    let mut look = |s: &mut Schedule, now: u64| {
        if s.start(now, false) {
            runs.push(now);
            s.finished();
        }
    };
    assert!(!s.start(0, false), "locked: nothing");
    s.unlocked(0);
    for now in (0..=73_000).step_by(500) {
        if now == 10_000 || now == 11_000 {
            s.saved(now);
        }
        if now == 71_000 {
            s.locked();
        }
        look(&mut s, now);
    }
    s.sync_now();
    for now in (73_500..=200_000).step_by(500) {
        look(&mut s, now);
    }
    assert_eq!(runs, [0, 13_000, 60_000]);
}

/// SYN-03.4: a trigger while the vault is busy or a run is open waits, and
/// one more run follows; Sync now starts a run while unlocked.
#[test]
fn syn03_4_a_trigger_during_a_run_or_while_busy_waits() {
    let mut s = Schedule::default();
    s.unlocked(0);
    assert!(s.start(0, false));
    assert!(s.running());
    s.sync_now();
    s.saved(100);
    assert!(!s.start(5_000, false), "one run at a time");
    s.finished();
    assert!(s.start(5_000, false), "one more after it");
    s.finished();
    s.saved(6_000);
    assert!(!s.start(8_000, true), "busy: waits");
    assert!(!s.start(9_000, true));
    assert!(s.start(9_500, false), "then runs");
    s.finished();
    assert!(!s.start(9_600, false));
    s.sync_now();
    assert!(s.start(9_700, false));
    s.finished();
    // Ticks stay on the 60 s grid of the unlock, never piling up.
    assert!(s.start(130_000, false));
    s.finished();
    assert!(!s.start(150_000, false));
    assert!(s.start(180_000, false));
}

/// SYN-01.13, Rust rule 9, SYN-01 T20 (the client half): larsal-sync writes
/// no log line, so no token, nonce, signature or body can reach a log.
#[test]
fn syn01_13_t20_the_client_logs_nothing() {
    for (name, src) in [
        ("lib.rs", include_str!("../lib.rs")),
        ("client.rs", include_str!("../client.rs")),
        ("state.rs", include_str!("../state.rs")),
        ("sync.rs", include_str!("../sync.rs")),
        ("account.rs", include_str!("../account.rs")),
        ("test_server.rs", include_str!("../test_server.rs")),
    ] {
        for word in [
            "log::",
            "println!",
            "eprintln!",
            "print!(",
            "eprint!(",
            "dbg!",
            "NSLog",
            "os_log",
            "tracing",
        ] {
            assert!(!src.contains(word), "{name} has {word}");
        }
    }
}

/// F-282: warnings from every merged attempt stay in order before the
/// terminal failure, including a transport failure during the upload.
#[test]
fn f282_warnings_survive_conflict_rate_limit_and_transport_failure() {
    let puts = Arc::new(AtomicUsize::new(0));
    let p = puts.clone();
    let s = server(move |r| match r.method.as_str() {
        "GET" => vault(6, b"old weak copy"),
        _ => match p.fetch_add(1, Ordering::SeqCst) {
            0 => Response::new(412, b"{}"),
            1 => Response::new(429, b"{}").with("Retry-After", "2"),
            // Two conflicting lengths make the HTTP transport refuse it.
            _ => Response::new(200, b"{}").with("Content-Length", "123"),
        },
    });
    let local = Fake::changed(m(500, 3, 16_384));
    let mut l = link();
    let report = run(&mut client(&s), &mut l, &local, &*TestClock::at(0));
    assert_eq!(puts.load(Ordering::SeqCst), 3);
    assert_eq!(report.status, Some(Status::Offline));
    assert_eq!(
        report.messages,
        [
            Message::WentBack,
            Message::Weaker(vec!["file format version", "key derivation"]),
            Message::WentBack,
            Message::WentBack,
        ]
    );
}

/// F-282: a warning from a merged 412 attempt precedes the next try's
/// final error; a later successful try also keeps every earlier warning.
#[test]
fn f282_warnings_precede_the_final_report_after_a_retry() {
    for terminal in [200, 403, 429, 412] {
        let gets = Arc::new(AtomicUsize::new(0));
        let g = gets.clone();
        let s = server(move |r| match r.method.as_str() {
            "GET" => {
                let n = g.fetch_add(1, Ordering::SeqCst);
                if n == 0 || terminal == 429 || terminal == 412 {
                    vault(6, b"weak copy")
                } else if terminal == 200 {
                    Response::new(304, b"")
                } else {
                    Response::new(terminal, b"{}")
                }
            }
            _ => Response::new(if terminal == 429 { 429 } else { 412 }, b"{}"),
        });
        let local = Fake::changed(m(1200, 4, 16_384));
        let mut l = link();
        let report = run(&mut client(&s), &mut l, &local, &*TestClock::at(0));
        let mut expected = vec![Message::Weaker(vec!["key derivation"])];
        match terminal {
            403 => expected.push(Message::NoWrite),
            412 => expected.push(Message::Busy),
            _ => {}
        }
        assert_eq!(report.messages, expected, "{terminal}: {report:?}");
        match terminal {
            200 => assert!(matches!(report.status, Some(Status::Synced(_)))),
            429 => assert_eq!(report.status, Some(Status::Offline)),
            _ => assert_eq!(report.status, Some(Status::Error)),
        }
    }
}

/// F-288: accepting a later-numbered older file must never lower the
/// remembered newest time, even when the next upload fails.
#[test]
fn f288_newest_stays_a_maximum_after_accept_and_upload() {
    let mut l = link();
    record(&mut l, 6, hash(b"old"), &m(500, 3, 16_384));
    assert_eq!(l.seen.newest, Time(1000));
    assert_eq!(l.seen.version.major, 3);
    record(&mut l, 7, hash(b"new"), &m(2000, 4, 65_536));
    assert_eq!(l.seen.newest, Time(2000));
    record(&mut l, 8, hash(b"old again"), &m(1500, 4, 16_384));
    assert_eq!(l.seen.newest, Time(2000));
    assert_eq!(l.highest, 8);
    assert_eq!(l.seen.kdf, m(1500, 4, 16_384).kdf);
}

/// F-287: only completion releases an active run, across both lock and unlock.
#[test]
fn f287_lock_unlock_keeps_the_running_run_until_finished() {
    let mut s = Schedule::default();
    s.unlocked(0);
    assert!(s.start(0, false));
    s.locked();
    assert!(s.running());
    assert!(!s.start(60_000, false));
    s.unlocked(60_001);
    assert!(s.running());
    assert!(!s.start(60_001, false));
    s.finished();
    assert!(s.start(60_001, false));
    assert!(!s.start(60_001, false));
}

/// SYN-03.14, SYN-03.5 step 2, SYN-03 T31 (the loop): a local file the caller
/// refused sends no PUT and ends in the caller's message with the status
/// Error, never Synced; the state does not move, and the words name nothing of
/// the file. The session's own check is larsal-ffi's T31 to T59.
#[test]
fn syn03_14_t31_a_file_not_proven_sends_no_put_and_ends_in_an_error() {
    struct NotProven(Message);
    impl Local for NotProven {
        fn read(&self) -> Option<Result<(Vec<u8>, Measures), Unproven>> {
            Some(Err(Unproven(self.0.clone())))
        }
        fn merge(&self, _: &[u8], _: u64) -> Merge {
            unreachable!()
        }
    }
    for (message, id) in [
        (Message::LocalFile, "MSG-SYNC-LOCAL-FILE"),
        (Message::SaveFirst, "MSG-SYNC-SAVE-FIRST"),
    ] {
        let s = server(|r| match r.method.as_str() {
            "GET" => Response::new(304, b"").with("ETag", "\"5\""),
            _ => vault(6, b"{}"),
        });
        let mut l = link();
        let local = NotProven(message.clone());
        let report = run(&mut client(&s), &mut l, &local, &*TestClock::at(4));
        assert_eq!(report, Report::error(message.clone()));
        assert_eq!(s.count("PUT"), 0);
        assert_eq!(l, link(), "the state does not move");
        assert_eq!(message.id(), id);
        let text = message.text("Personal", "https://127.0.0.1:1");
        assert!(
            !text.contains("Personal") && !text.contains("127.0.0.1"),
            "{text}"
        );
    }
}

/// SYN-03.5, SYN-03.6: after a 412 the next try reads and proves the file
/// again: a file refused on that read does not go up, and the state stays.
#[test]
fn syn03_5_after_a_412_the_next_try_reads_and_proves_again() {
    struct Once(AtomicUsize);
    impl Local for Once {
        fn read(&self) -> Option<Result<(Vec<u8>, Measures), Unproven>> {
            if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                Some(Ok((b"local 2".to_vec(), m(1_500, 4, 65_536))))
            } else {
                Some(Err(Unproven(Message::LocalFile)))
            }
        }
        fn merge(&self, _: &[u8], _: u64) -> Merge {
            unreachable!()
        }
    }
    let s = server(|r| match r.method.as_str() {
        "GET" => Response::new(304, b"").with("ETag", "\"5\""),
        _ => Response::new(412, b"{}"),
    });
    let mut l = link();
    let local = Once(AtomicUsize::new(0));
    let report = run(&mut client(&s), &mut l, &local, &*TestClock::at(0));
    assert_eq!(report, Report::error(Message::LocalFile));
    assert_eq!(s.count("PUT"), 1);
    assert_eq!(local.0.load(Ordering::SeqCst), 2);
    assert_eq!(l, link());
}

/// SYN-03.5 step 4, SYN-03 T43: a PUT reply whose version does not move up
/// is an error, never Synced, on both branches that upload. After a 304
/// nothing is recorded; after a merge the copy stays accepted and the local
/// hash is not recorded, so the next run tries again.
#[test]
fn syn03_5_t43_a_put_reply_whose_version_does_not_move_up_is_an_error() {
    for reply in [5_u64, 4] {
        let s = server(move |r| match r.method.as_str() {
            "GET" => Response::new(304, b"").with("ETag", "\"5\""),
            _ => vault(reply, b"{}"),
        });
        let local = Fake::new(b"local 2", |_| unreachable!());
        let mut l = link();
        let got = run(&mut client(&s), &mut l, &local, &*TestClock::at(0));
        assert_eq!(got, Report::error(Message::Error), "{reply}");
        assert_eq!(s.count("PUT"), 1);
        assert_eq!(l, link(), "nothing recorded: {reply}");
    }
    let s = server(|_| vault(6, b"v6"));
    let local = Fake::changed(m(1_200, 4, 65_536));
    let mut l = link();
    let got = run(&mut client(&s), &mut l, &local, &*TestClock::at(0));
    assert_eq!(got, Report::error(Message::Error));
    assert_eq!(s.count("PUT"), 1);
    assert_eq!(
        (l.highest, l.server_sha, l.local_sha),
        (6, hash(b"v6"), link().local_sha)
    );
}

/// CRY-04.11, CRY-04 T19: no hash and no pinned key of the client is compared
/// with `==` or `!=` on its bytes, and these files make no `.eq` or `.ne` call at
/// all. T19 is a Checker's reading of each compare; this holds what it read.
/// `write_back`'s compare of whole links is left out: it decides only whether the
/// state file is written.
#[test]
fn cry04_11_t19_hashes_and_pinned_keys_are_compared_in_constant_time() {
    let mut compares = 0;
    for (name, src) in [
        ("sync.rs", include_str!("../sync.rs")),
        ("client.rs", include_str!("../client.rs")),
        ("state.rs", include_str!("../state.rs")),
        ("account.rs", include_str!("../account.rs")),
        (
            "larsal-ffi sync.rs",
            include_str!("../../../larsal-ffi/src/sync.rs"),
        ),
        (
            "larsal-ffi saving.rs",
            include_str!("../../../larsal-ffi/src/saving.rs"),
        ),
        (
            "device_key.rs",
            include_str!("../../../larsal-platform/src/device_key.rs"),
        ),
        (
            "larsal-ffi local_state.rs",
            include_str!("../../../larsal-ffi/src/local_state.rs"),
        ),
    ] {
        compares += src.matches("ct_eq(").count();
        for line in src.lines() {
            let code: Vec<&str> = line
                .split("//")
                .next()
                .unwrap()
                .split_whitespace()
                .collect();
            for call in [".eq(", ".ne(", "::eq(", "::ne("] {
                assert!(!code.iter().any(|c| c.contains(call)), "{name}: {line}");
            }
            let is_compare = |word: &str| word == "==" || word == "!=";
            for pair in code.windows(2) {
                let side = match pair {
                    [side, op] | [op, side] if is_compare(op) => *side,
                    _ => continue,
                };
                for word in [
                    "_sha", ".sha", "sha(", "sha256(", "hash(", "pin", "public", "proven",
                ] {
                    assert!(!side.contains(word), "{name}: {line}");
                }
            }
        }
    }
    assert!(compares >= 5, "the compares moved: {compares}");
}

/// SYN-06.10, SYN-06 T08, SYN-03.11, SYN-03 T22 (E17-S1): once this Mac
/// holds the account's keys, a downloaded version the account did not sign
/// is refused as a rollback is (T10): no headers, one without the other, a
/// signature by an unknown key, over another version or over other bytes,
/// another signer, two signature lines. Nothing is merged or uploaded and
/// the link does not move. A version the account signed is merged, and the
/// merged upload carries the signature over the new version (SYN-01.7).
#[test]
fn syn06_10_t08_syn03_11_t22_a_version_the_account_did_not_sign_is_refused() {
    use larsal_crypto::account::AccountKeys;
    use larsal_crypto::base64::{Form, decode, encode};
    use larsal_crypto::secret::SecretBytes;
    use larsal_proto::account::upload_message;
    use larsal_proto::messages::AccountId;

    let account = AccountId::from_bytes([0x0a; 16]);
    let keys = AccountKeys::new().unwrap();
    let unknown = AccountKeys::new().unwrap();
    let vault_id = link().vault_id;
    let sign_by = |k: &AccountKeys, version: u64, body: &[u8]| {
        let message = upload_message(&vault_id, version, &hash(body)).unwrap();
        encode(
            Form::Url,
            &larsal_crypto::pq::composite_sign(k.identity_private_key(), &message).unwrap(),
        )
    };
    let held = || {
        let secret = SecretBytes::new(keys.account_secret().expose().to_vec());
        (
            account,
            AccountKeys::from_blob(secret, &keys.blob_plaintext()).unwrap(),
        )
    };
    let good = sign_by(&keys, 6, b"v6");
    let me = account.to_string();
    let signature = "Upload-Signature";
    let signer = "Upload-Signer";
    let cases: Vec<(&str, Vec<(&str, String)>)> = vec![
        ("no signature", vec![]),
        ("a signature and no signer", vec![(signature, good.clone())]),
        ("a signer and no signature", vec![(signer, me.clone())]),
        (
            "an unknown key",
            vec![
                (signature, sign_by(&unknown, 6, b"v6")),
                (signer, me.clone()),
            ],
        ),
        (
            "another version",
            vec![(signature, sign_by(&keys, 5, b"v6")), (signer, me.clone())],
        ),
        (
            "other bytes",
            vec![
                (signature, sign_by(&keys, 6, b"v6 other")),
                (signer, me.clone()),
            ],
        ),
        (
            "another signer",
            vec![
                (signature, good.clone()),
                (signer, AccountId::from_bytes([0x0b; 16]).to_string()),
            ],
        ),
        (
            "two signature lines",
            vec![
                (signature, good.clone()),
                (signature, good.clone()),
                (signer, me.clone()),
            ],
        ),
    ];
    for (what, headers) in cases {
        let s = server(move |r| match r.method.as_str() {
            "GET" => headers
                .iter()
                .fold(vault(6, b"v6"), |reply, (n, v)| reply.with(n, v)),
            _ => Response::new(200, b"{}").with("ETag", "\"7\""),
        });
        let mut c = client(&s);
        c.account = Some(held());
        let local = Fake::changed(m(1_200, 4, 65_536));
        let mut l = link();
        let before = l.clone();
        let report = run(&mut c, &mut l, &local, &*TestClock::at(0));
        assert_eq!(report, Report::error(Message::Rollback), "{what}");
        assert_eq!(local.merges(), 0, "{what}: nothing merged");
        assert_eq!(s.count("PUT"), 0, "{what}: nothing uploaded");
        assert_eq!(l, before, "{what}: the state does not move");
    }

    let me2 = me.clone();
    let s = server(move |r| match r.method.as_str() {
        "GET" => vault(6, b"v6").with(signature, &good).with(signer, &me2),
        _ => Response::new(200, b"{}").with("ETag", "\"7\""),
    });
    let mut c = client(&s);
    c.account = Some(held());
    let local = Fake::changed(m(1_200, 4, 65_536));
    let mut l = link();
    let report = run(&mut c, &mut l, &local, &*TestClock::at(0));
    assert_eq!(report.status, Some(Status::Synced(0)), "{report:?}");
    assert_eq!((local.merges(), l.highest), (1, 7));
    let puts: Vec<Request> = vault_requests(&s)
        .into_iter()
        .filter(|r| r.method == "PUT")
        .collect();
    assert_eq!(puts.len(), 1);
    let sent = decode(Form::Url, puts[0].header("upload-signature").unwrap()).unwrap();
    let message = upload_message(&vault_id, 7, &hash(b"merged")).unwrap();
    larsal_crypto::pq::composite_verify(keys.identity_public_key(), &message, &sent).unwrap();
}

/// CRY-05.11, CRY-05 T20 (E25-S5): Larsal's own sync client offers a Larsal
/// sync server only TLS 1.3 and only X25519MLKEM768. A server that offers
/// only X25519, and one that speaks only TLS 1.2 (with X25519 and
/// secp256r1), cannot pick it: the run ends as SYN-03's connection failure
/// (Offline, no message, as with no server at all in T21), no request
/// reaches either server and nothing merges. The control, the same script
/// on a server with every group, gets the run's requests, each connection on
/// the hybrid group over TLS 1.3, read from rustls.
#[test]
fn cry05_11_t20_a_server_that_cannot_pick_x25519mlkem768_fails_as_connection_failure() {
    use rustls::crypto::ring::kx_group::{SECP256R1, X25519};
    let script = |r: &Request| signin(r).unwrap_or_else(|| vault(6, b"v6"));
    let tls12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
    let servers = [
        (
            "X25519 only",
            Scripted::with_tls(vec![X25519], rustls::DEFAULT_VERSIONS, script),
        ),
        (
            "TLS 1.2 only",
            Scripted::with_tls(vec![X25519, SECP256R1], tls12, script),
        ),
    ];
    for (case, s) in &servers {
        let local = Fake::changed(m(1_200, 4, 65_536));
        let mut l = link();
        let got = run(&mut client(s), &mut l, &local, &*TestClock::at(0));
        assert_eq!(got, Report::of(Status::Offline, Vec::new()), "{case}");
        assert_eq!((local.merges(), l), (0, link()), "{case}");
        assert!(s.requests().is_empty(), "{case}: a request was sent");
        assert!(s.agreed().is_empty(), "{case}");
        println!(
            "CRY-05 T20 sync client, server {case}: run {got:?}, {} requests, {} handshakes agreed",
            s.requests().len(),
            s.agreed().len()
        );
    }
    let control = Scripted::new(script);
    let local = Fake::changed(m(1_200, 4, 65_536));
    let _ = run(
        &mut client(&control),
        &mut link(),
        &local,
        &*TestClock::at(0),
    );
    assert!(!control.requests().is_empty());
    let agreed = control.agreed();
    assert!(!agreed.is_empty());
    println!(
        "CRY-05 T20 sync client, control server with every group: {} requests, agreed {agreed:?}",
        control.requests().len()
    );
    for deal in agreed {
        let hybrid = (
            Some(ProtocolVersion::TLSv1_3),
            Some(NamedGroup::X25519MLKEM768),
        );
        assert_eq!(deal, hybrid);
    }
}

/// CRY-05.11, CRY-05 T20: the ClientHello of the sync client's two kinds of
/// connection, the fingerprint read (SYN-01.2) and a pinned request, as a
/// recording server reads it: `supported_versions` lists 0x0304 alone, and
/// `supported_groups` and `key_share` list 0x11EC alone (RFC 8446 4.2.1,
/// 4.2.7, 4.2.8; RFC 10024). The recorder answers nothing, so both end as a
/// connection failure.
#[test]
fn cry05_11_t20_the_sync_client_hello_offers_tls13_and_x25519mlkem768_alone() {
    let hellos = Hellos::record();
    assert_eq!(
        crate::client::fingerprint(&hellos.address()),
        Err(Fail::Offline)
    );
    let pinned = Server::<DeviceKey>::new(&hellos.address(), [7; 32]).unwrap();
    assert_eq!(pinned.health(), Err(Fail::Offline));
    let only = Hello {
        versions: vec![0x0304],
        groups: vec![0x11EC],
        shares: vec![0x11EC],
    };
    let seen = hellos.hellos();
    println!("CRY-05 T20 sync client ClientHellos (fingerprint read, pinned request): {seen:04X?}");
    assert_eq!(seen, [only.clone(), only]);
    // The bytes as sent (RFC 8446 4.2.1, 4.2.7, 4.2.8): one version, one
    // group, and one key share of 1216 bytes (ML-KEM-768's 1184, X25519's 32).
    for (i, hello) in hellos.extension_bytes().iter().enumerate() {
        for (kind, data) in hello {
            let head = &data[..data.len().min(8)];
            println!(
                "CRY-05 T20 ClientHello {i}, extension {kind:#06x}, {} bytes: {head:02X?}",
                data.len()
            );
        }
        let find = |kind: usize| hello.iter().find(|(k, _)| *k == kind).map(|(_, d)| &d[..]);
        assert_eq!(find(0x002b), Some(&[0x02, 0x03, 0x04][..]));
        assert_eq!(find(0x000a), Some(&[0x00, 0x02, 0x11, 0xEC][..]));
        let share = find(0x0033).unwrap();
        assert_eq!(share[..6], [0x04, 0xC4, 0x11, 0xEC, 0x04, 0xC0]);
        assert_eq!(share.len(), 2 + 4 + 1216);
    }
}

/// CRY-05.11, CRY-05 T20: Larsal's server and the sync client agree
/// X25519MLKEM768 over TLS 1.3, read from rustls on the server's side of
/// each connection: the tap holds Larsal's server's own TLS configuration
/// (its certificate, key and groups, from `Certificate::server_config`) and
/// passes each request on. Sign-up, sign-in, the list and the health check
/// all go through it.
#[test]
fn cry05_11_t20_larsal_server_agrees_x25519mlkem768_over_tls13() {
    let app = larsal_server();
    let tap = Scripted::tap(&app);
    assert_eq!(tap.pin, app.pin);
    let mut a = Server::new(&tap.address(), tap.pin).unwrap();
    a.sign_for_port(app.port);
    a.sign_up(DeviceKey::test_seam().unwrap()).unwrap();
    assert!(a.list().unwrap().is_empty());
    assert_eq!(a.health(), Ok(true));
    assert!(tap.requests().len() >= 4, "{:?}", tap.requests());
    let agreed = tap.agreed();
    assert!(!agreed.is_empty());
    println!(
        "CRY-05 T20 sync client and Larsal's server: {} requests, agreed {agreed:?}",
        tap.requests().len()
    );
    for deal in agreed {
        let hybrid = (
            Some(ProtocolVersion::TLSv1_3),
            Some(NamedGroup::X25519MLKEM768),
        );
        assert_eq!(deal, hybrid);
    }
}

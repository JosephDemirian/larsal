#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::ops::{Open, vault_open, vault_tree};
use demo::{NOW, OTP_SECRET, SSH_PASSWORD, uuid};
use larsal_core::time::Utc;
use larsal_crypto::secret::SecretString;
use larsal_format::limits::Limits;
use larsal_format::{Opened, Saved};
use larsal_model::settings::Kdf;
use larsal_model::{Group, Uuid};
use larsal_proto::messages::VaultId;

#[path = "../../../tests/demo/browse.rs"]
mod demo;

/// A zone two hours ahead of UTC.
struct East;

impl Zone for East {
    fn offset(&self, _: Time) -> i64 {
        7_200
    }
}

/// A session with `vault` open (saved and read again, as a file is).
fn session(mut vault: Vault) -> Session {
    vault.encryption.kdf = Kdf::AesKdf { rounds: 1 };
    let password = SecretString::new("demo-pass".into());
    let credentials = larsal_format::keys::Credentials {
        password: Some(&password),
        key_file: None,
        hardware_key: None,
    };
    let limits = Limits::DEFAULT;
    let clock = || Duration::from_secs(NOW as u64);
    let mut host = crate::host::web_host(1 << 30);
    let saved = larsal_format::save(&vault, &credentials, None, &mut host, &limits, None, clock);
    let Ok(Saved::File(file)) = saved else {
        panic!("demo save failed");
    };
    let opened = larsal_format::open(&file.bytes, &credentials, &mut host, &limits, None, clock);
    let Ok(Opened::Vault(opened)) = opened else {
        panic!("demo open failed");
    };
    let part = larsal_format::keyfile::read_key_file(std::io::Cursor::new([1; 32]), &limits);
    Session {
        vault: Some(Open {
            opened,
            id: VaultId::from_bytes([1; 16]),
            version: 1,
            password,
            key_file: part.unwrap(),
            lost: false,
        }),
        ..Session::default()
    }
}

fn now() -> Duration {
    Duration::from_secs(NOW as u64)
}

fn input(fields: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        out.extend_from_slice(&u32::try_from(f.len()).unwrap().to_be_bytes());
        out.extend_from_slice(f.as_bytes());
    }
    out
}

/// A reply's text, or its status.
fn said(reply: Reply) -> Result<String, Status> {
    reply.map(|r| String::from_utf8(r.unwrap().expose().to_vec()).unwrap())
}

fn search(s: &mut Session, query: &str) -> Result<String, Status> {
    said(vault_search(s, &input(&[query]), &now, &Utc))
}

fn detail(s: &Session, n: u8) -> String {
    said(entry_detail(s, &input(&[&hex(uuid(n))]), now())).unwrap()
}

fn value(s: &Session, n: u8, name: &str) -> Result<String, Status> {
    said(entry_value(s, &input(&[&hex(uuid(n)), name]), now(), &East))
}

fn code(s: &Session, n: u8, at: u64) -> Result<String, Status> {
    let at = Duration::from_secs(at);
    said(otp_code(s, &input(&[&hex(uuid(n))]), at))
}

/// The ids of `ns` as `vault_search` gives them.
fn ids(ns: &[u8]) -> String {
    let ids: Vec<String> = ns
        .iter()
        .map(|n| format!("\"{}\"", hex(uuid(*n))))
        .collect();
    format!(
        r#"{{"ids":[{}],"invalid":false,"more":false}}"#,
        ids.join(",")
    )
}

#[test]
fn e20_s8b_web01_3_orders_and_inputs_have_their_status() {
    type Op = fn(&mut Session, &[u8]) -> Reply;
    let ops: [(&str, Op, &[&str]); 4] = [
        (
            "vault_search",
            |s, i| vault_search(s, i, &now, &Utc),
            &["x"],
        ),
        ("entry_detail", |s, i| entry_detail(s, i, now()), &["id"]),
        (
            "entry_value",
            |s, i| entry_value(s, i, now(), &Utc),
            &["id", "Password"],
        ),
        ("otp_code", |s, i| otp_code(s, i, now()), &["id"]),
    ];
    let mut s = session(demo::vault());
    for (name, op, fields) in ops {
        let mut none = Session::default();
        assert_eq!(
            said(op(&mut none, &input(fields))),
            Err(Status::Other),
            "{name}: no vault"
        );
        assert_eq!(
            said(op(&mut s, &[])),
            Err(Status::Unreadable),
            "{name}: no field"
        );
        let mut more = fields.to_vec();
        more.push("x");
        assert_eq!(
            said(op(&mut s, &input(&more))),
            Err(Status::Unreadable),
            "{name}: one more"
        );
        if fields[0] != "id" {
            continue;
        }
        let with = |id: &str| {
            let mut f = fields.to_vec();
            f[0] = id;
            input(&f)
        };
        for id in ["", "3a", &"3A".repeat(16), &format!("{}0", "3a".repeat(16))] {
            assert_eq!(
                said(op(&mut s, &with(id))),
                Err(Status::Unreadable),
                "{name}: {id:?}"
            );
        }
        // A group's id and an id nothing has.
        for id in [hex(uuid(1)), hex(uuid(0xee))] {
            assert_eq!(
                said(op(&mut s, &with(&id))),
                Err(Status::Other),
                "{name}: {id}"
            );
        }
    }
    let mut not_utf8 = input(&["xx"]);
    not_utf8[5] = 0xff;
    assert_eq!(
        said(vault_search(&mut s, &not_utf8, &now, &Utc)),
        Err(Status::Unreadable)
    );
}

#[test]
fn e20_s8b_web01_12_search_is_the_macs_with_the_webs_settings() {
    let mut s = session(demo::vault());
    // Tree order, case ignored, the root as the base, the bin left out.
    assert_eq!(
        search(&mut s, "t:CODE"),
        Ok(ids(&[demo::OTP, demo::STEAM, demo::HOTP]))
    );
    assert_eq!(search(&mut s, "tag:Favorite"), Ok(ids(&[demo::P1])));
    assert_eq!(search(&mut s, "t:Deleted"), Ok(ids(&[])));
    assert_eq!(search(&mut s, "is:expired"), Ok(ids(&[demo::OTP])));
    assert_eq!(
        search(&mut s, "*t:["),
        Ok(r#"{"ids":[],"invalid":true,"more":false}"#.into())
    );
    // FEA-01.32: 1,024 characters run, 1,025 do not; nor do 17 patterns.
    assert_eq!(search(&mut s, &"x".repeat(1_024)), Ok(ids(&[])));
    assert_eq!(
        search(&mut s, &"x".repeat(1_025)),
        Err(Status::SearchTooLong)
    );
    assert_eq!(
        search(&mut s, &"*a ".repeat(17)),
        Err(Status::SearchTooLong)
    );
    // A hidden title, a hidden user name and a password are found by their
    // own search terms, as on the Mac: ids alone leave.
    assert_eq!(
        search(&mut s, "t:demo-hidden-title"),
        Ok(ids(&[demo::HIDDEN]))
    );
    assert_eq!(search(&mut s, "pw:demo-otp"), Ok(ids(&[demo::OTP])));
}

#[test]
fn e20_s8b_web01_12_expired_days_are_the_browsers() {
    let mut s = session(demo::vault());
    let id = uuid(demo::SSH);
    let opened = &mut s.vault.as_mut().unwrap().opened.vault;
    let servers = &mut opened.root.groups[0].groups[0];
    let e = servers.entries.iter_mut().find(|e| e.uuid == id).unwrap();
    e.times.expires = true;
    // 2026-10-27T10:30:00Z: at UTC+2 still within two days of 12:00Z by the
    // local clock, as at UTC.
    e.times.expiry = demo::time(NOW + 2 * 86_400 - 5_400);
    let mut within = |zone: &dyn Zone, query: &str| {
        said(vault_search(&mut s, &input(&[query]), &now, zone)).unwrap()
    };
    assert_eq!(within(&Utc, "is:expired-2"), ids(&[demo::OTP, demo::SSH]));
    assert_eq!(within(&Utc, "is:expired-1"), ids(&[demo::OTP]));
    // A zone whose clock goes back an hour inside the window: two local days
    // are 49 hours, so an expiry 48.5 hours away is inside only there.
    struct Autumn;
    impl Zone for Autumn {
        fn offset(&self, t: Time) -> i64 {
            if t < demo::time(NOW + 3_600) {
                7_200
            } else {
                3_600
            }
        }
    }
    let e = &mut s.vault.as_mut().unwrap().opened.vault.root.groups[0].groups[0].entries;
    let e = e.iter_mut().find(|e| e.uuid == id).unwrap();
    e.times.expiry = demo::time(NOW + 2 * 86_400 + 1_800);
    let mut within = |zone: &dyn Zone, query: &str| {
        said(vault_search(&mut s, &input(&[query]), &now, zone)).unwrap()
    };
    assert_eq!(within(&Utc, "is:expired-2"), ids(&[demo::OTP]));
    assert_eq!(
        within(&Autumn, "is:expired-2"),
        ids(&[demo::OTP, demo::SSH])
    );
}

/// The clock's year rates a year in a password (LD-136 change 11), the
/// ratings stay for the next search, and an open drops them.
#[test]
fn e20_s8b_web01_12_weak_rates_once_with_the_clocks_year() {
    let at = |y: i64| {
        let t = Time::from_civil(larsal_model::times::Civil {
            year: y,
            month: 12,
            day: 31,
            hour: 23,
            minute: 59,
            second: 59,
        });
        Duration::from_secs(u64::try_from(unix(t.unwrap())).unwrap())
    };
    assert_eq!((year(at(2026)), year(at(2040))), (2026, 2040));
    assert_eq!(year(at(2026) + Duration::from_secs(1)), 2027);
    for password in ["summer2019", "1991-04-13"] {
        let (a, b) = (bits(password, &[], 2026), bits(password, &[], 2076));
        assert!(a > 0.0 && b > a, "{password}: {a} {b}");
    }
    // 19-9-2045 or 1992-04-5: the date nearer to the caller's year counts.
    let (a, b) = (bits("1992045", &[], 2026), bits("1992045", &[], 2000));
    assert!((a - b).abs() < 1e-9, "{a} {b}");

    let mut s = session(demo::vault());
    assert!(search(&mut s, "t:SSH").is_ok() && s.ratings.is_empty());
    let weak = search(&mut s, "is:weak").unwrap();
    assert!(weak.contains(&hex(uuid(demo::SSH))), "{weak}");
    assert!(!s.ratings.is_empty());
    let before = s.ratings.clone();
    // A refused query keeps them, a second one uses them.
    assert_eq!(
        search(&mut s, &"x".repeat(1_025)),
        Err(Status::SearchTooLong)
    );
    assert_eq!(search(&mut s, "is:weak"), Ok(weak));
    assert_eq!(s.ratings, before);
    assert_eq!(vault_open(&mut s, &[]).err(), Some(Status::Other));
    assert!(s.vault.is_none() && s.ratings.is_empty());
}

/// The page has one thread and one estimate can take half a second (LD-137):
/// a call starts no rating after [`RATE_FOR`] but rates at least one, says
/// that there is more to do, and the same query again goes on where it
/// stopped.
#[test]
fn e20_s8b_web01_12_a_long_rating_comes_in_steps() {
    let mut s = session(demo::vault());
    let whole = search(&mut s, "is:weak").unwrap();
    let all = s.ratings.len();
    s.ratings.clear();
    // Each look at this clock is 150 ms later: one at the call's start, then
    // one before each rating but the first, so a call rates two.
    let t = Cell::new(now());
    let clock = || t.replace(t.get() + Duration::from_millis(150));
    let mut steps = 0;
    let last = loop {
        let got = said(vault_search(&mut s, &input(&["is:weak"]), &clock, &Utc)).unwrap();
        if got != r#"{"ids":[],"invalid":false,"more":true}"# {
            break got;
        }
        steps += 1;
        assert_eq!(s.ratings.len(), 2 * steps);
        assert!(steps < all, "no end");
    };
    assert_eq!((last, s.ratings.len()), (whole.clone(), all));
    assert!(steps > 0 && steps == (all - 1) / 2, "{steps} of {all}");
    // A clock that is past the step at every look still rates one a call,
    // so the page's calls come to an end (C2-F3).
    s.ratings.clear();
    let clock = || t.replace(t.get() + RATE_FOR + Duration::from_millis(50));
    let mut calls = 0;
    let last = loop {
        let got = said(vault_search(&mut s, &input(&["is:weak"]), &clock, &Utc)).unwrap();
        calls += 1;
        assert_eq!(s.ratings.len(), calls);
        if got != r#"{"ids":[],"invalid":false,"more":true}"# {
            break got;
        }
        assert!(calls < all, "no end");
    };
    assert_eq!((last, calls), (whole, all));
    // A query without is:weak rates nothing and is never cut short.
    s.ratings.clear();
    let code = said(vault_search(&mut s, &input(&["t:CODE"]), &clock, &Utc));
    assert_eq!(code, Ok(ids(&[demo::OTP, demo::STEAM, demo::HOTP])));
    assert!(s.ratings.is_empty());
}

#[test]
fn e20_s8b_web01_11_the_entry_view_is_the_macs_without_a_passkey_field() {
    let s = session(demo::vault());
    let day = NOW - 86_400;
    assert_eq!(
        detail(&s, demo::P1),
        format!(
            concat!(
                r#"{{"accessed":{d},"attachments":[],"code":false,"created":{d},"expired":false,"expires":null,"#,
                r#""fields":[{{"copy":true,"name":"UserName","show":false,"text":"alice"}},"#,
                r#"{{"copy":true,"name":"URL","show":false,"text":"https://example.com"}}],"#,
                r#""icon":0,"id":"{i}","modified":{m},"passkey":{{"rp":"example.com","user":"alice"}},"#,
                r#""tags":["Favorite","Passkey"],"title":"Example (Passkey)"}}"#
            ),
            d = day,
            i = hex(uuid(demo::P1)),
            m = NOW - 3_600
        )
    );
    // The user name other apps write: the Passkey line's, never a row.
    let foreign = detail(&s, demo::FOREIGN);
    assert!(foreign.contains(r#""passkey":{"rp":"a.example","user":"carol-elsewhere"}"#));
    assert!(!foreign.contains(std::str::from_utf8(&demo::FOREIGN_USER).unwrap()));
    // Protected text is null, its row offers both; a custom icon is 0; the
    // attachments are names, in the file's order.
    let ssh = detail(&s, demo::SSH);
    let settings = std::str::from_utf8(&demo::SSH_SETTINGS).unwrap();
    for part in [
        &format!(r#""attachments":["{settings}","id_demo"]"#),
        r#"{"copy":true,"name":"Password","show":true,"text":null}"#,
        r#"{"copy":false,"name":"Host","show":false,"text":"demo.example"}"#,
        r#""icon":0"#,
        r#""passkey":null"#,
    ] {
        assert!(ssh.contains(part), "{part} in {ssh}");
    }
    // A hidden title is null in the head and a row of its own.
    let hidden = detail(&s, demo::HIDDEN);
    assert!(hidden.contains(r#""title":null"#), "{hidden}");
    assert!(
        hidden.contains(concat!(
            r#""fields":[{"copy":true,"name":"Title","show":true,"text":null},"#,
            r#"{"copy":true,"name":"UserName","show":true,"text":null},"#,
            r#"{"copy":true,"name":"URL","show":true,"text":null}]"#
        )),
        "{hidden}"
    );
    // One-time password settings are a mark and no row; the expiry.
    let otp = detail(&s, demo::OTP);
    assert!(
        otp.contains(r#""code":true"#) && !otp.contains(r#""name":"otp""#),
        "{otp}"
    );
    assert!(otp.contains(r#""expired":true"#), "{otp}");
    assert!(otp.contains(&format!(r#""expires":{}"#, NOW - 60)), "{otp}");
    // References stay as written (R6): the Mac resolves them on Copy alone.
    let refs = detail(&s, demo::REFS);
    assert!(refs.contains(r#""title":"to {REF:P@I:3A3A"#), "{refs}");
    assert!(refs.contains(r#""name":"UserName","show":false,"text":"{REF:P@I:3A3A"#));
    // The vault's own flags hide too.
    let mut v = demo::vault();
    v.meta.memory_protection.title = true;
    v.meta.memory_protection.user_name = true;
    v.meta.memory_protection.url = true;
    let p1 = detail(&session(v), demo::P1);
    assert!(
        p1.contains(r#""title":null"#) && !p1.contains("Example") && !p1.contains("https"),
        "{p1}"
    );
}

/// C7 on every reply that lists: no value that is hidden in the vault, in no
/// form; the control finds one that is planted.
#[test]
fn e20_s8b_web01_5_no_listing_holds_a_hidden_value() {
    let mut s = session(demo::vault());
    let mut said_all = said(vault_tree(&s, &[], now())).unwrap();
    for n in 0x31..=0x3f {
        said_all += &detail(&s, n);
    }
    for query in ["*", "is:weak", "pw:demo", "attr:key"] {
        said_all += &search(&mut s, query).unwrap();
    }
    let vault = demo::vault();
    let mut hidden: Vec<String> = vec![OTP_SECRET.into(), "demo-old-ssh-pass".into()];
    for e in vault.root.all_entries() {
        // "{TOTP}" stands in a note as well, where nothing hides it.
        let secret = |(_, f): &(&str, &Field)| {
            f.protected && f.value.len() >= 6 && f.value.expose() != "{TOTP}"
        };
        hidden.extend(
            e.fields()
                .filter(secret)
                .map(|(_, f)| f.value.expose().into()),
        );
        let bytes = e.attachments.iter().map(|a| a.data.expose().to_vec());
        hidden.extend(bytes.map(|b| String::from_utf8(b).unwrap()));
    }
    assert!(hidden.len() > 30, "{}", hidden.len());
    for h in &hidden {
        assert!(!said_all.contains(h.trim()), "{h}");
        for line in h.lines().filter(|l| l.len() > 20) {
            assert!(!said_all.contains(line), "{line}");
        }
    }
    said_all += SSH_PASSWORD;
    assert!(hidden.iter().any(|h| said_all.contains(h.as_str())));
}

#[test]
fn e20_s8b_web01_5_a_value_leaves_only_for_a_field_the_view_offers() {
    let s = session(demo::vault());
    assert_eq!(
        value(&s, demo::SSH, "Password").as_deref(),
        Ok(SSH_PASSWORD)
    );
    assert_eq!(value(&s, demo::SSH, "UserName").as_deref(), Ok("demo"));
    assert_eq!(
        value(&s, demo::HIDDEN, "Title").as_deref(),
        Ok("demo-hidden-title")
    );
    assert_eq!(
        value(&s, demo::NAMES, "Password ").as_deref(),
        Ok("space-after-name")
    );
    assert_eq!(value(&s, demo::NAMES, "Empty").as_deref(), Ok(""));
    let foreign = std::str::from_utf8(&demo::FOREIGN_USER).unwrap();
    let settings = std::str::from_utf8(&demo::SSH_SETTINGS).unwrap();
    let refused: &[(u8, &[&str])] = &[
        (
            demo::P1,
            &[
                "KPEX_PASSKEY_RELYING_PARTY",
                "KPEX_PASSKEY_USERNAME",
                "KPEX_PASSKEY_CREDENTIAL_ID",
                "KPEX_PASSKEY_GENERATED_USER_ID",
                "KPEX_PASSKEY_USER_HANDLE",
                "KPEX_PASSKEY_PRIVATE_KEY_PEM",
                "KPEX_PASSKEY_FLAG_BE",
                "KPEX_PASSKEY_FLAG_BS",
                "KPEX_PASSKEY",
                "Title",
                "Tags",
            ],
        ),
        (demo::FOREIGN, &[foreign]),
        (demo::OTP, &["otp", "TOTP Seed", "TOTP Settings"]),
        (
            demo::BAD_DIGITS,
            &[
                "TimeOtp-Secret-Base32",
                "TimeOtp-Algorithm",
                "TimeOtp-Length",
                "TimeOtp-Period",
            ],
        ),
        (
            demo::SSH,
            &["id_demo", settings, "Host", "Notes", "password", ""],
        ),
        (demo::MARKUP, &["Notes", "Password", "<b>name</b>"]),
        (demo::NAMES, &["password", " Password ", "otp"]),
    ];
    for (n, names) in refused {
        for name in *names {
            assert_eq!(value(&s, *n, name), Err(Status::Other), "{n:x} {name:?}");
        }
    }
    // The recycle bin's entries show, as on the Mac.
    assert_eq!(
        value(&s, demo::BINNED, "Password").as_deref(),
        Ok("demo-binned-pass")
    );
}

/// F-272 (MOD-12.16; MOD-12.17's input): a vault from another app with
/// ProtectPassword off and a Password stored without a flag of its own. It
/// stays in wasm as on the Mac: no text, Show and Copy; `entry_value` gives
/// it; no other reply holds it, raw, hex or base64 (T26).
#[test]
fn e20_s8b_f272_a_password_the_vault_does_not_flag_stays_in_wasm() {
    let mut v = demo::vault();
    v.meta.memory_protection.password = false;
    let servers = &mut v.root.groups[0].groups[0];
    let ssh = servers
        .entries
        .iter_mut()
        .find(|e| e.uuid == uuid(demo::SSH));
    let ssh = ssh.unwrap();
    ssh.set_field("Password".into(), demo::field(SSH_PASSWORD, false));
    let mut s = session(v);
    let opened = &s.vault.as_ref().unwrap().opened.vault;
    let stored = opened
        .root
        .all_entries()
        .find(|e| e.uuid == uuid(demo::SSH));
    let stored = stored.unwrap().field("Password").unwrap();
    assert!(!stored.protected && !opened.meta.memory_protection.password);
    let ssh = detail(&s, demo::SSH);
    let row = r#"{"copy":true,"name":"Password","show":true,"text":null}"#;
    assert!(ssh.contains(row), "{ssh}");
    assert_eq!(
        value(&s, demo::SSH, "Password").as_deref(),
        Ok(SSH_PASSWORD)
    );
    let mut said_all = said(vault_tree(&s, &[], now())).unwrap();
    for n in 0x31..=0x3f {
        said_all += &detail(&s, n);
    }
    for query in ["*", "is:weak", "pw:demo", "attr:key"] {
        said_all += &search(&mut s, query).unwrap();
    }
    let bytes = SSH_PASSWORD.as_bytes();
    let hexed: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let based = larsal_crypto::base64::encode(larsal_crypto::base64::Form::Padded, bytes);
    for form in [SSH_PASSWORD, hexed.as_str(), based.as_str()] {
        assert!(!said_all.contains(form), "{form}");
    }
}

#[test]
fn e20_s8b_web01_13_a_value_resolves_as_copy_resolves_it() {
    let s = session(demo::vault());
    let loud = SSH_PASSWORD.to_uppercase();
    for (name, want) in [
        ("Password", loud.as_str()),
        ("UserName", SSH_PASSWORD),
        ("URL", "https://example.com/demo"),
        ("Code", "287082"),
        // Local time two hours ahead (MOD-08.10): 1970-01-01 02:00:59.
        ("Day", "19700101020059"),
        ("Folder", "|"),
        // LD-170 (4): no placeholder lets a hidden field out.
        ("Key", "|"),
        ("Loop", "{S:Loop}"),
    ] {
        let ask = input(&[&hex(uuid(demo::REFS)), name]);
        let got = said(entry_value(&s, &ask, Duration::from_secs(59), &East));
        assert_eq!(got.as_deref(), Ok(want), "{name}");
    }
}

/// LD-126: one Show or Copy has the Mac's bound on its work; a value past it
/// comes as stored (MOD-08.20).
#[test]
fn e20_s8b_web01_13_one_value_has_the_macs_work_bound() {
    let mut s = session(demo::vault());
    let field = |value| Field {
        value: SecretString::new(value),
        protected: true,
    };
    let servers = &mut s.vault.as_mut().unwrap().opened.vault.root.groups[0].groups[0];
    let e = servers
        .entries
        .iter_mut()
        .find(|e| e.uuid == uuid(demo::SSH));
    let e = e.unwrap();
    e.set_field("Long".into(), field("q".repeat(60_000)));
    // Sixteen replaces of it pass the bound and no other one of MOD-08.
    let one = "{T-REPLACE-RX:/{S:Long}/z/r/}";
    e.set_field("One".into(), field(one.into()));
    e.set_field("Password".into(), field(one.repeat(16)));
    assert_eq!(value(&s, demo::SSH, "One"), Ok("q".repeat(60_000)));
    assert!(value(&s, demo::SSH, "Password") == Ok(one.repeat(16)));
}

#[test]
fn e20_s8b_web01_15_codes_and_their_error_states() {
    let s = session(demo::vault());
    // RFC 6238's SHA-1 vectors, the last 6 digits, and the seconds left.
    for (at, code6, left) in [
        (59, "287082", 1),
        (1_111_111_109, "081804", 1),
        (1_111_111_111, "050471", 29),
        (1_234_567_890, "005924", 30),
        (2_000_000_000, "279037", 10),
        (20_000_000_000, "353130", 10),
    ] {
        let want = format!(r#"{{"code":"{code6}","period":30,"seconds":{left}}}"#);
        assert_eq!(code(&s, demo::OTP, at), Ok(want), "{at}");
    }
    // RFC 4226's counters 0 to 9.
    let counters = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];
    for (n, want) in (0u64..).zip(counters) {
        assert!(code(&s, demo::OTP, n * 30).unwrap().contains(want), "{n}");
    }
    // FEA-04's case 04-09: Steam's letters with no `digits` in the link.
    let steam = r#"{"code":"PV9M4J","period":30,"seconds":1}"#;
    assert_eq!(code(&s, demo::STEAM, 59).as_deref(), Ok(steam));
    for (n, error) in [
        (demo::HOTP, "MSG-OTP-UNSUPPORTED"),
        (demo::BAD_KEY, "MSG-OTP-INVALID-KEY"),
        (demo::BAD_STEP, "MSG-OTP-INVALID-STEP"),
        (demo::BAD_DIGITS, "MSG-OTP-INVALID-DIGITS"),
    ] {
        assert_eq!(code(&s, n, 59), Ok(format!(r#"{{"error":"{error}"}}"#)));
    }
    assert_eq!(code(&s, demo::SSH, 59), Err(Status::Other));
}

/// The longest code's reply fits the buffer it is written into, so it never
/// moves and leaves a copy behind.
#[test]
fn e20_s8b_web01_4_a_codes_reply_never_grows_its_buffer() {
    let mut root = Group::new(uuid(1), "Vault".into(), Time::default());
    let mut e = Entry::new(uuid(2), Time::default());
    let long = format!("otpauth://totp/x?secret={OTP_SECRET}&digits=10&period=86400");
    e.set_field("otp".into(), demo::field(&long, true));
    root.entries.push(e);
    let s = session(Vault::new(root, Time::default()));
    let longest = code(&s, 2, 0).unwrap();
    assert!(
        longest.contains(r#""period":86400,"seconds":86400"#),
        "{longest}"
    );
    assert!(longest.len() <= 64, "{}", longest.len());
}

/// An id that stands twice: the first in tree order, for every operation.
#[test]
fn e20_s8b_web01_3_a_repeated_id_is_the_first_entry() {
    let mut root = Group::new(uuid(1), "Vault".into(), Time::default());
    let mut sub = Group::new(uuid(3), "Sub".into(), Time::default());
    for (group, text) in [(&mut sub, "second"), (&mut root, "first")] {
        let mut e = Entry::new(Uuid([2; 16]), Time::default());
        e.set_field("Password".into(), demo::field(text, true));
        group.entries.push(e);
    }
    root.groups.push(sub);
    let vault = Vault::new(root, Time::default());
    let found = entry(&vault, hex(uuid(2)).as_bytes()).unwrap();
    assert_eq!(found.value("Password"), "first");
}

//! E20-S9: what only `prf_keep`, `prf_open` and `prf_wrap` do. Their place in
//! every path is in tests/demo/paths.txt, with the other nine's.

use super::*;

const VISIT: [&str; 2] = ["prf_keep", "signin_key"];
const KITS_ADD: [&str; 3] = ["kit_read", "recovery_sign", "account_unlock"];
/// What an unlock keeps when no blob is made of its account secret.
const UNLOCKED: [&str; 3] = ["account", "identity-key", "passkey"];

/// A page after `steps`, each with success.
fn after(steps: &[&[&str]]) -> Page {
    let mut page = Page::new();
    page.steps(&steps.concat());
    page
}

/// SYN-06.18, AT-M05: `prf_open` takes this browser's blob of this account
/// with this passkey's PRF output, and no other: status 2 for each, nothing
/// said about why, nothing kept changed, and the right one opens after them.
#[test]
fn e20_s9_syn06_18_prf_open_takes_this_browsers_blob_only() {
    let demo = &DEMO.0;
    let mut page = after(&[&VISIT]);
    let before = kept(&page.s);
    let (account, id) = (demo.id.to_string(), demo::passkey("16.2").2);
    let (good, other) = (page.blob.clone(), changed(&id, 5));

    let mut blobs: Vec<_> = (0..good.len()).map(|at| changed(&good, at)).collect();
    blobs.extend([
        demo.prf(&page.output, &other).0,
        Demo::new().prf(&page.output, &id).0,
        [&good[..], &[0]].concat(),
        good[..61].to_vec(),
        Vec::new(),
    ]);
    let others = demo::new_id().to_string();
    let mut inputs: Vec<_> = blobs
        .iter()
        .map(|blob| input(&[account.as_bytes(), &id, blob]))
        .collect();
    inputs.push(input(&[others.as_bytes(), &id, &good]));
    inputs.push(input(&[account.as_bytes(), &other, &good]));
    for input in inputs {
        assert_eq!(page.call("prf_open", &input), Err(2));
        assert!(kept(&page.s) == before);
    }
    page.steps(&["prf_open", "account_unlock"]);
    assert_eq!(page.s.account.as_ref().unwrap().id, demo.id);

    let mut page = Page::new();
    page.output = changed(&page.output, 31);
    page.steps(&VISIT);
    assert_eq!(page.step("prf_open"), Err(2), "another passkey");
}

/// WEB-03.13: `prf_wrap` gives 62 bytes that the next visit opens, in every
/// path that makes a blob, and another blob each time (CRY-04.7).
#[test]
fn e20_s9_web03_13_the_next_visit_opens_what_prf_wrap_gave() {
    let code = ["passkey_key", "compare_commit", "compare_code", "seal_open"];
    let mut blobs = Vec::new();
    for steps in [
        [&KITS_ADD[..], &VISIT],
        [&VISIT, &["kit_read", "account_unlock"]],
        [&code, &["prf_keep", "signin_key", "account_unlock"]],
    ] {
        let mut page = after(&steps);
        let blob = page.step("prf_wrap").unwrap();
        assert_eq!(blob.len(), larsal_proto::prf::BLOB_LEN);
        assert_ne!(blob, page.blob);
        blobs.push(blob.clone());

        lock(&mut page.s, &[]).unwrap();
        page.blob = blob;
        page.steps(&VISIT);
        page.steps(&["prf_open", "account_unlock"]);
        assert_eq!(names(&page.s), UNLOCKED, "{steps:?}");
    }
    blobs.sort();
    blobs.dedup();
    assert_eq!(blobs.len(), 3);
}

/// WEB-01.3: ids that do not read, and for `prf_wrap` another account's, end
/// both secrets with status 1; a credential id has 16 to 1,023 bytes
/// (WEB-03.5).
#[test]
fn e20_s9_web01_3_ids_that_do_not_read_end_both_secrets() {
    let account = DEMO.0.id.to_string();
    let (good, id) = (account.as_bytes(), demo::passkey("16.2").2);
    let (upper, other) = (account.to_uppercase(), demo::new_id().to_string());
    let long = vec![7; 1_024];
    let wrap = [&VISIT[..], &["kit_read", "account_unlock"]];
    for (op, steps, left) in [
        ("prf_open", &[&VISIT[..]][..], "passkey"),
        ("prf_wrap", &wrap, "account identity-key passkey"),
    ] {
        let ids: [(&[u8], &[u8]); 6] = [
            (upper.as_bytes(), &id),
            (&good[..31], &id),
            (b"", &id),
            (good, &long[..15]),
            (good, &long),
            (other.as_bytes(), &id),
        ];
        // `prf_open` tells another account by the blob.
        for (of, id) in &ids[..if op == "prf_open" { 5 } else { 6 }] {
            let mut page = after(steps);
            let blob = page.blob.clone();
            let mut fields = vec![*of, *id];
            fields.extend((op == "prf_open").then_some(&blob[..]));
            let status = page.call(op, &input(&fields));
            assert_eq!(status, Err(1), "{op}, {of:?}, {} bytes", id.len());
            assert_eq!(names(&page.s).join(" "), left, "{op}");
        }
    }
    for len in [16, 1_023] {
        let mut page = after(&wrap);
        let reply = page.call("prf_wrap", &input(&[good, &long[..len]]));
        assert_eq!(reply.map(|r| r.len()), Ok(62), "{len}");
    }
}

/// WEB-03.7, WEB-01.3: a sign-in that `signin_key` refuses ends its PRF
/// output, and with it the account secret of an unlock before it.
#[test]
fn e20_s9_web03_7_a_refused_sign_in_ends_the_prf_output_and_the_account_secret() {
    let [data, client, signature] = demo::assertion("16.2");
    let key = demo::passkey("16.2").1;
    let wrong = changed(&signature, 20);
    for steps in [
        &[&["prf_keep"][..]][..],
        &[&VISIT],
        &[&KITS_ADD, &["prf_keep"]],
        &[&VISIT, &["kit_read", "account_unlock"]],
    ] {
        for (status, key, signature) in [(3, &key[..], &wrong), (1, &key[..64], &signature)] {
            let mut page = after(steps);
            let refused = page.call("signin_key", &input(&[key, &data, &client, signature]));
            assert_eq!(refused, Err(status), "{steps:?}");
            let left = names(&page.s);
            let gone = ["prf", "prf-new", "account-secret"];
            assert!(!left.iter().any(|k| gone.contains(k)), "{steps:?} {left:?}");
        }
    }
}

/// WEB-01.7 after `prf_open`: the account password and the record are checked
/// as after a kit, and status 2 alone changes nothing kept.
#[test]
fn e20_s9_web01_7_the_unlock_after_a_blob_is_checked_as_after_a_kit() {
    for (what, record, [want, _]) in demo::records(&DEMO.0) {
        let mut page = after(&[&VISIT, &["prf_open"]]);
        let before = kept(&page.s);
        page.record = record;
        let got = page.step("account_unlock").err().unwrap_or(0);
        assert_eq!(got, want, "{what}");
        match want {
            0 => assert_eq!(names(&page.s), UNLOCKED, "{what}"),
            2 => assert!(kept(&page.s) == before, "{what}"),
            _ => assert_eq!(names(&page.s), ["passkey"], "{what}"),
        }
    }
    let mut page = after(&[&VISIT, &["prf_open"]]);
    let before = kept(&page.s);
    page.password = "demo-account-pass-8";
    assert_eq!(page.step("account_unlock"), Err(2));
    assert!(kept(&page.s) == before);
    page.password = PASSWORD;
    page.steps(&["account_unlock"]);
}

/// R1, WEB-03.13 (round 1's C1-01, Checker 1's probe): a visit that opened a
/// blob makes none. While the blob's account secret waits for its unlock,
/// `prf_keep` is status 7 and changes nothing; after the unlock no PRF output
/// is left to seal with. A kit read after the blob takes the place of its
/// secret: that visit is the kit's, and its end makes a blob.
#[test]
fn e20_s9_web03_13_no_blob_after_a_blob_opened() {
    let mut page = after(&[&VISIT, &["prf_open"]]);
    let before = kept(&page.s);
    assert_eq!(page.step("prf_keep"), Err(7));
    assert!(kept(&page.s) == before);
    page.steps(&["signin_key", "account_unlock"]);
    assert_eq!(page.step("prf_wrap"), Err(7));
    assert_eq!(names(&page.s), UNLOCKED);

    let mut page = after(&[&VISIT, &["prf_open", "kit_read"], &VISIT]);
    page.steps(&["account_unlock"]);
    let blob = page.step("prf_wrap").unwrap();
    assert_eq!(blob.len(), larsal_proto::prf::BLOB_LEN);
    assert_eq!(names(&page.s), UNLOCKED);
}

/// WEB-01.3 (round 1's C2-B): an unlock keeps the account secret only beside
/// a PRF output that `signin_key` checked. A PRF output kept before a kit's
/// unlock and checked after it seals nothing; checked before it, it does.
#[test]
fn e20_s9_web01_3_an_unchecked_prf_output_keeps_no_account_secret() {
    let mut page = after(&[&["prf_keep", "kit_read", "account_unlock"]]);
    assert_eq!(names(&page.s).join(" "), "account identity-key prf-new");
    page.steps(&["signin_key"]);
    assert_eq!(page.step("prf_wrap"), Err(7));
    let left = "account identity-key passkey prf";
    assert_eq!(names(&page.s).join(" "), left);

    let mut page = after(&[&VISIT, &["kit_read", "account_unlock"]]);
    let left = "account identity-key passkey account-secret prf";
    assert_eq!(names(&page.s).join(" "), left);
    assert_eq!(page.step("prf_wrap").map(|b| b.len()), Ok(62));
}

/// WEB-03.13: only a PRF output of 32 bytes is kept; another ends the one
/// before it and the account secret beside it.
#[test]
fn e20_s9_web03_13_a_prf_output_has_32_bytes() {
    for steps in [
        &[][..],
        &[&VISIT[..]],
        &[&VISIT, &["kit_read", "account_unlock"]],
    ] {
        for len in [0, 31, 33, 64] {
            let mut page = after(steps);
            let status = page.call("prf_keep", &input(&[&vec![7; len]]));
            assert_eq!(status, Err(1), "{len}");
            let left = names(&page.s);
            let gone = ["prf", "prf-new", "account-secret"];
            assert!(!left.iter().any(|k| gone.contains(k)), "{steps:?} {left:?}");
        }
    }
}

//! E17-S4: the account screens' bridge (sync_account.rs) against Larsal's
//! server in process on 127.0.0.1 with the release rule (every upload signed,
//! `larsal_server_strict`). Each Mac is a session with its own settings folder
//! and test clock; the device keys are test-seam keys and the device store a
//! map (LD-317 (2)). No test sleeps.

use super::*;
use larsal_sync::test_server::{LarsalServer, larsal_server_strict};

/// A Mac that added the server at `address` after comparing its fingerprint.
fn added(address: &str, pin: [u8; 32], tag: &str, vault: bool) -> Mac {
    let m = Mac::new(tag, vault);
    let shown = m.s.sync_fingerprint(address.to_owned()).unwrap();
    assert_eq!(client::read_printed(&shown), Some(pin));
    m.s.sync_add_server(address.to_owned(), shown).unwrap();
    m
}

/// The account password fields after the user typed `password` in both
/// (the sign-up) or in the one (the account unlock).
fn fields(password: &str) -> Arc<AccountTyped> {
    let t = AccountTyped::new();
    t.set_password(password.to_owned()).unwrap();
    t.set_repeat(password.to_owned()).unwrap();
    t
}

/// Mac A: added the server and made the account through the bridge, and
/// the user chose Done on the kit (R3-1).
fn made(address: &str, pin: [u8; 32], tag: &str) -> (Mac, SyncKit) {
    let a = added(address, pin, tag, true);
    let SyncCreated::Kit { kit } =
        a.s.sync_create_account(address.to_owned(), fields(ACCOUNT_PASSWORD))
    else {
        panic!("the account is made");
    };
    a.s.sync_kit_done(address.to_owned()).unwrap();
    (a, kit)
}

/// R2-3: the code or the kit typed in its slot, as the sheet's field sends
/// it.
fn slot(which: AccountSlot, text: &str) -> Arc<AccountTyped> {
    let t = AccountTyped::new();
    t.set_slot(which, text.to_owned());
    t
}

/// R2-5: the card id of a refusal.
fn refused_id(shown: &SyncApproval) -> Option<String> {
    match shown {
        SyncApproval::Refused { message } => Some(message.id.clone()),
        _ => None,
    }
}

fn compare(shown: &SyncApproval) -> Option<String> {
    match shown {
        SyncApproval::Compare { code, .. } => Some(code.clone()),
        _ => None,
    }
}

fn ended_id(shown: &SyncApproval) -> Option<String> {
    match shown {
        SyncApproval::Ended { message } => Some(message.id.clone()),
        _ => None,
    }
}

/// A's Add a Mac and B's code, polled until both show the compare: the two
/// codes.
fn to_compare(a: &Mac, b: &Mac, address: &str) -> (String, String) {
    let SyncApproval::Code { code, left_ms } = a.s.sync_add_mac(address.to_owned()) else {
        panic!("Add a Mac gives the code");
    };
    assert_eq!(left_ms, 15 * 60 * 1000, "SYN-06.11: 15 minutes");
    let joined =
        b.s.sync_join_account(address.to_owned(), slot(AccountSlot::Code, &code));
    assert!(matches!(joined, SyncApproval::Waiting { .. }));
    let (mut on_a, mut on_b) = (None, None);
    for _ in 0..6 {
        if on_a.is_none() {
            on_a = compare(&a.s.sync_approval_poll(address.to_owned()));
        }
        if on_b.is_none() {
            on_b = compare(&b.s.sync_approval_poll(address.to_owned()));
        }
    }
    (
        on_a.expect("A shows the code"),
        on_b.expect("B shows the code"),
    )
}

/// Every file under `dir`, read whole.
fn files_under(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                todo.push(p);
            } else if let Ok(bytes) = std::fs::read(&p) {
                out.push((p, bytes));
            }
        }
    }
    out
}

fn holds(hay: &[u8], needle: &str) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// SYN-06 T06 (E17-S4), SYN-06.7 as R3-1 amends it, LD-220: the kit holds
/// format 1, the address, the fingerprint, the account id and 52 base32
/// characters; it comes from Create Account only, again for the account
/// password until Done, and after Done no route gives it again (a second
/// call is refused); no file of this Mac holds it or the password.
#[test]
fn syn06_t06_e17s4_the_kit_is_given_once_and_written_nowhere() {
    let app = larsal_server_strict();
    let address = app.address();
    let a = added(&address, app.pin, "e17s4-kit", true);
    let SyncCreated::Kit { kit } =
        a.s.sync_create_account(address.clone(), fields(ACCOUNT_PASSWORD))
    else {
        panic!("the account is made");
    };
    assert!(a.s.sync_account(address.clone()).unwrap().kit_due);
    let SyncCreated::Kit { kit: again } =
        a.s.sync_create_account(address.clone(), fields(ACCOUNT_PASSWORD))
    else {
        panic!("R3-1: due until Done, the kit again for the password");
    };
    assert!(again == kit, "the same kit");
    a.s.sync_kit_done(address.clone()).unwrap();
    assert!(!a.s.sync_account(address.clone()).unwrap().kit_due);
    let lines: Vec<&str> = kit.text.lines().collect();
    assert_eq!(lines.len(), 6, "{lines:?}");
    assert_eq!(lines[0], "Larsal Recovery Kit");
    assert_eq!(lines[1], "Format: 1");
    assert_eq!(lines[2], format!("Server: {address}"));
    assert_eq!(
        lines[3],
        format!("Fingerprint: {}", client::printed(&app.pin))
    );
    let account =
        a.s.sync_with(|i| i.state.server(&address).unwrap().account.clone())
            .unwrap()
            .account
            .to_string();
    assert_eq!(lines[4], format!("Account: {account}"));
    assert_eq!(
        (kit.account.as_str(), kit.server.as_str()),
        (account.as_str(), address.as_str())
    );
    assert_eq!(kit.fingerprint, client::printed(&app.pin));
    let groups: Vec<&str> = kit.secret.split(' ').collect();
    assert_eq!(groups.len(), 13);
    assert!(groups.iter().all(|g| g.len() == 4));
    let bare: String = groups.concat();
    assert_eq!(bare.len(), 52);
    assert_eq!(lines[5], format!("Secret: {}", groups.join("-")));
    // After Done: the Mac that holds the keys gets no kit again.
    let again =
        a.s.sync_create_account(address.clone(), fields(ACCOUNT_PASSWORD));
    assert!(
        matches!(&again, SyncCreated::Refused { message } if message.id == "MSG-ACCOUNT-ALREADY" && message.text == "This Mac already has an account on this server."),
        "no kit after Done"
    );
    let shown = a.s.sync_account(address.clone()).unwrap();
    assert!(shown.has_keys && !shown.stopped);
    assert_eq!(shown.account_id.as_deref(), Some(account.as_str()));
    // Written nowhere: no file under this Mac's folder (the state file
    // among them) holds the secret, in either form, or the password.
    a.s.sync_with(|i| i.save().unwrap());
    let all = files_under(&a.dir);
    assert!(
        all.iter()
            .any(|(p, _)| p.ends_with("sync-state_debug.json"))
    );
    for (path, bytes) in &all {
        for needle in [bare.as_str(), &groups.join("-"), ACCOUNT_PASSWORD] {
            assert!(!holds(bytes, needle), "{} holds a secret", path.display());
        }
    }
    // The secrets went into the device store under SYN-06.8's label.
    let label = format!("{address} account {account}");
    assert!(a.s.sync_with(|i| i.device_store.contains_key(&label)));
}

/// SYN-06.2 (E17-S4): fewer than 8 characters are refused before anything
/// is sent: no device, no account, no key made on the server.
#[test]
fn syn06_2_e17s4_a_short_password_is_refused_before_anything_is_sent() {
    let app = larsal_server_strict();
    let address = app.address();
    let a = added(&address, app.pin, "e17s4-short", false);
    let got = a.s.sync_create_account(address.clone(), fields("1234567"));
    assert!(
        matches!(&got, SyncCreated::Refused { message } if message.id == "MSG-ACCOUNT-SHORT-PASSWORD" && message.text == "At least 8 characters."),
        "SYN-06.2"
    );
    // M07-20: a repeat that differs is refused too, before anything is sent.
    let differs = fields("correct horse battery staple");
    differs
        .set_repeat("correct horse battery staplf".into())
        .unwrap();
    let got = a.s.sync_create_account(address.clone(), differs);
    assert!(
        matches!(&got, SyncCreated::Refused { message } if message.id == "M07-20" && message.text == "The two passwords are different."),
        "M07-20"
    );
    assert!(a.s.sync_with(|i| i.state.server(&address).unwrap().account.is_none()));
    assert!(
        a.s.sync_with(|i| i.servers.is_empty()),
        "no client was made"
    );
}

/// SYN-06.2, FEA-05, LD-546 (E17-S4): the typed fields rate the password,
/// count 8 characters and compare the repeat, in Rust; Show gives the one
/// value, Generate fills both, Clear wipes both. SYN-06.2's floor is
/// larsal-sync's.
#[test]
fn syn06_2_e17s4_the_typed_fields_rate_and_compare() {
    assert_eq!(ACCOUNT_MIN, larsal_sync::account::MIN_PASSWORD);
    let t = AccountTyped::new();
    let empty = t.set_password(String::new()).unwrap();
    assert_eq!(
        (empty.rating, empty.long_enough, empty.matches),
        (None, false, false)
    );
    t.set_password("1234567".into()).unwrap();
    let short = t.set_repeat("1234567".into()).unwrap();
    assert!(!short.long_enough && short.matches && short.rating.is_some());
    t.set_password("correct horse battery staple".into())
        .unwrap();
    let good = t.set_repeat("correct horse battery staplf".into()).unwrap();
    assert!(good.long_enough && !good.matches);
    assert!(good.rating.unwrap().bits >= 60);
    assert_eq!(t.password(), "correct horse battery staple", "Show");
    let s = Session::new();
    let made = t.generate(s).unwrap();
    assert_eq!(t.password(), made);
    let both = t.set_repeat(made.clone()).unwrap();
    assert!(both.matches && both.long_enough, "Generate filled both");
    t.clear();
    assert_eq!(t.password(), "");
    assert!(
        matches!(t.account_password(false), Err(LarsalError::Refused(m)) if m == "At least 8 characters.")
    );
}

/// SYN-06.11 (E17-S4) through the bridge, SYN-05.5: A adds B; both show the
/// same 6 digits; B's own Codes match does not open anything before A's
/// (B waits); A seals only at its own Codes match; B then asks for the
/// account password, refuses a wrong one with `MSG-ACCOUNT-RESTORE-FAILED`
/// and keeps the request, and with the right one keeps the keys and its
/// account entry.
#[test]
fn syn06_11_syn05_5_e17s4_add_a_mac_through_the_bridge() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "e17s4-add-a");
    let b = added(&address, app.pin, "e17s4-add-b", false);
    let (on_a, on_b) = to_compare(&a, &b, &address);
    assert_eq!(on_a, on_b, "SYN-05.4: the same code on both Macs");
    assert_eq!(on_a.len(), 7);
    assert_eq!(on_a.as_bytes()[3], b' ');
    // B chooses Codes match first: it waits for A's seal; nothing opens.
    let waited = b.s.sync_approval_answer(address.clone(), true);
    assert!(matches!(waited, SyncApproval::Waiting { .. }));
    for _ in 0..3 {
        let polled = b.s.sync_approval_poll(address.clone());
        assert!(
            matches!(polled, SyncApproval::Waiting { .. }),
            "SYN-05.5: nothing before A's own Codes match"
        );
    }
    assert!(b.s.sync_with(|i| i.state.server(&address).unwrap().account.is_none()));
    // A's poll before its answer changes nothing: the compare stays.
    assert_eq!(
        compare(&a.s.sync_approval_poll(address.clone())),
        Some(on_a.clone())
    );
    let done = a.s.sync_approval_answer(address.clone(), true);
    assert!(
        matches!(done, SyncApproval::Done),
        "A seals at its Codes match"
    );
    assert!(matches!(
        b.s.sync_approval_poll(address.clone()),
        SyncApproval::Password
    ));
    let wrong =
        b.s.sync_finish_account(address.clone(), fields("not the password"));
    assert!(
        matches!(&wrong, SyncApproval::Refused { message } if message.id == "MSG-ACCOUNT-RESTORE-FAILED" && message.text == "The Recovery Kit or the account password is not right."),
        "MSG-ACCOUNT-RESTORE-FAILED"
    );
    assert!(b.s.sync_with(|i| i.state.server(&address).unwrap().account.is_none()));
    let right =
        b.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD));
    assert!(matches!(right, SyncApproval::Done));
    let shown = b.s.sync_account(address.clone()).unwrap();
    assert!(shown.has_keys, "B holds the account's keys");
    assert_eq!(
        shown.account_id,
        a.s.sync_account(address.clone()).unwrap().account_id
    );
    let macs = a.s.sync_devices(address.clone()).unwrap();
    assert_eq!(macs.len(), 2);
    assert_eq!(macs.iter().filter(|d| d.this_device).count(), 1);
    assert!(macs.iter().all(|d| d.name == "Mac"));
}

/// SYN-05 T08 (E17-S4), SYN-05.5: Codes differ on the approving Mac ends
/// the request on both Macs with `MSG-CODE-FAILED`: nothing sealed,
/// nothing registered.
#[test]
fn syn05_t08_e17s4_codes_differ_ends_it_on_both_macs() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "e17s4-differ-a");
    let b = added(&address, app.pin, "e17s4-differ-b", false);
    to_compare(&a, &b, &address);
    let differ = a.s.sync_approval_answer(address.clone(), false);
    assert_eq!(ended_id(&differ).as_deref(), Some("MSG-CODE-FAILED"));
    let b_match = b.s.sync_approval_answer(address.clone(), true);
    assert!(matches!(b_match, SyncApproval::Waiting { .. }));
    let on_b = b.s.sync_approval_poll(address.clone());
    assert_eq!(ended_id(&on_b).as_deref(), Some("MSG-CODE-FAILED"));
    assert!(b.s.sync_with(|i| i.state.server(&address).unwrap().account.is_none()));
    assert_eq!(
        a.s.sync_devices(address).unwrap().len(),
        1,
        "nothing registered"
    );
}

/// SYN-05.5 (E17-S4): Cancel (Escape, closing the sheet) on the new Mac's
/// compare ends the request on both Macs.
#[test]
fn syn05_5_e17s4_cancel_on_the_compare_ends_it_on_both_macs() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "e17s4-cancel-a");
    let b = added(&address, app.pin, "e17s4-cancel-b", false);
    to_compare(&a, &b, &address);
    b.s.sync_approval_cancel(address.clone());
    let on_a = a.s.sync_approval_answer(address.clone(), true);
    assert_eq!(
        ended_id(&on_a).as_deref(),
        Some("MSG-CODE-FAILED"),
        "no seal"
    );
    assert_eq!(a.s.sync_devices(address).unwrap().len(), 1);
}

/// SYN-06.11 (E17-S4): a code that does not work ends with
/// `MSG-CODE-FAILED` and adds nothing; 15 minutes on the approving Mac's
/// clock end its compare.
#[test]
fn syn06_11_e17s4_a_wrong_code_or_15_minutes_end_it() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "e17s4-late-a");
    let b = added(&address, app.pin, "e17s4-late-b", false);
    let wrong = b.s.sync_join_account(
        address.clone(),
        slot(AccountSlot::Code, "AAAA AAAA AAAA AAAA AAAA AAAA AA"),
    );
    assert_eq!(ended_id(&wrong).as_deref(), Some("MSG-CODE-FAILED"));
    to_compare(&a, &b, &address);
    a.clock.advance(15 * 60 * 1000);
    let late = a.s.sync_approval_poll(address.clone());
    assert_eq!(ended_id(&late).as_deref(), Some("MSG-CODE-FAILED"));
    assert_eq!(a.s.sync_devices(address).unwrap().len(), 1);
}

/// SYN-06.12 (E17-S4): Use your Recovery Kit through the bridge: the kit
/// signs in, a wrong password is refused with `MSG-ACCOUNT-RESTORE-FAILED`
/// and may be typed again, the right one keeps the keys.
#[test]
fn syn06_12_e17s4_restore_by_kit_through_the_bridge() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, kit) = made(&address, app.pin, "e17s4-kit-a");
    let b = added(&address, app.pin, "e17s4-kit-b", false);
    let bad = b.s.sync_recover_account(
        address.clone(),
        slot(AccountSlot::Kit, "Larsal Recovery Kit\nFormat: 1\n"),
    );
    assert!(
        matches!(&bad, SyncApproval::Refused { message } if message.text == "The Recovery Kit or the account password is not right.")
    );
    let typed = kit.text.to_lowercase();
    let got =
        b.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, &typed));
    assert!(
        matches!(got, SyncApproval::Password),
        "a kit typed in lower case reads"
    );
    let wrong =
        b.s.sync_finish_account(address.clone(), fields("not it at all"));
    assert_eq!(
        refused_id(&wrong).as_deref(),
        Some("MSG-ACCOUNT-RESTORE-FAILED")
    );
    let right =
        b.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD));
    assert!(matches!(right, SyncApproval::Done));
    assert!(b.s.sync_account(address.clone()).unwrap().has_keys);
    assert_eq!(a.s.sync_devices(address).unwrap().len(), 2);
}

/// SYN-04.8, SYN-04.9 (E17-S4): Remove… revokes the other Mac, which drops
/// its account data at its next call and then offers its kept key-file part
/// as a key file (FMT-18.20, mode 0400, read back, the part's bytes); Sign
/// Out Everywhere removes every other Mac.
#[test]
fn syn04_8_syn04_9_e17s4_remove_drop_and_the_kept_part() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "e17s4-drop-a");
    put(&a, &address);
    let part = a.part();
    let b = added(&address, app.pin, "e17s4-drop-b", false);
    to_compare(&a, &b, &address);
    b.s.sync_approval_answer(address.clone(), true);
    a.s.sync_approval_answer(address.clone(), true);
    b.s.sync_approval_poll(address.clone());
    assert!(matches!(
        b.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD)),
        SyncApproval::Done
    ));
    let on_b = b.s.sync_devices(address.clone()).unwrap();
    let a_id = on_b
        .iter()
        .find(|d| !d.this_device)
        .unwrap()
        .device_id
        .clone();
    b.s.sync_revoke(address.clone(), a_id).unwrap();
    assert!(
        a.s.sync_devices(address.clone()).is_err(),
        "A is signed out"
    );
    let dropped = a.s.sync_account(address.clone()).unwrap();
    assert_eq!(
        dropped.account_id, None,
        "SYN-04.9: A dropped its account data"
    );
    assert_eq!(dropped.kept_files.len(), 1, "{:?}", dropped.kept_files);
    let file = dropped.kept_files[0].clone();
    assert!(file.ends_with("/Personal.larsalvault"), "{file}");
    let out = a.dir.join("saved.larsalkey");
    let saved =
        a.s.sync_save_kept_part(file.clone(), out.display().to_string())
            .unwrap();
    assert_eq!(saved, Outcome::Done);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o400
    );
    let key = read_key_file(std::fs::File::open(&out).unwrap(), &Limits::DEFAULT).unwrap();
    let want = part_key(&SecretBytes::new(part)).unwrap();
    assert_eq!(key.key().expose(), want.key().expose());
    let again =
        a.s.sync_save_kept_part(file, out.display().to_string())
            .unwrap();
    assert_ne!(again, Outcome::Done, "FMT-18.22: never over a file");
    // Sign out everywhere: B is the only Mac left.
    b.s.sync_sign_out_everywhere(address.clone()).unwrap();
    assert_eq!(b.s.sync_devices(address).unwrap().len(), 1);
}

/// F-718, LD-701 (E17-S4): an account made through the bridge signs its
/// uploads, so a release server (every upload signed) takes them; the
/// client made again for the next call holds the keys from the device store.
#[test]
fn f718_ld701_e17s4_an_account_made_here_uploads_signed() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "e17s4-signed");
    put(&a, &address);
    let c = a.s.sync_with(|i| i.servers[&address].clone());
    assert!(c.lock().unwrap().account_id().is_some());
}

/// LD-220 (E17-S4): the approval code leaves Rust from Add a Mac only; a
/// poll, an answer or the new Mac's states never carry it.
#[test]
fn ld220_e17s4_the_approval_code_leaves_rust_once() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "e17s4-code-a");
    let b = added(&address, app.pin, "e17s4-code-b", false);
    let SyncApproval::Code { code, .. } = a.s.sync_add_mac(address.clone()) else {
        panic!("the code");
    };
    let joined =
        b.s.sync_join_account(address.clone(), slot(AccountSlot::Code, &code));
    let mut seen = vec![joined];
    for _ in 0..4 {
        seen.push(a.s.sync_approval_poll(address.clone()));
        seen.push(b.s.sync_approval_poll(address.clone()));
    }
    for s in &seen {
        assert!(!matches!(s, SyncApproval::Code { .. }));
        if let SyncApproval::Compare { code: shown, .. } = s {
            assert_ne!(shown, &code);
        }
    }
}

/// The server's clock a minute on, past SYN-01.12's sign-in window (its
/// expiries are 15 minutes and more): `minute` counts the moves.
fn next_minute(app: &LarsalServer, minute: u64) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    app.seams.set_clock(now + 61 * minute);
}

/// `text` with the first character after `label` changed (SYN-06 T14's
/// one changed character): to `to`, or to `or` when it is `to` already.
fn changed(text: &str, label: &str, to: char, or: char) -> String {
    text.lines()
        .map(|l| match l.strip_prefix(label) {
            Some(rest) => {
                let mut chars = rest.chars();
                let first = chars.next().unwrap();
                let other = if first == to { or } else { to };
                format!("{label}{other}{}", chars.as_str())
            }
            None => l.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// This Mac's account entry on the server at `address`.
fn entry(m: &Mac, address: &str) -> Account {
    m.s.sync_with(|i| i.state.server(address).unwrap().account.clone())
        .unwrap()
}

/// R2-1: A's account stopped as `MSG-ACCOUNT-KEYS-CHANGED` leaves it
/// (SYN-06.6, LD-699): the stop kept in the device store, read by
/// larsal-sync's own `load_account` on A's client, as at a restart (Checker
/// 1's demo, c1_e17s4_no_restore_for_a_stopped_or_keyless_mac). Gives A's
/// entry.
fn stop(a: &Mac, address: &str) -> Account {
    let old = entry(a, address);
    a.s.sync_with(|i| {
        i.device_store.insert(
            format!("{address} account {} stopped", old.account),
            SecretBytes::new(vec![1]),
        );
    });
    let client = a.s.sync_with(|i| i.servers[address].clone());
    client
        .lock()
        .unwrap()
        .load_account(&old.account, &DropStore(&a.s))
        .unwrap();
    let shown = a.s.sync_account(address.to_owned()).unwrap();
    assert!(shown.has_keys && shown.stopped, "A is stopped");
    old
}

/// The stop of `account` in this Mac's device store: [1] stopped, [0] lifted.
fn kept_stop(m: &Mac, address: &str, account: &AccountId) -> Option<Vec<u8>> {
    m.s.sync_with(|i| {
        i.device_store
            .get(&format!("{address} account {account} stopped"))
            .map(|b| b.expose().to_vec())
    })
}

/// A restart's client, made again from the pin and this Mac's device store
/// as `sync_client` makes it after a launch: (stopped, holds keys).
fn after_restart(m: &Mac, address: &str, pin: [u8; 32]) -> (bool, bool) {
    let account = entry(m, address).account;
    let mut c = Client::new(address, pin).unwrap();
    let loaded = c.load_account(&account, &DropStore(&m.s)).is_ok();
    (c.stopped(), loaded && c.account_id() == Some(account))
}

/// Whether the device key of `old` was removed (the test seam's record).
fn key_removed(old: &Account) -> bool {
    REMOVED_KEYS.with(|r| {
        r.borrow()
            .iter()
            .any(|(l, p)| *l == old.label && *p == old.public_key)
    })
}

/// R2-1 (C1-01), SYN-06.6, LD-683, SYN-06.12: Checker 1's demo, now the
/// proof. A stopped Mac is offered Use your Recovery Kit for its own
/// account: a kit the server refuses and a wrong account password fail and
/// keep the stop, in the device store too, so a restart keeps it; the
/// restore that works pins the keys it unwrapped and lifts the stop; the
/// device it replaced is revoked and its key removed.
#[test]
fn r2_1_c1_e17s4_a_stopped_mac_restores_by_kit() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, kit) = made(&address, app.pin, "r2-1-kit-a");
    let old = stop(&a, &address);
    assert_eq!(
        refused_id(&a.s.sync_add_mac(address.clone())).as_deref(),
        Some("MSG-ACCOUNT-KEYS-CHANGED"),
        "no Add a Mac while stopped"
    );
    let wrong_secret = changed(&kit.text, "Secret: ", 'A', 'B');
    let refused =
        a.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, &wrong_secret));
    assert_eq!(
        refused_id(&refused).as_deref(),
        Some("MSG-ACCOUNT-RESTORE-FAILED")
    );
    let got =
        a.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, &kit.text));
    assert!(
        matches!(got, SyncApproval::Password),
        "offered to the stopped Mac"
    );
    let wrong =
        a.s.sync_finish_account(address.clone(), fields("not the password"));
    assert_eq!(
        refused_id(&wrong).as_deref(),
        Some("MSG-ACCOUNT-RESTORE-FAILED")
    );
    a.s.sync_approval_cancel(address.clone());
    let shown = a.s.sync_account(address.clone()).unwrap();
    assert!(shown.stopped, "a failed restore keeps the stop");
    assert_eq!(entry(&a, &address), old);
    assert_eq!(kept_stop(&a, &address, &old.account), Some(vec![1]));
    assert_eq!(
        after_restart(&a, &address, app.pin),
        (true, true),
        "a restart keeps it"
    );
    next_minute(&app, 1);
    let got =
        a.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, &kit.text));
    assert!(matches!(got, SyncApproval::Password));
    let done =
        a.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD));
    assert!(matches!(done, SyncApproval::Done));
    let shown = a.s.sync_account(address.clone()).unwrap();
    assert!(
        shown.has_keys && !shown.stopped,
        "the restore lifts the stop"
    );
    assert_eq!(kept_stop(&a, &address, &old.account), Some(vec![0]));
    assert_eq!(after_restart(&a, &address, app.pin), (false, true));
    let new = entry(&a, &address);
    assert_eq!(new.account, old.account);
    assert_ne!(new.device, old.device, "a new device");
    let macs = a.s.sync_devices(address.clone()).unwrap();
    assert!(
        macs.iter().all(|d| d.device_id != old.device.to_string()),
        "the replaced device is revoked"
    );
    assert_eq!(macs.iter().filter(|d| d.this_device).count(), 1);
    assert!(key_removed(&old), "and its key removed");
}

/// R2-1 (C1-01), SYN-06.6, SYN-06.11: a stopped Mac is offered Add This Mac
/// by code for its own account: Codes differ fails and keeps the stop (a
/// restart keeps it); the approval that works pins the keys compared and
/// lifts the stop; the device it replaced is revoked and its key removed.
#[test]
fn r2_1_c1_e17s4_a_stopped_mac_restores_by_code() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "r2-1-code-a");
    let e = added(&address, app.pin, "r2-1-code-e", false);
    to_compare(&a, &e, &address);
    e.s.sync_approval_answer(address.clone(), true);
    a.s.sync_approval_answer(address.clone(), true);
    e.s.sync_approval_poll(address.clone());
    assert!(matches!(
        e.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD)),
        SyncApproval::Done
    ));
    next_minute(&app, 1);
    let old = stop(&a, &address);
    let (on_e, on_a) = to_compare(&e, &a, &address);
    assert_eq!(on_e, on_a, "offered to the stopped Mac");
    let differ = a.s.sync_approval_answer(address.clone(), false);
    assert_eq!(ended_id(&differ).as_deref(), Some("MSG-CODE-FAILED"));
    assert!(a.s.sync_account(address.clone()).unwrap().stopped);
    assert_eq!(entry(&a, &address), old);
    assert_eq!(kept_stop(&a, &address, &old.account), Some(vec![1]));
    assert_eq!(after_restart(&a, &address, app.pin), (true, true));
    next_minute(&app, 2);
    to_compare(&e, &a, &address);
    assert!(matches!(
        a.s.sync_approval_answer(address.clone(), true),
        SyncApproval::Waiting { .. }
    ));
    assert!(matches!(
        e.s.sync_approval_answer(address.clone(), true),
        SyncApproval::Done
    ));
    assert!(matches!(
        a.s.sync_approval_poll(address.clone()),
        SyncApproval::Password
    ));
    let done =
        a.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD));
    assert!(matches!(done, SyncApproval::Done));
    let shown = a.s.sync_account(address.clone()).unwrap();
    assert!(shown.has_keys && !shown.stopped);
    assert_eq!(kept_stop(&a, &address, &old.account), Some(vec![0]));
    assert_eq!(after_restart(&a, &address, app.pin), (false, true));
    let new = entry(&a, &address);
    assert_eq!(new.account, old.account);
    assert_ne!(new.device, old.device);
    let macs = e.s.sync_devices(address.clone()).unwrap();
    assert_eq!(macs.len(), 2, "E and A's new device");
    assert!(macs.iter().all(|d| d.device_id != old.device.to_string()));
    assert!(key_removed(&old));
}

/// R2-1 (C1-01), SYN-06.12: a Mac signed in with no keys (Checker 1's: its
/// own account, made with no keys) is offered Use your Recovery Kit: a kit
/// the server refuses leaves it as it was; the kit that works gives it the
/// kit's account and its keys.
#[test]
fn r2_1_c1_e17s4_a_keyless_mac_restores_by_kit() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, kit) = made(&address, app.pin, "r2-1-keyless-kit-a");
    let b = added(&address, app.pin, "r2-1-keyless-kit-b", false);
    b.s.sync_sign_up(address.clone()).unwrap();
    let shown = b.s.sync_account(address.clone()).unwrap();
    assert!(shown.account_id.is_some() && !shown.has_keys && !shown.stopped);
    let old = entry(&b, &address);
    let wrong_secret = changed(&kit.text, "Secret: ", 'A', 'B');
    let refused =
        b.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, &wrong_secret));
    assert_eq!(
        refused_id(&refused).as_deref(),
        Some("MSG-ACCOUNT-RESTORE-FAILED")
    );
    assert_eq!(entry(&b, &address), old, "a failed restore changes nothing");
    assert!(!b.s.sync_account(address.clone()).unwrap().has_keys);
    next_minute(&app, 1);
    let got =
        b.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, &kit.text));
    assert!(matches!(got, SyncApproval::Password));
    let done =
        b.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD));
    assert!(matches!(done, SyncApproval::Done));
    let shown = b.s.sync_account(address.clone()).unwrap();
    assert!(shown.has_keys && !shown.stopped);
    assert_eq!(shown.account_id.as_deref(), Some(kit.account.as_str()));
    assert_eq!(a.s.sync_devices(address).unwrap().len(), 2);
    assert!(
        !key_removed(&old),
        "the key of another account's device stays"
    );
}

/// R2-1 (C1-01), SYN-06.11: a Mac signed in with no keys is offered Add
/// This Mac by code: Codes differ leaves it as it was; the approval that
/// works gives it the approving Mac's account and its keys.
#[test]
fn r2_1_c1_e17s4_a_keyless_mac_restores_by_code() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, kit) = made(&address, app.pin, "r2-1-keyless-code-a");
    let b = added(&address, app.pin, "r2-1-keyless-code-b", false);
    b.s.sync_sign_up(address.clone()).unwrap();
    let old = entry(&b, &address);
    next_minute(&app, 1);
    to_compare(&a, &b, &address);
    let differ = b.s.sync_approval_answer(address.clone(), false);
    assert_eq!(ended_id(&differ).as_deref(), Some("MSG-CODE-FAILED"));
    assert_eq!(entry(&b, &address), old);
    to_compare(&a, &b, &address);
    b.s.sync_approval_answer(address.clone(), true);
    assert!(matches!(
        a.s.sync_approval_answer(address.clone(), true),
        SyncApproval::Done
    ));
    assert!(matches!(
        b.s.sync_approval_poll(address.clone()),
        SyncApproval::Password
    ));
    let done =
        b.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD));
    assert!(matches!(done, SyncApproval::Done));
    let shown = b.s.sync_account(address.clone()).unwrap();
    assert!(shown.has_keys && !shown.stopped);
    assert_eq!(shown.account_id.as_deref(), Some(kit.account.as_str()));
    assert_eq!(a.s.sync_devices(address).unwrap().len(), 2);
}

/// R2-3 (C1-03), LD-546's S2-04 pattern: the code and kit slots hold what
/// the field sends until the call that uses it takes it, or a clear; an
/// emptied field wipes its slot.
#[test]
fn r2_3_c1_03_the_code_and_kit_slots_hold_the_text_until_taken_or_cleared() {
    let t = AccountTyped::new();
    assert!(t.set_slot(AccountSlot::Code, "AAAA BBBB".into()));
    assert!(t.set_slot(AccountSlot::Kit, "demo kit text".into()));
    assert!(t.filled(AccountSlot::Code) && t.filled(AccountSlot::Kit));
    assert!(!t.set_slot(AccountSlot::Kit, String::new()));
    assert!(
        !t.filled(AccountSlot::Kit),
        "an emptied field wipes its slot"
    );
    assert_eq!(t.take_slot(AccountSlot::Kit).expose(), "");
    assert_eq!(t.take_slot(AccountSlot::Code).expose(), "AAAA BBBB");
    assert!(!t.filled(AccountSlot::Code), "taken: the slot is empty");
    assert_eq!(t.take_slot(AccountSlot::Code).expose(), "");
    t.set_slot(AccountSlot::Code, "AAAA".into());
    t.set_slot(AccountSlot::Kit, "demo kit text".into());
    t.set_password(ACCOUNT_PASSWORD.into()).unwrap();
    t.clear();
    assert!(!t.filled(AccountSlot::Code) && !t.filled(AccountSlot::Kit));
    assert_eq!(t.password(), "", "clear wipes every field and slot");
}

/// R2-3 (C1-03): Continue takes the typed code and kit from their slots, so
/// they are wiped there whatever the answer.
#[test]
fn r2_3_c1_03_continue_takes_the_code_and_the_kit_from_their_slots() {
    let app = larsal_server_strict();
    let address = app.address();
    let b = added(&address, app.pin, "r2-3-take", false);
    let typed = slot(AccountSlot::Code, "AAAA AAAA AAAA AAAA AAAA AAAA AA");
    let shown = b.s.sync_join_account(address.clone(), typed.clone());
    assert_eq!(ended_id(&shown).as_deref(), Some("MSG-CODE-FAILED"));
    assert!(!typed.filled(AccountSlot::Code), "the code is wiped");
    let typed = slot(AccountSlot::Kit, "Larsal Recovery Kit\nFormat: 1\n");
    let shown = b.s.sync_recover_account(address.clone(), typed.clone());
    assert!(refused_id(&shown).is_some());
    assert!(!typed.filled(AccountSlot::Kit), "the kit is wiped");
    let typed = slot(AccountSlot::Kit, "not a kit");
    let start = b.s.sync_recover_by_kit(typed.clone());
    assert!(start.address.is_empty() && refused_id(&start.shown).is_some());
    assert!(!typed.filled(AccountSlot::Kit));
}

/// R2-4 (C1-05, n-differ), SYN-05 T08: Codes differ on the new Mac ends the
/// request on both Macs: the approving Mac's Codes match seals nothing.
#[test]
fn r2_4_c1_05_codes_differ_on_the_new_mac_ends_it_on_both() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "r2-4-differ-a");
    let b = added(&address, app.pin, "r2-4-differ-b", false);
    to_compare(&a, &b, &address);
    let differ = b.s.sync_approval_answer(address.clone(), false);
    assert_eq!(ended_id(&differ).as_deref(), Some("MSG-CODE-FAILED"));
    let on_a = a.s.sync_approval_answer(address.clone(), true);
    assert_eq!(
        ended_id(&on_a).as_deref(),
        Some("MSG-CODE-FAILED"),
        "nothing sealed"
    );
    assert!(b.s.sync_with(|i| i.state.server(&address).unwrap().account.is_none()));
    assert_eq!(a.s.sync_devices(address).unwrap().len(), 1);
}

/// R2-4 (C1-05, approving-cancel), SYN-05.5: Cancel on Add a Mac before the
/// new Mac claims the code ends the request on the server: the code no
/// longer works.
#[test]
fn r2_4_c1_05_cancel_on_add_a_mac_before_the_claim_ends_it() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "r2-4-cancel-e-a");
    let b = added(&address, app.pin, "r2-4-cancel-e-b", false);
    let SyncApproval::Code { code, .. } = a.s.sync_add_mac(address.clone()) else {
        panic!("the code");
    };
    a.s.sync_approval_cancel(address.clone());
    let joined =
        b.s.sync_join_account(address.clone(), slot(AccountSlot::Code, &code));
    assert_eq!(ended_id(&joined).as_deref(), Some("MSG-CODE-FAILED"));
    assert_eq!(a.s.sync_devices(address).unwrap().len(), 1);
}

/// R2-4 (C1-05, claimed-cancel), SYN-05.5: Cancel on the new Mac before the
/// compare ends the request on the server: the approving Mac's sheet ends
/// with `MSG-CODE-FAILED` and never shows a compare.
#[test]
fn r2_4_c1_05_cancel_on_the_new_mac_before_the_compare_ends_it() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "r2-4-cancel-n-a");
    let b = added(&address, app.pin, "r2-4-cancel-n-b", false);
    let SyncApproval::Code { code, .. } = a.s.sync_add_mac(address.clone()) else {
        panic!("the code");
    };
    let joined =
        b.s.sync_join_account(address.clone(), slot(AccountSlot::Code, &code));
    assert!(matches!(joined, SyncApproval::Waiting { .. }));
    b.s.sync_approval_cancel(address.clone());
    let mut on_a = None;
    for _ in 0..4 {
        let shown = a.s.sync_approval_poll(address.clone());
        assert!(compare(&shown).is_none(), "no compare");
        on_a = ended_id(&shown);
        if on_a.is_some() {
            break;
        }
    }
    assert_eq!(on_a.as_deref(), Some("MSG-CODE-FAILED"));
    assert_eq!(a.s.sync_devices(address).unwrap().len(), 1);
}

/// R2-4 (C1-05, late-noend), SYN-06.11: 15 minutes on one Mac's own clock
/// end the compare on both Macs while the server's own expiry has not
/// passed (its clock is the real one): the other Mac's next look ends too,
/// and its Codes match seals nothing.
#[test]
fn r2_4_c1_05_fifteen_minutes_on_a_macs_clock_end_it_on_both() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "r2-4-late-a");
    let b = added(&address, app.pin, "r2-4-late-b", false);
    to_compare(&a, &b, &address);
    a.clock.advance(15 * 60 * 1000);
    let late = a.s.sync_approval_poll(address.clone());
    assert_eq!(ended_id(&late).as_deref(), Some("MSG-CODE-FAILED"));
    assert!(matches!(
        b.s.sync_approval_answer(address.clone(), true),
        SyncApproval::Waiting { .. }
    ));
    let on_b = b.s.sync_approval_poll(address.clone());
    assert_eq!(
        ended_id(&on_b).as_deref(),
        Some("MSG-CODE-FAILED"),
        "A ended it on the server"
    );
    to_compare(&a, &b, &address);
    b.clock.advance(15 * 60 * 1000);
    let late = b.s.sync_approval_poll(address.clone());
    assert_eq!(ended_id(&late).as_deref(), Some("MSG-CODE-FAILED"));
    let on_a = a.s.sync_approval_answer(address.clone(), true);
    assert_eq!(
        ended_id(&on_a).as_deref(),
        Some("MSG-CODE-FAILED"),
        "B ended it on the server: no seal"
    );
    assert_eq!(a.s.sync_devices(address).unwrap().len(), 1);
}

/// R2-4 (C1-05, late-seal), SYN-06.11, SYN-05.5: a Codes match after 15
/// minutes on that Mac's own clock seals nothing and opens nothing while
/// the server's expiry has not passed: on the new Mac (the bridge's guard)
/// and on the approving Mac (`EMatched::seal`'s guard, on the same clock).
#[test]
fn r2_4_c1_05_a_late_codes_match_seals_nothing() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "r2-4-seal-a");
    let b = added(&address, app.pin, "r2-4-seal-b", false);
    to_compare(&a, &b, &address);
    b.clock.advance(15 * 60 * 1000);
    let late = b.s.sync_approval_answer(address.clone(), true);
    assert_eq!(ended_id(&late).as_deref(), Some("MSG-CODE-FAILED"));
    let on_a = a.s.sync_approval_answer(address.clone(), true);
    assert_eq!(ended_id(&on_a).as_deref(), Some("MSG-CODE-FAILED"));
    to_compare(&a, &b, &address);
    a.clock.advance(15 * 60 * 1000);
    let late = a.s.sync_approval_answer(address.clone(), true);
    assert_eq!(
        ended_id(&late).as_deref(),
        Some("MSG-CODE-FAILED"),
        "no seal after 15 minutes"
    );
    assert!(matches!(
        b.s.sync_approval_answer(address.clone(), true),
        SyncApproval::Waiting { .. }
    ));
    let on_b = b.s.sync_approval_poll(address.clone());
    assert_eq!(ended_id(&on_b).as_deref(), Some("MSG-CODE-FAILED"));
    assert_eq!(a.s.sync_devices(address).unwrap().len(), 1);
}

/// R2-5 (C1-04): each refusal comes back as its card's id and words. The
/// account unlock refuses fewer than 8 characters before anything is sent,
/// as `MSG-ACCOUNT-SHORT-PASSWORD` (never `MSG-ACCOUNT-RESTORE-FAILED`),
/// and the request stays; a Mac with the keys is `MSG-ACCOUNT-ALREADY`; a
/// removed Mac's Add a Mac is `MSG-SYNC-SIGNED-OUT` (Sign In, Cancel); a
/// Mac without the server is `MSG-ACCOUNT-ADD-SERVER-FIRST`.
#[test]
fn r2_5_c1_04_refusals_keep_their_card_ids() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, kit) = made(&address, app.pin, "r2-5-ids-a");
    let b = added(&address, app.pin, "r2-5-ids-b", false);
    to_compare(&a, &b, &address);
    b.s.sync_approval_answer(address.clone(), true);
    a.s.sync_approval_answer(address.clone(), true);
    b.s.sync_approval_poll(address.clone());
    let before = app.seams.requests();
    let short = b.s.sync_finish_account(address.clone(), fields("1234567"));
    assert!(
        matches!(&short, SyncApproval::Refused { message } if message.id == "MSG-ACCOUNT-SHORT-PASSWORD" && message.text == "At least 8 characters."),
        "the sign-up's floor, under its own id"
    );
    assert_eq!(app.seams.requests(), before, "nothing was sent");
    assert!(matches!(
        b.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD)),
        SyncApproval::Done
    ));
    let again =
        b.s.sync_join_account(address.clone(), slot(AccountSlot::Code, "AAAA"));
    assert_eq!(refused_id(&again).as_deref(), Some("MSG-ACCOUNT-ALREADY"));
    let again =
        b.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, &kit.text));
    assert_eq!(refused_id(&again).as_deref(), Some("MSG-ACCOUNT-ALREADY"));
    next_minute(&app, 1);
    let b_id = entry(&b, &address).device.to_string();
    a.s.sync_revoke(address.clone(), b_id).unwrap();
    let removed = b.s.sync_add_mac(address.clone());
    assert!(
        matches!(&removed, SyncApproval::Refused { message } if message.id == "MSG-SYNC-SIGNED-OUT" && message.text == format!("This Mac is signed out of \"{address}\".")),
        "C1-04's case"
    );
    let none = Mac::new("r2-5-ids-none", false);
    let first = none
        .s
        .sync_join_account(address.clone(), slot(AccountSlot::Code, "AAAA"));
    assert_eq!(
        refused_id(&first).as_deref(),
        Some("MSG-ACCOUNT-ADD-SERVER-FIRST")
    );
}

/// R2-5 (C1-04): the refusals of sync.rs's calls get their card's id by
/// their words; words with no card keep `MSG-SYNC-ERROR`'s look.
#[test]
fn r2_5_c1_04_sync_refusals_get_their_card_ids() {
    let a = "https://127.0.0.1:8443";
    for (e, id) in [
        (failure(Fail::CertChanged, a), "MSG-SYNC-CERT-CHANGED"),
        (failure(Fail::SignedOut, a), "MSG-SYNC-SIGNED-OUT"),
        (failure(Fail::Offline, a), "MSG-SYNC-UNREACHABLE"),
        (
            refused(Message::NotServer.text("", a)),
            "MSG-SYNC-NOT-SERVER",
        ),
        (
            refused("Add this server first."),
            "MSG-ACCOUNT-ADD-SERVER-FIRST",
        ),
        (
            refused("This Mac already has an account on this server."),
            "MSG-ACCOUNT-ALREADY",
        ),
        (
            refused("macOS could not make this Mac's sign-in key."),
            "MSG-ACCOUNT-NO-SIGN-IN-KEY",
        ),
        (refused(UNWRITTEN), "MSG-SYNC-ERROR"),
    ] {
        let m = with_id(&e, a);
        assert_eq!((m.id.as_str(), m.text), (id, e.to_string()));
    }
}

/// R2-6 (C1-06), SYN-06 T14: on a Mac that pins this server, a kit with one
/// changed character of its Server or Fingerprint line names another
/// server: refused before any request is sent and before a device key is
/// made, from the account sheet and from Add a Server.
#[test]
fn r2_6_c1_06_syn06_t14_a_changed_server_or_fingerprint_line_sends_nothing() {
    let app = larsal_server_strict();
    let address = app.address();
    let (_a, kit) = made(&address, app.pin, "r2-6-t14-a");
    let b = added(&address, app.pin, "r2-6-t14-b", false);
    let server_line = kit.text.replace(
        &format!("Server: {address}"),
        &format!("Server: https://127.0.0.1:{}", app.port.wrapping_add(1)),
    );
    assert_ne!(server_line, kit.text);
    let fingerprint_line = changed(&kit.text, "Fingerprint: ", '0', '1');
    let before = app.seams.requests();
    let keys = MADE_KEYS.with(|k| k.borrow().len());
    for text in [&server_line, &fingerprint_line] {
        let got =
            b.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, text));
        assert_eq!(
            refused_id(&got).as_deref(),
            Some("MSG-ACCOUNT-KIT-OTHER-SERVER")
        );
    }
    let by_kit =
        b.s.sync_recover_by_kit(slot(AccountSlot::Kit, &fingerprint_line));
    assert_eq!(by_kit.address, address);
    assert_eq!(
        refused_id(&by_kit.shown).as_deref(),
        Some("MSG-ACCOUNT-KIT-OTHER-SERVER")
    );
    assert_eq!(app.seams.requests(), before, "no request, no connection");
    assert_eq!(
        MADE_KEYS.with(|k| k.borrow().len()),
        keys,
        "no device key is made for it"
    );
    assert!(b.s.sync_with(|i| i.state.server(&address).unwrap().account.is_none()));
}

/// R2-6 (C1-06), SYN-06.12, SYN-06 T14: a Mac made from the kit. Use your
/// Recovery Kit on Add a Server pins the server by the kit's fingerprint
/// and adds it only when the account unlock works; with a changed
/// Fingerprint line the server shows another certificate:
/// `MSG-SYNC-CERT-CHANGED`, and nothing is added.
#[test]
fn r2_6_c1_06_syn06_t14_a_mac_made_from_the_kit() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, kit) = made(&address, app.pin, "r2-6-first-a");
    let c = Mac::new("r2-6-first-c", false);
    let other = changed(&kit.text, "Fingerprint: ", '0', '1');
    let cert = c.s.sync_recover_by_kit(slot(AccountSlot::Kit, &other));
    assert_eq!(cert.address, address);
    assert_eq!(
        refused_id(&cert.shown).as_deref(),
        Some("MSG-SYNC-CERT-CHANGED")
    );
    assert!(c.s.sync_servers().is_empty(), "nothing is added");
    let start = c.s.sync_recover_by_kit(slot(AccountSlot::Kit, &kit.text));
    assert_eq!(start.address, address);
    assert!(matches!(start.shown, SyncApproval::Password));
    assert!(c.s.sync_servers().is_empty(), "not before the unlock");
    let wrong =
        c.s.sync_finish_account(address.clone(), fields("not the password"));
    assert_eq!(
        refused_id(&wrong).as_deref(),
        Some("MSG-ACCOUNT-RESTORE-FAILED")
    );
    assert!(c.s.sync_servers().is_empty());
    let done =
        c.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD));
    assert!(matches!(done, SyncApproval::Done));
    assert_eq!(c.s.sync_servers(), vec![address.clone()]);
    let shown = c.s.sync_account(address.clone()).unwrap();
    assert!(shown.has_keys && !shown.stopped);
    assert_eq!(shown.fingerprint, client::printed(&app.pin));
    assert_eq!(shown.account_id.as_deref(), Some(kit.account.as_str()));
    assert_eq!(a.s.sync_devices(address).unwrap().len(), 2);
}

// E17-S4 round 3: the lead's rulings R3-1 to R3-7, as tests.

/// R3-1: Create Account's refusal as its card's id; `None`: the kit.
fn created_id(got: &SyncCreated) -> Option<String> {
    match got {
        SyncCreated::Kit { .. } => None,
        SyncCreated::Refused { message } => Some(message.id.clone()),
    }
}

/// R3-1: the kit Create Account gives for `password`.
fn kit_of(m: &Mac, address: &str, password: &str) -> SyncKit {
    match m
        .s
        .sync_create_account(address.to_owned(), fields(password))
    {
        SyncCreated::Kit { kit } => kit,
        SyncCreated::Refused { message } => panic!("no kit: {}", message.id),
    }
}

/// R3-1: the page's word on the kit of this Mac's account at `address`.
fn due(m: &Mac, address: &str) -> bool {
    m.s.sync_account(address.to_owned()).unwrap().kit_due
}

/// R3-1: this Mac's state file, as on disk.
fn state_bytes(m: &Mac) -> Vec<u8> {
    files_under(&m.dir)
        .into_iter()
        .find(|(p, _)| p.ends_with("sync-state_debug.json"))
        .unwrap()
        .1
}

/// R3-1: `S_acct` as this Mac keeps it (SYN-06.8: the first 32 bytes of the
/// account's item in the device store).
fn kept_secret(m: &Mac, address: &str) -> Vec<u8> {
    let account = entry(m, address).account;
    m.s.sync_with(|i| {
        i.device_store
            .get(&format!("{address} account {account}"))
            .unwrap()
            .expose()[..32]
            .to_vec()
    })
}

/// R3-1: `bytes` as the kit's secret spells them: RFC 4648 base32, in
/// groups of 4 joined by spaces (`SyncKit::secret`).
fn base32_groups(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits: Vec<u8> = bytes
        .iter()
        .flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1))
        .collect();
    let chars: Vec<char> = bits
        .chunks(5)
        .map(|c| {
            let v = c.iter().fold(0usize, |v, b| (v << 1) | usize::from(*b)) << (5 - c.len());
            char::from(ALPHABET[v])
        })
        .collect();
    chars
        .chunks(4)
        .map(|g| g.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

/// R3-7: the device keys made on this thread and not removed since.
fn live_keys() -> usize {
    let removed = REMOVED_KEYS.with(|r| r.borrow().clone());
    MADE_KEYS.with(|k| k.borrow().iter().filter(|k| !removed.contains(k)).count())
}

/// R3-1: a restart of `m`'s app. A new session on the same settings folder
/// and device store, and the server's client made as `sync_client` makes it
/// at a launch (the device key moves over from the old client, as the test
/// build opens no stored key), signing for `port` behind a relay; the vault
/// opened and unlocked.
fn relaunch(m: Mac, address: &str, port: Option<u16>) -> Mac {
    let store: Vec<(String, Vec<u8>)> = m.s.sync_with(|i| {
        i.device_store
            .iter()
            .map(|(l, p)| (l.clone(), p.expose().to_vec()))
            .collect()
    });
    let entry = m.s.sync_with(|i| i.state.server(address).cloned()).unwrap();
    let device =
        m.s.sync_with(|i| i.servers.get(address).cloned())
            .and_then(|c| c.lock().unwrap().take_device());
    if m.s.with_vault(m.v, |_| Ok(())).is_ok() {
        m.s.lock(m.v).unwrap();
    }
    let Mac { dir, s, clock, .. } = m;
    drop(s);
    let s = Session::new();
    s.settings()
        .use_folder(dir.join("settings").display().to_string());
    s.sync.set_clock(clock.clone());
    s.sync_with(|i| {
        for (l, p) in store {
            i.device_store.insert(l, SecretBytes::new(p));
        }
    });
    let mut c = Client::new(address, entry.pin).unwrap();
    if let Some(port) = port {
        c.sign_for_port(port);
    }
    if let (Some(a), Some((id, key))) = (&entry.account, device) {
        c.set_device(id, key);
        let _ = c.load_account(&a.account, &DropStore(&s));
    }
    s.sync_with(|i| {
        i.servers
            .insert(address.to_owned(), Arc::new(Mutex::new(c)))
    });
    let vault = dir.join("Personal.larsalvault");
    let mut r = Mac {
        dir,
        s,
        v: 0,
        clock,
    };
    if vault.exists() {
        r.open(&vault);
    }
    r
}

/// R3-1 (C1R2-01), SYN-06.7 as R3-1 amends it: Create Account whose keys
/// PUT never arrives (the server refuses the sign-in before it). The
/// account entry, saved with the device's sign-up, says the kit is due, and
/// so does a restart; Create Account then gives the kit of the keys this
/// Mac kept, a first upload goes through (signed: a release server), and
/// after Done Create Account is refused, after a restart too. The state
/// file holds the mark only while the kit is due.
#[test]
fn r3_1_c1r2_01_the_put_never_arrives_and_the_kit_stays_due() {
    let app = larsal_server_strict();
    let address = app.address();
    let a = added(&address, app.pin, "r3-1-put", true);
    app.seams.refuse_sessions(true);
    let first =
        a.s.sync_create_account(address.clone(), fields(ACCOUNT_PASSWORD));
    app.seams.refuse_sessions(false);
    assert!(created_id(&first).is_some(), "no kit");
    let shown = a.s.sync_account(address.clone()).unwrap();
    assert!(
        shown.account_id.is_some() && shown.kit_due,
        "due from the first save"
    );
    assert!(holds(&state_bytes(&a), "kit_due"));
    let a = relaunch(a, &address, None);
    let shown = a.s.sync_account(address.clone()).unwrap();
    assert!(shown.kit_due && !shown.stopped, "a restart keeps it due");
    let kit = kit_of(&a, &address, ACCOUNT_PASSWORD);
    assert_eq!(
        kit.secret,
        base32_groups(&kept_secret(&a, &address)),
        "the keys kept before the PUT"
    );
    put(&a, &address);
    assert!(due(&a, &address), "due until Done");
    a.s.sync_kit_done(address.clone()).unwrap();
    assert!(!due(&a, &address));
    assert!(!holds(&state_bytes(&a), "kit_due"), "no mark once not due");
    let again =
        a.s.sync_create_account(address.clone(), fields(ACCOUNT_PASSWORD));
    assert_eq!(created_id(&again).as_deref(), Some("MSG-ACCOUNT-ALREADY"));
    let a = relaunch(a, &address, None);
    assert!(!due(&a, &address), "Done holds after a restart");
    let again =
        a.s.sync_create_account(address.clone(), fields(ACCOUNT_PASSWORD));
    assert_eq!(created_id(&again).as_deref(), Some("MSG-ACCOUNT-ALREADY"));
}

/// R3-1 (C1R2-02), SYN-06.7: Create Account whose keys PUT reached the
/// server but whose reply was lost (the relay gives one too long to read):
/// the kit stays due. After a restart another account password meets the
/// server's keys (412): `MSG-ACCOUNT-OTHER-PASSWORD`, still due; the first
/// password gives the kit of the keys that PUT carried, byte for byte (its
/// secret is this Mac's kept `S_acct`, and it restores the account on
/// another Mac), the same kit each time until Done. The relay needs the
/// client to sign for the server's port, so the device signs up first, as
/// Add a Server's sign-up leaves it, and Create Account marks that entry
/// due before its first request.
#[test]
fn r3_1_c1r2_02_the_reply_is_lost_and_the_kit_stays_due() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let app = larsal_server_strict();
    let lose = Arc::new(AtomicBool::new(true));
    let l = lose.clone();
    let relay = Scripted::relay(
        &app,
        |_| None,
        move |q, _| {
            (q.method == "PUT" && q.path == "/v1/account/keys" && l.swap(false, Ordering::SeqCst))
                .then(|| vec![b' '; (1 << 20) + 1])
        },
    );
    let address = relay.address();
    let a = added(&address, relay.pin, "r3-1-lost", false);
    a.s.sync_sign_up(address.clone()).unwrap();
    a.s.sync_with(|i| {
        i.servers[&address].lock().unwrap().sign_for_port(app.port);
    });
    assert!(!due(&a, &address), "no kit yet");
    let first =
        a.s.sync_create_account(address.clone(), fields(ACCOUNT_PASSWORD));
    assert!(created_id(&first).is_some(), "no kit: the reply was lost");
    assert!(!lose.load(Ordering::SeqCst), "the PUT reached the server");
    assert!(due(&a, &address));
    let a = relaunch(a, &address, Some(app.port));
    let other =
        a.s.sync_create_account(address.clone(), fields("demo-account-other"));
    assert_eq!(
        created_id(&other).as_deref(),
        Some("MSG-ACCOUNT-OTHER-PASSWORD")
    );
    assert!(due(&a, &address), "another password: still due");
    let kit = kit_of(&a, &address, ACCOUNT_PASSWORD);
    assert_eq!(kit.secret, base32_groups(&kept_secret(&a, &address)));
    assert!(
        kit_of(&a, &address, ACCOUNT_PASSWORD) == kit,
        "the same kit until Done"
    );
    a.s.sync_kit_done(address.clone()).unwrap();
    let again =
        a.s.sync_create_account(address.clone(), fields(ACCOUNT_PASSWORD));
    assert_eq!(created_id(&again).as_deref(), Some("MSG-ACCOUNT-ALREADY"));
    // The kit opens what that PUT carried: another Mac restores the account
    // by it, on the server itself.
    let direct = kit
        .text
        .replace(&address, &app.address())
        .replace(&client::printed(&relay.pin), &client::printed(&app.pin));
    let c = added(&app.address(), app.pin, "r3-1-lost-c", false);
    next_minute(&app, 1);
    let got =
        c.s.sync_recover_account(app.address(), slot(AccountSlot::Kit, &direct));
    assert!(matches!(got, SyncApproval::Password));
    let done =
        c.s.sync_finish_account(app.address(), fields(ACCOUNT_PASSWORD));
    assert!(matches!(done, SyncApproval::Done));
    let shown = c.s.sync_account(app.address()).unwrap();
    assert_eq!(shown.account_id.as_deref(), Some(kit.account.as_str()));
}

/// R3-1: Done whose save fails keeps the kit due (one more look, never the
/// kit lost); Done that reaches the disk clears it.
#[test]
fn r3_1_done_that_does_not_reach_the_disk_keeps_the_kit_due() {
    let app = larsal_server_strict();
    let address = app.address();
    let a = added(&address, app.pin, "r3-1-done", false);
    let kit = kit_of(&a, &address, ACCOUNT_PASSWORD);
    a.s.sync_with(|i| i.unread = true);
    assert!(a.s.sync_kit_done(address.clone()).is_err());
    a.s.sync_with(|i| i.unread = false);
    assert!(due(&a, &address), "a save that fails keeps it due");
    assert!(kit_of(&a, &address, ACCOUNT_PASSWORD) == kit);
    a.s.sync_kit_done(address.clone()).unwrap();
    assert!(!due(&a, &address));
}

/// R3-1: an entry written by Add this Mac or by a restore never has the
/// mark, so a restore of a Mac whose kit was due leaves nothing due; a drop
/// (SYN-04.9) takes the mark away with the entry.
#[test]
fn r3_1_a_drop_an_approval_and_a_restore_leave_nothing_due() {
    let app = larsal_server_strict();
    let address = app.address();
    let a = added(&address, app.pin, "r3-1-none-a", true);
    let kit = kit_of(&a, &address, ACCOUNT_PASSWORD);
    assert!(due(&a, &address));
    let b = added(&address, app.pin, "r3-1-none-b", false);
    to_compare(&a, &b, &address);
    b.s.sync_approval_answer(address.clone(), true);
    a.s.sync_approval_answer(address.clone(), true);
    b.s.sync_approval_poll(address.clone());
    assert!(matches!(
        b.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD)),
        SyncApproval::Done
    ));
    assert!(!due(&b, &address), "an approval");
    let c = added(&address, app.pin, "r3-1-none-c", false);
    let c_kit = kit_of(&c, &address, ACCOUNT_PASSWORD);
    next_minute(&app, 1);
    stop(&c, &address);
    assert!(due(&c, &address));
    let got =
        c.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, &c_kit.text));
    assert!(matches!(got, SyncApproval::Password));
    assert!(matches!(
        c.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD)),
        SyncApproval::Done
    ));
    assert!(!due(&c, &address), "a restore by kit");
    next_minute(&app, 2);
    let a_id = entry(&a, &address).device.to_string();
    b.s.sync_revoke(address.clone(), a_id).unwrap();
    assert!(a.s.sync_devices(address.clone()).is_err());
    let shown = a.s.sync_account(address.clone()).unwrap();
    assert!(shown.account_id.is_none() && !shown.kit_due, "a drop");
    assert!(!holds(&state_bytes(&a), "kit_due"));
    assert!(!kit.text.is_empty());
}

/// R3-3 (C1R2-04): the app calls `sync_approval_cancel` whenever a sheet is
/// left, after the call that runs: after Continue on the code the approving
/// Mac's next look is `MSG-CODE-FAILED`, never Waiting; with no request
/// there (an answer that kept none) it sends nothing.
#[test]
fn r3_3_c1r2_04_leaving_the_sheet_ends_the_request() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "r3-3-a");
    let b = added(&address, app.pin, "r3-3-b", false);
    let SyncApproval::Code { code, .. } = a.s.sync_add_mac(address.clone()) else {
        panic!("the code");
    };
    let joined =
        b.s.sync_join_account(address.clone(), slot(AccountSlot::Code, &code));
    assert!(matches!(joined, SyncApproval::Waiting { .. }));
    b.s.sync_approval_cancel(address.clone());
    for _ in 0..3 {
        assert_eq!(
            ended_id(&a.s.sync_approval_poll(address.clone())).as_deref(),
            Some("MSG-CODE-FAILED")
        );
    }
    let wrong = b.s.sync_join_account(
        address.clone(),
        slot(AccountSlot::Code, "AAAA AAAA AAAA AAAA AAAA AAAA AA"),
    );
    assert_eq!(ended_id(&wrong).as_deref(), Some("MSG-CODE-FAILED"));
    let before = app.seams.requests();
    b.s.sync_approval_cancel(address.clone());
    a.s.sync_approval_cancel(address.clone());
    assert_eq!(app.seams.requests(), before, "no request: nothing sent");
}

/// R3-4 (C1R2-05), Checker 1's probe a: a call that took the server's
/// client before a restore replaced it (the page's devices list, waiting on
/// its lock) answers after it, told to drop: its device was revoked. Only
/// that client forgets its keys; the restored account and its link stay.
#[test]
fn r3_4_c1r2_05_a_late_answer_on_a_replaced_client_keeps_the_restore() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, kit) = made(&address, app.pin, "r3-4-late");
    put(&a, &address);
    stop(&a, &address);
    next_minute(&app, 1);
    let got =
        a.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, &kit.text));
    assert!(matches!(got, SyncApproval::Password));
    let late = a.s.sync_with(|i| i.servers[&address].clone());
    assert!(matches!(
        a.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD)),
        SyncApproval::Done
    ));
    // sync_devices' own steps on the client it took: the call, then the drop
    // if told.
    let listed = late.lock().unwrap().devices();
    assert!(listed.is_err() && late.lock().unwrap().must_drop());
    a.s.sync_drop_if_told(&address, &late);
    let shown = a.s.sync_account(address.clone()).unwrap();
    assert!(
        shown.account_id.is_some() && shown.has_keys && !shown.stopped,
        "R3-4: the restored account stays"
    );
    assert_eq!(a.s.sync_with(|i| i.state.links.len()), 1);
    assert!(
        late.lock().unwrap().account_id().is_none(),
        "that client forgot its keys"
    );
}

/// R3-4 (C1R2-05): a run told to drop on a client that is no longer the
/// server's (a restore replaced it while the run held it) drops nothing:
/// only that client forgets its keys, and the link stays.
#[test]
fn r3_4_c1r2_05_a_run_on_a_replaced_client_drops_nothing() {
    let app = larsal_server();
    let address = app.address();
    let a = first(&address, app.pin, "r3-4-run-a");
    put(&a, &address);
    let b = second(&app, &address, app.pin, &a, "r3-4-run-b");
    b.tick(0);
    assert_eq!(b.status(), Some(SyncStatus::Synced));
    let entry =
        b.s.sync_with(|i| i.state.servers[0].account.clone().unwrap());
    let a_client = a.s.sync_with(|i| i.servers[&address].clone());
    assert_eq!(
        a_client.lock().unwrap().revoke(&entry.device),
        Ok(client::Revoked::Done)
    );
    let told = b.s.sync_with(|i| i.servers[&address].clone());
    let (to, pin) = (address.clone(), app.pin);
    RUN_CLIENT_TAKEN.with(|h| {
        *h.borrow_mut() = Some(Box::new(move |s: &Session| {
            let c = Client::new(&to, pin).unwrap();
            s.sync_with(|i| i.servers.insert(to, Arc::new(Mutex::new(c))));
        }));
    });
    b.tick(61_000);
    assert!(
        told.lock().unwrap().must_drop(),
        "the run's client was told"
    );
    assert!(told.lock().unwrap().account_id().is_none());
    assert!(
        b.s.sync_with(|i| i.state.servers[0].account.is_some()),
        "R3-4: no drop"
    );
    assert_eq!(b.s.sync_with(|i| i.state.links.len()), 1, "the link stays");
}

/// R3-5 (C1R2-06), Checker 1's probe b: a restore whose account entry does
/// not reach the disk keeps nothing of it: the stop it lifted is kept again
/// ([1]), so a restart reads the stop; its new device is revoked and its
/// key removed (R3-7).
#[test]
fn r3_5_c1r2_06_a_restore_whose_entry_does_not_reach_the_disk_keeps_the_stop() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, kit) = made(&address, app.pin, "r3-5-disk");
    let old = stop(&a, &address);
    let macs = || a.s.sync_devices(address.clone()).unwrap().len();
    let before = (live_keys(), macs());
    next_minute(&app, 1);
    let got =
        a.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, &kit.text));
    assert!(matches!(got, SyncApproval::Password));
    a.s.sync_with(|i| i.unread = true);
    let done =
        a.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD));
    a.s.sync_with(|i| i.unread = false);
    assert_eq!(refused_id(&done).as_deref(), Some("MSG-SYNC-ERROR"));
    assert!(a.s.sync_account(address.clone()).unwrap().stopped);
    assert_eq!(entry(&a, &address), old);
    assert_eq!(
        kept_stop(&a, &address, &old.account),
        Some(vec![1]),
        "R3-5: the stop is kept again"
    );
    assert_eq!(
        after_restart(&a, &address, app.pin),
        (true, true),
        "a restart reads the stop"
    );
    assert_eq!((live_keys(), macs()), before, "R3-7: nothing of it stays");
}

/// R3-6 (C1R2-07): a stopped Mac may take another account's kit, as a
/// keyless Mac may (r2_1_c1_e17s4_a_keyless_mac_restores_by_kit): it then
/// holds that account. The old account's device store items and its device
/// on the server stay behind, for the story that gives "Remove this
/// account from this Mac".
#[test]
fn r3_6_c1r2_07_a_stopped_mac_takes_another_accounts_kit() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "r3-6-kit-a");
    let (_b, kit_b) = made(&address, app.pin, "r3-6-kit-b");
    next_minute(&app, 1);
    let old = stop(&a, &address);
    let old_client = a.s.sync_with(|i| i.servers[&address].clone());
    let got =
        a.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, &kit_b.text));
    assert!(matches!(got, SyncApproval::Password));
    assert!(matches!(
        a.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD)),
        SyncApproval::Done
    ));
    let shown = a.s.sync_account(address.clone()).unwrap();
    assert_eq!(shown.account_id.as_deref(), Some(kit_b.account.as_str()));
    assert!(shown.has_keys && !shown.stopped && !shown.kit_due);
    left_behind(&a, &address, &old, &old_client);
}

/// R3-6 (C1R2-07): a stopped Mac may take another account's approval, as a
/// keyless Mac may (r2_1_c1_e17s4_a_keyless_mac_restores_by_code); what
/// stays behind is the same as for a kit.
#[test]
fn r3_6_c1r2_07_a_stopped_mac_takes_another_accounts_approval() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "r3-6-code-a");
    let (b, kit_b) = made(&address, app.pin, "r3-6-code-b");
    next_minute(&app, 1);
    let old = stop(&a, &address);
    let old_client = a.s.sync_with(|i| i.servers[&address].clone());
    to_compare(&b, &a, &address);
    a.s.sync_approval_answer(address.clone(), true);
    assert!(matches!(
        b.s.sync_approval_answer(address.clone(), true),
        SyncApproval::Done
    ));
    assert!(matches!(
        a.s.sync_approval_poll(address.clone()),
        SyncApproval::Password
    ));
    assert!(matches!(
        a.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD)),
        SyncApproval::Done
    ));
    let shown = a.s.sync_account(address.clone()).unwrap();
    assert_eq!(shown.account_id.as_deref(), Some(kit_b.account.as_str()));
    assert!(shown.has_keys && !shown.stopped && !shown.kit_due);
    left_behind(&a, &address, &old, &old_client);
}

/// R3-6: what a stopped Mac that took another account leaves of its old
/// one: the items in the device store (its secrets, its stop) and its
/// device on the server, with its key.
fn left_behind(a: &Mac, address: &str, old: &Account, old_client: &Arc<Mutex<Client>>) {
    let secrets = format!("{address} account {}", old.account);
    assert!(a.s.sync_with(|i| i.device_store.contains_key(&secrets)));
    assert_eq!(kept_stop(a, address, &old.account), Some(vec![1]));
    assert!(!key_removed(old));
    let listed = old_client.lock().unwrap().devices().unwrap();
    assert!(listed.iter().any(|(d, _)| d.device_id == old.device));
}

/// R3-7 (C1R2-08, F-990's own proof): a sign-up that fails, or whose
/// account entry does not reach the disk, removes the device key it made:
/// as many keys after as before. The same through Add a Server's sign-up.
#[test]
fn r3_7_f990_a_sign_up_that_keeps_no_entry_removes_its_key() {
    let app = larsal_server_strict();
    let address = app.address();
    let a = added(&address, app.pin, "r3-7-signup", false);
    let keys = live_keys();
    a.s.sync_with(|i| i.unread = true);
    let got =
        a.s.sync_create_account(address.clone(), fields(ACCOUNT_PASSWORD));
    assert!(a.s.sync_sign_up(address.clone()).is_err());
    a.s.sync_with(|i| i.unread = false);
    assert!(created_id(&got).is_some());
    assert!(a.s.sync_with(|i| i.state.server(&address).unwrap().account.is_none()));
    assert_eq!(live_keys(), keys, "entries not saved: their keys removed");
    let down = Scripted::proxy_with(&app, |q| {
        (q.method == "POST" && q.path == "/v1/accounts")
            .then(|| larsal_sync::test_server::Response::new(503, b"{}"))
    });
    let b = added(&down.address(), down.pin, "r3-7-signup-down", false);
    let got =
        b.s.sync_create_account(down.address(), fields(ACCOUNT_PASSWORD));
    assert_eq!(created_id(&got).as_deref(), Some("MSG-SYNC-UNREACHABLE"));
    assert!(b.s.sync_sign_up(down.address()).is_err());
    assert_eq!(live_keys(), keys, "sign-ups that fail: their keys removed");
}

/// R3-7 (C1R2-08, F-990): a join that is refused, ends or is cancelled, at
/// each of its steps, removes its new key, and leaves no Mac on the
/// account: as many keys and as many Macs of the account after each as
/// before (a pending device after the new Mac's Codes match is never
/// listed and ends at its 15 minutes). The new Mac's look that finds the
/// request ended after its own Codes match, and an account unlock that
/// fails for another reason than the password, end it too.
#[test]
fn r3_7_f990_a_join_that_does_not_finish_keeps_no_key() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "r3-7-join-a");
    let b = added(&address, app.pin, "r3-7-join-b", false);
    let macs = || a.s.sync_devices(address.clone()).unwrap().len();
    let before = (live_keys(), macs());
    let code = || match a.s.sync_add_mac(address.clone()) {
        SyncApproval::Code { code, .. } => code,
        _ => panic!("the code"),
    };
    let wrong = b.s.sync_join_account(
        address.clone(),
        slot(AccountSlot::Code, "AAAA AAAA AAAA AAAA AAAA AAAA AA"),
    );
    assert_eq!(ended_id(&wrong).as_deref(), Some("MSG-CODE-FAILED"));
    assert_eq!((live_keys(), macs()), before, "a code that does not work");
    b.s.sync_join_account(address.clone(), slot(AccountSlot::Code, &code()));
    b.s.sync_approval_cancel(address.clone());
    a.s.sync_approval_cancel(address.clone());
    assert_eq!((live_keys(), macs()), before, "cancelled after the claim");
    b.s.sync_join_account(address.clone(), slot(AccountSlot::Code, &code()));
    a.s.sync_approval_cancel(address.clone());
    let mut ended = None;
    for _ in 0..4 {
        ended = ended_id(&b.s.sync_approval_poll(address.clone()));
        if ended.is_some() {
            break;
        }
    }
    assert_eq!(ended.as_deref(), Some("MSG-CODE-FAILED"));
    assert_eq!((live_keys(), macs()), before, "ended by the approving Mac");
    to_compare(&a, &b, &address);
    b.s.sync_approval_answer(address.clone(), false);
    a.s.sync_approval_cancel(address.clone());
    assert_eq!((live_keys(), macs()), before, "Codes differ");
    to_compare(&a, &b, &address);
    b.s.sync_approval_answer(address.clone(), true);
    b.s.sync_approval_cancel(address.clone());
    a.s.sync_approval_cancel(address.clone());
    assert_eq!((live_keys(), macs()), before, "cancelled after Codes match");
    to_compare(&a, &b, &address);
    b.s.sync_approval_answer(address.clone(), true);
    assert!(matches!(
        a.s.sync_approval_answer(address.clone(), true),
        SyncApproval::Done
    ));
    assert!(matches!(
        b.s.sync_approval_poll(address.clone()),
        SyncApproval::Password
    ));
    b.s.sync_approval_cancel(address.clone());
    assert_eq!(
        (live_keys(), macs()),
        before,
        "cancelled at the account password"
    );
    next_minute(&app, 1);
    to_compare(&a, &b, &address);
    b.s.sync_approval_answer(address.clone(), true);
    a.s.sync_approval_answer(address.clone(), false);
    let mut ended = None;
    for _ in 0..4 {
        ended = ended_id(&b.s.sync_approval_poll(address.clone()));
        if ended.is_some() {
            break;
        }
    }
    assert_eq!(ended.as_deref(), Some("MSG-CODE-FAILED"));
    assert_eq!(
        (live_keys(), macs()),
        before,
        "the approving Mac's Codes differ after the new Mac's Codes match"
    );
    next_minute(&app, 2);
    to_compare(&a, &b, &address);
    b.s.sync_approval_answer(address.clone(), true);
    assert!(matches!(
        a.s.sync_approval_answer(address.clone(), true),
        SyncApproval::Done
    ));
    assert!(matches!(
        b.s.sync_approval_poll(address.clone()),
        SyncApproval::Password
    ));
    app.seams.refuse_sessions(true);
    let failed =
        b.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD));
    app.seams.refuse_sessions(false);
    assert!(ended_id(&failed).is_some(), "the account unlock ends it");
    assert!(b.s.sync_with(|i| i.requests.is_empty()));
    assert_eq!(
        (live_keys(), macs()),
        before,
        "an account unlock the server refuses"
    );
}

/// R3-7 (C1R2-08, F-990), R3-3 (C1R2-04): a restore by kit that is refused
/// or cancelled removes its new key; a kit's sign-in is a Mac of the
/// account already, so a cancel revokes it first (SYN-04.8). The parsed kit
/// does not stay behind in the bridge's requests, on the kit path and on
/// the kit-first path (whose address comes with its answer). A revoke that
/// fails leaves what was there: the device and its key.
#[test]
fn r3_7_f990_a_restore_by_kit_that_does_not_finish_keeps_no_key() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, kit) = made(&address, app.pin, "r3-7-kit-a");
    let b = added(&address, app.pin, "r3-7-kit-b", false);
    let macs = || a.s.sync_devices(address.clone()).unwrap().len();
    let before = (live_keys(), macs());
    let open = |m: &Mac| m.s.sync_with(|i| !i.requests.is_empty());
    let wrong_secret = changed(&kit.text, "Secret: ", 'A', 'B');
    let refused =
        b.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, &wrong_secret));
    assert_eq!(
        refused_id(&refused).as_deref(),
        Some("MSG-ACCOUNT-RESTORE-FAILED")
    );
    assert_eq!((live_keys(), macs()), before, "a kit the server refuses");
    next_minute(&app, 1);
    let got =
        b.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, &kit.text));
    assert!(matches!(got, SyncApproval::Password));
    assert_eq!(
        macs(),
        before.1 + 1,
        "the kit's sign-in is a Mac of the account"
    );
    b.s.sync_approval_cancel(address.clone());
    assert!(!open(&b), "R3-3: no kit stays behind");
    assert_eq!((live_keys(), macs()), before, "cancelled after the sign-in");
    next_minute(&app, 2);
    b.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, &kit.text));
    let wrong =
        b.s.sync_finish_account(address.clone(), fields("not the password"));
    assert_eq!(
        refused_id(&wrong).as_deref(),
        Some("MSG-ACCOUNT-RESTORE-FAILED")
    );
    b.s.sync_approval_cancel(address.clone());
    assert!(!open(&b));
    assert_eq!((live_keys(), macs()), before, "cancelled under a message");
    next_minute(&app, 3);
    let c = Mac::new("r3-7-kit-c", false);
    let start = c.s.sync_recover_by_kit(slot(AccountSlot::Kit, &kit.text));
    assert!(matches!(start.shown, SyncApproval::Password));
    c.s.sync_approval_cancel(start.address.clone());
    assert!(!open(&c) && c.s.sync_servers().is_empty());
    assert_eq!((live_keys(), macs()), before, "kit first, cancelled");
    next_minute(&app, 4);
    b.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, &kit.text));
    app.seams.refuse_sessions(true);
    b.s.sync_approval_cancel(address.clone());
    app.seams.refuse_sessions(false);
    assert!(!open(&b));
    assert_eq!(
        (live_keys(), macs()),
        (before.0 + 1, before.1 + 1),
        "a revoke that fails keeps the key with its device"
    );
}

// E17-S4 round 4: the lead's rulings R4-1 to R4-4, as tests.

/// R3-1 (C1R3-01), Checker 1's probe P1: Create Account on the entry Add a
/// Server's sign-up wrote marks the kit due before its first request, and a
/// mark that does not reach the disk stops it there: refused
/// (`MSG-SYNC-ERROR`) with nothing sent, no account keys on the client, and
/// neither the page nor the state file says due. With saves working again,
/// Create Account gives the kit, due until Done.
#[test]
fn r3_1_c1r3_01_a_mark_that_does_not_reach_the_disk_sends_nothing() {
    let app = larsal_server_strict();
    let address = app.address();
    let a = added(&address, app.pin, "r3-1-mark", false);
    a.s.sync_sign_up(address.clone()).unwrap();
    assert!(!due(&a, &address));
    let before = app.seams.requests();
    a.s.sync_with(|i| i.unread = true);
    let got =
        a.s.sync_create_account(address.clone(), fields(ACCOUNT_PASSWORD));
    a.s.sync_with(|i| i.unread = false);
    assert_eq!(created_id(&got).as_deref(), Some("MSG-SYNC-ERROR"));
    assert_eq!(app.seams.requests(), before, "nothing was sent");
    let client = a.s.sync_with(|i| i.servers[&address].clone());
    assert!(
        client.lock().unwrap().account_id().is_none(),
        "no account keys"
    );
    assert!(!due(&a, &address), "the page does not say due");
    assert!(!holds(&state_bytes(&a), "kit_due"), "nor the state file");
    let kit = kit_of(&a, &address, ACCOUNT_PASSWORD);
    assert!(!kit.text.is_empty() && due(&a, &address), "the kit, due");
    a.s.sync_kit_done(address.clone()).unwrap();
    assert!(!due(&a, &address));
}

/// R3-5 (C1R3-03), Checker 1's probe P3: the stop goes back to [1] only for
/// an account that was stopped. A Mac signed in with no keys, not stopped,
/// restores its own account by kit and the entry does not reach the disk:
/// no stop is written for it.
#[test]
fn r3_5_c1r3_03_a_keyless_restore_whose_entry_does_not_reach_the_disk_writes_no_stop() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, kit) = made(&address, app.pin, "r3-5-keyless");
    let account = entry(&a, &address).account;
    a.s.sync_with(|i| {
        i.device_store
            .remove(&format!("{address} account {account}"));
    });
    let a = relaunch(a, &address, None);
    let shown = a.s.sync_account(address.clone()).unwrap();
    assert!(!shown.has_keys && !shown.stopped, "keyless, not stopped");
    next_minute(&app, 1);
    let got =
        a.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, &kit.text));
    assert!(matches!(got, SyncApproval::Password));
    a.s.sync_with(|i| i.unread = true);
    let done =
        a.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD));
    a.s.sync_with(|i| i.unread = false);
    assert_eq!(refused_id(&done).as_deref(), Some("MSG-SYNC-ERROR"));
    assert_eq!(
        kept_stop(&a, &address, &account),
        None,
        "R3-5: no stop for a Mac that was not stopped"
    );
    assert!(!a.s.sync_account(address.clone()).unwrap().stopped);
}

/// R2-5 (C1R3-05): the account unlock before the compare is refused by its
/// card, `MSG-ACCOUNT-COMPARE-FIRST`, before anything is sent, after the
/// claim and while the codes show; the request stays as it was.
#[test]
fn r2_5_c1r3_05_an_account_unlock_before_the_compare_is_refused_by_its_card() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "r2-5-first-a");
    let b = added(&address, app.pin, "r2-5-first-b", false);
    let SyncApproval::Code { code, .. } = a.s.sync_add_mac(address.clone()) else {
        panic!("the code");
    };
    let joined =
        b.s.sync_join_account(address.clone(), slot(AccountSlot::Code, &code));
    assert!(matches!(joined, SyncApproval::Waiting { .. }));
    let early = |m: &Mac| {
        let before = app.seams.requests();
        let got =
            m.s.sync_finish_account(address.clone(), fields(ACCOUNT_PASSWORD));
        assert_eq!(app.seams.requests(), before, "nothing was sent");
        let SyncApproval::Refused { message } = got else {
            panic!("refused");
        };
        assert_eq!(message.id, "MSG-ACCOUNT-COMPARE-FIRST");
        assert_eq!(message.text, "Compare the codes first.");
    };
    early(&b);
    let (mut on_a, mut on_b) = (None, None);
    for _ in 0..6 {
        if on_a.is_none() {
            on_a = compare(&a.s.sync_approval_poll(address.clone()));
        }
        if on_b.is_none() {
            on_b = compare(&b.s.sync_approval_poll(address.clone()));
        }
    }
    assert!(
        on_a.is_some() && on_a == on_b,
        "the request stays: the compare"
    );
    early(&b);
    assert_eq!(
        compare(&b.s.sync_approval_poll(address.clone())),
        on_b,
        "still the compare"
    );
    b.s.sync_approval_cancel(address.clone());
    a.s.sync_approval_cancel(address);
}

/// The next look of `m` that finds its request ended: its card's id.
fn ended_on(m: &Mac, address: &str) -> Option<String> {
    (0..4).find_map(|_| ended_id(&m.s.sync_approval_poll(address.to_owned())))
}

/// R4-2 (C1R3-02), with R3-3 and R3-7: a request put where another is open
/// (a left sheet's call that answers after a new sheet's started its own)
/// ends the one it replaces, as `end` ends it, never drops it: a claim is
/// cancelled, so its approving Mac reads `MSG-CODE-FAILED` at once and does
/// not wait 15 minutes, and its key goes; a kit's sign-in is revoked first.
/// The request taken out stands for the left sheet's call that holds it.
#[test]
fn r4_2_c1r3_02_a_replaced_request_is_ended_and_leaves_no_key() {
    let app = larsal_server_strict();
    let address = app.address();
    let (e1, _) = made(&address, app.pin, "r4-2-e1");
    let (e2, kit2) = made(&address, app.pin, "r4-2-e2");
    let n = added(&address, app.pin, "r4-2-n", false);
    next_minute(&app, 1);
    let macs = || e2.s.sync_devices(address.clone()).unwrap().len();
    let before = (live_keys(), macs());
    let code = |e: &Mac| match e.s.sync_add_mac(address.clone()) {
        SyncApproval::Code { code, .. } => code,
        _ => panic!("the code"),
    };
    let first =
        n.s.sync_join_account(address.clone(), slot(AccountSlot::Code, &code(&e1)));
    assert!(matches!(first, SyncApproval::Waiting { .. }));
    let held =
        n.s.account_take(&address)
            .expect("the first sheet's request");
    let second =
        n.s.sync_join_account(address.clone(), slot(AccountSlot::Code, &code(&e2)));
    assert!(matches!(second, SyncApproval::Waiting { .. }));
    assert_eq!(live_keys(), before.0 + 2);
    n.s.account_put(&address, held);
    assert_eq!(
        ended_on(&e2, &address).as_deref(),
        Some("MSG-CODE-FAILED"),
        "R4-2: the replaced request ended on its approving Mac"
    );
    assert_eq!(live_keys(), before.0 + 1, "R4-2: its key removed");
    next_minute(&app, 2);
    let held =
        n.s.account_take(&address)
            .expect("the first sheet's request");
    let got =
        n.s.sync_recover_account(address.clone(), slot(AccountSlot::Kit, &kit2.text));
    assert!(matches!(got, SyncApproval::Password));
    assert_eq!(
        macs(),
        before.1 + 1,
        "the kit's sign-in is a Mac of the account"
    );
    n.s.account_put(&address, held);
    assert_eq!(
        (live_keys(), macs()),
        (before.0 + 1, before.1),
        "R4-2: a replaced kit sign-in is revoked and its key removed"
    );
    n.s.sync_approval_cancel(address.clone());
    assert_eq!(ended_on(&e1, &address).as_deref(), Some("MSG-CODE-FAILED"));
    assert_eq!(
        (live_keys(), macs()),
        before,
        "nothing is left once both sheets are left"
    );
}

// E17-S4 round 5: the lead's rulings R5-1, R5-3 and R5-4, as tests.

/// R5-1 (C2R4-01), SYN-06.6, LD-683, R2-1: only a restore that works lifts a
/// stop. Checker 2's probe c2r4_p1, now the proof: a Mac whose kit is due
/// (its first keys PUT never arrived, R3-1) and whose account is stopped
/// presses Create Account again, with another password. It answers
/// `MSG-ACCOUNT-KEYS-CHANGED` and sends nothing, so no 201 to a keys PUT
/// lifts the stop; the page, the device store and a restart keep it.
#[test]
fn r5_1_c2r4_01_create_account_on_a_stopped_mac_sends_nothing_and_keeps_the_stop() {
    let app = larsal_server_strict();
    let address = app.address();
    let a = added(&address, app.pin, "r5-1-stopped", true);
    app.seams.refuse_sessions(true);
    let first =
        a.s.sync_create_account(address.clone(), fields(ACCOUNT_PASSWORD));
    app.seams.refuse_sessions(false);
    assert!(
        created_id(&first).is_some(),
        "no kit: the PUT never arrived"
    );
    let a = relaunch(a, &address, None);
    let old = stop(&a, &address);
    assert!(due(&a, &address), "stopped while its kit is due");
    let before = app.seams.requests();
    let got =
        a.s.sync_create_account(address.clone(), fields("demo-other-password"));
    assert_eq!(
        created_id(&got).as_deref(),
        Some("MSG-ACCOUNT-KEYS-CHANGED")
    );
    assert_eq!(app.seams.requests(), before, "nothing was sent");
    let shown = a.s.sync_account(address.clone()).unwrap();
    assert!(shown.stopped && shown.kit_due, "the page keeps the stop");
    assert_eq!(
        kept_stop(&a, &address, &old.account),
        Some(vec![1]),
        "the device store keeps the stop"
    );
    assert_eq!(
        after_restart(&a, &address, app.pin),
        (true, true),
        "a restart keeps the stop"
    );
}

/// R5-1's other half (round 5's card words: due or not): a stopped Mac
/// whose kit is done presses Create Account. It answers
/// `MSG-ACCOUNT-KEYS-CHANGED`, where round 4 answered
/// `MSG-ACCOUNT-ALREADY`, sends nothing and keeps the stop.
#[test]
fn r5_1_c2r4_01_a_stopped_mac_whose_kit_is_done_is_refused_as_stopped_too() {
    let app = larsal_server_strict();
    let address = app.address();
    let (a, _) = made(&address, app.pin, "r5-1-done");
    let old = stop(&a, &address);
    assert!(!due(&a, &address), "the kit is done");
    let before = app.seams.requests();
    let got =
        a.s.sync_create_account(address.clone(), fields(ACCOUNT_PASSWORD));
    assert_eq!(
        created_id(&got).as_deref(),
        Some("MSG-ACCOUNT-KEYS-CHANGED")
    );
    assert_eq!(app.seams.requests(), before, "nothing was sent");
    assert!(
        a.s.sync_account(address.clone()).unwrap().stopped,
        "the page keeps the stop"
    );
    assert_eq!(
        kept_stop(&a, &address, &old.account),
        Some(vec![1]),
        "the device store keeps the stop"
    );
}

/// R5-3 (C2R4-03): the code or kit field's text goes to its slot only up
/// to 64 KiB (`MAX_TEXT`), as the password pair takes it; a longer text is
/// as empty, and the text the slot held before it is gone.
#[test]
fn r5_3_c2r4_03_a_slot_takes_no_text_over_64_kib() {
    let t = AccountTyped::new();
    for which in [AccountSlot::Code, AccountSlot::Kit] {
        let most = "A".repeat(crate::session::MAX_TEXT);
        assert!(t.set_slot(which, most.clone()), "64 KiB: kept");
        assert!(t.filled(which));
        assert!(!t.set_slot(which, most + "A"), "over 64 KiB: as empty");
        assert!(!t.filled(which), "and the text before it is gone");
    }
}

/// R5-4 (C1R4-01), R4-2 (b) on the approving side: Checker 1's probe P5. Two
/// Add a Mac calls of one server cross: the first request taken out while
/// the second is made, then put back over it. The one put back ends the one
/// it replaces on the server, on the server's client (`own` is `None`): a
/// claim with the second code ends (`MSG-CODE-FAILED`), a claim with the
/// first waits, and the approving Mac reaches the compare. The probe looked
/// only on the approving Mac; the compare needs the new Mac's looks too.
#[test]
fn r5_4_c1r4_01_a_replaced_add_a_mac_is_ended_on_the_server() {
    let app = larsal_server_strict();
    let address = app.address();
    let (e, _) = made(&address, app.pin, "r5-4-e");
    let n1 = added(&address, app.pin, "r5-4-n1", false);
    let n2 = added(&address, app.pin, "r5-4-n2", false);
    next_minute(&app, 1);
    let code = || match e.s.sync_add_mac(address.clone()) {
        SyncApproval::Code { code, .. } => code,
        _ => panic!("the code"),
    };
    let first = code();
    let held = e.s.account_take(&address).expect("the first Add a Mac");
    let second = code();
    e.s.account_put(&address, held);
    let with_second =
        n1.s.sync_join_account(address.clone(), slot(AccountSlot::Code, &second));
    assert_eq!(
        ended_id(&with_second).as_deref(),
        Some("MSG-CODE-FAILED"),
        "R4-2: the replaced Add a Mac ended on the server"
    );
    let with_first =
        n2.s.sync_join_account(address.clone(), slot(AccountSlot::Code, &first));
    assert!(
        matches!(with_first, SyncApproval::Waiting { .. }),
        "the one put back stays"
    );
    // Each side's look moves the other on, as in `to_compare`.
    let (mut on_e, mut on_n) = (None, None);
    for _ in 0..6 {
        if on_e.is_none() {
            on_e = compare(&e.s.sync_approval_poll(address.clone()));
        }
        if on_n.is_none() {
            on_n = compare(&n2.s.sync_approval_poll(address.clone()));
        }
    }
    assert!(
        on_e.is_some() && on_e == on_n,
        "and the approving Mac reaches the compare with it"
    );
    n2.s.sync_approval_cancel(address.clone());
    e.s.sync_approval_cancel(address);
}

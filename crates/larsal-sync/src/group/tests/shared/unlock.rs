//! SHR-01.8 on a Mac whose blob copy a server changed, whose account was
//! dropped (SYN-04.9), or that has only the Recovery Kit left.
use super::*;
use larsal_proto::account::AccountKeys as WireKeys;

/// B's `blob_copy` when the server answers with B's true keys and the blob
/// changed by `change`.
fn served(b: &mut Mem, change: impl FnOnce(&mut Vec<u8>)) -> crate::state::Blob {
    let path = "/v1/account/keys";
    let raw = b.c.call(Method::Get, path, &[], LIMIT).unwrap();
    let mut keys = WireKeys::read(&raw.body).unwrap();
    change(&mut keys.blob);
    b.serve("GET", path, json_reply(&keys.to_json()));
    b.c.blob_copy(&b.keep).unwrap()
}

/// SHR-01.8: which of V's keys an unlock takes from the device store. For the
/// file the last run left, the key of the state's epoch alone; for one a
/// stop left under a later epoch's key, that key too, the newest epoch first.
#[test]
fn shr01_8_the_state_epochs_key_is_asked_first_then_the_newest() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let b = &mut ms[1];
    let later = random::bytes(32).unwrap();
    b.keep.items.put(&b.label(2), &later).unwrap();
    let newest = random::bytes(32).unwrap();
    b.keep.items.put(&b.label(3), &newest).unwrap();
    let asked = |b: &mut Mem| -> Vec<u64> {
        b.keep.log.lock().unwrap().clear();
        b.unlock();
        let log = b.keep.log.lock().unwrap().clone();
        log.iter()
            .filter_map(|l| l.strip_prefix("get ")?.rsplit_once(" epoch "))
            .map(|(_, e)| e.parse().unwrap())
            .collect()
    };
    assert_eq!(asked(b), [1]);
    let moved = with_entry(b, &later, "moved");
    std::fs::write(&b.sh.link.file, &moved).unwrap();
    let all = asked(b);
    assert_eq!((all[0], all.last()), (1, Some(&2)));
    assert!(all[1..].is_sorted_by(|x, y| x > y), "{all:?}");
    assert!(all.contains(&3));
}

/// SHR-01.8: V's file is gone (its disk is out) or no key opens it. The
/// right password still gives the key of the state's epoch, so the app goes
/// on to APP-06's words for the file; a wrong one is still a wrong one.
#[test]
fn shr01_8_a_file_no_key_opens_is_no_wrong_password() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let b = &mut ms[1];
    let (st, path, f1) = (b.state(), b.sh.link.file.clone(), b.key(1).unwrap());
    let wrong = SecretString::new("demo-wrong-pw".to_owned());
    for gone in [false, true] {
        std::fs::write(&path, b"another program's").unwrap();
        if gone {
            std::fs::remove_file(&path).unwrap();
        }
        let got = share::unlock_key(&b.keep, &st, &path, &password()).unwrap();
        assert!(got.key.expose() == f1.expose(), "{gone}");
        let why = share::unlock_key(&b.keep, &st, &path, &wrong).err();
        assert_eq!(why, Some(Unlock::WrongPassword), "{gone}");
    }
}

/// SHR-01.8, SHR-01.16: a downloaded account blob never replaces the one
/// that opens. A server gives B's true keys with one byte of the blob
/// changed (which the checks of the keys cannot see), or a version byte no
/// Larsal knows: kept beside the older copy, it turns the right password into
/// no wrong one, and a wrong password is still a wrong one, beside a copy of
/// another version too (R3-4: else a server makes every typo say "update").
/// Only once a newer copy opened (the password changed on another Mac) the
/// older one goes, and with it the old password.
#[test]
fn shr01_16_a_changed_blob_never_turns_the_right_password_into_a_wrong_one() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let b = &mut ms[1];
    let mut st = b.state();
    let honest = st.blobs[0].clone();
    let file = b.sh.link.file.clone();
    let unlock = |b: &Mem, st: &SyncState, password: &SecretString| {
        share::unlock_key(&b.keep, st, &file, password)
    };
    let new_password = SecretString::new("demo-group-pw-2".to_owned());
    st.keep_blob(honest.clone());
    assert_eq!(
        st.blobs,
        std::slice::from_ref(&honest),
        "the same copy twice"
    );
    let changed = served(b, |blob| *blob.last_mut().unwrap() ^= 1);
    let next = served(b, |blob| blob[1] ^= 0xff);
    for newer in [&changed, &next, &changed] {
        st.keep_blob(newer.clone());
        assert_eq!(st.blobs, [honest.clone(), newer.clone()]);
        let got = unlock(b, &st, &password()).unwrap();
        assert!(share::open(&b.file(), &got.key).is_some());
        assert_eq!(got.blob, honest);
        assert!(!st.blob_opened(&got.blob), "the newer one has not opened");
        let why = unlock(b, &st, &new_password).err();
        assert_eq!(why, Some(Unlock::WrongPassword));
    }
    let keys = b.keys();
    let blob = crate::account::make_blob(keys, &b.id, &new_password).unwrap();
    st.keep_blob(crate::state::Blob { blob, ..honest });
    assert_eq!(st.blobs.len(), 2);
    assert!(unlock(b, &st, &password()).is_ok(), "it has not opened yet");
    let got = unlock(b, &st, &new_password).unwrap();
    assert!(st.blob_opened(&got.blob) && st.blobs == [got.blob]);
    let why = unlock(b, &st, &password()).err();
    assert_eq!(why, Some(Unlock::WrongPassword));
}

fn signed_out(r: &Report) {
    assert_eq!(r.status, Some(crate::sync::Status::SignedOut), "{r:?}");
    assert_eq!(r.messages, [Message::SignedOut]);
}

/// SYN-04.9: V is its account's alone. While X, another account of that
/// server, is signed in on A's Mac in A's place, a run of V is signed out and
/// asks the server nothing: a vault A is making becomes no group of X's, and
/// A's edit does not go up as X's. With A there again both go on.
#[test]
fn syn04_9_v_does_not_run_under_another_account() {
    let net = Net::new();
    let mut a = member(&net, "e18s3-a");
    net.later();
    let mut x = Server::new(&a.proxy.address(), a.proxy.pin).unwrap();
    x.sign_for_port(net.app.port);
    let id = x
        .sign_up(DeviceKey::test_seam().unwrap())
        .unwrap()
        .account_id;
    x.sign_up_account(&id, &password(), &a.keep).unwrap();
    begun(&mut a);
    for title in ["before its create", "after it"] {
        edit(&a, title);
        let (before, asked) = (kept(&a), a.proxy.requests().len());
        std::mem::swap(&mut a.c, &mut x);
        let r = a.try_run();
        std::mem::swap(&mut a.c, &mut x);
        assert_eq!(a.proxy.requests().len(), asked, "{title}: {r:?}");
        signed_out(&r.unwrap());
        assert!(kept(&a) == before, "{title}");
        synced(&a.run());
    }
    assert!(x.groups().unwrap().is_empty());
    assert_eq!((a.sh.link.highest, a.titles().len()), (2, 2));
}

/// SYN-04.9 with SHR-01.8: B's Mac drops the server (it answered 401 twice).
/// The account's secrets go; V's file, its key, its link and the blob copy
/// stay, and no key-file part is offered for V. V is signed out: neither the
/// right password nor a wrong one gives its key or is called wrong, also when
/// another account of that server is on this Mac by then. The Recovery Kit
/// and the password together open it with no request at all; each without the
/// other does not, and neither reads V's key from the device store. A run
/// of V ends signed out. Back in the account by the kit, the same password
/// opens V, with nothing of V downloaded, and V syncs on.
#[test]
fn syn04_9_a_dropped_server_signs_v_out_and_the_kit_still_opens_it() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let other = member(&net, "e18s3-elsewhere");
    let b = &mut ms[1];
    let mut st = b.state();
    let address = b.c.base.clone();
    st.servers.push(crate::state::Server {
        address: address.clone(),
        pin: b.proxy.pin,
        account: Some(crate::state::Account {
            account: b.id,
            device: Id::from_bytes([1; 16]),
            label: "0a".repeat(16),
            public_key: [4; 65],
            kit_due: false,
        }),
    });
    let (file, f1, link) = (b.file(), b.key(1).unwrap(), b.sh.clone());
    let path = link.link.file.as_str();
    assert!(
        crate::drop::begin(&mut st, &address).is_empty(),
        "a key file"
    );
    let dropped = crate::drop::finish(&mut st, &mut |_| true, &b.keep, &|_, _| true);
    assert!(dropped);
    b.c.forget();
    assert!(b.file() == file && b.key(1).unwrap().expose() == f1.expose());
    assert_eq!((&st.shared, st.blobs.len()), (&vec![link.clone()], 1));
    let secrets = crate::account::secrets_label(&address, &b.id);
    assert!(b.keep.items.get(&secrets).is_none(), "the secrets stay");
    let asked = b.proxy.requests().len();
    let reads = |b: &Mem| {
        let log = b.keep.log.lock().unwrap();
        log.iter()
            .filter(|l| l.starts_with("get ") && l.contains(" vault "))
            .count()
    };
    let first = reads(b);
    let wrong = SecretString::new("demo-wrong-pw".to_owned());
    // Another account of this server, signed in on this Mac by now.
    let theirs = crate::account::secrets_label(&other.c.base, &other.id);
    let item = other.keep.items.get(&theirs).unwrap();
    let here = crate::account::secrets_label(&address, &other.id);
    b.keep.items.put(&here, &item).unwrap();
    for typed in [&password(), &wrong] {
        let why = share::unlock_key(&b.keep, &st, path, typed).err();
        assert_eq!(why, Some(Unlock::SignedOut));
    }
    for (kit, typed) in [(&b.kit, &wrong), (&other.kit, &password())] {
        let why = share::unlock_with_kit(&b.keep, &st, path, kit, typed).err();
        assert_eq!(why, Some(Unlock::WrongPassword));
    }
    assert_eq!(reads(b), first, "a key of V was read");
    let got = share::unlock_with_kit(&b.keep, &st, path, &b.kit, &password()).unwrap();
    assert_eq!(got.key.expose(), f1.expose());
    assert!(share::open(&b.file(), &got.key).is_some());
    signed_out(&b.run());
    assert_eq!(b.proxy.requests().len(), asked, "a server was asked");
    net.later();
    b.c.recover(&b.kit, DeviceKey::test_seam().unwrap())
        .unwrap();
    b.c.restore(&b.kit, &password(), &b.keep).unwrap();
    let got = share::unlock_key(&b.keep, &st, path, &password()).unwrap();
    assert_eq!(got.key.expose(), f1.expose());
    assert!(b.file() == file);
    assert_eq!(b.under(&vpath(&b.vid())), 1, "V was asked for again");
    synced(&b.run());
}

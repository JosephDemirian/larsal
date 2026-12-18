//! Making a family's first vault (SHR-01.4, SHR-01 T19): it goes on after a
//! stop or a lost reply with the ids and the key it began with, writes over
//! no file, and leaves nothing on the Mac when the server refuses the group.
//! (Every stop in turn: `stops`.)
use super::*;

/// The groups, vaults and key checks of the creates `a` sent.
fn creates(a: &Mem) -> Vec<(Id, Option<Id>, Vec<KeyCheck>)> {
    a.proxy
        .requests()
        .iter()
        .filter(|q| q.method == "POST" && q.path == routes::GROUPS)
        .map(|q| {
            let e = larsal_proto::members::read_entry_body(&q.body).unwrap();
            (e.group_id, e.vault_id, e.keys)
        })
        .collect()
}

/// SHR-01 T19, SHR-01.4's last line: the server stored the `create` and its
/// reply never came, with the app still up, or with the Mac stopped right
/// there, so it starts again from the link it wrote before the run. The next
/// run asks for the group by its id, finds its own `create` and goes on at
/// step 4: one create, one key, one group.
#[test]
fn shr01_t19_a_lost_reply_of_the_create_draws_no_second_key() {
    let net = Net::new();
    for stop in [false, true] {
        let mut a = member(&net, "e18s3-lost");
        begun(&mut a);
        let disk = a.disk();
        a.power.set(1);
        assert_eq!(a.run().status, Some(crate::sync::Status::Offline));
        a.power.set(usize::MAX);
        assert_eq!(a.c.groups().unwrap().len(), 1, "the create is stored");
        assert!(share::making(&a.sh), "not confirmed");
        if stop {
            a.restart(&disk);
        }
        synced(&a.run());
        let posts = format!("POST {}", routes::GROUPS);
        let log = a.keep.log.lock().unwrap().clone();
        assert_eq!(log.iter().filter(|l| **l == posts).count(), 1);
        made_once(&mut a, 1);
    }
}

/// SHR-01.4: a server that is away (503) when the `create` comes: the run is
/// Offline and the key, the file and the link stay; the next run sends the
/// same `create` again: the same group, the same vault, the check of the same
/// `F_1`.
#[test]
fn shr01_4_a_server_that_was_away_gets_the_same_create_again() {
    let net = Net::new();
    let mut a = member(&net, "e18s3-away");
    begun(&mut a);
    let before = (a.file(), a.sh.clone());
    a.serve("POST", routes::GROUPS, Response::new(503, b""));
    assert_eq!(a.run().status, Some(crate::sync::Status::Offline));
    assert!(a.c.groups().unwrap().is_empty(), "nothing on the server");
    assert_eq!((a.file(), a.sh.clone()), before);
    synced(&a.run());
    let sent = creates(&a);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1]);
    made_once(&mut a, 1);
}

/// SHR-01.4 step 3, SHR-02.7: this Mac's `create` came in between its
/// question for the group (404) and its next `create` (409): the list says it
/// is this Mac's own, and making V goes on.
#[test]
fn shr01_4_a_create_that_came_in_late_is_this_macs_own() {
    let net = Net::new();
    let mut a = member(&net, "e18s3-late");
    begun(&mut a);
    a.power.set(1);
    assert_eq!(a.run().status, Some(crate::sync::Status::Offline));
    a.power.set(usize::MAX);
    let path = path_of(&a.sh.group, 1);
    a.serve("GET", &path, Response::new(404, b""));
    synced(&a.run());
    assert_eq!(replies(&a, "POST", routes::GROUPS).last(), Some(&409));
    made_once(&mut a, 1);
}

/// SHR-01 T19 with the stop inside `begin`: right after `F_1` went into the
/// device store, and once the file is written but the link in the state does
/// not say so. Called again with the link of `plan`, `begin` goes on with the
/// `F_1` and the file that are there; with both done it does nothing.
#[test]
fn shr01_t19_a_stop_inside_begin_draws_no_second_key() {
    let net = Net::new();
    let mut a = member(&net, "e18s3-begin");
    let path = a.sh.link.file.clone();
    let planned = share::plan(&a.c, Path::new(&path)).unwrap();
    a.g = Group::new(&a.c.base, planned.group);
    a.sh = planned.clone();
    a.power.set(1);
    let cut = share::begin(&a.c, &a.keep, &mut a.sh, "Family");
    assert_eq!(cut, Err(ShareFail::Store));
    a.power.set(usize::MAX);
    assert_eq!(a.sh, planned);
    assert!(!Path::new(&path).exists(), "a file before its key is kept");
    let f1 = a.key(1).unwrap();
    share::begin(&a.c, &a.keep, &mut a.sh, "Family").unwrap();
    let (file, link) = (a.file(), a.sh.clone());
    assert!(share::open(&file, &f1).is_some(), "another key was drawn");
    a.sh = planned;
    share::begin(&a.c, &a.keep, &mut a.sh, "Family").unwrap();
    assert_eq!((a.file(), &a.sh), (file.clone(), &link));
    share::begin(&a.c, &a.keep, &mut a.sh, "Family").unwrap();
    assert_eq!((a.file(), &a.sh), (file, &link));
    a.unlock();
    synced(&a.run());
    made_once(&mut a, 1);
}

/// SHR-01 T19 with a device store that gives no `F_1` at the start after
/// that stop: `begin` draws no second key, which would take the first one's
/// place there and open no file. Once `F_1` is there again, making V goes on.
#[test]
fn shr01_t19_no_second_key_is_drawn_while_the_file_is_there() {
    let net = Net::new();
    let mut a = member(&net, "e18s3-nof1");
    let planned = share::plan(&a.c, Path::new(&a.sh.link.file)).unwrap();
    a.g = Group::new(&a.c.base, planned.group);
    a.sh = planned.clone();
    share::begin(&a.c, &a.keep, &mut a.sh, "Family").unwrap();
    let (file, f1) = (a.file(), a.key(1).unwrap());
    a.sh = planned;
    a.keep.items.remove(&a.label(1)).unwrap();
    let got = share::begin(&a.c, &a.keep, &mut a.sh, "Family");
    assert_eq!(got, Err(ShareFail::Vault));
    assert!(a.file() == file, "the file is another");
    let put = format!("put {}", a.label(1));
    let log = a.keep.log.lock().unwrap().clone();
    assert_eq!(log.iter().filter(|l| **l == put).count(), 1, "a second key");
    a.keep.items.put(&a.label(1), &f1).unwrap();
    share::begin(&a.c, &a.keep, &mut a.sh, "Family").unwrap();
    a.unlock();
    synced(&a.run());
    made_once(&mut a, 1);
}

/// SHR-01.4: making a vault writes over no file. `plan` refuses a path where
/// something is; a file that came there before `begin` stays byte for byte
/// and no key is kept for the vault, as for a file whose folder is gone; a
/// file that `F_1` opens but that holds an entry is the user's, not a stopped
/// `begin`'s: it stays too, with its key.
#[test]
fn shr01_4_making_a_vault_writes_over_no_file() {
    let net = Net::new();
    let mut a = member(&net, "e18s3-there");
    let path = a.sh.link.file.clone();
    let path = Path::new(&path);
    std::fs::write(path, b"another file").unwrap();
    assert_eq!(share::plan(&a.c, path).err(), Some(ShareFail::Vault));
    std::fs::remove_file(path).unwrap();
    a.sh = share::plan(&a.c, path).unwrap();
    a.g = Group::new(&a.c.base, a.sh.group);
    std::fs::write(path, b"another file").unwrap();
    let got = share::begin(&a.c, &a.keep, &mut a.sh, "Family");
    assert_eq!(got, Err(ShareFail::Vault));
    assert_eq!(a.file(), b"another file");
    assert!(vault_keys(&a).is_empty(), "a key for nothing stays");
    std::fs::remove_file(path).unwrap();
    let planned = a.sh.clone();
    a.sh.link.file = a.dir.0.join("gone/V").to_string_lossy().into_owned();
    let got = share::begin(&a.c, &a.keep, &mut a.sh, "Family");
    assert_eq!(got, Err(ShareFail::Vault));
    assert!(vault_keys(&a).is_empty(), "a key for nothing stays");
    a.sh = planned.clone();
    share::begin(&a.c, &a.keep, &mut a.sh, "Family").unwrap();
    a.unlock();
    edit(&a, "mine");
    let file = a.file();
    a.sh = planned;
    let got = share::begin(&a.c, &a.keep, &mut a.sh, "Family");
    assert_eq!(got, Err(ShareFail::Vault));
    assert!(a.file() == file && a.key(1).is_some());
}

/// SHR-01.4: the user saved work in the new vault, and its file is gone from
/// its place (moved, or its disk is out) before the server took the `create`:
/// `begin` at the next start makes no empty vault there, which would go up in
/// place of the user's, and a run sends no `create`. Once the file is back,
/// making V goes on with the user's entry in it.
#[test]
fn shr01_4_no_empty_vault_takes_the_place_of_one_the_user_worked_in() {
    let net = Net::new();
    let mut a = member(&net, "e18s3-moved");
    begun(&mut a);
    edit(&a, "mine");
    a.sh.link.saved_sha = Some(hash(&a.file()));
    let (path, away) = (a.sh.link.file.clone(), a.dir.0.join("away"));
    let before = a.sh.clone();
    std::fs::rename(&path, &away).unwrap();
    let got = share::begin(&a.c, &a.keep, &mut a.sh, "Family");
    assert_eq!(got, Err(ShareFail::Vault));
    assert!(!Path::new(&path).exists(), "an empty vault in its place");
    refused_with(&a.run(), Message::LocalFile);
    assert!(creates(&a).is_empty(), "a create was sent");
    assert_eq!(a.sh, before);
    std::fs::rename(&away, &path).unwrap();
    share::begin(&a.c, &a.keep, &mut a.sh, "Family").unwrap();
    synced(&a.run());
    made_once(&mut a, 1);
    assert_eq!(a.titles(), ["mine"]);
}

/// SHR-01.4: `begin` is for a vault whose `create` is not confirmed. Called
/// for one that is, whose file is away (moved, or its disk is out), it makes
/// no empty vault in its place and moves nothing.
#[test]
fn shr01_4_begin_makes_nothing_once_the_create_is_confirmed() {
    let net = Net::new();
    let mut a = member(&net, "e18s3-done");
    make(&mut a);
    let before = a.sh.clone();
    std::fs::remove_file(&a.sh.link.file).unwrap();
    share::begin(&a.c, &a.keep, &mut a.sh, "Family").unwrap();
    assert!(!Path::new(&a.sh.link.file).exists(), "an empty vault");
    assert_eq!(a.sh, before);
}

/// SHR-01.4: a `create` the server refuses for good (400, 403, or 409 where
/// no group of that id is there for this account) leaves nothing on the Mac:
/// no key, no file, and the run says the link goes.
#[test]
fn shr01_4_a_create_refused_for_good_leaves_nothing() {
    let net = Net::new();
    for status in [400, 403, 409] {
        let mut a = member(&net, "e18s3-refused");
        begun(&mut a);
        a.serve("POST", routes::GROUPS, Response::new(status, b""));
        assert_eq!(a.try_run(), Err(Refused(status)));
        assert!(!Path::new(&a.sh.link.file).exists(), "{status}: the file");
        assert!(vault_keys(&a).is_empty(), "{status}: the key");
        assert!(a.c.groups().unwrap().is_empty());
    }
}

/// SHR-01.4: a stop inside that clean-up, with the file gone and `F_1` and
/// the link still there: `begin` at the next start makes the file again under
/// the same key, and the run asks the server again.
#[test]
fn shr01_4_a_stop_while_a_refused_vault_goes_leaves_no_dead_link() {
    let net = Net::new();
    let mut a = member(&net, "e18s3-half");
    begun(&mut a);
    let (disk, f1) = (a.disk(), a.key(1).unwrap());
    a.serve("POST", routes::GROUPS, Response::new(403, b""));
    assert_eq!(a.try_run(), Err(Refused(403)));
    a.keep.items.put(&a.label(1), &f1).unwrap();
    a.restart(&disk);
    share::begin(&a.c, &a.keep, &mut a.sh, "Family").unwrap();
    a.unlock();
    synced(&a.run());
    made_once(&mut a, 1);
}

/// SHR-01.4 with SHR-02.10: the server has a group under the id this Mac
/// drew, but its `create` is not this account's own with this `F_1`: made by
/// X; made by X with A added later, A's own key check and vault in it; or
/// signed by A over another key check. The run goes on with none of them:
/// refused for good (409), nothing left, nothing uploaded.
#[test]
fn shr01_4_another_create_under_the_same_id_is_not_taken() {
    let net = Net::new();
    let x = member(&net, "e18s3-x");
    for case in ["X's", "X's, A added", "A's, another key"] {
        let mut a = member(&net, "e18s3-other");
        begun(&mut a);
        let (g, v) = (a.sh.group, a.vid());
        let check = wire::key_check(&g, &v, 1, &a.key(1).unwrap()).unwrap();
        let by = if case.starts_with('X') { &x } else { &a };
        let mut e = create_k(g, &by.id, by.keys(), v, 9);
        if case != "A's, another key" {
            e.keys = vec![KeyCheck { vault_id: v, check }];
        }
        let mut list = vec![sign(e, by.keys()).unwrap()];
        if case == "X's, A added" {
            let mut s = State::new(g);
            s.accept(&list[0], &Family).unwrap();
            let e = add_k(&s, &x.id, &a.id, a.keys(), Role::Organizer, 1);
            list.push(sign(e, x.keys()).unwrap());
        }
        let head = head_of(list.last().unwrap());
        let all: Vec<&Entry> = list.iter().collect();
        a.serve("GET", &path_of(&g, 1), json_reply(&reply_of(&all, head)));
        assert_eq!(a.try_run(), Err(Refused(409)), "{case}");
        assert!(!Path::new(&a.sh.link.file).exists(), "{case}: the file");
        assert!(vault_keys(&a).is_empty(), "{case}: the key");
        assert!(creates(&a).is_empty(), "{case}: a create was sent");
        assert_eq!(a.under(routes::VAULTS), 0, "{case}");
    }
}

/// SHR-01.4: the user put an entry in the new vault before the server
/// refused its `create`: the file, its key and the link stay, and the run
/// ends in an error. So they do for a file that is not there to look at (its
/// disk is out). A later run asks again and, taken, sends the entry.
#[test]
fn shr01_4_a_refused_create_keeps_a_vault_the_user_worked_in() {
    let net = Net::new();
    let mut a = member(&net, "e18s3-worked");
    begun(&mut a);
    edit(&a, "mine");
    let before = (a.file(), a.sh.clone());
    a.serve("POST", routes::GROUPS, Response::new(403, b""));
    refused_with(&a.run(), Message::Error);
    assert_eq!((a.file(), a.sh.clone()), before);
    let (path, away) = (a.sh.link.file.clone(), a.dir.0.join("away"));
    let x = member(&net, "e18s3-x");
    let e = create_k(a.sh.group, &x.id, x.keys(), a.vid(), 9);
    let e = sign(e, x.keys()).unwrap();
    let entries = path_of(&a.sh.group, 1);
    a.serve("GET", &entries, json_reply(&reply_of(&[&e], head_of(&e))));
    std::fs::rename(&path, &away).unwrap();
    refused_with(&a.run(), Message::Error);
    std::fs::rename(&away, &path).unwrap();
    assert!(a.key(1).is_some());
    a.g = Group::new(&a.c.base, a.sh.group);
    synced(&a.run());
    made_once(&mut a, 1);
    assert_eq!(a.titles(), ["mine"]);
}

/// SHR-01.4: the device store gives no `F_1`. Before the `create` went, the
/// run sends none and waits for the key (`MSG-GROUP-WAITING-KEY`, R3-10's
/// C47). After the server stored it and the reply was lost: whose `create`
/// the list shows cannot be told, so the file and the link stay. Once the key
/// is there again, making V goes on.
#[test]
fn shr01_4_a_key_the_device_store_does_not_give_takes_nothing_down() {
    let net = Net::new();
    let mut a = member(&net, "e18s3-nokey");
    begun(&mut a);
    let f1 = a.key(1).unwrap();
    a.keep.items.remove(&a.label(1)).unwrap();
    refused_with(&a.run(), Message::GroupWaitingKey);
    assert!(creates(&a).is_empty(), "a create was sent");
    a.keep.items.put(&a.label(1), &f1).unwrap();
    a.power.set(1);
    assert_eq!(a.run().status, Some(crate::sync::Status::Offline));
    a.power.set(usize::MAX);
    let before = (a.file(), a.sh.clone());
    a.keep.items.remove(&a.label(1)).unwrap();
    refused_with(&a.run(), Message::Error);
    assert_eq!((a.file(), a.sh.clone()), before);
    a.keep.items.put(&a.label(1), &f1).unwrap();
    synced(&a.run());
    made_once(&mut a, 1);
}

/// SYN-03.5 step 2 (a), SHR-01.13: a member's first version of V finds a
/// file at V's path that this Mac did not make: `MSG-SYNC-LOCAL-FILE`, the
/// file stays byte for byte and nothing is recorded; once it is gone the
/// next run takes V.
#[test]
fn shr01_13_a_first_version_is_written_over_no_file() {
    let net = Net::new();
    let mut ms = fam(&net, 1);
    let mut b = member(&net, "e18s3-first");
    let a = &mut ms[0];
    edit(a, "A's");
    add(a, &b, Role::Member, 1);
    synced(&a.run());
    join(&mut b);
    let before = b.sh.clone();
    std::fs::write(&b.sh.link.file, b"another file").unwrap();
    refused_with(&b.run(), Message::LocalFile);
    assert_eq!(b.file(), b"another file");
    assert_eq!(b.sh, before);
    std::fs::remove_file(&b.sh.link.file).unwrap();
    synced(&b.run());
    assert_eq!(b.titles(), ["A's"]);
    assert_eq!(b.sh.link.root, ms[0].sh.link.root);
}

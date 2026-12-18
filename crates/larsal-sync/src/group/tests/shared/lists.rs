//! SHR-02.9, SHR-02.10 and AT-L22 where no head holds a list to V (R3-2):
//! while this Mac makes V, and on a member's link with no version yet. A
//! list the server made alone is never taken, pins nothing, stops no group
//! for good and takes no key down; the next honest reply is taken.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// What a server alone can make under group `g`: a `create` by `by` with
/// keys the server drew, naming `v`, then an `add` of each of `who` with
/// keys it drew for them too. The entries, their state and the key that
/// signs them.
fn made_by_a_server(
    g: Id,
    v: Id,
    by: AccountId,
    who: &[AccountId],
) -> (Vec<Entry>, State, AccountKeys) {
    let theirs = AccountKeys::new().unwrap();
    let mut s = State::new(g);
    let mut out = vec![sign(create_k(g, &by, &theirs, v, 9), &theirs).unwrap()];
    s.accept(&out[0], &Family).unwrap();
    for (n, id) in who.iter().enumerate() {
        let drawn = AccountKeys::new().unwrap();
        let n = u8::try_from(n + 1).unwrap();
        let e = sign(add_k(&s, &by, id, &drawn, Role::Member, n), &theirs).unwrap();
        s.accept(&e, &Family).unwrap();
        out.push(e);
    }
    (out, s, theirs)
}

/// A reply of `entries` with `head`.
fn shown(entries: &[Entry], head: (u64, [u8; HASH])) -> Response {
    let all: Vec<&Entry> = entries.iter().collect();
    json_reply(&reply_of(&all, head))
}

/// The stranger X and C, whom A does not know, in a server's lists.
fn x() -> AccountId {
    AccountId::from_bytes([0x58; 16])
}

fn c() -> AccountId {
    AccountId::from_bytes([0x43; 16])
}

/// What the caller of a run writes and the next start of the app reads:
/// the groups file, then the state file.
fn written_and_read(m: &mut Mem) {
    let (gfile, sfile) = (m.dir.0.join("groups.json"), m.dir.0.join("state.json"));
    Groups {
        groups: vec![m.g.clone()],
        pins: m.pins.clone(),
    }
    .save(&gfile)
    .unwrap();
    m.state().save(&sfile).unwrap();
    let file = Groups::load(&gfile).unwrap();
    m.g = file.groups.into_iter().next().unwrap();
    m.pins = file.pins;
    m.sh = SyncState::load(&sfile).unwrap().shared.remove(0);
}

/// `a`'s copy of V's group is as `begun` left it: empty and in use, and
/// nothing is pinned.
fn untouched(a: &Mem) {
    assert_eq!((a.g.state.seq(), a.g.status), (0, Status::InUse));
    assert!(a.pins.0.is_empty(), "pinned: {:?}", a.pins.0.keys());
}

/// SHR-02.10, SHR-02.11 and AT-L22 (R3-2 (b), Checker 2's `c2r2_n1`): while
/// A makes V, the server answers the question for the group with a list it
/// made itself, with keys it drew for A and for B. The run takes it down as
/// a group that is not A's own (`Refused(409)`, R2-23) and keeps nothing of
/// that list: no pin, no entry. The caller drops the link and keeps the
/// pins; A makes a vault again with an honest server, and it is made.
#[test]
fn shr02_10_r3_2_a_list_while_making_pins_nothing() {
    let net = Net::new();
    let b = member(&net, "e18s3-n1-b");
    let mut a = member(&net, "e18s3-n1-a");
    begun(&mut a);
    let (list, s, _) = made_by_a_server(a.gid(), a.vid(), x(), &[a.id, b.id]);
    a.serve("GET", &path_of(&a.gid(), 1), shown(&list, s.head()));
    assert_eq!(a.try_run(), Err(Refused(409)));
    untouched(&a);
    let file = a.dir.0.join("groups.json");
    Groups {
        groups: Vec::new(),
        pins: a.pins.clone(),
    }
    .save(&file)
    .unwrap();
    a.pins = Groups::load(&file).unwrap().pins;
    begun(&mut a);
    for _ in 0..2 {
        synced(&a.run());
    }
    made_once(&mut a, 1);
}

/// The same while A is in a family already (Checker 2's `c2r2_n1a`): the
/// list of A's second vault names X and C, not A, so the second vault as
/// `begin` made it goes (`Refused(409)`); neither X nor C is pinned, the
/// pins are as the first family left them, and its next run is synced.
#[test]
fn shr02_10_r3_2_a_list_while_making_leaves_the_other_family_alone() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let a = &mut ms[0];
    synced(&a.run());
    let pins = a.pins.clone();
    let first = (
        a.g.clone(),
        a.sh.clone(),
        a.open.proven.lock().unwrap().take(),
    );
    a.sh.link.file = a.dir.0.join("second.larsalvault").display().to_string();
    begun(a);
    let (list, s, _) = made_by_a_server(a.gid(), a.vid(), x(), &[c()]);
    a.serve("GET", &path_of(&a.gid(), 1), shown(&list, s.head()));
    assert_eq!(a.try_run(), Err(Refused(409)));
    assert_eq!(a.g.state.seq(), 0);
    assert!(a.pins == pins, "pinned: {:?}", a.pins.0.keys());
    assert!(!Path::new(&a.sh.link.file).exists() && a.key(1).is_none());
    (a.g, a.sh) = (first.0, first.1);
    *a.open.proven.lock().unwrap() = first.2;
    synced(&a.run());
}

/// The same list names C, whom A does not know yet, with keys the server
/// drew (Checker 2's `c2r2_n1c`): the second vault goes (`Refused(409)`)
/// and C is not pinned. Later B, an Organizer of A's first family, adds the
/// real C to it on an honest server: A's Mac takes that `add`, and A's edit
/// goes up.
#[test]
fn shr02_10_r3_2_a_list_while_making_blocks_no_honest_family_later() {
    let net = Net::new();
    let real_c = member(&net, "e18s3-n1c-c");
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let b_id = b.id;
    append_m(a, &|s, me| role_u(s, me, b_id, Role::Organizer));
    synced(&a.run());
    synced(&b.run());
    let first = (
        a.g.clone(),
        a.sh.clone(),
        a.open.proven.lock().unwrap().take(),
    );
    a.sh.link.file = a.dir.0.join("second.larsalvault").display().to_string();
    begun(a);
    let (list, s, _) = made_by_a_server(a.gid(), a.vid(), x(), &[real_c.id]);
    a.serve("GET", &path_of(&a.gid(), 1), shown(&list, s.head()));
    assert_eq!(a.try_run(), Err(Refused(409)));
    assert!(!a.pins.0.contains_key(&real_c.id), "C is pinned");
    (a.g, a.sh) = (first.0, first.1);
    *a.open.proven.lock().unwrap() = first.2;
    add(b, &real_c, Role::Member, 9);
    synced(&b.run());
    edit(a, "A's edit");
    for _ in 0..2 {
        synced(&a.run());
    }
    assert_eq!((a.g.status, a.g.blocked.len()), (Status::InUse, 0));
    assert!(a.g.state.members.contains_key(&real_c.id));
    assert_eq!(a.c.get(&a.vid(), 0).unwrap().version, Some(2));
}

/// SHR-01.4's last line and AT-L22 (Checker 2's `c2r2_n1b`): A worked in
/// the new vault before the server took its `create`. The server answers
/// with a list it made itself, whole, or half and then away, or with a
/// fork; from then on it is honest. A's work stays (the file, `F_1`), the
/// caller's files hold nothing of that list, and making V goes on: each of
/// the next three runs is synced and A's entry is in version 1.
#[test]
fn shr01_4_r3_2_a_list_while_making_does_not_end_making_for_good() {
    let net = Net::new();
    for case in ["whole", "half", "fork"] {
        let mut a = member(&net, "e18s3-n1b");
        begun(&mut a);
        edit(&a, "mine");
        let g = a.gid();
        let (list, s, theirs) = made_by_a_server(g, a.vid(), x(), &[a.id, c()]);
        let (at1, at3) = (path_of(&g, 1), path_of(&g, 3));
        match case {
            "whole" => a.serve("GET", &at1, shown(&list, s.head())),
            "half" => {
                a.serve("GET", &at1, shown(&list[..2], s.head()));
                a.serve("GET", &at3, Response::new(503, b""));
            }
            _ => {
                let mut fork = list[2].clone();
                fork.prev = [9; HASH];
                let fork = sign(fork, &theirs).unwrap();
                a.serve("GET", &at1, shown(&list[..2], s.head()));
                a.serve(
                    "GET",
                    &at3,
                    shown(std::slice::from_ref(&fork), head_of(&fork)),
                );
            }
        }
        let r = a.run();
        let synced_now = matches!(r.status, Some(crate::sync::Status::Synced(_)));
        assert!(!synced_now, "{case}: {r:?}");
        assert!(a.queue.lock().unwrap().is_empty(), "{case}: not asked for");
        untouched(&a);
        assert!(a.key(1).is_some() && a.titles() == ["mine"], "{case}");
        written_and_read(&mut a);
        a.unlock();
        for _ in 0..3 {
            synced(&a.run());
        }
        made_once(&mut a, 1);
        assert_eq!(a.titles(), ["mine"], "{case}");
    }
}

/// SHR-02.9, AT-L20 and AT-L22 (R3-2 (c), Checker 2's `c2r2_n2`): a server
/// with no member key never makes `MSG-GROUP-FORK` and stops nothing for
/// good. B's copy of the group is lost (`Group::new`, as [`share::run`]
/// allows); V's link names head 3. The server sends a list it made itself,
/// then a "fork" of it. The run says the head is not there, keeps none of
/// it, and the next honest runs take the list and B's edit goes up.
#[test]
fn shr02_9_r3_2_a_server_alone_never_stops_a_group_for_good() {
    let net = Net::new();
    let mut ms = fam(&net, 2);
    let (a, b) = two(&mut ms);
    let (g, v) = (a.gid(), a.vid());
    next_epoch(a, None);
    edit(a, "A's");
    synced(&a.run());
    synced(&b.run());
    edit(b, "B's");
    assert_eq!((b.sh.head.0, b.sh.epoch), (3, 2));
    (b.g, b.pins) = (Group::new(&b.c.base, g), Pins::default());
    let (list, s, theirs) = made_by_a_server(g, v, a.id, &[b.id]);
    let mut fork = rotate_v(&s, &a.id, v, 2);
    fork.prev = [9; HASH];
    let fork = sign(fork, &theirs).unwrap();
    b.serve("GET", &path_of(&g, 1), shown(&list, (9, [7; HASH])));
    b.serve(
        "GET",
        &path_of(&g, 3),
        shown(std::slice::from_ref(&fork), head_of(&fork)),
    );
    let r = b.run();
    assert_eq!(r.status, Some(crate::sync::Status::Error), "{r:?}");
    assert!(!r.messages.contains(&Message::GroupFork), "{r:?}");
    assert_ne!(b.g.status, Status::Error);
    assert!((b.g.state.seq(), b.pins.0.len()) == (0, 0), "a list kept");
    for _ in 0..2 {
        synced(&b.run());
    }
    assert_eq!(b.g.status, Status::InUse);
    assert_eq!(a.c.get(&v, 0).unwrap().version, Some(3));
    synced(&a.run());
    assert_eq!(a.titles(), ["A's", "B's"]);
}

/// SHR-02.10, AT-L15, AT-L16 (R3-2 (a), Checker 2's `c2r2_n3` and
/// `c2r2_n3a`): B took the group and its link is in the state file; before
/// V's first version came, B's groups file is gone, so the run gets
/// `Group::new`. The server has a list of its own ready under A's id (its
/// own key for A, and for B either B's replayed consent or keys it drew),
/// a wrap of a key it drew and a vault of its own. B's run ends with
/// `MSG-GROUP-BAD-LIST` and asks nothing: no key of the server's, no file.
/// With the group `take_groups` gives, the next run is synced.
fn a_vault_of_the_servers_own(tag: &str, replayed: bool) {
    let net = Net::new();
    let mut ms = fam(&net, 1);
    let mut b = member(&net, tag);
    let a = &mut ms[0];
    add(a, &b, Role::Member, 1);
    synced(&a.run());
    join(&mut b);
    let (g, v) = (a.gid(), a.vid());
    let r = a.c.call(Method::Get, &path_of(&g, 1), &[], LIMIT).unwrap();
    let honest: Vec<Entry> = read_entries(&r.body)
        .unwrap()
        .entries
        .into_iter()
        .map(Result::unwrap)
        .collect();
    (b.g, b.pins) = (Group::new(&b.c.base, g), Pins::default());
    let theirs = AccountKeys::new().unwrap();
    let key = random::bytes(32).unwrap();
    let mut create = create_k(g, &a.id, &theirs, v, 1);
    create.keys = vec![KeyCheck {
        vault_id: v,
        check: wire::key_check(&g, &v, 1, &key).unwrap(),
    }];
    let mut s = State::new(g);
    let create = sign(create, &theirs).unwrap();
    s.accept(&create, &Family).unwrap();
    let mut add_b = if replayed {
        honest[1].clone()
    } else {
        add_k(
            &s,
            &a.id,
            &b.id,
            &AccountKeys::new().unwrap(),
            Role::Member,
            1,
        )
    };
    add_b.prev = s.head().1;
    let add_b = sign(add_b, &theirs).unwrap();
    let head = head_of(&add_b);
    let info = wire::wrap_info(&g, &v, 1, &b.id).unwrap();
    let wrap = wrap_record::make(
        b.keys().kem_public_key(),
        &info,
        key.expose(),
        *a.id.as_bytes(),
        theirs.identity_private_key(),
    )
    .unwrap();
    let mut book = larsal_core::settings::new_vault("Family", now_time(), 1).unwrap();
    add_titled(&mut book, "the server's");
    let body = share::seal(&mut book, &key).unwrap();
    let named = Named {
        group: g,
        epoch: 1,
        head,
    };
    b.serve("GET", &path_of(&g, 1), shown(&[create, add_b], head));
    let wraps = wire::wraps_reply(&[(v, 1, to_json(&wrap))]);
    b.serve("GET", &wraps_path(&g), json_reply(&wraps));
    let version = version_reply((&a.id, &theirs), &v, 1, &body, &named);
    b.serve("GET", &vpath(&v), version);
    let asked = b.proxy.requests().len();
    let r = b.run();
    assert_eq!(r.status, Some(crate::sync::Status::Error), "{r:?}");
    assert_eq!(r.messages, [Message::GroupBadList]);
    assert_eq!(b.proxy.requests().len(), asked, "a request went out");
    assert!(b.key(1).is_none() && !Path::new(&b.sh.link.file).exists());
    b.queue.lock().unwrap().clear();
    join(&mut b);
    synced(&b.run());
    assert!(b.titles().is_empty());
}

#[test]
fn shr02_10_r3_2_a_link_with_no_version_takes_no_list_of_the_servers_own() {
    a_vault_of_the_servers_own("e18s3-n3", true);
}

#[test]
fn shr02_10_r3_2_a_run_never_takes_a_list_with_other_keys_for_this_account() {
    a_vault_of_the_servers_own("e18s3-n3a", false);
}

/// A device store that gives no item for `label` at its first read.
struct Once<'a> {
    inner: &'a Noted,
    label: String,
    asked: AtomicUsize,
}

impl Keep for Once<'_> {
    fn put(&self, label: &str, secret: &SecretBytes) -> Result<(), AccountFail> {
        self.inner.put(label, secret)
    }

    fn get(&self, label: &str) -> Option<SecretBytes> {
        if label == self.label && self.asked.fetch_add(1, Ordering::SeqCst) == 0 {
            return None;
        }
        self.inner.get(label)
    }

    fn remove(&self, label: &str) -> Result<(), AccountFail> {
        self.inner.remove(label)
    }
}

/// SHR-01.4 (R3-2 (d), Checker 2's `c2r2_n4`): in a run while A makes V,
/// the device store gives no `F_1` at its first read and would give it at
/// a second. The server stored A's `create` and the reply was lost, or it
/// answers the question for the group with 403, the case where a run takes
/// down what `begin` made. Each time the run reads `F_1` once, ends with
/// `MSG-SYNC-ERROR` and takes nothing down: the file, `F_1`, the link and
/// the group stay; the run after it makes V.
#[test]
fn shr01_4_r3_2_one_missed_read_of_the_key_takes_nothing_down() {
    let net = Net::new();
    for lost in [true, false] {
        let mut a = member(&net, "e18s3-n4");
        begun(&mut a);
        if lost {
            a.power.set(1);
            assert_eq!(a.run().status, Some(crate::sync::Status::Offline));
            a.power.set(usize::MAX);
        } else {
            a.serve("GET", &path_of(&a.gid(), 1), Response::new(403, b""));
        }
        let before = (a.file(), a.sh.clone());
        let keep = Once {
            inner: &a.keep,
            label: a.label(1),
            asked: AtomicUsize::new(0),
        };
        let r = share::run(
            &mut a.c,
            &mut a.g,
            &mut a.pins,
            &mut a.sh,
            &keep,
            &*a.open,
            &*a.clock,
        );
        let asked = keep.asked.load(Ordering::SeqCst);
        drop(keep);
        let r = r.unwrap();
        assert_eq!(r.status, Some(crate::sync::Status::Error), "{lost}: {r:?}");
        assert_eq!(r.messages, [Message::Error], "{lost}");
        assert_eq!(asked, 1, "{lost}: F_1 was read {asked} times");
        assert!(
            (a.file(), a.sh.clone()) == before,
            "{lost}: something moved"
        );
        assert!(a.key(1).is_some(), "{lost}");
        untouched(&a);
        synced(&a.run());
        made_once(&mut a, 1);
    }
}

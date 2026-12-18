//! Checker 2 of E18-S2 round 2 (the server as an attacker), its cases the
//! m42 lead rows adopt into the candidate under the Checker's names
//! (E18-S3): row 13 (a) a 412 then a refused reply, (g) a head at the last
//! entry with another hash, (h) a 201 without its ETag, as they are; and
//! two of its findings turned into proof of their fixes: (j) a group list
//! naming one id twice, (f) the groups file's 4 MiB limit.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use larsal_model::json;

/// The requests `m` sent for group `g` with `method`.
fn sent(m: &Mac, g: &Id, method: &str) -> usize {
    let p = format!("{}/{g}", routes::GROUPS);
    m.proxy
        .requests()
        .iter()
        .filter(|r| r.method == method && r.path.starts_with(&p))
        .count()
}

/// R2-2 through the retry of SHR-02.7: the server answers A's append with
/// 412, then serves a reply A's Mac refuses: a rollback (Refused), and
/// later a changed `prev` signed by A (a fork: Error). The next try is
/// gated each time: `Fail::Key`, one POST and one GET in all, A's state
/// unchanged and the server's head where it was.
#[test]
fn c2_r2_2_a_412_then_a_refused_reply_ends_the_append() {
    let net = Net::new();
    let (mut a, _b, _c, mut ga) = family(&net);
    let g = ga.state.group_id;
    let rotate = |s: &State, me: &AccountId| Some(rotate_u(s, me, 4));
    let h2 = (2, ga.state.hash_at(2).unwrap());
    a.serve("POST", &append_path(&g), 412, b"{}");
    a.serve("GET", &path_of(&g, 4), 200, &reply_of(&[], h2));
    let (posts, gets) = (sent(&a, &g, "POST"), sent(&a, &g, "GET"));
    assert_eq!(a.c.append(&mut ga, &mut a.pins, &rotate), Err(Fail::Key));
    let asked = (sent(&a, &g, "POST") - posts, sent(&a, &g, "GET") - gets);
    assert_eq!(asked, (1, 1), "rollback: one POST, one GET");
    assert_eq!((ga.status, ga.state.seq()), (Status::Refused, 3));
    assert_eq!(server_head(&mut a, &g).0, 3);
    assert_eq!(a.c.update(&mut ga, &mut a.pins).unwrap(), Updated::Done);
    assert_eq!(ga.status, Status::InUse);
    let mut e = rotate_u(&ga.state, &a.id, 5);
    e.prev[0] ^= 1;
    let e = signed(e, &a);
    a.serve("POST", &append_path(&g), 412, b"{}");
    a.serve("GET", &path_of(&g, 4), 200, &reply_of(&[&e], head_of(&e)));
    let (posts, gets) = (sent(&a, &g, "POST"), sent(&a, &g, "GET"));
    assert_eq!(a.c.append(&mut ga, &mut a.pins, &rotate), Err(Fail::Key));
    let asked = (sent(&a, &g, "POST") - posts, sent(&a, &g, "GET") - gets);
    assert_eq!(asked, (1, 1), "fork: one POST, one GET");
    assert_eq!((ga.status, ga.state.seq()), (Status::Error, 3));
    assert_eq!(server_head(&mut a, &g).0, 3);
}

/// SHR-02.9 item 3, the case T27 does not reach: a reply whose `head`
/// names the `seq` of its last entry with another hash than that entry's.
/// A's own valid entry 4 (never sent), served with head (4, another hash):
/// `MSG-GROUP-BAD-LIST` for entry 4, A's state and status unchanged; the
/// same entry with its own hash as the head passes.
#[test]
fn c2_shr02_9_a_head_at_the_last_entry_with_another_hash_is_a_bad_list() {
    let net = Net::new();
    let (mut a, _b, _c, mut ga) = family(&net);
    let g = ga.state.group_id;
    let e = signed(rotate_u(&ga.state, &a.id, 4), &a);
    a.serve(
        "GET",
        &path_of(&g, 4),
        200,
        &reply_of(&[&e], (4, [9; HASH])),
    );
    let r = refused(a.c.update(&mut ga, &mut a.pins));
    assert_eq!(
        (r.message, r.seq, r.step),
        (GroupMessage::BadList, Some(4), None)
    );
    assert_eq!((ga.state.seq(), ga.status), (3, Status::Refused));
    let passed = check_reply(&ga.state, &a.pins, &reply_of(&[&e], head_of(&e))).unwrap();
    assert_eq!((passed.state.seq(), passed.reached), (4, true));
}

/// SHR-02.8 (`ETag: "<seq>"` on a 201): the server answers A's append
/// with 201 and `{"seq":4}` but no `ETag`. A's Mac takes nothing:
/// `Fail::Protocol`, its state at entry 3 and the server's head at 3.
#[test]
fn c2_shr02_8_a_201_without_its_etag_is_not_taken() {
    let net = Net::new();
    let (mut a, _b, _c, mut ga) = family(&net);
    let g = ga.state.group_id;
    a.serve("POST", &append_path(&g), 201, b"{\"seq\":4}");
    let rotate = |s: &State, me: &AccountId| Some(rotate_u(s, me, 4));
    assert_eq!(
        a.c.append(&mut ga, &mut a.pins, &rotate),
        Err(Fail::Protocol)
    );
    assert_eq!((ga.state.seq(), ga.status), (3, Status::InUse));
    assert_eq!(server_head(&mut a, &g).0, 3);
}

/// m42 lead row 13 (j) (SHR-02.8): `GET /v1/groups` that names one group
/// twice is refused whole: B's Mac takes no group from it
/// (`Fail::Protocol`), where it took two copies before (Checker 2's
/// `c2_a_group_listed_twice_is_taken_twice`). The same list naming it once
/// is taken.
#[test]
fn c2_a_group_listed_twice_is_refused_whole() {
    let net = Net::new();
    let (_a, mut b, _c, ga) = family(&net);
    let item = GroupItem {
        id: ga.state.group_id,
        kind: Kind::Family,
        seq: 3,
    };
    b.serve("GET", routes::GROUPS, 200, &group_list(&[item, item]));
    let got = b.c.take_groups(&[], &mut b.pins).map(|(t, n)| (t.len(), n));
    assert_eq!(got, Err(Fail::Protocol));
    b.serve("GET", routes::GROUPS, 200, &group_list(&[item]));
    let (taken, not_taken) = b.c.take_groups(&[], &mut b.pins).unwrap();
    assert_eq!((taken.len(), not_taken), (1, 0));
    assert_eq!(taken[0].state.seq(), 3);
}

/// m42 lead row 13 (l) (SHR-02.8's <G>, D-SHR02-3 (a)): a group list naming
/// more than four groups is refused whole before any is read
/// (`Fail::Protocol`); four are read.
#[test]
fn c2_a_group_list_over_four_groups_is_refused_whole() {
    let net = Net::new();
    let (_a, mut b, _c, ga) = family(&net);
    let item = |n: u8| GroupItem {
        id: if n == 0 {
            ga.state.group_id
        } else {
            Id::from_bytes([n; 16])
        },
        kind: Kind::Family,
        seq: 3,
    };
    let five: Vec<GroupItem> = (0..5).map(item).collect();
    b.serve("GET", routes::GROUPS, 200, &group_list(&five));
    assert_eq!(b.c.groups(), Err(Fail::Protocol));
    b.serve("GET", routes::GROUPS, 200, &group_list(&five[..4]));
    assert_eq!(b.c.groups().unwrap(), five[..4]);
}

/// m42 lead row 13 (f) (SHR-02.14; F-C2-2 fixed): `Groups::save` checks the
/// 4 MiB limit before it writes, as `Groups::load` does when it reads: a
/// state whose file would pass it is not written (the save fails as a
/// failed write does, `FileTooLarge`), the old file stays as it was and
/// still loads, and a later save within the limit is written. Checker 2's
/// `c2_f2_a_groups_file_over_4_mib_is_written_then_every_save_fails`, now
/// the proof of the fix.
#[test]
fn c2_f2_a_groups_file_over_4_mib_is_never_written() {
    let (people, s) = local_family();
    let dir = scratch("c2-f2");
    let path = dir.0.join("state").join("groups.json");
    let file = groups_file(&people, s);
    file.save(&path).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let mut big = file.clone();
    for n in 0..95_000u32 {
        let mut h = [0u8; HASH];
        h[..4].copy_from_slice(&n.to_be_bytes());
        big.groups[0].state.hashes.push(h);
    }
    assert!(json::to_string(&big.to_json()).len() > 4 << 20);
    let e = big.save(&path).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::FileTooLarge);
    assert_eq!(std::fs::read(&path).unwrap(), bytes, "unchanged");
    assert_eq!(Groups::load(&path).unwrap(), file);
    let mut higher = file.clone();
    higher.groups[0].state.hashes.push([7; HASH]);
    higher.save(&path).unwrap();
    assert_eq!(Groups::load(&path).unwrap(), higher);
}

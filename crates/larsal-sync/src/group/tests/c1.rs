//! Checker 1 of E18-S2 round 1: the cases the Checker plants itself
//! through test servers it controls (the honest server in process, and
//! each Mac's proxy as a hostile server). Taken into the candidate in round
//! 2 as they are, under the Checker's names (R2-1, R2-2, R2-3, R2-5).
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use larsal_model::json::{self, Value};

fn hx(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The POSTs `m` sent for group `g`.
fn posts(m: &Mac, g: &Id) -> usize {
    let p = format!("{}/{g}", routes::GROUPS);
    m.proxy
        .requests()
        .iter()
        .filter(|r| r.method == "POST" && r.path.starts_with(&p))
        .count()
}

/// `e`'s record, compact, grown to exactly `n` bytes by an unknown field.
fn sized(e: &Entry, n: usize) -> Vec<u8> {
    let mut v = e.to_value();
    let put = |v: &mut Value, s: String| {
        if let Value::Object(m) = v {
            m.insert("pad".into(), Value::String(s));
        }
    };
    put(&mut v, String::new());
    let base = json::to_string(&v).len();
    assert!(base <= n, "{base} > {n}");
    put(&mut v, "x".repeat(n - base));
    let out = json::to_string(&v).into_bytes();
    assert_eq!(out.len(), n);
    out
}

fn body_of(record: &[u8]) -> Vec<u8> {
    let mut b = b"{\"entry\":".to_vec();
    b.extend_from_slice(record);
    b.push(b'}');
    b
}

/// C1-T02: an add signed by a Member (as Member and as Organizer), sent by
/// the Member and relayed by an Organizer's session: 403 each, nothing
/// stored; a client served it refuses it at step 6 and changes nothing.
#[test]
fn c1_t02_an_add_signed_by_a_member() {
    let net = Net::new();
    let (mut a, mut b, _c, mut ga) = family(&net);
    let gb = joined(&mut b);
    let d = mac(&net);
    let g = ga.state.group_id;
    for (n, role) in [(9u8, Role::Member), (10, Role::Organizer)] {
        let e = signed(add_u(&gb.state, &b.id, &d, role, n), &b);
        assert_eq!(post(&mut b, &g, &e, Some("\"3\"")).status, 403);
        assert_eq!(post(&mut a, &g, &e, Some("\"3\"")).status, 403);
        assert_eq!(server_head(&mut a, &g).0, 3, "nothing stored");
        let (before, pins) = (ga.clone(), a.pins.clone());
        a.serve("GET", &path_of(&g, 4), 200, &reply_of(&[&e], head_of(&e)));
        let r = refused(a.c.update(&mut ga, &mut a.pins));
        assert_eq!(
            (r.message, r.seq, r.step),
            (GroupMessage::BadList, Some(4), Some(Step(6)))
        );
        assert_eq!((&ga.state, &a.pins), (&before.state, &pins));
        assert_eq!(a.c.update(&mut ga, &mut a.pins).unwrap(), Updated::Done);
        assert_eq!(ga.status, Status::InUse);
    }
}

/// C1-T03: a gap. Seq 5 on head 3 (server 400, client step 2); and a
/// reply of a valid entry 4 and a seq-6 entry: refused as a whole, so even
/// entry 4 is not taken.
#[test]
fn c1_t03_a_gap() {
    let net = Net::new();
    let (mut a, mut b, _c, ga) = family(&net);
    let mut gb = joined(&mut b);
    let g = ga.state.group_id;
    let mut e5 = rotate_u(&ga.state, &a.id, 2);
    e5.seq = 5;
    let e5 = signed(e5, &a);
    assert_eq!(post(&mut a, &g, &e5, Some("\"3\"")).status, 400);
    assert_eq!(post(&mut a, &g, &e5, Some("\"4\"")).status, 412);
    assert_eq!(server_head(&mut a, &g).0, 3);
    b.serve("GET", &path_of(&g, 4), 200, &reply_of(&[&e5], head_of(&e5)));
    let r = refused(b.c.update(&mut gb, &mut b.pins));
    assert_eq!((r.message, r.step), (GroupMessage::BadList, Some(Step(2))));
    let e4 = signed(rotate_u(&ga.state, &a.id, 2), &a);
    let mut after4 = ga.state.clone();
    after4.accept(&e4, &Family).unwrap();
    let mut gap = rotate_u(&after4, &a.id, 3);
    gap.seq = 6;
    let gap = signed(gap, &a);
    let before = gb.state.clone();
    b.serve(
        "GET",
        &path_of(&g, 4),
        200,
        &reply_of(&[&e4, &gap], head_of(&gap)),
    );
    let r = refused(b.c.update(&mut gb, &mut b.pins));
    assert_eq!(r.message, GroupMessage::BadList);
    assert_eq!(gb.state, before, "entry 4 of a refused reply is not taken");
    // Seq 6 on head 4 (one more than the head + 1).
    let mut skip = rotate_u(&after4, &a.id, 3);
    skip.seq = 7;
    let skip = signed(skip, &a);
    b.serve(
        "GET",
        &path_of(&g, 4),
        200,
        &reply_of(&[&e4, &skip], head_of(&skip)),
    );
    let r = refused(b.c.update(&mut gb, &mut b.pins));
    assert_eq!(
        (r.message, r.seq, r.step),
        (GroupMessage::BadList, Some(7), Some(Step(2)))
    );
}

/// C1-T04: a changed prev, signed by A: server 400; B's client and A's own
/// client call it a fork; then A's Mac sends no entry but its leave: an
/// append of a rotate is refused before any request.
#[test]
fn c1_t04_a_changed_prev() {
    let net = Net::new();
    let (mut a, mut b, _c, mut ga) = family(&net);
    let mut gb = joined(&mut b);
    let g = ga.state.group_id;
    for byte in [0usize, 31] {
        let mut e = rotate_u(&ga.state, &a.id, 2);
        e.prev[byte] ^= 0x80;
        let e = signed(e, &a);
        assert_eq!(post(&mut a, &g, &e, Some("\"3\"")).status, 400);
    }
    let mut e = rotate_u(&ga.state, &a.id, 2);
    e.prev[17] ^= 1;
    let e = signed(e, &a);
    assert_eq!(server_head(&mut a, &g).0, 3);
    b.serve("GET", &path_of(&g, 4), 200, &reply_of(&[&e], head_of(&e)));
    let r = refused(b.c.update(&mut gb, &mut b.pins));
    assert_eq!((r.message, r.seq), (GroupMessage::Fork, Some(4)));
    assert_eq!(gb.status, Status::Error);
    a.serve("GET", &path_of(&g, 4), 200, &reply_of(&[&e], head_of(&e)));
    let r = refused(a.c.update(&mut ga, &mut a.pins));
    assert_eq!(r.message, GroupMessage::Fork);
    let sent = posts(&a, &g);
    let asked = a.asked(&g);
    let tried =
        a.c.append(&mut ga, &mut a.pins, &|s, me| Some(rotate_u(s, me, 5)));
    assert_eq!(tried, Err(Fail::Key));
    assert_eq!((posts(&a, &g), a.asked(&g)), (sent, asked), "nothing sent");
}

/// C1-T05: an older list. B at seq 6: head 4 with no entry, the honest
/// entries 1 to 4 with head 4, and entry 5 again with head 5: each a
/// rollback, B unchanged and no upload; an honest reply puts G1 in use.
#[test]
fn c1_t05_an_older_list() {
    let net = Net::new();
    let (mut a, mut b, _c, mut ga) = family(&net);
    for n in 2..5 {
        append_u(&mut a, &mut ga, &|s, me| rotate_u(s, me, n));
    }
    let g = ga.state.group_id;
    let all = read_from(&mut a, &g, 1);
    let mut gb = joined(&mut b);
    assert_eq!(gb.state.seq(), 6);
    let before = (gb.state.clone(), b.pins.clone());
    let first4: Vec<&Entry> = all[..4].iter().collect();
    for body in [
        entries_reply(&[], (4, gb.state.hash_at(4).unwrap())),
        reply_of(&first4, head_of(&all[3])),
        reply_of(&[&all[4]], head_of(&all[4])),
    ] {
        b.serve("GET", &path_of(&g, 7), 200, &body);
        let r = refused(b.c.update(&mut gb, &mut b.pins));
        assert_eq!(r.message, GroupMessage::Rollback);
        assert_eq!((&gb.state, &b.pins), (&before.0, &before.1));
        for act in [Act::Upload, Act::Wrap, Act::Sign(Action::Leave, Some(b.id))] {
            assert!(!gb.may(&b.id, act), "{act:?}");
        }
    }
    assert_eq!(b.c.update(&mut gb, &mut b.pins).unwrap(), Updated::Done);
    assert_eq!(gb.status, Status::InUse);
}

/// C1-T06 and the sibling: B on A's entry 5; C's entry 5 alone is a
/// sibling (bad list, G1 stays in use after the next honest reply); C's
/// entry 6 alone, with C's 5 before it, or behind a head that does not fit,
/// is a fork; after it B asks nothing more.
#[test]
fn c1_t06_a_fork_seen_by_one_client_and_a_sibling() {
    let net = Net::new();
    let (_a, mut b, _c, ga, [a5, c5, c6]) = two_branches(&net);
    let g = ga.state.group_id;
    let mut gb = joined(&mut b);
    b.serve("GET", &path_of(&g, 5), 200, &reply_of(&[&a5], head_of(&a5)));
    assert_eq!(b.c.update(&mut gb, &mut b.pins).unwrap(), Updated::Done);
    let at5 = (gb.clone(), b.pins.clone());
    // The sibling.
    b.serve("GET", &path_of(&g, 6), 200, &reply_of(&[&c5], head_of(&c5)));
    let r = refused(b.c.update(&mut gb, &mut b.pins));
    assert_eq!(r.message, GroupMessage::BadList);
    assert_eq!((gb.status, &gb.state), (Status::Refused, &at5.0.state));
    b.serve(
        "GET",
        &path_of(&g, 6),
        200,
        &entries_reply(&[], head_of(&a5)),
    );
    assert_eq!(b.c.update(&mut gb, &mut b.pins).unwrap(), Updated::Done);
    assert_eq!(gb.status, Status::InUse);
    // The fork, three ways.
    for (reply, head) in [
        (vec![&c6], head_of(&c6)),
        (vec![&c5, &c6], head_of(&c6)),
        (vec![&c6], (9, [1; HASH])),
    ] {
        let (mut gb, mut pins) = at5.clone();
        b.serve("GET", &path_of(&g, 6), 200, &reply_of(&reply, head));
        let r = refused(b.c.update(&mut gb, &mut pins));
        assert_eq!((r.message, r.seq), (GroupMessage::Fork, Some(6)));
        assert_eq!((gb.status, &gb.state), (Status::Error, &at5.0.state));
        let asked = b.asked(&g);
        assert_eq!(b.c.update(&mut gb, &mut pins).unwrap(), Updated::Done);
        assert_eq!(b.asked(&g), asked, "no further request for G1");
        for act in [Act::Open, Act::Upload, Act::Wrap] {
            assert!(!gb.may(&b.id, act));
        }
    }
}

/// C1-T07: two entries on one head, sent at the same moment from two
/// threads by A and C (both Organizers): exactly one 201 and one 412, five
/// times; the server's head is the winner's; the loser, served to a Mac
/// that took the winner, is a sibling (bad list), never a fork.
#[test]
fn c1_t07_two_entries_on_one_head() {
    let net = Net::new();
    let (mut a, mut b, mut c, mut ga) = family(&net);
    let c_id = c.id;
    append_u(&mut a, &mut ga, &|s, me| {
        role_u(s, me, c_id, Role::Organizer)
    });
    let g = ga.state.group_id;
    let mut gb = joined(&mut b);
    for round in 0..5u8 {
        net.later();
        assert_eq!(a.c.update(&mut ga, &mut a.pins).unwrap(), Updated::Done);
        let s = ga.state.clone();
        let tag = routes::etag(s.seq());
        let ea = signed(rotate_u(&s, &a.id, 100 + round), &a);
        let ec = signed(rotate_u(&s, &c.id, 150 + round), &c);
        let (ra, rc) = std::thread::scope(|scope| {
            let ta = scope.spawn(|| post(&mut a, &g, &ea, Some(&tag)).status);
            let tc = scope.spawn(|| post(&mut c, &g, &ec, Some(&tag)).status);
            (ta.join().unwrap(), tc.join().unwrap())
        });
        let mut got = [ra, rc];
        got.sort_unstable();
        assert_eq!(got, [201, 412], "round {round}");
        let (won, lost) = if ra == 201 { (&ea, &ec) } else { (&ec, &ea) };
        assert_eq!(server_head(&mut a, &g), head_of(won), "round {round}");
        assert_eq!(b.c.update(&mut gb, &mut b.pins).unwrap(), Updated::Done);
        assert_eq!(gb.state.head(), head_of(won));
        b.serve(
            "GET",
            &path_of(&g, gb.state.seq() + 1),
            200,
            &reply_of(&[lost], head_of(lost)),
        );
        let r = refused(b.c.update(&mut gb, &mut b.pins));
        assert_eq!(r.message, GroupMessage::BadList, "round {round}: a sibling");
        assert_eq!(b.c.update(&mut gb, &mut b.pins).unwrap(), Updated::Done);
        assert_eq!(gb.status, Status::InUse);
    }
}

/// C1-T08 (BW08, BW09): a hostile server with every row but no member
/// key tries eight entries on B's head 3; each is refused, and neither B
/// nor a new Mac of B's account that reads a forged list from seq 1 gains
/// a member or a role.
#[test]
fn c1_t08_a_server_with_every_row_but_no_member_key() {
    let net = Net::new();
    let (mut a, mut b, c, ga) = family(&net);
    let g = ga.state.group_id;
    let mut gb = joined(&mut b);
    let x = mac(&net);
    let d = mac(&net);
    let s3 = gb.state.clone();
    let own = signed(add_u(&s3, &x.id, &d, Role::Organizer, 7), &x);
    let mut as_a = add_u(&s3, &a.id, &d, Role::Organizer, 7);
    as_a.signature = vec![0; pq::SIGNATURE];
    let as_a = signed(as_a, &x);
    let mut g2 =
        a.c.create_group(Id::from_bytes([0x71; 16]), [2; HASH])
            .unwrap()
            .unwrap();
    append_u(&mut a, &mut g2, &|s, me| add_u(s, me, &d, Role::Member, 1));
    let copied = read_from(&mut a, &g2.state.group_id, 2).remove(0);
    let mut replayed = read_from(&mut a, &g, 2).remove(0);
    (replayed.seq, replayed.prev) = (4, s3.hash_at(3).unwrap());
    let role = signed(role_u(&s3, &a.id, b.id, Role::Organizer), &x);
    let mut recreate = create_k(g, &x.id, x.keys(), V, 1);
    (recreate.seq, recreate.prev) = (4, s3.hash_at(3).unwrap());
    let recreate = signed(recreate, &x);
    let mut old_c = rotate_u(&s3, &c.id, 4);
    old_c.signature = vec![0; pq::SIGNATURE];
    let old_c = signed(old_c, &x);
    let mut keyless = rotate_u(&s3, &a.id, 4);
    keyless.signature = vec![0; pq::SIGNATURE];
    for (name, e) in [
        ("own key", &own),
        ("A's id, server's key", &as_a),
        ("copied from G2", &copied),
        ("A's add B replayed", &replayed),
        ("A's role entry, server's key", &role),
        ("a second create", &recreate),
        ("C's id, server's key", &old_c),
        ("no signature", &keyless),
    ] {
        let before = (gb.clone(), b.pins.clone());
        b.serve(
            "GET",
            &path_of(&g, 4),
            200,
            &reply_of(&[e], (4, e.hash().unwrap())),
        );
        let r = refused(b.c.update(&mut gb, &mut b.pins));
        assert_eq!(r.message, GroupMessage::BadList, "{name}");
        assert_eq!((&gb.state, &b.pins), (&before.0.state, &before.1), "{name}");
        // The honest server refuses it too, and stores nothing.
        let st = post(&mut a, &g, e, Some("\"3\"")).status;
        assert!(st == 400 || st == 403, "{name}: {st}");
    }
    assert_eq!(server_head(&mut a, &g).0, 3);
    // A forged list from seq 1: X's create of G1's id and X's add of B with
    // B's real keys (no consent of B's can be made): a new Mac of B's
    // account does not take it, and B's pins gain nothing.
    let mut s = State::new(g);
    let fc = signed(create_k(g, &x.id, x.keys(), V, 1), &x);
    s.accept(&fc, &Family).unwrap();
    let mut fb = add_u(&s, &x.id, &b, Role::Organizer, 1);
    let inv = fb.invite_id.unwrap();
    fb.consent = consent(x.keys(), &b.id, &g, &inv, Role::Organizer, &x.id).unwrap();
    let fb = signed(fb, &x);
    let mut fresh = Group::new(&gb.server, g);
    let pins = b.pins.clone();
    b.serve(
        "GET",
        &path_of(&g, 1),
        200,
        &reply_of(&[&fc, &fb], head_of(&fb)),
    );
    let r = refused(b.c.update(&mut fresh, &mut b.pins));
    assert_eq!((r.seq, r.step), (Some(2), Some(Step(5))));
    assert_eq!((fresh.state.seq(), &b.pins), (0, &pins));
    let roles: Vec<(AccountId, Role)> =
        gb.state.members.iter().map(|(i, m)| (*i, m.role)).collect();
    let mut want = vec![
        (a.id, Role::Organizer),
        (b.id, Role::Member),
        (c.id, Role::Member),
    ];
    want.sort();
    assert_eq!(roles, want);
}

/// C1-T09 (BW08): two injected groups. G9a: a `create` that names A's
/// account as its signer and member, with keys the server made (it
/// verifies with its own key); G9b: X's create and X's add of A with A's
/// real keys and a consent made with a key that is not A's. Neither A nor
/// a new Mac of A's takes either; the line counts two; no pin, no write.
#[test]
fn c1_t09_injected_groups() {
    let net = Net::new();
    let mut a = mac(&net);
    let x = mac(&net);
    let fake = AccountKeys::new().unwrap();
    let (g9a, g9b) = (Id::from_bytes([0x9a; 16]), Id::from_bytes([0x9b; 16]));
    let ca = sign(
        create_k(g9a, &a.id, &fake, Id::from_bytes([0x8a; 16]), 1),
        &fake,
    )
    .unwrap();
    let mut sb = State::new(g9b);
    let cb = signed(
        create_k(g9b, &x.id, x.keys(), Id::from_bytes([0x8b; 16]), 1),
        &x,
    );
    sb.accept(&cb, &Family).unwrap();
    let mut ab = add_u(&sb, &x.id, &a, Role::Member, 2);
    let inv = ab.invite_id.unwrap();
    ab.consent = consent(&fake, &a.id, &g9b, &inv, Role::Member, &x.id).unwrap();
    let ab = signed(ab, &x);
    let items = [
        GroupItem {
            id: g9a,
            kind: Kind::Family,
            seq: 1,
        },
        GroupItem {
            id: g9b,
            kind: Kind::Family,
            seq: 2,
        },
    ];
    net.later();
    let mut n = client(&net);
    approve(
        &mut a.c,
        &mut n.c,
        DeviceKey::test_seam().unwrap(),
        &*TestClock::at(0),
        &password(),
        &n.keep,
    )
    .unwrap();
    n.id = a.id;
    for m in [&mut a, &mut n] {
        m.serve("GET", routes::GROUPS, 200, &group_list(&items));
        m.serve(
            "GET",
            &path_of(&g9a, 1),
            200,
            &reply_of(&[&ca], head_of(&ca)),
        );
        m.serve(
            "GET",
            &path_of(&g9b, 1),
            200,
            &reply_of(&[&cb, &ab], head_of(&ab)),
        );
        let (taken, not_taken) = m.c.take_groups(&[], &mut m.pins).unwrap();
        assert!(taken.is_empty());
        assert_eq!(not_taken_line(not_taken), "groups not taken: 2");
        assert!(m.pins.0.is_empty());
        for g in [g9a, g9b] {
            assert_eq!(posts(m, &g), 0);
        }
    }
}

/// C1-T09b: the same G9a check on its own: the list verifies, and lists
/// A's account id with a key that is not A's, so `takes` is false.
#[test]
fn c1_t09b_a_create_in_my_name_with_another_key() {
    let a_id = AccountId::from_bytes([0xa1; 16]);
    let mine = AccountKeys::new().unwrap();
    let fake = AccountKeys::new().unwrap();
    let g = Id::from_bytes([0x9a; 16]);
    let e = sign(create_k(g, &a_id, &fake, V, 1), &fake).unwrap();
    let mut grp = Group::new("https://127.0.0.1:9", g);
    grp.state.accept(&e, &Family).unwrap();
    assert!(grp.state.members.contains_key(&a_id));
    assert!(!grp.takes(&a_id, mine.identity_public_key()));
    assert!(grp.takes(&a_id, fake.identity_public_key()));
}

/// C1-TEAM: a team create, by an Owner and by an Organizer: 403, no group
/// kept or listed; a client served a team list refuses it with
/// MSG-GROUP-NO-TEAMS at step 6 and does not take it.
#[test]
fn c1_team_create() {
    let net = Net::new();
    let mut a = mac(&net);
    let g = Id::from_bytes([0x7e; 16]);
    let mut made = Vec::new();
    for (role, vault) in [(Role::Owner, 0x7a), (Role::Organizer, 0x7b)] {
        let mut e = create_k(g, &a.id, a.keys(), Id::from_bytes([vault; 16]), 1);
        e.kind = Some(Kind::Team);
        e.role = Some(role);
        let e = signed(e, &a);
        assert_eq!(create_raw(&mut a, &e).status, 403, "{role:?}");
        made.push(e);
    }
    assert!(a.c.groups().unwrap().is_empty());
    assert_eq!(get(&mut a, &path_of(&g, 1)).status, 404);
    for e in &made {
        let mut grp = Group::new("x", g);
        let mut pins = Pins::default();
        a.serve("GET", &path_of(&g, 1), 200, &reply_of(&[e], head_of(e)));
        let r = refused(a.c.update(&mut grp, &mut pins));
        assert_eq!((r.message, r.step), (GroupMessage::NoTeams, Some(Step(6))));
    }
    a.serve(
        "GET",
        routes::GROUPS,
        200,
        &group_list(&[GroupItem {
            id: g,
            kind: Kind::Team,
            seq: 1,
        }]),
    );
    a.serve(
        "GET",
        &path_of(&g, 1),
        200,
        &reply_of(&[&made[0]], head_of(&made[0])),
    );
    let (taken, not_taken) = a.c.take_groups(&[], &mut a.pins).unwrap();
    assert_eq!((taken.len(), not_taken), (0, 1));
}

/// C1-T26: an add with made-up keys for an existing account (both keys; the
/// real identity key and a made-up receiving key bound by E's own key; an
/// account with no stored keys): 403 each, nothing stored; then E's real
/// keys: 201.
#[test]
fn c1_t26_made_up_keys() {
    let net = Net::new();
    let (mut a, _b, _c, ga) = family(&net);
    let e_mac = mac(&net);
    let g = ga.state.group_id;
    let s = ga.state.clone();
    let fake = AccountKeys::new().unwrap();
    let both = signed(add_k(&s, &a.id, &e_mac.id, &fake, Role::Member, 9), &a);
    let mut kem = add_u(&s, &a.id, &e_mac, Role::Member, 9);
    kem.kem_key = fake.kem_public_key().to_vec();
    let binding =
        larsal_crypto::sign::field_list(&[b"sync-kem-key-v1", e_mac.id.as_bytes(), &kem.kem_key])
            .unwrap();
    kem.kem_signature = pq::composite_sign(e_mac.keys().identity_private_key(), &binding).unwrap();
    let kem = signed(kem, &a);
    s.clone().accept(&kem, &Family).unwrap();
    net.later();
    let mut nk = client(&net);
    let made = nk.c.sign_up(DeviceKey::test_seam().unwrap()).unwrap();
    let none = signed(
        add_k(&s, &a.id, &made.account_id, &fake, Role::Member, 9),
        &a,
    );
    for (name, e) in [
        ("both", &both),
        ("receiving key", &kem),
        ("no keys stored", &none),
    ] {
        assert_eq!(post(&mut a, &g, e, Some("\"3\"")).status, 403, "{name}");
    }
    assert_eq!(server_head(&mut a, &g).0, 3);
    let real = signed(add_u(&s, &a.id, &e_mac, Role::Member, 9), &a);
    assert_eq!(post(&mut a, &g, &real, Some("\"3\"")).status, 201);
}

/// C1-T20: a former member's reads. C removed at 4, then 5 and 6: C reads
/// 1 to 4 with head (4, h4); `entries/4` gives entry 4; `entries/5` 403; a
/// POST 403; the group list is empty. A never-member gets 404. After A adds
/// C again, C reads the whole list.
#[test]
fn c1_t20_a_former_members_reads() {
    let net = Net::new();
    let (mut a, _b, mut c, mut ga) = family(&net);
    let c_id = c.id;
    append_u(&mut a, &mut ga, &|s, me| remove_u(s, me, c_id, 2));
    let h4 = ga.state.hash_at(4).unwrap();
    for n in 3..5 {
        append_u(&mut a, &mut ga, &|s, me| rotate_u(s, me, n));
    }
    let g = ga.state.group_id;
    let r = read_entries(&get(&mut c, &path_of(&g, 1)).body).unwrap();
    let seqs: Vec<u64> = r.entries.iter().map(|e| e.as_ref().unwrap().seq).collect();
    assert_eq!((seqs, r.head), (vec![1, 2, 3, 4], (4, h4)));
    let r = read_entries(&get(&mut c, &path_of(&g, 4)).body).unwrap();
    assert_eq!((r.entries.len(), r.head), (1, (4, h4)));
    assert_eq!(get(&mut c, &path_of(&g, 5)).status, 403);
    assert_eq!(get(&mut c, &path_of(&g, 99)).status, 403);
    let late = signed(rotate_u(&ga.state, &c.id, 9), &c);
    assert_eq!(post(&mut c, &g, &late, Some("\"6\"")).status, 403);
    assert!(c.c.groups().unwrap().is_empty());
    let mut x = mac(&net);
    assert_eq!(get(&mut x, &path_of(&g, 1)).status, 404);
    let other = signed(rotate_u(&ga.state, &x.id, 9), &x);
    assert_eq!(post(&mut x, &g, &other, Some("\"6\"")).status, 404);
    append_u(&mut a, &mut ga, &|s, me| add_u(s, me, &c, Role::Member, 40));
    let r = read_entries(&get(&mut c, &path_of(&g, 1)).body).unwrap();
    assert_eq!((r.entries.len(), r.head), (7, ga.state.head()));
}

/// C1-T30a: a record of exactly 32 KiB is taken; 32 KiB + 1 is refused by
/// the server (400, nothing stored) and by a client (step 1); a body past
/// the record limit plus its wrapping is refused before it is parsed.
#[test]
fn c1_t30_a_record_over_32_kib() {
    let net = Net::new();
    let (mut a, mut b, _c, ga) = family(&net);
    let mut gb = joined(&mut b);
    let g = ga.state.group_id;
    let e = signed(rotate_u(&ga.state, &a.id, 2), &a);
    let over = sized(&e, MAX_ENTRY + 1);
    assert_eq!(
        post_body(&mut a, &g, &body_of(&over), Some("\"3\"")).status,
        400
    );
    let huge = body_of(&sized(&e, MAX_ENTRY + 7));
    assert_eq!(post_body(&mut a, &g, &huge, Some("\"3\"")).status, 400);
    assert_eq!(server_head(&mut a, &g).0, 3);
    b.serve(
        "GET",
        &path_of(&g, 4),
        200,
        &entries_reply(std::slice::from_ref(&over), head_of(&e)),
    );
    let r = refused(b.c.update(&mut gb, &mut b.pins));
    assert_eq!((r.message, r.step), (GroupMessage::BadList, Some(Step(1))));
    let at = sized(&e, MAX_ENTRY);
    b.serve(
        "GET",
        &path_of(&g, 4),
        200,
        &entries_reply(std::slice::from_ref(&at), head_of(&e)),
    );
    assert_eq!(b.c.update(&mut gb, &mut b.pins).unwrap(), Updated::Done);
    assert_eq!(gb.state.seq(), 4);
    assert_eq!(
        post_body(&mut a, &g, &body_of(&at), Some("\"3\"")).status,
        201
    );
    assert_eq!(server_head(&mut a, &g), head_of(&e));
}

/// C1-T30b: replies of 30 and 31 entries. The server pages a 33-entry list
/// 30 at a time; a hostile reply of the server's own 31 first entries is
/// refused before any entry is read and changes nothing.
#[test]
fn c1_t30_a_reply_of_31_entries() {
    let net = Net::new();
    let (mut a, mut b, _c, mut ga) = family(&net);
    for n in 0..30u8 {
        if n % 10 == 9 {
            net.later();
        }
        append_u(&mut a, &mut ga, &|s, me| rotate_u(s, me, 10 + n));
    }
    let g = ga.state.group_id;
    assert_eq!(ga.state.seq(), 33);
    let r = read_entries(&get(&mut a, &path_of(&g, 1)).body).unwrap();
    assert_eq!((r.entries.len(), r.head), (MAX_ENTRIES, ga.state.head()));
    let all: Vec<Entry> = r.entries.into_iter().map(Result::unwrap).collect();
    let gb = joined(&mut b);
    assert_eq!(gb.state, ga.state, "two pages");
    let mut fresh = Group::new(&gb.server, g);
    let mut pins = Pins::default();
    let mut list: Vec<&Entry> = all.iter().collect();
    let e31 = read_from(&mut a, &g, 31).remove(0);
    list.push(&e31);
    assert_eq!(list.len(), 31);
    b.serve("GET", &path_of(&g, 1), 200, &reply_of(&list, head_of(&e31)));
    let r = refused(b.c.update(&mut fresh, &mut pins));
    assert_eq!(
        (r.message, r.seq, r.step),
        (GroupMessage::BadList, None, None)
    );
    assert_eq!((fresh.state.seq(), pins.0.len()), (0, 0));
    list.pop();
    b.serve("GET", &path_of(&g, 1), 200, &reply_of(&list, head_of(&e31)));
    assert_eq!(b.c.update(&mut fresh, &mut pins).unwrap(), Updated::Done);
    assert_eq!(fresh.state, ga.state);
}

/// C1-PIN: a member whose identity key is pinned under another account id
/// blocks the group; and a verified state pins every member's whole keys.
#[test]
fn c1_pin_under_another_account_and_pins_taken() {
    let net = Net::new();
    let (_a, mut b, c, _ga) = family(&net);
    let gb = joined(&mut b);
    assert_eq!(gb.status, Status::InUse);
    assert_eq!(b.pins.0.len(), 3, "every member pinned");
    for (id, m) in &gb.state.members {
        assert_eq!(b.pins.0[id], (m.identity_key.clone(), m.kem_key.clone()));
    }
    let z = AccountId::from_bytes([0x5a; 16]);
    let mut pins = Pins::default();
    pins.0.insert(
        z,
        (
            c.keys().identity_public_key().to_vec(),
            c.keys().kem_public_key().to_vec(),
        ),
    );
    b.pins = pins;
    let gb = joined(&mut b);
    assert_eq!(gb.status, Status::Blocked);
    assert_eq!(gb.blocked.iter().copied().collect::<Vec<_>>(), [c.id]);
    assert!(!gb.may(&b.id, Act::Upload));
}

/// C1-409: a create whose first vault is an existing personal vault gets
/// 409 (SHR-02.8: "the first vault's id exists").
#[test]
fn c1_409_first_vault_is_a_personal_vault() {
    const VAULT: &[u8] = include_bytes!("../../../../../testdata/option-a-personal.larsalvault");
    let net = Net::new();
    let mut a = mac(&net);
    let mut b = mac(&net);
    let p = Id::from_bytes([0x50; 16]);
    let put = a.c.put(&p, VAULT, None).unwrap();
    assert!(
        matches!(put.status, 200 | 201),
        "the personal vault: {}",
        put.status
    );
    for (n, m) in [&mut a, &mut b].into_iter().enumerate() {
        let g = Id::from_bytes([0x51 + u8::try_from(n).unwrap(); 16]);
        let e = signed(create_k(g, &m.id, m.keys(), p, 1), m);
        assert_eq!(create_raw(m, &e).status, 409);
    }
    assert_eq!(a.c.create_group(p, [1; HASH]).unwrap(), Err(409));
}

/// C1-ROT: a rotate of a vault the family does not have is refused by the
/// server and by a client.
#[test]
fn c1_rotate_of_a_vault_the_group_does_not_have() {
    let net = Net::new();
    let (mut a, mut b, _c, ga) = family(&net);
    let mut gb = joined(&mut b);
    let g = ga.state.group_id;
    let e = signed(
        rotate_v(&ga.state, &a.id, Id::from_bytes([0x77; 16]), 2),
        &a,
    );
    assert_eq!(post(&mut a, &g, &e, Some("\"3\"")).status, 403);
    b.serve("GET", &path_of(&g, 4), 200, &reply_of(&[&e], head_of(&e)));
    let r = refused(b.c.update(&mut gb, &mut b.pins));
    assert_eq!(r.message, GroupMessage::BadList);
}

/// C1-ROLE: the server's role table follows the list: B made Organizer and
/// back to Member may then not rotate or remove (403).
#[test]
fn c1_a_demoted_organizer() {
    let net = Net::new();
    let (mut a, mut b, c, mut ga) = family(&net);
    let (b_id, c_id) = (b.id, c.id);
    append_u(&mut a, &mut ga, &|s, me| {
        role_u(s, me, b_id, Role::Organizer)
    });
    let mut gb = joined(&mut b);
    append_u(&mut b, &mut gb, &|s, me| rotate_u(s, me, 7));
    assert_eq!(a.c.update(&mut ga, &mut a.pins).unwrap(), Updated::Done);
    append_u(&mut a, &mut ga, &|s, me| role_u(s, me, b_id, Role::Member));
    assert_eq!(b.c.update(&mut gb, &mut b.pins).unwrap(), Updated::Done);
    let g = ga.state.group_id;
    let tag = routes::etag(gb.state.seq());
    for e in [
        rotate_u(&gb.state, &b.id, 8),
        remove_u(&gb.state, &b.id, c_id, 8),
    ] {
        let e = signed(e, &b);
        assert_eq!(post(&mut b, &g, &e, Some(&tag)).status, 403);
    }
}

/// C1-DUP: a record with a field twice is refused by the server (400).
#[test]
fn c1_a_field_twice() {
    let net = Net::new();
    let (mut a, _b, _c, ga) = family(&net);
    let g = ga.state.group_id;
    let e = signed(rotate_u(&ga.state, &a.id, 2), &a);
    let text = String::from_utf8(e.to_json()).unwrap();
    let twice = text.replacen("\"seq\":4", "\"seq\":4,\"seq\":4", 1);
    assert_ne!(twice, text);
    assert_eq!(
        post_body(&mut a, &g, &body_of(twice.as_bytes()), Some("\"3\"")).status,
        400
    );
}

/// C1-T14: list codes for the Checker's own Python (printed as `C1CODE`
/// lines): B and C on one list, then on the fork of T06.
#[test]
fn c1_t14_codes_for_python() {
    let net = Net::new();
    let (_a, mut b, mut c, ga, [a5, c5, _]) = two_branches(&net);
    let g = ga.state.group_id;
    let mut gb = joined(&mut b);
    let mut gc = joined(&mut c);
    let line = |s: &State| {
        let (seq, h) = s.head();
        let code = list_code(&g, seq, &h).unwrap();
        eprintln!("C1CODE {} {seq} {} {code}", hx(g.as_bytes()), hx(&h));
        (seq, code)
    };
    assert_eq!(line(&gb.state), line(&gc.state));
    b.serve("GET", &path_of(&g, 5), 200, &reply_of(&[&a5], head_of(&a5)));
    c.serve("GET", &path_of(&g, 5), 200, &reply_of(&[&c5], head_of(&c5)));
    assert_eq!(b.c.update(&mut gb, &mut b.pins).unwrap(), Updated::Done);
    assert_eq!(c.c.update(&mut gc, &mut c.pins).unwrap(), Updated::Done);
    let (bs, bc) = line(&gb.state);
    let (cs, cc) = line(&gc.state);
    assert_eq!(bs, cs);
    assert_ne!(bc, cc);
}

/// C1-COST (a measurement, not a rule): `GET /v1/groups` replays every
/// group on the server, each entry verified again, for any caller. Prints
/// (`C1TIME`) one call of an account in no group with 0 groups on the
/// server and with 40 groups of other accounts (E18-S3: four from each of
/// ten accounts, as an account is in at most `MAX_ACCOUNT_GROUPS` groups,
/// m42 lead row 15); asserts only the empty list.
#[test]
fn c1_cost_of_the_group_list() {
    let net = Net::new();
    let mut a = mac(&net);
    let time = |a: &mut Mac| {
        let t = std::time::Instant::now();
        assert!(a.c.groups().unwrap().is_empty());
        t.elapsed().as_millis()
    };
    let none = time(&mut a);
    for k in 0..10u8 {
        let mut x = mac(&net);
        for n in 0..4u8 {
            x.c.create_group(Id::from_bytes([k * 4 + n + 1; 16]), [1; HASH])
                .unwrap()
                .unwrap();
        }
    }
    net.later();
    let forty = time(&mut a);
    eprintln!(
        "C1TIME groups 0: {none} ms; groups 40 (1 entry each, ten other accounts): {forty} ms"
    );
}

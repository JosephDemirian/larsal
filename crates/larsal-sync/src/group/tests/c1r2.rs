//! Checker 1 of E18-S2 round 2, its cases the m42 lead rows adopt into
//! the candidate under the Checker's names, as they are (E18-S3): row 13
//! (a) the gate asked again after a 412, (c) the member index's reads
//! against the list, (d) a groups file that does not open is not
//! overwritten.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use std::collections::BTreeMap;

/// The POSTs `m` sent for group `g`.
fn posts_of(m: &Mac, g: &Id) -> usize {
    let p = format!("{}/{g}", routes::GROUPS);
    m.proxy
        .requests()
        .iter()
        .filter(|r| r.method == "POST" && r.path.starts_with(&p))
        .count()
}

/// Who is in G1 by this test's own count, and the `seq` of the latest
/// entry that took each former member out.
#[derive(Default)]
struct Model {
    members: BTreeSet<AccountId>,
    out: BTreeMap<AccountId, u64>,
}

/// After each entry: each Mac's group list names G1 (kind and head) exactly
/// when the model has it in; `entries/1` gives a member up to 30 entries and
/// the server's head; a former member the entries up to its latest removal
/// with that entry as the head, that entry alone from its own `seq`, and
/// 403 above it; an account never in G1 404.
fn agree(macs: &mut [&mut Mac], g: &Id, s: &State, model: &Model) {
    let (hs, hh) = s.head();
    let in_state: BTreeSet<AccountId> = s.members.keys().copied().collect();
    assert_eq!(
        in_state, model.members,
        "the model against A's state at {hs}"
    );
    for m in macs.iter_mut() {
        let listed = m.c.groups().unwrap();
        let member = model.members.contains(&m.id);
        if member {
            let want = vec![GroupItem {
                id: *g,
                kind: Kind::Family,
                seq: hs,
            }];
            assert_eq!(listed, want, "list of {} at {hs}", m.id);
        } else {
            assert!(
                listed.iter().all(|i| i.id != *g),
                "list of {} at {hs}",
                m.id
            );
        }
        let r = get(m, &path_of(g, 1));
        match (member, model.out.get(&m.id).copied()) {
            (true, _) => {
                assert_eq!(r.status, 200, "member {} at {hs}", m.id);
                let rep = read_entries(&r.body).unwrap();
                assert_eq!(rep.head, (hs, hh));
                assert_eq!(rep.entries.len() as u64, hs.min(30));
            }
            (false, Some(k)) => {
                assert_eq!(r.status, 200, "former {} at {hs}", m.id);
                let rep = read_entries(&r.body).unwrap();
                assert_eq!(rep.head, (k, s.hash_at(k).unwrap()), "former {} head", m.id);
                assert_eq!(rep.entries.len() as u64, k.min(30));
                let own = read_from(m, g, k);
                assert_eq!(own.iter().map(|e| e.seq).collect::<Vec<_>>(), [k]);
                assert_eq!(get(m, &path_of(g, k + 1)).status, 403);
            }
            (false, None) => assert_eq!(r.status, 404, "never in: {} at {hs}", m.id),
        }
    }
}

/// R2-5 from the Macs: a list of 14 entries with two removals of one
/// account, a leave and a second leave of another after its new add, and
/// adds of former members; after each entry every Mac's group list and
/// reads agree with the model (twice, so the reads change nothing).
#[test]
fn c1r2_the_index_reads_agree_with_the_list() {
    let net = Net::new();
    let (mut a, mut b, mut c, mut ga) = family(&net);
    let mut d = mac(&net);
    let mut e = mac(&net);
    let mut gb = joined(&mut b);
    let mut gc = joined(&mut c);
    let g = ga.state.group_id;
    let (b_id, c_id, d_id, e_id) = (b.id, c.id, d.id, e.id);
    let mut model = Model::default();
    model.members.extend([a.id, b_id, c_id]);
    macro_rules! step {
        () => {{
            net.later();
            a.c.update(&mut ga, &mut a.pins).unwrap();
            for _ in 0..2 {
                agree(
                    &mut [&mut a, &mut b, &mut c, &mut d, &mut e],
                    &g,
                    &ga.state,
                    &model,
                );
            }
        }};
    }
    step!();
    append_u(&mut a, &mut ga, &|s, me| add_u(s, me, &d, Role::Member, 4));
    model.members.insert(d_id);
    step!();
    append_u(&mut a, &mut ga, &|s, me| {
        role_u(s, me, b_id, Role::Organizer)
    });
    step!();
    b.c.update(&mut gb, &mut b.pins).unwrap();
    let k = append_u(&mut b, &mut gb, &|s, me| remove_u(s, me, d_id, 6));
    assert_eq!(k, 6);
    model.members.remove(&d_id);
    model.out.insert(d_id, k);
    step!();
    c.c.update(&mut gc, &mut c.pins).unwrap();
    let k = append_u(&mut c, &mut gc, &|s, me| leave_u(s, me));
    assert_eq!(k, 7);
    model.members.remove(&c_id);
    model.out.insert(c_id, k);
    step!();
    append_u(&mut a, &mut ga, &|s, me| add_u(s, me, &d, Role::Member, 8));
    model.members.insert(d_id);
    step!();
    append_u(&mut a, &mut ga, &|s, me| rotate_u(s, me, 9));
    step!();
    let k = append_u(&mut a, &mut ga, &|s, me| remove_u(s, me, b_id, 10));
    model.members.remove(&b_id);
    model.out.insert(b_id, k);
    step!();
    append_u(&mut a, &mut ga, &|s, me| add_u(s, me, &c, Role::Member, 11));
    model.members.insert(c_id);
    step!();
    let k = append_u(&mut a, &mut ga, &|s, me| remove_u(s, me, d_id, 12));
    assert_eq!(k, 12);
    model.members.remove(&d_id);
    model.out.insert(d_id, k);
    step!();
    append_u(&mut a, &mut ga, &|s, me| add_u(s, me, &e, Role::Member, 13));
    model.members.insert(e_id);
    step!();
    c.c.update(&mut gc, &mut c.pins).unwrap();
    let k = append_u(&mut c, &mut gc, &|s, me| leave_u(s, me));
    assert_eq!(k, 14);
    model.members.remove(&c_id);
    model.out.insert(c_id, k);
    step!();
}

/// R2-2 on a 412: the gate is asked again on the new head. A's rotate is
/// sent on head 3 and gets 412 (B left at 4); A's update then finds (0) a
/// fork (B's leave on another `prev`: status Error), (1) a reply that does
/// not fit (status Refused), or (2) C's account pinned with other keys
/// (status Blocked). In each, append gives `Fail::Key` after that one POST,
/// and the server's head stays at 4: nothing more is sent or stored.
#[test]
fn c1r2_gate_asked_again_after_a_412() {
    for case in 0..3usize {
        let net = Net::new();
        let (mut a, mut b, c, mut ga) = family(&net);
        let mut gb = joined(&mut b);
        let g = ga.state.group_id;
        assert_eq!(append_u(&mut b, &mut gb, &|s, me| leave_u(s, me)), 4);
        match case {
            0 => {
                let mut e = leave_u(&ga.state, &b.id);
                e.prev[9] ^= 0x10;
                let e = signed(e, &b);
                a.serve("GET", &path_of(&g, 4), 200, &reply_of(&[&e], head_of(&e)));
            }
            1 => a.serve("GET", &path_of(&g, 4), 200, &reply_of(&[], (4, [9; HASH]))),
            _ => {
                let other = AccountKeys::new().unwrap();
                a.pins.0.insert(
                    c.id,
                    (
                        other.identity_public_key().to_vec(),
                        other.kem_public_key().to_vec(),
                    ),
                );
            }
        }
        assert_eq!(
            ga.status,
            Status::InUse,
            "case {case}: in use when the rotate is made"
        );
        let sent = posts_of(&a, &g);
        let got =
            a.c.append(&mut ga, &mut a.pins, &|s, me| Some(rotate_u(s, me, 4)));
        let want = [Status::Error, Status::Refused, Status::Blocked][case];
        assert_eq!((got, ga.status), (Err(Fail::Key), want), "case {case}");
        assert_eq!(
            posts_of(&a, &g),
            sent + 1,
            "case {case}: the POST that got 412, no other"
        );
        assert_eq!(server_head(&mut a, &g).0, 4, "case {case}: nothing stored");
    }
}

/// R2-6 (a) for a groups file that does not open, not only one that does
/// not parse: with the file there at mode 0, `Groups::load` fails, and
/// `Groups::save` of a list whose head is one entry lower writes nothing
/// (`InvalidData`); once the file may be read again its bytes are as they
/// were. Without the refusal the lower head would replace the higher one.
#[test]
fn c1r2_a_groups_file_that_does_not_open_is_not_overwritten() {
    use std::os::unix::fs::PermissionsExt;
    let (people, s) = local_family();
    let dir = scratch("c1r2-r2-6-open");
    let path = dir.0.join("state").join("groups.json");
    let file = groups_file(&people, s);
    file.save(&path).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let mut lower = file.clone();
    lower.groups[0].state.hashes.pop();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let loaded = Groups::load(&path).is_err();
    let saved = lower.save(&path);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(loaded, "a file at mode 0 does not load");
    assert_eq!(
        saved.map_err(|e| e.kind()),
        Err(std::io::ErrorKind::InvalidData),
        "nothing written"
    );
    assert_eq!(std::fs::read(&path).unwrap(), bytes, "unchanged");
}

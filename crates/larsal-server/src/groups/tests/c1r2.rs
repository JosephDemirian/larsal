//! Checker 1 of E18-S2 round 2 on the server's store, its cases the m42
//! lead rows adopt into the candidate under the Checker's names, as they
//! are (E18-S3): row 13 (b) a read neither replays nor verifies, (c) the
//! index equals the replayed state on mixed lists.
#![allow(clippy::arithmetic_side_effects)]

use super::*;

/// `by`'s signed removal of `who`, naming V with key check `[n; 32]`.
fn removal(s: &State, by: &Person, who: &Person, n: u8) -> Entry {
    let mut e = about(s, by, Action::Remove, who);
    e.keys = vec![KeyCheck {
        vault_id: V,
        check: [n; HASH],
    }];
    sign(e, &by.keys)
}

fn role_of(s: &State, by: &Person, who: &Person, role: Role) -> Entry {
    let mut e = about(s, by, Action::Role, who);
    e.role = Some(role);
    sign(e, &by.keys)
}

fn leave_of(s: &State, who: &Person) -> Entry {
    sign(about(s, who, Action::Leave, who), &who.keys)
}

/// Every stored record of `g` with one byte of its signature changed: a
/// replay of `g` now fails at step 4.
fn spoil(db: &Connection, g: &Id) {
    let rows: Vec<(i64, Vec<u8>)> = db
        .prepare("SELECT seq, record FROM member_entries WHERE group_id = ?1")
        .unwrap()
        .query_map([g.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for (seq, record) in rows {
        let mut e = Entry::read(&record).unwrap();
        e.signature[100] ^= 1;
        db.execute(
            "UPDATE member_entries SET record = ?1 WHERE group_id = ?2 AND seq = ?3",
            params![e.to_json(), g.as_bytes(), seq],
        )
        .unwrap();
    }
}

fn head_seq(db: &Connection) -> i64 {
    db.query_row(
        "SELECT head_seq FROM groups WHERE id = ?1",
        [G.as_bytes()],
        |r| r.get(0),
    )
    .unwrap()
}

/// R2-5: the group list and a read of entries answer from the index, the
/// `groups` row and the rows returned, with no replay and no signature
/// check: after every stored signature of G is spoiled (a replay now
/// fails), A's and B's group lists are as before and read no entry row, and
/// B's `entries/1` gives the five stored records as they are (the spoiled
/// ones) with the head; an append, which replays, now fails as the
/// server's error (500) and stores nothing.
#[test]
fn c1r2_a_read_neither_replays_nor_verifies() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let a = account(&mut db, 0xa1);
    let b = account(&mut db, 0xb2);
    assert_eq!(
        create_tx(&mut db, &create(&a, Kind::Family)).unwrap(),
        Ok(G)
    );
    put(&mut db, &a, &|s| add(s, &a, &b, Role::Member, 1));
    for n in 2..5u8 {
        put(&mut db, &a, &|s| rotate(s, &a, n));
    }
    let s = stored(&db, &G).unwrap().unwrap();
    assert_eq!(s.seq(), 5);
    let want = vec![GroupItem {
        id: G,
        kind: Kind::Family,
        seq: 5,
    }];
    let honest = read(&db, &G, 1, &b.id).unwrap().unwrap();
    spoil(&db, &G);
    assert!(stored(&db, &G).is_err(), "a replay of G now fails");
    let (lists, n) = rows_in(|| (listed(&db, &a.id).unwrap(), listed(&db, &b.id).unwrap()));
    assert_eq!((lists.0, lists.1, n), (want.clone(), want, 0));
    let (r, n) = rows_in(|| read(&db, &G, 1, &b.id).unwrap().unwrap());
    assert_ne!(r, honest, "the stored records, as they are now");
    let got = read_entries(&r).unwrap();
    assert_eq!((got.entries.len(), got.head, n), (5, s.head(), 5));
    let honest = read_entries(&honest).unwrap();
    for (spoiled, h) in got.entries.iter().zip(honest.entries.iter()) {
        let mut back = spoiled.as_ref().unwrap().clone();
        back.signature[100] ^= 1;
        assert_eq!(
            &back,
            h.as_ref().unwrap(),
            "a stored record, spoiled, as it is"
        );
    }
    let e = rotate(&s, &a, 9);
    assert!(append_tx(&mut db, G, a.id, Some(5), &e).is_err());
    assert_eq!((rows(&db), head_seq(&db)), ((1, 5), 5));
}

/// A fixed generator (a 64-bit LCG): no clock, no OS source.
struct Lcg(u64);

impl Lcg {
    fn pick(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap() % n
    }
}

/// R2-5: on lists from the fixed generator (seeds 1 to 6, up to 40
/// entries each, six accounts: adds and new adds of former members,
/// removals, leaves, role changes and rotations, each one the family policy
/// allows, until the last person leaves), after every entry the index
/// equals the index the replayed list gives, and each account's group list
/// names G exactly when the replayed state lists it.
#[test]
fn c1r2_the_index_equals_the_replayed_state_on_mixed_lists() {
    let mut kinds = [0usize; 5];
    let mut ended = 0;
    for seed in 1..=6u64 {
        let scratch = Scratch::new();
        let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
        let people: Vec<Person> = (0..6u8).map(|n| account(&mut db, 0xa0 + n)).collect();
        assert_eq!(
            create_tx(&mut db, &create(&people[0], Kind::Family)).unwrap(),
            Ok(G)
        );
        let mut rng = Lcg(seed);
        let mut invite = 0x10u8;
        for round in 0..40u8 {
            let s = stored(&db, &G).unwrap().unwrap();
            if s.members.is_empty() {
                ended += 1;
                break;
            }
            let role = |p: &Person| s.members.get(&p.id).map(|m| m.role);
            let ins: Vec<&Person> = people.iter().filter(|p| role(p).is_some()).collect();
            let outs: Vec<&Person> = people.iter().filter(|p| role(p).is_none()).collect();
            let orgs: Vec<&Person> = people
                .iter()
                .filter(|p| role(p) == Some(Role::Organizer))
                .collect();
            let by = orgs[rng.pick(orgs.len())];
            let others: Vec<&Person> = ins.iter().copied().filter(|p| p.id != by.id).collect();
            let kind = [0, 0, 0, 1, 1, 2, 3, 3, 4][rng.pick(9)];
            let made = match kind {
                0 if !outs.is_empty() && ins.len() < 6 => {
                    invite += 1;
                    let who = outs[rng.pick(outs.len())];
                    let r = if orgs.len() < 2 && rng.pick(2) == 0 {
                        Role::Organizer
                    } else {
                        Role::Member
                    };
                    Some((add_on(&s, by, who, r, 1, invite), by))
                }
                1 if !others.is_empty() => {
                    let who = others[rng.pick(others.len())];
                    Some((removal(&s, by, who, round), by))
                }
                2 => {
                    let can: Vec<&Person> = ins
                        .iter()
                        .copied()
                        .filter(|p| {
                            role(p) != Some(Role::Organizer) || orgs.len() > 1 || ins.len() == 1
                        })
                        .collect();
                    (!can.is_empty()).then(|| {
                        let who = can[rng.pick(can.len())];
                        (leave_of(&s, who), who)
                    })
                }
                3 if !others.is_empty() => {
                    let who = others[rng.pick(others.len())];
                    match (role(who), orgs.len()) {
                        (Some(Role::Member), 1) => {
                            Some((role_of(&s, by, who, Role::Organizer), by))
                        }
                        (Some(Role::Organizer), 2) => {
                            Some((role_of(&s, by, who, Role::Member), by))
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            let (e, signer, kind) = match made {
                Some((e, signer)) => (e, signer, kind),
                None => (rotate(&s, by, round), by, 4),
            };
            kinds[kind] += 1;
            let got = append_tx(&mut db, G, signer.id, Some(s.seq()), &e).unwrap();
            assert_eq!(
                got,
                Ok(s.seq() + 1),
                "seed {seed} round {round} kind {kind}"
            );
            let after = stored(&db, &G).unwrap().unwrap();
            assert_eq!(
                index_of(&db),
                replayed(&after),
                "seed {seed} after entry {}",
                after.seq()
            );
            for p in &people {
                let want = after.members.contains_key(&p.id);
                let got = listed(&db, &p.id).unwrap();
                assert_eq!(
                    got.len(),
                    usize::from(want),
                    "seed {seed} entry {}",
                    after.seq()
                );
                if want {
                    assert_eq!((got[0].id, got[0].seq), (G, after.seq()));
                }
            }
        }
    }
    eprintln!(
        "C1R2MIX entries by kind (add, remove, leave, role, rotate): {kinds:?}; lists ended by the last leave: {ended}"
    );
    assert!(kinds.iter().all(|&k| k > 0), "{kinds:?}");
}

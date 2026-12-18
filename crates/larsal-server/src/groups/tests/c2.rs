//! Checker 2 of E18-S2 round 2 on the server (the server as an attacker,
//! R2-5's member index), its cases the m42 lead rows adopt into the
//! candidate under the Checker's names, as they are (E18-S3): row 13 (c)
//! an account taken out twice, (e) random runs against the route's order
//! (membership and `If-Match` before the replay).
#![allow(clippy::arithmetic_side_effects)]

use super::*;

/// A small xorshift generator: each seed gives the same run every time.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        usize::try_from(x % u64::try_from(n).unwrap()).unwrap()
    }
}

/// What SHR-02.7 and SHR-02.6 give for `e` sent by `account` with `want`
/// on the stored state `s`, in the route's order.
fn expected(
    db: &Connection,
    s: &State,
    account: AccountId,
    want: Option<u64>,
    e: &Entry,
) -> Result<u64, Refused> {
    if !s.members.contains_key(&account) {
        return Err(if s.former(&account).is_some() {
            FORBIDDEN
        } else {
            NOT_FOUND
        });
    }
    if want != Some(s.seq()) {
        return Err(STALE);
    }
    let mut after = s.clone();
    if let Err(step) = after.accept(e, &Family) {
        return Err(if step.is_form() { BAD } else { FORBIDDEN });
    }
    if matches!(e.action, Action::Create | Action::Add) {
        let keys = store::account_keys(db, &e.member_id.unwrap())
            .unwrap()
            .unwrap();
        if keys.identity_public_key != e.identity_key || keys.kem_public_key != e.kem_key {
            return Err(FORBIDDEN);
        }
    }
    Ok(after.seq())
}

/// The record of G's last stored entry.
fn last_entry(db: &Connection) -> Entry {
    let record: Vec<u8> = db
        .query_row(
            "SELECT record FROM member_entries WHERE group_id = ?1 ORDER BY seq DESC LIMIT 1",
            [G.as_bytes()],
            |r| r.get(0),
        )
        .unwrap();
    Entry::read(&record).unwrap()
}

/// One random run of `steps` appends on G (see the test below).
fn run(seed: u64, steps: usize) -> (usize, usize, BTreeMap<&'static str, usize>) {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let people: Vec<Person> = (1..=7u8).map(|n| account(&mut db, 0x10 * n)).collect();
    let mut rng = Rng(seed);
    assert_eq!(
        create_tx(&mut db, &create(&people[0], Kind::Family)).unwrap(),
        Ok(G)
    );
    let (mut stored_n, mut changed) = (0, 0);
    let mut tally: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut invite = 0x80u8;
    for step in 0..steps {
        let s = stored(&db, &G).unwrap().unwrap();
        let members: Vec<&Person> = people
            .iter()
            .filter(|p| s.members.contains_key(&p.id))
            .collect();
        let organizers: Vec<&Person> = members
            .iter()
            .copied()
            .filter(|p| s.members[&p.id].role == Role::Organizer)
            .collect();
        let anyone = &people[rng.below(people.len())];
        let by = match rng.below(10) {
            0..=4 if !organizers.is_empty() => organizers[rng.below(organizers.len())],
            5..=7 if !members.is_empty() => members[rng.below(members.len())],
            _ => anyone,
        };
        let who = &people[rng.below(people.len())];
        let role = if rng.below(3) == 0 {
            Role::Organizer
        } else {
            Role::Member
        };
        let n = u8::try_from(step % 250).unwrap();
        let mut e = match rng.below(6) {
            0 | 1 => {
                invite = invite.wrapping_add(1);
                add_on(&s, by, who, role, 1, invite)
            }
            2 => {
                let mut e = about(&s, by, Action::Remove, who);
                e.keys = vec![KeyCheck {
                    vault_id: V,
                    check: [n; HASH],
                }];
                sign(e, &by.keys)
            }
            // The last member's leave empties G: only late in a run.
            3 if members.len() > 1 || step >= 50 => {
                sign(about(&s, by, Action::Leave, by), &by.keys)
            }
            4 => {
                let mut e = about(&s, by, Action::Role, who);
                e.role = Some(role);
                sign(e, &by.keys)
            }
            _ => rotate(&s, by, n),
        };
        let mut want = Some(s.seq());
        match rng.below(16) {
            // Signed with another account's key.
            0 => {
                let at = people.iter().position(|p| p.id == by.id).unwrap();
                let other = &people[(at + 1 + rng.below(6)) % 7];
                e = sign(e, &other.keys);
            }
            // The last stored entry sent again.
            1 => e = last_entry(&db),
            // One seq ahead, signed again.
            2 => {
                e.seq += 1;
                e = sign(e, &by.keys);
            }
            // A stale `If-Match`.
            3 => want = Some(s.seq().saturating_sub(1)),
            // An add with keys the server does not store for that account.
            4 => {
                invite = invite.wrapping_add(1);
                let made_up = Person {
                    id: who.id,
                    keys: Keys::new().unwrap(),
                };
                e = add_on(&s, by, &made_up, role, 1, invite);
            }
            _ => {}
        }
        let expect = expected(&db, &s, by.id, want, &e);
        let before = (rows(&db), index_of(&db), s.head());
        let got = append_tx(&mut db, G, by.id, want, &e).unwrap();
        assert_eq!(got, expect, "seed {seed:#x} step {step}: {:?}", e.action);
        let label = match got {
            Ok(_) => "201",
            Err(r) if r == NOT_FOUND => "404",
            Err(r) if r == FORBIDDEN => "403",
            Err(r) if r == STALE => "412",
            Err(_) => "400",
        };
        *tally.entry(label).or_default() += 1;
        let after = stored(&db, &G).unwrap().unwrap();
        if got.is_err() {
            assert_eq!(
                (rows(&db), index_of(&db), after.head()),
                before,
                "seed {seed:#x} step {step}: a refused append changed a row"
            );
        } else {
            stored_n += 1;
            if index_of(&db) != before.1 {
                changed += 1;
            }
        }
        let index = replayed(&after);
        assert_eq!(index_of(&db), index, "seed {seed:#x} step {step}");
        for p in &people {
            let listed_want = if after.members.contains_key(&p.id) {
                vec![GroupItem {
                    id: G,
                    kind: Kind::Family,
                    seq: after.seq(),
                }]
            } else {
                Vec::new()
            };
            assert_eq!(listed(&db, &p.id).unwrap(), listed_want, "seed {seed:#x}");
            let r = read(&db, &G, 1, &p.id).unwrap();
            match index.get(&p.id) {
                None => assert_eq!(r, Err(NOT_FOUND)),
                Some((_, None)) => {
                    assert_eq!(read_entries(&r.unwrap()).unwrap().head, after.head());
                }
                Some((_, Some(out))) => {
                    let head = (*out, after.hash_at(*out).unwrap());
                    assert_eq!(read_entries(&r.unwrap()).unwrap().head, head);
                    assert_eq!(read(&db, &G, out + 1, &p.id).unwrap(), Err(FORBIDDEN));
                }
            }
        }
    }
    (stored_n, changed, tally)
}

/// R2-5 against anything a session may send: three seeded runs of 60
/// appends on G by seven accounts, at most six members at once (adds from
/// fresh invites, removals, leaves, role changes, rotations; some signed
/// with another account's key, some the last stored entry sent again, some
/// one seq ahead, some under a stale `If-Match`, some adds with keys the
/// server does not store). Each answer equals SHR-02.7 and SHR-02.6 in the
/// route's order on the replayed list; a refused append changes no row, no
/// index row and no head; after each append the member index equals the
/// replayed state, the group list names G for exactly its members, and a
/// read of entries gives a member the head, a former member its removal
/// entry as the head (403 above it) and anyone else 404.
#[test]
fn c2_r2_5_random_runs_keep_the_index_equal_to_the_replay() {
    for seed in [0x5eed_0001u64, 0x5eed_0002, 0x5eed_0003] {
        let (stored_n, changed, tally) = run(seed, 60);
        eprintln!(
            "C2RUN seed {seed:#x}: {stored_n} of 60 appends stored, {changed} changed the index; answers {tally:?}"
        );
        assert!(
            stored_n >= 5 && changed >= 2,
            "seed {seed:#x}: too few stored"
        );
    }
}

/// SHR-02.15 for an account taken out twice: B added (2), removed (3),
/// added again from a new invite (4), removed again (5), then a rotate
/// (6). B's index row is (4, 5), the latest membership; B reads entries 1
/// to 5 with entry 5 as the head, `entries/5` gives that entry, and
/// `entries/6` gets 403.
#[test]
fn c2_shr02_15_an_account_taken_out_twice_reads_up_to_its_latest_removal() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let a = account(&mut db, 0xa1);
    let b = account(&mut db, 0xb2);
    assert_eq!(
        create_tx(&mut db, &create(&a, Kind::Family)).unwrap(),
        Ok(G)
    );
    let remove_b = |s: &State, n: u8| {
        let mut e = about(s, &a, Action::Remove, &b);
        e.keys = vec![KeyCheck {
            vault_id: V,
            check: [n; HASH],
        }];
        sign(e, &a.keys)
    };
    put(&mut db, &a, &|s| add_on(s, &a, &b, Role::Member, 1, 0x51));
    put(&mut db, &a, &|s| remove_b(s, 3));
    put(&mut db, &a, &|s| add_on(s, &a, &b, Role::Member, 2, 0x52));
    put(&mut db, &a, &|s| remove_b(s, 5));
    put(&mut db, &a, &|s| rotate(s, &a, 6));
    let s = stored(&db, &G).unwrap().unwrap();
    assert_eq!(index_of(&db)[&b.id], (4, Some(5)));
    let r = read_entries(&read(&db, &G, 1, &b.id).unwrap().unwrap()).unwrap();
    assert_eq!((r.entries.len(), r.head), (5, (5, s.hash_at(5).unwrap())));
    let r = read_entries(&read(&db, &G, 5, &b.id).unwrap().unwrap()).unwrap();
    assert_eq!(r.entries.len(), 1);
    assert_eq!(read(&db, &G, 6, &b.id).unwrap(), Err(FORBIDDEN));
}

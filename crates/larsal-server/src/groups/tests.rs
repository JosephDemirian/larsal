//! E18-S2 on the server's store: the append's compare and insert are one
//! transaction (SHR-02.7, SYN-02.8), the stored-keys check (SHR-02.7), a
//! team create kept nowhere (MSG-GROUP-NO-TEAMS), and round 2's member
//! index (R2-5) and store errors (R2-6). The routes and their statuses are
//! proven over HTTPS in larsal-sync's `group` tests.
// Rust rule 4 exempts tests; clippy.toml has no test switch for this lint.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::data::tests::Scratch;
use larsal_crypto::account::AccountKeys as Keys;
use larsal_crypto::pq;
use larsal_proto::account::AccountKeys;
use larsal_proto::members::{KeyCheck, Kind, Role, read_entries};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

thread_local! {
    /// The store a test watches, and what the hook saw there.
    static WATCH: RefCell<Option<(PathBuf, Vec<bool>)>> = const { RefCell::new(None) };
    /// The `member_entries` rows read on this thread (R2-5).
    static ROWS: Cell<usize> = const { Cell::new(0) };
}

/// Called with the number of `member_entries` rows each read took.
pub(super) fn rows_read(n: usize) {
    ROWS.with(|r| r.set(r.get() + n));
}

/// The `member_entries` rows `f` reads on this thread.
fn rows_in<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = ROWS.with(Cell::get);
    let out = f();
    (out, ROWS.with(Cell::get) - before)
}

/// Called right before the append compares `If-Match` with the head: when
/// a test watches, a second connection tries to start a write with no
/// wait. It must find the store locked, so the compare runs inside the
/// append's own write transaction.
pub(super) fn inside_the_compare(_db: &Connection) {
    WATCH.with(|w| {
        if let Some((path, seen)) = w.borrow_mut().as_mut() {
            let other = Connection::open(&*path).unwrap();
            other.busy_timeout(Duration::ZERO).unwrap();
            let locked = other.execute_batch("BEGIN IMMEDIATE; ROLLBACK;").is_err();
            seen.push(locked);
        }
    });
}

struct Person {
    id: AccountId,
    keys: Keys,
}

/// An account with its keys stored, as `PUT /v1/account/keys` stores them.
fn account(db: &mut Connection, n: u8) -> Person {
    let p = Person {
        id: AccountId::from_bytes([n; 16]),
        keys: Keys::new().unwrap(),
    };
    let device = Id::from_bytes([n.wrapping_add(100); 16]);
    assert!(store::create_account(db, &p.id, &device, &[n; 65], "Mac", 1_800_000_000).unwrap());
    let stored = AccountKeys {
        identity_public_key: p.keys.identity_public_key().to_vec(),
        kem_public_key: p.keys.kem_public_key().to_vec(),
        kem_signature: p.keys.kem_signature(p.id.as_bytes()).unwrap(),
        recovery_public_key: [n; 32],
        blob: vec![n; 40],
    };
    assert!(store::put_account_keys(db, &p.id, &stored).unwrap());
    p
}

fn blank(state: &State, by: &Person, action: Action) -> Entry {
    let (seq, prev) = state.head();
    Entry {
        group_id: state.group_id,
        seq: seq + 1,
        prev,
        time: 1_800_000_000,
        signer: by.id,
        action,
        kind: None,
        member_id: None,
        identity_key: Vec::new(),
        kem_key: Vec::new(),
        kem_signature: Vec::new(),
        role: None,
        vault_id: None,
        right: None,
        invite_id: None,
        consent: Vec::new(),
        keys: Vec::new(),
        signature: Vec::new(),
    }
}

fn sign(mut e: Entry, by: &Keys) -> Entry {
    e.signature = pq::composite_sign(by.identity_private_key(), &e.message().unwrap()).unwrap();
    e
}

const G: Id = Id::from_bytes([0x61; 16]);
const V: Id = Id::from_bytes([0x76; 16]);

fn create(a: &Person, kind: Kind) -> Entry {
    let mut e = blank(&State::new(G), a, Action::Create);
    e.kind = Some(kind);
    e.member_id = Some(a.id);
    e.identity_key = a.keys.identity_public_key().to_vec();
    e.kem_key = a.keys.kem_public_key().to_vec();
    e.kem_signature = a.keys.kem_signature(a.id.as_bytes()).unwrap();
    e.role = Some(if kind == Kind::Team {
        Role::Owner
    } else {
        Role::Organizer
    });
    e.vault_id = Some(V);
    e.keys = vec![KeyCheck {
        vault_id: V,
        check: [1; HASH],
    }];
    sign(e, &a.keys)
}

fn rotate(state: &State, a: &Person, n: u8) -> Entry {
    let mut e = blank(state, a, Action::Rotate);
    e.vault_id = Some(V);
    e.keys = vec![KeyCheck {
        vault_id: V,
        check: [n; HASH],
    }];
    sign(e, &a.keys)
}

fn rows(db: &Connection) -> (i64, i64) {
    let count = |t: &str| -> i64 {
        db.query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get(0))
            .unwrap()
    };
    (count("groups"), count("member_entries"))
}

fn tx(db: &mut Connection) -> Transaction<'_> {
    db.transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap()
}

/// SHR-02.7 (ruling (4)): the `If-Match` compare and the insert are one
/// IMMEDIATE transaction: at the compare another connection cannot start a
/// write. A stale `If-Match` then gets 412 and stores nothing.
#[test]
fn shr02_7_if_match_compare_and_append_are_one_transaction() {
    let scratch = Scratch::new();
    let path = scratch.0.join("store.sqlite");
    let mut db = store::open(&path).unwrap();
    let a = account(&mut db, 0xa1);
    let t = tx(&mut db);
    assert_eq!(create_in(&t, &create(&a, Kind::Family)).unwrap(), Ok(G));
    t.commit().unwrap();
    let state = stored(&db, &G).unwrap().unwrap();
    WATCH.with(|w| *w.borrow_mut() = Some((path.clone(), Vec::new())));
    let t = tx(&mut db);
    let r = append_in(&t, G, a.id, Some(1), &rotate(&state, &a, 2));
    t.commit().unwrap();
    assert_eq!(r.unwrap(), Ok(2));
    let t = tx(&mut db);
    let stale = append_in(&t, G, a.id, Some(1), &rotate(&state, &a, 3));
    drop(t);
    assert_eq!(stale.unwrap(), Err(STALE));
    let seen = WATCH.with(|w| w.borrow_mut().take()).unwrap().1;
    assert_eq!(seen, [true, true], "the store was locked at each compare");
    assert_eq!(rows(&db), (1, 2));
}

/// SHR-02.7: a `create` or `add` whose keys are not the member's stored
/// keys, or whose member has no stored keys, is refused (403) and nothing
/// is stored.
#[test]
fn shr02_7_stored_keys_must_match() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let a = account(&mut db, 0xa1);
    // The same account id, keys it never stored.
    let other = Person {
        id: a.id,
        keys: Keys::new().unwrap(),
    };
    let t = tx(&mut db);
    assert_eq!(
        create_in(&t, &create(&other, Kind::Family)).unwrap(),
        Err(FORBIDDEN)
    );
    drop(t);
    // An account with no stored keys.
    let nobody = Person {
        id: AccountId::from_bytes([0xee; 16]),
        keys: Keys::new().unwrap(),
    };
    let t = tx(&mut db);
    assert_eq!(
        create_in(&t, &create(&nobody, Kind::Family)).unwrap(),
        Err(FORBIDDEN)
    );
    drop(t);
    assert_eq!(rows(&db), (0, 0));
    let t = tx(&mut db);
    assert_eq!(create_in(&t, &create(&a, Kind::Family)).unwrap(), Ok(G));
}

fn add(state: &State, by: &Person, who: &Person, role: Role, time: u64) -> Entry {
    add_on(state, by, who, role, time, who.id.as_bytes()[0])
}

/// An `add` with invite id `[invite; 16]`.
fn add_on(state: &State, by: &Person, who: &Person, role: Role, time: u64, invite: u8) -> Entry {
    let mut e = blank(state, by, Action::Add);
    e.time = time;
    e.member_id = Some(who.id);
    e.identity_key = who.keys.identity_public_key().to_vec();
    e.kem_key = who.keys.kem_public_key().to_vec();
    e.kem_signature = who.keys.kem_signature(who.id.as_bytes()).unwrap();
    e.role = Some(role);
    let invite = Id::from_bytes([invite; 16]);
    e.invite_id = Some(invite);
    let m = larsal_proto::members::consent_message(
        &state.group_id,
        &invite,
        &who.id,
        who.keys.identity_public_key(),
        role,
        &by.id,
    )
    .unwrap();
    e.consent = pq::composite_sign(who.keys.identity_private_key(), &m).unwrap();
    sign(e, &by.keys)
}

/// SHR-02 T24 on the server (the client's half is larsal-proto's
/// `shr02_t24_the_state_after_each_entry`): T24's list (create A 10:00,
/// add B 10:05, add C 10:10, role B organizer, leave C, rotate V) taken
/// through `create_in` and `append_in`, each by its own signer's session;
/// after each entry the state the server derives from its stored rows
/// equals the state a client derives from the same entries, with T24's
/// roles, join times, rotation due and epoch.
#[test]
fn shr02_t24_the_servers_state_after_each_entry() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let a = account(&mut db, 0xa1);
    let b = account(&mut db, 0xb2);
    let c = account(&mut db, 0xc3);
    let ten = 1_800_036_000;
    let mut client = State::new(G);
    let mut first = create(&a, Kind::Family);
    first.time = ten;
    let first = sign(first, &a.keys);
    let t = tx(&mut db);
    assert_eq!(create_in(&t, &first).unwrap(), Ok(G));
    t.commit().unwrap();
    client.accept(&first, &Family).unwrap();
    type Make = fn(&State, &[&Person; 3], u64) -> (usize, Entry);
    let steps: [Make; 5] = [
        |s, p, ten| (0, add(s, p[0], p[1], Role::Member, ten + 300)),
        |s, p, ten| (0, add(s, p[0], p[2], Role::Member, ten + 600)),
        |s, p, _| {
            let mut e = blank(s, p[0], Action::Role);
            e.member_id = Some(p[1].id);
            e.role = Some(Role::Organizer);
            (0, sign(e, &p[0].keys))
        },
        |s, p, _| {
            let mut e = blank(s, p[2], Action::Leave);
            e.member_id = Some(p[2].id);
            (2, sign(e, &p[2].keys))
        },
        |s, p, _| (1, rotate(s, p[1], 2)),
    ];
    let people = [&a, &b, &c];
    for (n, make) in steps.iter().enumerate() {
        let (by, e) = make(&client, &people, ten);
        let t = tx(&mut db);
        let seq = client.seq();
        let got = append_in(&t, G, people[by].id, Some(seq), &e).unwrap();
        t.commit().unwrap();
        assert_eq!(got, Ok(seq + 1), "entry {}", n + 2);
        client.accept(&e, &Family).unwrap();
        let server = stored(&db, &G).unwrap().unwrap();
        assert_eq!(server, client, "entry {}", n + 2);
        let role = |p: &Person| server.members.get(&p.id).map(|m| (m.role, m.joined));
        match server.seq() {
            3 => {
                assert_eq!(role(&a), Some((Role::Organizer, ten)));
                assert_eq!(role(&b), Some((Role::Member, ten + 300)));
                assert_eq!(role(&c), Some((Role::Member, ten + 600)));
            }
            4 => assert_eq!(role(&b), Some((Role::Organizer, ten + 300))),
            5 => {
                assert_eq!(role(&c), None);
                assert!(server.vaults[&V].rotation_due);
            }
            6 => {
                assert_eq!(server.vaults[&V].epoch(), 2);
                assert!(!server.vaults[&V].rotation_due);
            }
            _ => {}
        }
    }
    assert_eq!(rows(&db), (1, 6));
}

/// Ruling (8): the two tables of E18-S2 hold ids, numbers, the signed
/// record and its hash: no column for a name or an email.
#[test]
fn shr02_ruling8_group_rows_hold_no_name_or_email() {
    let scratch = Scratch::new();
    let db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let columns = |t: &str| -> Vec<String> {
        let mut q = db
            .prepare(&format!("SELECT name FROM pragma_table_info('{t}')"))
            .unwrap();
        q.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(
        columns("groups"),
        ["id", "kind", "vault", "head_seq", "head_hash"]
    );
    assert_eq!(
        columns("member_entries"),
        ["group_id", "seq", "record", "hash"]
    );
    assert_eq!(
        columns("group_members"),
        ["group_id", "account_id", "joined_seq", "removed_seq"]
    );
}

/// Ruling (2): a team `create` gets 403 and the server keeps no group
/// (`MSG-GROUP-NO-TEAMS` until E18-S6). Its creator as Owner (SHR-03.2's
/// word), and as Organizer: one Organizer meets the family limits of
/// step 7, so only step 6's no-teams rule refuses that one.
#[test]
fn shr02_8_a_team_create_is_refused_and_kept_nowhere() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let a = account(&mut db, 0xa1);
    let t = tx(&mut db);
    for role in [Role::Owner, Role::Organizer] {
        let mut e = create(&a, Kind::Team);
        e.role = Some(role);
        let e = sign(e, &a.keys);
        assert_eq!(create_in(&t, &e).unwrap(), Err(FORBIDDEN), "{role:?}");
    }
    t.commit().unwrap();
    assert_eq!(rows(&db), (0, 0));
}

// --- Round 2 (R2-5: the member index; R2-6: a store error) ---------------

/// An entry of `action` by `by` about `who`, unsigned.
fn about(state: &State, by: &Person, action: Action, who: &Person) -> Entry {
    let mut e = blank(state, by, action);
    e.member_id = Some(who.id);
    e
}

/// The member index of G: account to (joined seq, removal seq or none).
type Index = BTreeMap<AccountId, (u64, Option<u64>)>;

fn index_of(db: &Connection) -> Index {
    let mut q = db
        .prepare(
            "SELECT account_id, joined_seq, removed_seq FROM group_members WHERE group_id = ?1",
        )
        .unwrap();
    q.query_map([G.as_bytes()], |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, Option<i64>>(2)?,
        ))
    })
    .unwrap()
    .map(Result::unwrap)
    .map(|(a, j, out)| {
        let seq = |n: i64| u64::try_from(n).unwrap();
        (
            AccountId::from_bytes(a.try_into().unwrap()),
            (seq(j), out.map(seq)),
        )
    })
    .collect()
}

/// The index a replayed state gives, from the state alone: each ended
/// membership, oldest first, then each member now.
fn replayed(s: &State) -> Index {
    let mut out = Index::new();
    for p in &s.past {
        out.insert(p.account, (p.joined_seq, Some(p.left_seq)));
    }
    for (id, m) in &s.members {
        out.insert(*id, (m.joined_seq, None));
    }
    out
}

/// `make`'s entry on G's stored head, appended by `by` as the route does.
fn put(db: &mut Connection, by: &Person, make: &dyn Fn(&State) -> Entry) {
    let s = stored(db, &G).unwrap().unwrap();
    let e = make(&s);
    let got = append_tx(db, G, by.id, Some(s.seq()), &e).unwrap();
    assert_eq!(got, Ok(s.seq() + 1));
}

/// R2-5: after each entry of T24's list (create A, add B, add C, role B
/// Organizer, leave C, rotate V), then a removal (A removes B) and C added
/// again from a new invite, the member index equals the index the replayed
/// list gives, and the group list of A, B, C and an account never in G
/// names G (its kind and head) exactly when the replayed state lists that
/// account.
#[test]
fn e18_s2_r2_5_the_index_and_the_group_list_equal_the_replayed_state() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let a = account(&mut db, 0xa1);
    let b = account(&mut db, 0xb2);
    let c = account(&mut db, 0xc3);
    let never = AccountId::from_bytes([0xdd; 16]);
    let check = |db: &Connection| {
        let s = stored(db, &G).unwrap().unwrap();
        assert_eq!(index_of(db), replayed(&s), "after entry {}", s.seq());
        for who in [a.id, b.id, c.id, never] {
            let want = if s.members.contains_key(&who) {
                vec![GroupItem {
                    id: G,
                    kind: Kind::Family,
                    seq: s.seq(),
                }]
            } else {
                Vec::new()
            };
            assert_eq!(listed(db, &who).unwrap(), want, "after entry {}", s.seq());
        }
    };
    assert_eq!(
        create_tx(&mut db, &create(&a, Kind::Family)).unwrap(),
        Ok(G)
    );
    check(&db);
    put(&mut db, &a, &|s| add(s, &a, &b, Role::Member, 1));
    check(&db);
    put(&mut db, &a, &|s| add(s, &a, &c, Role::Member, 2));
    check(&db);
    put(&mut db, &a, &|s| {
        let mut e = about(s, &a, Action::Role, &b);
        e.role = Some(Role::Organizer);
        sign(e, &a.keys)
    });
    check(&db);
    put(&mut db, &c, &|s| {
        sign(about(s, &c, Action::Leave, &c), &c.keys)
    });
    check(&db);
    put(&mut db, &b, &|s| rotate(s, &b, 2));
    check(&db);
    put(&mut db, &a, &|s| {
        let mut e = about(s, &a, Action::Remove, &b);
        e.keys = vec![KeyCheck {
            vault_id: V,
            check: [3; HASH],
        }];
        sign(e, &a.keys)
    });
    check(&db);
    put(&mut db, &a, &|s| add_on(s, &a, &c, Role::Member, 3, 0x5c));
    check(&db);
    let want: Index = [(a.id, (1, None)), (b.id, (2, Some(7))), (c.id, (8, None))]
        .into_iter()
        .collect();
    assert_eq!(index_of(&db), want);
}

/// R2-5: the index row is written in the append's own transaction: a
/// refused append (a stale `If-Match`) leaves the index as it was, and when
/// the index write fails (a trigger of this connection refuses it) the
/// entry and the head are not stored either; then the same append goes in
/// with its row.
#[test]
fn e18_s2_r2_5_the_index_is_written_in_the_appends_transaction() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let a = account(&mut db, 0xa1);
    let b = account(&mut db, 0xb2);
    assert_eq!(
        create_tx(&mut db, &create(&a, Kind::Family)).unwrap(),
        Ok(G)
    );
    let before = index_of(&db);
    assert_eq!(before, [(a.id, (1, None))].into_iter().collect());
    let s = stored(&db, &G).unwrap().unwrap();
    let add_b = add(&s, &a, &b, Role::Member, 1);
    assert_eq!(
        append_tx(&mut db, G, a.id, Some(0), &add_b).unwrap(),
        Err(STALE)
    );
    assert_eq!(index_of(&db), before);
    db.execute_batch(
        "CREATE TEMP TRIGGER no_index BEFORE INSERT ON group_members \
         BEGIN SELECT RAISE(ABORT, 'refused by the test'); END;",
    )
    .unwrap();
    assert!(append_tx(&mut db, G, a.id, Some(1), &add_b).is_err());
    assert_eq!(rows(&db), (1, 1), "no entry without its index row");
    assert_eq!(stored(&db, &G).unwrap().unwrap().seq(), 1);
    assert_eq!(index_of(&db), before);
    db.execute_batch("DROP TRIGGER temp.no_index;").unwrap();
    assert_eq!(append_tx(&mut db, G, a.id, Some(1), &add_b).unwrap(), Ok(2));
    assert_eq!(index_of(&db)[&b.id], (2, None));
}

/// R2-5: a read of entries takes the caller's rights from the index and
/// reads only the rows it returns (at most 30), never the whole list: on a
/// list of 33 entries, `entries/1` reads 30 rows, `entries/31` 3 and
/// `entries/34` none; B, removed at 34, reads 33 and 34 with entry 34 as
/// the head (2 rows), gets 403 above it; an account never in G gets 404.
#[test]
fn e18_s2_r2_5_a_read_of_entries_reads_only_the_rows_it_returns() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let a = account(&mut db, 0xa1);
    let b = account(&mut db, 0xb2);
    assert_eq!(
        create_tx(&mut db, &create(&a, Kind::Family)).unwrap(),
        Ok(G)
    );
    put(&mut db, &a, &|s| add(s, &a, &b, Role::Member, 1));
    for n in 0..31u8 {
        put(&mut db, &a, &|s| rotate(s, &a, n));
    }
    let h33 = stored(&db, &G).unwrap().unwrap().head();
    assert_eq!(h33.0, 33);
    for (from, count) in [(1, 30), (31, 3), (34, 0)] {
        let (r, n) = rows_in(|| read(&db, &G, from, &a.id).unwrap().unwrap());
        let r = read_entries(&r).unwrap();
        let first = r.entries.first().map(|e| e.as_ref().unwrap().seq);
        assert_eq!(
            (r.entries.len(), first, r.head, n),
            (count, (count > 0).then_some(from), h33, count),
            "entries/{from}"
        );
    }
    put(&mut db, &a, &|s| {
        let mut e = about(s, &a, Action::Remove, &b);
        e.keys = vec![KeyCheck {
            vault_id: V,
            check: [9; HASH],
        }];
        sign(e, &a.keys)
    });
    put(&mut db, &a, &|s| rotate(s, &a, 10));
    let h34 = stored(&db, &G).unwrap().unwrap().hash_at(34).unwrap();
    let (r, n) = rows_in(|| read(&db, &G, 33, &b.id).unwrap().unwrap());
    let r = read_entries(&r).unwrap();
    assert_eq!((r.entries.len(), r.head, n), (2, (34, h34), 2));
    assert_eq!(read(&db, &G, 35, &b.id).unwrap(), Err(FORBIDDEN));
    let never = AccountId::from_bytes([0xdd; 16]);
    assert_eq!(read(&db, &G, 1, &never).unwrap(), Err(NOT_FOUND));
    assert_eq!(
        read(&db, &Id::from_bytes([0x62; 16]), 1, &a.id).unwrap(),
        Err(NOT_FOUND)
    );
}

/// R2-6: a store error in the key check is the server's (500), not a
/// refusal (403): a temporary table of the same name hides the accounts
/// table from this connection, so the read of the stored keys fails.
#[test]
fn e18_s2_r2_6_a_store_error_in_the_key_check_is_500_not_403() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let a = account(&mut db, 0xa1);
    db.execute_batch("CREATE TEMP TABLE accounts (id BLOB);")
        .unwrap();
    let e = create_tx(&mut db, &create(&a, Kind::Family)).expect_err("a store error");
    assert_eq!(failed(&e).status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(rows(&db), (0, 0));
    db.execute_batch("DROP TABLE temp.accounts;").unwrap();
    assert_eq!(
        create_tx(&mut db, &create(&a, Kind::Family)).unwrap(),
        Ok(G)
    );
}

/// R2-5's cost, a measurement (it asserts no time; printed as `R25COST`):
/// on the store alone, the median of 5 appends (each replays the stored
/// list and verifies every entry to check the new one) on lists of 1 to 5
/// entries and of 40 to 44; then, on 45 entries, the median of 5 reads of
/// `entries/1` and of 5 group lists (index, head and the rows returned).
#[test]
fn e18_s2_r2_5_cost_figures() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let a = account(&mut db, 0xa1);
    assert_eq!(
        create_tx(&mut db, &create(&a, Kind::Family)).unwrap(),
        Ok(G)
    );
    let append = |db: &mut Connection, n: u8| -> u128 {
        let s = stored(db, &G).unwrap().unwrap();
        let e = rotate(&s, &a, n);
        let t = Instant::now();
        let got = append_tx(db, G, a.id, Some(s.seq()), &e).unwrap();
        let took = t.elapsed().as_micros();
        assert_eq!(got, Ok(s.seq() + 1));
        took
    };
    let median = |mut v: Vec<u128>| {
        v.sort_unstable();
        v[v.len() / 2]
    };
    let early: Vec<u128> = (0..5).map(|n| append(&mut db, n)).collect();
    for n in 5..39 {
        append(&mut db, n);
    }
    let late: Vec<u128> = (39..44).map(|n| append(&mut db, n)).collect();
    assert_eq!(stored(&db, &G).unwrap().unwrap().seq(), 45);
    let reads: Vec<u128> = (0..5)
        .map(|_| {
            let t = Instant::now();
            read(&db, &G, 1, &a.id).unwrap().unwrap();
            t.elapsed().as_micros()
        })
        .collect();
    let lists: Vec<u128> = (0..5)
        .map(|_| {
            let t = Instant::now();
            assert_eq!(listed(&db, &a.id).unwrap().len(), 1);
            t.elapsed().as_micros()
        })
        .collect();
    eprintln!(
        "R25COST append on 1 to 5 entries: {} us; append on 40 to 44 entries: {} us; \
         entries/1 of 45: {} us; group list: {} us (medians of 5)",
        median(early),
        median(late),
        median(reads),
        median(lists)
    );
}

// The round 2 Checkers' cases the m42 lead rows adopt (E18-S3), and the
// shared vault's routes on the store (E18-S3).
mod c1r2;
mod c2;
mod shared;

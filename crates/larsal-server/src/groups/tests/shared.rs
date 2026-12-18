//! E18-S3 on the server's store: the wrap routes' answers (SHR-01.12), the
//! epochs it keeps (SHR-01 T05, T11), and the limits of m42 lead row 15
//! (SHR-02 T15): an entry at seq 257 and a fifth group. Each test names its
//! card row; each fails when its rule is undone.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::store::{Cas, Signed, cas};
use crate::wraps::{delete_in, missing_of, put_tx, wraps_of};
use larsal_crypto::wrap_record;
use larsal_proto::limits::MAX_WRAPS_REPLY;
use larsal_proto::members::Family;
use larsal_proto::routes::Precondition;
use larsal_proto::share::{Named, read_missing, read_wraps, wraps_reply};

/// A family `create` of group `g` with first vault `v`, by `a`.
fn create_gv(a: &Person, g: Id, v: Id) -> Entry {
    let mut e = blank(&State::new(g), a, Action::Create);
    e.kind = Some(Kind::Family);
    e.member_id = Some(a.id);
    e.identity_key = a.keys.identity_public_key().to_vec();
    e.kem_key = a.keys.kem_public_key().to_vec();
    e.kem_signature = a.keys.kem_signature(a.id.as_bytes()).unwrap();
    e.role = Some(Role::Organizer);
    e.vault_id = Some(v);
    e.keys = vec![KeyCheck {
        vault_id: v,
        check: [1; HASH],
    }];
    sign(e, &a.keys)
}

/// `by`'s removal of `who`, naming V with key check `[n; 32]`.
fn removal(s: &State, by: &Person, who: &Person, n: u8) -> Entry {
    let mut e = about(s, by, Action::Remove, who);
    e.keys = vec![KeyCheck {
        vault_id: V,
        check: [n; HASH],
    }];
    sign(e, &by.keys)
}

/// A hybrid wrap record from `by` to `to`'s receiving key, as JSON.
fn record(by: &Person, to: &Person) -> Vec<u8> {
    let w = wrap_record::make(
        to.keys.kem_public_key(),
        b"demo wrap info",
        &[5; 32],
        *by.id.as_bytes(),
        by.keys.identity_private_key(),
    )
    .unwrap();
    larsal_proto::wrap::to_json(&w)
}

fn wrap_rows(db: &Connection) -> Vec<(Vec<u8>, i64)> {
    db.prepare("SELECT member_id, epoch FROM group_wraps ORDER BY epoch, member_id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// SHR-01 T10 (SHR-01.12) on the store: G holds create A (V at 1), add B,
/// add C, remove C (V at 2); X was never a member. PUT a wrap as X: 404;
/// as C: 403; as A for X (may not read V): 403; for epoch 1: 403; as B (a
/// Member) for A: 403; as A for B: 204. DELETE B's wrap as A: 403; as B:
/// 204 (and again: 204; and at an epoch no row can hold, 2^64 - 1: 204,
/// R3-8). `GET …/wraps` as C: 403, as X: 404, as B: its
/// wrap. `GET …/wraps/missing` as B: 403; as A: A and B at epoch 2 once B
/// deleted its wrap; another group: 404. A refused request stores nothing.
#[test]
fn shr01_t10_the_wrap_routes_answer_from_the_stored_list() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let a = account(&mut db, 0xa1);
    let b = account(&mut db, 0xb2);
    let c = account(&mut db, 0xc3);
    let x = account(&mut db, 0xe7);
    assert_eq!(
        create_tx(&mut db, &create(&a, Kind::Family)).unwrap(),
        Ok(G)
    );
    put(&mut db, &a, &|s| add(s, &a, &b, Role::Member, 1));
    put(&mut db, &a, &|s| add(s, &a, &c, Role::Member, 2));
    put(&mut db, &a, &|s| removal(s, &a, &c, 2));
    let s = stored(&db, &G).unwrap().unwrap();
    assert_eq!(s.vaults[&V].epoch(), 2);
    let path = |e: u64, to: &Person| (G, V, e, to.id);
    let cases = [
        ("never a member", path(2, &b), &x, NOT_FOUND),
        ("a former member", path(2, &b), &c, FORBIDDEN),
        ("a recipient who may not read V", path(2, &x), &a, FORBIDDEN),
        ("an epoch that is not V's", path(1, &b), &a, FORBIDDEN),
        ("a Member", path(2, &a), &b, FORBIDDEN),
    ];
    for (name, p, by, want) in cases {
        assert_eq!(
            put_tx(&mut db, p, &by.id, &record(by, &b)).unwrap(),
            Err(want),
            "{name}"
        );
        assert!(wrap_rows(&db).is_empty(), "{name}: nothing stored");
    }
    assert_eq!(
        put_tx(&mut db, path(2, &b), &a.id, &record(&a, &b)).unwrap(),
        Ok(Vec::new())
    );
    assert_eq!(wrap_rows(&db), [(b.id.as_bytes().to_vec(), 2)]);
    for (who, want) in [(&c, Err(FORBIDDEN)), (&x, Err(NOT_FOUND))] {
        assert_eq!(wraps_of(&db, &G, &who.id).unwrap().map(|_| ()), want);
    }
    let got = read_wraps(&wraps_of(&db, &G, &b.id).unwrap().unwrap()).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].as_ref().map(|w| (w.vault_id, w.epoch)), Ok((V, 2)));
    assert_eq!(delete_in(&db, path(2, &b), &a.id).unwrap(), Err(FORBIDDEN));
    assert_eq!(wrap_rows(&db).len(), 1, "A may not delete B's wrap");
    for e in [2, 2, u64::MAX] {
        assert_eq!(delete_in(&db, path(e, &b), &b.id).unwrap(), Ok(Vec::new()));
    }
    assert!(wrap_rows(&db).is_empty());
    assert_eq!(
        missing_of(&db, &G, &b.id).unwrap().map(|_| ()),
        Err(FORBIDDEN)
    );
    assert_eq!(
        missing_of(&db, &G, &c.id).unwrap().map(|_| ()),
        Err(FORBIDDEN)
    );
    assert_eq!(
        missing_of(&db, &G, &x.id).unwrap().map(|_| ()),
        Err(NOT_FOUND)
    );
    let other = Id::from_bytes([0x62; 16]);
    assert_eq!(
        missing_of(&db, &other, &a.id).unwrap().map(|_| ()),
        Err(NOT_FOUND)
    );
    assert_eq!(
        wraps_of(&db, &other, &a.id).unwrap().map(|_| ()),
        Err(NOT_FOUND)
    );
    let missing = read_missing(&missing_of(&db, &G, &a.id).unwrap().unwrap()).unwrap();
    let mut who: Vec<(AccountId, u64)> = missing.iter().map(|m| (m.member_id, m.epoch)).collect();
    who.sort();
    let mut want = vec![(a.id, 2), (b.id, 2)];
    want.sort();
    assert_eq!(who, want);
    assert!(missing.iter().all(|m| m.vault_id == V));
}

/// SHR-01 T11 (SHR-01.12): V moves from epoch 1 to 2 to 3, with wraps for A
/// and B stored at each epoch: the server keeps the rows of epochs 2 and 3
/// only.
#[test]
fn shr01_t11_the_server_keeps_the_current_and_previous_epoch() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let a = account(&mut db, 0xa1);
    let b = account(&mut db, 0xb2);
    assert_eq!(
        create_tx(&mut db, &create(&a, Kind::Family)).unwrap(),
        Ok(G)
    );
    put(&mut db, &a, &|s| add(s, &a, &b, Role::Member, 1));
    for epoch in 1..=3u64 {
        if epoch > 1 {
            put(&mut db, &a, &|s| {
                rotate(s, &a, u8::try_from(epoch).unwrap())
            });
        }
        for to in [&a, &b] {
            let p = (G, V, epoch, to.id);
            assert_eq!(
                put_tx(&mut db, p, &a.id, &record(&a, to)).unwrap(),
                Ok(Vec::new())
            );
        }
    }
    let epochs: Vec<i64> = wrap_rows(&db).iter().map(|(_, e)| *e).collect();
    assert_eq!(epochs, [2, 2, 3, 3]);
}

/// SHR-01 T05 (SHR-01.6) on the server and on a client: create (V at 1),
/// add B, add C, remove C (names V), add D, rotate V: V's epoch after each
/// entry is 1, 1, 1, 2, 2, 3 in the state the server derives from its
/// stored rows and in the state a client derives from the same entries.
#[test]
fn shr01_t05_epochs_on_the_server_and_a_client() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let [a, b, c, d] = [0xa1, 0xb2, 0xc3, 0xd4].map(|n| account(&mut db, n));
    let first = create(&a, Kind::Family);
    assert_eq!(create_tx(&mut db, &first).unwrap(), Ok(G));
    let mut client = State::new(G);
    client.accept(&first, &Family).unwrap();
    let mut epochs = vec![(
        stored(&db, &G).unwrap().unwrap().vaults[&V].epoch(),
        client.vaults[&V].epoch(),
    )];
    let steps: [&dyn Fn(&State) -> Entry; 5] = [
        &|s| add(s, &a, &b, Role::Member, 1),
        &|s| add(s, &a, &c, Role::Member, 2),
        &|s| removal(s, &a, &c, 2),
        &|s| add(s, &a, &d, Role::Member, 3),
        &|s| rotate(s, &a, 3),
    ];
    for make in steps {
        let s = stored(&db, &G).unwrap().unwrap();
        let e = make(&s);
        assert_eq!(
            append_tx(&mut db, G, a.id, Some(s.seq()), &e).unwrap(),
            Ok(s.seq() + 1)
        );
        client.accept(&e, &Family).unwrap();
        epochs.push((
            stored(&db, &G).unwrap().unwrap().vaults[&V].epoch(),
            client.vaults[&V].epoch(),
        ));
    }
    let want: Vec<(u64, u64)> = [1, 1, 1, 2, 2, 3].iter().map(|&e| (e, e)).collect();
    assert_eq!(epochs, want);
}

/// m42 lead row 15, SHR-02 T15 (SHR-03.4's <N>, D-SHR02-3 (a)): a list holds
/// at most 256 entries. Entries 2 to 255 are stored as an append stores
/// them (without 254 replays); entry 256 goes through the route (201); an
/// entry at seq 257 gets 403 and nothing is stored.
#[test]
fn shr02_t15_row15_an_entry_at_seq_257_is_refused_with_403() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let a = account(&mut db, 0xa1);
    assert_eq!(
        create_tx(&mut db, &create(&a, Kind::Family)).unwrap(),
        Ok(G)
    );
    let mut s = stored(&db, &G).unwrap().unwrap();
    let t = tx(&mut db);
    for n in 2..=255u64 {
        let e = rotate(&s, &a, u8::try_from(n % 250).unwrap());
        s.accept(&e, &Family).unwrap();
        insert(&t, &G, &e, &s).unwrap();
    }
    t.commit().unwrap();
    put(&mut db, &a, &|s| rotate(s, &a, 9));
    let s = stored(&db, &G).unwrap().unwrap();
    assert_eq!(s.seq(), 256);
    let e = rotate(&s, &a, 10);
    assert_eq!(
        append_tx(&mut db, G, a.id, Some(256), &e).unwrap(),
        Err(FORBIDDEN)
    );
    assert_eq!(rows(&db), (1, 256));
    assert_eq!(stored(&db, &G).unwrap().unwrap().seq(), 256);
}

/// m42 lead row 15, SHR-02 T15 (SHR-02.8's <G>, D-SHR02-3 (a)): B is a
/// current member of four groups (its own). A's `add` of B to G, and B's
/// own `create` of a fifth group, would each make B a member of a fifth: 403
/// for both, nothing stored. Once B has left one group, the add is stored.
#[test]
fn shr02_t15_row15_a_fifth_group_is_refused_for_an_add_and_a_create() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let a = account(&mut db, 0xa1);
    let b = account(&mut db, 0xb2);
    let group = |n: u8| {
        (
            Id::from_bytes([0x10 + n; 16]),
            Id::from_bytes([0x20 + n; 16]),
        )
    };
    for n in 1..=4u8 {
        let (g, v) = group(n);
        assert_eq!(create_tx(&mut db, &create_gv(&b, g, v)).unwrap(), Ok(g));
    }
    assert_eq!(listed(&db, &b.id).unwrap().len(), 4);
    assert_eq!(
        create_tx(&mut db, &create(&a, Kind::Family)).unwrap(),
        Ok(G)
    );
    let s = stored(&db, &G).unwrap().unwrap();
    let e = add(&s, &a, &b, Role::Member, 1);
    let before = rows(&db);
    assert_eq!(
        append_tx(&mut db, G, a.id, Some(1), &e).unwrap(),
        Err(FORBIDDEN)
    );
    let (g5, v5) = group(5);
    assert_eq!(
        create_tx(&mut db, &create_gv(&b, g5, v5)).unwrap(),
        Err(FORBIDDEN)
    );
    assert_eq!(rows(&db), before, "nothing stored");
    assert_eq!(listed(&db, &b.id).unwrap().len(), 4);
    let (g1, _) = group(1);
    let s1 = stored(&db, &g1).unwrap().unwrap();
    let leave = sign(about(&s1, &b, Action::Leave, &b), &b.keys);
    assert_eq!(
        append_tx(&mut db, g1, b.id, Some(1), &leave).unwrap(),
        Ok(2)
    );
    assert_eq!(append_tx(&mut db, G, a.id, Some(1), &e).unwrap(), Ok(2));
    assert_eq!(listed(&db, &b.id).unwrap().len(), 4);
}

/// SHR-01.12's last sentence (SHR-04.5): A wraps V's key to B and C; A's
/// removal of C deletes C's wrap rows in the same transaction, B's stay; a
/// `leave` of B then deletes B's.
#[test]
fn shr01_12_a_former_readers_wraps_go_with_it() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let [a, b, c] = [0xa1, 0xb2, 0xc3].map(|n| account(&mut db, n));
    assert_eq!(
        create_tx(&mut db, &create(&a, Kind::Family)).unwrap(),
        Ok(G)
    );
    put(&mut db, &a, &|s| add(s, &a, &b, Role::Member, 1));
    put(&mut db, &a, &|s| add(s, &a, &c, Role::Member, 2));
    for to in [&a, &b, &c] {
        assert_eq!(
            put_tx(&mut db, (G, V, 1, to.id), &a.id, &record(&a, to)).unwrap(),
            Ok(Vec::new())
        );
    }
    put(&mut db, &a, &|s| removal(s, &a, &c, 2));
    let ids =
        |db: &Connection| -> Vec<Vec<u8>> { wrap_rows(db).into_iter().map(|(m, _)| m).collect() };
    let mut want = vec![a.id.as_bytes().to_vec(), b.id.as_bytes().to_vec()];
    want.sort();
    assert_eq!(ids(&db), want);
    put(&mut db, &b, &|s| {
        sign(about(s, &b, Action::Leave, &b), &b.keys)
    });
    assert_eq!(ids(&db), [a.id.as_bytes().to_vec()]);
}

/// LD-674 (a) on the store: a record of another suite that is in the table
/// anyway (written past the PUT route, which refuses it with 400) is never
/// relayed: `GET …/wraps` gives B's hybrid wrap only.
#[test]
fn ld674_a_only_the_hybrid_suite_is_relayed() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let [a, b] = [0xa1, 0xb2].map(|n| account(&mut db, n));
    assert_eq!(
        create_tx(&mut db, &create(&a, Kind::Family)).unwrap(),
        Ok(G)
    );
    put(&mut db, &a, &|s| add(s, &a, &b, Role::Member, 1));
    assert_eq!(
        put_tx(&mut db, (G, V, 1, b.id), &a.id, &record(&a, &b)).unwrap(),
        Ok(Vec::new())
    );
    let mut other = larsal_proto::wrap::read(&record(&a, &b)).unwrap();
    other.suite = [0x20, 1, 3];
    let other_vault = Id::from_bytes([0x77; 16]);
    db.execute(
        "INSERT INTO group_wraps (group_id, vault_id, epoch, member_id, record) VALUES (?1, ?2, 1, ?3, ?4)",
        rusqlite::params![G.as_bytes(), other_vault.as_bytes(), b.id.as_bytes(), larsal_proto::wrap::to_json(&other)],
    )
    .unwrap();
    assert_eq!(wrap_rows(&db).len(), 2);
    let got = read_wraps(&wraps_of(&db, &G, &b.id).unwrap().unwrap()).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].as_ref().map(|w| (w.vault_id, w.epoch)), Ok((V, 1)));
}

/// SHR-03.11 step 4 and SHR-04.5 inside the write: an entry is stored while
/// the body of an upload still arrives, after the check that answers 412
/// early and before the version is written. B's PUT passed that check at head
/// 2; A's removal of B makes head 3: B's version is not stored. Nor is one
/// that names head 3 with another hash, or with another group; A's own at
/// head 3 is.
#[test]
fn shr03_11_an_entry_stored_while_the_body_arrives_refuses_the_upload() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let [a, b] = [0xa1, 0xb2].map(|n| account(&mut db, n));
    assert_eq!(
        create_tx(&mut db, &create(&a, Kind::Family)).unwrap(),
        Ok(G)
    );
    put(&mut db, &a, &|s| add(s, &a, &b, Role::Member, 1));
    let named = |s: &State| Named {
        group: G,
        epoch: s.vaults[&V].epoch(),
        head: s.head(),
    };
    let write = |db: &mut Connection, want, who: &Person, n: Named| {
        let signed = Signed {
            uploader: who.id,
            signature: vec![7; 3373],
            shared: Some(n),
        };
        cas(db, &V, &a.id, want, 3, &[9; 32], Some(&signed))
            .unwrap()
            .0
    };
    let at2 = named(&stored(&db, &G).unwrap().unwrap());
    assert_eq!(write(&mut db, Precondition::Create, &a, at2), Cas::Done(1));
    put(&mut db, &a, &|s| removal(s, &a, &b, 2));
    let at3 = named(&stored(&db, &G).unwrap().unwrap());
    let mut other_hash = at3;
    other_hash.head.1[0] ^= 1;
    let mut other_group = at3;
    other_group.group = Id::from_bytes([0x62; 16]);
    let next = Precondition::Update(Some(1));
    for (what, who, n) in [
        ("a removed member's", &b, at2),
        ("another hash", &a, other_hash),
        ("another group", &a, other_group),
    ] {
        assert_eq!(write(&mut db, next, who, n), Cas::Conflict, "{what}");
    }
    assert_eq!(store::current(&db, &V).unwrap().unwrap().version, 1);
    assert_eq!(write(&mut db, next, &a, at3), Cas::Done(2));
}

/// SYN-02.4 step 4, SHR-03.11: a personal create of V asked whether a group
/// has V, and none had; A's `create` of G with V is stored before that
/// personal create writes: refused inside the write, and V has one row, G's.
/// G's own version 1 is then stored.
#[test]
fn shr03_11_a_groups_vault_id_is_free_for_no_personal_create() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let [a, b] = [0xa1, 0xb2].map(|n| account(&mut db, n));
    assert_eq!(store::vault_group(&db, &V).unwrap(), None);
    assert!(store::current(&db, &V).unwrap().is_none());
    assert_eq!(
        create_tx(&mut db, &create(&a, Kind::Family)).unwrap(),
        Ok(G)
    );
    let write = |db: &mut Connection, who: &Person, shared: Option<Named>| {
        let signed = Signed {
            uploader: who.id,
            signature: vec![7; 3373],
            shared,
        };
        let want = Precondition::Create;
        cas(db, &V, &who.id, want, 3, &[9; 32], Some(&signed))
            .unwrap()
            .0
    };
    assert_eq!(write(&mut db, &b, None), Cas::Conflict);
    assert!(store::current(&db, &V).unwrap().is_none());
    assert_eq!(store::vault_group(&db, &V).unwrap(), Some(G));
    let s = stored(&db, &G).unwrap().unwrap();
    let first = Named {
        group: G,
        epoch: 1,
        head: s.head(),
    };
    assert_eq!(write(&mut db, &a, Some(first)), Cas::Done(1));
    assert_eq!(store::current(&db, &V).unwrap().unwrap().account, a.id);
}

/// SHR-01.17 on the server (LD-671): `GET …/wraps` never sends a reply over
/// 4 MiB. B's rows (written past the PUT route, one hybrid record per
/// vault) up to the most a 4 MiB reply holds are sent whole; with one row
/// more the route fails (500, as `failed` answers every store error) and
/// sends nothing.
#[test]
fn shr01_17_the_server_never_sends_a_wraps_reply_over_4_mib() {
    let scratch = Scratch::new();
    let mut db = store::open(&scratch.0.join("store.sqlite")).unwrap();
    let [a, b] = [0xa1, 0xb2].map(|n| account(&mut db, n));
    assert_eq!(
        create_tx(&mut db, &create(&a, Kind::Family)).unwrap(),
        Ok(G)
    );
    put(&mut db, &a, &|s| add(s, &a, &b, Role::Member, 1));
    let one = record(&a, &b);
    let vault = |n: usize| {
        let mut id = [0; 16];
        id[8..].copy_from_slice(&u64::try_from(n).unwrap().to_be_bytes());
        Id::from_bytes(id)
    };
    let items = |n: usize| -> Vec<(Id, u64, Vec<u8>)> {
        (0..n).map(|i| (vault(i), 1, one.clone())).collect()
    };
    // Every item has the same size, so the reply grows by the same step.
    let (r1, r2) = (wraps_reply(&items(1)).len(), wraps_reply(&items(2)).len());
    let most = (MAX_WRAPS_REPLY - (r1 - (r2 - r1))) / (r2 - r1);
    assert!(wraps_reply(&items(most)).len() <= MAX_WRAPS_REPLY);
    assert!(wraps_reply(&items(most + 1)).len() > MAX_WRAPS_REPLY);
    let insert = |db: &Connection, n: usize| {
        db.execute(
            "INSERT INTO group_wraps (group_id, vault_id, epoch, member_id, record) VALUES (?1, ?2, 1, ?3, ?4)",
            rusqlite::params![G.as_bytes(), vault(n).as_bytes(), b.id.as_bytes(), one],
        )
        .unwrap();
    };
    let tx = db.transaction().unwrap();
    for n in 0..most {
        insert(&tx, n);
    }
    tx.commit().unwrap();
    let body = wraps_of(&db, &G, &b.id).unwrap().unwrap();
    assert!(body.len() <= MAX_WRAPS_REPLY);
    assert_eq!(read_wraps(&body).unwrap().len(), most);
    insert(&db, most);
    assert!(wraps_of(&db, &G, &b.id).is_err(), "a reply over 4 MiB");
}

//! E18-S2: the entry record, `M`, the hash, the list code and SHR-02.6's
//! steps on the shared code (client and server run these same functions).
//! Each test names its card row; each fails when its rule is undone.

// Rust rule 4 exempts tests; clippy.toml has no test switch for this lint.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use larsal_crypto::account::AccountKeys;
use larsal_crypto::secret::SecretBytes;
use larsal_crypto::sign::ed25519_sign;

/// A demo account: its id and its keys.
struct Person {
    id: Id,
    keys: AccountKeys,
}

fn person(n: u8) -> Person {
    Person {
        id: Id::from_bytes([n; 16]),
        keys: AccountKeys::new().unwrap(),
    }
}

const G: Id = Id::from_bytes([0x61; 16]);
const V: Id = Id::from_bytes([0x76; 16]);
/// 10:00 on the signer's clock (T24).
const T0: u64 = 1_800_000_000;

fn check(n: u8) -> [u8; HASH] {
    [n; HASH]
}

/// An entry of `action` on `state`'s head, every optional field empty.
fn blank(state: &State, signer: &Person, action: Action) -> Entry {
    let (seq, prev) = state.head();
    Entry {
        group_id: state.group_id,
        seq: seq + 1,
        prev,
        time: T0,
        signer: signer.id,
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
        signature: vec![0; SIGNATURE],
    }
}

fn sign(mut e: Entry, by: &Person) -> Entry {
    e.signature =
        pq::composite_sign(by.keys.identity_private_key(), &e.message().unwrap()).unwrap();
    e
}

fn create(state: &State, a: &Person) -> Entry {
    let mut e = blank(state, a, Action::Create);
    e.kind = Some(Kind::Family);
    e.member_id = Some(a.id);
    e.identity_key = a.keys.identity_public_key().to_vec();
    e.kem_key = a.keys.kem_public_key().to_vec();
    e.kem_signature = a.keys.kem_signature(a.id.as_bytes()).unwrap();
    e.role = Some(Role::Organizer);
    e.vault_id = Some(V);
    e.keys = vec![KeyCheck {
        vault_id: V,
        check: check(1),
    }];
    sign(e, a)
}

/// `by`'s `add` of `who` with `who`'s consent for this group and `invite`.
fn add(state: &State, by: &Person, who: &Person, role: Role, invite: u8) -> Entry {
    add_as(state, by, who.id, &who.keys, role, invite)
}

/// An `add` of account `id` holding `keys`, with its binding and consent.
fn add_as(state: &State, by: &Person, id: Id, keys: &AccountKeys, role: Role, invite: u8) -> Entry {
    let mut e = blank(state, by, Action::Add);
    let invite = Id::from_bytes([invite; 16]);
    e.member_id = Some(id);
    e.identity_key = keys.identity_public_key().to_vec();
    e.kem_key = keys.kem_public_key().to_vec();
    e.kem_signature = keys.kem_signature(id.as_bytes()).unwrap();
    e.role = Some(role);
    e.invite_id = Some(invite);
    let consent =
        consent_message(&state.group_id, &invite, &id, &e.identity_key, role, &by.id).unwrap();
    e.consent = pq::composite_sign(keys.identity_private_key(), &consent).unwrap();
    sign(e, by)
}

fn about(state: &State, by: &Person, action: Action, who: &Person) -> Entry {
    let mut e = blank(state, by, action);
    e.member_id = Some(who.id);
    e
}

fn keys(n: u8) -> Vec<KeyCheck> {
    vec![KeyCheck {
        vault_id: V,
        check: check(n),
    }]
}

/// A family: A (Organizer) made it, B and C are Members. Head at seq 3.
fn family() -> (State, [Person; 4]) {
    let people = [person(0xa1), person(0xb2), person(0xc3), person(0xd4)];
    let [a, b, c, _] = &people;
    let mut s = State::new(G);
    s.accept(&create(&s, a), &Family).unwrap();
    s.accept(&add(&s, a, b, Role::Member, 1), &Family).unwrap();
    s.accept(&add(&s, a, c, Role::Member, 2), &Family).unwrap();
    (s, people)
}

/// The step at which `$s` refuses `$e`, and `$s` unchanged.
macro_rules! refused {
    ($s:ident, $e:expr) => {{
        let e: &Entry = $e;
        refused_entry(&mut $s, e)
    }};
}

fn refused_entry(s: &mut State, e: &Entry) -> u8 {
    let before = s.clone();
    let step = s.accept(e, &Family).unwrap_err().0;
    assert_eq!(*s, before, "a refused entry changes nothing");
    step
}

// --- T01: the known value -------------------------------------------------

/// The `add` of T01, made once with Larsal (real composite signatures from
/// the fixed seeds below) and kept as written: ids of 0x01 to 0x04 bytes,
/// seq 2, time 1,800,000,000.
const T01: &str = include_str!("../../testdata/shr02-t01-add.json");
/// SHA-256 of `M`, the entry hash and the list code of T01, computed by
/// proof/shr02_t01_known_value.py (Python `struct` and `hashlib` over
/// CRY-04.2's field list), not by Larsal.
const T01_M_SHA256: &str = "15b25a5f8a4ade06685bcfdfb11827fd3f633159defe3ffb5be134c660f257c8";
const T01_HASH: &str = "2829b6e2dcb406523d954680fb27fb983ef149a7da3f5b9dcba0f81217967b8f";
const T01_CODE: u32 = 531_772;

fn fixed(seed: u8, n: usize) -> SecretBytes {
    SecretBytes::new(vec![seed; n])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Prints T01's record (run once with `--ignored --nocapture`; its output
/// is testdata/shr02-t01-add.json).
#[test]
#[ignore = "makes T01's testdata once"]
fn shr02_t01_make_the_record() {
    let (a_key, d_key, d_kem) = (fixed(0x11, 64), fixed(0x22, 64), fixed(0x33, 32));
    let (g, a, d, invite) = (
        Id::from_bytes([1; 16]),
        Id::from_bytes([2; 16]),
        Id::from_bytes([3; 16]),
        Id::from_bytes([4; 16]),
    );
    let identity = pq::identity_public(&d_key).unwrap();
    let kem = pq::xwing_public(&d_kem).unwrap();
    let binding = field_list(&[b"sync-kem-key-v1", d.as_bytes(), &kem]).unwrap();
    let consent = consent_message(&g, &invite, &d, &identity, Role::Member, &a).unwrap();
    let mut e = Entry {
        group_id: g,
        seq: 2,
        prev: [5; HASH],
        time: 1_800_000_000,
        signer: a,
        action: Action::Add,
        kind: None,
        member_id: Some(d),
        kem_signature: pq::composite_sign(&d_key, &binding).unwrap(),
        identity_key: identity,
        kem_key: kem,
        role: Some(Role::Member),
        vault_id: None,
        right: None,
        invite_id: Some(invite),
        consent: pq::composite_sign(&d_key, &consent).unwrap(),
        keys: vec![KeyCheck {
            vault_id: Id::from_bytes([6; 16]),
            check: [7; HASH],
        }],
        signature: Vec::new(),
    };
    e.signature = pq::composite_sign(&a_key, &e.message().unwrap()).unwrap();
    println!("{}", String::from_utf8(e.to_json()).unwrap());
}

#[test]
fn shr02_t01_known_value_of_m_the_hash_and_the_code() {
    let bytes = T01.trim_end().as_bytes();
    let e = Entry::read(bytes).unwrap();
    assert_eq!(e.to_json(), bytes, "the record is written as read");
    let m = e.message().unwrap();
    assert_eq!(hex(sha256(&[&m]).expose()), T01_M_SHA256);
    let hash = e.hash().unwrap();
    assert_eq!(hex(&hash), T01_HASH);
    assert_eq!(list_code(&e.group_id, e.seq, &hash).unwrap(), T01_CODE);
    // CRY-05.5 through E25-S2's verified functions: the signer's, the
    // binding and the consent, each with the keys of the fixed seeds.
    let a_public = pq::identity_public(&fixed(0x11, 64)).unwrap();
    pq::composite_verify(&a_public, &m, &e.signature).unwrap();
    assert_eq!(
        e.identity_key,
        pq::identity_public(&fixed(0x22, 64)).unwrap()
    );
    assert_eq!(e.kem_key, pq::xwing_public(&fixed(0x33, 32)).unwrap());
    let d = e.member_id.unwrap();
    check_kem_binding(&e.identity_key, d.as_bytes(), &e.kem_key, &e.kem_signature).unwrap();
    let consent = consent_message(
        &e.group_id,
        &e.invite_id.unwrap(),
        &d,
        &e.identity_key,
        Role::Member,
        &e.signer,
    )
    .unwrap();
    pq::composite_verify(&e.identity_key, &consent, &e.consent).unwrap();
}

// --- SHR-02.4: the record --------------------------------------------------

#[test]
fn shr02_4_record_round_trips_and_unused_fields_are_empty() {
    let (s, [ref a, ref b, ..]) = family();
    let e = sign(
        {
            let mut e = about(&s, a, Action::Remove, b);
            e.keys = keys(2);
            e
        },
        a,
    );
    let json = e.to_json();
    assert_eq!(Entry::read(&json).unwrap(), e);
    let text = String::from_utf8(json).unwrap();
    for empty in [
        "kind",
        "identity_key",
        "role",
        "vault_id",
        "right",
        "consent",
    ] {
        assert!(text.contains(&format!("\"{empty}\":\"\"")), "{empty}");
    }
    // A field the action does not use, holding a value: step 1.
    let mut bad = e.clone();
    bad.role = Some(Role::Member);
    assert_eq!(Entry::read(&bad.to_json()), Err(Error::Invalid("role")));
    // A field the action uses, empty: step 1.
    let mut bad = e.clone();
    bad.member_id = None;
    assert_eq!(
        Entry::read(&bad.to_json()),
        Err(Error::Invalid("member_id"))
    );
    // `Add` with a capital A, and an unknown role word.
    let swap = |from: &str, to: &str| text.replacen(from, to, 1).into_bytes();
    assert_eq!(
        Entry::read(&swap("\"action\":\"remove\"", "\"action\":\"Remove\"")),
        Err(Error::Invalid("action"))
    );
    assert_eq!(
        Entry::read(&swap("\"kind\":\"\"", "\"kind\":\"Family\"")),
        Err(Error::Invalid("kind"))
    );
    // A missing field.
    let mut map = json::from_slice_unique(text.as_bytes()).unwrap();
    if let Value::Object(m) = &mut map {
        m.remove("right");
    }
    assert_eq!(
        Entry::read(json::to_string(&map).as_bytes()),
        Err(Error::Missing("right"))
    );
}

#[test]
fn shr02_edge_keys_not_sorted_by_vault_id_refused_at_step_1() {
    let (s, [ref a, ref b, ..]) = family();
    let mut e = about(&s, a, Action::Remove, b);
    e.keys = vec![
        KeyCheck {
            vault_id: Id::from_bytes([9; 16]),
            check: check(1),
        },
        KeyCheck {
            vault_id: Id::from_bytes([8; 16]),
            check: check(1),
        },
    ];
    let e = sign(e, a);
    assert_eq!(Entry::read(&e.to_json()), Err(Error::Invalid("keys")));
    let mut s = s;
    assert_eq!(refused!(s, &e), 1);
}

// --- SHR-02.6: the steps -----------------------------------------------------

/// T02: a Member's `add` is refused at step 6.
#[test]
fn shr02_t02_step6_a_member_may_not_add() {
    let (mut s, [_, ref b, _, ref d]) = family();
    assert_eq!(refused!(s, &add(&s, b, d, Role::Member, 9)), 6);
}

/// T03: a gap (seq 5 on head 3) is refused at step 2.
#[test]
fn shr02_t03_step2_a_gap() {
    let (mut s, [ref a, ..]) = family();
    let mut e = blank(&s, a, Action::Rotate);
    e.seq = 5;
    e.vault_id = Some(V);
    e.keys = keys(2);
    assert_eq!(refused!(s, &sign(e, a)), 2);
}

/// T04: one changed byte of `prev` is refused at step 2.
#[test]
fn shr02_t04_step2_a_changed_prev() {
    let (mut s, [ref a, ..]) = family();
    let mut e = blank(&s, a, Action::Rotate);
    e.prev[7] ^= 1;
    e.vault_id = Some(V);
    e.keys = keys(2);
    assert_eq!(refused!(s, &sign(e, a)), 2);
    // Another group's id, and a seq already taken, are step 2 too.
    let mut e = blank(&s, a, Action::Rotate);
    e.group_id = Id::from_bytes([0x62; 16]);
    e.vault_id = Some(V);
    e.keys = keys(2);
    assert_eq!(refused!(s, &sign(e, a)), 2);
}

/// T21 and SHR-02's edge case: a second `create`, and a `create` at seq 2,
/// are refused at step 3; so is a first entry that is not a `create`, and
/// a `create` whose signer is not its member.
#[test]
fn shr02_t21_step3_one_create_and_only_first() {
    let (mut s, [ref a, ref b, ..]) = family();
    let mut again = create(&s, a);
    again.seq = 4;
    let again = sign(again, a);
    assert_eq!(refused!(s, &again), 3);
    let mut empty = State::new(G);
    let mut first = blank(&empty, a, Action::Rotate);
    first.vault_id = Some(V);
    first.keys = keys(1);
    assert_eq!(refused!(empty, &sign(first, a)), 3);
    let mut other = create(&empty, a);
    other.signer = b.id;
    let other = sign(other, b);
    assert_eq!(refused!(empty, &other), 3);
}

/// SHR-02's edge case: an entry signed by a member removed before is refused
/// at step 4 (the signer is not in the state before); a signature by
/// another member's key, and one changed bit, too.
#[test]
fn shr02_6_step4_signer_key_in_the_state_before() {
    let (mut s, [ref a, ref b, ref c, _]) = family();
    let mut e = about(&s, a, Action::Remove, c);
    e.keys = keys(2);
    s.accept(&sign(e, a), &Family).unwrap();
    let mut late = blank(&s, c, Action::Leave);
    late.member_id = Some(c.id);
    assert_eq!(refused!(s, &sign(late, c)), 4);
    let mut forged = blank(&s, a, Action::Rotate);
    forged.vault_id = Some(V);
    forged.keys = keys(3);
    let forged = sign(forged, b);
    assert_eq!(refused!(s, &forged), 4);
    let mut flipped = blank(&s, a, Action::Rotate);
    flipped.vault_id = Some(V);
    flipped.keys = keys(3);
    let mut flipped = sign(flipped, a);
    flipped.signature[100] ^= 1;
    assert_eq!(refused!(s, &flipped), 4);
}

/// T10: a real `add D` whose consent D made for another group is refused
/// at step 5; so is a receiving key bound to another account, and an
/// invite used twice.
#[test]
fn shr02_t10_step5_consent_binding_and_invite() {
    let (mut s, [ref a, _, _, ref d]) = family();
    let mut e = add(&s, a, d, Role::Member, 9);
    let other = consent_message(
        &Id::from_bytes([0x62; 16]),
        &e.invite_id.unwrap(),
        &d.id,
        &e.identity_key,
        Role::Member,
        &a.id,
    )
    .unwrap();
    e.consent = pq::composite_sign(d.keys.identity_private_key(), &other).unwrap();
    assert_eq!(refused!(s, &sign(e, a)), 5);
    let mut e = add(&s, a, d, Role::Member, 9);
    e.kem_signature = d.keys.kem_signature(&[0xee; 16]).unwrap();
    assert_eq!(refused!(s, &sign(e, a)), 5);
    // The consent says Member; the entry says Organizer.
    let mut e = add(&s, a, d, Role::Member, 9);
    e.role = Some(Role::Organizer);
    assert_eq!(refused!(s, &sign(e, a)), 5);
    // Invite 1 closed B's add.
    assert_eq!(refused!(s, &add(&s, a, d, Role::Member, 1)), 5);
    s.accept(&add(&s, a, d, Role::Member, 9), &Family).unwrap();
}

/// SHR-03.3's family column at step 6: Members manage nothing; vault and
/// grant entries never; a team list is refused (MSG-GROUP-NO-TEAMS until
/// E18-S6); an Organizer may not remove itself.
#[test]
fn shr02_6_step6_family_rules_and_no_teams() {
    let (mut s, [ref a, ref b, ref c, _]) = family();
    let mut e = about(&s, b, Action::Remove, c);
    e.keys = keys(2);
    assert_eq!(refused!(s, &sign(e, b)), 6);
    let mut e = about(&s, b, Action::Role, c);
    e.role = Some(Role::Organizer);
    assert_eq!(refused!(s, &sign(e, b)), 6);
    let mut e = about(&s, a, Action::Role, c);
    e.role = Some(Role::Admin);
    assert_eq!(refused!(s, &sign(e, a)), 6);
    let mut e = about(&s, a, Action::Remove, a);
    e.keys = keys(2);
    assert_eq!(refused!(s, &sign(e, a)), 6);
    let mut e = blank(&s, a, Action::Vault);
    e.vault_id = Some(Id::from_bytes([0x77; 16]));
    e.keys = vec![KeyCheck {
        vault_id: Id::from_bytes([0x77; 16]),
        check: check(1),
    }];
    assert_eq!(refused!(s, &sign(e, a)), 6);
    let mut e = about(&s, a, Action::Grant, b);
    e.vault_id = Some(V);
    e.right = Some(Right::Edit);
    assert_eq!(refused!(s, &sign(e, a)), 6);
    let mut e = about(&s, b, Action::Leave, c);
    e.member_id = Some(c.id);
    assert_eq!(refused!(s, &sign(e, b)), 6);
    let mut team = State::new(G);
    let mut e = create(&team, a);
    e.kind = Some(Kind::Team);
    e.role = Some(Role::Owner);
    assert_eq!(refused!(team, &sign(e, a)), 6);
}

/// SHR-03.4's family limits at step 7: 6 people, 1 to 2 Organizers, one
/// account once, one identity key once.
#[test]
fn shr02_6_step7_family_limits() {
    let (mut s, [ref a, ref b, ref c, _]) = family();
    let mut e = about(&s, a, Action::Role, b);
    e.role = Some(Role::Organizer);
    s.accept(&sign(e, a), &Family).unwrap();
    let mut e = about(&s, a, Action::Role, c);
    e.role = Some(Role::Organizer);
    assert_eq!(refused!(s, &sign(e, a)), 7, "a third Organizer");
    let mut e = about(&s, a, Action::Role, b);
    e.role = Some(Role::Member);
    s.accept(&sign(e, a), &Family).unwrap();
    let mut e = about(&s, a, Action::Role, a);
    e.role = Some(Role::Member);
    assert_eq!(refused!(s, &sign(e, a)), 6, "an Organizer's own role");
    assert_eq!(
        refused!(s, &add(&s, a, b, Role::Member, 9)),
        7,
        "an account twice"
    );
    // B's own keys, bound and consented for another account id.
    let twin = add_as(&s, a, Id::from_bytes([0x99; 16]), &b.keys, Role::Member, 9);
    assert_eq!(refused!(s, &twin), 7, "one identity key, two accounts");
    let mut n = 9;
    for p in [person(0xd5), person(0xe5), person(0xf6)] {
        n += 1;
        s.accept(&add(&s, a, &p, Role::Member, n), &Family).unwrap();
    }
    assert_eq!(s.members.len(), 6);
    let g = person(0x97);
    assert_eq!(refused!(s, &add(&s, a, &g, Role::Member, 20)), 7);
}

/// T16: step 8. A `remove` with empty `keys`, with V named twice, with a
/// vault the group does not have; a `leave` that names V; a `rotate` of V
/// that names nothing.
#[test]
fn shr02_t16_step8_keys_name_exactly_the_vaults() {
    let (mut s, [ref a, _, ref c, _]) = family();
    let remove = |s: &State, k: Vec<KeyCheck>| {
        let mut e = about(s, a, Action::Remove, c);
        e.keys = k;
        sign(e, a)
    };
    assert_eq!(refused!(s, &remove(&s, Vec::new())), 8);
    let twice = [keys(2), keys(3)].concat();
    assert_eq!(refused!(s, &remove(&s, twice)), 8);
    let other = vec![
        KeyCheck {
            vault_id: V,
            check: check(2),
        },
        KeyCheck {
            vault_id: Id::from_bytes([0x77; 16]),
            check: check(2),
        },
    ];
    assert_eq!(refused!(s, &remove(&s, other)), 8);
    let mut leave = about(&s, c, Action::Leave, c);
    leave.keys = keys(2);
    assert_eq!(refused!(s, &sign(leave, c)), 8);
    let mut rotate = blank(&s, a, Action::Rotate);
    rotate.vault_id = Some(V);
    assert_eq!(refused!(s, &sign(rotate, a)), 8);
    s.accept(&remove(&s, keys(2)), &Family).unwrap();
    assert_eq!(s.vaults[&V].epoch(), 2);
}

/// T24: the state after each entry of create A (10:00), add B (10:05), add
/// C (10:10), role B Organizer, leave C, rotate V.
#[test]
fn shr02_t24_the_state_after_each_entry() {
    let [a, b, c] = [person(0xa1), person(0xb2), person(0xc3)];
    let mut s = State::new(G);
    let at = |mut e: Entry, minutes: u64, by: &Person| {
        e.time = T0 + minutes * 60;
        sign(e, by)
    };
    s.accept(&at(create(&s, &a), 0, &a), &Family).unwrap();
    s.accept(&at(add(&s, &a, &b, Role::Member, 1), 5, &a), &Family)
        .unwrap();
    s.accept(&at(add(&s, &a, &c, Role::Member, 2), 10, &a), &Family)
        .unwrap();
    let roles: Vec<_> = s.members.values().map(|m| (m.role, m.joined)).collect();
    assert_eq!(
        roles,
        [
            (Role::Organizer, T0),
            (Role::Member, T0 + 300),
            (Role::Member, T0 + 600)
        ]
    );
    let mut e = about(&s, &a, Action::Role, &b);
    e.role = Some(Role::Organizer);
    s.accept(&at(e, 15, &a), &Family).unwrap();
    assert_eq!(s.members[&b.id].role, Role::Organizer);
    assert!(!s.vaults[&V].rotation_due);
    s.accept(&at(about(&s, &c, Action::Leave, &c), 20, &c), &Family)
        .unwrap();
    assert!(!s.members.contains_key(&c.id));
    assert!(s.vaults[&V].rotation_due, "a leave makes the rotation due");
    assert_eq!((s.vaults[&V].epoch(), s.former(&c.id)), (1, Some(5)));
    let mut e = blank(&s, &b, Action::Rotate);
    e.vault_id = Some(V);
    e.keys = keys(2);
    s.accept(&at(e, 25, &b), &Family).unwrap();
    assert_eq!(s.vaults[&V].epoch(), 2);
    assert_eq!(s.vaults[&V].checks, [check(1), check(2)]);
    assert!(!s.vaults[&V].rotation_due);
    assert_eq!(s.seq(), 6);
    // The time is the signer's word only: one far in the future is taken.
    let mut e = blank(&s, &a, Action::Rotate);
    e.vault_id = Some(V);
    e.keys = keys(3);
    e.time = MAX_RECORD;
    s.accept(&sign(e, &a), &Family).unwrap();
}

const MAX_RECORD: u64 = crate::limits::MAX_RECORD_NUMBER;

/// SHR-02.15: a former member, and the key SHR-02.9 step 2 verifies an old
/// `seq` with.
#[test]
fn shr02_15_former_member_and_the_key_before_a_seq() {
    let (mut s, [ref a, ref b, ref c, _]) = family();
    assert_eq!(s.key_before(&c.id, 3), None, "C joined at 3");
    assert_eq!(s.key_before(&c.id, 4), Some(c.keys.identity_public_key()));
    let mut e = about(&s, a, Action::Remove, c);
    e.keys = keys(2);
    s.accept(&sign(e, a), &Family).unwrap();
    assert_eq!(s.former(&c.id), Some(4));
    assert_eq!(s.former(&b.id), None);
    assert_eq!(s.key_before(&c.id, 4), Some(c.keys.identity_public_key()));
    assert_eq!(s.key_before(&c.id, 5), None);
    s.accept(&add(&s, a, c, Role::Member, 7), &Family).unwrap();
    assert_eq!(s.former(&c.id), None, "added again");
}

/// T30 (proto part) and CRY-05.9: the sizes of SHR-02.16; an Ed25519-only
/// signature, an X25519 key and a stripped composite signature are
/// refused; a record of 32 KiB + 1 and a reply of 31 entries are refused
/// before they are parsed.
#[test]
fn shr02_t30_hybrid_sizes_and_what_is_refused() {
    let (mut s, [ref a, _, _, ref d]) = family();
    let e = add(&s, a, d, Role::Member, 9);
    assert_eq!(
        [
            e.identity_key.len(),
            e.kem_key.len(),
            e.kem_signature.len(),
            e.consent.len(),
            e.signature.len()
        ],
        [1984, 1216, 3373, 3373, 3373]
    );
    let text = String::from_utf8(e.to_json()).unwrap();
    // The signature replaced by A's Ed25519 half alone (64 bytes).
    let ed_seed = SecretBytes::new(a.keys.identity_private_key().expose()[32..].to_vec());
    let ed_only = ed25519_sign(&ed_seed, &e.message().unwrap()).unwrap();
    let mut stripped = e.clone();
    stripped.signature = ed_only.to_vec();
    assert_eq!(
        Entry::read(&stripped.to_json()),
        Err(Error::Invalid("signature"))
    );
    assert_eq!(refused!(s, &stripped), 1);
    // The Ed25519 half kept in place, the ML-DSA half zeroed: step 4.
    let mut half = e.clone();
    half.signature[..3309].fill(0);
    assert_eq!(&half.signature[3309..], &e.signature[3309..]);
    assert_eq!(refused!(s, &half), 4);
    // A 32-byte X25519 key with a signature by A's Ed25519 half.
    let mut x = e.clone();
    x.kem_key = vec![9; 32];
    assert_eq!(Entry::read(&x.to_json()), Err(Error::Invalid("kem_key")));
    // 32 KiB + 1 byte, not even JSON: too large before it is parsed.
    let mut big = vec![b' '; MAX_ENTRY + 1];
    big[..text.len()].copy_from_slice(text.as_bytes());
    assert_eq!(Entry::read(&big[..MAX_ENTRY]).map(|_| ()), Ok(()));
    assert_eq!(Entry::read(&big), Err(Error::TooLarge));
    assert_eq!(
        Entry::read(&vec![b'x'; MAX_ENTRY + 1]),
        Err(Error::TooLarge)
    );
    // A reply of 30 entries reads; of 31, refused before any entry is read.
    let record = e.to_json();
    let reply = |n: usize| entries_reply(&vec![record.clone(); n], (4, [0; HASH]));
    let thirty = read_entries(&reply(30)).unwrap();
    assert_eq!(thirty.entries.len(), 30);
    assert!(thirty.entries.iter().all(|r| r.as_ref() == Ok(&e)));
    assert_eq!(read_entries(&reply(31)), Err(Error::TooLarge));
    assert!(reply(30).len() < MAX_JSON);
}

/// SHR-02.13: the list code is 6 digits shown in two groups of 3.
#[test]
fn shr02_13_list_code_digits() {
    assert_eq!(list_code_text(12_345), "012 345");
    assert_eq!(list_code_text(999_999), "999 999");
    assert_eq!(list_code_text(0), "000 000");
    let h = [3; HASH];
    let code = list_code(&G, 4, &h).unwrap();
    assert!(code < 1_000_000);
    assert_ne!(code, list_code(&G, 5, &h).unwrap());
}

/// The records of the routes round trip (SHR-02.8); a reply's unreadable
/// entry is kept as its error, so the others can still be looked at.
#[test]
fn shr02_8_records_round_trip() {
    let (_, [ref a, ..]) = family();
    let s = State::new(G);
    let e = create(&s, a);
    assert_eq!(read_entry_body(&entry_body(&e)).unwrap(), e);
    assert_eq!(
        read_entry_body(&vec![b' '; MAX_ENTRY_BODY + 1]),
        Err(Error::TooLarge)
    );
    let list = [GroupItem {
        id: G,
        kind: Kind::Family,
        seq: 3,
    }];
    assert_eq!(read_group_list(&group_list(&list)).unwrap(), list);
    for a in [
        Appended {
            group_id: Some(G),
            seq: 1,
        },
        Appended {
            group_id: None,
            seq: 9,
        },
    ] {
        assert_eq!(Appended::read(&a.to_json()).unwrap(), a);
    }
    let mut bad = e.to_value();
    if let Value::Object(m) = &mut bad {
        m.insert("seq".into(), Value::String("1".into()));
    }
    let reply = entries_reply(
        &[e.to_json(), json::to_string(&bad).into_bytes()],
        (1, e.hash().unwrap()),
    );
    let r = read_entries(&reply).unwrap();
    assert_eq!(r.entries[0], Ok(e.clone()));
    assert_eq!(r.entries[1], Err(Error::Invalid("seq")));
    assert_eq!(r.head, (1, e.hash().unwrap()));
}

/// SHR-01.17 through the verified list (LD-666): a wrap goes to the
/// `kem_key` the verified list gives the member, and that member's seed
/// opens it.
#[test]
fn shr01_17_a_wrap_goes_to_the_verified_kem_key() {
    let (s, [_, ref b, ..]) = family();
    let to = &s.members[&b.id].kem_key;
    let (enc, ct) = pq::seal(to, b"wrap", b"F_1 demo key").unwrap();
    let opened = pq::open(b.keys.kem_seed(), &enc, b"wrap", &ct).unwrap();
    assert_eq!(opened.expose(), b"F_1 demo key");
}

/// `e`'s record, compact, grown to exactly `n` bytes by an unknown field
/// (Checker 1's method), in its body `{"entry":…}`.
fn body_of_size(e: &Entry, n: usize) -> Vec<u8> {
    let mut v = e.to_value();
    let pad = |v: &mut Value, s: String| {
        if let Value::Object(m) = v {
            m.insert("pad".into(), Value::String(s));
        }
    };
    pad(&mut v, String::new());
    let base = json::to_string(&v).len();
    pad(&mut v, "x".repeat(n - base));
    let record = json::to_string(&v).into_bytes();
    assert_eq!(record.len(), n);
    let mut body = b"{\"entry\":".to_vec();
    body.extend_from_slice(&record);
    body.push(b'}');
    body
}

/// R2-6: the body of a POST is checked against its exact limit (the
/// 32,768-byte record and its 10 bytes of wrapping) before any byte is
/// parsed: 32,779 bytes that are not JSON are refused for their size, and a
/// record of 32,769 bytes in its body likewise; a record of 32,768 bytes is
/// read.
#[test]
fn e18_s2_r2_6_the_body_limit_is_exact_and_checked_before_parsing() {
    assert_eq!(MAX_ENTRY_BODY, 32_778);
    assert_eq!(read_entry_body(&[b' '; 32_779]), Err(Error::TooLarge));
    assert_eq!(read_entry_body(&[b' '; 32_778]), Err(Error::NotJson));
    let (_, [ref a, ..]) = family();
    let e = create(&State::new(G), a);
    let over = body_of_size(&e, 32_769);
    assert_eq!(over.len(), 32_779);
    assert_eq!(read_entry_body(&over), Err(Error::TooLarge));
    assert_eq!(read_entry_body(&body_of_size(&e, 32_768)), Ok(e));
}

/// m42 lead row 15, SHR-02 T15 (SHR-03.4's <N>, D-SHR02-3 (a)): a list holds
/// at most 256 entries: on a family list at seq 255, entry 256 is taken and
/// an entry at seq 257 fails step 7, the state unchanged (the server's 403 is
/// larsal-server's `shr02_t15_row15_an_entry_at_seq_257_is_refused_with_403`).
#[test]
fn shr02_t15_row15_an_entry_at_seq_257_fails_step_7() {
    let (mut s, [ref a, ..]) = family();
    let rotate = |s: &State, n: u64| {
        let mut e = blank(s, a, Action::Rotate);
        e.vault_id = Some(V);
        e.keys = keys(u8::try_from(n % 250).unwrap());
        sign(e, a)
    };
    while s.seq() < 256 {
        let n = s.seq();
        s.accept(&rotate(&s, n), &Family).unwrap();
    }
    assert_eq!(s.seq(), 256);
    assert_eq!(refused!(s, &rotate(&s, 257)), 7);
    let mut e = rotate(&s, 257);
    e.seq = 256;
    assert!(shared_limits(&s, &e, &s), "seq 256 is within the limit");
}

/// m42 lead rulings (2) and (3) for E18-S3, rows 13 (j) and (l): a group
/// list naming one id twice, or more than four ids, is refused whole; four
/// distinct ids are read.
#[test]
fn shr02_8_row13_a_group_list_twice_or_over_four_is_refused_whole() {
    let item = |n: u8| GroupItem {
        id: Id::from_bytes([n; 16]),
        kind: Kind::Family,
        seq: 3,
    };
    let four = [item(1), item(2), item(3), item(4)];
    assert_eq!(read_group_list(&group_list(&four)).unwrap(), four);
    let twice = [item(1), item(2), item(1)];
    assert_eq!(
        read_group_list(&group_list(&twice)),
        Err(Error::Invalid("groups"))
    );
    let five = [item(1), item(2), item(3), item(4), item(5)];
    assert_eq!(read_group_list(&group_list(&five)), Err(Error::TooLarge));
}

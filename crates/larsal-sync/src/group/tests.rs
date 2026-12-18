//! E18-S2 on a Mac against Larsal's own server in process (strict: every
//! account has its keys), each Mac through its own test proxy, which can
//! answer a request in the server's place (a hostile server). Each test
//! names its card row. The server's clock is moved a minute on before each
//! new account and in long runs (SYN-01.12's limits per address).
// Rust rule 4 exempts tests; clippy.toml has no test switch for this lint.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::account::Kit;
use crate::state::Groups;
use crate::test_server::{
    LarsalServer, Memory, Request, Response, Scripted, TestClock, approve, larsal_server_strict,
    scratch,
};
use larsal_crypto::base64::{self, Form};
use larsal_crypto::hash::sha256;
use larsal_crypto::secret::{SecretBytes, SecretString};
use larsal_crypto::sign::ed25519_sign;
use larsal_platform::device_key::DeviceKey;
use larsal_proto::limits::{MAX_ENTRIES, MAX_ENTRY};
use larsal_proto::members::{
    entries_reply, group_list, list_code, list_code_text, read_entry_body,
};
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PASSWORD: &str = "demo-group-pw";
const V: Id = Id::from_bytes([0x76; 16]);

fn password() -> SecretString {
    SecretString::new(PASSWORD.to_owned())
}

fn now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The honest server and its clock.
struct Net {
    app: LarsalServer,
    t0: u64,
    minute: Cell<u64>,
}

impl Net {
    fn new() -> Self {
        let app = larsal_server_strict();
        let t0 = now_seconds();
        app.seams.set_clock(t0);
        Self {
            app,
            t0,
            minute: Cell::new(0),
        }
    }

    /// One minute on, on the server's clock.
    fn later(&self) {
        let m = self.minute.get() + 1;
        self.minute.set(m);
        self.app.seams.set_clock(self.t0 + 61 * m);
    }
}

/// What a Mac's proxy answers in the server's place: (method, path) to
/// (status, body), each once.
type Inject = Arc<Mutex<Vec<(String, String, u16, Vec<u8>)>>>;

/// One Mac of an account: its client through its own proxy, its pins.
struct Mac {
    id: AccountId,
    c: Server<DeviceKey>,
    pins: Pins,
    proxy: Scripted,
    inject: Inject,
    keep: Memory,
    _kit: Option<Kit>,
}

impl Mac {
    fn keys(&self) -> &AccountKeys {
        &self.c.account.as_ref().unwrap().1
    }

    /// The proxy answers the next `method path` with `status` and `body`.
    fn serve(&self, method: &str, path: &str, status: u16, body: &[u8]) {
        self.inject
            .lock()
            .unwrap()
            .push((method.into(), path.into(), status, body.to_vec()));
    }

    /// The requests this Mac sent for group `g`.
    fn asked(&self, g: &Id) -> usize {
        let p = format!("{}/{g}", routes::GROUPS);
        self.proxy
            .requests()
            .iter()
            .filter(|r| r.path.starts_with(&p))
            .count()
    }
}

/// A client through a new proxy, not signed up.
fn client(net: &Net) -> Mac {
    let inject: Inject = Arc::default();
    let queue = inject.clone();
    let proxy = Scripted::proxy_with(&net.app, move |r: &Request| {
        let mut q = queue.lock().unwrap();
        let at = q
            .iter()
            .position(|(m, p, _, _)| *m == r.method && *p == r.path)?;
        let (_, _, status, body) = q.remove(at);
        Some(Response::new(status, &body).with("Content-Type", "application/json"))
    });
    let mut c = Server::new(&proxy.address(), proxy.pin).unwrap();
    c.sign_for_port(net.app.port);
    Mac {
        id: AccountId::from_bytes([0; 16]),
        c,
        pins: Pins::default(),
        proxy,
        inject,
        keep: Memory::default(),
        _kit: None,
    }
}

/// A new account with its keys on the server (SYN-06), on a new Mac.
fn mac(net: &Net) -> Mac {
    net.later();
    let mut m = client(net);
    let made = m.c.sign_up(DeviceKey::test_seam().unwrap()).unwrap();
    m.id = made.account_id;
    m._kit = Some(m.c.sign_up_account(&m.id, &password(), &m.keep).unwrap());
    m
}

fn kc_of(vault: Id, n: u8) -> Vec<KeyCheck> {
    vec![KeyCheck {
        vault_id: vault,
        check: [n; HASH],
    }]
}

fn signed(e: Entry, by: &Mac) -> Entry {
    sign(e, by.keys()).unwrap()
}

/// An unsigned family `create` of `group` by `id` with `k`, naming `vault`
/// with key check `[n; 32]`.
fn create_k(group: Id, id: &AccountId, k: &AccountKeys, vault: Id, n: u8) -> Entry {
    let mut e = draft(&State::new(group), id, Action::Create).about(*id);
    e.kind = Some(Kind::Family);
    e.identity_key = k.identity_public_key().to_vec();
    e.kem_key = k.kem_public_key().to_vec();
    e.kem_signature = k.kem_signature(id.as_bytes()).unwrap();
    e.role = Some(Role::Organizer);
    e.vault_id = Some(vault);
    e.keys = kc_of(vault, n);
    e
}

/// `by`'s unsigned `add` of `who` (keys `k`) with `who`'s own consent and
/// binding.
fn add_k(s: &State, by: &AccountId, who: &AccountId, k: &AccountKeys, role: Role, n: u8) -> Entry {
    let mut e = draft(s, by, Action::Add).about(*who);
    e.identity_key = k.identity_public_key().to_vec();
    e.kem_key = k.kem_public_key().to_vec();
    e.kem_signature = k.kem_signature(who.as_bytes()).unwrap();
    e.role = Some(role);
    let invite = Id::from_bytes([n; 16]);
    e.invite_id = Some(invite);
    e.consent = consent(k, who, &s.group_id, &invite, role, by).unwrap();
    e
}

fn add_u(s: &State, by: &AccountId, who: &Mac, role: Role, n: u8) -> Entry {
    add_k(s, by, &who.id, who.keys(), role, n)
}

fn rotate_v(s: &State, by: &AccountId, vault: Id, n: u8) -> Entry {
    let mut e = draft(s, by, Action::Rotate).entry();
    e.vault_id = Some(vault);
    e.keys = kc_of(vault, n);
    e
}

fn rotate_u(s: &State, by: &AccountId, n: u8) -> Entry {
    rotate_v(s, by, V, n)
}

fn remove_v(s: &State, by: &AccountId, who: AccountId, vault: Id, n: u8) -> Entry {
    let mut e = draft(s, by, Action::Remove).about(who);
    e.keys = kc_of(vault, n);
    e
}

fn remove_u(s: &State, by: &AccountId, who: AccountId, n: u8) -> Entry {
    remove_v(s, by, who, V, n)
}

fn role_u(s: &State, by: &AccountId, who: AccountId, role: Role) -> Entry {
    let mut e = draft(s, by, Action::Role).about(who);
    e.role = Some(role);
    e
}

fn leave_u(s: &State, me: &AccountId) -> Entry {
    draft(s, me, Action::Leave).about(*me)
}

fn path_of(g: &Id, from: u64) -> String {
    format!("{}/{g}/entries/{from}", routes::GROUPS)
}

/// A reply of these entries and this head.
fn reply_of(entries: &[&Entry], head: (u64, [u8; HASH])) -> Vec<u8> {
    let records: Vec<Vec<u8>> = entries.iter().map(|e| e.to_json()).collect();
    entries_reply(&records, head)
}

fn head_of(e: &Entry) -> (u64, [u8; HASH]) {
    (e.seq, e.hash().unwrap())
}

fn post(m: &mut Mac, g: &Id, e: &Entry, if_match: Option<&str>) -> crate::client::Reply {
    post_body(m, g, &entry_body(e), if_match)
}

fn post_body(m: &mut Mac, g: &Id, body: &[u8], if_match: Option<&str>) -> crate::client::Reply {
    let headers: Vec<(&str, &str)> = if_match.map(|t| vec![("if-match", t)]).unwrap_or_default();
    m.c.call(Method::Post(body), &append_path(g), &headers, LIMIT)
        .unwrap()
}

fn create_raw(m: &mut Mac, e: &Entry) -> crate::client::Reply {
    m.c.call(Method::Post(&entry_body(e)), routes::GROUPS, &[], LIMIT)
        .unwrap()
}

fn get(m: &mut Mac, path: &str) -> crate::client::Reply {
    m.c.call(Method::Get, path, &[], LIMIT).unwrap()
}

/// The entries `m` (a member) reads from `entries/{from}`.
fn read_from(m: &mut Mac, g: &Id, from: u64) -> Vec<Entry> {
    let r = get(m, &path_of(g, from));
    assert_eq!(r.status, 200);
    read_entries(&r.body)
        .unwrap()
        .entries
        .into_iter()
        .map(Result::unwrap)
        .collect()
}

/// The server's head of `g`, as `m` (a member) reads it.
fn server_head(m: &mut Mac, g: &Id) -> (u64, [u8; HASH]) {
    let r = get(m, &path_of(g, 1_000_000));
    assert_eq!(r.status, 200);
    read_entries(&r.body).unwrap().head
}

fn append_u(m: &mut Mac, g: &mut Group, make: &dyn Fn(&State, &AccountId) -> Entry) -> u64 {
    m.c.append(g, &mut m.pins, &|s, me| Some(make(s, me)))
        .unwrap()
}

/// SHR-02.10: `m` takes the one group the server lists for it.
fn joined(m: &mut Mac) -> Group {
    let (mut taken, not_taken) = m.c.take_groups(&[], &mut m.pins).unwrap();
    assert_eq!((taken.len(), not_taken), (1, 0));
    taken.remove(0)
}

/// Family G1: A (Organizer) made it with V at epoch 1, then added B and C
/// as Members. Head at seq 3 on the server and in A's group.
fn family(net: &Net) -> (Mac, Mac, Mac, Group) {
    let mut a = mac(net);
    let b = mac(net);
    let c = mac(net);
    let mut g = a.c.create_group(V, [1; HASH]).unwrap().unwrap();
    append_u(&mut a, &mut g, &|s, me| add_u(s, me, &b, Role::Member, 1));
    append_u(&mut a, &mut g, &|s, me| add_u(s, me, &c, Role::Member, 2));
    assert_eq!(g.state.seq(), 3);
    (a, b, c, g)
}

fn refused(r: Result<Updated, Fail>) -> Refusal {
    match r.unwrap() {
        Updated::Refused(x) => x,
        other => panic!("not refused: {other:?}"),
    }
}

// --- T02 to T05 ----------------------------------------------------------

/// T02: B, a Member, signs `add D`: the server answers 403 and stores
/// nothing; a client given it by a server that takes anything refuses it
/// (`MSG-GROUP-BAD-LIST`, step 6), changes nothing, and opens, uploads,
/// wraps and signs nothing until an honest reply puts G1 back in use.
#[test]
fn shr02_t02_a_members_add_refused_by_server_and_client() {
    let net = Net::new();
    let (mut a, mut b, _c, mut ga) = family(&net);
    let gb = joined(&mut b);
    let d = mac(&net);
    let g = ga.state.group_id;
    let e = signed(add_u(&gb.state, &b.id, &d, Role::Member, 9), &b);
    assert_eq!(post(&mut b, &g, &e, Some("\"3\"")).status, 403);
    assert_eq!(server_head(&mut a, &g).0, 3, "nothing stored");
    let (before, pins) = (ga.clone(), a.pins.clone());
    a.serve("GET", &path_of(&g, 4), 200, &reply_of(&[&e], head_of(&e)));
    let r = refused(a.c.update(&mut ga, &mut a.pins));
    assert_eq!(
        (r.message, r.seq, r.step),
        (GroupMessage::BadList, Some(4), Some(Step(6)))
    );
    assert_eq!((&ga.state, &a.pins), (&before.state, &pins));
    assert_eq!(ga.status, Status::Refused);
    for act in [
        Act::Open,
        Act::Upload,
        Act::Wrap,
        Act::Sign(Action::Rotate, None),
    ] {
        assert!(!ga.may(&a.id, act), "{act:?}");
    }
    assert_eq!(a.c.update(&mut ga, &mut a.pins).unwrap(), Updated::Done);
    assert_eq!(ga.status, Status::InUse);
}

/// T03: a gap (seq 5 on head 3, `If-Match: "3"`): server 400, client
/// `MSG-GROUP-BAD-LIST` at step 2.
#[test]
fn shr02_t03_a_gap_refused_by_server_and_client() {
    let net = Net::new();
    let (mut a, _b, _c, mut ga) = family(&net);
    let g = ga.state.group_id;
    let mut e = rotate_u(&ga.state, &a.id, 2);
    e.seq = 5;
    let e = signed(e, &a);
    assert_eq!(post(&mut a, &g, &e, Some("\"3\"")).status, 400);
    assert_eq!(server_head(&mut a, &g).0, 3);
    a.serve("GET", &path_of(&g, 4), 200, &reply_of(&[&e], head_of(&e)));
    let r = refused(a.c.update(&mut ga, &mut a.pins));
    assert_eq!((r.message, r.step), (GroupMessage::BadList, Some(Step(2))));
    assert_eq!(ga.state.seq(), 3);
}

/// T04: entry 4 with one changed byte of `prev`, signed by A: server 400;
/// B's client `MSG-GROUP-FORK` (A is a current member and the signature
/// verifies): G1 in Error, no further request for it, nothing opened,
/// uploaded, wrapped or signed but B's own `leave`, which the server takes.
#[test]
fn shr02_t04_a_changed_prev_server_400_client_fork() {
    let net = Net::new();
    let (mut a, mut b, _c, ga) = family(&net);
    let mut gb = joined(&mut b);
    let g = ga.state.group_id;
    let mut e = rotate_u(&ga.state, &a.id, 2);
    e.prev[0] ^= 1;
    let e = signed(e, &a);
    assert_eq!(post(&mut a, &g, &e, Some("\"3\"")).status, 400);
    b.serve("GET", &path_of(&g, 4), 200, &reply_of(&[&e], head_of(&e)));
    let r = refused(b.c.update(&mut gb, &mut b.pins));
    assert_eq!((r.message, r.seq), (GroupMessage::Fork, Some(4)));
    assert_eq!((gb.status, gb.state.seq()), (Status::Error, 3));
    let asked = b.asked(&g);
    assert_eq!(b.c.update(&mut gb, &mut b.pins).unwrap(), Updated::Done);
    assert_eq!(b.asked(&g), asked, "no further request for G1");
    for act in [
        Act::Open,
        Act::Upload,
        Act::Wrap,
        Act::Sign(Action::Rotate, None),
    ] {
        assert!(!gb.may(&b.id, act), "{act:?}");
    }
    assert!(gb.may(&b.id, Act::Sign(Action::Leave, Some(b.id))));
    assert_eq!(append_u(&mut b, &mut gb, &|s, me| leave_u(s, me)), 4);
    assert_eq!(gb.status, Status::Error);
}

/// T05: B has seen seq 6; the server answers with head 4:
/// `MSG-GROUP-ROLLBACK`, B's state unchanged, no upload to V.
#[test]
fn shr02_t05_an_older_list_is_a_rollback() {
    let net = Net::new();
    let (mut a, mut b, _c, mut ga) = family(&net);
    for n in 2..5 {
        append_u(&mut a, &mut ga, &|s, me| rotate_u(s, me, n));
    }
    let mut gb = joined(&mut b);
    assert_eq!(gb.state.seq(), 6);
    let before = gb.clone();
    let g = ga.state.group_id;
    let h4 = gb.state.hash_at(4).unwrap();
    b.serve("GET", &path_of(&g, 7), 200, &entries_reply(&[], (4, h4)));
    let r = refused(b.c.update(&mut gb, &mut b.pins));
    assert_eq!(r.message, GroupMessage::Rollback);
    assert_eq!(gb.state, before.state);
    assert!(!gb.may(&b.id, Act::Upload));
}

// --- T06, T07, T14 -------------------------------------------------------

/// Head 4 with Organizers A and C (B a Member): A's entry 5, C's entry 5
/// and C's entry 6 on C's entry 5, none of them about C.
fn two_branches(net: &Net) -> (Mac, Mac, Mac, Group, [Entry; 3]) {
    let (mut a, b, c, mut ga) = family(net);
    let c_id = c.id;
    append_u(&mut a, &mut ga, &|s, me| {
        role_u(s, me, c_id, Role::Organizer)
    });
    let a5 = signed(rotate_u(&ga.state, &a.id, 5), &a);
    let c5 = signed(rotate_u(&ga.state, &c.id, 6), &c);
    let mut on_c5 = ga.state.clone();
    on_c5.accept(&c5, &Family).unwrap();
    let c6 = signed(rotate_u(&on_c5, &c.id, 7), &c);
    (a, b, c, ga, [a5, c5, c6])
}

/// T06: B reads A's entry 5; then, from that state: C's entry 5 alone is a
/// sibling (`MSG-GROUP-BAD-LIST`, G1 not stopped); C's entry 6 alone, or
/// C's entries 5 and 6, is `MSG-GROUP-FORK`, and B asks nothing more for
/// G1. (V's unlock and open on B need a shared vault: E18-S3.)
#[test]
fn shr02_t06_a_fork_seen_by_one_client() {
    let net = Net::new();
    let (_a, mut b, _c, ga, [a5, c5, c6]) = two_branches(&net);
    let g = ga.state.group_id;
    let mut gb = joined(&mut b);
    b.serve("GET", &path_of(&g, 5), 200, &reply_of(&[&a5], head_of(&a5)));
    assert_eq!(b.c.update(&mut gb, &mut b.pins).unwrap(), Updated::Done);
    assert_eq!(gb.state.hash_at(5), Some(a5.hash().unwrap()));
    let at5 = (gb.clone(), b.pins.clone());

    b.serve("GET", &path_of(&g, 6), 200, &reply_of(&[&c5], head_of(&c5)));
    let r = refused(b.c.update(&mut gb, &mut b.pins));
    assert_eq!(r.message, GroupMessage::BadList, "a sibling on B's prev");
    assert_eq!(gb.state, at5.0.state);
    assert_eq!(gb.status, Status::Refused);

    for reply in [vec![&c6], vec![&c5, &c6]] {
        let (mut gb, mut pins) = at5.clone();
        b.serve("GET", &path_of(&g, 6), 200, &reply_of(&reply, head_of(&c6)));
        let r = refused(b.c.update(&mut gb, &mut pins));
        assert_eq!((r.message, r.seq), (GroupMessage::Fork, Some(6)));
        assert_eq!((gb.status, gb.state.seq()), (Status::Error, 5));
        let asked = b.asked(&g);
        b.c.update(&mut gb, &mut pins).unwrap();
        assert_eq!(b.asked(&g), asked, "no further request for G1");
    }
}

/// T07: A and C both send entry 5 on head 4: one 201, one 412; C's Mac
/// reads entry 5 and sends its entry as 6.
#[test]
fn shr02_t07_one_change_per_head() {
    let net = Net::new();
    let (mut a, _b, mut c, mut ga) = family(&net);
    let c_id = c.id;
    append_u(&mut a, &mut ga, &|s, me| {
        role_u(s, me, c_id, Role::Organizer)
    });
    let mut gc = joined(&mut c);
    assert_eq!(append_u(&mut a, &mut ga, &|s, me| rotate_u(s, me, 5)), 5);
    assert_eq!(gc.state.seq(), 4, "C has not seen entry 5");
    assert_eq!(append_u(&mut c, &mut gc, &|s, me| rotate_u(s, me, 6)), 6);
    let tags: Vec<String> = c
        .proxy
        .requests()
        .iter()
        .filter(|r| r.method == "POST" && r.path.ends_with("/entries"))
        .map(|r| r.header("if-match").unwrap_or("").to_owned())
        .collect();
    assert_eq!(tags, ["\"4\"", "\"5\""], "a 412 on 4, then 6 on 5");
    assert_eq!(server_head(&mut a, &ga.state.group_id), gc.state.head());
}

/// The list code of SHR-02.13, computed here from the card's words.
fn code_by_hand(g: &Id, seq: u64, h: &[u8; HASH]) -> u32 {
    let mut list = Vec::new();
    let seq = seq.to_be_bytes();
    for f in [
        &b"sync-member-list-code-v1"[..],
        &g.as_bytes()[..],
        &seq[..],
        &h[..],
    ] {
        list.extend_from_slice(&u32::try_from(f.len()).unwrap().to_be_bytes());
        list.extend_from_slice(f);
    }
    let d = sha256(&[list.as_slice()]);
    let first = u64::from_be_bytes(d.expose()[..8].try_into().unwrap());
    u32::try_from(first % 1_000_000).unwrap()
}

/// T14: B and C on one honest list show one seq and code; on the fork of
/// T06 (B on A's entry 5, C on its own) one seq and two codes; each code
/// equals one computed by hand.
#[test]
fn shr02_t14_list_code_on_one_list_and_on_a_fork() {
    let net = Net::new();
    let (_a, mut b, mut c, ga, [a5, c5, _]) = two_branches(&net);
    let g = ga.state.group_id;
    let mut gb = joined(&mut b);
    let mut gc = joined(&mut c);
    let code = |s: &State| {
        let (seq, h) = s.head();
        let code = list_code(&g, seq, &h).unwrap();
        assert_eq!(code, code_by_hand(&g, seq, &h));
        (seq, list_code_text(code))
    };
    assert_eq!(code(&gb.state), code(&gc.state));
    b.serve("GET", &path_of(&g, 5), 200, &reply_of(&[&a5], head_of(&a5)));
    c.serve("GET", &path_of(&g, 5), 200, &reply_of(&[&c5], head_of(&c5)));
    assert_eq!(b.c.update(&mut gb, &mut b.pins).unwrap(), Updated::Done);
    assert_eq!(c.c.update(&mut gc, &mut c.pins).unwrap(), Updated::Done);
    let (bs, bc) = code(&gb.state);
    let (cs, cc) = code(&gc.state);
    assert_eq!((bs, cs), (5, 5));
    assert_ne!(bc, cc);
}

// --- T08, T09, T10 ---------------------------------------------------------

/// T08: a server holding every row and file but no member key tries an
/// `add` signed by its own key, an `add` copied from another group, A's old
/// `add B` at a new seq, and a changed role in an existing entry: each is
/// refused, and no client's state gains a member or a role.
#[test]
fn shr02_t08_a_server_with_every_row() {
    let net = Net::new();
    let (mut a, mut b, c, ga) = family(&net);
    let g = ga.state.group_id;
    let mut gb = joined(&mut b);
    let x = mac(&net);
    let d = mac(&net);
    // The server's own account and key.
    let own = signed(add_u(&gb.state, &x.id, &d, Role::Organizer, 7), &x);
    // A's add of D in G2, A's own other group.
    let mut g2 =
        a.c.create_group(Id::from_bytes([0x77; 16]), [2; HASH])
            .unwrap()
            .unwrap();
    append_u(&mut a, &mut g2, &|s, me| add_u(s, me, &d, Role::Member, 1));
    let copied = read_from(&mut a, &g2.state.group_id, 2).remove(0);
    // A's add B (seq 2) as entry 4.
    let mut replayed = read_from(&mut a, &g, 2).remove(0);
    replayed.seq = 4;
    replayed.prev = gb.state.hash_at(3).unwrap();
    for e in [&own, &copied, &replayed] {
        let before = (gb.clone(), b.pins.clone());
        b.serve(
            "GET",
            &path_of(&g, 4),
            200,
            &reply_of(&[e], (4, e.hash().unwrap())),
        );
        let r = refused(b.c.update(&mut gb, &mut b.pins));
        assert_eq!(r.message, GroupMessage::BadList, "{:?}", e.signer);
        assert_eq!((&gb.state, &b.pins), (&before.0.state, &before.1));
    }
    // Entry 3 (add C, Member) with its role changed, to a Mac reading G1
    // from the start.
    let mut all = read_from(&mut a, &g, 1);
    all[2].role = Some(Role::Organizer);
    let refs: Vec<&Entry> = all.iter().collect();
    let mut fresh = Group::new(&gb.server, g);
    b.serve(
        "GET",
        &path_of(&g, 1),
        200,
        &reply_of(&refs, head_of(&all[2])),
    );
    let r = refused(b.c.update(&mut fresh, &mut b.pins));
    assert_eq!((r.seq, r.step), (Some(3), Some(Step(4))));
    assert_eq!(fresh.state.seq(), 0);
    let organizers: Vec<&AccountId> = gb
        .state
        .members
        .iter()
        .filter(|(_, m)| m.role == Role::Organizer)
        .map(|(id, _)| id)
        .collect();
    assert_eq!(organizers, [&a.id]);
    let ids: Vec<&AccountId> = gb.state.members.keys().collect();
    let mut want = vec![&a.id, &b.id, &c.id];
    want.sort();
    assert_eq!(ids, want);
}

/// T09: a server makes G9 with its own `create` and an `add A` signed by its
/// key: with keys it made for A (and their consent), and with A's real keys
/// (a consent A never made). Neither A nor a new Mac of A's account
/// (approved by SYN-06.11) takes it: not kept, no pin, no upload, wrap or
/// entry for G9; the log line names the count only. (The wrap the server
/// offers needs SHR-01's routes: E18-S3.)
#[test]
fn shr02_t09_an_injected_group_is_never_taken() {
    let net = Net::new();
    let mut a = mac(&net);
    let x = mac(&net);
    let fake = AccountKeys::new().unwrap();
    let g9 = Id::from_bytes([0x99; 16]);
    let v9 = Id::from_bytes([0x98; 16]);
    let mut s = State::new(g9);
    let create = signed(create_k(g9, &x.id, x.keys(), v9, 9), &x);
    s.accept(&create, &Family).unwrap();
    let made_up = signed(add_k(&s, &x.id, &a.id, &fake, Role::Member, 1), &x);
    let mut real = add_u(&s, &x.id, &a, Role::Member, 2);
    let invite = real.invite_id.unwrap();
    real.consent = consent(x.keys(), &a.id, &g9, &invite, Role::Member, &x.id).unwrap();
    let real = signed(real, &x);
    let item = GroupItem {
        id: g9,
        kind: Kind::Family,
        seq: 2,
    };
    net.later();
    let mut n = client(&net);
    let n_key = DeviceKey::test_seam().unwrap();
    approve(
        &mut a.c,
        &mut n.c,
        n_key,
        &*TestClock::at(0),
        &password(),
        &n.keep,
    )
    .unwrap();
    n.id = a.id;
    assert!(n.c.account.is_some(), "N has A's account keys");
    for m in [&mut a, &mut n] {
        for add in [&made_up, &real] {
            m.serve("GET", routes::GROUPS, 200, &group_list(&[item]));
            m.serve(
                "GET",
                &path_of(&g9, 1),
                200,
                &reply_of(&[&create, add], head_of(add)),
            );
            let (taken, not_taken) = m.c.take_groups(&[], &mut m.pins).unwrap();
            assert!(taken.is_empty());
            assert_eq!(not_taken_line(not_taken), "groups not taken: 1");
            assert!(m.pins.0.is_empty(), "no pin from a group not taken");
        }
        let writes = m
            .proxy
            .requests()
            .iter()
            .filter(|r| r.path.contains(&g9.to_string()) && r.method != "GET")
            .count();
        assert_eq!(writes, 0, "no upload, wrap or entry for G9");
    }
}

/// T10: a real `add D` signed by A whose consent D made for another group:
/// the server answers 403 (step 5) and a client refuses it at step 5.
#[test]
fn shr02_t10_a_consent_for_another_group() {
    let net = Net::new();
    let (mut a, _b, _c, mut ga) = family(&net);
    let d = mac(&net);
    let g = ga.state.group_id;
    let mut e = add_u(&ga.state, &a.id, &d, Role::Member, 9);
    let other = Id::from_bytes([0x62; 16]);
    let invite = e.invite_id.unwrap();
    e.consent = consent(d.keys(), &d.id, &other, &invite, Role::Member, &a.id).unwrap();
    let e = signed(e, &a);
    assert_eq!(post(&mut a, &g, &e, Some("\"3\"")).status, 403);
    a.serve("GET", &path_of(&g, 4), 200, &reply_of(&[&e], head_of(&e)));
    let r = refused(a.c.update(&mut ga, &mut a.pins));
    assert_eq!((r.message, r.step), (GroupMessage::BadList, Some(Step(5))));
}

// --- T16, T20 to T23, T26 --------------------------------------------------

/// T16 on the server: a `remove C` with empty `keys`, and with V named
/// twice, get 403 (step 8) and store nothing; with V once, 201. (A vault C
/// could not read needs a team: E18-S6.)
#[test]
fn shr02_t16_step8_on_the_server() {
    let net = Net::new();
    let (mut a, _b, c, ga) = family(&net);
    let g = ga.state.group_id;
    let mut none = remove_u(&ga.state, &a.id, c.id, 2);
    none.keys.clear();
    let mut twice = remove_u(&ga.state, &a.id, c.id, 2);
    twice.keys = [kc_of(V, 2), kc_of(V, 3)].concat();
    for e in [none, twice] {
        let e = signed(e, &a);
        assert_eq!(post(&mut a, &g, &e, Some("\"3\"")).status, 403);
    }
    assert_eq!(server_head(&mut a, &g).0, 3);
    let e = signed(remove_u(&ga.state, &a.id, c.id, 2), &a);
    assert_eq!(post(&mut a, &g, &e, Some("\"3\"")).status, 201);
}

/// T20: C removed at seq 6, then entries 7 and 8: C reads `entries/1` and
/// gets entries 1 to 6 with head (6, its hash); `entries/7` and a POST give
/// C 403; `GET /v1/groups` no longer lists G1 for C; C's own update reads
/// up to its removal, then gets [`Updated::Former`].
#[test]
fn shr02_t20_a_former_member_reads_up_to_its_removal() {
    let net = Net::new();
    let (mut a, _b, mut c, mut ga) = family(&net);
    let c_id = c.id;
    let mut gc = joined(&mut c);
    for n in 4..6 {
        append_u(&mut a, &mut ga, &|s, me| rotate_u(s, me, n));
    }
    append_u(&mut a, &mut ga, &|s, me| remove_u(s, me, c_id, 6));
    let h6 = ga.state.hash_at(6).unwrap();
    for n in 7..9 {
        append_u(&mut a, &mut ga, &|s, me| rotate_u(s, me, n));
    }
    let g = ga.state.group_id;
    let r = get(&mut c, &path_of(&g, 1));
    assert_eq!(r.status, 200);
    let read = read_entries(&r.body).unwrap();
    let seqs: Vec<u64> = read
        .entries
        .iter()
        .map(|e| e.as_ref().unwrap().seq)
        .collect();
    assert_eq!(seqs, [1, 2, 3, 4, 5, 6]);
    assert_eq!(read.head, (6, h6));
    assert_eq!(get(&mut c, &path_of(&g, 7)).status, 403);
    let e = signed(rotate_u(&ga.state, &c.id, 9), &c);
    assert_eq!(post(&mut c, &g, &e, Some("\"8\"")).status, 403);
    let listed = read_group_list(&get(&mut c, routes::GROUPS).body).unwrap();
    assert!(listed.is_empty());
    assert_eq!(c.c.update(&mut gc, &mut c.pins).unwrap(), Updated::Done);
    assert_eq!((gc.state.seq(), gc.state.former(&c_id)), (6, Some(6)));
    assert_eq!(c.c.update(&mut gc, &mut c.pins).unwrap(), Updated::Former);
}

/// T21: a second `create`, at seq 4, gets 400 (step 3) and a client
/// refuses it at step 3.
#[test]
fn shr02_t21_a_second_create() {
    let net = Net::new();
    let (mut a, _b, _c, mut ga) = family(&net);
    let g = ga.state.group_id;
    let mut e = create_k(g, &a.id, a.keys(), V, 2);
    (e.seq, e.prev) = ga.state.head();
    e.seq += 1;
    let e = signed(e, &a);
    assert_eq!(post(&mut a, &g, &e, Some("\"3\"")).status, 400);
    a.serve("GET", &path_of(&g, 4), 200, &reply_of(&[&e], head_of(&e)));
    let r = refused(a.c.update(&mut ga, &mut a.pins));
    assert_eq!((r.message, r.step), (GroupMessage::BadList, Some(Step(3))));
}

/// T22 and SHR-02.8: every status of the route table. Head at 3; entry 4
/// removes C: no `If-Match` 428 (and `*`); `"2"` 412 (and a weak tag);
/// `"3"` 201 with `ETag: "4"`; C then 403; a `create` at seq 2 400; one
/// whose signature fails 403; and the rest of the table: 201 of a create,
/// 400 for a body that does not read, 404 for an unknown group, a group
/// that does not list the caller and a `from` of 0, 405, 200 of both
/// lists, and 401 on every group route without a session.
#[test]
fn shr02_t22_preconditions_and_every_status() {
    let net = Net::new();
    let (mut a, _b, mut c, ga) = family(&net);
    let g = ga.state.group_id;
    let e = signed(remove_u(&ga.state, &a.id, c.id, 2), &a);
    assert_eq!(post(&mut a, &g, &e, None).status, 428);
    assert_eq!(post(&mut a, &g, &e, Some("*")).status, 428);
    assert_eq!(post(&mut a, &g, &e, Some("\"2\"")).status, 412);
    assert_eq!(post(&mut a, &g, &e, Some("W/\"3\"")).status, 412);
    let ok = post(&mut a, &g, &e, Some("\"3\""));
    assert_eq!((ok.status, ok.version), (201, Some(4)));
    assert_eq!(Appended::read(&ok.body).unwrap().seq, 4);
    let mut after = ga.state.clone();
    after.accept(&e, &Family).unwrap();
    let late = signed(rotate_u(&after, &c.id, 3), &c);
    assert_eq!(post(&mut c, &g, &late, Some("\"4\"")).status, 403);
    // POST /v1/groups: a create at seq 2, one whose signature fails, one
    // that passes.
    let g5 = Id::from_bytes([0x55; 16]);
    let cr = create_k(g5, &a.id, a.keys(), Id::from_bytes([0x56; 16]), 1);
    let mut at2 = cr.clone();
    at2.seq = 2;
    let at2 = signed(at2, &a);
    assert_eq!(create_raw(&mut a, &at2).status, 400);
    let mut forged = signed(cr.clone(), &a);
    forged.signature[5] ^= 1;
    assert_eq!(create_raw(&mut a, &forged).status, 403);
    let good = signed(cr, &a);
    let made = create_raw(&mut a, &good);
    assert_eq!((made.status, made.version), (201, Some(1)));
    let made = Appended::read(&made.body).unwrap();
    assert_eq!((made.group_id, made.seq), (Some(g5), 1));
    let mut s5 = State::new(g5);
    s5.accept(&good, &Family).unwrap();
    // 400: a body that does not read.
    let r =
        a.c.call(Method::Post(b"{\"entry\":1}"), routes::GROUPS, &[], LIMIT)
            .unwrap();
    assert_eq!(r.status, 400);
    assert_eq!(
        post_body(&mut a, &g, b"not json", Some("\"4\"")).status,
        400
    );
    // 404: an unknown group; a group whose state does not list C; from 0.
    let unknown = Id::from_bytes([0x44; 16]);
    assert_eq!(get(&mut a, &path_of(&unknown, 1)).status, 404);
    assert_eq!(get(&mut c, &path_of(&g5, 1)).status, 404);
    let other = signed(rotate_u(&s5, &c.id, 2), &c);
    assert_eq!(post(&mut c, &g5, &other, Some("\"1\"")).status, 404);
    assert_eq!(post(&mut a, &unknown, &other, Some("\"1\"")).status, 404);
    assert_eq!(get(&mut a, &path_of(&g, 0)).status, 404);
    // 405.
    let r =
        a.c.call(Method::Delete, routes::GROUPS, &[], LIMIT)
            .unwrap();
    assert_eq!(r.status, 405);
    // 200 of both lists.
    let r = get(&mut a, routes::GROUPS);
    assert_eq!(r.status, 200);
    assert_eq!(read_group_list(&r.body).unwrap().len(), 2);
    assert_eq!(read_from(&mut a, &g, 1).len(), 4);
    // 401 on every group route without a session.
    for (method, path) in [
        (Method::Post(b"{}"), routes::GROUPS.to_owned()),
        (Method::Get, routes::GROUPS.to_owned()),
        (Method::Get, path_of(&g, 1)),
        (Method::Post(b"{}"), append_path(&g)),
    ] {
        let r = a.c.send(method, &path, &[], LIMIT).unwrap();
        assert_eq!(r.status, 401, "{path}");
    }
}

/// T23: G1's id comes from larsal-crypto's random source (two groups, two
/// ids, neither zero, each the one the server answers and lists); a
/// `create` with G1's id, and one with a new id but V's vault id, get 409.
#[test]
fn shr02_t23_group_ids_and_409() {
    let net = Net::new();
    let mut a = mac(&net);
    let g1 = a.c.create_group(V, [1; HASH]).unwrap().unwrap();
    let g2 =
        a.c.create_group(Id::from_bytes([0x75; 16]), [1; HASH])
            .unwrap()
            .unwrap();
    let (i1, i2) = (g1.state.group_id, g2.state.group_id);
    assert_ne!(i1, i2);
    assert!(i1.as_bytes() != &[0; 16] && i2.as_bytes() != &[0; 16]);
    let listed: Vec<Id> = a.c.groups().unwrap().iter().map(|g| g.id).collect();
    assert!(listed.contains(&i1) && listed.contains(&i2));
    let same_id = signed(
        create_k(i1, &a.id, a.keys(), Id::from_bytes([0x74; 16]), 1),
        &a,
    );
    let same_vault = signed(
        create_k(Id::from_bytes([0x33; 16]), &a.id, a.keys(), V, 1),
        &a,
    );
    assert_eq!(create_raw(&mut a, &same_id).status, 409);
    assert_eq!(create_raw(&mut a, &same_vault).status, 409);
    assert_eq!(a.c.create_group(V, [1; HASH]).unwrap().unwrap_err(), 409);
}

/// T26: an `add` naming E's account with an identity key and a receiving
/// key A made, and a consent by that key, passes every client check but
/// the server's (403, nothing stored); with E's real keys and E's real
/// consent: 201.
#[test]
fn shr02_t26_made_up_keys() {
    let net = Net::new();
    let (mut a, _b, _c, ga) = family(&net);
    let e_mac = mac(&net);
    let made_up = AccountKeys::new().unwrap();
    let g = ga.state.group_id;
    let e = signed(
        add_k(&ga.state, &a.id, &e_mac.id, &made_up, Role::Member, 9),
        &a,
    );
    ga.state.clone().accept(&e, &Family).unwrap();
    assert_eq!(post(&mut a, &g, &e, Some("\"3\"")).status, 403);
    assert_eq!(server_head(&mut a, &g).0, 3);
    let real = signed(add_u(&ga.state, &a.id, &e_mac, Role::Member, 9), &a);
    assert_eq!(post(&mut a, &g, &real, Some("\"3\"")).status, 201);
    let mut s = ga.state.clone();
    s.accept(&real, &Family).unwrap();
    assert_eq!(server_head(&mut a, &g), s.head());
}

// --- T27 -------------------------------------------------------------------

/// T27: SHR-02.9's order. B at head (5, h5), entry 5 A's `remove C`; each
/// hostile reply gives one message and leaves B's state and pins unchanged;
/// an honest reply after each is accepted and G1 is in use again. Then the
/// 412 replay (a sibling, not a fork) and a fork.
#[test]
fn shr02_t27_the_order_of_the_checks() {
    let net = Net::new();
    let (mut a, mut b, c, mut ga) = family(&net);
    let c_id = c.id;
    append_u(&mut a, &mut ga, &|s, me| rotate_u(s, me, 4));
    let at4 = ga.state.clone();
    append_u(&mut a, &mut ga, &|s, me| remove_u(s, me, c_id, 5));
    let g = ga.state.group_id;
    let gb5 = joined(&mut b);
    let pins5 = b.pins.clone();
    let (s5, h5) = gb5.state.head();
    assert_eq!(s5, 5);
    let h4 = gb5.state.hash_at(4).unwrap();
    let a6 = signed(rotate_u(&gb5.state, &a.id, 6), &a);
    let mut bad6 = rotate_u(&gb5.state, &a.id, 6);
    bad6.prev = [7; HASH];
    let mut bad6 = signed(bad6, &a);
    bad6.signature[9] ^= 1;
    let mut leave_c = leave_u(&at4, &c_id);
    leave_c.seq = 5;
    let leave_c = signed(leave_c, &c);
    // A removed member's entry on another branch: C (a member before seq
    // 5, removed by entry 5) signs an entry 5 on a prev B never held. Its
    // signature verifies with C's old key, but C is no member at B's head:
    // no proof of a fork (SHR-02.9 step 2).
    let mut c5x = rotate_u(&at4, &c_id, 9);
    c5x.prev = [9; HASH];
    let c5x = signed(c5x, &c);
    let v2 = Id::from_bytes([0x72; 16]);
    let mut g2 = a.c.create_group(v2, [1; HASH]).unwrap().unwrap();
    for n in 2..6 {
        append_u(&mut a, &mut g2, &|s, me| rotate_v(s, me, v2, n));
    }
    let other6 = signed(rotate_v(&g2.state, &a.id, v2, 6), &a);
    assert_eq!(other6.seq, 6);
    let not_json = format!(
        "{{\"entries\":[\"not a record\"],\"head\":{{\"seq\":6,\"hash\":\"{}\"}}}}",
        base64::encode(Form::Url, &[0; HASH])
    );
    let cases: Vec<(Vec<u8>, GroupMessage)> = vec![
        (entries_reply(&[], (5, [3; HASH])), GroupMessage::BadList),
        (entries_reply(&[], (6, [3; HASH])), GroupMessage::BadList),
        (reply_of(&[&a6], (5, h5)), GroupMessage::BadList),
        (reply_of(&[&bad6], head_of(&bad6)), GroupMessage::BadList),
        (not_json.into_bytes(), GroupMessage::BadList),
        (entries_reply(&[], (4, h4)), GroupMessage::Rollback),
        (
            reply_of(&[&leave_c], head_of(&leave_c)),
            GroupMessage::BadList,
        ),
        (reply_of(&[&c5x], head_of(&c5x)), GroupMessage::BadList),
        (
            reply_of(&[&other6], head_of(&other6)),
            GroupMessage::BadList,
        ),
    ];
    for (i, (body, message)) in cases.into_iter().enumerate() {
        let (mut gb, mut pins) = (gb5.clone(), pins5.clone());
        b.serve("GET", &path_of(&g, 6), 200, &body);
        let r = refused(b.c.update(&mut gb, &mut pins));
        assert_eq!(r.message, message, "case {i}");
        assert_eq!(
            (&gb.state, &pins),
            (&gb5.state, &pins5),
            "case {i}: unchanged"
        );
        b.serve("GET", &path_of(&g, 6), 200, &reply_of(&[&a6], head_of(&a6)));
        assert_eq!(b.c.update(&mut gb, &mut pins).unwrap(), Updated::Done);
        assert_eq!((gb.state.seq(), gb.status), (6, Status::InUse), "case {i}");
    }
    // A fork: entry 6 validly signed by A on another prev.
    {
        let (mut gb, mut pins) = (gb5.clone(), pins5.clone());
        let mut e = rotate_u(&gb5.state, &a.id, 6);
        e.prev = [8; HASH];
        let e = signed(e, &a);
        b.serve("GET", &path_of(&g, 6), 200, &reply_of(&[&e], head_of(&e)));
        let r = refused(b.c.update(&mut gb, &mut pins));
        assert_eq!((r.message, gb.status), (GroupMessage::Fork, Status::Error));
    }
    // The 412 replay: A's entry 6 on the server; A signs entry 7, gets a
    // false 412, signs entry 7 again with a new `time` and gets 201; B
    // takes the second, then is served the first: a sibling.
    append_u(&mut a, &mut ga, &|s, me| rotate_u(s, me, 6));
    let (mut gb, mut pins) = (gb5.clone(), pins5.clone());
    assert_eq!(b.c.update(&mut gb, &mut pins).unwrap(), Updated::Done);
    assert_eq!(gb.state.seq(), 6);
    a.serve(
        "POST",
        &append_path(&g),
        412,
        br#"{"error":"precondition_failed"}"#,
    );
    let tries = Cell::new(0u64);
    a.c.append(&mut ga, &mut a.pins, &|s, me| {
        let mut e = rotate_u(s, me, 7);
        e.time = 1_800_000_000 + tries.get();
        tries.set(tries.get() + 1);
        Some(e)
    })
    .unwrap();
    assert_eq!(tries.get(), 2);
    let first7 = a
        .proxy
        .requests()
        .iter()
        .filter(|r| r.method == "POST" && r.path == append_path(&g))
        .map(|r| read_entry_body(&r.body).unwrap())
        .find(|e| e.seq == 7)
        .unwrap();
    assert_ne!(Some(first7.hash().unwrap()), ga.state.hash_at(7));
    assert_eq!(b.c.update(&mut gb, &mut pins).unwrap(), Updated::Done);
    assert_eq!(gb.state.hash_at(7), ga.state.hash_at(7));
    b.serve(
        "GET",
        &path_of(&g, 8),
        200,
        &reply_of(&[&first7], head_of(&first7)),
    );
    let r = refused(b.c.update(&mut gb, &mut pins));
    assert_eq!(r.message, GroupMessage::BadList, "a sibling on B's prev");
    assert_ne!(gb.status, Status::Error);
}

// --- T30, CRY-05 T16, T17 ---------------------------------------------------

/// T30 and CRY-05 T16, T17 (LD-666): G1 after A's create and D's add (and
/// B's): the sizes of SHR-02.16 on B and the server, every composite
/// signature verified on both; D's add with a 32-byte X25519 `kem_key`
/// signed by A's Ed25519 half alone, D's add with its signature stripped
/// to A's Ed25519 half, and D's add grown past 32 KiB are refused by the
/// server (400) and by a client (step 1), whose list stops before them; a
/// reply of 31 entries is refused before any entry is read.
#[test]
fn shr02_t30_cry05_t16_t17_hybrid_entries() {
    let net = Net::new();
    let mut a = mac(&net);
    let mut b = mac(&net);
    let d = mac(&net);
    let mut ga = a.c.create_group(V, [1; HASH]).unwrap().unwrap();
    let g = ga.state.group_id;
    let at1 = ga.state.clone();
    let add_d = signed(add_u(&at1, &a.id, &d, Role::Member, 1), &a);
    let ed = SecretBytes::new(a.keys().identity_private_key().expose()[32..].to_vec());
    let mut x25519 = add_d.clone();
    x25519.kem_key = vec![9; 32];
    x25519.signature = ed25519_sign(&ed, &x25519.message().unwrap())
        .unwrap()
        .to_vec();
    let mut stripped = add_d.clone();
    stripped.signature = ed25519_sign(&ed, &add_d.message().unwrap())
        .unwrap()
        .to_vec();
    let mut big = add_d.clone();
    big.keys = (0..400u16)
        .map(|i| {
            let mut v = [0u8; 16];
            v[..2].copy_from_slice(&i.to_be_bytes());
            KeyCheck {
                vault_id: Id::from_bytes(v),
                check: [1; HASH],
            }
        })
        .collect();
    assert!(big.to_json().len() > MAX_ENTRY);
    for bad in [&x25519, &stripped, &big] {
        assert_eq!(post(&mut a, &g, bad, Some("\"1\"")).status, 400);
    }
    assert_eq!(server_head(&mut a, &g).0, 1);
    assert_eq!(post(&mut a, &g, &add_d, Some("\"1\"")).status, 201);
    assert_eq!(a.c.update(&mut ga, &mut a.pins).unwrap(), Updated::Done);
    append_u(&mut a, &mut ga, &|s, me| add_u(s, me, &b, Role::Member, 2));
    let gb = joined(&mut b);
    assert_eq!(gb.state, ga.state, "B verified every entry");
    let all = read_from(&mut b, &g, 1);
    for e in &all {
        assert_eq!(e.signature.len(), 3373);
        if matches!(e.action, Action::Create | Action::Add) {
            assert_eq!(
                [e.identity_key.len(), e.kem_key.len(), e.kem_signature.len()],
                [1984, 1216, 3373]
            );
        }
        if e.action == Action::Add {
            assert_eq!(e.consent.len(), 3373);
        }
    }
    let mut b1 = Group::new(&gb.server, g);
    let mut pins = Pins::default();
    b.serve(
        "GET",
        &path_of(&g, 1),
        200,
        &reply_of(&[&all[0]], head_of(&all[0])),
    );
    assert_eq!(b.c.update(&mut b1, &mut pins).unwrap(), Updated::Done);
    for bad in [&x25519, &stripped, &big] {
        b.serve(
            "GET",
            &path_of(&g, 2),
            200,
            &reply_of(&[bad], (2, bad.hash().unwrap())),
        );
        let r = refused(b.c.update(&mut b1, &mut pins));
        assert_eq!((r.message, r.step), (GroupMessage::BadList, Some(Step(1))));
        assert_eq!(b1.state.seq(), 1, "the list stops before it");
    }
    let many: Vec<&Entry> = std::iter::repeat_n(&all[0], MAX_ENTRIES + 1).collect();
    b.serve(
        "GET",
        &path_of(&g, 2),
        200,
        &reply_of(&many, (31, [0; HASH])),
    );
    let r = refused(b.c.update(&mut b1, &mut pins));
    assert_eq!(
        (r.message, r.seq, r.step),
        (GroupMessage::BadList, None, None)
    );
}

// --- SHR-02.11: pins -------------------------------------------------------

/// SHR-02.11 and ruling (5): B's pin of C differs from C's identity key in
/// its last byte only (pins hold and compare whole keys): B takes G1 (its
/// own consent) but G1 is blocked on B: no open, upload, wrap or entry but
/// B's `leave`; B, a Member, may not remove C; the pin keeps its keys. A's
/// pin of C differs in the receiving key's last byte only: A may remove C
/// and nothing else; A's `remove C` lifts the block on A, and on B once B
/// reads it.
#[test]
fn shr02_11_a_pin_that_differs_blocks_the_group() {
    let net = Net::new();
    let (mut a, mut b, c, mut ga) = family(&net);
    let (mut ik, mut kk) = (
        c.keys().identity_public_key().to_vec(),
        c.keys().kem_public_key().to_vec(),
    );
    *ik.last_mut().unwrap() ^= 1;
    let pin = (ik, c.keys().kem_public_key().to_vec());
    b.pins.0.insert(c.id, pin.clone());
    let mut gb = joined(&mut b);
    assert_eq!(gb.status, Status::Blocked);
    assert_eq!(gb.blocked.iter().collect::<Vec<_>>(), [&c.id]);
    for act in [
        Act::Open,
        Act::Upload,
        Act::Wrap,
        Act::Sign(Action::Rotate, None),
        Act::Sign(Action::Remove, Some(c.id)),
    ] {
        assert!(!gb.may(&b.id, act), "{act:?}");
    }
    assert!(gb.may(&b.id, Act::Sign(Action::Leave, Some(b.id))));
    assert_eq!(b.pins.0[&c.id], pin, "the pin keeps its keys");
    *kk.last_mut().unwrap() ^= 1;
    a.pins
        .0
        .insert(c.id, (c.keys().identity_public_key().to_vec(), kk));
    assert_eq!(a.c.update(&mut ga, &mut a.pins).unwrap(), Updated::Done);
    assert_eq!(ga.status, Status::Blocked);
    assert!(ga.may(&a.id, Act::Sign(Action::Remove, Some(c.id))));
    assert!(!ga.may(&a.id, Act::Sign(Action::Remove, Some(b.id))));
    assert!(!ga.may(&a.id, Act::Upload));
    let c_id = c.id;
    append_u(&mut a, &mut ga, &|s, me| remove_u(s, me, c_id, 2));
    assert_eq!((ga.status, ga.blocked.len()), (Status::InUse, 0));
    assert_eq!(b.c.update(&mut gb, &mut b.pins).unwrap(), Updated::Done);
    assert_eq!((gb.status, gb.state.seq()), (Status::InUse, 4));
}

// --- T17 -------------------------------------------------------------------

/// xorshift64*, fixed seeds.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }

    fn id(&mut self) -> Id {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&self.next().to_be_bytes());
        b[8..].copy_from_slice(&self.next().to_be_bytes());
        Id::from_bytes(b)
    }
}

/// One random entry valid on `s` (T17's generator), signed by its signer,
/// or `None` when the drawn action has no valid form here.
fn random_entry(rng: &mut Rng, s: &State, macs: &[Mac], vault: Id, n: u8) -> Option<Entry> {
    let members: Vec<(AccountId, Role)> = s.members.iter().map(|(id, m)| (*id, m.role)).collect();
    let organizers: Vec<AccountId> = members
        .iter()
        .filter(|(_, r)| *r == Role::Organizer)
        .map(|(id, _)| *id)
        .collect();
    let by = organizers[rng.below(organizers.len())];
    let others: Vec<AccountId> = members
        .iter()
        .map(|(id, _)| *id)
        .filter(|id| *id != by)
        .collect();
    let e = match rng.below(5) {
        0 => {
            let out: Vec<&Mac> = macs[..6]
                .iter()
                .filter(|m| !s.members.contains_key(&m.id))
                .collect();
            if out.is_empty() {
                return None;
            }
            let who = out[rng.below(out.len())];
            let role = if organizers.len() < 2 && rng.below(2) == 0 {
                Role::Organizer
            } else {
                Role::Member
            };
            add_u(s, &by, who, role, n)
        }
        1 if !others.is_empty() => remove_v(s, &by, others[rng.below(others.len())], vault, n),
        2 => {
            let (me, role) = members[rng.below(members.len())];
            if members.len() < 2 || (role == Role::Organizer && organizers.len() < 2) {
                return None;
            }
            leave_u(s, &me)
        }
        3 if !others.is_empty() => {
            let who = others[rng.below(others.len())];
            let role = match s.members[&who].role {
                Role::Member if organizers.len() < 2 => Role::Organizer,
                Role::Organizer => Role::Member,
                _ => return None,
            };
            role_u(s, &by, who, role)
        }
        4 => rotate_v(s, &by, vault, n),
        _ => return None,
    };
    let signer = macs.iter().find(|m| m.id == e.signer).unwrap();
    let e = signed(e, signer);
    s.clone().accept(&e, &Family).ok().map(|()| e)
}

/// A valid family list of `len` entries on a new group and vault: `create`
/// by the first person, then random valid entries.
fn valid_list(rng: &mut Rng, macs: &[Mac], len: usize) -> (Vec<Entry>, State) {
    let (group, vault) = (rng.id(), rng.id());
    let first = signed(
        create_k(group, &macs[0].id, macs[0].keys(), vault, 1),
        &macs[0],
    );
    let mut s = State::new(group);
    s.accept(&first, &Family).unwrap();
    let mut list = vec![first];
    while list.len() < len {
        let n = u8::try_from(list.len()).unwrap();
        if let Some(e) = random_entry(rng, &s, macs, vault, n) {
            s.accept(&e, &Family).unwrap();
            list.push(e);
        }
    }
    (list, s)
}

#[derive(Debug, Clone, Copy)]
enum Change {
    Byte,
    Field,
    Order,
    Signer,
    Drop,
}

/// `list` changed once at entry `i`; the changed list is refused at index
/// `i`.
fn change(rng: &mut Rng, list: &[Entry], how: Change, i: usize, macs: &[Mac]) -> Vec<Entry> {
    let mut out = list.to_vec();
    match how {
        Change::Order => {
            out.swap(i, i + 1);
            return out;
        }
        Change::Drop => {
            out.remove(i);
            return out;
        }
        Change::Byte | Change::Field | Change::Signer => {}
    }
    let mut before = State::new(list[0].group_id);
    for e in &list[..i] {
        before.accept(e, &Family).unwrap();
    }
    let e = &mut out[i];
    match how {
        Change::Byte => {
            let mut fields: Vec<&mut [u8]> = vec![&mut e.prev[..], &mut e.signature[..]];
            for f in [
                &mut e.identity_key,
                &mut e.kem_key,
                &mut e.kem_signature,
                &mut e.consent,
            ] {
                if !f.is_empty() {
                    fields.push(&mut f[..]);
                }
            }
            for k in &mut e.keys {
                fields.push(&mut k.check[..]);
            }
            let at = rng.below(fields.len());
            let f = &mut fields[at];
            let byte = rng.below(f.len());
            f[byte] ^= 1 + u8::try_from(rng.below(255)).unwrap();
        }
        Change::Field => match rng.below(4) {
            0 => e.time += 1,
            1 => e.seq += 1,
            2 => e.group_id = rng.id(),
            _ => {
                e.role = Some(if e.role == Some(Role::Member) {
                    Role::Organizer
                } else {
                    Role::Member
                });
            }
        },
        Change::Signer => {
            let plain: Vec<&Mac> = macs
                .iter()
                .filter(|m| {
                    m.id != e.signer
                        && before
                            .members
                            .get(&m.id)
                            .is_some_and(|x| x.role == Role::Member)
                })
                .collect();
            let by = if e.action == Action::Create || plain.is_empty() {
                &macs[6]
            } else {
                plain[rng.below(plain.len())]
            };
            e.signer = by.id;
            *e = signed(e.clone(), by);
        }
        Change::Order | Change::Drop => {}
    }
    out
}

/// A client reads `list` one entry per reply (SHR-02.9): its state, or the
/// index and step of the refused entry.
fn client_reads(list: &[Entry]) -> Result<State, (usize, Step)> {
    let mut held = State::new(list[0].group_id);
    let pins = Pins::default();
    for (i, e) in list.iter().enumerate() {
        match check_reply(&held, &pins, &reply_of(&[e], head_of(e))) {
            Ok(p) => held = p.state,
            Err(r) => {
                assert_eq!(r.message, GroupMessage::BadList, "entry {i}");
                return Err((i, r.step.unwrap()));
            }
        }
    }
    Ok(held)
}

/// A client reads `list` as the server pages it: 30 entries a reply, each
/// naming the last entry as the head.
fn client_pages(list: &[Entry]) -> State {
    let head = head_of(list.last().unwrap());
    let mut held = State::new(list[0].group_id);
    let mut pins = Pins::default();
    for page in list.chunks(MAX_ENTRIES) {
        let refs: Vec<&Entry> = page.iter().collect();
        let p = check_reply(&held, &pins, &reply_of(&refs, head)).unwrap();
        (held, pins) = (p.state, p.pins);
    }
    held
}

/// Larsal's server takes `list` in order: the `create` by
/// `POST /v1/groups`, each other entry with `If-Match` on its head, sent
/// by a member of the state the server holds. The index and status of the
/// first refusal, else the state.
fn server_takes(
    net: &Net,
    macs: &mut [Mac],
    posts: &Cell<u32>,
    list: &[Entry],
) -> Result<State, (usize, u16)> {
    let mut held = State::new(list[0].group_id);
    for (i, e) in list.iter().enumerate() {
        posts.set(posts.get() + 1);
        if posts.get().is_multiple_of(40) {
            net.later();
        }
        let status = if i == 0 {
            create_raw(&mut macs[0], e).status
        } else {
            let at = macs
                .iter()
                .position(|m| held.members.contains_key(&m.id))
                .unwrap();
            let tag = routes::etag(held.seq());
            post(&mut macs[at], &held.group_id, e, Some(&tag)).status
        };
        if status != 201 {
            return Err((i, status));
        }
        held.accept(e, &Family).unwrap_or_else(|step| {
            panic!("the server took entry {i}; the client refuses it at {step:?}")
        });
    }
    Ok(held)
}

/// T17 (ruling (7)): valid family lists of 1 to 50 entries with real
/// signatures, each from a generator of valid `add`, `remove`, `leave`,
/// `role` and `rotate` entries, are taken by Larsal's server and by a
/// client, which reads the same state from the server's pages; a second
/// valid list of each size, changed once (a byte, a field, the order, the
/// signer, a dropped entry), is refused by the client and the server at
/// the same entry and step: 400 for steps 1 to 3, else 403.
#[test]
fn shr02_t17_property_valid_lists_taken_changed_lists_refused_alike() {
    let net = Net::new();
    let mut macs: Vec<Mac> = Vec::new();
    let posts = Cell::new(0);
    let mut rng = Rng(0x5eed_0e18_5202_0017);
    let mut cases: Vec<(usize, Change)> = vec![
        (1, Change::Byte),
        (50, Change::Order),
        (1, Change::Signer),
        (1, Change::Field),
        (2, Change::Drop),
        (2, Change::Order),
    ];
    let kinds = [
        Change::Byte,
        Change::Field,
        Change::Order,
        Change::Signer,
        Change::Drop,
    ];
    for k in 0..10 {
        cases.push((2 + rng.below(49), kinds[k % 5]));
    }
    let mut classes = [0usize; 2];
    for (case, (len, how)) in cases.into_iter().enumerate() {
        // E18-S3: a case makes up to two groups (its valid list's and its
        // changed list's) and an account is in at most `MAX_ACCOUNT_GROUPS`
        // groups (4, m42 lead row 15): every second case takes seven new
        // accounts.
        if case % 2 == 0 {
            macs = (0..7).map(|_| mac(&net)).collect();
        }
        let (list, state) = valid_list(&mut rng, &macs, len);
        assert_eq!(client_reads(&list), Ok(state.clone()), "case {case}");
        assert_eq!(client_pages(&list), state, "case {case}");
        let taken = server_takes(&net, &mut macs, &posts, &list);
        assert_eq!(taken, Ok(state.clone()), "case {case}");
        let reader = macs
            .iter()
            .position(|m| state.members.contains_key(&m.id))
            .unwrap();
        let m = &mut macs[reader];
        let mut g = Group::new(&m.proxy.address(), state.group_id);
        assert_eq!(
            m.c.update(&mut g, &mut Pins::default()).unwrap(),
            Updated::Done
        );
        assert_eq!(
            g.state, state,
            "case {case}: the client reads the server's state"
        );

        let (other, _) = valid_list(&mut rng, &macs, len);
        let last = if matches!(how, Change::Order | Change::Drop) {
            len - 1
        } else {
            len
        };
        let i = rng.below(last);
        let changed = change(&mut rng, &other, how, i, &macs);
        let (ci, step) = client_reads(&changed).unwrap_err();
        let (si, status) = server_takes(&net, &mut macs, &posts, &changed).unwrap_err();
        assert_eq!((ci, si), (i, i), "case {case}: {how:?} at {i}");
        let class = if step.is_form() { 400 } else { 403 };
        assert_eq!(status, class, "case {case}: {how:?} at {i}, step {step:?}");
        classes[usize::from(!step.is_form())] += 1;
    }
    assert!(
        classes[0] > 0 && classes[1] > 0,
        "both classes: {classes:?}"
    );
    eprintln!(
        "T17: 16 cases, {} posts; refusals 400/403: {classes:?}",
        posts.get()
    );
}

// --- T19 and SHR-02.14 ------------------------------------------------------

/// Three accounts' keys and a family list made on this Mac only: A's
/// create, A's add B and add C.
fn local_family() -> (Vec<(AccountId, AccountKeys)>, State) {
    let people: Vec<(AccountId, AccountKeys)> = (1..=3u8)
        .map(|n| (AccountId::from_bytes([n; 16]), AccountKeys::new().unwrap()))
        .collect();
    let g = Id::from_bytes([0x61; 16]);
    let (a, ka) = &people[0];
    let mut s = State::new(g);
    let e = sign(create_k(g, a, ka, V, 1), ka).unwrap();
    s.accept(&e, &Family).unwrap();
    for (n, (id, k)) in people.iter().enumerate().skip(1) {
        let n = u8::try_from(n).unwrap();
        let e = sign(add_k(&s, a, id, k, Role::Member, n), ka).unwrap();
        s.accept(&e, &Family).unwrap();
    }
    (people, s)
}

fn groups_file(people: &[(AccountId, AccountKeys)], state: State) -> Groups {
    let mut pins = Pins::default();
    for (id, k) in people {
        pins.0.insert(
            *id,
            (
                k.identity_public_key().to_vec(),
                k.kem_public_key().to_vec(),
            ),
        );
    }
    Groups {
        groups: vec![Group {
            server: "https://127.0.0.1:9".into(),
            state,
            status: Status::InUse,
            blocked: std::collections::BTreeSet::new(),
        }],
        pins,
    }
}

fn has(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// A value in LD-426's five forms: raw, upper hex, lower hex, padded base64
/// and URL base64 (SYN-03 T24's method).
fn encoded(value: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let hex: String = value.iter().map(|b| format!("{b:02x}")).collect();
    vec![
        ("raw", value.to_vec()),
        ("upper hex", hex.to_uppercase().into_bytes()),
        ("lower hex", hex.into_bytes()),
        ("base64", base64::encode(Form::Padded, value).into_bytes()),
        ("base64url", base64::encode(Form::Url, value).into_bytes()),
    ]
}

/// An account's private values: `S_acct`, the identity private key and
/// each half, the receiving seed and the blob's plaintext.
fn secrets(name: &str, k: &AccountKeys) -> Vec<(String, Vec<u8>)> {
    let identity = k.identity_private_key().expose();
    vec![
        (
            format!("{name}'s S_acct"),
            k.account_secret().expose().to_vec(),
        ),
        (format!("{name}'s identity private key"), identity.to_vec()),
        (format!("{name}'s ML-DSA seed"), identity[..32].to_vec()),
        (format!("{name}'s Ed25519 seed"), identity[32..].to_vec()),
        (
            format!("{name}'s receiving seed"),
            k.kem_seed().expose().to_vec(),
        ),
        (
            format!("{name}'s blob plaintext"),
            k.blob_plaintext().expose().to_vec(),
        ),
    ]
}

/// The needles of `values`, each in the five forms and its SHA-256 in the
/// five forms.
fn needles(values: &[(String, Vec<u8>)]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for (name, v) in values {
        let digest = sha256(&[v.as_slice()]).expose().to_vec();
        for (form, bytes) in encoded(v) {
            out.push((format!("{name}, {form}"), bytes));
        }
        for (form, bytes) in encoded(&digest) {
            out.push((format!("SHA-256 of {name}, {form}"), bytes));
        }
    }
    out
}

/// SHR-02.14 and ruling (5): the groups file is written with mode 0600 in a
/// folder of mode 0700 and reads back the same; a head that would move
/// back (a lower `seq`, or the same `seq` with another hash) is refused and
/// the file stays as it was; a higher head is written.
#[test]
fn shr02_14_the_groups_file_and_its_head_only_moves_forward() {
    use std::os::unix::fs::PermissionsExt;
    let (people, s) = local_family();
    let dir = scratch("e18s2-head");
    let path = dir.0.join("state").join("groups.json");
    let file = groups_file(&people, s);
    file.save(&path).unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&path), mode(path.parent().unwrap())), (0o600, 0o700));
    assert_eq!(Groups::load(&path).unwrap(), file);
    let bytes = std::fs::read(&path).unwrap();
    let mut lower = file.clone();
    lower.groups[0].state.hashes.pop();
    let mut other = file.clone();
    other.groups[0].state.hashes[2][0] ^= 1;
    for back in [&lower, &other] {
        let e = back.save(&path).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "unchanged");
    }
    let mut higher = file.clone();
    higher.groups[0].state.hashes.push([4; HASH]);
    higher.save(&path).unwrap();
    assert_eq!(Groups::load(&path).unwrap(), higher);
}

const T19: &str = "LARSAL_E18S2_T19";

/// The hash T19's writer appends as its `j`th made-up entry.
fn t19_hash(j: usize) -> [u8; HASH] {
    let j = j.to_be_bytes();
    let d = sha256(&[&b"t19"[..], &j[..]]);
    d.expose().try_into().unwrap()
}

/// T19's writer (the test hook): with `LARSAL_E18S2_T19` set to a folder,
/// it writes the groups file there again and again, one made-up entry more
/// each time, marks `at` once it has written, and stops when it is killed
/// (or after 10 s). Under a plain `--ignored`, it does nothing.
#[test]
#[ignore = "run by shr02_t19_a_kill_while_the_groups_file_is_written"]
fn shr02_t19_child() {
    let Some(dir) = std::env::var_os(T19) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let path = dir.join("state").join("groups.json");
    let mut file = Groups::load(&path).unwrap();
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(10) {
        let hashes = &mut file.groups[0].state.hashes;
        hashes.push(t19_hash(hashes.len() - 3));
        file.save(&path).unwrap();
        if !dir.join("at").exists() {
            std::fs::write(dir.join("at"), b"1").unwrap();
        }
    }
}

/// T19 (SHR-02.14): the test's own child writes the groups file again and
/// again and is killed by its handle at a random point, six times; after
/// each, the file reads and holds the old state or a newer whole one
/// (every made-up entry the writer's, the real list and the pins
/// unchanged), never a lower head, has mode 0600, and holds no private
/// value of the three accounts in any of LD-426's forms (no wrap or vault
/// key exists in this story).
#[test]
fn shr02_t19_a_kill_while_the_groups_file_is_written() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Child, Command, Stdio};
    /// Kills and reaps its child when dropped, also when the test panics.
    struct Killed(Child);
    impl Drop for Killed {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let (people, s) = local_family();
    let dir = scratch("e18s2-t19");
    let path = dir.0.join("state").join("groups.json");
    let base = groups_file(&people, s);
    base.save(&path).unwrap();
    let values: Vec<(String, Vec<u8>)> = people
        .iter()
        .zip(["A", "B", "C"])
        .flat_map(|((_, k), name)| secrets(name, k))
        .collect();
    let needles = needles(&values);
    let mut rng = Rng(0x7419_7419);
    let mut last = 3;
    for round in 0..6 {
        let _ = std::fs::remove_file(dir.0.join("at"));
        let child = Killed(
            Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "group::tests::shr02_t19_child"])
                .env(T19, &dir.0)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let waited = Instant::now();
        while !dir.0.join("at").exists() {
            assert!(waited.elapsed() < Duration::from_secs(10), "round {round}");
            std::thread::sleep(Duration::from_millis(2));
        }
        std::thread::sleep(Duration::from_millis(u64::try_from(rng.below(25)).unwrap()));
        drop(child);
        let read = Groups::load(&path).unwrap();
        assert_eq!(read.pins, base.pins, "round {round}");
        let (now, was) = (&read.groups[0], &base.groups[0]);
        assert_eq!(now.state.members, was.state.members, "round {round}");
        assert_eq!(now.state.hashes[..3], was.state.hashes[..], "round {round}");
        for (j, h) in now.state.hashes[3..].iter().enumerate() {
            assert_eq!(*h, t19_hash(j), "round {round}: made-up entry {j}");
        }
        assert!(now.state.seq() >= last, "round {round}: never a lower head");
        last = now.state.seq();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "round {round}");
        let bytes = std::fs::read(&path).unwrap();
        for (name, n) in &needles {
            assert!(!has(&bytes, n), "round {round}: {name}");
        }
    }
    assert!(last > 3, "the writer wrote");
    eprintln!(
        "T19: 6 kills; head {last}; {} needles; none found",
        needles.len()
    );
}

// --- Ruling (8): zero knowledge -------------------------------------------

/// Every file under `dir`, with its bytes.
fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                dirs.push(p);
            } else {
                let bytes = std::fs::read(&p).unwrap();
                out.push((p, bytes));
            }
        }
    }
    out
}

/// The names of an entry's record (SHR-02.4): ids, numbers, words, keys and
/// signatures; no name or email.
const ENTRY_NAMES: [&str; 18] = [
    "group_id",
    "seq",
    "prev",
    "time",
    "signer",
    "action",
    "kind",
    "member_id",
    "identity_key",
    "kem_key",
    "kem_signature",
    "role",
    "vault_id",
    "right",
    "invite_id",
    "consent",
    "keys",
    "signature",
];

/// Ruling (8), SYN-03 T24's method with LD-426's five forms: after a full
/// family run (create, three adds, a role change, a rotation, a removal, a
/// leave, a former member's read, every Mac's groups file written), no
/// private value of the four accounts (`S_acct`, the identity private key
/// and each half, the receiving seed, the blob's plaintext), in any form or
/// as its SHA-256 in any form, is in any request or reply through the four
/// proxies, any file of the server's data folder or any groups file. Every
/// entry the server keeps holds only SHR-02.4's names.
#[test]
fn shr02_ruling8_no_key_in_any_stored_byte_after_a_family_run() {
    let net = Net::new();
    let (mut a, mut b, mut c, mut ga) = family(&net);
    let d = mac(&net);
    let (b_id, d_id) = (b.id, d.id);
    append_u(&mut a, &mut ga, &|s, me| add_u(s, me, &d, Role::Member, 3));
    append_u(&mut a, &mut ga, &|s, me| {
        role_u(s, me, b_id, Role::Organizer)
    });
    append_u(&mut a, &mut ga, &|s, me| rotate_u(s, me, 2));
    append_u(&mut a, &mut ga, &|s, me| remove_u(s, me, d_id, 3));
    let mut gc = joined(&mut c);
    append_u(&mut c, &mut gc, &|s, me| leave_u(s, me));
    let mut gb = joined(&mut b);
    assert_eq!(a.c.update(&mut ga, &mut a.pins).unwrap(), Updated::Done);
    assert_eq!(b.c.update(&mut gb, &mut b.pins).unwrap(), Updated::Done);
    assert_eq!((ga.state.seq(), gb.state.seq()), (8, 8));
    assert_eq!(c.c.update(&mut gc, &mut c.pins).unwrap(), Updated::Former);
    let folder = scratch("e18s2-zk");
    for (name, m, g) in [("a", &a, &ga), ("b", &b, &gb), ("c", &c, &gc)] {
        let file = Groups {
            groups: vec![g.clone()],
            pins: m.pins.clone(),
        };
        file.save(&folder.0.join(format!("groups-{name}.json")))
            .unwrap();
    }
    let mut places: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, m) in [("A", &a), ("B", &b), ("C", &c), ("D", &d)] {
        for (i, (q, reply)) in m.proxy.seen.lock().unwrap().iter().enumerate() {
            places.push((format!("{name}'s request {i}"), q.raw.clone()));
            places.push((format!("{name}'s reply {i}"), reply.clone()));
        }
    }
    let stored = files(&net.app._data.0);
    let state_files = files(&folder.0);
    let (server_files, groups_files) = (stored.len(), state_files.len());
    for (p, bytes) in stored.into_iter().chain(state_files) {
        places.push((p.display().to_string(), bytes));
    }
    let values: Vec<(String, Vec<u8>)> = [("A", &a), ("B", &b), ("C", &c), ("D", &d)]
        .iter()
        .flat_map(|(name, m)| secrets(name, m.keys()))
        .collect();
    let needles = needles(&values);
    let mut found = Vec::new();
    for (place, bytes) in &places {
        for (name, n) in &needles {
            if has(bytes, n) {
                found.push(format!("{name} in {place}"));
            }
        }
    }
    let searched: usize = places.iter().map(|(_, b)| b.len()).sum();
    eprintln!(
        "ruling (8): {} values of 4 accounts in 6 kinds, {} needles (5 forms, \
         and SHA-256 in 5 forms), {} places ({server_files} server files, \
         {groups_files} groups files, the rest proxied requests and replies), \
         {searched} bytes: {} found",
        values.len(),
        needles.len(),
        places.len(),
        found.len()
    );
    assert!(found.is_empty(), "{found:?}");
    let r = get(&mut a, &path_of(&ga.state.group_id, 1));
    let reply = larsal_model::json::from_slice_unique(&r.body).unwrap();
    let entries = reply.get("entries").unwrap().as_array().unwrap();
    assert_eq!(entries.len(), 8);
    for e in entries {
        for name in e.as_object().unwrap().keys() {
            assert!(ENTRY_NAMES.contains(&name.as_str()), "{name}");
        }
    }
}

// --- Round 2 (R2-2, R2-4, R2-5, R2-6) -----------------------------------

/// R2-2 (F2): `Server::append` keeps to the status gate. A's own Mac holds
/// a pin of C's account on other keys (SHR-02.11), so G1 is Blocked: a
/// rotate is refused with `Fail::Key` and no request for G1 is sent (no
/// POST, no GET); the gate's one exception, A's `remove` of C, goes
/// through. Then A's Mac is shown a changed `prev` signed by A (a fork) and
/// G1 is in Error: a rotate is refused the same way, and the server's head
/// does not move.
#[test]
fn e18_s2_r2_2_append_keeps_to_the_gate_when_blocked_and_after_a_fork() {
    let net = Net::new();
    let (mut a, _b, c, mut ga) = family(&net);
    let (g, c_id) = (ga.state.group_id, c.id);
    let other = AccountKeys::new().unwrap();
    a.pins.0.insert(
        c_id,
        (
            other.identity_public_key().to_vec(),
            other.kem_public_key().to_vec(),
        ),
    );
    assert_eq!(a.c.update(&mut ga, &mut a.pins).unwrap(), Updated::Done);
    assert_eq!(ga.status, Status::Blocked);
    assert_eq!(ga.blocked.iter().copied().collect::<Vec<_>>(), [c_id]);
    let rotate = |s: &State, me: &AccountId| Some(rotate_u(s, me, 4));
    let asked = a.asked(&g);
    assert_eq!(a.c.append(&mut ga, &mut a.pins, &rotate), Err(Fail::Key));
    assert_eq!(a.asked(&g), asked, "blocked: no POST and no GET");
    assert_eq!(server_head(&mut a, &g).0, 3);
    assert_eq!(
        append_u(&mut a, &mut ga, &|s, me| remove_u(s, me, c_id, 5)),
        4
    );
    assert_eq!(ga.status, Status::InUse);
    let mut e = rotate_u(&ga.state, &a.id, 6);
    e.prev[0] ^= 1;
    let e = signed(e, &a);
    a.serve("GET", &path_of(&g, 5), 200, &reply_of(&[&e], head_of(&e)));
    let r = refused(a.c.update(&mut ga, &mut a.pins));
    assert_eq!((r.message, ga.status), (GroupMessage::Fork, Status::Error));
    let asked = a.asked(&g);
    assert_eq!(a.c.append(&mut ga, &mut a.pins, &rotate), Err(Fail::Key));
    assert_eq!(a.asked(&g), asked, "after a fork: no POST and no GET");
    assert_eq!(server_head(&mut a, &g).0, 4);
}

/// R2-4 (F7): T23's id clause. `create_group` takes each group id from
/// `larsal_crypto::random::fill` (group.rs, `Server::create_group`; shown
/// by reading, as larsal-crypto has no counter seam): 64 groups made here
/// have 64 distinct ids, none of them zero. E18-S3: four groups from each
/// of 16 accounts, as an account is in at most `MAX_ACCOUNT_GROUPS` groups
/// (m42 lead row 15).
#[test]
fn e18_s2_r2_4_sixty_four_group_ids_distinct_and_non_zero() {
    let net = Net::new();
    let mut ids = BTreeSet::new();
    for k in 0..16u8 {
        let mut a = mac(&net);
        for n in 0..4u8 {
            let g =
                a.c.create_group(Id::from_bytes([k * 4 + n + 1; 16]), [1; HASH]);
            let id = g.unwrap().unwrap().state.group_id;
            assert_ne!(id.as_bytes(), &[0; 16]);
            ids.insert(id);
        }
    }
    assert_eq!(ids.len(), 64);
}

/// R2-6: when the groups file there does not read, `Groups::save` writes
/// nothing and says so (`InvalidData`), since it cannot tell whether a
/// head would move back (fail closed); with no file there it writes.
#[test]
fn e18_s2_r2_6_an_unreadable_groups_file_is_not_overwritten() {
    let (people, s) = local_family();
    let dir = scratch("e18s2-r2-6");
    let path = dir.0.join("state").join("groups.json");
    let file = groups_file(&people, s);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"{\"groups\":").unwrap();
    let e = file.save(&path).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(std::fs::read(&path).unwrap(), b"{\"groups\":");
    std::fs::remove_file(&path).unwrap();
    file.save(&path).unwrap();
    assert_eq!(Groups::load(&path).unwrap(), file);
}

// Checker 1's own cases of round 1, taken as they are (R2-1, R2-2, R2-3,
// and the cost of the group list for R2-5).
mod c1;

// The round 2 Checkers' cases the m42 lead rows adopt (E18-S3), and the
// shared vault on a Mac (E18-S3).
mod c1r2;
mod c2;
mod shared;

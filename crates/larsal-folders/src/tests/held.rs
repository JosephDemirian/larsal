//! U1, U2 and U7 (1) (round 12): a stopped record is held as it is. Checker 1's round 11
//! probes Q1 to Q6 (c1r11_probes.rs), ported with the round 12 end: the next unlock moves
//! and removes nothing of an Aborted record but a folder node its ID proves (U2); every
//! planted node stays byte for byte at its place, the record stays listed, and the unlock
//! answers Uncertain. U7 (1): U2's ID proof and its free-place proof, each reached.
//! U7 (2): close_staging's taken arm.

use super::common::{
    ENC, MAC, PASSWORD, deflated, demo_bytes, dir_path, raw_name, raw_tree, seal_plain, secret,
    sha256_hex,
};
use super::{Fx, fx};
use crate::seam::{self, Point};
use crate::store::Op;
use crate::{Error, OpKind, OpState, Vault};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

pub(super) fn go() -> impl FnMut(crate::Phase, u64) -> bool {
    |_, _| true
}

pub(super) fn long_name() -> String {
    format!("{}.bin", "l".repeat(226))
}

pub(super) fn top_node(fx: &Fx, name: &str, short: bool) -> PathBuf {
    let stored = raw_name(&ENC, &MAC, b"", name);
    let top = fx.path.join(dir_path(&ENC, &MAC, b""));
    if short {
        top.join(deflated(&stored))
    } else {
        top.join(stored)
    }
}

fn staging(fx: &Fx) -> PathBuf {
    std::fs::read_dir(&fx.path)
        .unwrap()
        .filter_map(Result::ok)
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".larsal-staging-")
        })
        .expect("a staging folder")
        .path()
}

/// The user's tree and every staging folder, by path relative to the vault folder, each
/// file with its SHA-256 and each folder as `path/`.
pub(super) fn snapshot(fx: &Fx) -> BTreeMap<String, String> {
    raw_tree(&fx.path)
        .into_iter()
        .filter(|(k, _)| k.starts_with("d/") || k.starts_with(".larsal-staging-"))
        .collect()
}

pub(super) fn where_is(fx: &Fx, bytes: &[u8]) -> Vec<String> {
    let want = sha256_hex(bytes);
    raw_tree(&fx.path)
        .into_iter()
        .filter(|(_, v)| *v == want)
        .map(|(k, _)| k)
        .collect()
}

fn rel(fx: &Fx, p: &Path) -> String {
    p.strip_prefix(&fx.path)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

/// The records of `kind`, each with its state: the call's record must stay listed.
fn states(fx: &Fx, kind: OpKind) -> Vec<Option<OpState>> {
    fx.vault
        .recovery_items()
        .unwrap()
        .into_iter()
        .filter(|i| i.kind == Some(kind))
        .map(|i| i.state)
        .collect()
}

/// The journal asks of a whole run.
pub(super) fn count_asks(run: impl FnOnce() -> Result<(), Error>) -> usize {
    let n = Rc::new(Cell::new(0usize));
    let c = Rc::clone(&n);
    seam::at_points(move |p, _| {
        if p == Point::Ask(Op::Journal) {
            c.set(c.get() + 1);
        }
        false
    });
    let got = run();
    seam::clear();
    assert_eq!(got, Ok(()), "a whole run");
    n.get()
}

/// A run stopped by a lock at its `asks`-th journal ask (its Done record), `after_seal`
/// run at the stop's seal, and a crash at put back `k` (0: right after the seal).
pub(super) fn stop_run(
    asks: usize,
    k: Option<usize>,
    after_seal: impl FnOnce() + 'static,
    run: impl FnOnce() -> Result<(), Error>,
) -> (Result<(), Error>, bool) {
    let backs = Rc::new(Cell::new(0usize));
    let b = Rc::clone(&backs);
    let mut hook = Some(after_seal);
    seam::at_every_point(move |now| {
        if now == "stop.after_seal" {
            if let Some(h) = hook.take() {
                h();
            }
            if k == Some(0) {
                seam::crash_at("stop.after_seal");
            }
        }
        if now == "stop.put_back" {
            b.set(b.get() + 1);
            if Some(b.get()) == k {
                seam::crash_at("stop.put_back");
            }
        }
    });
    let n = Rc::new(Cell::new(0usize));
    let a = Rc::clone(&n);
    seam::at_points(move |p, _| {
        if p == Point::Ask(Op::Journal) {
            a.set(a.get() + 1);
            return a.get() == asks;
        }
        false
    });
    let got = run();
    let crashed = seam::crashed();
    seam::clear();
    (got, crashed)
}

/// An unlock cut by a lock at the resume's first ask or check, then (by `reopen`) a
/// second unlock: whether the cut came.
fn unlock_cut_then_again(fx: &mut Fx) -> bool {
    fx.vault.lock();
    let (armed, cut) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(false)));
    let (a, c) = (Rc::clone(&armed), Rc::clone(&cut));
    seam::at_every_point(move |now| {
        if now == "resume.record" {
            a.set(true);
        }
    });
    seam::at_points(move |point, _| {
        if armed.get() && matches!(point, Point::Ask(_) | Point::Check(_)) && !c.get() {
            c.set(true);
            return true;
        }
        false
    });
    let first = Vault::unlock(&fx.path, &secret(PASSWORD), &fx.stores, &mut go());
    seam::clear();
    if let Ok(v) = first {
        v.lock();
    }
    fx.reopen();
    cut.get()
}

/// Q1 (round 11: restore_inner put an INFLATED into a home not its own), round 12: a
/// folder move to a shortened name, stopped at its Done record and crashed after its
/// second put back (its made home still holds its INFLATED). An unlock cut by a lock,
/// then a second unlock: nothing moves; the made home keeps its INFLATED, the folder node
/// gets none; Uncertain; the record listed Aborted.
#[test]
fn fil06_t07_u1_q1_an_unlock_cut_by_a_lock_then_another_moves_nothing() {
    let long = long_name();
    let asks = {
        let fx = fx("u1-q1n");
        let root = fx.root();
        let e = fx.vault.make_dir(&root, "e").unwrap();
        count_asks(|| fx.vault.rename(&e, &root, &long).map(drop))
    };
    let mut fx = fx("u1-q1");
    let root = fx.root();
    let e = fx.vault.make_dir(&root, "e").unwrap();
    let e_at = top_node(&fx, "e", false);
    let home_at = top_node(&fx, &long, true);
    let (_, crashed) = stop_run(
        asks,
        Some(2),
        || {},
        || fx.vault.rename(&e, &root, &long).map(drop),
    );
    assert!(crashed, "the crash after the second put back");
    let inflated = std::fs::read(home_at.join("name.c9s")).expect("the made home's INFLATED");
    // Another writer's file at the staging name an emptied home's INFLATED waits under
    // (round 11's restore_inner put such a file into a home not its own).
    let waiting = staging(&fx).join("inflated");
    let theirs = b"another writer's inflated".to_vec();
    std::fs::write(&waiting, &theirs).unwrap();
    let left = snapshot(&fx);
    let cut = unlock_cut_then_again(&mut fx);
    assert!(cut, "the first unlock was cut by a lock");
    assert_eq!(snapshot(&fx), left, "U1: nothing moved or went");
    assert_eq!(
        where_is(&fx, &inflated),
        vec![rel(&fx, &home_at.join("name.c9s"))],
        "the INFLATED stays in its made home only"
    );
    assert_eq!(
        where_is(&fx, &theirs),
        vec![rel(&fx, &waiting)],
        "theirs stays at its staging name"
    );
    assert!(
        !e_at.join("name.c9s").exists(),
        "the folder node gets no INFLATED"
    );
    assert!(fx.vault.records_stopped(), "Uncertain");
    assert_eq!(states(&fx, OpKind::Rename), vec![Some(OpState::Aborted)]);
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// The folder delete runs of Q2 and U7 (1): `e` made, deleted, stopped at its Done record
/// and crashed right after the seal: its node is in staging's `node`, its content folder
/// in `content`.
fn folder_delete_crashed(tag: &str) -> (Fx, Vec<u8>) {
    let asks = {
        let fx = fx(&format!("{tag}n"));
        let root = fx.root();
        let e = fx.vault.make_dir(&root, "e").unwrap();
        count_asks(|| fx.vault.delete_dir(&e, &mut |_, _| true))
    };
    let fx = fx(tag);
    let root = fx.root();
    let e = fx.vault.make_dir(&root, "e").unwrap();
    let id = e.dir_id.clone().expect("a folder's ID");
    let (_, crashed) = stop_run(
        asks,
        Some(0),
        || {},
        || fx.vault.delete_dir(&e, &mut |_, _| true),
    );
    assert!(crashed, "the crash right after the seal");
    let s = staging(&fx);
    assert!(
        s.join("node").join("dir.c9r").is_file(),
        "the node in staging"
    );
    assert!(s.join("content").is_dir(), "the content folder in staging");
    (fx, id)
}

/// Another writer's folder: its file and a dir.c9r (or BACKUP) of another ID.
fn plant_folder(at: &Path, inner: &str) -> (Vec<u8>, Vec<u8>) {
    let theirs = seal_plain(&ENC, &demo_bytes(777, 91));
    let id = b"another-writers-id".to_vec();
    std::fs::create_dir(at).unwrap();
    std::fs::write(at.join("planted.c9r"), &theirs).unwrap();
    std::fs::write(at.join(inner), &id).unwrap();
    (theirs, id)
}

/// Q2 (round 11: a resume moved an unproven content folder into the tree), round 12:
/// another writer's folder at staging's `content` stays there byte for byte; Uncertain;
/// the record listed Aborted. V3 (round 13; C1R12-04): the call's own node (its dir.c9r
/// the record's ID) is not given back, since its content folder is not in the tree (it
/// would list a folder that does not open): it stays in staging's `node`.
#[test]
fn fil06_t07_u1_q2_a_content_folder_the_record_does_not_prove_stays_in_staging() {
    let (mut fx, id) = folder_delete_crashed("u1-q2");
    let s = staging(&fx);
    std::fs::rename(s.join("content"), fx.top.join("away-content")).unwrap();
    let (theirs, other) = plant_folder(&s.join("content"), "dirid.c9r");
    fx.reopen();
    let at = rel(&fx, &s.join("content"));
    assert_eq!(where_is(&fx, &theirs), vec![format!("{at}/planted.c9r")]);
    assert_eq!(where_is(&fx, &other), vec![format!("{at}/dirid.c9r")]);
    let e_at = top_node(&fx, "e", false);
    assert!(
        !e_at.exists(),
        "V3: no give back of a node whose content folder is not in the tree"
    );
    assert_eq!(
        std::fs::read(s.join("node").join("dir.c9r")).ok(),
        Some(id),
        "V3: the call's node stays in staging"
    );
    assert!(fx.vault.records_stopped(), "Uncertain");
    assert_eq!(states(&fx, OpKind::Rmdir), vec![Some(OpState::Aborted)]);
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// Q3 (round 11: a version planted at a staging name went to the record's name), round
/// 12: a version admitted to a free name, stopped at its Done record and crashed right
/// after the seal; another writer's version at staging's `node`, `new` or `duplicate`
/// stays there byte for byte, the new version stays at the name, nothing else moves;
/// Uncertain; the record listed Aborted.
#[test]
fn fil06_t07_u1_q3_a_version_planted_at_a_staging_name_stays_there() {
    let raw = seal_plain(&ENC, &demo_bytes(3_333, 41));
    let asks = {
        let fx = fx("u1-q3n");
        let root = fx.root();
        count_asks(|| {
            fx.vault
                .admit_version(&root, "z.bin", &mut &raw[..], raw.len() as u64, &mut go())
                .map(drop)
        })
    };
    for plant_name in ["node", "new", "duplicate"] {
        let mut fx = fx("u1-q3");
        let root = fx.root();
        let (_, crashed) = stop_run(
            asks,
            Some(0),
            || {},
            || {
                fx.vault
                    .admit_version(&root, "z.bin", &mut &raw[..], raw.len() as u64, &mut go())
                    .map(drop)
            },
        );
        assert!(crashed);
        let s = staging(&fx);
        let planted = seal_plain(&ENC, &demo_bytes(2_222, 17));
        let at = s.join(plant_name);
        if at.exists() {
            std::fs::rename(&at, fx.top.join("taken-away")).unwrap();
        }
        std::fs::write(&at, &planted).unwrap();
        let left = snapshot(&fx);
        fx.reopen();
        assert_eq!(snapshot(&fx), left, "{plant_name}: nothing moved or went");
        assert_eq!(where_is(&fx, &planted), vec![rel(&fx, &at)], "{plant_name}");
        assert_eq!(
            where_is(&fx, &raw),
            vec![rel(&fx, &top_node(&fx, "z.bin", false))],
            "{plant_name}: the new version where the crash left it"
        );
        assert!(fx.vault.records_stopped(), "{plant_name}: Uncertain");
        assert_eq!(states(&fx, OpKind::Admit), vec![Some(OpState::Aborted)]);
        let _ = std::fs::remove_dir_all(&fx.top);
    }
}

fn made_home_run(case: &str, fx: &Fx, node: Option<&crate::Node>) -> Result<(), Error> {
    let root = fx.root();
    let edit = demo_bytes(4_000, 34);
    match case {
        "create-short" => fx
            .vault
            .create_file(
                &root,
                &long_name(),
                &mut &edit[..],
                edit.len() as u64,
                &mut go(),
            )
            .map(drop),
        "mkdir-short" => fx.vault.make_dir(&root, &long_name()).map(drop),
        _ => fx
            .vault
            .rename(node.unwrap(), &root, &long_name())
            .map(drop),
    }
}

fn made_home_prep(case: &str, fx: &Fx) -> Option<crate::Node> {
    (case == "rename-to-short").then(|| fx.write(&fx.root(), "u.bin", &demo_bytes(5_000, 41)))
}

/// Q4 to Q6 (round 11: the next unlock removed another writer's name.c9s from a made
/// home), round 12: the call's made home, stopped by a lock at its Done record; right
/// after the seal another writer replaces the home's name.c9s with its own file. No crash:
/// the stop answers Uncertain; the next unlock moves nothing, theirs stays byte for byte
/// at its place, the made home stays; Uncertain; the record listed Aborted.
fn made_home_inflated_replaced(case: &str, kind: OpKind) {
    let asks = {
        let fx = fx("u1-q4n");
        let n = made_home_prep(case, &fx);
        count_asks(|| made_home_run(case, &fx, n.as_ref()))
    };
    let mut fx = fx("u1-q4");
    let n = made_home_prep(case, &fx);
    let home = top_node(&fx, &long_name(), true);
    let theirs = b"another writer's name.c9s".to_vec();
    let replaced = Rc::new(Cell::new(false));
    let (h, t, r) = (home.clone(), theirs.clone(), Rc::clone(&replaced));
    let (got, crashed) = stop_run(
        asks,
        None,
        move || {
            let p = h.join("name.c9s");
            if p.is_file() {
                std::fs::remove_file(&p).unwrap();
                std::fs::write(&p, &t).unwrap();
                r.set(true);
            }
        },
        || made_home_run(case, &fx, n.as_ref()),
    );
    assert!(replaced.get(), "{case}: the plant ran");
    assert!(!crashed);
    assert_eq!(got, Err(Error::Uncertain), "{case}: the stop's answer");
    let left = snapshot(&fx);
    fx.reopen();
    assert_eq!(snapshot(&fx), left, "{case}: nothing moved or went");
    assert_eq!(
        where_is(&fx, &theirs),
        vec![rel(&fx, &home.join("name.c9s"))],
        "{case}: theirs at its place"
    );
    assert!(fx.vault.records_stopped(), "{case}: Uncertain");
    assert_eq!(states(&fx, kind), vec![Some(OpState::Aborted)], "{case}");
    let _ = std::fs::remove_dir_all(&fx.top);
}

#[test]
fn fil06_t07_u1_q4_rename_to_short_made_home_inflated_replaced_stays() {
    made_home_inflated_replaced("rename-to-short", OpKind::Rename);
}

#[test]
fn fil06_t07_u1_q5_create_short_made_home_inflated_replaced_stays() {
    made_home_inflated_replaced("create-short", OpKind::Create);
}

#[test]
fn fil06_t07_u1_q6_mkdir_short_made_home_inflated_replaced_stays() {
    made_home_inflated_replaced("mkdir-short", OpKind::Mkdir);
}

/// U7 (1): a folder delete crashed right after its seal; another writer's folder, whose
/// dir.c9r holds another ID, at staging's `node` (the call's node taken away): it stays
/// there byte for byte, the place stays empty; Uncertain. U2 without its ID check moves it.
#[test]
fn fil06_t07_u7_1_a_folder_of_another_id_at_staging_node_stays() {
    let (mut fx, _) = folder_delete_crashed("u7-1n");
    let s = staging(&fx);
    std::fs::rename(s.join("node"), fx.top.join("taken-away")).unwrap();
    let (theirs, other) = plant_folder(&s.join("node"), "dir.c9r");
    fx.reopen();
    let at = rel(&fx, &s.join("node"));
    assert_eq!(where_is(&fx, &theirs), vec![format!("{at}/planted.c9r")]);
    assert_eq!(where_is(&fx, &other), vec![format!("{at}/dir.c9r")]);
    assert!(!top_node(&fx, "e", false).exists(), "nothing at the place");
    assert!(fx.vault.records_stopped(), "Uncertain");
    assert_eq!(states(&fx, OpKind::Rmdir), vec![Some(OpState::Aborted)]);
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// U7 (1): the call's own node at staging's `node` (its dir.c9r the record's ID), its
/// place taken by another writer's file: the node stays in staging, theirs at the place
/// byte for byte; Uncertain. U2 onto a taken place replaces theirs.
#[test]
fn fil06_t07_u7_1_a_proven_node_whose_place_is_taken_stays() {
    let (mut fx, id) = folder_delete_crashed("u7-1t");
    let s = staging(&fx);
    let e_at = top_node(&fx, "e", false);
    let theirs = seal_plain(&ENC, &demo_bytes(555, 77));
    std::fs::write(&e_at, &theirs).unwrap();
    fx.reopen();
    assert_eq!(
        where_is(&fx, &theirs),
        vec![rel(&fx, &e_at)],
        "theirs at the place"
    );
    assert_eq!(
        std::fs::read(s.join("node").join("dir.c9r")).ok(),
        Some(id),
        "the node stays in staging"
    );
    assert!(fx.vault.records_stopped(), "Uncertain");
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// U7 (1): a move from a shortened source crashed right after its seal; another writer's
/// folder, whose dir.c9r holds another ID, at staging's `old` (the call's old home taken
/// away): it stays there byte for byte, and the source place stays empty; Uncertain.
#[test]
fn fil06_t07_u7_1_a_folder_of_another_id_at_staging_old_stays() {
    let long = long_name();
    let asks = {
        let fx = fx("u7-1on");
        let root = fx.root();
        let e = fx.vault.make_dir(&root, &long).unwrap();
        count_asks(|| fx.vault.rename(&e, &root, "f").map(drop))
    };
    let mut fx = fx("u7-1o");
    let root = fx.root();
    let e = fx.vault.make_dir(&root, &long).unwrap();
    let (_, crashed) = stop_run(
        asks,
        Some(0),
        || {},
        || fx.vault.rename(&e, &root, "f").map(drop),
    );
    assert!(crashed);
    let s = staging(&fx);
    let source = top_node(&fx, &long, true);
    assert!(s.join("old").is_dir(), "the old home in staging");
    assert!(!source.exists(), "the source place is free");
    std::fs::rename(s.join("old"), fx.top.join("taken-away")).unwrap();
    let (theirs, other) = plant_folder(&s.join("old"), "dir.c9r");
    fx.reopen();
    let at = rel(&fx, &s.join("old"));
    assert_eq!(where_is(&fx, &theirs), vec![format!("{at}/planted.c9r")]);
    assert_eq!(where_is(&fx, &other), vec![format!("{at}/dir.c9r")]);
    assert!(!source.exists(), "nothing at the source place");
    assert!(fx.vault.records_stopped(), "Uncertain");
    assert_eq!(states(&fx, OpKind::Rename), vec![Some(OpState::Aborted)]);
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// U3 (round 12): a shortened file delete cut by a crash after its node went aside; another
/// writer then replaces the aside home's name.c9s. The resume finishes the delete forward
/// (the aside CONTENTS is the record's base: Done), and removes from staging only what the
/// record holds byte for byte: the home's name.c9s is not the record's sealed name, so the
/// home stays in staging with its bytes, and the unlock answers Uncertain.
#[test]
fn fil06_t07_u3_a_forward_done_keeps_an_aside_home_whose_name_file_is_not_the_records() {
    let mut fx = fx("u3-short");
    let root = fx.root();
    let node = fx.write(&root, &long_name(), &demo_bytes(5_000, 61));
    let base = fx.digest(&node);
    seam::crash_at("delete.after_aside");
    let got = fx.vault.delete_file(&node, &base, &mut |_, _| true);
    let crashed = seam::crashed();
    seam::clear();
    assert!(crashed, "the crash after the aside ({got:?})");
    let aside = staging(&fx).join("node");
    let contents = std::fs::read(aside.join("contents.c9r")).expect("the aside home");
    let theirs = b"another writer's name.c9s, not the record's".to_vec();
    std::fs::remove_file(aside.join("name.c9s")).unwrap();
    std::fs::write(aside.join("name.c9s"), &theirs).unwrap();
    fx.reopen();
    assert_eq!(states(&fx, OpKind::Delete), vec![Some(OpState::Done)]);
    assert_eq!(std::fs::read(aside.join("name.c9s")).ok(), Some(theirs));
    assert_eq!(
        std::fs::read(aside.join("contents.c9r")).ok(),
        Some(contents)
    );
    assert!(fx.vault.records_stopped(), "Uncertain");
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// U3 (round 12): a folder delete cut by a crash after its node went aside; another writer
/// then adds a name.c9s to the aside node. The resume finishes the delete forward (the
/// node holds the record's ID: Done), and the node, whose whole listing the record does
/// not prove, stays in staging with its bytes; the unlock answers Uncertain.
#[test]
fn fil06_t07_u3_a_forward_done_keeps_an_aside_folder_node_with_a_name_file_not_the_records() {
    let mut fx = fx("u3-dir");
    let root = fx.root();
    let e = fx.vault.make_dir(&root, "e").unwrap();
    seam::crash_at("rmdir.after_aside");
    let got = fx.vault.delete_dir(&e, &mut |_, _| true);
    let crashed = seam::crashed();
    seam::clear();
    assert!(crashed, "the crash after the aside ({got:?})");
    let aside = staging(&fx).join("node");
    let theirs = b"another writer's name.c9s".to_vec();
    std::fs::write(aside.join("name.c9s"), &theirs).unwrap();
    fx.reopen();
    assert_eq!(states(&fx, OpKind::Rmdir), vec![Some(OpState::Done)]);
    let at = where_is(&fx, &theirs);
    assert_eq!(at.len(), 1, "theirs once: {at:?}");
    assert!(
        at[0].starts_with(".larsal-staging-"),
        "theirs stays in staging: {at:?}"
    );
    assert!(fx.vault.records_stopped(), "Uncertain");
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// U7 (2) (round 12; C1R11-07): a node the call took from the user's tree is still in
/// staging when the change ends without its Done record: close_staging never moves or
/// removes it (S2), and the answer is Uncertain. Red with the taken arm removed (M7).
#[test]
fn fil06_t07_u7_2_close_staging_keeps_a_taken_node_and_says_uncertain() {
    let fx = fx("u7-2");
    let bytes = b"a node the call took, not yet given back".to_vec();
    let mut at = None;
    let got = fx.vault.test_close_taken(|name| {
        let staging = fx.path.join(name);
        std::fs::write(staging.join("node"), &bytes).unwrap();
        at = Some(staging);
    });
    let staging = at.unwrap();
    assert_eq!(got, Err(Error::Uncertain), "U7 (2): the answer");
    assert_eq!(
        std::fs::read(staging.join("node")).ok(),
        Some(bytes),
        "U7 (2): the taken node stays in staging, byte for byte"
    );
    let _ = std::fs::remove_dir_all(&fx.top);
}

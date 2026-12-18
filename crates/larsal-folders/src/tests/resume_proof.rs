//! V0 to V7 (round 13): no resume arm acts on a node the record's own bytes do not prove.
//! Checker 1's round 12 probes c1r12_a1, a3 to a7, b, c and d (c1r12_probes.rs), ported
//! with the round 13 ends, and the Done path's proofs (V5), each reached. Demo data only.

use super::common::{ENC, MAC, demo_bytes, dir_path, raw_tree};
use super::custody::{stagings, x_below};
use super::held::{count_asks, go, long_name, snapshot, stop_run, top_node, where_is};
use super::{Fx, SWAP_UNSUPPORTED, fx};
use crate::seam::{self, Point};
use crate::store::Op;
use crate::{Error, OpKind, OpState};
use std::cell::Cell;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::rc::Rc;

/// The records, each with its kind and state.
fn items(fx: &Fx) -> Vec<(String, Option<OpKind>, Option<OpState>)> {
    fx.vault
        .recovery_items()
        .unwrap()
        .into_iter()
        .map(|i| (i.id, i.kind, i.state))
        .collect()
}

fn state_of(fx: &Fx, kind: OpKind) -> Option<OpState> {
    items(fx)
        .into_iter()
        .find(|(_, k, _)| *k == Some(kind))
        .and_then(|(_, _, s)| s)
}

fn ino(p: &Path) -> Option<u64> {
    std::fs::metadata(p).ok().map(|m| m.ino())
}

/// What another writer leaves at the target of a move a crash cut at
/// `rename.after_partial` (its home made at the target, the object not moved yet).
#[derive(Clone, Copy, Debug)]
enum Their {
    /// A name file of other bytes in place of the made home's name.c9s; the source then
    /// gone (another writer moved it away): a1, a3.
    NameFileSourceGone,
    /// A name file of other bytes in place of the made home's name.c9s; the source stays:
    /// a6, a7.
    NameFile,
    /// A file of the same long name: its contents.c9r in the made home: a5.
    Contents,
    /// As `Contents`, the source then gone (another writer moved it away): only the
    /// record's digest tells their file from the one moved (V2).
    ContentsSourceGone,
    /// A folder of the same long name: its dir.c9r (another ID) in the made home: a4.
    DirFile,
}

/// The move a crash cut at `rename.after_partial`, then another writer's node at its
/// target, then the next unlock. V1, V2 (round 13): the resume moves and removes nothing
/// (the tree and staging byte for byte as before the unlock, their node at its place), the
/// record waits for review (Pending), and the unlock answers Uncertain. FIL-06.7:
/// "startup never overwrites or removes foreign/unrecognized nodes"; FIL-06.8: "no late
/// success".
fn move_cut_their_node(dir: bool, their: Their) {
    let mut fx = fx(&format!("v1-move-{dir}-{their:?}"));
    let root = fx.root();
    let long = long_name();
    let (node, src) = if dir {
        let e = fx.vault.make_dir(&root, "e").unwrap();
        (e, top_node(&fx, "e", false))
    } else {
        let u = fx.write(&root, "u.bin", &demo_bytes(5_000, 31));
        (u, top_node(&fx, "u.bin", false))
    };
    seam::crash_at("rename.after_partial");
    let _ = fx.vault.rename(&node, &root, &long);
    let crashed = seam::crashed();
    seam::clear();
    assert!(crashed, "the crash after the home was made");
    let home = top_node(&fx, &long, true);
    if matches!(their, Their::NameFileSourceGone | Their::ContentsSourceGone) {
        std::fs::rename(&src, fx.top.join("source-moved-away")).unwrap();
    }
    let theirs = match their {
        Their::NameFileSourceGone | Their::NameFile => {
            std::fs::remove_file(home.join("name.c9s")).unwrap();
            std::fs::write(home.join("name.c9s"), b"another writer's name file").unwrap();
            home.join("name.c9s")
        }
        Their::Contents | Their::ContentsSourceGone => {
            std::fs::write(home.join("contents.c9r"), demo_bytes(3_000, 43)).unwrap();
            home.join("contents.c9r")
        }
        Their::DirFile => {
            std::fs::write(
                home.join("dir.c9r"),
                b"00000000-0000-4000-8000-0000000000a4",
            )
            .unwrap();
            home.join("dir.c9r")
        }
    };
    let their0 = ino(&theirs);
    let before = snapshot(&fx);
    fx.reopen();
    assert_eq!(
        snapshot(&fx),
        before,
        "V1: the resume moved or removed nothing in the tree or staging"
    );
    assert_eq!(
        ino(&theirs),
        their0,
        "FIL-06.7: their node stays at its place"
    );
    assert!(
        fx.vault.records_stopped(),
        "V1: the unlock answers Uncertain"
    );
    assert_eq!(
        state_of(&fx, OpKind::Rename),
        Some(OpState::Pending),
        "V1: the record waits for review"
    );
    let _ = std::fs::remove_dir_all(&fx.top);
}

#[test]
fn fil06_t07_v1_a1_a_file_move_resume_moves_nothing_with_their_name_file() {
    move_cut_their_node(false, Their::NameFileSourceGone);
}

#[test]
fn fil06_t07_v1_a3_a_folder_move_resume_moves_nothing_with_their_name_file() {
    move_cut_their_node(true, Their::NameFileSourceGone);
}

#[test]
fn fil06_t07_v1_a4_a_folder_move_resume_moves_nothing_with_their_folder_of_the_long_name() {
    move_cut_their_node(true, Their::DirFile);
}

#[test]
fn fil06_t07_v2_a5_a_file_move_resume_moves_nothing_with_their_file_of_the_long_name() {
    move_cut_their_node(false, Their::Contents);
}

#[test]
fn fil06_t07_v2_a5b_a_file_move_resume_moves_nothing_with_their_file_and_its_source_gone() {
    move_cut_their_node(false, Their::ContentsSourceGone);
}

/// W1a (round 14; was round 13's v2_a_file_move_resume_finishes_its_proven_file): the file
/// move a crash cut after its home was made, nothing else changed. The made home holds no
/// unique byte (only its name.c9s, which proves nothing), so the resume moves nothing into
/// it: the tree and staging stay byte for byte, the record waits (Pending), and the unlock
/// answers Uncertain; the file still reads under its old name.
#[test]
fn fil06_t07_w1a_a_file_move_resume_moves_nothing_into_its_made_home() {
    let mut fx = fx("w1a-move-home");
    let root = fx.root();
    let long = long_name();
    let bytes = demo_bytes(5_000, 31);
    let u = fx.write(&root, "u.bin", &bytes);
    seam::crash_at("rename.after_partial");
    let _ = fx.vault.rename(&u, &root, &long);
    assert!(seam::crashed(), "the crash after the home was made");
    seam::clear();
    let before = snapshot(&fx);
    fx.reopen();
    assert_eq!(
        snapshot(&fx),
        before,
        "W1a: nothing moved into the made home"
    );
    assert_eq!(state_of(&fx, OpKind::Rename), Some(OpState::Pending));
    assert!(fx.vault.records_stopped(), "Uncertain");
    let rows = fx.rows(&fx.root());
    let kept = rows
        .iter()
        .find(|r| r.name.as_ref().is_some_and(|n| n.expose() == "u.bin"))
        .expect("the file lists under its old name");
    assert_eq!(fx.read(&kept.node), bytes);
    let _ = std::fs::remove_dir_all(&fx.top);
}

#[test]
fn fil06_t07_v1_a6_a_file_move_resume_moves_nothing_into_a_home_not_its_own() {
    move_cut_their_node(false, Their::NameFile);
}

#[test]
fn fil06_t07_v1_a7_a_folder_move_resume_moves_nothing_into_a_home_not_its_own() {
    move_cut_their_node(true, Their::NameFile);
}

/// A folder delete stopped by a lock at its Done record and crashed right after the seal:
/// its node and its content folder are both in staging. V3 (round 13; C1R12-04): U2 gives
/// the node back only while its content folder is there, so it stays in staging; no folder
/// is listed that does not open; the record is listed; the unlock answers Uncertain.
#[test]
fn fil06_t07_v3_b_a_folder_node_without_its_content_folder_is_not_given_back() {
    let asks = {
        let fx = fx("v3-b-n");
        let root = fx.root();
        let e = fx.vault.make_dir(&root, "e").unwrap();
        count_asks(|| fx.vault.delete_dir(&e, &mut |_, _| true))
    };
    let mut fx = fx("v3-b");
    let root = fx.root();
    let e = fx.vault.make_dir(&root, "e").unwrap();
    let id = e.dir_id.clone().unwrap();
    let (_, crashed) = stop_run(
        asks,
        Some(0),
        || {},
        || fx.vault.delete_dir(&e, &mut |_, _| true),
    );
    assert!(crashed);
    fx.reopen();
    assert!(
        !fx.path.join(dir_path(&ENC, &MAC, &id)).is_dir(),
        "the content folder is in staging"
    );
    let at = where_is(&fx, &id);
    assert!(
        !at.is_empty() && at.iter().all(|p| p.starts_with(".larsal-staging-")),
        "V3: the node stays in staging: {at:?}"
    );
    for row in fx.rows(&fx.root()) {
        if row.kind == crate::Kind::Dir {
            assert!(
                fx.vault.open_listing(&row.node).is_ok(),
                "V3: every folder listed opens"
            );
        }
    }
    assert!(fx.vault.records_stopped(), "Uncertain");
    assert!(
        state_of(&fx, OpKind::Rmdir).is_some(),
        "the record is listed"
    );
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// V7 (round 13; C1R12-08): a held folder delete whose node stays in staging (its name
/// taken by another writer's file) is not discarded: the discard answers Uncertain, and
/// the record stays listed and the unlock Uncertain. Port of c1r12_c.
#[test]
fn fil06_t14_v7_c_a_held_folder_delete_is_not_discarded_while_its_node_is_in_staging() {
    let asks = {
        let fx = fx("v7-c-n");
        let root = fx.root();
        let e = fx.vault.make_dir(&root, "e").unwrap();
        count_asks(|| fx.vault.delete_dir(&e, &mut |_, _| true))
    };
    let mut fx = fx("v7-c");
    let root = fx.root();
    let e = fx.vault.make_dir(&root, "e").unwrap();
    let id = e.dir_id.clone().unwrap();
    let (_, crashed) = stop_run(
        asks,
        Some(0),
        || {},
        || fx.vault.delete_dir(&e, &mut |_, _| true),
    );
    assert!(crashed);
    std::fs::write(top_node(&fx, "e", false), b"another writer's file at e").unwrap();
    fx.reopen();
    let rec = items(&fx)
        .into_iter()
        .find(|(_, k, _)| *k == Some(OpKind::Rmdir))
        .expect("the record")
        .0;
    assert_eq!(
        fx.vault.recovery_discard(&rec, None, None),
        Err(Error::Uncertain),
        "V7: not discarded while its staging folder stays"
    );
    fx.reopen();
    assert!(fx.vault.records_stopped(), "Uncertain");
    assert!(items(&fx).iter().any(|(r, _, _)| *r == rec), "still listed");
    assert!(!where_is(&fx, &id).is_empty(), "the node is kept");
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// V7 (round 13): an update over another writer's X, stopped at its Done record and
/// crashed after its first put back, X in staging: the held record is not discarded while
/// X is there. Port of c1r12_d.
#[test]
fn fil06_t14_v7_d_a_held_update_over_x_is_not_discarded_while_x_is_in_staging() {
    let x = x_below();
    let arm = |fx: &Fx| {
        let (x, at) = (x.clone(), top_node(fx, "u.bin", false));
        move |now: &str| {
            if now == "update.swap" {
                std::fs::remove_file(&at).unwrap();
                std::fs::write(&at, &x).unwrap();
            }
        }
    };
    let edit = demo_bytes(4_000, 34);
    let asks = {
        let fx = fx("v7-d-n");
        let root = fx.root();
        let u = fx.write(&root, "u.bin", &demo_bytes(5_000, 31));
        let b = fx.digest(&u);
        let hook = arm(&fx);
        seam::at_every_point(move |now| hook(now));
        count_asks(|| {
            fx.vault
                .update_file(&u, &b, &mut &edit[..], edit.len() as u64, &mut go())
                .map(drop)
        })
    };
    let mut fx = fx("v7-d");
    let root = fx.root();
    let u = fx.write(&root, "u.bin", &demo_bytes(5_000, 31));
    let b = fx.digest(&u);
    let backs = Rc::new(Cell::new(0usize));
    let bk = Rc::clone(&backs);
    let hook = arm(&fx);
    seam::at_every_point(move |now| {
        hook(now);
        if now == "stop.put_back" {
            bk.set(bk.get() + 1);
            if bk.get() == 1 {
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
    let _ = fx
        .vault
        .update_file(&u, &b, &mut &edit[..], edit.len() as u64, &mut go());
    assert!(seam::crashed(), "the crash after the first put back");
    seam::clear();
    SWAP_UNSUPPORTED.with(|s| s.set(false));
    fx.reopen();
    let Some(item) = fx
        .vault
        .recovery_items()
        .unwrap()
        .into_iter()
        .find(|i| i.kind == Some(OpKind::Update) || i.kind == Some(OpKind::Admit))
    else {
        panic!("the record")
    };
    let x_at = where_is(&fx, &x);
    assert!(
        x_at.iter().any(|p| p.starts_with(".larsal-staging-")),
        "X is in staging: {x_at:?}"
    );
    assert_eq!(
        fx.vault.recovery_discard(&item.id, item.base, item.new),
        Err(Error::Uncertain),
        "V7: not discarded while X is in staging"
    );
    fx.reopen();
    assert!(fx.vault.records_stopped(), "Uncertain");
    assert!(!where_is(&fx, &x).is_empty(), "X is kept");
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// The staging folder of the record a resume works on, from a seam hook (one at most).
fn the_staging(path: &Path) -> std::path::PathBuf {
    let all = stagings(path);
    assert_eq!(all.len(), 1, "one staging folder");
    all.into_iter().next().unwrap()
}

/// A run cut by a crash at its `asks`-th journal ask (its Done record): the save is refused
/// and the crash flag set, so the call leaves everything as it stands (Checker 1's
/// `cut_at_done`, round 13).
fn cut_at_done(asks: usize, run: impl FnOnce() -> Result<(), Error>) -> bool {
    let n = Rc::new(Cell::new(0usize));
    let a = Rc::clone(&n);
    seam::at_points(move |p, _| {
        if p == Point::Ask(Op::Journal) {
            a.set(a.get() + 1);
            if a.get() == asks {
                seam::crash_at("w1.cut");
                let _ = seam::hit("w1.cut");
                return true;
            }
        }
        false
    });
    let _ = run();
    let crashed = seam::crashed();
    seam::clear();
    crashed
}

/// The journal asks of a whole move of a fresh folder `e` (or file `u.bin` when `!dir`)
/// to `to`.
fn move_asks(dir: bool, from: &str, to: &str) -> usize {
    let fx = fx("w1-asks");
    let root = fx.root();
    let node = if dir {
        fx.vault.make_dir(&root, from).unwrap()
    } else {
        fx.write(&root, from, &demo_bytes(5_000, 31))
    };
    let n = count_asks(|| fx.vault.rename(&node, &root, to).map(drop));
    let _ = std::fs::remove_dir_all(&fx.top);
    n
}

/// V5 (round 13; C1R12-06), W1 (round 14): a folder move e -> a shortened name cut by a
/// crash at its Done record, after all three steps (its emptied old node in staging's
/// old). The next unlock finds the object at the target and no node at the source: Done.
/// The emptied old node holds no unique byte of the record's (W1: a name proves nothing),
/// so the Done path keeps it in staging and the unlock answers Uncertain. With `plant`, a
/// dir.c9r of another ID lands in it at `resume.done`: the dir.c9r proof keeps it too
/// (V5). Either way the folder lists under its new name and opens.
fn done_move(plant: bool) {
    let long = long_name();
    let asks = move_asks(true, "e", &long);
    let mut fx = fx(&format!("v5-move-{plant}"));
    let root = fx.root();
    let e = fx.vault.make_dir(&root, "e").unwrap();
    assert!(cut_at_done(asks, || fx
        .vault
        .rename(&e, &root, &long)
        .map(drop)));
    let vault = fx.path.clone();
    let planted = std::rc::Rc::new(std::cell::RefCell::new(None));
    let p = std::rc::Rc::clone(&planted);
    seam::at_every_point(move |now| {
        if plant && now == "resume.done" {
            let at = the_staging(&vault).join("old").join("dir.c9r");
            std::fs::write(&at, b"00000000-0000-4000-8000-0000000000b5").unwrap();
            *p.borrow_mut() = Some(at);
        }
    });
    fx.vault.lock();
    let again = crate::Vault::unlock(
        &fx.path,
        &super::common::secret(super::common::PASSWORD),
        &fx.stores,
        &mut go(),
    )
    .unwrap();
    seam::clear();
    fx.vault = again;
    assert_eq!(state_of(&fx, OpKind::Rename), Some(OpState::Done));
    let rows = fx.rows(&fx.root());
    let moved = rows
        .iter()
        .find(|r| r.name.as_ref().is_some_and(|n| n.expose() == long))
        .expect("V5: the folder lists under its new name");
    assert!(fx.vault.open_listing(&moved.node).is_ok(), "and opens");
    assert!(
        !rows
            .iter()
            .any(|r| r.name.as_ref().is_some_and(|n| n.expose() == "e"))
    );
    if plant {
        let at = planted.borrow().clone().expect("planted at resume.done");
        assert!(
            at.is_file(),
            "V5: the dir.c9r of another ID stays in staging"
        );
    }
    assert!(
        the_staging(&fx.path).join("old").is_dir(),
        "W1: the emptied old node stays in staging"
    );
    assert!(fx.vault.records_stopped(), "Uncertain");
    let _ = std::fs::remove_dir_all(&fx.top);
}

#[test]
fn fil06_t07_v5_a_done_move_keeps_a_dir_file_of_another_id_in_its_old_node() {
    done_move(true);
}

/// W1 (round 14; was round 13's v5_a_done_move_clears_its_proven_old_node).
#[test]
fn fil06_t07_w1_a_done_move_keeps_its_emptied_old_node_in_staging() {
    done_move(false);
}

/// V5 (round 13): a shortened file delete a crash cut after Published, finished forward
/// (Done) by the next unlock. With `plant`, its node aside gets a contents.c9r of other
/// bytes at `resume.done`: the Done path's digest proof keeps it (Uncertain); without,
/// staging goes and the unlock is sure.
fn done_short_delete(plant: bool) {
    let mut fx = fx(&format!("v5-delete-{plant}"));
    let root = fx.root();
    let long = long_name();
    let node = fx.write(&root, &long, &demo_bytes(4_000, 52));
    let base = fx.digest(&node);
    seam::crash_at("delete.after_published");
    let _ = fx.vault.delete_file(&node, &base, &mut |_, _| true);
    assert!(seam::crashed());
    seam::clear();
    let vault = fx.path.clone();
    let other = demo_bytes(3_000, 53);
    let planted = std::rc::Rc::new(std::cell::RefCell::new(None));
    let p = std::rc::Rc::clone(&planted);
    seam::at_every_point(move |now| {
        if plant && now == "resume.done" {
            let at = the_staging(&vault).join("node").join("contents.c9r");
            std::fs::remove_file(&at).unwrap();
            std::fs::write(&at, &other).unwrap();
            *p.borrow_mut() = Some(at);
        }
    });
    fx.vault.lock();
    let again = crate::Vault::unlock(
        &fx.path,
        &super::common::secret(super::common::PASSWORD),
        &fx.stores,
        &mut go(),
    )
    .unwrap();
    seam::clear();
    fx.vault = again;
    assert_eq!(state_of(&fx, OpKind::Delete), Some(OpState::Done));
    assert!(fx.rows(&fx.root()).is_empty(), "the file is deleted");
    if plant {
        let at = planted.borrow().clone().expect("planted at resume.done");
        assert!(
            at.is_file(),
            "V5: the contents.c9r of other bytes stays in staging"
        );
        assert!(fx.vault.records_stopped(), "Uncertain");
    } else {
        assert!(stagings(&fx.path).is_empty(), "staging goes");
        assert!(!fx.vault.records_stopped(), "sure");
    }
    let _ = std::fs::remove_dir_all(&fx.top);
}

#[test]
fn fil06_t07_v5_a_done_short_delete_keeps_a_contents_file_of_other_bytes() {
    done_short_delete(true);
}

#[test]
fn fil06_t07_v5_a_done_short_delete_clears_its_proven_node() {
    done_short_delete(false);
}

/// V1 (round 13; R17): a folder delete a crash cut after its node went aside, its content
/// folder still in the tree holding nothing but its backup. With `plant`, the backup's
/// bytes are not the record's ID sealed: the resume removes nothing of the content folder,
/// the node goes back to its free place (U2) and opens, the record waits (Pending) and the
/// unlock answers Uncertain. Without, the delete finishes (Done) and the content goes.
fn rmdir_backup(plant: bool) {
    let mut fx = fx(&format!("v1-backup-{plant}"));
    let root = fx.root();
    let e = fx.vault.make_dir(&root, "e").unwrap();
    let id = e.dir_id.clone().unwrap();
    seam::crash_at("rmdir.after_aside");
    let _ = fx.vault.delete_dir(&e, &mut |_, _| true);
    assert!(seam::crashed());
    seam::clear();
    let content = fx.path.join(dir_path(&ENC, &MAC, &id));
    let backup = content.join("dirid.c9r");
    assert!(backup.is_file(), "the content folder is in the tree");
    if plant {
        std::fs::remove_file(&backup).unwrap();
        std::fs::write(&backup, demo_bytes(132, 54)).unwrap();
    }
    let before = raw_tree(&content);
    fx.reopen();
    if plant {
        assert_eq!(
            raw_tree(&content),
            before,
            "V1: the content folder stays whole"
        );
        assert_eq!(state_of(&fx, OpKind::Rmdir), Some(OpState::Pending));
        assert!(fx.vault.records_stopped(), "Uncertain");
        let back = fx
            .rows(&fx.root())
            .into_iter()
            .find(|r| r.name.as_ref().is_some_and(|n| n.expose() == "e"))
            .expect("U2: the node is back");
        assert!(fx.vault.open_listing(&back.node).is_ok(), "and opens");
    } else {
        assert!(!content.exists(), "the content goes");
        assert_eq!(state_of(&fx, OpKind::Rmdir), Some(OpState::Done));
        assert!(!fx.vault.records_stopped(), "sure");
    }
    let _ = std::fs::remove_dir_all(&fx.top);
}

#[test]
fn fil06_t12_v1_an_rmdir_resume_keeps_a_content_folder_whose_backup_is_not_its_id() {
    rmdir_backup(true);
}

#[test]
fn fil06_t12_v1_an_rmdir_resume_removes_a_content_folder_its_backup_proves() {
    rmdir_backup(false);
}

/// V1 (round 13; R27): a new folder a crash cut after its node was linked. With `plant`,
/// the node's dir.c9r holds another ID: the resume does not call it the folder made (no
/// Done); it ends Aborted with nothing removed, and the unlock answers Uncertain.
fn mkdir_cut(plant: bool) {
    let mut fx = fx(&format!("v1-mkdir-{plant}"));
    let root = fx.root();
    seam::crash_at("mkdir.after_link");
    let _ = fx.vault.make_dir(&root, "e");
    assert!(seam::crashed());
    seam::clear();
    let dir_file = top_node(&fx, "e", false).join("dir.c9r");
    if plant {
        std::fs::remove_file(&dir_file).unwrap();
        std::fs::write(&dir_file, b"00000000-0000-4000-8000-0000000000c6").unwrap();
    }
    let before = snapshot(&fx);
    fx.reopen();
    if plant {
        assert_eq!(state_of(&fx, OpKind::Mkdir), Some(OpState::Aborted));
        assert!(fx.vault.records_stopped(), "Uncertain");
        assert_eq!(snapshot(&fx), before, "nothing moved or removed");
    } else {
        assert_eq!(state_of(&fx, OpKind::Mkdir), Some(OpState::Done));
        assert!(!fx.vault.records_stopped(), "sure");
    }
    let _ = std::fs::remove_dir_all(&fx.top);
}

#[test]
fn fil06_t07_v1_a_mkdir_resume_proves_its_node_by_the_id() {
    mkdir_cut(true);
}

#[test]
fn fil06_t07_v1_a_mkdir_resume_finishes_its_proven_node() {
    mkdir_cut(false);
}

/// V1 (round 13; R09): a publish takes only the node its call made under that name: a
/// node put at staging's new after the stage (same bytes, another node) is never published
/// at the user's name; it stays in staging and the call says so.
#[test]
fn fil06_t07_v1_a_publish_takes_only_the_node_its_call_made() {
    let fx = fx("v1-publish");
    let root = fx.root();
    let bytes = demo_bytes(2_000, 55);
    let vault = fx.path.clone();
    seam::at_every_point(move |now| {
        if now == "create.after_stage" {
            let at = the_staging(&vault).join("new");
            let held = std::fs::read(&at).unwrap();
            std::fs::remove_file(&at).unwrap();
            std::fs::write(&at, held).unwrap();
        }
    });
    let got = fx.vault.create_file(
        &root,
        "f.bin",
        &mut &bytes[..],
        bytes.len() as u64,
        &mut go(),
    );
    seam::clear();
    assert!(got.is_err(), "V1: not published");
    assert!(fx.rows(&fx.root()).is_empty(), "nothing at the user's name");
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// V0 (round 13): the table of every store-changing call a resume reached at ba94c73, one
/// row a call, with its object, its proof then and what round 13 did to it, kept here as
/// committed (resume-arms.tsv, also proof/r13/). Each row a look proved gets V1's fix and
/// names the test that goes red when that fix is undone, or why it has none.
#[test]
fn fil06_t07_v0_every_look_row_gets_v1s_fix() {
    let rows: Vec<Vec<&str>> = include_str!("resume-arms.tsv")
        .lines()
        .filter(|l| l.starts_with('R'))
        .map(|l| l.split('\t').collect())
        .collect();
    assert_eq!(rows.len(), 31, "the rows of V0's table");
    let mut looks = Vec::new();
    let mut names = Vec::new();
    for row in &rows {
        assert_eq!(row.len(), 14, "{}: fourteen columns", row[0]);
        let id = row[0];
        if row[7].contains("look") {
            looks.push(id);
            assert!(row[8].starts_with("V1"), "{id}: a look without V1's fix");
            assert!(row[9] != "-" && row[10] != "-", "{id}: no commit or test");
        }
        // W1 (round 14): a row whose proof at 6ae2716 was a name is a look with W1's fix.
        if row[11].starts_with("look") {
            names.push(id);
            assert!(
                row[12].starts_with("W1"),
                "{id}: a name's look without W1's fix"
            );
            assert!(row[13].starts_with("tests::"), "{id}: no round 14 test");
        }
    }
    assert_eq!(looks.len(), 15, "the look rows: {looks:?}");
    assert_eq!(
        names,
        ["R05", "R19", "R22", "R26", "R27"],
        "W1: the rows proven by a name"
    );
}

/// W1 (round 14): the move record's state and the unlock's answer after the resume, with
/// the tree and staging byte for byte as before it. FIL-06.7: "startup never overwrites
/// or removes foreign/unrecognized nodes"; FIL-06.8: no late success.
fn held_unchanged(fx: &mut Fx, kind: OpKind, end: OpState) {
    let before = snapshot(fx);
    fx.reopen();
    assert_eq!(snapshot(fx), before, "W1: nothing moved, staged or removed");
    assert_eq!(state_of(fx, kind), Some(end), "W1: the record's end");
    assert!(
        fx.vault.records_stopped(),
        "W1: the unlock answers Uncertain"
    );
    fx.reopen();
    assert_eq!(snapshot(fx), before, "W1: nor at the next unlock");
    assert!(fx.vault.records_stopped(), "W1: Uncertain at every unlock");
}

/// W1 (round 14; Checker 1's probe c1r13_a): a plain folder move e -> f cut by a crash
/// before its one step; another writer then makes an empty folder f. The target holds a
/// node no unique byte proves (W1a): nothing moves into it, Pending, Uncertain.
#[test]
fn fil06_t07_w1_a_plain_folder_move_cut_before_its_step_their_empty_folder_at_the_target() {
    let mut fx = fx("w1-a");
    let root = fx.root();
    let e = fx.vault.make_dir(&root, "e").unwrap();
    let src = top_node(&fx, "e", false);
    seam::crash_at("rename.before_switch");
    let _ = fx.vault.rename(&e, &root, "f");
    assert!(seam::crashed());
    seam::clear();
    let dst = top_node(&fx, "f", false);
    std::fs::create_dir(&dst).unwrap();
    let theirs = ino(&dst);
    held_unchanged(&mut fx, OpKind::Rename, OpState::Pending);
    assert!(
        src.join("dir.c9r").is_file(),
        "e's dir.c9r stays at the source"
    );
    assert_eq!(ino(&dst), theirs, "their f stays, empty");
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// W1 (round 14; Checker 1's probe c1r13_b; kills N13): a plain folder move e -> f cut by
/// a crash at its Done record, after its one step; another writer then makes an empty
/// folder e. The object is at the target, but a node is at the source that no unique byte
/// proves: nothing is removed or staged, Pending (not Done), Uncertain.
#[test]
fn fil06_t07_w1_b_plain_folder_move_cut_at_done_their_empty_folder_at_the_source() {
    let asks = move_asks(true, "e", "f");
    let mut fx = fx("w1-b");
    let root = fx.root();
    let e = fx.vault.make_dir(&root, "e").unwrap();
    let src = top_node(&fx, "e", false);
    let dst = top_node(&fx, "f", false);
    assert!(cut_at_done(asks, || fx
        .vault
        .rename(&e, &root, "f")
        .map(drop)));
    assert!(
        !src.exists() && dst.join("dir.c9r").is_file(),
        "the one step ran"
    );
    std::fs::create_dir(&src).unwrap();
    let theirs = ino(&src);
    held_unchanged(&mut fx, OpKind::Rename, OpState::Pending);
    assert_eq!(ino(&src), theirs, "their e stays at the source");
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// W1a (round 14; Checker 1's probe c1r13_c): a folder move from a shortened name to plain
/// f cut after its home was made; another writer then takes the made home away and makes
/// its own empty folder f. Nothing moves into it: Pending, Uncertain.
#[test]
fn fil06_t07_w1_c_short_folder_move_cut_after_partial_their_empty_folder_for_the_made_home() {
    let mut fx = fx("w1-c");
    let root = fx.root();
    let long = long_name();
    let e = fx.vault.make_dir(&root, &long).unwrap();
    let src = top_node(&fx, &long, true);
    seam::crash_at("rename.after_partial");
    let _ = fx.vault.rename(&e, &root, "f");
    assert!(seam::crashed());
    seam::clear();
    let dst = top_node(&fx, "f", false);
    assert!(dst.is_dir(), "the made home");
    std::fs::rename(&dst, fx.top.join("made-home-moved-away")).unwrap();
    std::fs::create_dir(&dst).unwrap();
    let theirs = ino(&dst);
    held_unchanged(&mut fx, OpKind::Rename, OpState::Pending);
    assert!(
        src.join("dir.c9r").is_file(),
        "the folder stays at its source"
    );
    assert_eq!(ino(&dst), theirs, "their f stays, empty");
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// W1b (round 14; Checker 1's probe c1r13_d): a folder move e -> a shortened name cut after
/// its switch; another writer then takes the emptied source away and makes its own empty
/// folder e. Nothing is removed or staged: Pending, Uncertain.
#[test]
fn fil06_t07_w1_d_to_short_folder_move_cut_after_switch_their_empty_folder_at_the_source() {
    let mut fx = fx("w1-d");
    let root = fx.root();
    let long = long_name();
    let e = fx.vault.make_dir(&root, "e").unwrap();
    let src = top_node(&fx, "e", false);
    seam::crash_at("rename.after_switch");
    let _ = fx.vault.rename(&e, &root, &long);
    assert!(seam::crashed());
    seam::clear();
    assert!(src.is_dir() && !src.join("dir.c9r").exists());
    std::fs::rename(&src, fx.top.join("emptied-source-moved-away")).unwrap();
    std::fs::create_dir(&src).unwrap();
    let theirs = ino(&src);
    held_unchanged(&mut fx, OpKind::Rename, OpState::Pending);
    assert_eq!(ino(&src), theirs, "their e stays at the source");
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// W1a, R18 (round 14; Checker 1's probe c1r13_e, its control): the plain folder move cut
/// before its one step with nothing planted: the target holds no node at all and the
/// source still holds the folder its dir.c9r proves: the move never ran. Aborted, nothing
/// changed, Uncertain while its staging folder stays (U1).
#[test]
fn fil06_t07_w1_e_plain_folder_move_cut_before_its_step_ends_aborted() {
    let mut fx = fx("w1-e");
    let root = fx.root();
    let e = fx.vault.make_dir(&root, "e").unwrap();
    seam::crash_at("rename.before_switch");
    let _ = fx.vault.rename(&e, &root, "f");
    assert!(seam::crashed());
    seam::clear();
    held_unchanged(&mut fx, OpKind::Rename, OpState::Aborted);
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// W1 (round 14; Checker 1's probe c1r13_f, the control for b): the plain folder move cut
/// at its Done record with nothing planted: the target holds the folder its dir.c9r proves
/// and no node is at the source: Done, staging goes, the unlock is sure.
#[test]
fn fil06_t07_w1_f_plain_folder_move_cut_at_done_ends_done() {
    let asks = move_asks(true, "e", "f");
    let mut fx = fx("w1-f");
    let root = fx.root();
    let e = fx.vault.make_dir(&root, "e").unwrap();
    assert!(cut_at_done(asks, || fx
        .vault
        .rename(&e, &root, "f")
        .map(drop)));
    fx.reopen();
    assert_eq!(state_of(&fx, OpKind::Rename), Some(OpState::Done));
    assert!(stagings(&fx.path).is_empty(), "staging goes");
    assert!(!fx.vault.records_stopped(), "sure");
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// W1a (round 14): a folder move cut before its one step; another writer then puts a
/// dir.c9r of another ID in the source node. The target holds no node, but the source does
/// not hold the proven object: the move is not called never-run. Pending, nothing changed,
/// Uncertain.
#[test]
fn fil06_t07_w1a_a_move_cut_before_its_step_with_their_node_at_the_source_is_held() {
    let mut fx = fx("w1a-source");
    let root = fx.root();
    let e = fx.vault.make_dir(&root, "e").unwrap();
    seam::crash_at("rename.before_switch");
    let _ = fx.vault.rename(&e, &root, "f");
    assert!(seam::crashed());
    seam::clear();
    let dir_file = top_node(&fx, "e", false).join("dir.c9r");
    std::fs::remove_file(&dir_file).unwrap();
    std::fs::write(&dir_file, b"00000000-0000-4000-8000-0000000000e1").unwrap();
    held_unchanged(&mut fx, OpKind::Rename, OpState::Pending);
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// W1b (round 14; U5's residual row): a three-step folder move e -> a shortened name cut
/// after its object moved, nothing planted. Its old source node holds no object (empty):
/// it can never be proven, so the record is held (Pending), the node stays in the tree,
/// and every unlock answers Uncertain; the user resolves it through the held record.
#[test]
fn fil06_t07_w1b_a_three_step_move_cut_after_its_switch_is_held_with_its_old_node_in_the_tree() {
    let mut fx = fx("w1b");
    let root = fx.root();
    let long = long_name();
    let e = fx.vault.make_dir(&root, "e").unwrap();
    let src = top_node(&fx, "e", false);
    seam::crash_at("rename.after_switch");
    let _ = fx.vault.rename(&e, &root, &long);
    assert!(seam::crashed());
    seam::clear();
    assert!(src.is_dir() && !src.join("dir.c9r").exists(), "emptied");
    held_unchanged(&mut fx, OpKind::Rename, OpState::Pending);
    assert!(src.is_dir(), "W1b: the old node stays in the tree");
    assert!(
        top_node(&fx, &long, true).join("dir.c9r").is_file(),
        "the object at its target"
    );
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// A new folder a crash cut after its node was linked, then `change` to that node, then
/// the next unlock: the node is not proven the folder made, so the record ends Aborted
/// (held: nothing removed, Uncertain).
fn mkdir_node_changed(name: &str, short: bool, change: impl FnOnce(&Path)) {
    let mut fx = fx(&format!("w2-mkdir-{short}"));
    let root = fx.root();
    seam::crash_at("mkdir.after_link");
    let _ = fx.vault.make_dir(&root, name);
    assert!(seam::crashed());
    seam::clear();
    change(&top_node(&fx, name, short));
    held_unchanged(&mut fx, OpKind::Mkdir, OpState::Aborted);
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// W2 (round 14; kills N11): a new folder of a shortened name whose node lost its
/// name.c9s: its dir.c9r holds the record's ID, but a shortened node must also hold its
/// name file to open by name; not Done.
#[test]
fn fil06_t07_w2_n11_a_new_short_folder_without_its_name_file_is_not_done() {
    mkdir_node_changed(&long_name(), true, |node| {
        std::fs::remove_file(node.join("name.c9s")).unwrap();
    });
}

/// W2 (round 14; kills N12): a new folder whose node holds another writer's name beside
/// its dir.c9r: its whole listing is not the record's parts; not Done.
#[test]
fn fil06_t07_w2_n12_a_new_folder_holding_another_name_is_not_done() {
    mkdir_node_changed("e", false, |node| {
        std::fs::write(node.join("planted.c9r"), demo_bytes(64, 56)).unwrap();
    });
}

/// W2 (round 14; kills N19): a new folder whose node holds no dir.c9r (another writer took
/// it): no unique byte proves the node; not Done.
#[test]
fn fil06_t07_w2_n19_a_new_folder_whose_node_holds_no_dir_file_is_not_done() {
    mkdir_node_changed("e", false, |node| {
        std::fs::remove_file(node.join("dir.c9r")).unwrap();
    });
}

/// W2 (round 14; kills N16): a file move from a shortened name to plain w.bin cut at its
/// Done record (its three steps run); another writer then puts other bytes at w.bin. The
/// plain file at the target is proven only by the digest the record holds: not Done.
#[test]
fn fil06_t07_w2_n16_a_file_move_cut_at_done_with_their_file_at_the_plain_target_is_held() {
    let long = long_name();
    let asks = move_asks(false, &long, "w.bin");
    let mut fx = fx("w2-n16");
    let root = fx.root();
    let u = fx.write(&root, &long, &demo_bytes(5_000, 31));
    assert!(cut_at_done(asks, || fx
        .vault
        .rename(&u, &root, "w.bin")
        .map(drop)));
    let target = top_node(&fx, "w.bin", false);
    assert!(target.is_file(), "the file at its target");
    std::fs::remove_file(&target).unwrap();
    std::fs::write(&target, demo_bytes(5_000, 57)).unwrap();
    held_unchanged(&mut fx, OpKind::Rename, OpState::Pending);
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// W1 (round 14; kills W1u): a folder move a crash cut after its home was made; another
/// writer then takes the (empty) staging folder away. The resume moves nothing (the made
/// home proves nothing), the record waits (Pending), and with no staging folder to hold it
/// the unlock still answers Uncertain, at every unlock.
#[test]
fn fil06_t07_w1_a_held_move_without_its_staging_folder_says_uncertain() {
    let mut fx = fx("w1-no-staging");
    let root = fx.root();
    let e = fx.vault.make_dir(&root, "e").unwrap();
    seam::crash_at("rename.after_partial");
    let _ = fx.vault.rename(&e, &root, &long_name());
    assert!(seam::crashed());
    seam::clear();
    std::fs::remove_dir(the_staging(&fx.path)).unwrap();
    held_unchanged(&mut fx, OpKind::Rename, OpState::Pending);
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// C1R14-04 (F-1291; Checker 1's probe f3, ported; mutant W1k): a folder move from a
/// shortened name to a plain one, cut by a crash at its Done record. Its old node in staging
/// holds only its name file, which proves nothing (W1, V0's R26): the next unlock keeps it
/// there and answers Uncertain.
#[test]
fn fil06_t07_w1_c1r14_04_a_done_move_from_a_short_name_keeps_its_name_file_node() {
    let long = long_name();
    let asks = move_asks(true, &long, "e");
    let mut fx = fx("c1r14-04");
    let root = fx.root();
    let n = fx.vault.make_dir(&root, &long).unwrap();
    assert!(cut_at_done(asks, || fx
        .vault
        .rename(&n, &root, "e")
        .map(drop)));
    fx.reopen();
    let old: Vec<String> = std::fs::read_dir(the_staging(&fx.path).join("old"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        old,
        [crate::names::INFLATED],
        "the old node holding only its name file stays"
    );
    assert!(
        fx.vault.records_stopped(),
        "and the unlock answers Uncertain"
    );
    let _ = std::fs::remove_dir_all(&fx.top);
}

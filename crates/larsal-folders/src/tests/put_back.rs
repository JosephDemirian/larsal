//! C1R8-01 (round 9): each change commits at its Done record; up to it a stop puts back
//! every change, last first, each only while it is the node its step moved (C2), and the
//! first put back that cannot run stops the runner (C5). What goes for good is taken into
//! staging and removed after Done, each inner name only by its proof (C1). These tests
//! plant another writer's node where a put back or a removal would act, and look at the
//! bytes.

use super::common::{ENC, MAC, deflated, demo_bytes, dir_path, raw_name, raw_tree};
use super::{Fx, fx, tree_but_new_firsts};
use crate::seam::{self, Point};
use crate::store::Op;
use crate::{Error, Kind, OpKind, OpState};
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

fn go() -> impl FnMut(crate::Phase, u64) -> bool {
    |_, _| true
}

fn long_name() -> String {
    format!("{}.bin", "l".repeat(226))
}

/// The raw path of a top-level name: the node itself (a shortened name's home).
fn top_node(fx: &Fx, name: &str, short: bool) -> PathBuf {
    let stored = raw_name(&ENC, &MAC, b"", name);
    let dir = fx.path.join(dir_path(&ENC, &MAC, b""));
    if short {
        dir.join(deflated(&stored))
    } else {
        dir.join(stored)
    }
}

/// The staging folders in the vault folder now.
fn stagings(path: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(path)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".larsal-staging-")
        })
        .map(|e| e.path())
        .collect()
}

/// Replaces the file at `at` by another node with `bytes`: a new inode, as another writer.
fn replace_file(at: &Path, bytes: &[u8]) {
    std::fs::remove_file(at).unwrap();
    std::fs::write(at, bytes).unwrap();
}

/// Arms a stop: once `armed` is set (by a hook), the next journal save's ask (the Done
/// record's, in these calls) first runs `plant`, then revokes.
fn stop_at_next_journal(armed: &Rc<Cell<bool>>, plant: impl FnOnce() + 'static) {
    let (a, mut plant) = (Rc::clone(armed), Some(plant));
    seam::at_points(move |p, _| {
        if a.get()
            && p == Point::Ask(Op::Journal)
            && let Some(plant) = plant.take()
        {
            plant();
            return true;
        }
        false
    });
}

/// Sets `armed` at the named point `at`.
fn arm_at(armed: &Rc<Cell<bool>>, at: &'static str) {
    let a = Rc::clone(armed);
    seam::at_every_point(move |now| {
        if now == at {
            a.set(true);
        }
    });
}

/// The state of the one record of `kind`, after the next unlock.
fn record_state(fx: &mut Fx, kind: OpKind) -> Option<OpState> {
    fx.reopen();
    let items: Vec<_> = fx
        .vault
        .recovery_items()
        .unwrap()
        .into_iter()
        .filter(|i| i.kind == Some(kind))
        .collect();
    assert_eq!(items.len(), 1, "one {kind:?} record");
    items[0].state
}

/// FIL-06.12, FIL-06.7 (C1R8-01, C1): a file delete, a shortened file delete and a folder
/// delete (plain and shortened) end Done, with nothing left in staging: each takes its
/// node into staging, owned with the inner names its proof covers, and removes it after
/// the Done record.
#[test]
fn fil06_t07_c1r8_01_c1_deletes_end_done_with_no_staging_left() {
    let fx = fx("c1-deletes");
    let root = fx.root();
    let plain = fx.write(&root, "a.bin", &demo_bytes(5_000, 1));
    let short = fx.write(&root, &long_name(), &demo_bytes(5_000, 2));
    let folder = fx.vault.make_dir(&root, "empty").unwrap();
    let short_folder = fx
        .vault
        .make_dir(&root, &format!("{}d", "f".repeat(226)))
        .unwrap();
    assert_eq!(
        fx.vault
            .delete_file(&plain, &fx.digest(&plain), &mut |_, _| true),
        Ok(())
    );
    assert_eq!(
        fx.vault
            .delete_file(&short, &fx.digest(&short), &mut |_, _| true),
        Ok(())
    );
    assert_eq!(fx.vault.delete_dir(&folder, &mut |_, _| true), Ok(()));
    assert_eq!(fx.vault.delete_dir(&short_folder, &mut |_, _| true), Ok(()));
    assert!(fx.names(&root).is_empty(), "all four gone");
    assert!(fx.no_staging_left(), "nothing left in staging");
}

/// FIL-06.7 (C1R8-01, C1): after the Done record, a shortened home's CONTENTS or DIR_FILE
/// goes only when it is the node the call's proof read. Another writer's put in its place
/// after the proof (at the Published record's save) stays, with its home, and the answer
/// is Uncertain.
#[test]
fn fil06_t07_c1r8_01_c1_a_planted_inner_node_stays_after_done() {
    for (what, folder) in [("contents", false), ("dir", true)] {
        let fx = fx("c1-inner");
        let root = fx.root();
        let planted = format!("another writer's {what}").into_bytes();
        let inner = if folder { "dir.c9r" } else { "contents.c9r" };
        let node = if folder {
            fx.vault.make_dir(&root, &long_name()).unwrap()
        } else {
            fx.write(&root, &long_name(), &demo_bytes(5_000, 4))
        };
        let base = (!folder).then(|| fx.digest(&node));
        let (p, b) = (fx.path.clone(), planted.clone());
        let done = Rc::new(Cell::new(false));
        let d = Rc::clone(&done);
        seam::at_every_point(move |now| {
            if now != "journal.save" || d.get() {
                return;
            }
            let Some(staging) = stagings(&p).pop() else {
                return;
            };
            let at = staging.join("node").join(inner);
            if at.exists() {
                d.set(true);
                replace_file(&at, &b);
            }
        });
        let got = match base {
            Some(base) => fx.vault.delete_file(&node, &base, &mut |_, _| true),
            None => fx.vault.delete_dir(&node, &mut |_, _| true),
        };
        seam::clear();
        assert!(done.get(), "{what}: the plant was made");
        assert_eq!(got, Err(Error::Uncertain), "{what}: the answer");
        let kept: Vec<Vec<u8>> = stagings(&fx.path)
            .iter()
            .filter_map(|s| std::fs::read(s.join("node").join(inner)).ok())
            .collect();
        assert_eq!(
            kept,
            [planted],
            "{what}: the planted node stays, byte for byte"
        );
        assert!(fx.names(&root).is_empty(), "{what}: the delete is done");
    }
}

/// FIL-06.7, FIL-06.8 (C1R8-01, C2): the home a three-step move made goes back into
/// staging only while it is that home. Another writer's node put at the target name after
/// the first step stays byte for byte when a stop comes; the runner stops there, seals
/// the record and answers Uncertain, and the object is back at its place.
#[test]
fn fil06_t07_c1r8_01_c2_a_replaced_made_home_stays() {
    let mut fx = fx("c2-made");
    let root = fx.root();
    let node = fx.write(&root, "u.bin", &demo_bytes(5_000, 5));
    let object = std::fs::read(top_node(&fx, "u.bin", false)).unwrap();
    let target = top_node(&fx, &long_name(), true);
    let away = fx.top.join("made-home-taken");
    let armed = Rc::new(Cell::new(false));
    let a = Rc::clone(&armed);
    let t = target.clone();
    seam::at_every_point(move |now| {
        if now == "rename.after_partial" && !a.get() {
            // Another writer: the made home goes, and its own folder takes the name.
            std::fs::rename(&t, &away).unwrap();
            std::fs::create_dir(&t).unwrap();
            std::fs::write(t.join("planted.bin"), b"another writer's node").unwrap();
            a.set(true);
        }
    });
    stop_at_next_journal(&armed, || {});
    let got = fx.vault.rename(&node, &root, &long_name()).map(drop);
    seam::clear();
    assert!(armed.get(), "the plant was made");
    assert_eq!(got, Err(Error::Uncertain), "the answer");
    assert_eq!(
        std::fs::read(target.join("planted.bin")).unwrap(),
        b"another writer's node",
        "the planted node stays at the name, byte for byte"
    );
    assert_eq!(
        std::fs::read(top_node(&fx, "u.bin", false)).unwrap(),
        object,
        "the object is back at its place"
    );
    assert_eq!(
        record_state(&mut fx, OpKind::Rename),
        Some(OpState::Aborted)
    );
}

/// FIL-06.7 (C1R8-01, C2; R1, round 10): a move's emptied old home goes into staging only
/// when it is the home the object left and its whole listing is its own name. Another
/// writer's file written into it after the object left stays at the old name; the move is
/// whole, so it ends Done, and the cleanup step that could not prove the old home makes
/// the answer Uncertain.
#[test]
fn fil06_t07_c1r8_01_c2_an_old_home_with_a_file_stays() {
    let mut fx = fx("c2-old");
    let root = fx.root();
    let body = demo_bytes(5_000, 6);
    let node = fx.write(&root, &long_name(), &body);
    let old = top_node(&fx, &long_name(), true);
    let o = old.clone();
    seam::at_every_point(move |now| {
        if now == "rename.after_switch" {
            std::fs::write(o.join("contents.c9r"), b"another writer's file").unwrap();
        }
    });
    let got = fx.vault.rename(&node, &root, "moved.bin").map(drop);
    seam::clear();
    assert_eq!(got, Err(Error::Uncertain), "the old home is not proven");
    assert_eq!(
        std::fs::read(old.join("contents.c9r")).unwrap(),
        b"another writer's file",
        "the file stays at the old name, byte for byte"
    );
    assert_eq!(
        fx.read(&fx.find(&root, "moved.bin").node),
        body,
        "moved whole"
    );
    assert!(fx.no_staging_left(), "nothing left in staging");
    assert_eq!(record_state(&mut fx, OpKind::Rename), Some(OpState::Done));
}

/// FIL-06.12, FIL-06.7 (C1R8-01, C2): a folder delete's content folder goes into staging
/// only when it is the folder the call read. Another folder put at its place before the
/// move goes back, with the node, and the answer is DeleteConflict.
#[test]
fn fil06_t12_c1r8_01_c2_a_replaced_content_folder_goes_back() {
    let fx = fx("c2-content");
    let root = fx.root();
    let folder = fx.vault.make_dir(&root, "empty").unwrap();
    let id = folder.dir_id.clone().unwrap();
    let content = fx.path.join(dir_path(&ENC, &MAC, &id));
    let (c, away) = (content.clone(), fx.top.join("content-away"));
    seam::at_every_point(move |now| {
        if now == "rmdir.after_aside" {
            std::fs::rename(&c, &away).unwrap();
            std::fs::create_dir(&c).unwrap();
            std::fs::write(c.join("dirid.c9r"), b"another writer's backup").unwrap();
        }
    });
    let got = fx.vault.delete_dir(&folder, &mut |_, _| true);
    seam::clear();
    assert_eq!(got, Err(Error::DeleteConflict), "the answer");
    assert_eq!(
        std::fs::read(content.join("dirid.c9r")).unwrap(),
        b"another writer's backup",
        "the other folder is back at the content's place"
    );
    assert_eq!(
        fx.names(&root),
        vec![("empty".to_owned(), Kind::Dir)],
        "the node is back"
    );
    assert!(fx.no_staging_left(), "nothing left in staging");
}

/// FIL-06.7 (C1R8-01, C5): a stop whose put back cannot run stops the runner there. A node
/// another writer put at the old name after the old home went into staging keeps it from
/// going back, so nothing below it on the list runs: the record is sealed, the answer is
/// Uncertain, and the object is still in the tree, at its new name.
#[test]
fn fil06_t07_c1r8_01_c5_a_failed_put_back_keeps_the_object_in_the_tree() {
    let mut fx = fx("c5-old");
    let root = fx.root();
    let body = demo_bytes(5_000, 7);
    let node = fx.write(&root, &long_name(), &body);
    let old = top_node(&fx, &long_name(), true);
    let o = old.clone();
    let armed = Rc::new(Cell::new(false));
    arm_at(&armed, "rename.after_switch");
    stop_at_next_journal(&armed, move || {
        std::fs::create_dir(&o).unwrap();
        std::fs::write(o.join("planted.bin"), b"another writer's node").unwrap();
    });
    let got = fx.vault.rename(&node, &root, "moved.bin").map(drop);
    seam::clear();
    assert_eq!(got, Err(Error::Uncertain), "the answer");
    assert_eq!(
        std::fs::read(old.join("planted.bin")).unwrap(),
        b"another writer's node",
        "the planted node stays"
    );
    assert_eq!(
        record_state(&mut fx, OpKind::Rename),
        Some(OpState::Aborted)
    );
    let root = fx.root();
    assert_eq!(
        fx.read(&fx.find(&root, "moved.bin").node),
        body,
        "the object is in the tree"
    );
}

/// FIL-06.7, FIL-06.11 (C1R8-01, C2, C5; S1 and S2, round 11): an update's swap back finds
/// another writer's node at the name, so it does not run, and nothing more moves: the
/// other writer's node stays at the name, the old version stays in staging (its one way
/// back is the swap back, to the place it left), the record stays Aborted with its BASE
/// copy listed, and the answer is Uncertain, after the call and after the next unlock.
#[test]
fn fil06_t07_c1r8_01_c5_s2_a_failed_swap_back_keeps_the_old_version_in_staging() {
    let mut fx = fx("c5-swap");
    let root = fx.root();
    let node = fx.write(&root, "u.bin", &demo_bytes(5_000, 8));
    let base = fx.digest(&node);
    let at = top_node(&fx, "u.bin", false);
    let old = std::fs::read(&at).unwrap();
    let conflict = top_node(&fx, &format!("conflict-{}.bin", base.hex()), false);
    let armed = Rc::new(Cell::new(false));
    arm_at(&armed, "update.after_old_removed");
    let a = at.clone();
    stop_at_next_journal(&armed, move || replace_file(&a, b"another writer's node"));
    let edit = demo_bytes(4_000, 9);
    let got = fx
        .vault
        .update_file(&node, &base, &mut &edit[..], edit.len() as u64, &mut go())
        .map(drop);
    seam::clear();
    assert!(armed.get(), "the swap ran");
    assert_eq!(got, Err(Error::Uncertain), "the answer");
    let path = fx.path.clone();
    let as_left = || {
        let staged = stagings(&path)
            .iter()
            .any(|s| std::fs::read(s.join("new")).is_ok_and(|b| b == old));
        staged
            && std::fs::read(&at).is_ok_and(|b| b == b"another writer's node")
            && !conflict.exists()
    };
    assert!(
        as_left(),
        "the old version in staging, the other writer's node at the name, no conflict name"
    );
    assert_eq!(
        record_state(&mut fx, OpKind::Update),
        Some(OpState::Aborted)
    );
    assert!(
        fx.vault.records_stopped(),
        "the next unlock answers Uncertain"
    );
    let item = fx
        .vault
        .recovery_items()
        .unwrap()
        .into_iter()
        .find(|i| i.kind == Some(OpKind::Update))
        .unwrap();
    assert_eq!(item.base, Some(base), "the record's BASE is listed");
    assert!(as_left(), "and after the next unlock");
}

/// FIL-06.7 (C1R8-01, C10): a new folder whose call fails after its publish for any
/// reason, not only a lock, puts its node back and removes the content folder it made:
/// the vault folder is as before, but for the first-level folder its mkdir made, which
/// stays, empty, as a reader treats it as nothing (F-1264, FIL-04.9).
#[test]
fn fil06_t07_c1r8_01_c10_a_new_folder_failing_after_its_publish_leaves_nothing() {
    let fx = fx("c10-mkdir");
    let root = fx.root();
    let before = raw_tree(&fx.path);
    seam::fail_at("mkdir.after_link", Error::Io);
    let got = fx.vault.make_dir(&root, "d").map(drop);
    seam::clear();
    assert_eq!(got, Err(Error::Io), "the cause");
    let now = tree_but_new_firsts(raw_tree(&fx.path), &before, "d/");
    assert_eq!(now, before, "the folder as before");
}

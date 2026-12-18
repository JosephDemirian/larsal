//! E23-S6 Red team, run 1: the RECOVERY REVIEW held ends (F-1268, F-1274, F-1276, F-1281)
//! attacked with the lead's list. After each, at three unlocks in a row: nothing is lost
//! (each version is in the folder or in a recovery copy that opens), nothing is written
//! outside the folder and its stores, no plaintext is on any disk, every unlock answers
//! MSG-FOLDER-UNCERTAIN, and the record is listed by `recovery_items()`. The discard of a
//! held record is E23-S7's (F-1289, cited, not filed again). Last, the two-Macs race made
//! exact at the swap, which two processes rarely hit.

use super::common::{PASSWORD, demo_bytes, raw_tree, secret};
use super::held::{count_asks, go, long_name, stop_run};
use super::{Fx, fx};
use crate::seam;
use crate::{Error, Kept, Node, OpKind, OpState, Stores, Vault};
use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

const MARKER: &[u8; 8] = b"RTheld!!";
/// Every clear name these tests give starts with it, so a clear name on a disk would show.
const NAME_MARK: &str = "rt-held-name-";

/// Content that shows on a disk if it were ever written there in clear.
fn marked(seed: u8) -> Vec<u8> {
    let mut v = demo_bytes(40_000, seed);
    for at in (0..v.len() - 8).step_by(512) {
        v[at..at + 8].copy_from_slice(MARKER);
    }
    v
}

/// True when a clear content marker or a clear name is in any file or name below `root`.
fn holds_marker(root: &Path) -> bool {
    let name = NAME_MARK.as_bytes();
    raw_tree(root).keys().any(|k| {
        let p = root.join(k.trim_end_matches('/'));
        k.contains(NAME_MARK)
            || std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) && {
                let bytes = std::fs::read(&p).unwrap();
                bytes.windows(MARKER.len()).any(|w| w == MARKER)
                    || bytes.windows(name.len()).any(|w| w == name)
            }
    })
}

/// Every plaintext a session can still reach: its files, one level down, and each copy of
/// each recovery record that opens.
fn reachable(fx: &Fx) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let root = fx.root();
    for row in fx.rows(&root) {
        if row.kind == crate::Kind::Dir {
            for inner in fx.rows(&row.node) {
                let mut bytes = Vec::new();
                if fx.vault.read_to(&inner.node, &mut bytes, &mut go()).is_ok() {
                    out.push(bytes);
                }
            }
        }
        let mut bytes = Vec::new();
        if fx.vault.read_to(&row.node, &mut bytes, &mut go()).is_ok() {
            out.push(bytes);
        }
    }
    for item in fx.vault.recovery_items().unwrap() {
        for which in [Kept::Base, Kept::New] {
            if let Ok(snap) = fx.vault.capture_recovery(&item.id, which, &mut go()) {
                let mut bytes = Vec::new();
                if snap
                    .validate(&mut go())
                    .and_then(|v| v.write_to(&mut bytes, &mut go()))
                    .is_ok()
                {
                    out.push(bytes);
                }
            }
        }
    }
    out
}

/// The lead's list, at three unlocks in a row.
fn held_end_holds(fx: &mut Fx, kind: OpKind, versions: &[&[u8]]) {
    let outside: Vec<_> = std::fs::read_dir(&fx.top)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    for unlock in 0..3 {
        fx.reopen();
        assert!(
            fx.vault.records_stopped(),
            "unlock {unlock}: not MSG-FOLDER-UNCERTAIN"
        );
        let items = fx.vault.recovery_items().unwrap();
        assert!(
            items.iter().any(|i| i.proven && i.kind == Some(kind)),
            "unlock {unlock}: the record is not listed: {items:?}"
        );
        let all = reachable(fx);
        for (n, v) in versions.iter().enumerate() {
            assert!(
                all.iter().any(|a| a == v),
                "unlock {unlock}: version {n} is lost"
            );
        }
        assert!(
            !holds_marker(&fx.path),
            "unlock {unlock}: plaintext or a clear name in the folder"
        );
        assert!(
            !holds_marker(&fx.stores_path),
            "unlock {unlock}: plaintext or a clear name in the stores"
        );
        let now: Vec<_> = std::fs::read_dir(&fx.top)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(now, outside, "unlock {unlock}: written outside");
    }
}

/// F-1281 (1), W1b: a three-step move of a folder holding a file, to a shortened name, cut
/// after its object moved.
#[test]
fn fil_rt_held_a_three_step_move_cut_after_its_switch_loses_nothing() {
    let mut fx = fx("rt-held-w1b");
    let root = fx.root();
    let e = fx.vault.make_dir(&root, "rt-held-name-e").unwrap();
    let inner = marked(1);
    fx.write(&e, "rt-held-name-inner.bin", &inner);
    seam::crash_at("rename.after_switch");
    let _ = fx.vault.rename(&e, &root, &long_name());
    assert!(seam::crashed());
    seam::clear();
    held_end_holds(&mut fx, OpKind::Rename, &[&inner]);
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// F-1274: an update stopped at its Done record by a lock, with a crash at its first put
/// back: the old and the new version both stay reachable.
#[test]
fn fil_rt_held_an_update_cut_during_its_put_backs_loses_nothing() {
    let (old, new) = (marked(2), marked(3));
    let asks = {
        let fx = fx("rt-held-u0");
        let root = fx.root();
        let node = fx.write(&root, "rt-held-name-u.bin", &old);
        let base = fx.digest(&node);
        count_asks(|| {
            fx.vault
                .update_file(&node, &base, &mut &new[..], new.len() as u64, &mut go())
                .map(drop)
        })
    };
    let mut fx = fx("rt-held-u");
    let root = fx.root();
    let node = fx.write(&root, "rt-held-name-u.bin", &old);
    let base = fx.digest(&node);
    let (_, crashed) = stop_run(
        asks,
        Some(1),
        || {},
        || {
            fx.vault
                .update_file(&node, &base, &mut &new[..], new.len() as u64, &mut go())
                .map(drop)
        },
    );
    assert!(crashed, "the crash at the first put back");
    held_end_holds(&mut fx, OpKind::Update, &[&old, &new]);
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// F-1276 with F-1274: a file delete stopped at its Done record, with a crash right after
/// the stop's seal: the deleted file stays reachable.
#[test]
fn fil_rt_held_a_delete_cut_after_its_stop_seal_loses_nothing() {
    let old = marked(4);
    let asks = {
        let fx = fx("rt-held-d0");
        let root = fx.root();
        let node = fx.write(&root, "rt-held-name-d.bin", &old);
        let base = fx.digest(&node);
        count_asks(|| fx.vault.delete_file(&node, &base, &mut |_, _| true))
    };
    let mut fx = fx("rt-held-d");
    let root = fx.root();
    let node = fx.write(&root, "rt-held-name-d.bin", &old);
    let base = fx.digest(&node);
    let (_, crashed) = stop_run(
        asks,
        Some(0),
        || {},
        || fx.vault.delete_file(&node, &base, &mut |_, _| true),
    );
    assert!(crashed, "the crash after the seal");
    held_end_holds(&mut fx, OpKind::Delete, &[&old]);
    let _ = std::fs::remove_dir_all(&fx.top);
}

/// F-1268: an update stopped at its Done record by a lock, while another writer plants a
/// file of its own in the hidden staging folder: the plant stays byte for byte, and the
/// user's versions stay reachable.
#[test]
fn fil_rt_held_a_stop_with_a_node_planted_in_its_staging_loses_nothing() {
    let (old, new) = (marked(5), marked(6));
    let asks = {
        let fx = fx("rt-held-p0");
        let root = fx.root();
        let node = fx.write(&root, "rt-held-name-p.bin", &old);
        let base = fx.digest(&node);
        count_asks(|| {
            fx.vault
                .update_file(&node, &base, &mut &new[..], new.len() as u64, &mut go())
                .map(drop)
        })
    };
    let mut fx = fx("rt-held-p");
    let root = fx.root();
    let node = fx.write(&root, "rt-held-name-p.bin", &old);
    let base = fx.digest(&node);
    let path = fx.path.clone();
    let planted = demo_bytes(300, 77);
    let plant = planted.clone();
    let (got, _) = stop_run(
        asks,
        None,
        move || {
            for e in std::fs::read_dir(&path).unwrap() {
                let p = e.unwrap().path();
                if p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(".larsal-staging-")
                {
                    std::fs::write(p.join("theirs.bin"), &plant).unwrap();
                }
            }
        },
        || {
            fx.vault
                .update_file(&node, &base, &mut &new[..], new.len() as u64, &mut go())
                .map(drop)
        },
    );
    assert!(got.is_err(), "the stop");
    held_end_holds(&mut fx, OpKind::Update, &[&old, &new]);
    let theirs: Vec<_> = raw_tree(&fx.path)
        .into_iter()
        .filter(|(k, _)| k.ends_with("theirs.bin"))
        .collect();
    assert_eq!(theirs.len(), 1, "their file stays");
    assert_eq!(theirs[0].1, super::common::sha256_hex(&planted));
    let _ = std::fs::remove_dir_all(&fx.top);
}

// ---------------------------------------------------------------- the swap race, exact

/// FIL-06.10, FIL-06.11, the two-Macs race made exact: a second Mac's session (its own
/// stores, the same folder) saves a whole update of the file after this update's last check
/// and before its swap (the point `update.swap`). The swap takes the second Mac's version
/// out: this update answers KeptBoth, and the folder itself holds both versions whole, so
/// neither is only in one Mac's own recovery copies. No plaintext or clear name is on any
/// disk.
#[test]
fn fil_rt_a_second_mac_saving_inside_the_swap_window_is_kept_in_the_folder() {
    let fx = fx("rt-swap-race");
    let root = fx.root();
    let name = format!("{NAME_MARK}race.bin");
    let node = fx.write(&root, &name, &marked(4));
    let base = fx.digest(&node);
    let stores_b = crate::Stores::open(&fx.top.join("stores-b")).unwrap();
    let mac_b = crate::Vault::unlock(&fx.path, &secret(PASSWORD), &stores_b, &mut go()).unwrap();
    let (theirs, mine) = (marked(5), marked(6));
    let said = std::rc::Rc::new(std::cell::Cell::new(None));
    let (said_b, plant, at) = (std::rc::Rc::clone(&said), theirs.clone(), name.clone());
    seam::at_every_point(move |now| {
        if now == "update.swap" && said_b.get().is_none() {
            let root_b = mac_b.root_dir().unwrap();
            let row = mac_b.lookup(&root_b, &at).unwrap().unwrap();
            let seen = mac_b.capture(&row.node, &mut go()).unwrap().digest();
            let saved = mac_b
                .update_file(
                    &row.node,
                    &seen,
                    &mut &plant[..],
                    plant.len() as u64,
                    &mut go(),
                )
                .unwrap();
            said_b.set(Some(saved.outcome));
        }
    });
    let saved = fx
        .vault
        .update_file(&node, &base, &mut &mine[..], mine.len() as u64, &mut go());
    seam::clear();
    assert_eq!(
        said.get(),
        Some(crate::Outcome::Replaced),
        "the second Mac saved inside the window"
    );
    assert_eq!(saved.map(|s| s.outcome), Ok(crate::Outcome::KeptBoth));
    let mut got: Vec<Vec<u8>> = fx.rows(&root).iter().map(|r| fx.read(&r.node)).collect();
    got.sort();
    let mut want = vec![theirs, mine];
    want.sort();
    assert!(
        got == want,
        "both versions are in the folder: {} rows",
        got.len()
    );
    assert!(
        !holds_marker(&fx.path),
        "plaintext or a clear name in the folder"
    );
    for stores in [fx.stores_path.clone(), fx.top.join("stores-b")] {
        assert!(
            !holds_marker(&stores),
            "plaintext or a clear name in {stores:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&fx.top);
}

// ------------------------------------------------ two Macs, one folder between their steps

/// Another Mac on the same folder: a session with its own stores, kept for it.
fn other_mac(fx: &Fx) -> (Stores, Vault) {
    let stores = Stores::open(&fx.top.join("stores-b")).unwrap();
    let vault = Vault::unlock(&fx.path, &secret(PASSWORD), &stores, &mut go()).unwrap();
    (stores, vault)
}

fn item_at(v: &Vault, names: &[&str]) -> Node {
    let top = v.root_dir().unwrap();
    let inner = |dir: Node, name: &&str| v.lookup(&dir, name).unwrap().unwrap().node;
    names.iter().fold(top, inner)
}

/// FIL-06.7 (C2-02): this Mac moves x into y. After it looked below x and before its switch,
/// the other Mac's whole move of y into x runs. This move looks below x again after its
/// switch, finds y there, puts x back and answers Inside: x stands at the top and holds y,
/// each file opens, nothing stays aside and the next unlock is not held. Red without the
/// second look: both folders leave the tree with all they hold.
#[test]
fn fil_rt_of_two_opposite_folder_moves_one_is_put_back() {
    let mut fx = fx("rt-opposite");
    let root = fx.root();
    let (x, y) = (
        fx.vault.make_dir(&root, "x").unwrap(),
        fx.vault.make_dir(&root, "y").unwrap(),
    );
    fx.write(&x, "in-x.txt", b"report x");
    fx.write(&y, "in-y.txt", b"report y");
    let (_stores, other) = other_mac(&fx);
    let theirs = Rc::new(RefCell::new(None));
    let said = Rc::clone(&theirs);
    seam::at_every_point(move |now| {
        if now == "rename.before_switch" && said.borrow().is_none() {
            let (x, y) = (item_at(&other, &["x"]), item_at(&other, &["y"]));
            *said.borrow_mut() = Some(other.rename(&y, &x, "y").map(drop));
        }
    });
    let mine = fx.vault.rename(&x, &y, "x").map(drop);
    seam::clear();
    assert_eq!(
        theirs.take(),
        Some(Ok(())),
        "the other Mac's move ran whole"
    );
    assert_eq!(mine, Err(Error::Inside));
    for _ in 0..2 {
        assert!(fx.no_staging_left());
        let v = &fx.vault;
        assert_eq!(fx.read(&item_at(v, &["x", "in-x.txt"])), b"report x");
        assert_eq!(fx.read(&item_at(v, &["x", "y", "in-y.txt"])), b"report y");
        assert_eq!(fx.rows(&fx.root()).len(), 1, "x alone at the top");
        fx.reopen();
        assert!(!fx.vault.records_stopped());
    }
}

/// FIL-06.12 (C2-03): this Mac's delete of an empty folder is cut before the folder goes
/// aside. Another Mac gives the folder a new name or a new place. This Mac's next unlock
/// then finds the old place free, and removes nothing: the folder still lists on both Macs,
/// takes a file and a folder, and goes when it is deleted. Red when a resume that finds
/// nothing aside takes the folder for one it had set aside: its content would go.
#[test]
fn fil_rt_a_folder_delete_cut_early_leaves_a_folder_another_mac_moved_on() {
    for place in [&["kept"][..], &["other", "empty"]] {
        let mut fx = fx("rt-rmdir-moved");
        let root = fx.root();
        fx.vault.make_dir(&root, "other").unwrap();
        let empty = fx.vault.make_dir(&root, "empty").unwrap();
        seam::crash_at("rmdir.before_aside");
        let _ = fx.vault.delete_dir(&empty, &mut go());
        assert!(seam::crashed());
        seam::clear();
        fx.vault.lock();
        let (_stores, other) = other_mac(&fx);
        let (name, above) = place.split_last().unwrap();
        let above = item_at(&other, above);
        other
            .rename(&item_at(&other, &["empty"]), &above, name)
            .unwrap();
        fx.reopen();
        let items = fx.vault.recovery_items().unwrap();
        let cut = items
            .iter()
            .find(|i| i.kind == Some(OpKind::Rmdir))
            .unwrap();
        assert_eq!(cut.state, Some(OpState::Aborted), "{place:?}");
        for mac in [&fx.vault, &other] {
            let moved = item_at(mac, place);
            mac.create_file(&moved, "n.txt", &mut &b"x"[..], 1, &mut go())
                .unwrap();
            let file = item_at(mac, &[place, &["n.txt"]].concat());
            let base = mac.capture(&file, &mut go()).unwrap().digest();
            mac.delete_file(&file, &base, &mut go()).unwrap();
            let sub = mac.make_dir(&moved, "sub").unwrap();
            mac.delete_dir(&sub, &mut go()).unwrap();
        }
        other
            .delete_dir(&item_at(&other, place), &mut go())
            .unwrap();
        assert!(other.lookup(&above, name).unwrap().is_none(), "{place:?}");
    }
}

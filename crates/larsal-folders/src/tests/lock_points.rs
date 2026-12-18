//! FIL-05.12, FIL-05.14 (C1R4-01, C1R4-03, C1R5-01, C1R5-02): a lock waits at most for the
//! entry or the block in hand. Every loop a call runs under one turn over a folder's names,
//! a listing page, the recovery store's names and records, or a batch of chosen names asks
//! for the lock before each entry, and every hash or comparison of a change asks after each
//! block. Counted at named points, never timed: a revoke from a seam inside the k-th
//! entry's work, the latest point before the next check, lets no later entry start; the
//! call says MSG-FOLDER-LOCKED and nothing changes, at k, k + 1 and k + 2, so a check asked
//! at only every 2nd or 3rd entry is seen. The next unlock shows every item with its name,
//! and the same call works. Demo data only.

use super::common::*;
use super::{Fx, fx};
use crate::error::Error;
use crate::recovery::{OpKind, OpState};
use crate::{Outcome, Vault, seam};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// Entries in each folder, store or batch of these tests: a few hundred, so a lock at the
/// hundredth leaves most of them unread.
const ENTRIES: usize = 300;
/// The entry the first lock comes at.
const AT: u32 = 100;
/// The revokes of each count test: in the work of the AT-th entry, of the next, and of the
/// one after (C1R5-02). A check asked at only every 2nd or 3rd entry lets an entry start
/// after one of them.
const REVOKES: [u32; 3] = [AT, AT + 1, AT + 2];

fn session(fx: &Fx) -> Vault {
    Vault::unlock(&fx.path, &secret(PASSWORD), &fx.stores, &mut |_, _| true).unwrap()
}

fn top_raw(fx: &Fx, name: &str) -> std::path::PathBuf {
    fx.path
        .join(dir_path(&ENC, &MAC, b""))
        .join(raw_name(&ENC, &MAC, b"", name))
}

/// `n` demo files in the top folder, made by hand: f000.txt, f001.txt, …
fn fill_top(fx: &Fx, n: usize) {
    let sealed = seal_plain(&ENC, b"demo");
    for i in 0..n {
        std::fs::write(top_raw(fx, &format!("f{i:03}.txt")), &sealed).unwrap();
    }
}

/// The lock, from a seam inside each entry's work (C1R5-02): a revoke at the `at`-th hit
/// of `point`, as Lock Folder's from another thread. The seam is the first step of an
/// entry's work, after its check, so the revoke lands where the next check is furthest.
/// `after` counts the hits of `point` after it: each is an entry whose work started past
/// the lock. Never from the check itself, so thinning the checks never thins the count.
struct Count {
    asked: Rc<Cell<bool>>,
    after: Rc<Cell<u32>>,
}

fn lock_in_work(vault: &Rc<Vault>, point: &'static str, at: u32) -> Count {
    let count = Count {
        asked: Rc::new(Cell::new(false)),
        after: Rc::new(Cell::new(0)),
    };
    let (asked, after) = (Rc::clone(&count.asked), Rc::clone(&count.after));
    let seen = Cell::new(0u32);
    let handle = Rc::clone(vault);
    seam::at_every_point(move |now| {
        if now != point {
            return;
        }
        if asked.get() {
            after.set(after.get() + 1);
            return;
        }
        seen.set(seen.get() + 1);
        if seen.get() == at {
            handle.revoke();
            asked.set(true);
        }
    });
    count
}

/// One count: the lock came inside the loop, the call said MSG-FOLDER-LOCKED, and no
/// entry's work started after it; the one in hand may end.
fn stopped(what: &str, count: &Count, got: Option<Error>) {
    assert!(count.asked.get(), "{what}: the lock came during the loop");
    assert_eq!(got, Some(Error::Locked), "{what}: MSG-FOLDER-LOCKED");
    assert_eq!(
        count.after.get(),
        0,
        "{what}: after the lock no entry's work starts ({} did)",
        count.after.get()
    );
}

/// The four calls that scan a folder's names before a new name goes in (FIL-06.2).
fn scan_call(v: &Vault, case: &str) -> Result<(), Error> {
    let top = v.root_dir()?;
    let at = |dir: &crate::Node, name: &str| {
        v.lookup(dir, name)
            .map(|e| e.expect("the demo item is there").node)
    };
    match case {
        "create" => v
            .create_file(&top, "new.txt", &mut &b"new"[..], 3, &mut |_, _| true)
            .map(|_| ()),
        "make_dir" => v.make_dir(&top, "new").map(|_| ()),
        "rename" => v
            .rename(&at(&top, "f000.txt")?, &top, "renamed.txt")
            .map(|_| ()),
        _ => {
            let sub = at(&top, "sub")?;
            v.rename(&at(&sub, "moved.txt")?, &top, "moved.txt")
                .map(|_| ())
        }
    }
}

/// FIL-05.12, FIL-05.14, FIL-06.2 (C1R4-01, C1R5-02): the name scan a create, a new folder,
/// a rename and a move make before anything changes asks for the lock before each entry:
/// with 300 items, a lock inside the 100th, 101st or 102nd entry's work lets no other
/// entry start, the answer is MSG-FOLDER-LOCKED and nothing changed. After a new unlock
/// every item is there with its name, and the same call works. Red when the check goes or
/// is asked at only every 2nd or 3rd entry.
#[test]
fn fil05_t12_t14_a_lock_stops_the_collision_scan_at_the_next_entry() {
    for case in ["create", "make_dir", "rename", "move"] {
        let mut fx = fx("scan-lock");
        fill_top(&fx, ENTRIES);
        let root = fx.root();
        let sub = fx.vault.make_dir(&root, "sub").unwrap();
        fx.write(&sub, "moved.txt", b"moved");
        let names = fx.names(&root);
        let before = raw_tree(&fx.path);
        for at in REVOKES {
            let vault = Rc::new(session(&fx));
            let count = lock_in_work(&vault, "scan.work", at);
            let got = scan_call(&vault, case);
            seam::clear();
            stopped(&format!("{case} at {at}"), &count, got.err());
            assert_eq!(
                raw_tree(&fx.path),
                before,
                "{case} at {at}: nothing changed"
            );
        }
        fx.reopen();
        assert_eq!(
            fx.names(&fx.root()),
            names,
            "{case}: every item, same names"
        );
        assert_eq!(
            scan_call(&fx.vault, case),
            Ok(()),
            "{case}: works after unlock"
        );
    }
}

/// The two preflight calls of an add (FIL-05.6): which names are free, and Keep Both's.
fn preflight(v: &Vault, case: &str) -> Result<String, Error> {
    let top = v.root_dir()?;
    if case == "names_free" {
        let free = v.names_free(&top, &["new.txt", "f001.txt"])?;
        let words: Result<Vec<_>, _> = free
            .into_iter()
            .map(|f| f.map(|free| if free { "free" } else { "taken" }))
            .collect();
        Ok(words?.join(","))
    } else {
        v.kept_name(&top, "f001.txt").map(|n| n.expose().to_owned())
    }
}

/// FIL-05.6, FIL-05.14 (C1R4-01, C1R5-02): the add's preflight and Keep Both read the
/// target's names under one turn and ask for the lock before each: a lock inside the
/// 100th, 101st or 102nd of 300 entries' work lets no other entry start and the answer is
/// MSG-FOLDER-LOCKED. After a new unlock every item is there with its name and the same
/// call answers. Red when the check goes or is asked at only every 2nd or 3rd entry.
#[test]
fn fil05_t06_t14_a_lock_stops_the_preflight_names_at_the_next_entry() {
    for (case, answer) in [("names_free", "free,taken"), ("kept_name", "f001 2.txt")] {
        let mut fx = fx("preflight-lock");
        fill_top(&fx, ENTRIES);
        let names = fx.names(&fx.root());
        let before = raw_tree(&fx.path);
        for at in REVOKES {
            let vault = Rc::new(session(&fx));
            let count = lock_in_work(&vault, "folded.work", at);
            let got = preflight(&vault, case);
            seam::clear();
            stopped(&format!("{case} at {at}"), &count, got.err());
            assert_eq!(
                raw_tree(&fx.path),
                before,
                "{case} at {at}: nothing changed"
            );
        }
        fx.reopen();
        assert_eq!(
            fx.names(&fx.root()),
            names,
            "{case}: every item, same names"
        );
        assert_eq!(preflight(&fx.vault, case).as_deref(), Ok(answer), "{case}");
    }
}

/// FIL-05.6, FIL-05.14 (C1R5-01, C1R5-02): after the target's names, the add's preflight
/// goes through the chosen names under the same turn, as many as the user chose, and asks
/// for the lock before each: with 300 chosen names, a lock inside the 100th, 101st or
/// 102nd name's work lets no other name start and the answer is MSG-FOLDER-LOCKED, nothing
/// changed. After a new unlock the same call answers every name. Red when the check goes
/// or is asked at only every 2nd or 3rd name.
#[test]
fn fil05_t06_t14_a_lock_stops_the_preflight_batch_at_the_next_name() {
    let mut fx = fx("batch-lock");
    fill_top(&fx, 10);
    let chosen: Vec<String> = (0..ENTRIES).map(|i| format!("f{i:03}.txt")).collect();
    let refs: Vec<&str> = chosen.iter().map(String::as_str).collect();
    let before = raw_tree(&fx.path);
    for at in REVOKES {
        let vault = Rc::new(session(&fx));
        let top = vault.root_dir().unwrap();
        let count = lock_in_work(&vault, "free.work", at);
        let got = vault.names_free(&top, &refs);
        seam::clear();
        stopped(&format!("at {at}"), &count, got.err());
        assert_eq!(raw_tree(&fx.path), before, "at {at}: nothing changed");
    }
    fx.reopen();
    let free = fx.vault.names_free(&fx.root(), &refs).unwrap();
    assert_eq!(free.len(), ENTRIES, "the same call answers every name");
    assert_eq!(
        free.iter().filter(|f| **f == Ok(false)).count(),
        10,
        "the ten taken names, and only those"
    );
}

/// What each held collection's free saw (C1R6-01): its point, whether a turn was held as it
/// was freed, and how many items it held then.
type Frees = Rc<RefCell<Vec<(&'static str, bool, usize)>>>;

/// Records each free at `points`, and revokes at the `at`-th hit of `stop`, as Lock Folder's
/// from another thread, when `at` is some.
fn watch_frees(
    vault: &Rc<Vault>,
    points: &'static [&'static str],
    stop: &'static str,
    at: Option<u32>,
) -> Frees {
    let frees: Frees = Rc::default();
    let (v, f) = (Rc::clone(vault), Rc::clone(&frees));
    let seen = Cell::new(0u32);
    seam::at_every_point(move |now| {
        if now == stop {
            seen.set(seen.get() + 1);
            if Some(seen.get()) == at {
                v.revoke();
            }
        }
        if let Some(point) = points.iter().find(|p| **p == now) {
            f.borrow_mut()
                .push((*point, v.turn_held(), seam::freed_items()));
        }
    });
    frees
}

/// Each of `want`'s collections was freed once, with no turn held, holding at least its
/// number of items: a lock or key wipe never waited for that free.
fn freed_after_turn(what: &str, frees: &Frees, want: &[(&str, usize)]) {
    let frees = frees.borrow();
    for (point, least) in want {
        let at: Vec<_> = frees.iter().filter(|(p, _, _)| p == point).collect();
        let [(_, held, items)] = at.as_slice() else {
            panic!("{what}: {point} freed once, not {} times", at.len());
        };
        assert!(!held, "{what}: {point} freed with no turn held");
        assert!(
            items >= least,
            "{what}: {point} held {items} items as it was freed, at least {least}"
        );
    }
}

/// `n` folder nodes made by hand in the folder with ID `id`, named `{tag}00000`, …: each
/// holds an ID of its own and no content folder, so the ID walk finds each and reads
/// nothing below it. Cheap enough for thousands.
fn fill_folder_nodes(fx: &Fx, id: &[u8], tag: &str, n: usize) {
    let folder = fx.path.join(dir_path(&ENC, &MAC, id));
    for i in 0..n {
        let node = folder.join(raw_name(&ENC, &MAC, id, &format!("{tag}{i:05}")));
        std::fs::create_dir(&node).unwrap();
        std::fs::write(node.join(crate::names::DIR_FILE), format!("{tag}-{i:05}")).unwrap();
    }
}

/// `n` demo files made by hand in the folder with ID `id`: f00000.txt, f00001.txt, …
fn fill_files(fx: &Fx, id: &[u8], n: usize) {
    let folder = fx.path.join(dir_path(&ENC, &MAC, id));
    let sealed = seal_plain(&ENC, b"demo");
    for i in 0..n {
        std::fs::write(
            folder.join(raw_name(&ENC, &MAC, id, &format!("f{i:05}.txt"))),
            &sealed,
        )
        .unwrap();
    }
}

/// FIL-05.6, FIL-05.14 (C1R5-01, C1R6-02): what the add's preflight batch collects under
/// its turn, as long as the user chose, is freed after its turn ends: the folded names (the
/// folder's 10, then each free chosen name of 5,000) and the answers. Stopped by a lock
/// inside the 100th chosen name's work, and run whole, each is freed with no turn held and
/// all its names still in it, so a key wipe never waits for its free. Red when the folded
/// names or the answers are declared after the turn.
#[test]
fn fil05_t06_t14_a_stopped_batch_is_freed_after_its_turn() {
    const CHOSEN: usize = 5_000;
    let fx = fx("batch-free");
    fill_top(&fx, 10);
    let chosen: Vec<String> = (0..CHOSEN).map(|i| format!("g{i:05}.txt")).collect();
    let refs: Vec<&str> = chosen.iter().map(String::as_str).collect();
    for stop in [true, false] {
        let vault = Rc::new(session(&fx));
        let top = vault.root_dir().unwrap();
        let frees = watch_frees(
            &vault,
            &["batch.seen", "batch.free"],
            "free.work",
            stop.then_some(AT),
        );
        let got = vault.names_free(&top, &refs).map(|f| f.len());
        seam::clear();
        let want = if stop { Err(Error::Locked) } else { Ok(CHOSEN) };
        assert_eq!(got, want, "stopped {stop}");
        let reached = if stop { AT as usize - 1 } else { CHOSEN };
        // The answers leave the holder as the call's answer when it runs whole.
        let answers = if stop { reached } else { 0 };
        freed_after_turn(
            &format!("stopped {stop}"),
            &frees,
            &[("batch.seen", 10 + reached), ("batch.free", answers)],
        );
    }
}

/// FIL-05.12, FIL-05.14, FIL-06.3 (C1R4-01, C1R5-02): a listing page reads its rows under
/// one turn and asks for the lock before each: a lock inside the 100th, 101st or 102nd
/// row's work of a 256-row page lets no other row start, the answer is MSG-FOLDER-LOCKED
/// and nothing changed. After a new unlock every item is there with its name and the same
/// page comes whole. Red when the check goes or is asked at only every 2nd or 3rd row.
#[test]
fn fil05_t12_t14_a_lock_stops_a_listing_page_at_the_next_entry() {
    let mut fx = fx("page-lock");
    fill_top(&fx, ENTRIES);
    let names = fx.names(&fx.root());
    let before = raw_tree(&fx.path);
    for at in REVOKES {
        let vault = Rc::new(session(&fx));
        let top = vault.root_dir().unwrap();
        let mut listing = vault.open_listing(&top).unwrap();
        let count = lock_in_work(&vault, "page.work", at);
        let got = listing.next_page(256);
        seam::clear();
        stopped(&format!("at {at}"), &count, got.err());
        assert_eq!(raw_tree(&fx.path), before, "at {at}: nothing changed");
    }
    fx.reopen();
    assert_eq!(fx.names(&fx.root()), names, "every item, same names");
    let mut again = fx.vault.open_listing(&fx.root()).unwrap();
    assert_eq!(
        again.next_page(256).unwrap().len(),
        256,
        "the same page, whole"
    );
}

/// FIL-05.14, FIL-06.13 (C1R4-01, C1R5-01, C1R5-02): the list of recovery records reads
/// the store's names, then each record, under one turn, and asks for the lock before each
/// name it reads and before each record: with 300 records, a lock inside the 100th, 101st
/// or 102nd name's read, or record's work, lets no other start, the answer is
/// MSG-FOLDER-LOCKED and the store is unchanged. After a new unlock every record is there
/// with its name. Red when either check goes or is asked at only every 2nd or 3rd entry.
#[test]
fn fil05_t14_fil06_t13_a_lock_stops_the_recovery_listing_at_the_next_record() {
    let mut fx = fx("records-lock");
    let root = fx.root();
    for i in 0..ENTRIES {
        fx.write(&root, &format!("r{i:03}.txt"), b"r");
    }
    let records = |v: &Vault| -> Result<Vec<(String, Option<String>)>, Error> {
        let mut all: Vec<_> = v
            .recovery_items()?
            .into_iter()
            .map(|i| (i.id, i.name.map(|n| n.expose().to_owned())))
            .collect();
        all.sort();
        Ok(all)
    };
    let before = records(&fx.vault).unwrap();
    assert_eq!(before.len(), ENTRIES, "one record a create");
    for point in ["store.work", "records.work"] {
        for at in REVOKES {
            let vault = Rc::new(session(&fx));
            let store = raw_tree(&fx.stores_path);
            let count = lock_in_work(&vault, point, at);
            let got = records(&vault);
            seam::clear();
            stopped(&format!("{point} at {at}"), &count, got.err());
            assert_eq!(
                raw_tree(&fx.stores_path),
                store,
                "{point} at {at}: nothing changed in the store"
            );
        }
    }
    fx.reopen();
    assert_eq!(records(&fx.vault), Ok(before), "every record, same names");
}

/// FIL-05.14, FIL-06.12 (C1R5-01, C1R5-02): the ID walk a tree delete makes first reads
/// folder after folder under one turn and asks for the lock before each folder's read, as
/// before each entry: with 300 empty folders (each holds nothing but its backup, so no
/// entry of theirs asks), a lock inside the 100th, 101st or 102nd folder's work lets no
/// other folder's read start, the answer is MSG-FOLDER-LOCKED and nothing changed. After a
/// new unlock the delete works. Red when the check goes or is asked at only every 2nd or
/// 3rd folder.
#[test]
fn fil05_t14_fil06_t12_a_lock_stops_the_id_walk_at_the_next_folder() {
    let mut fx = fx("walk-lock");
    let root = fx.root();
    for i in 0..ENTRIES {
        fx.vault.make_dir(&root, &format!("d{i:03}")).unwrap();
    }
    fx.vault.make_dir(&root, "gone").unwrap();
    let names = fx.names(&root);
    let before = raw_tree(&fx.path);
    for at in REVOKES {
        let vault = Rc::new(session(&fx));
        let top = vault.root_dir().unwrap();
        let node = vault.lookup(&top, "gone").unwrap().unwrap().node;
        let count = lock_in_work(&vault, "ids.folder", at);
        let got = vault.delete_tree(&node, &mut |_, _| true);
        seam::clear();
        stopped(&format!("at {at}"), &count, got.err());
        assert_eq!(raw_tree(&fx.path), before, "at {at}: nothing changed");
    }
    fx.reopen();
    assert_eq!(fx.names(&fx.root()), names, "every item, same names");
    let node = fx.vault.lookup(&fx.root(), "gone").unwrap().unwrap().node;
    assert_eq!(
        fx.vault.delete_tree(&node, &mut |_, _| true),
        Ok(()),
        "the delete works after unlock"
    );
}

/// C1R5-01: the store's checked read goes by the store's path, which must still name the
/// open store before and after it: a store moved away and another put at its path says
/// MSG-FOLDER-CHANGED, and the session never lists the other folder's names.
#[test]
fn fil05_t14_fil06_t13_a_store_swapped_under_its_path_says_changed() {
    let fx = fx("records-swap");
    let root = fx.root();
    fx.write(&root, "a.txt", b"a");
    let vault = session(&fx);
    assert_eq!(vault.recovery_items().map(|i| i.len()), Ok(1));
    let path = vault.recovery_path.clone();
    let aside = path.with_extension("aside");
    std::fs::rename(&path, &aside).unwrap();
    std::fs::create_dir(&path).unwrap();
    std::fs::create_dir(path.join("op-0000")).unwrap();
    assert_eq!(
        vault.recovery_items().err(),
        Some(Error::Changed),
        "another folder at the store's path"
    );
    std::fs::remove_dir(path.join("op-0000")).unwrap();
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(&aside, &path).unwrap();
    assert_eq!(
        vault.recovery_items().map(|i| i.len()),
        Ok(1),
        "the store back"
    );
}

/// FIL-05.14, FIL-06.13 (C1R6-04): the store's checked read checks again, after the read,
/// that its path still names the open store: a store moved away and another put at its
/// path between the read and that check says MSG-FOLDER-CHANGED; with the store back, the
/// list works. Red when the check after the read goes.
#[test]
fn fil05_t14_fil06_t13_a_store_swapped_after_its_read_says_changed() {
    let fx = fx("records-swap-after");
    let root = fx.root();
    fx.write(&root, "a.txt", b"a");
    let vault = session(&fx);
    let path = vault.recovery_path.clone();
    let aside = path.with_extension("aside");
    let swapped = Rc::new(Cell::new(false));
    let (p, a, s) = (path.clone(), aside.clone(), Rc::clone(&swapped));
    seam::at_every_point(move |now| {
        if now == "store.after_read" && !s.get() {
            std::fs::rename(&p, &a).unwrap();
            std::fs::create_dir(&p).unwrap();
            s.set(true);
        }
    });
    let got = vault.recovery_items().map(|i| i.len());
    seam::clear();
    assert!(swapped.get(), "swapped between the read and its check");
    assert_eq!(
        got,
        Err(Error::Changed),
        "another folder at the store's path"
    );
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(&aside, &path).unwrap();
    assert_eq!(
        vault.recovery_items().map(|i| i.len()),
        Ok(1),
        "the store back"
    );
}

/// FIL-05.14, FIL-06.12, FIL-06.7 (C1R6-01): what the ID walk collects under its turn, as
/// many as the vault has folders (the IDs found and the folders still to read), is freed
/// after its turn ends, so a lock or key wipe never waits for its free. Over 3,000 folder
/// nodes in the top folder and 3,000 in a folder that moves: a tree delete, a folder
/// delete and a folder move, each stopped by a lock inside the 100th folder's work and each
/// run whole, free the walk with no turn held and every ID found still in it. Red when a
/// call's walk is declared after its turn.
#[test]
fn fil05_t14_fil06_t12_the_id_walk_is_freed_after_its_turn() {
    const NODES: usize = 3_000;
    let fx = fx("walk-free");
    let root = fx.root();
    fill_folder_nodes(&fx, b"", "top", NODES);
    let mover = fx.vault.make_dir(&root, "mover").unwrap();
    fill_folder_nodes(&fx, mover.dir_id.as_deref().unwrap(), "low", NODES);
    for name in ["into", "gone-dir", "gone-tree"] {
        fx.vault.make_dir(&root, name).unwrap();
    }
    let before = raw_tree(&fx.path);
    let call = |v: &Vault, case: &str| -> Result<(), Error> {
        let top = v.root_dir()?;
        let at = |name: &str| v.lookup(&top, name).map(|e| e.expect("there").node);
        match case {
            "delete_tree" => v.delete_tree(&at("gone-tree")?, &mut |_, _| true),
            "delete_dir" => v.delete_dir(&at("gone-dir")?, &mut |_, _| true),
            _ => v.rename(&at("mover")?, &at("into")?, "mover").map(|_| ()),
        }
    };
    // From the top, both walks find every node; the move's finds those below it.
    let found = |case: &str| if case == "rename" { NODES } else { 2 * NODES };
    let cases = ["delete_tree", "delete_dir", "rename"];
    for case in cases {
        let vault = Rc::new(session(&fx));
        let points = &["walk.found", "walk.todo"];
        let frees = watch_frees(&vault, points, "ids.folder", Some(AT));
        let got = call(&vault, case);
        seam::clear();
        assert_eq!(got, Err(Error::Locked), "{case} stopped: MSG-FOLDER-LOCKED");
        assert_eq!(
            raw_tree(&fx.path),
            before,
            "{case} stopped: nothing changed"
        );
        // Stopped at the 100th folder, the walk had found every node of the first folder
        // it read and had most of them still to read.
        let least = NODES - AT as usize;
        freed_after_turn(
            &format!("{case} stopped"),
            &frees,
            &[("walk.found", NODES), ("walk.todo", least)],
        );
    }
    // FIL-06.7 (C2-02): the move's second walk, after its switch. A lock at its 100th folder
    // puts the move back, and its collections are freed after the turn too.
    const AGAIN: &[&str] = &["walk.again.found", "walk.again.todo"];
    const BOTH: &[&str] = &["walk.found", "walk.todo", AGAIN[0], AGAIN[1]];
    let vault = Rc::new(session(&fx));
    let first = u32::try_from(NODES).unwrap() + 1;
    let frees = watch_frees(&vault, AGAIN, "ids.folder", Some(first + AT));
    let got = call(&vault, "rename");
    seam::clear();
    assert_eq!(got, Err(Error::Locked), "the second walk stopped");
    assert_eq!(raw_tree(&fx.path), before, "the move is put back");
    let least = NODES - AT as usize;
    freed_after_turn(
        "the second walk stopped",
        &frees,
        &[(AGAIN[0], NODES), (AGAIN[1], least)],
    );
    for case in cases {
        let vault = Rc::new(session(&fx));
        let frees = watch_frees(&vault, BOTH, "ids.folder", None);
        let got = call(&vault, case);
        seam::clear();
        assert_eq!(got, Ok(()), "{case} whole");
        let mut want = vec![("walk.found", found(case)), ("walk.todo", 0)];
        if case == "rename" {
            want.extend([(AGAIN[0], NODES), (AGAIN[1], 0)]);
        }
        freed_after_turn(&format!("{case} whole"), &frees, &want);
    }
}

/// FIL-05.14, FIL-06.12 (C1R6-01): what a tree delete's survey collects under its turn, as
/// many as the subtree holds (the folders it entered, the items in removal order, and each
/// open folder's names still to look at, one level per depth), is freed after its turn
/// ends. A folder below the one that goes holds 2,000 files: stopped by a lock inside the
/// 100th item's look, each collection is freed with no turn held and still holding what it
/// had; run whole over a small tree, the same. The levels count the names they still hold
/// (C1R7-02): stopped, the deeper folder's level still holds the names not looked at. Red
/// when the tree delete's collections are declared after its turn, or a folder's names are
/// held by the survey's own frames again.
#[test]
fn fil05_t14_fil06_t12_the_survey_is_freed_after_its_turn() {
    const FILES: usize = 2_000;
    let fx = fx("survey-free");
    let root = fx.root();
    let gone = fx.vault.make_dir(&root, "gone").unwrap();
    let sub = fx.vault.make_dir(&gone, "sub").unwrap();
    fill_files(&fx, sub.dir_id.as_deref().unwrap(), FILES);
    let small = fx.vault.make_dir(&root, "small").unwrap();
    let below = fx.vault.make_dir(&small, "below").unwrap();
    fill_files(&fx, below.dir_id.as_deref().unwrap(), 20);
    let before = raw_tree(&fx.path);
    let points = &["tree.seen", "tree.order", "tree.levels", "walk.found"];
    let vault = Rc::new(session(&fx));
    let top = vault.root_dir().unwrap();
    let node = vault.lookup(&top, "gone").unwrap().unwrap().node;
    let frees = watch_frees(&vault, points, "survey.entry", Some(AT));
    let got = vault.delete_tree(&node, &mut |_, _| true);
    seam::clear();
    assert_eq!(got, Err(Error::Locked), "stopped: MSG-FOLDER-LOCKED");
    assert_eq!(raw_tree(&fx.path), before, "stopped: nothing changed");
    // At the 100th item: "sub" was the first, then 98 files were looked at and the 99th
    // is in hand; both folders' levels are open, and the deeper one still holds every name
    // not yet taken (C1R7-02).
    freed_after_turn(
        "stopped",
        &frees,
        &[
            ("tree.seen", 2),
            ("tree.order", AT as usize - 2),
            ("tree.levels", FILES - (AT as usize - 1)),
            ("walk.found", 1),
        ],
    );
    let vault = Rc::new(session(&fx));
    let top = vault.root_dir().unwrap();
    let node = vault.lookup(&top, "small").unwrap().unwrap().node;
    let frees = watch_frees(&vault, points, "survey.entry", None);
    let got = vault.delete_tree(&node, &mut |_, _| true);
    seam::clear();
    assert_eq!(got, Ok(()), "whole");
    // Whole: 20 files, "below" and "small" in removal order; every level closed.
    freed_after_turn(
        "whole",
        &frees,
        &[
            ("tree.seen", 2),
            ("tree.order", 22),
            ("tree.levels", 0),
            ("walk.found", 1),
        ],
    );
}

/// FIL-05.14, FIL-06.13 (C1R6-01): what the list of recovery records collects under its
/// turn, as many as the store holds (the store's names and the records), is freed after its
/// turn ends. Over 3,000 records: stopped by a lock inside the 100th name's read or the
/// 100th record's work, each is freed with no turn held and still holding what it had; run
/// whole, the names are, and the records leave as the answer only once the turn is over:
/// the answer is built once per listing, with no turn held and every record in it
/// (C1R7-02). Red when the names or the records are declared after the turn, when the
/// answer is built under the turn, or when the holder is emptied under it.
#[test]
fn fil05_t14_fil06_t13_the_recovery_listing_is_freed_after_its_turn() {
    const RECORDS: usize = 3_000;
    let _ = seam::take_answers();
    let fx = fx("records-free");
    let path = session(&fx).recovery_path.clone();
    // Records no journal proves: each is listed, unproven, at no cost of its own.
    for i in 0..RECORDS {
        std::fs::write(path.join(format!("op-{i:05}")), b"").unwrap();
    }
    let points = &["store.names", "records.items"];
    let reached = AT as usize - 1;
    for (stop, names, items) in [
        ("store.work", reached, 0),
        ("records.work", RECORDS, reached),
    ] {
        let vault = Rc::new(session(&fx));
        let frees = watch_frees(&vault, points, stop, Some(AT));
        let got = vault.recovery_items().map(|i| i.len());
        seam::clear();
        assert_eq!(got, Err(Error::Locked), "{stop}: MSG-FOLDER-LOCKED");
        freed_after_turn(
            stop,
            &frees,
            &[("store.names", names), ("records.items", items)],
        );
        assert_eq!(seam::take_answers(), vec![], "{stop}: no answer built");
    }
    let vault = Rc::new(session(&fx));
    let frees = watch_frees(&vault, points, "records.work", None);
    let got = vault.recovery_items().map(|i| i.len());
    seam::clear();
    assert_eq!(got, Ok(RECORDS), "whole: every record");
    freed_after_turn(
        "whole",
        &frees,
        &[("store.names", RECORDS), ("records.items", 0)],
    );
    assert_eq!(
        seam::take_answers(),
        vec![(false, RECORDS)],
        "whole: the answer built once, with no turn held, of every record"
    );
}

/// C1R7-04: the free seam's positive control. One holder with one item, dropped while
/// this thread holds a reading turn: the seam sees the turn held. Red when the seam's turn
/// check always says no turn.
#[test]
fn fil05_t14_c1r7_04_a_holder_dropped_under_a_turn_says_held() {
    let fx = fx("held-control");
    let vault = Rc::new(session(&fx));
    let frees = watch_frees(&vault, &["control.held"], "no stop", None);
    let turn = vault.reading().unwrap();
    crate::write::drop_one_held("control.held");
    drop(turn);
    seam::clear();
    assert_eq!(
        frees.borrow().as_slice(),
        &[("control.held", true, 1)],
        "freed once, under the turn, with its one item"
    );
}

/// C1R7-01: a test's hook may ask for the lock itself, as Checker 1's round 7 write-stop
/// probe does (it waits in a named point's hook until the lock check says no). The
/// check's own points, its lock point and `lock.seen`, come inside that hook and are not
/// handed to it again. Red when the seam hands them on: a second borrow of the hook,
/// which panics.
#[test]
fn fil05_t14_c1r7_01_a_hook_may_ask_for_the_lock() {
    let fx = fx("hook-asks");
    let vault = Rc::new(session(&fx));
    let said = Rc::new(Cell::new(None));
    let (handle, out) = (Rc::clone(&vault), Rc::clone(&said));
    seam::at_every_point(move |now| {
        if now == "write.chunk" && out.get().is_none() {
            handle.revoke();
            out.set(Some(handle.still_allowed()));
        }
    });
    let got = scan_call(&vault, "create").err();
    seam::clear();
    assert_eq!(
        said.get(),
        Some(Err(Error::Locked)),
        "named point: the hook's check"
    );
    assert_eq!(got, Some(Error::Locked), "named point: MSG-FOLDER-LOCKED");

    let vault = Rc::new(session(&fx));
    let said = Rc::new(Cell::new(None));
    let (handle, out) = (Rc::clone(&vault), Rc::clone(&said));
    seam::at_points(move |_, _| {
        if out.get().is_none() {
            handle.revoke();
            out.set(Some(handle.still_allowed()));
        }
        false
    });
    let got = scan_call(&vault, "create").err();
    seam::clear();
    assert_eq!(
        said.get(),
        Some(Err(Error::Locked)),
        "lock point: the hook's check"
    );
    assert_eq!(got, Some(Error::Locked), "lock point: MSG-FOLDER-LOCKED");
}

/// Checker 1's round 4 probe, run again (C1R4-01): how long `Vault::lock` waits when a
/// name scan of a folder of 9,990 items runs (`names_free`: the preflight and Keep Both;
/// `make_dir` and every create: the collision scan). Printed, not asserted.
#[test]
#[ignore = "probe: 9,990 items"]
fn probe_fil05_t14_lock_wait_during_a_name_scan() {
    use std::sync::Arc;
    use std::sync::mpsc::channel;
    use std::time::Instant;
    let fx = fx("probe-scan");
    let sealed = seal_plain(&ENC, b"demo");
    for i in 0..9_990u32 {
        std::fs::write(top_raw(&fx, &format!("f{i:05}.txt")), &sealed).unwrap();
    }
    for (what, write) in [("names_free", false), ("make_dir", true)] {
        let vault = Arc::new(session(&fx));
        let top = vault.root_dir().unwrap();
        let t = Instant::now();
        let alone = if write {
            vault.make_dir(&top, "alone folder").map(|_| 1usize)
        } else {
            vault.names_free(&top, &["new.txt"]).map(|f| f.len())
        };
        let alone_ms = t.elapsed().as_secs_f64() * 1000.0;
        let (tx, rx) = channel();
        let worker = {
            let v = Arc::clone(&vault);
            std::thread::spawn(move || {
                let top = v.root_dir().unwrap();
                tx.send(Instant::now()).unwrap();
                let t = Instant::now();
                let got = if write {
                    v.make_dir(&top, "new folder").map(|_| 1usize)
                } else {
                    v.names_free(&top, &["new.txt"]).map(|f| f.len())
                };
                (got, t.elapsed().as_secs_f64() * 1000.0)
            })
        };
        let started = rx.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let asked = Instant::now();
        vault.lock();
        let waited = asked.elapsed().as_secs_f64() * 1000.0;
        let (got, scan) = worker.join().unwrap();
        println!(
            "PROBE scan {what}: 9,990 items; alone {alone:?} in {alone_ms:.1} ms; lock asked {:.1} ms after the call began; the call {got:?} in {scan:.1} ms; lock() returned {waited:.1} ms after it was asked",
            asked.duration_since(started).as_secs_f64() * 1000.0
        );
    }
}

/// C1R5-01: the reads that take a folder's names only, with no key work per entry and no
/// check: one OS read each, of at most MAX_CHILDREN + 1 = 10,001 names (the read before a
/// scan) or MAX_CHILDREN + 2 = 10,002 (a listing's start, the ID walk's and a delete look's
/// folder, which read one past their limit). How long one read of each takes, in a folder
/// of 10,002 items, five times. Printed, not asserted.
#[test]
#[ignore = "probe: 10,002 items"]
fn probe_fil05_t14_a_names_only_read_of_10001_and_10002_names() {
    use crate::limits::MAX_CHILDREN;
    use larsal_platform::macos::{names_in, open_dir};
    use std::time::Instant;
    let fx = fx("probe-names");
    fill_top(&fx, MAX_CHILDREN + 2);
    let top = open_dir(&fx.path.join(dir_path(&ENC, &MAC, b""))).unwrap();
    for limit in [MAX_CHILDREN, MAX_CHILDREN + 1] {
        let mut ms: Vec<f64> = (0..5)
            .map(|_| {
                let t = Instant::now();
                let names = names_in(&top, limit).unwrap();
                assert_eq!(names.len(), limit + 1);
                t.elapsed().as_secs_f64() * 1000.0
            })
            .collect();
        ms.sort_by(f64::total_cmp);
        println!(
            "PROBE names only: a folder of 10,002 items; one read of {} names (limit {limit}), five reads: fastest {:.1} ms, median {:.1} ms, slowest {:.1} ms",
            limit + 1,
            ms[0],
            ms[2],
            ms[4]
        );
    }
}

/// Checker 1's round 5 probe c1r5_probe_lock_wait_during_a_big_preflight_batch, run again
/// (C1R5-01): a batch of `batch` chosen names into a folder of `existing` items; the lock
/// comes from the main thread 5 ms into `names_free`. Printed, not asserted: the call
/// alone, the call with the lock, and how long `Vault::lock` took.
#[test]
#[ignore = "probe: preflight batches of up to 50,000 names"]
fn probe_fil05_t06_t14_lock_wait_during_a_big_preflight_batch() {
    use std::sync::Arc;
    use std::sync::mpsc::channel;
    use std::time::{Duration, Instant};
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    for (existing, batch) in [
        (0usize, 1_000usize),
        (0, 10_000),
        (0, 50_000),
        (2_000, 10_000),
    ] {
        let fx = fx("probe-batch");
        let sealed = seal_plain(&ENC, b"demo");
        for i in 0..existing {
            std::fs::write(top_raw(&fx, &format!("f{i:05}.txt")), &sealed).unwrap();
        }
        let names: Arc<Vec<String>> = Arc::new(
            (0..batch)
                .map(|i| format!("chosen file {i:06}.txt"))
                .collect(),
        );
        let vault = Arc::new(session(&fx));
        let top = vault.root_dir().unwrap();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let t = Instant::now();
        let alone = vault.names_free(&top, &refs).map(|f| f.len());
        let alone_ms = ms(t.elapsed());
        drop(refs);
        let (tx, rx) = channel();
        let worker = {
            let (v, names) = (Arc::clone(&vault), Arc::clone(&names));
            std::thread::spawn(move || {
                let top = v.root_dir().unwrap();
                let refs: Vec<&str> = names.iter().map(String::as_str).collect();
                tx.send(()).unwrap();
                let t = Instant::now();
                let got = v.names_free(&top, &refs).map(|f| f.len());
                (got, ms(t.elapsed()))
            })
        };
        rx.recv().unwrap();
        std::thread::sleep(Duration::from_millis(5));
        let t = Instant::now();
        vault.lock();
        let waited = ms(t.elapsed());
        let (got, call_ms) = worker.join().unwrap();
        println!(
            "PROBE batch: {existing} items, {batch} chosen names; alone {alone:?} in {alone_ms:.1} ms; with a lock 5 ms in: the call {got:?} in {call_ms:.1} ms; lock() returned {waited:.2} ms after it was asked"
        );
    }
}

/// (name, plaintext) of every row of the top folder, sorted.
fn contents(fx: &Fx) -> Vec<(String, Vec<u8>)> {
    let root = fx.root();
    let mut out: Vec<_> = fx
        .rows(&root)
        .into_iter()
        .map(|r| {
            (
                r.name.as_ref().unwrap().expose().to_owned(),
                fx.read(&r.node),
            )
        })
        .collect();
    out.sort();
    out
}

/// A sealed demo version of `len` bytes whose digest is above (or below) `than`.
fn sealed_beside(len: usize, than: &str, above: bool) -> (Vec<u8>, Vec<u8>) {
    for seed in 10u8..=250 {
        let plain = demo_bytes(len, seed);
        let raw = seal_plain(&ENC, &plain);
        if (sha256_hex(&raw).as_str() > than) == above {
            return (plain, raw);
        }
    }
    panic!("no seed gives that order");
}

fn admit(v: &Vault, name: &str, raw: &[u8]) -> Result<Outcome, Error> {
    let top = v.root_dir().unwrap();
    v.admit_version(&top, name, &mut &raw[..], raw.len() as u64, &mut |_, _| {
        true
    })
    .map(|s| s.outcome)
}

/// Blocks hashed before the lock and after it. The lock comes at the `at`-th
/// "digest.block" once armed: by the point `arm`, or from the start when it is `None`.
struct Blocks {
    asked: Rc<Cell<bool>>,
    after: Rc<Cell<u32>>,
}

fn lock_at_block(vault: &Rc<Vault>, arm: Option<&'static str>, at: u32) -> Blocks {
    let blocks = Blocks {
        asked: Rc::new(Cell::new(false)),
        after: Rc::new(Cell::new(0)),
    };
    let (asked, after) = (Rc::clone(&blocks.asked), Rc::clone(&blocks.after));
    let (armed, seen) = (Cell::new(arm.is_none()), Cell::new(0u32));
    let handle = Rc::clone(vault);
    seam::at_every_point(move |now| {
        if Some(now) == arm {
            armed.set(true);
            return;
        }
        if now != "digest.block" || !armed.get() {
            return;
        }
        if asked.get() {
            after.set(after.get() + 1);
            return;
        }
        seen.set(seen.get() + 1);
        if seen.get() == at {
            handle.revoke();
            asked.set(true);
        }
    });
    blocks
}

/// FIL-05.14, FIL-06.10 (C1R4-03, Checker 1's P1): an admitted version the name already
/// holds is compared with its kept copy block by block, asking for the lock after each:
/// a lock at the comparison's first block says MSG-FOLDER-LOCKED, and the next unlock
/// shows both versions whole, nothing added. Red when the comparison asks no lock.
#[test]
fn fil05_t14_fil06_t10_a_lock_in_the_kept_copy_comparison_changes_nothing() {
    let small = seal_plain(&ENC, &demo_bytes(1000, 1));
    let (_, big) = sealed_beside(4 << 20, &sha256_hex(&small), true);
    let mut fx = fx("kept-lock");
    assert_eq!(admit(&fx.vault, "x.bin", &small), Ok(Outcome::Replaced));
    assert_eq!(admit(&fx.vault, "x.bin", &big), Ok(Outcome::KeptBoth));
    let before = contents(&fx);
    assert_eq!(before.len(), 2);
    let vault = Rc::new(session(&fx));
    // One block hashes the small version at the name; the second is the comparison's first.
    let blocks = lock_at_block(&vault, None, 2);
    let got = admit(&vault, "x.bin", &big);
    seam::clear();
    assert!(blocks.asked.get(), "the lock came during the comparison");
    assert_eq!(got, Err(Error::Locked), "the lock's answer");
    assert!(
        blocks.after.get() <= 1,
        "after the lock, at most the block in hand"
    );
    drop(vault);
    fx.reopen();
    assert_eq!(
        contents(&fx),
        before,
        "undone: no item lost or added, each whole"
    );
    assert!(fx.no_staging_left(), "nothing left in staging");
}

/// FIL-05.14, FIL-06.10 (C1R4-03, Checker 1's P2): when the name and its kept copy hold
/// the same bytes and a smaller version arrives, the name's object goes aside to be
/// compared. A lock at that comparison's first block says MSG-FOLDER-LOCKED and the
/// object goes back: the next unlock shows the name and its kept copy whole, the new
/// version not in. Red when the comparison asks no lock or leaves the object aside.
#[test]
fn fil05_t14_fil06_t10_a_lock_in_the_duplicate_check_puts_the_name_back() {
    let x_plain = demo_bytes(4 << 20, 2);
    let x = seal_plain(&ENC, &x_plain);
    let (_, y) = sealed_beside(1000, &sha256_hex(&x), false);
    let mut fx = fx("duplicate-lock");
    assert_eq!(admit(&fx.vault, "x.bin", &x), Ok(Outcome::Replaced));
    assert_eq!(admit(&fx.vault, "x.bin", &y), Ok(Outcome::KeptBoth));
    // Another device puts X back at the name: the name and its kept copy are the same bytes.
    std::fs::write(top_raw(&fx, "x.bin"), &x).unwrap();
    fx.reopen();
    let before = contents(&fx);
    assert_eq!(before.len(), 2);
    assert!(before.iter().all(|(_, b)| *b == x_plain));
    let vault = Rc::new(session(&fx));
    let blocks = lock_at_block(&vault, Some("admit.before_duplicate"), 1);
    let got = admit(&vault, "x.bin", &y);
    seam::clear();
    assert!(
        blocks.asked.get(),
        "the lock came during the duplicate check"
    );
    assert_eq!(got, Err(Error::Locked), "the lock's answer");
    assert!(
        blocks.after.get() <= 1,
        "after the lock, at most the block in hand"
    );
    drop(vault);
    fx.reopen();
    assert_eq!(
        contents(&fx),
        before,
        "undone: the name and its kept copy, whole"
    );
    assert!(fx.no_staging_left(), "nothing left in staging");
}

/// FIL-05.14, FIL-06.14 (C1R4-03, Checker 1's P4): a recovery discard checks the record's
/// copies block by block, asking for the lock after each: a lock at the first block says
/// MSG-FOLDER-LOCKED, not MSG-FOLDER-UNCERTAIN, and the record stays.
#[test]
fn fil05_t14_fil06_t14_a_lock_in_a_recovery_discard_says_locked_and_keeps_the_record() {
    let mut fx = fx("discard-lock");
    let root = fx.root();
    let node = fx.write(&root, "a.bin", &demo_bytes(3 << 20, 6));
    let base = fx.digest(&node);
    let edit = demo_bytes(2 << 20, 7);
    fx.vault
        .update_file(
            &node,
            &base,
            &mut &edit[..],
            edit.len() as u64,
            &mut |_, _| true,
        )
        .unwrap();
    let vault = Rc::new(session(&fx));
    let item = vault
        .recovery_items()
        .unwrap()
        .into_iter()
        .find(|i| i.base == Some(base))
        .unwrap();
    let blocks = lock_at_block(&vault, None, 1);
    let got = vault.recovery_discard(&item.id, item.base, item.new);
    seam::clear();
    assert!(blocks.asked.get(), "the lock came during the check");
    assert_eq!(got, Err(Error::Locked), "MSG-FOLDER-LOCKED, not UNCERTAIN");
    assert!(
        blocks.after.get() <= 1,
        "after the lock, at most the block in hand"
    );
    drop(vault);
    fx.reopen();
    assert!(
        fx.vault
            .recovery_items()
            .unwrap()
            .iter()
            .any(|i| i.id == item.id),
        "the record stays"
    );
}

/// FIL-05.14, FIL-06.12 (C1R4-03, Checker 1's P5): a delete hashes the file it set aside
/// block by block, asking for the lock after each: a lock at its first block says
/// MSG-FOLDER-LOCKED, the file goes back to its place and its record ends Aborted, not a
/// pending deletion.
#[test]
fn fil05_t14_fil06_t12_a_lock_in_the_aside_look_puts_the_file_back_and_aborts_the_record() {
    let body = demo_bytes(4 << 20, 8);
    let mut fx = fx("aside-lock");
    let root = fx.root();
    let node = fx.write(&root, "a.bin", &body);
    let base = fx.digest(&node);
    let before = contents(&fx);
    let vault = Rc::new(session(&fx));
    let top = vault.root_dir().unwrap();
    let node = vault.lookup(&top, "a.bin").unwrap().unwrap().node;
    let blocks = lock_at_block(&vault, Some("delete.after_aside"), 1);
    let got = vault.delete_file(&node, &base, &mut |_, _| true);
    seam::clear();
    assert!(blocks.asked.get(), "the lock came during the look");
    assert_eq!(got, Err(Error::Locked));
    assert!(
        blocks.after.get() <= 1,
        "after the lock, at most the block in hand"
    );
    drop(vault);
    fx.reopen();
    assert_eq!(contents(&fx), before, "the file is back, whole");
    let states: Vec<_> = fx
        .vault
        .recovery_items()
        .unwrap()
        .into_iter()
        .filter(|i| i.kind == Some(OpKind::Delete))
        .map(|i| i.state)
        .collect();
    assert_eq!(
        states,
        [Some(OpState::Aborted)],
        "stopped, not a pending deletion"
    );
    assert!(fx.no_staging_left());
}

/// A sink that counts the chunks it is given.
#[derive(Default)]
struct Counted {
    chunks: usize,
}

impl std::io::Write for Counted {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.chunks += 1;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// FIL-05.14, FIL-06.8 (C1R8-02): a release asks before it gives each chunk to its sink. A
/// revoke at the k-th check of the release (`write_to`) of a three-chunk file leaves k - 1
/// chunks given, for every k: none after the check that saw the revoke.
#[test]
fn fil05_t14_c1r8_02_no_chunk_after_its_check_saw_the_revoke() {
    let fx = fx("c1r8-02-k");
    let root = fx.root();
    fx.write(&root, "r.bin", &demo_bytes(2 * CHUNK + 1_000, 3));
    for k in 1..=3usize {
        let v = session(&fx);
        let node = v
            .lookup(&v.root_dir().unwrap(), "r.bin")
            .unwrap()
            .unwrap()
            .node;
        let proven = v
            .capture(&node, &mut |_, _| true)
            .unwrap()
            .validate(&mut |_, _| true)
            .unwrap();
        // Only the release's checks from here.
        let n = Rc::new(Cell::new(0usize));
        let c = Rc::clone(&n);
        seam::at_points(move |p, _| {
            if matches!(p, seam::Point::Gate(_)) {
                c.set(c.get() + 1);
                return c.get() == k;
            }
            false
        });
        let mut sink = Counted::default();
        let got = proven.write_to(&mut sink, &mut |_, _| true);
        seam::clear();
        assert_eq!(n.get(), k, "k = {k}: the checks asked");
        assert_eq!(got, Err(Error::Locked), "k = {k}: the answer");
        assert_eq!(sink.chunks, k - 1, "k = {k}: the chunks given");
    }
}

/// A sink that logs, at each call, the ticket its thread's last gate check took since the
/// last call (C1R8-02), and whether the test's revoke had been set.
struct Ticketed<'a> {
    tickets: Vec<Option<u64>>,
    after: usize,
    out: &'a std::sync::atomic::AtomicU64,
    revoked: &'a std::sync::atomic::AtomicBool,
}

impl std::io::Write for Ticketed<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use std::sync::atomic::Ordering::SeqCst;
        self.tickets.push(seam::ticket());
        if self.revoked.load(SeqCst) {
            self.after += 1;
        }
        self.out.fetch_add(buf.len() as u64, SeqCst);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// FIL-05.14, FIL-06.8, FIL-02.13 (C1R8-02): a revoke from another thread, as Lock All
/// makes it, once about 1 MiB of an 8 MiB release is out, 200 times. Each gate check takes
/// a ticket from one SeqCst counter before it reads the flag; the revoker loads the counter
/// as t right after its revoke. A sink call with no fresh ticket since the previous one, or
/// with a ticket of t or more, is a release that started without a check that could see
/// the revoke: there must be none. Printed: the releases after the revoke with a ticket
/// below t, the one chunk in hand (at most one per trial). The wait for the first MiB has
/// a 30 s deadline; no time is asserted.
#[test]
fn fil05_t14_c1r8_02_no_release_starts_after_the_revoke() {
    use std::sync::atomic::Ordering::SeqCst;
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::time::{Duration, Instant};
    const TRIALS: usize = 200;
    let fx = fx("c1r8-02-trials");
    let root = fx.root();
    fx.write(&root, "big.bin", &demo_bytes(8 << 20, 4));
    let (mut violations, mut after, mut stopped) = (Vec::new(), 0usize, 0usize);
    let start = Instant::now();
    for trial in 0..TRIALS {
        let v = session(&fx);
        let node = v
            .lookup(&v.root_dir().unwrap(), "big.bin")
            .unwrap()
            .unwrap()
            .node;
        let proven = v
            .capture(&node, &mut |_, _| true)
            .unwrap()
            .validate(&mut |_, _| true)
            .unwrap();
        // No ticket left from the validation's checks.
        let _ = seam::ticket();
        let (out, flag, t) = (AtomicU64::new(0), AtomicBool::new(false), AtomicU64::new(0));
        let (got, tickets, late) = std::thread::scope(|s| {
            s.spawn(|| {
                let deadline = Instant::now() + Duration::from_secs(30);
                while out.load(SeqCst) < 1 << 20 && Instant::now() < deadline {
                    std::thread::yield_now();
                }
                v.revoke();
                t.store(seam::tickets(), SeqCst);
                flag.store(true, SeqCst);
            });
            let mut sink = Ticketed {
                tickets: Vec::new(),
                after: 0,
                out: &out,
                revoked: &flag,
            };
            let got = proven.write_to(&mut sink, &mut |_, _| true);
            (got, sink.tickets, sink.after)
        });
        let t = t.load(SeqCst);
        for (i, ticket) in tickets.iter().enumerate() {
            if ticket.is_none_or(|n| n >= t) {
                // A release with no ticket had no check of its own; one at or after t was
                // checked after the revoke's store, so its check refused (SeqCst order).
                violations.push(format!(
                    "trial {trial}, release {i}: ticket {ticket:?}, t {t}"
                ));
            }
        }
        stopped += usize::from(got == Err(Error::Locked));
        after += late;
    }
    println!(
        "C1R8-02: {TRIALS} trials in {:.2} s (measured): {stopped} stopped by the revoke; {after} releases after the revoke with a ticket below t (the chunk in hand)",
        start.elapsed().as_secs_f64()
    );
    assert!(
        violations.is_empty(),
        "releases with no check that could see the revoke: {violations:#?}"
    );
    assert!(stopped > 0, "no trial was stopped by the revoke");
}

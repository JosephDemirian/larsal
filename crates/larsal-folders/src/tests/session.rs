//! FIL-04-T13, FIL-06-T08, T17: revocation, lock, cancel and busy, with no late effect.

use super::common::*;
use super::{fx, tree_but_new_firsts};
use crate::error::Error;
use crate::{Digest, Kept, Node, Phase, Vault, seam};
use std::fs;
use std::rc::Rc;
use std::sync::{Arc, Barrier};

/// FIL-06.8: after revoke, every way in says Locked, nothing changes on disk, and old
/// handles do not come back with a new session.
#[test]
fn fil06_t08_every_way_in_is_denied_after_revoke() {
    let mut fx = fx("revoked");
    let root = fx.root();
    let file = fx.write(&root, "file.txt", b"file");
    let dir = fx.vault.make_dir(&root, "dir").unwrap();
    let base = fx.digest(&file);
    let mut listing = fx.vault.open_listing(&root).unwrap();
    let items = fx.vault.recovery_items().unwrap();
    let id = items[0].id.clone();
    let before = raw_tree(&fx.path);
    let stored = fs::read(
        fx.path
            .join(dir_path(&ENC, &MAC, b""))
            .join(raw_name(&ENC, &MAC, b"", "file.txt")),
    )
    .unwrap();

    let snapshot = fx.vault.capture(&file, &mut |_, _| true).unwrap();
    let validated = fx
        .vault
        .capture(&file, &mut |_, _| true)
        .unwrap()
        .validate(&mut |_, _| true)
        .unwrap();

    fx.vault.revoke();
    let go = &mut |_: Phase, _: u64| true;
    let v = &fx.vault;
    let mut out = Vec::new();
    assert_eq!(v.root_dir().err(), Some(Error::Locked));
    assert_eq!(v.open_listing(&root).err(), Some(Error::Locked));
    assert_eq!(listing.next_page(10).err(), Some(Error::Locked));
    assert_eq!(v.lookup(&root, "file.txt").err(), Some(Error::Locked));
    assert_eq!(
        v.create_file(&root, "x", &mut &b"x"[..], 1, go).err(),
        Some(Error::Locked)
    );
    assert_eq!(
        v.update_file(&file, &base, &mut &b"x"[..], 1, go).err(),
        Some(Error::Locked)
    );
    assert_eq!(
        v.admit_version(&root, "x", &mut &stored[..], stored.len() as u64, go)
            .err(),
        Some(Error::Locked)
    );
    assert_eq!(v.make_dir(&root, "x").err(), Some(Error::Locked));
    assert_eq!(v.rename(&file, &root, "x").err(), Some(Error::Locked));
    assert_eq!(
        v.delete_file(&file, &base, &mut |_, _| true).err(),
        Some(Error::Locked)
    );
    assert_eq!(
        v.delete_dir(&dir, &mut |_, _| true).err(),
        Some(Error::Locked)
    );
    assert_eq!(
        v.delete_tree(&dir, &mut |_, _| true).err(),
        Some(Error::Locked)
    );
    assert_eq!(v.capture(&file, go).err(), Some(Error::Locked));
    assert_eq!(
        v.capture_recovery(&id, Kept::New, go).err(),
        Some(Error::Locked)
    );
    assert_eq!(v.read_to(&file, &mut out, go).err(), Some(Error::Locked));
    assert_eq!(v.recovery_items().err(), Some(Error::Locked));
    assert_eq!(
        v.recovery_discard(&id, None, None).err(),
        Some(Error::Locked)
    );
    assert_eq!(v.budget_report().err(), Some(Error::Locked));
    // What was already in custody cannot release anything.
    assert_eq!(snapshot.validate(go).err(), Some(Error::Locked));
    assert_eq!(validated.write_to(&mut out, go).err(), Some(Error::Locked));
    assert!(out.is_empty());
    assert_eq!(raw_tree(&fx.path), before);

    // A lock wipes; a new session does not take an old handle.
    fx.vault.lock();
    assert!(fx.vault.keys_are_gone(), "the keys are gone");
    fx.reopen();
    let mut out = Vec::new();
    assert_eq!(
        fx.vault.read_to(&file, &mut out, &mut |_, _| true).err(),
        Some(Error::Locked)
    );
    assert_eq!(fx.vault.open_listing(&dir).err(), Some(Error::Locked));
    assert_eq!(
        fx.vault
            .rename(&file, &fx.vault.root_dir().unwrap(), "x")
            .err(),
        Some(Error::Locked)
    );
    assert!(out.is_empty());
}

/// FIL-06.8: revoke during a chunk: the next boundary stops, no later plaintext goes out,
/// and a write stopped this way leaves nothing behind.
#[test]
fn fil06_t08_revoke_during_a_chunk_stops_at_the_next_boundary() {
    let fx = fx("mid-chunk");
    let root = fx.root();
    let plain = demo_bytes(CHUNK * 30, 2);
    let node = fx.write(&root, "big.bin", &plain);
    let name = raw_name(&ENC, &MAC, b"", "big.bin");
    let raw = fx.path.join(dir_path(&ENC, &MAC, b"")).join(name);
    let before = fs::read(&raw).unwrap();

    // During the second pass: only what was released before the revoke, in order.
    let mut out = Vec::new();
    let got = {
        let v = &fx.vault;
        v.read_to(&node, &mut out, &mut |p, done| {
            if p == Phase::Write && done >= CHUNK as u64 * 2 {
                v.revoke();
            }
            true
        })
    };
    assert_eq!(got.err(), Some(Error::Locked));
    assert!(out.len() < plain.len());
    assert_eq!(out, plain[..out.len()], "a true prefix, nothing after");
    assert_eq!(
        fx.vault
            .read_to(&node, &mut Vec::new(), &mut |_, _| true)
            .err(),
        Some(Error::Locked)
    );
    assert_eq!(fs::read(&raw).unwrap(), before);
}

#[test]
fn fil06_t08_revoke_during_validate_releases_nothing() {
    let fx = fx("mid-validate");
    let root = fx.root();
    let node = fx.write(&root, "big.bin", &demo_bytes(CHUNK * 30, 2));
    let mut out = Vec::new();
    let v = &fx.vault;
    let got = v.read_to(&node, &mut out, &mut |p, _| {
        if p == Phase::Validate {
            v.revoke();
        }
        true
    });
    assert_eq!(got.err(), Some(Error::Locked));
    assert!(out.is_empty());
}

#[test]
fn fil06_t08_revoke_during_encrypt_leaves_the_old_version() {
    let fx = fx("mid-write");
    let root = fx.root();
    let node = fx.write(&root, "file.bin", b"old version");
    let base = fx.digest(&node);
    let before = raw_tree(&fx.path);
    let plain = demo_bytes(CHUNK * 30, 2);
    let v = &fx.vault;
    let got = v.update_file(
        &node,
        &base,
        &mut &plain[..],
        plain.len() as u64,
        &mut |p, _| {
            if p == Phase::Encrypt {
                v.revoke();
            }
            true
        },
    );
    assert_eq!(got.err(), Some(Error::Locked));
    assert_eq!(raw_tree(&fx.path), before, "no new object, no staging");
}

/// FIL-06.8: no change takes effect after a revoke, whichever step the revoke falls before.
/// A short file has one chunk, so the last gate is the only gate: the revoke that comes with
/// it still publishes nothing, and an old version stays.
#[test]
fn fil06_t08_no_change_is_published_after_a_revoke() {
    type Work = fn(&Vault, &Node, &Node, &Node, &Digest) -> Result<(), Error>;
    const WORK: [(&str, Work); 6] = [
        ("create.after_stage", |v, r, _, _, _| {
            v.create_file(r, "new.bin", &mut &b"n"[..], 1, &mut |_, _| true)
                .map(|_| ())
        }),
        ("update.before_swap", |v, _, f, _, b| {
            v.update_file(f, b, &mut &b"edit"[..], 4, &mut |_, _| true)
                .map(|_| ())
        }),
        ("delete.after_base", |v, _, f, _, b| {
            v.delete_file(f, b, &mut |_, _| true)
        }),
        ("rmdir.before_aside", |v, _, _, d, _| {
            v.delete_dir(d, &mut |_, _| true)
        }),
        ("rename.before_switch", |v, r, f, _, _| {
            v.rename(f, r, "moved.bin").map(|_| ())
        }),
        ("mkdir.after_content", |v, r, _, _, _| {
            v.make_dir(r, "made").map(|_| ())
        }),
    ];
    for (point, work) in WORK {
        let fx = fx("after-revoke");
        let root = fx.root();
        let file = fx.write(&root, "file.bin", b"old version");
        fx.vault.make_dir(&root, "empty").unwrap();
        let base = fx.digest(&file);
        let before = raw_tree(&fx.path);
        let vault = Rc::new(session(&fx));
        let (root, file, empty) = (
            vault.root_dir().unwrap(),
            fx_node(&vault, "file.bin"),
            fx_node(&vault, "empty"),
        );
        let handle = Rc::clone(&vault);
        seam::at_every_point(move |at| {
            if at == point {
                handle.revoke();
            }
        });
        let got = work(&vault, &root, &file, &empty, &base);
        seam::clear();
        assert_eq!(got.err(), Some(Error::Locked), "{point}");
        // F-1264: a new folder's own first-level folder stays, empty (FIL-04.9).
        assert_eq!(
            tree_but_new_firsts(raw_tree(&fx.path), &before, "d/"),
            before,
            "{point}: the folder is as it was"
        );
    }

    // With the last gate of a one-chunk file: nothing published, nothing left to review.
    let fx = fx("after-revoke-last");
    let root = fx.root();
    let file = fx.write(&root, "file.bin", b"old version");
    let base = fx.digest(&file);
    let before = raw_tree(&fx.path);
    let vault = session(&fx);
    let root = vault.root_dir().unwrap();
    let mut control = |p, _| {
        if p == Phase::Encrypt {
            vault.revoke();
        }
        true
    };
    let got = vault.create_file(&root, "new.bin", &mut &b"n"[..], 1, &mut control);
    assert_eq!(got.err(), Some(Error::Locked));
    assert_eq!(raw_tree(&fx.path), before);
    let vault = session(&fx);
    let file = fx_node(&vault, "file.bin");
    let mut control = |p, _| {
        if p == Phase::Encrypt {
            vault.revoke();
        }
        true
    };
    let got = vault.update_file(&file, &base, &mut &b"edit"[..], 4, &mut control);
    assert_eq!(got.err(), Some(Error::Locked));
    assert_eq!(raw_tree(&fx.path), before);
}

fn session(fx: &super::Fx) -> Vault {
    Vault::unlock(&fx.path, &secret(PASSWORD), &fx.stores, &mut |_, _| true).unwrap()
}

fn fx_node(vault: &Vault, name: &str) -> Node {
    let root = vault.root_dir().unwrap();
    vault.lookup(&root, name).unwrap().unwrap().node
}

/// FIL-06.8: lock takes the right at once and waits for what is running: a lock from
/// another thread during a pass returns only when the pass has stopped, and then the keys
/// are gone, so nothing can come late.
#[test]
fn fil04_t13_lock_during_a_pass_waits_and_then_nothing_comes_late() {
    let fx = fx("lock-during");
    let root = fx.root();
    let plain = demo_bytes(CHUNK * 60, 3);
    let node = fx.write(&root, "big.bin", &plain);
    let barrier = Arc::new(Barrier::new(2));
    let mut out = Vec::new();
    let vault = &fx.vault;
    let released = std::thread::scope(|s| {
        let reach = barrier.clone();
        let locker = s.spawn(move || {
            reach.wait();
            vault.lock();
            assert!(vault.keys_are_gone());
        });
        let mut hit = false;
        let got = vault.read_to(&node, &mut out, &mut |p, _| {
            if p == Phase::Write && !hit {
                hit = true;
                barrier.wait();
                // Give the locker time to be waiting on this pass.
                std::thread::sleep(std::time::Duration::from_millis(30));
            }
            true
        });
        locker.join().unwrap();
        got
    });
    assert_eq!(released.err(), Some(Error::Locked));
    assert!(out.len() < plain.len(), "stopped");
    assert_eq!(out, plain[..out.len()]);
    assert_eq!(
        vault
            .read_to(&node, &mut Vec::new(), &mut |_, _| true)
            .err(),
        Some(Error::Locked)
    );
}

/// FIL-06.1, FIL-06.8: one content or change operation at a time, and a second is told so
/// and has no effect. Cancel is a stop at a safe point with nothing kept.
#[test]
fn fil06_t08_one_operation_at_a_time_and_cancel_stops_it() {
    let fx = fx("busy");
    let root = fx.root();
    let plain = demo_bytes(CHUNK * 10, 4);
    let node = fx.write(&root, "file.bin", &plain);
    let before = raw_tree(&fx.path);
    let v = &fx.vault;
    let mut seen_busy = 0;
    let mut out = Vec::new();
    let got = v.read_to(&node, &mut out, &mut |p, _| {
        if p == Phase::Validate && seen_busy == 0 {
            seen_busy += 1;
            assert_eq!(
                v.create_file(&root, "x", &mut &b"x"[..], 1, &mut |_, _| true)
                    .err(),
                Some(Error::Busy)
            );
            assert_eq!(v.make_dir(&root, "x").err(), Some(Error::Busy));
            assert_eq!(
                v.read_to(&node, &mut Vec::new(), &mut |_, _| true).err(),
                Some(Error::Busy)
            );
        }
        true
    });
    assert_eq!(got, Ok(plain.len() as u64));
    assert_eq!(out, plain);
    assert_eq!(seen_busy, 1);
    assert_eq!(raw_tree(&fx.path), before);

    // A cancel in each phase says cancelled, with no plaintext after it and no change.
    for phase in [Phase::Capture, Phase::Validate, Phase::Write] {
        let mut out = Vec::new();
        let got = v.read_to(&node, &mut out, &mut |p, _| p != phase);
        assert_eq!(got.err(), Some(Error::Cancelled), "{phase:?}");
        if phase != Phase::Write {
            assert!(out.is_empty());
        }
    }
    assert_eq!(
        fs::read_dir(fx.stores_path.join("scratch"))
            .unwrap()
            .count(),
        0
    );
    // A failed sink stops, and it is an I/O error, not a cancel.
    struct Full;
    impl std::io::Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    assert_eq!(
        v.read_to(&node, &mut Full, &mut |_, _| true).err(),
        Some(Error::Space)
    );
}

/// FIL-06.17, the local part: a cancel reaches a pass from the first chunk, and a reader's
/// progress never waits behind any lock of the pass.
#[test]
fn fil06_t17_progress_and_cancel_come_at_chunk_boundaries() {
    let fx = fx("progress");
    let root = fx.root();
    let plain = demo_bytes(CHUNK * 9 + 1, 5);
    let node = fx.write(&root, "file.bin", &plain);
    let mut seen: Vec<(Phase, u64)> = Vec::new();
    let mut out = Vec::new();
    fx.vault
        .read_to(&node, &mut out, &mut |p, n| {
            seen.push((p, n));
            true
        })
        .unwrap();
    for phase in [Phase::Validate, Phase::Write] {
        let of: Vec<u64> = seen
            .iter()
            .filter(|(p, _)| *p == phase)
            .map(|(_, n)| *n)
            .collect();
        assert_eq!(of.len(), 10, "{phase:?}: one call per chunk");
        assert!(of.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(*of.last().unwrap(), plain.len() as u64);
    }
    // Cancel at the first call: nothing further was asked for.
    let mut calls = 0;
    let got = fx.vault.read_to(&node, &mut Vec::new(), &mut |_, _| {
        calls += 1;
        false
    });
    assert_eq!(got.err(), Some(Error::Cancelled));
    assert_eq!(calls, 1);
}

/// FIL-05.7, FIL-06.15, FIL-05-T07: an opened file gives exact bytes at any offset, first,
/// across a chunk boundary, last, and none past its end, only after the whole file was
/// proven; one call gives at most one page. A lock ends it: the same opened file gives
/// nothing to this session or to a new one, and a file with one changed byte never opens.
#[test]
fn fil05_t07_an_opened_file_gives_exact_ranges_until_lock() {
    let mut fx = fx("ranges");
    let root = fx.root();
    // Longer than one page, so the page bound is reached.
    let plain = demo_bytes(crate::MAX_RANGE + CHUNK * 2 + 100, 9);
    let node = fx.write(&root, "big.bin", &plain);
    let opened = fx
        .vault
        .capture(&node, &mut |_, _| true)
        .unwrap()
        .validate(&mut |_, _| true)
        .unwrap()
        .keep_open();
    assert_eq!(opened.plain_len(), plain.len() as u64);
    let size = plain.len() as u64;
    for (offset, len) in [
        (0u64, 16usize),
        (CHUNK as u64 - 5, 10),
        (CHUNK as u64 * 2, CHUNK + 50),
        (size - 7, 7),
        (size - 3, 64),
        (0, plain.len()),
    ] {
        let got = fx.vault.read_range(&opened, offset, len).unwrap();
        let start = offset as usize;
        let end = (start + len.min(crate::MAX_RANGE)).min(plain.len());
        assert_eq!(got.expose(), &plain[start..end], "{offset} {len}");
    }
    assert!(
        fx.vault
            .read_range(&opened, size, 10)
            .unwrap()
            .expose()
            .is_empty()
    );
    assert!(
        fx.vault
            .read_range(&opened, u64::MAX, 10)
            .unwrap()
            .expose()
            .is_empty()
    );
    let page = fx.vault.read_range(&opened, 0, usize::MAX).unwrap();
    assert_eq!(
        page.expose(),
        &plain[..crate::MAX_RANGE],
        "one call gives one page"
    );

    fx.reopen();
    assert_eq!(
        fx.vault.read_range(&opened, 0, 16).err(),
        Some(Error::Locked),
        "another session's file gives nothing"
    );
    let node = fx.find(&fx.root(), "big.bin").node;
    let again = fx
        .vault
        .capture(&node, &mut |_, _| true)
        .unwrap()
        .validate(&mut |_, _| true)
        .unwrap()
        .keep_open();
    fx.vault.lock();
    assert_eq!(
        fx.vault.read_range(&again, 0, 16).err(),
        Some(Error::Locked)
    );

    // One changed byte in the last chunk: the file never opens, so no range exists.
    let mut fx = super::fx("ranges-bad");
    let root = fx.root();
    fx.write(&root, "bad.bin", &plain);
    let raw = fx
        .path
        .join(dir_path(&ENC, &MAC, b""))
        .join(raw_name(&ENC, &MAC, b"", "bad.bin"));
    let mut bytes = fs::read(&raw).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(&raw, bytes).unwrap();
    fx.reopen();
    let node = fx.find(&fx.root(), "bad.bin").node;
    let got = fx
        .vault
        .capture(&node, &mut |_, _| true)
        .unwrap()
        .validate(&mut |_, _| true);
    assert_eq!(got.err(), Some(Error::Open));
}

/// FIL-05.12, FIL-06.12 (C1R2-02): a tree delete's look asks for the lock before each
/// item and after each block it hashes, so a lock waits at most for the block in hand.
/// Counted, not timed: once the lock is asked (a revoke at a named point), no other item
/// is looked at and no other block is hashed, and nothing changes. Red when either check
/// goes.
#[test]
fn fil05_t12_a_lock_stops_a_tree_delete_look_at_the_next_block() {
    use std::cell::Cell;
    // (the point the lock comes at, at its n-th pass)
    for (point, at) in [("survey.block", 1), ("survey.entry", 2)] {
        let fx = fx("look-lock");
        let root = fx.root();
        let tree = fx.vault.make_dir(&root, "tree").unwrap();
        for name in ["a.bin", "b.bin"] {
            fx.write(&tree, name, &demo_bytes(4 << 20, 5));
        }
        let before = raw_tree(&fx.path);
        let vault = Rc::new(session(&fx));
        let tree = fx_node(&vault, "tree");
        let handle = Rc::clone(&vault);
        let passes = Rc::new(Cell::new(0u32));
        let (blocks, entries) = (Rc::new(Cell::new(0u32)), Rc::new(Cell::new(0u32)));
        let asked = Rc::new(Cell::new(false));
        let (p, b, e, l) = (
            Rc::clone(&passes),
            Rc::clone(&blocks),
            Rc::clone(&entries),
            Rc::clone(&asked),
        );
        seam::at_every_point(move |now| {
            if l.get() {
                match now {
                    "survey.block" => b.set(b.get() + 1),
                    "survey.entry" => e.set(e.get() + 1),
                    _ => {}
                }
            } else if now == point {
                p.set(p.get() + 1);
                if p.get() == at {
                    handle.revoke();
                    l.set(true);
                }
            }
        });
        let got = vault.delete_tree(&tree, &mut |_, _| true);
        seam::clear();
        assert!(asked.get(), "{point}: the lock came during the look");
        assert_eq!(got.err(), Some(Error::Locked), "{point}");
        assert_eq!(
            (blocks.get(), entries.get()),
            (0, 0),
            "{point}: after the lock, no block hashed and no item looked at"
        );
        assert_eq!(raw_tree(&fx.path), before, "{point}: nothing changed");
    }
}

/// FIL-05.14, FIL-06.6, FIL-06.12 (C1R3-01): a whole-file hash after a change asks for
/// the lock after each block it reads: the look at the file a delete set aside, the look
/// at what came out of a save's swap, and the look at the current version before an edit
/// is kept beside it. Counted, not timed: a revoke right before the hash lets at most the
/// block in hand be hashed. Then the next unlock shows each change undone and its record
/// Aborted, and no item is lost: each change commits at its Done record, and a stop
/// before it puts back every change, the swap included (C1R8-01). Red when the check goes.
#[test]
fn fil05_t14_a_lock_stops_a_whole_file_hash_at_the_next_block() {
    use std::cell::Cell;
    let body = demo_bytes(4 << 20, 6);
    let edit = demo_bytes(3 << 20, 7);
    // (the change, the point right before its hash)
    for (case, point) in [
        ("delete", "delete.after_aside"),
        ("swap", "update.after_swap"),
        ("admit", "update.before_swap"),
    ] {
        let mut fx = fx("hash-lock");
        let root = fx.root();
        let node = fx.write(&root, "a.bin", &body);
        let other = fx.write(&root, "other.bin", b"another version");
        // An edit that started from another version is kept beside the current one.
        let base = if case == "admit" {
            fx.digest(&other)
        } else {
            fx.digest(&node)
        };
        let vault = Rc::new(session(&fx));
        let node = fx_node(&vault, "a.bin");
        let handle = Rc::clone(&vault);
        let (blocks, asked) = (Rc::new(Cell::new(0u32)), Rc::new(Cell::new(false)));
        let (b, l) = (Rc::clone(&blocks), Rc::clone(&asked));
        seam::at_every_point(move |now| {
            if l.get() {
                if now == "digest.block" {
                    b.set(b.get() + 1);
                }
            } else if now == point {
                handle.revoke();
                l.set(true);
            }
        });
        let got = match case {
            "delete" => vault.delete_file(&node, &base, &mut |_, _| true),
            _ => vault
                .update_file(
                    &node,
                    &base,
                    &mut &edit[..],
                    edit.len() as u64,
                    &mut |_, _| true,
                )
                .map(|_| ()),
        };
        seam::clear();
        assert!(asked.get(), "{case}: the lock came right before the hash");
        assert_eq!(got.err(), Some(Error::Locked), "{case}");
        assert_eq!(
            Error::Locked.to_string(),
            "This encrypted folder is locked. Unlock it to see its files.",
            "MSG-FOLDER-LOCKED in the card's words"
        );
        assert!(
            blocks.get() <= 1,
            "{case}: after the lock, at most the block in hand ({} hashed)",
            blocks.get()
        );
        drop(vault);
        fx.reopen();
        let root = fx.root();
        let names: Vec<_> = fx.names(&root).into_iter().map(|(n, _)| n).collect();
        assert_eq!(
            names,
            ["a.bin", "other.bin"],
            "{case}: no item lost, none added"
        );
        let now = fx.read(&fx.find(&root, "a.bin").node);
        // C1R8-01: the delete, the swap and the kept edit are each undone by the stop, and
        // the next unlock finishes none of them.
        assert!(now == body, "{case}: undone, whole");
        let stopped: Vec<_> = fx
            .vault
            .recovery_items()
            .unwrap()
            .into_iter()
            .filter(|i| i.kind != Some(crate::OpKind::Create))
            .collect();
        assert!(
            stopped.len() == 1 && stopped[0].state == Some(crate::OpState::Aborted),
            "{case}: its one record Aborted: {stopped:?}"
        );
        assert!(fx.no_staging_left(), "{case}: nothing is left in staging");
    }
}

/// FIL-06.7, FIL-06.12 (C1R3-01): the walk a folder move to another parent, an empty
/// folder's delete and a tree delete make before any change asks for the lock at each
/// entry: once a revoke comes at its second entry, no other entry is looked at, the answer
/// is MSG-FOLDER-LOCKED and nothing changed. Red when the check goes.
#[test]
fn fil06_t07_t12_a_lock_stops_the_id_walk_at_the_next_entry() {
    use std::cell::Cell;
    for case in ["move", "delete_dir", "delete_tree"] {
        let fx = fx("walk-lock");
        let root = fx.root();
        let a = fx.vault.make_dir(&root, "a").unwrap();
        fx.vault.make_dir(&root, "b").unwrap();
        for name in ["x.txt", "y.txt", "z.txt"] {
            fx.write(&root, name, b"x");
            if case != "delete_dir" {
                fx.write(&a, name, b"y");
            }
        }
        let before = raw_tree(&fx.path);
        let vault = Rc::new(session(&fx));
        let (a, b) = (fx_node(&vault, "a"), fx_node(&vault, "b"));
        let handle = Rc::clone(&vault);
        let (seen, after, asked) = (
            Rc::new(Cell::new(0u32)),
            Rc::new(Cell::new(0u32)),
            Rc::new(Cell::new(false)),
        );
        let (s, n, l) = (Rc::clone(&seen), Rc::clone(&after), Rc::clone(&asked));
        seam::at_every_point(move |now| {
            if now != "ids.entry" {
                return;
            }
            if l.get() {
                n.set(n.get() + 1);
            } else {
                s.set(s.get() + 1);
                if s.get() == 2 {
                    handle.revoke();
                    l.set(true);
                }
            }
        });
        let got = match case {
            "move" => vault.rename(&a, &b, "a").map(|_| ()),
            "delete_dir" => vault.delete_dir(&a, &mut |_, _| true),
            _ => vault.delete_tree(&a, &mut |_, _| true),
        };
        seam::clear();
        assert!(asked.get(), "{case}: the lock came during the walk");
        assert_eq!(got.err(), Some(Error::Locked), "{case}");
        assert_eq!(after.get(), 0, "{case}: after the lock, no entry looked at");
        assert_eq!(raw_tree(&fx.path), before, "{case}: nothing changed");
    }
}

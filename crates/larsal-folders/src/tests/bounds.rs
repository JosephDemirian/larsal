//! C2-01, C2-09, C2-10, C2-11 (E23-S6 round 2): storage decides how long an object is, and
//! can let it grow while it is read. So no read of this crate ends only at a file's end; a
//! resume reads no object whose length is not its record's; a lock or a Cancel ends each
//! long read at the next block; and a folder delete looks for room before it reads a file.
//! Each is proven by the blocks read, never by a time alone. An object of 8 GiB here is
//! sparse and costs no disk. Demo data only.

use super::common::{ENC, MAC, PASSWORD, demo_bytes, raw_tree, seal_plain, secret};
use super::custody::stagings;
use super::held::{go, long_name, top_node};
use super::{Fx, fx};
use crate::keys::MasterKeys;
use crate::recovery::{Journal, Record, read_journal};
use crate::seam::{self, Point};
use crate::store::Fwd;
use crate::{Error, OpKind, OpState, Phase, Vault};
use larsal_crypto::secret::SecretBytes;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

const BLOCK: u64 = 1 << 20;
/// What storage claims an object holds.
const CLAIM: u64 = 8 << 30;
/// A bound against a hang; what each call below reads takes milliseconds.
const SOON: Duration = Duration::from_secs(3);
/// Where a growing object stops growing, so that a run whose bound is undone ends too.
const ENOUGH: u64 = 400;

/// Counts the blocks this thread hashes or compares from now on. `grows`, when there is one,
/// gets a block longer at each, as storage can let it: a read to its end has no end.
fn blocks(grows: Option<File>) -> Rc<Cell<u64>> {
    let seen = Rc::new(Cell::new(0));
    let n = Rc::clone(&seen);
    seam::at_every_point(move |point| {
        if matches!(point, "digest.block" | "survey.block") {
            n.set(n.get() + 1);
            if let Some(file) = grows.as_ref().filter(|_| n.get() < ENOUGH) {
                let len = file.metadata().unwrap().len();
                file.set_len(len + BLOCK).unwrap();
            }
        }
    });
    seen
}

fn writable(path: &Path) -> File {
    File::options().read(true).write(true).open(path).unwrap()
}

/// Every path in the folder; no file is read.
fn all_names(fx: &Fx) -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap().flatten() {
            out.push(entry.path());
            if entry.file_type().unwrap().is_dir() {
                walk(&entry.path(), out);
            }
        }
    }
    let mut out = Vec::new();
    walk(&fx.path, &mut out);
    out.sort();
    out
}

/// The one stored object of a shortened name in the folder.
fn shortened(fx: &Fx) -> PathBuf {
    let mut found = all_names(fx);
    found.retain(|p| p.ends_with("contents.c9r"));
    assert_eq!(found.len(), 1, "one shortened file");
    found.remove(0)
}

fn recovery(fx: &Fx) -> BTreeMap<String, String> {
    raw_tree(&fx.stores_path.join("recovery"))
}

/// The kinds of change whose resume reads an object of the user's folder.
const KINDS: [OpKind; 5] = [
    OpKind::Create,
    OpKind::Update,
    OpKind::Admit,
    OpKind::Delete,
    OpKind::Rename,
];

/// A folder in which a crash cut a change of `kind` after its step, its session ended, with
/// the object its resume reads: at the name, at the shortened name a move gave it, or aside in
/// staging for a delete. `len` is the plaintext's length.
fn cut(kind: OpKind, len: usize) -> (Fx, File) {
    let fx = fx("bounds-cut");
    let root = fx.root();
    let (old, new) = (demo_bytes(len, 3), demo_bytes(len, 90));
    let sealed = seal_plain(&ENC, &demo_bytes(len / 2, 7));
    let held = (kind != OpKind::Create).then(|| fx.write(&root, "o.bin", &old));
    let base = held.as_ref().map(|node| fx.digest(node));
    let node = || held.as_ref().unwrap();
    let vault = &fx.vault;
    seam::crash_at(match kind {
        OpKind::Create => "create.after_publish",
        OpKind::Update => "update.after_swap",
        OpKind::Admit => "admit.after_stage",
        OpKind::Delete => "delete.after_aside",
        _ => "rename.after_switch",
    });
    let len = len as u64;
    let _ = match kind {
        OpKind::Create => vault
            .create_file(&root, "o.bin", &mut &new[..], len, &mut go())
            .map(drop),
        OpKind::Update => vault
            .update_file(node(), &base.unwrap(), &mut &new[..], len, &mut go())
            .map(drop),
        OpKind::Admit => {
            let stored = sealed.len() as u64;
            vault
                .admit_version(&root, "o.bin", &mut &sealed[..], stored, &mut go())
                .map(drop)
        }
        OpKind::Delete => vault.delete_file(node(), &base.unwrap(), &mut go()),
        _ => vault.rename(node(), &root, &long_name()).map(drop),
    };
    assert!(seam::crashed(), "{kind:?}: the crash after its step");
    seam::clear();
    vault.lock();
    let object = match kind {
        OpKind::Delete => stagings(&fx.path)[0].join("node"),
        OpKind::Rename => shortened(&fx),
        _ => top_node(&fx, "o.bin", false),
    };
    let object = writable(&object);
    (fx, object)
}

fn unlock(fx: &Fx) -> Result<Vault, Error> {
    Vault::unlock(&fx.path, &secret(PASSWORD), &fx.stores, &mut go())
}

/// C2-11: at a cut record's name storage claims an object of 8 GiB. No length of the
/// record's own copies is that, so the unlock reads none of it: the folder opens, the object
/// stays, and the record is kept for review.
#[test]
fn fil06_t07_c2_11_an_unlock_reads_none_of_an_object_of_another_length() {
    for kind in KINDS {
        let (fx, object) = cut(kind, 70_000);
        object.set_len(CLAIM).unwrap();
        let read = blocks(None);
        let began = Instant::now();
        let vault = unlock(&fx).unwrap();
        let took = began.elapsed();
        seam::clear();
        assert!(read.get() <= 3, "{kind:?}: {} blocks read", read.get());
        assert!(took < SOON, "{kind:?}: {took:?}");
        assert!(vault.records_stopped(), "{kind:?}: Uncertain, for review");
        let stays = object.metadata().unwrap();
        assert_eq!((stays.len(), stays.nlink()), (CLAIM, 1), "{kind:?}");
        vault.lock();
    }
}

/// C2-11: the object at a cut record's name has the record's own length when the unlock
/// opens it, and grows from its first block on. The unlock reads that length and one block
/// at most, says Uncertain, and the folder opens. So it is for a move's record of an earlier
/// build, which names no length.
#[test]
fn fil06_t07_c2_11_an_object_that_grows_ends_an_unlocks_read_in_a_block() {
    let earlier = (OpKind::Rename, true);
    for (kind, earlier) in KINDS.map(|k| (k, false)).into_iter().chain([earlier]) {
        let (fx, object) = cut(kind, 70_000);
        if earlier {
            rewrite(&fx, |journal| journal.moved_size = None);
        }
        let read = blocks(Some(object));
        let vault = unlock(&fx).unwrap();
        seam::clear();
        assert!(read.get() >= 1, "{kind:?}: the object was read");
        assert!(read.get() <= 12, "{kind:?}: {} blocks read", read.get());
        assert!(vault.records_stopped(), "{kind:?}: Uncertain, for review");
        vault.lock();
    }
}

/// C2-11: the unlock's own control (a lock, a Cancel) is asked before each record and after
/// each block its resume reads. Its no ends the unlock there, with no session; the record
/// and the folder stay byte for byte, and the next unlock ends the record.
#[test]
fn fil05_t14_c2_11_a_lock_or_a_cancel_ends_an_unlock_at_its_resumes_next_block() {
    // One record, and three blocks of ciphertext at its name.
    let len = 2 * (BLOCK as usize) + 1_000;
    for stop in 1..=4u64 {
        let (mut fx, _) = cut(OpKind::Create, len);
        let before = (raw_tree(&fx.path), recovery(&fx));
        let read = blocks(None);
        let asked = Cell::new(0u64);
        let got = Vault::unlock(
            &fx.path,
            &secret(PASSWORD),
            &fx.stores,
            &mut |phase, count| {
                if phase != Phase::Resume {
                    return true;
                }
                asked.set(asked.get() + 1);
                assert_eq!(count, asked.get());
                count < stop
            },
        );
        seam::clear();
        assert_eq!(got.err(), Some(Error::Cancelled), "no session");
        assert_eq!(asked.get(), stop, "nothing is asked after the no");
        assert_eq!(read.get(), stop - 1, "and no block is read after it");
        assert_eq!((raw_tree(&fx.path), recovery(&fx)), before, "stop {stop}");
        fx.reopen();
        assert!(!fx.vault.records_stopped());
        let items = fx.vault.recovery_items().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].state, Some(OpState::Done), "stop {stop}");
        let o = fx.find(&fx.root(), "o.bin").node;
        assert_eq!(fx.read(&o), demo_bytes(len, 90));
    }
    // The no revokes the session itself, so nothing goes on, whatever a step made of it.
    let fx = fx("bounds-no");
    let root = fx.root();
    fx.write(&root, "o.bin", b"demo");
    let got = fx.vault.resume_records(&mut |_, _| false);
    assert_eq!(got, Err(Error::Locked));
    assert_eq!(fx.vault.open_listing(&root).err(), Some(Error::Locked));
}

/// C2-01: a capture (a read, Open, Save Out) of a file that grows while it is copied ends
/// with the first block past the length it had, with no copy left.
#[test]
fn fil06_t04_c2_01_a_capture_of_an_object_that_grows_ends_in_a_block() {
    let fx = fx("bounds-capture");
    let file = fx.write(&fx.root(), "o.bin", &demo_bytes(70_000, 3));
    let object = writable(&top_node(&fx, "o.bin", false));
    let copied = Cell::new(0);
    let got = fx.vault.capture(&file, &mut |_, _| {
        copied.set(copied.get() + 1);
        if copied.get() < ENOUGH {
            object
                .set_len(object.metadata().unwrap().len() + BLOCK)
                .unwrap();
        }
        true
    });
    assert_eq!(got.err(), Some(Error::Io));
    assert_eq!(copied.get(), 1, "the second read is past its length");
}

/// C2-01: a file under a shortened name grows from the first block a change reads of it.
/// Each change that hashes it ends in a block, as for a file that changed under the read
/// (MSG-FOLDER-IO), and leaves the folder as it was.
#[test]
fn fil05_t14_c2_01_an_object_that_grows_ends_each_change_in_a_block() {
    for what in ["rename", "delete", "delete the folder", "edit"] {
        let fx = fx("bounds-live");
        let dir = fx.vault.make_dir(&fx.root(), "dir").unwrap();
        let file = fx.write(&dir, &long_name(), &demo_bytes(70_000, 3));
        let base = fx.digest(&file);
        let before = all_names(&fx);
        let read = blocks(Some(writable(&shortened(&fx))));
        let got = match what {
            "rename" => fx.vault.rename(&file, &dir, "short.bin").map(drop),
            "delete" => fx.vault.delete_file(&file, &base, &mut go()),
            "delete the folder" => fx.vault.delete_tree(&dir, &mut go()),
            _ => fx
                .vault
                .update_file(&file, &base, &mut &b"new"[..], 3, &mut go())
                .map(drop),
        };
        seam::clear();
        assert_eq!(got, Err(Error::Io), "{what}");
        assert_eq!(read.get(), 1, "{what}: the second read is past its length");
        assert_eq!(all_names(&fx), before, "{what}: the folder as it was");
    }
}

/// C2-01, C2-09: storage claims 8 GiB for a file under a shortened name. A rename must read
/// it whole, and a lock ends that at the next block; a folder delete's Cancel does the same.
/// Either leaves the folder as it was.
#[test]
fn fil05_t14_c2_01_a_lock_or_a_cancel_ends_the_read_of_an_8_gib_claim() {
    for rename in [true, false] {
        let fx = fx("bounds-claim");
        let dir = fx.vault.make_dir(&fx.root(), "dir").unwrap();
        let file = fx.write(&dir, &long_name(), &demo_bytes(70_000, 3));
        let before = all_names(&fx);
        writable(&shortened(&fx)).set_len(CLAIM).unwrap();
        let read = blocks(None);
        let began = Instant::now();
        let got = if rename {
            let n = Cell::new(0);
            seam::at_points(move |point, _| {
                n.set(n.get() + u64::from(point == Point::Check("block")));
                point == Point::Check("block") && n.get() == 2
            });
            fx.vault.rename(&file, &dir, "short.bin").map(drop)
        } else {
            let read = Rc::clone(&read);
            fx.vault.delete_tree(&dir, &mut |_, _| read.get() < 2)
        };
        let took = began.elapsed();
        seam::clear();
        let end = if rename {
            Error::Locked
        } else {
            Error::Cancelled
        };
        assert_eq!(got, Err(end));
        assert_eq!(read.get(), 2, "rename {rename}: the block in hand, no more");
        assert!(took < SOON, "rename {rename}: {took:?}");
        assert_eq!(all_names(&fx), before);
    }
}

/// C2-09: a folder delete asks for the room of its recovery copies before it hashes a file:
/// with one sparse file of 1 GiB and no room it is refused with no block read.
#[test]
fn fil05_t12_c2_09_a_folder_delete_asks_for_room_before_it_reads() {
    let fx = fx("bounds-room");
    let dir = fx.vault.make_dir(&fx.root(), "dir").unwrap();
    fx.write(&dir, &long_name(), b"demo");
    writable(&shortened(&fx)).set_len(1 << 30).unwrap();
    let before = all_names(&fx);
    fx.vault
        .ceiling
        .store(1 << 20, std::sync::atomic::Ordering::SeqCst);
    let read = blocks(None);
    let got = fx.vault.delete_tree(&dir, &mut go());
    seam::clear();
    assert_eq!(got, Err(Error::Recovery));
    assert_eq!(read.get(), 0, "no block was hashed");
    assert_eq!(all_names(&fx), before);
}

/// C2-09 (FIL-05.12): Cancel during the delete of a folder of 60 files. At once: nothing is
/// gone. After the tenth, between two items or inside the eleventh: the ten stay deleted,
/// each with its recovery copy, nothing more goes, and the answer says so. The item in hand
/// leaves no record and keeps no room.
#[test]
fn fil05_t12_c2_09_a_cancel_ends_a_folder_delete_at_the_next_item_or_block() {
    for after in [None, Some(1), Some(3)] {
        let fx = fx("bounds-cancel");
        let dir = fx.vault.make_dir(&fx.root(), "dir").unwrap();
        for i in 0..60u8 {
            fx.write(&dir, &format!("f{i:02}.txt"), &demo_bytes(200, i));
        }
        let used = || {
            let v = &fx.vault;
            v.recovery_used.load(std::sync::atomic::Ordering::SeqCst)
        };
        let (start, late) = (used(), Cell::new(0));
        let ten = RefCell::new(None);
        let got = fx.vault.delete_tree(&dir, &mut |phase, gone| {
            assert_eq!(phase, Phase::Delete);
            if gone == 10 {
                late.set(late.get() + 1);
                ten.borrow_mut().get_or_insert_with(used);
            }
            after.is_some_and(|asks| gone < 10 || late.get() < asks)
        });
        let left = fx.rows(&dir).len();
        let mut went = fx.vault.recovery_items().unwrap();
        went.retain(|i| i.kind == Some(OpKind::Delete));
        assert!(fx.no_staging_left());
        if after.is_none() {
            assert_eq!((got, left), (Err(Error::Cancelled), 60));
            assert_eq!((went.len(), used()), (0, start), "nothing changed");
            continue;
        }
        assert_eq!((got, left), (Err(Error::DeleteCancelled), 50), "{after:?}");
        assert_eq!(late.get(), after.unwrap(), "nothing is asked after the no");
        assert_eq!(went.len(), 10, "{after:?}: a record for each that went");
        for item in &went {
            assert_eq!(item.state, Some(OpState::Done));
            assert!(item.base.is_some(), "its recovery copy");
        }
        assert_eq!(Some(used()), ten.into_inner(), "the eleventh keeps no room");
    }
    // A folder has no block to ask at: the ask before each item ends it there.
    let fx = fx("bounds-cancel-dirs");
    let dir = fx.vault.make_dir(&fx.root(), "dir").unwrap();
    for name in ["a", "b", "c"] {
        fx.vault.make_dir(&dir, name).unwrap();
    }
    let got = fx.vault.delete_tree(&dir, &mut |_, gone| gone == 0);
    assert_eq!(got, Err(Error::DeleteCancelled));
    assert_eq!(fx.rows(&dir).len(), 2, "one folder went");
    // Only a whole copy was counted. One that is not whole, and cannot go since another file
    // has its name in the record's folder, takes nothing off the count.
    let fx = super::fx("bounds-cancel-copy");
    let node = fx.write(&fx.root(), "a.txt", b"demo");
    let base = fx.digest(&node);
    let used = || {
        let v = &fx.vault;
        v.recovery_used.load(std::sync::atomic::Ordering::SeqCst)
    };
    let start = used();
    let got = fx.vault.delete_file(&node, &base, &mut |_, _| {
        let records = fs::read_dir(&fx.vault.recovery_path).unwrap().flatten();
        let mut copies = records.map(|r| r.path().join("base"));
        let copy = copies.find(|p| p.exists()).unwrap();
        fs::rename(&copy, copy.with_extension("away")).unwrap();
        let other = File::create_new(&copy).unwrap();
        other.set_len(CLAIM).unwrap();
        false
    });
    assert_eq!((got, used()), (Err(Error::Cancelled), start));
}

/// C2-09: the ID walk and the look before a folder delete ask too. A Cancel at the first of
/// their asks ends the call before the walk's first folder; one at an entry of the walk or
/// an item of the look ends it there, with nothing looked at after it.
#[test]
fn fil05_t12_c2_09_a_cancel_ends_the_walk_and_the_look_before_a_folder_delete() {
    for stop in ["", "ids.entry", "survey.entry"] {
        let fx = fx("bounds-look");
        let root = fx.root();
        fx.vault.make_dir(&root, "other").unwrap();
        fx.vault.make_dir(&root, "another").unwrap();
        let dir = fx.vault.make_dir(&root, "dir").unwrap();
        fx.write(&dir, "one.txt", b"demo");
        fx.write(&dir, "two.txt", b"demo");
        let seen = Rc::new(RefCell::new(Vec::new()));
        let looks = Rc::clone(&seen);
        seam::at_every_point(move |point| {
            if point.starts_with("ids.") || point.starts_with("survey.") {
                looks.borrow_mut().push(point.to_owned());
            }
        });
        let at_stop = || seen.borrow().last().map_or("", String::as_str) == stop;
        let got = fx.vault.delete_tree(&dir, &mut |_, _| !at_stop());
        seam::clear();
        assert_eq!(got, Err(Error::Cancelled), "{stop}");
        assert!(at_stop(), "nothing is looked at after the no");
        let looked = seen.borrow().iter().filter(|p| *p == stop).count();
        assert_eq!(looked, usize::from(!stop.is_empty()), "{stop}");
        assert_eq!(fx.rows(&dir).len(), 2);
    }
}

/// C2-01: an add's source can grow too. Its length and one byte more are read of it, and no
/// more: MSG-FOLDER-INPUT.
#[test]
fn fil06_t03_c2_01_an_add_reads_its_sources_length_and_one_byte() {
    /// A source with no end, or with one far past its length when the bound is undone.
    struct Endless(Rc<Cell<u64>>);
    impl std::io::Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.get() > 64 * BLOCK {
                return Ok(0);
            }
            buf.fill(7);
            self.0.set(self.0.get() + buf.len() as u64);
            Ok(buf.len())
        }
    }
    let fx = fx("bounds-source");
    let read = Rc::new(Cell::new(0));
    let mut source = Endless(Rc::clone(&read));
    let got = fx
        .vault
        .create_file(&fx.root(), "e.bin", &mut source, 100_000, &mut go());
    assert_eq!(got.err(), Some(Error::Input));
    assert_eq!(read.get(), 100_001);
    assert!(fx.rows(&fx.root()).is_empty());
}

/// C2-01: a move's record names its file's length beside its digest. The record of an
/// earlier build names the digest alone, and is finished as before.
#[test]
fn fil06_t07_c2_01_a_move_record_without_a_length_is_finished_as_before() {
    for earlier in [false, true] {
        let (mut fx, _) = cut(OpKind::Rename, 70_000);
        if earlier {
            rewrite(&fx, |journal| journal.moved_size = None);
        }
        fx.reopen();
        assert!(!fx.vault.records_stopped(), "earlier {earlier}");
        let moved = fx.find(&fx.root(), &long_name()).node;
        assert_eq!(fx.read(&moved), demo_bytes(70_000, 3));
        let items = fx.vault.recovery_items().unwrap();
        let moved = items.iter().find(|i| i.kind == Some(OpKind::Rename));
        assert_eq!(moved.unwrap().state, Some(OpState::Done));
    }
}

/// Changes the one move record on disk as `edit` says, sealed with the folder's keys.
fn rewrite(fx: &Fx, edit: impl Fn(&mut Journal)) {
    let keys = MasterKeys::new(
        SecretBytes::new(ENC.to_vec()),
        SecretBytes::new(MAC.to_vec()),
    )
    .unwrap();
    let store = fx
        .stores_path
        .join("recovery")
        .join(keys.store_id().unwrap());
    let mut changed = 0;
    for entry in fs::read_dir(&store).unwrap().flatten() {
        let id = entry.file_name().into_string().unwrap();
        let Ok(dir) = File::open(entry.path()) else {
            continue;
        };
        let Some(mut journal) = read_journal(&keys, &dir, &id, Fwd::setup()).unwrap() else {
            continue;
        };
        if journal.kind == OpKind::Rename {
            assert!(journal.moved.is_some() && journal.moved_size.is_some());
            edit(&mut journal);
            Record::new(dir, journal).save(&keys, Fwd::setup()).unwrap();
            changed += 1;
        }
    }
    assert_eq!(changed, 1);
}

/// FIL-04.3, FIL-06.3 (C2-10): the key file, the configuration and each marker file are read
/// to their limit and one byte more, whatever length storage gives them: proven by the most
/// bytes one whole read took, not by a time.
#[test]
fn fil04_t03_c2_10_no_small_file_is_read_past_its_limit() {
    let grown = 64 * BLOCK;
    let most = |fx: &Fx, file: &Path, limit: usize, look: &dyn Fn(&Fx)| {
        let good = fs::read(file).unwrap();
        writable(file).set_len(grown).unwrap();
        seam::most_read();
        look(fx);
        let most = seam::most_read();
        fs::write(file, good).unwrap();
        assert_eq!(most, limit + 1, "{}", file.display());
    };
    let fx = fx("bounds-small");
    let root = fx.root();
    let dir = fx.vault.make_dir(&root, "dir").unwrap();
    fx.write(&dir, &long_name(), b"demo");
    for name in ["masterkey", "vault"] {
        let file = fs::read_dir(&fx.path)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.file_stem().is_some_and(|s| s == name))
            .unwrap();
        most(&fx, &file, crate::limits::MAX_METADATA, &|fx| {
            assert_eq!(unlock(fx).err(), Some(Error::Open));
        });
    }
    let short = shortened(&fx);
    let marker = top_node(&fx, "dir", false).join("dir.c9r");
    most(&fx, &marker, crate::limits::MAX_DIR_ID, &|fx| {
        let _ = fx.rows(&root);
    });
    let inflated = short.parent().unwrap().join("name.c9s");
    most(&fx, &inflated, crate::limits::MAX_INFLATED, &|fx| {
        let _ = fx.rows(&dir);
    });
}

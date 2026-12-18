//! Every change to a folder (FIL-06.6, FIL-06.7, FIL-06.10 to FIL-06.13). A change works in
//! one private staging folder per operation, bound by its descriptor, on the folder's own
//! volume; keeps its ciphertext copies in the local recovery store first; and publishes
//! with the system's exclusive rename or swap, so it never replaces by accident and never
//! truncates. Each step is recorded, and a crash at any step leaves a state `resume` can
//! finish or a state that is whole as it stands.
//!
//! Nothing here looks at a public name and then unlinks it (F-340): what goes is removed
//! inside the private folder, only if it is still the object this operation made, and the
//! folder itself only goes when empty. What cannot be proven ours stays, and is said.

use crate::Control;
use crate::Phase;
use crate::content::{self, Gate};
use crate::custody::{self, Id, Known, Step};
use crate::error::{Error, io};
use crate::keys::MasterKeys;
use crate::limits::{
    GCM_INVOCATIONS, MAX_CHILDREN, MAX_DEPTH, MAX_DIR_ID, MAX_INFLATED, MAX_KNOWN, MAX_NAME,
    MAX_NODES, MAX_ORDER_READ,
};
use crate::names::{self, BACKUP, CONTENTS, DIR_FILE, INFLATED, Stored, hex};
use crate::read::{Copied, copy_verified, open_object};
use crate::recovery::{
    BASE, JOURNAL_NEW as JOURNAL_SCRATCH, Journal, NEW, OpKind, OpState, Record, RecoveryItem,
    clear_journal_scratch, read_journal,
};
use crate::seam::{crashed, hit};
use crate::store::{self, Fwd, Undo};
use crate::stores::check_private;
use crate::vault::{Digest, Kind, MadeContent, Node, Vault, read_small, read_small_id, write_new};
use larsal_crypto::hash::{Algorithm, Hasher};
use larsal_crypto::random;
use larsal_crypto::secret::SecretString;
use larsal_platform::macos::{NodeInfo, NodeType, free_bytes, info_in, info_of, open_dir_in};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, LinkedList};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read;
use std::panic::Location;
use std::sync::atomic::Ordering;

const STAGED: &str = "new";
const ASIDE: &str = "node";
const DUPLICATE: &str = "duplicate";
const HOME: &str = "home";
/// A three-step move's emptied old home, taken into staging until the Done record (C1R8-01).
const OLD: &str = "old";
/// A deleted folder's content folder, taken into staging until the Done record (C1R8-01).
const CONTENT: &str = "content";
/// A made home's or content folder's inner files, out in staging while their folder is
/// emptied in place (R2, round 10).
const INNER_INFLATED: &str = "inflated";
const INNER_DIR_FILE: &str = "dirfile";
const INNER_BACKUP: &str = "backup";
/// A folder delete's node a resume proved its own, out of ASIDE before its parts go.
const GONE: &str = "gone";
const JOURNAL_ALLOWANCE: u64 = 16_384;
const STAGING_PREFIX: &str = ".larsal-staging-";
/// R3-4: the swap probe's own folder, never a change's staging folder, so a kill in the
/// probe leaves no node where a change's staging could be (FIL-06.7).
const PROBE_PREFIX: &str = ".larsal-probe-";
/// R3-4: the swap probe's two files, each with bytes of its own.
const PROBE: [(&str, &[u8]); 2] = [("swap-a", b"a"), ("swap-b", b"b")];
/// macOS's ENOTSUP (sys/errno.h): exFAT's and HFS+'s answer to a swap (C1R2-05). The
/// standard library gives it no kind of its own.
const ENOTSUP: i32 = 45;
/// macOS's ENOSPC (sys/errno.h): a full disk's answer, which the swap probe's test seam
/// gives too (R5-2, C1R4-01).
#[cfg(test)]
const ENOSPC: i32 = 28;
/// What [`Vault::swap_checked`] found: a real swap, or none.
const REAL_SWAP: u8 = 1;
const NO_SWAP: u8 = 2;
const COMPARE_BLOCK: usize = 1 << 20;

/// How an update or an admitted version ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The file now holds the new version.
    Replaced,
    /// Another version was there: both are kept by the rule of FIL-06.10.
    KeptBoth,
    /// The same bytes were there already: nothing was added.
    Identical,
}

/// What an update or an admitted version did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Saved {
    /// How it ended.
    pub outcome: Outcome,
    /// The version's digest.
    pub digest: Digest,
}

/// The name a competing version is kept under, in clear, in the same folder.
fn conflict_name(digest: &Digest) -> String {
    format!("conflict-{}.bin", digest.hex())
}

/// Shows a test the place the next put back uses (U6, round 12): the matrix plants there.
#[cfg(test)]
fn show_next(staging: &Staging) {
    let next = staging.back.last().and_then(|b| {
        let (dir, name, inside) = match b {
            Back::Rename { from, .. } => (&from.0, &from.1, false),
            Back::Swap { dir, name, .. } => (dir, name, false),
            Back::Short { folder, entry, .. } | Back::Home { folder, entry, .. } => {
                (folder, entry, true)
            }
        };
        dir.try_clone().ok().map(|d| (d, name.clone(), inside))
    });
    crate::tests::next_put_back(next);
}

/// One operation's private folder on the folder's own volume.
struct Staging {
    name: OsString,
    dir: File,
    /// Its own identity, recorded when it was made or opened.
    id: Id,
    /// What this operation made here, or took here and proved: only these may go, and only
    /// by `close_staging`.
    own: Vec<Owned>,
    /// What a stop puts back, last first (C1R8-01): each change this call made outside its
    /// staging folder, by the exact inverse of the step that made it, with the folders it
    /// touched synced; the Done record is the commit.
    back: Vec<Back>,
    /// A cleanup step of a change that went on failed its proof (R1): the change ends, and
    /// the answer is Uncertain.
    unsure: bool,
}

/// A node `close_staging` may remove (C1R8-01): its name in staging and identity; for a
/// folder, each inner name that goes with it, with the identity the call recorded for it
/// (R1: INFLATED and BACKUP by the identity recorded when the call made or took them); and
/// whether the call took it from the user's tree (S1, round 11): such a node has one way
/// back, its put back on the list, and `close_staging` removes it only after the Done
/// record. Before that record it never moves it (S2).
struct Owned {
    name: &'static str,
    id: Id,
    inner: Vec<(&'static str, Id)>,
    taken: bool,
}

/// One change a stop puts back, with the identity of the node it moved: its put back runs
/// only while that node is where the change left it (C1R8-01, C2), through the cleanup
/// step (R1).
enum Back {
    /// `id` went from `from` to `to`: back by one exclusive rename.
    Rename {
        from: (File, OsString),
        to: (File, OsString),
        id: Id,
    },
    /// An update's swap: the new version `id` at `name` in `dir`, what came out (`out`)
    /// in STAGED.
    Swap {
        dir: File,
        name: OsString,
        id: Id,
        out: Id,
    },
    /// A publish under a shortened name: the home `home` at `entry` in `folder`, holding the
    /// candidate `id` as CONTENTS, from the staged name `candidate`, and its INFLATED.
    Short {
        folder: File,
        entry: OsString,
        home: Id,
        candidate: &'static str,
        id: Id,
        inflated: Id,
    },
    /// A folder this call made in the tree at `entry` in `folder` (a three-step move's new
    /// home; a new folder's node): emptied in place of its recorded inner files, then
    /// removed by rmdir (R2).
    Home {
        folder: File,
        entry: OsString,
        id: Id,
        inner: Vec<(&'static str, Id)>,
    },
}

impl Staging {
    /// A node this call made here.
    fn made(&mut self, name: &'static str, id: Id, inner: Vec<(&'static str, Id)>) {
        self.own.push(Owned {
            name,
            id,
            inner,
            taken: false,
        });
    }

    /// A node this call took here from the user's tree and proved, which goes only after
    /// its Done record; before it, only its put back moves it (S1, S2).
    fn took(&mut self, name: &'static str, id: Id, inner: Vec<(&'static str, Id)>) {
        self.own.retain(|o| !(o.name == name && o.id == id));
        self.own.push(Owned {
            name,
            id,
            inner,
            taken: true,
        });
    }

    /// The identity of the node this call made at `name`, while it is still there.
    fn made_here(&self, name: &str) -> Option<Id> {
        let now = custody::id_at(&self.dir, OsStr::new(name))?;
        self.own
            .iter()
            .any(|o| o.name == name && o.id == now && !o.taken)
            .then_some(now)
    }

    /// An inner name proven to go with the owned folder `name` of identity `id`.
    fn inner(&mut self, name: &str, id: Id, inner: &'static str, proof: Id) {
        if let Some(o) = self.own.iter_mut().find(|o| o.name == name && o.id == id) {
            o.inner.retain(|(n, _)| *n != inner);
            o.inner.push((inner, proof));
        }
    }
}

/// Whether the node at `name` in `dir` is a folder (a look).
fn is_dir(dir: &File, name: &OsStr) -> bool {
    info_in(dir, name).is_ok_and(|i| i.kind == NodeType::Dir)
}

/// The staging name an inner file of a folder emptied in place waits under (R2).
fn inner_name(name: &str) -> &'static str {
    match name {
        INFLATED => INNER_INFLATED,
        DIR_FILE => INNER_DIR_FILE,
        _ => INNER_BACKUP,
    }
}

/// The identity of each name in `dir` now, as a look: what a call records of the inner
/// files of a folder it takes.
fn inner_ids(dir: &File, names: &[&'static str]) -> Result<Vec<(&'static str, Id)>, Error> {
    names
        .iter()
        .map(|n| {
            custody::id_at(dir, OsStr::new(n))
                .map(|id| (*n, id))
                .ok_or(Error::Io)
        })
        .collect()
}

/// A folder handle the list keeps: a second descriptor of the same folder (a look).
fn dup(dir: &File) -> Result<File, Error> {
    dir.try_clone().map_err(|e| io(&e))
}

/// The identity of the node at `name` in `dir` now.
fn id_in(dir: &File, name: &OsStr) -> Result<Id, Error> {
    Ok(identity(&info_in(dir, name).map_err(|e| io(&e))?))
}

/// What proves a moved or made node's object by the record's own bytes (V1, V2, round 13).
#[derive(Clone, Copy)]
enum Object<'a> {
    /// A folder: its dir.c9r holds the record's ID.
    Dir(&'a [u8]),
    /// A file: its digest is the record's (`Journal::moved`).
    File(Digest),
}

/// What a long read asks after each block beside the session's lock: a delete's Cancel, an
/// unlock's control (C2-09, C2-11).
type Ask<'a> = &'a dyn Fn() -> Result<(), Error>;

/// For a call with no Cancel.
fn no_ask() -> Result<(), Error> {
    Ok(())
}

/// A delete's Cancel: its job's control, told how many items are `gone` so far.
fn cancel<'a>(control: Control<'a>, gone: &'a Cell<u64>) -> impl Fn() -> Result<(), Error> + 'a {
    let control = RefCell::new(control);
    move || match (control.borrow_mut())(Phase::Delete, gone.get()) {
        true => Ok(()),
        false => Err(Error::Cancelled),
    }
}

/// Which object a look reads (C2-01). Storage decides how long an object is, so a look asks
/// `fits` about its length before it reads one byte, and `ask` after each block.
#[derive(Clone, Copy)]
struct Look<'a> {
    fits: &'a dyn Fn(u64) -> bool,
    ask: Ask<'a>,
}

/// A live call's look: an object of any length, which is its bound (`digest_until`).
const WHOLE: Look<'static> = Look {
    fits: &|_| true,
    ask: &no_ask,
};

/// What a look found at a name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Found {
    Nothing,
    /// An object whose length the look does not read: no version the caller asks for.
    Other,
    /// A version: its digest, and the identity of the handle that read it.
    Version(Digest, Id),
}

impl Found {
    /// Whether it is the version `want`; never, when the record names none.
    fn is(self, want: Option<Digest>) -> bool {
        matches!(self, Self::Version(digest, _) if Some(digest) == want)
    }
}

/// A write a cancel stopped before its copy was whole (F-436): its staging folder and its
/// record, removed after the cancel is answered, by [`Vault::tidy`].
pub(crate) struct Leftover {
    staging: Staging,
    record: Record,
}

impl std::fmt::Debug for Staging {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Staging")
    }
}

fn identity(info: &NodeInfo) -> (u64, u64) {
    (info.dev, info.ino)
}

/// The names in `dir` (at most `limit` + 1, never "." or ".."), into `names`, asking
/// `check` before each name and the store module before each read of one, so a lock stops
/// the read at the next name (C1R5-01, C1R7-01). For a store that may hold more names than
/// one folder: the recovery store, up to [`MAX_NODES`] records. `names` is the caller's,
/// held from before its turn (C1R6-01). The read goes by `path`, which must name `dir`
/// itself (same device and inode, a link not followed) before and after it, else
/// [`Error::Changed`]. One names-only read ([`Fwd::names`]) stays for the reads of one
/// folder.
fn names_checked(
    fwd: Fwd<'_>,
    dir: &File,
    path: &std::path::Path,
    limit: usize,
    check: &dyn Fn() -> Result<(), Error>,
    names: &mut LinkedList<OsString>,
) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt;
    let same = || -> Result<(), Error> {
        let open = identity(&info_of(dir).map_err(|e| io(&e))?);
        let named = std::fs::symlink_metadata(path).map_err(|e| io(&e))?;
        if (named.dev(), named.ino()) == open {
            Ok(())
        } else {
            Err(Error::Changed)
        }
    };
    same()?;
    let mut read = fwd.names_by_path(path).map_err(|e| io(&e))?;
    while names.len() <= limit {
        check()?;
        hit("store.work")?;
        let Some(entry) = fwd.next_name(&mut read) else {
            break;
        };
        names.push_back(entry.map_err(|e| io(&e))?);
    }
    drop(read);
    // C1R6-04: where a test swaps the store under its path, between the read and its check.
    hit("store.after_read")?;
    same()?;
    Ok(())
}

/// What a call collects under its turn as long as the user chose or the vault is large
/// (C1R6-01): declared before the turn, it is freed after the turn ends, so a lock or a key
/// wipe never waits for its free. The lists and sets are linked lists and B-trees, which
/// grow one small node at a time, so no growth frees a buffer as large as the collection
/// under the turn, as a vector's growth would. A value leaves it by `std::mem::take`.
struct Held<T: Items> {
    items: T,
    #[cfg(test)]
    point: &'static str,
}

impl<T: Items + Default> Held<T> {
    /// An empty holder, which allocates nothing; `point` names its free for the tests.
    fn new(point: &'static str) -> Self {
        #[cfg(not(test))]
        let _ = point;
        Self {
            items: T::default(),
            #[cfg(test)]
            point,
        }
    }
}

impl<T: Items> std::ops::Deref for Held<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.items
    }
}

impl<T: Items> std::ops::DerefMut for Held<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.items
    }
}

/// Test-only: a holder's free is a seam point, with how many items it held, so a test can
/// see whether a turn is held as it frees (C1R6-01).
#[cfg(test)]
impl<T: Items> Drop for Held<T> {
    fn drop(&mut self) {
        crate::seam::freed(self.point, self.items.count());
    }
}

/// How many items a held collection has, for the test-only seam at its free.
#[cfg_attr(not(test), allow(dead_code))]
trait Items {
    fn count(&self) -> usize;
}

impl<T> Items for LinkedList<T> {
    fn count(&self) -> usize {
        self.len()
    }
}

impl<T> Items for BTreeSet<T> {
    fn count(&self) -> usize {
        self.len()
    }
}

impl<T> Items for Vec<T> {
    fn count(&self) -> usize {
        self.len()
    }
}

/// A name as the disk may see it, ordered by that text: the add's preflight batch keeps
/// the folder's names and each free chosen name in a set of these (C1R6-02).
struct Folded(SecretString);

impl PartialEq for Folded {
    fn eq(&self, other: &Self) -> bool {
        self.0.expose() == other.0.expose()
    }
}

impl Eq for Folded {}

impl PartialOrd for Folded {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Folded {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.expose().cmp(other.0.expose())
    }
}

/// The ID walk's collections (C1R6-01): the IDs found and the folders still to read,
/// declared before the turn of the call that walks.
struct Walk {
    found: Held<BTreeSet<Vec<u8>>>,
    todo: Held<LinkedList<Vec<u8>>>,
}

impl Walk {
    fn new() -> Self {
        Self {
            found: Held::new("walk.found"),
            todo: Held::new("walk.todo"),
        }
    }

    /// The second walk of a folder move, after its switch (C2-02).
    fn again() -> Self {
        Self {
            found: Held::new("walk.again.found"),
            todo: Held::new("walk.again.todo"),
        }
    }
}

/// A tree delete's collections (C1R6-01), declared before its turn: the ID walk, the
/// folders the survey entered, what it found in removal order, and each open folder's
/// names still to look at (one per depth), so a stop at any depth frees none of them
/// under the turn.
struct Tree {
    walk: Walk,
    seen: Held<BTreeSet<Vec<u8>>>,
    order: Held<LinkedList<(Node, Option<Digest>)>>,
    levels: Held<Levels>,
}

/// Each open folder's names still to look at, one level per depth (C1R7-02): its count
/// is the names the levels still hold, so a test sees the names a stop left unread.
#[derive(Default)]
struct Levels(LinkedList<std::vec::IntoIter<OsString>>);

impl Items for Levels {
    fn count(&self) -> usize {
        self.0.iter().map(ExactSizeIterator::len).sum()
    }
}

/// Test-only positive control of the free seam (C1R7-04): one holder with one item,
/// dropped where the caller stands, so a test that holds a turn sees `held` true.
#[cfg(test)]
pub(crate) fn drop_one_held(point: &'static str) {
    let mut held: Held<LinkedList<u8>> = Held::new(point);
    held.push_back(1);
    drop(held);
}

impl Tree {
    fn new() -> Self {
        Self {
            walk: Walk::new(),
            seen: Held::new("tree.seen"),
            order: Held::new("tree.order"),
            levels: Held::new("tree.levels"),
        }
    }
}

/// The system's refusal of an exclusive step, in the user's words.
fn taken(e: &std::io::Error) -> Error {
    if e.kind() == std::io::ErrorKind::AlreadyExists {
        Error::Exists
    } else {
        io(e)
    }
}

fn random_hex() -> Result<String, Error> {
    let mut id = [0u8; 16];
    random::fill(&mut id).map_err(|_| Error::Io)?;
    Ok(hex(&id))
}

/// Keep Both's last number (FIL-05.6).
const KEEP_BOTH_MAX: u32 = 100;

/// "stem n.ext" in at most [`MAX_NAME`] bytes: the stem loses whole characters from its
/// end, as GNOME Files' `make_next_duplicate_name` shortens one (C1R2-09); none when no
/// stem is left.
fn numbered(stem: &str, ext: &str, n: u32) -> Option<SecretString> {
    let number = n.to_string();
    let tail = number.len().checked_add(ext.len())?.checked_add(1)?;
    let room = MAX_NAME.checked_sub(tail)?;
    let cut = stem
        .char_indices()
        .map(|(at, c)| at.saturating_add(c.len_utf8()))
        .take_while(|end| *end <= room)
        .last()?;
    // The exact size, so the buffer never moves and leaves no copy of the name behind.
    let mut name = String::with_capacity(cut.checked_add(tail)?);
    name.push_str(stem.get(..cut)?);
    name.push(' ');
    name.push_str(&number);
    name.push_str(ext);
    Some(SecretString::new(name))
}

/// Counts one read of a folder's every name for a collision check (C1R2-04): tests only.
#[cfg(any(test, feature = "test-counts"))]
fn count_name_read() {
    crate::test_counts::count_name_read();
}

#[cfg(not(any(test, feature = "test-counts")))]
#[inline(always)]
fn count_name_read() {}

/// A whole-file digest and length through one handle, asking `go` after each block it
/// hashes: a lock waits at most for the block in hand (FIL-05.12, C1R2-02, C1R3-01). `size`,
/// the length the handle had when it was opened, is the bound (C2-01): storage can let a
/// file grow for as long as it is read, so the read stops as soon as more came, with
/// [`Error::Io`], as `copy_verified` stops.
fn digest_until(
    fwd: Fwd<'_>,
    mut file: &File,
    size: u64,
    go: Ask<'_>,
) -> Result<(Digest, u64), Error> {
    let mut hasher = Hasher::new(Algorithm::Sha256);
    let mut block = vec![0u8; COMPARE_BLOCK];
    let mut total = 0u64;
    loop {
        let got = match fwd.read_into(&mut file, &mut block) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io(&e)),
        };
        if got == 0 {
            break;
        }
        hasher.update(block.get(..got).ok_or(Error::Io)?);
        total = total
            .checked_add(u64::try_from(got).map_err(|_| Error::Io)?)
            .ok_or(Error::Io)?;
        if total > size {
            return Err(Error::Io);
        }
        go()?;
    }
    Ok((Digest::from_hash(hasher.finalize().expose())?, total))
}

/// True when two objects hold the same bytes, by a bounded streaming comparison:
/// deduplication goes only by the bytes (FIL-06.10). `go` is asked after each block.
fn same_bytes(fwd: Fwd<'_>, a: &File, b: &File, go: Ask<'_>) -> Result<bool, Error> {
    let (la, lb) = (
        a.metadata().map_err(|e| io(&e))?.len(),
        b.metadata().map_err(|e| io(&e))?.len(),
    );
    if la != lb {
        return Ok(false);
    }
    let (mut xa, mut xb) = (vec![0u8; COMPARE_BLOCK], vec![0u8; COMPARE_BLOCK]);
    let mut at = 0u64;
    while at < la {
        let n = usize::try_from((la.saturating_sub(at)).min(COMPARE_BLOCK as u64))
            .map_err(|_| Error::Io)?;
        let (pa, pb) = (
            xa.get_mut(..n).ok_or(Error::Io)?,
            xb.get_mut(..n).ok_or(Error::Io)?,
        );
        fwd.read_exact(a, pa, at).map_err(|e| io(&e))?;
        fwd.read_exact(b, pb, at).map_err(|e| io(&e))?;
        if pa != pb {
            return Ok(false);
        }
        at = at.saturating_add(n as u64);
        go()?;
    }
    Ok(true)
}

impl Vault {
    /// Asked after each block a whole-file hash or comparison reads: a lock stops it there,
    /// so a wipe waits at most for the block in hand (C1R3-01).
    #[track_caller]
    fn block_done(&self) -> Result<(), Error> {
        self.block_at(Location::caller())
    }

    /// [`Vault::block_done`] for the lock point `at`.
    fn block_at(&self, at: &'static Location<'static>) -> Result<(), Error> {
        hit("digest.block")?;
        self.allowed_at("block", at)
    }

    /// A whole-file digest and length through one handle of `size` bytes, stopped by a lock
    /// or by `ask` at the next block (C1R3-01). Its caller is the lock point.
    #[track_caller]
    fn digest_of(&self, file: &File, size: u64, ask: Ask<'_>) -> Result<(Digest, u64), Error> {
        let at = Location::caller();
        digest_until(self.fwd(), file, size, &|| {
            self.block_at(at)?;
            ask()
        })
    }

    /// What `look` finds at `name` in `dir`. A hostile object is an error.
    fn found_at(&self, dir: &File, name: &OsStr, look: Look<'_>) -> Result<Found, Error> {
        let (file, info) = match open_object(dir, name) {
            Ok(found) => found,
            Err(Error::Io) if matches!(info_in(dir, name), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound) =>
            {
                return Ok(Found::Nothing);
            }
            Err(e) => return Err(e),
        };
        if !(look.fits)(info.size) {
            return Ok(Found::Other);
        }
        let (digest, _) = self.digest_of(&file, info.size, look.ask)?;
        Ok(Found::Version(digest, identity(&info)))
    }

    fn new_staging(&self, prefix: &str) -> Result<Staging, Error> {
        let name = OsString::from(format!("{prefix}{}", random_hex()?));
        self.fwd()
            .mkdir(&self.root, &name, 0o700)
            .map_err(|e| io(&e))?;
        let dir = open_dir_in(&self.root, &name).map_err(|e| io(&e))?;
        let id = identity(&info_of(&dir).map_err(|e| io(&e))?);
        Ok(Staging {
            name,
            dir,
            id,
            own: Vec::new(),
            back: Vec::new(),
            unsure: false,
        })
    }

    /// Removes what this operation made, then the folder if it is empty. Anything else
    /// planted there keeps the folder and its bytes: the answer is `Uncertain`. Cleanup
    /// (b) of C1R7-01: it asks nothing, also after a lock. Each removal is a cleanup step
    /// (R1): a folder it owns goes only while its whole listing is the inner names the call
    /// recorded, each by its identity; anything else keeps it, and the answer is
    /// `Uncertain`. A node the call took from the user's folder goes only with `commit`,
    /// after the Done record (C5); before it, close_staging never moves or removes it (S2,
    /// round 11): its one way back is its put back on the list, and while it is still here
    /// the folder stays, with it, and the answer is `Uncertain`.
    fn close_staging(&self, staging: &Staging, commit: bool) -> Result<(), Error> {
        let mut sure = Ok(());
        for owned in &staging.own {
            let os = OsStr::new(owned.name);
            if custody::id_at(&staging.dir, os) != Some(owned.id) {
                continue;
            }
            let step = match owned.taken {
                true if !commit => Err(Error::Uncertain),
                _ if owned.inner.is_empty() && !is_dir(&staging.dir, os) => {
                    custody::step(Undo, &staging.dir, os, Known::node(owned.id), Step::Remove)
                }
                _ => custody::step(
                    Undo,
                    &staging.dir,
                    os,
                    Known::folder(owned.id, &owned.inner),
                    Step::Clear,
                ),
            };
            sure = sure.and(step);
        }
        let gone = match custody::id_at(&self.root, &staging.name) {
            None => Ok(()),
            Some(_) => custody::step(
                Undo,
                &self.root,
                &staging.name,
                Known::folder(staging.id, &[]),
                Step::Rmdir,
            ),
        };
        sure.and(gone).map_err(|_| Error::Uncertain)
    }

    /// The end of a step sequence: on success tidy up, on failure tidy up and keep the
    /// true cause (F-341), and say `Uncertain` only when something could not be proven
    /// ours. A crash point leaves everything as it stands.
    fn settle<T>(&self, staging: &Staging, result: Result<T, Error>) -> Result<T, Error> {
        if crashed() {
            return result;
        }
        let commit = result.is_ok();
        let closed = self.close_staging(staging, commit);
        match (result, closed) {
            (Ok(_), Ok(())) if staging.unsure => Err(Error::Uncertain),
            (Ok(value), Ok(())) => Ok(value),
            (Ok(_), Err(e)) => Err(e),
            (Err(cause), Ok(())) => Err(cause),
            (Err(_), Err(e)) => Err(e),
        }
    }

    fn ceiling(&self) -> u64 {
        #[cfg(test)]
        {
            self.ceiling.load(Ordering::SeqCst)
        }
        #[cfg(not(test))]
        {
            crate::limits::RECOVERY_CEILING
        }
    }

    /// FIL-06.13: before any change, the copies must fit under the ceiling and on the
    /// disk, and the staged copy on the folder's disk. Nothing is ever pruned to fit.
    pub(crate) fn preflight(&self, keep: u64, stage: u64) -> Result<(), Error> {
        let need = keep.checked_add(JOURNAL_ALLOWANCE).ok_or(Error::Recovery)?;
        let used = self.recovery_used.load(Ordering::SeqCst);
        if used.checked_add(need).is_none_or(|t| t > self.ceiling()) {
            return Err(Error::Recovery);
        }
        let store = info_of(&self.recovery).map_err(|e| io(&e))?;
        let vault = info_of(&self.root).map_err(|e| io(&e))?;
        let store_free = free_bytes(&self.recovery).map_err(|e| io(&e))?;
        let vault_free = free_bytes(&self.root).map_err(|e| io(&e))?;
        let enough = if store.dev == vault.dev {
            need.checked_add(stage).is_some_and(|t| t <= store_free)
        } else {
            need <= store_free && stage <= vault_free
        };
        if enough { Ok(()) } else { Err(Error::Space) }
    }

    fn begin(
        &self,
        keys: &MasterKeys,
        kind: OpKind,
        parent: &[u8],
        stored: &Stored,
        keep: u64,
        stage: u64,
    ) -> Result<Record, Error> {
        self.preflight(keep, stage)?;
        let id = format!("op-{}", random_hex()?);
        let fwd = self.fwd();
        fwd.mkdir(&self.recovery, OsStr::new(&id), 0o700)
            .map_err(|e| io(&e))?;
        let dir = open_dir_in(&self.recovery, OsStr::new(&id)).map_err(|e| io(&e))?;
        let record = Record::new(
            dir,
            Journal {
                id,
                kind,
                state: OpState::Begun,
                parent: parent.to_vec(),
                stored: stored.clone(),
                to: None,
                dir_id: None,
                node_is_dir: false,
                shared: false,
                base: None,
                new: None,
                staging: None,
                moved: None,
                moved_size: None,
            },
        );
        if let Err(e) = record
            .save(keys, fwd)
            .and_then(|()| fwd.sync(&self.recovery).map_err(|e| io(&e)))
        {
            self.drop_incomplete(&record);
            return Err(e);
        }
        self.note_kept(JOURNAL_ALLOWANCE);
        Ok(record)
    }

    /// A staging folder this record names, durably, before anything is put in it. A stop
    /// here takes the record away with what it made (C1R7-01 (b)).
    fn stage_for(&self, keys: &MasterKeys, record: &mut Record) -> Result<Staging, Error> {
        let staging = match self.new_staging(STAGING_PREFIX) {
            Ok(staging) => staging,
            Err(e) => {
                if !crashed() {
                    self.drop_incomplete(record);
                }
                return Err(e);
            }
        };
        record.journal.staging = staging.name.to_str().map(str::to_owned);
        if let Err(e) = record.save(keys, self.fwd()) {
            self.drop_incomplete(record);
            return self.settle(&staging, Err(e));
        }
        Ok(staging)
    }

    fn note_kept(&self, bytes: u64) {
        self.recovery_used.fetch_add(bytes, Ordering::SeqCst);
    }

    /// What a record that went gives back, never below nothing.
    fn note_freed(&self, bytes: u64) {
        let used = self.recovery_used.load(Ordering::SeqCst);
        self.recovery_used
            .store(used.saturating_sub(bytes), Ordering::SeqCst);
    }

    /// FIL-06.8: a handle is bound to the node it named. Before a write the node is read
    /// again, and the write goes on only while it holds the handle's directory ID (none,
    /// for a file); anything else is out of date, [`Error::Changed`], and nothing has
    /// changed. The top folder has no node: the root's identity binds it.
    fn bound(&self, keys: &MasterKeys, node: &Node) -> Result<(), Error> {
        self.check_node(node)?;
        let Some(stored) = &node.stored else {
            let top =
                node.kind == Kind::Dir && node.dir_id.as_deref().is_some_and(<[u8]>::is_empty);
            return if top { Ok(()) } else { Err(Error::Open) };
        };
        let folder = self.content_dir(keys, &node.parent)?;
        let now = self.classify(keys, &folder, &node.parent, OsStr::new(stored.entry()))?;
        if now.node.dir_id == node.dir_id {
            Ok(())
        } else {
            Err(Error::Changed)
        }
    }

    /// FIL-06.3's node limit for a walk; a test may lower it.
    fn node_limit(&self) -> usize {
        #[cfg(test)]
        {
            self.node_limit.load(Ordering::SeqCst)
        }
        #[cfg(not(test))]
        {
            MAX_NODES
        }
    }

    /// Writes a new whole file: one header from the shared budget, fresh key and nonces,
    /// never resumed (FIL-04.5); ciphertext to the staged name and the recovery copy
    /// together, both durable before this returns.
    fn seal_to_staging(
        &self,
        keys: &MasterKeys,
        staging: &mut Staging,
        record: &Record,
        input: &mut dyn Read,
        expected: u64,
        control: Control<'_>,
    ) -> Result<(Digest, u64), Error> {
        let fwd = self.fwd();
        let mut staged = fwd
            .create(&staging.dir, OsStr::new(STAGED), 0o600)
            .map_err(|e| io(&e))?;
        staging.made(
            STAGED,
            identity(&info_of(&staged).map_err(|e| io(&e))?),
            Vec::new(),
        );
        let mut kept = fwd
            .create(&record.dir, OsStr::new(NEW), 0o600)
            .map_err(|e| io(&e))?;
        record.note_copy(NEW, &kept)?;
        self.budget.take(keys, fwd)?;
        let (header, key, nonce) = content::new_header(keys)?;
        let mut hasher = Hasher::new(Algorithm::Sha256);
        fwd.write(&mut staged, &header).map_err(|e| io(&e))?;
        fwd.write(&mut kept, &header).map_err(|e| io(&e))?;
        hasher.update(&header);
        let mut written = u64::try_from(header.len()).map_err(|_| Error::Io)?;
        let workers = self.workers_for(u64::MAX);
        let mut gate: Gate<'_> = self.gate(control, Phase::Encrypt);
        // C2-01: a source that grows while it is read ends one byte past its length.
        let mut input = input.take(expected.saturating_add(1));
        let plain = content::seal_chunks(
            &key,
            &nonce,
            workers,
            GCM_INVOCATIONS,
            &mut input,
            &mut gate,
            &mut |bytes| {
                hit("write.chunk")?;
                fwd.write(&mut staged, bytes).map_err(|e| io(&e))?;
                fwd.write(&mut kept, bytes).map_err(|e| io(&e))?;
                hasher.update(bytes);
                written =
                    written.saturating_add(u64::try_from(bytes.len()).map_err(|_| Error::Io)?);
                Ok(())
            },
        )?;
        if plain != expected {
            return Err(Error::Input);
        }
        hit("write.before_sync")?;
        // Each sync asks first (C1R7-01): a lock between two of them stops at the next.
        fwd.sync(&staged).map_err(|e| io(&e))?;
        fwd.sync(&kept).map_err(|e| io(&e))?;
        fwd.sync(&record.dir).map_err(|e| io(&e))?;
        fwd.sync(&staging.dir).map_err(|e| io(&e))?;
        self.still_allowed()?;
        self.note_kept(written);
        Ok((Digest::from_hash(hasher.finalize().expose())?, written))
    }

    /// Removes an aborted record whose copy is incomplete: it holds nothing worth review.
    /// Cleanup (b) of C1R7-01: the record's copies, journal, journal scratch and folder,
    /// asked nothing, also after a lock; each by the identity this call recorded for it
    /// (R1). What it cannot prove stays, and the next [`Vault::tidy`] says Uncertain.
    fn drop_incomplete(&self, record: &Record) {
        let mut sure = Ok(());
        for name in [NEW, BASE, crate::recovery::JOURNAL, JOURNAL_SCRATCH] {
            sure = sure.and(record.remove_own(name));
        }
        let folder = OsStr::new(&record.journal.id);
        if let Ok(info) = info_of(&record.dir) {
            sure = sure.and(custody::step(
                Undo,
                &self.recovery,
                folder,
                Known::folder(identity(&info), &[]),
                Step::Rmdir,
            ));
        }
        if sure.is_err() {
            self.unproven.store(true, Ordering::SeqCst);
        }
    }

    /// C1R8-01: puts back, last first, the changes on the list from `from` on, each through
    /// the cleanup step (R1). The first put back that fails or finds another node stops it,
    /// and that entry and everything below it stay on the list, as the call left them
    /// (C5): then [`Error::Uncertain`]. What it took of the user's and could not put back
    /// stays in staging, where nothing else moves it (S2).
    fn run_back(staging: &mut Staging, from: usize) -> Result<(), Error> {
        while staging.back.len() > from {
            let Some(entry) = staging.back.pop() else {
                break;
            };
            if let Err(e) = Self::back_one(staging, &entry) {
                staging.back.push(entry);
                return Err(if e == Error::Locked {
                    e
                } else {
                    Error::Uncertain
                });
            }
            // A test's crash between two put backs (R4), or its plant at the next one's
            // place (U6).
            #[cfg(test)]
            show_next(staging);
            hit("stop.put_back")?;
        }
        Ok(())
    }

    /// One put back, by the exact inverse of the step that made it, through the cleanup
    /// step (R1), only while the node is the one that step moved; then a sync of each
    /// folder it touched. It asks nothing.
    fn back_one(staging: &mut Staging, entry: &Back) -> Result<(), Error> {
        match entry {
            Back::Rename { from, to, id } => {
                custody::step(
                    Undo,
                    &to.0,
                    &to.1,
                    Known::node(*id),
                    Step::Rename(&from.0, &from.1),
                )?;
                custody::sync(Undo, &from.0)?;
                custody::sync(Undo, &to.0)
            }
            Back::Swap { dir, name, id, out } => {
                custody::step(
                    Undo,
                    dir,
                    name,
                    Known::node(*id),
                    Step::Swap(&staging.dir, OsStr::new(STAGED), *out),
                )?;
                custody::sync(Undo, dir)?;
                custody::sync(Undo, &staging.dir)
            }
            Back::Short {
                folder,
                entry,
                home,
                candidate,
                id,
                inflated,
            } => {
                // C1R9-01: CONTENTS is proven on the home in place, at the name, before
                // anything moves; the call's own version goes back to its staged name.
                Self::empty_in_place(
                    None,
                    staging,
                    folder,
                    entry,
                    *home,
                    &[
                        (CONTENTS, *id, candidate, false),
                        (INFLATED, *inflated, INNER_INFLATED, true),
                    ],
                )?;
                staging.own.retain(|o| !(o.name == HOME && o.id == *home));
                custody::sync(Undo, folder)?;
                custody::sync(Undo, &staging.dir)
            }
            Back::Home {
                folder,
                entry,
                id,
                inner,
            } => {
                let inner: Vec<_> = inner
                    .iter()
                    .map(|(n, i)| (*n, *i, inner_name(n), true))
                    .collect();
                Self::empty_in_place(None, staging, folder, entry, *id, &inner)?;
                custody::sync(Undo, folder)?;
                custody::sync(Undo, &staging.dir)
            }
        }
    }

    /// R2 (round 10): a folder this call made in the user's tree leaves it only when
    /// empty. Its inner files `(name, identity, staging name, goes)` go into staging one by
    /// one, each by its proof (R1); then the folder goes by rmdir in place, which is the
    /// emptiness proof. If it is not empty (another writer's node), or any step fails,
    /// every inner file taken out goes back into it, so the folder stays at its name exactly
    /// as it was found (S2, round 11), and the answer is [`Error::Uncertain`]. Once the
    /// folder is gone, the inner files taken out that are the folder's own parts (`goes`)
    /// go too; a version taken out (`goes` false) waits in staging for the next put back.
    /// `by`: a resume's (`Some`, it asks) or a stopped call's own (`None`, it asks nothing).
    /// A resume's lock stops it where it is, as a crash does: [`Error::Locked`].
    fn empty_in_place(
        by: Option<Fwd<'_>>,
        staging: &Staging,
        folder: &File,
        entry: &OsStr,
        id: Id,
        inner: &[(&'static str, Id, &'static str, bool)],
    ) -> Result<(), Error> {
        let Ok(home) = open_dir_in(folder, entry) else {
            return Err(Error::Uncertain);
        };
        if info_of(&home).map(|i| identity(&i)).ok() != Some(id) {
            return Err(Error::Uncertain);
        }
        let mut out = Vec::new();
        let mut done = Ok(());
        for (name, inner_id, to, goes) in inner {
            done = Self::step_as(
                by,
                &home,
                OsStr::new(name),
                Known::node(*inner_id),
                Step::Rename(&staging.dir, OsStr::new(to)),
            );
            if done.is_err() {
                break;
            }
            out.push((*name, *inner_id, *to, *goes));
        }
        let done = done
            .and_then(|()| Self::step_as(by, folder, entry, Known::folder(id, &[]), Step::Rmdir));
        match done {
            Ok(()) => {
                for (_, inner_id, to, goes) in &out {
                    if *goes {
                        Self::step_as(
                            by,
                            &staging.dir,
                            OsStr::new(to),
                            Known::node(*inner_id),
                            Step::Remove,
                        )?;
                    }
                }
                Ok(())
            }
            // A resume's lock (the unlock's control, C2-11, or the session's flag) stops it
            // as a crash does: nothing more is asked, and what it took
            // out of the home stays in staging. The next unlock resumes the record again; a
            // folder delete's content folder, emptied, then goes by rmdir at the record's
            // ID's path (C1R14-01), and staging closes by U3's rule (round 12).
            Err(Error::Locked) => Err(Error::Locked),
            // S2 (round 11): the folder stays exactly as it was found, every inner file taken
            // out goes back into it (also a shortened home's CONTENTS, so the name reads).
            Err(_) => {
                let mut back = Ok(());
                for (name, inner_id, to, _) in out.iter().rev() {
                    back = back.and(Self::step_as(
                        by,
                        &staging.dir,
                        OsStr::new(to),
                        Known::node(*inner_id),
                        Step::Rename(&home, OsStr::new(name)),
                    ));
                }
                back.and(Self::sync_as(by, &home))?;
                Err(Error::Uncertain)
            }
        }
    }

    /// S6 (round 11): one cleanup step of a helper the stop and the resume share, as a
    /// resume's (`Some`: it asks the lock before it moves) or as a stopped call's own
    /// (`None`: it asks nothing). The stopped call's handle is named only as the step's
    /// own first argument.
    #[track_caller]
    fn step_as(
        by: Option<Fwd<'_>>,
        dir: &File,
        name: &OsStr,
        known: Known<'_>,
        what: Step<'_>,
    ) -> Result<(), Error> {
        match by {
            Some(fwd) => custody::step(fwd, dir, name, known, what),
            None => custody::step(Undo, dir, name, known, what),
        }
    }

    /// [`Vault::step_as`] for a sync.
    #[track_caller]
    fn sync_as(by: Option<Fwd<'_>>, dir: &File) -> Result<(), Error> {
        match by {
            Some(fwd) => custody::sync(fwd, dir),
            None => custody::sync(Undo, dir),
        }
    }

    /// S3 (round 11): the one stop of every change that ends before its Done record, a
    /// lock's or any other failure, with its own `cause`. The record is sealed Aborted
    /// first, so a crash among the put backs leaves an Aborted record (R4); a seal that
    /// fails runs nothing, the folder stays as the call left it, which the unsealed record
    /// matches, and the answer is [`Error::Uncertain`] (D2). Then the put-back list runs
    /// last first, each entry by the exact inverse of its step, only to the place its node
    /// left (S1); then staging closes, which removes only the call's own made nodes (S2).
    /// A new folder's own content folder (`content`: its ID and what the call made) goes
    /// before the list, emptied in place, and only then its node (R2). When a put back
    /// cannot run, nothing more moves: that entry and every one after it stay, staging is
    /// not closed (its taken and made nodes stay), the record stays Aborted with its copies,
    /// and the answer is [`Error::Uncertain`] (S2); otherwise `cause`.
    fn stop(
        &self,
        keys: &MasterKeys,
        staging: &mut Staging,
        record: &mut Record,
        cause: Error,
        content: Option<(&[u8], &MadeContent)>,
    ) -> Error {
        if record.seal(keys).is_err() {
            return Error::Uncertain;
        }
        #[cfg(test)]
        show_next(staging);
        if let Err(e) = hit("stop.after_seal") {
            return e;
        }
        let first = match content {
            Some((id, made)) => {
                self.remove_content_dir(keys, id, None, Some(made), Some(&*staging))
            }
            None => Ok(()),
        };
        let back = first.and_then(|()| Self::run_back(staging, 0));
        if crashed() {
            return cause;
        }
        if back.is_err() {
            // S2: a put back that cannot run moves nothing more; staging is not closed.
            return Error::Uncertain;
        }
        self.settle(staging, Err::<(), _>(cause))
            .err()
            .unwrap_or(cause)
    }

    /// F-436: a cancel is answered first. The copies of a write that stopped before it was
    /// whole prove nothing and go after the answer, by [`Vault::tidy`]: at the next
    /// operation, at lock, when the session ends, or when the caller asks. A crash before
    /// then leaves a record `resume` drops as it drops any incomplete one.
    fn put_off(&self, staging: Staging, record: Record) {
        self.leftovers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Leftover { staging, record });
    }

    /// Removes what cancelled writes left (F-436): their incomplete copies, then each
    /// staging folder when it holds nothing else. Anything planted there stays.
    ///
    /// # Errors
    /// [`Error::Uncertain`] when a staging folder held something this session did not
    /// make, in this removal or in one another caller (the next change, a lock) ran since
    /// the last answer (C1R2-03).
    pub fn tidy(&self) -> Result<(), Error> {
        self.tidy_now();
        if self.unproven.swap(false, Ordering::SeqCst) {
            Err(Error::Uncertain)
        } else {
            Ok(())
        }
    }

    /// The removal for every caller; what it cannot prove is kept for the next
    /// [`Vault::tidy`]. The list stays held until the removal ends, so a caller that
    /// finds it empty finds every earlier removal's result too.
    pub(crate) fn tidy_now(&self) {
        let mut left = self
            .leftovers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        #[cfg(feature = "test-tidy-gate")]
        if !left.is_empty() {
            crate::tidy_gate::pass();
        }
        for item in left.drain(..) {
            self.drop_incomplete(&item.record);
            if self.close_staging(&item.staging, false).is_err() {
                self.unproven.store(true, Ordering::SeqCst);
            }
        }
    }

    /// A new file with new content at `stored` in `folder`, whichever way it is stored. Once
    /// published it is on the put-back list (C1R8-01): a stop at its syncs, or at any lock
    /// point after them before the Done record, takes it back by the exact inverse of this
    /// step. A shortened publish stopped before its home is published puts the version back
    /// at its staged name itself, and the home it made goes (C1).
    fn publish(
        &self,
        staging: &mut Staging,
        name: &'static str,
        folder: &File,
        stored: &Stored,
    ) -> Result<(), Error> {
        self.still_allowed()?;
        let fwd = self.fwd();
        let from = OsStr::new(name);
        let id = id_in(&staging.dir, from)?;
        // V1 (round 13): only the node this call made or took under that name, or the one a
        // resume proved by its digest, is published; never one found there.
        if !staging.own.iter().any(|o| o.name == name && o.id == id) {
            return Err(Error::Changed);
        }
        let ours = staging.made_here(name).is_some();
        let (here, there) = (dup(&staging.dir)?, dup(folder)?);
        match stored {
            Stored::Plain(entry) => {
                let entry = OsStr::new(entry);
                fwd.rename_new(&staging.dir, from, folder, entry)
                    .map_err(|e| taken(&e))?;
                staging.back.push(Back::Rename {
                    from: (here, from.to_owned()),
                    to: (there, entry.to_owned()),
                    id,
                });
            }
            Stored::Short { deflated, inflated } => {
                let (home, home_id, inflated_id) = self.short_home(staging, inflated)?;
                fwd.rename_new(&staging.dir, from, &home, OsStr::new(CONTENTS))
                    .map_err(|e| io(&e))?;
                if ours {
                    staging.inner(HOME, home_id, CONTENTS, id);
                }
                let published = fwd.sync(&home).and_then(|()| {
                    fwd.rename_new(&staging.dir, OsStr::new(HOME), folder, OsStr::new(deflated))
                });
                if let Err(e) = published {
                    // Taken, or stopped: the version goes back to its staged name, whole,
                    // and the home this call made goes (C1R7-01 (b), (c)).
                    Self::unpublish(staging, &home, home_id, inflated_id, id, from)?;
                    return Err(taken(&e));
                }
                staging.back.push(Back::Short {
                    folder: there,
                    entry: OsString::from(deflated),
                    home: home_id,
                    candidate: name,
                    id,
                    inflated: inflated_id,
                });
            }
        }
        fwd.sync(folder)
            .and_then(|()| fwd.sync(&staging.dir))
            .map_err(|e| io(&e))
    }

    /// A shortened publish stopped before its home went into the tree: the version back
    /// to its staged name `from`, whole, then the home this call made, each by the cleanup
    /// step (R1).
    fn unpublish(
        staging: &mut Staging,
        home: &File,
        home_id: Id,
        inflated_id: Id,
        id: Id,
        from: &OsStr,
    ) -> Result<(), Error> {
        custody::step(
            Undo,
            home,
            OsStr::new(CONTENTS),
            Known::node(id),
            Step::Rename(&staging.dir, from),
        )?;
        let left = [(INFLATED, inflated_id)];
        custody::step(
            Undo,
            &staging.dir,
            OsStr::new(HOME),
            Known::folder(home_id, &left),
            Step::Clear,
        )?;
        staging.own.retain(|o| !(o.name == HOME && o.id == home_id));
        Ok(())
    }

    /// A shortened node's folder, whole except for its object, in staging, with its
    /// identity.
    /// The identity of its INFLATED, from the handle that wrote it, is recorded with it
    /// (R1).
    fn short_home(&self, staging: &mut Staging, inflated: &str) -> Result<(File, Id, Id), Error> {
        let fwd = self.fwd();
        fwd.mkdir(&staging.dir, OsStr::new(HOME), 0o700)
            .map_err(|e| io(&e))?;
        let home = open_dir_in(&staging.dir, OsStr::new(HOME)).map_err(|e| io(&e))?;
        let id = identity(&info_of(&home).map_err(|e| io(&e))?);
        staging.made(HOME, id, Vec::new());
        let mut made = None;
        let written = write_new(fwd, &home, INFLATED, inflated.as_bytes(), &mut made);
        if let Some(made) = made {
            staging.inner(HOME, id, INFLATED, made);
        }
        let inflated_id = written?;
        Ok((home, id, inflated_id))
    }

    /// FIL-06.2: no two items for one name, as the disk may see it. An exact stored match
    /// is one lookup; a fold looks at every proven name, at most 10,000, and asks for the
    /// lock before each (C1R4-01). It runs before its caller changes anything.
    fn refuse_collision(
        &self,
        keys: &MasterKeys,
        folder: &File,
        parent: &[u8],
        name: &str,
        skip: Option<&Stored>,
    ) -> Result<(), Error> {
        let wanted = names::fold(name);
        // One scan per new name; a sorted local index if a folder of 10,000
        // items is written to often.
        count_name_read();
        let raw = self.fwd().names(folder, MAX_CHILDREN).map_err(|e| io(&e))?;
        if raw.len() > MAX_CHILDREN {
            return Err(Error::Open);
        }
        for entry in raw {
            self.entry_allowed()?;
            hit("scan.work")?;
            if entry == BACKUP {
                continue;
            }
            if skip.is_some_and(|s| OsStr::new(s.entry()) == entry) {
                continue;
            }
            let row = self.classify(keys, folder, parent, &entry)?;
            if row
                .name
                .is_some_and(|n| names::fold(n.expose()).expose() == wanted.expose())
            {
                return Err(Error::Exists);
            }
        }
        Ok(())
    }

    /// FIL-05.6's preflight: whether `name` may be created in `parent` now, by the rules a
    /// create uses (FIL-06.2): true when free, false when an item has that name as the
    /// disk may see it. Nothing changes.
    ///
    /// # Errors
    /// [`Error::Name`] for a name that is not safe here; [`Error::Changed`],
    /// [`Error::Locked`], [`Error::Open`], [`Error::Io`].
    pub fn name_free(&self, parent: &Node, name: &str) -> Result<bool, Error> {
        let turn = self.reading()?;
        let keys = turn.keys()?;
        self.bound(keys, parent)?;
        let parent_id = self.dir_id_of(parent)?;
        let clear = names::check_new(name)?;
        let folder = self.content_dir(keys, parent_id)?;
        match self.refuse_collision(keys, &folder, parent_id, clear.expose(), None) {
            Ok(()) => Ok(true),
            Err(Error::Exists) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// FIL-05.6's preflight of a whole add, by the rule a create uses (FIL-06.2): for each
    /// of `names` in order, `Ok(true)` when it is free in `parent` and among the names
    /// before it, `Ok(false)` when an item there or an earlier name of the batch has it as
    /// the disk may see it, and `Err(Error::Name)` for a name that is not safe here. The
    /// parent's names are read once, so the cost is the names plus the items (C1R2-01,
    /// C1R2-04). The batch is as long as the user chose, so a lock stops it at the next
    /// name (C1R5-01). Nothing changes.
    ///
    /// # Errors
    /// [`Error::Changed`], [`Error::Locked`], [`Error::Open`], [`Error::Io`].
    pub fn names_free(
        &self,
        parent: &Node,
        names: &[&str],
    ) -> Result<Vec<Result<bool, Error>>, Error> {
        // Declared before the turn, so freed after it ends (C1R5-01, C1R6-02): the folded
        // names (the folder's, then each free chosen name) and the answers.
        let mut seen: Held<BTreeSet<Folded>> = Held::new("batch.seen");
        let mut free: Held<Vec<Result<bool, Error>>> = Held::new("batch.free");
        let turn = self.reading()?;
        let keys = turn.keys()?;
        self.bound(keys, parent)?;
        let parent_id = self.dir_id_of(parent)?;
        let folder = self.content_dir(keys, parent_id)?;
        self.folded_names(keys, &folder, parent_id, &mut seen)?;
        // Room for every answer first, so the answers never grow under the turn.
        free.reserve(names.len());
        for name in names {
            self.entry_allowed()?;
            hit("free.work")?;
            free.push(
                names::check_new(name)
                    .map(|clear| seen.insert(Folded(names::fold(clear.expose())))),
            );
        }
        Ok(std::mem::take(&mut *free))
    }

    /// Every proven name in `folder` as the disk may see it, into `seen`: one read of at
    /// most 10,000 items, asking for the lock before each (C1R4-01).
    fn folded_names(
        &self,
        keys: &MasterKeys,
        folder: &File,
        parent: &[u8],
        seen: &mut BTreeSet<Folded>,
    ) -> Result<(), Error> {
        count_name_read();
        let raw = self.fwd().names(folder, MAX_CHILDREN).map_err(|e| io(&e))?;
        if raw.len() > MAX_CHILDREN {
            return Err(Error::Open);
        }
        for entry in &raw {
            self.entry_allowed()?;
            hit("folded.work")?;
            if *entry == BACKUP {
                continue;
            }
            if let Some(name) = self.classify(keys, folder, parent, entry)?.name {
                seen.insert(Folded(names::fold(name.expose())));
            }
        }
        Ok(())
    }

    /// Keep Both (FIL-05.6): `name` when it is free in `parent`, else the first free of
    /// "stem 2.ext" to "stem 100.ext". The stem is cut at a whole character so the name
    /// fits [`MAX_NAME`] bytes, as GNOME Files numbers a copy (C1R2-09); a name starting
    /// with its only dot has no extension (".env 2"). One read of the parent.
    ///
    /// # Errors
    /// [`Error::Name`] for a name that is not safe here; [`Error::Exists`] when none is
    /// free; others as [`Vault::names_free`].
    pub fn kept_name(&self, parent: &Node, name: &str) -> Result<SecretString, Error> {
        let clear = names::check_new(name)?;
        let whole = clear.expose();
        let (stem, ext) = match whole.rfind('.') {
            Some(at) if at > 0 => whole.split_at(at),
            _ => (whole, ""),
        };
        let mut candidates = vec![SecretString::from(whole)];
        candidates.extend((2..=KEEP_BOTH_MAX).filter_map(|n| numbered(stem, ext, n)));
        let all: Vec<&str> = candidates.iter().map(SecretString::expose).collect();
        let free = self.names_free(parent, &all)?;
        for (candidate, free) in candidates.into_iter().zip(free) {
            if free? {
                return Ok(candidate);
            }
        }
        Err(Error::Exists)
    }

    /// Creates a file with a new name (FIL-06.6): it never replaces an existing one.
    /// `expected_len` is the plaintext size the checks ran on; other input stops.
    ///
    /// # Errors
    /// [`Error::Name`], [`Error::Exists`], [`Error::Recovery`], [`Error::Space`],
    /// [`Error::Budget`], [`Error::Input`], [`Error::Cancelled`], [`Error::Locked`],
    /// [`Error::Busy`], [`Error::Io`], [`Error::Uncertain`].
    pub fn create_file(
        &self,
        parent: &Node,
        name: &str,
        input: &mut dyn Read,
        expected_len: u64,
        control: Control<'_>,
    ) -> Result<Node, Error> {
        let turn = self.exclusive()?;
        let keys = turn.keys()?;
        self.swap_checked()?;
        self.bound(keys, parent)?;
        let parent_id = self.dir_id_of(parent)?;
        let clear = names::check_new(name)?;
        let folder = self.content_dir(keys, parent_id)?;
        self.refuse_collision(keys, &folder, parent_id, clear.expose(), None)?;
        let stored = Stored::of(keys, parent_id, clear.expose(), self.threshold)?;
        let stored_len = content::stored_len(expected_len)?;
        let mut record = self.begin(
            keys,
            OpKind::Create,
            parent_id,
            &stored,
            stored_len,
            stored_len,
        )?;
        let mut staging = self.stage_for(keys, &mut record)?;
        hit("create.after_journal")?;
        let sealed =
            self.seal_to_staging(keys, &mut staging, &record, input, expected_len, control);
        let done = match sealed {
            Ok((digest, _)) => {
                match self.finish_create(keys, &mut staging, &mut record, &folder, &stored, digest)
                {
                    // C1R8-01, S3: up to its Done record, a lock or any other failure ends
                    // through the one stop, which puts the node back; the ciphertext stays
                    // for review.
                    Err(e) if !crashed() => {
                        return Err(self.stop(keys, &mut staging, &mut record, e, None));
                    }
                    done => done,
                }
            }
            Err(Error::Cancelled) if !crashed() => {
                self.put_off(staging, record);
                return Err(Error::Cancelled);
            }
            Err(e) => {
                if !crashed() {
                    self.drop_incomplete(&record);
                }
                Err(e)
            }
        };
        let node = self.settle(
            &staging,
            done.map(|()| self.node(parent_id, stored, Kind::File, None)),
        )?;
        Ok(node)
    }

    fn finish_create(
        &self,
        keys: &MasterKeys,
        staging: &mut Staging,
        record: &mut Record,
        folder: &File,
        stored: &Stored,
        digest: Digest,
    ) -> Result<(), Error> {
        let fwd = self.fwd();
        record.journal.new = Some(digest);
        record.set_state(keys, OpState::Staged, fwd)?;
        hit("create.after_stage")?;
        self.publish(staging, STAGED, folder, stored)?;
        hit("create.after_publish")?;
        record.set_state(keys, OpState::Published, fwd)?;
        // The commit (C1R8-01): a stop at this save still puts the node back.
        record.set_state(keys, OpState::Done, fwd)
    }

    /// New content for a file (FIL-06.6, FIL-06.11): `base` is the version the edit started
    /// from. The current version and the new one are durable here first. If storage holds
    /// anything else, or nothing, the edit is kept beside it: nothing is replaced.
    ///
    /// # Errors
    /// As [`Vault::create_file`]; [`Error::Conflict`] when a reserved name is taken by
    /// different data, with every copy kept.
    pub fn update_file(
        &self,
        node: &Node,
        base: &Digest,
        input: &mut dyn Read,
        expected_len: u64,
        control: Control<'_>,
    ) -> Result<Saved, Error> {
        let turn = self.exclusive()?;
        let keys = turn.keys()?;
        self.swap_checked()?;
        self.bound(keys, node)?;
        if node.kind != Kind::File {
            return Err(Error::Open);
        }
        let stored = node.stored.as_ref().ok_or(Error::Open)?;
        let folder = self.content_dir(keys, &node.parent)?;
        let new_len = content::stored_len(expected_len)?;
        let base_len = match self.place_of(&folder, stored, Kind::File) {
            Ok((dir, name)) => info_in(&dir, &name).map_or(0, |i| i.size),
            Err(_) => 0,
        };
        let keep = new_len.checked_add(base_len).ok_or(Error::Recovery)?;
        let mut record = self.begin(keys, OpKind::Update, &node.parent, stored, keep, new_len)?;
        let mut staging = self.stage_for(keys, &mut record)?;
        let done = self.update_steps(
            keys,
            &mut staging,
            &mut record,
            &folder,
            stored,
            *base,
            input,
            expected_len,
            control,
        );
        if let Err(e) = done {
            if crashed() {
                return Err(e);
            }
            if record.journal.new.is_none() && e == Error::Cancelled {
                self.put_off(staging, record);
                return Err(e);
            }
            if record.journal.new.is_some() {
                // C1R8-01, R4, S3: up to its Done record a lock or any other failure, also
                // after Published, ends through the one stop: the record sealed, then every
                // change put back, the swap included, last first.
                return Err(self.stop(keys, &mut staging, &mut record, e, None));
            }
            self.drop_incomplete(&record);
            return self.settle(&staging, Err(e));
        }
        // C1-04: the update is committed, however its staging folder closes.
        self.note_known(&record.journal, true);
        self.settle(&staging, done)
    }

    /// FIL-06.9 (RT-1): a committed update's record (an update, Done) makes its base known
    /// older at its name while the record, which keeps both copies, is there; `keep` false
    /// forgets it, when the last record that says so goes (C1-05). At most [`MAX_KNOWN`]
    /// are known.
    fn note_known(&self, journal: &Journal, keep: bool) {
        let (OpKind::Update, OpState::Done, Some(base)) =
            (journal.kind, journal.state, journal.base)
        else {
            return;
        };
        let key = (
            journal.parent.clone(),
            journal.stored.entry().to_owned(),
            base,
        );
        let mut known = self
            .known_older
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let records = known.get(&key).copied().unwrap_or(0);
        if keep && (records > 0 || known.len() < MAX_KNOWN) {
            known.insert(key, records.saturating_add(1));
        } else if !keep && records > 1 {
            known.insert(key, records.saturating_sub(1));
        } else if !keep {
            known.remove(&key);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn update_steps(
        &self,
        keys: &MasterKeys,
        staging: &mut Staging,
        record: &mut Record,
        folder: &File,
        stored: &Stored,
        base: Digest,
        input: &mut dyn Read,
        expected_len: u64,
        control: Control<'_>,
    ) -> Result<Saved, Error> {
        // The current version first, in the recovery store (FIL-06.6).
        let current = self.keep_base(keys, record, folder, stored, Kind::File, &no_ask)?;
        hit("update.after_base")?;
        let (digest, _) =
            self.seal_to_staging(keys, staging, record, input, expected_len, control)?;
        let fwd = self.fwd();
        record.journal.new = Some(digest);
        record.set_state(keys, OpState::Staged, fwd)?;
        hit("update.after_stage")?;
        hit("update.before_swap")?;
        let unchanged = |c: &Copied| {
            c.digest == base
                && self
                    .place_of(folder, stored, Kind::File)
                    .is_ok_and(|(dir, name)| info_in(&dir, &name).is_ok_and(|now| now == c.source))
        };
        let Some(current) = current.filter(unchanged) else {
            // Different, missing, or changed since the copy: the edit is kept as a
            // conflict, and what storage holds stays (FIL-06.11).
            record.journal.kind = OpKind::Admit;
            record.save(keys, fwd)?;
            let outcome =
                self.admit_steps(keys, staging, record, folder, stored, STAGED, digest, None)?;
            record.set_state(keys, OpState::Done, fwd)?;
            return Ok(Saved { outcome, digest });
        };
        let outcome = self.swap_in_new(keys, staging, record, folder, stored, &current)?;
        record.set_state(keys, OpState::Done, fwd)?;
        Ok(Saved { outcome, digest })
    }

    /// Moves the staged version into place at once, then looks at what came out.
    #[allow(clippy::too_many_arguments)]
    fn swap_in_new(
        &self,
        keys: &MasterKeys,
        staging: &mut Staging,
        record: &mut Record,
        folder: &File,
        stored: &Stored,
        current: &Copied,
    ) -> Result<Outcome, Error> {
        self.still_allowed()?;
        let fwd = self.fwd();
        let (dir, name) = self.place_of(folder, stored, Kind::File)?;
        // The new version this call made (C2): every put back of it is bound to it.
        let new_id = staging.made_here(STAGED).ok_or(Error::Io)?;
        let (here, there) = (dup(&staging.dir)?, dup(&dir)?);
        let swapped = hit("update.swap").and_then(|()| {
            fwd.swap(&staging.dir, OsStr::new(STAGED), &dir, &name)
                .map_err(|e| io(&e))
        });
        match swapped {
            Ok(()) => {
                // What came out is the user's (or another writer's): taken, so until the
                // Done record its one way back is the swap back (S1).
                let out = id_in(&staging.dir, OsStr::new(STAGED))?;
                staging.back.push(Back::Swap {
                    dir: there,
                    name: name.clone(),
                    id: new_id,
                    out,
                });
                staging.took(STAGED, out, Vec::new());
            }
            Err(cause) => {
                // Only a volume without the call is a reason to go the other way, still
                // exclusive at both steps; never a replace, a truncate or a direct write.
                // The cause first: a lock asks no probe (C1R7-01).
                if cause != Error::Io || !self.swap_unsupported(&dir, &name)? {
                    return Err(cause);
                }
                // Each of the three renames goes on the list as it lands (C1R8-01).
                let old_id = id_in(&dir, &name)?;
                let aside = OsString::from(ASIDE);
                let staged = OsString::from(STAGED);
                fwd.rename_new(&dir, &name, &staging.dir, &aside)
                    .map_err(|e| io(&e))?;
                staging.back.push(Back::Rename {
                    from: (dup(&dir)?, name.clone()),
                    to: (dup(&here)?, aside.clone()),
                    id: old_id,
                });
                staging.took(ASIDE, old_id, Vec::new());
                fwd.rename_new(&staging.dir, &staged, &dir, &name)
                    .map_err(|e| taken(&e))?;
                staging.back.push(Back::Rename {
                    from: (dup(&here)?, staged.clone()),
                    to: (dup(&dir)?, name.clone()),
                    id: new_id,
                });
                fwd.rename_new(&staging.dir, &aside, &staging.dir, &staged)
                    .map_err(|e| io(&e))?;
                staging.back.push(Back::Rename {
                    from: (dup(&here)?, aside),
                    to: (here, staged),
                    id: old_id,
                });
                staging.own.retain(|o| !(o.name == ASIDE && o.id == old_id));
                staging.took(STAGED, old_id, Vec::new());
            }
        }
        fwd.sync(&dir).map_err(|e| io(&e))?;
        fwd.sync(&staging.dir).map_err(|e| io(&e))?;
        hit("update.after_swap")?;
        record.set_state(keys, OpState::Published, fwd)?;
        // What came out must be the version captured. Anything else is another writer's,
        // and is kept by the rule, whole (FIL-06.11). What is proven the copy kept goes
        // only after the Done record, by `close_staging` (C1R8-01): its identity is the
        // handle's that proved it (C2).
        let out = OsStr::new(STAGED);
        let (file, info) = open_object(&staging.dir, out)?;
        let (came_out, _) = self.digest_of(&file, info.size, &no_ask)?;
        if came_out == current.digest {
            hit("update.after_old_removed")?;
            return Ok(Outcome::Replaced);
        }
        self.admit_steps(
            keys, staging, record, folder, stored, STAGED, came_out, None,
        )?;
        Ok(Outcome::KeptBoth)
    }

    fn swap_unsupported(&self, dir: &File, name: &OsStr) -> Result<bool, Error> {
        #[cfg(test)]
        if crate::tests::swap_says_unsupported() {
            return Ok(true);
        }
        // Probe with the two names the same: a volume with the call answers at once.
        match self.fwd().swap(dir, name, dir, name) {
            Err(e) if store::refused(&e) => Err(Error::Locked),
            probed => Ok(matches!(
                probed,
                Err(e) if e.kind() == std::io::ErrorKind::Unsupported
            )),
        }
    }

    /// A verified copy of the current object as this record's `base`, or `None` if it is
    /// gone. A hostile object stops the change. `ask` false at a block cancels it.
    fn keep_base(
        &self,
        keys: &MasterKeys,
        record: &mut Record,
        folder: &File,
        stored: &Stored,
        kind: Kind,
        ask: Ask<'_>,
    ) -> Result<Option<Copied>, Error> {
        let (dir, name) = match self.place_of(folder, stored, kind) {
            Ok(place) => place,
            Err(Error::Open) if matches!(info_in(folder, OsStr::new(stored.entry())), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        if matches!(info_in(&dir, &name), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound) {
            return Ok(None);
        }
        let fwd = self.fwd();
        let mut copy = fwd
            .create(&record.dir, OsStr::new(BASE), 0o600)
            .map_err(|e| io(&e))?;
        record.note_copy(BASE, &copy)?;
        let mut go = |_: Phase, _: u64| ask().is_ok();
        let mut gate = self.gate(&mut go, Phase::Capture);
        let copied = match copy_verified(&dir, &name, &mut copy, &mut gate)
            .and_then(|copied| fwd.sync(&copy).map(|()| copied).map_err(|e| io(&e)))
        {
            Ok(copied) => copied,
            Err(e) => {
                // C1R7-01 (A)(2): the base this call made goes with its stop or failure,
                // so a sealed record never names a copy that is not whole; by its proof
                // (R1), or it stays and the next tidy says so.
                drop(copy);
                if record.remove_own(BASE).is_err() {
                    self.unproven.store(true, Ordering::SeqCst);
                }
                return Err(e);
            }
        };
        // Named at once: a seal from here keeps the whole copy for review.
        record.journal.base = Some(copied.digest);
        self.note_kept(copied.len);
        fwd.sync(&record.dir).map_err(|e| io(&e))?;
        record.save(keys, fwd)?;
        Ok(Some(copied))
    }

    /// Keep Both (FIL-06.10). The original name always holds the smallest digest of the
    /// versions seen; every other is `conflict-<digest>.bin`, its ciphertext moved byte
    /// for byte; byte-identical versions are one. So any arrival order gives the same set.
    /// A reserved name taken by different data stops here, with everything kept. With a
    /// `resumed` look (a resume, V1 round 13) the version at the user's name is never moved,
    /// since nothing in the record proves it, nor read past that look's lengths (C2-01):
    /// [`Error::Uncertain`] instead.
    #[allow(clippy::too_many_arguments)]
    fn admit_steps(
        &self,
        keys: &MasterKeys,
        staging: &mut Staging,
        record: &Record,
        folder: &File,
        original: &Stored,
        candidate: &'static str,
        digest: Digest,
        resumed: Option<Look<'_>>,
    ) -> Result<Outcome, Error> {
        let parent = record.journal.parent.clone();
        let look = resumed.unwrap_or(WHOLE);
        let current = match self.current_at(folder, original, look)? {
            Found::Version(current, _) => current,
            Found::Other => return Err(Error::Uncertain),
            Found::Nothing => {
                self.publish(staging, candidate, folder, original)?;
                return Ok(Outcome::Replaced);
            }
        };
        if current == digest {
            let (dir, name) = self.place_of(folder, original, Kind::File)?;
            let same = same_bytes(
                self.fwd(),
                &open_object(&dir, &name)?.0,
                &open_object(&staging.dir, OsStr::new(candidate))?.0,
                &|| self.block_done().and_then(|()| (look.ask)()),
            )?;
            return if same {
                Ok(Outcome::Identical)
            } else {
                Err(Error::Conflict)
            };
        }
        if digest < current {
            if resumed.is_some() {
                return Err(Error::Uncertain);
            }
            let home = Stored::of(keys, &parent, &conflict_name(&current), self.threshold)?;
            let moved =
                self.switch_home(staging, folder, original, folder, &home, Kind::File, None);
            match moved {
                Ok(()) => {}
                Err(Error::Exists) => {
                    // Already kept under its name. Only byte-identical data goes.
                    let (kept_dir, kept_name) = self.place_of(folder, &home, Kind::File)?;
                    let kept = open_object(&kept_dir, &kept_name)?.0;
                    self.remove_duplicate(staging, folder, original, &kept)?;
                }
                Err(e) => return Err(e),
            }
            // The old version moved, or went into staging as a duplicate: both are on the
            // put-back list until the Done record (C1R8-01).
            hit("admit.after_move_old")?;
            self.publish(staging, candidate, folder, original)?;
            return Ok(Outcome::KeptBoth);
        }
        let home = Stored::of(keys, &parent, &conflict_name(&digest), self.threshold)?;
        match self.publish(staging, candidate, folder, &home) {
            Ok(()) => Ok(Outcome::KeptBoth),
            Err(Error::Exists) => {
                let (kept_dir, kept_name) = self.place_of(folder, &home, Kind::File)?;
                let kept = open_object(&kept_dir, &kept_name)?.0;
                let cand = open_object(&staging.dir, OsStr::new(candidate))?.0;
                let go = || self.block_done().and_then(|()| (look.ask)());
                if same_bytes(self.fwd(), &kept, &cand, &go)? {
                    Ok(Outcome::Identical)
                } else {
                    Err(Error::Conflict)
                }
            }
            Err(e) => Err(e),
        }
    }

    /// What `look` finds at the file name `stored` in `folder`.
    fn current_at(&self, folder: &File, stored: &Stored, look: Look<'_>) -> Result<Found, Error> {
        match self.place_of(folder, stored, Kind::File) {
            Ok((dir, name)) => self.found_at(&dir, &name, look),
            Err(Error::Open) => Ok(Found::Nothing),
            Err(e) => Err(e),
        }
    }

    /// Takes the file node at `stored` when its bytes equal `kept`, a copy kept under
    /// another name. The node goes aside into this operation's staging first, in one
    /// atomic step that takes whatever is there now, and only there is it compared: a
    /// version another writer put at the name meanwhile goes back whole and the answer is a
    /// conflict. No name in the folder is looked at and then unlinked (F-340). One that is
    /// the same is owned there, bound to the handle the comparison read, and goes only
    /// after the Done record (C1R8-01, C2); until then a stop puts it back.
    fn remove_duplicate(
        &self,
        staging: &mut Staging,
        folder: &File,
        stored: &Stored,
        kept: &File,
    ) -> Result<(), Error> {
        hit("admit.before_duplicate")?;
        self.still_allowed()?;
        let fwd = self.fwd();
        let (entry, dup) = (OsStr::new(stored.entry()), OsStr::new(DUPLICATE));
        let (back_from, back_to) = (self::dup(folder)?, self::dup(&staging.dir)?);
        fwd.rename_new(folder, entry, &staging.dir, dup)
            .map_err(|e| io(&e))?;
        // On the put-back list at once (R4): a stop seals first, then puts it back.
        let id = id_in(&staging.dir, dup)?;
        let mark = staging.back.len();
        staging.back.push(Back::Rename {
            from: (back_from, entry.to_owned()),
            to: (back_to, dup.to_owned()),
            id,
        });
        fwd.sync(folder).map_err(|e| io(&e))?;
        let (dir, name) = self.aside_object(staging, stored, DUPLICATE)?;
        // C1R3-01: a lock stops the comparison at the next block; the stop puts it back.
        let object = open_object(&dir, &name)?.0;
        let same = same_bytes(fwd, kept, &object, &|| self.block_done())?;
        if !same {
            // Another version: back whole, by the cleanup step (R1), and a conflict.
            Self::run_back(staging, mark)?;
            return Err(Error::Conflict);
        }
        let proof = identity(&info_of(&object).map_err(|e| io(&e))?);
        let inner = if matches!(stored, Stored::Short { .. }) {
            let mut inner = inner_ids(&dir, &[INFLATED])?;
            inner.push((CONTENTS, proof));
            inner
        } else {
            Vec::new()
        };
        staging.took(DUPLICATE, id, inner);
        Ok(())
    }

    /// Admits a version seen elsewhere, a provider's conflict copy say, as raw ciphertext:
    /// it is proven whole under this folder's keys first, a suffix is never believed
    /// (FIL-06.11), then kept by the rule of FIL-06.10.
    ///
    /// # Errors
    /// [`Error::Open`] for a version that does not prove itself, with nothing kept; others
    /// as [`Vault::update_file`].
    pub fn admit_version(
        &self,
        parent: &Node,
        name: &str,
        ciphertext: &mut dyn Read,
        expected_stored_len: u64,
        control: Control<'_>,
    ) -> Result<Saved, Error> {
        let turn = self.exclusive()?;
        let keys = turn.keys()?;
        self.swap_checked()?;
        self.bound(keys, parent)?;
        let parent_id = self.dir_id_of(parent)?;
        let clear = names::check_new(name)?;
        let folder = self.content_dir(keys, parent_id)?;
        let stored = Stored::of(keys, parent_id, clear.expose(), self.threshold)?;
        content::plan(expected_stored_len)?;
        let mut record = self.begin(
            keys,
            OpKind::Admit,
            parent_id,
            &stored,
            expected_stored_len,
            expected_stored_len,
        )?;
        let mut staging = self.stage_for(keys, &mut record)?;
        let mut gate = self.gate(control, Phase::Capture);
        let done = self.admit_copy(
            keys,
            &mut staging,
            &mut record,
            &folder,
            &stored,
            ciphertext,
            expected_stored_len,
            &mut gate,
        );
        if done == Err(Error::Cancelled) && !crashed() && record.journal.new.is_none() {
            self.put_off(staging, record);
            return Err(Error::Cancelled);
        }
        if done.is_err() && !crashed() && record.journal.new.is_none() {
            self.drop_incomplete(&record);
        } else if let Err(e) = done
            && !crashed()
        {
            // C1R8-01, R4, S3: up to its Done record a lock or any other failure ends
            // through the one stop: sealed, then every change put back, last first.
            return Err(self.stop(keys, &mut staging, &mut record, e, None));
        }
        self.settle(&staging, done)
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_copy(
        &self,
        keys: &MasterKeys,
        staging: &mut Staging,
        record: &mut Record,
        folder: &File,
        stored: &Stored,
        ciphertext: &mut dyn Read,
        expected: u64,
        gate: &mut Gate<'_>,
    ) -> Result<Saved, Error> {
        let fwd = self.fwd();
        let mut staged = fwd
            .create(&staging.dir, OsStr::new(STAGED), 0o600)
            .map_err(|e| io(&e))?;
        staging.made(
            STAGED,
            identity(&info_of(&staged).map_err(|e| io(&e))?),
            Vec::new(),
        );
        let mut kept = fwd
            .create(&record.dir, OsStr::new(NEW), 0o600)
            .map_err(|e| io(&e))?;
        record.note_copy(NEW, &kept)?;
        let mut hasher = Hasher::new(Algorithm::Sha256);
        let mut block = vec![0u8; COMPARE_BLOCK];
        let mut total = 0u64;
        loop {
            let got = match fwd.read_into(ciphertext, &mut block) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io(&e)),
            };
            if got == 0 {
                break;
            }
            let part = block.get(..got).ok_or(Error::Io)?;
            total = total.saturating_add(u64::try_from(got).map_err(|_| Error::Io)?);
            if total > expected {
                return Err(Error::Input);
            }
            fwd.write(&mut staged, part).map_err(|e| io(&e))?;
            fwd.write(&mut kept, part).map_err(|e| io(&e))?;
            hasher.update(part);
            gate.pass(u64::try_from(got).map_err(|_| Error::Io)?)?;
        }
        if total != expected {
            return Err(Error::Input);
        }
        fwd.sync(&staged).map_err(|e| io(&e))?;
        fwd.sync(&kept).map_err(|e| io(&e))?;
        let reader = open_object(&staging.dir, OsStr::new(STAGED))?.0;
        self.prove_stored(keys, &reader, total)?;
        let digest = Digest::from_hash(hasher.finalize().expose())?;
        self.note_kept(total);
        record.journal.new = Some(digest);
        record.set_state(keys, OpState::Staged, fwd)?;
        hit("admit.after_stage")?;
        let outcome =
            self.admit_steps(keys, staging, record, folder, stored, STAGED, digest, None)?;
        record.set_state(keys, OpState::Done, fwd)?;
        Ok(Saved { outcome, digest })
    }

    /// Proves a whole stored file, with the plaintext thrown away.
    fn prove_stored(&self, keys: &MasterKeys, file: &File, len: u64) -> Result<(), Error> {
        let fwd = self.fwd();
        let plan = content::plan(len)?;
        let mut header = [0u8; content::HEADER];
        fwd.read_exact(file, &mut header, 0)
            .map_err(|e| store::or(&e, Error::Open))?;
        let (key, nonce) = content::open_header(keys, &header)?;
        let mut go = |_: Phase, _: u64| true;
        let mut gate = self.gate(&mut go, Phase::Validate);
        content::open_chunks(
            &key,
            &nonce,
            plan,
            self.workers_for(plan.chunks),
            &mut |at, room| {
                fwd.read_exact(file, room, at)
                    .map_err(|e| store::or(&e, Error::Open))
            },
            &mut gate,
            &mut |_| Ok(()),
        )
    }

    /// Makes a folder (FIL-04.10): its content folder and backup first, then its node.
    /// Until the node is there the folder is unreachable, and a crash leaves only what
    /// `resume` removes by its exact names.
    ///
    /// # Errors
    /// As [`Vault::create_file`].
    pub fn make_dir(&self, parent: &Node, name: &str) -> Result<Node, Error> {
        let turn = self.exclusive()?;
        let keys = turn.keys()?;
        self.swap_checked()?;
        self.bound(keys, parent)?;
        let parent_id = self.dir_id_of(parent)?;
        let clear = names::check_new(name)?;
        let folder = self.content_dir(keys, parent_id)?;
        self.refuse_collision(keys, &folder, parent_id, clear.expose(), None)?;
        let stored = Stored::of(keys, parent_id, clear.expose(), self.threshold)?;
        let id = random::uuid_v4().map_err(|_| Error::Io)?;
        let id = crate::format::uuid_text(&id).into_bytes();
        let mut record = self.begin(
            keys,
            OpKind::Mkdir,
            parent_id,
            &stored,
            0,
            JOURNAL_ALLOWANCE,
        )?;
        record.journal.dir_id = Some(id.clone());
        let mut staging = self.stage_for(keys, &mut record)?;
        let mut made = MadeContent::default();
        let done = self.make_dir_steps(
            keys,
            &mut staging,
            &mut record,
            &folder,
            &stored,
            &id,
            &mut made,
        );
        if let Err(e) = done {
            if crashed() {
                return Err(e);
            }
            // C1R8-01, C10, R4, S3: for any error, the one stop: the record is sealed Aborted
            // first (a failed seal runs no put back); then the content folder this call made
            // goes, emptied in place (R2), and the first-level folder above it stays
            // (F-1264); only then the node it published, emptied in place too. A content
            // folder that does not empty keeps its BACKUP, and the node stays: Uncertain.
            return Err(self.stop(
                keys,
                &mut staging,
                &mut record,
                e,
                Some((id.as_slice(), &made)),
            ));
        }
        self.settle(
            &staging,
            Ok(self.node(parent_id, stored, Kind::Dir, Some(id))),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn make_dir_steps(
        &self,
        keys: &MasterKeys,
        staging: &mut Staging,
        record: &mut Record,
        folder: &File,
        stored: &Stored,
        id: &[u8],
        made: &mut MadeContent,
    ) -> Result<(), Error> {
        let fwd = self.fwd();
        self.make_content_dir(keys, id, made)?;
        hit("mkdir.after_content")?;
        let (home, home_id) = match stored {
            Stored::Plain(_) => {
                fwd.mkdir(&staging.dir, OsStr::new(HOME), 0o700)
                    .map_err(|e| io(&e))?;
                let home = open_dir_in(&staging.dir, OsStr::new(HOME)).map_err(|e| io(&e))?;
                let home_id = identity(&info_of(&home).map_err(|e| io(&e))?);
                staging.made(HOME, home_id, Vec::new());
                (home, home_id)
            }
            Stored::Short { inflated, .. } => {
                let (home, home_id, _) = self.short_home(staging, inflated)?;
                (home, home_id)
            }
        };
        // What goes in is this call's own: its DIR_FILE is proven with the home as soon as
        // it is made, so a stop at its write or sync takes it too (C1).
        let mut dir_file = fwd
            .create(&home, OsStr::new(DIR_FILE), 0o600)
            .map_err(|e| io(&e))?;
        let dir_file_id = identity(&info_of(&dir_file).map_err(|e| io(&e))?);
        staging.inner(HOME, home_id, DIR_FILE, dir_file_id);
        fwd.write(&mut dir_file, id).map_err(|e| io(&e))?;
        fwd.sync(&dir_file).map_err(|e| io(&e))?;
        fwd.sync(&home).map_err(|e| io(&e))?;
        self.still_allowed()?;
        let entry = OsStr::new(stored.entry());
        let there = dup(folder)?;
        let inner = staging
            .own
            .iter()
            .find(|o| o.name == HOME && o.id == home_id)
            .map(|o| o.inner.clone())
            .unwrap_or_default();
        fwd.rename_new(&staging.dir, OsStr::new(HOME), folder, entry)
            .map_err(|e| taken(&e))?;
        // R2: put back by emptying it in place, never by moving it out whole.
        staging.back.push(Back::Home {
            folder: there,
            entry: entry.to_owned(),
            id: home_id,
            inner,
        });
        fwd.sync(folder).map_err(|e| io(&e))?;
        hit("mkdir.after_link")?;
        record.set_state(keys, OpState::Done, fwd)
    }

    /// Removes a directory's content folder by R2 (round 10): its BACKUP goes into staging
    /// by its proof, then the folder by rmdir in place, which proves it empty; if it is not
    /// empty (another writer's item), the BACKUP goes back into it, the folder stays and
    /// reads as before, and the answer is [`Error::Uncertain`]. As forward work (a resume)
    /// each call asks; as a stopped create's cleanup, none does (C1R7-01 (b)). `made`: what
    /// a stopped create made, each by the identity it recorded; a resume has none: it proves
    /// the BACKUP by opening it (`backup_of`, V1 round 13), and each folder by the identity a
    /// look reads now, which only an rmdir (empty) acts on. The first-level folder above it
    /// always stays, emptied or not, as a reader treats it as nothing (F-1264, FIL-04.9).
    fn remove_content_dir(
        &self,
        keys: &MasterKeys,
        id: &[u8],
        by: Option<Fwd<'_>>,
        made: Option<&MadeContent>,
        staging: Option<&Staging>,
    ) -> Result<(), Error> {
        let (first, second) = names::dir_path(keys, id)?;
        let d = self.child_dir(&self.root, "d")?;
        let first_dir = match self.child_dir(&d, &first) {
            Ok(dir) => dir,
            Err(Error::Open) => return Ok(()),
            Err(e) => return Err(e),
        };
        let second = OsString::from(second);
        match self.child_dir(&first_dir, &second.to_string_lossy()) {
            Ok(content) => {
                let content_id = match made {
                    Some(m) => m.content.ok_or(Error::Uncertain)?,
                    None => identity(&info_of(&content).map_err(|e| io(&e))?),
                };
                let backup = match made {
                    Some(m) => m.backup,
                    None => self.backup_of(keys, &content, id)?,
                };
                let inner: Vec<_> = backup
                    .map(|b| (BACKUP, b, INNER_BACKUP, true))
                    .into_iter()
                    .collect();
                let staging = staging.ok_or(Error::Uncertain)?;
                Self::empty_in_place(by, staging, &first_dir, &second, content_id, &inner)?;
            }
            // Never made (a stop at its mkdir): nothing of this call's is there.
            Err(Error::Open) => {}
            Err(e) => return Err(e),
        }
        // F-1264: the first-level folder stays, made by this call or not (LD-1330's shared
        // one included); only the folder that held the content folder changed.
        Self::sync_as(by, &first_dir)
    }

    /// V1 (round 13; C1R12 R17): a content folder's BACKUP, proven by the record's ID: its
    /// sealed bytes open to exactly `id`, read on the handle whose identity it returns for
    /// the cleanup step (R1). `None`: no BACKUP. Any other: [`Error::Uncertain`].
    fn backup_of(&self, keys: &MasterKeys, content: &File, id: &[u8]) -> Result<Option<Id>, Error> {
        if custody::id_at(content, OsStr::new(BACKUP)).is_none() {
            return Ok(None);
        }
        match read_small_id(self.fwd(), content, BACKUP, content::SEALED_ID) {
            Ok((sealed, proof)) => match content::open_small(keys, &sealed) {
                Ok(plain) if plain == id => Ok(Some(proof)),
                _ => Err(Error::Uncertain),
            },
            Err(Error::Locked) => Err(Error::Locked),
            Err(_) => Err(Error::Uncertain),
        }
    }

    /// F-432 (FIL-06.8): what a move took is read where it landed. A folder must hold the
    /// handle's ID, a file must be a file. `whole` says `name` is the node itself, not the
    /// one object inside it that a three-step move carries.
    /// A lock that refuses its read says so, never "not landed" (C1R7-01).
    fn landed_is(
        fwd: Fwd<'_>,
        dir: &File,
        name: &OsStr,
        kind: Kind,
        id: Option<&[u8]>,
        whole: bool,
    ) -> Result<bool, Error> {
        match kind {
            Kind::Dir => {
                let read = if whole {
                    match open_dir_in(dir, name) {
                        Ok(n) => read_small(fwd, &n, DIR_FILE, MAX_DIR_ID),
                        Err(_) => Err(Error::Open),
                    }
                } else {
                    read_small(fwd, dir, DIR_FILE, MAX_DIR_ID)
                };
                let got = match read {
                    Ok(got) => Some(got),
                    Err(Error::Locked) => return Err(Error::Locked),
                    Err(_) => None,
                };
                Ok(id.is_some() && got.as_deref() == id)
            }
            Kind::File => Ok(info_in(dir, name).is_ok_and(|i| i.kind == NodeType::File)),
            _ => Ok(false),
        }
    }

    /// Moves a node to a new home with no replacing. A plain move is one atomic step. Any
    /// other is three: make the new home, switch the object, remove the old home; the
    /// source stays reachable until the new state is durable (FIL-06.7). A move reads what
    /// it moved and puts back what is not the record's node (`id`, a folder's directory ID;
    /// a file must be a file), so a node swapped in during the move turn never goes below
    /// itself (F-432). The forward path only: a resume never runs it (V1, round 13; its
    /// own arm is `resume_rename`).
    #[allow(clippy::too_many_arguments)]
    fn switch_home(
        &self,
        staging: &mut Staging,
        from_folder: &File,
        from: &Stored,
        to_folder: &File,
        to: &Stored,
        kind: Kind,
        id: Option<&[u8]>,
    ) -> Result<(), Error> {
        hit("rename.before_switch")?;
        self.still_allowed()?;
        let fwd = self.fwd();
        if let (Stored::Plain(a), Stored::Plain(b)) = (from, to) {
            let (a, b) = (OsStr::new(a), OsStr::new(b));
            let (here, there) = (dup(from_folder)?, dup(to_folder)?);
            fwd.rename_new(from_folder, a, to_folder, b)
                .map_err(|e| taken(&e))?;
            // C1R8-01, R4: on the list at once; a stop seals first, then puts it back.
            let mark = staging.back.len();
            staging.back.push(Back::Rename {
                from: (here, a.to_owned()),
                to: (there, b.to_owned()),
                id: id_in(to_folder, b)?,
            });
            // A lock at the look or at either sync is the stop's (C1R7-01); a node that
            // is not the handle's goes back now, by the cleanup step (R1), and Changed.
            match Self::landed_is(fwd, to_folder, b, kind, id, true)? {
                true => {
                    fwd.sync(from_folder).map_err(|e| io(&e))?;
                    fwd.sync(to_folder).map_err(|e| io(&e))?;
                }
                false => {
                    Self::run_back(staging, mark)?;
                    return Err(Error::Changed);
                }
            }
            return Ok(());
        }
        let entry = OsStr::new(to.entry());
        if info_in(to_folder, entry).is_ok() {
            return Err(Error::Exists);
        }
        let plain_file = matches!(to, Stored::Plain(_)) && kind == Kind::File;
        // C1R8-01: each of the three steps goes on the put-back list as it lands, bound to
        // the node it moved (C2); the old home goes into staging, so nothing is removed
        // before the Done record.
        let mark = staging.back.len();
        if !plain_file {
            let (home, home_id, inner) = match to {
                Stored::Plain(_) => {
                    fwd.mkdir(&staging.dir, OsStr::new(HOME), 0o700)
                        .map_err(|e| io(&e))?;
                    let home = open_dir_in(&staging.dir, OsStr::new(HOME)).map_err(|e| io(&e))?;
                    let home_id = identity(&info_of(&home).map_err(|e| io(&e))?);
                    staging.made(HOME, home_id, Vec::new());
                    (home, home_id, Vec::new())
                }
                Stored::Short { inflated, .. } => {
                    let (home, home_id, inflated_id) = self.short_home(staging, inflated)?;
                    (home, home_id, vec![(INFLATED, inflated_id)])
                }
            };
            fwd.sync(&home).map_err(|e| io(&e))?;
            let there = dup(to_folder)?;
            fwd.rename_new(&staging.dir, OsStr::new(HOME), to_folder, entry)
                .map_err(|e| taken(&e))?;
            // R2: put back by emptying it in place, never by moving it out whole.
            staging.back.push(Back::Home {
                folder: there,
                entry: entry.to_owned(),
                id: home_id,
                inner,
            });
            fwd.sync(to_folder).map_err(|e| io(&e))?;
        }
        hit("rename.after_partial")?;
        let source = self.place_of(from_folder, from, kind);
        let target = if plain_file {
            Ok((
                to_folder.try_clone().map_err(|e| io(&e))?,
                OsString::from(to.entry()),
            ))
        } else {
            self.place_of(to_folder, to, kind)
        }?;
        let Ok((src_dir, src_name)) = &source else {
            // The source is gone: nothing of it moved, and the home this move made goes,
            // emptied in place by its put back (F-432, R2): Changed.
            Self::run_back(staging, mark)?;
            return Err(Error::Changed);
        };
        let (here, there) = (dup(src_dir)?, dup(&target.0)?);
        match fwd.rename_new(src_dir, src_name, &target.0, &target.1) {
            Ok(()) => {
                staging.back.push(Back::Rename {
                    from: (here, src_name.clone()),
                    to: (there, target.1.clone()),
                    id: id_in(&target.0, &target.1)?,
                });
                if !Self::landed_is(fwd, &target.0, &target.1, kind, id, false)? {
                    // C1R8-01, C2: the object back, then the home this move made, emptied
                    // in place, each only while it is the node this move moved or made (R1,
                    // R2).
                    Self::run_back(staging, mark)?;
                    return Err(Error::Changed);
                }
                fwd.sync(src_dir).map_err(|e| io(&e))?;
                fwd.sync(&target.0).map_err(|e| io(&e))?;
            }
            // The object went before its step: nothing of it moved, and the home this move
            // made goes, as when its place is gone (F-432): Changed.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Self::run_back(staging, mark)?;
                return Err(Error::Changed);
            }
            Err(e) => return Err(taken(&e)),
        }
        hit("rename.after_switch")?;
        let left = source.ok().map(|(dir, _)| dir);
        match self.take_old_home(staging, from_folder, from, kind, left.as_ref()) {
            // R1 (C1R9-07 PI): an old home not proven the one the object left stays where
            // it is; the move itself is whole, so it ends, and the answer is Uncertain.
            Err(Error::Uncertain) => staging.unsure = true,
            taken => taken?,
        }
        fwd.sync(from_folder).map_err(|e| io(&e))
    }

    /// C1R8-01, step 3, through the cleanup step (R1; C1R9-07 PI): the emptied old home
    /// goes into staging as OLD by one exclusive rename, and goes after the Done record. It
    /// is proven in place first: its identity is that of the home the object left (`left`,
    /// the handle the object was moved out of), and its whole listing is its INFLATED
    /// (shortened) or nothing (a plain folder), by the identity read on that handle. A
    /// node not proven moves nothing and stays where it is, and the answer is
    /// [`Error::Uncertain`]. A plain file has no old home.
    fn take_old_home(
        &self,
        staging: &mut Staging,
        from_folder: &File,
        from: &Stored,
        kind: Kind,
        left: Option<&File>,
    ) -> Result<(), Error> {
        let short = match from {
            Stored::Plain(_) if kind == Kind::File => return Ok(()),
            Stored::Plain(_) => false,
            Stored::Short { .. } => true,
        };
        let entry = OsStr::new(from.entry());
        let Some(left) = left else {
            return Ok(());
        };
        if custody::id_at(from_folder, entry).is_none() {
            return Ok(());
        }
        let id = identity(&info_of(left).map_err(|e| io(&e))?);
        let want: &[&'static str] = if short { &[INFLATED] } else { &[] };
        let inner = inner_ids(left, want).map_err(|_| Error::Uncertain)?;
        custody::step(
            self.fwd(),
            from_folder,
            entry,
            Known::folder(id, &inner),
            Step::Rename(&staging.dir, OsStr::new(OLD)),
        )?;
        staging.back.push(Back::Rename {
            from: (dup(from_folder)?, entry.to_owned()),
            to: (dup(&staging.dir)?, OsString::from(OLD)),
            id,
        });
        staging.took(OLD, id, inner);
        Ok(())
    }

    /// A resume's cleanup step result (R1, R4): a lock stops the resume at once; any other
    /// failure leaves the node where it is, and the unlock says Uncertain (the record waits
    /// for review).
    fn kept(&self, step: Result<(), Error>) -> Result<(), Error> {
        match step {
            Err(Error::Locked) => Err(Error::Locked),
            Err(_) => {
                self.stopped.store(true, Ordering::SeqCst);
                Ok(())
            }
            Ok(()) => Ok(()),
        }
    }

    /// Gives a file or folder a new name or a new place (FIL-06.7, FIL-06.12). The stored
    /// content does not change, not one byte. A handle that is out of date finds nothing
    /// to move, and says so: the node and the new parent are read again first, and a
    /// folder's must still hold the handle's directory ID.
    ///
    /// # Errors
    /// [`Error::Changed`] when the node or the new parent is no longer the one the handle
    /// named; [`Error::Inside`] for a folder moved into itself or below itself; others as
    /// [`Vault::create_file`].
    pub fn rename(&self, node: &Node, new_parent: &Node, new_name: &str) -> Result<Node, Error> {
        // C1R6-01: a folder move's ID walks, declared before the turn, so freed after it.
        let (mut walk, mut again) = (Walk::new(), Walk::again());
        let turn = self.exclusive()?;
        let keys = turn.keys()?;
        self.swap_checked()?;
        self.bound(keys, node)?;
        if !matches!(node.kind, Kind::File | Kind::Dir) {
            return Err(Error::Open);
        }
        let from = node.stored.as_ref().ok_or(Error::Open)?;
        self.bound(keys, new_parent)?;
        let to_parent = self.dir_id_of(new_parent)?;
        let clear = names::check_new(new_name)?;
        let from_folder = self.content_dir(keys, &node.parent)?;
        let to_folder = self.content_dir(keys, to_parent)?;
        let Ok(seen) = info_in(&from_folder, OsStr::new(from.entry())) else {
            return Err(Error::Changed);
        };
        // FIL-06.3 (RT-7): a stored file with a second name is refused, as its read, update
        // and delete are; a shortened one's object is checked by the digest read below.
        if node.kind == Kind::File && seen.kind == NodeType::File && seen.nlink != 1 {
            return Err(Error::Open);
        }
        let same_folder = node.parent == to_parent;
        // FIL-06.7: a folder moved into itself or below itself would leave the tree with
        // its whole subtree. Refused before anything changes, as POSIX rename does.
        if let (Kind::Dir, Some(id), false) = (node.kind, &node.dir_id, same_folder)
            && (to_parent == id.as_slice() || {
                self.ids_below(keys, id, None, &mut walk, &no_ask)?;
                walk.found.contains(to_parent)
            })
        {
            return Err(Error::Inside);
        }
        self.refuse_collision(
            keys,
            &to_folder,
            to_parent,
            clear.expose(),
            same_folder.then_some(from),
        )?;
        let to = Stored::of(keys, to_parent, clear.expose(), self.threshold)?;
        if same_folder && to == *from {
            return Ok(node.clone());
        }
        // V2 (round 13): a three-step file move (a shortened name at either end) records the
        // digest of the file it moves, read before anything changes, so a resume proves the
        // file by it wherever the crash left it. A one-step move (plain to plain) reads none.
        let moved = if node.kind == Kind::File
            && !matches!((from, &to), (Stored::Plain(_), Stored::Plain(_)))
        {
            let (dir, name) = self.place_of(&from_folder, from, Kind::File)?;
            let (object, info) = open_object(&dir, &name)?;
            Some(self.digest_of(&object, info.size, &no_ask)?)
        } else {
            None
        };
        let mut record = self.begin(
            keys,
            OpKind::Rename,
            &node.parent,
            from,
            0,
            JOURNAL_ALLOWANCE,
        )?;
        record.journal.to = Some((to_parent.to_vec(), to.clone()));
        record.journal.node_is_dir = node.kind == Kind::Dir;
        // F-432: a resume reads back what landed against the ID the record names.
        record.journal.dir_id.clone_from(&node.dir_id);
        (record.journal.moved, record.journal.moved_size) = moved.unzip();
        let mut staging = self.stage_for(keys, &mut record)?;
        let switched = self
            .switch_home(
                &mut staging,
                &from_folder,
                from,
                &to_folder,
                &to,
                node.kind,
                node.dir_id.as_deref(),
            )
            .and_then(|()| match &node.dir_id {
                // FIL-06.7 (C2-02): another Mac may have moved the new parent below this
                // folder since the walk above, and both moves would then leave the tree. The
                // walk runs again on what is there now, and a stop puts this move back.
                Some(id) if node.kind == Kind::Dir && !same_folder => {
                    self.ids_below(keys, id, None, &mut again, &no_ask)?;
                    match again.found.contains(to_parent) {
                        true => Err(Error::Inside),
                        false => Ok(()),
                    }
                }
                _ => Ok(()),
            });
        // The commit (C1R8-01): up to this save a stop puts back every step, last first.
        let moved = switched.and_then(|()| record.set_state(keys, OpState::Done, self.fwd()));
        if moved == Err(Error::Locked) && !crashed() {
            return Err(self.stop(keys, &mut staging, &mut record, Error::Locked, None));
        }
        if let Err(e) = moved
            && !crashed()
        {
            return Err(self.stop(keys, &mut staging, &mut record, e, None));
        }
        self.settle(&staging, moved)?;
        Ok(self.node(to_parent, to, node.kind, node.dir_id.clone()))
    }

    /// Deletes a file (FIL-06.12): its version is durable here first, and if storage holds
    /// anything but `base` the deletion stays pending and the file stays. Nothing but this
    /// exact version is removed. `control` is asked at each block ([`Phase::Delete`]).
    ///
    /// # Errors
    /// [`Error::DeleteConflict`] for another version, [`Error::Changed`] for a file already
    /// gone; others as [`Vault::create_file`].
    pub fn delete_file(
        &self,
        node: &Node,
        base: &Digest,
        control: Control<'_>,
    ) -> Result<(), Error> {
        let turn = self.exclusive()?;
        let keys = turn.keys()?;
        self.swap_checked()?;
        self.bound(keys, node)?;
        self.delete_file_inner(keys, node, *base, &cancel(control, &Cell::new(0)))
    }

    fn delete_file_inner(
        &self,
        keys: &MasterKeys,
        node: &Node,
        base: Digest,
        ask: Ask<'_>,
    ) -> Result<(), Error> {
        if node.kind != Kind::File {
            return Err(Error::Open);
        }
        let stored = node.stored.as_ref().ok_or(Error::Open)?;
        let folder = self.content_dir(keys, &node.parent)?;
        let (dir, name) = self.place_of(&folder, stored, Kind::File)?;
        let size = info_in(&dir, &name)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    Error::Changed
                } else {
                    io(&e)
                }
            })?
            .size;
        let mut record = self.begin(
            keys,
            OpKind::Delete,
            &node.parent,
            stored,
            size,
            JOURNAL_ALLOWANCE,
        )?;
        let mut staging = self.stage_for(keys, &mut record)?;
        let done = self.delete_steps(keys, &mut staging, &mut record, &folder, stored, base, ask);
        let open = matches!(record.journal.state, OpState::Begun | OpState::Published);
        match done {
            // C1R8-01, R4, S3 (C1R9-07 PF): a lock or any other failure before the Done record
            // ends through the one stop: sealed, then the file put back; nothing taken goes
            // before the Done record.
            Err(e) if open && !crashed() => {
                let end = self.stop(keys, &mut staging, &mut record, e, None);
                if end == Error::Cancelled {
                    // C2-09: a Cancel whose put back is proven changed nothing, so its record
                    // says nothing and its copy gives its room back, as a cancelled write's
                    // does (F-436). Only a whole copy, which the record names, was counted.
                    let size = info_in(&record.dir, OsStr::new(BASE)).map_or(0, |i| i.size);
                    let kept = record.journal.base.map_or(0, |_| size);
                    self.drop_incomplete(&record);
                    self.note_freed(kept.saturating_add(JOURNAL_ALLOWANCE));
                }
                Err(end)
            }
            done => self.settle(&staging, done),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn delete_steps(
        &self,
        keys: &MasterKeys,
        staging: &mut Staging,
        record: &mut Record,
        folder: &File,
        stored: &Stored,
        base: Digest,
        ask: Ask<'_>,
    ) -> Result<(), Error> {
        let fwd = self.fwd();
        let current = self.keep_base(keys, record, folder, stored, Kind::File, ask)?;
        hit("delete.after_base")?;
        let current = current.ok_or(Error::Changed)?;
        if current.digest != base {
            record.set_state(keys, OpState::Pending, fwd)?;
            return Err(Error::DeleteConflict);
        }
        self.still_allowed()?;
        let entry = OsStr::new(stored.entry());
        let (here, there) = (dup(folder)?, dup(&staging.dir)?);
        fwd.rename_new(folder, entry, &staging.dir, OsStr::new(ASIDE))
            .map_err(|e| io(&e))?;
        let aside = id_in(&staging.dir, OsStr::new(ASIDE))?;
        // R4: on the list at once; a stop seals first, then puts it back.
        let mark = staging.back.len();
        staging.back.push(Back::Rename {
            from: (here, entry.to_owned()),
            to: (there, OsString::from(ASIDE)),
            id: aside,
        });
        let short = matches!(stored, Stored::Short { .. });
        let inner = if short {
            let node = open_dir_in(&staging.dir, OsStr::new(ASIDE)).map_err(|e| io(&e))?;
            inner_ids(&node, &[INFLATED])?
        } else {
            Vec::new()
        };
        staging.took(ASIDE, aside, inner);
        // C1R7-01: a lock at either sync is the stop's, which puts the file back.
        fwd.sync(folder)
            .and_then(|()| fwd.sync(&staging.dir))
            .map_err(|e| io(&e))?;
        hit("delete.after_aside")?;
        // What came out must be the version kept. Anything else goes back where it was.
        // C1R3-01: a lock or a Cancel stops this look at the next block, and the stop puts
        // the file back after its seal (R4).
        let (now_dir, now_name) = self.aside_object(staging, stored, ASIDE)?;
        let (object, info) = open_object(&now_dir, &now_name)?;
        let (seen, _) = self.digest_of(&object, info.size, ask)?;
        if seen != current.digest {
            // Back first, then the record: a lock at the Pending save finds the file in
            // its place (C1R7-01).
            Self::run_back(staging, mark)?;
            record.set_state(keys, OpState::Pending, fwd)?;
            return Err(Error::DeleteConflict);
        }
        if short {
            // C1: its CONTENTS goes with it only as the handle that proved it (C2).
            staging.inner(ASIDE, aside, CONTENTS, identity(&info));
        }
        record.set_state(keys, OpState::Published, fwd)?;
        // C1R9-07 PF: a failure here, after Published, gives the file back.
        hit("delete.after_published")?;
        record.set_state(keys, OpState::Done, fwd)
    }

    /// Where the content of a file node moved aside under `aside` in staging is.
    fn aside_object(
        &self,
        staging: &Staging,
        stored: &Stored,
        aside: &str,
    ) -> Result<(File, OsString), Error> {
        match stored {
            Stored::Plain(_) => Ok((
                staging.dir.try_clone().map_err(|e| io(&e))?,
                OsString::from(aside),
            )),
            Stored::Short { .. } => Ok((
                open_dir_in(&staging.dir, OsStr::new(aside)).map_err(|e| io(&e))?,
                OsString::from(CONTENTS),
            )),
        }
    }

    /// Deletes an empty folder (FIL-06.12): its node goes aside, then its content folder
    /// and backup by their exact names. A folder with anything in it stays. When another
    /// live folder uses the same directory ID, found by the same walk of the whole folder
    /// a tree delete makes (with its limits, see [`Vault::delete_tree`]), only this node
    /// goes and the content stays for the other. The top folder is never deleted. `control`
    /// is asked at each item of the walk, which is before any change.
    ///
    /// # Errors
    /// [`Error::DeleteConflict`] for a folder that is not empty; [`Error::Changed`] for a
    /// handle that is out of date; [`Error::Open`] for the top folder or a walk limit;
    /// others as [`Vault::create_file`].
    pub fn delete_dir(&self, node: &Node, control: Control<'_>) -> Result<(), Error> {
        // C1R6-01: the whole vault's ID walk, declared before the turn, so freed after it.
        let mut walk = Walk::new();
        let turn = self.exclusive()?;
        let keys = turn.keys()?;
        self.swap_checked()?;
        self.bound(keys, node)?;
        let id = self.dir_id_of(node)?;
        if node.stored.is_none() {
            return Err(Error::Open);
        }
        if !Self::holds_only_backup(self.fwd(), &self.content_dir(keys, id)?)? {
            return Err(Error::DeleteConflict);
        }
        let gone = Cell::new(0);
        self.ids_below(keys, b"", Some(node), &mut walk, &cancel(control, &gone))?;
        let shared = walk.found.contains(id);
        self.delete_dir_inner(keys, node, shared)
    }

    fn holds_only_backup(fwd: Fwd<'_>, folder: &File) -> Result<bool, Error> {
        let names = fwd.names(folder, 2).map_err(|e| io(&e))?;
        Ok(names.iter().all(|n| n == BACKUP))
    }

    /// `shared`: another live folder uses this ID (FIL-06.12), so its content is that
    /// folder's too and stays; only this node goes.
    fn delete_dir_inner(&self, keys: &MasterKeys, node: &Node, shared: bool) -> Result<(), Error> {
        let id = self.dir_id_of(node)?.to_vec();
        if node.stored.is_none() {
            return Err(Error::Open);
        }
        let stored = node.stored.as_ref().ok_or(Error::Open)?;
        let content = if shared {
            None
        } else {
            Some(self.content_dir(keys, &id)?)
        };
        if let Some(content) = &content
            && !Self::holds_only_backup(self.fwd(), content)?
        {
            return Err(Error::DeleteConflict);
        }
        let folder = self.content_dir(keys, &node.parent)?;
        let mut record = self.begin(
            keys,
            OpKind::Rmdir,
            &node.parent,
            stored,
            4096,
            JOURNAL_ALLOWANCE,
        )?;
        // A shared one is marked: a resume then removes no content either. The ID is kept
        // for both, so a resume reads the node it set aside before it goes (F-433).
        record.journal.dir_id = Some(id.clone());
        record.journal.shared = content.is_none();
        let mut staging = self.stage_for(keys, &mut record)?;
        let done = self.delete_dir_steps(
            keys,
            &mut staging,
            &mut record,
            &folder,
            content.as_ref(),
            stored,
            &id,
        );
        let open = matches!(record.journal.state, OpState::Begun | OpState::Published);
        if let Err(e) = done
            && open
            && !crashed()
        {
            // C1R8-01, R4, S3: up to its Done record a stop or a failure seals the record,
            // then puts every change back, last first, each only while it is the node it
            // moved (R1), only to the place it left (S1); what cannot go back stays (S2).
            return Err(self.stop(keys, &mut staging, &mut record, e, None));
        }
        self.settle(&staging, done)
    }

    #[allow(clippy::too_many_arguments)]
    fn delete_dir_steps(
        &self,
        keys: &MasterKeys,
        staging: &mut Staging,
        record: &mut Record,
        folder: &File,
        content: Option<&File>,
        stored: &Stored,
        id: &[u8],
    ) -> Result<(), Error> {
        hit("rmdir.before_aside")?;
        self.still_allowed()?;
        let fwd = self.fwd();
        let entry = OsStr::new(stored.entry());
        let (here, there) = (dup(folder)?, dup(&staging.dir)?);
        fwd.rename_new(folder, entry, &staging.dir, OsStr::new(ASIDE))
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    Error::Changed
                } else {
                    io(&e)
                }
            })?;
        let aside = id_in(&staging.dir, OsStr::new(ASIDE))?;
        // From here any stop before the Done record puts the node back, and its caller
        // seals the record (C1R8-01).
        staging.back.push(Back::Rename {
            from: (here, entry.to_owned()),
            to: (there, OsString::from(ASIDE)),
            id: aside,
        });
        let Some(content) =
            self.rmdir_look(keys, staging, record, folder, stored, aside, content, id)?
        else {
            // Shared: only the node went, and it is done.
            return Ok(());
        };
        if !Self::holds_only_backup(fwd, content)? {
            // An item arrived meanwhile: nothing that holds anything is removed.
            return self.dir_conflict(keys, staging, record);
        }
        // C1R8-01 (d): the content folder goes into staging as CONTENT, and only after the
        // Done record for good; it must be the folder this call read (C2).
        let (first, second) = names::dir_path(keys, id)?;
        let d = self.child_dir(&self.root, "d")?;
        let first_dir = self.child_dir(&d, &first)?;
        let second = OsString::from(second);
        let (here, there) = (dup(&first_dir)?, dup(&staging.dir)?);
        fwd.rename_new(&first_dir, &second, &staging.dir, OsStr::new(CONTENT))
            .map_err(|e| io(&e))?;
        let moved = id_in(&staging.dir, OsStr::new(CONTENT))?;
        staging.back.push(Back::Rename {
            from: (here, second),
            to: (there, OsString::from(CONTENT)),
            id: moved,
        });
        if moved != identity(&info_of(content).map_err(|e| io(&e))?) {
            // Not the content folder this call read: both back, a conflict (C2).
            return self.dir_conflict(keys, staging, record);
        }
        fwd.sync(&first_dir)
            .and_then(|()| fwd.sync(&staging.dir))
            .map_err(|e| io(&e))?;
        hit("rmdir.after_content")?;
        // Read again on the same handle (C1R9-07 PL): still nothing but its backup.
        if !Self::holds_only_backup(fwd, content)? {
            return self.dir_conflict(keys, staging, record);
        }
        // R1: it goes after the Done record only while its whole listing is this backup.
        staging.took(CONTENT, moved, inner_ids(content, &[BACKUP])?);
        record.set_state(keys, OpState::Done, fwd)
    }

    /// A folder delete that finds an item in what it would remove: everything it moved goes
    /// back first, last first and bound to its node; then the record says Pending, and the
    /// answer is a conflict. A put back that cannot run says Uncertain (C5).
    fn dir_conflict(
        &self,
        keys: &MasterKeys,
        staging: &mut Staging,
        record: &mut Record,
    ) -> Result<(), Error> {
        Self::run_back(staging, 0)?;
        record.set_state(keys, OpState::Pending, self.fwd())?;
        Err(Error::DeleteConflict)
    }

    /// A folder delete's look once its node is aside, before anything goes: the sync, the
    /// node's ID, the Published mark. The node is owned with its DIR_FILE as the read
    /// proved it (C1). `None` for a shared node, which is then done; otherwise its content
    /// folder, for the caller's steps.
    #[allow(clippy::too_many_arguments)]
    fn rmdir_look<'c>(
        &self,
        keys: &MasterKeys,
        staging: &mut Staging,
        record: &mut Record,
        folder: &File,
        stored: &Stored,
        aside: (u64, u64),
        content: Option<&'c File>,
        id: &[u8],
    ) -> Result<Option<&'c File>, Error> {
        let fwd = self.fwd();
        fwd.sync(folder).map_err(|e| io(&e))?;
        // FIL-06.8: what came out must hold the handle's ID; another node goes back (by
        // its caller's put back).
        let came_out = match open_dir_in(&staging.dir, OsStr::new(ASIDE)) {
            Ok(n) if info_of(&n).is_ok_and(|i| identity(&i) == aside) => {
                match read_small_id(fwd, &n, DIR_FILE, MAX_DIR_ID) {
                    Ok(got) => Some(got),
                    Err(Error::Locked) => return Err(Error::Locked),
                    Err(_) => None,
                }
            }
            _ => None,
        };
        let Some((_, proof)) = came_out.filter(|(got, _)| got.as_slice() == id) else {
            return Err(Error::Changed);
        };
        let mut inner = vec![(DIR_FILE, proof)];
        if matches!(stored, Stored::Short { .. }) {
            let node = open_dir_in(&staging.dir, OsStr::new(ASIDE)).map_err(|e| io(&e))?;
            inner.extend(inner_ids(&node, &[INFLATED])?);
        }
        staging.took(ASIDE, aside, inner);
        record.set_state(keys, OpState::Published, fwd)?;
        hit("rmdir.after_aside")?;
        if content.is_none() {
            record.set_state(keys, OpState::Done, fwd)?;
        }
        Ok(content)
    }

    /// Deletes a folder and all it holds (FIL-06.12): a bounded look first, with no
    /// following of a directory ID seen twice, nor of one that a live folder outside the
    /// subtree also uses (only that node goes); every file's ciphertext is durable here
    /// before it goes. Any invalid, link or unknown node stops the whole thing before
    /// anything is removed, and a change on the way stops at that item: what was already
    /// removed is in recovery, and what was not is untouched.
    ///
    /// The IDs used outside come from one walk of the whole folder before anything else,
    /// and it fails closed: a folder anywhere with more than 10,000 items, or more than
    /// 1,000,000 nodes in all, refuses the delete with nothing changed, and a lock stops
    /// the walk at the next folder or entry (C1R3-01, C1R5-01). The top folder itself is
    /// never deleted (FIL-06.3: work is below the selected root).
    ///
    /// `control` is asked at each item of the walk and the look, at each block, and before
    /// each item goes, with how many went (FIL-05.12, C2-09). What went before a Cancel
    /// stays deleted, each with its recovery copy, and nothing more goes.
    ///
    /// # Errors
    /// [`Error::Open`] for the top folder, a node that gives no authority or a limit;
    /// [`Error::Changed`] for a handle that is out of date; [`Error::DeleteCancelled`] for a
    /// Cancel after the first item went; others as [`Vault::delete_file`].
    pub fn delete_tree(&self, node: &Node, control: Control<'_>) -> Result<(), Error> {
        // C1R6-01: the walk's, the survey's and the removals' collections, declared before
        // the turn, so freed after it ends.
        let mut tree = Tree::new();
        let turn = self.exclusive()?;
        let keys = turn.keys()?;
        self.swap_checked()?;
        self.bound(keys, node)?;
        if node.stored.is_none() {
            return Err(Error::Open);
        }
        let gone = Cell::new(0u64);
        let ask = cancel(control, &gone);
        // FIL-06.12: the IDs folders outside this subtree use are never followed.
        self.ids_below(keys, b"", Some(node), &mut tree.walk, &ask)?;
        let mut count = 0usize;
        let mut bytes = 0u64;
        self.survey(keys, node, 0, &mut tree, &mut count, &mut bytes, &ask)?;
        self.preflight(bytes, JOURNAL_ALLOWANCE)?;
        // By reference: what is left after a stop stays in the holder (C1R6-01).
        for (item, digest) in tree.order.iter() {
            let went = ask().and_then(|()| match item.kind {
                Kind::File => self.delete_file_inner(keys, item, digest.ok_or(Error::Open)?, &ask),
                _ => {
                    let shared = item
                        .dir_id
                        .as_ref()
                        .is_some_and(|id| tree.walk.found.contains(id));
                    self.delete_dir_inner(keys, item, shared)
                }
            });
            match went {
                Err(Error::Cancelled) if gone.get() > 0 => return Err(Error::DeleteCancelled),
                went => went?,
            }
            gone.set(gone.get().saturating_add(1));
        }
        Ok(())
    }

    /// Every directory ID that a valid folder node reachable from directory `from` holds,
    /// into `walk.found`. The walk enters each ID once, never enters the node `skip`, and
    /// stops at the tree limits of FIL-06.3 with [`Error::Open`]. A folder node with no
    /// content folder behind it holds nothing below. `walk` is the caller's, held from
    /// before its turn (C1R6-01); `ask` is asked where the lock is.
    // One whole scan per call; a local ID index if large folders move or go often.
    fn ids_below(
        &self,
        keys: &MasterKeys,
        from: &[u8],
        skip: Option<&Node>,
        walk: &mut Walk,
        ask: Ask<'_>,
    ) -> Result<(), Error> {
        let skipped = skip.and_then(|s| Some((s.parent.as_slice(), s.stored.as_ref()?.entry())));
        walk.todo.push_back(from.to_vec());
        let mut count = 0usize;
        while let Some(id) = walk.todo.pop_back() {
            // C1R5-01: before each folder's read too, so a lock never waits for the names
            // of more than one folder (one with nothing but its backup asks nothing below).
            self.entry_allowed()?;
            ask()?;
            hit("ids.folder")?;
            let folder = match self.content_dir(keys, &id) {
                Ok(folder) => folder,
                Err(Error::Open) => continue,
                Err(e) => return Err(e),
            };
            let raw = self
                .fwd()
                .names(&folder, MAX_CHILDREN.saturating_add(1))
                .map_err(|e| io(&e))?;
            if raw.len() > MAX_CHILDREN.saturating_add(1) {
                return Err(Error::Open);
            }
            for entry in raw {
                if entry == BACKUP || skipped.is_some_and(|(p, e)| p == id && entry == e) {
                    continue;
                }
                // C1R3-01: the walk runs before any change; a lock stops it at the next
                // entry, so a wipe waits at most for the entry in hand.
                hit("ids.entry")?;
                self.still_allowed()?;
                ask()?;
                count = count.saturating_add(1);
                if count > self.node_limit() {
                    return Err(Error::Open);
                }
                let row = self.classify(keys, &folder, &id, &entry)?;
                if let (Kind::Dir, Some(child)) = (row.kind, row.node.dir_id)
                    && walk.found.insert(child.clone())
                {
                    walk.todo.push_back(child);
                }
            }
        }
        Ok(())
    }

    /// One folder of the look before a tree delete: children first, bounded, each version
    /// read now, so a later change is seen as one. A folder whose ID a folder outside the
    /// subtree also uses (in `tree.walk.found`) is not followed: only its node goes
    /// (FIL-06.12). What it collects goes into `tree`, held from before the turn; the
    /// folder's names wait there too, one level per depth, so a stop frees none of them
    /// under the turn (C1R6-01). The room for the copies of the files so far is asked before
    /// the next one is hashed (C2-09).
    #[allow(clippy::too_many_arguments)]
    fn survey(
        &self,
        keys: &MasterKeys,
        node: &Node,
        depth: usize,
        tree: &mut Tree,
        count: &mut usize,
        bytes: &mut u64,
        ask: Ask<'_>,
    ) -> Result<(), Error> {
        if depth > MAX_DEPTH {
            return Err(Error::Open);
        }
        let id = self.dir_id_of(node)?.to_vec();
        if !tree.seen.insert(id.clone()) {
            return Err(Error::Open);
        }
        if tree.walk.found.contains(&id) {
            tree.order.push_back((node.clone(), None));
            return Ok(());
        }
        let folder = self.content_dir(keys, &id)?;
        let raw = self
            .fwd()
            .names(&folder, MAX_CHILDREN.saturating_add(1))
            .map_err(|e| io(&e))?;
        if raw.len() > MAX_CHILDREN.saturating_add(1) {
            return Err(Error::Open);
        }
        tree.levels.0.push_back(raw.into_iter());
        while let Some(entry) = tree.levels.0.back_mut().and_then(Iterator::next) {
            if entry == BACKUP {
                continue;
            }
            // C1R2-02: a lock waits for no whole look, only for the item or block in hand.
            hit("survey.entry")?;
            self.still_allowed()?;
            ask()?;
            *count = count.saturating_add(1);
            if *count > self.node_limit() {
                return Err(Error::Open);
            }
            let row = self.classify(keys, &folder, &id, &entry)?;
            match row.kind {
                Kind::File => {
                    let stored = row.node.stored.as_ref().ok_or(Error::Open)?;
                    let (dir, name) = self.place_of(&folder, stored, Kind::File)?;
                    let (file, info) = open_object(&dir, &name)?;
                    *bytes = bytes.saturating_add(info.size);
                    self.preflight(*bytes, JOURNAL_ALLOWANCE)?;
                    let (digest, _) = digest_until(self.fwd(), &file, info.size, &|| {
                        hit("survey.block")?;
                        self.still_allowed()?;
                        ask()
                    })?;
                    tree.order.push_back((row.node, Some(digest)));
                }
                Kind::Dir => {
                    let depth = depth.saturating_add(1);
                    self.survey(keys, &row.node, depth, tree, count, bytes, ask)?;
                }
                _ => return Err(Error::Open),
            }
        }
        // This folder's names are all looked at: its level goes, empty.
        tree.levels.0.pop_back();
        tree.order.push_back((node.clone(), None));
        Ok(())
    }

    /// Finishes or marks every record a crash left, by exact names only (FIL-06.7). A
    /// record that does not prove itself is left alone. A record whose repair fails stays
    /// as it is, for review; the folder still opens. The unlock's `control` is asked before
    /// each record and after each block (C2-11): false ends the session there, as a lock
    /// does, so the record in hand and the records after it wait for the next unlock.
    pub(crate) fn resume_records(&self, control: Control<'_>) -> Result<(), Error> {
        let turn = self.reading()?;
        let keys = turn.keys()?;
        check_private(&self.recovery)?;
        let fwd = self.fwd();
        let control = RefCell::new((control, 0u64));
        let ask = || {
            let (control, asked) = &mut *control.borrow_mut();
            *asked = asked.saturating_add(1);
            if control(Phase::Resume, *asked) {
                return Ok(());
            }
            self.revoke();
            Err(Error::Locked)
        };
        let mut used = 0u64;
        for name in fwd.names(&self.recovery, MAX_NODES).map_err(|e| io(&e))? {
            // C1R7-01 (A)(4): a lock stops the resume before the next record, and the
            // records left wait for the next unlock.
            self.entry_allowed()?;
            hit("resume.record")?;
            ask()?;
            let Some(id) = name.to_str().filter(|n| n.starts_with("op-")) else {
                continue;
            };
            let Ok(dir) = open_dir_in(&self.recovery, &name) else {
                continue;
            };
            used = used.saturating_add(JOURNAL_ALLOWANCE);
            for copy in [BASE, NEW] {
                if let Ok(i) = info_in(&dir, OsStr::new(copy)) {
                    used = used.saturating_add(i.size);
                }
            }
            self.kept(clear_journal_scratch(fwd, &dir))?;
            let Some(journal) = read_journal(keys, &dir, id, fwd)? else {
                continue;
            };
            self.note_known(&journal, true);
            // C1R2-08: a folder move record with no ID stops, and says so at each unlock. W1
            // (round 14): so does any move held Pending, its staging folder there or not.
            let unproven = journal.kind == OpKind::Rename;
            // U1 (round 12): a record that ended Aborted or Pending whose staging folder is
            // still there is never rolled back; it is held as it is (U2 aside), and every
            // unlock answers Uncertain until it is discarded.
            let left = self.staging_of(&journal).is_some();
            let held = matches!(journal.state, OpState::Aborted | OpState::Pending) && left;
            if matches!(
                journal.state,
                OpState::Done | OpState::Aborted | OpState::Pending
            ) && !held
            {
                // U3 (round 12): a Done record whose staging folder still holds what the
                // record does not prove says so at every unlock too, until it is discarded.
                if left || (unproven && journal.state == OpState::Pending) {
                    self.stopped.store(true, Ordering::SeqCst);
                }
                continue;
            }
            // R3-4: a resume that would write goes only to a disk whose swap is real; the
            // record waits as it is, and the unlock says so (FIL-06.6, LD-1323). R4-1
            // (C1R3-01): where the probe cannot run (a read-only disk, a top without write
            // rights, a full disk) it waits too, and the unlock says Uncertain, as before
            // the probe; the next unlock where the probe runs resumes it.
            match self.swap_checked() {
                Ok(()) => {}
                Err(Error::ReadOnly) => continue,
                Err(Error::Locked) => return Err(Error::Locked),
                Err(_) => {
                    self.stopped.store(true, Ordering::SeqCst);
                    continue;
                }
            }
            let mut record = Record::new(dir, journal);
            self.kept(self.resume_one(keys, &mut record, &ask))?;
            self.note_known(&record.journal, true);
            hit("resume.after_record")?;
            if unproven && record.journal.state == OpState::Pending {
                self.stopped.store(true, Ordering::SeqCst);
            }
        }
        self.recovery_used.store(used, Ordering::SeqCst);
        Ok(())
    }

    /// FIL-06.7 (C1R2-08): a record a crash left that resume cannot prove (a folder move
    /// with no ID) stopped, and waits for review; the unlock says MSG-FOLDER-UNCERTAIN.
    #[must_use]
    pub fn records_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// R3-4: this folder's disk was found to have no real swap, so it takes no change
    /// ([`Error::ReadOnly`]); an unlock whose resume found it says so.
    #[must_use]
    pub fn read_only(&self) -> bool {
        self.swap.load(Ordering::SeqCst) == NO_SWAP
    }

    /// R3-4 (LD-1323): a change, or a resume that would write, goes only to a disk whose
    /// swap is real. Asked once per unlock, under the caller's turn, before the first such
    /// call touches the folder: two files of its own with different bytes, in a hidden
    /// folder of its own (`.larsal-probe-`, never a change's staging folder), are swapped
    /// and both read back. A disk that refuses the call (exFAT and HFS+ answer 45) or
    /// answers without swapping (FAT32 replaces the second name) has none; its folder still
    /// reads. That folder goes after, as a call's staging folder does, and an answer that
    /// is neither is asked again next time.
    pub(crate) fn swap_checked(&self) -> Result<(), Error> {
        match self.swap.load(Ordering::SeqCst) {
            REAL_SWAP => return Ok(()),
            NO_SWAP => return Err(Error::ReadOnly),
            _ => {}
        }
        #[cfg(test)]
        let _probing = crate::tests::probing();
        let mut staging = self.new_staging(PROBE_PREFIX)?;
        let real = self.swap_probe(&mut staging);
        let closed = self.close_staging(&staging, true);
        let real = real.and_then(|real| closed.map(|()| real))?;
        self.swap
            .store(if real { REAL_SWAP } else { NO_SWAP }, Ordering::SeqCst);
        if real { Ok(()) } else { Err(Error::ReadOnly) }
    }

    fn swap_probe(&self, staging: &mut Staging) -> Result<bool, Error> {
        let fwd = self.fwd();
        let mut ids = Vec::new();
        for (name, bytes) in PROBE {
            let mut made = None;
            let id = write_new(fwd, &staging.dir, name, bytes, &mut made);
            if let Some(made) = made {
                staging.made(name, made, Vec::new());
            }
            ids.push(id?);
        }
        let (a, b) = (OsStr::new(PROBE[0].0), OsStr::new(PROBE[1].0));
        let swapped = swap_probe_call(fwd, &staging.dir, a, b);
        // What each name holds now, as long as it is one of the two made here.
        staging.own.clear();
        for (name, _) in PROBE {
            if let Some(id) =
                custody::id_at(&staging.dir, OsStr::new(name)).filter(|i| ids.contains(i))
            {
                staging.made(name, id, Vec::new());
            }
        }
        match swapped {
            Err(e) if store::refused(&e) => return Err(Error::Locked),
            Err(e)
                if e.raw_os_error() == Some(ENOTSUP)
                    || e.kind() == std::io::ErrorKind::Unsupported =>
            {
                return Ok(false);
            }
            Err(e) => return Err(io(&e)),
            Ok(()) => {}
        }
        let back = |name: &str| match read_small(fwd, &staging.dir, name, 1) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(Error::Open) => Ok(None),
            Err(e) => Err(e),
        };
        let (at_a, at_b) = (back(PROBE[0].0)?, back(PROBE[1].0)?);
        Ok(at_a.as_deref() == Some(PROBE[1].1) && at_b.as_deref() == Some(PROBE[0].1))
    }

    fn staging_of(&self, journal: &Journal) -> Option<Staging> {
        let name = journal.staging.as_deref()?;
        if !name.starts_with(STAGING_PREFIX) {
            return None;
        }
        let dir = open_dir_in(&self.root, OsStr::new(name)).ok()?;
        let id = identity(&info_of(&dir).ok()?);
        Some(Staging {
            name: OsString::from(name),
            dir,
            id,
            own: Vec::new(),
            back: Vec::new(),
            unsure: false,
        })
    }

    /// A version at `name` in `dir`: its digest, and the identity of the handle that read
    /// it, which is what a resume's cleanup step proves (R1). `None` for no regular file,
    /// one of a length `look` does not read, or one that does not read as a version.
    fn version_at(
        &self,
        dir: &File,
        name: &OsStr,
        look: Look<'_>,
    ) -> Result<Option<(Digest, Id)>, Error> {
        match self.found_at(dir, name, look) {
            Ok(Found::Version(digest, id)) => Ok(Some((digest, id))),
            Err(Error::Locked) => Err(Error::Locked),
            Ok(_) | Err(_) => Ok(None),
        }
    }

    /// Removes a known name from staging only when it holds a version this record proves,
    /// by the cleanup step (R1), bound to the handle that read it.
    fn clear_known(
        &self,
        staging: &Staging,
        name: &str,
        proven: &[Option<Digest>],
        look: Look<'_>,
    ) -> Result<(), Error> {
        let os = OsStr::new(name);
        match self.version_at(&staging.dir, os, look)? {
            Some((digest, id)) if proven.contains(&Some(digest)) => {
                custody::step(self.fwd(), &staging.dir, os, Known::node(id), Step::Remove)
            }
            _ => Ok(()),
        }
    }

    /// The directory ID the node set aside holds, read, with the identity of the handle
    /// that read it (V1, round 13: a put back moves that node only, R1); `None` when nothing
    /// is aside, and `Some(None)` for a node aside that is no folder or holds no readable ID.
    /// A lock says so.
    #[allow(clippy::type_complexity)]
    fn aside_id(
        fwd: Fwd<'_>,
        staging: Option<&Staging>,
    ) -> Result<Option<Option<(Vec<u8>, Id)>>, Error> {
        let Some(staging) = staging else {
            return Ok(None);
        };
        if info_in(&staging.dir, OsStr::new(ASIDE)).is_err() {
            return Ok(None);
        }
        let Ok(node) = open_dir_in(&staging.dir, OsStr::new(ASIDE)) else {
            return Ok(Some(None));
        };
        let held = identity(&info_of(&node).map_err(|e| io(&e))?);
        match read_small(fwd, &node, DIR_FILE, MAX_DIR_ID) {
            Ok(id) => Ok(Some(Some((id, held)))),
            Err(Error::Locked) => Err(Error::Locked),
            Err(_) => Ok(Some(None)),
        }
    }

    /// Removes a folder delete's node aside only when it is read and holds the record's
    /// ID (F-433): out of ASIDE first, in one rename, then its exact parts as the record
    /// proves them (`clear_proven`, U3). Any other node stays where it is, for review.
    fn clear_aside(
        &self,
        staging: &Staging,
        journal: &Journal,
        look: Look<'_>,
    ) -> Result<(), Error> {
        let fwd = self.fwd();
        let os = OsStr::new(ASIDE);
        let Some(id) = journal.dir_id.as_deref() else {
            return Ok(());
        };
        let Ok(node) = open_dir_in(&staging.dir, os) else {
            return Ok(());
        };
        match read_small(fwd, &node, DIR_FILE, MAX_DIR_ID) {
            Err(Error::Locked) => return Err(Error::Locked),
            Ok(held) if held.as_slice() == id => {}
            _ => return Ok(()),
        }
        // Proven this record's own: out of ASIDE first, in one rename, so a stop among the
        // removals never leaves an aside node without its ID (C1R8-01).
        let node_id = identity(&info_of(&node).map_err(|e| io(&e))?);
        custody::step(
            fwd,
            &staging.dir,
            os,
            Known::node(node_id),
            Step::Rename(&staging.dir, OsStr::new(GONE)),
        )?;
        self.clear_proven(staging, journal, GONE, &[&journal.stored], &[], look)
    }

    /// U3 (round 12): a folder a crash left in staging under `name` (a folder delete's node,
    /// GONE; a move's old home, OLD; a made HOME; a shortened file delete's node, ASIDE),
    /// removed after a forward Done only when the record holds every part of it: its whole
    /// listing is parts each proven by the record's bytes, read on the handle whose identity
    /// the cleanup step then proves (R1): a name.c9s whose bytes are the record's own sealed
    /// name for that place (one of `names`), a dir.c9r whose bytes are the record's ID, a
    /// contents.c9r whose digest is one of `digests` (the record's base or new). Any part not
    /// proven, or any other name in it, keeps it where it is: the staging folder stays and
    /// the unlock answers Uncertain.
    fn clear_proven(
        &self,
        staging: &Staging,
        journal: &Journal,
        name: &str,
        names: &[&Stored],
        digests: &[Option<Digest>],
        look: Look<'_>,
    ) -> Result<(), Error> {
        let fwd = self.fwd();
        let os = OsStr::new(name);
        if !is_dir(&staging.dir, os) {
            return Ok(());
        }
        let node = open_dir_in(&staging.dir, os).map_err(|e| io(&e))?;
        let id = identity(&info_of(&node).map_err(|e| io(&e))?);
        let mut inner = Vec::new();
        if custody::id_at(&node, OsStr::new(INFLATED)).is_some() {
            let (held, proof) = read_small_id(fwd, &node, INFLATED, MAX_INFLATED)?;
            let sealed = |s: &&Stored| matches!(s, Stored::Short { inflated, .. } if inflated.as_bytes() == held.as_slice());
            if !names.iter().any(sealed) {
                return Err(Error::Uncertain);
            }
            inner.push((INFLATED, proof));
        }
        if custody::id_at(&node, OsStr::new(DIR_FILE)).is_some() {
            let (held, proof) = read_small_id(fwd, &node, DIR_FILE, MAX_DIR_ID)?;
            if journal.dir_id.as_deref() != Some(held.as_slice()) {
                return Err(Error::Uncertain);
            }
            inner.push((DIR_FILE, proof));
        }
        if custody::id_at(&node, OsStr::new(CONTENTS)).is_some() {
            match self.version_at(&node, OsStr::new(CONTENTS), look)? {
                Some((digest, proof)) if digests.contains(&Some(digest)) => {
                    inner.push((CONTENTS, proof));
                }
                _ => return Err(Error::Uncertain),
            }
        }
        // W1 (round 14): a name proves nothing. A folder with no unique byte of the
        // record's (empty, or holding only a name.c9s: a move's emptied old home) is
        // unproven: it stays, and the unlock answers Uncertain.
        if inner.iter().all(|(part, _)| *part == INFLATED) {
            return Err(Error::Uncertain);
        }
        custody::step(
            fwd,
            &staging.dir,
            os,
            Known::folder(id, &inner),
            Step::Clear,
        )
    }

    /// U1 (round 12): the resume never rolls back. A record a crash left before its stop
    /// (Begun to Published) is finished forward only where the card and the record prove
    /// it (S9's arms: resume_version's forward arms, admit_steps, resume_delete,
    /// resume_rmdir as FIL-06.12 says, resume_rename), and in round 13 (V1) each only on a
    /// node the record's own bytes prove; a failed proof changes nothing. Any other end, and an
    /// Aborted record a stop sealed (whether its put backs all ran or a crash cut them),
    /// moves and removes nothing in the user's tree or its staging folder, except a folder
    /// node its ID proves (U2); the record stays in that state and listed, and every unlock
    /// answers Uncertain while its staging folder stays.
    fn resume_one(
        &self,
        keys: &MasterKeys,
        record: &mut Record,
        ask: Ask<'_>,
    ) -> Result<(), Error> {
        let fwd = self.fwd();
        let journal = record.journal.clone();
        // C2-01, C2-11: an object whose length is not that of one of the record's own copies
        // cannot be that version, and none of it is read.
        let own = record.lengths();
        let fits = |len| own.iter().any(|own| own.is_none_or(|own| own == len));
        let look = Look { fits: &fits, ask };
        let mut staging = self.staging_of(&journal);
        let folder = self.content_dir(keys, &journal.parent)?;
        if matches!(journal.state, OpState::Aborted | OpState::Pending) {
            if let Some(staging) = staging.as_ref() {
                self.hold(keys, &journal, staging, &folder)?;
            }
            return Ok(());
        }
        if journal.new.is_none()
            && matches!(
                journal.kind,
                OpKind::Create | OpKind::Update | OpKind::Admit
            )
        {
            // U4 (round 12): it never finished writing, so nothing went out. Staging's new
            // goes only while its bytes equal the record's partial NEW byte for byte (the
            // two are written together), compared before either goes; otherwise it stays,
            // and the unlock answers Uncertain. Then the record's own NEW, in the app's
            // private store (FIL-06.13, .14), goes by the identity a look reads now.
            if let Some(staging) = staging.as_ref() {
                self.kept(self.drop_partial(record, staging, ask))?;
                self.kept(self.close_staging(staging, false))?;
            }
            self.kept(Self::drop_look(fwd, &record.dir, NEW))?;
            return record.set_state(keys, OpState::Aborted, fwd);
        }
        let end = match journal.kind {
            OpKind::Create => {
                let now = self.current_at(&folder, &journal.stored, look)?;
                if now.is(journal.new) {
                    OpState::Done
                } else {
                    OpState::Aborted
                }
            }
            OpKind::Update | OpKind::Admit => {
                self.resume_version(keys, record, staging.as_mut(), &folder, look)?
            }
            OpKind::Delete => self.resume_delete(staging.as_mut(), &journal, look)?,
            // W1 (round 14): the node at the name is the folder made only when a unique byte
            // proves it: its dir.c9r holds the record's ID (`proven_node`; a name proves
            // nothing). Otherwise it ends Aborted and is held: what it made stays (U1), and
            // the unlock answers Uncertain while its staging folder stays.
            OpKind::Mkdir => match journal.dir_id.as_deref() {
                Some(id)
                    if self.proven_node(&folder, &journal.stored, Object::Dir(id), look)? =>
                {
                    OpState::Done
                }
                _ => OpState::Aborted,
            },
            OpKind::Rmdir => self.resume_rmdir(keys, staging.as_ref(), &folder, &journal)?,
            OpKind::Rename => self.resume_rename(keys, &folder, &journal, look)?,
        };
        if let Some(staging) = staging.as_ref() {
            if end == OpState::Done {
                // A test's other writer in staging after a forward Done (V5, round 13).
                hit("resume.done")?;
                // U3 (round 12): after a forward Done, only what the record holds byte for
                // byte leaves staging; what is left stays, and the unlock says Uncertain.
                // A content folder (CONTENT) stays: only the folder delete's own arm opens
                // its sealed dirid.c9r to prove it the record's ID (`backup_of`, V1).
                let versions = [journal.base, journal.new];
                self.kept(self.clear_known(staging, STAGED, &versions, look))?;
                self.kept(self.clear_known(staging, ASIDE, &[journal.base], look))?;
                let own = [&journal.stored];
                match journal.kind {
                    OpKind::Delete => {
                        self.kept(self.clear_proven(
                            staging,
                            &journal,
                            ASIDE,
                            &own,
                            &[journal.base],
                            look,
                        ))?;
                    }
                    OpKind::Rmdir => {
                        self.kept(self.clear_aside(staging, &journal, look))?;
                        self.kept(self.clear_proven(staging, &journal, GONE, &own, &[], look))?;
                    }
                    OpKind::Rename => {
                        self.kept(self.clear_proven(staging, &journal, OLD, &own, &[], look))?;
                    }
                    _ => {}
                }
                let homes: Vec<&Stored> = std::iter::once(&journal.stored)
                    .chain(journal.to.as_ref().map(|(_, to)| to))
                    .collect();
                self.kept(self.clear_proven(staging, &journal, HOME, &homes, &versions, look))?;
                self.kept(self.close_staging(staging, true))?;
            } else {
                self.hold(keys, &journal, staging, &folder)?;
            }
        }
        record.set_state(keys, end, fwd)
    }

    /// U1 (round 12): a record held as it is: the unlock answers Uncertain, and only U2's
    /// one give back may move anything.
    fn hold(
        &self,
        keys: &MasterKeys,
        journal: &Journal,
        staging: &Staging,
        folder: &File,
    ) -> Result<(), Error> {
        self.stopped.store(true, Ordering::SeqCst);
        self.give_back_folder(keys, journal, staging, folder)
    }

    /// U4 (round 12): an unfinished write's staged copy goes only when its bytes equal the
    /// record's partial NEW byte for byte, by the identity of the handle that read it (R1).
    /// No NEW, or other bytes: it stays, [`Error::Uncertain`].
    fn drop_partial(&self, record: &Record, staging: &Staging, ask: Ask<'_>) -> Result<(), Error> {
        let os = OsStr::new(STAGED);
        if custody::id_at(&staging.dir, os).is_none() {
            return Ok(());
        }
        let (staged, info) = open_object(&staging.dir, os)?;
        let (kept, _) = open_object(&record.dir, OsStr::new(NEW))?;
        let go = || self.block_done().and_then(|()| ask());
        if !same_bytes(self.fwd(), &kept, &staged, &go)? {
            return Err(Error::Uncertain);
        }
        custody::step(
            self.fwd(),
            &staging.dir,
            os,
            Known::node(identity(&info)),
            Step::Remove,
        )
    }

    /// The record's own partial NEW, which no digest can prove: removed by the identity a
    /// look reads now (R1's proof for a name only this call writes, in the app's private
    /// recovery store).
    fn drop_look(fwd: Fwd<'_>, dir: &File, name: &str) -> Result<(), Error> {
        let os = OsStr::new(name);
        match custody::id_at(dir, os) {
            Some(id) if !is_dir(dir, os) => {
                custody::step(fwd, dir, os, Known::node(id), Step::Remove)
            }
            Some(_) => Err(Error::Uncertain),
            None => Ok(()),
        }
    }

    /// U2 (round 12; FIL-06.7 "keep source/old subtree reachable"): a file's version has a
    /// copy in the record, a folder's subtree has none. A folder node the call took into
    /// staging (a folder delete's node, ASIDE; a move's old home, OLD; GONE, a delete's node
    /// a resume proved and took out of ASIDE) goes back by one exclusive rename to the
    /// record's own source place (its parent's folder, its stored entry), and only when the
    /// record has an ID, the node is a folder whose dir.c9r holds exactly that ID, read on
    /// the handle whose identity the cleanup step then proves (R1), and the place is free.
    /// Otherwise it stays where it is (Uncertain). It never goes to any other place, and
    /// nothing inside it is moved, removed or used as any other proof. A content folder
    /// (CONTENT) holds no dir.c9r, and a move's emptied old home none either: they stay.
    /// V3 (round 13; C1R12-04): it goes back only while its content folder is there (it
    /// opens at the record's ID's path), so a folder given back opens; otherwise it stays.
    fn give_back_folder(
        &self,
        keys: &MasterKeys,
        journal: &Journal,
        staging: &Staging,
        folder: &File,
    ) -> Result<(), Error> {
        let Some(id) = journal.dir_id.as_deref() else {
            return Ok(());
        };
        match self.content_dir(keys, id) {
            Ok(_) => {}
            Err(Error::Locked) => return Err(Error::Locked),
            Err(_) => return Ok(()),
        }
        let entry = OsStr::new(journal.stored.entry());
        for name in [ASIDE, OLD, GONE] {
            let Ok(node) = open_dir_in(&staging.dir, OsStr::new(name)) else {
                continue;
            };
            match read_small(self.fwd(), &node, DIR_FILE, MAX_DIR_ID) {
                Err(Error::Locked) => return Err(Error::Locked),
                Ok(held) if held.as_slice() == id => {}
                _ => continue,
            }
            let node_id = identity(&info_of(&node).map_err(|e| io(&e))?);
            self.give_back_node(staging, name, folder, entry, node_id)?;
        }
        Ok(())
    }

    /// The node in staging under `name`, of identity `id`, back to `entry` in `dir`, its one
    /// place, by one exclusive rename through the cleanup step (R1), only when that place is
    /// free; otherwise it stays (Uncertain). U2's give back, and resume_rmdir's own put back
    /// (FIL-06.12, a forward arm). A folder going back into the tree proves its identity
    /// only, and anything in it goes back with it.
    fn give_back_node(
        &self,
        staging: &Staging,
        name: &str,
        dir: &File,
        entry: &OsStr,
        id: Id,
    ) -> Result<(), Error> {
        let fwd = self.fwd();
        if custody::id_at(dir, entry).is_some() {
            self.stopped.store(true, Ordering::SeqCst);
            return Ok(());
        }
        self.kept(custody::step(
            fwd,
            &staging.dir,
            OsStr::new(name),
            Known::node(id),
            Step::Rename(dir, entry),
        ))?;
        self.kept(custody::sync(fwd, dir))?;
        self.kept(custody::sync(fwd, &staging.dir))
    }

    /// An update or a kept version a crash stopped. The staged name holds the new version
    /// (nothing happened), the old one (the swap happened), or another writer's: kept.
    fn resume_version(
        &self,
        keys: &MasterKeys,
        record: &Record,
        staging: Option<&mut Staging>,
        folder: &File,
        look: Look<'_>,
    ) -> Result<OpState, Error> {
        let journal = &record.journal;
        let current = self.current_at(folder, &journal.stored, look)?;
        let landed = if current.is(journal.new) {
            OpState::Done
        } else {
            OpState::Aborted
        };
        let Some(staging) = staging else {
            return Ok(landed);
        };
        let staged = self.found_at(&staging.dir, OsStr::new(STAGED), look)?;
        // C4, for a record a round 9 stop left: that stop put back the three renames and
        // sealed after them, so a crash among them left the record Published, with STAGED
        // not holding what came out. A round 10 stop seals Aborted before its first put
        // back (R4), and its record is held as it is (U1, round 12). After the first rename
        // the new version is at the name and STAGED is empty; after the second the name is
        // empty and STAGED holds the new version. Either way ASIDE holds the base, which
        // goes back to its name, each step proven (R1); then Aborted.
        let stopped = journal.kind == OpKind::Update && journal.state == OpState::Published;
        let first = staged == Found::Nothing && current.is(journal.new);
        let second = staged.is(journal.new) && current == Found::Nothing;
        let aside = self.version_at(&staging.dir, OsStr::new(ASIDE), look)?;
        if stopped
            && (first || second)
            && journal.base.is_some()
            && aside.map(|(d, _)| d) == journal.base
            && let Some((_, aside_id)) = aside
        {
            let fwd = self.fwd();
            let (dir, name) = self.place_of(folder, &journal.stored, Kind::File)?;
            if first {
                // V1 (round 13): the version at the name moves only when the read that
                // gives its identity also proves it the record's new (R1).
                match self.version_at(&dir, &name, look)? {
                    Some((d, new_id)) if Some(d) == journal.new => custody::step(
                        fwd,
                        &dir,
                        &name,
                        Known::node(new_id),
                        Step::Rename(&staging.dir, OsStr::new(STAGED)),
                    )?,
                    _ => return Ok(OpState::Pending),
                }
            }
            custody::step(
                fwd,
                &staging.dir,
                OsStr::new(ASIDE),
                Known::node(aside_id),
                Step::Rename(&dir, &name),
            )?;
            custody::sync(fwd, &dir)?;
            custody::sync(fwd, &staging.dir)?;
            return Ok(OpState::Aborted);
        }
        Ok(match (staged, journal.kind) {
            (Found::Nothing, _) => landed,
            (_, OpKind::Update)
                if staged.is(journal.new)
                    && current != Found::Nothing
                    && matches!(journal.state, OpState::Staged | OpState::Published) =>
            {
                // A crash before the swap: the stopped edit is not finished late.
                OpState::Aborted
            }
            (_, OpKind::Update) if staged.is(journal.base) && current.is(journal.new) => {
                OpState::Done
            }
            // R4: only the record's own new version is ever published by a resume. V1
            // (round 13): the node published is the one whose digest this read proves (its
            // identity bound for `publish`), and the version at the user's name never moves
            // (Keep Both's move would be a look): that waits for review, Pending. So does
            // one longer than MAX_ORDER_READ that has no length of the record's: the order
            // of the two needs its digest, and no unlock reads that much for it (C2-01).
            (Found::Version(d, _), _) if Some(d) == journal.new => {
                match self.version_at(&staging.dir, OsStr::new(STAGED), look)? {
                    Some((again, id)) if again == d => staging.made(STAGED, id, Vec::new()),
                    _ => return Ok(OpState::Pending),
                }
                let stored = &journal.stored;
                let fits = |len| len <= MAX_ORDER_READ || (look.fits)(len);
                let order = Some(Look {
                    fits: &fits,
                    ..look
                });
                match self.admit_steps(keys, staging, record, folder, stored, STAGED, d, order) {
                    Ok(_) => OpState::Done,
                    Err(Error::Uncertain) => OpState::Pending,
                    Err(e) => return Err(e),
                }
            }
            // Another writer's version in STAGED: never published here; it stays where it
            // is, the record ends Aborted, and the unlock answers Uncertain (U1, round 12).
            _ => OpState::Aborted,
        })
    }

    fn resume_delete(
        &self,
        staging: Option<&mut Staging>,
        journal: &Journal,
        look: Look<'_>,
    ) -> Result<OpState, Error> {
        let Some(staging) = staging else {
            return Ok(OpState::Aborted);
        };
        let Ok((dir, name)) = self.aside_object(staging, &journal.stored, ASIDE) else {
            return Ok(OpState::Aborted);
        };
        match self.found_at(&dir, &name, look) {
            Ok(seen) if seen.is(journal.base) => Ok(OpState::Done),
            // A lock stops the resume at the block in hand; it is no end of the record.
            Err(Error::Locked) => Err(Error::Locked),
            Ok(Found::Nothing) | Err(_) => Ok(OpState::Aborted),
            // Not the version kept: it stays where it is, the deletion waits, and the
            // unlock answers Uncertain (U1, round 12).
            Ok(_) => Ok(OpState::Pending),
        }
    }

    /// A folder delete a crash stopped, finished as the live path finishes it (FIL-06.12).
    /// What it set aside is read first, and only a node that holds the record's ID is ever
    /// removed (F-433): another goes back to its place when that is free (FIL-06.8), and
    /// otherwise stays aside, pending review. The content folder goes only when it holds
    /// nothing but its backup and no other folder uses it; an item that arrived meanwhile
    /// keeps it, the node goes back beside it when its place is free, and the deletion is
    /// pending. A record with no ID proves nothing: what it set aside is not removed.
    fn resume_rmdir(
        &self,
        keys: &MasterKeys,
        staging: Option<&Staging>,
        folder: &File,
        journal: &Journal,
    ) -> Result<OpState, Error> {
        let fwd = self.fwd();
        let entry = OsStr::new(journal.stored.entry());
        let free = info_in(folder, entry).is_err();
        let aside = Self::aside_id(fwd, staging)?;
        // V1 (round 13): a put back moves only the node whose ID was read, by the identity
        // of the handle that read it (R1), never one a look finds now.
        let put_back = |node: Id| -> Result<(), Error> {
            match staging {
                Some(staging) => self.give_back_node(staging, ASIDE, folder, entry, node),
                None => Ok(()),
            }
        };
        let ours = match (&journal.dir_id, &aside) {
            (_, None) => None,
            (Some(id), Some(Some((found, node)))) if found == id => Some(*node),
            // FIL-06.12: "when the node aside holds another ID, it goes back to its place
            // and the record is Aborted"; its place taken, it stays aside for review.
            (Some(_), Some(Some((_, node)))) => {
                if free {
                    put_back(*node)?;
                    return Ok(OpState::Aborted);
                }
                return Ok(OpState::Pending);
            }
            // V1 (round 13): no ID read from it, or none in the record: nothing proves what
            // it is, so it stays aside for review ("Invalid/unreadable nodes do not become
            // deletion authority").
            _ => return Ok(OpState::Pending),
        };
        let Some(id) = &journal.dir_id else {
            // An older record of a shared node: nothing aside, nothing to remove.
            return Ok(if free {
                OpState::Done
            } else {
                OpState::Aborted
            });
        };
        if ours.is_none() && !free {
            // It never went aside, or went back.
            return Ok(OpState::Aborted);
        }
        if journal.shared {
            return Ok(OpState::Done);
        }
        let content = match self.content_dir(keys, id) {
            Ok(content) => content,
            // Removed before the crash.
            Err(Error::Open) => return Ok(OpState::Done),
            Err(e) => return Err(e),
        };
        if ours.is_none() {
            // R3-3 (C1R2-02): nothing aside, its place free, and its content still there:
            // that content is another Mac's folder's, moved on (C2-03); a content that is
            // gone (above) means this delete went.
            return Ok(OpState::Aborted);
        }
        if Self::holds_only_backup(fwd, &content)? {
            // V1 (round 13): the backup proven by opening it (`backup_of`); not proven, or
            // not emptied, the content folder stays and the record waits for review.
            return match self.remove_content_dir(keys, id, Some(fwd), None, staging) {
                Ok(()) => Ok(OpState::Done),
                Err(Error::Locked) => Err(Error::Locked),
                Err(_) => {
                    self.stopped.store(true, Ordering::SeqCst);
                    Ok(OpState::Pending)
                }
            };
        }
        if let Some(node) = ours
            && free
        {
            put_back(node)?;
        }
        Ok(OpState::Pending)
    }

    /// W1 (round 14; C1R13-01, C1R13-08): a move a crash cut is decided from the record's
    /// unique bytes and never acted on: this arm moves, stages and removes nothing. Only a
    /// unique byte proves a node: a folder's dir.c9r holding the record's ID, or a file's
    /// digest the record's (`moved`, V2). A name (a plain name, a name.c9s) proves nothing,
    /// so a node with no such byte (an empty folder, a shortened folder holding only its
    /// name.c9s, a made home before the object moved in) is unproven. The record ends Done
    /// when the target holds the proven object and no node is at the source: the move ran
    /// whole. It ends Aborted when the target place holds no node at all and the source
    /// still holds the proven object: the move never ran (R18; W1a). A one-step file move
    /// records no digest (V2): it ends Aborted when the target place holds no node at all
    /// and the source still holds a file (W3's pinned cell; NOTES.txt). Anything else ends
    /// Pending: nothing changes, the record stays held, and the unlock answers Uncertain.
    /// That covers an unproven node at the target (W1a: it may be the record's own made
    /// home) and a three-step move cut after its object moved, whose old source node is
    /// left with no object (W1b: it can never be proven; it stays in the tree for review).
    fn resume_rename(
        &self,
        keys: &MasterKeys,
        folder: &File,
        journal: &Journal,
        look: Look<'_>,
    ) -> Result<OpState, Error> {
        let (to_parent, to) = journal.to.as_ref().ok_or(Error::Open)?;
        let to_folder = self.content_dir(keys, to_parent)?;
        let from = &journal.stored;
        let at_source = info_in(folder, OsStr::new(from.entry()));
        let at_target = info_in(&to_folder, OsStr::new(to.entry())).is_ok();
        let object = match (
            journal.node_is_dir,
            journal.dir_id.as_deref(),
            journal.moved,
        ) {
            (true, Some(id), _) => Object::Dir(id),
            (false, _, Some(digest)) => Object::File(digest),
            (false, _, None) if matches!(from, Stored::Plain(_)) => {
                let file = at_source.is_ok_and(|i| i.kind == NodeType::File);
                return Ok(if !at_target && file {
                    OpState::Aborted
                } else {
                    OpState::Pending
                });
            }
            // Nothing in the record proves a node at either place.
            _ => return Ok(OpState::Pending),
        };
        Ok(match (at_source.is_ok(), at_target) {
            (true, false) if self.proven_node(folder, from, object, look)? => OpState::Aborted,
            (false, true) if self.proven_node(&to_folder, to, object, look)? => OpState::Done,
            _ => OpState::Pending,
        })
    }

    /// W1 (round 14; C1R13-01, C1R13-08): whether the node at `stored` in `folder` holds
    /// the record's object, proven by a unique byte: a plain file whose digest is the
    /// record's, or a node folder whose dir.c9r holds the record's ID or whose contents.c9r
    /// has the record's digest. A name proves nothing: a node folder with no such byte
    /// (empty, or a shortened one holding only its name.c9s) is unproven. A proven node
    /// folder holds nothing else: a shortened one also holds its name.c9s, whose bytes are
    /// `stored`'s sealed name (a check that only narrows, never a proof), and no other name.
    fn proven_node(
        &self,
        folder: &File,
        stored: &Stored,
        object: Object<'_>,
        look: Look<'_>,
    ) -> Result<bool, Error> {
        let fwd = self.fwd();
        let entry = OsStr::new(stored.entry());
        let digest_is = |dir: &File, name: &OsStr, digest: Digest| -> Result<bool, Error> {
            let seen = self.version_at(dir, name, look)?;
            Ok(seen.is_some_and(|(d, _)| d == digest))
        };
        if let (Object::File(digest), Stored::Plain(_)) = (object, stored) {
            return digest_is(folder, entry, digest);
        }
        let Ok(dir) = open_dir_in(folder, entry) else {
            return Ok(false);
        };
        let (mut named, mut held) = (false, false);
        for name in fwd.names(&dir, 2).map_err(|e| io(&e))? {
            let ok = match (name.to_str(), object) {
                (Some(INFLATED), _) => {
                    named = match read_small(fwd, &dir, INFLATED, MAX_INFLATED) {
                        Ok(bytes) => matches!(stored, Stored::Short { inflated, .. }
                            if inflated.as_bytes() == bytes),
                        Err(Error::Locked) => return Err(Error::Locked),
                        Err(_) => false,
                    };
                    named
                }
                (Some(DIR_FILE), Object::Dir(id)) => {
                    held = match read_small(fwd, &dir, DIR_FILE, MAX_DIR_ID) {
                        Ok(bytes) => bytes == id,
                        Err(Error::Locked) => return Err(Error::Locked),
                        Err(_) => false,
                    };
                    held
                }
                (Some(CONTENTS), Object::File(digest)) => {
                    held = digest_is(&dir, OsStr::new(CONTENTS), digest)?;
                    held
                }
                _ => false,
            };
            if !ok {
                return Ok(false);
            }
        }
        Ok(held && (named || matches!(stored, Stored::Plain(_))))
    }

    /// Opens a proven record, or says [`Error::Input`].
    pub(crate) fn open_record(&self, keys: &MasterKeys, id: &str) -> Result<Record, Error> {
        if !id.starts_with("op-") || id.contains('/') {
            return Err(Error::Input);
        }
        let dir = open_dir_in(&self.recovery, OsStr::new(id)).map_err(|_| Error::Input)?;
        check_private(&dir).map_err(|_| Error::Input)?;
        let journal = read_journal(keys, &dir, id, self.fwd())?.ok_or(Error::Input)?;
        Ok(Record::new(dir, journal))
    }

    /// Every record in this store, proven or not. Clear names come back only here, in this
    /// live session (FIL-06.13). A lock stops it at the next name the store's read takes
    /// (C1R5-01) and at the next record (C1R4-01).
    ///
    /// # Errors
    /// [`Error::Locked`], [`Error::Changed`], [`Error::Io`].
    pub fn recovery_items(&self) -> Result<Vec<RecoveryItem>, Error> {
        // C1R6-01: the store's names and the records, declared before the turn, so freed
        // after it ends; the list becomes the answer only once the turn is over.
        let mut names: Held<LinkedList<OsString>> = Held::new("store.names");
        let mut items: Held<LinkedList<RecoveryItem>> = Held::new("records.items");
        self.recovery_items_in(&mut names, &mut items)?;
        Ok(self.recovery_answer(&mut items))
    }

    /// The listing's answer, built once per listing and only after its turn (C1R7-02):
    /// the records move out of their holder into the answer here. A test-only seam sees
    /// whether a turn is held and how many records there are.
    fn recovery_answer(&self, items: &mut Held<LinkedList<RecoveryItem>>) -> Vec<RecoveryItem> {
        #[cfg(test)]
        crate::seam::answer(self.turn_held(), items.len());
        std::mem::take(&mut **items).into_iter().collect()
    }

    /// [`Vault::recovery_items`] under its turn, into the caller's holders.
    fn recovery_items_in(
        &self,
        names: &mut LinkedList<OsString>,
        items: &mut LinkedList<RecoveryItem>,
    ) -> Result<(), Error> {
        let turn = self.reading()?;
        let keys = turn.keys()?;
        let fwd = self.fwd();
        names_checked(
            fwd,
            &self.recovery,
            &self.recovery_path,
            MAX_NODES,
            &|| self.entry_allowed(),
            names,
        )?;
        // By reference: the names left after a stop stay in the holder.
        for name in names.iter() {
            self.entry_allowed()?;
            hit("records.work")?;
            let Some(id) = name.to_str().filter(|n| n.starts_with("op-")) else {
                continue;
            };
            let journal = match open_dir_in(&self.recovery, name) {
                Ok(dir) => match read_journal(keys, &dir, id, fwd) {
                    Err(Error::Locked) => return Err(Error::Locked),
                    read => read.ok().flatten(),
                },
                Err(_) => None,
            };
            items.push_back(match journal {
                Some(j) => {
                    let name = names::open_name(keys, &j.parent, j.stored.sealed()).ok();
                    RecoveryItem {
                        id: id.to_owned(),
                        kind: Some(j.kind),
                        state: Some(j.state),
                        proven: true,
                        name,
                        base: j.base,
                        new: j.new,
                    }
                }
                None => RecoveryItem {
                    id: id.to_owned(),
                    kind: None,
                    state: None,
                    proven: false,
                    name: None,
                    base: None,
                    new: None,
                },
            });
        }
        Ok(())
    }

    /// Removes one finished record, only if everything in it is exactly what its journal
    /// says (FIL-06.14). A forged journal, a replaced copy, an unknown file, a link or a
    /// bad mode stops it, and all of it stays.
    ///
    /// # Errors
    /// [`Error::Input`] for an unproven or unfinished record; [`Error::Uncertain`] when
    /// anything in it is not what was expected; [`Error::Locked`].
    pub fn recovery_discard(
        &self,
        id: &str,
        base: Option<Digest>,
        new: Option<Digest>,
    ) -> Result<(), Error> {
        let turn = self.exclusive()?;
        let keys = turn.keys()?;
        let record = self.open_record(keys, id)?;
        let journal = &record.journal;
        if !matches!(
            journal.state,
            OpState::Done | OpState::Aborted | OpState::Pending
        ) || journal.base != base
            || journal.new != new
        {
            return Err(Error::Input);
        }
        // V7 (round 13; C1R12-08): a held record whose staging folder is still there names
        // the nodes in it; it is not discarded while they stay.
        if self.staging_of(journal).is_some() {
            return Err(Error::Uncertain);
        }
        let mut sizes = 0u64;
        for (copy, want) in [(BASE, base), (NEW, new)] {
            match (self.found_at(&record.dir, OsStr::new(copy), WHOLE), want) {
                (Ok(Found::Version(found, _)), Some(w)) if found == w => {
                    let size = info_in(&record.dir, OsStr::new(copy)).map_or(0, |i| i.size);
                    sizes = sizes.saturating_add(size);
                }
                (Ok(Found::Nothing), None) => {}
                (Err(Error::Locked), _) => return Err(Error::Locked),
                _ => return Err(Error::Uncertain),
            }
        }
        let allowed = [BASE, NEW, crate::recovery::JOURNAL];
        let fwd = self.fwd();
        let found = fwd.names(&record.dir, 8).map_err(|e| io(&e))?;
        if !found
            .iter()
            .all(|n| n.to_str().is_some_and(|t| allowed.contains(&t)))
        {
            return Err(Error::Uncertain);
        }
        // One store call, asked once (C1R7-01): a lock never leaves half a record.
        fwd.drop_record(
            &self.recovery,
            &record.dir,
            OsStr::new(id),
            &[OsStr::new(BASE), OsStr::new(NEW)],
            OsStr::new(crate::recovery::JOURNAL),
        )?;
        self.note_known(journal, false);
        self.note_freed(sizes.saturating_add(JOURNAL_ALLOWANCE));
        Ok(())
    }
}

/// U7 (2) (round 12; C1R11-07): close_staging's taken arm, reached with a new staging
/// folder whose ASIDE node `plant` writes (given the folder's name) and the call records as
/// taken; the test is in tests/held.rs.
#[cfg(test)]
impl Vault {
    pub(crate) fn test_close_taken(&self, plant: impl FnOnce(&OsStr)) -> Result<(), Error> {
        let mut staging = self.new_staging(STAGING_PREFIX)?;
        plant(&staging.name);
        let id = custody::id_at(&staging.dir, OsStr::new(ASIDE)).ok_or(Error::Open)?;
        staging.took(ASIDE, id, Vec::new());
        self.close_staging(&staging, false)
    }
}

/// The swap probe's call (R3-4). A test can make it answer as exFAT and HFS+ do (45), as
/// a full disk does (28), or as FAT32 does (the first name renamed over the second, and 0).
#[track_caller]
fn swap_probe_call(fwd: Fwd<'_>, dir: &File, a: &OsStr, b: &OsStr) -> std::io::Result<()> {
    #[cfg(test)]
    match crate::tests::swap_probe_as() {
        errno @ (ENOTSUP | ENOSPC) => return Err(std::io::Error::from_raw_os_error(errno)),
        1 => return fwd.rename(dir, a, b),
        _ => {}
    }
    fwd.swap(dir, a, dir, b)
}

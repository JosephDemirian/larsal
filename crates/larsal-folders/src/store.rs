//! Every store call of this crate, and nothing else (E23-S4, C1R7-01): the creates,
//! writes, syncs, renames, removes, folder makes and removes, reads of bytes and of
//! names, and journal saves. The other modules call these in place of the platform's
//! functions and the file methods, and a test counts each file's text so that none
//! appears outside this module (`tests::lock_points`).
//!
//! Two kinds, by construction:
//!
//! - [`Fwd`]: forward work. Each call asks the session's revoked flag first, and once it
//!   is set refuses with an error [`crate::error::io`] says as [`Error::Locked`], so a
//!   lock stops the work at its next store call: from the revoke on, the only forward call
//!   left is the one in hand (a journal save and a record's discard are each one call,
//!   asked once).
//! - [`Undo`]: a stopped call's own cleanup, asking nothing: remove and remove a folder
//!   (what the call made, or took into its staging folder, and proved its own), rename back
//!   and swap back (what it set aside, published, moved or swapped, back at its place),
//!   the names-only read of a proof's listing, sync (the folders that cleanup changed) and
//!   seal (its one Aborted journal: one create of the journal scratch file, one write, two
//!   syncs and one rename). It makes nothing but that scratch file, which the seal renames
//!   over the journal at once. Its renames, swaps, removes and rmdirs, and a resume's, go
//!   only through [`crate::custody::step`] (R1, round 10), which proves each node first.
//!
//! Opening a handle and reading a node's status are looks, not store calls: they move no
//! bytes of a chunk, block, name or entry.

use crate::error::Error;
use larsal_platform::macos::{
    create_in, make_dir_in, names_in, remove_dir_in, remove_in, rename_in, rename_new_in, swap_in,
};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};

/// What a forward call refused after a revoke carries, so that every caller's usual
/// mapping says it as [`Error::Locked`].
#[derive(Debug)]
pub(crate) struct Revoked;

impl std::fmt::Display for Revoked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("revoked")
    }
}

impl std::error::Error for Revoked {}

/// True for a forward call this module refused after a revoke.
pub(crate) fn refused(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<Revoked>())
}

/// `other`, unless the call was refused by a revoke: then [`Error::Locked`]. For callers
/// whose failure has its own words ([`Error::Open`] for a chunk read), so a lock keeps
/// the lock's words.
pub(crate) fn or(e: &io::Error, other: Error) -> Error {
    if refused(e) { Error::Locked } else { other }
}

/// The kinds of store call, as the tests' events name them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    Create,
    Write,
    Sync,
    Rename,
    Remove,
    Mkdir,
    Rmdir,
    Read,
    Journal,
}

/// Forward work's right to go on: the session's revoked flag, asked before each call.
#[derive(Clone, Copy)]
pub(crate) struct Fwd<'a>(Option<&'a AtomicBool>);

/// A folder's names as a stream: each next name is a store read of its own, asked first.
pub(crate) struct Names(std::fs::ReadDir);

impl<'a> Fwd<'a> {
    /// The session's forward work.
    pub(crate) fn of(revoked: &'a AtomicBool) -> Self {
        Self(Some(revoked))
    }

    /// Before a session exists (making a folder, opening the stores, reading a folder's
    /// key file): there is nothing to revoke yet.
    pub(crate) fn setup() -> Fwd<'static> {
        Fwd(None)
    }

    #[track_caller]
    fn ask(self, op: Op) -> io::Result<()> {
        #[cfg(not(test))]
        let _ = op;
        #[cfg(test)]
        if let Some(flag) = self.0
            && crate::seam::point(crate::seam::Point::Ask(op), std::panic::Location::caller())
        {
            flag.store(true, Ordering::SeqCst);
        }
        if self.0.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            #[cfg(test)]
            crate::seam::lock_seen(std::panic::Location::caller());
            return Err(io::Error::other(Revoked));
        }
        #[cfg(test)]
        crate::seam::event(
            if self.0.is_some() {
                crate::seam::Mode::Forward
            } else {
                crate::seam::Mode::Setup
            },
            op,
            std::panic::Location::caller(),
        );
        Ok(())
    }

    /// Asks with no store call: the top of a step whose first work waits on something
    /// else (the budget's ledger lock).
    #[track_caller]
    pub(crate) fn check(self) -> io::Result<()> {
        #[cfg(test)]
        if let Some(flag) = self.0
            && crate::seam::point(
                crate::seam::Point::Check("fwd"),
                std::panic::Location::caller(),
            )
        {
            flag.store(true, Ordering::SeqCst);
        }
        if self.0.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            #[cfg(test)]
            crate::seam::lock_seen(std::panic::Location::caller());
            return Err(io::Error::other(Revoked));
        }
        Ok(())
    }

    #[track_caller]
    pub(crate) fn create(self, dir: &File, name: &OsStr, mode: u32) -> io::Result<File> {
        self.ask(Op::Create)?;
        create_in(dir, name, mode)
    }

    #[track_caller]
    pub(crate) fn write(self, file: &mut File, bytes: &[u8]) -> io::Result<()> {
        self.ask(Op::Write)?;
        file.write_all(bytes)
    }

    #[track_caller]
    pub(crate) fn sync(self, file: &File) -> io::Result<()> {
        self.ask(Op::Sync)?;
        #[cfg(test)]
        let file = crate::seam::NoFlush(file);
        file.sync_all()
    }

    #[track_caller]
    pub(crate) fn rename(self, dir: &File, from: &OsStr, to: &OsStr) -> io::Result<()> {
        self.ask(Op::Rename)?;
        rename_in(dir, from, to)
    }

    #[track_caller]
    pub(crate) fn rename_new(
        self,
        from_dir: &File,
        from: &OsStr,
        to_dir: &File,
        to: &OsStr,
    ) -> io::Result<()> {
        self.ask(Op::Rename)?;
        rename_new_in(from_dir, from, to_dir, to)
    }

    #[track_caller]
    pub(crate) fn swap(self, a_dir: &File, a: &OsStr, b_dir: &File, b: &OsStr) -> io::Result<()> {
        self.ask(Op::Rename)?;
        swap_in(a_dir, a, b_dir, b)
    }

    #[track_caller]
    pub(crate) fn remove(self, dir: &File, name: &OsStr) -> io::Result<()> {
        self.ask(Op::Remove)?;
        remove_in(dir, name)
    }

    #[track_caller]
    pub(crate) fn mkdir(self, dir: &File, name: &OsStr, mode: u16) -> io::Result<()> {
        self.ask(Op::Mkdir)?;
        make_dir_in(dir, name, mode)
    }

    #[track_caller]
    pub(crate) fn rmdir(self, dir: &File, name: &OsStr) -> io::Result<()> {
        self.ask(Op::Rmdir)?;
        remove_dir_in(dir, name)
    }

    /// One names-only read of a folder, of at most `limit` + 1 names.
    #[track_caller]
    pub(crate) fn names(self, dir: &File, limit: usize) -> io::Result<Vec<OsString>> {
        self.ask(Op::Read)?;
        names_in(dir, limit)
    }

    /// A folder's names by path, one store read per name ([`Fwd::next_name`]).
    #[track_caller]
    pub(crate) fn names_by_path(self, path: &std::path::Path) -> io::Result<Names> {
        self.ask(Op::Read)?;
        std::fs::read_dir(path).map(Names)
    }

    /// The next name of `names`, or `None` at the end.
    #[track_caller]
    pub(crate) fn next_name(self, names: &mut Names) -> Option<io::Result<OsString>> {
        if let Err(e) = self.ask(Op::Read) {
            return Some(Err(e));
        }
        names.0.next().map(|entry| entry.map(|e| e.file_name()))
    }

    /// One read of bytes from `src` into `buf`.
    #[track_caller]
    pub(crate) fn read_into(self, src: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
        self.ask(Op::Read)?;
        src.read(buf)
    }

    /// One read of exactly `buf.len()` bytes at `at`.
    #[track_caller]
    pub(crate) fn read_exact(self, file: &File, buf: &mut [u8], at: u64) -> io::Result<()> {
        self.ask(Op::Read)?;
        file.read_exact_at(buf, at)
    }

    /// One bounded read of a small file to its end.
    #[track_caller]
    pub(crate) fn read_all(self, src: &mut dyn Read, buf: &mut Vec<u8>) -> io::Result<usize> {
        self.ask(Op::Read)?;
        let got = src.read_to_end(buf);
        #[cfg(test)]
        crate::seam::note_read(buf.len());
        got
    }

    /// One journal save, asked once: `text` to `scratch`, durable, then at once to `name`,
    /// durable (one create, one write, two syncs, one rename).
    #[track_caller]
    pub(crate) fn journal(
        self,
        dir: &File,
        scratch: &OsStr,
        name: &OsStr,
        text: &[u8],
        ids: &Made,
    ) -> io::Result<()> {
        self.ask(Op::Journal)?;
        #[cfg(test)]
        let _ = crate::seam::hit("journal.save");
        commit(dir, scratch, name, text, ids)
    }
}

impl Fwd<'_> {
    /// One finished record's removal (FIL-06.14), asked once, so a lock never leaves half a
    /// record: its copies (each may be missing), its journal, its folder, then the store
    /// made durable. Anything else in the way is [`Error::Uncertain`]. One store call of at
    /// most five OS calls (C1R8-06): from its ask on, it is the call in hand.
    #[track_caller]
    pub(crate) fn drop_record(
        self,
        store: &File,
        record: &File,
        id: &OsStr,
        copies: &[&OsStr],
        journal: &OsStr,
    ) -> Result<(), Error> {
        self.ask(Op::Remove).map_err(|e| crate::error::io(&e))?;
        for copy in copies {
            match remove_in(record, copy) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(Error::Uncertain),
            }
        }
        remove_in(record, journal).map_err(|_| Error::Uncertain)?;
        remove_dir_in(store, id).map_err(|_| Error::Uncertain)?;
        #[cfg(test)]
        let store = crate::seam::NoFlush(store);
        store.sync_all().map_err(|e| crate::error::io(&e))
    }
}

/// The identities a record's journal saves made (R1, round 10): the scratch file while it
/// is there, and the journal it became, so a cleanup removes each only by its proof.
#[derive(Debug, Default)]
pub(crate) struct Made {
    pub(crate) scratch: std::cell::Cell<Option<(u64, u64)>>,
    pub(crate) journal: std::cell::Cell<Option<(u64, u64)>>,
}

fn commit(dir: &File, scratch: &OsStr, name: &OsStr, text: &[u8], ids: &Made) -> io::Result<()> {
    let mut file = create_in(dir, scratch, 0o600)?;
    let made = larsal_platform::macos::info_of(&file).map(|i| (i.dev, i.ino))?;
    ids.scratch.set(Some(made));
    file.write_all(text)?;
    #[cfg(test)]
    let file = crate::seam::NoFlush(file);
    file.sync_all()?;
    rename_in(dir, scratch, name)?;
    ids.scratch.set(None);
    ids.journal.set(Some(made));
    #[cfg(test)]
    let dir = crate::seam::NoFlush(dir);
    dir.sync_all()
}

/// A stopped or failed call's own cleanup: it asks nothing, and only the stop and
/// failure paths use it (rulings (a) to (d) of C1R7-01). Its renames, swaps, removes and
/// rmdirs are made only through [`crate::custody::step`] (R1, round 10), by [`Steps`].
#[derive(Clone, Copy)]
pub(crate) struct Undo;

impl Undo {
    #[track_caller]
    fn note(op: Op) {
        #[cfg(test)]
        crate::seam::event(crate::seam::Mode::Undo, op, std::panic::Location::caller());
        #[cfg(not(test))]
        let _ = op;
    }

    /// Makes the cleanup of a folder durable.
    #[track_caller]
    pub(crate) fn sync(self, dir: &File) -> io::Result<()> {
        Self::note(Op::Sync);
        #[cfg(test)]
        let dir = crate::seam::NoFlush(dir);
        dir.sync_all()
    }
}

/// The one Aborted journal of a stopped call, asking nothing, as [`Undo`]'s (S6, round
/// 11: the stopped call's handle is named outside `custody` and this file only as a
/// cleanup step's first argument).
#[track_caller]
pub(crate) fn seal(
    dir: &File,
    scratch: &OsStr,
    name: &OsStr,
    text: &[u8],
    ids: &Made,
) -> io::Result<()> {
    Undo::note(Op::Journal);
    commit(dir, scratch, name, text, ids)
}

/// The calls of a cleanup step (R1, round 10): a stopped call's ([`Undo`], asking
/// nothing) or a resume's ([`Fwd`], asking the lock before each). Only
/// [`crate::custody`] uses this trait; the guard test
/// `tests::custody::fil06_t07_v6_no_helper_elsewhere_is_generic_over_steps` keeps it so
/// (V6, round 13): the word is red anywhere else in the crate's non-test code.
pub(crate) trait Steps: Copy {
    /// Moves a node, never over another.
    #[track_caller]
    fn rename(self, from_dir: &File, from: &OsStr, to_dir: &File, to: &OsStr) -> io::Result<()>;
    /// Two nodes change places at once.
    #[track_caller]
    fn swap(self, a_dir: &File, a: &OsStr, b_dir: &File, b: &OsStr) -> io::Result<()>;
    /// A file goes.
    #[track_caller]
    fn remove(self, dir: &File, name: &OsStr) -> io::Result<()>;
    /// An empty folder goes.
    #[track_caller]
    fn rmdir(self, dir: &File, name: &OsStr) -> io::Result<()>;
    /// One names-only read of a folder, of at most `limit` + 1 names: a proof's listing.
    #[track_caller]
    fn names(self, dir: &File, limit: usize) -> io::Result<Vec<OsString>>;
    /// A folder made durable.
    #[track_caller]
    fn sync_dir(self, dir: &File) -> io::Result<()>;
}

impl Steps for Undo {
    #[track_caller]
    fn rename(self, from_dir: &File, from: &OsStr, to_dir: &File, to: &OsStr) -> io::Result<()> {
        Self::note(Op::Rename);
        rename_new_in(from_dir, from, to_dir, to)
    }
    #[track_caller]
    fn swap(self, a_dir: &File, a: &OsStr, b_dir: &File, b: &OsStr) -> io::Result<()> {
        Self::note(Op::Rename);
        swap_in(a_dir, a, b_dir, b)
    }
    #[track_caller]
    fn remove(self, dir: &File, name: &OsStr) -> io::Result<()> {
        Self::note(Op::Remove);
        remove_in(dir, name)
    }
    #[track_caller]
    fn rmdir(self, dir: &File, name: &OsStr) -> io::Result<()> {
        Self::note(Op::Rmdir);
        remove_dir_in(dir, name)
    }
    #[track_caller]
    fn names(self, dir: &File, limit: usize) -> io::Result<Vec<OsString>> {
        Self::note(Op::Read);
        names_in(dir, limit)
    }
    #[track_caller]
    fn sync_dir(self, dir: &File) -> io::Result<()> {
        self.sync(dir)
    }
}

impl Steps for Fwd<'_> {
    #[track_caller]
    fn rename(self, from_dir: &File, from: &OsStr, to_dir: &File, to: &OsStr) -> io::Result<()> {
        self.rename_new(from_dir, from, to_dir, to)
    }
    #[track_caller]
    fn swap(self, a_dir: &File, a: &OsStr, b_dir: &File, b: &OsStr) -> io::Result<()> {
        Fwd::swap(self, a_dir, a, b_dir, b)
    }
    #[track_caller]
    fn remove(self, dir: &File, name: &OsStr) -> io::Result<()> {
        Fwd::remove(self, dir, name)
    }
    #[track_caller]
    fn rmdir(self, dir: &File, name: &OsStr) -> io::Result<()> {
        Fwd::rmdir(self, dir, name)
    }
    #[track_caller]
    fn names(self, dir: &File, limit: usize) -> io::Result<Vec<OsString>> {
        Fwd::names(self, dir, limit)
    }
    #[track_caller]
    fn sync_dir(self, dir: &File) -> io::Result<()> {
        self.sync(dir)
    }
}

/// The setup calls with no session: making the stores and a new folder's first parts.
pub(crate) mod setup {
    use std::io;
    use std::path::Path;

    /// A new private folder by path.
    pub(crate) fn make_private(path: &Path, mode: u32) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }

    /// Removes the empty folder a failed setup made.
    pub(crate) fn remove_made(path: &Path) -> io::Result<()> {
        std::fs::remove_dir(path)
    }
}

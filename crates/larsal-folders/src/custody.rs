//! R1 (E23-S4 round 10; C1R9-01 to C1R9-03): every cleanup step of this crate goes
//! through [`step`], and nothing else makes one. A cleanup step is any rename, swap,
//! remove or rmdir of a stop, a put back, the close of a staging folder, a content
//! folder's removal, a move's old or made home, the tidy, and every resume arm. The
//! forward path's own calls stay where they are.
//!
//! Before each step, in place and right before it, [`step`] proves that the node at the
//! source name is the one the call recorded: its identity, and for a folder that leaves
//! the tree or goes, its whole listing, each inner name with the identity the call
//! recorded for it. After a rename it reads the node at its new name again, and on a
//! mismatch renames it straight back (exclusive) and fails. A failed proof moves nothing.
//! A step asks the lock only before it moves: once it has moved, its re-read and any
//! move back ask nothing, so a lock between them never leaves a node at its new name
//! unproven.
//! A folder that goes back into the user's tree proves its identity only: anything inside
//! it goes back with it (R3). The guard test `tests::custody` keeps every other caller
//! out, and every result of [`step`] used (R5).

use crate::error::Error;
use crate::store::{self, Steps, Undo};
use larsal_platform::macos::{NodeType, info_in, info_of, open_dir_in};
use std::ffi::OsStr;
use std::fs::File;

/// A node's identity: (device, inode).
pub(crate) type Id = (u64, u64);

/// What the call recorded of the node a step acts on.
#[derive(Clone, Copy)]
pub(crate) struct Known<'a> {
    /// The node's identity.
    pub(crate) id: Id,
    /// For a folder whose listing the step proves: its whole listing, each inner name
    /// with its recorded identity. `None`: a file, or a folder going back into the tree.
    pub(crate) inner: Option<&'a [(&'a str, Id)]>,
}

impl Known<'_> {
    /// A file, or a folder that goes back into the tree: its identity only.
    pub(crate) fn node(id: Id) -> Known<'static> {
        Known { id, inner: None }
    }
}

impl<'a> Known<'a> {
    /// A folder that leaves the tree or goes: its identity and whole listing.
    pub(crate) fn folder(id: Id, inner: &'a [(&'a str, Id)]) -> Self {
        Known {
            id,
            inner: Some(inner),
        }
    }
}

/// One cleanup step on the node at the source name.
pub(crate) enum Step<'a> {
    /// To `(dir, name)`, never over another node.
    Rename(&'a File, &'a OsStr),
    /// Changes places with the node of identity `Id` at `(dir, name)`, at once.
    Swap(&'a File, &'a OsStr, Id),
    /// A file goes.
    Remove,
    /// A folder goes; it must be empty, and rmdir is the proof.
    Rmdir,
    /// A folder in staging goes with its recorded inner files: the whole listing is
    /// proven first, then each inner file by its identity, then the empty folder.
    Clear,
}

/// The identity of the node at `name` in `dir` now, if any (a look).
pub(crate) fn id_at(dir: &File, name: &OsStr) -> Option<Id> {
    info_in(dir, name).ok().map(|i| (i.dev, i.ino))
}

/// A step's failure: a lock's refusal stays [`Error::Locked`] (a resume stops there);
/// anything else is [`Error::Uncertain`].
fn failed(e: &std::io::Error) -> Error {
    if store::refused(e) {
        Error::Locked
    } else {
        Error::Uncertain
    }
}

/// Proves, in place, that the node at `name` in `dir` is `known`: its identity, and for a
/// folder its whole listing (one names-only read of at most `inner` + 1 names).
#[track_caller]
fn proves(by: impl Steps, dir: &File, name: &OsStr, known: Known<'_>) -> Result<(), Error> {
    let Ok(info) = info_in(dir, name) else {
        return Err(Error::Uncertain);
    };
    if (info.dev, info.ino) != known.id {
        return Err(Error::Uncertain);
    }
    let Some(inner) = known.inner else {
        return Ok(());
    };
    if info.kind != NodeType::Dir {
        return Err(Error::Uncertain);
    }
    let Ok(node) = open_dir_in(dir, name) else {
        return Err(Error::Uncertain);
    };
    if info_of(&node).map(|i| (i.dev, i.ino)).ok() != Some(known.id) {
        return Err(Error::Uncertain);
    }
    // One past the recorded set is enough to see it is not the whole listing: at most 3
    // names, as a recorded folder holds at most 2 inner files.
    let names = by.names(&node, inner.len()).map_err(|e| failed(&e))?;
    if names.len() != inner.len() {
        return Err(Error::Uncertain);
    }
    for found in &names {
        let Some((_, id)) = inner.iter().find(|(n, _)| OsStr::new(n) == found) else {
            return Err(Error::Uncertain);
        };
        if id_at(&node, found) != Some(*id) {
            return Err(Error::Uncertain);
        }
    }
    Ok(())
}

/// The one cleanup step (R1): proves the node at `name` in `dir` is `known`, then makes
/// `what`. After a rename the node is read again at its new name, and on a mismatch it
/// goes straight back and the step fails. A swap proves both nodes before and after.
/// `Err(Error::Uncertain)` when a proof fails or a call fails (nothing moved, or moved
/// back); `Err(Error::Locked)` when a resume's call is refused by a lock.
#[track_caller]
pub(crate) fn step(
    by: impl Steps,
    dir: &File,
    name: &OsStr,
    known: Known<'_>,
    what: Step<'_>,
) -> Result<(), Error> {
    proves(by, dir, name, known)?;
    match what {
        Step::Remove => by.remove(dir, name).map_err(|e| failed(&e)),
        Step::Rmdir => by.rmdir(dir, name).map_err(|e| failed(&e)),
        Step::Clear => {
            let node = open_dir_in(dir, name).map_err(|_| Error::Uncertain)?;
            for (inner, id) in known.inner.unwrap_or(&[]) {
                let inner = OsStr::new(inner);
                proves(by, &node, inner, Known::node(*id))?;
                by.remove(&node, inner).map_err(|e| failed(&e))?;
            }
            proves(by, dir, name, Known::folder(known.id, &[]))?;
            by.rmdir(dir, name).map_err(|e| failed(&e))
        }
        // Moved: the re-read and a move back ask nothing (Undo).
        Step::Rename(to_dir, to) => {
            by.rename(dir, name, to_dir, to).map_err(|e| failed(&e))?;
            match proves(Undo, to_dir, to, known) {
                Ok(()) => Ok(()),
                Err(_) => match Undo.rename(to_dir, to, dir, name) {
                    Ok(()) | Err(_) => Err(Error::Uncertain),
                },
            }
        }
        Step::Swap(other_dir, other, other_id) => {
            proves(by, other_dir, other, Known::node(other_id))?;
            by.swap(dir, name, other_dir, other)
                .map_err(|e| failed(&e))?;
            // A test's other writer right after the swap (S7, CN16): the re-proof sees it.
            crate::seam::hit("custody.after_swap")?;
            let here = proves(Undo, dir, name, Known::node(other_id));
            let there = proves(Undo, other_dir, other, known);
            match (here, there) {
                (Ok(()), Ok(())) => Ok(()),
                _ => match Undo.swap(dir, name, other_dir, other) {
                    Ok(()) | Err(_) => Err(Error::Uncertain),
                },
            }
        }
    }
}

/// Makes a cleanup's change to `dir` durable (no step: a sync moves nothing).
#[track_caller]
pub(crate) fn sync(by: impl Steps, dir: &File) -> Result<(), Error> {
    by.sync_dir(dir).map_err(|e| failed(&e))
}
